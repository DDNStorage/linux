/*
  FUSE: Filesystem in Userspace
  Copyright (C) 2001-2008  Miklos Szeredi <miklos@szeredi.hu>

  This program can be distributed under the terms of the GNU GPL.
  See the file COPYING.
*/

#include "fuse_i.h"
#include "fuse_dlm_cache.h"
#include "fuse_qlease.h"
#include "fuse_dev_i.h"
#include "dev_uring_i.h"
#include "fuse_trace.h"

#include <linux/dax.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/file.h>
#include <linux/seq_file.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/statfs.h>
#include <linux/random.h>
#include <linux/sched.h>
#include <linux/exportfs.h>
#include <linux/posix_acl.h>
#include <linux/pid_namespace.h>
#include <uapi/linux/magic.h>

MODULE_AUTHOR("Miklos Szeredi <miklos@szeredi.hu>");
MODULE_DESCRIPTION("Filesystem in Userspace");
MODULE_LICENSE("GPL");

static bool __read_mostly enable_compound;
module_param(enable_compound, bool, 0644);
MODULE_PARM_DESC(enable_uring, "Enable fuse compounds");

bool __read_mostly enable_large_folios = false;
module_param(enable_large_folios, bool, 0644);
MODULE_PARM_DESC(enable_large_folios, "Enable large folios support");

/*
 * Gate for the notify-driven direct-IO latch (see
 * fuse_reverse_inval_inode()): when a remote writer keeps invalidating a
 * file that is also open for writing here, the inode is switched to
 * direct IO until its last writer closes.  Off by default -- it trades
 * the writeback cache away for the duration, which only pays off on
 * workloads that actually see such storms.
 */
static bool __read_mostly enable_notify_dio;
module_param(enable_notify_dio, bool, 0644);
MODULE_PARM_DESC(enable_notify_dio,
		 "Latch a contended inode to direct IO on an invalidation notify storm");

/*
 * Without the writeback cache, a buffered write holds the IO range lock
 * over its range until the server has answered its last WRITE, and a page
 * cache drop takes the lock first; see fuse_perform_write().  On by
 * default.  Clearing it at runtime brings back the unfenced drops for a
 * comparison; a holder still releases what it took.
 */
static bool __read_mostly wt_inval_fence = true;
module_param(wt_inval_fence, bool, 0644);
MODULE_PARM_DESC(wt_inval_fence,
		 "Without the writeback cache, keep page cache drops off buffered writes in flight");

/*
 * Whether page cache drops on @inode take the IO range lock against a
 * buffered write in flight: a regular file without the writeback cache.
 * With the writeback cache the range lock is taken for its own reasons.
 */
bool fuse_wt_fenced(struct inode *inode)
{
	return S_ISREG(inode->i_mode) && !get_fuse_conn(inode)->writeback_cache &&
	       READ_ONCE(wt_inval_fence);
}

/*
 * Truncate the page cache to i_size and drop it, unless a holder of the
 * range lock is in the way.  A drop left pending while this one held the
 * lock is done before returning: no writer may be left to call
 * fuse_wt_inval_pending() for it.
 *
 * Under the whole-file lock no buffered write is in flight, and one that
 * extended the file has its size in i_size by its release, so the truncate
 * only removes what a smaller reported size left above it.
 */
static bool fuse_wt_try_inval(struct inode *inode)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_range_lock rlock;
	bool dropped = false;

	do {
		if (!fuse_range_lock_try_acquire_init(fi, &rlock, 0, ~0ULL,
						      FUSE_RANGE_LOCK_WRITE))
			break;
		if (!fuse_range_lock_try_mark_locked(fi, &rlock)) {
			fuse_range_lock_release(fi, &rlock);
			break;
		}
		clear_bit(FUSE_I_WT_INVAL_PENDING, &fi->state);
		truncate_pagecache(inode, i_size_read(inode));
		invalidate_inode_pages2(inode->i_mapping);
		fuse_range_lock_release(fi, &rlock);
		dropped = true;
		/* Pairs with smp_mb__after_atomic() in fuse_wt_inval_pages() */
		smp_mb();
	} while (test_bit(FUSE_I_WT_INVAL_PENDING, &fi->state));

	return dropped;
}

/*
 * The page cache drop of an attribute reply: a changed mtime, or a changed
 * size, whose truncate comes with the drop (see fuse_wt_try_inval()).
 *
 * Without the writeback cache a buffered write unlocks each uptodate folio
 * once it has copied its data in, while the WRITE is still in flight.  A
 * drop or truncate then takes the folio out, or zeroes the part of it past
 * a smaller size, a fault or read fills the index again from the server
 * before it has applied the WRITE, and a store through a mapping writes
 * that stale page back whole, over the write.  The write holds the range
 * lock until its last WRITE is answered, so a drop takes the lock first.
 *
 * An attribute reply must not wait for a write, or stat() would stall for
 * as long as the write runs: with the lock held, the drop is left to the
 * holder, which calls fuse_wt_inval_pending() after its release.  The bit
 * is set before the second try, so a holder that releases in between
 * either sees it or has left the lock for that try.
 */
static void fuse_wt_inval_pages(struct inode *inode)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	if (!fuse_wt_fenced(inode)) {
		invalidate_inode_pages2(inode->i_mapping);
		return;
	}
	if (fuse_wt_try_inval(inode))
		return;
	set_bit(FUSE_I_WT_INVAL_PENDING, &fi->state);
	/* Bit set before the second try; pairs with smp_mb() after a release */
	smp_mb__after_atomic();
	fuse_wt_try_inval(inode);
}

/* After releasing the range lock: the drop an attribute reply left to us */
void fuse_wt_inval_pending(struct inode *inode)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	/* The release before the test; pairs with fuse_wt_inval_pages() */
	smp_mb();
	if (test_bit(FUSE_I_WT_INVAL_PENDING, &fi->state))
		fuse_wt_try_inval(inode);
}

/*
 * Attribute timeout of an inode once a DLM lock was taken on it, in
 * seconds: i_time is bounded to it until the next attribute reply from
 * the server, so a GETATTR goes out at most this long after the lock.
 * 0 leaves the server's timeout alone.
 */
static unsigned int __read_mostly dlm_attr_timeout;
module_param(dlm_attr_timeout, uint, 0644);
MODULE_PARM_DESC(dlm_attr_timeout,
		 "Seconds until the attributes of an inode a DLM lock was taken on are fetched again (0 = server's timeout)");

void fuse_dlm_attr_timeout(struct fuse_inode *fi)
{
	struct fuse_conn *fc = get_fuse_conn(&fi->inode);
	unsigned int timeout = READ_ONCE(dlm_attr_timeout);
	u64 valid;

	if (!timeout)
		return;
	valid = get_jiffies_64() + secs_to_jiffies(timeout);

	spin_lock(&fi->lock);
	/*
	 * Only a reply to a request sent after the lock may end the bound:
	 * one to an earlier request is discarded by fuse_change_attributes_i().
	 */
	if (!test_and_set_bit(FUSE_I_DLM_LOCKED, &fi->state))
		fi->attr_version = atomic64_inc_return(&fc->attr_version);
	if (time_after64(fi->i_time, valid))
		fi->i_time = valid;
	spin_unlock(&fi->lock);
}

static struct kmem_cache *fuse_inode_cachep;
struct list_head fuse_conn_list;
DEFINE_MUTEX(fuse_mutex);
DECLARE_WAIT_QUEUE_HEAD(fuse_dev_waitq);

static int set_global_limit(const char *val, const struct kernel_param *kp);

unsigned int fuse_max_pages_limit = 4097;

/* default is no timeout */
unsigned int fuse_default_req_timeout;
unsigned int fuse_max_req_timeout;

unsigned int max_user_bgreq;
module_param_call(max_user_bgreq, set_global_limit, param_get_uint,
		  &max_user_bgreq, 0644);
__MODULE_PARM_TYPE(max_user_bgreq, "uint");
MODULE_PARM_DESC(max_user_bgreq,
 "Global limit for the maximum number of backgrounded requests an "
 "unprivileged user can set");

unsigned int max_user_congthresh;
module_param_call(max_user_congthresh, set_global_limit, param_get_uint,
		  &max_user_congthresh, 0644);
__MODULE_PARM_TYPE(max_user_congthresh, "uint");
MODULE_PARM_DESC(max_user_congthresh,
 "Global limit for the maximum congestion threshold an "
 "unprivileged user can set");

#define REDFS_SUPER_MAGIC 0x46444552

#define FUSE_DEFAULT_BLKSIZE 512

/** Maximum number of outstanding background requests */
#define FUSE_DEFAULT_MAX_BACKGROUND 12

/** Congestion starts at 75% of maximum */
#define FUSE_DEFAULT_CONGESTION_THRESHOLD (FUSE_DEFAULT_MAX_BACKGROUND * 3 / 4)

#ifdef CONFIG_BLOCK
static struct file_system_type fuseblk_fs_type;
#endif

struct fuse_forget_link *fuse_alloc_forget(void)
{
	return kzalloc(sizeof(struct fuse_forget_link), GFP_KERNEL_ACCOUNT);
}

static struct fuse_submount_lookup *fuse_alloc_submount_lookup(void)
{
	struct fuse_submount_lookup *sl;

	sl = kzalloc(sizeof(struct fuse_submount_lookup), GFP_KERNEL_ACCOUNT);
	if (!sl)
		return NULL;
	sl->forget = fuse_alloc_forget();
	if (!sl->forget)
		goto out_free;

	return sl;

out_free:
	kfree(sl);
	return NULL;
}

static struct inode *fuse_alloc_inode(struct super_block *sb)
{
	struct fuse_inode *fi;

	fi = alloc_inode_sb(sb, fuse_inode_cachep, GFP_KERNEL);
	if (!fi)
		return NULL;

	/* Initialize private data (i.e. everything except fi->inode) */
	BUILD_BUG_ON(offsetof(struct fuse_inode, inode) != 0);
	memset((void *) fi + sizeof(fi->inode), 0, sizeof(*fi) - sizeof(fi->inode));

	fi->inval_mask = ~0;
	mutex_init(&fi->mutex);
	spin_lock_init(&fi->lock);
	seqcount_spinlock_init(&fi->attr_seq, &fi->lock);
	fi->forget = fuse_alloc_forget();
	if (!fi->forget)
		goto out_free;

	if (IS_ENABLED(CONFIG_FUSE_DAX) && !fuse_dax_inode_alloc(sb, fi))
		goto out_free_forget;

	if (IS_ENABLED(CONFIG_FUSE_PASSTHROUGH))
		fuse_inode_backing_set(fi, NULL);

	return &fi->inode;

out_free_forget:
	kfree(fi->forget);
out_free:
	kmem_cache_free(fuse_inode_cachep, fi);
	return NULL;
}

static void fuse_free_inode(struct inode *inode)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	mutex_destroy(&fi->mutex);
	kfree(fi->forget);
#ifdef CONFIG_FUSE_DAX
	kfree(fi->dax);
#endif
	if (IS_ENABLED(CONFIG_FUSE_PASSTHROUGH))
		fuse_backing_put(fuse_inode_backing(fi));

	kmem_cache_free(fuse_inode_cachep, fi);
}

static void fuse_cleanup_submount_lookup(struct fuse_conn *fc,
					 struct fuse_submount_lookup *sl)
{
	if (!refcount_dec_and_test(&sl->count))
		return;

	fuse_queue_forget(fc, sl->forget, sl->nodeid, 1);
	sl->forget = NULL;
	kfree(sl);
}

static void fuse_evict_inode(struct inode *inode)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	/* Will write inode on close/munmap and in all other dirtiers */
	WARN_ON(inode->i_state & I_DIRTY_INODE);

	if (FUSE_IS_DAX(inode))
		dax_break_layout_final(inode);

	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	if (inode->i_sb->s_flags & SB_ACTIVE) {
		struct fuse_conn *fc = get_fuse_conn(inode);

		if (FUSE_IS_DAX(inode))
			fuse_dax_inode_cleanup(inode);
		if (fi->nlookup) {
			fuse_queue_forget(fc, fi->forget, fi->nodeid,
					  fi->nlookup);
			fi->forget = NULL;
		}

		if (fi->submount_lookup) {
			fuse_cleanup_submount_lookup(fc, fi->submount_lookup);
			fi->submount_lookup = NULL;
		}
		/*
		 * Evict of non-deleted inode may race with outstanding
		 * LOOKUP/READDIRPLUS requests and result in inconsistency when
		 * the request finishes.  Deal with that here by bumping a
		 * counter that can be compared to the starting value.
		 */
		if (inode->i_nlink > 0)
			atomic64_inc(&fc->evict_ctr);
	}
	if (S_ISREG(inode->i_mode) && !fuse_is_bad(inode)) {
		WARN_ON(fi->iocachectr != 0);
		WARN_ON(!list_empty(&fi->write_files));
		WARN_ON(!list_empty(&fi->queued_writes));
		WARN_ON(!RB_EMPTY_ROOT(&fi->writepages));
		fuse_dlm_cache_release_locks(fi);
	}
	/*
	 * Also for a bad regular inode: it may still be linked to a lease,
	 * and the link must not outlive the inode.
	 */
	if (S_ISREG(inode->i_mode))
		fuse_qlease_inode_evict(fi);
}

static int fuse_reconfigure(struct fs_context *fsc)
{
	struct super_block *sb = fsc->root->d_sb;

	sync_filesystem(sb);
	if (fsc->sb_flags & SB_MANDLOCK)
		return -EINVAL;

	return 0;
}

/*
 * ino_t is 32-bits on 32-bit arch. We have to squash the 64-bit value down
 * so that it will fit.
 */
static ino_t fuse_squash_ino(u64 ino64)
{
	ino_t ino = (ino_t) ino64;
	if (sizeof(ino_t) < sizeof(u64))
		ino ^= ino64 >> (sizeof(u64) - sizeof(ino_t)) * 8;
	return ino;
}

/*
 * May attributes returned by a request be marked valid, i.e. cleared
 * from inval_mask?
 *
 * Not if they come from a fuse_iget() call whose request raced with an
 * evict or a reverse invalidation - either would have invalidated the
 * result if the inode's attr_version would've been preserved.
 *
 * !evict_ctr -> this is not fuse_iget()
 * fi->attr_version != 0 -> this is not a new inode
 * evict_ctr == fuse_get_evict_ctr() -> no evicts or missed
 * invalidations during the request
 */
static bool fuse_may_validate_attrs(struct fuse_conn *fc,
				    struct fuse_inode *fi, u64 evict_ctr)
{
	return !evict_ctr || fi->attr_version ||
	       evict_ctr == fuse_get_evict_ctr(fc);
}

/*
 * Handle statx-specific attribute updates with partial attribute support.
 */
static void fuse_change_attributes_common_sx(struct inode *inode,
					     struct fuse_attr *attr,
					     struct fuse_statx *sx,
					     u64 attr_valid, u32 cache_mask,
					     u64 evict_ctr)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	u32 returned_attrs = sx->mask & STATX_BASIC_STATS;
	u32 missing;

	lockdep_assert_held(&fi->lock);

	/* Clear returned basic stats from invalid mask */
	if (fuse_may_validate_attrs(fc, fi, evict_ctr))
		set_mask_bits(&fi->inval_mask, returned_attrs, 0);

	fi->attr_version = atomic64_inc_return(&fc->attr_version);

	/*
	 * cache_mask attributes are managed locally and their values from the
	 * server are ignored, so only the others count as missing.
	 *
	 * A reply with all of them renews i_time.  So does a partial one once
	 * i_time has expired: everything it left out is out of date already and
	 * is marked so in inval_mask, which fuse_update_get_attr() tests before
	 * i_time.  Without that a caller that asks for part of the attributes,
	 * such as a buffered write that refreshes the mode, would send its
	 * request again every time.  Before i_time has expired a partial reply
	 * leaves it alone, as the attributes it left out are still good until
	 * then.
	 */
	missing = STATX_BASIC_STATS & ~(returned_attrs | cache_mask);
	if (!missing || time_before64(fi->i_time, get_jiffies_64())) {
		set_mask_bits(&fi->inval_mask, 0, missing);
		fi->i_time = attr_valid;
	}

	/*
	 * Permission-check cache: independent of i_time so that a partial
	 * refresh which covers only mode/uid/gid (e.g. fuse_perm_getattr())
	 * still extends the window during which fuse_permission() can hit
	 * the cache. Requires all three perm bits because generic_permission()
	 * needs the full triple.
	 */
	if ((returned_attrs & (STATX_MODE | STATX_UID | STATX_GID)) ==
	    (STATX_MODE | STATX_UID | STATX_GID))
		fi->i_perm_time = attr_valid;

	/*
	 * Only update inode fields for attributes that were actually returned.
	 * TYPE is part of i_mode but already set during inode creation.
	 */
	if (returned_attrs & STATX_INO)
		inode->i_ino = fuse_squash_ino(attr->ino);
	if (returned_attrs & STATX_MODE)
		inode->i_mode = (inode->i_mode & S_IFMT) | (attr->mode & 07777);
	if (returned_attrs & STATX_NLINK)
		set_nlink(inode, attr->nlink);
	if (returned_attrs & STATX_UID)
		inode->i_uid = make_kuid(fc->user_ns, attr->uid);
	if (returned_attrs & STATX_GID)
		inode->i_gid = make_kgid(fc->user_ns, attr->gid);
	if (returned_attrs & STATX_BLOCKS)
		inode->i_blocks = attr->blocks;

	if (returned_attrs & STATX_ATIME) {
		attr->atimensec = min_t(u32, attr->atimensec, NSEC_PER_SEC - 1);
		inode_set_atime(inode, attr->atime, attr->atimensec);
	}
	/* mtime from server may be stale due to local buffered write */
	if ((returned_attrs & STATX_MTIME) && !(cache_mask & STATX_MTIME)) {
		attr->mtimensec = min_t(u32, attr->mtimensec, NSEC_PER_SEC - 1);
		inode_set_mtime(inode, attr->mtime, attr->mtimensec);
	}
	if ((returned_attrs & STATX_CTIME) && !(cache_mask & STATX_CTIME)) {
		attr->ctimensec = min_t(u32, attr->ctimensec, NSEC_PER_SEC - 1);
		inode_set_ctime(inode, attr->ctime, attr->ctimensec);
	}
	if (sx) {
		/* Sanitize nsecs */
		sx->btime.tv_nsec =
			min_t(u32, sx->btime.tv_nsec, NSEC_PER_SEC - 1);

		/*
		 * Btime has been queried, cache is valid (whether or not btime
		 * is available or not) so clear STATX_BTIME from inval_mask.
		 *
		 * Availability of the btime attribute is indicated in
		 * FUSE_I_BTIME
		 */
		set_mask_bits(&fi->inval_mask, STATX_BTIME, 0);
		if (sx->mask & STATX_BTIME) {
			set_bit(FUSE_I_BTIME, &fi->state);
			fi->i_btime.tv_sec = sx->btime.tv_sec;
			fi->i_btime.tv_nsec = sx->btime.tv_nsec;
		}
	}

	if (attr->blksize)
		fi->cached_i_blkbits = ilog2(attr->blksize);
	else
		fi->cached_i_blkbits = fc->blkbits;

	/*
	 * Don't set the sticky bit in i_mode, unless we want the VFS
	 * to check permissions.  This prevents failures due to the
	 * check in may_delete().
	 */
	fi->orig_i_mode = inode->i_mode;
	if (!fc->default_permissions)
		inode->i_mode &= ~S_ISVTX;

	fi->orig_ino = attr->ino;
	if (fc->dataset_dev && sx->dev_major == 0 && sx->dev_minor <= U16_MAX)
		WRITE_ONCE(fi->ds_slot, sx->dev_minor);

	/*
	 * We are refreshing inode data and it is possible that another
	 * client set suid/sgid or security.capability xattr. So clear
	 * S_NOSEC. Ideally, we could have cleared it only if suid/sgid
	 * was set or if security.capability xattr was set. But we don't
	 * know if security.capability has been set or not. So clear it
	 * anyway. Its less efficient but should be safe.
	 */
	inode->i_flags &= ~S_NOSEC;
}

void fuse_change_attributes_common(struct inode *inode, struct fuse_attr *attr,
				   struct fuse_statx *sx,
				   u64 attr_valid, u32 cache_mask,
				   u64 evict_ctr)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);

	lockdep_assert_held(&fi->lock);

	/* The first attribute reply after a DLM lock ends the bounded timeout */
	clear_bit(FUSE_I_DLM_LOCKED, &fi->state);

	if (sx) {
		return fuse_change_attributes_common_sx(inode, attr, sx,
							attr_valid, cache_mask,
							evict_ctr);
	}

	/* Clear basic stats from invalid mask */
	if (fuse_may_validate_attrs(fc, fi, evict_ctr))
		set_mask_bits(&fi->inval_mask, STATX_BASIC_STATS, 0);

	fi->attr_version = atomic64_inc_return(&fc->attr_version);
	fi->i_time = attr_valid;
	fi->i_perm_time = attr_valid;

	inode->i_ino     = fuse_squash_ino(attr->ino);
	inode->i_mode    = (inode->i_mode & S_IFMT) | (attr->mode & 07777);
	set_nlink(inode, attr->nlink);
	inode->i_uid     = make_kuid(fc->user_ns, attr->uid);
	inode->i_gid     = make_kgid(fc->user_ns, attr->gid);
	inode->i_blocks  = attr->blocks;

	/* Sanitize nsecs */
	attr->atimensec = min_t(u32, attr->atimensec, NSEC_PER_SEC - 1);
	attr->mtimensec = min_t(u32, attr->mtimensec, NSEC_PER_SEC - 1);
	attr->ctimensec = min_t(u32, attr->ctimensec, NSEC_PER_SEC - 1);

	inode_set_atime(inode, attr->atime, attr->atimensec);
	/* mtime from server may be stale due to local buffered write */
	if (!(cache_mask & STATX_MTIME)) {
		inode_set_mtime(inode, attr->mtime, attr->mtimensec);
	}
	if (!(cache_mask & STATX_CTIME)) {
		inode_set_ctime(inode, attr->ctime, attr->ctimensec);
	}
	if (sx) {
		/* Sanitize nsecs */
		sx->btime.tv_nsec =
			min_t(u32, sx->btime.tv_nsec, NSEC_PER_SEC - 1);

		/*
		 * Btime has been queried, cache is valid (whether or not btime
		 * is available or not) so clear STATX_BTIME from inval_mask.
		 *
		 * Availability of the btime attribute is indicated in
		 * FUSE_I_BTIME
		 */
		set_mask_bits(&fi->inval_mask, STATX_BTIME, 0);
		if (sx->mask & STATX_BTIME) {
			set_bit(FUSE_I_BTIME, &fi->state);
			fi->i_btime.tv_sec = sx->btime.tv_sec;
			fi->i_btime.tv_nsec = sx->btime.tv_nsec;
		}
	}

	if (attr->blksize)
		fi->cached_i_blkbits = ilog2(attr->blksize);
	else
		fi->cached_i_blkbits = fc->blkbits;

	/*
	 * Don't set the sticky bit in i_mode, unless we want the VFS
	 * to check permissions.  This prevents failures due to the
	 * check in may_delete().
	 */
	fi->orig_i_mode = inode->i_mode;
	if (!fc->default_permissions)
		inode->i_mode &= ~S_ISVTX;

	fi->orig_ino = attr->ino;
	if (fc->dataset_dev)
		WRITE_ONCE(fi->ds_slot, (attr->flags & FUSE_ATTR_DEV_SLOT_MASK) >>
					  FUSE_ATTR_DEV_SLOT_SHIFT);

	/*
	 * We are refreshing inode data and it is possible that another
	 * client set suid/sgid or security.capability xattr. So clear
	 * S_NOSEC. Ideally, we could have cleared it only if suid/sgid
	 * was set or if security.capability xattr was set. But we don't
	 * know if security.capability has been set or not. So clear it
	 * anyway. Its less efficient but should be safe.
	 */
	inode->i_flags &= ~S_NOSEC;
}

static bool fuse_mapping_dirty(struct inode *inode)
{
	return mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
	       mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK);
}

u32 fuse_get_cache_mask(struct inode *inode)
{
	struct fuse_conn *fc = get_fuse_conn(inode);

	if (!fc->writeback_cache || !S_ISREG(inode->i_mode) || fc->dlm)
		return 0;

	if (fuse_mapping_dirty(inode))
		return STATX_MTIME | STATX_CTIME | STATX_SIZE;

	return STATX_SIZE;
}

/*
 * Which cached attributes survive a server reply.
 *
 * Without DLM this is fuse_get_cache_mask(): with the writeback cache on,
 * writes may extend i_size locally, and stamp mtime and ctime locally while
 * their data is in the page cache.  The server knows about none of it, so the
 * cached values win.
 *
 * With DLM the server is the authority (fuse_get_cache_mask() returns 0),
 * because another node may have changed the file behind us and only the
 * server can say so.  That holds for the parts of the file we do not own.  A
 * write grant means no other node can touch the range until we are revoked,
 * so anything the server reports about it is at best as new as what we have,
 * and older if we still have unwritten data there.  Keep the cached values
 * for exactly what the grant covers:
 *
 *  - size, when the server reports less than i_size and the last page of the
 *    file is under a write grant.  The server reports less for one of two
 *    reasons: our extension is still unwritten, or a remote truncate cut the
 *    file.  A remote truncate revokes every grant above its new size before
 *    it proceeds, so a write grant still covering the page holding i_size - 1
 *    rules it out and leaves the extension as the only explanation.  Taking
 *    the server's answer then would shrink i_size and have
 *    truncate_pagecache() throw the unwritten tail away.  The bytes between
 *    the server's size and the extension need no grant of their own: a
 *    write past EOF leaves them a hole, and another node reading or writing
 *    the hole revokes nothing the extension rests on.
 *  - mtime and ctime, while a write grant covers unwritten data: our writes
 *    have stamped them locally and the server's stamps predate them.  Only
 *    while the cache is actually dirty, not for as long as the grant lives:
 *    a grant is held until it is revoked or the inode is evicted, and past
 *    the writeback the server's stamps are the newer ones.  Keeping ours
 *    beyond that would hide a remote chown or chmod indefinitely.
 *
 * A remote truncate cannot slip through.  It has to revoke the grant first,
 * and the revoke launders the tail and drops the grant, so by the time the
 * smaller size is reported the last page is uncovered.  Under dlm the
 * caller still does not lower i_size from the reply: a shrink is noted
 * against the size floor (fuse_size_floor_check()) and applied by
 * fuse_apply_size_shrink().  A grant the
 * server made but that could not be recorded (FUSE_DLM_GRANT_UNRECORDED) is
 * invisible to the lock tree and falls back to trusting the server, as
 * before.
 *
 * Must be called without fi->lock: the lock tree query sleeps.  @size_seen
 * returns the i_size the decision was made on, for the caller to notice an
 * extension claimed in the meantime under fi->lock.
 */
static u32 fuse_attr_cache_mask(struct inode *inode, struct fuse_attr *attr,
				bool have_size, loff_t *size_seen)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	u32 cache_mask = fuse_get_cache_mask(inode);
	loff_t size = i_size_read(inode);

	*size_seen = size;

	/*
	 * Without the writeback cache, a staged splice copy holds the same
	 * kind of data until fuse_splice_write() has written it back:
	 * extending what the server has not seen yet, under stamps the
	 * server has not set.  Shrinking i_size to the server's size would
	 * have truncate_pagecache() drop it, and the server's newer mtime
	 * would have the auto_inval_data check launder it a folio at a time.
	 */
	if (!fc->writeback_cache && S_ISREG(inode->i_mode) &&
	    fuse_splice_staged_dirty(inode)) {
		cache_mask |= STATX_MTIME | STATX_CTIME;
		if (have_size && size > (loff_t)attr->size)
			cache_mask |= STATX_SIZE;
		return cache_mask;
	}

	if (cache_mask || !fc->dlm || !fc->writeback_cache ||
	    !S_ISREG(inode->i_mode))
		return cache_mask;

	if (!fuse_dlm_write_grant_exists(fi))
		return cache_mask;

	if (fuse_mapping_dirty(inode))
		cache_mask |= STATX_MTIME | STATX_CTIME;

	if (have_size && size > (loff_t) attr->size &&
	    fuse_dlm_lock_is_held(fi, size - 1, 1, FUSE_PAGE_LOCK_WRITE))
		cache_mask |= STATX_SIZE;

	return cache_mask;
}

/*
 * Whether a cached time stamp stays over the one the server reported.
 *
 * The cached stamp is considered only while the page cache is dirty, because
 * the local writes set it and the server has not seen them.  Without dlm it
 * then wins.  With dlm it is a placeholder, not an authority: a later
 * stamp from the server records a modification the server did see, our own
 * earlier writeback or another node's write, and stat() has to report it.
 * The dirty data stamps again when it is written back.
 */
static bool fuse_cached_time_wins(struct fuse_conn *fc,
				  const struct timespec64 *cached,
				  u64 sec, u32 nsec, bool have)
{
	struct timespec64 reported = {
		.tv_sec = sec,
		.tv_nsec = min_t(u32, nsec, NSEC_PER_SEC - 1),
	};

	if (!fc->dlm || !have)
		return true;

	return timespec64_compare(cached, &reported) >= 0;
}

/*
 * A reply reports the server's size @size for a request sent when the size
 * floor was @sent.  Under dlm the server's size only goes down through a
 * truncate, and the floor holds only sizes the server is known to have
 * reached: an exact size it reported (read under sattr PR), our own data
 * once a revoke wrote it back, or the size our own truncate set.  The
 * reply's size was read after the request was sent, so it is below the floor
 * sampled then only if another node truncated the file meanwhile.  A size
 * below i_size but not below that floor is the server not having seen yet
 * what this node and others wrote under their write locks, the normal case
 * under a shared-file write; it changes nothing.
 *
 * Comparing with the floor at the reply instead would take replies that
 * arrive out of order, or that predate a revoke's writeback, for a truncate.
 * A floor our own truncate set since the request (size_floor_epoch moved) is
 * not compared: the reply may show the size from before it.
 *
 * A write grant (@grant) is compared with size_grant_floor only: the server
 * may answer it from a lock cached since the last sattr revoke, whose size
 * predates sizes other grants, writebacks and attribute replies reported
 * since.  Every such lock is retired by a sattr revoke, and size_grant_floor
 * holds only sizes a revoke or our own truncate established.  An attribute
 * reply is compared with size_floor, which takes every size the server
 * reported or wrote for us, the grants' included, until our own cached data
 * reaches the server (size_pushed).  Such a WRITE leaves the locks the server
 * cached before it in place with the old size, and the server answers from
 * them until the next sattr revoke, so from then on the reply is compared
 * with size_grant_floor too.  A truncate still shows: it revokes our sattr
 * lock, and the revoke raises size_grant_floor to every size before it and
 * clears size_pushed.  Whether this node holds a write grant says nothing
 * here: a grant taken after a truncate would hide it, and one revoked for a
 * remote read leaves the old answer behind.  The caller raises the floors.
 *
 * Known gap: the server also sends (0, 0) when it gives up a byte-range lock
 * over the whole file for a remote read.  That retires no sattr lock, but
 * looks like a sattr revoke here, so a stale answer after it is still taken
 * for a truncate.  Only the server can tell the two apart.
 *
 * Neither the shrink nor the size is applied here: other writers may hold
 * the inode lock shared, one of them with an extension claimed but not yet
 * copied.  The shrink is left pending, the size stale, for
 * fuse_apply_size_shrink().  Returns whether a shrink is pending.  Called
 * with fi->lock held.
 */
bool fuse_size_floor_check(struct inode *inode, loff_t size,
			   const struct fuse_size_floor *sent, bool grant)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	lockdep_assert_held(&fi->lock);
	/* An exact reply decides what a lookup left open */
	if (!grant)
		clear_bit(FUSE_I_SIZE_WANT_EXACT, &fi->state);
	if (sent->epoch != fi->size_floor_epoch)
		return false;
	if (size >= (grant || sent->pushed ? sent->grant_floor : sent->floor)) {
		if (!grant && size < sent->floor)
			trace_fuse_isize_change(inode, inode->i_size, size,
						FUSE_ISIZE_LAG);
		return false;
	}
	if (!test_and_set_bit(FUSE_I_SHRINK_PENDING, &fi->state))
		trace_fuse_isize_change(inode, inode->i_size, size,
					FUSE_ISIZE_SHRINK_PENDING);
	set_mask_bits(&fi->inval_mask, 0, STATX_SIZE);
	return true;
}

/*
 * The server's size is exactly @size: our own truncate or an applied shrink
 * set it.  It may be below the floor, so replies to requests sent before are
 * no longer compared (size_floor_epoch).  A shrink noted before is settled:
 * a truncate that lands later shows below the new floor.  Called with
 * fi->lock held.
 */
void fuse_size_floor_set(struct fuse_inode *fi, loff_t size)
{
	lockdep_assert_held(&fi->lock);
	fi->size_floor = size;
	fi->size_grant_floor = size;
	fi->size_pushed = false;
	fi->size_floor_epoch++;
	clear_bit(FUSE_I_SIZE_WANT_EXACT, &fi->state);
	clear_bit(FUSE_I_SHRINK_PENDING, &fi->state);
}

static void fuse_change_attributes_i(struct inode *inode, struct fuse_attr *attr,
				     struct fuse_statx *sx, u64 attr_valid,
				     u64 attr_version, u64 evict_ctr)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	u32 cache_mask;
	loff_t oldsize;
	struct timespec64 old_mtime;
	loff_t size_seen;
	loff_t srv_size = attr->size;
	bool keep_stale = false;
	bool have_size = !sx || (sx->mask & STATX_SIZE);
	bool have_mtime = !sx || (sx->mask & STATX_MTIME);
	bool have_ctime = !sx || (sx->mask & STATX_CTIME);

	cache_mask = fuse_attr_cache_mask(inode, attr, have_size, &size_seen);

	spin_lock(&fi->lock);
	/*
	 * The size decision was made on a snapshot of i_size taken outside
	 * fi->lock.  A write claiming an extension since holds a grant the
	 * snapshot did not see, and the server's answer predates that claim,
	 * so it cannot shrink i_size past it: keep the cached size and let
	 * the next reply decide against the new i_size.
	 */
	if (have_size && !(cache_mask & STATX_SIZE) &&
	    inode->i_size != size_seen)
		cache_mask |= STATX_SIZE;
	/*
	 * Under dlm a reply never lowers i_size here: other writers may hold
	 * the inode lock shared, and one of them may have claimed an extension
	 * or dirtied a page past the server's size.  The size, read under
	 * sattr PR (a statx that left the size out of its reply mask, or a
	 * lite stat answered from the last committed value, has none here),
	 * raises the floor below, unless an update since overtook the reply;
	 * whether a smaller one is a remote truncate the caller that sampled
	 * the floor decides (fuse_size_floor_check()).
	 */
	if (have_size && fuse_size_needs_server(inode)) {
		/*
		 * A smaller size kept here is either lag or a remote
		 * truncate.  A reply with no floor sample (a lookup) cannot
		 * tell, so the size stays stale, and the next stat asks for
		 * the exact one, whose reply decides.
		 */
		if (!(cache_mask & STATX_SIZE) &&
		    (loff_t)attr->size < inode->i_size) {
			cache_mask |= STATX_SIZE;
			keep_stale = true;
		}
	}
	if (cache_mask & STATX_SIZE)
		attr->size = i_size_read(inode);

	if (cache_mask & STATX_MTIME) {
		struct timespec64 cached = inode_get_mtime(inode);

		if (fuse_cached_time_wins(fc, &cached, attr->mtime,
					  attr->mtimensec, have_mtime)) {
			attr->mtime = cached.tv_sec;
			attr->mtimensec = cached.tv_nsec;
		} else {
			cache_mask &= ~STATX_MTIME;
		}
	}
	if (cache_mask & STATX_CTIME) {
		struct timespec64 cached = inode_get_ctime(inode);

		if (fuse_cached_time_wins(fc, &cached, attr->ctime,
					  attr->ctimensec, have_ctime)) {
			attr->ctime = cached.tv_sec;
			attr->ctimensec = cached.tv_nsec;
		} else {
			cache_mask &= ~STATX_CTIME;
		}
	}

	if ((attr_version != 0 && fi->attr_version > attr_version) ||
	    test_bit(FUSE_I_SIZE_UNSTABLE, &fi->state)) {
		spin_unlock(&fi->lock);
		return;
	}
	/*
	 * Not before the test above: a reply sent before our own truncate
	 * (which bumps attr_version) would put the floor back above it.
	 */
	if (have_size && fuse_size_needs_server(inode))
		fuse_size_floor_raise(fi, srv_size);

	old_mtime = inode_get_mtime(inode);
	write_seqcount_begin(&fi->attr_seq);
	fuse_change_attributes_common(inode, attr, sx, attr_valid, cache_mask,
				      evict_ctr);
	/*
	 * The common update marked the size valid: not while a shrink pends,
	 * nor when a smaller size was kept above.  Have the next stat ask for
	 * the exact size (see fuse_update_get_attr()).
	 */
	if (keep_stale || test_bit(FUSE_I_SHRINK_PENDING, &fi->state)) {
		set_mask_bits(&fi->inval_mask, 0, STATX_SIZE);
		set_bit(FUSE_I_SIZE_WANT_EXACT, &fi->state);
	}

	oldsize = inode->i_size;
	/*
	 * In case of writeback_cache enabled, the cached writes beyond EOF
	 * extend local i_size without keeping userspace server in sync. So,
	 * attr->size coming from server can be stale. We cannot trust it.
	 * Only update i_size if SIZE was actually returned by the server.
	 */
	if (have_size && !(cache_mask & STATX_SIZE)) {
		i_size_write(inode, attr->size);
		if (oldsize != attr->size)
			trace_fuse_isize_change(inode, oldsize, attr->size,
						FUSE_ISIZE_ATTR);
	}
	write_seqcount_end(&fi->attr_seq);
	spin_unlock(&fi->lock);

	/*
	 * Only do page cache invalidation when the size was not served from
	 * the cache (writeback_cache disabled, or no grant covering the tail)
	 * AND the relevant attributes (SIZE/MTIME) were actually returned by
	 * the server.  This has to key off STATX_SIZE alone: i_size_write()
	 * above took the server's size for any mask without that bit, and the
	 * cache has to be truncated to match it.  The mtime branch neutralises
	 * itself when STATX_MTIME is set, since attr->mtime then holds the
	 * value old_mtime was read from.
	 */
	if (!(cache_mask & STATX_SIZE) && S_ISREG(inode->i_mode)) {
		bool inval = false;

		if (have_size && oldsize != attr->size) {
			/*
			 * Without the writeback cache the truncate goes with
			 * the drop, behind any buffered write in flight; that
			 * drops the rest of the page cache too, even with
			 * explicit_inval_data.
			 */
			if (fuse_wt_fenced(inode))
				inval = true;
			else
				truncate_pagecache(inode, attr->size);
			if (!fc->explicit_inval_data)
				inval = true;
		} else if (have_mtime && fc->auto_inval_data) {
			struct timespec64 new_mtime = {
				.tv_sec = attr->mtime,
				.tv_nsec = attr->mtimensec,
			};

			/*
			 * Auto inval mode also checks and invalidates if mtime
			 * has changed.
			 */
			if (!timespec64_equal(&old_mtime, &new_mtime))
				inval = true;
		}

		if (inval || test_bit(FUSE_I_WT_INVAL_PENDING, &fi->state))
			fuse_wt_inval_pages(inode);
	}

	if (IS_ENABLED(CONFIG_FUSE_DAX))
		fuse_dax_dontcache(inode, attr->flags);
}

void fuse_change_attributes(struct inode *inode, struct fuse_attr *attr,
			    struct fuse_statx *sx, u64 attr_valid,
			    u64 attr_version)
{
	fuse_change_attributes_i(inode, attr, sx, attr_valid, attr_version, 0);
}

static void fuse_init_submount_lookup(struct fuse_submount_lookup *sl,
				      u64 nodeid)
{
	sl->nodeid = nodeid;
	refcount_set(&sl->count, 1);
}

static void fuse_init_inode(struct inode *inode, struct fuse_attr *attr,
			    struct fuse_conn *fc)
{
	inode->i_mode = attr->mode & S_IFMT;
	inode->i_size = attr->size;
	inode_set_mtime(inode, attr->mtime, attr->mtimensec);
	inode_set_ctime(inode, attr->ctime, attr->ctimensec);
	if (S_ISREG(inode->i_mode)) {
		fuse_init_common(inode);
		fuse_init_file_inode(inode, attr->flags);
	} else if (S_ISDIR(inode->i_mode))
		fuse_init_dir(inode);
	else if (S_ISLNK(inode->i_mode))
		fuse_init_symlink(inode);
	else if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode) ||
		 S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode)) {
		fuse_init_common(inode);
		init_special_inode(inode, inode->i_mode,
				   new_decode_dev(attr->rdev));
	} else
		BUG();
	/*
	 * Ensure that we don't cache acls for daemons without FUSE_POSIX_ACL
	 * so they see the exact same behavior as before.
	 */
	if (!fc->posix_acl)
		inode->i_acl = inode->i_default_acl = ACL_DONT_CACHE;
}

static int fuse_inode_eq(struct inode *inode, void *_nodeidp)
{
	u64 nodeid = *(u64 *) _nodeidp;
	if (get_node_id(inode) == nodeid)
		return 1;
	else
		return 0;
}

static int fuse_inode_set(struct inode *inode, void *_nodeidp)
{
	u64 nodeid = *(u64 *) _nodeidp;
	get_fuse_inode(inode)->nodeid = nodeid;
	return 0;
}

struct inode *fuse_iget(struct super_block *sb, u64 nodeid,
			int generation, struct fuse_attr *attr,
			u64 attr_valid, u64 attr_version,
			u64 evict_ctr)
{
	struct inode *inode;
	struct fuse_inode *fi;
	struct fuse_conn *fc = get_fuse_conn_super(sb);
	bool is_new_inode = false;

	/*
	 * Auto mount points get their node id from the submount root, which is
	 * not a unique identifier within this filesystem.
	 *
	 * To avoid conflicts, do not place submount points into the inode hash
	 * table.
	 */
	if (fc->auto_submounts && (attr->flags & FUSE_ATTR_SUBMOUNT) &&
	    S_ISDIR(attr->mode)) {
		struct fuse_inode *fi;

		inode = new_inode(sb);
		if (!inode)
			return NULL;

		fuse_init_inode(inode, attr, fc);
		fi = get_fuse_inode(inode);
		fi->nodeid = nodeid;
		fi->submount_lookup = fuse_alloc_submount_lookup();
		if (!fi->submount_lookup) {
			iput(inode);
			return NULL;
		}
		/* Sets nlookup = 1 on fi->submount_lookup->nlookup */
		fuse_init_submount_lookup(fi->submount_lookup, nodeid);
		inode->i_flags |= S_AUTOMOUNT;
		goto done;
	}

retry:
	inode = iget5_locked(sb, nodeid, fuse_inode_eq, fuse_inode_set, &nodeid);
	if (!inode)
		return NULL;

	is_new_inode = inode->i_state & I_NEW;
	if (is_new_inode) {
		/* see fuse_cached_write_update_time() */
		inode->i_flags |= S_NOATIME | S_NOCMTIME;
		inode->i_generation = generation;
		fuse_init_inode(inode, attr, fc);
	} else if (fuse_stale_inode(inode, generation, attr)) {
		/* nodeid was reused, any I/O on the old inode should fail */
		fuse_make_bad(inode);
		if (inode != d_inode(sb->s_root)) {
			remove_inode_hash(inode);
			iput(inode);
			goto retry;
		}
	}
	fi = get_fuse_inode(inode);
	spin_lock(&fi->lock);
	fi->nlookup++;
	spin_unlock(&fi->lock);
done:
	fuse_change_attributes_i(inode, attr, NULL, attr_valid, attr_version,
				 evict_ctr);
	if (is_new_inode)
		unlock_new_inode(inode);
	return inode;
}

struct inode *fuse_ilookup(struct fuse_conn *fc, u64 nodeid,
			   struct fuse_mount **fm)
{
	struct fuse_mount *fm_iter;
	struct inode *inode;

	WARN_ON(!rwsem_is_locked(&fc->killsb));
	list_for_each_entry(fm_iter, &fc->mounts, fc_entry) {
		if (!fm_iter->sb)
			continue;

		inode = ilookup5(fm_iter->sb, nodeid, fuse_inode_eq, &nodeid);
		if (inode) {
			if (fm)
				*fm = fm_iter;
			return inode;
		}
	}

	return NULL;
}

static void fuse_prune_aliases(struct inode *inode)
{
	struct dentry *dentry;

	spin_lock(&inode->i_lock);
	hlist_for_each_entry(dentry, &inode->i_dentry, d_u.d_alias) {
		fuse_entry_invalidated(dentry);
		fuse_invalidate_entry_cache(dentry);
	}
	spin_unlock(&inode->i_lock);

	d_prune_aliases(inode);
}

static void fuse_invalidate_inode_entry(struct inode *inode)
{
	struct dentry *dentry;

	if (S_ISDIR(inode->i_mode)) {
		/* For directories, use d_invalidate to handle children and submounts */
		dentry = d_find_alias(inode);
		if (dentry) {
			d_invalidate(dentry);
			fuse_entry_invalidated(dentry);
			fuse_invalidate_entry_cache(dentry);
			dput(dentry);
		}
	} else {
		/* For regular files, just unhash the dentry */
		spin_lock(&inode->i_lock);
		hlist_for_each_entry(dentry, &inode->i_dentry, d_u.d_alias) {
			spin_lock(&dentry->d_lock);
			if (!d_unhashed(dentry))
				__d_drop(dentry);
			spin_unlock(&dentry->d_lock);
			fuse_entry_invalidated(dentry);
			fuse_invalidate_entry_cache(dentry);
		}
		spin_unlock(&inode->i_lock);
	}
}

/*
 * Fold one FUSE_NOTIFY_INVAL_INODE data invalidation into the per-inode
 * moving average of the notification inter-arrival interval and report whether
 * the file is now "hot" -- notifications are arriving fast enough (short
 * average interval) that a remote writer is repeatedly invalidating it.  The
 * average is an EWMA (weight 1/2^FUSE_NOTIFY_EWMA_SHIFT); the sample is clamped
 * to FUSE_NOTIFY_EWMA_SEED so a notify after a long idle only cools the average
 * and cannot overflow the accumulator.  Must be called under fi->lock; called
 * for every data invalidation so the average stays current even while no local
 * writer is open.
 */
static bool fuse_notify_inval_hot(struct fuse_inode *fi)
{
	unsigned long now = jiffies;
	unsigned long sample;
	unsigned int avg;

	sample = min_t(unsigned long, now - fi->notify_stamp,
		       FUSE_NOTIFY_EWMA_SEED);
	fi->notify_stamp = now;

	/* E += sample - (E >> SHIFT); avg = E >> SHIFT */
	fi->notify_interval_ewma += sample -
		(fi->notify_interval_ewma >> FUSE_NOTIFY_EWMA_SHIFT);
	avg = fi->notify_interval_ewma >> FUSE_NOTIFY_EWMA_SHIFT;

	return avg < FUSE_NOTIFY_DIO_INTERVAL;
}

/*
 * Revoke the DLM grants backing an invalidated byte range.  Grants are
 * recorded page-aligned, so widen the revoke to page boundaries: dropping
 * more than the server invalidated only costs a re-request, dropping less
 * would leave a stale grant that fuse_dlm_lock_is_held() keeps trusting.
 * len <= 0 means "invalidate to EOF" (see fuse_notify_inval_inode()) and
 * revokes through U64_MAX -- it must not become an inverted range, which
 * fuse_dlm_unlock_range() rejects without removing anything.
 */
static void fuse_dlm_revoke_inval_range(struct fuse_inode *fi, loff_t offset,
					loff_t len)
{
	uint64_t start = (uint64_t)offset & PAGE_MASK;
	uint64_t end = len <= 0 ? U64_MAX :
		       (((uint64_t)offset + len - 1) | (PAGE_SIZE - 1));

	fuse_dlm_unlock_range(fi, start, end);
}

/*
 * Lower *end to the index of the last folio in [start, *end], or return false
 * when the range holds none.  Shadow entries carry no data and do not count.
 */
static bool fuse_last_cached_folio(struct address_space *mapping,
				   pgoff_t start, pgoff_t *end)
{
	XA_STATE(xas, &mapping->i_pages, start);
	bool found = false;
	pgoff_t last = 0;
	void *entry;

	rcu_read_lock();
	xas_for_each(&xas, entry, *end) {
		if (xas_retry(&xas, entry) || xa_is_value(entry))
			continue;
		last = xas.xa_index;
		found = true;
		if (need_resched()) {
			xas_pause(&xas);
			rcu_read_unlock();
			cond_resched();
			rcu_read_lock();
		}
	}
	rcu_read_unlock();

	if (found)
		*end = last;
	return found;
}

int fuse_reverse_inval_inode(struct fuse_conn *fc, u64 nodeid,
			     loff_t offset, loff_t len)
{
	struct fuse_range_lock rlock;
	struct fuse_inode *fi;
	struct inode *inode;
	pgoff_t pg_start;
	pgoff_t pg_end;
	uint64_t lock_start;
	uint64_t lock_end;

	inode = fuse_ilookup(fc, nodeid, NULL);
	if (!inode) {
		/*
		 * Not in the icache, but a LOOKUP/READDIRPLUS reply carrying
		 * pre-invalidation attributes may be about to create it.  Bump
		 * evict_ctr so that such a reply leaves the new inode's
		 * attributes invalid (see fuse_change_attributes_common()),
		 * then look up again in case the inode was hashed while we
		 * were bumping.  ilookup5() and iget5_locked() serialize on
		 * the inode hash lock, so if the second lookup still misses,
		 * the creator inserted after it and is guaranteed to observe
		 * the bumped counter.
		 */
		atomic64_inc(&fc->evict_ctr);
		inode = fuse_ilookup(fc, nodeid, NULL);
		if (!inode)
			return -ENOENT;
	}

	fi = get_fuse_inode(inode);
	spin_lock(&fi->lock);
	fi->attr_version = atomic64_inc_return(&fc->attr_version);
	/*
	 * A remote truncate reaches us as a whole-file invalidate; read
	 * replies in flight may predate it (see fuse_dlm_read_extend_size()),
	 * and a buffered write fetches the size after one (see
	 * fuse_cache_write_iter()).
	 * Mark the size stale before the bump: a write that sees the new
	 * size_gen must also see STATX_SIZE in inval_mask, or it records the
	 * generation as fetched without asking the server.
	 *
	 * Our own write paths cause whole-file invalidates as well.  The
	 * server reads the size under its sattr lock in PR mode and backs a
	 * write grant with the same lock in CW mode.  The two conflict, so
	 * our size fetch revokes the lock our write grants rest on, and our
	 * write lock request revokes the one the fetch, or a stat(), left
	 * us.  Those are not truncates, and bumping size_gen for them made
	 * every write fetch the size and retry.  They leave size_gen alone.
	 * The size is still marked stale, and read_size_gen still moves: a
	 * read reply dropped for nothing costs nothing.
	 *
	 * The server sends (0, 0) for a revoked sattr lock under which it
	 * gave us a range grant, read or write, and (-1, 0) for one under
	 * which it gave none, and for a revoked inode lock.  So the fetch
	 * causes (0, 0) and the write lock request (-1, 0), and an invalidate
	 * of the shape a request in flight causes is taken for its own.
	 *
	 * Not recognised: the revoke by a write lock request when a read
	 * grant was given under the lock it revokes, which arrives as (0, 0).
	 * It bumps size_gen and may cost a write one more pass.  Taking a
	 * (0, 0) for the write lock request's own would hide every remote
	 * truncate that lands while one is in flight.
	 *
	 * A remote truncate in the shape of a request in flight is taken for
	 * that request's own:
	 *
	 * - (0, 0) during a size fetch.  The fetch reads the size after the
	 *   truncate, or its reply is dropped for the attr_version bump above
	 *   and it asks again.
	 *
	 * - (-1, 0) during a write lock request, so with no range grant under
	 *   our sattr lock: the first IO on the inode, or the first after a
	 *   revoke, our own size fetch's included.  Writes keep the stale
	 *   i_size until size_gen moves again.
	 *
	 * Neither affects whether a smaller size is taken for a truncate: that
	 * is decided against the size floor (fuse_size_floor_check()), not
	 * size_gen.
	 */
	if (offset <= 0 && len <= 0) {
		bool own = offset == 0 ? atomic_read(&fi->write_self_fetch) :
					 atomic_read(&fi->write_self_lock);

		fuse_invalidate_attr_mask(inode, STATX_SIZE);
		if (own)
			fuse_bump_read_size_gen(fi);
		else
			fuse_bump_size_gen(fi);
		/*
		 * The revoke retires the locks the server may answer a write
		 * grant from, so every size the server reported or wrote for
		 * us so far bounds the grants to come.  Not i_size: a write
		 * claims its extension before it dirties a folio, and nothing
		 * here waits for it.  The (0, 0) case below does, and raises
		 * the floors to i_size after its writeback.
		 */
		fuse_size_floor_revoke(fi, fi->size_floor);
	}
	spin_unlock(&fi->lock);

	if (fc->inval_inode_entries)
		fuse_invalidate_inode_entry(inode);
	else if (fc->expire_inode_entries)
		fuse_prune_aliases(inode);

	fuse_invalidate_attr(inode);
	forget_all_cached_acls(inode);
	security_inode_invalidate_secctx(inode);
	if (offset >= 0) {
		bool range_locked = S_ISREG(inode->i_mode) &&
				   fc->writeback_cache && fc->dlm;
		/*
		 * Without the writeback cache the range lock only keeps the
		 * drop off a buffered write in flight, see
		 * fuse_wt_inval_pages(); none of the write-back below.
		 */
		bool wt_fenced = fuse_wt_fenced(inode);
		bool staged = fuse_splice_staged_dirty(inode);
		bool write_back = range_locked || staged;
		bool whole_file = offset == 0 && len <= 0;
		bool hot = false, has_writer = false, latched = false;
		bool cached = true;
		bool track_latch;
		int ierr = 0;

		pg_start = offset >> PAGE_SHIFT;
		if (len <= 0)
			pg_end = -1;
		else
			pg_end = (offset + len - 1) >> PAGE_SHIFT;

		/*
		 * A staged splice copy keeps adding folios while the
		 * invalidate below runs, and laundering each one it dirties
		 * would follow the copy to its end.  Only the folios present
		 * now can hold data this notify supersedes: a folio added
		 * later is filled by a READ sent, or a write made, after the
		 * server sent the notify.
		 */
		if (staged)
			cached = fuse_last_cached_folio(inode->i_mapping,
							pg_start, &pg_end);

		/*
		 * A data invalidation means another (remote) entity is
		 * modifying the file.  Two things happen here:
		 *
		 * 1. Coherency.  Drop the affected page-cache range so no
		 *    local read returns a folio the remote modify has
		 *    superseded.  fuse_range_lock_acquire_locked() blocks
		 *    only on an overlapping range already in LOCKED state --
		 *    i.e. one actually touching, or about to touch, the page
		 *    cache -- and ignores one still in INIT state, i.e. a
		 *    cached read/write that has only reserved the range
		 *    while its (possibly unbounded, cluster round trip) DLM
		 *    request is in flight; see fuse_range_lock.h.  This
		 *    invalidate is thus never parked behind such a request.
		 *    Once acquired, the range lock fences overlapping cached
		 *    reads/writes out for the DLM revoke and page drop
		 *    below.
		 *
		 * 2. Latch.  Keep a moving average (fuse_notify_inval_hot(), under
		 *    fi->lock, updated for every data invalidation) of how fast
		 *    these arrive; when they come in a rapid stream -- a remote
		 *    writer repeatedly invalidating -- and the inode is also open
		 *    for writing here, latch it into direct IO until the last
		 *    writer closes or it is mmapped.  When latched, drop the whole
		 *    mapping rather than just the notified range, or dirty folios
		 *    outside it would be invisible to the forced direct reads
		 *    (stale read / lost write).  Latching is opt-in via the
		 *    enable_notify_dio module parameter and off by default; the
		 *    average is kept up to date either way, so enabling it at
		 *    runtime takes effect on the next storm rather than after a
		 *    warm-up.  Clearing it at runtime stops new latches but lets
		 *    already-latched inodes run out on the usual exits (last
		 *    writer closes, or mmap).
		 *
		 * The average and latch exist only for writeback+dlm regular
		 * files; elsewhere the invalidate just drops the range
		 * (best-effort), as before.  An mmapped inode is never
		 * latched: a mapping needs the page cache, and
		 * fuse_file_mmap() reverts any latch it races with.
		 */
		if (range_locked || wt_fenced) {
			lock_start = offset;
			lock_end = len <= 0 ? ~0ULL : (uint64_t)offset + len - 1;

			fuse_range_lock_acquire_locked(fi, &rlock, lock_start,
						       lock_end,
						       FUSE_RANGE_LOCK_WRITE);
		}

		if (fc->dlm && fc->writeback_cache)
			fuse_dlm_revoke_inval_range(fi, offset, len);

		track_latch = S_ISREG(inode->i_mode) && fc->writeback_cache &&
			      fc->dlm && !FUSE_IS_DAX(inode) &&
			      !fuse_inode_backing(fi);
		if (track_latch) {
			spin_lock(&fi->lock);
			hot = fuse_notify_inval_hot(fi);
			has_writer = !list_empty(&fi->write_files);
			spin_unlock(&fi->lock);

			if (enable_notify_dio && hot && has_writer &&
			    !mapping_mapped(inode->i_mapping) &&
			    !fuse_inode_force_dio(inode)) {
				spin_lock(&fi->lock);
				if (!list_empty(&fi->write_files)) {
					set_bit(FUSE_I_FORCE_DIO, &fi->state);
					latched = true;
				}
				spin_unlock(&fi->lock);
			}
		}

		/*
		 * Write the range back in bulk before dropping it.
		 * invalidate_inode_pages2_range() would otherwise launder
		 * each dirty folio with its own synchronous WRITE, and the
		 * server holds the conflicting grant until that finishes.
		 * A staged splice copy without the writeback cache has the
		 * same dirty folios and would lose its chunked requests.
		 * The LOCKED range lock keeps cached writers from dirtying
		 * the range again; anything left dirty is still laundered
		 * below.  Wait with _keep_errors so that a write-back error
		 * stays in AS_EIO/AS_ENOSPC for fuse_flush() to report at
		 * close; filemap_write_and_wait_range() would clear it.
		 */
		if (write_back) {
			loff_t wb_start = 0;
			loff_t wb_end = LLONG_MAX;
			int werr, err;

			if (!fuse_inode_force_dio(inode)) {
				wb_start = offset;
				if (len > 0 && len - 1 <= LLONG_MAX - offset)
					wb_end = offset + len - 1;
			}
			werr = filemap_fdatawrite_range(inode->i_mapping,
							wb_start, wb_end);
			if (range_locked)
				fuse_writeback_promote(inode, wb_start, wb_end,
						       FUSE_PROMOTE_REVOKE);
			err = filemap_fdatawait_range_keep_errors(inode->i_mapping,
								  wb_start, wb_end);
			if (werr)
				err = werr;
			if (err)
				pr_warn_ratelimited("FUSE: inode %llu write-back before invalidate failed: %d\n",
						    nodeid, err);
		}

		/*
		 * A whole-file revoke has written our data back, and the
		 * server grants the conflicting lock only once it has: every
		 * byte below i_size is on the server, which raises the size
		 * floor to i_size.  A truncate that caused the revoke runs
		 * after this, so it cannot leave a stale i_size above the
		 * floor (fuse_size_floor_check()).  i_size is exact here: a
		 * write claims its extension only under its LOCKED range
		 * lock, and the full-range lock above waited for all of
		 * them.  If the write-back failed, the server stays below the
		 * floor and the next reply notes a shrink to its real size.
		 */
		if (range_locked && whole_file) {
			spin_lock(&fi->lock);
			fuse_size_floor_revoke(fi, i_size_read(inode));
			spin_unlock(&fi->lock);
		}

		/*
		 * Latched: drop the whole mapping (dirty folios
		 * outside the notified range would be invisible to
		 * the forced direct reads).  Otherwise just the
		 * notified range.
		 */
		if (fuse_inode_force_dio(inode))
			ierr = invalidate_inode_pages2_range(inode->i_mapping,
							     0, -1);
		else if (cached)
			ierr = invalidate_inode_pages2_range(inode->i_mapping,
							     pg_start, pg_end);
		if (ierr)
			pr_warn_ratelimited("FUSE: inode %llu invalidate failed, folios left in page cache: %d\n",
					    nodeid, ierr);

		/*
		 * A whole-file invalidation is how a sattr revoke arrives.
		 * Times are dirtied only under a write grant, which holds sattr
		 * CW, so dirty times here mean the CW being revoked is this
		 * node's.  Send them now, while the server still sees that CW
		 * as granted and lets the WRITEBACK SETATTR's CW past the
		 * pending conflicting lock. If left dirty, close or the flusher
		 * would send them after this node has re-cached PR, and the
		 * server would have to revoke this node's own PR for it.
		 */
		if (range_locked && whole_file &&
		    (inode->i_state & (I_DIRTY_SYNC | I_DIRTY_TIME))) {
			int serr = sync_inode_metadata(inode, 1);

			if (serr)
				pr_warn_ratelimited("FUSE: inode %llu times flush before invalidate failed: %d\n",
						    nodeid, serr);
		}

		if (latched)
			pr_info_ratelimited("FUSE: inode %llu latched to direct IO on invalidation notify storm\n",
					    nodeid);

		if (range_locked || wt_fenced)
			fuse_range_lock_release(fi, &rlock);
		if (wt_fenced)
			fuse_wt_inval_pending(inode);
	}
	iput(inode);
	return 0;
}

bool fuse_lock_inode(struct inode *inode)
{
	bool locked = false;

	if (!get_fuse_conn(inode)->parallel_dirops) {
		mutex_lock(&get_fuse_inode(inode)->mutex);
		locked = true;
	}

	return locked;
}

void fuse_unlock_inode(struct inode *inode, bool locked)
{
	if (locked)
		mutex_unlock(&get_fuse_inode(inode)->mutex);
}

static void fuse_umount_begin(struct super_block *sb)
{
	struct fuse_conn *fc = get_fuse_conn_super(sb);

	if (fc->no_force_umount)
		return;

	fuse_abort_conn(fc);

	// Only retire block-device-based superblocks.
	if (sb->s_bdev != NULL)
		retire_super(sb);
}

static void fuse_send_destroy(struct fuse_mount *fm)
{
	if (fm->fc->conn_init) {
		FUSE_ARGS(args);

		args.opcode = FUSE_DESTROY;
		args.force = true;
		args.nocreds = true;
		fuse_simple_request(fm, &args);
	}
}

static void convert_fuse_statfs(struct kstatfs *stbuf, struct fuse_kstatfs *attr)
{
	stbuf->f_type    = REDFS_SUPER_MAGIC;
	stbuf->f_bsize   = attr->bsize;
	stbuf->f_frsize  = attr->frsize;
	stbuf->f_blocks  = attr->blocks;
	stbuf->f_bfree   = attr->bfree;
	stbuf->f_bavail  = attr->bavail;
	stbuf->f_files   = attr->files;
	stbuf->f_ffree   = attr->ffree;
	stbuf->f_namelen = attr->namelen;
	/* fsid is left zero */
}

static int fuse_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	struct fuse_mount *fm = get_fuse_mount_super(sb);
	FUSE_ARGS(args);
	struct fuse_statfs_out outarg;
	int err;

	if (!fuse_allow_current_process(fm->fc)) {
		buf->f_type = REDFS_SUPER_MAGIC;
		return 0;
	}

	memset(&outarg, 0, sizeof(outarg));
	args.in_numargs = 0;
	args.opcode = FUSE_STATFS;
	args.nodeid = get_node_id(d_inode(dentry));
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(outarg);
	args.out_args[0].value = &outarg;
	err = fuse_simple_request(fm, &args);
	if (!err)
		convert_fuse_statfs(buf, &outarg.st);
	return err;
}

static struct fuse_sync_bucket *fuse_sync_bucket_alloc(void)
{
	struct fuse_sync_bucket *bucket;

	bucket = kzalloc(sizeof(*bucket), GFP_KERNEL | __GFP_NOFAIL);
	if (bucket) {
		init_waitqueue_head(&bucket->waitq);
		/* Initial active count */
		atomic_set(&bucket->count, 1);
	}
	return bucket;
}

static void fuse_sync_fs_writes(struct fuse_conn *fc)
{
	struct fuse_sync_bucket *bucket, *new_bucket;
	int count;

	new_bucket = fuse_sync_bucket_alloc();
	spin_lock(&fc->lock);
	bucket = rcu_dereference_protected(fc->curr_bucket, 1);
	count = atomic_read(&bucket->count);
	WARN_ON(count < 1);
	/* No outstanding writes? */
	if (count == 1) {
		spin_unlock(&fc->lock);
		kfree(new_bucket);
		return;
	}

	/*
	 * Completion of new bucket depends on completion of this bucket, so add
	 * one more count.
	 */
	atomic_inc(&new_bucket->count);
	rcu_assign_pointer(fc->curr_bucket, new_bucket);
	spin_unlock(&fc->lock);
	/*
	 * Drop initial active count.  At this point if all writes in this and
	 * ancestor buckets complete, the count will go to zero and this task
	 * will be woken up.
	 */
	atomic_dec(&bucket->count);

	wait_event(bucket->waitq, atomic_read(&bucket->count) == 0);

	/* Drop temp count on descendant bucket */
	fuse_sync_bucket_dec(new_bucket);
	kfree_rcu(bucket, rcu);
}

static int fuse_sync_fs(struct super_block *sb, int wait)
{
	struct fuse_mount *fm = get_fuse_mount_super(sb);
	struct fuse_conn *fc = fm->fc;
	struct fuse_syncfs_in inarg;
	FUSE_ARGS(args);
	int err;

	/*
	 * Userspace cannot handle the wait == 0 case.  Avoid a
	 * gratuitous roundtrip.
	 */
	if (!wait)
		return 0;

	/* The filesystem is being unmounted.  Nothing to do. */
	if (!sb->s_root)
		return 0;

	if (!fc->sync_fs)
		return 0;

	fuse_sync_fs_writes(fc);

	memset(&inarg, 0, sizeof(inarg));
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.opcode = FUSE_SYNCFS;
	args.nodeid = get_node_id(sb->s_root->d_inode);
	args.out_numargs = 0;

	err = fuse_simple_request(fm, &args);
	if (err == -ENOSYS) {
		fc->sync_fs = 0;
		err = 0;
	}

	return err;
}

enum {
	OPT_SOURCE,
	OPT_SUBTYPE,
	OPT_FD,
	OPT_ROOTMODE,
	OPT_USER_ID,
	OPT_GROUP_ID,
	OPT_DEFAULT_PERMISSIONS,
	OPT_ALLOW_OTHER,
	OPT_MAX_READ,
	OPT_BLKSIZE,
	OPT_ERR
};

static const struct fs_parameter_spec fuse_fs_parameters[] = {
	fsparam_string	("source",		OPT_SOURCE),
	fsparam_u32	("fd",			OPT_FD),
	fsparam_u32oct	("rootmode",		OPT_ROOTMODE),
	fsparam_uid	("user_id",		OPT_USER_ID),
	fsparam_gid	("group_id",		OPT_GROUP_ID),
	fsparam_flag	("default_permissions",	OPT_DEFAULT_PERMISSIONS),
	fsparam_flag	("allow_other",		OPT_ALLOW_OTHER),
	fsparam_u32	("max_read",		OPT_MAX_READ),
	fsparam_u32	("blksize",		OPT_BLKSIZE),
	fsparam_string	("subtype",		OPT_SUBTYPE),
	{}
};

static int fuse_parse_param(struct fs_context *fsc, struct fs_parameter *param)
{
	struct fs_parse_result result;
	struct fuse_fs_context *ctx = fsc->fs_private;
	int opt;
	kuid_t kuid;
	kgid_t kgid;

	if (fsc->purpose == FS_CONTEXT_FOR_RECONFIGURE) {
		/*
		 * Ignore options coming from mount(MS_REMOUNT) for backward
		 * compatibility.
		 */
		if (fsc->oldapi)
			return 0;

		return invalfc(fsc, "No changes allowed in reconfigure");
	}

	opt = fs_parse(fsc, fuse_fs_parameters, param, &result);
	if (opt < 0)
		return opt;

	switch (opt) {
	case OPT_SOURCE:
		if (fsc->source)
			return invalfc(fsc, "Multiple sources specified");
		fsc->source = param->string;
		param->string = NULL;
		break;

	case OPT_SUBTYPE:
		if (ctx->subtype)
			return invalfc(fsc, "Multiple subtypes specified");
		ctx->subtype = param->string;
		param->string = NULL;
		return 0;

	case OPT_FD:
		ctx->fd = result.uint_32;
		ctx->fd_present = true;
		break;

	case OPT_ROOTMODE:
		if (!fuse_valid_type(result.uint_32))
			return invalfc(fsc, "Invalid rootmode");
		ctx->rootmode = result.uint_32;
		ctx->rootmode_present = true;
		break;

	case OPT_USER_ID:
		kuid = result.uid;
		/*
		 * The requested uid must be representable in the
		 * filesystem's idmapping.
		 */
		if (!kuid_has_mapping(fsc->user_ns, kuid))
			return invalfc(fsc, "Invalid user_id");
		ctx->user_id = kuid;
		ctx->user_id_present = true;
		break;

	case OPT_GROUP_ID:
		kgid = result.gid;
		/*
		 * The requested gid must be representable in the
		 * filesystem's idmapping.
		 */
		if (!kgid_has_mapping(fsc->user_ns, kgid))
			return invalfc(fsc, "Invalid group_id");
		ctx->group_id = kgid;
		ctx->group_id_present = true;
		break;

	case OPT_DEFAULT_PERMISSIONS:
		ctx->default_permissions = true;
		break;

	case OPT_ALLOW_OTHER:
		ctx->allow_other = true;
		break;

	case OPT_MAX_READ:
		ctx->max_read = result.uint_32;
		break;

	case OPT_BLKSIZE:
		if (!ctx->is_bdev)
			return invalfc(fsc, "blksize only supported for fuseblk");
		ctx->blksize = result.uint_32;
		break;

	default:
		return -EINVAL;
	}

	return 0;
}

static void fuse_free_fsc(struct fs_context *fsc)
{
	struct fuse_fs_context *ctx = fsc->fs_private;

	if (ctx) {
		kfree(ctx->subtype);
		kfree(ctx);
	}
}

static int fuse_show_options(struct seq_file *m, struct dentry *root)
{
	struct super_block *sb = root->d_sb;
	struct fuse_conn *fc = get_fuse_conn_super(sb);

	if (fc->legacy_opts_show) {
		seq_printf(m, ",user_id=%u",
			   from_kuid_munged(fc->user_ns, fc->user_id));
		seq_printf(m, ",group_id=%u",
			   from_kgid_munged(fc->user_ns, fc->group_id));
		if (fc->default_permissions)
			seq_puts(m, ",default_permissions");
		if (fc->allow_other)
			seq_puts(m, ",allow_other");
		if (fc->max_read != ~0)
			seq_printf(m, ",max_read=%u", fc->max_read);
		if (sb->s_bdev && sb->s_blocksize != FUSE_DEFAULT_BLKSIZE)
			seq_printf(m, ",blksize=%lu", sb->s_blocksize);
	}
#ifdef CONFIG_FUSE_DAX
	if (fc->dax_mode == FUSE_DAX_ALWAYS)
		seq_puts(m, ",dax=always");
	else if (fc->dax_mode == FUSE_DAX_NEVER)
		seq_puts(m, ",dax=never");
	else if (fc->dax_mode == FUSE_DAX_INODE_USER)
		seq_puts(m, ",dax=inode");
#endif

	return 0;
}

static void fuse_iqueue_init(struct fuse_iqueue *fiq,
			     const struct fuse_iqueue_ops *ops,
			     void *priv)
{
	memset(fiq, 0, sizeof(struct fuse_iqueue));
	spin_lock_init(&fiq->lock);
	init_waitqueue_head(&fiq->waitq);
	INIT_LIST_HEAD(&fiq->pending);
	INIT_LIST_HEAD(&fiq->interrupts);
	fiq->forget_list_tail = &fiq->forget_list_head;
	fiq->connected = 1;
	fiq->ops = ops;
	fiq->priv = priv;
}

void fuse_pqueue_init(struct fuse_pqueue *fpq)
{
	unsigned int i;

	spin_lock_init(&fpq->lock);
	for (i = 0; i < FUSE_PQ_HASH_SIZE; i++)
		INIT_LIST_HEAD(&fpq->processing[i]);
	INIT_LIST_HEAD(&fpq->io);
	fpq->connected = 1;
}

void fuse_conn_init(struct fuse_conn *fc, struct fuse_mount *fm,
		    struct user_namespace *user_ns,
		    const struct fuse_iqueue_ops *fiq_ops, void *fiq_priv)
{
	memset(fc, 0, sizeof(*fc));
	xa_init(&fc->ds_devs);
	spin_lock_init(&fc->lock);
	spin_lock_init(&fc->bg_lock);
	init_rwsem(&fc->killsb);
	refcount_set(&fc->count, 1);
	atomic_set(&fc->dev_count, 1);
	atomic_set(&fc->epoch, 1);
	init_waitqueue_head(&fc->blocked_waitq);
	fuse_iqueue_init(&fc->iq, fiq_ops, fiq_priv);
	INIT_LIST_HEAD(&fc->bg_queue);
	INIT_LIST_HEAD(&fc->entry);
	INIT_LIST_HEAD(&fc->devices);
	atomic_set(&fc->num_waiting, 0);
	fc->max_background = FUSE_DEFAULT_MAX_BACKGROUND;
	fc->congestion_threshold = FUSE_DEFAULT_CONGESTION_THRESHOLD;
	atomic64_set(&fc->khctr, 0);
	fc->polled_files = RB_ROOT;
	fc->blocked = 0;
	fc->initialized = 0;
	fc->connected = 1;
	fc->dlm = 1;
	fc->lookupx = 1;

	/* module option for now */
	fc->compound_open_getattr = enable_compound;

	xa_init(&fc->dlm_retry_tasks);
	fuse_qlease_conn_init(fc);
	atomic64_set(&fc->attr_version, 1);
	atomic64_set(&fc->evict_ctr, 1);
	get_random_bytes(&fc->scramble_key, sizeof(fc->scramble_key));
	fc->pid_ns = get_pid_ns(task_active_pid_ns(current));
	fc->user_ns = get_user_ns(user_ns);
	fc->max_pages = FUSE_DEFAULT_MAX_PAGES_PER_REQ;
	fc->max_pages_limit = fuse_max_pages_limit;
	fc->name_max = FUSE_NAME_LOW_MAX;
	fc->timeout.req_timeout = 0;

	if (IS_ENABLED(CONFIG_FUSE_PASSTHROUGH))
		fuse_backing_files_init(fc);

	INIT_LIST_HEAD(&fc->mounts);
	list_add(&fm->fc_entry, &fc->mounts);
	fm->fc = fc;
}
EXPORT_SYMBOL_GPL(fuse_conn_init);

static void delayed_release(struct rcu_head *p)
{
	struct fuse_conn *fc = container_of(p, struct fuse_conn, rcu);

	fuse_uring_destruct(fc);

	put_user_ns(fc->user_ns);
	fc->release(fc);
}

static void fuse_free_ds_devs(struct fuse_conn *fc)
{
	unsigned long slot;
	void *entry;

	xa_for_each(&fc->ds_devs, slot, entry)
		free_anon_bdev((dev_t)xa_to_value(entry));
	xa_destroy(&fc->ds_devs);
}

void fuse_conn_put(struct fuse_conn *fc)
{
	if (refcount_dec_and_test(&fc->count)) {
		struct fuse_iqueue *fiq = &fc->iq;
		struct fuse_sync_bucket *bucket;

		if (IS_ENABLED(CONFIG_FUSE_DAX))
			fuse_dax_conn_free(fc);
		if (fc->timeout.req_timeout)
			cancel_delayed_work_sync(&fc->timeout.work);
		if (fiq->ops->release)
			fiq->ops->release(fiq);
		put_pid_ns(fc->pid_ns);
		bucket = rcu_dereference_protected(fc->curr_bucket, 1);
		if (bucket) {
			WARN_ON(atomic_read(&bucket->count) != 1);
			kfree(bucket);
		}
		if (IS_ENABLED(CONFIG_FUSE_PASSTHROUGH))
			fuse_backing_files_free(fc);
		fuse_free_ds_devs(fc);
		fuse_qlease_conn_destroy(fc);
		xa_destroy(&fc->dlm_retry_tasks);
		call_rcu(&fc->rcu, delayed_release);
	}
}
EXPORT_SYMBOL_GPL(fuse_conn_put);

struct fuse_conn *fuse_conn_get(struct fuse_conn *fc)
{
	refcount_inc(&fc->count);
	return fc;
}
EXPORT_SYMBOL_GPL(fuse_conn_get);

static struct inode *fuse_get_root_inode(struct super_block *sb, unsigned int mode)
{
	struct fuse_attr attr;
	memset(&attr, 0, sizeof(attr));

	attr.mode = mode;
	attr.ino = FUSE_ROOT_ID;
	attr.nlink = 1;
	return fuse_iget(sb, FUSE_ROOT_ID, 0, &attr, 0, 0, 0);
}

struct fuse_inode_handle {
	u64 nodeid;
	u32 generation;
};

static struct dentry *fuse_get_dentry(struct super_block *sb,
				      struct fuse_inode_handle *handle)
{
	struct fuse_conn *fc = get_fuse_conn_super(sb);
	struct inode *inode;
	struct dentry *entry;
	int err = -ESTALE;

	if (handle->nodeid == 0)
		goto out_err;

	inode = ilookup5(sb, handle->nodeid, fuse_inode_eq, &handle->nodeid);
	if (!inode) {
		struct fuse_entry_out outarg;
		const struct qstr name = QSTR_INIT(".", 1);

		if (!fc->export_support)
			goto out_err;

		err = fuse_lookup_name(sb, handle->nodeid, &name, &outarg,
				       &inode);
		if (err && err != -ENOENT)
			goto out_err;
		if (err || !inode) {
			err = -ESTALE;
			goto out_err;
		}
		err = -EIO;
		if (get_node_id(inode) != handle->nodeid)
			goto out_iput;
	}
	err = -ESTALE;
	if (inode->i_generation != handle->generation)
		goto out_iput;

	entry = d_obtain_alias(inode);
	if (!IS_ERR(entry) && get_node_id(inode) != FUSE_ROOT_ID)
		fuse_invalidate_entry_cache(entry);

	return entry;

 out_iput:
	iput(inode);
 out_err:
	return ERR_PTR(err);
}

static int fuse_encode_fh(struct inode *inode, u32 *fh, int *max_len,
			   struct inode *parent)
{
	int len = parent ? 6 : 3;
	u64 nodeid;
	u32 generation;

	if (*max_len < len) {
		*max_len = len;
		return  FILEID_INVALID;
	}

	nodeid = get_fuse_inode(inode)->nodeid;
	generation = inode->i_generation;

	fh[0] = (u32)(nodeid >> 32);
	fh[1] = (u32)(nodeid & 0xffffffff);
	fh[2] = generation;

	if (parent) {
		nodeid = get_fuse_inode(parent)->nodeid;
		generation = parent->i_generation;

		fh[3] = (u32)(nodeid >> 32);
		fh[4] = (u32)(nodeid & 0xffffffff);
		fh[5] = generation;
	}

	*max_len = len;
	return parent ? FILEID_INO64_GEN_PARENT : FILEID_INO64_GEN;
}

static struct dentry *fuse_fh_to_dentry(struct super_block *sb,
		struct fid *fid, int fh_len, int fh_type)
{
	struct fuse_inode_handle handle;

	if ((fh_type != FILEID_INO64_GEN &&
	     fh_type != FILEID_INO64_GEN_PARENT) || fh_len < 3)
		return NULL;

	handle.nodeid = (u64) fid->raw[0] << 32;
	handle.nodeid |= (u64) fid->raw[1];
	handle.generation = fid->raw[2];
	return fuse_get_dentry(sb, &handle);
}

static struct dentry *fuse_fh_to_parent(struct super_block *sb,
		struct fid *fid, int fh_len, int fh_type)
{
	struct fuse_inode_handle parent;

	if (fh_type != FILEID_INO64_GEN_PARENT || fh_len < 6)
		return NULL;

	parent.nodeid = (u64) fid->raw[3] << 32;
	parent.nodeid |= (u64) fid->raw[4];
	parent.generation = fid->raw[5];
	return fuse_get_dentry(sb, &parent);
}

static struct dentry *fuse_get_parent(struct dentry *child)
{
	struct inode *child_inode = d_inode(child);
	struct fuse_conn *fc = get_fuse_conn(child_inode);
	struct inode *inode;
	struct dentry *parent;
	struct fuse_entry_out outarg;
	int err;

	if (!fc->export_support)
		return ERR_PTR(-ESTALE);

	err = fuse_lookup_name(child_inode->i_sb, get_node_id(child_inode),
			       &dotdot_name, &outarg, &inode);
	if (err) {
		if (err == -ENOENT)
			return ERR_PTR(-ESTALE);
		return ERR_PTR(err);
	}

	parent = d_obtain_alias(inode);
	if (!IS_ERR(parent) && get_node_id(inode) != FUSE_ROOT_ID)
		fuse_invalidate_entry_cache(parent);

	return parent;
}

/* only for fid encoding; no support for file handle */
static const struct export_operations fuse_export_fid_operations = {
	.encode_fh	= fuse_encode_fh,
};

static const struct export_operations fuse_export_operations = {
	.fh_to_dentry	= fuse_fh_to_dentry,
	.fh_to_parent	= fuse_fh_to_parent,
	.encode_fh	= fuse_encode_fh,
	.get_parent	= fuse_get_parent,
};

static const struct super_operations fuse_super_operations = {
	.alloc_inode    = fuse_alloc_inode,
	.free_inode     = fuse_free_inode,
	.evict_inode	= fuse_evict_inode,
	.write_inode	= fuse_write_inode,
	.drop_inode	= generic_delete_inode,
	.umount_begin	= fuse_umount_begin,
	.statfs		= fuse_statfs,
	.sync_fs	= fuse_sync_fs,
	.show_options	= fuse_show_options,
};

static void sanitize_global_limit(unsigned int *limit)
{
	/*
	 * The default maximum number of async requests is calculated to consume
	 * 1/2^13 of the total memory, assuming 392 bytes per request.
	 */
	if (*limit == 0)
		*limit = ((totalram_pages() << PAGE_SHIFT) >> 13) / 392;

	if (*limit >= 1 << 16)
		*limit = (1 << 16) - 1;
}

static int set_global_limit(const char *val, const struct kernel_param *kp)
{
	int rv;

	rv = param_set_uint(val, kp);
	if (rv)
		return rv;

	sanitize_global_limit((unsigned int *)kp->arg);

	return 0;
}

static void process_init_limits(struct fuse_conn *fc, struct fuse_init_out *arg)
{
	int cap_sys_admin = capable(CAP_SYS_ADMIN);

	if (arg->minor < 13)
		return;

	sanitize_global_limit(&max_user_bgreq);
	sanitize_global_limit(&max_user_congthresh);

	spin_lock(&fc->bg_lock);
	if (arg->max_background) {
		fc->max_background = arg->max_background;

		if (!cap_sys_admin && fc->max_background > max_user_bgreq)
			fc->max_background = max_user_bgreq;
	}
	if (arg->congestion_threshold) {
		fc->congestion_threshold = arg->congestion_threshold;

		if (!cap_sys_admin &&
		    fc->congestion_threshold > max_user_congthresh)
			fc->congestion_threshold = max_user_congthresh;
	}
	spin_unlock(&fc->bg_lock);
}

static void set_request_timeout(struct fuse_conn *fc, unsigned int timeout)
{
	fc->timeout.req_timeout = secs_to_jiffies(timeout);
	INIT_DELAYED_WORK(&fc->timeout.work, fuse_check_timeout);
	queue_delayed_work(system_wq, &fc->timeout.work,
			   fuse_timeout_timer_freq);
}

static void init_server_timeout(struct fuse_conn *fc, unsigned int timeout)
{
	if (!timeout && !fuse_max_req_timeout && !fuse_default_req_timeout)
		return;

	if (!timeout)
		timeout = fuse_default_req_timeout;

	if (fuse_max_req_timeout) {
		if (timeout)
			timeout = min(fuse_max_req_timeout, timeout);
		else
			timeout = fuse_max_req_timeout;
	}

	timeout = max(FUSE_TIMEOUT_TIMER_FREQ, timeout);

	set_request_timeout(fc, timeout);
}

struct fuse_init_args {
	struct fuse_args args;
	struct fuse_init_in in;
	struct fuse_init_out out;
};

static void process_init_reply(struct fuse_mount *fm, struct fuse_args *args,
			       int error)
{
	struct fuse_conn *fc = fm->fc;
	struct fuse_init_args *ia = container_of(args, typeof(*ia), args);
	struct fuse_init_out *arg = &ia->out;
	bool ok = true;

	if (error || arg->major != FUSE_KERNEL_VERSION)
		ok = false;
	else {
		unsigned long ra_pages;
		unsigned int timeout = 0;

		process_init_limits(fc, arg);

		if (arg->minor >= 6) {
			u64 flags = arg->flags;

			if (flags & FUSE_INIT_EXT)
				flags |= (u64) arg->flags2 << 32;

			ra_pages = arg->max_readahead / PAGE_SIZE;
			if (flags & FUSE_ASYNC_READ)
				fc->async_read = 1;
			if (!(flags & FUSE_POSIX_LOCKS))
				fc->no_lock = 1;
			if (arg->minor >= 17) {
				if (!(flags & FUSE_FLOCK_LOCKS))
					fc->no_flock = 1;
			} else {
				if (!(flags & FUSE_POSIX_LOCKS))
					fc->no_flock = 1;
			}
			if (flags & FUSE_ATOMIC_O_TRUNC)
				fc->atomic_o_trunc = 1;
			if (arg->minor >= 9) {
				/* LOOKUP has dependency on proto version */
				if (flags & FUSE_EXPORT_SUPPORT)
					fc->export_support = 1;
			}
			if (flags & FUSE_BIG_WRITES)
				fc->big_writes = 1;
			if (flags & FUSE_DONT_MASK)
				fc->dont_mask = 1;
			if (flags & FUSE_AUTO_INVAL_DATA)
				fc->auto_inval_data = 1;
			else if (flags & FUSE_EXPLICIT_INVAL_DATA)
				fc->explicit_inval_data = 1;
			if (flags & FUSE_DO_READDIRPLUS) {
				fc->do_readdirplus = 1;
				if (flags & FUSE_READDIRPLUS_AUTO)
					fc->readdirplus_auto = 1;
			}
			if (flags & FUSE_ASYNC_DIO)
				fc->async_dio = 1;
			if (flags & FUSE_WRITEBACK_CACHE)
				fc->writeback_cache = 1;
			if (flags & FUSE_PARALLEL_DIROPS)
				fc->parallel_dirops = 1;
			if (flags & FUSE_HANDLE_KILLPRIV)
				fc->handle_killpriv = 1;
			if (arg->time_gran && arg->time_gran <= 1000000000)
				fm->sb->s_time_gran = arg->time_gran;
			if ((flags & FUSE_POSIX_ACL)) {
				fc->default_permissions = 1;
				fc->posix_acl = 1;
			}
			if (flags & FUSE_CACHE_SYMLINKS)
				fc->cache_symlinks = 1;
			if (flags & FUSE_ABORT_ERROR)
				fc->abort_err = 1;
			if (flags & FUSE_MAX_PAGES) {
				fc->max_pages =
					min_t(unsigned int, fc->max_pages_limit,
					max_t(unsigned int, arg->max_pages, 1));

				/*
				 * PATH_MAX file names might need two pages for
				 * ops like rename
				 */
				if (fc->max_pages > 1)
					fc->name_max = FUSE_NAME_MAX;
			}
			if (IS_ENABLED(CONFIG_FUSE_DAX)) {
				if (flags & FUSE_MAP_ALIGNMENT &&
				    !fuse_dax_check_alignment(fc, arg->map_alignment)) {
					ok = false;
				}
				if (flags & FUSE_HAS_INODE_DAX)
					fc->inode_dax = 1;
			}
			if (flags & FUSE_HANDLE_KILLPRIV_V2) {
				fc->handle_killpriv_v2 = 1;
				fm->sb->s_flags |= SB_NOSEC;
			}
			if (flags & FUSE_SETXATTR_EXT)
				fc->setxattr_ext = 1;
			if (flags & FUSE_SECURITY_CTX)
				fc->init_security = 1;
			if (flags & FUSE_CREATE_SUPP_GROUP)
				fc->create_supp_group = 1;
			if (flags & FUSE_DIRECT_IO_ALLOW_MMAP)
				fc->direct_io_allow_mmap = 1;
			/*
			 * max_stack_depth is the max stack depth of FUSE fs,
			 * so it has to be at least 1 to support passthrough
			 * to backing files.
			 *
			 * with max_stack_depth > 1, the backing files can be
			 * on a stacked fs (e.g. overlayfs) themselves and with
			 * max_stack_depth == 1, FUSE fs can be stacked as the
			 * underlying fs of a stacked fs (e.g. overlayfs).
			 *
			 * Also don't allow the combination of FUSE_PASSTHROUGH
			 * and FUSE_WRITEBACK_CACHE, current design doesn't handle
			 * them together.
			 */
			if (IS_ENABLED(CONFIG_FUSE_PASSTHROUGH) &&
			    (flags & FUSE_PASSTHROUGH) &&
			    arg->max_stack_depth > 0 &&
			    arg->max_stack_depth <= FILESYSTEM_MAX_STACK_DEPTH &&
			    !(flags & FUSE_WRITEBACK_CACHE))  {
				fc->passthrough = 1;
				fc->max_stack_depth = arg->max_stack_depth;
				fm->sb->s_stack_depth = arg->max_stack_depth;
			}

			if (flags & FUSE_ALIGN_PG_ORDER) {
				if (arg->align_page_order > 0) {
					fc->alignment_pages =
					(1UL << arg->align_page_order)
					>> PAGE_SHIFT;
				}
			}
			if (flags & FUSE_NO_EXPORT_SUPPORT)
				fm->sb->s_export_op = &fuse_export_fid_operations;
			if (flags & FUSE_ALLOW_IDMAP) {
				if (fc->default_permissions)
					fm->sb->s_iflags &= ~SB_I_NOIDMAP;
				else
					ok = false;
			}
			if (flags & FUSE_OVER_IO_URING && fuse_uring_enabled())
				fc->io_uring = 1;

			if (flags & FUSE_REQUEST_TIMEOUT)
				timeout = arg->request_timeout;
			if (flags & FUSE_INVAL_INODE_ENTRY)
				fc->inval_inode_entries = 1;
			if (flags & FUSE_EXPIRE_INODE_ENTRY)
				fc->expire_inode_entries = 1;
			if (flags & FUSE_DATASET_DEV)
				fc->dataset_dev = 1;
			if (flags & FUSE_SETATTR_WRITEBACK)
				fc->setattr_writeback = 1;
			if ((flags & FUSE_QUOTA_LEASE) && fc->writeback_cache) {
				fc->quota_lease = 1;
				/* FUSE_QUOTA_ENABLED counts only with it */
				fuse_qlease_conn_start(fc, flags & FUSE_QUOTA_ENABLED);
			}
			if (flags & FUSE_GDS_SUPPORT)
				fc->gds_support = 1;
			if ((flags & FUSE_APPEND_LOCK) && fc->writeback_cache)
				fc->append_lock = 1;
		} else {
			ra_pages = fc->max_read / PAGE_SIZE;
			fc->no_lock = 1;
			fc->no_flock = 1;
		}

		init_server_timeout(fc, timeout);

		if (CAP_SYS_ADMIN)
			fm->sb->s_bdi->ra_pages = ra_pages;
		else
			fm->sb->s_bdi->ra_pages =
				min(fm->sb->s_bdi->ra_pages, ra_pages);
		fc->minor = arg->minor;
		fc->max_write = arg->minor < 5 ? 4096 : arg->max_write;
		fc->max_write = max_t(unsigned, 4096, fc->max_write);
		fc->conn_init = 1;
	}
	kfree(ia);

	if (!ok) {
		fc->conn_init = 0;
		fc->conn_error = 1;
	}

	fuse_set_initialized(fc);
	wake_up_all(&fc->blocked_waitq);
}

static struct fuse_init_args *fuse_new_init(struct fuse_mount *fm)
{
	struct fuse_init_args *ia;
	u64 flags;

	ia = kzalloc(sizeof(*ia), GFP_KERNEL | __GFP_NOFAIL);

	ia->in.major = FUSE_KERNEL_VERSION;
	ia->in.minor = FUSE_KERNEL_MINOR_VERSION;
	ia->in.max_readahead = fm->sb->s_bdi->ra_pages * PAGE_SIZE;
	flags = FUSE_ASYNC_READ | FUSE_POSIX_LOCKS | FUSE_ATOMIC_O_TRUNC |
		FUSE_EXPORT_SUPPORT | FUSE_BIG_WRITES | FUSE_DONT_MASK |
		FUSE_SPLICE_WRITE | FUSE_SPLICE_MOVE | FUSE_SPLICE_READ |
		FUSE_FLOCK_LOCKS | FUSE_HAS_IOCTL_DIR | FUSE_AUTO_INVAL_DATA |
		FUSE_DO_READDIRPLUS | FUSE_READDIRPLUS_AUTO | FUSE_ASYNC_DIO |
		FUSE_WRITEBACK_CACHE | FUSE_NO_OPEN_SUPPORT |
		FUSE_PARALLEL_DIROPS | FUSE_HANDLE_KILLPRIV | FUSE_POSIX_ACL |
		FUSE_ABORT_ERROR | FUSE_MAX_PAGES | FUSE_CACHE_SYMLINKS |
		FUSE_NO_OPENDIR_SUPPORT | FUSE_EXPLICIT_INVAL_DATA |
		FUSE_HANDLE_KILLPRIV_V2 | FUSE_SETXATTR_EXT | FUSE_INIT_EXT |
		FUSE_SECURITY_CTX | FUSE_CREATE_SUPP_GROUP |
		FUSE_HAS_EXPIRE_ONLY | FUSE_DIRECT_IO_ALLOW_MMAP |
		FUSE_NO_EXPORT_SUPPORT | FUSE_HAS_RESEND | FUSE_ALLOW_IDMAP |
		FUSE_REQUEST_TIMEOUT | FUSE_INVAL_INODE_ENTRY |
		FUSE_EXPIRE_INODE_ENTRY | FUSE_DATASET_DEV | FUSE_URING_REDUCED_Q |
		FUSE_SETATTR_WRITEBACK | FUSE_QUOTA_LEASE |
		FUSE_QUOTA_ENABLED | FUSE_GDS_SUPPORT | FUSE_APPEND_LOCK;
#ifdef CONFIG_FUSE_DAX
	if (fm->fc->dax)
		flags |= FUSE_MAP_ALIGNMENT;
	if (fuse_is_inode_dax_mode(fm->fc->dax_mode))
		flags |= FUSE_HAS_INODE_DAX;
#endif
	if (fm->fc->auto_submounts)
		flags |= FUSE_SUBMOUNTS;
	if (IS_ENABLED(CONFIG_FUSE_PASSTHROUGH))
		flags |= FUSE_PASSTHROUGH;

	/*
	 * This is just an information flag for fuse server. No need to check
	 * the reply - server is either sending IORING_OP_URING_CMD or not.
	 */
	if (fuse_uring_enabled())
		flags |= FUSE_OVER_IO_URING;

	ia->in.flags = flags;
	ia->in.flags2 = flags >> 32;

	ia->args.opcode = FUSE_INIT;
	ia->args.in_numargs = 1;
	ia->args.in_args[0].size = sizeof(ia->in);
	ia->args.in_args[0].value = &ia->in;
	ia->args.out_numargs = 1;
	/* Variable length argument used for backward compatibility
	   with interface version < 7.5.  Rest of init_out is zeroed
	   by do_get_request(), so a short reply is not a problem */
	ia->args.out_argvar = true;
	ia->args.out_args[0].size = sizeof(ia->out);
	ia->args.out_args[0].value = &ia->out;
	ia->args.force = true;
	ia->args.nocreds = true;

	return ia;
}

int fuse_send_init(struct fuse_mount *fm)
{
	struct fuse_init_args *ia = fuse_new_init(fm);
	int err;

	if (fm->fc->sync_init) {
		err = fuse_simple_request(fm, &ia->args);
		/* Ignore size of init reply */
		if (err > 0)
			err = 0;
	} else {
		ia->args.end = process_init_reply;
		err = fuse_simple_background(fm, &ia->args, GFP_KERNEL);
		if (!err)
			return 0;
	}
	process_init_reply(fm, &ia->args, err);
	if (fm->fc->conn_error)
		return -ENOTCONN;
	return 0;
}
EXPORT_SYMBOL_GPL(fuse_send_init);

void fuse_free_conn(struct fuse_conn *fc)
{
	WARN_ON(!list_empty(&fc->devices));
	kfree(fc);
}
EXPORT_SYMBOL_GPL(fuse_free_conn);

static int fuse_bdi_init(struct fuse_conn *fc, struct super_block *sb)
{
	int err;
	char *suffix = "";

	if (sb->s_bdev) {
		suffix = "-fuseblk";
		/*
		 * sb->s_bdi points to blkdev's bdi however we want to redirect
		 * it to our private bdi...
		 */
		bdi_put(sb->s_bdi);
		sb->s_bdi = &noop_backing_dev_info;
	}
	err = super_setup_bdi_name(sb, "%u:%u%s", MAJOR(fc->dev),
				   MINOR(fc->dev), suffix);
	if (err)
		return err;

	/* fuse does it's own writeback accounting */
	sb->s_bdi->capabilities &= ~BDI_CAP_WRITEBACK_ACCT;
	sb->s_bdi->capabilities &= ~BDI_CAP_STRICTLIMIT;

	/*
	 * For a single fuse filesystem use max 1% of dirty +
	 * writeback threshold.
	 *
	 * This gives about 1M of write buffer for memory maps on a
	 * machine with 1G and 10% dirty_ratio, which should be more
	 * than enough.
	 *
	 * Privileged users can raise it by writing to
	 *
	 *    /sys/class/bdi/<bdi>/max_ratio
	 */
	bdi_set_max_ratio(sb->s_bdi, 1);

	return 0;
}

struct fuse_dev *fuse_dev_alloc(void)
{
	struct fuse_dev *fud;
	struct list_head *pq;

	fud = kzalloc(sizeof(struct fuse_dev), GFP_KERNEL);
	if (!fud)
		return NULL;

	pq = kcalloc(FUSE_PQ_HASH_SIZE, sizeof(struct list_head), GFP_KERNEL);
	if (!pq) {
		kfree(fud);
		return NULL;
	}

	fud->pq.processing = pq;
	fuse_pqueue_init(&fud->pq);

	return fud;
}
EXPORT_SYMBOL_GPL(fuse_dev_alloc);

void fuse_dev_install(struct fuse_dev *fud, struct fuse_conn *fc)
{
	fud->fc = fuse_conn_get(fc);
	spin_lock(&fc->lock);
	list_add_tail(&fud->entry, &fc->devices);
	spin_unlock(&fc->lock);
}
EXPORT_SYMBOL_GPL(fuse_dev_install);

struct fuse_dev *fuse_dev_alloc_install(struct fuse_conn *fc)
{
	struct fuse_dev *fud;

	fud = fuse_dev_alloc();
	if (!fud)
		return NULL;

	fuse_dev_install(fud, fc);
	return fud;
}
EXPORT_SYMBOL_GPL(fuse_dev_alloc_install);

void fuse_dev_free(struct fuse_dev *fud)
{
	struct fuse_conn *fc = fud->fc;

	if (fc) {
		spin_lock(&fc->lock);
		list_del(&fud->entry);
		spin_unlock(&fc->lock);

		fuse_conn_put(fc);
	}
	kfree(fud->pq.processing);
	kfree(fud);
}
EXPORT_SYMBOL_GPL(fuse_dev_free);

static void fuse_fill_attr_from_inode(struct fuse_attr *attr,
				      const struct fuse_inode *fi)
{
	struct timespec64 atime = inode_get_atime(&fi->inode);
	struct timespec64 mtime = inode_get_mtime(&fi->inode);
	struct timespec64 ctime = inode_get_ctime(&fi->inode);

	*attr = (struct fuse_attr){
		.ino		= fi->inode.i_ino,
		.size		= fi->inode.i_size,
		.blocks		= fi->inode.i_blocks,
		.atime		= atime.tv_sec,
		.mtime		= mtime.tv_sec,
		.ctime		= ctime.tv_sec,
		.atimensec	= atime.tv_nsec,
		.mtimensec	= mtime.tv_nsec,
		.ctimensec	= ctime.tv_nsec,
		.mode		= fi->inode.i_mode,
		.nlink		= fi->inode.i_nlink,
		.uid		= __kuid_val(fi->inode.i_uid),
		.gid		= __kgid_val(fi->inode.i_gid),
		.rdev		= fi->inode.i_rdev,
		.blksize	= 1u << fi->inode.i_blkbits,
	};
}

static void fuse_sb_defaults(struct super_block *sb)
{
	sb->s_magic = REDFS_SUPER_MAGIC;
	sb->s_op = &fuse_super_operations;
	sb->s_xattr = fuse_xattr_handlers;
	sb->s_maxbytes = MAX_LFS_FILESIZE;
	sb->s_time_gran = 1;
	sb->s_export_op = &fuse_export_operations;
	sb->s_iflags |= SB_I_IMA_UNVERIFIABLE_SIGNATURE;
	sb->s_iflags |= SB_I_NOIDMAP;
	if (sb->s_user_ns != &init_user_ns)
		sb->s_iflags |= SB_I_UNTRUSTED_MOUNTER;
	sb->s_flags &= ~(SB_NOSEC | SB_I_VERSION);
}

static int fuse_fill_super_submount(struct super_block *sb,
				    struct fuse_inode *parent_fi)
{
	struct fuse_mount *fm = get_fuse_mount_super(sb);
	struct super_block *parent_sb = parent_fi->inode.i_sb;
	struct fuse_attr root_attr;
	struct inode *root;
	struct fuse_submount_lookup *sl;
	struct fuse_inode *fi;

	fuse_sb_defaults(sb);
	fm->sb = sb;

	WARN_ON(sb->s_bdi != &noop_backing_dev_info);
	sb->s_bdi = bdi_get(parent_sb->s_bdi);

	sb->s_xattr = parent_sb->s_xattr;
	sb->s_export_op = parent_sb->s_export_op;
	sb->s_time_gran = parent_sb->s_time_gran;
	sb->s_blocksize = parent_sb->s_blocksize;
	sb->s_blocksize_bits = parent_sb->s_blocksize_bits;
	sb->s_subtype = kstrdup(parent_sb->s_subtype, GFP_KERNEL);
	if (parent_sb->s_subtype && !sb->s_subtype)
		return -ENOMEM;

	fuse_fill_attr_from_inode(&root_attr, parent_fi);
	root = fuse_iget(sb, parent_fi->nodeid, 0, &root_attr, 0, 0,
			 fuse_get_evict_ctr(fm->fc));
	/*
	 * This inode is just a duplicate, so it is not looked up and
	 * its nlookup should not be incremented.  fuse_iget() does
	 * that, though, so undo it here.
	 */
	fi = get_fuse_inode(root);
	fi->nlookup--;

	set_default_d_op(sb, &fuse_dentry_operations);
	sb->s_root = d_make_root(root);
	if (!sb->s_root)
		return -ENOMEM;

	/*
	 * Grab the parent's submount_lookup pointer and take a
	 * reference on the shared nlookup from the parent.  This is to
	 * prevent the last forget for this nodeid from getting
	 * triggered until all users have finished with it.
	 */
	sl = parent_fi->submount_lookup;
	WARN_ON(!sl);
	if (sl) {
		refcount_inc(&sl->count);
		fi->submount_lookup = sl;
	}

	return 0;
}

/* Filesystem context private data holds the FUSE inode of the mount point */
static int fuse_get_tree_submount(struct fs_context *fsc)
{
	struct fuse_mount *fm;
	struct fuse_inode *mp_fi = fsc->fs_private;
	struct fuse_conn *fc = get_fuse_conn(&mp_fi->inode);
	struct super_block *sb;
	int err;

	fm = kzalloc(sizeof(struct fuse_mount), GFP_KERNEL);
	if (!fm)
		return -ENOMEM;

	fm->fc = fuse_conn_get(fc);
	fsc->s_fs_info = fm;
	sb = sget_fc(fsc, NULL, set_anon_super_fc);
	if (fsc->s_fs_info)
		fuse_mount_destroy(fm);
	if (IS_ERR(sb))
		return PTR_ERR(sb);

	/* Initialize superblock, making @mp_fi its root */
	err = fuse_fill_super_submount(sb, mp_fi);
	if (err) {
		deactivate_locked_super(sb);
		return err;
	}

	down_write(&fc->killsb);
	list_add_tail(&fm->fc_entry, &fc->mounts);
	up_write(&fc->killsb);

	sb->s_flags |= SB_ACTIVE;
	fsc->root = dget(sb->s_root);

	return 0;
}

static const struct fs_context_operations fuse_context_submount_ops = {
	.get_tree	= fuse_get_tree_submount,
};

int fuse_init_fs_context_submount(struct fs_context *fsc)
{
	fsc->ops = &fuse_context_submount_ops;
	return 0;
}
EXPORT_SYMBOL_GPL(fuse_init_fs_context_submount);

int fuse_fill_super_common(struct super_block *sb, struct fuse_fs_context *ctx)
{
	struct fuse_dev *fud = NULL;
	struct fuse_mount *fm = get_fuse_mount_super(sb);
	struct fuse_conn *fc = fm->fc;
	struct inode *root;
	struct dentry *root_dentry;
	int err;

	err = -EINVAL;
	if (sb->s_flags & SB_MANDLOCK)
		goto err;

	rcu_assign_pointer(fc->curr_bucket, fuse_sync_bucket_alloc());
	fuse_sb_defaults(sb);

	if (ctx->is_bdev) {
#ifdef CONFIG_BLOCK
		err = -EINVAL;
		if (!sb_set_blocksize(sb, ctx->blksize))
			goto err;
		/*
		 * This is a workaround until fuse hooks into iomap for reads.
		 * Use PAGE_SIZE for the blocksize else if the writeback cache
		 * is enabled, buffered writes go through iomap and a read may
		 * overwrite partially written data if blocksize < PAGE_SIZE
		 */
		fc->blkbits = sb->s_blocksize_bits;
		if (ctx->blksize != PAGE_SIZE &&
		    !sb_set_blocksize(sb, PAGE_SIZE))
			goto err;
#endif
	} else {
		sb->s_blocksize = PAGE_SIZE;
		sb->s_blocksize_bits = PAGE_SHIFT;
		fc->blkbits = sb->s_blocksize_bits;
	}

	sb->s_subtype = ctx->subtype;
	ctx->subtype = NULL;
	if (IS_ENABLED(CONFIG_FUSE_DAX)) {
		err = fuse_dax_conn_alloc(fc, ctx->dax_mode, ctx->dax_dev);
		if (err)
			goto err;
	}

	if (ctx->fudptr) {
		err = -ENOMEM;
		fud = fuse_dev_alloc_install(fc);
		if (!fud)
			goto err_free_dax;
	}

	fc->dev = sb->s_dev;
	fm->sb = sb;
	err = fuse_bdi_init(fc, sb);
	if (err)
		goto err_dev_free;

	/* Handle umasking inside the fuse code */
	if (sb->s_flags & SB_POSIXACL)
		fc->dont_mask = 1;
	sb->s_flags |= SB_POSIXACL;

	fc->default_permissions = ctx->default_permissions;
	fc->allow_other = ctx->allow_other;
	fc->user_id = ctx->user_id;
	fc->group_id = ctx->group_id;
	fc->legacy_opts_show = ctx->legacy_opts_show;
	fc->max_read = max_t(unsigned int, 4096, ctx->max_read);
	fc->destroy = ctx->destroy;
	fc->no_control = ctx->no_control;
	fc->no_force_umount = ctx->no_force_umount;

	err = -ENOMEM;
	root = fuse_get_root_inode(sb, ctx->rootmode);
	set_default_d_op(sb, &fuse_dentry_operations);
	root_dentry = d_make_root(root);
	if (!root_dentry)
		goto err_dev_free;

	mutex_lock(&fuse_mutex);
	err = -EINVAL;
	if (ctx->fudptr && *ctx->fudptr) {
		if (*ctx->fudptr == FUSE_DEV_SYNC_INIT)
			fc->sync_init = 1;
		else
			goto err_unlock;
	}

	err = fuse_ctl_add_conn(fc);
	if (err)
		goto err_unlock;

	list_add_tail(&fc->entry, &fuse_conn_list);
	sb->s_root = root_dentry;
	if (ctx->fudptr) {
		*ctx->fudptr = fud;
		wake_up_all(&fuse_dev_waitq);
	}
	mutex_unlock(&fuse_mutex);
	return 0;

 err_unlock:
	mutex_unlock(&fuse_mutex);
	dput(root_dentry);
 err_dev_free:
	if (fud)
		fuse_dev_free(fud);
 err_free_dax:
	if (IS_ENABLED(CONFIG_FUSE_DAX))
		fuse_dax_conn_free(fc);
 err:
	return err;
}
EXPORT_SYMBOL_GPL(fuse_fill_super_common);

static int fuse_fill_super(struct super_block *sb, struct fs_context *fsc)
{
	struct fuse_fs_context *ctx = fsc->fs_private;
	struct fuse_mount *fm;
	int err;

	if (!ctx->file || !ctx->rootmode_present ||
	    !ctx->user_id_present || !ctx->group_id_present)
		return -EINVAL;

	/*
	 * Require mount to happen from the same user namespace which
	 * opened /dev/fuse to prevent potential attacks.
	 */
	if ((ctx->file->f_op != &fuse_dev_operations) ||
	    (ctx->file->f_cred->user_ns != sb->s_user_ns))
		return -EINVAL;
	ctx->fudptr = &ctx->file->private_data;

	err = fuse_fill_super_common(sb, ctx);
	if (err)
		return err;
	/* file->private_data shall be visible on all CPUs after this */
	smp_mb();

	fm = get_fuse_mount_super(sb);

	return fuse_send_init(fm);
}

/*
 * This is the path where user supplied an already initialized fuse dev.  In
 * this case never create a new super if the old one is gone.
 */
static int fuse_set_no_super(struct super_block *sb, struct fs_context *fsc)
{
	return -ENOTCONN;
}

static int fuse_test_super(struct super_block *sb, struct fs_context *fsc)
{

	return fsc->sget_key == get_fuse_conn_super(sb);
}

static int fuse_get_tree(struct fs_context *fsc)
{
	struct fuse_fs_context *ctx = fsc->fs_private;
	struct fuse_dev *fud;
	struct fuse_conn *fc;
	struct fuse_mount *fm;
	struct super_block *sb;
	int err;

	fc = kmalloc(sizeof(*fc), GFP_KERNEL);
	if (!fc)
		return -ENOMEM;

	fm = kzalloc(sizeof(*fm), GFP_KERNEL);
	if (!fm) {
		kfree(fc);
		return -ENOMEM;
	}

	fuse_conn_init(fc, fm, fsc->user_ns, &fuse_dev_fiq_ops, NULL);
	fc->release = fuse_free_conn;

	fsc->s_fs_info = fm;

	if (ctx->fd_present)
		ctx->file = fget(ctx->fd);

	if (IS_ENABLED(CONFIG_BLOCK) && ctx->is_bdev) {
		err = get_tree_bdev(fsc, fuse_fill_super);
		goto out;
	}
	/*
	 * While block dev mount can be initialized with a dummy device fd
	 * (found by device name), normal fuse mounts can't
	 */
	err = -EINVAL;
	if (!ctx->file)
		goto out;

	/*
	 * Allow creating a fuse mount with an already initialized fuse
	 * connection
	 */
	fud = __fuse_get_dev(ctx->file);
	if (ctx->file->f_op == &fuse_dev_operations && fud) {
		fsc->sget_key = fud->fc;
		sb = sget_fc(fsc, fuse_test_super, fuse_set_no_super);
		err = PTR_ERR_OR_ZERO(sb);
		if (!IS_ERR(sb))
			fsc->root = dget(sb->s_root);
	} else {
		err = get_tree_nodev(fsc, fuse_fill_super);
	}
out:
	if (fsc->s_fs_info)
		fuse_mount_destroy(fm);
	if (ctx->file)
		fput(ctx->file);
	return err;
}

static const struct fs_context_operations fuse_context_ops = {
	.free		= fuse_free_fsc,
	.parse_param	= fuse_parse_param,
	.reconfigure	= fuse_reconfigure,
	.get_tree	= fuse_get_tree,
};

/*
 * Set up the filesystem mount context.
 */
static int fuse_init_fs_context(struct fs_context *fsc)
{
	struct fuse_fs_context *ctx;

	ctx = kzalloc(sizeof(struct fuse_fs_context), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	ctx->max_read = ~0;
	ctx->blksize = FUSE_DEFAULT_BLKSIZE;
	ctx->legacy_opts_show = true;

#ifdef CONFIG_BLOCK
	if (fsc->fs_type == &fuseblk_fs_type) {
		ctx->is_bdev = true;
		ctx->destroy = true;
	}
#endif

	fsc->fs_private = ctx;
	fsc->ops = &fuse_context_ops;
	return 0;
}

bool fuse_mount_remove(struct fuse_mount *fm)
{
	struct fuse_conn *fc = fm->fc;
	bool last = false;

	down_write(&fc->killsb);
	list_del_init(&fm->fc_entry);
	if (list_empty(&fc->mounts))
		last = true;
	up_write(&fc->killsb);

	return last;
}
EXPORT_SYMBOL_GPL(fuse_mount_remove);

void fuse_conn_destroy(struct fuse_mount *fm)
{
	struct fuse_conn *fc = fm->fc;

	fuse_flush_requests(fc, 30 * HZ);
	if (fc->destroy)
		fuse_send_destroy(fm);

	fuse_abort_conn(fc);
	fuse_wait_aborted(fc);
	/* before kill_*_super() evicts the inodes the lease work may hold */
	fuse_qlease_conn_shutdown(fc);

	if (!list_empty(&fc->entry)) {
		mutex_lock(&fuse_mutex);
		list_del(&fc->entry);
		fuse_ctl_remove_conn(fc);
		mutex_unlock(&fuse_mutex);
	}
}
EXPORT_SYMBOL_GPL(fuse_conn_destroy);

static void fuse_sb_destroy(struct super_block *sb)
{
	struct fuse_mount *fm = get_fuse_mount_super(sb);
	bool last;

	if (sb->s_root) {
		last = fuse_mount_remove(fm);
		if (last)
			fuse_conn_destroy(fm);
	}
}

void fuse_mount_destroy(struct fuse_mount *fm)
{
	fuse_conn_put(fm->fc);
	kfree_rcu(fm, rcu);
}
EXPORT_SYMBOL(fuse_mount_destroy);

static void fuse_kill_sb_anon(struct super_block *sb)
{
	fuse_sb_destroy(sb);
	kill_anon_super(sb);
	fuse_mount_destroy(get_fuse_mount_super(sb));
}

static struct file_system_type fuse_fs_type = {
	.owner		= THIS_MODULE,
	.name		= "fuse",
	.fs_flags	= FS_HAS_SUBTYPE | FS_USERNS_MOUNT | FS_ALLOW_IDMAP,
	.init_fs_context = fuse_init_fs_context,
	.parameters	= fuse_fs_parameters,
	.kill_sb	= fuse_kill_sb_anon,
};
MODULE_ALIAS_FS("fuse");

#ifdef CONFIG_BLOCK
static void fuse_kill_sb_blk(struct super_block *sb)
{
	fuse_sb_destroy(sb);
	kill_block_super(sb);
	fuse_mount_destroy(get_fuse_mount_super(sb));
}

static struct file_system_type fuseblk_fs_type = {
	.owner		= THIS_MODULE,
	.name		= "fuseblk",
	.init_fs_context = fuse_init_fs_context,
	.parameters	= fuse_fs_parameters,
	.kill_sb	= fuse_kill_sb_blk,
	.fs_flags	= FS_REQUIRES_DEV | FS_HAS_SUBTYPE | FS_ALLOW_IDMAP,
};
MODULE_ALIAS_FS("fuseblk");

static inline int register_fuseblk(void)
{
	return register_filesystem(&fuseblk_fs_type);
}

static inline void unregister_fuseblk(void)
{
	unregister_filesystem(&fuseblk_fs_type);
}
#else
static inline int register_fuseblk(void)
{
	return 0;
}

static inline void unregister_fuseblk(void)
{
}
#endif

static void fuse_inode_init_once(void *foo)
{
	struct inode *inode = foo;

	inode_init_once(inode);
}

static int __init fuse_fs_init(void)
{
	int err;

	fuse_inode_cachep = kmem_cache_create("fuse_inode",
			sizeof(struct fuse_inode), 0,
			SLAB_HWCACHE_ALIGN|SLAB_ACCOUNT|SLAB_RECLAIM_ACCOUNT,
			fuse_inode_init_once);
	err = -ENOMEM;
	if (!fuse_inode_cachep)
		goto out;

	err = register_fuseblk();
	if (err)
		goto out2;

	err = register_filesystem(&fuse_fs_type);
	if (err)
		goto out3;

	err = fuse_sysctl_register();
	if (err)
		goto out4;

	return 0;

 out4:
	unregister_filesystem(&fuse_fs_type);
 out3:
	unregister_fuseblk();
 out2:
	kmem_cache_destroy(fuse_inode_cachep);
 out:
	return err;
}

static void fuse_fs_cleanup(void)
{
	fuse_sysctl_unregister();
	unregister_filesystem(&fuse_fs_type);
	unregister_fuseblk();

	/*
	 * Make sure all delayed rcu free inodes are flushed before we
	 * destroy cache.
	 */
	rcu_barrier();
	kmem_cache_destroy(fuse_inode_cachep);
}

static struct kobject *fuse_kobj;

static int fuse_sysfs_init(void)
{
	int err;

	fuse_kobj = kobject_create_and_add("fuse", fs_kobj);
	if (!fuse_kobj) {
		err = -ENOMEM;
		goto out_err;
	}

	err = sysfs_create_mount_point(fuse_kobj, "connections");
	if (err)
		goto out_fuse_unregister;

	return 0;

 out_fuse_unregister:
	kobject_put(fuse_kobj);
 out_err:
	return err;
}

static void fuse_sysfs_cleanup(void)
{
	sysfs_remove_mount_point(fuse_kobj, "connections");
	kobject_put(fuse_kobj);
}

static int __init fuse_init(void)
{
	int res;

	pr_info("init (API version %i.%i)\n",
		FUSE_KERNEL_VERSION, FUSE_KERNEL_MINOR_VERSION);

	INIT_LIST_HEAD(&fuse_conn_list);
	res = fuse_fs_init();
	if (res)
		goto err;

	res = fuse_dev_init();
	if (res)
		goto err_fs_cleanup;

	res = fuse_sysfs_init();
	if (res)
		goto err_dev_cleanup;

	res = fuse_ctl_init();
	if (res)
		goto err_sysfs_cleanup;

	sanitize_global_limit(&max_user_bgreq);
	sanitize_global_limit(&max_user_congthresh);

	return 0;

 err_sysfs_cleanup:
	fuse_sysfs_cleanup();
 err_dev_cleanup:
	fuse_dev_cleanup();
 err_fs_cleanup:
	fuse_fs_cleanup();
 err:
	return res;
}

static void __exit fuse_exit(void)
{
	pr_debug("exit\n");

	fuse_ctl_cleanup();
	fuse_sysfs_cleanup();
	fuse_fs_cleanup();
	fuse_dev_cleanup();
}

module_init(fuse_init);
module_exit(fuse_exit);
