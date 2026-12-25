/*
  FUSE: Filesystem in Userspace
  Copyright (C) 2001-2008  Miklos Szeredi <miklos@szeredi.hu>

  This program can be distributed under the terms of the GNU GPL.
  See the file COPYING.
*/

#include "fuse_i.h"
#include "fuse_dlm_cache.h"
#include "fuse_trace.h"

#include <linux/pagemap.h>
#include <linux/file.h>
#include <linux/fs_context.h>
#include <linux/moduleparam.h>
#include <linux/sched.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/xattr.h>
#include <linux/iversion.h>
#include <linux/posix_acl.h>
#include <linux/security.h>
#include <linux/types.h>
#include <linux/kernel.h>

static bool __read_mostly allow_sys_admin_access;
module_param(allow_sys_admin_access, bool, 0644);
MODULE_PARM_DESC(allow_sys_admin_access,
		 "Allow users with CAP_SYS_ADMIN in initial userns to bypass allow_other access check");

static void fuse_attr_to_statx(struct fuse_attr *attr, struct fuse_statx *sx, uint32_t mask);

struct dentry_bucket {
	struct rb_root tree;
	spinlock_t lock;
};

#define FUSE_HASH_BITS	5
#define FUSE_HASH_SIZE	(1 << FUSE_HASH_BITS)
static struct dentry_bucket dentry_hash[FUSE_HASH_SIZE];
struct delayed_work dentry_tree_work;

/* Minimum invalidation work queue frequency */
#define FUSE_DENTRY_INVAL_FREQ_MIN 5

unsigned __read_mostly inval_wq;
static int inval_wq_set(const char *val, const struct kernel_param *kp)
{
	unsigned int num;
	unsigned int old = inval_wq;
	int ret;

	if (!val)
		return -EINVAL;

	ret = kstrtouint(val, 0, &num);
	if (ret)
		return ret;

	if ((num < FUSE_DENTRY_INVAL_FREQ_MIN) && (num != 0))
		return -EINVAL;

	/* This should prevent overflow in secs_to_jiffies() */
	if (num > USHRT_MAX)
		return -EINVAL;

	*((unsigned int *)kp->arg) = num;

	if (num && !old)
		schedule_delayed_work(&dentry_tree_work,
				      secs_to_jiffies(num));
	else if (!num && old)
		cancel_delayed_work_sync(&dentry_tree_work);

	return 0;
}
static const struct kernel_param_ops inval_wq_ops = {
	.set = inval_wq_set,
	.get = param_get_uint,
};
module_param_cb(inval_wq, &inval_wq_ops, &inval_wq, 0644);
__MODULE_PARM_TYPE(inval_wq, "uint");
MODULE_PARM_DESC(inval_wq,
		 "Dentries invalidation work queue period in secs (>= "
		 __stringify(FUSE_DENTRY_INVAL_FREQ_MIN) ").");

static inline struct dentry_bucket *get_dentry_bucket(struct dentry *dentry)
{
	int i = hash_ptr(dentry, FUSE_HASH_BITS);

	return &dentry_hash[i];
}

static void fuse_advise_use_readdirplus(struct inode *dir)
{
	struct fuse_inode *fi = get_fuse_inode(dir);

	set_bit(FUSE_I_ADVISE_RDPLUS, &fi->state);
}

struct fuse_dentry {
	u64 time;
	union {
		struct rcu_head rcu;
		struct rb_node node;
	};
	struct dentry *dentry;
};

static void __fuse_dentry_tree_del_node(struct fuse_dentry *fd,
					struct dentry_bucket *bucket)
{
	if (!RB_EMPTY_NODE(&fd->node)) {
		rb_erase(&fd->node, &bucket->tree);
		RB_CLEAR_NODE(&fd->node);
	}
}

static void fuse_dentry_tree_del_node(struct dentry *dentry)
{
	struct fuse_dentry *fd = dentry->d_fsdata;
	struct dentry_bucket *bucket = get_dentry_bucket(dentry);

	spin_lock(&bucket->lock);
	__fuse_dentry_tree_del_node(fd, bucket);
	spin_unlock(&bucket->lock);
}

static void fuse_dentry_tree_add_node(struct dentry *dentry)
{
	struct fuse_dentry *fd = dentry->d_fsdata;
	struct dentry_bucket *bucket;
	struct fuse_dentry *cur;
	struct rb_node **p, *parent = NULL;

	if (!inval_wq)
		return;

	bucket = get_dentry_bucket(dentry);

	spin_lock(&bucket->lock);

	__fuse_dentry_tree_del_node(fd, bucket);

	p = &bucket->tree.rb_node;
	while (*p) {
		parent = *p;
		cur = rb_entry(*p, struct fuse_dentry, node);
		if (fd->time < cur->time)
			p = &(*p)->rb_left;
		else
			p = &(*p)->rb_right;
	}
	rb_link_node(&fd->node, parent, p);
	rb_insert_color(&fd->node, &bucket->tree);
	spin_unlock(&bucket->lock);
}

/*
 * work queue which, when enabled, will periodically check for expired dentries
 * in the dentries tree.
 */
static void fuse_dentry_tree_work(struct work_struct *work)
{
	LIST_HEAD(dispose);
	struct fuse_dentry *fd;
	struct rb_node *node;
	int i;

	for (i = 0; i < FUSE_HASH_SIZE; i++) {
		spin_lock(&dentry_hash[i].lock);
		node = rb_first(&dentry_hash[i].tree);
		while (node) {
			fd = rb_entry(node, struct fuse_dentry, node);
			if (!time_before64(fd->time, get_jiffies_64()))
				break;

			rb_erase(&fd->node, &dentry_hash[i].tree);
			RB_CLEAR_NODE(&fd->node);
			spin_lock(&fd->dentry->d_lock);
			/* If dentry is still referenced, let next dput release it */
			fd->dentry->d_flags |= DCACHE_OP_DELETE;
			spin_unlock(&fd->dentry->d_lock);
			d_dispose_if_unused(fd->dentry, &dispose);
			if (need_resched()) {
				spin_unlock(&dentry_hash[i].lock);
				cond_resched();
				spin_lock(&dentry_hash[i].lock);
			}
			node = rb_first(&dentry_hash[i].tree);
		}
		spin_unlock(&dentry_hash[i].lock);
	}
	shrink_dentry_list(&dispose);

	if (inval_wq)
		schedule_delayed_work(&dentry_tree_work,
				      secs_to_jiffies(inval_wq));
}

void fuse_epoch_work(struct work_struct *work)
{
	struct fuse_conn *fc = container_of(work, struct fuse_conn,
					    epoch_work);
	struct fuse_mount *fm;
	struct inode *inode;

	down_read(&fc->killsb);

	inode = fuse_ilookup(fc, FUSE_ROOT_ID, &fm);
	if (inode) {
		iput(inode);
		/* Remove all possible active references to cached inodes */
		shrink_dcache_sb(fm->sb);
	} else
		pr_warn("Failed to get root inode");

	up_read(&fc->killsb);
}

void fuse_dentry_tree_init(void)
{
	int i;

	for (i = 0; i < FUSE_HASH_SIZE; i++) {
		spin_lock_init(&dentry_hash[i].lock);
		dentry_hash[i].tree = RB_ROOT;
	}
	INIT_DELAYED_WORK(&dentry_tree_work, fuse_dentry_tree_work);
}

void fuse_dentry_tree_cleanup(void)
{
	int i;

	inval_wq = 0;
	cancel_delayed_work_sync(&dentry_tree_work);

	for (i = 0; i < FUSE_HASH_SIZE; i++)
		WARN_ON_ONCE(!RB_EMPTY_ROOT(&dentry_hash[i].tree));
}

static inline void __fuse_dentry_settime(struct dentry *dentry, u64 time)
{
	((struct fuse_dentry *) dentry->d_fsdata)->time = time;
}

static inline u64 fuse_dentry_time(const struct dentry *entry)
{
	return ((struct fuse_dentry *) entry->d_fsdata)->time;
}

static void fuse_dentry_settime(struct dentry *dentry, u64 time)
{
	struct fuse_conn *fc = get_fuse_conn_super(dentry->d_sb);
	bool delete = !time && fc->delete_stale;
	/*
	 * Mess with DCACHE_OP_DELETE because dput() will be faster without it.
	 * Don't care about races, either way it's just an optimization
	 */
	if ((!delete && (dentry->d_flags & DCACHE_OP_DELETE)) ||
	    (delete && !(dentry->d_flags & DCACHE_OP_DELETE))) {
		spin_lock(&dentry->d_lock);
		if (!delete)
			dentry->d_flags &= ~DCACHE_OP_DELETE;
		else
			dentry->d_flags |= DCACHE_OP_DELETE;
		spin_unlock(&dentry->d_lock);
	}

	__fuse_dentry_settime(dentry, time);
	fuse_dentry_tree_add_node(dentry);
}

/*
 * FUSE caches dentries and attributes with separate timeout.  The
 * time in jiffies until the dentry/attributes are valid is stored in
 * dentry->d_fsdata and fuse_inode->i_time respectively.
 */

/*
 * Calculate the time in jiffies until a dentry/attributes are valid
 */
u64 fuse_time_to_jiffies(u64 sec, u32 nsec)
{
	if (sec || nsec) {
		struct timespec64 ts = {
			sec,
			min_t(u32, nsec, NSEC_PER_SEC - 1)
		};

		return get_jiffies_64() + timespec64_to_jiffies(&ts);
	} else
		return 0;
}

/*
 * Set dentry and possibly attribute timeouts from the lookup/mk*
 * replies
 */
void fuse_change_entry_timeout(struct dentry *entry, struct fuse_entry_out *o)
{
	fuse_dentry_settime(entry,
		fuse_time_to_jiffies(o->entry_valid, o->entry_valid_nsec));
}

void fuse_invalidate_attr_mask(struct inode *inode, u32 mask)
{
	set_mask_bits(&get_fuse_inode(inode)->inval_mask, 0, mask);
}

/*
 * Mark the attributes as stale, so that at the next call to
 * ->getattr() they will be fetched from userspace
 */
void fuse_invalidate_attr(struct inode *inode)
{
	fuse_invalidate_attr_mask(inode, STATX_BASIC_STATS);
}

static void fuse_dir_changed(struct inode *dir)
{
	fuse_invalidate_attr(dir);
	inode_maybe_inc_iversion(dir, false);
}

/*
 * Note in the parent directory that one of its entries was invalidated.
 *
 * This bumps the same change counter as fuse_dir_changed(), which doubles as a
 * generation for the parent's entry cache: fuse_dentry_revalidate() samples it
 * before sending its LOOKUP and refuses to re-arm the entry timeout if it moved
 * meanwhile.
 *
 * Only for invalidations coming from the server - a plain
 * fuse_invalidate_entry_cache() (a negative lookup, say) must not bump the
 * counter, or it would needlessly drop the readdir cache as well.
 */
void fuse_entry_invalidated(struct dentry *entry)
{
	/* d_lock keeps d_parent stable; a live child pins its parent inode */
	spin_lock(&entry->d_lock);
	inode_maybe_inc_iversion(d_inode(entry->d_parent), false);
	spin_unlock(&entry->d_lock);
}

/*
 * Mark the attributes as stale due to an atime change.  Avoid the invalidate if
 * atime is not used.
 */
void fuse_invalidate_atime(struct inode *inode)
{
	if (!IS_RDONLY(inode))
		fuse_invalidate_attr_mask(inode, STATX_ATIME);
}

/*
 * Just mark the entry as stale, so that a next attempt to look it up
 * will result in a new lookup call to userspace
 *
 * This is called when a dentry is about to become negative and the
 * timeout is unknown (unlink, rmdir, rename and in some cases
 * lookup)
 */
void fuse_invalidate_entry_cache(struct dentry *entry)
{
	fuse_dentry_settime(entry, 0);
}

/*
 * Same as fuse_invalidate_entry_cache(), but also try to remove the
 * dentry from the hash
 */
static void fuse_invalidate_entry(struct dentry *entry)
{
	d_invalidate(entry);
	fuse_invalidate_entry_cache(entry);
}

static void fuse_lookup_init(struct fuse_conn *fc, struct fuse_args *args,
			     u64 nodeid, const struct qstr *name,
			     struct fuse_entry_out *outarg)
{
	memset(outarg, 0, sizeof(struct fuse_entry_out));
	args->opcode = FUSE_LOOKUP;
	args->nodeid = nodeid;
	args->in_numargs = 3;
	fuse_set_zero_arg0(args);
	args->in_args[1].size = name->len;
	args->in_args[1].value = name->name;
	args->in_args[2].size = 1;
	args->in_args[2].value = "";
	args->out_numargs = 1;
	args->out_args[0].size = sizeof(struct fuse_entry_out);
	args->out_args[0].value = outarg;
}

/**
 * fuse_do_lookupx - Perform a FUSE_LOOKUPX operation
 *
 * @ext_out: extended output argument structure
 * @lookup_flags: lookup flags (e.g., FUSE_LOOKUPX_FOR_REVALIDATE)
 */
static int fuse_do_lookupx(struct fuse_mount *fm, u64 nodeid,
			    const struct qstr *name,
			    struct fuse_lookupx_out *ext_out,
			    uint32_t lookup_flags)
{
	struct fuse_conn *fc = fm->fc;
	FUSE_ARGS(args);
	struct fuse_lookupx_in inarg = { .lookup_flags = lookup_flags };
	int err;

	memset(ext_out, 0, sizeof(*ext_out));
	args.nodeid = nodeid;

	if (!fc->lookupx)
		goto fallback;

	args.opcode = FUSE_LOOKUPX;
	args.in_numargs = 4;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.in_args[1].size = 0;
	args.in_args[1].value = NULL;
	args.in_args[2].size = name->len;
	args.in_args[2].value = name->name;
	args.in_args[3].size = 1;
	args.in_args[3].value = "";
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(struct fuse_lookupx_out);
	args.out_args[0].value = ext_out;

	err = fuse_simple_request(fm, &args);
	if (err) {
		if (err == -ENOSYS) {
			fc->lookupx = 0;
			goto fallback;
		}
		return err;
	}

	return 0;

fallback:
	args.opcode = FUSE_LOOKUP;
	args.in_numargs = 3;
	fuse_set_zero_arg0(&args);
	args.in_args[1].size = name->len;
	args.in_args[1].value = name->name;
	args.in_args[2].size = 1;
	args.in_args[2].value = "";
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(struct fuse_entry_out);
	args.out_args[0].value = &ext_out->entry;

	err = fuse_simple_request(fm, &args);
	if (err)
		return err;

	ext_out->mask = STATX_BASIC_STATS;
	return 0;
}

/*
 * Check whether the dentry is still valid
 *
 * If the entry validity timeout has expired and the dentry is
 * positive, try to redo the lookup.  If the lookup results in a
 * different inode, then let the VFS invalidate the dentry and redo
 * the lookup once more.  If the lookup results in the same inode,
 * then refresh the attributes, timeouts and mark the dentry valid.
 */
static int fuse_dentry_revalidate(struct inode *dir, const struct qstr *name,
				  struct dentry *entry, unsigned int flags)
{
	struct inode *inode;
	struct fuse_mount *fm;
	struct fuse_conn *fc;
	struct fuse_inode *fi;
	int ret;

	fc = get_fuse_conn_super(dir->i_sb);
	if (entry->d_time < atomic_read(&fc->epoch))
		goto invalid;

	inode = d_inode_rcu(entry);
	if (inode && fuse_is_bad(inode))
		goto invalid;
	else if (time_before64(fuse_dentry_time(entry), get_jiffies_64()) ||
		 (flags & (LOOKUP_EXCL | LOOKUP_REVAL | LOOKUP_RENAME_TARGET))) {
		struct fuse_lookupx_out ext_out;
		struct fuse_statx sx;
		struct fuse_forget_link *forget;
		u64 attr_version, dir_version;
		uint32_t lookupx_flags = FUSE_LOOKUPX_FOR_REVALIDATE;

		/* For negative dentries, always do a fresh lookup */
		if (!inode)
			goto invalid;

		ret = -ECHILD;
		if (flags & LOOKUP_RCU)
			goto out;

		fm = get_fuse_mount(inode);

		forget = fuse_alloc_forget();
		ret = -ENOMEM;
		if (!forget)
			goto out;

		attr_version = fuse_get_attr_version(fm->fc);
		if (S_ISDIR(inode->i_mode))
			lookupx_flags |= FUSE_LOOKUPX_TARGET_WAS_DIR;

		/*
		 * Unlike ->lookup() and the create paths, revalidate runs
		 * without the parent's i_rwsem, so it does not exclude
		 * fuse_reverse_inval_entry().  An invalidation for this name
		 * can therefore land while the LOOKUP is in flight, and
		 * re-arming the entry timeout from the reply below would
		 * silently undo it - permanently so for FUSE_EXPIRE_ONLY and
		 * for fuse_prune_aliases(), which leave the dentry hashed.
		 *
		 * Sample the parent's entry-cache generation here and compare
		 * it once the reply is in.
		 */
		dir_version = inode_query_iversion(dir);
		ret = fuse_do_lookupx(fm, get_node_id(dir),
				      name, &ext_out,
				      lookupx_flags);
		/* Zero nodeid is same as -ENOENT */
		if (!ret && !ext_out.entry.nodeid)
			ret = -ENOENT;
		if (!ret) {
			fi = get_fuse_inode(inode);
			if (ext_out.entry.nodeid != get_node_id(inode) ||
			    (bool) IS_AUTOMOUNT(inode) != (bool) (ext_out.entry.attr.flags & FUSE_ATTR_SUBMOUNT)) {
				fuse_queue_forget(fm->fc, forget,
						  ext_out.entry.nodeid, 1);
				goto invalid;
			}
			spin_lock(&fi->lock);
			fi->nlookup++;
			spin_unlock(&fi->lock);
		}
		kfree(forget);
		if (ret == -ENOMEM || ret == -EINTR)
			goto out;
		if (ret || fuse_invalid_attr(&ext_out.entry.attr) ||
		    fuse_stale_inode(inode, ext_out.entry.generation, &ext_out.entry.attr))
			goto invalid;

		forget_all_cached_acls(inode);
		fuse_attr_to_statx(&ext_out.entry.attr, &sx, ext_out.mask);
		fuse_change_attributes(inode, &ext_out.entry.attr, &sx,
				       ATTR_TIMEOUT(&ext_out.entry),
				       attr_version);

		if (inode_peek_iversion(dir) == dir_version)
			fuse_change_entry_timeout(entry, &ext_out.entry);
	} else if (inode) {
		fi = get_fuse_inode(inode);
		if (flags & LOOKUP_RCU) {
			if (test_bit(FUSE_I_INIT_RDPLUS, &fi->state))
				return -ECHILD;
		} else if (test_and_clear_bit(FUSE_I_INIT_RDPLUS, &fi->state)) {
			fuse_advise_use_readdirplus(dir);
		}
	}
	ret = 1;
out:
	return ret;

invalid:
	ret = 0;
	goto out;
}

static int fuse_dentry_init(struct dentry *dentry)
{
	struct fuse_dentry *fd;

	fd = kzalloc_obj(struct fuse_dentry,
			 GFP_KERNEL_ACCOUNT | __GFP_RECLAIMABLE);
	if (!fd)
		return -ENOMEM;

	fd->dentry = dentry;
	RB_CLEAR_NODE(&fd->node);
	dentry->d_fsdata = fd;

	return 0;
}

static void fuse_dentry_release(struct dentry *dentry)
{
	struct fuse_dentry *fd = dentry->d_fsdata;

	if (!RB_EMPTY_NODE(&fd->node))
		fuse_dentry_tree_del_node(dentry);
	kfree_rcu(fd, rcu);
}

static int fuse_dentry_delete(const struct dentry *dentry)
{
	return time_before64(fuse_dentry_time(dentry), get_jiffies_64());
}

/*
 * Create a fuse_mount object with a new superblock (with path->dentry
 * as the root), and return that mount so it can be auto-mounted on
 * @path.
 */
static struct vfsmount *fuse_dentry_automount(struct path *path)
{
	struct fs_context *fsc;
	struct vfsmount *mnt;
	struct fuse_inode *mp_fi = get_fuse_inode(d_inode(path->dentry));

	fsc = fs_context_for_submount(path->mnt->mnt_sb->s_type, path->dentry);
	if (IS_ERR(fsc))
		return ERR_CAST(fsc);

	/* Pass the FUSE inode of the mount for fuse_get_tree_submount() */
	fsc->fs_private = mp_fi;

	/* Create the submount */
	mnt = fc_mount(fsc);
	put_fs_context(fsc);
	return mnt;
}

const struct dentry_operations fuse_dentry_operations = {
	.d_revalidate	= fuse_dentry_revalidate,
	.d_delete	= fuse_dentry_delete,
	.d_init		= fuse_dentry_init,
	.d_release	= fuse_dentry_release,
	.d_automount	= fuse_dentry_automount,
};

int fuse_valid_type(int m)
{
	return S_ISREG(m) || S_ISDIR(m) || S_ISLNK(m) || S_ISCHR(m) ||
		S_ISBLK(m) || S_ISFIFO(m) || S_ISSOCK(m);
}

static bool fuse_valid_size(u64 size)
{
	return size <= LLONG_MAX;
}

bool fuse_invalid_attr(struct fuse_attr *attr)
{
	return !fuse_valid_type(attr->mode) || !fuse_valid_size(attr->size);
}

int fuse_lookup_name(struct super_block *sb, u64 nodeid, const struct qstr *name,
		     struct fuse_entry_out *outarg, struct inode **inode)
{
	struct fuse_mount *fm = get_fuse_mount_super(sb);
	FUSE_ARGS(args);
	struct fuse_forget_link *forget;
	u64 attr_version, evict_ctr;
	int err;

	*inode = NULL;
	err = -ENAMETOOLONG;
	if (name->len > fm->fc->name_max)
		goto out;


	forget = fuse_alloc_forget();
	err = -ENOMEM;
	if (!forget)
		goto out;

	attr_version = fuse_get_attr_version(fm->fc);
	evict_ctr = fuse_get_evict_ctr(fm->fc);

	fuse_lookup_init(fm->fc, &args, nodeid, name, outarg);
	err = fuse_simple_request(fm, &args);
	/* Zero nodeid is same as -ENOENT, but with valid timeout */
	if (err || !outarg->nodeid)
		goto out_put_forget;

	err = -EIO;
	if (fuse_invalid_attr(&outarg->attr))
		goto out_put_forget;
	if (outarg->nodeid == FUSE_ROOT_ID && outarg->generation != 0) {
		pr_warn_once("root generation should be zero\n");
		outarg->generation = 0;
	}

	*inode = fuse_iget(sb, outarg->nodeid, outarg->generation,
			   &outarg->attr, ATTR_TIMEOUT(outarg),
			   attr_version, evict_ctr);
	err = -ENOMEM;
	if (!*inode) {
		fuse_queue_forget(fm->fc, forget, outarg->nodeid, 1);
		goto out;
	}
	err = 0;

 out_put_forget:
	kfree(forget);
 out:
	return err;
}

static struct dentry *fuse_lookup(struct inode *dir, struct dentry *entry,
				  unsigned int flags)
{
	struct fuse_entry_out outarg;
	struct fuse_conn *fc;
	struct inode *inode;
	struct dentry *newent;
	int err, epoch;
	bool outarg_valid = true;
	bool locked;

	if (fuse_is_bad(dir))
		return ERR_PTR(-EIO);

	fc = get_fuse_conn_super(dir->i_sb);
	epoch = atomic_read(&fc->epoch);

	locked = fuse_lock_inode(dir);
	err = fuse_lookup_name(dir->i_sb, get_node_id(dir), &entry->d_name,
			       &outarg, &inode);
	fuse_unlock_inode(dir, locked);
	if (err == -ENOENT) {
		outarg_valid = false;
		err = 0;
	}
	if (err)
		goto out_err;

	err = -EIO;
	if (inode && get_node_id(inode) == FUSE_ROOT_ID)
		goto out_iput;

	newent = d_splice_alias(inode, entry);
	err = PTR_ERR(newent);
	if (IS_ERR(newent))
		goto out_err;

	entry = newent ? newent : entry;
	entry->d_time = epoch;
	if (outarg_valid)
		fuse_change_entry_timeout(entry, &outarg);
	else
		fuse_invalidate_entry_cache(entry);

	if (inode)
		fuse_advise_use_readdirplus(dir);
	return newent;

 out_iput:
	iput(inode);
 out_err:
	return ERR_PTR(err);
}

static int get_security_context(struct dentry *entry, umode_t mode,
				struct fuse_in_arg *ext)
{
	struct fuse_secctx *fctx;
	struct fuse_secctx_header *header;
	struct lsm_context lsmctx = { };
	void *ptr;
	u32 total_len = sizeof(*header);
	int err, nr_ctx = 0;
	const char *name = NULL;
	size_t namesize;

	err = security_dentry_init_security(entry, mode, &entry->d_name,
					    &name, &lsmctx);

	/* If no LSM is supporting this security hook ignore error */
	if (err && err != -EOPNOTSUPP)
		goto out_err;

	if (lsmctx.len) {
		nr_ctx = 1;
		namesize = strlen(name) + 1;
		err = -EIO;
		if (WARN_ON(namesize > XATTR_NAME_MAX + 1 ||
		    lsmctx.len > S32_MAX))
			goto out_err;
		total_len += FUSE_REC_ALIGN(sizeof(*fctx) + namesize +
					    lsmctx.len);
	}

	err = -ENOMEM;
	header = ptr = kzalloc(total_len, GFP_KERNEL);
	if (!ptr)
		goto out_err;

	header->nr_secctx = nr_ctx;
	header->size = total_len;
	ptr += sizeof(*header);
	if (nr_ctx) {
		fctx = ptr;
		fctx->size = lsmctx.len;
		ptr += sizeof(*fctx);

		strscpy(ptr, name, namesize);
		ptr += namesize;

		memcpy(ptr, lsmctx.context, lsmctx.len);
	}
	ext->size = total_len;
	ext->value = header;
	err = 0;
out_err:
	if (nr_ctx)
		security_release_secctx(&lsmctx);
	return err;
}

static void *extend_arg(struct fuse_in_arg *buf, u32 bytes)
{
	void *p;
	u32 newlen = buf->size + bytes;

	p = krealloc(buf->value, newlen, GFP_KERNEL);
	if (!p) {
		kfree(buf->value);
		buf->size = 0;
		buf->value = NULL;
		return NULL;
	}

	memset(p + buf->size, 0, bytes);
	buf->value = p;
	buf->size = newlen;

	return p + newlen - bytes;
}

static u32 fuse_ext_size(size_t size)
{
	return FUSE_REC_ALIGN(sizeof(struct fuse_ext_header) + size);
}

/*
 * This adds just a single supplementary group that matches the parent's group.
 */
static int get_create_supp_group(struct mnt_idmap *idmap,
				 struct inode *dir,
				 struct fuse_in_arg *ext)
{
	struct fuse_conn *fc = get_fuse_conn(dir);
	struct fuse_ext_header *xh;
	struct fuse_supp_groups *sg;
	kgid_t kgid = dir->i_gid;
	vfsgid_t vfsgid = make_vfsgid(idmap, fc->user_ns, kgid);
	gid_t parent_gid = from_kgid(fc->user_ns, kgid);

	u32 sg_len = fuse_ext_size(sizeof(*sg) + sizeof(sg->groups[0]));

	if (parent_gid == (gid_t) -1 || vfsgid_eq_kgid(vfsgid, current_fsgid()) ||
	    !vfsgid_in_group_p(vfsgid))
		return 0;

	xh = extend_arg(ext, sg_len);
	if (!xh)
		return -ENOMEM;

	xh->size = sg_len;
	xh->type = FUSE_EXT_GROUPS;

	sg = (struct fuse_supp_groups *) &xh[1];
	sg->nr_groups = 1;
	sg->groups[0] = parent_gid;

	return 0;
}

static int get_create_ext(struct mnt_idmap *idmap,
			  struct fuse_args *args,
			  struct inode *dir, struct dentry *dentry,
			  umode_t mode)
{
	struct fuse_conn *fc = get_fuse_conn_super(dentry->d_sb);
	struct fuse_in_arg ext = { .size = 0, .value = NULL };
	int err = 0;

	if (fc->init_security)
		err = get_security_context(dentry, mode, &ext);
	if (!err && fc->create_supp_group)
		err = get_create_supp_group(idmap, dir, &ext);

	if (!err && ext.size) {
		WARN_ON(args->in_numargs >= ARRAY_SIZE(args->in_args));
		args->is_ext = true;
		args->ext_idx = args->in_numargs++;
		args->in_args[args->ext_idx] = ext;
	} else {
		kfree(ext.value);
	}

	return err;
}

static void free_ext_value(struct fuse_args *args)
{
	if (args->is_ext)
		kfree(args->in_args[args->ext_idx].value);
}

/*
 * Atomic create+open operation
 *
 * If the filesystem doesn't support this, then fall back to separate
 * 'mknod' + 'open' requests.
 */
static int fuse_create_open(struct mnt_idmap *idmap, struct inode *dir,
			    struct dentry *entry, struct file *file,
			    unsigned int flags, umode_t mode, u32 opcode)
{
	struct inode *inode;
	struct fuse_mount *fm = get_fuse_mount(dir);
	FUSE_ARGS(args);
	struct fuse_forget_link *forget;
	struct fuse_create_in inarg;
	struct fuse_open_out *outopenp;
	struct fuse_entry_out outentry;
	struct fuse_inode *fi;
	struct fuse_file *ff;
	int epoch, err;
	u64 evict_ctr;
	bool trunc = flags & O_TRUNC;

	/* Userspace expects S_IFREG in create mode */
	BUG_ON((mode & S_IFMT) != S_IFREG);

	epoch = atomic_read(&fm->fc->epoch);
	forget = fuse_alloc_forget();
	err = -ENOMEM;
	if (!forget)
		goto out_err;

	err = -ENOMEM;
	ff = fuse_file_alloc(fm, true);
	if (!ff)
		goto out_put_forget_req;

	if (!fm->fc->dont_mask)
		mode &= ~current_umask();

	flags &= ~O_NOCTTY;
	memset(&inarg, 0, sizeof(inarg));
	memset(&outentry, 0, sizeof(outentry));
	inarg.flags = flags;
	inarg.mode = mode;
	inarg.umask = current_umask();

	if (fm->fc->handle_killpriv_v2 && trunc &&
	    !(flags & O_EXCL) && !capable(CAP_FSETID)) {
		inarg.open_flags |= FUSE_OPEN_KILL_SUIDGID;
	}

	args.opcode = opcode;
	args.nodeid = get_node_id(dir);
	args.in_numargs = 2;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.in_args[1].size = entry->d_name.len + 1;
	args.in_args[1].value = entry->d_name.name;
	args.out_numargs = 2;
	args.out_args[0].size = sizeof(outentry);
	args.out_args[0].value = &outentry;
	/* Store outarg for fuse_finish_open() */
	outopenp = &ff->args->open_outarg;
	args.out_args[1].size = sizeof(*outopenp);
	args.out_args[1].value = outopenp;

	err = get_create_ext(idmap, &args, dir, entry, mode);
	if (err)
		goto out_free_ff;

	evict_ctr = fuse_get_evict_ctr(fm->fc);

	err = fuse_simple_idmap_request(idmap, fm, &args);
	free_ext_value(&args);
	if (err)
		goto out_free_ff;

	err = -EIO;
	if (!S_ISREG(outentry.attr.mode) || invalid_nodeid(outentry.nodeid) ||
	    fuse_invalid_attr(&outentry.attr))
		goto out_free_ff;

	ff->fh = outopenp->fh;
	ff->nodeid = outentry.nodeid;
	ff->open_flags = outopenp->open_flags;
	inode = fuse_iget(dir->i_sb, outentry.nodeid, outentry.generation,
			  &outentry.attr, ATTR_TIMEOUT(&outentry), 0, evict_ctr);
	if (!inode) {
		flags &= ~(O_CREAT | O_EXCL | O_TRUNC);
		fuse_sync_release(NULL, ff, flags);
		fuse_queue_forget(fm->fc, forget, outentry.nodeid, 1);
		err = -ENOMEM;
		goto out_err;
	}
	kfree(forget);
	d_instantiate(entry, inode);
	entry->d_time = epoch;
	fuse_change_entry_timeout(entry, &outentry);
	fuse_dir_changed(dir);
	err = generic_file_open(inode, file);
	if (!err) {
		file->private_data = ff;
		err = finish_open(file, entry, fuse_finish_open);
	}
	if (err) {
		fi = get_fuse_inode(inode);
		fuse_sync_release(fi, ff, flags);
	} else {
		if (fm->fc->atomic_o_trunc && trunc)
			truncate_pagecache(inode, 0);
		else if (!(ff->open_flags & FOPEN_KEEP_CACHE))
			invalidate_inode_pages2(inode->i_mapping);
	}
	return err;

out_free_ff:
	fuse_file_free(ff);
out_put_forget_req:
	kfree(forget);
out_err:
	return err;
}

static int fuse_mknod(struct mnt_idmap *, struct inode *, struct dentry *,
		      umode_t, dev_t);
static int fuse_atomic_open(struct inode *dir, struct dentry *entry,
			    struct file *file, unsigned flags,
			    umode_t mode)
{
	int err;
	struct mnt_idmap *idmap = file_mnt_idmap(file);
	struct fuse_conn *fc = get_fuse_conn(dir);

	if (fuse_is_bad(dir))
		return -EIO;

	if (d_in_lookup(entry)) {
		struct dentry *res = fuse_lookup(dir, entry, 0);
		if (res || d_really_is_positive(entry))
			return finish_no_open(file, res);
	}

	if (!(flags & O_CREAT))
		return finish_no_open(file, NULL);

	/* Only creates */
	file->f_mode |= FMODE_CREATED;

	if (fc->no_create)
		goto mknod;

	err = fuse_create_open(idmap, dir, entry, file, flags, mode, FUSE_CREATE);
	if (err == -ENOSYS) {
		fc->no_create = 1;
		goto mknod;
	} else if (err == -EEXIST)
		fuse_invalidate_entry(entry);
	return err;

mknod:
	err = fuse_mknod(idmap, dir, entry, mode, 0);
	if (err)
		return err;
	return finish_no_open(file, NULL);
}

/*
 * Code shared between mknod, mkdir, symlink and link
 */
static struct dentry *create_new_entry(struct mnt_idmap *idmap, struct fuse_mount *fm,
				       struct fuse_args *args, struct inode *dir,
				       struct dentry *entry, umode_t mode)
{
	struct fuse_entry_out outarg;
	struct inode *inode;
	struct dentry *d;
	struct fuse_forget_link *forget;
	int epoch, err;
	u64 evict_ctr;

	if (fuse_is_bad(dir))
		return ERR_PTR(-EIO);

	epoch = atomic_read(&fm->fc->epoch);

	forget = fuse_alloc_forget();
	if (!forget)
		return ERR_PTR(-ENOMEM);

	memset(&outarg, 0, sizeof(outarg));
	args->nodeid = get_node_id(dir);
	args->out_numargs = 1;
	args->out_args[0].size = sizeof(outarg);
	args->out_args[0].value = &outarg;

	if (args->opcode != FUSE_LINK) {
		err = get_create_ext(idmap, args, dir, entry, mode);
		if (err)
			goto out_put_forget_req;
	}

	evict_ctr = fuse_get_evict_ctr(fm->fc);

	err = fuse_simple_idmap_request(idmap, fm, args);
	free_ext_value(args);
	if (err)
		goto out_put_forget_req;

	err = -EIO;
	if (invalid_nodeid(outarg.nodeid) || fuse_invalid_attr(&outarg.attr))
		goto out_put_forget_req;

	if ((outarg.attr.mode ^ mode) & S_IFMT)
		goto out_put_forget_req;

	inode = fuse_iget(dir->i_sb, outarg.nodeid, outarg.generation,
			  &outarg.attr, ATTR_TIMEOUT(&outarg), 0, evict_ctr);
	if (!inode) {
		fuse_queue_forget(fm->fc, forget, outarg.nodeid, 1);
		return ERR_PTR(-ENOMEM);
	}
	kfree(forget);

	d_drop(entry);
	d = d_splice_alias(inode, entry);
	if (IS_ERR(d))
		return d;

	if (d) {
		d->d_time = epoch;
		fuse_change_entry_timeout(d, &outarg);
	} else {
		entry->d_time = epoch;
		fuse_change_entry_timeout(entry, &outarg);
	}
	fuse_dir_changed(dir);
	return d;

 out_put_forget_req:
	if (err == -EEXIST)
		fuse_invalidate_entry(entry);
	kfree(forget);
	return ERR_PTR(err);
}

static int create_new_nondir(struct mnt_idmap *idmap, struct fuse_mount *fm,
			     struct fuse_args *args, struct inode *dir,
			     struct dentry *entry, umode_t mode)
{
	/*
	 * Note that when creating anything other than a directory we
	 * can be sure create_new_entry() will NOT return an alternate
	 * dentry as d_splice_alias() only returns an alternate dentry
	 * for directories.  So we don't need to check for that case
	 * when passing back the result.
	 */
	WARN_ON_ONCE(S_ISDIR(mode));

	return PTR_ERR(create_new_entry(idmap, fm, args, dir, entry, mode));
}

static int fuse_mknod(struct mnt_idmap *idmap, struct inode *dir,
		      struct dentry *entry, umode_t mode, dev_t rdev)
{
	struct fuse_mknod_in inarg;
	struct fuse_mount *fm = get_fuse_mount(dir);
	FUSE_ARGS(args);

	if (!fm->fc->dont_mask)
		mode &= ~current_umask();

	memset(&inarg, 0, sizeof(inarg));
	inarg.mode = mode;
	inarg.rdev = new_encode_dev(rdev);
	inarg.umask = current_umask();
	args.opcode = FUSE_MKNOD;
	args.in_numargs = 2;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.in_args[1].size = entry->d_name.len + 1;
	args.in_args[1].value = entry->d_name.name;
	return create_new_nondir(idmap, fm, &args, dir, entry, mode);
}

static int fuse_create(struct mnt_idmap *idmap, struct inode *dir,
		       struct dentry *entry, umode_t mode, bool excl)
{
	return fuse_mknod(idmap, dir, entry, mode, 0);
}

static int fuse_tmpfile(struct mnt_idmap *idmap, struct inode *dir,
			struct file *file, umode_t mode)
{
	struct fuse_conn *fc = get_fuse_conn(dir);
	int err;

	if (fc->no_tmpfile)
		return -EOPNOTSUPP;

	err = fuse_create_open(idmap, dir, file->f_path.dentry, file,
			       file->f_flags, mode, FUSE_TMPFILE);
	if (err == -ENOSYS) {
		fc->no_tmpfile = 1;
		err = -EOPNOTSUPP;
	}
	return err;
}

static struct dentry *fuse_mkdir(struct mnt_idmap *idmap, struct inode *dir,
				 struct dentry *entry, umode_t mode)
{
	struct fuse_mkdir_in inarg;
	struct fuse_mount *fm = get_fuse_mount(dir);
	FUSE_ARGS(args);

	if (!fm->fc->dont_mask)
		mode &= ~current_umask();

	memset(&inarg, 0, sizeof(inarg));
	inarg.mode = mode;
	inarg.umask = current_umask();
	args.opcode = FUSE_MKDIR;
	args.in_numargs = 2;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.in_args[1].size = entry->d_name.len + 1;
	args.in_args[1].value = entry->d_name.name;
	return create_new_entry(idmap, fm, &args, dir, entry, S_IFDIR);
}

static int fuse_symlink(struct mnt_idmap *idmap, struct inode *dir,
			struct dentry *entry, const char *link)
{
	struct fuse_mount *fm = get_fuse_mount(dir);
	unsigned len = strlen(link) + 1;
	FUSE_ARGS(args);

	args.opcode = FUSE_SYMLINK;
	args.in_numargs = 3;
	fuse_set_zero_arg0(&args);
	args.in_args[1].size = entry->d_name.len + 1;
	args.in_args[1].value = entry->d_name.name;
	args.in_args[2].size = len;
	args.in_args[2].value = link;
	return create_new_nondir(idmap, fm, &args, dir, entry, S_IFLNK);
}

void fuse_update_ctime(struct inode *inode)
{
	fuse_invalidate_attr_mask(inode, STATX_CTIME);
}

static void fuse_entry_unlinked(struct dentry *entry)
{
	struct inode *inode = d_inode(entry);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);

	spin_lock(&fi->lock);
	fi->attr_version = atomic64_inc_return(&fc->attr_version);
	/*
	 * If i_nlink == 0 then unlink doesn't make sense, yet this can
	 * happen if userspace filesystem is careless.  It would be
	 * difficult to enforce correct nlink usage so just ignore this
	 * condition here
	 */
	if (S_ISDIR(inode->i_mode))
		clear_nlink(inode);
	else if (inode->i_nlink > 0)
		drop_nlink(inode);
	spin_unlock(&fi->lock);
	fuse_invalidate_entry_cache(entry);
	fuse_update_ctime(inode);
}

static int fuse_unlink(struct inode *dir, struct dentry *entry)
{
	int err;
	struct fuse_mount *fm = get_fuse_mount(dir);
	FUSE_ARGS(args);

	if (fuse_is_bad(dir))
		return -EIO;

	args.opcode = FUSE_UNLINK;
	args.nodeid = get_node_id(dir);
	args.in_numargs = 2;
	fuse_set_zero_arg0(&args);
	args.in_args[1].size = entry->d_name.len + 1;
	args.in_args[1].value = entry->d_name.name;
	err = fuse_simple_request(fm, &args);
	if (!err) {
		fuse_dir_changed(dir);
		fuse_entry_unlinked(entry);
	} else if (err == -EINTR || err == -ENOENT)
		fuse_invalidate_entry(entry);
	return err;
}

static int fuse_rmdir(struct inode *dir, struct dentry *entry)
{
	int err;
	struct fuse_mount *fm = get_fuse_mount(dir);
	FUSE_ARGS(args);

	if (fuse_is_bad(dir))
		return -EIO;

	args.opcode = FUSE_RMDIR;
	args.nodeid = get_node_id(dir);
	args.in_numargs = 2;
	fuse_set_zero_arg0(&args);
	args.in_args[1].size = entry->d_name.len + 1;
	args.in_args[1].value = entry->d_name.name;
	err = fuse_simple_request(fm, &args);
	if (!err) {
		fuse_dir_changed(dir);
		fuse_entry_unlinked(entry);
	} else if (err == -EINTR || err == -ENOENT)
		fuse_invalidate_entry(entry);
	return err;
}

static int fuse_rename_common(struct mnt_idmap *idmap, struct inode *olddir, struct dentry *oldent,
			      struct inode *newdir, struct dentry *newent,
			      unsigned int flags, int opcode, size_t argsize)
{
	int err;
	struct fuse_rename2_in inarg;
	struct fuse_mount *fm = get_fuse_mount(olddir);
	FUSE_ARGS(args);

	memset(&inarg, 0, argsize);
	inarg.newdir = get_node_id(newdir);
	inarg.flags = flags;
	args.opcode = opcode;
	args.nodeid = get_node_id(olddir);
	args.in_numargs = 3;
	args.in_args[0].size = argsize;
	args.in_args[0].value = &inarg;
	args.in_args[1].size = oldent->d_name.len + 1;
	args.in_args[1].value = oldent->d_name.name;
	args.in_args[2].size = newent->d_name.len + 1;
	args.in_args[2].value = newent->d_name.name;
	err = fuse_simple_idmap_request(idmap, fm, &args);
	if (!err) {
		/* ctime changes */
		fuse_update_ctime(d_inode(oldent));

		if (flags & RENAME_EXCHANGE)
			fuse_update_ctime(d_inode(newent));

		fuse_dir_changed(olddir);
		if (olddir != newdir)
			fuse_dir_changed(newdir);

		/* newent will end up negative */
		if (!(flags & RENAME_EXCHANGE) && d_really_is_positive(newent))
			fuse_entry_unlinked(newent);
	} else if (err == -EINTR || err == -ENOENT) {
		/* If request was interrupted, DEITY only knows if the
		   rename actually took place.  If the invalidation
		   fails (e.g. some process has CWD under the renamed
		   directory), then there can be inconsistency between
		   the dcache and the real filesystem.  Tough luck. */
		fuse_invalidate_entry(oldent);
		if (d_really_is_positive(newent))
			fuse_invalidate_entry(newent);
	}

	return err;
}

static int fuse_rename2(struct mnt_idmap *idmap, struct inode *olddir,
			struct dentry *oldent, struct inode *newdir,
			struct dentry *newent, unsigned int flags)
{
	struct fuse_conn *fc = get_fuse_conn(olddir);
	int err;

	if (fuse_is_bad(olddir))
		return -EIO;

	if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT))
		return -EINVAL;

	if (flags) {
		if (fc->no_rename2 || fc->minor < 23)
			return -EINVAL;

		err = fuse_rename_common((flags & RENAME_WHITEOUT) ? idmap : &invalid_mnt_idmap,
					 olddir, oldent, newdir, newent, flags,
					 FUSE_RENAME2,
					 sizeof(struct fuse_rename2_in));
		if (err == -ENOSYS) {
			fc->no_rename2 = 1;
			err = -EINVAL;
		}
	} else {
		err = fuse_rename_common(&invalid_mnt_idmap, olddir, oldent, newdir, newent, 0,
					 FUSE_RENAME,
					 sizeof(struct fuse_rename_in));
	}

	return err;
}

static int fuse_link(struct dentry *entry, struct inode *newdir,
		     struct dentry *newent)
{
	int err;
	struct fuse_link_in inarg;
	struct inode *inode = d_inode(entry);
	struct fuse_mount *fm = get_fuse_mount(inode);
	FUSE_ARGS(args);

	if (fm->fc->no_link)
		goto out;

	memset(&inarg, 0, sizeof(inarg));
	inarg.oldnodeid = get_node_id(inode);
	args.opcode = FUSE_LINK;
	args.in_numargs = 2;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.in_args[1].size = newent->d_name.len + 1;
	args.in_args[1].value = newent->d_name.name;
	err = create_new_nondir(&invalid_mnt_idmap, fm, &args, newdir, newent, inode->i_mode);
	if (err == -EINTR)
		fuse_invalidate_attr(inode);

	if (err == -ENOSYS)
		fm->fc->no_link = 1;
out:
	if (fm->fc->no_link)
		return -EPERM;

	return err;
}

/*
 * st_dev for an inode. With FUSE_DATASET_DEV every dataset slot other than
 * 0 gets its own anonymous device number, allocated on first use and
 * released with the connection. Slot 0 is the dataset the file system was
 * mounted from and keeps the superblock's device. A failed allocation fails
 * the stat: falling back to the superblock's device would let one file
 * report two devices.
 */
int fuse_inode_dev(struct inode *inode, dev_t *devp)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	u16 slot = READ_ONCE(get_fuse_inode(inode)->ds_slot);
	dev_t dev;
	void *old;
	int err;

	if (!fc->dataset_dev || slot == 0) {
		*devp = inode->i_sb->s_dev;
		return 0;
	}

	old = xa_load(&fc->ds_devs, slot);
	if (old) {
		*devp = (dev_t)xa_to_value(old);
		return 0;
	}

	err = get_anon_bdev(&dev);
	if (err)
		return err;

	old = xa_cmpxchg(&fc->ds_devs, slot, NULL, xa_mk_value(dev), GFP_KERNEL);
	if (old) {
		/* Lost a race with another allocation, or out of memory */
		free_anon_bdev(dev);
		if (xa_is_err(old))
			return xa_err(old);
		dev = (dev_t)xa_to_value(old);
	}
	*devp = dev;
	return 0;
}

static int fuse_fillattr(struct mnt_idmap *idmap, struct inode *inode,
			 struct fuse_attr *attr, struct kstat *stat)
{
	unsigned int blkbits;
	struct fuse_conn *fc = get_fuse_conn(inode);
	vfsuid_t vfsuid = make_vfsuid(idmap, fc->user_ns,
				      make_kuid(fc->user_ns, attr->uid));
	vfsgid_t vfsgid = make_vfsgid(idmap, fc->user_ns,
				      make_kgid(fc->user_ns, attr->gid));
	int err;

	err = fuse_inode_dev(inode, &stat->dev);
	if (err)
		return err;
	stat->ino = attr->ino;
	stat->mode = (inode->i_mode & S_IFMT) | (attr->mode & 07777);
	stat->nlink = attr->nlink;
	stat->uid = vfsuid_into_kuid(vfsuid);
	stat->gid = vfsgid_into_kgid(vfsgid);
	stat->rdev = inode->i_rdev;
	stat->atime.tv_sec = attr->atime;
	stat->atime.tv_nsec = attr->atimensec;
	stat->mtime.tv_sec = attr->mtime;
	stat->mtime.tv_nsec = attr->mtimensec;
	stat->ctime.tv_sec = attr->ctime;
	stat->ctime.tv_nsec = attr->ctimensec;
	stat->size = attr->size;
	stat->blocks = attr->blocks;

	if (attr->blksize != 0)
		blkbits = ilog2(attr->blksize);
	else
		blkbits = inode->i_sb->s_blocksize_bits;

	stat->blksize = 1 << blkbits;
	return 0;
}

static void fuse_statx_to_attr(struct fuse_statx *sx, struct fuse_attr *attr)
{
	memset(attr, 0, sizeof(*attr));
	attr->ino = sx->ino;
	attr->size = sx->size;
	attr->blocks = sx->blocks;
	attr->atime = sx->atime.tv_sec;
	attr->mtime = sx->mtime.tv_sec;
	attr->ctime = sx->ctime.tv_sec;
	attr->atimensec = sx->atime.tv_nsec;
	attr->mtimensec = sx->mtime.tv_nsec;
	attr->ctimensec = sx->ctime.tv_nsec;
	attr->mode = sx->mode;
	attr->nlink = sx->nlink;
	attr->uid = sx->uid;
	attr->gid = sx->gid;
	attr->rdev = new_encode_dev(MKDEV(sx->rdev_major, sx->rdev_minor));
	attr->blksize = sx->blksize;
}

static void fuse_attr_to_statx(struct fuse_attr *attr, struct fuse_statx *sx, uint32_t mask)
{
	memset(sx, 0, sizeof(*sx));
	sx->mask = mask;
	sx->ino = attr->ino;
	sx->size = attr->size;
	sx->blocks = attr->blocks;
	sx->atime.tv_sec = attr->atime;
	sx->mtime.tv_sec = attr->mtime;
	sx->ctime.tv_sec = attr->ctime;
	sx->atime.tv_nsec = attr->atimensec;
	sx->mtime.tv_nsec = attr->mtimensec;
	sx->ctime.tv_nsec = attr->ctimensec;
	sx->mode = attr->mode;
	sx->nlink = attr->nlink;
	sx->uid = attr->uid;
	sx->gid = attr->gid;
	sx->rdev_major = MAJOR(attr->rdev);
	sx->rdev_minor = MINOR(attr->rdev);
	sx->blksize = attr->blksize;
	sx->dev_minor = (attr->flags & FUSE_ATTR_DEV_SLOT_MASK) >>
			FUSE_ATTR_DEV_SLOT_SHIFT;
}

/*
 * A FUSE_STATX_LIGHT reply with a zero attr_valid may lag behind writes the
 * server has not seen, so it does not update the inode: a stale size would
 * shrink i_size and the page cache.  This node's own unflushed writes are
 * still reported, by taking the larger size and the later stamps of the two.
 */
static void fuse_statx_light_merge(struct inode *inode, struct fuse_attr *attr,
				   struct fuse_statx *sx)
{
	loff_t size = i_size_read(inode);
	struct timespec64 cached, reported;

	if ((sx->mask & STATX_SIZE) && size > (loff_t) attr->size)
		attr->size = size;

	if (sx->mask & STATX_MTIME) {
		cached = inode_get_mtime(inode);
		reported.tv_sec = attr->mtime;
		reported.tv_nsec = min_t(u32, attr->mtimensec, NSEC_PER_SEC - 1);
		if (timespec64_compare(&cached, &reported) > 0) {
			attr->mtime = cached.tv_sec;
			attr->mtimensec = cached.tv_nsec;
		}
	}
	if (sx->mask & STATX_CTIME) {
		cached = inode_get_ctime(inode);
		reported.tv_sec = attr->ctime;
		reported.tv_nsec = min_t(u32, attr->ctimensec, NSEC_PER_SEC - 1);
		if (timespec64_compare(&cached, &reported) > 0) {
			attr->ctime = cached.tv_sec;
			attr->ctimensec = cached.tv_nsec;
		}
	}
}

/*
 * fuse_change_attributes() drops a reply that an update landing since has
 * overtaken, so i_size can stay below the size the server just reported,
 * while the caller's stat would report the reply's.  A program sizing a
 * mapping from that stat then faults past i_size and gets SIGBUS.  A larger
 * size from a locked reply is a lower bound on the file, as in
 * fuse_update_attributes_sync(): take it.  A smaller one is left as
 * fuse_change_attributes() left @attr: kept there, it is already i_size;
 * dropped as overtaken, it is the server's, and reporting i_size instead
 * would hand the caller a size the next stat contradicts.
 *
 * Only if no truncate has run since the request was sent: a local one
 * moves size_gen and holds FUSE_I_SIZE_UNSTABLE while it runs, and a
 * remote one reaches us as an invalidate that moves size_gen too.  The
 * reply may predate either, and raising i_size from it would undo it.
 */
static bool fuse_size_raise_ok(struct fuse_inode *fi, u64 size_gen)
{
	lockdep_assert_held(&fi->lock);
	return fi->size_gen == size_gen &&
	       !test_bit(FUSE_I_SIZE_UNSTABLE, &fi->state);
}

static void fuse_statx_raise_size(struct inode *inode, struct fuse_attr *attr,
				  u64 size, u64 size_gen)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	bool raised = false;
	loff_t old;

	spin_lock(&fi->lock);
	old = inode->i_size;
	if ((loff_t) size > old && fuse_size_raise_ok(fi, size_gen)) {
		fi->attr_version = atomic64_inc_return(&fc->attr_version);
		i_size_write(inode, size);
		attr->size = size;
		raised = true;
	}
	spin_unlock(&fi->lock);
	trace_fuse_isize_change(inode, old, size,
				raised ? FUSE_ISIZE_STAT_RAISE :
					 FUSE_ISIZE_STAT_REPLY);
}

/*
 * @param sx_mask request mask send to to fuse-server
 * @param mandatory_sx_mask subset of (or complete) sx_mask that the server
 * has to fulfill
 * @param srv_size where to report the size the server sent, or NULL
 * @param light send FUSE_STATX_LIGHT; a reply without a timeout then only
 * fills @stat
*/
static int fuse_do_statx(struct mnt_idmap *idmap, struct inode *inode,
			 struct file *file, struct kstat *stat, u32 sx_mask,
			 u32 mandatory_sx_mask, loff_t *srv_size, bool light)
{
	int err;
	struct fuse_attr attr;
	struct fuse_statx *sx;
	struct fuse_statx_in inarg;
	struct fuse_statx_out outarg;
	struct fuse_mount *fm = get_fuse_mount(inode);
	u64 attr_version = fuse_get_attr_version(fm->fc);
	/* Ordered before the request; see fuse_size_raise_ok() */
	u64 size_gen = smp_load_acquire(&get_fuse_inode(inode)->size_gen);
	struct fuse_size_floor sent;
	FUSE_ARGS(args);

	/*
	 * mandatory_sx_mask should be a subset of sx_mask.
	 * If it's not, we have a logic error somewhere in the call chain.
	 */
	WARN_ON_ONCE((mandatory_sx_mask & sx_mask) != mandatory_sx_mask);

	memset(&inarg, 0, sizeof(inarg));
	memset(&outarg, 0, sizeof(outarg));
	/* Directories have separate file-handle space */
	if (file && S_ISREG(inode->i_mode)) {
		struct fuse_file *ff = file->private_data;

		inarg.getattr_flags |= FUSE_GETATTR_FH;
		inarg.fh = ff->fh;
	}
	/*
	 * For permission checks, we only need mode, uid, gid.
	 * This is an optimization to avoid fetching all stats when not needed.
	 */
	inarg.sx_flags = light ? FUSE_STATX_LIGHT : 0;
	inarg.sx_mask = sx_mask;
	fuse_size_floor_sample(get_fuse_inode(inode), &sent);
	args.opcode = FUSE_STATX;
	args.nodeid = get_node_id(inode);
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(outarg);
	args.out_args[0].value = &outarg;
	err = fuse_simple_request(fm, &args);
	if (err)
		return err;

	sx = &outarg.stat;

	/*
	 * Verify the server returned at least what we requested.
	 * The server may return more attributes than requested (which is fine),
	 * but must not return fewer.
	 */
	if ((sx->mask & mandatory_sx_mask) != mandatory_sx_mask) {
		fuse_make_bad(inode);
		return -EIO;
	}

	if (((sx->mask & STATX_SIZE) && !fuse_valid_size(sx->size)) ||
	    ((sx->mask & STATX_TYPE) && (!fuse_valid_type(sx->mode) ||
					 inode_wrong_type(inode, sx->mode)))) {
		fuse_make_bad(inode);
		return -EIO;
	}

	/*
	 * Before fuse_change_attributes(), which rewrites attr->size to the
	 * cached one where that wins and drops the reply where an update
	 * landing since has overtaken it.
	 */
	if (srv_size && (sx->mask & STATX_SIZE))
		*srv_size = sx->size;

	fuse_statx_to_attr(&outarg.stat, &attr);
	if (light && !outarg.attr_valid && !outarg.attr_valid_nsec) {
		fuse_statx_light_merge(inode, &attr, sx);
	} else if (sx->mask & STATX_BASIC_STATS) {
		fuse_change_attributes(inode, &attr, &outarg.stat,
				       ATTR_TIMEOUT(&outarg), attr_version);
		if ((sx->mask & STATX_SIZE) && fuse_size_needs_server(inode))
			fuse_statx_raise_size(inode, &attr, sx->size, size_gen);
	}
	/*
	 * Only a size we asked for and the server read exactly: a lite stat
	 * merged above may report the last committed size, below sizes seen
	 * before.
	 */
	if ((sx_mask & STATX_SIZE) && (sx->mask & STATX_SIZE) &&
	    !(light && !outarg.attr_valid && !outarg.attr_valid_nsec) &&
	    fuse_size_needs_server(inode)) {
		struct fuse_inode *fi = get_fuse_inode(inode);

		spin_lock(&fi->lock);
		fuse_size_floor_check(inode, sx->size, &sent, false);
		/* Not a reply sent before our own truncate */
		if (sent.epoch == fi->size_floor_epoch)
			fuse_size_floor_raise(fi, sx->size);
		spin_unlock(&fi->lock);
	}

	if (stat) {
		stat->result_mask = sx->mask & (STATX_BASIC_STATS | STATX_BTIME);
		stat->btime.tv_sec = sx->btime.tv_sec;
		stat->btime.tv_nsec = min_t(u32, sx->btime.tv_nsec, NSEC_PER_SEC - 1);
		err = fuse_fillattr(idmap, inode, &attr, stat);
		if (err)
			return err;
		stat->result_mask |= STATX_TYPE;
	}

	return 0;
}

static int fuse_do_getattr(struct mnt_idmap *idmap, struct inode *inode,
			   struct kstat *stat, struct file *file,
			   loff_t *srv_size)
{
	int err;
	struct fuse_getattr_in inarg;
	struct fuse_attr_out outarg;
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_size_floor sent;
	FUSE_ARGS(args);
	u64 attr_version;

	attr_version = fuse_get_attr_version(fm->fc);
	fuse_size_floor_sample(get_fuse_inode(inode), &sent);

	memset(&inarg, 0, sizeof(inarg));
	memset(&outarg, 0, sizeof(outarg));
	/* Directories have separate file-handle space */
	if (file && S_ISREG(inode->i_mode)) {
		struct fuse_file *ff = file->private_data;

		inarg.getattr_flags |= FUSE_GETATTR_FH;
		inarg.fh = ff->fh;
	}
	fuse_getattr_args_fill(&args, get_node_id(inode), &inarg, &outarg);
	err = fuse_simple_request(fm, &args);
	if (!err) {
		if (fuse_invalid_attr(&outarg.attr) ||
		    inode_wrong_type(inode, outarg.attr.mode)) {
			fuse_make_bad(inode);
			err = -EIO;
		} else {
			/* before fuse_change_attributes() rewrites it */
			if (srv_size)
				*srv_size = outarg.attr.size;
			fuse_change_attributes(inode, &outarg.attr, NULL,
					       ATTR_TIMEOUT(&outarg),
					       attr_version);
			if (fuse_size_needs_server(inode)) {
				struct fuse_inode *fi = get_fuse_inode(inode);

				spin_lock(&fi->lock);
				fuse_size_floor_check(inode, outarg.attr.size,
						      &sent, false);
				if (sent.epoch == fi->size_floor_epoch)
					fuse_size_floor_raise(fi,
							      outarg.attr.size);
				spin_unlock(&fi->lock);
			}
			if (stat)
				err = fuse_fillattr(idmap, inode, &outarg.attr,
						    stat);
		}
	}
	return err;
}

/*
 * Ask the server for mtime and ctime alone, with the file handle.  The
 * server computes neither size nor blocks for the two stamps.  Sets
 * fc->no_statx and returns -ENOSYS where the server has no statx.
 */
static int fuse_statx_times(struct fuse_mount *fm, struct inode *inode,
			    struct fuse_file *ff, struct fuse_statx_out *outarg)
{
	const u32 mask = STATX_MTIME | STATX_CTIME;
	struct fuse_statx *sx = &outarg->stat;
	struct fuse_statx_in inarg;
	FUSE_ARGS(args);
	int err;

	memset(&inarg, 0, sizeof(inarg));
	memset(outarg, 0, sizeof(*outarg));
	inarg.getattr_flags = FUSE_GETATTR_FH;
	inarg.fh = ff->fh;
	inarg.sx_mask = mask;
	args.opcode = FUSE_STATX;
	args.nodeid = get_node_id(inode);
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(*outarg);
	args.out_args[0].value = outarg;
	err = fuse_simple_request(fm, &args);
	if (err == -ENOSYS)
		fm->fc->no_statx = 1;
	if (err)
		return err;

	if ((sx->mask & mask) != mask ||
	    ((sx->mask & STATX_SIZE) && !fuse_valid_size(sx->size)) ||
	    ((sx->mask & STATX_TYPE) && (!fuse_valid_type(sx->mode) ||
					 inode_wrong_type(inode, sx->mode)))) {
		fuse_make_bad(inode);
		return -EIO;
	}
	return 0;
}

/* The GETATTR with the file handle for a server without statx. */
static int fuse_getattr_times(struct fuse_mount *fm, struct inode *inode,
			      struct fuse_file *ff, struct fuse_attr_out *outarg)
{
	struct fuse_getattr_in inarg;
	FUSE_ARGS(args);
	int err;

	memset(&inarg, 0, sizeof(inarg));
	memset(outarg, 0, sizeof(*outarg));
	inarg.getattr_flags = FUSE_GETATTR_FH;
	inarg.fh = ff->fh;
	fuse_getattr_args_fill(&args, get_node_id(inode), &inarg, outarg);
	err = fuse_simple_request(fm, &args);
	if (err)
		return err;

	if (fuse_invalid_attr(&outarg->attr) ||
	    inode_wrong_type(inode, outarg->attr.mode)) {
		fuse_make_bad(inode);
		return -EIO;
	}
	return 0;
}

/*
 * Take the server's mtime and ctime after an O_TRUNC open.
 *
 * The server truncated and stamped the file on FUSE_OPEN and the page cache
 * has just been emptied, so nothing local is newer than its stamps.  The
 * attributes come with the open where the server supports the compound and
 * are fetched here otherwise: the two stamps alone by a statx where the
 * server has it, all of them by a GETATTR else.  fuse_change_attributes()
 * keeps the cached stamps for a writeback inode, which predate the truncate,
 * and drops a reply an update since has overtaken, so the stamps are set
 * from the reply directly.  A failed request leaves the attributes
 * invalidated for the next stat to ask again.
 */
void fuse_truncate_server_times(struct inode *inode, struct file *file)
{
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_conn *fc = fm->fc;
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_file *ff = file->private_data;
	struct fuse_attr_out outarg;
	struct fuse_statx_out sxarg;
	struct fuse_attr *attr = &outarg.attr;
	struct fuse_statx *sx = NULL;
	struct timespec64 mtime, ctime;
	bool fetched = ff->args && ff->args->attr_fetched;
	u64 attr_version = 0;
	u64 attr_valid;

	if (fetched) {
		outarg = ff->args->attr_outarg;
		attr_valid = ATTR_TIMEOUT(&outarg);
	} else {
		int err = -ENOSYS;

		attr_version = fuse_get_attr_version(fc);
		if (!fc->no_statx) {
			err = fuse_statx_times(fm, inode, ff, &sxarg);
			if (!err) {
				sx = &sxarg.stat;
				fuse_statx_to_attr(sx, attr);
				attr_valid = ATTR_TIMEOUT(&sxarg);
			}
		}
		if (err == -ENOSYS) {
			err = fuse_getattr_times(fm, inode, ff, &outarg);
			attr_valid = ATTR_TIMEOUT(&outarg);
		}
		if (err)
			return;
	}

	/* before fuse_change_attributes() rewrites them */
	mtime.tv_sec = attr->mtime;
	mtime.tv_nsec = min_t(u32, attr->mtimensec, NSEC_PER_SEC - 1);
	ctime.tv_sec = attr->ctime;
	ctime.tv_nsec = min_t(u32, attr->ctimensec, NSEC_PER_SEC - 1);

	/* the open's reply went through fuse_change_attributes() already */
	if (!fetched)
		fuse_change_attributes(inode, attr, sx, attr_valid,
				       attr_version);

	spin_lock(&fi->lock);
	fi->attr_version = atomic64_inc_return(&fc->attr_version);
	inode_set_mtime_to_ts(inode, mtime);
	inode_set_ctime_to_ts(inode, ctime);
	spin_unlock(&fi->lock);
}

static int fuse_update_get_attr(struct mnt_idmap *idmap, struct inode *inode,
				struct file *file, struct kstat *stat,
				u32 request_mask, unsigned int flags,
				loff_t *srv_size)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_conn *fc = get_fuse_conn(inode);
	int err = 0;
	bool sync;
	u32 inval_mask = READ_ONCE(fi->inval_mask);
	u32 mandatory_sx_mask = request_mask & STATX_BASIC_STATS;
	u32 sx_mask = request_mask;
	bool light = stat && fc->writeback_cache && S_ISREG(inode->i_mode) &&
		     !(flags & AT_STATX_FORCE_SYNC);

	/* FUSE only supports basic stats and possibly btime */
	sx_mask &= STATX_BASIC_STATS | STATX_BTIME;
retry:
	if (fc->no_statx)
		sx_mask &= STATX_BASIC_STATS;

	if (!sx_mask)
		sync = false;
	else if (flags & AT_STATX_FORCE_SYNC)
		sync = true;
	else if (flags & AT_STATX_DONT_SYNC)
		sync = false;
	else if (sx_mask & inval_mask)
		sync = true;
	else if (stat && (sx_mask & STATX_SIZE) && fuse_size_needs_server(inode) &&
		 !fc->append_lock)
		/*
		 * A stat reports the size, and under dlm the cached one is
		 * only what this node last saw: another node may have written
		 * past it under a lock compatible with this node's, which
		 * revokes nothing here.  Ask the server, which takes a lock
		 * that makes such writers flush first.  Not forced, so a
		 * light request stays light.  fuse_update_attributes() callers
		 * pass no @stat and keep the cache: those that need the size
		 * fetch it themselves, outside their locks.
		 *
		 * Not on an append lock connection: there the size is cached
		 * only after a reply the server read under sattr PR, which no
		 * other node's write leaves standing, and a setattr reply, the
		 * one that is not, keeps it stale (fuse_wb_do_setattr()).
		 */
		sync = true;
	else
		sync = time_before64(fi->i_time, get_jiffies_64());

	/*
	 * An update under fi->lock clears inval_mask before it writes i_size and
	 * the other attributes, and may mark some of them stale again.  So test
	 * inval_mask again and copy the attributes in one attr_seq section: the
	 * update is then seen either not at all, with the attributes still stale,
	 * or whole.  Not under fi->lock, which many processes that stat() the same
	 * file would contend for.
	 */
	if (!sync) {
		unsigned int seq;

		do {
			seq = read_seqcount_begin(&fi->attr_seq);
			if (sx_mask && !(flags & AT_STATX_DONT_SYNC))
				sync = sx_mask & READ_ONCE(fi->inval_mask);
			if (!sync && stat) {
				generic_fillattr(idmap, sx_mask, inode, stat);
				stat->mode = fi->orig_i_mode;
				stat->ino = fi->orig_ino;
				stat->blksize = 1 << fi->cached_i_blkbits;
				if (test_bit(FUSE_I_BTIME, &fi->state)) {
					stat->btime = fi->i_btime;
					stat->result_mask |= STATX_BTIME;
				}
			}
		} while (read_seqcount_retry(&fi->attr_seq, seq));
	}

	/*
	 * A lite stat is answered from the last committed size and only ever
	 * raises i_size (fuse_statx_light_merge()).  When a reply with no
	 * floor sample left a smaller size stale, or a shrink is pending, ask
	 * for the exact size instead; its reply decides
	 * (fuse_size_floor_check()).  Not after every revoke: under a
	 * shared-file write elsewhere that would make every stat take sattr
	 * PR and step the writers down.
	 *
	 * Tested after the attr_seq section above: the update that made it find
	 * the size stale may have set the bit as well.
	 */
	if (light && (request_mask & STATX_SIZE) &&
	    fuse_size_needs_server(inode) &&
	    test_bit(FUSE_I_SIZE_WANT_EXACT, &fi->state))
		light = false;

	if (sync) {
		forget_all_cached_acls(inode);
		if (!fc->no_statx) {
			err = fuse_do_statx(idmap, inode, file, stat, sx_mask,
					    mandatory_sx_mask, srv_size, light);
			if (err == -ENOSYS) {
				fc->no_statx = 1;
				err = 0;
				goto retry;
			}
		} else {
			err = fuse_do_getattr(idmap, inode, stat, file,
					      srv_size);
		}
	} else if (stat) {
		err = fuse_inode_dev(inode, &stat->dev);
	}

	return err;
}

int fuse_update_attributes(struct inode *inode, struct file *file, u32 mask)
{
	return fuse_update_get_attr(&nop_mnt_idmap, inode, file, NULL, mask, 0,
				    NULL);
}

/*
 * Ask the server, whatever the attribute cache says, and take a size beyond
 * i_size from the reply.  fuse_change_attributes() returns without applying
 * a reply that an update landing since has overtaken, so the call returning
 * is no statement about i_size, and a caller resolving EOF against it would
 * report EOF over bytes that are there.  A larger size is a lower bound on
 * the file: only a truncate racing the request makes it stale, and its own
 * reply corrects that.  A smaller one is the cache's to keep where unwritten
 * data is behind it, and stays with fuse_change_attributes().  The version
 * bump keeps a short read answered before the growth from shrinking it back.
 *
 * For attributes the timeout cannot speak for, see fuse_size_needs_server().
 */
int fuse_update_attributes_sync(struct inode *inode, struct file *file,
				u32 mask)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	/* Ordered before the request; see fuse_size_raise_ok() */
	u64 size_gen = smp_load_acquire(&fi->size_gen);
	loff_t size = 0;
	int err;

	err = fuse_update_get_attr(&nop_mnt_idmap, inode, file, NULL, mask,
				   AT_STATX_FORCE_SYNC, &size);
	if (err || !(mask & STATX_SIZE))
		return err;

	spin_lock(&fi->lock);
	if (size > inode->i_size && fuse_size_raise_ok(fi, size_gen)) {
		fi->attr_version = atomic64_inc_return(&fc->attr_version);
		i_size_write(inode, size);
	}
	spin_unlock(&fi->lock);

	return 0;
}

/*
 * Apply a shrink that fuse_size_floor_check() left pending, the way a local
 * truncate does, with the inode lock held exclusive: no write() and no
 * truncate runs.  Write back first, so every local write, including one made
 * after the remote truncate below a stale i_size, is on the server.  A
 * writeback error stays for fsync() and close() to report, as in
 * fuse_wb_do_setattr(), and does not stop the shrink: the data it lost is not
 * on the server either.  A failure to start the writeback does: the folios are
 * still dirty.
 *
 * Then read the size under the server's sattr PR, which makes other nodes
 * flush too, holding nothing else: the fetch revokes our own sattr lock, and
 * the revoke waits for the range locks of readers, which take the
 * invalidate lock in readahead and faults.  The size read is not older than
 * the truncate: a shrink is noted only against a floor its revoke
 * established, or before any data of ours went past the server's cached
 * locks, and the revoke retired those (fuse_size_floor_check(), which also
 * names the one gap).  A truncate after it shows below the floor this sets and
 * is noted again.
 *
 * i_size is lowered and the page cache cut under the full-range IO range
 * lock and then the invalidate lock, the order readers take them in.  A
 * store to a folio already mapped can still dirty one before that:
 * fuse_page_mkwrite() takes neither the inode nor the invalidate lock, as
 * during a local truncate.  Called with the inode lock held exclusive.
 */
static int fuse_apply_size_shrink_locked(struct inode *inode,
					 struct file *file)
{
	struct address_space *mapping = inode->i_mapping;
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_range_lock rlock;
	bool lowered = false;
	loff_t size = -1, old;
	int err;

	if (!test_bit(FUSE_I_SHRINK_PENDING, &fi->state))
		return 0;
	err = filemap_fdatawrite(mapping);
	if (err)
		return err;
	filemap_fdatawait_keep_errors(mapping);

	err = fuse_update_get_attr(&nop_mnt_idmap, inode, file, NULL,
				   STATX_SIZE, AT_STATX_FORCE_SYNC, &size);
	if (err)
		return err;
	if (size < 0)
		return -EIO;

	fuse_range_lock_acquire_locked(fi, &rlock, 0, ~0ULL,
				       FUSE_RANGE_LOCK_WRITE);
	filemap_invalidate_lock(mapping);
	spin_lock(&fi->lock);
	write_seqcount_begin(&fi->attr_seq);
	old = inode->i_size;
	if (size != old) {
		fi->attr_version = atomic64_inc_return(&fc->attr_version);
		i_size_write(inode, size);
		lowered = size < old;
		trace_fuse_isize_change(inode, old, size, FUSE_ISIZE_SHRINK);
	}
	fuse_size_floor_set(fi, size);
	set_mask_bits(&fi->inval_mask, STATX_SIZE, 0);
	write_seqcount_end(&fi->attr_seq);
	spin_unlock(&fi->lock);
	if (lowered)
		truncate_pagecache(inode, size);
	filemap_invalidate_unlock(mapping);
	fuse_range_lock_release(fi, &rlock);
	return 0;
}

/*
 * Apply a pending shrink; see fuse_apply_size_shrink_locked().  With
 * @nowait (IOCB_NOWAIT) a pending shrink returns -EAGAIN instead of waiting
 * for the inode lock, the writeback and the server.  Called without the
 * inode lock.
 */
int fuse_apply_size_shrink(struct inode *inode, struct file *file,
			   bool nowait)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	int err;

	if (!test_bit(FUSE_I_SHRINK_PENDING, &fi->state))
		return 0;
	if (nowait)
		return -EAGAIN;
	inode_lock(inode);
	err = fuse_apply_size_shrink_locked(inode, file);
	inode_unlock(inode);
	return err;
}

/*
 * ->getattr() may be called with the inode lock already held: knfsd holds
 * it across setattr, create, link and rename and asks for the attributes in
 * between.  So only try it; @busy tells the caller it was taken.
 */
static int fuse_getattr_apply_shrink(struct inode *inode, bool *busy)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	int err;

	*busy = false;
	if (!test_bit(FUSE_I_SHRINK_PENDING, &fi->state))
		return 0;
	if (!inode_trylock(inode)) {
		*busy = true;
		return 0;
	}
	err = fuse_apply_size_shrink_locked(inode, NULL);
	inode_unlock(inode);
	return err;
}

int fuse_reverse_inval_entry(struct fuse_conn *fc, u64 parent_nodeid,
			     u64 child_nodeid, struct qstr *name, u32 flags)
{
	int err = -ENOTDIR;
	struct inode *parent;
	struct dentry *dir = NULL;
	struct dentry *entry = NULL;

	parent = fuse_ilookup(fc, parent_nodeid, NULL);
	if (!parent)
		return -ENOENT;

	if (!S_ISDIR(parent->i_mode))
		goto put_parent;

	err = -ENOENT;
	dir = d_find_alias(parent);
	if (!dir)
		goto put_parent;
	while (!entry) {
		struct dentry *child = try_lookup_noperm(name, dir);
		if (!child || IS_ERR(child))
			goto put_parent;
		entry = start_removing_dentry(dir, child);
		dput(child);
		if (IS_ERR(entry))
			goto put_parent;
		if (!d_same_name(entry, dir, name)) {
			end_removing(entry);
			entry = NULL;
		}
	}

	fuse_dir_changed(parent);
	if (!(flags & FUSE_EXPIRE_ONLY))
		d_invalidate(entry);
	fuse_invalidate_entry_cache(entry);

	if (child_nodeid != 0) {
		inode_lock(d_inode(entry));
		if (get_node_id(d_inode(entry)) != child_nodeid) {
			err = -ENOENT;
			goto badentry;
		}
		if (d_mountpoint(entry)) {
			err = -EBUSY;
			goto badentry;
		}
		if (d_is_dir(entry)) {
			shrink_dcache_parent(entry);
			if (!simple_empty(entry)) {
				err = -ENOTEMPTY;
				goto badentry;
			}
			d_inode(entry)->i_flags |= S_DEAD;
		}
		dont_mount(entry);
		clear_nlink(d_inode(entry));
		err = 0;
 badentry:
		inode_unlock(d_inode(entry));
		if (!err)
			d_delete(entry);
	} else {
		err = 0;
	}

	end_removing(entry);
 put_parent:
	dput(dir);
	iput(parent);
	return err;
}

static inline bool fuse_permissible_uidgid(struct fuse_conn *fc)
{
	const struct cred *cred = current_cred();

	return (uid_eq(cred->euid, fc->user_id) &&
		uid_eq(cred->suid, fc->user_id) &&
		uid_eq(cred->uid,  fc->user_id) &&
		gid_eq(cred->egid, fc->group_id) &&
		gid_eq(cred->sgid, fc->group_id) &&
		gid_eq(cred->gid,  fc->group_id));
}

/*
 * Calling into a user-controlled filesystem gives the filesystem
 * daemon ptrace-like capabilities over the current process.  This
 * means, that the filesystem daemon is able to record the exact
 * filesystem operations performed, and can also control the behavior
 * of the requester process in otherwise impossible ways.  For example
 * it can delay the operation for arbitrary length of time allowing
 * DoS against the requester.
 *
 * For this reason only those processes can call into the filesystem,
 * for which the owner of the mount has ptrace privilege.  This
 * excludes processes started by other users, suid or sgid processes.
 */
bool fuse_allow_current_process(struct fuse_conn *fc)
{
	bool allow;

	if (fc->allow_other)
		allow = current_in_userns(fc->user_ns);
	else
		allow = fuse_permissible_uidgid(fc);

	if (!allow && allow_sys_admin_access && capable(CAP_SYS_ADMIN))
		allow = true;

	return allow;
}

static int fuse_access(struct inode *inode, int mask)
{
	struct fuse_mount *fm = get_fuse_mount(inode);
	FUSE_ARGS(args);
	struct fuse_access_in inarg;
	int err;

	BUG_ON(mask & MAY_NOT_BLOCK);

	/*
	 * We should not send FUSE_ACCESS to the userspace
	 * when idmapped mounts are enabled as for this case
	 * we have fc->default_permissions = 1 and access
	 * permission checks are done on the kernel side.
	 */
	WARN_ON_ONCE(!(fm->sb->s_iflags & SB_I_NOIDMAP));

	if (fm->fc->no_access)
		return 0;

	memset(&inarg, 0, sizeof(inarg));
	inarg.mask = mask & (MAY_READ | MAY_WRITE | MAY_EXEC);
	args.opcode = FUSE_ACCESS;
	args.nodeid = get_node_id(inode);
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	err = fuse_simple_request(fm, &args);
	if (err == -ENOSYS) {
		fm->fc->no_access = 1;
		err = 0;
	}
	return err;
}

static int fuse_perm_getattr(struct inode *inode, int mask, int perm_mask)
{
	if (mask & MAY_NOT_BLOCK)
		return -ECHILD;

	forget_all_cached_acls(inode);
	return fuse_update_get_attr(&nop_mnt_idmap, inode, NULL, NULL, perm_mask,
				    AT_STATX_FORCE_SYNC, NULL);
}

/*
 * Whether the cached mode, uid or gid has to be fetched before a permission
 * check.  Tested in an attr_seq section, as an update marks them valid before
 * it writes them: once this returns false, the caller reads what that update
 * wrote.  Not generic_permission() itself, which may sleep in the ACL lookup.
 */
static bool fuse_perm_attrs_stale(struct fuse_inode *fi, u32 perm_mask)
{
	unsigned int seq;
	bool stale;

	do {
		seq = read_seqcount_begin(&fi->attr_seq);
		stale = (perm_mask & READ_ONCE(fi->inval_mask)) ||
			time_before64(fi->i_perm_time, get_jiffies_64());
	} while (read_seqcount_retry(&fi->attr_seq, seq));

	return stale;
}

/*
 * Check permission.  The two basic access models of FUSE are:
 *
 * 1) Local access checking ('default_permissions' mount option) based
 * on file mode.  This is the plain old disk filesystem permission
 * model.
 *
 * 2) "Remote" access checking, where server is responsible for
 * checking permission in each inode operation.  An exception to this
 * is if ->permission() was invoked from sys_access() in which case an
 * access request is sent.  Execute permission is still checked
 * locally based on file mode.
 */
static int fuse_permission(struct mnt_idmap *idmap,
			   struct inode *inode, int mask)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	bool refreshed = false;
	int err = 0;
	int perm_mask = STATX_MODE | STATX_UID | STATX_GID;

	if (fuse_is_bad(inode))
		return -EIO;

	if (!fuse_allow_current_process(fc))
		return -EACCES;

	/*
	 * If attributes are needed, refresh them before proceeding
	 */
	if (fc->default_permissions ||
	    ((mask & MAY_EXEC) && S_ISREG(inode->i_mode))) {
		if (fuse_perm_attrs_stale(get_fuse_inode(inode), perm_mask)) {
			refreshed = true;

			err = fuse_perm_getattr(inode, mask, perm_mask);
			if (err)
				return err;
		}
	}

	if (fc->default_permissions) {
		err = generic_permission(idmap, inode, mask);

		/* If permission is denied, try to refresh file
		   attributes.  This is also needed, because the root
		   node will at first have no permissions */
		if (err == -EACCES && !refreshed) {
			err = fuse_perm_getattr(inode, mask, perm_mask);
			if (!err)
				err = generic_permission(idmap,
							 inode, mask);
		}

		/* Note: the opposite of the above test does not
		   exist.  So if permissions are revoked this won't be
		   noticed immediately, only after the attribute
		   timeout has expired */
	} else if (mask & (MAY_ACCESS | MAY_CHDIR)) {
		err = fuse_access(inode, mask);
	} else if ((mask & MAY_EXEC) && S_ISREG(inode->i_mode)) {
		if (!(inode->i_mode & S_IXUGO)) {
			if (refreshed)
				return -EACCES;

			err = fuse_perm_getattr(inode, mask, perm_mask);
			if (!err && !(inode->i_mode & S_IXUGO))
				return -EACCES;
		}
	}
	return err;
}

static int fuse_readlink_folio(struct inode *inode, struct folio *folio)
{
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_folio_desc desc = { .length = folio_size(folio) - 1 };
	struct fuse_args_pages ap = {
		.num_folios = 1,
		.folios = &folio,
		.descs = &desc,
	};
	char *link;
	ssize_t res;

	ap.args.opcode = FUSE_READLINK;
	ap.args.nodeid = get_node_id(inode);
	ap.args.out_pages = true;
	ap.args.out_argvar = true;
	ap.args.page_zeroing = true;
	ap.args.out_numargs = 1;
	ap.args.out_args[0].size = desc.length;
	res = fuse_simple_request(fm, &ap.args);

	fuse_invalidate_atime(inode);

	if (res < 0)
		return res;

	if (WARN_ON(res >= PAGE_SIZE))
		return -EIO;

	link = folio_address(folio);
	link[res] = '\0';

	return 0;
}

static const char *fuse_get_link(struct dentry *dentry, struct inode *inode,
				 struct delayed_call *callback)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct folio *folio;
	int err;

	err = -EIO;
	if (fuse_is_bad(inode))
		goto out_err;

	if (fc->cache_symlinks)
		return page_get_link_raw(dentry, inode, callback);

	err = -ECHILD;
	if (!dentry)
		goto out_err;

	folio = folio_alloc(GFP_KERNEL, 0);
	err = -ENOMEM;
	if (!folio)
		goto out_err;

	err = fuse_readlink_folio(inode, folio);
	if (err) {
		folio_put(folio);
		goto out_err;
	}

	set_delayed_call(callback, page_put_link, folio);

	return folio_address(folio);

out_err:
	return ERR_PTR(err);
}

static int fuse_dir_open(struct inode *inode, struct file *file)
{
	struct fuse_mount *fm = get_fuse_mount(inode);
	int err;

	if (fuse_is_bad(inode))
		return -EIO;

	err = generic_file_open(inode, file);
	if (err)
		return err;

	err = fuse_do_open(fm, get_node_id(inode), file, true);
	if (!err) {
		struct fuse_file *ff = file->private_data;

		/*
		 * Keep handling FOPEN_STREAM and FOPEN_NONSEEKABLE for
		 * directories for backward compatibility, though it's unlikely
		 * to be useful.
		 */
		if (ff->open_flags & (FOPEN_STREAM | FOPEN_NONSEEKABLE))
			nonseekable_open(inode, file);
		if (!(ff->open_flags & FOPEN_KEEP_CACHE))
			invalidate_inode_pages2(inode->i_mapping);
	}

	return err;
}

static int fuse_dir_release(struct inode *inode, struct file *file)
{
	fuse_release_common(file, true);

	return 0;
}

static int fuse_dir_fsync(struct file *file, loff_t start, loff_t end,
			  int datasync)
{
	struct inode *inode = file->f_mapping->host;
	struct fuse_conn *fc = get_fuse_conn(inode);
	int err;

	if (fuse_is_bad(inode))
		return -EIO;

	if (fc->no_fsyncdir)
		return 0;

	inode_lock(inode);
	err = fuse_fsync_common(file, start, end, datasync, FUSE_FSYNCDIR);
	if (err == -ENOSYS) {
		fc->no_fsyncdir = 1;
		err = 0;
	}
	inode_unlock(inode);

	return err;
}

static long fuse_dir_ioctl(struct file *file, unsigned int cmd,
			    unsigned long arg)
{
	struct fuse_conn *fc = get_fuse_conn(file->f_mapping->host);

	/* FUSE_IOCTL_DIR only supported for API version >= 7.18 */
	if (fc->minor < 18)
		return -ENOTTY;

	return fuse_ioctl_common(file, cmd, arg, FUSE_IOCTL_DIR);
}

static long fuse_dir_compat_ioctl(struct file *file, unsigned int cmd,
				   unsigned long arg)
{
	struct fuse_conn *fc = get_fuse_conn(file->f_mapping->host);

	if (fc->minor < 18)
		return -ENOTTY;

	return fuse_ioctl_common(file, cmd, arg,
				 FUSE_IOCTL_COMPAT | FUSE_IOCTL_DIR);
}

static bool update_mtime(unsigned ivalid)
{
	/* Always update if mtime is explicitly set  */
	if (ivalid & ATTR_MTIME_SET)
		return true;

	/* If it's an open(O_TRUNC) or an ftruncate(), don't update */
	if ((ivalid & ATTR_SIZE) && (ivalid & (ATTR_OPEN | ATTR_FILE)))
		return false;

	/* In all other cases update */
	return true;
}

static void iattr_to_fattr(struct mnt_idmap *idmap, struct fuse_conn *fc,
			   struct iattr *iattr, struct fuse_setattr_in *arg)
{
	unsigned ivalid = iattr->ia_valid;

	if (ivalid & ATTR_MODE)
		arg->valid |= FATTR_MODE,   arg->mode = iattr->ia_mode;

	if (ivalid & ATTR_UID) {
		kuid_t fsuid = from_vfsuid(idmap, fc->user_ns, iattr->ia_vfsuid);

		arg->valid |= FATTR_UID;
		arg->uid = from_kuid(fc->user_ns, fsuid);
	}

	if (ivalid & ATTR_GID) {
		kgid_t fsgid = from_vfsgid(idmap, fc->user_ns, iattr->ia_vfsgid);

		arg->valid |= FATTR_GID;
		arg->gid = from_kgid(fc->user_ns, fsgid);
	}

	if (ivalid & ATTR_SIZE)
		arg->valid |= FATTR_SIZE,   arg->size = iattr->ia_size;
	if (ivalid & ATTR_ATIME) {
		arg->valid |= FATTR_ATIME;
		arg->atime = iattr->ia_atime.tv_sec;
		arg->atimensec = iattr->ia_atime.tv_nsec;
		if (!(ivalid & ATTR_ATIME_SET))
			arg->valid |= FATTR_ATIME_NOW;
	}
	/* The server stamps "now" and ctime with its own clock. */
	if ((ivalid & ATTR_MTIME) && update_mtime(ivalid)) {
		arg->valid |= FATTR_MTIME;
		arg->mtime = iattr->ia_mtime.tv_sec;
		arg->mtimensec = iattr->ia_mtime.tv_nsec;
		if (!(ivalid & ATTR_MTIME_SET))
			arg->valid |= FATTR_MTIME_NOW;
	}
}

/*
 * Prevent concurrent writepages on inode
 *
 * This is done by adding a negative bias to the inode write counter
 * and waiting for all pending writes to finish.
 */
void fuse_set_nowrite(struct inode *inode)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	BUG_ON(!inode_is_locked(inode));

	spin_lock(&fi->lock);
	BUG_ON(fi->writectr < 0);
	fi->writectr += FUSE_NOWRITE;
	spin_unlock(&fi->lock);
	wait_event(fi->page_waitq, fi->writectr == FUSE_NOWRITE);
}

/*
 * Allow writepages on inode
 *
 * Remove the bias from the writecounter and send any queued
 * writepages.
 */
static void __fuse_release_nowrite(struct inode *inode)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	BUG_ON(fi->writectr != FUSE_NOWRITE);
	fi->writectr = 0;
	fuse_flush_writepages(inode);
}

void fuse_release_nowrite(struct inode *inode)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	spin_lock(&fi->lock);
	__fuse_release_nowrite(inode);
	spin_unlock(&fi->lock);
}

static void fuse_setattr_fill(struct fuse_conn *fc, struct fuse_args *args,
			      struct inode *inode,
			      struct fuse_setattr_in *inarg_p,
			      struct fuse_attr_out *outarg_p)
{
	args->opcode = FUSE_SETATTR;
	args->nodeid = get_node_id(inode);
	args->in_numargs = 1;
	args->in_args[0].size = sizeof(*inarg_p);
	args->in_args[0].value = inarg_p;
	args->out_numargs = 1;
	args->out_args[0].size = sizeof(*outarg_p);
	args->out_args[0].value = outarg_p;
}

/*
 * Flush inode->i_mtime to the server
 */
int fuse_flush_times(struct inode *inode, struct fuse_file *ff)
{
	struct fuse_mount *fm = get_fuse_mount(inode);
	FUSE_ARGS(args);
	struct fuse_setattr_in inarg;
	struct fuse_attr_out outarg;

	memset(&inarg, 0, sizeof(inarg));
	memset(&outarg, 0, sizeof(outarg));

	inarg.valid = FATTR_MTIME;
	inarg.mtime = inode_get_mtime_sec(inode);
	inarg.mtimensec = inode_get_mtime_nsec(inode);
	if (fm->fc->minor >= 23) {
		inarg.valid |= FATTR_CTIME;
		inarg.ctime = inode_get_ctime_sec(inode);
		inarg.ctimensec = inode_get_ctime_nsec(inode);
	}
	if (ff) {
		inarg.valid |= FATTR_FH;
		inarg.fh = ff->fh;
	}
	/*
	 * This is ->write_inode() flushing times the kernel owns locally, not
	 * a userspace utimes(); let the server tell the two apart.
	 */
	if (fm->fc->setattr_writeback)
		inarg.valid |= FATTR_WRITEBACK;
	fuse_setattr_fill(fm->fc, &args, inode, &inarg, &outarg);
	/* might be called from writeback, like a background request */
	args.uring_critical = true;

	return fuse_simple_request(fm, &args);
}

/*
 * Set attributes, and at the same time refresh them.
 *
 * Truncation is slightly complicated, because the 'truncate' request
 * may fail, in which case we don't want to touch the mapping.
 * vmtruncate() doesn't allow for this case, so do the rlimit checking
 * and the actual truncation by hand.
 *
 * fuse_wt_do_setattr() and fuse_wb_do_setattr() are the two cache modes
 * around the shared checks, request and exit below.
 */

/*
 * The VFS checks and, before a DAX truncate, the layout break under the
 * invalidate lock; *fault_blocked tells the caller to drop that lock.
 */
static int fuse_setattr_begin(struct mnt_idmap *idmap, struct dentry *dentry,
			      struct iattr *attr, bool *fault_blocked)
{
	struct inode *inode = d_inode(dentry);
	int err;

	if (!get_fuse_conn(inode)->default_permissions)
		attr->ia_valid |= ATTR_FORCE;

	err = setattr_prepare(idmap, dentry, attr);
	if (err)
		return err;

	if (!(attr->ia_valid & ATTR_SIZE))
		return 0;

	if (WARN_ON(!S_ISREG(inode->i_mode)))
		return -EIO;

	if (FUSE_IS_DAX(inode)) {
		filemap_invalidate_lock(inode->i_mapping);
		err = fuse_dax_break_layouts(inode, 0, -1);
		if (err) {
			filemap_invalidate_unlock(inode->i_mapping);
			return err;
		}
		*fault_blocked = true;
	}

	return 0;
}

/* Build, send and validate the SETATTR. */
static int fuse_setattr_send(struct mnt_idmap *idmap, struct inode *inode,
			     struct iattr *attr, struct file *file,
			     struct fuse_attr_out *outarg, u64 *attr_version)
{
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_conn *fc = fm->fc;
	FUSE_ARGS(args);
	struct fuse_setattr_in inarg;
	int err;

	memset(&inarg, 0, sizeof(inarg));
	memset(outarg, 0, sizeof(*outarg));
	iattr_to_fattr(idmap, fc, attr, &inarg);
	if (file) {
		struct fuse_file *ff = file->private_data;

		inarg.valid |= FATTR_FH;
		inarg.fh = ff->fh;
	}

	/* Kill suid/sgid for non-directory chown unconditionally */
	if (fc->handle_killpriv_v2 && !S_ISDIR(inode->i_mode) &&
	    attr->ia_valid & (ATTR_UID | ATTR_GID))
		inarg.valid |= FATTR_KILL_SUIDGID;

	if (attr->ia_valid & ATTR_SIZE) {
		/* For mandatory locking in truncate */
		inarg.valid |= FATTR_LOCKOWNER;
		inarg.lock_owner = fuse_lock_owner_id(fc, current->files);

		/* Kill suid/sgid for truncate only if no CAP_FSETID */
		if (fc->handle_killpriv_v2 && !capable(CAP_FSETID))
			inarg.valid |= FATTR_KILL_SUIDGID;
	}

	*attr_version = fuse_get_attr_version(fc);
	fuse_setattr_fill(fc, &args, inode, &inarg, outarg);
	err = fuse_simple_request(fm, &args);
	if (err) {
		if (err == -EINTR)
			fuse_invalidate_attr(inode);
		return err;
	}

	if (fuse_invalid_attr(&outarg->attr) ||
	    inode_wrong_type(inode, outarg->attr.mode)) {
		fuse_make_bad(inode);
		return -EIO;
	}

	return 0;
}

/*
 * Reads issued while the size was unstable may no longer raise it,
 * attribute replies may set it again, and the DAX layout block goes.
 * @new_size is the size a successful truncate left on the server, -1
 * otherwise; the size floor is set to it after the size_gen bump.
 */
static void fuse_setattr_end(struct inode *inode, bool is_truncate,
			     loff_t new_size, bool fault_blocked)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	if (is_truncate) {
		spin_lock(&fi->lock);
		fuse_bump_size_gen(fi);
		if (new_size >= 0)
			fuse_size_floor_set(fi, new_size);
		spin_unlock(&fi->lock);
	}
	clear_bit(FUSE_I_SIZE_UNSTABLE, &fi->state);
	if (fault_blocked)
		filemap_invalidate_unlock(inode->i_mapping);
}

/*
 * Drop the page cache from @size on, and the DLM records over it first,
 * under the full-range IO range lock like the NOTIFY invalidate path
 * (fuse_reverse_inval_inode()): a reader/writer that already reached
 * LOCKED state must not have the lock tree and the cache yanked mid-hold,
 * or it would repopulate the truncated range trusting a grant that no
 * longer exists.  fuse_range_lock_acquire_locked() ignores an overlapping
 * INIT range (a read/write with only a DLM request in flight), so waiting
 * here is bounded.  Blocking is also safe: the caller holds i_rwsem
 * exclusive, so no cached writer can be waiting on this range lock (the
 * write path takes i_rwsem before it, the read path never takes i_rwsem
 * at all).  See fuse_range_lock.h.
 */
static void fuse_wb_truncate_pagecache(struct inode *inode, loff_t size)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_range_lock rlock;

	fuse_range_lock_acquire_locked(fi, &rlock, 0, ~0ULL,
				       FUSE_RANGE_LOCK_WRITE);
	fuse_dlm_unlock_range(fi, size & PAGE_MASK, -1);
	truncate_pagecache(inode, size);
	invalidate_inode_pages2(inode->i_mapping);
	fuse_range_lock_release(fi, &rlock);
}

/*
 * Directories, symlinks, special files and regular files without the
 * writeback cache: the server's reply is the truth for times and size.
 */
static int fuse_wt_do_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
			      struct iattr *attr, struct file *file)
{
	struct inode *inode = d_inode(dentry);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct address_space *mapping = inode->i_mapping;
	struct fuse_attr_out outarg;
	bool is_truncate;
	bool fault_blocked = false;
	loff_t oldsize;
	u64 attr_version;
	u32 stale = 0;
	int err;

	err = fuse_setattr_begin(idmap, dentry, attr, &fault_blocked);
	if (err)
		return err;
	is_truncate = attr->ia_valid & ATTR_SIZE;

	if (attr->ia_valid & ATTR_OPEN) {
		/* This is coming from open(..., ... | O_TRUNC); */
		WARN_ON(!(attr->ia_valid & ATTR_SIZE));
		WARN_ON(attr->ia_size != 0);
		if (fc->atomic_o_trunc) {
			/*
			 * No need to send request to userspace, since actual
			 * truncation has already been done by OPEN.  But still
			 * need to truncate page cache.
			 */
			spin_lock(&fi->lock);
			i_size_write(inode, 0);
			spin_unlock(&fi->lock);
			truncate_pagecache(inode, 0);
			if (fault_blocked)
				filemap_invalidate_unlock(mapping);
			return 0;
		}
		file = NULL;
	}

	/*
	 * Without the writeback cache a folio is dirty only through a shared
	 * mapping or a staged splice copy.  Write those back before a SETATTR
	 * whose reply decides what the page cache keeps:
	 *
	 * - The server's truncate invalidates this client's page cache from
	 *   inside its SETATTR handler.  fuse_reverse_inval_inode() launders
	 *   what is still dirty, the server applies those writes after the
	 *   truncate, and the file has its old size and contents again.
	 *   fuse_wb_do_setattr() writes back first for the same reason.
	 *
	 * - The reply's size is applied as it is and the page cache truncated
	 *   to it, which would drop a staged splice copy the server has not
	 *   seen yet.
	 *
	 * The wait keeps AS_EIO for fuse_flush_common().
	 */
	if (S_ISREG(inode->i_mode) &&
	    (is_truncate || fuse_splice_staged_dirty(inode))) {
		filemap_fdatawrite(mapping);
		filemap_fdatawait_keep_errors(mapping);
	}

	if (is_truncate) {
		/* Drop read replies that may predate the truncate. */
		spin_lock(&fi->lock);
		fuse_bump_size_gen(fi);
		set_bit(FUSE_I_SIZE_UNSTABLE, &fi->state);
		spin_unlock(&fi->lock);
	}

	err = fuse_setattr_send(idmap, inode, attr, file, &outarg,
				&attr_version);
	if (err)
		goto out;

	spin_lock(&fi->lock);
	if (fi->attr_version > attr_version) {
		/*
		 * Apply attributes, for example for fsnotify_change(), but set
		 * attribute timeout to zero.  An invalidate that overtook the
		 * reply marked attributes stale after the server read them:
		 * keep them stale.
		 */
		outarg.attr_valid = outarg.attr_valid_nsec = 0;
		stale = READ_ONCE(fi->inval_mask);
	}

	write_seqcount_begin(&fi->attr_seq);
	fuse_change_attributes_common(inode, &outarg.attr, NULL,
				      ATTR_TIMEOUT(&outarg), 0, 0);
	if (stale)
		set_mask_bits(&fi->inval_mask, 0, stale);
	oldsize = inode->i_size;
	i_size_write(inode, outarg.attr.size);
	write_seqcount_end(&fi->attr_seq);
	spin_unlock(&fi->lock);

	if (S_ISREG(inode->i_mode) && oldsize != outarg.attr.size) {
		truncate_pagecache(inode, outarg.attr.size);
		invalidate_inode_pages2(mapping);
	}
out:
	fuse_setattr_end(inode, is_truncate, -1, fault_blocked);
	return err;
}

/*
 * A regular file under the writeback cache: the kernel owns the times,
 * dirty data is written out before the server sees the change, and the
 * page cache is truncated under the IO range lock once the DLM records
 * over it are gone.
 */
static int fuse_wb_do_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
			      struct iattr *attr, struct file *file)
{
	struct inode *inode = d_inode(dentry);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct address_space *mapping = inode->i_mapping;
	struct fuse_attr_out outarg;
	bool is_truncate;
	bool fault_blocked = false;
	loff_t new_size = -1;
	loff_t oldsize;
	u64 attr_version;
	u32 stale = 0;
	int err;

	err = fuse_setattr_begin(idmap, dentry, attr, &fault_blocked);
	if (err)
		return err;
	is_truncate = attr->ia_valid & ATTR_SIZE;

	if (attr->ia_valid & ATTR_OPEN) {
		/* This is coming from open(..., ... | O_TRUNC); */
		WARN_ON(!(attr->ia_valid & ATTR_SIZE));
		WARN_ON(attr->ia_size != 0);
		if (fc->atomic_o_trunc) {
			struct fuse_range_lock rlock;

			/*
			 * No need to send request to userspace, since actual
			 * truncation has already been done by OPEN.  But still
			 * need to truncate page cache.
			 *
			 * Under the range lock for the reasons given at
			 * fuse_wb_truncate_pagecache(); every DLM record
			 * goes, and i_size is set once the IO the lock waits
			 * for is done.
			 */
			fuse_range_lock_acquire_locked(fi, &rlock, 0, ~0ULL,
						       FUSE_RANGE_LOCK_WRITE);
			fuse_dlm_cache_release_locks(fi);
			spin_lock(&fi->lock);
			i_size_write(inode, 0);
			spin_unlock(&fi->lock);
			truncate_pagecache(inode, 0);
			fuse_range_lock_release(fi, &rlock);
			if (fault_blocked)
				filemap_invalidate_unlock(mapping);
			return 0;
		}
		file = NULL;
	}

	/* Flush dirty data/metadata before non-truncate SETATTR */
	if (attr->ia_valid & (ATTR_MODE | ATTR_UID | ATTR_GID |
			      ATTR_MTIME_SET | ATTR_TIMES_SET)) {
		err = write_inode_now(inode, true);
		if (err)
			goto out;
	}

	if (is_truncate) {
		/*
		 * Write dirty folios back before a truncating SETATTR, like
		 * the atomic-O_TRUNC case in fuse_wb_open(): under DLM the
		 * server's truncate revokes this client's locks, and the
		 * invalidate that follows would otherwise launder dirty
		 * folios with writes the server holds behind the same
		 * truncate.
		 */
		err = filemap_write_and_wait(mapping);
		if (err)
			goto out;

		/* Drop read replies that may predate the truncate. */
		spin_lock(&fi->lock);
		fuse_bump_size_gen(fi);
		set_bit(FUSE_I_SIZE_UNSTABLE, &fi->state);
		spin_unlock(&fi->lock);
	}

	err = fuse_setattr_send(idmap, inode, attr, file, &outarg,
				&attr_version);
	if (err)
		goto out;

	spin_lock(&fi->lock);
	if (fi->attr_version > attr_version) {
		/*
		 * Apply attributes, for example for fsnotify_change(), but set
		 * attribute timeout to zero.  An invalidate that overtook the
		 * reply marked attributes stale after the server read them:
		 * keep them stale.
		 */
		outarg.attr_valid = outarg.attr_valid_nsec = 0;
		stale = READ_ONCE(fi->inval_mask);
	}

	write_seqcount_begin(&fi->attr_seq);
	fuse_change_attributes_common(inode, &outarg.attr, NULL,
				      ATTR_TIMEOUT(&outarg), 0, 0);
	/*
	 * On an append lock connection the server reads every attribute
	 * reply under the sattr lock in PR, which pins size, blocks and times
	 * against other nodes' writes, except a setattr reply: a shipped
	 * setattr reads them under the CW the server ships back (a truncate),
	 * and a writeback setattr takes them from the server's reply while
	 * this node holds whatever it holds.  Another node may change them
	 * under a compatible lock and nothing would tell us, so keep them
	 * stale: the next stat() asks the server, which takes PR.
	 */
	if (fc->append_lock)
		stale |= FUSE_SATTR_STATX_MASK;
	if (stale)
		set_mask_bits(&fi->inval_mask, 0, stale);
	oldsize = inode->i_size;
	/* see the comment in fuse_change_attributes() */
	if (is_truncate)
		i_size_write(inode, outarg.attr.size);
	write_seqcount_end(&fi->attr_seq);
	spin_unlock(&fi->lock);

	if (is_truncate && oldsize != outarg.attr.size)
		fuse_wb_truncate_pagecache(inode, outarg.attr.size);
	/*
	 * Our own truncate set the server's size: the floor is that size now,
	 * also when it is lower.  A remote truncate after ours shows below it.
	 */
	if (is_truncate)
		new_size = outarg.attr.size;
out:
	fuse_setattr_end(inode, is_truncate, new_size, fault_blocked);
	return err;
}

/*
 * Entry for callers outside the inode operations (the direct IO rollback in
 * file.c), which do not know which mode the inode's operations were chosen
 * for.
 */
int fuse_do_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		    struct iattr *attr, struct file *file)
{
	struct inode *inode = d_inode(dentry);

	if (get_fuse_conn(inode)->writeback_cache && S_ISREG(inode->i_mode))
		return fuse_wb_do_setattr(idmap, dentry, attr, file);
	return fuse_wt_do_setattr(idmap, dentry, attr, file);
}

static int fuse_setattr_common(struct mnt_idmap *idmap, struct dentry *entry,
			       struct iattr *attr, bool is_wb)
{
	struct inode *inode = d_inode(entry);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct file *file = (attr->ia_valid & ATTR_FILE) ? attr->ia_file : NULL;
	int ret;

	if (fuse_is_bad(inode))
		return -EIO;

	if (!fuse_allow_current_process(get_fuse_conn(inode)))
		return -EACCES;

	if (attr->ia_valid & (ATTR_KILL_SUID | ATTR_KILL_SGID)) {
		attr->ia_valid &= ~(ATTR_KILL_SUID | ATTR_KILL_SGID |
				    ATTR_MODE);

		/*
		 * The only sane way to reliably kill suid/sgid is to do it in
		 * the userspace filesystem
		 *
		 * This should be done on write(), truncate() and chown().
		 */
		if (!fc->handle_killpriv && !fc->handle_killpriv_v2) {
			/*
			 * ia_mode calculation may have used stale i_mode.
			 * Refresh and recalculate.
			 */
			ret = fuse_do_getattr(idmap, inode, NULL, file, NULL);
			if (ret)
				return ret;

			attr->ia_mode = inode->i_mode;
			if (inode->i_mode & S_ISUID) {
				attr->ia_valid |= ATTR_MODE;
				attr->ia_mode &= ~S_ISUID;
			}
			if ((inode->i_mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP)) {
				attr->ia_valid |= ATTR_MODE;
				attr->ia_mode &= ~S_ISGID;
			}
		}
	}
	if (!attr->ia_valid)
		return 0;

	if (is_wb)
		ret = fuse_wb_do_setattr(idmap, entry, attr, file);
	else
		ret = fuse_wt_do_setattr(idmap, entry, attr, file);
	if (!ret) {
		/*
		 * If filesystem supports acls it may have updated acl xattrs in
		 * the filesystem, so forget cached acls for the inode.
		 */
		if (fc->posix_acl)
			forget_all_cached_acls(inode);

		/* Directory mode changed, may need to revalidate access */
		if (d_is_dir(entry) && (attr->ia_valid & ATTR_MODE))
			fuse_invalidate_entry_cache(entry);

		/* An explicit atime or a truncate supersedes the read */
		if (attr->ia_valid & (ATTR_ATIME | ATTR_SIZE))
			fuse_cached_read_clear(inode);
	}
	return ret;
}

/* Directories, symlinks, special files and writethrough regular files. */
static int fuse_wt_setattr(struct mnt_idmap *idmap, struct dentry *entry,
			   struct iattr *attr)
{
	return fuse_setattr_common(idmap, entry, attr, false);
}

/* Regular files under the writeback cache. */
static int fuse_wb_setattr(struct mnt_idmap *idmap, struct dentry *entry,
			   struct iattr *attr)
{
	return fuse_setattr_common(idmap, entry, attr, true);
}

static int fuse_getattr(struct mnt_idmap *idmap,
			const struct path *path, struct kstat *stat,
			u32 request_mask, unsigned int flags)
{
	struct inode *inode = d_inode(path->dentry);
	struct fuse_conn *fc = get_fuse_conn(inode);

	if (fuse_is_bad(inode))
		return -EIO;

	if (!fuse_allow_current_process(fc)) {
		if (!request_mask) {
			/*
			 * If user explicitly requested *nothing* then don't
			 * error out, but return st_dev only.
			 */
			stat->result_mask = 0;
			return fuse_inode_dev(inode, &stat->dev);
		}
		return -EACCES;
	}

	/*
	 * A smaller size that may be a remote truncate is applied before the
	 * stat, and again when this stat's own reply is the one that shows
	 * it (the reply itself never lowers i_size, so it reports the old
	 * size): then apply it and ask once more.  When the inode lock is
	 * taken, report the server's size and leave i_size to the next read
	 * or write.
	 */
	if ((request_mask & FUSE_SATTR_STATX_MASK) &&
	    !(flags & AT_STATX_DONT_SYNC)) {
		struct fuse_inode *fi = get_fuse_inode(inode);
		loff_t srv_size = -1;
		bool busy;
		int err = fuse_getattr_apply_shrink(inode, &busy);

		if (err)
			return err;
		err = fuse_update_get_attr(idmap, inode, NULL, stat,
					   request_mask, flags, &srv_size);
		if (err || !test_bit(FUSE_I_SHRINK_PENDING, &fi->state))
			return err;
		err = fuse_getattr_apply_shrink(inode, &busy);
		if (err)
			return err;
		if (busy) {
			if (srv_size >= 0 && srv_size < stat->size)
				stat->size = srv_size;
			return 0;
		}
	}

	return fuse_update_get_attr(idmap, inode, NULL, stat, request_mask, flags,
				    NULL);
}

static const struct inode_operations fuse_dir_inode_operations = {
	.lookup		= fuse_lookup,
	.mkdir		= fuse_mkdir,
	.symlink	= fuse_symlink,
	.unlink		= fuse_unlink,
	.rmdir		= fuse_rmdir,
	.rename		= fuse_rename2,
	.link		= fuse_link,
	.setattr	= fuse_wt_setattr,
	.create		= fuse_create,
	.atomic_open	= fuse_atomic_open,
	.tmpfile	= fuse_tmpfile,
	.mknod		= fuse_mknod,
	.permission	= fuse_permission,
	.getattr	= fuse_getattr,
	.listxattr	= fuse_listxattr,
	.get_inode_acl	= fuse_get_inode_acl,
	.get_acl	= fuse_get_acl,
	.set_acl	= fuse_set_acl,
	.fileattr_get	= fuse_fileattr_get,
	.fileattr_set	= fuse_fileattr_set,
};

static const struct file_operations fuse_dir_operations = {
	.llseek		= generic_file_llseek,
	.read		= generic_read_dir,
	.iterate_shared	= fuse_readdir,
	.open		= fuse_dir_open,
	.release	= fuse_dir_release,
	.fsync		= fuse_dir_fsync,
	.unlocked_ioctl	= fuse_dir_ioctl,
	.compat_ioctl	= fuse_dir_compat_ioctl,
};

/* Special files, and regular files without the writeback cache. */
static const struct inode_operations fuse_wt_common_inode_operations = {
	.setattr	= fuse_wt_setattr,
	.permission	= fuse_permission,
	.getattr	= fuse_getattr,
	.listxattr	= fuse_listxattr,
	.get_inode_acl	= fuse_get_inode_acl,
	.get_acl	= fuse_get_acl,
	.set_acl	= fuse_set_acl,
	.fileattr_get	= fuse_fileattr_get,
	.fileattr_set	= fuse_fileattr_set,
};

/* Regular files under the writeback cache. */
static const struct inode_operations fuse_wb_common_inode_operations = {
	.setattr	= fuse_wb_setattr,
	.permission	= fuse_permission,
	.getattr	= fuse_getattr,
	.listxattr	= fuse_listxattr,
	.get_inode_acl	= fuse_get_inode_acl,
	.get_acl	= fuse_get_acl,
	.set_acl	= fuse_set_acl,
	.fileattr_get	= fuse_fileattr_get,
	.fileattr_set	= fuse_fileattr_set,
};

static const struct inode_operations fuse_symlink_inode_operations = {
	.setattr	= fuse_wt_setattr,
	.get_link	= fuse_get_link,
	.getattr	= fuse_getattr,
	.listxattr	= fuse_listxattr,
};

void fuse_init_common(struct inode *inode)
{
	struct fuse_conn *fc = get_fuse_conn(inode);

	/*
	 * Only a regular file has a page cache to write back; the mode is
	 * known from the INIT reply, so it is decided here once.
	 */
	if (S_ISREG(inode->i_mode) && fc->writeback_cache)
		inode->i_op = &fuse_wb_common_inode_operations;
	else
		inode->i_op = &fuse_wt_common_inode_operations;
}

void fuse_init_dir(struct inode *inode)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	inode->i_op = &fuse_dir_inode_operations;
	inode->i_fop = &fuse_dir_operations;

	spin_lock_init(&fi->rdc.lock);
	fi->rdc.cached = false;
	fi->rdc.size = 0;
	fi->rdc.pos = 0;
	fi->rdc.version = 0;
}

static int fuse_symlink_read_folio(struct file *null, struct folio *folio)
{
	int err = fuse_readlink_folio(folio->mapping->host, folio);

	if (!err)
		folio_mark_uptodate(folio);

	folio_unlock(folio);

	return err;
}

static const struct address_space_operations fuse_symlink_aops = {
	.read_folio	= fuse_symlink_read_folio,
};

void fuse_init_symlink(struct inode *inode)
{
	inode->i_op = &fuse_symlink_inode_operations;
	inode->i_data.a_ops = &fuse_symlink_aops;
	inode_nohighmem(inode);
}
