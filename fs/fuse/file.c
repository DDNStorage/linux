/*
  FUSE: Filesystem in Userspace
  Copyright (C) 2001-2008  Miklos Szeredi <miklos@szeredi.hu>

  This program can be distributed under the terms of the GNU GPL.
  See the file COPYING.
*/

#include "fuse_i.h"
#include "fuse_dlm_cache.h"
#include "fuse_qlease.h"
#include "fuse_trace.h"
#include "dev_uring_i.h"
#include "fuse_gds.h"

#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/module.h>
#include <linux/swap.h>
#include <linux/falloc.h>
#include <linux/uio.h>
#include <linux/fs.h>
#include <linux/filelock.h>
#include <linux/splice.h>
#include <linux/delay.h>
#include <linux/task_io_accounting_ops.h>
#include <linux/iomap.h>
#include <linux/uaccess.h>
#include <linux/sizes.h>

int sb_init_dio_done_wq(struct super_block *sb);

/*
 * Helper function to initialize fuse_args for OPEN/OPENDIR operations
 */
void fuse_open_args_fill(struct fuse_args *args, u64 nodeid, int opcode,
			 struct fuse_open_in *inarg, struct fuse_open_out *outarg)
{
	args->opcode = opcode;
	args->nodeid = nodeid;
	args->in_numargs = 1;
	args->in_args[0].size = sizeof(*inarg);
	args->in_args[0].value = inarg;
	args->out_numargs = 1;
	args->out_args[0].size = sizeof(*outarg);
	args->out_args[0].value = outarg;
}

/*
 * Helper function to initialize fuse_args for GETATTR operations
 */
void fuse_getattr_args_fill(struct fuse_args *args, u64 nodeid,
			     struct fuse_getattr_in *inarg,
			     struct fuse_attr_out *outarg)
{
	args->opcode = FUSE_GETATTR;
	args->nodeid = nodeid;
	args->in_numargs = 1;
	args->in_args[0].size = sizeof(*inarg);
	args->in_args[0].value = inarg;
	args->out_numargs = 1;
	args->out_args[0].size = sizeof(*outarg);
	args->out_args[0].value = outarg;
}

static int fuse_send_open(struct fuse_mount *fm, u64 nodeid,
			  unsigned int open_flags, int opcode,
			  struct fuse_open_out *outargp)
{
	struct fuse_open_in inarg;
	FUSE_ARGS(args);

	memset(&inarg, 0, sizeof(inarg));
	inarg.flags = open_flags & ~(O_CREAT | O_EXCL | O_NOCTTY);
	if (!fm->fc->atomic_o_trunc)
		inarg.flags &= ~O_TRUNC;

	if (fm->fc->handle_killpriv_v2 &&
	    (inarg.flags & O_TRUNC) && !capable(CAP_FSETID)) {
		inarg.open_flags |= FUSE_OPEN_KILL_SUIDGID;
	}

	fuse_open_args_fill(&args, nodeid, opcode, &inarg, outargp);

	return fuse_simple_request(fm, &args);
}

struct fuse_file *fuse_file_alloc(struct fuse_mount *fm, bool release)
{
	struct fuse_file *ff;

	ff = kzalloc_obj(struct fuse_file, GFP_KERNEL_ACCOUNT);
	if (unlikely(!ff))
		return NULL;

	ff->fm = fm;
	if (release) {
		ff->args = kzalloc_obj(*ff->args, GFP_KERNEL_ACCOUNT);
		if (!ff->args) {
			kfree(ff);
			return NULL;
		}
	}

	INIT_LIST_HEAD(&ff->write_entry);
	refcount_set(&ff->count, 1);
	RB_CLEAR_NODE(&ff->polled_node);
	init_waitqueue_head(&ff->poll_wait);

	ff->kh = atomic64_inc_return(&fm->fc->khctr);

	return ff;
}

void fuse_file_free(struct fuse_file *ff)
{
	kfree(ff->args);
	kfree(ff);
}

static struct fuse_file *fuse_file_get(struct fuse_file *ff)
{
	refcount_inc(&ff->count);
	return ff;
}

static void fuse_release_end(struct fuse_mount *fm, struct fuse_args *args,
			     int error)
{
	struct fuse_release_args *ra = container_of(args, typeof(*ra), args);

	iput(ra->inode);
	kfree(ra);
}

static void fuse_file_put(struct fuse_file *ff, bool sync)
{
	if (refcount_dec_and_test(&ff->count)) {
		struct fuse_release_args *ra = &ff->args->release_args;
		struct fuse_args *args = (ra ? &ra->args : NULL);

		if (ra && ra->inode)
			fuse_file_io_release(ff, ra->inode);

		if (!args) {
			/* Do nothing when server does not implement 'opendir' */
		} else if (args->opcode == FUSE_RELEASE && ff->fm->fc->no_open) {
			fuse_release_end(ff->fm, args, 0);
		} else if (sync) {
			fuse_simple_request(ff->fm, args);
			fuse_release_end(ff->fm, args, 0);
		} else {
			args->end = fuse_release_end;
			if (fuse_simple_background(ff->fm, args,
						   GFP_KERNEL | __GFP_NOFAIL))
				fuse_release_end(ff->fm, args, -ENOTCONN);
		}
		kfree(ff);
	}
}

static int fuse_compound_open_getattr(struct fuse_mount *fm, u64 nodeid,
				      int flags, int opcode,
				      struct fuse_file *ff,
				      struct fuse_attr_out *outattrp,
				      struct fuse_open_out *outopenp)
{
	struct fuse_compound_req *compound;
	struct fuse_args open_args = {};
	struct fuse_args getattr_args = {};
	struct fuse_open_in open_in = {};
	struct fuse_getattr_in getattr_in = {};
	int err;

	compound = fuse_compound_alloc(fm, 0);
	if (IS_ERR(compound))
		return PTR_ERR(compound);

	open_in.flags = flags & ~(O_CREAT | O_EXCL | O_NOCTTY);
	if (!fm->fc->atomic_o_trunc)
		open_in.flags &= ~O_TRUNC;

	if (fm->fc->handle_killpriv_v2 &&
	    (open_in.flags & O_TRUNC) && !capable(CAP_FSETID))
		open_in.open_flags |= FUSE_OPEN_KILL_SUIDGID;

	fuse_open_args_fill(&open_args, nodeid, opcode, &open_in, outopenp);

	err = fuse_compound_add(compound, &open_args);
	if (err)
		goto out;

	fuse_getattr_args_fill(&getattr_args, nodeid, &getattr_in, outattrp);

	err = fuse_compound_add(compound, &getattr_args);
	if (err)
		goto out;

	err = fuse_compound_send(compound);
	if (err)
		goto out;

	err = fuse_compound_get_error(compound, 0);
	if (err)
		goto out;

	err = fuse_compound_get_error(compound, 1);
	if (err)
		goto out;

	ff->fh = outopenp->fh;
	ff->open_flags = outopenp->open_flags;

out:
	kfree(compound);
	return err;
}

struct fuse_file *fuse_file_open(struct fuse_mount *fm, u64 nodeid,
				struct inode *inode,
				unsigned int open_flags, bool isdir)
{
	struct fuse_conn *fc = fm->fc;
	struct fuse_file *ff;
	int opcode = isdir ? FUSE_OPENDIR : FUSE_OPEN;
	bool open = isdir ? !fc->no_opendir : !fc->no_open;
	bool release = !isdir || open;

	/*
	 * ff->args->release_args still needs to be allocated (so we can hold an
	 * inode reference while there are pending inflight file operations when
	 * ->release() is called, see fuse_prepare_release()) even if
	 * fc->no_open is set else it becomes possible for reclaim to deadlock
	 * if while servicing the readahead request the server triggers reclaim
	 * and reclaim evicts the inode of the file being read ahead.
	 */
	ff = fuse_file_alloc(fm, release);
	if (!ff)
		return ERR_PTR(-ENOMEM);

	ff->fh = 0;
	/* Default for no-open */
	ff->open_flags = FOPEN_KEEP_CACHE | (isdir ? FOPEN_CACHE_DIR : 0);
	if (open) {
		/* Store outarg for fuse_finish_open() */
		struct fuse_open_out *outargp = &ff->args->open_outarg;
		int err = -ENOSYS;
 
		if (inode && fc->compound_open_getattr) {
			
			struct fuse_attr_out attr_outarg;

			err = fuse_compound_open_getattr(fm, nodeid, open_flags,
							 opcode, ff,
							 &attr_outarg, outargp);
			if (err == -ENOSYS)
				fc->compound_open_getattr = 0;
			if (!err) {
				/* before the cached values are swapped in */
				ff->args->attr_outarg = attr_outarg;
				ff->args->attr_fetched = true;
				fuse_change_attributes(inode, &attr_outarg.attr,
						       NULL,
						       ATTR_TIMEOUT(&attr_outarg),
						       fuse_get_attr_version(fc));
			}
		}
		if (err == -ENOSYS) {
			err = fuse_send_open(fm, nodeid, open_flags, opcode, outargp);
			if (!err) {
				ff->fh = outargp->fh;
				ff->open_flags = outargp->open_flags;
			}
		}

		if (err) {
			if (err != -ENOSYS) {
				/* err is not ENOSYS */
				fuse_file_free(ff);
				return ERR_PTR(err);
			} else {
				/* we don't have open */
				if (isdir) {
					/* No release needed */
					kfree(ff->args);
					ff->args = NULL;
					fc->no_opendir = 1;
				} else {
					fc->no_open = 1;
				}
			}
		}
	}

	if (isdir)
		ff->open_flags &= ~FOPEN_DIRECT_IO;

	ff->nodeid = nodeid;

	return ff;
}

int fuse_do_open(struct fuse_mount *fm, u64 nodeid, struct file *file,
		 bool isdir)
{
	struct fuse_file *ff = fuse_file_open(fm, nodeid, file_inode(file), file->f_flags, isdir);

	if (!IS_ERR(ff))
		file->private_data = ff;
	return PTR_ERR_OR_ZERO(ff);
}
EXPORT_SYMBOL_GPL(fuse_do_open);

static void fuse_link_write_file(struct file *file)
{
	struct inode *inode = file_inode(file);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_file *ff = file->private_data;
	/*
	 * file may be written through mmap, so chain it onto the
	 * inodes's write_file list
	 */
	spin_lock(&fi->lock);
	if (list_empty(&ff->write_entry))
		list_add(&ff->write_entry, &fi->write_files);
	spin_unlock(&fi->lock);
}

#ifdef CONFIG_FUSE_PASSTHROUGH
static const struct file_operations fuse_wt_passthrough_file_operations;
static const struct file_operations fuse_wb_passthrough_file_operations;

/*
 * Passthrough is decided per open, by the FUSE_OPEN reply, so the file
 * swaps to the passthrough operations of its cache mode once the backing
 * file is set up.
 */
static void fuse_passthrough_set_fops(struct file *file, struct fuse_conn *fc)
{
	replace_fops(file, fc->writeback_cache ?
		     &fuse_wb_passthrough_file_operations :
		     &fuse_wt_passthrough_file_operations);
}
#else
static void fuse_passthrough_set_fops(struct file *file, struct fuse_conn *fc)
{
}
#endif

int fuse_finish_open(struct inode *inode, struct file *file)
{
	struct fuse_file *ff = file->private_data;
	struct fuse_conn *fc = get_fuse_conn(inode);
	int err;

	err = fuse_file_io_open(file, inode);
	if (err)
		return err;

	if (fuse_file_passthrough(ff))
		fuse_passthrough_set_fops(file, fc);

	if (ff->open_flags & FOPEN_STREAM)
		stream_open(inode, file);
	else if (ff->open_flags & FOPEN_NONSEEKABLE)
		nonseekable_open(inode, file);

	ff->write_wb_err = file->f_wb_err;

	if ((file->f_mode & FMODE_WRITE) && fc->writeback_cache)
		fuse_link_write_file(file);

	return 0;
}

/*
 * The server truncated and stamped the file on FUSE_OPEN; its time stamps
 * are taken once the page cache is emptied (fuse_truncate_server_times()),
 * never set locally, where they would be flushed back over the server's.
 */
static void fuse_truncate_update_attr(struct inode *inode)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);

	spin_lock(&fi->lock);
	fi->attr_version = atomic64_inc_return(&fc->attr_version);
	i_size_write(inode, 0);
	/*
	 * A truncate, like the one in fuse_wb_do_setattr(): a size reply sent
	 * before it must not raise i_size back (fuse_size_raise_ok()), and
	 * the server's size is 0 now, the floor too.
	 */
	fuse_bump_size_gen(fi);
	fuse_size_floor_set(fi, 0);
	spin_unlock(&fi->lock);
	fuse_invalidate_attr_mask(inode, FUSE_STATX_MODSIZE);
}

/*
 * Common prologue of ->open: the VFS checks, and the write access that
 * handle_truncate() would otherwise take after the server has already
 * truncated on FUSE_OPEN (before it checks for a running executable).
 */
static int fuse_open_begin(struct inode *inode, struct file *file,
			   bool is_truncate)
{
	int err;

	if (fuse_is_bad(inode))
		return -EIO;

	err = generic_file_open(inode, file);
	if (err)
		return err;

	if (is_truncate) {
		err = get_write_access(inode);
		if (err)
			return err;
	}

	return 0;
}

/* Send FUSE_OPEN and set the file up on success. */
static int fuse_open_send(struct inode *inode, struct file *file,
			  bool is_truncate)
{
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	int err;

	err = fuse_do_open(fm, get_node_id(inode), file, false);
	if (err)
		return err;

	err = fuse_finish_open(inode, file);
	if (err)
		fuse_sync_release(fi, file->private_data, file->f_flags);
	else if (is_truncate)
		fuse_truncate_update_attr(inode);

	return err;
}

/* Bring the page cache in line with the file the server just opened. */
static void fuse_open_finish_cache(struct inode *inode, struct file *file,
				   bool is_truncate)
{
	struct fuse_file *ff = file->private_data;

	if (is_truncate) {
		truncate_pagecache(inode, 0);
		fuse_truncate_server_times(inode, file);
		fuse_cached_read_clear(inode);
	} else if (!(ff->open_flags & FOPEN_KEEP_CACHE)) {
		invalidate_inode_pages2(inode->i_mapping);
	}
}

/*
 * Whether the inode is DAX is fixed when it is set up, so the DAX opens
 * pass it as a constant rather than testing the inode.
 */
static int __fuse_wt_open(struct inode *inode, struct file *file, bool dax)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	int err;
	bool is_truncate = (file->f_flags & O_TRUNC) && fc->atomic_o_trunc;
	bool dax_truncate = is_truncate && dax;

	err = fuse_open_begin(inode, file, is_truncate);
	if (err)
		return err;

	if (dax_truncate) {
		inode_lock(inode);
		filemap_invalidate_lock(inode->i_mapping);
		err = fuse_dax_break_layouts(inode, 0, -1);
		if (err)
			goto out_inode_unlock;
		fuse_set_nowrite(inode);
	}

	err = fuse_open_send(inode, file, is_truncate);

	if (dax_truncate)
		fuse_release_nowrite(inode);

	if (!err)
		fuse_open_finish_cache(inode, file, is_truncate);
out_inode_unlock:
	if (dax_truncate) {
		filemap_invalidate_unlock(inode->i_mapping);
		inode_unlock(inode);
	}
	if (is_truncate)
		put_write_access(inode);

	return err;
}

static int __fuse_wb_open(struct inode *inode, struct file *file, bool dax)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_range_lock rlock;
	int err;
	bool is_truncate = (file->f_flags & O_TRUNC) && fc->atomic_o_trunc;
	bool dax_truncate = is_truncate && dax;

	err = fuse_open_begin(inode, file, is_truncate);
	if (err)
		return err;

	if (is_truncate)
		inode_lock(inode);

	/*
	 * Write dirty folios back before FUSE_OPEN truncates on the server.
	 * Under DLM that truncate revokes this client's locks, and the
	 * NOTIFY_INVAL_INODE it triggers would have to launder any folio
	 * still dirty: a write the server holds behind the same truncate,
	 * while the truncate waits for the invalidate to finish.  i_rwsem
	 * keeps cached writers from redirtying the cache until the OPEN.
	 */
	if (is_truncate) {
		err = filemap_write_and_wait(inode->i_mapping);
		if (err)
			goto out_inode_unlock;
	}

	if (dax_truncate) {
		filemap_invalidate_lock(inode->i_mapping);
		err = fuse_dax_break_layouts(inode, 0, -1);
		if (err)
			goto out_invalidate_unlock;
	}

	if (is_truncate) {
		err = fuse_range_lock_acquire_init(fi, &rlock, 0, ~0ULL,
						   FUSE_RANGE_LOCK_WRITE);
		if (err)
			goto out_invalidate_unlock;
	}

	err = fuse_open_send(inode, file, is_truncate);

	if (is_truncate)
		fuse_range_lock_release(fi, &rlock);

	if (!err)
		fuse_open_finish_cache(inode, file, is_truncate);
out_invalidate_unlock:
	if (dax_truncate)
		filemap_invalidate_unlock(inode->i_mapping);
out_inode_unlock:
	if (is_truncate) {
		inode_unlock(inode);
		put_write_access(inode);
	}

	return err;
}

static int fuse_wt_open(struct inode *inode, struct file *file)
{
	return __fuse_wt_open(inode, file, false);
}

static int fuse_wb_open(struct inode *inode, struct file *file)
{
	return __fuse_wb_open(inode, file, false);
}

#ifdef CONFIG_FUSE_DAX
static int fuse_wt_dax_open(struct inode *inode, struct file *file)
{
	return __fuse_wt_open(inode, file, true);
}

static int fuse_wb_dax_open(struct inode *inode, struct file *file)
{
	return __fuse_wb_open(inode, file, true);
}
#endif

static void fuse_prepare_release(struct fuse_inode *fi, struct fuse_file *ff,
				 unsigned int flags, int opcode, bool sync)
{
	struct fuse_conn *fc = ff->fm->fc;
	struct fuse_release_args *ra = &ff->args->release_args;

	if (fuse_file_passthrough(ff))
		fuse_passthrough_release(ff, fuse_inode_backing(fi));

	/* Inode is NULL on error path of fuse_create_open() */
	if (likely(fi)) {
		spin_lock(&fi->lock);
		list_del(&ff->write_entry);
		/*
		 * Leave forced direct IO mode once the last writer is gone: with
		 * no local writer left there is no cached-write contention with
		 * the remote modifier that triggered the switch.  Restore
		 * FUSE_I_CACHE_IO_MODE for any frozen cached opens.
		 */
		if (test_bit(FUSE_I_FORCE_DIO, &fi->state) &&
		    list_empty(&fi->write_files)) {
			clear_bit(FUSE_I_FORCE_DIO, &fi->state);
			if (fi->iocachectr > 0)
				set_bit(FUSE_I_CACHE_IO_MODE, &fi->state);
		}
		spin_unlock(&fi->lock);
	}
	spin_lock(&fc->lock);
	if (!RB_EMPTY_NODE(&ff->polled_node))
		rb_erase(&ff->polled_node, &fc->polled_files);
	spin_unlock(&fc->lock);

	wake_up_interruptible_all(&ff->poll_wait);

	if (!ra)
		return;

	/* ff->args was used for open outarg */
	memset(ff->args, 0, sizeof(*ff->args));
	ra->inarg.fh = ff->fh;
	ra->inarg.flags = flags;
	/* The first release after the read reports it */
	if (fi && S_ISREG(fi->inode.i_mode) && xchg(&fi->cached_read, false))
		ra->inarg.release_flags |= FUSE_RELEASE_CACHED_READ;
	ra->args.in_numargs = 1;
	ra->args.in_args[0].size = sizeof(struct fuse_release_in);
	ra->args.in_args[0].value = &ra->inarg;
	ra->args.opcode = opcode;
	ra->args.nodeid = ff->nodeid;
	ra->args.force = true;
	ra->args.nocreds = true;

	/*
	 * Hold inode until release is finished.
	 * From fuse_sync_release() the refcount is 1 and everything's
	 * synchronous, so we are fine with not doing igrab() here.
	 */
	ra->inode = sync ? NULL : igrab(&fi->inode);
}

void fuse_file_release(struct inode *inode, struct fuse_file *ff,
		       unsigned int open_flags, fl_owner_t id, bool isdir)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_release_args *ra = &ff->args->release_args;
	int opcode = isdir ? FUSE_RELEASEDIR : FUSE_RELEASE;
	bool was_force_dio = test_bit(FUSE_I_FORCE_DIO, &fi->state);

	fuse_prepare_release(fi, ff, open_flags, opcode, false);

	/*
	 * If this release dropped the last writer, fuse_prepare_release()
	 * cleared the forced-direct-IO latch (under fi->lock).  Drop any clean
	 * folios a read racing the latch may have repopulated so they cannot be
	 * served stale once caching mode resumes.  No inode lock or IO range
	 * lock taken: release may run on the fuse server thread (async fput
	 * from aio completion), where blocking on a contended inode lock could
	 * stall the connection.  Writes were routed direct while latched, so
	 * only clean folios exist and this invalidate is server-free; the last
	 * writer is gone, so no forced-dio writer can race the drop.
	 */
	if (was_force_dio && !test_bit(FUSE_I_FORCE_DIO, &fi->state))
		invalidate_inode_pages2(inode->i_mapping);

	if (ra && ff->flock) {
		ra->inarg.release_flags |= FUSE_RELEASE_FLOCK_UNLOCK;
		ra->inarg.lock_owner = fuse_lock_owner_id(ff->fm->fc, id);
	}

	/*
	 * Normally this will send the RELEASE request, however if
	 * some asynchronous READ or WRITE requests are outstanding,
	 * the sending will be delayed.
	 *
	 * Make the release synchronous if this is a fuseblk mount,
	 * synchronous RELEASE is allowed (and desirable) in this case
	 * because the server can be trusted not to screw up.
	 *
	 * Always use the asynchronous file put because the current thread
	 * might be the fuse server.  This can happen if a process starts some
	 * aio and closes the fd before the aio completes.  Since aio takes its
	 * own ref to the file, the IO completion has to drop the ref, which is
	 * how the fuse server can end up closing its clients' files.
	 */
	fuse_file_put(ff, false);
}

void fuse_release_common(struct file *file, bool isdir)
{
	fuse_file_release(file_inode(file), file->private_data, file->f_flags,
			  (fl_owner_t) file, isdir);
}

static int fuse_wt_release(struct inode *inode, struct file *file)
{
	fuse_release_common(file, false);

	/* return value is ignored by VFS */
	return 0;
}

static int fuse_wb_release(struct inode *inode, struct file *file)
{
	/*
	 * Dirty pages might remain despite write_inode_now() call from
	 * fuse_wb_flush() due to writes racing with the close.
	 */
	write_inode_now(inode, 1);

	return fuse_wt_release(inode, file);
}

void fuse_sync_release(struct fuse_inode *fi, struct fuse_file *ff,
		       unsigned int flags)
{
	WARN_ON(refcount_read(&ff->count) > 1);
	fuse_prepare_release(fi, ff, flags, FUSE_RELEASE, true);
	fuse_file_put(ff, true);
}
EXPORT_SYMBOL_GPL(fuse_sync_release);

/*
 * Scramble the ID space with XTEA, so that the value of the files_struct
 * pointer is not exposed to userspace.
 */
u64 fuse_lock_owner_id(struct fuse_conn *fc, fl_owner_t id)
{
	u32 *k = fc->scramble_key;
	u64 v = (unsigned long) id;
	u32 v0 = v;
	u32 v1 = v >> 32;
	u32 sum = 0;
	int i;

	for (i = 0; i < 32; i++) {
		v0 += ((v1 << 4 ^ v1 >> 5) + v1) ^ (sum + k[sum & 3]);
		sum += 0x9E3779B9;
		v1 += ((v0 << 4 ^ v0 >> 5) + v0) ^ (sum + k[sum>>11 & 3]);
	}

	return (u64) v0 + ((u64) v1 << 32);
}

struct fuse_writepage_args {
	struct fuse_io_args ia;
	struct list_head queue_entry;
	struct rb_node writepages_entry;
	struct inode *inode;
	struct fuse_sync_bucket *bucket;
};

static pgoff_t fuse_wpa_index(struct fuse_writepage_args *wpa)
{
	return wpa->ia.write.in.offset >> PAGE_SHIFT;
}

/* Pages the WRITE covers, from its byte range: a folio may be large */
static pgoff_t fuse_wpa_pages(struct fuse_writepage_args *wpa)
{
	struct fuse_args_pages *ap = &wpa->ia.ap;
	unsigned int last = ap->num_folios - 1;
	loff_t end = folio_pos(ap->folios[last]) + ap->descs[last].offset +
		     ap->descs[last].length;

	return ((end - 1) >> PAGE_SHIFT) - fuse_wpa_index(wpa) + 1;
}

/*
 * A queued or in-flight writepage overlapping [idx_from, idx_to], the one with
 * the lowest index, or NULL. Writepages never overlap each other: a folio stays
 * under writeback until its WRITE is answered. Called with fi->lock held.
 */
static struct fuse_writepage_args *fuse_find_writeback(struct fuse_inode *fi,
						       pgoff_t idx_from,
						       pgoff_t idx_to)
{
	struct rb_node *n = fi->writepages.rb_node;
	struct fuse_writepage_args *found = NULL;

	while (n) {
		struct fuse_writepage_args *wpa;
		pgoff_t curr;

		wpa = rb_entry(n, struct fuse_writepage_args, writepages_entry);
		curr = fuse_wpa_index(wpa);
		if (idx_from >= curr + fuse_wpa_pages(wpa)) {
			n = n->rb_right;
		} else if (idx_to < curr) {
			n = n->rb_left;
		} else {
			found = wpa;
			n = n->rb_left;
		}
	}

	return found;
}

/* Called with fi->lock held, before the wpa is queued for sending */
static void fuse_writepages_insert(struct fuse_inode *fi,
				   struct fuse_writepage_args *wpa)
{
	struct rb_node **p = &fi->writepages.rb_node, *parent = NULL;
	pgoff_t idx = fuse_wpa_index(wpa);
	pgoff_t idx_end = idx + fuse_wpa_pages(wpa) - 1;

	while (*p) {
		struct fuse_writepage_args *curr;
		pgoff_t curr_idx;

		parent = *p;
		curr = rb_entry(parent, struct fuse_writepage_args, writepages_entry);
		curr_idx = fuse_wpa_index(curr);
		/* Writepages never overlap, see fuse_find_writeback() */
		WARN_ON_ONCE(idx <= curr_idx + fuse_wpa_pages(curr) - 1 &&
			     curr_idx <= idx_end);
		if (idx < curr_idx)
			p = &parent->rb_left;
		else
			p = &parent->rb_right;
	}
	rb_link_node(&wpa->writepages_entry, parent, p);
	rb_insert_color(&wpa->writepages_entry, &fi->writepages);
}

/* writepages promoted per hold of fi->lock */
#define FUSE_PROMOTE_BATCH	64

/*
 * Someone is about to wait for the writeback of [start, end]: a DLM revoke
 * between filemap_fdatawrite_range() and filemap_fdatawait_range*() over its
 * range (FUSE_PROMOTE_REVOKE), or a task in fuse_wait_on_folio_writeback() for
 * one folio, which may hold the IO range lock a revoke needs
 * (FUSE_PROMOTE_PAGE_WAIT). Move the queued WRITEs of that range to the
 * priority list of their io-uring queue, so the waiter waits for them and for
 * the other requests a task waits on, not for the whole writeback backlog of
 * the connection (RED-57013). Promoted WRITEs keep their relative order: they
 * are moved from the lowest index up. A long range is walked in batches,
 * dropping fi->lock in between, so the caller must be able to sleep. @reason
 * only tells the fuse_writeback_promote tracepoint which caller it was.
 */
void fuse_writeback_promote(struct inode *inode, loff_t start, loff_t end,
			    unsigned int reason)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	pgoff_t idx_from = start >> PAGE_SHIFT;
	pgoff_t idx_to = end >> PAGE_SHIFT;
	unsigned int found = 0, moved_ready = 0, moved_crit = 0, queued = 0;
	unsigned int busy = 0, none = 0, unsent = 0, batch = 0;
	struct fuse_writepage_args *wpa;
	struct rb_node *n;

	spin_lock(&fi->lock);
	wpa = fuse_find_writeback(fi, idx_from, idx_to);
	/* lowest index first: promoted WRITEs are served in the order moved */
	while (wpa && fuse_wpa_index(wpa) <= idx_to) {
		struct fuse_req *req;

		found++;
		/* stable under fi->lock; READ_ONCE pairs with fuse_args_to_req() */
		req = READ_ONCE(wpa->ia.ap.args.req);
		/*
		 * Not sent yet: on fi->queued_writes while fuse_set_nowrite()
		 * holds writes back for fsync or truncate. It is sent at the
		 * tail of the backlog when fuse_release_nowrite() lets go, and
		 * is not promoted. Rare; the tracepoint counts it as unsent.
		 */
		if (!req) {
			unsent++;
			goto next;
		}
		switch (fuse_uring_promote_req(req)) {
		case FUSE_URING_PROMOTED_READY:
			moved_ready++;
			break;
		case FUSE_URING_PROMOTED_CRIT:
			moved_crit++;
			break;
		case FUSE_URING_PROMOTE_QUEUED:
			queued++;
			break;
		case FUSE_URING_PROMOTE_BUSY:
			busy++;
			break;
		default:
			none++;
			break;
		}
next:
		/*
		 * A revoke of a latched inode covers the whole file. Let go of
		 * fi->lock between batches and find the rest again by index.
		 */
		if (++batch == FUSE_PROMOTE_BATCH) {
			pgoff_t next_idx = fuse_wpa_index(wpa) +
					   fuse_wpa_pages(wpa);

			batch = 0;
			spin_unlock(&fi->lock);
			cond_resched();
			spin_lock(&fi->lock);
			wpa = next_idx <= idx_to ?
				fuse_find_writeback(fi, next_idx, idx_to) : NULL;
			continue;
		}
		n = rb_next(&wpa->writepages_entry);
		wpa = n ? rb_entry(n, struct fuse_writepage_args,
				   writepages_entry) : NULL;
	}
	spin_unlock(&fi->lock);
	trace_fuse_writeback_promote(inode, reason, idx_from, idx_to, found,
				 moved_ready, moved_crit, queued, busy, none,
				 unsent);
}

static void fuse_wait_on_folio_writeback(struct inode *inode,
					 struct folio *folio)
{
	struct fuse_conn *fc = get_fuse_conn(inode);

	/*
	 * Whoever waits here may hold the IO range lock a DLM revoke needs,
	 * so the WRITE of this folio jumps the writeback backlog (RED-57013).
	 */
	if (folio_test_writeback(folio) && fc->writeback_cache)
		fuse_writeback_promote(inode, folio_pos(folio),
				       folio_pos(folio) + folio_size(folio) - 1,
				       FUSE_PROMOTE_PAGE_WAIT);
	folio_wait_writeback(folio);
}

/*
 * Wait for all pending writepages on the inode to finish.
 *
 * This is currently done by blocking further writes with FUSE_NOWRITE
 * and waiting for all sent writes to complete.
 *
 * This must be called under i_mutex, otherwise the FUSE_NOWRITE usage
 * could conflict with truncation.
 */
static void fuse_sync_writes(struct inode *inode)
{
	fuse_set_nowrite(inode);
	fuse_release_nowrite(inode);
}

/*
 * Write the inode out and send FUSE_FLUSH.  Dirty folios exist in both
 * modes: writethrough gets them from shared mappings.
 */
/*
 * Once what a copy staged is on the server, a dirty folio left in the mapping
 * is one a shared mapping dirtied, which takes the server's size and mtime as
 * it did before any copy.  Holding the stager claim keeps a copy from staging
 * while the mapping is checked.
 */
static void fuse_splice_stage_done(struct inode *inode)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	if (!test_bit(FUSE_I_SPLICE_STAGED, &fi->state) ||
	    cmpxchg(&fi->splice_stager, NULL, current))
		return;

	if (!mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
	    !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))
		clear_bit(FUSE_I_SPLICE_STAGED, &fi->state);
	/* Orders the clear_bit() before the set_bit() of the next claim. */
	smp_store_release(&fi->splice_stager, NULL);
}

static int fuse_flush_common(struct file *file, fl_owner_t id)
{
	struct inode *inode = file_inode(file);
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_file *ff = file->private_data;
	struct fuse_flush_in inarg;
	FUSE_ARGS(args);
	int err;

	err = write_inode_now(inode, 1);
	if (err)
		return err;
	fuse_splice_stage_done(inode);

	err = filemap_check_errors(file->f_mapping);
	if (err)
		return err;

	if (fm->fc->no_flush)
		return 0;

	memset(&inarg, 0, sizeof(inarg));
	inarg.fh = ff->fh;
	inarg.lock_owner = fuse_lock_owner_id(fm->fc, id);
	args.opcode = FUSE_FLUSH;
	args.nodeid = get_node_id(inode);
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.force = true;

	err = fuse_simple_request(fm, &args);
	if (err == -ENOSYS) {
		fm->fc->no_flush = 1;
		err = 0;
	}
	return err;
}

/* Drop what the server holds for the owner that is @file itself, and wait. */
static void fuse_unlock_file_owner(struct file *file, u32 lk_flags)
{
	struct inode *inode = file_inode(file);
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_file *ff = file->private_data;
	struct fuse_lk_in inarg;
	FUSE_ARGS(args);

	memset(&inarg, 0, sizeof(inarg));
	inarg.fh = ff->fh;
	inarg.owner = fuse_lock_owner_id(fm->fc, file);
	inarg.lk.end = OFFSET_MAX;
	inarg.lk.type = F_UNLCK;
	inarg.lk_flags = lk_flags;
	args.opcode = FUSE_SETLK;
	args.nodeid = get_node_id(inode);
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.force = true;
	fuse_simple_request(fm, &args);
}

/*
 * The server learns that an open file description is gone from RELEASE, and
 * drops the description's OFD locks there, and its flock() lock when RELEASE
 * carries FUSE_RELEASE_FLOCK_UNLOCK.  RELEASE is sent in the background
 * after close() has returned, so for a moment another process still finds a
 * lock that is gone as far as the closing process can tell (generic/478).
 * RELEASE cannot be made synchronous: the final fput() can run on a thread of
 * the server.
 *
 * ->flush() runs in the closing task, before that fput().  If it holds the
 * only reference to the file, the descriptor it was called for was the last
 * one: the descriptor is out of the table already, and a mapping, an I/O in
 * flight or a descriptor in transit would each hold a reference of its own.
 * Nothing can take a new reference then, so the locks of the description are
 * dropped here, with a request the caller waits for.
 *
 * A description that loses its last reference some other way (munmap() after
 * close(), completion of an aio) is unlocked by RELEASE, as before.  RELEASE
 * still asks for the flock() unlock; after this one it finds nothing to drop.
 */
static void fuse_unlock_on_last_close(struct file *file)
{
	struct fuse_file *ff = file->private_data;

	if (file_count(file) != 1 || fuse_is_bad(file_inode(file)))
		return;

	if (READ_ONCE(ff->ofd_lock))
		fuse_unlock_file_owner(file, 0);
	if (ff->flock)
		fuse_unlock_file_owner(file, FUSE_LK_FLOCK);
}

static int fuse_wt_flush_data(struct file *file, fl_owner_t id)
{
	struct fuse_file *ff = file->private_data;

	if (fuse_is_bad(file_inode(file)))
		return -EIO;

	if (ff->open_flags & FOPEN_NOFLUSH) {
		struct inode *inode = file_inode(file);
		int err;

		/*
		 * A staged splice copy that ended on a failed source read had
		 * no flush point left; what it staged is written back at close
		 * even so.
		 */
		if (!test_bit(FUSE_I_SPLICE_STAGED,
			      &get_fuse_inode(inode)->state))
			return 0;

		err = write_inode_now(inode, 1);
		if (err)
			return err;
		fuse_splice_stage_done(inode);
		return filemap_check_errors(file->f_mapping);
	}

	return fuse_flush_common(file, id);
}

static int fuse_wt_flush(struct file *file, fl_owner_t id)
{
	int err = fuse_wt_flush_data(file, id);

	/* after the data: the lock may be what orders it against a reader */
	fuse_unlock_on_last_close(file);
	return err;
}

static int fuse_wb_flush(struct file *file, fl_owner_t id)
{
	struct inode *inode = file_inode(file);
	int err;

	if (fuse_is_bad(inode))
		return -EIO;

	err = fuse_flush_common(file, id);

	/*
	 * In memory i_blocks is not maintained by fuse, so with the writeback
	 * cache the cached value is stale after a writeback.  A close with no
	 * writeback since the last one leaves it alone.
	 */
	if (!err && test_and_clear_bit(FUSE_I_BLOCKS_WRITTEN,
				       &get_fuse_inode(inode)->state))
		fuse_invalidate_attr_mask(inode, STATX_BLOCKS);

	/* after the data: the lock may be what orders it against a reader */
	fuse_unlock_on_last_close(file);
	return err;
}

int fuse_fsync_common(struct file *file, loff_t start, loff_t end,
		      int datasync, int opcode)
{
	struct inode *inode = file->f_mapping->host;
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_file *ff = file->private_data;
	FUSE_ARGS(args);
	struct fuse_fsync_in inarg;

	memset(&inarg, 0, sizeof(inarg));
	inarg.fh = ff->fh;
	inarg.fsync_flags = datasync ? FUSE_FSYNC_FDATASYNC : 0;
	args.opcode = opcode;
	args.nodeid = get_node_id(inode);
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	return fuse_simple_request(fm, &args);
}

static int fuse_fsync(struct file *file, loff_t start, loff_t end,
		      int datasync)
{
	struct inode *inode = file->f_mapping->host;
	struct fuse_conn *fc = get_fuse_conn(inode);
	int err;

	if (fuse_is_bad(inode))
		return -EIO;

	inode_lock(inode);

	/*
	 * Start writeback against all dirty pages of the inode, then
	 * wait for all outstanding writes, before sending the FSYNC
	 * request.
	 */
	err = file_write_and_wait_range(file, start, end);
	if (err)
		goto out;

	fuse_sync_writes(inode);

	/*
	 * Due to implementation of fuse writeback
	 * file_write_and_wait_range() does not catch errors.
	 * We have to do this directly after fuse_sync_writes()
	 */
	err = file_check_and_advance_wb_err(file);
	if (err)
		goto out;

	err = sync_inode_metadata(inode, 1);
	if (err)
		goto out;

	if (fc->no_fsync)
		goto out;

	err = fuse_fsync_common(file, start, end, datasync, FUSE_FSYNC);
	if (err == -ENOSYS) {
		fc->no_fsync = 1;
		err = 0;
	}
out:
	inode_unlock(inode);

	return err;
}

static void fuse_readwrite_args_fill_gds_ext(struct fuse_io_args *ia)
{
	struct fuse_args *args = &ia->ap.args;
	struct fuse_ext_header *ext_header = (struct fuse_ext_header *)ia->readwrite_in_gds_ext;

	/*
	 * The RDMA information data is already filled by the fuse_gds_get_gpu_sglist_rdma_info
	 * function. Fill the extension header here.
	 */
	ext_header->type = FUSE_EXT_READ_WRITE_GDS;
	ext_header->size = FUSE_EXT_READ_WRITE_GDS_SIZE;

	args->has_new_ext = 1;
	/* The data buffer is already in the GPU memory, no need to copy it */
	args->in_pages = false;
	args->out_pages = false;
	args->ext_in_args[args->ext_numargs].size = ext_header->size;
	args->ext_in_args[args->ext_numargs].value = ext_header;
	args->ext_numargs++;
}
void fuse_read_args_fill(struct fuse_io_args *ia, struct file *file, loff_t pos,
			 size_t count, int opcode)
{
	struct fuse_file *ff = file->private_data;
	struct fuse_args *args = &ia->ap.args;

	ia->read.in.fh = ff->fh;
	ia->read.in.offset = pos;
	ia->read.in.size = count;
	ia->read.in.flags = file->f_flags;
	args->opcode = opcode;
	args->nodeid = ff->nodeid;
	args->in_numargs = 1;
	args->in_args[0].size = sizeof(ia->read.in);
	args->in_args[0].value = &ia->read.in;
	args->out_argvar = !args->use_gds;
	args->out_numargs = 1;
	if (ia->ap.args.use_gds) {
		/* File data is transferred through RDMA; out_args[0] returns the read size. */
		fuse_readwrite_args_fill_gds_ext(ia);
		args->out_args[0].size = sizeof(ia->read.out);
		args->out_args[0].value = &ia->read.out;
	}
	else {
		args->out_args[0].size = count;
	}
}

static void fuse_release_user_pages(struct fuse_args_pages *ap, ssize_t nres,
				    bool should_dirty)
{
	unsigned int i;

	for (i = 0; i < ap->num_folios; i++) {
		if (should_dirty)
			folio_mark_dirty_lock(ap->folios[i]);
		if (ap->args.is_pinned)
			unpin_folio(ap->folios[i]);
	}

	if (nres > 0 && ap->args.invalidate_vmap)
		invalidate_kernel_vmap_range(ap->args.vmap_base, nres);
}

static void fuse_io_release(struct kref *kref)
{
	kfree(container_of(kref, struct fuse_io_priv, refcnt));
}

static ssize_t fuse_get_res_by_io(struct fuse_io_priv *io)
{
	ssize_t res;

	if (io->sync_result) {
		res = io->bytes < 0 ? io->size : io->bytes;
		return res ?: io->err;
	}

	if (io->err)
		return io->err;

	if (io->bytes >= 0 && io->write)
		return -EIO;

	return io->bytes < 0 ? io->size : io->bytes;
}

static void fuse_aio_invalidate_worker(struct work_struct *work)
{
	struct fuse_io_priv *io = container_of(work, struct fuse_io_priv, work);
	struct address_space *mapping = io->iocb->ki_filp->f_mapping;
	ssize_t res = fuse_get_res_by_io(io);
	pgoff_t start = io->offset >> PAGE_SHIFT;
	pgoff_t end = (io->offset + res - 1) >> PAGE_SHIFT;

	invalidate_inode_pages2_range(mapping, start, end);
	io->iocb->ki_complete(io->iocb, res);
	kref_put(&io->refcnt, fuse_io_release);
}

/*
 * In case of short read, the caller sets 'pos' to the position of
 * actual end of fuse request in IO request. Otherwise, if bytes_requested
 * == bytes_transferred or rw == WRITE, the caller sets 'pos' to -1.
 *
 * An example:
 * User requested DIO read of 64K. It was split into two 32K fuse requests,
 * both submitted asynchronously. The first of them was ACKed by userspace as
 * fully completed (req->out.args[0].size == 32K) resulting in pos == -1. The
 * second request was ACKed as short, e.g. only 1K was read, resulting in
 * pos == 33K.
 *
 * Thus, when all fuse requests are completed, the minimal non-negative 'pos'
 * will be equal to the length of the longest contiguous fragment of
 * transferred data starting from the beginning of IO request.
 */
static void fuse_aio_complete(struct fuse_io_priv *io, int err, ssize_t pos)
{
	int left;

	spin_lock(&io->lock);
	if (err)
		io->err = io->err ? : err;
	if (pos >= 0 && (io->bytes < 0 || pos < io->bytes))
		io->bytes = pos;

	left = --io->reqs;
	if (!left && io->blocking)
		complete(io->done);
	spin_unlock(&io->lock);

	if (!left && !io->blocking) {
		struct inode *inode = file_inode(io->iocb->ki_filp);
		struct address_space *mapping = io->iocb->ki_filp->f_mapping;
		ssize_t res = fuse_get_res_by_io(io);

		if (res >= 0) {
			struct fuse_conn *fc = get_fuse_conn(inode);
			struct fuse_inode *fi = get_fuse_inode(inode);

			spin_lock(&fi->lock);
			fi->attr_version = atomic64_inc_return(&fc->attr_version);
			spin_unlock(&fi->lock);
		}

		if (io->write && res > 0 && mapping->nrpages) {
			/*
			 * As in generic_file_direct_write(), invalidate after the
			 * write, to invalidate read-ahead cache that may have competed
			 * with the write.
			 */
			INIT_WORK(&io->work, fuse_aio_invalidate_worker);
			queue_work(inode->i_sb->s_dio_done_wq, &io->work);
			return;
		}

		io->iocb->ki_complete(io->iocb, res);
	}

	kref_put(&io->refcnt, fuse_io_release);
}

static struct fuse_io_args *fuse_io_alloc(struct fuse_io_priv *io,
						 unsigned int nfolios)
{
	struct fuse_io_args *ia;

	ia = kzalloc_obj(*ia);
	if (ia) {
		ia->io = io;
		ia->ap.folios = fuse_folios_alloc(nfolios, GFP_KERNEL,
						  &ia->ap.descs);
		if (!ia->ap.folios) {
			kfree(ia);
			ia = NULL;
		}
	}
	return ia;
}

static void fuse_io_free(struct fuse_io_args *ia)
{
	kfree(ia->ap.folios);
	kfree(ia);
}

static void fuse_aio_complete_req(struct fuse_mount *fm, struct fuse_args *args,
				  int err)
{
	struct fuse_io_args *ia = container_of(args, typeof(*ia), ap.args);
	struct fuse_io_priv *io = ia->io;
	ssize_t pos = -1;
	size_t nres;

	if (!err && !io->write && args->use_gds &&
	    ia->read.out.size > ia->read.in.size)
		err = -EIO;

	if (err) {
		/* A synchronous call reports the bytes before this piece */
		if (io->sync_result)
			pos = (io->write ? ia->write.in.offset :
				ia->read.in.offset) - io->offset;
	} else if (io->write) {
		if (ia->write.out.size > ia->write.in.size) {
			err = -EIO;
		} else {
			nres = ia->write.out.size;
			if (ia->write.in.size != ia->write.out.size)
				pos = ia->write.in.offset - io->offset +
				      ia->write.out.size;
		}
	} else {
		u32 outsize = args->out_args[0].size;

		/* GDS reply is a fixed-size payload; the byte count is inside it */
		if (args->use_gds && outsize == sizeof(ia->read.out))
			outsize = ia->read.out.size;

		nres = outsize;
		if (ia->read.in.size != outsize)
			pos = ia->read.in.offset - io->offset + outsize;
	}

	fuse_release_user_pages(&ia->ap, err ?: nres, io->should_dirty);

	fuse_aio_complete(io, err, pos);
	fuse_io_free(ia);
}

static ssize_t fuse_async_req_send(struct fuse_mount *fm,
				   struct fuse_io_args *ia, size_t num_bytes)
{
	ssize_t err;
	struct fuse_io_priv *io = ia->io;

	spin_lock(&io->lock);
	kref_get(&io->refcnt);
	io->size += num_bytes;
	io->reqs++;
	spin_unlock(&io->lock);

	ia->ap.args.end = fuse_aio_complete_req;
	ia->ap.args.may_block = io->should_dirty;
	err = fuse_simple_background(fm, &ia->ap.args, GFP_KERNEL);
	if (err)
		fuse_aio_complete_req(fm, &ia->ap.args, err);

	return num_bytes;
}

static ssize_t fuse_send_read(struct fuse_io_args *ia, loff_t pos, size_t count,
			      fl_owner_t owner)
{
	struct file *file = ia->io->iocb->ki_filp;
	struct fuse_file *ff = file->private_data;
	struct fuse_mount *fm = ff->fm;
	ssize_t ret;

	fuse_read_args_fill(ia, file, pos, count, FUSE_READ);
	if (owner != NULL) {
		ia->read.in.read_flags |= FUSE_READ_LOCKOWNER;
		ia->read.in.lock_owner = fuse_lock_owner_id(fm->fc, owner);
	}

	if (ia->io->async)
		return fuse_async_req_send(fm, ia, count);

	ret = fuse_simple_request(fm, &ia->ap.args);

	/* GDS replies carry the read size in a fixed-size payload. */
	if (ia->ap.args.use_gds && !ret) {
		if (ia->read.out.size > ia->read.in.size)
			ret = -EIO;
		else
			ret = (ssize_t)ia->read.out.size;
	}
	return ret;
}

static void fuse_read_update_size(struct inode *inode, loff_t size,
				  u64 attr_ver)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);

	spin_lock(&fi->lock);
	if (attr_ver >= fi->attr_version && size < inode->i_size &&
	    !test_bit(FUSE_I_SIZE_UNSTABLE, &fi->state)) {
		fi->attr_version = atomic64_inc_return(&fc->attr_version);
		i_size_write(inode, size);
	}
	spin_unlock(&fi->lock);
}

/*
 * What a READ reply says about i_size, which the two cache modes read
 * differently.  @pos and @asked are the request, @got what came back;
 * @attr_ver and @size_gen were sampled before the request was sent.
 */
typedef void (*fuse_read_size_fn)(struct inode *inode, loff_t pos,
				  size_t asked, size_t got, u64 attr_ver,
				  u64 size_gen);

/* Without the writeback cache a short read means EOF: shrink i_size to it. */
static void fuse_wt_read_size(struct inode *inode, loff_t pos, size_t asked,
			      size_t got, u64 attr_ver, u64 size_gen)
{
	/*
	 * While a staged splice copy is dirty, a short read is a hole, as
	 * with the writeback cache: data after it has not reached the server.
	 */
	if (got < asked && !fuse_splice_staged_dirty(inode))
		fuse_read_update_size(inode, pos + got, attr_ver);
}

/*
 * Under DLM with the writeback cache, i_size covers only this node's own
 * writes, and a short read means a hole: data after it is in the page cache
 * but has not reached the server yet, so i_size is left alone.  A read reply
 * does prove the file extends at least to the bytes it returned (the server
 * clips reads at its size), and they may be another node's data in a page
 * this node shares.  Raise i_size over them, so that
 * iomap_writeback_handle_eof() never zeroes them as if they were past EOF.
 *
 * Every revoke bumps attr_version, including the revoke of the very range
 * being read, so attr_version cannot gate this.  read_size_gen moves only for
 * a local truncate or a whole-file invalidate, which is how a remote truncate
 * reaches us; a reply that may predate either is dropped.
 */
static void fuse_wb_read_size(struct inode *inode, loff_t pos, size_t asked,
			      size_t got, u64 attr_ver, u64 size_gen)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	loff_t end = pos + got;

	if (!got)
		return;

	spin_lock(&fi->lock);
	if (fi->read_size_gen == size_gen && end > inode->i_size &&
	    !test_bit(FUSE_I_SIZE_UNSTABLE, &fi->state)) {
		fi->attr_version = atomic64_inc_return(&fc->attr_version);
		i_size_write(inode, end);
		/* The server returned data up to @end */
		fuse_size_floor_raise(fi, end);
	}
	spin_unlock(&fi->lock);
}

static int fuse_do_readfolio(struct file *file, struct folio *folio,
			     size_t off, size_t len,
			     fuse_read_size_fn read_size)
{
	struct inode *inode = folio->mapping->host;
	struct fuse_mount *fm = get_fuse_mount(inode);
	loff_t pos = folio_pos(folio) + off;
	struct fuse_folio_desc desc = {
		.offset = off,
		.length = len,
	};
	struct fuse_io_args ia = {
		.ap.args.page_zeroing = true,
		.ap.args.out_pages = true,
		.ap.args.uring_critical = true,
		.ap.num_folios = 1,
		.ap.folios = &folio,
		.ap.descs = &desc,
	};
	ssize_t res;
	u64 attr_ver;
	u64 size_gen;

	attr_ver = fuse_get_attr_version(fm->fc);
	size_gen = READ_ONCE(get_fuse_inode(inode)->read_size_gen);

	/* Don't overflow end offset */
	if (pos + (desc.length - 1) == LLONG_MAX)
		desc.length--;

	fuse_read_args_fill(&ia, file, pos, desc.length, FUSE_READ);
	fuse_cached_read_clear(inode);
	res = fuse_simple_request(fm, &ia.ap.args);
	trace_fuse_readfolio_reply(inode, pos, desc.length, res);
	if (res < 0)
		return res;

	read_size(inode, pos, desc.length, res, attr_ver, size_gen);

	return 0;
}

static int fuse_iomap_begin(struct inode *inode, loff_t offset, loff_t length,
			    unsigned int flags, struct iomap *iomap,
			    struct iomap *srcmap)
{
	iomap->type = IOMAP_MAPPED;
	iomap->length = length;
	iomap->offset = offset;
	return 0;
}

static const struct iomap_ops fuse_iomap_ops = {
	.iomap_begin	= fuse_iomap_begin,
};

/*
 * With the writeback cache the server stamps everything it sees, so every fuse
 * inode is S_NOCMTIME.  The exception is data going into the page cache: the
 * server does not know about it until writeback, so stamp it here.  This only
 * dirties the inode and never waits for the server.
 */
static void fuse_cached_write_update_time(struct inode *inode)
{
	struct timespec64 now = current_time(inode);
	struct timespec64 mtime = inode_get_mtime(inode);
	struct timespec64 ctime = inode_get_ctime(inode);

	if (!timespec64_equal(&mtime, &now) || !timespec64_equal(&ctime, &now))
		generic_update_time(inode, FS_UPD_CMTIME, 0);
}

typedef void (*fuse_args_end_fn)(struct fuse_mount *fm,
				 struct fuse_args *args, int err);

/* @end and @dlm_covered carry the cache mode of the inode. */
struct fuse_fill_read_data {
	struct file *file;

	/* Fields below are used if sending the read request asynchronously */
	struct fuse_conn *fc;
	struct fuse_io_args *ia;
	unsigned int nr_bytes;
	loff_t covered;
	fuse_args_end_fn end;
	bool dlm_covered;
};

/* forward declarations */
static bool fuse_folios_need_send(struct fuse_conn *fc, loff_t pos,
				  unsigned len, struct fuse_args_pages *ap,
				  unsigned cur_bytes, bool write);
static void fuse_send_readpages(struct fuse_io_args *ia, struct file *file,
				unsigned int count, bool async,
				fuse_args_end_fn end);

static int fuse_handle_readahead(struct folio *folio,
				 struct readahead_control *rac,
				 struct fuse_fill_read_data *data, loff_t pos,
				 size_t len)
{
	struct fuse_io_args *ia = data->ia;
	size_t off = offset_in_folio(folio, pos);
	struct fuse_conn *fc = data->fc;
	struct fuse_args_pages *ap;
	unsigned int nr_pages;

	/*
	 * Fill only what a grant covers.  A folio that goes uptodate
	 * uncovered is one the server will not invalidate when another node
	 * writes it, and no later grant can tell it from a folio that was
	 * covered all along.  Nothing here may ask for one, the folios of the
	 * window are already locked, so the window stops at the first folio
	 * no grant covers whole: iomap sends what is batched, unlocks this
	 * folio and read_pages() drops the rest.
	 */
	if (data->dlm_covered &&
	    data->covered < folio_pos(folio) + folio_size(folio)) {
		struct fuse_inode *fi = get_fuse_inode(folio->mapping->host);
		loff_t fpos = folio_pos(folio);
		loff_t end = readahead_pos(rac) + readahead_length(rac);

		data->covered = fuse_dlm_covered_end(fi, fpos, end - 1,
						     FUSE_PAGE_LOCK_READ);
		if (data->covered < fpos + folio_size(folio))
			return -EAGAIN;
	}

	if (ia && fuse_folios_need_send(fc, pos, len, &ia->ap, data->nr_bytes,
					false)) {
		fuse_send_readpages(ia, data->file, data->nr_bytes,
				    fc->async_read, data->end);
		data->nr_bytes = 0;
		data->ia = NULL;
		ia = NULL;
	}
	if (!ia) {
		if (fc->num_background >= fc->congestion_threshold &&
		    rac->ra->async_size >= readahead_count(rac))
			/*
			 * Congested and only async pages left, so skip the
			 * rest.
			 */
			return -EAGAIN;

		nr_pages = min(fc->max_pages, readahead_count(rac));
		data->ia = fuse_io_alloc(NULL, nr_pages);
		if (!data->ia)
			return -ENOMEM;
		ia = data->ia;
	}
	folio_get(folio);
	ap = &ia->ap;
	ap->folios[ap->num_folios] = folio;
	ap->descs[ap->num_folios].offset = off;
	ap->descs[ap->num_folios].length = len;
	data->nr_bytes += len;
	ap->num_folios++;

	return 0;
}

static int fuse_iomap_read_folio_range_async(const struct iomap_iter *iter,
					     struct iomap_read_folio_ctx *ctx,
					     size_t len)
{
	struct fuse_fill_read_data *data = ctx->read_ctx;
	struct folio *folio = ctx->cur_folio;
	loff_t pos =  iter->pos;
	size_t off = offset_in_folio(folio, pos);
	struct file *file = data->file;
	int ret;

	if (ctx->rac) {
		ret = fuse_handle_readahead(folio, ctx->rac, data, pos, len);
	} else {
		/*
		 * for non-readahead read requests, do reads synchronously
		 * since it's not guaranteed that the server can handle
		 * out-of-order reads.  Only the writeback cache reads a
		 * folio through iomap, see fuse_wt_read_folio().
		 */
		ret = fuse_do_readfolio(file, folio, off, len,
					fuse_wb_read_size);
		if (!ret)
			iomap_finish_folio_read(folio, off, len, ret);
	}
	return ret;
}

static void fuse_iomap_read_submit(struct iomap_read_folio_ctx *ctx)
{
	struct fuse_fill_read_data *data = ctx->read_ctx;

	if (data->ia)
		fuse_send_readpages(data->ia, data->file, data->nr_bytes,
				    data->fc->async_read, data->end);
}

static const struct iomap_read_ops fuse_iomap_read_ops = {
	.read_folio_range = fuse_iomap_read_folio_range_async,
	.submit_read = fuse_iomap_read_submit,
};

/*
 * Without a grant the server may answer a READ with -EDEADLK (or the legacy
 * -EAGAIN) instead of waiting for a lock while this node holds the folio
 * lock, see Documentation/filesystems/fuse/fuse-AOP_TRUNCATED_PAGE-reason.txt.
 * The VFS retries from scratch on AOP_TRUNCATED_PAGE, returned after the
 * unlock.  iomap_read_folio() cannot pass that on (a positive status is
 * -EIO to iomap_iter()), so the writethrough read stays off iomap; the
 * writeback cache reads under a grant and is never bounced.
 */
static int fuse_wt_read_folio(struct file *file, struct folio *folio)
{
	struct inode *inode = folio->mapping->host;
	int err;

	err = -EIO;
	if (fuse_is_bad(inode))
		goto out;

	err = fuse_do_readfolio(file, folio, 0, folio_size(folio),
				fuse_wt_read_size);
	if (!err)
		folio_mark_uptodate(folio);
	fuse_invalidate_atime(inode);
out:
	folio_unlock(folio);
	if (err == -EDEADLK || err == -EAGAIN)
		return AOP_TRUNCATED_PAGE;
	return err;
}

static int fuse_wb_read_folio(struct file *file, struct folio *folio)
{
	struct inode *inode = folio->mapping->host;
	struct fuse_fill_read_data data = {
		.file = file,
	};
	struct iomap_read_folio_ctx ctx = {
		.cur_folio = folio,
		.ops = &fuse_iomap_read_ops,
		.read_ctx = &data,
	};

	if (fuse_is_bad(inode)) {
		folio_unlock(folio);
		return -EIO;
	}

	iomap_read_folio(&fuse_iomap_ops, &ctx, NULL);
	fuse_invalidate_atime(inode);
	return 0;
}

/*
 * With the writeback cache fuse_wb_cache_write_iter() holds the grant over
 * the written range across this read, so the server never bounces it (see
 * fuse_wt_read_folio() for a read without a grant).  A staged splice round
 * without it uses fuse_wt_iomap_write_ops.
 */
static int fuse_iomap_read_folio_range(const struct iomap_iter *iter,
				       struct folio *folio, loff_t pos,
				       size_t len)
{
	struct file *file = iter->private;
	size_t off = offset_in_folio(folio, pos);

	return fuse_do_readfolio(file, folio, off, len, fuse_wb_read_size);
}

static void fuse_readpages_end_common(struct fuse_args *args, int err,
				      fuse_read_size_fn read_size)
{
	int i;
	struct fuse_io_args *ia = container_of(args, typeof(*ia), ap.args);
	struct fuse_args_pages *ap = &ia->ap;
	size_t count = ia->read.in.size;
	size_t num_read = args->out_args[0].size;
	struct address_space *mapping;
	struct inode *inode;

	WARN_ON_ONCE(!ap->num_folios);
	mapping = ap->folios[0]->mapping;
	inode = mapping->host;

	if (!err)
		read_size(inode, ia->read.in.offset, count, num_read,
			  ia->read.attr_ver, ia->read.size_gen);

	fuse_invalidate_atime(inode);

	for (i = 0; i < ap->num_folios; i++) {
		iomap_finish_folio_read(ap->folios[i], ap->descs[i].offset,
					ap->descs[i].length, err);
		folio_put(ap->folios[i]);
	}
	if (ia->ff)
		fuse_file_put(ia->ff, false);

	fuse_io_free(ia);
}

static void fuse_wt_readpages_end(struct fuse_mount *fm,
				  struct fuse_args *args, int err)
{
	fuse_readpages_end_common(args, err, fuse_wt_read_size);
}

static void fuse_wb_readpages_end(struct fuse_mount *fm,
				  struct fuse_args *args, int err)
{
	fuse_readpages_end_common(args, err, fuse_wb_read_size);
}

static void fuse_send_readpages(struct fuse_io_args *ia, struct file *file,
				unsigned int count, bool async,
				fuse_args_end_fn end)
{
	struct fuse_file *ff = file->private_data;
	struct fuse_mount *fm = ff->fm;
	struct fuse_args_pages *ap = &ia->ap;
	loff_t pos = folio_pos(ap->folios[0]);
	ssize_t res;
	int err;

	ap->args.out_pages = true;
	ap->args.page_zeroing = true;
	ap->args.page_replace = true;
	ap->args.uring_critical = true;

	/* Don't overflow end offset */
	if (pos + (count - 1) == LLONG_MAX) {
		count--;
		ap->descs[ap->num_folios - 1].length--;
	}
	WARN_ON((loff_t) (pos + count) < 0);

	fuse_read_args_fill(ia, file, pos, count, FUSE_READ);
	fuse_cached_read_clear(file_inode(file));
	ia->read.attr_ver = fuse_get_attr_version(fm->fc);
	ia->read.size_gen =
		READ_ONCE(get_fuse_inode(file_inode(file))->read_size_gen);
	if (async) {
		ia->ff = fuse_file_get(ff);
		ap->args.end = end;
		err = fuse_simple_background(fm, &ap->args, GFP_KERNEL);
		if (!err)
			return;
	} else {
		res = fuse_simple_request(fm, &ap->args);
		err = res < 0 ? res : 0;
	}
	end(fm, &ap->args, err);
}

/*
 * @dlm_covered: fill only what a DLM grant covers, which is what the
 * writeback cache needs; without it there are no grants to check.
 */
static void fuse_readahead_common(struct readahead_control *rac,
				  fuse_args_end_fn end, bool dlm_covered)
{
	struct inode *inode = rac->mapping->host;
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_fill_read_data data = {
		.file = rac->file,
		.fc = fc,
		.end = end,
		.dlm_covered = dlm_covered,
	};
	struct iomap_read_folio_ctx ctx = {
		.ops = &fuse_iomap_read_ops,
		.rac = rac,
		.read_ctx = &data
	};

	if (fuse_is_bad(inode))
		return;

	iomap_readahead(&fuse_iomap_ops, &ctx, NULL);
}

static void fuse_wt_readahead(struct readahead_control *rac)
{
	fuse_readahead_common(rac, fuse_wt_readpages_end, false);
}

static void fuse_wb_readahead(struct readahead_control *rac)
{
	fuse_readahead_common(rac, fuse_wb_readpages_end, true);
}

static ssize_t fuse_direct_read_iter(struct kiocb *iocb, struct iov_iter *to);

/*
 * A read stops at i_size, so one crossing a stale i_size stops short of bytes
 * another node has already written.  Ask the server for the size first.
 *
 * On the whole read rather than on its start: gated on the start, the read
 * spanning the stale end still comes back short and only the one after it is
 * answered, for the same round trip.
 *
 * The caller has to be outside the IO range lock: applying a size takes
 * ranges out of the page cache.
 */
static bool fuse_read_needs_size(struct inode *inode, loff_t pos, size_t len)
{
	return fuse_size_needs_server(inode) && pos + len > i_size_read(inode);
}

/*
 * How much of the user buffer to fault in before retrying a cached read.
 *
 * While the read is still making progress, fault a multi-page window,
 * capped the way gfs2's should_fault_in_pages() does. After a retry
 * copies nothing, drop to a single page so one large fault-in that does
 * not stick gets a smaller try. The caller stops if that page also makes
 * no progress: fault_in of an already resident page succeeds, so retrying
 * it without a stop would spin.
 */
static size_t fuse_read_fault_window(struct kiocb *iocb, size_t count,
				      bool single_page)
{
	size_t size = PAGE_SIZE;
	size_t offs = offset_in_page(iocb->ki_pos);
	size_t nr_dirtied;

	if (!single_page) {
		nr_dirtied = max(current->nr_dirtied_pause -
				 current->nr_dirtied, 8);
		size = min_t(size_t, SZ_1M, nr_dirtied << PAGE_SHIFT);
	}

	return min_t(size_t, size - offs, count);
}

static ssize_t fuse_wt_cache_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file->f_mapping->host;
	struct fuse_conn *fc = get_fuse_conn(inode);
	size_t count = iov_iter_count(to);

	/* A FUSE_READ below clears it again */
	fuse_cached_read_set(file);

	/*
	 * In auto invalidate mode, always update attributes on read.
	 * Otherwise, only update if we attempt to read past EOF (to ensure
	 * i_size is up to date).
	 */
	if (fc->auto_inval_data || (iocb->ki_pos + count > i_size_read(inode))) {
		int err = fuse_update_attributes(inode, file, STATX_SIZE);

		if (err)
			return err;
	}

	return generic_file_read_iter(iocb, to);
}

/*
 * A remote truncate reaches this node as a whole-file invalidate that marks
 * the size stale and leaves i_size at the old, larger value.  A read inside
 * that i_size asks nothing (fuse_read_needs_size() is for reads crossing
 * it) and returns the page cache or zeros past the real end of file.  So
 * after a whole-file invalidate that was not our own, read the size first,
 * as a buffered write does (see __fuse_wb_cache_write_iter()).  The size is
 * read under the server's sattr PR lock, so it is exact, unlike the lower
 * bound a read grant's reply carries.  Our own CW write grants, if any, are
 * revoked by it; the count marks that invalidate as ours, and a reply it
 * overtook is asked for once more.
 *
 * The count is shared with the write path's fetch, so a remote truncate
 * landing during this fetch in the same (0, 0) shape is taken for ours too
 * and leaves size_gen alone.  If the size is still stale at the end, the
 * fetch did not get it, or it got a smaller size that the caller applies
 * next (fuse_apply_size_shrink()): move size_gen then, so that writers,
 * which compare it with write_size_gen, fetch the size again rather than
 * write into a stale end of file.
 *
 * Returns whether the size was fetched and applied in @fetched, so the
 * caller can skip a second fetch.
 */
static int fuse_read_fetch_size(struct inode *inode, struct file *file,
				bool *fetched)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	/* Ordered before the inval_mask test; see fuse_bump_size_gen() */
	u64 size_gen = smp_load_acquire(&fi->size_gen);
	int err;

	*fetched = false;
	if (!fuse_size_needs_server(inode) ||
	    size_gen == READ_ONCE(fi->read_fetch_gen) ||
	    !(READ_ONCE(fi->inval_mask) & STATX_SIZE))
		return 0;

	atomic_inc(&fi->write_self_fetch);
	err = fuse_update_attributes(inode, file, STATX_SIZE);
	if (!err && (READ_ONCE(fi->inval_mask) & STATX_SIZE))
		err = fuse_update_attributes(inode, file, STATX_SIZE);
	spin_lock(&fi->lock);
	atomic_dec(&fi->write_self_fetch);
	*fetched = !(fi->inval_mask & STATX_SIZE);
	if (!*fetched)
		fuse_bump_size_gen(fi);
	spin_unlock(&fi->lock);
	if (!err && *fetched)
		WRITE_ONCE(fi->read_fetch_gen, size_gen);
	return err;
}

static ssize_t fuse_wb_cache_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file->f_mapping->host;
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_range_lock rlock;
	size_t count = iov_iter_count(to);
	bool fetched;
	ssize_t res;
	int err;

	/* A FUSE_READ or DLM read lock request below clears it again */
	fuse_cached_read_set(file);

	err = fuse_read_fetch_size(inode, file, &fetched);
	if (err)
		return err;
	/* A smaller size that may be a remote truncate is applied first */
	err = fuse_apply_size_shrink(inode, file,
				     iocb->ki_flags & IOCB_NOWAIT);
	if (err)
		return err;

	/*
	 * In auto invalidate mode, always update attributes on read.
	 * Otherwise, only update if we attempt to read past EOF (to ensure
	 * i_size is up to date).  Not when fuse_read_fetch_size() has just
	 * fetched and applied the size: that was the same statx.
	 */
	if (!fetched && (fc->auto_inval_data ||
			 (iocb->ki_pos + count > i_size_read(inode)))) {
		if (fuse_read_needs_size(inode, iocb->ki_pos, count))
			err = fuse_update_attributes_sync(inode, file,
							  STATX_SIZE);
		else
			err = fuse_update_attributes(inode, file, STATX_SIZE);
		if (err)
			return err;
	}

	if (!count)
		return generic_file_read_iter(iocb, to);

	/*
	 * Reserve the IO range lock in INIT state over the bytes this read
	 * will touch before requesting the DLM read lock below: an INIT
	 * range is invisible to fuse_reverse_inval_inode(), so a NOTIFY
	 * invalidate whose range overlaps ours can run to completion --
	 * revoking the grant requested below and dropping its page-cache
	 * range -- without waiting out this (unbounded, cluster round trip)
	 * request.
	 */
	err = fuse_range_lock_acquire_init(fi, &rlock, iocb->ki_pos,
					   iocb->ki_pos + count - 1,
					   FUSE_RANGE_LOCK_READ);
	if (err)
		return err;

	/*
	 * Acquire a DLM read lock for the area we are reading from.  Passing
	 * the range lock through moves it to READY as part of processing the
	 * reply -- as soon as the grant comes back, rather than only later,
	 * right below.
	 */
	fuse_get_dlm_lock(file, iocb->ki_pos, count, FUSE_PAGE_LOCK_READ,
			  &rlock, FUSE_QLEASE_ADMIT_NONE, 0);

	/*
	 * Ensure the range lock is LOCKED before touching the page cache:
	 * the DLM reply above already moved it to READY when it was taken,
	 * so this call promotes it the rest of the way, and blocks only if a
	 * NOTIFY invalidate is currently draining an overlapping range --
	 * once granted it fences any *new* overlapping invalidate until the
	 * range lock is released below.  An invalidate that instead ran to
	 * completion entirely while we were still in INIT above (and so
	 * invisible to it) could otherwise have revoked a grant that
	 * fuse_get_dlm_lock() above believed it already held, without this
	 * call having anything left to block on; fuse_get_dlm_lock()
	 * itself re-validates that case before returning, falling back to
	 * requesting a fresh grant if the race happened, so by the time we
	 * get here the page cache this read is about to see is consistent.
	 */
	err = fuse_range_lock_mark_locked(fi, &rlock);
	if (err) {
		fuse_range_lock_release(fi, &rlock);
		return err;
	}

	if (fuse_inode_force_dio(inode)) {
		fuse_range_lock_release(fi, &rlock);
		return fuse_direct_read_iter(iocb, to);
	}

	/*
	 * Nothing held once the range lock is LOCKED may wait for the
	 * server (see fuse_wb_cache_write_iter), and faulting on the user
	 * buffer can do exactly that: a buffer backed by a shared-writable
	 * mapping of this (or any) fuse file sends fuse_wb_filemap_fault()
	 * after a WRITE grant, and granting it can first require the
	 * server to revoke this read's own READ grant -- whose
	 * invalidation then waits on this read's LOCKED range.  ABBA
	 * through the server, and request_wait_answer() does not die to
	 * SIGKILL once the request is in userspace.
	 *
	 * So copy with page faults disabled (a non-resident user page
	 * makes the copy come back short instead of faulting), and fault
	 * the buffer in with the range lock demoted to INIT: an INIT range
	 * neither blocks the revoke's invalidation nor conflicts with the
	 * fault's own range lock.  The grant may be revoked while INIT, so
	 * re-cover it before re-locking and resuming -- the same
	 * INIT-request-LOCKED cycle the first pass above did.  Same shape
	 * as gfs2_file_read_iter() around its glock.
	 */
	{
		ssize_t total = 0;
		size_t prev_count = 0;
		bool single_page = false;

		for (;;) {
			size_t remain;
			size_t window;

			pagefault_disable();
			res = generic_file_read_iter(iocb, to);
			pagefault_enable();
			if (res > 0)
				total += res;

			if (res != -EFAULT &&
			    !(res >= 0 && iov_iter_count(to) &&
			      iocb->ki_pos < i_size_read(inode)))
				break;
			if (!user_backed_iter(to))
				break;

			remain = iov_iter_count(to);
			if (!remain)
				break;
			if (remain == prev_count) {
				if (single_page) {
					pr_warn_ratelimited("fuse: cached read made no progress after a one-page fault-in, nodeid %llu pos %lld size %lld remain %zu res %zd\n",
							    fi->nodeid, iocb->ki_pos,
							    i_size_read(inode), remain, res);
					break;
				}
				single_page = true;
			} else {
				single_page = false;
			}
			prev_count = remain;

			fuse_range_lock_mark_init(fi, &rlock);
			window = fuse_read_fault_window(iocb, remain, single_page);
			if (!window)
				break;
			window -= fault_in_iov_iter_writeable(to, window);
			if (!window)
				break;
			fuse_get_dlm_lock(file, iocb->ki_pos, remain,
					  FUSE_PAGE_LOCK_READ, &rlock,
					  FUSE_QLEASE_ADMIT_NONE, 0);
			err = fuse_range_lock_mark_locked(fi, &rlock);
			if (err) {
				res = err;
				break;
			}
		}

		fuse_range_lock_release(fi, &rlock);
		return total > 0 ? total : res;
	}
}

static void fuse_write_args_fill(struct fuse_io_args *ia, struct fuse_file *ff,
				 loff_t pos, size_t count)
{
	struct fuse_args *args = &ia->ap.args;

	ia->write.in.fh = ff->fh;
	ia->write.in.offset = pos;
	ia->write.in.size = count;
	args->opcode = FUSE_WRITE;
	args->nodeid = ff->nodeid;
	if (ff->fm->fc->minor < 9)
		args->in_args[0].size = FUSE_COMPAT_WRITE_IN_SIZE;
	else
		args->in_args[0].size = sizeof(ia->write.in);
	args->in_args[0].value = &ia->write.in;
	if (ia->ap.args.use_gds) {
		/* No need to copy the data buffer */
		args->in_numargs = 1;
		fuse_readwrite_args_fill_gds_ext(ia);
	}
	else {
		args->in_numargs = 2;
		args->in_args[1].size = count;
	}
	args->out_numargs = 1;
	args->out_args[0].size = sizeof(ia->write.out);
	args->out_args[0].value = &ia->write.out;


}

static unsigned int fuse_write_flags(struct kiocb *iocb)
{
	unsigned int flags = iocb->ki_filp->f_flags;

	if (iocb_is_dsync(iocb))
		flags |= O_DSYNC;
	if (iocb->ki_flags & IOCB_SYNC)
		flags |= O_SYNC;

	return flags;
}

static ssize_t fuse_send_write(struct fuse_io_args *ia, loff_t pos,
			       size_t count, fl_owner_t owner)
{
	struct kiocb *iocb = ia->io->iocb;
	struct file *file = iocb->ki_filp;
	struct fuse_file *ff = file->private_data;
	struct fuse_mount *fm = ff->fm;
	struct fuse_write_in *inarg = &ia->write.in;
	ssize_t err;

	fuse_write_args_fill(ia, ff, pos, count);
	inarg->flags = fuse_write_flags(iocb);
	if (owner != NULL) {
		inarg->write_flags |= FUSE_WRITE_LOCKOWNER;
		inarg->lock_owner = fuse_lock_owner_id(fm->fc, owner);
	}

	if (ia->io->async)
		return fuse_async_req_send(fm, ia, count);

	err = fuse_simple_request(fm, &ia->ap.args);
	if (!err && ia->write.out.size > count)
		err = -EIO;

	return err ?: ia->write.out.size;
}

bool fuse_write_update_attr(struct inode *inode, loff_t pos, ssize_t written)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	bool ret = false;

	spin_lock(&fi->lock);
	fi->attr_version = atomic64_inc_return(&fc->attr_version);
	if (written > 0 && pos > inode->i_size) {
		i_size_write(inode, pos);
		ret = true;
	}
	/* The server wrote up to @pos; see fuse_size_floor_check() */
	if (written > 0)
		fuse_size_floor_raise(fi, pos);
	spin_unlock(&fi->lock);

	fuse_invalidate_attr_mask(inode, FUSE_STATX_MODSIZE);

	return ret;
}

/* Page writes one fuse_perform_write() keeps in flight */
#define FUSE_WRITE_PAGES_INFLIGHT 8

struct fuse_write_pages_req {
	struct fuse_io_args ia;
	size_t count;
	int err;
	struct completion done;
};

static void fuse_write_pages_done(struct fuse_write_pages_req *wr, int err)
{
	struct fuse_args_pages *ap = &wr->ia.ap;
	size_t count = wr->ia.write.out.size;
	unsigned int offset, i;
	bool short_write;

	if (!err && count > wr->count)
		err = -EIO;

	short_write = count < wr->count;
	offset = ap->descs[0].offset;
	for (i = 0; i < ap->num_folios; i++) {
		struct folio *folio = ap->folios[i];

		if (err) {
			folio_clear_uptodate(folio);
		} else {
			if (count >= folio_size(folio) - offset)
				count -= folio_size(folio) - offset;
			else {
				if (short_write)
					folio_clear_uptodate(folio);
				count = 0;
			}
			offset = 0;
		}
		if (wr->ia.write.folio_locked && (i == ap->num_folios - 1))
			folio_unlock(folio);
		folio_put(folio);
	}

	wr->err = err;
	complete(&wr->done);
}

static void fuse_write_pages_end(struct fuse_mount *fm, struct fuse_args *args,
				 int err)
{
	struct fuse_write_pages_req *wr =
		container_of(args, typeof(*wr), ia.ap.args);

	fuse_write_pages_done(wr, err);
}

/*
 * Ends the piece with fuse_write_pages_done(), from the reply when sent in the
 * background, before returning otherwise.
 */
static void fuse_send_write_pages(struct fuse_write_pages_req *wr,
				  struct kiocb *iocb, loff_t pos,
				  bool background)
{
	struct fuse_io_args *ia = &wr->ia;
	struct fuse_args_pages *ap = &ia->ap;
	struct file *file = iocb->ki_filp;
	struct fuse_file *ff = file->private_data;
	struct fuse_mount *fm = ff->fm;
	unsigned int i;
	int err;

	for (i = 0; i < ap->num_folios; i++)
		fuse_wait_on_folio_writeback(file_inode(file), ap->folios[i]);

	fuse_write_args_fill(ia, ff, pos, wr->count);
	ia->write.in.flags = fuse_write_flags(iocb);
	if (fm->fc->handle_killpriv_v2 && !capable(CAP_FSETID))
		ia->write.in.write_flags |= FUSE_WRITE_KILL_SUIDGID;

	ap->args.uring_critical = true;
	if (!background) {
		err = fuse_simple_request(fm, &ap->args);
		fuse_write_pages_done(wr, err);
		return;
	}

	ap->args.end = fuse_write_pages_end;
	err = fuse_simple_background(fm, &ap->args, GFP_KERNEL);
	if (err)
		fuse_write_pages_done(wr, err);
}

static void fuse_write_pages_free(struct fuse_write_pages_req *wr)
{
	kfree(wr->ia.ap.folios);
	kfree(wr);
}

static ssize_t fuse_fill_write_pages(struct fuse_io_args *ia,
				     struct address_space *mapping,
				     struct iov_iter *ii, loff_t pos,
				     unsigned int max_folios)
{
	struct fuse_args_pages *ap = &ia->ap;
	struct fuse_conn *fc = get_fuse_conn(mapping->host);
	unsigned offset = pos & (PAGE_SIZE - 1);
	size_t count = 0;
	unsigned int num;
	int err = 0;

	num = min(iov_iter_count(ii), fc->max_write);

	ap->args.in_pages = true;

	while (num && ap->num_folios < max_folios) {
		size_t tmp;
		struct folio *folio;
		pgoff_t index = pos >> PAGE_SHIFT;
		unsigned int bytes;
		unsigned int folio_offset;

 again:
		folio = __filemap_get_folio(mapping, index, FGP_WRITEBEGIN,
					    mapping_gfp_mask(mapping));
		if (IS_ERR(folio)) {
			err = PTR_ERR(folio);
			break;
		}

		if (mapping_writably_mapped(mapping))
			flush_dcache_folio(folio);

		folio_offset = ((index - folio->index) << PAGE_SHIFT) + offset;
		bytes = min(folio_size(folio) - folio_offset, num);

		tmp = copy_folio_from_iter_atomic(folio, folio_offset, bytes, ii);
		flush_dcache_folio(folio);

		if (!tmp) {
			folio_unlock(folio);
			folio_put(folio);

			/*
			 * Ensure forward progress by faulting in
			 * while not holding the folio lock:
			 */
			if (fault_in_iov_iter_readable(ii, bytes)) {
				err = -EFAULT;
				break;
			}

			goto again;
		}

		ap->folios[ap->num_folios] = folio;
		ap->descs[ap->num_folios].offset = folio_offset;
		ap->descs[ap->num_folios].length = tmp;
		ap->num_folios++;

		count += tmp;
		pos += tmp;
		num -= tmp;
		offset += tmp;
		if (offset == folio_size(folio))
			offset = 0;

		/* If we copied full folio, mark it uptodate */
		if (tmp == folio_size(folio))
			folio_mark_uptodate(folio);

		if (folio_test_uptodate(folio)) {
			folio_unlock(folio);
		} else {
			ia->write.folio_locked = true;
			break;
		}
		if (!fc->big_writes || offset != 0)
			break;
	}

	return count > 0 ? count : err;
}

static inline unsigned int fuse_wr_pages(loff_t pos, size_t len,
				     unsigned int max_pages)
{
	unsigned int pages = ((pos + len - 1) >> PAGE_SHIFT) -
			     (pos >> PAGE_SHIFT) + 1;

	return min(pages, max_pages);
}

static ssize_t fuse_perform_write(struct kiocb *iocb, struct iov_iter *ii,
				  unsigned int write_flags)
{
	struct address_space *mapping = iocb->ki_filp->f_mapping;
	struct inode *inode = mapping->host;
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_write_pages_req *inflight[FUSE_WRITE_PAGES_INFLIGHT];
	unsigned int head = 0, nr = 0, max_inflight = FUSE_WRITE_PAGES_INFLIGHT;
	loff_t send_pos = iocb->ki_pos;
	loff_t pos = iocb->ki_pos;
	struct fuse_range_lock rlock;
	bool fenced = false;
	bool killed = false;
	int err = 0;
	ssize_t res = 0;

	/*
	 * The pieces are uring_critical, as they hold page cache folios that
	 * an invalidation may wait for.  Under DLM the server takes the DLM
	 * lock for a piece without FUSE_WRITE_CACHE, as from a write dropping
	 * suid/sgid, and that can wait on a revoke.  So with the writeback
	 * cache such a writer keeps a single piece, and so a single critical
	 * entry, in flight.
	 */
	if (fc->writeback_cache && !(write_flags & FUSE_WRITE_CACHE))
		max_inflight = 1;

	/*
	 * Without the writeback cache, fuse_fill_write_pages() unlocks each
	 * uptodate folio once its data is in, while the WRITE is in flight.
	 * A page cache drop then would let a fault or read fill the index
	 * again from the server before it has applied the WRITE, and a store
	 * through a mapping write that stale page back whole, over this write.
	 * Hold the range lock LOCKED until the last WRITE is answered:
	 * fuse_reverse_inval_inode() waits for it, and an attribute reply
	 * leaves its drop to fuse_wt_inval_pending() below.  The drop runs on
	 * a redfsd invalidation thread, which never blocks a WRITE without the
	 * writeback cache, as those invalidations do not block.
	 *
	 * fenced records that the lock was taken, for the release below: by
	 * then the iterator is used up, and wt_inval_fence may have changed.
	 */
	if (fuse_wt_fenced(inode) && iov_iter_count(ii)) {
		if (fuse_range_lock_acquire_init(fi, &rlock, pos,
						 pos + iov_iter_count(ii) - 1,
						 FUSE_RANGE_LOCK_WRITE))
			return -EINTR;
		fenced = true;
		if (fuse_range_lock_mark_locked(fi, &rlock)) {
			fuse_range_lock_release(fi, &rlock);
			return -EINTR;
		}
	}

	if (inode->i_size < pos + iov_iter_count(ii))
		set_bit(FUSE_I_SIZE_UNSTABLE, &fi->state);

	/*
	 * Up to max_inflight page writes are sent before the oldest is waited
	 * for.  Replies are accounted in file order, so the result and ki_pos
	 * cover only the bytes before the first failed or short piece.  The
	 * pieces sent after that one were applied by the server all the same:
	 * the server's file can hold data, and a size, past the returned
	 * count, as after any write that fails part-way.
	 *
	 * A fatal signal stops sending.  The pieces in flight reference wr
	 * and the folios, so they are still waited for, also those the server
	 * has not received yet.
	 */
	while (nr || (!err && !killed && iov_iter_count(ii))) {
		struct fuse_write_pages_req *wr;
		unsigned int nr_pages;
		ssize_t count;

		if (nr == max_inflight || err || killed ||
		    !iov_iter_count(ii)) {
			wr = inflight[head];
			head = (head + 1) % FUSE_WRITE_PAGES_INFLIGHT;
			nr--;
			if (wait_for_completion_killable(&wr->done)) {
				killed = true;
				wait_for_completion(&wr->done);
			}
			if (!err) {
				err = wr->err;
				if (!err) {
					size_t num_written = wr->ia.write.out.size;

					res += num_written;
					pos += num_written;

					/* stop accounting on a short write */
					if (num_written != wr->count)
						err = -EIO;
				}
			}
			fuse_write_pages_free(wr);
			continue;
		}

		if (fatal_signal_pending(current)) {
			killed = true;
			continue;
		}

		wr = kzalloc(sizeof(*wr), GFP_KERNEL);
		if (!wr) {
			err = -ENOMEM;
			continue;
		}
		init_completion(&wr->done);
		wr->ia.write.in.write_flags |= write_flags;

		nr_pages = fuse_wr_pages(send_pos, iov_iter_count(ii),
					 fc->max_pages);
		wr->ia.ap.folios = fuse_folios_alloc(nr_pages, GFP_KERNEL,
						     &wr->ia.ap.descs);
		if (!wr->ia.ap.folios) {
			kfree(wr);
			err = -ENOMEM;
			continue;
		}

		count = fuse_fill_write_pages(&wr->ia, mapping, ii, send_pos,
					      nr_pages);
		if (count <= 0) {
			fuse_write_pages_free(wr);
			err = count;
			continue;
		}

		/*
		 * A background request goes to the next CPU's queue, whose
		 * ring task copies the payload, which pays off only when
		 * another piece is sent behind it.
		 */
		wr->count = count;
		fuse_send_write_pages(wr, iocb, send_pos,
				      max_inflight > 1 && iov_iter_count(ii));
		send_pos += count;
		inflight[(head + nr) % FUSE_WRITE_PAGES_INFLIGHT] = wr;
		nr++;
	}

	fuse_write_update_attr(inode, pos, res);
	clear_bit(FUSE_I_SIZE_UNSTABLE, &fi->state);
	if (fenced) {
		fuse_range_lock_release(fi, &rlock);
		fuse_wt_inval_pending(inode);
	}

	if (!res)
		return killed && !err ? -EINTR : err;
	iocb->ki_pos += res;
	return res;
}

/*
 * @return true if an exclusive lock for direct IO writes is needed
 */
static bool fuse_dio_wr_exclusive_lock(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *file = iocb->ki_filp;
	struct fuse_file *ff = file->private_data;
	struct inode *inode = file_inode(iocb->ki_filp);
	struct fuse_inode *fi = get_fuse_inode(inode);
	bool force_dio = test_bit(FUSE_I_FORCE_DIO, &fi->state);

	/*
	 * Server side has to advise that it supports parallel dio writes.
	 * When the inode is latched into forced direct IO, parallel writes are
	 * used unconditionally: the page cache has been flushed and is bypassed
	 * for this inode.
	 */
	if (!force_dio && !(ff->open_flags & FOPEN_PARALLEL_DIRECT_WRITES))
		return true;

	/*
	 * Append will need to know the eventual EOF - always needs an
	 * exclusive lock.
	 */
	if (iocb->ki_flags & IOCB_APPEND)
		return true;

	/* shared locks are not allowed with parallel page cache IO */
	if (!force_dio && test_bit(FUSE_I_CACHE_IO_MODE, &fi->state))
		return true;

	return false;
}

static void fuse_dio_lock(struct kiocb *iocb, struct iov_iter *from,
			  bool *exclusive, bool *uncached)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct fuse_inode *fi = get_fuse_inode(inode);

	*exclusive = fuse_dio_wr_exclusive_lock(iocb, from);
	if (*exclusive) {
		inode_lock(inode);
	} else {
		inode_lock_shared(inode);
		/*
		 * New parallal dio allowed only if inode is not in caching
		 * mode and denies new opens in caching mode. This check
		 * should be performed only after taking shared inode lock.
		 */
		if (!test_bit(FUSE_I_FORCE_DIO, &fi->state)) {
			if (fuse_inode_uncached_io_start(fi, NULL) != 0) {
				inode_unlock_shared(inode);
				inode_lock(inode);
				*exclusive = true;
			} else {
				*uncached = true;
			}
		}
	}
}

static void fuse_dio_unlock(struct kiocb *iocb, bool exclusive, bool uncached)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct fuse_inode *fi = get_fuse_inode(inode);

	if (exclusive) {
		inode_unlock(inode);
	} else {
		if (uncached)
			fuse_inode_uncached_io_end(fi);
		inode_unlock_shared(inode);
	}
}

static const struct iomap_write_ops fuse_iomap_write_ops = {
	.read_folio_range = fuse_iomap_read_folio_range,
};

/* A staged splice round: no DLM without the writeback cache */
static int fuse_wt_iomap_read_folio_range(const struct iomap_iter *iter,
					  struct folio *folio, loff_t pos,
					  size_t len)
{
	struct file *file = iter->private;
	size_t off = offset_in_folio(folio, pos);

	return fuse_do_readfolio(file, folio, off, len, fuse_wt_read_size);
}

static const struct iomap_write_ops fuse_wt_iomap_write_ops = {
	.read_folio_range = fuse_wt_iomap_read_folio_range,
};

static ssize_t fuse_direct_write_iter(struct kiocb *iocb, struct iov_iter *from);

/*
 * @return true if an exclusive inode lock is needed for a cached (buffered)
 * write.
 *
 * Buffered writes normally hold the inode rwsem exclusively, serialising all
 * writers even on disjoint ranges.  The DLM-serialised iomap writeback path is
 * the exception: the DLM already excludes cluster-wide, and i_size is committed
 * under fi->lock rather than the inode rwsem (see
 * fuse_wb_cache_write_iter()), so disjoint writers (MPI-IO / IOR) may share
 * the lock.  Mirrors fuse_dio_wr_exclusive_lock() for the direct path.
 */
static bool fuse_cache_wr_exclusive_lock(struct kiocb *iocb, bool writeback)
{
	/* Only the DLM-serialised iomap writeback path relaxes the lock. */
	if (!writeback)
		return true;

	/* Append needs the eventual EOF - always needs an exclusive lock. */
	if (iocb->ki_flags & IOCB_APPEND)
		return true;

	return false;
}

static void fuse_cache_wr_unlock(struct inode *inode, bool exclusive)
{
	if (exclusive)
		inode_unlock(inode);
	else
		inode_unlock_shared(inode);
}

/*
 * Request the DLM write lock covering a cached write.  A failure means the
 * cache would be dirtied without DLM coverage - the caller must fail the
 * write instead.  A granted-but-unrecorded lock (positive return) is covered
 * cluster-wide; proceed regardless.
 * This is the write's own grant check, so it admits the write: on a quota
 * enabled quota_lease connection fuse_get_dlm_lock() checks the quota lease
 * there and renews it or sends its first admission with @rlock in INIT and
 * the inode lock held, and checks the grant and the lease again itself
 * after each request. -EDQUOT (over quota) and any other admission error
 * are passed through.
 *
 * @rlock: passed straight through to fuse_get_dlm_lock(), which may
 * leave it READY or LOCKED; the caller must not wait for the server
 * while holding it in either state.
 */
static int fuse_cache_wr_dlm_lock(struct file *file, loff_t pos, size_t len,
				  struct fuse_range_lock *rlock)
{
	int err = fuse_get_dlm_lock(file, pos, len, FUSE_PAGE_LOCK_WRITE,
				    rlock, FUSE_QLEASE_ADMIT_WRITE, 0);

	/* admit set: fuse_get_dlm_lock() checks again, never restarts */
	WARN_ON_ONCE(err == FUSE_QLEASE_RESTART);
	return err < 0 ? err : 0;
}

/*
 * Is @iocb an append that takes its position from the append grant?
 * Every append on an append lock connection does, since redfsd
 * clears O_APPEND on the handle and writes where the kernel sends: buffered
 * ones, those that drop suid/sgid, and O_DIRECT ones alike. An O_DIRECT one
 * (F_SETFL on a buffered handle) goes through the page cache, written
 * through, like an append under the latch. Only a handle opened with
 * FOPEN_DIRECT_IO, which fuse_file_write_iter() sends down the direct path
 * first, is left for redfsd to place.
 *
 * IOCB_APPEND alone decides: it is set from the file's O_APPEND when the
 * kiocb is set up, as open() or F_SETFL left it, then pwritev2() RWF_APPEND
 * sets it and RWF_NOAPPEND clears it for that one write.
 */
static bool fuse_cache_wr_is_append(struct kiocb *iocb)
{
	struct fuse_conn *fc = get_fuse_conn(file_inode(iocb->ki_filp));

	return fc->writeback_cache && fc->append_lock &&
	       (iocb->ki_flags & IOCB_APPEND);
}

/*
 * fuse_cache_wr_append_kill_privs - drop suid/sgid before an append grant
 *
 * With handle_killpriv_v2 fuse_setattr() leaves the kill to the server,
 * which does it from a WRITE carrying FUSE_WRITE_KILL_SUIDGID. An append on
 * the grant path sends its WRITEs with FUSE_WRITE_CACHE while its range
 * lock is LOCKED: a server that took the sattr lock to change the mode
 * would revoke this node's grant and wait on that range lock, which waits
 * on the WRITE. So drop the bits here with an explicit SETATTR of the mode,
 * under the exclusive inode lock and before any range lock, as a chmod
 * would. The WRITEs then find nothing to kill.
 *
 * Unlike a buffered write, this runs before generic_write_checks(): the
 * position those checks need is known only from the grant, which the kill
 * has to precede. An append they then reject, past RLIMIT_FSIZE or
 * s_maxbytes, has already dropped the bits.
 */
static int fuse_cache_wr_append_kill_privs(struct file *file)
{
	struct inode *inode = file_inode(file);
	struct mnt_idmap *idmap = file_mnt_idmap(file);
	struct iattr attr = { .ia_valid = ATTR_MODE | ATTR_FORCE };
	int kill;

	if (!get_fuse_conn(inode)->handle_killpriv_v2)
		return 0;
	kill = setattr_should_drop_suidgid(idmap, inode);
	if (!kill)
		return 0;
	attr.ia_mode = inode->i_mode;
	if (kill & ATTR_KILL_SUID)
		attr.ia_mode &= ~S_ISUID;
	if (kill & ATTR_KILL_SGID)
		attr.ia_mode &= ~S_ISGID;
	return notify_change(idmap, file->f_path.dentry, &attr, NULL);
}

/*
 * fuse_cache_wr_append_place - place an append on an append lock connection
 *
 * Called with i_rwsem held exclusive
 * and no range lock. Kills suid/sgid first, while no range lock is held,
 * because that can wait for the server (see the comment before
 * kiocb_modified() in __fuse_cache_write_iter()). Then takes an INIT range
 * lock over the whole file, takes the grant with FUSE_DLM_LOCK_APPEND or
 * finds it held, and moves the range lock to LOCKED. The reply's size sets
 * i_size (fuse_dlm_grant_size()), and generic_write_checks() puts ki_pos
 * there for IOCB_APPEND as for any append. From the reply on, the range
 * lock is READY or LOCKED: another node's append or truncate has to revoke
 * this node's grant, and the revoke and its invalidate wait for the range
 * lock. The exclusive i_rwsem keeps local writers and truncates off, and an
 * attribute reply does not lower i_size under a write grant. So i_size
 * holds until the copy is done.
 *
 * Where the append lands is not known before the grant: the reply's size
 * can be below i_size as well as above it, after a remote truncate that
 * reached this node while it held no grant. So the range lock covers the
 * whole file, and every position is covered.
 *
 * fuse_get_dlm_lock() returns with @rlock LOCKED when it found the grant
 * held, READY after a reply, and INIT, READY or LOCKED on an error. Moving
 * a LOCKED range lock to LOCKED again returns at once, and a range lock is
 * released the same way in any state.
 *
 * Return: the number of bytes to write, with @rlock LOCKED; 0 or a negative
 * error, with @rlock released.
 */
static ssize_t fuse_cache_wr_append_place(struct kiocb *iocb,
					   struct iov_iter *from,
					   struct fuse_range_lock *rlock)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	struct fuse_inode *fi = get_fuse_inode(inode);
	ssize_t count;
	loff_t pos;
	int err;

	lockdep_assert_held_write(&inode->i_rwsem);

	if (!iov_iter_count(from))
		return 0;

	err = fuse_cache_wr_append_kill_privs(file);
	if (err)
		return err;
	err = kiocb_modified(iocb);
	if (err)
		return err;

	/*
	 * Fault the source in before the range lock: a fault on a mapping
	 * of this file would wait for it. As in generic_perform_write(),
	 * only a source of which nothing can be faulted in fails; the copy
	 * of a partly faulted one ends short.
	 */
	count = iov_iter_count(from);
	if (fault_in_iov_iter_readable(from, count) == count)
		return -EFAULT;

	err = fuse_range_lock_acquire_init(fi, rlock, 0, LLONG_MAX,
					    FUSE_RANGE_LOCK_WRITE);
	if (err)
		return err;	/* not inserted, nothing to release */

	/* @offset is ignored: the append asks from the page of i_size */
	err = fuse_get_dlm_lock(file, 0, count, FUSE_PAGE_LOCK_WRITE, rlock,
				FUSE_QLEASE_ADMIT_WRITE,
				FUSE_DLM_LOCK_APPEND);
	/* admit set: fuse_get_dlm_lock() checks again, never restarts */
	if (WARN_ON_ONCE(err == FUSE_QLEASE_RESTART))
		err = -EIO;
	/* FUSE_DLM_GRANT_UNRECORDED is covered cluster-wide; go on */
	if (err < 0)
		goto release;

	/* The range lock is READY or LOCKED: i_size no longer moves */
	pos = i_size_read(inode);

	err = fuse_range_lock_mark_locked(fi, rlock);
	if (err)
		goto release;

	trace_fuse_append_grant(inode, count, pos, fuse_inode_force_dio(inode));

	/* IOCB_APPEND: ki_pos = i_size, the position just placed */
	count = generic_write_checks(iocb, from);
	WARN_ON_ONCE(count > 0 && iocb->ki_pos != pos);
	if (count > 0)
		return count;
	err = count;
release:
	fuse_range_lock_release(fi, rlock);
	return err;
}

/*
 * Fold one buffered write size into the rolling mean of this inode's write
 * sizes and report whether the file is being streamed: the same buffer size
 * arriving FUSE_WRITE_STREAM_RUN times over, which is what a writer working
 * through a file a record at a time looks like from here.  A size outside the
 * tolerance around the mean starts the run again from that size, so a writer
 * changing its record is followed rather than averaged with what it did
 * before.
 *
 * The mean is per inode rather than per handle, so a stream stays one stream
 * across reopens and across the handles of a shared file, whose writers are
 * streaming it together without any one of them being sequential.
 *
 * A hint only, read and written without the inode lock, which the DLM path
 * holds shared: writers landing on it together cost a misread run, not
 * correctness.  Each mark is read once into a local and written once for that
 * to hold.
 */
static bool fuse_write_stream_update(struct fuse_inode *fi, size_t len)
{
	unsigned int sample = min_t(size_t, len, FUSE_WRITE_EWMA_MAX);
	unsigned int ewma = READ_ONCE(fi->write_size_ewma);
	unsigned int run = READ_ONCE(fi->write_stream_run);
	unsigned int avg = ewma >> FUSE_WRITE_EWMA_SHIFT;

	if (run && abs_diff(sample, avg) <= avg >> FUSE_WRITE_TOL_SHIFT) {
		/* E += sample - (E >> SHIFT); avg = E >> SHIFT */
		WRITE_ONCE(fi->write_size_ewma, ewma + sample - avg);
		if (run < FUSE_WRITE_STREAM_RUN)
			run++;
	} else {
		WRITE_ONCE(fi->write_size_ewma,
			   sample << FUSE_WRITE_EWMA_SHIFT);
		run = 1;
	}
	WRITE_ONCE(fi->write_stream_run, run);

	return run >= FUSE_WRITE_STREAM_RUN;
}

/*
 * Off by default: with it set, a record that failed on the server is reported
 * by a later write, fsync() or close() instead of by the write(2) that wrote
 * it.
 */
static unsigned int stream_write_behind;
module_param(stream_write_behind, uint, 0644);
MODULE_PARM_DESC(stream_write_behind,
		 "Chunks of a streamed buffered write left under writeback behind the writer (0: write through)");

/*
 * The largest power of two a FUSE_WRITE carries.  Every power-of-two
 * erasure-coding bucket up to that size divides it, so a request that starts
 * and ends on its boundaries covers whole buckets, whether or not the server
 * set align_page_order.
 */
static loff_t fuse_write_chunk(struct fuse_conn *fc)
{
	size_t cap = min_t(size_t, fc->max_write,
			   (size_t)fc->max_pages << PAGE_SHIFT);

	return rounddown_pow_of_two(cap);
}

/*
 * Report a writeback error that no write through @file has reported yet, once.
 * A cursor of its own leaves f_wb_err to fsync() and AS_EIO to close(), so
 * that both still report the error in their turn.
 */
static int fuse_write_check_wb_err(struct file *file)
{
	struct fuse_file *ff = file->private_data;
	errseq_t *wb_err = &file->f_mapping->wb_err;
	int err;

	if (!errseq_check(wb_err, READ_ONCE(ff->write_wb_err)))
		return 0;

	spin_lock(&file->f_lock);
	err = errseq_check_and_advance(wb_err, &ff->write_wb_err);
	spin_unlock(&file->f_lock);

	return err;
}

static void fuse_write_behind_wait(struct address_space *mapping,
				   loff_t start, loff_t end)
{
	pgoff_t index = start >> PAGE_SHIFT;
	pgoff_t last = end >> PAGE_SHIFT;
	struct folio_batch fbatch;
	unsigned int i, nr;
	int err = 0;

	folio_batch_init(&fbatch);
	while (!err && index <= last) {
		nr = filemap_get_folios_tag(mapping, &index, last,
					    PAGECACHE_TAG_WRITEBACK, &fbatch);
		if (!nr)
			break;
		for (i = 0; i < nr && !err; i++)
			err = folio_wait_writeback_killable(fbatch.folios[i]);
		folio_batch_release(&fbatch);
		cond_resched();
	}
}

/*
 * Put each chunk that a write of [pos, pos + len) completed under writeback at
 * once, then wait for the chunk @chunks behind it: a writer keeps at most that
 * many chunks under writeback and less than one dirty, and the folios it
 * leaves behind turn clean and reclaimable soon after.
 *
 * Called with no lock held: nothing here may hold off an invalidate or a
 * truncate.
 */
static void fuse_write_behind(struct file *file, loff_t pos, size_t len,
			      unsigned int chunks)
{
	struct address_space *mapping = file->f_mapping;
	loff_t chunk = fuse_write_chunk(get_fuse_conn(mapping->host));
	loff_t window = (loff_t)chunks * chunk;
	loff_t start = round_down(pos, chunk);
	loff_t end = round_down(pos + len, chunk);

	if (end <= pos)
		return;

	/* A pass that starts on a chunk boundary sends aligned requests. */
	filemap_flush_range(mapping, start, end - 1);

	/*
	 * Not filemap_fdatawait_range(): it would clear the AS_EIO that
	 * fuse_flush() reports, and could not be killed while the server
	 * holds the requests.
	 */
	if (end - window > 0)
		fuse_write_behind_wait(mapping, max_t(loff_t, start - window, 0),
				       end - window - 1);
}

/*
 * Buffered write without the writeback cache: every write goes to the
 * server from here under the exclusive inode lock, and nothing is left
 * dirty behind it.
 */
static ssize_t fuse_wt_cache_write_iter(struct kiocb *iocb,
					struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	bool stage = READ_ONCE(get_fuse_inode(inode)->splice_stager) == current;
	ssize_t written = 0;
	ssize_t err, count;

	if (fuse_inode_force_dio(inode))
		return fuse_direct_write_iter(iocb, from);

	inode_lock(inode);

	err = count = generic_write_checks(iocb, from);
	if (err <= 0)
		goto out;

	err = kiocb_modified(iocb);
	if (err)
		goto out;

	if (fuse_inode_force_dio(inode)) {
		inode_unlock(inode);
		return fuse_direct_write_iter(iocb, from);
	}

	task_io_account_write(count);

	if (iocb->ki_flags & IOCB_DIRECT) {
		written = generic_file_direct_write(iocb, from);
		if (written < 0 || !iov_iter_count(from))
			goto out;
		written = direct_write_fallback(iocb, from, written,
						fuse_perform_write(iocb, from, 0));
	} else if (stage) {
		/*
		 * Left dirty for fuse_wt_splice_write() to write back.  The
		 * inode lock is exclusive, and iomap moves i_size under it.
		 */
		written = iomap_file_buffered_write(iocb, from, &fuse_iomap_ops,
						    &fuse_wt_iomap_write_ops,
						    iocb->ki_filp);
	} else {
		written = fuse_perform_write(iocb, from, 0);
	}
out:
	inode_unlock(inode);
	if (written > 0)
		written = generic_write_sync(iocb, written);

	return written ? written : err;
}

static void fuse_write_grant_ahead(struct file *out, loff_t pos, size_t len);
static void fuse_write_run_advance(struct file *out, loff_t pos, loff_t next);

static ssize_t __fuse_wb_cache_write_iter(struct kiocb *iocb,
					  struct iov_iter *from,
					  bool *size_moved, int *stream_seen)
{
	struct file *file = iocb->ki_filp;
	struct mnt_idmap *idmap = file_mnt_idmap(file);
	struct address_space *mapping = file->f_mapping;
	ssize_t written = 0;
	struct inode *inode = mapping->host;
	ssize_t err, count;
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_range_lock rlock;
	bool writeback = false;
	bool stream = false;
	bool through = false;
	bool run = false;
	loff_t run_pos = iocb->ki_pos;
	unsigned int behind = 0;
	bool range_locked = false;
	bool exclusive = true;
	loff_t dlm_pos = 0;
	size_t dlm_len = 0;
	u32 request_mask;
	/* Ordered before the inval_mask test below; see fuse_bump_size_gen(). */
	u64 size_gen = smp_load_acquire(&fi->size_gen);
	bool fetch_size;
	bool fetched = false;
	bool ask_size;
	bool append_grant = fuse_cache_wr_is_append(iocb);

	/*
	 * An O_DIRECT write (e.g. set with F_SETFL) on a cached inode under
	 * DLM goes out as a WRITE without FUSE_WRITE_CACHE, for which the
	 * server takes the DLM lock itself.  Holding our own grant and a
	 * LOCKED range lock across it would deadlock: the server revokes
	 * the grant, and the NOTIFY_INVAL_INODE that follows waits on the
	 * range lock until the WRITE returns.  Send it as a plain direct
	 * write instead, which takes neither.
	 *
	 * An append on an append lock connection takes the append path
	 * instead, latched or O_DIRECT: it goes through the page cache and
	 * is written through with FUSE_WRITE_CACHE, under the grant.
	 */
	if (!append_grant &&
	    (fuse_inode_force_dio(inode) || (iocb->ki_flags & IOCB_DIRECT)))
		return fuse_direct_write_iter(iocb, from);

	/* Update mode for SUID clearing, and also update size if the file
	 * is opened with O_APPEND mode.
	 *
	 * An append on the append grant path takes the size from its
	 * grant; any other O_APPEND write keeps asking for it here,
	 * also on an append lock connection.
	 */
	request_mask = ((file->f_flags & O_APPEND) && !append_grant) ?
		       (STATX_SIZE | STATX_MODE) : STATX_MODE;

	/*
	 * Under DLM a remote truncate reaches us as a whole-file
	 * invalidate, which marks the size stale but leaves i_size
	 * at the old, larger value.  This write decides from i_size
	 * whether it extends the file, and writeback crops the EOF
	 * folio at i_size.  A write ending below a stale i_size
	 * would claim no extension and send its last folio whole,
	 * growing the server's size to the page boundary with zeros
	 * past the real EOF.
	 *
	 * So fetch the size after a whole-file invalidate, but only
	 * for a write ending below i_size: one ending at or past it
	 * extends the file whatever the real size is.  O_APPEND asks
	 * for the size anyway.  The invalidates this node's own
	 * write requests cause do not move size_gen; see
	 * fuse_reverse_inval_inode().
	 *
	 * The fetch has to happen here, before any lock is taken: the
	 * server reads an exact size under a sattr PR lock, which
	 * conflicts with the CW lock behind our own write grant, and
	 * revoking that would invalidate our range lock while we wait
	 * on the reply.  Here the request is no different from a
	 * stat().  A size_gen that moves again before the write's
	 * range lock is LOCKED sends such a write back here; see
	 * fuse_wb_cache_write_iter().
	 */
	fetch_size = !fc->append_lock && !(file->f_flags & O_APPEND) &&
		     iocb->ki_pos + (loff_t)iov_iter_count(from) <
			     i_size_read(inode) &&
		     size_gen != READ_ONCE(fi->write_size_gen) &&
		     (READ_ONCE(fi->inval_mask) & STATX_SIZE);

	if (fetch_size)
		request_mask |= STATX_SIZE;
	/*
	 * Raised for a refresh that asks the server for a stale size
	 * alone: the fetch, and the one of an O_APPEND write.  The
	 * mode refresh of any other write revokes nothing of ours,
	 * and a whole-file invalidate that lands during it is not our
	 * own.  Neither is one that lands while an O_APPEND write
	 * finds the size valid and sends nothing.  An O_APPEND
	 * refresh sent only because the attributes timed out goes
	 * without the count: its own revoke then bumps size_gen,
	 * which costs a later write one fetch.
	 */
	ask_size = fetch_size ||
		   ((request_mask & STATX_SIZE) &&
		    (READ_ONCE(fi->inval_mask) & STATX_SIZE));
	if (ask_size)
		atomic_inc(&fi->write_self_fetch);
	err = fuse_update_attributes(mapping->host, file, request_mask);
	/*
	 * Reading the size revokes our own CW write grant, if we hold
	 * one.  The revoke reaches us before the reply and bumps
	 * attr_version, so fuse_change_attributes() drops the reply
	 * and the size stays stale.  The grant is gone by then, so
	 * asking once more gets an answer that is applied, unless
	 * another writer has taken a grant in between.  The revoke
	 * leaves size_gen alone; see fuse_reverse_inval_inode().
	 * The test reads inval_mask without fi->lock, as a hint:
	 * fetched is decided under fi->lock below.
	 */
	if (!err && fetch_size &&
	    (READ_ONCE(fi->inval_mask) & STATX_SIZE))
		err = fuse_update_attributes(mapping->host, file,
					     request_mask);
	if (ask_size) {
		/*
		 * Under fi->lock, which fuse_reverse_inval_inode()
		 * holds to mark the size stale and to test the count:
		 * an invalidate taken for this request's own has
		 * marked the size stale by the time the count drops.
		 */
		spin_lock(&fi->lock);
		atomic_dec(&fi->write_self_fetch);
		fetched = !(fi->inval_mask & STATX_SIZE);
		spin_unlock(&fi->lock);
	}
	if (err)
		return err;
	/*
	 * Recorded only on a fetch: a write that skipped it must
	 * leave the fetch to a later one that ends below i_size.
	 * And only on a fetch whose reply was applied.  A size left
	 * stale is one the fetch did not get, or one an invalidate
	 * has overtaken, a remote truncate taken for the fetch's own
	 * included.  Such a write starts over to ask again, as one
	 * whose size_gen moves before its range lock is LOCKED does;
	 * it holds nothing yet.  The last try goes on with the i_size
	 * it has.
	 */
	if (fetch_size) {
		if (fetched)
			WRITE_ONCE(fi->write_size_gen, size_gen);
		trace_fuse_write_size_check(inode, size_gen,
					    READ_ONCE(fi->size_gen), false,
					    fetched);
		if (!fetched && size_moved) {
			*size_moved = true;
			return 0;
		}
	}

	/*
	 * A write that drops suid/sgid stays off the writeback path, so it
	 * holds i_rwsem exclusive and is written through.
	 *
	 * With handle_killpriv_v2 that is because the server does the
	 * killing from the WRITE itself.  Without it, fuse_wb_setattr()
	 * has to ask the server, and fuse_wb_do_setattr() freezes
	 * writepages around that SETATTR: fuse_set_nowrite() asserts
	 * BUG_ON(fi->writectr < 0), which assumes an exclusive
	 * i_rwsem, and the DLM-relaxed buffered write path below holds
	 * it only shared.  Two writers can both see the bits set
	 * before either has cleared them, and the second one would
	 * then oops inside spin_lock(&fi->lock).
	 *
	 * The bits are read without the inode lock here, so a server
	 * attribute update can still set them between this test and
	 * file_remove_privs().  That leaves the same race, but only
	 * for writers whose mode changed underneath them, rather than
	 * for every write to a suid file.
	 */
	if (!setattr_should_drop_suidgid(idmap, file_inode(file)))
		writeback = true;

	/*
	 * Every write that can be cached feeds the rolling mean, streamed or
	 * not: a writer changing its record has to be seen as well.  The size
	 * is the one the caller asked for, before generic_write_checks() has
	 * had a chance to clamp it, which is the record the writer is working
	 * with.
	 *
	 * Not so a write that drains a pipe: splice, sendfile and the
	 * copy_file_range fallback hand over one pipe's worth at a time, 64 KiB
	 * through the internal pipe of the last two.  That size is the pipe's,
	 * not a record of the writer's.  Written through, every pipe would
	 * cost a synchronous round trip, where writeback batches them into
	 * max_write requests.  iter_file_splice_write() passes it as a bvec in
	 * a sync kiocb; io_uring's registered buffers are bvecs in an async
	 * one and remain records.
	 *
	 * One write(2) is one record, however many passes the size check in
	 * fuse_wb_cache_write_iter() sends it through: fold it in on the first
	 * pass only and keep that answer for the others.  Counting every pass
	 * made a single record look like a stream of them.
	 */
	if (writeback && !(iov_iter_is_bvec(from) && is_sync_kiocb(iocb))) {
		if (*stream_seen < 0)
			*stream_seen = fuse_write_stream_update(fi,
							iov_iter_count(from));
		stream = *stream_seen;
	}

	/*
	 * A streamed write of FUSE_WRITE_STREAM_MIN or more is written through
	 * from here instead of being left dirty: the folios a stream writes are
	 * never read back, and a write sent from here leaves them clean, so
	 * reclaim takes them without a writeback pass and i_size is the
	 * server's again as soon as the write returns.  Size is the whole of
	 * the test: what a record is worth a write of its own, not where it
	 * lands or how it fits the alignment the server asked for.
	 *
	 * Only where the server took FUSE_BIG_WRITES: without it
	 * fuse_fill_write_pages() fills one page per request, and a record
	 * costs a round trip per page instead of one per fc->max_write.
	 */
	through = stream && fc->big_writes &&
		  iov_iter_count(from) >= FUSE_WRITE_STREAM_MIN;

	/* An append lands at EOF, not at ki_pos. */
	run = through && !(iocb->ki_flags & IOCB_APPEND);
	if (run)
		fuse_write_grant_ahead(file, run_pos, iov_iter_count(from));

	/*
	 * With stream_write_behind set, the record is cached and written back
	 * right behind the writer instead (fuse_write_behind()).  An O_SYNC or
	 * O_DSYNC record has to reach the server before write(2) returns
	 * either way.
	 */
	if (through && !(iocb->ki_flags & IOCB_DSYNC)) {
		behind = READ_ONCE(stream_write_behind);
		if (behind) {
			through = false;
			err = fuse_write_check_wb_err(file);
			if (err)
				return err;
		}
	}

	/*
	 * Quota admission runs at the grant checks below (D10), in
	 * fuse_get_dlm_lock(): a renewal or a first admission is sent there
	 * with the range lock in INIT and the inode lock held, and the grant
	 * and the lease are checked again after it.  All four DLM requests
	 * below run before a byte is copied, so nothing is written yet when
	 * one fails with -EDQUOT or another admission error.
	 */
	exclusive = fuse_cache_wr_exclusive_lock(iocb, writeback);

	if (exclusive)
		inode_lock(inode);
	else
		inode_lock_shared(inode);

	/*
	 * Reserve the IO range lock in INIT state over the byte range this
	 * write will (provisionally) touch before requesting the DLM write
	 * lock below, and before taking i_rwsem: the request is an
	 * unbounded cluster round trip, and holding the writer-priority
	 * rwsem across it would park a truncate -- and behind it every
	 * later writer -- for the duration.  An INIT range is invisible to
	 * fuse_reverse_inval_inode(), so a NOTIFY invalidate overlapping
	 * this range runs to completion instead of waiting out the
	 * request.  The grant-to-use window this leaves open is closed by
	 * the exact-range DLM request once the write's final range is known
	 * below, which moves the range lock to LOCKED as part of its reply.
	 * Only the append case must wait for the lock: its range depends
	 * on i_size, which is stable only under the exclusive inode lock.
	 */
	if (writeback && !(iocb->ki_flags & IOCB_APPEND)) {
		dlm_pos = iocb->ki_pos;
		dlm_len = iov_iter_count(from);

		err = fuse_range_lock_acquire_init(fi, &rlock, dlm_pos,
						   dlm_pos + dlm_len - 1,
						   FUSE_RANGE_LOCK_WRITE);
		if (err) {
			fuse_cache_wr_unlock(inode, exclusive);
			return err;
		}
		range_locked = true;

		/*
		 * Pass the provisional range lock through, not NULL:
		 * redfs_get_dlm_lock() trusts an already-held grant only
		 * once the range lock is LOCKED, which fences a concurrent
		 * revoke, and for a request that reaches the server, reply
		 * processing marks it READY before an invalidate queued
		 * behind the reply can run.  Without it, the grant check
		 * and the recording of a new grant race an invalidate of
		 * the same DLM range.  The range lock may therefore leave
		 * this call READY or LOCKED; it is released before
		 * kiocb_modified() below and re-acquired narrower, in INIT
		 * state, once the exact write range is known.
		 */
		err = fuse_cache_wr_dlm_lock(file, dlm_pos, dlm_len, &rlock);
		if (err) {
			fuse_range_lock_release(fi, &rlock);
			fuse_cache_wr_unlock(inode, exclusive);

			return err;
		}
	}

	/* note that this small code dup will save us a lot of headache later
	 * when appends are done concurrently without using parallel direct writes */
	if (writeback && (iocb->ki_flags & IOCB_APPEND) && !append_grant) {
		/*
		 * An append write lands at the current EOF no matter what
		 * ki_pos holds: generic_write_checks() rewrites ki_pos to
		 * i_size for IOCB_APPEND.  Lock where the data will land.
		 */
		dlm_pos = i_size_read(inode);
		dlm_len = iov_iter_count(from);

		err = fuse_range_lock_acquire_init(fi, &rlock, dlm_pos,
						   dlm_pos + dlm_len - 1,
						   FUSE_RANGE_LOCK_WRITE);
		if (err)
			goto out;
		range_locked = true;

		/* Provisional range lock passed through, not NULL: see the
		 * comment above the first redfs_cache_wr_dlm_lock() call. */
		err = fuse_cache_wr_dlm_lock(file, dlm_pos, dlm_len, &rlock);
		if (err)
			goto out;
	}

	if (append_grant) {
		/* LOCKED on a positive count, released otherwise */
		count = fuse_cache_wr_append_place(iocb, from, &rlock);
		if (count <= 0) {
			err = count;
			goto out;
		}
		range_locked = true;
		goto placed;
	}

	err = count = generic_write_checks(iocb, from);
	if (err <= 0)
		goto out;

	/*
	 * The exclusive inode lock does not pin i_size for the append:
	 * attribute replies move it under fi->lock alone, so
	 * generic_write_checks() may have put ki_pos past the granted
	 * range.  Re-lock where the write really lands; dlm_pos tracks it
	 * so the exact-range request further down covers the same range.
	 */
	if (writeback && (iocb->ki_flags & IOCB_APPEND) &&
	    iocb->ki_pos != dlm_pos) {

		fuse_range_lock_release(fi, &rlock);
		range_locked = false;
		dlm_pos = iocb->ki_pos;
		dlm_len = count;
		err = fuse_range_lock_acquire_init(fi, &rlock, dlm_pos,
						   dlm_pos + dlm_len - 1,
						   FUSE_RANGE_LOCK_WRITE);
		if (err)
			goto out;
		range_locked = true;

		/* Provisional range lock passed through, not NULL: see the
		 * comment above the first redfs_cache_wr_dlm_lock() call. */
		err = fuse_cache_wr_dlm_lock(file, dlm_pos, dlm_len, &rlock);
		if (err)
			goto out;
	}

    /*
     * Drop the provisional range lock before kiocb_modified(): the
     * DLM request above may have left it READY or LOCKED, and nothing
     * held in either state may wait for the server.
     */
    if (range_locked) {
        fuse_range_lock_release(fi, &rlock);
        range_locked = false;
    }

	/*
	 * Kill suid/sgid here, before the range lock moves to LOCKED below,
	 * instead of leaving it next to the write itself.  S_NOCMTIME leaves
	 * kiocb_modified() only file_remove_privs(), which reaches the
	 * server: without handle_killpriv[_v2]
	 * fuse_wb_setattr() kills the bits by asking it (a FUSE_GETATTR to
	 * refresh the mode, then a FUSE_SETATTR, which for a writeback
	 * inode first flushes and freezes writepages), and
	 * security_inode_killpriv() can drop the capability xattr with
	 * another round trip.  A server may have to invalidate this inode
	 * from inside such a handler; its NOTIFY_INVAL_INODE then calls
	 * fuse_range_lock_acquire_locked(), which does not wait on our INIT
	 * range.  Nothing held once the range lock is LOCKED may wait for
	 * the server.
	 *
	 * This also runs before the forced-DIO re-route below, so a re-routed
	 * write repeats it; there is nothing left to do the second time.
	 */
	err = kiocb_modified(iocb);
	if (err)
		goto out;

	/*
	 * Re-acquire the range lock for the exact range this write will
	 * touch -- generic_write_checks() may have trimmed count below the
	 * provisional dlm_len -- in INIT state so an invalidate that is
	 * already draining an overlapping range is not waited on here
	 * either.
	 */
	if (writeback) {
		dlm_pos = iocb->ki_pos;
		dlm_len = count;

		err = fuse_range_lock_acquire_init(fi, &rlock, dlm_pos,
						   dlm_pos + dlm_len - 1,
						   FUSE_RANGE_LOCK_WRITE);
		if (err)
			goto out;
		range_locked = true;

		/*
		 * Request the DLM write lock for the exact range this write
		 * will touch, with the range lock itself passed through this
		 * time: fuse_get_dlm_lock() moves it to READY as part of
		 * processing the reply (or directly to LOCKED right away, if
		 * the range is already covered by the provisional grant
		 * above -- see its fast path, which re-validates the grant
		 * itself once LOCKED before trusting it, falling back to a
		 * fresh round trip if a concurrent invalidate revoked it).
		 * Nothing more is left to re-validate below.
		 */
		err = fuse_cache_wr_dlm_lock(file, dlm_pos, dlm_len, &rlock);
		if (err)
			goto out;
	}

	/*
	 * Move the range lock to LOCKED.  The DLM request above already
	 * moved it to READY as part of processing its reply (or straight to
	 * LOCKED via its fast path), so this call promotes it the rest of
	 * the way.  This blocks only if a NOTIFY invalidate is currently
	 * draining an overlapping range, and once granted fences any *new*
	 * overlapping invalidate until the range lock is released below
	 * (see out:).  This is what gives invalidation an exact conflict
	 * test instead of draining every in-flight cached reader/writer on
	 * the inode.  It also serializes us against a concurrent
	 * fuse_wb_cache_read_iter() on an overlapping range, and against
	 * another shared-locked writer on an overlapping range.
	 */
	if (range_locked) {
		err = fuse_range_lock_mark_locked(fi, &rlock);
		if (err)
			goto out;

		/*
		 * A size_gen bump since the size check at the top may be a
		 * remote truncate that landed before our grant, leaving i_size
		 * stale again; so may this write's grant reply showing a
		 * smaller size after a revoke (FUSE_I_SHRINK_PENDING).  The
		 * invalidates this write's own requests cause do not bump
		 * size_gen; fuse_reverse_inval_inode() names the remote
		 * truncate that this misses.  A truncate below the end of this
		 * write can no longer land now: it has to revoke our grant, and
		 * the LOCKED range lock holds that off.  Nothing has been
		 * copied yet, so the write drops the locks and starts over:
		 * the caller first applies a pending shrink under the
		 * exclusive inode lock, and a write ending below i_size
		 * fetches the size.  Any other write does not need it.
		 */
		if (size_moved &&
		    (test_bit(FUSE_I_SHRINK_PENDING, &fi->state) ||
		     (READ_ONCE(fi->size_gen) != size_gen &&
		      iocb->ki_pos + (loff_t)iov_iter_count(from) <
			      i_size_read(inode)))) {
			trace_fuse_write_size_check(inode, size_gen,
						    READ_ONCE(fi->size_gen), true,
						    false);
			fuse_range_lock_release(fi, &rlock);
			fuse_cache_wr_unlock(inode, exclusive);
			*size_moved = true;
			return 0;
		}
	}

placed:
	if (append_grant && (!writeback || fuse_inode_force_dio(inode) ||
			     (iocb->ki_flags & IOCB_DIRECT))) {
		/*
		 * Written through under the grant, which leaves no dirty
		 * folio. Under the latch, where the direct path would
		 * split the append into pieces the server places one by
		 * one. And an append that drops suid/sgid, which stays off
		 * the writeback path (see where writeback is decided): the
		 * WRITE is sent from the writer's context. The bits are
		 * already gone by then (fuse_cache_wr_append_kill_privs()),
		 * so the server has nothing to kill under our grant.  And an
		 * O_DIRECT append, which the direct path would also split:
		 * it leaves clean folios behind, as a write through does.
		 */
		through = true;
		behind = 0;
	} else if (fuse_inode_force_dio(inode)) {
		if (range_locked)
			fuse_range_lock_release(fi, &rlock);
		fuse_cache_wr_unlock(inode, exclusive);
		return fuse_direct_write_iter(iocb, from);
	}

	task_io_account_write(count);

	if (through) {
		loff_t pos = iocb->ki_pos;

		/*
		 * What is cached under the write goes to the server before it:
		 * fuse_fill_write_pages() copies into the folios and marks them
		 * uptodate, but never clears dirty, so a dirty one left here
		 * would be written back on top of the bytes sent below.  Under
		 * DLM the LOCKED range lock holds off an invalidate and any
		 * overlapping reader or writer of this node across all of it,
		 * without one the exclusive inode lock does, and the grant
		 * requested above keeps the other nodes off the bytes, as for a
		 * cached write.
		 */
		if (mapping->nrpages) {
			err = filemap_write_and_wait_range(mapping, pos,
							   pos + count - 1);
			if (err)
				goto out;
		}

		/*
		 * The folios are left clean and uptodate, and i_size is
		 * committed from inside.  Nothing here freezes writepages or
		 * pins the caller's pages, so the relaxed shared inode lock of
		 * the DLM path carries this as it does a cached write.
		 *
		 * FUSE_WRITE_CACHE: this is a write from the page cache of a
		 * range this node holds the DLM lock for.  A server taking the
		 * lock for the write, as it does for one without the flag,
		 * would wait for the lock we are holding across the request.
		 *
		 * The server does not stamp a FUSE_WRITE_CACHE write: the
		 * times are ours, as for a cached write, and reach the server
		 * through ->write_inode() once the stamp has dirtied the inode.
		 */
		spin_lock(&fi->lock);
		fuse_size_floor_push(fi, 0);
		spin_unlock(&fi->lock);
		written = fuse_perform_write(iocb, from, FUSE_WRITE_CACHE);
		if (written > 0) {
			/* again: a revoke may have cleared it meanwhile */
			spin_lock(&fi->lock);
			fuse_size_floor_push(fi, iocb->ki_pos);
			spin_unlock(&fi->lock);
			fuse_cached_write_update_time(inode);
		}
	} else if (writeback) {
		loff_t pos = iocb->ki_pos;
		loff_t end = pos + count;
		loff_t orig_size = 0;
		/* before the claim below, or iomap, raises it */
		loff_t size_before = i_size_read(inode);
		bool extended = false;

		/*
		 * i_size is not protected by the shared lock in inode->i_rwsem.
		 * So if iomap_write_iter() grew EOF past i_size via its normal
		 * unlocked read-modify-write, two concurrent writers could race
		 * and one's update would get lost.
		 * To avoid this, claim the extension up front under fi->lock,
		 * so iomap sees pos + written <= i_size and never touches i_size
		 * itself. The update can then safely happen here, the same way
		 * fuse_write_update_attr() commits size on the direct io path.
		 *
		 * The lockless pre-check below avoids needlessly locking fi->lock
		 * if writes fall within the existing i_size.
		 * Operations that grow the file size take fi->lock, whereas a
		 * truncate holds the inode->i_rwsem exclusive. A stale read
		 * may over trigger this slow path, but it won’t miss an extension
		 * beyond i_size.
		 *
		 * The exclusive path keeps the classic behavior
		 * iomap owns the i_size update, serialized by the inode lock.
		 */
		if (!exclusive && end > i_size_read(inode)) {
			spin_lock(&fi->lock);
			orig_size = i_size_read(inode);
			if (end > orig_size) {
				i_size_write(inode, end);
				trace_fuse_isize_change(inode, orig_size, end,
							FUSE_ISIZE_WRITE_CLAIM);
				extended = true;
			}
			spin_unlock(&fi->lock);

			/* Zero the tail of the folio straddling the old EOF. */
			if (extended && orig_size < pos)
				pagecache_isize_extended(inode, orig_size, pos);
		}

		/*
		 * Also before the copy, so that a renewal during a long write
		 * flushes what it dirtied so far.
		 */
		if (fc->quota_lease && end > size_before)
			set_bit(FUSE_I_QLEASE_EXTENDED, &fi->state);

		/*
		 * Use iomap so that we can do granular uptodate reads
		 * and granular dirty tracking for large folios.
		 */
		written = iomap_file_buffered_write(iocb, from,
						    &fuse_iomap_ops,
						    &fuse_iomap_write_ops,
						    file);
		if (written > 0)
			fuse_cached_write_update_time(inode);
		/*
		 * The next quota lease renewal has to flush this growth. After
		 * the last page is dirty and i_size is raised: a renewal clears
		 * the bit before it starts writeback. A size_before that
		 * another writer raised meanwhile sets it for nothing, which
		 * costs one flush.
		 */
		if (fc->quota_lease && written > 0 &&
		    iocb->ki_pos > size_before) {
			smp_mb__before_atomic();	/* the pages are dirty first */
			set_bit(FUSE_I_QLEASE_EXTENDED, &fi->state);
		}

		/*
		 * Reconcile the speculative extension with what was actually
		 * written (short write, error, or nothing written all retract
		 * to the reached position).  Only retract if no concurrent
		 * extender has pushed i_size past our claim; otherwise
		 * [reached, end) is a legitimate hole inside their extension and
		 * must remain.
		 */
		if (extended) {
			loff_t reached = written > 0 ? pos + written : orig_size;

			if (reached < end) {
				spin_lock(&fi->lock);
				if (i_size_read(inode) == end) {
					i_size_write(inode, reached);
					trace_fuse_isize_change(inode, end, reached,
								FUSE_ISIZE_WRITE_RETRACT);
				}
				spin_unlock(&fi->lock);
			}
		}

		if (written < 0) {
			err = written;
			goto out;
		}
	} else {
		written = fuse_perform_write(iocb, from, 0);
	}
out:
	if (range_locked)
		fuse_range_lock_release(fi, &rlock);
	fuse_cache_wr_unlock(inode, exclusive);
	if (run)
		fuse_write_run_advance(file, run_pos, iocb->ki_pos);
	if (behind && written > 0)
		fuse_write_behind(file, iocb->ki_pos - written, written, behind);
	if (written > 0)
		written = generic_write_sync(iocb, written);

	return written ? written : err;
}

/*
 * Retries left for a buffered write whose size fetch was not applied, or
 * whose size check went stale before its range lock was LOCKED.  Each retry
 * follows an invalidate, so a write keeps losing only to a stream of them;
 * the last try goes on with the size it has rather than starve, and is no
 * worse than before the check existed.
 */
#define FUSE_WRITE_SIZE_RETRIES	3

static ssize_t fuse_wb_cache_write_iter(struct kiocb *iocb,
					struct iov_iter *from)
{
	int tries = FUSE_WRITE_SIZE_RETRIES;
	/* < 0 until the first pass has folded the write into the stream mean */
	int stream_seen = -1;
	bool size_moved;
	ssize_t ret;

	do {
		/* A smaller size that may be a remote truncate is applied first */
		ret = fuse_apply_size_shrink(file_inode(iocb->ki_filp),
					     iocb->ki_filp,
					     iocb->ki_flags & IOCB_NOWAIT);
		if (ret)
			return ret;
		size_moved = false;
		ret = __fuse_wb_cache_write_iter(iocb, from,
						 tries ? &size_moved : NULL,
						 &stream_seen);
	} while (size_moved && tries--);

	return ret;
}

static inline unsigned long fuse_get_user_addr(const struct iov_iter *ii)
{
	return (unsigned long)iter_iov(ii)->iov_base + ii->iov_offset;
}

static inline size_t fuse_get_frag_size(const struct iov_iter *ii,
					size_t max_size)
{
	return min(iov_iter_single_seg_count(ii), max_size);
}

static int fuse_get_user_pages(struct fuse_args_pages *ap, struct iov_iter *ii,
			       size_t *nbytesp, int write,
			       unsigned int max_pages,
			       bool use_pages_for_kvec_io)
{
	bool flush_or_invalidate = false;
	unsigned int nr_pages = 0;
	size_t nbytes = 0;  /* # bytes already packed in req */
	ssize_t ret = 0;

	/* Special case for kernel I/O: can copy directly into the buffer.
	 * However if the implementation of fuse_conn requires pages instead of
	 * pointer (e.g., virtio-fs), use iov_iter_extract_pages() instead.
	 */
	if (iov_iter_is_kvec(ii)) {
		void *user_addr = (void *)fuse_get_user_addr(ii);

		if (!use_pages_for_kvec_io) {
			size_t frag_size = fuse_get_frag_size(ii, *nbytesp);

			if (write)
				ap->args.in_args[1].value = user_addr;
			else
				ap->args.out_args[0].value = user_addr;

			iov_iter_advance(ii, frag_size);
			*nbytesp = frag_size;
			return 0;
		}

		if (is_vmalloc_addr(user_addr)) {
			ap->args.vmap_base = user_addr;
			flush_or_invalidate = true;
		}
	}

	/*
	 * Until there is support for iov_iter_extract_folios(), we have to
	 * manually extract pages using iov_iter_extract_pages() and then
	 * copy that to a folios array.
	 */
	struct page **pages = kzalloc(max_pages * sizeof(struct page *),
				      GFP_KERNEL);
	if (!pages) {
		ret = -ENOMEM;
		goto out;
	}

	while (nbytes < *nbytesp && nr_pages < max_pages) {
		unsigned nfolios, i;
		size_t start;

		ret = iov_iter_extract_pages(ii, &pages,
					     *nbytesp - nbytes,
					     max_pages - nr_pages,
					     0, &start);
		if (ret < 0)
			break;

		nbytes += ret;

		nfolios = DIV_ROUND_UP(ret + start, PAGE_SIZE);

		for (i = 0; i < nfolios; i++) {
			struct folio *folio = page_folio(pages[i]);
			unsigned int offset = start +
				(folio_page_idx(folio, pages[i]) << PAGE_SHIFT);
			unsigned int len = umin(ret, PAGE_SIZE - start);

			ap->descs[ap->num_folios].offset = offset;
			ap->descs[ap->num_folios].length = len;
			ap->folios[ap->num_folios] = folio;
			start = 0;
			ret -= len;
			ap->num_folios++;
		}

		nr_pages += nfolios;
	}
	kfree(pages);

	if (write && flush_or_invalidate)
		flush_kernel_vmap_range(ap->args.vmap_base, nbytes);

	ap->args.invalidate_vmap = !write && flush_or_invalidate;
	ap->args.is_pinned = iov_iter_extract_will_pin(ii);
	ap->args.user_pages = true;
	if (write)
		ap->args.in_pages = true;
	else
		ap->args.out_pages = true;

out:
	*nbytesp = nbytes;

	return ret < 0 ? ret : 0;
}

ssize_t fuse_direct_io(struct fuse_io_priv *io, struct iov_iter *iter,
		       loff_t *ppos, int flags)
{
	int write = flags & FUSE_DIO_WRITE;
	int cuse = flags & FUSE_DIO_CUSE;
	struct file *file = io->iocb->ki_filp;
	struct address_space *mapping = file->f_mapping;
	struct inode *inode = mapping->host;
	struct fuse_file *ff = file->private_data;
	struct fuse_conn *fc = ff->fm->fc;
	size_t nmax = write ? fc->max_write : fc->max_read;
	loff_t pos = *ppos;
	loff_t iocb_start = pos;
	struct nvfs_rdma_info *rdma_infop;
	size_t count = iov_iter_count(iter);
	pgoff_t idx_from = pos >> PAGE_SHIFT;
	pgoff_t idx_to = (pos + count - 1) >> PAGE_SHIFT;
	ssize_t res = 0;
	int err = 0;
	struct fuse_io_args *ia;
	unsigned int max_pages;
	bool fopen_direct_io = ff->open_flags & FOPEN_DIRECT_IO;

	max_pages = iov_iter_npages(iter, fc->max_pages);
	ia = fuse_io_alloc(io, max_pages);
	if (!ia)
		return -ENOMEM;

	if (!write && !cuse)
		fuse_cached_read_clear(inode);

	if (fopen_direct_io) {
		res = filemap_write_and_wait_range(mapping, pos, pos + count - 1);
		if (res) {
			fuse_io_free(ia);
			return res;
		}
	}
	if (!cuse && filemap_range_has_writeback(mapping, pos, (pos + count - 1))) {
		/*
		 * fuse_sync_writes() biases fi->writectr, which asserts an
		 * exclusive i_rwsem holder: two shared holders reach the
		 * assertion together and the second dies inside fi->lock.  A
		 * caller holding it shared waits the range out instead, which
		 * is what the test above asked about anyway.
		 */
		if (flags & FUSE_DIO_SHARED) {
			filemap_fdatawait_range_keep_errors(mapping, pos,
							    pos + count - 1);
		} else {
			if (!write)
				inode_lock(inode);
			fuse_sync_writes(inode);
			if (!write)
				inode_unlock(inode);
		}
	}

	if (fopen_direct_io && write) {
		res = invalidate_inode_pages2_range(mapping, idx_from, idx_to);
		if (res) {
			fuse_io_free(ia);
			return res;
		}
	}

	io->should_dirty = !write && user_backed_iter(iter);
	while (count) {
		ssize_t nres;
		fl_owner_t owner = current->files;
		size_t nbytes = min(count, nmax);

		/*
		 * A waiting caller's pieces go out in the background, where a
		 * fatal signal ends none of them, so stop sending here.
		 */
		if (io->async && io->blocking && fatal_signal_pending(current)) {
			err = -EINTR;
			break;
		}

		err = fuse_get_user_pages(&ia->ap, iter, &nbytes, write,
					  max_pages, fc->use_pages_for_kvec_io);
		if (err && !nbytes)
			break;

		if (fc->gds_support && fuse_is_gds_buffer(&ia->ap)) {
			err = fuse_gds_get_gpu_sglist_rdma_info(write, ia);
			if (err) {
				fuse_release_user_pages(&ia->ap, err,
							io->should_dirty);
				iov_iter_revert(iter, nbytes);
				break;
			}
			/* nvidia-fs describes the whole nvfsio; adjust per request */
			rdma_infop = fuse_get_readwrite_rdma_info(ia);
			rdma_infop->rem_vaddr += pos - iocb_start;
			rdma_infop->size = nbytes;
		}

		if (write) {
			if (!capable(CAP_FSETID))
				ia->write.in.write_flags |= FUSE_WRITE_KILL_SUIDGID;

			nres = fuse_send_write(ia, pos, nbytes, owner);
		} else {
			nres = fuse_send_read(ia, pos, nbytes, owner);
		}

		if (!io->async || nres < 0) {
			fuse_release_user_pages(&ia->ap, nres, io->should_dirty);
			fuse_io_free(ia);
		}
		ia = NULL;
		if (nres < 0) {
			iov_iter_revert(iter, nbytes);
			err = nres;
			break;
		}
		WARN_ON(nres > nbytes);

		count -= nres;
		res += nres;
		pos += nres;
		if (nres != nbytes) {
			iov_iter_revert(iter, nbytes - nres);
			break;
		}
		if (count) {
			max_pages = iov_iter_npages(iter, fc->max_pages);
			ia = fuse_io_alloc(io, max_pages);
			if (!ia)
				break;
		}
	}
	if (ia)
		fuse_io_free(ia);
	if (res > 0)
		*ppos = pos;

	if (res > 0 && write && fopen_direct_io) {
		/*
		 * As in generic_file_direct_write(), invalidate after the
		 * write, to invalidate read-ahead cache that may have competed
		 * with the write.
		 */
		invalidate_inode_pages2_range(mapping, idx_from, idx_to);
	}

	return res > 0 ? res : err;
}
EXPORT_SYMBOL_GPL(fuse_direct_io);

static ssize_t __fuse_direct_read(struct fuse_io_priv *io,
				  struct iov_iter *iter,
				  loff_t *ppos)
{
	ssize_t res;
	struct inode *inode = file_inode(io->iocb->ki_filp);

	res = fuse_direct_io(io, iter, ppos, 0);

	fuse_invalidate_atime(inode);

	return res;
}

static ssize_t __fuse_direct_IO(struct kiocb *iocb, struct iov_iter *iter,
				bool exclusive, bool sync_result);

static ssize_t fuse_direct_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct fuse_file *ff = iocb->ki_filp->private_data;
	ssize_t res;

	/*
	 * With async_dio a synchronous read also goes through
	 * __fuse_direct_IO(), which sends all max_read pieces before waiting
	 * for any of them.
	 */
	if (!is_sync_kiocb(iocb) || ff->fm->fc->async_dio) {
		/* exclusive is unused on reads; rollback is write-only */
		res = __fuse_direct_IO(iocb, to, true, is_sync_kiocb(iocb));
		if (is_sync_kiocb(iocb) && res > 0)
			iocb->ki_pos += res;
	} else {
		struct fuse_io_priv io = FUSE_IO_PRIV_SYNC(iocb);

		res = __fuse_direct_read(&io, to, &iocb->ki_pos);
	}

	return res;
}

static ssize_t fuse_direct_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct fuse_file *ff = iocb->ki_filp->private_data;
	struct address_space *mapping = inode->i_mapping;
	loff_t pos;
	bool exclusive = false;
	bool uncached = false;
	ssize_t res;

	fuse_dio_lock(iocb, from, &exclusive, &uncached);
	res = generic_write_checks(iocb, from);

	/*
	 * An append on a FOPEN_DIRECT_IO handle is placed by the server, at
	 * its own end of file.  On an append lock connection this node can
	 * hold dirty appends that the kernel placed through an append grant
	 * on another fd, above the server's end of file.  The range written
	 * back below starts at the local i_size, past them, and the server
	 * reads its end of file before its byte-range lock revokes the grant
	 * and writes them back, so it would place this write over them.
	 * Write back the whole file first: the exclusive inode lock, which an
	 * append always takes, keeps new appends out until the write is sent.
	 */
	if (res > 0 && (iocb->ki_flags & IOCB_APPEND) &&
	    (ff->open_flags & FOPEN_DIRECT_IO) && ff->fm->fc->append_lock &&
	    mapping->nrpages) {
		int err = filemap_write_and_wait(mapping);

		if (err)
			res = err;
	}

	/*
	 * O_DIRECT on a cached open: write back dirty folios in the range
	 * under the inode lock, as generic_file_direct_write() does, so the
	 * invalidation after the write does not launder stale data over it.
	 * fuse_direct_io() already does this for FOPEN_DIRECT_IO.
	 */
	if (res > 0 && !(ff->open_flags & FOPEN_DIRECT_IO) && mapping->nrpages) {
		int err = filemap_write_and_wait_range(mapping, iocb->ki_pos,
						       iocb->ki_pos + res - 1);
		if (err)
			res = err;
	}

	if (res > 0) {
		/* O_APPEND: generic_write_checks() moved ki_pos to EOF */
		pos = iocb->ki_pos;

		task_io_account_write(res);
		/* As for reads: async_dio sends the pieces of a sync write together */
		if (!is_sync_kiocb(iocb) || ff->fm->fc->async_dio) {
			res = __fuse_direct_IO(iocb, from, exclusive,
					       is_sync_kiocb(iocb));
			if (is_sync_kiocb(iocb) && res > 0)
				iocb->ki_pos += res;
		} else {
			struct fuse_io_priv io = FUSE_IO_PRIV_SYNC(iocb);

			res = fuse_direct_io(&io, from, &iocb->ki_pos,
					     FUSE_DIO_WRITE |
					     (exclusive ? 0 : FUSE_DIO_SHARED));
			fuse_write_update_attr(inode, iocb->ki_pos, res);
		}
		if (res > 0 && mapping->nrpages) {
			/*
			 * As in generic_file_direct_write(), invalidate after
			 * write, to invalidate read-ahead cache that may have
			 * with the write.
			 */
			invalidate_inode_pages2_range(mapping,
				pos >> PAGE_SHIFT,
				(pos + res - 1) >> PAGE_SHIFT);
		}
	}
	fuse_dio_unlock(iocb, exclusive, uncached);

	return res;
}

typedef ssize_t (*fuse_rw_iter_t)(struct kiocb *, struct iov_iter *);

/*
 * The per-open routing shared by both cache modes: direct IO is decided by
 * the open and the remote-modify latch, only the cached path differs between
 * writethrough and writeback.  DAX inodes and passthrough opens have
 * operations of their own.
 */
static ssize_t fuse_file_read_iter_common(struct kiocb *iocb,
					  struct iov_iter *to,
					  fuse_rw_iter_t cache_read_iter)
{
	struct file *file = iocb->ki_filp;
	struct fuse_file *ff = file->private_data;
	struct inode *inode = file_inode(file);

	if (fuse_is_bad(inode))
		return -EIO;

	if ((ff->open_flags & FOPEN_DIRECT_IO) || fuse_inode_force_dio(inode))
		return fuse_direct_read_iter(iocb, to);

	return cache_read_iter(iocb, to);
}

static ssize_t fuse_wt_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	return fuse_file_read_iter_common(iocb, to, fuse_wt_cache_read_iter);
}

static ssize_t fuse_wb_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	return fuse_file_read_iter_common(iocb, to, fuse_wb_cache_read_iter);
}

static ssize_t fuse_file_write_iter_common(struct kiocb *iocb,
					   struct iov_iter *from,
					   fuse_rw_iter_t cache_write_iter)
{
	struct file *file = iocb->ki_filp;
	struct fuse_file *ff = file->private_data;
	struct inode *inode = file_inode(file);
	ssize_t res;

	if (fuse_is_bad(inode))
		return -EIO;

	if (ff->open_flags & FOPEN_DIRECT_IO)
		res = fuse_direct_write_iter(iocb, from);
	/* a latched append keeps its append path */
	else if (fuse_inode_force_dio(inode) && !fuse_cache_wr_is_append(iocb))
		res = fuse_direct_write_iter(iocb, from);
	else
		res = cache_write_iter(iocb, from);

	/* The release reports only a read after the last write */
	if (res > 0 || res == -EIOCBQUEUED)
		fuse_cached_read_clear(inode);
	return res;
}

static ssize_t fuse_wt_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	return fuse_file_write_iter_common(iocb, from,
					   fuse_wt_cache_write_iter);
}

static ssize_t fuse_wb_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	return fuse_file_write_iter_common(iocb, from,
					   fuse_wb_cache_write_iter);
}

#ifdef CONFIG_FUSE_PASSTHROUGH
/*
 * A passthrough open may also carry FOPEN_DIRECT_IO, which sends its reads
 * and writes to the server instead of the backing file; mmap still goes to
 * the backing file.  The remote-modify latch routes the same way: it can be
 * set by a direct IO writer of the inode before the passthrough open.
 */
static ssize_t fuse_passthrough_file_read_iter(struct kiocb *iocb,
					       struct iov_iter *to)
{
	struct file *file = iocb->ki_filp;
	struct fuse_file *ff = file->private_data;
	struct inode *inode = file_inode(file);

	if (fuse_is_bad(inode))
		return -EIO;

	if ((ff->open_flags & FOPEN_DIRECT_IO) || fuse_inode_force_dio(inode))
		return fuse_direct_read_iter(iocb, to);

	return fuse_passthrough_read_iter(iocb, to);
}

static ssize_t fuse_passthrough_file_write_iter(struct kiocb *iocb,
						struct iov_iter *from)
{
	struct file *file = iocb->ki_filp;
	struct fuse_file *ff = file->private_data;
	struct inode *inode = file_inode(file);
	ssize_t res;

	if (fuse_is_bad(inode))
		return -EIO;

	if ((ff->open_flags & FOPEN_DIRECT_IO) || fuse_inode_force_dio(inode))
		res = fuse_direct_write_iter(iocb, from);
	else
		res = fuse_passthrough_write_iter(iocb, from);

	/* The release reports only a read after the last write */
	if (res > 0 || res == -EIOCBQUEUED)
		fuse_cached_read_clear(inode);
	return res;
}

static ssize_t fuse_passthrough_file_splice_read(struct file *in, loff_t *ppos,
						 struct pipe_inode_info *pipe,
						 size_t len, unsigned int flags)
{
	struct fuse_file *ff = in->private_data;

	if (ff->open_flags & FOPEN_DIRECT_IO)
		return copy_splice_read(in, ppos, pipe, len, flags);

	return fuse_passthrough_splice_read(in, ppos, pipe, len, flags);
}

static ssize_t fuse_passthrough_file_splice_write(struct pipe_inode_info *pipe,
						  struct file *out, loff_t *ppos,
						  size_t len, unsigned int flags)
{
	struct fuse_file *ff = out->private_data;

	if (ff->open_flags & FOPEN_DIRECT_IO)
		return iter_file_splice_write(pipe, out, ppos, len, flags);

	return fuse_passthrough_splice_write(pipe, out, ppos, len, flags);
}
#endif

/*
 * Bounds of the dlm_grant_ahead window.  The byte cap bounds the range one
 * client takes from other nodes at once, whatever the unit is.
 */
#define FUSE_GRANT_AHEAD_MAX_UNITS	64
#define FUSE_GRANT_AHEAD_MAX_BYTES	(256 * 1024 * 1024)

/*
 * How far ahead of a sequential write the DLM write grant is requested, in
 * units of the server's write alignment, or of max_write when the server
 * announces none.  Off by default: a wider write grant favours the client
 * that asks for it, and every other node that writes or caches in that range
 * has to give it back and drop its cached pages there.
 */
static unsigned int __read_mostly dlm_grant_ahead;

static int dlm_grant_ahead_set(const char *val, const struct kernel_param *kp)
{
	return param_set_uint_minmax(val, kp, 0, FUSE_GRANT_AHEAD_MAX_UNITS);
}

static const struct kernel_param_ops dlm_grant_ahead_ops = {
	.set = dlm_grant_ahead_set,
	.get = param_get_uint,
};
module_param_cb(dlm_grant_ahead, &dlm_grant_ahead_ops, &dlm_grant_ahead, 0644);
MODULE_PARM_DESC(dlm_grant_ahead,
		 "DLM write grant requested ahead of sequential writes, in units of the server alignment or max_write (0 = off, at most 64; the window is capped at 256 MiB)");

/*
 * Under DLM the server grants a cached write exactly the range it asks for, so
 * a writer going through a file in small writes waits for a write grant round
 * trip per write.  When more writes are known to follow, ask for a grant past
 * this one, so that the next writes find their range granted.  Two callers
 * know: a splice whose caller set SPLICE_F_MORE (sendfile(2) and the
 * copy_file_range() fallback, which copy 64 KiB a round), and a streamed
 * write(2).
 *
 * The grant reaches as far ahead as the run has already come, at most the
 * window of dlm_grant_ahead units, and never past the next multiple of the
 * window after this write: a writer into one region of a file that other
 * nodes write as well reaches into theirs only where the regions are not
 * aligned to the window.
 *
 * Only a hint: the write path still requests its own range under its own
 * range lock, which is what covers the data, and its own grant check admits
 * the write against quota, so this one checks no lease (called before the
 * inode lock).  The range lock taken here
 * covers the whole request, so an invalidate cannot pass the reply before
 * the grant is recorded.  It is only tried, never waited for: a hint is not
 * worth stalling the writer behind other IO or an invalidate draining
 * anywhere in the window.
 *
 * @len is only an estimate for a splice, so the run advances afterwards, by
 * what was written: fuse_write_run_advance().
 */
static void fuse_write_grant_ahead(struct file *out, loff_t pos, size_t len)
{
	unsigned int units = READ_ONCE(dlm_grant_ahead);
	struct fuse_file *ff = out->private_data;
	struct inode *inode = file_inode(out);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	loff_t maxbytes = inode->i_sb->s_maxbytes;
	struct fuse_range_lock rlock;
	loff_t start, unit, window, end;

	if (!units || !len)
		return;

	/*
	 * A write that will not be cached under our own grant: O_DIRECT and
	 * FOPEN_DIRECT_IO writes have the server take the lock, and a write
	 * that has to drop suid/sgid stays off the writeback path.
	 */
	if ((out->f_flags & O_DIRECT) || (ff->open_flags & FOPEN_DIRECT_IO) ||
	    fuse_inode_force_dio(inode) ||
	    (inode->i_mode & (S_ISUID | S_ISGID)) || pos >= maxbytes)
		return;

	start = pos == READ_ONCE(ff->write_run_next) ?
		READ_ONCE(ff->write_run_start) : pos;

	unit = fc->alignment_pages ?
	       (loff_t)fc->alignment_pages << PAGE_SHIFT : fc->max_write;
	window = min_t(loff_t, units, FUSE_GRANT_AHEAD_MAX_BYTES / unit) * unit;
	if (!window)
		return;

	end = pos + min(pos - start, window);
	end = min3(end,
		   (loff_t)div64_u64(pos + len + window - 1, window) * window,
		   maxbytes);
	if (end - pos <= (loff_t)len ||
	    fuse_dlm_lock_is_held(fi, pos, len, FUSE_PAGE_LOCK_WRITE))
		return;

	if (!fuse_range_lock_try_acquire_init(fi, &rlock, pos, end - 1,
					      FUSE_RANGE_LOCK_WRITE))
		return;
	/*
	 * LOCKED first, so that fuse_get_dlm_lock() finds no invalidate
	 * draining in the window to wait for: one could have slipped past
	 * the INIT range since the try above.
	 */
	if (fuse_range_lock_try_mark_locked(fi, &rlock))
		fuse_get_dlm_lock(out, pos, end - pos, FUSE_PAGE_LOCK_WRITE,
				  &rlock, FUSE_QLEASE_ADMIT_NONE, 0);
	fuse_range_lock_release(fi, &rlock);
}

static void fuse_write_run_advance(struct file *out, loff_t pos, loff_t next)
{
	struct fuse_file *ff = out->private_data;

	if (!READ_ONCE(dlm_grant_ahead) || next <= pos)
		return;

	if (pos != READ_ONCE(ff->write_run_next))
		WRITE_ONCE(ff->write_run_start, pos);
	WRITE_ONCE(ff->write_run_next, next);
}

/*
 * A splice from a pipe writes no more than the pipe holds when it starts,
 * unless it has to wait for more, and splice(2) callers commonly pass a
 * length far beyond that.
 */
static size_t fuse_splice_write_len(struct pipe_inode_info *pipe, size_t len)
{
	unsigned int head, tail, slot;
	size_t bytes = 0;

	pipe_lock(pipe);
	head = pipe->head;
	tail = pipe->tail;
	for (slot = 0; slot < pipe_occupancy(head, tail) && bytes < len; slot++)
		bytes += pipe_buf(pipe, tail + slot)->len;
	pipe_unlock(pipe);

	return min(bytes, len);
}

/*
 * Without the writeback cache, every pipe's worth that sendfile(2) or the
 * copy_file_range() fallback hands over (64 KiB) is otherwise sent as one
 * synchronous WRITE of that size.  With splice_write_batch set to N, such a
 * round is copied into the page cache and left dirty instead, each chunk the
 * copy completes is put under writeback as one aligned request with at most N
 * of them in flight (fuse_write_behind()), and whatever is staged is written
 * back and waited for before the system call returns.  The copy's own length
 * or source tells where that is: the round without SPLICE_F_MORE ends a copy
 * of a given length, ->splice_eof() one that reached the end of its source,
 * and a round that fails or comes up short ends it as well.
 *
 * Off by default: a chunk that fails on the server ends the copy at a later
 * round, which do_splice_direct() turns into a short count when earlier
 * rounds succeeded, and when it is the last write back of a copy that ran to
 * the end of its source, the next write, fsync() and close() report it
 * instead of sendfile(2).
 */
static unsigned int splice_write_batch;
module_param(splice_write_batch, uint, 0644);
MODULE_PARM_DESC(splice_write_batch,
		 "Chunks of a sendfile/copy_file_range copy left under writeback without the writeback cache (0: write each round through)");

/*
 * Only a round of do_splice_direct() is staged: it runs on the task's own
 * splice pipe, and the copy it belongs to ends in one of the flush points
 * above.  A write that has to reach the server by itself (O_SYNC, O_DSYNC,
 * direct I/O) or that has to drop suid/sgid, which the WRITE of writeback
 * does not do, is written through as before, and so is a round of a second
 * copy into the same inode.
 */
static unsigned int fuse_splice_stage_begin(struct pipe_inode_info *pipe,
					    struct file *out)
{
	struct fuse_file *ff = out->private_data;
	struct inode *inode = file_inode(out);
	struct fuse_inode *fi = get_fuse_inode(inode);
	unsigned int chunks = READ_ONCE(splice_write_batch);

	if (!chunks || pipe != current->splice_pipe || !S_ISREG(inode->i_mode) ||
	    FUSE_IS_DAX(inode) || (ff->open_flags & FOPEN_DIRECT_IO) ||
	    fuse_inode_force_dio(inode) || IS_SYNC(inode) ||
	    (out->f_flags & (O_DIRECT | O_DSYNC)) ||
	    (inode->i_mode & (S_ISUID | S_ISGID)))
		return 0;

	if (cmpxchg(&fi->splice_stager, NULL, current))
		return 0;

	/* Writeback needs an open file to send with. */
	fuse_link_write_file(out);
	/* The server may need memory to complete the writeback reclaim waits on. */
	mapping_set_writeback_may_deadlock_on_reclaim(out->f_mapping);
	set_bit(FUSE_I_SPLICE_STAGED, &fi->state);

	return chunks;
}

bool fuse_splice_staged_dirty(struct inode *inode)
{
	return test_bit(FUSE_I_SPLICE_STAGED, &get_fuse_inode(inode)->state) &&
	       (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
		mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK));
}

/*
 * The whole file, not just the copy's range: a staged copy keeps no record
 * of where it started, and without the writeback cache the only other dirty
 * folios are those of a shared mapping.  The wait keeps AS_EIO for
 * fuse_flush_common(); the caller reports the error through its own cursor.
 */
static int fuse_splice_stage_flush(struct file *out)
{
	int err = filemap_fdatawrite(out->f_mapping);

	filemap_fdatawait_keep_errors(out->f_mapping);
	fuse_splice_stage_done(file_inode(out));

	return err;
}

static ssize_t fuse_wt_splice_write(struct pipe_inode_info *pipe,
				    struct file *out, loff_t *ppos,
				    size_t len, unsigned int flags)
{
	struct fuse_inode *fi = get_fuse_inode(file_inode(out));
	loff_t pos = *ppos;
	unsigned int chunks;
	int flush_err;
	ssize_t ret;
	int err = 0;

	/*
	 * Fail a round on an earlier chunk's error before it is copied: once
	 * copied, its data reaches the file with the flush below, and the count
	 * do_splice_direct() reports would not cover it.  An error that comes in
	 * during the round is left to the next round or the final flush.
	 */
	chunks = fuse_splice_stage_begin(pipe, out);
	if (chunks)
		err = fuse_write_check_wb_err(out);
	ret = err ?: iter_file_splice_write(pipe, out, ppos, len, flags);
	if (chunks) {
		/* Orders the round's dirty tags before fuse_splice_stage_done(). */
		smp_store_release(&fi->splice_stager, NULL);
		if (ret > 0)
			fuse_write_behind(out, pos, ret, chunks);
	}

	/*
	 * A round of an earlier copy, or one another task's copy claimed the
	 * inode for, may have left data staged, so the end of every copy
	 * writes back whatever the inode holds.
	 */
	if (pipe != current->splice_pipe ||
	    !test_bit(FUSE_I_SPLICE_STAGED, &fi->state))
		return ret;
	if (!err && ret == (ssize_t)len && (flags & SPLICE_F_MORE))
		return ret;

	flush_err = fuse_splice_stage_flush(out);
	if (!err)
		err = fuse_write_check_wb_err(out) ?: flush_err;

	return err ?: ret;
}

/*
 * A copy whose source ran out before its length ends after a round that
 * still carried SPLICE_F_MORE.  There is no round left to fail, so an error
 * of this last write back is reported by the next write, fsync() and close().
 */
static void fuse_splice_eof(struct file *out)
{
	if (test_bit(FUSE_I_SPLICE_STAGED,
		     &get_fuse_inode(file_inode(out))->state))
		fuse_splice_stage_flush(out);
}

/* The writeback cache is kept coherent by the DLM: ask for the grant ahead */
static ssize_t fuse_wb_splice_write(struct pipe_inode_info *pipe,
				    struct file *out, loff_t *ppos,
				    size_t len, unsigned int flags)
{
	loff_t pos = *ppos;
	ssize_t ret;

	if ((flags & SPLICE_F_MORE) && READ_ONCE(dlm_grant_ahead))
		fuse_write_grant_ahead(out, pos,
				       fuse_splice_write_len(pipe, len));
	ret = iter_file_splice_write(pipe, out, ppos, len, flags);
	fuse_write_run_advance(out, pos, *ppos);

	return ret;
}

static void fuse_writepage_free(struct fuse_writepage_args *wpa)
{
	struct fuse_args_pages *ap = &wpa->ia.ap;

	if (wpa->bucket)
		fuse_sync_bucket_dec(wpa->bucket);

	fuse_file_put(wpa->ia.ff, false);

	kfree(ap->folios);
	kfree(wpa);
}

static void fuse_writepage_finish(struct fuse_writepage_args *wpa)
{
	struct fuse_args_pages *ap = &wpa->ia.ap;
	struct inode *inode = wpa->inode;
	struct fuse_inode *fi = get_fuse_inode(inode);
	int i;

	for (i = 0; i < ap->num_folios; i++)
		/*
		 * Benchmarks showed that ending writeback within the
		 * scope of the fi->lock alleviates xarray lock
		 * contention and noticeably improves performance.
		 */
		iomap_finish_folio_write(inode, ap->folios[i],
					 ap->descs[i].length);

	wake_up(&fi->page_waitq);
}

/* Called under fi->lock, may release and reacquire it */
static void fuse_send_writepage(struct fuse_mount *fm,
				struct fuse_writepage_args *wpa, loff_t size)
__releases(fi->lock)
__acquires(fi->lock)
{
	struct fuse_inode *fi = get_fuse_inode(wpa->inode);
	struct fuse_args_pages *ap = &wpa->ia.ap;
	struct fuse_write_in *inarg = &wpa->ia.write.in;
	struct fuse_args *args = &ap->args;
	__u64 data_size = 0;
	int err, i;

	for (i = 0; i < ap->num_folios; i++)
		data_size += ap->descs[i].length;

	fi->writectr++;
	if (inarg->offset + data_size <= size) {
		inarg->size = data_size;
	} else if (inarg->offset < size) {
		inarg->size = size - inarg->offset;
	} else {
		/* Got truncated off completely */
		goto out_free;
	}

	args->in_args[1].size = inarg->size;
	args->force = true;
	args->nocreds = true;
	args->uring_critical = true;

	err = fuse_simple_background(fm, args, GFP_ATOMIC);
	if (err == -ENOMEM) {
		/*
		 * The request is queued, or freed if queueing fails, with
		 * fi->lock dropped, so it must not be reachable from
		 * fi->writepages: take the wpa out first. Such a WRITE is not
		 * promotable.
		 */
		rb_erase(&wpa->writepages_entry, &fi->writepages);
		RB_CLEAR_NODE(&wpa->writepages_entry);
		trace_fuse_writepage_nomem(wpa->inode, fuse_wpa_index(wpa),
					   fuse_wpa_pages(wpa));
		spin_unlock(&fi->lock);
		err = fuse_simple_background(fm, args, GFP_NOFS | __GFP_NOFAIL);
		spin_lock(&fi->lock);
	}

	/* Fails on broken connection only */
	if (unlikely(err))
		goto out_free;

	return;

 out_free:
	if (!RB_EMPTY_NODE(&wpa->writepages_entry))
		rb_erase(&wpa->writepages_entry, &fi->writepages);
	fi->writectr--;
	fuse_writepage_finish(wpa);
	spin_unlock(&fi->lock);
	fuse_writepage_free(wpa);
	spin_lock(&fi->lock);
}

/*
 * If fi->writectr is positive (no truncate or fsync going on) send
 * all queued writepage requests.
 *
 * Called with fi->lock
 */
void fuse_flush_writepages(struct inode *inode)
__releases(fi->lock)
__acquires(fi->lock)
{
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	loff_t crop = i_size_read(inode);
	struct fuse_writepage_args *wpa;

	while (fi->writectr >= 0 && !list_empty(&fi->queued_writes)) {
		wpa = list_entry(fi->queued_writes.next,
				 struct fuse_writepage_args, queue_entry);
		list_del_init(&wpa->queue_entry);
		fuse_send_writepage(fm, wpa, crop);
	}
}

static void fuse_writepage_end(struct fuse_mount *fm, struct fuse_args *args,
			       int error)
{
	struct fuse_writepage_args *wpa =
		container_of(args, typeof(*wpa), ia.ap.args);
	struct inode *inode = wpa->inode;
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_conn *fc = get_fuse_conn(inode);

	mapping_set_error(inode->i_mapping, error);
	/*
	 * A writeback finished and this might have updated mtime/ctime on
	 * server making local mtime/ctime stale.  Hence invalidate attrs.
	 * Do this only if writeback_cache is not enabled.  If writeback_cache
	 * is enabled, we trust local ctime/mtime.
	 */
	if (!fc->writeback_cache)
		fuse_invalidate_attr_mask(inode, FUSE_STATX_MODIFY);
	else
		/*
		 * i_blocks is stale now, but leave it to the flush to say so:
		 * marked here, every stat of a file that is being written
		 * would go to the server.  Set before
		 * fuse_writepage_finish() wakes the flush waiting for us.
		 */
		set_bit(FUSE_I_BLOCKS_WRITTEN, &fi->state);
	spin_lock(&fi->lock);
	/* The server has these bytes now; see fuse_size_floor_check() */
	if (!error && wpa->ia.write.out.size)
		fuse_size_floor_push(fi, wpa->ia.write.in.offset +
					 wpa->ia.write.out.size);
	if (!RB_EMPTY_NODE(&wpa->writepages_entry))
		rb_erase(&wpa->writepages_entry, &fi->writepages);
	fi->writectr--;
	fuse_writepage_finish(wpa);
	spin_unlock(&fi->lock);
	fuse_writepage_free(wpa);
}

static struct fuse_file *__fuse_write_file_get(struct fuse_inode *fi)
{
	struct fuse_file *ff;

	spin_lock(&fi->lock);
	ff = list_first_entry_or_null(&fi->write_files, struct fuse_file,
				      write_entry);
	if (ff)
		fuse_file_get(ff);
	spin_unlock(&fi->lock);

	return ff;
}

static struct fuse_file *fuse_write_file_get(struct fuse_inode *fi)
{
	struct fuse_file *ff = __fuse_write_file_get(fi);
	WARN_ON(!ff);
	return ff;
}

int fuse_write_inode(struct inode *inode, struct writeback_control *wbc)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_file *ff;
	int err;

	ff = __fuse_write_file_get(fi);
	/*
	 * With no names left and no writable open here, the server may already
	 * have deleted the inode. A WRITEBACK_SETATTR would re-create it there.
	 * A writable open here keeps the server's inode alive until the last
	 * close, so its times are still sent. O_TMPFILE (I_LINKABLE) is flushed
	 * as before.
	 */
	if (!ff && inode->i_nlink == 0 && !(inode_state_read_once(inode) & I_LINKABLE))
		return 0;

	err = fuse_flush_times(inode, ff);
	if (ff)
		fuse_file_put(ff, false);

	return err;
}

static struct fuse_writepage_args *fuse_writepage_args_alloc(void)
{
	struct fuse_writepage_args *wpa;
	struct fuse_args_pages *ap;

	wpa = kzalloc_obj(*wpa, GFP_NOFS);
	if (wpa) {
		ap = &wpa->ia.ap;
		ap->num_folios = 0;
		ap->folios = fuse_folios_alloc(1, GFP_NOFS, &ap->descs);
		if (!ap->folios) {
			kfree(wpa);
			wpa = NULL;
		}
	}
	return wpa;

}

static void fuse_writepage_add_to_bucket(struct fuse_conn *fc,
					 struct fuse_writepage_args *wpa)
{
	if (!fc->sync_fs)
		return;

	rcu_read_lock();
	/* Prevent resurrection of dead bucket in unlikely race with syncfs */
	do {
		wpa->bucket = rcu_dereference(fc->curr_bucket);
	} while (unlikely(!atomic_inc_not_zero(&wpa->bucket->count)));
	rcu_read_unlock();
}

static void fuse_writepage_args_page_fill(struct fuse_writepage_args *wpa, struct folio *folio,
					  uint32_t folio_index, loff_t offset, unsigned len)
{
	struct fuse_args_pages *ap = &wpa->ia.ap;

	ap->folios[folio_index] = folio;
	ap->descs[folio_index].offset = offset;
	ap->descs[folio_index].length = len;
}

static struct fuse_writepage_args *fuse_writepage_args_setup(struct folio *folio,
							     size_t offset,
							     struct fuse_file *ff)
{
	struct inode *inode = folio->mapping->host;
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_writepage_args *wpa;
	struct fuse_args_pages *ap;

	wpa = fuse_writepage_args_alloc();
	if (!wpa)
		return NULL;

	fuse_writepage_add_to_bucket(fc, wpa);
	fuse_write_args_fill(&wpa->ia, ff, folio_pos(folio) + offset, 0);
	wpa->ia.write.in.write_flags |= FUSE_WRITE_CACHE;
	wpa->inode = inode;
	wpa->ia.ff = ff;

	ap = &wpa->ia.ap;
	ap->args.in_pages = true;
	ap->args.end = fuse_writepage_end;

	return wpa;
}

struct fuse_fill_wb_data {
	struct fuse_writepage_args *wpa;
	struct fuse_file *ff;
	unsigned int max_folios;
	/*
	 * nr_bytes won't overflow since fuse_folios_need_send() caps
	 * wb requests to never exceed fc->max_pages (which has an upper bound
	 * of U16_MAX).
	 */
	unsigned int nr_bytes;
};

static bool fuse_pages_realloc(struct fuse_fill_wb_data *data,
			       unsigned int max_pages)
{
	struct fuse_args_pages *ap = &data->wpa->ia.ap;
	struct folio **folios;
	struct fuse_folio_desc *descs;
	unsigned int nfolios = min_t(unsigned int,
				     max_t(unsigned int, data->max_folios * 2,
					   FUSE_DEFAULT_MAX_PAGES_PER_REQ),
				    max_pages);
	WARN_ON(nfolios <= data->max_folios);

	folios = fuse_folios_alloc(nfolios, GFP_NOFS, &descs);
	if (!folios)
		return false;

	memcpy(folios, ap->folios, sizeof(struct folio *) * ap->num_folios);
	memcpy(descs, ap->descs, sizeof(struct fuse_folio_desc) * ap->num_folios);
	kfree(ap->folios);
	ap->folios = folios;
	ap->descs = descs;
	data->max_folios = nfolios;

	return true;
}

static void fuse_writepages_send(struct inode *inode,
				 struct fuse_fill_wb_data *data)
{
	struct fuse_writepage_args *wpa = data->wpa;
	struct fuse_inode *fi = get_fuse_inode(inode);

	spin_lock(&fi->lock);
	fuse_writepages_insert(fi, wpa);
	list_add_tail(&wpa->queue_entry, &fi->queued_writes);
	fuse_flush_writepages(inode);
	spin_unlock(&fi->lock);
}

static bool fuse_folios_need_send(struct fuse_conn *fc, loff_t pos,
				  unsigned len, struct fuse_args_pages *ap,
				  unsigned cur_bytes, bool write)
{
	struct folio *prev_folio;
	struct fuse_folio_desc prev_desc;
	unsigned bytes = cur_bytes + len;
	loff_t prev_pos;
	size_t max_bytes = write ? fc->max_write : fc->max_read;

	WARN_ON(!ap->num_folios);

	/* Reached max pages */
	if ((bytes + PAGE_SIZE - 1) >> PAGE_SHIFT > fc->max_pages)
		return true;

	if (bytes > max_bytes)
		return true;

	/* Discontinuity */
	prev_folio = ap->folios[ap->num_folios - 1];
	prev_desc = ap->descs[ap->num_folios - 1];
	prev_pos = folio_pos(prev_folio) + prev_desc.offset + prev_desc.length;
	if (prev_pos != pos)
		return true;

	return false;
}

/*
 * A server that asked for an alignment wants its writes to start on it.  Close
 * the run at an aligned position when the next aligned run cannot be reached,
 * either because writeback ends before it or because it would not fit.
 */
static bool fuse_writeback_reached_alignment(struct fuse_conn *fc, loff_t pos,
					     unsigned int queued,
					     struct writeback_control *wbc)
{
	/* This folio starts the next chunk: count the pages before it */
	unsigned int queued_pages = DIV_ROUND_UP(queued, PAGE_SIZE);
	pgoff_t page_index = pos >> PAGE_SHIFT;
	pgoff_t end_page_index;

	if (!fc->alignment_pages)
		return false;

	if (page_index % fc->alignment_pages)
		return false;

	end_page_index = (wbc->range_end + PAGE_SIZE - 1) >> PAGE_SHIFT;
	if (page_index + fc->alignment_pages > end_page_index)
		return true;

	return queued_pages + fc->alignment_pages > fc->max_pages;
}

static ssize_t fuse_iomap_writeback_range(struct iomap_writepage_ctx *wpc,
					  struct folio *folio, u64 pos,
					  unsigned len, u64 end_pos)
{
	struct fuse_fill_wb_data *data = wpc->wb_ctx;
	struct fuse_writepage_args *wpa = data->wpa;
	struct fuse_args_pages *ap = &wpa->ia.ap;
	struct inode *inode = wpc->inode;
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_conn *fc = get_fuse_conn(inode);
	loff_t offset = offset_in_folio(folio, pos);
	unsigned int send_len = len;

	WARN_ON_ONCE(!data);

	/*
	 * iomap_writeback_handle_eof() zeroed this folio past end_pos (the local
	 * i_size).  Under DLM that tail can hold another node's data, and i_size
	 * may grow before the send crop runs, so never send past end_pos.
	 */
	if (pos + len > end_pos)
		send_len = end_pos - pos;

	trace_fuse_writeback_range(inode, pos, len, end_pos, send_len);

	if (!data->ff) {
		data->ff = fuse_write_file_get(fi);
		if (!data->ff)
			return -EIO;
	}

	if (wpa) {
		bool send = fuse_folios_need_send(fc, pos, send_len, ap,
						  data->nr_bytes, true);

		if (!send) {
			/*
			 * Need to grow the pages array?  If so, did the
			 * expansion fail?
			 */
			send = (ap->num_folios == data->max_folios) &&
				!fuse_pages_realloc(data, fc->max_pages);
		}

		if (!send)
			send = fuse_writeback_reached_alignment(fc, pos,
					data->nr_bytes, wpc->wbc);

		if (send) {
			fuse_writepages_send(inode, data);
			data->wpa = NULL;
			data->nr_bytes = 0;
		}
	}

	if (data->wpa == NULL) {
		wpa = fuse_writepage_args_setup(folio, offset, data->ff);
		if (!wpa)
			return -ENOMEM;
		fuse_file_get(wpa->ia.ff);
		data->max_folios = 1;
		ap = &wpa->ia.ap;
	}

	fuse_writepage_args_page_fill(wpa, folio, ap->num_folios,
				      offset, send_len);
	data->nr_bytes += send_len;

	ap->num_folios++;
	if (!data->wpa)
		data->wpa = wpa;

	return len;
}

static int fuse_iomap_writeback_submit(struct iomap_writepage_ctx *wpc,
				       int error)
{
	struct fuse_fill_wb_data *data = wpc->wb_ctx;

	WARN_ON_ONCE(!data);

	if (data->wpa) {
		WARN_ON(!data->wpa->ia.ap.num_folios);
		fuse_writepages_send(wpc->inode, data);
	}

	if (data->ff)
		fuse_file_put(data->ff, false);

	return error;
}

static const struct iomap_writeback_ops fuse_writeback_ops = {
	.writeback_range	= fuse_iomap_writeback_range,
	.writeback_submit	= fuse_iomap_writeback_submit,
};

static int fuse_writepages(struct address_space *mapping,
			   struct writeback_control *wbc)
{
	struct inode *inode = mapping->host;
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_fill_wb_data data = {};
	struct iomap_writepage_ctx wpc = {
		.inode = inode,
		.iomap.type = IOMAP_MAPPED,
		.wbc = wbc,
		.ops = &fuse_writeback_ops,
		.wb_ctx	= &data,
	};

	if (fuse_is_bad(inode))
		return -EIO;

	if (wbc->sync_mode == WB_SYNC_NONE &&
	    fc->num_background >= fc->congestion_threshold) {
		/* fuse_qlease_flush() looks at it after filemap_flush() */
		if (fc->quota_lease)
			set_bit(FUSE_I_WB_SKIPPED,
				&get_fuse_inode(inode)->state);
		return 0;
	}

	return iomap_writepages(&wpc);
}

static int fuse_launder_folio(struct folio *folio)
{
	int err = 0;
	struct fuse_fill_wb_data data = {};
	struct iomap_writepage_ctx wpc = {
		.inode = folio->mapping->host,
		.iomap.type = IOMAP_MAPPED,
		.ops = &fuse_writeback_ops,
		.wb_ctx	= &data,
	};

	if (folio_clear_dirty_for_io(folio)) {
		err = iomap_writeback_folio(&wpc, folio);
		err = fuse_iomap_writeback_submit(&wpc, err);
		if (!err)
			fuse_wait_on_folio_writeback(wpc.inode, folio);
		else
			pr_warn_ratelimited("fuse: launder write failed, nodeid %llu pos %lld: %d\n",
					    get_node_id(wpc.inode),
					    folio_pos(folio), err);
	}
	return err;
}

/*
 * Write back dirty data/metadata now (there may not be any suitable
 * open files later for data)
 */
static void fuse_vma_close(struct vm_area_struct *vma)
{
	int err;

	err = write_inode_now(vma->vm_file->f_mapping->host, 1);
	mapping_set_error(vma->vm_file->f_mapping, err);
}

/**
 * Request a DLM lock from the FUSE server.
 *
 * This routine is similar to fuse_get_dlm_lock(), but it
 * does not cache the DLM lock in the kernel.
 */
static int fuse_get_page_mkwrite_lock(struct file *file, loff_t offset, size_t length)
{
	struct fuse_file *ff = file->private_data;
	struct inode *inode = file_inode(file);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_mount *fm = ff->fm;

	FUSE_ARGS(args);
	struct fuse_dlm_lock_in inarg;
	struct fuse_dlm_lock_out outarg;
	int err;

	if (WARN_ON_ONCE((offset & ~PAGE_MASK) || (length & ~PAGE_MASK)))
		return -EIO;

	memset(&inarg, 0, sizeof(inarg));
	inarg.fh = ff->fh;

	inarg.start = offset;
	inarg.end = offset + length - 1;
	inarg.type = FUSE_DLM_PAGE_MKWRITE;

	args.opcode = FUSE_DLM_WB_LOCK;
	args.nodeid = get_node_id(inode);
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(outarg);
	args.out_args[0].value = &outarg;
	/* A write lock request as well; see fuse_reverse_inval_inode(). */
	atomic_inc(&fi->write_self_lock);
	err = fuse_simple_request(fm, &args);
	atomic_dec(&fi->write_self_lock);
	if (err == -ENOSYS) {
		/* a server without DLM cannot serve a writeback cache */
		pr_warn("fuse: server does not implement FUSE_DLM_WB_LOCK, aborting connection\n");
		fuse_abort_conn(fc);
		return -EIO;
	}

	if (!err &&
	    (outarg.start > inarg.start || outarg.end < inarg.end)) {
		/* fuse server is seriously broken */
		pr_warn("fuse: dlm lock request for %llu:%llu bytes returned %llu:%llu bytes\n",
			inarg.start, inarg.end, outarg.start, outarg.end);
		fuse_abort_conn(fc);
		err = -EINVAL;
	}
	if (!err)
		fuse_dlm_attr_timeout(fi);
	return err;
}

/*
 * Batch size for fuse_fault_read_private_folios(): one fault-around
 * window (64k with 4k pages), centred on the faulted page.  A
 * spanning access (one instruction touching the tail of one page and
 * the head of the next -- any unaligned copy does this constantly)
 * needs BOTH pages mapped at once to retire, and every server round
 * trip gets this client's grant revoked and its page cache dropped
 * (the server does not exempt the requester, and the notification
 * runs one op behind).  A one-page grant-and-populate therefore
 * ping-pongs forever: mapping each page costs a round trip whose
 * revoke drops the other.  A window covering both pages makes the
 * neighbour's fault a pure fast-path hit -- recorded grant, resident
 * folio, NO server op and no new revoke -- and the spanning access
 * completes.  Centred, not aligned: an aligned window has edges
 * (every 16th page boundary), and a spanning access sitting on an
 * edge gets two one-page-covering windows and ping-pongs just the
 * same (generic/263); a centred window always covers both of the
 * faulted page's neighbours, so no boundary has the problem.
 */
#define FUSE_FAULT_BATCH_PAGES 16

/* First page of the populate/grant window centred on @index. */
static pgoff_t fuse_fault_batch_base(pgoff_t index)
{
	if (index < FUSE_FAULT_BATCH_PAGES / 2)
		return 0;
	return index - FUSE_FAULT_BATCH_PAGES / 2;
}

/*
 * Wait for writeback against this page to complete before allowing it
 * to be marked dirty again, and hence written back again, possibly
 * before the previous writepage completed.
 *
 * Block here, instead of in ->writepage(), so that the userspace fs
 * can only block processes actually operating on the filesystem.
 *
 * Otherwise unprivileged userspace fs would be able to block
 * unrelated:
 *
 * - page migration
 * - sync(2)
 * - try_to_free_pages() with order > PAGE_ALLOC_COSTLY_ORDER
 */
static vm_fault_t fuse_page_mkwrite_finish(struct vm_fault *vmf)
{
	struct folio *folio = page_folio(vmf->page);
	struct inode *inode = file_inode(vmf->vma->vm_file);

	folio_lock(folio);
	if (folio->mapping != inode->i_mapping) {
		folio_unlock(folio);
		return VM_FAULT_NOPAGE;
	}

	fuse_wait_on_folio_writeback(inode, folio);
	return VM_FAULT_LOCKED;
}

static vm_fault_t fuse_wt_page_mkwrite(struct vm_fault *vmf)
{
	struct file *file = vmf->vma->vm_file;
	loff_t pos = vmf->pgoff << PAGE_SHIFT;
	int err;

	fuse_cached_read_clear(file_inode(file));

	err = fuse_get_page_mkwrite_lock(file, pos, PAGE_SIZE);
	if (err < 0)
		return vmf_error(err);

	return fuse_page_mkwrite_finish(vmf);
}

/*
 * Writenotify routes every clean-to-dirty transition of a shared mapping
 * through here, but the WRITE grant itself is taken by
 * fuse_wb_filemap_fault(): shared-writable VMAs get no ->map_pages under
 * DLM (see fuse_wb_mmap()), so every PTE in such a VMA was installed by a
 * fault that recorded a WRITE grant for its batch window.  Only verify
 * here, and only without blocking -- nothing may sleep on the range lock
 * or the server while mmap_lock (or the per-VMA lock) is held: the
 * buffered write path holds the range lock LOCKED while faulting in its
 * source buffer (which takes mmap_lock), so with a pending mmap_lock
 * writer queued between the two, blocking here deadlocks three ways --
 * the cycle 94effa2 ("fuse: do not block the fault path under mmap_lock")
 * removed from the fault path -- and page_mkwrite has no VM_FAULT_RETRY
 * protocol to drop the lock and come back with.
 *
 * Same fence as fuse_wb_filemap_fault()'s fast path: only once LOCKED can
 * the recorded grant be trusted.  On a miss, NOPAGE.  A contended trylock
 * re-faults with mmap_lock released in between, so the holder can make
 * progress; a verified miss means a revoke is in flight (only an
 * invalidate removes a recorded grant), whose unmap_mapping_range() clears
 * the PTE, so the re-fault goes through fuse_wb_filemap_fault(), which
 * re-takes the grant with the proper drop-and-retry dance.
 */
static vm_fault_t fuse_wb_page_mkwrite(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_range_lock rlock;
	loff_t pos = vmf->pgoff << PAGE_SHIFT;
	bool held = false;
	vm_fault_t ret;

	fuse_cached_read_clear(inode);

	if (fuse_range_lock_try_acquire_init(fi, &rlock, pos,
					     pos + PAGE_SIZE - 1,
					     FUSE_RANGE_LOCK_WRITE)) {
		bool locked = fuse_range_lock_try_mark_locked(fi, &rlock);

		held = locked &&
		       fuse_dlm_lock_is_held(fi, pos, PAGE_SIZE,
					     FUSE_PAGE_LOCK_WRITE);
		if (locked && !held)
			pr_warn_ratelimited("fuse: mkwrite with no WRITE grant, nodeid %llu idx %lu\n",
					    fi->nodeid, vmf->pgoff);
		fuse_range_lock_release(fi, &rlock);
	}

	if (!held)
		return VM_FAULT_NOPAGE;

	/*
	 * Quota admission, without blocking either: a page whose lease is not
	 * valid is unmapped and refaults through fuse_wb_filemap_fault(),
	 * which admits with mmap_lock dropped.
	 */
	ret = fuse_qlease_page_mkwrite(inode, vmf->pgoff);
	if (ret)
		return ret;

	fuse_cached_write_update_time(inode);
	return fuse_page_mkwrite_finish(vmf);
}

/*
 * Does filemap_fault() need a synchronous READ before it can map
 * @index?  True when the folio is absent or not uptodate and the fault
 * is inside i_size -- past EOF, filemap_fault() returns SIGBUS before
 * ever touching the folio, so no READ can happen there.  The lookup
 * never blocks, so this is safe under mmap_lock (or the per-VMA lock)
 * and with the range lock in any state.
 */
static bool fuse_fault_needs_read(struct inode *inode, pgoff_t index)
{
	struct folio *folio;
	bool uptodate;

	if (((loff_t)index << PAGE_SHIFT) >= i_size_read(inode))
		return false;

	folio = filemap_get_folio(inode->i_mapping, index);
	if (IS_ERR(folio))
		return true;

	uptodate = folio_test_uptodate(folio);
	folio_put(folio);
	return !uptodate;
}

/*
 * Read a batch of pages centred on @index into freshly
 * allocated folios that are NOT in the page cache.  Unlike
 * read_cache_folio(), nothing contested is held while the READ waits
 * on the server: no page-cache folio lock (an invalidation laundering
 * the range would block on it, while the server holds this READ
 * behind the revoke that triggered the invalidation -- the same cycle
 * as the range-lock one, one lock over), and the caller holds its
 * range lock only in INIT state.  The folios are returned with a
 * reference each and no mapping; the caller installs them with
 * fuse_fault_install_folio() under its range lock LOCKED.
 *
 * A short read (EOF) leaves the tails zeroed (page_zeroing), which is
 * what the page cache stores for the EOF pages anyway.  i_size is
 * deliberately NOT shrunk here (no fuse_wt_read_size()), to keep this
 * reader free of attribute side effects.
 *
 * A folio dirty or under writeback when the READ is sent holds data
 * the reply may predate.  An invalidation can write it back and drop
 * it while the READ is out, and installing the reply then would
 * revert the written data.  Such indexes are set in @skipp and must
 * not be installed.  A clean folio cannot be redirtied while the
 * caller's range lock is INIT, so the reply is as new as it.
 *
 * On success returns the number of folios in @folios (>= 1, @index
 * always covered) and sets @basep to the first folio's page index;
 * negative error otherwise.
 */
static int fuse_fault_read_private_folios(struct file *file,
					  struct inode *inode,
					  pgoff_t index, pgoff_t *basep,
					  struct folio **folios,
					  unsigned long *skipp)
{
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_folio_desc descs[FUSE_FAULT_BATCH_PAGES];
	struct fuse_io_args ia = {
		.ap.args.page_zeroing = true,
		.ap.args.out_pages = true,
		.ap.descs = descs,
		.ap.folios = folios,
	};
	pgoff_t base = fuse_fault_batch_base(index);
	loff_t isize = i_size_read(inode);
	loff_t pos = (loff_t)base << PAGE_SHIFT;
	pgoff_t last = (isize - 1) >> PAGE_SHIFT;
	unsigned int nr, i;
	size_t count;
	ssize_t res;

	/* Caller checked index < i_size; clip the window to EOF. */
	nr = min_t(pgoff_t, FUSE_FAULT_BATCH_PAGES, last - base + 1);

	for (i = 0; i < nr; i++) {
		folios[i] = filemap_alloc_folio(
			mapping_gfp_mask(inode->i_mapping), 0, NULL);
		if (!folios[i])
			break;
		descs[i].offset = 0;
		descs[i].length = PAGE_SIZE;
	}
	if (i <= index - base) {
		/* Not even the faulted page: fail with what we freed. */
		while (i--)
			folio_put(folios[i]);
		return -ENOMEM;
	}
	nr = i;
	ia.ap.num_folios = nr;
	count = (size_t)nr << PAGE_SHIFT;

	/* Don't overflow end offset */
	if (pos + (count - 1) == LLONG_MAX) {
		count--;
		descs[nr - 1].length--;
	}

	*skipp = 0;
	for (i = 0; i < nr; i++) {
		struct folio *folio = filemap_get_folio(inode->i_mapping,
							base + i);

		if (IS_ERR(folio))
			continue;
		/*
		 * Writeback clears the dirty flag before it sets the
		 * writeback flag and holds the folio lock in between, so
		 * test both under the lock.  A busy lock may be that gap.
		 */
		if (!folio_trylock(folio)) {
			__set_bit(i, skipp);
		} else {
			if (folio_test_dirty(folio) ||
			    folio_test_writeback(folio))
				__set_bit(i, skipp);
			folio_unlock(folio);
		}
		folio_put(folio);
	}

	fuse_read_args_fill(&ia, file, pos, count, FUSE_READ);
	fuse_cached_read_clear(file_inode(file));
	res = fuse_simple_request(fm, &ia.ap.args);
	if (res < 0) {
		for (i = 0; i < nr; i++)
			folio_put(folios[i]);
		return res;
	}

	*basep = base;
	return nr;
}

/*
 * Install a folio filled by fuse_fault_read_private_folios() into the
 * page cache.  Only called with the caller's range lock LOCKED.
 * filemap_add_folio() returns the folio locked; it is held only over
 * the uptodate marking, never over a server wait.  If another path
 * populated the index meanwhile (-EEXIST) with an uptodate folio,
 * that copy is just as good.  A resident !uptodate folio, though,
 * may have NO read in flight to ever complete it -- an errored
 * readahead (the server bounces READs behind a revoke in flight)
 * leaves exactly that: unlocked, resident, !uptodate.  The buffered
 * read path would lock and re-read it, but this path reads privately
 * and would -EEXIST against it on every pass, and the caller's
 * residency re-check would loop forever (the generic/120 livelock:
 * an exec fault spun 20M passes against one stale folio).  So fill
 * it from the just-read data under a trylock: trylock never waits
 * (no server wait is allowed under the caller's LOCKED range), and
 * losing the trylock means a read IS in flight, which resolves the
 * index on its own.  Does not consume the caller's reference.
 *
 * The caller leaves out what fuse_fault_read_private_folios() marked, and
 * all of it when the reply may be stale, see fuse_fault_read_fresh().  It
 * keeps the range lock LOCKED from here through filemap_fault(), so
 * the notification (which takes the range lock in LOCKED state to
 * drop pages) cannot remove the folio before the PTE is mapped --
 * exactly the guarantee the pre-patch code got from holding the
 * range lock across the whole fault.  A revoke that lands after the
 * release drops the folio and unmaps the PTE, and the next access
 * refaults and re-reads: coherent at the protocol's
 * notification-latency granularity, same as every other cached page.
 */
static void fuse_fault_install_folio(struct inode *inode,
				     struct folio *folio, pgoff_t index)
{
	struct folio *stale;

	if (!filemap_add_folio(inode->i_mapping, folio, index,
			       mapping_gfp_mask(inode->i_mapping))) {
		folio_mark_uptodate(folio);
		folio_unlock(folio);
		return;
	}

	stale = filemap_get_folio(inode->i_mapping, index);
	if (IS_ERR(stale))
		return;
	if (!folio_test_uptodate(stale) && !folio_test_large(stale) &&
	    folio_trylock(stale)) {
		/* Re-check under the lock; skip if truncated away. */
		if (!folio_test_uptodate(stale) &&
		    stale->mapping == inode->i_mapping) {
			void *src = kmap_local_folio(folio, 0);
			void *dst = kmap_local_folio(stale, 0);

			memcpy(dst, src, PAGE_SIZE);
			kunmap_local(dst);
			kunmap_local(src);
			flush_dcache_folio(stale);
			folio_mark_uptodate(stale);
		}
		folio_unlock(stale);
	}
	folio_put(stale);
}

/*
 * Whether what fuse_fault_read_private_folios() read may be installed.  Called
 * with @rlock LOCKED, after it was in INIT state for the READ.
 *
 * INIT does not hold off an invalidation.  One that ran meanwhile let another
 * node write the range after the server had answered the READ.  Installed, the
 * reply would be a clean, uptodate folio with old data, and the next store to
 * it would send all of it to the server, over what the other node wrote to
 * the same page.  An invalidation that ended before the READ was sent has
 * the same effect and shows as a missing grant.  Either way the fault starts
 * over with a new grant.
 *
 * Not for a FOPEN_DIRECT_IO file: the server locks its READs, which can revoke
 * the WRITE grant of this very node, so that the test would fail each time.
 * The server decides that at open, for O_DIRECT among others, and fcntl() can
 * change O_DIRECT in f_flags later without telling it.
 */
static bool fuse_fault_read_fresh(struct file *file, struct fuse_range_lock *rlock,
				  loff_t pos, size_t len,
				  enum fuse_page_lock_mode mode)
{
	struct fuse_inode *fi = get_fuse_inode(file_inode(file));
	struct fuse_file *ff = file->private_data;
	int stale;

	if (ff->open_flags & FOPEN_DIRECT_IO)
		return true;

	if (!fuse_range_lock_overtaken(fi, rlock) &&
	    fuse_dlm_lock_is_held(fi, pos, len, mode)) {
		atomic_set(&fi->fault_stale, 0);
		return true;
	}

	/* A fault that starts over leaves no other trace of being stuck */
	stale = atomic_inc_return(&fi->fault_stale);
	if ((stale % 1024) == 0)
		pr_warn_ratelimited("fuse: fault READs overtaken by invalidations, nodeid %llu pos %lld: %d in a row\n",
				    fi->nodeid, pos, stale);
	return false;
}

static vm_fault_t fuse_wb_filemap_fault(struct vm_fault *vmf)
{
	struct file *file = vmf->vma->vm_file;
	struct inode *inode = file_inode(file);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_range_lock rlock;
	loff_t pos = vmf->pgoff << PAGE_SHIFT;
	/*
	 * Grant and populate in whole batch windows.  A one-page
	 * grant breaks spanning accesses (one instruction
	 * touching two pages): the neighbour's fault finds no
	 * recorded grant, and its own fuse_get_dlm_lock() round
	 * trip costs a revoke that drops the page just mapped --
	 * a deterministic ping-pong (the generic/091 livelock).
	 * With the grant covering the same window the populate
	 * read fills, the neighbour's fault passes the fast
	 * path's is_held() and residency checks and maps with no
	 * server op at all.
	 */
	loff_t bpos = (loff_t)fuse_fault_batch_base(vmf->pgoff) << PAGE_SHIFT;
	size_t blen = (size_t)FUSE_FAULT_BATCH_PAGES << PAGE_SHIFT;
	enum fuse_page_lock_mode mode = FUSE_PAGE_LOCK_READ;
	enum fuse_range_lock_mode range_mode = FUSE_RANGE_LOCK_READ;
	vm_fault_t ret;
	bool qlease = false;
	int tries;
	int err;

	if ((vmf->vma->vm_flags & (VM_SHARED | VM_MAYWRITE)) ==
	    (VM_SHARED | VM_MAYWRITE)) {
		mode = FUSE_PAGE_LOCK_WRITE;
		range_mode = FUSE_RANGE_LOCK_WRITE;
		/*
		 * Only a store takes a lease.  A load maps the page
		 * read-only (writenotify), so its first store still
		 * comes through fuse_wb_page_mkwrite(), which admits.
		 */
		qlease = fc->quota_lease && !fuse_qlease_quota_off(fc) &&
			 (vmf->flags & FAULT_FLAG_WRITE);
	}

	/*
	 * A fault past the page holding i_size gets SIGBUS from
	 * filemap_fault(), and under dlm i_size may be stale: another
	 * node may have written past it under a lock compatible with
	 * this node's.  Fetch the size, as a read crossing i_size does
	 * (fuse_read_needs_size()), with the fault lock dropped, and
	 * retry.  Only on the first pass: a retried fault
	 * (FAULT_FLAG_TRIED) past the fetched size is a real SIGBUS,
	 * and fetching again would loop.
	 */
	if (fuse_size_needs_server(inode) &&
	    vmf->pgoff >= DIV_ROUND_UP(i_size_read(inode), PAGE_SIZE) &&
	    (vmf->flags & FAULT_FLAG_ALLOW_RETRY) &&
	    !(vmf->flags & FAULT_FLAG_TRIED)) {
		if (vmf->flags & FAULT_FLAG_RETRY_NOWAIT)
			return VM_FAULT_RETRY;
		file = get_file(file);
		release_fault_lock(vmf);
		fuse_update_attributes_sync(inode, file, STATX_SIZE);
		fput(file);
		return VM_FAULT_RETRY;
	}

	/* Cleared again by a fill or a read lock request */
	if (mode == FUSE_PAGE_LOCK_READ)
		fuse_cached_read_set(file);

	/*
	 * Fast path: range lock uncontended, the grant already
	 * recorded, and the folio already resident.  Nothing here
	 * blocks, so it is safe under mmap_lock (or the per-VMA
	 * lock).  LOCKED first, then is_held(): only once LOCKED,
	 * which fences any concurrent revoke, can the recorded
	 * grant be trusted -- same order as fuse_get_dlm_lock()'s
	 * own fast path.  The folio check keeps filemap_fault()
	 * from issuing a synchronous READ with the range LOCKED:
	 * nothing held once LOCKED may wait on the server (see the
	 * blocking path below), so a missing folio falls through
	 * to the slow path, which populates it under INIT.  So
	 * does a WRITE fault without a valid quota lease: getting
	 * one may wait for the server.  The token of an admission
	 * that just sent this fault back with VM_FAULT_RETRY
	 * stands in for the lease (fuse_qlease_mark_admitted()),
	 * or a lease that lapsed before the refault would admit
	 * again, with no bound on the loop.
	 */
	if ((!qlease || fuse_qlease_valid(fi) ||
	     fuse_qlease_admitted_recent(fi)) &&
	    fuse_range_lock_try_acquire_init(fi, &rlock, pos,
					     pos + PAGE_SIZE - 1,
					     range_mode)) {
		if (fuse_range_lock_try_mark_locked(fi, &rlock) &&
		    fuse_dlm_lock_is_held(fi, pos, PAGE_SIZE, mode) &&
		    !fuse_fault_needs_read(inode, vmf->pgoff)) {
			ret = filemap_fault(vmf);
			fuse_range_lock_release(fi, &rlock);
			return ret;
		}
		fuse_range_lock_release(fi, &rlock);
	}

	/*
	 * Slow path: the range lock or the grant needs waiting --
	 * a range conflict, an invalidation draining the range, or
	 * a DLM round trip to the server.  Blocking here while
	 * holding mmap_lock recreates the ABBA the read/write
	 * paths set up the other way around: they hold the range
	 * lock while faulting in their user buffers, which takes
	 * mmap_lock.  Drop the fault lock first, do the blocking
	 * work with only a file reference pinning the inode, then
	 * ask for the fault to be retried; the retry takes the
	 * fast path above off the now-recorded grant.  The range
	 * lock is not held across the retry (there would be
	 * nowhere to release it), so the retried fault can still
	 * miss and come back here; each pass leaves a recorded
	 * grant behind, which only a real invalidation takes away
	 * again.
	 *
	 * FAULT_FLAG_TRIED does not demote a pass to the blocking
	 * path below: retries may repeat (4064b98 "mm: allow
	 * VM_FAULT_RETRY for multiple times"), and blocking on
	 * the range lock with mmap_lock held closes a three-party
	 * cycle whenever the lock holder is a buffered write
	 * faulting in its source buffer (which waits on
	 * mmap_lock) behind a queued mmap_lock writer.  A miss on
	 * the retried fast path only means the range is contended
	 * again; waiting for it must happen with mmap_lock
	 * dropped, every time.
	 *
	 * The flip side is that an error met with mmap_lock
	 * dropped cannot be reported: only VM_FAULT_RETRY (or
	 * COMPLETED) may be returned then, and a retried fault
	 * that keeps failing comes straight back here.  An
	 * aborted connection fails every request, so the task
	 * would refault forever: it burns CPU in this path,
	 * only SIGKILL ends it, and its mapping keeps the mount
	 * busy.  Check it while the fault lock is still held,
	 * where SIGBUS can be returned.
	 */
	if (!READ_ONCE(fc->connected))
		return VM_FAULT_SIGBUS;

	/*
	 * Same reason for quota admission: an error found with
	 * the fault lock dropped is recorded there (see
	 * fuse_qlease_mark()) and turned into SIGBUS here, by
	 * the retried fault.
	 */
	if (qlease && fuse_qlease_take_mark(fi))
		return VM_FAULT_SIGBUS;

	if (vmf->flags & FAULT_FLAG_ALLOW_RETRY) {
		bool marked = false;
		bool backoff = false;

		if (vmf->flags & FAULT_FLAG_RETRY_NOWAIT)
			return VM_FAULT_RETRY;

		file = get_file(file);
		release_fault_lock(vmf);

		err = fuse_range_lock_acquire_init(fi, &rlock, bpos,
						   bpos + blen - 1,
						   range_mode);
		if (!err) {
			/*
			 * A hard error is not failed here, it
			 * cannot be with the fault lock dropped:
			 * the retried fault meets it again.  A
			 * lost connection ends at the check above.
			 * Under quota admission it is recorded
			 * instead: a store fault admits at this
			 * grant check (renewal with its flush, or
			 * first admission, with the range lock in
			 * INIT and only the file held), the result
			 * may be the lease's -EDQUOT, and a failing
			 * request would otherwise refault forever.
			 * An error other than -EDQUOT, retried
			 * until the mark is set, backs off below
			 * rather than spin on the server.  A load
			 * (!qlease) checks no lease: its grant is
			 * all it takes.
			 */
			err = fuse_get_dlm_lock(file, bpos, blen, mode, &rlock,
						qlease ? FUSE_QLEASE_ADMIT_STORE :
							 FUSE_QLEASE_ADMIT_NONE,
						0);
			if (qlease && err != -EINTR && err != -ERESTARTSYS) {
				if (err >= 0) {
					fuse_qlease_mark_clear(fi);
					fuse_qlease_mark_admitted(fi);
				} else {
					fuse_qlease_mark(fi, err);
					marked = true;
					backoff = err != -EDQUOT;
				}
			}
			/*
			 * Populate the folios too, or the retried
			 * fault's fast path would refuse the grant
			 * it just recorded (missing folio) and come
			 * straight back here.  Read under INIT,
			 * install under LOCKED; see the blocking
			 * path below.  Not for a fault that will
			 * end in SIGBUS.
			 */
			if (!marked &&
			    fuse_fault_needs_read(inode, vmf->pgoff)) {
				struct folio *folios[FUSE_FAULT_BATCH_PAGES];
				unsigned long skip;
				pgoff_t fbase;
				int nr, i;

				fuse_range_lock_mark_init_watch(fi, &rlock);
				nr = fuse_fault_read_private_folios(
					file, inode, vmf->pgoff,
					&fbase, folios, &skip);
				if (nr > 0) {
					bool fresh = false;

					if (!fuse_range_lock_mark_locked(fi, &rlock))
						fresh = fuse_fault_read_fresh(file,
							&rlock, bpos, blen, mode);

					for (i = 0; i < nr; i++) {
						if (fresh && !test_bit(i, &skip))
							fuse_fault_install_folio(inode, folios[i], fbase + i);
						folio_put(folios[i]);
					}
				}
			}
			fuse_range_lock_release(fi, &rlock);
		}
		/* range lock released: only the file is held */
		if (backoff)
			msleep_interruptible(10);
		fput(file);
		return VM_FAULT_RETRY;
	}

	/*
	 * Retry not allowed (a caller without
	 * FAULT_FLAG_ALLOW_RETRY): block in place.  The waits are
	 * killable, and a same-task fault-in never conflicts with
	 * its own IO's range lock, so this cannot deadlock on
	 * itself; it can still stack behind a pending mmap_lock
	 * writer the way any blocking fault can.
	 *
	 * Nothing held once the range lock is LOCKED may wait for
	 * the server (see fuse_wb_cache_read_iter), and
	 * filemap_fault() on a non-resident folio does exactly
	 * that: a synchronous READ the server can queue behind a
	 * revoke already in flight for this range, whose
	 * invalidation then waits on this LOCKED range.  ABBA
	 * through the server (the generic/091 hang).  Nor can the
	 * page-cache read path be used with the range lock merely
	 * demoted: it keeps the folio locked in the mapping across
	 * the READ, and the invalidation blocks on that folio lock
	 * instead -- same cycle, one lock over.  So read into a
	 * private folio with the range lock demoted to INIT
	 * (nothing the invalidation needs is held), then promote
	 * and install it, and keep the range LOCKED from the
	 * install through filemap_fault() so the READ's own
	 * revoke notification (the server revokes the requester's
	 * grant to serve the READ) cannot drop the folio before
	 * the PTE is mapped; see fuse_fault_install_folio().
	 *
	 * Quota admission blocks in place too, at the grant check
	 * with the range lock in INIT (a renewal waits for the
	 * server and starts writeback, under mmap_lock, which
	 * writeback does not take); any error, -EDQUOT included,
	 * is SIGBUS.
	 */
	err = fuse_range_lock_acquire_init(fi, &rlock, bpos, bpos + blen - 1,
					   range_mode);
	if (err)
		return vmf_error(err);

	for (tries = 0; ; tries++) {
		struct folio *folios[FUSE_FAULT_BATCH_PAGES];
		unsigned long skip;
		pgoff_t fbase;
		bool fresh;
		int nr, i;

		/*
		 * A store admits here; a load in a WRITE-mode VMA
		 * checks no lease and takes the grant only.
		 */
		err = fuse_get_dlm_lock(file, bpos, blen, mode, &rlock,
					qlease ? FUSE_QLEASE_ADMIT_STORE :
						 FUSE_QLEASE_ADMIT_NONE,
					0);
		if (err < 0) {
			fuse_range_lock_release(fi, &rlock);
			return vmf_error(err);
		}

		/*
		 * Admitted: page_mkwrite lets this store through
		 * even if the lease lapses before it runs.
		 */
		if (qlease)
			fuse_qlease_mark_admitted(fi);
		err = fuse_range_lock_mark_locked(fi, &rlock);
		if (err) {
			fuse_range_lock_release(fi, &rlock);
			return vmf_error(err);
		}

		if (!fuse_fault_needs_read(inode, vmf->pgoff))
			break;

		/*
		 * A pass loops only when the folio went missing
		 * again between the previous install and this
		 * pass's residency check (a revoke landed in the
		 * gap), or on a bounced READ.  Each successful
		 * install exits the loop under LOCKED, so a storm
		 * costs refaults, not loop passes; still killable
		 * in case the server bounces READs indefinitely.
		 */
		if (fatal_signal_pending(current)) {
			fuse_range_lock_release(fi, &rlock);
			return vmf_error(-EINTR);
		}
		if (tries && (tries % 64) == 0)
			pr_warn_ratelimited("fuse: fault populate slow, nodeid %llu idx %lu: %d passes\n",
					    fi->nodeid, vmf->pgoff, tries);

		fuse_range_lock_mark_init_watch(fi, &rlock);
		nr = fuse_fault_read_private_folios(file, inode, vmf->pgoff,
						    &fbase, folios, &skip);
		if (nr < 0) {
			/*
			 * -EDEADLK/-EAGAIN is the server bouncing
			 * a READ it cannot serve yet (a revoke in
			 * flight); back off and retry, the same
			 * thing AOP_TRUNCATED_PAGE does for the
			 * page-cache read path.  Anything else is
			 * a real read error: let filemap_fault()
			 * run and turn it into SIGBUS -- the
			 * server answers (with the error) rather
			 * than queueing, so nothing hangs.
			 */
			if (nr == -EDEADLK || nr == -EAGAIN) {
				msleep_interruptible(2);
				continue;
			}
			err = fuse_range_lock_mark_locked(fi, &rlock);
			if (err) {
				fuse_range_lock_release(fi, &rlock);
				return vmf_error(err);
			}
			break;
		}

		err = fuse_range_lock_mark_locked(fi, &rlock);
		if (err) {
			for (i = 0; i < nr; i++)
				folio_put(folios[i]);
			fuse_range_lock_release(fi, &rlock);
			return vmf_error(err);
		}
		fresh = fuse_fault_read_fresh(file, &rlock, bpos, blen, mode);
		for (i = 0; i < nr; i++) {
			if (fresh && !test_bit(i, &skip))
				fuse_fault_install_folio(inode, folios[i],
							 fbase + i);
			folio_put(folios[i]);
		}
		/*
		 * Exit under LOCKED: filemap_fault() below maps
		 * the just-installed folio without a server wait
		 * (present and uptodate), and the range lock --
		 * spanning the whole batch window -- keeps any
		 * pending revoke's page drop out until the PTE is
		 * in place.  If the install lost to -EEXIST on a
		 * !uptodate foreign folio it could not fill (a
		 * read in flight holds the folio lock), loop
		 * instead: mapping it would trigger a
		 * synchronous READ with the range LOCKED, and
		 * the in-flight read resolves the index anyway.
		 */
		if (!fuse_fault_needs_read(inode, vmf->pgoff))
			break;
		fuse_range_lock_mark_init(fi, &rlock);
	}

	ret = filemap_fault(vmf);
	fuse_range_lock_release(fi, &rlock);
	return ret;
}

static const struct vm_operations_struct fuse_wt_file_vm_ops = {
	.close		= fuse_vma_close,
	.fault		= filemap_fault,
	.map_pages	= filemap_map_pages,
	.page_mkwrite	= fuse_wt_page_mkwrite,
};

static const struct vm_operations_struct fuse_wb_file_vm_ops = {
	.close		= fuse_vma_close,
	.fault		= fuse_wb_filemap_fault,
	.map_pages	= filemap_map_pages,
	.page_mkwrite	= fuse_wb_page_mkwrite,
};

/*
 * Shared-writable VMAs under the writeback cache with DLM: no
 * ->map_pages.  Fault-around installs PTEs for any resident folio in
 * its window without calling ->fault, so a folio read in under a READ
 * grant (read(2), readahead) could take its first write in
 * ->page_mkwrite with no WRITE grant ever requested -- and
 * page_mkwrite cannot take one there (no retry protocol; see
 * fuse_wb_page_mkwrite()).  Without fault-around, every first touch goes
 * through fuse_wb_filemap_fault(), which records a WRITE grant for the
 * batch window before any PTE is installed.
 */
static const struct vm_operations_struct fuse_wb_dlm_vm_ops = {
	.close		= fuse_vma_close,
	.fault		= fuse_wb_filemap_fault,
	.page_mkwrite	= fuse_wb_page_mkwrite,
};

/*
 * ->mmap for both cache modes; @vm_ops is what a cached mapping gets, which
 * is the only thing the two modes decide differently.
 */
static int fuse_file_mmap_common(struct file *file, struct vm_area_struct *vma,
				 const struct vm_operations_struct *vm_ops)
{
	struct fuse_file *ff = file->private_data;
	struct fuse_conn *fc = ff->fm->fc;
	struct inode *inode = file_inode(file);
	int rc;

	/*
	 * If inode is in passthrough io mode, because it has some other file
	 * open in passthrough mode, fail mmap, because mixing cached mmap and
	 * passthrough io mode is not allowed.
	 */
	if (fuse_inode_backing(get_fuse_inode(inode)))
		return -ENODEV;

	/*
	 * If the inode was latched into forced direct IO after a remote-modify
	 * notification, a mapping needs the page cache, so revert to caching
	 * mode.  Revert without the inode lock or IO range lock: ->mmap runs
	 * under mmap_lock and the buffered write path holds both across a fault
	 * on the user buffer (which takes mmap_lock), so taking either here
	 * would invert lock order (ABBA).  Clearing the latch and dropping the
	 * cache is sufficient -- writers re-check the latch and route to cached
	 * IO once it is clear, and in-flight parallel dio drains itself.  Cached
	 * opens frozen while latched are still counted in iocachectr, so restore
	 * FUSE_I_CACHE_IO_MODE for them.
	 */
	if (fuse_inode_force_dio(inode)) {
		struct fuse_inode *fi = get_fuse_inode(inode);

		spin_lock(&fi->lock);
		clear_bit(FUSE_I_FORCE_DIO, &fi->state);
		if (fi->iocachectr > 0)
			set_bit(FUSE_I_CACHE_IO_MODE, &fi->state);
		spin_unlock(&fi->lock);
		invalidate_inode_pages2(file->f_mapping);
	}

	/*
	 * FOPEN_DIRECT_IO handling is special compared to O_DIRECT,
	 * as does not allow MAP_SHARED mmap without FUSE_DIRECT_IO_ALLOW_MMAP.
	 */
	if (ff->open_flags & FOPEN_DIRECT_IO) {
		/*
		 * Can't provide the coherency needed for MAP_SHARED
		 * if FUSE_DIRECT_IO_ALLOW_MMAP isn't set.
		 */
		if ((vma->vm_flags & VM_MAYSHARE) && !fc->direct_io_allow_mmap)
			return -ENODEV;

		invalidate_inode_pages2(file->f_mapping);

		if (!(vma->vm_flags & VM_MAYSHARE)) {
			/* MAP_PRIVATE */
			return generic_file_mmap(file, vma);
		}

		/*
		 * First mmap of direct_io file enters caching inode io mode.
		 * Also waits for parallel dio writers to go into serial mode
		 * (exclusive instead of shared lock).
		 * After first mmap, the inode stays in caching io mode until
		 * the direct_io file release.
		 */
		rc = fuse_file_cached_io_open(inode, ff);
		if (rc)
			return rc;
	}

	if ((vma->vm_flags & VM_SHARED) && (vma->vm_flags & VM_MAYWRITE))
		fuse_link_write_file(file);

	file_accessed(file);
	vma->vm_ops = vm_ops;
	return 0;
}

static int fuse_wt_mmap(struct file *file, struct vm_area_struct *vma)
{
	return fuse_file_mmap_common(file, vma, &fuse_wt_file_vm_ops);
}

static int fuse_wb_mmap(struct file *file, struct vm_area_struct *vma)
{
	const struct vm_operations_struct *vm_ops = &fuse_wb_file_vm_ops;
	struct inode *inode = file_inode(file);
	struct fuse_conn *fc = get_fuse_conn(inode);
	int rc;

	if ((vma->vm_flags & VM_SHARED) && (vma->vm_flags & VM_MAYWRITE)) {
		vm_ops = &fuse_wb_dlm_vm_ops;

		/*
		 * A shared-writable mapping on a quota enabled lease session
		 * needs the inode's mmap state for quota admission (the
		 * fault's mark and page_mkwrite's unmap). Allocated before
		 * any io mode changes in fuse_file_mmap_common(), so -ENOMEM
		 * leaves nothing to undo; kept until eviction.
		 */
		if (fc->quota_lease && !fuse_qlease_quota_off(fc)) {
			rc = fuse_qlease_mmap_prepare(get_fuse_inode(inode));
			if (rc)
				return rc;
		}
	}

	return fuse_file_mmap_common(file, vma, vm_ops);
}

static int convert_fuse_file_lock(struct fuse_conn *fc,
				  const struct fuse_file_lock *ffl,
				  struct file_lock *fl)
{
	switch (ffl->type) {
	case F_UNLCK:
		break;

	case F_RDLCK:
	case F_WRLCK:
		if (ffl->start > OFFSET_MAX || ffl->end > OFFSET_MAX ||
		    ffl->end < ffl->start)
			return -EIO;

		fl->fl_start = ffl->start;
		fl->fl_end = ffl->end;

		/*
		 * Convert pid into init's pid namespace.  The locks API will
		 * translate it into the caller's pid namespace.
		 */
		rcu_read_lock();
		fl->c.flc_pid = pid_nr_ns(find_pid_ns(ffl->pid, fc->pid_ns), &init_pid_ns);
		rcu_read_unlock();
		break;

	default:
		return -EIO;
	}
	fl->c.flc_type = ffl->type;
	return 0;
}

static void fuse_lk_fill(struct fuse_args *args, struct file *file,
			 const struct file_lock *fl, int opcode, pid_t pid,
			 int flock, struct fuse_lk_in *inarg)
{
	struct inode *inode = file_inode(file);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_file *ff = file->private_data;

	memset(inarg, 0, sizeof(*inarg));
	inarg->fh = ff->fh;
	inarg->owner = fuse_lock_owner_id(fc, fl->c.flc_owner);
	inarg->lk.start = fl->fl_start;
	inarg->lk.end = fl->fl_end;
	inarg->lk.type = fl->c.flc_type;
	inarg->lk.pid = pid;
	if (flock)
		inarg->lk_flags |= FUSE_LK_FLOCK;
	args->opcode = opcode;
	args->nodeid = get_node_id(inode);
	args->in_numargs = 1;
	args->in_args[0].size = sizeof(*inarg);
	args->in_args[0].value = inarg;
}

static int fuse_getlk(struct file *file, struct file_lock *fl)
{
	struct inode *inode = file_inode(file);
	struct fuse_mount *fm = get_fuse_mount(inode);
	FUSE_ARGS(args);
	struct fuse_lk_in inarg;
	struct fuse_lk_out outarg;
	int err;

	fuse_lk_fill(&args, file, fl, FUSE_GETLK, 0, 0, &inarg);
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(outarg);
	args.out_args[0].value = &outarg;
	err = fuse_simple_request(fm, &args);
	if (!err)
		err = convert_fuse_file_lock(fm->fc, &outarg.lk, fl);

	return err;
}

static int fuse_setlk(struct file *file, struct file_lock *fl, int flock)
{
	struct inode *inode = file_inode(file);
	struct fuse_mount *fm = get_fuse_mount(inode);
	FUSE_ARGS(args);
	struct fuse_lk_in inarg;
	int opcode = (fl->c.flc_flags & FL_SLEEP) ? FUSE_SETLKW : FUSE_SETLK;
	struct pid *pid = fl->c.flc_type != F_UNLCK ? task_tgid(current) : NULL;
	pid_t pid_nr = pid_nr_ns(pid, fm->fc->pid_ns);
	int err;

	if (fl->fl_lmops && fl->fl_lmops->lm_grant) {
		/* NLM needs asynchronous locks, which we don't support yet */
		return -ENOLCK;
	}

	fuse_lk_fill(&args, file, fl, opcode, pid_nr, flock, &inarg);
	err = fuse_simple_request(fm, &args);

	/* locking is restartable */
	if (err == -EINTR)
		err = -ERESTARTSYS;

	return err;
}

static int fuse_file_lock(struct file *file, int cmd, struct file_lock *fl)
{
	struct inode *inode = file_inode(file);
	struct fuse_conn *fc = get_fuse_conn(inode);
	int err;

	if (cmd == F_CANCELLK) {
		err = 0;
	} else if (cmd == F_GETLK) {
		if (fc->no_lock) {
			posix_test_lock(file, fl);
			err = 0;
		} else
			err = fuse_getlk(file, fl);
	} else {
		if (fc->no_lock) {
			err = posix_lock_file(file, fl, NULL);
		} else {
			/* see fuse_unlock_on_last_close() */
			if ((fl->c.flc_flags & FL_OFDLCK) &&
			    fl->c.flc_type != F_UNLCK) {
				struct fuse_file *ff = file->private_data;

				WRITE_ONCE(ff->ofd_lock, true);
			}
			err = fuse_setlk(file, fl, 0);
		}
	}
	return err;
}

static int fuse_file_flock(struct file *file, int cmd, struct file_lock *fl)
{
	struct inode *inode = file_inode(file);
	struct fuse_conn *fc = get_fuse_conn(inode);
	int err;

	if (fc->no_flock) {
		err = locks_lock_file_wait(file, fl);
	} else {
		struct fuse_file *ff = file->private_data;

		/* emulate flock with POSIX locks */
		ff->flock = true;
		err = fuse_setlk(file, fl, 1);
	}

	return err;
}

static sector_t fuse_bmap(struct address_space *mapping, sector_t block)
{
	struct inode *inode = mapping->host;
	struct fuse_mount *fm = get_fuse_mount(inode);
	FUSE_ARGS(args);
	struct fuse_bmap_in inarg;
	struct fuse_bmap_out outarg;
	int err;

	if (!inode->i_sb->s_bdev || fm->fc->no_bmap)
		return 0;

	memset(&inarg, 0, sizeof(inarg));
	inarg.block = block;
	inarg.blocksize = inode->i_sb->s_blocksize;
	args.opcode = FUSE_BMAP;
	args.nodeid = get_node_id(inode);
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(outarg);
	args.out_args[0].value = &outarg;
	err = fuse_simple_request(fm, &args);
	if (err == -ENOSYS)
		fm->fc->no_bmap = 1;

	return err ? 0 : outarg.block;
}

static loff_t fuse_lseek(struct file *file, loff_t offset, int whence)
{
	struct inode *inode = file->f_mapping->host;
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_file *ff = file->private_data;
	FUSE_ARGS(args);
	struct fuse_lseek_in inarg = {
		.fh = ff->fh,
		.offset = offset,
		.whence = whence
	};
	struct fuse_lseek_out outarg;
	int err;

	if (fm->fc->no_lseek)
		goto fallback;

	args.opcode = FUSE_LSEEK;
	args.nodeid = ff->nodeid;
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(outarg);
	args.out_args[0].value = &outarg;
	err = fuse_simple_request(fm, &args);
	if (err) {
		if (err == -ENOSYS) {
			fm->fc->no_lseek = 1;
			goto fallback;
		}
		return err;
	}

	return vfs_setpos(file, outarg.offset, inode->i_sb->s_maxbytes);

fallback:
	/*
	 * Resolves against i_size, but the caller holds the inode lock and
	 * this is the path a server without FUSE_LSEEK takes, so no forced
	 * round trip here.
	 */
	err = fuse_update_attributes(inode, file, STATX_SIZE);
	if (!err)
		return generic_file_llseek(file, offset, whence);
	else
		return err;
}

static loff_t fuse_file_llseek(struct file *file, loff_t offset, int whence)
{
	loff_t retval;
	struct inode *inode = file_inode(file);

	switch (whence) {
	case SEEK_SET:
	case SEEK_CUR:
		 /* No i_mutex protection necessary for SEEK_CUR and SEEK_SET */
		retval = generic_file_llseek(file, offset, whence);
		break;
	case SEEK_END:
		/*
		 * SEEK_END resolves against i_size.  The round trip goes
		 * before the lock: taken across it, it holds every writer and
		 * every direct reader of the inode behind a cluster round
		 * trip.  The update below then finds the attributes fresh.
		 */
		if (fuse_size_needs_server(inode)) {
			retval = fuse_update_attributes_sync(inode, file,
							     STATX_SIZE);
			if (!retval)
				retval = fuse_apply_size_shrink(inode, file,
								false);
			if (retval)
				break;
		}
		inode_lock(inode);
		retval = fuse_update_attributes(inode, file, STATX_SIZE);
		if (!retval)
			retval = generic_file_llseek(file, offset, whence);
		inode_unlock(inode);
		break;
	case SEEK_HOLE:
	case SEEK_DATA:
		inode_lock(inode);
		retval = fuse_lseek(file, offset, whence);
		inode_unlock(inode);
		break;
	default:
		retval = -EINVAL;
	}

	return retval;
}

/*
 * All files which have been polled are linked to RB tree
 * fuse_conn->polled_files which is indexed by kh.  Walk the tree and
 * find the matching one.
 */
static struct rb_node **fuse_find_polled_node(struct fuse_conn *fc, u64 kh,
					      struct rb_node **parent_out)
{
	struct rb_node **link = &fc->polled_files.rb_node;
	struct rb_node *last = NULL;

	while (*link) {
		struct fuse_file *ff;

		last = *link;
		ff = rb_entry(last, struct fuse_file, polled_node);

		if (kh < ff->kh)
			link = &last->rb_left;
		else if (kh > ff->kh)
			link = &last->rb_right;
		else
			return link;
	}

	if (parent_out)
		*parent_out = last;
	return link;
}

/*
 * The file is about to be polled.  Make sure it's on the polled_files
 * RB tree.  Note that files once added to the polled_files tree are
 * not removed before the file is released.  This is because a file
 * polled once is likely to be polled again.
 */
static void fuse_register_polled_file(struct fuse_conn *fc,
				      struct fuse_file *ff)
{
	spin_lock(&fc->lock);
	if (RB_EMPTY_NODE(&ff->polled_node)) {
		struct rb_node **link, *parent;

		link = fuse_find_polled_node(fc, ff->kh, &parent);
		BUG_ON(*link);
		rb_link_node(&ff->polled_node, parent, link);
		rb_insert_color(&ff->polled_node, &fc->polled_files);
	}
	spin_unlock(&fc->lock);
}

__poll_t fuse_file_poll(struct file *file, poll_table *wait)
{
	struct fuse_file *ff = file->private_data;
	struct fuse_mount *fm = ff->fm;
	struct fuse_poll_in inarg = { .fh = ff->fh, .kh = ff->kh };
	struct fuse_poll_out outarg;
	FUSE_ARGS(args);
	int err;

	if (fm->fc->no_poll)
		return DEFAULT_POLLMASK;

	poll_wait(file, &ff->poll_wait, wait);
	inarg.events = mangle_poll(poll_requested_events(wait));

	/*
	 * Ask for notification iff there's someone waiting for it.
	 * The client may ignore the flag and always notify.
	 */
	if (waitqueue_active(&ff->poll_wait)) {
		inarg.flags |= FUSE_POLL_SCHEDULE_NOTIFY;
		fuse_register_polled_file(fm->fc, ff);
	}

	args.opcode = FUSE_POLL;
	args.nodeid = ff->nodeid;
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(outarg);
	args.out_args[0].value = &outarg;
	err = fuse_simple_request(fm, &args);

	if (!err)
		return demangle_poll(outarg.revents);
	if (err == -ENOSYS) {
		fm->fc->no_poll = 1;
		return DEFAULT_POLLMASK;
	}
	return EPOLLERR;
}
EXPORT_SYMBOL_GPL(fuse_file_poll);

/*
 * This is called from fuse_handle_notify() on FUSE_NOTIFY_POLL and
 * wakes up the poll waiters.
 */
int fuse_notify_poll_wakeup(struct fuse_conn *fc,
			    struct fuse_notify_poll_wakeup_out *outarg)
{
	u64 kh = outarg->kh;
	struct rb_node **link;

	spin_lock(&fc->lock);

	link = fuse_find_polled_node(fc, kh, NULL);
	if (*link) {
		struct fuse_file *ff;

		ff = rb_entry(*link, struct fuse_file, polled_node);
		wake_up_interruptible_sync(&ff->poll_wait);
	}

	spin_unlock(&fc->lock);
	return 0;
}

static void fuse_do_truncate(struct file *file)
{
	struct inode *inode = file->f_mapping->host;
	struct iattr attr;

	attr.ia_valid = ATTR_SIZE;
	attr.ia_size = i_size_read(inode);

	attr.ia_file = file;
	attr.ia_valid |= ATTR_FILE;

	fuse_do_setattr(file_mnt_idmap(file), file_dentry(file), &attr, file);
}

static inline loff_t fuse_round_up(struct fuse_conn *fc, loff_t off)
{
	return round_up(off, fc->max_pages << PAGE_SHIFT);
}

/*
 * With @sync_result a synchronous caller gets what the one-piece-at-a-time
 * path returned: the bytes before the first failed or short piece, or the
 * error if there are none, and an extending write is not rolled back.  The
 * pieces after the failed one were applied by the server all the same.
 */
static ssize_t
__fuse_direct_IO(struct kiocb *iocb, struct iov_iter *iter, bool exclusive,
		 bool sync_result)
{
	DECLARE_COMPLETION_ONSTACK(wait);
	ssize_t ret = 0;
	struct file *file = iocb->ki_filp;
	struct fuse_file *ff = file->private_data;
	loff_t pos = 0;
	struct inode *inode;
	loff_t i_size;
	size_t count = iov_iter_count(iter), shortened = 0;
	loff_t offset = iocb->ki_pos;
	struct fuse_io_priv *io;
	bool async = ff->fm->fc->async_dio;
	bool eof_from_cache;

	pos = offset;
	inode = file->f_mapping->host;
	i_size = i_size_read(inode);

	/*
	 * Only where the end of the file is the cache's to report.  Where it is
	 * the server's, nothing expires the size this read would resolve
	 * against, so it takes the end from the reply as the synchronous path
	 * does, rather than stopping short of bytes another node has written.
	 */
	eof_from_cache = !fuse_size_needs_server(inode);

	if (eof_from_cache && iov_iter_rw(iter) == READ && offset >= i_size)
		return 0;

	if ((iov_iter_rw(iter) == WRITE) && async && !inode->i_sb->s_dio_done_wq) {
		ret = sb_init_dio_done_wq(inode->i_sb);
		if (ret < 0)
			return ret;
	}

	io = kmalloc_obj(struct fuse_io_priv);
	if (!io)
		return -ENOMEM;
	spin_lock_init(&io->lock);
	kref_init(&io->refcnt);
	io->reqs = 1;
	io->bytes = -1;
	io->size = 0;
	io->offset = offset;
	io->write = (iov_iter_rw(iter) == WRITE);
	io->err = 0;
	/*
	 * By default, we want to optimize all I/Os with async request
	 * submission to the client filesystem if supported.
	 */
	io->async = async;
	io->iocb = iocb;
	io->blocking = is_sync_kiocb(iocb);
	io->sync_result = sync_result;

	/* optimization for short read */
	if (eof_from_cache && io->async && !io->write &&
	    offset + count > i_size) {
		iov_iter_truncate(iter, fuse_round_up(ff->fm->fc, i_size - offset));
		shortened = count - iov_iter_count(iter);
		count -= shortened;
	}

	/*
	 * We cannot asynchronously extend the size of a file.
	 * In such case the aio will behave exactly like sync io.
	 */
	if ((offset + count > i_size) && io->write)
		io->blocking = true;

	if (io->async && io->blocking) {
		/*
		 * Additional reference to keep io around after
		 * calling fuse_aio_complete()
		 */
		kref_get(&io->refcnt);
		io->done = &wait;
	}

	if (iov_iter_rw(iter) == WRITE) {
		ret = fuse_direct_io(io, iter, &pos, FUSE_DIO_WRITE |
				     (exclusive ? 0 : FUSE_DIO_SHARED));
		fuse_invalidate_attr_mask(inode, FUSE_STATX_MODSIZE);
	} else {
		ret = __fuse_direct_read(io, iter, &pos);
	}
	iov_iter_reexpand(iter, iov_iter_count(iter) + shortened);

	if (io->async) {
		bool blocking = io->blocking;

		fuse_aio_complete(io, ret < 0 ? ret : 0, -1);

		/* we have a non-extending, async request, so return */
		if (!blocking)
			return -EIOCBQUEUED;

		/*
		 * A fatal signal only stopped sending.  The pieces in flight
		 * are still waited for: the inode lock and the open file must
		 * outlive them at the server.
		 */
		wait_for_completion(&wait);
		ret = fuse_get_res_by_io(io);
	}

	kref_put(&io->refcnt, fuse_io_release);

	if (iov_iter_rw(iter) == WRITE) {
		/* a short synchronous result ends before the last piece sent */
		fuse_write_update_attr(inode, ret > 0 ? offset + ret : pos,
				       ret);
		/*
		 * Whole-file rollback is only safe under an exclusive lock.
		 * Parallel writers commit i_size only on success (nothing to
		 * undo); the server owns failed-extend cleanup.
		 */
		if (exclusive && !sync_result && ret < 0 &&
		    offset + count > i_size)
			fuse_do_truncate(file);
	}

	return ret;
}

static ssize_t fuse_direct_IO(struct kiocb *iocb, struct iov_iter *iter)
{
	/*
	 * Only reached via generic_file_direct_write/read() 
	 * (caching-mode O_DIRECT), which holds the inode lock exclusively.
	 */
	return __fuse_direct_IO(iocb, iter, true, false);
}

static int fuse_writeback_range(struct inode *inode, loff_t start, loff_t end)
{
	int err = filemap_write_and_wait_range(inode->i_mapping, start, LLONG_MAX);

	if (!err)
		fuse_sync_writes(inode);

	return err;
}

static long fuse_file_fallocate(struct file *file, int mode, loff_t offset,
				loff_t length)
{
	struct fuse_file *ff = file->private_data;
	struct inode *inode = file_inode(file);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_mount *fm = ff->fm;
	FUSE_ARGS(args);
	struct fuse_fallocate_in inarg = {
		.fh = ff->fh,
		.offset = offset,
		.length = length,
		.mode = mode
	};
	int err;
	bool block_faults = FUSE_IS_DAX(inode) &&
		(!(mode & FALLOC_FL_KEEP_SIZE) ||
		 (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)));

	if (mode & ~(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE |
		     FALLOC_FL_ZERO_RANGE))
		return -EOPNOTSUPP;

	if (fm->fc->no_fallocate)
		return -EOPNOTSUPP;

	inode_lock(inode);
	if (block_faults) {
		filemap_invalidate_lock(inode->i_mapping);
		err = fuse_dax_break_layouts(inode, 0, -1);
		if (err)
			goto out;
	}

	if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) {
		loff_t endbyte = offset + length - 1;

		err = fuse_writeback_range(inode, offset, endbyte);
		if (err)
			goto out;
	}

	if (!(mode & FALLOC_FL_KEEP_SIZE) &&
	    offset + length > i_size_read(inode)) {
		err = inode_newsize_ok(inode, offset + length);
		if (err)
			goto out;
	}

	err = file_modified(file);
	if (err)
		goto out;

	if (!(mode & FALLOC_FL_KEEP_SIZE))
		set_bit(FUSE_I_SIZE_UNSTABLE, &fi->state);

	args.opcode = FUSE_FALLOCATE;
	args.nodeid = ff->nodeid;
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	err = fuse_simple_request(fm, &args);
	if (err == -ENOSYS) {
		fm->fc->no_fallocate = 1;
		err = -EOPNOTSUPP;
	}
	if (err)
		goto out;

	/* we could have extended the file */
	if (!(mode & FALLOC_FL_KEEP_SIZE))
		fuse_write_update_attr(inode, offset + length, length);

	if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE))
		truncate_pagecache_range(inode, offset, offset + length - 1);

	fuse_invalidate_attr_mask(inode, FUSE_STATX_MODSIZE);
	fuse_cached_read_clear(inode);

out:
	if (!(mode & FALLOC_FL_KEEP_SIZE))
		clear_bit(FUSE_I_SIZE_UNSTABLE, &fi->state);

	if (block_faults)
		filemap_invalidate_unlock(inode->i_mapping);

	inode_unlock(inode);

	return err;
}

static ssize_t __fuse_copy_file_range(struct file *file_in, loff_t pos_in,
				      struct file *file_out, loff_t pos_out,
				      size_t len, unsigned int flags)
{
	struct fuse_file *ff_in = file_in->private_data;
	struct fuse_file *ff_out = file_out->private_data;
	struct inode *inode_in = file_inode(file_in);
	struct inode *inode_out = file_inode(file_out);
	struct fuse_inode *fi_out = get_fuse_inode(inode_out);
	struct fuse_mount *fm = ff_in->fm;
	struct fuse_conn *fc = fm->fc;
	FUSE_ARGS(args);
	struct fuse_copy_file_range_in inarg = {
		.fh_in = ff_in->fh,
		.off_in = pos_in,
		.nodeid_out = ff_out->nodeid,
		.fh_out = ff_out->fh,
		.off_out = pos_out,
		.len = len,
		.flags = flags
	};
	struct fuse_write_out outarg;
	struct fuse_copy_file_range_out outarg_64;
	u64 bytes_copied;
	ssize_t err;
	/* mark unstable when write-back is not used, and file_out gets
	 * extended */
	bool is_unstable = (!fc->writeback_cache) &&
			   ((pos_out + len) > inode_out->i_size);

	if (fc->no_copy_file_range)
		return -EOPNOTSUPP;

	if (file_inode(file_in)->i_sb != file_inode(file_out)->i_sb)
		return -EXDEV;

	inode_lock(inode_in);
	err = fuse_writeback_range(inode_in, pos_in, pos_in + len - 1);
	inode_unlock(inode_in);
	if (err)
		return err;

	inode_lock(inode_out);

	err = file_modified(file_out);
	if (err)
		goto out;

	/*
	 * Write out dirty pages in the destination file before sending the COPY
	 * request to userspace.  After the request is completed, truncate off
	 * pages (including partial ones) from the cache that have been copied,
	 * since these contain stale data at that point.
	 *
	 * This should be mostly correct, but if the COPY writes to partial
	 * pages (at the start or end) and the parts not covered by the COPY are
	 * written through a memory map after calling fuse_writeback_range(),
	 * then these partial page modifications will be lost on truncation.
	 *
	 * It is unlikely that someone would rely on such mixed style
	 * modifications.  Yet this does give less guarantees than if the
	 * copying was performed with write(2).
	 *
	 * To fix this a mapping->invalidate_lock could be used to prevent new
	 * faults while the copy is ongoing.
	 */
	err = fuse_writeback_range(inode_out, pos_out, pos_out + len - 1);
	if (err)
		goto out;

	if (is_unstable)
		set_bit(FUSE_I_SIZE_UNSTABLE, &fi_out->state);

	args.opcode = FUSE_COPY_FILE_RANGE_64;
	args.nodeid = ff_in->nodeid;
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(outarg_64);
	args.out_args[0].value = &outarg_64;
	if (fc->no_copy_file_range_64) {
fallback:
		/* Fall back to old op that can't handle large copy length */
		args.opcode = FUSE_COPY_FILE_RANGE;
		args.out_args[0].size = sizeof(outarg);
		args.out_args[0].value = &outarg;
		inarg.len = len = min_t(size_t, len, UINT_MAX & PAGE_MASK);
	}
	err = fuse_simple_request(fm, &args);
	if (err == -ENOSYS) {
		if (fc->no_copy_file_range_64) {
			fc->no_copy_file_range = 1;
			err = -EOPNOTSUPP;
		} else {
			fc->no_copy_file_range_64 = 1;
			goto fallback;
		}
	}
	if (err)
		goto out;

	bytes_copied = fc->no_copy_file_range_64 ?
		outarg.size : outarg_64.bytes_copied;

	if (bytes_copied > len) {
		err = -EIO;
		goto out;
	}

	truncate_inode_pages_range(inode_out->i_mapping,
				   ALIGN_DOWN(pos_out, PAGE_SIZE),
				   ALIGN(pos_out + bytes_copied, PAGE_SIZE) - 1);

	fuse_write_update_attr(inode_out, pos_out + bytes_copied, bytes_copied);
	fuse_cached_read_clear(inode_out);

	err = bytes_copied;
out:
	if (is_unstable)
		clear_bit(FUSE_I_SIZE_UNSTABLE, &fi_out->state);

	inode_unlock(inode_out);
	file_accessed(file_in);

	return err;
}

static ssize_t fuse_copy_file_range(struct file *src_file, loff_t src_off,
				    struct file *dst_file, loff_t dst_off,
				    size_t len, unsigned int flags)
{
	ssize_t ret;

	ret = __fuse_copy_file_range(src_file, src_off, dst_file, dst_off,
				     len, flags);

	if (ret == -EOPNOTSUPP || ret == -EXDEV)
		ret = splice_copy_file_range(src_file, src_off, dst_file,
					     dst_off, len);
	return ret;
}

/*
 * Regular-file operations without the writeback cache: every write goes to
 * the server as it is made, and no DLM range locking is involved.
 */
static const struct file_operations fuse_wt_file_operations = {
	.llseek		= fuse_file_llseek,
	.read_iter	= fuse_wt_read_iter,
	.write_iter	= fuse_wt_write_iter,
	.mmap		= fuse_wt_mmap,
	.open		= fuse_wt_open,
	.flush		= fuse_wt_flush,
	.release	= fuse_wt_release,
	.fsync		= fuse_fsync,
	.lock		= fuse_file_lock,
	.get_unmapped_area = thp_get_unmapped_area,
	.flock		= fuse_file_flock,
	.splice_read	= copy_splice_read,
	.splice_write	= fuse_wt_splice_write,
	.splice_eof	= fuse_splice_eof,
	.unlocked_ioctl	= fuse_file_ioctl,
	.compat_ioctl	= fuse_file_compat_ioctl,
	.poll		= fuse_file_poll,
	.fallocate	= fuse_file_fallocate,
	.copy_file_range = fuse_copy_file_range,
	.setlease	= generic_setlease,
};

/*
 * Regular-file operations with the writeback cache, which is kept coherent
 * across nodes by the DLM range locks.
 */
static const struct file_operations fuse_wb_file_operations = {
	.llseek		= fuse_file_llseek,
	.read_iter	= fuse_wb_read_iter,
	.write_iter	= fuse_wb_write_iter,
	.mmap		= fuse_wb_mmap,
	.open		= fuse_wb_open,
	.flush		= fuse_wb_flush,
	.release	= fuse_wb_release,
	.fsync		= fuse_fsync,
	.lock		= fuse_file_lock,
	.get_unmapped_area = thp_get_unmapped_area,
	.flock		= fuse_file_flock,
	.splice_read	= copy_splice_read,
	.splice_write	= fuse_wb_splice_write,
	.unlocked_ioctl	= fuse_file_ioctl,
	.compat_ioctl	= fuse_file_compat_ioctl,
	.poll		= fuse_file_poll,
	.fallocate	= fuse_file_fallocate,
	.copy_file_range = fuse_copy_file_range,
	.setlease	= generic_setlease,
};

#ifdef CONFIG_FUSE_DAX
/*
 * DAX inodes bypass the page cache for data: reads, writes and mappings go
 * to the DAX window.  Open, flush and release keep the cache mode's
 * handling of the server-side truncate and of the FLUSH.  Installed by
 * fuse_dax_inode_init().
 */
const struct file_operations fuse_wt_dax_file_operations = {
	.llseek		= fuse_file_llseek,
	.read_iter	= fuse_dax_read_iter,
	.write_iter	= fuse_dax_write_iter,
	.mmap		= fuse_dax_mmap,
	.open		= fuse_wt_dax_open,
	.flush		= fuse_wt_flush,
	.release	= fuse_wt_release,
	.fsync		= fuse_fsync,
	.lock		= fuse_file_lock,
	.get_unmapped_area = thp_get_unmapped_area,
	.flock		= fuse_file_flock,
	.splice_read	= filemap_splice_read,
	.splice_write	= iter_file_splice_write,
	.unlocked_ioctl	= fuse_file_ioctl,
	.compat_ioctl	= fuse_file_compat_ioctl,
	.poll		= fuse_file_poll,
	.fallocate	= fuse_file_fallocate,
	.copy_file_range = fuse_copy_file_range,
	.setlease	= generic_setlease,
};

const struct file_operations fuse_wb_dax_file_operations = {
	.llseek		= fuse_file_llseek,
	.read_iter	= fuse_dax_read_iter,
	.write_iter	= fuse_dax_write_iter,
	.mmap		= fuse_dax_mmap,
	.open		= fuse_wb_dax_open,
	.flush		= fuse_wb_flush,
	.release	= fuse_wb_release,
	.fsync		= fuse_fsync,
	.lock		= fuse_file_lock,
	.get_unmapped_area = thp_get_unmapped_area,
	.flock		= fuse_file_flock,
	.splice_read	= filemap_splice_read,
	.splice_write	= iter_file_splice_write,
	.unlocked_ioctl	= fuse_file_ioctl,
	.compat_ioctl	= fuse_file_compat_ioctl,
	.poll		= fuse_file_poll,
	.fallocate	= fuse_file_fallocate,
	.copy_file_range = fuse_copy_file_range,
	.setlease	= generic_setlease,
};
#endif

#ifdef CONFIG_FUSE_PASSTHROUGH
/*
 * Passthrough opens do their IO on the backing file.  No ->open: the file
 * is switched to these by fuse_finish_open(), after FUSE_OPEN has named the
 * backing file.  Release takes the backing file down through
 * fuse_prepare_release().
 */
static const struct file_operations fuse_wt_passthrough_file_operations = {
	.llseek		= fuse_file_llseek,
	.read_iter	= fuse_passthrough_file_read_iter,
	.write_iter	= fuse_passthrough_file_write_iter,
	.mmap		= fuse_passthrough_mmap,
	.flush		= fuse_wt_flush,
	.release	= fuse_wt_release,
	.fsync		= fuse_fsync,
	.lock		= fuse_file_lock,
	.get_unmapped_area = thp_get_unmapped_area,
	.flock		= fuse_file_flock,
	.splice_read	= fuse_passthrough_file_splice_read,
	.splice_write	= fuse_passthrough_file_splice_write,
	.unlocked_ioctl	= fuse_file_ioctl,
	.compat_ioctl	= fuse_file_compat_ioctl,
	.poll		= fuse_file_poll,
	.fallocate	= fuse_file_fallocate,
	.copy_file_range = fuse_copy_file_range,
	.setlease	= generic_setlease,
};

static const struct file_operations fuse_wb_passthrough_file_operations = {
	.llseek		= fuse_file_llseek,
	.read_iter	= fuse_passthrough_file_read_iter,
	.write_iter	= fuse_passthrough_file_write_iter,
	.mmap		= fuse_passthrough_mmap,
	.flush		= fuse_wb_flush,
	.release	= fuse_wb_release,
	.fsync		= fuse_fsync,
	.lock		= fuse_file_lock,
	.get_unmapped_area = thp_get_unmapped_area,
	.flock		= fuse_file_flock,
	.splice_read	= fuse_passthrough_file_splice_read,
	.splice_write	= fuse_passthrough_file_splice_write,
	.unlocked_ioctl	= fuse_file_ioctl,
	.compat_ioctl	= fuse_file_compat_ioctl,
	.poll		= fuse_file_poll,
	.fallocate	= fuse_file_fallocate,
	.copy_file_range = fuse_copy_file_range,
	.setlease	= generic_setlease,
};
#endif

/*
 * The two modes read differently -- what a reply says about i_size, and
 * whether a folio may be filled without a DLM grant -- and write back the
 * same way: writethrough still has dirty folios from shared mappings.
 */
static const struct address_space_operations fuse_wt_file_aops = {
	.read_folio	= fuse_wt_read_folio,
	.readahead	= fuse_wt_readahead,
	.writepages	= fuse_writepages,
	.launder_folio	= fuse_launder_folio,
	.dirty_folio	= iomap_dirty_folio,
	.release_folio	= iomap_release_folio,
	.invalidate_folio = iomap_invalidate_folio,
	.is_partially_uptodate = iomap_is_partially_uptodate,
	.migrate_folio	= filemap_migrate_folio,
	.bmap		= fuse_bmap,
	.direct_IO	= fuse_direct_IO,
};

static const struct address_space_operations fuse_wb_file_aops = {
	.read_folio	= fuse_wb_read_folio,
	.readahead	= fuse_wb_readahead,
	.writepages	= fuse_writepages,
	.launder_folio	= fuse_launder_folio,
	.dirty_folio	= iomap_dirty_folio,
	.release_folio	= iomap_release_folio,
	.invalidate_folio = iomap_invalidate_folio,
	.is_partially_uptodate = iomap_is_partially_uptodate,
	.migrate_folio	= filemap_migrate_folio,
	.bmap		= fuse_bmap,
	.direct_IO	= fuse_direct_IO,
};

void fuse_init_file_inode(struct inode *inode, unsigned int flags)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_conn *fc = get_fuse_conn(inode);

	/*
	 * The cache mode is fixed by the INIT reply, before any inode exists,
	 * so each inode can be given the operations of its mode outright.
	 * fuse_dax_inode_init() below replaces them on a DAX inode.
	 */
	if (fc->writeback_cache) {
		inode->i_fop = &fuse_wb_file_operations;
		inode->i_data.a_ops = &fuse_wb_file_aops;
		mapping_set_writeback_may_deadlock_on_reclaim(&inode->i_data);
	} else {
		inode->i_fop = &fuse_wt_file_operations;
		inode->i_data.a_ops = &fuse_wt_file_aops;
	}

	INIT_LIST_HEAD(&fi->write_files);
	INIT_LIST_HEAD(&fi->queued_writes);
	fi->writepages = RB_ROOT;
	fuse_dlm_cache_init(fi);
	fuse_range_lock_tree_init(fi);
	fuse_qlease_inode_init(fi);
	fi->writectr = 0;
	fi->iocachectr = 0;
	init_waitqueue_head(&fi->page_waitq);
	init_waitqueue_head(&fi->direct_io_waitq);
	fi->notify_stamp = jiffies;
	fi->notify_interval_ewma = FUSE_NOTIFY_EWMA_SEED << FUSE_NOTIFY_EWMA_SHIFT;
	fi->write_size_ewma = 0;
	fi->write_stream_run = 0;
	fi->splice_stager = NULL;

	if (IS_ENABLED(CONFIG_FUSE_DAX))
		fuse_dax_inode_init(inode, flags);

	if (enable_large_folios) {
		/*
		 * Readahead and writeback batch whole folios into a single
		 * request, capped at min(fc->max_pages, fc->max_read/PAGE_SIZE)
		 * pages.  The page cache must therefore never build a folio
		 * larger than that, or fuse_readahead() trips WARN_ON(!pages)
		 * and then dereferences a NULL ap->folios[0] in
		 * fuse_send_readpages().  Bound the folio order to the request
		 * limit instead of MAX_PAGECACHE_ORDER.
		 */
		unsigned int max_pages = min(fc->max_pages,
					     fc->max_read >> PAGE_SHIFT);

		mapping_set_folio_order_range(inode->i_mapping, 0,
					      ilog2(max_pages ?: 1));
	}
}
