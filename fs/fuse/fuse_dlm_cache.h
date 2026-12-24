/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * FUSE page cache lock implementation
 */

#ifndef _FS_FUSE_DLM_CACHE_H
#define _FS_FUSE_DLM_CACHE_H

#include <linux/types.h>
#include <linux/rbtree.h>
#include <linux/list.h>
#include <linux/rwsem.h>

#include "fuse_qlease.h"


struct fuse_inode;

/* Lock modes for page ranges */
enum fuse_page_lock_mode { FUSE_PAGE_LOCK_READ, FUSE_PAGE_LOCK_WRITE };

/*
 * fuse_get_dlm_lock() result: the server granted the lock but recording
 * it locally failed, leaving the grant invisible to
 * fuse_dlm_lock_is_held().  The IO is covered cluster-wide; the caller
 * must proceed without re-validating (a re-request would spin) instead
 * of failing the IO.
 */
#define FUSE_DLM_GRANT_UNRECORDED 1

/* Page cache lock manager */
struct fuse_dlm_cache {
	/* Lock protecting the tree */
	struct rw_semaphore lock;
	/* Interval tree of locked ranges */
	struct rb_root_cached ranges;
	/*
	 * Bumped under @lock by every revocation
	 * (fuse_dlm_unlock_range(), fuse_dlm_cache_release_locks());
	 * lets fuse_get_dlm_lock() order recording a reply's grant
	 * against revokes processed while the reply was in flight.
	 */
	uint64_t revoke_gen;
};

/* Initialize a page cache lock manager */
int fuse_dlm_cache_init(struct fuse_inode *inode);

/* Clean up a page cache lock manager */
void fuse_dlm_cache_release_locks(struct fuse_inode *inode);

/* Lock a range of pages */
int fuse_dlm_lock_range(struct fuse_inode *inode, uint64_t start,
			uint64_t end, enum fuse_page_lock_mode mode);

/* As above, but refuse (-EAGAIN) if a revoke ran since @gen was sampled */
int fuse_dlm_lock_range_gen(struct fuse_inode *inode, uint64_t start,
			    uint64_t end, enum fuse_page_lock_mode mode,
			    uint64_t gen);

/* Sample the revocation generation (see fuse_dlm_lock_range_gen()) */
uint64_t fuse_dlm_revoke_gen(struct fuse_inode *inode);

/* Unlock a range of pages */
int fuse_dlm_unlock_range(struct fuse_inode *inode, uint64_t start,
			  uint64_t end);

/* Check if a page range is already locked */
bool fuse_dlm_range_is_locked(struct fuse_inode *inode, uint64_t start,
			      uint64_t end, enum fuse_page_lock_mode mode);

/* How far a granted lock covers a range; see fuse_dlm_cache.c */
uint64_t fuse_dlm_covered_end(struct fuse_inode *inode, uint64_t start,
			      uint64_t end, enum fuse_page_lock_mode mode);

/* Re-validate a fuse_get_dlm_lock() grant against the live lock tree */
bool fuse_dlm_lock_is_held(struct fuse_inode *inode, loff_t offset,
			   size_t length, enum fuse_page_lock_mode mode);

/* Is any part of the file held for write? */
bool fuse_dlm_write_grant_exists(struct fuse_inode *inode);

/*
 * This is the interface to the filesystem
 *
 * @admit: the grant check of a buffered write or of a store fault, which
 * on a quota enabled FUSE_QUOTA_LEASE connection also checks the inode's
 * quota lease there, and renews it or sends its first admission (see
 * fuse_get_dlm_lock() in fuse_dlm_cache.c). Such a request can also
 * return -EDQUOT (the owner is over quota) or another admission error,
 * with the grant possibly recorded. It does not return
 * FUSE_QLEASE_RESTART: it checks the grant and the lease again itself.
 * A buffered write passes FUSE_QLEASE_ADMIT_WRITE, a store fault
 * FUSE_QLEASE_ADMIT_STORE, which is always an overwrite. Load faults and
 * reads pass FUSE_QLEASE_ADMIT_NONE.
 *
 * @flags: 0, or FUSE_DLM_LOCK_APPEND for an append on a FUSE_APPEND_LOCK
 * connection: the grant asked for runs from the page of i_size to OFF_MAX,
 * whatever the server grants is taken, and its reply's size sets i_size,
 * where the append lands. The caller holds the inode lock exclusive.
 */
int fuse_get_dlm_lock(struct file *file, loff_t offset,
		      size_t length, enum fuse_page_lock_mode mode,
		      enum fuse_qlease_admit admit, u32 flags);

#endif /* _FS_FUSE_DLM_CACHE_H */
