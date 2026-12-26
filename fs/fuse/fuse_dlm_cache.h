/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * FUSE page cache lock and local IO range lock declarations
 */

#ifndef _FS_FUSE_DLM_CACHE_H
#define _FS_FUSE_DLM_CACHE_H

#include <linux/types.h>
#include <linux/rbtree.h>
#include <linux/list.h>
#include <linux/rwsem.h>
#include <linux/spinlock.h>
#include <linux/wait.h>

#include "fuse_qlease.h"


struct fuse_inode;

/*
 * FUSE local IO range lock
 *
 * Interval-tree based byte-range lock, embedded in each fuse_inode,
 * used to:
 *
 *  - Serialize concurrent cached reads/writes that touch overlapping
 *    byte ranges of the same file, while letting non-overlapping IO
 *    proceed concurrently.  A range is rounded out to whole pages when
 *    it is taken, because a folio is what two IOs meeting inside a page
 *    share: byte-exact ranges would let both of them work on it at once.
 *
 *  - Let attribute/BRL invalidation (fuse_reverse_inval_inode(),
 *    fuse_wb_truncate_pagecache()) block only on in-progress IO that
 *    overlaps with the range being invalidated, instead of serializing
 *    with all IO on the inode.
 *
 * This is modeled after the interval tree used by fuse_dlm_cache, but
 * unlike the DLM cache (which only records ranges the client has been
 * granted a lock for by the server), this tree tracks in-progress local
 * holders and provides blocking acquire/release semantics.
 *
 * Each held range additionally carries a three-state lifecycle:
 *
 *  - INIT: a read/write has reserved the range (so another overlapping
 *    local reader/writer queues behind it, same as before) but has not
 *    yet touched the page cache -- typically while a fuse_get_dlm_lock()
 *    request to the server is in flight.  An INIT range is invisible to
 *    invalidation: fuse_range_lock_acquire_locked() ignores it, so a
 *    NOTIFY invalidate with an overlapping range never waits on the
 *    (unbounded, cluster round trip) DLM request.
 *
 *  - READY: an intermediate state reached from INIT via
 *    fuse_range_lock_mark_ready(), which never blocks.  Like LOCKED (and
 *    unlike INIT), a READY range is visible to invalidation and to other
 *    callers of fuse_range_lock_acquire_locked()/_mark_locked(), so it
 *    is fully exclusive against any overlapping range per the usual
 *    READ/WRITE compatibility rules.  Unlike LOCKED, it does not itself
 *    indicate the page cache is being touched.
 *
 *  - LOCKED: the holder is about to, or is actively, touching the page
 *    cache.  Fully exclusive against any overlapping range per the usual
 *    READ/WRITE compatibility rules, including against other READY or
 *    LOCKED holders and, unlike INIT, against invalidation.
 *
 * A read/write reserves its range with fuse_range_lock_acquire_init(),
 * does whatever DLM work it needs, then calls fuse_range_lock_mark_locked()
 * once it is about to touch the page cache; that call itself blocks until
 * any overlapping READY or LOCKED holder (e.g. an in-progress invalidation
 * that raced ahead of it) is done.  fuse_range_lock_mark_init() is
 * available to move a READY or LOCKED range back to INIT, e.g. if a caller
 * must redo DLM work without letting that block a fresh invalidate on the
 * same range in the meantime -- it never blocks.  Invalidation instead
 * calls fuse_range_lock_acquire_locked(), which never waits on an INIT
 * range.  Both sides release with fuse_range_lock_release().
 *
 * This locking exists to protect against DLM-covered writeback IO and
 * invalidation racing on the same range, so callers should only use it
 * when both the writeback cache and DLM are in use for the connection;
 * see individual function comments below.
 */
/* Lock modes for IO range locks */
enum fuse_range_lock_mode {
	/* Shared: compatible with other READ holders on overlapping ranges */
	FUSE_RANGE_LOCK_READ,
	/* Exclusive: incompatible with any overlapping READ or WRITE holder */
	FUSE_RANGE_LOCK_WRITE,
};

/* Lifecycle state of a held range lock; see the range lock comment above. */
enum fuse_range_lock_state {
	/* Reserved, not yet touching the page cache; invisible to
	 * invalidation. */
	FUSE_RANGE_LOCK_INIT,
	/* Intermediate state reached from INIT without blocking; visible to
	 * invalidation and to other READY/LOCKED acquires, same as LOCKED. */
	FUSE_RANGE_LOCK_READY,
	/* Actively about to touch, or touching, the page cache; fully
	 * exclusive, including against invalidation. */
	FUSE_RANGE_LOCK_LOCKED,
};

/* Per-inode range lock manager */
struct fuse_range_lock_tree {
	/* Protects the interval tree below */
	spinlock_t lock;
	/* Interval tree of currently held ranges */
	struct rb_root_cached root;
	/* Waiters for a range to become available */
	wait_queue_head_t waitq;
};

/*
 * A single held range lock. The caller owns the storage (typically on
 * the stack, for the duration of one IO/invalidation call) and passes
 * it to fuse_range_lock_acquire_init()/fuse_range_lock_acquire_locked()
 * and to fuse_range_lock_release().
 */
struct fuse_range_lock {
	/* Interval tree node */
	struct rb_node rb;
	/* Start byte offset (inclusive) */
	uint64_t start;
	/* End byte offset (inclusive) */
	uint64_t end;
	/* Subtree end value for interval tree */
	uint64_t __subtree_end;
	/* Lock mode */
	enum fuse_range_lock_mode mode;
	/* Lifecycle state; see the range lock comment above */
	enum fuse_range_lock_state state;
	/*
	 * An invalidation or truncate worked on an overlapping range since
	 * fuse_range_lock_mark_init_watch().  Under the tree lock.
	 */
	bool overtaken;
	/*
	 * Task that acquired the range.  Ranges held by the same task never
	 * conflict with each other: the only way a task acquires a range
	 * overlapping its own is re-entering through the page fault path
	 * while faulting in its own user buffer mid-IO (see
	 * fuse_wb_filemap_fault()), and the outer hold already fences
	 * invalidation over the overlap for as long as both are held.
	 */
	struct task_struct *owner;
};

/* Initialize the range lock manager embedded in a fuse_inode */
void fuse_range_lock_tree_init(struct fuse_inode *inode);

/*
 * Reserve a range lock on [start, end] (inclusive byte offsets, rounded
 * out to whole pages) in the given mode, in INIT state. Blocks until the range can be reserved
 * without conflicting with any other currently held, overlapping range
 * (INIT, READY, or LOCKED), same as a plain exclusive acquire. Invisible
 * to fuse_range_lock_acquire_locked() until fuse_range_lock_mark_ready()
 * or fuse_range_lock_mark_locked() is called.
 *
 * The wait is killable: returns 0 with the range reserved, or
 * -ERESTARTSYS on a fatal signal, in which case the lock was never
 * inserted and must not be released.
 *
 * Caller must only call this when both the writeback cache and DLM are
 * in use for @inode's connection; see the range lock comment above.
 */
int fuse_range_lock_acquire_init(struct fuse_inode *inode,
				 struct fuse_range_lock *lock,
				 uint64_t start, uint64_t end,
				 enum fuse_range_lock_mode mode);

/*
 * Non-blocking variant of fuse_range_lock_acquire_init(), for callers
 * that must not sleep on the range lock (the fault path under
 * mmap_lock).  Returns true with the range reserved, or false without
 * inserting the lock (it must not be released then).
 */
bool fuse_range_lock_try_acquire_init(struct fuse_inode *inode,
				      struct fuse_range_lock *lock,
				      uint64_t start, uint64_t end,
				      enum fuse_range_lock_mode mode);

/*
 * fuse_range_lock_mark_init(), and start to watch for an invalidation or
 * truncate of an overlapping range, which an INIT range does not hold off.
 * One that is under way counts too.  fuse_range_lock_overtaken() tells
 * whether there was one; call it with the range LOCKED again, so that none
 * can follow before the caller is done.
 */
void fuse_range_lock_mark_init_watch(struct fuse_inode *inode,
				     struct fuse_range_lock *lock);
bool fuse_range_lock_overtaken(struct fuse_inode *inode,
			       struct fuse_range_lock *lock);

/*
 * Move a range lock reserved by fuse_range_lock_acquire_init() from
 * INIT to READY state. Never blocks.
 *
 * Caller must only call this when both the writeback cache and DLM are
 * in use for @inode's connection; see the range lock comment above.
 */
void fuse_range_lock_mark_ready(struct fuse_inode *inode,
			       struct fuse_range_lock *lock);

/*
 * Move a range lock reserved by fuse_range_lock_acquire_init() (whether
 * still in INIT state, or already moved to READY by
 * fuse_range_lock_mark_ready()) to LOCKED state. Blocks until no other
 * overlapping READY or LOCKED holder conflicts (e.g. an invalidation that
 * raced ahead while this range was still INIT).
 *
 * The wait is killable: returns 0 once LOCKED, or -ERESTARTSYS on a
 * fatal signal, in which case the lock keeps its previous state (INIT
 * or READY) and is still held -- the caller must still release it.
 *
 * Caller must only call this when both the writeback cache and DLM are
 * in use for @inode's connection; see the range lock comment above.
 */
int fuse_range_lock_mark_locked(struct fuse_inode *inode,
				struct fuse_range_lock *lock);

/*
 * Non-blocking variant of fuse_range_lock_mark_locked().  Returns true
 * once LOCKED, or false with the lock keeping its previous state (still
 * held, so the caller must still release it).
 */
bool fuse_range_lock_try_mark_locked(struct fuse_inode *inode,
				     struct fuse_range_lock *lock);

/*
 * Move a range lock back from READY or LOCKED to INIT state, e.g. because
 * the holder must redo some DLM work before it can touch the page cache
 * again. Never blocks.
 *
 * Caller must only call this when both the writeback cache and DLM are
 * in use for @inode's connection; see the range lock comment above.
 */
void fuse_range_lock_mark_init(struct fuse_inode *inode,
			      struct fuse_range_lock *lock);

/*
 * Acquire a range lock on [start, end] (inclusive byte offsets) in the
 * given mode, directly in LOCKED state. Blocks until the range can be
 * locked without conflicting with any other currently held READY or
 * LOCKED, overlapping range; an overlapping INIT range is ignored. Used
 * by invalidation, which must not wait on a read/write that has only
 * reserved a range and not yet started touching the page cache.
 *
 * Caller must only call this when both the writeback cache and DLM are
 * in use for @inode's connection; see the range lock comment above.
 */
void fuse_range_lock_acquire_locked(struct fuse_inode *inode,
				   struct fuse_range_lock *lock,
				   uint64_t start, uint64_t end,
				   enum fuse_range_lock_mode mode);

/*
 * Release a previously acquired range lock and wake any waiters.
 *
 * Caller must only call this to release a lock that was actually
 * acquired via fuse_range_lock_acquire_init()/_locked(); see the range
 * lock comment above.
 */
void fuse_range_lock_release(struct fuse_inode *inode,
			    struct fuse_range_lock *lock);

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
};

/* Initialize a page cache lock manager */
int fuse_dlm_cache_init(struct fuse_inode *inode);

/* Clean up a page cache lock manager */
void fuse_dlm_cache_release_locks(struct fuse_inode *inode);

/* Lock a range of pages */
int fuse_dlm_lock_range(struct fuse_inode *inode, uint64_t start,
			uint64_t end, enum fuse_page_lock_mode mode);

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
 * This is the interface to the filesystem.
 *
 * @rlock: optional IO range lock, previously reserved by the caller in
 * INIT state via fuse_range_lock_acquire_init(), covering (at least)
 * [offset, offset + length - 1].  When non-NULL, it is moved to READY
 * as part of processing a reply that leaves the range covered -- i.e. a
 * granted lock, or the server having no DLM at all -- as soon as that
 * outcome is known, which for a request that reaches the server is
 * before this function's caller is even woken up (see
 * fuse_get_dlm_lock_complete() in fuse_dlm_cache.c); moved directly to
 * LOCKED instead when the already-held fast path applies (no round
 * trip).  Either way, the caller still promotes it the rest of the way
 * to LOCKED before touching the page cache.  On an error it is left
 * INIT, READY or LOCKED (INIT for a failed request, READY or LOCKED for
 * an admission error after a grant), and the caller releases it without
 * touching the page cache.
 *
 * @admit: the grant check of a buffered write or of a store fault, which
 * on a quota enabled FUSE_QUOTA_LEASE connection also checks the inode's
 * quota lease there, and renews it or sends its first admission with the
 * range lock in INIT (see fuse_get_dlm_lock() in fuse_dlm_cache.c). Such
 * a request can also return -EDQUOT (the owner is over quota) or another
 * admission error, with the grant possibly recorded. It does not return
 * FUSE_QLEASE_RESTART: it checks the grant and the lease again itself.
 * A buffered write passes FUSE_QLEASE_ADMIT_WRITE, a store fault
 * FUSE_QLEASE_ADMIT_STORE, which is always an overwrite. Grant-ahead, load
 * faults and reads pass FUSE_QLEASE_ADMIT_NONE; fuse_write_run_advance()
 * requests no grant at all.
 *
 * @flags: 0, or FUSE_DLM_LOCK_APPEND for an append on a FUSE_APPEND_LOCK
 * connection: the grant asked for runs from the page of i_size to OFF_MAX,
 * whatever the server grants is taken, and its reply's size sets i_size,
 * where the append lands. @rlock then covers the whole file, [0, OFF_MAX],
 * and the caller holds the inode lock exclusive.
 */
int fuse_get_dlm_lock(struct file *file, loff_t offset,
		      size_t length, enum fuse_page_lock_mode mode,
		      struct fuse_range_lock *rlock,
		      enum fuse_qlease_admit admit, u32 flags);

#endif /* _FS_FUSE_DLM_CACHE_H */
