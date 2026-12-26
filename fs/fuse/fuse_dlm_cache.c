// SPDX-License-Identifier: GPL-2.0-only
/*
 * FUSE page lock cache implementation
 */
#include "fuse_i.h"
#include "fuse_dlm_cache.h"
#include "fuse_qlease.h"
#include "fuse_trace.h"

#include <linux/list.h>
#include <linux/types.h>
#include <linux/slab.h>
#include <linux/interval_tree_generic.h>

/* A range of pages with a lock */
struct fuse_dlm_range {
	/* Interval tree node */
	struct rb_node rb;
	/* Start page offset (inclusive) */
	uint64_t start;
	/* End page offset (inclusive) */
	uint64_t end;
	/* Subtree end value for interval tree */
	uint64_t __subtree_end;
	/* Lock mode */
	enum fuse_page_lock_mode mode;
	/* Temporary list entry for operations */
	struct list_head list;
};

/* Lock modes for FUSE page cache */
#define FUSE_PCACHE_LK_READ 1 /* Shared read lock */
#define FUSE_PCACHE_LK_WRITE 2 /* Exclusive write lock */

/* Interval tree definitions for page ranges */
static inline uint64_t fuse_dlm_range_start(struct fuse_dlm_range *range)
{
	return range->start;
}

static inline uint64_t fuse_dlm_range_last(struct fuse_dlm_range *range)
{
	return range->end;
}

INTERVAL_TREE_DEFINE(struct fuse_dlm_range, rb, uint64_t, __subtree_end,
		     fuse_dlm_range_start, fuse_dlm_range_last, static,
		     fuse_page_it);

/**
 * fuse_page_cache_init - Initialize a page cache lock manager
 * @cache: The cache to initialize
 *
 * Initialize a page cache lock manager for a FUSE inode.
 *
 * Return: 0 on success, negative error code on failure
 */
int fuse_dlm_cache_init(struct fuse_inode *inode)
{
	struct fuse_dlm_cache *cache = &inode->dlm_locked_areas;

	if (!cache)
		return -EINVAL;

	init_rwsem(&cache->lock);
	cache->ranges = RB_ROOT_CACHED;

	return 0;
}

/**
 * fuse_page_cache_destroy - Clean up a page cache lock manager
 * @cache: The cache to clean up
 *
 * Release all locks and free all resources associated with the cache.
 */
void fuse_dlm_cache_release_locks(struct fuse_inode *inode)
{
	struct fuse_dlm_cache *cache = &inode->dlm_locked_areas;
	struct fuse_dlm_range *range;
	struct rb_node *node;

	if (!cache)
		return;

	/* Release all locks */
	down_write(&cache->lock);
	while ((node = rb_first_cached(&cache->ranges)) != NULL) {
		range = rb_entry(node, struct fuse_dlm_range, rb);
		fuse_page_it_remove(range, &cache->ranges);
		kfree(range);
	}
	up_write(&cache->lock);
}

/**
 * fuse_dlm_find_overlapping - Find a range that overlaps with [start, end]
 * @cache: The page cache
 * @start: Start page offset
 * @end: End page offset
 *
 * Return: Pointer to the first overlapping range, or NULL if none found
 */
static struct fuse_dlm_range *
fuse_dlm_find_overlapping(struct fuse_dlm_cache *cache, uint64_t start,
			  uint64_t end)
{
	return fuse_page_it_iter_first(&cache->ranges, start, end);
}

/**
 * fuse_page_try_merge - Try to merge ranges within a specific region
 * @cache: The page cache
 * @start: Start page offset
 * @end: End page offset
 *
 * Attempt to merge ranges within and adjacent to the specified region
 * that have the same lock mode.
 */
static void fuse_dlm_try_merge(struct fuse_dlm_cache *cache, uint64_t start,
			       uint64_t end)
{
	struct fuse_dlm_range *range, *next;
	uint64_t first = start ? start - 1 : start;
	uint64_t last = end < U64_MAX ? end + 1 : end;

	if (!cache)
		return;

	/*
	 * Find the first range that might need merging.  Directly adjacent
	 * ranges can merge, hence the region is widened by one unit to each
	 * side (saturating at the type bounds).  This must stay an
	 * interval-tree lookup: the tree holds every cached grant of the
	 * inode and strided writers grow it for the lifetime of the file,
	 * so seeding the merge by walking from the tree minimum would make
	 * every new grant cost a full scan.
	 */
	range = fuse_page_it_iter_first(&cache->ranges, first, last);

	/* Try to merge ranges in and around the specified region */
	while (range && range->start <= last) {
		/* Get next range before we potentially modify the tree */
		next = NULL;
		if (rb_next(&range->rb)) {
			next = rb_entry(rb_next(&range->rb),
					struct fuse_dlm_range, rb);
		}

		/* Try to merge with next range if adjacent and same mode */
		if (next && range->mode == next->mode &&
		    range->end + 1 == next->start) {
			/* Merge ranges: re-insert so __subtree_end is updated */
			fuse_page_it_remove(next, &cache->ranges);
			fuse_page_it_remove(range, &cache->ranges);
			range->end = next->end;
			fuse_page_it_insert(range, &cache->ranges);
			kfree(next);

			/* Continue with the same range */
			continue;
		}

		/* Move to next range */
		range = next;
	}
}

/**
 * fuse_dlm_lock_range - Lock a range of pages
 * @cache: The page cache
 * @start: Start page offset
 * @end: End page offset
 * @mode: Lock mode (read or write)
 *
 * Add a locked range on the specified range of pages.
 * If parts of the range are already locked, only add the remaining parts.
 * For overlapping ranges, handle lock compatibility:
 * - READ locks are compatible with existing READ locks
 * - READ locks are compatible with existing WRITE locks (downgrade not needed)
 * - WRITE locks need to upgrade existing READ locks, but only over the
 *   intersection with [start, end]: the server granted nothing outside
 *   it, so the parts of a READ range beyond the grant are split off and
 *   keep their mode
 *
 * Return: 0 on success, negative error code on failure
 */
int fuse_dlm_lock_range(struct fuse_inode *inode, uint64_t start,
			uint64_t end, enum fuse_page_lock_mode mode)
{
	struct fuse_dlm_cache *cache = &inode->dlm_locked_areas;
	struct fuse_dlm_range *range, *new_range, *next;
	int lock_mode;
	bool covered_to_end = false;
	int ret = 0;
	LIST_HEAD(to_lock);
	LIST_HEAD(to_upgrade);
	uint64_t current_start = start;

	if (!cache || start > end)
		return -EINVAL;

	/* Convert to lock mode */
	lock_mode = (mode == FUSE_PAGE_LOCK_READ) ? FUSE_PCACHE_LK_READ :
						    FUSE_PCACHE_LK_WRITE;

	down_write(&cache->lock);

	/* Find all ranges that overlap with [start, end] */
	range = fuse_page_it_iter_first(&cache->ranges, start, end);
	while (range) {
		/* Get next overlapping range before we potentially modify the tree */
		next = fuse_page_it_iter_next(range, start, end);

		/* Check lock compatibility */
		if (lock_mode == FUSE_PCACHE_LK_WRITE &&
		    lock_mode != range->mode) {
			/*
			 * Upgrade only what the server granted: the grant
			 * covers [start, end], not the whole of an
			 * overlapping READ range.  Split off the pieces
			 * outside the grant first -- mode-preserving, so
			 * an allocation failure below still leaves the
			 * tree describing exactly the grants held -- and
			 * upgrade just the intersection.
			 */
			if (range->start < start) {
				new_range = kmalloc(sizeof(*new_range),
						    GFP_KERNEL);
				if (!new_range) {
					ret = -ENOMEM;
					goto out_free;
				}
				new_range->start = range->start;
				new_range->end = start - 1;
				new_range->mode = range->mode;
				INIT_LIST_HEAD(&new_range->list);
				fuse_page_it_remove(range, &cache->ranges);
				range->start = start;
				fuse_page_it_insert(range, &cache->ranges);
				fuse_page_it_insert(new_range,
						    &cache->ranges);
			}
			if (range->end > end) {
				new_range = kmalloc(sizeof(*new_range),
						    GFP_KERNEL);
				if (!new_range) {
					ret = -ENOMEM;
					goto out_free;
				}
				new_range->start = end + 1;
				new_range->end = range->end;
				new_range->mode = range->mode;
				INIT_LIST_HEAD(&new_range->list);
				fuse_page_it_remove(range, &cache->ranges);
				range->end = end;
				fuse_page_it_insert(range, &cache->ranges);
				fuse_page_it_insert(new_range,
						    &cache->ranges);
			}
			/* we own the lock but have to update it. */
			list_add_tail(&range->list, &to_upgrade);
		}
		/* If WRITE lock already exists - nothing to do */

		/* If there's a gap before this range, we need to add the missing range */
		if (current_start < range->start) {
			new_range = kmalloc(sizeof(*new_range), GFP_KERNEL);
			if (!new_range) {
				ret = -ENOMEM;
				goto out_free;
			}

			new_range->start = current_start;
			new_range->end = range->start - 1;
			new_range->mode = lock_mode;
			INIT_LIST_HEAD(&new_range->list);

			list_add_tail(&new_range->list, &to_lock);
		}

		/* Move current_start past this range */
		if (range->end >= end)
			covered_to_end = true;
		else
			current_start = max(current_start, range->end + 1);

		/* Move to next range */
		range = next;
	}

	/* If there's a gap after the last range to the end, extend the range */
	if (!covered_to_end && current_start <= end) {
		new_range = kmalloc(sizeof(*new_range), GFP_KERNEL);
		if (!new_range) {
			ret = -ENOMEM;
			goto out_free;
		}

		new_range->start = current_start;
		new_range->end = end;
		new_range->mode = lock_mode;
		INIT_LIST_HEAD(&new_range->list);

		list_add_tail(&new_range->list, &to_lock);
	}

	/* update locks, if any lock is in this list it has the wrong mode */
	list_for_each_entry(range, &to_upgrade, list) {
		/* Update the lock mode */
		range->mode = lock_mode;
	}

	/* Add all new ranges to the tree */
	list_for_each_entry(new_range, &to_lock, list) {
		/* Add to interval tree */
		fuse_page_it_insert(new_range, &cache->ranges);
	}

	/* Try to merge adjacent ranges with the same mode */
	fuse_dlm_try_merge(cache, start, end);

	up_write(&cache->lock);
	return 0;

out_free:
	/* Free any ranges we allocated but didn't insert */
	while (!list_empty(&to_lock)) {
		new_range =
			list_first_entry(&to_lock, struct fuse_dlm_range, list);
		list_del(&new_range->list);
		kfree(new_range);
	}

	/* Restore original lock modes for any partially upgraded locks */
	list_for_each_entry(range, &to_upgrade, list) {
		if (lock_mode == FUSE_PCACHE_LK_WRITE) {
			/* We upgraded this lock but failed later, downgrade it back */
			range->mode = FUSE_PCACHE_LK_READ;
		}
	}

	up_write(&cache->lock);
	return ret;
}

/**
 * fuse_dlm_punch_hole - Punch a hole in a locked range
 * @cache: The page cache
 * @start: Start page offset of the hole
 * @end: End page offset of the hole
 *
 * Create a hole in a locked range by splitting it into two ranges.
 *
 * Return: 0 on success, negative error code on failure
 */
static int fuse_dlm_punch_hole(struct fuse_dlm_cache *cache, uint64_t start,
			       uint64_t end)
{
	struct fuse_dlm_range *range, *new_range;
	int ret = 0;

	if (!cache || start > end)
		return -EINVAL;

	/* Find a range that contains [start, end] */
	range = fuse_dlm_find_overlapping(cache, start, end);
	if (!range) {
		ret = -EINVAL;
		goto out;
	}

	/* If the hole is at the beginning of the range */
	if (start == range->start) {
		fuse_page_it_remove(range, &cache->ranges);
		range->start = end + 1;
		fuse_page_it_insert(range, &cache->ranges);
		goto out;
	}

	/* If the hole is at the end of the range */
	if (end == range->end) {
		fuse_page_it_remove(range, &cache->ranges);
		range->end = start - 1;
		fuse_page_it_insert(range, &cache->ranges);
		goto out;
	}

	/* The hole is in the middle, need to split */
	new_range = kmalloc(sizeof(*new_range), GFP_KERNEL);
	if (!new_range) {
		ret = -ENOMEM;
		goto out;
	}

	/* Copy properties from original range */
	*new_range = *range;
	INIT_LIST_HEAD(&new_range->list);

	/* Adjust ranges */
	new_range->start = end + 1;
	range->end = start - 1;

	/* Update interval tree */
	fuse_page_it_remove(range, &cache->ranges);
	fuse_page_it_insert(range, &cache->ranges);
	fuse_page_it_insert(new_range, &cache->ranges);

out:
	return ret;
}

/**
 * fuse_dlm_unlock_range - Unlock a range of pages
 * @cache: The page cache
 * @start: Start page offset
 * @end: End page offset
 *
 * Release locks on the specified range of pages.  An inverted range is
 * rejected rather than silently removing nothing: the callers revoke
 * coverage, and a revoke that quietly keeps the grant alive would let
 * the re-validating IO paths trust a lock the server has taken away.
 * To drop every grant use fuse_dlm_cache_release_locks() (there is no
 * in-band sentinel range for it).
 *
 * Return: 0 on success, negative error code on failure
 */
int fuse_dlm_unlock_range(struct fuse_inode *inode,
			  uint64_t start, uint64_t end)
{
	struct fuse_dlm_cache *cache = &inode->dlm_locked_areas;
	struct fuse_dlm_range *range, *next;
	int ret = 0;

	if (!cache || start > end)
		return -EINVAL;

	down_write(&cache->lock);

	/* Find all ranges that overlap with [start, end] */
	range = fuse_page_it_iter_first(&cache->ranges, start, end);
	while (range) {
		/* Get next overlapping range before we potentially modify the tree */
		next = fuse_page_it_iter_next(range, start, end);

		/* Check if we need to punch a hole */
		if (start > range->start && end < range->end) {
			/* Punch a hole in the middle */
			ret = fuse_dlm_punch_hole(cache, start, end);
			if (ret)
				goto out;
			/* After punching a hole, we're done */
			break;
		} else if (start > range->start) {
			/* Adjust the end of the range */
			fuse_page_it_remove(range, &cache->ranges);
			range->end = start - 1;
			fuse_page_it_insert(range, &cache->ranges);
		} else if (end < range->end) {
			/* Adjust the start of the range */
			fuse_page_it_remove(range, &cache->ranges);
			range->start = end + 1;
			fuse_page_it_insert(range, &cache->ranges);
		} else {
			/* Complete overlap, remove the range */
			fuse_page_it_remove(range, &cache->ranges);
			kfree(range);
		}

		range = next;
	}

out:
	up_write(&cache->lock);
	return ret;
}

/**
 * fuse_dlm_range_is_locked - Check if a page range is already locked
 * @cache: The page cache
 * @start: Start page offset
 * @end: End page offset
 * @mode: Lock mode to check for (or NULL to check for any lock)
 *
 * Check if the specified range of pages is already locked.
 * The entire range must be locked for this to return true.
 *
 * Return: true if the entire range is locked, false otherwise
 */
bool fuse_dlm_range_is_locked(struct fuse_inode *inode, uint64_t start,
			      uint64_t end, enum fuse_page_lock_mode mode)
{
	struct fuse_dlm_cache *cache = &inode->dlm_locked_areas;
	struct fuse_dlm_range *range;
	int lock_mode = 0;
	uint64_t current_start = start;

	if (!cache || start > end)
		return false;

	/* Convert to lock mode if specified */
	if (mode == FUSE_PAGE_LOCK_READ)
		lock_mode = FUSE_PCACHE_LK_READ;
	else if (mode == FUSE_PAGE_LOCK_WRITE)
		lock_mode = FUSE_PCACHE_LK_WRITE;

	down_read(&cache->lock);

	/* Find the first range that overlaps with [start, end] */
	range = fuse_dlm_find_overlapping(cache, start, end);

	/* Check if the entire range is covered */
	while (range && current_start <= end) {
		/*
		 * The held lock must be at least as strong as the one
		 * requested. A WRITE lock (exclusive) satisfies a READ
		 * request, so only treat the range as uncovered when the
		 * held mode is weaker than what we ask for. This avoids
		 * re-requesting a READ lock for a range we already hold
		 * a WRITE lock on (e.g. read-after-write).
		 */
		if (lock_mode && range->mode < lock_mode) {
			/* Held lock is weaker than requested */
			up_read(&cache->lock);
			return false;
		}

		/* Check if there's a gap before this range */
		if (current_start < range->start) {
			/* Found a gap */
			up_read(&cache->lock);
			return false;
		}

		/* Covered through the end of the requested range? */
		if (range->end >= end) {
			up_read(&cache->lock);
			return true;
		}

		/* Move current_start past this range */
		current_start = range->end + 1;

		/* Get next overlapping range */
		range = fuse_page_it_iter_next(range, start, end);
	}

	/* Check if we covered the entire range */
	if (current_start <= end) {
		/* There's a gap at the end */
		up_read(&cache->lock);
		return false;
	}

	up_read(&cache->lock);
	return true;
}

/**
 * fuse_dlm_covered_end - how far a granted lock covers [@start, @end]
 * @inode: the fuse inode
 * @start: first byte to check
 * @end:   last byte to check (inclusive, must be below U64_MAX)
 * @mode:  FUSE_PAGE_LOCK_READ or FUSE_PAGE_LOCK_WRITE
 *
 * For a caller that can fill part of a range: the page cache fill paths
 * run with the folios locked and may not ask for a grant, so they fill
 * what is covered and give the rest back.
 *
 * Return: the first byte at or after @start that no granted lock of at
 * least @mode covers, i.e. @start when nothing is covered and @end + 1
 * when all of it is.
 */
uint64_t fuse_dlm_covered_end(struct fuse_inode *inode, uint64_t start,
			      uint64_t end, enum fuse_page_lock_mode mode)
{
	struct fuse_dlm_cache *cache = &inode->dlm_locked_areas;
	struct fuse_dlm_range *range;
	uint64_t covered = start;
	int lock_mode = 0;

	if (start > end)
		return start;

	if (mode == FUSE_PAGE_LOCK_READ)
		lock_mode = FUSE_PCACHE_LK_READ;
	else if (mode == FUSE_PAGE_LOCK_WRITE)
		lock_mode = FUSE_PCACHE_LK_WRITE;

	down_read(&cache->lock);
	for (range = fuse_dlm_find_overlapping(cache, start, end); range;
	     range = fuse_page_it_iter_next(range, start, end)) {
		/* A grant weaker than asked for covers nothing here. */
		if (lock_mode && range->mode < lock_mode)
			break;

		/* A gap before this range ends the covered run. */
		if (range->start > covered)
			break;

		if (range->end >= end) {
			covered = end + 1;
			break;
		}

		covered = range->end + 1;
	}
	up_read(&cache->lock);

	return covered;
}

/**
 * fuse_dlm_write_grant_exists - does the inode hold an exclusive grant anywhere
 * @fi: the fuse inode
 *
 * Unlike fuse_dlm_range_is_locked(), which asks whether one range is fully
 * covered, this asks whether any part of the file is held exclusively.  A
 * client that holds a write grant may be sitting on dirty page cache the
 * server has not seen, so its mtime and ctime run ahead of anything the
 * server can report.
 *
 * Return: true if at least one recorded range is held for write
 */
bool fuse_dlm_write_grant_exists(struct fuse_inode *fi)
{
	struct fuse_dlm_cache *cache = &fi->dlm_locked_areas;
	struct fuse_dlm_range *range;
	bool held = false;

	down_read(&cache->lock);
	for (range = fuse_dlm_find_overlapping(cache, 0, U64_MAX); range;
	     range = fuse_page_it_iter_next(range, 0, U64_MAX)) {
		if (range->mode == FUSE_PCACHE_LK_WRITE) {
			held = true;
			break;
		}
	}
	up_read(&cache->lock);

	return held;
}

/**
 * fuse_dlm_lock_is_held - check that a byte range is covered by a granted lock
 * @fi:     the fuse inode
 * @offset: byte offset into the file (need not be page-aligned)
 * @length: length of the region in bytes (need not be page-aligned)
 * @mode:   FUSE_PAGE_LOCK_READ or FUSE_PAGE_LOCK_WRITE
 *
 * Re-validation helper for fuse_get_dlm_lock() callers: checks the same
 * page-aligned range a fuse_get_dlm_lock() call with these arguments
 * requests, against the live lock tree.
 */
bool fuse_dlm_lock_is_held(struct fuse_inode *fi, loff_t offset,
			   size_t length, enum fuse_page_lock_mode mode)
{
	uint64_t end = (offset + length - 1) | (PAGE_SIZE - 1);

	/*
	 * An empty range needs no coverage.  Reporting it held keeps the
	 * re-validating IO paths from re-requesting a lock the tree can
	 * never show (the page-aligned end would invert below).
	 */
	if (!length)
		return true;

	return fuse_dlm_range_is_locked(fi, offset & PAGE_MASK, end, mode);
}

/*
 * Context for a fuse_get_dlm_lock() request, embedding struct
 * fuse_args as required by the request API.
 */
struct fuse_dlm_lock_args {
	struct fuse_args args;
	struct fuse_inode *fi;
	struct fuse_range_lock *rlock;
};

static bool fuse_mapping_clean(struct address_space *mapping)
{
	return !mapping_tagged(mapping, PAGECACHE_TAG_DIRTY) &&
	       !mapping_tagged(mapping, PAGECACHE_TAG_WRITEBACK);
}

/*
 * fuse_dlm_grant_size - take the size a write grant reply carries
 *
 * The server reads the size for an append under its sattr lock in PW mode,
 * which every other node's sattr lock conflicts with, so the size is the
 * end of file as the server has it. Where this node's own writes are not
 * all on the server yet, the end of file is the larger of that and i_size.
 *
 * - The mapping had no dirty or writeback folio when the request was sent
 *   (@sent_clean) and has none now: everything this node wrote was on the
 *   server before the server read the size, so the size is the end of
 *   file. It replaces i_size, also when that lowers it: i_size may be stale
 *   after a remote truncate that reached this node while it held no grant.
 *   The page cache past the new size holds bytes from before that truncate
 *   and is dropped.
 * - Otherwise i_size is only raised. A dirty folio means a write grant was
 *   held since it was dirtied, and a remote truncate would have revoked it
 *   with a whole-file invalidate that writes back and drops the page cache,
 *   so i_size is ahead of the server only by this node's own data.
 *
 * A clean mapping at the reply alone does not show that: a writepage WRITE
 * in flight when the request was sent can land on the server after the
 * server read the size and end before the reply, and replacing i_size then
 * would place the append over that data. A store fault that checked its
 * range lock before the append took its own can still dirty a folio after
 * the request is sent, but a store writes inside the file, so its
 * writeback does not move the server's size.
 *
 * Called by the requester after the reply, with the append's range lock
 * over the whole file READY and the inode lock held exclusive. Nothing can
 * have moved the size since the server read it: the server holds the sattr
 * PW lock until its reply returns, and the reply has moved the range lock
 * to READY by then (fuse_get_dlm_lock_complete()), so another node's
 * truncate or append, which has to revoke that lock first, waits for the
 * range lock. Local writers and truncates need the inode lock, readers and
 * mmap faults the range lock.
 *
 * On an append lock connection redfsd reads the size for every write grant,
 * ordinary ones included, after the byte-range lock and under its sattr
 * lock in CW mode; redfs_dlm_reply_size() and the append lock capability
 * arrived together, so a server that negotiates append_lock always fills it.
 * A remote truncate takes the sattr lock in EX, so it revokes every write
 * grant first and the size read for a new grant is after the truncate.
 * Other nodes holding CW may have extended the file without writing it
 * back, so for an ordinary write the size is a lower bound, but only this
 * node's own writes and theirs above it can be past it. An ordinary write
 * (@append_snap NULL) only raises i_size with it: it holds the inode lock
 * shared and its range lock over its own bytes only, so another local
 * writer may have claimed an extension, or be copying below a stale
 * i_size, with the mapping still clean. Lowering i_size and truncating the
 * page cache would drop that writer's data. A smaller size is a remote
 * truncate only if it is below the size floor sampled when the request was
 * sent (@sent, fuse_size_floor_check()); fuse_apply_size_shrink() then
 * lowers i_size under the exclusive inode lock. An append (@append) holds
 * its inode lock exclusive, so it replaces i_size in place.
 */
static void fuse_dlm_grant_size(struct inode *inode, u64 size,
				bool sent_clean, bool append,
				const struct fuse_size_floor *sent)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_conn *fc = get_fuse_conn(inode);
	bool replace, lowered;
	loff_t old;

	spin_lock(&fi->lock);
	old = i_size_read(inode);
	/*
	 * Only an append replaces i_size: it holds the inode lock exclusive,
	 * so no other local writer can have claimed an extension or dirtied a
	 * page that the server's size does not cover yet.  An ordinary write
	 * holds it shared, and another writer's claim or copy can be in
	 * flight while the mapping still looks clean, so its reply only
	 * raises i_size; a smaller size that may be a remote truncate is
	 * noted and applied by fuse_apply_size_shrink().
	 */
	replace = append && sent_clean &&
		  fuse_mapping_clean(inode->i_mapping);
	if (replace ? (loff_t)size != old : (loff_t)size > old) {
		i_size_write(inode, size);
		fi->attr_version = atomic64_inc_return(&fc->attr_version);
	}
	/*
	 * An append's grant is exact (the server holds sattr PW until the
	 * reply), and replace has made it i_size: that settles any shrink.
	 */
	if (replace) {
		fuse_size_floor_set(fi, size);
	} else {
		fuse_size_floor_check(inode, size, sent, true);
		if (sent->epoch == fi->size_floor_epoch)
			fuse_size_floor_raise(fi, size);
	}
	lowered = replace && (loff_t)size < old;
	spin_unlock(&fi->lock);

	if (lowered)
		truncate_pagecache(inode, size);
	trace_fuse_grant_size(inode, size, old, i_size_read(inode), replace);
}

/*
 * fuse_get_dlm_lock_complete - move the caller's range lock to READY
 *
 * Called from fuse_request_end() on the thread processing the reply,
 * before it wakes the thread blocked in fuse_get_dlm_lock() or moves on
 * to the next message (e.g. an invalidate notification for the same
 * inode). This is what keeps the range invisible to invalidation for no
 * longer than necessary: were this instead left to run on the (possibly
 * not-yet-scheduled) requester thread after waking, an invalidate queued
 * right behind this reply could be processed first and race ahead of a
 * grant that, logically, already arrived first.
 *
 * Uses fuse_range_lock_mark_ready() rather than _mark_locked() because
 * this runs on the (shared) thread processing replies/notifications for
 * the connection: _mark_locked() can block on a conflicting overlapping
 * range (e.g. an invalidate that is itself queued behind messages this
 * thread has yet to process), which would stall that thread. READY is
 * just as visible to invalidation's fuse_range_lock_acquire_locked() as
 * LOCKED, so this does not widen the race window above; the requester
 * thread promotes the range the rest of the way to LOCKED, blocking
 * there instead if still necessary, right before it touches the page
 * cache.
 *
 * fuse_get_dlm_lock() checks the reply and applies an append's size after
 * being woken. Other replies on an append lock connection carry the size
 * too; it is not used.
 */
static void fuse_get_dlm_lock_complete(struct fuse_mount *fm,
				       struct fuse_args *args, int error)
{
	struct fuse_dlm_lock_args *dargs =
		container_of(args, struct fuse_dlm_lock_args, args);
	struct fuse_conn *fc = get_fuse_conn(&dargs->fi->inode);

	if (!dargs->rlock)
		return;

	/*
	 * error is 0 (a grant) or -ENOSYS (the server has no DLM, so the
	 * range is treated as covered) here: either way fuse_get_dlm_lock()
	 * goes on to consider the range usable. Any other error fails the
	 * IO instead, and the caller releases the still-INIT rlock directly
	 * without ever touching the page cache under it, so leave it alone.
	 * A quota_lease or append_lock connection always has a DLM:
	 * fuse_get_dlm_lock() fails its -ENOSYS with -EIO, so that one is
	 * left alone as well.
	 */
	if (error && error != -ENOSYS)
		return;
	if (error && (fc->quota_lease || fc->append_lock))
		return;

	fuse_range_lock_mark_ready(dargs->fi, dargs->rlock);
}

/**
 * fuse_get_dlm_lock - request a dlm lock from the fuse server
 * @file:   the file being accessed
 * @offset: byte offset into the file (need not be page-aligned)
 * @length: length of the region in bytes (need not be page-aligned)
 * @mode:   FUSE_PAGE_LOCK_READ or FUSE_PAGE_LOCK_WRITE
 * @rlock:  optional IO range lock reserved by the caller in INIT state;
 *	moved to READY as part of processing a reply that leaves the range
 *	covered, before this function's caller is even woken up, or
 *	directly to LOCKED when the range is already covered without a
 *	round trip, see fuse_get_dlm_lock_complete() and the declaration
 *	in fuse_dlm_cache.h. In the later case, the grant is re-validated
 *  one LOCKED (fencing further revokes) before being trusted; if a
 *  concurrent invalidate is found to have revoked it, @rlock is put
 *  back in INIT and a fresh grant is requested below instead.
 * @admit:  FUSE_QLEASE_ADMIT_WRITE at the grant check of a buffered write
 *	in fuse_cache_write_iter(), FUSE_QLEASE_ADMIT_STORE at that of a store
 *	fault in fuse_filemap_fault(). Every other caller takes a grant only
 *	and passes FUSE_QLEASE_ADMIT_NONE: grant-ahead, a load fault and
 *	reads. On a quota_lease connection its write lock request carries
 *	FUSE_DLM_LOCK_NO_ADMIT,
 *	so redfsd skips the owner lookup and the voucher fetch and answers
 *	an empty lease part. Whatever lease part comes back is still
 *	applied, but its result is ignored (fuse_qlease_apply() returns 0
 *	for a part without a lease that was not wanted).
 *	fuse_write_run_advance() requests nothing.
 * @flags:  0, or FUSE_DLM_LOCK_APPEND for an append on a FUSE_APPEND_LOCK
 *	connection, with @mode FUSE_PAGE_LOCK_WRITE, @admit set and the inode
 *	lock held exclusive: @offset is ignored, the grant asked for runs from
 *	the page of i_size to LLONG_MAX (OFF_MAX), the grant must reach from
 *	the page of the reply's size to OFF_MAX, and that size sets i_size
 *	(fuse_dlm_grant_size()). The append then lands at i_size.
 *
 * With @admit, a WRITE request on a quota enabled session checks the
 * inode's quota lease at the grant check, with @rlock LOCKED (D10). An
 * overwrite, which is a write that ends at or below i_size or a store, is
 * decided by the TSD half of the lease alone. An extending write needs the
 * TSD and the UG half (RED-60216 D1):
 *
 * - valid: nothing for quota; a cached grant returns at once, a missing
 *   one sends the lock upcall, whose reply can extend the lease;
 * - rejected within its hold time: -EDQUOT;
 * - expired, or rejected past its hold time: renew it first, single-flight
 *   per lease (fuse_qlease_renew(): flush, FUSE_QUOTA_ADMIT with
 *   FUSE_QADMIT_RENEW), or wait for the renewal in flight;
 * - no lease, or the owner changed: on a cached grant a first-admission
 *   FUSE_QUOTA_ADMIT (fuse_qlease_first_admit()), on a miss the lock
 *   upcall, whose reply carries the lease.
 *
 * Every request, the lock upcall and an admit alike, is sent with @rlock
 * moved back to INIT, invisible to invalidation, and the inode lock of a
 * writer still held. After an admit, and after a lock reply that was the
 * write's first admission, @rlock is marked LOCKED again and the grant and
 * the lease are checked again: a revoke may have dropped the grant
 * meanwhile, and the lease linked may be expired or rejected. A first
 * admission that went through, or a second renewal, admits the write even if
 * the lease has expired or is missing at the next check (a reserved QUOTA_OFF
 * reply, a TTL that lapsed since, a reply that changed neither half), but a
 * half that decides the write and is rejected fails it. After the first
 * renewal such a lease is renewed once more. So each call sends at most one
 * first admission and two renewals of its own; waiting for another task's
 * renewal does not count.
 * redfsd retries a lease request itself and never answers -EAGAIN: a first
 * admission, a renewal or a lock reply's lease part answered -EAGAIN fails
 * with -EIO. One interrupted by a signal (-EINTR), and a lease lock upcall
 * failed with -EINTR, fail with -ERESTARTSYS while the signal is pending
 * and with -EIO otherwise. A buffered write then restarts the syscall, and
 * a store fault that may retry returns VM_FAULT_RETRY without a SIGBUS
 * mark; a store fault that cannot retry fails with SIGBUS (vmf_error()),
 * which a GUP caller sees as -EFAULT.
 *
 * On a quota_lease connection a -ENOSYS reply to the lock upcall fails with
 * -EIO and leaves fc->dlm set: redfsd offered leases, so it has a DLM, and
 * clearing fc->dlm would turn admission off for the session.
 * A grant that could not be recorded is trusted only until @rlock goes
 * back to INIT for an admit or a renewal; after that a fresh grant is
 * requested.
 *
 * Return: 0 when the range is covered by a recorded grant on return,
 * FUSE_DLM_GRANT_UNRECORDED when the server granted the lock but
 * recording it failed (covered cluster-wide, invisible to
 * fuse_dlm_lock_is_held()), a negative error code otherwise.  Callers
 * re-validating the grant must not re-request on a nonzero return or
 * they would spin. With @admit, -EDQUOT or another admission error can
 * come back with the grant recorded; @rlock is then INIT, READY or LOCKED.
 */
int fuse_get_dlm_lock(struct file *file, loff_t offset,
		      size_t length, enum fuse_page_lock_mode mode,
		      struct fuse_range_lock *rlock,
		      enum fuse_qlease_admit admit, u32 flags)
{
	struct fuse_file *ff = file->private_data;
	struct inode *inode = file_inode(file);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_mount *fm = ff->fm;

	struct fuse_dlm_lock_args dargs;
	struct fuse_args *args = &dargs.args;
	struct fuse_dlm_lock_in inarg;
	struct fuse_dlm_lock_lease_out outarg;
	bool lease = fc->quota_lease && mode == FUSE_PAGE_LOCK_WRITE;
	/* a QUOTA OFF session checks no lease */
	bool check = admit && lease && !fuse_qlease_quota_off(fc);
	bool admitted = false;	/* a lease request of this call went through */
	bool renewed = false;	/* a renewal of this call went through */
	bool unrecorded = false;
	/* sent since the last check, for trace_fuse_qlease_recheck() */
	enum fuse_qlease_sent sent = FUSE_QLEASE_SENT_NONE;
	int sent_err = 0;
	ktime_t init_at = 0;
	int err;
	bool append = flags & FUSE_DLM_LOCK_APPEND;
	/* samples taken when a write is sent, see fuse_dlm_grant_size() */
	bool sent_clean = false;
	struct fuse_size_floor sent_floor = {};
	bool write_size = mode == FUSE_PAGE_LOCK_WRITE && fc->append_lock &&
			  !(flags & FUSE_DLM_LOCK_APPEND);

	/* An empty range needs no lock. */
	if (!length)
		return 0;

	for (;;) {
		struct fuse_qlease *l = NULL;
		bool wanted = false;
		bool held;
		int state = 0;

		/* an append needs the whole tail from the page of i_size */
		if (append) {
			offset = i_size_read(inode) & PAGE_MASK;
			length = (size_t)(LLONG_MAX - offset) + 1;
		}

		/*
		 * note that this can be run from different processes
		 * at the same time. It is intentionally not protected
		 * since a DLM implementation in the FUSE server should take
		 * care of any races in lock requests.
		 * The early exit uses the same helper the callers re-validate
		 * with, so this check and a later fuse_dlm_lock_is_held() can
		 * never disagree about what counts as covered.
		 *
		 * rlock is still INIT here, invisible to invalidation (or
		 * READY, after a lock reply). Move it to LOCKED, which blocks
		 * until any invalidate that is concurrently draining an
		 * overlapping range (one that got past its own conflict check
		 * while we were INIT) has fully revoked the grant and
		 * released, then re-check: only once LOCKED, which fences any
		 * further revoke, can is_held() be trusted. If the grant was
		 * revoked, undo back to INIT (never blocks) and fall through
		 * to request a fresh grant below.
		 */
		if (rlock) {
			err = fuse_range_lock_mark_locked(fi, rlock);
			if (err)
				return err;
		}
		/* An unrecorded grant is covered, though is_held() misses it */
		held = unrecorded ||
		       fuse_dlm_lock_is_held(fi, offset, length, mode);
		if (sent && trace_fuse_qlease_recheck_enabled())
			trace_fuse_qlease_recheck(inode, sent, sent_err,
						   ktime_us_delta(ktime_get(),
								  init_at),
						   held);
		sent = FUSE_QLEASE_SENT_NONE;

		if (check) {
			/*
			 * An overwrite needs the TSD half of the lease only.
			 * Classified on every pass: a grant of this call may
			 * have moved i_size. A store never raises i_size, and
			 * its batch may span it.
			 */
			bool overwrite = admit == FUSE_QLEASE_ADMIT_STORE ||
				(!append && offset + (loff_t)length <=
						i_size_read(inode));

			state = fuse_qlease_check(inode, overwrite,
						   admitted ? NULL : &l);
			if (state < 0)
				return state;	/* -EDQUOT, the hold applies */
			/* No further lease request of our own, see above */
			if (admitted)
				state = 0;
			wanted = state == FUSE_QLEASE_NONE;
		}

		/*
		 * Renew an expired lease before the grant is handled, so a
		 * renewal never rides on the lock upcall; a cached grant with
		 * no lease takes its first admission from a dedicated admit.
		 * Both with rlock in INIT, like the lock upcall below.
		 */
		if (state == FUSE_QLEASE_RENEW || (wanted && held)) {
			if (rlock)
				fuse_range_lock_mark_init(fi, rlock);
			/*
			 * A revoke can complete while rlock is INIT, and an
			 * unrecorded grant leaves it nothing to drop: trust
			 * only what is_held() shows after this, so the next
			 * pass asks for a fresh grant.
			 */
			unrecorded = false;
			if (trace_fuse_qlease_recheck_enabled())
				init_at = ktime_get();
			if (state == FUSE_QLEASE_RENEW) {
				err = fuse_qlease_renew(l, inode, false);
				fuse_qlease_put(l);
				sent = err == FUSE_QLEASE_WAITED ?
				       FUSE_QLEASE_SENT_WAIT :
				       FUSE_QLEASE_SENT_RENEW;
				if (err == FUSE_QLEASE_WAITED)
					err = FUSE_QLEASE_RESTART;
			} else {
				err = fuse_qlease_first_admit(inode);
				sent = FUSE_QLEASE_SENT_ADMIT;
			}
			sent_err = err;
			/*
			 * A reply can change neither half, and one that was
			 * expired stays so: after the first renewal check
			 * again, and renew once more if it still is.
			 */
			if (!err && state == FUSE_QLEASE_RENEW && !renewed)
				renewed = true;
			else if (!err)
				admitted = true;
			else if (err != FUSE_QLEASE_RESTART)
				return err;
			/* same errno as the killable wait in renew */
			else if (fatal_signal_pending(current))
				return -ERESTARTSYS;
			cond_resched();
			continue;
		}

		if (held) {	/* we already have this area locked */
			return unrecorded ? FUSE_DLM_GRANT_UNRECORDED : 0;
		}
		if (rlock)
			fuse_range_lock_mark_init(fi, rlock);
		if (wanted && trace_fuse_qlease_recheck_enabled())
			init_at = ktime_get();

		/* The server counts a read lock request as a read itself */
		if (mode == FUSE_PAGE_LOCK_READ)
			fuse_cached_read_clear(inode);

		memset(&dargs, 0, sizeof(dargs));
		dargs.fi = fi;
		dargs.rlock = rlock;
		memset(&inarg, 0, sizeof(inarg));
		memset(&outarg, 0, sizeof(outarg));
		inarg.fh = ff->fh;

		/*
		 * note that the offset and length don't have to be page
		 * aligned here but since we only get here on writeback
		 * caching we will send out page aligned requests
		 */
		inarg.start = offset & PAGE_MASK;
		inarg.end = (offset + length - 1) | (PAGE_SIZE - 1);
		inarg.type = (mode == FUSE_PAGE_LOCK_WRITE) ?
			FUSE_DLM_LOCK_WRITE : FUSE_DLM_LOCK_READ;
		/* A lease write request that admits nothing: no voucher */
		inarg.flags = (lease && !admit) ? FUSE_DLM_LOCK_NO_ADMIT : 0;
		if (append) {
			/* the server ignores start, grants to OFF_MAX */
			inarg.end = LLONG_MAX;
			inarg.flags |= FUSE_DLM_LOCK_APPEND;
		}

		args->opcode = FUSE_DLM_WB_LOCK;
		args->nodeid = get_node_id(inode);
		args->in_numargs = 1;
		args->in_args[0].size = sizeof(inarg);
		args->in_args[0].value = &inarg;
		args->out_numargs = 1;
		/* Only a quota_lease write request gets the lease part back */
		args->out_args[0].size = lease ? sizeof(outarg) :
						 sizeof(outarg.lock);
		args->out_args[0].value = &outarg;
		args->complete = fuse_get_dlm_lock_complete;
		/*
		 * For an append, with @rlock INIT over the whole file and the
		 * inode lock held exclusive, nothing on this node dirties a
		 * folio from here on but a store fault already past its range
		 * lock check, and the size its grant carries replaces i_size.
		 * An ordinary write holds less: its range lock covers the
		 * written bytes only and the inode lock is shared, so other
		 * local writes go on, and its size only raises i_size.  Both
		 * sample the size floor, to tell a remote truncate from a
		 * size that trails the writes.  See fuse_dlm_grant_size().
		 */
		if (append || write_size) {
			fuse_size_floor_sample(fi, &sent_floor);
			sent_clean = fuse_mapping_clean(inode->i_mapping);
		}
		/*
		 * A write lock request revokes the sattr lock a size fetch or
		 * a stat() left us; see fuse_reverse_inval_inode().  Raised
		 * for the request alone, not for the lease requests and the
		 * range lock waits of this call.
		 */
		if (mode == FUSE_PAGE_LOCK_WRITE)
			atomic_inc(&fi->write_self_lock);
		err = fuse_simple_request(fm, args);
		if (mode == FUSE_PAGE_LOCK_WRITE)
			atomic_dec(&fi->write_self_lock);
		if (err == -ENOSYS && (fc->quota_lease || fc->append_lock)) {
			/*
			 * redfsd offered quota leases, so it has a DLM: a
			 * broken reply. Clearing fc->dlm would turn admission
			 * off for the session while redfsd keeps charging
			 * writeback to the system quota. An append lock
			 * connection likewise has a DLM.
			 */
			return -EIO;
		}
		if (err == -ENOSYS) {
			/* fuse server does not support dlm, save the info */
			fc->dlm = 0;
			return err;
		}
		/*
		 * redfsd answers a lease lock request interrupted while it
		 * retried with -EINTR, after releasing its locks: map it as
		 * fuse_qlease_reply_error() maps a lease part's -EINTR.
		 */
		if (err == -EINTR && lease)
			return signal_pending(current) ? -ERESTARTSYS : -EIO;

		if (err)
			return err;

		fuse_dlm_attr_timeout(fi);

		/*
		 * A grant must cover what is written. The server places an
		 * append itself and returns the end of file as the size, so
		 * the append lands at or above that size: at it with a clean
		 * mapping, at max(i_size, size) otherwise. Its grant must
		 * reach from the page holding the size to OFF_MAX. It need not
		 * cover the request, which starts at the page of the local
		 * i_size and lies below the server's end of file once another
		 * node has appended. Check that before the reply's size is
		 * applied, so a broken reply neither moves i_size nor lets
		 * the copy run outside the grant.
		 */
		if (append ? (outarg.lock.start >
				      (outarg.lock.size & PAGE_MASK) ||
			      outarg.lock.end < LLONG_MAX) :
			     (inarg.start < outarg.lock.start ||
			      inarg.end > outarg.lock.end)) {
			/* fuse server is seriously broken */
			pr_warn("fuse: dlm lock request for %llu:%llu returned %llu:%llu bytes\n",
				inarg.start, inarg.end, outarg.lock.start,
				outarg.lock.end);
			fuse_abort_conn(fc);
			return -EIO;
		}

		if (append || write_size)
			fuse_dlm_grant_size(inode, outarg.lock.size, sent_clean,
					    append, &sent_floor);

		/*
		 * The server granted the lock; record it so
		 * fuse_dlm_lock_is_held() sees it.
		 *
		 * A failure to record (small-allocation -ENOMEM) does not
		 * undo the grant: coverage exists cluster-wide, only the
		 * local bookkeeping is missing.  Report that as
		 * FUSE_DLM_GRANT_UNRECORDED so callers neither fail an IO
		 * that is actually covered nor keep re-requesting a grant
		 * that will not become visible.  (rlock, if any, was already
		 * moved to READY by fuse_get_dlm_lock_complete() while
		 * processing the reply.)
		 */
		if (fuse_dlm_lock_range(fi, outarg.lock.start,
					 outarg.lock.end, mode))
			unrecorded = true;
		/*
		 * The lease part is applied after the grant is recorded, so a
		 * -EDQUOT or FUSE_QLEASE_RESTART result still leaves the
		 * grant cached for the check that follows. A first admission
		 * that linked the inode is checked again, like an admit: the
		 * lease it names may be expired or being renewed (RESTART),
		 * and a revoke may have dropped the grant since the reply.
		 */
		if (lease) {
			int qerr = fuse_qlease_apply(inode, &outarg.lease,
						      wanted);

			if (wanted) {
				sent = FUSE_QLEASE_SENT_LOCK;
				sent_err = qerr;
			}
			if (check && qerr == FUSE_QLEASE_RESTART) {
				/* a lease linked: the next pass renews it */
				if (fatal_signal_pending(current))
					return -ERESTARTSYS;
				cond_resched();
				continue;
			}
			if (check && qerr)
				return qerr;
			if (wanted) {
				admitted = true;
				continue;
			}
		}
		return unrecorded ? FUSE_DLM_GRANT_UNRECORDED : 0;
	}
}

/*
 * FUSE local IO range locks.
 *
 * Not the grant record above: this interval tree holds the byte ranges local
 * IO is working on, serialising overlapping cached reads and writes against
 * each other and against invalidation.  See the range lock section of
 * fuse_dlm_cache.h.
 */
static inline uint64_t fuse_range_lock_start(struct fuse_range_lock *lock)
{
	return lock->start;
}

static inline uint64_t fuse_range_lock_last(struct fuse_range_lock *lock)
{
	return lock->end;
}

INTERVAL_TREE_DEFINE(struct fuse_range_lock, rb, uint64_t, __subtree_end,
		     fuse_range_lock_start, fuse_range_lock_last, static,
		   fuse_range_it);

/**
 * fuse_range_lock_tree_init - Initialize the range lock manager
 * @inode: The fuse inode whose range lock tree to initialize
 */
void fuse_range_lock_tree_init(struct fuse_inode *inode)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;

	spin_lock_init(&tree->lock);
	tree->root = RB_ROOT_CACHED;
	init_waitqueue_head(&tree->waitq);
}

/**
 * fuse_range_conflicts - Test @lock's range against currently held ranges
 * @tree: The range lock tree
 * @lock: The range lock being tested (not yet inserted, or already held)
 * @locked_only: If true, ignore existing ranges still in INIT state
 *
 * A conflict occurs whenever an overlapping range exists (other than
 * @lock itself) and either @lock or that range is a WRITE lock (READ
 * ranges may overlap each other freely). When @locked_only is set, a
 * range still in INIT state (reserved, not yet touching the page cache)
 * is not considered, but a range already in READY or LOCKED state is,
 * see fuse_range_lock_acquire_locked().
 *
 * A range held by @lock's own task never conflicts: the only way that
 * happens is the task faulting in its own user buffer mid-IO, where
 * fuse_filemap_fault() takes a range lock on the faulting page while
 * the read/write path already holds one covering it.  Waiting here
 * would then deadlock on ourselves, and skipping is safe: the outer
 * hold already gives invalidation an overlapping range to conflict
 * with for as long as both are held.
 *
 * Caller holds @tree->lock.
 *
 * Return: true if @lock's range conflicts with an existing held range.
 */
static bool fuse_range_conflicts(struct fuse_range_lock_tree *tree,
				 struct fuse_range_lock *lock,
				bool locked_only)
{
	struct fuse_range_lock *cur;

	cur = fuse_range_it_iter_first(&tree->root, lock->start, lock->end);
	while (cur) {
		if (cur != lock && cur->owner != lock->owner &&
		    (!locked_only || cur->state != FUSE_RANGE_LOCK_INIT) &&
		    (lock->mode == FUSE_RANGE_LOCK_WRITE ||
		     cur->mode == FUSE_RANGE_LOCK_WRITE))
			return true;
		cur = fuse_range_it_iter_next(cur, lock->start, lock->end);
	}

	return false;
}

/**
 * fuse_range_try_lock_init - Try to insert @lock into @tree in INIT state
 * @tree: The range lock tree
 * @lock: The range lock to try to acquire
 *
 * Conflict tested against every existing range regardless of state, same
 * as a plain exclusive acquire. This is what keeps two local IOs on an
 * overlapping range serialized against each other even while both are
 * still reserving (INIT), not yet touching the page cache.
 *
 * Return: true if @lock was inserted, false if the caller must wait.
 */
static bool fuse_range_try_lock_init(struct fuse_range_lock_tree *tree,
				     struct fuse_range_lock *lock)
{
	bool conflict;

	spin_lock(&tree->lock);

	conflict = fuse_range_conflicts(tree, lock, false);
	if (!conflict) {
		lock->state = FUSE_RANGE_LOCK_INIT;
		lock->overtaken = false;
		fuse_range_it_insert(lock, &tree->root);
	}

	spin_unlock(&tree->lock);

	return !conflict;
}

/**
 * fuse_range_try_lock_locked - Try to insert @lock into @tree in LOCKED state
 * @tree: The range lock tree
 * @lock: The range lock to try to acquire
 *
 * Conflict tested only against existing READY or LOCKED ranges: an
 * overlapping range still in INIT state is ignored, so this never waits
 * behind a read/write that has only reserved a range and not yet started
 * touching the page cache.
 *
 * Return: true if @lock was inserted, false if the caller must wait.
 */
static bool fuse_range_try_lock_locked(struct fuse_range_lock_tree *tree,
				       struct fuse_range_lock *lock)
{
	bool conflict;

	spin_lock(&tree->lock);

	conflict = fuse_range_conflicts(tree, lock, true);
	if (!conflict) {
		struct fuse_range_lock *cur;

		/* An INIT range does not hold this one off: tell its holder */
		for (cur = fuse_range_it_iter_first(&tree->root, lock->start,
						    lock->end); cur;
		     cur = fuse_range_it_iter_next(cur, lock->start, lock->end))
			if (cur->state == FUSE_RANGE_LOCK_INIT)
				cur->overtaken = true;

		lock->state = FUSE_RANGE_LOCK_LOCKED;
		lock->overtaken = false;
		fuse_range_it_insert(lock, &tree->root);
	}

	spin_unlock(&tree->lock);

	return !conflict;
}

/**
 * fuse_range_try_mark_locked - Try to move an already-held @lock to LOCKED
 * @tree: The range lock tree
 * @lock: The (already inserted) range lock to move to LOCKED state
 *
 * Return: true if @lock is now LOCKED, false if the caller must wait for
 * a conflicting READY or LOCKED range to be released.
 */
static bool fuse_range_try_mark_locked(struct fuse_range_lock_tree *tree,
				       struct fuse_range_lock *lock)
{
	bool conflict;

	spin_lock(&tree->lock);

	conflict = fuse_range_conflicts(tree, lock, true);
	if (!conflict)
		lock->state = FUSE_RANGE_LOCK_LOCKED;

	spin_unlock(&tree->lock);

	return !conflict;
}

/**
 * fuse_range_lock_acquire_init - Reserve a byte range lock in INIT state
 * @inode: The fuse inode
 * @lock: Caller-allocated storage for the lock (e.g. on the stack)
 * @start: Start byte offset (inclusive)
 * @end: End byte offset (inclusive)
 * @mode: FUSE_RANGE_LOCK_READ or FUSE_RANGE_LOCK_WRITE
 *
 * Blocks until [start, end] can be reserved in the requested mode
 * without conflicting with any other currently held, overlapping range.
 * The range is rounded out to whole pages; see fuse_dlm_cache.h.
 *
 * Killable, so a wait that has gone wrong (a lost conflicting holder)
 * leaves a D-state task SIGKILL can still reach rather than one only a
 * reboot clears.
 *
 * Return: 0 with the range reserved, or -ERESTARTSYS if a fatal signal
 * arrived first. The lock was never inserted then and must not be
 * passed to fuse_range_lock_release().
 */
int fuse_range_lock_acquire_init(struct fuse_inode *inode,
				 struct fuse_range_lock *lock,
				 uint64_t start, uint64_t end,
				 enum fuse_range_lock_mode mode)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;

	lock->start = round_down(start, PAGE_SIZE);
	lock->end = end | (PAGE_SIZE - 1);
	lock->mode = mode;
	lock->owner = current;

	return wait_event_killable(tree->waitq,
				   fuse_range_try_lock_init(tree, lock));
}

/**
 * fuse_range_lock_try_acquire_init - Try to reserve a byte range lock in
 * INIT state without blocking
 * @inode: The fuse inode
 * @lock: Caller-allocated storage for the lock (e.g. on the stack)
 * @start: Start byte offset (inclusive)
 * @end: End byte offset (inclusive)
 * @mode: FUSE_RANGE_LOCK_READ or FUSE_RANGE_LOCK_WRITE
 *
 * Same semantics as fuse_range_lock_acquire_init() but never waits, for
 * callers that must not block, e.g. the fault path under mmap_lock.
 *
 * Return: true with the range reserved, false if a conflicting range is
 * currently held. The lock was not inserted then and must not be
 * passed to fuse_range_lock_release().
 */
bool fuse_range_lock_try_acquire_init(struct fuse_inode *inode,
				      struct fuse_range_lock *lock,
				      uint64_t start, uint64_t end,
				      enum fuse_range_lock_mode mode)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;

	lock->start = round_down(start, PAGE_SIZE);
	lock->end = end | (PAGE_SIZE - 1);
	lock->mode = mode;
	lock->owner = current;

	return fuse_range_try_lock_init(tree, lock);
}

/**
 * fuse_range_lock_mark_ready - Move a reserved range lock to READY state
 * @inode: The fuse inode
 * @lock: The range lock previously passed to fuse_range_lock_acquire_init()
 *
 * Never blocks: moving @lock from INIT to READY only ever adds a new
 * conflict for another caller (e.g. an invalidation that has not reached
 * this range yet), it never resolves an existing one, so there is
 * nothing for this call to wait for and no waiter to wake.
 */
void fuse_range_lock_mark_ready(struct fuse_inode *inode,
				struct fuse_range_lock *lock)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;

	spin_lock(&tree->lock);
	lock->state = FUSE_RANGE_LOCK_READY;
	spin_unlock(&tree->lock);
}

/**
 * fuse_range_lock_mark_locked - Move a reserved range lock to LOCKED state
 * @inode: The fuse inode
 * @lock: The range lock previously passed to fuse_range_lock_acquire_init(),
 *	whether still in INIT state or already moved to READY by
 *	fuse_range_lock_mark_ready()
 *
 * Blocks until no other currently held, overlapping READY or LOCKED range
 * conflicts with @lock.
 *
 * Killable, like fuse_range_lock_acquire_init().
 *
 * Return: 0 once LOCKED, or -ERESTARTSYS if a fatal signal arrived
 * first. @lock then keeps its previous state (INIT or READY) and is
 * still held, so the caller must still release it.
 */
int fuse_range_lock_mark_locked(struct fuse_inode *inode,
				struct fuse_range_lock *lock)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;

	return wait_event_killable(tree->waitq,
				   fuse_range_try_mark_locked(tree, lock));
}

/**
 * fuse_range_lock_try_mark_locked - Try to move an already-held range
 * lock to LOCKED state without blocking
 * @inode: The fuse inode
 * @lock: The range lock previously reserved in INIT (or moved to READY)
 *
 * Same semantics as fuse_range_lock_mark_locked() but never waits.
 *
 * Return: true if @lock is now LOCKED, false if a conflicting READY or
 * LOCKED range is held. @lock then keeps its previous state and is
 * still held, so the caller must still release it.
 */
bool fuse_range_lock_try_mark_locked(struct fuse_inode *inode,
				     struct fuse_range_lock *lock)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;

	return fuse_range_try_mark_locked(tree, lock);
}

/**
 * fuse_range_lock_mark_init - Move a READY or LOCKED range lock back to
 * INIT state
 * @inode: The fuse inode
 * @lock: The range lock previously moved to READY or LOCKED state
 *
 * Never blocks. Wakes waiters, since an invalidation may be waiting on
 * @lock's (until now READY or LOCKED) range and can now proceed around it.
 */
void fuse_range_lock_mark_init(struct fuse_inode *inode,
			       struct fuse_range_lock *lock)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;

	spin_lock(&tree->lock);
	lock->state = FUSE_RANGE_LOCK_INIT;
	spin_unlock(&tree->lock);

	wake_up_all(&tree->waitq);
}

/**
 * fuse_range_lock_mark_init_watch - Move a range lock back to INIT state and
 * watch for an invalidation that overtakes it
 * @inode: The redfs inode
 * @lock: The range lock, in any state
 *
 * Never blocks.  A holder of an overlapping READY or LOCKED range may have
 * been let in while @lock was in INIT state before, and may finish after this
 * call without passing fuse_range_try_lock_locked() again, so it counts as
 * having overtaken @lock.
 */
void fuse_range_lock_mark_init_watch(struct fuse_inode *inode,
				     struct fuse_range_lock *lock)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;

	spin_lock(&tree->lock);
	lock->state = FUSE_RANGE_LOCK_INIT;
	lock->overtaken = fuse_range_conflicts(tree, lock, true);
	spin_unlock(&tree->lock);

	wake_up_all(&tree->waitq);
}

/**
 * fuse_range_lock_overtaken - Whether an invalidation or truncate of an
 * overlapping range ran since fuse_range_lock_mark_init_watch()
 * @inode: The redfs inode
 * @lock: The range lock, LOCKED again
 */
bool fuse_range_lock_overtaken(struct fuse_inode *inode,
			       struct fuse_range_lock *lock)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;
	bool overtaken;

	spin_lock(&tree->lock);
	overtaken = lock->overtaken;
	spin_unlock(&tree->lock);

	return overtaken;
}

/**
 * fuse_range_lock_acquire_locked - Acquire a byte range lock in LOCKED state
 * @inode: The fuse inode
 * @lock: Caller-allocated storage for the lock (e.g. on the stack)
 * @start: Start byte offset (inclusive)
 * @end: End byte offset (inclusive)
 * @mode: FUSE_RANGE_LOCK_READ or FUSE_RANGE_LOCK_WRITE
 *
 * Blocks until [start, end] can be locked in the requested mode without
 * conflicting with any other currently held READY or LOCKED, overlapping
 * range.  An overlapping range still in INIT state does not block this.
 * The range is rounded out to whole pages; see fuse_dlm_cache.h.
 */
void fuse_range_lock_acquire_locked(struct fuse_inode *inode,
				    struct fuse_range_lock *lock,
				   uint64_t start, uint64_t end,
				   enum fuse_range_lock_mode mode)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;

	lock->start = round_down(start, PAGE_SIZE);
	lock->end = end | (PAGE_SIZE - 1);
	lock->mode = mode;
	lock->owner = current;

	wait_event(tree->waitq, fuse_range_try_lock_locked(tree, lock));
}

/**
 * fuse_range_lock_release - Release a previously acquired range lock
 * @inode: The fuse inode
 * @lock: The range lock previously passed to
 *	fuse_range_lock_acquire_init() or fuse_range_lock_acquire_locked()
 */
void fuse_range_lock_release(struct fuse_inode *inode,
			     struct fuse_range_lock *lock)
{
	struct fuse_range_lock_tree *tree = &inode->io_range_lock;

	spin_lock(&tree->lock);
	fuse_range_it_remove(lock, &tree->root);
	spin_unlock(&tree->lock);

	/* Wake everyone; conflicting waiters will simply re-check and sleep. */
	wake_up_all(&tree->waitq);
}
