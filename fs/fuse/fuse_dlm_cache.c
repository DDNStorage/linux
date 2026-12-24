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

/*
 * Bound on re-requesting a grant whose recording lost against a
 * concurrent revoke; see fuse_get_dlm_lock().
 */
#define FUSE_DLM_RECORD_TRIES 3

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
	cache->revoke_gen = 0;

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
	WRITE_ONCE(cache->revoke_gen, cache->revoke_gen + 1);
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
 * __fuse_dlm_lock_range - Lock a range of pages
 * @cache: The page cache
 * @start: Start page offset
 * @end: End page offset
 * @mode: Lock mode (read or write)
 * @genp: If non-NULL, the revocation generation sampled before the grant
 *        was requested; recording fails with -EAGAIN if it has moved
 *
 * Add a locked range on the specified range of pages.
 * If parts of the range are already locked, only add the remaining parts.
 * For overlapping ranges, handle lock compatibility:
 * - READ locks are compatible with existing READ locks
 * - READ locks are compatible with existing WRITE locks (downgrade not needed)
 * - WRITE locks need to upgrade existing READ locks
 *
 * Return: 0 on success, negative error code on failure
 */
static int __fuse_dlm_lock_range(struct fuse_inode *inode, uint64_t start,
				 uint64_t end, enum fuse_page_lock_mode mode,
				 const uint64_t *genp)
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

	/*
	 * A revoke was processed after @genp was sampled; the grant this
	 * record carries may be the very one it targeted (a revoke of a
	 * not-yet-recorded grant removes nothing and would never be
	 * retried).  Refuse, the caller re-requests.
	 */
	if (genp && cache->revoke_gen != *genp) {
		up_write(&cache->lock);
		return -EAGAIN;
	}

	/* Find all ranges that overlap with [start, end] */
	range = fuse_page_it_iter_first(&cache->ranges, start, end);
	while (range) {
		/* Get next overlapping range before we potentially modify the tree */
		next = fuse_page_it_iter_next(range, start, end);

		/* Check lock compatibility */
		if (lock_mode == FUSE_PCACHE_LK_WRITE &&
		    lock_mode != range->mode) {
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

int fuse_dlm_lock_range(struct fuse_inode *inode, uint64_t start,
			uint64_t end, enum fuse_page_lock_mode mode)
{
	return __fuse_dlm_lock_range(inode, start, end, mode, NULL);
}

int fuse_dlm_lock_range_gen(struct fuse_inode *inode, uint64_t start,
			    uint64_t end, enum fuse_page_lock_mode mode,
			    uint64_t gen)
{
	return __fuse_dlm_lock_range(inode, start, end, mode, &gen);
}

/**
 * fuse_dlm_revoke_gen - sample the revocation generation
 * @inode: the fuse inode
 *
 * Sampled before a FUSE_DLM_WB_LOCK request leaves the client.  The
 * reply and a NOTIFY revoke can be serviced on different threads, so a
 * revoke may be processed between the reply arriving and its grant
 * being recorded.  fuse_dlm_lock_range_gen() re-checks the generation
 * under the cache lock and refuses to record a grant such a revoke may
 * have already killed.
 */
uint64_t fuse_dlm_revoke_gen(struct fuse_inode *inode)
{
	return READ_ONCE(inode->dlm_locked_areas.revoke_gen);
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

	/*
	 * Unconditional, even when nothing overlaps: the revoke racing
	 * with an in-flight grant finds an empty tree precisely because
	 * the grant is not recorded yet, and the bump is what makes the
	 * recording side notice (see fuse_dlm_lock_range_gen()).
	 */
	WRITE_ONCE(cache->revoke_gen, cache->revoke_gen + 1);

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
 * Asks whether any part of the file is held exclusively.  A client that
 * holds a write grant may be sitting on dirty page cache the server has not
 * seen, so its mtime and ctime run ahead of anything the server can report.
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
 * would place the append over that data. A store fault can still dirty a
 * page after the request is sent, but a store writes inside the file, so
 * its writeback does not move the server's size.
 *
 * For an append, called by the requester after the reply, with the inode lock
 * held exclusive and the grant recorded without a revoke since the request was
 * sent (fuse_dlm_lock_range_gen()). Another node's truncate or append has
 * to revoke that grant first. A revoke after the grant was recorded is
 * found by the caller, which checks the grant again under the coherency
 * gate and requests a fresh one, whose size replaces this one. Local
 * writers and truncates need the inode lock.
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
 * only raises i_size with it: the request is sent without the inode lock (a
 * store fault, and the first request of a write), so another local writer may
 * be extending the file, or copying below a stale i_size, with the mapping
 * still clean. Lowering i_size and truncating the page cache would drop that
 * writer's data. A smaller size is a remote truncate only if it is below the
 * size floor sampled when the request was sent (@sent,
 * fuse_size_floor_check()); fuse_apply_size_shrink() then lowers i_size under
 * the exclusive inode lock. An append (@append) holds its inode lock
 * exclusive, so it replaces i_size in place.
 *
 * An ordinary write's size is applied before the grant is recorded, and only
 * if no revoke was processed since the request was sent (@gen). A truncate
 * revokes the grant before it completes, so a size from before it is dropped
 * here and cannot undo it. The grant is then not recorded either and requested
 * again, with a fresh size.
 */
static void fuse_dlm_grant_size(struct inode *inode, u64 size,
				bool sent_clean, bool append,
				const struct fuse_size_floor *sent, uint64_t gen)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_conn *fc = get_fuse_conn(inode);
	bool replace, lowered;
	loff_t old;

	spin_lock(&fi->lock);
	if (!append && fuse_dlm_revoke_gen(fi) != gen) {
		spin_unlock(&fi->lock);
		return;
	}
	old = i_size_read(inode);
	/*
	 * Only an append replaces i_size: it holds the inode lock exclusive,
	 * so no other local writer can have extended the file or dirtied a
	 * page that the server's size does not cover yet.  An ordinary write
	 * may not hold it, and another writer's copy can be in flight while
	 * the mapping still looks clean, so its reply only raises i_size; a
	 * smaller size that may be a remote truncate is noted and applied by
	 * fuse_apply_size_shrink().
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

/**
 * fuse_get_dlm_lock - request a dlm lock from the fuse server
 * @file:   the file being accessed
 * @offset: byte offset into the file (need not be page-aligned)
 * @length: length of the region in bytes (need not be page-aligned)
 * @mode:   FUSE_PAGE_LOCK_READ or FUSE_PAGE_LOCK_WRITE
 * @admit:  FUSE_QLEASE_ADMIT_WRITE at the grant check of a buffered write
 *	in fuse_cache_write_iter(), FUSE_QLEASE_ADMIT_STORE at that of a store
 *	fault in fuse_filemap_fault(). Every other caller takes a grant only
 *	and passes FUSE_QLEASE_ADMIT_NONE: a load fault and reads. On a
 *	quota_lease connection its write lock request carries
 *	FUSE_DLM_LOCK_NO_ADMIT, so redfsd skips the owner lookup and the
 *	voucher fetch and answers an empty lease part. Whatever lease part comes back is still applied, but
 *	its result is ignored (fuse_qlease_apply() returns 0 for a part
 *	without a lease that was not wanted).
 * @flags:  0, or FUSE_DLM_LOCK_APPEND for an append on a FUSE_APPEND_LOCK
 *	connection, with @mode FUSE_PAGE_LOCK_WRITE, @admit set and the inode
 *	lock held exclusive: @offset is ignored, the grant asked for runs from
 *	the page of i_size to LLONG_MAX (OFF_MAX), the grant must reach from
 *	the page of the reply's size to OFF_MAX, and that size sets i_size
 *	(fuse_dlm_grant_size()). The append then lands at i_size.
 *
 * With @admit, a WRITE request on a quota enabled session checks the
 * inode's quota lease at the grant check. An overwrite, which is a write
 * that ends at or below i_size or a store, is decided by the TSD half of
 * the lease alone. An extending write needs the TSD and the UG half
 * (RED-60216 D1):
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
 * Every request, the lock upcall and an admit alike, is sent outside the
 * coherency gate, with the inode lock of a writer possibly held. After an
 * admit, and after a lock reply that was the write's first admission, the
 * grant and the lease are checked again: a revoke may have dropped the
 * grant meanwhile, and the lease linked may be expired or rejected. A
 * first admission that went through, or a second renewal, admits the write
 * even if the lease has expired or is missing at the next check (a reserved
 * QUOTA_OFF reply, a TTL that lapsed since, a reply that changed neither
 * half), but a half that decides the write and is rejected fails it. After
 * the first renewal such a lease is renewed once more. So each call sends at
 * most one first admission and two renewals of its own; waiting for another
 * task's renewal does not count. redfsd retries a lease request itself and never answers -EAGAIN:
 * a first admission, a renewal or a lock reply's lease part answered
 * -EAGAIN fails with -EIO. One interrupted by a signal (-EINTR), and a
 * lease lock upcall failed with -EINTR, fail with -ERESTARTSYS while the
 * signal is pending and with -EIO otherwise. A buffered write then
 * restarts the syscall, and a store fault that may retry returns
 * VM_FAULT_RETRY without a SIGBUS mark; a store fault that cannot retry
 * fails with SIGBUS (vmf_error()), which a GUP caller sees as -EFAULT.
 *
 * On a quota_lease connection a -ENOSYS reply to the lock upcall fails with
 * -EIO and leaves fc->dlm set: redfsd offered leases, so it has a DLM, and
 * clearing fc->dlm would turn admission off for the session.
 * A grant that could not be recorded is trusted only until an admit or a
 * renewal is sent; after that a fresh grant is requested.
 *
 * Return: 0 when the range is covered by a recorded grant on return,
 * FUSE_DLM_GRANT_UNRECORDED when the server granted the lock but
 * recording it failed (covered cluster-wide, invisible to
 * fuse_dlm_lock_is_held()), a negative error code otherwise.  Callers
 * re-validating the grant must not re-request on a nonzero return or
 * they would spin. With @admit, -EDQUOT or another admission error can
 * come back with the grant recorded.
 */
int fuse_get_dlm_lock(struct file *file, loff_t offset,
		      size_t length, enum fuse_page_lock_mode mode,
		      enum fuse_qlease_admit admit, u32 flags)
{
	struct fuse_file *ff = file->private_data;
	struct inode *inode = file_inode(file);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_mount *fm = ff->fm;

	FUSE_ARGS(args);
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
	uint64_t gen;
	int tries = FUSE_DLM_RECORD_TRIES;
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
		bool raced = false;
		bool held;
		int state = 0;

		/* an append needs the whole tail from the page of i_size */
		if (append) {
			offset = i_size_read(inode) & PAGE_MASK;
			length = (size_t)(LLONG_MAX - offset) + 1;
		}

		/* note that this can be run from different processes
		 * at the same time. It is intentionally not protected
		 * since a DLM implementation in the FUSE server should take care
		 * of any races in lock requests.
		 * The early exit uses the same helper the callers re-validate
		 * with, so this check and a later fuse_dlm_lock_is_held() can
		 * never disagree about what counts as covered.
		 * An unrecorded grant is covered, though is_held() misses it. */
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
		 */
		if (state == FUSE_QLEASE_RENEW || (wanted && held)) {
			/*
			 * A revoke can complete while the admit is in flight,
			 * and an unrecorded grant leaves it nothing to drop:
			 * trust only what is_held() shows after this, so the
			 * next pass asks for a fresh grant.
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

		if (held)	/* we already have this area locked */
			return unrecorded ? FUSE_DLM_GRANT_UNRECORDED : 0;
		if (wanted && trace_fuse_qlease_recheck_enabled())
			init_at = ktime_get();

		/*
		 * Sample the revocation generation before the request leaves.
		 * The reply and a NOTIFY revoke are serviced on different
		 * threads, so a revoke aimed at the grant this request returns
		 * can be processed before the grant is recorded below --
		 * recording it anyway would resurrect a dead grant that no later
		 * NOTIFY will ever remove.
		 */
		gen = fuse_dlm_revoke_gen(fi);

		/* The server counts a read lock request as a read itself */
		if (mode == FUSE_PAGE_LOCK_READ)
			fuse_cached_read_clear(inode);

		memset(&inarg, 0, sizeof(inarg));
		memset(&outarg, 0, sizeof(outarg));
		inarg.fh = ff->fh;

		/* note that the offset and length don't have to be page aligned
		 * here but since we only get here on writeback caching we will
		 * send out page aligned requests */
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

		args.opcode = FUSE_DLM_WB_LOCK;
		args.nodeid = get_node_id(inode);
		args.in_numargs = 1;
		args.in_args[0].size = sizeof(inarg);
		args.in_args[0].value = &inarg;
		args.out_numargs = 1;
		/* Only a quota_lease write request gets the lease part back */
		args.out_args[0].size = lease ? sizeof(outarg) :
						sizeof(outarg.lock);
		args.out_args[0].value = &outarg;
		/*
		 * For an append, with the inode lock held exclusive, nothing on
		 * this node dirties a page from here on but a store fault, and
		 * the size its grant carries replaces i_size.  An ordinary
		 * write may not hold the inode lock, so other local writes go
		 * on, and its size only raises i_size.  Both sample the size
		 * floor, to tell a remote truncate from a size that trails the
		 * writes.  See fuse_dlm_grant_size().
		 */
		if (append || write_size) {
			fuse_size_floor_sample(fi, &sent_floor);
			sent_clean = fuse_mapping_clean(inode->i_mapping);
		}
		/*
		 * A write lock request revokes the sattr lock a size fetch or
		 * a stat() left us; see fuse_reverse_inval_inode().
		 */
		if (mode == FUSE_PAGE_LOCK_WRITE)
			atomic_inc(&fi->write_self_lock);
		err = fuse_simple_request(fm, &args);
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

		/* Before the grant is recorded, see fuse_dlm_grant_size() */
		if (write_size)
			fuse_dlm_grant_size(inode, outarg.lock.size, sent_clean,
					    false, &sent_floor, gen);

		/*
		 * The server granted the lock; record it so
		 * fuse_dlm_lock_is_held() sees it.
		 *
		 * -EAGAIN: a revoke was processed while the request was in
		 * flight; the grant may already be dead, so re-request instead
		 * of recording it (below, after the lease part).
		 *
		 * Any other failure to record (small-allocation -ENOMEM) does
		 * not undo the grant: coverage exists cluster-wide, only the
		 * local bookkeeping is missing.  Report that as
		 * FUSE_DLM_GRANT_UNRECORDED so callers neither fail an IO that
		 * is actually covered nor keep re-requesting a grant that will
		 * not become visible.
		 */
		err = fuse_dlm_lock_range_gen(fi, outarg.lock.start,
					      outarg.lock.end, mode, gen);
		if (err == -EAGAIN)
			raced = true;
		else if (err)
			unrecorded = true;

		/* a raced grant may be dead, and its size with it */
		if (append && !raced)
			fuse_dlm_grant_size(inode, outarg.lock.size, sent_clean,
					    true, &sent_floor, gen);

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
			if (wanted)
				admitted = true;
		}

		if (raced) {
			/*
			 * Bounded: a revoke storm must not pin the IO here --
			 * past the bound the failure is reported like any
			 * other request failure (the write path fails the
			 * write, the read path serves unlocked).
			 */
			if (--tries)
				continue;
			return -EAGAIN;
		}
		if (wanted)
			continue;
		return unrecorded ? FUSE_DLM_GRANT_UNRECORDED : 0;
	}
}
