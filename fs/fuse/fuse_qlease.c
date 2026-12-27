// SPDX-License-Identifier: GPL-2.0
/*
 * Quota admission leases for writeback-cache writes (RED-52469).
 */
#include "fuse_i.h"
#include "fuse_qlease.h"
#include "fuse_trace.h"

#include <linux/hashtable.h>
#include <linux/jiffies.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pagemap.h>
#include <linux/random.h>
#include <linux/slab.h>

static unsigned int qlease_reject_hold_ms = 1000;
module_param(qlease_reject_hold_ms, uint, 0644);
MODULE_PARM_DESC(qlease_reject_hold_ms,
		 "Time a rejected quota lease fails writes locally (ms)");

static unsigned int qlease_reject_renew_ms = 2500;
module_param(qlease_reject_renew_ms, uint, 0644);
MODULE_PARM_DESC(qlease_reject_renew_ms,
		 "Interval of background renewals while only the user, group or logical dataset limit is full (ms, at least 100)");

/*
 * redfsd gives a sys voucher ttl_ms INT32_MAX (~24.8 days). The server's
 * longest real voucher TTL is 100 s, so the 120 s cap only clips that case,
 * and a lease is renewed at least every minute.
 */
static unsigned int qlease_max_ttl_ms = 120000;
module_param(qlease_max_ttl_ms, uint, 0644);
MODULE_PARM_DESC(qlease_max_ttl_ms,
		 "Longest TTL a quota lease is installed with (ms); caps a server TTL");

unsigned int fuse_qlease_mmap_retry_ms = 5000;
module_param_named(qlease_mmap_retry_ms, fuse_qlease_mmap_retry_ms, uint,
		   0644);
MODULE_PARM_DESC(qlease_mmap_retry_ms,
		 "Time an mmap admit error other than EDQUOT is retried (ms)");

static void fuse_qlease_work(struct work_struct *work);
static void fuse_qlease_flush_work(struct work_struct *work);
static void fuse_qlease_iput_work(struct work_struct *work);
static void fuse_qlease_unmap_work(struct work_struct *work);

/*
 * The inode references a renewal's flush took (igrab()), kept until its
 * admit has returned: the last reference of an unlinked inode evicts it,
 * and eviction waits for the writeback the flush just started.
 */
struct fuse_qlease_iputs {
	struct llist_node	node;
	unsigned int		n;
	struct inode		*inodes[];
};

void fuse_qlease_conn_init(struct fuse_conn *fc)
{
	/* wire layouts shared with redfsd (src/fuse/fuse.hpp) */
	BUILD_BUG_ON(sizeof(struct fuse_quota_lease) != 40);
	BUILD_BUG_ON(offsetof(struct fuse_quota_lease, tsd_ttl_ms) != 36);
	BUILD_BUG_ON(sizeof(struct fuse_quota_admit_in) != 8);
	BUILD_BUG_ON(sizeof(struct fuse_dlm_lock_lease_out) != 64);
	BUILD_BUG_ON(offsetof(struct fuse_dlm_lock_lease_out, lease) != 24);

	spin_lock_init(&fc->qlease_lock);
	hash_init(fc->qlease_hash);
	init_llist_head(&fc->qlease_iputs);
	INIT_WORK(&fc->qlease_iput_work, fuse_qlease_iput_work);
}

/*
 * Record the session quota state from the INIT reply, before any regular
 * inode exists. It never changes after INIT: a lease part's QUOTA_OFF flag
 * does not move it either way.
 */
void fuse_qlease_conn_start(struct fuse_conn *fc, bool enabled)
{
	WRITE_ONCE(fc->qlease_quota_off, !enabled);
	trace_fuse_qlease_quota_state(fc, !enabled);
}

/*
 * Out of the hash, with no reference left. A lockless reader may still be
 * looking at it through a stale fi->qlease under rcu_read_lock().
 */
static void fuse_qlease_free(struct fuse_qlease *l)
{
	WARN_ON(!list_empty(&l->inodes));
	kfree_rcu(l, rcu);
}

/* The caller holds a reference, or fc->qlease_lock with @l in the hash */
static void fuse_qlease_get(struct fuse_qlease *l)
{
	refcount_inc(&l->ref);
}

void fuse_qlease_put(struct fuse_qlease *l)
{
	struct fuse_conn *fc = l->fc;

	if (!refcount_dec_and_lock(&l->ref, &fc->qlease_lock))
		return;
	hash_del(&l->hnode);
	spin_unlock(&fc->qlease_lock);
	fuse_qlease_free(l);
}

/*
 * Stop @l from being armed again. dying is written under fc->qlease_lock
 * and l->lock and read under either (READ_ONCE() for the hash walk).
 */
static void fuse_qlease_set_dying(struct fuse_qlease *l)
{
	lockdep_assert_held(&l->fc->qlease_lock);
	spin_lock(&l->lock);
	WRITE_ONCE(l->dying, true);
	spin_unlock(&l->lock);
}

/*
 * Called from fuse_conn_destroy() at unmount, after the connection was
 * aborted and before kill_*_super() evicts the inodes. A work instance holds
 * an inode reference while it flushes or sends the admit, and would keep that
 * inode busy across evict_inodes(), so every lease is marked dying, which
 * stops fuse_qlease_arm(), and its work is cancelled. The leases stay linked;
 * eviction drops their link references.
 */
void fuse_qlease_conn_shutdown(struct fuse_conn *fc)
{
	struct fuse_qlease *l;
	int bkt;

	for (;;) {
		struct fuse_qlease *victim = NULL;

		spin_lock(&fc->qlease_lock);
		hash_for_each(fc->qlease_hash, bkt, l, hnode)
			if (!victim && !READ_ONCE(l->dying))
				victim = l;
		if (victim) {
			fuse_qlease_set_dying(victim);
			fuse_qlease_get(victim);
		}
		spin_unlock(&fc->qlease_lock);
		if (!victim)
			break;

		if (cancel_delayed_work_sync(&victim->work))
			fuse_qlease_put(victim);	/* queued work's ref */
		if (cancel_delayed_work_sync(&victim->flush_work))
			fuse_qlease_put(victim);
		fuse_qlease_put(victim);
	}

	/*
	 * No writer or fault is left at unmount to defer more. The references
	 * a foreground renewal deferred are dropped now, not cancelled: they
	 * would keep their inodes busy across evict_inodes().
	 */
	flush_work(&fc->qlease_iput_work);
}

/*
 * Called from fuse_conn_put() after every inode of the connection is gone.
 * Only the queued work can still hold a reference then. Each lease is pinned
 * before the lock is dropped, so a work instance that runs and puts its
 * reference meanwhile cannot free it under us. A lease something else still
 * holds is a leak: warn and take it out of the table so the loop ends;
 * hash_del() is hlist_del_init(), so the holder's later put stays safe.
 */
void fuse_qlease_conn_destroy(struct fuse_conn *fc)
{
	struct fuse_qlease *l;
	struct hlist_node *tmp;
	int bkt;

	/* fuse_qlease_conn_shutdown() dropped them before the inodes went */
	WARN_ON_ONCE(!llist_empty(&fc->qlease_iputs));

	for (;;) {
		struct fuse_qlease *victim = NULL;

		spin_lock(&fc->qlease_lock);
		hash_for_each_safe(fc->qlease_hash, bkt, tmp, l, hnode) {
			victim = l;
			break;
		}
		if (victim) {
			/* a running instance must not queue it again */
			fuse_qlease_set_dying(victim);
			fuse_qlease_get(victim);
		}
		spin_unlock(&fc->qlease_lock);
		if (!victim)
			break;

		if (cancel_delayed_work_sync(&victim->work))
			fuse_qlease_put(victim);	/* queued work's ref */
		if (cancel_delayed_work_sync(&victim->flush_work))
			fuse_qlease_put(victim);

		spin_lock(&fc->qlease_lock);
		if (WARN_ON_ONCE(refcount_read(&victim->ref) != 1))
			hash_del(&victim->hnode);
		spin_unlock(&fc->qlease_lock);
		fuse_qlease_put(victim);
	}
}

static struct fuse_qlease *fuse_qlease_find(struct fuse_conn *fc, u64 id)
{
	struct fuse_qlease *l;

	lockdep_assert_held(&fc->qlease_lock);
	hash_for_each_possible(fc->qlease_hash, l, hnode, id)
		if (l->lease_id == id)
			return l;
	return NULL;
}

/* Queue the work item at @when; the queued work holds one reference. */
static void fuse_qlease_arm(struct fuse_qlease *l, unsigned long when)
{
	unsigned long delay = time_after(when, jiffies) ? when - jiffies : 0;

	/* every arm is serialized by l->lock, see the get below */
	lockdep_assert_held(&l->lock);
	/*
	 * A dying lease is being cancelled: cancel_delayed_work_sync() disables
	 * the work meanwhile, so mod_delayed_work() would queue nothing and
	 * return false, and the reference below would never be put.
	 */
	if (l->dying)
		return;
	/*
	 * mod_delayed_work() returns false when it queued an idle work
	 * (including one that is running now, whose instance puts its own
	 * reference), so the newly queued work needs a reference.
	 */
	if (!mod_delayed_work(system_unbound_wq, &l->work, delay))
		fuse_qlease_get(l);
}

void fuse_qlease_inode_init(struct fuse_inode *fi)
{
	RCU_INIT_POINTER(fi->qlease, NULL);
	INIT_LIST_HEAD(&fi->qlease_node);
	fi->qlease_mmap = NULL;
}

/*
 * The shared-writable mmap state of @fi, allocated on the first call. Called
 * by fuse_file_mmap() for a VM_SHARED and VM_MAYWRITE mapping on a quota
 * enabled lease session, under mmap_lock. Racing mappings allocate once:
 * the loser of the cmpxchg() frees its copy. Returns 0 or -ENOMEM, which
 * fails the mmap.
 */
int fuse_qlease_mmap_prepare(struct fuse_inode *fi)
{
	struct fuse_qlease_mmap *m;

	if (READ_ONCE(fi->qlease_mmap))
		return 0;
	m = kzalloc(sizeof(*m), GFP_KERNEL);
	if (!m)
		return -ENOMEM;
	m->fi = fi;
	spin_lock_init(&m->lock);
	m->unmap_first = ULONG_MAX;	/* empty */
	m->unmap_last = 0;
	INIT_WORK(&m->unmap_work, fuse_qlease_unmap_work);
	/* release: a reader that sees the pointer sees it initialised */
	if (cmpxchg_release(&fi->qlease_mmap, NULL, m))
		kfree(m);
	return 0;
}

/*
 * The mmap state, or NULL if @fi was never mapped shared-writable. Set once
 * and freed only at eviction, so any user that pins the inode may keep it.
 */
static struct fuse_qlease_mmap *fuse_qlease_mmap(struct fuse_inode *fi)
{
	/* pairs with cmpxchg_release() in fuse_qlease_mmap_prepare() */
	return smp_load_acquire(&fi->qlease_mmap);
}

/*
 * The owner check of a lockless reader: qlease_uid/gid are written under
 * fc->qlease_lock before fi->qlease is published, and a mismatch only sends
 * the writer to an admit, so a racing relink costs a request at most.
 */
static bool fuse_qlease_owner_matches(struct fuse_inode *fi)
{
	struct inode *inode = &fi->inode;

	return uid_eq(READ_ONCE(fi->qlease_uid), inode->i_uid) &&
	       gid_eq(READ_ONCE(fi->qlease_gid), inode->i_gid);
}

/* fi->qlease for a holder of fc->qlease_lock */
static struct fuse_qlease *fuse_qlease_linked(struct fuse_inode *fi)
{
	return rcu_dereference_protected(fi->qlease,
		lockdep_is_held(&get_fuse_conn(&fi->inode)->qlease_lock));
}

/*
 * Queue the full flush for half the TSD TTL after the last one, or in 100 ms if
 * that passed, so that no TTL can cause a burst. The queued work holds one
 * reference. With a redfsd that reports no TSD TTL every renewal flushes all
 * dirty files, so nothing is queued. Called with l->lock held.
 */
static void fuse_qlease_arm_flush(struct fuse_qlease *l)
{
	unsigned long when = l->flushed_all_at + l->flush_period / 2;
	unsigned long delay = msecs_to_jiffies(100);

	lockdep_assert_held(&l->lock);
	if (l->dying || !l->split)
		return;
	if (time_after(when, jiffies + delay))
		delay = when - jiffies;
	/* as in fuse_qlease_arm() */
	if (!mod_delayed_work(system_unbound_wq, &l->flush_work, delay))
		fuse_qlease_get(l);
}

/*
 * A write was admitted under @l. The first one since the last full flush arms
 * the next, so an idle lease has none queued. The caller holds a reference on
 * @l or is under rcu_read_lock().
 */
static void fuse_qlease_note_written(struct fuse_qlease *l)
{
	if (READ_ONCE(l->written) || !refcount_inc_not_zero(&l->ref))
		return;
	spin_lock(&l->lock);
	if (!l->written) {
		WRITE_ONCE(l->written, true);
		fuse_qlease_arm_flush(l);
	}
	spin_unlock(&l->lock);
	fuse_qlease_put(l);
}

/*
 * Link @fi to @l; takes a reference for the link. The work exits without
 * re-arming when it finds no linked inode, so the first link of a lease
 * with no work queued arms it at the TSD deadline: it then expires or waits
 * for a renewal as usual. This is no renewal at a lock reply (D5).
 */
static void fuse_qlease_link(struct fuse_inode *fi, struct fuse_qlease *l)
{
	lockdep_assert_held(&l->fc->qlease_lock);
	/*
	 * The pending test under l->lock too: a renewal arms under l->lock
	 * only, and its arm at renew_at must not be pushed to the deadline.
	 */
	spin_lock(&l->lock);
	if (list_empty(&l->inodes) && !delayed_work_pending(&l->work))
		fuse_qlease_arm(l, l->tsd.deadline);
	/* @fi may be dirty already, from another lease or its first write */
	if (!l->written) {
		WRITE_ONCE(l->written, true);
		fuse_qlease_arm_flush(l);
	}
	spin_unlock(&l->lock);
	fuse_qlease_get(l);
	/*
	 * Order an earlier unlink's NULL store of fi->qlease before the new
	 * owner: pairs with the second smp_rmb() in fuse_qlease_state_rcu().
	 */
	smp_wmb();
	WRITE_ONCE(fi->qlease_uid, fi->inode.i_uid);
	WRITE_ONCE(fi->qlease_gid, fi->inode.i_gid);
	list_add_tail(&fi->qlease_node, &l->inodes);
	/* publishes the owner above to lockless readers */
	rcu_assign_pointer(fi->qlease, l);
}

/* Unlink @fi; returns the lease whose link reference the caller must put. */
static struct fuse_qlease *fuse_qlease_unlink_locked(struct fuse_inode *fi)
{
	struct fuse_qlease *l = fuse_qlease_linked(fi);

	if (!l)
		return NULL;
	list_del_init(&fi->qlease_node);
	/* a reader that still sees @l is covered by RCU (kfree_rcu()) */
	RCU_INIT_POINTER(fi->qlease, NULL);
	return l;
}

void fuse_qlease_inode_evict(struct fuse_inode *fi)
{
	struct fuse_conn *fc = get_fuse_conn(&fi->inode);
	struct fuse_qlease_mmap *m;
	struct fuse_qlease *l;

	/* set from the INIT reply, before any regular inode exists */
	if (!fc->quota_lease)
		return;
	/*
	 * Unlink first: the lease work queues unmap_work only for linked
	 * inodes, under qlease_lock, so it cannot be queued again after this.
	 * page_mkwrite unmaps inline and queues nothing.
	 */
	spin_lock(&fc->qlease_lock);
	l = fuse_qlease_unlink_locked(fi);
	spin_unlock(&fc->qlease_lock);
	m = fi->qlease_mmap;
	if (m) {
		cancel_work_sync(&m->unmap_work);
		fi->qlease_mmap = NULL;
		kfree(m);
	}
	if (l)
		fuse_qlease_put(l);
}

static bool fuse_qlease_half_expired(const struct fuse_qlease_half *h)
{
	return !time_before(jiffies, h->deadline);
}

/* Rejected within the hold time: the caller fails without a request */
static bool fuse_qlease_half_held(const struct fuse_qlease_half *h)
{
	return h->rejected && time_before(jiffies, h->reject_until);
}

static bool fuse_qlease_half_valid(const struct fuse_qlease_half *h)
{
	return !h->rejected && !fuse_qlease_half_expired(h);
}

/* Jiffies until the deadline of @h, 0 when it passed */
static unsigned long fuse_qlease_half_left(const struct fuse_qlease_half *h)
{
	return fuse_qlease_half_expired(h) ? 0 : h->deadline - jiffies;
}

/* The state the write fast path reads, as one snapshot */
struct fuse_qlease_snap {
	struct fuse_qlease_half ug;
	struct fuse_qlease_half tsd;
	unsigned long		renew_at;
};

/* Lockless: a seqcount read of the state written under l->lock */
static void fuse_qlease_snapshot(struct fuse_qlease *l,
				  struct fuse_qlease_snap *s)
{
	unsigned int seq;

	do {
		seq = read_seqcount_begin(&l->seq);
		s->ug = l->ug;
		s->tsd = l->tsd;
		s->renew_at = l->renew_at;
	} while (read_seqcount_retry(&l->seq, seq));
}

/* What the lockless check found, see fuse_qlease_check() */
enum fuse_qlease_state {
	FUSE_QLEASE_ST_VALID,
	FUSE_QLEASE_ST_NONE,		/* no lease, or the owner changed */
	FUSE_QLEASE_ST_REJECTED,	/* within its hold time */
	FUSE_QLEASE_ST_REJECT_OLD,	/* rejected, past its hold time */
	FUSE_QLEASE_ST_EXPIRED,
};

static enum fuse_qlease_state
fuse_qlease_half_state(const struct fuse_qlease_half *h)
{
	if (h->rejected)
		return fuse_qlease_half_held(h) ? FUSE_QLEASE_ST_REJECTED :
						   FUSE_QLEASE_ST_REJECT_OLD;
	return fuse_qlease_half_expired(h) ? FUSE_QLEASE_ST_EXPIRED :
					      FUSE_QLEASE_ST_VALID;
}

/*
 * An overwrite was admitted while UG is expired or rejected, and renew_at has
 * passed: run the work now, which renews. The overwrite does not wait. Moving
 * renew_at on by the hold time keeps the writes that follow, and a failing
 * redfsd, from queueing it again at once. Called under rcu_read_lock().
 */
static bool fuse_qlease_kick(struct fuse_qlease *l)
{
	bool kicked = false;

	if (READ_ONCE(l->renewing) || !refcount_inc_not_zero(&l->ref))
		return false;
	spin_lock(&l->lock);
	if (!l->renewing && !l->dying && !time_before(jiffies, l->renew_at)) {
		write_seqcount_begin(&l->seq);
		l->renew_at = jiffies +
			      msecs_to_jiffies(max(qlease_reject_hold_ms, 100U));
		write_seqcount_end(&l->seq);
		fuse_qlease_arm(l, jiffies);
		kicked = true;
	}
	spin_unlock(&l->lock);
	fuse_qlease_put(l);
	return kicked;
}

/*
 * The lease rules for @fi without a lock, under rcu_read_lock(). The TSD half
 * decides an @overwrite, both halves decide an extending write, TSD first. A
 * valid lease is marked used when @use. *@lp is the lease found, which may be
 * used only until rcu_read_unlock() without a reference.
 */
static enum fuse_qlease_state fuse_qlease_state_rcu(struct fuse_inode *fi,
						      struct fuse_qlease **lp,
						      bool overwrite, bool use)
{
	enum fuse_qlease_state state;
	struct fuse_qlease_snap s;
	struct fuse_qlease *l;

	l = rcu_dereference(fi->qlease);
	*lp = l;
	if (!l)
		return FUSE_QLEASE_ST_NONE;
	/* pairs with rcu_assign_pointer() in fuse_qlease_link() */
	smp_rmb();
	if (!fuse_qlease_owner_matches(fi))
		return FUSE_QLEASE_ST_NONE;
	/*
	 * A relink A -> B may have written B's owner after we loaded A: the
	 * owner read above may then be B's. Read the pointer again after the
	 * owner (pairs with the smp_wmb() in fuse_qlease_link(), which orders
	 * the unlink's NULL store before the new owner); if it moved, the
	 * owner we compared may not be @l's, so treat it as no lease.
	 */
	smp_rmb();
	if (rcu_access_pointer(fi->qlease) != l)
		return FUSE_QLEASE_ST_NONE;
	fuse_qlease_snapshot(l, &s);
	state = fuse_qlease_half_state(&s.tsd);
	if (state == FUSE_QLEASE_ST_VALID && !overwrite)
		state = fuse_qlease_half_state(&s.ug);
	if (state != FUSE_QLEASE_ST_VALID)
		return state;
	/*
	 * The renewal resets used under l->lock. A write whose set races that
	 * reset may go uncounted; a later write sets it again. If the writer
	 * then goes idle, the lease lapses at its deadline instead of being
	 * renewed in the background, and its next write pays one foreground
	 * renewal. Quota safety is unaffected: nothing is admitted without a
	 * valid lease.
	 */
	if (use && !READ_ONCE(l->used))
		WRITE_ONCE(l->used, true);
	if (use)
		fuse_qlease_note_written(l);
	if (use && overwrite && !fuse_qlease_half_valid(&s.ug)) {
		/* the kick reads used in the work, set above */
		bool kicked = !time_before(jiffies, s.renew_at) &&
			      fuse_qlease_kick(l);

		trace_fuse_qlease_overwrite(&fi->inode, l->lease_id,
					     s.ug.rejected, kicked);
	}
	return FUSE_QLEASE_ST_VALID;
}

/*
 * Whether @fi has a lease that admits a shared mmap store, an overwrite,
 * marking it used if @use. Sends nothing and never sleeps.
 */
static bool fuse_qlease_valid_use(struct fuse_inode *fi, bool use)
{
	struct fuse_qlease *l;
	bool valid;

	rcu_read_lock();
	valid = fuse_qlease_state_rcu(fi, &l, true, use) ==
		FUSE_QLEASE_ST_VALID;
	rcu_read_unlock();
	return valid;
}

/*
 * Whether @fi has a lease that admits a store; does not mark it used. Takes
 * no lock: the fault fast path calls it under mmap_lock.
 */
bool fuse_qlease_valid(struct fuse_inode *fi)
{
	return fuse_qlease_valid_use(fi, false);
}

/*
 * The TTL a lease half is installed with: the server's TTL capped at
 * qlease_max_ttl_ms. redfsd gives a sys voucher INT32_MAX (~24.8 days); the
 * server's longest real voucher TTL is 100 s, so the 120 s default only clips
 * that case, and a lease is renewed at least every minute.
 */
static unsigned long fuse_qlease_ttl(s32 ttl_ms)
{
	if (ttl_ms <= 0)
		return 0;
	return msecs_to_jiffies(min_t(u32, ttl_ms,
				      READ_ONCE(qlease_max_ttl_ms)));
}

/* The interval of background renewals while UG is rejected, in jiffies */
static unsigned long fuse_qlease_reject_renew(void)
{
	return msecs_to_jiffies(max(READ_ONCE(qlease_reject_renew_ms), 100U));
}

/*
 * Whether part @ql, from a redfsd that reports no TSD TTL, is newer than the
 * state @l holds: neither voucher seq it used is older and at least one is
 * newer. Such a part has one decision for both vouchers, so one newer in one
 * seq and older in the other was decided from vouchers of different ages and
 * is not applied over a valid lease. ug_seq counts only when the reply used a
 * UG voucher.
 */
static bool fuse_qlease_reply_newer(const struct fuse_qlease *l,
				    const struct fuse_quota_lease *ql)
{
	bool tsd_older = ql->tsd_seq < l->tsd.seq;
	bool tsd_newer = ql->tsd_seq > l->tsd.seq;
	bool ug_used = !(ql->flags & FUSE_QLEASE_NO_UG);
	bool ug_older = ug_used && ql->ug_seq < l->ug.seq;
	bool ug_newer = ug_used && ql->ug_seq > l->ug.seq;

	return !tsd_older && !ug_older && (tsd_newer || ug_newer);
}

static void fuse_qlease_half_reject(struct fuse_qlease_half *h)
{
	h->rejected = true;
	h->reject_until = jiffies + msecs_to_jiffies(qlease_reject_hold_ms);
	h->deadline = jiffies;
	h->ttl = 0;
}

/*
 * Apply one voucher's part of a reply to @h. @newer: the reply's voucher is
 * newer than the one @h was decided from. A valid half takes only a newer
 * reply, so a lock reply that was in flight across a renewal neither rejects
 * it nor moves its deadline back. A rejection always applies to a half that is
 * not valid. A grant revives such a half only with @revive, which is a
 * renewal's reply, and never against a rejection within its hold time that it
 * is not newer than. Returns whether @h changed.
 */
static bool fuse_qlease_half_apply(struct fuse_qlease_half *h, bool newer,
				    bool rejected, unsigned long ttl,
				    bool revive)
{
	if (!newer && fuse_qlease_half_valid(h))
		return false;
	if (rejected) {
		fuse_qlease_half_reject(h);
		return true;
	}
	if (!fuse_qlease_half_valid(h) &&
	    (!revive || (!newer && fuse_qlease_half_held(h))))
		return false;
	h->rejected = false;
	h->deadline = jiffies + ttl;
	h->ttl = ttl;
	return true;
}

/*
 * When to renew @l: half the smaller TTL, or the interval of a rejected UG, and
 * not within 100 ms, so that no reply can cause a burst of renewals.
 */
static unsigned long fuse_qlease_next_renew(const struct fuse_qlease *l)
{
	unsigned long wait = fuse_qlease_half_left(&l->tsd) / 2;

	if (l->ug.rejected)
		wait = min(wait, fuse_qlease_reject_renew());
	else if (fuse_qlease_half_valid(&l->ug))
		wait = min(wait, fuse_qlease_half_left(&l->ug) / 2);
	return jiffies + max(wait, msecs_to_jiffies(100));
}

/*
 * Move the renewal time @when up to an eighth of the wait forward, but not
 * within 100 ms. Leases that share a TSD voucher renew at half of its time left,
 * which halves the gap between two of them each time. Without this they end up
 * renewing together and queue for the voucher refresh in redfsd.
 */
static unsigned long fuse_qlease_spread_renew(unsigned long when)
{
	unsigned long now = jiffies, wait;

	if (!time_after(when, now))
		return when;
	wait = when - now;
	return now + max(wait - get_random_u32_below(wait / 8 + 1),
			 min(wait, msecs_to_jiffies(100)));
}

/*
 * Apply lease part @ql, which names @l, to its two halves, each ordered by the
 * seq of its own voucher (RED-60216 D7). @revive_ug and @revive_tsd: a grant
 * may revive that half; only a renewal does, and one that refreshed UG alone
 * revives TSD only from a newer voucher. Returns whether a half changed. Called
 * with l->lock held.
 *
 * Any reply that brings a newer TSD voucher sets the period of the full flush
 * from its TTL. redfsd refreshes TSD on its own, so the TTL can shrink as the
 * space fills without a renewal that asked for TSD, and the flush that reports
 * physical usage has to come sooner with it: a queued one moves. A reply that
 * repeats the voucher only carries less time left and leaves the period alone.
 */
static bool fuse_qlease_apply_part(struct fuse_qlease *l,
				    const struct fuse_quota_lease *ql,
				    bool revive_ug, bool revive_tsd)
{
	bool rejected = ql->flags & FUSE_QLEASE_REJECTED;
	bool no_ug = ql->flags & FUSE_QLEASE_NO_UG;
	bool tsd_newer = ql->tsd_seq > l->tsd.seq;
	/* without a UG voucher both halves follow the TSD voucher */
	bool ug_newer = no_ug ? tsd_newer : ql->ug_seq > l->ug.seq;
	unsigned long ttl = fuse_qlease_ttl(ql->ttl_ms);
	bool ug = false, tsd;

	lockdep_assert_held(&l->lock);
	write_seqcount_begin(&l->seq);
	/* a negative TSD TTL reads as 0, not reported */
	if (ql->tsd_ttl_ms > 0) {
		l->split = true;
		ug = fuse_qlease_half_apply(&l->ug, ug_newer, rejected, ttl,
					     revive_ug);
		tsd = fuse_qlease_half_apply(&l->tsd, tsd_newer, false,
					      fuse_qlease_ttl(ql->tsd_ttl_ms),
					      revive_tsd);
	} else if (l->split && rejected) {
		/* the TSD voucher is full; it says nothing about UG */
		tsd = fuse_qlease_half_apply(&l->tsd, tsd_newer, true, 0,
					      false);
	} else {
		bool newer = fuse_qlease_reply_newer(l, ql);

		l->split = false;
		ug = fuse_qlease_half_apply(&l->ug, newer, rejected, ttl,
					     revive_ug);
		tsd = fuse_qlease_half_apply(&l->tsd, newer, rejected, ttl,
					      revive_tsd);
	}
	/*
	 * Also the first TTL reported, for a voucher the lease already has: a
	 * period of 0 would run the full flush every 100 ms.
	 */
	if (ql->tsd_ttl_ms > 0 && ((tsd && tsd_newer) || !l->flush_period)) {
		l->flush_period = fuse_qlease_ttl(ql->tsd_ttl_ms);
		if (l->written)
			fuse_qlease_arm_flush(l);
	}
	/* Never move a voucher seq backwards */
	if (tsd)
		l->tsd.seq = max(l->tsd.seq, ql->tsd_seq);
	if (ug && !no_ug)
		l->ug.seq = max(l->ug.seq, ql->ug_seq);
	write_seqcount_end(&l->seq);
	return ug || tsd;
}

static void fuse_qlease_set_renew_at(struct fuse_qlease *l,
				      unsigned long when)
{
	lockdep_assert_held(&l->lock);
	write_seqcount_begin(&l->seq);
	l->renew_at = when;
	write_seqcount_end(&l->seq);
}

/*
 * Apply lease part @ql, of a lock reply or a first admission, to a lease the
 * mount already holds: it extends a valid half or rejects, never revives and
 * never re-arms (D5). A half it shortened or rejected makes the renewal due
 * sooner, so renew_at moves in, never out. fuse_qlease_kick() refuses until
 * renew_at, and growth admitted before would stay unflushed that long.
 * Returns whether a half changed. Called with l->lock held.
 */
static bool fuse_qlease_apply_reply(struct fuse_qlease *l,
				     const struct fuse_quota_lease *ql)
{
	bool changed = fuse_qlease_apply_part(l, ql, false, false);
	unsigned long when;

	if (changed) {
		when = fuse_qlease_next_renew(l);
		if (time_before(when, l->renew_at))
			fuse_qlease_set_renew_at(l,
						 fuse_qlease_spread_renew(when));
	}
	return changed;
}

/*
 * The error of a lease request as the write sees it, for the error of a
 * lease part with no lease and no QUOTA_OFF and for a QUOTA_ADMIT request.
 * redfsd retries a lease request itself and never answers -EAGAIN, so
 * -EAGAIN is a protocol error. -EINTR answers the FUSE_INTERRUPT a signal
 * sent: the syscall restarts if the signal is still pending, and anything
 * else (a background request, which no signal interrupts) sees -EIO.
 * Anything that is not a plain negative errno is a protocol error, and so
 * is -ENOSYS: callers read it as "the server has no DLM, go ahead", which a
 * lease request must never mean.
 */
static int fuse_qlease_reply_error(int32_t error)
{
	if (error == -EINTR)
		return signal_pending(current) ? -ERESTARTSYS : -EIO;
	if (error >= 0 || error < -MAX_ERRNO || error == -ENOSYS ||
	    error == -EAGAIN)
		return -EIO;
	return error;
}

/*
 * Step 3: apply the lease part of a write lock reply, or of the reply to a
 * first-admission FUSE_QUOTA_ADMIT, which has the same rules.
 * @wanted: the write found no valid lease at its grant check, so the reply
 * is its first admission. Returns 0 when the write may go ahead, -EDQUOT
 * while TSD is rejected, FUSE_QLEASE_RESTART when the write must check its
 * lease again (the lease linked is expired or being renewed, or UG is
 * rejected, which stops an extending write only), or another error. A wanted
 * part with no lease maps its error as fuse_qlease_reply_error() does, so it
 * never returns -ENOSYS or a positive value.
 */
int fuse_qlease_apply(struct inode *inode, const struct fuse_quota_lease *ql,
		       bool wanted)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_qlease *fresh = NULL, *l, *cur, *old = NULL;
	int ret = 0;

	/* A QUOTA OFF session skips admission; its parts change nothing */
	if (!fc->quota_lease || fuse_qlease_quota_off(fc))
		return 0;

	trace_fuse_qlease_reply(inode, ql, wanted);

	/*
	 * Reserved on a quota enabled session (redfsd sends it only to a
	 * session that started QUOTA OFF): install and link nothing, change
	 * nothing, and let the write go ahead.
	 */
	if (ql->flags & FUSE_QLEASE_QUOTA_OFF)
		return 0;

	if (!ql->lease_id) {
		if (!wanted)
			return 0;
		return fuse_qlease_reply_error(ql->error);
	}
	/* a granted lease without a TTL is a protocol error */
	if (!(ql->flags & FUSE_QLEASE_REJECTED) && ql->ttl_ms <= 0)
		return wanted ? -EIO : 0;

	/*
	 * fc->qlease_lock for the hash and the link, then l->lock for the
	 * state under a reference of our own. Each is atomic on its own, which
	 * is all a lock reply needs: a check between them sees the state from
	 * before this reply, as it would have if it had run just before.
	 */
	spin_lock(&fc->qlease_lock);
	l = fuse_qlease_find(fc, ql->lease_id);
	if (!l) {
		/* Allocate only on a miss, outside the lock, then look again */
		spin_unlock(&fc->qlease_lock);
		fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
		if (!fresh)
			return wanted ? -ENOMEM : 0;
		spin_lock(&fc->qlease_lock);
		l = fuse_qlease_find(fc, ql->lease_id);
		/* if another reply installed it meanwhile, fresh is freed below */
	}

	cur = fuse_qlease_linked(fi);
	if (cur && cur != l) {
		/* redfsd sees another owner (D2: lease_id is the identity) */
		old = fuse_qlease_unlink_locked(fi);
		cur = NULL;	/* unlinked: a wanted part links @l below */
		if (!wanted) {
			/* A current rejection is applied; this write goes ahead */
			if (l && (ql->flags & FUSE_QLEASE_REJECTED))
				fuse_qlease_get(l);
			else
				l = NULL;
			spin_unlock(&fc->qlease_lock);
			if (l) {
				spin_lock(&l->lock);
				fuse_qlease_apply_reply(l, ql);
				spin_unlock(&l->lock);
				fuse_qlease_put(l);
			}
			goto out;
		}
	}

	if (!l) {
		/* A lease the mount does not hold yet: install it */
		l = fresh;
		fresh = NULL;
		l->fc = fc;
		l->lease_id = ql->lease_id;
		spin_lock_init(&l->lock);
		seqcount_spinlock_init(&l->seq, &l->lock);
		INIT_LIST_HEAD(&l->inodes);
		init_waitqueue_head(&l->waitq);
		INIT_DELAYED_WORK(&l->work, fuse_qlease_work);
		INIT_DELAYED_WORK(&l->flush_work, fuse_qlease_flush_work);
		mutex_init(&l->flush_lock);
		refcount_set(&l->ref, 1);	/* dropped below once linked */
		/* nobody sees it before hash_add(); the lock is for lockdep */
		spin_lock(&l->lock);
		l->ug.deadline = jiffies;	/* expired: the part revives it */
		l->tsd.deadline = jiffies;
		l->flushed_all_at = jiffies;
		fuse_qlease_apply_part(l, ql, true, true);
		fuse_qlease_set_renew_at(l,
			fuse_qlease_spread_renew(fuse_qlease_next_renew(l)));
		spin_unlock(&l->lock);
		hash_add(fc->qlease_hash, &l->hnode, l->lease_id);
		fuse_qlease_link(fi, l);
		spin_lock(&l->lock);
		fuse_qlease_arm(l, l->tsd.rejected ? l->tsd.reject_until :
						      l->renew_at);
		if (l->tsd.rejected)
			ret = -EDQUOT;
		else if (l->ug.rejected)
			ret = FUSE_QLEASE_RESTART;
		trace_fuse_qlease_install(l);
		spin_unlock(&l->lock);
		refcount_dec(&l->ref);		/* link and work hold it now */
		spin_unlock(&fc->qlease_lock);
		goto out;
	}

	if (!cur) {
		fuse_qlease_link(fi, l);
	} else if (!fuse_qlease_owner_matches(fi)) {
		/* same lease, owner refreshed: record the current owner */
		WRITE_ONCE(fi->qlease_uid, inode->i_uid);
		WRITE_ONCE(fi->qlease_gid, inode->i_gid);
	}
	fuse_qlease_get(l);		/* fi may be unlinked once unlocked */
	spin_unlock(&fc->qlease_lock);

	spin_lock(&l->lock);
	if (fuse_qlease_apply_reply(l, ql) &&
	    !(ql->flags & FUSE_QLEASE_REJECTED))
		trace_fuse_qlease_extend(l);

	if (fuse_qlease_half_held(&l->tsd))
		ret = -EDQUOT;
	else if (fuse_qlease_half_held(&l->ug))
		ret = FUSE_QLEASE_RESTART;	/* the check knows the write */
	else if (wanted && (!fuse_qlease_half_valid(&l->tsd) ||
			    !fuse_qlease_half_valid(&l->ug) || l->renewing))
		ret = FUSE_QLEASE_RESTART;
	spin_unlock(&l->lock);
	if (wanted && !ret)
		fuse_qlease_note_written(l);
	fuse_qlease_put(l);
out:
	if (old)
		fuse_qlease_put(old);
	kfree(fresh);
	return ret;
}

/**
 * fuse_qlease_check - the lease rules at the grant check of a write
 * @inode: the inode written, on a quota enabled session
 * @overwrite: the write ends at or below i_size, or is a shared mmap store:
 *	the TSD half alone decides it (RED-60216 D1)
 * @lp: where to return the lease to renew, with a reference the caller
 *	puts with fuse_qlease_put(); NULL when the caller sends no further
 *	lease request: a rejected lease then fails the write whether or not its
 *	hold time passed
 *
 * Called by fuse_get_dlm_lock() for a buffered write or a store fault,
 * with the range lock LOCKED when the caller passed one, before the grant
 * decides whether a request goes out. Sends nothing and never sleeps:
 * fi->qlease is read under RCU and the lease state with a seqcount loop. Only
 * the renew case returns a reference, taken with refcount_inc_not_zero(); a
 * lease whose last reference is gone is treated as no lease. l->lock is taken
 * only to queue the background renewal of an expired or rejected UG half
 * (fuse_qlease_kick()).
 *
 * Return: 0 when the lease is valid (it is marked used), -EDQUOT while it
 * is rejected within its hold time, FUSE_QLEASE_NONE when the inode has
 * no lease or its owner changed, or FUSE_QLEASE_RENEW when the lease
 * expired or its hold time passed.
 */
int fuse_qlease_check(struct inode *inode, bool overwrite,
		       struct fuse_qlease **lp)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_qlease *l;
	int ret;

	rcu_read_lock();
	switch (fuse_qlease_state_rcu(fi, &l, overwrite, true)) {
	case FUSE_QLEASE_ST_VALID:
		ret = 0;
		break;
	case FUSE_QLEASE_ST_REJECTED:
		ret = -EDQUOT;
		break;
	case FUSE_QLEASE_ST_REJECT_OLD:
		if (!lp) {
			ret = -EDQUOT;
			break;
		}
		fallthrough;
	case FUSE_QLEASE_ST_EXPIRED:
		ret = FUSE_QLEASE_RENEW;
		if (!lp)
			break;
		if (refcount_inc_not_zero(&l->ref))
			*lp = l;
		else
			ret = FUSE_QLEASE_NONE;	/* being freed */
		break;
	default:
		ret = FUSE_QLEASE_NONE;
		break;
	}
	rcu_read_unlock();
	return ret;
}

static int fuse_qlease_send_admit(struct inode *inode,
				   struct fuse_quota_lease *out,
				   bool background, uint32_t flags)
{
	struct fuse_mount *fm = get_fuse_mount(inode);
	struct fuse_quota_admit_in inarg = { .flags = flags };
	FUSE_ARGS(args);
	int err;

	memset(out, 0, sizeof(*out));
	args.opcode = FUSE_QUOTA_ADMIT;
	args.nodeid = get_node_id(inode);
	args.in_numargs = 1;
	args.in_args[0].size = sizeof(inarg);
	args.in_args[0].value = &inarg;
	args.out_numargs = 1;
	args.out_args[0].size = sizeof(*out);
	args.out_args[0].value = out;
	/*
	 * The background work has no caller credentials to send. A foreground
	 * writer sends its own and stays killable, like the rest of the write.
	 */
	args.force = background;
	args.nocreds = background;
	/*
	 * Not uring_critical: redfsd may block on the owner's attribute lock or
	 * on the quota service.
	 */
	err = fuse_simple_request(fm, &args);
	/* -EAGAIN, -ENOSYS: -EIO; -EINTR: restart or -EIO */
	return err ? fuse_qlease_reply_error(err) : 0;
}

/**
 * fuse_qlease_first_admit - first admission of an inode with a cached grant
 * @inode: the inode written, which has no valid lease
 *
 * Sends FUSE_QUOTA_ADMIT without FUSE_QADMIT_RENEW and flushes nothing.
 * Called from fuse_get_dlm_lock() with the range lock in INIT. Not
 * single-flight: the inode has no lease entry to wait on yet. The reply is
 * applied as the lease part of a lock reply is (fuse_qlease_apply()), so a
 * rejected part installs or links the lease in REJECTED and the write fails
 * with -EDQUOT, and a part that names an expired lease links the inode and
 * returns FUSE_QLEASE_RESTART, after which the grant check renews it.
 *
 * Return: what fuse_qlease_apply() returns, or the request error. -EIO for
 * a reply with no lease and no QUOTA_OFF, which a dedicated admit never
 * sends.
 */
int fuse_qlease_first_admit(struct inode *inode)
{
	struct fuse_quota_lease ql;
	int err;

	trace_fuse_qlease_first_admit(inode);
	err = fuse_qlease_send_admit(inode, &ql, false, 0);
	if (err)
		return err;
	if (!ql.lease_id && !(ql.flags & FUSE_QLEASE_QUOTA_OFF))
		return -EIO;
	return fuse_qlease_apply(inode, &ql, true);
}

static void fuse_qlease_put_inodes(struct fuse_qlease_iputs *b)
{
	unsigned int i;

	for (i = 0; i < b->n; i++)
		iput(b->inodes[i]);
	kvfree(b);
}

static void fuse_qlease_iput_work(struct work_struct *work)
{
	struct fuse_conn *fc = container_of(work, struct fuse_conn,
					     qlease_iput_work);
	struct fuse_qlease_iputs *b, *tmp;
	struct llist_node *list = llist_del_all(&fc->qlease_iputs);

	llist_for_each_entry_safe(b, tmp, list, node)
		fuse_qlease_put_inodes(b);
}

/* Whether a renewal flushes dirty inode @fi; @all: every one of them */
static bool fuse_qlease_flush_wanted(struct fuse_inode *fi, bool all)
{
	return all || test_bit(FUSE_I_QLEASE_EXTENDED, &fi->state) ||
	       test_bit(FUSE_I_QLEASE_FLUSH_RETRY, &fi->state);
}

/*
 * Start writeback of the linked inodes whose mapping is tagged dirty (D6):
 * those extended since their last flush, or @all of them (RED-60216 D2). A
 * renewal flushes the extended ones, fuse_qlease_flush_work() all of them.
 * Never waits for the writeback. The caller holds a reference on @l. A foreground renewer also holds its inode
 * lock (a fault holds none) with its range lock in INIT, and a fault without
 * FAULT_FLAG_ALLOW_RETRY holds mmap_lock: writeback takes none of them.
 *
 * A full flush is over once every dirty inode was tried. One it did not start,
 * because the connection was congested or more were dirty than were counted,
 * gets FUSE_I_QLEASE_FLUSH_RETRY and is flushed by the next renewal, an
 * extended one keeping FUSE_I_QLEASE_EXTENDED too. Only a failed allocation,
 * where nothing was tried, leaves the flush due. A retry skipped by congestion
 * stays marked, one that started is not repeated.
 *
 * WB_SYNC_NONE writeback skips a dirty folio that is under writeback, which
 * may hold an extension. So an inode flushed for FUSE_I_QLEASE_EXTENDED while
 * its mapping is tagged writeback gets FUSE_I_QLEASE_FLUSH_RETRY too and is
 * flushed by the next renewal as well, once: a retry does not set it again. One
 * is enough.
 * A skip loses the extension only to a writeback that started before the
 * extension dirtied the folio, since a later one carries it. Once that one
 * ended, the next renewal finds the folio clean, or writes it, or meets a later
 * writeback. The exception is a writeback that lasts until the next renewal:
 * the growth then waits for the next full flush.
 *
 * The tag is sampled after the bits are cleared. A writeback that does not
 * carry an extension whose bit was seen started before the extension dirtied
 * the folio; if it still runs when filemap_flush() gets there, it ran at the
 * sample too. Sampled before the clear, it could start in between.
 *
 * @wait for flush_lock, or leave the flush to its holder.
 *
 * Returns the inode references taken, or NULL. They are not dropped here:
 * the last one of an unlinked inode evicts it, which waits for the writeback
 * just started. The caller drops them once its admit has returned, with no
 * lock held (fuse_qlease_renew()).
 */
static struct fuse_qlease_iputs *fuse_qlease_flush(struct fuse_qlease *l,
						     bool all, bool wait)
{
	struct fuse_conn *fc = l->fc;
	struct fuse_qlease_iputs *batch = NULL;
	struct fuse_inode *fi;
	unsigned int n = 0, cap = 0, left = 0, i;
	unsigned long now = jiffies;
	bool tried = false, again = false;

	if (wait) {
		mutex_lock(&l->flush_lock);
	} else {
		/*
		 * A renewal does not wait for a full flush, which can take
		 * seconds: the lease could expire meanwhile. The full flush
		 * then runs this one when it is done. Pairs with the xchg() in
		 * fuse_qlease_flush_work(): one of the two sees the other.
		 */
		WRITE_ONCE(l->flush_missed, true);
		smp_mb();	/* flush_missed before the trylock, see above */
		if (!mutex_trylock(&l->flush_lock))
			return NULL;
		WRITE_ONCE(l->flush_missed, false);
	}
	spin_lock(&fc->qlease_lock);
	list_for_each_entry(fi, &l->inodes, qlease_node) {
		if (!mapping_tagged(fi->inode.i_mapping, PAGECACHE_TAG_DIRTY))
			continue;
		if (fuse_qlease_flush_wanted(fi, all))
			cap++;
		else
			left++;
	}
	spin_unlock(&fc->qlease_lock);
	if (!cap) {
		tried = true;
		goto out;
	}
	batch = kvmalloc(struct_size(batch, inodes, cap), GFP_KERNEL);
	if (!batch)
		goto out;

	tried = true;
	spin_lock(&fc->qlease_lock);
	list_for_each_entry(fi, &l->inodes, qlease_node) {
		struct inode *inode = &fi->inode;

		if (!mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
		    !fuse_qlease_flush_wanted(fi, all))
			continue;
		/* more are wanted than were counted: the next renewal's */
		if (n == cap) {
			set_bit(FUSE_I_QLEASE_FLUSH_RETRY, &fi->state);
			again = true;
			continue;
		}
		inode = igrab(inode);	/* NULL while being evicted */
		if (inode)
			batch->inodes[n++] = inode;
	}
	spin_unlock(&fc->qlease_lock);
	batch->n = n;

	for (i = 0; i < n; i++) {
		struct address_space *mapping = batch->inodes[i]->i_mapping;
		bool extended, retry, wb;

		fi = get_fuse_inode(batch->inodes[i]);
		clear_bit(FUSE_I_WB_SKIPPED, &fi->state);
		/* full barrier: an extension from here on is flushed next time */
		extended = test_and_clear_bit(FUSE_I_QLEASE_EXTENDED,
					      &fi->state);
		retry = test_and_clear_bit(FUSE_I_QLEASE_FLUSH_RETRY,
					   &fi->state);
		/* after the clears, see above */
		wb = mapping_tagged(mapping, PAGECACHE_TAG_WRITEBACK);
		filemap_flush(mapping);	/* WB_SYNC_NONE */
		if (test_bit(FUSE_I_WB_SKIPPED, &fi->state)) {
			/* congested, nothing was started */
			again = true;
			if (all || retry)
				set_bit(FUSE_I_QLEASE_FLUSH_RETRY, &fi->state);
			if (extended)
				set_bit(FUSE_I_QLEASE_EXTENDED, &fi->state);
		} else if (extended && wb) {
			set_bit(FUSE_I_QLEASE_FLUSH_RETRY, &fi->state);
		}
	}
	if (!n) {
		kvfree(batch);
		batch = NULL;
	}
out:
	if (all && tried) {
		spin_lock(&l->lock);
		l->flushed_all_at = now;
		/* skipped ones are dirty still: keep the full flush going */
		if (again)
			WRITE_ONCE(l->written, true);
		spin_unlock(&l->lock);
	}
	mutex_unlock(&l->flush_lock);
	trace_fuse_qlease_flush(l, n, left, all);
	return batch;
}

/*
 * The FUSE_QADMIT_* flags of a renewal sent now. It asks for UG alone while the
 * TSD time left covers the next UG period (RED-60216 D4), which is the granted
 * UG TTL, or two renewal intervals while UG is rejected, and else for TSD too.
 * Either is twice the time to the next renewal, so TSD has half of it left then.
 * @ug_only returns which. A server that reports no TSD TTL is never sent
 * FUSE_QADMIT_TSD, and its renewals count for both halves.
 */
static uint32_t fuse_qlease_renew_flags(struct fuse_qlease *l, bool *ug_only)
{
	uint32_t flags = FUSE_QADMIT_RENEW;
	unsigned long period;

	spin_lock(&l->lock);
	period = l->ug.rejected ? 2 * fuse_qlease_reject_renew() : l->ug.ttl;
	*ug_only = l->split && fuse_qlease_half_valid(&l->tsd) &&
		   fuse_qlease_half_left(&l->tsd) >= period;
	if (l->split && !*ug_only)
		flags |= FUSE_QADMIT_TSD;
	spin_unlock(&l->lock);
	return flags;
}

/*
 * Renew @l through @via, an inode linked to it that the caller holds a
 * reference on, as does it on @l. Single-flight: a foreground caller that
 * finds a renewal in flight sleeps killably until it finished and returns
 * FUSE_QLEASE_WAITED; a background caller returns 0 and leaves it to the
 * renewer.
 *
 * Lock replies and first-admission admits are not serialized with the
 * renewal, so a reply built after the renewal's may have been applied while it
 * was in flight: fuse_qlease_apply_part() orders each half by its voucher
 * seq. The work is armed, and the result chosen, from the resulting lease
 * state. A -EDQUOT request error carries no voucher seqs and always rejects
 * both halves.
 *
 * Returns 0 (TSD is not rejected after the reply, or the reply carried
 * QUOTA_OFF and the lease was left unchanged and unarmed; UG may be rejected,
 * which the caller's next check finds), FUSE_QLEASE_WAITED (another renewer
 * finished), FUSE_QLEASE_RESTART (@via changed owner and was unlinked, or TSD
 * expired while a renewal of UG alone was in flight and its reply carried no
 * newer TSD voucher), -EDQUOT (TSD is rejected after the reply, or the request
 * failed with -EDQUOT), -ERESTARTSYS or the request error.
 *
 * Only a renewal of UG alone returns RESTART for an
 * expired TSD. One that refreshed both returns 0 even when the TTL it was
 * granted has already run out (qlease_max_ttl_ms=0): asking until it has not
 * could repeat for ever. fuse_get_dlm_lock() asks once more at most.
 *
 * A foreground renewer calls this from the grant check of a write or a store
 * fault, with its range lock in INIT. The admit carries FUSE_QADMIT_RENEW
 * either way. The flush's inode references are kept until the admit has
 * returned: the background work then drops them here, and a foreground
 * renewer hands them to fc->qlease_iput_work, which drops them holding no
 * lock.
 */
int fuse_qlease_renew(struct fuse_qlease *l, struct inode *via,
		       bool background)
{
	struct fuse_conn *fc = l->fc;
	struct fuse_qlease_iputs *batch;
	struct fuse_quota_lease ql;
	uint32_t flags;
	bool ug_only, all;
	int err;

	spin_lock(&l->lock);
	if (l->renewing) {
		spin_unlock(&l->lock);
		if (background)
			return 0;
		err = wait_event_killable(l->waitq, !READ_ONCE(l->renewing));
		return err ? err : FUSE_QLEASE_WAITED;
	}
	write_seqcount_begin(&l->seq);
	WRITE_ONCE(l->renewing, true);
	/* writes admitted from here on count toward the next renewal */
	WRITE_ONCE(l->used, false);
	write_seqcount_end(&l->seq);
	spin_unlock(&l->lock);

	/* split changes to true at most, and a full flush does no harm then */
	all = !READ_ONCE(l->split);
	batch = fuse_qlease_flush(l, all, all);
	flags = fuse_qlease_renew_flags(l, &ug_only);
	err = fuse_qlease_send_admit(via, &ql, background, flags);
	/*
	 * A dedicated admit never answers lease_id 0 without an error or
	 * QUOTA_OFF, and a granted lease always has a TTL.
	 */
	if (!err && !(ql.flags & FUSE_QLEASE_QUOTA_OFF) &&
	    (!ql.lease_id ||
	     (!(ql.flags & FUSE_QLEASE_REJECTED) && ql.ttl_ms <= 0)))
		err = -EIO;
	trace_fuse_qlease_renew(l, background, ug_only, err,
				 err ? 0 : ql.flags);

	if (!err && !(ql.flags & FUSE_QLEASE_QUOTA_OFF) &&
	    ql.lease_id != l->lease_id) {
		/*
		 * via was chowned since it linked: unlink it, let it relink.
		 * A link change, so fc->qlease_lock; the lease state is left
		 * alone and renewing is cleared below like on every path.
		 */
		struct fuse_inode *vfi = get_fuse_inode(via);

		spin_lock(&fc->qlease_lock);
		if (fuse_qlease_linked(vfi) == l) {
			fuse_qlease_unlink_locked(vfi);
			refcount_dec(&l->ref);	/* caller still holds one */
		}
		spin_unlock(&fc->qlease_lock);
		err = FUSE_QLEASE_RESTART;
	}

	spin_lock(&l->lock);
	if (!err && (ql.flags & FUSE_QLEASE_QUOTA_OFF)) {
		/*
		 * Reserved here (redfsd sends it only to a session that
		 * started QUOTA OFF, which never renews): leave the lease's
		 * deadline and state alone and arm nothing. The foreground
		 * writer goes ahead; the background work exits.
		 */
	} else if (err == FUSE_QLEASE_RESTART) {
		/* via was unlinked above */
	} else if (!err) {
		/*
		 * TSD may have expired while a renewal of UG alone was in
		 * flight. Its reply carries what is left of redfsd's TSD
		 * voucher: a newer one than ours revives the half.
		 */
		bool revive_tsd = !ug_only || ql.tsd_seq > l->tsd.seq;
		bool changed = fuse_qlease_apply_part(l, &ql, true, revive_tsd);

		trace_fuse_qlease_renew_reply(l, &ql, changed);
		fuse_qlease_set_renew_at(l,
			fuse_qlease_spread_renew(fuse_qlease_next_renew(l)));
		/* arm and answer from the resulting state, not the reply */
		if (l->tsd.rejected) {
			fuse_qlease_arm(l, l->tsd.reject_until);
			err = -EDQUOT;
		} else {
			fuse_qlease_arm(l, l->renew_at);
			/* not after a full renewal, see above */
			if (ug_only && fuse_qlease_half_expired(&l->tsd))
				err = FUSE_QLEASE_RESTART;
		}
	} else if (err == -EDQUOT) {
		/*
		 * No lease part, so no voucher seqs to order it by, and nothing
		 * tells which voucher is full. It answers the newest request
		 * this renewer sent, after a voucher refresh, and a rejection
		 * only shortens admission: apply it to both halves.
		 */
		write_seqcount_begin(&l->seq);
		fuse_qlease_half_reject(&l->ug);
		fuse_qlease_half_reject(&l->tsd);
		write_seqcount_end(&l->seq);
		fuse_qlease_arm(l, l->tsd.reject_until);
	} else {
		/*
		 * Any other error leaves the halves to expire, and the work
		 * armed for the TSD deadline (unmap). Overwrites admitted
		 * after UG expired queue it sooner, see fuse_qlease_kick().
		 */
		fuse_qlease_set_renew_at(l, jiffies +
			msecs_to_jiffies(max(qlease_reject_hold_ms, 100U)));
		fuse_qlease_arm(l, l->tsd.deadline);
	}
	write_seqcount_begin(&l->seq);
	WRITE_ONCE(l->renewing, false);
	write_seqcount_end(&l->seq);
	spin_unlock(&l->lock);
	wake_up_all(&l->waitq);
	/* the write goes ahead even if the TTL it was granted ran out */
	if (!err && !background)
		fuse_qlease_note_written(l);

	if (batch && background) {
		fuse_qlease_put_inodes(batch);
	} else if (batch) {
		llist_add(&batch->node, &fc->qlease_iputs);
		queue_work(system_unbound_wq, &fc->qlease_iput_work);
	}
	return err;
}

/* Pick one linked inode that is not bad to send the admit for; NULL if none */
static struct inode *fuse_qlease_pick_inode(struct fuse_qlease *l)
{
	struct fuse_inode *fi;
	struct inode *inode = NULL;

	spin_lock(&l->fc->qlease_lock);
	list_for_each_entry(fi, &l->inodes, qlease_node) {
		/* a stale inode's nodeid may already name another file */
		if (fuse_is_bad(&fi->inode))
			continue;
		inode = igrab(&fi->inode);
		if (inode)
			break;
	}
	spin_unlock(&l->fc->qlease_lock);
	return inode;
}

/*
 * Add pages @first..@last to the inode's unmap range and queue the work.
 * m->lock is a leaf: the lease work calls this under fc->qlease_lock.
 */
static void fuse_qlease_queue_unmap(struct fuse_qlease_mmap *m,
				     pgoff_t first, pgoff_t last)
{
	spin_lock(&m->lock);
	m->unmap_first = min(m->unmap_first, first);
	m->unmap_last = max(m->unmap_last, last);
	spin_unlock(&m->lock);
	queue_work(system_unbound_wq, &m->unmap_work);
}

/*
 * Unmap every linked inode that is mapped shared-writable. One without mmap
 * state never was, so it has no PTE to clear. fc->qlease_lock keeps each
 * inode linked, and so not evicted, while its work is queued.
 */
static void fuse_qlease_unmap_linked(struct fuse_qlease *l)
{
	struct fuse_qlease_mmap *m;
	struct fuse_inode *fi;

	spin_lock(&l->fc->qlease_lock);
	list_for_each_entry(fi, &l->inodes, qlease_node) {
		m = fuse_qlease_mmap(fi);
		if (m && mapping_writably_mapped(fi->inode.i_mapping))
			fuse_qlease_queue_unmap(m, 0, ULONG_MAX);
	}
	spin_unlock(&l->fc->qlease_lock);
}

/*
 * Queued by the lease work for a linked inode. Eviction cancels it before
 * it frees the mmap state, after unlinking (so the lease work cannot queue
 * it again), so the inode and its mmap state outlive it.
 */
static void fuse_qlease_unmap_work(struct work_struct *work)
{
	struct fuse_qlease_mmap *m = container_of(work,
						   struct fuse_qlease_mmap,
						   unmap_work);
	struct fuse_inode *fi = m->fi;
	pgoff_t first, last;

	spin_lock(&m->lock);
	first = m->unmap_first;
	last = m->unmap_last;
	m->unmap_first = ULONG_MAX;
	m->unmap_last = 0;
	spin_unlock(&m->lock);
	if (first > last)
		return;
	/*
	 * Clear the PTEs so the next store faults through filemap_fault.
	 * For the whole file nr wraps to 0, which unmap_mapping_pages() takes
	 * as "to the end".
	 */
	unmap_mapping_pages(fi->inode.i_mapping, first, last - first + 1,
			    false);
}

/*
 * Fires at renew_at after a renewal or install, at the TSD deadline of an idle
 * lease, at reject_until while TSD is rejected, or when an overwrite queued it
 * (fuse_qlease_kick()). Holds the queued work's reference. While TSD is valid
 * a used lease is renewed, also with UG expired or rejected. Pages are
 * unmapped only once TSD is expired or rejected (RED-60216 D9). A lease with
 * no linked inode is left alone: none is left to renew or unmap, and the
 * superblock may be gone.
 */
static void fuse_qlease_work(struct work_struct *work)
{
	struct fuse_qlease *l = container_of(to_delayed_work(work),
					      struct fuse_qlease, work);
	struct fuse_conn *fc = l->fc;
	bool valid;
	int tries;

	if (!READ_ONCE(fc->connected))
		goto out;

	/* qlease_lock for l->inodes, l->lock for the state (that order) */
	spin_lock(&fc->qlease_lock);
	spin_lock(&l->lock);
	/*
	 * Defensive: a QUOTA OFF session never installs a lease, so no work
	 * runs for one. If it did, it would not renew, flush, unmap or re-arm.
	 */
	if (l->dying || list_empty(&l->inodes) || fuse_qlease_quota_off(fc)) {
		spin_unlock(&l->lock);
		spin_unlock(&fc->qlease_lock);
		goto out;
	}
	valid = fuse_qlease_half_valid(&l->tsd);
	if (valid && !READ_ONCE(l->used)) {
		/* idle, or the deadline moved by a lock reply: wait for it */
		fuse_qlease_arm(l, l->tsd.deadline);
		spin_unlock(&l->lock);
		spin_unlock(&fc->qlease_lock);
		goto out;
	}
	spin_unlock(&l->lock);
	spin_unlock(&fc->qlease_lock);

	for (tries = 0; valid && tries < 4; tries++) {
		struct inode *via = fuse_qlease_pick_inode(l);
		int err;

		if (!via)
			break;
		err = fuse_qlease_renew(l, via, true);
		iput(via);
		if (!err)
			goto out;
		if (err != FUSE_QLEASE_RESTART)
			break;
	}

	if (valid) {
		/* The renewal failed: TSD may still be valid, wait for it */
		spin_lock(&l->lock);
		valid = fuse_qlease_half_valid(&l->tsd);
		if (valid)
			fuse_qlease_arm(l, l->tsd.deadline);
		spin_unlock(&l->lock);
		if (valid)
			goto out;
	}

	/* TSD is expired or rejected */
	trace_fuse_qlease_expire(l);
	fuse_qlease_unmap_linked(l);
out:
	fuse_qlease_put(l);	/* the queued work's reference */
}

/*
 * The full flush, half the TSD TTL after the last one (RED-60216 D2). It starts
 * writeback of every dirty file and sends nothing: the writeback reports the
 * physical usage, and a TSD voucher minted after it reflects that. Independent
 * of the renewal, which can be in flight for seconds and which an unused lease
 * does not send. Holds the queued work's reference.
 *
 * A write marks the lease before it dirties its pages, so a flush in between
 * misses them. The flush therefore runs once more after the last one that saw
 * a write, and stops after one that saw none.
 */
static void fuse_qlease_flush_work(struct work_struct *work)
{
	struct fuse_qlease *l = container_of(to_delayed_work(work),
					      struct fuse_qlease, flush_work);
	struct fuse_qlease_iputs *batch, *tmp;
	unsigned long start = jiffies;
	bool again, due, all = true;
	LLIST_HEAD(batches);

	if (!READ_ONCE(l->fc->connected) || fuse_qlease_quota_off(l->fc))
		goto out;

	spin_lock(&l->lock);
	if (l->dying || !l->split) {
		spin_unlock(&l->lock);
		goto out;
	}
	again = l->written;
	WRITE_ONCE(l->written, false);
	spin_unlock(&l->lock);

	/*
	 * A renewal that finds flush_lock held leaves its flush to this work,
	 * see fuse_qlease_flush(). The next one can find it held by the flush
	 * run for the last one, so look again after each. Flushes slower than
	 * the renewals would keep this going, so it ends once the next full
	 * flush is due: this work cannot run it before it returns, and it
	 * flushes the extended files too.
	 */
	do {
		batch = fuse_qlease_flush(l, all, true);
		if (batch)
			llist_add(&batch->node, &batches);
		all = false;
		if (!xchg(&l->flush_missed, false))
			break;
		spin_lock(&l->lock);
		due = time_after_eq(jiffies,
				    l->flushed_all_at + l->flush_period / 2);
		spin_unlock(&l->lock);
		again |= due;
	} while (!due);

	spin_lock(&l->lock);
	/* the clock did not advance: the flush failed for lack of memory */
	if (again || l->written || time_before(l->flushed_all_at, start))
		fuse_qlease_arm_flush(l);
	spin_unlock(&l->lock);
	llist_for_each_entry_safe(batch, tmp, llist_del_all(&batches), node)
		fuse_qlease_put_inodes(batch);
out:
	fuse_qlease_put(l);	/* the queued work's reference */
}

/*
 * Record an admit error met by a fault that runs with mmap_lock dropped,
 * where it can only return VM_FAULT_RETRY; the retried fault, which holds
 * mmap_lock again, takes the mark and returns VM_FAULT_SIGBUS. -EDQUOT
 * marks at once. Any other error marks only once it has persisted for
 * qlease_mmap_retry_ms; until then the fault keeps being retried.
 */
static void fuse_qlease_set_mark(struct fuse_qlease_mmap *m, int err)
{
	WRITE_ONCE(m->err_at, jiffies);
	/* pairs with the xchg() in fuse_qlease_take_mark() */
	smp_wmb();
	WRITE_ONCE(m->err, err);
}

/* No mmap state: no shared-writable mapping to fault, nothing to record */
void fuse_qlease_mark(struct fuse_inode *fi, int err)
{
	struct fuse_qlease_mmap *m = fuse_qlease_mmap(fi);
	unsigned long since;

	if (!m)
		return;
	if (err == -EDQUOT) {
		fuse_qlease_set_mark(m, -EDQUOT);
		return;
	}
	since = READ_ONCE(m->err_since);
	if (!since)
		WRITE_ONCE(m->err_since, jiffies ?: 1);
	else if (time_after(jiffies, since +
			    msecs_to_jiffies(fuse_qlease_mmap_retry_ms)))
		fuse_qlease_set_mark(m, err);
}

/*
 * An admission went through: a mark not yet taken is stale, since the
 * retried fault would be admitted now too, and a later error starts its
 * retry time anew.
 */
void fuse_qlease_mark_clear(struct fuse_inode *fi)
{
	struct fuse_qlease_mmap *m = fuse_qlease_mmap(fi);

	if (!m)
		return;
	if (READ_ONCE(m->err))
		WRITE_ONCE(m->err, 0);
	if (READ_ONCE(m->err_since))
		WRITE_ONCE(m->err_since, 0);
}

/*
 * Under mmap_lock: a recorded mark becomes one SIGBUS. Only the retried
 * fault is meant to meet it, which comes right back; a mark nobody took
 * (the task was killed, the range unmapped) must not hit an unrelated
 * store later, so one older than a second is dropped. An -EDQUOT mark
 * counts only while TSD is still rejected. Taking a mark, used or
 * not, ends its episode: the next error starts a new retry window. No
 * mmap state means no mark.
 */
bool fuse_qlease_take_mark(struct fuse_inode *fi)
{
	struct fuse_qlease_mmap *m = fuse_qlease_mmap(fi);
	struct fuse_qlease *l;
	int err;

	if (!m || !READ_ONCE(m->err))
		return false;
	err = xchg(&m->err, 0);	/* full barrier */
	if (!err)
		return false;
	WRITE_ONCE(m->err_since, 0);
	if (time_after(jiffies, READ_ONCE(m->err_at) + HZ))
		return false;
	if (err != -EDQUOT)
		return true;
	/* no lease linked: the server gave none, nothing to check */
	rcu_read_lock();
	l = rcu_dereference(fi->qlease);
	if (l) {
		struct fuse_qlease_snap snap;

		fuse_qlease_snapshot(l, &snap);
		if (!snap.tsd.rejected)
			err = 0;
	}
	rcu_read_unlock();
	return err != 0;
}

/*
 * One-shot admission token, the success twin of the error mark. A fault
 * that admitted with mmap_lock dropped returns VM_FAULT_RETRY, and the
 * retried fault and its page_mkwrite require a valid lease again. If the
 * lease went invalid in between (a short TTL lapsed, or a reserved
 * QUOTA_OFF reply that changes no lease), they would admit again, with no
 * bound on the loop. So each admission lets one store through even if the
 * lease lapsed before the refault. The token is per inode and expires after
 * a second, like a mark, so it over-admits by at most one TTL, which the
 * design already bounds. No mmap state means no token.
 */
void fuse_qlease_mark_admitted(struct fuse_inode *fi)
{
	struct fuse_qlease_mmap *m = fuse_qlease_mmap(fi);

	if (!m)
		return;
	/* pairs with the xchg() in fuse_qlease_take_admitted() */
	WRITE_ONCE(m->admitted_at, jiffies ?: 1);
}

/* Whether @at is a token recorded no longer than a second ago */
static bool fuse_qlease_admitted_fresh(unsigned long at)
{
	return at && !time_after(jiffies, at + HZ);
}

/*
 * Whether a fresh admission token is pending, without taking it: the fault
 * fast path, under mmap_lock, lets the retried fault map the page, and
 * page_mkwrite takes the token for the store.
 */
bool fuse_qlease_admitted_recent(struct fuse_inode *fi)
{
	struct fuse_qlease_mmap *m = fuse_qlease_mmap(fi);

	return m && fuse_qlease_admitted_fresh(READ_ONCE(m->admitted_at));
}

/* Take the admission token: true for one store when it was fresh */
static bool fuse_qlease_take_admitted(struct fuse_inode *fi)
{
	struct fuse_qlease_mmap *m = fuse_qlease_mmap(fi);
	unsigned long at;

	if (!m || !READ_ONCE(m->admitted_at))
		return false;
	at = xchg(&m->admitted_at, 0);	/* full barrier */
	return fuse_qlease_admitted_fresh(at);
}

/*
 * The writeback-cache page_mkwrite, under mmap_lock (or the per-VMA lock),
 * after the WRITE grant was verified, with the folio not locked yet. Never
 * sends or waits: with a lease whose TSD half is valid the page may be dirtied;
 * otherwise the page is unmapped here, so that the store refaults through
 * fuse_filemap_fault(), which admits with mmap_lock dropped. The unmap may
 * sleep on i_mmap_rwsem, which nests inside mmap_lock as in any fault, and
 * waits on nothing else. Returns 0, VM_FAULT_SIGBUS or VM_FAULT_NOPAGE.
 */
vm_fault_t fuse_qlease_page_mkwrite(struct inode *inode, pgoff_t index)
{
	struct fuse_inode *fi = get_fuse_inode(inode);
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_qlease_mmap *m;

	if (!fc->quota_lease)
		return 0;
	if (fuse_qlease_quota_off(fc))
		return 0;

	/*
	 * A valid lease, or the token of the admission that sent this store
	 * back through the fault (fuse_qlease_mark_admitted()): one store
	 * goes through even if the lease lapsed since.
	 */
	if (fuse_qlease_valid_use(fi, true) || fuse_qlease_take_admitted(fi)) {
		fuse_qlease_mark_clear(fi);
		return 0;
	}

	if (fuse_qlease_take_mark(fi))
		return VM_FAULT_SIGBUS;
	/*
	 * fuse_file_mmap() allocated the mmap state for the shared-writable
	 * mapping this store came through, so it cannot be missing here; if
	 * it were, the mark above would never be recorded for this inode.
	 */
	m = fuse_qlease_mmap(fi);
	if (WARN_ON_ONCE(!m))
		return VM_FAULT_SIGBUS;
	/*
	 * The PTE stays read-only after NOPAGE, so until it is gone this store
	 * comes back here. Clear it now rather than from the unmap work: a
	 * store would otherwise spin through page_mkwrite under mmap_lock
	 * until the workqueue ran. Shared mappings only; a private COW copy
	 * is not the file's page.
	 */
	unmap_mapping_pages(inode->i_mapping, index, 1, false);
	return VM_FAULT_NOPAGE;
}
