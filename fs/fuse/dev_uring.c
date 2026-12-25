// SPDX-License-Identifier: GPL-2.0
/*
 * FUSE: Filesystem in Userspace
 * Copyright (c) 2023-2024 DataDirect Networks.
 */

#include "fuse_i.h"
#include "dev_uring_i.h"
#include "fuse_dev_i.h"
#include "fuse_trace.h"

#include <linux/fs.h>
#include <linux/hash.h>
#include <linux/io_uring/cmd.h>
#include <linux/page-flags.h>
#include <linux/task_work.h>

static bool __read_mostly enable_uring;
module_param(enable_uring, bool, 0644);
MODULE_PARM_DESC(enable_uring,
		 "Enable userspace communication through io-uring");

#define FUSE_URING_IOV_SEGS 2 /* header and payload */
#define FUSE_RING_HEADER_PG 0
#define FUSE_RING_PAYLOAD_PG 1

/* Threshold that determines if a better queue should be searched for */
#define FUSE_URING_Q_THRESHOLD 2

/* Number of (re)tries to find a better queue */
#define FUSE_URING_Q_TRIES 3

/* redfs only to allow patch backports */
#define IO_URING_F_TASK_DEAD (1 << 13)

#ifndef io_uring_cmd_to_pdu
static inline void io_uring_cmd_private_sz_check(size_t cmd_sz)
{
	BUILD_BUG_ON(cmd_sz > sizeof_field(struct io_uring_cmd, pdu));
}
/* red specific backport */
#define io_uring_cmd_to_pdu(cmd, pdu_type) ( \
	io_uring_cmd_private_sz_check(sizeof(pdu_type)), \
	((pdu_type *)&(cmd)->pdu) \
)
#endif

/*
 * Send each foreground request to the least loaded io-uring queue of the
 * submitting CPU's NUMA node, by bytes in flight, instead of the queue the
 * CPU maps to. Background requests keep the map while they are for one file,
 * and spread otherwise, see fuse_uring_select_background(). On by default;
 * queue_balance=0 restores the map for all requests.
 */
static bool __read_mostly queue_balance = true;
module_param(queue_balance, bool, 0644);
MODULE_PARM_DESC(queue_balance,
		 "Pick io-uring queues of the NUMA node by load instead of by CPU (default on)");

/* Fixed cost of a request on top of its bytes, about one page copy */
#define FUSE_URING_REQ_LOAD 4096

/*
 * A foreground request stays on the submitting CPU's queue while that queue
 * holds no more than this, a couple of small requests, so that metadata
 * requests keep their locality and large requests still spread.
 */
#define FUSE_URING_OWN_LOAD_MAX (FUSE_URING_REQ_LOAD * FUSE_URING_Q_THRESHOLD)

/* Queues for the background requests of one file when there are many files */
#define FUSE_URING_BG_FILE_QUEUES 2

/* How long after a change of file background requests count as for many files */
#define FUSE_URING_BG_SWITCH_WINDOW (HZ / 10)

static void fuse_uring_charge(struct fuse_ring_queue *queue,
			      struct fuse_req *req)
{
	struct fuse_args *args = req->args;
	unsigned int load = FUSE_URING_REQ_LOAD +
		fuse_len_args(args->in_numargs,
			      (struct fuse_arg *)args->in_args) +
		fuse_len_args(args->out_numargs, args->out_args);

	lockdep_assert_held(&queue->lock);
	req->ring_load = load;
	WRITE_ONCE(queue->load, queue->load + load);
}

static void fuse_uring_uncharge(struct fuse_ring_queue *queue,
				struct fuse_req *req)
{
	lockdep_assert_held(&queue->lock);
	WRITE_ONCE(queue->load, queue->load - req->ring_load);
	req->ring_load = 0;
}

bool fuse_uring_enabled(void)
{
	return enable_uring;
}

struct fuse_uring_pdu {
	struct fuse_ring_ent *ent;
};

static const struct fuse_iqueue_ops fuse_io_uring_ops;

static void uring_cmd_set_ring_ent(struct io_uring_cmd *cmd,
				   struct fuse_ring_ent *ring_ent)
{
	struct fuse_uring_pdu *pdu =
		io_uring_cmd_to_pdu(cmd, struct fuse_uring_pdu);

	pdu->ent = ring_ent;
}

static struct fuse_ring_ent *uring_cmd_to_ring_ent(struct io_uring_cmd *cmd)
{
	struct fuse_uring_pdu *pdu =
		io_uring_cmd_to_pdu(cmd, struct fuse_uring_pdu);

	return pdu->ent;
}

/*
 * With the writeback cache, some entries of a queue are critical entries, used
 * only by uring_critical requests. Other requests, foreground and background,
 * might wait in userspace on DLM revokes, which wait on page invalidation,
 * which waits on writeback and page reads - if they held all entries, the
 * critical requests could not be sent and none of them would complete.
 *
 * The critical entries are a quarter of the entries, but at least 2.
 * Non-critical requests share the rest, but always keep at least one entry,
 * and always leave at least one critical entry when there are 2 or more.
 */
#define FUSE_URING_MIN_CRITICAL	2U

static unsigned int fuse_uring_nr_critical(struct fuse_ring_queue *queue)
{
	if (queue->nr_ents < 2)
		return 0;

	return min(max(queue->nr_ents / 4, FUSE_URING_MIN_CRITICAL),
		   queue->nr_ents - 1);
}

static unsigned int fuse_uring_max_noncritical(struct fuse_ring_queue *queue)
{
	return max(queue->nr_ents - fuse_uring_nr_critical(queue), 1U);
}

static bool fuse_uring_req_critical(struct fuse_req *req)
{
	return req->fm->fc->writeback_cache &&
	       req->args && req->args->uring_critical;
}

static bool fuse_uring_req_fg_noncritical(struct fuse_req *req)
{
	return req->fm->fc->writeback_cache &&
	       !test_bit(FR_BACKGROUND, &req->flags) &&
	       !fuse_uring_req_critical(req);
}

/* Whether the bg budget has room for one more request. */
static bool fuse_uring_bg_budget(struct fuse_conn *fc)
{
	lockdep_assert_held(&fc->bg_lock);

	return fc->active_background < fc->max_background;
}

/*
 * Allow one bg request per queue, ignoring global fc limits.
 * This prevents a single queue from consuming all resources and
 * eliminates the need for remote queue wake-ups when global
 * limits are met but this queue has no more waiting requests.
 *
 * Critical bg requests wait on their own list, so they never wait
 * behind non-critical bg requests, and are admitted first. They are
 * subject to the bg limits, but one critical bg request per queue is
 * always allowed. It is not counted in the non-critical limit and can
 * use the critical entries, so critical bg requests always progress.
 */
static void fuse_uring_flush_queue_bg_crit(struct fuse_ring_queue *queue)
{
	struct fuse_conn *fc = queue->ring->fc;

	lockdep_assert_held(&queue->lock);
	lockdep_assert_held(&fc->bg_lock);

	while (fuse_uring_bg_budget(fc) || !queue->active_bg_critical) {
		struct list_head *to = &queue->fuse_req_prio_queue;
		struct fuse_req *req;

		/* promoted requests first, each list in order */
		req = list_first_entry_or_null(&queue->fuse_req_bg_crit_prio_queue,
					       struct fuse_req, list);
		if (!req) {
			req = list_first_entry_or_null(&queue->fuse_req_bg_crit_queue,
						       struct fuse_req, list);
			to = &queue->fuse_req_queue;
		}
		if (!req)
			break;

		fc->active_background++;
		queue->active_background++;
		set_bit(FR_URING_CRITICAL, &req->flags);
		queue->active_bg_critical++;
		list_move_tail(&req->list, to);
	}
}

/*
 * Priority requests given an entry in a row while fuse_req_queue waits. Then
 * the head of fuse_req_queue gets the next one, so a stream of synchronous
 * critical requests, such as buffered reads that miss the cache, cannot stop
 * writeback.
 */
#define FUSE_URING_PRIO_BURST	4

/*
 * The next request for an entry: requests a task is blocked on first, then
 * the rest, each in the order queued. After FUSE_URING_PRIO_BURST priority
 * requests in a row, one from fuse_req_queue goes first.
 */
static struct fuse_req *fuse_uring_next_queued(struct fuse_ring_queue *queue)
{
	struct fuse_req *prio, *req;

	lockdep_assert_held(&queue->lock);

	prio = list_first_entry_or_null(&queue->fuse_req_prio_queue,
					struct fuse_req, list);
	req = list_first_entry_or_null(&queue->fuse_req_queue,
				       struct fuse_req, list);
	if (prio && (!req || queue->prio_streak < FUSE_URING_PRIO_BURST))
		return prio;
	return req;
}

/*
 * Whether the first non-critical bg request can be admitted now. With the
 * writeback cache it also needs a free non-critical slot, which it shares
 * with foreground requests, see fuse_uring_max_noncritical().
 */
static bool fuse_uring_bg_admissible(struct fuse_ring_queue *queue)
{
	struct fuse_conn *fc = queue->ring->fc;

	lockdep_assert_held(&queue->lock);
	lockdep_assert_held(&fc->bg_lock);

	return (fuse_uring_bg_budget(fc) ||
		!queue->active_background) &&
	       (!fc->writeback_cache || queue->stopped ||
		queue->active_noncritical < fuse_uring_max_noncritical(queue)) &&
	       !list_empty(&queue->fuse_req_bg_queue);
}

static void fuse_uring_admit_bg(struct fuse_ring_queue *queue)
{
	struct fuse_conn *fc = queue->ring->fc;
	struct fuse_req *req;

	req = list_first_entry(&queue->fuse_req_bg_queue, struct fuse_req,
			       list);
	fc->active_background++;
	queue->active_background++;
	if (fc->writeback_cache) {
		set_bit(FR_URING_NONCRIT, &req->flags);
		queue->active_noncritical++;
	}

	list_move_tail(&req->list, &queue->fuse_req_queue);
}

/*
 * Whether the first waiting foreground request can be admitted now. A stopped
 * queue keeps the non-critical limit: it dispatches nothing, so admitting more
 * would not drain them, and abort ends the waiting requests.
 */
static bool fuse_uring_fg_admissible(struct fuse_ring_queue *queue)
{
	lockdep_assert_held(&queue->lock);

	return queue->active_noncritical < fuse_uring_max_noncritical(queue) &&
	       !list_empty(&queue->fuse_req_fg_queue);
}

static void fuse_uring_admit_fg(struct fuse_ring_queue *queue)
{
	struct fuse_req *req;

	req = list_first_entry(&queue->fuse_req_fg_queue, struct fuse_req,
			       list);
	set_bit(FR_URING_NONCRIT, &req->flags);
	queue->active_noncritical++;

	/*
	 * A task is blocked on it, so it goes ahead of the writeback backlog.
	 * Behind it, it would also hold its non-critical slot for as long as
	 * the backlog lasts, seconds after a flush, and a few DLM lock requests
	 * would keep every other foreground request, such as the renewal of a
	 * quota lease, from being admitted. It may block in userspace, so it
	 * stays counted as non-critical and never holds a critical entry.
	 */
	set_bit(FR_URING_PRIO, &req->flags);
	list_move_tail(&req->list, &queue->fuse_req_prio_queue);
}

/*
 * Admits foreground requests only, without bg_lock. Used when a foreground
 * request arrives, and when a slot is freed while no bg request waits on the
 * queue, so there is nothing to contend with.
 */
static void fuse_uring_flush_queue_fg(struct fuse_ring_queue *queue)
{
	while (fuse_uring_fg_admissible(queue))
		fuse_uring_admit_fg(queue);
}

/*
 * Admits waiting requests of both kinds into the free slots. Used whenever a
 * bg request arrives, a slot is freed while bg requests wait, slots are added,
 * or the queue stops.
 *
 * Foreground and non-critical bg requests share the non-critical slots. When
 * both kinds can take a free slot, the slot goes to the kind that did not get
 * the previous contested slot. While a request of either kind can be admitted,
 * it is therefore admitted within two non-critical completions on its queue,
 * however long the other kind keeps its list full. A bg request that the bg
 * budget holds back cannot take a slot, and does not count as contending.
 */
static void fuse_uring_flush_queue(struct fuse_ring_queue *queue)
{
	fuse_uring_flush_queue_bg_crit(queue);

	for (;;) {
		bool fg = fuse_uring_fg_admissible(queue);
		bool bg = fuse_uring_bg_admissible(queue);

		if (fg && bg) {
			bg = queue->noncrit_bg_turn;
			fg = !bg;
			queue->noncrit_bg_turn = !queue->noncrit_bg_turn;
		}

		if (fg)
			fuse_uring_admit_fg(queue);
		else if (bg)
			fuse_uring_admit_bg(queue);
		else
			break;
	}
}

/*
 * Undo the queue counting of an admitted request, and admit waiting requests
 * into the freed slots. Requests that were never admitted are not counted.
 *
 * Every caller ends the request with fuse_request_end() afterwards, which
 * gives back the bg budget of a bg request. When bg requests wait on this
 * queue, the budget is given back here instead, before the freed slot is
 * handed on: fuse_request_end() may run only after a whole batch of
 * completions, from task work.
 */
static void fuse_uring_end_active(struct fuse_ring_queue *queue,
				   struct fuse_req *req)
{
	struct fuse_conn *fc = queue->ring->fc;
	bool noncritical, background;

	lockdep_assert_held(&queue->lock);

	noncritical = test_and_clear_bit(FR_URING_NONCRIT, &req->flags);
	if (noncritical)
		queue->active_noncritical--;

	background = test_bit(FR_BACKGROUND, &req->flags);
	if (background) {
		queue->active_background--;
		if (test_and_clear_bit(FR_URING_CRITICAL, &req->flags))
			queue->active_bg_critical--;
	}

	if (!noncritical && !background)
		return;

	/* Without waiting bg requests there is no contention, and no bg_lock. */
	if (list_empty(&queue->fuse_req_bg_queue) &&
	    list_empty(&queue->fuse_req_bg_crit_queue) &&
	    list_empty(&queue->fuse_req_bg_crit_prio_queue)) {
		fuse_uring_flush_queue_fg(queue);
		return;
	}

	spin_lock(&fc->bg_lock);
	if (background) {
		fc->active_background--;
		set_bit(FR_URING_BG_RETURNED, &req->flags);
	}
	fuse_uring_flush_queue(queue);
	spin_unlock(&fc->bg_lock);
}

static void __fuse_uring_req_end(struct fuse_ring_ent *ent,
				 struct fuse_req *req, int error)
{
	struct fuse_ring_queue *queue = ent->queue;

	lockdep_assert_not_held(&queue->lock);
	spin_lock(&queue->lock);
	ent->fuse_req = NULL;
	queue->nr_reqs--;
	fuse_uring_uncharge(queue, req);
	list_del_init(&req->list);
	fuse_uring_end_active(queue, req);
	spin_unlock(&queue->lock);

	if (error)
		req->out.h.error = error;

	clear_bit(FR_SENT, &req->flags);
}

static void fuse_uring_req_end(struct fuse_ring_ent *ent, struct fuse_req *req,
			       int error)
{
	__fuse_uring_req_end(ent, req, error);
	fuse_request_end(req);
}

static void fuse_uring_req_end_work(struct callback_head *work)
{
	struct fuse_req *req = container_of(work, struct fuse_req,
					    ring_end_work);

	fuse_request_end(req);
}

/*
 * On the commit path ->uring_cmd() runs with ctx->uring_lock held by
 * io_uring_enter(). fuse_request_end() wakes the request submitter, which
 * typically preempts the ring task right away (same CPU) - while the mutex
 * is still held. Defer the completion to task work, which runs once the
 * submission path has released the lock (in io_cqring_wait() or on return
 * to userspace), so the ring task can finish its critical section first.
 */
static void fuse_uring_req_end_deferred(struct fuse_ring_ent *ent,
					struct fuse_req *req, int error,
					unsigned int issue_flags)
{
	__fuse_uring_req_end(ent, req, error);

	if (!(issue_flags & IO_URING_F_UNLOCKED)) {
		init_task_work(&req->ring_end_work, fuse_uring_req_end_work);
		if (!task_work_add(current, &req->ring_end_work, TWA_RESUME))
			return;
	}

	fuse_request_end(req);
}

/* Abort all list queued request on the given ring queue */
static void fuse_uring_abort_end_queue_requests(struct fuse_ring_queue *queue)
{
	struct fuse_req *req;
	LIST_HEAD(req_list);

	spin_lock(&queue->lock);
	list_splice_init(&queue->fuse_req_prio_queue, &queue->fuse_req_queue);
	list_for_each_entry(req, &queue->fuse_req_queue, list) {
		clear_bit(FR_PENDING, &req->flags);
		if (test_and_clear_bit(FR_URING_NONCRIT, &req->flags))
			queue->active_noncritical--;
	}
	list_for_each_entry(req, &queue->fuse_req_fg_queue, list)
		clear_bit(FR_PENDING, &req->flags);
	list_splice_init(&queue->fuse_req_queue, &req_list);
	list_splice_init(&queue->fuse_req_fg_queue, &req_list);
	queue->nr_reqs = 0;
	WRITE_ONCE(queue->load, 0);
	spin_unlock(&queue->lock);

	/* must not hold queue lock to avoid order issues with fi->lock */
	fuse_dev_end_requests(&req_list);
}

static void fuse_uring_dispatch_pending(struct fuse_ring_queue *queue);

/*
 * Move the background requests of each ring queue to its request queues.
 * The queues are not stopped, so redfsd can still commit the replies.
 * fuse_flush_requests() waits for these replies on unmount, so the requests
 * the flush admits are handed to the idle entries. A stopped queue is about
 * to end them, so they are left where they are.
 */
void fuse_uring_flush_bg(struct fuse_conn *fc)
{
	int qid;
	struct fuse_ring_queue *queue;
	struct fuse_ring *ring = fc->ring;
	bool stopped;

	if (!ring)
		return;

	for (qid = 0; qid < ring->max_nr_queues; qid++) {
		queue = READ_ONCE(ring->queues[qid]);
		if (!queue)
			continue;

		WARN_ON_ONCE(ring->fc->max_background != UINT_MAX);
		spin_lock(&queue->lock);
		spin_lock(&fc->bg_lock);
		fuse_uring_flush_queue(queue);
		spin_unlock(&fc->bg_lock);
		stopped = queue->stopped;
		spin_unlock(&queue->lock);

		if (!stopped)
			fuse_uring_dispatch_pending(queue);
	}
}

/*
 * Stop each ring queue. A stopped queue accepts no new request and rejects
 * every commit. It also admits background requests over the non-critical
 * limit, so the abort calls this before fuse_uring_flush_bg().
 */
void fuse_uring_set_stopped(struct fuse_conn *fc)
{
	int qid;
	struct fuse_ring_queue *queue;
	struct fuse_ring *ring = fc->ring;

	if (!ring)
		return;

	for (qid = 0; qid < ring->max_nr_queues; qid++) {
		queue = READ_ONCE(ring->queues[qid]);
		if (!queue)
			continue;

		spin_lock(&queue->lock);
		queue->stopped = true;
		spin_unlock(&queue->lock);
	}
}

static bool ent_list_request_expired(struct fuse_conn *fc, struct list_head *list)
{
	struct fuse_ring_ent *ent;
	struct fuse_req *req;

	ent = list_first_entry_or_null(list, struct fuse_ring_ent, list);
	if (!ent)
		return false;

	req = ent->fuse_req;

	return time_is_before_jiffies(req->create_time +
				      fc->timeout.req_timeout);
}

bool fuse_uring_request_expired(struct fuse_conn *fc)
{
	struct fuse_ring *ring = fc->ring;
	struct fuse_ring_queue *queue;
	int qid;

	if (!ring)
		return false;

	for (qid = 0; qid < ring->max_nr_queues; qid++) {
		queue = READ_ONCE(ring->queues[qid]);
		if (!queue)
			continue;

		spin_lock(&queue->lock);
		if (fuse_request_expired(fc, &queue->fuse_req_queue) ||
		    fuse_request_expired(fc, &queue->fuse_req_prio_queue) ||
		    fuse_request_expired(fc, &queue->fuse_req_bg_queue) ||
		    fuse_request_expired(fc, &queue->fuse_req_bg_crit_queue) ||
		    fuse_request_expired(fc, &queue->fuse_req_bg_crit_prio_queue) ||
		    fuse_request_expired(fc, &queue->fuse_req_fg_queue) ||
		    ent_list_request_expired(fc, &queue->ent_w_req_queue) ||
		    ent_list_request_expired(fc, &queue->ent_in_userspace)) {
			spin_unlock(&queue->lock);
			return true;
		}
		spin_unlock(&queue->lock);
	}

	return false;
}

/*
 * Copy from memmap.c, should be exported
 */
static void io_pages_free(struct page ***pages, int npages)
{
	struct page **page_array = *pages;

	if (!page_array)
		return;

	unpin_user_pages(page_array, npages);
	kvfree(page_array);
	*pages = NULL;
}

static void fuse_ring_destruct_q_map(struct fuse_queue_map *q_map)
{
	free_cpumask_var(q_map->registered_q_mask);
	kfree(q_map->cpu_to_qid);
}

static void fuse_uring_destruct_q_masks(struct fuse_ring *ring)
{
	int node;

	fuse_ring_destruct_q_map(&ring->q_map);

	if (ring->numa_q_map) {
		for (node = 0; node < ring->nr_numa_nodes; node++)
			fuse_ring_destruct_q_map(&ring->numa_q_map[node]);
		kfree(ring->numa_q_map);
	}
}

void fuse_uring_destruct(struct fuse_conn *fc)
{
	struct fuse_ring *ring = fc->ring;
	int qid;

	if (!ring)
		return;

	for (qid = 0; qid < ring->max_nr_queues; qid++) {
		struct fuse_ring_queue *queue = ring->queues[qid];
		struct fuse_ring_ent *ent, *next;

		if (!queue)
			continue;

		WARN_ON(!list_empty(&queue->ent_avail_queue));
		WARN_ON(!list_empty(&queue->ent_w_req_queue));
		WARN_ON(!list_empty(&queue->ent_commit_queue));
		WARN_ON(!list_empty(&queue->ent_in_userspace));

		list_for_each_entry_safe(ent, next, &queue->ent_released,
					 list) {
			list_del_init(&ent->list);
			io_pages_free(&ent->header_pages, ent->nr_header_pages);
			io_pages_free(&ent->payload_pages,
				      ent->nr_payload_pages);
			kfree(ent);
		}

		kfree(queue->fpq.processing);
		kfree(queue);
		ring->queues[qid] = NULL;
	}

	fuse_uring_destruct_q_masks(ring);
	kfree(ring->queues);
	kfree(ring);
	fc->ring = NULL;
}

static int fuse_uring_init_q_map(struct fuse_queue_map *q_map, size_t nr_cpu)
{
	if (!zalloc_cpumask_var(&q_map->registered_q_mask, GFP_KERNEL_ACCOUNT))
		return -ENOMEM;

	q_map->cpu_to_qid = kcalloc(nr_cpu, sizeof(*q_map->cpu_to_qid),
				    GFP_KERNEL_ACCOUNT);
	if (!q_map->cpu_to_qid)
		return -ENOMEM;

	return 0;
}

static int fuse_uring_create_q_masks(struct fuse_ring *ring, size_t nr_queues)
{
	int err, node;

	err = fuse_uring_init_q_map(&ring->q_map, nr_queues);
	if (err)
		return err;

	ring->numa_q_map = kcalloc(ring->nr_numa_nodes,
				   sizeof(*ring->numa_q_map),
				   GFP_KERNEL_ACCOUNT);
	if (!ring->numa_q_map)
		return -ENOMEM;
	for (node = 0; node < ring->nr_numa_nodes; node++) {
		err = fuse_uring_init_q_map(&ring->numa_q_map[node],
					    nr_queues);
		if (err)
			return err;
	}
	return 0;
}

/*
 * Basic ring setup for this connection based on the provided configuration
 */
static struct fuse_ring *fuse_uring_create(struct fuse_conn *fc)
{
	struct fuse_ring *ring;
	size_t nr_queues = num_possible_cpus();
	struct fuse_ring *res = NULL;
	size_t max_payload_size;
	int err;

	ring = kzalloc(sizeof(*fc->ring), GFP_KERNEL_ACCOUNT);
	if (!ring)
		return NULL;

	ring->nr_numa_nodes = num_online_nodes();

	ring->queues = kcalloc(nr_queues, sizeof(struct fuse_ring_queue *),
			       GFP_KERNEL_ACCOUNT);
	if (!ring->queues)
		goto out_err;

	max_payload_size = max(FUSE_MIN_READ_BUFFER, fc->max_write);
	max_payload_size = max(max_payload_size, fc->max_pages * PAGE_SIZE);

	err = fuse_uring_create_q_masks(ring, nr_queues);
	if (err)
		goto out_err;

	spin_lock(&fc->lock);
	if (fc->ring) {
		/* race, another thread created the ring in the meantime */
		spin_unlock(&fc->lock);
		res = fc->ring;
		goto out_err;
	}

	init_waitqueue_head(&ring->stop_waitq);

	ring->max_nr_queues = nr_queues;
	ring->fc = fc;
	ring->max_payload_sz = max_payload_size;
	smp_store_release(&fc->ring, ring);

	spin_unlock(&fc->lock);
	return ring;

out_err:
	fuse_uring_destruct_q_masks(ring);
	kfree(ring->queues);
	kfree(ring);
	return res;
}

static void fuse_uring_cpu_qid_mapping(struct fuse_ring *ring, int qid,
				       struct fuse_queue_map *q_map,
				       int node)
{
	int cpu, qid_idx, mapping_count = 0;
	size_t nr_queues;

	cpumask_set_cpu(qid, q_map->registered_q_mask);
	nr_queues = cpumask_weight(q_map->registered_q_mask);
	for (cpu = 0; cpu < ring->max_nr_queues; cpu++) {
		if (node != -1 && cpu_to_node(cpu) != node)
			continue;

		qid_idx = mapping_count % nr_queues;
		q_map->cpu_to_qid[cpu] = cpumask_nth(qid_idx,
						     q_map->registered_q_mask);
		mapping_count++;
		pr_debug("%s node=%d qid=%d qid_idx=%d nr_queues=%zu %d->%d\n",
			 __func__, node, qid, qid_idx, nr_queues, cpu,
			 q_map->cpu_to_qid[cpu]);
	}
}

static struct fuse_ring_queue *fuse_uring_create_queue(struct fuse_ring *ring,
						       int qid)
{
	struct fuse_conn *fc = ring->fc;
	struct fuse_ring_queue *queue;
	struct list_head *pq;
	int node;

	queue = kzalloc(sizeof(*queue), GFP_KERNEL_ACCOUNT);
	if (!queue)
		return NULL;
	pq = kcalloc(FUSE_PQ_HASH_SIZE, sizeof(struct list_head), GFP_KERNEL);
	if (!pq) {
		kfree(queue);
		return NULL;
	}

	queue->qid = qid;
	queue->ring = ring;
	spin_lock_init(&queue->lock);

	INIT_LIST_HEAD(&queue->ent_avail_queue);
	INIT_LIST_HEAD(&queue->ent_commit_queue);
	INIT_LIST_HEAD(&queue->ent_w_req_queue);
	INIT_LIST_HEAD(&queue->ent_in_userspace);
	INIT_LIST_HEAD(&queue->fuse_req_queue);
	INIT_LIST_HEAD(&queue->fuse_req_prio_queue);
	INIT_LIST_HEAD(&queue->fuse_req_bg_queue);
	INIT_LIST_HEAD(&queue->fuse_req_bg_crit_queue);
	INIT_LIST_HEAD(&queue->fuse_req_bg_crit_prio_queue);
	INIT_LIST_HEAD(&queue->fuse_req_fg_queue);
	INIT_LIST_HEAD(&queue->ent_released);

	queue->fpq.processing = pq;
	fuse_pqueue_init(&queue->fpq);

	spin_lock(&fc->lock);
	if (ring->queues[qid]) {
		spin_unlock(&fc->lock);
		kfree(queue->fpq.processing);
		kfree(queue);
		return ring->queues[qid];
	}

	/*
	 * write_once and lock as the caller mostly doesn't take the lock at all
	 */
	WRITE_ONCE(ring->queues[qid], queue);

	/* Static mapping from cpu to per numa queues */
	node = cpu_to_node(qid);
	fuse_uring_cpu_qid_mapping(ring, qid, &ring->numa_q_map[node], node);

	/*
	 * smp_store_release, as the variable is read without fc->lock and
	 * we need to avoid compiler re-ordering of updating the nr_queues
	 * and setting ring->numa_queues[node].cpu_to_qid above
	 */
	smp_store_release (&ring->numa_q_map[node].nr_queues,
			   ring->numa_q_map[node].nr_queues + 1);

	/* global mapping */
	fuse_uring_cpu_qid_mapping(ring, qid, &ring->q_map, -1);

	spin_unlock(&fc->lock);

	return queue;
}

static void fuse_uring_stop_fuse_req_end(struct fuse_req *req)
{
	clear_bit(FR_SENT, &req->flags);
	req->out.h.error = -ECONNABORTED;
	fuse_request_end(req);
}

/*
 * Release a request/entry on connection tear down
 */
static void fuse_uring_entry_teardown(struct fuse_ring_ent *ent, int issue_flags)
{
	struct fuse_req *req;
	struct io_uring_cmd *cmd;
	ssize_t queue_refs;
	struct fuse_ring_queue *queue = ent->queue;

	spin_lock(&queue->lock);
	cmd = ent->cmd;
	ent->cmd = NULL;
	req = ent->fuse_req;
	ent->fuse_req = NULL;
	if (req) {
		/* remove entry from queue->fpq->processing */
		list_del_init(&req->list);
		if (test_and_clear_bit(FR_URING_NONCRIT, &req->flags))
			queue->active_noncritical--;
	}
	queue->nr_ents--;

	/*
	 * The entry must not be freed immediately, due to access of direct
	 * pointer access of entries through IO_URING_F_CANCEL - there is a risk
	 * of race between daemon termination (which triggers IO_URING_F_CANCEL
	 * and accesses entries without checking the list state first
	 */
	list_move(&ent->list, &queue->ent_released);
	ent->state = FRRS_RELEASED;
	spin_unlock(&queue->lock);

	if (cmd)
		io_uring_cmd_done(cmd, -ENOTCONN, 0, issue_flags);

	if (req)
		fuse_uring_stop_fuse_req_end(req);

	queue_refs = atomic_dec_return(&queue->ring->queue_refs);
	WARN_ON_ONCE(queue_refs < 0);
}

static void fuse_uring_stop_list_entries(struct list_head *head,
					 struct fuse_ring_queue *queue,
					 enum fuse_ring_req_state exp_state)
{
	struct fuse_ring_ent *ent, *next;
	LIST_HEAD(to_teardown);

	spin_lock(&queue->lock);
	list_for_each_entry_safe(ent, next, head, list) {
		if (ent->state != exp_state) {
			pr_warn("entry teardown qid=%d state=%d expected=%d",
				queue->qid, ent->state, exp_state);
			continue;
		}

		ent->state = FRRS_TEARDOWN;
		list_move(&ent->list, &to_teardown);
	}
	spin_unlock(&queue->lock);

	/* no queue lock to avoid lock order issues */
	list_for_each_entry_safe(ent, next, &to_teardown, list)
		fuse_uring_entry_teardown(ent, IO_URING_F_UNLOCKED);
}

static void fuse_uring_teardown_entries(struct fuse_ring_queue *queue)
{
	fuse_uring_stop_list_entries(&queue->ent_in_userspace, queue,
				     FRRS_USERSPACE);
	fuse_uring_stop_list_entries(&queue->ent_avail_queue, queue,
				     FRRS_AVAILABLE);
}

/*
 * Log state debug info
 */
static void fuse_uring_log_ent_state(struct fuse_ring *ring)
{
	int qid;
	struct fuse_ring_ent *ent;

	for (qid = 0; qid < ring->max_nr_queues; qid++) {
		struct fuse_ring_queue *queue = ring->queues[qid];

		if (!queue)
			continue;

		spin_lock(&queue->lock);
		/*
		 * Log entries from the intermediate queue, the other queues
		 * should be empty
		 */
		list_for_each_entry(ent, &queue->ent_w_req_queue, list) {
			pr_info(" ent-req-queue ring=%p qid=%d ent=%p state=%d\n",
				ring, qid, ent, ent->state);
		}
		list_for_each_entry(ent, &queue->ent_commit_queue, list) {
			pr_info(" ent-commit-queue ring=%p qid=%d ent=%p state=%d\n",
				ring, qid, ent, ent->state);
		}

		spin_unlock(&queue->lock);
	}
	ring->stop_debug_log = 1;
}

static void fuse_uring_async_stop_queues(struct work_struct *work)
{
	int qid;
	struct fuse_ring *ring =
		container_of(work, struct fuse_ring, async_teardown_work.work);

	/* XXX code dup */
	for (qid = 0; qid < ring->max_nr_queues; qid++) {
		struct fuse_ring_queue *queue = READ_ONCE(ring->queues[qid]);

		if (!queue)
			continue;

		fuse_uring_teardown_entries(queue);
	}

	/*
	 * Some ring entries might be in the middle of IO operations,
	 * i.e. in process to get handled by file_operations::uring_cmd
	 * or on the way to userspace - we could handle that with conditions in
	 * run time code, but easier/cleaner to have an async tear down handler
	 * If there are still queue references left
	 */
	if (atomic_read(&ring->queue_refs) > 0) {
		if (time_after(jiffies,
			       ring->teardown_time + FUSE_URING_TEARDOWN_TIMEOUT))
			fuse_uring_log_ent_state(ring);

		schedule_delayed_work(&ring->async_teardown_work,
				      FUSE_URING_TEARDOWN_INTERVAL);
	} else {
		wake_up_all(&ring->stop_waitq);
	}
}

/*
 * Stop the ring queues
 */
void fuse_uring_stop_queues(struct fuse_ring *ring)
{
	int qid;
	int node;

	for (qid = 0; qid < ring->max_nr_queues; qid++) {
		struct fuse_ring_queue *queue = READ_ONCE(ring->queues[qid]);

		if (!queue)
			continue;

		fuse_uring_abort_end_queue_requests(queue);
		fuse_uring_teardown_entries(queue);
	}

	/* Reset all queue masks, we won't process any more IO */
	cpumask_clear(ring->q_map.registered_q_mask);
	for (node = 0; node < ring->nr_numa_nodes; node++) {
		if (ring->numa_q_map)
			cpumask_clear(ring->numa_q_map[node].registered_q_mask);
	}

	if (atomic_read(&ring->queue_refs) > 0) {
		ring->teardown_time = jiffies;
		INIT_DELAYED_WORK(&ring->async_teardown_work,
				  fuse_uring_async_stop_queues);
		schedule_delayed_work(&ring->async_teardown_work,
				      FUSE_URING_TEARDOWN_INTERVAL);
	} else {
		wake_up_all(&ring->stop_waitq);
	}
}

/*
 * Handle IO_URING_F_CANCEL, typically should come on daemon termination.
 *
 * Releasing the last entry should trigger fuse_dev_release() if
 * the daemon was terminated
 */
static void fuse_uring_cancel(struct io_uring_cmd *cmd,
			      unsigned int issue_flags)
{
	struct fuse_ring_ent *ent = uring_cmd_to_ring_ent(cmd);
	struct fuse_ring_queue *queue;
	bool teardown = false;

	/*
	 * direct access on ent - it must not be destructed as long as
	 * IO_URING_F_CANCEL might come up
	 */
	queue = ent->queue;
	spin_lock(&queue->lock);
	if (ent->state == FRRS_AVAILABLE) {
		ent->state = FRRS_TEARDOWN;
		list_del_init(&ent->list);
		teardown = true;
	}
	spin_unlock(&queue->lock);

	if (teardown)
		fuse_uring_entry_teardown(ent, issue_flags);
}

static void fuse_uring_prepare_cancel(struct io_uring_cmd *cmd, int issue_flags,
				      struct fuse_ring_ent *ring_ent)
{
	uring_cmd_set_ring_ent(cmd, ring_ent);
	io_uring_cmd_mark_cancelable(cmd, issue_flags);
}

/*
 * Checks for errors and stores it into the request
 */
static int fuse_uring_out_header_has_err(struct fuse_out_header *oh,
					 struct fuse_req *req,
					 struct fuse_conn *fc)
{
	int err;

	err = -EINVAL;
	if (oh->unique == 0) {
		/* Not supported through io-uring yet */
		pr_warn_once("notify through fuse-io-uring not supported\n");
		goto err;
	}

	if (oh->error <= -ERESTARTSYS || oh->error > 0)
		goto err;

	if (oh->error) {
		err = oh->error;
		goto err;
	}

	err = -ENOENT;
	if ((oh->unique & ~FUSE_INT_REQ_BIT) != req->in.h.unique) {
		pr_warn_ratelimited("unique mismatch, expected: %llu got %llu\n",
				    req->in.h.unique,
				    oh->unique & ~FUSE_INT_REQ_BIT);
		goto err;
	}

	/*
	 * Is it an interrupt reply ID?
	 * XXX: Not supported through fuse-io-uring yet, it should not even
	 *      find the request - should not happen.
	 */
	WARN_ON_ONCE(oh->unique & FUSE_INT_REQ_BIT);

	err = 0;
err:
	return err;
}

static int fuse_uring_copy_from_ring(struct fuse_ring *ring,
				     struct fuse_req *req,
				     struct fuse_ring_ent *ent)
{
	struct fuse_copy_state cs;
	struct fuse_args *args = req->args;
	struct iov_iter iter;
	int err;
	struct fuse_uring_ent_in_out ring_in_out;

	err = copy_from_user(&ring_in_out, &ent->headers->ring_ent_in_out,
			     sizeof(ring_in_out));
	if (err)
		return -EFAULT;

	err = import_ubuf(ITER_SOURCE, ent->payload, ring->max_payload_sz,
			  &iter);
	if (err)
		return err;

	fuse_copy_init(&cs, false, &iter);
	cs.is_uring = true;
	cs.req = req;
	if (ent->payload_pages)
		cs.ring.pages = ent->payload_pages;

	err = fuse_copy_out_args(&cs, args, ring_in_out.payload_sz);
	fuse_copy_finish(&cs);
	return err;
}

/*
 * Copy data from the req to the ring buffer
 * In order to be able to write into the ring buffer from the application,
 * i.e. to avoid io_uring_cmd_complete_in_task(), the header needs to be
 * pinned as well.
 */
static int fuse_uring_args_to_ring_pages(struct fuse_ring *ring,
					 struct fuse_req *req,
					 struct fuse_ring_ent *ent,
					 struct fuse_uring_req_header *headers)
{
	struct fuse_copy_state cs;
	struct fuse_args *args = req->args;
	struct fuse_in_arg *in_args = args->in_args;
	struct fuse_in_arg *ext_in_args = args->ext_in_args;
	char *ext_in = headers->ext_in;
	int num_args = args->in_numargs;
	int err;

	struct fuse_uring_ent_in_out ent_in_out = {
		.flags = 0,
		.commit_id = req->in.h.unique,
	};

	fuse_copy_init(&cs, 1, NULL);
	cs.is_uring = 1;
	cs.req = req;
	cs.ring.pages = ent->payload_pages;

	if (num_args > 0) {
		/*
		 * Expectation is that the first argument is the per op header.
		 * Some op code have that as zero size.
		 */
		if (args->in_args[0].size > 0) {
			memcpy(&headers->op_in, in_args->value, in_args->size);
		}
		in_args++;
		num_args--;
	}

	if (args->has_new_ext) {
		for (int i = 0; i < args->ext_numargs; i++) {
			memcpy(ext_in, ext_in_args->value, ext_in_args->size);
			ext_in += ext_in_args->size;
			ext_in_args++;
		}
	}

	/* copy the payload */
	err = fuse_copy_args(&cs, num_args, args->in_pages,
			     (struct fuse_arg *)in_args, 0, NULL, 0);
	if (err) {
		pr_info_ratelimited("%s fuse_copy_args failed\n", __func__);
		goto copy_finish;
	}

	ent_in_out.payload_sz = cs.ring.copied_sz;
	memcpy(&headers->ring_ent_in_out, &ent_in_out, sizeof(ent_in_out));

copy_finish:
	fuse_copy_finish(&cs);
	return err;
}

/*
 * Copy data from the req to the ring buffer
 */
static int fuse_uring_args_to_ring(struct fuse_ring *ring, struct fuse_req *req,
				   struct fuse_ring_ent *ent)
{
	struct fuse_copy_state cs;
	struct fuse_args *args = req->args;
	struct fuse_in_arg *in_args = args->in_args;
	struct fuse_in_arg *ext_in_args = args->ext_in_args;
	char __user *ext_in = ent->headers->ext_in;
	int num_args = args->in_numargs;
	int err;
	struct iov_iter iter;
	struct fuse_uring_ent_in_out ent_in_out = {
		.flags = 0,
		.commit_id = req->in.h.unique,
	};

	err = import_ubuf(ITER_DEST, ent->payload, ring->max_payload_sz, &iter);
	if (err) {
		pr_info_ratelimited("fuse: Import of user buffer failed\n");
		return err;
	}

	fuse_copy_init(&cs, true, &iter);
	cs.is_uring = true;
	cs.req = req;
	if (ent->payload_pages)
		cs.ring.pages = ent->payload_pages;

	if (num_args > 0) {
		/*
		 * Expectation is that the first argument is the per op header.
		 * Some op code have that as zero size.
		 */
		if (args->in_args[0].size > 0) {
			err = copy_to_user(&ent->headers->op_in, in_args->value,
					   in_args->size);
			if (err) {
				pr_info_ratelimited(
					"Copying the header failed.\n");
				return -EFAULT;
			}
		}
		in_args++;
		num_args--;
	}

	/* copy the new extension arguments */
	if (args->has_new_ext) {
		for (int i = 0; i < args->ext_numargs; i++) {
			err = copy_to_user(ext_in, ext_in_args->value,
					   ext_in_args->size);
			if (err) {
				pr_info_ratelimited(
					"Copying the extension header failed.\n");
				return -EFAULT;
			}
			ext_in += ext_in_args->size;
			ext_in_args++;
		}
	}

	/* copy the payload */
	err = fuse_copy_args(&cs, num_args, args->in_pages,
			     (struct fuse_arg *)in_args, 0, NULL, 0);
	if (err) {
		pr_info_ratelimited("%s fuse_copy_args failed\n", __func__);
		goto copy_finish;
	}

	ent_in_out.payload_sz = cs.ring.copied_sz;
	err = copy_to_user(&ent->headers->ring_ent_in_out, &ent_in_out,
			   sizeof(ent_in_out));
copy_finish:
	fuse_copy_finish(&cs);
	return err ? -EFAULT : 0;
}

static int fuse_uring_copy_to_ring(struct fuse_ring_ent *ent,
				   struct fuse_req *req)
{
	struct fuse_ring_queue *queue = ent->queue;
	struct fuse_ring *ring = queue->ring;
	int err;
	struct fuse_uring_req_header *headers = NULL;

	err = -EIO;
	if (WARN_ON(ent->state != FRRS_FUSE_REQ)) {
		pr_err("qid=%d ring-req=%p invalid state %d on send\n",
		       queue->qid, ent, ent->state);
		return err;
	}

	err = -EINVAL;
	if (WARN_ON(req->in.h.unique == 0))
		return err;

	/* copy fuse_in_header */
	if (ent->header_pages) {
		headers = kmap_local_page(
			ent->header_pages[FUSE_RING_HEADER_PG]);

		memcpy(&headers->in_out, &req->in.h, sizeof(req->in.h));

		err = fuse_uring_args_to_ring_pages(ring, req, ent, headers);
		kunmap_local(headers);
	} else {
		/* copy the request */
		err = fuse_uring_args_to_ring(ring, req, ent);
		if (unlikely(err)) {
			pr_info_ratelimited("Copy to ring failed: %d\n", err);
			return err;
		}
		err = copy_to_user(&ent->headers->in_out, &req->in.h,
				   sizeof(req->in.h));
		if (err)
			err = -EFAULT;
	}

	return err;
}

static int fuse_uring_prepare_send(struct fuse_ring_ent *ent,
				   struct fuse_req *req)
{
	int err;

	err = fuse_uring_copy_to_ring(ent, req);
	if (!err)
		set_bit(FR_SENT, &req->flags);
	else
		fuse_uring_req_end(ent, req, err);

	return err;
}

static void fuse_uring_send(struct fuse_ring_ent *ent, struct io_uring_cmd *cmd,
			    ssize_t ret, unsigned int issue_flags)
{
	struct fuse_ring_queue *queue = ent->queue;

	spin_lock(&queue->lock);
	ent->state = FRRS_USERSPACE;
	list_move_tail(&ent->list, &queue->ent_in_userspace);
	ent->cmd = NULL;
	spin_unlock(&queue->lock);

	trace_fuse_request_send(ent->fuse_req);
	io_uring_cmd_done(cmd, ret, 0, issue_flags);
}

/*
 * Write data to the ring buffer and send the request to userspace,
 * userspace will read it
 * This is comparable with classical read(/dev/fuse)
 */
static int fuse_uring_send_next_to_ring(struct fuse_ring_ent *ent,
					struct fuse_req *req,
					unsigned int issue_flags)
{
	int err;

	err = fuse_uring_prepare_send(ent, req);
	if (err)
		return err;

	fuse_uring_send(ent, ent->cmd, 0, issue_flags);
	return 0;
}

/*
 * Make a ring entry available for fuse_req assignment
 */
static void fuse_uring_ent_avail(struct fuse_ring_ent *ent,
				 struct fuse_ring_queue *queue)
{
	WARN_ON_ONCE(!ent->cmd);
	list_move(&ent->list, &queue->ent_avail_queue);
	ent->state = FRRS_AVAILABLE;
}

/* Used to find the request on SQE commit */
static void fuse_uring_add_to_pq(struct fuse_ring_ent *ent,
				 struct fuse_req *req)
{
	struct fuse_ring_queue *queue = ent->queue;
	struct fuse_pqueue *fpq = &queue->fpq;
	unsigned int hash;

	req->ring_entry = ent;
	hash = fuse_req_hash(req->in.h.unique);
	list_move_tail(&req->list, &fpq->processing[hash]);
}

/*
 * Assign a fuse queue entry to the given entry
 */
static void fuse_uring_add_req_to_ring_ent(struct fuse_ring_ent *ent,
					   struct fuse_req *req)
{
	struct fuse_ring_queue *queue = ent->queue;

	lockdep_assert_held(&queue->lock);

	if (WARN_ON_ONCE(ent->state != FRRS_AVAILABLE &&
			 ent->state != FRRS_COMMIT)) {
		pr_warn("%s qid=%d state=%d\n", __func__, ent->queue->qid,
			ent->state);
	}

	/* only requests from fuse_req_prio_queue carry FR_URING_PRIO here */
	if (test_bit(FR_URING_PRIO, &req->flags) &&
	    !list_empty(&queue->fuse_req_queue))
		queue->prio_streak++;
	else
		queue->prio_streak = 0;

	clear_bit(FR_PENDING, &req->flags);
	ent->fuse_req = req;
	ent->state = FRRS_FUSE_REQ;
	list_move_tail(&ent->list, &queue->ent_w_req_queue);
	fuse_uring_add_to_pq(ent, req);
}

/* Fetch the next fuse request if available */
static struct fuse_req *fuse_uring_ent_assign_req(struct fuse_ring_ent *ent)
	__must_hold(&queue->lock)
{
	struct fuse_req *req;
	struct fuse_ring_queue *queue = ent->queue;

	lockdep_assert_held(&queue->lock);

	/* get and assign the next entry while it is still holding the lock */
	req = fuse_uring_next_queued(queue);
	if (req)
		fuse_uring_add_req_to_ring_ent(ent, req);

	return req;
}

/*
 * Read data from the ring buffer, which user space has written to
 * This is comparible with handling of classical write(/dev/fuse).
 * Also make the ring request available again for new fuse requests.
 */
static void fuse_uring_commit(struct fuse_ring_ent *ent, struct fuse_req *req,
			      unsigned int issue_flags)
{
	struct fuse_ring *ring = ent->queue->ring;
	struct fuse_conn *fc = ring->fc;
	ssize_t err = 0;

	err = copy_from_user(&req->out.h, &ent->headers->in_out,
			     sizeof(req->out.h));
	if (err) {
		req->out.h.error = -EFAULT;
		goto out;
	}

	err = fuse_uring_out_header_has_err(&req->out.h, req, fc);
	if (err) {
		/* req->out.h.error already set */
		goto out;
	}

	err = fuse_uring_copy_from_ring(ring, req, ent);
out:
	fuse_uring_req_end_deferred(ent, req, err, issue_flags);
}

static void fuse_uring_dispatch_ent(struct fuse_ring_ent *ent, bool bg);

/*
 * Hand each queued request to an available entry. Freeing a slot
 * or background budget can admit more than one request at once, and every one
 * of them needs an entry: a request left on fuse_req_queue next to an idle
 * entry waits for the next event on this queue, which never comes when the
 * requests in userspace are all blocked on a DLM revoke.
 *
 * Must be called without the queue lock. The entries are sent in task context,
 * as the caller might hold the io_uring submission lock.
 */
static void fuse_uring_dispatch_pending(struct fuse_ring_queue *queue)
{
	struct fuse_ring_ent *ent;
	struct fuse_req *req;

	for (;;) {
		spin_lock(&queue->lock);
		ent = list_first_entry_or_null(&queue->ent_avail_queue,
					       struct fuse_ring_ent, list);
		req = ent ? fuse_uring_next_queued(queue) : NULL;
		if (req)
			fuse_uring_add_req_to_ring_ent(ent, req);
		spin_unlock(&queue->lock);

		if (!req)
			return;

		fuse_uring_dispatch_ent(ent, true);
	}
}

/*
 * Get the next fuse req and send it
 */
static void fuse_uring_next_fuse_req(struct fuse_ring_ent *ent,
				     struct fuse_ring_queue *queue,
				     unsigned int issue_flags)
{
	int err;
	struct fuse_req *req;
	bool more;

retry:
	spin_lock(&queue->lock);
	fuse_uring_ent_avail(ent, queue);
	req = fuse_uring_ent_assign_req(ent);
	/* the request that ended might have admitted more than this one */
	more = fuse_uring_next_queued(queue) &&
	       !list_empty(&queue->ent_avail_queue);
	spin_unlock(&queue->lock);

	if (req) {
		err = fuse_uring_send_next_to_ring(ent, req, issue_flags);
		if (err)
			goto retry;
	}

	if (more)
		fuse_uring_dispatch_pending(queue);
}

static int fuse_ring_ent_set_commit(struct fuse_ring_ent *ent)
{
	struct fuse_ring_queue *queue = ent->queue;

	lockdep_assert_held(&queue->lock);

	if (WARN_ON_ONCE(ent->state != FRRS_USERSPACE))
		return -EIO;

	ent->state = FRRS_COMMIT;
	list_move(&ent->list, &queue->ent_commit_queue);

	return 0;
}

/* FUSE_URING_CMD_COMMIT_AND_FETCH handler */
static int fuse_uring_commit_fetch(struct io_uring_cmd *cmd, int issue_flags,
				   struct fuse_conn *fc)
{
	const struct fuse_uring_cmd_req *cmd_req = io_uring_sqe_cmd(cmd->sqe);
	struct fuse_ring_ent *ent;
	int err;
	struct fuse_ring *ring = fc->ring;
	struct fuse_ring_queue *queue;
	uint64_t commit_id = READ_ONCE(cmd_req->commit_id);
	unsigned int qid = READ_ONCE(cmd_req->qid);
	struct fuse_pqueue *fpq;
	struct fuse_req *req;

	err = -ENOTCONN;
	if (!ring)
		return err;

	if (qid >= ring->max_nr_queues)
		return -EINVAL;

	queue = ring->queues[qid];
	if (!queue)
		return err;
	fpq = &queue->fpq;

	if (!READ_ONCE(fc->connected) || READ_ONCE(queue->stopped))
		return err;

	/*
	 * With a single entry no entry is critical, so a non-critical request
	 * blocked in userspace on a DLM revoke can hold the only entry, see
	 * fuse_uring_nr_critical(). Checked on commit rather than on register,
	 * as a queue has a single entry while its entries are being registered,
	 * and libfuse registers all of them before it commits a reply.
	 */
	if (fc->writeback_cache && READ_ONCE(queue->nr_ents) < 2)
		pr_warn_once("fuse-io-uring: qid=%u has a single entry, page I/O might hang behind a request blocked in userspace; use an io-uring queue depth of 2 or more\n",
			     qid);

	spin_lock(&queue->lock);
	/*
	 * Checked again under the lock: the abort stops the queue under it,
	 * in fuse_uring_set_stopped(), before it tears down the entries, and
	 * the teardown ends the request of an entry in userspace itself.
	 */
	if (queue->stopped) {
		spin_unlock(&queue->lock);
		return -ENOTCONN;
	}

	/* Find a request based on the unique ID of the fuse request
	 * This should get revised, as it needs a hash calculation and list
	 * search. And full struct fuse_pqueue is needed (memory overhead).
	 * As well as the link from req to ring_ent.
	 */
	req = fuse_request_find(fpq, commit_id);
	err = -ENOENT;
	if (!req) {
		pr_info("qid=%d commit_id %llu not found\n", queue->qid,
			commit_id);
		spin_unlock(&queue->lock);
		return err;
	}
	list_del_init(&req->list);
	ent = req->ring_entry;
	req->ring_entry = NULL;

	err = fuse_ring_ent_set_commit(ent);
	if (err != 0) {
		pr_info_ratelimited("qid=%d commit_id %llu state %d",
				    queue->qid, commit_id, ent->state);
		/* ended below, so a teardown of the entry must not end it too */
		ent->fuse_req = NULL;
		queue->nr_reqs--;
		fuse_uring_uncharge(queue, req);
		fuse_uring_end_active(queue, req);

		spin_unlock(&queue->lock);

		/*
		 * The freed non-critical or background slot might have moved
		 * queued requests to fuse_req_queue. This entry is not usable,
		 * so hand them to the available entries.
		 */
		fuse_uring_dispatch_pending(queue);

		req->out.h.error = err;
		clear_bit(FR_SENT, &req->flags);
		fuse_request_end(req);
		return err;
	}

	ent->cmd = cmd;
	spin_unlock(&queue->lock);

	/* without the queue lock, as other locks are taken */
	fuse_uring_prepare_cancel(cmd, issue_flags, ent);
	fuse_uring_commit(ent, req, issue_flags);

	/*
	 * Fetching the next request is absolutely required as queued
	 * fuse requests would otherwise not get processed - committing
	 * and fetching is done in one step vs legacy fuse, which has separated
	 * read (fetch request) and write (commit result).
	 */
	fuse_uring_next_fuse_req(ent, queue, issue_flags);
	return 0;
}

/*
 * Copy from memmap.c, should be exported there
 */
static struct page **io_pin_pages(unsigned long uaddr, unsigned long len,
				  int *npages)
{
	unsigned long start, end, nr_pages;
	struct page **pages;
	int ret;

	end = (uaddr + len + PAGE_SIZE - 1) >> PAGE_SHIFT;
	start = uaddr >> PAGE_SHIFT;
	nr_pages = end - start;
	if (WARN_ON_ONCE(!nr_pages))
		return ERR_PTR(-EINVAL);

	pages = kvmalloc_array(nr_pages, sizeof(struct page *), GFP_KERNEL);
	if (!pages)
		return ERR_PTR(-ENOMEM);

	ret = pin_user_pages_fast(uaddr, nr_pages, FOLL_WRITE | FOLL_LONGTERM,
				  pages);
	/* success, mapped all pages */
	if (ret == nr_pages) {
		*npages = nr_pages;
		return pages;
	}

	/* partial map, or didn't map anything */
	if (ret >= 0) {
		/* if we did partial map, release any pages we did get */
		if (ret)
			unpin_user_pages(pages, ret);
		ret = -EFAULT;
	}
	kvfree(pages);
	return ERR_PTR(ret);
}

/*
 * sqe->addr is a ptr to an iovec array, iov[0] has the headers, iov[1]
 * the payload
 */
static int fuse_uring_get_iovec_from_sqe(const struct io_uring_sqe *sqe,
					 struct iovec iov[FUSE_URING_IOV_SEGS])
{
	struct iovec __user *uiov = u64_to_user_ptr(READ_ONCE(sqe->addr));
	struct iov_iter iter;
	ssize_t ret;

	if (sqe->len != FUSE_URING_IOV_SEGS)
		return -EINVAL;

	/*
	 * Direction for buffer access will actually be READ and WRITE,
	 * using write for the import should include READ access as well.
	 */
	ret = import_iovec(WRITE, uiov, FUSE_URING_IOV_SEGS,
			   FUSE_URING_IOV_SEGS, &iov, &iter);
	if (ret < 0)
		return ret;

	return 0;
}

static int fuse_uring_pin_pages(struct fuse_ring_ent *ent)
{
	struct fuse_ring *ring = ent->queue->ring;
	int err;

	/*
	 * This needs to do locked memory accounting, for now privileged servers
	 * only.
	 */
	if (!capable(CAP_SYS_ADMIN))
		return 0;

	/* Pin header pages */
	if (!PAGE_ALIGNED(ent->headers)) {
		pr_info_ratelimited("ent->headers is not page-aligned: %p\n",
				    ent->headers);
		return -EINVAL;
	}

	ent->header_pages = io_pin_pages((unsigned long)ent->headers,
					 sizeof(struct fuse_uring_req_header),
					 &ent->nr_header_pages);
	if (IS_ERR(ent->header_pages)) {
		err = PTR_ERR(ent->header_pages);
		pr_info_ratelimited("Failed to pin header pages, err=%d\n",
				    err);
		ent->header_pages = NULL;
		return err;
	}

	if (ent->nr_header_pages != 1) {
		pr_info_ratelimited("Header pages not pinned as one page\n");
		io_pages_free(&ent->header_pages, ent->nr_header_pages);
		ent->header_pages = NULL;
		return -EINVAL;
	}

	/* Pin payload pages */
	ent->payload_pages = io_pin_pages((unsigned long)ent->payload,
					  ring->max_payload_sz,
					  &ent->nr_payload_pages);
	if (IS_ERR(ent->payload_pages)) {
		err = PTR_ERR(ent->payload_pages);
		pr_info_ratelimited("Failed to pin payload pages, err=%d\n",
				    err);
		io_pages_free(&ent->header_pages, ent->nr_header_pages);
		ent->payload_pages = NULL;
		return err;
	}

	return 0;
}

static struct fuse_ring_ent *
fuse_uring_create_ring_ent(struct io_uring_cmd *cmd,
			   struct fuse_ring_queue *queue)
{
	struct fuse_ring *ring = queue->ring;
	struct fuse_ring_ent *ent;
	size_t payload_size;
	struct iovec iov[FUSE_URING_IOV_SEGS];
	int err;

	err = fuse_uring_get_iovec_from_sqe(cmd->sqe, iov);
	if (err) {
		pr_info_ratelimited("Failed to get iovec from sqe, err=%d\n",
				    err);
		return ERR_PTR(err);
	}

	err = -EINVAL;
	if (iov[0].iov_len < sizeof(struct fuse_uring_req_header)) {
		pr_info_ratelimited("Invalid header len %zu\n", iov[0].iov_len);
		return ERR_PTR(err);
	}

	payload_size = iov[1].iov_len;
	if (payload_size < ring->max_payload_sz) {
		pr_info_ratelimited("Invalid req payload len %zu\n",
				    payload_size);
		return ERR_PTR(err);
	}

	err = -ENOMEM;
	ent = kzalloc(sizeof(*ent), GFP_KERNEL_ACCOUNT);
	if (!ent)
		return ERR_PTR(err);

	INIT_LIST_HEAD(&ent->list);

	ent->queue = queue;
	ent->headers = iov[0].iov_base;
	ent->payload = iov[1].iov_base;

	err = fuse_uring_pin_pages(ent);
	if (err) {
		kfree(ent);
		return ERR_PTR(err);
	}

	atomic_inc(&ring->queue_refs);
	return ent;
}

/*
 * Register header and payload buffer with the kernel and puts the
 * entry as "ready to get fuse requests" on the queue
 */
static int fuse_uring_register(struct io_uring_cmd *cmd,
			       unsigned int issue_flags, struct fuse_conn *fc)
{
	const struct fuse_uring_cmd_req *cmd_req = io_uring_sqe_cmd(cmd->sqe);
	struct fuse_ring *ring = smp_load_acquire(&fc->ring);
	struct fuse_ring_queue *queue;
	struct fuse_ring_ent *ent;
	struct fuse_iqueue *fiq = &fc->iq;
	int err;
	unsigned int qid = READ_ONCE(cmd_req->qid);

	err = -ENOMEM;
	if (!ring) {
		ring = fuse_uring_create(fc);
		if (!ring)
			return err;
	}

	if (qid >= ring->max_nr_queues) {
		pr_info_ratelimited("fuse: Invalid ring qid %u\n", qid);
		return -EINVAL;
	}

	queue = ring->queues[qid];
	if (!queue) {
		queue = fuse_uring_create_queue(ring, qid);
		if (!queue)
			return err;
	}

	/*
	 * The created queue above does not need to be destructed in
	 * case of entry errors below, will be done at ring destruction time.
	 */

	ent = fuse_uring_create_ring_ent(cmd, queue);
	if (IS_ERR(ent))
		return PTR_ERR(ent);

	fuse_uring_prepare_cancel(cmd, issue_flags, ent);
	if (!ring->ready) {
		WRITE_ONCE(fiq->ops, &fuse_io_uring_ops);
		WRITE_ONCE(ring->ready, true);
		wake_up_all(&fc->blocked_waitq);
	}

	spin_lock(&queue->lock);
	ent->cmd = cmd;
	queue->nr_ents++;
	/* the new entry might raise the non-critical limit */
	spin_lock(&fc->bg_lock);
	fuse_uring_flush_queue(queue);
	spin_unlock(&fc->bg_lock);
	spin_unlock(&queue->lock);

	/* Marks the ring entry as ready */
	fuse_uring_next_fuse_req(ent, queue, issue_flags);

	return 0;
}

/*
 * Entry function from io_uring to handle the given passthrough command
 * (op code IORING_OP_URING_CMD)
 */
int fuse_uring_cmd(struct io_uring_cmd *cmd, unsigned int issue_flags)
{
	struct fuse_dev *fud;
	struct fuse_conn *fc;
	u32 cmd_op = cmd->cmd_op;
	int err;

	if ((unlikely(issue_flags & IO_URING_F_CANCEL))) {
		fuse_uring_cancel(cmd, issue_flags);
		return 0;
	}

	/* This extra SQE size holds struct fuse_uring_cmd_req */
	if (!(issue_flags & IO_URING_F_SQE128))
		return -EINVAL;

	fud = fuse_get_dev(cmd->file);
	if (IS_ERR(fud)) {
		pr_info_ratelimited("No fuse device found\n");
		return PTR_ERR(fud);
	}
	fc = fud->fc;

	/* Once a connection has io-uring enabled on it, it can't be disabled */
	if (!enable_uring && !fc->io_uring) {
		pr_info_ratelimited("fuse-io-uring is disabled\n");
		return -EOPNOTSUPP;
	}

	if (fc->aborted)
		return -ECONNABORTED;
	if (!fc->connected)
		return -ENOTCONN;

	/*
	 * fuse_uring_register() needs the ring to be initialized,
	 * we need to know the max payload size
	 */
	if (!fc->initialized)
		return -EAGAIN;

	switch (cmd_op) {
	case FUSE_IO_URING_CMD_REGISTER:
		err = fuse_uring_register(cmd, issue_flags, fc);
		if (err) {
			pr_info_once("FUSE_IO_URING_CMD_REGISTER failed err=%d\n",
				     err);
			fc->io_uring = 0;
			wake_up_all(&fc->blocked_waitq);
			return err;
		}
		break;
	case FUSE_IO_URING_CMD_COMMIT_AND_FETCH:
		err = fuse_uring_commit_fetch(cmd, issue_flags, fc);
		if (err) {
			pr_info_once("FUSE_IO_URING_COMMIT_AND_FETCH failed err=%d\n",
				     err);
			return err;
		}
		break;
	default:
		return -EINVAL;
	}

	return -EIOCBQUEUED;
}

/*
 * This prepares and sends the ring request in fuse-uring task context.
 * User buffers are not mapped yet - the application does not have permission
 * to write to it - this has to be executed in ring task context.
 */
static void fuse_uring_send_in_task(struct io_uring_cmd *cmd,
				    unsigned int issue_flags)
{
	struct fuse_ring_ent *ent = uring_cmd_to_ring_ent(cmd);
	struct fuse_ring_queue *queue = ent->queue;
	int err;

	if (!(issue_flags & IO_URING_F_TASK_DEAD)) {
		err = fuse_uring_prepare_send(ent, ent->fuse_req);
		if (err) {
			fuse_uring_next_fuse_req(ent, queue, issue_flags);
			return;
		}
	} else {
		err = -ECANCELED;
	}

	fuse_uring_send(ent, cmd, err, issue_flags);
}

/*
 * The request was already copied to the ring buffer in the submitter's
 * context, only the io_uring cmd completion is left to do.
 * io_uring_cmd_done() must not run in the submitter's context as it would
 * have to take ctx->uring_lock (io_uring_cmd_del_cancelable()) - a mutex
 * the ring task holds across its whole submission path and frequently gets
 * preempted under while the just-woken submitter runs.
 */
static void fuse_uring_send_prepared_in_task(struct io_uring_cmd *cmd,
					     unsigned int issue_flags)
{
	struct fuse_ring_ent *ent = uring_cmd_to_ring_ent(cmd);
	int err = 0;

	if (unlikely(issue_flags & IO_URING_F_TASK_DEAD))
		err = -ECANCELED;

	fuse_uring_send(ent, cmd, err, issue_flags);
}

/*
 * A foreground request goes to the submitting CPU's own queue while that
 * queue holds at most FUSE_URING_OWN_LOAD_MAX, else to the least loaded queue
 * of the CPU's NUMA node.
 *
 * The scan starts at the CPU's own position, so CPUs that see the same loads
 * at the same time spread over different queues.
 */
static struct fuse_ring_queue *
fuse_uring_select_balanced(struct fuse_ring *ring, unsigned int cpu)
{
	struct fuse_ring_queue *own, *queue, *best = NULL;
	unsigned long load, best_load = ULONG_MAX;
	int node = cpu_to_node(cpu);
	unsigned int qid;

	if (node >= ring->nr_numa_nodes ||
	    !READ_ONCE(ring->numa_q_map[node].nr_queues))
		return NULL;

	own = READ_ONCE(ring->queues[cpu]);
	if (own && READ_ONCE(own->load) <= FUSE_URING_OWN_LOAD_MAX)
		return own;

	for_each_cpu_wrap(qid, ring->numa_q_map[node].registered_q_mask, cpu) {
		queue = READ_ONCE(ring->queues[qid]);
		if (!queue)
			continue;
		load = READ_ONCE(queue->load);
		if (load < best_load) {
			best = queue;
			best_load = load;
		}
	}
	return best ? best : own;
}

/*
 * Whether background requests on this NUMA node are for many files: the file
 * changed within FUSE_URING_BG_SWITCH_WINDOW.  A hint, updated without a lock.
 */
static bool fuse_uring_bg_many_files(struct fuse_queue_map *map, u64 nodeid)
{
	if (READ_ONCE(map->bg_nodeid) != nodeid) {
		WRITE_ONCE(map->bg_nodeid, nodeid);
		WRITE_ONCE(map->bg_switched, jiffies);
		return true;
	}
	return time_before(jiffies, READ_ONCE(map->bg_switched) +
				    FUSE_URING_BG_SWITCH_WINDOW);
}

/*
 * One flusher submits nearly all writeback of a node.  Mapped by its CPU, it
 * all goes to one queue at a time, and one server thread limits the writeback
 * of every file.  Spread, the writeback of a single shared file keeps several
 * server threads busy, and the synchronous requests of the node's tasks (DLM
 * locks, page reads of partial writes) wait behind it.
 *
 * So only spread when there are many files: a request then goes to the less
 * loaded of the FUSE_URING_BG_FILE_QUEUES queues of the CPU's NUMA node that a
 * hash of the file's @nodeid selects, the CPU's own queue left out.  Returns
 * NULL to keep the CPU-to-queue map.
 */
static struct fuse_ring_queue *
fuse_uring_select_background(struct fuse_ring *ring, unsigned int cpu,
			     u64 nodeid)
{
	struct fuse_ring_queue *own, *queue, *best = NULL;
	unsigned long load, best_load = ULONG_MAX;
	int node = cpu_to_node(cpu);
	unsigned int qid, nr, first, pos = 0;

	if (node >= ring->nr_numa_nodes)
		return NULL;

	own = READ_ONCE(ring->queues[cpu]);
	nr = READ_ONCE(ring->numa_q_map[node].nr_queues);
	if (nr && own)
		nr--;
	if (!nr || !fuse_uring_bg_many_files(&ring->numa_q_map[node], nodeid))
		return NULL;

	first = hash_64(nodeid, 32) % nr;
	for_each_cpu(qid, ring->numa_q_map[node].registered_q_mask) {
		queue = READ_ONCE(ring->queues[qid]);
		if (!queue || queue == own)
			continue;
		/* distance from the file's first queue, wrapping around */
		if ((pos++ + nr - first) % nr >= FUSE_URING_BG_FILE_QUEUES)
			continue;
		load = READ_ONCE(queue->load);
		if (load < best_load) {
			best = queue;
			best_load = load;
		}
	}
	return best;
}

static struct fuse_ring_queue *fuse_uring_select_queue(struct fuse_ring *ring,
						       bool background,
						       u64 nodeid)
{
	unsigned int qid;
	int node, tries = 0;
	unsigned int nr_queues;
	unsigned int cpu = task_cpu(current);
	struct fuse_ring_queue *queue, *primary_queue = NULL;

	if (READ_ONCE(queue_balance)) {
		cpu %= ring->max_nr_queues;
		queue = background ?
			fuse_uring_select_background(ring, cpu, nodeid) :
			fuse_uring_select_balanced(ring, cpu);
		if (queue)
			return queue;
	}

	/*
	 *  Background requests result in better performance on a different
	 *  CPU, unless CPUs are already busy.
	 */
	if (background)
		cpu++;

retry:
	cpu = cpu % ring->max_nr_queues;

	/* numa local registered queue bitmap */
	node = cpu_to_node(cpu);
	if (WARN_ONCE(node >= ring->nr_numa_nodes,
		      "Node number (%d) exceeds nr nodes (%d)\n",
		      node, ring->nr_numa_nodes)) {
		node = 0;
	}

	nr_queues = READ_ONCE(ring->numa_q_map[node].nr_queues);
	if (nr_queues) {
		/* prefer the queue that corresponds to the current cpu */
		queue = READ_ONCE(ring->queues[cpu]);
		if (queue) {
			if (queue->nr_reqs <= FUSE_URING_Q_THRESHOLD)
				return queue;
			primary_queue = queue;
		}

		qid = ring->numa_q_map[node].cpu_to_qid[cpu];
		if (WARN_ON_ONCE(qid >= ring->max_nr_queues))
			return NULL;
		if (qid != cpu) {
			queue = READ_ONCE(ring->queues[qid]);

			/* Might happen on teardown */
			if (unlikely(!queue))
				return NULL;

			if (queue->nr_reqs <= FUSE_URING_Q_THRESHOLD)
				return queue;
		}

		/* Retries help for load balancing */
		if (tries < FUSE_URING_Q_TRIES && tries + 1 < nr_queues) {
			if (!primary_queue)
				primary_queue = queue;

			/* Increase cpu, assuming it will map to a different qid*/
			cpu++;
			tries++;
			goto retry;
		}
	}

	/* Retries exceeded, take the primary target queue */
	if (primary_queue)
		return primary_queue;

	/* global registered queue bitmap */
	qid = ring->q_map.cpu_to_qid[cpu];
	if (WARN_ON_ONCE(qid >= ring->max_nr_queues)) {
		/* Might happen on teardown */
		return NULL;
	}
	return READ_ONCE(ring->queues[qid]);
}

static void fuse_uring_dispatch_ent(struct fuse_ring_ent *ent, bool bg)
{
	struct io_uring_cmd *cmd = ent->cmd;

	/*
	 * Task needed when pages are not pinned as the application doing IO
	 * is not allowed to write into fuse-server pages.
	 * Additionally for IO through io-uring as issue flags are unknown then.
	 * backgrounds requests might hold spin-locks, that conflict with
	 * io_uring_cmd_done() mutex lock.
	 */
	if (!ent->header_pages || current->io_uring || bg) {
		uring_cmd_set_ring_ent(cmd, ent);
		io_uring_cmd_complete_in_task(cmd, fuse_uring_send_in_task);
	} else {
		int err = fuse_uring_prepare_send(ent, ent->fuse_req);
		struct fuse_ring_queue *queue = ent->queue;

		if (err) {
			fuse_uring_next_fuse_req(ent, queue,
						 IO_URING_F_UNLOCKED);
			return;
		}
		uring_cmd_set_ring_ent(cmd, ent);
		io_uring_cmd_complete_in_task(cmd,
					      fuse_uring_send_prepared_in_task);
	}
}

/* queue a fuse request and send it if a ring entry is available */
void fuse_uring_queue_fuse_req(struct fuse_iqueue *fiq, struct fuse_req *req)
{
	struct fuse_conn *fc = req->fm->fc;
	struct fuse_ring *ring = fc->ring;
	struct fuse_ring_queue *queue;
	struct fuse_ring_ent *ent = NULL;
	struct fuse_req *next;
	int err;

	err = -EINVAL;
	queue = fuse_uring_select_queue(ring, false, 0);
	if (!queue)
		goto err;

	spin_lock(&queue->lock);
	err = -ENOTCONN;
	if (unlikely(queue->stopped))
		goto err_unlock;

	set_bit(FR_URING, &req->flags);
	req->ring_queue = queue;
	queue->nr_reqs++;
	fuse_uring_charge(queue, req);

	if (fuse_uring_req_fg_noncritical(req)) {
		list_add_tail(&req->list, &queue->fuse_req_fg_queue);
		fuse_uring_flush_queue_fg(queue);
	} else if (fuse_uring_req_critical(req) &&
		   !test_bit(FR_BACKGROUND, &req->flags)) {
		/*
		 * A foreground critical request has a task blocked on it,
		 * often one that holds an IO range lock a DLM revoke needs
		 * (a read-modify-write READ in fuse_write_begin()). It goes
		 * ahead of the writeback backlog (RED-57013), in order with
		 * the other requests a task is blocked on.
		 */
		set_bit(FR_URING_PRIO, &req->flags);
		list_add_tail(&req->list, &queue->fuse_req_prio_queue);
	} else {
		list_add_tail(&req->list, &queue->fuse_req_queue);
	}

	ent = list_first_entry_or_null(&queue->ent_avail_queue,
				       struct fuse_ring_ent, list);
	next = ent ? fuse_uring_next_queued(queue) : NULL;
	if (next)
		fuse_uring_add_req_to_ring_ent(ent, next);

	spin_unlock(&queue->lock);

	if (next)
		fuse_uring_dispatch_ent(ent, false);

	return;

err_unlock:
	spin_unlock(&queue->lock);
err:
	req->out.h.error = err;
	clear_bit(FR_PENDING, &req->flags);
	fuse_request_end(req);
}

bool fuse_uring_queue_bq_req(struct fuse_req *req)
{
	struct fuse_conn *fc = req->fm->fc;
	struct fuse_ring *ring = fc->ring;
	struct fuse_ring_queue *queue;

	queue = fuse_uring_select_queue(ring, true, req->args->nodeid);
	if (!queue)
		return false;

	spin_lock(&queue->lock);
	if (unlikely(queue->stopped)) {
		spin_unlock(&queue->lock);
		return false;
	}

	set_bit(FR_URING, &req->flags);
	set_bit(FR_URING_BQ, &req->flags);
	req->ring_queue = queue;
	if (fuse_uring_req_critical(req))
		list_add_tail(&req->list, &queue->fuse_req_bg_crit_queue);
	else
		list_add_tail(&req->list, &queue->fuse_req_bg_queue);
	queue->nr_reqs++;
	fuse_uring_charge(queue, req);

	spin_lock(&fc->bg_lock);
	fc->num_background++;
	if (fc->num_background == fc->max_background)
		fc->blocked = 1;
	fuse_uring_flush_queue(queue);
	spin_unlock(&fc->bg_lock);
	spin_unlock(&queue->lock);

	/*
	 * Due to bg_queue flush limits there might be other bg requests
	 * in the queue that need to be handled first, or this one might have
	 * to wait. Budget freed on other queues might also admit several.
	 */
	fuse_uring_dispatch_pending(queue);

	return true;
}

/*
 * Move a critical background request that has not reached an entry yet to the
 * tail of a priority list, so it is admitted or dispatched before the backlog,
 * in the order promoted. A DLM revoke uses this for the WRITEs it waits for,
 * and a writer for the page it waits for (fuse_writeback_promote()). The
 * caller keeps the request alive (fi->lock, see struct fuse_args).
 *
 * Under the queue lock such a request is on fuse_req_bg_crit_queue until
 * fuse_uring_flush_queue_bg_crit() sets FR_URING_CRITICAL and moves it to
 * fuse_req_queue, where it stays until fuse_uring_add_to_pq() gives it an
 * entry. A promoted one goes from fuse_req_bg_crit_prio_queue to
 * fuse_req_prio_queue instead. Anywhere else it has a ring_entry or an empty
 * list, or the queue is stopped and abort may have spliced the lists to a
 * private list.
 *
 * FR_URING_PRIO marks a request already on a priority list, so that promoting
 * it again does not move it behind requests promoted after it.
 */
int fuse_uring_promote_req(struct fuse_req *req)
{
	/* stable under the caller's fi->lock, see fuse_writeback_promote() */
	struct fuse_ring_queue *queue = READ_ONCE(req->ring_queue);
	int ret = FUSE_URING_PROMOTE_BUSY;

	if (!queue || !test_bit(FR_URING, &req->flags))
		return FUSE_URING_PROMOTE_NONE;
	/*
	 * Only bg requests this ring queued itself: one that flush_bg_queue()
	 * sent after the ring became ready is on fuse_req_queue without
	 * FR_URING_CRITICAL, and already counted in fc->active_background, so
	 * readmitting it would count it twice.
	 */
	if (!test_bit(FR_URING_BQ, &req->flags) ||
	    !fuse_uring_req_critical(req))
		return FUSE_URING_PROMOTE_NONE;

	spin_lock(&queue->lock);
	if (req->ring_entry || list_empty(&req->list) || queue->stopped)
		goto out;

	if (test_bit(FR_URING_PRIO, &req->flags)) {
		ret = FUSE_URING_PROMOTE_QUEUED;
	} else if (test_bit(FR_URING_CRITICAL, &req->flags)) {
		set_bit(FR_URING_PRIO, &req->flags);
		list_move_tail(&req->list, &queue->fuse_req_prio_queue);
		ret = FUSE_URING_PROMOTED_READY;
	} else {
		set_bit(FR_URING_PRIO, &req->flags);
		list_move_tail(&req->list, &queue->fuse_req_bg_crit_prio_queue);
		ret = FUSE_URING_PROMOTED_CRIT;
	}
out:
	spin_unlock(&queue->lock);
	return ret;
}

bool fuse_uring_remove_pending_req(struct fuse_req *req)
{
	struct fuse_ring_queue *queue = req->ring_queue;
	bool removed = fuse_remove_pending_req(req, &queue->lock);

	if (removed) {
		/* Update counters after successful removal */
		spin_lock(&queue->lock);
		queue->nr_reqs--;
		fuse_uring_uncharge(queue, req);
		fuse_uring_end_active(queue, req);
		spin_unlock(&queue->lock);

		/* the freed non-critical slot might let queued requests run */
		fuse_uring_dispatch_pending(queue);
	}

	return removed;
}

static const struct fuse_iqueue_ops fuse_io_uring_ops = {
	/* should be send over io-uring as enhancement */
	.send_forget = fuse_dev_queue_forget,

	/*
	 * could be send over io-uring, but interrupts should be rare,
	 * no need to make the code complex
	 */
	.send_interrupt = fuse_dev_queue_interrupt,
	.send_req = fuse_uring_queue_fuse_req,
};
