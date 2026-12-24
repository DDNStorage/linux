/* SPDX-License-Identifier: GPL-2.0 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM fuse

#if !defined(_TRACE_FUSE_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_FUSE_H

#include <linux/tracepoint.h>
#include "fuse_qlease.h"

#define OPCODES							\
	EM( FUSE_LOOKUP,		"FUSE_LOOKUP")		\
	EM( FUSE_FORGET,		"FUSE_FORGET")		\
	EM( FUSE_GETATTR,		"FUSE_GETATTR")		\
	EM( FUSE_SETATTR,		"FUSE_SETATTR")		\
	EM( FUSE_READLINK,		"FUSE_READLINK")	\
	EM( FUSE_SYMLINK,		"FUSE_SYMLINK")		\
	EM( FUSE_MKNOD,			"FUSE_MKNOD")		\
	EM( FUSE_MKDIR,			"FUSE_MKDIR")		\
	EM( FUSE_UNLINK,		"FUSE_UNLINK")		\
	EM( FUSE_RMDIR,			"FUSE_RMDIR")		\
	EM( FUSE_RENAME,		"FUSE_RENAME")		\
	EM( FUSE_LINK,			"FUSE_LINK")		\
	EM( FUSE_OPEN,			"FUSE_OPEN")		\
	EM( FUSE_READ,			"FUSE_READ")		\
	EM( FUSE_WRITE,			"FUSE_WRITE")		\
	EM( FUSE_STATFS,		"FUSE_STATFS")		\
	EM( FUSE_RELEASE,		"FUSE_RELEASE")		\
	EM( FUSE_FSYNC,			"FUSE_FSYNC")		\
	EM( FUSE_SETXATTR,		"FUSE_SETXATTR")	\
	EM( FUSE_GETXATTR,		"FUSE_GETXATTR")	\
	EM( FUSE_LISTXATTR,		"FUSE_LISTXATTR")	\
	EM( FUSE_REMOVEXATTR,		"FUSE_REMOVEXATTR")	\
	EM( FUSE_FLUSH,			"FUSE_FLUSH")		\
	EM( FUSE_INIT,			"FUSE_INIT")		\
	EM( FUSE_OPENDIR,		"FUSE_OPENDIR")		\
	EM( FUSE_READDIR,		"FUSE_READDIR")		\
	EM( FUSE_RELEASEDIR,		"FUSE_RELEASEDIR")	\
	EM( FUSE_FSYNCDIR,		"FUSE_FSYNCDIR")	\
	EM( FUSE_GETLK,			"FUSE_GETLK")		\
	EM( FUSE_SETLK,			"FUSE_SETLK")		\
	EM( FUSE_SETLKW,		"FUSE_SETLKW")		\
	EM( FUSE_ACCESS,		"FUSE_ACCESS")		\
	EM( FUSE_CREATE,		"FUSE_CREATE")		\
	EM( FUSE_INTERRUPT,		"FUSE_INTERRUPT")	\
	EM( FUSE_BMAP,			"FUSE_BMAP")		\
	EM( FUSE_DESTROY,		"FUSE_DESTROY")		\
	EM( FUSE_IOCTL,			"FUSE_IOCTL")		\
	EM( FUSE_POLL,			"FUSE_POLL")		\
	EM( FUSE_NOTIFY_REPLY,		"FUSE_NOTIFY_REPLY")	\
	EM( FUSE_BATCH_FORGET,		"FUSE_BATCH_FORGET")	\
	EM( FUSE_FALLOCATE,		"FUSE_FALLOCATE")	\
	EM( FUSE_READDIRPLUS,		"FUSE_READDIRPLUS")	\
	EM( FUSE_RENAME2,		"FUSE_RENAME2")		\
	EM( FUSE_LSEEK,			"FUSE_LSEEK")		\
	EM( FUSE_COPY_FILE_RANGE,	"FUSE_COPY_FILE_RANGE")	\
	EM( FUSE_SETUPMAPPING,		"FUSE_SETUPMAPPING")	\
	EM( FUSE_REMOVEMAPPING,		"FUSE_REMOVEMAPPING")	\
	EM( FUSE_SYNCFS,		"FUSE_SYNCFS")		\
	EM( FUSE_TMPFILE,		"FUSE_TMPFILE")		\
	EM( FUSE_STATX,			"FUSE_STATX")		\
	EM( FUSE_DLM_WB_LOCK,		"FUSE_DLM_WB_LOCK")	\
	EM( FUSE_QUOTA_ADMIT,		"FUSE_QUOTA_ADMIT")	\
	EMe(CUSE_INIT,			"CUSE_INIT")

/*
 * This will turn the above table into TRACE_DEFINE_ENUM() for each of the
 * entries.
 */
#undef EM
#undef EMe
#define EM(a, b)	TRACE_DEFINE_ENUM(a);
#define EMe(a, b)	TRACE_DEFINE_ENUM(a);

OPCODES

/* Now we redfine it with the table that __print_symbolic needs. */
#undef EM
#undef EMe
#define EM(a, b)	{a, b},
#define EMe(a, b)	{a, b}

#define FUSE_REQ_TRACE_FIELDS				\
	__field(dev_t,			connection)	\
	__field(uint64_t,		unique)		\
	__field(enum fuse_opcode,	opcode)		\
	__field(uint32_t,		len)		\

#define FUSE_REQ_TRACE_ASSIGN(req)				\
	do {							\
		__entry->connection	= req->fm->fc->dev;	\
		__entry->unique		= req->in.h.unique;	\
		__entry->opcode		= req->in.h.opcode;	\
		__entry->len		= req->in.h.len;	\
	} while (0)


TRACE_EVENT(fuse_request_enqueue,
	TP_PROTO(const struct fuse_req *req),
	TP_ARGS(req),
	TP_STRUCT__entry(FUSE_REQ_TRACE_FIELDS),
	TP_fast_assign(FUSE_REQ_TRACE_ASSIGN(req)),

	TP_printk("connection %u req %llu opcode %u (%s) len %u ",
		  __entry->connection, __entry->unique, __entry->opcode,
		  __print_symbolic(__entry->opcode, OPCODES), __entry->len)
);

TRACE_EVENT(fuse_request_bg_enqueue,
	TP_PROTO(const struct fuse_req *req),
	TP_ARGS(req),
	TP_STRUCT__entry(FUSE_REQ_TRACE_FIELDS),
	TP_fast_assign(FUSE_REQ_TRACE_ASSIGN(req)),

	TP_printk("connection %u req %llu opcode %u (%s) len %u ",
		  __entry->connection, __entry->unique, __entry->opcode,
		  __print_symbolic(__entry->opcode, OPCODES), __entry->len)
);

TRACE_EVENT(fuse_request_send,
	TP_PROTO(const struct fuse_req *req),
	TP_ARGS(req),
	TP_STRUCT__entry(FUSE_REQ_TRACE_FIELDS),
	TP_fast_assign(FUSE_REQ_TRACE_ASSIGN(req)),

	TP_printk("connection %u req %llu opcode %u (%s) len %u ",
		  __entry->connection, __entry->unique, __entry->opcode,
		  __print_symbolic(__entry->opcode, OPCODES), __entry->len)
);


TRACE_EVENT(fuse_request_end,
	TP_PROTO(const struct fuse_req *req),

	TP_ARGS(req),

	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	unique)
		__field(uint32_t,	len)
		__field(int32_t,	error)
	),

	TP_fast_assign(
		__entry->connection	=	req->fm->fc->dev;
		__entry->unique		=	req->in.h.unique;
		__entry->len		=	req->out.h.len;
		__entry->error		=	req->out.h.error;
	),

	TP_printk("connection %u req %llu len %u error %d", __entry->connection,
		  __entry->unique, __entry->len, __entry->error)
);

TRACE_EVENT(fuse_writeback_promote,
	TP_PROTO(struct inode *inode, unsigned int reason, pgoff_t idx_from,
		 pgoff_t idx_to, unsigned int found, unsigned int moved_ready,
		 unsigned int moved_crit, unsigned int queued, unsigned int busy,
		 unsigned int none, unsigned int unsent),
	TP_ARGS(inode, reason, idx_from, idx_to, found, moved_ready, moved_crit,
		queued, busy, none, unsent),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(unsigned int,	reason)
		__field(pgoff_t,	idx_from)
		__field(pgoff_t,	idx_to)
		__field(unsigned int,	found)
		__field(unsigned int,	moved_ready)
		__field(unsigned int,	moved_crit)
		__field(unsigned int,	queued)
		__field(unsigned int,	busy)
		__field(unsigned int,	none)
		__field(unsigned int,	unsent)
	),
	TP_fast_assign(
		__entry->connection	= get_fuse_conn(inode)->dev;
		__entry->nodeid		= get_node_id(inode);
		__entry->reason		= reason;
		__entry->idx_from	= idx_from;
		__entry->idx_to		= idx_to;
		__entry->found		= found;
		__entry->moved_ready	= moved_ready;
		__entry->moved_crit	= moved_crit;
		__entry->queued		= queued;
		__entry->busy		= busy;
		__entry->none		= none;
		__entry->unsent		= unsent;
	),
	TP_printk("connection %u nodeid %llu %s pages %lu-%lu found %u "
		  "moved %u+%u queued %u busy %u none %u unsent %u",
		  __entry->connection, __entry->nodeid,
		  __print_symbolic(__entry->reason,
				   { FUSE_PROMOTE_REVOKE, "revoke" },
				   { FUSE_PROMOTE_PAGE_WAIT, "page_wait" }),
		  __entry->idx_from,
		  __entry->idx_to, __entry->found, __entry->moved_ready,
		  __entry->moved_crit, __entry->queued, __entry->busy,
		  __entry->none,
		  __entry->unsent)
);

/*
 * fuse_send_writepage() could not queue a WRITE with GFP_ATOMIC and retries
 * without fi->lock. Such a WRITE is not in fi->writepages, so
 * fuse_writeback_promote() cannot move it ahead of the writeback backlog.
 */
TRACE_EVENT(fuse_writepage_nomem,
	TP_PROTO(struct inode *inode, pgoff_t index, unsigned int num_pages),
	TP_ARGS(inode, index, num_pages),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(pgoff_t,	index)
		__field(unsigned int,	num_pages)
	),
	TP_fast_assign(
		__entry->connection	= get_fuse_conn(inode)->dev;
		__entry->nodeid		= get_node_id(inode);
		__entry->index		= index;
		__entry->num_pages	= num_pages;
	),
	TP_printk("connection %u nodeid %llu pages %lu+%u",
		  __entry->connection, __entry->nodeid, __entry->index,
		  __entry->num_pages)
);

#define FUSE_ISIZE_REASONS				\
	EM( FUSE_ISIZE_WRITE_CLAIM,	"write_claim")	\
	EM( FUSE_ISIZE_WRITE_RETRACT,	"write_retract")\
	EM( FUSE_ISIZE_ATTR,		"attr")		\
	EM( FUSE_ISIZE_STAT_REPLY,	"stat_reply")	\
	EM( FUSE_ISIZE_STAT_RAISE,	"stat_raise")	\
	EM( FUSE_ISIZE_SHRINK_PENDING,	"shrink_pending") \
	EM( FUSE_ISIZE_SHRINK,		"shrink")	\
	EMe(FUSE_ISIZE_LAG,		"lag")

#undef EM
#undef EMe
#define EM(a, b)	TRACE_DEFINE_ENUM(a);
#define EMe(a, b)	TRACE_DEFINE_ENUM(a);
FUSE_ISIZE_REASONS
#undef EM
#undef EMe
#define EM(a, b)	{ a, b },
#define EMe(a, b)	{ a, b }

/*
 * Under DLM i_size is this node's view only; recording every change with its
 * reason is what lets a lost update be tied to the local EOF at writeback.
 * "lag" changes nothing: it records a server size below one the server had
 * reached, taken for a stale answer and not for a remote truncate.
 */
TRACE_EVENT(fuse_isize_change,
	TP_PROTO(struct inode *inode, loff_t old_size, loff_t new_size,
		 int reason),

	TP_ARGS(inode, old_size, new_size, reason),

	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(loff_t,		old_size)
		__field(loff_t,		new_size)
		__field(int,		reason)
	),

	TP_fast_assign(
		__entry->connection	=	get_fuse_conn(inode)->dev;
		__entry->nodeid		=	get_fuse_inode(inode)->nodeid;
		__entry->old_size	=	old_size;
		__entry->new_size	=	new_size;
		__entry->reason		=	reason;
	),

	TP_printk("connection %u nodeid %llu i_size %lld -> %lld (%s)",
		  __entry->connection, __entry->nodeid, __entry->old_size,
		  __entry->new_size,
		  __print_symbolic(__entry->reason, FUSE_ISIZE_REASONS))
);

/*
 * A buffered write under DLM that fetched the size after a whole-file
 * invalidate (retry false), or that saw size_gen move again before its range
 * lock was LOCKED and starts over (retry true).  applied tells whether the
 * fetch got a size that was applied: one left stale records no write_size_gen.
 * See fuse_wb_cache_write_iter().
 */
TRACE_EVENT(fuse_write_size_check,
	TP_PROTO(struct inode *inode, u64 size_gen, u64 cur_gen, bool retry,
		 bool applied),

	TP_ARGS(inode, size_gen, cur_gen, retry, applied),

	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(uint64_t,	size_gen)
		__field(uint64_t,	cur_gen)
		__field(loff_t,		i_size)
		__field(bool,		retry)
		__field(bool,		applied)
	),

	TP_fast_assign(
		__entry->connection	=	get_fuse_conn(inode)->dev;
		__entry->nodeid		=	get_fuse_inode(inode)->nodeid;
		__entry->size_gen	=	size_gen;
		__entry->cur_gen	=	cur_gen;
		__entry->i_size		=	i_size_read(inode);
		__entry->retry		=	retry;
		__entry->applied	=	applied;
	),

	TP_printk("connection %u nodeid %llu size_gen %llu -> %llu i_size %lld (%s)",
		  __entry->connection, __entry->nodeid, __entry->size_gen,
		  __entry->cur_gen, __entry->i_size,
		  __entry->retry ? "retry" :
		  __entry->applied ? "fetched" : "fetched, size stale")
);

/*
 * The size a write grant reply carried, an append's or an ordinary write's,
 * applied by fuse_dlm_grant_size(): i_size moved from old to new_size (equal
 * when the size changed nothing).  replace: the mapping had no dirty or
 * writeback folio, and for an ordinary write i_size had not changed since the
 * request was sent, so the size replaced i_size, also when that lowered it;
 * otherwise it only raised i_size.
 */
TRACE_EVENT(fuse_grant_size,
	TP_PROTO(struct inode *inode, u64 size, loff_t old, loff_t new_size,
		 bool replace),

	TP_ARGS(inode, size, old, new_size, replace),

	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(uint64_t,	size)
		__field(loff_t,		old)
		__field(loff_t,		new_size)
		__field(bool,		replace)
	),

	TP_fast_assign(
		__entry->connection	=	get_fuse_conn(inode)->dev;
		__entry->nodeid		=	get_fuse_inode(inode)->nodeid;
		__entry->size		=	size;
		__entry->old		=	old;
		__entry->new_size	=	new_size;
		__entry->replace	=	replace;
	),

	TP_printk("connection %u nodeid %llu size %llu i_size %lld -> %lld%s",
		  __entry->connection, __entry->nodeid, __entry->size,
		  __entry->old, __entry->new_size,
		  __entry->replace ? " (replace)" : "")
);

/*
 * An append on a FUSE_APPEND_LOCK connection got its position.  A request
 * sent for it shows as fuse_grant_size before this; none means a held
 * write grant covered the tail.
 */
TRACE_EVENT(fuse_append_grant,
	TP_PROTO(struct inode *inode, size_t len, loff_t pos, bool latched),

	TP_ARGS(inode, len, pos, latched),

	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(size_t,		len)
		__field(loff_t,		pos)
		__field(bool,		latched)
	),

	TP_fast_assign(
		__entry->connection	=	get_fuse_conn(inode)->dev;
		__entry->nodeid		=	get_fuse_inode(inode)->nodeid;
		__entry->len		=	len;
		__entry->pos		=	pos;
		__entry->latched	=	latched;
	),

	TP_printk("connection %u nodeid %llu len %zu pos %lld%s",
		  __entry->connection, __entry->nodeid, __entry->len,
		  __entry->pos, __entry->latched ? " latched" : "")
);

TRACE_EVENT(fuse_writeback_range,
	TP_PROTO(struct inode *inode, u64 pos, unsigned int len,
		 u64 end_pos, unsigned int send_len),

	TP_ARGS(inode, pos, len, end_pos, send_len),

	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(uint64_t,	pos)
		__field(uint32_t,	len)
		__field(uint32_t,	send_len)
		__field(uint64_t,	end_pos)
		__field(loff_t,		i_size)
	),

	TP_fast_assign(
		__entry->connection	=	get_fuse_conn(inode)->dev;
		__entry->nodeid		=	get_fuse_inode(inode)->nodeid;
		__entry->pos		=	pos;
		__entry->len		=	len;
		__entry->send_len	=	send_len;
		__entry->end_pos	=	end_pos;
		__entry->i_size		=	i_size_read(inode);
	),

	TP_printk("connection %u nodeid %llu pos %llu len %u send %u end_pos %llu i_size %lld",
		  __entry->connection, __entry->nodeid, __entry->pos,
		  __entry->len, __entry->send_len, __entry->end_pos,
		  __entry->i_size)
);

TRACE_EVENT(fuse_qlease_reply,
	TP_PROTO(struct inode *inode, const struct fuse_quota_lease *ql,
		 bool wanted),
	TP_ARGS(inode, ql, wanted),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(uint64_t,	lease_id)
		__field(uint64_t,	tsd_seq)
		__field(uint64_t,	ug_seq)
		__field(int32_t,	ttl_ms)
		__field(int32_t,	tsd_ttl_ms)
		__field(uint32_t,	flags)
		__field(int32_t,	error)
		__field(bool,		wanted)
	),
	TP_fast_assign(
		__entry->connection	= get_fuse_conn(inode)->dev;
		__entry->nodeid		= get_fuse_inode(inode)->nodeid;
		__entry->lease_id	= ql->lease_id;
		__entry->tsd_seq	= ql->tsd_seq;
		__entry->ug_seq		= ql->ug_seq;
		__entry->ttl_ms		= ql->ttl_ms;
		__entry->tsd_ttl_ms	= ql->tsd_ttl_ms;
		__entry->flags		= ql->flags;
		__entry->error		= ql->error;
		__entry->wanted		= wanted;
	),
	TP_printk("connection %u nodeid %llu lease %llx tsd_seq %llu ug_seq %llu ttl %d tsd_ttl %d flags %x error %d wanted %d",
		  __entry->connection, __entry->nodeid, __entry->lease_id,
		  __entry->tsd_seq, __entry->ug_seq, __entry->ttl_ms,
		  __entry->tsd_ttl_ms, __entry->flags,
		  __entry->error, __entry->wanted)
);

DECLARE_EVENT_CLASS(fuse_qlease_class,
	TP_PROTO(struct fuse_qlease *l),
	TP_ARGS(l),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	lease_id)
		__field(uint64_t,	tsd_seq)
		__field(uint64_t,	ug_seq)
		__field(long,		ug_left_ms)
		__field(long,		tsd_left_ms)
		__field(bool,		ug_rejected)
		__field(bool,		tsd_rejected)
	),
	TP_fast_assign(
		__entry->connection	= l->fc->dev;
		__entry->lease_id	= l->lease_id;
		__entry->tsd_seq	= l->tsd.seq;
		__entry->ug_seq		= l->ug.seq;
		__entry->ug_left_ms	= (long)(l->ug.deadline - jiffies) * 1000 / HZ;
		__entry->tsd_left_ms	= (long)(l->tsd.deadline - jiffies) * 1000 / HZ;
		__entry->ug_rejected	= l->ug.rejected;
		__entry->tsd_rejected	= l->tsd.rejected;
	),
	TP_printk("connection %u lease %llx tsd_seq %llu ug_seq %llu ug left %ld ms rejected %d tsd left %ld ms rejected %d",
		  __entry->connection, __entry->lease_id, __entry->tsd_seq,
		  __entry->ug_seq, __entry->ug_left_ms, __entry->ug_rejected,
		  __entry->tsd_left_ms, __entry->tsd_rejected)
);

DEFINE_EVENT(fuse_qlease_class, fuse_qlease_install,
	     TP_PROTO(struct fuse_qlease *l), TP_ARGS(l));
DEFINE_EVENT(fuse_qlease_class, fuse_qlease_extend,
	     TP_PROTO(struct fuse_qlease *l), TP_ARGS(l));
DEFINE_EVENT(fuse_qlease_class, fuse_qlease_expire,
	     TP_PROTO(struct fuse_qlease *l), TP_ARGS(l));

/*
 * @ninodes: inodes writeback was asked for, including those where congestion
 * made it start nothing; @nleft: dirty ones left alone, overwritten only;
 * @all: every dirty inode was due
 */
TRACE_EVENT(fuse_qlease_flush,
	TP_PROTO(struct fuse_qlease *l, unsigned int ninodes,
		 unsigned int nleft, bool all),
	TP_ARGS(l, ninodes, nleft, all),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	lease_id)
		__field(unsigned int,	ninodes)
		__field(unsigned int,	nleft)
		__field(bool,		all)
	),
	TP_fast_assign(
		__entry->connection	= l->fc->dev;
		__entry->lease_id	= l->lease_id;
		__entry->ninodes	= ninodes;
		__entry->nleft		= nleft;
		__entry->all		= all;
	),
	TP_printk("connection %u lease %llx inodes %u left %u all %d",
		  __entry->connection, __entry->lease_id, __entry->ninodes,
		  __entry->nleft, __entry->all)
);

/*
 * An overwrite or a store admitted by TSD while UG was expired or rejected;
 * @kicked: it queued the background renewal
 */
TRACE_EVENT(fuse_qlease_overwrite,
	TP_PROTO(struct inode *inode, uint64_t lease_id, bool ug_rejected,
		 bool kicked),
	TP_ARGS(inode, lease_id, ug_rejected, kicked),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(uint64_t,	lease_id)
		__field(bool,		ug_rejected)
		__field(bool,		kicked)
	),
	TP_fast_assign(
		__entry->connection	= get_fuse_conn(inode)->dev;
		__entry->nodeid		= get_fuse_inode(inode)->nodeid;
		__entry->lease_id	= lease_id;
		__entry->ug_rejected	= ug_rejected;
		__entry->kicked		= kicked;
	),
	TP_printk("connection %u nodeid %llu lease %llx ug %s kicked %d",
		  __entry->connection, __entry->nodeid, __entry->lease_id,
		  __entry->ug_rejected ? "rejected" : "expired",
		  __entry->kicked)
);

/* @flags: FUSE_QLEASE_* of the admit reply, 0 when @err is set */
TRACE_EVENT(fuse_qlease_renew,
	TP_PROTO(struct fuse_qlease *l, bool background, bool ug_only, int err,
		 uint32_t flags),
	TP_ARGS(l, background, ug_only, err, flags),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	lease_id)
		__field(bool,		background)
		__field(bool,		ug_only)
		__field(int,		err)
		__field(uint32_t,	flags)
	),
	TP_fast_assign(
		__entry->connection	= l->fc->dev;
		__entry->lease_id	= l->lease_id;
		__entry->background	= background;
		__entry->ug_only	= ug_only;
		__entry->err		= err;
		__entry->flags		= flags;
	),
	TP_printk("connection %u lease %llx background %d ug_only %d err %d flags %x",
		  __entry->connection, __entry->lease_id, __entry->background,
		  __entry->ug_only, __entry->err, __entry->flags)
);

/*
 * A renewal's admit reply after the voucher seq check: installed, or dropped
 * because a newer reply was applied while the renewal was in flight. The
 * reply_* fields and flags are the reply's; the other lease fields are the
 * resulting state.
 */
TRACE_EVENT(fuse_qlease_renew_reply,
	TP_PROTO(struct fuse_qlease *l, const struct fuse_quota_lease *ql,
		 bool installed),
	TP_ARGS(l, ql, installed),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	lease_id)
		__field(uint64_t,	reply_tsd_seq)
		__field(uint64_t,	reply_ug_seq)
		__field(uint64_t,	tsd_seq)
		__field(uint64_t,	ug_seq)
		__field(uint32_t,	flags)
		__field(int32_t,	ttl_ms)
		__field(int32_t,	tsd_ttl_ms)
		__field(long,		ug_left_ms)
		__field(long,		tsd_left_ms)
		__field(bool,		ug_rejected)
		__field(bool,		tsd_rejected)
		__field(bool,		installed)
	),
	TP_fast_assign(
		__entry->connection	= l->fc->dev;
		__entry->lease_id	= l->lease_id;
		__entry->reply_tsd_seq	= ql->tsd_seq;
		__entry->reply_ug_seq	= ql->ug_seq;
		__entry->tsd_seq	= l->tsd.seq;
		__entry->ug_seq		= l->ug.seq;
		__entry->flags		= ql->flags;
		__entry->ttl_ms		= ql->ttl_ms;
		__entry->tsd_ttl_ms	= ql->tsd_ttl_ms;
		__entry->ug_left_ms	= (long)(l->ug.deadline - jiffies) * 1000 / HZ;
		__entry->tsd_left_ms	= (long)(l->tsd.deadline - jiffies) * 1000 / HZ;
		__entry->ug_rejected	= l->ug.rejected;
		__entry->tsd_rejected	= l->tsd.rejected;
		__entry->installed	= installed;
	),
	TP_printk("connection %u lease %llx reply tsd_seq %llu ug_seq %llu ttl %d tsd_ttl %d flags %x installed %d tsd_seq %llu ug_seq %llu ug left %ld ms rejected %d tsd left %ld ms rejected %d",
		  __entry->connection, __entry->lease_id,
		  __entry->reply_tsd_seq, __entry->reply_ug_seq,
		  __entry->ttl_ms, __entry->tsd_ttl_ms,
		  __entry->flags, __entry->installed, __entry->tsd_seq,
		  __entry->ug_seq, __entry->ug_left_ms, __entry->ug_rejected,
		  __entry->tsd_left_ms, __entry->tsd_rejected)
);

/* The session quota state, fired once from the INIT reply */
TRACE_EVENT(fuse_qlease_quota_state,
	TP_PROTO(struct fuse_conn *fc, bool off),
	TP_ARGS(fc, off),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(bool,		off)
	),
	TP_fast_assign(
		__entry->connection	= fc->dev;
		__entry->off		= off;
	),
	TP_printk("connection %u quota %s",
		  __entry->connection, __entry->off ? "off" : "enabled")
);

/* A first-admission FUSE_QUOTA_ADMIT for a cached grant with no lease */
TRACE_EVENT(fuse_qlease_first_admit,
	TP_PROTO(struct inode *inode),
	TP_ARGS(inode),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
	),
	TP_fast_assign(
		__entry->connection	= get_fuse_conn(inode)->dev;
		__entry->nodeid		= get_fuse_inode(inode)->nodeid;
	),
	TP_printk("connection %u nodeid %llu",
		  __entry->connection, __entry->nodeid)
);

/*
 * The grant check again after a lease request sent from it (@sent: a
 * first-admission admit, a lock upcall that carried the first admission, a
 * renewal, or a wait for another task's renewal): @init_us is how long the
 * range lock stayed in INIT (with a writer's inode lock held) for it and,
 * for a renewal, its flush; @err is its result; @held is false when a
 * revoke dropped the grant meanwhile.
 */
TRACE_EVENT(fuse_qlease_recheck,
	TP_PROTO(struct inode *inode, int sent, int err, s64 init_us,
		 bool held),
	TP_ARGS(inode, sent, err, init_us, held),
	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(int,		sent)
		__field(int,		err)
		__field(s64,		init_us)
		__field(bool,		held)
	),
	TP_fast_assign(
		__entry->connection	= get_fuse_conn(inode)->dev;
		__entry->nodeid		= get_fuse_inode(inode)->nodeid;
		__entry->sent		= sent;
		__entry->err		= err;
		__entry->init_us	= init_us;
		__entry->held		= held;
	),
	TP_printk("connection %u nodeid %llu sent %s err %d init %lld us held %d",
		  __entry->connection, __entry->nodeid,
		  __print_symbolic(__entry->sent,
				   { FUSE_QLEASE_SENT_ADMIT, "admit" },
				   { FUSE_QLEASE_SENT_LOCK, "lock" },
				   { FUSE_QLEASE_SENT_RENEW, "renew" },
				   { FUSE_QLEASE_SENT_WAIT, "wait" }),
		  __entry->err, __entry->init_us, __entry->held)
);

TRACE_EVENT(fuse_readfolio_reply,
	TP_PROTO(struct inode *inode, loff_t pos, size_t len,
		 ssize_t res),

	TP_ARGS(inode, pos, len, res),

	TP_STRUCT__entry(
		__field(dev_t,		connection)
		__field(uint64_t,	nodeid)
		__field(loff_t,		pos)
		__field(size_t,		len)
		__field(ssize_t,	res)
		__field(loff_t,		i_size)
	),

	TP_fast_assign(
		__entry->connection	=	get_fuse_conn(inode)->dev;
		__entry->nodeid		=	get_fuse_inode(inode)->nodeid;
		__entry->pos		=	pos;
		__entry->len		=	len;
		__entry->res		=	res;
		__entry->i_size		=	i_size_read(inode);
	),

	TP_printk("connection %u nodeid %llu pos %lld len %zu res %zd i_size %lld",
		  __entry->connection, __entry->nodeid, __entry->pos,
		  __entry->len, __entry->res, __entry->i_size)
);

#endif /* _TRACE_FUSE_H */

#undef TRACE_INCLUDE_PATH
#define TRACE_INCLUDE_PATH .
#define TRACE_INCLUDE_FILE fuse_trace
#include <trace/define_trace.h>
