/**
 * @file nodus_light_storage_fresh.h
 * @brief Light storage node, package 7, second step, point 6 ("fresh blocks"):
 *        the driver of the downloader — the seven steps that
 *        src/storage/nodus_span_fill.h lists under "WHAT PACKAGE 7 HAS TO
 *        CALL, IN THIS ORDER", as ONE object of the HOST THREAD (plan docs/
 *        plans/approved/2026-12-23-light-storage-node.md 5.1 two threads, 5.6
 *        "Fresh blocks", 5.7 who may stay connected, 5.10 "Deletion", 6.4
 *        files, section 8, T9; decision K25-6 "download block bodies, bind
 *        each one … keep the last 7 paydays on disk").
 *
 * This object has no socket, no thread and no clock of its own. The time
 * comes with every call (monotonic nanoseconds); everything else it needs
 * comes through the rows of nlsb_cfg_t, and every row answers from memory
 * (the host copies under a lock of its own): the host thread never waits for
 * the chain thread. It makes NO 4001 call; the validator set that the light
 * store lacks is asked for through the hub (nls_lb_request / nls_lb_result)
 * and decoded here.
 *
 * ── WHAT THE HOST OBJECT CALLS, IN THIS ORDER ────────────────────────────
 *  nlsh_new … after the host and the peer table exist:
 *      f = nlsb_new(&cfg)          cfg.seg_dir is the host's seg_dir; cfg.db is
 *                                  the host's storage.db handle (the wrapper's
 *                                  nlsh_db_handle), cfg.hash_src the wrapper's
 *                                  nlsh_db_hash_src (it locks inside every
 *                                  call), cfg.db_lock / db_unlock the
 *                                  wrapper's nlsh_db_lock / nlsh_db_unlock
 *                                  with db_ctx = the wrapper; cfg.rows are the
 *                                  host's rows (below), rows.user = the host
 *                                  object.
 *  every 0x40 message the host receives (r_recv_40), whatever its size:
 *      nlsb_on_message(f, peer_id, msg, len, now_ns)
 *                                  the host keeps ANSWERING a peer's
 *                                  StatusRequest and BlockRequest itself and
 *                                  keeps recording the StatusResponse height;
 *                                  this object takes the same message as well
 *                                  (its StatusResponse feeds the downloader)
 *                                  and its own answers to those two requests
 *                                  are dropped, so a peer gets one answer.
 *                                  A message above 64 bytes can only be a
 *                                  BlockResponse; it is read only while a span
 *                                  is open, otherwise it is dropped unread.
 *  every host pass, BEFORE nodus_p2p_host_poll and before a held probe is
 *  looked at, in nlsh_poll:
 *      nlsb_record(f, h->cur, caps.build)
 *                                  the context that names segment k published is
 *                                  the one by which a probe of the new epoch is
 *                                  answered: the file of k, built before, must
 *                                  be recorded by then, or the answer is "not
 *                                  held" and the epoch is not paid (seen in the
 *                                  harness, 2026-12-24).
 *  every host pass, after nodus_p2p_host_poll, in nlsh_poll:
 *      nlsb_pass(f, h->cur, caps.build, caps.fresh, now_ns)
 *                                  h->cur is the context of that pass (NULL
 *                                  before the first); build and fresh are the
 *                                  caps of nlsh_decide. One pass does ONE
 *                                  bounded piece of heavy work (below).
 *  the module that fetches assigned files, on every pass and AFTER nlsb_pass,
 *  for a k it wants and for the k it is fetching:
 *      nlsb_claims(f, k)           1 = this object builds k or is about to
 *                                  (do not fetch it, let go of it)
 *  nlsh_free … before the host and the hub go:
 *      nlsb_free(f)                the span file and a build in progress
 *                                  stay on disk and resume; calls no row.
 *  Freed by whom: everything this object allocates is freed by nlsb_free;
 *  the strings of nlsb_cfg_t are copied; the pointers (hub, db, rows.user,
 *  hash_src.ctx) are BORROWED and must outlive nlsb_free.
 *
 * ── THE SEVEN STEPS (header of nodus_span_fill.h) AND WHERE THEY ARE ─────
 *  1. storage.db: opened by the embedder (nlsc_db_open: DAMAGED → delete and
 *     open again, OTHER_CHAIN / SCHEMA → the role is refused); here only the
 *     handle is used, through the lock rows. One transaction per call
 *     sequence; the lock is NEVER held across a call that reads the database
 *     through the hash source (nodus_spanw_step, nodus_spanw_finish).
 *  2. the spool: at the first pass that has a context, every `span-*.tmp` is
 *     listed (nodus_spool_open, nodus_spool_files, closed again) and sorted:
 *       - below the oldest period of the 7-period window → nodus_span_gc;
 *       - incomplete and entirely inside periods the chain has already
 *         published (high <= kP of the newest published k) → discarded
 *         (nodus_span_discard): its blocks belong to published segments, which
 *         the fetch of assigned files delivers; finishing it could wedge
 *         every newer span (ERR_OVERLAP) when the peers no longer have the
 *         blocks;
 *       - the others are queued and re-checked one after the other with
 *         nodus_span_open_begin / _step (a slice per pass, see "THE PASS"),
 *         then finished like a new span; when its turn comes and the light
 *         store has no header at `high` (the row says "not there") the file
 *         is discarded: nothing binds its blocks.
 *     An index is closed before anything is opened, deleted or accepted.
 *  3. one span per epoch: when T, the header of the newest context, is above
 *     the highest complete height c and the epoch of T starts at or above c
 *     (T > c and boundary_of(T) >= c, boundary_of(x) = ((x - 1) / E) * E; c is
 *     nodus_spool_complete_to over the spool of kP, k the newest published
 *     segment), a span (c, T] is opened. With one context per epoch T lies a few
 *     blocks after the boundary, sometimes fewer than the T before it, so T - c
 *     can be a little under E and "E above" would wait a whole epoch; and when c
 *     is a multiple of E (the span before ended at the last block of its epoch)
 *     the first context of the next epoch has boundary_of(T) = c and opens one.
 *     A second context of the same epoch opens nothing: its boundary_of(T') is
 *     below the c the span before left (T' >= c + E is contained in the rule);
 *     T is the header h + 1 of the context, so T - kP <= P + 2E =
 *     NODUS_SPAN_MAX_BLOCKS always. A first start starts at kP.
 *  4. peers: the rows list the connected peers that may hold blocks; this
 *     object numbers them (a number is never used for another peer),
 *     nodus_span_peer_add / _gone, feeds the messages, polls every pass, and
 *     carries out what nodus_span_take returns.
 *  5. a complete span: ONE transaction puts its hashes into storage.db, then
 *     the span is freed.
 *  6. periods: a period whose blocks (k-1)P + 1 … kP + 1 are all in the spool
 *     and whose segment file is not held is built in steps; a file whose
 *     segment is NOT published yet has no proven root: it is NOT recorded and
 *     not served; when the context shows k published, Root(k) is compared and
 *     only an equal root is written with nodus_sdb_put_file.
 *  7. nodus_span_gc and nodus_sdb_prune_hashes_below after a build (never
 *     above what an unbuilt period still needs). Deleting segment files and
 *     counting "3 of 7" are the host object's.
 *
 * ── THE PASS (what one nlsb_pass can cost) ───────────────────────────────
 *  Light, every pass: the peer list, the machine's poll and its outputs.
 *  Then exactly ONE of the heavy pieces, in this order:
 *    a re-check slice of an existing span file  NLSB_REPLAY_BLOCKS blocks or
 *                                               NLSB_REPLAY_BYTES, the first
 *                                               to be reached (at least one
 *                                               block)
 *    the hashes of a complete span into storage.db     one transaction of at
 *                                               most NODUS_SPAN_MAX_BLOCKS + 1
 *                                               rows
 *    a build step                               NLSB_STEP_PIECES pieces (a
 *                                               piece is a header, a part or
 *                                               the commit of one height; one
 *                                               height is two or more) = at
 *                                               most that many blocks read
 *    the end of a build                         P hash reads from storage.db,
 *                                               the publish (fsync, rename)
 *    the opening of a build                     P + 1 spool lookups
 *    after a comparison (below)                 nodus_span_gc and the prune
 *                                               of the hashes nobody needs
 *    the discovery of a new span or a build     one spool index (one read of
 *                                               the framing of every span file)
 *  nlsb_record, before all that: one comparison and one storage.db write for
 *  each period built and now published (one per P blocks; more only when a
 *  context comes after a long pause, at most NLSB_BUILT_MAX).
 *  The messages the machine accepts in nlsb_on_message cost one block each
 *  (decode, part set, one write), as the machine's own contract says.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_LIGHT_STORAGE_FRESH_H
#define NODUS_LIGHT_STORAGE_FRESH_H

#include "nodus_light_storage.h"
#include "storage/nodus_span_fill.h"
#include "storage/nodus_storage_db.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── the numbers (every one named, the reason beside it) ─────────────── */

/** A peer id as the host's table names it (the p2p ID, hex + NUL). */
#define NLSB_PEER_ID_MAX      80u
/** CHOSEN: pieces of one build step. A height is two or more pieces, so a
 *  pass reads at most 32 blocks (16 at one part each); at today's blocks (42
 *  KB on average, plan 5.6) that is about 1.4 MB read and hashed, about a
 *  millisecond; at the chain's largest block (22 020 096 bytes) one piece is
 *  one block, 22 MB, and a pass of 32 is the worst case that can occur only
 *  with such blocks. Smaller than the 10 s of a probe by orders of magnitude;
 *  larger than 1 so that the 2 x 17 280 pieces of a segment take 1 080 passes,
 *  not 34 560. */
#define NLSB_STEP_PIECES      32u
/** CHOSEN: one slice of the re-check of an existing span file: at most this
 *  many blocks, or at least this many bytes (whichever first, one block at the
 *  least). 64 blocks at 42 KB = 2.7 MB; a 22 MB block is a slice of one. */
#define NLSB_REPLAY_BLOCKS    64u
#define NLSB_REPLAY_BYTES     (4ull * 1024ull * 1024ull)
/** What rows.light_block answers (below). */
#define NLSB_LB_FOUND  0
#define NLSB_LB_NONE   1
#define NLSB_LB_LATER  2
/** CHOSEN: after NLSB_LB_LATER the row is asked again after this long. */
#define NLSB_LATER_NS  (500LL * 1000000LL)

/** CHOSEN: a validator set that did not come (the hub's request failed, or
 *  its answer was refused) is asked for again after this long, and the hub's
 *  chain thread takes the next node first (nodus_light_storage_chain.c). */
#define NLSB_LB_GAP_NS        (10LL * 1000000000LL)
/** CHOSEN: a plan that found no top header (the light store has none yet) or
 *  failed to open is tried again after this long; a plan reads the framing of
 *  every span file. */
#define NLSB_PLAN_GAP_NS      (10LL * 1000000000LL)
/** CHOSEN: a span that made no progress (no block accepted, nothing opened)
 *  for this long no longer claims its periods: "a span that was lost must not
 *  claim for ever". A build that waits this long for its validator set is
 *  given up for the same reason. Ten minutes is about 128 blocks of the chain (4.7 s a
 *  block, plan section 1) and many times the 15 s a request may take. */
#define NLSB_LOST_NS          (600LL * 1000000000LL)
/** CHOSEN: a write error stops the work until the next context, or until this
 *  long after the error, whichever comes first. A context comes once per epoch
 *  (about 56 minutes on a busy chain, up to about 13 hours on a quiet one), too
 *  late for a file another program held for a moment. The host's own write
 *  errors use the same time (NLSH_DISK_RETRY_NS). */
#define NLSB_FAILED_RETRY_NS  (60LL * 1000000000LL)
/** CHOSEN: a peer the machine closed is not taken again for this long, so a
 *  host that could not close it does not see it asked again every pass. */
#define NLSB_BAN_NS           (60LL * 1000000000LL)
#define NLSB_BAN_MAX          16u
/** CHOSEN: span files re-checked at the start (the plan keeps "a few dozen",
 *  6.4: one per E blocks, the oldest below the window already collected). */
#define NLSB_QUEUE_MAX        256u
/** Periods built and not yet recorded, remembered with their roots; and
 *  periods refused. The window is 7 periods (NODUS_SPAN_RETAIN_PERIODS). */
#define NLSB_BUILT_MAX        16u
#define NLSB_REFUSED_MAX      16u
/** CHOSEN: a build whose spool or stored hash the writer refuses is run again
 *  (the blocks of that height are dropped and fetched again) this many times
 *  for one period; the next refusal marks the period refused, so a wrong hash
 *  in storage.db cannot make an endless download. */
#define NLSB_REFUSE_TRIES     2u

/* ── what the object tells the host through a row ────────────────────── */

typedef enum {
    NLSB_REP_SPAN_WRITE = 1,   /* a write or fsync of a span file failed     */
    NLSB_REP_BUILD_IO,         /* the segment build failed (I/O or memory)   */
    NLSB_REP_DB,               /* storage.db refused the hashes / the file   */
    NLSB_REP_DB_CONFLICT       /* a hash that differs from the stored one    */
} nlsb_rep_t;

typedef struct {
    void *user;
    /** Send `msg` (a 0x40 message) to the peer. 0 / -1 (the peer is gone). The
     *  host may inspect it: a StatusRequest sent here is an ask it need not
     *  repeat. */
    int (*send)(void *u, const char *peer_id, const uint8_t *msg, size_t len);
    /** Close the connection: `code` is nodus_span_close_t, `detail` a
     *  nodus_span_v_t (BAD_BLOCK), `height` the height concerned. The host
     *  logs the reason. */
    void (*close_peer)(void *u, const char *peer_id, int code, int detail,
                       uint64_t height);
    /** The connected peers that may hold blocks (plan 5.7: the verified
     *  validators and pins; members answer no status), at most `cap`; the
     *  count is returned. Ids only: this object numbers them. */
    size_t (*peers)(void *u, char (*ids)[NLSB_PEER_ID_MAX], size_t cap);
    /** The light block (a tendermint LightBlock proto: header, commit and
     *  validator set, as nodus_light_storage_chain.h's light_block hands them
     *  to nls_lb_done) of a verified `height`, malloc'd. Answered from memory:
     *  NLSB_LB_FOUND; NLSB_LB_NONE = the light client has looked and does not
     *  have it; NLSB_LB_LATER = not looked up yet, ask again. Only NONE makes
     *  this object throw a span file away (nothing binds its blocks), so a
     *  host that does not know yet must never answer NONE. */
    int (*light_block)(void *u, uint64_t height, uint8_t **bytes, size_t *len);
    /** Something failed that stops the work until the next context or
     *  NLSB_FAILED_RETRY_NS after the failure (a write error, a database
     *  refusal): nothing more is asked for. NULL = ignore. */
    void (*report)(void *u, nlsb_rep_t what, uint64_t height);
} nlsb_rows_t;

typedef struct {
    const char          *seg_dir;    /* <data>/segments: span-*.tmp and seg-k.* */
    nls_t               *hub;        /* nls_lb_request / nls_lb_result          */
    nodus_sdb_t         *db;         /* storage.db                              */
    nodus_seg_hash_src_t hash_src;   /* the build's source; locks by itself     */
    /** storage.db has ONE owner at a time: the handle is used under these two
     *  rows (the wrapper's nlsh_db_lock / nlsh_db_unlock, db_ctx = the
     *  wrapper) for one whole read or one whole transaction, never across a
     *  call that reads through hash_src. NULL, NULL = one thread uses it. */
    void               (*db_lock)(void *ctx);
    void               (*db_unlock)(void *ctx);
    void                *db_ctx;
    nlsb_rows_t          rows;
    /** TESTS ONLY: every field 0 = the plan's number / the constants above. */
    nodus_span_cfg_t     span;
    uint32_t             step_pieces;
    uint32_t             replay_blocks;
    uint64_t             replay_bytes;
} nlsb_cfg_t;

typedef struct nlsb nlsb_t;

/** NULL (logged) on a bad argument or memory. */
nlsb_t *nlsb_new(const nlsb_cfg_t *cfg);
void nlsb_free(nlsb_t *f);

/** One whole 0x40 message of `peer_id`. */
void nlsb_on_message(nlsb_t *f, const char *peer_id, const uint8_t *msg,
                     size_t len, int64_t now_ns);

/** Compare the root of every period built earlier with the published one of
 *  `ctx` and record what is equal. Nothing without a context, with `build` 0 or
 *  after a failure (until the next context or NLSB_FAILED_RETRY_NS later).
 *  nlsb_pass does it too. */
void nlsb_record(nlsb_t *f, const nls_ctx_t *ctx, int build);

/** TEST ONLY: as if this object had built period k with this root. */
void nlsb_test_built(nlsb_t *f, uint64_t k, const uint8_t root[64]);

/** One host pass. `ctx` NULL = no context yet (nothing is started). `build`
 *  and `fresh` are the caps of nlsh_decide; a cap that is 0 stops that part in
 *  order: fresh 0 closes the span (its file stays and resumes), build 0 closes
 *  a build in progress (its temporary files stay and resume). */
void nlsb_pass(nlsb_t *f, const nls_ctx_t *ctx, int build, int fresh,
               int64_t now_ns);

/** 1 = do not fetch the segment file k, and let go of a fetch of k that is
 *  under way: this object builds it, or the spool and the live spans together
 *  reach block kP + 1 (a span is live while one made progress in the last
 *  NLSB_LOST_NS). 0 = built, recorded, refused, held, outside the window of 7
 *  periods, a hole that no span covers, or this object cannot build now (cap
 *  0, a failure until the next context or NLSB_FAILED_RETRY_NS later). At the
 *  start, until the spool has
 *  been read, the answer is 1 for the whole window.
 *
 *  The build and the fetch write the SAME seg-k.dat.tmp. That is why the
 *  fetch asks on EVERY pass, after nlsb_pass, also for the k it is working on:
 *  a build opens one pass after its period was first claimed as complete, so
 *  the fetch has closed its own by then. What the fetch left in the file is
 *  taken over (every record is verified again). */
int nlsb_claims(const nlsb_t *f, uint64_t k);

typedef struct {
    int      starting;           /* the first listing of the spool has not run */
    int      span_open;          /* a span exists                              */
    int      span_replaying;
    uint64_t span_low, span_high;
    uint64_t span_accepted;      /* blocks the open span has accepted          */
    uint64_t spans_opened, spans_completed, spans_discarded;
    uint64_t replay_slices;      /* nodus_span_open_step calls                 */
    uint64_t replay_blocks_max;  /* the most records one slice checked         */
    uint64_t hashes_stored;      /* spans whose hashes went into storage.db    */
    uint64_t builds_opened, builds_finished, builds_refused;
    uint64_t builds_given_up;    /* no validator set for NLSB_LOST_NS          */
    uint64_t build_steps;
    uint64_t build_at;           /* the height the last build step stood at    */
    uint64_t recorded;           /* nodus_sdb_put_file calls that succeeded    */
    uint64_t files_refused;      /* built root differs from the published one  */
    uint64_t valset_from_store, valset_from_hub, valset_refused;
    uint64_t messages_dropped;   /* a message with no span to read it          */
    uint64_t answers_dropped;    /* the machine's own answers (the host's win) */
    uint64_t closes;             /* peers the machine had closed               */
    uint64_t errors;             /* reports                                    */
    int      failed;
    size_t   peers;
    size_t   queue_left;
} nlsb_stats_t;
void nlsb_stats(const nlsb_t *f, nlsb_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_LIGHT_STORAGE_FRESH_H */
