/**
 * @file nodus_light_storage_chain.h
 * @brief Light storage node, package 7, points 2, 3 and 5: the CHAIN THREAD's
 *        work of `nodus-light storage` — the refresh of plan 5.2 steps 1 to 7,
 *        the rule for WHEN a refresh runs, and the rule for when the 4001
 *        sessions are open (plan docs/plans/approved/2026-12-23-light-
 *        storage-node.md 5.2, 5.10, 5.11; decision Kurultay 29 items 2, 7).
 *
 * This file owns NO socket, NO thread and NO clock. Everything the refresh
 * needs from outside comes through nlsc_io_t, which the embedder (nodus-
 * light.c, second step; a scripted node in test_light_storage_chain) fills:
 * the latest verified light block, the verified light block of height x, a
 * state proof or a page of rows from node i, how many nodes there are, the
 * time, a wait. What it hands to the host thread goes through the hub of
 * nodus_light_storage.h.
 *
 * ── ONE REFRESH (nlsc_refresh) ───────────────────────────────────────────
 *  1. ONE proof per context: leg 5 for this node's key plus at most 127
 *     askers (the host's nls_askers_pick), strictly ascending, 1 to 128 keys;
 *     the others take their turn in later refreshes. The askers are chosen
 *     once per refresh, every node is asked for the same ones, and only a
 *     published context counts them as served.
 *  2. Header h + 1 and only that, waiting for it while it does not exist yet
 *     (the embedder's header_at answers NLSC_H_NOT_YET): header h is never
 *     used. (It is asked for once, only to see that the chain has reached h:
 *     a node that names a later height is not waited for.)
 *  3. nodus_sa_roots_from_composition: the roots bound to that header.
 *  4. Only the lists whose proven root changed since the last verified
 *     refresh are fetched: set members, set headers and chain config WHOLE
 *     (their rows are replaced, not appended: frozen sets are pruned and a
 *     chain-config vote may sort before a row already held); segments
 *     INCREMENTALLY from the last key held (the one list that only grows,
 *     never deleted: plan 5.2 table). Every page of one list comes from one
 *     node at one height, otherwise the list is read again. A cached list
 *     is never believed: it goes into nodus_sa_build like a fetched one,
 *     and when it fails the cache is dropped and the list read whole from
 *     the same node before that node is blamed.
 *  5. nodus_sa_build decides. Its four refusal classes lead to:
 *       BAD_NODE   the node is counted wrong for THIS run, asked again only
 *                  after every other node; another node is asked; the
 *                  current context stays;
 *       ASK_AGAIN  no fault: a new proof and new rows from the same node
 *                  (at most NLSC_AGAIN_MAX times), then the next node;
 *       ROLE       stop; the outcome names the refusal and the hub's state
 *                  becomes EPOCH_DIFFERS or ROLE_REFUSED; it is proven, so
 *                  another node does not help. A newer rule-set generation is
 *                  the exception: this program cannot verify that proof, so
 *                  it is one node's word; the others are asked, and only when
 *                  none of them gives a proof and at least two nodes (or all
 *                  there are) say the same, the state is UPDATE_REQUIRED;
 *       CALLER     NLSC_OUT_INTERNAL (our own argument was wrong).
 *     Silence, RATE_LIMITED, "unknown DNAC method" (an older node), a proof
 *     older than the latest verified header and a header h + 1 that does not
 *     appear are NO FAULT OF THE CONTENT: the next node, and after a full
 *     round the first again after a bounded wait.
 *  6. Member keys of set(H) and set(H - E): the fingerprints the verified
 *     context names as missing, 128 a request, each key asked once per
 *     refresh (nodus_sa_keys_check keeps a key only when its SHA3-512 is the
 *     proven fingerprint); the context is then built once more with them.
 *  7. This node's status and the askers': the registry rows (table 5, the
 *     same keys as the proof) are checked against the proven digests inside
 *     nodus_sa_build exactly as the table of 5.2 step 7 says; a row of THIS
 *     node left out ("unknown") counts the node wrong and asks another.
 *  Then: storage.db gets the verified state in ONE transaction, the seat
 *  set of H + 2 is looked up, the context is published, the status is set.
 *
 * ── WAITS ARE BOUNDED AND NAMED ──────────────────────────────────────────
 *  The module never sleeps. io->wait_ns(why, ns) is the embedder's: it
 *  sleeps (chain thread), or advances the test's counter. All waits of one
 *  refresh together never pass NLSC_WAIT_BUDGET_NS; when it is spent the
 *  refresh ends NLSC_OUT_NO_PROOF and the caller retries after
 *  NLSC_RETRY_NS (nlsc_sched). Every callback is called WITHOUT any lock
 *  held by this module; the hub's mutex is never held across a callback.
 *
 * ── WHEN A REFRESH RUNS (nlsc_sched) ─────────────────────────────────────
 *  A pure function of the state and the time (plan 5.2 "When a refresh
 *  runs", "The epoch boundary with many members"; decision 2026-12-25 "one
 *  state proof per epoch", docs/plans/decisions/2026-12-25-light-storage-
 *  proof-per-epoch.md): c = max(60 s, members / 2 s); ONE proof per epoch: a
 *  refresh as soon as the validators announce the height H of a new epoch
 *  (ann_b = (announced / E) * E: the state after block H is the state of epoch
 *  H, so H is enough), WITHOUT a look for a header before it, because the
 *  refresh verifies header h + 1 itself; at once for a probe naming an epoch not
 *  verified yet, for this node's own row (see below) and for an unknown
 *  asker, each at most one per interval (10 s for the asker and the probe); at
 *  an epoch boundary member i starts i / 2 seconds after the validators
 *  announced the epoch, except the last `seats` members, a node without a
 *  place and a node whose last verified set is not set(H - E), who start at
 *  once; the boundary refresh takes the place of the ordinary one. A refresh
 *  that was published but is still in the old epoch (the node asked was a block
 *  behind) is asked again after NLSC_AGAIN_NS, at most NLSC_AGAIN_TRIES times
 *  for one ann_b, after that once per c; the first refresh of another ann_b comes
 *  at the earliest NLSC_PROBE_GAP_NS after the last one of this kind. A newer
 *  header of the same epoch starts
 *  nothing: everything a context decides from changes at a boundary only. A
 *  failed refresh holds every trigger back for NLSC_RETRY_NS. A published
 *  context that lacks something (the seats of H + 2, member keys) is completed
 *  by NLSC_WHY_INCOMPLETE: after NLSC_RETRY_NS for the seats, after c for the
 *  keys.
 *
 *  A HEADER is looked for (CHECK_HEADER), at most once per c, ONLY while one of
 *  these holds: there is no context yet; at least one whole epoch was missed
 *  (ann_b above the context's boundary + E: the computer slept, the trust may
 *  have expired; the first look at once, NLSC_PROBE_GAP_NS after the look
 *  before at the earliest, and BEFORE the refresh, later ones per c); the validators announce a newer epoch and the last refresh failed; the
 *  height they announce has not risen for NLSC_STATUS_SILENT_NS, because none
 *  answers or those that do stand still (then the program works as it did
 *  before: a look per c); the last look said there is no network. The loop
 *  looks at an expired trust every NLCMD_REROOT_RETRY_NS (nodus_light_storage_
 *  cmd.c), when the upkeep of the nodes asks for one (nlcmd_upd_t.look_wanted),
 *  and, in a local test only, by `--update-every`. Otherwise nothing is
 *  offered (NLSC_ACT_NONE).
 *
 *  THIS NODE'S OWN REGISTRY ROW (nlsc_look_own, NLSC_ACT_LOOK_OWN): once per c
 *  except in the last NLSC_QUIET_BLOCKS before an epoch,
 *  with a context present, ONE node (the next each time) is asked for this
 *  node's own row (table 5) and it is compared with the row, or the absence,
 *  of the last verified context. A difference ("changed") causes an own refresh
 *  until the next refresh that ends published. The answer is used for nothing
 *  else: only a proof changes the state, so a node that lies costs one refresh
 *  per c at most.
 *
 * ── THE SESSIONS (nlsc_sessions; plan 5.11 "Session places") ────────────
 *  The storage role opens its 4001 sessions WITH THE NODE KEY (not the
 *  throw-away key `nodus-light` uses without the role): the proof service
 *  and the fair admission count members by the authenticated key. While
 *  c <= 60 s the sessions stay open. While c is above 60 s they are opened
 *  for a refresh (and for the header check that belongs to it) and closed
 *  after it, so that 1024 members with c = 512 s do not hold 960 places.
 *  nlsc_sessions() answers OPEN_NOW / CLOSE_NOW / KEEP from the interval,
 *  whether work is running and when the next work is due.
 *
 * ── THE EMBEDDER'S CONTRACT (second step: nodus-light.c) ─────────────────
 *  Chain thread (one thread; the only caller of nlsc_*):
 *    loop: ask nlsc_sched(); when it says CHECK_HEADER call the light
 *    client's update (the only place a new header is learned) and
 *    nls_note_trusted(latest height), then nlsc_note_check(); when REFRESH call
 *    nlsc_refresh() and nlsc_note_refresh(); when LOOK_OWN call nlsc_look_own();
 *    when it says NONE (or a time ahead) sleep, the sessions of a large set may
 *    close meanwhile; before each pass fill the fields of nlsc_sched_in_t that
 *    come from the host thread (nls_announced through nlsc_note_announced,
 *    nls_epoch_wanted, nls_askers_unserved) and nlsc_sched_fill;
 *    call nlsc_serve_requests() once per loop for the downloader's
 *    light-block requests; sleep until the next due time or until the host
 *    thread raised a request. io->* may block on the network; they are
 *    called with NO lock held. What io->state_proof / io->rows /
 *    io->light_block hand out is freed by the embedder in io->release(),
 *    which the module calls after it has copied what it keeps.
 *  Host thread: never calls nlsc_*. It uses nls_* only.
 *  Freed by whom: the nlsc_t by nlsc_free (chain thread, after the loop);
 *    each published context by its last user (nls_ctx_release); lists the
 *    module keeps are its own.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_LIGHT_STORAGE_CHAIN_H
#define NODUS_LIGHT_STORAGE_CHAIN_H

#include "nodus_light_storage.h"
#include "storage/nodus_storage_db.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── the numbers (every one named; the reason beside it) ─────────────── */

/** plan 5.2 "How often a header is verified": c = max(60 s, members / 2 s). */
#define NLSC_INTERVAL_MIN_NS        (60LL * 1000000000LL)
#define NLSC_INTERVAL_PER_MEMBER_NS (500LL * 1000000LL)
/** plan 5.2 "The epoch boundary": member i starts i / 2 seconds later. */
#define NLSC_PLACE_STEP_NS          (500LL * 1000000LL)
/** plan 5.2: an unknown asker starts a refresh at most once per 10 s. */
#define NLSC_UNKNOWN_ASKER_GAP_NS   (10LL * 1000000000LL)
/** CHOSEN: a probe of an unverified epoch starts a refresh at once, and the
 *  next one of that kind at the earliest this long after it: a peer that names
 *  epochs the chain has not reached gets no refresh after refresh. */
#define NLSC_PROBE_GAP_NS           (10LL * 1000000000LL)
/** CHOSEN: after a refresh that ended without a context nothing starts
 *  another for this long (the refresh already waited inside; this stops a
 *  loop that would hammer the nodes when all of them answer wrongly at
 *  once). */
#define NLSC_RETRY_NS               (10LL * 1000000000LL)
/** CHOSEN: all waits of one refresh together. A chain without transactions
 *  makes a block every 60 s (create_empty_blocks_interval, nodus_witness_cmt_
 *  node.c), and the proof of its newest state needs the NEXT header: 60 s, the
 *  commit of that block, and two full rounds of waiting (5 s + 10 s) fit. A
 *  refresh that needs more is a node set that cannot answer, which `status`
 *  shows as "no verified assignment". */
#define NLSC_WAIT_BUDGET_NS         (90LL * 1000000000LL)
/** CHOSEN: the first wait for header h + 1 (a bit under half a block); it
 *  doubles up to the second number, so an idle minute costs the nodes 6
 *  questions and not 30. */
#define NLSC_HEADER_STEP_NS         (2LL * 1000000000LL)
#define NLSC_HEADER_STEP_MAX_NS     (16LL * 1000000000LL)
/** CHOSEN: the wait after a full round without an answer; doubles per round. */
#define NLSC_ROUND_WAIT_NS          (5LL * 1000000000LL)
/** CHOSEN: the time one node gets for its lists (waits not counted). The
 *  largest first refresh, 1024 members with all their keys, is about 3 MB: 25 s
 *  on a line of 1 Mbit/s. A node that needs longer is left for the next one. */
#define NLSC_NODE_TIME_NS           (120LL * 1000000000LL)
/** CHOSEN: rounds over the nodes before a refresh gives up. */
#define NLSC_ROUNDS                 3u
/** CHOSEN: new proofs asked from one node after ASK_AGAIN (the chain moves
 *  a block every 4.7 s, rows and proof can straddle one). */
#define NLSC_AGAIN_MAX              3u
/** CHOSEN: how many times one page list is read again when its pages name
 *  different heights. */
#define NLSC_PAGE_RESTARTS          3u
/** CHOSEN: one list at most, in bytes: a node that sends more is wrong, and
 *  no node can fill this machine's memory. The largest list the chain can have
 *  is far below: 3 sets of 1024 members are 258 KB; at 80 bytes a period the
 *  segments, and at 33 bytes a vote the chain configuration, need more than
 *  200 000 rows to reach it. */
#define NLSC_LIST_MAX_BYTES         (16u * 1024u * 1024u)
/** CHOSEN: the nodes the module tracks (the program's list is at most 16). */
#define NLSC_MAX_NODES              64u
/** CHOSEN: the sessions of a role with c above 60 s are opened this long
 *  before work is due (connecting to up to 16 nodes takes a few seconds). */
#define NLSC_SESSION_LEAD_NS        (5LL * 1000000000LL)
/** CHOSEN (decision 2026-12-25): the announced height has not risen for this
 *  long = the hint cannot be relied on (no validator answers, or only one that
 *  stands still), and the header is looked for by interval as before. A chain
 *  without transactions makes a block about every 65 s and the validators are
 *  asked once a minute, so on a chain that runs a rise is seen within about 125 s.
 *  The same time is how long one validator's answer counts for the announced
 *  height. */
#define NLSC_STATUS_SILENT_NS       (180LL * 1000000000LL)
/** CHOSEN: a refresh of the announced epoch that was published but is still in
 *  the old epoch (the node asked was a block behind its validators) is asked
 *  again after this long: a block takes 4.4 s on a chain that is not idle, so
 *  the node has usually caught up by then, and a node that stays behind costs
 *  the others one question each 2 s, three times. */
#define NLSC_AGAIN_NS               (2LL * 1000000000LL)
/** CHOSEN: how many such repeats one announced epoch gets before the refresh
 *  goes back to once per c. */
#define NLSC_AGAIN_TRIES            3u
/** CHOSEN: in the last blocks before an epoch (as the validators announce them)
 *  no look at the own row and no upkeep of the nodes is begun: they may wait
 *  seconds for a node that does not answer, and on a quiet chain the refresh has
 *  about 9 s after block H (nodus_light_storage_host.h, NLSH_STATUS_NEAR_BLOCKS,
 *  the same 3 blocks). */
#define NLSC_QUIET_BLOCKS           3u

/* ── what the embedder gives ─────────────────────────────────────────── */

typedef struct {
    uint64_t height;
    uint8_t  app_hash[64];
    uint8_t  validators_hash[64];
    uint8_t  next_validators_hash[64];
    int64_t  time_unix;     /* the header's own time, seconds; 0 = not told.
                             * Only shown to the user, decides nothing.       */
} nlsc_header_t;

/** A validator set as the light client verified it. `fp` is malloc'd by the
 *  embedder and freed by the module. */
typedef struct {
    uint8_t   hash[64];
    size_t    n;
    uint8_t (*fp)[64];
} nlsc_valset_t;

typedef enum {
    NLSC_H_OK = 0,
    NLSC_H_NOT_YET,     /* the chain has no such header yet                  */
    NLSC_H_FAIL,        /* could not be verified now (providers)             */
    NLSC_H_LOCKED       /* the light client is locked after an attack        */
} nlsc_h_t;

/** The class of one node's answer. */
typedef enum {
    NLSC_R_OK = 0,
    NLSC_R_SILENT,          /* no answer, timeout, send failed, INTERNAL_ERROR */
    NLSC_R_RATE_LIMITED,
    NLSC_R_UNKNOWN_METHOD,  /* an older node: "unknown DNAC method"          */
    NLSC_R_BAD              /* malformed, PROTOCOL_ERROR, NOT_FOUND where the
                             * list must exist: the node's content fault     */
} nlsc_reply_t;

/** A decoded dnac_state_proof answer (nodus_dnac_state_proof_t's fields).
 *  The pointers stay valid until io->release(owner). */
typedef struct {
    uint64_t                   h;
    int                        generation;
    uint8_t                    lr[64];
    const dna_v2_proof_step_t *steps;
    size_t                     n_steps;
    const uint8_t *const      *nodes;
    const size_t              *node_lens;
    size_t                     n_nodes;
    void                      *owner;
} nlsc_proof_t;

/** A decoded dnac_storage_rows page. */
typedef struct {
    uint64_t       height;
    const uint8_t *rows;
    size_t         len;
    int            more;
    void          *owner;
} nlsc_rows_t;

typedef enum {
    NLSC_WAIT_HEADER = 1,   /* header h + 1 (or h + 2, for the seats of a
                             * changed validator set) does not exist yet     */
    NLSC_WAIT_ROUND         /* every node answered without a proof           */
} nlsc_wait_t;

typedef struct {
    void *user;
    int64_t (*now_ns)(void *u);                      /* monotonic            */
    /** Sleep (chain thread) or advance a counter (test). Nonzero = stop. */
    int (*wait_ns)(void *u, int64_t ns, nlsc_wait_t why);
    size_t (*node_count)(void *u);
    /** The latest verified header. 0 / -1. */
    int (*latest)(void *u, nlsc_header_t *out);
    /** The verified header of `height` (verifying forward when it is above
     *  the trusted one). */
    nlsc_h_t (*header_at)(void *u, uint64_t height, nlsc_header_t *out);
    /** The validator set that signs block `height` (its hash is that
     *  header's validators_hash). 0 / -1. */
    int (*validators_at)(void *u, uint64_t height, nlsc_valset_t *out);
    nlsc_reply_t (*state_proof)(void *u, size_t node, const uint8_t (*keys)[64],
                                size_t n_keys, nlsc_proof_t *out);
    /** t = 1..4 with after/after_len (NULL, 0 for the first page); t = 5 and
     *  7 with fps (strictly ascending, 1..128). */
    nlsc_reply_t (*rows)(void *u, size_t node, unsigned t,
                         const uint8_t *after, size_t after_len,
                         const uint8_t (*fps)[64], size_t n_fps,
                         nlsc_rows_t *out);
    /** One light block for the downloader from node `node` (bytes malloc'd,
     *  the caller frees). */
    nlsc_reply_t (*light_block)(void *u, size_t node, uint64_t height,
                                uint8_t **bytes, size_t *len);
    /** The hash list of segment k (table 6: the P block hashes in height
     *  order, exactly 64 x P bytes) from node `node` (bytes malloc'd, the caller
     *  frees). The module checks the length and the proven Root(k) itself
     *  (nlsc_serve_requests): a wrong list counts that node wrong for this
     *  request and the next node is asked. NULL = no list service. */
    nlsc_reply_t (*hash_list)(void *u, size_t node, uint64_t k,
                              uint8_t **bytes, size_t *len);
    void (*release)(void *u, void *owner);
} nlsc_io_t;

/* ── the chain-side object ───────────────────────────────────────────── */

typedef struct nlsc nlsc_t;

typedef struct {
    uint8_t         me[64];       /* this node's fingerprint                 */
    nodus_sdb_t    *db;           /* storage.db, or NULL (nothing persisted) */
    uint32_t        seats;        /* reporter seats (validators), for nlsc_sched
                                   * start-at-once group; informational here */
    /** storage.db has ONE owner at a time (its busy time-out is 0 on purpose,
     *  nodus_storage_db.c): both threads use this one handle under ONE mutex
     *  of its own, not the hub's. These two rows take and give it back; the
     *  module holds it for one whole read or one whole transaction and never
     *  across a network call. NULL, NULL = one thread uses the handle. */
    void          (*db_lock)(void *ctx);
    void          (*db_unlock)(void *ctx);
    void           *db_ctx;
} nlsc_cfg_t;

nlsc_t *nlsc_new(const nlsc_cfg_t *cfg);
void nlsc_free(nlsc_t *st);

/** Read the last verified state from storage.db (segments, chain config,
 *  member keys, last roots). NOTHING read is believed: every list goes
 *  through nodus_sa_build against a new proof before it is used. A db that
 *  answers NONE (empty) is fine. @return 0 / -1 (memory; the db's rc is in
 *  *db_rc when not NULL). */
int nlsc_load(nlsc_t *st, nodus_sdb_rc_t *db_rc);

typedef enum {
    NLSC_OUT_PUBLISHED = 0,  /* a new verified context is the hub's current   */
    NLSC_OUT_STALE,          /* verified, but a newer one was published meanwhile */
    NLSC_OUT_NO_PROOF,       /* no node gave a verifiable assignment          */
    NLSC_OUT_ROLE,           /* the chain cannot carry the role (res.why)     */
    NLSC_OUT_LOCKED,         /* the light client is locked                    */
    NLSC_OUT_STOPPED,        /* the embedder's wait asked to stop             */
    NLSC_OUT_INTERNAL        /* our own failure (memory, argument)            */
} nlsc_out_t;

typedef struct {
    nlsc_out_t         out;
    nodus_sa_status_t  why;          /* ROLE: the refusal; else the last one */
    nodus_sdb_rc_t     db_rc;        /* NODUS_SDB_OK, or what the write said */
    int                published_conflict;
    /* counters of THIS refresh (the tests count requests with them) */
    unsigned req_proof, req_members, req_sets, req_segments, req_cc,
             req_registry, req_keys;
    unsigned nodes_wrong;            /* distinct nodes counted wrong        */
    unsigned builds;                 /* nodus_sa_build calls                */
    int64_t  waited_ns;
} nlsc_result_t;

/** One refresh against the hub. See the file header. */
int nlsc_refresh(nlsc_t *st, const nlsc_io_t *io, nls_t *hub,
                 nlsc_result_t *res);

/** Serve the downloader's pending light-block requests (hub nls_lb_*) and the
 *  hash-list requests of the assigned files (hub nls_hl_*, plan 5.4), one node
 *  after the other until one answers. A hash list is served only while its k
 *  is published in the CURRENT context and k or k - 1 is in its hold list (the
 *  list of k - 1 is asked for the first hash of k's list, which a build of k - 1
 *  needs); it counts only when its length is 64 x P and dna_v2_segment_root
 *  equals the proven Root(k): a node that sends another list is wrong for this
 *  request (logged), the next node is asked. A repeated request for the same k
 *  starts at the node after the one that answered last for that k.
 *  @return the number served. */
size_t nlsc_serve_requests(nlsc_t *st, const nlsc_io_t *io, nls_t *hub);

typedef enum {
    NLSC_LOOK_NOTHING = 0,   /* no answer, rate limited, malformed, older than
                              * the context, or no row to compare with        */
    NLSC_LOOK_SAME,          /* the row (or its absence) is the context's     */
    NLSC_LOOK_CHANGED        /* it differs: remembered until a refresh ends
                              * published                                     */
} nlsc_look_t;

/** The look at this node's own registry row (decision 2026-12-25, point 4):
 *  ONE node, the next one each call, is asked for the row of this node's key
 *  (table 5, one key) and the answer is compared with the row, or the absence,
 *  of the last verified context. Nothing but the "changed" mark comes of it
 *  (it feeds nlsc_sched_fill's own_changed); the state is changed by a proof
 *  only. Chain thread only; no lock held across the callback. */
nlsc_look_t nlsc_look_own(nlsc_t *st, const nlsc_io_t *io);

/** TEST ONLY: make the module believe a verified context of `members` members
 *  exists (the look at the own row and the schedule need one), as the chain
 *  thread's own call from a scripted source. Nothing is published to the hub. */
void nlsc_test_set_context(nlsc_t *st, uint64_t members);

/** The verified state the module holds (for the scheduler and `status`). */
uint64_t nlsc_last_h(const nlsc_t *st);          /* 0 before the first        */
uint64_t nlsc_members(const nlsc_t *st);         /* size of set(H), 0 none    */

/* ── storage.db: the five results of opening it (plan 5.10) ──────────── */

typedef enum {
    NLSC_DB_READY = 0,        /* opened an existing one                        */
    NLSC_DB_CREATED,          /* none existed ("lost"): a new one, rebuilt from
                               * proofs; no file on disk is trusted until it
                               * is checked again (the `files` table is empty) */
    NLSC_DB_REPLACED,         /* DAMAGED: deleted and created new; same as
                               * CREATED for the files                          */
    NLSC_DB_REFUSE_OTHER_CHAIN, /* "Directory belongs to another chain":
                               * refuse the role, touch nothing               */
    NLSC_DB_REFUSE_SCHEMA,    /* a newer program wrote it: refuse, touch nothing */
    NLSC_DB_STOP_IO           /* "Disk full or a write error": stop building,
                               * keep what is complete, say so; the file may be
                               * good and is NEVER deleted for this           */
} nlsc_db_action_t;

/** Open storage.db with the five answers above. @return the action; *db is
 *  set for READY, CREATED and REPLACED only. */
nlsc_db_action_t nlsc_db_open(const char *path,
                              const uint8_t chain_id[NODUS_SDB_CHAIN_ID_LEN],
                              nodus_sdb_t **db);
/** The hub state a db action leads to (NLS_ST_STARTING for the ready ones). */
nls_state_t nlsc_db_state(nlsc_db_action_t a);

/* ── when a refresh runs ─────────────────────────────────────────────── */

typedef enum {
    NLSC_ACT_NONE = 0,        /* nothing is due: the caller sleeps           */
    NLSC_ACT_CHECK_HEADER,    /* ask the light client for a new header       */
    NLSC_ACT_REFRESH,
    NLSC_ACT_LOOK_OWN         /* ask one node for this node's own row        */
} nlsc_act_t;

typedef enum {
    NLSC_WHY_NONE = 0,
    NLSC_WHY_FIRST,           /* no context yet                              */
    NLSC_WHY_PROBE,           /* a probe names an epoch not verified yet     */
    NLSC_WHY_ASKER,           /* an asker whose status is not in the proof   */
    NLSC_WHY_BOUNDARY,        /* a new epoch: announced by the validators, or
                               * header H + 1 verified                       */
    NLSC_WHY_OWN,             /* this node's own row: unknown, not written, or
                               * the look said it changed (also the look)    */
    NLSC_WHY_INTERVAL,        /* a header is looked for (see above)          */
    NLSC_WHY_INCOMPLETE       /* the last context lacks the seats of H + 2 or
                               * member keys                                  */
} nlsc_why_t;

typedef struct {
    uint64_t epoch_length;
    uint64_t members;                /* size of the last verified set(H)     */
    int      have_ctx;
    uint64_t ctx_header_height;      /* header height of the last context    */
    uint64_t ctx_boundary;           /* its H                                */
    uint64_t latest_header_height;   /* latest verified header               */
    int64_t  boundary_header_ns;     /* when the first verified header at or
                                      * above H + 1 of the newest epoch became
                                      * known                                */
    int64_t  last_check_ns;          /* last look for a header; < 0 = never  */
    int64_t  retry_not_before_ns;    /* < 0 = none                           */
    uint64_t probe_epoch;            /* nls_epoch_wanted(), 0 = none         */
    int      unknown_asker;          /* nls_askers_unserved() > 0            */
    int64_t  last_unknown_refresh_ns;/* < 0 = none                           */
    int64_t  last_probe_refresh_ns;  /* < 0 = none                           */
    int      has_place;              /* in the last verified set             */
    uint64_t place;                  /* i, 0-based, ascending fingerprint    */
    uint64_t last_set_epoch;         /* epoch_start of that last verified set */
    uint32_t seats;                  /* reporter seats                       */
    /* decision 2026-12-25 (one proof per epoch) */
    uint64_t announced_height;       /* the validators' hint (nls_announced),
                                      * 0 = none; decides WHEN to look only   */
    int64_t  announced_rose_ns;      /* when the announced height last rose
                                      * (nlsc_note_announced); < 0 = never    */
    uint64_t announced_top;          /* the highest one of them               */
    int64_t  start_ns;               /* the loop's start: the silence of 180 s is
                                      * counted from it when there never was
                                      * an answer                             */
    int      no_network;             /* the last look for a header said so   */
    uint64_t checked_boundary;       /* the announced epoch a look "at once" was
                                      * made for (nlsc_note_check); 0 = none  */
    int      own_unknown;            /* the hub's state is STATUS_UNKNOWN, or
                                      * the last write failed                 */
    int      own_changed;            /* the look at the own row said "changed"
                                      * (nlsc_sched_fill)                     */
    int64_t  last_own_refresh_ns;    /* < 0 = none                           */
    int64_t  last_look_ns;           /* the last own-row look or the last
                                      * published refresh; < 0 = none        */
    /* the epoch the validators announce */
    uint64_t announced_b;            /* ann_b = (announced_top / E) * E, the
                                      * highest seen (nlsc_note_announced)    */
    int64_t  announced_b_ns;         /* the stamp of the answer at which ann_b
                                      * last rose; < 0 = never                */
    uint64_t again_b;                /* the ann_b the next two fields count    */
    unsigned again_n;                /* published refreshes for it (they may
                                      * have left the context in the old epoch) */
    int64_t  again_last_ns;          /* when the last of them ended           */
    int64_t  last_refresh_ns;        /* the end of the last refresh of any kind,
                                      * published or not; < 0 = none          */
    int      seats_missing;          /* the last context lacks the seats of
                                      * H + 2 (nlsc_sched_fill)               */
    int      keys_missing;           /* the key request of the last refresh
                                      * ended without an answer, was malformed
                                      * or had rejected keys (nlsc_sched_fill) */
} nlsc_sched_in_t;

typedef struct {
    nlsc_act_t act;
    nlsc_why_t why;
    int64_t    at_ns;                /* due; <= now means now; NONE: unused  */
} nlsc_sched_out_t;

/** Fill the fields of `in` that the module knows from its last verified
 *  refresh: epoch_length, members, have_ctx, ctx_header_height, ctx_boundary,
 *  has_place, place, last_set_epoch, own_changed, seats_missing, keys_missing.
 *  The rest is the embedder's. */
void nlsc_sched_fill(const nlsc_t *st, nlsc_sched_in_t *in);

/** The first state of the embedder's fields: every time "never" (-1), nothing
 *  announced, `start_ns` the loop's start. */
void nlsc_sched_init(nlsc_sched_in_t *in, int64_t start_ns);
/** The validators' hint as the hub has it: the height, and the time of the
 *  newest answer it came from. Only a height above every one before counts as a
 *  rise, so that a middle that goes up and down by a block (a validator comes or
 *  leaves) does not look like a chain that runs; one more than an epoch below
 *  the highest means that one was wrong, and it is forgotten. The epoch
 *  ann_b = (height / E) * E of the highest height seen, and the stamp at which
 *  it last rose, are kept as well (E = in->epoch_length, set first). */
void nlsc_note_announced(nlsc_sched_in_t *in, uint64_t height, int64_t stamp_ns);
/** A look for a header was made at `now_ns`: the interval starts, and a look
 *  made while the announced epoch was newer than the context's is the one "at
 *  once" of that epoch. */
void nlsc_note_check(nlsc_sched_in_t *in, int64_t now_ns);
/** A refresh that `why` started has ended at `now_ns`; `published` = the hub
 *  has a new context from it. Keeps the gaps of the probe, the asker and the
 *  own row, the start of the next own-row look, the end of the last refresh and
 *  the count of the published refreshes of one announced epoch. */
void nlsc_note_refresh(nlsc_sched_in_t *in, nlsc_why_t why, int published,
                       int64_t now_ns);

/** c of plan 5.2 for `members` members. */
int64_t nlsc_interval_ns(uint64_t members);
/** When this node starts its refresh of the epoch whose boundary is `boundary`,
 *  counted from the moment the epoch is known: 0 for the groups that start at
 *  once, else place / 2 seconds. */
int64_t nlsc_boundary_delay_ns(const nlsc_sched_in_t *in, uint64_t boundary);
/** The next action and when it is due. Pure. */
void nlsc_sched(const nlsc_sched_in_t *in, int64_t now_ns,
                nlsc_sched_out_t *out);

/** The validator set that holds the seats at H + 2 (plan 5.2 "The epoch
 *  boundary"): the index in `held` of the set whose hash equals
 *  next_validators_hash of the verified header H + 1, or -1 when header
 *  H + 2 must be verified. Pure. */
int nlsc_seat_source(const uint8_t next_validators_hash[64],
                     const uint8_t (*held)[64], size_t n_held);

/* ── when the sessions are open ──────────────────────────────────────── */

typedef enum {
    NLSC_SESS_KEEP = 0,
    NLSC_SESS_OPEN_NOW,
    NLSC_SESS_CLOSE_NOW
} nlsc_sess_t;

/** `open`: the sessions are open now. `work_running`: a header check or a
 *  refresh is running. `work_due_ns`: when the next one is due (<= now:
 *  now). Pure. */
nlsc_sess_t nlsc_sessions(uint64_t members, int open, int work_running,
                          int64_t now_ns, int64_t work_due_ns);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_LIGHT_STORAGE_CHAIN_H */
