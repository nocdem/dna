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
 *  runs", "How often a header is verified", "The epoch boundary with many
 *  members"): c = max(60 s, members / 2 s); mandatory at every new verified
 *  header and at H + 1 of a new epoch; at once for a probe naming an epoch
 *  not verified yet; for an unknown asker at most one per 10 s; at an epoch
 *  boundary member i starts i / 2 seconds after header H + 1 exists, except
 *  the last `seats` members, a node without a place and a node whose last
 *  verified set is not set(H - E), who start at once; the boundary refresh
 *  takes the place of the ordinary one. A failed refresh holds every trigger
 *  back for NLSC_RETRY_NS.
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
 *    nls_note_trusted(latest height); when REFRESH call nlsc_refresh();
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
/** The chain's pace, plan section 1 ("4.7 s a block"): an asker is
 *  remembered for one epoch of it (plan 5.2 step 1: "within the last
 *  epoch"). */
#define NLSC_BLOCK_NS               4700000000LL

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
    NLSC_ACT_NONE = 0,
    NLSC_ACT_CHECK_HEADER,    /* ask the light client for a new header       */
    NLSC_ACT_REFRESH
} nlsc_act_t;

typedef enum {
    NLSC_WHY_NONE = 0,
    NLSC_WHY_FIRST,           /* no context yet                              */
    NLSC_WHY_PROBE,           /* a probe names an epoch not verified yet     */
    NLSC_WHY_ASKER,           /* an asker whose status is not in the proof   */
    NLSC_WHY_BOUNDARY,        /* header H + 1 of a new epoch                 */
    NLSC_WHY_HEADER,          /* a new verified header                       */
    NLSC_WHY_INTERVAL         /* c has passed: look for a new header         */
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
} nlsc_sched_in_t;

typedef struct {
    nlsc_act_t act;
    nlsc_why_t why;
    int64_t    at_ns;                /* due; <= now means now; NONE: unused  */
} nlsc_sched_out_t;

/** Fill the fields of `in` that the module knows from its last verified
 *  refresh: epoch_length, members, have_ctx, ctx_header_height, ctx_boundary,
 *  has_place, place, last_set_epoch. The rest is the embedder's. */
void nlsc_sched_fill(const nlsc_t *st, nlsc_sched_in_t *in);

/** c of plan 5.2 for `members` members. */
int64_t nlsc_interval_ns(uint64_t members);
/** When member `place` of `n` starts its boundary refresh after header H + 1
 *  exists: 0 for the groups that start at once, else place / 2 seconds. */
int64_t nlsc_boundary_delay_ns(const nlsc_sched_in_t *in);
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
