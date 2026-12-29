/**
 * @file nodus_witness_state_proof.h
 * @brief HF-9 WP6 - the state proof service `dnac_state_proof` (plan
 *        docs/plans/approved/2026-11-04-hf9.md §10.2, §10.3, §10.4).
 *
 * WHAT IT ANSWERS. For a leg (1..15: plan §4.2 legs 1..8, HF-10 legs 9..13,
 * HF-11 legs 14..15, NODUS_STATE_PROOF_LEGS) and 1..128 canonical keys: the
 * batch proof of §10.2 (the union of the per-key trie nodes, ascending by
 * SHA3-512 digest, one result per key in request order) and the composition
 * proof of §10.3 from the leg root up to the AppHash of header h + 1, h = the
 * latest committed height of the snapshot. Wire: nodus/include/nodus/nodus.h
 * (`nodus_dnac_state_proof_*`).
 *
 * WHERE IT RUNS (§10.4, D17 report 2 finding 2; the operator's decision 1b of
 * docs/plans/decisions/2026-10-14-kurultay-20-summary.md:92-108, "read RPCs
 * move to their OWN THREADS inside nodus-witness (private read-only SQLite
 * connections, one committed snapshot per answer)"). The witness loop only
 * decodes and validates the request, asks the node-wide admission, and hands
 * the request to an idle READER THREAD; the reader owns a private read-only
 * connection and a private witness context (nothing shared with the loop: no
 * handler state, caches cold), reads ONE committed snapshot (one read
 * transaction) and builds the answer; the finished answer comes back to the
 * loop (nodus_state_proof_poll) to be sent - the 4004 worker pattern (results
 * applied on the loop, nodus_witness_p2p.h:52-56). Nothing here is inside
 * apply: no root, validity, vote or block reads this service, and nothing it
 * keeps reaches one.
 *
 * ADMISSION. One node-wide limiter: above it, or when every reader is busy,
 * the answer is NODUS_ERR_RATE_LIMITED at once, BEFORE any store read, with
 * no queue (the dnac_light_block precedent, decision
 * docs/plans/decisions/2026-10-16-dnac-light-block-rpc.md:8-14: "the bound is
 * NODE-WIDE ... above that it answers NODUS_ERR_RATE_LIMITED before reading
 * the store"). The light block's 4 per second belongs to that endpoint and
 * is not reused. In front of the limiter the witness's fair admission
 * (nodus_witness_handlers.h, plan docs/plans/approved/2026-12-23-light-
 * storage-node.md §5.11) splits the total between members of the storage set
 * and everyone else, gives each member its own limit counted by its key, and
 * keeps the last idle reader for members (nodus_state_proof_submit_ex).
 *
 * THE NUMERIC LIMITS. Plan §17 of the HF-9 plan: "the proof service's numeric
 * limits - node-wide rate, number of reader threads, per-request work bound.
 * No operator sentence sets them ... the measured values and the proposed
 * limits then go to the operator. Until then the service is not enabled on a
 * live node." The light storage plan §5.11 gives the starting values (2
 * readers, 2 a second); they were measured (2026-12-24) and the operator had
 * the service switched on with them (decision
 * docs/plans/decisions/2026-12-25-node-release-proof-service.md). The
 * production build starts it with those COMPILED limits and NO configuration
 * key, behind one constant: NODUS_STATE_PROOF_PRODUCTION_ENABLED
 * (nodus_witness_state_proof_ensure). A witness without a running service (a
 * build with the constant at 0, no database yet, a start that failed) answers
 * every `dnac_state_proof` request NODUS_ERR_RATE_LIMITED before any read -
 * the admission rule above with a limit of zero. A limit of zero readers or
 * zero rate is the same answer.
 *
 * DETERMINISM. Node-local read service: no consensus path calls it. The
 * limiter reads the node's MONOTONIC wait clock through the caller (the
 * handler passes n->mono; tests pass their own), decides only whether THIS
 * node answers now, and nothing it reads or keeps reaches a block, the state,
 * a vote or replication. The build itself reads no clock.
 *
 * ERRORS (§10.2): NODUS_ERR_PROTOCOL_ERROR (a malformed request or a bound
 * exceeded - also a response that would exceed NODUS_MAX_FRAME_TCP: the
 * client splits the request), NODUS_ERR_NOT_FOUND (ONLY after the committed
 * generation was established as below 6: no tries), NODUS_ERR_INTERNAL_ERROR
 * (a read or runtime-resolution fault, a proof that fails its own
 * verification, a composition that disagrees with the committed AppHash),
 * NODUS_ERR_RATE_LIMITED.
 */
#ifndef NODUS_WITNESS_STATE_PROOF_H
#define NODUS_WITNESS_STATE_PROOF_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#include <sqlite3.h>

#include "witness/nodus_witness.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NODUS_STATE_PROOF_MAX_KEYS   128u   /* D26 */
/* HF-10 WP1 (plan §7.3): legs 9..13 exist from the SLASH generation, and leg
 * 10's canonical key is two 64-byte hashes (128 bytes); the per-leg length is
 * key_len_ok in the .c (legs 1-8 still hold at most 64 bytes there) */
#define NODUS_STATE_PROOF_KEY_MAX    128u
/* HF-11: legs 14 (governance proposals) and 15 (votes) exist from the GOV
 * generation (SYSTEM "NDS.SYS.v9"); keys 12 and 76 bytes */
#define NODUS_STATE_PROOF_LEGS       15

/** A decoded, validated request. */
typedef struct {
    int      leg;                           /* 1..15 (9..13: generation >= 7;
                                             * 14..15: generation >= 8)       */
    size_t   n_keys;                                     /* 1..128          */
    size_t   key_len[NODUS_STATE_PROOF_MAX_KEYS];
    uint8_t  keys[NODUS_STATE_PROOF_MAX_KEYS][NODUS_STATE_PROOF_KEY_MAX];
} nodus_state_proof_req_t;

/** Decode and validate the request frame (the T2 query map, "a": {"leg":
 *  uint, "keys": array of bstr}; every key exactly once, an unknown key is
 *  skipped): leg 1..15; 1..128 keys, no duplicate; key length 64 for legs
 *  1/2/3/5 and 9/11/12, 3..36 for leg 4, 8 for legs 6/7/8, 128 for leg 10, 9
 *  for leg 13, 12 / 76 for legs 14 / 15 (plan §10.2, A11 / F-19; key_len_ok).
 *  @return 0, or -1 with err_code NODUS_ERR_PROTOCOL_ERROR and a message. */
int nodus_state_proof_request_decode(const uint8_t *payload, size_t len,
                                     nodus_state_proof_req_t *out,
                                     int *err_code, char *err_msg,
                                     size_t err_cap);

/** The same, and the number of cbor_decode_next calls the decoder made (an
 *  observable for tests of bounded work: a refused request is refused
 *  without walking its declared counts). `steps_out` may be NULL. */
int nodus_state_proof_request_decode_ex(const uint8_t *payload, size_t len,
                                        nodus_state_proof_req_t *out,
                                        int *err_code, char *err_msg,
                                        size_t err_cap, uint64_t *steps_out);

/** Work done by one build (deterministic counts; no clock). */
typedef struct {
    uint64_t height;          /* the snapshot's committed height          */
    size_t   nodes_loaded;    /* trie nodes read from the store           */
    size_t   nodes;           /* nodes in the bundle (after dedup)        */
    size_t   frame_bytes;     /* the response frame                       */
} nodus_state_proof_stats_t;

/** A private read-only context for one reader: a heap nodus_witness_t whose
 *  only member set is a SQLITE_OPEN_READONLY connection to `db_path`.
 *  NULL on failure. */
nodus_witness_t *nodus_state_proof_ctx_open(const char *db_path);
void nodus_state_proof_ctx_close(nodus_witness_t *ctx);

/** Build the answer for `req` on the context `ctx` inside ONE read
 *  transaction (one committed snapshot). `*frame` is the complete T2
 *  response frame (malloc'd) for `txn_id`. The proof is verified against its
 *  own leg root and composition before it is returned, and the composition's
 *  final value must equal the committed AppHash (v2_blocks.global_root) of
 *  the snapshot - otherwise it is NODUS_ERR_INTERNAL_ERROR, never a proof of
 *  something else. @return 0, or -1 with err_code / err_msg. */
int nodus_state_proof_build(nodus_witness_t *ctx,
                            const nodus_state_proof_req_t *req,
                            uint32_t txn_id, uint8_t **frame,
                            size_t *frame_len,
                            nodus_state_proof_stats_t *stats, int *err_code,
                            char *err_msg, size_t err_cap);

/* ── the service ─────────────────────────────────────────────────────── */

typedef struct nodus_state_proof_service nodus_state_proof_service_t;

typedef struct {
    unsigned readers;        /* reader threads; 0 = not enabled              */
    unsigned rate_per_sec;   /* node-wide builds per second; 0 = not enabled */
    /** Answers the node-wide bucket holds at once (the sustained rate stays
     *  rate_per_sec); 0 = rate_per_sec, the old behaviour. The fair admission
     *  in front of the service (nodus_witness_handlers.h) divides the node's
     *  answers into a members' part and a strangers' part; the node-wide
     *  bucket must hold at least the SUM of their bursts, or strangers (their
     *  own part plus the part they may borrow) can empty it while the members'
     *  bucket still holds an answer, and a member is refused there although
     *  plan §5.11 promises it one ("the bucket holds at least 2 answers, so a
     *  member that arrives suddenly still finds one"). */
    unsigned burst;
} nodus_state_proof_limits_t;

/** Start the service on the database `db_path` with explicit limits: one
 *  private read-only context and one thread per reader. With readers == 0 or
 *  rate_per_sec == 0 no thread starts and every request is refused
 *  RATE_LIMITED. NULL on failure. */
nodus_state_proof_service_t *
nodus_state_proof_service_new(const char *db_path,
                              const nodus_state_proof_limits_t *limits);

/** What the loop did (loop-side counters are plain, loop-thread only; the
 *  reader-side ones are atomics). */
typedef struct {
    uint64_t decoded;         /* requests decoded on the loop              */
    uint64_t refused_protocol;/* malformed / out of bounds, answered at once */
    uint64_t refused_rate;    /* above the node-wide rate                   */
    uint64_t refused_busy;    /* every reader busy                          */
    uint64_t handed_off;      /* given to a reader                          */
    uint64_t builds_started;  /* reader side: store reads begun             */
    uint64_t builds_done;
    uint64_t loop_builds;     /* builds run on the thread that called submit
                               * (must stay 0)                              */
} nodus_state_proof_counters_t;

nodus_state_proof_counters_t
nodus_state_proof_service_counters(nodus_state_proof_service_t *svc);

/** Loop side: decode, admit, hand off. `now_ns` is the node's monotonic
 *  clock. `tag` (`tag_len` <= NODUS_STATE_PROOF_TAG_MAX bytes) is COPIED into
 *  the reader's job slot only after the request was validated and admitted
 *  (nothing is allocated for a refused request) and is handed back to the
 *  poll callback with the answer.
 *  @return 0 handed to a reader (the answer comes through poll); -1 refused
 *  at once, err_code = NODUS_ERR_PROTOCOL_ERROR or NODUS_ERR_RATE_LIMITED. */
/* 2816 bytes: the tag of a request from a transport that has no identity of
 * its own (the combined node's client port) carries the session's public key
 * and token, as the read service's does (NODUS_READ_SVC_TAG_MAX). */
#define NODUS_STATE_PROOF_TAG_MAX  2816u
int nodus_state_proof_submit(nodus_state_proof_service_t *svc, int64_t now_ns,
                             const uint8_t *payload, size_t len,
                             uint32_t txn_id, const void *tag, size_t tag_len,
                             int *err_code, char *err_msg, size_t err_cap);

/** The same, for a request that must leave `keep_idle` readers idle: it is
 *  handed off only while MORE than `keep_idle` readers hold no job (RATE_
 *  LIMITED otherwise, and the limiter's token is not spent). A stranger passes
 *  1, a member 0 (light storage plan §5.11: "strangers never take the last
 *  free reader thread"). nodus_state_proof_submit is this with 0. */
int nodus_state_proof_submit_ex(nodus_state_proof_service_t *svc,
                                int64_t now_ns, const uint8_t *payload,
                                size_t len, uint32_t txn_id, const void *tag,
                                size_t tag_len, unsigned keep_idle,
                                int *err_code, char *err_msg, size_t err_cap);

/** Readers that hold no job right now (0 for NULL or a service without
 *  readers). */
unsigned nodus_state_proof_service_idle(nodus_state_proof_service_t *svc);

/** A finished answer: `frame` (malloc'd, ownership passes to the callee) is
 *  the response frame, or NULL with err_code / err_msg when the build
 *  refused; `dropped` = 1 when the service is being freed and the answer was
 *  not delivered (frame NULL, err_code 0). `tag` points to the copy given to
 *  submit, valid only during the call. */
typedef void (*nodus_state_proof_done_fn)(void *user, void *tag,
                                          uint8_t *frame, size_t frame_len,
                                          int err_code, const char *err_msg,
                                          const nodus_state_proof_stats_t *st,
                                          int dropped);

/** Loop side: deliver every finished answer. @return how many. */
size_t nodus_state_proof_poll(nodus_state_proof_service_t *svc,
                              nodus_state_proof_done_fn done, void *user);

/** Read-only accessor (tests only): how many reader slots hold a PUBLISHED
 *  answer, i.e. a finished job waiting for the next poll (JOB_DONE, set under
 *  the service mutex after the answer fields are stored). A poll delivers
 *  exactly these. */
size_t nodus_state_proof_service_published(nodus_state_proof_service_t *svc);

/** Test seam: the thread that ran the most recent build of reader slot 0..n,
 *  as recorded by that reader (compare with pthread_self() of the loop). */
int nodus_state_proof_service_last_builder(nodus_state_proof_service_t *svc,
                                           unsigned reader, pthread_t *out);

/** Stop the readers (a build in progress finishes), join them, hand every
 *  undelivered tag back through `done` with dropped = 1, free. NULL-safe. */
void nodus_state_proof_service_free(nodus_state_proof_service_t *svc,
                                    nodus_state_proof_done_fn done,
                                    void *user);

/* ── the witness binding (the loop) ─────────────────────────────────── */

struct nodus_tcp_conn;

/** Enable the service of witness `w` with explicit limits on `w`'s own
 *  database file (a private read-only connection per reader). The production
 *  start is nodus_witness_state_proof_ensure below. @return 0, -1 (already enabled, an
 *  in-memory database, or a start failure). */
int nodus_witness_state_proof_enable(nodus_witness_t *w,
                                     const nodus_state_proof_limits_t *limits);

/** The production switch (light storage plan §5.11 item 2). 1 since nodus
 *  0.27.2: the service runs on every node of a version-3 chain. A build with
 *  0 starts nothing and every request stays RATE_LIMITED. Not a configuration
 *  key. */
#ifndef NODUS_STATE_PROOF_PRODUCTION_ENABLED
#define NODUS_STATE_PROOF_PRODUCTION_ENABLED  1
#endif
/** The compiled limits of the production start (plan §5.11, "The limits":
 *  proofs 2 readers, 2 a second), kept after the measurement of 2026-12-24.
 *  Wallet node list plan 7.3 N-d: 5 a second in all (1.5 for members as
 *  before, 3.5 for strangers: NODUS_ADM_PROOF_MEMBER_MILLI and
 *  NODUS_ADM_PROOF_STRANGER_MILLI in nodus_witness_handlers.h, which
 *  handlers.c asserts against this total). A STARTING value for low load; the
 *  measurements M7a and M7b may change it, so it is a build setting. */
#ifndef NODUS_STATE_PROOF_PRODUCTION_READERS
#define NODUS_STATE_PROOF_PRODUCTION_READERS  2u
#endif
#ifndef NODUS_STATE_PROOF_PRODUCTION_RATE
#define NODUS_STATE_PROOF_PRODUCTION_RATE     5u
#endif
/** The node-wide bucket's burst: the members' burst 2 plus the strangers' burst
 *  4 of the fair admission (NODUS_ADM_PROOF_MEMBER_BURST +
 *  NODUS_ADM_PROOF_STRANGER_BURST; a _Static_assert in nodus_witness_handlers.c
 *  keeps them together). The sustained rate is NODUS_STATE_PROOF_PRODUCTION_RATE. */
#ifndef NODUS_STATE_PROOF_PRODUCTION_BURST
#define NODUS_STATE_PROOF_PRODUCTION_BURST    6u
#endif

/** The loop's per-pass start (nodus_witness_tick): with the production switch
 *  set and the chain database open and file-backed, start the service with
 *  the compiled limits, and restart it when the database handle is replaced
 *  (the readers hold connections to the old file; one attempt per handle).
 *  With the switch at 0 it does nothing. NULL-safe. */
void nodus_witness_state_proof_ensure(nodus_witness_t *w);

/** The same with the limits given: what the production start runs with the
 *  compiled ones, and what tests and the measurement call. @return 1 running,
 *  0 not running (no database, in memory, a start already failed on this
 *  handle). */
int nodus_witness_state_proof_ensure_with(
        nodus_witness_t *w, const nodus_state_proof_limits_t *limits);

/** 1 when the witness has a service (the handler then reads the clock). */
int nodus_witness_state_proof_enabled(const nodus_witness_t *w);

/** The `dnac_state_proof` request on the loop: without a service the answer
 *  is RATE_LIMITED at once (no decode, no read); with one, decode + admit +
 *  hand off, or the refusal on `conn`. The answer is sent by
 *  nodus_witness_state_proof_poll on a later pass. `now_ns` = the node's
 *  monotonic clock (unused without a service). */
void nodus_witness_state_proof_handle(nodus_witness_t *w,
                                      struct nodus_tcp_conn *conn,
                                      const uint8_t *payload, size_t len,
                                      uint32_t txn_id, int64_t now_ns);

/** The same, leaving `keep_idle` readers idle (nodus_state_proof_submit_ex).
 *  The connection is found again for the answer by the transport's own
 *  identity (generation or IPC serial) or, on the combined node whose client
 *  port carries none, by the session handle the dispatcher handed over
 *  (w->req_sess_pk / req_sess_token, through host->find_session_conn). */
void nodus_witness_state_proof_handle_ex(nodus_witness_t *w,
                                         struct nodus_tcp_conn *conn,
                                         const uint8_t *payload, size_t len,
                                         uint32_t txn_id, int64_t now_ns,
                                         unsigned keep_idle);

/** The same with the asker's class given: for a `stranger`'s request the
 *  answer's size is charged to the strangers' byte limit and to the byte share
 *  of the asker's address when the loop delivers it (wallet node list plan 7.3
 *  N-b, N-e; the size is known only after a reader built the answer, so the
 *  charge is made then, for what was sent). The address is read from `conn`
 *  here and travels in the completion tag, so a connection that has gone away
 *  by then still names its address. `_ex` is this with stranger =
 *  (keep_idle > 0). */
void nodus_witness_state_proof_handle_class(nodus_witness_t *w,
                                            struct nodus_tcp_conn *conn,
                                            const uint8_t *payload, size_t len,
                                            uint32_t txn_id, int64_t now_ns,
                                            unsigned keep_idle, bool stranger);

/** The form the handler uses: `charge` is what the admission handed back
 *  (nodus_witness_admit_request_ex): the class and, when the request was served
 *  within its address's share, the address to charge. They travel in the
 *  completion tag, so the address is not asked for a second time. NULL = a
 *  member's request, nothing is charged. */
struct nodus_adm_charge_s;
void nodus_witness_state_proof_handle_charge(nodus_witness_t *w,
                                             struct nodus_tcp_conn *conn,
                                             const uint8_t *payload, size_t len,
                                             uint32_t txn_id, int64_t now_ns,
                                             unsigned keep_idle,
                                             const struct nodus_adm_charge_s *charge);

/** Who asked: the transport, the slot, the session generation and the serial
 *  the witness IPC listener stamps into conn->user_data at accept (the IPC
 *  transport never runs in session mode, so its generation stays 0). */
typedef struct {
    struct nodus_tcp *tcp;
    int               slot;
    uint64_t          generation;
    uint64_t          serial;
} nodus_state_proof_conn_id_t;

/** @return 0, or -1 when the connection has neither a generation nor a
 *  serial (it cannot be told from a replacement: the request is refused). */
int nodus_state_proof_conn_id_of(struct nodus_tcp_conn *conn,
                                 nodus_state_proof_conn_id_t *id);

/** The live connection of `id`, or NULL when its slot is empty, closing or
 *  now holds another connection (different generation or serial). */
struct nodus_tcp_conn *
nodus_state_proof_conn_alive(const nodus_state_proof_conn_id_t *id);

/** TEST SEAM: a function called inside the read transaction of every build,
 *  after the committed height was read (NULL = none, the production state).
 *  Set by tests only, before any build starts. */
void nodus_state_proof_set_stage_hook(void (*fn)(void *), void *ctx);

/** The loop: send every finished answer whose connection is still the one
 *  that asked (nodus_state_proof_conn_alive), drop the others. NULL-safe. */
void nodus_witness_state_proof_poll(nodus_witness_t *w);

/** Stop and free (nodus_witness_close). NULL-safe. */
void nodus_witness_state_proof_disable(nodus_witness_t *w);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_STATE_PROOF_H */
