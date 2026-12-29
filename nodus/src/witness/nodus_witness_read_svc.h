/**
 * @file nodus_witness_read_svc.h
 * @brief HF-11 P4 part 1 (BUGS.md Z-34) - the client READ service: the
 *        read-only `dnac_*` methods answered on reader threads, off the
 *        consensus loop.
 *
 * GOVERNING RECORD. docs/plans/decisions/2026-10-14-kurultay-20-summary.md
 * decision 1b ("read RPCs move to their OWN THREADS inside nodus-witness,
 * private read-only SQLite connections, ONE committed snapshot per answer")
 * and agreed items 2 and 4 (a full service answers RATE_LIMITED, never a
 * fabricated empty answer). Plan docs/plans/approved/2026-12-09-hf11.md
 * section 5 (WP-R1, WP-R2). Method list and classification:
 * docs/plans/2026-12-09-hf11-z34-inventory.md (Class A).
 *
 * WHAT MOVES. dnac_supply, dnac_utxo, dnac_msig_utxo, dnac_msig_addr_history,
 * dnac_addr_history, dnac_balance, dnac_delegations, dnac_token_list,
 * dnac_token_info, dnac_ruleset_info, dnac_name_lookup, dnac_name_of,
 * dnac_validator_list_query (nodus_read_method_t). Everything else keeps
 * running on the loop (dnac_hf9_shadow, Class B, evm_*, dnac_spend, ...).
 *
 * SHAPE (the dnac_state_proof pattern, nodus_witness_state_proof.h):
 *   loop    - the router (nodus_witness_handle_dnac) recognises a moved
 *             method, snapshots what the handler reads of the connection
 *             and of the witness, copies the request (<= NODUS_READ_SVC_
 *             MAX_PAYLOAD bytes) into a free job slot of a bounded table and
 *             returns;
 *   reader  - one of N threads, each on its OWN SQLITE_OPEN_READONLY
 *             connection and its own witness context, takes the oldest
 *             queued job, opens ONE read transaction (one committed
 *             snapshot, pinned by a first read before the handler runs),
 *             runs the SAME handler function the loop runs, and keeps the
 *             frames the handler would have sent (nodus_read_reply_send);
 *   loop    - nodus_witness_read_svc_tick delivers every finished answer on
 *             the connection that asked, found again by identity (never by
 *             pointer): the transport serial / generation, or the session
 *             handle (public key + token) through host->find_session_conn.
 *             A connection that is gone, closing or replaced gets nothing.
 *             A job handed back dropped (the service stopped under it: the
 *             database handle replaced, the limits reconfigured) gets
 *             exactly one NODUS_ERR_RATE_LIMITED error frame with its txn on
 *             a connection that is still the one that asked.
 *
 * ADMISSION. The table holds `queue_cap` jobs (queued + running + waiting
 * for delivery). When it is full the request is answered
 * NODUS_ERR_RATE_LIMITED at once - never a queue without a bound and never
 * an empty answer. Requests marked `peer.member` (dnac_storage_rows from a
 * member of the storage set, light storage plan §5.11) are read before the
 * waiting ones of everyone else, and the last queue_cap /
 * NODUS_READ_SVC_MEMBER_PART slots take only them: ordinary reads can neither
 * fill the table nor keep a member waiting longer than the reads already
 * running. A request above NODUS_READ_SVC_MAX_PAYLOAD (no valid
 * request of these methods is that large) is answered PROTOCOL_ERROR.
 * Each answer is bounded by rows / bytes, never by a clock: the handlers'
 * own caps (1000 coins, 256 validators, 256 delegations, 100 history rows,
 * balance token count) and NODUS_READ_SVC_MAX_REPLY for the bytes kept.
 *
 * NO SERVICE = INLINE. A witness without a running service (not configured,
 * pre-genesis, an in-memory database, a connection that cannot be
 * identified) answers on the loop exactly as before.
 *
 * DETERMINISM / SAFETY. Node-local. A reader never writes (read-only
 * connection); no reply feeds a block, vote or root. The immutable-after-open
 * fields the handlers read (chain id, version-3 flag and chain id, host
 * address-history switch) are snapshotted on the loop per job
 * (nodus_read_env_t), so a reader never reads loop-owned memory. The lazily
 * initialised runtime statics (nodus_witness_runtime.c) are initialised by
 * nodus_runtime_all_table() before the first reader thread starts and are
 * read-only afterwards.
 *
 * LIMITS. readers / queue_cap are node settings of the process
 * (nodus_witness_read_svc_configure); NODUS_READ_SVC_DEFAULT_* are a
 * PROPOSAL (no earlier default exists - the state proof service has none),
 * to be set from the WP-R4 measurement.
 */
#ifndef NODUS_WITNESS_READ_SVC_H
#define NODUS_WITNESS_READ_SVC_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <sqlite3.h>

#include "nodus/nodus_types.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_ss_bfwire.h"

#ifdef __cplusplus
extern "C" {
#endif

struct nodus_tcp_conn;

/* PROPOSAL (not an existing default): see LIMITS above. */
#define NODUS_READ_SVC_DEFAULT_READERS  4u
#define NODUS_READ_SVC_DEFAULT_QUEUE    64u
/** One slot in this many is kept for members of the storage set (8 of 64; a
 *  table smaller than this keeps none). PROPOSAL, as the limits of
 *  nodus_witness_handlers.h "fair admission". */
#define NODUS_READ_SVC_MEMBER_PART      8u

/** The largest request copied into a job (the largest valid request is the
 *  multisig query: descriptor 18162 B + at most 15 nullifiers of 66 B). */
#define NODUS_READ_SVC_MAX_PAYLOAD      65536u

/** The most bytes of answer kept for one job (the TCP frame ceiling). */
#define NODUS_READ_SVC_MAX_REPLY        ((size_t)NODUS_MAX_FRAME_TCP)

/** The completion tag the witness binding copies into a job slot. */
#define NODUS_READ_SVC_TAG_MAX          2816u

typedef enum {
    NODUS_READ_M_NONE = 0,
    NODUS_READ_M_SUPPLY,
    NODUS_READ_M_UTXO,
    NODUS_READ_M_MSIG_UTXO,
    NODUS_READ_M_MSIG_ADDR_HISTORY,
    NODUS_READ_M_ADDR_HISTORY,
    NODUS_READ_M_BALANCE,
    NODUS_READ_M_DELEGATIONS,
    NODUS_READ_M_TOKEN_LIST,
    NODUS_READ_M_TOKEN_INFO,
    NODUS_READ_M_RULESET_INFO,
    NODUS_READ_M_NAME_LOOKUP,
    NODUS_READ_M_NAME_OF,
    NODUS_READ_M_VALIDATOR_LIST,
    NODUS_READ_M_COUNT,
    /** Light storage node, package 3: `dnac_storage_rows`. Not in the table
     *  of moved methods (nodus_read_method_of never returns it, so the
     *  router's by-name route cannot reach it): it enters the service only
     *  through nodus_witness_read_svc_route_rows, behind the fair admission
     *  of nodus_witness_handlers.h. */
    NODUS_READ_M_STORAGE_ROWS,
    NODUS_READ_M_LAST
} nodus_read_method_t;

/** The method id of a request string, NODUS_READ_M_NONE when the method is
 *  not served by the service. */
nodus_read_method_t nodus_read_method_of(const char *method);

/* ── what a handler reads of the witness: one snapshot per job ───────── */

typedef struct {
    uint8_t  chain_id[32];
    bool     v2_successor;
    uint8_t  v2_chain32[32];
    bool     v2_chain32_valid;
    uint64_t v2_initial_height;
    bool     addr_history_index;   /* w->host->config.addr_history_index */
} nodus_read_env_t;

/** Loop side: the fields the moved handlers read of `w`. */
void nodus_read_env_capture(const nodus_witness_t *w, nodus_read_env_t *env);

/* ── what a handler reads of the connection ────────────────────────── */

typedef struct {
    bool           set;            /* conn->peer_id_set */
    nodus_key_t    id;             /* conn->peer_id     */
    nodus_pubkey_t pk;             /* conn->peer_pk     */
    /** Light storage node, package 3: the asker is a member of the storage
     *  set (set(H) or set(H-E)), decided on the loop by the fair admission
     *  (nodus_witness_handlers.h) before the job was queued. Only
     *  `dnac_storage_rows` reads it. */
    bool           member;
} nodus_read_peer_t;

void nodus_read_peer_capture(const struct nodus_tcp_conn *conn,
                             nodus_read_peer_t *peer);

/** On a reader thread, inside a job: the class of the asker that the loop
 *  decided (nodus_read_peer_t.member). false outside a job. Tests that call
 *  a handler directly set it with nodus_read_job_set_member. */
bool nodus_read_job_member(void);
void nodus_read_job_set_member(bool member);

/* ── the reply sink ────────────────────────────────────────────────── */

typedef struct {
    uint8_t *data;                 /* malloc'd */
    size_t   len;
} nodus_read_frame_t;

typedef struct {
    nodus_read_frame_t *frames;    /* malloc'd array of `n` */
    size_t              n, cap;
    size_t              bytes;     /* sum of the kept frame lengths */
    bool                overflow;  /* bytes above NODUS_READ_SVC_MAX_REPLY */
    bool                oom;       /* a copy failed */
} nodus_read_capture_t;

/** Begin / end collecting the frames the handlers send on THIS thread
 *  (thread-local). While active, nodus_read_reply_send keeps a copy of every
 *  frame instead of writing it to a connection. */
void nodus_read_capture_begin(nodus_read_capture_t *cap);
void nodus_read_capture_end(void);
bool nodus_read_capture_active(void);
void nodus_read_capture_free(nodus_read_capture_t *cap);

/** The one place the moved handlers send a frame. Outside a capture it is
 *  nodus_tcp_send(conn, buf, len); inside one the frame is copied. */
int nodus_read_reply_send(struct nodus_tcp_conn *conn, const uint8_t *buf,
                          size_t len);

/** Defined in nodus_witness_handlers.c: run the handler of `m` on `w` with
 *  `conn` and send nothing else. @return 0, -1 for an id that is not served. */
int nodus_witness_read_method_run(nodus_witness_t *w,
                                  struct nodus_tcp_conn *conn,
                                  const uint8_t *payload, size_t len,
                                  nodus_read_method_t m, uint32_t txn_id);

/* ── the service ───────────────────────────────────────────────────── */

typedef struct nodus_read_svc nodus_read_svc_t;

typedef struct {
    unsigned readers;       /* reader threads;  0 = not enabled          */
    unsigned queue_cap;     /* jobs in the table; 0 = not enabled        */
} nodus_read_svc_limits_t;

/** Counters (loop-side fields are plain; reader-side ones are atomics). */
typedef struct {
    uint64_t submitted;       /* jobs handed to the table                */
    uint64_t refused_full;    /* table full: RATE_LIMITED                */
    uint64_t refused_size;    /* request above the payload bound          */
    uint64_t started;         /* reader side: read transactions begun     */
    uint64_t finished;
    uint64_t delivered;       /* handed back through poll (not dropped)   */
    uint64_t dropped;         /* handed back by free (never delivered)    */
    uint64_t loop_runs;       /* jobs run on the creating thread (must stay 0) */
} nodus_read_svc_counters_t;

/** Start the service on the database file `db_path`: one private read-only
 *  context and one thread per reader. Initialises the runtime statics first.
 *  NULL on failure or when limits are zero. */
nodus_read_svc_t *nodus_read_svc_new(const char *db_path,
                                     const nodus_read_svc_limits_t *limits);

nodus_read_svc_counters_t nodus_read_svc_counters(nodus_read_svc_t *svc);

typedef enum {
    NODUS_READ_SUBMIT_OK        =  0,   /* handed to the table            */
    NODUS_READ_SUBMIT_FULL      =  1,   /* table full -> RATE_LIMITED     */
    NODUS_READ_SUBMIT_TOO_LARGE =  2,   /* payload above the bound        */
    NODUS_READ_SUBMIT_FAULT     = -1    /* bad call or allocation failure */
} nodus_read_submit_t;

/** Loop side: copy the request into a free slot. `tag` (<= TAG_MAX bytes)
 *  is copied and handed back with the answer. Nothing is allocated for a
 *  refused request. */
int nodus_read_svc_submit(nodus_read_svc_t *svc, nodus_read_method_t m,
                          const nodus_read_env_t *env,
                          const nodus_read_peer_t *peer,
                          const uint8_t *payload, size_t len,
                          uint32_t txn_id, const void *tag, size_t tag_len);

/** A finished job: the frames the handler sent (ownership of `frames` and of
 *  every frame passes to the callee: nodus_read_frames_free), or `dropped`
 *  = 1 when the service is being freed and the answer was not delivered.
 *  `tag` is valid only during the call. */
typedef void (*nodus_read_done_fn)(void *user, const void *tag,
                                   nodus_read_capture_t *answer, int dropped);

/** Loop side: deliver every finished answer. @return how many. */
size_t nodus_read_svc_poll(nodus_read_svc_t *svc, nodus_read_done_fn done,
                           void *user);

/** Tests only: slots holding a finished answer waiting for the next poll /
 *  slots holding a job a reader has not started / is running. */
size_t nodus_read_svc_published(nodus_read_svc_t *svc);
size_t nodus_read_svc_queued(nodus_read_svc_t *svc);
size_t nodus_read_svc_running(nodus_read_svc_t *svc);
/** Tests only: 1 once nodus_read_svc_free (on another thread) has set the
 *  stop flag. */
int nodus_read_svc_stopping(nodus_read_svc_t *svc);

/** TEST SEAM: called on the reader, inside the read transaction, after the
 *  snapshot was pinned and before the handler runs (NULL = none, the
 *  production state). `job_txn` is the request's transaction id. Set by
 *  tests only, while no job is in flight. */
void nodus_read_svc_set_stage_hook(void (*fn)(void *ctx, uint32_t job_txn),
                                   void *ctx);

/** Stop the readers (a job in progress finishes), join them, hand every job
 *  that was not delivered back through `done` with dropped = 1, free.
 *  NULL-safe. */
void nodus_read_svc_free(nodus_read_svc_t *svc, nodus_read_done_fn done,
                         void *user);

/* ── the witness binding (the loop) ──────────────────────────────────── */

/** Set the node's read-service limits (0 / 0 = not enabled) and start the
 *  service when the chain database is open and file-backed; otherwise it is
 *  started by nodus_witness_read_svc_tick once the database opens, and
 *  restarted when the database handle is replaced. @return 0, -1 bad call. */
int nodus_witness_read_svc_configure(nodus_witness_t *w, unsigned readers,
                                     unsigned queue_cap);

/** The loop's per-pass work: start / restart the service when needed and
 *  deliver every finished answer to the connection that asked. NULL-safe. */
void nodus_witness_read_svc_tick(nodus_witness_t *w);

/** 1 when the witness has a running service. */
int nodus_witness_read_svc_running(const nodus_witness_t *w);

/** The router's entry (nodus_witness_handle_dnac): 1 = the request was
 *  taken (queued, or refused with an error reply), 0 = answer it inline. */
int nodus_witness_read_svc_route(nodus_witness_t *w,
                                 struct nodus_tcp_conn *conn,
                                 const uint8_t *payload, size_t len,
                                 nodus_read_method_t m, uint32_t txn_id);

/** Stop and free (nodus_witness_close). NULL-safe. */
void nodus_witness_read_svc_disable(nodus_witness_t *w);

/** The service of `w` (tests only). */
nodus_read_svc_t *nodus_witness_read_svc_of(const nodus_witness_t *w);

/** Reader threads of the service that hold no job (neither queued nor
 *  running): n_readers - (queued + running), at least 0. Loop side, for the
 *  rule that a stranger never takes the last free reader. 0 for NULL. */
unsigned nodus_read_svc_idle_readers(nodus_read_svc_t *svc);

/** The entry of `dnac_storage_rows` (nodus_witness_handlers.c, after the
 *  fair admission): the request is queued for a reader thread of the
 *  service, and a STRANGER's request only while more than `keep_idle`
 *  readers are idle (the reader it would take is never the last free one).
 *  `hashlist` marks the answer as a table-6 read: when it is delivered or
 *  dropped the admission is told (nodus_witness_fair_adm_hashlist_done).
 *  @return 1 queued; 2 refused, the error is already sent on `conn`
 *  (RATE_LIMITED: no free reader or the table is full; PROTOCOL_ERROR: too
 *  large); 0 not routed - no service, or a connection that cannot be told
 *  from a replacement - and nothing was sent: the caller answers.
 *  `charge` is what the admission handed back for the answer's byte charge
 *  (nodus_witness_admit_request_ex): for a stranger it travels in the route
 *  tag and deliver() charges the frames really sent to the strangers' bytes
 *  and, when it names an address (served within the share), to that address.
 *  NULL or a member: nothing is charged. */
struct nodus_adm_charge_s;
int nodus_witness_read_svc_route_rows(nodus_witness_t *w,
                                      struct nodus_tcp_conn *conn,
                                      const uint8_t *payload, size_t len,
                                      uint32_t txn_id, bool member,
                                      bool hashlist, unsigned keep_idle,
                                      const struct nodus_adm_charge_s *charge);

/* ══ AD-5 serving: the state sync light-block range answers ═══════════════
 *
 * Plan docs/plans/approved/2026-12-10-statesync.md §2.4 AD-5, §5.3 item 5
 * ("answers are built OFF the consensus loop, on reader threads with private
 * read-only connections, with bounded per-peer in-flight requests, bounded
 * queued bytes and builds node-wide, a per-peer and a node-wide token bucket
 * counted in builds, and round-robin service among requesters").
 * U-19: whether a light block can be built on a reader thread - it can: the
 * build below uses only a private read-only connection, nodus_cmt_store_init
 * on it inside ONE read transaction (so the block-store base and height read
 * at init and every row read after are the same committed snapshot) and the
 * pure codecs; test_ss_serve.c proves it and the bounds.
 *
 * ITS OWN POOL, not the client read service's: started only with the node
 * setting state_sync_serve, independent of `read_readers`, and a request it
 * cannot take is answered BUSY (nss_bf_resp_t.busy), never built on the loop
 * and never answered with a fabricated empty "none held".
 *
 * SERVED HEIGHTS (plan §5.3.5): heights >= the block-store base and <= its
 * height, plus the initial height when its rows are still held, ascending.
 * Backfilled rows below the base are NEVER served (U-8): the base is read
 * inside the answer's read transaction and tested before any row is read.
 * RETAINED R1 CHANGE-HEIGHT PAIRS (plan §4.3.3): they live in their own
 * node-local table `cmt_ss_r1` (nodus_witness_ss_r1store.h), outside the
 * CometBFT stores. nodus_ss_bf_serve_range enumerates them through
 * `next_held` when a caller passes one (the tests); NULL means the node's own
 * table, read with nss_r1store_next (read_svc.c, the loop that serves the
 * heights below the base).
 *
 * COST ACCOUNTING = LIGHT BLOCKS BUILT. A request of `count` heights costs
 * `count` tokens at admission from BOTH the node-wide bucket and the
 * requester's bucket (integer nanosecond arithmetic, monotonic clock
 * injected so a test steps time itself). Bounds, all node settings (the
 * defaults are a PROPOSAL, set from the SS-0 item 6 measurement of 2.7 ms
 * per build at 7 validators and from the readers' cap on parallelism):
 *   queue_cap          jobs in the table (queued + running + finished and not
 *                      yet delivered), node-wide;
 *   peer_inflight_max  the same states, per requester;
 *   peers_max          distinct requesters tracked (an idle one is
 *                      reclaimed; none idle -> BUSY);
 *   held_bytes_max     bytes of finished answers waiting for the loop's send
 *                      ("queued bytes"); a finished answer that would exceed
 *                      it is replaced by BUSY;
 *   node_* / peer_*    token buckets (builds per second, burst depth).
 * Service order is ROUND ROBIN over requesters: the next job taken by a
 * reader belongs to the first requester after the previous pick that has a
 * queued job.
 *
 * DETERMINISM / SAFETY. Node-local; a reader never writes (read-only
 * connection); no answer feeds a block, vote or root.
 */
#define NODUS_SS_BF_DEFAULT_READERS        2u
#define NODUS_SS_BF_DEFAULT_QUEUE          16u
#define NODUS_SS_BF_DEFAULT_PEER_INFLIGHT  2u
#define NODUS_SS_BF_DEFAULT_PEERS          64u
#define NODUS_SS_BF_DEFAULT_HELD_BYTES     (32ull * 1024u * 1024u)
#define NODUS_SS_BF_DEFAULT_NODE_RATE      64u
#define NODUS_SS_BF_DEFAULT_NODE_BURST     128u
#define NODUS_SS_BF_DEFAULT_PEER_RATE      16u
#define NODUS_SS_BF_DEFAULT_PEER_BURST     32u

/** The longest requester id kept (a p2p id is hex(pk_fp[0..31]) = 64 chars +
 *  NUL, cmt_p2p_addrbook.h; longer is refused). */
#define NODUS_SS_BF_PEER_ID_CAP 80

typedef struct {
    unsigned readers;
    unsigned queue_cap;
    unsigned peer_inflight_max;
    unsigned peers_max;
    uint64_t held_bytes_max;
    uint32_t node_rate, node_burst;
    uint32_t peer_rate, peer_burst;
    /** Monotonic nanoseconds; NULL = CLOCK_MONOTONIC. */
    int64_t (*now_ns)(void *ctx);
    void   *now_ctx;
} nodus_ss_bf_svc_limits_t;

/** The defaults above. */
void nodus_ss_bf_svc_limits_default(nodus_ss_bf_svc_limits_t *l);

typedef struct nodus_ss_bf_svc nodus_ss_bf_svc_t;

typedef struct {
    uint64_t submitted;        /* admitted                                   */
    uint64_t refused_full;     /* table full                                 */
    uint64_t refused_peer;     /* per-requester in-flight bound              */
    uint64_t refused_peers;    /* requester table full of busy requesters    */
    uint64_t refused_rate_node;
    uint64_t refused_rate_peer;
    uint64_t refused_held;     /* finished answer replaced by BUSY (bytes)   */
    uint64_t busy_faults;      /* BUSY because the read or build failed      */
    uint64_t started;          /* reader side: read transactions begun       */
    uint64_t finished;
    uint64_t built;            /* light blocks built                         */
    uint64_t delivered;        /* handed to the loop's send                  */
    uint64_t loop_runs;        /* a job run on the creating thread: stays 0  */
    uint64_t held_bytes;       /* finished answers waiting now               */
    uint64_t held_bytes_peak;
} nodus_ss_bf_counters_t;

/** Start the pool on the database file `db_path`. NULL on bad limits or any
 *  failure (every reader opens its own SQLITE_OPEN_READONLY connection). */
nodus_ss_bf_svc_t *nodus_ss_bf_svc_new(const char *db_path,
                                       const nodus_ss_bf_svc_limits_t *limits);

typedef enum {
    NODUS_SS_BF_SUBMIT_OK            = 0,
    NODUS_SS_BF_SUBMIT_BUSY_FULL     = 1,   /* table full                    */
    NODUS_SS_BF_SUBMIT_BUSY_PEER     = 2,   /* requester's in-flight bound   */
    NODUS_SS_BF_SUBMIT_BUSY_PEERS    = 3,   /* no requester slot             */
    NODUS_SS_BF_SUBMIT_BUSY_RATE     = 4,   /* a token bucket                */
    NODUS_SS_BF_SUBMIT_FAULT         = -1   /* bad call                      */
} nodus_ss_bf_submit_t;

/** Loop side. `initial_height` = the chain's initial height (0 = none). On a
 *  non-OK result the caller answers BUSY (nodus_witness_ss_bf_receive does).
 *  Never blocks on a reader. */
int nodus_ss_bf_svc_submit(nodus_ss_bf_svc_t *svc, const char *peer_id,
                           const nss_bf_req_t *req, int64_t initial_height);

/** A finished answer: the ENCODED response message (nss_bf_resp_t) for
 *  `peer_id`, valid for the call only. */
typedef void (*nodus_ss_bf_done_fn)(void *user, const char *peer_id,
                                    const uint8_t *msg, size_t len);

/** Loop side: deliver every finished answer. @return how many. */
size_t nodus_ss_bf_svc_poll(nodus_ss_bf_svc_t *svc, nodus_ss_bf_done_fn done,
                            void *user);

nodus_ss_bf_counters_t nodus_ss_bf_svc_counters(nodus_ss_bf_svc_t *svc);
/** Tests: jobs queued / running / finished-undelivered right now. */
size_t nodus_ss_bf_svc_queued(nodus_ss_bf_svc_t *svc);
size_t nodus_ss_bf_svc_running(nodus_ss_bf_svc_t *svc);
size_t nodus_ss_bf_svc_published(nodus_ss_bf_svc_t *svc);
/** Tests: jobs of `peer_id` in any state. */
size_t nodus_ss_bf_svc_inflight(nodus_ss_bf_svc_t *svc, const char *peer_id);
/** TEST SEAM: called on the reader, inside the read transaction, after the
 *  snapshot was pinned and before the build (NULL = none). `request_id` is
 *  the request's id. Set only while no job is in flight. */
void nodus_ss_bf_svc_set_stage_hook(void (*fn)(void *ctx, const char *peer_id,
                                               uint64_t request_id),
                                    void *ctx);
/** Stop the readers (a job in progress finishes), join them, free. Finished
 *  answers not yet delivered are dropped. NULL-safe. */
void nodus_ss_bf_svc_free(nodus_ss_bf_svc_t *svc);

/** The build, exposed for the tests and used by the readers: answer `req`
 *  on `db` INSIDE the caller's open read transaction. Writes the encoded
 *  response message into a malloc'd `*msg` (the caller frees). `*built` =
 *  light blocks built, `*examined` = heights examined (store reads); both
 *  optional. WORK IS BOUNDED BY HEIGHTS EXAMINED: at most
 *  max_count x NSS_BF_EXAM_FACTOR per request, however many are absent.
 *  `next_held(ctx, from)` is an ENUMERATOR of the retained change pairs: the
 *  least height >= from, below the base, held as a retained change pair (0 =
 *  none); it is called once per candidate, never once per height. NULL = the
 *  node's own retention table (cmt_ss_r1, nss_r1store_next).
 *  @return 0; 1 = the examined bound ran out before any block (the caller
 *  answers BUSY; `more` alone could not tell the asker where to continue);
 *  -1 when the read or the build failed (BUSY too). */
int nodus_ss_bf_serve_range(sqlite3 *db, int64_t initial_height,
                            const nss_bf_req_t *req,
                            int64_t (*next_held)(void *ctx, int64_t from),
                            void *extra_ctx, uint8_t **msg, size_t *msg_len,
                            unsigned *built, unsigned *examined);

/** One light block of height `h` as the AD-5 codec encodes it, built from the
 *  CometBFT stores `st` (the seen commit at `tip`, the canonical one below).
 *  Used by the serving build and by the SS-R retention tick. `*bytes` is
 *  malloc'd (the caller frees). @return 1 built, 0 a row is not held, -1 a
 *  read or encode fault. */
int nodus_ss_light_block_bytes(nodus_cmt_store_t *st, int64_t h, int64_t tip,
                               uint8_t **bytes, size_t *len);

/* ── the witness binding (the loop) ──────────────────────────────────── */

/** Loop: a 0x62 message from `peer_id`. A request is answered through the
 *  pool (BUSY when the node serves nothing, the pool is absent or a bound
 *  refuses it). @return 0, or -1 when the message is not a well-formed
 *  request or response envelope (the caller stops the peer, as every other
 *  channel does for an undecodable message). A RESPONSE is not handled here:
 *  it is the joiner's (nodus_witness_ss_bfclient.h). */
int nodus_witness_ss_bf_receive(nodus_witness_t *w, const char *peer_id,
                                const uint8_t *msg, size_t len);

/** Loop, every tick (called from nodus_witness_read_svc_tick): start the
 *  pool once the chain database is open and file-backed (only with
 *  `state_sync_serve`), restart it when the handle is replaced, deliver
 *  finished answers through the 4004 host. NULL-safe. */
void nodus_witness_ss_bf_tick(nodus_witness_t *w);

/** Stop and free (nodus_witness_close). NULL-safe. */
void nodus_witness_ss_bf_disable(nodus_witness_t *w);

/** The pool of `w` (tests). */
nodus_ss_bf_svc_t *nodus_witness_ss_bf_svc_of(const nodus_witness_t *w);

/* ══ 0x60 / 0x61 serving: snapshot lists and chunks, off the loop ════════
 * Plan docs/plans/approved/2026-12-10-statesync.md §5.1 "Serving cost
 * bounded", §5.3 item 5 (the pattern of the AD-5 pool above); reference
 * statesync/reactor.go:125-198, p2p/conn/connection.go:238,590,678.
 *
 * The reference answers a peer's SnapshotsRequest and ChunkRequest on that
 * peer's OWN receive routine: it reads the chunk, then Send blocks while the
 * peer's send queue is full, so a flooding peer stalls only itself and
 * consensus runs elsewhere. The witness runs the 4004 receive and consensus
 * on ONE loop, so the same work there would give any free-identity peer a
 * fixed 8 MiB file read + 8 MiB marshal per request of a few tens of bytes.
 * Instead (cmt_ss_reactor_set_serve): the loop only ADMITS the request;
 * the file reads and the marshalling run on a bounded number of worker
 * threads; the loop delivers finished answers, a bounded number per tick.
 *   - admission is decided BEFORE any file access, from counters alone;
 *   - per requester at most `peer_inflight_max` jobs in any state: the
 *     joiner's own chunk fetchers (CMT_SS_DEFAULT_CHUNK_FETCHERS = 4,
 *     reference config.go:892) ask ONE peer for up to four chunks at once,
 *     and the reference queues them on that peer's receive routine rather
 *     than dropping them; a bound below the fetcher count would drop a
 *     normal joiner's requests, each costing its chunk request timeout;
 *   - node-wide: `workers` threads, `queue_cap` jobs in the table, and
 *     `held_bytes_max` RESERVED response bytes (a chunk job reserves the
 *     file read and the marshalled copy that coexist, a list job the
 *     largest ten snapshot adverts);
 *   - service among requesters is ROUND ROBIN;
 *   - a refusal (full / busy / bytes) is a DROP, as the reactor drops an
 *     unsendable response; nothing is answered "missing" for it, so the
 *     joiner's own chunk timeout retries elsewhere.
 * Every value is NODE-LOCAL (no wire, consensus or chain byte depends on
 * it) and a PROPOSAL, set from the plan's measured chunk size (8 MiB) and the
 * AD-5 values above; they are not tied to a measurement of this path. */
/* two threads: one file read per core is what a chunk costs; more would only
 * let one burst fill the byte bound faster */
#define NODUS_SS_SERVE_DEFAULT_WORKERS        2u
/* jobs in the table (queued + running + finished and not yet delivered),
 * node-wide: eight requesters served at once, the rest dropped */
#define NODUS_SS_SERVE_DEFAULT_QUEUE          8u
/* one joiner's concurrent chunk requests to one peer: its chunk fetchers
 * (CMT_SS_DEFAULT_CHUNK_FETCHERS, checked in nodus_witness_read_svc.c) */
#define NODUS_SS_SERVE_DEFAULT_PEER_INFLIGHT  4u
#define NODUS_SS_SERVE_DEFAULT_PEERS          64u
/* a chunk job reserves 2 x NSS_CHUNK_SIZE_DEFAULT + 4 KiB (16 781 312): the
 * file buffer and the marshalled copy are alive together. 80 MiB therefore
 * holds four chunk jobs at once (4 x 16 781 312 = 67 125 248; a fifth would
 * need 83 906 560 > 83 886 080) */
#define NODUS_SS_SERVE_DEFAULT_HELD_BYTES     (80ull * 1024u * 1024u)
/* each delivery hands one answer (at most one chunk, 8 MiB) to a peer's send
 * queue: two per loop tick bound the loop's copy work */
#define NODUS_SS_SERVE_DEFAULT_DELIVER_PER_TICK 2u
/* reservations (bytes) */
#define NODUS_SS_SERVE_CHUNK_RESERVE (2ull * 8ull * 1024u * 1024u + 4096ull)
/* ten adverts of at most 4 + 64 x 4096 = 262 148 bytes of metadata + the
 * hash and framing: 10 x 262 400 < 3 MiB */
#define NODUS_SS_SERVE_LIST_RESERVE  (3ull * 1024u * 1024u)

typedef struct {
    unsigned workers;
    unsigned queue_cap;
    unsigned peer_inflight_max;
    unsigned peers_max;
    uint64_t held_bytes_max;
    unsigned deliver_per_tick;
} nodus_ss_serve_limits_t;

void nodus_ss_serve_limits_default(nodus_ss_serve_limits_t *l);

typedef struct nodus_ss_serve_svc nodus_ss_serve_svc_t;

typedef enum {
    NODUS_SS_SERVE_SUBMIT_OK         = 0,
    NODUS_SS_SERVE_SUBMIT_BUSY_FULL  = 1,   /* table full                    */
    NODUS_SS_SERVE_SUBMIT_BUSY_PEER  = 2,   /* requester's in-flight bound   */
    NODUS_SS_SERVE_SUBMIT_BUSY_PEERS = 3,   /* no requester slot             */
    NODUS_SS_SERVE_SUBMIT_BUSY_BYTES = 4,   /* reserved-bytes bound          */
    NODUS_SS_SERVE_SUBMIT_FAULT      = -1   /* bad call                      */
} nodus_ss_serve_submit_t;

typedef struct {
    uint64_t submitted, refused_full, refused_peer, refused_peers,
             refused_bytes;
    uint64_t started;          /* worker side: jobs that touched a file       */
    uint64_t finished;
    uint64_t delivered;        /* answers handed to the loop's send           */
    uint64_t discarded;        /* finished answers dropped (peer gone)        */
    uint64_t loop_runs;        /* a job run on the creating thread: stays 0   */
    uint64_t reserved_bytes;   /* reserved now                                */
    uint64_t reserved_peak;
} nodus_ss_serve_counters_t;

/** Start the pool over the snapshot directory `snapshot_dir` (copied). NULL on
 *  bad limits or any failure. */
nodus_ss_serve_svc_t *nodus_ss_serve_svc_new(const char *snapshot_dir,
                                             const nodus_ss_serve_limits_t *l);

/** Loop side: admit one validated request (`channel` 0x60 or 0x61; for 0x60
 *  `height`, `format`, `index` are ignored). Never reads a file, never blocks
 *  on a worker. A non-OK result means the request is DROPPED. */
int nodus_ss_serve_svc_submit(nodus_ss_serve_svc_t *svc, const char *peer_id,
                              uint8_t channel, uint64_t height, uint32_t format,
                              uint32_t index);

/** One finished answer message for `peer_id` on `channel`, valid for the
 *  call only. */
typedef void (*nodus_ss_serve_done_fn)(void *user, const char *peer_id,
                                       uint8_t channel, const uint8_t *msg,
                                       size_t len);

/** Loop side: deliver finished answers, AT MOST `deliver_per_tick` jobs per
 *  call (round robin over the table). @return jobs delivered. */
size_t nodus_ss_serve_svc_poll(nodus_ss_serve_svc_t *svc,
                               nodus_ss_serve_done_fn done, void *user);

/** A requester disconnected: its queued jobs are removed, a running or
 *  finished one is discarded when it completes / is polled. */
void nodus_ss_serve_svc_peer_gone(nodus_ss_serve_svc_t *svc,
                                  const char *peer_id);

nodus_ss_serve_counters_t nodus_ss_serve_svc_counters(nodus_ss_serve_svc_t *svc);
size_t nodus_ss_serve_svc_queued(nodus_ss_serve_svc_t *svc);
size_t nodus_ss_serve_svc_running(nodus_ss_serve_svc_t *svc);
size_t nodus_ss_serve_svc_published(nodus_ss_serve_svc_t *svc);
/** Tests: jobs of `peer_id` in any state. */
size_t nodus_ss_serve_svc_inflight(nodus_ss_serve_svc_t *svc, const char *peer_id);
/** TEST SEAM: called on a worker before it touches a file (NULL = none). Set
 *  only while no job is in flight. */
void nodus_ss_serve_svc_set_stage_hook(void (*fn)(void *ctx, const char *peer_id,
                                                  uint8_t channel),
                                       void *ctx);
/** Stop the workers (a job in progress finishes), join them, free. Answers
 *  not yet delivered are dropped. NULL-safe. */
void nodus_ss_serve_svc_free(nodus_ss_serve_svc_t *svc);

/** Loop: the reactor's serve row (nodus_witness_p2p.c installs it when the
 *  node serves). @return CMT_OK when taken; CMT_REJECT when refused or the
 *  pool is absent (the request is dropped). */
int nodus_witness_ss_serve_submit(nodus_witness_t *w, const char *peer_id,
                                  uint8_t channel, uint64_t height,
                                  uint32_t format, uint32_t index);
/** Loop: a peer left (the 4004 host's remove-peer). NULL-safe. */
void nodus_witness_ss_serve_peer_gone(nodus_witness_t *w, const char *peer_id);
/** The pool of `w` (tests). */
nodus_ss_serve_svc_t *nodus_witness_ss_serve_svc_of(const nodus_witness_t *w);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_READ_SVC_H */
