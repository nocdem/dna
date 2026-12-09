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
 * an empty answer. A request above NODUS_READ_SVC_MAX_PAYLOAD (no valid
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

#include "nodus/nodus_types.h"
#include "witness/nodus_witness.h"

#ifdef __cplusplus
extern "C" {
#endif

struct nodus_tcp_conn;

/* PROPOSAL (not an existing default): see LIMITS above. */
#define NODUS_READ_SVC_DEFAULT_READERS  4u
#define NODUS_READ_SVC_DEFAULT_QUEUE    64u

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
    NODUS_READ_M_COUNT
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
} nodus_read_peer_t;

void nodus_read_peer_capture(const struct nodus_tcp_conn *conn,
                             nodus_read_peer_t *peer);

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

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_READ_SVC_H */
