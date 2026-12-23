/**
 * Nodus — Chain backend (the server's ONE door to the witness)
 *
 * Decision docs/plans/decisions/2026-10-01-nodus-component-split.md, step
 * S1 "witness seam": every call nodus_server.c makes into the witness
 * module goes through this interface, so the server's translation unit
 * references no witness symbol. Each operation below is one call site
 * the server had before the seam; none adds behaviour.
 *
 * Implementations:
 *   - nodus_chain_backend_inproc.c — the witness in this process (the
 *     combined nodus-server). Calls the witness functions directly.
 *   - nodus_chain_backend_ipc.c — split S3: the witness is the separate
 *     `nodus-witness` process, reached over the Unix socket
 *     <data_path>/NODUS_WITNESS_IPC_SOCK_NAME (witness/nodus_witness_ipc.h;
 *     nodus.json "witness_external": true).
 *
 * A server with no chain backend (`srv->chain == NULL`: the witness
 * failed to initialise) serves no `dnac_*` method and reports no chain
 * in `status`, exactly as a server with no witness did.
 *
 * @file nodus_chain_backend.h
 */

#ifndef NODUS_CHAIN_BACKEND_H
#define NODUS_CHAIN_BACKEND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodus/nodus_types.h"
#include "protocol/nodus_tier2.h"           /* nodus_t2_status_info_t */
#include "witness/nodus_witness_host.h"
#include "witness/nodus_witness.h"          /* nodus_witness_config_t */
#include "server/nodus_inter_session.h"     /* nodus_inter_role_list_t */
#include "kad/kad_record.h"                 /* kad_name_t */

#ifdef __cplusplus
extern "C" {
#endif

struct nodus_tcp_conn;

/* The error text (code NODUS_ERR_PROTOCOL_ERROR) a `dnac_*` request gets
 * when no witness can serve it (decision 2026-10-01-nodus-component-split
 * item 20): a server without a chain backend (nodus_server.c dispatch_t2)
 * and the IPC backend when nodus-witness cannot be reached answer the
 * same bytes. */
#define NODUS_CHAIN_NO_WITNESS_MSG  "witness module not enabled"

typedef struct nodus_chain_backend nodus_chain_backend_t;

/** The answer to `name` below: KAD_NAME_HAS, _NONE or _UNREADABLE. */
typedef void (*nodus_chain_name_fn)(void *ctx, uint64_t ask, kad_name_t name);

typedef struct {
    /** One pass of the chain's own work (the 4004 p2p host and the
     *  consensus lane) — once per server loop iteration. */
    void (*tick)(nodus_chain_backend_t *b);

    /** true while the backend's own transport has connections left on its
     *  pending-read list (nodus_tcp_read_pending): the server's loop then
     *  waits 0 ms in its other polls, so that input is not held behind a
     *  50 ms wait (the nodus_tcp.h read-budget rule). In-process: always
     *  false — the witness polls its 4004 host inside `tick`, and the
     *  server's poll timings stay exactly what they were. IPC: the
     *  backend's Unix-socket transport. */
    bool (*read_pending)(nodus_chain_backend_t *b);

    /** Fill the chain fields of a `status` reply (block_height,
     *  state_root, chain_id); untouched when no chain is open. */
    void (*status)(nodus_chain_backend_t *b, nodus_t2_status_info_t *info);

    /** true when a chain database is open (arms the partial-wipe gate). */
    bool (*chain_open)(nodus_chain_backend_t *b);

    /* 1 complete list, 0 no list yet, -1 database fault. In-process: read
     * only when the holder needs a new epoch. IPC: return the held list;
     * status answers trigger the whole-list query, never a peer lookup. */
    int (*roles)(nodus_chain_backend_t *b, nodus_inter_role_list_t *out);

    /** Has this fingerprint a chain name, by the committed state (for the DHT:
     *  docs/plans/approved/2026-12-22-new-dht-kademlia.md 4.7, 4.12). `cb` is
     *  called once with `ask`, possibly before this returns, unless the
     *  backend is closed first. In-process: read at once. IPC: asked on the
     *  control connection; when that is lost, or too many questions are open,
     *  the answer is KAD_NAME_UNREADABLE. */
    void (*name)(nodus_chain_backend_t *b, const nodus_key_t *fp, uint64_t ask,
                 nodus_chain_name_fn cb, void *ctx);

    /** The bound 4004 port (0 when none); `*opened` = the p2p host exists. */
    int  (*listen_port)(nodus_chain_backend_t *b, bool *opened);

    /** A `dnac_*` client method (post-auth). `client_pk` / `token` are
     *  the requesting session's key and session token: the in-process
     *  witness does not read them (it reads `conn`); the IPC backend
     *  sends them in the session socket's preface. */
    void (*dispatch_dnac)(nodus_chain_backend_t *b,
                          struct nodus_tcp_conn *conn,
                          const uint8_t client_pk[NODUS_PK_BYTES],
                          const uint8_t token[NODUS_SESSION_TOKEN_LEN],
                          const uint8_t *payload, size_t len,
                          const char *method, uint32_t txn_id);

    /** `dnac_cc_collect`, with the requesting session's identity. */
    void (*cc_collect)(nodus_chain_backend_t *b,
                       struct nodus_tcp_conn *conn,
                       const uint8_t client_pk[NODUS_PK_BYTES],
                       const uint8_t token[NODUS_SESSION_TOKEN_LEN],
                       const uint8_t *payload, size_t len,
                       uint32_t txn_id);

    /** The client session in `conn`'s slot ended (disconnect, eviction,
     *  idle sweep) or that slot starts a new session — called where the
     *  server clears a session. Requests the witness answers later
     *  (dnac_cc_collect) must then find no session (`find_session_conn`
     *  → NULL). In-process: nothing to do (the witness looks the session
     *  up in the server's own table). IPC: closes that session's socket. */
    void (*session_closed)(nodus_chain_backend_t *b,
                           struct nodus_tcp_conn *conn);

    /** Stop the chain and free the backend (`b` is invalid afterwards). */
    void (*close)(nodus_chain_backend_t *b);
} nodus_chain_backend_ops_t;

struct nodus_chain_backend {
    const nodus_chain_backend_ops_t *ops;
};

/* ── In-process implementation (nodus_chain_backend_inproc.c) ─────── */

/**
 * The network file's pin-at-start check (nodus_witness_check_chain_pin),
 * for the server to run before it opens any database or socket.
 * @return 0 no chain database present, or it matches; -1 refuse to start.
 */
int nodus_chain_backend_inproc_check_pin(const char *data_path,
                                         const uint8_t pin[32]);

/**
 * Start the witness in this process. `host` is copied into the backend
 * (the witness keeps a pointer to that copy); `host->identity` must
 * outlive the backend.
 * @return  0 started, `*out` set;
 *         -1 the witness refused to initialise (its own log says why) —
 *            nothing is left allocated, `*out` is NULL;
 *         -2 out of memory, `*out` is NULL.
 */
int nodus_chain_backend_inproc_open(const nodus_witness_host_t *host,
                                    const nodus_witness_config_t *config,
                                    nodus_chain_backend_t **out);

/* ── IPC implementation (nodus_chain_backend_ipc.c) — split S3 ─────── */

/**
 * The most client sessions that hold a socket to nodus-witness at once.
 * Both ends' transport pools hold NODUS_TCP_MAX_CONNS (1024) connections;
 * the witness end must also fit the control connection and the session
 * sockets this server has closed but the witness has not yet seen close
 * (it notices on its next poll). 64 slots are kept for those; a session
 * beyond the cap gets the NODUS_CHAIN_NO_WITNESS_MSG error instead of a
 * socket the witness would drop unaccepted.
 */
#define NODUS_CHAIN_IPC_MAX_SESSION_CONNS  (NODUS_TCP_MAX_CONNS - 64)

/**
 * Light storage node, package 3 (plan docs/plans/approved/2026-12-23-light-
 * storage-node.md §5.11, "Session places on a split node"): of those 960
 * places the last 64 go only to members of the storage set (set(H) or
 * set(H-E)); a session beyond the first 896 gets a socket only when its key is
 * a member. The core server asks the witness over the control connection
 * (NODUS_WITNESS_IPC_Q_MEMBER, the way it asks about names) and keeps the
 * answer for NODUS_CHAIN_IPC_MEMBER_TTL_MS. The question is asynchronous: the
 * request that raised it is answered NODUS_CHAIN_NO_WITNESS_MSG, and the
 * member's next request finds the answer. The question and the answer are kept
 * per client connection, so other connections cannot push them out. Without this a stranger that opens
 * 960 sessions takes every place a light node needs.
 */
#define NODUS_CHAIN_IPC_MEMBER_PLACES      64
/** One key gets one of the last 64 places only while it holds fewer than this
 *  many sessions (all its open ones are counted): the storage role needs one
 *  per node, and a second lets it come back while a dead one is still open.
 *  Without it a single member could hold all 64. */
#define NODUS_CHAIN_IPC_MEMBER_KEY_PLACES  2
#define NODUS_CHAIN_IPC_MEMBER_TTL_MS      30000
/**
 * An open member question is asked again after this long without an answer.
 * 5000 ms is the age at which this backend already stops trusting its status
 * snapshot (IPC_STATUS_STALE_MS): the witness answers a control question on its
 * next loop pass (milliseconds), so five seconds of silence means the answer is
 * lost or the witness is stuck, and a longer wait would only keep a member from
 * a place. A late answer to a forgotten question is dropped.
 */
#define NODUS_CHAIN_IPC_MEMBER_ASK_AGE_MS  5000
/**
 * AGE OF A VERDICT. An answer is kept for NODUS_CHAIN_IPC_MEMBER_TTL_MS, so
 * across an epoch boundary a verdict may be up to that old, in both directions:
 * a key that has just LEFT set(H) / set(H-E) may still be treated as a member
 * for up to 30 s (it can take one of the last 64 places that long), and a key
 * that has just JOINED may be treated as a stranger for up to 30 s (it is
 * refused one of the last 64 places until its entry expires, then asked
 * again). The places are not consensus and nothing is lost by either: a
 * refused member's light client asks another node.
 */

/**
 * Reach the witness of the separate `nodus-witness` process over the Unix
 * socket <data_path>/NODUS_WITNESS_IPC_SOCK_NAME ("/tmp" when data_path is
 * empty, as the server's own databases). Opens no socket yet: the control
 * connection is dialled on the first `tick` and re-dialled with bounded
 * backoff whenever it is down; a session's socket is dialled on that
 * session's first `dnac_*` request, and only while the control connection
 * is up. A witness that is not running costs nothing but the
 * NODUS_CHAIN_NO_WITNESS_MSG error to the requester. Each session socket
 * holds at most NODUS_WITNESS_IPC_QUEUE_MAX queued bytes; a request past
 * that gets the same error and the socket stays open.
 * @return 0 `*out` set; -1 bad argument or socket path too long;
 *         -2 out of memory.
 */
int nodus_chain_backend_ipc_open(const char *data_path,
                                 nodus_chain_backend_t **out);

/**
 * TEST SEAM: lower the session cap and the places kept for members of an IPC
 * backend (the production values are NODUS_CHAIN_IPC_MAX_SESSION_CONNS and
 * NODUS_CHAIN_IPC_MEMBER_PLACES), so a test needs a handful of sockets, not
 * 896. Ignored for an argument out of range or a backend that is not the IPC
 * one's. Called before the first session.
 */
void nodus_chain_backend_ipc_test_set_places(nodus_chain_backend_t *b,
                                             int max_sessions,
                                             int member_places);

/** TEST SEAM: shorten the age at which an unanswered member question is asked
 *  again (NODUS_CHAIN_IPC_MEMBER_ASK_AGE_MS). Ignored for a backend that is not
 *  the IPC one's. */
void nodus_chain_backend_ipc_test_set_ask_age(nodus_chain_backend_t *b,
                                              uint64_t ask_age_ms);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_CHAIN_BACKEND_H */
