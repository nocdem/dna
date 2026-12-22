/**
 * Nodus — DHT backend (the server's ONE door to the DHT)
 *
 * Decision docs/plans/decisions/2026-10-01-nodus-component-split.md (items
 * 2-4, 16, 17): every call the server's core (sessions, 4001 / WebSocket /
 * 4002, presence) makes into the DHT goes through this interface, as a
 * message: a session is an origin slot, a peer is (node id, ip), a frame is
 * bytes. The DHT answers through its host view (dht/nodus_dht.h,
 * nodus_dht_host_t). The DHT: docs/plans/approved/2026-12-22-new-dht-
 * kademlia.md (4.12, 9.2).
 *
 * Implementations:
 *   - nodus_dht_backend_inproc.c — the DHT in this process (the combined
 *     nodus-server).
 *   - nodus_dht_backend_ipc.c — split S5b: the DHT is the separate
 *     `nodus-storage` process, reached over <data_path>/storage.sock
 *     (dht/nodus_dht_ipc.h; nodus.json "storage_external": true).
 *
 * @file nodus_dht_backend.h
 */

#ifndef NODUS_DHT_BACKEND_H
#define NODUS_DHT_BACKEND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodus/nodus_types.h"
#include "dht/nodus_dht.h"
#include "kad/kad_record.h"     /* kad_name_t */

#ifdef __cplusplus
extern "C" {
#endif

typedef struct nodus_dht_backend nodus_dht_backend_t;

typedef struct {
    /** An authenticated client's request whose method is dput or dget and
     *  whose envelope is well formed (kad_cw_peek). `client_fp`: the session's
     *  identity. `txn_id`: the request's, for an answer when the DHT cannot be
     *  reached. Answers go to (CLIENT, slot). */
    void (*client_frame)(nodus_dht_backend_t *b, int slot,
                         const nodus_key_t *client_fp,
                         const uint8_t *payload, size_t len, uint32_t txn_id);

    /** A 4002 frame that is the DHT's (kad_wire_classify: new or old), on a
     *  session a peer opened. `peer_fp`: its proven identity; `peer_ip`: its
     *  address ("" when none). Answers go to (INTER, slot). */
    void (*inter_frame)(nodus_dht_backend_t *b, int slot,
                        const nodus_key_t *peer_fp, const char *peer_ip,
                        const uint8_t *payload, size_t len);

    /** Core's session in `origin`'s slot got a connection / was cleared.
     *  Opened: `origin.gen` is the new session's generation (decision item
     *  29); every answer carries it. Closed: the session is ended whatever
     *  `origin.gen` says. */
    void (*session_opened)(nodus_dht_backend_t *b, nodus_dht_origin_t origin);
    void (*session_closed)(nodus_dht_backend_t *b, nodus_dht_origin_t origin);

    /** The answer to the DHT's question "has this fingerprint a chain name"
     *  (ask_name of the host view / of nodus_dht_ipc_core_t). */
    void (*name_answer)(nodus_dht_backend_t *b, uint64_t ask, kad_name_t name);

    /** The routing table's contacts, node id + address (presence sync, every
     *  NODUS_PRESENCE_SYNC_SEC); the node id is the identity the presence dial
     *  pins (decision item 30). In-process it is read at the call; IPC answers
     *  from the snapshot the storage process pushed last (item 17).
     *  @return the count. */
    int  (*routing_snapshot)(nodus_dht_backend_t *b,
                             nodus_dht_peer_addr_t *out, int max);

    /** true while the backend's own transport has input left on its
     *  pending-read list, so the server loop's polls must not block. */
    bool (*read_pending)(nodus_dht_backend_t *b);

    /** The backend's work — once per server loop pass. */
    void (*tick)(nodus_dht_backend_t *b);

    /** First step of a shutdown. */
    void (*stop)(nodus_dht_backend_t *b);

    /** End the DHT and free the backend (`b` is invalid afterwards). */
    void (*close)(nodus_dht_backend_t *b);

    /** NOT USED BY THE DHT: it learns of nodes from its own sessions only
     *  (4.4). Core's cluster table (consensus/nodus_cluster.c, on ALIVE and on
     *  DEAD) still calls these two; both implementations do nothing. They go
     *  together with those two calls. */
    void (*peer_seen)(nodus_dht_backend_t *b, nodus_dht_peer_seen_t kind,
                      const nodus_key_t *node_id, const char *ip,
                      uint16_t udp_port, uint16_t tcp_port);
    void (*peer_dead)(nodus_dht_backend_t *b, const nodus_key_t *node_id);
} nodus_dht_backend_ops_t;

struct nodus_dht_backend {
    const nodus_dht_backend_ops_t *ops;
};

/* ── In-process implementation (nodus_dht_backend_inproc.c) ───────── */

/**
 * Create the DHT in this process — phase one, before the identity is loaded.
 * `host` is copied; `host->identity` must outlive the backend.
 * @return 0 `*out` set; -1 bad argument; -2 out of memory; `*out` NULL.
 */
int nodus_dht_backend_inproc_new(const nodus_dht_host_t *host,
                                 nodus_dht_backend_t **out);

/** Phase two, after the identity is loaded: the store, the pool, the node.
 *  @return 0, -1 (logged; `close` releases what was opened). */
int nodus_dht_backend_inproc_open(nodus_dht_backend_t *b,
                                  const nodus_dht_open_t *open);

/** The DHT behind `b` (an in-process backend only), for the unit tests. */
struct kad_host *nodus_dht_backend_inproc_kad(nodus_dht_backend_t *b);

/* ── IPC implementation (nodus_dht_backend_ipc.c) — split S5b ─────── */

/**
 * The error text (code NODUS_ERR_UNAVAILABLE, "the node could not look") a
 * client DHT request gets AT ONCE when no storage process can serve it —
 * nodus-storage is not reachable (its control connection is down), the
 * origin cap below is reached, or the session's queue toward it is over
 * NODUS_DHT_IPC_QUEUE_MAX (decision 2026-10-01-nodus-component-split item
 * 31, the NODUS_CHAIN_NO_WITNESS_MSG pattern). Never a timeout.
 */
#define NODUS_DHT_NO_STORAGE_MSG  "storage module not available"

/**
 * The most core sessions (client and 4002 together) that hold an origin
 * connection to nodus-storage at once. Both ends' IPC pools hold
 * NODUS_TCP_MAX_CONNS (1024) connections; the storage end must also fit
 * the control connection and the origin connections core has closed but
 * the storage process has not yet seen close. 64 slots are kept for those
 * (the S3 rule, NODUS_CHAIN_IPC_MAX_SESSION_CONNS).
 *
 * The total is split per kind, so one kind can never starve the other — e.g. a
 * flood of client sessions doing DHT requests cannot leave no room for the
 * 4002 sessions of other nodes:
 *   - 4002 (INTER) origins: 128. Each is a peer node that dialled this
 *     node's 4002 and sent a DHT frame.
 *   - client origins: the rest, 832.
 * A client session beyond its cap gets NODUS_DHT_NO_STORAGE_MSG; a 4002
 * frame beyond its cap is dropped (rate-limited WARN), as when storage is
 * unreachable.
 */
#define NODUS_DHT_IPC_MAX_ORIGIN_CONNS    (NODUS_TCP_MAX_CONNS - 64)
#define NODUS_DHT_IPC_MAX_INTER_ORIGINS   128
#define NODUS_DHT_IPC_MAX_CLIENT_ORIGINS  \
    (NODUS_DHT_IPC_MAX_ORIGIN_CONNS - NODUS_DHT_IPC_MAX_INTER_ORIGINS)

/** What core gives its IPC backend (nodus_server_dht_ipc_core). */
typedef struct {
    /** Write a frame to an origin's session, generation-checked. */
    int  (*send_to_origin)(void *ctx, nodus_dht_origin_t origin,
                           const uint8_t *frame, size_t len);
    /** The storage process closed this origin's connection (or went away):
     *  core ends that session — a client reconnects, a 4002 peer redials
     *  (decision item 32; never a silent re-dial). Only for the session of
     *  `origin.gen`. */
    void (*close_origin)(void *ctx, nodus_dht_origin_t origin);
    /** The bytes a client's connection holds that the network has not taken
     *  yet; 0 when the session is gone. */
    uint64_t (*unsent)(void *ctx, nodus_dht_origin_t origin);
    bool (*status)(void *ctx, uint8_t ci[32], uint64_t *height, bool *chain_here);
    int (*roles)(void *ctx, nodus_inter_role_list_t *out);
    /** Has `fp` a chain name. 0: the backend's name_answer op is called with
     *  `ask`, possibly before this returns; -1: it cannot be asked now. */
    int (*ask_name)(void *ctx, const nodus_key_t *fp, uint64_t ask);
    void *ctx;
} nodus_dht_ipc_core_t;

/**
 * Reach the DHT of the separate `nodus-storage` process over the Unix
 * socket <data_path>/NODUS_DHT_IPC_SOCK_NAME ("/tmp" when data_path is
 * empty). Opens no socket yet: the control connection is dialled on the
 * first `tick` and re-dialled with a bounded backoff while it is down; an
 * origin connection is dialled on its session's first DHT frame, and only
 * while the control connection is up (decision item 31: with storage down
 * a client request is answered NODUS_DHT_NO_STORAGE_MSG at once, without a
 * connect attempt). Frame formats: dht/nodus_dht_ipc.h.
 * @return 0 `*out` set; -1 bad argument or socket path too long;
 *         -2 out of memory / transport init failure.
 */
int nodus_dht_backend_ipc_open(const char *data_path,
                               const nodus_dht_ipc_core_t *core,
                               nodus_dht_backend_t **out);

/* ════════════════════════════════════════════════════════════════════
 * INTERNAL — exposed ONLY so tests/test_kad_ipc.c can drive the IPC backend
 * in-process. Not an API: no other module calls these.
 * ════════════════════════════════════════════════════════════════════ */

/** Lower the per-kind origin caps of an IPC backend (each clamped to its
 *  production value; a negative value leaves that cap as it is). */
void nodus_dht_backend_ipc_test_set_caps(nodus_dht_backend_t *b,
                                         int client_cap, int inter_cap);

/** true when the IPC backend's control connection is up AND confirmed (a
 *  frame from nodus-storage has arrived on it — S5b F6). */
bool nodus_dht_backend_ipc_ready(nodus_dht_backend_t *b);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_DHT_BACKEND_H */
