/**
 * Nodus — DHT IPC (the nodus-storage process's local socket)
 *
 * Component split S5b (decision docs/plans/decisions/2026-10-01-nodus-
 * component-split.md items 7, 16, 17, 19, 29, 31, 32): the DHT runs as its own
 * process and core (nodus-server with "storage_external", or nodus-core)
 * reaches it over ONE Unix domain socket, <data_path>/storage.sock (mode 0600,
 * both ends checked with SO_PEERCRED — nodus_tcp_unix_listen /
 * nodus_tcp_unix_connect). Frames are ordinary nodus wire frames (the
 * transport's 7-byte header), plaintext; no handshake method exists here. The
 * network session gate is separate from this socket.
 *
 * The DHT itself is kad/kad_host.h; governing record docs/plans/approved/
 * 2026-12-22-new-dht-kademlia.md (4.12, 7.6, 9.2).
 *
 * Two kinds of connection, told apart by their FIRST frame (the preface):
 *
 *   origin (one per core session — client 4001 / WebSocket, or 4002 — that has
 *   sent a DHT frame; decision item 19, "session lifetime = connection
 *   lifetime"):
 *     first frame  {"q":"ds_origin","v":2,"k":0|1,"s":slot,"g":gen,
 *                   "b":bstr 8 core boot id,"fp":bstr 64 the session's
 *                   identity, INTER (k 1) only: "ip":tstr peer address}
 *                  — THIS is "session opened";
 *     then         the session's DHT frames, unchanged: dput and dget of a
 *                  client, kfn, kst, kgt, kof and the removed methods of the
 *                  old DHT of a 4002 session;
 *     answers      every frame the DHT writes to that session comes back on
 *                  this connection; core writes it to the session unchanged;
 *     EOF          is "session closed" — only when the slot still belongs to
 *                  THIS connection's preface (same boot id and generation). A
 *                  slot's new preface may be processed before the previous
 *                  connection's EOF (the slot was reused); that late EOF then
 *                  changes nothing.
 *
 *   control (one per core):
 *     first frame  {"q":"ds_ctl","v":2,"b":bstr 8 core boot id}
 *     storage → core:
 *       {"q":"ds_status"} every 1000 ms; answer has q, co (bool), h
 *         (uint), ci (bstr 32), ch (bool core holds the chain in-process).
 *       {"q":"ds_roles"}; answer has q, ok (bool), h (uint), va/st
 *         arrays of 64-byte fingerprints. A fault answers ok=false with
 *         empty arrays and is never installed.
 *       Before ds_status, or with co=false, no 4002 session is started.
 *       ch=true selects these queries; ch=false selects the storage
 *       process's own witness.sock control connection for chain/roles.
 *       {"q":"ds_name","t":uint number,"fp":bstr 64} has this fingerprint a
 *                    chain name; the answer {"q":"ds_name","t":the number,
 *                    "n":1 it has | 2 it has none | 3 the chain cannot be read
 *                    now} comes when core has it, in any order. Always through
 *                    core. The numbers of one storage process start at a random
 *                    one: core may answer a question of the process before it,
 *                    and that answer must match none of this one's.
 *       {"q":"ds_rt","r":[[bstr 64 node id, tstr ip, uint tcp port], ...]}
 *                    the routing table's contacts (decision item 17; presence
 *                    p_sync dials them, pinned) — when the set changes, at
 *                    least every NODUS_DHT_IPC_SNAPSHOT_MAX_SEC, and on every
 *                    new control connection.
 *     core → storage:
 *       the answers above, and
 *       {"q":"ds_ack","s":uint slot,"g":uint gen,"n":uint bytes} for a client
 *                    origin: of all bytes of frames that came back on its
 *                    connection since it was opened, so many have left core for
 *                    the client. It only grows. What was sent and is not
 *                    covered is what the node still holds for a slow client
 *                    (L25).
 *
 * A first frame that is not a preface of this version closes the connection:
 * core and nodus-storage of one node are of one release.
 * The control connection is never closed for a queue bound: past
 * NODUS_DHT_IPC_CTL_QUEUE_MAX a frame is not sent. A routing snapshot and an
 * acknowledgement are sent again at the next check, a chain-name question is
 * answered "cannot be read now".
 *
 * The boot id: core's IPC backend draws 8 random bytes when it is created.
 * Generations restart at 1 when core restarts, so (boot id, generation)
 * names a session. The CURRENT boot id is the one of the latest control
 * connection; core dials an origin only once its control connection is
 * confirmed (this side has answered on it), so an origin preface of any
 * other boot id is refused. A control connection of a NEW boot id means
 * the old core is gone: before anything of the new core opens, every session
 * and every origin connection of the old core is closed.
 * Within one boot id a preface replaces a slot's live connection only when its
 * generation is newer.
 *
 * Determinism: nothing here reaches consensus state — the storage process
 * is DHT only; its clocks schedule this node's own work.
 *
 * @file nodus_dht_ipc.h
 */

#ifndef NODUS_DHT_IPC_H
#define NODUS_DHT_IPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "nodus/nodus_types.h"
#include "dht/nodus_dht.h"
#include "kad/kad_host.h"
#include "server/nodus_inter_session.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The socket file, under the node's data_path. */
#define NODUS_DHT_IPC_SOCK_NAME      "storage.sock"

/** The preface version both ends speak ("v"). 1 was the old DHT's. */
#define NODUS_DHT_IPC_VERSION        2

/** Frame methods ("q"). */
#define NODUS_DHT_IPC_Q_ORIGIN       "ds_origin"
#define NODUS_DHT_IPC_Q_CTL          "ds_ctl"
#define NODUS_DHT_IPC_Q_ROUTING      "ds_rt"
#define NODUS_DHT_IPC_Q_ROLES        "ds_roles"
#define NODUS_DHT_IPC_Q_STATUS       "ds_status"
#define NODUS_DHT_IPC_Q_NAME         "ds_name"
#define NODUS_DHT_IPC_Q_ACK          "ds_ack"

#define NODUS_DHT_IPC_BOOT_LEN       8

/** Contacts in a routing snapshot: every node the role list can hold. */
#define NODUS_DHT_IPC_ROUTING_MAX    KAD_NODES_MAX

/** A snapshot is re-sent at least this often, changed or not (decision 17:
 *  "on change / at most 30 s"); a change is looked for every
 *  NODUS_DHT_IPC_SNAPSHOT_CHECK_MS. */
#define NODUS_DHT_IPC_SNAPSHOT_MAX_SEC   30
#define NODUS_DHT_IPC_SNAPSHOT_CHECK_MS  1000

/*
 * Queue bounds (the S3 rules, witness/nodus_witness_ipc.h). "Queued" = the
 * bytes a connection has for its peer that the kernel has not yet taken
 * (wlen - wpos + pending_bytes). Each bound is checked BEFORE a frame is
 * queued, so one frame of the transport's largest size still goes onto an
 * idle connection.
 *
 * Core → storage, per origin connection: NODUS_DHT_IPC_QUEUE_MAX (4 MiB). A
 * client request past it is answered NODUS_DHT_NO_STORAGE_MSG and not
 * queued; a 4002 frame past it is dropped (logged). The connection stays.
 *
 * Storage → core, per origin connection: NODUS_DHT_IPC_REPLY_QUEUE_MAX
 * (16 MiB). Answers to a client's reads stay below it (KAD_HOST_WINDOW). A
 * frame to an origin connection at that bound, or one the transport could not
 * take, is lost: the connection is closed at the end of that pass and core
 * then ends that session (decision item 32) — a missing answer is never
 * silent.
 *
 * Control connection, either direction: NODUS_DHT_IPC_CTL_QUEUE_MAX. Never
 * a close; see the file comment.
 */
#define NODUS_DHT_IPC_QUEUE_MAX        ((size_t)4 * 1024 * 1024)
#define NODUS_DHT_IPC_REPLY_QUEUE_MAX  ((size_t)16 * 1024 * 1024)
#define NODUS_DHT_IPC_CTL_QUEUE_MAX    ((size_t)4 * 1024 * 1024)

/**
 * The socket path for `data_path` ("/tmp" when empty). @return 0, or -1 when
 * it does not fit `cap`.
 */
static inline int nodus_dht_ipc_sock_path(const char *data_path,
                                          char *out, size_t cap) {
    int n = snprintf(out, cap, "%s/%s",
                     (data_path && data_path[0]) ? data_path : "/tmp",
                     NODUS_DHT_IPC_SOCK_NAME);
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* ── The frames (nodus_dht_ipc_wire.c — both ends link it) ─────────── */

/** An origin connection's preface. */
typedef struct {
    nodus_dht_origin_t origin;                  /* kind, slot, generation */
    uint8_t            boot[NODUS_DHT_IPC_BOOT_LEN];
    nodus_key_t        fp;      /* the session's identity */
    char               ip[64];  /* INTER only: the peer conn's address */
} nodus_dht_ipc_preface_t;

typedef enum {
    NODUS_DHT_IPC_MSG_INVALID = 0,
    NODUS_DHT_IPC_MSG_ORIGIN,
    NODUS_DHT_IPC_MSG_CTL,
    NODUS_DHT_IPC_MSG_ROUTING,
    NODUS_DHT_IPC_MSG_ROLES,
    NODUS_DHT_IPC_MSG_STATUS,
    NODUS_DHT_IPC_MSG_NAME,
    NODUS_DHT_IPC_MSG_ACK
} nodus_dht_ipc_msg_type_t;

/** One decoded control-plane frame. A routing snapshot is written to the
 *  caller's buffer given to nodus_dht_ipc_decode. */
typedef struct {
    nodus_dht_ipc_msg_type_t type;
    bool                     answer;        /* STATUS, ROLES, NAME          */
    nodus_dht_ipc_preface_t  preface;                       /* ORIGIN */
    uint8_t                  boot[NODUS_DHT_IPC_BOOT_LEN];  /* CTL */
    int                      routing_count;                 /* ROUTING */
    /* STATUS and ROLES answers */
    bool                     ok, chain_open, chain_here;
    nodus_inter_role_list_t  roles;
    uint64_t                 height;
    uint8_t                  chain_id[32];
    /* NAME */
    uint64_t                 ask;
    nodus_key_t              fp;            /* the question's               */
    kad_name_t               name;          /* the answer's                 */
    /* ACK */
    int                      slot;
    uint64_t                 gen;
    uint64_t                 bytes;
} nodus_dht_ipc_msg_t;

/* NULL answer encodes a query; otherwise the exact approved answer keys. */
size_t nodus_dht_ipc_encode_roles(const nodus_inter_role_list_t *answer,
                                  bool ok, uint8_t *buf, size_t cap);
size_t nodus_dht_ipc_encode_status(const nodus_dht_ipc_msg_t *answer,
                                   uint8_t *buf, size_t cap);

/**
 * Decode one IPC control-plane frame (a preface or a control message).
 * Strict: a CBOR map with exactly the keys of its "q", each once, of its
 * type and size; no trailing bytes; a preface of another "v" is refused.
 * `rt` / `rt_max`: where a routing snapshot's contacts go (NULL / 0 refuses
 * one; more than `rt_max` refuses it).
 * @return 0 and `out` set; -1 refused (`out->type` INVALID).
 */
int nodus_dht_ipc_decode(const uint8_t *p, size_t len, nodus_dht_ipc_msg_t *out,
                         nodus_dht_peer_addr_t *rt, int rt_max);

/** Does this frame's method begin with "ds_": a frame of this file. None is
 *  allowed on an origin connection after its preface, in either direction. */
bool nodus_dht_ipc_is_control(const uint8_t *p, size_t len);

/** Encoders. Each writes one frame payload into `buf` and returns its
 *  length, or 0 when it does not fit `cap` (nothing to send). */
size_t nodus_dht_ipc_encode_origin(const nodus_dht_ipc_preface_t *pf,
                                   uint8_t *buf, size_t cap);
size_t nodus_dht_ipc_encode_ctl(const uint8_t boot[NODUS_DHT_IPC_BOOT_LEN],
                                uint8_t *buf, size_t cap);
size_t nodus_dht_ipc_encode_routing(const nodus_dht_peer_addr_t *r, int n,
                                    uint8_t *buf, size_t cap);
size_t nodus_dht_ipc_encode_name_query(uint64_t ask, const nodus_key_t *fp,
                                       uint8_t *buf, size_t cap);
size_t nodus_dht_ipc_encode_name(uint64_t ask, kad_name_t name,
                                 uint8_t *buf, size_t cap);
size_t nodus_dht_ipc_encode_ack(int slot, uint64_t gen, uint64_t bytes,
                                uint8_t *buf, size_t cap);

/** Enough for every frame above but a routing snapshot and a role list. */
#define NODUS_DHT_IPC_FRAME_MAX  512

/** Largest encoded routing snapshot (every contact with a 63-byte ip). */
#define NODUS_DHT_IPC_ROUTING_FRAME_MAX \
    ((size_t)64 + (size_t)NODUS_DHT_IPC_ROUTING_MAX * (8 + NODUS_KEY_BYTES + 2 + 63 + 4))

/* ── The storage side (nodus_dht_ipc.c — the nodus-storage process) ── */

typedef struct nodus_dht_ipc nodus_dht_ipc_t;

/**
 * The storage process's runtime: the listener on storage.sock with its origins
 * and the control connection, and the DHT (kad_host) behind it, which dials
 * other nodes' 4002 from its own pool (decision item 16). `identity` (read
 * only) must outlive it. NULL on allocation / transport failure.
 */
nodus_dht_ipc_t *nodus_dht_ipc_new(const nodus_identity_t *identity);

/** The same with a clock for tests (kad_host_new); NULL = the system's. */
nodus_dht_ipc_t *nodus_dht_ipc_new_clock(const nodus_identity_t *identity,
                                         uint64_t (*now_ms)(void *),
                                         void *now_ctx);

/**
 * Open the DHT — but FIRST run the start-up check core and nodus-witness run
 * (server/nodus_partial_wipe.h; decision item 9), when a data path is set.
 * @return 0 opened; -2 the check refused (its line printed, nothing opened or
 *         created); -1 the DHT did not open (logged).
 */
int nodus_dht_ipc_open(nodus_dht_ipc_t *ipc, const nodus_dht_open_t *open);

/** Open storage.sock (nodus_tcp_unix_listen, this euid only). 0 / -1. */
int nodus_dht_ipc_listen(nodus_dht_ipc_t *ipc, const char *path);

/** One pass of the socket's and the DHT pool's events, waiting up to
 *  `timeout_ms` for the first of either (0 ms while input is pending). */
void nodus_dht_ipc_poll(nodus_dht_ipc_t *ipc, int timeout_ms);

/** Periodic work, once per loop pass: deferred closes of origin connections
 *  over their reply bound, the queries to core, the routing snapshot, and the
 *  DHT's own. */
void nodus_dht_ipc_tick(nodus_dht_ipc_t *ipc);

/** Close every connection and the socket (its file is removed), end the DHT,
 *  free. */
void nodus_dht_ipc_free(nodus_dht_ipc_t *ipc);

/** The DHT behind it, for tests. */
kad_host_t *nodus_dht_ipc_kad(nodus_dht_ipc_t *ipc);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_DHT_IPC_H */
