/**
 * Nodus — what core and the DHT half share across their boundary
 *
 * Decision docs/plans/decisions/2026-10-01-nodus-component-split.md items
 * 2-4, 16, 17, 29: core owns the ports (4001 / WebSocket, 4002, UDP 4000),
 * the sessions, the cluster and presence; the DHT half (src/kad/, owned by
 * kad/kad_host.h) keeps the records and the routing table and dials its own
 * 4002 sessions. Core reaches it only through server/nodus_dht_backend.h, it
 * reaches core only through the host view below (nodus_dht_host_t). Neither
 * direction hands over a pointer into the other side's state: a session is an
 * ORIGIN (a slot number and its generation), a peer is (node id, ip, port), a
 * frame is bytes.
 *
 * Governing record of the DHT: docs/plans/approved/2026-12-22-new-dht-
 * kademlia.md (4.12, 9.2).
 *
 * Every function named here runs on its process's single event-loop thread.
 *
 * @file nodus_dht.h
 */

#ifndef NODUS_DHT_H
#define NODUS_DHT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodus/nodus_types.h"
#include "transport/nodus_tcp.h"        /* NODUS_TCP_MAX_CONNS (slots)      */
#include "crypto/nodus_identity.h"
#include "server/nodus_inter_session.h" /* nodus_inter_role_list_t          */
#include "dnac/cmt_p2p_netaddr.h"       /* CMT_P2P_NETADDR_STR_MAX          */

#ifdef __cplusplus
extern "C" {
#endif

/* Session slots: one per connection of the client transport (4001 and
 * WebSocket) and of the inter-node transport (4002). */
#define NODUS_MAX_SESSIONS        NODUS_TCP_MAX_CONNS
#define NODUS_MAX_INTER_SESSIONS  NODUS_TCP_MAX_CONNS

/* ── Origins ─────────────────────────────────────────────────────── */

/** Which transport a request came in on. */
typedef enum {
    NODUS_DHT_ORIGIN_CLIENT = 0,   /**< client port 4001 / WebSocket entry */
    NODUS_DHT_ORIGIN_INTER  = 1    /**< inter-node port 4002 */
} nodus_dht_origin_kind_t;

/**
 * The origin of a request and the destination of its answers: the slot of
 * that connection in its transport (core's session index) and the GENERATION
 * of the session that held the slot.
 *
 * The generation is what tells two occupants of one slot apart. Core gives
 * every session it opens (client accept, 4002 connect / accept) a fresh value
 * from one server-wide counter that only increases (first live value 1; 0 = a
 * cleared slot). Every DHT answer comes later than the request; it carries the
 * origin the request came with, and core writes it only to a session of that
 * same generation, so a client accepted into a reused slot never receives the
 * previous client's answer (decision item 29).
 */
typedef struct {
    nodus_dht_origin_kind_t kind;
    int                     slot;
    uint64_t                gen;
} nodus_dht_origin_t;

/** One contact of the routing table: what core's presence sync dials, with
 *  node_id pinned (decision items 17, 30). */
typedef struct {
    nodus_key_t node_id;
    char        ip[64];
    uint16_t    tcp_port;
} nodus_dht_peer_addr_t;

/** The one kind of peer event consensus/nodus_cluster.c still reports; the DHT
 *  does not use it (see peer_seen in server/nodus_dht_backend.h). */
typedef enum {
    NODUS_DHT_PEER_ALIVE = 3
} nodus_dht_peer_seen_t;

/* ── The host view (DHT → core) ──────────────────────────────────── */

/**
 * What the DHT half needs from outside. Core fills it for the in-process DHT
 * (nodus_server_dht_host), the storage program for its own
 * (dht/nodus_dht_ipc.c). The functions are called from inside the DHT's own
 * functions; they may call back only kad_host_session_closed and
 * kad_host_on_name.
 */
typedef struct {
    /** This node's identity, read only; it must outlive the DHT. */
    const nodus_identity_t *identity;
    void                   *ctx;

    /** Write one frame to the session of `origin`, when it still has that
     *  generation. 0: taken; -1: it could not be. */
    int  (*send_to_origin)(void *ctx, nodus_dht_origin_t origin,
                           const uint8_t *frame, size_t len);

    /** End that session (7.6: a 4002 frame of the DHT that does not decode). */
    void (*close_origin)(void *ctx, nodus_dht_origin_t origin);

    /** Of what was written to a client's session: an upper bound of the bytes
     *  that have not left this node yet (L25). 0 when the session is gone. */
    uint64_t (*unsent)(void *ctx, nodus_dht_origin_t origin);

    /** The chain id 4002 sessions carry, and the height. false: not known (no
     *  chain, no answer yet); then no session is opened. */
    bool (*status)(void *ctx, uint8_t chain_id[32], uint64_t *height);

    /** The chain's role list as last read, or NULL when none was read yet. It
     *  is valid until the next event; a list read later has a larger height. */
    const nodus_inter_role_list_t *(*roles)(void *ctx);

    /** Has this fingerprint a chain name. 0: kad_host_on_name(ask) follows,
     *  possibly before this returns; -1: it cannot be asked now. */
    int  (*ask_name)(void *ctx, const nodus_key_t *fp, uint64_t ask);
} nodus_dht_host_t;

/** What the DHT half opens with. The strings are copied. */
typedef struct {
    /** The node's data directory, where dht.db is (7.7, S1). Empty: a server
     *  without one (tests); the records are then kept in memory only. */
    const char *data_path;
    /** This node's own port for 4002, stated in its requests. */
    uint16_t    peer_port;
    /** The first contacts (4.9): "id@ip:port", id = the first 32 bytes of the
     *  node's fingerprint in hex, port = its CHAIN port, as persistent_peers of
     *  the network file has them. */
    const char (*first)[CMT_P2P_NETADDR_STR_MAX];
    int         first_count;
} nodus_dht_open_t;

#ifdef __cplusplus
}
#endif

#endif /* NODUS_DHT_H */
