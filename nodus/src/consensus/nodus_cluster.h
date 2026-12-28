/**
 * Nodus — Cluster Membership & Heartbeat
 *
 * Heartbeat-based failure detection and leader election:
 * - UDP PING every 10s (to dead peers too), suspect after 30s, dead after 60s
 * - a peer changes only by the PONG to our own ping (address, port and the
 *   ping's random number must match); a received ping changes nothing
 * - Deterministic leader election (lowest alive node_id)
 * - View changes when leader fails
 *
 * @file nodus_cluster.h
 */

#ifndef NODUS_CLUSTER_H
#define NODUS_CLUSTER_H

#include "nodus/nodus_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NODUS_CLUSTER_MAX_PEERS 16

typedef enum {
    NODUS_NODE_ALIVE   = 0,
    NODUS_NODE_SUSPECT = 1,
    NODUS_NODE_DEAD    = 2
} nodus_node_state_t;

typedef struct {
    nodus_key_t         node_id;
    char                ip[64];
    uint16_t            udp_port;
    uint16_t            tcp_port;
    uint64_t            last_seen;     /* Last pong that counted (unix ts) */
    nodus_node_state_t  state;
    /* Transaction number of our last ping to this peer (random, non-zero),
     * 0 = none outstanding. Only a pong from this peer's address and port
     * that echoes it changes the peer; it is used once. */
    uint32_t            ping_txn;
} nodus_cluster_peer_t;

struct nodus_server;

typedef struct {
    struct nodus_server  *srv;
    nodus_cluster_peer_t  peers[NODUS_CLUSTER_MAX_PEERS];
    int                   peer_count;
    nodus_key_t           leader_id;
    bool                  is_leader;
    uint32_t              view;         /* View number (increments on leader change) */
    uint64_t              last_tick;    /* Last heartbeat send time */
} nodus_cluster_t;

/**
 * Initialize cluster membership module.
 */
void nodus_cluster_init(nodus_cluster_t *cluster, struct nodus_server *srv);

/**
 * Add a known peer to the cluster.
 */
void nodus_cluster_add_peer(nodus_cluster_t *cluster,
                              const nodus_key_t *node_id,
                              const char *ip,
                              uint16_t udp_port, uint16_t tcp_port);

/**
 * Placeholder node_id for a CONFIGURED seed, before its real id is known.
 *
 * A seed is registered from operator config, where only its address is
 * known; `nodus_cluster_on_pong` swaps in the real node_id on the first
 * PONG, matching the entry by ip AND udp port. The placeholder must
 * therefore identify an ENDPOINT — `nodus_cluster_add_peer` deduplicates
 * on it, so two seeds that hash alike become one peer.
 *
 * Derived from "ip:udp_port". Deriving it from the IP alone collapsed
 * every co-located seed onto a single entry, so the heartbeat reached
 * one peer only. See nodus/BUGS.md (O15B.1).
 *
 * Process-local: nothing derived here is written to a database, sent on
 * the wire, or used in consensus.
 */
void nodus_cluster_seed_placeholder_id(const char *ip, uint16_t udp_port,
                                        nodus_key_t *out);

/**
 * Called from server run loop every iteration.
 * Sends a ping to EVERY peer, dead ones included (every
 * NODUS_CLUSTER_HEARTBEAT_SEC), each with a fresh random non-zero
 * transaction number kept in the peer's `ping_txn`, then checks peer health.
 * A peer is never pinged without such a number: if none can be drawn, no
 * ping is sent.
 */
void nodus_cluster_tick(nodus_cluster_t *cluster);

/**
 * True if `ip` and `udp_port` are exactly those of a configured peer. This is
 * no proof of the sender: a UDP source address can be forged.
 */
bool nodus_cluster_is_peer_addr(const nodus_cluster_t *cluster,
                                const char *ip, uint16_t udp_port);

/**
 * Called when a PONG is received.
 *
 * The pong counts only if it comes from a peer's configured address and UDP
 * port AND `txn` equals the number of our last ping to that peer (non-zero;
 * pings carry a fresh random one, nodus_cluster_tick). Then the peer's
 * node_id becomes `real_node_id` (this replaces a seed's placeholder), it is
 * marked alive, and the number is consumed: the same pong again changes
 * nothing. Anything else — a wrong or repeated number, another address or
 * port, a zero `txn` — is ignored. The pong is unsigned: the number proves
 * the sender received our ping, not that the id belongs to it.
 */
void nodus_cluster_on_pong(nodus_cluster_t *cluster,
                             const nodus_key_t *real_node_id,
                             const char *from_ip, uint16_t from_port,
                             uint32_t txn);

/**
 * Get seconds since a peer was last seen (by node_id).
 * Returns 0 if peer is unknown or never seen.
 */
uint64_t nodus_cluster_peer_offline_secs(const nodus_cluster_t *cluster,
                                          const nodus_key_t *node_id);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_CLUSTER_H */
