/**
 * Nodus — Cluster Membership & Heartbeat Implementation
 *
 * Heartbeat-based cluster management.
 * Nodes send UDP PING every 10s, suspect after 30s, dead after 60s.
 * Leader is lowest alive node_id.
 */

#include "consensus/nodus_cluster.h"
#include "server/nodus_server.h"
#include "protocol/nodus_tier1.h"
#include "crypto/nodus_sign.h"     /* nodus_hash */

#include <stdio.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */

/* ── Internal helpers ────────────────────────────────────────────── */

static nodus_cluster_peer_t *find_peer(nodus_cluster_t *cluster,
                                         const nodus_key_t *node_id) {
    for (int i = 0; i < cluster->peer_count; i++) {
        if (nodus_key_cmp(&cluster->peers[i].node_id, node_id) == 0)
            return &cluster->peers[i];
    }
    return NULL;
}

/**
 * Re-elect leader: lowest node_id among ALIVE nodes.
 */
static void elect_leader(nodus_cluster_t *cluster) {
    nodus_server_t *srv = (nodus_server_t *)cluster->srv;

    /* Self is always a candidate */
    nodus_key_t best = srv->identity.node_id;

    for (int i = 0; i < cluster->peer_count; i++) {
        if (cluster->peers[i].state != NODUS_NODE_ALIVE)
            continue;
        if (nodus_key_cmp(&cluster->peers[i].node_id, &best) < 0)
            best = cluster->peers[i].node_id;
    }

    bool leader_changed = (nodus_key_cmp(&cluster->leader_id, &best) != 0);
    cluster->leader_id = best;
    cluster->is_leader = (nodus_key_cmp(&best, &srv->identity.node_id) == 0);

    if (leader_changed) {
        cluster->view++;
        fprintf(stderr, "CLUSTER: leader changed to %s (view %u, %s)\n",
                cluster->is_leader ? "self" : "peer",
                cluster->view,
                cluster->is_leader ? "I am leader" : "following");
    }
}

/**
 * Log peer state transitions.
 */
static void sync_ring(nodus_cluster_t *cluster, nodus_cluster_peer_t *peer,
                        nodus_node_state_t old_state) {
    (void)cluster;
    if (old_state == NODUS_NODE_ALIVE && peer->state != NODUS_NODE_ALIVE) {
        fprintf(stderr, "CLUSTER: peer %s:%d state changed to %d\n",
                peer->ip, peer->tcp_port, peer->state);
    } else if (old_state != NODUS_NODE_ALIVE && peer->state == NODUS_NODE_ALIVE) {
        fprintf(stderr, "CLUSTER: peer %s:%d now ALIVE\n",
                peer->ip, peer->tcp_port);
    }
}

/**
 * Ping one peer with a fresh random non-zero transaction number and remember
 * it in the peer. If no number can be drawn, nothing is sent and no number
 * stays outstanding.
 */
static void ping_peer(nodus_cluster_t *cluster, nodus_cluster_peer_t *peer) {
    nodus_server_t *srv = (nodus_server_t *)cluster->srv;

    peer->ping_txn = 0;

    /* A zero number means "none", so it is drawn again; four draws of zero in
     * a row have probability 2^-128, so a failure here is a random-source
     * failure and not bad luck. */
    uint32_t txn = 0;
    for (int tries = 0; tries < 4 && txn == 0; tries++) {
        if (nodus_random((uint8_t *)&txn, sizeof(txn)) != 0) {
            fprintf(stderr, "CLUSTER: no random number for the ping to %s:%d, "
                    "not sent\n", peer->ip, peer->udp_port);
            return;
        }
    }
    if (txn == 0) return;

    uint8_t buf[256];
    size_t len = 0;
    if (nodus_t1_ping(txn, &srv->identity.node_id, buf, sizeof(buf), &len) != 0)
        return;

    peer->ping_txn = txn;
    nodus_udp_send(&srv->udp, buf, len, peer->ip, peer->udp_port);
}

/* ── Public API ──────────────────────────────────────────────────── */

void nodus_cluster_init(nodus_cluster_t *cluster, struct nodus_server *srv) {
    memset(cluster, 0, sizeof(*cluster));
    cluster->srv = srv;
    cluster->last_tick = nodus_time_now();

    nodus_server_t *s = (nodus_server_t *)srv;

    /* Self is initial leader */
    cluster->leader_id = s->identity.node_id;
    cluster->is_leader = true;
    cluster->view = 1;
}

void nodus_cluster_seed_placeholder_id(const char *ip, uint16_t udp_port,
                                        nodus_key_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ip) return;

    /* ip[64] from nodus_server_config_t + ":65535" + NUL fits with room
     * to spare. On truncation the hash is taken over the truncated form,
     * which is still deterministic for a given input. */
    char preimage[80];
    int n = snprintf(preimage, sizeof(preimage), "%s:%u",
                     ip, (unsigned)udp_port);
    if (n <= 0) return;
    if ((size_t)n >= sizeof(preimage)) n = (int)sizeof(preimage) - 1;

    nodus_hash((const uint8_t *)preimage, (size_t)n, out);
}

void nodus_cluster_add_peer(nodus_cluster_t *cluster,
                              const nodus_key_t *node_id,
                              const char *ip,
                              uint16_t udp_port, uint16_t tcp_port) {
    if (!cluster || !node_id || !ip) return;
    if (cluster->peer_count >= NODUS_CLUSTER_MAX_PEERS) return;

    /* Check duplicate */
    if (find_peer(cluster, node_id)) return;

    nodus_server_t *srv = (nodus_server_t *)cluster->srv;

    /* Don't add self as peer */
    if (nodus_key_cmp(node_id, &srv->identity.node_id) == 0)
        return;

    nodus_cluster_peer_t *peer = &cluster->peers[cluster->peer_count++];
    peer->node_id = *node_id;
    strncpy(peer->ip, ip, sizeof(peer->ip) - 1);
    peer->ip[sizeof(peer->ip) - 1] = '\0';
    peer->udp_port = udp_port;
    peer->tcp_port = tcp_port;
    peer->last_seen = 0;  /* Not yet seen — will be set to alive on first pong */
    peer->state = NODUS_NODE_SUSPECT;  /* Unknown until first heartbeat */

    /* Re-elect leader */
    elect_leader(cluster);
}

void nodus_cluster_tick(nodus_cluster_t *cluster) {
    uint64_t now = nodus_time_now();

    /* Send heartbeats every NODUS_CLUSTER_HEARTBEAT_SEC, to every peer: a
     * dead one comes back only through the pong to our own ping (a ping it
     * sends us changes nothing here). */
    if (now - cluster->last_tick >= NODUS_CLUSTER_HEARTBEAT_SEC) {
        cluster->last_tick = now;

        for (int i = 0; i < cluster->peer_count; i++)
            ping_peer(cluster, &cluster->peers[i]);
    }

    /* Check peer health */
    bool state_changed = false;
    for (int i = 0; i < cluster->peer_count; i++) {
        nodus_cluster_peer_t *peer = &cluster->peers[i];
        nodus_node_state_t old_state = peer->state;

        if (peer->last_seen == 0) {
            /* Never seen — stay suspect */
            continue;
        }

        uint64_t age = now - peer->last_seen;

        if (age < NODUS_CLUSTER_SUSPECT_SEC) {
            peer->state = NODUS_NODE_ALIVE;
        } else if (age < NODUS_CLUSTER_SUSPECT_SEC * 2) {
            peer->state = NODUS_NODE_SUSPECT;
        } else {
            peer->state = NODUS_NODE_DEAD;
        }

        if (old_state != peer->state) {
            sync_ring(cluster, peer, old_state);
            state_changed = true;
        }
    }

    if (state_changed)
        elect_leader(cluster);
}

bool nodus_cluster_is_peer_addr(const nodus_cluster_t *cluster,
                                const char *ip, uint16_t udp_port) {
    if (!cluster || !ip) return false;
    for (int i = 0; i < cluster->peer_count; i++) {
        if (cluster->peers[i].udp_port == udp_port &&
            strcmp(cluster->peers[i].ip, ip) == 0)
            return true;
    }
    return false;
}

void nodus_cluster_on_pong(nodus_cluster_t *cluster,
                             const nodus_key_t *real_node_id,
                             const char *from_ip, uint16_t from_port,
                             uint32_t txn) {
    if (!cluster || !real_node_id || !from_ip || txn == 0)
        return;

    /* The peer is found by address and port AND the number of our last ping
     * to it; the claimed node_id plays no part in finding it. */
    nodus_cluster_peer_t *peer = NULL;
    for (int i = 0; i < cluster->peer_count; i++) {
        nodus_cluster_peer_t *p = &cluster->peers[i];
        if (p->ping_txn == txn && p->udp_port == from_port &&
            strcmp(p->ip, from_ip) == 0) {
            peer = p;
            break;
        }
    }
    if (!peer) return;

    peer->ping_txn = 0;   /* used once */

    bool id_changed = nodus_key_cmp(&peer->node_id, real_node_id) != 0;
    if (id_changed) {
        /* Replaces a seed's placeholder id (or an id that changed) */
        peer->node_id = *real_node_id;
        fprintf(stderr, "CLUSTER: discovered real node_id for %s:%d\n",
                from_ip, from_port);
    }

    nodus_node_state_t old_state = peer->state;
    peer->last_seen = nodus_time_now();

    if (old_state != NODUS_NODE_ALIVE) {
        peer->state = NODUS_NODE_ALIVE;
        sync_ring(cluster, peer, old_state);
    }
    /* The leader is the lowest id among the alive: a changed id counts too. */
    if (old_state != NODUS_NODE_ALIVE || id_changed)
        elect_leader(cluster);
}

uint64_t nodus_cluster_peer_offline_secs(const nodus_cluster_t *cluster,
                                          const nodus_key_t *node_id) {
    if (!cluster || !node_id) return 0;
    for (int i = 0; i < cluster->peer_count; i++) {
        if (nodus_key_cmp(&cluster->peers[i].node_id, node_id) == 0) {
            if (cluster->peers[i].last_seen == 0) return 0;
            uint64_t now = nodus_time_now();
            if (now > cluster->peers[i].last_seen)
                return now - cluster->peers[i].last_seen;
            return 0;
        }
    }
    return 0;  /* Unknown peer */
}
