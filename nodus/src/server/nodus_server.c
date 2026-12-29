/**
 * Nodus — Server Core Implementation
 *
 * Dual-transport event loop: UDP (cluster heartbeat) + TCP (data + clients).
 * Handles: auth, sessions, PING, presence, circuits, the 4002 handshake,
 * cluster heartbeat, status — and routes the DHT's frames (dput and dget of
 * clients, the 4002 frames of other nodes) to the DHT through
 * server/nodus_dht_backend.h (the DHT is src/kad/).
 */

#include "server/nodus_server.h"
#include "server/nodus_chain_backend.h"     /* the witness, behind one door */
#include "witness/nodus_witness_ipc.h"      /* NODUS_WITNESS_IPC_SOCK_NAME (S3) */
#include "dht/nodus_dht_ipc.h"              /* NODUS_DHT_IPC_SOCK_NAME (S5b) */
#include "kad/kad_client_wire.h"            /* the methods dput and dget */
#include "kad/kad_wire.h"                   /* whose a 4002 frame is */
#include "channel/nodus_channel_server.h"
#include "channel/nodus_channel_replication.h"
#include "channel/nodus_channel_ring.h"
#include "consensus/nodus_cluster.h"
#include "protocol/nodus_tier1.h"
#include "protocol/nodus_tier2.h"
#include "protocol/nodus_wire.h"
#include "protocol/nodus_cbor.h"
#include "crypto/nodus_sign.h"
#include "crypto/nodus_channel_crypto.h"
#include "crypto/enc/qgp_kyber.h"
#include "crypto/enc/qgp_mlkem.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"
#include "client/nodus_node_status.h"   /* the startup clock-sync warning */

#define LOG_TAG "NODUS_SRV"

extern void qgp_secure_memzero(void *ptr, size_t len);

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <dirent.h>
#include <sys/socket.h>
#include <errno.h>

#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */

/* Response buffer (shared, single-threaded).
 * Must accommodate max value (1MB data) + Dilithium5 pk(2592) + sig(4627) + CBOR.
 * Previous 64KB was too small — values >55KB data caused silent GET failures. */
#define RESP_BUF_SIZE (NODUS_MAX_VALUE_SIZE + 65536)
static uint8_t resp_buf[RESP_BUF_SIZE];

/* Channel post signature verification is now in nodus_channel_primary.c */

/* The channel server took its store, its hash ring and its signed DHT values
 * from the old DHT, which is removed. It is compiled out (nodus/CMakeLists.txt
 * NODUS_CHANNELS_DISABLED), and its parts below still name them; before it runs
 * again it needs those of its own. */
#ifndef NODUS_CHANNELS_DISABLED
#error "the channel server has no store and no hash ring: give it its own first"
#endif

/* ── Session management ──────────────────────────────────────────── */

static nodus_session_t *session_for_conn(nodus_server_t *srv,
                                          nodus_tcp_conn_t *conn) {
    if (!conn || conn->slot < 0 || conn->slot >= NODUS_MAX_SESSIONS)
        return NULL;
    return &srv->sessions[conn->slot];
}

static nodus_inter_session_t *inter_session_for_conn(nodus_server_t *srv,
                                                      nodus_tcp_conn_t *conn) {
    if (!conn || conn->slot < 0 || conn->slot >= NODUS_MAX_INTER_SESSIONS)
        return NULL;
    return &srv->inter_sessions[conn->slot];
}

/* The DHT origin of a 4002 session: its connection's slot (the index
 * inter_session_for_conn uses); -1 without a connection. */
static int inter_origin_slot(const nodus_inter_session_t *sess) {
    return sess->conn ? sess->conn->slot : -1;
}

static void inter_session_clear(nodus_inter_session_t *sess,
                                 int slot, const char *caller) {
    QGP_LOG_DEBUG(LOG_TAG,"inter session clear slot=%d caller=%s",slot,caller);
    memset(sess, 0, sizeof(*sess));
}

static void session_clear(nodus_session_t *sess) {
    memset(sess, 0, sizeof(*sess));   /* also resets the chain budget */
    nodus_circuit_table_init(&sess->circuits);
}

/* ── Chain-method budget (nodus_server.h) ────────────────────────── */

uint32_t nodus_chain_spend_units(size_t len) {
    uint64_t units = ((uint64_t)len + NODUS_CHAIN_RATE_UNIT_BYTES - 1) /
                     NODUS_CHAIN_RATE_UNIT_BYTES;
    if (units == 0) units = 1;
    if (units > UINT32_MAX) units = UINT32_MAX;
    return (uint32_t)units;
}

uint32_t nodus_chain_request_units(const char *method, size_t len) {
    if (!method) return 1;
    if (strcmp(method, "dnac_spend") == 0) return nodus_chain_spend_units(len);
    if (strcmp(method, "dnac_light_block") == 0)
        return NODUS_CHAIN_RATE_LIGHT_BLOCK_UNITS;
    return 1;
}

bool nodus_session_chain_charge(nodus_session_t *sess, uint32_t units,
                                uint64_t now_ms) {
    if (now_ms - sess->chain_window_start_ms >= NODUS_CHAIN_RATE_WINDOW_MS) {
        sess->chain_window_start_ms = now_ms;
        sess->chain_units_used = 0;
    }
    if (units > NODUS_CHAIN_RATE_BUDGET - sess->chain_units_used)
        return false;
    sess->chain_units_used += units;
    return true;
}

/* Find the session a circuit to identity `fp` lands on (local circuit
 * bridge, inbound ri_open). An identity may hold up to
 * NODUS_MAX_SESSIONS_PER_IDENTITY sessions here; a circuit is one
 * point-to-point bridge (one bridge_peer_sess, one circuit-table entry), so
 * it cannot go to all of them. It goes to the identity's most recently
 * authenticated session — the device that connected last — never to
 * whichever slot happens to come first in the array. */
static nodus_session_t *find_session_by_fp(nodus_server_t *srv, const nodus_key_t *fp) {
    return nodus_sessions_newest_fp(srv->sessions, NODUS_MAX_SESSIONS, fp);
}

/* Find a cluster peer by IP-hash peer_idx (inverse of p_sync peer_idx formula).
 * peer_idx is computed as: h=5381; for each char c in ip: h=h*33+c; pi=(h%254)+1
 * Returns NULL if no ALIVE peer matches. */
static nodus_cluster_peer_t *find_cluster_peer_by_idx(nodus_server_t *srv, uint8_t peer_idx) {
    for (int i = 0; i < srv->cluster.peer_count; i++) {
        nodus_cluster_peer_t *p = &srv->cluster.peers[i];
        if (p->state != NODUS_NODE_ALIVE) continue;
        uint32_t h = 5381;
        for (const char *c = p->ip; *c; c++) h = h * 33 + (uint8_t)*c;
        uint8_t pi = (uint8_t)(h % 254 + 1);
        if (pi == peer_idx) return p;
    }
    return NULL;
}

/* Tear down all circuits owned by this session: notify bridge peers,
 * free peer-side entries. Called before session_clear on disconnect. */
static void session_teardown_circuits(nodus_server_t *srv, nodus_session_t *sess) {
    for (int i = 0; i < NODUS_MAX_CIRCUITS_PER_SESSION; i++) {
        nodus_circuit_t *c = &sess->circuits.entries[i];
        if (!c->in_use) continue;
        if (c->is_local_bridge && c->bridge_peer_sess) {
            nodus_session_t *peer = (nodus_session_t *)c->bridge_peer_sess;
            uint64_t peer_cid = c->bridge_peer_cid;
            /* Send circ_close to peer */
            if (peer->conn) {
                uint8_t buf[256];
                size_t blen = 0;
                if (nodus_t2_circ_close(0, peer->token, peer_cid,
                                         buf, sizeof(buf), &blen) == 0) {
                    nodus_tcp_send(peer->conn, buf, blen);
                }
            }
            /* Free peer's entry (clears back-pointer on peer side) */
            nodus_circuit_free(&peer->circuits, peer_cid);
        } else if (c->inter) {
            /* Cross-nodus — notify peer nodus and free global inter entry */
            if (c->inter->peer_conn) {
                uint8_t buf[256]; size_t blen = 0;
                if (nodus_t2_ri_close(0, c->inter->peer_cid,
                                       buf, sizeof(buf), &blen) == 0) {
                    nodus_tcp_send(c->inter->peer_conn, buf, blen);
                }
            }
            nodus_inter_circuit_free(&srv->inter_circuits, c->inter->our_cid);
        }
    }
}

/* Rev 2 item 8: the client circuit attached to an inter-circuit is found by
 * POINTER identity (c->inter == ic), never by cid — a client-chosen cid may
 * equal a server-generated one in the same table, and a by-cid lookup or
 * free then hits the other circuit. */
static nodus_circuit_t *circuit_for_inter(nodus_circuit_table_t *t,
                                          const nodus_inter_circuit_t *ic) {
    for (int i = 0; i < NODUS_MAX_CIRCUITS_PER_SESSION; i++) {
        if (t->entries[i].in_use && t->entries[i].inter == ic)
            return &t->entries[i];
    }
    return NULL;
}

/* Free exactly this table entry (the by-pointer twin of nodus_circuit_free,
 * which frees the first entry with a matching cid). */
static void circuit_free_entry(nodus_circuit_table_t *t, nodus_circuit_t *c) {
    if (!c || !c->in_use) return;
    memset(c, 0, sizeof(*c));
    t->count--;
}

/* F1 (DHT Package A): release one inter-circuit entry together with the
 * local client circuit attached to it. The client is told first —
 * circ_open_err(open_err_code) while its circ_open is still pending, else
 * circ_close — then its circuit is freed (which drops c->inter), and only
 * then the global entry. Freeing the global entry alone left c->inter
 * pointing at a slot the next circuit reuses. */
static void inter_circuit_release(nodus_server_t *srv, nodus_inter_circuit_t *ic,
                                  int open_err_code) {
    nodus_session_t *client = (nodus_session_t *)ic->local_sess;
    if (client) {
        nodus_circuit_t *c = circuit_for_inter(&client->circuits, ic);
        if (c) {
            if (client->conn) {
                uint8_t buf[256];
                size_t blen = 0;
                int rc = (ic->is_originator && ic->pending_open)
                    ? nodus_t2_circ_open_err(ic->client_txn_id, ic->local_cid,
                                             open_err_code, buf, sizeof(buf), &blen)
                    : nodus_t2_circ_close(0, client->token, ic->local_cid,
                                          buf, sizeof(buf), &blen);
                if (rc == 0) nodus_tcp_send(client->conn, buf, blen);
            }
            circuit_free_entry(&client->circuits, c);
        }
    }
    nodus_inter_circuit_free(&srv->inter_circuits, ic->our_cid);
}

void nodus_server_inter_conn_closed(nodus_server_t *srv,
                                    const nodus_tcp_conn_t *conn) {
    if (!srv || !conn) return;
    int closed = 0;
    for (int i = 0; i < NODUS_INTER_CIRCUITS_MAX; i++) {
        nodus_inter_circuit_t *ic = &srv->inter_circuits.entries[i];
        /* Pointer compare only — the conn is about to be freed. */
        if (!ic->in_use || ic->peer_conn != conn) continue;
        inter_circuit_release(srv, ic, NODUS_ERR_CIRCUIT_CLOSED);
        closed++;
    }
    if (closed > 0)
        fprintf(stderr, "INTER_CIRCUIT: closed %d circuit(s) on 4002 disconnect "
                "of %s:%u\n", closed, conn->ip, (unsigned)conn->port);
}

int nodus_server_inter_sweep_orphans(nodus_server_t *srv, uint64_t now_ms,
                                     uint64_t max_age_ms) {
    if (!srv) return 0;
    int freed = 0;
    for (int i = 0; i < NODUS_INTER_CIRCUITS_MAX; i++) {
        nodus_inter_circuit_t *ic = &srv->inter_circuits.entries[i];
        if (!ic->in_use || !ic->pending_open || ic->created_at_ms == 0) continue;
        if (now_ms - ic->created_at_ms < max_age_ms) continue;
        inter_circuit_release(srv, ic, NODUS_ERR_TIMEOUT);
        freed++;
    }
    /* Same predicate as the table's own sweep: after the loop above it
     * finds nothing; kept so the generic sweep remains the backstop. */
    freed += nodus_inter_circuit_sweep_orphans(&srv->inter_circuits, now_ms, max_age_ms);
    return freed;
}

/* ── Phase 1: Send diagnostics dump ──────────────────────────────── */
/* Periodic per-peer counter dump so we can correlate buf_ensure failures
 * with throughput and identify slow peers. No behavior change — pure
 * visibility for Phase 1 of the send-path diagnosis. */
static void dht_send_stats_dump(nodus_server_t *srv) {
    uint64_t now = nodus_time_now();
    if (now - srv->last_stats_dump < NODUS_STATS_DUMP_SEC) return;
    srv->last_stats_dump = now;

    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
        nodus_tcp_conn_t *c = srv->inter_tcp.pool[i];
        if (!c || c->state != NODUS_CONN_CONNECTED) continue;
        if (c->send_ok_count == 0 && c->send_full_count == 0 &&
            c->pending_enqueued_count == 0 && c->decrypt_skip_count == 0) continue;

        /* The session gate includes authentication and role admission. */
        const char *crypto_state = nodus_inter_session_is_open(c) ? "open" : "pending";

        fprintf(stderr,
                "SEND_STATS: peer=%s:%u slot=%d crypto=%s ok=%llu full=%llu "
                "bytes=%llu wlen=%zu wcap=%zu "
                "pending_now=%zu pending_bytes=%zu enq=%llu drain=%llu hint=%llu "
                "decrypt_skip=%llu\n",
                c->ip, (unsigned)c->port, c->slot, crypto_state,
                (unsigned long long)c->send_ok_count,
                (unsigned long long)c->send_full_count,
                (unsigned long long)c->send_bytes_total,
                c->wlen, c->wcap,
                c->pending_count, c->pending_bytes,
                (unsigned long long)c->pending_enqueued_count,
                (unsigned long long)c->pending_drained_count,
                (unsigned long long)c->pending_hint_fallback_count,
                (unsigned long long)c->decrypt_skip_count);
    }
}

/* ── Outbound 4002 dial (find-or-dial, identity pinned) ────────────── */

nodus_tcp_conn_t *nodus_server_inter_find(nodus_server_t *srv, const char *ip,
                                          uint16_t port,
                                          const nodus_key_t *expected_node_id) {
    if (!srv) return NULL;
    /* The shared rule (server/nodus_inter_dial.c, split S5b). */
    return nodus_inter_pool_find(&srv->inter_tcp, ip, port, expected_node_id);
}

nodus_tcp_conn_t *nodus_server_inter_dial(nodus_server_t *srv, const char *ip,
                                          uint16_t port,
                                          const nodus_key_t *expected_node_id) {
    if (!srv) return NULL;
    /* on_inter_connect handles auth_required + hello */
    return nodus_inter_pool_dial(&srv->inter_tcp, ip, port, expected_node_id);
}

/* ── Circuit handlers (VPN mesh Faz 1) ────────────────────────────── */

static void handle_t2_circ_open(nodus_server_t *srv, nodus_session_t *sess,
                                 nodus_tier2_msg_t *msg) {
    uint8_t resp[256];
    size_t rlen = 0;

    /* Rev 2 item 8: the client chooses the cid of the circuits it opens,
     * this server generates the cid of the circuits opened TO it (inbound,
     * nodus_circuit_alloc → next_cid_gen) — both live in sess->circuits.
     * Policy: BUMP the generator past a client cid, do not refuse it. The
     * client SDK counts from 1 per process and does not reset on reconnect
     * (nodus_client.c next_client_cid) while a new session's generator
     * restarts at 1, so an honest client's cid is routinely >= the
     * generator; refusing it would break every circuit after a reconnect.
     * After the bump no generated cid can equal a live client cid (the
     * generator only grows past it), and a client cid below the generator
     * that is in use is refused just below. cid 0 (reserved) and cids
     * >= 2^63 (a generator bumped there could wrap) are refused — no
     * honest counter reaches them. */
    if (msg->circ_cid == 0 || msg->circ_cid >= (UINT64_C(1) << 63)) {
        nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_PROTOCOL_ERROR,
                                resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }

    /* Reject if originator would collide with existing cid in this session */
    if (nodus_circuit_lookup(&sess->circuits, msg->circ_cid) != NULL) {
        nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_CIRCUIT_LIMIT,
                                resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }
    if (msg->circ_cid >= sess->circuits.next_cid_gen)
        sess->circuits.next_cid_gen = msg->circ_cid + 1;

    /* Check circuit capacity on originator side */
    if (nodus_circuit_count(&sess->circuits) >= NODUS_MAX_CIRCUITS_PER_SESSION) {
        nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_CIRCUIT_LIMIT,
                                resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }

    /* Presence lookup */
    uint8_t peer_idx = 0;
    bool online = nodus_presence_is_online(srv, &msg->circ_peer_fp, &peer_idx);
    if (!online) {
        nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_PEER_OFFLINE,
                                resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }

    if (peer_idx != 0) {
        /* Cross-nodus — find peer nodus by peer_idx (IP-hash reverse lookup) */
        nodus_cluster_peer_t *peer_node = find_cluster_peer_by_idx(srv, peer_idx);
        if (!peer_node) {
            nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_PEER_OFFLINE,
                                    resp, sizeof(resp), &rlen);
            nodus_tcp_send(sess->conn, resp, rlen);
            return;
        }

        /* Check inter-circuit capacity */
        if (nodus_inter_circuit_count(&srv->inter_circuits) >= NODUS_INTER_CIRCUITS_MAX) {
            nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_CIRCUIT_LIMIT,
                                    resp, sizeof(resp), &rlen);
            nodus_tcp_send(sess->conn, resp, rlen);
            return;
        }

        /* Allocate circuit on originator's session; overwrite with client-provided cid */
        nodus_circuit_t *c = nodus_circuit_alloc(&sess->circuits);
        if (!c) {
            nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_CIRCUIT_LIMIT,
                                    resp, sizeof(resp), &rlen);
            nodus_tcp_send(sess->conn, resp, rlen);
            return;
        }
        c->local_cid = msg->circ_cid;

        /* Allocate global inter-circuit entry */
        nodus_inter_circuit_t *ic = nodus_inter_circuit_alloc(&srv->inter_circuits);
        if (!ic) {
            nodus_circuit_free(&sess->circuits, c->local_cid);
            nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_CIRCUIT_LIMIT,
                                    resp, sizeof(resp), &rlen);
            nodus_tcp_send(sess->conn, resp, rlen);
            return;
        }

        /* Open or reuse inter-node TCP 4002 connection to peer nodus, the
         * cluster member's node_id pinned (decision item 30). The member is
         * ALIVE (find_cluster_peer_by_idx); its node_id is trusted
         * discovery, the same class as the republish pin: it comes from an
         * unsigned UDP pong (nodus_cluster_on_pong writes it), not from a
         * signature. That pong is accepted only from the member's own
         * address and port and only if it echoes the number of our last
         * ping to it, so an off-path sender that cannot read our pings
         * cannot set it. The pin binds the channel to that id; it does not
         * prove the id belongs to the member. */
        nodus_tcp_conn_t *pconn = nodus_server_inter_dial(
            srv, peer_node->ip, peer_node->tcp_port, &peer_node->node_id);
        if (!pconn) {
            nodus_inter_circuit_free(&srv->inter_circuits, ic->our_cid);
            nodus_circuit_free(&sess->circuits, c->local_cid);
            nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_INTERNAL_ERROR,
                                    resp, sizeof(resp), &rlen);
            nodus_tcp_send(sess->conn, resp, rlen);
            return;
        }

        /* Link inter entry <-> local session circuit */
        ic->peer_conn = pconn;
        ic->local_sess = (struct nodus_session *)sess;
        ic->local_cid = c->local_cid;
        ic->is_originator = true;
        ic->pending_open = true;
        ic->client_txn_id = msg->txn_id;
        ic->created_at_ms = nodus_time_now_ms();
        c->is_local_bridge = false;
        c->inter = ic;

        /* Send ri_open to peer nodus (pass e2e_ct opaquely for onion layer) */
        uint8_t obuf[2048]; size_t olen = 0;
        int ri_rc;
        if (msg->has_e2e_ct) {
            /* Faz 1 KEM migration: propagate the originator's e2e_alg
             * opaquely — this server never decapsulates "ect", only relays
             * it and the algorithm tag it was encapsulated under. */
            ri_rc = nodus_t2_ri_open_e2e(msg->txn_id, ic->our_cid, &sess->client_fp,
                                          &msg->circ_peer_fp, msg->e2e_ct, msg->e2e_alg,
                                          obuf, sizeof(obuf), &olen);
        } else {
            ri_rc = nodus_t2_ri_open(msg->txn_id, ic->our_cid, &sess->client_fp,
                                      &msg->circ_peer_fp, obuf, sizeof(obuf), &olen);
        }
        if (ri_rc != 0) {
            nodus_inter_circuit_free(&srv->inter_circuits, ic->our_cid);
            nodus_circuit_free(&sess->circuits, c->local_cid);
            nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_INTERNAL_ERROR,
                                    resp, sizeof(resp), &rlen);
            nodus_tcp_send(sess->conn, resp, rlen);
            return;
        }
        nodus_tcp_send(pconn, obuf, olen);
        /* Do NOT reply to client yet — wait for ri_open_ok/err */
        return;
    }

    /* Local bridge case — find peer session */
    nodus_session_t *peer_sess = find_session_by_fp(srv, &msg->circ_peer_fp);
    if (!peer_sess) {
        nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_PEER_OFFLINE,
                                resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }
    if (nodus_circuit_count(&peer_sess->circuits) >= NODUS_MAX_CIRCUITS_PER_SESSION) {
        nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_CIRCUIT_LIMIT,
                                resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }

    nodus_circuit_t *c_src = nodus_circuit_alloc(&sess->circuits);
    nodus_circuit_t *c_dst = nodus_circuit_alloc(&peer_sess->circuits);
    if (!c_src || !c_dst) {
        if (c_src) nodus_circuit_free(&sess->circuits, c_src->local_cid);
        if (c_dst) nodus_circuit_free(&peer_sess->circuits, c_dst->local_cid);
        nodus_t2_circ_open_err(msg->txn_id, msg->circ_cid, NODUS_ERR_INTERNAL_ERROR,
                                resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }

    /* Originator side: override auto-generated cid with client-provided cid
     * so future circ_data(C1) from originator is looked up by C1. */
    c_src->local_cid = msg->circ_cid;

    /* Link both sides */
    c_src->is_local_bridge = true;
    c_src->bridge_peer_sess = (struct nodus_session *)peer_sess;
    c_src->bridge_peer_cid = c_dst->local_cid;

    c_dst->is_local_bridge = true;
    c_dst->bridge_peer_sess = (struct nodus_session *)sess;
    c_dst->bridge_peer_cid = c_src->local_cid;

    /* Reply to originator: echo their cid */
    nodus_t2_circ_open_ok(msg->txn_id, msg->circ_cid, resp, sizeof(resp), &rlen);
    nodus_tcp_send(sess->conn, resp, rlen);

    /* Push circ_inbound to target with server-assigned cid for target's side.
     * Pass e2e_ct opaquely (onion layer — server cannot decrypt). */
    uint8_t ibuf[2048];
    size_t ilen = 0;
    if (msg->has_e2e_ct) {
        /* Faz 1 KEM migration: propagate e2e_alg opaquely, see the
         * ri_open_e2e comment above. */
        nodus_t2_circ_inbound_e2e(0, c_dst->local_cid, &sess->client_fp,
                                   msg->e2e_ct, msg->e2e_alg, ibuf, sizeof(ibuf), &ilen);
    } else {
        nodus_t2_circ_inbound(0, c_dst->local_cid, &sess->client_fp,
                               ibuf, sizeof(ibuf), &ilen);
    }
    nodus_tcp_send(peer_sess->conn, ibuf, ilen);
}

static void handle_t2_circ_data(nodus_server_t *srv, nodus_session_t *sess,
                                 nodus_tier2_msg_t *msg) {
    (void)srv;
    nodus_circuit_t *c = nodus_circuit_lookup(&sess->circuits, msg->circ_cid);
    if (!c) {
        /* Unknown cid — silently drop */
        return;
    }
    if (c->is_local_bridge && c->bridge_peer_sess) {
        nodus_session_t *peer = (nodus_session_t *)c->bridge_peer_sess;
        if (!peer->conn) return;
        size_t cap = msg->circ_data_len + 256;
        uint8_t *buf = malloc(cap);
        if (!buf) return;
        size_t blen = 0;
        if (nodus_t2_circ_data(0, peer->token, c->bridge_peer_cid,
                                msg->circ_data, msg->circ_data_len,
                                buf, cap, &blen) == 0) {
            nodus_tcp_send(peer->conn, buf, blen);
        }
        free(buf);
    } else if (c->inter && c->inter->peer_conn) {
        /* Cross-nodus — forward to peer nodus via ri_data */
        size_t cap = msg->circ_data_len + 256;
        uint8_t *buf = malloc(cap);
        if (!buf) return;
        size_t blen = 0;
        if (nodus_t2_ri_data(0, c->inter->peer_cid,
                              msg->circ_data, msg->circ_data_len,
                              buf, cap, &blen) == 0) {
            nodus_tcp_send(c->inter->peer_conn, buf, blen);
        }
        free(buf);
    }
}

static void handle_t2_circ_close(nodus_server_t *srv, nodus_session_t *sess,
                                  nodus_tier2_msg_t *msg) {
    nodus_circuit_t *c = nodus_circuit_lookup(&sess->circuits, msg->circ_cid);
    if (!c) return;
    if (c->is_local_bridge && c->bridge_peer_sess) {
        nodus_session_t *peer = (nodus_session_t *)c->bridge_peer_sess;
        uint64_t peer_cid = c->bridge_peer_cid;
        if (peer->conn) {
            uint8_t buf[256];
            size_t blen = 0;
            if (nodus_t2_circ_close(0, peer->token, peer_cid,
                                     buf, sizeof(buf), &blen) == 0) {
                nodus_tcp_send(peer->conn, buf, blen);
            }
        }
        nodus_circuit_free(&peer->circuits, peer_cid);
    } else if (c->inter) {
        /* Cross-nodus — propagate ri_close to peer nodus, free inter entry */
        if (c->inter->peer_conn) {
            uint8_t buf[256]; size_t blen = 0;
            if (nodus_t2_ri_close(0, c->inter->peer_cid,
                                   buf, sizeof(buf), &blen) == 0) {
                nodus_tcp_send(c->inter->peer_conn, buf, blen);
            }
        }
        nodus_inter_circuit_free(&srv->inter_circuits, c->inter->our_cid);
    }
    circuit_free_entry(&sess->circuits, c);   /* the entry looked up above */
}

/* ── Inter-node ri_* handlers (VPN mesh Faz 1) ────────────────────── */

static void handle_inter_ri_open(nodus_server_t *srv, nodus_inter_session_t *sess,
                                  nodus_tier2_msg_t *msg) {
    uint8_t resp[256]; size_t rlen = 0;

    /* Validate dst is locally connected */
    uint8_t peer_idx = 0;
    bool online = nodus_presence_is_online(srv, &msg->ri_dst_fp, &peer_idx);
    if (!online || peer_idx != 0) {
        nodus_t2_ri_open_err(msg->txn_id, msg->ri_ups_cid, NODUS_ERR_PEER_OFFLINE,
                              resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }

    nodus_session_t *target = find_session_by_fp(srv, &msg->ri_dst_fp);
    if (!target) {
        nodus_t2_ri_open_err(msg->txn_id, msg->ri_ups_cid, NODUS_ERR_PEER_OFFLINE,
                              resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }
    if (nodus_circuit_count(&target->circuits) >= NODUS_MAX_CIRCUITS_PER_SESSION) {
        nodus_t2_ri_open_err(msg->txn_id, msg->ri_ups_cid, NODUS_ERR_CIRCUIT_LIMIT,
                              resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }

    /* Allocate global inter-circuit entry */
    nodus_inter_circuit_t *ic = nodus_inter_circuit_alloc(&srv->inter_circuits);
    if (!ic) {
        nodus_t2_ri_open_err(msg->txn_id, msg->ri_ups_cid, NODUS_ERR_INTERNAL_ERROR,
                              resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }
    /* Allocate circuit on target user's session */
    nodus_circuit_t *c = nodus_circuit_alloc(&target->circuits);
    if (!c) {
        nodus_inter_circuit_free(&srv->inter_circuits, ic->our_cid);
        nodus_t2_ri_open_err(msg->txn_id, msg->ri_ups_cid, NODUS_ERR_CIRCUIT_LIMIT,
                              resp, sizeof(resp), &rlen);
        nodus_tcp_send(sess->conn, resp, rlen);
        return;
    }

    /* Link inter entry */
    ic->peer_cid = msg->ri_ups_cid;
    ic->peer_conn = sess->conn;
    ic->local_sess = (struct nodus_session *)target;
    ic->local_cid = c->local_cid;
    ic->is_originator = false;

    /* Link target's session circuit to inter entry */
    c->is_local_bridge = false;
    c->inter = ic;

    /* Reply ri_open_ok */
    nodus_t2_ri_open_ok(msg->txn_id, msg->ri_ups_cid, ic->our_cid,
                         resp, sizeof(resp), &rlen);
    nodus_tcp_send(sess->conn, resp, rlen);

    /* Push circ_inbound to target user (pass e2e_ct opaquely for onion layer) */
    uint8_t ibuf[2048]; size_t ilen = 0;
    if (msg->has_e2e_ct) {
        /* Faz 1 KEM migration: propagate e2e_alg, see the ri_open_e2e
         * comment in handle_t2_circ_open() above. */
        nodus_t2_circ_inbound_e2e(0, c->local_cid, &msg->ri_src_fp,
                                   msg->e2e_ct, msg->e2e_alg, ibuf, sizeof(ibuf), &ilen);
    } else {
        nodus_t2_circ_inbound(0, c->local_cid, &msg->ri_src_fp, ibuf, sizeof(ibuf), &ilen);
    }
    nodus_tcp_send(target->conn, ibuf, ilen);
}

/* F1b: a ri_* frame may only address a circuit routed over the conn it
 * arrived on. Circuit ids are sequential, so without this any peer on
 * 4002 could open/feed/close another link's circuit by guessing its id. */
static nodus_inter_circuit_t *inter_circuit_for_peer(nodus_server_t *srv,
                                                     nodus_inter_session_t *sess,
                                                     uint64_t our_cid) {
    nodus_inter_circuit_t *ic = nodus_inter_circuit_lookup(&srv->inter_circuits, our_cid);
    if (!ic || !sess || !sess->conn || ic->peer_conn != sess->conn) return NULL;
    return ic;
}

static void handle_inter_ri_open_ok(nodus_server_t *srv, nodus_inter_session_t *sess,
                                     nodus_tier2_msg_t *msg) {
    nodus_inter_circuit_t *ic = inter_circuit_for_peer(srv, sess, msg->ri_ups_cid);
    if (!ic || !ic->is_originator || !ic->pending_open || !ic->local_sess) return;
    ic->peer_cid = msg->ri_dns_cid;
    ic->pending_open = false;

    nodus_session_t *client = (nodus_session_t *)ic->local_sess;
    if (!client->conn) return;
    uint8_t buf[256]; size_t blen = 0;
    if (nodus_t2_circ_open_ok(ic->client_txn_id, ic->local_cid,
                                buf, sizeof(buf), &blen) == 0) {
        nodus_tcp_send(client->conn, buf, blen);
    }
}

static void handle_inter_ri_open_err(nodus_server_t *srv, nodus_inter_session_t *sess,
                                      nodus_tier2_msg_t *msg) {
    nodus_inter_circuit_t *ic = inter_circuit_for_peer(srv, sess, msg->ri_ups_cid);
    if (!ic || !ic->is_originator || !ic->local_sess) return;

    /* Item 8: tell the client (circ_open_err with the peer's code while the
     * open is pending, else circ_close), free ITS circuit by pointer, then
     * the inter entry. */
    inter_circuit_release(srv, ic, msg->ri_err_code);
}

static void handle_inter_ri_data(nodus_server_t *srv, nodus_inter_session_t *sess,
                                  nodus_tier2_msg_t *msg) {
    nodus_inter_circuit_t *ic = inter_circuit_for_peer(srv, sess, msg->ri_cid);
    if (!ic || !ic->local_sess) return;  /* Drop silently */

    nodus_session_t *target = (nodus_session_t *)ic->local_sess;
    if (!target->conn) return;
    /* Forward payload to local user via circ_data push */
    size_t cap = msg->ri_data_len + 256;
    uint8_t *buf = malloc(cap);
    if (!buf) return;
    size_t blen = 0;
    if (nodus_t2_circ_data(0, target->token, ic->local_cid,
                            msg->ri_data, msg->ri_data_len,
                            buf, cap, &blen) == 0) {
        nodus_tcp_send(target->conn, buf, blen);
    }
    free(buf);
}

static void handle_inter_ri_close(nodus_server_t *srv, nodus_inter_session_t *sess,
                                   nodus_tier2_msg_t *msg) {
    nodus_inter_circuit_t *ic = inter_circuit_for_peer(srv, sess, msg->ri_cid);
    if (!ic) return;

    /* Item 8: propagate the close to the local user (circ_open_err while an
     * originated open is still pending, else circ_close), free its circuit
     * by pointer identity, then the inter entry. */
    inter_circuit_release(srv, ic, NODUS_ERR_CIRCUIT_CLOSED);
}

static void handle_t2_ping(nodus_server_t *srv, nodus_session_t *sess,
                            nodus_tier2_msg_t *msg) {
    (void)srv;
    size_t len = 0;
    nodus_t2_pong(msg->txn_id, resp_buf, sizeof(resp_buf), &len);
    nodus_tcp_send(sess->conn, resp_buf, len);
}

/* Cluster-status query handler (Phase 0 / Task 0.2).
 * Reports this nodus-server's own block_height, state_root, chain_id,
 * peer count, uptime and wall clock. All fields are public and
 * authenticated only by the existing tier2 session token. */
static void handle_t2_status(nodus_server_t *srv, nodus_session_t *sess,
                              nodus_tier2_msg_t *msg) {
    nodus_t2_status_info_t info;
    memset(&info, 0, sizeof(info));

    /* block_height / state_root / chain_id of the open chain
     * (nodus_chain_backend_inproc.c inproc_status); zero without one. */
    if (srv->chain)
        srv->chain->ops->status(srv->chain, &info);

    /* Inter-node TCP peer connection count = "cluster peers we currently
     * have a TCP socket open to". */
    int connected = 0;
    for (int i = 0; i < srv->cluster.peer_count; i++) {
        if (srv->cluster.peers[i].state == NODUS_NODE_ALIVE) connected++;
    }
    info.peer_count = (uint32_t)connected;

    uint64_t now = (uint64_t)time(NULL);
    info.uptime_sec = srv->start_time ? (now - srv->start_time) : 0;
    info.wall_clock = now;

    /* disk_free_pct via statvfs on the configured data path. 255 means
     * unknown (no data path or statvfs error). Phase 0 / Task 0.12. */
    info.disk_free_pct = 255;
    if (srv->config.data_path[0]) {
        struct statvfs sv;
        if (statvfs(srv->config.data_path, &sv) == 0 && sv.f_blocks > 0) {
            uint64_t avail = (uint64_t)sv.f_bavail * sv.f_frsize;
            uint64_t total = (uint64_t)sv.f_blocks * sv.f_frsize;
            if (total > 0) {
                info.disk_free_pct = (uint8_t)((avail * 100) / total);
            }
        }
    }

    size_t len = 0;
    nodus_t2_status_result(msg->txn_id, &info,
                            resp_buf, sizeof(resp_buf), &len);
    nodus_tcp_send(sess->conn, resp_buf, len);
}

static void handle_t2_servers(nodus_server_t *srv, nodus_session_t *sess,
                                nodus_tier2_msg_t *msg) {
    /* Build server info list: self + alive cluster peers */
    nodus_t2_server_info_t infos[NODUS_CLUSTER_MAX_PEERS + 1];
    int count = 0;

    /* Self first — use external_ip if configured, otherwise bind_ip.
     * Skip self if resolved IP is 0.0.0.0 (not routable). */
    const char *self_ip = srv->config.external_ip[0] ? srv->config.external_ip
                        : srv->config.bind_ip[0]     ? srv->config.bind_ip
                        : NULL;
    if (self_ip && strcmp(self_ip, "0.0.0.0") != 0) {
        memset(&infos[count], 0, sizeof(infos[0]));
        snprintf(infos[count].ip, sizeof(infos[0].ip), "%s", self_ip);
        infos[count].tcp_port = srv->config.tcp_port;
        /* Include first 16 bytes of our Dilithium fingerprint */
        memcpy(infos[count].dil_fp, srv->identity.node_id.bytes, 16);
        infos[count].has_dil_fp = true;
        count++;
    }

    /* Alive peers */
    for (int i = 0; i < srv->cluster.peer_count && count < NODUS_CLUSTER_MAX_PEERS + 1; i++) {
        if (srv->cluster.peers[i].state != NODUS_NODE_ALIVE) continue;
        memset(&infos[count], 0, sizeof(infos[0]));
        snprintf(infos[count].ip, sizeof(infos[0].ip), "%s", srv->cluster.peers[i].ip);
        /* Client port = peer port - 1 (convention: UDP, UDP+1=client, UDP+2=peer).
         * NOTE: breaks if non-standard port gaps are configured. */
        infos[count].tcp_port = srv->cluster.peers[i].tcp_port - 1;
        count++;
    }

    size_t len = 0;
    nodus_t2_servers_result(msg->txn_id, infos, count,
                             resp_buf, sizeof(resp_buf), &len);
    nodus_tcp_send(sess->conn, resp_buf, len);
}

/* ── CRIT-4: TCP idle timeout sweep ──────────────────────────────── */

#define IDLE_SWEEP_INTERVAL   30   /* seconds between sweeps */
#define IDLE_TIMEOUT_AUTH    180   /* seconds for authenticated connections (client pings every 60s) */
/* No unauthenticated branch for srv->tcp: the secret-connection module's
 * 3 s handshake deadline (accept or Upgrade completion to open) closes a
 * connection that does not authenticate, and nodus_tcp_ws_sweep closes an
 * Upgrade that never completes (approved 4001 plan 2.2 d). */

static void idle_timeout_sweep(nodus_server_t *srv) {
    uint64_t now = nodus_time_now();
    if (now - srv->last_idle_sweep < IDLE_SWEEP_INTERVAL)
        return;
    srv->last_idle_sweep = now;

    /* Sweep client TCP pool */
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
        nodus_tcp_conn_t *c = srv->tcp.pool[i];
        if (!c || c->state != NODUS_CONN_CONNECTED) continue;
        uint64_t idle = now - c->last_activity;
        bool authed = srv->sessions[c->slot].authenticated;
        if (!authed) continue;   /* deadline / Upgrade sweep own it */
        uint64_t timeout = IDLE_TIMEOUT_AUTH;
        if (idle > timeout) {
            char fp_hex[33] = {0};
            for (int j = 0; j < 16; j++)
                snprintf(fp_hex + j*2, sizeof(fp_hex) - j*2, "%02x", srv->sessions[c->slot].client_fp.bytes[j]);
            fprintf(stderr, "IDLE_SWEEP: slot=%d ip=%s idle=%lus timeout=%lus auth=%s fp=%s\n",
                    c->slot, c->ip,
                    (unsigned long)idle, (unsigned long)timeout,
                    "yes", fp_hex);
            nodus_tcp_disconnect(&srv->tcp, c);
        }
    }

    /* Sweep inter-node TCP pool: idle conns (IDLE_TIMEOUT_AUTH) and conns
     * stuck in HELLO_SENT for >10s — the shared pool sweep (split S5b;
     * nodus-storage runs the same on its own outbound pool). */
    _Static_assert(NODUS_INTER_POOL_IDLE_SEC == IDLE_TIMEOUT_AUTH,
                   "the 4002 pool's idle limit is the authenticated one");
    nodus_inter_pool_sweep(&srv->inter_tcp, now);

    /* Port 4004 is not in these pools: it is the witness's p2p host
     * (nodus_witness_p2p.h), which authenticates every connection with
     * its own handshake and manages its peers itself — not covered by
     * this sweep. */

    /* Sweep orphaned pending_open inter-circuits (peer nodus never responded).
     * 10s matches NODUS_CIRCUIT_OPEN_TIMEOUT_MS with margin for scheduling.
     * F1: the server-side sweep also unlinks the client circuit (the
     * circuit module cannot see the session layout). */
    nodus_server_inter_sweep_orphans(srv, nodus_time_now_ms(), 10000);
}

/* ── Inter-node frame dispatch (peer port) ──────────────────────── */

void nodus_server_inter_chain_refresh(nodus_server_t *srv) {
    srv->inter_chain_known=false;
    srv->inter_chain_id_valid=false;
    if (!srv->chain || !srv->chain->ops->chain_open(srv->chain)) return;
    nodus_t2_status_info_t info={0};
    srv->chain->ops->status(srv->chain,&info);
    /* A3 "chain_id as on 4004": the version-3 id (or a joiner's pin), not the
     * legacy 16-byte status chain_id. Unknown -> chain_id_valid stays false. */
    memcpy(srv->inter_chain_id,info.chain_id_v3,32);
    srv->inter_chain_id_valid=info.chain_id_v3_valid;
    srv->inter_chain_height=info.block_height;
    srv->inter_chain_known=true;
    if (srv->chain->ops->roles && (!srv->inter_roles_have ||
        info.block_height/DNAC_EPOCH_LENGTH > srv->inter_roles.height/DNAC_EPOCH_LENGTH)) {
        nodus_inter_role_list_t list;
        int rc=srv->chain->ops->roles(srv->chain,&list);
        if (rc==1) { srv->inter_roles=list; srv->inter_roles_have=true; }
        else if (rc<0) QGP_LOG_ERROR(LOG_TAG,"%s","chain role-list read failed");
    }
}

static bool server_inter_status(void *ctx, uint8_t ci[32], uint64_t *height) {
    const nodus_server_t *srv=ctx;
    if (!srv->inter_chain_known || !srv->inter_chain_id_valid) return false;
    memcpy(ci,srv->inter_chain_id,32); *height=srv->inter_chain_height;
    return true;
}

static int server_inter_role(void *ctx, const nodus_key_t *fp, bool *va, bool *st) {
    nodus_server_t *srv = ctx;
    *va = *st = false;
    if (!srv->inter_roles_have) return -1;
    nodus_inter_roles_lookup(&srv->inter_roles,fp,va,st);
    return 1;
}

/* A storage query reads the chain once; it does not query for each peer. */
static int server_storage_roles(void *ctx, nodus_inter_role_list_t *out) {
    nodus_server_t *srv=ctx;
    return srv->chain && srv->chain->ops->roles ? srv->chain->ops->roles(srv->chain,out) : -1;
}

static void dispatch_inter(nodus_server_t *srv, nodus_inter_session_t *sess,
                            const uint8_t *payload, size_t len) {
    /* Only the session transport calls this with network input, after open.
     * The public entry point is also the post-admission test seam. */

    /* The DHT's frames, and those of the old DHT that nodes not yet updated
     * still send (the DHT drops them and says so once a minute): 7.6. */
    if (kad_wire_classify(payload, len) != KAD_FRAME_OTHER) {
        srv->dht->ops->inter_frame(srv->dht, inter_origin_slot(sess),
                                   &sess->client_fp,
                                   sess->conn ? sess->conn->ip : "",
                                   payload, len);
        return;
    }

    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    if (nodus_t2_decode(payload, len, &msg) == 0) {
        if (strcmp(msg.method, "p_sync") == 0) {
            /* Inter-node presence sync (per-session rate limit) */
            uint64_t ps_now = nodus_time_now();
            if (ps_now != sess->ps_window_start) { sess->ps_window_start = ps_now; sess->ps_count = 0; }
            if (++sess->ps_count > 10) {
                nodus_t2_msg_free(&msg);
                return;
            }

            if (msg.pq_fps && msg.pq_count > 0 && sess->conn) {
                uint32_t h = 5381;
                for (const char *c = sess->conn->ip; *c; c++)
                    h = h * 33 + (uint8_t)*c;
                uint8_t pi = (uint8_t)(h % 254 + 1);
                nodus_presence_merge_remote(srv, msg.pq_fps, msg.pq_count, pi);
            }
            nodus_t2_msg_free(&msg);
            return;

        }

        /* Inter-node circuit forwarding (VPN mesh Faz 1) */
        if (strcmp(msg.method, "ri_open") == 0 && msg.has_ri) {
            handle_inter_ri_open(srv, sess, &msg);
            nodus_t2_msg_free(&msg);
            return;
        }
        if (strcmp(msg.method, "ri_open_ok") == 0 && msg.has_ri) {
            handle_inter_ri_open_ok(srv, sess, &msg);
            nodus_t2_msg_free(&msg);
            return;
        }
        if (strcmp(msg.method, "ri_open_err") == 0 && msg.has_ri) {
            handle_inter_ri_open_err(srv, sess, &msg);
            nodus_t2_msg_free(&msg);
            return;
        }
        if (strcmp(msg.method, "ri_data") == 0 && msg.has_ri) {
            handle_inter_ri_data(srv, sess, &msg);
            nodus_t2_msg_free(&msg);
            return;
        }
        if (strcmp(msg.method, "ri_close") == 0 && msg.has_ri) {
            handle_inter_ri_close(srv, sess, &msg);
            nodus_t2_msg_free(&msg);
            return;
        }

        /* A method no one here knows: dropped, the session stays (7.6). */
        QGP_LOG_DEBUG(LOG_TAG, "INTER_TCP: unknown method '%s'",
                      msg.method[0] ? msg.method : "(empty)");
        nodus_t2_msg_free(&msg);
        return;
    }

    QGP_LOG_WARN(LOG_TAG, "unrecognized 4002 frame, len=%zu", len);
    nodus_t2_msg_free(&msg);
}

void nodus_server_dispatch_inter_frame(nodus_server_t *srv,
                                       nodus_inter_session_t *sess,
                                       const uint8_t *payload, size_t len) {
    if (!srv || !sess || !payload) return;
    dispatch_inter(srv, sess, payload, len);
}

/* ── Inter-node TCP callbacks ───────────────────────────────────── */

/* Item 29: a fresh generation for a session core opens (client accept,
 * 4002 connect / accept). One server-wide counter; it only increases. */
static uint64_t session_gen_next(nodus_server_t *srv) {
    return ++srv->next_session_gen;
}

/* The DHT is told where core's 4002 session begins and ends (connect,
 * accept, disconnect). `gen`: the generation of the session opened, or of the
 * one that ended. */
static void inter_session_dht(nodus_server_t *srv, nodus_tcp_conn_t *conn,
                              uint64_t gen, bool opened) {
    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_INTER, conn->slot, gen };
    if (opened)
        srv->dht->ops->session_opened(srv->dht, o);
    else
        srv->dht->ops->session_closed(srv->dht, o);
}

static void on_inter_connect(nodus_tcp_conn_t *conn, void *ctx) {
    nodus_server_t *srv = (nodus_server_t *)ctx;

    /* Initialize inter session for outgoing connection (on_inter_accept
     * does this for incoming, but outgoing connections need it too —
     * dispatch_inter uses sess->conn for auth response handling). */
    nodus_inter_session_t *sess = inter_session_for_conn(srv, conn);
    if (sess) {
        inter_session_clear(sess, conn->slot, "on_inter_connect");
        sess->conn = conn;
        sess->dht_gen = session_gen_next(srv);
        inter_session_dht(srv, conn, sess->dht_gen, true);
    }

    conn->is_nodus = true;
    conn->auth_required = srv->inter_tcp.auth_required;

    /* Phase 3.2b-inv: conn lifecycle visibility */
    fprintf(stderr, "INTER_CONN: CONNECT slot=%d peer=%s:%u sess=%p\n",
            conn->slot, conn->ip, (unsigned)conn->port, (void *)sess);


}

static void on_inter_accept(nodus_tcp_conn_t *conn, void *ctx) {
    nodus_server_t *srv = (nodus_server_t *)ctx;
    nodus_inter_session_t *sess = inter_session_for_conn(srv, conn);
    if (sess) {
        inter_session_clear(sess, conn->slot, "on_inter_accept");
        sess->conn = conn;
        sess->dht_gen = session_gen_next(srv);
        inter_session_dht(srv, conn, sess->dht_gen, true);
    }
    conn->is_nodus = true;
    conn->auth_required = srv->inter_tcp.auth_required;

    /* Phase 3.2b-inv: conn lifecycle visibility */
    fprintf(stderr, "INTER_CONN: ACCEPT slot=%d peer=%s:%u sess=%p\n",
            conn->slot, conn->ip, (unsigned)conn->port, (void *)sess);
}

static void on_inter_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                             size_t len, void *ctx) {
    nodus_server_t *srv = (nodus_server_t *)ctx;
    nodus_inter_session_t *sess = inter_session_for_conn(srv, conn);
    if (!sess) return;

    if (!nodus_inter_session_is_open(conn) || sess->conn != conn) return;
    sess->authenticated = true;
    sess->client_pk = conn->peer_pk;
    sess->client_fp = conn->peer_id;
    dispatch_inter(srv, sess, payload, len);
}

static void on_inter_disconnect(nodus_tcp_conn_t *conn, void *ctx) {
    nodus_server_inter_disconnected((nodus_server_t *)ctx, conn);
}

void nodus_server_inter_disconnected(nodus_server_t *srv, nodus_tcp_conn_t *conn) {
    if (!srv || !conn) return;
    nodus_inter_session_t *sess = inter_session_for_conn(srv, conn);

    QGP_LOG_DEBUG(LOG_TAG,"4002 disconnect slot=%d peer=%s:%u open=%d",
                     conn->slot,conn->ip,(unsigned)conn->port,
                     nodus_inter_session_is_open(conn));
    /* F1: no inter-circuit may keep a pointer to this conn. */
    nodus_server_inter_conn_closed(srv, conn);

    if (sess) {
        uint64_t gen = sess->dht_gen;
        inter_session_clear(sess, conn->slot, "on_inter_disconnect");
        inter_session_dht(srv, conn, gen, false);
    }
}

/* P2P-PORT F5 — the witness-port callbacks on_witness_connect /
 * on_witness_accept / on_witness_frame / on_witness_disconnect (the 4004
 * nodus_tcp transport: the T2 hello → challenge → auth → auth_ok
 * exchange gated by require_peer_auth, the IDENT send after it, and the
 * hand-off of every other frame to the tier-3 dispatcher) are DELETED.
 * Port 4004 is the witness's p2p host (nodus_witness_p2p.h): every
 * connection runs the secret-connection handshake, no T2 message is
 * spoken there, and no frame reaches a dispatcher unauthenticated. */

/* ── TCP frame dispatch ──────────────────────────────────────────── */

static void dispatch_t2(nodus_server_t *srv, nodus_session_t *sess,
                          const uint8_t *payload, size_t len) {
    /* Frames reach here only on an OPEN secret-connection session, after the
     * client key was authenticated and made the session identity
     * (client_authenticated, nodus_auth_session_authenticated). A frame on
     * any other state is dropped unanswered: nothing is parsed before open. */
    if (!sess->authenticated) return;

    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));

    if (nodus_t2_decode(payload, len, &msg) != 0) {
        nodus_t2_msg_free(&msg);
        /* No T1 fallback on client port (SECURITY: CRIT-1 fix) */
        return;
    }

    /* A6: the session token is no longer a gate. Identity is the
     * connection's authenticated key, as in the reference
     * (transport.go:333-339); a request token is neither required nor
     * compared. `hello`, `auth` and `key_init` are not 4001 methods any
     * more and fall through to the unknown-method answer below. */

    /* P2P-PORT F5 (witness-port session design §2R R16; p2p-port design
     * §3): the `w_*` witness methods are REFUSED on the client port. The
     * forward to the tier-3 dispatcher that stood here is deleted with the
     * dispatcher; every witness message now travels only on port 4004,
     * inside a secret connection. No T2 method and no client string starts
     * with `w_` (grep 2026-09-26), so only a stale peer is refused here. */
    if (strncmp(msg.method, "w_", 2) == 0) {
        size_t rlen = 0;
        nodus_t2_error(msg.txn_id, NODUS_ERR_PROTOCOL_ERROR,
                        "witness methods are not served on the client port",
                        resp_buf, sizeof(resp_buf), &rlen);
        nodus_tcp_send(sess->conn, resp_buf, rlen);
        nodus_t2_msg_free(&msg);
        return;
    }

    /* The node-side governance approval collection (decision
     * 2026-09-26-cc-approval-via-own-node.md): the ONE dnac_* method that
     * receives the requesting session's identity, because it is served
     * only to this node's own identity key (checked by the witness,
     * nodus_witness_cc_collect_start). Every other dnac_* method takes the
     * generic route below, unchanged.
     *
     * Front door (decision 2026-10-14-kurultay-20-summary.md, simple
     * version): every chain method is charged to the session's budget
     * first — dnac_spend by its size, dnac_light_block 10 units (wallet node
     * list plan 7.3 N-c), any other one unit — and refused
     * RATE_LIMITED, not forwarded, when it does not fit. Then
     * dnac_cc_collect from any identity but this node's own is refused (the
     * witness keeps its own check, nodus_witness_cc_collect_start). The
     * frame payload length stands in for the tx length: core's T2 decode
     * does not expose the `tx` argument, and the payload holds it. */
    if (nodus_chain_method_routed(msg.method)) {
        uint32_t units = nodus_chain_request_units(msg.method, len);
        if (!nodus_session_chain_charge(sess, units, nodus_time_mono_ms())) {
            size_t rlen = 0;
            nodus_t2_error(msg.txn_id, NODUS_ERR_RATE_LIMITED,
                            "chain request budget exceeded, retry later",
                            resp_buf, sizeof(resp_buf), &rlen);
            nodus_tcp_send(sess->conn, resp_buf, rlen);
            nodus_t2_msg_free(&msg);
            return;
        }
        if (strcmp(msg.method, "dnac_cc_collect") == 0 && srv->chain &&
            memcmp(sess->client_pk.bytes, srv->identity.pk.bytes,
                   NODUS_PK_BYTES) != 0) {
            size_t rlen = 0;
            nodus_t2_error(msg.txn_id, NODUS_ERR_PROTOCOL_ERROR,
                            "dnac_cc_collect is served only to this "
                            "node's own identity",
                            resp_buf, sizeof(resp_buf), &rlen);
            nodus_tcp_send(sess->conn, resp_buf, rlen);
            nodus_t2_msg_free(&msg);
            return;
        }
    }

    if (strcmp(msg.method, "dnac_cc_collect") == 0 && srv->chain) {
        srv->chain->ops->cc_collect(srv->chain, sess->conn,
                                    sess->client_pk.bytes, sess->token,
                                    payload, len, msg.txn_id);
        nodus_t2_msg_free(&msg);
        return;
    }

    /* DNAC client methods and the Nodus EVM `evm_*` read RPC (post-auth,
     * requires witness module) — the one routing predicate,
     * witness/nodus_witness_ipc.h nodus_chain_method_routed */
    if (nodus_chain_method_routed(msg.method)) {
        if (srv->chain) {
            srv->chain->ops->dispatch_dnac(srv->chain, sess->conn,
                                           sess->client_pk.bytes, sess->token,
                                           payload, len,
                                           msg.method, msg.txn_id);
        } else {
            size_t rlen = 0;
            nodus_t2_error(msg.txn_id, NODUS_ERR_PROTOCOL_ERROR,
                            NODUS_CHAIN_NO_WITNESS_MSG,
                            resp_buf, sizeof(resp_buf), &rlen);
            nodus_tcp_send(sess->conn, resp_buf, rlen);
        }
        nodus_t2_msg_free(&msg);
        return;
    }

    /* Presence query (post-auth) */
    if (strcmp(msg.method, "pq") == 0) {
        if (msg.pq_fps && msg.pq_count > 0) {
            bool *online = calloc((size_t)msg.pq_count, sizeof(bool));
            uint8_t *peers = calloc((size_t)msg.pq_count, sizeof(uint8_t));
            uint64_t *last_seen = calloc((size_t)msg.pq_count, sizeof(uint64_t));
            if (online && peers && last_seen) {
                int pq_online = nodus_presence_query_batch(srv, msg.pq_fps, msg.pq_count,
                                                             online, peers, last_seen);
                fprintf(stderr, "PQ: queried %d fps, %d online (table has %d entries)\n",
                        msg.pq_count, pq_online, srv->presence.count);
                size_t rlen = 0;
                nodus_t2_presence_result(msg.txn_id, msg.pq_fps, online, peers, last_seen,
                                           msg.pq_count, resp_buf, sizeof(resp_buf), &rlen);
                nodus_tcp_send(sess->conn, resp_buf, rlen);
            }
            free(online);
            free(peers);
            free(last_seen);
        } else {
            /* Empty query → empty result */
            size_t rlen = 0;
            nodus_t2_presence_result(msg.txn_id, NULL, NULL, NULL, NULL, 0,
                                       resp_buf, sizeof(resp_buf), &rlen);
            nodus_tcp_send(sess->conn, resp_buf, rlen);
        }
        nodus_t2_msg_free(&msg);
        return;
    }

    /* Dispatch to handler. dput and dget go to the DHT with this session's
     * slot and authenticated identity; their fields are read there. The methods
     * of the old DHT are unknown methods now. */
    if (strcmp(msg.method, KAD_CW_METHOD_PUT) == 0 ||
        strcmp(msg.method, KAD_CW_METHOD_GET) == 0) {
        kad_cw_peek_t pk;
        if (kad_cw_peek(payload, len, &pk) == KAD_OK && pk.type == 'q') {
            srv->dht->ops->client_frame(srv->dht, (int)(sess - srv->sessions),
                                        &sess->client_fp, payload, len, pk.txn);
        } else {
            size_t rlen = 0;
            nodus_t2_error(msg.txn_id, NODUS_ERR_PROTOCOL_ERROR,
                            "malformed DHT request", resp_buf, sizeof(resp_buf),
                            &rlen);
            nodus_tcp_send(sess->conn, resp_buf, rlen);
        }
    }
    else if (strcmp(msg.method, "ping") == 0)
        handle_t2_ping(srv, sess, &msg);
    else if (strcmp(msg.method, "servers") == 0)
        handle_t2_servers(srv, sess, &msg);
    else if (strcmp(msg.method, "status") == 0)
        handle_t2_status(srv, sess, &msg);
    else if (strcmp(msg.method, "circ_open") == 0)
        handle_t2_circ_open(srv, sess, &msg);
    else if (strcmp(msg.method, "circ_data") == 0)
        handle_t2_circ_data(srv, sess, &msg);
    else if (strcmp(msg.method, "circ_close") == 0)
        handle_t2_circ_close(srv, sess, &msg);
    else {
        size_t rlen = 0;
        nodus_t2_error(msg.txn_id, NODUS_ERR_PROTOCOL_ERROR,
                        "unknown method", resp_buf, sizeof(resp_buf), &rlen);
        nodus_tcp_send(sess->conn, resp_buf, rlen);
    }

    nodus_t2_msg_free(&msg);
}

/* ── Tier 1 UDP handler (cluster heartbeat) ──────────────────────── */

void nodus_server_udp_message(const uint8_t *payload, size_t len,
                              const char *from_ip, uint16_t from_port,
                              void *ctx) {
    nodus_server_t *srv = (nodus_server_t *)ctx;

    nodus_tier1_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    if (nodus_t1_decode(payload, len, &msg) != 0)
        return;

    if (strcmp(msg.method, "ping") == 0) {
        /* A ping is answered and changes nothing else: the sender is
         * unauthenticated, and its source address can be forged. At most
         * NODUS_UDP_LIMIT_PER_SEC answers per source address and second;
         * the rest are dropped silently. The limiter's clock is node-local
         * (monotonic seconds) and reaches nothing but this decision.
         * A configured peer's address and port are answered without the
         * limit: forged pings under them could otherwise use it up, the real
         * peer would get no pong and take this node for dead. Only for a ping
         * at least as long as its answer, as every node's is (same layout,
         * same number): a forger then gains nothing over sending to that peer
         * itself. A shorter one (no id) stays under the limit. */
        size_t rlen = 0;
        if (nodus_t1_pong(msg.txn_id, &srv->identity.node_id,
                          resp_buf, sizeof(resp_buf), &rlen) != 0)
            return;
        bool peer_ping = len >= rlen &&
            nodus_cluster_is_peer_addr(&srv->cluster, from_ip, from_port);
        if (!peer_ping &&
            !nodus_udp_limit_allow(&srv->udp_limit, from_ip,
                                   nodus_time_mono_ms() / 1000))
            return;
        nodus_udp_send(&srv->udp, resp_buf, rlen, from_ip, from_port);

    } else if (strcmp(msg.method, "pong") == 0) {
        /* Cluster health: acted on only if it echoes the number of our last
         * ping to that peer and comes from its address and port. */
        nodus_cluster_on_pong(&srv->cluster, &msg.node_id, from_ip, from_port,
                              msg.txn_id);
    }
    /* The DHT has no UDP message (4.3): fn, fn_r, sv and fv of nodes not yet
     * updated are dropped here. */
}

/* ── TCP callbacks ───────────────────────────────────────────────── */

/* A client session ends (or its slot starts a new one): the chain
 * backend forgets it, so a reply the witness sends later finds no
 * session (split S3; the in-process backend has nothing to do). */
static void session_chain_closed(nodus_server_t *srv, nodus_tcp_conn_t *conn) {
    if (srv->chain)
        srv->chain->ops->session_closed(srv->chain, conn);
}

/* The DHT is told where a client session begins and ends: opened where
 * `sess->conn` is set (with the session's fresh generation), closed where
 * the session is cleared (`gen`: the generation of the one that ended). */
static void session_dht_opened(nodus_server_t *srv, nodus_tcp_conn_t *conn,
                               uint64_t gen) {
    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_CLIENT, conn->slot, gen };
    srv->dht->ops->session_opened(srv->dht, o);
}

static void session_dht_closed(nodus_server_t *srv, nodus_tcp_conn_t *conn,
                               uint64_t gen) {
    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_CLIENT, conn->slot, gen };
    srv->dht->ops->session_closed(srv->dht, o);
}

static void on_tcp_accept(nodus_tcp_conn_t *conn, void *ctx) {
    nodus_server_t *srv = (nodus_server_t *)ctx;
    /* No pre-auth frame cap (the D-20 NODUS_PREAUTH_PAYLOAD_MAX): nothing is
     * parsed before the secret-connection session opens. */
    nodus_session_t *sess = session_for_conn(srv, conn);
    if (sess) {
        session_chain_closed(srv, conn);
        session_clear(sess);
        sess->conn = conn;
        sess->dht_gen = session_gen_next(srv);
        session_dht_opened(srv, conn, sess->dht_gen);
    }
}

/* The module's on_authenticated for 4001 and the WebSocket entry (loop
 * thread, after pin and reject-self): make the authenticated key the session
 * identity, then open the session. A failure closes the connection. */
static void client_authenticated(nodus_tcp_conn_t *conn, const nodus_pubkey_t *pk,
                                 void *ctx) {
    nodus_server_t *srv = (nodus_server_t *)ctx;
    nodus_session_t *sess = session_for_conn(srv, conn);
    if (!sess || sess->conn != conn ||
        nodus_auth_session_authenticated(srv, sess, pk) != 0 ||
        nodus_inter_session_open(conn) != 0)
        nodus_tcp_disconnect(&srv->tcp, conn);
}

static void on_tcp_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                           size_t len, void *ctx) {
    nodus_server_t *srv = (nodus_server_t *)ctx;
    nodus_session_t *sess = session_for_conn(srv, conn);
    if (!sess) return;

    dispatch_t2(srv, sess, payload, len);
}

static void on_tcp_disconnect(nodus_tcp_conn_t *conn, void *ctx) {
    nodus_server_t *srv = (nodus_server_t *)ctx;
    nodus_session_t *sess = session_for_conn(srv, conn);
    if (sess) {
        char fp_hex[33] = {0};
        if (sess->authenticated) {
            for (int i = 0; i < 16; i++)
                snprintf(fp_hex + i*2, sizeof(fp_hex) - i*2, "%02x", sess->client_fp.bytes[i]);
            fprintf(stderr, "CLIENT_DISCONNECT: %s slot=%d ip=%s auth=yes idle=%lus reason=",
                    fp_hex, conn->slot, conn->ip,
                    (unsigned long)(nodus_time_now() - conn->last_activity));
            /* Detect reason */
            int err = 0;
            socklen_t elen = sizeof(err);
            if (conn->fd >= 0) getsockopt(conn->fd, SOL_SOCKET, SO_ERROR, &err, &elen);
            if (err) fprintf(stderr, "socket_error(%d)\n", err);
            else fprintf(stderr, "clean_close_or_sweep\n");
            /* The identity stays online while another of its sessions
             * (NODUS_MAX_SESSIONS_PER_IDENTITY) is still live here; the
             * last one to go takes it offline. */
            if (nodus_sessions_count_fp(srv->sessions, NODUS_MAX_SESSIONS,
                                        &sess->client_fp, sess) == 0)
                nodus_presence_remove_local(srv, &sess->client_fp);
        } else {
            fprintf(stderr, "CLIENT_DISCONNECT: unauth slot=%d ip=%s idle=%lus\n",
                    conn->slot, conn->ip,
                    (unsigned long)(nodus_time_now() - conn->last_activity));
        }
        /* Tear down circuits (notify bridge peers) before clearing session */
        session_teardown_circuits(srv, sess);
        session_chain_closed(srv, conn);
        uint64_t gen = sess->dht_gen;
        session_clear(sess);
        /* gen 0: closed before on_accept ever ran (the module refused the
         * connection at start); the DHT was never told of it. */
        if (gen) session_dht_closed(srv, conn, gen);
    }
}

/* ── Channel post replication callback ────────────────────────── */

#ifndef NODUS_CHANNELS_DISABLED
/** Callback: PRIMARY stored a post, replicate to BACKUPs */
static void ch_on_post_callback(nodus_channel_server_t *cs,
                                  const uint8_t channel_uuid[NODUS_UUID_BYTES],
                                  const nodus_channel_post_t *post,
                                  const nodus_pubkey_t *author_pk) {
    nodus_server_t *srv = (nodus_server_t *)cs->cb_ctx;
    nodus_ch_replication_send(&srv->ch_replication, channel_uuid, post, author_pk);
}

/** Callback: channel server needs to PUT a signed value into DHT (e.g. node announcements) */
static int ch_dht_put_signed(const uint8_t *key_hash, size_t key_len,
                              const uint8_t *val_data, size_t val_len,
                              uint32_t ttl, void *ctx) {
    nodus_server_t *srv = (nodus_server_t *)ctx;
    if (!srv || key_len != NODUS_KEY_BYTES) return -1;

    nodus_key_t key;
    memcpy(key.bytes, key_hash, NODUS_KEY_BYTES);

    /* Create a value owned by this server's identity */
    nodus_value_t *val = NULL;
    int rc = nodus_value_create(&key, val_data, val_len,
                                 NODUS_VALUE_EPHEMERAL,
                                 ttl ? ttl : NODUS_DEFAULT_TTL,
                                 0, 1,
                                 &srv->identity.pk, &val);
    if (rc != 0 || !val) return -1;

    /* Sign with server's secret key */
    rc = nodus_value_sign(val, &srv->identity.sk);
    if (rc != 0) { nodus_value_free(val); return -1; }

    /* Store locally (the channel server runs only with the in-process
     * DHT) */
    nodus_dht_t *dht = nodus_dht_backend_inproc_state(srv->dht);
    rc = nodus_storage_put(&dht->storage, val);
    if (rc != 0) { nodus_value_free(val); return -1; }

    /* Replicate to K-closest peers */
    nodus_dht_replicate_value(dht, val);
    nodus_value_free(val);
    return 0;
}
#endif /* !NODUS_CHANNELS_DISABLED — ch callbacks */

/* P2P-PORT F5 — nodus_server_publish_identity (the DHT `nodus:pk`
 * registry record {id, pk, ip, witness port, kpk}, re-published every
 * 60 s with a 10-minute TTL) is DELETED with both of its readers (the
 * witness transport roster, nodus_witness_peer.c): validator addresses
 * left the DHT (decision record 2026-09-26-witness-port-session.md "N7
 * SON") and travel as self-signed ADDR records over the 4004 PEX
 * reactor. Rows already stored under the key expire by their TTL. */

/* ── Channel startup rejoin ───────────────────────────────────────
 * Called once from the main loop after hashring has ≥2 members.
 * 1. Scan channels.db for existing channel tables
 * 2. Re-track channels this node is responsible for
 * 3. Send ring_rejoin to authenticated peer sessions
 * 4. Send ch_sync_request to PRIMARY for each tracked channel
 */
#ifndef NODUS_CHANNELS_DISABLED
static void ch_startup_rejoin(nodus_server_t *srv)
{
    /* The channel server runs only with the in-process DHT */
    nodus_dht_t *dht = nodus_dht_backend_inproc_state(srv->dht);

    /* 1. List all channels in local store */
    uint8_t *uuids = NULL;
    size_t count = 0;
    if (nodus_channel_store_list_all(&dht->ch_store, &uuids, &count) != 0 || count == 0) {
        fprintf(stderr, "CH_STARTUP: No existing channels in store, skipping rejoin\n");
        free(uuids);
        return;
    }

    fprintf(stderr, "CH_STARTUP: Found %zu channel(s) in store, checking responsibility\n", count);

    /* 2. Re-track channels this node is responsible for */
    int tracked = 0;
    for (size_t i = 0; i < count; i++) {
        const uint8_t *uuid = uuids + i * NODUS_UUID_BYTES;
        nodus_responsible_set_t rset;
        if (nodus_hashring_responsible(&dht->ring, uuid, &rset) != 0)
            continue;

        bool self_responsible = false;
        for (int r = 0; r < rset.count; r++) {
            if (nodus_key_cmp(&rset.nodes[r].node_id,
                               &srv->identity.node_id) == 0) {
                self_responsible = true;
                break;
            }
        }
        if (!self_responsible)
            continue;

        /* Re-track this channel */
        nodus_ch_ring_track(&srv->ch_ring, uuid, dht->ring.version);

        /* Ensure table exists (idempotent) */
        nodus_channel_create(&dht->ch_store, uuid, false, NULL, NULL, false);

        tracked++;
    }

    fprintf(stderr, "CH_STARTUP: Re-tracked %d/%zu channel(s)\n", tracked, count);

    /* 3. Send ring_rejoin to all authenticated node sessions */
    for (int i = 0; i < NODUS_CH_MAX_NODE_SESSIONS; i++) {
        nodus_ch_node_session_t *ns = &srv->ch_server.nodes[i];
        if (!ns->conn || !ns->authenticated)
            continue;

        uint8_t buf[256];
        size_t len = 0;
        if (nodus_t2_ch_ring_rejoin(0, &srv->identity.node_id,
                                     dht->ring.version,
                                     buf, sizeof(buf), &len) == 0) {
            nodus_tcp_send(ns->conn, buf, len);
            fprintf(stderr, "CH_STARTUP: Sent ring_rejoin to %s:%u\n",
                    ns->conn->ip, (unsigned)ns->conn->port);
        }
    }

    /* 4. Send ch_sync_request to PRIMARY for each tracked channel */
    for (size_t i = 0; i < count; i++) {
        const uint8_t *uuid = uuids + i * NODUS_UUID_BYTES;

        /* Only sync channels we're tracking */
        if (!nodus_ch_ring_is_tracked(&srv->ch_ring, uuid))
            continue;

        nodus_responsible_set_t rset;
        if (nodus_hashring_responsible(&dht->ring, uuid, &rset) != 0)
            continue;

        /* Find PRIMARY (first in responsible set that isn't us) */
        for (int r = 0; r < rset.count; r++) {
            if (nodus_key_cmp(&rset.nodes[r].node_id,
                               &srv->identity.node_id) == 0)
                continue;

            /* Find authenticated session for this node */
            nodus_ch_node_session_t *ns = NULL;
            for (int j = 0; j < NODUS_CH_MAX_NODE_SESSIONS; j++) {
                nodus_ch_node_session_t *c = &srv->ch_server.nodes[j];
                if (c->conn && c->authenticated &&
                    nodus_key_cmp(&c->node_id, &rset.nodes[r].node_id) == 0) {
                    ns = c;
                    break;
                }
            }
            if (!ns) {
                /* Connect to PRIMARY for sync */
                nodus_ch_server_connect_to_peer(&srv->ch_server,
                                                  rset.nodes[r].ip,
                                                  srv->ch_server.port,
                                                  &rset.nodes[r].node_id);
                break;  /* Connection is async; hinted handoff retry will handle sync later */
            }

            /* Send sync request (since=0 to get all posts) */
            uint8_t buf[256];
            size_t len = 0;
            if (nodus_t2_ch_sync_request(0, uuid, 0,
                                          buf, sizeof(buf), &len) == 0) {
                nodus_tcp_send(ns->conn, buf, len);
                fprintf(stderr, "CH_STARTUP: Sent ch_sync_request to %s:%u\n",
                        ns->conn->ip, (unsigned)ns->conn->port);
            }
            break;  /* Only need one sync source */
        }
    }

    free(uuids);
}
#endif /* !NODUS_CHANNELS_DISABLED */

/* The start-up check on a lost chain database and its marker live in
 * server/nodus_partial_wipe.c (nodus-storage and nodus-witness run it too). */

/* ── S1 witness seam — the host this server gives its witness ───── */

/* The witness's session lookup (nodus_witness_host_t.find_session_conn):
 * the client session authenticated as `pk` in the session `token`, if it
 * is still there. This loop was cc_collect_session_conn's body
 * (nodus_witness_chain_config.c) before the seam, moved unchanged. */
static struct nodus_tcp_conn *server_find_session_conn(
        void *ctx,
        const uint8_t pk[NODUS_PK_BYTES],
        const uint8_t token[NODUS_SESSION_TOKEN_LEN]) {
    const nodus_server_t *srv = ctx;
    if (!srv) return NULL;
    for (int i = 0; i < NODUS_MAX_SESSIONS; i++) {
        const nodus_session_t *s = &srv->sessions[i];
        if (s->authenticated && s->conn != NULL &&
            memcmp(s->token, token, NODUS_SESSION_TOKEN_LEN) == 0 &&
            memcmp(s->client_pk.bytes, pk, NODUS_PK_BYTES) == 0) {
            return s->conn;
        }
    }
    return NULL;
}

/* The config subset (and its array-size asserts) is the shared
 * nodus_server_witness_host_config (nodus_server.h), so the split
 * nodus-witness process fills the very same values. */
void nodus_server_witness_host(nodus_server_t *srv, nodus_witness_host_t *out) {
    memset(out, 0, sizeof(*out));
    out->identity = &srv->identity;
    nodus_server_witness_host_config(&srv->config, &out->config);
    out->find_session_conn = server_find_session_conn;
    out->ctx = srv;
}

/* ── S4 DHT seam — the host this server gives its DHT ───────────── */

/* HOT: a DHT reply / push to the session in `origin`'s slot — the
 * connection the DHT handler wrote to before the seam (`sess->conn`) —
 * only when that session is the one the origin names (item 29: same
 * generation). A slot reused by another session gets nothing. */
static int server_dht_send_to_origin(void *ctx, nodus_dht_origin_t origin,
                                     const uint8_t *frame, size_t len) {
    nodus_server_t *srv = ctx;
    if (!srv || origin.slot < 0) return -1;
    if (origin.kind == NODUS_DHT_ORIGIN_CLIENT) {
        if (origin.slot >= NODUS_MAX_SESSIONS) return -1;
        nodus_session_t *sess = &srv->sessions[origin.slot];
        if (sess->dht_gen != origin.gen) return -1;
        return nodus_tcp_send(sess->conn, frame, len);
    }
    if (origin.slot >= NODUS_MAX_INTER_SESSIONS) return -1;
    nodus_inter_session_t *isess = &srv->inter_sessions[origin.slot];
    if (isess->dht_gen != origin.gen) return -1;
    return nodus_tcp_send(isess->conn, frame, len);
}

/* What a client's connection holds that the network has not taken yet (L25). */
static uint64_t server_dht_unsent(void *ctx, nodus_dht_origin_t origin) {
    const nodus_server_t *srv = ctx;
    if (!srv || origin.kind != NODUS_DHT_ORIGIN_CLIENT || origin.slot < 0 ||
        origin.slot >= NODUS_MAX_SESSIONS)
        return 0;
    const nodus_session_t *sess = &srv->sessions[origin.slot];
    if (sess->dht_gen != origin.gen || !sess->conn) return 0;
    return (sess->conn->wlen - sess->conn->wpos) + sess->conn->pending_bytes;
}

static const nodus_inter_role_list_t *server_dht_roles(void *ctx) {
    const nodus_server_t *srv = ctx;
    return srv->inter_roles_have ? &srv->inter_roles : NULL;
}

/* The DHT's question "has this fingerprint a chain name" goes to the witness
 * behind the chain backend; its answer comes back here, at once or later. */
static void server_dht_name_known(void *ctx, uint64_t ask, kad_name_t name) {
    nodus_server_t *srv = ctx;
    srv->dht->ops->name_answer(srv->dht, ask, name);
}

static int server_dht_ask_name(void *ctx, const nodus_key_t *fp, uint64_t ask) {
    nodus_server_t *srv = ctx;
    if (!srv->chain || !srv->chain->ops->name) return -1;
    srv->chain->ops->name(srv->chain, fp, ask, server_dht_name_known, srv);
    return 0;
}

/* Decision 32, and a 4002 session of which a DHT frame did not decode (7.6):
 * end the session in `origin`, if it is still the one of that generation. The
 * client reconnects; a 4002 peer redials. The disconnect runs this server's own
 * on_*_disconnect, which clears the session as for any other close. */
static void server_dht_close_origin(void *ctx, nodus_dht_origin_t origin) {
    nodus_server_t *srv = ctx;
    if (!srv || origin.slot < 0) return;
    if (origin.kind == NODUS_DHT_ORIGIN_CLIENT) {
        if (origin.slot >= NODUS_MAX_SESSIONS) return;
        nodus_session_t *sess = &srv->sessions[origin.slot];
        if (sess->dht_gen != origin.gen || !sess->conn) return;
        nodus_tcp_disconnect(&srv->tcp, sess->conn);
        return;
    }
    if (origin.slot >= NODUS_MAX_INTER_SESSIONS) return;
    nodus_inter_session_t *isess = &srv->inter_sessions[origin.slot];
    if (isess->dht_gen != origin.gen || !isess->conn) return;
    nodus_tcp_disconnect(&srv->inter_tcp, isess->conn);
}

void nodus_server_dht_host(nodus_server_t *srv, nodus_dht_host_t *out) {
    memset(out, 0, sizeof(*out));
    out->identity       = &srv->identity;
    out->ctx            = srv;
    out->send_to_origin = server_dht_send_to_origin;
    out->close_origin   = server_dht_close_origin;
    out->unsent         = server_dht_unsent;
    out->status         = server_inter_status;
    out->roles          = server_dht_roles;
    out->ask_name       = server_dht_ask_name;
}

/* ── S5b — what this server gives the IPC DHT backend ───────────── */

static bool server_storage_status(void *ctx, uint8_t ci[32], uint64_t *height,
                                   bool *chain_here) {
    nodus_server_t *srv = ctx;
    *chain_here = !srv->config.witness_external;
    return server_inter_status(ctx,ci,height);
}

static void server_dht_ipc_core(nodus_server_t *srv, nodus_dht_ipc_core_t *out) {
    memset(out, 0, sizeof(*out));
    out->send_to_origin = server_dht_send_to_origin;
    out->close_origin   = server_dht_close_origin;
    out->unsent         = server_dht_unsent;
    out->status         = server_storage_status;
    out->roles          = server_storage_roles;
    out->ask_name       = server_dht_ask_name;
    out->ctx            = srv;
}

/* The genesis marker says that this node has had a chain (nodus_partial_wipe.h).
 * Written when the chain is open, once; "armed" only when it was really
 * written, so a failed write is tried again. */
static void server_arm_genesis_marker(nodus_server_t *srv) {
    if (srv->genesis_marker_armed || !srv->chain ||
        !srv->chain->ops->chain_open(srv->chain))
        return;
    srv->genesis_marker_armed =
        nodus_server_write_genesis_marker(srv->config.data_path) == 0;
}

/* ── Public API ──────────────────────────────────────────────────── */

/* Does `<dir>/<name>` exist as far as identity creation is concerned?
 * lstat, not stat: a dangling symlink counts as present (a save would
 * write through it). Only ENOENT means absent; any other lstat error
 * (EACCES on the directory, ENOTDIR, …) is "cannot tell" and is treated
 * as present, so the caller refuses instead of generating. */
static bool identity_file_may_exist(const char *dir, const char *name) {
    char filepath[1024];
    int n = snprintf(filepath, sizeof(filepath), "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= sizeof(filepath))
        return true;
    struct stat st;
    if (lstat(filepath, &st) == 0)
        return true;
    return errno != ENOENT;
}

int nodus_server_identity_load_or_create(const char *path, nodus_identity_t *out) {
    if (!path || !path[0] || !out)
        return -1;

    if (nodus_identity_load(path, out) == 0)
        return 0;
    /* nodus_identity_load may have read part of a key into `out` */
    nodus_identity_clear(out);

    bool pk_present = identity_file_may_exist(path, "nodus.pk");
    bool sk_present = identity_file_may_exist(path, "nodus.sk");
    if (pk_present || sk_present) {
        QGP_LOG_ERROR(LOG_TAG, "the identity at %s could not be loaded "
                      "(nodus.pk %s, nodus.sk %s) — nothing was generated or "
                      "overwritten; fix the files' permissions, or restore "
                      "BOTH nodus.pk and nodus.sk (full size) from a backup, "
                      "then start again",
                      path,
                      pk_present ? "present or unreadable" : "missing",
                      sk_present ? "present or unreadable" : "missing");
        return -1;
    }

    /* First start: neither key file exists. */
    if (nodus_identity_generate(out) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "no identity at %s and generating a new one "
                      "failed", path);
        nodus_identity_clear(out);
        return -1;
    }
    if (nodus_identity_save(out, path) != 0) {
        /* An identity that is not on disk would be replaced by another one
         * on the next start — do not run with it. */
        QGP_LOG_ERROR(LOG_TAG, "no identity at %s; generated a new one but "
                      "could not save it there — not starting (check that "
                      "the directory exists and is writable; if nodus.pk was "
                      "written before the failure, remove it before the next "
                      "start)", path);
        nodus_identity_clear(out);
        return -1;
    }
    QGP_LOG_WARN(LOG_TAG, "no identity at %s — created and saved a new one "
                 "(fingerprint %.16s…)", path, out->fingerprint);
    return 1;
}

/* nodus_server_init itself is in server/nodus_server_backends_inproc.c
 * (split S6): this file names no in-process constructor, so a binary that
 * links the IPC table (nodus-core) does not pull the in-process DHT or
 * witness objects (tests/core_linked.cmake). */
int nodus_server_init_ex(nodus_server_t *srv, const nodus_server_config_t *config,
                         const nodus_server_backends_t *be) {
    if (!srv || !config || !be) return -1;
    if (!config->require_peer_auth) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "require_peer_auth=false is refused");
        return -1;
    }
    memset(srv, 0, sizeof(*srv));
    srv->config = *config;

    /* Split S6 — the table's own admission (nodus-core: both externals or
     * nothing), before the partial-wipe gate opens or creates anything. */
    if (be->admit && be->admit(config) != 0)
        return -1;
    /* 2026-07-21 fd-leak fix: every resource acquired below is released on
     * ANY later init failure (goto fail). Before this, a mid-init failure
     * (e.g. a port bind lost to a concurrent process) leaked the already-
     * bound listen sockets for the life of the process — observed as a test
     * process holding TCP 15001 hostage after "server init failed". Flags
     * (not nodus_server_close) because close() on the zeroed structs of
     * never-initialized members would touch fd 0. */
    bool have_tcp = false, have_udp = false, have_inter = false;
#ifndef NODUS_CHANNELS_DISABLED
    bool have_chsrv = false;
#endif

    /* The start-up check on a lost chain database (nodus_partial_wipe.h),
     * before anything is opened or created. Skipped when no persistent
     * data_path is configured (dev/test). */
    if (config->data_path[0] != '\0') {
        if (nodus_server_check_partial_wipe(config->data_path) != 0) {
            return -1;
        }
    }

    /* P2P-PORT F6 — the network file's pin, checked against the chain
     * this node already holds (decision 2026-09-26-witness-port-
     * session.md "Ağ config dosyası": pin set + local chain → must equal,
     * or the node does not start). After the partial-wipe gate, so its
     * message wins on a half-wiped directory; before anything opens a
     * database or a socket. Refusing here makes main() exit 1 — a
     * witness-init failure would not (the process keeps its DHT half). */
    if (config->has_network_pin) {
        /* the witness scans config->data_path as given (nodus_witness.c
         * init), so the same directory is checked here */
        if (!be->check_pin) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "a network-file pin is set, but this "
                          "binary holds no chain database to check it against "
                          "(the pin is nodus-witness's check) — not starting");
            return -1;
        }
        if (be->check_pin(config->data_path, config->network_pin) != 0) {
            return -1;
        }
    }

    /* The DHT half, phase one: nothing is opened yet. Its host view points at
     * srv->identity, which is filled just below. */
    {
        int drc;
        if (config->storage_external) {
            /* Split S5b — the DHT is the separate nodus-storage process
             * (decision 2026-10-01-nodus-component-split items 7, 16, 19):
             * reached over <data_path>/storage.sock; nothing is dialled
             * here. A storage process that is not (yet) running only makes
             * client DHT requests answer NODUS_DHT_NO_STORAGE_MSG. */
            nodus_dht_ipc_core_t core;
            server_dht_ipc_core(srv, &core);
            drc = nodus_dht_backend_ipc_open(config->data_path, &core,
                                             &srv->dht);
            if (drc == -1)
                fprintf(stderr, "storage_external: the storage socket path "
                        "under data_path \"%s\" is unusable (too long) — not "
                        "starting\n", config->data_path);
        } else if (!be->dht_new || !be->dht_open) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "storage_external is not set, and "
                          "this binary carries no in-process DHT — not "
                          "starting");
            drc = -1;
        } else {
            nodus_dht_host_t dhost;
            nodus_server_dht_host(srv, &dhost);
            drc = be->dht_new(&dhost, &srv->dht);
        }
        if (drc == -2)
            fprintf(stderr, "Failed to allocate DHT state\n");
        if (drc != 0)
            return -1;
    }

    /* Load the identity; create one only when neither key file exists
     * (nodus_server_identity_load_or_create — an existing identity that
     * cannot be loaded is never replaced). goto fail, as for dht_open just
     * below: the DHT state from dht_new is the only thing held here. */
    if (config->identity_path[0]) {
        if (nodus_server_identity_load_or_create(config->identity_path,
                                                 &srv->identity) < 0)
            goto fail;
    } else {
        nodus_identity_generate(&srv->identity);
    }

    /* The DHT half, phase two: dht.db, its own 4002 sessions, the node. Its
     * first contacts are the persistent peers (4.9): of the network file, of
     * nodus.json, and the seeds written with an id. */
    if (config->storage_external) {
        fprintf(stderr, "STORAGE: external — served by the nodus-storage "
                "process over %s/%s\n",
                config->data_path[0] ? config->data_path : "/tmp",
                NODUS_DHT_IPC_SOCK_NAME);
    } else {
        nodus_dht_open_t dopen = {
            .data_path = config->data_path,
            .peer_port = config->peer_port ? config->peer_port
                                           : NODUS_DEFAULT_PEER_PORT,
            .first = srv->config.p2p.persistent_peers,
            .first_count = srv->config.p2p.n_persistent_peers
        };
        /* be->dht_open is non-NULL: checked with dht_new above */
        if (be->dht_open(srv->dht, &dopen) != 0)
            goto fail;
    }

    /* Init inter-node circuit table (VPN mesh Faz 1) */
    nodus_inter_circuit_table_init(&srv->inter_circuits);

    /* Init cluster membership (heartbeat, leader election) */
    nodus_cluster_init(&srv->cluster, srv);

    /* Ping-answer limiter of UDP 4000 (per-process random key). Without a
     * random key the table is unusable, so the node does not start. */
    if (nodus_udp_limit_init(&srv->udp_limit) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "UDP answer limiter: no random key");
        goto fail;
    }

    /* Init TCP transport (own epoll) */
    if (nodus_tcp_init(&srv->tcp, -1) != 0)
        goto fail;
    have_tcp = true;
    srv->tcp.on_accept = on_tcp_accept;
    srv->tcp.on_frame = on_tcp_frame;
    srv->tcp.on_disconnect = on_tcp_disconnect;
    srv->tcp.cb_ctx = srv;
    /* Client port only (BUGS.md D-17, decision 2026-10-14-kurultay-20-summary.md
     * item 4): a connection that does not read its answers is paused, then
     * closed — never left open with answers dropped. The inter-node
     * transport below sets neither. */
    srv->tcp.out_pause_bytes   = NODUS_CLIENT_OUT_PAUSE_BYTES;
    srv->tcp.out_ceiling_bytes = NODUS_CLIENT_OUT_CEILING_BYTES;
    /* Client port only (BUGS.md D-19): a full pool, or a full WebSocket
     * share, closes one connection of the newcomer's own class instead of
     * refusing the newcomer, so a few addresses holding connections cannot
     * shut everyone else out. The inter-node transport below keeps refusing. */
    srv->tcp.evict_when_full = true;

    /* Init UDP transport (own epoll — udp_poll uses non-blocking recvfrom) */
    if (nodus_udp_init(&srv->udp, -1) != 0)
        goto fail;
    have_udp = true;
    srv->udp.on_recv = nodus_server_udp_message;
    srv->udp.cb_ctx = srv;

    /* Init inter-node TCP transport (own epoll — shared epoll not possible
     * because listen socket uses NULL data.ptr as marker) */
    uint16_t peer_port = config->peer_port ? config->peer_port : NODUS_DEFAULT_PEER_PORT;
    if (peer_port == config->tcp_port) {
        fprintf(stderr, "ERROR: peer_port (%d) must differ from tcp_port (%d)\n",
                peer_port, config->tcp_port);
        goto fail;
    }
    if (nodus_tcp_init(&srv->inter_tcp, -1) != 0)
        goto fail;
    have_inter = true;
    srv->inter_tcp.on_accept     = on_inter_accept;
    srv->inter_tcp.on_connect    = on_inter_connect;
    srv->inter_tcp.on_frame      = on_inter_frame;
    srv->inter_tcp.on_disconnect = on_inter_disconnect;
    srv->inter_tcp.cb_ctx        = srv;
    srv->inter_tcp.auth_required = srv->config.require_peer_auth;
    srv->inter_tcp.auth_ctx      = &srv->identity;
    nodus_inter_session_config_t inter_cfg = {
        .identity = &srv->identity,
        .inbound_depth = NODUS_INTER_JOB_DEPTH,
        .outbound_depth = NODUS_INTER_JOB_DEPTH,
        .workers = NODUS_INTER_WORKERS,
        .status = server_inter_status, .role = server_inter_role,
        .admission_ctx = srv, .inbound_cap = NODUS_INTER_INBOUND_CAP,
        .allow_duplicate_ip = config->p2p.allow_duplicate_ip
    };
    srv->inter_session = nodus_inter_session_new(&srv->inter_tcp, &inter_cfg);
    if (!srv->inter_session) goto fail;

    /* The client port 4001 and its WebSocket entry run the same secret-
     * connection module as 4002 (approved 4001 plan 2.2 a): this node's
     * identity with ML-KEM (D5), proto_ver 4001, the chain id 4004 uses
     * (no id -> no new session), no admission by role (D8 is 4002 only),
     * no inbound cap (design Q3; the transport's own limits stay). It is
     * attached before either listener exists. Queue depth and workers: the
     * config values, or the defaults (nodus_server.h). */
    {
        uint32_t depth = config->client_session_depth
                       ? config->client_session_depth
                       : NODUS_CLIENT_SESSION_DEPTH_DEFAULT;
        uint32_t workers = config->client_session_workers
                         ? config->client_session_workers
                         : NODUS_CLIENT_SESSION_WORKERS_DEFAULT;
        nodus_inter_session_config_t client_cfg = {
            .identity = &srv->identity,
            .proto_ver = CMT_P2P_SC_PROTO_VER_4001,
            .inbound_depth = depth,
            .outbound_depth = depth,
            .workers = workers,
            .now_ms = config->client_session_now_ms,
            .now_ctx = config->client_session_now_ctx,
            .on_authenticated = client_authenticated, .auth_ctx = srv,
            .status = server_inter_status, .admission_ctx = srv
        };
        srv->client_session = nodus_inter_session_new(&srv->tcp, &client_cfg);
        if (!srv->client_session) goto fail;
    }

    /* Bind TCP (client port) */
    if (nodus_tcp_listen(&srv->tcp, config->bind_ip, config->tcp_port) != 0) {
        fprintf(stderr, "Failed to listen on TCP %s:%d (%s)\n",
                config->bind_ip, config->tcp_port, strerror(errno));
        goto fail;
    }

    /* Bind inter-node TCP (peer port) */
    if (nodus_tcp_listen(&srv->inter_tcp, config->bind_ip, peer_port) != 0) {
        fprintf(stderr, "Failed to listen on inter-node TCP %s:%d (%s)\n",
                config->bind_ip, peer_port, strerror(errno));
        goto fail;
    }

    /* WebSocket entry (decision 2026-09-25-web-wallet-nodus-send-transport):
     * a second listening socket of the CLIENT transport, 127.0.0.1 only.
     * Its connections live in srv->tcp's pool and slot space, so
     * session_for_conn, the same-identity eviction (nodus_auth.c) and
     * idle_timeout_sweep cover them without change. */
    if (config->ws_port != 0) {
        uint16_t ws_port = config->ws_port;
        if (ws_port == config->tcp_port || ws_port == peer_port ||
            ws_port == config->witness_port || ws_port == config->ch_port) {
            QGP_LOG_ERROR(LOG_TAG, "ws_port %u collides with another TCP port "
                          "(tcp %u, peer %u, witness %u, channel %u)",
                          (unsigned)ws_port, (unsigned)config->tcp_port,
                          (unsigned)peer_port, (unsigned)config->witness_port,
                          (unsigned)config->ch_port);
            goto fail;
        }
        if (nodus_tcp_ws_listen(&srv->tcp, ws_port) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to listen on WebSocket entry 127.0.0.1:%u (%s)",
                          (unsigned)ws_port, strerror(errno));
            goto fail;
        }
        QGP_LOG_INFO(LOG_TAG, "WebSocket entry listening on 127.0.0.1:%u",
                     (unsigned)srv->tcp.ws_port);
    }

    /* Channel server (TCP 4003) — DISABLED: heap corruption in ring/replication.
     * Channel system has known memory safety issues causing SIGABRT crashes.
     * Disabled until root cause is fixed. See commit history for re-enable. */
#ifndef NODUS_CHANNELS_DISABLED
    /* The channel server reads the in-process DHT's state directly
     * (nodus_dht_backend_inproc_state, here and in ch_dht_put_signed /
     * ch_startup_rejoin / the run loop) — there is none with
     * storage_external. */
    if (config->storage_external) {
        fprintf(stderr, "ERROR: the channel server needs the in-process DHT; "
                "it cannot run with storage_external\n");
        goto fail;
    }
    if (nodus_channel_server_init(&srv->ch_server) != 0)
        goto fail;
    have_chsrv = true;

    /* The channel server shares the in-process DHT's channels.db and ring */
    srv->ch_server.ch_store = &nodus_dht_backend_inproc_state(srv->dht)->ch_store;
    srv->ch_server.ring = &nodus_dht_backend_inproc_state(srv->dht)->ring;
    srv->ch_server.identity = &srv->identity;
    const char *ch_self_ip = config->external_ip[0] ? config->external_ip : config->bind_ip;
    snprintf(srv->ch_server.self_ip, sizeof(srv->ch_server.self_ip), "%s", ch_self_ip);

    uint16_t ch_port = config->ch_port ? config->ch_port : NODUS_DEFAULT_CH_PORT;
    if (ch_port == config->tcp_port || ch_port == peer_port) {
        fprintf(stderr, "ERROR: ch_port (%d) must differ from tcp_port (%d) and peer_port (%d)\n",
                ch_port, config->tcp_port, peer_port);
        goto fail;
    }
    if (nodus_channel_server_listen(&srv->ch_server, config->bind_ip, ch_port) != 0) {
        fprintf(stderr, "Failed to listen on channel TCP %s:%d (%s)\n",
                config->bind_ip, ch_port, strerror(errno));
        goto fail;
    }

    nodus_ch_replication_init(&srv->ch_replication, &srv->ch_server);
    nodus_ch_ring_init(&srv->ch_ring, &srv->ch_server);

    srv->ch_server.on_post = ch_on_post_callback;
    srv->ch_server.cb_ctx = srv;
    srv->ch_server.dht_put_signed = ch_dht_put_signed;
    srv->ch_server.dht_ctx = srv;
    srv->ch_server.ch_ring_ptr = &srv->ch_ring;
    srv->ch_server.ch_replication_ptr = &srv->ch_replication;
#else
    fprintf(stderr, "  Channels: DISABLED (NODUS_CHANNELS_DISABLED)\n");
#endif

    /* The witness port (4004) — P2P-PORT F5: it is opened by the
     * witness's p2p host (nodus_witness_p2p_new, from nodus_witness_init
     * below), not by a nodus_tcp transport; only the port-collision check
     * stays here. */
    uint16_t witness_port = config->witness_port ? config->witness_port : NODUS_DEFAULT_WITNESS_PORT;
#ifndef NODUS_CHANNELS_DISABLED
    if (witness_port == config->tcp_port || witness_port == peer_port || witness_port == ch_port) {
        fprintf(stderr, "ERROR: witness_port (%d) must differ from tcp_port (%d), "
                "peer_port (%d), and ch_port (%d)\n",
                witness_port, config->tcp_port, peer_port, ch_port);
        goto fail;
    }
#else
    if (witness_port == config->tcp_port || witness_port == peer_port) {
        fprintf(stderr, "ERROR: witness_port (%d) must differ from tcp_port (%d) "
                "and peer_port (%d)\n",
                witness_port, config->tcp_port, peer_port);
        goto fail;
    }
#endif

    /* Bind UDP */
    if (nodus_udp_bind(&srv->udp, config->bind_ip, config->udp_port) != 0) {
        fprintf(stderr, "Failed to bind UDP %s:%d (%s)\n",
                config->bind_ip, config->udp_port, strerror(errno));
        goto fail;
    }

    /* Add seed nodes to cluster.
     * Seeds don't have node_ids yet — they'll be discovered via PING/PONG.
     * For now, create placeholder node_ids from the seed's ENDPOINT. The
     * real node_id will be learned when the seed responds to our PING.
     *
     * O15B.1 — the placeholder used to be a hash of the IP STRING alone,
     * while nodus_cluster_add_peer deduplicates on the id. Every seed on
     * a shared address therefore collapsed onto one peer, and six of the
     * harness's seven seeds were dropped without a word. Downstream that
     * left one Kademlia routing entry and a DHT replication fan-out of
     * one, which is what stranded a joining witness in bootstrap
     * DISCOVER (nodus/BUGS.md). Keyed by ip:udp_port the seeds stay
     * distinct.
     *
     * A node is also NOT its own seed. The Stage F harness — and any
     * co-located deployment — hands every node the full seed list,
     * itself included; without this skip the node registers a phantom
     * peer for its own address, heartbeats itself, and injects a
     * placeholder-id entry for itself into its own routing table, where
     * it consumes a replication slot forever (nodus_cluster_on_pong,
     * which answers only to the ping it sent, rewrites the cluster row's
     * id but never the routing entry). */
    {
        const char *self_ip = config->external_ip[0] ? config->external_ip
                                                     : config->bind_ip;
        for (int i = 0; i < config->seed_count; i++) {
            if (config->seed_ports[i] == config->udp_port &&
                strcmp(config->seed_nodes[i], self_ip) == 0) {
                fprintf(stderr,
                        "CLUSTER: skipping own address %s:%u in seed list\n",
                        config->seed_nodes[i],
                        (unsigned)config->seed_ports[i]);
                continue;
            }
            nodus_key_t seed_id;
            nodus_cluster_seed_placeholder_id(config->seed_nodes[i],
                                              config->seed_ports[i],
                                              &seed_id);
            nodus_cluster_add_peer(&srv->cluster, &seed_id,
                                  config->seed_nodes[i],
                                  config->seed_ports[i],
                                  config->seed_ports[i] + 2);  /* Peer TCP = UDP + 2 */
        }
    }

    /* Initialize witness module (all nodes are automatic witnesses),
     * in this process, through the chain backend. Its host view is this
     * server's identity, config and session table
     * (nodus_server_witness_host). */
    int wrc;
    if (config->witness_external) {
        /* Split S3 — the witness is the separate nodus-witness process
         * (decision 2026-10-01-nodus-component-split items 5, 19, 20):
         * this server opens no port 4004 and no chain database; it
         * reaches the witness over <data_path>/witness.sock. Nothing is
         * dialled here — a witness that is not (yet) running only makes
         * `dnac_*` requests answer NODUS_CHAIN_NO_WITNESS_MSG. */
        wrc = nodus_chain_backend_ipc_open(config->data_path, &srv->chain);
        if (wrc == -1) {
            fprintf(stderr, "witness_external: the witness socket path "
                    "under data_path \"%s\" is unusable (too long) — not "
                    "starting\n", config->data_path);
            goto fail;
        }
        if (wrc == 0)
            fprintf(stderr, "WITNESS: external — served by the nodus-witness "
                    "process over %s/%s\n",
                    config->data_path[0] ? config->data_path : "/tmp",
                    NODUS_WITNESS_IPC_SOCK_NAME);
    } else if (!be->chain_open) {
        /* Refused, not degraded: the degraded path below is for a witness
         * that failed to start, not for a binary that has none. */
        QGP_LOG_ERROR(LOG_TAG, "%s", "witness_external is not set, and this "
                      "binary carries no in-process witness — not starting");
        goto fail;
    } else {
        nodus_witness_host_t whost;
        nodus_server_witness_host(srv, &whost);
        wrc = be->chain_open(&whost, &config->witness, &srv->chain);
    }
    if (wrc == -2) {
        fprintf(stderr, "Failed to allocate witness context\n");
        goto fail;
    }
    if (wrc != 0) {

        /* ── O15L Faz 2 — A DEGRADED NODE SAYS SO, LOUDLY ─────────────
         *
         * This used to be two lines — "Witness module init failed" and
         * "WARNING: running without witness module" — and neither said
         * what it COSTS. A reader had to already know that the witness
         * module is the consensus role to understand that the node just
         * stopped validating blocks, voting and certifying, and would go
         * on serving DHT traffic as if nothing had happened. In a journal
         * full of startup chatter that is indistinguishable from noise.
         *
         * The process deliberately does NOT exit. nodus is dual-role, and
         * the DHT half is fine; killing it to retire the witness half
         * costs a working service for nothing. Worse, exiting is not free
         * even for the witness half: nodus/deploy/nodus.service carries
         * Restart=on-failure with StartLimitBurst=3 and
         * StartLimitIntervalSec=300, so three exits inside five minutes
         * leave the unit permanently stopped — the failure mode a
         * transient database fault must not be able to cause. The
         * witness-less mode is safe, not latent — but NOT because every
         * call site is guarded, which is what this comment used to claim
         * and is false. P2P-PORT F5: the two tier-3 dispatch sites this
         * paragraph used to describe are deleted — a witness-less node
         * opens no port 4004 at all (its p2p host lives inside the
         * witness), and the client port refuses `w_*` methods regardless.
         *
         * The periodic nodus_witness_tick call in the server loop is
         * guarded by `if (srv->chain)` AND NULL-checks its own argument
         * (`if (!witness || !witness->running) return;`), so that one is
         * safe from either side.
         *
         * fprintf(stderr) rather than QGP_LOG_ERROR matches the block
         * this replaces and the adjacent init logging (this file uses
         * both); the witness module logs exclusively this way, so the
         * WITNESS lines this message points at are interleaved with it in
         * the journal rather than filtered separately. */
        fprintf(stderr,
            "ERROR: WITNESS MODULE INIT FAILED — THIS NODE IS RUNNING "
            "DEGRADED\n");
        fprintf(stderr,
            "ERROR:   consensus: NOT PARTICIPATING. This node validates no "
            "block, casts no vote,\n"
            "ERROR:              signs no certificate and produces no "
            "block for as long as it runs.\n");
        fprintf(stderr,
            "ERROR:   DHT:       unaffected — Kademlia, storage and client "
            "service continue.\n");
        fprintf(stderr,
            "ERROR:   cause:     named in the WITNESS lines above — a chain "
            "database that is\n"
            "ERROR:              PRESENT but unusable (with its sqlite "
            "fault), a refused startup\n"
            "ERROR:              gate, or an unmet bootstrap "
            "precondition.\n");
        fprintf(stderr,
            "ERROR:   action:    the process is NOT exiting on purpose "
            "(nodus.service would stop\n"
            "ERROR:              the unit after 3 restarts in 300 s, "
            "retiring the DHT role too).\n"
            "ERROR:              Fix the database, then restart this "
            "node.\n");
    }

    /* The genesis marker: "this node has had a chain". Written here, on every
     * start that finds one open, and not where a chain is first made: the
     * offline genesis derivation and a joiner build in a scratch directory
     * (nodus_witness_v2_join.c), whose own marker is discarded with it. A node
     * whose chain opens later — it joins while running, or its witness is
     * another process that has not answered yet — is served by
     * nodus_server_run. A failed write is not fatal, but loud, and tried
     * again. */
    server_arm_genesis_marker(srv);

    nodus_server_inter_chain_refresh(srv);
    return 0;

fail:
    /* Release everything acquired before the failure — a caller retry (or a
     * failed test process kept alive by its harness) must not keep ports or
     * DB handles hostage. Flag-guarded: never touches a member whose _init
     * did not run (zeroed struct fds would alias fd 0). */
#ifndef NODUS_CHANNELS_DISABLED
    if (have_chsrv) nodus_channel_server_close(&srv->ch_server);
#endif
    if (have_inter) nodus_tcp_close(&srv->inter_tcp);
    nodus_inter_session_free(srv->inter_session);
    srv->inter_session = NULL;
    if (have_udp) nodus_udp_close(&srv->udp);
    if (have_tcp) nodus_tcp_close(&srv->tcp);
    nodus_inter_session_free(srv->client_session);
    srv->client_session = NULL;
    /* The DHT: what it opened */
    srv->dht->ops->close(srv->dht);
    srv->dht = NULL;
    nodus_identity_clear(&srv->identity);
    return -1;
}

int nodus_server_run(nodus_server_t *srv) {
    if (!srv) return -1;

    /* A stop that already arrived must not be resurrected. `running` is
     * set below, so a SIGTERM delivered while nodus_server_init() was
     * still working (storage migration, VACUUM, identity generation)
     * would be overwritten here and the process would then ignore the
     * signal forever — it never blocks long enough to be interrupted
     * again, it just polls. See stop_requested in nodus_server.h. */
    if (srv->stop_requested) {
        fprintf(stderr, "Nodus: stop requested during init — not starting\n");
        return 0;
    }

    srv->running = true;
    srv->start_time = (uint64_t)time(NULL);

    fprintf(stderr, "Nodus v%s running\n", NODUS_VERSION_STRING);
    fprintf(stderr, "  Identity: %s\n", srv->identity.fingerprint);
    fprintf(stderr, "  TCP port: %d\n", srv->tcp.port);
    fprintf(stderr, "  Peer port: %d\n", srv->inter_tcp.port);
    if (srv->config.witness_external) {
        /* Split S3: port 4004 belongs to the nodus-witness process, which
         * logs its own "Witness port" line. */
        fprintf(stderr, "  Witness port: external (nodus-witness)\n");
    } else {
        bool wport_opened = false;
        int wport = srv->chain
                  ? srv->chain->ops->listen_port(srv->chain, &wport_opened) : 0;
        fprintf(stderr, "  Witness port: %d%s\n",
                wport, wport_opened ? "" : " (not opened)");
    }
#ifndef NODUS_CHANNELS_DISABLED
    fprintf(stderr, "  Channel port: %d\n", srv->ch_server.port);
#endif
    fprintf(stderr, "  UDP port: %d\n", srv->udp.port);
    if (srv->config.storage_external)
        fprintf(stderr, "  Storage: external (nodus-storage)\n");
    /* nodus-core (witness and storage external) and the combined
     * nodus-server both start here. */
    nodus_node_status_warn_clock((srv->config.witness_external ||
                                  srv->config.storage_external)
                                 ? "nodus-core" : "nodus-server");

    while (srv->running && !srv->stop_requested) {
        /* Read budget: while either transport has connections left on its
         * pending-read list, neither poll may block — nodus_tcp_poll waits
         * 0 ms only for its OWN list, so the sibling's 50 ms wait would
         * delay that input. Re-evaluated before each call: the first poll
         * can fill or empty a list. The UDP socket is not in either epoll:
         * when the last nodus_udp_poll() stopped at its read budget,
         * neither poll may block either, or queued datagrams would wait
         * up to 2 x 50 ms per budget. The chain backend's own transport
         * counts too (split S3: the IPC backend's Unix socket, polled
         * 0 ms from its tick); the in-process backend always answers
         * false, so the combined binary's timings are unchanged. The DHT
         * backend's likewise (S4: in-process, always false). */
        int poll_ms = (nodus_tcp_read_pending(&srv->tcp) ||
                       nodus_tcp_read_pending(&srv->inter_tcp) ||
                       nodus_udp_read_pending(&srv->udp) ||
                       srv->dht->ops->read_pending(srv->dht) ||
                       (srv->chain &&
                        srv->chain->ops->read_pending(srv->chain))) ? 0 : 50;

        /* Poll client TCP events (plain port and, when enabled, the
         * WebSocket entry — same transport) */
        nodus_tcp_poll(&srv->tcp, poll_ms);

        /* WebSocket entry: close Upgrades not finished within
         * NODUS_WS_HANDSHAKE_TIMEOUT_S. Local connection housekeeping only. */
        if (srv->tcp.ws_listen_fd >= 0)
            nodus_tcp_ws_sweep(&srv->tcp, nodus_time_now());

        /* Poll inter-node TCP events */
        poll_ms = (nodus_tcp_read_pending(&srv->tcp) ||
                   nodus_tcp_read_pending(&srv->inter_tcp) ||
                   nodus_udp_read_pending(&srv->udp) ||
                   srv->dht->ops->read_pending(srv->dht) ||
                   (srv->chain &&
                    srv->chain->ops->read_pending(srv->chain))) ? 0 : 50;
        nodus_tcp_poll(&srv->inter_tcp, poll_ms);

        /* The witness port 4004 (the p2p host) is polled inside
         * nodus_witness_tick() */

#ifndef NODUS_CHANNELS_DISABLED
        /* Poll new channel server (TCP 4003) */
        nodus_channel_server_poll(&srv->ch_server, 50);
#endif

        /* Process any pending UDP datagrams */
        nodus_udp_poll(&srv->udp);

        /* Cluster: send heartbeats, check peer health */
        nodus_cluster_tick(&srv->cluster);

        /* CRIT-4: Disconnect idle TCP connections */
        idle_timeout_sweep(srv);

        /* Witness: the 4004 p2p host and the consensus lane */
        if (srv->chain)
            srv->chain->ops->tick(srv->chain);
        nodus_server_inter_chain_refresh(srv);

        /* The genesis marker of a chain that opened after init, looked at once
         * a second until it is written. */
        if (!srv->genesis_marker_armed) {
            uint64_t now_s = nodus_time_now();
            if (now_s != srv->last_marker_check) {
                srv->last_marker_check = now_s;
                server_arm_genesis_marker(srv);
            }
        }

#ifndef NODUS_CHANNELS_DISABLED
        /* Channel server tick: heartbeat send/check */
        {
            uint64_t now_ms = nodus_time_now_ms();
            nodus_channel_server_tick(&srv->ch_server, now_ms);

            /* Channel replication: retry hinted handoff (every 30s) */
            nodus_ch_replication_retry(&srv->ch_replication, now_ms);

            /* Channel ring management: check heartbeat timeouts (every 5s) */
            nodus_ch_ring_tick(&srv->ch_ring, now_ms);

            /* One-shot channel startup rejoin: scan channels.db, re-track,
             * send ring_rejoin to peers once hashring has ≥2 members */
            if (!srv->ch_startup_done &&
                nodus_dht_backend_inproc_state(srv->dht)->ring.count >= 2) {
                srv->ch_startup_done = true;
                ch_startup_rejoin(srv);
            }
        }
#endif

        /* Presence: expire stale entries + broadcast local list to peers */
        nodus_presence_tick(srv);

        /* The DHT's own work: its sessions, lookups, republish and expiry, or
         * the socket to nodus-storage. */
        srv->dht->ops->tick(srv->dht);

        /* Phase 1 visibility: per-peer send counter dump (every 5 min) */
        dht_send_stats_dump(srv);
    }

    return 0;
}

void nodus_server_stop(nodus_server_t *srv) {
    if (!srv) return;
    /* Latch FIRST: nodus_server_run() consults stop_requested before it
     * sets running, so a stop delivered during init is not lost. */
    srv->stop_requested = 1;
    srv->running = false;
}

void nodus_server_close(nodus_server_t *srv) {
    if (!srv) return;

    /* NULL after a failed init (released there). */
    if (srv->dht)
        srv->dht->ops->stop(srv->dht);

    if (srv->chain) {
        srv->chain->ops->close(srv->chain);
        srv->chain = NULL;
    }

#ifndef NODUS_CHANNELS_DISABLED
    nodus_channel_server_close(&srv->ch_server);
#endif
    nodus_tcp_close(&srv->tcp);
    nodus_inter_session_free(srv->client_session);
    srv->client_session = NULL;
    nodus_tcp_close(&srv->inter_tcp);
    nodus_inter_session_free(srv->inter_session);
    srv->inter_session = NULL;
    nodus_udp_close(&srv->udp);
    /* The DHT: its store, its own sessions */
    if (srv->dht) {
        srv->dht->ops->close(srv->dht);
        srv->dht = NULL;
    }
    nodus_identity_clear(&srv->identity);
}
