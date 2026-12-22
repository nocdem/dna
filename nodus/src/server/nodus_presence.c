/**
 * Nodus — Server-Side Presence Table
 *
 * Tracks connected clients locally and across the cluster via p_sync.
 * Single-threaded (called from server event loop only).
 *
 * @file nodus_presence.c
 */

#include "server/nodus_presence.h"
#include "server/nodus_server.h"
#include "protocol/nodus_tier2.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include "crypto/utils/qgp_log.h"
#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */

#define LOG_TAG "NODUS_PRESENCE"

/* ── Dial backoff (S5a review F5; pure, see nodus_presence.h) ─────── */

uint64_t nodus_presence_backoff_delay(uint32_t fail_count) {
    if (fail_count == 0) return 0;
    uint64_t d = NODUS_PRESENCE_BACKOFF_BASE_SEC;
    for (uint32_t i = 1; i < fail_count && d < NODUS_PRESENCE_BACKOFF_MAX_SEC; i++)
        d <<= 1;
    return d > NODUS_PRESENCE_BACKOFF_MAX_SEC ? NODUS_PRESENCE_BACKOFF_MAX_SEC : d;
}

static int backoff_find(const nodus_presence_backoff_table_t *t, const char *ip,
                        uint16_t port, const nodus_key_t *node_id) {
    for (int i = 0; i < NODUS_PRESENCE_BACKOFF_SLOTS; i++) {
        const nodus_presence_backoff_t *e = &t->slots[i];
        if (e->used && e->port == port && strcmp(e->ip, ip) == 0 &&
            nodus_key_cmp(&e->node_id, node_id) == 0)
            return i;
    }
    return -1;
}

bool nodus_presence_backoff_allows(const nodus_presence_backoff_table_t *t,
                                   const char *ip, uint16_t port,
                                   const nodus_key_t *node_id, uint64_t now) {
    if (!t || !ip || !node_id) return true;
    int i = backoff_find(t, ip, port, node_id);
    return i < 0 || now >= t->slots[i].next_try;
}

void nodus_presence_backoff_record(nodus_presence_backoff_table_t *t,
                                   const char *ip, uint16_t port,
                                   const nodus_key_t *node_id, uint64_t now) {
    if (!t || !ip || !node_id) return;
    int i = backoff_find(t, ip, port, node_id);
    if (i < 0) {
        /* A free slot, else the entry closest to its retry (lowest index on
         * a tie) — deterministic, no clock beyond `now`. */
        int victim = -1;
        for (int s = 0; s < NODUS_PRESENCE_BACKOFF_SLOTS; s++) {
            if (!t->slots[s].used) { victim = s; break; }
            if (victim < 0 || t->slots[s].next_try < t->slots[victim].next_try)
                victim = s;
        }
        i = victim;
        nodus_presence_backoff_t *e = &t->slots[i];
        memset(e, 0, sizeof(*e));
        e->node_id = *node_id;
        snprintf(e->ip, sizeof(e->ip), "%s", ip);
        e->port = port;
        e->used = true;
    }
    nodus_presence_backoff_t *e = &t->slots[i];
    if (e->fail_count < UINT32_MAX) e->fail_count++;
    e->next_try = now + nodus_presence_backoff_delay(e->fail_count);
}

void nodus_presence_backoff_clear(nodus_presence_backoff_table_t *t,
                                  const char *ip, uint16_t port,
                                  const nodus_key_t *node_id) {
    if (!t || !ip || !node_id) return;
    int i = backoff_find(t, ip, port, node_id);
    if (i >= 0) memset(&t->slots[i], 0, sizeof(t->slots[i]));
}

/* ── Internal helpers ─────────────────────────────────────────────── */

static int find_entry(nodus_presence_table_t *tbl, const nodus_key_t *fp,
                        uint8_t peer_index) {
    for (int i = 0; i < tbl->count; i++) {
        if (tbl->entries[i].active &&
            tbl->entries[i].peer_index == peer_index &&
            nodus_key_cmp(&tbl->entries[i].client_fp, fp) == 0)
            return i;
    }
    return -1;
}

static int find_any(nodus_presence_table_t *tbl, const nodus_key_t *fp) {
    for (int i = 0; i < tbl->count; i++) {
        if (tbl->entries[i].active &&
            nodus_key_cmp(&tbl->entries[i].client_fp, fp) == 0)
            return i;
    }
    return -1;
}

static int find_inactive(nodus_presence_table_t *tbl, const nodus_key_t *fp) {
    int best = -1;
    uint64_t best_ts = 0;
    for (int i = 0; i < tbl->count; i++) {
        if (!tbl->entries[i].active && tbl->entries[i].last_seen > 0 &&
            nodus_key_cmp(&tbl->entries[i].client_fp, fp) == 0) {
            if (tbl->entries[i].last_seen > best_ts) {
                best = i;
                best_ts = tbl->entries[i].last_seen;
            }
        }
    }
    return best;
}

static int alloc_slot(nodus_presence_table_t *tbl) {
    /* Reuse inactive slot that has no last_seen (fully expired/unused) */
    for (int i = 0; i < tbl->count; i++) {
        if (!tbl->entries[i].active && tbl->entries[i].last_seen == 0)
            return i;
    }
    /* Append */
    if (tbl->count < NODUS_PRESENCE_MAX_ENTRIES)
        return tbl->count++;
    /* Last resort: reuse oldest inactive slot */
    int oldest = -1;
    uint64_t oldest_ts = UINT64_MAX;
    for (int i = 0; i < tbl->count; i++) {
        if (!tbl->entries[i].active && tbl->entries[i].last_seen < oldest_ts) {
            oldest = i;
            oldest_ts = tbl->entries[i].last_seen;
        }
    }
    return oldest;
}

/* ── Public API ───────────────────────────────────────────────────── */

void nodus_presence_add_local(struct nodus_server *srv, const nodus_key_t *fp) {
    if (!srv || !fp) return;
    nodus_presence_table_t *tbl = &srv->presence;

    /* Already exists as local active? Just update timestamp */
    int idx = find_entry(tbl, fp, 0);
    if (idx >= 0) {
        tbl->entries[idx].last_seen = nodus_time_now();
        return;
    }

    /* Reuse inactive entry for same fingerprint (reconnect scenario) */
    idx = find_inactive(tbl, fp);
    if (idx < 0)
        idx = alloc_slot(tbl);
    if (idx < 0) return;  /* Table full */

    tbl->entries[idx].client_fp = *fp;
    tbl->entries[idx].peer_index = 0;
    tbl->entries[idx].last_seen = nodus_time_now();
    tbl->entries[idx].active = true;
}

void nodus_presence_remove_local(struct nodus_server *srv, const nodus_key_t *fp) {
    if (!srv || !fp) return;
    nodus_presence_table_t *tbl = &srv->presence;

    int idx = find_entry(tbl, fp, 0);
    if (idx >= 0) {
        tbl->entries[idx].last_seen = nodus_time_now();
        tbl->entries[idx].active = false;
    }
}

void nodus_presence_merge_remote(struct nodus_server *srv, const nodus_key_t *fps,
                                   int count, uint8_t peer_index) {
    if (!srv || !fps || peer_index == 0) return;
    nodus_presence_table_t *tbl = &srv->presence;
    uint64_t now = nodus_time_now();

    for (int i = 0; i < count; i++) {
        int idx = find_entry(tbl, &fps[i], peer_index);
        if (idx >= 0) {
            tbl->entries[idx].last_seen = now;
        } else {
            idx = alloc_slot(tbl);
            if (idx < 0) return;  /* Table full */
            tbl->entries[idx].client_fp = fps[i];
            tbl->entries[idx].peer_index = peer_index;
            tbl->entries[idx].last_seen = now;
            tbl->entries[idx].active = true;
        }
    }
}

bool nodus_presence_is_online(struct nodus_server *srv, const nodus_key_t *fp,
                                uint8_t *peer_index_out) {
    if (!srv || !fp) return false;
    int idx = find_any(&srv->presence, fp);
    if (idx >= 0) {
        if (peer_index_out)
            *peer_index_out = srv->presence.entries[idx].peer_index;
        return true;
    }
    return false;
}

int nodus_presence_query_batch(struct nodus_server *srv, const nodus_key_t *fps,
                                 int fp_count, bool *online_out, uint8_t *peers_out,
                                 uint64_t *last_seen_out) {
    if (!srv || !fps || !online_out) return -1;

    int online_count = 0;
    for (int i = 0; i < fp_count; i++) {
        uint8_t pi = 0;
        online_out[i] = nodus_presence_is_online(srv, &fps[i], &pi);
        if (peers_out)
            peers_out[i] = pi;
        if (online_out[i]) {
            online_count++;
            if (last_seen_out) {
                int idx = find_any(&srv->presence, &fps[i]);
                last_seen_out[i] = (idx >= 0) ? srv->presence.entries[idx].last_seen : 0;
            }
        } else if (last_seen_out) {
            int idx = find_inactive(&srv->presence, &fps[i]);
            last_seen_out[i] = (idx >= 0) ? srv->presence.entries[idx].last_seen : 0;
        }
    }
    return online_count;
}

void nodus_presence_expire(struct nodus_server *srv, uint64_t now) {
    if (!srv) return;
    nodus_presence_table_t *tbl = &srv->presence;

    for (int i = 0; i < tbl->count; i++) {
        if (!tbl->entries[i].active) continue;
        /* Only expire remote entries */
        if (tbl->entries[i].peer_index == 0) continue;
        if (now - tbl->entries[i].last_seen > NODUS_PRESENCE_REMOTE_TTL)
            tbl->entries[i].active = false;
    }
}

int nodus_presence_get_local(struct nodus_server *srv, nodus_key_t *fps_out,
                               int max_count) {
    if (!srv || !fps_out) return 0;
    nodus_presence_table_t *tbl = &srv->presence;

    int n = 0;
    for (int i = 0; i < tbl->count && n < max_count; i++) {
        if (tbl->entries[i].active && tbl->entries[i].peer_index == 0)
            fps_out[n++] = tbl->entries[i].client_fp;
    }
    return n;
}

/* ── Tick: expire + broadcast ─────────────────────────────────────── */

/* Broadcast buffer: 7-byte frame header + CBOR payload.
 * Max payload: 5(header) + 64*2048 fps ≈ 131KB.
 * We cap at 256 fps per sync = ~16KB. */
#define PRESENCE_SYNC_MAX_FPS  256

/* Max routing table peers: 512 buckets × K entries */
#define PRESENCE_MAX_PEERS     (NODUS_BUCKETS * NODUS_K)

void nodus_presence_tick(struct nodus_server *srv) {
    if (!srv) return;

    uint64_t now = nodus_time_now();

    /* Expire stale remote entries */
    nodus_presence_expire(srv, now);

    /* Sync to peers every NODUS_PRESENCE_SYNC_SEC */
    if (now - srv->presence.last_sync < NODUS_PRESENCE_SYNC_SEC)
        return;
    srv->presence.last_sync = now;

    /* Collect local fingerprints */
    nodus_key_t local_fps[PRESENCE_SYNC_MAX_FPS];
    int local_count = nodus_presence_get_local(srv, local_fps, PRESENCE_SYNC_MAX_FPS);
    if (local_count == 0)
        return;

    /* Encode p_sync message */
    uint8_t sync_buf[32768];
    size_t sync_len = 0;
    if (nodus_t2_presence_sync(0, local_fps, local_count,
                                 sync_buf, sizeof(sync_buf), &sync_len) != 0)
        return;

    /* HIGH-4: Heap-allocate peer array to avoid a large stack allocation.
     * The routing table is the DHT's: its contacts come through the DHT
     * backend. */
    nodus_dht_peer_addr_t *peers = malloc(sizeof(nodus_dht_peer_addr_t) *
                                          PRESENCE_MAX_PEERS);
    if (!peers) return;
    int peer_count = srv->dht->ops->routing_snapshot(srv->dht, peers,
                                                     PRESENCE_MAX_PEERS);

    /* Send to all peers in routing table using persistent connections.
     * Non-blocking connect: data is buffered in write buffer and flushed
     * by the event loop once the connection completes (handle_connect_complete
     * sets EPOLLOUT when wlen > wpos). Connection stays in pool for reuse.
     *
     * Auth is handled automatically: on_inter_connect sends hello,
     * nodus_tcp_send gates messages until auth completes (AUTH_OK).
     *
     * Dial pacing (S5a review F5, nodus_presence.h): a fresh dial is made
     * only when the key is out of backoff and fewer than
     * NODUS_PRESENCE_DIAL_CAP fresh dials were made this tick; an
     * established conn clears the key's backoff. */
    nodus_presence_backoff_table_t *bt = &srv->presence.dial_backoff;
    int sent = 0, dials = 0, backed_off = 0, capped = 0;
    for (int i = 0; i < peer_count; i++) {
        nodus_dht_peer_addr_t *peer = &peers[i];
        if (peer->tcp_port == 0) continue;

        /* Find or dial, the routing entry's node_id pinned as the expected
         * peer (decision item 30) — an unpinned dial is refused at auth_ok
         * ("cannot pin, refusing"). */
        nodus_tcp_conn_t *pconn = nodus_server_inter_find(
            srv, peer->ip, peer->tcp_port, &peer->node_id);
        if (pconn) {
            if (pconn->state == NODUS_CONN_CONNECTED &&
                (!pconn->auth_required || pconn->auth_state == NODUS_CONN_AUTH_OK))
                nodus_presence_backoff_clear(bt, peer->ip, peer->tcp_port,
                                             &peer->node_id);
        } else {
            if (!nodus_presence_backoff_allows(bt, peer->ip, peer->tcp_port,
                                               &peer->node_id, now)) {
                backed_off++;
                continue;
            }
            if (dials >= NODUS_PRESENCE_DIAL_CAP) {
                capped++;
                continue;
            }
            dials++;
            nodus_presence_backoff_record(bt, peer->ip, peer->tcp_port,
                                          &peer->node_id, now);
            pconn = nodus_server_inter_dial(
                srv, peer->ip, peer->tcp_port, &peer->node_id);
            if (!pconn) continue;
        }

        if (nodus_tcp_send(pconn, sync_buf, sync_len) == 0)
            sent++;
    }

    if (sent > 0 || peer_count > 0)
        fprintf(stderr, "P_SYNC: broadcast %d local fps to %d/%d routing peers\n",
                local_count, sent, peer_count);
    if (backed_off > 0 || capped > 0)
        QGP_LOG_INFO(LOG_TAG, "P_SYNC: %d new dials, %d peers in dial backoff, "
                     "%d over the per-tick cap of %d (next tick)",
                     dials, backed_off, capped, NODUS_PRESENCE_DIAL_CAP);

    /* Clean up stale outgoing p_sync connections: disconnect a connection
     * this node dialled whose IP is no longer in the routing table.
     * A connection a peer opened is not this node's to clean up: every role
     * holder may ask this node over it, whether or not this node has it in its
     * own table, and closing it would cut a DHT request off. The idle sweep
     * ends it when nothing is said on it. Nor is one to a cluster member:
     * circuits go over those (nodus_server.c handle_t2_circ_open). */
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
        nodus_tcp_conn_t *c = srv->inter_tcp.pool[i];
        if (!c || !c->is_nodus || !c->auth_initiated_by_us) continue;

        bool found = false;
        for (int p = 0; p < srv->cluster.peer_count && !found; p++)
            found = strcmp(srv->cluster.peers[p].ip, c->ip) == 0;
        for (int p = 0; p < peer_count; p++) {
            if (strcmp(peers[p].ip, c->ip) == 0) {
                found = true;
                break;
            }
        }
        if (!found) {
            fprintf(stderr, "P_SYNC: closing stale connection to %s:%d\n",
                    c->ip, c->port);
            nodus_tcp_disconnect((nodus_tcp_t *)&srv->inter_tcp, c);
        }
    }

    free(peers);
}
