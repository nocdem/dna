/**
 * Nodus — Circuit Latency Probe (PQ-VoIP Faz 0, netem characterization)
 *
 * NOT a ctest. A manual measurement harness for the council's 2nd kill-criterion:
 * how does the existing TCP circuit relay behave for a paced real-time audio
 * stream under emulated packet loss / jitter?
 *
 * Two in-process nodus servers on 127.0.0.1 (same topology as
 * test_circuit_cross_live). User1 on server A opens an E2E circuit to User2 on
 * server B, then sends N small frames (≈one 20 ms Opus frame) at a fixed
 * interval. Each frame carries [seq, send-timestamp]; the receiver stamps
 * arrival with the same CLOCK_MONOTONIC, so true ONE-WAY latency is measured
 * (both endpoints share this process's clock).
 *
 * Run it INSIDE a network namespace with netem on that namespace's own `lo`
 * (see tests/run_circuit_netem.sh) so the host loopback is untouched. Over TCP,
 * emulated loss surfaces as latency spikes (head-of-line blocking), not dropped
 * frames — so the p95 / max one-way latency, not frame loss, is the signal.
 *
 * KILL-CRITERION (pre-registered): p95 one-way > 250 ms ⇒ TCP-MVP is not viable,
 * promote the UDP fast path (Faz C) ahead of libopus MVP work.
 */

#include "server/nodus_server.h"
#include "nodus/nodus.h"
#include "nodus/nodus_types.h"
#include "crypto/nodus_identity.h"
#include "consensus/nodus_cluster.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <pthread.h>
#include <time.h>

/* ── Probe parameters (env-overridable) ─────────────────────────── */
#define DEF_FRAMES      500      /* number of frames to send                */
#define DEF_INTERVAL_MS 20       /* pacing: one 20 ms Opus frame per tick    */
#define DEF_FRAME_BYTES 160      /* ≈ Opus 20 ms @ ~64 kbps                   */
#define KILL_P95_MS     250      /* pre-registered kill threshold            */
#define MAX_FRAMES      20000

static long env_long(const char *k, long dflt) {
    const char *v = getenv(k);
    if (!v || !*v) return dflt;
    long n = strtol(v, NULL, 10);
    return n > 0 ? n : dflt;
}
static uint64_t now_ns(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

/* ── Server threads (mirror test_circuit_cross_live) ────────────── */
static nodus_server_t srv_a, srv_b;
/* Admission fixture, as in test_circuit_cross_live: both nodes report the
 * same test chain and a validator role. No protocol constants change.
 * Build flags: none beyond the normal target (also ASan/UBSan); environment:
 * existing PROBE_* controls. Temporary server dirs are removed on teardown.
 * Latency still requires a real admitted session and received circuit data.
 * Fixed ports overlap test_circuit_cross_live: run this probe separately. */
static void fixture_tick(nodus_chain_backend_t *b) { (void)b; }
static bool fixture_pending(nodus_chain_backend_t *b) { (void)b; return false; }
static bool fixture_open(nodus_chain_backend_t *b) { (void)b; return true; }
static void fixture_status(nodus_chain_backend_t *b, nodus_t2_status_info_t *out) {
    (void)b; memset(out->chain_id, 0x42, 32); out->block_height = 1;
    /* the id the 4001 / 4002 sessions carry (4001 plan 2.3) */
    memset(out->chain_id_v3, 0x42, 32); out->chain_id_v3_valid = true;
}
static pthread_mutex_t fixture_lock = PTHREAD_MUTEX_INITIALIZER;
static nodus_key_t fixture_peers[2];
static size_t fixture_count;
static int fixture_roles(nodus_chain_backend_t *b, nodus_inter_role_list_t *out) {
    (void)b; pthread_mutex_lock(&fixture_lock);
    memset(out, 0, sizeof(*out)); out->height = 1;
    if (fixture_count == 2) {
        memcpy(out->validators, fixture_peers, sizeof(fixture_peers)); out->validator_count = 2;
        if (nodus_key_cmp(&out->validators[0], &out->validators[1]) > 0) {
            nodus_key_t swap = out->validators[0]; out->validators[0] = out->validators[1]; out->validators[1] = swap;
        }
    }
    pthread_mutex_unlock(&fixture_lock);
    return out->validator_count == 2 ? 1 : 0;
}
static int fixture_port(nodus_chain_backend_t *b, bool *open) {
    (void)b; *open = false; return 0;
}
static void fixture_session_closed(nodus_chain_backend_t *b, nodus_tcp_conn_t *c) {
    (void)b; (void)c;
}
static void fixture_close(nodus_chain_backend_t *b) { free(b); }
static const nodus_chain_backend_ops_t fixture_ops = {
    .tick = fixture_tick, .read_pending = fixture_pending, .status = fixture_status,
    .chain_open = fixture_open, .roles = fixture_roles, .listen_port = fixture_port,
    .session_closed = fixture_session_closed, .close = fixture_close
};
static int fixture_chain(const nodus_witness_host_t *host,
                           const nodus_witness_config_t *cfg, nodus_chain_backend_t **out) {
    (void)cfg; *out = calloc(1, sizeof(**out));
    if (!*out) return -2;
    pthread_mutex_lock(&fixture_lock);
    if (fixture_count < 2) fixture_peers[fixture_count++] = host->identity->node_id;
    pthread_mutex_unlock(&fixture_lock);
    (*out)->ops = &fixture_ops; return 0;
}
static int fixture_server(nodus_server_t *srv, const nodus_server_config_t *cfg) {
    nodus_server_backends_t be = nodus_server_backends_inproc;
    be.chain_open = fixture_chain;
    return nodus_server_init_ex(srv, cfg, &be);
}
/* Presence syncs to the contacts of the DHT's routing table. How two DHTs find
 * each other is test_inter_layout's subject; here each server's table is given:
 * the other server, by the id the chain fixture has. Asked and answered on that
 * server's own thread. */
static int fixture_routing(const nodus_server_t *me, uint16_t port,
                           nodus_dht_peer_addr_t *out, int max) {
    int n = 0;
    pthread_mutex_lock(&fixture_lock);
    if (fixture_count == 2 && max > 0) {
        bool first = nodus_key_cmp(&fixture_peers[0], &me->identity.node_id) == 0;
        memset(out, 0, sizeof(*out));
        out->node_id = fixture_peers[first ? 1 : 0];
        snprintf(out->ip, sizeof(out->ip), "127.0.0.1");
        out->tcp_port = port;
        n = 1;
    }
    pthread_mutex_unlock(&fixture_lock);
    return n;
}
static int routing_of_a(nodus_dht_backend_t *b, nodus_dht_peer_addr_t *out, int max) {
    (void)b; return fixture_routing(&srv_a, 17002, out, max);
}
static int routing_of_b(nodus_dht_backend_t *b, nodus_dht_peer_addr_t *out, int max) {
    (void)b; return fixture_routing(&srv_b, 16002, out, max);
}
static void give_routing(nodus_server_t *srv, nodus_dht_backend_ops_t *ops,
                         int (*routing)(nodus_dht_backend_t *,
                                        nodus_dht_peer_addr_t *, int)) {
    *ops = *srv->dht->ops;
    ops->routing_snapshot = routing;
    srv->dht->ops = ops;
}
static nodus_dht_backend_ops_t ops_a, ops_b;

/* srv_*_done: that server's nodus_server_init has RETURNED, success or
 * failure; srv_*_ready: it succeeded. main waits for both outcomes, not for
 * a time budget: init runs the witness start checks (the EVM precompile
 * self-test loads the KZG setup), whose duration depends on the host — the
 * old 5000 ms budget could expire with init still running (2026-10-05,
 * Nodus EVM red-team 1 F2). Flags are touched only under init_lock. */
static pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  init_cond = PTHREAD_COND_INITIALIZER;
static bool srv_a_ready = false, srv_a_done = false;
static bool srv_b_ready = false, srv_b_done = false;

static void srv_init_outcome(bool *done, bool *ready_flag, bool ready) {
    pthread_mutex_lock(&init_lock);
    *ready_flag = ready;
    *done = true;
    pthread_cond_broadcast(&init_cond);
    pthread_mutex_unlock(&init_lock);
}

static void *srv_a_thread(void *arg) {
    (void)arg;
    nodus_server_config_t cfg; memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
    cfg.udp_port = 16000; cfg.tcp_port = 16001; cfg.peer_port = 16002;
    cfg.ch_port = 16003; cfg.witness_port = 16004; cfg.require_peer_auth = true;
    snprintf(cfg.data_path, sizeof(cfg.data_path), "/tmp/nodus_lat_a_%d", getpid());
    char cmd[256]; snprintf(cmd, sizeof(cmd), "mkdir -p %s", cfg.data_path); if (system(cmd)) {}
    if (fixture_server(&srv_a, &cfg) != 0) {
        fprintf(stderr, "srv_a init failed\n");
        srv_init_outcome(&srv_a_done, &srv_a_ready, false);
        return NULL;
    }
    give_routing(&srv_a, &ops_a, routing_of_a);
    srv_init_outcome(&srv_a_done, &srv_a_ready, true);
    nodus_server_run(&srv_a);
    nodus_server_close(&srv_a);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", cfg.data_path); if (system(cmd)) {}
    return NULL;
}
static void *srv_b_thread(void *arg) {
    (void)arg;
    nodus_server_config_t cfg; memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
    cfg.udp_port = 17000; cfg.tcp_port = 17001; cfg.peer_port = 17002;
    cfg.ch_port = 17003; cfg.witness_port = 17004; cfg.require_peer_auth = true;
    snprintf(cfg.data_path, sizeof(cfg.data_path), "/tmp/nodus_lat_b_%d", getpid());
    char cmd[256]; snprintf(cmd, sizeof(cmd), "mkdir -p %s", cfg.data_path); if (system(cmd)) {}
    if (fixture_server(&srv_b, &cfg) != 0) {
        fprintf(stderr, "srv_b init failed\n");
        srv_init_outcome(&srv_b_done, &srv_b_ready, false);
        return NULL;
    }
    give_routing(&srv_b, &ops_b, routing_of_b);
    srv_init_outcome(&srv_b_done, &srv_b_ready, true);
    nodus_server_run(&srv_b);
    nodus_server_close(&srv_b);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", cfg.data_path); if (system(cmd)) {}
    return NULL;
}

/* ── Latency capture ────────────────────────────────────────────── */
typedef struct {
    uint64_t *send_ns;      /* indexed by seq */
    uint64_t *recv_ns;
    bool     *got;
    long      n;
    volatile long received;
    nodus_circuit_handle_t *inbound_handle;
    volatile bool got_inbound;
} probe_ctx_t;

static void on_data_cb(nodus_circuit_handle_t *h, const uint8_t *d, size_t n, void *u) {
    (void)h;
    probe_ctx_t *c = (probe_ctx_t *)u;
    uint64_t rx = now_ns();
    if (n < 16) return;
    uint64_t seq = 0, ts = 0;
    memcpy(&seq, d, 8); memcpy(&ts, d + 8, 8);
    if (seq >= (uint64_t)c->n || c->got[seq]) return;
    c->got[seq] = true;
    c->send_ns[seq] = ts;
    c->recv_ns[seq] = rx;
    __sync_fetch_and_add(&c->received, 1);
}
static void on_close_cb(nodus_circuit_handle_t *h, int r, void *u) { (void)h; (void)r; (void)u; }
static void on_inbound_cb(struct nodus_client *cl, const nodus_key_t *peer_fp,
                          nodus_circuit_handle_t *h, void *u) {
    (void)cl; (void)peer_fp;
    probe_ctx_t *c = (probe_ctx_t *)u;
    c->inbound_handle = h;
    c->got_inbound = true;
    nodus_circuit_attach(h, on_data_cb, on_close_cb, u);
}
static bool wait_for(volatile bool *f, int ms) {
    int e = 0; while (!*f && e < ms) { struct timespec t = {0, 10*1000*1000}; nanosleep(&t, NULL); e += 10; }
    return *f;
}
/* Same progress assertion as test_circuit_cross_live: query server A's
 * owner thread, requiring a remote entry; fail after fifty unchanged polls. */
static bool wait_for_remote_presence(nodus_client_t *client,
                                     const nodus_key_t *local, const nodus_key_t *remote) {
    const nodus_key_t fps[] = {*local, *remote};
    unsigned seen = 0, stalled = 0;
    while (stalled < 50) {
        nodus_presence_result_t result;
        if (nodus_client_presence_query(client, fps, 2, &result) != 0) return false;
        unsigned online = 0;
        for (int i = 0; result.entries && i < result.online_count; ++i) {
            if (!result.entries[i].online) continue;
            if (nodus_key_cmp(&result.entries[i].fp, local) == 0) online |= 1;
            if (result.entries[i].peer_index != 0 &&
                nodus_key_cmp(&result.entries[i].fp, remote) == 0) online |= 2;
        }
        nodus_client_free_presence_result(&result);
        if (online & 2) return true;
        if (online & ~seen) { seen |= online; stalled = 0; }
        else stalled++;
    }
    return false;
}
static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int main(void) {
    long frames   = env_long("PROBE_FRAMES",   DEF_FRAMES);
    long interval = env_long("PROBE_INTERVAL_MS", DEF_INTERVAL_MS);
    long fbytes   = env_long("PROBE_FRAME_BYTES", DEF_FRAME_BYTES);
    if (frames > MAX_FRAMES) frames = MAX_FRAMES;
    if (fbytes < 16) fbytes = 16;
    if (fbytes > NODUS_MAX_CIRCUIT_PAYLOAD) fbytes = NODUS_MAX_CIRCUIT_PAYLOAD;

    printf("=== Circuit Latency Probe ===\n");
    printf("frames=%ld interval=%ldms frame_bytes=%ld kill_p95=%dms\n",
           frames, interval, fbytes, KILL_P95_MS);

    pthread_t tid_a, tid_b;
    int prc = pthread_create(&tid_a, NULL, srv_a_thread, NULL);
    if (prc != 0) { fprintf(stderr, "pthread_create (srv_a) failed: %s\n", strerror(prc)); return 2; }
    prc = pthread_create(&tid_b, NULL, srv_b_thread, NULL);
    if (prc != 0) { fprintf(stderr, "pthread_create (srv_b) failed: %s\n", strerror(prc)); return 2; }
    /* Wait for BOTH servers' init outcomes (see srv_a_done) */
    pthread_mutex_lock(&init_lock);
    while (!srv_a_done || !srv_b_done)
        pthread_cond_wait(&init_cond, &init_lock);
    bool srv_ok = srv_a_ready && srv_b_ready;
    pthread_mutex_unlock(&init_lock);
    if (!srv_ok) { fprintf(stderr, "servers not ready\n"); return 2; }
    struct timespec settle = {0, 200*1000*1000}; nanosleep(&settle, NULL);

    /* Cluster-peer (same as cross-live harness) */
    nodus_cluster_add_peer(&srv_a.cluster, &srv_b.identity.node_id, "127.0.0.1", 17000, 17002);
    srv_a.cluster.peers[0].state = NODUS_NODE_ALIVE; srv_a.cluster.peers[0].last_seen = (uint64_t)time(NULL);
    nodus_cluster_add_peer(&srv_b.cluster, &srv_a.identity.node_id, "127.0.0.1", 16000, 16002);
    srv_b.cluster.peers[0].state = NODUS_NODE_ALIVE; srv_b.cluster.peers[0].last_seen = (uint64_t)time(NULL);

    nodus_identity_t id_u1, id_u2;
    uint8_t s1[32], s2[32]; memset(s1, 0x33, 32); memset(s2, 0x44, 32);
    nodus_identity_from_seed(s1, &id_u1); nodus_identity_from_seed(s2, &id_u2);

    nodus_client_config_t cfg_a, cfg_b; memset(&cfg_a, 0, sizeof(cfg_a));
    strncpy(cfg_a.servers[0].ip, "127.0.0.1", 63);
    cfg_a.servers[0].port = 16001; cfg_a.server_count = 1; cfg_a.request_timeout_ms = 8000;
    memcpy(&cfg_b, &cfg_a, sizeof(cfg_a)); cfg_b.servers[0].port = 17001;
    /* 4001 plan 4.2: each client trusts its own node and carries the fixture's chain id */
    cfg_a.pinned_server_fps = &srv_a.identity.node_id; cfg_a.pinned_server_fp_count = 1;
    cfg_b.pinned_server_fps = &srv_b.identity.node_id; cfg_b.pinned_server_fp_count = 1;
    memset(cfg_a.chain_id, 0x42, 32); cfg_a.has_chain_id = true;
    memcpy(cfg_b.chain_id, cfg_a.chain_id, 32); cfg_b.has_chain_id = true;

    nodus_client_t cl_u1, cl_u2; memset(&cl_u1, 0, sizeof(cl_u1)); memset(&cl_u2, 0, sizeof(cl_u2));
    probe_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    int rc = 3;
    if (nodus_client_init(&cl_u1, &cfg_a, &id_u1) != 0 || nodus_client_connect(&cl_u1) != 0) {
        fprintf(stderr, "u1 connect failed\n"); goto cleanup;
    }
    if (nodus_client_init(&cl_u2, &cfg_b, &id_u2) != 0 || nodus_client_connect(&cl_u2) != 0) {
        fprintf(stderr, "u2 connect failed\n"); goto cleanup;
    }
    srv_a.presence.last_sync = 0; srv_b.presence.last_sync = 0;
    if (!wait_for_remote_presence(&cl_u1, &id_u1.node_id, &id_u2.node_id)) {
        fprintf(stderr, "server A did not report user2 online after consecutive polls without progress\n");
        goto cleanup;
    }

    ctx.n = frames;
    ctx.send_ns = calloc(frames, sizeof(uint64_t));
    ctx.recv_ns = calloc(frames, sizeof(uint64_t));
    ctx.got     = calloc(frames, sizeof(bool));
    if (!ctx.send_ns || !ctx.recv_ns || !ctx.got) { fprintf(stderr, "oom\n"); goto cleanup; }
    nodus_circuit_set_inbound_cb(&cl_u2, on_inbound_cb, &ctx);

    nodus_circuit_handle_t *h = NULL;
    if (nodus_circuit_open_e2e(&cl_u1, &id_u2.node_id, id_u2.kyber_pk,
                               on_data_cb, on_close_cb, &ctx, &h) != 0 || !h) {
        fprintf(stderr, "circuit open failed\n"); goto cleanup;
    }
    if (!wait_for(&ctx.got_inbound, 3000)) { fprintf(stderr, "no inbound\n"); goto cleanup; }

    /* Paced send loop — one frame every `interval` ms, seq + send-ts embedded. */
    uint8_t *frame = malloc(fbytes);
    if (!frame) { fprintf(stderr, "oom\n"); goto cleanup; }
    memset(frame, 0xA5, fbytes);
    printf("streaming %ld frames (%ld ms each ≈ %.1fs)...\n",
           frames, interval, (double)frames * interval / 1000.0);
    for (long seq = 0; seq < frames; seq++) {
        uint64_t ts = now_ns();
        memcpy(frame, &seq, 8); memcpy(frame + 8, &ts, 8);
        nodus_circuit_send(h, frame, fbytes);
        struct timespec ti = { interval / 1000, (interval % 1000) * 1000000L };
        nanosleep(&ti, NULL);
    }
    free(frame);
    /* Drain: wait up to 3s for stragglers held by retransmit/HOL blocking. */
    for (int i = 0; i < 300 && ctx.received < frames; i++) {
        struct timespec t = {0, 10*1000*1000}; nanosleep(&t, NULL);
    }

    /* ── Stats ──────────────────────────────────────────────────── */
    long recvd = ctx.received;
    uint64_t *lat = calloc(recvd > 0 ? recvd : 1, sizeof(uint64_t));
    long m = 0;
    for (long i = 0; i < frames; i++) if (ctx.got[i]) lat[m++] = ctx.recv_ns[i] - ctx.send_ns[i];
    rc = 0;
    printf("\n--- Results ---\n");
    printf("sent=%ld received=%ld loss=%.2f%%  (TCP: loss surfaces as latency, not drops)\n",
           frames, recvd, frames ? 100.0 * (frames - recvd) / frames : 0.0);
    if (m > 0) {
        qsort(lat, m, sizeof(uint64_t), cmp_u64);
        double p50 = lat[(long)(m * 0.50)] / 1e6;
        double p95 = lat[(long)(m * 0.95)] / 1e6;
        double p99 = lat[(long)(m * 0.99)] / 1e6;
        double mx  = lat[m - 1] / 1e6;
        printf("one-way latency ms: p50=%.1f p95=%.1f p99=%.1f max=%.1f\n", p50, p95, p99, mx);
        printf("VERDICT: p95=%.1fms vs kill=%dms → %s\n", p95, KILL_P95_MS,
               p95 > KILL_P95_MS ? "TCP-MVP KILL (promote UDP/Faz C)" : "TCP-MVP viable at this profile");
    } else {
        printf("no frames received — circuit path broken under this profile\n");
        rc = 1;
    }
    free(lat);

cleanup:
    nodus_client_close(&cl_u1); nodus_client_close(&cl_u2);
    nodus_server_stop(&srv_a); nodus_server_stop(&srv_b);
    pthread_join(tid_a, NULL); pthread_join(tid_b, NULL);
    free(ctx.send_ns); free(ctx.recv_ns); free(ctx.got);
    return rc;
}
