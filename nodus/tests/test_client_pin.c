/**
 * Nodus — Client SDK trusted node list + monotonic timeout tests
 *
 * REWRITTEN for the 4001 secret connection (approved 4001 plan 4.2, build-
 * order step 7). The AUTH_OK pinning cases (unsigned kpk, cached key, Kyber
 * round-3 fallback, mpk stripping: the former W1-W6 / C1 / C2) tested a
 * handshake that no longer exists; their subject is gone. What replaces them:
 * the responder's key must hash to a fingerprint in the client's trusted list
 * (design D3/D4) or the client aborts at the key exchange.
 *
 * Governing: docs/plans/decisions/2026-09-25-web-wallet-nodus-send-transport.md
 * ("Sunucu doğrulama"), docs/plans/approved/2026-10-28-encrypted-sessions.md
 * (D3, D4, A3), plan docs/plans/approved/2026-11-02-4001-ws-session-build-plan.md.
 *
 * What it proves — nodus_client_config_t.pinned_server_fps + chain_id:
 *   P1  init refuses: no list (count 0 / NULL pointer), a negative count, and
 *       a config without a chain id.
 *   P2  real nodus_server_t (fake chain backend, test chain id), list = its
 *       fingerprint → READY over the secret connection, server_dil_pk is that
 *       server's key.
 *   P2b the matching fingerprint is not the first list entry → READY.
 *   P3  real server, list holding only OTHER fingerprints → refused (never
 *       READY).
 *   P4  real server, right list but a chain id that differs by one byte →
 *       refused.
 *   P5  ONE KEY PER ADDRESS (nodus_client_config_t.server_pins, wallet node-
 *       list plan 6.4 point 1): init accepts the per-address list alone, the
 *       real server's own key at its address → READY and
 *       nodus_client_server_fp is that server's key hash (and is -1 before
 *       a connection exists); a client that is not READY gives no key.
 *   P5b the right key in the GENERAL list and ANOTHER key for that address →
 *       refused: the per-address key is the only one tried (the control is
 *       P2, the same config without server_pins, which is READY).
 *   P5d why a dial failed (nodus_client_key_refused): true only when a node
 *       answered at the address with another key; false when nothing listens
 *       there and after a dial that succeeded.
 *   P5c two entries for the same server, the first with another node's key:
 *       the connect lands on the SECOND (the key of the first address was
 *       refused although the general list held the right key); the control
 *       without server_pins lands on the first.
 *   P6  the same two entries, after a suspend and resume (the automatic
 *       reconnect starts at the NEXT entry, the wrong-key one): it lands on
 *       the right-key entry again; the control without server_pins lands on
 *       the second entry. "also after a reconnect" of 12.1.
 *   T1  nodus_time_mono_ms() never goes back and advances at least as far as
 *       a sleep.
 *   T2  a peer that accepts TCP and never answers: the connect fails and at
 *       least connect_timeout_ms of MONOTONIC time passed (the wait for the
 *       session to open). Lower bound only — no upper bound is asserted (a
 *       timing assertion that fails under load; CLAUDE.md DETERMINISM).
 *
 * Compile flags: none. Environment: none. Ports: real server 15400-15404,
 * and 15409, at which nobody listens (P5d)
 * (test-unique, see the parallel-safety note in nodus/CMakeLists.txt); the
 * silent peer listens on 127.0.0.1:0. Data dir /tmp/nodus_client_pin_test_<pid>,
 * removed at the end. Leaves nothing behind (server thread joined).
 *
 * How it can lie:
 *   - P3/P4 prove the refusal, not WHICH check refused; the reason is in the
 *     client's log. P2 above P3 (same server, same chain) is the control: a
 *     broken server would fail P2 too.
 *   - P5b/P5c/P6 prove the refusal by its effect (never READY / the entry
 *     that was used); each has a control with the same entries and the same
 *     general list but no per-address list, which takes the other branch, so
 *     a refusal for another cause (a dead server) would fail the control.
 *     After a reconnect the entry is read under poll_mutex (entry_now): the
 *     read thread sets the state READY inside try_reconnect and the entry
 *     just after it, still holding the mutex, so READY alone would race.
 *     The wait for the reconnect is bounded by the monotonic clock; if the
 *     reconnect never comes the test fails, it is not retried.
 *   - T2 cannot step the wall clock (needs root); it proves the wait lasted
 *     its full limit on the monotonic clock.
 *   - Native build only: the __EMSCRIPTEN__ branches are compiled by
 *     web-wallet/scripts/check-nodus-client-wasm.sh, not run here.
 */

#include "nodus/nodus.h"
#include "server/nodus_server.h"
#include "transport/nodus_tcp.h"
#include "crypto/nodus_identity.h"
#include "nodus_test_session.h"

#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int passed, failed;
#define CHECK(cond, name) do { \
    if (cond) { passed++; printf("  PASS %s\n", name); } \
    else { failed++; printf("  FAIL %s (%s:%d)\n", name, __FILE__, __LINE__); } \
} while (0)

/* ── the real node ─────────────────────────────────────────────── */
static nodus_server_t g_server;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static bool g_done, g_ready;
static char g_dir[128];

static void *server_thread(void *arg) {
    (void)arg;
    nodus_server_config_t config;
    memset(&config, 0, sizeof(config));
    snprintf(config.bind_ip, sizeof(config.bind_ip), "127.0.0.1");
    config.udp_port = 15400; config.tcp_port = 15401; config.peer_port = 15402;
    config.ch_port = 15403; config.witness_port = 15404;
    config.require_peer_auth = true;
    snprintf(config.data_path, sizeof(config.data_path), "%s", g_dir);
    nodus_server_backends_t be;
    nts_fake_chain_be(&be);
    bool ok = nodus_server_init_ex(&g_server, &config, &be) == 0;
    pthread_mutex_lock(&g_lock);
    g_ready = ok; g_done = true;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
    if (!ok) return NULL;
    nodus_server_run(&g_server);
    nodus_server_close(&g_server);
    return NULL;
}

static void client_cfg(nodus_client_config_t *cfg, uint16_t port,
                       const nodus_key_t *list, int count) {
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->servers[0].ip, sizeof(cfg->servers[0].ip), "127.0.0.1");
    cfg->servers[0].port = port;
    cfg->server_count = 1;
    cfg->connect_timeout_ms = 3000;
    cfg->pinned_server_fps = list;
    cfg->pinned_server_fp_count = count;
    memcpy(cfg->chain_id, NODUS_TEST_CHAIN, 32);
    cfg->has_chain_id = true;
}

/* init + connect; true when the client became READY */
static bool try_client(const nodus_client_config_t *cfg, nodus_identity_t *id,
                       bool *server_key_matches) {
    nodus_client_t *c = calloc(1, sizeof(*c));
    if (!c) return false;
    bool ok = nodus_client_init(c, cfg, id) == 0 &&
              nodus_client_connect(c) == 0 && nodus_client_is_ready(c);
    if (server_key_matches)
        *server_key_matches = ok && c->has_server_dil_pk &&
            memcmp(c->server_dil_pk.bytes, g_server.identity.pk.bytes, NODUS_PK_BYTES) == 0;
    nodus_client_close(c);
    free(c);
    return ok;
}

/* ── P5 / P6: one key per address ──────────────────────────────────── */

/* `n_servers` entries, all the real server's port; `pins` the per-address
 * list (NULL: not used); `general` / `general_count` the ordinary list. */
static void pins_cfg(nodus_client_config_t *cfg, int n_servers,
                     const nodus_key_t *pins, const nodus_key_t *general,
                     int general_count) {
    memset(cfg, 0, sizeof(*cfg));
    for (int i = 0; i < n_servers; i++) {
        snprintf(cfg->servers[i].ip, sizeof(cfg->servers[i].ip), "127.0.0.1");
        cfg->servers[i].port = 15401;
    }
    cfg->server_count = n_servers;
    cfg->connect_timeout_ms = 3000;
    cfg->auto_reconnect = true;
    cfg->reconnect_min_ms = 100;
    cfg->reconnect_max_ms = 200;
    cfg->server_pins = pins;
    cfg->pinned_server_fps = general;
    cfg->pinned_server_fp_count = general_count;
    memcpy(cfg->chain_id, NODUS_TEST_CHAIN, 32);
    cfg->has_chain_id = true;
}

/* connect; true when READY; the entry used and the key hash read from the
 * client are reported */
static bool connect_idx(const nodus_client_config_t *cfg, nodus_identity_t *id,
                        int *idx, bool *fp_is_server) {
    nodus_client_t *c = calloc(1, sizeof(*c));
    nodus_key_t fp;
    bool ok;
    if (!c) return false;
    ok = nodus_client_init(c, cfg, id) == 0 &&
         nodus_client_connect(c) == 0 && nodus_client_is_ready(c);
    if (idx) *idx = ok ? c->server_idx : -1;
    if (fp_is_server)
        *fp_is_server = ok && nodus_client_server_fp(c, &fp) == 0 &&
                        memcmp(fp.bytes, g_server.identity.node_id.bytes,
                               sizeof(fp.bytes)) == 0;
    nodus_client_close(c);
    free(c);
    return ok;
}

/* The entry the client is on, read while the read thread is NOT inside a
 * reconnect: the thread holds poll_mutex across try_reconnect, which sets
 * the state READY first and the entry just after, so READY alone does not
 * say which entry it is. The handover counter is the one nodus_client.c's
 * poll_lock uses. */
static int entry_now(nodus_client_t *c) {
    int v;
    atomic_fetch_add(&c->poll_waiters, 1);
    pthread_mutex_lock(&c->poll_mutex);
    atomic_fetch_sub(&c->poll_waiters, 1);
    v = c->server_idx;
    pthread_mutex_unlock(&c->poll_mutex);
    return v;
}

/* connect, suspend, resume, wait (bounded) for READY again: the entry the
 * client first used and the entry it is on after the reconnect */
static bool reconnect_idx(const nodus_client_config_t *cfg,
                          nodus_identity_t *id, int *first, int *after) {
    nodus_client_t *c = calloc(1, sizeof(*c));
    bool ok = false;
    if (!c) return false;
    *first = *after = -1;
    if (nodus_client_init(c, cfg, id) == 0 && nodus_client_connect(c) == 0 &&
        nodus_client_is_ready(c)) {
        *first = c->server_idx;
        nodus_client_suspend(c);
        nodus_client_resume(c);
        uint64_t t0 = nodus_time_mono_ms();
        while (!nodus_client_is_ready(c) && nodus_time_mono_ms() - t0 < 20000) {
            struct timespec ts = {0, 50 * 1000000L};
            nanosleep(&ts, NULL);
        }
        if (nodus_client_is_ready(c)) {
            *after = entry_now(c);
            ok = true;
        }
    }
    nodus_client_close(c);
    free(c);
    return ok;
}

int main(void) {
    printf("=== client trusted list / chain id / monotonic timeouts ===\n");
    snprintf(g_dir, sizeof(g_dir), "/tmp/nodus_client_pin_test_%d", (int)getpid());
    char cmd[200];
    snprintf(cmd, sizeof(cmd), "mkdir -p %s", g_dir);
    if (system(cmd) != 0) return 1;

    pthread_t tid;
    if (pthread_create(&tid, NULL, server_thread, NULL) != 0) return 1;
    pthread_mutex_lock(&g_lock);
    while (!g_done) pthread_cond_wait(&g_cond, &g_lock);
    bool ready = g_ready;
    pthread_mutex_unlock(&g_lock);
    if (!ready) { printf("FATAL: server did not start\n"); return 1; }

    nodus_identity_t *id = calloc(1, sizeof(*id));
    nodus_identity_t *other = calloc(1, sizeof(*other));
    if (!id || !other || nodus_identity_generate(id) != 0 ||
        nodus_identity_generate(other) != 0) return 1;
    nodus_key_t own[1] = {g_server.identity.node_id};
    nodus_key_t others[1] = {other->node_id};
    nodus_key_t second[2] = {other->node_id, g_server.identity.node_id};

    /* P1 */
    {
        nodus_client_t *c = calloc(1, sizeof(*c));
        nodus_client_config_t cfg;
        client_cfg(&cfg, 15401, own, 0);
        CHECK(nodus_client_init(c, &cfg, id) != 0, "P1 count 0 refused");
        client_cfg(&cfg, 15401, NULL, 1);
        CHECK(nodus_client_init(c, &cfg, id) != 0, "P1 NULL list refused");
        client_cfg(&cfg, 15401, own, -1);
        CHECK(nodus_client_init(c, &cfg, id) != 0, "P1 negative count refused");
        client_cfg(&cfg, 15401, own, 1); cfg.has_chain_id = false;
        CHECK(nodus_client_init(c, &cfg, id) != 0, "P1 no chain id refused");
        free(c);
    }

    nodus_client_config_t cfg;
    bool key_ok = false;
    client_cfg(&cfg, 15401, own, 1);
    CHECK(try_client(&cfg, id, &key_ok) && key_ok, "P2 listed node -> READY, server key reported");
    client_cfg(&cfg, 15401, second, 2);
    CHECK(try_client(&cfg, id, NULL), "P2b matching entry is the second one -> READY");
    client_cfg(&cfg, 15401, others, 1);
    CHECK(!try_client(&cfg, id, NULL), "P3 list without the node -> refused");
    client_cfg(&cfg, 15401, own, 1); cfg.chain_id[31] ^= 1;
    CHECK(!try_client(&cfg, id, NULL), "P4 chain id one byte off -> refused");

    /* P5: one key per address */
    {
        nodus_key_t pin_own[1] = {g_server.identity.node_id};
        nodus_key_t pin_other[1] = {other->node_id};
        nodus_key_t pins_wrong_first[2] = {other->node_id,
                                           g_server.identity.node_id};
        nodus_key_t pins_right_first[2] = {g_server.identity.node_id,
                                           other->node_id};
        nodus_key_t both[2] = {g_server.identity.node_id, other->node_id};
        nodus_client_config_t pc;
        nodus_client_t *c = calloc(1, sizeof(*c));
        nodus_key_t fp;
        int idx = -9, first = -9, after = -9;
        bool is_server = false;

        /* the per-address list stands in for the general one */
        pins_cfg(&pc, 1, pin_own, NULL, 0);
        CHECK(nodus_client_init(c, &pc, id) == 0,
              "P5 init takes the per-address list alone");
        CHECK(nodus_client_server_fp(c, &fp) == -1,
              "P5 no key hash before a connection exists");
        CHECK(nodus_client_server_fp(NULL, &fp) == -1 &&
              nodus_client_server_fp(c, NULL) == -1, "P5 NULL arguments");
        nodus_client_close(c);
        free(c);
        c = calloc(1, sizeof(*c));
        pins_cfg(&pc, 1, pin_own, NULL, 0);
        pc.has_chain_id = false;
        CHECK(nodus_client_init(c, &pc, id) != 0,
              "P5 the chain id is still required");
        free(c);

        pins_cfg(&pc, 1, pin_own, NULL, 0);
        CHECK(connect_idx(&pc, id, &idx, &is_server) && idx == 0 && is_server,
              "P5 the server's own key at its address -> READY, its key hash "
              "is the server's");

        /* P5b: the right key is in the general list, the address names another */
        pins_cfg(&pc, 1, pin_other, pin_own, 1);
        CHECK(!connect_idx(&pc, id, NULL, NULL),
              "P5b another key for the address: refused although the general "
              "list holds the right one");
        pins_cfg(&pc, 1, NULL, pin_own, 1);
        CHECK(connect_idx(&pc, id, &idx, NULL),
              "P5b control: the same general list without server_pins -> READY");

        /* P5d: why a dial failed. Three clients: another key at the address,
         * nothing at the address, the right key. */
        for (int k = 0; k < 3; k++) {
            c = calloc(1, sizeof(*c));
            pins_cfg(&pc, 1, k == 0 ? pin_other : pin_own, NULL, 0);
            if (k == 1) pc.servers[0].port = 15409;      /* nobody listens */
            const bool up = nodus_client_init(c, &pc, id) == 0;
            const bool before = nodus_client_key_refused(c);
            const int rc = up ? nodus_client_connect(c) : -9;
            CHECK(up && !before && (rc == 0) == (k == 2) &&
                  nodus_client_key_refused(c) == (k == 0),
                  k == 0 ? "P5d another key answers: refused, and the client says so" :
                  k == 1 ? "P5d nothing answers: refused, not because of a key" :
                           "P5d the right key: READY, no refusal");
            nodus_client_close(c);
            free(c);
        }
        CHECK(!nodus_client_key_refused(NULL), "P5d NULL argument");

        /* P5c: the first entry names another key, the second the right one */
        pins_cfg(&pc, 2, pins_wrong_first, both, 2);
        CHECK(connect_idx(&pc, id, &idx, &is_server) && idx == 1 && is_server,
              "P5c lands on the second entry: the first address's key was "
              "refused although the general list held both");
        pins_cfg(&pc, 2, NULL, both, 2);
        CHECK(connect_idx(&pc, id, &idx, NULL) && idx == 0,
              "P5c control: without server_pins the first entry is used");

        /* P6: after a reconnect (suspend + resume) */
        pins_cfg(&pc, 2, pins_right_first, both, 2);
        CHECK(reconnect_idx(&pc, id, &first, &after) && first == 0 &&
              after == 0,
              "P6 the reconnect starts at the wrong-key entry, is refused "
              "there and lands on the right-key entry");
        pins_cfg(&pc, 2, NULL, both, 2);
        CHECK(reconnect_idx(&pc, id, &first, &after) && first == 0 &&
              after == 1,
              "P6 control: without server_pins the reconnect is accepted at "
              "the next entry");
    }

    /* T1 */
    {
        uint64_t a = nodus_time_mono_ms();
        struct timespec ts = {0, 50 * 1000000L};
        nanosleep(&ts, NULL);
        uint64_t b = nodus_time_mono_ms();
        CHECK(b >= a && b - a >= 40, "T1 monotonic clock advances over a sleep");
    }

    /* T2: a peer that accepts and never answers */
    {
        int lf = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t sl = sizeof(sa);
        bool up = lf >= 0 && bind(lf, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                  listen(lf, 4) == 0 && getsockname(lf, (struct sockaddr *)&sa, &sl) == 0;
        if (up) {
            client_cfg(&cfg, ntohs(sa.sin_port), own, 1);
            cfg.connect_timeout_ms = 1200;
            uint64_t t0 = nodus_time_mono_ms();
            bool ok = try_client(&cfg, id, NULL);
            uint64_t dt = nodus_time_mono_ms() - t0;
            CHECK(!ok && dt >= 1200, "T2 silent peer: connect fails after >= connect_timeout_ms (monotonic)");
        } else CHECK(false, "T2 silent peer setup");
        if (lf >= 0) close(lf);
    }

    nodus_server_stop(&g_server);
    pthread_join(tid, NULL);
    nodus_identity_clear(id); free(id);
    nodus_identity_clear(other); free(other);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", g_dir);
    if (system(cmd) != 0) printf("cleanup failed\n");
    printf("=== Results: %d passed, %d failed ===\n", passed, failed);
    return failed ? 1 : 0;
}
