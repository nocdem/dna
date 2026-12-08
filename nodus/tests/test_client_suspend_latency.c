/**
 * nodus_client_suspend latency on an idle connection (found while writing
 * test_client_disconnect_send, BUGS.md C-02).
 *
 * What it proves: a thread that waits for client->poll_mutex gets it within
 * about one read-thread poll interval. read_thread_fn holds poll_mutex across
 * nodus_tcp_poll(tcp, 100) and, before the fix, unlocked and re-locked it
 * back to back; glibc mutexes are not fair, so on an idle connection a waiter
 * (nodus_client_suspend, nodus_client_poll, nodus_client_close, ...) starved
 * until the 60 s keepalive changed the timing.
 *
 * How: a fake node (secret-connection responder, nodus_test_session.h)
 * accepts the client and stays idle. The client connects, the test waits
 * SETTLE_MS so the read thread is inside its idle 100 ms polls, then calls
 * nodus_client_suspend on a helper thread and measures how long it takes,
 * then nodus_client_resume and waits for READY. LATENCY_BOUND_MS = 500 ms:
 * the lock is released at least once per 100 ms poll, and the waiter needs
 * one hand-over; 5 poll intervals leave room for ASan and a loaded machine.
 * The old behaviour is 60 s or more, two orders of magnitude over the bound.
 * Every step prints a monotonic ms stamp; waits are bounded (JOIN_MS) and a
 * timeout is a failed CHECK, never a hang.
 *
 * Requires: no compile flags, no environment (ASan optional). Leaves behind:
 * one loopback port, kernel-chosen, closed at exit.
 * How it can falsely pass: if the read thread is not polling when suspend is
 * called (for example after a reconnect), nobody holds poll_mutex and the
 * call is fast on the old code too; SETTLE_MS and the idle fake node keep the
 * read thread polling. glibc's barging is probabilistic: one iteration could
 * pass on the old code, ITERS repeats make that unlikely, not impossible.
 */

#define _GNU_SOURCE   /* pthread_timedjoin_np */

#include "nodus/nodus.h"
#include "transport/nodus_tcp.h"
#include "crypto/nodus_identity.h"
#include "nodus_test_session.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SETTLE_MS          300
#define ITERS              3
#define LATENCY_BOUND_MS   500
#define READY_WAIT_MS      10000
#define JOIN_MS            5000

static int g_pass, g_fail;
#define CHECK(cond, name) do { \
    if (cond) { g_pass++; printf("  PASS %s\n", name); } \
    else { g_fail++; printf("  FAIL %s (%s:%d)\n", name, __FILE__, __LINE__); } \
} while (0)

static long mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)(ts.tv_sec * 1000L + ts.tv_nsec / 1000000L);
}
static long g_t0;
#define STEP(...) do { printf("  [%6ldms] ", mono_ms() - g_t0); \
                       printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static void sleep_ms(long ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static struct {
    nodus_tcp_t  *tcp;
    pthread_t     tid;
    atomic_bool   stop;
    nodus_identity_t node;
    nodus_inter_session_module_t *mod;
} g_fake;

static void on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                     size_t len, void *ctx) {
    (void)conn; (void)payload; (void)len; (void)ctx;   /* idle node: no answers */
}

static void *fake_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&g_fake.stop)) nodus_tcp_poll(g_fake.tcp, 20);
    return NULL;
}

typedef struct {
    nodus_client_t *client;
    long            took_ms;
} susp_t;

static void *suspend_fn(void *arg) {
    susp_t *s = (susp_t *)arg;
    long t = mono_ms();
    nodus_client_suspend(s->client);
    s->took_ms = mono_ms() - t;
    return NULL;
}

static bool join_bounded(pthread_t t, int limit_ms) {
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += limit_ms / 1000;
    return pthread_timedjoin_np(t, NULL, &dl) == 0;
}

static bool wait_ready(nodus_client_t *client) {
    for (int w = 0; w < READY_WAIT_MS; w += 5) {
        if (nodus_client_is_ready(client)) return true;
        sleep_ms(5);
    }
    return nodus_client_is_ready(client);
}

int main(void) {
    printf("=== client suspend latency on an idle connection ===\n");
    g_t0 = mono_ms();

    g_fake.tcp = calloc(1, sizeof(nodus_tcp_t));
    if (!g_fake.tcp || nodus_tcp_init(g_fake.tcp, -1) != 0) {
        printf("FATAL: fake node\n");
        return 1;
    }
    g_fake.tcp->on_frame = on_frame;
    if (nodus_identity_generate(&g_fake.node) != 0 ||
        !(g_fake.mod = nts_attach(g_fake.tcp, &g_fake.node))) {
        printf("FATAL: fake node session module\n");
        return 1;
    }
    if (nodus_tcp_listen(g_fake.tcp, "127.0.0.1", 0) != 0 ||
        pthread_create(&g_fake.tid, NULL, fake_thread, NULL) != 0) {
        printf("FATAL: fake node listen\n");
        return 1;
    }

    nodus_identity_t *id = calloc(1, sizeof(*id));
    nodus_client_t *client = calloc(1, sizeof(*client));
    nodus_client_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.servers[0].ip, sizeof(cfg.servers[0].ip), "127.0.0.1");
    cfg.servers[0].port = g_fake.tcp->port;
    cfg.server_count = 1;
    cfg.connect_timeout_ms = 3000;
    cfg.request_timeout_ms = 2000;
    cfg.auto_reconnect = true;
    cfg.reconnect_min_ms = 10;
    cfg.reconnect_max_ms = 100;
    nts_trust(&cfg, &g_fake.node);
    if (!id || !client || nodus_identity_generate(id) != 0 ||
        nodus_client_init(client, &cfg, id) != 0 ||
        nodus_client_connect(client) != 0 || !nodus_client_is_ready(client)) {
        printf("FATAL: client did not connect to the fake node\n");
        return 1;
    }
    STEP("connected");

    for (int it = 0; it < ITERS; it++) {
        susp_t s = { client, -1 };
        pthread_t th;
        sleep_ms(SETTLE_MS);
        STEP("iteration %d: calling suspend", it);
        if (pthread_create(&th, NULL, suspend_fn, &s) != 0) {
            printf("FATAL: thread\n");
            return 1;
        }
        bool done = join_bounded(th, JOIN_MS);
        STEP("suspend %s, took %ld ms", done ? "returned" : "DID NOT RETURN", s.took_ms);
        CHECK(done, "suspend returned");
        if (!done) {
            printf("=== Results: %d passed, %d failed ===\n", g_pass, g_fail + 0);
            return 1;   /* the blocked thread cannot be cleaned up */
        }
        CHECK(s.took_ms >= 0 && s.took_ms <= LATENCY_BOUND_MS,
              "suspend within the poll-interval bound");

        long t = mono_ms();
        nodus_client_resume(client);
        long took = mono_ms() - t;
        STEP("resume took %ld ms", took);
        CHECK(took <= LATENCY_BOUND_MS, "resume within the poll-interval bound");
        bool ready = wait_ready(client);
        STEP("ready=%d", (int)ready);
        CHECK(ready, "client READY after resume");
        if (!ready) break;
    }

    nodus_client_close(client);
    free(client);
    nodus_identity_clear(id);
    free(id);
    atomic_store(&g_fake.stop, true);
    pthread_join(g_fake.tid, NULL);
    nodus_tcp_close(g_fake.tcp);
    nodus_inter_session_free(g_fake.mod);
    nodus_identity_clear(&g_fake.node);
    free(g_fake.tcp);

    printf("=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
