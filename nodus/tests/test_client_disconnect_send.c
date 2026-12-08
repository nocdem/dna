/**
 * Senders against a connection that is torn down under them (BUGS.md C-02).
 *
 * What it proves: a caller of nodus_client that is sending while the
 * connection goes away never touches the freed connection object. Before the
 * fix send_request / send_request_progress read client->conn BEFORE taking
 * send_mutex, and client_on_disconnect (read thread) or nodus_client_suspend
 * cleared client->conn and let the transport free the object under
 * poll_mutex only: a sender that had read the old pointer and then waited for
 * send_mutex called nodus_tcp_send on freed memory (use-after-free). Now every
 * write of client->conn takes send_mutex and the senders read it inside it.
 *
 * Case 1 (deterministic, the pass/fail evidence): nodus_client_t and its
 * send_mutex are public, so the test pins the interleaving itself.
 *   T (main) locks client->send_mutex.
 *   S (sender thread) issues one put. OLD code: S reads client->conn
 *     (non-NULL), then blocks on send_mutex. NEW code: S blocks first and
 *     reads client->conn only once it holds the lock.
 *   T sleeps SETTLE_MS so S reaches the lock.
 *   D (teardown thread) runs nodus_client_suspend(). OLD code: D never needs
 *     send_mutex and the transport frees the connection at once
 *     (nodus_tcp_disconnect outside a poll). NEW code: D blocks on
 *     send_mutex inside client_set_conn, before the connection is freed.
 *   T sleeps DWELL_MS (it does not wait for D to finish), then unlocks.
 *   T joins S and D. OLD code: S calls nodus_tcp_send on the freed
 *     connection: AddressSanitizer reports heap-use-after-free. NEW code:
 *     S either sends on the still-live connection before D clears it or sees
 *     NULL and returns -1; both are clean.
 *   Then nodus_client_resume() and the client must be READY again.
 * D can wait on poll_mutex while the read thread is inside a poll; that is
 * bounded by the read thread's 100 ms poll (read_thread_fn). T never calls
 * suspend while holding send_mutex (that would deadlock the new code).
 * Case 1 runs DET_ITERS times.
 *
 * Case 2 (stress, supplementary): a fake node (secret-connection responder,
 * nodus_test_session.h) answers "put" and, on every DROP_EVERY-th put, closes
 * the connection (node-side teardown). SENDERS threads keep issuing puts
 * while the main thread runs ROUNDS suspend/resume cycles. Pass: puts return,
 * some succeed, the client is READY after every resume. This case did NOT
 * fail on the old code under ASan; it only guards against deadlocks and
 * crashes in the teardown path.
 *
 * Requires: no compile flags, no environment, but ASan is REQUIRED for case 1
 * to be a regression test: build with -fsanitize=address. Without it the old
 * code reads freed memory that is usually still intact and the test passes.
 * Leaves behind: one loopback port, kernel-chosen, closed at exit.
 * How it can lie: (a) no ASan: passes on the old code; (b) S is slow and has
 * not reached the lock after SETTLE_MS: on the old code S then reads
 * client->conn after the teardown and sees NULL, so the old code passes (a
 * slow S can only make the old code pass, never make the new code fail);
 * (c) the allocator reuses the freed block and ASan quarantine is disabled.
 * Failing to return to READY within READY_WAIT_MS is a failure, never
 * retried.
 */

#include "nodus/nodus.h"
#include "transport/nodus_tcp.h"
#include "protocol/nodus_tier2.h"
#include "crypto/nodus_identity.h"
#include "crypto/nodus_sign.h"
#include "nodus_test_session.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SENDERS        4
#define ROUNDS         30
#define PAYLOAD        256
#define DROP_EVERY     23       /* the fake node closes on every 23rd put */
#define FAKE_BUF       4096
#define READY_WAIT_MS  10000
#define SETTLE_MS      200      /* case 1: time for S to reach send_mutex */
#define DWELL_MS       300      /* case 1: T lets D run before unlocking */
#define DET_ITERS      3

static int g_pass, g_fail;
#define CHECK(cond, name) do { \
    if (cond) { g_pass++; printf("  PASS %s\n", name); } \
    else { g_fail++; printf("  FAIL %s (%s:%d)\n", name, __FILE__, __LINE__); } \
} while (0)

static struct {
    nodus_tcp_t  *tcp;
    uint8_t      *buf;
    pthread_t     tid;
    atomic_bool   stop;
    atomic_int    puts;
    nodus_identity_t node;
    nodus_inter_session_module_t *mod;
} g_fake;

static void on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                     size_t len, void *ctx) {
    (void)ctx;
    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    if (nodus_t2_decode(payload, len, &msg) != 0) { nodus_t2_msg_free(&msg); return; }
    size_t out = 0;
    if (strcmp(msg.method, "put") == 0) {
        int n = atomic_fetch_add(&g_fake.puts, 1) + 1;
        if (n % DROP_EVERY == 0) {
            /* node-side teardown: no answer, the connection closes */
            nodus_tcp_disconnect(g_fake.tcp, conn);
        } else if (nodus_t2_put_ok(msg.txn_id, g_fake.buf, FAKE_BUF, &out) == 0) {
            nodus_tcp_send(conn, g_fake.buf, out);
        }
    }
    nodus_t2_msg_free(&msg);
}

static void *fake_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&g_fake.stop)) nodus_tcp_poll(g_fake.tcp, 20);
    return NULL;
}

typedef struct {
    nodus_client_t *client;
    atomic_bool    *stop;
    int             sent;     /* puts that returned */
    int             ok;       /* of those, rc == 0 */
} sender_t;

static void *sender_fn(void *arg) {
    sender_t *s = (sender_t *)arg;
    uint8_t data[PAYLOAD];
    nodus_key_t key;
    nodus_sig_t sig;
    memset(&sig, 0, sizeof(sig));
    uint64_t seq = 0;
    while (!atomic_load(s->stop)) {
        seq++;
        memset(data, (int)(seq & 0xff), sizeof(data));
        memset(&key, (int)(seq & 0x7f) + 1, sizeof(key));
        int rc = nodus_client_put_ex(s->client, &key, data, sizeof(data),
                                     NODUS_VALUE_EPHEMERAL, 60, 1, seq,
                                     &sig, 0);
        s->sent++;
        if (rc == 0) s->ok++;
        if (rc != 0) {
            /* no connection right now: yield instead of spinning */
            struct timespec ts = { 0, 1000000 };
            nanosleep(&ts, NULL);
        }
    }
    return NULL;
}

static bool wait_ready(nodus_client_t *client) {
    for (int waited = 0; waited < READY_WAIT_MS; waited += 5) {
        if (nodus_client_is_ready(client)) return true;
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL);
    }
    return nodus_client_is_ready(client);
}

static void sleep_ms(long ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

typedef struct {
    nodus_client_t *client;
    int             rc;
} one_put_t;

static void *one_put_fn(void *arg) {
    one_put_t *p = (one_put_t *)arg;
    uint8_t data[PAYLOAD];
    nodus_key_t key;
    nodus_sig_t sig;
    memset(data, 0x5a, sizeof(data));
    memset(&key, 0x11, sizeof(key));
    memset(&sig, 0, sizeof(sig));
    p->rc = nodus_client_put_ex(p->client, &key, data, sizeof(data),
                                NODUS_VALUE_EPHEMERAL, 60, 1, 1, &sig, 0);
    return NULL;
}

static void *suspend_fn(void *arg) {
    nodus_client_suspend((nodus_client_t *)arg);
    return NULL;
}

/* Case 1: one deterministic interleaving of a send against a teardown. */
static void deterministic_case(nodus_client_t *client) {
    for (int it = 0; it < DET_ITERS; it++) {
        pthread_t s, d;
        one_put_t put = { client, 0 };

        pthread_mutex_lock(&client->send_mutex);               /* T */
        int s_ok = pthread_create(&s, NULL, one_put_fn, &put) == 0;
        sleep_ms(SETTLE_MS);                       /* S reaches the lock */
        int d_ok = pthread_create(&d, NULL, suspend_fn, client) == 0;
        sleep_ms(DWELL_MS);                        /* D runs (old) / blocks (new) */
        pthread_mutex_unlock(&client->send_mutex);
        if (s_ok) pthread_join(s, NULL);
        if (d_ok) pthread_join(d, NULL);
        CHECK(s_ok && d_ok, "case 1: threads started");

        nodus_client_resume(client);
        CHECK(wait_ready(client), "case 1: client READY after resume");
    }
}

int main(void) {
    printf("=== client send vs connection teardown (C-02) ===\n");

    g_fake.tcp = calloc(1, sizeof(nodus_tcp_t));
    g_fake.buf = malloc(FAKE_BUF);
    if (!g_fake.tcp || !g_fake.buf || nodus_tcp_init(g_fake.tcp, -1) != 0) {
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

    deterministic_case(client);

    atomic_bool stop;
    atomic_init(&stop, false);
    pthread_t th[SENDERS];
    sender_t st[SENDERS];
    for (int i = 0; i < SENDERS; i++) {
        st[i].client = client;
        st[i].stop = &stop;
        st[i].sent = 0;
        st[i].ok = 0;
        if (pthread_create(&th[i], NULL, sender_fn, &st[i]) != 0) {
            printf("FATAL: sender thread\n");
            return 1;
        }
    }

    int not_ready = 0;
    for (int r = 0; r < ROUNDS; r++) {
        struct timespec ts = { 0, 20000000 };   /* let sends fly on the live link */
        nanosleep(&ts, NULL);
        nodus_client_suspend(client);
        nodus_client_resume(client);
        if (!wait_ready(client)) not_ready++;
    }

    atomic_store(&stop, true);
    int sent = 0, ok = 0;
    for (int i = 0; i < SENDERS; i++) {
        pthread_join(th[i], NULL);
        sent += st[i].sent;
        ok += st[i].ok;
    }

    CHECK(not_ready == 0, "client returned to READY after every resume");
    CHECK(nodus_client_is_ready(client), "client READY at the end");
    CHECK(sent > 0 && ok > 0, "puts returned and some succeeded");
    printf("  [info] puts returned=%d ok=%d fake_puts=%d rounds=%d\n",
           sent, ok, atomic_load(&g_fake.puts), ROUNDS);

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
    free(g_fake.buf);

    printf("=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
