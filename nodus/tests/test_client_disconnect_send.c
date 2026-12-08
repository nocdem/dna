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
 * How: a fake node (secret-connection responder, nodus_test_session.h)
 * answers "put" and, on every DROP_EVERY-th put, closes the connection instead
 * of answering (the node-side teardown). SENDERS threads keep issuing small
 * PUTs through one connected client until the main thread has run ROUNDS
 * client-side teardowns: nodus_client_suspend() followed by
 * nodus_client_resume() (the client reconnects on its read thread). Pass: no
 * crash, every put returns (0 or a clean error code), at least one put
 * succeeded, the sender threads join, and the client is READY again after
 * every resume and at the end.
 *
 * Requires: no compile flags, no environment. Build with -fsanitize=address
 * (the orchestrator's run): the old code reports heap-use-after-free there.
 * Leaves behind: one loopback port, kernel-chosen, closed at exit.
 * How it can lie: a default build can pass on the OLD code too. The window is
 * the few instructions between a sender's read of client->conn and its
 * send_mutex lock, and the freed object is usually still readable memory, so
 * only ASan (or luck with the allocator) turns the overlap into a failure.
 * Many rounds and four senders make the overlap likely but not certain; a
 * pass without ASan is weak evidence. Failing to return to READY within
 * READY_WAIT_MS is reported as a failure, never retried.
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
