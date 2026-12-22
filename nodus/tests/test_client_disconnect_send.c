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
 * Case 1 (deterministic, the pass/fail evidence): nodus_client_t, its
 * send_mutex and wbuf_mutex are public, so the test pins the interleaving.
 *   T (main) locks client->send_mutex.
 *   S (sender thread) issues one dput. OLD code: S reads client->conn
 *     (non-NULL), then blocks on send_mutex. NEW code: S blocks first and
 *     reads client->conn only once it holds the lock.
 *   T sleeps SETTLE_MS so S reaches the lock.
 *   T condemns the connection (nodus_tcp_request_close, under the client's
 *     transport write lock). The read thread closes it at the end of its next
 *     poll (at most 100 ms later): client_on_disconnect clears client->conn
 *     and the transport frees the connection when that poll returns. OLD
 *     code: this needs no send_mutex, so the object is freed while S still
 *     holds the old pointer. NEW code: client_on_disconnect blocks in
 *     client_set_conn on send_mutex, before the object is freed.
 *   T sleeps DWELL_MS, then unlocks send_mutex and joins S (bounded).
 *     OLD code: S calls nodus_tcp_send on the freed connection:
 *     AddressSanitizer reports heap-use-after-free. NEW code: S either sends
 *     on the still-live (condemned) connection and gets an error, or sees
 *     NULL and returns -1; both are clean.
 *   Then the client must reach READY again (auto reconnect on the read
 *   thread). Case 1 runs DET_ITERS times; every step prints a monotonic
 *   millisecond stamp so a hang names its step.
 * The teardown is NOT nodus_client_suspend: suspend waits for poll_mutex,
 * and read_thread_fn unlocks and re-locks it back to back around each idle
 * 100 ms poll, so the waiter starved (observed: suspend returned only after
 * the 60 s keepalive, nodus_client.c read_thread_fn / keepalive_if_due) and
 * the test hung on both old and new code.
 *
 * Case 2 (stress, supplementary): a fake node (secret-connection responder,
 * nodus_test_session.h) answers "dput" and, on every DROP_EVERY-th dput, closes
 * the connection (node-side teardown). SENDERS threads keep issuing dputs
 * while the main thread condemns the connection ROUNDS times. Pass: dputs
 * return, some succeed, the client is READY after every round. This case did
 * NOT fail on the old code under ASan; it guards against deadlocks and
 * crashes in the teardown path only.
 *
 * Requires: no compile flags, no environment, but ASan is REQUIRED for case 1
 * to be a regression test: build with -fsanitize=address. Without it the old
 * code reads freed memory that is usually still intact and the test passes.
 * Leaves behind: one loopback port, kernel-chosen, closed at exit.
 * How it can lie: (a) no ASan: passes on the old code; (b) S is slow and has
 * not reached the lock after SETTLE_MS: on the old code S then reads
 * client->conn after the teardown and sees NULL, so the old code passes (a
 * slow S can only make the old code pass, never make the new code fail);
 * (c) the read thread is slower than DWELL_MS to close the connection: same
 * effect, old code passes; (d) ASan quarantine disabled. Failing to return
 * to READY within READY_WAIT_MS, or a thread not finishing within JOIN_MS,
 * is a failure, never retried.
 */

#define _GNU_SOURCE   /* pthread_timedjoin_np */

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
#define DWELL_MS       500      /* case 1: time for the read thread to close the conn */
#define DET_ITERS      3
#define JOIN_MS        20000    /* longest wait for any thread */
/* The client's request timeout and the timeout every dput is given: dput
 * would otherwise wait its own default (NODUS_DPUT_TIMEOUT_MS, 25 s), longer
 * than JOIN_MS, for an answer a torn-down connection never sends. */
#define REQUEST_TIMEOUT_MS 2000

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
    kad_cw_peek_t pk;
    if (kad_cw_peek(payload, len, &pk) != KAD_OK || pk.type != 'q' || !pk.is_put)
        return;
    int n = atomic_fetch_add(&g_fake.puts, 1) + 1;
    if (n % DROP_EVERY == 0) {
        /* node-side teardown: no answer, the connection closes */
        nodus_tcp_disconnect(g_fake.tcp, conn);
        return;
    }
    kad_cw_put_ans_t ans;
    memset(&ans, 0, sizeof(ans));
    ans.txn = pk.txn;
    ans.code = KAD_PUT_STORED;
    ans.ack = 1;
    ans.asked = 1;
    size_t out = 0;
    if (kad_cw_put_ans_encode(&ans, g_fake.buf, FAKE_BUF, &out) == 0)
        nodus_tcp_send(conn, g_fake.buf, out);
}

/* One signed record of PAYLOAD body bytes for a dput (the staying request:
 * the old put call this test used is removed with the old DHT). */
static int make_record(const nodus_identity_t *id, uint64_t seq,
                       uint8_t body[PAYLOAD], kad_record_t *r) {
    memset(r, 0, sizeof(*r));
    r->kind = KAD_KIND_OWNED;
    snprintf((char *)r->label, sizeof(r->label), "disconnect-%llu",
             (unsigned long long)seq);
    r->pk = id->pk;
    r->seq = seq;
    r->end = nodus_time_now() + 3600;
    memset(body, (int)(seq & 0xff), PAYLOAD);
    r->body = body;
    r->body_len = PAYLOAD;
    return kad_record_sign(r, &id->sk);
}

static void *fake_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&g_fake.stop)) nodus_tcp_poll(g_fake.tcp, 20);
    return NULL;
}

typedef struct {
    nodus_client_t         *client;
    const nodus_identity_t *id;
    atomic_bool            *stop;
    int                     sent;     /* dputs that returned */
    int                     ok;       /* of those, rc == 0 */
} sender_t;

static void *sender_fn(void *arg) {
    sender_t *s = (sender_t *)arg;
    uint8_t data[PAYLOAD];
    kad_record_t rec;
    uint64_t seq = 0;
    while (!atomic_load(s->stop)) {
        seq++;
        int rc = -1;
        nodus_dput_result_t res;
        if (make_record(s->id, seq, data, &rec) == 0)
            rc = nodus_client_dput(s->client, &rec, REQUEST_TIMEOUT_MS, &res);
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

static long mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)(ts.tv_sec * 1000L + ts.tv_nsec / 1000000L);
}

static long g_t0;
#define STEP(...) do { printf("  [%6ldms] ", mono_ms() - g_t0); \
                       printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

/* join with a deadline: a thread that does not finish is a failed CHECK and
 * the test ends, it never hangs. */
static bool join_bounded(pthread_t t, int limit_ms, const char *what) {
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += limit_ms / 1000;
    if (pthread_timedjoin_np(t, NULL, &dl) == 0) return true;
    printf("  FAIL %s did not finish within %d ms\n", what, limit_ms);
    return false;
}

/* Condemn the client's connection from outside the read thread (the owner's
 * way, nodus_tcp.h nodus_tcp_request_close): the transport closes it at the
 * end of its next poll on the read thread, which runs client_on_disconnect
 * there and frees the connection when that poll returns. Caller holds
 * client->send_mutex (so the pointer read is race-free). Used instead of
 * nodus_client_suspend: suspend takes poll_mutex, and the read thread
 * unlocks and re-locks it back to back around every 100 ms poll, so a
 * waiter can starve for a minute (read_thread_fn). */
static void condemn_conn_locked(nodus_client_t *client) {
    nodus_tcp_conn_t *conn = (nodus_tcp_conn_t *)client->conn;
    if (!conn) return;
    pthread_mutex_lock(&client->wbuf_mutex);        /* the transport write lock */
    nodus_tcp_request_close(conn);
    pthread_mutex_unlock(&client->wbuf_mutex);
}

typedef struct {
    nodus_client_t *client;
    kad_record_t    rec;      /* signed before the thread starts */
    int             rc;
} one_put_t;

static void *one_put_fn(void *arg) {
    one_put_t *p = (one_put_t *)arg;
    nodus_dput_result_t res;
    STEP("S: dput issued");
    p->rc = nodus_client_dput(p->client, &p->rec, REQUEST_TIMEOUT_MS, &res);
    STEP("S: dput returned rc=%d", p->rc);
    return NULL;
}

/* Case 1: one deterministic interleaving of a send against a teardown. */
static void deterministic_case(nodus_client_t *client, const nodus_identity_t *id) {
    uint8_t body[PAYLOAD];
    for (int it = 0; it < DET_ITERS; it++) {
        pthread_t s;
        one_put_t put;
        memset(&put, 0, sizeof(put));
        put.client = client;
        if (make_record(id, (uint64_t)it + 1, body, &put.rec) != 0) {
            CHECK(false, "case 1: record signed");
            return;
        }

        STEP("case 1 iteration %d: T locks send_mutex", it);
        pthread_mutex_lock(&client->send_mutex);
        int s_ok = pthread_create(&s, NULL, one_put_fn, &put) == 0;
        sleep_ms(SETTLE_MS);                       /* S reaches the lock */
        STEP("T: condemning the connection");
        condemn_conn_locked(client);
        sleep_ms(DWELL_MS);                  /* read thread closes it (old) / blocks (new) */
        STEP("T: unlocking send_mutex");
        pthread_mutex_unlock(&client->send_mutex);
        bool joined = s_ok && join_bounded(s, JOIN_MS, "S");
        STEP("T: S joined=%d", (int)joined);
        CHECK(joined, "case 1: sender returned");
        if (!joined) {          /* S still uses put and body of this frame */
            fflush(stdout);
            _Exit(1);
        }

        bool ready = wait_ready(client);
        STEP("T: client ready=%d", (int)ready);
        CHECK(ready, "case 1: client READY again (reconnected)");
        if (!ready) return;
    }
}

int main(void) {
    printf("=== client send vs connection teardown (C-02) ===\n");
    g_t0 = mono_ms();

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
    cfg.request_timeout_ms = REQUEST_TIMEOUT_MS;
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

    deterministic_case(client, id);

    atomic_bool stop;
    atomic_init(&stop, false);
    pthread_t th[SENDERS];
    sender_t st[SENDERS];
    for (int i = 0; i < SENDERS; i++) {
        st[i].client = client;
        st[i].id = id;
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
        pthread_mutex_lock(&client->send_mutex);
        condemn_conn_locked(client);
        pthread_mutex_unlock(&client->send_mutex);
        if (!wait_ready(client)) not_ready++;
    }

    atomic_store(&stop, true);
    int sent = 0, ok = 0;
    for (int i = 0; i < SENDERS; i++) {
        if (!join_bounded(th[i], JOIN_MS, "stress sender")) {
            fflush(stdout);
            _Exit(1);           /* the sender still uses st and client */
        }
        sent += st[i].sent;
        ok += st[i].ok;
    }

    CHECK(not_ready == 0, "client returned to READY after every resume");
    CHECK(nodus_client_is_ready(client), "client READY at the end");
    CHECK(sent > 0 && ok > 0, "dputs returned and some succeeded");
    printf("  [info] dputs returned=%d ok=%d fake_dputs=%d rounds=%d\n",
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
