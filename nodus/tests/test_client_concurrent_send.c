/**
 * Concurrent sends on one nodus_client against its own read thread.
 *
 * What it proves: every request a caller hands to nodus_client reaches the
 * node EXACTLY ONCE while the client's read thread is polling the same
 * connection. Before the transport's write lock (nodus_tcp_set_write_lock)
 * a caller's nodus_tcp_send and the read thread's write drain both flushed
 * the same wbuf range with no common lock: the same frame left the socket
 * twice (the node answered twice, the second answer logged "unknown txn"),
 * and a realloc under the other thread's write crashed the process. Found by
 * the Nodus Connect fault matrix under load (nodus/BUGS.md).
 *
 * How: a fake node (nodus_tcp on its own thread) answers every dput with a
 * STORED answer and counts every dput by its txn id. SENDERS threads each
 * issue PUTS large dputs (a signed record with a PAYLOAD-byte body — far
 * above one write(2), so the read thread's drain gets work) through one
 * connected client. Every dput must return 0 with the STORED outcome, every
 * txn must arrive exactly once, and the total must be SENDERS * PUTS * ROUNDS.
 * (The old put call this test used is removed with the old DHT; dput is the
 * staying request that carries a large body. The race under test is in the
 * transport's write path, which is the same for every request.)
 *
 * Handshake (4001 plan 4.2, step 7): the fake node is a secret-connection
 * responder (nodus_test_session.h) and the client carries its fingerprint and
 * the test chain id; the old hello / auth answers are gone. A node that never
 * authenticated would fail the connect FATAL, so a pass needs the real session.
 *
 * Requires: a default build; no compile flags, no environment (ASan/UBSan run
 * by the orchestrator is the useful one: this is the write-lock race). Leaves
 * nothing behind (one loopback port, closed at exit).
 * How it can lie: the race needs the drain and a send to overlap; on an idle
 * machine with an enormous socket buffer one run could pass on the old code
 * too. ROUNDS repeats the whole burst so the window is crossed many times;
 * the old code failed every run under the Connect fault matrix's load.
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

#define SENDERS   4
#define PUTS      16
#define ROUNDS    4
#define PAYLOAD   (192 * 1024)
#define MAX_TXN   4096
#define FAKE_BUF  4096
/* The client's request timeout and the timeout every dput is given (dput
 * would otherwise use its own default, NODUS_DPUT_TIMEOUT_MS). */
#define REQUEST_TIMEOUT_MS 20000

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
    atomic_int    seen[MAX_TXN];
    atomic_int    puts;
    atomic_int    out_of_range;
    nodus_identity_t node;
    nodus_inter_session_module_t *mod;
} g_fake;

static void on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                     size_t len, void *ctx) {
    (void)ctx;
    kad_cw_peek_t pk;
    if (kad_cw_peek(payload, len, &pk) != KAD_OK || pk.type != 'q' || !pk.is_put)
        return;
    atomic_fetch_add(&g_fake.puts, 1);
    if (pk.txn < MAX_TXN) atomic_fetch_add(&g_fake.seen[pk.txn], 1);
    else atomic_fetch_add(&g_fake.out_of_range, 1);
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

static void *fake_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&g_fake.stop)) nodus_tcp_poll(g_fake.tcp, 20);
    return NULL;
}

typedef struct {
    nodus_client_t         *client;
    const nodus_identity_t *id;
    int                     failures;
} sender_t;

static void *sender_fn(void *arg) {
    sender_t *s = (sender_t *)arg;
    uint8_t *data = malloc(PAYLOAD);
    if (!data) { s->failures = PUTS; return NULL; }
    for (int i = 0; i < PUTS; i++) {
        memset(data, (int)(i & 0xff), PAYLOAD);
        kad_record_t r;
        memset(&r, 0, sizeof(r));
        r.kind = KAD_KIND_OWNED;
        snprintf((char *)r.label, sizeof(r.label), "concurrent-%d", i);
        r.pk = s->id->pk;
        r.seq = (uint64_t)i + 1;
        r.end = nodus_time_now() + 3600;
        r.body = data;
        r.body_len = PAYLOAD;
        nodus_dput_result_t res;
        if (kad_record_sign(&r, &s->id->sk) != 0 ||
            nodus_client_dput(s->client, &r, REQUEST_TIMEOUT_MS, &res) != 0 ||
            res.outcome != NODUS_DPUT_STORED)
            s->failures++;
    }
    free(data);
    return NULL;
}

int main(void) {
    printf("=== client concurrent send vs read-thread drain ===\n");

    g_fake.tcp = calloc(1, sizeof(nodus_tcp_t));
    g_fake.buf = malloc(FAKE_BUF);
    if (!g_fake.tcp || !g_fake.buf || nodus_tcp_init(g_fake.tcp, -1) != 0) {
        printf("FATAL: fake node\n");
        return 1;
    }
    g_fake.tcp->on_frame = on_frame;
    /* The fake node is a secret-connection responder (nodus_test_session.h). */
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
    nts_trust(&cfg, &g_fake.node);
    if (!id || !client || nodus_identity_generate(id) != 0 ||
        nodus_client_init(client, &cfg, id) != 0 ||
        nodus_client_connect(client) != 0 || !nodus_client_is_ready(client)) {
        printf("FATAL: client did not connect to the fake node\n");
        return 1;
    }

    int failures = 0;
    for (int r = 0; r < ROUNDS; r++) {
        pthread_t th[SENDERS];
        sender_t st[SENDERS];
        for (int i = 0; i < SENDERS; i++) {
            st[i].client = client;
            st[i].id = id;
            st[i].failures = 0;
            if (pthread_create(&th[i], NULL, sender_fn, &st[i]) != 0) {
                printf("FATAL: sender thread\n");
                return 1;
            }
        }
        for (int i = 0; i < SENDERS; i++) {
            pthread_join(th[i], NULL);
            failures += st[i].failures;
        }
    }

    int total = SENDERS * PUTS * ROUNDS;
    int dup = 0, missing = 0;
    /* every dput gets its own txn id */
    int seen_total = 0;
    for (int t = 0; t < MAX_TXN; t++) {
        int c = atomic_load(&g_fake.seen[t]);
        if (c > 1) dup++;
        seen_total += c > 0 ? 1 : 0;
    }
    missing = total - seen_total;

    CHECK(failures == 0, "every dput returned 0 and STORED (its reply arrived)");
    CHECK(atomic_load(&g_fake.out_of_range) == 0, "every txn id within the counted range");
    CHECK(dup == 0, "no dput reached the node twice");
    CHECK(missing == 0, "every dput reached the node");
    CHECK(atomic_load(&g_fake.puts) == total, "frames received == dputs sent");
    printf("  [info] sent=%d received=%d distinct=%d duplicated_txns=%d failures=%d\n",
           total, atomic_load(&g_fake.puts), seen_total, dup, failures);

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
