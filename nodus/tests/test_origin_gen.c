/**
 * Nodus — DHT origins carry a session generation (component split item 29).
 *
 * Decision docs/plans/decisions/2026-10-01-nodus-component-split.md item 29
 * (approved 2026-10-02): a DHT answer sent LATER than its request goes only to
 * the session that asked. A store without an end is such a request: its answer
 * waits for "has the writer a chain name", which this test gives when it likes.
 * With a bare slot as origin, a client accepted into the slot of one that went
 * away would get the previous client's answer.
 *
 * Pins down, in-process (no socket to another node, the store in memory, no
 * clock in any assertion):
 *   1. DHT guard alone (a capturing host): a client's slot is closed and opened
 *      again while its store waits: the answer is not sent; the same session
 *      still in its slot GETS its answer, addressed with its generation; a slot
 *      that was closed and not opened again gets nothing.
 *   2. Core guard alone (nodus_server_dht_host's send_to_origin): a frame
 *      for a live slot with another generation is NOT written to that
 *      slot's connection (-1); the matching generation is written. Client
 *      and 4002 sessions both. unsent and close_origin look at it too.
 *   3. Both together (core's host under the in-process DHT, the question going
 *      through the chain backend): the reused slot's new connection receives
 *      nothing of the old one; its own answer arrives, with its own txn id.
 *
 * Not covered here: the assignment of generations in core's accept /
 * connect callbacks (on_tcp_accept, on_inter_connect, on_inter_accept are
 * static transport callbacks a calloc'd server does not reach); cases 2
 * and 3 assign them the way those callbacks do.
 *
 * Flags, environment: none. Leaves nothing. How it could pass falsely: "no
 * answer" is looked at after the later request of the same case was answered,
 * so a DHT that answers nobody fails.
 */

#include "server/nodus_server.h"
#include "server/nodus_dht_backend.h"
#include "kad/kad_client_wire.h"
#include "protocol/nodus_tier2.h"
#include "protocol/nodus_wire.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define TEST(name) do { printf("  %-60s", name); } while(0)
#define PASS()     do { printf("PASS\n"); passed++; } while(0)
#define FAIL(msg)  do { printf("FAIL: %s\n", msg); failed++; } while(0)
#define CHECK(c, m) do { if (!(c)) { FAIL(m); goto out; } } while(0)

static int passed = 0;
static int failed = 0;

#define SLOT 5
#define PASSES 2000     /* a bound on passes; its end is a failure */

static nodus_identity_t g_node, g_writer;

static nodus_dht_origin_t client_origin(int slot, uint64_t gen) {
    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_CLIENT, slot, gen };
    return o;
}

/* ── The chain's side ──────────────────────────────────────────────── */

static uint64_t g_ask[4];       /* the questions, not answered by themselves */
static int      g_asks;

static int ask(uint64_t number) {
    if (g_asks == 4) return -1;
    g_ask[g_asks++] = number;
    return 0;
}

static void one_role(nodus_inter_role_list_t *out) {
    memset(out, 0, sizeof(*out));
    out->height = 1;
    out->validators[0] = g_node.node_id;
    out->validator_count = 1;
}

/* ── A host that records what the DHT sends ────────────────────────── */

typedef struct {
    int                calls;
    nodus_dht_origin_t last;
    long               txn;     /* of the last answer, -1 when it is no dput's */
} capture_t;

static long payload_txn(const uint8_t *p, size_t len) {
    kad_cw_put_ans_t a;
    if (kad_cw_put_ans_decode(p, len, &a) != KAD_OK || a.code != KAD_PUT_STORED)
        return -1;
    return (long)a.txn;
}

static int capture_send(void *ctx, nodus_dht_origin_t origin,
                        const uint8_t *frame, size_t len) {
    capture_t *c = ctx;
    c->calls++;
    c->last = origin;
    c->txn = payload_txn(frame, len);
    return 0;
}
static void capture_close(void *ctx, nodus_dht_origin_t origin) {
    (void)ctx; (void)origin;
}
static uint64_t capture_unsent(void *ctx, nodus_dht_origin_t origin) {
    (void)ctx; (void)origin;
    return 0;
}
static bool capture_status(void *ctx, uint8_t chain_id[32], uint64_t *height) {
    (void)ctx;
    memset(chain_id, 0x42, 32);
    *height = 1;
    return true;
}
static const nodus_inter_role_list_t *capture_roles(void *ctx) {
    static nodus_inter_role_list_t list;
    (void)ctx;
    one_role(&list);
    return &list;
}
static int capture_ask(void *ctx, const nodus_key_t *fp, uint64_t number) {
    (void)ctx; (void)fp;
    return ask(number);
}

/* ── Requests ──────────────────────────────────────────────────────── */

/* A store without an end, from the client in SLOT, until its question for the
 * writer's name is asked. */
static int store_waits(nodus_dht_backend_t *be, uint32_t txn) {
    static const uint8_t body[] = "generation";
    uint8_t buf[KAD_RECORD_CBOR_OVERHEAD + sizeof(body) + 512];
    size_t len = 0;
    kad_record_t r;
    nodus_key_t who;
    memset(&who, 0x77, sizeof(who));
    memset(&r, 0, sizeof(r));
    r.kind = KAD_KIND_OWNED;
    memcpy(r.label, &txn, sizeof(txn));
    r.pk = g_writer.pk;
    r.seq = 1;
    r.body = body;
    r.body_len = sizeof(body);
    if (kad_record_sign(&r, &g_writer.sk) != 0 ||
        kad_cw_put_req_encode(txn, NULL, &r, buf, sizeof(buf), &len) != 0)
        return -1;
    int before = g_asks;
    be->ops->client_frame(be, SLOT, &who, buf, len, txn);
    for (int i = 0; i < PASSES && g_asks == before; i++)
        be->ops->tick(be);
    return g_asks == before + 1 ? 0 : -1;
}

static void ticks(nodus_dht_backend_t *be) {
    for (int i = 0; i < 50; i++)
        be->ops->tick(be);
}

/* ── 1. the DHT's own guard ────────────────────────────────────────── */

static void test_dht_guard(void) {
    TEST("DHT: reused slot gets no deferred reply; same session does");
    capture_t cap;
    memset(&cap, 0, sizeof(cap));
    nodus_dht_host_t host = {
        .identity = &g_node, .ctx = &cap, .send_to_origin = capture_send,
        .close_origin = capture_close, .unsent = capture_unsent,
        .status = capture_status, .roles = capture_roles,
        .ask_name = capture_ask
    };
    nodus_dht_open_t open_with = { .data_path = "", .peer_port = 4002 };
    nodus_dht_backend_t *be = NULL;
    g_asks = 0;
    CHECK(nodus_dht_backend_inproc_new(&host, &be) == 0, "backend");
    CHECK(nodus_dht_backend_inproc_open(be, &open_with) == 0, "open");

    /* Session A (gen 11) asks; it is gone and B (gen 12) holds the slot
     * when the answer is ready. */
    be->ops->session_opened(be, client_origin(SLOT, 11));
    CHECK(store_waits(be, 101) == 0, "A's store does not wait for the name");
    be->ops->session_closed(be, client_origin(SLOT, 11));
    be->ops->session_opened(be, client_origin(SLOT, 12));
    be->ops->name_answer(be, g_ask[0], KAD_NAME_HAS);
    ticks(be);
    CHECK(cap.calls == 0, "A's deferred reply was sent into B's slot");

    /* B asks; B is still there: delivered, addressed with B's gen. */
    CHECK(store_waits(be, 202) == 0, "B's store does not wait for the name");
    CHECK(cap.calls == 0, "answered before the name was known");
    be->ops->name_answer(be, g_ask[1], KAD_NAME_HAS);
    for (int i = 0; i < PASSES && cap.calls == 0; i++)
        be->ops->tick(be);
    CHECK(cap.calls == 1, "B's own deferred reply was not sent");
    CHECK(cap.last.kind == NODUS_DHT_ORIGIN_CLIENT && cap.last.slot == SLOT &&
          cap.last.gen == 12, "reply not addressed to (CLIENT, slot, B's gen)");
    CHECK(cap.txn == 202, "reply is not B's txn");

    /* The slot closed and not reopened: nothing. */
    CHECK(store_waits(be, 303) == 0, "B's second store does not wait");
    be->ops->session_closed(be, client_origin(SLOT, 12));
    be->ops->name_answer(be, g_ask[2], KAD_NAME_HAS);
    ticks(be);
    CHECK(cap.calls == 1, "reply sent to a closed slot");
    PASS();
out:
    if (be) {
        be->ops->stop(be);
        be->ops->close(be);
    }
}

/* ── 2. core's guard ───────────────────────────────────────────────── */

static nodus_tcp_conn_t *conn_new(int slot) {
    nodus_tcp_conn_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->fd = -1;
    c->slot = slot;
    c->state = NODUS_CONN_CONNECTED;   /* send writes into wbuf */
    snprintf(c->ip, sizeof(c->ip), "%s", "10.0.0.9");
    return c;
}

static void conn_free(nodus_tcp_conn_t *c) {
    if (!c) return;
    free(c->wbuf);
    free(c->rbuf);
    free(c->pending_buf);
    free(c);
}

static void test_core_guard(void) {
    TEST("core: send_to_origin writes only to the origin's generation");
    nodus_server_t *srv = calloc(1, sizeof(*srv));
    nodus_tcp_conn_t *cc = conn_new(SLOT);
    nodus_tcp_conn_t *ic = conn_new(SLOT);
    uint8_t payload[64];
    size_t plen = 0;
    nodus_dht_host_t host;
    nodus_dht_origin_t io = { NODUS_DHT_ORIGIN_INTER, SLOT, 8 };
    CHECK(srv && cc && ic, "alloc");
    CHECK(nodus_t2_error(7, NODUS_ERR_UNAVAILABLE, "x", payload, sizeof(payload),
                         &plen) == 0, "encode");
    nodus_server_dht_host(srv, &host);

    srv->sessions[SLOT].conn = cc;
    srv->sessions[SLOT].dht_gen = 8;
    srv->inter_sessions[SLOT].conn = ic;
    srv->inter_sessions[SLOT].dht_gen = 9;

    CHECK(host.send_to_origin(host.ctx, client_origin(SLOT, 7), payload, plen) == -1,
          "client: stale generation not refused");
    CHECK(cc->wlen == 0, "client: stale generation written to the connection");
    CHECK(host.send_to_origin(host.ctx, io, payload, plen) == -1,
          "inter: stale generation not refused");
    CHECK(ic->wlen == 0, "inter: stale generation written to the connection");
    host.close_origin(host.ctx, client_origin(SLOT, 7));
    host.close_origin(host.ctx, io);
    CHECK(srv->sessions[SLOT].conn == cc && srv->inter_sessions[SLOT].conn == ic &&
          cc->state == NODUS_CONN_CONNECTED && ic->state == NODUS_CONN_CONNECTED,
          "a stale generation ended the slot's session");

    /* The fixture connection has no socket (fd -1): the frame is appended to
     * wbuf, then the flush fails and nodus_tcp_send returns -1 (nodus_tcp.c
     * send_progress_locked, "write failed"). So the discriminator is the
     * buffer — written for the own generation, untouched for a stale one —
     * not the return code. */
    (void)host.send_to_origin(host.ctx, client_origin(SLOT, 8), payload, plen);
    CHECK(cc->wlen > 0, "client: own generation not written");
    CHECK(host.unsent(host.ctx, client_origin(SLOT, 8)) == cc->wlen - cc->wpos,
          "client: what is not sent yet is not reported");
    CHECK(host.unsent(host.ctx, client_origin(SLOT, 7)) == 0,
          "client: another session's bytes reported");
    io.gen = 9;
    (void)host.send_to_origin(host.ctx, io, payload, plen);
    CHECK(ic->wlen > 0, "inter: own generation not written");
    PASS();
out:
    conn_free(cc);
    conn_free(ic);
    free(srv);
}

/* ── 3. both, through core's host ──────────────────────────────────── */

static nodus_chain_name_fn g_name_cb;
static void               *g_name_ctx;

static void chain_name(nodus_chain_backend_t *b, const nodus_key_t *fp,
                       uint64_t number, nodus_chain_name_fn cb, void *ctx) {
    (void)b; (void)fp;
    g_name_cb = cb;
    g_name_ctx = ctx;
    ask(number);
}

/* What core does in on_tcp_accept / on_tcp_disconnect, for the slot. */
static void core_accept(nodus_server_t *srv, nodus_tcp_conn_t *conn) {
    nodus_session_t *s = &srv->sessions[conn->slot];
    memset(s, 0, sizeof(*s));
    s->conn = conn;
    s->dht_gen = ++srv->next_session_gen;
    srv->dht->ops->session_opened(srv->dht, client_origin(conn->slot, s->dht_gen));
}

static void core_disconnect(nodus_server_t *srv, nodus_tcp_conn_t *conn) {
    nodus_session_t *s = &srv->sessions[conn->slot];
    uint64_t gen = s->dht_gen;
    memset(s, 0, sizeof(*s));
    srv->dht->ops->session_closed(srv->dht, client_origin(conn->slot, gen));
}

static void test_end_to_end(void) {
    TEST("core + DHT: new client in a reused slot gets only its own reply");
    static const nodus_chain_backend_ops_t chain_ops = { .name = chain_name };
    nodus_chain_backend_t chain = { .ops = &chain_ops };
    nodus_server_t *srv = calloc(1, sizeof(*srv));
    nodus_tcp_conn_t *a = conn_new(SLOT);
    nodus_tcp_conn_t *bc = conn_new(SLOT);
    nodus_dht_host_t host;
    nodus_dht_open_t open_with = { .data_path = "", .peer_port = 4002 };
    g_asks = 0;
    CHECK(srv && a && bc, "alloc");
    srv->identity = g_node;
    srv->chain = &chain;
    one_role(&srv->inter_roles);
    srv->inter_roles_have = true;
    nodus_server_dht_host(srv, &host);
    CHECK(nodus_dht_backend_inproc_new(&host, &srv->dht) == 0, "backend");
    CHECK(nodus_dht_backend_inproc_open(srv->dht, &open_with) == 0, "open");

    core_accept(srv, a);
    CHECK(store_waits(srv->dht, 111) == 0, "A's store does not wait");
    core_disconnect(srv, a);
    core_accept(srv, bc);
    CHECK(srv->sessions[SLOT].dht_gen == 2, "B's generation");
    g_name_cb(g_name_ctx, g_ask[0], KAD_NAME_HAS);
    ticks(srv->dht);
    CHECK(bc->wlen == 0, "A's deferred reply reached B's connection");
    CHECK(a->wlen == 0, "A's reply written after A left");

    CHECK(store_waits(srv->dht, 222) == 0, "B's store does not wait");
    g_name_cb(g_name_ctx, g_ask[1], KAD_NAME_HAS);
    for (int i = 0; i < PASSES && bc->wlen == 0; i++)
        srv->dht->ops->tick(srv->dht);
    CHECK(bc->wlen > NODUS_FRAME_HEADER_SIZE, "B's own reply did not arrive");
    {
        nodus_frame_t fr;
        CHECK(nodus_frame_decode(bc->wbuf, bc->wlen, &fr) > 0, "frame");
        CHECK(payload_txn(fr.payload, fr.payload_len) == 222, "B got another txn");
    }
    PASS();
out:
    if (srv && srv->dht) {
        srv->dht->ops->stop(srv->dht);
        srv->dht->ops->close(srv->dht);
    }
    conn_free(a);
    conn_free(bc);
    free(srv);
}

int main(void) {
    static const uint8_t seed[2][32] = { { 0x11 }, { 0x12 } };
    printf("=== Split item 29: DHT origins carry a session generation ===\n");
    if (nodus_identity_from_seed(seed[0], &g_node) != 0 ||
        nodus_identity_from_seed(seed[1], &g_writer) != 0)
        return 1;
    test_dht_guard();
    test_core_guard();
    test_end_to_end();
    nodus_identity_clear(&g_node);
    nodus_identity_clear(&g_writer);
    printf("\n%d passed, %d failed\n", passed, failed);
    return failed > 0 ? 1 : 0;
}
