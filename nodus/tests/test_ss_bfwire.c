/**
 * @file nodus/tests/test_ss_bfwire.c
 * @brief State sync AD-5 / AD-6: the 0x62 codec, the derived sizes (M and the
 *        receive cap) and the joiner's request table. Plan
 *        docs/plans/approved/2026-12-10-statesync.md §2.4, §5.3 item 5.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  SIZES   NSS_BF_LB_BOUND is exactly cmt_pb_light_block_upper_bound(128,
 *          128) (the largest light block at DNA_MAX_ACTIVE_VALIDATORS), it is
 *          below the dnac_light_block ceiling, the tight field-by-field size
 *          at 7 validators (the header's formula) lies inside SS-0 item 3's
 *          measured 50 214 .. 54 897 bytes, and a response of NSS_BF_M such
 *          blocks encodes to no more than NSS_BF_RECV_CAP and decodes back.
 *  CODEC   request / response round trips (every field), the kind and request
 *          id from `nss_bf_peek` without a body decode, and each refusal:
 *          from 0, to < from, max_count 0 or > M, a repeated or unknown
 *          field, a wrong wire type, a second sum member, trailing bytes,
 *          a truncated message, a response above M blocks, a busy response
 *          that carries a block, an empty block.
 *  CLIENT  the joiner's request table over a mock host: an answered request
 *          wakes its worker with the message bytes; an unsolicited response
 *          (another peer, another id, nothing outstanding) is dropped and the
 *          worker keeps waiting; a late answer after the deadline is dropped
 *          and frees nothing twice; a peer that left, a failed send and a
 *          stop each end the wait with their own status.
 *  REFRESH nss_bf_fetch_refresh_heights follows a peer by its id string: the
 *          same id listed again with different bytes after the NUL keeps and
 *          updates its advertised height; no advertisement reads as none.
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  None. In-process, one worker thread, no network, no file.
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  Nothing.
 * ── HOW IT CAN FALSELY PASS ────────────────────────────────────────────
 *  The size formula in the header is re-derived here by the SAME author;
 *  the bound itself is checked against the codec's function, the tight
 *  size against a measured range. The TIMEOUT case waits a fixed 30 ms for
 *  an answer that can never come (the result does not depend on timing).
 *  The worker is found parked by polling the table's own count with a
 *  bounded yield loop, never a sleep.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE

#include "witness/nodus_witness_ss_bfclient.h"
#include "witness/nodus_witness_ss_bffetch.h"
#include "witness/nodus_witness_ss_bfwire.h"

#include "dnac/cmt_light_block.h"
#include "dnac/cmt_validator_set.h"
#include "nodus/nodus.h"

#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; \
    fprintf(stderr, "T-BFWIRE FAIL %s:%d: ", __FILE__, __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

/* ── sizes ─────────────────────────────────────────────────────────────── */

static void t_sizes(void) {
    CHECK(CMT_VALSET_MAX == 128, "CMT_VALSET_MAX is %d", (int)CMT_VALSET_MAX);
    CHECK(cmt_pb_light_block_upper_bound(128, 128) == NSS_BF_LB_BOUND,
          "upper bound %zu, constant %u",
          cmt_pb_light_block_upper_bound(128, 128), NSS_BF_LB_BOUND);
    CHECK(NSS_BF_LB_BOUND <= NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES,
          "a light block above the dnac_light_block ceiling");
    /* the header's per-term arithmetic */
    CHECK(1080u + 128u * 4719u + 129u * 2673u == NSS_BF_LB_BOUND,
          "the hand derivation differs from the constant");
    /* tight size at 7 validators: header 763, commit fixed ~100, 7 CommitSig
     * of 4 683 (incl. frame), 8 validator entries of 2 652 (7 + proposer),
     * ~10 for the total voting power */
    size_t tight7 = 763u + 100u + 7u * 4683u + 8u * 2652u + 10u;
    CHECK(tight7 >= 50214u && tight7 <= 54897u,
          "tight size at 7 validators %zu is outside SS-0 item 3's range",
          tight7);
    CHECK(tight7 <= cmt_pb_light_block_upper_bound(7, 7),
          "the bound is below the tight size");
    /* a full response of M largest blocks */
    uint8_t *blk = malloc(NSS_BF_LB_BOUND);
    nss_bf_resp_t r;
    memset(&r, 0, sizeof(r));
    memset(blk, 0xAB, NSS_BF_LB_BOUND);
    r.request_id = UINT64_MAX;                         /* the widest varint */
    r.n = NSS_BF_M;
    r.more = true;
    for (size_t i = 0; i < NSS_BF_M; i++) {
        r.lb[i] = blk;
        r.lb_len[i] = NSS_BF_LB_BOUND;
    }
    size_t need = nss_bf_resp_encoded_len(&r);
    CHECK(need != 0 && need <= NSS_BF_RECV_CAP,
          "a full response is %zu bytes, the cap %u", need, NSS_BF_RECV_CAP);
    uint8_t *out = malloc(need ? need : 1);
    CHECK(out && nss_bf_resp_encode(&r, out, need) == need, "encode full");
    nss_bf_resp_t d;
    CHECK(out && nss_bf_resp_decode(out, need, &d) == 0 && d.n == NSS_BF_M &&
          d.lb_len[NSS_BF_M - 1] == NSS_BF_LB_BOUND && d.more &&
          d.request_id == UINT64_MAX, "decode full");
    printf("T-BFWIRE sizes: bound %u, full response %zu of cap %u (margin %zu)\n",
           NSS_BF_LB_BOUND, need, NSS_BF_RECV_CAP,
           (size_t)NSS_BF_RECV_CAP - need);
    free(out);
    free(blk);
}

/* ── codec ─────────────────────────────────────────────────────────────── */

static void t_request(void) {
    nss_bf_req_t q = { 77, 10, 25, 8 }, d;
    uint8_t b[NSS_BF_REQ_MAX];
    size_t n = nss_bf_req_encode(&q, b, sizeof(b));
    CHECK(n > 0, "encode request");
    CHECK(nss_bf_req_decode(b, n, &d) == 0 && d.request_id == 77 &&
          d.from_height == 10 && d.to_height == 25 && d.max_count == 8,
          "request round trip");
    int kind = 0;
    uint64_t id = 0;
    CHECK(nss_bf_peek(b, n, &kind, &id) == 0 && kind == NSS_BF_KIND_REQUEST &&
          id == 77, "peek request");
    /* the rules */
    nss_bf_req_t bad[] = { { 1, 0, 5, 1 }, { 1, 9, 8, 1 }, { 1, 1, 5, 0 },
                           { 1, 1, 5, NSS_BF_M + 1 }, { 1, -3, 5, 1 } };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        CHECK(nss_bf_req_encode(&bad[i], b, sizeof(b)) == 0,
              "encode accepted bad request %zu", i);
    /* hand-built refusals */
    static const uint8_t dup[]  = { 0x0a, 0x08, 0x10, 0x01, 0x10, 0x01,
                                    0x18, 0x02, 0x20, 0x01 };
    static const uint8_t unk[]  = { 0x0a, 0x08, 0x10, 0x01, 0x18, 0x02,
                                    0x20, 0x01, 0x28, 0x01 };
    static const uint8_t wt[]   = { 0x0a, 0x08, 0x12, 0x00, 0x18, 0x02,
                                    0x20, 0x01, 0x10, 0x01 };
    static const uint8_t trail[] = { 0x0a, 0x06, 0x10, 0x01, 0x18, 0x02,
                                     0x20, 0x01, 0x00 };
    static const uint8_t both[] = { 0x0a, 0x06, 0x10, 0x01, 0x18, 0x02,
                                    0x20, 0x01, 0x12, 0x00 };
    static const uint8_t ok[]   = { 0x0a, 0x06, 0x10, 0x01, 0x18, 0x02,
                                    0x20, 0x01 };
    CHECK(nss_bf_req_decode(ok, sizeof(ok), &d) == 0, "the hand-built base");
    CHECK(nss_bf_req_decode(dup, sizeof(dup), &d) != 0, "repeated field");
    CHECK(nss_bf_req_decode(unk, sizeof(unk), &d) != 0, "unknown field");
    CHECK(nss_bf_req_decode(wt, sizeof(wt), &d) != 0, "wrong wire type");
    CHECK(nss_bf_req_decode(trail, sizeof(trail), &d) != 0, "trailing byte");
    CHECK(nss_bf_req_decode(both, sizeof(both), &d) != 0, "second sum member");
    CHECK(nss_bf_req_decode(ok, sizeof(ok) - 1, &d) != 0, "truncated");
    CHECK(nss_bf_req_decode(ok, 0, &d) != 0, "empty");
}

static void t_response(void) {
    static const uint8_t a[] = { 1, 2, 3 }, c[] = { 9 };
    nss_bf_resp_t r, d;
    memset(&r, 0, sizeof(r));
    r.request_id = 5;
    r.n = 2;
    r.lb[0] = a; r.lb_len[0] = sizeof(a);
    r.lb[1] = c; r.lb_len[1] = sizeof(c);
    r.more = true;
    uint8_t b[64];
    size_t n = nss_bf_resp_encode(&r, b, sizeof(b));
    CHECK(n == nss_bf_resp_encoded_len(&r) && n > 0, "encode response");
    CHECK(nss_bf_resp_decode(b, n, &d) == 0 && d.request_id == 5 && d.n == 2 &&
          d.lb_len[0] == 3 && memcmp(d.lb[0], a, 3) == 0 && d.lb[1][0] == 9 &&
          d.more && !d.busy, "response round trip");
    int kind = 0;
    uint64_t id = 0;
    CHECK(nss_bf_peek(b, n, &kind, &id) == 0 && kind == NSS_BF_KIND_RESPONSE &&
          id == 5, "peek response");
    CHECK(nss_bf_req_decode(b, n, (nss_bf_req_t[1]){ 0 }) != 0,
          "a response is not a request");

    /* empty and busy */
    nss_bf_resp_t e;
    memset(&e, 0, sizeof(e));
    e.request_id = 6;
    n = nss_bf_resp_encode(&e, b, sizeof(b));
    CHECK(n > 0 && nss_bf_resp_decode(b, n, &d) == 0 && d.n == 0 && !d.busy &&
          !d.more, "an empty response is valid (none held)");
    e.busy = true;
    n = nss_bf_resp_encode(&e, b, sizeof(b));
    CHECK(n > 0 && nss_bf_resp_decode(b, n, &d) == 0 && d.busy && d.n == 0,
          "a busy response");
    /* rules */
    nss_bf_resp_t x = r;
    x.busy = true;
    CHECK(nss_bf_resp_encode(&x, b, sizeof(b)) == 0, "busy with blocks");
    x = r;
    x.lb_len[0] = 0;
    CHECK(nss_bf_resp_encode(&x, b, sizeof(b)) == 0, "an empty block");
    x = r;
    x.n = NSS_BF_M + 1;
    CHECK(nss_bf_resp_encode(&x, b, sizeof(b)) == 0, "more than M blocks");
    CHECK(nss_bf_resp_encode(&r, b, 3) == 0, "a short buffer");
    /* nine blocks, hand-built */
    uint8_t nine[2 + 9 * 3];
    nine[0] = 0x12;
    nine[1] = 9 * 3;
    for (int i = 0; i < 9; i++) {
        nine[2 + i * 3] = 0x12;
        nine[3 + i * 3] = 1;
        nine[4 + i * 3] = 0xAA;
    }
    CHECK(nss_bf_resp_decode(nine, sizeof(nine), &d) != 0, "nine blocks");
    static const uint8_t unk[] = { 0x12, 0x02, 0x28, 0x01 };
    CHECK(nss_bf_resp_decode(unk, sizeof(unk), &d) != 0, "unknown field");
    static const uint8_t badbool[] = { 0x12, 0x02, 0x18, 0x02 };
    CHECK(nss_bf_resp_decode(badbool, sizeof(badbool), &d) != 0, "bool of 2");
    CHECK(nss_bf_peek((const uint8_t *)"\x22\x00", 2, &kind, &id) != 0,
          "peek: field 4 is no sum member");
}

/* ── the joiner's request table ───────────────────────────────────────── */

typedef struct {
    char     sent_peer[NSS_BFC_PEER_CAP];
    uint8_t  sent[NSS_BF_REQ_MAX];
    size_t   sent_len;
    int      sends;
    bool     send_ok;
    bool     peer_here;
} mock_t;

static bool m_send(void *ctx, const char *peer, const uint8_t *msg, size_t len) {
    mock_t *m = ctx;
    if (!m->send_ok) return false;
    snprintf(m->sent_peer, sizeof(m->sent_peer), "%s", peer);
    memcpy(m->sent, msg, len);
    m->sent_len = len;
    m->sends++;
    return true;
}
static bool m_has(void *ctx, const char *peer) {
    (void)peer;
    return ((mock_t *)ctx)->peer_here;
}
static size_t m_peers(void *ctx, char (*ids)[NSS_BFC_PEER_CAP], size_t cap) {
    (void)ctx;
    if (cap < 2) return 0;
    snprintf(ids[0], NSS_BFC_PEER_CAP, "peerA");
    snprintf(ids[1], NSS_BFC_PEER_CAP, "peerB");
    return 2;
}

typedef struct {
    nss_bf_client_t *c;
    const char      *peer;
    int64_t          timeout_ns;
    nss_bfc_status_t st;
    uint8_t         *msg;
    size_t           len;
} wk_t;

static void *worker(void *a) {
    wk_t *w = a;
    w->st = nss_bf_client_request(w->c, w->peer, 100, 107, 8, w->timeout_ns,
                                  &w->msg, &w->len);
    return NULL;
}

/* park until the worker's request is in the table (bounded yield loop) */
static int wait_parked(nss_bf_client_t *c) {
    for (long i = 0; i < 200000000L; i++) {
        if (nss_bf_client_outstanding(c) == 1) return 0;
        sched_yield();
    }
    return -1;
}

static size_t make_response(uint64_t id, uint8_t *out, size_t cap) {
    static const uint8_t blk[] = { 1, 2, 3, 4 };
    nss_bf_resp_t r;
    memset(&r, 0, sizeof(r));
    r.request_id = id;
    r.n = 1;
    r.lb[0] = blk;
    r.lb_len[0] = sizeof(blk);
    return nss_bf_resp_encode(&r, out, cap);
}

static void t_client(void) {
    nss_bf_client_t *c = nss_bf_client_new();
    mock_t m;
    nss_bf_io_t io = { &m, m_send, m_has, m_peers };
    CHECK(c != NULL, "client");
    if (!c) return;

    /* answered */
    memset(&m, 0, sizeof(m));
    m.send_ok = true;
    m.peer_here = true;
    wk_t w = { c, "peerA", 10LL * 1000000000LL, NSS_BFC_FAULT, NULL, 0 };
    pthread_t th;
    pthread_create(&th, NULL, worker, &w);
    CHECK(wait_parked(c) == 0, "the worker parked");
    nss_bf_client_pump(c, &io);
    CHECK(m.sends == 1 && strcmp(m.sent_peer, "peerA") == 0, "request sent");
    nss_bf_req_t q;
    CHECK(nss_bf_req_decode(m.sent, m.sent_len, &q) == 0 && q.from_height == 100 &&
          q.to_height == 107 && q.max_count == 8 && q.request_id != 0,
          "the request on the wire");
    uint8_t rb[64];
    size_t rl = make_response(q.request_id, rb, sizeof(rb));
    /* unsolicited: another peer, another id */
    CHECK(nss_bf_client_receive(c, "peerB", rb, rl) == 0, "wrong peer dropped");
    size_t wl = make_response(q.request_id + 1, rb + 32, sizeof(rb) - 32);
    CHECK(nss_bf_client_receive(c, "peerA", rb + 32, wl) == 0, "wrong id dropped");
    CHECK(nss_bf_client_outstanding(c) == 1, "still waiting after unsolicited");
    CHECK(nss_bf_client_receive(c, "peerA", (const uint8_t *)"\x0a\x00", 2) != 0,
          "a request envelope is not a response");
    CHECK(nss_bf_client_receive(c, "peerA", rb, rl) == 0, "the answer");
    pthread_join(th, NULL);
    CHECK(w.st == NSS_BFC_OK && w.msg && w.len == rl && memcmp(w.msg, rb, rl) == 0,
          "the worker got the answer bytes (status %d)", (int)w.st);
    free(w.msg);
    CHECK(nss_bf_client_outstanding(c) == 0, "slot released");
    /* a second answer to the same id is a late one: dropped */
    CHECK(nss_bf_client_receive(c, "peerA", rb, rl) == 0, "duplicate dropped");

    /* timeout, then a late answer */
    memset(&m, 0, sizeof(m));
    m.send_ok = true;
    m.peer_here = true;
    w = (wk_t){ c, "peerA", 30LL * 1000000LL, NSS_BFC_FAULT, NULL, 0 };
    pthread_create(&th, NULL, worker, &w);
    CHECK(wait_parked(c) == 0, "parked (timeout case)");
    nss_bf_client_pump(c, &io);
    CHECK(m.sends == 1 && nss_bf_req_decode(m.sent, m.sent_len, &q) == 0, "sent");
    pthread_join(th, NULL);
    CHECK(w.st == NSS_BFC_TIMEOUT && !w.msg, "no answer: timeout (%d)", (int)w.st);
    rl = make_response(q.request_id, rb, sizeof(rb));
    CHECK(nss_bf_client_receive(c, "peerA", rb, rl) == 0 &&
          nss_bf_client_outstanding(c) == 0, "a late answer is dropped");

    /* the peer left */
    memset(&m, 0, sizeof(m));
    m.send_ok = true;
    m.peer_here = false;
    w = (wk_t){ c, "peerA", 10LL * 1000000000LL, NSS_BFC_FAULT, NULL, 0 };
    pthread_create(&th, NULL, worker, &w);
    CHECK(wait_parked(c) == 0, "parked (gone case)");
    nss_bf_client_pump(c, &io);
    pthread_join(th, NULL);
    CHECK(w.st == NSS_BFC_GONE && m.sends == 0, "peer gone (%d)", (int)w.st);

    /* the send failed */
    memset(&m, 0, sizeof(m));
    m.send_ok = false;
    m.peer_here = true;
    w = (wk_t){ c, "peerA", 10LL * 1000000000LL, NSS_BFC_FAULT, NULL, 0 };
    pthread_create(&th, NULL, worker, &w);
    CHECK(wait_parked(c) == 0, "parked (send case)");
    nss_bf_client_pump(c, &io);
    pthread_join(th, NULL);
    CHECK(w.st == NSS_BFC_GONE, "send failed (%d)", (int)w.st);

    /* the peer snapshot */
    char ids[4][NSS_BFC_PEER_CAP];
    CHECK(nss_bf_client_peers(c, ids, 4) == 2 && strcmp(ids[1], "peerB") == 0,
          "the published peer snapshot");

    /* stop */
    w = (wk_t){ c, "peerA", 10LL * 1000000000LL, NSS_BFC_FAULT, NULL, 0 };
    pthread_create(&th, NULL, worker, &w);
    CHECK(wait_parked(c) == 0, "parked (stop case)");
    nss_bf_client_stop(c);
    pthread_join(th, NULL);
    CHECK(w.st == NSS_BFC_STOPPED, "stopped (%d)", (int)w.st);
    CHECK(nss_bf_client_request(c, "peerA", 1, 2, 1, 1000000, &w.msg, &w.len) ==
          NSS_BFC_STOPPED, "no request after stop");
    nss_bf_client_free(c);
}

/* ── the fetch object's height refresh ────────────────────────────────── */

/* a host that fills the id rows with a filler byte BEFORE the NUL-terminated
 * id, the way the real io_peers leaves the caller's stack bytes after it */
static unsigned char g_filler;
static int64_t g_hi_now;

static size_t rf_peers(void *ctx, char (*ids)[NSS_BFC_PEER_CAP], size_t cap) {
    (void)ctx;
    if (cap < 1) return 0;
    memset(ids[0], g_filler, NSS_BFC_PEER_CAP);
    memcpy(ids[0], "peerA", 6);
    return 1;
}
static bool rf_height(void *ctx, const char *peer, int64_t *hi) {
    (void)ctx;
    if (strcmp(peer, "peerA") != 0) return false;
    *hi = g_hi_now;
    return true;
}

/* nss_bf_fetch_refresh_heights matches a peer by its id string, not by the
 * bytes after the NUL: the same peer, listed again with different trailing
 * bytes, keeps (and updates) its advertised height; a peer that is no longer
 * listed reads 0. Falsely passes if the mock filler happened to be equal. */
static void t_fetch_refresh(void) {
    nss_bf_client_t *c = nss_bf_client_new();
    mock_t m;
    nss_bf_io_t io = { &m, m_send, m_has, rf_peers, rf_height };
    nss_bf_fetch_t *f = calloc(1, sizeof(*f));
    int64_t lo = 0, hi = 0;

    CHECK(c != NULL && f != NULL, "client and fetch object");
    if (!c || !f) { nss_bf_client_free(c); free(f); return; }
    memset(&m, 0, sizeof(m));
    g_filler = 0xAA;
    g_hi_now = 1500;
    nss_bf_client_pump(c, &io);
    nss_bf_fetch_init(f, c, 0);
    CHECK(f->n_peers == 1 && f->peer_hi[0] == 1500, "initial height");

    g_filler = 0xBB;                 /* same id, other bytes after the NUL */
    g_hi_now = 1600;
    nss_bf_client_pump(c, &io);
    nss_bf_fetch_refresh_heights(f);
    CHECK(nss_bf_fetch_range(f, 0, &lo, &hi) == CMT_OK && hi == 1600,
          "a same-id peer keeps its height across different trailing bytes "
          "(got %lld)", (long long)f->peer_hi[0]);

    g_hi_now = 0;                    /* now advertises none */
    nss_bf_client_pump(c, &io);
    nss_bf_fetch_refresh_heights(f);
    CHECK(nss_bf_fetch_range(f, 0, &lo, &hi) == CMT_REJECT, "no advertisement");
    nss_bf_client_free(c);
    free(f);
}

int main(void) {
    t_fetch_refresh();
    t_sizes();
    t_request();
    t_response();
    t_client();
    if (g_fail) {
        fprintf(stderr, "T-BFWIRE FAIL: %d check(s)\n", g_fail);
        return 1;
    }
    printf("T-BFWIRE PASS\n");
    return 0;
}
