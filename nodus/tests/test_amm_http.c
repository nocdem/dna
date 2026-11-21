/**
 * test_amm_http.c -- the nodus-amm HTTP API (amm_http.c).
 *
 * WHAT IT PROVES (plan docs/plans/2026-11-08-swap-bot-plan.nodus1.md rev. 10,
 * sections 4, 6.4.7, 15, 19 "test_amm_http: request bounds of its own,
 * strict JSON, answer shapes"; givens items 82-88):
 *   H1  the request parser and its bounds: a GET, a POST with its body, the
 *       body bound is the SETTING (a body at the bound is read, one byte above
 *       it is 413, with the bound at 100 and at 20000), Transfer-Encoding 501,
 *       a POST without Content-Length 411, another method 405, a header block
 *       above 4096 bytes 431, 33 header lines 431, a request line above 256
 *       bytes 400, a query string 400, a duplicate Content-Length 400, a GET
 *       with a body 400, a bare LF 400; an incomplete body asks for more (0);
 *   H2  the strict JSON object of string values: one object, no duplicate
 *       key, no escape, no nested value, no number, no byte outside
 *       0x20..0x7e, no trailing byte, at most 8 keys;
 *   H3  `0x` + lowercase hex of an exact length, nothing else;
 *   H4  the routes against a STUB backend: the price question answers with
 *       every field and every refusal word (one per engine code), a bad
 *       direction or amount is bad_request (no backend call); the NODUS -> USDT
 *       question carries `destination` (three keys, its 20 bytes reach the
 *       backend; the old two-key shape is page_out_of_date; a wrong, upper-case
 *       or misplaced destination is bad_request, evm-fee plan 6.5.3); the signed
 *       request of both kinds reaches the backend decoded (sender, amounts,
 *       signature bytes, text, 2592-byte key, 4627-byte signature), every
 *       delivery code has its word, open_approval carries the open request
 *       number, a body that is not exactly its kind's keys is bad_request;
 *       GET /amm/swap/<n> and GET /amm/status shapes; an unknown path 404, a
 *       wrong method 405; an answer above the response bound is a 500;
 *   H5  the server on a real loopback socket: a quote answered end to end, a
 *       body above http_max_body gets 413, an unknown path 404, the
 *       connection cap answers 503, only 127.0.0.1 is bound.
 *   H7  the liquidity withdraw route (plan 6.4.7): the three-key body reaches
 *       the backend decoded, the answer carries the signed request number as a
 *       u64, one word per backend verdict (paused, no_position, number_reused,
 *       bad_chain, ...), a malformed body never reaches the backend, GET is 405
 *       (the rest of H6 and H7 is documented at the tests);
 * FLAGS: a default build; H5 uses loopback sockets (a kernel-chosen port, no
 * fixed port); no files, no network beyond loopback.
 * LEAVES BEHIND: nothing.
 * HOW IT CAN FALSELY PASS: the backend is a stub, so the real engine and the
 * signature checks are not exercised here (test_amm_engine, test_amm_req);
 * the server loop is driven by polling a bounded number of iterations, which
 * proves a reply arrives, not its latency.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "amm_http.h"
#include "nodus_log_shim.h"
#include <sys/stat.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, what)                                                    \
    do {                                                                     \
        g_checks++;                                                          \
        if (cond) { printf("  ok    %s\n", what); }                          \
        else { printf("  FAIL  %s  (line %d)\n", what, __LINE__); g_failures++; } \
    } while (0)

static int parse(const char *s, size_t max_body, amm_http_req_t *r) {
    return amm_http_parse(s, strlen(s), max_body, r);
}

static void h1_parser(void) {
    printf("H1 request parser and bounds\n");
    amm_http_req_t r;
    CHECK(parse("GET /amm/status HTTP/1.1\r\nHost: x\r\n\r\n", 100, &r) == 1 &&
          !strcmp(r.method, "GET") && !strcmp(r.path, "/amm/status") && r.body_len == 0, "a GET");
    CHECK(parse("POST /amm/quote HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello", 100, &r) == 1 &&
          r.body_len == 5 && !memcmp(r.body, "hello", 5), "a POST with its body");
    CHECK(parse("POST /amm/quote HTTP/1.1\r\nContent-Length: 5\r\n\r\nhel", 100, &r) == 0,
          "an incomplete body: more bytes needed");
    CHECK(parse("POST /x HTTP/1.1\r\nContent-Length: 100\r\n\r\n", 100, &r) == 0,
          "a body exactly at the bound is accepted (still coming)");
    CHECK(parse("POST /x HTTP/1.1\r\nContent-Length: 101\r\n\r\n", 100, &r) == -413,
          "one byte above the bound: 413");
    CHECK(parse("POST /x HTTP/1.1\r\nContent-Length: 16124\r\n\r\n", 20000, &r) == 0 &&
          parse("POST /x HTTP/1.1\r\nContent-Length: 20001\r\n\r\n", 20000, &r) == -413,
          "the bound is the setting: 16,124 passes at 20,000, 20,001 does not");
    CHECK(parse("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", 100, &r) == -501, "Transfer-Encoding");
    CHECK(parse("POST /x HTTP/1.1\r\nHost: x\r\n\r\n", 100, &r) == -411, "POST without Content-Length");
    CHECK(parse("PUT /x HTTP/1.1\r\n\r\n", 100, &r) == -405, "another method");
    CHECK(parse("GET /x?a=1 HTTP/1.1\r\n\r\n", 100, &r) == -400, "a query string");
    CHECK(parse("GET /x HTTP/2.0\r\n\r\n", 100, &r) == -400, "another version");
    CHECK(parse("POST /x HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx", 100, &r) == -400,
          "a duplicate Content-Length");
    CHECK(parse("GET /x HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc", 100, &r) == -400, "a GET with a body");
    CHECK(parse("GET /x HTTP/1.1\nHost: x\r\n\r\n", 100, &r) == -400, "a bare LF");

    char big[6000];
    size_t n = (size_t)snprintf(big, sizeof(big), "GET /x HTTP/1.1\r\nX: ");
    while (n < 4200) big[n++] = 'a';
    memcpy(big + n, "\r\n\r\n", 5);
    CHECK(parse(big, 100, &r) == -431, "a header block above 4096 bytes");
    char many[2400];
    n = (size_t)snprintf(many, sizeof(many), "GET /x HTTP/1.1\r\n");
    for (int i = 0; i < 33; i++) n += (size_t)snprintf(many + n, sizeof(many) - n, "H%d: v\r\n", i);
    memcpy(many + n, "\r\n", 3);
    CHECK(parse(many, 100, &r) == -431, "33 header lines");
    char longline[400];
    n = (size_t)snprintf(longline, sizeof(longline), "GET /");
    while (n < 300) longline[n++] = 'a';
    n += (size_t)snprintf(longline + n, sizeof(longline) - n, " HTTP/1.1\r\n\r\n");
    CHECK(parse(longline, 100, &r) == -400, "a request line above 256 bytes");
}

static void h2_json(void) {
    printf("H2 strict JSON\n");
    amm_json_t j;
    const char *v; size_t n;
    const char *ok = "{\"direction\":\"usdt_to_nodus\", \"amount\" : \"100\"}";
    CHECK(amm_json_parse(ok, strlen(ok), &j) == 0 && j.n == 2 &&
          amm_json_get(&j, "amount", &v, &n) == 1 && n == 3 && !memcmp(v, "100", 3) &&
          amm_json_get(&j, "nope", &v, &n) == 0, "an object of two strings");
    static const char *bad[] = {
        "{\"a\":\"1\",\"a\":\"2\"}", "{\"a\":\"x\\ny\"}", "{\"a\":{\"b\":\"1\"}}", "{\"a\":1}",
        "{\"a\":\"1\"} x", "{\"a\":\"1\",}", "[\"a\"]", "{\"a\":\"\xc3\xa9\"}", "{\"a\":\"1\"",
        "", "{\"a\" \"1\"}", "{a:\"1\"}",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char msg[80];
        snprintf(msg, sizeof(msg), "refused: %s", bad[i][0] ? bad[i] : "(empty)");
        CHECK(amm_json_parse(bad[i], strlen(bad[i]), &j) != 0, msg);
    }
    /* AMM_HTTP_MAX_KEYS is 12 since revision 12: the liquidity add body is flat and
     * carries 9 keys */
    const char *thirteen = "{\"a\":\"1\",\"b\":\"1\",\"c\":\"1\",\"d\":\"1\",\"e\":\"1\",\"f\":\"1\","
                           "\"g\":\"1\",\"h\":\"1\",\"i\":\"1\",\"j\":\"1\",\"k\":\"1\",\"l\":\"1\",\"m\":\"1\"}";
    CHECK(amm_json_parse(thirteen, strlen(thirteen), &j) != 0, "thirteen keys refused");
    const char *twelve = "{\"a\":\"1\",\"b\":\"1\",\"c\":\"1\",\"d\":\"1\",\"e\":\"1\",\"f\":\"1\","
                         "\"g\":\"1\",\"h\":\"1\",\"i\":\"1\",\"j\":\"1\",\"k\":\"1\",\"l\":\"1\"}";
    CHECK(amm_json_parse(twelve, strlen(twelve), &j) == 0 && j.n == 12, "twelve keys accepted");
    CHECK(amm_json_parse("{}", 2, &j) == 0 && j.n == 0, "the empty object");
}

static void h3_hex(void) {
    printf("H3 0x hex\n");
    uint8_t b[4];
    CHECK(amm_http_hex0x("0x0aff10ab", 10, b, 4) == 0 && b[0] == 0x0a && b[1] == 0xff && b[3] == 0xab,
          "0x0aff10ab");
    CHECK(amm_http_hex0x("0x0AFF10AB", 10, b, 4) != 0, "upper case refused");
    CHECK(amm_http_hex0x("0aff10ab00", 10, b, 4) != 0, "no 0x refused");
    CHECK(amm_http_hex0x("0x0aff10", 8, b, 4) != 0 && amm_http_hex0x("0x0aff10abcd", 12, b, 4) != 0,
          "a wrong length refused");
    CHECK(amm_http_hex0x("0x0aff10zz", 10, b, 4) != 0, "a non-hex digit refused");
}

/* ── the stub backend ─────────────────────────────────────────────────── */

typedef struct {
    int      quote_rc, swap_rc, calls;
    amm_dir_t dir; uint64_t amount;
    int      quote_has_dest;         /* the destination the stub was given (0 = NULL) */
    uint8_t  quote_dest[20];
    char     sender[64], dest[200], amt[32], mnm[32], rno[32];
    uint8_t  sig0, sig64;
    size_t   text_len; uint8_t text0; uint8_t pk0, pk_last, sg0, sg_last;
    uint32_t open_req;
    int      swap_found;
    int      wd_rc;                  /* the withdraw backend's verdict (H6)   */
    uint64_t wd_req;                 /* ... and the request number it returns */
} be_t;

static be_t B;

static int b_quote(void *c, amm_dir_t dir, uint64_t amount, const uint8_t *dest, uint64_t dl,
                   amm_quote_answer_t *o) {
    (void)c; (void)dl;
    B.calls++; B.dir = dir; B.amount = amount;
    B.quote_has_dest = dest != NULL;
    if (dest) memcpy(B.quote_dest, dest, 20);
    if (B.quote_rc != AMM_Q_OK) return B.quote_rc;
    memset(o, 0, sizeof(*o));
    o->dir = dir; o->amount = amount; o->number = 93652445369406ULL; o->est_fee = 7;
    o->request_number = 16909060; o->valid_until = 10300;
    snprintf(o->pay_to, sizeof(o->pay_to), "0xabc");
    return AMM_Q_OK;
}
static int b_usdt(void *c, const amm_req_usdt_in_t *in, uint32_t *r, uint32_t *open) {
    (void)c;
    B.calls++;
    snprintf(B.sender, sizeof(B.sender), "%s", in->sender);
    snprintf(B.dest, sizeof(B.dest), "%s", in->destination);
    snprintf(B.amt, sizeof(B.amt), "%s", in->amount);
    snprintf(B.mnm, sizeof(B.mnm), "%s", in->minimum_to_receive);
    snprintf(B.rno, sizeof(B.rno), "%s", in->request_number);
    B.sig0 = in->signature[0]; B.sig64 = in->signature[64];
    *r = 16909060; *open = B.open_req;
    return B.swap_rc;
}
static int b_nodus(void *c, const amm_req_nodus_in_t *in, uint32_t *r, uint32_t *open) {
    (void)c;
    B.calls++;
    B.text_len = in->text_len; B.text0 = in->text[0];
    B.pk0 = in->public_key->bytes[0]; B.pk_last = in->public_key->bytes[NODUS_PK_BYTES - 1];
    B.sg0 = in->signature->bytes[0]; B.sg_last = in->signature->bytes[NODUS_SIG_BYTES - 1];
    *r = 99; *open = B.open_req;
    return B.swap_rc;
}
static int b_withdraw(void *c, const amm_req_nodus_in_t *in, uint64_t *r) {
    (void)c;
    B.calls++;
    B.text_len = in->text_len; B.text0 = in->text[0];
    B.pk0 = in->public_key->bytes[0]; B.pk_last = in->public_key->bytes[NODUS_PK_BYTES - 1];
    B.sg0 = in->signature->bytes[0]; B.sg_last = in->signature->bytes[NODUS_SIG_BYTES - 1];
    *r = B.wd_req;
    return B.wd_rc;
}
static int b_get(void *c, uint32_t n, amm_swap_t *o) {
    (void)c;
    if (!B.swap_found) return 1;
    memset(o, 0, sizeof(*o));
    o->req_no_bot = n; o->dir = AMM_NODUS_TO_USDT; o->amount = 5; o->quote_out = 6; o->est_fee = 7;
    o->expiry = 10300;
    snprintf(o->state, sizeof(o->state), "approved");
    return 0;
}
static int b_status(void *c, amm_engine_status_t *o) {
    (void)c;
    memset(o, 0, sizeof(*o));
    o->have_pool = 1;
    evm_u256_from_u64(&o->pool.depth_n, 3000000000000000ULL);
    evm_u256_from_u64(&o->pool.depth_u, 3000000000ULL);
    o->inflight_usdt = 100; o->room_usdt = 400; o->swaps_paused = 1;
    return 0;
}

static amm_cfg_t g_cfg;

static amm_http_ctx_t mkctx(void) {
    amm_cfg_defaults(&g_cfg);
    memset(g_cfg.foundation_eth, 0xcc, 20);
    memset(g_cfg.foundation_nodus, 'a', 128);
    snprintf(g_cfg.eip712_name, sizeof(g_cfg.eip712_name), "Nodus Swap");
    snprintf(g_cfg.expected_origin, sizeof(g_cfg.expected_origin), "https://swap.example");
    memset(g_cfg.chain_id, 0xdd, 32);
    memset(g_cfg.usdt_contract, 0x12, 20);                 /* NOT the default contract (H4 status) */
    g_cfg.liquidity_min_nodus = 12345678901234ULL;         /* NOT the default 10^13 */
    amm_http_ctx_t c;
    memset(&c, 0, sizeof(c));
    c.cfg = &g_cfg;
    c.be.quote = b_quote; c.be.swap_usdt = b_usdt; c.be.swap_nodus = b_nodus;
    c.be.get_swap = b_get; c.be.status = b_status;
    c.be.withdraw = b_withdraw;
    return c;
}

static int route(amm_http_ctx_t *c, const char *method, const char *path, const char *body,
                 char *out, size_t cap) {
    amm_http_req_t r;
    memset(&r, 0, sizeof(r));
    snprintf(r.method, sizeof(r.method), "%s", method);
    snprintf(r.path, sizeof(r.path), "%s", path);
    r.body = body; r.body_len = body ? strlen(body) : 0;
    int status = 0;
    amm_http_route(c, &r, 0, &status, out, cap);
    return status;
}

/* 1 when `field` (a whole `"key":"value"` text) occurs INSIDE the "settings" object of the status
 * answer: between `"settings":{` and its closing brace (the object holds strings and numbers only,
 * no nested object), not merely somewhere in the answer. */
static int in_settings(const char *out, const char *field) {
    const char *k = strstr(out, "\"settings\":{");
    if (!k) return 0;
    const char *b = k + strlen("\"settings\":{");
    const char *e = strchr(b, '}');
    const char *f = strstr(b, field);
    return e && f && f + strlen(field) <= e;
}

static void h4_routes(void) {
    printf("H4 routes against a stub backend\n");
    amm_http_ctx_t c = mkctx();
    char out[2048];
    memset(&B, 0, sizeof(B));
    /* a NODUS -> USDT question carries the user's Ethereum address (evm-fee plan
     * 6.5.3): exactly three keys. Used by the refusal-word loop and the 500 case. */
    static const char Q3[] = "{\"direction\":\"nodus_to_usdt\",\"amount\":\"5\","
                             "\"destination\":\"0x0102030405060708090a0b0c0d0e0f1011121314\"}";

    CHECK(route(&c, "POST", "/amm/quote", "{\"direction\":\"usdt_to_nodus\",\"amount\":\"100000000\"}", out, sizeof(out)) == 200 &&
          B.dir == AMM_USDT_TO_NODUS && B.amount == 100000000ULL && !B.quote_has_dest &&
          !strcmp(out, "{\"approved\":true,\"direction\":\"usdt_to_nodus\",\"amount\":\"100000000\","
                       "\"number\":\"93652445369406\",\"estimatedFee\":\"7\",\"requestNumber\":\"16909060\","
                       "\"validUntil\":\"10300\",\"payTo\":\"0xabc\"}"),
          "the approval answer carries direction, amount, number, estimated fee, request number, expiry, pay-to");
    static const struct { int rc; const char *word; } Q[] = {
        {AMM_Q_PAUSED, "paused"}, {AMM_Q_STOPPED, "stopped"}, {AMM_Q_BELOW_MIN, "below_minimum"},
        {AMM_Q_ABOVE_MAX, "above_maximum"}, {AMM_Q_INFLIGHT, "inflight_full"},
        {AMM_Q_NO_LIQUIDITY, "no_liquidity"}, {AMM_Q_CANNOT_PAY, "cannot_pay"},
        {AMM_Q_UNAVAILABLE, "unavailable"}, {AMM_Q_BAD, "bad_request"},
        {AMM_Q_BUSY, "busy"},      /* givens item 98: the question limit, told apart from "unavailable" */
    };
    for (size_t i = 0; i < sizeof(Q) / sizeof(Q[0]); i++) {
        char want[96], msg[96];
        B.quote_rc = Q[i].rc;
        snprintf(want, sizeof(want), "{\"approved\":false,\"reason\":\"%s\"}", Q[i].word);
        snprintf(msg, sizeof(msg), "refusal word %s", Q[i].word);
        CHECK(route(&c, "POST", "/amm/quote", Q3, out, sizeof(out)) == 200 &&
              !strcmp(out, want) && B.dir == AMM_NODUS_TO_USDT, msg);
    }
    B.quote_rc = AMM_Q_ERR;
    CHECK(route(&c, "POST", "/amm/quote", Q3, out, sizeof(out)) == 500 &&
          strstr(out, "internal"), "a journal fault is a 500 internal");
    B.quote_rc = AMM_Q_OK;
    int before = B.calls;
    static const char *badq[] = {
        "{\"direction\":\"sideways\",\"amount\":\"5\"}", "{\"direction\":\"usdt_to_nodus\",\"amount\":\"0\"}",
        "{\"direction\":\"usdt_to_nodus\",\"amount\":\"05\"}", "{\"direction\":\"usdt_to_nodus\",\"amount\":\"-5\"}",
        "{\"direction\":\"usdt_to_nodus\",\"amount\":\"9223372036854775808\"}",
        "{\"direction\":\"usdt_to_nodus\"}", "{\"direction\":\"usdt_to_nodus\",\"amount\":\"5\",\"x\":\"y\"}",
        "{\"direction\":\"usdt_to_nodus\",\"amount\":5}", "nonsense",
    };
    int allbad = 1;
    for (size_t i = 0; i < sizeof(badq) / sizeof(badq[0]); i++)
        if (route(&c, "POST", "/amm/quote", badq[i], out, sizeof(out)) != 400 || !strstr(out, "bad_request"))
            allbad = 0;
    CHECK(allbad && B.calls == before, "every malformed question is 400 bad_request and never reaches the backend");

    /* the destination (evm-fee plan 6.5.3, 7.2, K5). WHAT IT PROVES: the
     * three-key NODUS -> USDT body reaches the backend with its 20 parsed bytes;
     * the old two-key NODUS -> USDT body is 400 page_out_of_date and never
     * reaches the backend; a destination of the wrong length, in upper case,
     * without 0x, on usdt_to_nodus, or a third key that is not `destination`
     * is 400 bad_request and never reaches the backend. HOW IT COULD FALSELY
     * PASS: the stub only records the bytes it is handed; a parser that handed
     * over a fixed address would pass the byte check if the same address were
     * used again, so the address bytes are 0x01..0x14 (all different). */
    memset(&B, 0, sizeof(B));
    CHECK(route(&c, "POST", "/amm/quote", Q3, out, sizeof(out)) == 200 && B.calls == 1 &&
          B.dir == AMM_NODUS_TO_USDT && B.amount == 5 && B.quote_has_dest &&
          !memcmp(B.quote_dest, (const uint8_t[20]){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
                                                     0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14}, 20) &&
          strstr(out, "\"approved\":true"), "the three-key NODUS -> USDT question reaches the backend with its 20 bytes");
    before = B.calls;
    CHECK(route(&c, "POST", "/amm/quote", "{\"direction\":\"nodus_to_usdt\",\"amount\":\"5\"}", out, sizeof(out)) == 400 &&
          !strcmp(out, "{\"approved\":false,\"reason\":\"page_out_of_date\"}") && B.calls == before,
          "the old two-key NODUS -> USDT question is 400 page_out_of_date, without the backend");
    static const char *baddest[] = {
        "{\"direction\":\"nodus_to_usdt\",\"amount\":\"5\",\"destination\":\"0x0102\"}",
        "{\"direction\":\"nodus_to_usdt\",\"amount\":\"5\",\"destination\":\"0x0102030405060708090A0B0C0D0E0F1011121314\"}",
        "{\"direction\":\"nodus_to_usdt\",\"amount\":\"5\",\"destination\":\"0102030405060708090a0b0c0d0e0f101112131415\"}",
        "{\"direction\":\"nodus_to_usdt\",\"amount\":\"5\",\"to\":\"0x0102030405060708090a0b0c0d0e0f1011121314\"}",
        "{\"direction\":\"usdt_to_nodus\",\"amount\":\"5\",\"destination\":\"0x0102030405060708090a0b0c0d0e0f1011121314\"}",
        "{\"direction\":\"nodus_to_usdt\",\"amount\":\"5\",\"destination\":\"0x0102030405060708090a0b0c0d0e0f1011121314\",\"x\":\"y\"}",
    };
    allbad = 1;
    for (size_t i = 0; i < sizeof(baddest) / sizeof(baddest[0]); i++)
        if (route(&c, "POST", "/amm/quote", baddest[i], out, sizeof(out)) != 400 || !strstr(out, "bad_request"))
            allbad = 0;
    CHECK(allbad && B.calls == before,
          "a destination of the wrong length, upper case, no 0x, on usdt_to_nodus, another key, or a fourth key: 400 bad_request, no backend call");

    /* the signed request, USDT -> NODUS */
    char sig[2 + 130 + 1], body[1024];
    snprintf(sig, sizeof(sig), "0x%0130x", 0);
    sig[2] = 'a'; sig[3] = 'b'; sig[2 + 128] = 'c'; sig[2 + 129] = 'd';
    char dest[129]; memset(dest, 'e', 128); dest[128] = 0;
    snprintf(body, sizeof(body),
             "{\"kind\":\"usdt_to_nodus\",\"sender\":\"0x%040x\",\"destination\":\"%s\",\"amount\":\"100000000\","
             "\"minimumToReceive\":\"5\",\"requestNumber\":\"16909060\",\"signature\":\"%s\"}", 7, dest, sig);
    B.swap_rc = AMM_HS_RECEIVED;
    CHECK(route(&c, "POST", "/amm/swap", body, out, sizeof(out)) == 200 &&
          !strcmp(out, "{\"received\":true,\"requestNumber\":\"16909060\"}") &&
          !strcmp(B.amt, "100000000") && !strcmp(B.mnm, "5") && !strcmp(B.rno, "16909060") &&
          strlen(B.sender) == 42 && !strcmp(B.dest, dest) && B.sig0 == 0xab && B.sig64 == 0xcd,
          "a USDT -> NODUS request reaches the backend decoded; delivery result received");
    static const struct { int rc; const char *word; } S[] = {
        {AMM_HS_FORMAT, "bad_format"}, {AMM_HS_CHAIN, "bad_chain"}, {AMM_HS_ADDRESS, "bad_address"},
        {AMM_HS_SIGNATURE, "bad_signature"}, {AMM_HS_REUSED, "number_reused"},
        {AMM_HS_NO_NUMBER, "unknown_number"}, {AMM_HS_AMOUNT, "amount_mismatch"},
        {AMM_HS_USED, "number_used"}, {AMM_HS_EXPIRED, "approval_expired"},
    };
    for (size_t i = 0; i < sizeof(S) / sizeof(S[0]); i++) {
        char want[96], msg[96];
        B.swap_rc = S[i].rc;
        snprintf(want, sizeof(want), "{\"received\":false,\"reason\":\"%s\"}", S[i].word);
        snprintf(msg, sizeof(msg), "delivery refusal word %s", S[i].word);
        CHECK(route(&c, "POST", "/amm/swap", body, out, sizeof(out)) == 200 && !strcmp(out, want), msg);
    }
    B.swap_rc = AMM_HS_OPEN; B.open_req = 4242;
    CHECK(route(&c, "POST", "/amm/swap", body, out, sizeof(out)) == 200 &&
          !strcmp(out, "{\"received\":false,\"reason\":\"open_approval\",\"openRequestNumber\":\"4242\"}"),
          "item 57: open_approval names the open swap");
    B.swap_rc = AMM_HS_ERR;
    CHECK(route(&c, "POST", "/amm/swap", body, out, sizeof(out)) == 500, "an internal fault is a 500");

    /* the NODUS -> USDT request: hex text, 2592-byte key, 4627-byte signature */
    static char nbody[2 * 5200 + 2 * 9300 + 400];
    static char pkh[2 + 2 * NODUS_PK_BYTES + 1], sgh[2 + 2 * NODUS_SIG_BYTES + 1];
    pkh[0] = '0'; pkh[1] = 'x'; sgh[0] = '0'; sgh[1] = 'x';
    memset(pkh + 2, '1', 2 * NODUS_PK_BYTES); pkh[2] = '0'; pkh[3] = 'a'; pkh[2 + 2 * NODUS_PK_BYTES] = 0;
    memset(sgh + 2, '2', 2 * NODUS_SIG_BYTES); sgh[2] = '0'; sgh[3] = 'b'; sgh[2 + 2 * NODUS_SIG_BYTES] = 0;
    snprintf(nbody, sizeof(nbody), "{\"kind\":\"nodus_to_usdt\",\"text\":\"0x4e6f6475\",\"publicKey\":\"%s\","
             "\"signature\":\"%s\"}", pkh, sgh);
    static char big[8192];
    B.swap_rc = AMM_HS_RECEIVED;
    CHECK(route(&c, "POST", "/amm/swap", nbody, big, sizeof(big)) == 200 &&
          !strcmp(big, "{\"received\":true,\"requestNumber\":\"99\"}") && B.text_len == 4 &&
          B.text0 == 0x4e && B.pk0 == 0x0a && B.pk_last == 0x11 && B.sg0 == 0x0b && B.sg_last == 0x22,
          "a NODUS -> USDT request reaches the backend: text, 2592-byte key, 4627-byte signature");
    snprintf(nbody, sizeof(nbody), "{\"kind\":\"nodus_to_usdt\",\"text\":\"0x4e6f6\",\"publicKey\":\"%s\","
             "\"signature\":\"%s\"}", pkh, sgh);
    CHECK(route(&c, "POST", "/amm/swap", nbody, big, sizeof(big)) == 400, "an odd-length text refused");
    snprintf(nbody, sizeof(nbody), "{\"kind\":\"nodus_to_usdt\",\"text\":\"0x4e\",\"publicKey\":\"0x11\","
             "\"signature\":\"%s\"}", sgh);
    CHECK(route(&c, "POST", "/amm/swap", nbody, big, sizeof(big)) == 400, "a short public key refused");
    snprintf(nbody, sizeof(nbody), "{\"kind\":\"nodus_to_usdt\",\"text\":\"0x4e\",\"publicKey\":\"%s\","
             "\"signature\":\"%s\",\"extra\":\"x\"}", pkh, sgh);
    CHECK(route(&c, "POST", "/amm/swap", nbody, big, sizeof(big)) == 400, "an extra key refused");
    CHECK(route(&c, "POST", "/amm/swap", "{\"kind\":\"other\"}", out, sizeof(out)) == 400 &&
          route(&c, "POST", "/amm/swap", "{\"sender\":\"x\"}", out, sizeof(out)) == 400, "an unknown or missing kind refused");
    char tbody[1024];
    snprintf(tbody, sizeof(tbody),
             "{\"kind\":\"usdt_to_nodus\",\"sender\":\"0x%040x\",\"destination\":\"%s\",\"amount\":\"1\","
             "\"minimumToReceive\":\"5\",\"requestNumber\":\"1\",\"signature\":\"0x12\"}", 7, dest);
    CHECK(route(&c, "POST", "/amm/swap", tbody, out, sizeof(out)) == 400, "a short signature refused");

    /* state and status */
    B.swap_found = 1;
    CHECK(route(&c, "GET", "/amm/swap/16909060", NULL, out, sizeof(out)) == 200 &&
          !strcmp(out, "{\"requestNumber\":\"16909060\",\"state\":\"approved\",\"direction\":\"nodus_to_usdt\","
                       "\"amount\":\"5\",\"number\":\"6\",\"estimatedFee\":\"7\",\"validUntil\":\"10300\","
                       "\"waitingForRoom\":false}"),
          "GET /amm/swap/<request number>");
    B.swap_found = 0;
    CHECK(route(&c, "GET", "/amm/swap/16909060", NULL, out, sizeof(out)) == 404 &&
          route(&c, "GET", "/amm/swap/abc", NULL, out, sizeof(out)) == 404 &&
          route(&c, "GET", "/amm/swap/0", NULL, out, sizeof(out)) == 404 &&
          route(&c, "GET", "/amm/swap/4294967296", NULL, out, sizeof(out)) == 404, "unknown swaps are 404");
    CHECK(route(&c, "GET", "/amm/status", NULL, out, sizeof(out)) == 200 &&
          strstr(out, "\"swapsPaused\":true") && strstr(out, "\"roomUsdt\":\"400\"") &&
          strstr(out, "\"reserves\":{\"nodus\":\"3000000000000000\",\"usdt\":\"3000000000\"}") &&
          strstr(out, "\"swapMinUsdt\":\"1000000\"") && strstr(out, "\"commission\":\"0\"") &&
          in_settings(out, "\"usdtContract\":\"0x1212121212121212121212121212121212121212\"") &&
          in_settings(out, "\"liquidityMinNodus\":\"12345678901234\"") &&
          in_settings(out, "\"commission\":\"0\"") && !in_settings(out, "\"foundationEthereum\"") &&
          strstr(out, "\"foundationEthereum\":\"0xcccccccccccccccccccccccccccccccccccccccc\"") &&
          strstr(out, "\"nodusChainId\":\"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\""),
          "GET /amm/status: reserves, settings in force, room, flags, addresses, chain id");
    CHECK(route(&c, "GET", "/amm/nothing", NULL, out, sizeof(out)) == 404 &&
          route(&c, "GET", "/amm/liquidity/other", NULL, out, sizeof(out)) == 404 &&
          route(&c, "GET", "/amm/liquidity/withdraw", NULL, out, sizeof(out)) == 405,
          "an unknown path is 404 (GET on the withdraw route is 405, as on the add route)");
    CHECK(route(&c, "GET", "/amm/quote", NULL, out, sizeof(out)) == 405 &&
          route(&c, "POST", "/amm/status", "{}", out, sizeof(out)) == 405, "a wrong method is 405");
    /* an answer that does not fit its buffer is a 500 with no partial body, at the exact boundary: the
     * status answer of this config is L bytes; a buffer of L + 1 holds it, one of L does not */
    {
        char full[2048], snug[2048];
        route(&c, "GET", "/amm/status", NULL, full, sizeof(full));
        const size_t L = strlen(full);
        CHECK(L > 100 && L < sizeof(snug) - 2 && route(&c, "GET", "/amm/status", NULL, snug, L + 1) == 200 &&
              !strcmp(snug, full), "GET /amm/status fits a buffer of its length + 1 byte");
        CHECK(route(&c, "GET", "/amm/status", NULL, snug, L) == 500 && !strcmp(snug, "{}"),
              "GET /amm/status one byte short: 500 and no partial body");
    }
    char tiny[40];
    CHECK(route(&c, "POST", "/amm/quote", "{\"direction\":\"usdt_to_nodus\",\"amount\":\"100\"}", tiny, sizeof(tiny)) == 500 &&
          !strcmp(tiny, "{}"), "an answer above the response bound is a 500, never cut");
}

/* ── the server on a loopback socket ──────────────────────────────────── */

static int client(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
    return fd;
}

/* Send `req`, drive the server up to 200 iterations of 20 ms until the answer
 * has arrived (a bound on a wait for an expected asynchronous event, not a
 * retry), return the status code and the body. */
static int exchange(amm_http_t *h, uint16_t port, const char *req, char *resp, size_t cap) {
    int fd = client(port);
    if (fd < 0) return -1;
    send(fd, req, strlen(req), 0);
    size_t got = 0;
    for (int it = 0; it < 200; it++) {
        amm_http_poll(h, 20);
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 0) > 0) {
            ssize_t r = recv(fd, resp + got, cap - 1 - got, 0);
            if (r > 0) got += (size_t)r;
            if (r == 0) break;
        }
    }
    resp[got] = '\0';
    close(fd);
    int status = 0;
    if (got > 12 && !strncmp(resp, "HTTP/1.1 ", 9)) status = atoi(resp + 9);
    return status;
}

static void srv_handler(void *ctx, const amm_http_req_t *req, uint64_t dl, int *status, char *body,
                        size_t cap) {
    amm_http_route(ctx, req, dl, status, body, cap);
}

static void h5_server(void) {
    printf("H5 the server on loopback\n");
    amm_http_ctx_t c = mkctx();
    memset(&B, 0, sizeof(B));
    amm_http_t *h = NULL;
    uint16_t port = 0;
    CHECK(amm_http_open(0, 2, 3000, 200, 4096, srv_handler, &c, &h, &port) == 0 && h && port != 0,
          "listening on a kernel-chosen loopback port");
    char resp[4096];
    CHECK(exchange(h, port, "POST /amm/quote HTTP/1.1\r\nContent-Length: 50\r\n\r\n"
                            "{\"direction\":\"usdt_to_nodus\",\"amount\":\"100000000\"}", resp, sizeof(resp)) == 200 &&
          strstr(resp, "\"approved\":true") && strstr(resp, "Connection: close") &&
          strstr(resp, "Content-Type: application/json"), "a quote answered end to end");
    CHECK(exchange(h, port, "POST /amm/quote HTTP/1.1\r\nContent-Length: 201\r\n\r\n", resp, sizeof(resp)) == 413,
          "a body above http_max_body (200) gets 413");
    CHECK(exchange(h, port, "GET /amm/none HTTP/1.1\r\n\r\n", resp, sizeof(resp)) == 404, "an unknown path 404");
    CHECK(exchange(h, port, "GET /amm/status HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", resp, sizeof(resp)) == 501,
          "Transfer-Encoding 501");

    /* the connection cap: two idle connections fill it, the third gets 503 */
    int a = client(port), b = client(port);
    for (int i = 0; i < 10; i++) amm_http_poll(h, 10);
    CHECK(amm_http_connections(h) == 2, "two connections held");
    int cfd = client(port);
    for (int i = 0; i < 10; i++) amm_http_poll(h, 10);
    char r3[256] = "";
    ssize_t n3 = recv(cfd, r3, sizeof(r3) - 1, MSG_DONTWAIT);
    CHECK(n3 > 0 && !strncmp(r3, "HTTP/1.1 503", 12), "the third connection is answered 503");
    close(a); close(b); close(cfd);
    for (int i = 0; i < 10; i++) amm_http_poll(h, 10);
    CHECK(amm_http_connections(h) == 0, "closed connections are dropped");
    amm_http_close(h);
    CHECK(amm_http_open(0, 0, 3000, 200, 4096, srv_handler, &c, &h, &port) != 0 &&
          amm_http_open(0, 2, 3000, 0, 4096, srv_handler, &c, &h, &port) != 0 &&
          amm_http_open(0, 65, 3000, 200, 4096, srv_handler, &c, &h, &port) != 0,
          "a zero connection cap or body bound and a cap above 64 are refused");
}

/* H6 (revision 12): the liquidity add routes. PROVES: the add question route
 * parses {"side","amount"} and answers the exact pair, the request number, the
 * validity and where to pay each side, or a refusal word (below_minimum for an add
 * under 100,000 NODUS); a malformed question never reaches the backend; the add route
 * takes the flat nine-key body of the two signed halves (amm_http.h) and answers a
 * delivery result; a body with a missing key is 400. FALSE PASS: the backend is a
 * stub; the verification of the halves and the journal are test_amm_req, test_amm_engine
 * E16 and test_amm_journal J27. */
static int g_aq_rc, g_ac_rc, g_ac_calls;
static int b_aq(void *c, amm_side_t side, uint64_t amount, uint64_t dl, amm_add_answer_t *o) {
    (void)c; (void)dl;
    B.calls++; B.amount = amount; B.dir = (amm_dir_t)side;
    if (g_aq_rc != AMM_AQ_OK) return g_aq_rc;
    memset(o, 0, sizeof(*o));
    o->usdt_amount = 10000000ULL; o->nodus_amount = 10000000000000ULL;
    o->request_number = 777; o->valid_until = 10300;
    snprintf(o->pay_eth, sizeof(o->pay_eth), "0x%040x", 5);
    snprintf(o->pay_nodus, sizeof(o->pay_nodus), "nodusaddr");
    return AMM_AQ_OK;
}
static int b_ac(void *c, const amm_req_liq_eth_in_t *e, const amm_req_nodus_in_t *n, uint32_t *r,
                uint32_t *open) {
    (void)c;
    g_ac_calls++;
    B.text_len = n->text_len; B.sig0 = e->signature[0];
    snprintf(B.amt, sizeof(B.amt), "%s", e->usdt_amount);
    snprintf(B.mnm, sizeof(B.mnm), "%s", e->nodus_amount);
    *r = 777; *open = 55;
    return g_ac_rc;
}

static void h6_liquidity(void) {
    printf("H6 the liquidity add routes\n");
    amm_http_ctx_t c = mkctx();
    c.be.add_question = b_aq; c.be.add_accept = b_ac;
    char out[2048];
    memset(&B, 0, sizeof(B));
    g_aq_rc = AMM_AQ_OK;
    CHECK(route(&c, "POST", "/amm/liquidity/quote", "{\"side\":\"nodus\",\"amount\":\"10000000000000\"}", out, sizeof(out)) == 200 &&
          B.dir == (amm_dir_t)AMM_SIDE_NODUS && B.amount == 10000000000000ULL &&
          strstr(out, "\"approved\":true") && strstr(out, "\"usdtAmount\":\"10000000\"") &&
          strstr(out, "\"nodusAmount\":\"10000000000000\"") && strstr(out, "\"requestNumber\":\"777\"") &&
          strstr(out, "\"validUntil\":\"10300\"") && strstr(out, "\"payEthereum\":\"0x0000000000000000000000000000000000000005\"") &&
          strstr(out, "\"payNodus\":\"nodusaddr\""),
          "the add question: the exact pair, the request number, the validity, where to pay");
    g_aq_rc = AMM_AQ_BELOW_MIN;
    CHECK(route(&c, "POST", "/amm/liquidity/quote", "{\"side\":\"usdt\",\"amount\":\"5\"}", out, sizeof(out)) == 200 &&
          !strcmp(out, "{\"approved\":false,\"reason\":\"below_minimum\"}"), "below 100,000 NODUS: below_minimum");
    g_aq_rc = AMM_AQ_BUSY;
    CHECK(route(&c, "POST", "/amm/liquidity/quote", "{\"side\":\"usdt\",\"amount\":\"5\"}", out, sizeof(out)) == 200 &&
          !strcmp(out, "{\"approved\":false,\"reason\":\"busy\"}"),
          "the open-question limit (givens item 98): busy, not unavailable");
    g_aq_rc = AMM_AQ_UNAVAILABLE;
    CHECK(route(&c, "POST", "/amm/liquidity/quote", "{\"side\":\"usdt\",\"amount\":\"5\"}", out, sizeof(out)) == 200 &&
          !strcmp(out, "{\"approved\":false,\"reason\":\"unavailable\"}"), "a failed read stays unavailable");
    int before = B.calls;
    static const char *bad[] = {
        "{\"side\":\"both\",\"amount\":\"5\"}", "{\"side\":\"usdt\",\"amount\":\"0\"}", "{\"side\":\"usdt\"}",
        "{\"side\":\"usdt\",\"amount\":\"5\",\"x\":\"y\"}", "nonsense",
    };
    int allbad = 1;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        if (route(&c, "POST", "/amm/liquidity/quote", bad[i], out, sizeof(out)) != 400) allbad = 0;
    CHECK(allbad && B.calls == before, "a malformed add question is 400 and never reaches the backend");
    CHECK(route(&c, "GET", "/amm/liquidity/quote", NULL, out, sizeof(out)) == 405, "GET on the question route: 405");

    /* the add route: the flat nine-key body */
    char eth[43], nod[129], sig65[2 + 130 + 1], text[8], pk[2 + 2 * NODUS_PK_BYTES + 1], sg[2 + 2 * NODUS_SIG_BYTES + 1];
    snprintf(eth, sizeof(eth), "0x%040x", 7);
    memset(nod, 'c', 128); nod[128] = 0;
    snprintf(sig65, sizeof(sig65), "0x%0130x", 0);
    sig65[2] = 'a'; sig65[3] = 'b';
    snprintf(text, sizeof(text), "0x4e41");
    pk[0] = '0'; pk[1] = 'x'; memset(pk + 2, '1', 2 * NODUS_PK_BYTES); pk[2 + 2 * NODUS_PK_BYTES] = 0;
    sg[0] = '0'; sg[1] = 'x'; memset(sg + 2, '2', 2 * NODUS_SIG_BYTES); sg[2 + 2 * NODUS_SIG_BYTES] = 0;
    char *body = malloc(2 * (2 * NODUS_PK_BYTES + 2 * NODUS_SIG_BYTES) + 1024);
    snprintf(body, 2 * (2 * NODUS_PK_BYTES + 2 * NODUS_SIG_BYTES) + 1024,
             "{\"ethereumAddress\":\"%s\",\"nodusAddress\":\"%s\",\"usdtAmount\":\"10000000\","
             "\"nodusAmount\":\"10000000000000\",\"requestNumber\":\"777\",\"ethSignature\":\"%s\","
             "\"text\":\"%s\",\"publicKey\":\"%s\",\"nodusSignature\":\"%s\"}", eth, nod, sig65, text, pk, sg);
    char *big = malloc(16384);
    g_ac_rc = AMM_HS_RECEIVED;
    CHECK(route(&c, "POST", "/amm/liquidity/add", body, big, 16384) == 200 &&
          !strcmp(big, "{\"received\":true,\"requestNumber\":\"777\"}") && g_ac_calls == 1 &&
          B.text_len == 2 && B.sig0 == 0xab && !strcmp(B.amt, "10000000") && !strcmp(B.mnm, "10000000000000"),
          "the add body reaches the backend field by field; the answer is a delivery result");
    g_ac_rc = AMM_HS_OPEN;
    CHECK(route(&c, "POST", "/amm/liquidity/add", body, big, 16384) == 200 &&
          !strcmp(big, "{\"received\":false,\"reason\":\"open_approval\",\"openRequestNumber\":\"55\"}"),
          "an open swap or add: open_approval with its request number");
    g_ac_rc = AMM_HS_POOL_ADDRESS;
    CHECK(route(&c, "POST", "/amm/liquidity/add", body, big, 16384) == 200 &&
          !strcmp(big, "{\"received\":false,\"reason\":\"pool_address\"}"),
          "an add from the pool's own address (BUGS.md AMM-01): pool_address");
    /* a missing key and a short Ethereum address are 400 and never reach the backend */
    g_ac_calls = 0;
    char *shorte = malloc(2 * (2 * NODUS_PK_BYTES + 2 * NODUS_SIG_BYTES) + 1024);
    snprintf(shorte, 2 * (2 * NODUS_PK_BYTES + 2 * NODUS_SIG_BYTES) + 1024,
             "{\"ethereumAddress\":\"0x07\",\"nodusAddress\":\"%s\",\"usdtAmount\":\"10000000\","
             "\"nodusAmount\":\"10000000000000\",\"requestNumber\":\"777\",\"ethSignature\":\"%s\","
             "\"text\":\"%s\",\"publicKey\":\"%s\",\"nodusSignature\":\"%s\"}", nod, sig65, text, pk, sg);
    CHECK(route(&c, "POST", "/amm/liquidity/add", "{\"ethereumAddress\":\"0x07\"}", big, 16384) == 400 &&
          route(&c, "POST", "/amm/liquidity/add", shorte, big, 16384) == 400 && g_ac_calls == 0,
          "a body without the nine keys, or one with a short Ethereum address, is 400 and never reaches the backend");
    free(shorte); free(big); free(body);
}

/* H7 the liquidity withdraw route (plan 6.4.7: {"text","publicKey","signature"}).
 * PROVES: the three-key body reaches the backend decoded (text bytes, the 2592-byte
 *   key, the 4627-byte signature) and the answer carries the SIGNED request number as
 *   a decimal u64 (here 2^64 - 1: not cut to 32 bits like the swap answer); every
 *   verdict of the backend has its word -- bad_format (also what the verifier says for
 *   basis points 0 or 10001), bad_chain (a Chain ID other than the bot's), bad_address,
 *   bad_signature, number_reused (the (sender, request number) reuse), paused (liquidity
 *   paused), no_position (the two addresses are not a stored position with units),
 *   unavailable -- and an internal fault is a 500; a body that is not exactly the three
 *   keys, an odd-length text or a short key never reaches the backend (400); GET on the
 *   path is 405. If the route answered the number as a u32, or mapped a code to the wrong
 *   word, the first and the word checks fail.
 * FLAGS/ENVIRONMENT: a default build; the stub backend of this file; no socket.
 * LEAVES BEHIND: nothing.
 * FALSE PASS: the backend is a stub: the real verification (basis points, chain id,
 *   signature, reuse) and the engine's position check are tested in test_amm_req and
 *   test_amm_engine; this test proves only the route's decoding and the word of each
 *   verdict. */
static void h7_withdraw(void) {
    printf("H7 the liquidity withdraw route\n");
    amm_http_ctx_t c = mkctx();
    char out[2048];
    memset(&B, 0, sizeof(B));
    static char pkh[2 + 2 * NODUS_PK_BYTES + 1], sgh[2 + 2 * NODUS_SIG_BYTES + 1];
    pkh[0] = '0'; pkh[1] = 'x'; sgh[0] = '0'; sgh[1] = 'x';
    memset(pkh + 2, '1', 2 * NODUS_PK_BYTES); pkh[2] = '0'; pkh[3] = 'a'; pkh[2 + 2 * NODUS_PK_BYTES] = 0;
    memset(sgh + 2, '2', 2 * NODUS_SIG_BYTES); sgh[2] = '0'; sgh[3] = 'b'; sgh[2 + 2 * NODUS_SIG_BYTES] = 0;
    static char body[2 * 5200 + 2 * 9300 + 400], big[16384];
    snprintf(body, sizeof(body), "{\"text\":\"0x4e6f6475\",\"publicKey\":\"%s\",\"signature\":\"%s\"}", pkh, sgh);
    B.wd_rc = AMM_HS_RECEIVED; B.wd_req = 18446744073709551615ULL;
    CHECK(route(&c, "POST", "/amm/liquidity/withdraw", body, big, sizeof(big)) == 200 &&
          !strcmp(big, "{\"received\":true,\"requestNumber\":\"18446744073709551615\"}") && B.calls == 1 &&
          B.text_len == 4 && B.text0 == 0x4e && B.pk0 == 0x0a && B.pk_last == 0x11 && B.sg0 == 0x0b &&
          B.sg_last == 0x22,
          "the withdraw body reaches the backend decoded; the answer carries the signed number as a u64");
    static const struct { int rc; const char *word; } W7[] = {
        {AMM_HS_FORMAT, "bad_format"}, {AMM_HS_CHAIN, "bad_chain"}, {AMM_HS_ADDRESS, "bad_address"},
        {AMM_HS_SIGNATURE, "bad_signature"}, {AMM_HS_REUSED, "number_reused"},
        {AMM_HS_PAUSED, "paused"}, {AMM_HS_NO_POSITION, "no_position"},
        {AMM_HS_UNAVAILABLE, "unavailable"},
    };
    for (size_t i = 0; i < sizeof(W7) / sizeof(W7[0]); i++) {
        char want[96], msg[96];
        B.wd_rc = W7[i].rc;
        snprintf(want, sizeof(want), "{\"received\":false,\"reason\":\"%s\"}", W7[i].word);
        snprintf(msg, sizeof(msg), "withdraw refusal word %s", W7[i].word);
        CHECK(route(&c, "POST", "/amm/liquidity/withdraw", body, big, sizeof(big)) == 200 && !strcmp(big, want), msg);
    }
    B.wd_rc = AMM_HS_ERR;
    CHECK(route(&c, "POST", "/amm/liquidity/withdraw", body, big, sizeof(big)) == 500, "an internal fault is a 500");
    int before = B.calls;
    int bad = 1;
    snprintf(body, sizeof(body), "{\"text\":\"0x4e6f6\",\"publicKey\":\"%s\",\"signature\":\"%s\"}", pkh, sgh);
    bad &= route(&c, "POST", "/amm/liquidity/withdraw", body, big, sizeof(big)) == 400;
    snprintf(body, sizeof(body), "{\"text\":\"0x4e\",\"publicKey\":\"0x11\",\"signature\":\"%s\"}", sgh);
    bad &= route(&c, "POST", "/amm/liquidity/withdraw", body, big, sizeof(big)) == 400;
    snprintf(body, sizeof(body), "{\"text\":\"0x4e\",\"publicKey\":\"%s\",\"signature\":\"%s\",\"x\":\"y\"}", pkh, sgh);
    bad &= route(&c, "POST", "/amm/liquidity/withdraw", body, big, sizeof(big)) == 400;
    snprintf(body, sizeof(body), "{\"kind\":\"nodus_to_usdt\",\"text\":\"0x4e\",\"publicKey\":\"%s\",\"signature\":\"%s\"}", pkh, sgh);
    bad &= route(&c, "POST", "/amm/liquidity/withdraw", body, big, sizeof(big)) == 400;
    bad &= route(&c, "POST", "/amm/liquidity/withdraw", "{\"text\":\"0x4e\"}", big, sizeof(big)) == 400;
    CHECK(bad && B.calls == before, "an odd-length text, a short key, an extra or a missing key: 400, never the backend");
    CHECK(route(&c, "GET", "/amm/liquidity/withdraw", NULL, out, sizeof(out)) == 405, "GET on the withdraw route: 405");
    c.be.withdraw = NULL;
    snprintf(body, sizeof(body), "{\"text\":\"0x4e\",\"publicKey\":\"%s\",\"signature\":\"%s\"}", pkh, sgh);
    CHECK(route(&c, "POST", "/amm/liquidity/withdraw", body, big, sizeof(big)) == 400, "no backend wired: 400, no crash");
}

/* H8  the diagnostic log (operator order 2026-11-12): amm_http_route writes one
 * line per request with the method, path, status, outcome word, request number
 * and duration in ms, and the request's body (signatures) never reaches the log.
 * PROVES: five requests (a refused quote, an approved quote, an unknown path,
 * an accepted withdrawal, a malformed withdrawal) and a sixth, buffer-less call
 * write exactly six request lines, each carrying its own method, path, status, outcome word, request
 * number ("none" where the answer has none; 16909060 for the quote, 77 for the
 * withdrawal) and " ms"; the approved quote and the accepted withdrawal also
 * write their detail lines; a route called with no answer buffer (body NULL,
 * cap 0) still returns the parent's 500 without reading the buffer.
 * FLAGS: a default build; one /tmp directory, removed at the end.
 * HOW IT CAN FALSELY PASS: the checks read the file the logger shim appends to,
 * so they prove the line is written through QGP_LOG_*, not that the line
 * arrives on stderr; the "ms" check looks for the text " ms", not for a
 * plausible number (the stub answers in well under 1 ms). The secret-body check
 * passes vacuously if the logger wrote nothing at all, which the line checks
 * rule out. The NULL-buffer check proves no crash and the status, not the
 * contents of a line. */
static int line_with(const char *buf, const char *a, const char *b) {
    const char *p = buf;
    while (*p) {
        const char *e = strchr(p, '\n');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        char one[512];
        if (l >= sizeof(one)) l = sizeof(one) - 1;
        memcpy(one, p, l);
        one[l] = '\0';
        if (strstr(one, a) && strstr(one, b)) return 1;
        if (!e) break;
        p = e + 1;
    }
    return 0;
}

static void h8_log(void) {
    printf("H8 the request line in the log\n");
    char dir[] = "/tmp/test_amm_http_log_XXXXXX";
    if (!mkdtemp(dir)) { printf("FATAL mkdtemp\n"); exit(2); }
    char path[128];
    snprintf(path, sizeof(path), "%s/nodus-amm.log", dir);
    CHECK(nodus_log_file_open(dir, 1 << 20, 1) == 0, "the log file opens");

    amm_http_ctx_t c = mkctx();
    char out[2048];
    memset(&B, 0, sizeof(B));
    B.quote_rc = AMM_Q_PAUSED;
    CHECK(route(&c, "POST", "/amm/quote",
                "{\"direction\":\"nodus_to_usdt\",\"amount\":\"5\","
                "\"destination\":\"0x0102030405060708090a0b0c0d0e0f1011121314\"}", out, sizeof(out)) == 200,
          "a refused quote answers 200");
    B.quote_rc = AMM_Q_OK;
    CHECK(route(&c, "POST", "/amm/quote",
                "{\"direction\":\"nodus_to_usdt\",\"amount\":\"5\","
                "\"destination\":\"0x0102030405060708090a0b0c0d0e0f1011121314\"}", out, sizeof(out)) == 200,
          "an approved quote answers 200");
    CHECK(route(&c, "GET", "/amm/nothing", NULL, out, sizeof(out)) == 404, "an unknown path is 404");
    {   /* an accepted withdrawal with request number 77 */
        static char pkh[2 + 2 * NODUS_PK_BYTES + 1], sgh[2 + 2 * NODUS_SIG_BYTES + 1];
        static char wbody[2 * 5200 + 2 * 9300 + 400], big[16384];
        pkh[0] = '0'; pkh[1] = 'x'; sgh[0] = '0'; sgh[1] = 'x';
        memset(pkh + 2, '1', 2 * NODUS_PK_BYTES); pkh[2 + 2 * NODUS_PK_BYTES] = 0;
        memset(sgh + 2, '2', 2 * NODUS_SIG_BYTES); sgh[2 + 2 * NODUS_SIG_BYTES] = 0;
        snprintf(wbody, sizeof(wbody), "{\"text\":\"0x4e6f6475\",\"publicKey\":\"%s\",\"signature\":\"%s\"}", pkh, sgh);
        B.wd_rc = AMM_HS_RECEIVED; B.wd_req = 77;
        CHECK(route(&c, "POST", "/amm/liquidity/withdraw", wbody, big, sizeof(big)) == 200,
              "an accepted withdrawal answers 200");
    }
    CHECK(route(&c, "POST", "/amm/liquidity/withdraw",
                "{\"text\":\"0x00\",\"publicKey\":\"0xSECRETKEYBYTES\",\"signature\":\"0x00\"}",
                out, sizeof(out)) == 400, "a malformed withdrawal is 400");
    {   /* no answer buffer: the parent's behaviour, a 500 and no read of the buffer */
        amm_http_req_t r;
        memset(&r, 0, sizeof(r));
        snprintf(r.method, sizeof(r.method), "GET");
        snprintf(r.path, sizeof(r.path), "/amm/unknown-route");
        int status = 0;
        amm_http_route(&c, &r, 0, &status, NULL, 0);
        CHECK(status == 500, "body NULL, cap 0 on an unknown route: status 500, no crash");
    }
    nodus_log_file_close();

    char buf[16384];
    FILE *f = fopen(path, "r");
    size_t n = f ? fread(buf, 1, sizeof(buf) - 1, f) : 0;
    if (f) fclose(f);
    buf[n] = '\0';
    int lines = 0;
    for (const char *p = buf; (p = strstr(p, "AMM_HTTP: request ")) != NULL; p++) lines++;
    CHECK(lines == 6, "one request line per request (six routed calls, the buffer-less one included)");
    CHECK(line_with(buf, "POST /amm/quote answered 200 (paused), request number none", " ms"),
          "the refused quote line: method, path, status, word, no number, ms");
    CHECK(line_with(buf, "POST /amm/quote answered 200 (approved), request number 16909060", " ms"),
          "the approved quote line carries its request number and ms");
    CHECK(line_with(buf, "AMM_HTTP: quote approved: direction nodus_to_usdt, amount 5",
                    "request number 16909060, valid until 10300"),
          "the approved quote detail line: direction, amount, request number, validUntil");
    CHECK(line_with(buf, "GET /amm/nothing answered 404 (not_found), request number none", " ms"),
          "the 404 line has the reason word not_found");
    CHECK(line_with(buf, "POST /amm/liquidity/withdraw answered 200 (received), request number 77", " ms"),
          "the accepted withdrawal request line carries number 77");
    CHECK(line_with(buf, "liquidity withdraw post: received, request number 77", "AMM_HTTP"),
          "the withdrawal post line: kind, outcome, request number");
    CHECK(line_with(buf, "POST /amm/liquidity/withdraw answered 400 (bad_request), request number none", " ms"),
          "the malformed withdrawal line is 400 bad_request");
    CHECK(line_with(buf, "GET /amm/unknown-route answered 500 (failed), request number none, in ", " ms"),
          "the buffer-less call is logged with its status, the outcome word failed and its duration");
    CHECK(strstr(buf, "SECRETKEYBYTES") == NULL, "the request body is never written to the log");
    unlink(path);
    rmdir(dir);
}

int main(void) {
    printf("test_amm_http\n");
    h1_parser();
    h2_json();
    h3_hex();
    h4_routes();
    h5_server();
    h6_liquidity();
    h7_withdraw();
    h8_log();
    printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
