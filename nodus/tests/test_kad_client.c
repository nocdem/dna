/**
 * Nodus — DHT client: the wire of M5 `dput` and M6 `dget`
 * (src/kad/kad_client_wire.c) and the client library's nodus_client_dput /
 * nodus_client_dget (src/client/nodus_client.c). The client part of test T8
 * of docs/plans/approved/2026-12-22-new-dht-kademlia.md.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 * Part 1, the wire module, pure (no socket, no clock):
 *  W1  Every message of 7.5 M5 and M6 round-trips in both directions, with
 *      every optional field present and absent: request and answer of dput
 *      and dget, the error frame, with and without a session token, OWNED and
 *      OPEN records, empty and large bodies, 1 to 8 gets with every
 *      combination of "w" and "af", every valid answer combination.
 *  W2  Every single-field damage of a valid frame does not decode: for every
 *      field of every baseline frame (the envelope, the body map, an
 *      element of "gets") the field omitted, repeated, replaced by every
 *      other CBOR type, one over its maximum, one byte too long, one byte too
 *      short, and an unknown field added. The one exception is an omitted
 *      optional field, which must still decode. A control first proves each
 *      baseline decodes.
 *  W3  Every length of a valid frame, 0 up to its length minus one, does not
 *      decode, and neither does the frame with a byte appended.
 *  W4  The combinations the table forbids, against an oracle written in this
 *      file apart from the module: for M5, 0 to 5 as code, "ack" and "n" 0 to
 *      9, "rs" absent / 0 / 1 / 10 / 11, "seq" present or not; for M6, code,
 *      "i", "ok", "n", "rs", "more", "next" (absent / right / wrong), "recs"
 *      (absent / one record). Also: gets 0 and 9, "kd" 0 and 3, records not
 *      in writer order, a repeated writer, "t" above 32 bits, "y" other than
 *      q r e, a token of 31 or 33 bytes, the wrong method, a frame of the
 *      other message. The encoders refuse the same combinations.
 *  W5  kad_cw_peek reports type, method and position without reading the
 *      body, and refuses what the envelope refuses.
 *
 * Part 2, the library against a scripted peer (a fake node on its own thread,
 * the secret-connection responder of nodus_test_session.h, a kernel-chosen
 * loopback port):
 *  L1  dput: STORED, STALE, NOT STORED, REFUSED with their counts, reasons
 *      and the newer sequence number; the peer received exactly the record and
 *      the token the caller gave.
 *  L2  dput never turns a failure into STORED or into a result: no answer is
 *      NODUS_ERR_TIMEOUT with outcome COULD NOT after the caller's timeout
 *      (not the default 25 s); an undecodable answer, one with a forbidden
 *      combination (STORED with "ack" 0) and an error frame are COULD NOT
 *      with their own return codes; a record that is not authentic is not
 *      sent at all; an answer for another txn, of the other method, a second
 *      answer, and an answer after the call returned change nothing.
 *  L3  dget: FOUND, EMPTY, UNAVAILABLE with the two counts, the reason,
 *      the cursor and "more"; every combination of code and "ok": EMPTY with
 *      fewer than 5 usable answers and FOUND with none are COULD NOT.
 *  L4  Every returned record is checked against its OWN request: a record of
 *      another label, of another kind, of another writer than the one asked
 *      for, at or before the cursor, with a damaged signature, makes the
 *      whole answer COULD NOT, also next to good records. A record that has
 *      only expired is left out alone: FOUND with the others; FOUND with
 *      count 0 and `expired` set when all had expired, never EMPTY; the "now"
 *      the caller passes is the one used. "more" with "only this writer" is
 *      COULD NOT.
 *  L5  Several answer frames with one txn: 1 to 8 gets answered in reverse
 *      and in a mixed order each reach their own get; a repeated position
 *      keeps the first; a position outside the call is dropped and the call
 *      still completes; a missing position is COULD NOT for that get only and
 *      the call returns NODUS_ERR_TIMEOUT after the caller's timeout; a frame
 *      that arrives after the call returned is dropped and the next call is
 *      unaffected; an error frame ends the call; a frame of the other method,
 *      or of another txn, is ignored.
 *  L6  A lost session is COULD NOT at once, not after the full time-out.
 *  L7  Two threads using one client at once, one putting and one getting,
 *      each get its own answers.
 *  L8  Bad arguments (n 0 or 9, NULL, an unknown kind) are -1 and nothing is
 *      sent.
 *
 * ── BUILD FLAGS / ENVIRONMENT ───────────────────────────────────────────
 * Default build, no flag and no environment variable (an ASan/UBSan build is
 * the useful second run: it watches the frames the read thread hands over).
 * Ports: the fake node listens on 127.0.0.1:0, the kernel chooses. The
 * time-out cases pass their own short timeout (500 to 900 ms): those are
 * the case's input, never a tuned wait; every other call is answered as soon
 * as the peer has the request.
 * Signatures are real ML-DSA-87 (a few dozen), so the run takes some seconds.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 * Nothing: no file, the fake node's thread joined, every client closed.
 *
 * ── HOW IT COULD PASS FALSELY ───────────────────────────────────────────
 *  - W2 and W4 mutate frames this file builds with its own small CBOR
 *    writer; a mutation that never reaches the decoder (the field name
 *    misspelled in a baseline) would count as "refused". The controls (each
 *    baseline decodes, each optional omission decodes, every valid oracle
 *    combination decodes) and the round trips make that visible.
 *  - W4's oracle is written from the table of 7.5 and the header of
 *    kad_client_wire.h by the same author as the module: a shared misreading
 *    would pass. The readings are stated in that header for review.
 *  - The scripted peer answers what the case tells it; it is not P4's
 *    coordinator. These cases prove the client side only: that the frames the
 *    node will send are handled, never that a node sends them.
 *  - The library's live check of a record uses the clock the case passes
 *    ("now"), not a real one; nodus_time_now() is read only by the case that
 *    passes 0.
 *  - L5's "late frame" case relies on the peer thread sending after the
 *    caller returned; if it sent nothing the case would pass without testing
 *    anything. It asserts the peer did hold a frame and that the release
 *    happened before the next call.
 */

#include "nodus/nodus.h"
#include "kad/kad_client_wire.h"
#include "kad/kad_record.h"
#include "transport/nodus_tcp.h"
#include "protocol/nodus_cbor.h"
#include "crypto/nodus_identity.h"
#include "crypto/hash/qgp_sha3.h"
#include "nodus_test_session.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass, g_fail;
#define CHECK(cond, name) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("  FAIL %s (%s:%d)\n", name, __FILE__, __LINE__); } \
} while (0)
#define SECTION(name) printf("  -- %s\n", name)

static void *need(void *p) {
    if (!p) { fprintf(stderr, "FATAL: out of memory\n"); exit(1); }
    return p;
}

/* ═══ Fixtures ═════════════════════════════════════════════════════════ */

#define NID 6
static nodus_identity_t *g_id[NID];      /* sorted: fingerprint ascending   */
static nodus_key_t       g_fp[NID];

static uint8_t g_pad[8192];              /* bytes of any content            */

static void make_identities(void) {
    nodus_identity_t *tmp[NID];
    nodus_key_t fp[NID];
    for (int i = 0; i < NID; i++) {
        tmp[i] = calloc(1, sizeof(**tmp));
        if (!tmp[i] || nodus_identity_generate(tmp[i]) != 0 ||
            kad_writer_fp(&tmp[i]->pk, &fp[i]) != 0) {
            printf("FATAL: identities\n");
            exit(1);
        }
    }
    for (int i = 0; i < NID; i++) {      /* selection sort by fingerprint   */
        int best = i;
        for (int j = i + 1; j < NID; j++)
            if (nodus_key_cmp(&fp[j], &fp[best]) < 0) best = j;
        nodus_identity_t *t = tmp[i]; tmp[i] = tmp[best]; tmp[best] = t;
        nodus_key_t k = fp[i]; fp[i] = fp[best]; fp[best] = k;
        g_id[i] = tmp[i];
        g_fp[i] = fp[i];
    }
    for (size_t i = 0; i < sizeof(g_pad); i++) g_pad[i] = (uint8_t)(i * 13 + 5);
}

static void label_of(const char *text, uint8_t label[KAD_LABEL_BYTES]) {
    if (qgp_sha3_512((const uint8_t *)text, strlen(text), label) != 0) {
        printf("FATAL: sha3\n");
        exit(1);
    }
}

/** A signed record of identity `who`. The body is borrowed: a string literal
 *  or a static buffer. Heap, about 7.5 KB. */
static kad_record_t *mk_rec(int who, uint8_t kind, const char *label_text,
                            uint64_t seq, uint64_t end, const char *body) {
    kad_record_t *r = calloc(1, sizeof(*r));
    if (!r) { printf("FATAL: alloc\n"); exit(1); }
    r->kind = kind;
    label_of(label_text, r->label);
    r->pk = g_id[who]->pk;
    r->seq = seq;
    r->end = end;
    r->body = (const uint8_t *)body;
    r->body_len = body ? strlen(body) : 0;
    if (kad_record_sign(r, &g_id[who]->sk) != 0) {
        printf("FATAL: sign\n");
        exit(1);
    }
    return r;
}

static void key_for(int owner, uint8_t kind, const char *label_text,
                    nodus_key_t *key) {
    uint8_t label[KAD_LABEL_BYTES];
    label_of(label_text, label);
    if (kad_key_derive(kind, &g_fp[owner], label, key) != 0) {
        printf("FATAL: key\n");
        exit(1);
    }
}

static bool rec_equal(const kad_record_t *a, const kad_record_t *b) {
    return a->version == b->version && a->kind == b->kind &&
           memcmp(a->label, b->label, KAD_LABEL_BYTES) == 0 &&
           memcmp(a->pk.bytes, b->pk.bytes, NODUS_PK_BYTES) == 0 &&
           a->seq == b->seq && a->end == b->end &&
           a->body_len == b->body_len &&
           (a->body_len == 0 || memcmp(a->body, b->body, a->body_len) == 0) &&
           memcmp(a->sig.bytes, b->sig.bytes, NODUS_SIG_BYTES) == 0 &&
           nodus_key_cmp(&a->key, &b->key) == 0 &&
           nodus_key_cmp(&a->writer, &b->writer) == 0;
}

/* ═══ A small CBOR field writer, for hand-built frames ═════════════════ */

typedef enum { V_UINT, V_BSTR, V_TSTR, V_BOOL, V_NULL, V_RAW } vt_t;
typedef struct {
    const char    *name;
    vt_t           t;
    uint64_t       u;
    const uint8_t *p;           /* V_BSTR, V_TSTR, V_RAW                     */
    size_t         n;
    bool           b;
    bool           optional;    /* omitting it still decodes                 */
    bool           has_max;     /* V_UINT: the largest allowed               */
    uint64_t       max;
    size_t         fixed_len;   /* V_BSTR: the only length allowed (0: any)  */
} fld_t;

static void enc_raw(cbor_encoder_t *e, const uint8_t *p, size_t n) {
    if (e->error || n > e->cap - e->pos) { e->error = true; return; }
    memcpy(e->buf + e->pos, p, n);
    e->pos += n;
}

static void enc_fld_value(cbor_encoder_t *e, const fld_t *f) {
    switch (f->t) {
    case V_UINT: cbor_encode_uint(e, f->u); break;
    case V_BSTR: cbor_encode_bstr(e, f->p, f->n); break;
    case V_TSTR: cbor_encode_tstr(e, (const char *)f->p, f->n); break;
    case V_BOOL: cbor_encode_bool(e, f->b); break;
    case V_NULL: cbor_encode_null(e); break;
    case V_RAW:  enc_raw(e, f->p, f->n); break;
    }
}

static void enc_map_flds(cbor_encoder_t *e, const fld_t *f, size_t n) {
    cbor_encode_map(e, n);
    for (size_t i = 0; i < n; i++) {
        cbor_encode_cstr(e, f[i].name);
        enc_fld_value(e, &f[i]);
    }
}

#define FU(nm, v)        { .name = nm, .t = V_UINT, .u = (v) }
#define FUM(nm, v, mx)   { .name = nm, .t = V_UINT, .u = (v), .has_max = true, .max = (mx) }
#define FUMO(nm, v, mx)  { .name = nm, .t = V_UINT, .u = (v), .has_max = true, .max = (mx), .optional = true }
#define FS(nm, s)        { .name = nm, .t = V_TSTR, .p = (const uint8_t *)(s), .n = sizeof(s) - 1 }
#define FB(nm, ptr, len, fl) { .name = nm, .t = V_BSTR, .p = (ptr), .n = (len), .fixed_len = (fl) }
#define FBO(nm, ptr, len, fl) { .name = nm, .t = V_BSTR, .p = (ptr), .n = (len), .fixed_len = (fl), .optional = true }
#define FBL(nm, v)       { .name = nm, .t = V_BOOL, .b = (v) }
#define FRAW(nm, ptr, len) { .name = nm, .t = V_RAW, .p = (ptr), .n = (len) }

/* mutations */
enum { OP_OMIT, OP_DUP, OP_EXTRA, OP_T_UINT, OP_T_BSTR, OP_T_TSTR, OP_T_BOOL,
       OP_T_NULL, OP_OVER, OP_LEN_PLUS, OP_LEN_MINUS, OP_COUNT };

static bool op_applies(const fld_t *f, int op) {
    switch (op) {
    case OP_T_UINT: return f->t != V_UINT;
    case OP_T_BSTR: return f->t != V_BSTR;
    case OP_T_TSTR: return f->t != V_TSTR;
    case OP_T_BOOL: return f->t != V_BOOL;
    case OP_T_NULL: return f->t != V_NULL;
    case OP_OVER:   return f->t == V_UINT && f->has_max && f->max < UINT64_MAX;
    case OP_LEN_PLUS:
    case OP_LEN_MINUS: return f->t == V_BSTR && f->fixed_len > 0;
    default:        return true;
    }
}

/** out has room for n + 2 fields. Returns the new count. */
static size_t apply_op(const fld_t *in, size_t n, size_t idx, int op, fld_t *out) {
    size_t m = 0;
    for (size_t i = 0; i < n; i++) {
        if (i == idx && op == OP_OMIT)
            continue;
        fld_t f = in[i];
        if (i == idx) {
            switch (op) {
            case OP_T_UINT: f.t = V_UINT; f.u = 1; break;
            case OP_T_BSTR: f.t = V_BSTR; f.p = g_pad; f.n = 1; break;
            case OP_T_TSTR: f.t = V_TSTR; f.p = (const uint8_t *)"x"; f.n = 1; break;
            case OP_T_BOOL: f.t = V_BOOL; f.b = true; break;
            case OP_T_NULL: f.t = V_NULL; break;
            case OP_OVER:   f.u = f.max + 1; break;
            case OP_LEN_PLUS:  f.p = g_pad; f.n = f.fixed_len + 1; break;
            case OP_LEN_MINUS: f.p = g_pad; f.n = f.fixed_len - 1; break;
            default: break;
            }
        }
        out[m++] = f;
        if (i == idx && op == OP_DUP)
            out[m++] = f;
    }
    if (op == OP_EXTRA) {
        fld_t x = FU("zz", 1);
        out[m++] = x;
    }
    return m;
}

/* ═══ Baseline frames ══════════════════════════════════════════════════ */

#define NF 12
typedef struct {
    const char *name;
    const char *body_key;                 /* "a" or "r"                      */
    fld_t       env[NF]; size_t nenv;
    fld_t       body[NF]; size_t nbody;
    fld_t       elem[NF]; size_t nelem;   /* element of "gets", if any       */
    kad_verdict_t (*decode)(const uint8_t *, size_t);
} base_t;

enum { LV_ENV, LV_BODY, LV_ELEM };

static uint8_t g_tok[NODUS_SESSION_TOKEN_LEN];
static uint8_t g_key64[64];

/** Build the frame of a baseline with one mutation at `level` / `idx`
 *  (op < 0: none). Returns the length, 0 on failure. */
static size_t build_frame(const base_t *b, int level, size_t idx, int op,
                          uint8_t *out, size_t cap) {
    fld_t env[NF + 2], body[NF + 2], elem[NF + 2];
    size_t ne, nb, nl;
    if (op >= 0 && level == LV_ENV) ne = apply_op(b->env, b->nenv, idx, op, env);
    else { memcpy(env, b->env, b->nenv * sizeof(fld_t)); ne = b->nenv; }
    if (op >= 0 && level == LV_BODY) nb = apply_op(b->body, b->nbody, idx, op, body);
    else { memcpy(body, b->body, b->nbody * sizeof(fld_t)); nb = b->nbody; }
    if (op >= 0 && level == LV_ELEM) nl = apply_op(b->elem, b->nelem, idx, op, elem);
    else { memcpy(elem, b->elem, b->nelem * sizeof(fld_t)); nl = b->nelem; }

    static uint8_t t_elem[2048], t_body[1 << 17];
    cbor_encoder_t e;
    if (b->nelem > 0) {
        cbor_encoder_init(&e, t_elem, sizeof(t_elem));
        cbor_encode_array(&e, 1);
        enc_map_flds(&e, elem, nl);
        if (e.error) return 0;
        for (size_t i = 0; i < nb; i++)
            if (strcmp(body[i].name, "gets") == 0) {
                body[i].p = t_elem;
                body[i].n = cbor_encoder_len(&e);
            }
    }
    cbor_encoder_init(&e, t_body, sizeof(t_body));
    enc_map_flds(&e, body, nb);
    if (e.error) return 0;
    size_t body_len = cbor_encoder_len(&e);
    for (size_t i = 0; i < ne; i++)
        if (strcmp(env[i].name, b->body_key) == 0) {
            env[i].p = t_body;
            env[i].n = body_len;
        }
    cbor_encoder_init(&e, out, cap);
    enc_map_flds(&e, env, ne);
    return e.error ? 0 : cbor_encoder_len(&e);
}

static kad_verdict_t dec_put_req(const uint8_t *b, size_t n) {
    static kad_cw_put_req_t out;
    return kad_cw_put_req_decode(b, n, &out);
}
static kad_verdict_t dec_get_req(const uint8_t *b, size_t n) {
    static kad_cw_get_req_t out;
    return kad_cw_get_req_decode(b, n, &out);
}
static kad_verdict_t dec_put_ans(const uint8_t *b, size_t n) {
    kad_cw_put_ans_t out;
    return kad_cw_put_ans_decode(b, n, &out);
}
static kad_verdict_t dec_get_ans(const uint8_t *b, size_t n) {
    static kad_cw_get_ans_t out;
    return kad_cw_get_ans_decode(b, n, &out);
}
static kad_verdict_t dec_error(const uint8_t *b, size_t n) {
    uint32_t t, c; const char *m; size_t ml;
    return kad_cw_error_decode(b, n, &t, &c, &m, &ml);
}

/* ═══ Part 1: the wire module ══════════════════════════════════════════ */

static uint8_t g_buf[1 << 18];

static void test_roundtrip_requests(void) {
    SECTION("W1 requests round-trip");
    kad_record_t *recs[4] = {
        mk_rec(0, KAD_KIND_OWNED, "profile", 5, 1700000000, "hello"),
        mk_rec(1, KAD_KIND_OPEN, "box", 0xFFFFFFFFFFFFFFFFull, 0, ""),
        mk_rec(2, KAD_KIND_OWNED, "big", 1, 0, NULL),
        mk_rec(3, KAD_KIND_OPEN, "box", 7, 9, "x"),
    };
    /* a body of 5000 bytes for the third */
    static uint8_t bigbody[5000];
    for (size_t i = 0; i < sizeof(bigbody); i++) bigbody[i] = (uint8_t)(i * 7);
    recs[2]->body = bigbody;
    recs[2]->body_len = sizeof(bigbody);
    if (kad_record_sign(recs[2], &g_id[2]->sk) != 0) { printf("FATAL\n"); exit(1); }

    kad_cw_put_req_t *out = calloc(1, sizeof(*out));
    for (int r = 0; r < 4; r++) {
        for (int tk = 0; tk < 2; tk++) {
            size_t len = 0;
            uint8_t token[NODUS_SESSION_TOKEN_LEN];
            for (int i = 0; i < 32; i++) token[i] = (uint8_t)(0xA0 + i);
            int rc = kad_cw_put_req_encode(1000 + (uint32_t)r, tk ? token : NULL,
                                           recs[r], g_buf, sizeof(g_buf), &len);
            CHECK(rc == 0 && len > 0, "put request encodes");
            kad_verdict_t v = kad_cw_put_req_decode(g_buf, len, out);
            CHECK(v == KAD_OK, "put request decodes");
            CHECK(out->head.txn == 1000u + (uint32_t)r, "put request txn");
            CHECK(out->head.has_token == (tk == 1), "put request token presence");
            CHECK(!tk || memcmp(out->head.token, token, 32) == 0, "put request token bytes");
            CHECK(rec_equal(&out->rec, recs[r]), "put request record equal");
        }
    }
    /* "t" over the whole 32-bit range */
    size_t len = 0;
    CHECK(kad_cw_put_req_encode(UINT32_MAX, NULL, recs[0], g_buf, sizeof(g_buf), &len) == 0 &&
          kad_cw_put_req_decode(g_buf, len, out) == KAD_OK && out->head.txn == UINT32_MAX,
          "put request txn 2^32-1");
    /* a buffer too small */
    CHECK(kad_cw_put_req_encode(1, NULL, recs[0], g_buf, 100, &len) == -1, "put request: buffer too small");
    free(out);

    /* get requests: 1..8 gets, every combination of w and af */
    kad_cw_get_req_t *gout = calloc(1, sizeof(*gout));
    for (size_t n = 1; n <= KAD_CW_MAX_GETS; n++) {
        kad_cw_get_t gets[KAD_CW_MAX_GETS];
        memset(gets, 0, sizeof(gets));
        for (size_t i = 0; i < n; i++) {
            gets[i].kind = (i & 1) ? KAD_KIND_OPEN : KAD_KIND_OWNED;
            memset(gets[i].key.bytes, (int)(0x30 + i), 64);
            gets[i].has_writer = (i & 2) != 0;
            gets[i].has_after = (i & 4) != 0 || (n == 1 && (i & 1) == 0 && false);
            memset(gets[i].writer.bytes, (int)(0x50 + i), 64);
            memset(gets[i].after.bytes, (int)(0x70 + i), 64);
        }
        len = 0;
        CHECK(kad_cw_get_req_encode(77 + (uint32_t)n, g_tok, gets, n, g_buf, sizeof(g_buf), &len) == 0,
              "get request encodes");
        CHECK(kad_cw_get_req_decode(g_buf, len, gout) == KAD_OK, "get request decodes");
        CHECK(gout->n == n && gout->head.txn == 77 + (uint32_t)n && gout->head.has_token,
              "get request head");
        bool same = gout->n == n;
        for (size_t i = 0; same && i < n; i++) {
            const kad_cw_get_t *a = &gets[i], *b = &gout->gets[i];
            same = a->kind == b->kind && nodus_key_cmp(&a->key, &b->key) == 0 &&
                   a->has_writer == b->has_writer && a->has_after == b->has_after &&
                   (!a->has_writer || nodus_key_cmp(&a->writer, &b->writer) == 0) &&
                   (!a->has_after || nodus_key_cmp(&a->after, &b->after) == 0);
        }
        CHECK(same, "get request elements equal");
    }
    /* all four optional combinations of one element */
    for (int w = 0; w < 2; w++) for (int a = 0; a < 2; a++) {
        kad_cw_get_t g;
        memset(&g, 0, sizeof(g));
        g.kind = KAD_KIND_OPEN;
        memset(g.key.bytes, 9, 64);
        g.has_writer = w; g.has_after = a;
        memset(g.writer.bytes, 1, 64); memset(g.after.bytes, 2, 64);
        len = 0;
        CHECK(kad_cw_get_req_encode(5, NULL, &g, 1, g_buf, sizeof(g_buf), &len) == 0 &&
              kad_cw_get_req_decode(g_buf, len, gout) == KAD_OK &&
              gout->gets[0].has_writer == (w == 1) && gout->gets[0].has_after == (a == 1) &&
              !gout->head.has_token, "get request w/af combination");
    }
    /* what the encoder refuses */
    kad_cw_get_t g0;
    memset(&g0, 0, sizeof(g0));
    g0.kind = KAD_KIND_OWNED;
    CHECK(kad_cw_get_req_encode(1, NULL, &g0, 0, g_buf, sizeof(g_buf), &len) == -1, "get request: 0 gets refused");
    kad_cw_get_t nine[9];
    memset(nine, 0, sizeof(nine));
    for (int i = 0; i < 9; i++) nine[i].kind = KAD_KIND_OPEN;
    CHECK(kad_cw_get_req_encode(1, NULL, nine, 9, g_buf, sizeof(g_buf), &len) == -1, "get request: 9 gets refused");
    g0.kind = 3;
    CHECK(kad_cw_get_req_encode(1, NULL, &g0, 1, g_buf, sizeof(g_buf), &len) == -1, "get request: kind 3 refused");
    free(gout);
    for (int r = 0; r < 4; r++) free(recs[r]);
}

/* L16: two records of together 2 MiB of record bytes are a page, one byte more
 * is not; one larger record comes alone. The refused frame is put together
 * here, the encoder does not write it. */
static void page_bytes(const kad_record_t flat[2]) {
    const size_t cap = 5u << 20, fixed = 214 + 2592 + 4627;
    uint8_t *body = need(calloc(1, 3u << 20)), *buf = need(malloc(cap));
    kad_cw_get_ans_t *out = need(calloc(1, sizeof(*out)));
    kad_record_t two[2] = { flat[0], flat[1] };
    for (size_t extra = 0; extra < 2; extra++) {
        size_t len = 0;
        two[0].body = two[1].body = body;
        two[0].body_len = (1u << 20) - fixed;
        two[1].body_len = (1u << 20) - fixed + extra;
        int rc = kad_cw_get_ans_encode(1, 0, KAD_GET_FOUND, 8, 8, 0, two, 2, false, NULL, buf, cap, &len);
        CHECK((rc == 0) == (extra == 0), "a page is at most 2 MiB of record bytes (encoder)");
        cbor_encoder_t e;
        cbor_encoder_init(&e, buf, cap);
        cbor_encode_map(&e, 4);
        cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, 1);
        cbor_encode_cstr(&e, "y"); cbor_encode_cstr(&e, "r");
        cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, "dget");
        cbor_encode_cstr(&e, "r"); cbor_encode_map(&e, 6);
        cbor_encode_cstr(&e, "i"); cbor_encode_uint(&e, 0);
        cbor_encode_cstr(&e, "code"); cbor_encode_uint(&e, 1);
        cbor_encode_cstr(&e, "ok"); cbor_encode_uint(&e, 8);
        cbor_encode_cstr(&e, "n"); cbor_encode_uint(&e, 8);
        cbor_encode_cstr(&e, "more"); cbor_encode_bool(&e, false);
        cbor_encode_cstr(&e, "recs"); cbor_encode_array(&e, 2);
        CHECK(kad_record_encode(&e, &two[0]) == 0 && kad_record_encode(&e, &two[1]) == 0, "page frame built");
        CHECK(kad_cw_get_ans_decode(buf, cbor_encoder_len(&e), out) == (extra == 0 ? KAD_OK : KAD_REFUSED),
              "a page is at most 2 MiB of record bytes (decoder)");
    }
    size_t len = 0;
    two[0].body_len = 3u << 20;
    CHECK(kad_cw_get_ans_encode(1, 0, KAD_GET_FOUND, 8, 8, 0, two, 1, false, NULL, buf, cap, &len) == 0 &&
          kad_cw_get_ans_decode(buf, len, out) == KAD_OK, "one larger record comes alone");
    free(out);
    free(buf);
    free(body);
}

static void test_roundtrip_answers(void) {
    SECTION("W1 answers round-trip");
    /* M5: every valid combination */
    int combos = 0;
    for (int code = 1; code <= 4; code++)
        for (int ack = 0; ack <= 8; ack++)
            for (int n = ack; n <= 8; n++) {
                kad_cw_put_ans_t a;
                memset(&a, 0, sizeof(a));
                a.txn = 4000 + (uint32_t)code;
                a.code = (uint8_t)code; a.ack = (uint8_t)ack; a.asked = (uint8_t)n;
                if (code == 3 || code == 4) a.reason = (uint8_t)(1 + (ack + n) % 10);
                if (code == 2) { a.has_seq = true; a.newer_seq = (n & 1) ? UINT64_MAX : 12345; }
                bool valid = !(code == 1 && ack < 1) && !((code == 3 || code == 4) && ack != 0);
                size_t len = 0;
                int rc = kad_cw_put_ans_encode(&a, g_buf, sizeof(g_buf), &len);
                CHECK((rc == 0) == valid, "put answer encode follows the table");
                if (!valid) continue;
                kad_cw_put_ans_t b;
                CHECK(kad_cw_put_ans_decode(g_buf, len, &b) == KAD_OK &&
                      b.txn == a.txn && b.code == a.code && b.ack == a.ack &&
                      b.asked == a.asked && b.reason == a.reason &&
                      b.has_seq == a.has_seq && b.newer_seq == a.newer_seq,
                      "put answer round trip");
                combos++;
            }
    /* STORED: ack 1..8, n ack..8 = 36; STALE: ack 0..8 = 45; the other
     * two: ack 0 = 9 each */
    CHECK(combos == 99, "put answer: every valid combination ran");

    /* M6 */
    kad_record_t *rs[5];
    for (int i = 0; i < 5; i++) rs[i] = mk_rec(i, KAD_KIND_OPEN, "page", 10 + (uint64_t)i, 0, "entry");
    kad_record_t flat[5];
    for (int i = 0; i < 5; i++) flat[i] = *rs[i];
    kad_cw_get_ans_t *b = calloc(1, sizeof(*b));
    kad_record_t *got = calloc(1, sizeof(*got));
    int found_cases = 0;
    for (int cnt = 1; cnt <= 5; cnt += (cnt == 2 ? 3 : 1)) {       /* 1, 2, 5 */
        for (int more = 0; more < 2; more++) {
            size_t len = 0;
            int rc = kad_cw_get_ans_encode(900, (uint8_t)(cnt + 1), KAD_GET_FOUND, 6, 8, 0,
                                           flat, (size_t)cnt, more == 1,
                                           more ? &flat[cnt - 1].writer : NULL,
                                           g_buf, sizeof(g_buf), &len);
            CHECK(rc == 0, "get answer FOUND encodes");
            CHECK(kad_cw_get_ans_decode(g_buf, len, b) == KAD_OK, "get answer FOUND decodes");
            CHECK(b->txn == 900 && b->index == cnt + 1 && b->code == KAD_GET_FOUND &&
                  b->ok == 6 && b->asked == 8 && b->reason == 0 && b->more == (more == 1) &&
                  b->rec_count == (size_t)cnt, "get answer FOUND fields");
            CHECK(!more || nodus_key_cmp(&b->next, &flat[cnt - 1].writer) == 0, "get answer next");
            int same = 0;
            for (int i = 0; i < cnt; i++) {
                if (kad_cw_recs_next(&b->recs, got) == 1 && rec_equal(got, &flat[i])) same++;
            }
            CHECK(same == cnt && kad_cw_recs_next(&b->recs, got) == 0, "get answer records equal, then none left");
            found_cases++;
        }
    }
    CHECK(found_cases == 6, "FOUND cases ran");
    page_bytes(flat);
    for (int code = KAD_GET_EMPTY; code <= KAD_GET_UNAVAILABLE; code++)
        for (int ok = 0; ok <= 8; ok++)
            for (int n = ok; n <= 8; n++)
                for (int rsn = 0; rsn < 3; rsn++) {
                    uint8_t reason = rsn == 0 ? 0 : (rsn == 1 ? KAD_REASON_BUSY : KAD_REASON_LOOKUP_CUT);
                    bool valid = reason == 0 || code == KAD_GET_UNAVAILABLE;
                    size_t len = 0;
                    int rc = kad_cw_get_ans_encode(1, 7, (uint8_t)code, (uint8_t)ok, (uint8_t)n,
                                                   reason, NULL, 0, false, NULL, g_buf, sizeof(g_buf), &len);
                    CHECK((rc == 0) == valid, "get answer EMPTY/UNAVAILABLE encode follows the table");
                    if (!valid) continue;
                    CHECK(kad_cw_get_ans_decode(g_buf, len, b) == KAD_OK &&
                          b->code == code && b->ok == ok && b->asked == n && b->reason == reason &&
                          b->rec_count == 0 && !b->more && b->index == 7, "get answer round trip");
                }
    /* what the encoder refuses */
    size_t len = 0;
    CHECK(kad_cw_get_ans_encode(1, 0, KAD_GET_FOUND, 1, 1, 0, NULL, 0, false, NULL, g_buf, sizeof(g_buf), &len) == -1,
          "FOUND with no record refused");
    CHECK(kad_cw_get_ans_encode(1, 0, KAD_GET_FOUND, 1, 1, 0, flat, 2, true, &flat[0].writer, g_buf, sizeof(g_buf), &len) == -1,
          "next that is not the last writer refused");
    kad_record_t two[2] = { flat[2], flat[1] };
    CHECK(kad_cw_get_ans_encode(1, 0, KAD_GET_FOUND, 1, 1, 0, two, 2, false, NULL, g_buf, sizeof(g_buf), &len) == -1,
          "records not in writer order refused");
    kad_record_t twice[2] = { flat[1], flat[1] };
    CHECK(kad_cw_get_ans_encode(1, 0, KAD_GET_FOUND, 1, 1, 0, twice, 2, false, NULL, g_buf, sizeof(g_buf), &len) == -1,
          "a repeated writer refused");
    CHECK(kad_cw_get_ans_encode(1, 8, KAD_GET_EMPTY, 5, 8, 0, NULL, 0, false, NULL, g_buf, sizeof(g_buf), &len) == -1,
          "position 8 refused");
    CHECK(kad_cw_get_ans_encode(1, 0, KAD_GET_EMPTY, 5, 8, 0, NULL, 0, true, &flat[0].writer, g_buf, sizeof(g_buf), &len) == -1,
          "more with EMPTY refused");
    CHECK(kad_cw_get_ans_encode(1, 0, KAD_GET_UNAVAILABLE, 0, 8, KAD_REASON_INVALID, NULL, 0, false, NULL,
                                g_buf, sizeof(g_buf), &len) == -1, "reason other than busy / lookup cut refused");

    /* error frame */
    uint32_t t, c; const char *m; size_t ml;
    CHECK(kad_cw_error_encode(31, 21, "unavailable", g_buf, sizeof(g_buf), &len) == 0 &&
          kad_cw_error_decode(g_buf, len, &t, &c, &m, &ml) == KAD_OK && t == 31 && c == 21 &&
          ml == 11 && memcmp(m, "unavailable", 11) == 0, "error frame round trip");
    CHECK(kad_cw_error_encode(UINT32_MAX, 0, NULL, g_buf, sizeof(g_buf), &len) == 0 &&
          kad_cw_error_decode(g_buf, len, &t, &c, &m, &ml) == KAD_OK && t == UINT32_MAX && c == 0 && ml == 0,
          "error frame, no text, 32-bit limits");
    free(got);
    free(b);
    for (int i = 0; i < 5; i++) free(rs[i]);
}

/* ── baselines for W2 / W3 ───────────────────────────────────────────── */

static uint8_t g_recraw[1 << 16];     /* "recs" array of 2 records         */
static size_t  g_recraw_len;
static uint8_t g_recrec[1 << 15];     /* "rec" of the put request          */
static size_t  g_recrec_len;
static nodus_key_t g_last_writer;

#define B_COUNT 7
static base_t g_base[B_COUNT];

static void setup_baselines(void) {
    kad_record_t *a = mk_rec(0, KAD_KIND_OPEN, "page", 1, 0, "one");
    kad_record_t *b = mk_rec(1, KAD_KIND_OPEN, "page", 2, 0, "two");
    cbor_encoder_t e;
    cbor_encoder_init(&e, g_recraw, sizeof(g_recraw));
    cbor_encode_array(&e, 2);
    kad_record_encode(&e, a);
    kad_record_encode(&e, b);
    g_recraw_len = cbor_encoder_len(&e);
    g_last_writer = b->writer;
    cbor_encoder_init(&e, g_recrec, sizeof(g_recrec));
    kad_record_encode(&e, a);
    g_recrec_len = cbor_encoder_len(&e);
    free(a);
    free(b);
    for (int i = 0; i < 32; i++) g_tok[i] = (uint8_t)i;
    memset(g_key64, 0x42, sizeof(g_key64));

    static const fld_t env_q_put[5] = {
        FUM("t", 21, UINT32_MAX), FS("y", "q"), FS("q", "dput"),
        FB("tok", g_tok, 32, 32), FRAW("a", NULL, 0) };
    static const fld_t env_q_get[5] = {
        FUM("t", 21, UINT32_MAX), FS("y", "q"), FS("q", "dget"),
        FB("tok", g_tok, 32, 32), FRAW("a", NULL, 0) };
    static const fld_t env_r_put[4] = {
        FUM("t", 21, UINT32_MAX), FS("y", "r"), FS("q", "dput"), FRAW("r", NULL, 0) };
    static const fld_t env_r_get[4] = {
        FUM("t", 21, UINT32_MAX), FS("y", "r"), FS("q", "dget"), FRAW("r", NULL, 0) };
    static const fld_t env_e[3] = {
        FUM("t", 21, UINT32_MAX), FS("y", "e"), FRAW("r", NULL, 0) };

    /* 0 put request */
    g_base[0] = (base_t){ .name = "put request", .body_key = "a", .decode = dec_put_req };
    memcpy(g_base[0].env, env_q_put, sizeof(env_q_put)); g_base[0].nenv = 5;
    g_base[0].body[0] = (fld_t)FRAW("rec", g_recrec, g_recrec_len); g_base[0].nbody = 1;

    /* 1 get request: one element with all four fields */
    g_base[1] = (base_t){ .name = "get request", .body_key = "a", .decode = dec_get_req };
    memcpy(g_base[1].env, env_q_get, sizeof(env_q_get)); g_base[1].nenv = 5;
    g_base[1].body[0] = (fld_t)FRAW("gets", NULL, 0); g_base[1].nbody = 1;
    g_base[1].elem[0] = (fld_t)FUM("kd", 2, 2);
    g_base[1].elem[1] = (fld_t)FB("k", g_key64, 64, 64);
    g_base[1].elem[2] = (fld_t)FBO("w", g_key64, 64, 64);
    g_base[1].elem[3] = (fld_t)FBO("af", g_key64, 64, 64);
    g_base[1].nelem = 4;

    /* 2 put answer STALE: code, ack, n, seq */
    g_base[2] = (base_t){ .name = "put answer STALE", .body_key = "r", .decode = dec_put_ans };
    memcpy(g_base[2].env, env_r_put, sizeof(env_r_put)); g_base[2].nenv = 4;
    g_base[2].body[0] = (fld_t)FUM("code", 2, 4);
    g_base[2].body[1] = (fld_t)FUM("ack", 1, 8);
    g_base[2].body[2] = (fld_t)FUM("n", 5, 8);
    g_base[2].body[3] = (fld_t)FU("seq", 99);
    g_base[2].nbody = 4;

    /* 3 put answer NOT STORED: code, ack, n, rs */
    g_base[3] = (base_t){ .name = "put answer NOT STORED", .body_key = "r", .decode = dec_put_ans };
    memcpy(g_base[3].env, env_r_put, sizeof(env_r_put)); g_base[3].nenv = 4;
    g_base[3].body[0] = (fld_t)FUM("code", 3, 4);
    g_base[3].body[1] = (fld_t)FUM("ack", 0, 8);
    g_base[3].body[2] = (fld_t)FUM("n", 5, 8);
    g_base[3].body[3] = (fld_t)FUM("rs", 9, 10);
    g_base[3].nbody = 4;

    /* 4 get answer FOUND with more: i, code, recs, more, next, ok, n */
    g_base[4] = (base_t){ .name = "get answer FOUND", .body_key = "r", .decode = dec_get_ans };
    memcpy(g_base[4].env, env_r_get, sizeof(env_r_get)); g_base[4].nenv = 4;
    g_base[4].body[0] = (fld_t)FUM("i", 3, 7);
    g_base[4].body[1] = (fld_t)FUM("code", 1, 3);
    g_base[4].body[2] = (fld_t)FRAW("recs", g_recraw, g_recraw_len);
    g_base[4].body[3] = (fld_t)FBL("more", true);
    g_base[4].body[4] = (fld_t)FB("next", g_last_writer.bytes, 64, 64);
    g_base[4].body[5] = (fld_t)FUM("ok", 6, 8);
    g_base[4].body[6] = (fld_t)FUM("n", 8, 8);
    g_base[4].nbody = 7;

    /* 5 get answer UNAVAILABLE with the optional "rs" */
    g_base[5] = (base_t){ .name = "get answer UNAVAILABLE", .body_key = "r", .decode = dec_get_ans };
    memcpy(g_base[5].env, env_r_get, sizeof(env_r_get)); g_base[5].nenv = 4;
    g_base[5].body[0] = (fld_t)FUM("i", 0, 7);
    g_base[5].body[1] = (fld_t)FUM("code", 3, 3);
    g_base[5].body[2] = (fld_t)FBL("more", false);
    g_base[5].body[3] = (fld_t)FUM("ok", 2, 8);
    g_base[5].body[4] = (fld_t)FUM("n", 8, 8);
    g_base[5].body[5] = (fld_t)FUMO("rs", 10, 10);
    g_base[5].nbody = 6;

    /* 6 error frame */
    g_base[6] = (base_t){ .name = "error frame", .body_key = "r", .decode = dec_error };
    memcpy(g_base[6].env, env_e, sizeof(env_e)); g_base[6].nenv = 3;
    g_base[6].body[0] = (fld_t)FU("code", 21);
    g_base[6].body[1] = (fld_t)FS("msg", "unavailable");
    g_base[6].nbody = 2;
}

static void test_damage(void) {
    SECTION("W2 every single-field damage");
    static uint8_t frame[1 << 17];
    int mutated = 0, refused = 0, optional_ok = 0;
    for (int bi = 0; bi < B_COUNT; bi++) {
        const base_t *b = &g_base[bi];
        size_t len = build_frame(b, LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK(len > 0 && b->decode(frame, len) == KAD_OK, "baseline decodes (control)");

        for (int level = LV_ENV; level <= LV_ELEM; level++) {
            const fld_t *list = level == LV_ENV ? b->env : level == LV_BODY ? b->body : b->elem;
            size_t nl = level == LV_ENV ? b->nenv : level == LV_BODY ? b->nbody : b->nelem;
            for (size_t idx = 0; idx < nl; idx++) {
                const fld_t *f = &list[idx];
                /* the body field of the envelope and "gets" are built, so
                 * only their presence and kind are damaged */
                for (int op = 0; op < OP_COUNT; op++) {
                    if (op == OP_EXTRA && idx > 0) continue;
                    if (!op_applies(f, op)) continue;
                    len = build_frame(b, level, idx, op, frame, sizeof(frame));
                    if (len == 0) { CHECK(false, "mutated frame builds"); continue; }
                    kad_verdict_t v = b->decode(frame, len);
                    mutated++;
                    if (op == OP_OMIT && f->optional) {
                        CHECK(v == KAD_OK, "an omitted optional field still decodes");
                        optional_ok++;
                    } else {
                        if (v == KAD_REFUSED) refused++;
                        else {
                            printf("  FAIL %s: level %d field %s op %d decoded (%d)\n",
                                   b->name, level, f->name, op, (int)v);
                            g_fail++;
                        }
                    }
                }
            }
        }
    }
    printf("     %d mutated frames, %d refused, %d optional omissions decoded\n",
           mutated, refused, optional_ok);
    CHECK(mutated > 300 && optional_ok >= 3, "W2 ran over many frames");
}

static void test_cuts(void) {
    SECTION("W3 every length");
    static uint8_t frame[1 << 17];
    for (int bi = 0; bi < B_COUNT; bi++) {
        const base_t *b = &g_base[bi];
        size_t len = build_frame(b, LV_ENV, 0, -1, frame, sizeof(frame));
        size_t bad = 0;
        for (size_t cut = 0; cut < len; cut++)
            if (b->decode(frame, cut) == KAD_OK) bad++;
        CHECK(bad == 0, "no prefix of a frame decodes");
        frame[len] = 0;
        CHECK(b->decode(frame, len + 1) == KAD_REFUSED, "a byte after the frame refused");
        frame[len] = 0xF6;
        CHECK(b->decode(frame, len + 1) == KAD_REFUSED, "a null after the frame refused");
        kad_cw_peek_t pk;
        size_t pbad = 0;
        for (size_t cut = 0; cut < len; cut++)
            if (kad_cw_peek(frame, cut, &pk) == KAD_OK) pbad++;
        CHECK(pbad == 0, "no prefix of a frame peeks");
    }
    CHECK(dec_put_req(NULL, 0) != KAD_OK && dec_get_ans((const uint8_t *)"", 0) == KAD_REFUSED,
          "NULL and empty input");
}

/* ── W4: the combinations ────────────────────────────────────────────── */

static size_t put_ans_frame(uint32_t txn, int code, int ack, int n, int rs,
                            bool has_seq, uint8_t *out, size_t cap) {
    fld_t body[5];
    size_t nb = 0;
    body[nb++] = (fld_t)FU("code", (uint64_t)code);
    body[nb++] = (fld_t)FU("ack", (uint64_t)ack);
    body[nb++] = (fld_t)FU("n", (uint64_t)n);
    if (rs >= 0) body[nb++] = (fld_t)FU("rs", (uint64_t)rs);
    if (has_seq) body[nb++] = (fld_t)FU("seq", 5);
    static uint8_t tb[256];
    cbor_encoder_t e;
    cbor_encoder_init(&e, tb, sizeof(tb));
    enc_map_flds(&e, body, nb);
    fld_t env[4] = { FU("t", txn), FS("y", "r"), FS("q", "dput"), FRAW("r", tb, cbor_encoder_len(&e)) };
    cbor_encoder_init(&e, out, cap);
    enc_map_flds(&e, env, 4);
    return cbor_encoder_len(&e);
}

static void test_put_answer_oracle(void) {
    SECTION("W4 put answer: every combination against the oracle");
    int valid_n = 0, total = 0, wrong = 0;
    static const int rs_vals[5] = { -1, 0, 1, 10, 11 };
    for (int code = 0; code <= 5; code++)
    for (int ack = 0; ack <= 9; ack++)
    for (int n = 0; n <= 9; n++)
    for (int ri = 0; ri < 5; ri++)
    for (int sq = 0; sq < 2; sq++) {
        int rs = rs_vals[ri];
        bool want = code >= 1 && code <= 4 && ack <= 8 && n <= 8 && ack <= n &&
                    !(code == 1 && ack < 1) && !((code == 3 || code == 4) && ack != 0) &&
                    (((code == 3 || code == 4) && rs >= 1 && rs <= 10) ||
                     (code != 3 && code != 4 && rs < 0)) &&
                    ((code == 2) == (sq == 1));
        size_t len = put_ans_frame(9, code, ack, n, rs, sq == 1, g_buf, sizeof(g_buf));
        kad_cw_put_ans_t out;
        kad_verdict_t v = kad_cw_put_ans_decode(g_buf, len, &out);
        total++;
        if (want) valid_n++;
        if ((v == KAD_OK) != want) wrong++;
    }
    CHECK(wrong == 0, "put answer decode equals the oracle for every combination");
    CHECK(valid_n > 50 && total > 5000, "put answer oracle: valid and invalid both ran");
}

static size_t get_ans_frame(int i, int code, int ok, int n, int rs, bool more,
                            const nodus_key_t *next, bool recs, uint8_t *out, size_t cap) {
    fld_t body[8];
    size_t nb = 0;
    body[nb++] = (fld_t)FU("i", (uint64_t)i);
    body[nb++] = (fld_t)FU("code", (uint64_t)code);
    if (recs) body[nb++] = (fld_t)FRAW("recs", g_recraw, g_recraw_len);
    body[nb++] = (fld_t)FBL("more", more);
    if (next) body[nb++] = (fld_t)FB("next", next->bytes, 64, 64);
    body[nb++] = (fld_t)FU("ok", (uint64_t)ok);
    body[nb++] = (fld_t)FU("n", (uint64_t)n);
    if (rs >= 0) body[nb++] = (fld_t)FU("rs", (uint64_t)rs);
    static uint8_t tb[1 << 16];
    cbor_encoder_t e;
    cbor_encoder_init(&e, tb, sizeof(tb));
    enc_map_flds(&e, body, nb);
    fld_t env[4] = { FU("t", 3), FS("y", "r"), FS("q", "dget"), FRAW("r", tb, cbor_encoder_len(&e)) };
    cbor_encoder_init(&e, out, cap);
    enc_map_flds(&e, env, 4);
    return cbor_encoder_len(&e);
}

static void test_get_answer_oracle(void) {
    SECTION("W4 get answer: every combination against the oracle");
    static const int is_[3] = { 0, 7, 8 };
    static const int oks[5] = { 0, 1, 5, 8, 9 };
    static const int ns[4] = { 0, 5, 8, 9 };
    static const int rss[6] = { -1, 0, 1, 9, 10, 11 };
    nodus_key_t wrong_next;
    memset(wrong_next.bytes, 0x11, 64);
    int total = 0, valid_n = 0, wrong = 0;
    static kad_cw_get_ans_t out;
    for (int code = 0; code <= 4; code++)
    for (int ii = 0; ii < 3; ii++)
    for (int oi = 0; oi < 5; oi++)
    for (int ni = 0; ni < 4; ni++)
    for (int ri = 0; ri < 6; ri++)
    for (int more = 0; more < 2; more++)
    for (int recs = 0; recs < 2; recs++)
    for (int nx = 0; nx < 3; nx++) {     /* absent, right, wrong */
        int i = is_[ii], ok = oks[oi], n = ns[ni], rs = rss[ri];
        const nodus_key_t *next = nx == 0 ? NULL : nx == 1 ? &g_last_writer : &wrong_next;
        bool want = i <= 7 && code >= 1 && code <= 3 && ok <= 8 && n <= 8 && ok <= n &&
                    ((code == 1) == (recs == 1)) &&
                    (!more || code == 1) &&
                    ((nx != 0) == (more == 1)) && (nx != 2) &&
                    (rs < 0 || (code == 3 && (rs == 9 || rs == 10)));
        size_t len = get_ans_frame(i, code, ok, n, rs, more == 1, next, recs == 1,
                                   g_buf, sizeof(g_buf));
        kad_verdict_t v = kad_cw_get_ans_decode(g_buf, len, &out);
        total++;
        if (want) valid_n++;
        if ((v == KAD_OK) != want) {
            if (wrong < 5)
                printf("     mismatch: i=%d code=%d ok=%d n=%d rs=%d more=%d recs=%d nx=%d got %d want %d\n",
                       i, code, ok, n, rs, more, recs, nx, (int)v, want);
            wrong++;
        }
    }
    CHECK(wrong == 0, "get answer decode equals the oracle for every combination");
    CHECK(valid_n > 50 && total > 10000, "get answer oracle: valid and invalid both ran");
}

static void test_misc_wire(void) {
    SECTION("W4 other combinations, W5 peek");
    static uint8_t frame[1 << 17];
    size_t len;
    /* records out of writer order, a repeated writer, inside a frame */
    kad_record_t *r0 = mk_rec(0, KAD_KIND_OPEN, "page", 1, 0, "a");
    kad_record_t *r1 = mk_rec(1, KAD_KIND_OPEN, "page", 1, 0, "b");
    uint8_t raw[1 << 15];
    const kad_record_t *orders[3][2] = { { r1, r0 }, { r0, r0 }, { r0, r1 } };
    for (int k = 0; k < 3; k++) {
        cbor_encoder_t e;
        cbor_encoder_init(&e, raw, sizeof(raw));
        cbor_encode_array(&e, 2);
        kad_record_encode(&e, orders[k][0]);
        kad_record_encode(&e, orders[k][1]);
        size_t rl = cbor_encoder_len(&e);
        fld_t body[5] = { FU("i", 0), FU("code", 1), FRAW("recs", raw, rl), FBL("more", false),
                          FU("ok", 1) };
        fld_t body2[6];
        memcpy(body2, body, sizeof(body));
        body2[5] = (fld_t)FU("n", 1);
        uint8_t tb[1 << 15];
        cbor_encoder_init(&e, tb, sizeof(tb));
        enc_map_flds(&e, body2, 6);
        fld_t env[4] = { FU("t", 1), FS("y", "r"), FS("q", "dget"), FRAW("r", tb, cbor_encoder_len(&e)) };
        cbor_encoder_init(&e, frame, sizeof(frame));
        enc_map_flds(&e, env, 4);
        len = cbor_encoder_len(&e);
        kad_verdict_t want = k == 2 ? KAD_OK : KAD_REFUSED;
        CHECK(dec_get_ans(frame, len) == want, "records: writer order, strictly increasing");
    }
    free(r0);
    free(r1);

    /* get request: bad element kinds, counts, key lengths */
    base_t b = g_base[1];
    int kds[5] = { 0, 1, 2, 3, 255 };
    for (int i = 0; i < 5; i++) {
        b.elem[0] = (fld_t)FU("kd", (uint64_t)kds[i]);
        len = build_frame(&b, LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK((dec_get_req(frame, len) == KAD_OK) == (kds[i] == 1 || kds[i] == 2), "get request: kind 1 and 2 only");
    }
    /* 0 and 9 elements: hand-built array */
    for (int cnt = 0; cnt <= 9; cnt++) {
        uint8_t arr[4096];
        cbor_encoder_t e;
        cbor_encoder_init(&e, arr, sizeof(arr));
        cbor_encode_array(&e, (size_t)cnt);
        for (int i = 0; i < cnt; i++) enc_map_flds(&e, g_base[1].elem, 2);
        fld_t body[1] = { FRAW("gets", arr, cbor_encoder_len(&e)) };
        uint8_t tb[4200];
        cbor_encoder_init(&e, tb, sizeof(tb));
        enc_map_flds(&e, body, 1);
        fld_t env[5] = { FU("t", 1), FS("y", "q"), FS("q", "dget"), FB("tok", g_tok, 32, 32),
                         FRAW("a", tb, cbor_encoder_len(&e)) };
        cbor_encoder_init(&e, frame, sizeof(frame));
        enc_map_flds(&e, env, 5);
        len = cbor_encoder_len(&e);
        CHECK((dec_get_req(frame, len) == KAD_OK) == (cnt >= 1 && cnt <= 8), "get request: 1 to 8 gets");
    }
    /* envelope */
    {
        base_t e0 = g_base[3];
        len = build_frame(&e0, LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK(dec_put_ans(frame, len) == KAD_OK, "control");
        CHECK(dec_get_ans(frame, len) == KAD_REFUSED, "a dput answer is not a dget answer");
        CHECK(dec_put_req(frame, len) == KAD_REFUSED, "an answer is not a request");
        e0.env[0] = (fld_t)FU("t", (uint64_t)UINT32_MAX + 1);
        len = build_frame(&e0, LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK(dec_put_ans(frame, len) == KAD_REFUSED, "t above 32 bits refused");
        e0.env[0] = (fld_t)FU("t", UINT32_MAX);
        e0.env[1] = (fld_t)FS("y", "x");
        len = build_frame(&e0, LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK(dec_put_ans(frame, len) == KAD_REFUSED, "y other than q r e refused");
        e0.env[1] = (fld_t)FS("y", "r");
        e0.env[2] = (fld_t)FS("q", "dputx");
        len = build_frame(&e0, LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK(dec_put_ans(frame, len) == KAD_REFUSED, "another method refused");
        /* a request with an empty token decodes */
        base_t rq = g_base[0];
        rq.env[3] = (fld_t)FB("tok", g_pad, 0, 32);
        len = build_frame(&rq, LV_ENV, 0, -1, frame, sizeof(frame));
        static kad_cw_put_req_t po;
        CHECK(kad_cw_put_req_decode(frame, len, &po) == KAD_OK && !po.head.has_token,
              "an empty token decodes as no token");
        /* a map that is not a map */
        frame[0] = 0x80;
        CHECK(dec_put_req(frame, len) == KAD_REFUSED, "an array instead of a map refused");
    }
    /* peek */
    {
        len = build_frame(&g_base[4], LV_ENV, 0, -1, frame, sizeof(frame));
        kad_cw_peek_t pk;
        CHECK(kad_cw_peek(frame, len, &pk) == KAD_OK && pk.type == 'r' && pk.is_get && !pk.is_put &&
              pk.txn == 21 && pk.has_index && pk.index == 3, "peek of a dget answer: type, method, position");
        len = build_frame(&g_base[2], LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK(kad_cw_peek(frame, len, &pk) == KAD_OK && pk.type == 'r' && pk.is_put && !pk.is_get &&
              !pk.has_index, "peek of a dput answer");
        len = build_frame(&g_base[1], LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK(kad_cw_peek(frame, len, &pk) == KAD_OK && pk.type == 'q' && pk.is_get, "peek of a request");
        len = build_frame(&g_base[6], LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK(kad_cw_peek(frame, len, &pk) == KAD_OK && pk.type == 'e' && !pk.is_put && !pk.is_get,
              "peek of an error frame");
        base_t bad = g_base[4];
        bad.body[0] = (fld_t)FU("i", 9);
        len = build_frame(&bad, LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK(kad_cw_peek(frame, len, &pk) == KAD_OK && !pk.has_index, "peek: a position above 7 is no position");
        bad.body[0] = (fld_t)FS("i", "x");
        len = build_frame(&bad, LV_ENV, 0, -1, frame, sizeof(frame));
        CHECK(kad_cw_peek(frame, len, &pk) == KAD_OK && !pk.has_index, "peek: a text position is no position");
        CHECK(kad_cw_peek(NULL, 0, &pk) != KAD_OK && kad_cw_peek(frame, len, NULL) == KAD_FAULT,
              "peek: bad arguments");
    }
}

/* ═══ Part 2: the scripted peer ════════════════════════════════════════ */

typedef enum { S_PUT_ANS, S_GET_ANS, S_ERROR, S_CUSTOM, S_CLOSE } spec_kind_t;
typedef struct {
    spec_kind_t kind;
    bool        defer;            /* hold it until peer_release()            */
    uint32_t    txn_add;          /* added to the request's txn              */
    kad_cw_put_ans_t put;         /* S_PUT_ANS (txn filled in)               */
    uint8_t     idx, code, ok, n, rs;      /* S_GET_ANS                      */
    const kad_record_t *recs[8];
    size_t      nrecs;
    bool        more;
    uint32_t    err_code;         /* S_ERROR                                 */
    size_t    (*custom)(uint32_t txn, uint8_t *buf, size_t cap);
} spec_t;

typedef void (*peer_fn)(nodus_tcp_conn_t *conn, const uint8_t *raw, size_t len,
                        uint32_t txn, bool is_put);

#define SEEN_MAX 64
#define SPEC_MAX 24
#define DEFER_MAX 16
static struct {
    nodus_tcp_t   *tcp;
    atomic_bool    stop;
    atomic_bool    release;
    pthread_t      tid;
    pthread_mutex_t mu;
    nodus_identity_t node;
    nodus_inter_session_module_t *mod;
    spec_t         spec[SPEC_MAX];
    size_t         nspec;
    peer_fn        fn;
    struct { uint8_t *raw; size_t len; uint32_t txn; bool is_put; } seen[SEEN_MAX];
    int            nseen;
    uint8_t       *defer[DEFER_MAX];
    size_t         defer_len[DEFER_MAX];
    nodus_tcp_conn_t *defer_conn[DEFER_MAX];
    int            ndefer;
} g_peer;

static void peer_reset(void) {
    pthread_mutex_lock(&g_peer.mu);
    for (int i = 0; i < g_peer.nseen; i++) free(g_peer.seen[i].raw);
    g_peer.nseen = 0;
    for (int i = 0; i < g_peer.ndefer; i++) free(g_peer.defer[i]);
    g_peer.ndefer = 0;
    g_peer.nspec = 0;
    g_peer.fn = NULL;
    pthread_mutex_unlock(&g_peer.mu);
}

static void peer_set(const spec_t *s, size_t n) {
    pthread_mutex_lock(&g_peer.mu);
    memcpy(g_peer.spec, s, n * sizeof(*s));
    g_peer.nspec = n;
    pthread_mutex_unlock(&g_peer.mu);
}

static int peer_seen_count(void) {
    pthread_mutex_lock(&g_peer.mu);
    int n = g_peer.nseen;
    pthread_mutex_unlock(&g_peer.mu);
    return n;
}

static int peer_defer_count(void) {
    pthread_mutex_lock(&g_peer.mu);
    int n = g_peer.ndefer;
    pthread_mutex_unlock(&g_peer.mu);
    return n;
}

static void peer_release(void) { atomic_store(&g_peer.release, true); }

static void peer_emit(nodus_tcp_conn_t *conn, const uint8_t *buf, size_t len, bool defer) {
    if (len == 0) return;
    if (defer) {
        if (g_peer.ndefer < DEFER_MAX) {
            g_peer.defer[g_peer.ndefer] = need(malloc(len));
            memcpy(g_peer.defer[g_peer.ndefer], buf, len);
            g_peer.defer_len[g_peer.ndefer] = len;
            g_peer.defer_conn[g_peer.ndefer] = conn;
            g_peer.ndefer++;
        }
    } else {
        nodus_tcp_send(conn, buf, len);
    }
}

/** Runs every spec for one request, on the peer's thread. */
static void peer_run_specs(nodus_tcp_conn_t *conn, uint32_t txn) {
    uint8_t *buf = need(malloc(1 << 18));
    for (size_t i = 0; i < g_peer.nspec; i++) {
        const spec_t *s = &g_peer.spec[i];
        size_t len = 0;
        uint32_t t = txn + s->txn_add;
        switch (s->kind) {
        case S_PUT_ANS: {
            kad_cw_put_ans_t a = s->put;
            a.txn = t;
            if (kad_cw_put_ans_encode(&a, buf, 1 << 18, &len) != 0) len = 0;
            break;
        }
        case S_GET_ANS: {
            kad_record_t *flat = need(calloc(s->nrecs ? s->nrecs : 1, sizeof(*flat)));
            for (size_t k = 0; k < s->nrecs; k++) flat[k] = *s->recs[k];
            if (kad_cw_get_ans_encode(t, s->idx, s->code, s->ok, s->n, s->rs, flat, s->nrecs,
                                      s->more, s->more ? &flat[s->nrecs - 1].writer : NULL,
                                      buf, 1 << 18, &len) != 0)
                len = 0;
            free(flat);
            break;
        }
        case S_ERROR:
            if (kad_cw_error_encode(t, s->err_code, "scripted", buf, 1 << 18, &len) != 0) len = 0;
            break;
        case S_CUSTOM:
            len = s->custom(t, buf, 1 << 18);
            break;
        case S_CLOSE:
            nodus_tcp_disconnect(g_peer.tcp, conn);
            free(buf);
            return;
        }
        if (len == 0)
            printf("  [peer] a scripted frame did not encode (spec %zu)\n", i);
        peer_emit(conn, buf, len, s->defer);
    }
    free(buf);
}

static void peer_on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload, size_t len, void *ctx) {
    (void)ctx;
    kad_cw_peek_t pk;
    if (kad_cw_peek(payload, len, &pk) != KAD_OK || pk.type != 'q' || (!pk.is_put && !pk.is_get))
        return;
    pthread_mutex_lock(&g_peer.mu);
    if (g_peer.nseen < SEEN_MAX) {
        g_peer.seen[g_peer.nseen].raw = need(malloc(len));
        memcpy(g_peer.seen[g_peer.nseen].raw, payload, len);
        g_peer.seen[g_peer.nseen].len = len;
        g_peer.seen[g_peer.nseen].txn = pk.txn;
        g_peer.seen[g_peer.nseen].is_put = pk.is_put;
        g_peer.nseen++;
    }
    peer_fn fn = g_peer.fn;
    if (fn) {
        pthread_mutex_unlock(&g_peer.mu);
        fn(conn, payload, len, pk.txn, pk.is_put);
        return;
    }
    peer_run_specs(conn, pk.txn);
    pthread_mutex_unlock(&g_peer.mu);
}

static void *peer_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&g_peer.stop)) {
        nodus_tcp_poll(g_peer.tcp, 10);
        if (atomic_exchange(&g_peer.release, false)) {
            pthread_mutex_lock(&g_peer.mu);
            for (int i = 0; i < g_peer.ndefer; i++) {
                nodus_tcp_send(g_peer.defer_conn[i], g_peer.defer[i], g_peer.defer_len[i]);
                free(g_peer.defer[i]);
            }
            g_peer.ndefer = 0;
            pthread_mutex_unlock(&g_peer.mu);
        }
    }
    return NULL;
}

static void peer_start(void) {
    memset(&g_peer, 0, sizeof(g_peer));
    pthread_mutex_init(&g_peer.mu, NULL);
    g_peer.tcp = calloc(1, sizeof(nodus_tcp_t));
    if (!g_peer.tcp || nodus_tcp_init(g_peer.tcp, -1) != 0) { printf("FATAL: peer tcp\n"); exit(1); }
    g_peer.tcp->on_frame = peer_on_frame;
    if (nodus_identity_generate(&g_peer.node) != 0 ||
        !(g_peer.mod = nts_attach(g_peer.tcp, &g_peer.node)) ||
        nodus_tcp_listen(g_peer.tcp, "127.0.0.1", 0) != 0 ||
        pthread_create(&g_peer.tid, NULL, peer_thread, NULL) != 0) {
        printf("FATAL: peer start\n");
        exit(1);
    }
}

static void peer_stop(void) {
    atomic_store(&g_peer.stop, true);
    pthread_join(g_peer.tid, NULL);
    peer_reset();
    nodus_tcp_close(g_peer.tcp);
    nodus_inter_session_free(g_peer.mod);
    nodus_identity_clear(&g_peer.node);
    free(g_peer.tcp);
    pthread_mutex_destroy(&g_peer.mu);
}

static nodus_client_t *client_connect(void) {
    nodus_identity_t *id = calloc(1, sizeof(*id));
    nodus_client_t *c = calloc(1, sizeof(*c));
    nodus_client_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.servers[0].ip, sizeof(cfg.servers[0].ip), "127.0.0.1");
    cfg.servers[0].port = g_peer.tcp->port;
    cfg.server_count = 1;
    cfg.connect_timeout_ms = 3000;
    cfg.request_timeout_ms = 3000;
    nts_trust(&cfg, &g_peer.node);
    if (!id || !c || nodus_identity_generate(id) != 0 ||
        nodus_client_init(c, &cfg, id) != 0 || nodus_client_connect(c) != 0 ||
        !nodus_client_is_ready(c)) {
        printf("FATAL: client did not connect to the scripted peer\n");
        exit(1);
    }
    nodus_identity_clear(id);          /* the client keeps its own copy */
    free(id);
    return c;
}

static void client_free(nodus_client_t *c) {
    nodus_client_close(c);
    free(c);
}

static spec_t put_spec(int code, int ack, int n, int rs, bool has_seq, uint64_t seq) {
    spec_t s;
    memset(&s, 0, sizeof(s));
    s.kind = S_PUT_ANS;
    s.put.code = (uint8_t)code; s.put.ack = (uint8_t)ack; s.put.asked = (uint8_t)n;
    s.put.reason = (uint8_t)(rs < 0 ? 0 : rs);
    s.put.has_seq = has_seq; s.put.newer_seq = seq;
    return s;
}

static spec_t get_spec(int idx, int code, int ok, int n, int rs, const kad_record_t *const *recs,
                       size_t nrecs, bool more) {
    spec_t s;
    memset(&s, 0, sizeof(s));
    s.kind = S_GET_ANS;
    s.idx = (uint8_t)idx; s.code = (uint8_t)code; s.ok = (uint8_t)ok; s.n = (uint8_t)n;
    s.rs = (uint8_t)(rs < 0 ? 0 : rs);
    for (size_t i = 0; i < nrecs; i++) s.recs[i] = recs[i];
    s.nrecs = nrecs;
    s.more = more;
    return s;
}

static spec_t err_spec(uint32_t code) {
    spec_t s;
    memset(&s, 0, sizeof(s));
    s.kind = S_ERROR;
    s.err_code = code;
    return s;
}

static nodus_dget_req_t dreq(uint8_t kind, const nodus_key_t *key, const nodus_key_t *w,
                             const nodus_key_t *after) {
    nodus_dget_req_t r;
    memset(&r, 0, sizeof(r));
    r.kind = kind;
    r.key = *key;
    r.writer = w;
    r.after = after;
    return r;
}

static uint64_t mono(void) { return nodus_time_mono_ms(); }

/* ═══ L1, L2: dput ═════════════════════════════════════════════════════ */

/* Answers no encoder of kad_client_wire writes. */
static size_t frame_stored_by_nobody(uint32_t txn, uint8_t *buf, size_t cap) {
    fld_t body[3] = { FU("code", 1), FU("ack", 0), FU("n", 8) };
    uint8_t tb[64];
    cbor_encoder_t e;
    cbor_encoder_init(&e, tb, sizeof(tb));
    enc_map_flds(&e, body, 3);
    fld_t env[4] = { FU("t", txn), FS("y", "r"), FS("q", "dput"), FRAW("r", tb, cbor_encoder_len(&e)) };
    cbor_encoder_init(&e, buf, cap);
    enc_map_flds(&e, env, 4);
    return cbor_encoder_len(&e);
}

static size_t frame_body_no_map(uint32_t txn, uint8_t *buf, size_t cap) {
    fld_t env[4] = { FU("t", txn), FS("y", "r"), FS("q", "dput"), FU("r", 7) };
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, cap);
    enc_map_flds(&e, env, 4);
    return cbor_encoder_len(&e);
}

static size_t frame_empty_with_more(uint32_t txn, uint8_t *buf, size_t cap) {
    fld_t body[5] = { FU("i", 1), FU("code", 2), FBL("more", true), FU("ok", 5), FU("n", 8) };
    uint8_t tb[128];
    cbor_encoder_t e;
    cbor_encoder_init(&e, tb, sizeof(tb));
    enc_map_flds(&e, body, 5);                  /* EMPTY with more: forbidden */
    fld_t env[4] = { FU("t", txn), FS("y", "r"), FS("q", "dget"), FRAW("r", tb, cbor_encoder_len(&e)) };
    cbor_encoder_init(&e, buf, cap);
    enc_map_flds(&e, env, 4);
    return cbor_encoder_len(&e);
}

static void test_dput(nodus_client_t *c) {
    SECTION("L1 dput results and counts");
    kad_record_t *rec = mk_rec(0, KAD_KIND_OWNED, "profile", 100, 4000000000ull, "hello");
    struct { int code, ack, n, rs; bool seq; uint64_t sv; } tab[] = {
        { KAD_PUT_STORED, 1, 1, -1, false, 0 },
        { KAD_PUT_STORED, 3, 8, -1, false, 0 },
        { KAD_PUT_STORED, 8, 8, -1, false, 0 },
        { KAD_PUT_STALE, 0, 8, -1, true, 77 },
        { KAD_PUT_STALE, 2, 5, -1, true, 0 },
        { KAD_PUT_STALE, 1, 1, -1, true, UINT64_MAX },
        { KAD_PUT_NOT_STORED, 0, 8, KAD_REASON_BUSY, false, 0 },
        { KAD_PUT_NOT_STORED, 0, 0, KAD_REASON_LOOKUP_CUT, false, 0 },
        { KAD_PUT_NOT_STORED, 0, 4, KAD_REASON_OWNER_FULL, false, 0 },
        { KAD_PUT_REFUSED, 0, 0, KAD_REASON_INVALID, false, 0 },
        { KAD_PUT_REFUSED, 0, 0, KAD_REASON_LIFE_TOO_LONG, false, 0 },
    };
    for (size_t i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
        peer_reset();
        spec_t s = put_spec(tab[i].code, tab[i].ack, tab[i].n, tab[i].rs, tab[i].seq, tab[i].sv);
        peer_set(&s, 1);
        nodus_dput_result_t r;
        int rc = nodus_client_dput(c, rec, 5000, &r);
        CHECK(rc == 0 && (int)r.outcome == tab[i].code && r.stored_by == tab[i].ack &&
              r.asked == tab[i].n && r.reason == (tab[i].rs < 0 ? 0 : tab[i].rs) &&
              r.has_newer_seq == tab[i].seq && r.newer_seq == tab[i].sv && r.node_error == 0,
              "dput: the result, counts, reason and newer number");
        /* the peer received exactly this record, with a token of 32 bytes */
        kad_cw_put_req_t *rq = calloc(1, sizeof(*rq));
        pthread_mutex_lock(&g_peer.mu);
        bool one = g_peer.nseen == 1 && g_peer.seen[0].is_put;
        bool dec = one && kad_cw_put_req_decode(g_peer.seen[0].raw, g_peer.seen[0].len, rq) == KAD_OK;
        pthread_mutex_unlock(&g_peer.mu);
        CHECK(one && dec && rec_equal(&rq->rec, rec) && rq->head.has_token &&
              rq->head.txn != 0, "dput: the peer received the record and a token");
        free(rq);
    }

    SECTION("L2 dput: failures are never STORED");
    nodus_dput_result_t r;
    int rc;
    uint64_t t0;

    /* no answer: the caller's time-out, not the 25 s default */
    peer_reset();
    t0 = mono();
    rc = nodus_client_dput(c, rec, 600, &r);
    uint64_t dt = mono() - t0;
    CHECK(rc == NODUS_ERR_TIMEOUT && r.outcome == NODUS_DPUT_COULD_NOT && dt >= 500 && dt < 5000,
          "dput: no answer is a time-out after the caller's limit, COULD NOT");
    CHECK(peer_seen_count() == 1, "dput: the request had been sent");

    /* an answer with a forbidden combination: STORED with ack 0 */
    {
        peer_reset();
        spec_t s = { .kind = S_CUSTOM };
        s.custom = frame_stored_by_nobody;
        peer_set(&s, 1);
        rc = nodus_client_dput(c, rec, 3000, &r);
        CHECK(rc == NODUS_ERR_PROTOCOL_ERROR && r.outcome == NODUS_DPUT_COULD_NOT && r.stored_by == 0,
              "dput: STORED with no node is COULD NOT, a protocol error");
    }
    /* garbage with the right txn: a frame that is a map with other keys */
    {
        peer_reset();
        spec_t s = { .kind = S_CUSTOM };
        s.custom = frame_body_no_map;
        peer_set(&s, 1);
        rc = nodus_client_dput(c, rec, 3000, &r);
        CHECK(rc == NODUS_ERR_PROTOCOL_ERROR && r.outcome == NODUS_DPUT_COULD_NOT, "dput: an answer body that is no map");
    }
    /* error frames */
    peer_reset();
    {
        spec_t s = err_spec(NODUS_ERR_RATE_LIMITED);
        peer_set(&s, 1);
        rc = nodus_client_dput(c, rec, 3000, &r);
        CHECK(rc == NODUS_ERR_RATE_LIMITED && r.node_error == NODUS_ERR_RATE_LIMITED &&
              r.outcome == NODUS_DPUT_COULD_NOT, "dput: an error frame is COULD NOT with its code");
        s = err_spec(0);
        peer_set(&s, 1);
        rc = nodus_client_dput(c, rec, 3000, &r);
        CHECK(rc == NODUS_ERR_PROTOCOL_ERROR && r.outcome == NODUS_DPUT_COULD_NOT, "dput: error code 0 is a protocol error");
    }
    /* a record that is not authentic is not sent */
    {
        peer_reset();
        kad_record_t *bad = calloc(1, sizeof(*bad));
        *bad = *rec;
        bad->sig.bytes[10] ^= 1;
        rc = nodus_client_dput(c, bad, 3000, &r);
        CHECK(rc == -1 && r.outcome == NODUS_DPUT_COULD_NOT && peer_seen_count() == 0,
              "dput: a record with a damaged signature is not sent");
        bad->seq ^= 1;
        *bad = *rec;
        bad->seq ^= 1;
        rc = nodus_client_dput(c, bad, 3000, &r);
        CHECK(rc == -1 && peer_seen_count() == 0, "dput: a record changed after signing is not sent");
        free(bad);
        CHECK(nodus_client_dput(c, NULL, 0, &r) == -1 && nodus_client_dput(c, rec, 0, NULL) == -1 &&
              nodus_client_dput(NULL, rec, 0, &r) == -1 && peer_seen_count() == 0, "dput: NULL arguments");
    }
    /* wrong txn, other method, second answer, late answer */
    {
        peer_reset();
        spec_t s[3];
        s[0] = put_spec(KAD_PUT_STORED, 1, 1, -1, false, 0);
        s[0].txn_add = 1000;                         /* another txn: ignored */
        s[1] = get_spec(0, KAD_GET_EMPTY, 5, 8, -1, NULL, 0, false);   /* the other method */
        s[2] = put_spec(KAD_PUT_STALE, 0, 8, -1, true, 5);
        peer_set(s, 3);
        rc = nodus_client_dput(c, rec, 3000, &r);
        CHECK(rc == 0 && r.outcome == NODUS_DPUT_STALE && r.newer_seq == 5,
              "dput: another txn and the other method are ignored");

        peer_reset();
        s[0] = put_spec(KAD_PUT_STORED, 3, 8, -1, false, 0);
        s[1] = put_spec(KAD_PUT_NOT_STORED, 0, 8, KAD_REASON_BUSY, false, 0);
        peer_set(s, 2);
        rc = nodus_client_dput(c, rec, 3000, &r);
        CHECK(rc == 0 && r.outcome == NODUS_DPUT_STORED && r.stored_by == 3,
              "dput: a second answer does not replace the first");
        /* give the second frame time to arrive; the next call is unaffected */
        peer_reset();
        s[0] = put_spec(KAD_PUT_REFUSED, 0, 0, KAD_REASON_EXPIRED, false, 0);
        peer_set(s, 1);
        rc = nodus_client_dput(c, rec, 3000, &r);
        CHECK(rc == 0 && r.outcome == NODUS_DPUT_REFUSED && r.reason == KAD_REASON_EXPIRED,
              "dput: the next call has its own answer");

        peer_reset();
        s[0] = put_spec(KAD_PUT_STORED, 4, 8, -1, false, 0);
        s[0].defer = true;
        peer_set(s, 1);
        rc = nodus_client_dput(c, rec, 500, &r);
        CHECK(rc == NODUS_ERR_TIMEOUT && r.outcome == NODUS_DPUT_COULD_NOT, "dput: a held answer: time-out");
        CHECK(peer_defer_count() == 1, "the peer held its answer (the late-frame case really ran)");
        peer_release();
        for (int i = 0; i < 100 && peer_defer_count() > 0; i++) {
            struct timespec ts = { 0, 10 * 1000000L };
            nanosleep(&ts, NULL);
        }
        CHECK(peer_defer_count() == 0, "the late answer was sent");
        peer_reset();
        s[0] = put_spec(KAD_PUT_NOT_STORED, 0, 8, KAD_REASON_NODE_FULL, false, 0);
        peer_set(s, 1);
        rc = nodus_client_dput(c, rec, 3000, &r);
        CHECK(rc == 0 && r.outcome == NODUS_DPUT_NOT_STORED && r.reason == KAD_REASON_NODE_FULL,
              "dput: after a late answer the next call is unaffected");
    }
    free(rec);
}

/* ═══ L3 .. L5: dget ═══════════════════════════════════════════════════ */

static const kad_record_t *const NO_RECS[1] = { NULL };

static void test_dget_results(nodus_client_t *c) {
    SECTION("L3 dget results, counts, reason");
    kad_record_t *rec = mk_rec(0, KAD_KIND_OWNED, "profile", 5, 0, "the profile");
    nodus_key_t key;
    key_for(0, KAD_KIND_OWNED, "profile", &key);
    nodus_dget_req_t rq = dreq(KAD_KIND_OWNED, &key, NULL, NULL);
    nodus_dget_result_t res;
    int rc;

    peer_reset();
    spec_t s = get_spec(0, KAD_GET_FOUND, 6, 8, -1, (const kad_record_t *const[]){ rec }, 1, false);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &rq, 1, 0, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_FOUND && res.usable == 6 && res.asked == 8 &&
          res.count == 1 && res.expired == 0 && !res.more && res.recs && rec_equal(&res.recs[0], rec) &&
          res.node_error == 0, "dget FOUND: record, counts");
    /* the request the peer saw */
    {
        kad_cw_get_req_t *gr = calloc(1, sizeof(*gr));
        pthread_mutex_lock(&g_peer.mu);
        bool ok = g_peer.nseen == 1 && !g_peer.seen[0].is_put &&
                  kad_cw_get_req_decode(g_peer.seen[0].raw, g_peer.seen[0].len, gr) == KAD_OK;
        pthread_mutex_unlock(&g_peer.mu);
        CHECK(ok && gr->n == 1 && gr->gets[0].kind == KAD_KIND_OWNED &&
              nodus_key_cmp(&gr->gets[0].key, &key) == 0 && !gr->gets[0].has_writer &&
              !gr->gets[0].has_after, "dget: the peer saw the get as asked");
        free(gr);
    }
    nodus_dget_results_free(&res, 1);

    /* every combination of code and "ok" */
    int ran = 0;
    for (int code = KAD_GET_FOUND; code <= KAD_GET_UNAVAILABLE; code++)
        for (int ok = 0; ok <= 8; ok++) {
            peer_reset();
            spec_t sp = code == KAD_GET_FOUND
                ? get_spec(0, code, ok, 8, -1, (const kad_record_t *const[]){ rec }, 1, false)
                : get_spec(0, code, ok, 8, -1, NO_RECS, 0, false);
            peer_set(&sp, 1);
            rc = nodus_client_dget(c, &rq, 1, 0, 5000, &res);
            bool usable = code == KAD_GET_UNAVAILABLE ||
                          (code == KAD_GET_FOUND && ok >= 1) ||
                          (code == KAD_GET_EMPTY && ok >= 5);           /* L4 of the plan */
            CHECK(rc == 0, "dget: an answer arrived");
            CHECK((res.outcome == (nodus_dget_outcome_t)code) == usable &&
                  (usable || res.outcome == NODUS_DGET_COULD_NOT) &&
                  (!usable || (res.usable == ok && res.asked == 8)),
                  "dget: code and usable answers: EMPTY needs 5, FOUND needs 1");
            nodus_dget_results_free(&res, 1);
            ran++;
        }
    CHECK(ran == 27, "all count combinations ran");

    /* UNAVAILABLE with and without a reason */
    int rsn[3] = { -1, KAD_REASON_BUSY, KAD_REASON_LOOKUP_CUT };
    for (int i = 0; i < 3; i++) {
        peer_reset();
        spec_t sp = get_spec(0, KAD_GET_UNAVAILABLE, 0, 8, rsn[i], NO_RECS, 0, false);
        peer_set(&sp, 1);
        rc = nodus_client_dget(c, &rq, 1, 0, 5000, &res);
        CHECK(rc == 0 && res.outcome == NODUS_DGET_UNAVAILABLE && res.reason == (rsn[i] < 0 ? 0 : rsn[i]) &&
              res.count == 0, "dget UNAVAILABLE: the reason kept");
        nodus_dget_results_free(&res, 1);
    }
    free(rec);
}

static void *release_later(void *arg) {
    (void)arg;
    struct timespec ts = { 3, 0 };
    nanosleep(&ts, NULL);
    peer_release();
    return NULL;
}

static void test_dget_checks(nodus_client_t *c) {
    SECTION("L4 every record against its own request");
    nodus_dget_result_t res;
    int rc;
    nodus_key_t key;
    key_for(0, KAD_KIND_OWNED, "profile", &key);
    nodus_dget_req_t rq = dreq(KAD_KIND_OWNED, &key, NULL, NULL);
    kad_record_t *good = mk_rec(0, KAD_KIND_OWNED, "profile", 5, 0, "good");
    kad_record_t *other_label = mk_rec(0, KAD_KIND_OWNED, "contactlist", 5, 0, "x");
    kad_record_t *other_kind = mk_rec(0, KAD_KIND_OPEN, "profile", 5, 0, "x");
    kad_record_t *other_owner = mk_rec(1, KAD_KIND_OWNED, "profile", 5, 0, "x");
    kad_record_t *badsig = calloc(1, sizeof(*badsig));
    *badsig = *good;
    badsig->sig.bytes[100] ^= 0x40;

    const kad_record_t *cases[4] = { other_label, other_kind, other_owner, badsig };
    const char *names[4] = { "another label", "another kind", "another owner", "a damaged signature" };
    for (int i = 0; i < 4; i++) {
        peer_reset();
        spec_t s = get_spec(0, KAD_GET_FOUND, 6, 8, -1, (const kad_record_t *const[]){ cases[i] }, 1, false);
        peer_set(&s, 1);
        rc = nodus_client_dget(c, &rq, 1, 0, 5000, &res);
        CHECK(rc == 0 && res.outcome == NODUS_DGET_COULD_NOT && res.count == 0 && res.recs == NULL &&
              res.frame == NULL, names[i]);
        nodus_dget_results_free(&res, 1);
    }

    /* OPEN: only this writer, the cursor, and one bad record among good ones */
    nodus_key_t okey;
    uint8_t lab[KAD_LABEL_BYTES];
    label_of("page", lab);
    kad_key_derive(KAD_KIND_OPEN, NULL, lab, &okey);
    kad_record_t *w[NID];
    for (int i = 0; i < NID; i++) w[i] = mk_rec(i, KAD_KIND_OPEN, "page", 1, 0, "entry");

    nodus_dget_req_t onlyw = dreq(KAD_KIND_OPEN, &okey, &g_fp[1], NULL);
    peer_reset();
    spec_t s = get_spec(0, KAD_GET_FOUND, 6, 8, -1, (const kad_record_t *const[]){ w[2] }, 1, false);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &onlyw, 1, 0, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_COULD_NOT, "a record of another writer than 'only this writer'");
    nodus_dget_results_free(&res, 1);
    peer_reset();
    s = get_spec(0, KAD_GET_FOUND, 6, 8, -1, (const kad_record_t *const[]){ w[1] }, 1, false);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &onlyw, 1, 0, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_FOUND && res.count == 1 && rec_equal(&res.recs[0], w[1]),
          "the writer asked for is accepted");
    nodus_dget_results_free(&res, 1);
    peer_reset();
    s = get_spec(0, KAD_GET_FOUND, 6, 8, -1, (const kad_record_t *const[]){ w[1] }, 1, true);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &onlyw, 1, 0, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_COULD_NOT, "'more' with 'only this writer' is COULD NOT");
    nodus_dget_results_free(&res, 1);

    /* the cursor: a record at or before it, then one after it */
    nodus_dget_req_t paged = dreq(KAD_KIND_OPEN, &okey, NULL, &g_fp[2]);
    peer_reset();
    s = get_spec(0, KAD_GET_FOUND, 6, 8, -1, (const kad_record_t *const[]){ w[2] }, 1, false);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &paged, 1, 0, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_COULD_NOT, "a record at the cursor: the cursor does not advance");
    nodus_dget_results_free(&res, 1);
    peer_reset();
    s = get_spec(0, KAD_GET_FOUND, 6, 8, -1, (const kad_record_t *const[]){ w[1] }, 1, true);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &paged, 1, 0, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_COULD_NOT, "a record before the cursor");
    nodus_dget_results_free(&res, 1);
    peer_reset();
    s = get_spec(0, KAD_GET_FOUND, 6, 8, -1, (const kad_record_t *const[]){ w[3], w[4] }, 2, true);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &paged, 1, 0, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_FOUND && res.count == 2 && res.more &&
          nodus_key_cmp(&res.next, &g_fp[4]) == 0 && rec_equal(&res.recs[0], w[3]) &&
          rec_equal(&res.recs[1], w[4]), "records after the cursor: FOUND, more, the next cursor");
    nodus_dget_results_free(&res, 1);

    /* one bad record next to good ones: no partial answer */
    peer_reset();
    kad_record_t *bad4 = calloc(1, sizeof(*bad4));
    *bad4 = *w[4];
    bad4->body = (const uint8_t *)"entrz";            /* body changed after signing */
    s = get_spec(0, KAD_GET_FOUND, 6, 8, -1, (const kad_record_t *const[]){ w[3], bad4 }, 2, false);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &paged, 1, 0, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_COULD_NOT && res.count == 0, "a bad record among good ones: the whole answer is COULD NOT");
    nodus_dget_results_free(&res, 1);
    free(bad4);

    SECTION("L4 expired beside live, and the caller's clock");
    kad_record_t *e0 = mk_rec(0, KAD_KIND_OPEN, "page", 1, 0, "w0 live, no end");
    kad_record_t *e1 = mk_rec(1, KAD_KIND_OPEN, "page", 1, 1000, "w1 expired");
    kad_record_t *e2 = mk_rec(2, KAD_KIND_OPEN, "page", 1, 5000, "w2 live");
    kad_record_t *e3 = mk_rec(3, KAD_KIND_OPEN, "page", 1, 1999, "w3 expired");
    nodus_dget_req_t any = dreq(KAD_KIND_OPEN, &okey, NULL, NULL);
    peer_reset();
    s = get_spec(0, KAD_GET_FOUND, 7, 8, -1, (const kad_record_t *const[]){ e0, e1, e2, e3 }, 4, true);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &any, 1, 2000, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_FOUND && res.count == 2 && res.expired == 2 &&
          res.recs[0].body_len == strlen("w0 live, no end") &&
          memcmp(res.recs[0].body, "w0 live, no end", res.recs[0].body_len) == 0 &&
          memcmp(res.recs[1].body, "w2 live", res.recs[1].body_len) == 0 &&
          res.more && nodus_key_cmp(&res.next, &g_fp[3]) == 0,
          "two expired records are left out alone, the live ones stay");
    nodus_dget_results_free(&res, 1);
    /* the same page by a clock an hour earlier: nothing has expired */
    peer_reset();
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &any, 1, 500, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_FOUND && res.count == 4 && res.expired == 0,
          "the clock the caller passes decides");
    nodus_dget_results_free(&res, 1);
    /* the boundary: end equal to now has expired */
    peer_reset();
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &any, 1, 1000, 5000, &res);
    CHECK(rc == 0 && res.count == 3 && res.expired == 1, "end == now is expired, end > now is live");
    nodus_dget_results_free(&res, 1);
    /* all expired: FOUND, count 0, never EMPTY */
    peer_reset();
    s = get_spec(0, KAD_GET_FOUND, 7, 8, -1, (const kad_record_t *const[]){ e1, e3 }, 2, true);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &any, 1, 2000, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_FOUND && res.count == 0 && res.expired == 2 &&
          res.recs == NULL && res.more && nodus_key_cmp(&res.next, &g_fp[3]) == 0,
          "every record expired by this clock: FOUND with count 0 and the cursor, not EMPTY");
    nodus_dget_results_free(&res, 1);
    /* with the library's own clock (0 = nodus_time_now) */
    peer_reset();
    kad_record_t *old = mk_rec(0, KAD_KIND_OPEN, "page", 1, 1000, "old");
    kad_record_t *fut = mk_rec(1, KAD_KIND_OPEN, "page", 1, nodus_time_now() + 100000, "future");
    s = get_spec(0, KAD_GET_FOUND, 7, 8, -1, (const kad_record_t *const[]){ old, fut }, 2, false);
    peer_set(&s, 1);
    rc = nodus_client_dget(c, &any, 1, 0, 5000, &res);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_FOUND && res.count == 1 && res.expired == 1,
          "now 0: the library reads the wall clock");
    nodus_dget_results_free(&res, 1);
    /* a record that ends while the answer is on its way is not live when it
     * arrives: the answer is held back for three seconds */
    peer_reset();
    kad_record_t *brief = mk_rec(0, KAD_KIND_OPEN, "page", 1, nodus_time_now() + 2, "brief");
    s = get_spec(0, KAD_GET_FOUND, 7, 8, -1, (const kad_record_t *const[]){ brief, fut }, 2, false);
    s.defer = true;
    peer_set(&s, 1);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, release_later, NULL) == 0, "helper thread");
    rc = nodus_client_dget(c, &any, 1, 0, 9000, &res);
    pthread_join(th, NULL);
    CHECK(rc == 0 && res.outcome == NODUS_DGET_FOUND && res.count == 1 && res.expired == 1,
          "now 0: the clock is read when the answer is in, not when it was asked for");
    nodus_dget_results_free(&res, 1);
    free(old); free(fut); free(brief);
    free(e0); free(e1); free(e2); free(e3);
    for (int i = 0; i < NID; i++) free(w[i]);
    free(good); free(other_label); free(other_kind); free(other_owner); free(badsig);
}

/* ── L5: several frames, one txn ─────────────────────────────────────── */

static void test_positions(nodus_client_t *c) {
    SECTION("L5 positions: reverse, mixed, repeated, outside, missing, late");
    kad_record_t *recs[8];
    nodus_key_t keys[8];
    char label[16], body[16];
    nodus_dget_req_t rq[8];
    static char bodies[8][16];
    for (int i = 0; i < 8; i++) {
        snprintf(label, sizeof(label), "k%d", i);
        snprintf(bodies[i], sizeof(bodies[i]), "b%d", i);
        (void)body;
        recs[i] = mk_rec(0, KAD_KIND_OWNED, label, 1, 0, bodies[i]);
        key_for(0, KAD_KIND_OWNED, label, &keys[i]);
        rq[i] = dreq(KAD_KIND_OWNED, &keys[i], NULL, NULL);
    }
    nodus_dget_result_t res[8];
    static const int orders[3][8] = { { 7, 6, 5, 4, 3, 2, 1, 0 }, { 3, 0, 7, 2, 5, 1, 6, 4 }, { 0, 1, 2, 3, 4, 5, 6, 7 } };
    for (int o = 0; o < 3; o++)
        for (size_t n = 1; n <= 8; n++) {
            peer_reset();
            spec_t s[SPEC_MAX];
            size_t ns = 0;
            for (int k = 0; k < 8; k++) {
                int pos = orders[o][k];
                if ((size_t)pos >= n) continue;
                s[ns++] = get_spec(pos, KAD_GET_FOUND, 5 + pos % 4, 8, -1,
                                   (const kad_record_t *const[]){ recs[pos] }, 1, false);
            }
            peer_set(s, ns);
            int rc = nodus_client_dget(c, rq, n, 0, 8000, res);
            bool ok = rc == 0;
            for (size_t i = 0; ok && i < n; i++)
                ok = res[i].outcome == NODUS_DGET_FOUND && res[i].count == 1 &&
                     res[i].usable == 5 + i % 4 &&
                     memcmp(res[i].recs[0].body, bodies[i], strlen(bodies[i])) == 0 &&
                     res[i].recs[0].body_len == strlen(bodies[i]);
            CHECK(ok, "each answer reaches its own get, whatever the order");
            nodus_dget_results_free(res, n);
        }

    /* a repeated position keeps the first */
    {
        peer_reset();
        spec_t s[5];
        s[0] = get_spec(1, KAD_GET_FOUND, 6, 8, -1, (const kad_record_t *const[]){ recs[1] }, 1, false);
        s[1] = get_spec(1, KAD_GET_EMPTY, 8, 8, -1, NO_RECS, 0, false);
        s[2] = get_spec(0, KAD_GET_EMPTY, 5, 8, -1, NO_RECS, 0, false);
        s[3] = get_spec(2, KAD_GET_UNAVAILABLE, 0, 8, KAD_REASON_BUSY, NO_RECS, 0, false);
        peer_set(s, 4);
        int rc = nodus_client_dget(c, rq, 3, 0, 8000, res);
        CHECK(rc == 0 && res[0].outcome == NODUS_DGET_EMPTY && res[1].outcome == NODUS_DGET_FOUND &&
              res[1].count == 1 && res[2].outcome == NODUS_DGET_UNAVAILABLE && res[2].reason == KAD_REASON_BUSY,
              "a repeated position: the first frame stays");
        nodus_dget_results_free(res, 3);
    }
    /* positions the call did not ask for are dropped; the call completes */
    {
        peer_reset();
        spec_t s[4];
        s[0] = get_spec(7, KAD_GET_EMPTY, 8, 8, -1, NO_RECS, 0, false);
        s[1] = get_spec(2, KAD_GET_EMPTY, 8, 8, -1, NO_RECS, 0, false);   /* n is 2 */
        s[2] = get_spec(0, KAD_GET_EMPTY, 5, 8, -1, NO_RECS, 0, false);
        s[3] = get_spec(1, KAD_GET_EMPTY, 6, 8, -1, NO_RECS, 0, false);
        peer_set(s, 4);
        uint64_t t0 = mono();
        int rc = nodus_client_dget(c, rq, 2, 0, 8000, res);
        CHECK(rc == 0 && res[0].usable == 5 && res[1].usable == 6 && mono() - t0 < 4000,
              "positions outside the call are dropped");
        nodus_dget_results_free(res, 2);
    }
    /* a frame of the other method and of another txn are ignored */
    {
        peer_reset();
        spec_t s[4];
        s[0] = put_spec(KAD_PUT_STORED, 1, 1, -1, false, 0);
        s[1] = get_spec(0, KAD_GET_EMPTY, 8, 8, -1, NO_RECS, 0, false);
        s[1].txn_add = 77;
        s[2] = get_spec(0, KAD_GET_EMPTY, 5, 8, -1, NO_RECS, 0, false);
        peer_set(s, 3);
        int rc = nodus_client_dget(c, rq, 1, 0, 8000, res);
        CHECK(rc == 0 && res[0].outcome == NODUS_DGET_EMPTY && res[0].usable == 5,
              "the other method and another txn are ignored");
        nodus_dget_results_free(res, 1);
    }
    /* a missing position: COULD NOT there only, time-out after the caller's limit */
    {
        peer_reset();
        spec_t s[3];
        s[0] = get_spec(0, KAD_GET_FOUND, 5, 8, -1, (const kad_record_t *const[]){ recs[0] }, 1, false);
        s[1] = get_spec(1, KAD_GET_FOUND, 5, 8, -1, (const kad_record_t *const[]){ recs[1] }, 1, false);
        s[2] = get_spec(3, KAD_GET_FOUND, 5, 8, -1, (const kad_record_t *const[]){ recs[3] }, 1, false);
        peer_set(s, 3);
        uint64_t t0 = mono();
        int rc = nodus_client_dget(c, rq, 4, 0, 700, res);
        uint64_t dt = mono() - t0;
        CHECK(rc == NODUS_ERR_TIMEOUT && dt >= 600 && dt < 5000 &&
              res[0].outcome == NODUS_DGET_FOUND && res[1].outcome == NODUS_DGET_FOUND &&
              res[2].outcome == NODUS_DGET_COULD_NOT && res[2].count == 0 && res[2].node_error == 0 &&
              res[3].outcome == NODUS_DGET_FOUND, "a missing position: COULD NOT for it only, NODUS_ERR_TIMEOUT");
        nodus_dget_results_free(res, 4);
    }
    /* a late frame after the call returned: dropped, the next call unaffected */
    {
        peer_reset();
        spec_t s[2];
        s[0] = get_spec(0, KAD_GET_FOUND, 5, 8, -1, (const kad_record_t *const[]){ recs[0] }, 1, false);
        s[1] = get_spec(1, KAD_GET_FOUND, 5, 8, -1, (const kad_record_t *const[]){ recs[1] }, 1, false);
        s[1].defer = true;
        peer_set(s, 2);
        int rc = nodus_client_dget(c, rq, 2, 0, 600, res);
        CHECK(rc == NODUS_ERR_TIMEOUT && res[0].outcome == NODUS_DGET_FOUND &&
              res[1].outcome == NODUS_DGET_COULD_NOT, "late frame: the call returned with position 1 COULD NOT");
        nodus_dget_results_free(res, 2);
        CHECK(peer_defer_count() == 1, "the peer held the late frame (the case really ran)");
        peer_release();
        for (int i = 0; i < 100 && peer_defer_count() > 0; i++) {
            struct timespec ts = { 0, 10 * 1000000L };
            nanosleep(&ts, NULL);
        }
        CHECK(peer_defer_count() == 0, "the late frame was sent");
        peer_reset();
        s[0] = get_spec(0, KAD_GET_EMPTY, 7, 8, -1, NO_RECS, 0, false);
        s[1] = get_spec(1, KAD_GET_EMPTY, 6, 8, -1, NO_RECS, 0, false);
        peer_set(s, 2);
        rc = nodus_client_dget(c, rq, 2, 0, 8000, res);
        CHECK(rc == 0 && res[0].usable == 7 && res[1].usable == 6, "the call after a late frame: its own answers");
        nodus_dget_results_free(res, 2);
    }
    /* an error frame ends the call */
    {
        peer_reset();
        spec_t s[2];
        s[0] = get_spec(0, KAD_GET_FOUND, 5, 8, -1, (const kad_record_t *const[]){ recs[0] }, 1, false);
        s[1] = err_spec(NODUS_ERR_UNAVAILABLE);
        peer_set(s, 2);
        int rc = nodus_client_dget(c, rq, 3, 0, 8000, res);
        CHECK(rc == NODUS_ERR_UNAVAILABLE && res[0].outcome == NODUS_DGET_FOUND &&
              res[1].outcome == NODUS_DGET_COULD_NOT && res[1].node_error == NODUS_ERR_UNAVAILABLE &&
              res[2].outcome == NODUS_DGET_COULD_NOT && res[2].node_error == NODUS_ERR_UNAVAILABLE,
              "an error frame ends the call; the positions without a frame are COULD NOT with its code");
        nodus_dget_results_free(res, 3);
    }
    /* an answer that does not decode: COULD NOT for that get, the others stand */
    {
        peer_reset();
        spec_t s[3];
        s[0] = get_spec(0, KAD_GET_EMPTY, 5, 8, -1, NO_RECS, 0, false);
        s[1] = (spec_t){ .kind = S_CUSTOM };
        s[1].custom = frame_empty_with_more;
        s[2] = get_spec(2, KAD_GET_EMPTY, 8, 8, -1, NO_RECS, 0, false);
        peer_set(s, 3);
        int rc = nodus_client_dget(c, rq, 3, 0, 8000, res);
        CHECK(rc == 0 && res[0].outcome == NODUS_DGET_EMPTY && res[1].outcome == NODUS_DGET_COULD_NOT &&
              res[2].outcome == NODUS_DGET_EMPTY, "an answer that does not decode is COULD NOT for its get only");
        nodus_dget_results_free(res, 3);
    }
    for (int i = 0; i < 8; i++) free(recs[i]);
}

static void test_args(nodus_client_t *c) {
    SECTION("L8 bad arguments");
    peer_reset();
    nodus_key_t key;
    memset(key.bytes, 3, 64);
    nodus_dget_req_t rq[9];
    for (int i = 0; i < 9; i++) rq[i] = dreq(KAD_KIND_OPEN, &key, NULL, NULL);
    nodus_dget_result_t res[9];
    CHECK(nodus_client_dget(c, rq, 0, 0, 100, res) == -1, "n 0");
    CHECK(nodus_client_dget(c, rq, 9, 0, 100, res) == -1, "n 9");
    res[0].outcome = NODUS_DGET_EMPTY;
    CHECK(nodus_client_dget(c, NULL, 1, 0, 100, res) == -1 && res[0].outcome == NODUS_DGET_COULD_NOT,
          "reqs NULL: refused, and the result does not keep an old EMPTY");
    CHECK(nodus_client_dget(c, rq, 1, 0, 100, NULL) == -1, "out NULL");
    CHECK(nodus_client_dget(NULL, rq, 1, 0, 100, res) == -1, "client NULL");
    rq[1].kind = 3;
    CHECK(nodus_client_dget(c, rq, 2, 0, 100, res) == -1, "kind 3");
    rq[1].kind = 0;
    CHECK(nodus_client_dget(c, rq, 2, 0, 100, res) == -1, "kind 0");
    nodus_dget_results_free(NULL, 0);
    nodus_dget_results_free(res, 0);
    struct timespec ts = { 0, 100 * 1000000L };
    nanosleep(&ts, NULL);
    CHECK(peer_seen_count() == 0, "nothing was sent");
}

/* ── L6: a lost session ──────────────────────────────────────────────── */

static void test_lost_session(void) {
    SECTION("L6 a lost session");
    kad_record_t *rec = mk_rec(0, KAD_KIND_OWNED, "profile", 1, 0, "x");
    nodus_key_t key;
    key_for(0, KAD_KIND_OWNED, "profile", &key);
    nodus_dget_req_t rq = dreq(KAD_KIND_OWNED, &key, NULL, NULL);

    nodus_client_t *c = client_connect();
    peer_reset();
    spec_t s = { .kind = S_CLOSE };
    peer_set(&s, 1);
    nodus_dget_result_t res;
    uint64_t t0 = mono();
    int rc = nodus_client_dget(c, &rq, 1, 0, 20000, &res);
    CHECK(rc == NODUS_ERR_TIMEOUT && res.outcome == NODUS_DGET_COULD_NOT && mono() - t0 < 10000,
          "dget: the session closed: COULD NOT at once, not after the whole time-out");
    nodus_dget_results_free(&res, 1);
    nodus_dput_result_t pr;
    rc = nodus_client_dput(c, rec, 3000, &pr);
    CHECK(rc == -1 && pr.outcome == NODUS_DPUT_COULD_NOT, "dput after the session is gone: nothing sent");
    client_free(c);

    c = client_connect();
    peer_reset();
    peer_set(&s, 1);
    t0 = mono();
    rc = nodus_client_dput(c, rec, 20000, &pr);
    CHECK(rc == NODUS_ERR_TIMEOUT && pr.outcome == NODUS_DPUT_COULD_NOT && mono() - t0 < 10000,
          "dput: the session closed: COULD NOT at once");
    client_free(c);
    free(rec);
}

/* ── L7: two threads, one client ─────────────────────────────────────── */

#define THREAD_ITERS 10
static void concurrent_peer(nodus_tcp_conn_t *conn, const uint8_t *raw, size_t len,
                            uint32_t txn, bool is_put) {
    uint8_t *buf = malloc(1 << 16);
    size_t out = 0;
    if (is_put) {
        kad_cw_put_req_t *rq = calloc(1, sizeof(*rq));
        if (kad_cw_put_req_decode(raw, len, rq) == KAD_OK) {
            kad_cw_put_ans_t a;
            memset(&a, 0, sizeof(a));
            a.txn = txn;
            a.code = KAD_PUT_STORED;
            a.ack = (uint8_t)(1 + rq->rec.seq % 8);
            a.asked = 8;
            if (kad_cw_put_ans_encode(&a, buf, 1 << 16, &out) == 0)
                nodus_tcp_send(conn, buf, out);
        }
        free(rq);
    } else {
        kad_cw_get_req_t *rq = calloc(1, sizeof(*rq));
        if (kad_cw_get_req_decode(raw, len, rq) == KAD_OK) {
            for (size_t i = rq->n; i-- > 0;) {
                uint8_t ok = (uint8_t)(5 + rq->gets[i].key.bytes[1] % 4);
                if (kad_cw_get_ans_encode(txn, (uint8_t)i, KAD_GET_EMPTY, ok, 8, 0, NULL, 0, false,
                                          NULL, buf, 1 << 16, &out) == 0)
                    nodus_tcp_send(conn, buf, out);
            }
        }
        free(rq);
    }
    free(buf);
}

typedef struct { nodus_client_t *c; kad_record_t *recs[THREAD_ITERS]; int bad; } thr_t;

static void *putter(void *arg) {
    thr_t *t = arg;
    for (int i = 0; i < THREAD_ITERS; i++) {
        nodus_dput_result_t r;
        int rc = nodus_client_dput(t->c, t->recs[i], 8000, &r);
        if (rc != 0 || r.outcome != NODUS_DPUT_STORED || r.stored_by != 1 + t->recs[i]->seq % 8)
            t->bad++;
    }
    return NULL;
}

static void *getter(void *arg) {
    thr_t *t = arg;
    for (int i = 0; i < THREAD_ITERS; i++) {
        nodus_dget_req_t rq[3];
        nodus_key_t keys[3];
        size_t n = 1 + (size_t)(i % 3);
        for (size_t k = 0; k < n; k++) {
            memset(keys[k].bytes, (int)(i * 3 + k), 64);
            keys[k].bytes[1] = (uint8_t)(i * 5 + k * 7);
            rq[k] = dreq(KAD_KIND_OPEN, &keys[k], NULL, NULL);
        }
        nodus_dget_result_t res[3];
        int rc = nodus_client_dget(t->c, rq, n, 0, 8000, res);
        if (rc != 0) t->bad++;
        for (size_t k = 0; rc == 0 && k < n; k++)
            if (res[k].outcome != NODUS_DGET_EMPTY || res[k].usable != 5 + keys[k].bytes[1] % 4)
                t->bad++;
        nodus_dget_results_free(res, n);
    }
    return NULL;
}

static void test_threads(nodus_client_t *c) {
    SECTION("L7 two threads, one client");
    peer_reset();
    pthread_mutex_lock(&g_peer.mu);
    g_peer.fn = concurrent_peer;
    pthread_mutex_unlock(&g_peer.mu);
    thr_t a, b;
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    a.c = b.c = c;
    for (int i = 0; i < THREAD_ITERS; i++)
        a.recs[i] = mk_rec(i % NID, KAD_KIND_OPEN, "thread", 100 + (uint64_t)i, 0, "t");
    pthread_t ta, tb;
    pthread_create(&ta, NULL, putter, &a);
    pthread_create(&tb, NULL, getter, &b);
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);
    CHECK(a.bad == 0, "the putting thread got every answer of its own");
    CHECK(b.bad == 0, "the getting thread got every answer of its own");
    for (int i = 0; i < THREAD_ITERS; i++) free(a.recs[i]);
    peer_reset();
}

/* ═══ main ═════════════════════════════════════════════════════════════ */

int main(void) {
    printf("=== DHT client wire and library (T8, client part) ===\n");
    make_identities();
    setup_baselines();

    test_roundtrip_requests();
    test_roundtrip_answers();
    test_damage();
    test_cuts();
    test_put_answer_oracle();
    test_get_answer_oracle();
    test_misc_wire();

    peer_start();
    nodus_client_t *c = client_connect();
    test_dput(c);
    test_dget_results(c);
    test_dget_checks(c);
    test_positions(c);
    test_args(c);
    test_threads(c);
    client_free(c);
    test_lost_session();
    peer_stop();

    printf("=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
