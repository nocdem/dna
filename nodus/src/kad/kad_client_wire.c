/**
 * Nodus — DHT client wire (messages M5 `dput` and M6 `dget`)
 *
 * Fields, rules and the governing record: kad_client_wire.h.
 */

#include "kad/kad_client_wire.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard */

/* ── Field names ─────────────────────────────────────────────────── */

enum { E_T, E_Y, E_Q, E_TOK, E_A, E_R, E_COUNT };
static const char *const ENV_NAME[E_COUNT] = { "t", "y", "q", "tok", "a", "r" };

enum { P_CODE, P_ACK, P_N, P_RS, P_SEQ, P_COUNT };
static const char *const PUT_ANS_NAME[P_COUNT] = { "code", "ack", "n", "rs", "seq" };

enum { G_I, G_CODE, G_RECS, G_MORE, G_NEXT, G_OK, G_N, G_RS, G_COUNT };
static const char *const GET_ANS_NAME[G_COUNT] =
    { "i", "code", "recs", "more", "next", "ok", "n", "rs" };

enum { Q_KD, Q_K, Q_W, Q_AF, Q_COUNT };
static const char *const GET_ELEM_NAME[Q_COUNT] = { "kd", "k", "w", "af" };

enum { X_CODE, X_MSG, X_COUNT };
static const char *const ERR_NAME[X_COUNT] = { "code", "msg" };

/* ── Decoding helpers ────────────────────────────────────────────── */

/** Index of a text-string key in `names`, or -1. */
static int name_index(const cbor_item_t *it, const char *const *names, int n) {
    if (it->type != CBOR_ITEM_TSTR)
        return -1;
    for (int i = 0; i < n; i++) {
        if (it->tstr.len == strlen(names[i]) &&
            memcmp(it->tstr.ptr, names[i], it->tstr.len) == 0)
            return i;
    }
    return -1;
}

/** Next item is an unsigned number not above max. */
static bool read_uint(cbor_decoder_t *dec, uint64_t max, uint64_t *out) {
    cbor_item_t it = cbor_decode_next(dec);
    if (it.type != CBOR_ITEM_UINT || it.uint_val > max)
        return false;
    *out = it.uint_val;
    return true;
}

static bool read_key(cbor_decoder_t *dec, nodus_key_t *out) {
    cbor_item_t it = cbor_decode_next(dec);
    if (it.type != CBOR_ITEM_BSTR || it.bstr.len != NODUS_KEY_BYTES)
        return false;
    memcpy(out->bytes, it.bstr.ptr, NODUS_KEY_BYTES);
    return true;
}

/** Step over the next value. Unlike cbor_decode_skip, a container that ends
 *  before its last child is an error here, also when it is cut exactly between
 *  two children. */
static void skip_value(cbor_decoder_t *dec) {
    cbor_item_t it = cbor_decode_next(dec);
    size_t children = 0;

    if (it.type == CBOR_ITEM_END)
        dec->error = true;
    else if (it.type == CBOR_ITEM_MAP)
        children = it.count * 2;
    else if (it.type == CBOR_ITEM_ARRAY)
        children = it.count;
    if (dec->error || children == 0)
        return;
    if (dec->depth >= CBOR_MAX_DEPTH) {
        dec->error = true;
        return;
    }
    dec->depth++;
    while (children-- > 0 && !dec->error)
        skip_value(dec);
    dec->depth--;
}

static bool kind_known(uint64_t kind) {
    return kind == KAD_KIND_OWNED || kind == KAD_KIND_OPEN;
}

static bool reason_known(uint64_t r) {
    return r >= KAD_REASON_INVALID && r <= KAD_REASON_LOOKUP_CUT;
}

static void body_decoder(cbor_decoder_t *dec, const uint8_t *buf, size_t len,
                         size_t pos) {
    cbor_decoder_init(dec, buf, len);
    dec->pos = pos;
}

/* ── Envelope ────────────────────────────────────────────────────── */

typedef struct {
    uint32_t       txn;
    char           type;            /* 'q', 'r' or 'e'                       */
    const char    *q;               /* method; NULL for an error frame       */
    size_t         q_len;
    bool           has_tok;
    const uint8_t *tok;
    size_t         tok_len;         /* 0 or NODUS_SESSION_TOKEN_LEN          */
    size_t         body_pos;        /* where the value of "a" / "r" starts   */
} env_t;

/**
 * Read the envelope: its keys (exactly the set of its type, each once, in
 * any order), "t" (32 bits), "y", "q", "tok"; the value of "a" or "r" is
 * skipped and its position kept. Nothing may follow the map.
 */
static kad_verdict_t env_parse(const uint8_t *buf, size_t len, env_t *env) {
    if (!env)
        return KAD_FAULT;
    memset(env, 0, sizeof(*env));
    if (!buf)
        return KAD_FAULT;

    cbor_decoder_t dec;
    cbor_decoder_init(&dec, buf, len);
    cbor_item_t top = cbor_decode_next(&dec);
    if (top.type != CBOR_ITEM_MAP || top.count < 3 || top.count > 5)
        return KAD_REFUSED;

    unsigned seen = 0;
    for (size_t i = 0; i < top.count; i++) {
        cbor_item_t name = cbor_decode_next(&dec);
        int f = name_index(&name, ENV_NAME, E_COUNT);
        if (f < 0 || (seen & (1u << f)))
            return KAD_REFUSED;               /* unknown or repeated         */
        seen |= 1u << f;

        switch (f) {
        case E_T: {
            uint64_t t;
            if (!read_uint(&dec, UINT32_MAX, &t))
                return KAD_REFUSED;
            env->txn = (uint32_t)t;
            break;
        }
        case E_Y: {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type != CBOR_ITEM_TSTR || v.tstr.len != 1 ||
                (v.tstr.ptr[0] != 'q' && v.tstr.ptr[0] != 'r' &&
                 v.tstr.ptr[0] != 'e'))
                return KAD_REFUSED;
            env->type = v.tstr.ptr[0];
            break;
        }
        case E_Q: {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type != CBOR_ITEM_TSTR)
                return KAD_REFUSED;
            env->q = v.tstr.ptr;
            env->q_len = v.tstr.len;
            break;
        }
        case E_TOK: {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type != CBOR_ITEM_BSTR ||
                (v.bstr.len != 0 && v.bstr.len != NODUS_SESSION_TOKEN_LEN))
                return KAD_REFUSED;
            env->has_tok = true;
            env->tok = v.bstr.ptr;
            env->tok_len = v.bstr.len;
            break;
        }
        default:                                /* E_A, E_R                  */
            env->body_pos = dec.pos;
            skip_value(&dec);
            break;
        }
        if (dec.error)
            return KAD_REFUSED;
    }
    if (dec.error || dec.pos != len)
        return KAD_REFUSED;                     /* cut off, or bytes after   */

    unsigned want;
    switch (env->type) {
    case 'q': want = (1u << E_T) | (1u << E_Y) | (1u << E_Q) | (1u << E_TOK) |
                     (1u << E_A); break;
    case 'r': want = (1u << E_T) | (1u << E_Y) | (1u << E_Q) | (1u << E_R); break;
    case 'e': want = (1u << E_T) | (1u << E_Y) | (1u << E_R); break;
    default:  return KAD_REFUSED;
    }
    return seen == want ? KAD_OK : KAD_REFUSED;
}

static bool env_method_is(const env_t *env, const char *method) {
    return env->q && env->q_len == strlen(method) &&
           memcmp(env->q, method, env->q_len) == 0;
}

static void head_from_env(kad_cw_head_t *head, const env_t *env) {
    head->txn = env->txn;
    head->has_token = env->tok_len == NODUS_SESSION_TOKEN_LEN;
    if (head->has_token)
        memcpy(head->token, env->tok, NODUS_SESSION_TOKEN_LEN);
}

/* ── Encoding helpers ────────────────────────────────────────────── */

static void enc_env(cbor_encoder_t *enc, size_t count, uint32_t txn, char type,
                    const char *method) {
    cbor_encode_map(enc, count);
    cbor_encode_cstr(enc, "t");
    cbor_encode_uint(enc, txn);
    cbor_encode_cstr(enc, "y");
    cbor_encode_tstr(enc, &type, 1);
    if (method) {
        cbor_encode_cstr(enc, "q");
        cbor_encode_cstr(enc, method);
    }
}

static void enc_token(cbor_encoder_t *enc, const uint8_t *token) {
    cbor_encode_cstr(enc, "tok");
    if (token)
        cbor_encode_bstr(enc, token, NODUS_SESSION_TOKEN_LEN);
    else
        cbor_encode_bstr(enc, (const uint8_t *)"", 0);
}

static int finish(cbor_encoder_t *enc, size_t *len_out) {
    size_t len = cbor_encoder_len(enc);
    if (len == 0)
        return -1;
    *len_out = len;
    return 0;
}

static bool out_ok(uint8_t *buf, size_t cap, size_t *len_out) {
    if (!buf || !len_out)
        return false;
    *len_out = 0;
    return cap > 0;
}

/* ── M5 request ──────────────────────────────────────────────────── */

int kad_cw_put_req_encode(uint32_t txn, const uint8_t *token,
                          const kad_record_t *rec,
                          uint8_t *buf, size_t cap, size_t *len_out) {
    if (!rec || !out_ok(buf, cap, len_out))
        return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    enc_env(&enc, 5, txn, 'q', KAD_CW_METHOD_PUT);
    enc_token(&enc, token);
    cbor_encode_cstr(&enc, "a");
    cbor_encode_map(&enc, 1);
    cbor_encode_cstr(&enc, "rec");
    if (kad_record_encode(&enc, rec) != 0)
        return -1;
    return finish(&enc, len_out);
}

kad_verdict_t kad_cw_put_req_decode(const uint8_t *buf, size_t len,
                                    kad_cw_put_req_t *out) {
    if (!out)
        return KAD_FAULT;
    memset(out, 0, sizeof(*out));
    env_t env;
    kad_verdict_t v = env_parse(buf, len, &env);
    if (v != KAD_OK)
        return v;
    if (env.type != 'q' || !env_method_is(&env, KAD_CW_METHOD_PUT))
        return KAD_REFUSED;

    cbor_decoder_t dec;
    body_decoder(&dec, buf, len, env.body_pos);
    cbor_item_t map = cbor_decode_next(&dec);
    if (map.type != CBOR_ITEM_MAP || map.count != 1)
        return KAD_REFUSED;
    cbor_item_t name = cbor_decode_next(&dec);
    if (name.type != CBOR_ITEM_TSTR || name.tstr.len != 3 ||
        memcmp(name.tstr.ptr, "rec", 3) != 0)
        return KAD_REFUSED;
    v = kad_record_decode(&dec, &out->rec);
    if (v != KAD_OK) {
        memset(out, 0, sizeof(*out));
        return v;
    }
    head_from_env(&out->head, &env);
    return KAD_OK;
}

/* ── M6 request ──────────────────────────────────────────────────── */

int kad_cw_get_req_encode(uint32_t txn, const uint8_t *token,
                          const kad_cw_get_t *gets, size_t n,
                          uint8_t *buf, size_t cap, size_t *len_out) {
    if (!gets || n < 1 || n > KAD_CW_MAX_GETS || !out_ok(buf, cap, len_out))
        return -1;
    for (size_t i = 0; i < n; i++) {
        if (!kind_known(gets[i].kind))
            return -1;
    }
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    enc_env(&enc, 5, txn, 'q', KAD_CW_METHOD_GET);
    enc_token(&enc, token);
    cbor_encode_cstr(&enc, "a");
    cbor_encode_map(&enc, 1);
    cbor_encode_cstr(&enc, "gets");
    cbor_encode_array(&enc, n);
    for (size_t i = 0; i < n; i++) {
        const kad_cw_get_t *g = &gets[i];
        cbor_encode_map(&enc, 2 + (g->has_writer ? 1 : 0) +
                              (g->has_after ? 1 : 0));
        cbor_encode_cstr(&enc, "kd");
        cbor_encode_uint(&enc, g->kind);
        cbor_encode_cstr(&enc, "k");
        cbor_encode_bstr(&enc, g->key.bytes, NODUS_KEY_BYTES);
        if (g->has_writer) {
            cbor_encode_cstr(&enc, "w");
            cbor_encode_bstr(&enc, g->writer.bytes, NODUS_KEY_BYTES);
        }
        if (g->has_after) {
            cbor_encode_cstr(&enc, "af");
            cbor_encode_bstr(&enc, g->after.bytes, NODUS_KEY_BYTES);
        }
    }
    return finish(&enc, len_out);
}

kad_verdict_t kad_cw_get_req_decode(const uint8_t *buf, size_t len,
                                    kad_cw_get_req_t *out) {
    if (!out)
        return KAD_FAULT;
    memset(out, 0, sizeof(*out));
    env_t env;
    kad_verdict_t v = env_parse(buf, len, &env);
    if (v != KAD_OK)
        return v;
    if (env.type != 'q' || !env_method_is(&env, KAD_CW_METHOD_GET))
        return KAD_REFUSED;

    cbor_decoder_t dec;
    body_decoder(&dec, buf, len, env.body_pos);
    cbor_item_t map = cbor_decode_next(&dec);
    if (map.type != CBOR_ITEM_MAP || map.count != 1)
        return KAD_REFUSED;
    cbor_item_t name = cbor_decode_next(&dec);
    if (name.type != CBOR_ITEM_TSTR || name.tstr.len != 4 ||
        memcmp(name.tstr.ptr, "gets", 4) != 0)
        return KAD_REFUSED;
    cbor_item_t arr = cbor_decode_next(&dec);
    if (arr.type != CBOR_ITEM_ARRAY || arr.count < 1 ||
        arr.count > KAD_CW_MAX_GETS)
        return KAD_REFUSED;

    for (size_t i = 0; i < arr.count; i++) {
        kad_cw_get_t *g = &out->gets[i];
        cbor_item_t em = cbor_decode_next(&dec);
        if (em.type != CBOR_ITEM_MAP || em.count < 2 || em.count > Q_COUNT)
            goto refused;
        unsigned seen = 0;
        for (size_t j = 0; j < em.count; j++) {
            cbor_item_t fname = cbor_decode_next(&dec);
            int f = name_index(&fname, GET_ELEM_NAME, Q_COUNT);
            if (f < 0 || (seen & (1u << f)))
                goto refused;
            seen |= 1u << f;
            uint64_t kd;
            switch (f) {
            case Q_KD:
                if (!read_uint(&dec, 0xFF, &kd) || !kind_known(kd))
                    goto refused;
                g->kind = (uint8_t)kd;
                break;
            case Q_K:
                if (!read_key(&dec, &g->key))
                    goto refused;
                break;
            case Q_W:
                if (!read_key(&dec, &g->writer))
                    goto refused;
                g->has_writer = true;
                break;
            default:                            /* Q_AF                      */
                if (!read_key(&dec, &g->after))
                    goto refused;
                g->has_after = true;
                break;
            }
        }
        if (!(seen & (1u << Q_KD)) || !(seen & (1u << Q_K)))
            goto refused;
    }
    if (dec.error)
        goto refused;
    out->n = arr.count;
    head_from_env(&out->head, &env);
    return KAD_OK;

refused:
    memset(out, 0, sizeof(*out));
    return KAD_REFUSED;
}

/* ── M5 answer ───────────────────────────────────────────────────── */

/** The combinations of 7.5 M5 (see the header). */
static bool put_ans_valid(const kad_cw_put_ans_t *a) {
    if (a->code < KAD_PUT_STORED || a->code > KAD_PUT_REFUSED)
        return false;
    if (a->ack > KAD_CW_COUNT_MAX || a->asked > KAD_CW_COUNT_MAX ||
        a->ack > a->asked)
        return false;
    if (a->code == KAD_PUT_STORED && a->ack < 1)
        return false;
    if ((a->code == KAD_PUT_NOT_STORED || a->code == KAD_PUT_REFUSED) &&
        a->ack != 0)
        return false;
    if (a->code == KAD_PUT_NOT_STORED || a->code == KAD_PUT_REFUSED) {
        if (!reason_known(a->reason))
            return false;
    } else if (a->reason != 0) {
        return false;
    }
    if ((a->code == KAD_PUT_STALE) != a->has_seq)
        return false;
    return true;
}

int kad_cw_put_ans_encode(const kad_cw_put_ans_t *ans,
                          uint8_t *buf, size_t cap, size_t *len_out) {
    if (!ans || !out_ok(buf, cap, len_out) || !put_ans_valid(ans))
        return -1;
    bool has_rs = ans->code == KAD_PUT_NOT_STORED || ans->code == KAD_PUT_REFUSED;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    enc_env(&enc, 4, ans->txn, 'r', KAD_CW_METHOD_PUT);
    cbor_encode_cstr(&enc, "r");
    cbor_encode_map(&enc, 3 + (has_rs ? 1 : 0) + (ans->has_seq ? 1 : 0));
    cbor_encode_cstr(&enc, "code");
    cbor_encode_uint(&enc, ans->code);
    cbor_encode_cstr(&enc, "ack");
    cbor_encode_uint(&enc, ans->ack);
    cbor_encode_cstr(&enc, "n");
    cbor_encode_uint(&enc, ans->asked);
    if (has_rs) {
        cbor_encode_cstr(&enc, "rs");
        cbor_encode_uint(&enc, ans->reason);
    }
    if (ans->has_seq) {
        cbor_encode_cstr(&enc, "seq");
        cbor_encode_uint(&enc, ans->newer_seq);
    }
    return finish(&enc, len_out);
}

kad_verdict_t kad_cw_put_ans_decode(const uint8_t *buf, size_t len,
                                    kad_cw_put_ans_t *out) {
    if (!out)
        return KAD_FAULT;
    memset(out, 0, sizeof(*out));
    env_t env;
    kad_verdict_t v = env_parse(buf, len, &env);
    if (v != KAD_OK)
        return v;
    if (env.type != 'r' || !env_method_is(&env, KAD_CW_METHOD_PUT))
        return KAD_REFUSED;

    cbor_decoder_t dec;
    body_decoder(&dec, buf, len, env.body_pos);
    cbor_item_t map = cbor_decode_next(&dec);
    if (map.type != CBOR_ITEM_MAP || map.count < 3 || map.count > P_COUNT)
        goto refused;

    unsigned seen = 0;
    for (size_t i = 0; i < map.count; i++) {
        cbor_item_t name = cbor_decode_next(&dec);
        int f = name_index(&name, PUT_ANS_NAME, P_COUNT);
        if (f < 0 || (seen & (1u << f)))
            goto refused;
        seen |= 1u << f;
        uint64_t n;
        switch (f) {
        case P_CODE:
            if (!read_uint(&dec, 0xFF, &n)) goto refused;
            out->code = (uint8_t)n;
            break;
        case P_ACK:
            if (!read_uint(&dec, KAD_CW_COUNT_MAX, &n)) goto refused;
            out->ack = (uint8_t)n;
            break;
        case P_N:
            if (!read_uint(&dec, KAD_CW_COUNT_MAX, &n)) goto refused;
            out->asked = (uint8_t)n;
            break;
        case P_RS:
            if (!read_uint(&dec, 0xFF, &n)) goto refused;
            out->reason = (uint8_t)n;
            break;
        default:                                /* P_SEQ                     */
            if (!read_uint(&dec, UINT64_MAX, &out->newer_seq)) goto refused;
            out->has_seq = true;
            break;
        }
    }
    /* "code", "ack" and "n" are required; "rs" and "seq" by put_ans_valid */
    if (dec.error ||
        (seen & ((1u << P_CODE) | (1u << P_ACK) | (1u << P_N))) !=
            ((1u << P_CODE) | (1u << P_ACK) | (1u << P_N)) ||
        ((seen & (1u << P_RS)) != 0) !=
            (out->code == KAD_PUT_NOT_STORED || out->code == KAD_PUT_REFUSED) ||
        !put_ans_valid(out))
        goto refused;
    out->txn = env.txn;
    return KAD_OK;

refused:
    memset(out, 0, sizeof(*out));
    return KAD_REFUSED;
}

/* ── M6 answer ───────────────────────────────────────────────────── */

/** The combinations of 7.5 M6 that need no record (see the header). */
static bool get_ans_fields_valid(uint8_t index, uint8_t code, uint8_t ok,
                                 uint8_t asked, uint8_t reason,
                                 size_t rec_count, bool more) {
    if (index >= KAD_CW_MAX_GETS)
        return false;
    if (code < KAD_GET_FOUND || code > KAD_GET_UNAVAILABLE)
        return false;
    if (ok > KAD_CW_COUNT_MAX || asked > KAD_CW_COUNT_MAX || ok > asked)
        return false;
    if (code == KAD_GET_FOUND) {
        if (rec_count < 1 || rec_count > KAD_CW_RECS_MAX)
            return false;
    } else if (rec_count != 0 || more) {
        return false;
    }
    if (reason != 0 &&
        !(code == KAD_GET_UNAVAILABLE &&
          (reason == KAD_REASON_BUSY || reason == KAD_REASON_LOOKUP_CUT)))
        return false;
    return true;
}

int kad_cw_get_ans_encode(uint32_t txn, uint8_t index, uint8_t code,
                          uint8_t ok, uint8_t asked, uint8_t reason,
                          const kad_record_t *recs, size_t rec_count,
                          bool more, const nodus_key_t *next,
                          uint8_t *buf, size_t cap, size_t *len_out) {
    if (!out_ok(buf, cap, len_out) ||
        !get_ans_fields_valid(index, code, ok, asked, reason, rec_count, more) ||
        (rec_count > 0 && !recs) || (more != (next != NULL)))
        return -1;
    uint64_t bytes = 0;
    for (size_t i = 0; i < rec_count; i++) {
        if (i > 0 && nodus_key_cmp(&recs[i - 1].writer, &recs[i].writer) >= 0)
            return -1;                          /* not in writer order       */
        bytes += KAD_RECORD_FIXED_BYTES + (uint64_t)recs[i].body_len;
    }
    if (rec_count > 1 && bytes > KAD_CW_PAGE_BYTES)
        return -1;                              /* more than one page        */
    if (more && nodus_key_cmp(next, &recs[rec_count - 1].writer) != 0)
        return -1;                              /* not the last writer       */

    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    enc_env(&enc, 4, txn, 'r', KAD_CW_METHOD_GET);
    cbor_encode_cstr(&enc, "r");
    cbor_encode_map(&enc, 5 + (rec_count > 0 ? 1 : 0) + (more ? 1 : 0) +
                          (reason != 0 ? 1 : 0));
    cbor_encode_cstr(&enc, "i");
    cbor_encode_uint(&enc, index);
    cbor_encode_cstr(&enc, "code");
    cbor_encode_uint(&enc, code);
    cbor_encode_cstr(&enc, "ok");
    cbor_encode_uint(&enc, ok);
    cbor_encode_cstr(&enc, "n");
    cbor_encode_uint(&enc, asked);
    cbor_encode_cstr(&enc, "more");
    cbor_encode_bool(&enc, more);
    if (more) {
        cbor_encode_cstr(&enc, "next");
        cbor_encode_bstr(&enc, next->bytes, NODUS_KEY_BYTES);
    }
    if (rec_count > 0) {
        cbor_encode_cstr(&enc, "recs");
        cbor_encode_array(&enc, rec_count);
        for (size_t i = 0; i < rec_count; i++) {
            if (kad_record_encode(&enc, &recs[i]) != 0)
                return -1;
        }
    }
    if (reason != 0) {
        cbor_encode_cstr(&enc, "rs");
        cbor_encode_uint(&enc, reason);
    }
    return finish(&enc, len_out);
}

kad_verdict_t kad_cw_get_ans_decode(const uint8_t *buf, size_t len,
                                    kad_cw_get_ans_t *out) {
    if (!out)
        return KAD_FAULT;
    memset(out, 0, sizeof(*out));
    env_t env;
    kad_verdict_t v = env_parse(buf, len, &env);
    if (v != KAD_OK)
        return v;
    if (env.type != 'r' || !env_method_is(&env, KAD_CW_METHOD_GET))
        return KAD_REFUSED;

    kad_record_t *scratch = NULL;
    nodus_key_t last;
    memset(&last, 0, sizeof(last));
    kad_verdict_t result = KAD_REFUSED;

    cbor_decoder_t dec;
    body_decoder(&dec, buf, len, env.body_pos);
    cbor_item_t map = cbor_decode_next(&dec);
    if (map.type != CBOR_ITEM_MAP || map.count < 5 || map.count > G_COUNT)
        goto done;

    unsigned seen = 0;
    for (size_t i = 0; i < map.count; i++) {
        cbor_item_t name = cbor_decode_next(&dec);
        int f = name_index(&name, GET_ANS_NAME, G_COUNT);
        if (f < 0 || (seen & (1u << f)))
            goto done;
        seen |= 1u << f;
        uint64_t n;
        switch (f) {
        case G_I:
            if (!read_uint(&dec, 0xFF, &n)) goto done;
            out->index = (uint8_t)n;
            break;
        case G_CODE:
            if (!read_uint(&dec, 0xFF, &n)) goto done;
            out->code = (uint8_t)n;
            break;
        case G_OK:
            if (!read_uint(&dec, KAD_CW_COUNT_MAX, &n)) goto done;
            out->ok = (uint8_t)n;
            break;
        case G_N:
            if (!read_uint(&dec, KAD_CW_COUNT_MAX, &n)) goto done;
            out->asked = (uint8_t)n;
            break;
        case G_RS:
            if (!read_uint(&dec, 0xFF, &n)) goto done;
            out->reason = (uint8_t)n;
            break;
        case G_MORE: {
            cbor_item_t b = cbor_decode_next(&dec);
            if (b.type != CBOR_ITEM_BOOL) goto done;
            out->more = b.bool_val;
            break;
        }
        case G_NEXT:
            if (!read_key(&dec, &out->next)) goto done;
            break;
        default: {                              /* G_RECS                    */
            cbor_item_t arr = cbor_decode_next(&dec);
            if (arr.type != CBOR_ITEM_ARRAY || arr.count < 1 ||
                arr.count > KAD_CW_RECS_MAX)
                goto done;
            out->recs.buf = buf;
            out->recs.len = len;
            out->recs.pos = dec.pos;
            out->recs.left = arr.count;
            out->rec_count = arr.count;
            scratch = malloc(sizeof(*scratch));
            if (!scratch) {
                result = KAD_FAULT;
                goto done;
            }
            uint64_t bytes = 0;
            for (size_t r = 0; r < arr.count; r++) {
                kad_verdict_t rv = kad_record_decode(&dec, scratch);
                if (rv != KAD_OK) {
                    result = rv;
                    goto done;
                }
                /* writer order, strictly increasing (4.7) */
                if (r > 0 && nodus_key_cmp(&last, &scratch->writer) >= 0)
                    goto done;
                last = scratch->writer;
                bytes += KAD_RECORD_FIXED_BYTES + (uint64_t)scratch->body_len;
            }
            if (arr.count > 1 && bytes > KAD_CW_PAGE_BYTES)
                goto done;                      /* more than one page (L16)  */
            break;
        }
        }
        if (dec.error)
            goto done;
    }
    {
        const unsigned required = (1u << G_I) | (1u << G_CODE) | (1u << G_MORE) |
                                  (1u << G_OK) | (1u << G_N);
        if ((seen & required) != required)
            goto done;
        /* "recs" exactly with FOUND (checked with rec_count below), "next"
         * exactly with "more", the last writer returned */
        if (((seen & (1u << G_NEXT)) != 0) != out->more)
            goto done;
        if (out->more && nodus_key_cmp(&out->next, &last) != 0)
            goto done;
        if (((seen & (1u << G_RECS)) != 0) != (out->code == KAD_GET_FOUND))
            goto done;
        if (((seen & (1u << G_RS)) != 0) &&
            out->code != KAD_GET_UNAVAILABLE)
            goto done;
        if (!get_ans_fields_valid(out->index, out->code, out->ok, out->asked,
                                  out->reason, out->rec_count, out->more))
            goto done;
        if (((seen & (1u << G_RS)) != 0) && out->reason == 0)
            goto done;                          /* "rs" 0 is no reason       */
    }
    out->txn = env.txn;
    result = KAD_OK;

done:
    free(scratch);
    if (result != KAD_OK)
        memset(out, 0, sizeof(*out));
    return result;
}

int kad_cw_recs_next(kad_cw_recs_t *it, kad_record_t *out) {
    if (!it || !out)
        return -1;
    if (it->left == 0)
        return 0;
    cbor_decoder_t dec;
    body_decoder(&dec, it->buf, it->len, it->pos);
    if (kad_record_decode(&dec, out) != KAD_OK)
        return -1;
    it->pos = dec.pos;
    it->left--;
    return 1;
}

/* ── Error frame ─────────────────────────────────────────────────── */

int kad_cw_error_encode(uint32_t txn, uint32_t code, const char *msg,
                        uint8_t *buf, size_t cap, size_t *len_out) {
    if (!out_ok(buf, cap, len_out))
        return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    enc_env(&enc, 3, txn, 'e', NULL);
    cbor_encode_cstr(&enc, "r");
    cbor_encode_map(&enc, 2);
    cbor_encode_cstr(&enc, "code");
    cbor_encode_uint(&enc, code);
    cbor_encode_cstr(&enc, "msg");
    cbor_encode_cstr(&enc, msg ? msg : "");
    return finish(&enc, len_out);
}

kad_verdict_t kad_cw_error_decode(const uint8_t *buf, size_t len,
                                  uint32_t *txn_out, uint32_t *code_out,
                                  const char **msg_out, size_t *msg_len_out) {
    if (!txn_out || !code_out || !msg_out || !msg_len_out)
        return KAD_FAULT;
    *txn_out = 0;
    *code_out = 0;
    *msg_out = NULL;
    *msg_len_out = 0;
    env_t env;
    kad_verdict_t v = env_parse(buf, len, &env);
    if (v != KAD_OK)
        return v;
    if (env.type != 'e')
        return KAD_REFUSED;

    cbor_decoder_t dec;
    body_decoder(&dec, buf, len, env.body_pos);
    cbor_item_t map = cbor_decode_next(&dec);
    if (map.type != CBOR_ITEM_MAP || map.count != X_COUNT)
        return KAD_REFUSED;
    unsigned seen = 0;
    uint32_t code = 0;
    const char *msg = NULL;
    size_t msg_len = 0;
    for (size_t i = 0; i < map.count; i++) {
        cbor_item_t name = cbor_decode_next(&dec);
        int f = name_index(&name, ERR_NAME, X_COUNT);
        if (f < 0 || (seen & (1u << f)))
            return KAD_REFUSED;
        seen |= 1u << f;
        if (f == X_CODE) {
            uint64_t n;
            if (!read_uint(&dec, UINT32_MAX, &n))
                return KAD_REFUSED;
            code = (uint32_t)n;
        } else {
            cbor_item_t m = cbor_decode_next(&dec);
            if (m.type != CBOR_ITEM_TSTR)
                return KAD_REFUSED;
            msg = m.tstr.ptr;
            msg_len = m.tstr.len;
        }
    }
    if (dec.error)
        return KAD_REFUSED;
    *txn_out = env.txn;
    *code_out = code;
    *msg_out = msg;
    *msg_len_out = msg_len;
    return KAD_OK;
}

/* ── Peek ────────────────────────────────────────────────────────── */

kad_verdict_t kad_cw_peek(const uint8_t *buf, size_t len, kad_cw_peek_t *out) {
    if (!out)
        return KAD_FAULT;
    memset(out, 0, sizeof(*out));
    env_t env;
    kad_verdict_t v = env_parse(buf, len, &env);
    if (v != KAD_OK)
        return v;

    out->txn = env.txn;
    out->type = env.type;
    out->is_put = env_method_is(&env, KAD_CW_METHOD_PUT);
    out->is_get = env_method_is(&env, KAD_CW_METHOD_GET);
    if (env.type != 'r' || !out->is_get)
        return KAD_OK;

    /* the position "i" of an answer: the other values are skipped */
    cbor_decoder_t dec;
    body_decoder(&dec, buf, len, env.body_pos);
    cbor_item_t map = cbor_decode_next(&dec);
    if (map.type != CBOR_ITEM_MAP)
        return KAD_OK;
    for (size_t i = 0; i < map.count && !dec.error; i++) {
        cbor_item_t name = cbor_decode_next(&dec);
        if (name.type != CBOR_ITEM_TSTR)
            break;
        if (name.tstr.len == 1 && name.tstr.ptr[0] == 'i') {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_UINT && val.uint_val < KAD_CW_MAX_GETS) {
                out->has_index = true;
                out->index = (uint8_t)val.uint_val;
            }
            break;
        }
        skip_value(&dec);
    }
    return KAD_OK;
}
