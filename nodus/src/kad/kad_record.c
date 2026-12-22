/**
 * Nodus — DHT record core
 *
 * Byte layouts, contracts and the governing record: kad_record.h.
 */

#include "kad/kad_record.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard */

_Static_assert(sizeof(KAD_SIGN_CTX) - 1 == KAD_SIGN_CTX_LEN,
               "KAD_SIGN_CTX_LEN does not match the context string");
_Static_assert(NODUS_PK_BYTES == QGP_DSA87_PUBLICKEYBYTES &&
               NODUS_SK_BYTES == QGP_DSA87_SECRETKEYBYTES &&
               NODUS_SIG_BYTES == QGP_DSA87_SIGNATURE_BYTES,
               "nodus and ML-DSA-87 key sizes differ");
_Static_assert(NODUS_KEY_BYTES == QGP_SHA3_512_DIGEST_LENGTH,
               "a key is one SHA3-512 output");

/* ── Internal helpers ────────────────────────────────────────────── */

static bool kind_known(uint64_t kind) {
    return kind == KAD_KIND_OWNED || kind == KAD_KIND_OPEN;
}

static uint8_t *put_bytes(uint8_t *p, const uint8_t *src, size_t len) {
    if (len > 0)
        memcpy(p, src, len);
    return p + len;
}

static uint8_t *put_be(uint8_t *p, uint64_t v, size_t len) {
    for (size_t i = 0; i < len; i++)
        p[i] = (uint8_t)(v >> (8 * (len - 1 - i)));
    return p + len;
}

/** M up to and including the body length. */
static void signed_head(const kad_record_t *rec,
                        uint8_t head[KAD_SIGNED_FIXED_BYTES]) {
    uint8_t *p = head;
    *p++ = rec->version;
    *p++ = rec->kind;
    p = put_bytes(p, rec->key.bytes, NODUS_KEY_BYTES);
    p = put_bytes(p, rec->label, KAD_LABEL_BYTES);
    p = put_bytes(p, rec->writer.bytes, NODUS_KEY_BYTES);
    p = put_be(p, rec->seq, 8);
    p = put_be(p, rec->end, 8);
    put_be(p, rec->body_len, 4);
}

static bool body_usable(const kad_record_t *rec) {
    return rec->body_len <= KAD_BODY_MAX && (rec->body || rec->body_len == 0);
}

/** M or R in a new buffer; the caller frees it. NULL on failure. */
static uint8_t *bytes_alloc(const kad_record_t *rec,
                            int (*fill)(const kad_record_t *, uint8_t *,
                                        size_t, size_t *),
                            size_t fixed, size_t *len_out) {
    if (!body_usable(rec))
        return NULL;
    size_t cap = fixed + rec->body_len;
    uint8_t *buf = malloc(cap);
    if (!buf)
        return NULL;
    if (fill(rec, buf, cap, len_out) != 0) {
        free(buf);
        return NULL;
    }
    return buf;
}

static void set_reason(uint8_t *reason, uint8_t value) {
    if (reason)
        *reason = value;
}

/* ── Key and bytes ───────────────────────────────────────────────── */

int kad_writer_fp(const nodus_pubkey_t *pk, nodus_key_t *fp_out) {
    if (!pk || !fp_out)
        return -1;
    return qgp_sha3_512(pk->bytes, NODUS_PK_BYTES, fp_out->bytes);
}

int kad_key_derive(uint8_t kind, const nodus_key_t *owner,
                   const uint8_t label[KAD_LABEL_BYTES], nodus_key_t *key_out) {
    uint8_t in[1 + NODUS_KEY_BYTES + KAD_LABEL_BYTES];
    uint8_t *p = in;

    if (!label || !key_out || !kind_known(kind))
        return -1;
    if (kind == KAD_KIND_OWNED && !owner)
        return -1;

    *p++ = kind;
    if (kind == KAD_KIND_OWNED)
        p = put_bytes(p, owner->bytes, NODUS_KEY_BYTES);
    p = put_bytes(p, label, KAD_LABEL_BYTES);
    return qgp_sha3_512(in, (size_t)(p - in), key_out->bytes);
}

int kad_record_signed_bytes(const kad_record_t *rec,
                            uint8_t *out, size_t cap, size_t *len_out) {
    if (!rec || !out || !len_out || !body_usable(rec))
        return -1;
    if (cap < KAD_SIGNED_FIXED_BYTES + rec->body_len)
        return -1;

    signed_head(rec, out);
    put_bytes(out + KAD_SIGNED_FIXED_BYTES, rec->body, rec->body_len);
    *len_out = KAD_SIGNED_FIXED_BYTES + rec->body_len;
    return 0;
}

int kad_record_bytes(const kad_record_t *rec,
                     uint8_t *out, size_t cap, size_t *len_out) {
    size_t m_len = 0;

    if (!rec || !out || !len_out || !body_usable(rec))
        return -1;
    if (cap < KAD_RECORD_FIXED_BYTES + rec->body_len)
        return -1;
    if (kad_record_signed_bytes(rec, out, cap, &m_len) != 0)
        return -1;

    uint8_t *p = out + m_len;
    p = put_bytes(p, rec->pk.bytes, NODUS_PK_BYTES);
    p = put_bytes(p, rec->sig.bytes, NODUS_SIG_BYTES);
    *len_out = (size_t)(p - out);
    return 0;
}

int kad_record_digest(const kad_record_t *rec, nodus_key_t *digest_out) {
    size_t len = 0;

    if (!rec || !digest_out)
        return -1;
    uint8_t *buf = bytes_alloc(rec, kad_record_bytes,
                               KAD_RECORD_FIXED_BYTES, &len);
    if (!buf)
        return -1;
    int rc = qgp_sha3_512(buf, len, digest_out->bytes);
    free(buf);
    return rc;
}

int kad_record_sign(kad_record_t *rec, const nodus_seckey_t *sk) {
    size_t m_len = 0, sig_len = 0;

    if (!rec)
        return -1;
    memset(&rec->sig, 0, sizeof(rec->sig));
    if (!sk)
        return -1;

    rec->version = KAD_RECORD_VERSION;
    if (kad_writer_fp(&rec->pk, &rec->writer) != 0 ||
        kad_key_derive(rec->kind, &rec->writer, rec->label, &rec->key) != 0)
        return -1;

    uint8_t *m = bytes_alloc(rec, kad_record_signed_bytes,
                             KAD_SIGNED_FIXED_BYTES, &m_len);
    if (!m)
        return -1;
    int rc = qgp_dsa87_sign_ctx(rec->sig.bytes, &sig_len, m, m_len,
                                (const uint8_t *)KAD_SIGN_CTX,
                                KAD_SIGN_CTX_LEN, sk->bytes);
    free(m);
    if (rc != 0 || sig_len != NODUS_SIG_BYTES) {
        memset(&rec->sig, 0, sizeof(rec->sig));
        return -1;
    }
    return 0;
}

/* ── CBOR map ────────────────────────────────────────────────────── */

enum {
    FIELD_V, FIELD_KD, FIELD_LB, FIELD_PK,
    FIELD_SEQ, FIELD_END, FIELD_D, FIELD_SIG,
    FIELD_COUNT
};

static const char *const FIELD_NAME[FIELD_COUNT] = {
    "v", "kd", "lb", "pk", "seq", "end", "d", "sig"
};

int kad_record_encode(cbor_encoder_t *enc, const kad_record_t *rec) {
    if (!enc)
        return -1;
    if (!rec || rec->version != KAD_RECORD_VERSION || !kind_known(rec->kind) ||
        !body_usable(rec)) {
        enc->error = true;
        return -1;
    }

    cbor_encode_map(enc, FIELD_COUNT);
    cbor_encode_cstr(enc, FIELD_NAME[FIELD_V]);
    cbor_encode_uint(enc, rec->version);
    cbor_encode_cstr(enc, FIELD_NAME[FIELD_KD]);
    cbor_encode_uint(enc, rec->kind);
    cbor_encode_cstr(enc, FIELD_NAME[FIELD_LB]);
    cbor_encode_bstr(enc, rec->label, KAD_LABEL_BYTES);
    cbor_encode_cstr(enc, FIELD_NAME[FIELD_PK]);
    cbor_encode_bstr(enc, rec->pk.bytes, NODUS_PK_BYTES);
    cbor_encode_cstr(enc, FIELD_NAME[FIELD_SEQ]);
    cbor_encode_uint(enc, rec->seq);
    cbor_encode_cstr(enc, FIELD_NAME[FIELD_END]);
    cbor_encode_uint(enc, rec->end);
    cbor_encode_cstr(enc, FIELD_NAME[FIELD_D]);
    /* an empty body may be NULL, which memcpy must not be given */
    cbor_encode_bstr(enc, rec->body_len > 0 ? rec->body : rec->label,
                     rec->body_len);
    cbor_encode_cstr(enc, FIELD_NAME[FIELD_SIG]);
    cbor_encode_bstr(enc, rec->sig.bytes, NODUS_SIG_BYTES);
    return enc->error ? -1 : 0;
}

/** Index of a field name, or -1. */
static int field_index(const cbor_item_t *name) {
    if (name->type != CBOR_ITEM_TSTR)
        return -1;
    for (int f = 0; f < FIELD_COUNT; f++) {
        if (name->tstr.len == strlen(FIELD_NAME[f]) &&
            memcmp(name->tstr.ptr, FIELD_NAME[f], name->tstr.len) == 0)
            return f;
    }
    return -1;
}

static bool take_fixed(const cbor_item_t *val, uint8_t *out, size_t len) {
    if (val->type != CBOR_ITEM_BSTR || val->bstr.len != len)
        return false;
    memcpy(out, val->bstr.ptr, len);
    return true;
}

/** Store one value; false when its type, length or number is not allowed.
 *  Numbers are compared before they are narrowed. */
static bool take_field(kad_record_t *out, int field, const cbor_item_t *val) {
    switch (field) {
    case FIELD_V:
        if (val->type != CBOR_ITEM_UINT || val->uint_val != KAD_RECORD_VERSION)
            return false;
        out->version = (uint8_t)val->uint_val;
        return true;
    case FIELD_KD:
        if (val->type != CBOR_ITEM_UINT || !kind_known(val->uint_val))
            return false;
        out->kind = (uint8_t)val->uint_val;
        return true;
    case FIELD_LB:
        return take_fixed(val, out->label, KAD_LABEL_BYTES);
    case FIELD_PK:
        return take_fixed(val, out->pk.bytes, NODUS_PK_BYTES);
    case FIELD_SEQ:
        if (val->type != CBOR_ITEM_UINT)
            return false;
        out->seq = val->uint_val;
        return true;
    case FIELD_END:
        if (val->type != CBOR_ITEM_UINT)
            return false;
        out->end = val->uint_val;
        return true;
    case FIELD_D:
        if (val->type != CBOR_ITEM_BSTR || val->bstr.len > KAD_BODY_MAX)
            return false;
        out->body_len = val->bstr.len;
        out->body = val->bstr.len > 0 ? val->bstr.ptr : NULL;
        return true;
    case FIELD_SIG:
        return take_fixed(val, out->sig.bytes, NODUS_SIG_BYTES);
    default:
        return false;
    }
}

static bool decode_map(cbor_decoder_t *dec, kad_record_t *out) {
    unsigned seen = 0;

    cbor_item_t map = cbor_decode_next(dec);
    if (map.type != CBOR_ITEM_MAP || map.count != FIELD_COUNT)
        return false;

    for (size_t i = 0; i < FIELD_COUNT; i++) {
        cbor_item_t name = cbor_decode_next(dec);
        int field = field_index(&name);
        if (field < 0 || (seen & (1u << field)))
            return false;                        /* unknown or repeated     */
        seen |= 1u << field;

        cbor_item_t val = cbor_decode_next(dec);
        if (!take_field(out, field, &val))
            return false;
    }
    /* FIELD_COUNT different known fields: none is missing */
    return !dec->error;
}

kad_verdict_t kad_record_decode(cbor_decoder_t *dec, kad_record_t *out) {
    kad_verdict_t rc = KAD_OK;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!dec || !out) {
        if (dec)
            dec->error = true;
        return KAD_FAULT;
    }

    if (!decode_map(dec, out))
        rc = KAD_REFUSED;
    else if (kad_writer_fp(&out->pk, &out->writer) != 0 ||
             kad_key_derive(out->kind, &out->writer, out->label,
                            &out->key) != 0)
        rc = KAD_FAULT;

    if (rc != KAD_OK) {
        memset(out, 0, sizeof(*out));
        dec->error = true;
    }
    return rc;
}

/* ── Validity ────────────────────────────────────────────────────── */

kad_verdict_t kad_record_authentic(const kad_record_t *rec, uint8_t *reason) {
    nodus_key_t writer, key;
    size_t m_len = 0;

    set_reason(reason, KAD_REASON_NONE);
    if (!rec)
        return KAD_FAULT;

    if (rec->version != KAD_RECORD_VERSION || !kind_known(rec->kind)) {
        set_reason(reason, KAD_REASON_INVALID);
        return KAD_REFUSED;
    }
    if (rec->body_len > KAD_BODY_MAX) {
        set_reason(reason, KAD_REASON_BODY_TOO_LARGE);
        return KAD_REFUSED;
    }
    if (!body_usable(rec))
        return KAD_FAULT;                        /* the caller's mistake    */

    if (kad_writer_fp(&rec->pk, &writer) != 0)
        return KAD_FAULT;
    if (nodus_key_cmp(&writer, &rec->writer) != 0) {
        set_reason(reason, KAD_REASON_INVALID);
        return KAD_REFUSED;
    }
    if (kad_key_derive(rec->kind, &writer, rec->label, &key) != 0)
        return KAD_FAULT;
    if (nodus_key_cmp(&key, &rec->key) != 0) {
        set_reason(reason, KAD_REASON_KEY_MISMATCH);
        return KAD_REFUSED;
    }

    uint8_t *m = bytes_alloc(rec, kad_record_signed_bytes,
                             KAD_SIGNED_FIXED_BYTES, &m_len);
    if (!m)
        return KAD_FAULT;
    /* This context or nothing: never retried with another or an empty one. */
    int rc = qgp_dsa87_verify_ctx(rec->sig.bytes, NODUS_SIG_BYTES, m, m_len,
                                  (const uint8_t *)KAD_SIGN_CTX,
                                  KAD_SIGN_CTX_LEN, rec->pk.bytes);
    free(m);
    if (rc != 0) {
        set_reason(reason, KAD_REASON_INVALID);
        return KAD_REFUSED;
    }
    return KAD_OK;
}

bool kad_end_is_live(uint64_t end, uint64_t now) {
    return end == 0 || end > now;
}

kad_verdict_t kad_life_check(uint8_t kind, uint64_t end, uint64_t now,
                             kad_name_t name, uint8_t *reason) {
    set_reason(reason, KAD_REASON_NONE);
    if (!kind_known(kind))
        return KAD_FAULT;
    if (name != KAD_NAME_NOT_ASKED && name != KAD_NAME_HAS &&
        name != KAD_NAME_NONE && name != KAD_NAME_UNREADABLE)
        return KAD_FAULT;

    if (!kad_end_is_live(end, now)) {
        set_reason(reason, KAD_REASON_EXPIRED);
        return KAD_REFUSED;
    }
    /* end > now here unless it is 0, so the difference cannot wrap */
    if (end != 0 && end - now <= KAD_LIFE_MAX_SEC)
        return KAD_OK;

    if (kind == KAD_KIND_OPEN) {
        set_reason(reason, KAD_REASON_LIFE_TOO_LONG);
        return KAD_REFUSED;
    }
    switch (name) {
    case KAD_NAME_HAS:
        return KAD_OK;
    case KAD_NAME_NONE:
        set_reason(reason, KAD_REASON_LIFE_TOO_LONG);
        return KAD_REFUSED;
    case KAD_NAME_UNREADABLE:
        set_reason(reason, KAD_REASON_CHAIN_UNREADABLE);
        return KAD_REFUSED;
    case KAD_NAME_NOT_ASKED:
    default:
        return KAD_ASK_NAME;
    }
}

kad_verdict_t kad_record_admit(const kad_record_t *rec, uint64_t now,
                               uint8_t *reason) {
    kad_verdict_t rc = kad_record_authentic(rec, reason);
    if (rc != KAD_OK)
        return rc;
    return kad_life_check(rec->kind, rec->end, now, KAD_NAME_NOT_ASKED, reason);
}

kad_read_t kad_record_check_read(const kad_record_t *rec,
                                 const kad_request_t *req, uint64_t now) {
    if (!rec || !req)
        return KAD_READ_FAULT;

    kad_verdict_t rc = kad_record_authentic(rec, NULL);
    if (rc == KAD_FAULT)
        return KAD_READ_FAULT;
    if (rc != KAD_OK)
        return KAD_READ_NOT_AUTHENTIC;

    if (rec->kind != req->kind || nodus_key_cmp(&rec->key, &req->key) != 0)
        return KAD_READ_NOT_ASKED_FOR;
    if (req->writer && nodus_key_cmp(&rec->writer, req->writer) != 0)
        return KAD_READ_NOT_ASKED_FOR;
    if (req->after && nodus_key_cmp(&rec->writer, req->after) <= 0)
        return KAD_READ_NOT_ASKED_FOR;

    if (!kad_end_is_live(rec->end, now))
        return KAD_READ_EXPIRED;
    return KAD_READ_OK;
}

/* ── Selection ───────────────────────────────────────────────────── */

int kad_version_cmp(uint64_t seq_a, uint64_t end_a,
                    uint64_t seq_b, uint64_t end_b) {
    if (seq_a != seq_b)
        return seq_a > seq_b ? 1 : -1;
    if (end_a == end_b)
        return 0;
    if (end_a == 0)
        return 1;                                /* no end is the latest    */
    if (end_b == 0)
        return -1;
    return end_a > end_b ? 1 : -1;
}

int kad_record_cmp(const kad_record_t *a, const kad_record_t *b) {
    uint8_t head_a[KAD_SIGNED_FIXED_BYTES], head_b[KAD_SIGNED_FIXED_BYTES];

    int c = kad_version_cmp(a->seq, a->end, b->seq, b->end);
    if (c != 0)
        return c;

    /* R compared piece by piece, without building it. Bodies of different
     * length already differ in the length field in front of them. */
    signed_head(a, head_a);
    signed_head(b, head_b);
    c = memcmp(head_a, head_b, sizeof(head_a));
    if (c != 0)
        return c;
    if (a->body_len != b->body_len)              /* only beyond 32 bits, so */
        return a->body_len > b->body_len ? 1 : -1;  /* never in a record    */
    if (a->body_len > 0) {
        c = memcmp(a->body, b->body, a->body_len);
        if (c != 0)
            return c;
    }
    c = memcmp(a->pk.bytes, b->pk.bytes, NODUS_PK_BYTES);
    if (c != 0)
        return c;
    return memcmp(a->sig.bytes, b->sig.bytes, NODUS_SIG_BYTES);
}

/* ── Distance ────────────────────────────────────────────────────── */

int kad_distance_cmp(const nodus_key_t *target,
                     const nodus_key_t *a, const nodus_key_t *b) {
    nodus_key_t da, db;
    nodus_key_xor(&da, target, a);
    nodus_key_xor(&db, target, b);
    return nodus_key_cmp(&da, &db);
}

int kad_shared_prefix_len(const nodus_key_t *a, const nodus_key_t *b) {
    nodus_key_t d;
    nodus_key_xor(&d, a, b);
    return nodus_key_clz(&d);
}
