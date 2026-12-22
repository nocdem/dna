/**
 * Nodus — DHT messages between nodes. Contracts: kad_wire.h.
 */

#include "kad/kad_wire.h"

#include "protocol/nodus_cbor.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard */

#define IP_TEXT_MAX 15                      /* "255.255.255.255"            */

static const char *const METHOD_NAME[KAD_METHODS] = {
    "kfn", "kst", "kgt", "kof"
};

/* 7.5, "Removed node methods". */
static const char *const OLD_METHODS[] = {
    "fn", "fn_r", "sv", "fv", "m_sv", "get_batch", "sub", "unsub", "ntf"
};

/* ── Reading: items ──────────────────────────────────────────────── */

static bool is_text(const cbor_item_t *it, const char *s) {
    return it->type == CBOR_ITEM_TSTR && it->tstr.len == strlen(s) &&
           memcmp(it->tstr.ptr, s, it->tstr.len) == 0;
}

static bool get_key(cbor_decoder_t *d, nodus_key_t *out) {
    cbor_item_t it = cbor_decode_next(d);
    if (it.type != CBOR_ITEM_BSTR || it.bstr.len != NODUS_KEY_BYTES)
        return false;
    memcpy(out->bytes, it.bstr.ptr, NODUS_KEY_BYTES);
    return true;
}

static bool get_number(cbor_decoder_t *d, uint64_t min, uint64_t max,
                       uint64_t *out) {
    cbor_item_t it = cbor_decode_next(d);
    if (it.type != CBOR_ITEM_UINT || d->error || it.uint_val < min ||
        it.uint_val > max)
        return false;
    *out = it.uint_val;
    return true;
}

static bool get_u8(cbor_decoder_t *d, uint64_t min, uint64_t max, uint8_t *out) {
    uint64_t v;
    if (!get_number(d, min, max, &v))
        return false;
    *out = (uint8_t)v;
    return true;
}

static bool get_port(cbor_decoder_t *d, uint16_t *out) {
    uint64_t v;
    if (!get_number(d, 1, 65535, &v))
        return false;
    *out = (uint16_t)v;
    return true;
}

static bool get_ip(cbor_decoder_t *d, uint32_t *out) {
    cbor_item_t it = cbor_decode_next(d);
    uint32_t ip = 0;
    size_t at = 0;

    if (it.type != CBOR_ITEM_TSTR || it.tstr.len > IP_TEXT_MAX)
        return false;
    for (int part = 0; part < 4; part++) {
        uint32_t v = 0;
        size_t from = at;
        while (at < it.tstr.len && it.tstr.ptr[at] >= '0' &&
               it.tstr.ptr[at] <= '9')
            v = 10 * v + (uint32_t)(it.tstr.ptr[at++] - '0');
        if (at == from || at - from > 3 || v > 255 ||
            (at - from > 1 && it.tstr.ptr[from] == '0'))
            return false;
        ip = ip << 8 | v;
        if (part < 3 && (at == it.tstr.len || it.tstr.ptr[at++] != '.'))
            return false;
    }
    *out = ip;
    return at == it.tstr.len;
}

/** A map whose fields are read one by one, each known and each once. */
typedef struct {
    const char *const *names;
    int                name_count;
    size_t             left;
    unsigned           seen;
} fields_t;

static bool map_open(cbor_decoder_t *d, fields_t *f, const char *const *names,
                     int name_count) {
    cbor_item_t it = cbor_decode_next(d);
    f->names = names;
    f->name_count = name_count;
    f->left = it.type == CBOR_ITEM_MAP ? it.count : 0;
    f->seen = 0;
    return it.type == CBOR_ITEM_MAP && it.count <= (size_t)name_count;
}

/** Index of the next field's name; -1: unknown or repeated. */
static int map_next(cbor_decoder_t *d, fields_t *f) {
    cbor_item_t it = cbor_decode_next(d);
    f->left--;
    for (int i = 0; i < f->name_count; i++) {
        if (!is_text(&it, f->names[i]))
            continue;
        if (f->seen & (1u << i))
            return -1;
        f->seen |= 1u << i;
        return i;
    }
    return -1;
}

/* ── Reading: bodies ─────────────────────────────────────────────── */

static kad_verdict_t refused_unless(bool ok) {
    return ok ? KAD_OK : KAD_REFUSED;
}

/** `count` records into m->recs. */
static kad_verdict_t get_records(cbor_decoder_t *d, kad_msg_t *m, size_t count) {
    if (count == 0)
        return KAD_OK;
    /* Every record is longer than its key and signature, so the array is never
     * larger than about the frame itself. */
    if (count > (d->len - d->pos) / (NODUS_PK_BYTES + NODUS_SIG_BYTES))
        return KAD_REFUSED;
    m->recs = calloc(count, sizeof(m->recs[0]));
    if (!m->recs)
        return KAD_FAULT;
    for (size_t i = 0; i < count; i++) {
        kad_verdict_t v = kad_record_decode(d, &m->recs[i]);
        if (v != KAD_OK)
            return v;
        m->rec_count = i + 1;
    }
    return KAD_OK;
}

static kad_verdict_t read_find(cbor_decoder_t *d, kad_msg_t *m) {
    static const char *const names[] = { "tg", "lp" };
    fields_t f;
    if (!map_open(d, &f, names, 2))
        return KAD_REFUSED;
    while (f.left > 0) {
        bool ok;
        switch (map_next(d, &f)) {
        case 0: ok = get_key(d, &m->target); break;
        case 1: ok = get_port(d, &m->port); break;
        default: ok = false;
        }
        if (!ok)
            return KAD_REFUSED;
    }
    return refused_unless(f.seen == 3);
}

static bool read_contact(cbor_decoder_t *d, kad_contact_t *c) {
    static const char *const names[] = { "id", "ip", "tp" };
    fields_t f;
    if (!map_open(d, &f, names, 3))
        return false;
    while (f.left > 0) {
        bool ok;
        switch (map_next(d, &f)) {
        case 0: ok = get_key(d, &c->id); break;
        case 1: ok = get_ip(d, &c->addr.ip); break;
        case 2: ok = get_port(d, &c->addr.port); break;
        default: ok = false;
        }
        if (!ok)
            return false;
    }
    return f.seen == 7;
}

static kad_verdict_t read_find_answer(cbor_decoder_t *d, kad_msg_t *m) {
    static const char *const names[] = { "nodes" };
    fields_t f;
    if (!map_open(d, &f, names, 1) || f.left != 1 || map_next(d, &f) != 0)
        return KAD_REFUSED;
    cbor_item_t it = cbor_decode_next(d);
    if (it.type != CBOR_ITEM_ARRAY || it.count > KAD_K)
        return KAD_REFUSED;
    for (size_t i = 0; i < it.count; i++) {
        if (!read_contact(d, &m->nodes[i]))
            return KAD_REFUSED;
        for (size_t j = 0; j < i; j++)
            if (nodus_key_cmp(&m->nodes[i].id, &m->nodes[j].id) == 0)
                return KAD_REFUSED;
    }
    m->node_count = it.count;
    return KAD_OK;
}

static kad_verdict_t read_store(cbor_decoder_t *d, kad_msg_t *m) {
    static const char *const names[] = { "rec", "lp" };
    fields_t f;
    if (!map_open(d, &f, names, 2))
        return KAD_REFUSED;
    while (f.left > 0) {
        kad_verdict_t v;
        switch (map_next(d, &f)) {
        case 0: v = get_records(d, m, 1); break;
        case 1: v = refused_unless(get_port(d, &m->port)); break;
        default: v = KAD_REFUSED;
        }
        if (v != KAD_OK)
            return v;
    }
    return refused_unless(f.seen == 3);
}

static kad_verdict_t read_store_answer(cbor_decoder_t *d, kad_msg_t *m) {
    static const char *const names[] = { "code", "rs", "rec" };
    fields_t f;
    if (!map_open(d, &f, names, 3))
        return KAD_REFUSED;
    while (f.left > 0) {
        kad_verdict_t v;
        switch (map_next(d, &f)) {
        case 0:
            v = refused_unless(get_number(d, KAD_STORE_STORED,
                                          KAD_STORE_REFUSED, &m->code));
            break;
        case 1:
            v = refused_unless(get_u8(d, KAD_REASON_INVALID,
                                      KAD_REASON_LOOKUP_CUT, &m->reason));
            break;
        case 2: v = get_records(d, m, 1); break;
        default: v = KAD_REFUSED;
        }
        if (v != KAD_OK)
            return v;
    }
    unsigned want = m->code == KAD_STORE_REFUSED ? 3
                  : m->code == KAD_STORE_NEWER ? 5 : 1;
    return refused_unless(f.seen == want);
}

static kad_verdict_t read_get(cbor_decoder_t *d, kad_msg_t *m) {
    static const char *const names[] = { "kd", "k", "lim", "lp", "w", "af" };
    kad_want_t *w = &m->want;
    fields_t f;
    if (!map_open(d, &f, names, 6))
        return KAD_REFUSED;
    while (f.left > 0) {
        uint64_t v = 0;
        bool ok;
        switch (map_next(d, &f)) {
        case 0: ok = get_u8(d, KAD_KIND_OWNED, KAD_KIND_OPEN, &w->kind); break;
        case 1: ok = get_key(d, &w->key); break;
        case 2:
            ok = get_number(d, 1, KAD_STORE_PAGE_BYTES, &v);
            w->budget = (uint32_t)v;
            break;
        case 3: ok = get_port(d, &m->port); break;
        case 4: ok = w->has_writer = get_key(d, &w->writer); break;
        case 5: ok = w->has_after = get_key(d, &w->after); break;
        default: ok = false;
        }
        if (!ok)
            return KAD_REFUSED;
    }
    return refused_unless((f.seen & 15) == 15);
}

static kad_verdict_t read_get_answer(cbor_decoder_t *d, kad_msg_t *m) {
    static const char *const names[] = { "code", "recs", "more", "nx" };
    fields_t f;
    if (!map_open(d, &f, names, 4))
        return KAD_REFUSED;
    while (f.left > 0) {
        kad_verdict_t v;
        cbor_item_t it;
        switch (map_next(d, &f)) {
        case 0:
            v = refused_unless(get_number(d, KAD_HOLDER_RECORDS,
                                          KAD_HOLDER_UNREADABLE, &m->code));
            break;
        case 1:
            it = cbor_decode_next(d);
            v = it.type == CBOR_ITEM_ARRAY ? get_records(d, m, it.count)
                                           : KAD_REFUSED;
            break;
        case 2:
            it = cbor_decode_next(d);
            v = refused_unless(it.type == CBOR_ITEM_BOOL);
            m->more = it.type == CBOR_ITEM_BOOL && it.bool_val;
            break;
        case 3:
            v = refused_unless(get_number(d, 0, UINT64_MAX, &m->next_size));
            break;
        default: v = KAD_REFUSED;
        }
        if (v != KAD_OK)
            return v;
    }
    unsigned want = m->code != KAD_HOLDER_RECORDS ? 1 : m->more ? 15 : 7;
    return refused_unless(f.seen == want);
}

static bool read_offered(cbor_decoder_t *d, kad_offer_t *o) {
    static const char *const names[] = { "w", "seq", "end", "dg" };
    fields_t f;
    if (!map_open(d, &f, names, 4))
        return false;
    while (f.left > 0) {
        bool ok;
        switch (map_next(d, &f)) {
        case 0: ok = get_key(d, &o->writer); break;
        case 1: ok = get_number(d, 0, UINT64_MAX, &o->seq); break;
        case 2: ok = get_number(d, 0, UINT64_MAX, &o->end); break;
        case 3: ok = get_key(d, &o->digest); break;
        default: ok = false;
        }
        if (!ok)
            return false;
    }
    return f.seen == 15;
}

static kad_verdict_t read_offer(cbor_decoder_t *d, kad_msg_t *m) {
    static const char *const names[] = { "kd", "k", "ofs", "lp" };
    fields_t f;
    if (!map_open(d, &f, names, 4))
        return KAD_REFUSED;
    while (f.left > 0) {
        cbor_item_t it;
        bool ok;
        switch (map_next(d, &f)) {
        case 0: ok = get_u8(d, KAD_KIND_OWNED, KAD_KIND_OPEN, &m->kind); break;
        case 1: ok = get_key(d, &m->key); break;
        case 2:
            it = cbor_decode_next(d);
            ok = it.type == CBOR_ITEM_ARRAY && it.count >= 1 &&
                 it.count <= KAD_STORE_OFFER_MAX;
            for (size_t i = 0; ok && i < it.count; i++)
                ok = read_offered(d, &m->offers[i]);
            m->offer_count = ok ? it.count : 0;
            break;
        case 3: ok = get_port(d, &m->port); break;
        default: ok = false;
        }
        if (!ok)
            return KAD_REFUSED;
    }
    return refused_unless(f.seen == 15);
}

static kad_verdict_t read_offer_answer(cbor_decoder_t *d, kad_msg_t *m) {
    static const char *const names[] = { "ans" };
    fields_t f;
    if (!map_open(d, &f, names, 1) || f.left != 1 || map_next(d, &f) != 0)
        return KAD_REFUSED;
    cbor_item_t it = cbor_decode_next(d);
    if (it.type != CBOR_ITEM_ARRAY || it.count < 1 ||
        it.count > KAD_STORE_OFFER_MAX)
        return KAD_REFUSED;
    for (size_t i = 0; i < it.count; i++)
        if (!get_u8(d, KAD_OFFER_HAVE, KAD_OFFER_NEWER, &m->ans[i]))
            return KAD_REFUSED;
    m->ans_count = it.count;
    return KAD_OK;
}

static kad_verdict_t read_error(cbor_decoder_t *d, kad_msg_t *m) {
    static const char *const names[] = { "code", "msg" };
    fields_t f;
    if (!map_open(d, &f, names, 2))
        return KAD_REFUSED;
    while (f.left > 0) {
        bool ok;
        switch (map_next(d, &f)) {
        case 0: ok = get_number(d, 0, UINT64_MAX, &m->code); break;
        case 1: ok = cbor_decode_next(d).type == CBOR_ITEM_TSTR; break;
        default: ok = false;
        }
        if (!ok)
            return KAD_REFUSED;
    }
    return refused_unless(f.seen == 3);
}

static kad_verdict_t read_body(cbor_decoder_t *d, kad_msg_t *m) {
    typedef kad_verdict_t (*read_fn)(cbor_decoder_t *, kad_msg_t *);
    static const read_fn reader[KAD_METHODS][2] = {
        { read_find,  read_find_answer  },
        { read_store, read_store_answer },
        { read_get,   read_get_answer   },
        { read_offer, read_offer_answer },
    };
    return m->type == KAD_ERROR ? read_error(d, m)
                                : reader[m->method][m->type](d, m);
}

/* ── Reading: frames ─────────────────────────────────────────────── */

kad_frame_t kad_wire_classify(const uint8_t *frame, size_t len) {
    cbor_decoder_t d;

    if (!frame)
        return KAD_FRAME_OTHER;
    cbor_decoder_init(&d, frame, len);
    cbor_item_t map = cbor_decode_next(&d);
    if (map.type != CBOR_ITEM_MAP)
        return KAD_FRAME_OTHER;
    for (size_t i = 0; i < map.count && !d.error; i++) {
        cbor_item_t name = cbor_decode_next(&d);
        if (name.type == CBOR_ITEM_END || name.type == CBOR_ITEM_ERROR)
            break;
        if (!is_text(&name, "q")) {
            cbor_decode_skip(&d);
            continue;
        }
        cbor_item_t method = cbor_decode_next(&d);
        for (int j = 0; j < KAD_METHODS; j++)
            if (is_text(&method, METHOD_NAME[j]))
                return KAD_FRAME_NEW;
        for (size_t j = 0; j < sizeof(OLD_METHODS) / sizeof(OLD_METHODS[0]); j++)
            if (is_text(&method, OLD_METHODS[j]))
                return KAD_FRAME_OLD;
        return KAD_FRAME_OTHER;
    }
    return KAD_FRAME_OTHER;
}

static kad_verdict_t decode(const uint8_t *frame, size_t len, kad_msg_t *m) {
    static const char *const names[] = { "t", "y", "q", "a", "r" };
    static const char *const types[KAD_TYPES] = { "q", "r", "e" };
    cbor_decoder_t d, body;
    fields_t f;

    cbor_decoder_init(&d, frame, len);
    body = d;
    if (!map_open(&d, &f, names, 5))
        return KAD_REFUSED;
    int type = -1, method = -1;
    while (f.left > 0) {
        cbor_item_t it;
        switch (map_next(&d, &f)) {
        case 0:
            if (!get_number(&d, 0, UINT64_MAX, &m->t))
                return KAD_REFUSED;
            break;
        case 1:
            it = cbor_decode_next(&d);
            for (int i = 0; i < KAD_TYPES; i++)
                if (is_text(&it, types[i]))
                    type = i;
            break;
        case 2:
            it = cbor_decode_next(&d);
            for (int i = 0; i < KAD_METHODS; i++)
                if (is_text(&it, METHOD_NAME[i]))
                    method = i;
            break;
        case 3:
        case 4:
            /* Read after the loop: the method may stand behind it. The skip
             * passes a body that is cut off between two of its items; reading
             * it does not. */
            body.pos = d.pos;
            cbor_decode_skip(&d);
            break;
        default:
            return KAD_REFUSED;
        }
        if (d.error)
            return KAD_REFUSED;
    }
    if (type < 0 || method < 0 ||
        f.seen != (type == KAD_REQUEST ? 0x0fu : 0x17u) || d.pos != len)
        return KAD_REFUSED;
    m->type = (kad_type_t)type;
    m->method = (kad_method_t)method;
    return read_body(&body, m);
}

kad_verdict_t kad_wire_decode(const uint8_t *frame, size_t len, kad_msg_t *out) {
    if (!out)
        return KAD_FAULT;
    memset(out, 0, sizeof(*out));
    if (!frame)
        return KAD_FAULT;
    if (len > NODUS_MAX_FRAME_TCP)
        return KAD_REFUSED;
    kad_verdict_t v = decode(frame, len, out);
    if (v != KAD_OK) {
        kad_msg_free(out);
        memset(out, 0, sizeof(*out));
    }
    return v;
}

void kad_msg_free(kad_msg_t *m) {
    if (!m)
        return;
    free(m->recs);
    m->recs = NULL;
    m->rec_count = 0;
}

/* ── Writing ─────────────────────────────────────────────────────── */

static cbor_encoder_t begin(uint8_t *buf, size_t cap, uint64_t t,
                            kad_type_t type, kad_method_t method,
                            size_t fields) {
    static const char *const types[KAD_TYPES] = { "q", "r", "e" };
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 4);
    cbor_encode_cstr(&e, "t");  cbor_encode_uint(&e, t);
    cbor_encode_cstr(&e, "y");  cbor_encode_cstr(&e, types[type]);
    cbor_encode_cstr(&e, "q");  cbor_encode_cstr(&e, METHOD_NAME[method]);
    cbor_encode_cstr(&e, type == KAD_REQUEST ? "a" : "r");
    cbor_encode_map(&e, fields);
    return e;
}

static void put_number(cbor_encoder_t *e, const char *name, uint64_t v) {
    cbor_encode_cstr(e, name);
    cbor_encode_uint(e, v);
}

static void put_key(cbor_encoder_t *e, const char *name, const nodus_key_t *k) {
    cbor_encode_cstr(e, name);
    cbor_encode_bstr(e, k->bytes, NODUS_KEY_BYTES);
}

static bool kind_ok(uint8_t kind) {
    return kind == KAD_KIND_OWNED || kind == KAD_KIND_OPEN;
}

size_t kad_wire_records_cap(const kad_record_t *const *recs, size_t count) {
    size_t cap = 256;
    for (size_t i = 0; i < count; i++)
        cap += KAD_RECORD_CBOR_OVERHEAD + recs[i]->body_len;
    return cap;
}

size_t kad_wire_find(uint8_t *buf, size_t cap, uint64_t t,
                     const nodus_key_t *target, uint16_t port) {
    if (port == 0)
        return 0;
    cbor_encoder_t e = begin(buf, cap, t, KAD_REQUEST, KAD_FIND, 2);
    put_key(&e, "tg", target);
    put_number(&e, "lp", port);
    return cbor_encoder_len(&e);
}

size_t kad_wire_find_answer(uint8_t *buf, size_t cap, uint64_t t,
                            const kad_contact_t *nodes, size_t count) {
    if (count > KAD_K)
        return 0;
    cbor_encoder_t e = begin(buf, cap, t, KAD_ANSWER, KAD_FIND, 1);
    cbor_encode_cstr(&e, "nodes");
    cbor_encode_array(&e, count);
    for (size_t i = 0; i < count; i++) {
        char ip[IP_TEXT_MAX + 1];
        uint32_t a = nodes[i].addr.ip;
        if (nodes[i].addr.port == 0)
            return 0;
        snprintf(ip, sizeof(ip), "%u.%u.%u.%u", (unsigned)(a >> 24 & 255),
                 (unsigned)(a >> 16 & 255), (unsigned)(a >> 8 & 255),
                 (unsigned)(a & 255));
        cbor_encode_map(&e, 3);
        put_key(&e, "id", &nodes[i].id);
        cbor_encode_cstr(&e, "ip");
        cbor_encode_cstr(&e, ip);
        put_number(&e, "tp", nodes[i].addr.port);
    }
    return cbor_encoder_len(&e);
}

size_t kad_wire_store(uint8_t *buf, size_t cap, uint64_t t,
                      const kad_record_t *rec, uint16_t port) {
    if (port == 0)
        return 0;
    cbor_encoder_t e = begin(buf, cap, t, KAD_REQUEST, KAD_STORE, 2);
    cbor_encode_cstr(&e, "rec");
    kad_record_encode(&e, rec);
    put_number(&e, "lp", port);
    return cbor_encoder_len(&e);
}

size_t kad_wire_store_answer(uint8_t *buf, size_t cap, uint64_t t, uint8_t code,
                             uint8_t reason, const kad_record_t *newer) {
    bool refused = code == KAD_STORE_REFUSED, has_newer = code == KAD_STORE_NEWER;
    if ((code != KAD_STORE_STORED && !refused && !has_newer) ||
        (refused && (reason < KAD_REASON_INVALID ||
                     reason > KAD_REASON_LOOKUP_CUT)))
        return 0;
    cbor_encoder_t e = begin(buf, cap, t, KAD_ANSWER, KAD_STORE,
                             refused || has_newer ? 2 : 1);
    put_number(&e, "code", code);
    if (refused)
        put_number(&e, "rs", reason);
    if (has_newer) {
        cbor_encode_cstr(&e, "rec");
        kad_record_encode(&e, newer);
    }
    return cbor_encoder_len(&e);
}

size_t kad_wire_get(uint8_t *buf, size_t cap, uint64_t t,
                    const kad_want_t *want, uint16_t port) {
    if (!kind_ok(want->kind) || want->budget == 0 ||
        want->budget > KAD_STORE_PAGE_BYTES || port == 0)
        return 0;
    cbor_encoder_t e = begin(buf, cap, t, KAD_REQUEST, KAD_GET,
                             (size_t)4 + (want->has_writer ? 1 : 0) +
                             (want->has_after ? 1 : 0));
    put_number(&e, "kd", want->kind);
    put_key(&e, "k", &want->key);
    if (want->has_writer)
        put_key(&e, "w", &want->writer);
    if (want->has_after)
        put_key(&e, "af", &want->after);
    put_number(&e, "lim", want->budget);
    put_number(&e, "lp", port);
    return cbor_encoder_len(&e);
}

size_t kad_wire_get_answer(uint8_t *buf, size_t cap, uint64_t t, uint8_t code,
                           const kad_record_t *const *recs, size_t count,
                           bool more, uint64_t next_size) {
    bool records = code == KAD_HOLDER_RECORDS;
    if (!records && code != KAD_HOLDER_NOTHING && code != KAD_HOLDER_UNREADABLE)
        return 0;
    cbor_encoder_t e = begin(buf, cap, t, KAD_ANSWER, KAD_GET,
                             !records ? 1 : more ? 4 : 3);
    put_number(&e, "code", code);
    if (records) {
        cbor_encode_cstr(&e, "recs");
        cbor_encode_array(&e, count);
        for (size_t i = 0; i < count; i++)
            kad_record_encode(&e, recs[i]);
        cbor_encode_cstr(&e, "more");
        cbor_encode_bool(&e, more);
        if (more)
            put_number(&e, "nx", next_size);
    }
    return cbor_encoder_len(&e);
}

size_t kad_wire_offer(uint8_t *buf, size_t cap, uint64_t t, uint8_t kind,
                      const nodus_key_t *key, const kad_offer_t *offers,
                      size_t count, uint16_t port) {
    if (!kind_ok(kind) || count < 1 || count > KAD_STORE_OFFER_MAX || port == 0)
        return 0;
    cbor_encoder_t e = begin(buf, cap, t, KAD_REQUEST, KAD_OFFER, 4);
    put_number(&e, "kd", kind);
    put_key(&e, "k", key);
    cbor_encode_cstr(&e, "ofs");
    cbor_encode_array(&e, count);
    for (size_t i = 0; i < count; i++) {
        cbor_encode_map(&e, 4);
        put_key(&e, "w", &offers[i].writer);
        put_number(&e, "seq", offers[i].seq);
        put_number(&e, "end", offers[i].end);
        put_key(&e, "dg", &offers[i].digest);
    }
    put_number(&e, "lp", port);
    return cbor_encoder_len(&e);
}

size_t kad_wire_offer_answer(uint8_t *buf, size_t cap, uint64_t t,
                             const uint8_t *ans, size_t count) {
    if (count < 1 || count > KAD_STORE_OFFER_MAX)
        return 0;
    cbor_encoder_t e = begin(buf, cap, t, KAD_ANSWER, KAD_OFFER, 1);
    cbor_encode_cstr(&e, "ans");
    cbor_encode_array(&e, count);
    for (size_t i = 0; i < count; i++) {
        if (ans[i] < KAD_OFFER_HAVE || ans[i] > KAD_OFFER_NEWER)
            return 0;
        cbor_encode_uint(&e, ans[i]);
    }
    return cbor_encoder_len(&e);
}

size_t kad_wire_error(uint8_t *buf, size_t cap, uint64_t t, kad_method_t method,
                      uint64_t code, const char *msg) {
    cbor_encoder_t e = begin(buf, cap, t, KAD_ERROR, method, 2);
    put_number(&e, "code", code);
    cbor_encode_cstr(&e, "msg");
    cbor_encode_cstr(&e, msg);
    return cbor_encoder_len(&e);
}
