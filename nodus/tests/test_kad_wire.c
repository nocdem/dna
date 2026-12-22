/**
 * Nodus — DHT messages between nodes (src/kad/kad_wire.c). The kad_wire part of
 * test T8 of docs/plans/approved/2026-12-22-new-dht-kademlia.md.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  1. The frames of M1 to M4 (request, answer in each of its forms, error) are,
 *     byte for byte, frames put together here from the field tables of 7.5 with
 *     the CBOR encoder alone; and they decode to the values that went in, at the
 *     borders too: seq and end 0 and 2^64 - 1, 0 and 8 contacts, 1 and 64 offers,
 *     a body of 0 bytes and of 4 MiB.
 *  2. For every field of every map (envelope, body, contact, offered version):
 *     the field missing, the field twice, and each wrong type, length and number
 *     next to the border does not decode. Neither does an unlisted field in any
 *     of these maps, nor a field of another form of the answer ("rs" without
 *     REFUSED, "rec" without NEWER, "nx" without "more", ...).
 *  3. The order of the fields does not matter, also with the method last.
 *  4. A frame cut off at any byte does not decode, nor one with a byte behind it,
 *     nor one longer than a frame may be. An array that claims more records than
 *     the frame can hold is refused.
 *  5. Whose a frame is: M1 to M4 also when the frame is cut off behind the method;
 *     the nine removed methods of 7.5; everything else (p_sync, the circuit
 *     frames, unknown methods, an error without a method, rubbish) is not the
 *     DHT's.
 *  6. Decoded bodies point into the frame: nothing of a body is copied.
 *  7. The encoders refuse what the tables do not allow.
 *
 * ── BUILD FLAGS / ENVIRONMENT ───────────────────────────────────────────
 * None. Worth running in an ASan/UBSan build: every frame is decoded from a
 * buffer of exactly its length.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 * Nothing.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The tables of 7.5 were read by the author of the module; a misreading shared
 *    by module and test passes. The table `cases` below is to be compared with
 *    7.5 by an independent reader.
 *  - The fields inside a record are tested in test_kad_record; here only that a
 *    record that does not decode refuses the frame.
 *  - The record's signature is not valid: decoding does not look at it.
 *  - That core and the storage program pass the frames on unchanged is for the
 *    test of the integration.
 */

#include "kad/kad_wire.h"
#include "protocol/nodus_cbor.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks = 0;
static int failed = 0;

#define CHECK(cond) do {                                              \
    checks++;                                                         \
    if (!(cond)) {                                                    \
        failed++;                                                     \
        printf("  FAIL %s:%d: %s\n", __func__, __LINE__, #cond);      \
    }                                                                 \
} while (0)

static void *xalloc(size_t n) {
    void *p = calloc(1, n ? n : 1);
    if (!p) {
        fprintf(stderr, "FATAL: out of memory\n");
        exit(1);
    }
    return p;
}

/* ── pieces of CBOR ──────────────────────────────────────────────────── */

typedef struct {
    uint8_t *p;
    size_t   n;
} bytes_t;

/** Pieces live until the test ends. */
static bytes_t keep(const uint8_t *p, size_t n) {
    static uint8_t *all[200000];
    static size_t count;
    bytes_t b;
    if (count == sizeof(all) / sizeof(all[0])) {
        fprintf(stderr, "FATAL: too many pieces\n");
        exit(1);
    }
    b.p = all[count++] = xalloc(n);
    b.n = n;
    memcpy(b.p, p, n);
    return b;
}

static bytes_t num(uint64_t v) {
    uint8_t buf[16];
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, sizeof(buf));
    cbor_encode_uint(&e, v);
    return keep(buf, cbor_encoder_len(&e));
}

static bytes_t text(const char *s) {
    uint8_t buf[64];
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, sizeof(buf));
    cbor_encode_cstr(&e, s);
    return keep(buf, cbor_encoder_len(&e));
}

/** n bytes, the first of them `first`, the others 0x11. */
static bytes_t bin(uint8_t first, size_t n) {
    uint8_t buf[128], in[100];
    cbor_encoder_t e;
    memset(in, 0x11, sizeof(in));
    in[0] = first;
    cbor_encoder_init(&e, buf, sizeof(buf));
    cbor_encode_bstr(&e, in, n);
    return keep(buf, cbor_encoder_len(&e));
}

static bytes_t boolean(bool v) {
    uint8_t b = v ? CBOR_TRUE : CBOR_FALSE;
    return keep(&b, 1);
}

/** An array or map header with these pieces behind it. */
static bytes_t box(bool map, size_t count, const bytes_t *parts, size_t n) {
    size_t cap = 16;
    for (size_t i = 0; i < n; i++)
        cap += parts[i].n;
    uint8_t *buf = xalloc(cap);
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, cap);
    if (map)
        cbor_encode_map(&e, count);
    else
        cbor_encode_array(&e, count);
    size_t at = e.pos;
    for (size_t i = 0; i < n; i++) {
        memcpy(buf + at, parts[i].p, parts[i].n);
        at += parts[i].n;
    }
    bytes_t b = keep(buf, at);
    free(buf);
    return b;
}

static bytes_t array(size_t count, bytes_t each) {
    bytes_t parts[70];
    for (size_t i = 0; i < count; i++)
        parts[i] = each;
    return box(false, count, parts, count);
}

/* ── maps with a hole, a double, an extra ────────────────────────────── */

#define F_MAX   8
#define BAD_MAX 12

typedef struct {
    const char *name;
    bytes_t     good;
    bytes_t     bad[BAD_MAX];       /* up to the first empty one            */
} field_t;

typedef struct {
    field_t f[F_MAX];
    int     n;
    int     optional[2];            /* indexes; -1 = none                   */
} map_t;

typedef enum { AS_IS, WITHOUT, TWICE, WITH_BAD, WITH_EXTRA, REVERSED } how_t;

static bytes_t map_make(const map_t *m, how_t how, int at, int bad) {
    bytes_t parts[2 * F_MAX + 4];
    size_t n = 0;

    for (int k = 0; k < m->n; k++) {
        int i = how == REVERSED ? m->n - 1 - k : k;
        const field_t *f = &m->f[i];
        if (how == WITHOUT && i == at)
            continue;
        parts[n++] = text(f->name);
        parts[n++] = how == WITH_BAD && i == at ? f->bad[bad] : f->good;
        if (how == TWICE && i == at) {
            parts[n++] = text(f->name);
            parts[n++] = f->good;
        }
    }
    if (how == WITH_EXTRA) {
        parts[n++] = text("zz");
        parts[n++] = num(1);
    }
    return box(true, n / 2, parts, n);
}

static void field(map_t *m, const char *name, bytes_t good) {
    m->f[m->n].name = name;
    m->f[m->n].good = good;
    m->n++;
}

/** Add a wrong value for the last field. */
static void wrong(map_t *m, bytes_t v) {
    field_t *f = &m->f[m->n - 1];
    for (int i = 0; i < BAD_MAX; i++)
        if (f->bad[i].n == 0) {
            f->bad[i] = v;
            return;
        }
    fprintf(stderr, "FATAL: too many wrong values\n");
    exit(1);
}

static void field_key(map_t *m, const char *name, uint8_t first) {
    field(m, name, bin(first, 64));
    wrong(m, bin(first, 63));
    wrong(m, bin(first, 65));
    wrong(m, bin(first, 0));
    wrong(m, num(1));
    wrong(m, text("a"));
    wrong(m, array(1, num(1)));
}

static void field_num(map_t *m, const char *name, uint64_t v, uint64_t min,
                      uint64_t max) {
    field(m, name, num(v));
    if (min > 0)
        wrong(m, num(min - 1));
    if (max < UINT64_MAX)
        wrong(m, num(max + 1));
    if (max < UINT64_MAX)
        wrong(m, num(UINT64_MAX));
    wrong(m, text("1"));
    wrong(m, bin(1, 1));
    wrong(m, boolean(true));
    uint8_t negative = 0x20;                    /* -1 */
    wrong(m, keep(&negative, 1));
}

/* ── frames ──────────────────────────────────────────────────────────── */

typedef struct {
    const char *method;
    const char *type;               /* "q", "r", "e"                        */
    map_t       body;
} case_t;

static bytes_t envelope(const case_t *c, bytes_t body) {
    map_t m;
    memset(&m, 0, sizeof(m));
    field(&m, "t", num(0x123456789abcull));
    field(&m, "y", text(c->type));
    field(&m, "q", text(c->method));
    field(&m, c->type[0] == 'q' ? "a" : "r", body);
    return map_make(&m, AS_IS, 0, 0);
}

/** Decoded from a buffer of exactly its length. */
static kad_verdict_t decode(bytes_t f, kad_msg_t *m) {
    uint8_t *own = xalloc(f.n);
    memcpy(own, f.p, f.n);
    kad_verdict_t v = kad_wire_decode(own, f.n, m);
    kad_msg_t zero;
    memset(&zero, 0, sizeof(zero));
    if (v != KAD_OK)
        CHECK(m->recs == NULL && m->rec_count == 0 && m->t == 0 &&
              m->offer_count == 0 && m->node_count == 0);
    /* The bodies of the records point into `own`: they are not read again. */
    kad_msg_free(m);
    free(own);
    return v;
}

static bool refused(bytes_t f) {
    static kad_msg_t m;
    return decode(f, &m) == KAD_REFUSED;
}

static bool decodes(bytes_t f) {
    static kad_msg_t m;
    return decode(f, &m) == KAD_OK;
}

/* ── the tables of 7.5 ───────────────────────────────────────────────── */

static kad_record_t record;             /* well formed, not signed          */
static uint8_t      small_body[5] = { 1, 2, 3, 4, 5 };

static bytes_t record_map(const kad_record_t *r) {
    size_t cap = KAD_RECORD_CBOR_OVERHEAD + r->body_len;
    uint8_t *buf = xalloc(cap);
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, cap);
    CHECK(kad_record_encode(&e, r) == 0);
    bytes_t b = keep(buf, cbor_encoder_len(&e));
    free(buf);
    return b;
}

/** A record map whose "kd" is 3: it does not decode. */
static bytes_t record_bad(void) {
    bytes_t b = record_map(&record);
    for (size_t i = 0; i + 4 < b.n; i++)
        if (b.p[i] == 0x62 && b.p[i + 1] == 'k' && b.p[i + 2] == 'd') {
            b.p[i + 3] = 3;
            return b;
        }
    fprintf(stderr, "FATAL: no kd in a record\n");
    exit(1);
}

static void field_record(map_t *m, const char *name) {
    field(m, name, record_map(&record));
    wrong(m, record_bad());
    wrong(m, num(1));
    wrong(m, array(1, record_map(&record)));
}

static map_t contact_map(uint8_t id) {
    map_t m;
    memset(&m, 0, sizeof(m));
    field_key(&m, "id", id);
    field(&m, "ip", text("10.20.30.40"));
    static const char *const bad_ip[] = {
        "", "1.2.3", "1.2.3.4.5", "1.2.3.256", "01.2.3.4", "1.2.3.4 ",
        "1..3.4", "1.2.3.", "a.b.c.d", "1.2.3.0004", "100.100.100.1000",
    };
    for (size_t i = 0; i < sizeof(bad_ip) / sizeof(bad_ip[0]); i++)
        wrong(&m, text(bad_ip[i]));
    wrong(&m, bin(1, 4));
    field_num(&m, "tp", 4002, 1, 65535);
    return m;
}

static map_t offered_map(uint8_t writer) {
    map_t m;
    memset(&m, 0, sizeof(m));
    field_key(&m, "w", writer);
    field_num(&m, "seq", UINT64_MAX, 0, UINT64_MAX);
    field_num(&m, "end", 0, 0, UINT64_MAX);
    field_key(&m, "dg", 0x77);
    return m;
}

enum {
    C_FIND, C_FIND_ANSWER, C_STORE, C_STORED, C_NEWER, C_REFUSED, C_GET,
    C_GET_FULL, C_PAGE, C_PAGE_MORE, C_NOTHING, C_UNREADABLE, C_OFFER, C_ANS,
    C_ERROR, C_COUNT
};
static case_t cases[C_COUNT];

static void tables(void) {
    map_t *m;

    for (int i = 0; i < C_COUNT; i++) {
        cases[i].type = "r";
        cases[i].body.optional[0] = cases[i].body.optional[1] = -1;
    }

    cases[C_FIND].method = "kfn";
    cases[C_FIND].type = "q";
    m = &cases[C_FIND].body;
    field_key(m, "tg", 0x21);
    field_num(m, "lp", 65535, 1, 65535);

    cases[C_FIND_ANSWER].method = "kfn";
    m = &cases[C_FIND_ANSWER].body;
    map_t c1 = contact_map(1), c2 = contact_map(2);
    bytes_t two[2] = { map_make(&c1, AS_IS, 0, 0), map_make(&c2, AS_IS, 0, 0) };
    bytes_t same[2] = { two[0], two[0] };
    bytes_t nine[9];
    for (uint8_t i = 0; i < 9; i++) {
        map_t c = contact_map((uint8_t)(0x30 + i));
        nine[i] = map_make(&c, AS_IS, 0, 0);
    }
    field(m, "nodes", box(false, 2, two, 2));
    wrong(m, box(false, 2, same, 2));               /* an id twice          */
    wrong(m, box(false, 9, nine, 9));               /* more than 8          */
    wrong(m, two[0]);
    wrong(m, num(1));

    cases[C_STORE].method = "kst";
    cases[C_STORE].type = "q";
    m = &cases[C_STORE].body;
    field_record(m, "rec");
    field_num(m, "lp", 4002, 1, 65535);

    cases[C_STORED].method = "kst";
    field_num(&cases[C_STORED].body, "code", 1, 1, 3);
    wrong(&cases[C_STORED].body, num(2));           /* without "rec"        */
    wrong(&cases[C_STORED].body, num(3));           /* without "rs"         */

    cases[C_NEWER].method = "kst";
    field_num(&cases[C_NEWER].body, "code", 2, 1, 3);
    wrong(&cases[C_NEWER].body, num(1));
    wrong(&cases[C_NEWER].body, num(3));
    field_record(&cases[C_NEWER].body, "rec");

    cases[C_REFUSED].method = "kst";
    field_num(&cases[C_REFUSED].body, "code", 3, 1, 3);
    wrong(&cases[C_REFUSED].body, num(1));
    wrong(&cases[C_REFUSED].body, num(2));
    field_num(&cases[C_REFUSED].body, "rs", 10, 1, 10);

    cases[C_GET].method = "kgt";
    cases[C_GET].type = "q";
    m = &cases[C_GET].body;
    field_num(m, "kd", 1, 1, 2);
    field_key(m, "k", 0x41);
    field_num(m, "lim", 2097152, 1, 2097152);
    field_num(m, "lp", 1, 1, 65535);

    cases[C_GET_FULL] = cases[C_GET];
    m = &cases[C_GET_FULL].body;
    memset(m, 0, sizeof(*m));
    field_num(m, "kd", 2, 1, 2);
    field_key(m, "k", 0x41);
    field_key(m, "w", 0x42);
    field_key(m, "af", 0x43);
    field_num(m, "lim", 1, 1, 2097152);
    field_num(m, "lp", 1, 1, 65535);
    m->optional[0] = 2;
    m->optional[1] = 3;

    for (int more = 0; more < 2; more++) {
        case_t *c = &cases[more ? C_PAGE_MORE : C_PAGE];
        bytes_t recs[2] = { record_map(&record), record_map(&record) };
        bytes_t spoiled[2] = { record_map(&record), record_bad() };
        c->method = "kgt";
        m = &c->body;
        field_num(m, "code", 1, 1, 3);
        wrong(m, num(2));
        wrong(m, num(3));
        field(m, "recs", box(false, 2, recs, 2));
        wrong(m, box(false, 2, spoiled, 2));
        wrong(m, box(false, 3, recs, 2));           /* one too few in it    */
        wrong(m, recs[0]);
        wrong(m, num(1));
        field(m, "more", boolean(more != 0));
        wrong(m, boolean(more == 0));               /* "nx" goes with it    */
        wrong(m, num(1));
        wrong(m, text("true"));
        if (more)
            field_num(m, "nx", UINT64_MAX, 0, UINT64_MAX);
    }

    cases[C_NOTHING].method = "kgt";
    field_num(&cases[C_NOTHING].body, "code", 2, 1, 3);
    wrong(&cases[C_NOTHING].body, num(1));
    cases[C_UNREADABLE].method = "kgt";
    field_num(&cases[C_UNREADABLE].body, "code", 3, 1, 3);

    cases[C_OFFER].method = "kof";
    cases[C_OFFER].type = "q";
    m = &cases[C_OFFER].body;
    map_t o1 = offered_map(1), o2 = offered_map(2);
    bytes_t offers[2] = { map_make(&o1, AS_IS, 0, 0),
                          map_make(&o2, AS_IS, 0, 0) };
    field_num(m, "kd", 2, 1, 2);
    field_key(m, "k", 0x51);
    field(m, "ofs", box(false, 2, offers, 2));
    wrong(m, array(0, num(1)));
    wrong(m, array(65, offers[0]));
    wrong(m, offers[0]);
    wrong(m, num(1));
    field_num(m, "lp", 4002, 1, 65535);

    cases[C_ANS].method = "kof";
    bytes_t ans[4] = { num(1), num(2), num(3), num(4) };
    field(&cases[C_ANS].body, "ans", box(false, 4, ans, 4));
    wrong(&cases[C_ANS].body, array(0, num(1)));
    wrong(&cases[C_ANS].body, array(65, num(1)));
    wrong(&cases[C_ANS].body, array(1, num(0)));
    wrong(&cases[C_ANS].body, array(1, num(5)));
    wrong(&cases[C_ANS].body, array(1, text("1")));
    wrong(&cases[C_ANS].body, num(1));

    cases[C_ERROR].method = "kgt";
    cases[C_ERROR].type = "e";
    field_num(&cases[C_ERROR].body, "code", 9, 0, UINT64_MAX);
    field(&cases[C_ERROR].body, "msg", text("busy"));
    wrong(&cases[C_ERROR].body, num(1));
    wrong(&cases[C_ERROR].body, bin(1, 4));
}

/* ── 1. the frames of the encoders ───────────────────────────────────── */

static bool key_is(const nodus_key_t *k, uint8_t first) {
    for (int i = 1; i < NODUS_KEY_BYTES; i++)
        if (k->bytes[i] != 0x11)
            return false;
    return k->bytes[0] == first;
}

static nodus_key_t key(uint8_t first) {
    nodus_key_t k;
    memset(k.bytes, 0x11, sizeof(k.bytes));
    k.bytes[0] = first;
    return k;
}

static uint8_t out[NODUS_MAX_FRAME_TCP];

static bool same_as(size_t len, int c) {
    bytes_t want = envelope(&cases[c], map_make(&cases[c].body, AS_IS, 0, 0));
    return len == want.n && memcmp(out, want.p, len) == 0;
}

static void test_bytes(void) {
    const uint64_t t = 0x123456789abcull;
    nodus_key_t k = key(0x21);
    kad_contact_t nodes[2];
    const kad_record_t *recs[2] = { &record, &record };
    kad_offer_t offers[2];
    kad_want_t want;
    static const uint8_t ans[4] = { 1, 2, 3, 4 };

    CHECK(same_as(kad_wire_find(out, sizeof(out), t, &k, 65535), C_FIND));
    for (uint8_t i = 0; i < 2; i++) {
        nodes[i].id = key((uint8_t)(i + 1));
        nodes[i].addr.ip = 0x0a141e28;
        nodes[i].addr.port = 4002;
        offers[i].writer = key((uint8_t)(i + 1));
        offers[i].seq = UINT64_MAX;
        offers[i].end = 0;
        offers[i].digest = key(0x77);
    }
    CHECK(same_as(kad_wire_find_answer(out, sizeof(out), t, nodes, 2),
                  C_FIND_ANSWER));
    CHECK(same_as(kad_wire_store(out, sizeof(out), t, &record, 4002), C_STORE));
    CHECK(same_as(kad_wire_store_answer(out, sizeof(out), t, KAD_STORE_STORED,
                                        0, NULL), C_STORED));
    CHECK(same_as(kad_wire_store_answer(out, sizeof(out), t, KAD_STORE_NEWER, 0,
                                        &record), C_NEWER));
    CHECK(same_as(kad_wire_store_answer(out, sizeof(out), t, KAD_STORE_REFUSED,
                                        KAD_REASON_LOOKUP_CUT, NULL),
                  C_REFUSED));

    memset(&want, 0, sizeof(want));
    want.kind = KAD_KIND_OWNED;
    want.key = key(0x41);
    want.budget = KAD_STORE_PAGE_BYTES;
    CHECK(same_as(kad_wire_get(out, sizeof(out), t, &want, 1), C_GET));
    want.kind = KAD_KIND_OPEN;
    want.has_writer = want.has_after = true;
    want.writer = key(0x42);
    want.after = key(0x43);
    want.budget = 1;
    CHECK(same_as(kad_wire_get(out, sizeof(out), t, &want, 1), C_GET_FULL));

    CHECK(same_as(kad_wire_get_answer(out, sizeof(out), t, KAD_HOLDER_RECORDS,
                                      recs, 2, false, 0), C_PAGE));
    CHECK(same_as(kad_wire_get_answer(out, sizeof(out), t, KAD_HOLDER_RECORDS,
                                      recs, 2, true, UINT64_MAX), C_PAGE_MORE));
    CHECK(same_as(kad_wire_get_answer(out, sizeof(out), t, KAD_HOLDER_NOTHING,
                                      NULL, 0, false, 0), C_NOTHING));
    CHECK(same_as(kad_wire_get_answer(out, sizeof(out), t,
                                      KAD_HOLDER_UNREADABLE, NULL, 0, false, 0),
                  C_UNREADABLE));
    k = key(0x51);
    CHECK(same_as(kad_wire_offer(out, sizeof(out), t, KAD_KIND_OPEN, &k, offers,
                                 2, 4002), C_OFFER));
    CHECK(same_as(kad_wire_offer_answer(out, sizeof(out), t, ans, 4), C_ANS));
    CHECK(same_as(kad_wire_error(out, sizeof(out), t, KAD_GET,
                                 KAD_WIRE_ERR_BUSY, "busy"), C_ERROR));
}

/* ── 1. and back ─────────────────────────────────────────────────────── */

static void test_values(void) {
    static kad_msg_t m;
    bytes_t f;

#define OPEN(c) do {                                                        \
        f = envelope(&cases[c], map_make(&cases[c].body, AS_IS, 0, 0));     \
        CHECK(kad_wire_decode(f.p, f.n, &m) == KAD_OK);                     \
        CHECK(m.t == 0x123456789abcull);                                    \
    } while (0)

    OPEN(C_FIND);
    CHECK(m.method == KAD_FIND && m.type == KAD_REQUEST && m.port == 65535 &&
          key_is(&m.target, 0x21));
    OPEN(C_FIND_ANSWER);
    CHECK(m.type == KAD_ANSWER && m.node_count == 2 &&
          key_is(&m.nodes[0].id, 1) && key_is(&m.nodes[1].id, 2) &&
          m.nodes[1].addr.ip == 0x0a141e28 && m.nodes[1].addr.port == 4002);
    OPEN(C_STORE);
    CHECK(m.method == KAD_STORE && m.rec_count == 1 && m.port == 4002 &&
          m.recs[0].seq == UINT64_MAX && m.recs[0].body_len == 5 &&
          memcmp(m.recs[0].body, small_body, 5) == 0);
    CHECK(m.recs[0].body > f.p && m.recs[0].body < f.p + f.n);
    kad_msg_free(&m);
    OPEN(C_STORED);
    CHECK(m.code == KAD_STORE_STORED && m.rec_count == 0);
    OPEN(C_NEWER);
    CHECK(m.code == KAD_STORE_NEWER && m.rec_count == 1);
    kad_msg_free(&m);
    OPEN(C_REFUSED);
    CHECK(m.code == KAD_STORE_REFUSED && m.reason == KAD_REASON_LOOKUP_CUT);
    OPEN(C_GET);
    CHECK(m.want.kind == 1 && key_is(&m.want.key, 0x41) && !m.want.has_writer &&
          !m.want.has_after && m.want.budget == 2097152 && m.port == 1);
    OPEN(C_GET_FULL);
    CHECK(m.want.kind == 2 && m.want.has_writer && m.want.has_after &&
          key_is(&m.want.writer, 0x42) && key_is(&m.want.after, 0x43) &&
          m.want.budget == 1);
    OPEN(C_PAGE);
    CHECK(m.code == KAD_HOLDER_RECORDS && m.rec_count == 2 && !m.more);
    kad_msg_free(&m);
    OPEN(C_PAGE_MORE);
    CHECK(m.rec_count == 2 && m.more && m.next_size == UINT64_MAX);
    kad_msg_free(&m);
    OPEN(C_NOTHING);
    CHECK(m.code == KAD_HOLDER_NOTHING);
    OPEN(C_UNREADABLE);
    CHECK(m.code == KAD_HOLDER_UNREADABLE);
    OPEN(C_OFFER);
    CHECK(m.kind == 2 && key_is(&m.key, 0x51) && m.offer_count == 2 &&
          key_is(&m.offers[1].writer, 2) && m.offers[1].seq == UINT64_MAX &&
          m.offers[1].end == 0 && key_is(&m.offers[1].digest, 0x77));
    OPEN(C_ANS);
    CHECK(m.ans_count == 4 && m.ans[0] == 1 && m.ans[3] == 4);
    OPEN(C_ERROR);
    CHECK(m.type == KAD_ERROR && m.method == KAD_GET &&
          m.code == KAD_WIRE_ERR_BUSY);
#undef OPEN
}

static void test_borders(void) {
    static kad_msg_t m;
    kad_contact_t nodes[8];
    kad_offer_t offers[KAD_STORE_OFFER_MAX];
    uint8_t ans[KAD_STORE_OFFER_MAX];
    nodus_key_t k = key(1);
    size_t len;

    memset(nodes, 0, sizeof(nodes));
    len = kad_wire_find_answer(out, sizeof(out), 0, nodes, 0);
    CHECK(kad_wire_decode(out, len, &m) == KAD_OK && m.node_count == 0 &&
          m.t == 0);
    for (uint8_t i = 0; i < 8; i++) {
        nodes[i].id = key((uint8_t)(i + 1));
        nodes[i].addr.ip = 0xffffffffu - i;
        nodes[i].addr.port = 65535;
    }
    len = kad_wire_find_answer(out, KAD_WIRE_SMALL_MAX, UINT64_MAX, nodes, 8);
    CHECK(kad_wire_decode(out, len, &m) == KAD_OK && m.node_count == 8 &&
          m.t == UINT64_MAX && m.nodes[7].addr.ip == 0xffffffffu - 7);

    memset(offers, 0xff, sizeof(offers));
    memset(ans, KAD_OFFER_NEWER, sizeof(ans));
    len = kad_wire_offer(out, KAD_WIRE_SMALL_MAX, UINT64_MAX, 1, &k, offers,
                         KAD_STORE_OFFER_MAX, 1);
    CHECK(len > 0 && kad_wire_decode(out, len, &m) == KAD_OK &&
          m.offer_count == KAD_STORE_OFFER_MAX &&
          memcmp(m.offers, offers, sizeof(offers)) == 0);
    len = kad_wire_offer_answer(out, KAD_WIRE_SMALL_MAX, 1, ans,
                                KAD_STORE_OFFER_MAX);
    CHECK(len > 0 && kad_wire_decode(out, len, &m) == KAD_OK &&
          m.ans_count == KAD_STORE_OFFER_MAX);

    /* The largest and the smallest body, and room exactly as promised. */
    kad_record_t big = record;
    uint8_t *body = xalloc(KAD_BODY_MAX);
    body[KAD_BODY_MAX - 1] = 9;
    big.body = body;
    big.body_len = KAD_BODY_MAX;
    const kad_record_t *one = &big;
    size_t cap = kad_wire_records_cap(&one, 1);
    CHECK(cap <= NODUS_MAX_FRAME_TCP);
    len = kad_wire_get_answer(out, cap, UINT64_MAX, KAD_HOLDER_RECORDS, &one, 1,
                              true, UINT64_MAX);
    CHECK(len > KAD_BODY_MAX && kad_wire_decode(out, len, &m) == KAD_OK &&
          m.rec_count == 1 && m.recs[0].body_len == KAD_BODY_MAX &&
          m.recs[0].body[KAD_BODY_MAX - 1] == 9 && m.recs[0].body > out &&
          m.recs[0].body < out + len);
    kad_msg_free(&m);
    CHECK(kad_wire_store(out, cap, UINT64_MAX, &big, 65535) > KAD_BODY_MAX);
    CHECK(kad_wire_store(out, KAD_BODY_MAX, 1, &big, 1) == 0);
    big.body = NULL;
    big.body_len = 0;
    len = kad_wire_store(out, sizeof(out), 1, &big, 1);
    CHECK(kad_wire_decode(out, len, &m) == KAD_OK && m.recs[0].body_len == 0);
    kad_msg_free(&m);
    free(body);
}

/* ── 2. and 3. every field ───────────────────────────────────────────── */

static bool is_optional(const map_t *m, int i) {
    return m->optional[0] == i || m->optional[1] == i;
}

static void test_fields(void) {
    for (int c = 0; c < C_COUNT; c++) {
        const case_t *k = &cases[c];
        const map_t *m = &k->body;
        CHECK(decodes(envelope(k, map_make(m, AS_IS, 0, 0))));
        CHECK(decodes(envelope(k, map_make(m, REVERSED, 0, 0))));
        CHECK(refused(envelope(k, map_make(m, WITH_EXTRA, 0, 0))));
        for (int i = 0; i < m->n; i++) {
            bool gone = is_optional(m, i);
            int before = failed;
            CHECK(refused(envelope(k, map_make(m, WITHOUT, i, 0))) != gone);
            CHECK(refused(envelope(k, map_make(m, TWICE, i, 0))));
            CHECK(m->f[i].bad[0].n > 0);
            for (int b = 0; b < BAD_MAX && m->f[i].bad[b].n > 0; b++)
                CHECK(refused(envelope(k, map_make(m, WITH_BAD, i, b))));
            if (failed != before)
                printf("    in case %d (%s %s), field %s\n", c, k->method,
                       k->type, m->f[i].name);
        }
        CHECK(refused(envelope(k, num(1))));
        CHECK(refused(envelope(k, array(1, num(1)))));
        CHECK(refused(envelope(k, map_make(m, TWICE, m->n - 1, 0))));
    }

    /* Fields of another form of the same answer. */
    static const struct { int c; const char *name; int from; } alien[] = {
        { C_STORED, "rs", C_REFUSED }, { C_STORED, "rec", C_NEWER },
        { C_NEWER, "rs", C_REFUSED },  { C_REFUSED, "rec", C_NEWER },
        { C_PAGE, "nx", C_PAGE_MORE }, { C_NOTHING, "recs", C_PAGE },
        { C_NOTHING, "more", C_PAGE }, { C_UNREADABLE, "nx", C_PAGE_MORE },
    };
    for (size_t a = 0; a < sizeof(alien) / sizeof(alien[0]); a++) {
        map_t m = cases[alien[a].c].body;
        const map_t *from = &cases[alien[a].from].body;
        for (int i = 0; i < from->n; i++)
            if (strcmp(from->f[i].name, alien[a].name) == 0)
                field(&m, alien[a].name, from->f[i].good);
        CHECK(m.n == cases[alien[a].c].body.n + 1);
        CHECK(refused(envelope(&cases[alien[a].c], map_make(&m, AS_IS, 0, 0))));
    }
}

static void test_inner_maps(void) {
    map_t inner[2] = { contact_map(1), offered_map(1) };
    for (int which = 0; which < 2; which++) {
        const case_t *k = &cases[which ? C_OFFER : C_FIND_ANSWER];
        map_t outer = k->body;
        int at = which ? 2 : 0;
        const map_t *m = &inner[which];

#define INNER(how, i, b) (outer.f[at].good =                                \
            array(1, map_make(m, how, i, b)),                               \
            envelope(k, map_make(&outer, AS_IS, 0, 0)))
        CHECK(decodes(INNER(AS_IS, 0, 0)));
        CHECK(decodes(INNER(REVERSED, 0, 0)));
        CHECK(refused(INNER(WITH_EXTRA, 0, 0)));
        for (int i = 0; i < m->n; i++) {
            CHECK(refused(INNER(WITHOUT, i, 0)));
            CHECK(refused(INNER(TWICE, i, 0)));
            for (int b = 0; b < BAD_MAX && m->f[i].bad[b].n > 0; b++)
                CHECK(refused(INNER(WITH_BAD, i, b)));
        }
#undef INNER
    }
}

static void test_envelope(void) {
    bytes_t body = map_make(&cases[C_FIND].body, AS_IS, 0, 0);
    map_t m;
    memset(&m, 0, sizeof(m));
    field_num(&m, "t", 7, 0, UINT64_MAX);
    field(&m, "y", text("q"));
    wrong(&m, text("r"));               /* the body is under "a"            */
    wrong(&m, text("e"));
    wrong(&m, text("x"));
    wrong(&m, text(""));
    wrong(&m, text("qq"));
    wrong(&m, num(1));
    field(&m, "q", text("kfn"));
    wrong(&m, text("kst"));             /* another body                     */
    wrong(&m, text("kfn "));
    wrong(&m, text("sv"));
    wrong(&m, num(1));
    field(&m, "a", body);
    wrong(&m, num(1));

    CHECK(decodes(map_make(&m, AS_IS, 0, 0)));
    CHECK(decodes(map_make(&m, REVERSED, 0, 0)));
    CHECK(refused(map_make(&m, WITH_EXTRA, 0, 0)));
    for (int i = 0; i < m.n; i++) {
        CHECK(refused(map_make(&m, WITHOUT, i, 0)));
        CHECK(refused(map_make(&m, TWICE, i, 0)));
        for (int b = 0; b < BAD_MAX && m.f[i].bad[b].n > 0; b++)
            CHECK(refused(map_make(&m, WITH_BAD, i, b)));
    }
    /* Both bodies at once, or the request's body under the answer's name. */
    map_t both = m;
    field(&both, "r", body);
    CHECK(refused(map_make(&both, AS_IS, 0, 0)));
    m.f[3].name = "r";
    CHECK(refused(map_make(&m, AS_IS, 0, 0)));
}

/* ── 4. length ───────────────────────────────────────────────────────── */

/** The end of "q" and its method in a frame. */
static size_t behind_method(bytes_t f, const char *method) {
    uint8_t want[6] = { 0x61, 'q', 0x63 };
    memcpy(want + 3, method, 3);
    for (size_t i = 0; i + 6 <= f.n; i++)
        if (memcmp(f.p + i, want, 6) == 0)
            return i + 6;
    fprintf(stderr, "FATAL: no method in a frame\n");
    exit(1);
}

/** Cut at every length, with the body last and with the method last: a skipped
 *  container that ends between two of its children must not pass. */
static void test_length(void) {
    for (int c = 0; c < C_COUNT; c++)
        for (int order = 0; order < 2; order++) {
            const case_t *k = &cases[c];
            map_t m;
            memset(&m, 0, sizeof(m));
            field(&m, "t", num(7));
            field(&m, "y", text(k->type));
            field(&m, "q", text(k->method));
            field(&m, k->type[0] == 'q' ? "a" : "r",
                  map_make(&k->body, AS_IS, 0, 0));
            bytes_t f = map_make(&m, order ? REVERSED : AS_IS, 0, 0);
            size_t behind = behind_method(f, k->method);
            bytes_t cut = f;
            int passed = 0, not_whose = 0;
            for (size_t n = 0; n < f.n; n++) {
                cut.n = n;
                if (!refused(cut))
                    passed++;
                uint8_t *own = xalloc(n);
                memcpy(own, f.p, n);
                if (kad_wire_classify(own, n) !=
                    (n >= behind ? KAD_FRAME_NEW : KAD_FRAME_OTHER))
                    not_whose++;
                free(own);
            }
            CHECK(passed == 0);
            CHECK(not_whose == 0);
            CHECK(decodes(f));
            uint8_t *more = xalloc(f.n + 1);
            memcpy(more, f.p, f.n);
            bytes_t longer = { more, f.n + 1 };
            CHECK(refused(longer));
            free(more);
        }

    /* A frame longer than a frame may be: otherwise well formed. */
    kad_record_t r[2] = { record, record };
    uint8_t *body = xalloc(3000000);
    r[0].body = r[1].body = body;
    r[0].body_len = r[1].body_len = 3000000;
    const kad_record_t *recs[2] = { &r[0], &r[1] };
    size_t cap = kad_wire_records_cap(recs, 2);
    uint8_t *buf = xalloc(cap);
    static kad_msg_t m;
    size_t len = kad_wire_get_answer(buf, cap, 1, KAD_HOLDER_RECORDS, recs, 2,
                                     false, 0);
    CHECK(len > NODUS_MAX_FRAME_TCP);
    CHECK(kad_wire_decode(buf, len, &m) == KAD_REFUSED);
    free(buf);
    free(body);

    /* 4 096 records are claimed, none is there. */
    map_t page = cases[C_PAGE].body;
    page.f[1].good = box(false, 4096, NULL, 0);
    CHECK(refused(envelope(&cases[C_PAGE], map_make(&page, AS_IS, 0, 0))));
    /* An empty array of records is well formed; kad_node judges it. */
    page.f[1].good = box(false, 0, NULL, 0);
    CHECK(decodes(envelope(&cases[C_PAGE], map_make(&page, AS_IS, 0, 0))));
}

/* ── 5. whose is it ──────────────────────────────────────────────────── */

static kad_frame_t whose(const char *method, const char *type) {
    case_t c;
    memset(&c, 0, sizeof(c));
    c.method = method;
    c.type = type;
    bytes_t f = envelope(&c, num(1));
    return kad_wire_classify(f.p, f.n);
}

static void test_whose(void) {
    static const char *const ours[] = { "kfn", "kst", "kgt", "kof" };
    static const char *const old[] = { "fn", "fn_r", "sv", "fv", "m_sv",
                                       "get_batch", "sub", "unsub", "ntf" };
    static const char *const others[] = { "p_sync", "ri_open", "ri_open_ok",
                                          "ri_open_err", "ri_data", "ri_close",
                                          "ping", "", "kf", "kfnn", "KFN",
                                          "dput", "dget" };
    for (size_t i = 0; i < 4; i++)
        CHECK(whose(ours[i], "q") == KAD_FRAME_NEW &&
              whose(ours[i], "r") == KAD_FRAME_NEW &&
              whose(ours[i], "e") == KAD_FRAME_NEW);
    for (size_t i = 0; i < 9; i++)
        CHECK(whose(old[i], "q") == KAD_FRAME_OLD);
    for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++)
        CHECK(whose(others[i], "q") == KAD_FRAME_OTHER);

    /* (Frames that are cut off: test_length.) */

    /* An error as the other methods of 4002 send it, without a method. */
    map_t m;
    memset(&m, 0, sizeof(m));
    field(&m, "t", num(1));
    field(&m, "y", text("e"));
    field(&m, "r", map_make(&cases[C_ERROR].body, AS_IS, 0, 0));
    bytes_t f = map_make(&m, AS_IS, 0, 0);
    CHECK(kad_wire_classify(f.p, f.n) == KAD_FRAME_OTHER);

    static const uint8_t rubbish[][4] = {
        { 0xff, 0xff, 0xff, 0xff }, { 0x00, 0, 0, 0 }, { 0xa1, 0x61, 'q', 0x01 },
        { 0xa1, 0x61, 'q', 0x20 }, { 0xbf, 0xff, 0, 0 }, { 0x84, 1, 2, 3 },
    };
    for (size_t i = 0; i < sizeof(rubbish) / sizeof(rubbish[0]); i++)
        CHECK(kad_wire_classify(rubbish[i], 4) == KAD_FRAME_OTHER);
    CHECK(kad_wire_classify(NULL, 0) == KAD_FRAME_OTHER);
}

/* ── 7. what the encoders refuse ─────────────────────────────────────── */

static void test_encoders(void) {
    nodus_key_t k = key(1);
    kad_contact_t nodes[9];
    kad_offer_t offers[1];
    kad_want_t want;
    uint8_t ans[1] = { 0 };

    memset(nodes, 1, sizeof(nodes));
    memset(offers, 0, sizeof(offers));
    memset(&want, 0, sizeof(want));
    want.kind = 1;
    want.budget = KAD_STORE_PAGE_BYTES + 1;
    CHECK(kad_wire_find(out, sizeof(out), 1, &k, 0) == 0);
    CHECK(kad_wire_find(out, 10, 1, &k, 1) == 0);
    CHECK(kad_wire_find_answer(out, sizeof(out), 1, nodes, 9) == 0);
    nodes[0].addr.port = 0;
    CHECK(kad_wire_find_answer(out, sizeof(out), 1, nodes, 1) == 0);
    CHECK(kad_wire_store(out, sizeof(out), 1, &record, 0) == 0);
    CHECK(kad_wire_store_answer(out, sizeof(out), 1, 4, 0, NULL) == 0);
    CHECK(kad_wire_store_answer(out, sizeof(out), 1, 3, 0, NULL) == 0);
    CHECK(kad_wire_store_answer(out, sizeof(out), 1, 3, 11, NULL) == 0);
    CHECK(kad_wire_store_answer(out, sizeof(out), 1, 2, 0, NULL) == 0);
    CHECK(kad_wire_get(out, sizeof(out), 1, &want, 1) == 0);
    want.budget = 0;
    CHECK(kad_wire_get(out, sizeof(out), 1, &want, 1) == 0);
    want.budget = 1;
    want.kind = 3;
    CHECK(kad_wire_get(out, sizeof(out), 1, &want, 1) == 0);
    CHECK(kad_wire_get_answer(out, sizeof(out), 1, 0, NULL, 0, false, 0) == 0);
    CHECK(kad_wire_offer(out, sizeof(out), 1, 1, &k, offers, 0, 1) == 0);
    CHECK(kad_wire_offer(out, sizeof(out), 1, 1, &k, offers, 65, 1) == 0);
    CHECK(kad_wire_offer_answer(out, sizeof(out), 1, ans, 1) == 0);
    CHECK(kad_wire_offer_answer(out, sizeof(out), 1, ans, 0) == 0);
}

static void run(const char *name, void (*fn)(void)) {
    int c0 = checks, f0 = failed;
    fn();
    printf("  %-44s %s (%d checks)\n", name, failed == f0 ? "PASS" : "FAIL",
           checks - c0);
}

int main(void) {
    printf("=== DHT messages between nodes ===\n");
    record.version = KAD_RECORD_VERSION;
    record.kind = KAD_KIND_OPEN;
    memset(record.label, 0x33, sizeof(record.label));
    memset(record.pk.bytes, 0x44, sizeof(record.pk.bytes));
    memset(record.sig.bytes, 0x55, sizeof(record.sig.bytes));
    record.seq = UINT64_MAX;
    record.end = 0;
    record.body = small_body;
    record.body_len = sizeof(small_body);
    tables();

    run("frames byte for byte", test_bytes);
    run("decoded values", test_values);
    run("borders", test_borders);
    run("every field", test_fields);
    run("contacts and offered versions", test_inner_maps);
    run("envelope", test_envelope);
    run("cut off and too long", test_length);
    run("whose is a frame", test_whose);
    run("what is not encoded", test_encoders);
    printf("\n%d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
