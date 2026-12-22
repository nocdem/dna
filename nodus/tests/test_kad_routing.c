/**
 * Nodus — DHT routing table (src/kad/kad_routing.c). Test T3 of
 * docs/plans/approved/2026-12-22-new-dht-kademlia.md.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  1. Refresh targets (L13) equal the vectors below, and the target of bucket i
 *     falls into bucket i for every i from 0 to 511.
 *  2. A node enters the table only after this node dialled it and it answered a
 *     find-node on that session; not when named, dialled, or authenticated, not
 *     with an error answer, a wrong session or a wrong transaction number, and
 *     not when it is off the role list or the list cannot be read.
 *  3. The dial back to a peer that came in starts only when its listening port is
 *     known, goes to source address and that port, and is one at a time.
 *  4. One id keeps 4 addresses; the fifth is never dialled. An address that hangs
 *     uses up only its share of the time. A contact is redialled only at the
 *     address its session proved.
 *  5. A full bucket keeps its live contacts; a freed place can be taken.
 *  6. Address groups (L29): the group of addresses on both sides of every
 *     border; a fourth contact of one group is refused by the table, a third by
 *     one bucket; a removed contact frees its place; the eight /8 networks group
 *     by 8 bits; loopback and private addresses are not limited; the rule on
 *     find-node answers.
 *  7. Removal (L21): a closed session with one failed redial; two time-outs in a
 *     row but not two with an answer between them; a peer that accepts and
 *     closes is not dialled for ever.
 *  8. A contact that leaves the role list is removed, and is not named even
 *     before the table is told. A list that cannot be read removes nobody.
 *  9. The closest contacts equal a full sort, without the asker and this node.
 * 10. A refresh round has at most one target per bucket that is not empty and had
 *     no lookup in 10 minutes, plus this node's id; the round counter is the n of
 *     L13.
 * 11. The "new contact" event names the table as it was before; the condition of
 *     the transfer (4.8 rule 2) equals its definition on random sets.
 * 12. Requests and peers stay within their fixed numbers.
 *
 * ── HOW THE VECTORS WERE MADE ───────────────────────────────────────────
 * With python3 hashlib, not with the code under test. s = the node id,
 * s[i] = (37 i + 11) mod 256:
 *   h = sha3_512(b"nodus.dht.refresh" + s + b.to_bytes(2,'big')
 *                + r.to_bytes(8,'big')).digest()
 *   target bits = bits(s)[:b] + inverted bits(s)[b] + bits(h)[b+1:]
 *
 * ── BUILD FLAGS / ENVIRONMENT ───────────────────────────────────────────
 * None. No clock, network or file is used.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 * Nothing.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The transport is a recorder in this file: it proves what the table asks of
 *    the sessions, not that the real 4002 pool does it.
 *  - Buckets and sorting are judged with kad_shared_prefix_len and
 *    kad_distance_cmp, which the table uses too; both have their own vectors in
 *    test_kad_record.
 *  - If L13 was misread, vectors and code can share the misreading.
 */

#include "kad/kad_routing.h"
#include "kad/kad_record.h"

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

#define IP(a, b, c, d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | \
                        ((uint32_t)(c) << 8) | (uint32_t)(d))
#define MIN10 600000ull

/* ── recording transport ─────────────────────────────────────────────── */

#define LOG_MAX 4096

typedef struct {
    kad_contact_t dial[LOG_MAX];
    uint64_t      dial_sid[LOG_MAX];
    int           dials;
    uint64_t      close_sid[LOG_MAX];
    int           closes;
    nodus_key_t   ask_id[LOG_MAX];
    nodus_key_t   ask_target[LOG_MAX];
    uint64_t      ask_sid[LOG_MAX];
    uint64_t      ask_tx[LOG_MAX];
    int           asks;
    bool          dial_fails;
    bool          send_fails;
    bool          unreadable;
    nodus_key_t   off[8];                   /* not on the role list */
    int           offs;
} fake_t;

static fake_t F;
static nodus_key_t self;

static kad_role_t f_role(void *ctx, const nodus_key_t *id) {
    const fake_t *f = ctx;
    if (f->unreadable) return KAD_ROLE_UNREADABLE;
    for (int i = 0; i < f->offs; i++)
        if (nodus_key_cmp(&f->off[i], id) == 0) return KAD_ROLE_NO;
    return KAD_ROLE_YES;
}

static int f_dial(void *ctx, const kad_contact_t *to, uint64_t sid) {
    fake_t *f = ctx;
    if (f->dials == LOG_MAX) abort();
    f->dial[f->dials] = *to;
    f->dial_sid[f->dials++] = sid;
    return f->dial_fails ? -1 : 0;
}

static void f_close(void *ctx, const nodus_key_t *id, uint64_t sid) {
    fake_t *f = ctx;
    (void)id;
    if (f->closes == LOG_MAX) abort();
    f->close_sid[f->closes++] = sid;
}

static int f_find(void *ctx, const nodus_key_t *id, uint64_t sid, uint64_t tx,
                  const nodus_key_t *target) {
    fake_t *f = ctx;
    if (f->asks == LOG_MAX) abort();
    f->ask_id[f->asks] = *id;
    f->ask_target[f->asks] = *target;
    f->ask_sid[f->asks] = sid;
    f->ask_tx[f->asks++] = tx;
    return f->send_fails ? -1 : 0;
}

static kad_routing_t *table(const kad_routing_events_t *ev) {
    kad_transport_t tp = { &F, f_role, f_dial, f_close, f_find };
    memset(&F, 0, sizeof(F));
    kad_routing_t *rt = kad_routing_new(&self, &tp, ev);
    if (!rt) {
        fprintf(stderr, "FATAL: no table\n");
        exit(1);
    }
    return rt;
}

/* ── helpers ─────────────────────────────────────────────────────────── */

/** The n-th id of a bucket (bucket below 480, n below 65536). */
static nodus_key_t id_in(int bucket, int n) {
    nodus_key_t k = self;
    k.bytes[bucket / 8] ^= (uint8_t)(0x80 >> (bucket % 8));
    k.bytes[62] ^= (uint8_t)(n >> 8);
    k.bytes[63] ^= (uint8_t)n;
    return k;
}

static kad_contact_t node(nodus_key_t id, uint32_t ip, uint16_t port) {
    kad_contact_t c;
    c.id = id;
    c.addr.ip = ip;
    c.addr.port = port;
    return c;
}

/** An address in a group of its own. */
static uint32_t own_group(int n) { return IP(80 + n / 250, n % 250, 0, 1); }

static uint64_t last_sid(void) { return F.dial_sid[F.dials - 1]; }

/** Ask an authenticated node as a lookup would, and let it answer. */
static bool ask_answer(kad_routing_t *rt, const nodus_key_t *id, uint64_t now) {
    uint64_t owner = 0, sid = 0;
    if (kad_routing_session(rt, id, &sid, NULL) != KAD_SESSION_OPEN)
        return false;
    uint64_t tx = kad_routing_ask(rt, id, &self, 7, now + KAD_REQUEST_MS, now);
    return tx && kad_routing_on_reply(rt, id, sid, tx, true, now, &owner) &&
           owner == 7;
}

/** Dial, authenticate, answer. true: it is in the table afterwards. */
static bool admit(kad_routing_t *rt, const kad_contact_t *c, uint64_t now) {
    if (kad_routing_connect(rt, &c->id, &c->addr, 1, now + KAD_REQUEST_MS,
                            now) == KAD_SESSION_DIALING)
        kad_routing_on_dial(rt, &c->id, last_sid(), true, now);
    ask_answer(rt, &c->id, now);
    return kad_routing_has(rt, &c->id);
}

/** One find-node that is never answered. */
static void let_time_out(kad_routing_t *rt, const nodus_key_t *id,
                         uint64_t now) {
    CHECK(kad_routing_ask(rt, id, &self, 7, now + KAD_REQUEST_MS, now) != 0);
    kad_routing_expire(rt, now + KAD_REQUEST_MS);
}

static uint32_t lfsr = 0x1234567;
static uint8_t noise(void) {                /* a fixed sequence */
    for (int i = 0; i < 8; i++)
        lfsr = (lfsr >> 1) ^ (0xEDB88320u & (0u - (lfsr & 1u)));
    return (uint8_t)lfsr;
}
static nodus_key_t noise_id(void) {
    nodus_key_t k;
    for (int i = 0; i < NODUS_KEY_BYTES; i++) k.bytes[i] = noise();
    return k;
}

/* ── 1. refresh targets ──────────────────────────────────────────────── */

static bool hex_eq(const nodus_key_t *k, const char *hex) {
    static const char d[] = "0123456789abcdef";
    if (strlen(hex) != 128) return false;
    for (int i = 0; i < 64; i++)
        if (hex[2 * i] != d[k->bytes[i] >> 4] ||
            hex[2 * i + 1] != d[k->bytes[i] & 15])
            return false;
    return true;
}

static void test_refresh_targets(void) {
    static const struct { int bucket; uint64_t round; const char *hex; } v[] = {
        { 0, 0x0ull,
          "ad4b41d77faf2d8043ba4e5d8c0b7c1b99e299b93beb0d928031f299d5a1b1e9"
          "d4504f5d827f4bf896d48e3d19dab37a619075fc3b9042208fc49abd328746bc" },
        { 1, 0x0ull,
          "61fd2b191eb5abf4d91723e6ab4c8c21abc8c88ad49b989164dbcd63ab7862d5"
          "0218749153d27c046cf933a0e301640d01de054adea74e2aecf7e2d5ab9cef83" },
        { 7, 0x1ull,
          "0a176d90393f189b6ae0c28f8b14f6a651954abf079d6c09f0f1c5aa8b318562"
          "597aa78d1339c4082e3c77e3fed0950142d49d27e694cb7aa935879e74c4708d" },
        { 8, 0x1ull,
          "0bb24102c93e14633a497236de2c39a7ceacc4093aeec34123c29765469bd7a9"
          "040a78b098e47646621e1c7a0466a2dd5cdb0c0f91f1e194577bacc602ddfb6e" },
        { 9, 0x102030405060708ull,
          "0b52a87b7b1c036139397992bff7f3345d65848b4c0f2ecdb7821066d05e0ab1"
          "3ff700f4cf43e582bbf58849389e54d61b45164810c738f14bc0dac6ef3c9b90" },
        { 255, 0x3ull,
          "0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6187"
          "eb2a2dc8246bc1259da3f5dadafcba4f82a6be4426756372b2c40c2aa3e52572" },
        { 256, 0x3ull,
          "0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186"
          "28d5186979afb20f567a15214abb19714c538e0ae9736e4a6098cc5d17b2ac8e" },
        { 510, 0x2ull,
          "0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186"
          "abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe23486d92b7dc0125" },
        { 511, 0x2ull,
          "0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186"
          "abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe23486d92b7dc0127" },
    };
    nodus_key_t t, u;
    int bad = 0;

    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        CHECK(kad_refresh_target(&self, v[i].bucket, v[i].round, &t) == 0);
        CHECK(hex_eq(&t, v[i].hex));
    }
    for (int b = 0; b < 512; b++)
        for (uint64_t r = 0; r < 3; r++)
            if (kad_refresh_target(&self, b, r, &t) != 0 ||
                kad_shared_prefix_len(&self, &t) != b)
                bad++;
    CHECK(bad == 0);
    kad_refresh_target(&self, 3, 0, &t);
    kad_refresh_target(&self, 3, 1, &u);
    CHECK(nodus_key_cmp(&t, &u) != 0);
    CHECK(kad_refresh_target(&self, -1, 0, &t) == -1);
    CHECK(kad_refresh_target(&self, 512, 0, &t) == -1);
}

/* ── 2. the way into the table ───────────────────────────────────────── */

static void test_entering(void) {
    kad_routing_t *rt = table(NULL);
    kad_contact_t a = node(id_in(0, 1), own_group(1), 4002);
    kad_contact_t b = node(id_in(0, 2), own_group(2), 4002);
    uint64_t owner = 99, sid, tx;

    /* candidate, authenticated, asked, answered */
    kad_routing_probe(rt, &a, 1000);
    CHECK(F.dials == 1 && nodus_key_cmp(&F.dial[0].id, &a.id) == 0 &&
          F.dial[0].addr.ip == a.addr.ip && F.dial[0].addr.port == 4002);
    CHECK(kad_routing_session(rt, &a.id, NULL, NULL) == KAD_SESSION_DIALING);
    CHECK(!kad_routing_has(rt, &a.id) && F.asks == 0);
    kad_routing_on_dial(rt, &a.id, last_sid() + 1000, true, 1010);
    CHECK(kad_routing_session(rt, &a.id, NULL, NULL) == KAD_SESSION_DIALING);
    kad_routing_on_dial(rt, &a.id, last_sid(), true, 1010);
    CHECK(kad_routing_session(rt, &a.id, &sid, NULL) == KAD_SESSION_OPEN);
    CHECK(sid == last_sid());
    CHECK(!kad_routing_has(rt, &a.id) && kad_routing_count(rt) == 0);
    CHECK(F.asks == 1 && F.ask_sid[0] == sid &&
          nodus_key_cmp(&F.ask_target[0], &a.id) == 0);
    tx = F.ask_tx[0];
    CHECK(!kad_routing_on_reply(rt, &a.id, sid, tx + 1, true, 1020, &owner));
    CHECK(!kad_routing_on_reply(rt, &a.id, sid + 1, tx, true, 1020, &owner));
    CHECK(!kad_routing_on_reply(rt, &b.id, sid, tx, true, 1020, &owner));
    CHECK(kad_routing_count(rt) == 0);
    CHECK(kad_routing_on_reply(rt, &a.id, sid, tx, true, 1020, &owner));
    CHECK(owner == 0 && kad_routing_has(rt, &a.id));
    CHECK(kad_routing_count(rt) == 1 && kad_routing_bucket_count(rt, 0) == 1);
    CHECK(!kad_routing_on_reply(rt, &a.id, sid, tx, true, 1021, &owner));

    /* an error is no answer to be admitted with */
    kad_routing_probe(rt, &b, 1100);
    kad_routing_on_dial(rt, &b.id, last_sid(), true, 1110);
    CHECK(kad_routing_on_reply(rt, &b.id, last_sid(), F.ask_tx[F.asks - 1],
                               false, 1120, &owner));
    CHECK(!kad_routing_has(rt, &b.id));
    /* its session is open: the next request of the peer only asks again */
    int dials = F.dials, asks = F.asks;
    kad_routing_on_request(rt, &b.id, b.addr.ip, 4002, 1130);
    kad_routing_on_request(rt, &b.id, b.addr.ip, 4002, 1131);
    CHECK(F.dials == dials && F.asks == asks + 1);
    kad_routing_on_reply(rt, &b.id, last_sid(), F.ask_tx[F.asks - 1], true,
                         1140, &owner);
    CHECK(kad_routing_has(rt, &b.id));
    kad_routing_free(rt);

    /* a failed dial leaves nothing */
    rt = table(NULL);
    kad_routing_probe(rt, &a, 1000);
    kad_routing_on_dial(rt, &a.id, last_sid(), false, 1010);
    CHECK(kad_routing_session(rt, &a.id, NULL, NULL) == KAD_SESSION_NONE);
    CHECK(kad_routing_next_due(rt) == UINT64_MAX);
    F.dial_fails = true;
    kad_routing_probe(rt, &a, 1000);
    CHECK(F.dials == 2 &&
          kad_routing_session(rt, &a.id, NULL, NULL) == KAD_SESSION_NONE);
    kad_routing_free(rt);

    /* off the role list: not dialled; when it leaves on the way: not admitted */
    rt = table(NULL);
    F.off[0] = a.id;
    F.offs = 1;
    kad_routing_probe(rt, &a, 1000);
    CHECK(F.dials == 0);
    F.offs = 0;
    kad_routing_probe(rt, &a, 1000);
    F.offs = 1;
    kad_routing_on_dial(rt, &a.id, last_sid(), true, 1010);
    CHECK(F.asks == 0 && F.closes == 1 && F.close_sid[0] == last_sid());
    F.offs = 0;
    kad_routing_probe(rt, &a, 1100);
    kad_routing_on_dial(rt, &a.id, last_sid(), true, 1110);
    F.offs = 1;
    CHECK(kad_routing_on_reply(rt, &a.id, last_sid(), F.ask_tx[0], true, 1120,
                               &owner));
    CHECK(!kad_routing_has(rt, &a.id) && F.closes == 2);
    F.offs = 0;
    F.unreadable = true;
    kad_routing_probe(rt, &a, 1200);
    CHECK(F.dials == 2);
    kad_routing_free(rt);
}

/* ── 3. dial back ────────────────────────────────────────────────────── */

static void test_dial_back(void) {
    kad_routing_t *rt = table(NULL);
    nodus_key_t a = id_in(4, 1);

    kad_routing_on_request(rt, &a, own_group(1), 0, 1000);  /* port unknown */
    CHECK(F.dials == 0);
    kad_routing_on_request(rt, &a, own_group(1), 4711, 1000);
    CHECK(F.dials == 1 && F.dial[0].addr.ip == own_group(1) &&
          F.dial[0].addr.port == 4711);
    kad_routing_on_request(rt, &a, own_group(1), 4711, 1001);
    kad_routing_on_request(rt, &a, own_group(1), 4712, 1002);
    CHECK(F.dials == 1);
    CHECK(!kad_routing_has(rt, &a));
    kad_routing_on_dial(rt, &a, last_sid(), true, 1010);
    uint64_t owner;
    kad_routing_on_reply(rt, &a, last_sid(), F.ask_tx[0], true, 1020, &owner);
    CHECK(kad_routing_has(rt, &a));
    kad_routing_on_request(rt, &a, own_group(9), 4711, 1030);
    kad_routing_on_request(rt, &self, own_group(9), 4711, 1030);
    CHECK(F.dials == 1 && F.asks == 1);
    kad_routing_free(rt);
}

/* ── 4. addresses of one id ──────────────────────────────────────────── */

static void test_addresses(void) {
    kad_routing_t *rt = table(NULL);
    nodus_key_t a = id_in(2, 1);
    kad_addr_t ad[5], got;
    kad_addrs_t set;

    memset(&set, 0, sizeof(set));
    for (int i = 0; i < 5; i++) {
        ad[i].ip = own_group(i);
        ad[i].port = 4002;
        CHECK(kad_addrs_add(&set, &ad[i]) == (i < 4));
    }
    CHECK(set.count == 4 && set.list[3].ip == ad[3].ip);
    set.count = 1;
    CHECK(!kad_addrs_add(&set, &ad[0]));
    got = ad[0];
    got.port = 4003;
    CHECK(kad_addrs_add(&set, &got));               /* another port         */
    got.port = 0;
    CHECK(!kad_addrs_add(&set, &got));
    got.port = 1;
    got.ip = 0;
    CHECK(!kad_addrs_add(&set, &got));

    /* one after another, in the order named, the fifth never */
    CHECK(kad_routing_connect(rt, &a, ad, 3, 4000, 1000) ==
          KAD_SESSION_DIALING);
    CHECK(kad_routing_connect(rt, &a, &ad[3], 2, 4000, 1000) ==
          KAD_SESSION_DIALING);
    CHECK(F.dials == 1);
    for (int i = 0; i < 4; i++) {
        CHECK(F.dials == i + 1 && F.dial[i].addr.ip == ad[i].ip);
        kad_routing_on_dial(rt, &a, last_sid(), false, 1000);
    }
    CHECK(F.dials == 4);
    CHECK(kad_routing_session(rt, &a, NULL, NULL) == KAD_SESSION_NONE);

    /* addresses that hang: equal shares of 3 000 ms, then given up */
    CHECK(kad_routing_connect(rt, &a, ad, 4, 13000, 10000) ==
          KAD_SESSION_DIALING);
    for (int i = 0; i < 4; i++) {
        CHECK(F.dials == 5 + i && F.closes == i);
        CHECK(kad_routing_next_due(rt) == 10750u + 750u * (unsigned)i);
        kad_routing_expire(rt, 10749u + 750u * (unsigned)i);
        CHECK(F.closes == i);
        kad_routing_expire(rt, 10750u + 750u * (unsigned)i);
    }
    CHECK(F.closes == 4 && F.dials == 8);
    CHECK(kad_routing_session(rt, &a, NULL, NULL) == KAD_SESSION_NONE);

    /* a second address named while the first hangs shortens the first */
    kad_routing_connect(rt, &a, &ad[0], 1, 23000, 20000);
    CHECK(kad_routing_next_due(rt) == 23000);
    kad_routing_connect(rt, &a, &ad[1], 1, 23000, 21000);
    CHECK(kad_routing_next_due(rt) == 22000);
    kad_routing_expire(rt, 22000);
    CHECK(F.dial[F.dials - 1].addr.ip == ad[1].ip);
    uint64_t late = F.dial_sid[F.dials - 2];
    kad_routing_on_dial(rt, &a, late, true, 22100);     /* given up: ignored */
    CHECK(kad_routing_session(rt, &a, NULL, NULL) == KAD_SESSION_DIALING);
    kad_routing_on_dial(rt, &a, last_sid(), true, 22200);
    CHECK(kad_routing_session(rt, &a, NULL, &got) == KAD_SESSION_OPEN &&
          got.ip == ad[1].ip);

    /* a proven address is not replaced by a named one */
    CHECK(ask_answer(rt, &a, 22300) && kad_routing_has(rt, &a));
    CHECK(kad_routing_connect(rt, &a, &ad[2], 1, 26000, 23000) ==
          KAD_SESSION_OPEN);
    kad_routing_on_closed(rt, &a, last_sid(), 23000);
    CHECK(kad_routing_connect(rt, &a, &ad[2], 1, 26000, 23000) ==
          KAD_SESSION_DIALING);
    CHECK(F.dial[F.dials - 1].addr.ip == ad[1].ip);
    kad_contact_t c;
    CHECK(kad_routing_closest(rt, &a, NULL, &c, 1) == 1 &&
          c.addr.ip == ad[1].ip);
    kad_routing_free(rt);
}

/* ── 5. full bucket ──────────────────────────────────────────────────── */

static void test_full_bucket(void) {
    kad_routing_t *rt = table(NULL);
    kad_contact_t c[9];

    for (int i = 0; i < 9; i++)
        c[i] = node(id_in(3, i), own_group(i), 4002);
    for (int i = 0; i < 8; i++)
        CHECK(admit(rt, &c[i], 1000));
    CHECK(kad_routing_bucket_count(rt, 3) == 8);

    int dials = F.dials;
    kad_routing_probe(rt, &c[8], 2000);         /* no room: not even dialled */
    CHECK(F.dials == dials);
    CHECK(!admit(rt, &c[8], 2000));             /* answered a lookup         */
    for (int i = 0; i < 8; i++)
        CHECK(kad_routing_has(rt, &c[i].id));
    CHECK(kad_routing_count(rt) == 8);

    kad_contact_t other = node(id_in(5, 1), own_group(20), 4002);
    CHECK(admit(rt, &other, 2000));             /* another bucket has room   */

    let_time_out(rt, &c[2].id, 3000);
    let_time_out(rt, &c[2].id, 7000);
    CHECK(!kad_routing_has(rt, &c[2].id));
    CHECK(ask_answer(rt, &c[8].id, 11000) && kad_routing_has(rt, &c[8].id));
    CHECK(kad_routing_bucket_count(rt, 3) == 8);
    kad_routing_free(rt);
}

/* ── 6. address groups ───────────────────────────────────────────────── */

static void test_group_of(void) {
    static const struct { uint32_t ip; bool counted; uint32_t group; } v[] = {
        /* the eight /8 networks, first and last address, and neighbours */
        { IP(11, 255, 255, 255), true, IP(11, 255, 0, 0) },
        { IP(12, 0, 0, 0),       true, IP(12, 0, 0, 0) },
        { IP(12, 255, 255, 255), true, IP(12, 0, 0, 0) },
        { IP(13, 0, 0, 0),       true, IP(13, 0, 0, 0) },
        { IP(13, 1, 0, 0),       true, IP(13, 1, 0, 0) },
        { IP(16, 255, 1, 1),     true, IP(16, 255, 0, 0) },
        { IP(17, 0, 0, 0),       true, IP(17, 0, 0, 0) },
        { IP(17, 255, 255, 255), true, IP(17, 0, 0, 0) },
        { IP(18, 3, 1, 1),       true, IP(18, 3, 0, 0) },
        { IP(19, 0, 0, 0),       true, IP(19, 0, 0, 0) },
        { IP(19, 255, 255, 255), true, IP(19, 0, 0, 0) },
        { IP(20, 5, 1, 1),       true, IP(20, 5, 0, 0) },
        { IP(37, 255, 1, 1),     true, IP(37, 255, 0, 0) },
        { IP(38, 0, 0, 0),       true, IP(38, 0, 0, 0) },
        { IP(38, 255, 255, 255), true, IP(38, 0, 0, 0) },
        { IP(39, 6, 1, 1),       true, IP(39, 6, 0, 0) },
        { IP(47, 255, 1, 1),     true, IP(47, 255, 0, 0) },
        { IP(48, 0, 0, 0),       true, IP(48, 0, 0, 0) },
        { IP(48, 255, 255, 255), true, IP(48, 0, 0, 0) },
        { IP(49, 7, 1, 1),       true, IP(49, 7, 0, 0) },
        { IP(52, 255, 1, 1),     true, IP(52, 255, 0, 0) },
        { IP(53, 0, 0, 0),       true, IP(53, 0, 0, 0) },
        { IP(53, 255, 255, 255), true, IP(53, 0, 0, 0) },
        { IP(54, 8, 1, 1),       true, IP(54, 8, 0, 0) },
        { IP(55, 255, 1, 1),     true, IP(55, 255, 0, 0) },
        { IP(56, 0, 0, 0),       true, IP(56, 0, 0, 0) },
        { IP(56, 255, 255, 255), true, IP(56, 0, 0, 0) },
        { IP(57, 9, 1, 1),       true, IP(57, 9, 0, 0) },
        { IP(72, 255, 1, 1),     true, IP(72, 255, 0, 0) },
        { IP(73, 0, 0, 0),       true, IP(73, 0, 0, 0) },
        { IP(73, 255, 255, 255), true, IP(73, 0, 0, 0) },
        { IP(74, 10, 1, 1),      true, IP(74, 10, 0, 0) },
        /* loopback and private, first and last address, and just outside */
        { IP(9, 255, 255, 255),  true, IP(9, 255, 0, 0) },
        { IP(10, 0, 0, 0),       false, 0 },
        { IP(10, 255, 255, 255), false, 0 },
        { IP(11, 0, 0, 0),       true, IP(11, 0, 0, 0) },
        { IP(126, 255, 255, 255), true, IP(126, 255, 0, 0) },
        { IP(127, 0, 0, 0),      false, 0 },
        { IP(127, 255, 255, 255), false, 0 },
        { IP(128, 0, 0, 0),      true, IP(128, 0, 0, 0) },
        { IP(172, 15, 255, 255), true, IP(172, 15, 0, 0) },
        { IP(172, 16, 0, 0),     false, 0 },
        { IP(172, 31, 255, 255), false, 0 },
        { IP(172, 32, 0, 0),     true, IP(172, 32, 0, 0) },
        { IP(192, 167, 255, 255), true, IP(192, 167, 0, 0) },
        { IP(192, 168, 0, 0),    false, 0 },
        { IP(192, 168, 255, 255), false, 0 },
        { IP(192, 169, 0, 0),    true, IP(192, 169, 0, 0) },
    };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        uint32_t g = 0;
        bool counted = kad_addr_group(v[i].ip, &g);
        CHECK(counted == v[i].counted && g == v[i].group);
        if (counted != v[i].counted || g != v[i].group)
            printf("    at %u.%u.x\n", v[i].ip >> 24, (v[i].ip >> 16) & 255);
    }
}

/** Do contacts with these addresses, one per bucket from 0 on, all get in. */
static int admitted(const uint32_t *ips, int n, bool one_bucket) {
    kad_routing_t *rt = table(NULL);
    int in = 0;
    for (int i = 0; i < n; i++) {
        kad_contact_t c = node(id_in(one_bucket ? 6 : i, i), ips[i],
                               (uint16_t)(4002 + i));
        if (admit(rt, &c, 1000)) in++;
    }
    kad_routing_free(rt);
    return in;
}

static void test_group_limits(void) {
    static const uint8_t old8[] = { 12, 17, 19, 38, 48, 56, 73, 53 };
    kad_routing_t *rt = table(NULL);
    kad_contact_t c[5];

    /* table: three of a group, the fourth not, until one leaves */
    for (int i = 0; i < 4; i++)
        c[i] = node(id_in(i, i), IP(91, 7, i, 1), 4002);
    for (int i = 0; i < 3; i++)
        CHECK(admit(rt, &c[i], 1000));
    int dials = F.dials;
    kad_routing_probe(rt, &c[3], 1000);
    CHECK(F.dials == dials);
    CHECK(!admit(rt, &c[3], 1000) && kad_routing_count(rt) == 3);
    c[4] = node(id_in(9, 1), IP(91, 8, 0, 1), 4002);
    CHECK(admit(rt, &c[4], 1000));              /* the next group            */
    let_time_out(rt, &c[1].id, 2000);
    let_time_out(rt, &c[1].id, 6000);
    CHECK(!kad_routing_has(rt, &c[1].id));
    CHECK(ask_answer(rt, &c[3].id, 10000) && kad_routing_has(rt, &c[3].id));
    kad_routing_free(rt);

    /* bucket: two of a group, the third not; another bucket takes it */
    rt = table(NULL);
    for (int i = 0; i < 3; i++)
        c[i] = node(id_in(6, i), IP(91, 7, i, 1), 4002);
    c[3] = node(id_in(7, 0), IP(91, 7, 3, 1), 4002);
    CHECK(admit(rt, &c[0], 1000) && admit(rt, &c[1], 1000));
    CHECK(!admit(rt, &c[2], 1000));
    CHECK(admit(rt, &c[3], 1000));
    CHECK(kad_routing_bucket_count(rt, 6) == 2);
    kad_routing_free(rt);

    /* the /8 networks: four different /16 are still one group */
    for (int n = 0; n < 8; n++) {
        uint32_t in8[4], next[4];
        for (int i = 0; i < 4; i++) {
            in8[i] = IP(old8[n], 10 * i, 0, 1);
            next[i] = IP(old8[n] + 1, 10 * i, 0, 1);
        }
        CHECK(admitted(in8, 4, false) == 3);
        CHECK(admitted(in8, 4, true) == 2);
        CHECK(admitted(next, 4, false) == 4);
    }

    /* not public: only the bucket's 8 places limit them */
    static const uint32_t local[4] = { IP(127, 0, 0, 1), IP(10, 1, 1, 1),
                                       IP(172, 16, 1, 1), IP(192, 168, 0, 9) };
    for (int k = 0; k < 4; k++) {
        uint32_t ips[9];
        for (int i = 0; i < 9; i++) ips[i] = local[k];
        CHECK(admitted(ips, 9, false) == 9);
        CHECK(admitted(ips, 9, true) == 8);
    }
}

static void test_answer_filter(void) {
    kad_contact_t a[8], b[8];

    for (int i = 0; i < 8; i++)
        a[i] = node(id_in(i, i), own_group(i), 4002);
    a[1].addr.ip = IP(91, 7, 1, 1);
    a[3].addr.ip = IP(91, 7, 2, 1);
    a[6].addr.ip = IP(91, 7, 3, 1);
    memcpy(b, a, sizeof(a));
    CHECK(kad_answer_filter(b, 8) == 8);                /* three: all stay   */
    CHECK(nodus_key_cmp(&b[6].id, &a[6].id) == 0 && b[6].addr.port == 4002);

    a[7].addr.ip = IP(91, 7, 4, 1);
    memcpy(b, a, sizeof(a));
    CHECK(kad_answer_filter(b, 8) == 4);                /* four: all go      */
    CHECK(nodus_key_cmp(&b[0].id, &a[0].id) == 0 &&
          nodus_key_cmp(&b[1].id, &a[2].id) == 0 &&
          nodus_key_cmp(&b[2].id, &a[4].id) == 0 &&
          nodus_key_cmp(&b[3].id, &a[5].id) == 0);

    for (int i = 0; i < 8; i++)                         /* two groups of 4   */
        b[i] = node(id_in(i, i), IP(i % 2 ? 12 : 91, i % 2 ? i : 7, 0, 1), 1);
    CHECK(kad_answer_filter(b, 8) == 0);
    for (int i = 0; i < 8; i++)
        b[i] = node(id_in(i, i), IP(127, 0, 0, 1), (uint16_t)(1 + i));
    CHECK(kad_answer_filter(b, 8) == 8);
    CHECK(kad_answer_filter(b, 0) == 0);
}

/* ── 7. removal ──────────────────────────────────────────────────────── */

static void test_removal(void) {
    kad_routing_t *rt = table(NULL);
    kad_contact_t a = node(id_in(1, 1), own_group(1), 4002);
    uint64_t owner;

    /* closed: one redial at once, in the table meanwhile; it works */
    CHECK(admit(rt, &a, 1000));
    uint64_t old = last_sid();
    int dials = F.dials;
    kad_routing_on_closed(rt, &a.id, old, 2000);
    CHECK(F.dials == dials + 1 && F.dial[dials].addr.ip == a.addr.ip);
    CHECK(kad_routing_has(rt, &a.id));
    kad_routing_on_closed(rt, &a.id, old, 2001);        /* told twice        */
    CHECK(F.dials == dials + 1);
    kad_routing_on_dial(rt, &a.id, last_sid(), true, 2050);
    CHECK(kad_routing_has(rt, &a.id));
    kad_routing_on_closed(rt, &a.id, old, 2051);        /* the old session   */
    CHECK(kad_routing_session(rt, &a.id, NULL, NULL) == KAD_SESSION_OPEN);

    /* closed again long after: another redial; it fails */
    kad_routing_on_closed(rt, &a.id, last_sid(), 200000);
    CHECK(F.dials == dials + 2 && kad_routing_has(rt, &a.id));
    kad_routing_on_dial(rt, &a.id, last_sid(), false, 200050);
    CHECK(!kad_routing_has(rt, &a.id) && F.dials == dials + 2);

    /* the redial hangs */
    CHECK(admit(rt, &a, 300000));
    kad_routing_on_closed(rt, &a.id, last_sid(), 301000);
    CHECK(kad_routing_next_due(rt) == 304000);
    kad_routing_expire(rt, 303999);
    CHECK(kad_routing_has(rt, &a.id));
    int closes = F.closes;
    kad_routing_expire(rt, 304000);
    CHECK(!kad_routing_has(rt, &a.id) && F.closes == closes + 1 &&
          F.close_sid[closes] == last_sid());

    /* the redial fails at once */
    CHECK(admit(rt, &a, 310000));
    F.dial_fails = true;
    kad_routing_on_closed(rt, &a.id, last_sid(), 311000);
    CHECK(!kad_routing_has(rt, &a.id));
    F.dial_fails = false;

    /* accepts and closes: the second time ends it; an answer between counts */
    CHECK(admit(rt, &a, 320000));
    kad_routing_on_closed(rt, &a.id, last_sid(), 321000);
    kad_routing_on_dial(rt, &a.id, last_sid(), true, 321010);
    CHECK(ask_answer(rt, &a.id, 321020));
    kad_routing_on_closed(rt, &a.id, last_sid(), 321030);
    CHECK(kad_routing_has(rt, &a.id));
    kad_routing_on_dial(rt, &a.id, last_sid(), true, 321040);
    dials = F.dials;
    kad_routing_on_closed(rt, &a.id, last_sid(), 321050);
    CHECK(!kad_routing_has(rt, &a.id) && F.dials == dials);

    /* time-outs: two in a row */
    CHECK(admit(rt, &a, 400000));
    let_time_out(rt, &a.id, 401000);
    CHECK(kad_routing_has(rt, &a.id));
    CHECK(ask_answer(rt, &a.id, 405000));
    let_time_out(rt, &a.id, 406000);
    CHECK(kad_routing_has(rt, &a.id));
    uint64_t tx = kad_routing_ask(rt, &a.id, &self, 7, 413000, 410000);
    CHECK(kad_routing_on_reply(rt, &a.id, last_sid(), tx, false, 410010,
                               &owner));                /* "busy"            */
    let_time_out(rt, &a.id, 411000);
    CHECK(kad_routing_has(rt, &a.id));
    kad_routing_peer_answered(rt, &a.id);               /* a store, say      */
    kad_routing_peer_timed_out(rt, &a.id);
    CHECK(kad_routing_has(rt, &a.id));
    let_time_out(rt, &a.id, 415000);
    CHECK(!kad_routing_has(rt, &a.id));

    /* requests end with their session and are no time-outs */
    CHECK(admit(rt, &a, 500000));
    tx = kad_routing_ask(rt, &a.id, &self, 7, 503000, 500000);
    uint64_t tx2 = kad_routing_ask(rt, &a.id, &self, 8, 503000, 500000);
    CHECK(kad_routing_asked(rt, tx) && kad_routing_asked(rt, tx2));
    kad_routing_on_closed(rt, &a.id, last_sid(), 500100);
    CHECK(!kad_routing_asked(rt, tx) && !kad_routing_asked(rt, tx2));
    kad_routing_on_dial(rt, &a.id, last_sid(), true, 500200);
    kad_routing_expire(rt, 503000);
    CHECK(kad_routing_has(rt, &a.id));

    /* a session that breaks on sending is a closed one */
    F.send_fails = true;
    dials = F.dials;
    CHECK(kad_routing_ask(rt, &a.id, &self, 7, 603000, 600000) == 0);
    CHECK(F.dials == dials + 1 && kad_routing_has(rt, &a.id));
    kad_routing_free(rt);
}

/* ── 8. role list ────────────────────────────────────────────────────── */

static void test_role_list(void) {
    kad_routing_t *rt = table(NULL);
    kad_contact_t a = node(id_in(1, 1), own_group(1), 4002);
    kad_contact_t b = node(id_in(1, 2), own_group(2), 4002);
    kad_contact_t out[8];

    CHECK(admit(rt, &a, 1000));
    uint64_t sid_a = last_sid();
    CHECK(admit(rt, &b, 1000));
    uint64_t sid_b = last_sid();
    CHECK(kad_routing_closest(rt, &a.id, NULL, out, 8) == 2);

    F.off[0] = a.id;
    F.offs = 1;
    CHECK(kad_routing_closest(rt, &a.id, NULL, out, 8) == 1 &&
          nodus_key_cmp(&out[0].id, &b.id) == 0);
    int closes = F.closes;
    kad_routing_role_list_changed(rt, 2000);
    CHECK(!kad_routing_has(rt, &a.id) && kad_routing_has(rt, &b.id));
    CHECK(F.closes == closes + 1 && F.close_sid[closes] == sid_a);
    CHECK(kad_routing_connect(rt, &a.id, &a.addr, 1, 5000, 2000) ==
          KAD_SESSION_NONE);

    /* cannot be read: nobody goes, nobody is dialled; later the redial */
    F.unreadable = true;
    kad_routing_role_list_changed(rt, 3000);
    CHECK(kad_routing_has(rt, &b.id));
    int dials = F.dials;
    kad_routing_on_closed(rt, &b.id, sid_b, 3000);
    CHECK(kad_routing_has(rt, &b.id) && F.dials == dials);
    CHECK(kad_routing_connect(rt, &b.id, NULL, 0, 6000, 3000) ==
          KAD_SESSION_NONE);
    CHECK(kad_routing_has(rt, &b.id));
    F.unreadable = false;
    kad_routing_role_list_changed(rt, 4000);
    CHECK(F.dials == dials + 1 && kad_routing_has(rt, &b.id));

    /* leaves while its redial is on the way */
    F.off[1] = b.id;
    F.offs = 2;
    kad_routing_role_list_changed(rt, 4100);
    CHECK(!kad_routing_has(rt, &b.id) && kad_routing_count(rt) == 0);
    kad_routing_on_dial(rt, &b.id, last_sid(), true, 4200);
    CHECK(kad_routing_session(rt, &b.id, NULL, NULL) == KAD_SESSION_NONE);
    kad_routing_free(rt);

    /* a probe whose session opens while the list cannot be read is not asked;
     * it is asked when the list can be read, once */
    rt = table(NULL);
    kad_routing_probe(rt, &a, 1000);
    F.unreadable = true;
    kad_routing_on_dial(rt, &a.id, last_sid(), true, 1100);
    CHECK(F.asks == 0);
    kad_routing_role_list_changed(rt, 1200);
    CHECK(F.asks == 0);
    F.unreadable = false;
    kad_routing_role_list_changed(rt, 1300);
    kad_routing_role_list_changed(rt, 1400);
    CHECK(F.asks == 1);
    uint64_t owner = 1;
    CHECK(F.asks == 1 && kad_routing_on_reply(rt, &a.id, last_sid(),
                                              F.ask_tx[0], true, 1500, &owner));
    CHECK(owner == 0 && kad_routing_has(rt, &a.id));
    kad_routing_free(rt);
}

/* ── 9. closest ──────────────────────────────────────────────────────── */

static const nodus_key_t *sort_target;
static int by_distance(const void *a, const void *b) {
    return kad_distance_cmp(sort_target, a, b);
}

static void test_closest(void) {
    kad_routing_t *rt = table(NULL);
    static nodus_key_t in[64], sorted[64];
    kad_contact_t out[20];
    int n = 0, bad = 0;

    for (int i = 0; i < 200 && n < 40; i++) {
        kad_contact_t c = node(noise_id(), own_group(i), 4002);
        if (admit(rt, &c, 1000))
            in[n++] = c.id;
    }
    CHECK(n > 15 && kad_routing_count(rt) == (size_t)n);

    static const size_t caps[] = { 1, 7, 8, 20 };
    for (int k = 0; k < 200; k++) {
        nodus_key_t t = noise_id();
        const nodus_key_t *asker = k % 2 ? &in[k % n] : NULL;
        int m = 0;
        for (int i = 0; i < n; i++)
            if (&in[i] != asker) sorted[m++] = in[i];
        sort_target = &t;
        qsort(sorted, (size_t)m, sizeof(sorted[0]), by_distance);
        size_t cap = caps[k % 4];
        size_t want = (size_t)m < cap ? (size_t)m : cap;
        if (kad_routing_closest(rt, &t, asker, out, cap) != want) bad++;
        for (size_t i = 0; i < want; i++)
            if (nodus_key_cmp(&out[i].id, &sorted[i]) != 0) bad++;
    }
    CHECK(bad == 0);
    CHECK(kad_routing_closest(rt, &self, NULL, out, 1) == 1 &&
          nodus_key_cmp(&out[0].id, &self) != 0);
    kad_routing_free(rt);
}

/* ── 10. refresh ─────────────────────────────────────────────────────── */

/** The round's targets must be this node's id and then these buckets. */
static bool round_is(kad_routing_t *rt, uint64_t n, const int *buckets,
                     int count) {
    nodus_key_t t, want;
    if (kad_routing_refresh_next(rt, &t) != 1 || nodus_key_cmp(&t, &self) != 0)
        return false;
    for (int i = 0; i < count; i++) {
        if (kad_routing_refresh_next(rt, &t) != 1) return false;
        if (kad_refresh_target(&self, buckets[i], n, &want) != 0) return false;
        if (nodus_key_cmp(&t, &want) != 0) return false;
    }
    return kad_routing_refresh_next(rt, &t) == 0;
}

static void test_refresh(void) {
    kad_routing_t *rt = table(NULL);
    nodus_key_t t;
    uint64_t now = 5000;

    CHECK(kad_routing_refresh_next(rt, &t) == 0);
    CHECK(kad_routing_refresh_begin(rt, now));
    CHECK(round_is(rt, 0, NULL, 0));                    /* empty table       */
    CHECK(!kad_routing_refresh_begin(rt, now));
    CHECK(!kad_routing_refresh_begin(rt, now + MIN10 - 1));

    /* three contacts in one bucket are one lookup */
    static const int at[] = { 0, 0, 0, 5, 9 };
    for (int i = 0; i < 5; i++) {
        kad_contact_t c = node(id_in(at[i], i), own_group(i), 4002);
        CHECK(admit(rt, &c, now));
    }
    now += MIN10;
    CHECK(kad_routing_refresh_begin(rt, now));
    CHECK(round_is(rt, 1, (const int[]){ 0, 5, 9 }, 3));

    /* a lookup in bucket 5 less than 10 minutes ago, one in 9 just 10 ago */
    t = id_in(9, 77);
    kad_routing_note_lookup(rt, &t, now);
    t = id_in(5, 77);
    kad_routing_note_lookup(rt, &t, now + 1);
    kad_routing_note_lookup(rt, &self, now + 1);
    now += MIN10;
    CHECK(kad_routing_refresh_begin(rt, now));
    CHECK(round_is(rt, 2, (const int[]){ 0, 9 }, 2));

    /* a round not taken to its end does not add to the next */
    now += MIN10;
    CHECK(kad_routing_refresh_begin(rt, now));
    CHECK(kad_routing_refresh_next(rt, &t) == 1);
    now += MIN10;
    CHECK(kad_routing_refresh_begin(rt, now));
    CHECK(round_is(rt, 4, (const int[]){ 0, 5, 9 }, 3));
    kad_routing_free(rt);
}

/* ── 11. new contact, transfer ───────────────────────────────────────── */

static struct {
    int           calls;
    kad_contact_t contact;
    nodus_key_t   before[64];
    size_t        count;
} seen;

static void on_entered(void *ctx, const kad_entered_t *ev) {
    CHECK(ctx == &seen);
    seen.calls++;
    seen.contact = ev->contact;
    seen.count = ev->before_count;
    CHECK(ev->before_count <= 64);
    if (ev->before_count <= 64)
        memcpy(seen.before, ev->before,
               ev->before_count * sizeof(seen.before[0]));
}

static void test_entered(void) {
    kad_routing_events_t ev = { &seen, on_entered };
    memset(&seen, 0, sizeof(seen));
    kad_routing_t *rt = table(&ev);
    kad_contact_t c[4];

    for (int i = 0; i < 4; i++) {
        c[i] = node(id_in(i, i), own_group(i), 4002);
        CHECK(admit(rt, &c[i], 1000));
        CHECK(seen.calls == i + 1 && seen.count == (size_t)i);
        CHECK(nodus_key_cmp(&seen.contact.id, &c[i].id) == 0 &&
              seen.contact.addr.ip == c[i].addr.ip);
        for (int j = 0; j < i; j++) {
            bool there = false;
            for (size_t k = 0; k < seen.count; k++)
                if (nodus_key_cmp(&seen.before[k], &c[j].id) == 0) there = true;
            CHECK(there);
        }
    }
    CHECK(ask_answer(rt, &c[0].id, 2000) && seen.calls == 4);   /* not new   */
    kad_routing_free(rt);

    /* by definition: this node first of all known before; newcomer among the
     * first 8 of all known now */
    int due = 0, bad = 0;
    for (int k = 0; k < 4000; k++) {
        static nodus_key_t all[42];
        int n = k % 40;
        nodus_key_t key = noise_id();
        for (int i = 0; i < n; i++) all[i] = noise_id();
        /* every second time this node is made the closest but for luck */
        nodus_key_t me = noise_id(), newcomer = noise_id();
        if (k % 2) {
            me = key;
            me.bytes[k % 3] ^= 0x10;
        }
        if (k % 4 == 1) {
            newcomer = key;
            newcomer.bytes[1] ^= 0x20;
        }
        bool first = true;
        for (int i = 0; i < n; i++)
            if (kad_distance_cmp(&key, &all[i], &me) < 0) first = false;
        bool got = kad_transfer_due(&me, all, (size_t)n, &newcomer, &key);
        all[n] = me;
        all[n + 1] = newcomer;
        sort_target = &key;
        qsort(all, (size_t)n + 2, sizeof(all[0]), by_distance);
        bool near8 = false;
        for (int i = 0; i < n + 2 && i < 8; i++)
            if (nodus_key_cmp(&all[i], &newcomer) == 0) near8 = true;
        if (got != (first && near8)) bad++;
        if (got) due++;
    }
    CHECK(bad == 0);
    CHECK(due > 100 && due < 3900);
}

/* ── 12. bounds ──────────────────────────────────────────────────────── */

static void test_bounds(void) {
    kad_routing_t *rt = table(NULL);
    kad_contact_t a = node(id_in(1, 1), own_group(1), 4002);
    uint64_t first = 0, tx = 0;

    CHECK(admit(rt, &a, 1000));
    for (int i = 0; i < KAD_REQUESTS_MAX; i++) {
        tx = kad_routing_ask(rt, &a.id, &self, i == 0 ? 7 : 8,
                             4000 + (uint64_t)i, 1000);
        if (i == 0) first = tx;
    }
    CHECK(tx != 0);
    CHECK(kad_routing_ask(rt, &a.id, &self, 9, 9000, 1000) == 0);
    kad_routing_disown(rt, 7);
    CHECK(kad_routing_asked(rt, first));
    CHECK(kad_routing_ask(rt, &a.id, &self, 9, 9000, 1000) != 0);
    CHECK(!kad_routing_asked(rt, first) && kad_routing_asked(rt, tx));
    kad_routing_free(rt);

    rt = table(NULL);
    int bad = 0;
    for (int i = 0; i < KAD_NODES_MAX; i++) {
        kad_contact_t c = node(id_in(i % 400, i), own_group(i), 4002);
        if (kad_routing_connect(rt, &c.id, &c.addr, 1, 4000, 1000) !=
            KAD_SESSION_DIALING)
            bad++;
    }
    CHECK(bad == 0);
    kad_contact_t more = node(id_in(450, 9), own_group(9), 4002);
    CHECK(kad_routing_connect(rt, &more.id, &more.addr, 1, 4000, 1000) ==
          KAD_SESSION_NONE);
    F.off[0] = id_in(17, 17);
    F.offs = 1;
    CHECK(kad_routing_connect(rt, &more.id, &more.addr, 1, 4000, 1000) ==
          KAD_SESSION_DIALING);
    CHECK(kad_routing_session(rt, &F.off[0], NULL, NULL) == KAD_SESSION_NONE);
    kad_routing_free(rt);

    kad_transport_t none;
    memset(&none, 0, sizeof(none));
    CHECK(kad_routing_new(&self, &none, NULL) == NULL);
    CHECK(kad_routing_new(NULL, &none, NULL) == NULL);
}

static void run(const char *name, void (*fn)(void)) {
    int c0 = checks, f0 = failed;
    fn();
    printf("  %-44s %s (%d checks)\n", name, failed == f0 ? "PASS" : "FAIL",
           checks - c0);
}

int main(void) {
    for (int i = 0; i < NODUS_KEY_BYTES; i++)
        self.bytes[i] = (uint8_t)(37 * i + 11);

    printf("=== DHT routing table ===\n");
    run("refresh targets", test_refresh_targets);
    run("the way into the table", test_entering);
    run("dial back", test_dial_back);
    run("addresses of one id", test_addresses);
    run("full bucket", test_full_bucket);
    run("address group of an address", test_group_of);
    run("address group limits", test_group_limits);
    run("address groups in an answer", test_answer_filter);
    run("removal", test_removal);
    run("role list", test_role_list);
    run("closest contacts", test_closest);
    run("refresh rounds", test_refresh);
    run("new contact, transfer", test_entered);
    run("bounds", test_bounds);
    printf("\n%d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
