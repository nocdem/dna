/**
 * Nodus — DHT node (src/kad/kad_node*.c): the coordinator, the holder's side, the
 * session rule and the load limits, on the simulated network. Test T5, the
 * kad_node part of T8 and of T13 of
 * docs/plans/approved/2026-12-22-new-dht-kademlia.md.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 * One network of 12 nodes; a record's 8 holders are found by brute force, and the
 * holders are scripted (a hook answers in the place of the node).
 *  1. Store: for 0 to 8 holders that store, NOT STORED only at 0, otherwise STORED
 *     with the exact count; the reason is the lowest code received whichever
 *     holders sent which; silent holders give "busy"; NOT STORED is repeated
 *     cleanly; a node in the closest set stores its own copy, one outside keeps
 *     none (W1).
 *  2. STALE names the best of several newer versions whichever holders have them,
 *     and that version then reaches exactly the holders that did not show it; the
 *     same in either order when only one of the versions finds room (L25). A
 *     NEWER with another key, another writer, a lower number or a bad signature is
 *     no answer.
 *  3. Read of one record: for 0 to 8 "nothing", EMPTY from 5 on, else
 *     UNAVAILABLE; one holder with the record is enough for FOUND; the best
 *     version wins; "could not read" and "busy" are not usable; entry correction
 *     reaches exactly the holders that returned an older version or nothing.
 *  4. The two worked cases of 4.7 end EMPTY although copies exist. They are
 *     printed: it is the accepted limit.
 *  5. After a CUT lookup a read is UNAVAILABLE and a store NOT STORED, "lookup
 *     cut", and not one store, get or offer was sent.
 *  6. Pages of an OPEN key against the union of what the holders have: holders
 *     that all differ, 32 MiB in all with entries of 4 MiB: every page is within
 *     2 MiB or one entry, in order, passes no writer, and together they are the
 *     union with the best version of each writer.
 *  7. The same with 3 of 8 holders that send, on every page, each kind of invalid
 *     page: the pages still are the union of the other five. With 4 of them the
 *     page is UNAVAILABLE.
 *  8. A holder whose store changed between a page and its continuation costs its
 *     answer for that page only.
 *  9. Records that expired by the reader's clock only, beside live ones: they
 *     alone are left out, the holder stays usable. Up to 3 holders that send
 *     nothing but such entries, page after page, do not keep the reader from the
 *     live entry behind them.
 * 10. A record that waits for the chain-name answer holds up nothing else; the
 *     three answers of the chain and none at all; 32 of them on one session make a
 *     33rd DHT request "busy", and other frames on that session still pass.
 * 11. Session rule 7.6: frames of the old methods and unknown ones leave the
 *     session open, one that does not decode closes it.
 * 12. L23, L24, L25, L28 and the room for stores at their borders; a client that
 *     is gone: its running and its waiting store are carried out; every
 *     reservation is given back.
 * 13. T13: a client that reads as fast as it can, with a second connection of the
 *     same identity, against 20 others: every request of the others is answered
 *     with its record, the memory reserved for answers stays within L25, the
 *     republish and maintenance that fall due meanwhile are done, and what is too
 *     much is "busy" without a lookup. Prints the rates.
 *
 * ── BUILD FLAGS / ENVIRONMENT ───────────────────────────────────────────
 * None needed. KAD_T13_SECONDS: simulated length of the load of 13, default 780
 * (it must pass the 600 s of the largest offset to be asserted in full; a shorter
 * one asserts less and says so). Production constants throughout. Also to be run
 * in an ASan/UBSan build: every frame is handed over in a buffer of exactly its
 * length and freed after the call.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 * Nothing; a killed run leaves /tmp/kad_net_XXXXXX.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The simulated network has no bandwidth and no CPU time: byte and count bounds
 *    are proven, latencies are not. A slow client is not modelled: results are
 *    handed to the owner at once.
 *  - A lie the hooks do not tell is not tested. The liars hold no entry that no
 *    honest holder has, so that "the union" is defined; what such entries do is
 *    case 6 with honest holders.
 *  - The oracle of the pages (sort by writer, best by kad_record_cmp) shares the
 *    selection rule with the code; test_kad_record tests that rule.
 *  - That the owner (P5) reports sessions and frames as kad_net does is for the
 *    test of the integration.
 */

#include "kad_net.h"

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

#define NODES 12
#define SOON  (KAD_NET_WALL + 20 * KAD_NET_DAY)     /* an end all take      */

static kad_net_t *net;
static int caller, called, caller2;     /* two nodes with a session to a third */

static void *xalloc(size_t n) {
    void *p = calloc(1, n ? n : 1);
    if (!p) {
        fprintf(stderr, "FATAL: out of memory\n");
        exit(1);
    }
    return p;
}

/* ── scripted holders ────────────────────────────────────────────────── */

typedef enum {
    HONEST = 0,
    SILENT,
    BUSY,
    REFUSE,                     /* stores: REFUSED with `reason`            */
    NEWER,                      /* stores: NEWER with `newer`               */
    NOTHING,                    /* gets                                     */
    UNREADABLE,                 /* gets                                     */
    LIE                         /* gets: a page spoiled by `lie`            */
} act_t;

typedef enum {
    EMPTY_MORE = 0, REPEATED, UNORDERED, NOT_FULL, OVERSIZED, BAD_SIGNATURE,
    OTHER_KEY, NO_RECORDS,      /* up to here: invalid in themselves        */
    WRONG_NEXT, BEFORE_CURSOR, HUGE_NEXT, LIES
} lie_t;
#define LIES_INVALID (NO_RECORDS + 1)

typedef struct {
    act_t       store, get;
    uint8_t       reason;
    const krec_t *newer;
    lie_t         lie;
    const krec_t *alien;
    void        (*before_rest)(int node);   /* when it is asked on          */

    int           stores, gets, rests;      /* seen                         */
    nodus_key_t   last_stored;
} script_t;

static script_t    script[NODES];
static nodus_key_t watched;     /* the scripts and their counts are for this
                                 * key; the records of earlier cases are kept
                                 * up by the honest nodes meanwhile          */

static void reply_page(int node, const kad_session_ref_t *s, uint64_t t,
                       const kad_want_t *want, const script_t *sc) {
    kad_store_page_t page;
    kad_record_t spoiled;
    const nodus_key_t *after = want->has_after ? &want->after : NULL;
    uint64_t budget = want->budget;

    if (sc->lie == OVERSIZED)
        budget = budget * 2;
    if (sc->lie == BEFORE_CURSOR)
        after = NULL;
    int code = kad_store_get_page(kad_net_store(net, node), &want->key,
                                  want->has_writer ? &want->writer : NULL,
                                  after, budget, kad_net_wall(net, node), &page);
    const kad_record_t **recs = xalloc((page.n + 2) * sizeof(recs[0]));
    size_t n = page.n;
    bool more = page.more;
    uint64_t next = page.next_size;
    for (size_t i = 0; i < n; i++)
        recs[i] = &page.recs[i].rec;

    if (n > 0) {
        switch (sc->lie) {
        case EMPTY_MORE:
            n = 0;
            more = true;
            next = KAD_STORE_PAGE_BYTES + 1;
            break;
        case NO_RECORDS:
            n = 0;
            more = false;
            break;
        case REPEATED:
            recs[n] = recs[n - 1];
            n++;
            break;
        case UNORDERED:
            if (n > 1) {
                const kad_record_t *x = recs[0];
                recs[0] = recs[n - 1];
                recs[n - 1] = x;
            } else {
                recs[n++] = recs[0];
            }
            break;
        case NOT_FULL:
            n = 1;
            more = true;
            next = KAD_RECORD_FIXED_BYTES;
            break;
        case OVERSIZED:
            if (n == 1)
                recs[n++] = recs[0];
            break;
        case BAD_SIGNATURE:
            spoiled = *recs[0];
            spoiled.sig.bytes[100] ^= 1;
            recs[0] = &spoiled;
            break;
        case OTHER_KEY:
            recs[0] = &sc->alien->rec;
            break;
        case WRONG_NEXT:
            next++;
            break;
        case HUGE_NEXT:
            n = 1;
            more = true;
            next = KAD_RECORD_FIXED_BYTES + KAD_BODY_MAX;
            break;
        default:
            break;
        }
    }
    size_t cap = kad_wire_records_cap(recs, n);
    uint8_t *buf = xalloc(cap);
    size_t len = kad_wire_get_answer(buf, cap, t, (uint8_t)code, recs, n, more,
                                     next);
    kad_net_reply(net, node, s, buf, len);
    free(buf);
    free(recs);
    kad_store_page_free(&page);
}

static void send_newer(int node, const kad_session_ref_t *s, uint64_t t,
                       const krec_t *newer) {
    const kad_record_t *rec = &newer->rec;
    size_t cap = kad_wire_records_cap(&rec, 1);
    uint8_t *buf = xalloc(cap);
    size_t len = kad_wire_store_answer(buf, cap, t, KAD_STORE_NEWER, 0, rec);
    kad_net_reply(net, node, s, buf, len);
    free(buf);
}

static bool holder(void *ctx, kad_net_t *nt, int node, int from,
                   const kad_session_ref_t *s, const kad_msg_t *msg) {
    script_t *sc = &script[node];
    static uint8_t small[KAD_WIRE_SMALL_MAX];
    act_t mode;
    size_t len = 0;

    (void)ctx;
    (void)from;
    if (nodus_key_cmp(msg->method == KAD_STORE ? &msg->recs[0].key
                                               : &msg->want.key, &watched) != 0)
        return false;
    if (msg->method == KAD_STORE) {
        sc->stores++;
        kad_record_digest(&msg->recs[0], &sc->last_stored);
        mode = sc->store;
    } else if (msg->method == KAD_GET) {
        sc->gets++;
        if (sc->gets > 1)
            sc->rests++;
        if (sc->before_rest && msg->want.has_after && sc->gets > 1) {
            sc->before_rest(node);
            sc->before_rest = NULL;
        }
        mode = sc->get;
    } else {
        return false;
    }

    switch (mode) {
    case HONEST:
        return false;
    case SILENT:
        return true;
    case BUSY:
        len = kad_wire_error(small, sizeof(small), msg->t, msg->method,
                             KAD_WIRE_ERR_BUSY, "busy");
        break;
    case REFUSE:
        len = kad_wire_store_answer(small, sizeof(small), msg->t,
                                    KAD_STORE_REFUSED, sc->reason, NULL);
        break;
    case NEWER:
        send_newer(node, s, msg->t, sc->newer);
        return true;
    case NOTHING:
    case UNREADABLE:
        len = kad_wire_get_answer(small, sizeof(small), msg->t,
                                  mode == NOTHING ? KAD_HOLDER_NOTHING
                                                  : KAD_HOLDER_UNREADABLE,
                                  NULL, 0, false, 0);
        break;
    case LIE:
        reply_page(node, s, msg->t, &msg->want, sc);
        return true;
    }
    kad_net_reply(nt, node, s, small, len);
    return true;
}

static void scripts_clear(void) {
    memset(script, 0, sizeof(script));
    for (int i = 0; i < NODES; i++)
        kad_net_hook(net, i, holder, NULL);
}

/** Every node honest again, and everything that is under way finished: all room
 *  is given back. The republish of earlier records may be under way at one moment
 *  or another, so an idle one is looked for. */
static void settle(void) {
    bool idle = false;
    scripts_clear();
    kad_net_run(net, 40000);
    for (int tries = 0; tries < 600 && !idle; tries++) {
        idle = true;
        for (int i = 0; i < NODES; i++) {
            kad_counters_t c;
            kad_net_counters(net, i, &c);
            idle = idle && c.read_room == 0 && c.put_room == 0 &&
                   c.keep_room == 0 && c.name_room == 0 &&
                   c.client_requests == 0;
        }
        if (!idle)
            kad_net_run(net, 1000);
    }
    CHECK(idle);
}

/* ── labels ──────────────────────────────────────────────────────────── */

static uint32_t next_label = 1;

/** A label whose key has node 0 in its closest set, or has not. The key is watched
 *  from now on. */
static uint32_t label_for(int identity, uint8_t kind, bool with_zero,
                          int c[KAD_K]) {
    for (;;) {
        uint32_t label = next_label++;
        nodus_key_t key = kad_net_key(identity, kind, label);
        bool in = false;
        CHECK(kad_net_closest(net, &key, c) == KAD_K);
        for (int i = 0; i < KAD_K; i++)
            in = in || c[i] == 0;
        if (in == with_zero) {
            watched = key;
            return label;
        }
    }
}

static int slot_of(const int c[KAD_K], int node) {
    for (int i = 0; i < KAD_K; i++)
        if (c[i] == node)
            return i;
    return -1;
}

static int holders(const krec_t *r) {
    int n = 0;
    for (int i = 0; i < NODES; i++)
        if (kad_net_holds(net, i, r))
            n++;
    return n;
}

/* ── 1. store ────────────────────────────────────────────────────────── */

static void test_store_counts(void) {
    int c[KAD_K];

    for (int stored = 0; stored <= KAD_K; stored++)
        for (int silent = 0; silent < 2; silent++) {
            uint32_t label = label_for(1, KAD_KIND_OWNED, false, c);
            krec_t *r = krec_new(1, KAD_KIND_OWNED, label, 5, SOON, 100);
            scripts_clear();
            for (int i = 0; i < KAD_K - stored; i++) {
                /* spread over near and far holders */
                script_t *sc = &script[c[(3 * i + stored) % KAD_K]];
                sc->store = silent ? SILENT : REFUSE;
                sc->reason = KAD_REASON_NODE_FULL;
            }
            kad_put_result_t res = kad_net_put(net, 0, r);
            CHECK(res.asked == 8 && res.stored == stored);
            CHECK(res.code == (stored ? KAD_PUT_STORED : KAD_PUT_NOT_STORED));
            CHECK(res.reason == (stored ? KAD_REASON_NONE
                                 : silent ? KAD_REASON_BUSY
                                          : KAD_REASON_NODE_FULL));
            CHECK(holders(r) == stored && !kad_net_holds(net, 0, r));

            /* The same record again, everybody honest. */
            scripts_clear();
            for (int again = 0; again < 2; again++) {
                res = kad_net_put(net, 0, r);
                CHECK(res.code == KAD_PUT_STORED && res.stored == 8 &&
                      res.asked == 8 && holders(r) == 8);
            }
            CHECK(!kad_net_holds(net, 0, r));
            krec_free(r);
        }
    settle();

    /* This node in the closest set: its own copy counts. */
    uint32_t label = label_for(1, KAD_KIND_OPEN, true, c);
    krec_t *r = krec_new(1, KAD_KIND_OPEN, label, 5, SOON, 0);
    for (int i = 0; i < KAD_K; i++)
        script[c[i]].store = SILENT;    /* its own copy needs no message    */
    kad_put_result_t res = kad_net_put(net, 0, r);
    CHECK(res.code == KAD_PUT_STORED && res.stored == 1 && res.asked == 8);
    CHECK(kad_net_holds(net, 0, r) && holders(r) == 1);
    krec_free(r);
    settle();
}

static void test_store_reasons(void) {
    static const uint8_t reasons[3] = { KAD_REASON_CHAIN_UNREADABLE,
                                        KAD_REASON_OWNER_FULL,
                                        KAD_REASON_NODE_FULL };
    static const int perm[6][3] = { { 0, 1, 2 }, { 0, 2, 1 }, { 1, 0, 2 },
                                    { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 } };
    int c[KAD_K];

    for (int p = 0; p < 6; p++) {
        uint32_t label = label_for(2, KAD_KIND_OWNED, false, c);
        krec_t *r = krec_new(2, KAD_KIND_OWNED, label, 5, SOON, 10);
        scripts_clear();
        for (int i = 0; i < KAD_K; i++)
            script[c[i]].store = i % 2 ? BUSY : REFUSE;
        for (int i = 0; i < 4; i++)
            script[c[2 * i]].reason = reasons[perm[p][i % 3]];
        kad_put_result_t res = kad_net_put(net, 0, r);
        CHECK(res.code == KAD_PUT_NOT_STORED && res.stored == 0 &&
              res.reason == KAD_REASON_OWNER_FULL);
        krec_free(r);
    }

    /* Refused by this node itself: it goes nowhere. */
    uint32_t label = label_for(2, KAD_KIND_OWNED, false, c);
    krec_t *r = krec_new(2, KAD_KIND_OWNED, label, 5, SOON, 10);
    scripts_clear();
    r->rec.sig.bytes[7] ^= 1;
    kad_put_result_t res = kad_net_put(net, 0, r);
    CHECK(res.code == KAD_PUT_REFUSED && res.reason == KAD_REASON_INVALID &&
          res.asked == 0);
    krec_free(r);
    r = krec_new(2, KAD_KIND_OWNED, label, 5, kad_net_wall(net, 0), 10);
    res = kad_net_put(net, 0, r);
    CHECK(res.code == KAD_PUT_REFUSED && res.reason == KAD_REASON_EXPIRED);
    krec_free(r);
    /* An entry without an end, and one beyond 30 days (L8). */
    label = label_for(2, KAD_KIND_OPEN, false, c);
    for (int i = 0; i < 2; i++) {
        r = krec_new(2, KAD_KIND_OPEN, label, 5,
                     i == 0 ? 0 : kad_net_wall(net, 0) + KAD_LIFE_MAX_SEC + 1,
                     10);
        res = kad_net_put(net, 0, r);
        CHECK(res.code == KAD_PUT_REFUSED && res.asked == 0 &&
              res.reason == KAD_REASON_LIFE_TOO_LONG && holders(r) == 0);
        krec_free(r);
    }
    int stores = 0;
    for (int i = 0; i < NODES; i++)
        stores += script[i].stores;
    CHECK(stores == 0);
    settle();
}

/* ── 2. STALE ────────────────────────────────────────────────────────── */

static void test_stale(void) {
    static const int places[4][2] = { { 0, 7 }, { 7, 0 }, { 3, 4 }, { 5, 1 } };
    int c[KAD_K];

    for (int p = 0; p < 4; p++) {
        uint32_t label = label_for(3, KAD_KIND_OWNED, false, c);
        krec_t *mine = krec_new(3, KAD_KIND_OWNED, label, 5, SOON, 50);
        krec_t *newer = krec_new(3, KAD_KIND_OWNED, label, 11, SOON, 60);
        krec_t *newest = krec_new(3, KAD_KIND_OWNED, label, 12, SOON, 70);
        scripts_clear();
        kad_net_seed(net, c[places[p][0]], newer);
        kad_net_seed(net, c[places[p][1]], newest);
        kad_put_result_t res = kad_net_put(net, 0, mine);
        CHECK(res.code == KAD_PUT_STALE && res.seq == 12 && res.stored == 6 &&
              res.asked == 8);
        kad_net_run(net, 5000);
        CHECK(holders(newest) == 8 && !kad_net_holds(net, 0, newest));
        for (int i = 0; i < NODES; i++) {
            int at = slot_of(c, i);
            /* the client's record, then the best unless it had shown it */
            int want = at < 0 ? 0 : i == c[places[p][1]] ? 1 : 2;
            CHECK(script[i].stores == want);
            CHECK(want < 2 || nodus_key_cmp(&script[i].last_stored,
                                            &newest->digest) == 0);
        }
        krec_free(mine);
        krec_free(newer);
        krec_free(newest);
    }
    settle();
}

/** Reads that hold room at once so that two stores' records leave room for one
 *  newer version only: all but one reserve of the room (L25). */
#define STALE_READS ((int)(KAD_READ_ROOM / KAD_READ_RESERVE) - 1)

/** Two newer versions of the largest size and room for one of them: the better
 *  one is named and kept, whichever arrives first. How it could pass falsely:
 *  the remainder is checked before the stores answer (the two CHECKs on the
 *  room), so a changed room size fails there and not in the outcome. */
static void test_stale_room(void) {
    int c[KAD_K];
    uint32_t label = label_for(3, KAD_KIND_OWNED, false, c);
    krec_t *mine = krec_new(3, KAD_KIND_OWNED, label, 5, SOON, 50);
    krec_t *newer = krec_new(3, KAD_KIND_OWNED, label, 11, SOON, KAD_BODY_MAX);
    krec_t *newest = krec_new(3, KAD_KIND_OWNED, label, 12, SOON, KAD_BODY_MAX);
    kad_want_t want = kad_want(KAD_KIND_OWNED, &mine->rec.key, NULL, NULL);
    const uint64_t large = KAD_RECORD_FIXED_BYTES + KAD_BODY_MAX;

    for (int first = 0; first < 2; first++) {
        kad_call_t *gets[STALE_READS], *puts[2];
        kad_counters_t k;

        /* Three reads (64 MiB of L25's room hold 4 reserves of 16 MiB; it was
         * seven of 128 MiB) and two stores hold all but less than two such
         * records: 16 MiB less 2 records is the same remainder as before. */
        scripts_clear();
        for (int i = 0; i < KAD_K; i++) {
            script[c[i]].get = SILENT;
            script[c[i]].store = SILENT;
        }
        script[c[0]].store = NEWER;
        script[c[0]].newer = newest;
        for (int i = 0; i < STALE_READS; i++)
            gets[i] = kad_net_get_begin(net, 0, 600 + (uint64_t)i,
                                        kad_net_identity(60 + i), &want);
        for (int i = 0; i < 2; i++)
            puts[i] = kad_net_put_begin(net, 0, 610 + (uint64_t)i, mine);
        kad_net_run(net, 3000);
        kad_net_counters(net, 0, &k);
        CHECK(k.read_room == STALE_READS * KAD_READ_RESERVE + 2 * large);
        CHECK(KAD_READ_ROOM - k.read_room >= large &&
              KAD_READ_ROOM - k.read_room < 2 * large);

        for (int i = 0; i < KAD_K; i++)
            script[c[i]].store = HONEST;
        int a = first == 0 ? 2 : 5, b = first == 0 ? 5 : 2;
        script[c[a]].store = script[c[b]].store = NEWER;
        script[c[a]].newer = newer;
        script[c[b]].newer = newest;
        kad_put_result_t res = kad_net_put(net, 0, mine);
        CHECK(res.code == KAD_PUT_STALE && res.seq == 12 && res.asked == 8);
        kad_net_run(net, 25000);
        for (int i = 0; i < STALE_READS; i++)
            kad_call_free(gets[i]);
        for (int i = 0; i < 2; i++) {
            CHECK(puts[i]->answers == 1 && puts[i]->put.code == KAD_PUT_STALE &&
                  puts[i]->put.seq == 12);
            kad_call_free(puts[i]);
        }
        /* Every other holder was sent the better one. */
        for (int i = 0; i < KAD_K; i++)
            CHECK(i == a || i == b || i == 0 ||
                  kad_net_holds(net, c[i], newest));
        settle();
        for (int i = 0; i < NODES; i++)     /* for the second turn          */
            if (kad_net_holds(net, i, newest))
                CHECK(kad_store_remove_if(kad_net_store(net, i),
                                          newest->rec.kind, &newest->rec.key,
                                          &newest->rec.writer,
                                          &newest->digest) == 1);
    }
    krec_free(mine);
    krec_free(newer);
    krec_free(newest);
}

static void test_false_newer(void) {
    int c[KAD_K];
    for (int kind = 0; kind < 5; kind++) {
        uint32_t label = label_for(4, KAD_KIND_OPEN, false, c);
        krec_t *mine = krec_new(4, KAD_KIND_OPEN, label, 5, SOON, 50);
        krec_t *claim;
        switch (kind) {
        case 0:                                             /* another key    */
            claim = krec_new(4, KAD_KIND_OPEN, label + 1000000, 9, SOON, 9);
            break;
        case 1:                                             /* another writer */
            claim = krec_new(5, KAD_KIND_OPEN, label, 9, SOON, 9);
            break;
        case 2:                                             /* older          */
            claim = krec_new(4, KAD_KIND_OPEN, label, 4, SOON, 9);
            break;
        case 3:                                             /* another kind   */
            claim = krec_new(4, KAD_KIND_OWNED, label, 9, SOON, 9);
            break;
        default:                                            /* not signed     */
            claim = krec_new(4, KAD_KIND_OPEN, label, 9, SOON, 9);
            claim->rec.sig.bytes[0] ^= 1;
        }
        scripts_clear();
        script[c[2]].store = NEWER;
        script[c[2]].newer = claim;
        kad_put_result_t res = kad_net_put(net, 0, mine);
        CHECK(res.code == KAD_PUT_STORED && res.stored == 7 && res.asked == 8);
        for (int i = 0; i < KAD_K; i++)
            if (i != 2) {
                script[c[i]].store = REFUSE;
                script[c[i]].reason = KAD_REASON_NODE_FULL;
            }
        res = kad_net_put(net, 0, mine);
        CHECK(res.code == KAD_PUT_NOT_STORED && res.stored == 0 &&
              res.reason == KAD_REASON_NODE_FULL);
        kad_net_run(net, 5000);
        for (int i = 0; i < KAD_K; i++)
            CHECK(script[c[i]].stores == 2);        /* no correction        */
        krec_free(mine);
        krec_free(claim);
    }
    settle();
}

/* ── 3. read of one record ───────────────────────────────────────────── */

static void test_read_counts(void) {
    static const act_t no_answer[3] = { SILENT, BUSY, UNREADABLE };
    int c[KAD_K];

    for (int usable = 0; usable <= KAD_K; usable++)
        for (int how = 0; how < 3; how++) {
            uint32_t label = label_for(6, KAD_KIND_OWNED, false, c);
            nodus_key_t key = kad_net_key(6, KAD_KIND_OWNED, label);
            kad_want_t want = kad_want(KAD_KIND_OWNED, &key, NULL, NULL);
            scripts_clear();
            for (int i = 0; i < KAD_K - usable; i++)
                script[c[(5 * i + usable) % KAD_K]].get = no_answer[how];
            kad_call_t *got = kad_net_get(net, 0, &want);
            CHECK(got->get.code == (usable >= 5 ? KAD_GET_EMPTY
                                                : KAD_GET_UNAVAILABLE));
            CHECK(got->get.reason == KAD_REASON_NONE);
            CHECK(got->get.usable == usable && got->get.asked == 8 &&
                  got->get.count == 0 && !got->get.more);
            kad_call_free(got);
        }

    for (int have = 1; have <= KAD_K; have++)
        for (int others = 0; others < 2; others++) {
            uint32_t label = label_for(6, KAD_KIND_OWNED, false, c);
            krec_t *r = krec_new(6, KAD_KIND_OWNED, label, 5, SOON, 1000);
            kad_want_t want = kad_want(KAD_KIND_OWNED, &r->rec.key, NULL, NULL);
            scripts_clear();
            for (int i = 0; i < KAD_K; i++) {
                int at = c[(3 * i + have) % KAD_K];
                if (i < have)
                    kad_net_seed(net, at, r);
                else
                    script[at].get = others ? SILENT : HONEST;
            }
            kad_call_t *got = kad_net_get(net, 0, &want);
            CHECK(got->get.code == KAD_GET_FOUND && got->get.count == 1 &&
                  !got->get.more);
            CHECK(got->get.count == 1 &&
                  nodus_key_cmp(&got->got[0].digest, &r->digest) == 0);
            CHECK(got->get.usable == (others ? have : 8));
            kad_call_free(got);

            /* Correction: to those that said "nothing", to nobody else. */
            kad_net_run(net, 12000);
            CHECK(holders(r) == (others ? have : 8));
            for (int i = 0; i < KAD_K; i++) {
                int at = c[(3 * i + have) % KAD_K];
                CHECK(script[at].stores == (i >= have && !others ? 1 : 0));
            }
            CHECK(!kad_net_holds(net, 0, r));
            krec_free(r);
        }
    settle();
}

static void test_read_best(void) {
    int c[KAD_K];
    for (int p = 0; p < KAD_K; p++) {
        uint32_t label = label_for(7, KAD_KIND_OPEN, p % 2 == 1, c);
        krec_t *old = krec_new(7, KAD_KIND_OPEN, label, 5, SOON, 100);
        krec_t *new = krec_new(7, KAD_KIND_OPEN, label, 6, SOON, 90);
        krec_t *other = krec_new(8, KAD_KIND_OPEN, label, 9, SOON, 80);
        kad_want_t want = kad_want(KAD_KIND_OPEN, &old->rec.key,
                                   &old->rec.writer, NULL);
        scripts_clear();
        /* one new, three old, three nothing, one unreadable; another writer's
         * entry under the same key everywhere */
        for (int i = 0; i < KAD_K; i++) {
            int at = c[(i + p) % KAD_K];
            kad_net_seed(net, at, other);
            if (i == 0)
                kad_net_seed(net, at, new);
            else if (i < 4)
                kad_net_seed(net, at, old);
        }
        int bad = c[(7 + p) % KAD_K];
        bool real = bad != 0;               /* node 0 reads its own store   */
        script[bad].get = UNREADABLE;
        kad_call_t *got = kad_net_get(net, 0, &want);
        CHECK(got->get.code == KAD_GET_FOUND && got->get.count == 1 &&
              got->got[0].seq == 6 && got->get.usable == (real ? 7 : 8));
        kad_call_free(got);
        kad_net_run(net, 5000);
        for (int i = 0; i < KAD_K; i++) {
            int at = c[(i + p) % KAD_K];
            bool lacked = i != 0 && (at != bad || !real);
            CHECK(kad_net_holds(net, at, new) == (i == 0 || lacked));
            CHECK(script[at].stores == (lacked && at != 0 ? 1 : 0));
        }
        krec_free(old);
        krec_free(new);
        krec_free(other);
    }
    settle();
}

/* ── 4. the worked cases of 4.7 ──────────────────────────────────────── */

static void test_worked_cases(void) {
    int c[KAD_K];
    for (int which = 0; which < 2; which++) {
        uint32_t label = label_for(9, KAD_KIND_OWNED, false, c);
        krec_t *r = krec_new(9, KAD_KIND_OWNED, label, 5, SOON, 100);
        kad_want_t want = kad_want(KAD_KIND_OWNED, &r->rec.key, NULL, NULL);
        scripts_clear();
        /* (a) a store that 3 nodes took, the other 5 did not reach.
         * (b) 5 took it, 2 of them were emptied: 3 have it again. */
        int took = which ? 5 : 3;
        for (int i = took; i < KAD_K; i++)
            script[c[i]].store = SILENT;
        kad_put_result_t res = kad_net_put(net, 0, r);
        CHECK(res.code == KAD_PUT_STORED && res.stored == took);
        for (int i = 3; i < took; i++)
            CHECK(kad_store_remove_if(kad_net_store(net, c[i]), r->rec.kind,
                                      &r->rec.key, &r->rec.writer,
                                      &r->digest) == 1);
        for (int i = 0; i < 3; i++)
            script[c[i]].get = SILENT;
        kad_call_t *got = kad_net_get(net, 0, &want);
        CHECK(got->get.code == KAD_GET_EMPTY && got->get.usable == 5);
        CHECK(holders(r) == 3);
        printf("    accepted limit (4.7, case %c): read says EMPTY with %d "
               "usable answers, %d copies exist\n", which ? 'b' : 'a',
               got->get.usable, holders(r));
        kad_call_free(got);
        krec_free(r);
    }
    settle();
}

/* ── 5. a cut lookup ─────────────────────────────────────────────────── */

static uint64_t to_holders(const kad_counters_t *c) {
    return c->sent[KAD_STORE][KAD_REQUEST] + c->sent[KAD_GET][KAD_REQUEST] +
           c->sent[KAD_OFFER][KAD_REQUEST];
}

static void test_cut(void) {
    int c[KAD_K];
    kad_counters_t before, after;
    uint32_t label = label_for(10, KAD_KIND_OWNED, true, c);
    krec_t *r = krec_new(10, KAD_KIND_OWNED, label, 5, SOON, 100);
    kad_want_t want = kad_want(KAD_KIND_OWNED, &r->rec.key, NULL, NULL);

    for (int i = 0; i < KAD_K; i++)
        kad_net_seed(net, c[i], r);
    /* Nothing can be concluded while the role list cannot be read. */
    kad_sim_set_role_readable(kad_net_sim(net), 0, false);
    kad_net_counters(net, 0, &before);
    kad_call_t *got = kad_net_get(net, 0, &want);
    CHECK(got->get.code == KAD_GET_UNAVAILABLE &&
          got->get.reason == KAD_REASON_LOOKUP_CUT && got->get.asked == 0 &&
          got->ended - got->began == KAD_LOOKUP_MS);
    kad_call_free(got);
    kad_put_result_t res = kad_net_put(net, 0, r);
    CHECK(res.code == KAD_PUT_NOT_STORED && res.reason == KAD_REASON_LOOKUP_CUT &&
          res.stored == 0 && res.asked == 0);
    kad_net_run(net, 12000);
    kad_net_counters(net, 0, &after);
    CHECK(to_holders(&after) == to_holders(&before));
    CHECK(after.lookups_cut >= before.lookups_cut + 2);
    CHECK(kad_net_holds(net, 0, r));
    kad_sim_set_role_readable(kad_net_sim(net), 0, true);

    /* A node off the role list looks nothing up (4.10). */
    kad_sim_set_role(kad_net_sim(net), 0, false);
    got = kad_net_get(net, 0, &want);
    CHECK(got->get.code == KAD_GET_UNAVAILABLE && got->ended == got->began);
    kad_call_free(got);
    res = kad_net_put(net, 0, r);
    CHECK(res.code == KAD_PUT_NOT_STORED);
    kad_sim_set_role(kad_net_sim(net), 0, true);
    kad_net_run(net, 1200000);          /* it is in the tables again        */
    got = kad_net_get(net, 0, &want);
    CHECK(got->get.code == KAD_GET_FOUND && got->get.usable == 8);
    kad_call_free(got);
    krec_free(r);
    settle();
}

/* ── 6. to 9. pages ──────────────────────────────────────────────────── */

#define ENTRIES_MAX 80

/** What the holders have, for the oracle. */
typedef struct {
    krec_t  *r[ENTRIES_MAX];
    int      n;
} set_t;

static int by_writer(const void *a, const void *b) {
    const krec_t *x = *(krec_t *const *)a, *y = *(krec_t *const *)b;
    int c = nodus_key_cmp(&x->rec.writer, &y->rec.writer);
    return c ? c : -kad_record_cmp(&x->rec, &y->rec);
}

/** In writer order, the best of each writer first. */
static void set_sort(set_t *s) {
    qsort(s->r, (size_t)s->n, sizeof(s->r[0]), by_writer);
}

static void set_free(set_t *s) {
    for (int i = 0; i < s->n; i++)
        krec_free(s->r[i]);
    s->n = 0;
}

/** Read an OPEN key to its end through node 0 and compare with the best version
 *  of every writer in the set. Returns the number of pages, or -1. */
static int read_all(const set_t *s, int usable) {
    int at = 0, pages = 0;
    bool ok = true, more = true;
    nodus_key_t cursor;

    while (more && ok && pages < ENTRIES_MAX) {
        kad_want_t want = kad_want(KAD_KIND_OPEN, &s->r[0]->rec.key, NULL,
                                   pages ? &cursor : NULL);
        for (int i = 0; i < NODES; i++)
            script[i].gets = 0;
        kad_call_t *got = kad_net_get(net, 0, &want);
        uint64_t bytes = 0;
        pages++;
        ok = got->get.code == KAD_GET_FOUND && got->get.count > 0 &&
             (usable < 0 || got->get.usable == usable);
        for (size_t i = 0; ok && i < got->get.count; i++) {
            while (at > 0 && at < s->n &&
                   nodus_key_cmp(&s->r[at]->rec.writer,
                                 &s->r[at - 1]->rec.writer) == 0)
                at++;                               /* an older version     */
            ok = at < s->n && nodus_key_cmp(&got->got[i].digest,
                                            &s->r[at]->digest) == 0;
            bytes += got->got[i].size;
            at++;
        }
        ok = ok && (bytes <= KAD_STORE_PAGE_BYTES || got->get.count == 1);
        more = got->get.more;
        if (ok && more) {
            ok = nodus_key_cmp(&got->get.next,
                               &got->got[got->get.count - 1].writer) == 0;
            cursor = got->get.next;
        }
        if (!ok)
            printf("    page %d: code %d, %zu records, %d usable, at %d of %d\n",
                   pages, got->get.code, got->get.count, got->get.usable, at,
                   s->n);
        kad_call_free(got);
    }
    while (at > 0 && at < s->n && nodus_key_cmp(&s->r[at]->rec.writer,
                                                &s->r[at - 1]->rec.writer) == 0)
        at++;
    return ok && at == s->n ? pages : -1;
}

/** No correction: what the holders have stays as the test made it. */
static void no_corrections(void) {
    for (int i = 0; i < NODES; i++)
        script[i].store = BUSY;
}

static void test_pages_differ(void) {
    int c[KAD_K];
    set_t s;

    /* Every entry on one holder only: eight different full pages, 30 MiB. */
    memset(&s, 0, sizeof(s));
    uint32_t label = label_for(1, KAD_KIND_OPEN, false, c);
    scripts_clear();
    no_corrections();
    for (int i = 0; i < 64; i++) {
        size_t len = i == 20 || i == 41 ? KAD_BODY_MAX : 460000 + 300 * (size_t)i;
        krec_t *r = krec_new(100 + i, KAD_KIND_OPEN, label, 3, SOON, len);
        s.r[s.n++] = r;
        kad_net_seed(net, c[i % 8], r);
    }
    set_sort(&s);
    int pages = read_all(&s, 8);
    CHECK(pages >= 15);
    printf("    64 entries on 8 different holders: %d pages\n", pages);
    set_free(&s);
    settle();

    /* Overlapping holders, two versions of some writers, small entries too. */
    for (int round = 0; round < 3; round++) {
        memset(&s, 0, sizeof(s));
        label = label_for(1, KAD_KIND_OPEN, round == 1, c);
        scripts_clear();
        no_corrections();
        for (int i = 0; i < 40; i++) {
            size_t len = i % 3 == 0 ? 10 : 350000 + 777 * (size_t)i;
            krec_t *r = krec_new(100 + i, KAD_KIND_OPEN, label, 3, SOON, len);
            krec_t *r2 = i % 4 == 1 ? krec_new(100 + i, KAD_KIND_OPEN, label, 4,
                                               SOON, len / 2) : NULL;
            s.r[s.n++] = r;
            if (r2)
                s.r[s.n++] = r2;
            for (int h = 0; h < KAD_K; h++) {
                if ((i * 5 + h * 3 + round) % 4 == 0)
                    continue;                   /* this holder lacks it     */
                kad_net_seed(net, c[h], r2 && (i + h) % 3 == 0 ? r2 : r);
            }
        }
        set_sort(&s);
        CHECK(read_all(&s, 8) >= 4);
        set_free(&s);
        settle();
    }

    /* With correction: after one read everybody has everything. */
    memset(&s, 0, sizeof(s));
    label = label_for(1, KAD_KIND_OPEN, true, c);
    scripts_clear();
    for (int i = 0; i < 30; i++) {
        s.r[s.n] = krec_new(100 + i, KAD_KIND_OPEN, label, 3, SOON, 2000);
        kad_net_seed(net, c[i % 8], s.r[s.n++]);
    }
    set_sort(&s);
    CHECK(read_all(&s, 8) == 1);
    kad_net_run(net, 12000);
    for (int i = 0; i < s.n; i++)
        CHECK(holders(s.r[i]) == 8);
    set_free(&s);
    settle();

    /* An OPEN key nobody wrote to. */
    label = label_for(1, KAD_KIND_OPEN, false, c);
    nodus_key_t key = kad_net_key(1, KAD_KIND_OPEN, label);
    kad_want_t want = kad_want(KAD_KIND_OPEN, &key, NULL, NULL);
    kad_call_t *got = kad_net_get(net, 0, &want);
    CHECK(got->get.code == KAD_GET_EMPTY && got->get.usable == 8);
    kad_call_free(got);
}

static void test_pages_lies(void) {
    static const char *const name[LIES] = {
        "empty with more", "repeated", "unordered", "not full", "oversized",
        "bad signature", "other key", "no records", "wrong next size",
        "before the cursor", "huge next size"
    };
    int c[KAD_K];
    set_t s;

    memset(&s, 0, sizeof(s));
    uint32_t label = label_for(1, KAD_KIND_OPEN, false, c);
    krec_t *alien = krec_new(99, KAD_KIND_OPEN, label + 5000000, 3, SOON, 100);
    for (int i = 0; i < 24; i++) {
        krec_t *r = krec_new(100 + i, KAD_KIND_OPEN, label, 3, SOON,
                             300000 + 1000 * (size_t)i);
        s.r[s.n++] = r;
        for (int h = 0; h < KAD_K; h++)
            if ((i + h) % 5 != 0 || h == 1 || h == 4 || h == 6)
                kad_net_seed(net, c[h], r);
    }
    set_sort(&s);
    for (int lie = 0; lie < LIES; lie++) {
        scripts_clear();
        no_corrections();
        static const int liar[4] = { 1, 4, 6, 3 };
        for (int i = 0; i < 3; i++) {
            script[c[liar[i]]].get = LIE;
            script[c[liar[i]]].lie = (lie_t)lie;
            script[c[liar[i]]].alien = alien;
        }
        /* The last page is not too large even when twice as much is given. */
        int pages = read_all(&s, lie < LIES_INVALID && lie != OVERSIZED ? 5
                                                                        : -1);
        CHECK(pages > 0);
        if (pages <= 0)
            printf("    with 3 holders lying: %s\n", name[lie]);
        if (lie >= LIES_INVALID)
            continue;
        script[c[liar[3]]] = script[c[liar[0]]];
        kad_want_t want = kad_want(KAD_KIND_OPEN, &s.r[0]->rec.key, NULL, NULL);
        kad_call_t *got = kad_net_get(net, 0, &want);
        CHECK(got->get.code == KAD_GET_UNAVAILABLE && got->get.usable == 4 &&
              got->get.reason == KAD_REASON_NONE && got->get.count == 0);
        kad_call_free(got);
    }
    set_free(&s);
    krec_free(alien);
    settle();
}

static set_t *change_set;
static int    change_from;

/** The next entry behind the page this holder has given is removed. */
static void change_store(int node) {
    for (int i = change_from; i < change_set->n; i++) {
        const krec_t *r = change_set->r[i];
        if (kad_net_holds(net, node, r)) {
            CHECK(kad_store_remove_if(kad_net_store(net, node), r->rec.kind,
                                      &r->rec.key, &r->rec.writer,
                                      &r->digest) == 1);
            return;
        }
    }
    CHECK(!"nothing to remove");
}

static void test_page_changed(void) {
    int c[KAD_K];
    set_t s;

    /* Seven holders have every second entry, X has all: its page ends early and
     * it is asked on; just then the next entry of its store goes. */
    memset(&s, 0, sizeof(s));
    uint32_t label = label_for(1, KAD_KIND_OPEN, false, c);
    int x = c[5];
    for (int i = 0; i < 16; i++)
        s.r[s.n++] = krec_new(100 + i, KAD_KIND_OPEN, label, 3, SOON,
                              500000 + 1000 * (size_t)i);
    set_sort(&s);
    for (int i = 0; i < s.n; i++)
        for (int h = 0; h < KAD_K; h++)
            if (i % 2 == 0 || c[h] == x)
                kad_net_seed(net, c[h], s.r[i]);
    scripts_clear();
    no_corrections();
    change_set = &s;
    change_from = 4;                    /* its page: entries 0 to 3         */
    script[x].before_rest = change_store;

    kad_want_t want = kad_want(KAD_KIND_OPEN, &s.r[0]->rec.key, NULL, NULL);
    kad_call_t *got = kad_net_get(net, 0, &want);
    CHECK(script[x].rests >= 1 && script[x].before_rest == NULL);
    CHECK(got->get.code == KAD_GET_FOUND && got->get.usable == 7 &&
          got->get.count == 4 && got->get.more);
    for (size_t i = 0; i < 4 && got->get.count == 4; i++)
        CHECK(nodus_key_cmp(&got->got[i].digest, &s.r[2 * i]->digest) == 0);
    want = kad_want(KAD_KIND_OPEN, &s.r[0]->rec.key, NULL, &got->get.next);
    kad_call_free(got);

    for (int i = 0; i < NODES; i++)
        script[i].gets = 0;
    got = kad_net_get(net, 0, &want);   /* asked afresh, all its entries    */
    CHECK(got->get.code == KAD_GET_FOUND && got->get.usable == 8 &&
          got->get.count == 4 &&
          nodus_key_cmp(&got->got[0].digest, &s.r[7]->digest) == 0 &&
          nodus_key_cmp(&got->got[1].digest, &s.r[8]->digest) == 0);
    kad_call_free(got);
    set_free(&s);
    settle();
}

static void test_expired_neighbours(void) {
    int c[KAD_K];
    set_t s;
    uint32_t label = label_for(1, KAD_KIND_OPEN, false, c);
    uint64_t now = kad_net_wall(net, 0);

    memset(&s, 0, sizeof(s));
    for (int i = 0; i < 6; i++)
        s.r[s.n++] = krec_new(100 + i, KAD_KIND_OPEN, label, 3,
                              i == 2 ? now + 20 : i == 4 ? now + 90 : SOON, 100);
    set_sort(&s);
    scripts_clear();
    no_corrections();
    for (int h = 0; h < KAD_K; h++) {
        kad_net_skew(net, c[h], -60);   /* the holders' clocks are behind   */
        for (int i = 0; i < s.n; i++)
            kad_net_seed(net, c[h], s.r[i]);
    }
    kad_net_run(net, 30000);
    kad_want_t want = kad_want(KAD_KIND_OPEN, &s.r[0]->rec.key, NULL, NULL);
    kad_call_t *got = kad_net_get(net, 0, &want);
    CHECK(got->get.code == KAD_GET_FOUND && got->get.count == 5 &&
          got->get.usable == 8 && !got->get.more);
    /* The client's clock is ahead of the node's: it leaves out one more. */
    kad_request_t asked;
    memset(&asked, 0, sizeof(asked));
    asked.kind = KAD_KIND_OPEN;
    asked.key = s.r[0]->rec.key;
    int live = 0, expired = 0;
    for (int i = 0; i < s.n; i++) {
        kad_read_t v = kad_record_check_read(&s.r[i]->rec, &asked,
                                             kad_net_wall(net, 0) + 100);
        if (v == KAD_READ_OK)
            live++;
        else if (v == KAD_READ_EXPIRED)
            expired++;
    }
    CHECK(live == 4 && expired == 2);
    kad_call_free(got);

    /* Only the expired one is there: a usable "nothing" from everybody. */
    krec_t *r = NULL;
    for (int i = 0; i < s.n; i++)
        if (s.r[i]->rec.end == now + 20)
            r = s.r[i];
    want = kad_want(KAD_KIND_OPEN, &r->rec.key, &r->rec.writer, NULL);
    got = kad_net_get(net, 0, &want);
    CHECK(got->get.code == KAD_GET_EMPTY && got->get.usable == 8);
    kad_call_free(got);
    for (int h = 0; h < KAD_K; h++)
        kad_net_skew(net, c[h], 0);
    set_free(&s);
    settle();
}

static int by_identity(const void *a, const void *b) {
    return nodus_key_cmp(kad_net_identity(*(const int *)a),
                         kad_net_identity(*(const int *)b));
}

/** Holders that send page after page of authentic entries that have ended stand
 *  before no live entry behind them (their clocks are behind; that a node only
 *  says so is the same to the reader). */
static void test_expired_pages(void) {
    enum { DEAD = 5 };
    int c[KAD_K], who[DEAD + 1];

    for (int stale = 1; stale <= 4; stale++) {
        uint32_t label = label_for(1, KAD_KIND_OPEN, false, c);
        uint64_t now = kad_net_wall(net, 0);
        krec_t *dead[DEAD];

        for (int i = 0; i <= DEAD; i++)
            who[i] = 400 + i;
        qsort(who, DEAD + 1, sizeof(who[0]), by_identity);
        for (int i = 0; i < DEAD; i++)      /* two do not fit into a page   */
            dead[i] = krec_new(who[i], KAD_KIND_OPEN, label, 3, now + 20,
                               1500000);
        krec_t *live = krec_new(who[DEAD], KAD_KIND_OPEN, label, 3, SOON, 100);
        scripts_clear();
        no_corrections();
        for (int h = 0; h < KAD_K; h++) {
            kad_net_seed(net, c[h], live);
            if (h >= stale)
                continue;
            kad_net_skew(net, c[h], -120);
            for (int i = 0; i < DEAD; i++)
                kad_net_seed(net, c[h], dead[i]);
        }
        kad_net_run(net, 30000);
        kad_want_t want = kad_want(KAD_KIND_OPEN, &live->rec.key, NULL, NULL);
        kad_call_t *got = kad_net_get(net, 0, &want);
        if (stale <= KAD_K - KAD_Q)
            CHECK(got->get.usable == 8 - stale &&
                  got->get.code == KAD_GET_FOUND && got->get.count == 1 &&
                  !got->get.more && got->got != NULL &&
                  nodus_key_cmp(&got->got[0].digest, &live->digest) == 0);
        else
            CHECK(got->get.code == KAD_GET_UNAVAILABLE);
        kad_call_free(got);
        for (int h = 0; h < stale; h++)
            kad_net_skew(net, c[h], 0);
        for (int i = 0; i < DEAD; i++)
            krec_free(dead[i]);
        krec_free(live);
    }
    settle();
}

/* ── 10. the chain name, busy sessions ───────────────────────────────── */

static void test_names(void) {
    static const struct {
        kad_net_chain_t chain;
        uint8_t         reason;
    } cases[] = {
        { KAD_NET_NAMED, KAD_REASON_NONE },
        { KAD_NET_UNNAMED, KAD_REASON_LIFE_TOO_LONG },
        { KAD_NET_CHAIN_UNREADABLE, KAD_REASON_CHAIN_UNREADABLE },
        { KAD_NET_CHAIN_SILENT, KAD_REASON_CHAIN_UNREADABLE },
    };
    int c[KAD_K];

    for (int own = 0; own < 2; own++)
        for (int i = 0; i < 4; i++) {
            uint32_t label = label_for(11, KAD_KIND_OWNED, own != 0, c);
            krec_t *r = krec_new(11, KAD_KIND_OWNED, label, 5, 0, 10);
            for (int n = 0; n < NODES; n++)
                kad_net_chain(net, n, cases[i].chain, 700);
            kad_put_result_t res = kad_net_put(net, 0, r);
            bool named = cases[i].reason == KAD_REASON_NONE;
            CHECK(res.code == (named ? KAD_PUT_STORED : KAD_PUT_NOT_STORED));
            CHECK(res.reason == cases[i].reason && res.asked == 8 &&
                  res.stored == (named ? 8 : 0));
            CHECK(holders(r) == (named ? 8 : 0));
            krec_free(r);
        }

    /* A named record waits at one holder; others pass it. */
    uint32_t label = label_for(11, KAD_KIND_OWNED, false, c);
    for (int n = 0; n < NODES; n++)
        kad_net_chain(net, n, KAD_NET_NAMED, 4000);
    krec_t *slow = krec_new(11, KAD_KIND_OWNED, label, 5, 0, 10);
    krec_t *quick = krec_new(11, KAD_KIND_OWNED, label, 4, SOON, 10);
    kad_call_t *a = kad_net_put_begin(net, 0, 1, slow);
    kad_net_run(net, 1000);
    CHECK(!a->done);
    kad_put_result_t res = kad_net_put(net, 0, quick);
    CHECK(res.code == KAD_PUT_STORED && res.stored == 8 && !a->done);
    kad_net_run(net, 6000);
    CHECK(a->done && a->put.code == KAD_PUT_STORED && a->put.stored == 8);
    CHECK(holders(slow) == 8 && holders(quick) == 0);
    kad_call_free(a);
    krec_free(slow);
    krec_free(quick);
    for (int n = 0; n < NODES; n++)
        kad_net_chain(net, n, KAD_NET_NAMED, 50);
    settle();
}

static void test_busy_session(void) {
    static uint8_t buf[KAD_WIRE_SMALL_MAX];
    static const uint8_t other[] = { 0xa1, 0x61, 'q', 0x66, 'p', '_', 's', 'y',
                                     'n', 'c' };
    kad_counters_t before, after, from;
    krec_t *r = krec_new(12, KAD_KIND_OWNED, 77, 5, 0, 10);
    int others = kad_net_others(net, called);

    scripts_clear();
    for (int i = 0; i < NODES; i++)
        kad_net_hook(net, i, NULL, NULL);
    kad_net_chain(net, called,KAD_NET_CHAIN_SILENT, 0);
    kad_net_counters(net, called,&before);
    for (uint64_t t = 0; t < 32; t++) {
        size_t len = kad_wire_store(buf, sizeof(buf), 900000 + t, &r->rec, 4002);
        CHECK(kad_net_raw(net, caller, called,buf, len));
    }
    kad_net_run(net, 200);
    kad_net_counters(net, called,&after);
    CHECK(after.busy_peers == before.busy_peers && after.name_room > 0);
    /* The 33rd, of any kind, and another frame of the session. */
    size_t len = kad_wire_store(buf, sizeof(buf), 900100, &r->rec, 4002);
    CHECK(kad_net_raw(net, caller, called,buf, len));
    len = kad_wire_find(buf, sizeof(buf), 900101, &r->rec.key, 4002);
    CHECK(kad_net_raw(net, caller, called,buf, len));
    CHECK(kad_net_raw(net, caller, called,other, sizeof(other)));
    kad_net_run(net, 200);
    kad_net_counters(net, called,&after);
    /* (node 1 may have asked something of its own meanwhile) */
    CHECK(after.busy_peers >= before.busy_peers + 2);
    CHECK(after.sent[KAD_STORE][KAD_ERROR] ==
          before.sent[KAD_STORE][KAD_ERROR] + 1);
    CHECK(after.sent[KAD_FIND][KAD_ERROR] >=
          before.sent[KAD_FIND][KAD_ERROR] + 1);
    CHECK(kad_net_others(net, called) == others + 1);
    /* Another peer's session is not concerned. */
    uint64_t answers = after.sent[KAD_FIND][KAD_ANSWER];
    len = kad_wire_find(buf, sizeof(buf), 900102, &r->rec.key, 4002);
    CHECK(kad_net_raw(net, caller2, called,buf, len));
    kad_net_run(net, 200);
    kad_net_counters(net, called,&after);
    CHECK(after.sent[KAD_FIND][KAD_ANSWER] > answers);
    /* Unasked answers are dropped at the peer. */
    kad_net_counters(net, caller, &from);
    CHECK(from.stray_answers > 0);
    /* The chain stays silent: all are answered, REFUSED, and it is free again. */
    kad_net_run(net, KAD_NAME_MS);
    kad_net_counters(net, called,&after);
    CHECK(after.name_room == 0);
    CHECK(after.sent[KAD_STORE][KAD_ANSWER] >=
          before.sent[KAD_STORE][KAD_ANSWER] + 32);
    CHECK(!kad_net_holds(net, called,r));
    kad_net_chain(net, called,KAD_NET_NAMED, 50);
    krec_free(r);

    /* Large ones: one session cannot take all the room. */
    r = krec_new(12, KAD_KIND_OWNED, 78, 5, 0, 3000000);
    size_t cap = r->rec.body_len + KAD_RECORD_CBOR_OVERHEAD + 256;
    uint8_t *big = xalloc(cap);
    kad_net_chain(net, called,KAD_NET_CHAIN_SILENT, 0);
    for (uint64_t t = 0; t < 4; t++) {
        len = kad_wire_store(big, cap, 910000 + t, &r->rec, 4002);
        CHECK(kad_net_raw(net, caller, called,big, len));
    }
    kad_net_run(net, 200);
    kad_net_counters(net, called,&after);
    CHECK(after.name_room > 0 && after.name_room <= KAD_NAME_PEER_ROOM);
    kad_net_run(net, KAD_NAME_MS);
    kad_net_chain(net, called,KAD_NET_NAMED, 50);
    free(big);
    krec_free(r);
    settle();
}

/* ── 11. session rule ────────────────────────────────────────────────── */

static size_t named_frame(uint8_t *buf, size_t cap, const char *method) {
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 3);
    cbor_encode_cstr(&e, "t");  cbor_encode_uint(&e, 5);
    cbor_encode_cstr(&e, "y");  cbor_encode_cstr(&e, "q");
    cbor_encode_cstr(&e, "q");  cbor_encode_cstr(&e, method);
    return cbor_encoder_len(&e);
}

static uint64_t session_no(int from, int to) {
    uint64_t sid = 0;
    kad_routing_session(kad_node_routing(kad_net_node(net, from)),
                        kad_sim_id(kad_net_sim(net), to), &sid, NULL);
    return sid;
}

static void test_session_rule(void) {
    static const char *const leave[] = { "sv", "fv", "get_batch", "sub", "unsub",
                                         "ntf", "fn", "fn_r", "m_sv", "p_sync",
                                         "ri_data", "unknown" };
    static uint8_t buf[KAD_WIRE_SMALL_MAX];
    kad_counters_t before, after;
    uint64_t sid = session_no(caller, called);

    CHECK(sid != 0);
    kad_net_counters(net, called,&before);
    for (int round = 0; round < 20; round++)
        for (size_t i = 0; i < sizeof(leave) / sizeof(leave[0]); i++)
            CHECK(kad_net_raw(net, caller, called,buf,
                              named_frame(buf, sizeof(buf), leave[i])));
    kad_net_run(net, 1000);
    kad_net_counters(net, called,&after);
    CHECK(after.old_frames == before.old_frames + 20 * 9);
    CHECK(after.bad_frames == before.bad_frames);
    CHECK(session_no(caller, called) == sid);

    /* Each of the four, not decodable: closed. */
    static const char *const ours[] = { "kfn", "kst", "kgt", "kof" };
    for (int i = 0; i < 4; i++) {
        sid = session_no(caller, called);
        CHECK(sid != 0);
        CHECK(kad_net_raw(net, caller, called,buf, named_frame(buf, sizeof(buf),
                                                      ours[i])));
        kad_net_run(net, 5000);
        kad_net_counters(net, called,&after);
        CHECK(after.bad_frames == before.bad_frames + 1 + (uint64_t)i);
        CHECK(session_no(caller, called) != sid);
        kad_net_run(net, 1200000);          /* it is found again            */
    }

    /* An answer on a session that did not ask, and to a number not asked. */
    kad_net_counters(net, called,&before);
    size_t len = kad_wire_get_answer(buf, sizeof(buf), 12345, KAD_HOLDER_NOTHING,
                                     NULL, 0, false, 0);
    CHECK(kad_net_raw(net, caller, called,buf, len));
    kad_net_run(net, 200);
    kad_net_counters(net, called,&after);
    CHECK(after.stray_answers >= before.stray_answers + 1 &&
          after.bad_frames == before.bad_frames);
    settle();
}

/* ── 12. limits of clients ───────────────────────────────────────────── */

static void test_read_limits(void) {
    int c[KAD_K];
    kad_counters_t before, after;
    nodus_key_t who = *kad_net_identity(20), many = *kad_net_identity(21);
    uint32_t label = label_for(13, KAD_KIND_OWNED, false, c);
    nodus_key_t key = kad_net_key(13, KAD_KIND_OWNED, label);
    kad_want_t want = kad_want(KAD_KIND_OWNED, &key, NULL, NULL);
    kad_call_t *call[KAD_GETS_PER_MIN + 1];
    kad_now_t now;

    /* 8 at once on a connection; the 9th is busy before any lookup. */
    scripts_clear();
    kad_net_run(net, 61000);
    kad_net_counters(net, 0, &before);
    for (int i = 0; i < 9; i++)
        call[i] = kad_net_get_begin(net, 0, 10, &who, &want);
    CHECK(call[8]->done && call[8]->get.code == KAD_GET_UNAVAILABLE &&
          call[8]->get.reason == KAD_REASON_BUSY && call[8]->get.asked == 0);
    CHECK(!call[7]->done);
    kad_net_run(net, 20000);
    for (int i = 0; i < 9; i++) {
        CHECK(call[i]->answers == 1);
        CHECK(i == 8 || call[i]->get.code == KAD_GET_EMPTY);
        kad_call_free(call[i]);
    }
    kad_net_counters(net, 0, &after);
    CHECK(after.lookups[KAD_FOR_GET] == before.lookups[KAD_FOR_GET] + 8);
    CHECK(after.busy_clients == before.busy_clients + 1);

    /* 120 a minute for one identity, over two connections. */
    for (int i = 0; i <= KAD_GETS_PER_MIN; i++) {
        call[i] = kad_net_get_begin(net, 0, 20 + (uint64_t)(i % 2), &many, &want);
        kad_net_run(net, 250);
    }
    kad_net_run(net, 5000);
    int busy = 0;
    for (int i = 0; i <= KAD_GETS_PER_MIN; i++) {
        CHECK(call[i]->answers == 1);
        if (call[i]->get.reason == KAD_REASON_BUSY) {
            busy++;
            CHECK(i == KAD_GETS_PER_MIN);
        }
        kad_call_free(call[i]);
    }
    CHECK(busy == 1);
    /* Another identity is not concerned, and the minute passes. */
    call[0] = kad_net_get(net, 0, &want);
    CHECK(call[0]->get.code == KAD_GET_EMPTY);
    kad_call_free(call[0]);
    kad_net_run(net, 60000);
    call[0] = kad_net_get_begin(net, 0, 20, &many, &want);
    kad_net_run(net, 5000);
    CHECK(call[0]->get.code == KAD_GET_EMPTY);
    kad_call_free(call[0]);

    /* L25: 4 reads have room at a time (64 MiB, 16 MiB reserved for each),
     * more connections wait their turn. */
    const int at_once = (int)(KAD_READ_ROOM / KAD_READ_RESERVE);
    scripts_clear();
    for (int h = 0; h < KAD_K; h++)
        script[c[h]].get = SILENT;
    for (uint64_t i = 0; i < 20; i++)
        call[i] = kad_net_get_begin(net, 0, 100 + i, kad_net_identity(30 +
                                                                      (int)i),
                                    &want);
    kad_net_run(net, 3000);
    kad_net_counters(net, 0, &after);
    CHECK(after.read_room == KAD_READ_ROOM && after.client_requests == 20);
    int asked = 0;
    for (int h = 0; h < KAD_K; h++)
        asked += script[c[h]].gets;
    CHECK(asked == at_once * KAD_K);
    /* L28: four are through after 10 s, four after 20 s; the next four would be
     * after more than 30 s, and the last eight never get room: those 12 (20 less
     * two rounds) are told at 30 s. */
    kad_net_run(net, 40000);
    int late = 0;
    for (int i = 0; i < 20; i++) {
        CHECK(call[i]->answers == 1 &&
              call[i]->get.code == KAD_GET_UNAVAILABLE);
        CHECK(call[i]->ended - call[i]->began <= KAD_GET_MS);
        if (call[i]->get.reason == KAD_REASON_BUSY) {
            late++;
            CHECK(call[i]->ended - call[i]->began == KAD_GET_MS);
        }
        kad_call_free(call[i]);
    }
    CHECK(late == 20 - 2 * at_once);

    /* A client that is gone: its reads end, nobody is told. */
    for (int i = 0; i < 3; i++)
        call[i] = kad_net_get_begin(net, 0, 200, &who, &want);
    kad_net_run(net, 1000);
    now.ms = kad_sim_now(kad_net_sim(net));
    now.wall = kad_net_wall(net, 0);
    kad_node_client_gone(kad_net_node(net, 0), 200, &now);
    kad_net_counters(net, 0, &after);
    CHECK(after.client_requests == 0 && after.read_room == 0);
    kad_net_run(net, 40000);
    for (int i = 0; i < 3; i++) {
        CHECK(call[i]->answers == 0);
        kad_call_free(call[i]);
    }
    settle();
}

static void test_large_reads(void) {
    int c[KAD_K];
    kad_counters_t after;
    kad_call_t *call[6];

    /* Eight different largest records for one key: each read needs 8 times 4 MiB
     * (33.6 MiB), so one fits in the 64 MiB of L25 on top of the reserves of the
     * others; the others get by with fewer holders or later. */
    uint32_t label = label_for(14, KAD_KIND_OWNED, false, c);
    krec_t *r[KAD_K];
    for (int i = 0; i < KAD_K; i++) {
        r[i] = krec_new(14, KAD_KIND_OWNED, label, 5 + (uint64_t)i, SOON,
                        KAD_BODY_MAX);
        kad_net_seed(net, c[i], r[i]);
    }
    scripts_clear();
    no_corrections();
    kad_want_t want = kad_want(KAD_KIND_OWNED, &r[0]->rec.key, NULL, NULL);

    /* Room that grows beyond the reserves, proven by this test's own samples:
     * read_room_max counts from the start of the whole run and the tests before
     * this one have filled the room already. With 3 reads (3 reserves, one left
     * of the four that fit) and one silent holder, which keeps each read open for
     * 10 s with the 7 records it has, the room held must pass the 3 reserves.
     * It could fail falsely if the 100 ms samples missed the whole time the
     * records are held, which the 10 s of the silent holder excludes; it could
     * pass falsely only by room taken for something other than these reads, and
     * nothing else runs (the checks after it need all three FOUND). */
    const uint64_t spare_reserves = KAD_READ_ROOM / KAD_READ_RESERVE - 1;
    script[c[KAD_K - 1]].get = SILENT;
    for (uint64_t i = 0; i < spare_reserves; i++)
        call[i] = kad_net_get_begin(net, 0, 290 + i,
                                    kad_net_identity(50 + (int)i), &want);
    uint64_t peak = 0;
    for (int ms = 0; ms < 40000; ms += 100) {
        kad_net_run(net, 100);
        kad_net_counters(net, 0, &after);
        if (after.read_room > peak)
            peak = after.read_room;
    }
    CHECK(peak > spare_reserves * KAD_READ_RESERVE && peak <= KAD_READ_ROOM);
    for (uint64_t i = 0; i < spare_reserves; i++) {
        CHECK(call[i]->answers == 1 && call[i]->get.code == KAD_GET_FOUND &&
              call[i]->get.count == 1);
        kad_call_free(call[i]);
    }
    printf("    %llu reads, one holder silent: at most %llu MiB reserved and held\n",
           (unsigned long long)spare_reserves, (unsigned long long)(peak >> 20));
    scripts_clear();
    no_corrections();

    for (uint64_t i = 0; i < 6; i++)
        call[i] = kad_net_get_begin(net, 0, 300 + i,
                                    kad_net_identity(40 + (int)i), &want);
    kad_net_run(net, 40000);
    for (int i = 0; i < 6; i++) {
        CHECK(call[i]->answers == 1 && call[i]->get.code == KAD_GET_FOUND &&
              call[i]->get.count == 1);
        kad_call_free(call[i]);
    }
    kad_net_counters(net, 0, &after);
    CHECK(after.read_room_max <= KAD_READ_ROOM);
    /* Of the whole run so far (see above), not of this test alone. */
    CHECK(after.read_room_max > spare_reserves * KAD_READ_RESERVE);
    printf("    6 reads of 8 different 4 MiB records: at most %llu MiB held\n",
           (unsigned long long)(after.read_room_max >> 20));

    /* Stores: 16 MiB of one connection, then busy. */
    for (int i = 0; i < 5; i++)
        call[i] = kad_net_put_begin(net, 0, 400, r[i]);
    CHECK(call[3]->done && call[3]->put.code == KAD_PUT_NOT_STORED &&
          call[3]->put.reason == KAD_REASON_BUSY && !call[2]->done);
    kad_net_run(net, 25000);
    for (int i = 0; i < 5; i++) {
        CHECK(call[i]->answers == 1);
        kad_call_free(call[i]);
    }
    for (int i = 0; i < KAD_K; i++)
        krec_free(r[i]);
    settle();
}

static void test_store_time(void) {
    int c[KAD_K];
    uint32_t label = label_for(15, KAD_KIND_OWNED, false, c);
    krec_t *r = krec_new(15, KAD_KIND_OWNED, label, 5, SOON, 10);

    /* Silent holders: 10 s for them, and the client hears after that. */
    scripts_clear();
    for (int i = 1; i < KAD_K; i++)
        script[c[i]].store = SILENT;
    kad_call_t *a = kad_net_put_begin(net, 0, 500, r);
    kad_net_run(net, 25000);
    CHECK(a->answers == 1 && a->put.code == KAD_PUT_STORED &&
          a->put.stored == 1 && a->ended - a->began <= KAD_PUT_MS &&
          a->ended - a->began >= KAD_HOLDER_MS);
    kad_call_free(a);

    /* The client of a running store is gone: it is stored all the same. */
    krec_t *r2 = krec_new(15, KAD_KIND_OWNED, label, 6, SOON, 10);
    scripts_clear();
    kad_net_run(net, 1200000);
    a = kad_net_put_begin(net, 0, 501, r2);
    kad_now_t now;
    now.ms = kad_sim_now(kad_net_sim(net));
    now.wall = kad_net_wall(net, 0);
    kad_node_client_gone(kad_net_node(net, 0), 501, &now);
    kad_net_run(net, 5000);
    CHECK(a->answers == 0 && holders(r2) == 8);
    kad_call_free(a);

    /* The same for one that still waits for its lookup (L24). */
    kad_call_t *busy[KAD_CLIENT_LOOKUPS];
    kad_counters_t before, after;
    krec_t *r3 = krec_new(15, KAD_KIND_OWNED, label, 7, SOON, 10);
    kad_net_counters(net, 0, &before);
    for (int i = 0; i < KAD_CLIENT_LOOKUPS; i++)
        busy[i] = kad_net_put_begin(net, 0, 510 + (uint64_t)i, r2);
    a = kad_net_put_begin(net, 0, 502, r3);
    kad_net_counters(net, 0, &after);
    CHECK(after.lookups[KAD_FOR_PUT] ==
              before.lookups[KAD_FOR_PUT] + KAD_CLIENT_LOOKUPS &&
          after.client_requests == KAD_CLIENT_LOOKUPS + 1);
    now.ms = kad_sim_now(kad_net_sim(net));
    now.wall = kad_net_wall(net, 0);
    kad_node_client_gone(kad_net_node(net, 0), 502, &now);
    kad_net_run(net, 10000);
    CHECK(a->answers == 0 && holders(r3) == 8);
    kad_call_free(a);
    for (int i = 0; i < KAD_CLIENT_LOOKUPS; i++) {
        CHECK(busy[i]->answers == 1);
        kad_call_free(busy[i]);
    }
    krec_free(r);
    krec_free(r2);
    krec_free(r3);
    settle();
}

/* ── 13. T13 ─────────────────────────────────────────────────────────── */

#define T13_RECORDS 40
#define T13_OTHERS  20
#define T13_GREEDY  12          /* always so many asked for                 */

static void test_greedy_client(void) {
    const char *env = getenv("KAD_T13_SECONDS");
    long seconds = env ? strtol(env, NULL, 10) : 780;
    krec_t *r[T13_RECORDS];
    kad_call_t *other[T13_OTHERS] = { 0 }, *greedy[2 * T13_GREEDY] = { 0 };
    uint64_t next[T13_OTHERS], longest = 0, asked = 0, found = 0;
    uint64_t greedy_found = 0, greedy_busy = 0;
    kad_counters_t before, after;
    int wrong = 0;

    if (seconds < 10)
        seconds = 10;
    /* Stored nearly a day before, so that republish and maintenance fall due
     * during the load. */
    for (int i = 0; i < T13_RECORDS; i++) {
        r[i] = krec_new(200 + i, KAD_KIND_OWNED, 9000 + (uint32_t)i, 5, 0,
                        i % 8 == 0 ? 500000 : 3000);
        kad_put_result_t res = kad_net_put(net, 1 + i % 11, r[i]);
        CHECK(res.code == KAD_PUT_STORED && res.stored == 8);
    }
    kad_net_run(net, (KAD_STORE_MAINTAIN_SEC - 60) * 1000ull);

    uint64_t began = kad_sim_now(kad_net_sim(net)), wall = kad_net_wall(net, 0);
    uint64_t end = began + 1000 * (uint64_t)seconds;
    kad_net_counters(net, 0, &before);
    for (int i = 0; i < T13_OTHERS; i++)
        next[i] = began + 97 * (uint64_t)i;

    for (bool open = true; open; kad_net_run(net, 50)) {
        uint64_t now = kad_sim_now(kad_net_sim(net));
        open = false;
        for (int i = 0; i < 2 * T13_GREEDY; i++) {
            if (greedy[i] && !greedy[i]->done) {
                open = true;
                continue;
            }
            if (greedy[i]) {
                if (greedy[i]->get.code == KAD_GET_FOUND)
                    greedy_found++;
                else if (greedy[i]->get.reason == KAD_REASON_BUSY)
                    greedy_busy++;
                else
                    wrong++;
                kad_call_free(greedy[i]);
                greedy[i] = NULL;
            }
            if (now < end) {
                kad_want_t w = kad_want(KAD_KIND_OWNED,
                                        &r[i % T13_RECORDS]->rec.key, NULL,
                                        NULL);
                greedy[i] = kad_net_get_begin(net, 0,
                                              i < T13_GREEDY ? 1000 : 1001,
                                              kad_net_identity(50), &w);
                open = true;
            }
        }
        for (int i = 0; i < T13_OTHERS; i++) {
            if (other[i] && !other[i]->done) {
                open = true;
                continue;
            }
            if (other[i]) {
                uint64_t took = other[i]->ended - other[i]->began;
                if (took > longest)
                    longest = took;
                if (other[i]->get.code == KAD_GET_FOUND)
                    found++;
                kad_call_free(other[i]);
                other[i] = NULL;
                next[i] = now + 2000;
            }
            if (now < end && now >= next[i]) {
                const krec_t *what = r[(asked + (uint64_t)i) % T13_RECORDS];
                kad_want_t w = kad_want(KAD_KIND_OWNED, &what->rec.key, NULL,
                                        NULL);
                other[i] = kad_net_get_begin(net, 0, 2000 + (uint64_t)i,
                                             kad_net_identity(60 + i), &w);
                asked++;
            }
            open = open || now < end;
        }
    }
    kad_net_counters(net, 0, &after);

    CHECK(asked > 0 && found == asked && wrong == 0);
    CHECK(after.read_room_max <= KAD_READ_ROOM && after.read_room == 0);
    CHECK(greedy_busy > 0);
    /* No lookup for what was refused. */
    CHECK(after.lookups[KAD_FOR_GET] - before.lookups[KAD_FOR_GET] ==
          found + greedy_found);
    CHECK(greedy_found <= (uint64_t)KAD_GETS_PER_MIN *
                          ((uint64_t)seconds / 60 + 1));

    /* Republish and maintenance of everything this node holds. */
    int held = 0, republished = 0, maintained = 0;
    for (int i = 0; i < T13_RECORDS; i++) {
        kad_store_times_t t;
        if (!kad_net_holds(net, 0, r[i]))
            continue;
        held++;
        CHECK(kad_store_times(kad_net_store(net, 0), r[i]->rec.kind,
                              &r[i]->rec.key, &r[i]->rec.writer,
                              kad_net_wall(net, 0), &t) == 1);
        if (t.maintained >= wall)
            maintained++;
        if (t.republish_at > kad_net_wall(net, 0))
            republished++;
    }
    CHECK(held > 0 && republished == held);
    if (seconds >= 700)
        CHECK(maintained == held);
    else
        printf("    load shorter than 700 s: maintenance is not asserted\n");
    printf("    %ld s: 20 clients %llu reads, all found, longest %llu ms; the "
           "greedy one %llu read, %llu busy\n", seconds,
           (unsigned long long)found, (unsigned long long)longest,
           (unsigned long long)greedy_found, (unsigned long long)greedy_busy);
    printf("    %.1f reads/s; at most %llu MiB reserved; %d of %d records held "
           "here maintained\n",
           (double)(found + greedy_found) / (double)seconds,
           (unsigned long long)(after.read_room_max >> 20), maintained, held);
    for (int i = 0; i < T13_RECORDS; i++)
        krec_free(r[i]);
    settle();
}

static void run(const char *name, void (*fn)(void)) {
    int c0 = checks, f0 = failed;
    fn();
    printf("  %-44s %s (%d checks)\n", name, failed == f0 ? "PASS" : "FAIL",
           checks - c0);
    fflush(stdout);
}

int main(void) {
    printf("=== DHT node ===\n");
    net = kad_net_new(NODES, 5, NULL);
    kad_net_converge(net);
    scripts_clear();
    for (int i = 0; i < NODES; i++)
        CHECK(kad_routing_count(kad_node_routing(kad_net_node(net, i))) >= 8);
    caller = kad_net_hub(net);
    called = caller == 1 ? 2 : 1;
    while (caller2 == caller || caller2 == called ||
           !kad_net_open(net, caller2, called))
        caller2++;

    run("store, every count", test_store_counts);
    run("store, reasons", test_store_reasons);
    run("STALE and its correction", test_stale);
    run("STALE with room for one version", test_stale_room);
    run("NEWER that is not", test_false_newer);
    run("read, every count", test_read_counts);
    run("read, best version and correction", test_read_best);
    run("worked cases of 4.7", test_worked_cases);
    run("cut lookup", test_cut);
    run("pages of different holders", test_pages_differ);
    run("pages of lying holders", test_pages_lies);
    run("store changed between two pages", test_page_changed);
    run("expired neighbours", test_expired_neighbours);
    run("pages of ended entries", test_expired_pages);
    run("chain names", test_names);
    run("busy session", test_busy_session);
    run("session rule", test_session_rule);
    run("limits of reads", test_read_limits);
    run("largest records", test_large_reads);
    run("time of a store", test_store_time);
    run("one greedy client (T13)", test_greedy_client);
    kad_net_free(net);
    printf("\n%d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
