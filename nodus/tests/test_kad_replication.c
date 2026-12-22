/**
 * Nodus — DHT replication (src/kad/kad_node_keep.c) on the simulated network:
 * republish, maintenance, transfer, hand-off. Tests T6 and T9 of
 * docs/plans/approved/2026-12-22-new-dht-kademlia.md.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  1. In a 20-node network, 500 records stored through all nodes and 3 hours
 *     later: every record is on exactly its 8 closest nodes and on no other. A
 *     holder that was offered the version within the hour does not offer it (the
 *     number of offering nodes per record and hour is printed and bounded), a
 *     node's own offer moves its own timer, and nothing but offers was sent.
 *  2. A 21st node joins: within one republish interval and 10 minutes (and two
 *     minutes for the last runs to end) it has exactly the records it is among
 *     the 8 closest of, and the nodes it pushed out have dropped them; at no
 *     moment did such a node drop one before its 8 closest nodes held it.
 *  3. A node that starts again with an empty store has its records back after one
 *     republish interval.
 *  4. Networks of 7 and 8 nodes: every record on every node.
 *  5. Maintenance: the time of a holder's last own run is moved by no store and no
 *     offer in between, and by its own run within 24 hours and 10 minutes.
 *  6. A maintenance run in which one holder did not answer does not count: it is
 *     repeated about an hour later, not at once, until one is complete. The same
 *     for a holder that says NEWER and then sends a record that is not valid or
 *     not the one asked for, or none.
 *  7. Hand-off by a node outside the closest set keeps the copy when a closer node
 *     refuses it, when one does not answer, when one has a newer version (it is
 *     fetched and adopted, and nothing is deleted in that run), and when the local
 *     record is replaced while the offer is out; it is deleted by a later run,
 *     when 8 closer nodes hold the version.
 *  8. When all 8 holders stop at once the record is gone (the stated limit).
 *  9. Ended records leave the stores at the sweep.
 * 10. The same story with the same records gives the same messages.
 * T9 is a measurement and asserts only that the network keeps up: messages per
 * simulated hour by cause, lookups by cause, records per node, for a number of
 * records in 20 nodes and for one node with many records.
 *
 * ── BUILD FLAGS / ENVIRONMENT ───────────────────────────────────────────
 * No build flags; production constants on a simulated clock. T9 runs REDUCED by
 * default and prints the size that ran:
 *   KAD_T9_RECORDS   records in the 20-node network, default 1000; the plan's
 *                    second size is 100000 (signing and checking them takes many
 *                    minutes, the stores several GB in /tmp)
 *   KAD_T9_CEILING   records on the one node, default 2000; the byte ceiling of
 *                    L7 is 63604
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 * Nothing; a killed run leaves /tmp/kad_net_XXXXXX.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - Who holds a record is read from each node's store directly, not through the
 *    DHT's own read path. The oracle of the 8 closest nodes shares the distance
 *    function with the code; test_kad_record has vectors for it.
 *  - "At no moment" in 2 is looked at every 2 simulated minutes.
 *  - In a reduced T9 nothing is shown about the larger size: times per message
 *    are not measured, and the counts are linear in the records only as long as
 *    the 8 lookups of L24 suffice, which the overdue records show.
 *  - The simulated network loses no messages and has no bandwidth.
 */

#include "kad_net.h"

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

#define MINUTE 60000ull
#define HOUR   (60 * MINUTE)
#define SOON   (KAD_NET_WALL + 20 * KAD_NET_DAY)
#define INTERVAL (HOUR + 10 * MINUTE)       /* one republish interval       */

static void *xalloc(size_t n) {
    void *p = calloc(1, n ? n : 1);
    if (!p) {
        fprintf(stderr, "FATAL: out of memory\n");
        exit(1);
    }
    return p;
}

static uint64_t sum_requests(kad_net_t *net, kad_cause_t cause,
                             kad_method_t method) {
    uint64_t sum = 0;
    for (int i = 0; i < kad_sim_nodes(kad_net_sim(net)); i++) {
        kad_counters_t c;
        kad_net_counters(net, i, &c);
        sum += c.requests[cause][method];
    }
    return sum;
}

static int not_placed(kad_net_t *net, krec_t *const *r, int n) {
    int bad = 0;
    for (int i = 0; i < n; i++)
        if (!kad_net_placed(net, r[i]))
            bad++;
    return bad;
}

/** Every fifth is an entry of an OPEN key that four of them share. */
static krec_t **records(int n, uint32_t label, size_t body) {
    krec_t **r = xalloc((size_t)n * sizeof(r[0]));
    for (int i = 0; i < n; i++)
        r[i] = krec_new(i % 200, i % 5 == 4 ? KAD_KIND_OPEN : KAD_KIND_OWNED,
                        label + (uint32_t)(i % 5 == 4 ? i / 20 : i), 1, SOON,
                        body + (size_t)(i % 7));
    return r;
}

static void records_free(krec_t **r, int n) {
    for (int i = 0; i < n; i++)
        krec_free(r[i]);
    free(r);
}

/* ── 1. to 3. twenty nodes ───────────────────────────────────────────── */

#define MANY 500

/** Nobody who is not among the 8 closest any more lets go before they hold it. */
static int dropped_too_early(kad_net_t *net, krec_t *const *r, int n) {
    int bad = 0;
    for (int i = 0; i < n; i++) {
        int c[KAD_K], close = 0, all = 0;
        int k = kad_net_closest(net, &r[i]->rec.key, c);
        for (int j = 0; j < k; j++)
            close += kad_net_holds(net, c[j], r[i]) ? 1 : 0;
        for (int j = 0; j < kad_sim_nodes(kad_net_sim(net)); j++)
            all += kad_net_holds(net, j, r[i]) ? 1 : 0;
        /* 8 held it before the newcomer; the copy of a pushed-out node goes only
         * when the closest 8 are complete. */
        if (all < 8 || (all == close && close < 8))
            bad++;
    }
    return bad;
}

static void test_twenty(void) {
    kad_net_t *net = kad_net_new(20, 21, NULL);
    krec_t **r = records(MANY, 100, 200);

    kad_net_converge(net);
    for (int i = 0; i < MANY; i++) {
        kad_put_result_t res = kad_net_put(net, (7 * i) % 20, r[i]);
        CHECK(res.code == KAD_PUT_STORED && res.stored == 8 && res.asked == 8);
    }
    CHECK(not_placed(net, r, MANY) == 0);
    kad_net_run(net, 3 * HOUR);
    CHECK(not_placed(net, r, MANY) == 0);

    /* Every cycle is an hour plus the smallest offset of the 8 holders, so 3
     * hours have 2 cycles for all records and a third for a few. A run of a
     * holder offers to the 7 others; it may serve several entries of an OPEN key
     * (a fifth of the records, four to a key), so there can be fewer runs than
     * records. */
    double runs = (double)sum_requests(net, KAD_FOR_REPUBLISH, KAD_OFFER) / 7;
    printf("    offering nodes per record and republish cycle: %.2f\n",
           runs / (2.0 * MANY));
    CHECK(runs >= 2.0 * MANY * 0.8 && runs <= 2.0 * MANY * 1.5);
    CHECK(sum_requests(net, KAD_FOR_REPUBLISH, KAD_STORE) == 0);
    CHECK(sum_requests(net, KAD_FOR_REPUBLISH, KAD_GET) == 0);
    int overdue = 0;
    for (int i = 0; i < MANY; i++)
        for (int j = 0; j < 20; j++) {
            kad_store_times_t t;
            uint64_t now = kad_net_wall(net, j);
            if (kad_store_times(kad_net_store(net, j), r[i]->rec.kind,
                                &r[i]->rec.key, &r[i]->rec.writer, now,
                                &t) == 1 && t.republish_at + 5 < now)
                overdue++;
        }
    CHECK(overdue == 0);

    /* 2. a newcomer */
    int new_node = kad_net_add(net);
    kad_net_join(net, new_node, 0);
    int early = 0;
    for (uint64_t t = 0; t < INTERVAL + 2 * MINUTE; t += 2 * MINUTE) {
        kad_net_run(net, 2 * MINUTE);
        early += dropped_too_early(net, r, MANY);
    }
    CHECK(early == 0);
    int has = 0, should = 0, wrong = 0;
    for (int i = 0; i < MANY; i++) {
        int c[KAD_K], k = kad_net_closest(net, &r[i]->rec.key, c);
        bool in = false;
        for (int j = 0; j < k; j++)
            in = in || c[j] == new_node;
        bool holds = kad_net_holds(net, new_node, r[i]);
        has += holds ? 1 : 0;
        should += in ? 1 : 0;
        wrong += holds != in ? 1 : 0;
    }
    CHECK(wrong == 0 && should > MANY / 5);
    printf("    the newcomer holds %d of %d records, it should %d\n", has, MANY,
           should);
    CHECK(sum_requests(net, KAD_FOR_TRANSFER, KAD_OFFER) > 0 &&
          sum_requests(net, KAD_FOR_TRANSFER, KAD_STORE) > 0);
    CHECK(not_placed(net, r, MANY) == 0);

    /* 3. a node with an empty store */
    kad_net_stop(net, 3, false);
    kad_net_start(net, 3, true, 0);
    int gone = 0;
    for (int i = 0; i < MANY; i++)
        gone += kad_net_holds(net, 3, r[i]) ? 0 : 1;
    CHECK(gone == MANY);
    kad_net_run(net, INTERVAL + 2 * MINUTE);
    CHECK(not_placed(net, r, MANY) == 0);

    records_free(r, MANY);
    kad_net_free(net);
}

/* ── 4. seven and eight nodes ────────────────────────────────────────── */

static void test_small(void) {
    for (int nodes = 7; nodes <= 8; nodes++) {
        kad_net_t *net = kad_net_new(nodes, 30 + (uint32_t)nodes, NULL);
        krec_t **r = records(60, 5000, 50);
        kad_net_converge(net);
        for (int i = 0; i < 60; i++) {
            kad_put_result_t res = kad_net_put(net, i % nodes, r[i]);
            CHECK(res.code == KAD_PUT_STORED && res.stored == nodes &&
                  res.asked == nodes);
        }
        kad_net_run(net, 3 * HOUR);
        int missing = 0;
        for (int i = 0; i < 60; i++)
            for (int j = 0; j < nodes; j++)
                missing += kad_net_holds(net, j, r[i]) ? 0 : 1;
        CHECK(missing == 0);
        records_free(r, 60);
        kad_net_free(net);
    }
}

/* ── a node that behaves differently for one key ─────────────────────── */

typedef struct {
    nodus_key_t   key;
    bool          silent;               /* to offers                        */
    bool          refuse;               /* stores                           */
    const krec_t *replace;              /* put into `victim` at its offer   */
    int           victim;
    int           offers_from[32];      /* offers seen, by sender           */
} spy_t;

static bool spy(void *ctx, kad_net_t *net, int node, int from,
                const kad_session_ref_t *s, const kad_msg_t *msg) {
    spy_t *p = ctx;
    static uint8_t buf[KAD_WIRE_SMALL_MAX];

    if (msg->method == KAD_OFFER && nodus_key_cmp(&msg->key, &p->key) == 0) {
        p->offers_from[from]++;
        if (p->replace && from == p->victim) {
            kad_net_seed(net, p->victim, p->replace);
            p->replace = NULL;
        }
        return p->silent;
    }
    if (msg->method == KAD_STORE && p->refuse &&
        nodus_key_cmp(&msg->recs[0].key, &p->key) == 0) {
        kad_net_reply(net, node, s, buf,
                      kad_wire_store_answer(buf, sizeof(buf), msg->t,
                                            KAD_STORE_REFUSED,
                                            KAD_REASON_NODE_FULL, NULL));
        return true;
    }
    return false;
}

static uint64_t maintained(kad_net_t *net, int node, const krec_t *r) {
    kad_store_times_t t;
    return kad_store_times(kad_net_store(net, node), r->rec.kind, &r->rec.key,
                           &r->rec.writer, kad_net_wall(net, node), &t) == 1
         ? t.maintained : 0;
}

/* ── 5. and 6. maintenance ───────────────────────────────────────────── */

static void test_maintenance(void) {
    enum { N = 24, NODES = 10 };
    kad_net_t *net = kad_net_new(NODES, 41, NULL);
    krec_t **r = records(N, 7000, 100);
    uint64_t first[N][NODES], stored = 0;
    spy_t p;

    kad_net_converge(net);
    for (int i = 0; i < N; i++) {
        CHECK(kad_net_put(net, i % NODES, r[i]).stored == 8);
        stored = kad_net_wall(net, 0);
    }
    for (int i = 0; i < N; i++)
        for (int j = 0; j < NODES; j++)
            first[i][j] = maintained(net, j, r[i]);

    /* 23 hours of republish and repeated stores. */
    for (int h = 0; h < 23; h++) {
        CHECK(kad_net_put(net, h % NODES, r[h % N]).code == KAD_PUT_STORED);
        kad_net_run(net, HOUR - 5000);
    }
    int moved = 0;
    for (int i = 0; i < N; i++)
        for (int j = 0; j < NODES; j++)
            moved += maintained(net, j, r[i]) != first[i][j] ? 1 : 0;
    CHECK(moved == 0);

    /* One of the holders of the last record ignores offers of it from now on. */
    const krec_t *hard = r[N - 1];
    int c[KAD_K];
    CHECK(kad_net_closest(net, &hard->rec.key, c) == KAD_K);
    memset(&p, 0, sizeof(p));
    p.key = hard->rec.key;
    p.silent = true;
    p.victim = -1;
    kad_net_hook(net, c[3], spy, &p);

    uint64_t until = stored + KAD_STORE_MAINTAIN_SEC + 600 + 15;
    kad_net_run(net, (until - kad_net_wall(net, 0)) * 1000);
    int late = 0, soon = 0, lasting = 0;
    for (int i = 0; i < N; i++)
        for (int j = 0; j < NODES; j++) {
            uint64_t t = maintained(net, j, r[i]);
            if (first[i][j] == 0)
                continue;
            if (r[i] == hard && j != c[3]) {
                /* unfinished: a holder did not answer */
                lasting += t == first[i][j] ? 1 : 0;
                continue;
            }
            if (t < first[i][j] + KAD_STORE_MAINTAIN_SEC)
                soon++;
            if (t > first[i][j] + KAD_STORE_MAINTAIN_SEC + 600 + 12)
                late++;
        }
    CHECK(soon == 0 && late == 0);
    CHECK(lasting == 7);

    /* 6. Hourly, not more often: from each of the 7 others at most one run of
     * republish and one of maintenance an hour. */
    memset(p.offers_from, 0, sizeof(p.offers_from));
    kad_net_run(net, 5 * HOUR);
    for (int i = 0; i < KAD_K; i++) {
        if (i == 3)
            continue;
        CHECK(maintained(net, c[i], hard) == first[N - 1][c[i]]);
        CHECK(p.offers_from[c[i]] >= 3 && p.offers_from[c[i]] <= 11);
    }
    /* It answers again: the next repetition finishes. */
    p.silent = false;
    uint64_t again = kad_net_wall(net, 0);
    kad_net_run(net, INTERVAL + 3 * MINUTE);
    for (int i = 0; i < KAD_K; i++)
        CHECK(i == 3 || maintained(net, c[i], hard) >= again);

    records_free(r, N);
    kad_net_free(net);
}

/** Claims a newer version at every offer of the key, and then sends a record that
 *  is not one, or has nothing (sends is NULL). */
typedef struct {
    nodus_key_t   key;
    const krec_t *sends;
    int           offers, gets;
} liar_t;

static bool claims_newer(void *ctx, kad_net_t *net, int node, int from,
                         const kad_session_ref_t *s, const kad_msg_t *msg) {
    liar_t *l = ctx;
    static uint8_t buf[KAD_WIRE_SMALL_MAX];
    const kad_record_t *rec = l->sends ? &l->sends->rec : NULL;
    size_t len;

    (void)from;
    if (msg->method == KAD_OFFER && nodus_key_cmp(&msg->key, &l->key) == 0) {
        uint8_t ans[KAD_STORE_OFFER_MAX];
        for (size_t i = 0; i < msg->offer_count; i++)
            ans[i] = KAD_OFFER_NEWER;
        l->offers++;
        len = kad_wire_offer_answer(buf, sizeof(buf), msg->t, ans,
                                    msg->offer_count);
    } else if (msg->method == KAD_GET &&
               nodus_key_cmp(&msg->want.key, &l->key) == 0) {
        l->gets++;
        len = kad_wire_get_answer(buf, sizeof(buf), msg->t,
                                  rec ? KAD_HOLDER_RECORDS : KAD_HOLDER_NOTHING,
                                  rec ? &rec : NULL, rec ? 1 : 0, false, 0);
    } else {
        return false;
    }
    kad_net_reply(net, node, s, buf, len);
    return true;
}

static void test_maintenance_lie(void) {
    kad_net_t *net = kad_net_new(10, 43, NULL);
    int c[KAD_K];
    liar_t l;

    kad_net_converge(net);
    for (int how = 0; how < 3; how++) {
        krec_t *r = krec_new(700 + how, KAD_KIND_OWNED, 7700, 5, SOON, 100);
        krec_t *lie = krec_new(how == 0 ? 700 : 709, KAD_KIND_OWNED, 7700, 9,
                               SOON, 100);          /* else another key     */
        uint64_t first[KAD_K];

        if (how == 0)
            lie->rec.sig.bytes[3] ^= 1;
        CHECK(kad_net_closest(net, &r->rec.key, c) == KAD_K);
        CHECK(kad_net_put(net, 0, r).stored == 8);
        for (int i = 0; i < KAD_K; i++)
            first[i] = maintained(net, c[i], r);
        memset(&l, 0, sizeof(l));
        l.key = r->rec.key;
        l.sends = how == 2 ? NULL : lie;
        kad_net_hook(net, c[3], claims_newer, &l);
        kad_net_run(net, 27 * HOUR);
        CHECK(l.offers > 0 && l.gets > 0);
        for (int i = 0; i < KAD_K; i++)
            CHECK(i == 3 || maintained(net, c[i], r) == first[i]);
        CHECK(kad_net_placed(net, r));

        kad_net_hook(net, c[3], NULL, NULL);
        uint64_t again = kad_net_wall(net, 0);
        kad_net_run(net, INTERVAL + 3 * MINUTE);
        for (int i = 0; i < KAD_K; i++)
            CHECK(i == 3 || maintained(net, c[i], r) >= again);
        krec_free(r);
        krec_free(lie);
    }
    kad_net_free(net);
}

/* ── 7. hand-off ─────────────────────────────────────────────────────── */

/** A node outside the closest set. */
static int outsider(kad_net_t *net, const int c[KAD_K]) {
    for (int i = 0; i < kad_sim_nodes(kad_net_sim(net)); i++) {
        bool in = false;
        for (int j = 0; j < KAD_K; j++)
            in = in || c[j] == i;
        if (!in)
            return i;
    }
    return -1;
}

static uint64_t handed(kad_net_t *net, int node) {
    kad_counters_t c;
    kad_net_counters(net, node, &c);
    return c.handed_off;
}

static void test_hand_off(void) {
    enum { CLEAR = 0, REFUSED, UNANSWERED, NEWER_THERE, REPLACED, HOWS };
    kad_net_t *net = kad_net_new(12, 51, NULL);
    kad_net_converge(net);

    for (int how = 0; how < HOWS; how++) {
        krec_t *r = krec_new(300 + how, KAD_KIND_OWNED, 8000, 5, SOON, 100);
        krec_t *newer = krec_new(300 + how, KAD_KIND_OWNED, 8000, 6, SOON, 90);
        int c[KAD_K];
        spy_t p;

        CHECK(kad_net_closest(net, &r->rec.key, c) == KAD_K);
        int x = outsider(net, c);
        memset(&p, 0, sizeof(p));
        p.key = r->rec.key;
        p.victim = x;
        for (int i = 0; i < KAD_K; i++)
            if (i != 4)
                kad_net_seed(net, c[i], r);
        kad_net_seed(net, x, r);
        switch (how) {
        case REFUSED:
            p.refuse = true;
            break;
        case UNANSWERED:
            kad_net_seed(net, c[4], r);
            p.silent = true;
            break;
        case NEWER_THERE:
            kad_net_seed(net, c[4], newer);
            break;
        case REPLACED:
            kad_net_seed(net, c[4], r);
            p.replace = newer;
            break;
        default:                        /* the eighth holder just lacks it  */
            break;
        }
        kad_net_hook(net, c[4], spy, &p);
        uint64_t before = handed(net, x);

        if (how == REFUSED || how == UNANSWERED) {
            kad_net_run(net, 3 * HOUR);
            CHECK(p.offers_from[x] >= 2 && p.offers_from[x] <= 3);
            CHECK(kad_net_holds(net, x, r) && handed(net, x) == before);
            p.refuse = p.silent = false;
        }
        if (how <= UNANSWERED) {
            kad_net_run(net, INTERVAL + MINUTE);
            CHECK(!kad_net_holds(net, x, r) && handed(net, x) == before + 1);
            CHECK(kad_net_placed(net, r));
        } else {
            /* When its version changes, and when the copy goes. */
            uint64_t changed = 0, dropped = 0;
            for (uint64_t t = 0; t < 4 * HOUR; t += 5000) {
                kad_net_run(net, 5000);
                uint64_t now = kad_sim_now(kad_net_sim(net));
                bool has_newer = kad_net_holds(net, x, newer);
                if (has_newer && !changed)
                    changed = now;
                if (!has_newer && !kad_net_holds(net, x, r) && !dropped)
                    dropped = now;
            }
            /* Not in the run in which it changed, but in the next. */
            CHECK(changed != 0 && dropped >= changed + HOUR - 5000);
            CHECK(handed(net, x) == before + 1);
            CHECK(kad_net_placed(net, newer));
        }
        kad_net_hook(net, c[4], NULL, NULL);
        krec_free(r);
        krec_free(newer);
    }
    kad_net_free(net);
}

/* ── 8. and 9. the end of a record ───────────────────────────────────── */

static void test_ends(void) {
    kad_net_t *net = kad_net_new(20, 61, NULL);
    kad_net_converge(net);
    uint64_t wall = kad_net_wall(net, 0);

    krec_t *r = krec_new(1, KAD_KIND_OWNED, 1, 5, SOON, 100);
    krec_t *brief = krec_new(2, KAD_KIND_OWNED, 2, 5, wall + 7200, 100);
    CHECK(kad_net_put(net, 0, r).stored == 8);
    CHECK(kad_net_put(net, 0, brief).stored == 8);
    kad_net_run(net, 2 * HOUR + 11 * MINUTE);
    uint64_t rows = 0, swept = 0;
    for (int i = 0; i < 20; i++) {
        kad_store_stats_t st;
        kad_counters_t c;
        CHECK(kad_store_stats(kad_net_store(net, i), &st) == 0);
        kad_net_counters(net, i, &c);
        rows += st.records;
        swept += c.swept;
    }
    CHECK(rows == 8 && swept == 8);

    int c[KAD_K];
    CHECK(kad_net_closest(net, &r->rec.key, c) == KAD_K);
    for (int i = 0; i < KAD_K; i++)
        kad_net_stop(net, c[i], true);
    kad_net_run(net, 3 * HOUR);
    int left = 0;
    for (int i = 0; i < 20; i++)
        if (kad_sim_up(kad_net_sim(net), i) && kad_net_holds(net, i, r))
            left++;
    CHECK(left == 0);
    krec_free(r);
    krec_free(brief);
    kad_net_free(net);
}

/* ── 10. the same every time ─────────────────────────────────────────── */

static uint64_t story(krec_t *const *r, int n, uint64_t *sent) {
    kad_net_t *net = kad_net_new(10, 71, NULL);
    kad_net_converge(net);
    for (int i = 0; i < n; i++)
        kad_net_put(net, i % 10, r[i]);
    kad_net_stop(net, 4, true);
    kad_net_run(net, HOUR);
    kad_net_start(net, 4, true, 1);
    int j = kad_net_add(net);
    kad_net_join(net, j, 2);
    kad_net_run(net, 2 * HOUR);
    for (int i = 0; i < n; i++) {
        kad_want_t want = kad_want(r[i]->rec.kind, &r[i]->rec.key, NULL, NULL);
        kad_call_free(kad_net_get(net, (3 * i) % 10, &want));
    }
    uint64_t trace = kad_sim_trace(kad_net_sim(net));
    *sent = 0;
    for (int k = 0; k < KAD_SIM_KINDS; k++)
        *sent += kad_sim_sent(kad_net_sim(net), k);
    kad_net_free(net);
    return trace;
}

static void test_repeatable(void) {
    krec_t **r = records(20, 9000, 100);
    uint64_t sent_a, sent_b;
    uint64_t a = story(r, 20, &sent_a), b = story(r, 20, &sent_b);
    CHECK(a == b && sent_a == sent_b && sent_a > 1000);
    records_free(r, 20);
}

/* ── T9 ──────────────────────────────────────────────────────────────── */

typedef struct {
    uint64_t runs[KAD_CAUSES];              /* lookups                      */
    uint64_t find[KAD_CAUSES];              /* nodes asked by them          */
    uint64_t requests[KAD_CAUSES][KAD_METHODS];
    uint64_t sent;                          /* messages of all kinds        */
} sums_t;

/** node -1: all nodes. */
static sums_t sums(kad_net_t *net, int node) {
    sums_t s;
    memset(&s, 0, sizeof(s));
    for (int i = 0; i < kad_sim_nodes(kad_net_sim(net)); i++) {
        kad_counters_t c;
        if (node >= 0 && i != node)
            continue;
        kad_net_counters(net, i, &c);
        for (int k = 0; k < KAD_CAUSES; k++) {
            s.runs[k] += c.lookups[k];
            s.find[k] += c.lookup_asked[k];
            for (int m = 0; m < KAD_METHODS; m++)
                s.requests[k][m] += c.requests[k][m];
        }
        for (int m = 0; m < KAD_METHODS; m++)
            for (int t = 0; t < KAD_TYPES; t++)
                s.sent += c.sent[m][t];
    }
    return s;
}

static void print_cause(const char *name, const sums_t *a, const sums_t *b,
                        kad_cause_t k) {
    printf("      %-12s %8llu lookups asking %8llu nodes; %8llu offers, "
           "%7llu stores, %6llu gets\n", name,
           (unsigned long long)(b->runs[k] - a->runs[k]),
           (unsigned long long)(b->find[k] - a->find[k]),
           (unsigned long long)(b->requests[k][KAD_OFFER] -
                                a->requests[k][KAD_OFFER]),
           (unsigned long long)(b->requests[k][KAD_STORE] -
                                a->requests[k][KAD_STORE]),
           (unsigned long long)(b->requests[k][KAD_GET] -
                                a->requests[k][KAD_GET]));
}

static uint64_t rows_of(kad_net_t *net, int node) {
    kad_store_stats_t st;
    CHECK(kad_store_stats(kad_net_store(net, node), &st) == 0);
    return st.records;
}

/** Records that have been due for more than 10 s on a node, at most 1000. */
static size_t overdue_on(kad_net_t *net, int node, kad_iter_t which) {
    static kad_store_entry_t e[1000];
    size_t n = 0;
    bool more;
    CHECK(kad_store_iter(kad_net_store(net, node), which,
                         kad_net_wall(net, node) - 10, NULL, e, 1000, &n,
                         &more) == 0);
    return n;
}

/**
 * `count` records on their 8 closest nodes; with `on_zero` only such that node 0
 * is one of them. Their republish falls due evenly over the first hour, their
 * maintenance over the third. Written past the network: signing and the first
 * check are the cost of this.
 */
static void measure(long count, bool on_zero) {
    kad_net_t *net = kad_net_new(20, 81, NULL);
    int who = on_zero ? 0 : -1;
    uint32_t label = 1;

    kad_net_converge(net);
    uint64_t wall = kad_net_wall(net, 0);
    for (long i = 0; i < count; i++) {
        int identity = (int)(i % 1000), c[KAD_K];
        for (;; label++) {
            nodus_key_t key = kad_net_key(identity, KAD_KIND_OWNED, label);
            bool zero = false;
            kad_net_closest(net, &key, c);
            for (int j = 0; j < KAD_K; j++)
                zero = zero || c[j] == 0;
            if (zero || !on_zero)
                break;
        }
        krec_t *r = krec_new(identity, KAD_KIND_OWNED, label++, 1, SOON, 0);
        uint64_t part = (uint64_t)i * 3600 / (uint64_t)count;
        uint64_t maintain = wall - KAD_STORE_MAINTAIN_SEC + 7200 + part;
        uint64_t publish = wall - KAD_STORE_REPUBLISH_SEC + part;
        for (int j = 0; j < KAD_K; j++) {
            kad_put_out_t out;
            kad_store_t *st = kad_net_store(net, c[j]);
            CHECK(kad_store_put(st, &r->rec, maintain, NULL, NULL, &out) ==
                  KAD_PUTRES_STORED);
            kad_put_out_free(&out);
            CHECK(kad_store_mark_published(st, KAD_KIND_OWNED, &r->rec.key,
                                           &r->rec.writer, &r->digest,
                                           publish) == 1);
        }
        krec_free(r);
    }

    uint64_t least = UINT64_MAX, most = 0;
    for (int i = 0; i < 20; i++) {
        uint64_t n = rows_of(net, i);
        least = n < least ? n : least;
        most = n > most ? n : most;
    }
    printf("    %ld records in 20 nodes (%s): %llu to %llu per node\n", count,
           on_zero ? "all of them on node 0, whose numbers follow"
                   : "numbers of all nodes together",
           (unsigned long long)least, (unsigned long long)most);

    static const char *const hour[3] = {
        "hour 1, republish", "hour 2, republish",
        "hour 3, republish and one day's maintenance"
    };
    for (int h = 0; h < 3; h++) {
        sums_t a = sums(net, who);
        kad_net_run(net, HOUR + (h == 2 ? 11 * MINUTE : 0));
        sums_t b = sums(net, who);
        printf("     %s%s: %llu messages sent\n", hour[h],
               h == 2 ? " (71 min)" : "",
               (unsigned long long)(b.sent - a.sent));
        print_cause("republish", &a, &b, KAD_FOR_REPUBLISH);
        print_cause("maintenance", &a, &b, KAD_FOR_MAINTAIN);
        print_cause("refresh", &a, &b, KAD_FOR_REFRESH);
        size_t late = 0;
        for (int i = 0; i < 20; i++)
            if (who < 0 || i == who)
                late += overdue_on(net, i, KAD_ITER_REPUBLISH) +
                        overdue_on(net, i, KAD_ITER_MAINTAIN);
        printf("      overdue at its end: %zu\n", late);
        if (count <= 5000)
            CHECK(late == 0);
    }
    if (!on_zero) {
        sums_t a = sums(net, -1);
        int j = kad_net_add(net);
        kad_net_join(net, j, 0);
        kad_net_run(net, INTERVAL);
        sums_t b = sums(net, -1);
        printf("     a 21st node joins, 70 min:\n");
        print_cause("transfer", &a, &b, KAD_FOR_TRANSFER);
        printf("      it holds %llu records\n",
               (unsigned long long)rows_of(net, j));
    }
    fflush(stdout);
    kad_net_free(net);
}

static long from_env(const char *name, long standard) {
    const char *v = getenv(name);
    long n = v ? strtol(v, NULL, 10) : standard;
    if (n < 1)
        n = standard;
    printf("    %s = %ld%s\n", name, n, v ? "" : " (reduced default)");
    return n;
}

static void test_measure(void) {
    measure(from_env("KAD_T9_RECORDS", 1000), false);
    measure(from_env("KAD_T9_CEILING", 2000), true);
}

static void run(const char *name, void (*fn)(void)) {
    int c0 = checks, f0 = failed;
    fn();
    printf("  %-44s %s (%d checks)\n", name, failed == f0 ? "PASS" : "FAIL",
           checks - c0);
    fflush(stdout);
}

int main(void) {
    printf("=== DHT replication ===\n");
    run("20 nodes, 500 records; join; empty store", test_twenty);
    run("7 and 8 nodes", test_small);
    run("maintenance", test_maintenance);
    run("maintenance, false NEWER", test_maintenance_lie);
    run("hand-off", test_hand_off);
    run("ended records, all holders gone", test_ends);
    run("the same every time", test_repeatable);
    run("measurement (T9)", test_measure);
    printf("\n%d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
