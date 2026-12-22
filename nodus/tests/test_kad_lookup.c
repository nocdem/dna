/**
 * Nodus — DHT node lookup (src/kad/kad_lookup.c) on the simulated network
 * (kad_sim.h). Test T4 of
 * docs/plans/approved/2026-12-22-new-dht-kademlia.md.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  1. In networks of 1, 4, 5, 7, 8, 9, 20 and 50 nodes that joined through one
 *     node and ran 3 refresh rounds, the closest set of a lookup equals the true
 *     closest nodes found by brute force, for 1 000 keys each.
 *  2. 32 lookups at once in one node end with the same right sets; a 33rd is
 *     refused. A callback may start the next lookup.
 *  3. Nodes that do not answer are in no closest set, whether they never
 *     answered or fell silent later.
 *  4. A lookup with a closer candidate that was asked and has not answered is not
 *     COMPLETE; it ends when that request's 3 seconds are over.
 *  5. A lookup that does not converge in 10 seconds, session set-up included,
 *     ends CUT, at 10 seconds and with an empty set; the same network with
 *     quick sessions ends COMPLETE, and running out of candidates is COMPLETE.
 *     Named silent nodes alone can cause it.
 *  6. A node named with wrong addresses (refused, hanging, somebody else's) and
 *     a right one is reached in every order, as long as the right one is among
 *     the first 4.
 *  7. L29 on answers: 4 nodes of one group in an answer are lost and the rest
 *     kept, 3 are kept, and the lost ones are still found through other answers.
 *  8. In the middle of a lookup: a candidate leaves the role list before or after
 *     its answer; its program stops; its session breaks (it is asked again); the
 *     role list cannot be read (never COMPLETE meanwhile).
 *  9. A cancelled lookup calls nobody, and what comes in after the end of a
 *     cancelled or cut lookup does no harm.
 * 10. An answer with more than 8 nodes or an id twice, and "busy", fail that
 *     candidate only; ids off the role list are never dialled.
 * 11. Sessions closed for idling do not cost a node its contacts.
 * 12. A finished lookup counts as "a lookup in that bucket" for the next refresh
 *     round; the round's own lookups do not.
 * 13. The same run gives the same message sequence.
 *
 * ── BUILD FLAGS / ENVIRONMENT ───────────────────────────────────────────
 * None. Production constants (3 s, 10 s, 10 minutes) on a simulated clock.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 * Nothing.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The brute-force oracle uses kad_distance_cmp like the code under test; that
 *    function has its own vectors in test_kad_record.
 *  - The oracle knows nothing of address groups: every simulated node has a
 *    group of its own, except in the cases of 7.
 *  - Part 1 is shown for these fixed ids and keys, not proven for all networks.
 *  - The simulated network has no bandwidth and no CPU cost: that 10 seconds are
 *    enough on the real one is not shown here.
 *  - A session here is a table entry; that the real 4002 pool reports its events
 *    in this way is for the test of the integration.
 */

#include "kad_sim.h"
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

/* ── helpers ─────────────────────────────────────────────────────────── */

static uint32_t lfsr = 0x1234567;
static nodus_key_t next_key(void) {         /* a fixed sequence */
    nodus_key_t k;
    for (int i = 0; i < NODUS_KEY_BYTES; i++) {
        for (int j = 0; j < 8; j++)
            lfsr = (lfsr >> 1) ^ (0xEDB88320u & (0u - (lfsr & 1u)));
        k.bytes[i] = (uint8_t)lfsr;
    }
    return k;
}

static kad_sim_config_t config(uint32_t seed) {
    kad_sim_config_t c;
    memset(&c, 0, sizeof(c));
    c.seed = seed;
    c.latency_ms = 20;
    c.spread_ms = 30;
    c.setup_ms = 60;
    return c;
}

static kad_sim_t *network(const kad_sim_config_t *cfg, int nodes) {
    kad_sim_t *s = kad_sim_new(cfg);
    for (int i = 0; i < nodes; i++) kad_sim_add(s);
    return s;
}

/** Is the result COMPLETE with exactly the true closest set. */
static bool is_true_set(const kad_sim_t *s, int asker, const nodus_key_t *key,
                        const kad_lookup_result_t *res) {
    int want[KAD_K];
    int n = kad_sim_closest(s, key, asker, want);
    int self_at = -1;

    if (res->outcome != KAD_LOOKUP_COMPLETE || res->count != n ||
        nodus_key_cmp(&res->target, key) != 0)
        return false;
    for (int i = 0; i < n; i++) {
        kad_contact_t c = kad_sim_contact(s, want[i]);
        if (want[i] == asker) {
            self_at = i;
            c.addr.ip = 0;
            c.addr.port = 0;
        }
        if (nodus_key_cmp(&res->closest[i].id, &c.id) != 0 ||
            res->closest[i].addr.ip != c.addr.ip ||
            res->closest[i].addr.port != c.addr.port)
            return false;
    }
    return res->self_at == self_at;
}

static bool in_set(const kad_sim_t *s, const kad_lookup_result_t *res,
                   int node) {
    for (int i = 0; i < res->count; i++)
        if (nodus_key_cmp(&res->closest[i].id, kad_sim_id(s, node)) == 0)
            return true;
    return false;
}

typedef struct {
    bool                done;
    int                 calls;
    kad_lookup_result_t res;
} box_t;

static void on_done(void *ctx, const kad_lookup_result_t *res) {
    box_t *b = ctx;
    b->res = *res;
    b->calls++;
    b->done = true;
}

static uint64_t start(kad_sim_t *s, int node, const nodus_key_t *key,
                      box_t *b) {
    memset(b, 0, sizeof(*b));
    return kad_lookup_start(kad_sim_engine(s, node), key, false, on_done, b,
                            kad_sim_now(s));
}

static bool finish(kad_sim_t *s, box_t *b) {
    return kad_sim_run_flag(s, &b->done, KAD_LOOKUP_MS);
}

/** Answers that name fixed nodes and nothing else. */
typedef struct {
    int           count;
    kad_contact_t nodes[KAD_SIM_ANSWER_MAX];
} names_t;

static void lie_names(void *ctx, kad_sim_t *s, int node, int asker,
                      const nodus_key_t *target, kad_contact_t *nodes,
                      size_t *count) {
    const names_t *n = ctx;
    (void)s; (void)node; (void)asker; (void)target;
    memcpy(nodes, n->nodes, (size_t)n->count * sizeof(nodes[0]));
    *count = (size_t)n->count;
}

static void name(names_t *n, const kad_sim_t *s, int node) {
    n->nodes[n->count++] = kad_sim_contact(s, node);
}

/* ── 1. true closest set ─────────────────────────────────────────────── */

static void test_true_set(void) {
    static const int sizes[] = { 1, 4, 5, 7, 8, 9, 20, 50 };
    for (size_t z = 0; z < sizeof(sizes) / sizeof(sizes[0]); z++) {
        kad_sim_config_t cfg = config((uint32_t)sizes[z]);
        kad_sim_t *s = network(&cfg, sizes[z]);
        int bad = 0;

        kad_sim_converge(s, 3);
        uint64_t sent = kad_sim_sent(s, KAD_SIM_FIND);
        for (int k = 0; k < 1000; k++) {
            nodus_key_t key = next_key();
            int asker = k % sizes[z];
            kad_lookup_result_t res = kad_sim_lookup(s, asker, &key);
            if (!is_true_set(s, asker, &key, &res)) bad++;
            if (sizes[z] <= 9 &&            /* ran out of candidates         */
                (res.answered != sizes[z] - 1 || res.failed != 0))
                bad++;
        }
        CHECK(bad == 0);
        printf("    %2d nodes: %d of 1000 wrong, %.1f requests per lookup\n",
               sizes[z], bad,
               (double)(kad_sim_sent(s, KAD_SIM_FIND) - sent) / 1000);
        kad_sim_free(s);
    }
}

/* ── 2. many at once ─────────────────────────────────────────────────── */

static struct {
    kad_sim_t *s;
    int        left;
    int        bad;
    bool       done;
} chain;

static void chain_next(void *ctx, const kad_lookup_result_t *res) {
    (void)ctx;
    if (!is_true_set(chain.s, 3, &res->target, res)) chain.bad++;
    if (--chain.left == 0) {
        chain.done = true;
        return;
    }
    nodus_key_t key = next_key();
    if (kad_lookup_start(kad_sim_engine(chain.s, 3), &key, false, chain_next,
                         NULL, kad_sim_now(chain.s)) == 0)
        chain.bad++;
}

static void test_many(void) {
    static box_t b[KAD_LOOKUPS_MAX + 1];
    static nodus_key_t key[KAD_LOOKUPS_MAX + 1];
    kad_sim_config_t cfg = config(100);
    cfg.lookups_max = KAD_LOOKUPS_MAX;
    kad_sim_t *s = network(&cfg, 20);
    int bad = 0;

    kad_sim_converge(s, 3);
    for (int i = 0; i < KAD_LOOKUPS_MAX; i++) {
        key[i] = next_key();
        if (start(s, 2, &key[i], &b[i]) == 0) bad++;
    }
    CHECK(bad == 0);
    CHECK(kad_lookup_running(kad_sim_engine(s, 2)) == KAD_LOOKUPS_MAX);
    key[KAD_LOOKUPS_MAX] = next_key();
    CHECK(start(s, 2, &key[KAD_LOOKUPS_MAX], &b[KAD_LOOKUPS_MAX]) == 0);
    kad_sim_run(s, KAD_LOOKUP_MS);
    for (int i = 0; i < KAD_LOOKUPS_MAX; i++)
        if (b[i].calls != 1 || !is_true_set(s, 2, &key[i], &b[i].res)) bad++;
    CHECK(bad == 0);
    CHECK(b[KAD_LOOKUPS_MAX].calls == 0);
    CHECK(kad_lookup_running(kad_sim_engine(s, 2)) == 0);

    memset(&chain, 0, sizeof(chain));
    chain.s = s;
    chain.left = 50;
    nodus_key_t first = next_key();
    CHECK(kad_lookup_start(kad_sim_engine(s, 3), &first, false, chain_next,
                           NULL, kad_sim_now(s)) != 0);
    CHECK(kad_sim_run_flag(s, &chain.done, 50 * KAD_LOOKUP_MS));
    CHECK(chain.bad == 0 && chain.left == 0);
    kad_sim_free(s);
}

/* ── 3. silent nodes ─────────────────────────────────────────────────── */

static void test_silent(void) {
    kad_sim_config_t cfg = config(200);
    kad_sim_t *s = network(&cfg, 20);
    int bad = 0;

    /* never answered anybody: in no table, in no set */
    for (int i = 3; i < 20; i += 3) kad_sim_set_mode(s, i, KAD_SIM_SILENT);
    kad_sim_converge(s, 3);
    for (int i = 0; i < 20; i++)
        for (int j = 3; j < 20; j += 3)
            if (kad_routing_has(kad_sim_table(s, i), kad_sim_id(s, j))) bad++;
    CHECK(bad == 0);
    for (int k = 0; k < 200; k++) {
        nodus_key_t key = next_key();
        int asker = (k % 6) * 3 + 1;
        kad_lookup_result_t res = kad_sim_lookup(s, asker, &key);
        if (!is_true_set(s, asker, &key, &res)) bad++;
    }
    CHECK(bad == 0);
    kad_sim_free(s);

    /* fell silent while in every table */
    cfg = config(201);
    s = network(&cfg, 9);
    kad_sim_converge(s, 3);
    kad_sim_set_mode(s, 4, KAD_SIM_SILENT);
    kad_sim_set_mode(s, 7, KAD_SIM_SILENT);
    CHECK(kad_routing_has(kad_sim_table(s, 0), kad_sim_id(s, 4)));
    for (int k = 0; k < 40; k++) {
        static const int askers[] = { 0, 1, 2, 3, 5, 6, 8 };
        nodus_key_t key = next_key();
        int asker = askers[k % 7];
        kad_lookup_result_t res = kad_sim_lookup(s, asker, &key);
        if (!is_true_set(s, asker, &key, &res) || in_set(s, &res, 4) ||
            in_set(s, &res, 7) || res.count != 7)
            bad++;
    }
    CHECK(bad == 0);
    /* two time-outs in a row took them out of the asker's table */
    CHECK(!kad_routing_has(kad_sim_table(s, 0), kad_sim_id(s, 4)));
    kad_sim_free(s);
}

/* ── 4. asked and not answered ───────────────────────────────────────── */

static void test_outstanding(void) {
    kad_sim_config_t cfg = config(300);
    kad_sim_t *s = network(&cfg, 12);
    box_t b;

    kad_sim_converge(s, 3);
    CHECK(kad_routing_has(kad_sim_table(s, 0), kad_sim_id(s, 5)));
    kad_sim_set_mode(s, 5, KAD_SIM_SILENT);
    nodus_key_t key = *kad_sim_id(s, 5);        /* it is the closest of all  */
    uint64_t t0 = kad_sim_now(s);
    CHECK(start(s, 0, &key, &b) != 0);
    kad_sim_run(s, 2999);
    CHECK(!b.done && kad_lookup_running(kad_sim_engine(s, 0)) == 1);
    CHECK(finish(s, &b) && kad_sim_now(s) == t0 + KAD_REQUEST_MS);
    CHECK(b.res.outcome == KAD_LOOKUP_COMPLETE && !in_set(s, &b.res, 5));
    CHECK(b.res.failed == 1 && b.res.answered == b.res.asked - 1);
    CHECK(b.res.answered >= 8 && b.res.count == 8);
    kad_sim_free(s);
}

/* ── 5. CUT ──────────────────────────────────────────────────────────── */

/** Node 0 knows only node 1. The other 13 are named three at a time, the
 *  farthest from the key first: 1 names the first three, each three the next. */
static kad_sim_t *ladder(uint32_t setup_ms, const nodus_key_t *key,
                         names_t names[5]) {
    kad_sim_config_t cfg = config(400);
    cfg.setup_ms = setup_ms;
    kad_sim_t *s = network(&cfg, 15);
    int order[13];

    for (int i = 0; i < 13; i++) {              /* farthest first            */
        int at = i;
        while (at > 0 && kad_distance_cmp(key, kad_sim_id(s, i + 2),
                                          kad_sim_id(s, order[at - 1])) > 0) {
            order[at] = order[at - 1];
            at--;
        }
        order[at] = i + 2;
    }
    memset(names, 0, 5 * sizeof(names[0]));
    for (int i = 0; i < 13; i++) name(&names[i / 3], s, order[i]);

    kad_sim_join(s, 0, 1);
    kad_sim_run(s, 10000);
    CHECK(kad_routing_count(kad_sim_table(s, 0)) == 1);
    kad_sim_set_lie(s, 1, lie_names, &names[0]);
    static names_t nobody;
    for (int i = 0; i < 13; i++)
        kad_sim_set_lie(s, order[i], lie_names,
                        i / 3 < 4 ? &names[i / 3 + 1] : &nobody);
    return s;
}

static void test_cut(void) {
    names_t names[5];
    nodus_key_t key = next_key();
    box_t b;

    /* quick sessions: it converges */
    kad_sim_t *s = ladder(60, &key, names);
    kad_lookup_result_t res = kad_sim_lookup(s, 0, &key);
    CHECK(is_true_set(s, 0, &key, &res));
    CHECK(res.answered >= 8 && res.failed == 0);
    kad_sim_free(s);

    /* every session takes 2.5 s: each request is in time, the lookup is not */
    s = ladder(2500, &key, names);
    uint64_t t0 = kad_sim_now(s);
    start(s, 0, &key, &b);
    kad_sim_run(s, KAD_LOOKUP_MS - 1);
    CHECK(!b.done);
    CHECK(finish(s, &b) && kad_sim_now(s) == t0 + KAD_LOOKUP_MS);
    CHECK(b.res.outcome == KAD_LOOKUP_CUT);
    CHECK(b.res.count == 0 && b.res.self_at == -1);
    CHECK(b.res.answered >= 8 && b.res.failed == 0);

    /* what was still on its way comes in and does no harm */
    kad_sim_run(s, 20000);
    CHECK(b.calls == 1);
    CHECK(kad_lookup_running(kad_sim_engine(s, 0)) == 0);
    /* the sessions are open now: the same lookup converges */
    res = kad_sim_lookup(s, 0, &key);
    CHECK(is_true_set(s, 0, &key, &res));
    kad_sim_free(s);

    /* a session that takes 3 s or longer is no session for a request */
    s = ladder(60, &key, names);
    for (int i = 2; i < 15; i++) kad_sim_set_setup(s, i, 3000);
    res = kad_sim_lookup(s, 0, &key);
    CHECK(res.outcome == KAD_LOOKUP_COMPLETE && res.count == 2);
    CHECK(res.failed == 3 && in_set(s, &res, 0) && in_set(s, &res, 1));
    kad_sim_free(s);
}

static void test_cut_by_silent(void) {
    /* 0 knows 1 and 2, which name 12 silent nodes between them; told apart from
     * the same with 3, where the candidates run out */
    for (int silent = 3; silent <= 12; silent += 9) {
        kad_sim_config_t cfg = config(410);
        kad_sim_t *s = network(&cfg, 3 + silent);
        names_t names[2];
        nodus_key_t key = next_key();
        box_t b;

        memset(names, 0, sizeof(names));
        for (int i = 0; i < silent; i++) {
            kad_sim_set_mode(s, 3 + i, KAD_SIM_SILENT);
            name(&names[i < 8 ? 0 : 1], s, 3 + i);
        }
        kad_sim_join(s, 0, 1);
        kad_sim_join(s, 0, 2);
        kad_sim_run(s, 1000);
        kad_sim_set_lie(s, 1, lie_names, &names[0]);
        kad_sim_set_lie(s, 2, lie_names, &names[1]);
        uint64_t t0 = kad_sim_now(s);
        start(s, 0, &key, &b);
        CHECK(finish(s, &b));
        if (silent == 3) {
            CHECK(is_true_set(s, 0, &key, &b.res) && b.res.count == 3);
            CHECK(kad_sim_now(s) < t0 + 2 * KAD_REQUEST_MS);
        } else {
            CHECK(b.res.outcome == KAD_LOOKUP_CUT && b.res.count == 0);
            CHECK(kad_sim_now(s) == t0 + KAD_LOOKUP_MS);
        }
        kad_sim_free(s);
    }
}

/* ── 6. several addresses ────────────────────────────────────────────── */

/** The n-th answer of the network names the same node with the n-th address. */
typedef struct {
    nodus_key_t id;
    kad_addr_t  addrs[5];
    int         count;
    int         next;
} turns_t;

static void lie_turns(void *ctx, kad_sim_t *s, int node, int asker,
                      const nodus_key_t *target, kad_contact_t *nodes,
                      size_t *count) {
    turns_t *t = ctx;
    (void)s; (void)node; (void)asker; (void)target;
    *count = 0;
    if (t->next < t->count) {
        nodes[0].id = t->id;
        nodes[0].addr = t->addrs[t->next++];
        *count = 1;
    }
}

enum { REFUSED, HANGS, SOMEBODY, RIGHT };

/** Is node 6 found when nodes 1 to 5 name it with these addresses in turn. */
static bool found_with(const int *kinds, int count, uint32_t setup_ms) {
    kad_sim_config_t cfg = config(500);
    cfg.setup_ms = setup_ms;
    kad_sim_t *s = network(&cfg, 8);
    nodus_key_t key = *kad_sim_id(s, 6);
    turns_t t;

    memset(&t, 0, sizeof(t));
    t.id = key;
    t.count = count;
    for (int i = 0; i < count; i++) {
        t.addrs[i] = kad_sim_contact(s, 6).addr;
        if (kinds[i] == REFUSED)
            t.addrs[i].port = (uint16_t)(5000 + i);
        else if (kinds[i] == HANGS)
            t.addrs[i].ip = KAD_SIM_BLACKHOLE(i);
        else if (kinds[i] == SOMEBODY)
            t.addrs[i] = kad_sim_contact(s, 7).addr;
    }
    for (int i = 1; i <= 5; i++) {
        kad_sim_join(s, 0, i);
        kad_sim_run(s, 2 * setup_ms + 1000);
    }
    CHECK(kad_routing_count(kad_sim_table(s, 0)) == 5);
    for (int i = 1; i <= 5; i++) kad_sim_set_lie(s, i, lie_turns, &t);

    kad_lookup_result_t res = kad_sim_lookup(s, 0, &key);
    CHECK(res.outcome == KAD_LOOKUP_COMPLETE);
    CHECK(t.next == count);
    CHECK(res.count == (in_set(s, &res, 6) ? 7 : 6));
    bool found = in_set(s, &res, 6);
    if (found)
        CHECK(res.closest[0].addr.ip == kad_sim_contact(s, 6).addr.ip &&
              res.closest[0].addr.port == kad_sim_contact(s, 6).addr.port);
    kad_sim_free(s);
    return found;
}

static void test_addresses(void) {
    static const uint32_t setups[] = { 1, 60, 300 };
    for (int w = REFUSED; w <= SOMEBODY; w++) {
        for (int k = 0; k < 3; k++) {
            CHECK(found_with((const int[]){ w, RIGHT }, 2, setups[k]));
            CHECK(found_with((const int[]){ RIGHT, w }, 2, setups[k]));
        }
        CHECK(!found_with((const int[]){ w }, 1, 60));
    }
    CHECK(found_with((const int[]){ REFUSED, HANGS, SOMEBODY, RIGHT }, 4, 60));
    CHECK(found_with((const int[]){ HANGS, HANGS, HANGS, RIGHT }, 4, 60));
    CHECK(found_with((const int[]){ RIGHT }, 1, 60));
    /* the limit of L27: a fifth address is not dialled */
    CHECK(!found_with((const int[]){ HANGS, HANGS, HANGS, HANGS, RIGHT }, 5,
                      60));
}

/* ── 7. address groups in answers ────────────────────────────────────── */

static void test_groups(void) {
    /* 0 knows 1 and 2; 3 to 6 share a group; 7 has its own */
    for (int part = 0; part < 3; part++) {
        kad_sim_config_t cfg = config(600);
        kad_sim_t *s = network(&cfg, 8);
        names_t by1, by2, by7;
        nodus_key_t key = next_key();

        memset(&by1, 0, sizeof(by1));
        memset(&by2, 0, sizeof(by2));
        memset(&by7, 0, sizeof(by7));
        for (int i = 3; i <= 6; i++)
            kad_sim_set_addr(s, i, (91u << 24) | (7u << 16) | (unsigned)i,
                             4002);
        for (int i = 3; i <= (part == 1 ? 5 : 6); i++) name(&by1, s, i);
        name(&by1, s, 7);
        if (part == 2) {
            for (int i = 3; i <= 5; i++) name(&by2, s, i);
            name(&by7, s, 6);
        }
        kad_sim_join(s, 0, 1);
        kad_sim_join(s, 0, 2);
        kad_sim_run(s, 1000);
        kad_sim_set_lie(s, 1, lie_names, &by1);
        kad_sim_set_lie(s, 2, lie_names, &by2);
        kad_sim_set_lie(s, 7, lie_names, &by7);

        kad_lookup_result_t res = kad_sim_lookup(s, 0, &key);
        CHECK(res.outcome == KAD_LOOKUP_COMPLETE);
        CHECK(in_set(s, &res, 0) && in_set(s, &res, 1) && in_set(s, &res, 2) &&
              in_set(s, &res, 7));
        switch (part) {
        case 0:                                 /* four named: all four lost */
            CHECK(res.count == 4);
            break;
        case 1:                                 /* three named: none lost    */
            CHECK(res.count == 7 && in_set(s, &res, 3) && in_set(s, &res, 4) &&
                  in_set(s, &res, 5));
            break;
        default:                                /* found through 2 and 7     */
            CHECK(res.count == 8 && is_true_set(s, 0, &key, &res));
            /* the table still holds at most three of the group */
            CHECK(kad_routing_count(kad_sim_table(s, 0)) == 6);
            break;
        }
        kad_sim_free(s);
    }
}

/* ── 8. changes in the middle ────────────────────────────────────────── */

static void test_changes(void) {
    kad_sim_config_t cfg = config(700);
    kad_sim_t *s = network(&cfg, 9);
    nodus_key_t key = *kad_sim_id(s, 5);
    box_t b;

    kad_sim_converge(s, 3);

    /* its session breaks under the question: asked again, found */
    start(s, 0, &key, &b);
    kad_sim_run(s, 5);
    CHECK(kad_sim_break(s, 0, 5));
    CHECK(finish(s, &b) && is_true_set(s, 0, &key, &b.res));
    CHECK(in_set(s, &b.res, 5));
    CHECK(kad_routing_has(kad_sim_table(s, 0), kad_sim_id(s, 5)));

    /* off the role list before it could answer */
    start(s, 0, &key, &b);
    kad_sim_run(s, 5);
    kad_sim_set_role(s, 5, false);
    CHECK(finish(s, &b) && is_true_set(s, 0, &key, &b.res));
    CHECK(!in_set(s, &b.res, 5) && b.res.failed == 1);
    CHECK(!kad_routing_has(kad_sim_table(s, 0), kad_sim_id(s, 5)));

    /* and back: known again once it asks something, by the dial back */
    kad_sim_set_role(s, 5, true);
    b.res = kad_sim_lookup(s, 5, &key);
    kad_sim_run(s, 1000);
    CHECK(kad_routing_has(kad_sim_table(s, 0), kad_sim_id(s, 5)));

    /* off the role list after it answered; 7 keeps the lookup open */
    kad_sim_set_mode(s, 7, KAD_SIM_SILENT);
    start(s, 0, &key, &b);
    kad_sim_run(s, 1000);
    CHECK(!b.done);
    kad_sim_set_role(s, 5, false);
    CHECK(finish(s, &b) && b.res.outcome == KAD_LOOKUP_COMPLETE);
    CHECK(!in_set(s, &b.res, 5) && !in_set(s, &b.res, 7));
    CHECK(is_true_set(s, 0, &key, &b.res) && b.res.count == 7);

    /* its program stops: out of the table by the failed redial, no time-out */
    kad_sim_set_mode(s, 7, KAD_SIM_HONEST);
    key = *kad_sim_id(s, 3);
    uint64_t t0 = kad_sim_now(s);
    start(s, 0, &key, &b);
    kad_sim_run(s, 5);
    kad_sim_stop(s, 3, false);
    CHECK(finish(s, &b) && is_true_set(s, 0, &key, &b.res));
    CHECK(!in_set(s, &b.res, 3) && kad_sim_now(s) < t0 + KAD_REQUEST_MS);
    CHECK(!kad_routing_has(kad_sim_table(s, 0), kad_sim_id(s, 3)));

    /* power cut: only the time-out tells */
    key = *kad_sim_id(s, 2);
    t0 = kad_sim_now(s);
    start(s, 0, &key, &b);
    kad_sim_run(s, 5);
    kad_sim_stop(s, 2, true);
    CHECK(finish(s, &b) && is_true_set(s, 0, &key, &b.res));
    CHECK(kad_sim_now(s) == t0 + KAD_REQUEST_MS);
    kad_sim_free(s);
}

static void test_unreadable(void) {
    kad_sim_config_t cfg = config(710);
    kad_sim_t *s = network(&cfg, 9);
    nodus_key_t key = next_key();
    box_t b;

    kad_sim_converge(s, 3);
    kad_sim_set_role_readable(s, 0, false);
    uint64_t t0 = kad_sim_now(s);
    start(s, 0, &key, &b);
    CHECK(finish(s, &b) && b.res.outcome == KAD_LOOKUP_CUT);
    CHECK(kad_sim_now(s) == t0 + KAD_LOOKUP_MS && b.res.asked == 0);
    CHECK(kad_routing_count(kad_sim_table(s, 0)) == 8);

    start(s, 0, &key, &b);
    kad_sim_run(s, 2000);
    CHECK(!b.done);
    kad_sim_set_role_readable(s, 0, true);
    CHECK(finish(s, &b) && is_true_set(s, 0, &key, &b.res));

    /* lost with every answer on its way */
    start(s, 0, &key, &b);
    kad_sim_run(s, 5);
    kad_sim_set_role_readable(s, 0, false);
    kad_sim_run(s, 4000);
    CHECK(!b.done);
    kad_sim_set_role_readable(s, 0, true);
    CHECK(finish(s, &b) && is_true_set(s, 0, &key, &b.res));
    kad_sim_free(s);

    /* a node that knows nobody and cannot read the list is not "alone" */
    cfg = config(711);
    s = network(&cfg, 1);
    kad_sim_set_role_readable(s, 0, false);
    start(s, 0, &key, &b);
    CHECK(finish(s, &b) && b.res.outcome == KAD_LOOKUP_CUT);
    kad_sim_set_role_readable(s, 0, true);
    start(s, 0, &key, &b);
    CHECK(!b.done);                         /* never from inside the start   */
    CHECK(finish(s, &b) && is_true_set(s, 0, &key, &b.res));
    CHECK(b.res.count == 1 && b.res.self_at == 0);

    /* complete at its start, the list lost before the first tick: the engine
     * must wait for its end, not ask to be called at once for ever */
    kad_lookups_t *e = kad_sim_engine(s, 0);
    uint64_t t1 = kad_sim_now(s);
    start(s, 0, &key, &b);
    CHECK(kad_lookup_next_due(e) == 0);
    kad_sim_set_role_readable(s, 0, false);
    kad_lookup_tick(e, t1);
    CHECK(!b.done && kad_lookup_next_due(e) == t1 + KAD_LOOKUP_MS);
    if (kad_lookup_next_due(e) != 0)
        CHECK(finish(s, &b) && b.res.outcome == KAD_LOOKUP_CUT);
    kad_sim_free(s);
}

/* ── 9. cancel ───────────────────────────────────────────────────────── */

static void test_cancel(void) {
    kad_sim_config_t cfg = config(800);
    kad_sim_t *s = network(&cfg, 9);
    kad_lookups_t *e = kad_sim_engine(s, 0);
    nodus_key_t key = next_key();
    box_t gone, kept;

    kad_sim_converge(s, 3);
    uint64_t number = start(s, 0, &key, &gone);
    CHECK(start(s, 0, &key, &kept) != number);
    kad_sim_run(s, 5);
    kad_lookup_cancel(e, number);
    CHECK(kad_lookup_running(e) == 1);
    kad_lookup_cancel(e, number);                       /* twice             */
    kad_lookup_cancel(e, 0);
    CHECK(kad_lookup_running(e) == 1);
    CHECK(finish(s, &kept) && is_true_set(s, 0, &key, &kept.res));
    kad_sim_run(s, 20000);
    CHECK(gone.calls == 0 && kept.calls == 1);
    CHECK(kad_routing_count(kad_sim_table(s, 0)) == 8);

    /* the time-outs of a cancelled lookup still count against the peer */
    kad_sim_set_mode(s, 4, KAD_SIM_SILENT);
    for (int i = 0; i < 2; i++) {
        key = *kad_sim_id(s, 4);
        number = start(s, 0, &key, &gone);
        kad_sim_run(s, 100);
        kad_lookup_cancel(e, number);
        CHECK(kad_routing_has(kad_sim_table(s, 0), &key));
        kad_sim_run(s, 5000);
    }
    CHECK(!kad_routing_has(kad_sim_table(s, 0), &key));

    /* freed with a lookup running */
    start(s, 0, &key, &gone);
    kad_sim_run(s, 5);
    kad_sim_free(s);
    CHECK(gone.calls == 0);
}

/* ── 10. bad answers ─────────────────────────────────────────────────── */

static void test_bad_answers(void) {
    kad_sim_config_t cfg = config(900);
    kad_sim_t *s = network(&cfg, 14);
    names_t bad;
    nodus_key_t key = next_key();

    for (int i = 1; i <= 3; i++) {
        kad_sim_join(s, 0, i);
        kad_sim_run(s, 1000);
    }

    /* nine nodes */
    memset(&bad, 0, sizeof(bad));
    for (int i = 5; i < 14; i++) name(&bad, s, i);
    kad_sim_set_lie(s, 1, lie_names, &bad);
    kad_lookup_result_t res = kad_sim_lookup(s, 0, &key);
    CHECK(res.outcome == KAD_LOOKUP_COMPLETE && res.count == 3);
    CHECK(!in_set(s, &res, 1) && res.failed == 1);

    /* eight: taken */
    bad.count = 8;
    res = kad_sim_lookup(s, 0, &key);
    CHECK(res.outcome == KAD_LOOKUP_COMPLETE && res.count == 8);
    CHECK(res.answered >= 8 && res.failed == 0);
    kad_sim_free(s);

    /* one id twice */
    s = network(&cfg, 14);
    for (int i = 1; i <= 3; i++) kad_sim_join(s, 0, i);
    kad_sim_run(s, 1000);
    memset(&bad, 0, sizeof(bad));
    name(&bad, s, 5);
    name(&bad, s, 6);
    name(&bad, s, 5);
    kad_sim_set_lie(s, 1, lie_names, &bad);
    res = kad_sim_lookup(s, 0, &key);
    CHECK(res.count == 3 && !in_set(s, &res, 1) && !in_set(s, &res, 5));

    /* this node itself, a node off the role list, and ids nobody has */
    kad_sim_set_role(s, 7, false);
    memset(&bad, 0, sizeof(bad));
    name(&bad, s, 0);
    name(&bad, s, 7);
    for (int i = 0; i < 5; i++) {
        name(&bad, s, 8 + i);               /* five address groups          */
        bad.nodes[bad.count - 1].id = next_key();
    }
    uint64_t dials = kad_sim_dials(s);
    res = kad_sim_lookup(s, 0, &key);
    CHECK(res.count == 4 && res.asked == 3 && res.failed == 0);
    CHECK(kad_sim_dials(s) == dials);
    CHECK(kad_routing_count(kad_sim_table(s, 0)) == 3);

    /* busy: fails here, is no time-out, stays in the table */
    kad_sim_set_mode(s, 2, KAD_SIM_BUSY);
    for (int i = 0; i < 3; i++) {
        uint64_t t0 = kad_sim_now(s);
        res = kad_sim_lookup(s, 0, &key);
        CHECK(res.outcome == KAD_LOOKUP_COMPLETE && !in_set(s, &res, 2));
        CHECK(res.count == 3 && kad_sim_now(s) < t0 + 1000);
    }
    CHECK(kad_routing_has(kad_sim_table(s, 0), kad_sim_id(s, 2)));
    kad_sim_free(s);
}

/* ── 11. idle sessions ───────────────────────────────────────────────── */

static void test_idle(void) {
    kad_sim_config_t cfg = config(1000);
    cfg.idle_close_ms = 180000;
    kad_sim_t *s = network(&cfg, 7);
    int bad = 0;

    kad_sim_converge(s, 3);
    uint64_t dials = kad_sim_dials(s);
    kad_sim_run(s, 3600000);
    CHECK(kad_sim_dials(s) > dials);            /* they were closed          */
    for (int i = 0; i < 7; i++)
        if (kad_routing_count(kad_sim_table(s, i)) != 6) bad++;
    for (int k = 0; k < 70; k++) {
        nodus_key_t key = next_key();
        kad_lookup_result_t res = kad_sim_lookup(s, k % 7, &key);
        if (!is_true_set(s, k % 7, &key, &res)) bad++;
        kad_sim_run(s, 47000);                  /* any phase of the closing  */
    }
    CHECK(bad == 0);
    kad_sim_free(s);
}

/* ── 12. refresh ─────────────────────────────────────────────────────── */

/** Buckets of the targets of a round begun now; -1: none was begun. */
static int round_buckets(kad_sim_t *s, int node, bool in[KAD_BUCKETS]) {
    kad_routing_t *rt = kad_sim_table(s, node);
    nodus_key_t t;
    int n = 0;

    memset(in, 0, KAD_BUCKETS * sizeof(in[0]));
    if (!kad_routing_refresh_begin(rt, kad_sim_now(s))) return -1;
    while (kad_routing_refresh_next(rt, &t) == 1) {
        int b = kad_routing_bucket(rt, &t);
        if (b >= 0) {
            in[b] = true;
            n++;
        }
    }
    return n;
}

static void test_refresh_mark(void) {
    kad_sim_config_t cfg = config(1100);
    kad_sim_t *s = network(&cfg, 9);
    kad_routing_t *rt = kad_sim_table(s, 0);
    static bool in[KAD_BUCKETS];
    int full = 0;

    kad_sim_converge(s, 3);
    for (int b = 0; b < KAD_BUCKETS; b++)
        if (kad_routing_bucket_count(rt, b) > 0) full++;

    /* the lookups of the last round, 10 minutes ago, hold nothing back */
    nodus_key_t key = *kad_sim_id(s, 1);
    int marked = kad_routing_bucket(rt, &key);
    CHECK(round_buckets(s, 0, in) == full && in[marked]);
    CHECK(round_buckets(s, 0, in) == -1);

    kad_sim_run(s, KAD_REFRESH_MS - 1000);
    kad_lookup_result_t res = kad_sim_lookup(s, 0, &key);
    CHECK(res.outcome == KAD_LOOKUP_COMPLETE);
    kad_sim_run(s, 1000);
    CHECK(round_buckets(s, 0, in) == full - 1 && !in[marked]);
    kad_sim_free(s);
}

/* ── 13. the same every time ─────────────────────────────────────────── */

typedef struct {
    uint64_t trace, sent, dials, now;
    int      complete;
} story_t;

static story_t story(uint32_t seed) {
    kad_sim_config_t cfg = config(seed);
    cfg.idle_close_ms = 180000;
    kad_sim_t *s = network(&cfg, 20);
    story_t st;

    memset(&st, 0, sizeof(st));
    lfsr = 0x7654321;
    kad_sim_set_mode(s, 9, KAD_SIM_SILENT);
    kad_sim_converge(s, 2);
    for (int k = 0; k < 60; k++) {
        nodus_key_t key = next_key();
        if (k == 10) kad_sim_stop(s, 11, true);
        if (k == 20) kad_sim_stop(s, 12, false);
        if (k == 30) kad_sim_set_role(s, 13, false);
        if (k == 40) kad_sim_start(s, 11);
        if (k == 41) kad_sim_join(s, 11, 0);
        kad_lookup_result_t res = kad_sim_lookup(s, k % 9, &key);
        if (res.outcome == KAD_LOOKUP_COMPLETE) st.complete++;
    }
    st.trace = kad_sim_trace(s);
    st.sent = kad_sim_sent(s, KAD_SIM_FIND) +
              kad_sim_sent(s, KAD_SIM_FIND_ANSWER);
    st.dials = kad_sim_dials(s);
    st.now = kad_sim_now(s);
    kad_sim_free(s);
    return st;
}

static void test_repeatable(void) {
    story_t a = story(1), b = story(1), c = story(2);
    CHECK(a.trace == b.trace && a.sent == b.sent && a.dials == b.dials &&
          a.now == b.now && a.complete == b.complete);
    CHECK(a.sent > 1000 && a.complete > 0);
    CHECK(a.trace != c.trace);
}

static void run(const char *name_, void (*fn)(void)) {
    int c0 = checks, f0 = failed;
    fn();
    printf("  %-44s %s (%d checks)\n", name_, failed == f0 ? "PASS" : "FAIL",
           checks - c0);
}

int main(void) {
    printf("=== DHT node lookup ===\n");
    run("true closest set, 1 to 50 nodes", test_true_set);
    run("many lookups at once", test_many);
    run("silent nodes", test_silent);
    run("asked and not answered", test_outstanding);
    run("cut by its 10 seconds", test_cut);
    run("cut by silent candidates", test_cut_by_silent);
    run("several addresses of one node", test_addresses);
    run("address groups in answers", test_groups);
    run("changes in the middle", test_changes);
    run("role list cannot be read", test_unreadable);
    run("cancelled lookups", test_cancel);
    run("bad answers, busy", test_bad_answers);
    run("idle sessions", test_idle);
    run("refresh rounds", test_refresh_mark);
    run("the same every time", test_repeatable);
    printf("\n%d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
