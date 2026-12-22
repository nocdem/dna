/**
 * Nodus — DHT with faulty and lying role holders (src/kad/kad_node*.c) on the
 * simulated network. Test T7 of
 * docs/plans/approved/2026-12-22-new-dht-kademlia.md.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  1. Three of 8 holders that answer rubbish, "nothing", an old version, "could
 *     not read", or a valid record of another key, kind or writer, or the writer's
 *     record for another label, change no outcome while 5 honest holders answer:
 *     neither FOUND nor EMPTY. With a 4th, "does not exist" is no longer said.
 *  2. A holder whose chain cannot be read answers REFUSED and is not counted.
 *  3. A role holder that never answers is in no table and in no closest set.
 *  4. A node that sends every record to all nodes, while one client reads as fast
 *     as it can through another node: 2 hours later the holders are exactly the 8
 *     closest again, and stores through the busy node succeed meanwhile.
 *  5. Find-node answers that name made-up nodes and wrong addresses: no table
 *     holds one, nobody dials an id off the role list, lookups still find the true
 *     closest set.
 *  6. A node that offers every record to its holders every 10 minutes for 3 days:
 *     nobody republishes any more, but every holder finishes its own maintenance
 *     within 24 hours and 10 minutes of its last; a holder that was emptied has
 *     its records back after it, and a copy outside the closest set is gone.
 *  7. Find-node answers, at most 8 contacts each, that keep naming closer role
 *     holders which stay silent, make the lookup end CUT: the read is UNAVAILABLE
 *     and the store NOT STORED, never EMPTY or STORED. Without the liars the same
 *     network answers.
 * Further sentences of row T7 are proven in test_kad_node: an expired record beside
 * live ones ("expired neighbours"); a holder that sends one entry per page, an
 * empty page with "more", or entries before the cursor ("pages of lying holders");
 * old-format frames ("session rule").
 *
 * ── BUILD FLAGS / ENVIRONMENT ───────────────────────────────────────────
 * None. Production constants. Also to be run in an ASan/UBSan build.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 * Nothing; a killed run leaves /tmp/kad_net_XXXXXX.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - Only the lies written here are tested, each for itself, with fixed ids.
 *  - The liars do what the hooks do and are honest otherwise.
 *  - The closest nodes are the oracle's of kad_sim.c, by brute force, with the
 *    distance function of the code (vectors in test_kad_record).
 *  - 4 is looked at once, 2 hours after the flood; while a flood goes on, copies
 *    outside the closest set exist (plan 6.1, TH8).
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

static bool among(const int *c, int n, int node) {
    for (int i = 0; i < n; i++)
        if (c[i] == node)
            return true;
    return false;
}

/* ── 1. holders that lie about a record ──────────────────────────────── */

typedef enum {
    RUBBISH = 0, SAYS_NOTHING, OLD_VERSION, CANNOT_READ, OTHER_KEY, OTHER_KIND,
    OTHER_WRITER, OTHER_LABEL, FALSE_ANSWERS
} false_t;

typedef struct {
    false_t       how;
    const krec_t *what;
} false_ctx_t;

static bool false_holder(void *ctx, kad_net_t *net, int node, int from,
                         const kad_session_ref_t *s, const kad_msg_t *msg) {
    const false_ctx_t *f = ctx;
    static uint8_t buf[KAD_WIRE_SMALL_MAX];
    size_t len;

    (void)from;
    if (msg->method != KAD_GET)
        return false;
    switch (f->how) {
    case RUBBISH:
        /* one of the DHT's frames that does not decode */
        len = kad_wire_get_answer(buf, sizeof(buf), msg->t, KAD_HOLDER_NOTHING,
                                  NULL, 0, false, 0);
        buf[len - 1] = 9;                       /* its "code"               */
        kad_net_reply_raw(net, node, s, buf, len);
        return true;
    case SAYS_NOTHING:
    case CANNOT_READ:
        len = kad_wire_get_answer(buf, sizeof(buf), msg->t,
                                  f->how == SAYS_NOTHING ? KAD_HOLDER_NOTHING
                                                         : KAD_HOLDER_UNREADABLE,
                                  NULL, 0, false, 0);
        break;
    default: {
        const kad_record_t *r = &f->what->rec;
        len = kad_wire_get_answer(buf, sizeof(buf), msg->t, KAD_HOLDER_RECORDS,
                                  &r, 1, false, 0);
    }
    }
    kad_net_reply(net, node, s, buf, len);
    return true;
}

static void test_false_holders(void) {
    static const char *const name[FALSE_ANSWERS] = {
        "rubbish", "nothing", "old version", "could not read", "other key",
        "other kind", "other writer", "other label"
    };
    kad_net_t *net = kad_net_new(12, 91, NULL);
    kad_net_converge(net);

    for (int how = 0; how < FALSE_ANSWERS; how++)
        for (int open = 0; open < 2; open++) {
            uint8_t kind = open ? KAD_KIND_OPEN : KAD_KIND_OWNED;
            uint32_t label = 100 + 10 * (uint32_t)how + (uint32_t)open;
            krec_t *r = krec_new(1, kind, label, 5, SOON, 100);
            krec_t *lie;
            switch (how) {
            case OTHER_KEY:
                lie = krec_new(2, kind, label + 5000, 9, SOON, 100);
                break;
            case OTHER_KIND:
                lie = krec_new(1, open ? KAD_KIND_OWNED : KAD_KIND_OPEN, label,
                               9, SOON, 100);
                break;
            case OTHER_WRITER:
                lie = krec_new(2, kind, label, 9, SOON, 100);
                break;
            case OTHER_LABEL:
                lie = krec_new(1, kind, label + 6000, 9, SOON, 100);
                break;
            default:
                lie = krec_new(1, kind, label, 4, SOON, 100);
            }
            int c[KAD_K];
            CHECK(kad_net_closest(net, &r->rec.key, c) == KAD_K);
            int node = 0;
            while (among(c, KAD_K, node))
                node++;
            false_ctx_t f = { (false_t)how, lie };
            for (int i = 0; i < 3; i++)
                kad_net_hook(net, c[1 + 3 * i], false_holder, &f);

            /* First nobody has it. An old version is authentic and asked for:
             * then, and only then, it is the best there is. */
            kad_want_t want = kad_want(kind, &r->rec.key, &r->rec.writer, NULL);
            kad_call_t *got = kad_net_get(net, node, &want);
            bool counts = how == SAYS_NOTHING || how == OLD_VERSION;
            int before = failed;
            if (how == OLD_VERSION)
                CHECK(got->get.code == KAD_GET_FOUND && got->get.count == 1 &&
                      got->got[0].seq == 4);
            else
                CHECK(got->get.code == KAD_GET_EMPTY && got->get.count == 0);
            CHECK(got->get.usable == (counts ? 8 : 5) && got->get.asked == 8);
            kad_call_free(got);

            /* A fourth one. */
            if (!counts) {
                kad_net_hook(net, c[0], false_holder, &f);
                got = kad_net_get(net, node, &want);
                CHECK(got->get.code == KAD_GET_UNAVAILABLE &&
                      got->get.usable == 4 && got->get.count == 0);
                kad_call_free(got);
                kad_net_hook(net, c[0], NULL, NULL);
            }

            /* Then it is stored. */
            kad_put_result_t res = kad_net_put(net, node, r);
            CHECK(res.code == KAD_PUT_STORED && res.stored == 8);
            got = kad_net_get(net, node, &want);
            CHECK(got->get.code == KAD_GET_FOUND && got->get.count == 1 &&
                  nodus_key_cmp(&got->got[0].digest, &r->digest) == 0);
            CHECK(got->get.usable == (counts ? 8 : 5));
            kad_call_free(got);
            if (failed != before)
                printf("    with: %s\n", name[how]);
            for (int i = 0; i < KAD_K; i++)
                kad_net_hook(net, c[i], NULL, NULL);
            kad_net_run(net, 12 * MINUTE);      /* closed sessions are back */
            krec_free(r);
            krec_free(lie);
        }
    kad_net_free(net);
}

/* ── 2. and 3. ───────────────────────────────────────────────────────── */

static void test_unreadable_chain(void) {
    kad_net_t *net = kad_net_new(9, 92, NULL);
    kad_net_converge(net);
    krec_t *r = krec_new(1, KAD_KIND_OWNED, 1, 5, 0, 100);
    int c[KAD_K];

    CHECK(kad_net_closest(net, &r->rec.key, c) == KAD_K);
    kad_net_chain(net, c[2], KAD_NET_CHAIN_UNREADABLE, 0);
    kad_net_chain(net, c[5], KAD_NET_CHAIN_SILENT, 0);
    kad_put_result_t res = kad_net_put(net, 0, r);
    CHECK(res.code == KAD_PUT_STORED && res.stored == 6 && res.asked == 8);
    for (int i = 0; i < KAD_K; i++)
        CHECK(kad_net_holds(net, c[i], r) == (i != 2 && i != 5));
    krec_free(r);
    kad_net_free(net);
}

static bool deaf(void *ctx, kad_net_t *net, int node, int from,
                 const kad_session_ref_t *s, const kad_msg_t *msg) {
    (void)ctx;
    (void)net;
    (void)node;
    (void)from;
    (void)s;
    (void)msg;
    return true;
}

/** A role holder that answers no request; the oracle leaves it out. */
static void make_deaf(kad_net_t *net, int node) {
    kad_net_hook(net, node, deaf, NULL);
    kad_sim_set_mode(kad_net_sim(net), node, KAD_SIM_SILENT);
}

static void test_deaf(void) {
    kad_net_t *net = kad_net_new(14, 93, NULL);
    make_deaf(net, 5);
    make_deaf(net, 11);
    kad_net_converge(net);
    for (int i = 0; i < 14; i++) {
        const kad_routing_t *rt = kad_node_routing(kad_net_node(net, i));
        CHECK(!kad_routing_has(rt, kad_sim_id(kad_net_sim(net), 5)) &&
              !kad_routing_has(rt, kad_sim_id(kad_net_sim(net), 11)));
    }
    for (uint32_t k = 0; k < 40; k++) {
        krec_t *r = krec_new(3, KAD_KIND_OWNED, k, 5, SOON, 10);
        int via = (int)(k % 5);                 /* 0 to 4 are honest        */
        kad_put_result_t res = kad_net_put(net, via, r);
        CHECK(res.code == KAD_PUT_STORED && res.stored == 8 && res.asked == 8);
        CHECK(kad_net_placed(net, r));
        krec_free(r);
    }
    kad_net_free(net);
}

/* ── 4. every record to every node, and a greedy client ──────────────── */

static void test_flood(void) {
    enum { N = 30, NODES = 16 };
    kad_net_t *net = kad_net_new(NODES, 94, NULL);
    krec_t *r[N], *later[12];
    static uint8_t buf[KAD_WIRE_SMALL_MAX];
    kad_call_t *greedy[KAD_CONN_GETS] = { 0 };
    int sent = 0, stored = 0, found = 0;

    kad_net_converge(net);
    int flooder = kad_net_hub(net), busy = (flooder + 1) % NODES;
    for (int i = 0; i < N; i++) {
        r[i] = krec_new(10 + i, KAD_KIND_OWNED, 500, 5, SOON, 500);
        CHECK(kad_net_put(net, i % NODES, r[i]).stored == 8);
    }
    for (int i = 0; i < N; i++)
        for (int to = 0; to < NODES; to++) {
            size_t len = kad_wire_store(buf, sizeof(buf),
                                        800000 + (uint64_t)(i * NODES + to),
                                        &r[i]->rec, 4002);
            if (to != flooder && kad_net_raw(net, flooder, to, buf, len))
                sent++;
        }
    kad_net_run(net, 1000);
    CHECK(sent == N * (NODES - 1));
    int copies = 0;
    for (int i = 0; i < N; i++)
        for (int j = 0; j < NODES; j++)
            copies += kad_net_holds(net, j, r[i]) ? 1 : 0;
    CHECK(copies >= sent);

    for (int second = 0; second < 7200; second++) {
        for (int g = 0; g < KAD_CONN_GETS; g++) {
            if (greedy[g] && !greedy[g]->done)
                continue;
            if (greedy[g] && greedy[g]->get.code == KAD_GET_FOUND)
                found++;
            kad_call_free(greedy[g]);
            kad_want_t want = kad_want(KAD_KIND_OWNED,
                                       &r[(second + g) % N]->rec.key, NULL,
                                       NULL);
            greedy[g] = kad_net_get_begin(net, busy, 1,
                                          kad_net_identity(1), &want);
        }
        if (second % 600 == 300) {
            int i = second / 600;
            later[i] = krec_new(50 + i, KAD_KIND_OWNED, 501, 5, SOON, 100);
            kad_put_result_t res = kad_net_put(net, busy, later[i]);
            stored += res.code == KAD_PUT_STORED && res.stored == 8 ? 1 : 0;
        }
        kad_net_run(net, 1000);
    }
    kad_net_run(net, 40000);
    for (int g = 0; g < KAD_CONN_GETS; g++) {
        CHECK(greedy[g]->answers == 1);
        kad_call_free(greedy[g]);
    }
    CHECK(stored == 12 && found > 7000);
    for (int i = 0; i < N; i++) {
        CHECK(kad_net_placed(net, r[i]));
        krec_free(r[i]);
    }
    for (int i = 0; i < 12; i++) {
        CHECK(kad_net_placed(net, later[i]));
        krec_free(later[i]);
    }
    kad_net_free(net);
}

/* ── 5. made-up contacts ─────────────────────────────────────────────── */

static bool inventor(void *ctx, kad_net_t *net, int node, int from,
                     const kad_session_ref_t *s, const kad_msg_t *msg) {
    static uint8_t buf[KAD_WIRE_SMALL_MAX];
    kad_contact_t nodes[KAD_K];
    int *asked = ctx;

    (void)from;
    if (msg->method != KAD_FIND)
        return false;
    /* Six ids nobody has, as close to the target as can be, and two real nodes
     * at addresses where nobody is. */
    for (int i = 0; i < KAD_K; i++) {
        nodes[i].id = msg->target;
        nodes[i].id.bytes[NODUS_KEY_BYTES - 1] ^= (uint8_t)(i + 1);
        nodes[i].addr.ip = KAD_SIM_BLACKHOLE((*asked + i) % 200);
        nodes[i].addr.port = 4002;
    }
    nodes[6].id = *kad_sim_id(kad_net_sim(net), (node + 1) % 12);
    nodes[7].id = *kad_sim_id(kad_net_sim(net), (node + 2) % 12);
    ++*asked;
    kad_net_reply(net, node, s, buf,
                  kad_wire_find_answer(buf, sizeof(buf), msg->t, nodes, KAD_K));
    return true;
}

static void test_made_up(void) {
    kad_net_t *net = kad_net_new(12, 95, NULL);
    int asked = 0;

    /* Three of them; nodes 0 to 8 are honest and join through node 0. */
    for (int i = 9; i < 12; i++)
        kad_net_hook(net, i, inventor, &asked);
    kad_net_converge(net);
    CHECK(asked > 20);
    for (int i = 0; i < 12; i++) {
        kad_contact_t list[KAD_NODES_MAX];
        const kad_routing_t *rt = kad_node_routing(kad_net_node(net, i));
        size_t n = kad_routing_closest(rt, kad_sim_id(kad_net_sim(net), i), NULL,
                                       list, KAD_NODES_MAX);
        CHECK(n >= 8 && n == kad_routing_count(rt));
        for (size_t j = 0; j < n; j++) {
            int k = kad_sim_find(kad_net_sim(net), &list[j].id);
            CHECK(k >= 0);
            CHECK(k >= 0 && list[j].addr.ip ==
                            kad_sim_contact(kad_net_sim(net), k).addr.ip);
        }
    }
    for (uint32_t k = 0; k < 40; k++) {
        krec_t *r = krec_new(4, KAD_KIND_OWNED, k, 5, SOON, 10);
        kad_put_result_t res = kad_net_put(net, (int)(k % 9), r);
        CHECK(res.code == KAD_PUT_STORED && res.stored == 8);
        CHECK(kad_net_placed(net, r));
        krec_free(r);
    }
    kad_net_free(net);
}

/* ── 6. offers that postpone republish ───────────────────────────────── */

static uint64_t maintained(kad_net_t *net, int node, const krec_t *r) {
    kad_store_times_t t;
    return kad_store_times(kad_net_store(net, node), r->rec.kind, &r->rec.key,
                           &r->rec.writer, kad_net_wall(net, node), &t) == 1
         ? t.maintained : 0;
}

static uint64_t republished(kad_net_t *net) {
    uint64_t sum = 0;
    for (int i = 0; i < kad_sim_nodes(kad_net_sim(net)); i++) {
        kad_counters_t c;
        kad_net_counters(net, i, &c);
        sum += c.lookups[KAD_FOR_REPUBLISH];
    }
    return sum;
}

static void test_postponing(void) {
    enum { N = 12, NODES = 12 };
    kad_net_t *net = kad_net_new(NODES, 96, NULL);
    static uint8_t buf[KAD_WIRE_SMALL_MAX];
    krec_t *r[N];
    int emptied = -1, outside[N], late = 0, unsent = 0;
    uint64_t emptied_at = 0, tx = 700000;

    kad_net_converge(net);
    int offerer = kad_net_hub(net);
    for (int i = 0; i < N; i++) {
        r[i] = krec_new(20 + i, KAD_KIND_OWNED, 600, 5, SOON, 100);
        CHECK(kad_net_put(net, i, r[i]).stored == 8);
    }
    uint64_t runs = republished(net);
    for (int step = 0; step < 3 * 24 * 6; step++) {
        /* To everybody that has it, copies outside the closest set too. */
        for (int i = 0; i < N; i++) {
            kad_offer_t o;
            o.writer = r[i]->rec.writer;
            o.seq = r[i]->rec.seq;
            o.end = r[i]->rec.end;
            o.digest = r[i]->digest;
            size_t len = kad_wire_offer(buf, sizeof(buf), tx++,
                                        r[i]->rec.kind, &r[i]->rec.key, &o, 1,
                                        4002);
            for (int j = 0; j < NODES; j++) {
                if (j == offerer || !kad_net_holds(net, j, r[i]))
                    continue;
                unsent += kad_net_raw(net, offerer, j, buf, len) ? 0 : 1;
            }
            /* Its own copy is not to repair anything either. */
            kad_store_mark_published(kad_net_store(net, offerer), r[i]->rec.kind,
                                     &r[i]->rec.key, &r[i]->rec.writer,
                                     &r[i]->digest, kad_net_wall(net, offerer));
        }

        if (step == 30 * 6) {           /* on the second day                */
            int c[KAD_K];
            kad_net_closest(net, &r[0]->rec.key, c);
            emptied = c[2] != offerer ? c[2] : c[3];
            emptied_at = kad_net_wall(net, 0);
            for (int i = 0; i < N; i++) {
                kad_store_remove_if(kad_net_store(net, emptied), r[i]->rec.kind,
                                    &r[i]->rec.key, &r[i]->rec.writer,
                                    &r[i]->digest);
                kad_net_closest(net, &r[i]->rec.key, c);
                outside[i] = 0;
                while (among(c, KAD_K, outside[i]))
                    outside[i]++;
                kad_net_seed(net, outside[i], r[i]);
            }
        }
        kad_net_run(net, 10 * MINUTE);

        for (int i = 0; i < N; i++)
            for (int j = 0; j < NODES; j++) {
                uint64_t t = maintained(net, j, r[i]);
                if (t != 0 && kad_net_wall(net, j) >
                              t + KAD_STORE_MAINTAIN_SEC + 600 + 15)
                    late++;
            }
        if (emptied >= 0 && kad_net_wall(net, 0) >=
                            emptied_at + KAD_STORE_MAINTAIN_SEC + 1200) {
            for (int i = 0; i < N; i++)
                CHECK(kad_net_placed(net, r[i]));
            emptied = -1;
        }
    }
    CHECK(unsent == 0 && late == 0 && emptied_at != 0 && emptied == -1);
    /* The offers did what the attack is about: hardly anybody republished. */
    CHECK(republished(net) - runs <= N);
    for (int i = 0; i < N; i++) {
        CHECK(kad_net_placed(net, r[i]));
        krec_free(r[i]);
    }
    kad_net_free(net);
}

/* ── 7. silent role holders that keep being named ────────────────────── */

typedef struct {
    nodus_key_t key;
    int         silent[16];             /* closest first                    */
    int         count;
    bool        on;
} namer_t;

static bool namer(void *ctx, kad_net_t *net, int node, int from,
                  const kad_session_ref_t *s, const kad_msg_t *msg) {
    static uint8_t buf[KAD_WIRE_SMALL_MAX];
    const namer_t *p = ctx;
    kad_contact_t nodes[KAD_K];
    size_t n = 0;

    (void)from;
    if (!p->on || msg->method != KAD_FIND ||
        nodus_key_cmp(&msg->target, &p->key) != 0)
        return false;
    for (int i = node % 2; i < p->count && n < KAD_K; i += 2)
        nodes[n++] = kad_sim_contact(kad_net_sim(net), p->silent[i]);
    kad_net_reply(net, node, s, buf,
                  kad_wire_find_answer(buf, sizeof(buf), msg->t, nodes, n));
    return true;
}

static void test_cut_by_silent(void) {
    enum { HONEST = 11, NODES = 25 };
    kad_net_t *net = kad_net_new(NODES, 97, NULL);
    namer_t p;
    uint32_t label = 0;

    memset(&p, 0, sizeof(p));
    for (int i = HONEST; i < NODES; i++)
        make_deaf(net, i);
    for (int i = 1; i < HONEST; i++)
        kad_net_hook(net, i, namer, &p);
    kad_net_converge(net);

    /* A key to which at least 12 deaf nodes are closer than the 8th of the
     * honest ones that node 0 can ask. */
    for (;; label++) {
        int honest = 0;
        p.key = kad_net_key(5, KAD_KIND_OWNED, label);
        p.count = 0;
        for (int rank = 0; rank < NODES && honest < KAD_K; rank++) {
            /* the rank-th closest of all */
            int best = -1;
            for (int i = 1; i < NODES; i++) {
                int before = 0;
                for (int j = 1; j < NODES; j++)
                    before += kad_distance_cmp(&p.key,
                                               kad_sim_id(kad_net_sim(net), j),
                                               kad_sim_id(kad_net_sim(net), i))
                              < 0 ? 1 : 0;
                if (before == rank)
                    best = i;
            }
            if (best < 0)
                break;
            if (best < HONEST)
                honest++;
            else if (p.count < 16)
                p.silent[p.count++] = best;
        }
        if (honest == KAD_K && p.count >= 12)
            break;
        CHECK(label < 100000);
        if (label >= 100000)
            break;
    }

    krec_t *r = krec_new(5, KAD_KIND_OWNED, label, 5, SOON, 10);
    kad_want_t want = kad_want(KAD_KIND_OWNED, &r->rec.key, NULL, NULL);
    kad_counters_t before, after;
    kad_net_counters(net, 0, &before);
    p.on = true;
    kad_call_t *got = kad_net_get(net, 0, &want);
    CHECK(got->get.code == KAD_GET_UNAVAILABLE &&
          got->get.reason == KAD_REASON_LOOKUP_CUT &&
          got->ended - got->began == KAD_LOOKUP_MS);
    kad_call_free(got);
    kad_put_result_t res = kad_net_put(net, 0, r);
    CHECK(res.code == KAD_PUT_NOT_STORED &&
          res.reason == KAD_REASON_LOOKUP_CUT && res.stored == 0);
    kad_net_counters(net, 0, &after);
    CHECK(after.requests[KAD_FOR_GET][KAD_GET] ==
              before.requests[KAD_FOR_GET][KAD_GET] &&
          after.requests[KAD_FOR_PUT][KAD_STORE] ==
              before.requests[KAD_FOR_PUT][KAD_STORE]);
    for (int i = 0; i < NODES; i++)
        CHECK(!kad_net_holds(net, i, r));

    /* The same network without the liars. */
    p.on = false;
    res = kad_net_put(net, 0, r);
    CHECK(res.code == KAD_PUT_STORED && res.stored == 8);
    CHECK(kad_net_placed(net, r));
    /* ... and the stored record is not said to be absent when they lie. */
    p.on = true;
    got = kad_net_get(net, 0, &want);
    CHECK(got->get.code == KAD_GET_UNAVAILABLE);
    kad_call_free(got);
    p.on = false;
    got = kad_net_get(net, 0, &want);
    CHECK(got->get.code == KAD_GET_FOUND && got->get.usable == 8);
    kad_call_free(got);
    krec_free(r);
    kad_net_free(net);
}

static void run(const char *name, void (*fn)(void)) {
    int c0 = checks, f0 = failed;
    fn();
    printf("  %-44s %s (%d checks)\n", name, failed == f0 ? "PASS" : "FAIL",
           checks - c0);
    fflush(stdout);
}

int main(void) {
    printf("=== DHT with faulty nodes ===\n");
    run("holders that lie about a record", test_false_holders);
    run("chain not readable at a holder", test_unreadable_chain);
    run("role holders that never answer", test_deaf);
    run("flood of stores, greedy client", test_flood);
    run("made-up contacts", test_made_up);
    run("offers that postpone republish", test_postponing);
    run("lookup cut by silent nodes", test_cut_by_silent);
    printf("\n%d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
