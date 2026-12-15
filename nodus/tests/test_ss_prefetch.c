/**
 * @file test_ss_prefetch.c
 * State sync SS-R / SS-3: the bounded prefetch of the joiner's walks (plan
 * docs/plans/approved/2026-12-10-statesync.md section 4.3 items 4 and 6:
 * "fetches the walk from several peers in parallel (each step is a hash
 * check)", requests "spread over peers and pipelined"; engine nss_pf_* in
 * nodus_witness_ss_bffetch.h, use in nodus_witness_ss_r1.c walk_to).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  ENGINE (no signatures, a mock fetch row that sleeps 4 ms and counts)
 *   · a plan of 24 positions over 4 peers is fetched concurrently: more than
 *     one request in flight, more than one distinct peer asked, never more
 *     than `per_peer` (2) in flight to one peer, never more than the window
 *     (8) ahead of the consumer; every position is taken, in order, with
 *     the peer that answered it;
 *   · a peer whose fetch reports "no usable answer" (peer 0, always) is not
 *     asked again and every position is still answered by the others;
 *   · nss_pf_blame(p): after it no taken answer comes from p, including
 *     answers p had already parked;
 *   · the request budget: with budget 3 at most 3 requests are issued and
 *     the other positions are misses (the consumer asks directly), no wait;
 *   · an out-of-order take (position 3 first) is a hit and costs the window
 *     nothing: 0, 1, 2 are still hits; a range not in the plan is a miss.
 *  OMISSION BLAME (t_walk_omission_blame): peer 2 answers the change epoch
 *   (9, 10) with a forged block of equal validators_hash (skipped by the walk
 *   without a signature check); the next change pair (17, 18) is answered by
 *   honest peer 0 and fails its step. Nobody is blamed (no peer rejected, no
 *   peer marked dead: nss_r1_peer_usable true for all four), the prefetch
 *   stops, the walk restarts from the trusted block with one peer and ends
 *   OK with the honest seven pairs and at least one gap restart. Before the
 *   fix honest peer 0 was marked dead here.
 *  OMISSION BUDGET (t_walk_omission_budget): peers 0 and 2 both answer (9, 10)
 *   with the equal-set forgery and max_reask is 1. The prefetching walk fails
 *   on peer 0's honest (17, 18) with several sources (restart without blame,
 *   not counted); the one-peer restart takes peer 0, which now is the only
 *   source of the failing step and is marked dead (the one counted re-ask);
 *   peer 1 completes the walk: OK, two gap restarts, peer 0 the only dead
 *   peer. Counting the unblamed restart (the code before this change) ends
 *   FAILED / BAD_STEP here.
 *  ONE REQUEST BOUND (t_walk_request_bound): with peer 1 giving "no usable
 *   answer" (every position it was given is asked of another peer: extra
 *   requests) and max_requests 4..500, the peers never see more requests
 *   than the bound, the reported request count equals what the peers saw (a
 *   taken answer is not counted again), a bound below the nine requests the
 *   walk needs ends FAILED / BOUND and 500 completes.
 *  R1 WALK (the production walk over the fixture chain: REAL ML-DSA-87
 *  signatures, three set changes, E = 4; peers are mocks that sleep 4 ms)
 *   · the SAME walk with prefetch_window 8 over 4 honest peers and without
 *     it gives the same verified result: trusted height, the seven retained
 *     blocks (heights and header hashes), and the same request count; the
 *     sequential walk never has two requests in flight; the pipelined one
 *     has requests in flight to more than one peer at once and never more
 *     than 2 to one peer;
 *   · a peer serving a block that is not its header's set (the forged set of
 *     test_ss_r1.c t_forged_set_at_change) at the change height 10 is
 *     rejected for it (BAD_SHAPE) even though another peer's request
 *     answered the epoch, and the walk still completes from honest peers
 *     with the honest pair retained (no forged block among the seven);
 *   · the request bound still holds: with max_requests = 5 the pipelined
 *     walk ends FAILED / BOUND like the sequential one and the peers see no
 *     more than 5 requests in all.
 * ── NOT COVERED ────────────────────────────────────────────────────────
 *  The manual root's backwards prefetch (nodus_witness_ss_jrun.c mp_fetch)
 *  and the production fetch rows over the 0x62 request table: the Genesis
 *  Protocol scenario test_ss_join.sh RUN E walks it against a real chain.
 * ── FLAGS / ENVIRONMENT ────────────────────────────────────────────────
 *  A default build; no environment; no network. Uses threads (the engine's).
 *  About 8 s (signing, as test_ss_r1).
 * ── LEAVES BEHIND ──────────────────────────────────────────────────────
 *  Nothing (memory only).
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  Concurrency is observed with 4 ms sleeps in the mock: on a very loaded
 *  host the requests could still overlap less, so the checks are "more than
 *  one", never an exact number. The mock peers are the test_ss_r1.c ones
 *  (a list of held heights); epoch length 4 stands for 720. The omission
 *  test relies on the engine giving positions 0..7 to peers 0, 1, 2, 3, 0,
 *  1, 2, 3 (the pick is serialised under the engine's lock and round
 *  robin); if that order changed the "a gap restart happened" check would
 *  fail rather than pass. In the bound test the nine-request minimum holds
 *  for the fixture chain (anchor + eight epoch pairs, target 30, E = 4).
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#define SS_R1_LIB 1
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "test_ss_r1.c"
#pragma GCC diagnostic pop

#include "witness/nodus_witness_ss_bffetch.h"

#include <pthread.h>
#include <unistd.h>

#define SLEEP_US 4000

/* ══ the engine over a mock fetch row ═════════════════════════════════ */

typedef struct {
    pthread_mutex_t mu;
    int      inflight[MAXP], max_peer[MAXP];
    int      total, max_total;
    int      peers_now, max_peers_now;
    int      calls[MAXP];
    int      calls_all;
    int      reject_peer;          /* always "no usable answer"; -1 none     */
    int64_t  base_h;
    int      consumed;             /* positions the consumer has finished    */
    int      max_lead;
} mock_t;

static void mock_reset(mock_t *m)
{
    /* everything but the (initialised) mutex, which is the first member */
    memset((char *)m + sizeof(m->mu), 0, sizeof(*m) - sizeof(m->mu));
    m->reject_peer = -1;
}

static void mock_enter(mock_t *m, size_t peer)
{
    pthread_mutex_lock(&m->mu);
    m->calls[peer]++;
    m->calls_all++;
    if (m->inflight[peer]++ == 0) m->peers_now++;
    if (m->inflight[peer] > m->max_peer[peer]) m->max_peer[peer] = m->inflight[peer];
    if (++m->total > m->max_total) m->max_total = m->total;
    if (m->peers_now > m->max_peers_now) m->max_peers_now = m->peers_now;
    pthread_mutex_unlock(&m->mu);
}

static void mock_leave(mock_t *m, size_t peer)
{
    pthread_mutex_lock(&m->mu);
    m->total--;
    if (--m->inflight[peer] == 0) m->peers_now--;
    pthread_mutex_unlock(&m->mu);
}

static int eng_fetch(void *c, size_t peer, int64_t from, int64_t to,
                     size_t max_count, cmt_light_block_buf_t **out,
                     size_t out_cap, size_t *out_n, bool *more)
{
    mock_t *m = c;
    int lead;

    (void)to; (void)max_count; (void)out; (void)out_cap;
    mock_enter(m, peer);
    pthread_mutex_lock(&m->mu);
    lead = (int)(from - m->base_h) - m->consumed;
    if (lead > m->max_lead) m->max_lead = lead;
    pthread_mutex_unlock(&m->mu);
    usleep(SLEEP_US);
    mock_leave(m, peer);
    if (m->reject_peer >= 0 && (size_t)m->reject_peer == peer)
        return CMT_REJECT;
    *out_n = 1;
    *more = false;
    return CMT_OK;
}

static bool eng_plan(void *c, uint64_t idx, int64_t *from, int64_t *to,
                     size_t *max_count)
{
    const mock_t *m = c;

    if (idx >= 24u) return false;
    *from = m->base_h + (int64_t)idx;
    *to = *from;
    *max_count = 1u;
    return true;
}

static nss_pf_t *eng_new(mock_t *m, unsigned window, uint64_t budget)
{
    nss_pf_config_t pc;

    memset(&pc, 0, sizeof(pc));
    pc.fetch = eng_fetch;
    pc.fetch_ctx = m;
    pc.plan = eng_plan;
    pc.plan_ctx = m;
    pc.n_peers = 4;
    pc.window = window;
    pc.per_peer = 2;
    pc.budget = budget;
    pc.out_cap = 1;
    return nss_pf_new(&pc);
}

static int take_one(nss_pf_t *p, int64_t h, size_t *src)
{
    cmt_light_block_buf_t *b = cmt_light_block_buf_new();
    cmt_light_block_buf_t *slot[1];
    size_t n = 0;
    bool more = true;
    bool hit;

    if (b == NULL) return -1;
    slot[0] = b;
    hit = nss_pf_take(p, h, h, slot, 1u, &n, &more, src);
    cmt_light_block_buf_free(slot[0]);      /* whichever buffer came back   */
    return hit && n == 1u && !more ? 1 : 0;
}

static int t_engine(void)
{
    static mock_t m;
    nss_pf_t *p = NULL;
    nss_pf_stats_t st;
    size_t src = 0;
    int i, ret = 1, hits;

    pthread_mutex_init(&m.mu, NULL);
    /* concurrency, window, per-peer bound, order */
    mock_reset(&m);
    m.base_h = 1000;
    p = eng_new(&m, 8, 1000);
    T(p != NULL, "engine up");
    for (i = 0, hits = 0; i < 24; i++) {
        int r = take_one(p, m.base_h + i, &src);
        pthread_mutex_lock(&m.mu);
        m.consumed = i + 1;
        pthread_mutex_unlock(&m.mu);
        T(r >= 0, "alloc");
        hits += r;
        T(r == 1 && src < 4u, "every position is a hit with a peer");
    }
    T(hits == 24, "24 hits");
    nss_pf_stats(p, &st);
    T(st.issued == 24u && st.hits == 24u, "one request per position");
    T(st.peers_asked >= 2u && st.peak_inflight >= 2u,
      "requests to more than one peer, in flight together");
    T(m.max_peers_now >= 2 && m.max_total >= 2,
      "the mock saw them overlap");
    T(m.max_total <= 8, "never more requests in flight than the window");
    for (i = 0; i < 4; i++) T(m.max_peer[i] <= 2, "at most 2 in flight per peer");
    T(m.max_lead <= 8, "never more than the window ahead of the consumer");
    nss_pf_free(p);
    p = NULL;

    /* the production window (nss_jrun_params defaults: NSS_PF_WINDOW_MAX,
     * NSS_PF_PER_PEER_DEF) must start: the manual-root walk of RUN E uses it */
    mock_reset(&m);
    m.base_h = 1000;
    p = eng_new(&m, NSS_PF_WINDOW_MAX, 434);
    T(p != NULL, "engine up at the production window");
    for (i = 0; i < 24; i++)
        T(take_one(p, m.base_h + i, &src) == 1, "production window: hit");
    nss_pf_free(p);
    p = NULL;

    /* a peer with no usable answer is not asked again */
    mock_reset(&m);
    m.base_h = 1000;
    m.reject_peer = 0;
    p = eng_new(&m, 8, 1000);
    T(p != NULL, "engine up (reject)");
    for (i = 0; i < 24; i++) {
        T(take_one(p, m.base_h + i, &src) == 1 && src != 0u,
          "answered by another peer than the silent one");
    }
    T(m.calls[0] <= 2, "the silent peer was asked at most per_peer times");
    nss_pf_free(p);
    p = NULL;

    /* blame */
    mock_reset(&m);
    m.base_h = 1000;
    p = eng_new(&m, 8, 1000);
    T(p != NULL, "engine up (blame)");
    T(take_one(p, m.base_h, &src) == 1, "first hit");
    {
        size_t bad = src;
        nss_pf_blame(p, bad);
        for (i = 1; i < 24; i++) {
            T(take_one(p, m.base_h + i, &src) == 1 && src != bad,
              "no answer of the blamed peer is handed out");
        }
    }
    nss_pf_free(p);
    p = NULL;

    /* the budget */
    mock_reset(&m);
    m.base_h = 1000;
    p = eng_new(&m, 8, 3);
    T(p != NULL, "engine up (budget)");
    for (i = 0, hits = 0; i < 24; i++) {
        int r = take_one(p, m.base_h + i, &src);
        T(r >= 0, "alloc");
        hits += r;
    }
    nss_pf_stats(p, &st);
    T(st.issued <= 3u && m.calls_all <= 3, "no more requests than the budget");
    T(hits <= 3, "the rest are misses, nothing waits");
    nss_pf_free(p);
    p = NULL;

    /* out of order, and a range that is not in the plan */
    mock_reset(&m);
    m.base_h = 1000;
    p = eng_new(&m, 8, 1000);
    T(p != NULL, "engine up (order)");
    T(take_one(p, m.base_h + 3, &src) == 1, "position 3 first is a hit");
    for (i = 0; i < 3; i++)
        T(take_one(p, m.base_h + i, &src) == 1, "0, 1, 2 still hits");
    T(take_one(p, 5, &src) == 0, "a range not in the plan is a miss");
    T(take_one(p, m.base_h + 3, &src) == 0, "a taken position is gone");
    nss_pf_free(p);
    p = NULL;
    ret = 0;
out:
    nss_pf_free(p);
    pthread_mutex_destroy(&m.mu);
    return ret;
}

/* ══ the R1 walk over thread-safe mock peers ══════════════════════════ */

static mock_t g_mt;
static rig_t  g_rig;

static int mt_fetch(void *c, size_t peer, int64_t from, int64_t to,
                    size_t max_count, cmt_light_block_buf_t **out,
                    size_t out_cap, size_t *out_n, bool *more)
{
    rig_t   *g = (rig_t *)c;
    mpeer_t *p = &g->m.p[peer];
    int64_t  h;
    size_t   n = 0;

    *out_n = 0;
    *more = false;
    mock_enter(&g_mt, peer);
    usleep(SLEEP_US);
    if (g_mt.reject_peer >= 0 && (size_t)g_mt.reject_peer == peer) {
        mock_leave(&g_mt, peer);            /* "no usable answer"          */
        return CMT_REJECT;
    }
    for (h = from; h <= to && n < max_count && n < out_cap; h++) {
        const uint8_t *e;
        size_t         l;

        if (h < 1 || h > NH || !p->held[h]) continue;
        e = p->override_enc[h] != NULL ? p->override_enc[h] : p->chain->enc[h];
        l = p->override_enc[h] != NULL ? p->override_len[h] : p->chain->len[h];
        if (cmt_light_block_decode(e, l, CMT_BLOCK_PROTOCOL, out[n]) != CMT_OK) {
            mock_leave(&g_mt, peer);
            return CMT_REJECT;
        }
        n++;
    }
    mock_leave(&g_mt, peer);
    *out_n = n;
    return CMT_OK;
}

static int rig_start_mt(rig_t *g, const nss_r1_config_t *cfg)
{
    nss_r1_host_t h;

    g->mem = nss_r1_mem_new(CMT_BLOCK_PROTOCOL);
    if (g->mem == NULL) return 1;
    memset(&h, 0, sizeof(h));
    h.ctx         = g;
    h.peer_count  = g->m.n;
    h.peer_range  = s_range;
    h.fetch       = mt_fetch;
    h.reject_peer = s_reject;
    h.pair_put    = s_put;
    h.pair_floor  = s_floor;
    g->r = nss_r1_new(cfg, &h);
    return g->r == NULL ? 1 : 0;
}

static void four_honest(rig_t *g)
{
    int i;

    memset(g, 0, sizeof(*g));
    g->m.n = 4;
    for (i = 0; i < 4; i++) {
        peer_init(&g->m.p[i], &g_real);
        hold_all(&g->m.p[i]);
    }
}

static int t_walk_equiv(void)
{
    static const int64_t want[7] = { 1, 9, 10, 17, 18, 25, 26 };
    nss_r1_config_t cfg;
    nss_r1_result_t res;
    uint64_t requests[2] = { 0, 0 };
    int      peers_now[2] = { 0, 0 }, total[2] = { 0, 0 };
    int      mode, i, ret = 1;

    for (mode = 0; mode < 2; mode++) {
        cmt_light_block_buf_t *b = cmt_light_block_buf_new();

        T(b != NULL, "alloc");
        four_honest(&g_rig);
        mock_reset(&g_mt);
        cfg = base_cfg();
        cfg.prefetch_window = mode ? 8u : 0u;
        cfg.prefetch_per_peer = 2u;
        if (rig_start_mt(&g_rig, &cfg) != 0) { cmt_light_block_buf_free(b); goto out; }
        T(nss_r1_anchor(g_rig.r, &res) == CMT_OK, "anchor");
        T(nss_r1_walk_to(g_rig.r, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
          "the walk reaches the target");
        T(nss_r1_trusted_height(g_rig.r) == NH, "trusted = target");
        /* the prefetch spreads the walk's pair fetches over every peer; none
         * of that makes a peer a supplier of S..S+2 (K25-3 witnesses): with
         * four honest peers all four stay independent witnesses */
        T(nss_r1_witness_count(g_rig.r) == 4u,
          "a pipelined walk leaves every peer an independent witness");
        T(nss_r1_mem_count(g_rig.mem) == 7u, "seven retained blocks");
        for (i = 0; i < 7; i++) {
            bool found = false;

            T(nss_r1_mem_height_at(g_rig.mem, (size_t)i) == want[i],
              "the retained heights");
            T(nss_r1_mem_floor(g_rig.mem, want[i], b, &found) == CMT_OK &&
              found && hash_is(b, &g_real, (int)want[i]),
              "the retained block is the chain's");
        }
        requests[mode] = res.requests;
        peers_now[mode] = g_mt.max_peers_now;
        total[mode] = g_mt.max_total;
        if (mode == 0) {
            T(g_mt.max_total == 1, "sequential: one request at a time");
        } else {
            T(g_mt.max_peers_now >= 2,
              "pipelined: requests in flight to more than one peer at once");
            for (i = 0; i < 4; i++)
                T(g_mt.max_peer[i] <= 2, "at most 2 in flight to one peer");
            T(g_mt.calls[1] + g_mt.calls[2] + g_mt.calls[3] > 0,
              "peers other than the lowest were asked");
        }
        rig_stop(&g_rig);
        cmt_light_block_buf_free(b);
    }
    T(requests[0] == requests[1], "the same request count as the walk "
      "counts it (one per position consumed)");
    (void)peers_now; (void)total;
    ret = 0;
out:
    return ret;
}

static int t_walk_bad_peer(void)
{
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    uint8_t  *forged = NULL;
    size_t    flen = 0;
    uint8_t   hh[CMT_TMHASH_SIZE];
    cmt_light_block_buf_t *b = cmt_light_block_buf_new();
    int       i, ret = 1;

    T(b != NULL, "alloc");
    /* block 10 whose encoded set is Z while its header names B */
    T(build_block(&forged, &flen, hh, 10, SET_B, SET_B, 0xFu, "app", 0,
                  g_real.hash[9], SET_Z) == 0, "forged block");
    four_honest(&g_rig);
    /* the pair (9, 10) is the third position of the plan: round robin over
     * the four peers gives it to peer 2 */
    g_rig.m.p[2].override_enc[10] = forged;
    g_rig.m.p[2].override_len[10] = flen;
    mock_reset(&g_mt);
    cfg.prefetch_window = 8u;
    cfg.prefetch_per_peer = 2u;
    T(rig_start_mt(&g_rig, &cfg) == 0, "rig");
    T(nss_r1_anchor(g_rig.r, &res) == CMT_OK, "anchor");
    T(nss_r1_walk_to(g_rig.r, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
      "the walk completes from the honest peers");
    T(g_rig.m.p[2].rejected >= 1 &&
      g_rig.m.p[2].last_reason == NSS_R1_REJ_BAD_SHAPE,
      "the peer that served the forged set is rejected for it");
    T(g_rig.m.p[0].rejected == 0 && g_rig.m.p[1].rejected == 0 &&
      g_rig.m.p[3].rejected == 0, "no honest peer is rejected");
    T(nss_r1_trusted_height(g_rig.r) == NH, "trusted = target");
    T(nss_r1_mem_count(g_rig.mem) == 7u, "seven retained blocks");
    for (i = 9; i <= 10; i++) {
        bool found = false;

        T(nss_r1_mem_floor(g_rig.mem, i, b, &found) == CMT_OK && found &&
          hash_is(b, &g_real, i), "the honest pair is the one retained");
    }
    ret = 0;
out:
    rig_stop(&g_rig);
    free(forged);
    cmt_light_block_buf_free(b);
    return ret;
}

static int t_walk_bound(void)
{
    nss_r1_config_t cfg;
    nss_r1_result_t res[2];
    int mode, ret = 1;

    for (mode = 0; mode < 2; mode++) {
        four_honest(&g_rig);
        mock_reset(&g_mt);
        cfg = base_cfg();
        cfg.max_requests = 5;
        cfg.prefetch_window = mode ? 8u : 0u;
        if (rig_start_mt(&g_rig, &cfg) != 0) goto out;
        T(nss_r1_anchor(g_rig.r, &res[mode]) == CMT_OK, "anchor");
        T(nss_r1_walk_to(g_rig.r, NH, &res[mode]) == CMT_REJECT &&
          res[mode].code == NSS_R1_FAILED &&
          res[mode].reason == NSS_R1_WHY_BOUND, "ends FAILED / BOUND");
        T(g_mt.calls_all <= 5, "the peers saw no more requests than the "
          "bound");
        rig_stop(&g_rig);
    }
    ret = 0;
out:
    return ret;
}

/* A hostile peer answers a CHANGE epoch's pair with a forged pair of equal
 * validators_hash; the walk skips such a pair without a signature check. The
 * step after it fails on an HONEST peer's change pair, whose answer is not
 * the omitter's: nobody is blamed, the walk restarts from the trusted block
 * with one peer and completes with the honest result. */
static int t_walk_omission_blame(void)
{
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    uint8_t  *forged = NULL;
    size_t    flen = 0;
    uint8_t   hh[CMT_TMHASH_SIZE];
    cmt_light_block_buf_t *b = cmt_light_block_buf_new();
    int       i, ret = 1;

    T(b != NULL, "alloc");
    /* block 10 of the hostile peer: set A (as block 9), so (9, 10) looks
     * like "no change"; well formed, the honest block 9 as its parent */
    T(build_block(&forged, &flen, hh, 10, SET_A, SET_A, 0xFu, "app", 0,
                  g_real.hash[9], -1) == 0, "equal-set block");
    four_honest(&g_rig);
    /* the first eight plan positions go to peers 0, 1, 2, 3, 0, 1, 2, 3: the
     * pair (9, 10) is position 2 (peer 2, hostile), the first honest change
     * pair (17, 18) is position 4 (peer 0): that step fails on peer 0's
     * answer, the skipped pair was peer 2's */
    g_rig.m.p[2].override_enc[10] = forged;
    g_rig.m.p[2].override_len[10] = flen;
    mock_reset(&g_mt);
    cfg.prefetch_window = 8u;
    cfg.prefetch_per_peer = 2u;
    T(rig_start_mt(&g_rig, &cfg) == 0, "rig");
    T(nss_r1_anchor(g_rig.r, &res) == CMT_OK, "anchor");
    T(nss_r1_walk_to(g_rig.r, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
      "the walk completes with the honest result");
    T(res.reasks >= 1u, "the omission was met (a gap restart happened)");
    T(nss_r1_trusted_height(g_rig.r) == NH, "trusted = target");
    T(nss_r1_mem_count(g_rig.mem) == 7u, "seven retained blocks");
    for (i = 9; i <= 10; i++) {
        bool found = false;

        T(nss_r1_mem_floor(g_rig.mem, i, b, &found) == CMT_OK && found &&
          hash_is(b, &g_real, i), "the honest pair is the one retained");
    }
    for (i = 0; i < 4; i++) {
        T(g_rig.m.p[i].rejected == 0, "no peer rejected for a skipped pair");
        T(nss_r1_peer_usable(g_rig.r, (size_t)i),
          "no peer (above all no honest answerer) is marked dead because "
          "of the omission");
    }
    ret = 0;
out:
    rig_stop(&g_rig);
    free(forged);
    cmt_light_block_buf_free(b);
    return ret;
}

/* The restart without blame does not use up a re-ask: with max_reask 1 a
 * second omitter (peer 0) is still met and blamed, and the walk completes. */
static int t_walk_omission_budget(void)
{
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    uint8_t  *forged = NULL;
    size_t    flen = 0;
    uint8_t   hh[CMT_TMHASH_SIZE];
    cmt_light_block_buf_t *b = cmt_light_block_buf_new();
    int       i, ret = 1;

    T(b != NULL, "alloc");
    T(build_block(&forged, &flen, hh, 10, SET_A, SET_A, 0xFu, "app", 0,
                  g_real.hash[9], -1) == 0, "equal-set block");
    four_honest(&g_rig);
    g_rig.m.p[2].override_enc[10] = forged;
    g_rig.m.p[2].override_len[10] = flen;
    g_rig.m.p[0].override_enc[10] = forged;
    g_rig.m.p[0].override_len[10] = flen;
    mock_reset(&g_mt);
    cfg.prefetch_window = 8u;
    cfg.prefetch_per_peer = 2u;
    cfg.max_reask = 1u;
    T(rig_start_mt(&g_rig, &cfg) == 0, "rig");
    T(nss_r1_anchor(g_rig.r, &res) == CMT_OK, "anchor");
    T(nss_r1_walk_to(g_rig.r, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
      "the walk completes: the unblamed restart used no re-ask");
    T(res.reasks == 2u, "two gap restarts: one without blame, one blamed");
    T(!nss_r1_peer_usable(g_rig.r, 0u), "peer 0, the one-peer restart's "
      "only source of the failing step, is marked dead");
    T(nss_r1_peer_usable(g_rig.r, 1u) && nss_r1_peer_usable(g_rig.r, 2u) &&
      nss_r1_peer_usable(g_rig.r, 3u), "no other peer is marked dead");
    T(nss_r1_trusted_height(g_rig.r) == NH, "trusted = target");
    for (i = 9; i <= 10; i++) {
        bool found = false;

        T(nss_r1_mem_floor(g_rig.mem, i, b, &found) == CMT_OK && found &&
          hash_is(b, &g_real, i), "the honest pair is the one retained");
    }
    ret = 0;
out:
    rig_stop(&g_rig);
    free(forged);
    cmt_light_block_buf_free(b);
    return ret;
}

/* ONE request bound for the walk: hits are not counted again, every engine
 * request and direct fetch counts, the peers see what is reported. With a
 * peer that gives no usable answer (its position is asked of another: an
 * extra request) the peers never see more than max_requests in all. */
static int t_walk_request_bound(void)
{
    static const uint64_t bound[] = { 4, 6, 8, 9, 10, 11, 12, 500 };
    size_t k;
    int ret = 1;

    for (k = 0; k < sizeof(bound) / sizeof(bound[0]); k++) {
        nss_r1_config_t cfg = base_cfg();
        nss_r1_result_t ra, rw;
        int rca, rcw;

        memset(&ra, 0, sizeof(ra));
        memset(&rw, 0, sizeof(rw));
        four_honest(&g_rig);
        mock_reset(&g_mt);
        g_mt.reject_peer = 1;                 /* peer 1: no usable answer  */
        cfg.max_requests = bound[k];
        cfg.prefetch_window = 8u;
        cfg.prefetch_per_peer = 2u;
        if (rig_start_mt(&g_rig, &cfg) != 0) goto out;
        rca = nss_r1_anchor(g_rig.r, &ra);
        rcw = rca == CMT_OK ? nss_r1_walk_to(g_rig.r, NH, &rw) : CMT_REJECT;
        if (rca != CMT_OK) rw = ra;
        T(g_mt.calls_all <= (int)bound[k],
          "the peers saw no more requests than max_requests (misses and "
          "retries included)");
        T(rw.requests == (uint64_t)g_mt.calls_all,
          "the result reports the requests actually sent (a hit is not "
          "counted again)");
        if (bound[k] == 500u) {
            T(rcw == CMT_OK && rw.code == NSS_R1_OK,
              "a roomy bound completes the walk past the silent peer");
            T(g_mt.calls[1] >= 1, "the silent peer was asked (a miss)");
        } else if (bound[k] < 9u) {
            /* the walk needs the anchor and eight pairs: 9 requests */
            T(rcw == CMT_REJECT && rw.code == NSS_R1_FAILED &&
              rw.reason == NSS_R1_WHY_BOUND, "a bound below 9 ends BOUND");
        }
        rig_stop(&g_rig);
    }
    ret = 0;
out:
    return ret;
}

int main(void)
{
    int rc = 1;

    pthread_mutex_init(&g_mt.mu, NULL);
    if (t_engine() != 0) goto out;
    if (r1_fixture_up() != 0) goto out;
    if (t_walk_equiv() != 0) goto fx;
    if (t_walk_bad_peer() != 0) goto fx;
    if (t_walk_omission_blame() != 0) goto fx;
    if (t_walk_omission_budget() != 0) goto fx;
    if (t_walk_bound() != 0) goto fx;
    if (t_walk_request_bound() != 0) goto fx;
    printf("test_ss_prefetch: PASS (%d checks)\n", g_checks);
    rc = 0;
fx:
    r1_fixture_down();
out:
    return rc;
}
