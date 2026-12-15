/**
 * @file test_ss_root.c
 * State sync SS-R root sources (docs/plans/approved/2026-12-10-statesync.md
 * section 4.3 items 5 and 6, section 4.4, DV-11, DV-14): the R1 adapter, the
 * manual root and the stored root as nodus_ss_root_source_t, over the
 * synthetic signed chains of test_ss_r1.c (REAL ML-DSA-87 signatures; the
 * production verifier and light client).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  R1 adapter
 *   · walk to the newest height, then prepare(S): S, S+1, S+2 come from the
 *     source, verified, never `backwards`; before prepare, and for a height
 *     outside S..S+2, the source refuses (NSS_ROOT_R1_NOT_PREPARED);
 *   · the recency rule refuses a snapshot too old for the newest height
 *     (NSS_ROOT_R1_STALE) WITHOUT latching: a newer snapshot is then taken;
 *   · a snapshot whose S+2 lies above the highest height any peer advertises
 *     (a forged advertisement far above the chain, T-HX15 RUN B) is refused
 *     at once with NSS_R1_WHY_NO_DATA: no request is sent, no peer is marked
 *     unusable, nothing latches, and an honest snapshot offered AFTER it is
 *     taken; once a peer advertises the height the same S is attempted;
 *   · a walk the host abandons (a peer forged its range advertisement above
 *     the forged S+2, so the early refusal does not apply): it stops between
 *     two requests with NSS_R1_WHY_CANCELLED, latches nothing, is not
 *     remembered, and the honest snapshot offered next is taken from the same
 *     object within a bounded number of requests;
 *   · an old-key forgery: one honest pruned witness -> ATTACK, latched: every
 *     later prepare and every light_block answers the attack code;
 *   · a conflicting witness that cannot be examined -> UNRESOLVED, latched;
 *   · a connected peer that never answers a compare request is not a witness
 *     (plan 4.4 item 1): with a matching witness beside it the result is OK;
 *   · the screen between the walk and the first prepare (T-HX15 RUN B2): a
 *     witness disagreeing at the newest height is examined THERE, found bad
 *     and removed; the prepare that follows neither asks nor examines it
 *     again and is OK with the honest witness - so the examination (a walk
 *     from the pinned genesis) no longer runs inside a 30 s provider row.
 *  Manual / stored roots (the one light client)
 *   · root at or below S: S, S+1, S+2 verified forwards, `backwards` false;
 *   · the same root with a clock past the trusting period: refused;
 *   · root above S: S is reached BACKWARDS (`backwards` true, so the
 *     provider's DV-11 comparison runs), S+1 and S+2 forwards;
 *   · the backwards cap refuses a walk longer than `max_backwards_steps`;
 *   · a restart over the stored blocks (no root given): the STORED kind
 *     answers from the store.
 * ── FLAGS / ENVIRONMENT ────────────────────────────────────────────────
 *  A default build; no environment; no network; no thread; the clock is the
 *  injected `g_now`. About 10 s (ML-DSA signing of the fixture chains).
 * ── LEAVES BEHIND ──────────────────────────────────────────────────────
 *  A light-store file in the working directory per manual-root case,
 *  removed at the end of the case.
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  The mock providers serve the fixture chains; the production transport
 *  (0x62) is test_ss_serve.c / test_ss_bfwire.c. Epoch length 4 stands for
 *  720: the logic is the same function of E. Signing is hedged, so checks
 *  are on verdicts and hashes, never on signature bytes.
 */

#define SS_R1_LIB 1
#include "test_ss_r1.c"

#include "witness/nodus_witness_ss_root.h"

#include "dnac/cmt_light_client.h"
#include "dnac/cmt_light_store.h"

#include <unistd.h>

/* the helpers of test_ss_r1.c that this file does not call */
static void r1_lib_keep(void)
{
    (void)t_walk_three_changes; (void)t_anchor_refused;
    (void)t_forged_set_at_change; (void)t_one_third_forgery;
    (void)t_omitted_pair; (void)t_answer_rules; (void)t_recency;
    (void)t_no_expiry; (void)t_detect_ok; (void)t_detect_attack;
    (void)t_detect_silent_conflict; (void)t_detect_silent_witness;
    (void)t_detect_old_target; (void)t_detect_lagging_witness;
    (void)t_clock_per_verification;
    (void)t_detect_pruned_before_fill; (void)t_detect_budget;
    (void)t_detect_bound_to_verified;
}

/* ══ R1 adapter ═══════════════════════════════════════════════════════ */

static nss_root_r1_t *root_start(rig_t *g, const nss_r1_config_t *cfg,
                                 int64_t window, int64_t margin)
{
    nss_r1_host_t h;

    g->mem = nss_r1_mem_new(CMT_BLOCK_PROTOCOL);
    if (g->mem == NULL) return NULL;
    memset(&h, 0, sizeof(h));
    h.ctx         = g;
    h.peer_count  = g->m.n;
    h.peer_range  = s_range;
    h.fetch       = s_fetch;
    h.reject_peer = s_reject;
    h.pair_put    = s_put;
    h.pair_floor  = s_floor;
    return nss_root_r1_new(cfg, &h, window, margin);
}

static int t_r1_basic(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    nodus_ss_root_source_t src;
    cmt_light_block_buf_t *out = cmt_light_block_buf_new();
    nss_root_r1_t *x = NULL;
    bool back = true;
    int rc_code = 0, ret = 1;

    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_pruned(&g.m.p[1], 26);
    x = root_start(&g, &cfg, 100, 0);
    if (out == NULL || x == NULL) goto out;
    nss_root_r1_source(x, &src);
    T(src.kind == NODUS_SS_ROOT_R1, "the kind is R1");
    T(src.light_block(x, 26, out, &back, &rc_code) == CMT_REJECT &&
      rc_code == NSS_ROOT_R1_NOT_PREPARED && !back,
      "before prepare the source refuses");
    T(nss_root_r1_walk(x, NH, &res) == CMT_OK, "phase one: walk to the newest");
    T(nss_root_r1_trusted_height(x) == NH, "trusted = newest");
    T(nss_root_r1_prepare(x, 26, &res) == CMT_OK && res.code == NSS_R1_OK,
      "prepare(26): detector over the unfiltered witnesses");
    T(res.matched >= 1u, "a witness matched");
    {
        int h;
        for (h = 26; h <= 28; h++) {
            back = true;
            T(src.light_block(x, h, out, &back, &rc_code) == CMT_OK &&
              hash_is(out, &g_real, h) && !back,
              "S..S+2 verified, reached forwards");
        }
    }
    T(src.light_block(x, 29, out, &back, &rc_code) == CMT_REJECT &&
      rc_code == NSS_ROOT_R1_NOT_PREPARED, "S+3 is not answered");
    T(nss_root_r1_prepare(x, 26, &res) == CMT_OK, "prepare is idempotent");
    /* DV-11 under R1: the three sets' ProposerPriority is cross-checked by
     * the provider (K25-3 full-vector comparison) with the peers that
     * supplied no block nss_r1_verify_at answered */
    T(src.priority_cross_check, "the R1 source asks for the DV-11 check");
    T(src.witness_count(x) == 1u, "the witness is the one peer the walk did "
      "not use");
    ret = 0;
out:
    nss_root_r1_free(x);
    rig_stop(&g);
    cmt_light_block_buf_free(out);
    return ret;
}

/* DV-11 witnesses under R1: never a peer that supplied a block of S..S+2
 * (the walk's own pair fetches make nobody a supplier); the block a witness
 * answers is its own; with no independent peer the count is zero (the
 * provider then refuses with WITNESS_SHORT, test_ss_provider.c) */
static int t_r1_priority_witnesses(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    nodus_ss_root_source_t src;
    cmt_light_provider_error_t perr;
    cmt_light_block_buf_t *out = cmt_light_block_buf_new();
    nss_root_r1_t *x = NULL;
    int ret = 1;

    /* (1) supplier only: one peer, which supplied everything */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    x = root_start(&g, &cfg, 100, 0);
    if (out == NULL || x == NULL) goto out;
    nss_root_r1_source(x, &src);
    T(nss_root_r1_walk(x, NH, &res) == CMT_OK, "walk");
    /* the walk's own pair fetches (which the prefetch spreads over every
     * peer) make nobody a supplier of S..S+2: only verify_at does */
    T(src.witness_count(x) == 1u, "the walk alone supplies none of S..S+2");
    nss_root_r1_free(x);
    x = NULL;
    rig_stop(&g);

    /* (2) two peers: the supplier (peer 0) and an independent one (peer 1,
     * pruned: it holds 26..30 only) */
    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_pruned(&g.m.p[1], 26);
    cfg = base_cfg();
    x = root_start(&g, &cfg, 100, 0);
    if (x == NULL) goto out;
    nss_root_r1_source(x, &src);
    T(nss_root_r1_walk(x, NH, &res) == CMT_OK, "walk");
    T(nss_root_r1_prepare(x, 26, &res) == CMT_OK, "prepare(26)");
    {
        bool back = false;
        int  rc_code = 0, h;

        for (h = 26; h <= 28; h++) {     /* the provider reads S..S+2 first */
            T(src.light_block(x, h, out, &back, &rc_code) == CMT_OK,
              "S..S+2 supplied");
        }
    }
    T(src.witness_count(x) == 1u, "the second peer is the witness; the "
      "supplier of S..S+2 is not");
    T(src.witness_light_block(x, 0, 27, out, &perr) == CMT_OK &&
      hash_is(out, &g_real, 27), "witness 0 answers its own block at 27");
    T(g.m.p[1].calls >= 1 && g.m.p[0].calls >= 1,
      "the supplier answered the walk, the witness the cross-check");
    T(src.witness_light_block(x, 0, 12, out, &perr) == CMT_REJECT &&
      perr.code == CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE,
      "a height the witness does not hold is silence");
    T(src.witness_light_block(x, 1, 27, out, &perr) == CMT_REJECT,
      "an index past the count is refused");
    ret = 0;
out:
    nss_root_r1_free(x);
    rig_stop(&g);
    cmt_light_block_buf_free(out);
    return ret;
}

static int t_r1_stale_does_not_latch(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    nodus_ss_root_source_t src;
    cmt_light_block_buf_t *out = cmt_light_block_buf_new();
    nss_root_r1_t *x = NULL;
    bool back = false;
    int rc_code = 0, ret = 1;

    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_pruned(&g.m.p[1], 26);
    /* window 1, margin 0: S+2 must be >= newest - 1 */
    x = root_start(&g, &cfg, 1, 0);
    if (out == NULL || x == NULL) goto out;
    nss_root_r1_source(x, &src);
    T(nss_root_r1_walk(x, NH, &res) == CMT_OK, "walk");
    T(nss_root_r1_prepare(x, 26, &res) == CMT_REJECT &&
      res.code == NSS_R1_FAILED, "an old snapshot is a failed attempt");
    T(src.light_block(x, 26, out, &back, &rc_code) == CMT_REJECT &&
      rc_code == NSS_ROOT_R1_STALE, "the source names the recency rule");
    T(nss_root_r1_terminal(x, &res) == NSS_R1_OK, "it is not terminal");
    T(nss_root_r1_prepare(x, 28, &res) == CMT_OK && res.code == NSS_R1_OK,
      "a newer snapshot is then taken");
    ret = 0;
out:
    nss_root_r1_free(x);
    rig_stop(&g);
    cmt_light_block_buf_free(out);
    return ret;
}

/* T-HX15 RUN B: a forged snapshot far above the chain is offered first, an
 * honest one after it. The forged one must not spend a request, must not make
 * the peers unusable (the honest one needs them) and must not latch. */
static int t_r1_snapshot_above_advertised(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    nss_root_r1_t *x = NULL;
    int calls0, ret = 1;

    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_pruned(&g.m.p[1], 26);
    x = root_start(&g, &cfg, 100, 0);
    if (x == NULL) goto out;
    T(nss_root_r1_walk(x, NH, &res) == CMT_OK, "walk to the newest");
    calls0 = g.m.p[0].calls + g.m.p[1].calls;

    /* the forged snapshot: S+2 = NH + 1002, peers advertise NH */
    T(nss_root_r1_prepare(x, NH + 1000, &res) == CMT_REJECT &&
      res.code == NSS_R1_FAILED && res.reason == NSS_R1_WHY_NO_DATA,
      "a snapshot above every advertised height is refused with NO_DATA");
    T(g.m.p[0].calls + g.m.p[1].calls == calls0,
      "the refusal sends no request");
    T(nss_root_r1_terminal(x, &res) == NSS_R1_OK, "it is not terminal");

    /* the honest snapshot after it */
    T(nss_root_r1_prepare(x, 26, &res) == CMT_OK && res.code == NSS_R1_OK,
      "the honest snapshot offered after it is taken");

    /* the refusal is not remembered: the advertisement is read each time.
     * A peer now advertises NH + 3 (the chain advanced): S + 2 = NH + 2 is
     * attempted, i.e. the walk asks the peers (they do not hold it, so it
     * fails, but not by the early refusal). */
    g.m.p[0].hi = NH + 3;
    calls0 = g.m.p[0].calls + g.m.p[1].calls;
    T(nss_root_r1_prepare(x, NH, &res) == CMT_REJECT, "unservable header");
    T(g.m.p[0].calls + g.m.p[1].calls > calls0,
      "an advertised height is not refused early: the walk asks the peers");
    ret = 0;
out:
    nss_root_r1_free(x);
    rig_stop(&g);
    return ret;
}

/* the loop thread abandons the running snapshot after the Nth request of the
 * walk (what row_poll does when the syncer asks for another S) */
static int  g_abandon;
static int  g_fetch_n, g_abandon_after;
static bool abandon_flag(void *c) { (void)c; return g_abandon != 0; }
static int abandon_fetch(void *c, size_t p, int64_t f, int64_t t, size_t mx,
                         cmt_light_block_buf_t **o, size_t oc, size_t *on,
                         bool *mo)
{
    if (++g_fetch_n == g_abandon_after) g_abandon = 1;
    return s_fetch(c, p, f, t, mx, o, oc, on, mo);
}

/* T-HX15 RUN B, the part the early refusal cannot cover: a peer that ALSO
 * forges its range advertisement above the forged S+2. The walk toward S+2
 * would scan every epoch; once the syncer asks for another snapshot the walk
 * is abandoned between two requests, answers FAILED / CANCELLED, latches
 * nothing, is not remembered, and the honest snapshot offered next is taken
 * from the same object (its request budget barely touched). */
static int t_r1_abandoned_walk(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_host_t h;
    nss_r1_result_t res;
    nss_root_r1_t *x = NULL;
    int calls_at_cancel, ret = 1;

    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_pruned(&g.m.p[1], 26);
    g.m.p[0].hi = NH + 5000;              /* the forged range advertisement */
    g.mem = nss_r1_mem_new(CMT_BLOCK_PROTOCOL);
    if (g.mem == NULL) goto out;
    memset(&h, 0, sizeof(h));
    h.ctx         = &g;
    h.peer_count  = g.m.n;
    h.peer_range  = s_range;
    h.fetch       = abandon_fetch;
    h.cancelled   = abandon_flag;
    h.reject_peer = s_reject;
    h.pair_put    = s_put;
    h.pair_floor  = s_floor;
    x = nss_root_r1_new(&cfg, &h, 100, 0);
    if (x == NULL) goto out;
    g_abandon = 0;
    g_fetch_n = 0;
    g_abandon_after = 1000000;            /* never, for the first walk */
    T(nss_root_r1_walk(x, NH, &res) == CMT_OK, "walk to the newest");

    g_fetch_n = 0;
    g_abandon_after = 5;
    T(nss_root_r1_prepare(x, NH + 1000, &res) == CMT_REJECT &&
      res.code == NSS_R1_FAILED && res.reason == NSS_R1_WHY_CANCELLED,
      "the abandoned walk answers FAILED / CANCELLED");
    calls_at_cancel = g_fetch_n;
    T(calls_at_cancel <= 6, "it stops within a request of the abandon");
    T(nss_root_r1_terminal(x, &res) == NSS_R1_OK, "it latches nothing");

    g_abandon = 0;                        /* the worker takes the next S */
    g_abandon_after = 1000000;
    T(nss_root_r1_prepare(x, 26, &res) == CMT_OK && res.code == NSS_R1_OK,
      "the honest snapshot offered next is taken");
    T(g_fetch_n - calls_at_cancel < 40,
      "and costs a bounded number of requests");
    /* the abandoned S is not remembered: asked again, it is walked again */
    g_fetch_n = 0;
    T(nss_root_r1_prepare(x, NH + 1000, &res) == CMT_REJECT &&
      g_fetch_n > 6, "the cancelled answer was not cached");
    ret = 0;
out:
    nss_root_r1_free(x);
    rig_stop(&g);
    return ret;
}

static int t_r1_attack_latches(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    nodus_ss_root_source_t src;
    cmt_light_block_buf_t *out = cmt_light_block_buf_new();
    nss_root_r1_t *x = NULL;
    bool back = false;
    int rc_code = 0, ret = 1;

    /* the primary serves the FORGED chain (it verifies from the pinned
     * genesis: the attacker holds every genesis key); ONE honest pruned
     * witness */
    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_forged);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_pruned(&g.m.p[1], 26);
    x = root_start(&g, &cfg, 100, 0);
    if (out == NULL || x == NULL) goto out;
    nss_root_r1_source(x, &src);
    T(nss_root_r1_walk(x, NH, &res) == CMT_OK, "the forged chain verifies");
    T(nss_root_r1_prepare(x, 25, &res) == CMT_REJECT &&
      res.code == NSS_R1_ATTACK, "attack detected");
    T(nss_root_r1_terminal(x, &res) == NSS_R1_ATTACK && res.height == 27,
      "latched, with the height");
    T(nss_root_r1_prepare(x, 26, &res) == CMT_REJECT &&
      res.code == NSS_R1_ATTACK, "every later prepare answers the attack");
    T(src.light_block(x, 25, out, &back, &rc_code) == CMT_REJECT &&
      rc_code == NSS_R1_ATTACK, "the source answers the attack code");
    ret = 0;
out:
    nss_root_r1_free(x);
    rig_stop(&g);
    cmt_light_block_buf_free(out);
    return ret;
}

static int t_r1_unresolved_latches(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    nodus_ss_root_source_t src;
    cmt_light_block_buf_t *out = cmt_light_block_buf_new();
    nss_root_r1_t *x = NULL;
    bool back = false;
    int rc_code = 0, ret = 1;

    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_forged);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    g.m.p[1].held[27] = true;           /* a conflict it cannot back up */
    x = root_start(&g, &cfg, 100, 0);
    if (out == NULL || x == NULL) goto out;
    nss_root_r1_source(x, &src);
    T(nss_root_r1_walk(x, NH, &res) == CMT_OK, "walk");
    T(nss_root_r1_prepare(x, 25, &res) == CMT_REJECT &&
      res.code == NSS_R1_UNRESOLVED, "unresolved, not an attack");
    T(nss_root_r1_terminal(x, &res) == NSS_R1_UNRESOLVED, "latched");
    T(src.light_block(x, 25, out, &back, &rc_code) == CMT_REJECT &&
      rc_code == NSS_R1_UNRESOLVED, "nothing is adopted: the source refuses");
    ret = 0;
out:
    nss_root_r1_free(x);
    rig_stop(&g);
    cmt_light_block_buf_free(out);
    return ret;
}

/* Plan 4.4 item 1: a witness is a peer "that answers the AD-5 request". A
 * connected peer that lists 0x62 but never answers a compare request (a
 * join-only node, an overloaded one) is not a witness for this detection:
 * with a matching witness beside it the result is OK, so the join goes on.
 * (The host also publishes only peers that LIST channel 0x62,
 * nodus_witness_p2p_peer_has_channel, test_ss_wire.) UNRESOLVED stays for a
 * conflicting witness that cannot be examined (test_ss_r1
 * t_detect_silent_witness, t_detect_silent_conflict). */
static int t_r1_silent_peer_is_no_witness(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    nss_root_r1_t *x = NULL;
    int ret = 1;

    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    peer_init(&g.m.p[2], &g_real);
    hold_all(&g.m.p[0]);
    hold_pruned(&g.m.p[1], 26);
    hold_all(&g.m.p[2]);
    g.m.p[2].silent_after = 0;          /* never answers */
    x = root_start(&g, &cfg, 100, 0);
    if (x == NULL) goto out;
    T(nss_root_r1_walk(x, NH, &res) == CMT_OK, "walk");
    T(nss_root_r1_prepare(x, 26, &res) == CMT_OK &&
      res.code == NSS_R1_OK && res.matched == 1u &&
      res.unresolved == 0u, "a matching witness and a silent peer: OK");
    T(nss_root_r1_terminal(x, &res) == NSS_R1_OK, "nothing latched");
    T(g.m.p[2].calls >= 1, "the silent peer was asked (not a vacuous pass)");
    ret = 0;
out:
    nss_root_r1_free(x);
    rig_stop(&g);
    return ret;
}

/* T-HX15 RUN B2 (5189f262c, deus 2026-12-14): the examination of a
 * disagreeing witness from the pinned genesis took 79 s at height ~1487
 * (epoch length 15) inside the syncer's 30 s app-hash rows, so every
 * offered snapshot timed out. nss_root_r1_screen runs the newest-height
 * detection before any row. */
static int t_r1_screen_removes_bad_witness(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    nss_root_r1_t *x = NULL;
    uint8_t *bad[NH + 2];
    size_t   badlen[NH + 2];
    int64_t  h;
    int      calls_after_screen, ret = 1;

    memset(bad, 0, sizeof(bad));
    for (h = 27; h <= NH; h++) {
        if (disagree_block(h, &bad[h], &badlen[h]) != 0) goto out;
    }
    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_real);             /* the primary              */
    peer_init(&g.m.p[1], &g_real);             /* the disagreeing witness  */
    peer_init(&g.m.p[2], &g_real);             /* an honest pruned witness */
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    hold_pruned(&g.m.p[2], 26);
    for (h = 27; h <= NH; h++) {
        g.m.p[1].override_enc[h] = bad[h];
        g.m.p[1].override_len[h] = badlen[h];
    }
    x = root_start(&g, &cfg, 100, 0);
    if (x == NULL) goto out;
    T(nss_root_r1_walk(x, NH, &res) == CMT_OK, "walk to the newest");
    T(g.m.p[1].rejected == 0, "the walk itself did not meet the bad witness "
      "(not a vacuous screen)");
    T(nss_root_r1_screen(x, &res) == CMT_OK, "screen: OK");
    T(g.m.p[1].rejected == 1, "the screen examined the disagreeing witness "
      "and removed it");
    T(g.m.p[2].rejected == 0, "the honest witness was not removed");
    T(nss_root_r1_terminal(x, &res) == NSS_R1_OK, "nothing latched");
    calls_after_screen = g.m.p[1].calls;
    T(nss_root_r1_prepare(x, 26, &res) == CMT_OK && res.code == NSS_R1_OK &&
      res.matched == 1u && res.unresolved == 0u,
      "the first snapshot's prepare: OK, the honest witness matched");
    T(g.m.p[1].calls == calls_after_screen,
      "the removed witness is neither asked nor examined by the prepare");
    T(g.m.p[1].rejected == 1, "and not rejected a second time");
    ret = 0;
out:
    nss_root_r1_free(x);
    rig_stop(&g);
    for (h = 0; h < NH + 2; h++) free(bad[h]);
    return ret;
}

/* ══ manual and stored roots ══════════════════════════════════════════ */

typedef struct {
    const tchain_t *chain;
    int64_t         latest;
} lcp_t;

static int lcp_chain_id(void *ctx, const uint8_t **out, size_t *len)
{
    (void)ctx;
    *out = (const uint8_t *)CHAIN;
    *len = strlen(CHAIN);
    return CMT_OK;
}

static int lcp_light_block(void *ctx, int64_t h, cmt_light_block_buf_t *out,
                           cmt_light_provider_error_t *err)
{
    lcp_t *p = ctx;

    err->code = CMT_LIGHT_PROVIDER_ERR_NONE;
    err->reason = CMT_OK;
    if (h == 0) h = p->latest;
    if (h > p->latest) {
        err->code = CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH;
        return CMT_REJECT;
    }
    if (h < 1 || p->chain->enc[h] == NULL) {
        err->code = CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND;
        return CMT_REJECT;
    }
    return cmt_light_block_decode(p->chain->enc[h], p->chain->len[h],
                                  CMT_BLOCK_PROTOCOL, out) == CMT_OK
               ? CMT_OK : CMT_FAULT;
}

static int lcp_report(void *ctx, const cmt_pb_evidence_t *ev)
{
    (void)ctx; (void)ev;
    return CMT_OK;
}

static int64_t g_now_ns;         /* seconds past BTIME, in nanoseconds     */
static cmt_time_t lc_now(void *ctx)
{
    (void)ctx;
    return cmt_time_add_ns((cmt_time_t){ BTIME, 0 }, g_now_ns);
}

typedef struct {
    char                  path[64];
    cmt_light_store_db_t *db;
    cmt_light_store_t     st;
} lstore_t;

static int lstore_open(lstore_t *s)
{
    int fd;

    memset(s, 0, sizeof(*s));
    memcpy(s->path, "test_ss_root.XXXXXX", sizeof("test_ss_root.XXXXXX"));
    fd = mkstemp(s->path);
    if (fd < 0) return 1;
    (void)close(fd);
    if (cmt_light_store_db_open(s->path, (const uint8_t *)CHAIN, strlen(CHAIN),
                                CMT_BLOCK_PROTOCOL, &s->db) != CMT_OK) {
        (void)unlink(s->path);
        return 1;
    }
    cmt_light_store_db_bind(s->db, &s->st);
    return 0;
}

static void lstore_close(lstore_t *s, bool remove_file)
{
    char j[96];

    cmt_light_store_db_close(s->db);
    s->db = NULL;
    if (remove_file && s->path[0] != '\0') {
        (void)unlink(s->path);
        (void)snprintf(j, sizeof(j), "%s-journal", s->path);
        (void)unlink(j);
        s->path[0] = '\0';
    }
}

static void lc_cfg(nss_root_lc_config_t *c, lcp_t *pp, lcp_t *wp,
                   cmt_light_client_peer_t *wpeer, const lstore_t *s,
                   bool has_root, int64_t root_h, uint64_t back_cap)
{
    cmt_light_client_peer_t p;

    memset(c, 0, sizeof(*c));
    c->chain_id = (const uint8_t *)CHAIN;
    c->chain_id_len = strlen(CHAIN);
    c->trusting_period_ns = (int64_t)48 * 3600 * SECOND;
    c->has_root = has_root;
    if (has_root) {
        c->trust_height = root_h;
        memcpy(c->trust_hash, g_real.hash[root_h], CMT_TMHASH_SIZE);
    }
    memset(&p, 0, sizeof(p));
    p.provider.ctx = pp;
    p.provider.chain_id = lcp_chain_id;
    p.provider.light_block = lcp_light_block;
    p.provider.report_evidence = lcp_report;
    p.id = (const uint8_t *)"primary";
    p.id_len = 7;
    c->primary = p;
    p.provider.ctx = wp;
    p.id = (const uint8_t *)"witness";
    p.id_len = 7;
    *wpeer = p;
    c->witnesses = wpeer;
    c->n_witnesses = 1;
    c->store = &s->st;
    cmt_light_client_options_default(&c->opts);
    c->opts.max_trace_len = 1000u;
    c->opts.max_verify_steps = 1000u;
    c->opts.max_skipping_cache = 1000u;
    c->opts.max_backwards_steps = back_cap;
    c->now = lc_now;
}

static int t_lc_forward_expired_backwards_cap_stored(void)
{
    lcp_t pp = { &g_real, NH }, wp = { &g_real, NH };
    cmt_light_client_peer_t wpeer;
    nss_root_lc_config_t cfg;
    nss_root_lc_t *x = NULL;
    nodus_ss_root_source_t src;
    cmt_light_client_error_t err;
    cmt_light_block_buf_t *out = cmt_light_block_buf_new();
    cmt_light_block_buf_t *wb = cmt_light_block_buf_new();
    cmt_light_provider_error_t perr;
    lstore_t st;
    bool back;
    int rc_code = 0, h, ret = 1;

    memset(&st, 0, sizeof(st));
    if (out == NULL || wb == NULL) goto out;
    g_now_ns = 100000 * SECOND;            /* inside the 48 h period */

    /* ── a root BELOW S: forwards, no `backwards` ─────────────────────── */
    if (lstore_open(&st) != 0) goto out;
    lc_cfg(&cfg, &pp, &wp, &wpeer, &st, true, 5, 1000u);
    T(nss_root_lc_new(&cfg, &x, &err) == CMT_OK, "manual root at 5");
    nss_root_lc_source(x, &src);
    T(src.kind == NODUS_SS_ROOT_MANUAL, "the kind is MANUAL");
    for (h = 26; h <= 28; h++) {
        back = true;
        T(src.light_block(x, h, out, &back, &rc_code) == CMT_OK &&
          hash_is(out, &g_real, h) && !back,
          "S..S+2 verified forwards from the root below S");
    }
    T(src.witness_count(x) == 1u &&
      src.witness_light_block(x, 0, 27, wb, &perr) == CMT_OK &&
      hash_is(wb, &g_real, 27), "the witness rows answer for DV-11");
    nss_root_lc_free(x);
    x = NULL;

    /* ── the same store restarted with no root: the STORED kind ────────── */
    lc_cfg(&cfg, &pp, &wp, &wpeer, &st, false, 0, 1000u);
    T(nss_root_lc_new(&cfg, &x, &err) == CMT_OK, "restart over the store");
    nss_root_lc_source(x, &src);
    T(src.kind == NODUS_SS_ROOT_STORED, "the kind is STORED");
    T(src.light_block(x, 27, out, &back, &rc_code) == CMT_OK &&
      hash_is(out, &g_real, 27), "a stored block is answered");
    nss_root_lc_free(x);
    x = NULL;
    lstore_close(&st, true);

    /* ── an expired root at or below S is refused ─────────────────────── */
    if (lstore_open(&st) != 0) goto out;
    g_now_ns = 10000000 * SECOND;          /* far past the 48 h period */
    lc_cfg(&cfg, &pp, &wp, &wpeer, &st, true, 5, 1000u);
    {
        int rc = nss_root_lc_new(&cfg, &x, &err);

        if (rc == CMT_OK) {
            nss_root_lc_source(x, &src);
            T(src.light_block(x, 26, out, &back, &rc_code) == CMT_REJECT,
              "an expired root cannot verify forwards");
        } else {
            T(rc == CMT_REJECT, "an expired root is refused at construction");
        }
    }
    nss_root_lc_free(x);
    x = NULL;
    lstore_close(&st, true);

    /* ── a root ABOVE S: S reached BACKWARDS ──────────────────────────── */
    g_now_ns = 100000 * SECOND;
    if (lstore_open(&st) != 0) goto out;
    lc_cfg(&cfg, &pp, &wp, &wpeer, &st, true, 29, 1000u);
    T(nss_root_lc_new(&cfg, &x, &err) == CMT_OK, "manual root at 29");
    nss_root_lc_source(x, &src);
    back = false;
    T(src.light_block(x, 26, out, &back, &rc_code) == CMT_OK &&
      hash_is(out, &g_real, 26) && back,
      "S below the root is reached backwards: DV-11 will compare");
    back = true;
    T(src.light_block(x, 27, out, &back, &rc_code) == CMT_OK &&
      hash_is(out, &g_real, 27) && !back, "S+1 is between trusted blocks");
    nss_root_lc_free(x);
    x = NULL;
    lstore_close(&st, true);

    /* ── the backwards cap ────────────────────────────────────────────── */
    if (lstore_open(&st) != 0) goto out;
    lc_cfg(&cfg, &pp, &wp, &wpeer, &st, true, 29, 1u);
    T(nss_root_lc_new(&cfg, &x, &err) == CMT_OK, "manual root at 29 (cap 1)");
    nss_root_lc_source(x, &src);
    T(src.light_block(x, 26, out, &back, &rc_code) == CMT_REJECT &&
      rc_code == CMT_LIGHT_CLIENT_ERR_CAP_BACKWARDS_STEPS && !back,
      "a walk longer than max_backwards_steps is refused");
    ret = 0;
out:
    nss_root_lc_free(x);
    if (st.db != NULL) lstore_close(&st, true);
    cmt_light_block_buf_free(out);
    cmt_light_block_buf_free(wb);
    return ret;
}

int main(void)
{
    int rc = 1;

    r1_lib_keep();
    if (r1_fixture_up() != 0) goto out;
    if (t_r1_basic() != 0) goto out;
    if (t_r1_priority_witnesses() != 0) goto out;
    if (t_r1_stale_does_not_latch() != 0) goto out;
    if (t_r1_snapshot_above_advertised() != 0) goto out;
    if (t_r1_abandoned_walk() != 0) goto out;
    if (t_r1_attack_latches() != 0) goto out;
    if (t_r1_unresolved_latches() != 0) goto out;
    if (t_r1_silent_peer_is_no_witness() != 0) goto out;
    if (t_r1_screen_removes_bad_witness() != 0) goto out;
    if (t_lc_forward_expired_backwards_cap_stored() != 0) goto out;
    printf("test_ss_root: PASS (%d checks, epoch length %u)\n", g_checks,
           EPOCH);
    rc = 0;
out:
    r1_fixture_down();
    return rc;
}
