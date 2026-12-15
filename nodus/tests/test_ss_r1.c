/**
 * State sync SS-R (docs/plans/approved/2026-12-10-statesync.md section 6
 * row T-R1, sections 4.3 and 4.4): the R1 walk, its retained pairs and the
 * detector, over mock peers holding synthetic chains whose commits carry
 * REAL ML-DSA-87 signatures (the light verifier is the production one).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *   walk
 *   · a walk from the genesis anchor across three validator-set changes
 *     (heights 10, 18, 26 at epoch length 4: the form k*E+2) reaches the
 *     target and retains exactly the anchor and both blocks of each change
 *     pair; S, S+1, S+2 are then verified from the retained pair below;
 *   · the anchor is refused with a wrong genesis AppHash, a wrong validator
 *     set, or a commit of a foreign set;
 *   · a set forged at a change height (the block's own set is not its
 *     header's) is refused and the peer rejected;
 *   · a forged header signed by old keys worth MORE THAN 1/3 BUT NOT MORE
 *     THAN 2/3 of the trusted set is refused (and the control: the same
 *     block IS accepted at the reference's default level 1/3, so the test
 *     can tell the two apart); the trusted height does not move;
 *   · a peer that omits a change pair is walked around: the walk re-asks
 *     from the last verified block with another peer and finishes; with
 *     that peer alone it ends FAILED and accepts nothing;
 *   · an answer out of order, a request bound, and the pure recency rule;
 *   · U-20: cmt_light_verify_no_expiry accepts a trusted header a century
 *     older than `now` where cmt_light_verify (the reference rule) refuses
 *     it, and the future-time check still applies in the no-expiry call;
 *   · the clock is read per verification step: a header stamped after the
 *     run started is accepted, now + drift == the header's time is refused,
 *     one nanosecond below is accepted, a far-future header is refused;
 *   detector
 *   · a witness whose latest height is BELOW S+2 is compared at its latest
 *     height: a lagging honest witness detects a forged chain taller than
 *     the real tip (ATTACK at its own tip); on the real chain it raises no
 *     alarm, and its match below S+2 does not count toward min_match; a
 *     NOT_FOUND below its latest height is UNRESOLVED;
 *   · two honest peers agree: OK, matched = 2;
 *   · old-key forgery (the attacker holds every key of the genesis set):
 *     the primary serves a forged chain that verifies from the pinned
 *     genesis; ONE honest PRUNED witness holding only the retained pairs,
 *     the anchor and its recent window is enough: ATTACK, with the
 *     conflicting hashes; five matching accomplices change nothing (no
 *     peer-count rule is reachable);
 *   · a conflicting witness that serves one block and then nothing: the
 *     conflict cannot be examined: UNRESOLVED, never ATTACK, never OK;
 *   · a forging primary offering an OLD target: honest pruned witnesses
 *     answer NOT_FOUND below their own latest height (unresolved, not
 *     benign) and an accomplice matches: UNRESOLVED, not OK;
 *   · a witness that only lags (NOT_FOUND ABOVE its own latest height) is
 *     benign, and matches nothing by itself: with no other witness the
 *     result is FAILED (no matching witness), not OK;
 *   · no witness at all: FAILED;
 *   · plan 4.4 item 1: a peer that never answers the compare request is not
 *     a witness: one silent peer + one matching witness = OK, nobody
 *     rejected; every peer silent = FAILED (not UNRESOLVED); a CONFLICTING
 *     witness that answers once and then goes silent stays UNRESOLVED
 *     (item 4), also beside a matching accomplice.
 *   · a witness removed as bad by one detection is not asked again by a
 *     later detection of the same join (reference removeWitnesses);
 *
 * ── WHAT IT REQUIRES ───────────────────────────────────────────────────
 * A default build. No flags, no environment, no network, no clock, no
 * thread: every time is a fixed value after BTIME; `cfg.now` is injected.
 * Keys come from qgp_dsa87_keypair_derand with fixed seeds. About 7 s
 * (signing dominates: 5 chains x 30 heights x 4 signatures).
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * Nothing (memory only).
 *
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  1. ML-DSA-87 signing is hedged: no signature is frozen; every check is
 *     on verdicts, not bytes.
 *  2. The mock peer implements the AD-5 holding rule by a list of heights;
 *     the production serving side is tested in test_ss_serve.c.
 *  3. Epoch length 4 stands for 720: the logic is the same function of E,
 *     the magnitude is not exercised.
 *
 * @file test_ss_r1.c
 */

#include "witness/nodus_witness_ss_r1.h"
#include "witness/nodus_witness_ss_r1mem.h"

#include "dnac/cmt_block.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_light_verifier.h"
#include "dnac/cmt_merkle.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/cmt_vote.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_time.h"
#include "dnac/cmt_tmhash.h"

#include "crypto/sign/qgp_dilithium.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define T(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        goto out; \
    } \
    g_checks++; \
} while (0)

#define NKEYS   20
#define NH      30                 /* chain heights 1..NH                   */
#define EPOCH   4u                 /* E; change heights are k*E+2          */
#define BTIME   ((int64_t)1136214245)
#define VOTE_S  ((int64_t)1700000000)
#define SECOND  ((int64_t)1000000000)

static const char CHAIN[] = "ss-r1-chain";

static uint8_t g_pk[NKEYS][QGP_DSA87_PUBLICKEYBYTES];
static uint8_t g_sk[NKEYS][QGP_DSA87_SECRETKEYBYTES];
static uint8_t g_addr[NKEYS][CMT_ADDRESS_SIZE];
static cmt_valset_scratch_t *g_scratch;

/* key groups: A 0-3 (genesis), B 4-7, C 8-11, D 12-15, Z 16-19, and the
 * mixed set G = {A0, A1, Z0, Z1} (an attacker holding 2 of the 4 A keys) */
enum { SET_A = 0, SET_B, SET_C, SET_D, SET_Z, SET_G, NSETS };
static const int K_SET[NSETS][4] = {
    { 0, 1, 2, 3 }, { 4, 5, 6, 7 }, { 8, 9, 10, 11 }, { 12, 13, 14, 15 },
    { 16, 17, 18, 19 }, { 0, 1, 16, 17 }
};

typedef struct {
    cmt_validator_t     storage[4];
    cmt_validator_set_t vs;
    uint8_t             hash[CMT_TMHASH_SIZE];
} tset_t;
static tset_t g_set[NSETS];

typedef struct {
    cmt_header_t        h;
    cmt_commit_sig_t    sigs[4];
    cmt_commit_t        c;
    cmt_signed_header_t sh;
} tsh_t;

/* one chain: the encoded light block of every height (NULL = none) */
typedef struct {
    uint8_t *enc[NH + 2];
    size_t   len[NH + 2];
    uint8_t  hash[NH + 2][CMT_TMHASH_SIZE];   /* header hash per height      */
} tchain_t;

/* ══ fixtures ═════════════════════════════════════════════════════════ */

static int build_keys(void)
{
    uint8_t seed[32];
    int     i;

    for (i = 0; i < NKEYS; i++) {
        memset(seed, (uint8_t)(0x41 + i), sizeof(seed));
        if (qgp_dsa87_keypair_derand(g_pk[i], g_sk[i], seed) != 0 ||
            cmt_pubkey_address(g_pk[i], g_addr[i]) != CMT_OK) {
            return 1;
        }
    }
    return 0;
}

static int key_of_address(const uint8_t *addr)
{
    int i;

    for (i = 0; i < NKEYS; i++) {
        if (memcmp(g_addr[i], addr, CMT_ADDRESS_SIZE) == 0) {
            return i;
        }
    }
    return -1;
}

static int vset_hash(cmt_validator_set_t *vs, uint8_t out[CMT_TMHASH_SIZE])
{
    uint8_t           *scratch;
    cmt_merkle_item_t  items[4];
    int                rc;

    scratch = (uint8_t *)malloc(4 * (size_t)CMT_VALIDATOR_BYTES_MAX);
    if (scratch == NULL) {
        return 1;
    }
    rc = cmt_validator_set_hash(vs, scratch,
                                4 * (size_t)CMT_VALIDATOR_BYTES_MAX, items, 4,
                                out);
    free(scratch);
    return rc == CMT_OK ? 0 : 1;
}

static int build_sets(void)
{
    int s, i;

    for (s = 0; s < NSETS; s++) {
        cmt_validator_t     list[4];
        cmt_pb_public_key_t pk;

        for (i = 0; i < 4; i++) {
            memset(&pk, 0, sizeof(pk));
            pk.present = true;
            memcpy(pk.key, g_pk[K_SET[s][i]], QGP_DSA87_PUBLICKEYBYTES);
            if (cmt_validator_new(&pk, 10, &list[i]) != CMT_OK) {
                return 1;
            }
        }
        if (cmt_validator_set_init(&g_set[s].vs, g_set[s].storage, 4) != CMT_OK ||
            cmt_validator_set_new(&g_set[s].vs, list, 4, g_scratch) != CMT_OK ||
            vset_hash(&g_set[s].vs, g_set[s].hash) != 0) {
            return 1;
        }
    }
    return 0;
}

static int sign_entry(cmt_commit_t *c, cmt_validator_set_t *vs, size_t idx)
{
    uint8_t           sb[CMT_VOTE_SIGN_BYTES_MAX];
    size_t            sb_len, siglen;
    cmt_commit_sig_t *cs = &c->signatures[idx];
    int               k;

    memset(cs, 0, sizeof(*cs));
    cs->block_id_flag = (int32_t)CMT_BLOCK_ID_FLAG_COMMIT;
    memcpy(cs->validator_address, vs->validators[idx].address, CMT_ADDRESS_SIZE);
    cs->validator_address_len = CMT_ADDRESS_SIZE;
    cs->timestamp.seconds     = VOTE_S;
    cs->timestamp.nanos       = 0;
    k = key_of_address(vs->validators[idx].address);
    if (k < 0 ||
        cmt_commit_vote_sign_bytes(c, (const uint8_t *)CHAIN, strlen(CHAIN),
                                   (int32_t)idx, sb, sizeof(sb),
                                   &sb_len) != CMT_OK ||
        qgp_dsa87_sign(cs->signature, &siglen, sb, sb_len, g_sk[k]) != 0) {
        return 1;
    }
    cs->signature_len = siglen;
    return 0;
}

/* One signed light block. `set` signs it and is the block's set; `next` is
 * what NextValidatorsHash names; `signers` = how many of the set's four
 * members sign (the first ones in the SET's index order is not used: the
 * `who` mask picks them); `tag` varies the AppHash and the time so two
 * chains differ; `override_set` != NULL puts THAT set into the encoding
 * while the header still names `set` (a forged set at a change height). */
static int build_block(uint8_t **enc, size_t *len, uint8_t hash[CMT_TMHASH_SIZE],
                       int64_t height, int set_id, int next_id, unsigned who,
                       const char *app_label, int64_t time_off,
                       const uint8_t *prev_hash, int override_set_id)
{
    tsh_t             *t = (tsh_t *)calloc(1, sizeof(*t));
    cmt_header_t      *h;
    cmt_light_block_t  lb;
    size_t             i;
    int                ret = 1;

    if (t == NULL) {
        return 1;
    }
    h = &t->h;
    cmt_pb_header_init(h);
    h->version.block = CMT_BLOCK_PROTOCOL;
    h->version.app   = 0;
    memcpy(h->chain_id, CHAIN, strlen(CHAIN));
    h->chain_id_len = strlen(CHAIN);
    h->height       = height;
    h->time         = cmt_time_add_ns((cmt_time_t){ BTIME, 0 },
                                      (height * 10 + time_off) * SECOND);
    if (prev_hash != NULL) {
        memcpy(h->last_block_id.hash, prev_hash, CMT_TMHASH_SIZE);
        h->last_block_id.hash_len = CMT_TMHASH_SIZE;
    }
    memcpy(h->validators_hash, g_set[set_id].hash, CMT_TMHASH_SIZE);
    memcpy(h->next_validators_hash, g_set[next_id].hash, CMT_TMHASH_SIZE);
    if (cmt_data_hash(NULL, h->data_hash) != CMT_OK ||
        cmt_tmhash_sum((const uint8_t *)app_label, strlen(app_label),
                       h->app_hash) != CMT_OK ||
        cmt_tmhash_sum((const uint8_t *)"cons", 4, h->consensus_hash) != CMT_OK ||
        cmt_tmhash_sum((const uint8_t *)"res", 3,
                       h->last_results_hash) != CMT_OK) {
        goto done;
    }
    h->validators_hash_len = h->next_validators_hash_len = CMT_TMHASH_SIZE;
    h->data_hash_len = h->app_hash_len = CMT_TMHASH_SIZE;
    h->consensus_hash_len = h->last_results_hash_len = CMT_TMHASH_SIZE;
    memcpy(h->proposer_address, g_set[set_id].vs.validators[0].address,
           CMT_ADDRESS_SIZE);
    h->proposer_address_len = CMT_ADDRESS_SIZE;

    cmt_pb_commit_init(&t->c);
    t->c.height         = height;
    t->c.round          = 0;
    t->c.signatures     = t->sigs;
    t->c.signatures_cap = 4;
    t->c.signatures_len = 4;
    for (i = 0; i < 4; i++) {
        cmt_new_commit_sig_absent(&t->sigs[i]);
    }
    if (cmt_header_hash(h, t->c.block_id.hash) != CMT_OK) {
        goto done;
    }
    memcpy(hash, t->c.block_id.hash, CMT_TMHASH_SIZE);
    t->c.block_id.hash_len                 = CMT_TMHASH_SIZE;
    t->c.block_id.part_set_header.total    = 1u;
    memset(t->c.block_id.part_set_header.hash, 0x5C, CMT_TMHASH_SIZE);
    t->c.block_id.part_set_header.hash_len = CMT_TMHASH_SIZE;
    for (i = 0; i < 4; i++) {
        if ((who & (1u << i)) != 0u &&
            sign_entry(&t->c, &g_set[set_id].vs, i) != 0) {
            goto done;
        }
    }
    t->sh.header = &t->h;
    t->sh.commit = &t->c;
    lb.signed_header = &t->sh;
    lb.validator_set = &g_set[override_set_id >= 0 ? override_set_id
                                                   : set_id].vs;
    ret = cmt_light_block_encode(&lb, enc, len) == CMT_OK ? 0 : 1;
done:
    free(t);
    return ret;
}

/* heights 1..NH: set_of[h] (index 1..NH), all four sign, app label per
 * chain, `time_off` varies the headers of a forged chain */
static int build_chain(tchain_t *c, const int *set_of, const char *app_tag,
                       int64_t time_off)
{
    int64_t h;
    char    lbl[40];

    memset(c, 0, sizeof(*c));
    for (h = 1; h <= NH; h++) {
        int next = (h < NH) ? set_of[h + 1] : set_of[h];

        /* the genesis app hash is the same label on every chain at height 1;
         * later heights carry the chain's tag */
        snprintf(lbl, sizeof(lbl), "%s", h == 1 ? "genesis" : app_tag);
        if (build_block(&c->enc[h], &c->len[h], c->hash[h], h, set_of[h],
                        next, 0xFu, lbl, time_off,
                        h > 1 ? c->hash[h - 1] : NULL, -1) != 0) {
            return 1;
        }
    }
    return 0;
}

static void chain_free(tchain_t *c)
{
    int i;

    for (i = 0; i < NH + 2; i++) {
        free(c->enc[i]);
        c->enc[i] = NULL;
    }
}

static tchain_t g_real, g_forged;

/* the real chain: A 1..9, B 10..17, C 18..25, D 26..30 (changes at 10, 18,
 * 26 = k*4+2) */
static int set_real(int h) { return h < 10 ? SET_A : h < 18 ? SET_B : h < 26 ? SET_C : SET_D; }
/* the forged chain (the attacker holds every A key): A 1..5, Z from 6 */
static int set_forged(int h) { return h < 6 ? SET_A : SET_Z; }

/* ══ mock peers ═══════════════════════════════════════════════════════ */

#define MAXP 8

typedef struct {
    const tchain_t *chain;
    bool     held[NH + 2];
    bool     has_range;
    int64_t  hi;                 /* advertised latest height                */
    int      silent_after;       /* answers before going silent (-1: never) */
    int      calls;
    bool     reversed;           /* answers a pair in descending order      */
    const uint8_t *override_enc[NH + 2];   /* serve these bytes instead     */
    size_t   override_len[NH + 2];
    int      rejected;           /* times the walk rejected this peer       */
    int      last_reason;
} mpeer_t;

typedef struct {
    mpeer_t p[MAXP];
    size_t  n;
} mhost_t;

static void peer_init(mpeer_t *p, const tchain_t *c)
{
    memset(p, 0, sizeof(*p));
    p->chain        = c;
    p->silent_after = -1;
    p->has_range    = true;
    p->hi           = NH;
}

static void hold_all(mpeer_t *p)
{
    int h;

    for (h = 1; h <= NH; h++) p->held[h] = true;
}

/* an honest PRUNED node: the anchor, every retained change pair (c-1, c)
 * and the window [lo, NH] */
static void hold_pruned(mpeer_t *p, int window_lo)
{
    static const int pairs[] = { 9, 10, 17, 18, 25, 26 };
    size_t i;
    int    h;

    p->held[1] = true;
    for (i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) p->held[pairs[i]] = true;
    for (h = window_lo; h <= NH; h++) p->held[h] = true;
}

/* an honest node whose latest height is `top`: every block 1..top */
static void hold_to(mpeer_t *p, int top)
{
    int h;

    for (h = 1; h <= top; h++) p->held[h] = true;
}

static int m_range(void *ctx, size_t peer, int64_t *lo, int64_t *hi)
{
    mhost_t *m = (mhost_t *)ctx;

    if (!m->p[peer].has_range) return CMT_REJECT;
    *lo = 1;
    *hi = m->p[peer].hi;
    return CMT_OK;
}

static int m_fetch(void *ctx, size_t peer, int64_t from, int64_t to,
                   size_t max_count, cmt_light_block_buf_t **out,
                   size_t out_cap, size_t *out_n, bool *more)
{
    mhost_t *m = (mhost_t *)ctx;
    mpeer_t *p = &m->p[peer];
    int64_t  h;
    size_t   n = 0;

    *out_n = 0;
    *more  = false;
    p->calls++;
    if (p->silent_after >= 0 && p->calls > p->silent_after) {
        return CMT_REJECT;
    }
    for (h = from; h <= to && n < max_count && n < out_cap; h++) {
        const uint8_t *e;
        size_t         l;

        if (h < 1 || h > NH || !p->held[h]) continue;
        e = p->override_enc[h] != NULL ? p->override_enc[h] : p->chain->enc[h];
        l = p->override_enc[h] != NULL ? p->override_len[h] : p->chain->len[h];
        if (cmt_light_block_decode(e, l, CMT_BLOCK_PROTOCOL, out[n]) != CMT_OK) {
            return CMT_REJECT;
        }
        n++;
    }
    if (p->reversed && n == 2) {
        cmt_light_block_buf_t *t = out[0];
        out[0] = out[1];
        out[1] = t;
    }
    *out_n = n;
    return CMT_OK;
}

static void m_reject(void *ctx, size_t peer, int reason, int64_t height)
{
    mhost_t *m = (mhost_t *)ctx;

    (void)height;
    m->p[peer].rejected++;
    m->p[peer].last_reason = reason;
}

/* ══ the object under test ════════════════════════════════════════════ */

typedef struct {
    mhost_t       m;
    nss_r1_mem_t *mem;
    nss_r1_t     *r;
} rig_t;

/* the injected wall clock (BUG-01 correction: read per verification step, the
 * reference reads time.Now() at every verification); `g_reads` counts reads */
static cmt_time_t g_clock;
static int        g_reads;

static cmt_time_t test_clock(void *ctx)
{
    (void)ctx;
    g_reads++;
    return g_clock;
}

static nss_r1_config_t base_cfg(void)
{
    nss_r1_config_t c;

    memset(&c, 0, sizeof(c));
    c.chain_id             = (const uint8_t *)CHAIN;
    c.chain_id_len         = strlen(CHAIN);
    c.block_protocol       = CMT_BLOCK_PROTOCOL;
    c.initial_height       = 1;
    c.epoch_length         = EPOCH;
    c.genesis_set          = &g_set[SET_A].vs;
    cmt_tmhash_sum((const uint8_t *)"genesis", 7, c.genesis_app_hash);
    c.genesis_app_hash_len = CMT_TMHASH_SIZE;
    g_clock                = cmt_time_add_ns((cmt_time_t){ BTIME, 0 },
                                             100000 * SECOND);
    g_reads                = 0;
    c.now                  = test_clock;
    c.now_ctx              = NULL;
    c.max_clock_drift      = 10 * SECOND;
    c.max_requests         = 500;
    c.max_reask            = 3;
    c.max_examine_attempts = 2;
    c.min_match            = 1;
    return c;
}

/* the host struct of nss_r1_t carries ONE ctx; the mock keeps the pair
 * store beside the peers in `rig_t`, so the rows are shims over it */
static int s_fetch(void *c, size_t p, int64_t f, int64_t t, size_t mx,
                   cmt_light_block_buf_t **o, size_t oc, size_t *on, bool *mo)
{
    return m_fetch(&((rig_t *)c)->m, p, f, t, mx, o, oc, on, mo);
}
static int s_range(void *c, size_t p, int64_t *lo, int64_t *hi)
{
    return m_range(&((rig_t *)c)->m, p, lo, hi);
}
static void s_reject(void *c, size_t p, int rs, int64_t h)
{
    m_reject(&((rig_t *)c)->m, p, rs, h);
}
static int s_put(void *c, const cmt_light_block_t *lb)
{
    return nss_r1_mem_put(((rig_t *)c)->mem, lb);
}
static int s_floor(void *c, int64_t h, cmt_light_block_buf_t *o, bool *f)
{
    return nss_r1_mem_floor(((rig_t *)c)->mem, h, o, f);
}

static int rig_start(rig_t *g, const nss_r1_config_t *cfg, bool with_range)
{
    nss_r1_host_t h;

    g->mem = nss_r1_mem_new(CMT_BLOCK_PROTOCOL);
    if (g->mem == NULL) return 1;
    memset(&h, 0, sizeof(h));
    h.ctx         = g;
    h.peer_count  = g->m.n;
    h.peer_range  = with_range ? s_range : NULL;
    h.fetch       = s_fetch;
    h.reject_peer = s_reject;
    h.pair_put    = s_put;
    h.pair_floor  = s_floor;
    g->r = nss_r1_new(cfg, &h);
    return g->r == NULL ? 1 : 0;
}

static void rig_stop(rig_t *g)
{
    nss_r1_free(g->r);
    nss_r1_mem_free(g->mem);
    g->r = NULL;
    g->mem = NULL;
}

static bool hash_is(const cmt_light_block_buf_t *b, const tchain_t *c, int h)
{
    uint8_t x[CMT_TMHASH_SIZE];

    return cmt_header_hash(b->lb.signed_header->header, x) == CMT_OK &&
           memcmp(x, c->hash[h], CMT_TMHASH_SIZE) == 0;
}

/* ══ walk tests ═══════════════════════════════════════════════════════ */

static int t_walk_three_changes(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    cmt_light_block_buf_t *out = cmt_light_block_buf_new();
    int ret = 1;

    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    if (out == NULL || rig_start(&g, &cfg, true) != 0) goto out;

    T(nss_r1_anchor(g.r, &res) == CMT_OK && res.code == NSS_R1_OK, "anchor");
    T(nss_r1_trusted_height(g.r) == 1, "trusted = initial height");
    T(nss_r1_walk_to(g.r, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
      "walk across three changes");
    T(nss_r1_trusted_height(g.r) == NH, "trusted = target");
    /* retained: the anchor and both blocks of each of the three pairs */
    T(nss_r1_mem_count(g.mem) == 7u, "7 retained blocks");
    T(nss_r1_mem_height_at(g.mem, 0) == 1 && nss_r1_mem_height_at(g.mem, 1) == 9 &&
      nss_r1_mem_height_at(g.mem, 2) == 10 && nss_r1_mem_height_at(g.mem, 3) == 17 &&
      nss_r1_mem_height_at(g.mem, 4) == 18 && nss_r1_mem_height_at(g.mem, 5) == 25 &&
      nss_r1_mem_height_at(g.mem, 6) == 26, "the retained heights");
    /* S, S+1, S+2 = 27, 28, 29 from the retained pair at 26 */
    T(nss_r1_verify_at(g.r, 27, out, &res) == CMT_OK && hash_is(out, &g_real, 27),
      "S verified from the pair");
    T(nss_r1_verify_at(g.r, 28, out, &res) == CMT_OK && hash_is(out, &g_real, 28),
      "S+1 verified");
    T(nss_r1_verify_at(g.r, 29, out, &res) == CMT_OK && hash_is(out, &g_real, 29),
      "S+2 verified");
    /* a height inside a past set is verified from ITS pair, not the newest */
    T(nss_r1_verify_at(g.r, 13, out, &res) == CMT_OK && hash_is(out, &g_real, 13),
      "a height inside set B");
    T(nss_r1_verify_at(g.r, 10, out, &res) == CMT_OK && hash_is(out, &g_real, 10),
      "a retained height is returned as is");
    T(nss_r1_verify_at(g.r, NH + 1, out, &res) == CMT_REJECT &&
      res.code == NSS_R1_BAD_CONFIG, "above the walked height is refused");
    ret = 0;
out:
    rig_stop(&g);
    cmt_light_block_buf_free(out);
    return ret;
}

static int t_anchor_refused(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    static tchain_t other;
    int set_all_b[NH + 2], h;
    int ret = 1;

    /* a chain whose height 1 is under set B: its ValidatorsHash is not the
     * genesis set's */
    for (h = 0; h < NH + 2; h++) set_all_b[h] = SET_B;
    if (build_chain(&other, set_all_b, "x", 0) != 0) goto out;

    /* wrong AppHash at the anchor */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    cfg.genesis_app_hash[0] ^= 0xFFu;
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_REJECT && res.code == NSS_R1_FAILED &&
      res.reason == NSS_R1_WHY_BAD_ANCHOR, "a wrong genesis app hash");
    T(g.m.p[0].rejected == 1 && g.m.p[0].last_reason == NSS_R1_REJ_BAD_ANCHOR,
      "the peer is rejected");
    rig_stop(&g);

    /* wrong validator set */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &other);
    hold_all(&g.m.p[0]);
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_REJECT &&
      res.reason == NSS_R1_WHY_BAD_ANCHOR, "a foreign validator set");
    rig_stop(&g);

    /* nobody holds the genesis block */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_REJECT &&
      res.reason == NSS_R1_WHY_NO_PEERS, "no holder");
    ret = 0;
out:
    rig_stop(&g);
    chain_free(&other);
    return ret;
}

static int t_forged_set_at_change(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    uint8_t  *forged = NULL;
    size_t    flen = 0;
    uint8_t   hh[CMT_TMHASH_SIZE];
    int ret = 1;

    /* block 10 whose encoded set is Z while its header names B */
    if (build_block(&forged, &flen, hh, 10, SET_B, SET_B, 0xFu, "app", 0,
                    g_real.hash[9], SET_Z) != 0) goto out;
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    g.m.p[0].override_enc[10] = forged;
    g.m.p[0].override_len[10] = flen;
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_OK, "anchor");
    T(nss_r1_walk_to(g.r, NH, &res) == CMT_REJECT && res.code == NSS_R1_FAILED,
      "the forged set is not accepted");
    T(g.m.p[0].rejected >= 1 && g.m.p[0].last_reason == NSS_R1_REJ_BAD_SHAPE,
      "the peer is rejected for a set that is not its header's");
    T(nss_r1_trusted_height(g.r) < 10, "the trusted height did not pass 10");
    ret = 0;
out:
    rig_stop(&g);
    free(forged);
    return ret;
}

/* old keys worth > 1/3 but <= 2/3 of the trusted set (A0, A1 of 4) forge a
 * header at height 20 under the mixed set G, fully signed by G */
static int t_one_third_forgery(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    uint8_t  *forged = NULL, *anchor = NULL;
    size_t    flen = 0, alen = 0;
    uint8_t   hh[CMT_TMHASH_SIZE], ha[CMT_TMHASH_SIZE];
    cmt_light_block_buf_t *fb = cmt_light_block_buf_new();
    cmt_light_block_buf_t *ab = cmt_light_block_buf_new();
    cmt_light_error_t err;
    cmt_fraction_t third = { 1u, 3u };
    int ret = 1;

    if (fb == NULL || ab == NULL) goto out;
    if (build_block(&forged, &flen, hh, 20, SET_G, SET_G, 0xFu, "forged", 0,
                    NULL, -1) != 0 ||
        build_block(&anchor, &alen, ha, 1, SET_A, SET_A, 0xFu, "genesis", 0,
                    NULL, -1) != 0) goto out;
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    g.m.p[0].held[1]  = true;
    g.m.p[0].held[20] = true;
    g.m.p[0].override_enc[1]  = anchor;
    g.m.p[0].override_len[1]  = alen;
    g.m.p[0].override_enc[20] = forged;
    g.m.p[0].override_len[20] = flen;
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_OK, "anchor");
    T(nss_r1_walk_to(g.r, 20, &res) == CMT_REJECT && res.code == NSS_R1_FAILED &&
      res.reason == NSS_R1_WHY_BAD_STEP, "the forged target is refused at 2/3");
    T(nss_r1_trusted_height(g.r) == 1, "the trusted height did not move");

    /* the control: the SAME block IS accepted at the reference's default
     * level 1/3, so this test distinguishes the two levels */
    T(cmt_light_block_decode(anchor, alen, CMT_BLOCK_PROTOCOL, ab) == CMT_OK &&
      cmt_light_block_decode(forged, flen, CMT_BLOCK_PROTOCOL, fb) == CMT_OK,
      "decode the control blocks");
    T(cmt_light_verify_no_expiry(ab->lb.signed_header, ab->lb.validator_set,
                                 fb->lb.signed_header, fb->lb.validator_set,
                                 g_clock, cfg.max_clock_drift, third,
                                 CMT_BLOCK_PROTOCOL, &err) == CMT_OK,
      "control: accepted at 1/3");
    ret = 0;
out:
    rig_stop(&g);
    free(forged);
    free(anchor);
    cmt_light_block_buf_free(fb);
    cmt_light_block_buf_free(ab);
    return ret;
}

static int t_omitted_pair(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int ret = 1;

    /* peer 0 omits the first change pair (9, 10); peer 1 is complete */
    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    g.m.p[0].held[9]  = false;
    g.m.p[0].held[10] = false;
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_OK, "anchor");
    T(nss_r1_walk_to(g.r, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
      "walked around the omission");
    T(res.reasks >= 1u, "a gap restart was needed");
    T(nss_r1_trusted_height(g.r) == NH, "target reached");
    T(nss_r1_mem_count(g.mem) == 7u, "every pair retained, none skipped");
    rig_stop(&g);

    /* the omitting peer alone: nothing accepted */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    g.m.p[0].held[9]  = false;
    g.m.p[0].held[10] = false;
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_OK, "anchor again");
    T(nss_r1_walk_to(g.r, NH, &res) == CMT_REJECT && res.code == NSS_R1_FAILED,
      "an omitting peer alone ends FAILED");
    T(nss_r1_trusted_height(g.r) < NH, "the target was NOT accepted");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

static int t_answer_rules(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int ret = 1;

    /* a pair answered in descending order rejects the peer */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    g.m.p[0].reversed = true;
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_OK, "anchor");
    T(nss_r1_walk_to(g.r, NH, &res) == CMT_REJECT && res.code == NSS_R1_FAILED,
      "an out-of-order answer is not used");
    T(g.m.p[0].rejected == 1 && g.m.p[0].last_reason == NSS_R1_REJ_BAD_ANSWER,
      "the peer is rejected as a bad answer");
    rig_stop(&g);

    /* the request bound */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    cfg = base_cfg();
    cfg.max_requests = 3;
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_OK, "anchor under the bound");
    T(nss_r1_walk_to(g.r, NH, &res) == CMT_REJECT &&
      res.reason == NSS_R1_WHY_BOUND, "the request bound ends the walk");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

static int t_recency(void)
{
    int ret = 1;

    T(nss_r1_snapshot_recent(100, 120, 50, 5), "S+2 above newest-window+margin");
    T(!nss_r1_snapshot_recent(10, 120, 50, 5), "an old snapshot is refused");
    T(nss_r1_snapshot_recent(65, 120, 50, 5) == (65 + 2 >= 120 - 50 + 5),
      "the boundary is the stated inequality");
    T(!nss_r1_snapshot_recent(0, 120, 50, 5), "S below 1");
    ret = 0;
out:
    return ret;
}

/* U-20 */
static int t_no_expiry(void)
{
    cmt_light_block_buf_t *a = cmt_light_block_buf_new();
    cmt_light_block_buf_t *b = cmt_light_block_buf_new();
    cmt_light_error_t err;
    cmt_fraction_t lvl = { 2u, 3u };
    cmt_time_t century = cmt_time_add_ns((cmt_time_t){ BTIME, 0 },
                                         (int64_t)3000000000LL * SECOND);
    int ret = 1;

    if (a == NULL || b == NULL ||
        cmt_light_block_decode(g_real.enc[1], g_real.len[1], CMT_BLOCK_PROTOCOL, a) != CMT_OK ||
        cmt_light_block_decode(g_real.enc[2], g_real.len[2], CMT_BLOCK_PROTOCOL, b) != CMT_OK)
        goto out;
    /* the reference rule: a trusted header older than the trusting period
     * is refused */
    T(cmt_light_verify(a->lb.signed_header, a->lb.validator_set,
                       b->lb.signed_header, b->lb.validator_set,
                       (int64_t)48 * 3600 * SECOND, century, 10 * SECOND, lvl,
                       CMT_BLOCK_PROTOCOL, &err) == CMT_REJECT &&
      err.code == CMT_LIGHT_ERR_OLD_HEADER_EXPIRED, "the reference refuses it");
    /* the R1 variant skips ONLY that check */
    T(cmt_light_verify_no_expiry(a->lb.signed_header, a->lb.validator_set,
                                 b->lb.signed_header, b->lb.validator_set,
                                 century, 10 * SECOND, lvl, CMT_BLOCK_PROTOCOL,
                                 &err) == CMT_OK, "no_expiry accepts it");
    /* the future-time check still applies: a header after `now` + drift */
    T(cmt_light_verify_no_expiry(a->lb.signed_header, a->lb.validator_set,
                                 b->lb.signed_header, b->lb.validator_set,
                                 cmt_time_add_ns((cmt_time_t){ BTIME, 0 }, 5 * SECOND),
                                 SECOND, lvl, CMT_BLOCK_PROTOCOL, &err) == CMT_REJECT,
      "a header from the future is still refused");
    ret = 0;
out:
    cmt_light_block_buf_free(a);
    cmt_light_block_buf_free(b);
    return ret;
}

/* The clock is read per verification step (the reference's time.Now() at every
 * verification, statesync/stateprovider.go:94,106,117,146): a header produced
 * AFTER the walk started is accepted, the drift boundary is exact, and a
 * genuinely future header is refused. Header h of the real chain is stamped
 * BTIME + 10*h seconds; the drift is 10 s; "from the future" is
 * header time >= now + drift (cmt_light_verifier.c). */
static int t_clock_per_verification(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int ret = 1;

    /* (1) the run starts at BTIME + 100 s; by the time the walk runs the
     * clock reads BTIME + 1000 s: blocks 17 .. 30 (stamped up to +300 s) were
     * produced after the start and are accepted */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    g_clock = cmt_time_add_ns((cmt_time_t){ BTIME, 0 }, 100 * SECOND);
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_OK, "anchor");
    g_clock = cmt_time_add_ns((cmt_time_t){ BTIME, 0 }, 1000 * SECOND);
    g_reads = 0;
    T(nss_r1_walk_to(g.r, NH, &res) == CMT_OK && nss_r1_trusted_height(g.r) == NH,
      "a header produced after the run started is accepted");
    T(g_reads >= 2, "the clock is read at each step, not once");
    rig_stop(&g);

    /* (2) the boundary: block 2 is stamped BTIME + 20 s. now + drift == its
     * time is refused, one nanosecond more is accepted */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_OK, "anchor");
    g_clock = cmt_time_add_ns((cmt_time_t){ BTIME, 0 }, 10 * SECOND);
    T(nss_r1_walk_to(g.r, 2, &res) == CMT_REJECT &&
      nss_r1_trusted_height(g.r) == 1,
      "now + drift == the header's time: from the future, refused");
    rig_stop(&g);

    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_OK, "anchor");
    g_clock = cmt_time_add_ns((cmt_time_t){ BTIME, 0 }, 10 * SECOND + 1);
    T(nss_r1_walk_to(g.r, 2, &res) == CMT_OK && nss_r1_trusted_height(g.r) == 2,
      "just below the bound: accepted");
    rig_stop(&g);

    /* (3) a genuinely future header: the clock is far behind it */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0) goto out;
    T(nss_r1_anchor(g.r, &res) == CMT_OK, "anchor");
    g_clock = (cmt_time_t){ BTIME, 0 };
    T(nss_r1_walk_to(g.r, NH, &res) == CMT_REJECT &&
      nss_r1_trusted_height(g.r) < NH, "a future header is refused");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

/* ══ detector tests ═══════════════════════════════════════════════════ */

/* the walk of the primary (peer 0) up to `newest` on chain `c` */
static int primary_walk(rig_t *g, int64_t newest)
{
    nss_r1_result_t res;

    if (nss_r1_anchor(g->r, &res) != CMT_OK) return 1;
    if (nss_r1_walk_to(g->r, newest, &res) != CMT_OK) return 1;
    return 0;
}

static int t_detect_ok(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int ret = 1;

    cfg.min_match = 2;
    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    peer_init(&g.m.p[2], &g_real);
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    hold_pruned(&g.m.p[2], 26);
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 29, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
      "two honest witnesses agree");
    T(res.matched == 2u && res.unresolved == 0u, "matched = 2");
    rig_stop(&g);

    /* no witness */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 29, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_FAILED && res.reason == NSS_R1_WHY_NO_WITNESS,
      "no witness: FAILED");
    rig_stop(&g);

    /* a lagging witness (benign NOT_FOUND above its own latest) matches
     * nothing by itself */
    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_to(&g.m.p[1], 8);            /* its own latest height is 8       */
    g.m.p[1].hi = 8;
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 29, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_FAILED && res.reason == NSS_R1_WHY_NO_WITNESS &&
      res.unresolved == 0u, "a lagging witness is benign and matches nothing");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

static int t_detect_attack(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int ret = 1, i;

    /* the primary serves the FORGED chain; ONE honest pruned witness */
    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_forged);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_pruned(&g.m.p[1], 26);
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_trusted_height(g.r) == NH, "the forged chain verifies from the "
      "pinned genesis (the attacker holds every genesis key)");
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_ATTACK, "one honest pruned witness detects it");
    T(res.peer == 1u && res.height == 27 &&
      memcmp(res.conflict_hash, g_real.hash[27], CMT_TMHASH_SIZE) == 0 &&
      memcmp(res.primary_hash, g_forged.hash[27], CMT_TMHASH_SIZE) == 0,
      "the record names the witness, the height and both hashes");
    rig_stop(&g);

    /* five matching accomplices before the honest witness change nothing:
     * there is no peer-count rule */
    memset(&g, 0, sizeof(g));
    g.m.n = 7;
    peer_init(&g.m.p[0], &g_forged);
    for (i = 1; i <= 5; i++) {
        peer_init(&g.m.p[i], &g_forged);
        hold_all(&g.m.p[i]);
    }
    peer_init(&g.m.p[6], &g_real);
    hold_all(&g.m.p[0]);
    hold_pruned(&g.m.p[6], 26);
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_ATTACK && res.peer == 6u,
      "five accomplices do not outvote one honest witness");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

static int t_detect_silent_conflict(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int ret = 1;

    /* the witness holds ONLY the conflicting block at 27 and answers
     * nothing else: its conflict cannot be examined from the genesis */
    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_forged);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    g.m.p[1].held[27] = true;
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_UNRESOLVED,
      "an unexaminable conflict is UNRESOLVED: not an attack, not adopted");
    T(res.code != NSS_R1_ATTACK && res.code != NSS_R1_OK, "never ATTACK or OK");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

/* Plan 4.4 item 1: a witness is a peer that ANSWERS the compare request. A
 * peer that never answers is not a witness for this detection: neither a
 * match nor a conflict, not rejected. Item 4 stays for a CONFLICTING witness
 * that cannot be examined. Counted, not timed (the mock answers at once). */
static int t_detect_silent_witness(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int ret = 1;

    /* one matching witness + one that never answers: OK (before 4.4 item 1
     * was applied the silent peer counted as unresolved and stopped the
     * join) */
    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    peer_init(&g.m.p[2], &g_real);
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    hold_all(&g.m.p[2]);
    g.m.p[2].silent_after = 0;
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 29, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
      "one silent peer and one matching witness: OK");
    T(res.matched == 1u && res.unresolved == 0u, "matched 1, unresolved 0");
    T(g.m.p[2].rejected == 0, "the silent peer is not rejected");
    T(g.m.p[2].calls >= 1, "the silent peer really was asked (the test "
      "would otherwise prove nothing)");
    rig_stop(&g);

    /* no peer answers at all: FAILED, the same as no witness (today's
     * adoption), not UNRESOLVED */
    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    peer_init(&g.m.p[2], &g_real);
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    hold_all(&g.m.p[2]);
    g.m.p[1].silent_after = 0;
    g.m.p[2].silent_after = 0;
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 29, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_FAILED && res.reason == NSS_R1_WHY_NO_WITNESS &&
      res.unresolved == 0u, "no witness answers: FAILED, not UNRESOLVED");
    T(g.m.p[1].rejected == 0 && g.m.p[2].rejected == 0, "nobody rejected");
    rig_stop(&g);

    /* a CONFLICTING witness that answers once (the compare), then goes
     * silent (its examination cannot be fetched, and the next attempt's
     * compare is silent too): still UNRESOLVED (item 4), because it served
     * a conflicting header; an honest matching witness beside it does not
     * turn that into OK */
    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_forged);
    peer_init(&g.m.p[1], &g_real);
    peer_init(&g.m.p[2], &g_forged);       /* an accomplice that matches   */
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    hold_all(&g.m.p[2]);
    g.m.p[1].silent_after = 1;             /* the compare, then nothing    */
    cfg = base_cfg();
    cfg.max_examine_attempts = 2;
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_UNRESOLVED,
      "a conflicting witness that then goes silent: UNRESOLVED");
    T(res.code != NSS_R1_ATTACK && res.code != NSS_R1_OK, "never ATTACK, "
      "never OK");
    T(g.m.p[1].calls >= 3, "the conflicting witness was asked again in the "
      "second attempt (the test would otherwise prove nothing)");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

static int t_detect_old_target(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int ret = 1;

    /* the forging primary offers the OLD target 14; the honest pruned
     * witnesses (window 26..30, latest 30) answer NOT_FOUND at 12 and 14,
     * below their own latest height: unresolved. An accomplice matches. */
    memset(&g, 0, sizeof(g));
    g.m.n = 4;
    peer_init(&g.m.p[0], &g_forged);
    peer_init(&g.m.p[1], &g_forged);       /* the accomplice               */
    peer_init(&g.m.p[2], &g_real);
    peer_init(&g.m.p[3], &g_real);
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    hold_pruned(&g.m.p[2], 26);
    hold_pruned(&g.m.p[3], 26);
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, 14) != 0) goto out;
    T(nss_r1_detect(g.r, 12, 14, &res) == CMT_REJECT &&
      res.code == NSS_R1_UNRESOLVED && res.unresolved >= 1u,
      "an old target the honest witnesses cannot answer is not adopted");
    T(res.matched == 1u, "the accomplice matched, which decides nothing");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

/* Plan 4.4 item 2 / DV-14: a witness whose latest height is BELOW S+2 is
 * compared at its own latest height. The forged chain is taller than the real
 * tip (30 vs the witness's 20) and departs from the real one at height 6. */
static int t_detect_lagging_witness(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int ret = 1;

    /* (1) forged primary + a matching accomplice + ONE honest witness that
     * lags (latest 20 < S+2 = 27): detected at 20, by the lagging witness */
    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_forged);
    peer_init(&g.m.p[1], &g_forged);       /* the accomplice               */
    peer_init(&g.m.p[2], &g_real);
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    hold_to(&g.m.p[2], 20);
    g.m.p[2].hi = 20;
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_ATTACK, "a lagging honest witness detects the "
      "forged taller chain");
    T(res.peer == 2u && res.height == 20 &&
      memcmp(res.conflict_hash, g_real.hash[20], CMT_TMHASH_SIZE) == 0 &&
      memcmp(res.primary_hash, g_forged.hash[20], CMT_TMHASH_SIZE) == 0,
      "the record names the lagging witness, its latest height, both hashes");
    rig_stop(&g);

    /* (2) the real chain, one lagging honest witness and one full witness: no
     * false alarm; the lagging witness's match below S+2 is NOT counted
     * (matched = 1, not 2) */
    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    peer_init(&g.m.p[2], &g_real);
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    hold_to(&g.m.p[2], 20);
    g.m.p[2].hi = 20;
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
      "no false alarm on the real chain");
    T(res.matched == 1u && res.unresolved == 0u,
      "the lagging witness's match below S+2 does not count toward min_match");
    rig_stop(&g);

    /* (3) the real chain with ONLY the lagging witness: nothing corroborates
     * S+2, so min_match is not met (no OK from a lower-height match) */
    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_to(&g.m.p[1], 20);
    g.m.p[1].hi = 20;
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_FAILED && res.reason == NSS_R1_WHY_NO_WITNESS &&
      res.matched == 0u && res.unresolved == 0u,
      "a match below S+2 alone never satisfies min_match");
    rig_stop(&g);

    /* (4) a NOT_FOUND BELOW the witness's own latest height (it advertises 20
     * and lacks block 20) is unresolved, never benign: the accomplice's match
     * does not carry the forged chain to OK */
    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_forged);
    peer_init(&g.m.p[1], &g_forged);
    peer_init(&g.m.p[2], &g_real);
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    hold_to(&g.m.p[2], 19);
    g.m.p[2].hi = 20;
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_UNRESOLVED && res.unresolved >= 1u,
      "a NOT_FOUND below the witness's latest height is unresolved");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

/* BUG-01 correction 1: an honest PRUNED witness that lacks a change pair (a
 * node before the one-time fill) cannot be examined: its failed step is
 * UNRESOLVED, the witness is NOT rejected, and the matching accomplice must
 * not carry the forged chain to OK */
static int t_detect_pruned_before_fill(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int h, ret = 1;

    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_forged);
    peer_init(&g.m.p[1], &g_forged);       /* the accomplice               */
    peer_init(&g.m.p[2], &g_real);         /* honest, pruned, no pairs     */
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    g.m.p[2].held[1] = true;
    for (h = 26; h <= NH; h++) g.m.p[2].held[h] = true;
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_REJECT &&
      res.code == NSS_R1_UNRESOLVED, "not adopted: UNRESOLVED");
    T(res.code != NSS_R1_OK, "the accomplice alone never reaches OK");
    T(g.m.p[2].rejected == 0, "the honest pruned witness is not rejected");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

/* BUG-01 correction 2: one request budget for the whole detect, sub-walks
 * included; counted, not timed */
static int t_detect_budget(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    int i, total = 0, rc, ret = 1;
    uint64_t walk_req;

    /* dry run: the requests the primary's walk costs */
    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_forged);
    hold_all(&g.m.p[0]);
    if (rig_start(&g, &cfg, true) != 0) goto out;
    if (nss_r1_anchor(g.r, &res) != CMT_OK) goto out;
    if (nss_r1_walk_to(g.r, NH, &res) != CMT_OK) goto out;
    walk_req = res.requests;
    rig_stop(&g);

    /* four free-identity witnesses that hold the whole real chain EXCEPT the
     * last change pair (25, 26): each one serves the anchor and every
     * earlier pair, so its examine walk spends one request per epoch (about
     * seven) before the step to the target fails for want of the pair, and
     * the conflict at 27 stays unexaminable. WHY THIS FAILS ON THE OLD
     * BEHAVIOUR: there every examine sub-walk was given a fresh
     * `max_requests` (walk_req + 8, about twenty) and its spending was not
     * charged to the parent, so each of the four witnesses spent its seven
     * or more requests in full: the four together far above the budget
     * asserted below. (The earlier form of this test, witnesses holding
     * only block 27, ended each sub-walk after about one request on either
     * behaviour and could not tell them apart.) */
    memset(&g, 0, sizeof(g));
    g.m.n = 5;
    peer_init(&g.m.p[0], &g_forged);
    hold_all(&g.m.p[0]);
    for (i = 1; i <= 4; i++) {
        peer_init(&g.m.p[i], &g_real);
        hold_all(&g.m.p[i]);
        g.m.p[i].held[25] = false;
        g.m.p[i].held[26] = false;
    }
    cfg = base_cfg();
    cfg.max_requests = walk_req + 8u;
    cfg.max_examine_attempts = 3;
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    rc = nss_r1_detect(g.r, 27, NH, &res);
    for (i = 1; i <= 4; i++) total += g.m.p[i].calls;
    /* the budget lines come BEFORE the outcome line on purpose: on the old
     * behaviour the sub-walk's step failure also removed the witness (the
     * outcome was FAILED, not UNRESOLVED), and the failing line must be the
     * one this test is about */
    T(g.m.p[1].calls >= 4, "the first witness's examine walk really ran "
      "several requests (the test would otherwise prove nothing)");
    T(total <= 8, "the witnesses' requests, examine walks included, stay "
      "inside the ONE remaining budget");
    T(rc == CMT_REJECT && res.code == NSS_R1_UNRESOLVED, "unresolved");
    ret = 0;
out:
    rig_stop(&g);
    return ret;
}

/* BUG-01 correction 3: the detector compares the block the walk verified;
 * a primary that serves another valid block at the same height later is an
 * equivocating primary */
static int t_detect_bound_to_verified(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    cmt_light_block_buf_t *out = cmt_light_block_buf_new();
    uint8_t *other = NULL;
    size_t olen = 0;
    uint8_t oh[CMT_TMHASH_SIZE];
    int ret = 1;

    if (out == NULL) goto out;
    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_verify_at(g.r, 27, out, &res) == CMT_OK && hash_is(out, &g_real, 27),
      "S+2 verified: the walk's block A");
    /* from now on the primary serves a different, validly signed block B at
     * height 27 */
    if (build_block(&other, &olen, oh, 27, SET_D, SET_D, 0xFu, "other", 0,
                    g_real.hash[26], -1) != 0) goto out;
    g.m.p[0].override_enc[27] = other;
    g.m.p[0].override_len[27] = olen;
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
      "the witness is compared with block A, the one the walk verified");
    T(nss_r1_verify_at(g.r, 27, out, &res) == CMT_REJECT &&
      res.code == NSS_R1_ATTACK && res.height == 27 &&
      memcmp(res.primary_hash, g_real.hash[27], CMT_TMHASH_SIZE) == 0 &&
      memcmp(res.conflict_hash, oh, CMT_TMHASH_SIZE) == 0,
      "a re-fetch that differs is an equivocating primary");
    ret = 0;
out:
    rig_stop(&g);
    free(other);
    cmt_light_block_buf_free(out);
    return ret;
}

/* A DISAGREEING block of the real chain at height h, built as the stagef
 * fault NODUS_FAULT_SS_DISAGREE builds it (nodus_witness_read_svc.c
 * fault_disagree): AppHash first byte flipped and the commit's block id set
 * to the new header hash. It passes LightBlock.ValidateBasic (the header hash
 * matches the commit's block id) but its commit signatures sign the honest
 * block id, so it fails the signature checks of a step. */
static int disagree_block(int64_t h, uint8_t **enc, size_t *len)
{
    cmt_light_block_buf_t *b = cmt_light_block_buf_new();
    uint8_t id[CMT_TMHASH_SIZE];
    int ret = 1;

    *enc = NULL;
    *len = 0;
    if (b == NULL) return 1;
    if (cmt_light_block_decode(g_real.enc[h], g_real.len[h],
                               CMT_BLOCK_PROTOCOL, b) != CMT_OK ||
        b->header.app_hash_len == 0) goto out;
    b->header.app_hash[0] ^= 0x01u;
    if (cmt_header_hash(&b->header, id) != CMT_OK) goto out;
    memcpy(b->commit.block_id.hash, id, CMT_TMHASH_SIZE);
    if (cmt_light_block_encode(&b->lb, enc, len) != CMT_OK) goto out;
    ret = 0;
out:
    cmt_light_block_buf_free(b);
    return ret;
}

/* plan 4.4 (nodus_witness_ss_r1.c examine): a witness that SERVES a block
 * failing a signature check is a bad witness and is removed (EX_BAD); only a
 * witness that could not be examined (it lacks a block or a change pair,
 * t_detect_budget, t_detect_pruned_before_fill) is unresolved. The witness
 * below serves the real chain unchanged below `from` and a disagreeing block
 * at every height >= `from` (the stagef RUN B2 provider). from = 27: its
 * examine walk fails on the ADJACENT final step 26 -> 27 (the new set's > 2/3
 * check, the reference's ErrInvalidHeader). from = 25: it fails on the
 * NON-ADJACENT step to 25 of the change pair (25, 26) (the trusted set's
 * signatures do not verify: the reference's unwrapped Trusting error, neither
 * ErrNewValSetCantBeTrusted nor a missing block). WHY THIS FAILS ON THE OLD
 * BEHAVIOUR: the sub-walk's step failure only marked the witness unusable
 * (peer_rejected stayed false), so examine answered EX_UNRES and the outcome
 * was UNRESOLVED, the witness never removed. */
static int t_detect_bad_witness(void)
{
    static rig_t g;
    static const int64_t froms[] = { 27, 25 };
    nss_r1_config_t cfg;
    nss_r1_result_t res;
    uint8_t *bad[NH + 2];
    size_t   badlen[NH + 2];
    size_t   f;
    int64_t  h;
    int      ret = 1;

    memset(bad, 0, sizeof(bad));
    for (f = 0; f < sizeof(froms) / sizeof(froms[0]); f++) {
        for (h = froms[f]; h <= NH; h++) {
            free(bad[h]);
            if (disagree_block(h, &bad[h], &badlen[h]) != 0) goto out;
        }
        memset(&g, 0, sizeof(g));
        g.m.n = 3;
        peer_init(&g.m.p[0], &g_real);         /* the primary              */
        peer_init(&g.m.p[1], &g_real);         /* the disagreeing witness  */
        peer_init(&g.m.p[2], &g_real);         /* an honest witness        */
        hold_all(&g.m.p[0]);
        hold_all(&g.m.p[1]);
        hold_all(&g.m.p[2]);
        for (h = froms[f]; h <= NH; h++) {
            g.m.p[1].override_enc[h] = bad[h];
            g.m.p[1].override_len[h] = badlen[h];
        }
        cfg = base_cfg();
        if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
        T(nss_r1_detect(g.r, 27, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
          "a witness serving blocks that fail a signature check is removed, "
          "the honest witness matches: OK, not UNRESOLVED");
        T(res.unresolved == 0u && res.matched == 1u,
          "nothing unresolved, the honest witness matched");
        T(g.m.p[1].rejected >= 1 &&
          g.m.p[1].last_reason == NSS_R1_REJ_BAD_STEP,
          "the disagreeing witness was rejected as a bad witness");
        T(g.m.p[2].rejected == 0, "the honest witness was not rejected");
        rig_stop(&g);
    }
    ret = 0;
out:
    rig_stop(&g);
    for (h = 0; h < NH + 2; h++) free(bad[h]);
    return ret;
}

/* reference light/client.go:1019-1034 removeWitnesses: a witness found bad
 * leaves the client's witness list for good, so a later detection does not
 * ask it again. The joiner runs one detection per snapshot it tries (one
 * nss_r1 object per join, nodus_witness_ss_root.c prepare); here the
 * disagreeing witness of t_detect_bad_witness is removed by the first
 * detection and the second one (the next snapshot) must not ask or examine
 * it again. WHY THIS FAILS ON THE OLD BEHAVIOUR: nss_r1_detect rebuilt its
 * witness list from every peer on each call, so the removed witness was
 * asked, examined from the pinned genesis and rejected again on every
 * snapshot - in stagef RUN B2 each examination ran inside the snapshot's
 * 30 s provider row and pushed the joiner onto older snapshots. */
static int t_detect_removed_stays_removed(void)
{
    static rig_t g;
    nss_r1_config_t cfg;
    nss_r1_result_t res;
    uint8_t *bad[NH + 2];
    size_t   badlen[NH + 2];
    int64_t  h;
    int      calls_after_first, ret = 1;

    memset(bad, 0, sizeof(bad));
    for (h = 27; h <= NH; h++) {
        if (disagree_block(h, &bad[h], &badlen[h]) != 0) goto out;
    }
    memset(&g, 0, sizeof(g));
    g.m.n = 3;
    peer_init(&g.m.p[0], &g_real);             /* the primary              */
    peer_init(&g.m.p[1], &g_real);             /* the disagreeing witness  */
    peer_init(&g.m.p[2], &g_real);             /* an honest witness        */
    hold_all(&g.m.p[0]);
    hold_all(&g.m.p[1]);
    hold_all(&g.m.p[2]);
    for (h = 27; h <= NH; h++) {
        g.m.p[1].override_enc[h] = bad[h];
        g.m.p[1].override_len[h] = badlen[h];
    }
    cfg = base_cfg();
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_detect(g.r, 27, NH, &res) == CMT_OK && res.code == NSS_R1_OK,
      "first detection: the disagreeing witness is removed, OK");
    T(g.m.p[1].rejected == 1, "rejected once by the first detection");
    calls_after_first = g.m.p[1].calls;
    T(nss_r1_detect(g.r, 28, NH, &res) == CMT_OK && res.code == NSS_R1_OK &&
      res.matched == 1u && res.unresolved == 0u,
      "second detection (the next snapshot): OK, the honest witness matched");
    T(g.m.p[1].calls == calls_after_first,
      "the removed witness is not asked again by a later detection");
    T(g.m.p[1].rejected == 1, "and is not examined and rejected again");
    T(g.m.p[2].rejected == 0, "the honest witness was not rejected");
    ret = 0;
out:
    rig_stop(&g);
    for (h = 0; h < NH + 2; h++) free(bad[h]);
    return ret;
}

/* K25-3 under R1, the retained-block path: nss_r1_verify_at answers a
 * height the walk RETAINED (a change pair, here 25/26) from the store with
 * no fetch. The peer that supplied that retained block supplied a block of
 * S..S+2 and must not be counted as an independent ProposerPriority witness.
 * Peer 0 holds the whole chain and supplies the walk; peer 1 holds 27..NH
 * only, so it supplied nothing. A height in the store with NO recorded
 * supplier (put there by someone else) leaves no witness at all.
 * HOW IT CAN LIE: pick() takes the first usable peer, so peer 0 supplies the
 * whole walk; if that order changed, peer 1 could never supply 25/26 anyway
 * (it does not hold them), so the first count still separates the cases. */
static int t_retained_supplier_not_witness(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    nss_r1_result_t res;
    cmt_light_block_buf_t *out = cmt_light_block_buf_new();
    cmt_light_block_buf_t *b13 = cmt_light_block_buf_new();
    int ret = 1, h;

    memset(&g, 0, sizeof(g));
    g.m.n = 2;
    peer_init(&g.m.p[0], &g_real);
    peer_init(&g.m.p[1], &g_real);
    hold_all(&g.m.p[0]);
    for (h = 27; h <= NH; h++) g.m.p[1].held[h] = true;
    if (out == NULL || b13 == NULL || rig_start(&g, &cfg, true) != 0) goto out;

    T(nss_r1_anchor(g.r, &res) == CMT_OK && res.code == NSS_R1_OK, "anchor");
    T(nss_r1_walk_to(g.r, NH, &res) == CMT_OK && res.code == NSS_R1_OK, "walk");
    T(nss_r1_witness_count(g.r) == 2u, "before S..S+2 is read nobody is a supplier");
    /* S = 25: S and S+1 are the retained change pair, answered from the store */
    T(nss_r1_verify_at(g.r, 25, out, &res) == CMT_OK && hash_is(out, &g_real, 25),
      "S from the retained pair");
    T(nss_r1_verify_at(g.r, 26, out, &res) == CMT_OK && hash_is(out, &g_real, 26),
      "S+1 from the retained pair");
    T(nss_r1_witness_count(g.r) == 1u,
      "the supplier of the retained pair is no witness of S, S+1");
    T(nss_r1_witness_block(g.r, 0, 26, out) == CMT_REJECT,
      "the one witness left is peer 1 (it does not hold 26)");
    T(nss_r1_witness_block(g.r, 0, 27, out) == CMT_OK && hash_is(out, &g_real, 27),
      "the witness answers its own block");
    /* a store row this object did not retain: its supplier is unknown */
    T(cmt_light_block_decode(g_real.enc[13], g_real.len[13], CMT_BLOCK_PROTOCOL,
                             b13) == CMT_OK &&
      nss_r1_mem_put(g.mem, &b13->lb) == CMT_OK, "a row put by someone else");
    T(nss_r1_verify_at(g.r, 13, out, &res) == CMT_OK && hash_is(out, &g_real, 13),
      "answered from that row");
    T(nss_r1_witness_count(g.r) == 0u &&
      nss_r1_witness_block(g.r, 0, 27, out) == CMT_REJECT,
      "an unknown supplier leaves no independent witness");
    ret = 0;
out:
    rig_stop(&g);
    cmt_light_block_buf_free(out);
    cmt_light_block_buf_free(b13);
    return ret;
}

/* ══ main ═════════════════════════════════════════════════════════════ */

/* The fixture (keys, sets, the real and the forged chain), shared with
 * test_ss_root.c, which includes this file with SS_R1_LIB defined. */
static int r1_fixture_up(void)
{
    int real_sets[NH + 2], forged_sets[NH + 2], h;

    g_scratch = (cmt_valset_scratch_t *)malloc(sizeof(*g_scratch));
    if (g_scratch == NULL || build_keys() != 0 || build_sets() != 0) {
        fprintf(stderr, "fixture keys failed\n");
        return 1;
    }
    for (h = 0; h < NH + 2; h++) {
        real_sets[h]   = set_real(h);
        forged_sets[h] = set_forged(h);
    }
    if (build_chain(&g_real, real_sets, "real", 0) != 0 ||
        build_chain(&g_forged, forged_sets, "forged", 3) != 0) {
        fprintf(stderr, "fixture chains failed\n");
        return 1;
    }
    return 0;
}

static void r1_fixture_down(void)
{
    chain_free(&g_real);
    chain_free(&g_forged);
    free(g_scratch);
    g_scratch = NULL;
}

#ifndef SS_R1_LIB
int main(void)
{
    int rc = 1;

    if (r1_fixture_up() != 0) goto out;
    if (t_walk_three_changes() != 0) goto out;
    if (t_anchor_refused() != 0) goto out;
    if (t_forged_set_at_change() != 0) goto out;
    if (t_one_third_forgery() != 0) goto out;
    if (t_omitted_pair() != 0) goto out;
    if (t_answer_rules() != 0) goto out;
    if (t_recency() != 0) goto out;
    if (t_no_expiry() != 0) goto out;
    if (t_clock_per_verification() != 0) goto out;
    if (t_detect_ok() != 0) goto out;
    if (t_detect_attack() != 0) goto out;
    if (t_detect_silent_conflict() != 0) goto out;
    if (t_detect_silent_witness() != 0) goto out;
    if (t_detect_old_target() != 0) goto out;
    if (t_detect_lagging_witness() != 0) goto out;
    if (t_detect_pruned_before_fill() != 0) goto out;
    if (t_detect_budget() != 0) goto out;
    if (t_detect_bound_to_verified() != 0) goto out;
    if (t_detect_bad_witness() != 0) goto out;
    if (t_detect_removed_stays_removed() != 0) goto out;
    if (t_retained_supplier_not_witness() != 0) goto out;
    printf("test_ss_r1: PASS (%d checks, epoch length %u)\n", g_checks, EPOCH);
    rc = 0;
out:
    r1_fixture_down();
    return rc;
}
#endif /* SS_R1_LIB */
