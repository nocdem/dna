/**
 * Nodus - state sync SS-3 core: the backfill verifier
 * (nodus/src/witness/nodus_witness_ss_backfill.{c,h}) over MOCK peers.
 * Plan docs/plans/approved/2026-12-10-statesync.md section 5.3 items 4-5,
 * section 6 row T-BF (the parts that need no store), threat model G1-G3,
 * open item U-8, DV-9.
 *
 * -- WHAT IT PROVES ---------------------------------------------------------
 *   - L = max(initial height, S - N) without underflow, including N > S, the
 *     boundary N = S - initial, an initial height above 1, initial height 0
 *     meaning 1, and the refused inputs;
 *   - a clean run over [L, S] = [1, 12] with a window of 5 asks 3 requests,
 *     never more than `window` heights, emits every height once, top down,
 *     with block_hash = hash(header h), and flags every set
 *     priorities_unbound;
 *   - the three hash breaks, each in its own run, at height 9 of a 12-height
 *     range: a header whose hash is not header(h+1).LastBlockID.Hash
 *     (BAD_HEADER), a commit whose hash is not header(h+1).LastCommitHash
 *     (BAD_COMMIT), a set whose hash is not header(h).ValidatorsHash
 *     (BAD_SET), plus a commit whose BlockID differs only in its part set
 *     header (BAD_COMMIT: the commit hash does not cover it): each rejects the
 *     NAMED peer at the NAMED height, the rows above it stay (verified from
 *     that peer), and an honest second peer completes the range;
 *   - every peer bad -> NO_PEERS and the height still missing;
 *   - the AD-5 response rules: a height outside the request, a duplicate, a
 *     reversed list and more blocks than the count each reject the peer
 *     (BAD_ANSWER), an EMPTY answer is valid and merely retires an
 *     unadvertised peer; a peer that ADVERTISED the range and delivers
 *     nothing is NOT_HELD;
 *   - an advertised range is respected (a peer is not asked for what it did
 *     not advertise, and is used where it did);
 *   - a set with FORGED proposer priorities passes (no hash covers them), is
 *     emitted exactly as received, flagged priorities_unbound, and its peer is
 *     not rejected (U-8);
 *   - clamp: a chain that starts at the initial height 3 and N > S stops at 3;
 *   - G3: a per-peer block bound retires a peer without rejecting it, the
 *     node-wide block bound and request bound end the run with BOUND, zero
 *     limits are refused;
 *   - AD-9: a rooted segment id equal to hash(header h) passes, a different one
 *     is SEGMENT_MISMATCH at that height and blames nobody;
 *   - a failing emit_row (the host's store) is CMT_FAULT.
 *
 * -- WHAT IT REQUIRES -------------------------------------------------------
 * A default build. No flags, environment, network, files, clock or randomness.
 * Every light block (over 1 MB each) is heap-allocated. Safe under ctest -j.
 *
 * -- WHAT IT LEAVES BEHIND --------------------------------------------------
 * Nothing.
 *
 * -- HOW IT CAN LIE ---------------------------------------------------------
 *  1. The fixture chain's "signatures" are filler bytes: the backfill verifies
 *     HASHES only (plan 5.3 item 4) and this test cannot show that a commit is
 *     signed. A forged commit that keeps its signature bytes' hash would pass
 *     here AND in production by design (the plan's trust is in the
 *     light-verified S+1 and the hash chain).
 *  2. The mock peers decode through the wire codec, which itself refuses
 *     some forgeries (e.g. an address that is not the hash of its key); those
 *     forgeries cannot reach the verifier and so are not exercised here.
 *  3. The window / bound rows count the MOCK's calls; a verifier that
 *     under-reported its own counters would be caught only where a row pins
 *     the counter.
 *  4. The forged heights are chosen mid-range; a defect that only bites at the
 *     bottom height is covered by the clamp rows, one that bites only on a
 *     window boundary by window 5 over 12 heights.
 *  5. The prune rule (DV-13), restore-then-restart evidence validation and the
 *     B-5 evidence cache of row T-BF need the CometBFT stores and are NOT here.
 *
 * @file test_ss_backfill.c
 */

#include "witness/nodus_witness_ss_backfill.h"

#include "dnac/cmt_block.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_merkle.h"
#include "dnac/cmt_params.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_tmhash.h"
#include "dnac/cmt_validator_set.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

/* ══ fixtures (the same chain builder as test_ss_provider.c) ══════════ */

#define NK            4
#define SET_SIZE      3
#define CHAIN_ID      "ss-test-chain"
#define T0            ((int64_t)1700000000)

static cmt_pb_public_key_t g_pk[NK];
static uint8_t             g_cons_hash[CMT_TMHASH_SIZE];

static void pat(uint8_t *dst, size_t n, uint8_t seed)
{
    size_t i;

    for (i = 0; i < n; i++) {
        dst[i] = (uint8_t)((seed + 7u * (unsigned)i) & 0xFFu);
    }
}

static int fixtures_init(void)
{
    cmt_consensus_params_t p;
    int                    k;

    for (k = 0; k < NK; k++) {
        memset(&g_pk[k], 0, sizeof(g_pk[k]));
        g_pk[k].present = true;
        pat(g_pk[k].key, sizeof(g_pk[k].key), (uint8_t)(0x20 + k));
    }
    cmt_default_consensus_params(&p);
    return cmt_consensus_params_hash(&p, g_cons_hash) == CMT_OK ? 0 : 1;
}

typedef struct {
    int64_t                 first, last;
    cmt_light_block_buf_t **blk;      /* index height - first */
} chain_t;

static cmt_light_block_buf_t *chain_at(const chain_t *c, int64_t h)
{
    if (c == NULL || h < c->first || h > c->last) {
        return NULL;
    }
    return c->blk[h - c->first];
}

static void chain_free(chain_t *c)
{
    int64_t i;

    if (c == NULL || c->blk == NULL) {
        return;
    }
    for (i = 0; i <= c->last - c->first; i++) {
        cmt_light_block_buf_free(c->blk[i]);
    }
    free(c->blk);
    memset(c, 0, sizeof(*c));
}

/* The set of `variant`: keys variant .. variant+2, powers 10, 11, 12. */
static void fill_set(cmt_light_block_buf_t *b, int variant)
{
    cmt_validator_set_t *vs = &b->validator_set;
    int64_t              total = 0;
    int                  i;

    for (i = 0; i < SET_SIZE; i++) {
        (void)cmt_validator_new(&g_pk[variant + i], 10 + i, &b->validators[i]);
        b->validators[i].proposer_priority = (int64_t)(i * 5) - 5;
        total += 10 + i;
    }
    vs->validators_len          = SET_SIZE;
    vs->has_proposer            = true;
    vs->proposer                = b->validators[0];
    vs->total_voting_power      = total;
    vs->all_keys_have_same_type = true;
}

static int set_hash_of(const cmt_validator_set_t *vs, uint8_t out[CMT_TMHASH_SIZE])
{
    uint8_t           *scratch = (uint8_t *)malloc(SET_SIZE * (size_t)CMT_VALIDATOR_BYTES_MAX);
    cmt_merkle_item_t  items[SET_SIZE];
    int                rc;

    if (scratch == NULL) {
        return 1;
    }
    rc = cmt_validator_set_hash(vs, scratch,
                                SET_SIZE * (size_t)CMT_VALIDATOR_BYTES_MAX,
                                items, SET_SIZE, out);
    free(scratch);
    return rc == CMT_OK ? 0 : 1;
}

static void set_block_id(cmt_block_id_t *bid, const uint8_t *hash, uint8_t seed)
{
    memset(bid, 0, sizeof(*bid));
    memcpy(bid->hash, hash, CMT_TMHASH_SIZE);
    bid->hash_len                   = CMT_TMHASH_SIZE;
    bid->part_set_header.total      = 1;
    pat(bid->part_set_header.hash, CMT_TMHASH_SIZE, seed);
    bid->part_set_header.hash_len   = CMT_TMHASH_SIZE;
}

/* Heights first..last, each a consistent light block; the set is variant 0
 * below `change_at` and variant 1 from it on. */
static int chain_build(chain_t *c, int64_t first, int64_t last, int64_t change_at)
{
    cmt_light_block_buf_t *tb = cmt_light_block_buf_new();
    cmt_block_id_t         prev_bid;
    uint8_t                prev_commit_hash[CMT_TMHASH_SIZE];
    uint8_t                zero[CMT_TMHASH_SIZE];
    int64_t                h;
    int                    i;

    memset(c, 0, sizeof(*c));
    c->first = first;
    c->last  = last;
    c->blk   = (cmt_light_block_buf_t **)calloc((size_t)(last - first + 1),
                                                sizeof(*c->blk));
    if (tb == NULL || c->blk == NULL) {
        cmt_light_block_buf_free(tb);
        return 1;
    }
    pat(zero, sizeof(zero), 0x01);
    set_block_id(&prev_bid, zero, 0x02);
    pat(prev_commit_hash, sizeof(prev_commit_hash), 0x03);

    for (h = first; h <= last; h++) {
        cmt_light_block_buf_t *b = cmt_light_block_buf_new();
        cmt_header_t          *hd;
        cmt_commit_t          *cm;
        uint8_t                hhash[CMT_TMHASH_SIZE];
        uint8_t                vh[CMT_TMHASH_SIZE], nh[CMT_TMHASH_SIZE];

        if (b == NULL) {
            cmt_light_block_buf_free(tb);
            return 1;
        }
        c->blk[h - first] = b;
        (void)cmt_light_block_buf_reset(b);
        fill_set(b, h >= change_at ? 1 : 0);
        (void)cmt_light_block_buf_reset(tb);
        fill_set(tb, (h + 1) >= change_at ? 1 : 0);
        if (set_hash_of(&b->validator_set, vh) != 0 ||
            set_hash_of(&tb->validator_set, nh) != 0) {
            cmt_light_block_buf_free(tb);
            return 1;
        }

        hd = &b->header;
        cmt_pb_header_init(hd);
        hd->version.block = CMT_BLOCK_PROTOCOL;
        hd->version.app   = 0;
        memcpy(hd->chain_id, CHAIN_ID, strlen(CHAIN_ID));
        hd->chain_id_len  = strlen(CHAIN_ID);
        hd->height        = h;
        hd->time.seconds  = T0 + h * 5;
        hd->time.nanos    = 0;
        hd->last_block_id = prev_bid;
        memcpy(hd->last_commit_hash, prev_commit_hash, CMT_TMHASH_SIZE);
        hd->last_commit_hash_len = CMT_TMHASH_SIZE;
        pat(hd->data_hash, CMT_TMHASH_SIZE, 0x10);
        hd->data_hash_len = CMT_TMHASH_SIZE;
        memcpy(hd->validators_hash, vh, CMT_TMHASH_SIZE);
        hd->validators_hash_len = CMT_TMHASH_SIZE;
        memcpy(hd->next_validators_hash, nh, CMT_TMHASH_SIZE);
        hd->next_validators_hash_len = CMT_TMHASH_SIZE;
        memcpy(hd->consensus_hash, g_cons_hash, CMT_TMHASH_SIZE);
        hd->consensus_hash_len = CMT_TMHASH_SIZE;
        pat(hd->app_hash, CMT_TMHASH_SIZE, (uint8_t)(0x40 + h));
        hd->app_hash_len = CMT_TMHASH_SIZE;
        pat(hd->last_results_hash, CMT_TMHASH_SIZE, (uint8_t)(0x60 + h));
        hd->last_results_hash_len = CMT_TMHASH_SIZE;
        pat(hd->evidence_hash, CMT_TMHASH_SIZE, 0x11);
        hd->evidence_hash_len = CMT_TMHASH_SIZE;
        memcpy(hd->proposer_address, b->validators[0].address, CMT_ADDRESS_SIZE);
        hd->proposer_address_len = CMT_ADDRESS_SIZE;
        if (cmt_header_hash(hd, hhash) != CMT_OK) {
            cmt_light_block_buf_free(tb);
            return 1;
        }

        cm = &b->commit;
        cmt_pb_commit_init(cm);
        cm->signatures     = b->sigs;
        cm->signatures_cap = (size_t)CMT_VALSET_MAX;
        cm->signatures_len = SET_SIZE;
        cm->height         = h;
        cm->round          = 0;
        set_block_id(&cm->block_id, hhash, (uint8_t)(0x70 + h));
        for (i = 0; i < SET_SIZE; i++) {
            cmt_commit_sig_t *cs = &cm->signatures[i];

            memset(cs, 0, sizeof(*cs));
            cs->block_id_flag = (int32_t)CMT_BLOCK_ID_FLAG_COMMIT;
            memcpy(cs->validator_address, b->validators[i].address,
                   CMT_ADDRESS_SIZE);
            cs->validator_address_len = CMT_ADDRESS_SIZE;
            cs->timestamp.seconds     = hd->time.seconds + 1;
            pat(cs->signature, 64, (uint8_t)(h + i));
            cs->signature_len = 64;
        }
        prev_bid = cm->block_id;
        if (cmt_commit_hash(cm, prev_commit_hash) != CMT_OK) {
            cmt_light_block_buf_free(tb);
            return 1;
        }

        b->signed_header.header = &b->header;
        b->signed_header.commit = &b->commit;
        b->lb.signed_header     = &b->signed_header;
        b->lb.validator_set     = &b->validator_set;
    }
    cmt_light_block_buf_free(tb);
    return 0;
}

/* dst := src through the wire codec. */
static int block_copy(cmt_light_block_buf_t *dst, const cmt_light_block_buf_t *src)
{
    uint8_t *bytes = NULL;
    size_t   len   = 0;
    int      rc;

    if (cmt_light_block_encode(&src->lb, &bytes, &len) != CMT_OK) {
        return 1;
    }
    rc = cmt_light_block_decode(bytes, len, CMT_BLOCK_PROTOCOL, dst);
    free(bytes);
    return rc == CMT_OK ? 0 : 1;
}

/* ══ the mock host ════════════════════════════════════════════════════ */

#define MAX_PEERS 4
#define MAX_REC   64

#define MODE_NORMAL     0
#define MODE_NO_ANSWER  1   /* fetch returns CMT_REJECT                    */
#define MODE_EXTRA      2   /* the top block is replaced by height to+1     */
#define MODE_DUP        3   /* the top block is replaced by its neighbour   */
#define MODE_REVERSE    4   /* the list is returned descending              */
#define MODE_OVER       5   /* one block more than max_count (below `from`) */

typedef struct {
    chain_t chain;
    bool    advertise;
    int64_t adv_lo, adv_hi;
    int64_t hold_lo, hold_hi;
    int     mode;
    int     requests;
    int64_t max_count_seen;
} mpeer_t;

typedef struct {
    int64_t  h;
    uint8_t  hash0;
    size_t   peer;
    bool     unbound;
    int64_t  prio1;     /* proposer priority of set member 1 */
} rec_t;

typedef struct {
    size_t  peer;
    int     reason;
    int64_t height;
} rej_t;

typedef struct {
    mpeer_t  peer[MAX_PEERS];
    size_t   npeers;
    rec_t    rec[MAX_REC];
    size_t   nrec;
    rej_t    rej[MAX_REC];
    size_t   nrej;
    int      fetches;
    int64_t  max_count_seen;
    /* AD-9 */
    int64_t  rooted_from;          /* heights >= this are rooted (0 = none) */
    int64_t  rooted_wrong_at;      /* the rooted id is wrong at this height */
    bool     has_rooted;
    /* the host's store fails at this height (0 = never) */
    int64_t  emit_fail_at;
    bool     use_range;            /* implement the peer_range row */
} mhost_t;

static int h_peer_range(void *ctx, size_t peer, int64_t *lo, int64_t *hi)
{
    mhost_t *m = (mhost_t *)ctx;

    if (!m->peer[peer].advertise) {
        return CMT_REJECT;
    }
    *lo = m->peer[peer].adv_lo;
    *hi = m->peer[peer].adv_hi;
    return CMT_OK;
}

static int h_fetch(void *ctx, size_t peer, int64_t from, int64_t to,
                   size_t max_count, cmt_light_block_buf_t **out,
                   size_t out_cap, size_t *out_n, bool *more)
{
    mhost_t *m  = (mhost_t *)ctx;
    mpeer_t *mp = &m->peer[peer];
    size_t   n  = 0;
    int64_t  h;

    m->fetches++;
    mp->requests++;
    if ((int64_t)max_count > m->max_count_seen) {
        m->max_count_seen = (int64_t)max_count;
    }
    *more = false;
    *out_n = 0;
    if (mp->mode == MODE_NO_ANSWER) {
        return CMT_REJECT;
    }
    for (h = from; h <= to; h++) {
        const cmt_light_block_buf_t *src;

        if (h < mp->hold_lo || h > mp->hold_hi) {
            continue;
        }
        src = chain_at(&mp->chain, h);
        if (src == NULL || n >= out_cap) {
            continue;
        }
        if (block_copy(out[n], src) != 0) {
            return CMT_FAULT;
        }
        n++;
    }
    if (mp->mode == MODE_EXTRA && n > 0) {
        const cmt_light_block_buf_t *src = chain_at(&mp->chain, to + 1);

        if (src == NULL || block_copy(out[n - 1], src) != 0) {
            return CMT_FAULT;
        }
    } else if (mp->mode == MODE_DUP && n > 1) {
        if (block_copy(out[n - 1], chain_at(&mp->chain, to - 1)) != 0) {
            return CMT_FAULT;
        }
    } else if (mp->mode == MODE_REVERSE && n > 1) {
        cmt_light_block_buf_t *tmp = out[0];

        out[0]     = out[n - 1];
        out[n - 1] = tmp;
    } else if (mp->mode == MODE_OVER && n > 0 && n < out_cap &&
               from - 1 >= 1 && chain_at(&mp->chain, from - 1) != NULL) {
        /* one block more than asked: from-1 is also below the range */
        if (block_copy(out[n], chain_at(&mp->chain, from - 1)) != 0) {
            return CMT_FAULT;
        }
        {   /* ascending order: from-1 goes first */
            cmt_light_block_buf_t *last = out[n];
            size_t                 k;

            for (k = n; k > 0; k--) {
                out[k] = out[k - 1];
            }
            out[0] = last;
        }
        n++;
    }
    *out_n = n;
    return CMT_OK;
}

static void h_reject(void *ctx, size_t peer, int reason, int64_t height)
{
    mhost_t *m = (mhost_t *)ctx;

    if (m->nrej < MAX_REC) {
        m->rej[m->nrej].peer   = peer;
        m->rej[m->nrej].reason = reason;
        m->rej[m->nrej].height = height;
        m->nrej++;
    }
}

static int h_emit(void *ctx, const nodus_ss_bf_row_t *row)
{
    mhost_t *m = (mhost_t *)ctx;
    rec_t   *r;

    if (m->emit_fail_at != 0 && row->height == m->emit_fail_at) {
        return CMT_FAULT;
    }
    if (m->nrec >= MAX_REC) {
        return CMT_FAULT;
    }
    r = &m->rec[m->nrec++];
    r->h       = row->height;
    r->hash0   = row->block_hash[0];
    r->peer    = row->peer;
    r->unbound = row->priorities_unbound;
    r->prio1   = row->set->validators[1].proposer_priority;
    return CMT_OK;
}

static int h_rooted(void *ctx, int64_t height, uint8_t out[CMT_TMHASH_SIZE],
                    bool *found)
{
    mhost_t *m = (mhost_t *)ctx;
    uint8_t  hh[CMT_TMHASH_SIZE];

    *found = false;
    if (m->rooted_from == 0 || height < m->rooted_from) {
        return CMT_OK;
    }
    /* The rooted id is what the honest chain's header hashes to. */
    if (cmt_header_hash(&chain_at(&m->peer[0].chain, height)->header, hh) != CMT_OK) {
        return CMT_FAULT;
    }
    memcpy(out, hh, CMT_TMHASH_SIZE);
    if (height == m->rooted_wrong_at) {
        out[0] ^= 0x01;
    }
    *found = true;
    return CMT_OK;
}

#define S_H      12
#define N_HEIGHT 13      /* chain 1..13: S+1 = 13 is the anchor            */

static void host_init(mhost_t *m, size_t npeers)
{
    size_t i;

    memset(m, 0, sizeof(*m));
    m->npeers = npeers;
    for (i = 0; i < npeers; i++) {
        m->peer[i].hold_lo = 1;
        m->peer[i].hold_hi = N_HEIGHT;
    }
}

static int host_chains(mhost_t *m, int64_t first)
{
    size_t i;

    for (i = 0; i < m->npeers; i++) {
        if (chain_build(&m->peer[i].chain, first, N_HEIGHT, 8) != 0) {
            return 1;
        }
    }
    return 0;
}

static void host_free(mhost_t *m)
{
    size_t i;

    for (i = 0; i < m->npeers; i++) {
        chain_free(&m->peer[i].chain);
    }
}

static nodus_ss_bf_config_t cfg_of(size_t window)
{
    nodus_ss_bf_config_t c;

    memset(&c, 0, sizeof(c));
    c.chain_id       = (const uint8_t *)CHAIN_ID;
    c.chain_id_len   = strlen(CHAIN_ID);
    c.block_protocol = CMT_BLOCK_PROTOCOL;
    /* TEST-ONLY numbers: the production window M and the node bounds are the
     * host's settings (plan 5.3 item 5, SS-0 item 3); none is chosen here. */
    c.limits.window                = window;
    c.limits.per_peer_max_blocks   = 1000;
    c.limits.per_peer_max_requests = 1000;
    c.limits.total_max_blocks      = 1000;
    c.limits.total_max_requests    = 1000;
    return c;
}

static nodus_ss_bf_host_t host_of(mhost_t *m)
{
    nodus_ss_bf_host_t h;

    memset(&h, 0, sizeof(h));
    h.ctx         = m;
    h.peer_count  = m->npeers;
    h.peer_range  = m->use_range ? h_peer_range : NULL;
    h.fetch       = h_fetch;
    h.reject_peer = h_reject;
    h.emit_row    = h_emit;
    h.rooted_block_id = m->has_rooted ? h_rooted : NULL;
    return h;
}

/* The anchor = header S+1 of peer 0's chain (the light-verified header). */
static const cmt_header_t *anchor_of(mhost_t *m)
{
    return &chain_at(&m->peer[0].chain, S_H + 1)->header;
}

/* rows are exactly heights hi, hi-1, ..., lo, each with the honest hash. */
static int rows_complete(mhost_t *m, int64_t hi, int64_t lo, const chain_t *honest)
{
    int64_t h;
    size_t  k = 0;

    for (h = hi; h >= lo; h--, k++) {
        uint8_t hh[CMT_TMHASH_SIZE];

        if (k >= m->nrec || m->rec[k].h != h) {
            return 0;
        }
        if (cmt_header_hash(&chain_at(honest, h)->header, hh) != CMT_OK ||
            hh[0] != m->rec[k].hash0) {
            return 0;
        }
        if (!m->rec[k].unbound) {
            return 0;
        }
    }
    return k == m->nrec;
}

/* ══ tests ════════════════════════════════════════════════════════════ */

static int t_low_height(void)
{
    CHECK(nodus_ss_bf_low_height(1, 100, 10) == 90, "S - N");
    CHECK(nodus_ss_bf_low_height(1, 5, 100) == 1, "N > S clamps at the initial height");
    CHECK(nodus_ss_bf_low_height(1, 5, 4) == 1, "S - N == initial height");
    CHECK(nodus_ss_bf_low_height(1, 5, 3) == 2, "S - N just above the initial height");
    CHECK(nodus_ss_bf_low_height(10, 12, 1000) == 10, "initial height above 1");
    CHECK(nodus_ss_bf_low_height(0, 5, 100) == 1, "initial height 0 means 1");
    CHECK(nodus_ss_bf_low_height(1, 5, 0) == 5, "N = 0 keeps S only");
    CHECK(nodus_ss_bf_low_height(1, INT64_MAX, INT64_MAX) == 1, "no overflow at the top");
    CHECK(nodus_ss_bf_low_height(1, INT64_MAX, 1) == INT64_MAX - 1, "no overflow near the top");
    CHECK(nodus_ss_bf_low_height(5, 4, 10) == -1, "S below the initial height");
    CHECK(nodus_ss_bf_low_height(1, 0, 10) == -1, "S < 1");
    CHECK(nodus_ss_bf_low_height(1, 5, -1) == -1, "negative N");
    CHECK(nodus_ss_bf_low_height(-3, 5, 1) == -1, "negative initial height");
    OK();
    return 0;
}

static int t_clean(void)
{
    mhost_t m;
    nodus_ss_bf_config_t cfg = cfg_of(5);
    nodus_ss_bf_host_t   host;
    nodus_ss_bf_result_t res;

    host_init(&m, 1);
    CHECK(host_chains(&m, 1) == 0, "chains");
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_OK, "run");
    CHECK(res.code == NODUS_SS_BF_OK && res.next_height == 0 && res.low == 1, "result");
    CHECK(m.fetches == 3 && res.requests == 3, "12 heights, window 5: 5 + 5 + 2");
    CHECK(m.max_count_seen == 5, "no request above the window");
    CHECK(res.blocks_received == 12 && res.peers_rejected == 0 && m.nrej == 0, "counters");
    CHECK(m.nrec == 12 && rows_complete(&m, S_H, 1, &m.peer[0].chain),
          "every height once, top down, hash = header hash, flagged unbound");
    OK();
    host_free(&m);
    return 0;
}

/* One forged block at `at` on peer 0; peer 1 honest. */
#define BREAK_HEADER     1
#define BREAK_COMMIT     2
#define BREAK_SET        3
#define BREAK_COMMIT_BID 4

static int t_break(int kind, int expect_reason)
{
    mhost_t m;
    nodus_ss_bf_config_t cfg = cfg_of(5);
    nodus_ss_bf_host_t   host;
    nodus_ss_bf_result_t res;
    cmt_light_block_buf_t *b;
    size_t k;
    int64_t at = 9;

    host_init(&m, 2);
    CHECK(host_chains(&m, 1) == 0, "chains");
    b = chain_at(&m.peer[0].chain, at);
    switch (kind) {
    case BREAK_HEADER:
        b->header.app_hash[0] ^= 0x01;                   break;
    case BREAK_COMMIT:
        b->sigs[0].signature[0] ^= 0x01;                 break;
    case BREAK_SET:
        b->validators[0].voting_power += 1;              break;
    default:
        b->commit.block_id.part_set_header.hash[0] ^= 0x01; break;
    }
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_OK &&
          res.code == NODUS_SS_BF_OK, "an honest second peer completes the range");
    CHECK(m.nrej == 1 && m.rej[0].peer == 0 && m.rej[0].reason == expect_reason &&
          m.rej[0].height == at, "the named peer is rejected at the named height");
    CHECK(res.peers_rejected == 1, "peers_rejected");
    CHECK(rows_complete(&m, S_H, 1, &m.peer[1].chain), "every height once");
    for (k = 0; k < m.nrec; k++) {
        CHECK(m.rec[k].peer == (m.rec[k].h > at ? 0u : 1u),
              "rows above the break came from the forger (verified), below from the honest peer");
    }
    CHECK(m.peer[0].requests == 1, "a rejected peer is not asked again");
    OK();
    host_free(&m);
    return 0;
}

static int t_all_bad(void)
{
    mhost_t m;
    nodus_ss_bf_config_t cfg = cfg_of(5);
    nodus_ss_bf_host_t   host;
    nodus_ss_bf_result_t res;

    host_init(&m, 2);
    CHECK(host_chains(&m, 1) == 0, "chains");
    chain_at(&m.peer[0].chain, 9)->header.app_hash[0] ^= 0x01;
    chain_at(&m.peer[1].chain, 9)->sigs[1].signature[3] ^= 0x01;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT &&
          res.code == NODUS_SS_BF_ERR_NO_PEERS && res.next_height == 9,
          "no peer left: the missing height is named");
    CHECK(m.nrej == 2 && m.rej[0].reason == NODUS_SS_BF_REASON_BAD_HEADER &&
          m.rej[1].reason == NODUS_SS_BF_REASON_BAD_COMMIT, "both rejected with their reason");
    CHECK(m.nrec == 3 && m.rec[2].h == 10, "rows 12..10 stay");
    OK();
    host_free(&m);
    return 0;
}

static int t_bad_answer(int mode)
{
    mhost_t m;
    nodus_ss_bf_config_t cfg = cfg_of(6);
    nodus_ss_bf_host_t   host;
    nodus_ss_bf_result_t res;

    host_init(&m, 2);
    CHECK(host_chains(&m, 1) == 0, "chains");
    m.peer[0].mode = mode;
    if (mode == MODE_OVER) {
        /* want < window needs a bound below the window: 4 per request */
        cfg.limits.per_peer_max_blocks = 4;
        cfg.limits.total_max_blocks    = 1000;
        cfg.limits.per_peer_max_requests = 1000;
    }
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) ==
          (mode == MODE_OVER ? CMT_REJECT : CMT_OK), "run");
    CHECK(m.nrej >= 1 && m.rej[0].peer == 0 &&
          m.rej[0].reason == NODUS_SS_BF_REASON_BAD_ANSWER && m.rej[0].height == S_H,
          "the peer is rejected as BAD_ANSWER on its first answer");
    CHECK(m.nrec == 0 || m.rec[0].peer == 1, "nothing from the rejected answer was emitted");
    if (mode != MODE_OVER) {
        CHECK(rows_complete(&m, S_H, 1, &m.peer[1].chain), "the honest peer completes");
    }
    OK();
    host_free(&m);
    return 0;
}

static int t_empty_and_not_held(void)
{
    mhost_t m;
    nodus_ss_bf_config_t cfg = cfg_of(5);
    nodus_ss_bf_host_t   host;
    nodus_ss_bf_result_t res;

    /* (a) an UNADVERTISED peer that holds nothing: an empty answer is valid,
     *     the peer is retired, not rejected. */
    host_init(&m, 2);
    CHECK(host_chains(&m, 1) == 0, "chains");
    m.peer[0].hold_lo = 100; m.peer[0].hold_hi = 100;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_OK, "run (a)");
    CHECK(m.nrej == 0 && m.peer[0].requests == 1, "empty answer: retired, not rejected");
    CHECK(rows_complete(&m, S_H, 1, &m.peer[1].chain), "completed by peer 1");
    host_free(&m);

    /* (b) a peer that ADVERTISED [1, 13] and holds only [1, 6]: NOT_HELD. */
    host_init(&m, 2);
    CHECK(host_chains(&m, 1) == 0, "chains b");
    m.use_range = true;
    m.peer[0].advertise = true; m.peer[0].adv_lo = 1; m.peer[0].adv_hi = 13;
    m.peer[0].hold_hi = 6;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_OK, "run (b)");
    CHECK(m.nrej == 1 && m.rej[0].peer == 0 &&
          m.rej[0].reason == NODUS_SS_BF_REASON_NOT_HELD && m.rej[0].height == S_H,
          "advertised but not delivered: NOT_HELD at the first missing height");
    CHECK(rows_complete(&m, S_H, 1, &m.peer[1].chain), "completed by peer 1");
    host_free(&m);

    /* (c) the advertised range is respected: peer 0 [1,6] is skipped for
     *     12..7 and used for 2..1; it is never asked for what it did not
     *     advertise. */
    host_init(&m, 2);
    CHECK(host_chains(&m, 1) == 0, "chains c");
    m.use_range = true;
    m.peer[0].advertise = true; m.peer[0].adv_lo = 1; m.peer[0].adv_hi = 6;
    m.peer[0].hold_hi = 6;
    m.peer[1].advertise = true; m.peer[1].adv_lo = 1; m.peer[1].adv_hi = 13;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_OK, "run (c)");
    CHECK(m.nrej == 0 && m.peer[0].requests == 1 && m.peer[1].requests == 2,
          "peer 0 asked once (for 2..1), peer 1 for 12..8 and 7..3");
    CHECK(rows_complete(&m, S_H, 1, &m.peer[1].chain) &&
          m.rec[10].peer == 0 && m.rec[11].peer == 0 && m.rec[9].peer == 1,
          "heights 2 and 1 came from peer 0");
    host_free(&m);

    /* (d) a peer that does not answer is skipped, not rejected. */
    host_init(&m, 2);
    CHECK(host_chains(&m, 1) == 0, "chains d");
    m.peer[0].mode = MODE_NO_ANSWER;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_OK &&
          m.nrej == 0 && m.peer[0].requests == 1, "no answer: skipped");
    host_free(&m);
    OK();
    return 0;
}

static int t_forged_priorities(void)
{
    mhost_t m;
    nodus_ss_bf_config_t cfg = cfg_of(5);
    nodus_ss_bf_host_t   host;
    nodus_ss_bf_result_t res;
    size_t k;

    host_init(&m, 1);
    CHECK(host_chains(&m, 1) == 0, "chains");
    chain_at(&m.peer[0].chain, 10)->validators[1].proposer_priority += 999;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_OK &&
          m.nrej == 0, "priorities are in no hash: the set passes, nobody is rejected");
    for (k = 0; k < m.nrec; k++) {
        if (m.rec[k].h == 10) {
            /* member 1's honest priority is (1 * 5) - 5 = 0 */
            CHECK(m.rec[k].prio1 == 999 && m.rec[k].unbound,
                  "emitted as received (forged value visible) and flagged unbound");
        } else {
            CHECK(m.rec[k].prio1 == 0 && m.rec[k].unbound, "the others are untouched");
        }
    }
    OK();
    host_free(&m);
    return 0;
}

static int t_clamp(void)
{
    mhost_t m;
    nodus_ss_bf_config_t cfg = cfg_of(5);
    nodus_ss_bf_host_t   host;
    nodus_ss_bf_result_t res;
    int64_t low;

    /* The chain starts at the initial height 3 and N is far above S. */
    host_init(&m, 1);
    CHECK(host_chains(&m, 3) == 0, "chains");
    m.peer[0].hold_lo = 3;
    low = nodus_ss_bf_low_height(3, S_H, 1000000);
    CHECK(low == 3, "L = initial height");
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), low, &res) == CMT_OK &&
          res.code == NODUS_SS_BF_OK, "run");
    CHECK(m.nrec == 10 && m.rec[m.nrec - 1].h == 3 && m.nrej == 0,
          "the walk stops at the initial height; nothing below it is asked");
    CHECK(rows_complete(&m, S_H, 3, &m.peer[0].chain), "rows 12..3");
    host_free(&m);

    /* Bad L / anchor are refused. */
    host_init(&m, 1);
    CHECK(host_chains(&m, 1) == 0, "chains 2");
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 0, &res) == CMT_REJECT &&
          res.code == NODUS_SS_BF_ERR_CONFIG, "L = 0");
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), S_H + 1, &res) == CMT_REJECT &&
          res.code == NODUS_SS_BF_ERR_CONFIG, "L above S");
    CHECK(m.fetches == 0, "nothing asked on a refused call");
    host_free(&m);
    OK();
    return 0;
}

static int t_bounds(void)
{
    mhost_t m;
    nodus_ss_bf_config_t cfg;
    nodus_ss_bf_host_t   host;
    nodus_ss_bf_result_t res;

    /* Per-peer block bound 4: peer 0 serves 12..9 and is then spent (not
     * rejected); peer 1 serves 8..5 and is spent; peer 2 serves 4..1. */
    host_init(&m, 3);
    CHECK(host_chains(&m, 1) == 0, "chains");
    cfg = cfg_of(5);
    cfg.limits.per_peer_max_blocks = 4;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_OK &&
          m.nrej == 0, "per-peer bound retires a peer without rejecting it");
    CHECK(m.peer[0].requests == 1 && m.peer[1].requests == 1 && m.peer[2].requests == 1 &&
          m.max_count_seen == 4, "each peer asked once, never for more than its bound");
    CHECK(rows_complete(&m, S_H, 1, &m.peer[0].chain), "all 12");
    host_free(&m);

    /* The same bound with only one peer: the run ends with NO_PEERS. */
    host_init(&m, 1);
    CHECK(host_chains(&m, 1) == 0, "chains 2");
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT &&
          res.code == NODUS_SS_BF_ERR_NO_PEERS && res.next_height == 8, "spent peer, nobody left");
    host_free(&m);

    /* Node-wide block bound. */
    host_init(&m, 2);
    CHECK(host_chains(&m, 1) == 0, "chains 3");
    cfg = cfg_of(5);
    cfg.limits.total_max_blocks = 7;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT &&
          res.code == NODUS_SS_BF_ERR_BOUND && res.blocks_received == 7 &&
          res.next_height == 5 && m.nrec == 7, "node-wide block bound");
    host_free(&m);

    /* Node-wide request bound. */
    host_init(&m, 2);
    CHECK(host_chains(&m, 1) == 0, "chains 4");
    cfg = cfg_of(5);
    cfg.limits.total_max_requests = 2;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT &&
          res.code == NODUS_SS_BF_ERR_BOUND && res.requests == 2 && m.fetches == 2,
          "node-wide request bound");
    host_free(&m);

    /* Per-peer request bound. */
    host_init(&m, 1);
    CHECK(host_chains(&m, 1) == 0, "chains 5");
    cfg = cfg_of(5);
    cfg.limits.per_peer_max_requests = 2;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT &&
          res.code == NODUS_SS_BF_ERR_NO_PEERS && m.fetches == 2, "per-peer request bound");
    host_free(&m);

    /* Every limit is required. */
    host_init(&m, 1);
    CHECK(host_chains(&m, 1) == 0, "chains 6");
    host = host_of(&m);
    cfg = cfg_of(0);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT &&
          res.code == NODUS_SS_BF_ERR_CONFIG, "window 0");
    cfg = cfg_of(5); cfg.limits.per_peer_max_blocks = 0;
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT, "per-peer blocks 0");
    cfg = cfg_of(5); cfg.limits.per_peer_max_requests = 0;
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT, "per-peer requests 0");
    cfg = cfg_of(5); cfg.limits.total_max_blocks = 0;
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT, "total blocks 0");
    cfg = cfg_of(5); cfg.limits.total_max_requests = 0;
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT, "total requests 0");
    CHECK(m.fetches == 0, "nothing asked on a refused configuration");
    host_free(&m);
    OK();
    return 0;
}

static int t_segments_and_store(void)
{
    mhost_t m;
    nodus_ss_bf_config_t cfg = cfg_of(5);
    nodus_ss_bf_host_t   host;
    nodus_ss_bf_result_t res;

    /* Heights >= 7 are rooted and agree. */
    host_init(&m, 1);
    CHECK(host_chains(&m, 1) == 0, "chains");
    m.has_rooted = true; m.rooted_from = 7;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_OK &&
          rows_complete(&m, S_H, 1, &m.peer[0].chain), "agreeing rooted ids");
    host_free(&m);

    /* The rooted id at 9 differs from hash(header 9): fatal, nobody blamed. */
    host_init(&m, 2);
    CHECK(host_chains(&m, 1) == 0, "chains 2");
    m.has_rooted = true; m.rooted_from = 7; m.rooted_wrong_at = 9;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_REJECT &&
          res.code == NODUS_SS_BF_ERR_SEGMENT_MISMATCH && res.failed_height == 9 &&
          res.next_height == 9, "segment id disagrees with the verified header");
    CHECK(m.nrej == 0 && res.peers_rejected == 0, "no peer is blamed");
    CHECK(m.nrec == 3 && m.rec[2].h == 10, "rows above stay, nothing at or below 9");
    host_free(&m);

    /* The host's store fails. */
    host_init(&m, 1);
    CHECK(host_chains(&m, 1) == 0, "chains 3");
    m.emit_fail_at = 8;
    host = host_of(&m);
    CHECK(nodus_ss_bf_run(&cfg, &host, anchor_of(&m), 1, &res) == CMT_FAULT,
          "a failing emit_row aborts with CMT_FAULT");
    host_free(&m);
    OK();
    return 0;
}

int main(void)
{
    if (fixtures_init() != 0) {
        fprintf(stderr, "fixture setup failed\n");
        return 1;
    }
    if (t_low_height() != 0 || t_clean() != 0 ||
        t_break(BREAK_HEADER, NODUS_SS_BF_REASON_BAD_HEADER) != 0 ||
        t_break(BREAK_COMMIT, NODUS_SS_BF_REASON_BAD_COMMIT) != 0 ||
        t_break(BREAK_SET, NODUS_SS_BF_REASON_BAD_SET) != 0 ||
        t_break(BREAK_COMMIT_BID, NODUS_SS_BF_REASON_BAD_COMMIT) != 0 ||
        t_all_bad() != 0 ||
        t_bad_answer(MODE_EXTRA) != 0 || t_bad_answer(MODE_DUP) != 0 ||
        t_bad_answer(MODE_REVERSE) != 0 || t_bad_answer(MODE_OVER) != 0 ||
        t_empty_and_not_held() != 0 || t_forged_priorities() != 0 ||
        t_clamp() != 0 || t_bounds() != 0 || t_segments_and_store() != 0) {
        return 1;
    }
    printf("test_ss_backfill: %d check groups passed\n", g_checks);
    return 0;
}
