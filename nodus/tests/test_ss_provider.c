/**
 * Nodus - state sync SS-3 core: the state provider
 * (nodus/src/witness/nodus_witness_ss_provider.{c,h}) over a MOCK root
 * source. Plan docs/plans/approved/2026-12-10-statesync.md section 5.3
 * items 1-3, section 6 row T-SP, rows A5, DV-2, DV-11 of section 2.
 *
 * -- WHAT IT PROVES ---------------------------------------------------------
 *   - A5: the state a hand-built 3-block chain (heights S, S+1, S+2 = 4, 5, 6;
 *     the set CHANGES at S+2) maps to field by field: LastBlockHeight/Time/ID
 *     from S, AppHash and LastResultsHash from S+1, LastValidators / Validators
 *     / NextValidators = the sets of S / S+1 / S+2, LastHeightValidatorsChanged
 *     = S+2, LastHeightConsensusParamsChanged = S+1, Version.Consensus from the
 *     header of S+1 (App 0 and App 7 both carried unchanged), the software
 *     string = CMT_SOFTWARE_VERSION, InitialHeight 0 -> 1;
 *   - AppHash(S) returns header(S+1).AppHash and refuses while S+2 is absent;
 *   - Commit(S) returns the block whose commit is at S;
 *   - DV-2: parameters whose ConsensusHash differs from header(S+1)'s are
 *     refused (PARAMS_MISMATCH), and a host that cannot derive them is
 *     PARAMS_UNAVAILABLE; nothing is written into the state on either;
 *   - D-2 (links): a chain whose S+2 header does not point at S+1, a commit of
 *     S whose BlockID differs from header(S+1).LastBlockID, a header(S+1)
 *     whose NextValidatorsHash is not the hash of the S+2 set, a block at the
 *     wrong height and a root-source failure (with ITS code) are each refused
 *     with the named code and height;
 *   - DV-11: when a height was reached BACKWARDS the proposer-priority vector
 *     is compared with the witnesses (K25-3): a primary with forged priorities
 *     -> PRIORITIES_DIVERGE (witness named), a witness with another header ->
 *     WITNESS_CONFLICT, a silent witness adds nothing (and with none agreeing
 *     -> WITNESS_SHORT), a second witness that diverges stops the call; a
 *     forward-only walk makes no witness call (the detector of the root
 *     source covers it); a root source that sets priority_cross_check (the
 *     R1 adapter, whose detector compares header hashes only) gets the same
 *     comparison on FORWARD blocks: a matching witness is accepted, a
 *     diverging vector is rejected, no independent witness is WITNESS_SHORT
 *     (the adapter's witness choice is tested in test_ss_root.c);
 *   - configuration: min_witnesses 0, a missing required row and an overlong
 *     chain id are refused;
 *   - the peer light-provider binding: negative height is CMT_FAULT, errors of
 *     the peer pass through, report_evidence records then sends once and
 *     ignores the send's outcome, the two HF-10 rows exist only with a
 *     send row, a missing record row is refused.
 *
 * -- WHAT IT REQUIRES -------------------------------------------------------
 * A default build (CMT_SOFTWARE_VERSION comes from nodus/CMakeLists.txt). No
 * flags, environment, network, files, clock or randomness: every time is a
 * fixed value and every key a fixed byte pattern. Safe under ctest -j. Every
 * light block (over 1 MB each) is heap-allocated.
 *
 * -- WHAT IT LEAVES BEHIND --------------------------------------------------
 * Nothing.
 *
 * -- HOW IT CAN LIE ---------------------------------------------------------
 *  1. The root source is a MOCK that hands back what the fixture holds as
 *     "verified": no signature is checked anywhere in this file (the keys are
 *     byte patterns, the signatures 64 filler bytes). It proves the mapping and
 *     the checks of the provider, NOT light-client verification, which has its
 *     own tests (test_cmt_light_client).
 *  2. The mock passes blocks through cmt_light_block_encode / decode, so a
 *     codec fault would show as a failed fixture, not as a wrong expectation;
 *     but expected values are read from the SAME fixture structs, so a field
 *     the codec drops AND the mapping drops would pass.
 *  3. The fixture sets differ by key and power, never by size; the three-set
 *     binding is checked by address, power and priority of every member.
 *  4. DV-2 is exercised with the DEFAULT consensus parameters only; the
 *     derivation of the real parameters (nodus_witness_cmt_app.c) is the
 *     host's and is not in this test.
 *
 * @file test_ss_provider.c
 */

#include "witness/nodus_witness_ss_provider.h"

#include "dnac/cmt_block.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_merkle.h"
#include "dnac/cmt_params.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_state.h"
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

/* ══ fixtures ═════════════════════════════════════════════════════════ */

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

/* What distinguishes one fixture chain from another. */
typedef struct {
    int64_t  change_at;     /* the set is variant 1 from this height on      */
    int64_t  lie_next_at;   /* header at this height hashes the WRONG next set */
    int64_t  bad_prev_at;   /* header at this height points at a WRONG parent  */
    uint8_t  app_salt;      /* added to every app hash pattern               */
    int64_t  prio_salt;     /* added to every proposer priority              */
    uint64_t app_version;   /* Version.App of every header                   */
} cspec_t;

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

static int variant_of(const cspec_t *s, int64_t h)
{
    return h >= s->change_at ? 1 : 0;
}

/* The set of `variant`: keys variant .. variant+2, powers 10, 11, 12. */
static void fill_set(cmt_light_block_buf_t *b, int variant, int64_t prio_salt)
{
    cmt_validator_set_t *vs = &b->validator_set;
    int64_t              total = 0;
    int                  i;

    for (i = 0; i < SET_SIZE; i++) {
        (void)cmt_validator_new(&g_pk[variant + i], 10 + i, &b->validators[i]);
        b->validators[i].proposer_priority = (int64_t)(i * 5) - 5 + prio_salt;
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

/* Heights first..last, each a consistent light block: header hash chain,
 * commit hash chain, set hash = ValidatorsHash, NextValidatorsHash = the hash
 * of the next height's set. */
static int chain_build(chain_t *c, int64_t first, int64_t last, const cspec_t *sp)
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
        int                    next_variant;

        if (b == NULL) {
            cmt_light_block_buf_free(tb);
            return 1;
        }
        c->blk[h - first] = b;
        (void)cmt_light_block_buf_reset(b);
        fill_set(b, variant_of(sp, h), sp->prio_salt);

        next_variant = variant_of(sp, h + 1);
        if (h == sp->lie_next_at) {
            next_variant = 1 - next_variant;
        }
        (void)cmt_light_block_buf_reset(tb);
        fill_set(tb, next_variant, sp->prio_salt);
        if (set_hash_of(&b->validator_set, vh) != 0 ||
            set_hash_of(&tb->validator_set, nh) != 0) {
            cmt_light_block_buf_free(tb);
            return 1;
        }

        hd = &b->header;
        cmt_pb_header_init(hd);
        hd->version.block = CMT_BLOCK_PROTOCOL;
        hd->version.app   = sp->app_version;
        memcpy(hd->chain_id, CHAIN_ID, strlen(CHAIN_ID));
        hd->chain_id_len  = strlen(CHAIN_ID);
        hd->height        = h;
        hd->time.seconds  = T0 + h * 5;
        hd->time.nanos    = 0;
        hd->last_block_id = prev_bid;
        if (h == sp->bad_prev_at) {
            hd->last_block_id.hash[0] ^= 0x01;     /* a consistent header
                                                    * that links nowhere */
        }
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
        pat(hd->app_hash, CMT_TMHASH_SIZE, (uint8_t)(0x40 + h + sp->app_salt));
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

/* dst := src, through the wire codec (the buffer's pointers aim into itself,
 * so a struct copy would be wrong). */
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

/* ══ the mock root source ═════════════════════════════════════════════ */

#define MAX_WIT 4

#define WIT_ANSWER    0
#define WIT_NOT_FOUND 1
#define WIT_BAD       2

typedef struct {
    const chain_t *primary;
    int64_t        bw_lo, bw_hi;        /* heights in [lo, hi] are "backwards" */
    int64_t        fail_height;         /* 0 = none */
    int            fail_root_code;
    int64_t        swap_from, swap_to;  /* asked swap_from -> returns swap_to  */
    const chain_t *wit[MAX_WIT];
    int            wit_mode[MAX_WIT];
    size_t         nwit;
    int            witness_calls;
    int            primary_calls;
} mroot_t;

static int mroot_light_block(void *ctx, int64_t height,
                             cmt_light_block_buf_t *out,
                             bool *backwards, int *root_code)
{
    mroot_t *m = (mroot_t *)ctx;
    const cmt_light_block_buf_t *src;
    int64_t  ask = height;

    m->primary_calls++;
    if (m->fail_height != 0 && height == m->fail_height) {
        *root_code = m->fail_root_code;
        return CMT_REJECT;
    }
    if (m->swap_from != 0 && height == m->swap_from) {
        ask = m->swap_to;
    }
    src = chain_at(m->primary, ask);
    if (src == NULL) {
        *root_code = 404;
        return CMT_REJECT;
    }
    if (block_copy(out, src) != 0) {
        return CMT_FAULT;
    }
    *backwards = (height >= m->bw_lo && height <= m->bw_hi);
    return CMT_OK;
}

static size_t mroot_witness_count(void *ctx)
{
    return ((mroot_t *)ctx)->nwit;
}

static int mroot_witness_light_block(void *ctx, size_t i, int64_t height,
                                     cmt_light_block_buf_t *out,
                                     cmt_light_provider_error_t *err)
{
    mroot_t *m = (mroot_t *)ctx;
    const cmt_light_block_buf_t *src;

    m->witness_calls++;
    if (m->wit_mode[i] == WIT_NOT_FOUND) {
        err->code = CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND;
        return CMT_REJECT;
    }
    if (m->wit_mode[i] == WIT_BAD) {
        err->code = CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK;
        return CMT_REJECT;
    }
    src = chain_at(m->wit[i], height);
    if (src == NULL) {
        err->code = CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND;
        return CMT_REJECT;
    }
    return block_copy(out, src) == 0 ? CMT_OK : CMT_FAULT;
}

/* The host's DV-2 derivation, mocked. */
typedef struct {
    int      mode;   /* 0 default params, 1 different params, 2 cannot derive */
    int64_t  asked;
} mparams_t;

static int mparams_get(void *ctx, int64_t height, cmt_consensus_params_t *out)
{
    mparams_t *m = (mparams_t *)ctx;

    m->asked = height;
    if (m->mode == 2) {
        return CMT_REJECT;
    }
    cmt_default_consensus_params(out);
    if (m->mode == 1) {
        out->block.max_bytes += 1;
    }
    return CMT_OK;
}

/* true: the mock root declares itself an R1 source (kind R1,
 * priority_cross_check): the provider checks the priorities of FORWARD
 * blocks too, as the real R1 adapter asks (nss_root_r1_source) */
static bool g_r1_root = false;

static nodus_ss_provider_t *prov_new(mroot_t *m, mparams_t *pm, size_t min_wit,
                                     int64_t initial)
{
    nodus_ss_provider_config_t cfg;
    nodus_ss_provider_t       *p = NULL;

    memset(&cfg, 0, sizeof(cfg));
    cfg.chain_id            = (const uint8_t *)CHAIN_ID;
    cfg.chain_id_len        = strlen(CHAIN_ID);
    cfg.initial_height      = initial;
    cfg.block_protocol      = CMT_BLOCK_PROTOCOL;
    cfg.min_witnesses       = min_wit;
    cfg.root.ctx            = m;
    cfg.root.kind           = g_r1_root ? NODUS_SS_ROOT_R1 : NODUS_SS_ROOT_MANUAL;
    cfg.root.priority_cross_check = g_r1_root;
    cfg.root.light_block    = mroot_light_block;
    cfg.root.witness_count  = mroot_witness_count;
    cfg.root.witness_light_block = mroot_witness_light_block;
    cfg.consensus_params    = mparams_get;
    cfg.params_ctx          = pm;
    if (nodus_ss_provider_new(&cfg, &p) != CMT_OK) {
        return NULL;
    }
    return p;
}

static bool set_matches(const cmt_validator_set_t *vs, const cmt_light_block_buf_t *b)
{
    const cmt_validator_set_t *want = &b->validator_set;
    size_t i;

    if (vs->validators_len != want->validators_len) {
        return false;
    }
    for (i = 0; i < vs->validators_len; i++) {
        if (memcmp(vs->validators[i].address, want->validators[i].address,
                   CMT_ADDRESS_SIZE) != 0 ||
            vs->validators[i].voting_power != want->validators[i].voting_power ||
            vs->validators[i].proposer_priority !=
                want->validators[i].proposer_priority) {
            return false;
        }
    }
    return true;
}

/* S = 4: chain 3..6, the set changes at S+2 = 6. */
#define S_H 4

static int mk_chain(chain_t *c, const cspec_t *sp)
{
    return chain_build(c, S_H - 1, S_H + 2, sp);
}

static cspec_t base_spec(void)
{
    cspec_t s;

    memset(&s, 0, sizeof(s));
    s.change_at   = S_H + 2;
    s.lie_next_at = -1;
    s.bad_prev_at = -1;
    s.app_version = 0;
    return s;
}

static cmt_state_storage_t *g_storage;

static void state_fresh(cmt_state_t *st)
{
    (void)cmt_state_init(st, g_storage);
}

/* ══ tests ════════════════════════════════════════════════════════════ */

/* A5 + the U-7 fixture: the mapping, field by field, for App 0 and App 7. */
static int t_mapping(uint64_t app_version)
{
    cspec_t  sp = base_spec();
    chain_t  c;
    mroot_t  m;
    mparams_t pm = {0, 0};
    nodus_ss_provider_t *p;
    cmt_state_t st;
    nodus_ss_state_info_t info;
    nodus_ss_error_t err;
    cmt_consensus_params_t want_params;
    const cmt_header_t *h4, *h5;
    const cmt_commit_t *c4;

    sp.app_version = app_version;
    CHECK(mk_chain(&c, &sp) == 0, "chain");
    memset(&m, 0, sizeof(m));
    m.primary = &c;
    m.bw_lo = 1; m.bw_hi = 0;
    p = prov_new(&m, &pm, 1, 0);
    CHECK(p != NULL, "provider");
    state_fresh(&st);
    CHECK(cmt_state_is_empty(&st), "fresh state is empty");

    CHECK(nodus_ss_provider_state(p, S_H, &st, &info, &err) == CMT_OK, "state");
    h4 = &chain_at(&c, S_H)->header;
    h5 = &chain_at(&c, S_H + 1)->header;
    c4 = &chain_at(&c, S_H)->commit;

    CHECK(!cmt_state_is_empty(&st), "state filled");
    CHECK(st.chain_id_len == strlen(CHAIN_ID) &&
          memcmp(st.chain_id, CHAIN_ID, st.chain_id_len) == 0, "chain id");
    CHECK(st.initial_height == 1, "InitialHeight 0 defaults to 1");
    CHECK(st.last_block_height == S_H, "LastBlockHeight = S");
    CHECK(st.last_block_time.seconds == h4->time.seconds, "LastBlockTime = header(S)");
    CHECK(cmt_block_id_equals(&st.last_block_id, &c4->block_id), "LastBlockID = commit(S).BlockID");
    CHECK(st.app_hash_len == h5->app_hash_len &&
          memcmp(st.app_hash, h5->app_hash, h5->app_hash_len) == 0, "AppHash = header(S+1)");
    CHECK(memcmp(st.app_hash, h4->app_hash, CMT_TMHASH_SIZE) != 0, "AppHash is not header(S)'s");
    CHECK(st.last_results_hash_len == h5->last_results_hash_len &&
          memcmp(st.last_results_hash, h5->last_results_hash, CMT_TMHASH_SIZE) == 0,
          "LastResultsHash = header(S+1)");
    CHECK(set_matches(&st.last_validators, chain_at(&c, S_H)), "LastValidators = set(S)");
    CHECK(set_matches(&st.validators, chain_at(&c, S_H + 1)), "Validators = set(S+1)");
    CHECK(set_matches(&st.next_validators, chain_at(&c, S_H + 2)), "NextValidators = set(S+2)");
    CHECK(!set_matches(&st.next_validators, chain_at(&c, S_H + 1)),
          "set(S+2) really differs from set(S+1) in this fixture");
    CHECK(st.last_height_validators_changed == S_H + 2, "LastHeightValidatorsChanged = S+2");
    CHECK(st.last_height_consensus_params_changed == S_H + 1, "LastHeightConsensusParamsChanged = S+1");
    cmt_default_consensus_params(&want_params);
    CHECK(st.consensus_params.block.max_bytes == want_params.block.max_bytes &&
          st.consensus_params.block.max_gas == want_params.block.max_gas, "ConsensusParams");
    CHECK(pm.asked == S_H + 1, "params derived for height S+1");
    CHECK(st.version.consensus.block == CMT_BLOCK_PROTOCOL, "Version.Block");
    CHECK(st.version.consensus.app == app_version, "Version.App is the header's, not hardcoded");
    CHECK(strcmp(st.version.software, CMT_SOFTWARE_VERSION) == 0, "software string");
    CHECK(!info.reached_backwards && !info.cross_checked, "forward walk: no cross-check");
    CHECK(m.witness_calls == 0, "forward walk asks no witness");
    OK();

    nodus_ss_provider_free(p);
    chain_free(&c);
    return 0;
}

static int t_initial_height_kept(void)
{
    cspec_t  sp = base_spec();
    chain_t  c;
    mroot_t  m;
    mparams_t pm = {0, 0};
    nodus_ss_provider_t *p;
    cmt_state_t st;
    nodus_ss_error_t err;

    CHECK(mk_chain(&c, &sp) == 0, "chain");
    memset(&m, 0, sizeof(m));
    m.primary = &c; m.bw_lo = 1; m.bw_hi = 0;
    p = prov_new(&m, &pm, 1, 3);
    CHECK(p != NULL, "provider");
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_OK, "state");
    CHECK(st.initial_height == 3, "a configured InitialHeight is kept");
    /* A snapshot below the initial height is refused before any fetch. */
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, 2, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_BAD_BLOCK, "S below the initial height");
    CHECK(cmt_state_is_empty(&st), "nothing written");
    OK();
    nodus_ss_provider_free(p);
    chain_free(&c);
    return 0;
}

static int t_app_hash_and_commit(void)
{
    cspec_t  sp = base_spec();
    chain_t  c, shortc;
    mroot_t  m;
    mparams_t pm = {0, 0};
    nodus_ss_provider_t *p;
    uint8_t  hash[CMT_TMHASH_SIZE];
    size_t   hl = 0;
    nodus_ss_error_t err;
    cmt_light_block_buf_t *out;

    CHECK(mk_chain(&c, &sp) == 0, "chain");
    memset(&m, 0, sizeof(m));
    m.primary = &c; m.bw_lo = 1; m.bw_hi = 0;
    p = prov_new(&m, &pm, 1, 0);
    CHECK(p != NULL, "provider");

    CHECK(nodus_ss_provider_app_hash(p, S_H, hash, &hl, &err) == CMT_OK, "app hash");
    CHECK(hl == CMT_TMHASH_SIZE &&
          memcmp(hash, chain_at(&c, S_H + 1)->header.app_hash, hl) == 0,
          "AppHash(S) = header(S+1).AppHash");

    out = cmt_light_block_buf_new();
    CHECK(out != NULL, "buf");
    CHECK(nodus_ss_provider_commit(p, S_H, out, &err) == CMT_OK, "commit");
    CHECK(out->lb.signed_header != NULL && out->lb.signed_header->commit != NULL &&
          out->lb.signed_header->commit->height == S_H, "Commit(S) is the commit at S");
    cmt_light_block_buf_free(out);

    /* S+2 absent -> the snapshot is not accepted yet (stateprovider.go:95-107). */
    CHECK(chain_build(&shortc, S_H - 1, S_H + 1, &sp) == 0, "short chain");
    m.primary = &shortc;
    CHECK(nodus_ss_provider_app_hash(p, S_H, hash, &hl, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_ROOT && err.height == S_H + 2 &&
          err.root_code == 404, "S+2 missing");
    OK();
    nodus_ss_provider_free(p);
    chain_free(&c);
    chain_free(&shortc);
    return 0;
}

static int t_params(void)
{
    cspec_t  sp = base_spec();
    chain_t  c;
    mroot_t  m;
    mparams_t pm = {1, 0};
    nodus_ss_provider_t *p;
    cmt_state_t st;
    nodus_ss_error_t err;

    CHECK(mk_chain(&c, &sp) == 0, "chain");
    memset(&m, 0, sizeof(m));
    m.primary = &c; m.bw_lo = 1; m.bw_hi = 0;
    p = prov_new(&m, &pm, 1, 0);
    CHECK(p != NULL, "provider");

    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_PARAMS_MISMATCH && err.height == S_H + 1,
          "DV-2: other params than the header's ConsensusHash");
    CHECK(cmt_state_is_empty(&st), "nothing written on a mismatch");

    pm.mode = 2;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_PARAMS_UNAVAILABLE, "host cannot derive params");
    CHECK(cmt_state_is_empty(&st), "nothing written when unavailable");
    OK();
    nodus_ss_provider_free(p);
    chain_free(&c);
    return 0;
}

static int t_links_and_errors(void)
{
    cspec_t  sp = base_spec();
    chain_t  c;
    mroot_t  m;
    mparams_t pm = {0, 0};
    nodus_ss_provider_t *p;
    cmt_state_t st;
    nodus_ss_error_t err;
    cmt_commit_t *c4;
    uint8_t saved;

    /* (a) header(S+2) does not point at header(S+1): it is a consistent
     *     block (its own commit binds it), so ValidateBasic passes. */
    sp.bad_prev_at = S_H + 2;
    CHECK(mk_chain(&c, &sp) == 0, "chain");
    sp.bad_prev_at = -1;
    memset(&m, 0, sizeof(m));
    m.primary = &c; m.bw_lo = 1; m.bw_hi = 0;
    p = prov_new(&m, &pm, 1, 0);
    CHECK(p != NULL, "provider");
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_NOT_LINKED && err.height == S_H + 2,
          "S+2 header not linked to S+1");
    CHECK(cmt_state_is_empty(&st), "nothing written (a)");
    chain_free(&c);

    /* (b) commit(S).BlockID differs from header(S+1).LastBlockID in its part
     *     set header only (the hash is untouched, so ValidateBasic passes). */
    CHECK(mk_chain(&c, &sp) == 0, "chain b");
    c4 = &chain_at(&c, S_H)->commit;
    saved = c4->block_id.part_set_header.hash[0];
    c4->block_id.part_set_header.hash[0] = (uint8_t)(saved ^ 0x01);
    m.primary = &c;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_NOT_LINKED && err.height == S_H + 1,
          "commit(S) BlockID differs from header(S+1).LastBlockID");
    chain_free(&c);

    /* (c) header(S+1) hashes the wrong NextValidatorsHash. */
    sp.lie_next_at = S_H + 1;
    CHECK(mk_chain(&c, &sp) == 0, "chain c");
    m.primary = &c;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_NEXT_SET && err.height == S_H + 2,
          "set(S+2) is not what header(S+1) commits to");
    chain_free(&c);
    sp.lie_next_at = -1;

    /* (d) a block at the wrong height. */
    CHECK(mk_chain(&c, &sp) == 0, "chain d");
    m.primary = &c;
    m.swap_from = S_H + 1;
    m.swap_to   = S_H + 2;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_BAD_BLOCK && err.height == S_H + 1,
          "block at the wrong height");
    m.swap_from = 0;

    /* (e) the root source refuses, with ITS code (an expired manual root). */
    m.fail_height = S_H;
    m.fail_root_code = 4242;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_ROOT && err.height == S_H &&
          err.root_code == 4242, "root source failure keeps its code");
    CHECK(cmt_state_is_empty(&st), "nothing written (e)");
    m.fail_height = 0;
    OK();
    nodus_ss_provider_free(p);
    chain_free(&c);
    return 0;
}

static int t_dv11(void)
{
    cspec_t  sp = base_spec();
    cspec_t  forged = base_spec();
    cspec_t  other  = base_spec();
    chain_t  c, w_same, w_forged_prio, w_other;
    chain_t  primary_forged;
    mroot_t  m;
    mparams_t pm = {0, 0};
    nodus_ss_provider_t *p;
    cmt_state_t st;
    nodus_ss_state_info_t info;
    nodus_ss_error_t err;

    forged.prio_salt = 1000;     /* same headers, other priorities */
    other.app_salt   = 9;        /* other headers                  */
    CHECK(mk_chain(&c, &sp) == 0, "chain");
    CHECK(mk_chain(&w_same, &sp) == 0, "witness same");
    CHECK(mk_chain(&w_forged_prio, &forged) == 0, "witness forged priorities");
    CHECK(mk_chain(&w_other, &other) == 0, "witness other headers");
    CHECK(mk_chain(&primary_forged, &forged) == 0, "primary forged");
    CHECK(memcmp(chain_at(&c, S_H)->header.validators_hash,
                 chain_at(&w_forged_prio, S_H)->header.validators_hash,
                 CMT_TMHASH_SIZE) == 0,
          "priorities are not in any hash: same ValidatorsHash");

    memset(&m, 0, sizeof(m));
    m.primary = &c;
    m.bw_lo = S_H; m.bw_hi = S_H;                 /* only S came backwards */
    p = prov_new(&m, &pm, 1, 0);
    CHECK(p != NULL, "provider");

    /* (1) one agreeing witness. */
    m.wit[0] = &w_same; m.nwit = 1;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, &info, &err) == CMT_OK, "agreeing witness");
    CHECK(info.reached_backwards && info.cross_checked && info.witnesses_agreed == 1,
          "info: cross-checked by 1 witness");
    CHECK(m.witness_calls == 3, "all three heights S, S+1, S+2 were compared");

    /* (2) a primary whose priorities are forged against an honest witness. */
    m.primary = &primary_forged;
    m.witness_calls = 0;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_PRIORITIES_DIVERGE && err.index == 0 &&
          err.height == S_H, "DV-11: forged priorities from the primary caught");
    CHECK(cmt_state_is_empty(&st), "nothing written on a divergence");
    m.primary = &c;

    /* (3) the witness is the forger: the same stop (the call cannot tell who). */
    m.wit[0] = &w_forged_prio;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_PRIORITIES_DIVERGE, "a forging witness stops too");

    /* (4) a witness with another header. */
    m.wit[0] = &w_other;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_WITNESS_CONFLICT && err.index == 0 &&
          err.height == S_H, "witness holds another header");

    /* (5) silence adds nothing; with nobody else agreeing -> WITNESS_SHORT. */
    m.wit[0] = &w_same; m.wit_mode[0] = WIT_NOT_FOUND; m.nwit = 1;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_WITNESS_SHORT && err.height == S_H,
          "a silent witness is not agreement");
    m.wit_mode[0] = WIT_BAD;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_WITNESS_SHORT, "a bad witness block is not agreement");

    /* (6) two DISTINCT witnesses: silent first, agreeing second -> OK. */
    m.wit[0] = &w_same;  m.wit_mode[0] = WIT_NOT_FOUND;
    m.wit[1] = &w_same;  m.wit_mode[1] = WIT_ANSWER;
    m.nwit = 2;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, &info, &err) == CMT_OK &&
          info.witnesses_agreed == 1, "one of two witnesses answers and agrees");

    /* (7) the second witness diverges: it is named. */
    m.wit[0] = &w_same;          m.wit_mode[0] = WIT_ANSWER;
    m.wit[1] = &w_forged_prio;   m.wit_mode[1] = WIT_ANSWER;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_PRIORITIES_DIVERGE && err.index == 1,
          "the diverging witness is named");

    /* (8) backwards with NO witness at all. */
    m.nwit = 0;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_WITNESS_SHORT, "backwards walk without a witness");

    /* (9) forward walk: no witness call, even with a diverging one present. */
    m.bw_lo = 1; m.bw_hi = 0;
    m.nwit = 2; m.witness_calls = 0;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, &info, &err) == CMT_OK &&
          m.witness_calls == 0 && !info.cross_checked,
          "a forward-only walk leaves the check to the root source's detector");
    OK();
    nodus_ss_provider_free(p);
    chain_free(&c);
    chain_free(&w_same);
    chain_free(&w_forged_prio);
    chain_free(&w_other);
    chain_free(&primary_forged);
    return 0;
}

/* K25-3 under R1: S, S+1, S+2 are reached FORWARDS (no backwards flag), and
 * the R1 detector compares header hashes only, so the provider compares the
 * full ProposerPriority vector with a witness that is not the supplier. */
static int t_dv11_r1_forward(void)
{
    cspec_t  sp = base_spec();
    cspec_t  forged = base_spec();
    chain_t  c, w_same, w_forged_prio;
    mroot_t  m;
    mparams_t pm = {0, 0};
    nodus_ss_provider_t *p;
    cmt_state_t st;
    nodus_ss_state_info_t info;
    nodus_ss_error_t err;

    forged.prio_salt = 1000;     /* same headers, other priorities */
    CHECK(mk_chain(&c, &sp) == 0, "chain");
    CHECK(mk_chain(&w_same, &sp) == 0, "witness same");
    CHECK(mk_chain(&w_forged_prio, &forged) == 0, "witness forged priorities");
    memset(&m, 0, sizeof(m));
    m.primary = &c;
    m.bw_lo = 1; m.bw_hi = 0;                      /* nothing backwards    */
    g_r1_root = true;
    p = prov_new(&m, &pm, 1, 0);
    g_r1_root = false;
    CHECK(p != NULL, "provider over an R1-kind root");

    /* (1) a matching independent witness: accepted, cross-checked */
    m.wit[0] = &w_same; m.nwit = 1;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, &info, &err) == CMT_OK,
          "a matching independent witness is accepted");
    CHECK(!info.reached_backwards && info.cross_checked &&
          info.witnesses_agreed == 1 && m.witness_calls == 3,
          "all three forward heights were compared");

    /* (2) the independent witness holds another priority vector: rejected,
     * nothing written */
    m.wit[0] = &w_forged_prio; m.witness_calls = 0;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_PRIORITIES_DIVERGE && err.index == 0 &&
          err.height == S_H, "a diverging vector under R1 is rejected");
    CHECK(cmt_state_is_empty(&st), "nothing written on a divergence");

    /* (3) no independent witness at all (the supplier is the only peer):
     * the set is not adopted */
    m.nwit = 0;
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, NULL, &err) == CMT_REJECT &&
          err.code == NODUS_SS_ERR_WITNESS_SHORT,
          "no independent answer: not adopted");
    CHECK(cmt_state_is_empty(&st), "nothing written without a witness");

    /* (4) the control: the same forward walk under a MANUAL-kind root asks
     * nobody (the light client's detector covers it) */
    m.wit[0] = &w_forged_prio; m.nwit = 1; m.witness_calls = 0;
    nodus_ss_provider_free(p);
    p = prov_new(&m, &pm, 1, 0);
    CHECK(p != NULL, "provider over a manual-kind root");
    state_fresh(&st);
    CHECK(nodus_ss_provider_state(p, S_H, &st, &info, &err) == CMT_OK &&
          m.witness_calls == 0 && !info.cross_checked,
          "control: a manual root's forward walk is not re-checked here");
    OK();
    nodus_ss_provider_free(p);
    chain_free(&c);
    chain_free(&w_same);
    chain_free(&w_forged_prio);
    return 0;
}

static int t_config(void)
{
    mroot_t   m;
    mparams_t pm = {0, 0};
    nodus_ss_provider_config_t cfg;
    nodus_ss_provider_t *p = NULL;
    uint8_t   longid[CMT_PB_CHAINID_MAX + 1];

    memset(&m, 0, sizeof(m));
    memset(&cfg, 0, sizeof(cfg));
    cfg.chain_id       = (const uint8_t *)CHAIN_ID;
    cfg.chain_id_len   = strlen(CHAIN_ID);
    cfg.block_protocol = CMT_BLOCK_PROTOCOL;
    cfg.min_witnesses  = 1;
    cfg.root.ctx = &m;
    cfg.root.kind = NODUS_SS_ROOT_R1;
    cfg.root.light_block = mroot_light_block;
    cfg.root.witness_count = mroot_witness_count;
    cfg.root.witness_light_block = mroot_witness_light_block;
    cfg.consensus_params = mparams_get;
    cfg.params_ctx = &pm;

    CHECK(nodus_ss_provider_new(&cfg, &p) == CMT_OK && p != NULL, "valid config");
    nodus_ss_provider_free(p);

    cfg.min_witnesses = 0;
    CHECK(nodus_ss_provider_new(&cfg, &p) == CMT_REJECT && p == NULL, "min_witnesses 0");
    cfg.min_witnesses = 1;

    cfg.consensus_params = NULL;
    CHECK(nodus_ss_provider_new(&cfg, &p) == CMT_REJECT, "no params row");
    cfg.consensus_params = mparams_get;

    cfg.root.witness_light_block = NULL;
    CHECK(nodus_ss_provider_new(&cfg, &p) == CMT_REJECT, "no witness row");
    cfg.root.witness_light_block = mroot_witness_light_block;

    cfg.root.kind = 0;
    CHECK(nodus_ss_provider_new(&cfg, &p) == CMT_REJECT, "unknown root kind");
    cfg.root.kind = NODUS_SS_ROOT_STORED;

    memset(longid, 'x', sizeof(longid));
    cfg.chain_id     = longid;
    cfg.chain_id_len = sizeof(longid);
    CHECK(nodus_ss_provider_new(&cfg, &p) == CMT_REJECT, "overlong chain id");
    CHECK(nodus_ss_provider_new(NULL, &p) == CMT_FAULT, "NULL config");
    OK();
    return 0;
}

/* ══ the peer light-provider binding ══════════════════════════════════ */

typedef struct {
    int      fetch_calls;
    int64_t  last_height;
    int      fetch_code;      /* provider error to answer with (0 = OK)   */
    int      records;
    int      sends;
    int      record_rc;
} mpeer_t;

static int mpeer_fetch(void *ctx, int64_t height, cmt_light_block_buf_t *out,
                       cmt_light_provider_error_t *err)
{
    mpeer_t *m = (mpeer_t *)ctx;

    (void)out;
    m->fetch_calls++;
    m->last_height = height;
    if (m->fetch_code != 0) {
        err->code = m->fetch_code;
        return CMT_REJECT;
    }
    return CMT_OK;
}

static int mpeer_record(void *ctx, const cmt_pb_evidence_t *ev)
{
    mpeer_t *m = (mpeer_t *)ctx;

    (void)ev;
    m->records++;
    return m->record_rc;
}

static int mpeer_send(void *ctx, const cmt_pb_evidence_t *ev, bool *settled)
{
    mpeer_t *m = (mpeer_t *)ctx;

    (void)ev;
    m->sends++;
    *settled = false;
    return CMT_FAULT;     /* a failed send must change no result */
}

static int t_peer_provider(void)
{
    mpeer_t                  mp;
    nodus_ss_peer_t          peer;
    nodus_ss_peer_provider_t holder;
    cmt_light_provider_t     lp;
    cmt_light_provider_error_t perr;
    cmt_light_block_buf_t   *buf = cmt_light_block_buf_new();
    cmt_pb_evidence_t       *ev  = (cmt_pb_evidence_t *)calloc(1, sizeof(*ev));
    const uint8_t           *id;
    size_t                   idl = 0;

    CHECK(buf != NULL && ev != NULL, "alloc");
    memset(&mp, 0, sizeof(mp));
    memset(&peer, 0, sizeof(peer));
    peer.ctx = &mp;
    peer.fetch = mpeer_fetch;
    peer.record_evidence = mpeer_record;

    /* Without a send row the two optional HF-10 rows are NULL. */
    CHECK(nodus_ss_peer_provider_init(&holder, (const uint8_t *)CHAIN_ID,
                                      strlen(CHAIN_ID), &peer, &lp) == CMT_OK, "init");
    CHECK(lp.record_evidence == NULL && lp.send_evidence == NULL, "no send row -> no resend rows");
    CHECK(lp.chain_id(lp.ctx, &id, &idl) == CMT_OK && idl == strlen(CHAIN_ID) &&
          memcmp(id, CHAIN_ID, idl) == 0, "chain id");

    CHECK(lp.light_block(lp.ctx, -1, buf, &perr) == CMT_FAULT && mp.fetch_calls == 0,
          "negative height is the caller's error");
    CHECK(lp.light_block(lp.ctx, 0, buf, &perr) == CMT_OK && mp.fetch_calls == 1 &&
          mp.last_height == 0, "height 0 (latest) is forwarded");
    mp.fetch_code = CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND;
    CHECK(lp.light_block(lp.ctx, 9, buf, &perr) == CMT_REJECT &&
          perr.code == CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND, "peer error passes through");
    CHECK(lp.light_block(lp.ctx, 9, buf, NULL) == CMT_REJECT, "err may be NULL");

    CHECK(lp.report_evidence(lp.ctx, ev) == CMT_OK && mp.records == 1 && mp.sends == 0,
          "recorded, nothing to send with");

    /* With a send row: both rows exist; report records then sends once and
     * the failed send changes nothing. */
    peer.send_evidence = mpeer_send;
    CHECK(nodus_ss_peer_provider_init(&holder, (const uint8_t *)CHAIN_ID,
                                      strlen(CHAIN_ID), &peer, &lp) == CMT_OK, "init 2");
    CHECK(lp.record_evidence != NULL && lp.send_evidence != NULL, "resend rows set");
    mp.records = 0;
    CHECK(lp.report_evidence(lp.ctx, ev) == CMT_OK && mp.records == 1 && mp.sends == 1,
          "recorded then sent once; the send's failure is ignored");

    /* A failed record is the result: it must not be swallowed. */
    mp.record_rc = CMT_FAULT;
    CHECK(lp.report_evidence(lp.ctx, ev) == CMT_FAULT, "a failed record is returned");

    /* Required rows. */
    peer.record_evidence = NULL;
    CHECK(nodus_ss_peer_provider_init(&holder, (const uint8_t *)CHAIN_ID,
                                      strlen(CHAIN_ID), &peer, &lp) == CMT_FAULT,
          "no record row refused");
    peer.record_evidence = mpeer_record;
    peer.fetch = NULL;
    CHECK(nodus_ss_peer_provider_init(&holder, (const uint8_t *)CHAIN_ID,
                                      strlen(CHAIN_ID), &peer, &lp) == CMT_FAULT,
          "no fetch row refused");
    peer.fetch = mpeer_fetch;
    CHECK(nodus_ss_peer_provider_init(&holder, (const uint8_t *)CHAIN_ID, 0,
                                      &peer, &lp) == CMT_REJECT, "empty chain id");
    OK();
    cmt_light_block_buf_free(buf);
    free(ev);
    return 0;
}

int main(void)
{
    g_storage = (cmt_state_storage_t *)calloc(1, sizeof(*g_storage));
    if (g_storage == NULL || fixtures_init() != 0) {
        fprintf(stderr, "fixture setup failed\n");
        return 1;
    }
    if (t_mapping(0) != 0 || t_mapping(7) != 0 || t_initial_height_kept() != 0 ||
        t_app_hash_and_commit() != 0 || t_params() != 0 ||
        t_links_and_errors() != 0 || t_dv11() != 0 ||
        t_dv11_r1_forward() != 0 || t_config() != 0 ||
        t_peer_provider() != 0) {
        free(g_storage);
        return 1;
    }
    free(g_storage);
    printf("test_ss_provider: %d check groups passed\n", g_checks);
    return 0;
}
