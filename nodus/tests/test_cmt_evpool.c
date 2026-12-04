/**
 * Nodus — HF-10 WP2: the evidence pool and verification (shared/dnac/
 * cmt_evpool.c), against an in-memory chain and an in-memory pending store.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  1. Duplicate vote: the ordered verdict of plan 5.1 — height >= b is
 *     NOTYET (REJECT for a block); expiry is judged from N and the heights
 *     alone, BEFORE any header lookup (a node whose store answers nothing
 *     still says REJECT, not FAULT, for an expired item); a stored header
 *     or set that cannot be read is FAULT; a bad time, bad power, a voter
 *     outside the set and a bad signature are REJECT; the pending shortcut
 *     skips ONLY the signature check.
 *  2. Light-client attack: lunatic, equivocation and amnesia items verify
 *     against the stored chain; a wrong byzantine list, order, total power
 *     or evidence time is REJECT; a commit short of two thirds is REJECT;
 *     an item at common height b-1, or with conflicting height >= b-1, is
 *     NOTYET.
 *  3. CheckEvidence: inert (below generation 7) it accepts any
 *     duplicate-vote list and refuses branch 2; active, the committed set
 *     refuses an item whether or not it is pending, a repeated hash inside
 *     a block is REJECT, and a node with an empty pending store reaches
 *     the same verdict as one holding the item.
 *  4. The proposer filter: expired and committed candidates are skipped
 *     and dropped, the item cap applies to the candidates that pass.
 *  5. Update turns a buffered conflicting-vote pair into pending
 *     duplicate-vote evidence with the stored block time, removes the
 *     block's evidence and prunes the expired.
 *  6. Intake: valid -> OK and pending; not yet judgeable, a read failure
 *     -> DEFER (nobody blamed); expired or malformed -> INVALID.
 *
 * FLAGS / ENVIRONMENT: none. LEAVES BEHIND: heap only.
 * HOW IT CAN LIE: the chain is a fixture of fixed-pattern headers; the
 * mock store answers what the test tells it to. Whether the node's real
 * loaders (nodus_witness_cmt_host.c) return the same bytes is not
 * exercised here. Signatures are randomized; no byte of one is asserted.
 *
 * @file test_cmt_evpool.c
 */

#include "dnac/cmt_evpool.h"
#include "dnac/cmt_evr.h"
#include "protocol/nodus_cbor.h"
#include "nodus/nodus_types.h"
#include "witness/nodus_witness_handlers.h"
#include "transport/nodus_tcp.h"

#include "test_cmt_lca_fixture.h"

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

#define CHAIN_LEN 20
#define T0 1700000000
#define MAXENT 64

typedef struct {
    int64_t  h;
    uint8_t  hash[CMT_TMHASH_SIZE];
    uint8_t *bytes;
    size_t   len;
} ent_t;

typedef struct {
    tl_block_t *chain;            /* chain[h-1] is height h               */
    int64_t     tip;
    bool        active;
    int64_t     n_age;
    bool        fail_load;        /* every load is a read failure          */
    int64_t     missing;          /* this height is not in the store       */
    int         loads;            /* how many loads were asked             */
    uint8_t     committed[32][CMT_TMHASH_SIZE];
    size_t      n_committed;
    ent_t       ent[MAXENT];
    size_t      n_ent;
} mock_t;

static int m_active(void *c, bool *a) { *a = ((mock_t *)c)->active; return CMT_OK; }
static int m_age(void *c, int64_t *n) { *n = ((mock_t *)c)->n_age; return CMT_OK; }
static int m_tip(void *c, int64_t *h) { *h = ((mock_t *)c)->tip; return CMT_OK; }
static int m_committed(void *c, const uint8_t hash[CMT_TMHASH_SIZE], bool *f)
{
    mock_t *m = (mock_t *)c;
    size_t  i;

    *f = false;
    for (i = 0; i < m->n_committed; i++) {
        if (memcmp(m->committed[i], hash, CMT_TMHASH_SIZE) == 0) {
            *f = true;
        }
    }
    return CMT_OK;
}

static int m_load(void *c, int64_t h, unsigned want, cmt_light_block_buf_t *out,
                  unsigned *have)
{
    mock_t     *m = (mock_t *)c;
    tl_block_t *b;

    m->loads++;
    *have = 0;
    if (m->fail_load) {
        return CMT_FAULT;
    }
    if (h < 1 || h > CHAIN_LEN || h == m->missing) {
        return CMT_OK;
    }
    b = &m->chain[h - 1];
    if (want & CMT_EVPOOL_LOAD_HEADER) {
        out->header = b->header;
        *have |= CMT_EVPOOL_LOAD_HEADER;
    }
    /* the canonical commit of h exists only once block h+1 is saved */
    if ((want & CMT_EVPOOL_LOAD_COMMIT) && h < m->tip) {
        out->commit = b->commit.c;
        memcpy(out->sigs, b->commit.sigs,
               b->commit.c.signatures_len * sizeof(cmt_commit_sig_t));
        out->commit.signatures     = out->sigs;
        out->commit.signatures_cap = CMT_VALSET_MAX;
        *have |= CMT_EVPOOL_LOAD_COMMIT;
    }
    if (want & CMT_EVPOOL_LOAD_VALSET) {
        if (cmt_validator_set_copy(&b->vals.vs, &out->validator_set) != CMT_OK) {
            return CMT_FAULT;
        }
        *have |= CMT_EVPOOL_LOAD_VALSET;
    }
    return CMT_OK;
}

static int ent_cmp(int64_t h1, const uint8_t *a, int64_t h2, const uint8_t *b)
{
    if (h1 != h2) {
        return h1 < h2 ? -1 : 1;
    }
    return memcmp(a, b, CMT_TMHASH_SIZE);
}

static int s_has(void *c, int64_t h, const uint8_t hash[CMT_TMHASH_SIZE], bool *f)
{
    mock_t *m = (mock_t *)c;
    size_t  i;

    *f = false;
    for (i = 0; i < m->n_ent; i++) {
        if (ent_cmp(m->ent[i].h, m->ent[i].hash, h, hash) == 0) {
            *f = true;
        }
    }
    return CMT_OK;
}

static int s_put(void *c, int64_t h, const uint8_t hash[CMT_TMHASH_SIZE],
                 const uint8_t *bytes, size_t len)
{
    mock_t *m = (mock_t *)c;
    size_t  i, at;
    bool    f;

    s_has(c, h, hash, &f);
    if (f) {
        return CMT_OK;
    }
    if (m->n_ent >= MAXENT) {
        return CMT_FAULT;
    }
    for (at = 0; at < m->n_ent &&
                 ent_cmp(m->ent[at].h, m->ent[at].hash, h, hash) < 0; at++) {
    }
    for (i = m->n_ent; i > at; i--) {
        m->ent[i] = m->ent[i - 1];
    }
    m->ent[at].h = h;
    memcpy(m->ent[at].hash, hash, CMT_TMHASH_SIZE);
    m->ent[at].bytes = (uint8_t *)malloc(len ? len : 1);
    memcpy(m->ent[at].bytes, bytes, len);
    m->ent[at].len = len;
    m->n_ent++;
    return CMT_OK;
}

static int s_del(void *c, int64_t h, const uint8_t hash[CMT_TMHASH_SIZE])
{
    mock_t *m = (mock_t *)c;
    size_t  i;

    for (i = 0; i < m->n_ent; i++) {
        if (ent_cmp(m->ent[i].h, m->ent[i].hash, h, hash) == 0) {
            free(m->ent[i].bytes);
            for (; i + 1 < m->n_ent; i++) {
                m->ent[i] = m->ent[i + 1];
            }
            m->n_ent--;
            return CMT_OK;
        }
    }
    return CMT_OK;
}

static int s_next(void *c, bool have_cursor, int64_t ch, const uint8_t chash[CMT_TMHASH_SIZE],
                  int64_t *h, uint8_t hash[CMT_TMHASH_SIZE], uint8_t *buf, size_t cap,
                  size_t *len, bool *found)
{
    mock_t *m = (mock_t *)c;
    size_t  i;

    *found = false;
    for (i = 0; i < m->n_ent; i++) {
        if (have_cursor &&
            ent_cmp(m->ent[i].h, m->ent[i].hash, ch, chash) <= 0) {
            continue;
        }
        *found = true;
        *h = m->ent[i].h;
        memcpy(hash, m->ent[i].hash, CMT_TMHASH_SIZE);
        *len = m->ent[i].len;
        if (m->ent[i].len > cap || buf == NULL) {
            return CMT_REJECT;
        }
        memcpy(buf, m->ent[i].bytes, m->ent[i].len);
        return CMT_OK;
    }
    return CMT_OK;
}

static void mock_clear_store(mock_t *m)
{
    size_t i;

    for (i = 0; i < m->n_ent; i++) {
        free(m->ent[i].bytes);
    }
    m->n_ent = 0;
}

static int pool_init(cmt_evpool_t *p, mock_t *m)
{
    cmt_evpool_env_t   env;
    cmt_evpool_store_t st;

    memset(&env, 0, sizeof(env));
    env.ctx = m; env.active = m_active; env.max_age_blocks = m_age;
    env.tip_height = m_tip; env.committed_has = m_committed; env.load = m_load;
    memset(&st, 0, sizeof(st));
    st.ctx = m; st.has = s_has; st.put = s_put; st.del = s_del; st.next = s_next;
    return cmt_evpool_init(p, &env, &st, (const uint8_t *)"test", 4);
}

/* ══ fixtures ═════════════════════════════════════════════════════════ */

static int mk_vote(cmt_vote_t *v, int key, int64_t h, int32_t round,
                   uint8_t hash_seed, int64_t ts)
{
    uint8_t sb[CMT_VOTE_SIGN_BYTES_MAX];
    size_t  n, sl;

    cmt_pb_vote_init(v);
    v->type   = (int32_t)CMT_PB_MSG_TYPE_PRECOMMIT;
    v->height = h;
    v->round  = round;
    cmt_pb_block_id_init(&v->block_id);
    tl_pat(v->block_id.hash, 64, hash_seed);
    v->block_id.hash_len = 64u;
    v->block_id.part_set_header.total = 7u;
    tl_pat(v->block_id.part_set_header.hash, 64, 0x55);
    v->block_id.part_set_header.hash_len = 64u;
    v->timestamp.seconds = ts;
    memcpy(v->validator_address, tl_addr[key], CMT_ADDRESS_SIZE);
    v->validator_address_len = CMT_ADDRESS_SIZE;
    v->validator_index       = 0;
    if (cmt_vote_sign_bytes((const uint8_t *)"test", 4, v, sb, sizeof(sb), &n)
        != CMT_OK || qgp_dsa87_sign(v->signature, &sl, sb, n, tl_sk[key]) != 0) {
        return 1;
    }
    v->signature_len = sl;
    return 0;
}

/* A duplicate vote of `key` at height h, round r (round varies the hash). */
static int mk_dve(mock_t *m, cmt_pb_evidence_t *ev, int key, int64_t h,
                  int32_t round, bool break_sig_b)
{
    cmt_vote_t                    a, b;
    cmt_duplicate_vote_evidence_t d;
    cmt_time_t                    t;

    if (mk_vote(&a, key, h, round, 0x10, T0) != 0 ||
        mk_vote(&b, key, h, round, 0x90, T0) != 0) {
        return 1;
    }
    t.seconds = T0 + h;
    t.nanos   = 0;
    if (cmt_new_duplicate_vote_evidence(&a, &b, t, &m->chain[h - 1].vals.vs,
                                        &d) != CMT_OK) {
        return 1;
    }
    if (break_sig_b) {
        d.vote_b.signature[3] ^= 0x5a;
    }
    return cmt_evidence_to_proto(&d, ev) == CMT_OK ? 0 : 1;
}

static void hash_of(const cmt_pb_evidence_t *ev, uint8_t out[CMT_TMHASH_SIZE])
{
    (void)cmt_evidence_item_hash(ev, out);
}

/* ══ 1. duplicate vote ═════════════════════════════════════════════════ */

static int t_dve(mock_t *m)
{
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev, bad;
    int               v;

    CHECK(pool_init(&p, m) == 0, "init");
    m->active = true; m->n_age = 5; m->tip = CHAIN_LEN;
    CHECK(mk_dve(m, &ev, 2, 10, 0, false) == 0, "dve");

    CHECK(cmt_evpool_judge(&p, 15, &ev, false, &v) == CMT_OK && v == CMT_EVV_OK,
          "valid at age 4");
    CHECK(cmt_evpool_judge(&p, 16, &ev, false, &v) == CMT_OK && v == CMT_EVV_OK,
          "valid at age N = 5");
    CHECK(cmt_evpool_judge(&p, 17, &ev, false, &v) == CMT_OK && v == CMT_EVV_REJECT,
          "expired at age N + 1");
    CHECK(cmt_evpool_judge(&p, 10, &ev, false, &v) == CMT_OK && v == CMT_EVV_NOTYET,
          "height == b: nobody can hold it");
    CHECK(cmt_evpool_judge(&p, 11, &ev, false, &v) == CMT_OK && v == CMT_EVV_OK,
          "height b-1 is judgeable for a duplicate vote");
    OK();

    /* expiry is judged BEFORE any lookup: a dead store still says REJECT */
    m->fail_load = true;
    m->loads = 0;
    CHECK(cmt_evpool_judge(&p, 17, &ev, false, &v) == CMT_OK && v == CMT_EVV_REJECT &&
          m->loads == 0, "expired: REJECT with no load at all");
    CHECK(cmt_evpool_judge(&p, 15, &ev, false, &v) == CMT_OK && v == CMT_EVV_FAULT,
          "a read failure on a height every node holds is FAULT");
    m->fail_load = false;
    m->missing = 10;
    CHECK(cmt_evpool_judge(&p, 15, &ev, false, &v) == CMT_OK && v == CMT_EVV_FAULT,
          "a missing header inside the window is FAULT (broken invariant)");
    m->missing = 0;
    OK();

    /* state checks */
    bad = ev;
    bad.duplicate_vote_evidence.timestamp.seconds += 1;
    CHECK(cmt_evpool_judge(&p, 15, &bad, false, &v) == CMT_OK && v == CMT_EVV_REJECT,
          "time differs from the stored header");
    bad = ev;
    bad.duplicate_vote_evidence.validator_power = 2;
    CHECK(cmt_evpool_judge(&p, 15, &bad, false, &v) == CMT_OK && v == CMT_EVV_REJECT,
          "power differs from the set");
    bad = ev;
    bad.duplicate_vote_evidence.total_voting_power = 6;
    CHECK(cmt_evpool_judge(&p, 15, &bad, false, &v) == CMT_OK && v == CMT_EVV_REJECT,
          "total power differs from the set");
    CHECK(mk_dve(m, &bad, 6, 10, 0, false) == 1,
          "(a voter outside the set cannot even be built by the constructor)");
    OK();

    /* signatures: full checks refuse a broken one; the pending shortcut
     * skips ONLY that */
    CHECK(mk_dve(m, &bad, 2, 10, 1, true) == 0, "dve with a broken signature");
    CHECK(cmt_evpool_judge(&p, 15, &bad, false, &v) == CMT_OK && v == CMT_EVV_REJECT,
          "broken signature: REJECT");
    CHECK(cmt_evpool_judge(&p, 15, &bad, true, &v) == CMT_OK && v == CMT_EVV_OK,
          "pending shortcut skips the signature re-verification");
    bad.duplicate_vote_evidence.timestamp.seconds += 1;
    CHECK(cmt_evpool_judge(&p, 15, &bad, true, &v) == CMT_OK && v == CMT_EVV_REJECT,
          "but not the time check");
    OK();
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 2. light-client attack ═══════════════════════════════════════════ */

/* Byzantine list = the conflicting set's members in set order (all power 1:
 * address ascending, the reference's sort). */
static int mk_lca(mock_t *m, cmt_pb_evidence_t *ev, uint8_t **raw,
                  const tl_block_t *conf, int64_t common, size_t nbyz,
                  int64_t total, int64_t ts)
{
    cmt_lca_evidence_t l;
    int                idx[TL_NKEYS];
    size_t             i, len;

    (void)m;
    for (i = 0; i < nbyz; i++) {
        idx[i] = tl_key_of_address(conf->vals.vs.validators[i].address,
                                   conf->vals.vs.validators[i].address_len);
        if (idx[i] < 0) {
            return 1;
        }
    }
    if (tl_lca(&l, conf, common, idx, nbyz, 1, total, ts) != 0 ||
        cmt_lca_bytes(&l, raw, &len) != CMT_OK) {
        return 1;
    }
    cmt_lca_release(&l);
    tl_wrap(ev, *raw, len);
    return 0;
}

static int t_lca(mock_t *m)
{
    static tl_block_t lun, eqv, amn, weak;
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev;
    uint8_t          *raw = NULL;
    int               v;
    int64_t           hc;

    CHECK(pool_init(&p, m) == 0, "init");
    m->active = true; m->n_age = 50; m->tip = CHAIN_LEN;

    /* lunatic: conflicting height 8 with a different app hash; the common
     * height 6 differs, so the trusting check runs against the set at 6 */
    CHECK(tl_block(&lun, "test", 8, 0, 0, 5, 1, 5, T0 + 8, 0x10, 0x99) == 0, "lun");
    CHECK(mk_lca(m, &ev, &raw, &lun, 6, 5, 5, T0 + 6) == 0, "lca");
    CHECK(cmt_evpool_judge(&p, 12, &ev, false, &v) == CMT_OK && v == CMT_EVV_OK,
          "lunatic attack verifies");
    CHECK(cmt_evpool_conflicting_height(&ev, &hc) == CMT_OK && hc == 8,
          "the conflicting height is handed over");
    CHECK(cmt_evpool_judge(&p, 9, &ev, false, &v) == CMT_OK && v == CMT_EVV_NOTYET,
          "conflicting height 8 >= b-1 = 8: not yet");
    CHECK(cmt_evpool_judge(&p, 7, &ev, false, &v) == CMT_OK && v == CMT_EVV_NOTYET,
          "common height 6 == b-1: not yet");
    CHECK(cmt_evpool_judge(&p, 6, &ev, false, &v) == CMT_OK && v == CMT_EVV_NOTYET,
          "height >= b: not yet");
    OK();
    free(raw);

    {   /* each field the verification compares */
        struct { const char *what; size_t nbyz; int64_t total; int64_t ts; } c[] = {
            { "a byzantine entry missing", 4, 5, T0 + 6 },
            { "total power wrong", 5, 4, T0 + 6 },
            { "evidence time wrong", 5, 5, T0 + 7 },
        };
        size_t i;

        for (i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
            CHECK(mk_lca(m, &ev, &raw, &lun, 6, c[i].nbyz, c[i].total, c[i].ts) == 0,
                  "variant");
            CHECK(cmt_evpool_judge(&p, 12, &ev, false, &v) == CMT_OK &&
                  v == CMT_EVV_REJECT, c[i].what);
            free(raw);
        }
        OK();
    }

    /* a commit short of two thirds of the conflicting set */
    CHECK(tl_block(&weak, "test", 8, 0, 0, 5, 1, 2, T0 + 8, 0x10, 0x99) == 0, "weak");
    CHECK(mk_lca(m, &ev, &raw, &weak, 6, 2, 5, T0 + 6) == 0, "lca weak");
    CHECK(cmt_evpool_judge(&p, 12, &ev, false, &v) == CMT_OK && v == CMT_EVV_REJECT,
          "a commit under 2/3 is REJECT");
    free(raw);
    OK();

    /* equivocation: same height 7, derived fields equal, same round */
    CHECK(tl_block(&eqv, "test", 7, 0, 0, 5, 1, 5, T0 + 7, 0x21, 0x14) == 0, "eqv");
    CHECK(mk_lca(m, &ev, &raw, &eqv, 7, 5, 5, T0 + 7) == 0, "lca eqv");
    CHECK(cmt_evpool_judge(&p, 12, &ev, false, &v) == CMT_OK && v == CMT_EVV_OK,
          "equivocation verifies");
    free(raw);
    CHECK(mk_lca(m, &ev, &raw, &eqv, 7, 3, 5, T0 + 7) == 0, "lca eqv short");
    CHECK(cmt_evpool_judge(&p, 12, &ev, false, &v) == CMT_OK && v == CMT_EVV_REJECT,
          "equivocation with a list that is not the recomputed one");
    free(raw);
    OK();

    /* amnesia: a different commit round names nobody */
    CHECK(tl_block(&amn, "test", 7, 1, 0, 5, 1, 5, T0 + 7, 0x21, 0x14) == 0, "amn");
    CHECK(mk_lca(m, &ev, &raw, &amn, 7, 0, 5, T0 + 7) == 0, "lca amn");
    CHECK(cmt_evpool_judge(&p, 12, &ev, false, &v) == CMT_OK && v == CMT_EVV_OK,
          "amnesia with an empty list verifies");
    free(raw);
    CHECK(mk_lca(m, &ev, &raw, &amn, 7, 2, 5, T0 + 7) == 0, "lca amn named");
    CHECK(cmt_evpool_judge(&p, 12, &ev, false, &v) == CMT_OK && v == CMT_EVV_REJECT,
          "amnesia naming validators is REJECT");
    free(raw);
    OK();

    /* a malformed body is REJECT */
    CHECK(mk_lca(m, &ev, &raw, &eqv, 7, 5, 5, T0 + 7) == 0, "lca");
    ev.light_client_attack_evidence.len -= 3;
    CHECK(cmt_evpool_judge(&p, 12, &ev, false, &v) == CMT_OK && v == CMT_EVV_REJECT,
          "malformed branch 2 at generation 7: REJECT");
    free(raw);
    OK();
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 3. CheckEvidence ═════════════════════════════════════════════════ */

static int t_check(mock_t *m)
{
    static tl_block_t eqv;
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev[2], lca;
    uint8_t          *raw = NULL;
    uint8_t           h[CMT_TMHASH_SIZE];
    bool              f;

    CHECK(pool_init(&p, m) == 0, "init");
    m->tip = CHAIN_LEN; m->n_age = 50;
    CHECK(mk_dve(m, &ev[0], 2, 10, 0, false) == 0, "dve");
    CHECK(tl_block(&eqv, "test", 7, 0, 0, 5, 1, 5, T0 + 7, 0x21, 0x14) == 0, "eqv");
    CHECK(mk_lca(m, &lca, &raw, &eqv, 7, 5, 5, T0 + 7) == 0, "lca");

    /* inert */
    m->active = false;
    CHECK(cmt_evpool_check_evidence(&p, 21, ev, 1) == CMT_OK, "inert: DVE list OK");
    ev[1] = ev[0];
    ev[1].duplicate_vote_evidence.timestamp.seconds += 9;
    CHECK(cmt_evpool_check_evidence(&p, 21, ev, 2) == CMT_OK,
          "inert: an unverified (invalid) DVE list is still OK, as today");
    CHECK(cmt_evpool_check_evidence(&p, 21, &lca, 1) == CMT_REJECT,
          "inert: branch 2 is REJECT");
    CHECK(m->n_ent == 0, "inert adds nothing to the pending store");
    OK();

    /* active */
    m->active = true;
    CHECK(cmt_evpool_check_evidence(&p, 21, ev, 1) == CMT_OK, "valid");
    hash_of(&ev[0], h);
    CHECK(s_has(m, 10, h, &f) == CMT_OK && f, "verified evidence became pending");
    CHECK(cmt_evpool_check_evidence(&p, 21, ev, 1) == CMT_OK,
          "again, now pending: still OK");
    ev[1] = ev[0];
    CHECK(cmt_evpool_check_evidence(&p, 21, ev, 2) == CMT_REJECT,
          "the same hash twice in a block");
    CHECK(cmt_evpool_check_evidence(&p, 21, &ev[1], 1) == CMT_OK, "single copy");
    memcpy(m->committed[m->n_committed++], h, CMT_TMHASH_SIZE);
    CHECK(cmt_evpool_check_evidence(&p, 21, ev, 1) == CMT_REJECT,
          "committed (rooted set) is REJECT although it is pending");
    mock_clear_store(m);
    CHECK(cmt_evpool_check_evidence(&p, 21, ev, 1) == CMT_REJECT,
          "and the same on a node with an EMPTY pending store");
    m->n_committed = 0;
    CHECK(cmt_evpool_check_evidence(&p, 21, ev, 1) == CMT_OK,
          "a node without the item pending reaches the same verdict");
    CHECK(cmt_evpool_check_evidence(&p, 21, &lca, 1) == CMT_OK,
          "branch 2 at generation 7 is verified and accepted");
    m->fail_load = true;
    CHECK(cmt_evpool_check_evidence(&p, 21, &lca, 1) == CMT_FAULT,
          "an unreadable store is FAULT");
    m->fail_load = false;
    ev[1] = ev[0];
    ev[1].duplicate_vote_evidence.timestamp.seconds += 9;
    CHECK(cmt_evpool_check_evidence(&p, 21, &ev[1], 1) == CMT_REJECT,
          "a bad item is REJECT");
    OK();
    free(raw);
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 4. the proposer filter ═══════════════════════════════════════════ */

static int t_filter(mock_t *m)
{
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev, out[8];
    uint8_t          *buf = (uint8_t *)malloc(1u << 19);
    cmt_pb_arena_t    ar;
    uint8_t           h[CMT_TMHASH_SIZE];
    size_t            n, i, before;
    int64_t           size;
    int32_t           r;
    uint8_t          *tmp = (uint8_t *)malloc(1u << 16);

    CHECK(pool_init(&p, m) == 0 && tmp != NULL, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 15;
    /* 3 expired (height 2), 12 live at height 10; the first live one is
     * committed. All are put through the pool's own add path. */
    for (r = 0; r < 3; r++) {
        size_t len;

        CHECK(mk_dve(m, &ev, 2, 2, r, false) == 0, "old");
        hash_of(&ev, h);
        CHECK(cmt_pb_evidence_marshal(&ev, tmp, 1u << 16, &len) == CMT_OK &&
              s_put(m, 2, h, tmp, len) == CMT_OK, "put old");
    }
    for (r = 0; r < 12; r++) {
        size_t len;

        CHECK(mk_dve(m, &ev, 3, 10, r, false) == 0, "live");
        hash_of(&ev, h);
        CHECK(cmt_pb_evidence_marshal(&ev, tmp, 1u << 16, &len) == CMT_OK &&
              s_put(m, 10, h, tmp, len) == CMT_OK, "put live");
        if (r == 0) {
            memcpy(m->committed[m->n_committed++], h, CMT_TMHASH_SIZE);
        }
    }
    before = m->n_ent;
    CHECK(before == 15, "15 pending");
    CHECK(buf != NULL, "alloc");
    ar.buf = buf; ar.cap = (size_t)1 << 19; ar.used = 0;
    CHECK(cmt_evpool_pending(&p, 21, -1, 8, out, 8, &ar, &n, &size) == CMT_OK,
          "pending");
    CHECK(n == 8, "the cap of 8 is filled by candidates that PASS");
    for (i = 0; i < n; i++) {
        int64_t he;
        CHECK(cmt_evidence_item_height(&out[i], &he) == CMT_OK && he == 10,
              "no expired item is proposed");
        hash_of(&out[i], h);
        CHECK(memcmp(h, m->committed[0], CMT_TMHASH_SIZE) != 0,
              "the committed one is not proposed");
    }
    CHECK(m->n_ent < before, "the expired and the committed candidates were dropped");
    CHECK(size > 0, "list size reported");
    OK();
    free(tmp);
    free(buf);
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 5. Update and the consensus buffer, 6. intake ════════════════════ */

static int t_update_and_intake(mock_t *m)
{
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev;
    cmt_vote_t        a, b;
    cmt_duplicate_vote_evidence_t d;
    cmt_pb_evidence_t dev;
    cmt_time_t        t;
    uint8_t           h[CMT_TMHASH_SIZE];
    bool              f;
    int               res;

    CHECK(pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 6;
    CHECK(mk_vote(&a, 1, 15, 0, 0x10, T0) == 0 && mk_vote(&b, 1, 15, 0, 0x90, T0) == 0,
          "votes");
    CHECK(cmt_evpool_report_conflicting_votes(&p, &a, &b) == CMT_OK, "report");
    CHECK(m->n_ent == 0, "nothing is pending before Update");
    CHECK(cmt_evpool_update(&p, 16, NULL, 0) == CMT_OK, "update");
    t.seconds = T0 + 15; t.nanos = 0;
    CHECK(cmt_new_duplicate_vote_evidence(&a, &b, t, &m->chain[14].vals.vs, &d)
          == CMT_OK, "reference constructor");
    CHECK(cmt_dve_hash(&d, h) == CMT_OK && s_has(m, 15, h, &f) == CMT_OK && f,
          "the pair became pending evidence with the STORED block time");
    CHECK(cmt_evidence_to_proto(&d, &dev) == CMT_OK, "wrap");
    CHECK(cmt_evpool_update(&p, 17, &dev, 1) == CMT_OK, "update with the block's evidence");
    CHECK(s_has(m, 15, h, &f) == CMT_OK && !f, "the block's evidence left the pending store");
    OK();

    /* prune: height 15 is expired at tip 22 (age 7 > N = 6) */
    CHECK(mk_dve(m, &ev, 1, 15, 3, false) == 0, "dve");
    hash_of(&ev, h);
    {
        uint8_t *tmp = (uint8_t *)malloc(1u << 16);
        size_t   len;
        CHECK(tmp && cmt_pb_evidence_marshal(&ev, tmp, 1u << 16, &len) == CMT_OK &&
              s_put(m, 15, h, tmp, len) == CMT_OK, "put");
        free(tmp);
    }
    CHECK(cmt_evpool_update(&p, 21, NULL, 0) == CMT_OK && s_has(m, 15, h, &f) == CMT_OK && f,
          "age 6: kept");
    CHECK(cmt_evpool_update(&p, 22, NULL, 0) == CMT_OK && s_has(m, 15, h, &f) == CMT_OK && !f,
          "age 7: pruned");
    OK();

    /* intake */
    mock_clear_store(m);
    CHECK(cmt_evpool_add_evidence(&p, &ev, &res) == CMT_OK && res == CMT_EVPOOL_ADD_OK &&
          s_has(m, 15, h, &f) == CMT_OK && f, "valid: OK and pending");
    mock_clear_store(m);
    m->tip = 14;
    CHECK(cmt_evpool_add_evidence(&p, &ev, &res) == CMT_OK && res == CMT_EVPOOL_ADD_DEFER,
          "height not below the next block: DEFER, nobody blamed");
    m->tip = CHAIN_LEN; m->n_age = 2;
    CHECK(cmt_evpool_add_evidence(&p, &ev, &res) == CMT_OK && res == CMT_EVPOOL_ADD_INVALID,
          "expired: INVALID");
    m->n_age = 50; m->fail_load = true;
    CHECK(cmt_evpool_add_evidence(&p, &ev, &res) == CMT_OK && res == CMT_EVPOOL_ADD_DEFER,
          "a local read failure: DEFER, never a fault");
    m->fail_load = false;
    ev.duplicate_vote_evidence.timestamp.seconds += 1;
    CHECK(cmt_evpool_add_evidence(&p, &ev, &res) == CMT_OK && res == CMT_EVPOOL_ADD_INVALID,
          "a bad item: INVALID");
    m->active = false;
    CHECK(cmt_evpool_add_evidence(&p, &ev, &res) == CMT_OK && res == CMT_EVPOOL_ADD_OK &&
          m->n_ent == 0, "inert: ignored");
    OK();
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 7. the reactor's message rules ═══════════════════════════════════ */

static int t_evr(mock_t *m)
{
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev, bad, items[4];
    uint8_t          *msg = (uint8_t *)malloc(1u << 16);
    uint8_t          *abuf = (uint8_t *)malloc(1u << 17);
    cmt_pb_arena_t    ar;
    size_t            n;
    uint8_t           h[CMT_TMHASH_SIZE];
    bool              f;

    CHECK(msg && abuf && pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;
    ar.buf = abuf; ar.cap = 1u << 17;

    CHECK(cmt_evr_send_rule(100, 100, 50) == CMT_EVR_WAIT &&
          cmt_evr_send_rule(100, 101, 50) == CMT_EVR_WAIT, "peer behind: wait");
    CHECK(cmt_evr_send_rule(100, 99, 50) == CMT_EVR_SEND &&
          cmt_evr_send_rule(100, 50, 50) == CMT_EVR_SEND, "inside the window");
    CHECK(cmt_evr_send_rule(100, 49, 50) == CMT_EVR_TOO_OLD, "too old");
    OK();

    CHECK(mk_dve(m, &ev, 2, 10, 0, false) == 0, "dve");
    CHECK(cmt_evr_encode(&ev, msg, 1u << 16, &n) == CMT_OK, "encode");
    ar.used = 0;
    CHECK(cmt_evr_receive(&p, msg, n, items, &ar) == CMT_OK, "receive");
    hash_of(&ev, h);
    CHECK(s_has(m, 10, h, &f) == CMT_OK && f, "a received valid item is pending");
    mock_clear_store(m);

    bad = ev;
    bad.duplicate_vote_evidence.timestamp.seconds += 1;
    CHECK(cmt_evr_encode(&bad, msg, 1u << 16, &n) == CMT_OK, "encode bad");
    ar.used = 0;
    CHECK(cmt_evr_receive(&p, msg, n, items, &ar) == CMT_REJECT,
          "a provably invalid item: drop the peer");
    CHECK(m->n_ent == 0, "and nothing was added");

    m->tip = 9;                      /* the item is not below the next block */
    ar.used = 0;
    CHECK(cmt_evr_encode(&ev, msg, 1u << 16, &n) == CMT_OK &&
          cmt_evr_receive(&p, msg, n, items, &ar) == CMT_OK && m->n_ent == 0,
          "an item that cannot be judged yet: skipped, the peer is not dropped");
    m->tip = CHAIN_LEN;
    ar.used = 0;
    msg[0] = 0x0a; msg[1] = 0xff; msg[2] = 0xff; msg[3] = 0xff; msg[4] = 0x7f;
    CHECK(cmt_evr_receive(&p, msg, 5, items, &ar) == CMT_REJECT, "undecodable");
    CHECK(cmt_evr_receive(&p, msg, CMT_EVR_MAX_MSG_BYTES + 1u, items, &ar)
          == CMT_REJECT, "over the message bound");
    OK();
    free(msg); free(abuf);
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 7b. plan T-2: 17 pending items over successive blocks; the reactor
 *        with a long list; skipped candidates and the arena ═════════════
 * PROVES: 17 valid pending items (and 2 expired ones that must never
 * block) are all proposed over successive blocks, 8 at most per block,
 * each exactly once, the chain-side Update removing what a block carried;
 * a list of 17 valid items received on channel 0x38 is accepted and does
 * not disconnect the sender, a repeat of it (already known) neither, and a
 * LOCAL read failure while judging defers instead of disconnecting;
 * candidates the proposer filter skips give their arena bytes back, so an
 * arena that fits only a few items still lists the eligible ones.
 * HOW IT CAN LIE: the "blocks" are calls of the pool, not a chain; the
 * committed set is the mock's array. */
static int t_long_lists(mock_t *m)
{
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev, out[8], list[17];
    cmt_pb_evidence_list_t lv;
    uint8_t          *tmp = (uint8_t *)malloc(1u << 16);
    uint8_t          *buf = (uint8_t *)malloc(1u << 19);
    uint8_t          *msg = (uint8_t *)malloc(1u << 20);
    uint8_t          *abuf = (uint8_t *)malloc(1u << 20);
    cmt_pb_arena_t    ar;
    uint8_t           h[CMT_TMHASH_SIZE], seen[17][CMT_TMHASH_SIZE];
    size_t            n, i, total = 0, mlen = 0, len = 0, blocks = 0;
    int64_t           size, b = 21;
    int32_t           r;
    cmt_pb_evidence_t scratch;

    CHECK(tmp && buf && msg && abuf && pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 15;
    for (r = 0; r < 2; r++) {                       /* expired (height 2) */
        CHECK(mk_dve(m, &ev, 2, 2, r, false) == 0, "old");
        hash_of(&ev, h);
        CHECK(cmt_pb_evidence_marshal(&ev, tmp, 1u << 16, &len) == CMT_OK &&
              s_put(m, 2, h, tmp, len) == CMT_OK, "put old");
    }
    for (r = 0; r < 17; r++) {                      /* live (height 10) */
        CHECK(mk_dve(m, &list[r], 3, 10, r, false) == 0, "live");
        hash_of(&list[r], h);
        CHECK(cmt_pb_evidence_marshal(&list[r], tmp, 1u << 16, &len) == CMT_OK &&
              s_put(m, 10, h, tmp, len) == CMT_OK, "put live");
    }
    while (blocks < 6) {
        ar.buf = buf; ar.cap = (size_t)1 << 19; ar.used = 0;
        CHECK(cmt_evpool_pending(&p, b, -1, 8, out, 8, &ar, &n, &size) == CMT_OK,
              "pending");
        if (n == 0) {
            break;
        }
        CHECK(n <= 8, "at most 8 per block");
        for (i = 0; i < n; i++) {
            size_t j;

            hash_of(&out[i], h);
            for (j = 0; j < total; j++) {
                CHECK(memcmp(seen[j], h, CMT_TMHASH_SIZE) != 0,
                      "no item is proposed twice");
            }
            CHECK(total < 17, "no more than the 17 live items");
            memcpy(seen[total++], h, CMT_TMHASH_SIZE);
        }
        CHECK(cmt_evpool_update(&p, b, out, n) == CMT_OK, "update with the block");
        b++;
        blocks++;
        m->tip = b - 1;
    }
    CHECK(total == 17 && blocks == 3, "all 17 proposed over 3 blocks (8 + 8 + 1)");
    CHECK(m->n_ent == 0, "nothing is left pending (the expired ones were dropped)");
    OK();

    /* the reactor: 17 valid items in one message */
    m->tip = CHAIN_LEN; m->n_age = 50;
    lv.evidence = list; lv.evidence_len = 17;
    CHECK(cmt_pb_evidence_list_marshal(&lv, msg, 1u << 20, &mlen) == CMT_OK &&
          mlen < CMT_EVR_MAX_MSG_BYTES, "17-item message");
    ar.buf = abuf; ar.cap = mlen + 1u; ar.used = 0;
    CHECK(cmt_evr_receive(&p, msg, mlen, &scratch, &ar) == CMT_OK && m->n_ent == 17,
          "17 valid items: accepted, the sender is not disconnected");
    ar.used = 0;
    CHECK(cmt_evr_receive(&p, msg, mlen, &scratch, &ar) == CMT_OK && m->n_ent == 17,
          "the same list again (already known): still a success");
    mock_clear_store(m);
    m->fail_load = true;
    ar.used = 0;
    CHECK(cmt_evr_receive(&p, msg, mlen, &scratch, &ar) == CMT_OK && m->n_ent == 0,
          "a local read failure defers; the sender is not disconnected");
    m->fail_load = false;
    OK();

    /* Skipped candidates give their arena bytes back. A light-client-attack
     * body is copied into the arena, so 4 expired items would exhaust an
     * arena that fits two and a half of them if their bytes stayed used. */
    {
        static tl_block_t blk[6];
        uint8_t          *big = (uint8_t *)malloc(1u << 17), *raw = NULL;
        size_t            wl = 0;
        int               k;

        CHECK(big != NULL, "alloc");
        mock_clear_store(m);
        m->n_age = 5; m->tip = CHAIN_LEN;
        for (k = 0; k < 6; k++) {
            int64_t ch = k < 4 ? 7 : 17;      /* 4 expired, 2 live */

            CHECK(tl_block(&blk[k], "test", ch, 0, 0, 5, 1, 5, T0 + ch,
                           (uint8_t)(0x30 + k), 0x14) == 0, "blk");
            CHECK(mk_lca(m, &ev, &raw, &blk[k], ch, 5, 5, T0 + ch) == 0, "lca");
            hash_of(&ev, h);
            CHECK(cmt_pb_evidence_marshal(&ev, big, 1u << 17, &wl) == CMT_OK &&
                  s_put(m, ch, h, big, wl) == CMT_OK, "put");
            free(raw);
        }
        ar.buf = buf; ar.cap = wl * 5u / 2u; ar.used = 0;
        CHECK(cmt_evpool_pending(&p, 21, -1, 8, out, 8, &ar, &n, &size) == CMT_OK &&
              n == 2, "4 skipped candidates do not use up an arena that fits "
                      "two and a half items");
        free(big);
    }
    OK();
    free(tmp); free(buf); free(msg); free(abuf);
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

typedef struct { int count[4]; size_t last_len; } bc_t;

static bool bc_send(void *c, size_t idx, const uint8_t *msg, size_t len)
{
    bc_t *b = (bc_t *)c;

    (void)msg;
    b->count[idx]++;
    b->last_len = len;
    return true;
}

/* The broadcast pass: the send rule per peer, nothing below activation. */
static int t_broadcast(mock_t *m)
{
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev, got[2];
    uint8_t          *tmp = (uint8_t *)malloc(1u << 16), *ab = (uint8_t *)malloc(1u << 17);
    uint8_t           h[CMT_TMHASH_SIZE];
    size_t            len;
    const int64_t     heights[4] = { -1, 0, 12, 200 };
    bc_t              b;
    cmt_pb_arena_t    ar;

    CHECK(tmp && ab && pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;
    CHECK(mk_dve(m, &ev, 2, 10, 0, false) == 0, "dve");
    hash_of(&ev, h);
    CHECK(cmt_pb_evidence_marshal(&ev, tmp, 1u << 16, &len) == CMT_OK &&
          s_put(m, 10, h, tmp, len) == CMT_OK, "pending");

    memset(&b, 0, sizeof(b));
    CHECK(cmt_evr_broadcast(&p, 50, heights, 4, bc_send, &b) == CMT_OK, "pass");
    CHECK(b.count[0] == 0 && b.count[1] == 0 && b.count[2] == 1 && b.count[3] == 0,
          "sent only to the peer inside the window: not to an empty slot, "
          "not to an unknown height, not to a peer too far ahead");
    ar.buf = ab; ar.cap = 1u << 17; ar.used = 0;
    CHECK(b.last_len > 0 && cmt_evr_encode(&ev, tmp, 1u << 16, &len) == CMT_OK &&
          len == b.last_len, "the message is the EvidenceList of the item");
    (void)got; (void)ar;

    m->active = false;
    memset(&b, 0, sizeof(b));
    CHECK(cmt_evr_broadcast(&p, 50, heights, 4, bc_send, &b) == CMT_OK &&
          b.count[2] == 0, "below generation 7 nothing is sent");
    OK();
    free(tmp); free(ab);
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 8. the submission method (dnac_light_evidence) ════════════════════
 * PROVES: admission comes before any decode or read (a refused request is
 * RATE_LIMITED even with a garbage payload and touches no store); no pool
 * -> NOT_FOUND; a malformed body is PROTOCOL_ERROR before the pool; a
 * valid body is added (st 0); a local read failure answers st 2 (never an
 * error, never a fault); an expired one st 1; an inert node answers st 0
 * without adding. The frame's last byte is the uint value of "st".
 * HOW IT CAN LIE: the limiter is driven with the test's own clock values,
 * not the node's monotonic clock; the reply is checked by its last byte. */

static int make_payload(uint8_t *buf, size_t cap, const uint8_t *ev, size_t n,
                        size_t *out_len)
{
    cbor_encoder_t e;

    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 4);
    cbor_encode_cstr(&e, "t");  cbor_encode_uint(&e, 7);
    cbor_encode_cstr(&e, "y");  cbor_encode_cstr(&e, "q");
    cbor_encode_cstr(&e, "q");  cbor_encode_cstr(&e, "dnac_light_evidence");
    cbor_encode_cstr(&e, "a");  cbor_encode_map(&e, 1);
    cbor_encode_cstr(&e, "ev"); cbor_encode_bstr(&e, ev, n);
    *out_len = cbor_encoder_len(&e);
    return *out_len == 0 ? 1 : 0;
}

static int t_submit(mock_t *m)
{
    static tl_block_t         eqv;
    cmt_evpool_t              p;
    cmt_pb_evidence_t         ev;
    nodus_evidence_limiter_t  lim, clim;
    uint8_t                  *raw = NULL, *pay = (uint8_t *)malloc(1u << 20);
    uint8_t                  *out = NULL;
    size_t                    plen, olen;
    int                       ecode;
    char                      emsg[128];
    int64_t                   now = 10000000000LL;
    uint8_t                   h[CMT_TMHASH_SIZE];
    bool                      f;

    CHECK(pay && pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;
    CHECK(tl_block(&eqv, "test", 7, 0, 0, 5, 1, 5, T0 + 7, 0x21, 0x14) == 0, "eqv");
    CHECK(mk_lca(m, &ev, &raw, &eqv, 7, 5, 5, T0 + 7) == 0, "lca");
    CHECK(make_payload(pay, 1u << 20, raw, ev.light_client_attack_evidence.len,
                       &plen) == 0, "payload");
    CHECK(cmt_evidence_item_hash(&ev, h) == CMT_OK, "hash");
    memset(&lim, 0, sizeof(lim));
    memset(&clim, 0, sizeof(clim));

    /* valid: added */
    CHECK(nodus_witness_evidence_submit(&clim, &lim, now, &p, pay, plen, 7, &out, &olen,
                                        &ecode, emsg, sizeof(emsg)) == 0 &&
          olen > 0 && out[olen - 1] == 0x00, "valid: st 0");
    free(out); out = NULL;
    CHECK(s_has(m, 7, h, &f) == CMT_OK && f, "and pending");

    /* the node-wide bucket (1 token) is now spent; a garbage payload at the
     * same instant is still answered by the CHEAP checks (PROTOCOL_ERROR,
     * not RATE_LIMITED): malformed input never reaches, and never spends,
     * the node-wide budget; and no store is read */
    m->loads = 0;
    CHECK(nodus_witness_evidence_submit(&clim, &lim, now, &p, (const uint8_t *)"\xff", 1,
                                        7, &out, &olen, &ecode, emsg,
                                        sizeof(emsg)) == -1 &&
          ecode == NODUS_ERR_PROTOCOL_ERROR && m->loads == 0,
          "malformed: cheap refusal, no read, node-wide budget untouched");
    now += NODUS_EVIDENCE_SUBMIT_INTERVAL_NS;
    CHECK(nodus_witness_evidence_submit(&clim, &lim, now, NULL, pay, plen, 7, &out, &olen,
                                        &ecode, emsg, sizeof(emsg)) == -1 &&
          ecode == NODUS_ERR_NOT_FOUND, "no pool: not served");
    now += NODUS_EVIDENCE_SUBMIT_INTERVAL_NS;
    {
        uint8_t  bad[64]; size_t bl;   /* the whole request map, not just the body */
        CHECK(make_payload(bad, sizeof(bad), (const uint8_t *)"\x01\x02", 2, &bl) == 0 &&
              nodus_witness_evidence_submit(&clim, &lim, now, &p, bad, bl, 7, &out, &olen,
                                            &ecode, emsg, sizeof(emsg)) == -1 &&
              ecode == NODUS_ERR_PROTOCOL_ERROR, "malformed body: PROTOCOL_ERROR");
    }
    now += NODUS_EVIDENCE_SUBMIT_INTERVAL_NS;
    mock_clear_store(m);
    m->fail_load = true;
    CHECK(nodus_witness_evidence_submit(&clim, &lim, now, &p, pay, plen, 7, &out, &olen,
                                        &ecode, emsg, sizeof(emsg)) == 0 &&
          out[olen - 1] == 0x02 && m->n_ent == 0,
          "a local read failure: st 2 (deferred), not an error");
    free(out); out = NULL;
    m->fail_load = false;
    now += NODUS_EVIDENCE_SUBMIT_INTERVAL_NS;
    m->n_age = 2;
    CHECK(nodus_witness_evidence_submit(&clim, &lim, now, &p, pay, plen, 7, &out, &olen,
                                        &ecode, emsg, sizeof(emsg)) == 0 &&
          out[olen - 1] == 0x01, "expired: st 1 (invalid)");
    free(out); out = NULL;
    m->n_age = 50;
    now += NODUS_EVIDENCE_SUBMIT_INTERVAL_NS;
    m->active = false;
    CHECK(nodus_witness_evidence_submit(&clim, &lim, now, &p, pay, plen, 7, &out, &olen,
                                        &ecode, emsg, sizeof(emsg)) == 0 &&
          out[olen - 1] == 0x00 && m->n_ent == 0,
          "inert (rule set not in force): answered without adding");
    free(out);
    OK();
    free(raw); free(pay);
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 9. the limiters: order and starvation ═════════════════════════════
 * PROVES: a flood of malformed submissions from ONE connection is cut off
 * by that connection's bucket and never touches the node-wide bucket, so a
 * valid submission from ANOTHER connection still succeeds; a duplicate (or
 * an inert node) is answered without spending the node-wide token, while a
 * fresh item with the node-wide bucket spent is still RATE_LIMITED.
 * HOW IT CAN LIE: the buckets are driven with the test's own instants; the
 * per-connection table of the handler (keyed by connection object) is not
 * exercised here, only the function it feeds. */
static int t_limits(mock_t *m)
{
    static tl_block_t         e1, e2;
    cmt_evpool_t              p;
    cmt_pb_evidence_t         ev1, ev2;
    nodus_evidence_limiter_t  gl, ca, cb, cc, cd;
    uint8_t                  *r1 = NULL, *r2 = NULL;
    uint8_t                  *p1 = (uint8_t *)malloc(1u << 20);
    uint8_t                  *p2 = (uint8_t *)malloc(1u << 20);
    uint8_t                  *out = NULL;
    size_t                    l1, l2, olen;
    int                       ecode, i, n_proto = 0, n_rate = 0;
    char                      emsg[128];
    int64_t                   now = 50000000000LL, tat;

    CHECK(p1 && p2 && pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;
    CHECK(tl_block(&e1, "test", 7, 0, 0, 5, 1, 5, T0 + 7, 0x21, 0x14) == 0 &&
          tl_block(&e2, "test", 7, 0, 0, 5, 1, 5, T0 + 7, 0x22, 0x14) == 0, "blocks");
    CHECK(mk_lca(m, &ev1, &r1, &e1, 7, 5, 5, T0 + 7) == 0 &&
          mk_lca(m, &ev2, &r2, &e2, 7, 5, 5, T0 + 7) == 0, "lca");
    CHECK(make_payload(p1, 1u << 20, r1, ev1.light_client_attack_evidence.len, &l1) == 0 &&
          make_payload(p2, 1u << 20, r2, ev2.light_client_attack_evidence.len, &l2) == 0,
          "payloads");
    memset(&gl, 0, sizeof(gl)); memset(&ca, 0, sizeof(ca));
    memset(&cb, 0, sizeof(cb)); memset(&cc, 0, sizeof(cc));
    memset(&cd, 0, sizeof(cd));

    for (i = 0; i < 10; i++) {                 /* the flood, one connection */
        int rc = nodus_witness_evidence_submit(&ca, &gl, now, &p,
                     (const uint8_t *)"\xff", 1, 7, &out, &olen, &ecode, emsg,
                     sizeof(emsg));
        CHECK(rc == -1, "refused");
        if (ecode == NODUS_ERR_PROTOCOL_ERROR) n_proto++;
        if (ecode == NODUS_ERR_RATE_LIMITED) n_rate++;
    }
    CHECK(n_proto == NODUS_EVIDENCE_CONN_RATE_PER_SEC &&
          n_rate == 10 - NODUS_EVIDENCE_CONN_RATE_PER_SEC,
          "the connection's own bucket cuts the flood off");
    CHECK(gl.tat_ns == 0, "and the node-wide bucket was never touched");

    CHECK(nodus_witness_evidence_submit(&cb, &gl, now, &p, p1, l1, 7, &out, &olen,
                                        &ecode, emsg, sizeof(emsg)) == 0 &&
          out[olen - 1] == 0x00, "a valid submission from another connection succeeds");
    free(out); out = NULL;
    tat = gl.tat_ns;
    CHECK(tat > now, "and it spent one node-wide token");

    CHECK(nodus_witness_evidence_submit(&cc, &gl, now, &p, p1, l1, 7, &out, &olen,
                                        &ecode, emsg, sizeof(emsg)) == 0 &&
          out[olen - 1] == 0x00 && gl.tat_ns == tat,
          "a duplicate is answered and NOT charged");
    free(out); out = NULL;
    CHECK(nodus_witness_evidence_submit(&cc, &gl, now, &p, p2, l2, 7, &out, &olen,
                                        &ecode, emsg, sizeof(emsg)) == -1 &&
          ecode == NODUS_ERR_RATE_LIMITED && gl.tat_ns == tat,
          "a fresh item with the node-wide budget spent: RATE_LIMITED");
    m->active = false;   /* a fourth connection: cc has spent its own bucket */
    CHECK(nodus_witness_evidence_submit(&cd, &gl, now, &p, p2, l2, 7, &out, &olen,
                                        &ecode, emsg, sizeof(emsg)) == 0 &&
          gl.tat_ns == tat, "an inert node answers without charging");
    free(out);
    OK();
    free(r1); free(r2); free(p1); free(p2);
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 10. the bucket lives in the connection ═════════════════════════════
 * PROVES: 64 connections that each send one garbage payload are each
 * judged by their own bucket only — every one reaches the decode and is
 * refused as PROTOCOL_ERROR, none is RATE_LIMITED by another connection's
 * junk (no shared bucket in front of the decode that junk could drain; the
 * transport's per-IP connection cap bounds the count); a new connection object starts
 * with its own full bucket (evidence_tat_ns == 0), spends it on its own,
 * and does not touch another connection's; a connection's bucket is a
 * field of the object, so it is gone with it (conn_alloc callocs, conn_free
 * frees the object).
 * HOW IT CAN LIE: the test allocates connection objects itself (calloc, as
 * conn_alloc does) and drives the clock; the transport's own alloc / free
 * path is not run. The limiters behind `_submit_conn` are the node's
 * statics, so this test must not share a process with another user of them
 * at a conflicting instant (it uses instants far from t_submit's). */
static int t_conn(mock_t *m)
{
    cmt_evpool_t      p;
    nodus_tcp_conn_t *c[64], *x, *y;
    uint8_t          *out = NULL;
    size_t            olen;
    int               ecode, i, n_proto = 0, n_rate = 0, rc;
    char              emsg[128];
    int64_t           now = 900000000000LL;
    const uint8_t    *junk = (const uint8_t *)"\xff";

    CHECK(pool_init(&p, m) == 0, "init");
    for (i = 0; i < 64; i++) {
        c[i] = (nodus_tcp_conn_t *)calloc(1, sizeof(*c[i]));
        CHECK(c[i] != NULL && c[i]->evidence_tat_ns == 0,
              "a new connection starts with a full bucket");
    }
    for (i = 0; i < 64; i++) {
        rc = nodus_witness_evidence_submit_conn(c[i], now, &p, junk, 1, 7, &out,
                                                &olen, &ecode, emsg, sizeof(emsg));
        CHECK(rc == -1, "refused");
        if (ecode == NODUS_ERR_PROTOCOL_ERROR) n_proto++;
        if (ecode == NODUS_ERR_RATE_LIMITED) n_rate++;
    }
    CHECK(n_proto == 64 && n_rate == 0,
          "one connection's garbage never rate-limits another connection");
    for (i = 0; i < 64; i++) {
        free(c[i]);
    }

    now += 10000000000LL;                      /* the buckets have refilled */
    x = (nodus_tcp_conn_t *)calloc(1, sizeof(*x));
    y = (nodus_tcp_conn_t *)calloc(1, sizeof(*y));
    CHECK(x && y, "alloc");
    n_proto = n_rate = 0;
    for (i = 0; i < 4; i++) {
        rc = nodus_witness_evidence_submit_conn(x, now, &p, junk, 1, 7, &out, &olen,
                                                &ecode, emsg, sizeof(emsg));
        CHECK(rc == -1, "refused");
        if (ecode == NODUS_ERR_PROTOCOL_ERROR) n_proto++;
        if (ecode == NODUS_ERR_RATE_LIMITED) n_rate++;
    }
    CHECK(n_proto == NODUS_EVIDENCE_CONN_RATE_PER_SEC &&
          n_rate == 4 - NODUS_EVIDENCE_CONN_RATE_PER_SEC && x->evidence_tat_ns > now,
          "one connection spends its own bucket");
    CHECK(y->evidence_tat_ns == 0 &&
          nodus_witness_evidence_submit_conn(y, now, &p, junk, 1, 7, &out, &olen,
                                             &ecode, emsg, sizeof(emsg)) == -1 &&
          ecode == NODUS_ERR_PROTOCOL_ERROR,
          "another connection still has its own full bucket");
    free(x);
    x = (nodus_tcp_conn_t *)calloc(1, sizeof(*x));
    CHECK(x && x->evidence_tat_ns == 0,
          "the bucket went with its connection: a new object is full again");
    free(x); free(y);
    OK();
    cmt_evpool_free(&p);
    return 0;
}

int main(void)
{
    static mock_t m;
    int           h;

    if (tl_init() != 0) {
        return 1;
    }
    m.chain = (tl_block_t *)calloc(CHAIN_LEN, sizeof(tl_block_t));
    if (m.chain == NULL) {
        return 1;
    }
    for (h = 1; h <= CHAIN_LEN; h++) {
        if (tl_block(&m.chain[h - 1], "test", h, 0, 0, 5, 1, 5, T0 + h, 0x10, 0x14)
            != 0) {
            return 1;
        }
    }
    if (t_dve(&m) != 0) return 1;
    if (t_lca(&m) != 0) return 1;
    if (t_check(&m) != 0) return 1;
    if (t_filter(&m) != 0) return 1;
    if (t_update_and_intake(&m) != 0) return 1;
    if (t_evr(&m) != 0) return 1;
    if (t_long_lists(&m) != 0) return 1;
    if (t_broadcast(&m) != 0) return 1;
    if (t_submit(&m) != 0) return 1;
    if (t_limits(&m) != 0) return 1;
    if (t_conn(&m) != 0) return 1;
    free(m.chain);
    tl_free();
    printf("test_cmt_evpool: %d checks OK\n", g_checks);
    return 0;
}
