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
 *  7. (HF-10 final review B-2) The submission method answers every
 *     rejection that needs no signature (time differs from the stored
 *     header, expiry, a height not yet judgeable, a failed read) from the
 *     cheap precheck, so none of them takes the node-wide verification
 *     token and a valid submission right after them is admitted.
 *  8. (B-3 a) Duplicate-vote items that differ only in the unsigned
 *     validator_index are answered "known" and not
 *     stored while an item of the same pair is pending; block validation
 *     is unchanged.
 *  9. (B-3 c) The 0x38 broadcast reads at most one message's worth of
 *     stored evidence per pass and resumes from a cursor, reaching every
 *     pending item over successive ticks.
 * 10. (operator 2026-12-07, B-3 b) A variant of an already COMMITTED
 *     duplicate-vote pair is known at intake (precheck, add), skipped by the
 *     proposer and not made pending by the buffer conversion, through a
 *     node-local key table that block validation never reads; keys expire
 *     with the pending evidence; a failing table read falls through to full
 *     judging (t_committed_variants).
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

#define MAXDUP 64   /* room for t_long_lists' 17 committed pairs */

typedef struct {
    int64_t he;
    uint8_t key[CMT_EVPOOL_DUPKEY_MAX];
    size_t  len;
} dup_t;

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
    int         nexts;            /* how many pending-store reads (next)   */
    /* the node-local table of committed duplicate-vote pair keys (B-3 b) */
    dup_t       dup[MAXDUP];
    size_t      n_dup;
    bool        fail_dup;         /* dup_has is a read failure             */
    bool        dup_rows_off;     /* the pool is built WITHOUT the rows    */
    int         dup_has_calls;    /* how many times the pool read the table */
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

    m->nexts++;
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

static int s_dup_has(void *c, int64_t he, const uint8_t *key, size_t len,
                     bool *f)
{
    mock_t *m = (mock_t *)c;
    size_t  i;

    m->dup_has_calls++;
    *f = false;
    if (m->fail_dup) {
        return CMT_FAULT;
    }
    for (i = 0; i < m->n_dup; i++) {
        if (m->dup[i].he == he && m->dup[i].len == len &&
            memcmp(m->dup[i].key, key, len) == 0) {
            *f = true;
        }
    }
    return CMT_OK;
}

static int s_dup_put(void *c, int64_t he, const uint8_t *key, size_t len)
{
    mock_t *m = (mock_t *)c;
    bool    f;

    s_dup_has(c, he, key, len, &f);
    m->dup_has_calls--;                 /* the put's own look is not a read */
    if (f) {
        return CMT_OK;
    }
    if (m->n_dup >= MAXDUP || len > CMT_EVPOOL_DUPKEY_MAX) {
        return CMT_FAULT;
    }
    m->dup[m->n_dup].he = he;
    m->dup[m->n_dup].len = len;
    memcpy(m->dup[m->n_dup].key, key, len);
    m->n_dup++;
    return CMT_OK;
}

static int s_dup_prune(void *c, int64_t below)
{
    mock_t *m = (mock_t *)c;
    size_t  i, k = 0;

    for (i = 0; i < m->n_dup; i++) {
        if (m->dup[i].he >= below) {
            m->dup[k++] = m->dup[i];
        }
    }
    m->n_dup = k;
    return CMT_OK;
}

static void mock_clear_store(mock_t *m)
{
    size_t i;

    for (i = 0; i < m->n_ent; i++) {
        free(m->ent[i].bytes);
    }
    m->n_ent = 0;
    m->n_dup = 0;
    m->fail_dup = false;
    m->dup_rows_off = false;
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
    if (!m->dup_rows_off) {
        st.dup_has = s_dup_has; st.dup_put = s_dup_put;
        st.dup_prune = s_dup_prune;
    }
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
    /* the block loop above committed all 17 pairs, so their keys are in the
     * node-local committed-pair table (operator 2026-12-07): a re-receive is
     * "already known" - a success that stores nothing */
    CHECK(m->n_dup == 17, "the 17 committed pairs are in the key table");
    CHECK(cmt_evr_receive(&p, msg, mlen, &scratch, &ar) == CMT_OK && m->n_ent == 0,
          "17 committed pairs re-received: known, nothing stored, no disconnect");
    ar.used = 0;
    m->n_dup = 0;               /* the cases below need 17 fresh pairs */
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
    cmt_evr_cursor_t  cur;
    cmt_pb_arena_t    ar;

    CHECK(tmp && ab && pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;
    CHECK(mk_dve(m, &ev, 2, 10, 0, false) == 0, "dve");
    hash_of(&ev, h);
    CHECK(cmt_pb_evidence_marshal(&ev, tmp, 1u << 16, &len) == CMT_OK &&
          s_put(m, 10, h, tmp, len) == CMT_OK, "pending");

    memset(&b, 0, sizeof(b));
    memset(&cur, 0, sizeof(cur));
    CHECK(cmt_evr_broadcast(&p, 50, heights, 4, bc_send, &b, &cur) == CMT_OK, "pass");
    CHECK(!cur.have, "a small pool is covered in one pass: the cursor is back at the front");
    CHECK(b.count[0] == 0 && b.count[1] == 0 && b.count[2] == 1 && b.count[3] == 0,
          "sent only to the peer inside the window: not to an empty slot, "
          "not to an unknown height, not to a peer too far ahead");
    ar.buf = ab; ar.cap = 1u << 17; ar.used = 0;
    CHECK(b.last_len > 0 && cmt_evr_encode(&ev, tmp, 1u << 16, &len) == CMT_OK &&
          len == b.last_len, "the message is the EvidenceList of the item");
    (void)got; (void)ar;

    m->active = false;
    memset(&b, 0, sizeof(b));
    CHECK(cmt_evr_broadcast(&p, 50, heights, 4, bc_send, &b, &cur) == CMT_OK &&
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

/* ══ 11. cheap refusals never reach the node-wide token (HF-10 review B-2) ═
 * PROVES: a body that is refused (INVALID: the evidence time differs from
 * the stored header's, expired) or cannot be judged yet (DEFER: the common
 * height is the last committed one, or a stored part cannot be read) is
 * answered by the cheap precheck BEFORE the node-wide verification token is
 * taken: after five such submissions in the same instant the node-wide
 * bucket is untouched, and a valid submission in that same instant is
 * admitted (st 0), not RATE_LIMITED; the answers (st 1 / st 2) and the pool's
 * own verdict class (add_evidence: INVALID / DEFER) are the ones the full
 * path gave. A DEFER or an INVALID reads no header when it is decided by
 * heights alone (loads == 0).
 * HOW IT CAN LIE: every submission has its own fresh per-connection bucket
 * (so only the node-wide token is under test); the node-wide limiter is the
 * test's own, not the process-wide one the handler uses; the chain is the
 * fixture's. A bug that charged the token only AFTER a successful add would
 * pass the INVALID rows here (the same instant, bucket untouched) but fail
 * the final valid submission only if the bucket were drained — it asserts
 * the bucket's tat_ns directly as well. */
static int t_cheap_admit(mock_t *m)
{
    static tl_block_t         eqv;
    cmt_evpool_t              p;
    cmt_pb_evidence_t         ev, bev;
    nodus_evidence_limiter_t  gl, conn;
    uint8_t                  *good = NULL, *bad = NULL;
    uint8_t                  *pay_ok = (uint8_t *)malloc(1u << 20);
    uint8_t                  *pay_bad = (uint8_t *)malloc(1u << 20);
    uint8_t                  *out = NULL;
    size_t                    lok, lbad, olen;
    int                       ecode, i, pre, res;
    char                      emsg[128];
    const int64_t             now = 3000000000000LL;
    uint8_t                   h[CMT_TMHASH_SIZE];
    bool                      f;

    CHECK(pay_ok && pay_bad && pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;
    CHECK(tl_block(&eqv, "test", 7, 0, 0, 5, 1, 5, T0 + 7, 0x21, 0x14) == 0, "eqv");
    CHECK(mk_lca(m, &ev, &good, &eqv, 7, 5, 5, T0 + 7) == 0, "valid lca");
    CHECK(make_payload(pay_ok, 1u << 20, good, ev.light_client_attack_evidence.len,
                       &lok) == 0, "valid payload");
    CHECK(cmt_evidence_item_hash(&ev, h) == CMT_OK, "hash");
    memset(&gl, 0, sizeof(gl));

    /* five DIFFERENT bodies whose evidence time is not the stored header's */
    for (i = 0; i < 5; i++) {
        CHECK(mk_lca(m, &bev, &bad, &eqv, 7, 5, 5, T0 + 8 + i) == 0, "bad-time lca");
        CHECK(make_payload(pay_bad, 1u << 20, bad,
                           bev.light_client_attack_evidence.len, &lbad) == 0, "payload");
        CHECK(cmt_evpool_precheck(&p, &bev, &pre) == CMT_OK &&
              pre == CMT_EVPOOL_PRE_INVALID,
              "the cheap precheck refuses a time that differs from the stored header");
        CHECK(cmt_evpool_add_evidence(&p, &bev, &res) == CMT_OK &&
              res == CMT_EVPOOL_ADD_INVALID && m->n_ent == 0,
              "and the full path gives the same verdict class, storing nothing");
        memset(&conn, 0, sizeof(conn));            /* a fresh connection each time */
        CHECK(nodus_witness_evidence_submit(&conn, &gl, now, &p, pay_bad, lbad, 7,
                                            &out, &olen, &ecode, emsg,
                                            sizeof(emsg)) == 0 &&
              olen > 0 && out[olen - 1] == 0x01,
              "submission: st 1 (invalid), not an error frame");
        free(out); out = NULL;
        free(bad); bad = NULL;
        CHECK(gl.tat_ns == 0, "the node-wide token was NOT taken");
    }
    OK();

    /* a same-height item with the CORRECT stored time whose conflicting
     * header differs from the stored one in a field the reference refuses
     * (verify.go:130, app hash here): field comparisons only, so it is
     * answered by the precheck too and takes no token */
    {
        static tl_block_t bad_hdr;
        int64_t           tat0 = gl.tat_ns;

        CHECK(tl_block(&bad_hdr, "test", 7, 0, 0, 5, 1, 5, T0 + 7, 0x21, 0x99) == 0,
              "same-height block with another app hash");
        CHECK(mk_lca(m, &bev, &bad, &bad_hdr, 7, 5, 5, T0 + 7) == 0, "lca");
        CHECK(make_payload(pay_bad, 1u << 20, bad,
                           bev.light_client_attack_evidence.len, &lbad) == 0, "payload");
        CHECK(cmt_evpool_precheck(&p, &bev, &pre) == CMT_OK &&
              pre == CMT_EVPOOL_PRE_INVALID,
              "precheck refuses a same-height conflicting header that differs");
        CHECK(cmt_evpool_add_evidence(&p, &bev, &res) == CMT_OK &&
              res == CMT_EVPOOL_ADD_INVALID && m->n_ent == 0,
              "and the full path gives the same verdict class");
        memset(&conn, 0, sizeof(conn));
        CHECK(nodus_witness_evidence_submit(&conn, &gl, now, &p, pay_bad, lbad, 7,
                                            &out, &olen, &ecode, emsg,
                                            sizeof(emsg)) == 0 &&
              olen > 0 && out[olen - 1] == 0x01 && gl.tat_ns == tat0,
              "submission: st 1, node-wide token unchanged");
        free(out); out = NULL;
        free(bad); bad = NULL;
        OK();
    }

    /* the honest submission in the very same instant */
    memset(&conn, 0, sizeof(conn));
    CHECK(nodus_witness_evidence_submit(&conn, &gl, now, &p, pay_ok, lok, 7, &out,
                                        &olen, &ecode, emsg, sizeof(emsg)) == 0 &&
          olen > 0 && out[olen - 1] == 0x00,
          "a valid submission right after them is admitted (st 0), not RATE_LIMITED");
    free(out); out = NULL;
    CHECK(s_has(m, 7, h, &f) == CMT_OK && f && gl.tat_ns > now,
          "it is pending and spent exactly the one node-wide token");
    OK();

    /* DEFER by height alone: the common height is the last committed one
     * (row 3) — no token, no header read */
    mock_clear_store(m);
    m->tip = 7;
    m->loads = 0;
    memset(&gl, 0, sizeof(gl));
    memset(&conn, 0, sizeof(conn));
    CHECK(cmt_evpool_precheck(&p, &ev, &pre) == CMT_OK && pre == CMT_EVPOOL_PRE_DEFER,
          "precheck: not yet judgeable is DEFER");
    CHECK(nodus_witness_evidence_submit(&conn, &gl, now, &p, pay_ok, lok, 7, &out,
                                        &olen, &ecode, emsg, sizeof(emsg)) == 0 &&
          out[olen - 1] == 0x02 && gl.tat_ns == 0 && m->loads == 0 && m->n_ent == 0,
          "not yet judgeable: st 2 (deferred), token untouched, no header read");
    free(out); out = NULL;
    m->tip = CHAIN_LEN;

    /* expired: INVALID by heights alone */
    m->n_age = 2;
    m->loads = 0;
    memset(&conn, 0, sizeof(conn));
    CHECK(nodus_witness_evidence_submit(&conn, &gl, now, &p, pay_ok, lok, 7, &out,
                                        &olen, &ecode, emsg, sizeof(emsg)) == 0 &&
          out[olen - 1] == 0x01 && gl.tat_ns == 0 && m->loads == 0,
          "expired: st 1 (invalid), token untouched, no header read");
    free(out); out = NULL;
    m->n_age = 50;

    /* a local read failure: DEFER, token untouched (it used to cost one) */
    m->fail_load = true;
    memset(&conn, 0, sizeof(conn));
    CHECK(nodus_witness_evidence_submit(&conn, &gl, now, &p, pay_ok, lok, 7, &out,
                                        &olen, &ecode, emsg, sizeof(emsg)) == 0 &&
          out[olen - 1] == 0x02 && gl.tat_ns == 0 && m->n_ent == 0,
          "a local read failure: st 2, token untouched");
    free(out); out = NULL;
    m->fail_load = false;
    OK();
    free(good); free(pay_ok); free(pay_bad);
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 12. duplicate-vote variants (HF-10 review B-3 a) ═══════════════════
 * PROVES: `validator_index` is in the evidence hash but not in the signed
 * vote bytes, so two items of ONE double sign that differ only in it are both
 * valid with two hashes; at intake the second is answered "known" (OK /
 * PRE_KNOWN), is NOT stored (the pending count stays 1) and does NOT stop
 * the peer (the 0x38 message is accepted with CMT_OK); a vote_a / vote_b
 * swap is not a variant at all: ValidateBasic's order rule refuses it
 * (INVALID) as before; a different round or a different validator is a different
 * pair and IS stored. Block validation is not touched: the variant is still
 * valid in a block (check_evidence OK) — the suppression is a node-local
 * admission rule, not a validity rule.
 * HOW IT CAN LIE: the pending store is the mock's array; a variant whose
 * signature is garbage is answered "known" WITHOUT verification (that is the
 * rule — it is never stored either way) and is asserted as such. The
 * committed-pair half (a variant of an already COMMITTED pair) is the
 * node-local key table of the next test (t_committed_variants):
 * v2_evidence_committed holds only (hash, height), so the pair is kept in
 * its own table. */
static int t_dup_variants(mock_t *m)
{
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev, var, swp, rnd1, val3, junk, items[1];
    uint8_t           h0[CMT_TMHASH_SIZE], h1[CMT_TMHASH_SIZE];
    uint8_t          *msg = (uint8_t *)malloc(1u << 16);
    uint8_t          *abuf = (uint8_t *)malloc(1u << 17);
    cmt_pb_arena_t    ar;
    cmt_vote_t        tmpv;
    size_t            n;
    int               res, pre;
    bool              f;

    CHECK(msg && abuf && pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;
    ar.buf = abuf; ar.cap = 1u << 17;
    CHECK(mk_dve(m, &ev, 2, 10, 0, false) == 0, "dve");
    var = ev;
    var.duplicate_vote_evidence.vote_a.validator_index = 3;
    var.duplicate_vote_evidence.vote_b.validator_index = 4;
    hash_of(&ev, h0);
    hash_of(&var, h1);
    CHECK(memcmp(h0, h1, CMT_TMHASH_SIZE) != 0,
          "premise: the index changes the evidence hash");
    CHECK(cmt_evpool_judge(&p, 15, &var, false, &res) == CMT_OK && res == CMT_EVV_OK,
          "premise: the variant is valid (the index is not signed)");

    CHECK(cmt_evpool_add_evidence(&p, &ev, &res) == CMT_OK &&
          res == CMT_EVPOOL_ADD_OK && m->n_ent == 1, "the original: OK, pending 1");
    CHECK(cmt_evpool_precheck(&p, &var, &pre) == CMT_OK && pre == CMT_EVPOOL_PRE_KNOWN,
          "precheck: the variant is known");
    CHECK(cmt_evpool_add_evidence(&p, &var, &res) == CMT_OK &&
          res == CMT_EVPOOL_ADD_OK && m->n_ent == 1 &&
          s_has(m, 10, h1, &f) == CMT_OK && !f,
          "the variant: answered known, NOT stored, pending stays 1");
    CHECK(cmt_evr_encode(&var, msg, 1u << 16, &n) == CMT_OK, "encode");
    ar.used = 0;
    CHECK(cmt_evr_receive(&p, msg, n, items, &ar) == CMT_OK && m->n_ent == 1,
          "on 0x38 the variant does not stop the peer and adds nothing");

    /* vote_a and vote_b swapped: ValidateBasic (types/evidence.go:140-143,
     * the votes must be sorted by BlockID key) refuses it BEFORE the
     * duplicate check, exactly as for any other item — INVALID, not stored */
    swp = ev;
    tmpv = swp.duplicate_vote_evidence.vote_a;
    swp.duplicate_vote_evidence.vote_a = swp.duplicate_vote_evidence.vote_b;
    swp.duplicate_vote_evidence.vote_b = tmpv;
    CHECK(cmt_evpool_add_evidence(&p, &swp, &res) == CMT_OK &&
          res == CMT_EVPOOL_ADD_INVALID && m->n_ent == 1,
          "a swapped (wrongly ordered) variant is INVALID as before, not stored");

    junk = ev;                                     /* garbage signature, same pair */
    junk.duplicate_vote_evidence.vote_a.validator_index = 9;
    junk.duplicate_vote_evidence.vote_a.signature[5] ^= 0x77;
    CHECK(cmt_evpool_add_evidence(&p, &junk, &res) == CMT_OK &&
          res == CMT_EVPOOL_ADD_OK && m->n_ent == 1,
          "a variant of a pending pair is known without verification, never stored");
    OK();

    CHECK(mk_dve(m, &rnd1, 2, 10, 1, false) == 0 &&
          cmt_evpool_add_evidence(&p, &rnd1, &res) == CMT_OK &&
          res == CMT_EVPOOL_ADD_OK && m->n_ent == 2,
          "another round of the same validator is another pair: stored");
    CHECK(mk_dve(m, &val3, 3, 10, 0, false) == 0 &&
          cmt_evpool_add_evidence(&p, &val3, &res) == CMT_OK &&
          res == CMT_EVPOOL_ADD_OK && m->n_ent == 3,
          "another validator is another pair: stored");
    OK();

    /* the rule is admission only: a block carrying the variant is valid */
    CHECK(cmt_evpool_check_evidence(&p, 12, &var, 1) == CMT_OK,
          "block validation is unchanged: the variant is still valid in a block");
    OK();
    free(msg); free(abuf);
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 12b. variants of an already COMMITTED pair (operator 2026-12-07, B-3 b) ══
 * PROVES: after a block carrying a duplicate-vote item is committed
 * (cmt_evpool_update), a variant of that pair — the same double sign with
 * another unsigned validator_index, hence another evidence hash that the
 * rooted committed set does not hold — is
 *   · precheck PRE_KNOWN and add_evidence ADD_OK with NOTHING stored;
 *   · skipped and deleted by the proposer's selection (pending);
 *   · not made fresh by the conversion of the consensus buffer (flush_buffer),
 *     including when the variant's pair is committed by the SAME update call
 *     (the keys are written before the buffer is converted);
 *   · STILL VALID in a block: cmt_evpool_check_evidence and cmt_evpool_judge
 *     accept it and never read the key table (the read counter does not
 *     move) — node-local tables cannot split blocks;
 * the keys are pruned by the pending store's expiry rule (height - he > N);
 * a failing key-table read and a pool built without the rows both fall
 * through to full judging (FRESH / stored; the proposer keeps the item);
 * and cmt_evpool_dup_key is the semantic pair: equal for the variant,
 * different for another round, another validator, another block id, empty
 * (nil) block ids accepted, nothing for a light-client-attack item.
 * HOW IT CAN LIE: the key table and the pending store are this file's arrays,
 * not the node's SQLite binding (v2_evidence_dupkey, nodus_witness_cmt_host.c;
 * its schema is in test_v2_schema.c). The committed set is the mock's list,
 * filled by hand beside the update call the node makes for a committed block. */
static int t_committed_variants(mock_t *m)
{
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev, var, rnd1, val3, other, lca, nil, out[4];
    cmt_vote_t        va, vb;
    cmt_pb_arena_t    ar;
    uint8_t           h0[CMT_TMHASH_SIZE], h1[CMT_TMHASH_SIZE], ho[CMT_TMHASH_SIZE];
    uint8_t           k0[CMT_EVPOOL_DUPKEY_MAX], k1[CMT_EVPOOL_DUPKEY_MAX];
    uint8_t           k2[CMT_EVPOOL_DUPKEY_MAX], k3[CMT_EVPOOL_DUPKEY_MAX];
    uint8_t          *tmp = (uint8_t *)malloc(1u << 16);
    uint8_t          *abuf = (uint8_t *)malloc(1u << 19);
    size_t            l0, l1, l2, l3, n, len, nc0 = m->n_committed;
    int64_t           size;
    int               res, pre, verdict;
    bool              f;

    CHECK(tmp && abuf, "alloc");
    memset(&lca, 0, sizeof(lca));
    ar.buf = abuf; ar.cap = (size_t)1 << 19; ar.used = 0;
    CHECK(pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;
    m->n_dup = 0; m->dup_has_calls = 0;
    CHECK(mk_dve(m, &ev, 2, 10, 0, false) == 0, "dve");
    var = ev;
    var.duplicate_vote_evidence.vote_a.validator_index = 3;
    var.duplicate_vote_evidence.vote_b.validator_index = 4;
    hash_of(&ev, h0);
    hash_of(&var, h1);
    CHECK(memcmp(h0, h1, CMT_TMHASH_SIZE) != 0, "premise: another hash");

    /* ── the key is the semantic pair ── */
    CHECK(cmt_evpool_dup_key(&ev, k0, &l0) && cmt_evpool_dup_key(&var, k1, &l1) &&
          l0 == l1 && memcmp(k0, k1, l0) == 0 && l0 <= CMT_EVPOOL_DUPKEY_MAX,
          "K1: the variant has the same key as the original");
    CHECK(mk_dve(m, &rnd1, 2, 10, 1, false) == 0 &&
          cmt_evpool_dup_key(&rnd1, k2, &l2) &&
          (l2 != l0 || memcmp(k2, k0, l0) != 0),
          "K2: another round is another key");
    CHECK(mk_dve(m, &val3, 3, 10, 0, false) == 0 &&
          cmt_evpool_dup_key(&val3, k3, &l3) &&
          (l3 != l0 || memcmp(k3, k0, l0) != 0),
          "K3: another validator is another key");
    nil = ev;
    nil.duplicate_vote_evidence.vote_a.block_id.hash_len = 0;
    nil.duplicate_vote_evidence.vote_a.block_id.part_set_header.hash_len = 0;
    CHECK(cmt_evpool_dup_key(&nil, k3, &l3) && l3 < l0,
          "K4: an empty (nil) block id is a valid, different, shorter key");
    lca.has_light_client_attack_evidence = true;
    CHECK(!cmt_evpool_dup_key(&lca, k3, &l3), "K5: no key for a LCA item");
    other = ev;
    other.duplicate_vote_evidence.vote_b.height += 1;
    CHECK(!cmt_evpool_dup_key(&other, k3, &l3),
          "K6: votes that disagree on the height have no key");
    OK();

    /* ── control: a pool WITHOUT the rows treats the variant as fresh ── */
    cmt_evpool_free(&p);
    m->dup_rows_off = true;
    CHECK(pool_init(&p, m) == 0, "init without rows");
    memcpy(m->committed[m->n_committed++], h0, CMT_TMHASH_SIZE);
    CHECK(cmt_evpool_update(&p, 12, &ev, 1) == CMT_OK && m->n_dup == 0,
          "control: no rows, no key written");
    CHECK(cmt_evpool_precheck(&p, &var, &pre) == CMT_OK &&
          pre == CMT_EVPOOL_PRE_FRESH, "control: the variant is FRESH");
    CHECK(cmt_evpool_add_evidence(&p, &var, &res) == CMT_OK &&
          res == CMT_EVPOOL_ADD_OK && m->n_ent == 1,
          "control: the variant is stored as new evidence");
    mock_clear_store(m);
    cmt_evpool_free(&p);
    CHECK(pool_init(&p, m) == 0, "init with rows");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;

    /* ── the committed block records the key; the variant is KNOWN ── */
    CHECK(cmt_evpool_precheck(&p, &var, &pre) == CMT_OK &&
          pre == CMT_EVPOOL_PRE_FRESH,
          "before the commit the variant is FRESH (the key is not there yet)");
    CHECK(cmt_evpool_update(&p, 12, &ev, 1) == CMT_OK && m->n_dup == 1,
          "update: the committed duplicate-vote item left one key");
    CHECK(cmt_evpool_update(&p, 12, &ev, 1) == CMT_OK && m->n_dup == 1,
          "update again: the same key is not stored twice");
    CHECK(cmt_evpool_precheck(&p, &var, &pre) == CMT_OK &&
          pre == CMT_EVPOOL_PRE_KNOWN, "precheck: the variant is KNOWN");
    CHECK(cmt_evpool_add_evidence(&p, &var, &res) == CMT_OK &&
          res == CMT_EVPOOL_ADD_OK && m->n_ent == 0 &&
          s_has(m, 10, h1, &f) == CMT_OK && !f,
          "add: ADD_OK and NOTHING stored");
    CHECK(cmt_evpool_precheck(&p, &rnd1, &pre) == CMT_OK &&
          pre == CMT_EVPOOL_PRE_FRESH &&
          cmt_evpool_precheck(&p, &val3, &pre) == CMT_OK &&
          pre == CMT_EVPOOL_PRE_FRESH,
          "another round and another validator are still FRESH");
    OK();

    /* ── block validity does not read the table ── */
    m->dup_has_calls = 0;
    CHECK(cmt_evpool_check_evidence(&p, 15, &var, 1) == CMT_OK,
          "check_evidence: the variant is still VALID in a block");
    CHECK(cmt_evpool_judge(&p, 15, &var, false, &verdict) == CMT_OK &&
          verdict == CMT_EVV_OK, "judge: the variant is VALID");
    m->fail_dup = true;               /* a failing table cannot matter either */
    CHECK(cmt_evpool_check_evidence(&p, 15, &var, 1) == CMT_OK,
          "check_evidence never faults for the key table");
    m->fail_dup = false;
    CHECK(m->dup_has_calls == 0,
          "block validity never READ the key table (the read counter is 0)");
    OK();

    /* ── the proposer's own selection skips and deletes the variant ── */
    CHECK(cmt_pb_evidence_marshal(&var, tmp, 1u << 16, &len) == CMT_OK &&
          s_put(m, 10, h1, tmp, len) == CMT_OK, "put the variant pending");
    CHECK(mk_dve(m, &other, 3, 10, 0, false) == 0, "another pair");
    hash_of(&other, ho);
    CHECK(cmt_pb_evidence_marshal(&other, tmp, 1u << 16, &len) == CMT_OK &&
          s_put(m, 10, ho, tmp, len) == CMT_OK && m->n_ent == 2,
          "put the other pair pending");
    CHECK(cmt_evpool_pending(&p, 15, -1, 4, out, 4, &ar, &n, &size) == CMT_OK &&
          n == 1, "pending: only the other pair is proposed");
    hash_of(&out[0], h0);
    CHECK(memcmp(h0, ho, CMT_TMHASH_SIZE) == 0 && m->n_ent == 1 &&
          s_has(m, 10, h1, &f) == CMT_OK && !f,
          "pending: it is the other pair; the variant was deleted");
    OK();
    /* a failing key-table read keeps the candidate (never a fault) */
    CHECK(cmt_pb_evidence_marshal(&var, tmp, 1u << 16, &len) == CMT_OK &&
          s_put(m, 10, h1, tmp, len) == CMT_OK, "put the variant again");
    m->fail_dup = true;
    ar.used = 0;
    CHECK(cmt_evpool_pending(&p, 15, -1, 4, out, 4, &ar, &n, &size) == CMT_OK &&
          n == 2, "pending with a failing table: both candidates kept");
    mock_clear_store(m);                 /* also clears the keys and fail_dup */
    /* the failing read at intake falls through to full judging */
    CHECK(cmt_evpool_update(&p, 12, &ev, 1) == CMT_OK && m->n_dup == 1,
          "key written again");
    m->fail_dup = true;
    CHECK(cmt_evpool_precheck(&p, &var, &pre) == CMT_OK &&
          pre == CMT_EVPOOL_PRE_FRESH,
          "a failing key-table read: precheck judges in full (FRESH)");
    CHECK(cmt_evpool_add_evidence(&p, &var, &res) == CMT_OK &&
          res == CMT_EVPOOL_ADD_OK && m->n_ent == 1,
          "a failing key-table read: add judges in full and stores");
    m->fail_dup = false;
    mock_clear_store(m);
    OK();

    /* ── the buffer conversion does not make a variant fresh ── */
    CHECK(mk_vote(&va, 2, 10, 0, 0x10, T0) == 0 &&
          mk_vote(&vb, 2, 10, 0, 0x90, T0) == 0, "votes");
    va.validator_index = 5;
    vb.validator_index = 6;
    CHECK(cmt_evpool_update(&p, 12, &ev, 1) == CMT_OK && m->n_dup == 1,
          "key written");
    CHECK(cmt_evpool_report_conflicting_votes(&p, &va, &vb) == CMT_OK &&
          cmt_evpool_update(&p, 13, NULL, 0) == CMT_OK && m->n_ent == 0,
          "flush: a variant of a committed pair is NOT made pending");
    /* the same update call that commits the pair converts the buffer: the
     * keys are written BEFORE the conversion */
    mock_clear_store(m);
    CHECK(cmt_evpool_report_conflicting_votes(&p, &va, &vb) == CMT_OK &&
          cmt_evpool_update(&p, 12, &ev, 1) == CMT_OK && m->n_dup == 1 &&
          m->n_ent == 0,
          "flush in the SAME update that commits the pair: not made pending");
    /* control: with an empty table the same buffered pair IS made pending */
    mock_clear_store(m);
    CHECK(cmt_evpool_report_conflicting_votes(&p, &va, &vb) == CMT_OK &&
          cmt_evpool_update(&p, 13, NULL, 0) == CMT_OK && m->n_ent == 1,
          "control: with no key the buffered pair becomes pending");
    mock_clear_store(m);
    OK();

    /* ── pruning by the pending expiry rule: height - he > N ── */
    m->n_age = 6;
    CHECK(cmt_evpool_update(&p, 12, &ev, 1) == CMT_OK && m->n_dup == 1,
          "key at he 10");
    CHECK(cmt_evpool_update(&p, 16, NULL, 0) == CMT_OK && m->n_dup == 1,
          "age 6 (= N): kept");
    CHECK(cmt_evpool_update(&p, 17, NULL, 0) == CMT_OK && m->n_dup == 0,
          "age 7 (> N): pruned");
    OK();

    m->n_committed = nc0;
    mock_clear_store(m);
    cmt_evpool_free(&p);
    free(tmp);
    free(abuf);
    return 0;
}

/* ══ 13. the 0x38 broadcast does bounded work per tick (review B-3 c) ═══════
 * PROVES: the EXACT bound is "a pass stops after the row whose read brings
 * the stored bytes read to >= CMT_EVR_MAX_MSG_BYTES" (so it may overshoot
 * the bound by one row; a row is always taken, so a pass always advances),
 * and the next tick resumes from the cursor; the store
 * here holds three real duplicate-vote items (heights 3, 7, 12) between
 * 400 000-byte filler rows, so one pass reaches only the first real item
 * (4 store reads, cursor kept), the second tick the second, the third tick
 * the third and clears the cursor, and the fourth starts over from the front.
 * Every pending item is reached over successive ticks.
 * HOW IT CAN LIE: the fillers are bytes that do not decode as evidence (the
 * pass counts their size and skips them) — real 1 MiB-class items are not
 * built; sizes of the three real items are measured, not assumed. The peer
 * sink identifies a message by byte equality with the item's own encoding. */
typedef struct {
    const uint8_t *exp[5];
    size_t         elen[5];
    int            seen[5];
} bcx_t;

static bool bcx_send(void *c, size_t idx, const uint8_t *msg, size_t len)
{
    bcx_t *b = (bcx_t *)c;
    int    i;

    (void)idx;
    for (i = 0; i < 5; i++) {
        if (b->exp[i] != NULL && len == b->elen[i] &&
            memcmp(msg, b->exp[i], len) == 0) {
            b->seen[i]++;
        }
    }
    return true;
}

static int t_broadcast_bounded(mock_t *m)
{
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev[3];
    const int         key[3] = { 2, 3, 1 };
    const int64_t     eh[3] = { 3, 7, 12 };
    uint8_t           hh[CMT_TMHASH_SIZE];
    uint8_t          *tmp = (uint8_t *)malloc(1u << 16);
    uint8_t          *encs[3] = { NULL, NULL, NULL };
    uint8_t          *filler = (uint8_t *)malloc(400000u);
    const int64_t     fh[6] = { 4, 5, 6, 8, 9, 10 };
    const int64_t     heights[1] = { 15 };
    bcx_t             b;
    cmt_evr_cursor_t  cur;
    size_t            len, i, alen = 0;

    CHECK(tmp && filler && pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;
    memset(filler, 0xff, 400000u);
    memset(&b, 0, sizeof(b));
    for (i = 0; i < 3; i++) {
        CHECK(mk_dve(m, &ev[i], key[i], eh[i], 0, false) == 0, "dve");
        hash_of(&ev[i], hh);
        CHECK(cmt_pb_evidence_marshal(&ev[i], tmp, 1u << 16, &len) == CMT_OK &&
              s_put(m, eh[i], hh, tmp, len) == CMT_OK, "pending real item");
        if (i == 0) {
            alen = len;
        }
        encs[i] = (uint8_t *)malloc(1u << 16);
        CHECK(encs[i] && cmt_evr_encode(&ev[i], encs[i], 1u << 16, &b.elen[i]) == CMT_OK,
              "expected message");
        b.exp[i] = encs[i];
    }
    for (i = 0; i < 6; i++) {
        memset(hh, 0xA0 + (int)i, sizeof(hh));
        CHECK(s_put(m, fh[i], hh, filler, 400000u) == CMT_OK, "filler row");
    }
    CHECK(m->n_ent == 9, "nine pending rows, 1.2 MB of filler between the items");
    memset(b.seen, 0, sizeof(b.seen));
    memset(&cur, 0, sizeof(cur));

    /* the exact bound: a pass stops AFTER the row whose read brings the
     * stored bytes read to >= CMT_EVR_MAX_MSG_BYTES, so it may overshoot by
     * one row. Here: A + 2 fillers is still below it, A + 3 fillers reaches
     * it, so tick 1 reads exactly four rows */
    CHECK(alen + 2u * 400000u < CMT_EVR_MAX_MSG_BYTES &&
          alen + 3u * 400000u >= CMT_EVR_MAX_MSG_BYTES, "premise: the sizes");
    m->nexts = 0;
    CHECK(cmt_evr_broadcast(&p, 50, heights, 1, bcx_send, &b, &cur) == CMT_OK, "tick 1");
    CHECK(m->nexts == 4 && cur.have && cur.height == 6,
          "tick 1 read four rows (stopped after the row that reached the bound) "
          "and kept its place");
    CHECK(b.seen[0] == 1 && b.seen[1] == 0 && b.seen[2] == 0,
          "tick 1 reached only the first item");

    m->nexts = 0;
    CHECK(cmt_evr_broadcast(&p, 50, heights, 1, bcx_send, &b, &cur) == CMT_OK &&
          m->nexts == 4 && cur.have && cur.height == 10, "tick 2");
    CHECK(b.seen[0] == 1 && b.seen[1] == 1 && b.seen[2] == 0,
          "tick 2 reached the second item and did not repeat the first");

    m->nexts = 0;
    CHECK(cmt_evr_broadcast(&p, 50, heights, 1, bcx_send, &b, &cur) == CMT_OK &&
          m->nexts == 2 && !cur.have, "tick 3 reaches the end of the store");
    CHECK(b.seen[0] == 1 && b.seen[1] == 1 && b.seen[2] == 1,
          "every pending item was reached over successive ticks");

    CHECK(cmt_evr_broadcast(&p, 50, heights, 1, bcx_send, &b, &cur) == CMT_OK &&
          b.seen[0] == 2 && b.seen[1] == 1 && b.seen[2] == 1 && cur.have,
          "tick 4 starts over from the front");
    OK();
    for (i = 0; i < 3; i++) {
        free(encs[i]);
    }
    free(tmp); free(filler);
    mock_clear_store(m);
    cmt_evpool_free(&p);
    return 0;
}

/* ══ 13b. the store changes between ticks ══════════════════════════════════
 * PROVES: with the same store as 13, after tick 1 (cursor at height 6) one
 * item AHEAD of the cursor is removed (B, height 7), one is added ahead of
 * it (D, height 14) and one is added BEHIND it (E, height 2). Every item
 * that is still present is reached: C and D within the next two passes, E
 * (behind the cursor) on the pass after the wrap; the removed item B is
 * never sent again; nothing is sent twice inside one lap.
 * HOW IT CAN LIE: same fixture and filler caveats as 13. */
static int t_broadcast_churn(mock_t *m)
{
    cmt_evpool_t      p;
    cmt_pb_evidence_t ev[5];
    const int         key[5] = { 2, 3, 1, 0, 4 };
    const int64_t     eh[5] = { 3, 7, 12, 14, 2 };       /* A B C D E */
    uint8_t           hh[CMT_TMHASH_SIZE];
    uint8_t          *tmp = (uint8_t *)malloc(1u << 16);
    uint8_t          *encs[5] = { NULL, NULL, NULL, NULL, NULL };
    uint8_t          *filler = (uint8_t *)malloc(400000u);
    const int64_t     fh[6] = { 4, 5, 6, 8, 9, 10 };
    const int64_t     heights[1] = { 15 };
    bcx_t             b;
    cmt_evr_cursor_t  cur;
    size_t            len, i;
    uint8_t           hb[CMT_TMHASH_SIZE];

    CHECK(tmp && filler && pool_init(&p, m) == 0, "init");
    m->active = true; m->tip = CHAIN_LEN; m->n_age = 50;
    memset(filler, 0xff, 400000u);
    memset(&b, 0, sizeof(b));
    memset(&cur, 0, sizeof(cur));
    for (i = 0; i < 5; i++) {
        CHECK(mk_dve(m, &ev[i], key[i], eh[i], 0, false) == 0, "dve");
        encs[i] = (uint8_t *)malloc(1u << 16);
        CHECK(encs[i] && cmt_evr_encode(&ev[i], encs[i], 1u << 16, &b.elen[i]) == CMT_OK,
              "expected message");
        b.exp[i] = encs[i];
    }
    for (i = 0; i < 3; i++) {                           /* A B C pending */
        hash_of(&ev[i], hh);
        CHECK(cmt_pb_evidence_marshal(&ev[i], tmp, 1u << 16, &len) == CMT_OK &&
              s_put(m, eh[i], hh, tmp, len) == CMT_OK, "pending real item");
    }
    for (i = 0; i < 6; i++) {
        memset(hh, 0xA0 + (int)i, sizeof(hh));
        CHECK(s_put(m, fh[i], hh, filler, 400000u) == CMT_OK, "filler row");
    }

    CHECK(cmt_evr_broadcast(&p, 50, heights, 1, bcx_send, &b, &cur) == CMT_OK &&
          cur.have && cur.height == 6 &&
          b.seen[0] == 1 && b.seen[1] == 0 && b.seen[2] == 0, "tick 1: A only");

    hash_of(&ev[1], hb);                                 /* remove B */
    CHECK(s_del(m, eh[1], hb) == CMT_OK, "remove B");
    hash_of(&ev[3], hh);                                 /* add D ahead */
    CHECK(cmt_pb_evidence_marshal(&ev[3], tmp, 1u << 16, &len) == CMT_OK &&
          s_put(m, eh[3], hh, tmp, len) == CMT_OK, "add D");
    hash_of(&ev[4], hh);                                 /* add E behind */
    CHECK(cmt_pb_evidence_marshal(&ev[4], tmp, 1u << 16, &len) == CMT_OK &&
          s_put(m, eh[4], hh, tmp, len) == CMT_OK, "add E");

    CHECK(cmt_evr_broadcast(&p, 50, heights, 1, bcx_send, &b, &cur) == CMT_OK &&
          cur.have && cur.height == 10, "tick 2 (three fillers)");
    CHECK(cmt_evr_broadcast(&p, 50, heights, 1, bcx_send, &b, &cur) == CMT_OK &&
          !cur.have, "tick 3 reaches the end of the store");
    CHECK(b.seen[0] == 1 && b.seen[1] == 0 && b.seen[2] == 1 && b.seen[3] == 1 &&
          b.seen[4] == 0,
          "C and D (ahead of the cursor) were reached; the removed B never");
    CHECK(cmt_evr_broadcast(&p, 50, heights, 1, bcx_send, &b, &cur) == CMT_OK,
          "tick 4 (after the wrap)");
    CHECK(b.seen[4] == 1 && b.seen[0] == 2 && b.seen[1] == 0 && b.seen[2] == 1 &&
          b.seen[3] == 1,
          "E (added behind the cursor) is reached after the wrap; B stays gone");
    OK();
    for (i = 0; i < 5; i++) {
        free(encs[i]);
    }
    free(tmp); free(filler);
    mock_clear_store(m);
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
    if (t_cheap_admit(&m) != 0) return 1;
    if (t_dup_variants(&m) != 0) return 1;
    if (t_committed_variants(&m) != 0) return 1;
    if (t_broadcast_bounded(&m) != 0) return 1;
    if (t_broadcast_churn(&m) != 0) return 1;
    free(m.chain);
    tl_free();
    printf("test_cmt_evpool: %d checks OK\n", g_checks);
    return 0;
}
