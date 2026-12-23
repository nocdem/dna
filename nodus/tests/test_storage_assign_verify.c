/**
 * @file nodus/tests/test_storage_assign_verify.c
 * @brief Light storage node, package 2, plan rows T3 and T10
 *        (docs/plans/approved/2026-12-23-light-storage-node.md §10):
 *        nodus_sa_build() refuses each wrong input with ONE named refusal
 *        and its class, accepts the honest input, and produces the lists
 *        the chain's own rules give.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  The fixture is a complete generation-8 state built here, in memory,
 *  from public functions only: members of three frozen sets, three set
 *  headers, five segments, a chain-config list, a registry trie over 12
 *  nodes, a leg-5 proof (trie nodes + composition through "NDS.STOR.v3" and
 *  "NDS.SYS.v9" built by dna_v2_state_proof_cp_build over a synthetic
 *  domain head). The honest input is accepted and every list of the
 *  context is compared with this test's OWN brute-force rendezvous
 *  (score + dna_v2_hrw_rank_cmp over the members, not
 *  dna_v2_segment_holders_hrw). Then, one change at a time:
 *   A. each of the four lists (members, set headers, segments, chain
 *      config): a row dropped, added, changed, doubled, two rows swapped,
 *      the length cut by one byte, a field out of range; the root cases
 *      at the proof's height are BAD_NODE, at another height ASK_AGAIN,
 *      the shape cases (doubled, swapped, short, range) are BAD_NODE at
 *      EVERY height;
 *   B. each of the 20 sibling roots of the composition (4 of the storage
 *      composition, 16 of the SYSTEM one) flipped, the leg root flipped,
 *      the app_hash flipped, a header of height h and of height h + 2,
 *      generation 7, a composition one step short;
 *   C. a hidden R row (the root names it, the rows leave it out), and a
 *      chain that really has no later R row gives another holder count;
 *   D. the epoch length (T10): row 202 right, another value, missing,
 *      doubled, not at block 0, changed in transit; parameter 24 absent,
 *      late by one block, exactly at H - E; copy count 3 and 17, absent;
 *   E. set(H) missing (no assignment, nothing to delete), set(H - E)
 *      missing, an empty set(H), all members skipped, four sets, a gap, a
 *      set above H, members with no header, a stored S(H) that does not
 *      re-derive, 1025 members in one set, 1024 members with R = 16;
 *   F. the registry (plan 5.2 step 7): a status changed, a row of another
 *      height, a row left out although the proof says present (= UNKNOWN,
 *      never absent), a key already stored while the status changed, a
 *      proven-absent key with and without a row, a row of a key not asked,
 *      a tampered trie node, a proof of another registry;
 *   G. member keys: a wrong key is dropped and counted, a key of another
 *      fingerprint, a short answer, an unordered answer, a key for a
 *      fingerprint not asked, known keys kept / refused by their hash.
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  E = DNAC_EPOCH_LENGTH of the build (720 in the shipped build, 15 in the
 *  Genesis Protocol short-epoch build); every boundary is a multiple of it.
 *  h = 8E + 3, so H = 8E; sets 6E, 7E, 8E; R(H - E) = 6, R(H) = 5;
 *  12 registered members; 1030 for the large cases. The chain-config rows
 *  are fixtures shaped by the rule, except in group L: the testnet's own 17
 *  rows and the root of its trie leg 13, both read from a Foundation node's
 *  database on 2026-12-23 (rows at height 1,413,975, root at 1,413,978, the
 *  same 17 rows). The root is the chain's, not this test's: it pins the leaf,
 *  the key and the trie of that list to the running network. At E = 15 the
 *  same rows must be refused (the chain says 720).
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The roots of the fixture come from the same trie library the module
 *    calls; the fixture builds each trie twice (incremental evm_trie_set
 *    and evm_trie_full_root) and asserts they agree, which pins the library
 *    to itself, not to the chain: the chain's roots are pinned by
 *    test_hf9_kat and by test_storage_assign (T2) over the witness.
 *  - The brute-force reference uses dna_v2_segment_score; a wrong score
 *    function would be invisible here (pinned by test_hf9_kat).
 *  - A refusal is asserted by name AND class; a case that is refused for
 *    another reason fails on the name. A fixture whose mutation does not
 *    reach the checked byte would fail the same way (the honest case
 *    passes, the mutated one must not).
 *
 * ── MUTATIONS (one line each; apply, build, run, expect the group to fail)
 *  M1  nodus_storage_assign.c  stage_chaincfg: skip the root compare
 *      (`if (memcmp(root, c->roots.chaincfg, 64) != 0)` -> `if (0)`)
 *      -> groups A (chain config), C, D "changed in transit".
 *  M2  fail_mismatch(): `rows_h == proof_h ? BAD_NODE : ASK_AGAIN`
 *      swapped -> every class assertion of A.
 *  M3  nodus_sa_roots_from_composition: `header_height != h + 1` -> `!= h`
 *      -> group B header cases and all honest cases.
 *  M4  stage_epoch: drop the `n202 > 1` refusal -> D "doubled".
 *  M5  stage_registry: UNKNOWN -> NOT_REGISTERED for a left-out row -> F.
 *  M6  member_ks_impl: `c->boundary` -> `c->boundary - c->epoch_length` in
 *      the grace test, or drop the prev union -> the hold/probe checks.
 *  M7  copies_at: take the FIRST param-25 row instead of the last one with
 *      effective <= X -> group C and the honest hold lists.
 *  M8  stage_segments: the refusal of `published_height > U63_MAX` removed
 *      -> A "published_height >= 2^63"; and `rows_h == proof_h` in
 *      fail_mismatch forced true -> A "published after h (later height)".
 *  M9  key_matches(): `memcmp(...) == 0` -> `!= 0` -> group G.
 *  M10 stage_sets: compare against `H` instead of `H - E` for set_prev
 *      -> group E "set(H - E) missing" and the honest hold lists.
 *
 * Leaves behind: nothing (no file, no network).
 */

#include "storage/nodus_storage_assign.h"

#include "crypto/hash/qgp_sha3.h"
#include "dnac/dnac.h"
#include "dnac/domain_wire.h"
#include "dnac/ledger_ids.h"
#include "dnac/ledger_roots_v2.h"
#include "evm/trie/evm_trie.h"
#include "evm/trie/evm_trie_full.h"
#include "evm/trie/evm_trie_proof.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define E_LEN   ((uint64_t)DNAC_EPOCH_LENGTH)
#define NMX     1100u

static int g_checks = 0;
static char g_ctx[160] = "(setup)";

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, \
                __LINE__, (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

/* ── the nodes ──────────────────────────────────────────────────────── */

static uint8_t g_pk[NMX][DNAC_PUBKEY_SIZE];
static uint8_t g_fp[NMX][64];
static uint8_t g_stranger[64];

static void put_be64(uint64_t v, uint8_t *o) {
    for (int i = 7; i >= 0; i--) { o[i] = (uint8_t)v; v >>= 8; }
}
static void put_be32(uint32_t v, uint8_t *o) {
    o[0] = (uint8_t)(v >> 24); o[1] = (uint8_t)(v >> 16);
    o[2] = (uint8_t)(v >> 8);  o[3] = (uint8_t)v;
}

static int nodes_init(void) {
    for (unsigned i = 0; i < NMX; i++) {
        for (size_t j = 0; j < DNAC_PUBKEY_SIZE; j++)
            g_pk[i][j] = (uint8_t)(i * 37u + j * 11u + 5u);
        g_pk[i][0] = (uint8_t)(i & 0xff);
        g_pk[i][1] = (uint8_t)(i >> 8);
        g_pk[i][2] = 0xC3;
        if (qgp_sha3_512(g_pk[i], DNAC_PUBKEY_SIZE, g_fp[i]) != 0) return -1;
    }
    const uint8_t s[] = "t3-stranger";
    return qgp_sha3_512(s, sizeof(s), g_stranger);
}

/* ── the spec of one chain ──────────────────────────────────────────── */

typedef struct { uint8_t param; uint64_t v, eff, cb, nonce; } ccs_t;

typedef struct {
    uint64_t epoch;
    size_t   n;
    unsigned m[NMX];
    uint32_t fs[NMX];
    uint64_t gr[NMX];
    int      no_header;     /* members of this epoch have no header row   */
    int      bad_hash;      /* the header's S(H) is corrupted             */
} setspec_t;

typedef struct {
    unsigned  nm;           /* registered members 0..nm-1                 */
    uint64_t  h;
    ccs_t     cc[24];
    size_t    ncc;
    setspec_t set[5];
    size_t    nset;
    uint64_t  seg_pub[40];
    size_t    nseg;
    uint8_t   reg_status[NMX];
    unsigned  me, asker;
} spec_t;

static spec_t g_sp;

static void spec_cc(spec_t *s, uint8_t p, uint64_t v, uint64_t eff,
                    uint64_t nonce) {
    s->cc[s->ncc++] = (ccs_t){ p, v, eff, eff, nonce };
}

static setspec_t *spec_set(spec_t *s, uint64_t epoch, unsigned first,
                           unsigned count) {
    setspec_t *x = &s->set[s->nset++];
    memset(x, 0, sizeof(*x));
    x->epoch = epoch;
    x->n = count;
    for (unsigned i = 0; i < count; i++) x->m[i] = first + i;
    return x;
}

static void spec_default(spec_t *s) {
    memset(s, 0, sizeof(*s));
    s->nm = 12;
    s->h = 8 * E_LEN + 3;
    spec_cc(s, 24, 1, 5 * E_LEN + 2, 2);
    spec_cc(s, 25, 6, 7 * E_LEN, 3);
    spec_cc(s, 25, 5, 8 * E_LEN, 4);
    spec_cc(s, 202, E_LEN, 0, 0);
    spec_set(s, 6 * E_LEN, 0, 8);
    setspec_t *p = spec_set(s, 7 * E_LEN, 0, 10);
    p->fs[6] = 1;
    setspec_t *c = spec_set(s, 8 * E_LEN, 0, 11);
    c->fs[2] = 3;                              /* skipped for placement   */
    c->gr[4] = 8 * E_LEN + 10;                 /* in grace at H           */
    s->seg_pub[s->nseg++] = 5 * E_LEN;
    s->seg_pub[s->nseg++] = 5 * E_LEN;
    s->seg_pub[s->nseg++] = 6 * E_LEN;
    s->seg_pub[s->nseg++] = 7 * E_LEN;
    s->seg_pub[s->nseg++] = 8 * E_LEN + 2;     /* after H: not assigned   */
    for (unsigned i = 0; i < NMX; i++) s->reg_status[i] = DNA_V2_STORAGE_ACTIVE;
    s->reg_status[5] = DNA_V2_STORAGE_EXITING;
    s->me = 3;
    s->asker = 5;
}

static void seg_root_of(uint64_t k, uint8_t out[64]) {
    uint8_t pre[16] = "t3-seg.........";
    put_be64(k, pre + 8);
    (void)qgp_sha3_512(pre, sizeof(pre), out);
}

/* ── the in-memory node store of the registry trie ───────────────────── */

typedef struct { uint8_t d[64]; uint8_t *rlp; size_t n; } mnode_t;
typedef struct { mnode_t *v; size_t n, cap; } mstore_t;

static int ms_get(void *ctx, const uint8_t dg[64], uint8_t **rlp, size_t *len) {
    mstore_t *s = ctx;
    for (size_t i = 0; i < s->n; i++)
        if (memcmp(s->v[i].d, dg, 64) == 0) {
            uint8_t *c = malloc(s->v[i].n);
            if (!c) return -2;
            memcpy(c, s->v[i].rlp, s->v[i].n);
            *rlp = c;
            *len = s->v[i].n;
            return 0;
        }
    return 1;
}

static int ms_put(void *ctx, const uint8_t dg[64], const uint8_t *rlp,
                  size_t len) {
    mstore_t *s = ctx;
    for (size_t i = 0; i < s->n; i++)
        if (memcmp(s->v[i].d, dg, 64) == 0) return 0;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 64;
        mnode_t *nv = realloc(s->v, nc * sizeof(*nv));
        if (!nv) return -2;
        s->v = nv;
        s->cap = nc;
    }
    s->v[s->n].rlp = malloc(len);
    if (!s->v[s->n].rlp) return -2;
    memcpy(s->v[s->n].rlp, rlp, len);
    memcpy(s->v[s->n].d, dg, 64);
    s->v[s->n].n = len;
    s->n++;
    return 0;
}

static void ms_free(mstore_t *s) {
    for (size_t i = 0; i < s->n; i++) free(s->v[i].rlp);
    free(s->v);
    memset(s, 0, sizeof(*s));
}

/* the root of a trie, twice: the incremental trie (evm_trie_set into a
 * store) and the full rebuild; they must agree. The incremental store is
 * handed back when `keep` is set (the registry needs it for proofs). */
static int trie_root2(const uint8_t *keys, size_t klen,
                      const uint8_t (*vals)[64], size_t n, uint8_t root[64],
                      mstore_t *keep) {
    mstore_t ms;
    memset(&ms, 0, sizeof(ms));
    evm_trie_store_t st = { &ms, ms_get, ms_put };
    uint8_t empty[64], inc[64], full[64];
    evm_trie_t *t = NULL;
    int rc = -1;
    if (evm_trie_empty_root(empty) != 0 ||
        evm_trie_open(&st, empty, &t) != 0)
        goto out;
    for (size_t i = 0; i < n; i++)
        if (evm_trie_set(t, keys + i * klen, klen, vals[i], 64) != 0)
            goto out;
    if (evm_trie_commit(t, inc) != 0) goto out;
    {
        evm_trie_full_kv *kv = n ? malloc(n * sizeof(*kv)) : NULL;
        if (n && !kv) goto out;
        for (size_t i = 0; i < n; i++) {
            kv[i].key = keys + i * klen;
            kv[i].key_len = klen;
            kv[i].val = vals[i];
            kv[i].val_len = 64;
        }
        int frc = evm_trie_full_root(kv, n, 1, EVM_TRIE_FULL_SHA3_512, full);
        free(kv);
        if (frc != 0 || memcmp(inc, full, 64) != 0) goto out;
    }
    memcpy(root, inc, 64);
    rc = 0;
out:
    evm_trie_close(t);
    if (rc == 0 && keep) *keep = ms; else ms_free(&ms);
    return rc;
}

/* ── the fixture ────────────────────────────────────────────────────── */

typedef struct {
    uint8_t *members, *sets, *segs, *cc, *reg;
    size_t   members_len, sets_len, segs_len, cc_len, reg_len;
    uint64_t rows_h[5];                    /* members sets segs cc reg    */
    uint64_t h, header_height;
    int      generation;
    uint8_t  lr[64], app_hash[64];
    dna_v2_proof_step_t steps[DNA_V2_PROOF_STEPS_MAX];
    size_t   n_steps;
    uint8_t **node_own;
    const uint8_t **np;
    size_t  *nl;
    size_t   n_nodes;
    uint8_t  asked[3][64];
    size_t   n_asked;
    uint8_t  me[64];
    nodus_sa_key_t *keys;
    size_t   n_keys;
    uint8_t  roots[5][64];                 /* registry sets segs cc stmem */
} fx_t;

enum { LM = 0, LS, LG, LC, LR };           /* the five row lists          */

static void fx_free(fx_t *f) {
    free(f->members); free(f->sets); free(f->segs); free(f->cc); free(f->reg);
    for (size_t i = 0; i < f->n_nodes; i++) free(f->node_own[i]);
    free(f->node_own); free(f->np); free(f->nl); free(f->keys);
    memset(f, 0, sizeof(*f));
}

static void reg_row_bytes(unsigned i, uint8_t status, uint8_t *p) {
    memcpy(p, g_fp[i], 64);
    memset(p + 64, (int)(0x50 + (i & 0x0f)), 64);          /* payee        */
    put_be64(1000u + i, p + 128);                          /* bond         */
    p[136] = status;
    put_be64(1u + i, p + 137);                             /* registered   */
    put_be64(status == DNA_V2_STORAGE_ACTIVE ? 0u : 9u + i, p + 145);
    put_be32(i % 3u, p + 153);                             /* fail_streak  */
    put_be64(i % 4u, p + 157);                             /* grace_until  */
}

static void reg_row_decode(const uint8_t *p, dna_v2_storage_node_row_t *r) {
    memcpy(r->node_fp, p, 64);
    memcpy(r->payee_fp, p + 64, 64);
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[128 + i];
    r->bond = v;
    r->status = p[136];
    v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[137 + i];
    r->registered_height = v;
    v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[145 + i];
    r->exit_height = v;
    r->fail_streak = ((uint32_t)p[153] << 24) | ((uint32_t)p[154] << 16) |
                     ((uint32_t)p[155] << 8) | p[156];
    v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[157 + i];
    r->grace_until = v;
}

/* @return 0 / -1 */
static int fx_make(fx_t *f, const spec_t *sp) {
    memset(f, 0, sizeof(*f));
    f->h = sp->h;
    f->header_height = sp->h + 1;
    f->generation = NODUS_SA_RULESET_GEN;
    for (int i = 0; i < 5; i++) f->rows_h[i] = sp->h;

    /* members and set headers */
    size_t total = 0, nhdr = 0;
    for (size_t i = 0; i < sp->nset; i++) {
        total += sp->set[i].n;
        if (!sp->set[i].no_header) nhdr++;
    }
    f->members = malloc((total ? total : 1) * NODUS_SA_MEMBER_ROW_LEN);
    f->sets = malloc((nhdr ? nhdr : 1) * NODUS_SA_SETHDR_ROW_LEN);
    dna_v2_stmem_row_t *mr = malloc((total ? total : 1) * sizeof(*mr));
    uint64_t *he = malloc((nhdr ? nhdr : 1) * sizeof(*he));
    uint8_t (*hh)[64] = malloc((nhdr ? nhdr : 1) * 64);
    if (!f->members || !f->sets || !mr || !he || !hh) return -1;
    size_t mi = 0, hi = 0;
    for (size_t s = 0; s < sp->nset; s++) {
        const setspec_t *ss = &sp->set[s];
        unsigned order[NMX], pos[NMX];
        for (size_t i = 0; i < ss->n; i++) { order[i] = ss->m[i]; pos[i] = (unsigned)i; }
        /* sort the members of the set by fingerprint, keeping fs / gr */
        for (size_t i = 1; i < ss->n; i++)
            for (size_t j = i; j > 0 &&
                 memcmp(g_fp[order[j - 1]], g_fp[order[j]], 64) > 0; j--) {
                unsigned t = order[j]; order[j] = order[j - 1]; order[j - 1] = t;
                t = pos[j]; pos[j] = pos[j - 1]; pos[j - 1] = t;
            }
        uint8_t (*fps)[64] = malloc((ss->n ? ss->n : 1) * 64);
        if (!fps) return -1;
        for (size_t i = 0; i < ss->n; i++) {
            uint8_t *p = f->members + mi * NODUS_SA_MEMBER_ROW_LEN;
            put_be64(ss->epoch, p);
            memcpy(p + 8, g_fp[order[i]], 64);
            put_be32(ss->fs[pos[i]], p + 72);
            put_be64(ss->gr[pos[i]], p + 76);
            mr[mi].epoch_start = ss->epoch;
            memcpy(mr[mi].node_fp, g_fp[order[i]], 64);
            mr[mi].fail_streak = ss->fs[pos[i]];
            mr[mi].grace_until = ss->gr[pos[i]];
            memcpy(fps[i], g_fp[order[i]], 64);
            mi++;
        }
        if (!ss->no_header) {
            uint8_t sh[64];
            if (dna_v2_storage_set_hash_lim(ss->epoch,
                    (const uint8_t (*)[64])fps, ss->n,
                    DNA_V2_STORAGE_SET_LIMIT_GEN6, sh) != 0) {
                const uint8_t mark[] = "t3-oversize-set";   /* > 1024 members */
                if (qgp_sha3_512(mark, sizeof(mark), sh) != 0) return -1;
            }
            if (ss->bad_hash) sh[0] ^= 0x01;
            he[hi] = ss->epoch;
            memcpy(hh[hi], sh, 64);
            put_be64(ss->epoch, f->sets + hi * NODUS_SA_SETHDR_ROW_LEN);
            memcpy(f->sets + hi * NODUS_SA_SETHDR_ROW_LEN + 8, sh, 64);
            hi++;
        }
        free(fps);
    }
    f->members_len = total * NODUS_SA_MEMBER_ROW_LEN;
    f->sets_len = nhdr * NODUS_SA_SETHDR_ROW_LEN;
    if (dna_v2_stmem_root(mr, total, f->roots[4]) != 0 ||
        dna_v2_storage_sets_root(he, (const uint8_t (*)[64])hh, nhdr,
                                 f->roots[1]) != 0)
        return -1;
    free(mr); free(he); free(hh);

    /* segments */
    f->segs = malloc((sp->nseg ? sp->nseg : 1) * NODUS_SA_SEGMENT_ROW_LEN);
    uint8_t *sk = malloc((sp->nseg ? sp->nseg : 1) * 8);
    uint8_t (*sv)[64] = malloc((sp->nseg ? sp->nseg : 1) * 64);
    if (!f->segs || !sk || !sv) return -1;
    for (size_t i = 0; i < sp->nseg; i++) {
        uint8_t *p = f->segs + i * NODUS_SA_SEGMENT_ROW_LEN;
        uint8_t root[64];
        seg_root_of(i + 1, root);
        put_be64(i + 1, p);
        memcpy(p + 8, root, 64);
        put_be64(sp->seg_pub[i], p + 72);
        put_be64(i + 1, sk + i * 8);
        if (dna_v2_segment_leaf_hash_v2(i + 1, root, sp->seg_pub[i], sv[i])
            != 0) return -1;
    }
    f->segs_len = sp->nseg * NODUS_SA_SEGMENT_ROW_LEN;
    if (trie_root2(sk, 8, (const uint8_t (*)[64])sv, sp->nseg, f->roots[2],
                   NULL) != 0) return -1;
    free(sk); free(sv);

    /* chain config */
    f->cc = malloc((sp->ncc ? sp->ncc : 1) * NODUS_SA_CHAINCFG_ROW_LEN);
    uint8_t *ck = malloc((sp->ncc ? sp->ncc : 1) * 9);
    uint8_t (*cv)[64] = malloc((sp->ncc ? sp->ncc : 1) * 64);
    if (!f->cc || !ck || !cv) return -1;
    for (size_t i = 0; i < sp->ncc; i++) {
        const ccs_t *r = &sp->cc[i];
        uint8_t *p = f->cc + i * NODUS_SA_CHAINCFG_ROW_LEN;
        p[0] = r->param;
        put_be64(r->v, p + 1);
        put_be64(r->eff, p + 9);
        put_be64(r->cb, p + 17);
        put_be64(r->nonce, p + 25);
        ck[i * 9] = r->param;
        put_be64(r->eff, ck + i * 9 + 1);
        if (dna_v2_chain_config_leaf_hash(r->param, r->v, r->eff, r->cb,
                                          r->nonce, cv[i]) != 0) return -1;
    }
    f->cc_len = sp->ncc * NODUS_SA_CHAINCFG_ROW_LEN;
    if (trie_root2(ck, 9, (const uint8_t (*)[64])cv, sp->ncc, f->roots[3],
                   NULL) != 0) return -1;
    free(ck); free(cv);

    /* registry: every registered member in the trie; the asked ones */
    {
        uint8_t *rk = malloc((sp->nm ? sp->nm : 1) * 64);
        uint8_t (*rv)[64] = malloc((sp->nm ? sp->nm : 1) * 64);
        if (!rk || !rv) return -1;
        for (unsigned i = 0; i < sp->nm; i++) {
            uint8_t row[NODUS_SA_REGISTRY_ROW_LEN];
            dna_v2_storage_node_row_t d;
            reg_row_bytes(i, sp->reg_status[i], row);
            reg_row_decode(row, &d);
            memcpy(rk + i * 64, g_fp[i], 64);
            if (dna_v2_storage_node_leaf_hash(&d, rv[i]) != 0) return -1;
        }
        mstore_t ms;
        if (trie_root2(rk, 64, (const uint8_t (*)[64])rv, sp->nm,
                       f->roots[0], &ms) != 0) return -1;
        free(rk); free(rv);
        /* asked: me, asker, a stranger — ascending */
        const uint8_t *a[3] = { g_fp[sp->me], g_fp[sp->asker], g_stranger };
        unsigned id[3] = { sp->me, sp->asker, NMX };
        for (int i = 1; i < 3; i++)
            for (int j = i; j > 0 && memcmp(a[j - 1], a[j], 64) > 0; j--) {
                const uint8_t *tp = a[j]; a[j] = a[j - 1]; a[j - 1] = tp;
                unsigned tu = id[j]; id[j] = id[j - 1]; id[j - 1] = tu;
            }
        f->n_asked = 3;
        f->reg = malloc(3 * NODUS_SA_REGISTRY_ROW_LEN);
        if (!f->reg) return -1;
        evm_trie_store_t st = { &ms, ms_get, ms_put };
        evm_trie_proof_set_t set = {0};
        for (int i = 0; i < 3; i++) {
            memcpy(f->asked[i], a[i], 64);
            uint8_t path[64];
            if (evm_trie_proof_path_of_key(a[i], 64, path) != 0 ||
                evm_trie_prove_path(&st, f->roots[0], path, &set) != 0)
                return -1;
            if (id[i] < sp->nm) {
                reg_row_bytes(id[i], sp->reg_status[id[i]],
                              f->reg + f->reg_len);
                f->reg_len += NODUS_SA_REGISTRY_ROW_LEN;
            }
        }
        if (evm_trie_proof_set_finish(&set) != 0) return -1;
        f->n_nodes = set.n;
        f->node_own = calloc(set.n + 1, sizeof(*f->node_own));
        f->np = calloc(set.n + 1, sizeof(*f->np));
        f->nl = calloc(set.n + 1, sizeof(*f->nl));
        if (!f->node_own || !f->np || !f->nl) return -1;
        for (size_t i = 0; i < set.n; i++) {
            f->node_own[i] = malloc(set.v[i].len);
            if (!f->node_own[i]) return -1;
            memcpy(f->node_own[i], set.v[i].rlp, set.v[i].len);
            f->np[i] = f->node_own[i];
            f->nl[i] = set.v[i].len;
        }
        evm_trie_proof_set_free(&set);
        ms_free(&ms);
    }
    memcpy(f->me, g_fp[sp->me], 64);

    /* the composition: legs, a synthetic SYSTEM head, the leg-5 chain */
    uint8_t core[7][64], stor[4][64], sys[16][64], luh[1][64];
    for (int i = 0; i < 7; i++) memset(core[i], 0x10 + i, 64);
    for (int i = 0; i < 16; i++) memset(sys[i], 0x40 + i, 64);
    memcpy(stor[0], f->roots[0], 64);
    memcpy(stor[1], f->roots[1], 64);
    memset(stor[2], 0xA5, 64);                 /* reports: not used here   */
    memcpy(stor[3], f->roots[2], 64);
    memcpy(sys[2], f->roots[3], 64);
    memcpy(sys[11], f->roots[4], 64);
    if (dna_v2_storage_root_v3(stor[0], stor[1], stor[2], stor[3], sys[8]) != 0)
        return -1;
    dna_v2_domain_head_t head;
    memset(&head, 0, sizeof(head));
    head.domain_id = DNA_DOMAIN_SYSTEM;
    head.domain_height = sp->h;
    head.last_updated_global_height = sp->h;
    head.ruleset_version = 14;
    head.status = (uint8_t)DNA_DOMST_ACTIVE;
    if (dna_v2_system_root_v9(sys[0], sys[1], sys[2], sys[3], sys[4], sys[5],
            sys[6], sys[7], sys[8], sys[9], sys[10], sys[11], sys[12],
            sys[13], sys[14], sys[15], head.domain_state_root) != 0)
        return -1;
    memset(luh[0], 0x77, 64);
    dna_v2_proof_legs_t in;
    memset(&in, 0, sizeof(in));
    in.core = (const uint8_t (*)[64])core;
    in.stor = (const uint8_t (*)[64])stor;
    in.sys = (const uint8_t (*)[64])sys;
    in.heads = &head;
    in.luh = (const uint8_t (*)[64])luh;
    in.n_heads = 1;
    memset(in.replay, 0x88, 64);
    in.sys_v8 = 1;
    in.sys_v9 = 1;
    if (dna_v2_state_proof_cp_build(5, &in, f->steps, &f->n_steps, f->lr,
                                    f->app_hash) != 0 ||
        memcmp(f->lr, f->roots[0], 64) != 0)
        return -1;
    return 0;
}

static void fx_in(const fx_t *f, nodus_sa_in_t *in) {
    memset(in, 0, sizeof(*in));
    in->h = f->h;
    in->generation = f->generation;
    memcpy(in->lr, f->lr, 64);
    in->steps = f->steps;
    in->n_steps = f->n_steps;
    in->nodes = f->np;
    in->node_lens = f->nl;
    in->n_nodes = f->n_nodes;
    in->asked = (const uint8_t (*)[64])f->asked;
    in->n_asked = f->n_asked;
    in->header_height = f->header_height;
    memcpy(in->app_hash, f->app_hash, 64);
    in->members = (nodus_sa_rows_t){ f->members, f->members_len, f->rows_h[LM] };
    in->sets = (nodus_sa_rows_t){ f->sets, f->sets_len, f->rows_h[LS] };
    in->segments = (nodus_sa_rows_t){ f->segs, f->segs_len, f->rows_h[LG] };
    in->chaincfg = (nodus_sa_rows_t){ f->cc, f->cc_len, f->rows_h[LC] };
    in->registry = (nodus_sa_rows_t){ f->reg, f->reg_len, f->rows_h[LR] };
    memcpy(in->me, f->me, 64);
    in->known_keys = f->keys;
    in->n_known_keys = f->n_keys;
}

/* ── asserting a refusal / an acceptance ────────────────────────────── */

static int refuse(const char *name, const fx_t *f, nodus_sa_status_t st,
                  nodus_sa_class_t cls) {
    snprintf(g_ctx, sizeof(g_ctx), "%s", name);
    nodus_sa_in_t in;
    fx_in(f, &in);
    nodus_sa_ctx_t *c = NULL;
    nodus_sa_refusal_t why = { NODUS_SA_OK, NODUS_SA_CLASS_NONE };
    int rc = nodus_sa_build(&in, &c, &why);
    if (rc != -1 || c != NULL || why.status != st || why.cls != cls) {
        fprintf(stderr, "[%s] expected refusal %s/%s, got rc %d ctx %p "
                "%s/%s\n", name, nodus_sa_status_name(st),
                nodus_sa_class_name(cls), rc, (void *)c,
                nodus_sa_status_name(why.status),
                nodus_sa_class_name(why.cls));
        nodus_sa_ctx_free(c);
        return 1;
    }
    g_checks++;
    return 0;
}

static int take(const char *name, const fx_t *f, nodus_sa_ctx_t **out) {
    snprintf(g_ctx, sizeof(g_ctx), "%s", name);
    nodus_sa_in_t in;
    fx_in(f, &in);
    nodus_sa_ctx_t *c = NULL;
    nodus_sa_refusal_t why = { NODUS_SA_OK, NODUS_SA_CLASS_NONE };
    int rc = nodus_sa_build(&in, &c, &why);
    if (rc != 0 || !c) {
        fprintf(stderr, "[%s] expected acceptance, got %s/%s\n", name,
                nodus_sa_status_name(why.status),
                nodus_sa_class_name(why.cls));
        return 1;
    }
    g_checks++;
    *out = c;
    return 0;
}

/* a fixture from a spec, one expected refusal */
static int spec_refuse(const char *name, const spec_t *sp,
                       nodus_sa_status_t st, nodus_sa_class_t cls) {
    fx_t f;
    snprintf(g_ctx, sizeof(g_ctx), "%s (fixture)", name);
    CHECK(fx_make(&f, sp) == 0, "fixture builds");
    int rc = refuse(name, &f, st, cls);
    fx_free(&f);
    return rc;
}

/* ── the brute-force rendezvous of this test ────────────────────────── */

static int in_set_idx(const setspec_t *ss, unsigned mi, size_t *pos) {
    for (size_t i = 0; i < ss->n; i++)
        if (ss->m[i] == mi) { *pos = i; return 1; }
    return 0;
}

/* the holders of segment k (1-based) in set ss with R copies: member
 * indices, rank 0 first — by sorting, with the chain's score and rank
 * comparator but none of dna_v2_segment_holders_hrw */
static size_t brute_holders(const setspec_t *ss, uint64_t k, unsigned R,
                            unsigned out[16]) {
    uint8_t root[64], a[64];
    seg_root_of(k, root);
    (void)dna_v2_segment_assign_key(root, a);
    unsigned cand[NMX];
    uint8_t score[NMX][64];
    size_t nc = 0;
    for (size_t i = 0; i < ss->n; i++) {
        if (ss->fs[i] >= DNA_V2_STORAGE_FAIL_LIMIT) continue;
        cand[nc] = ss->m[i];
        (void)dna_v2_segment_score(a, g_fp[ss->m[i]], score[nc]);
        nc++;
    }
    /* selection sort by rank, first R */
    size_t n_out = 0;
    int used[NMX];
    memset(used, 0, sizeof(int) * nc);
    while (n_out < R && n_out < nc) {
        long best = -1;
        for (size_t i = 0; i < nc; i++) {
            if (used[i]) continue;
            if (best < 0 || dna_v2_hrw_rank_cmp(score[i], g_fp[cand[i]],
                                               score[best],
                                               g_fp[cand[best]]) > 0)
                best = (long)i;
        }
        used[best] = 1;
        out[n_out++] = cand[best];
    }
    return n_out;
}

static const setspec_t *set_at(const spec_t *sp, uint64_t epoch) {
    for (size_t i = 0; i < sp->nset; i++)
        if (sp->set[i].epoch == epoch && !sp->set[i].no_header)
            return &sp->set[i];
    return NULL;
}

static unsigned copies_of(const spec_t *sp, uint64_t X) {
    unsigned v = DNAC_STORAGE_COPIES_DEFAULT;
    for (size_t i = 0; i < sp->ncc; i++)
        if (sp->cc[i].param == (uint8_t)DNAC_CFG_STORAGE_COPIES &&
            sp->cc[i].eff <= X)
            v = (unsigned)sp->cc[i].v;
    return v;
}

/* the brute-force holders of every segment at the two boundaries, once per
 * chain: [0] = H, [1] = H - E */
typedef struct {
    size_t   n[2][40];
    unsigned who[2][40][16];
} bf_t;

static void bf_fill(const spec_t *sp, bf_t *b) {
    const uint64_t E = E_LEN, H = (sp->h / E) * E;
    memset(b, 0, sizeof(*b));
    for (int p = 0; p < 2; p++) {
        if (p == 1 && H < E) break;
        const uint64_t X = p ? H - E : H;
        const setspec_t *ss = set_at(sp, X);
        if (!ss) continue;
        for (size_t s = 0; s < sp->nseg; s++)
            if (sp->seg_pub[s] <= X)
                b->n[p][s] = brute_holders(ss, s + 1, copies_of(sp, X),
                                           b->who[p][s]);
    }
}

static int bf_has(const bf_t *b, int p, size_t s, unsigned mi) {
    for (size_t j = 0; j < b->n[p][s]; j++)
        if (b->who[p][s][j] == mi) return 1;
    return 0;
}

/* the ks member `mi` must hold, by the brute force; *assigned = set(H) */
static size_t expect_ks(const spec_t *sp, const bf_t *b, unsigned mi,
                        int probe, uint64_t *ks, int *assigned) {
    const uint64_t E = E_LEN, H = (sp->h / E) * E;
    const setspec_t *sh = set_at(sp, H);
    *assigned = sh != NULL;
    if (!sh) return 0;
    size_t pos;
    if (probe) {
        if (!in_set_idx(sh, mi, &pos)) return 0;
        if (H < sh->gr[pos]) return 0;                 /* in grace */
    }
    size_t n = 0;
    for (size_t s = 0; s < sp->nseg; s++)
        if (bf_has(b, 0, s, mi) || bf_has(b, 1, s, mi)) ks[n++] = s + 1;
    return n;
}

/* every member 0..nm-1 and the stranger: the context's lists equal the
 * brute force. *total gets the number of held entries (non-vacuity). */
static int check_lists(const char *name, const spec_t *sp,
                       const nodus_sa_ctx_t *c, size_t *total) {
    snprintf(g_ctx, sizeof(g_ctx), "%s: lists", name);
    static bf_t bf;
    bf_fill(sp, &bf);
    size_t tot = 0;
    for (unsigned mi = 0; mi <= sp->nm; mi++) {
        const uint8_t *fp = mi < sp->nm ? g_fp[mi] : g_stranger;
        for (int probe = 0; probe < 2; probe++) {
            uint64_t want[64], *got = NULL;
            size_t ng = 0;
            int assigned = 0;
            /* the stranger is member index NMX: in no set */
            size_t nw = expect_ks(sp, &bf, mi < sp->nm ? mi : NMX, probe,
                                  want, &assigned);
            int rc = probe ? nodus_sa_probe_ks(c, fp, &got, &ng)
                           : nodus_sa_member_ks(c, fp, &got, &ng);
            CHECK(rc == (assigned ? 0 : 1), "assigned <=> rc 0");
            CHECK(ng == nw, "the number of segments equals the brute force");
            for (size_t i = 0; i < ng; i++)
                CHECK(got[i] == want[i], "segment k equals the brute force");
            free(got);
            if (!probe) tot += ng;
        }
    }
    if (total) *total = tot;
    return 0;
}

/* ── mutations of the row bytes ─────────────────────────────────────── */

static uint8_t **list_buf(fx_t *f, int l) {
    switch (l) {
    case LM: return &f->members;
    case LS: return &f->sets;
    case LG: return &f->segs;
    case LC: return &f->cc;
    default: return &f->reg;
    }
}
static size_t *list_len(fx_t *f, int l) {
    switch (l) {
    case LM: return &f->members_len;
    case LS: return &f->sets_len;
    case LG: return &f->segs_len;
    case LC: return &f->cc_len;
    default: return &f->reg_len;
    }
}
static size_t row_len_of(int l) {
    static const size_t rl[5] = { NODUS_SA_MEMBER_ROW_LEN,
        NODUS_SA_SETHDR_ROW_LEN, NODUS_SA_SEGMENT_ROW_LEN,
        NODUS_SA_CHAINCFG_ROW_LEN, NODUS_SA_REGISTRY_ROW_LEN };
    return rl[l];
}

/* grow the list by one row of `fill` bytes (a fresh allocation) */
static int list_append(fx_t *f, int l, const uint8_t *row) {
    uint8_t **b = list_buf(f, l);
    size_t *n = list_len(f, l), rl = row_len_of(l);
    uint8_t *nb = malloc(*n + rl);
    if (!nb) return -1;
    if (*n) memcpy(nb, *b, *n);
    memcpy(nb + *n, row, rl);
    free(*b);
    *b = nb;
    *n += rl;
    return 0;
}

/* remove row i */
static void list_remove(fx_t *f, int l, size_t i) {
    uint8_t *b = *list_buf(f, l);
    size_t *n = list_len(f, l), rl = row_len_of(l);
    memmove(b + i * rl, b + (i + 1) * rl, *n - (i + 1) * rl);
    *n -= rl;
}

/* duplicate row i right after itself */
static int list_double(fx_t *f, int l, size_t i) {
    uint8_t **b = list_buf(f, l);
    size_t *n = list_len(f, l), rl = row_len_of(l);
    uint8_t *nb = malloc(*n + rl);
    if (!nb) return -1;
    memcpy(nb, *b, (i + 1) * rl);
    memcpy(nb + (i + 1) * rl, *b + i * rl, rl);
    memcpy(nb + (i + 2) * rl, *b + (i + 1) * rl, *n - (i + 1) * rl);
    free(*b);
    *b = nb;
    *n += rl;
    return 0;
}

static void list_swap(fx_t *f, int l, size_t i, size_t j) {
    uint8_t *b = *list_buf(f, l);
    size_t rl = row_len_of(l);
    uint8_t t[NODUS_SA_REGISTRY_ROW_LEN];
    memcpy(t, b + i * rl, rl);
    memcpy(b + i * rl, b + j * rl, rl);
    memcpy(b + j * rl, t, rl);
}

/* ── A: the four lists ──────────────────────────────────────────────── */

typedef struct {
    const char *list;
    int         l;
    size_t      change_row, change_off;   /* a byte that is a VALUE        */
    nodus_sa_status_t root_st;            /* a changed / dropped row       */
    uint8_t     add_row[NODUS_SA_REGISTRY_ROW_LEN];
    nodus_sa_status_t add_st;             /* an added row                  */
    nodus_sa_status_t double_st;          /* a doubled row                 */
} lcase_t;

static int group_a(void) {
    lcase_t L[4];
    memset(L, 0, sizeof(L));
    /* members: row 0 fail_streak low byte; sets: last byte of row 0's hash;
     * segments: a root byte of row 1; chain config: new_value low byte of
     * row 1 (the parameter-25 row at 7E). A doubled header makes four sets
     * before the rows are ever compared: SET_COUNT, as for an added one. */
    L[0] = (lcase_t){ "members", LM, 0, 75, NODUS_SA_ROOT_MEMBERS, {0},
                      NODUS_SA_ROOT_MEMBERS, NODUS_SA_ROWS_ORDER };
    L[1] = (lcase_t){ "sets", LS, 0, 71, NODUS_SA_ROOT_SETS, {0},
                      NODUS_SA_SET_COUNT, NODUS_SA_SET_COUNT };
    L[2] = (lcase_t){ "segments", LG, 1, 40, NODUS_SA_ROOT_SEGMENTS, {0},
                      NODUS_SA_ROOT_SEGMENTS, NODUS_SA_ROWS_ORDER };
    L[3] = (lcase_t){ "chaincfg", LC, 1, 8, NODUS_SA_ROOT_CHAINCFG, {0},
                      NODUS_SA_ROOT_CHAINCFG, NODUS_SA_ROWS_ORDER };
    /* the added rows, each in order after the last row and in range */
    put_be64(8 * E_LEN, L[0].add_row);                        /* epoch 8E   */
    memset(L[0].add_row + 8, 0xFF, 64);                       /* fp last    */
    put_be64(9 * E_LEN, L[1].add_row);                        /* a fourth header */
    memset(L[1].add_row + 8, 0x11, 64);
    put_be64(6, L[2].add_row);                                /* k = 6      */
    memset(L[2].add_row + 8, 0x22, 64);
    put_be64(8 * E_LEN + 1, L[2].add_row + 72);
    L[3].add_row[0] = 230;                                    /* a later parameter id */
    put_be64(1, L[3].add_row + 1);
    put_be64(3, L[3].add_row + 9);

    for (int t = 0; t < 4; t++) {
        const lcase_t *c = &L[t];
        char nm[96];
        fx_t f;
        spec_default(&g_sp);

        /* the honest list is accepted (positive control for every change) */
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        nodus_sa_ctx_t *ctx = NULL;
        snprintf(nm, sizeof(nm), "A.%s honest", c->list);
        if (take(nm, &f, &ctx)) return 1;
        nodus_sa_ctx_free(ctx);
        fx_free(&f);

        /* dropped */
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        list_remove(&f, c->l, *list_len(&f, c->l) / row_len_of(c->l) - 1);
        snprintf(nm, sizeof(nm), "A.%s dropped (same height)", c->list);
        if (refuse(nm, &f, c->root_st, NODUS_SA_CLASS_BAD_NODE)) return 1;
        f.rows_h[c->l] = f.h - 1;
        snprintf(nm, sizeof(nm), "A.%s dropped (other height)", c->list);
        if (refuse(nm, &f, c->root_st, NODUS_SA_CLASS_ASK_AGAIN)) return 1;
        fx_free(&f);

        /* added */
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        CHECK(list_append(&f, c->l, c->add_row) == 0, "append");
        snprintf(nm, sizeof(nm), "A.%s added (same height)", c->list);
        if (refuse(nm, &f, c->add_st, NODUS_SA_CLASS_BAD_NODE)) return 1;
        if (c->add_st != NODUS_SA_SET_COUNT) {
            f.rows_h[c->l] = f.h + 7;
            snprintf(nm, sizeof(nm), "A.%s added (other height)", c->list);
            if (refuse(nm, &f, c->add_st, NODUS_SA_CLASS_ASK_AGAIN)) return 1;
        }
        fx_free(&f);

        /* changed */
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        (*list_buf(&f, c->l))[c->change_row * row_len_of(c->l) +
                              c->change_off] ^= 0x01;
        snprintf(nm, sizeof(nm), "A.%s changed (same height)", c->list);
        if (refuse(nm, &f, c->root_st, NODUS_SA_CLASS_BAD_NODE)) return 1;
        f.rows_h[c->l] = f.h - 1;
        snprintf(nm, sizeof(nm), "A.%s changed (other height)", c->list);
        if (refuse(nm, &f, c->root_st, NODUS_SA_CLASS_ASK_AGAIN)) return 1;
        fx_free(&f);

        /* the shapes: never excused by another height */
        for (int hh = 0; hh < 2; hh++) {
            CHECK(fx_make(&f, &g_sp) == 0, "fixture");
            if (hh) f.rows_h[c->l] = f.h - 1;
            CHECK(list_double(&f, c->l, 0) == 0, "double");
            snprintf(nm, sizeof(nm), "A.%s doubled (%s)", c->list,
                     hh ? "other height" : "same height");
            if (refuse(nm, &f, c->double_st, NODUS_SA_CLASS_BAD_NODE))
                return 1;
            fx_free(&f);

            CHECK(fx_make(&f, &g_sp) == 0, "fixture");
            if (hh) f.rows_h[c->l] = f.h - 1;
            list_swap(&f, c->l, 0, 1);
            snprintf(nm, sizeof(nm), "A.%s swapped (%s)", c->list,
                     hh ? "other height" : "same height");
            if (refuse(nm, &f, NODUS_SA_ROWS_ORDER, NODUS_SA_CLASS_BAD_NODE))
                return 1;
            fx_free(&f);

            CHECK(fx_make(&f, &g_sp) == 0, "fixture");
            if (hh) f.rows_h[c->l] = f.h - 1;
            *list_len(&f, c->l) -= 1;
            snprintf(nm, sizeof(nm), "A.%s one byte short (%s)", c->list,
                     hh ? "other height" : "same height");
            if (refuse(nm, &f, NODUS_SA_ROWS_SHAPE, NODUS_SA_CLASS_BAD_NODE))
                return 1;
            fx_free(&f);
        }
    }

    /* ranges: one field outside its range, by list */
    {
        fx_t f;
        spec_default(&g_sp);
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        memset(f.members, 0, 8);                          /* epoch_start = 0 */
        CHECK(refuse("A.members epoch_start 0", &f, NODUS_SA_ROWS_RANGE,
                     NODUS_SA_CLASS_BAD_NODE) == 0, "range");
        fx_free(&f);
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        f.members[76] |= 0x80;                            /* grace >= 2^63   */
        CHECK(refuse("A.members grace_until >= 2^63", &f, NODUS_SA_ROWS_RANGE,
                     NODUS_SA_CLASS_BAD_NODE) == 0, "range");
        fx_free(&f);
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        memset(f.segs + 72, 0, 8);                        /* published = 0   */
        CHECK(refuse("A.segments published_height 0", &f, NODUS_SA_ROWS_RANGE,
                     NODUS_SA_CLASS_BAD_NODE) == 0, "range");
        fx_free(&f);
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        put_be64(f.h + 1, f.segs + 72);                   /* after the proof */
        /* not a malformed shape: the root differs. Rows of the proof's own
         * height cannot carry it (bad node); rows of a later height may
         * (ask again) */
        CHECK(refuse("A.segments published after h (same height)", &f,
                     NODUS_SA_ROOT_SEGMENTS, NODUS_SA_CLASS_BAD_NODE) == 0,
              "after h, same height");
        f.rows_h[LG] = f.h + 5;
        CHECK(refuse("A.segments published after h (later height)", &f,
                     NODUS_SA_ROOT_SEGMENTS, NODUS_SA_CLASS_ASK_AGAIN) == 0,
              "after h, later height");
        fx_free(&f);
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        f.segs[72] |= 0x80;                               /* >= 2^63         */
        CHECK(refuse("A.segments published_height >= 2^63", &f,
                     NODUS_SA_ROWS_RANGE, NODUS_SA_CLASS_BAD_NODE) == 0,
              "range 2^63");
        fx_free(&f);
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        f.cc[3 * NODUS_SA_CHAINCFG_ROW_LEN + 9] |= 0x80;  /* effective >= 2^63 */
        CHECK(refuse("A.chaincfg effective >= 2^63", &f, NODUS_SA_ROWS_RANGE,
                     NODUS_SA_CLASS_BAD_NODE) == 0, "range");
        fx_free(&f);
        /* a gap in the segment list (k = 1, 3, ...) */
        CHECK(fx_make(&f, &g_sp) == 0, "fixture");
        list_remove(&f, LG, 1);
        CHECK(refuse("A.segments gap", &f, NODUS_SA_ROWS_ORDER,
                     NODUS_SA_CLASS_BAD_NODE) == 0, "gap");
        fx_free(&f);
    }
    printf("  A. four lists: drop / add / change / double / swap / short / range  OK\n");
    return 0;
}

/* ── B: the proof ───────────────────────────────────────────────────── */

static int group_b(void) {
    fx_t f;
    char nm[96];
    spec_default(&g_sp);
    /* every one of the 20 roots of the two compositions, flipped */
    for (int comp = 0; comp < 2; comp++) {
        const unsigned n = comp ? 16 : 4;
        for (unsigned i = 0; i < n; i++) {
            CHECK(fx_make(&f, &g_sp) == 0, "fixture");
            f.steps[comp].legs[i][17] ^= 0x01;
            snprintf(nm, sizeof(nm), "B.%s root %u flipped",
                     comp ? "SYSTEM" : "storage", i);
            if (refuse(nm, &f, NODUS_SA_COMPOSITION, NODUS_SA_CLASS_BAD_NODE))
                return 1;
            fx_free(&f);
        }
    }
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    f.lr[0] ^= 1;
    CHECK(refuse("B.leg root flipped", &f, NODUS_SA_COMPOSITION,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "lr");
    fx_free(&f);
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    f.app_hash[63] ^= 1;
    CHECK(refuse("B.app_hash flipped", &f, NODUS_SA_COMPOSITION,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "app_hash");
    fx_free(&f);
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    f.n_steps -= 1;
    CHECK(refuse("B.composition one step short", &f, NODUS_SA_COMPOSITION,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "short");
    fx_free(&f);
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    f.header_height = f.h;                   /* the header of height h    */
    CHECK(refuse("B.header of height h", &f, NODUS_SA_HEADER_HEIGHT,
                 NODUS_SA_CLASS_CALLER) == 0, "header h");
    f.header_height = f.h + 2;
    CHECK(refuse("B.header of height h + 2", &f, NODUS_SA_HEADER_HEIGHT,
                 NODUS_SA_CLASS_CALLER) == 0, "header h+2");
    fx_free(&f);
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    f.generation = 7;
    CHECK(refuse("B.generation 7", &f, NODUS_SA_GENERATION,
                 NODUS_SA_CLASS_ROLE) == 0, "gen");
    fx_free(&f);
    printf("  B. proof: 20 roots flipped, lr, app_hash, header height, generation  OK\n");
    return 0;
}

/* ── H: the honest chain, its lists and the hidden R row ────────────── */

static int group_honest(void) {
    fx_t f;
    nodus_sa_ctx_t *c = NULL;
    spec_default(&g_sp);
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    if (take("H.honest", &f, &c)) return 1;
    CHECK(c->h == 8 * E_LEN + 3 && c->boundary == 8 * E_LEN &&
          c->epoch_length == E_LEN, "h, H and E");
    CHECK(c->copies_h == 5 && c->copies_prev == 6, "R(H) = 5, R(H - E) = 6");
    CHECK(c->have_set_h && c->have_set_prev && c->assigned, "both sets");
    CHECK(c->n_seg == 5 && c->n_cc == 4, "segments and chain config");
    CHECK(c->set_h.n == 11 && c->set_prev.n == 10, "members of the sets");
    CHECK(memcmp(c->roots.registry, f.roots[0], 64) == 0 &&
          memcmp(c->roots.stmem, f.roots[4], 64) == 0, "roots kept");
    CHECK(c->n_reg == 3, "three asked keys");
    const nodus_sa_reg_t *me = nodus_sa_reg_of(c, g_fp[3]);
    const nodus_sa_reg_t *ak = nodus_sa_reg_of(c, g_fp[5]);
    const nodus_sa_reg_t *st = nodus_sa_reg_of(c, g_stranger);
    CHECK(me && me->state == NODUS_SA_REG_PROVEN &&
          me->row.status == DNA_V2_STORAGE_ACTIVE &&
          me->row.bond == 1003, "me: proven ACTIVE row");
    CHECK(ak && ak->state == NODUS_SA_REG_PROVEN &&
          ak->row.status == DNA_V2_STORAGE_EXITING, "asker: proven EXITING");
    CHECK(st && st->state == NODUS_SA_REG_NOT_REGISTERED,
          "stranger: proven absent");
    CHECK(nodus_sa_reg_of(c, g_fp[7]) == NULL, "a key not asked has no result");
    /* no keys known: every member is missing (set(H - E) is a subset of
     * set(H) here, so it adds none) */
    CHECK(c->n_keys == 0 && c->n_missing == 11,
          "no keys known: the 11 members of set(H) are missing");
    size_t total = 0;
    if (check_lists("H.honest", &g_sp, c, &total)) return 1;
    CHECK(total > 0, "the fixture holds something (non-vacuity)");
    /* `me`'s own lists were computed at build */
    uint64_t *k = NULL;
    size_t nk = 0;
    CHECK(nodus_sa_member_ks(c, g_fp[3], &k, &nk) == 0 &&
          nk == c->n_hold, "me: hold list stored");
    for (size_t i = 0; i < nk; i++) CHECK(k[i] == c->hold[i], "hold[i]");
    free(k);
    /* the holders accessor, rank 0 first, equals the brute force */
    {
        const uint8_t *hp[16];
        size_t nh = 0;
        unsigned want[16];
        CHECK(nodus_sa_holders(c, 0, 0, hp, &nh) == 0, "holders(seg 1, H)");
        size_t nw = brute_holders(set_at(&g_sp, 8 * E_LEN), 1, 5, want);
        CHECK(nh == nw, "holder count");
        for (size_t j = 0; j < nh; j++)
            CHECK(memcmp(hp[j], g_fp[want[j]], 64) == 0, "holder j");
        CHECK(nodus_sa_holders(c, 4, 0, hp, &nh) == 0 && nh == 0,
              "a segment published after H has no holders");
        CHECK(nodus_sa_holders(c, 9, 0, hp, &nh) == -1, "bad index");
    }
    /* the member in grace is probed on nothing, holds what it holds */
    {
        uint64_t *ks = NULL, *pk = NULL;
        size_t nks = 0, npk = 99;
        CHECK(nodus_sa_member_ks(c, g_fp[4], &ks, &nks) == 0 &&
              nodus_sa_probe_ks(c, g_fp[4], &pk, &npk) == 0 && npk == 0,
              "member 4 is in grace at H: no probe");
        free(ks); free(pk);
    }
    nodus_sa_ctx_free(c);
    fx_free(&f);

    /* the hidden R row: the root names it, the rows leave it out */
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    list_remove(&f, LC, 2);                         /* (25, 5, 8E)         */
    CHECK(refuse("C.hidden R row (root names it)", &f, NODUS_SA_ROOT_CHAINCFG,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "hidden");
    fx_free(&f);
    /* and it matters: a chain that really has no such row gives R(H) = 6 */
    {
        spec_t *sp = &g_sp;
        spec_default(sp);
        sp->ncc = 0;
        spec_cc(sp, 24, 1, 5 * E_LEN + 2, 2);
        spec_cc(sp, 25, 6, 7 * E_LEN, 3);
        spec_cc(sp, 202, E_LEN, 0, 0);
        CHECK(fx_make(&f, sp) == 0, "fixture");
        if (take("C.no later R row", &f, &c)) return 1;
        CHECK(c->copies_h == 6 && c->copies_prev == 6, "R(H) = 6 then");
        const uint8_t *hp[16];
        size_t nh = 0;
        CHECK(nodus_sa_holders(c, 0, 0, hp, &nh) == 0 && nh == 6,
              "six holders where the other chain has five");
        if (check_lists("C.no later R row", sp, c, NULL)) return 1;
        nodus_sa_ctx_free(c);
        fx_free(&f);
    }
    printf("  H/C. honest chain, brute-force lists, hidden R row  OK\n");
    return 0;
}

/* ── D: epoch length, parameters 24 and 25 (T10) ────────────────────── */

static int group_d(void) {
    nodus_sa_ctx_t *c = NULL;
    fx_t f;
    spec_t *sp = &g_sp;

    spec_default(sp);                        /* right: goes on             */
    CHECK(fx_make(&f, sp) == 0, "fixture");
    if (take("D.row 202 right", &f, &c)) return 1;
    CHECK(c->epoch_length == E_LEN, "E read from the row");
    nodus_sa_ctx_free(c);
    fx_free(&f);

    spec_default(sp);                        /* another value: stops       */
    sp->cc[3].v = E_LEN == 720 ? 15 : 720;
    CHECK(spec_refuse("D.row 202 another value", sp,
                      NODUS_SA_EPOCH_LENGTH_DIFFERS, NODUS_SA_CLASS_ROLE) == 0,
          "differs");
    spec_default(sp);
    sp->cc[3].v = E_LEN + 1;
    CHECK(spec_refuse("D.row 202 one more", sp, NODUS_SA_EPOCH_LENGTH_DIFFERS,
                      NODUS_SA_CLASS_ROLE) == 0, "differs by one");

    spec_default(sp);                        /* missing: refuses, never a default */
    sp->ncc = 3;
    CHECK(spec_refuse("D.row 202 missing", sp, NODUS_SA_EPOCH_ROW_MISSING,
                      NODUS_SA_CLASS_ROLE) == 0, "missing");

    spec_default(sp);                        /* doubled                    */
    sp->ncc = 0;
    spec_cc(sp, 24, 1, 5 * E_LEN + 2, 2);
    spec_cc(sp, 25, 6, 7 * E_LEN, 3);
    spec_cc(sp, 25, 5, 8 * E_LEN, 4);
    spec_cc(sp, 202, E_LEN, 0, 0);
    spec_cc(sp, 202, E_LEN, 1, 1);
    CHECK(spec_refuse("D.row 202 doubled", sp, NODUS_SA_EPOCH_ROW_DOUBLED,
                      NODUS_SA_CLASS_ROLE) == 0, "doubled");

    spec_default(sp);                        /* not at block 0             */
    sp->cc[3].eff = 5;
    sp->cc[3].cb = 5;
    CHECK(spec_refuse("D.row 202 not at block 0", sp,
                      NODUS_SA_EPOCH_ROW_MISSING, NODUS_SA_CLASS_ROLE) == 0,
          "not at 0");

    spec_default(sp);                        /* changed in transit         */
    CHECK(fx_make(&f, sp) == 0, "fixture");
    f.cc[3 * NODUS_SA_CHAINCFG_ROW_LEN + 8] ^= 0x01;
    CHECK(refuse("D.row 202 changed in transit", &f, NODUS_SA_ROOT_CHAINCFG,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "transit");
    fx_free(&f);

    /* parameter 24 */
    spec_default(sp);
    sp->ncc = 3;                             /* no row 24: rows 25, 202    */
    sp->cc[0] = sp->cc[1];
    sp->cc[1] = sp->cc[2];
    sp->cc[2] = (ccs_t){ 202, E_LEN, 0, 0, 0 };
    CHECK(spec_refuse("D.parameter 24 absent", sp,
                      NODUS_SA_RULESET_NOT_IN_FORCE, NODUS_SA_CLASS_ROLE) == 0,
          "p24 absent");
    spec_default(sp);
    sp->cc[0].eff = 7 * E_LEN + 1;           /* one block too late         */
    sp->cc[0].cb = sp->cc[0].eff;
    CHECK(spec_refuse("D.parameter 24 one block after H - E", sp,
                      NODUS_SA_RULESET_NOT_IN_FORCE, NODUS_SA_CLASS_ROLE) == 0,
          "p24 late");
    spec_default(sp);
    sp->cc[0].eff = 7 * E_LEN;               /* exactly at H - E: in force */
    sp->cc[0].cb = sp->cc[0].eff;
    CHECK(fx_make(&f, sp) == 0, "fixture");
    if (take("D.parameter 24 exactly at H - E", &f, &c)) return 1;
    nodus_sa_ctx_free(c);
    fx_free(&f);
    /* H - E below the first epoch */
    spec_default(sp);
    sp->h = E_LEN + 1;
    sp->nset = 0;
    sp->nseg = 0;
    spec_set(sp, E_LEN, 0, 3);
    CHECK(spec_refuse("D.H - E = 0", sp, NODUS_SA_RULESET_NOT_IN_FORCE,
                      NODUS_SA_CLASS_ROLE) == 0, "H = E");
    spec_default(sp);
    sp->h = E_LEN - 1;                       /* H = 0                      */
    sp->nset = 0;
    sp->nseg = 0;
    CHECK(spec_refuse("D.H = 0", sp, NODUS_SA_RULESET_NOT_IN_FORCE,
                      NODUS_SA_CLASS_ROLE) == 0, "H = 0");

    /* parameter 25 */
    for (int pass = 0; pass < 2; pass++) {
        spec_default(sp);
        sp->cc[2].v = pass ? 17 : 3;
        CHECK(spec_refuse(pass ? "D.copies 17" : "D.copies 3", sp,
                          NODUS_SA_COPIES_RANGE, NODUS_SA_CLASS_ROLE) == 0,
              "copies");
    }
    spec_default(sp);                        /* no row 25: the default 4   */
    sp->ncc = 0;
    spec_cc(sp, 24, 1, 5 * E_LEN + 2, 2);
    spec_cc(sp, 202, E_LEN, 0, 0);
    CHECK(fx_make(&f, sp) == 0, "fixture");
    if (take("D.no parameter 25", &f, &c)) return 1;
    CHECK(c->copies_h == 4 && c->copies_prev == 4, "default R");
    if (check_lists("D.no parameter 25", sp, c, NULL)) return 1;
    nodus_sa_ctx_free(c);
    fx_free(&f);
    printf("  D. epoch length (T10), parameters 24 and 25  OK\n");
    return 0;
}

/* ── E: the sets ────────────────────────────────────────────────────── */

static int group_e(void) {
    nodus_sa_ctx_t *c = NULL;
    fx_t f;
    spec_t *sp = &g_sp;
    size_t tot = 0;

    /* set(H) missing: no assignment, nothing to delete */
    spec_default(sp);
    sp->nset = 2;                            /* 6E and 7E only             */
    sp->h = 8 * E_LEN + 3;
    CHECK(fx_make(&f, sp) == 0, "fixture");
    if (take("E.set(H) missing", &f, &c)) return 1;
    CHECK(!c->have_set_h && c->have_set_prev && !c->assigned &&
          c->hold == NULL && c->n_hold == 0 && c->probe == NULL,
          "no assignment");
    {
        uint64_t *k = NULL;
        size_t n = 7;
        CHECK(nodus_sa_member_ks(c, g_fp[1], &k, &n) == 1 && !k && n == 0,
              "member_ks: 1 = no assignment, never an empty list");
        CHECK(nodus_sa_probe_ks(c, g_fp[1], &k, &n) == 1, "probe: 1");
    }
    nodus_sa_ctx_free(c);
    fx_free(&f);

    /* set(H - E) missing: its line is empty */
    spec_default(sp);
    sp->nset = 0;
    spec_set(sp, 8 * E_LEN, 0, 11)->fs[2] = 3;
    CHECK(fx_make(&f, sp) == 0, "fixture");
    if (take("E.set(H - E) missing", &f, &c)) return 1;
    CHECK(c->have_set_h && !c->have_set_prev, "only set(H)");
    if (check_lists("E.set(H - E) missing", sp, c, &tot)) return 1;
    CHECK(tot > 0, "set(H) alone holds something");
    nodus_sa_ctx_free(c);
    fx_free(&f);

    /* an empty set(H): assigned, nobody holds from it */
    spec_default(sp);
    sp->nset = 2;
    spec_set(sp, 8 * E_LEN, 0, 0);
    CHECK(fx_make(&f, sp) == 0, "fixture");
    if (take("E.empty set(H)", &f, &c)) return 1;
    CHECK(c->have_set_h && c->set_h.n == 0 && c->assigned, "empty but there");
    if (check_lists("E.empty set(H)", sp, c, NULL)) return 1;
    nodus_sa_ctx_free(c);
    fx_free(&f);

    /* all members skipped at H */
    spec_default(sp);
    for (size_t i = 0; i < sp->set[2].n; i++) sp->set[2].fs[i] = 3;
    CHECK(fx_make(&f, sp) == 0, "fixture");
    if (take("E.all members skipped at H", &f, &c)) return 1;
    if (check_lists("E.all members skipped at H", sp, c, NULL)) return 1;
    {
        const uint8_t *hp[16];
        size_t nh = 9;
        CHECK(nodus_sa_holders(c, 0, 0, hp, &nh) == 0 && nh == 0,
              "no holder at H");
        CHECK(nodus_sa_holders(c, 0, 1, hp, &nh) == 0 && nh > 0,
              "holders at H - E remain");
    }
    nodus_sa_ctx_free(c);
    fx_free(&f);

    /* the structure of the sets */
    spec_default(sp);                        /* four sets                  */
    sp->nset = 0;
    spec_set(sp, 5 * E_LEN, 0, 4);
    spec_set(sp, 6 * E_LEN, 0, 8);
    spec_set(sp, 7 * E_LEN, 0, 10);
    spec_set(sp, 8 * E_LEN, 0, 11);
    CHECK(spec_refuse("E.four sets", sp, NODUS_SA_SET_COUNT,
                      NODUS_SA_CLASS_BAD_NODE) == 0, "four");
    spec_default(sp);                        /* a gap                      */
    sp->nset = 0;
    spec_set(sp, 6 * E_LEN, 0, 8);
    spec_set(sp, 8 * E_LEN, 0, 11);
    CHECK(spec_refuse("E.sets 6E and 8E", sp, NODUS_SA_SET_EPOCHS,
                      NODUS_SA_CLASS_ROLE) == 0, "gap");
    spec_default(sp);                        /* above H                    */
    sp->nset = 0;
    spec_set(sp, 7 * E_LEN, 0, 10);
    spec_set(sp, 8 * E_LEN, 0, 11);
    spec_set(sp, 9 * E_LEN, 0, 11);
    CHECK(spec_refuse("E.a set above H", sp, NODUS_SA_SET_EPOCHS,
                      NODUS_SA_CLASS_ROLE) == 0, "above H");
    spec_default(sp);                        /* off the grid               */
    sp->nset = 0;
    spec_set(sp, 7 * E_LEN + 1, 0, 10);
    spec_set(sp, 8 * E_LEN + 1, 0, 11);
    CHECK(spec_refuse("E.sets off the boundary grid", sp,
                      NODUS_SA_SET_EPOCHS, NODUS_SA_CLASS_ROLE) == 0, "grid");
    spec_default(sp);                        /* members, no header         */
    sp->nset = 0;
    spec_set(sp, 5 * E_LEN, 0, 4)->no_header = 1;
    spec_set(sp, 6 * E_LEN, 0, 8);
    spec_set(sp, 7 * E_LEN, 0, 10);
    spec_set(sp, 8 * E_LEN, 0, 11);
    CHECK(spec_refuse("E.members with no header", sp, NODUS_SA_SET_ORPHAN,
                      NODUS_SA_CLASS_ROLE) == 0, "orphan");
    spec_default(sp);                        /* S(H) that does not derive  */
    sp->set[2].bad_hash = 1;
    CHECK(spec_refuse("E.S(H) does not re-derive from the members", sp,
                      NODUS_SA_SET_HASH, NODUS_SA_CLASS_ROLE) == 0, "hash");

    /* sizes: 1025 members in one set, then 1024 with R = 16 */
    spec_default(sp);
    sp->nm = 1030;
    sp->nset = 0;
    spec_set(sp, 7 * E_LEN, 0, 1024);
    spec_set(sp, 8 * E_LEN, 0, 1025);
    CHECK(spec_refuse("E.1025 members in one set", sp, NODUS_SA_ROWS_SHAPE,
                      NODUS_SA_CLASS_BAD_NODE) == 0, "1025");
    spec_default(sp);
    sp->nm = 1030;
    sp->nset = 0;
    spec_set(sp, 6 * E_LEN, 0, 1024);
    spec_set(sp, 7 * E_LEN, 3, 1024);
    spec_set(sp, 8 * E_LEN, 6, 1024);
    sp->set[2].fs[10] = 3;
    sp->cc[2].v = 16;                        /* R(H) = 16                  */
    sp->cc[1].v = 16;
    CHECK(fx_make(&f, sp) == 0, "large fixture");
    if (take("E.1024 members, R = 16", &f, &c)) return 1;
    CHECK(c->copies_h == 16 && c->set_h.n == 1024 && c->set_prev.n == 1024,
          "1024 members, R = 16");
    {
        const uint8_t *hp[16];
        size_t nh = 0;
        CHECK(nodus_sa_holders(c, 0, 0, hp, &nh) == 0 && nh == 16,
              "sixteen holders");
    }
    if (check_lists("E.1024 members, R = 16", sp, c, &tot)) return 1;
    CHECK(tot > 0, "large fixture holds something");
    nodus_sa_ctx_free(c);
    fx_free(&f);
    printf("  E. sets: missing / empty / skipped / count / gap / orphan / hash / 1024  OK\n");
    return 0;
}

/* ── F: the registry ────────────────────────────────────────────────── */

static int group_f(void) {
    nodus_sa_ctx_t *c = NULL;
    fx_t f;
    spec_default(&g_sp);
    /* position of a fingerprint's row in the (ascending) answer */
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    CHECK(f.reg_len == 2 * NODUS_SA_REGISTRY_ROW_LEN, "two rows (me, asker)");
    size_t me_row = memcmp(g_fp[3], g_fp[5], 64) < 0 ? 0 : 1;
    size_t ak_row = 1 - me_row;

    /* a status changed: the row no longer hashes to the proven value */
    f.reg[me_row * NODUS_SA_REGISTRY_ROW_LEN + 136] = DNA_V2_STORAGE_EXITING;
    CHECK(refuse("F.status changed", &f, NODUS_SA_REGISTRY_ROW,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "status");
    /* the same row, from an answer of another height: ask again */
    f.rows_h[LR] = f.h - 1;
    CHECK(refuse("F.row of another height", &f, NODUS_SA_REGISTRY_ROW,
                 NODUS_SA_CLASS_ASK_AGAIN) == 0, "other height");
    fx_free(&f);

    /* a key already stored does not replace the status */
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    f.keys = malloc(sizeof(*f.keys));
    CHECK(f.keys != NULL, "alloc");
    memcpy(f.keys[0].fp, g_fp[3], 64);
    memcpy(f.keys[0].pk, g_pk[3], DNAC_PUBKEY_SIZE);
    f.n_keys = 1;
    f.reg[me_row * NODUS_SA_REGISTRY_ROW_LEN + 136] = DNA_V2_STORAGE_RELEASED;
    CHECK(refuse("F.key stored, status changed", &f, NODUS_SA_REGISTRY_ROW,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "key is not status");
    fx_free(&f);

    /* a row left out although the proof says present: unknown, never absent */
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    list_remove(&f, LR, me_row);
    if (take("F.row left out", &f, &c)) return 1;
    {
        const nodus_sa_reg_t *me = nodus_sa_reg_of(c, g_fp[3]);
        const nodus_sa_reg_t *ak = nodus_sa_reg_of(c, g_fp[5]);
        CHECK(me && me->state == NODUS_SA_REG_UNKNOWN, "me: UNKNOWN");
        CHECK(ak && ak->state == NODUS_SA_REG_PROVEN, "asker: still proven");
        CHECK(me->state != NODUS_SA_REG_NOT_REGISTERED, "never absent");
    }
    nodus_sa_ctx_free(c);
    /* all rows left out */
    list_remove(&f, LR, 0);
    if (take("F.every row left out", &f, &c)) return 1;
    CHECK(nodus_sa_reg_of(c, g_fp[5])->state == NODUS_SA_REG_UNKNOWN &&
          nodus_sa_reg_of(c, g_stranger)->state == NODUS_SA_REG_NOT_REGISTERED,
          "unknown for the present, absent only for the proven absent");
    nodus_sa_ctx_free(c);
    fx_free(&f);

    /* proven absent: a row for it cannot be right */
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    {
        uint8_t row[NODUS_SA_REGISTRY_ROW_LEN];
        reg_row_bytes(9, DNA_V2_STORAGE_ACTIVE, row);
        memcpy(row, g_stranger, 64);
        /* appended in ascending position: the stranger sorts somewhere; put
         * it in order by rebuilding the answer */
        uint8_t *nb = malloc(f.reg_len + NODUS_SA_REGISTRY_ROW_LEN);
        CHECK(nb != NULL, "alloc");
        size_t n = f.reg_len / NODUS_SA_REGISTRY_ROW_LEN, w = 0;
        int placed = 0;
        for (size_t i = 0; i < n; i++) {
            const uint8_t *p = f.reg + i * NODUS_SA_REGISTRY_ROW_LEN;
            if (!placed && memcmp(g_stranger, p, 64) < 0) {
                memcpy(nb + w, row, sizeof(row)); w += sizeof(row); placed = 1;
            }
            memcpy(nb + w, p, NODUS_SA_REGISTRY_ROW_LEN);
            w += NODUS_SA_REGISTRY_ROW_LEN;
        }
        if (!placed) { memcpy(nb + w, row, sizeof(row)); w += sizeof(row); }
        free(f.reg);
        f.reg = nb;
        f.reg_len = w;
    }
    CHECK(refuse("F.proven absent, a row given", &f, NODUS_SA_REGISTRY_ROW,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "absent with a row");
    fx_free(&f);

    /* a row of a key that was not asked */
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    {
        uint8_t row[NODUS_SA_REGISTRY_ROW_LEN];
        reg_row_bytes(9, DNA_V2_STORAGE_ACTIVE, row);
        uint8_t *nb = malloc(f.reg_len + sizeof(row));
        CHECK(nb != NULL, "alloc");
        size_t n = f.reg_len / NODUS_SA_REGISTRY_ROW_LEN, w = 0;
        int placed = 0;
        for (size_t i = 0; i < n; i++) {
            const uint8_t *p = f.reg + i * NODUS_SA_REGISTRY_ROW_LEN;
            if (!placed && memcmp(row, p, 64) < 0) {
                memcpy(nb + w, row, sizeof(row)); w += sizeof(row); placed = 1;
            }
            memcpy(nb + w, p, NODUS_SA_REGISTRY_ROW_LEN);
            w += NODUS_SA_REGISTRY_ROW_LEN;
        }
        if (!placed) { memcpy(nb + w, row, sizeof(row)); w += sizeof(row); }
        free(f.reg);
        f.reg = nb;
        f.reg_len = w;
    }
    CHECK(refuse("F.row of a key not asked", &f, NODUS_SA_ROWS_ORDER,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "not asked");
    fx_free(&f);

    /* the answer out of order, doubled, or short */
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    list_swap(&f, LR, 0, 1);
    CHECK(refuse("F.rows out of order", &f, NODUS_SA_ROWS_ORDER,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "order");
    list_swap(&f, LR, 0, 1);
    f.reg_len -= 1;
    CHECK(refuse("F.rows one byte short", &f, NODUS_SA_ROWS_SHAPE,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "short");
    fx_free(&f);
    /* a status outside 1..3 */
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    f.reg[ak_row * NODUS_SA_REGISTRY_ROW_LEN + 136] = 0;
    CHECK(refuse("F.status 0", &f, NODUS_SA_ROWS_RANGE,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "status 0");
    fx_free(&f);

    /* the trie proof: a node changed; a proof of another registry */
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    CHECK(f.n_nodes > 0, "the proof has nodes");
    f.node_own[0][f.nl[0] - 1] ^= 0x01;
    CHECK(refuse("F.a trie node changed", &f, NODUS_SA_TRIE_PROOF,
                 NODUS_SA_CLASS_BAD_NODE) == 0, "node");
    fx_free(&f);
    {
        fx_t g;
        spec_t other = g_sp;
        other.reg_status[3] = DNA_V2_STORAGE_RELEASED;
        CHECK(fx_make(&f, &g_sp) == 0 && fx_make(&g, &other) == 0, "two");
        /* the honest composition of f, the trie nodes of g */
        for (size_t i = 0; i < f.n_nodes; i++) free(f.node_own[i]);
        free(f.node_own); free(f.np); free(f.nl);
        f.node_own = g.node_own; f.np = g.np; f.nl = g.nl;
        f.n_nodes = g.n_nodes;
        g.node_own = NULL; g.np = NULL; g.nl = NULL; g.n_nodes = 0;
        CHECK(refuse("F.a proof of another registry", &f, NODUS_SA_TRIE_PROOF,
                     NODUS_SA_CLASS_BAD_NODE) == 0, "other registry");
        fx_free(&f);
        fx_free(&g);
    }
    /* no `me` among the asked keys */
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    f.me[0] ^= 0xFF;
    CHECK(refuse("F.me not among the asked keys", &f, NODUS_SA_ARGUMENT,
                 NODUS_SA_CLASS_CALLER) == 0, "me");
    fx_free(&f);
    printf("  F. registry: status, height, left out = unknown, absent, tampered proof  OK\n");
    return 0;
}

/* ── G: member keys ─────────────────────────────────────────────────── */

static int group_g(void) {
    spec_default(&g_sp);
    uint8_t asked[3][64];
    memcpy(asked[0], g_fp[1], 64);
    memcpy(asked[1], g_fp[4], 64);
    memcpy(asked[2], g_fp[8], 64);
    for (int i = 1; i < 3; i++)
        for (int j = i; j > 0 && memcmp(asked[j - 1], asked[j], 64) > 0; j--) {
            uint8_t t[64];
            memcpy(t, asked[j], 64); memcpy(asked[j], asked[j - 1], 64);
            memcpy(asked[j - 1], t, 64);
        }
    unsigned id[3];
    for (int i = 0; i < 3; i++)
        for (unsigned m = 0; m < 12; m++)
            if (memcmp(asked[i], g_fp[m], 64) == 0) id[i] = m;
    uint8_t rows[3 * NODUS_SA_KEY_ROW_LEN];
    for (int i = 0; i < 3; i++) {
        memcpy(rows + i * NODUS_SA_KEY_ROW_LEN, g_fp[id[i]], 64);
        memcpy(rows + i * NODUS_SA_KEY_ROW_LEN + 64, g_pk[id[i]],
               DNAC_PUBKEY_SIZE);
    }
    nodus_sa_key_t *k = NULL;
    size_t n = 0, rej = 0;
    nodus_sa_refusal_t why;

    CHECK(nodus_sa_keys_check(rows, sizeof(rows), (const uint8_t (*)[64])asked,
                              3, &k, &n, &rej, &why) == 0 && n == 3 &&
          rej == 0, "three right keys kept");
    for (size_t i = 0; i < n; i++)
        CHECK(memcmp(k[i].pk, g_pk[id[i]], DNAC_PUBKEY_SIZE) == 0, "pk kept");
    free(k);

    /* a wrong key: the fingerprint is the row's, the key is another's */
    rows[NODUS_SA_KEY_ROW_LEN + 64 + 100] ^= 0x01;
    CHECK(nodus_sa_keys_check(rows, sizeof(rows), (const uint8_t (*)[64])asked,
                              3, &k, &n, &rej, &why) == 0 && n == 2 &&
          rej == 1, "one wrong key dropped and counted");
    CHECK(memcmp(k[0].fp, g_fp[id[0]], 64) == 0 &&
          memcmp(k[1].fp, g_fp[id[2]], 64) == 0, "the others are kept");
    free(k);
    rows[NODUS_SA_KEY_ROW_LEN + 64 + 100] ^= 0x01;

    /* the shape of the answer */
    CHECK(nodus_sa_keys_check(rows, sizeof(rows) - 1,
                              (const uint8_t (*)[64])asked, 3, &k, &n, &rej,
                              &why) == -1 && why.status == NODUS_SA_ROWS_SHAPE &&
          why.cls == NODUS_SA_CLASS_BAD_NODE && k == NULL, "short answer");
    {
        uint8_t sw[2 * NODUS_SA_KEY_ROW_LEN];     /* rows 1, 0: descending */
        memcpy(sw, rows + NODUS_SA_KEY_ROW_LEN, NODUS_SA_KEY_ROW_LEN);
        memcpy(sw + NODUS_SA_KEY_ROW_LEN, rows, NODUS_SA_KEY_ROW_LEN);
        CHECK(nodus_sa_keys_check(sw, sizeof(sw), (const uint8_t (*)[64])asked,
                                  3, &k, &n, &rej, &why) == -1 &&
              why.status == NODUS_SA_ROWS_ORDER && k == NULL, "unordered");
    }
    {
        uint8_t other[NODUS_SA_KEY_ROW_LEN];      /* a fingerprint not asked */
        memcpy(other, g_fp[10], 64);
        memcpy(other + 64, g_pk[10], DNAC_PUBKEY_SIZE);
        CHECK(nodus_sa_keys_check(other, sizeof(other),
                                  (const uint8_t (*)[64])asked, 3, &k, &n,
                                  &rej, &why) == -1 &&
              why.status == NODUS_SA_ROWS_ORDER, "not asked");
    }
    CHECK(nodus_sa_keys_check(rows, sizeof(rows), (const uint8_t (*)[64])asked,
                              0, &k, &n, &rej, &why) == -1 &&
          why.status == NODUS_SA_ARGUMENT, "nothing asked");
    {
        uint8_t big[(EVM_TRIE_PROOF_MAX_KEYS + 1) * 64];
        memset(big, 0, sizeof(big));
        CHECK(nodus_sa_keys_check(rows, 0, (const uint8_t (*)[64])big,
                                  EVM_TRIE_PROOF_MAX_KEYS + 1, &k, &n, &rej,
                                  &why) == -1 &&
              why.status == NODUS_SA_ARGUMENT, "129 asked");
    }

    /* known keys in the context: a right one is kept, a wrong one and one of
     * a node that is no member are not; missing lists the rest */
    fx_t f;
    nodus_sa_ctx_t *c = NULL;
    CHECK(fx_make(&f, &g_sp) == 0, "fixture");
    f.keys = malloc(3 * sizeof(*f.keys));
    CHECK(f.keys != NULL, "alloc");
    memcpy(f.keys[0].fp, g_fp[1], 64);                      /* right        */
    memcpy(f.keys[0].pk, g_pk[1], DNAC_PUBKEY_SIZE);
    memcpy(f.keys[1].fp, g_fp[4], 64);                      /* wrong key    */
    memcpy(f.keys[1].pk, g_pk[4], DNAC_PUBKEY_SIZE);
    f.keys[1].pk[7] ^= 0x01;
    memcpy(f.keys[2].fp, g_fp[11], 64);                     /* not a member */
    memcpy(f.keys[2].pk, g_pk[11], DNAC_PUBKEY_SIZE);
    f.n_keys = 3;
    if (take("G.known keys", &f, &c)) return 1;
    CHECK(c->n_keys == 1 && nodus_sa_key_of(c, g_fp[1]) != NULL &&
          memcmp(nodus_sa_key_of(c, g_fp[1]), g_pk[1], DNAC_PUBKEY_SIZE) == 0,
          "only the right member key is kept");
    CHECK(nodus_sa_key_of(c, g_fp[4]) == NULL, "the wrong key is not kept");
    CHECK(nodus_sa_key_of(c, g_fp[11]) == NULL, "a non-member's key is not kept");
    CHECK(c->n_missing == 10, "ten members of set(H) are still missing a key");
    nodus_sa_ctx_free(c);
    fx_free(&f);
    printf("  G. member keys  OK\n");
    return 0;
}

/* ── L: the testnet's own chain-config rows (T10) ───────────────────── */

static int group_live(void) {
    static const ccs_t LIVE[] = {     /* param, value, effective, commit, nonce */
        {   5, 121ull, 0, 0, 0 },
        {   6, 100000000000ull, 0, 0, 0 },
        {   7, 1ull, 1500, 724, 1980771494588068932ull },
        {   8, 1ull, 2926, 2206, 7973353520363966141ull },
        {   9, 4962894749133920991ull, 3151, 2431, 3286722164864720367ull },
        {  14, 188948158701949959ull, 79757, 62425, 3248667106952082860ull },
        {  17, 1ull, 300722, 299994, 2471212193228800031ull },
        {  18, 7217855907516077065ull, 176100, 175307, 6674656421458699480ull },
        {  21, 10000000000000ull, 308573, 307845, 5140527955530368721ull },
        {  22, 8019891019285098644ull, 282684, 281957, 1321356526131392975ull },
        {  23, 7607927450973511004ull, 306911, 306182, 8159776332426964013ull },
        {  24, 2239036617079959109ull, 639200, 621821, 5665031622164076501ull },
        {  26, 8205476130458692126ull, 1190000, 1163263, 1568974446859298842ull },
        {  27, 2046839542645648332ull, 1208000, 1190570, 6653742726583764085ull },
        { 200, 6307200ull, 0, 0, 0 },
        { 201, 100000000ull, 0, 0, 0 },
        { 202, 720ull, 0, 0, 0 },
    };
    static const uint8_t ROOT[64] = {
        0xb2,0x92,0x11,0x7f,0xf9,0xf0,0x25,0x90,0x7e,0x8f,0x2d,0x00,0x3f,0xa0,0x98,0x45,
        0x08,0x16,0x59,0x49,0x6d,0x6d,0x4c,0x96,0x13,0x1e,0xf3,0xf4,0xf7,0x24,0x39,0xf5,
        0xde,0xae,0xe4,0xf8,0x68,0xe7,0x78,0xb8,0xf2,0x35,0x31,0x52,0x81,0x51,0x43,0xf9,
        0x2b,0xbe,0x1f,0xb4,0xf6,0x46,0x60,0x58,0x46,0x87,0xdc,0x43,0x9c,0xb6,0x36,0x2a,
    };
    spec_t *sp = &g_sp;
    nodus_sa_ctx_t *c = NULL;
    fx_t f;
    spec_default(sp);
    sp->h = 1413975;
    memcpy(sp->cc, LIVE, sizeof(LIVE));
    sp->ncc = sizeof(LIVE) / sizeof(LIVE[0]);
    const uint64_t H = sp->h / E_LEN * E_LEN;
    sp->nset = 0;
    spec_set(sp, H - 2 * E_LEN, 0, 8);
    spec_set(sp, H - E_LEN, 0, 10);
    spec_set(sp, H, 0, 11);
    CHECK(fx_make(&f, sp) == 0, "fixture");
    CHECK(memcmp(f.roots[3], ROOT, 64) == 0,
          "the 17 rows give the root the testnet committed for them");
    if (E_LEN == 720) {
        if (take("L.testnet rows", &f, &c)) return 1;
        CHECK(c->epoch_length == 720 && c->boundary == 1413360 && c->n_cc == 17,
              "epoch length and boundary of the testnet");
        CHECK(c->copies_h == 4 && c->copies_prev == 4,
              "no row of parameter 25: the default of 4 copies");
        nodus_sa_ctx_free(c);
    } else {
        CHECK(refuse("L.testnet rows, another epoch length", &f,
                     NODUS_SA_EPOCH_LENGTH_DIFFERS, NODUS_SA_CLASS_ROLE) == 0,
              "a program of another epoch length stops");
    }
    f.cc[16 * NODUS_SA_CHAINCFG_ROW_LEN + 8] ^= 0x01;
    CHECK(refuse("L.row 202 of the testnet changed in transit", &f,
                 NODUS_SA_ROOT_CHAINCFG, NODUS_SA_CLASS_BAD_NODE) == 0, "transit");
    fx_free(&f);
    printf("  L. the testnet's rows and root  OK\n");
    return 0;
}

int main(void) {
    if (nodes_init() != 0) { fprintf(stderr, "nodes\n"); return 1; }
    if (group_honest() || group_a() || group_b() || group_d() || group_e() ||
        group_f() || group_g() || group_live()) {
        fprintf(stderr, "test_storage_assign_verify: FAIL\n");
        return 1;
    }
    printf("test_storage_assign_verify: ALL %d checks passed\n", g_checks);
    return 0;
}
