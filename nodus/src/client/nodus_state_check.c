/**
 * @file nodus/src/client/nodus_state_check.c
 * @brief Pure checks of one received state proof — contract and classes:
 *        nodus_state_check.h. No clock, file, socket, thread or output.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "client/nodus_state_check.h"

#include "dnac/dnac.h"
#include "dnac/ledger.h"                    /* dnac_merkle_verify_proof, the
                                               utxo leaf (client copy)      */
#include "dnac/ledger_roots_v2.h"
#include "evm/trie/evm_trie_full.h"
#include "evm/trie/evm_trie_proof.h"
#include "storage/nodus_storage_assign.h"   /* NODUS_SA_RULESET_GEN, the row
                                               sizes, the leg-5 roots       */

#include <stdlib.h>
#include <string.h>

#define U63_MAX  ((uint64_t)0x7FFFFFFFFFFFFFFFull)

/* What a chain's lists are bounded by (storage_assign.h): 3 frozen sets of at
 * most DNA_V2_STORAGE_SET_LIMIT_GEN6 members. */
#define MEMBERS_MAX  ((size_t)NODUS_SA_MAX_SETS * DNA_V2_STORAGE_SET_LIMIT_GEN6)

/* ── names ──────────────────────────────────────────────────────────── */

const char *nodus_sc_class_name(nodus_sc_class_t c)
{
    switch (c) {
    case NODUS_SC_RIGHT:              return "RIGHT";
    case NODUS_SC_BAD_NODE:           return "BAD_NODE";
    case NODUS_SC_UNKNOWN_GENERATION: return "UNKNOWN_GENERATION";
    case NODUS_SC_TOO_OLD:            return "TOO_OLD";
    case NODUS_SC_NOT_READABLE:       return "NOT_READABLE";
    case NODUS_SC_ASK_AGAIN:          return "ASK_AGAIN";
    case NODUS_SC_CALLER:             return "CALLER";
    }
    return "?";
}

const char *nodus_sc_why_name(nodus_sc_why_t w)
{
    switch (w) {
    case NODUS_SC_WHY_NONE:            return "NONE";
    case NODUS_SC_WHY_ARGUMENT:        return "ARGUMENT";
    case NODUS_SC_WHY_GENERATION:      return "GENERATION";
    case NODUS_SC_WHY_DECODE:          return "DECODE";
    case NODUS_SC_WHY_HEIGHT:          return "HEIGHT";
    case NODUS_SC_WHY_HEADER_HEIGHT:   return "HEADER_HEIGHT";
    case NODUS_SC_WHY_COMPOSITION:     return "COMPOSITION";
    case NODUS_SC_WHY_TRIE_PROOF:      return "TRIE_PROOF";
    case NODUS_SC_WHY_RESULT_MISMATCH: return "RESULT_MISMATCH";
    case NODUS_SC_WHY_AGE:             return "AGE";
    case NODUS_SC_WHY_ROWS_SHAPE:      return "ROWS_SHAPE";
    case NODUS_SC_WHY_ROWS_ORDER:      return "ROWS_ORDER";
    case NODUS_SC_WHY_ROWS_RANGE:      return "ROWS_RANGE";
    case NODUS_SC_WHY_ROOT_MEMBERS:    return "ROOT_MEMBERS";
    case NODUS_SC_WHY_ROOT_SETS:       return "ROOT_SETS";
    case NODUS_SC_WHY_ROOT_SETTINGS:   return "ROOT_SETTINGS";
    case NODUS_SC_WHY_REGISTRY_ROW:    return "REGISTRY_ROW";
    case NODUS_SC_WHY_SET_COUNT:       return "SET_COUNT";
    case NODUS_SC_WHY_SET_HASH:        return "SET_HASH";
    case NODUS_SC_WHY_SET_ORPHAN:      return "SET_ORPHAN";
    case NODUS_SC_WHY_LEG:             return "LEG";
    case NODUS_SC_WHY_NO_MEMORY:       return "NO_MEMORY";
    }
    return "?";
}

/* ── the proof object ───────────────────────────────────────────────── */

struct nodus_sc_proof {
    nodus_dnac_state_proof_t sp;        /* decoded; the nodes point into raw */
    size_t                   n_keys;
    int                      generation_known;
    uint64_t                 h;
    /* set by verify */
    int                      verified;
    int                      too_old;
    int                      leg;
    nodus_sc_anchor_t        anchor;
    uint8_t                  keys[NODUS_DNAC_STATE_PROOF_MAX_KEYS]
                                 [NODUS_DNAC_STATE_PROOF_KEY_MAX];
    size_t                   key_lens[NODUS_DNAC_STATE_PROOF_MAX_KEYS];
    uint8_t                  found[NODUS_DNAC_STATE_PROOF_MAX_KEYS];
    uint8_t                  val[NODUS_DNAC_STATE_PROOF_MAX_KEYS][64];
    dna_v2_proof_step_t     *steps;     /* n_cp composition steps            */
    /* the five roots of a leg-5 composition, read on first use */
    int                      have_roots;
    nodus_sa_roots_t         roots;
};

static nodus_sc_class_t ret(nodus_sc_why_t *why, nodus_sc_why_t w,
                            nodus_sc_class_t c)
{
    if (why) *why = w;
    return c;
}

/* A refusal of an answer from a node whose generation is the known one is
 * the node's: BAD_NODE. When the generation is not known the same answer
 * could be a newer rule set's: NOT_READABLE, nobody marked (5.2). */
static nodus_sc_class_t node_fault(const nodus_sc_proof_t *p)
{
    return p->generation_known ? NODUS_SC_BAD_NODE : NODUS_SC_NOT_READABLE;
}

/* A recomputed root differs: rows of another height than the proof are "ask
 * again" (no fault), the same height is the node's fault (plan 5.2 step 5,
 * the rule of nodus_storage_assign.c fail_mismatch). */
static nodus_sc_class_t mismatch(const nodus_sc_proof_t *p, uint64_t rows_h,
                                 nodus_sc_why_t *why, nodus_sc_why_t w)
{
    return ret(why, w, rows_h == p->h ? node_fault(p) : NODUS_SC_ASK_AGAIN);
}

static uint64_t rd64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr64(uint64_t v, uint8_t *p)
{
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

/* ── step 1: read ───────────────────────────────────────────────────── */

nodus_sc_class_t nodus_sc_proof_read(const uint8_t *raw, size_t raw_len,
                                     size_t n_keys, int node_generation,
                                     nodus_sc_proof_t **out,
                                     nodus_sc_why_t *why)
{
    nodus_sc_proof_t *p;
    nodus_sc_class_t  fault;
    int               rc;

    if (why) *why = NODUS_SC_WHY_NONE;
    if (out) *out = NULL;
    if (!raw || !out || n_keys < 1 ||
        n_keys > NODUS_DNAC_STATE_PROOF_MAX_KEYS)
        return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    /* the generation first: a proof of a newer shape may not even decode */
    if (node_generation != 0 && node_generation != NODUS_SA_RULESET_GEN)
        return ret(why, NODUS_SC_WHY_GENERATION,
                   NODUS_SC_UNKNOWN_GENERATION);
    p = calloc(1, sizeof(*p));
    if (!p) return ret(why, NODUS_SC_WHY_NO_MEMORY, NODUS_SC_CALLER);
    p->generation_known = node_generation == NODUS_SA_RULESET_GEN;
    p->n_keys = n_keys;
    fault = node_fault(p);
    rc = nodus_dnac_state_proof_decode(raw, raw_len, n_keys, &p->sp);
    if (rc != 0) {
        free(p);
        /* no memory here is never the node's fault */
        if (rc == -2) return ret(why, NODUS_SC_WHY_NO_MEMORY, NODUS_SC_CALLER);
        return ret(why, NODUS_SC_WHY_DECODE, fault);
    }
    if (p->sp.height > U63_MAX) {
        nodus_dnac_state_proof_free(&p->sp);
        free(p);
        return ret(why, NODUS_SC_WHY_HEIGHT, fault);
    }
    p->h = p->sp.height;
    *out = p;
    return NODUS_SC_RIGHT;
}

uint64_t nodus_sc_proof_height(const nodus_sc_proof_t *p)
{
    return p ? p->h : 0;
}

void nodus_sc_proof_free(nodus_sc_proof_t *p)
{
    if (!p) return;
    nodus_dnac_state_proof_free(&p->sp);
    free(p->steps);
    free(p);
}

/* ── leg 5: the roots of the composition ────────────────────────────── */

static nodus_sc_class_t ensure_roots(nodus_sc_proof_t *p, nodus_sc_why_t *why)
{
    nodus_sa_refusal_t ref;

    if (p->have_roots) return NODUS_SC_RIGHT;
    if (nodus_sa_roots_from_composition(p->h, NODUS_SA_RULESET_GEN,
                                        p->sp.lr, p->steps, p->sp.n_cp,
                                        p->anchor.header_height,
                                        p->anchor.app_hash, &p->roots,
                                        &ref) != 0) {
        /* the composition was verified in nodus_sc_proof_verify; what is
         * left is a shape the compiled sequence does not allow */
        return ret(why, NODUS_SC_WHY_COMPOSITION, node_fault(p));
    }
    p->have_roots = 1;
    return NODUS_SC_RIGHT;
}

/* ── step 2: verify ─────────────────────────────────────────────────── */

/* the key length each leg holds (plan hf9 10.2): 64 for legs 1 and 5, a name
 * of 3..36 bytes for leg 4 */
static int key_len_ok(int leg, size_t len)
{
    if (leg == 4) return len >= DNAC_NAME_MIN_LEN && len <= DNAC_NAME_MAX_LEN;
    return len == 64;
}

static int steps_convert(nodus_sc_proof_t *p)
{
    p->steps = calloc(p->sp.n_cp ? p->sp.n_cp : 1, sizeof(*p->steps));
    if (!p->steps) return -1;
    for (size_t i = 0; i < p->sp.n_cp; i++) {
        const nodus_dnac_state_proof_step_t *a = &p->sp.cp[i];
        dna_v2_proof_step_t *b = &p->steps[i];

        if (a->n_legs > DNA_V2_PROOF_LEGS_MAX ||
            a->n_sib > DNA_V2_PROOF_SIB_MAX)
            return -2;
        b->t = a->t;
        memcpy(b->tag, a->tag, sizeof(b->tag));
        for (uint32_t l = 0; l < a->n_legs; l++)
            memcpy(b->legs[l], a->legs[l], 64);
        b->n_legs = a->n_legs;
        b->i = a->i;
        memcpy(b->head, a->head, sizeof(b->head));
        memcpy(b->luh, a->luh, sizeof(b->luh));
        b->n = a->n;
        b->n_sib = a->n_sib;
        for (uint32_t l = 0; l < a->n_sib; l++)
            memcpy(b->sib[l], a->sib[l], 64);
    }
    return 0;
}

nodus_sc_class_t nodus_sc_proof_verify(nodus_sc_proof_t *p, int leg,
                                       const uint8_t *const *keys,
                                       const size_t *key_lens,
                                       const nodus_sc_anchor_t *anchor,
                                       nodus_sc_why_t *why)
{
    uint8_t (*paths)[EVM_TRIE_PATH_LEN] = NULL;
    evm_trie_proof_result_t *res = NULL;
    nodus_sc_class_t cls = NODUS_SC_CALLER;
    nodus_sc_why_t   w = NODUS_SC_WHY_ARGUMENT;
    int rc;

    if (why) *why = NODUS_SC_WHY_NONE;
    if (!p || !keys || !key_lens || !anchor || p->verified ||
        (leg != 1 && leg != 4 && leg != 5))
        return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    const size_t n = p->n_keys;
    for (size_t i = 0; i < n; i++) {
        if (!keys[i] || !key_len_ok(leg, key_lens[i]))
            return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
        /* no repeat: the trie walk refuses a repeated path, and a request
         * never holds one */
        for (size_t j = 0; j < i; j++)
            if (key_lens[j] == key_lens[i] &&
                memcmp(keys[j], keys[i], key_lens[i]) == 0)
                return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    }
    if (anchor->header_height != p->h + 1)
        return ret(why, NODUS_SC_WHY_HEADER_HEIGHT, NODUS_SC_CALLER);

    for (size_t i = 0; i < n; i++) {
        memcpy(p->keys[i], keys[i], key_lens[i]);
        p->key_lens[i] = key_lens[i];
    }
    p->leg = leg;
    p->anchor = *anchor;

    free(p->steps);                    /* a second try after a refusal */
    p->steps = NULL;
    p->have_roots = 0;
    rc = steps_convert(p);
    if (rc == -1) { w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER; goto out; }
    if (rc != 0)  { w = NODUS_SC_WHY_COMPOSITION; cls = node_fault(p); goto out; }

    /* 1. the composition from the leg root to the header's app hash */
    if (p->sp.n_cp == 0 ||
        dna_v2_state_proof_cp_verify_v9(leg, p->sp.lr, p->steps, p->sp.n_cp,
                                        anchor->app_hash) != 0) {
        w = NODUS_SC_WHY_COMPOSITION; cls = node_fault(p); goto out;
    }

    /* 2. every key under the leg root (the bundle is the sender's, the
     * walk and every node's digest are ours) */
    paths = calloc(n, sizeof(*paths));
    res = calloc(n, sizeof(*res));
    if (!paths || !res) { w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER;
                          goto out; }
    for (size_t i = 0; i < n; i++)
        if (evm_trie_proof_path_of_key(keys[i], key_lens[i], paths[i]) != 0) {
            w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER; goto out;
        }
    rc = evm_trie_proof_verify_batch(p->sp.lr, p->sp.nodes, p->sp.node_lens,
                                     p->sp.n_nodes,
                                     (const uint8_t (*)[EVM_TRIE_PATH_LEN])paths,
                                     n, res);
    if (rc == -3) { w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER; goto out; }
    if (rc != 0) {
        w = NODUS_SC_WHY_TRIE_PROOF; cls = node_fault(p); goto out;
    }
    for (size_t i = 0; i < n; i++) {
        if (res[i].found && res[i].val_len != 64) {
            w = NODUS_SC_WHY_TRIE_PROOF; cls = node_fault(p); goto out;
        }
        p->found[i] = res[i].found ? 1 : 0;
        if (res[i].found) memcpy(p->val[i], res[i].val, 64);
    }
    /* 3. what the body of the answer says about each key must be what the
     * walk proves: a node that claims otherwise lies inside a true proof */
    for (size_t i = 0; i < n; i++) {
        if ((p->sp.found[i] ? 1 : 0) != p->found[i] ||
            (p->found[i] && memcmp(p->sp.val[i], p->val[i], 64) != 0)) {
            w = NODUS_SC_WHY_RESULT_MISMATCH; cls = node_fault(p); goto out;
        }
    }
    /* a leg-5 proof carries the roots of the lists (members, set headers,
     * settings): read them once, from the verified composition */
    if (leg == 5) {
        nodus_sc_class_t rcls = ensure_roots(p, &w);
        if (rcls != NODUS_SC_RIGHT) { cls = rcls; goto out; }
    }
    p->verified = 1;
    /* 4. the age rule (9.3): true, but too old to be used */
    if (anchor->newest_verified > p->h &&
        anchor->newest_verified - p->h > NODUS_SC_MAX_AGE_BLOCKS) {
        p->too_old = 1;
        w = NODUS_SC_WHY_AGE; cls = NODUS_SC_TOO_OLD; goto out;
    }
    w = NODUS_SC_WHY_NONE; cls = NODUS_SC_RIGHT;
out:
    free(paths);
    free(res);
    return ret(why, w, cls);
}

/* the common entry of the content checks: a proof that is verified, of the
 * leg the check is for, and not too old */
static nodus_sc_class_t gate(const nodus_sc_proof_t *p, int leg,
                             nodus_sc_why_t *why)
{
    if (why) *why = NODUS_SC_WHY_NONE;
    if (!p) return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    if (!p->verified || p->leg != leg)
        return ret(why, NODUS_SC_WHY_LEG, NODUS_SC_CALLER);
    if (p->too_old) return ret(why, NODUS_SC_WHY_AGE, NODUS_SC_TOO_OLD);
    return NODUS_SC_RIGHT;
}

/* ── leg 1: coins ───────────────────────────────────────────────────── */

nodus_sc_class_t nodus_sc_proof_coins(const nodus_sc_proof_t *p,
                                      const nodus_sc_coin_t *coins, size_t n,
                                      nodus_sc_coin_state_t *states,
                                      nodus_sc_why_t *why)
{
    nodus_sc_class_t g;

    if (states && n) memset(states, 0, n * sizeof(*states));
    g = gate(p, 1, why);
    if (g != NODUS_SC_RIGHT) return g;
    if (!coins || !states || n != p->n_keys)
        return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    for (size_t i = 0; i < n; i++) {
        /* the claim names the key that was asked, in the order it was asked;
         * the owner is bounded BEFORE the leaf function measures it */
        if (p->key_lens[i] != 64 ||
            memcmp(coins[i].id, p->keys[i], 64) != 0 ||
            memchr(coins[i].owner, '\0', sizeof(coins[i].owner)) == NULL)
            return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    }
    for (size_t i = 0; i < n; i++) {
        const nodus_sc_coin_t *c = &coins[i];

        if (!p->found[i]) {
            if (c->proven_present_height == 0)
                states[i] = NODUS_SC_COIN_ABSENT_NEVER_SEEN;
            else if (p->h > c->proven_present_height)
                states[i] = NODUS_SC_COIN_GONE;
            else
                states[i] = NODUS_SC_COIN_ABSENT_NOT_AFTER;
            continue;
        }
        /* The proven value of leg 1 is SHA3-512(0x00 || D), D the leaf of
         * ALL six fields. dnac_merkle_verify_proof with no sibling applies
         * that one tag to `leaf_hash` and compares with `root`: the client's
         * own function, not a second one. */
        dnac_merkle_proof_t mp;
        memset(&mp, 0, sizeof(mp));
        if (dnac_utxo_compute_leaf_hash(c->id, c->owner, c->amount,
                                        c->token_id, c->tx_hash,
                                        c->output_index, mp.leaf_hash,
                                        c->unlock_block) != 0) {
            memset(states, 0, n * sizeof(*states));
            return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
        }
        memcpy(mp.root, p->val[i], 64);
        mp.proof_length = 0;
        states[i] = dnac_merkle_verify_proof(&mp) ? NODUS_SC_COIN_PRESENT
                                                  : NODUS_SC_COIN_DIFFERENT;
    }
    return NODUS_SC_RIGHT;
}

/* ── leg 4: a name and its owner ────────────────────────────────────── */

/* 128 lowercase hex characters, NUL-terminated within 129 bytes, to 64 bytes */
static int hex64(const char *s, uint8_t out[64])
{
    const char *end = memchr(s, '\0', 129);

    if (!end || (size_t)(end - s) != 128) return -1;
    for (size_t i = 0; i < 64; i++) {
        uint8_t v = 0;
        for (int k = 0; k < 2; k++) {
            char ch = s[2 * i + (size_t)k];
            uint8_t d;
            if (ch >= '0' && ch <= '9') d = (uint8_t)(ch - '0');
            else if (ch >= 'a' && ch <= 'f') d = (uint8_t)(ch - 'a' + 10);
            else return -1;
            v = (uint8_t)((v << 4) | d);
        }
        out[i] = v;
    }
    return 0;
}

nodus_sc_class_t nodus_sc_proof_name(const nodus_sc_proof_t *p, size_t index,
                                     const char *name,
                                     const char *owner_hex,
                                     uint64_t registered_height,
                                     nodus_sc_name_state_t *state,
                                     nodus_sc_why_t *why)
{
    nodus_sc_class_t   g;
    dna_v2_name_row_t  row;
    uint8_t            leaf[64];
    size_t             len;

    if (state) *state = NODUS_SC_NAME_NOT_JUDGED;
    g = gate(p, 4, why);
    if (g != NODUS_SC_RIGHT) return g;
    if (!state || !name || !owner_hex || index >= p->n_keys)
        return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    {
        const char *end = memchr(name, '\0', DNAC_NAME_MAX_LEN + 1u);
        if (!end) return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
        len = (size_t)(end - name);
    }
    /* the claim is about the name that was asked, byte for byte */
    if (len != p->key_lens[index] ||
        memcmp(name, p->keys[index], len) != 0)
        return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    if (!p->found[index]) {
        *state = NODUS_SC_NAME_FREE;
        return NODUS_SC_RIGHT;
    }
    memset(&row, 0, sizeof(row));
    row.name_len = (uint8_t)len;
    memcpy(row.name, name, len);
    if (hex64(owner_hex, row.owner) != 0)
        return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    row.registered_height = registered_height;
    if (dna_v2_name_leaf_hash(&row, leaf) != 0)
        return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    *state = memcmp(leaf, p->val[index], 64) == 0 ? NODUS_SC_NAME_OWNED
                                                  : NODUS_SC_NAME_OTHER;
    return NODUS_SC_RIGHT;
}

/* ── list helpers ───────────────────────────────────────────────────── */

/* the row count of one list: a whole number of rows, or a refusal */
static int rows_count(const nodus_sc_rows_t *r, size_t row_len, size_t *n)
{
    if (!r || (r->len != 0 && !r->p)) return -1;      /* caller            */
    if (r->len % row_len != 0) return -2;             /* shape             */
    *n = r->len / row_len;
    return 0;
}

static void *alloc_n(size_t n, size_t sz)
{
    if (n == 0 || sz == 0 || n > SIZE_MAX / sz) return NULL;
    return malloc(n * sz);
}

/* ── leg 5: the registry rows ───────────────────────────────────────── */

nodus_sc_class_t nodus_sc_proof_registry(const nodus_sc_proof_t *p,
                                         const nodus_sc_rows_t *rows,
                                         nodus_sc_reg_t *out, size_t n_out,
                                         nodus_sc_why_t *why)
{
    nodus_sc_class_t g;
    size_t           n = 0;
    long             row_of[NODUS_DNAC_STATE_PROOF_MAX_KEYS];
    int              rc;

    if (out && n_out) memset(out, 0, n_out * sizeof(*out));
    g = gate(p, 5, why);
    if (g != NODUS_SC_RIGHT) return g;
    if (!out || n_out != p->n_keys)
        return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    rc = rows_count(rows, NODUS_SA_REGISTRY_ROW_LEN, &n);
    if (rc == -1) return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    if (rc == -2 || n > p->n_keys)
        return ret(why, NODUS_SC_WHY_ROWS_SHAPE, node_fault(p));

    for (size_t i = 0; i < p->n_keys; i++) row_of[i] = -1;
    /* the rows: ascending, each the fingerprint of a key that was asked,
     * none twice */
    for (size_t r = 0; r < n; r++) {
        const uint8_t *row = rows->p + r * NODUS_SA_REGISTRY_ROW_LEN;
        long at = -1;

        if (r > 0 && memcmp(row - NODUS_SA_REGISTRY_ROW_LEN, row, 64) >= 0)
            return ret(why, NODUS_SC_WHY_ROWS_ORDER, node_fault(p));
        for (size_t i = 0; i < p->n_keys; i++)
            if (memcmp(p->keys[i], row, 64) == 0) { at = (long)i; break; }
        if (at < 0)
            return ret(why, NODUS_SC_WHY_ROWS_ORDER, node_fault(p));
        row_of[at] = (long)r;
    }
    for (size_t i = 0; i < p->n_keys; i++) {
        nodus_sc_reg_t *g2 = &out[i];

        memcpy(g2->fp, p->keys[i], 64);
        if (!p->found[i]) {
            /* proven absent: a row for it cannot be right */
            if (row_of[i] >= 0) {
                memset(out, 0, n_out * sizeof(*out));
                return mismatch(p, rows->h, why, NODUS_SC_WHY_REGISTRY_ROW);
            }
            g2->state = NODUS_SC_REG_NOT_REGISTERED;
            continue;
        }
        if (row_of[i] < 0) { g2->state = NODUS_SC_REG_UNKNOWN; continue; }
        {
            const uint8_t *r = rows->p +
                               (size_t)row_of[i] * NODUS_SA_REGISTRY_ROW_LEN;
            dna_v2_storage_node_row_t *row = &g2->row;
            uint8_t leaf[64];

            memcpy(row->node_fp, r, 64);
            memcpy(row->payee_fp, r + 64, 64);
            row->bond = rd64(r + 128);
            row->status = r[136];
            row->registered_height = rd64(r + 137);
            row->exit_height = rd64(r + 145);
            row->fail_streak = rd32(r + 153);
            row->grace_until = rd64(r + 157);
            if (row->status < DNA_V2_STORAGE_ACTIVE ||
                row->status > DNA_V2_STORAGE_RELEASED ||
                dna_v2_storage_node_leaf_hash(row, leaf) != 0) {
                memset(out, 0, n_out * sizeof(*out));
                return ret(why, NODUS_SC_WHY_ROWS_RANGE, node_fault(p));
            }
            if (memcmp(leaf, p->val[i], 64) != 0) {
                memset(out, 0, n_out * sizeof(*out));
                return mismatch(p, rows->h, why, NODUS_SC_WHY_REGISTRY_ROW);
            }
            g2->state = NODUS_SC_REG_PROVEN;
        }
    }
    return NODUS_SC_RIGHT;
}

/* ── leg 5: the storage members and their set headers ───────────────── */

void nodus_sc_members_free(nodus_sc_members_t *m)
{
    if (!m) return;
    free(m->fp);
    free(m->fail_streak);
    memset(m, 0, sizeof(*m));
}

nodus_sc_class_t nodus_sc_proof_members(const nodus_sc_proof_t *p,
                                        const nodus_sc_rows_t *members,
                                        const nodus_sc_rows_t *sets,
                                        nodus_sc_members_t *out,
                                        nodus_sc_why_t *why)
{
    nodus_sc_class_t  g, cls = NODUS_SC_CALLER;
    nodus_sc_why_t    w = NODUS_SC_WHY_ARGUMENT;
    size_t            nm = 0, nh = 0, at = 0;
    dna_v2_stmem_row_t *mem = NULL;
    uint64_t          hdr_epoch[NODUS_SA_MAX_SETS];
    uint8_t           hdr_hash[NODUS_SA_MAX_SETS][64];
    uint8_t         (*fps)[64] = NULL;
    uint8_t           root[64];
    int               rc;

    if (out) memset(out, 0, sizeof(*out));
    g = gate(p, 5, why);
    if (g != NODUS_SC_RIGHT) return g;
    if (!out) return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);

    rc = rows_count(members, NODUS_SA_MEMBER_ROW_LEN, &nm);
    if (rc == -1) return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    if (rc == -2) return ret(why, NODUS_SC_WHY_ROWS_SHAPE, node_fault(p));
    rc = rows_count(sets, NODUS_SA_SETHDR_ROW_LEN, &nh);
    if (rc == -1) return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    if (rc == -2) return ret(why, NODUS_SC_WHY_ROWS_SHAPE, node_fault(p));
    /* the bounds the chain fixes: 3 frozen sets of at most 1024 members —
     * checked before any allocation follows a count */
    if (nh > NODUS_SA_MAX_SETS)
        return ret(why, NODUS_SC_WHY_SET_COUNT, node_fault(p));
    if (nm > MEMBERS_MAX)
        return ret(why, NODUS_SC_WHY_ROWS_SHAPE, node_fault(p));

    if (nm > 0) {
        mem = alloc_n(nm, sizeof(*mem));
        if (!mem) return ret(why, NODUS_SC_WHY_NO_MEMORY, NODUS_SC_CALLER);
    }
    /* members: strictly ascending (epoch_start, node_fp) — the first 72
     * bytes of a row, big-endian, compare as the key does */
    for (size_t i = 0; i < nm; i++) {
        const uint8_t *r = members->p + i * NODUS_SA_MEMBER_ROW_LEN;

        if (i > 0 && memcmp(r - NODUS_SA_MEMBER_ROW_LEN, r, 72) >= 0) {
            w = NODUS_SC_WHY_ROWS_ORDER; cls = node_fault(p); goto done;
        }
        mem[i].epoch_start = rd64(r);
        memcpy(mem[i].node_fp, r + 8, 64);
        mem[i].fail_streak = rd32(r + 72);
        mem[i].grace_until = rd64(r + 76);
        if (mem[i].epoch_start < 1 || mem[i].epoch_start > U63_MAX ||
            mem[i].grace_until > U63_MAX) {
            w = NODUS_SC_WHY_ROWS_RANGE; cls = node_fault(p); goto done;
        }
    }
    if (dna_v2_stmem_root(mem, nm, root) != 0) {
        w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER; goto done;
    }
    if (memcmp(root, p->roots.stmem, 64) != 0) {
        cls = mismatch(p, members->h, &w, NODUS_SC_WHY_ROOT_MEMBERS);
        goto done;
    }

    /* set headers: strictly ascending epoch_start */
    for (size_t i = 0; i < nh; i++) {
        const uint8_t *r = sets->p + i * NODUS_SA_SETHDR_ROW_LEN;

        hdr_epoch[i] = rd64(r);
        memcpy(hdr_hash[i], r + 8, 64);
        if (hdr_epoch[i] < 1 || hdr_epoch[i] > U63_MAX) {
            w = NODUS_SC_WHY_ROWS_RANGE; cls = node_fault(p); goto done;
        }
        if (i > 0 && hdr_epoch[i - 1] >= hdr_epoch[i]) {
            w = NODUS_SC_WHY_ROWS_ORDER; cls = node_fault(p); goto done;
        }
    }
    if (dna_v2_storage_sets_root(hdr_epoch, (const uint8_t (*)[64])hdr_hash,
                                 nh, root) != 0) {
        w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER; goto done;
    }
    if (memcmp(root, p->roots.sets, 64) != 0) {
        cls = mismatch(p, sets->h, &w, NODUS_SC_WHY_ROOT_SETS);
        goto done;
    }

    /* Both lists are now the chain's own: what is left to disagree is the
     * chain (or this code), not a node. The members, run by run, one run
     * for each header, in the order of the headers. */
    for (size_t i = 0; i < nh; i++) {
        size_t start = at, cnt = 0;
        uint8_t want[64];

        if (at < nm && mem[at].epoch_start < hdr_epoch[i]) {
            w = NODUS_SC_WHY_SET_ORPHAN; cls = NODUS_SC_NOT_READABLE;
            goto done;
        }
        while (at < nm && mem[at].epoch_start == hdr_epoch[i]) { at++; cnt++; }
        if (cnt > DNA_V2_STORAGE_SET_LIMIT_GEN6) {
            w = NODUS_SC_WHY_ROWS_SHAPE; cls = node_fault(p); goto done;
        }
        free(fps);
        fps = NULL;
        if (cnt > 0) {
            fps = alloc_n(cnt, 64);
            if (!fps) { w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER;
                        goto done; }
            for (size_t j = 0; j < cnt; j++)
                memcpy(fps[j], mem[start + j].node_fp, 64);
        }
        if (dna_v2_storage_set_hash_lim(hdr_epoch[i],
                (const uint8_t (*)[64])fps, cnt,
                DNA_V2_STORAGE_SET_LIMIT_GEN6, want) != 0) {
            w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER; goto done;
        }
        if (memcmp(want, hdr_hash[i], 64) != 0) {
            w = NODUS_SC_WHY_SET_HASH; cls = NODUS_SC_NOT_READABLE; goto done;
        }
        if (i + 1 == nh) {
            /* the NEWEST set: the header with the highest epoch, also when
             * it has no members (then nothing enters) */
            out->have_set = true;
            out->epoch_start = hdr_epoch[i];
            memcpy(out->set_hash, hdr_hash[i], 64);
            out->n = cnt;
            if (cnt > 0) {
                out->fp = alloc_n(cnt, 64);
                out->fail_streak = alloc_n(cnt, sizeof(uint32_t));
                if (!out->fp || !out->fail_streak) {
                    w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER;
                    goto done;
                }
                for (size_t j = 0; j < cnt; j++) {
                    memcpy(out->fp[j], mem[start + j].node_fp, 64);
                    out->fail_streak[j] = (uint32_t)mem[start + j].fail_streak;
                }
            }
        }
    }
    if (at != nm) {                       /* members after the last header */
        w = NODUS_SC_WHY_SET_ORPHAN; cls = NODUS_SC_NOT_READABLE;
        goto done;
    }
    w = NODUS_SC_WHY_NONE; cls = NODUS_SC_RIGHT;
done:
    free(fps);
    free(mem);
    if (cls != NODUS_SC_RIGHT) nodus_sc_members_free(out);
    return ret(why, w, cls);
}

/* ── leg 5: the chain's settings ────────────────────────────────────── */

void nodus_sc_settings_free(nodus_sc_settings_t *s)
{
    if (!s) return;
    free(s->rows);
    memset(s, 0, sizeof(*s));
}

nodus_sc_class_t nodus_sc_proof_settings(const nodus_sc_proof_t *p,
                                         const nodus_sc_rows_t *rows,
                                         nodus_sc_settings_t *out,
                                         nodus_sc_why_t *why)
{
    nodus_sc_class_t  g, cls = NODUS_SC_CALLER;
    nodus_sc_why_t    w = NODUS_SC_WHY_ARGUMENT;
    size_t            n = 0;
    evm_trie_full_kv *kv = NULL;
    uint8_t          *keys = NULL;
    uint8_t         (*vals)[64] = NULL;
    uint8_t           root[64];
    int               rc;

    if (out) memset(out, 0, sizeof(*out));
    g = gate(p, 5, why);
    if (g != NODUS_SC_RIGHT) return g;
    if (!out) return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    rc = rows_count(rows, NODUS_SA_CHAINCFG_ROW_LEN, &n);
    if (rc == -1) return ret(why, NODUS_SC_WHY_ARGUMENT, NODUS_SC_CALLER);
    /* every page of the table, joined by the caller */
    if (rc == -2 || rows->len > NODUS_SC_LIST_MAX_BYTES)
        return ret(why, NODUS_SC_WHY_ROWS_SHAPE, node_fault(p));

    if (n > 0) {
        out->rows = alloc_n(n, sizeof(*out->rows));
        keys = alloc_n(n, 9);
        vals = alloc_n(n, 64);
        kv = alloc_n(n, sizeof(*kv));
        if (!out->rows || !keys || !vals || !kv) {
            w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER; goto done;
        }
    }
    for (size_t i = 0; i < n; i++) {
        const uint8_t *r = rows->p + i * NODUS_SA_CHAINCFG_ROW_LEN;
        nodus_sc_setting_t *s = &out->rows[i];

        s->param_id = r[0];
        s->new_value = rd64(r + 1);
        s->effective_block = rd64(r + 9);
        s->commit_block = rd64(r + 17);
        s->proposal_nonce = rd64(r + 25);
        /* the int64 bounds of the writers */
        if (s->effective_block > U63_MAX || s->commit_block > U63_MAX ||
            s->proposal_nonce > U63_MAX) {
            w = NODUS_SC_WHY_ROWS_RANGE; cls = node_fault(p); goto done;
        }
        if (i > 0) {                     /* key (param_id, effective) ascending */
            const nodus_sc_setting_t *q = &out->rows[i - 1];
            if (q->param_id > s->param_id ||
                (q->param_id == s->param_id &&
                 q->effective_block >= s->effective_block)) {
                w = NODUS_SC_WHY_ROWS_ORDER; cls = node_fault(p); goto done;
            }
        }
        keys[i * 9] = s->param_id;
        wr64(s->effective_block, keys + i * 9 + 1);
        if (dna_v2_chain_config_leaf_hash(s->param_id, s->new_value,
                                          s->effective_block,
                                          s->commit_block,
                                          s->proposal_nonce, vals[i]) != 0) {
            w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER; goto done;
        }
        kv[i].key = keys + i * 9;
        kv[i].key_len = 9;
        kv[i].val = vals[i];
        kv[i].val_len = 64;
    }
    out->n = n;
    out->h = p->h;
    /* the root of trie leg 13: the full rebuild over the rows */
    if (evm_trie_full_root(n ? kv : NULL, n, 1, EVM_TRIE_FULL_SHA3_512,
                           root) != 0) {
        w = NODUS_SC_WHY_NO_MEMORY; cls = NODUS_SC_CALLER; goto done;
    }
    if (memcmp(root, p->roots.chaincfg, 64) != 0) {
        cls = mismatch(p, rows->h, &w, NODUS_SC_WHY_ROOT_SETTINGS);
        goto done;
    }
    w = NODUS_SC_WHY_NONE; cls = NODUS_SC_RIGHT;
done:
    free(kv);
    free(keys);
    free(vals);
    if (cls != NODUS_SC_RIGHT) nodus_sc_settings_free(out);
    return ret(why, w, cls);
}

int nodus_sc_settings_at(const nodus_sc_settings_t *s, uint8_t param_id,
                         uint64_t height, uint64_t *value)
{
    int have = 0;

    if (!s || !value) return 0;
    for (size_t i = 0; i < s->n; i++)          /* ascending by effective */
        if (s->rows[i].param_id == param_id &&
            s->rows[i].effective_block <= height) {
            *value = s->rows[i].new_value;
            have = 1;
        }
    return have;
}
