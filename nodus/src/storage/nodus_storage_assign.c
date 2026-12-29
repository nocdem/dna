/**
 * @file nodus_storage_assign.c
 * @brief Light storage node, package 2 — contract: nodus_storage_assign.h.
 *        Pure verification; no database, no network, no clock, no file.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "storage/nodus_storage_assign.h"

#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"
#include "evm/trie/evm_trie_full.h"
#include "evm/trie/evm_trie_proof.h"
#include "crypto/hash/qgp_sha3.h"
#include "nodus/nodus_chain_config.h"   /* NODUS_CC_ECON_EPOCH_LENGTH */
#include "storage/nodus_storage_pure.h"      /* nodus_storage_in_grace */

#include <stdlib.h>
#include <string.h>

#define U63_MAX  ((uint64_t)0x7FFFFFFFFFFFFFFFull)

_Static_assert(NODUS_SA_EPOCH_PARAM_ID == NODUS_CC_ECON_EPOCH_LENGTH,
               "the epoch-length row is the chain's own parameter id 202");

/* ── refusal plumbing ───────────────────────────────────────────────── */

static int fail(nodus_sa_refusal_t *why, nodus_sa_status_t s,
                nodus_sa_class_t c) {
    if (why) { why->status = s; why->cls = c; }
    return -1;
}

/* a recomputed root differs: another height than the proof is "ask again",
 * the same height is a bad node (plan 5.2 step 5) */
static int fail_mismatch(nodus_sa_refusal_t *why, nodus_sa_status_t s,
                         uint64_t rows_h, uint64_t proof_h) {
    return fail(why, s, rows_h == proof_h ? NODUS_SA_CLASS_BAD_NODE
                                          : NODUS_SA_CLASS_ASK_AGAIN);
}

const char *nodus_sa_status_name(nodus_sa_status_t s) {
    switch (s) {
    case NODUS_SA_OK:                   return "OK";
    case NODUS_SA_ARGUMENT:             return "ARGUMENT";
    case NODUS_SA_HEADER_HEIGHT:        return "HEADER_HEIGHT";
    case NODUS_SA_NO_MEMORY:            return "NO_MEMORY";
    case NODUS_SA_GENERATION:           return "GENERATION";
    case NODUS_SA_COMPOSITION:          return "COMPOSITION";
    case NODUS_SA_TRIE_PROOF:           return "TRIE_PROOF";
    case NODUS_SA_ROWS_SHAPE:           return "ROWS_SHAPE";
    case NODUS_SA_ROWS_ORDER:           return "ROWS_ORDER";
    case NODUS_SA_ROWS_RANGE:           return "ROWS_RANGE";
    case NODUS_SA_ROOT_CHAINCFG:        return "ROOT_CHAINCFG";
    case NODUS_SA_ROOT_MEMBERS:         return "ROOT_MEMBERS";
    case NODUS_SA_ROOT_SETS:            return "ROOT_SETS";
    case NODUS_SA_ROOT_SEGMENTS:        return "ROOT_SEGMENTS";
    case NODUS_SA_REGISTRY_ROW:         return "REGISTRY_ROW";
    case NODUS_SA_EPOCH_ROW_MISSING:    return "EPOCH_ROW_MISSING";
    case NODUS_SA_EPOCH_ROW_DOUBLED:    return "EPOCH_ROW_DOUBLED";
    case NODUS_SA_EPOCH_LENGTH_DIFFERS: return "EPOCH_LENGTH_DIFFERS";
    case NODUS_SA_RULESET_NOT_IN_FORCE: return "RULESET_NOT_IN_FORCE";
    case NODUS_SA_COPIES_RANGE:         return "COPIES_RANGE";
    case NODUS_SA_SET_COUNT:            return "SET_COUNT";
    case NODUS_SA_SET_EPOCHS:           return "SET_EPOCHS";
    case NODUS_SA_SET_ORPHAN:           return "SET_ORPHAN";
    case NODUS_SA_SET_HASH:             return "SET_HASH";
    case NODUS_SA_UNKNOWN_SETTING:      return "UNKNOWN_SETTING";
    }
    return "?";
}

const char *nodus_sa_class_name(nodus_sa_class_t c) {
    switch (c) {
    case NODUS_SA_CLASS_NONE:      return "NONE";
    case NODUS_SA_CLASS_CALLER:    return "CALLER";
    case NODUS_SA_CLASS_BAD_NODE:  return "BAD_NODE";
    case NODUS_SA_CLASS_ASK_AGAIN: return "ASK_AGAIN";
    case NODUS_SA_CLASS_ROLE:      return "ROLE";
    }
    return "?";
}

/* ── small helpers ──────────────────────────────────────────────────── */

static uint64_t rd64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr64(uint64_t v, uint8_t *p) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

/* n * sz without overflow; @return 0 / -1 */
static int mul_ok(size_t n, size_t sz, size_t *out) {
    if (sz != 0 && n > SIZE_MAX / sz) return -1;
    *out = n * sz;
    return 0;
}

/* an array of n elements; NULL for n == 0 is the caller's case, NULL here
 * is overflow or exhaustion */
static void *alloc_n(size_t n, size_t sz) {
    size_t bytes;
    if (n == 0 || mul_ok(n, sz, &bytes) != 0) return NULL;
    return malloc(bytes);
}

/* the row count of one list: a whole number of rows or a refusal */
static int rows_count(const nodus_sa_rows_t *r, size_t row_len, size_t *n,
                      nodus_sa_refusal_t *why) {
    if (!r || (r->len != 0 && !r->p))
        return fail(why, NODUS_SA_ARGUMENT, NODUS_SA_CLASS_CALLER);
    if (r->len % row_len != 0)
        return fail(why, NODUS_SA_ROWS_SHAPE, NODUS_SA_CLASS_BAD_NODE);
    *n = r->len / row_len;
    return 0;
}

/* the trie root over n (key, 64-byte value) pairs: the root of the trie
 * leg, the full rebuild of the reference's all-elements case (plan 4) */
static int trie_root(const uint8_t *keys, size_t key_len,
                     const uint8_t (*vals)[64], size_t n, uint8_t out[64]) {
    if (n == 0)
        return evm_trie_full_root(NULL, 0, 1, EVM_TRIE_FULL_SHA3_512, out)
                   == 0 ? 0 : -1;
    evm_trie_full_kv *kv = alloc_n(n, sizeof(*kv));
    if (!kv) return -1;
    for (size_t i = 0; i < n; i++) {
        kv[i].key = keys + i * key_len;
        kv[i].key_len = key_len;
        kv[i].val = vals[i];
        kv[i].val_len = 64;
    }
    int rc = evm_trie_full_root(kv, n, 1, EVM_TRIE_FULL_SHA3_512, out);
    free(kv);
    return rc == 0 ? 0 : -1;
}

/* binary search of fp in an ascending list; the index or -1 */
static long find_fp(const uint8_t (*fps)[64], size_t n, const uint8_t fp[64]) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = memcmp(fps[mid], fp, 64);
        if (c == 0) return (long)mid;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return -1;
}

static void set_free(nodus_sa_set_t *s) {
    free(s->fp);
    free(s->fail_streak);
    free(s->grace_until);
    memset(s, 0, sizeof(*s));
}

void nodus_sa_ctx_free(nodus_sa_ctx_t *c) {
    if (!c) return;
    set_free(&c->set_h);
    set_free(&c->set_prev);
    free(c->seg);
    free(c->cc);
    free(c->keys);
    free(c->missing);
    free(c->reg);
    free(c->hold);
    free(c->probe);
    for (int b = 0; b < 2; b++) { free(c->hn[b]); free(c->hi[b]); }
    free(c);
}

/* ── the composition: the sibling roots of a verified leg-5 proof ───── */

int nodus_sa_roots_from_composition(uint64_t h, int generation,
                                    const uint8_t lr[64],
                                    const dna_v2_proof_step_t *steps,
                                    size_t n_steps, uint64_t header_height,
                                    const uint8_t app_hash[64],
                                    nodus_sa_roots_t *out,
                                    nodus_sa_refusal_t *why) {
    if (why) { why->status = NODUS_SA_OK; why->cls = NODUS_SA_CLASS_NONE; }
    if (!lr || !steps || !app_hash || !out)
        return fail(why, NODUS_SA_ARGUMENT, NODUS_SA_CLASS_CALLER);
    if (generation != NODUS_SA_RULESET_GEN)
        return fail(why, NODUS_SA_GENERATION, NODUS_SA_CLASS_ROLE);
    if (h > U63_MAX || header_height != h + 1)
        return fail(why, NODUS_SA_HEADER_HEIGHT, NODUS_SA_CLASS_CALLER);
    /* the compiled sequence of leg 5 (ledger_roots_v2.c CP_SEQ9[5]): STOR v3
     * at position 0, SYS v9 at position 8, HEAD, MERKLE, GLOBAL */
    if (n_steps != DNA_V2_PROOF_STEPS_MAX ||
        dna_v2_state_proof_cp_verify_v9(5, lr, steps, n_steps, app_hash) != 0)
        return fail(why, NODUS_SA_COMPOSITION, NODUS_SA_CLASS_BAD_NODE);
    const dna_v2_proof_step_t *stor = &steps[0], *sys = &steps[1];
    if (stor->t != DNA_V2_PROOF_STEP_COMPOSE || stor->n_legs != 4 ||
        sys->t != DNA_V2_PROOF_STEP_COMPOSE || sys->n_legs != 16)
        return fail(why, NODUS_SA_COMPOSITION, NODUS_SA_CLASS_BAD_NODE);
    /* positions of dna_v2_storage_root_v3 (registry, sets, reports,
     * segments) and dna_v2_system_root_v9 (chain_config 2, stmem 11) */
    memcpy(out->registry, stor->legs[0], 64);
    memcpy(out->sets, stor->legs[1], 64);
    memcpy(out->segments, stor->legs[3], 64);
    memcpy(out->chaincfg, sys->legs[2], 64);
    memcpy(out->stmem, sys->legs[11], 64);
    return 0;
}

/* ── the lists ──────────────────────────────────────────────────────── */

/* table 4: chain config. Parsed into c->cc, recomputed as the trie of leg
 * 13 (key = param_id ‖ effective_block BE8, value = the shared leaf). */
static int stage_chaincfg(nodus_sa_ctx_t *c, const nodus_sa_in_t *in,
                          nodus_sa_refusal_t *why) {
    size_t n;
    if (rows_count(&in->chaincfg, NODUS_SA_CHAINCFG_ROW_LEN, &n, why) != 0)
        return -1;
    uint8_t *keys = NULL;
    uint8_t (*vals)[64] = NULL;
    int rc = -1;
    if (n > 0) {
        c->cc = alloc_n(n, sizeof(*c->cc));
        keys = alloc_n(n, 9);
        vals = alloc_n(n, 64);
        if (!c->cc || !keys || !vals) {
            fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
            goto done;
        }
    }
    for (size_t i = 0; i < n; i++) {
        const uint8_t *p = in->chaincfg.p + i * NODUS_SA_CHAINCFG_ROW_LEN;
        nodus_sa_cc_t *r = &c->cc[i];
        r->param_id = p[0];
        r->new_value = rd64(p + 1);
        r->effective_block = rd64(p + 9);
        r->commit_block = rd64(p + 17);
        r->proposal_nonce = rd64(p + 25);
        /* the int64 bounds of the writers (nodus_witness_v2_trie.c rd_chaincfg) */
        if (r->effective_block > U63_MAX || r->commit_block > U63_MAX ||
            r->proposal_nonce > U63_MAX) {
            fail(why, NODUS_SA_ROWS_RANGE, NODUS_SA_CLASS_BAD_NODE);
            goto done;
        }
        if (i > 0) {                  /* key (param_id, effective) ascending */
            const nodus_sa_cc_t *q = &c->cc[i - 1];
            if (q->param_id > r->param_id ||
                (q->param_id == r->param_id &&
                 q->effective_block >= r->effective_block)) {
                fail(why, NODUS_SA_ROWS_ORDER, NODUS_SA_CLASS_BAD_NODE);
                goto done;
            }
        }
        keys[i * 9] = r->param_id;
        wr64(r->effective_block, keys + i * 9 + 1);
        if (dna_v2_chain_config_leaf_hash(r->param_id, r->new_value,
                                          r->effective_block,
                                          r->commit_block,
                                          r->proposal_nonce, vals[i]) != 0) {
            fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
            goto done;
        }
    }
    c->n_cc = n;
    uint8_t root[64];
    if (trie_root(keys, 9, vals, n, root) != 0) {
        fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
        goto done;
    }
    if (memcmp(root, c->roots.chaincfg, 64) != 0) {
        fail_mismatch(why, NODUS_SA_ROOT_CHAINCFG, in->chaincfg.h, in->h);
        goto done;
    }
    rc = 0;
done:
    free(keys);
    free(vals);
    return rc;
}

/* the epoch length of the chain (plan 5.3), then H */
static int stage_epoch(nodus_sa_ctx_t *c, nodus_sa_refusal_t *why) {
    size_t n202 = 0, at = 0;
    for (size_t i = 0; i < c->n_cc; i++)
        if (c->cc[i].param_id == NODUS_SA_EPOCH_PARAM_ID) { n202++; at = i; }
    if (n202 > 1)
        return fail(why, NODUS_SA_EPOCH_ROW_DOUBLED, NODUS_SA_CLASS_ROLE);
    if (n202 == 0 || c->cc[at].effective_block != 0)
        return fail(why, NODUS_SA_EPOCH_ROW_MISSING, NODUS_SA_CLASS_ROLE);
    if (c->cc[at].new_value != (uint64_t)DNAC_EPOCH_LENGTH)
        return fail(why, NODUS_SA_EPOCH_LENGTH_DIFFERS, NODUS_SA_CLASS_ROLE);
    c->epoch_length = c->cc[at].new_value;
    c->boundary = (c->h / c->epoch_length) * c->epoch_length;
    return 0;
}

/* An id this program does not know: the ids nodus_chain_config_param_unknown
 * answers true for (a build's id space is 1..DNAC_CFG_PARAM_MAX_ID, the
 * economic band 200..202 and 0 are known), restated here because this file
 * is pure and must not pull the witness's chain-config code. */
_Static_assert(NODUS_CC_ECON_PARAM_MIN <= NODUS_CC_ECON_PARAM_MAX &&
               DNAC_CFG_PARAM_MAX_ID < NODUS_CC_ECON_PARAM_MIN,
               "the build's id space lies below the economic band");

static int setting_unknown(uint8_t id) {
    if (id == 0) return 0;
    if (id <= (uint8_t)DNAC_CFG_PARAM_MAX_ID) return 0;
    if (id >= NODUS_CC_ECON_PARAM_MIN && id <= NODUS_CC_ECON_PARAM_MAX) return 0;
    return 1;
}

/* A row of an unknown setting that is in effect at X: the newer release's
 * hard-fork vote has taken effect and this program cannot follow it. A row
 * whose effective block lies above X is not yet in effect: nothing yet. */
static int unknown_setting_in_effect(const nodus_sa_ctx_t *c, uint64_t X) {
    for (size_t i = 0; i < c->n_cc; i++)
        if (setting_unknown(c->cc[i].param_id) &&
            c->cc[i].effective_block <= X)
            return 1;
    return 0;
}

/* parameter 24 in force at X: a row with effective <= X (the witness's
 * nodus_witness_storage_gen6_at) */
static int param24_in_force(const nodus_sa_ctx_t *c, uint64_t X) {
    for (size_t i = 0; i < c->n_cc; i++)
        if (c->cc[i].param_id == (uint8_t)DNAC_CFG_RULESET_GEN_TRIE &&
            c->cc[i].effective_block <= X)
            return 1;
    return 0;
}

/* R(X): the latest param-25 row with effective <= X, else the default
 * (nodus_witness_storage_copies_at) */
static int copies_at(const nodus_sa_ctx_t *c, uint64_t X, uint32_t *out) {
    uint64_t v = (uint64_t)DNAC_STORAGE_COPIES_DEFAULT;
    for (size_t i = 0; i < c->n_cc; i++)       /* ascending by effective */
        if (c->cc[i].param_id == (uint8_t)DNAC_CFG_STORAGE_COPIES &&
            c->cc[i].effective_block <= X)
            v = c->cc[i].new_value;
    if (v < (uint64_t)DNAC_CFG_MIN_STORAGE_COPIES ||
        v > (uint64_t)DNAC_CFG_MAX_STORAGE_COPIES)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

/* The storage rule at X: the latest param-28 row with effective <= X, as
 * nodus_witness_storage_rule_at reads it (found / none, never a default;
 * a value outside 3..72 is NOT an error: it is the old rule, the same
 * answer nodus_storage_rule_of gives the witness). */
static void rule_at(const nodus_sa_ctx_t *c, uint64_t X,
                    nodus_storage_rule_t *out) {
    int have = 0;
    uint64_t v = 0;
    for (size_t i = 0; i < c->n_cc; i++)       /* ascending by effective */
        if (c->cc[i].param_id == (uint8_t)DNAC_CFG_STORAGE_FAIL_LIMIT &&
            c->cc[i].effective_block <= X) {
            have = 1;
            v = c->cc[i].new_value;
        }
    (void)nodus_storage_rule_of(have, v, out);
}

/* table 3: segments, k = 1..n contiguous (the loader's whole-table rule,
 * nodus_witness_v2_storage.c st_segments_load), trie leg 6 (key = k BE8,
 * value = segment leaf v2) */
static int stage_segments(nodus_sa_ctx_t *c, const nodus_sa_in_t *in,
                          nodus_sa_refusal_t *why) {
    size_t n;
    if (rows_count(&in->segments, NODUS_SA_SEGMENT_ROW_LEN, &n, why) != 0)
        return -1;
    uint8_t *keys = NULL;
    uint8_t (*vals)[64] = NULL;
    int rc = -1;
    if (n > 0) {
        c->seg = alloc_n(n, sizeof(*c->seg));
        keys = alloc_n(n, 8);
        vals = alloc_n(n, 64);
        if (!c->seg || !keys || !vals) {
            fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
            goto done;
        }
    }
    for (size_t i = 0; i < n; i++) {
        const uint8_t *p = in->segments.p + i * NODUS_SA_SEGMENT_ROW_LEN;
        nodus_sa_segment_t *s = &c->seg[i];
        s->k = rd64(p);
        memcpy(s->root, p + 8, 64);
        s->published_height = rd64(p + 72);
        /* k is the position in the list. A segment published after the
         * proof height is not refused here: rows of a later height may
         * carry one, and the root compare below classifies that as "ask
         * again" (other height) or a bad node (same height) */
        if (s->k != (uint64_t)i + 1) {
            fail(why, NODUS_SA_ROWS_ORDER, NODUS_SA_CLASS_BAD_NODE);
            goto done;
        }
        if (s->published_height < 1 || s->published_height > U63_MAX) {
            fail(why, NODUS_SA_ROWS_RANGE, NODUS_SA_CLASS_BAD_NODE);
            goto done;
        }
        wr64(s->k, keys + i * 8);
        if (dna_v2_segment_leaf_hash_v2(s->k, s->root, s->published_height,
                                        vals[i]) != 0) {
            fail(why, NODUS_SA_ROWS_RANGE, NODUS_SA_CLASS_BAD_NODE);
            goto done;
        }
    }
    c->n_seg = n;
    uint8_t root[64];
    if (trie_root(keys, 8, vals, n, root) != 0) {
        fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
        goto done;
    }
    if (memcmp(root, c->roots.segments, 64) != 0) {
        fail_mismatch(why, NODUS_SA_ROOT_SEGMENTS, in->segments.h, in->h);
        goto done;
    }
    rc = 0;
done:
    free(keys);
    free(vals);
    return rc;
}

/* tables 1 and 2: members and set headers; the sets of H and H - E */
static int stage_sets(nodus_sa_ctx_t *c, const nodus_sa_in_t *in,
                      nodus_sa_refusal_t *why) {
    const uint64_t E = c->epoch_length, H = c->boundary;
    size_t nm, nh;
    if (rows_count(&in->members, NODUS_SA_MEMBER_ROW_LEN, &nm, why) != 0 ||
        rows_count(&in->sets, NODUS_SA_SETHDR_ROW_LEN, &nh, why) != 0)
        return -1;
    /* bounds the chain fixes: 3 frozen sets of at most 1024 members */
    if (nh > NODUS_SA_MAX_SETS)
        return fail(why, NODUS_SA_SET_COUNT, NODUS_SA_CLASS_BAD_NODE);
    if (nm > (size_t)NODUS_SA_MAX_SETS * DNA_V2_STORAGE_SET_LIMIT_GEN6)
        return fail(why, NODUS_SA_ROWS_SHAPE, NODUS_SA_CLASS_BAD_NODE);

    dna_v2_stmem_row_t *mem = NULL;
    uint64_t hdr_epoch[NODUS_SA_MAX_SETS];
    uint8_t hdr_hash[NODUS_SA_MAX_SETS][64];
    uint8_t (*fps)[64] = NULL;
    int rc = -1;

    /* members: strictly ascending (epoch_start, node_fp) — the first 72
     * bytes of a row, big-endian, compare as the key does */
    if (nm > 0) {
        mem = alloc_n(nm, sizeof(*mem));
        if (!mem) { fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
                    goto done; }
    }
    for (size_t i = 0; i < nm; i++) {
        const uint8_t *p = in->members.p + i * NODUS_SA_MEMBER_ROW_LEN;
        if (i > 0 && memcmp(p - NODUS_SA_MEMBER_ROW_LEN, p, 72) >= 0) {
            fail(why, NODUS_SA_ROWS_ORDER, NODUS_SA_CLASS_BAD_NODE);
            goto done;
        }
        mem[i].epoch_start = rd64(p);
        memcpy(mem[i].node_fp, p + 8, 64);
        mem[i].fail_streak = rd32(p + 72);
        mem[i].grace_until = rd64(p + 76);
        if (mem[i].epoch_start < 1 || mem[i].epoch_start > U63_MAX ||
            mem[i].grace_until > U63_MAX) {
            fail(why, NODUS_SA_ROWS_RANGE, NODUS_SA_CLASS_BAD_NODE);
            goto done;
        }
    }
    /* what the shared root functions refuse in a list (order, ranges) was
     * refused above, with the node's name on it; a failure here is this
     * machine's (memory, digest) and says nothing about the node */
    uint8_t root[64];
    if (dna_v2_stmem_root(mem, nm, root) != 0) {
        fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
        goto done;
    }
    if (memcmp(root, c->roots.stmem, 64) != 0) {
        fail_mismatch(why, NODUS_SA_ROOT_MEMBERS, in->members.h, in->h);
        goto done;
    }

    /* set headers: strictly ascending epoch_start */
    for (size_t i = 0; i < nh; i++) {
        const uint8_t *p = in->sets.p + i * NODUS_SA_SETHDR_ROW_LEN;
        hdr_epoch[i] = rd64(p);
        memcpy(hdr_hash[i], p + 8, 64);
        if (hdr_epoch[i] < 1 || hdr_epoch[i] > U63_MAX) {
            fail(why, NODUS_SA_ROWS_RANGE, NODUS_SA_CLASS_BAD_NODE);
            goto done;
        }
        if (i > 0 && hdr_epoch[i - 1] >= hdr_epoch[i]) {
            fail(why, NODUS_SA_ROWS_ORDER, NODUS_SA_CLASS_BAD_NODE);
            goto done;
        }
    }
    if (dna_v2_storage_sets_root(hdr_epoch, (const uint8_t (*)[64])hdr_hash,
                                 nh, root) != 0) {
        fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
        goto done;
    }
    if (memcmp(root, c->roots.sets, 64) != 0) {
        fail_mismatch(why, NODUS_SA_ROOT_SETS, in->sets.h, in->h);
        goto done;
    }

    /* both lists are now the chain's own: what is left to disagree is the
     * chain (or this code), not a node */
    for (size_t i = 0; i < nh; i++) {
        if (hdr_epoch[i] % E != 0 || hdr_epoch[i] > H ||
            (i > 0 && hdr_epoch[i] - hdr_epoch[i - 1] != E)) {
            fail(why, NODUS_SA_SET_EPOCHS, NODUS_SA_CLASS_ROLE);
            goto done;
        }
    }
    size_t at = 0;                           /* the members, run by run   */
    for (size_t i = 0; i < nh; i++) {
        size_t start = at, cnt = 0;
        if (at < nm && mem[at].epoch_start < hdr_epoch[i]) {
            fail(why, NODUS_SA_SET_ORPHAN, NODUS_SA_CLASS_ROLE);
            goto done;
        }
        while (at < nm && mem[at].epoch_start == hdr_epoch[i]) { at++; cnt++; }
        if (cnt > DNA_V2_STORAGE_SET_LIMIT_GEN6) {
            fail(why, NODUS_SA_ROWS_SHAPE, NODUS_SA_CLASS_BAD_NODE);
            goto done;
        }
        free(fps);
        fps = NULL;
        if (cnt > 0) {
            fps = alloc_n(cnt, 64);
            if (!fps) { fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
                        goto done; }
            for (size_t j = 0; j < cnt; j++)
                memcpy(fps[j], mem[start + j].node_fp, 64);
        }
        uint8_t want[64];
        if (dna_v2_storage_set_hash_lim(hdr_epoch[i],
                (const uint8_t (*)[64])fps, cnt,
                DNA_V2_STORAGE_SET_LIMIT_GEN6, want) != 0) {
            fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
            goto done;                   /* count and order checked above */
        }
        if (memcmp(want, hdr_hash[i], 64) != 0) {
            fail(why, NODUS_SA_SET_HASH, NODUS_SA_CLASS_ROLE);
            goto done;
        }
        nodus_sa_set_t *dst = NULL;
        if (hdr_epoch[i] == H) { dst = &c->set_h; c->have_set_h = 1; }
        else if (H >= E && hdr_epoch[i] == H - E) {
            dst = &c->set_prev; c->have_set_prev = 1;
        }
        if (dst) {
            dst->epoch_start = hdr_epoch[i];
            memcpy(dst->set_hash, hdr_hash[i], 64);
            dst->n = cnt;
            if (cnt > 0) {
                dst->fp = alloc_n(cnt, 64);
                dst->fail_streak = alloc_n(cnt, sizeof(uint32_t));
                dst->grace_until = alloc_n(cnt, sizeof(uint64_t));
                if (!dst->fp || !dst->fail_streak || !dst->grace_until) {
                    fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
                    goto done;
                }
                for (size_t j = 0; j < cnt; j++) {
                    memcpy(dst->fp[j], mem[start + j].node_fp, 64);
                    dst->fail_streak[j] = (uint32_t)mem[start + j].fail_streak;
                    dst->grace_until[j] = mem[start + j].grace_until;
                }
            }
        }
    }
    if (at != nm) {                          /* members after the last header */
        fail(why, NODUS_SA_SET_ORPHAN, NODUS_SA_CLASS_ROLE);
        goto done;
    }
    rc = 0;
done:
    free(fps);
    free(mem);
    return rc;
}

/* the holders of every published segment at one boundary, from the frozen
 * set and R: the chain's own function (dna_v2_segment_holders_hrw) */
static int stage_holders(nodus_sa_ctx_t *c, int b, nodus_sa_refusal_t *why) {
    const nodus_sa_set_t *set = b ? &c->set_prev : &c->set_h;
    const int have = b ? c->have_set_prev : c->have_set_h;
    if (!have || c->n_seg == 0) return 0;
    const uint64_t X = b ? c->boundary - c->epoch_length : c->boundary;
    const uint32_t R = b ? c->copies_prev : c->copies_h;
    const uint32_t L = (b ? c->rule_prev : c->rule_h).fail_limit;
    /* n_seg * stride cannot overflow: c->seg holds n_seg elements of
     * sizeof(nodus_sa_segment_t) > stride bytes and is already allocated */
    c->hn[b] = calloc(c->n_seg, sizeof(uint8_t));
    c->hi[b] = alloc_n(c->n_seg * NODUS_SA_HOLDER_STRIDE, sizeof(uint16_t));
    if (!c->hn[b] || !c->hi[b])
        return fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
    for (size_t s = 0; s < c->n_seg; s++) {
        if (c->seg[s].published_height > X) continue;
        uint8_t a_key[64];
        size_t idx[DNA_V2_STORAGE_HOLDERS_CAP], nhold = 0;
        if (dna_v2_segment_assign_key(c->seg[s].root, a_key) != 0 ||
            dna_v2_segment_holders_hrw(a_key, (const uint8_t (*)[64])set->fp,
                                       set->fail_streak, set->n, L, R, idx,
                                       &nhold) != 0)
            /* R, n and the arrays are checked: only the digest is left */
            return fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
        for (size_t j = 0; j < nhold; j++)
            c->hi[b][s * NODUS_SA_HOLDER_STRIDE + j] = (uint16_t)idx[j];
        c->hn[b][s] = (uint8_t)nhold;
    }
    return 0;
}

static int is_holder(const nodus_sa_ctx_t *c, int b, size_t s, long idx) {
    if (idx < 0 || !c->hn[b]) return 0;
    for (size_t j = 0; j < c->hn[b][s]; j++)
        if (c->hi[b][s * NODUS_SA_HOLDER_STRIDE + j] == (uint16_t)idx)
            return 1;
    return 0;
}

static int member_ks_impl(const nodus_sa_ctx_t *c, const uint8_t fp[64],
                          int probe, uint64_t **ks, size_t *n) {
    if (!c || !fp || !ks || !n) return -1;
    *ks = NULL;
    *n = 0;
    if (!c->have_set_h) return 1;            /* no assignment               */
    const long ih = find_fp((const uint8_t (*)[64])c->set_h.fp, c->set_h.n,
                            fp);
    const long ip = c->have_set_prev
        ? find_fp((const uint8_t (*)[64])c->set_prev.fp, c->set_prev.n, fp)
        : -1;
    if (probe && (ih < 0 ||
                  nodus_storage_grace_gate(&c->rule_h, c->boundary,
                                           c->set_h.grace_until[ih])))
        return 0;
    size_t cnt = 0;
    for (size_t s = 0; s < c->n_seg; s++)
        if (is_holder(c, 0, s, ih) || is_holder(c, 1, s, ip)) cnt++;
    if (cnt == 0) return 0;
    uint64_t *out = alloc_n(cnt, sizeof(*out));
    if (!out) return -1;
    size_t w = 0;
    for (size_t s = 0; s < c->n_seg; s++)
        if (is_holder(c, 0, s, ih) || is_holder(c, 1, s, ip))
            out[w++] = c->seg[s].k;
    *ks = out;
    *n = w;
    return 0;
}

int nodus_sa_member_ks(const nodus_sa_ctx_t *ctx, const uint8_t fp[64],
                       uint64_t **ks, size_t *n) {
    return member_ks_impl(ctx, fp, 0, ks, n);
}

int nodus_sa_probe_ks(const nodus_sa_ctx_t *ctx, const uint8_t fp[64],
                      uint64_t **ks, size_t *n) {
    return member_ks_impl(ctx, fp, 1, ks, n);
}

int nodus_sa_holders(const nodus_sa_ctx_t *ctx, size_t seg_index, int prev,
                     const uint8_t *out[DNA_V2_STORAGE_HOLDERS_CAP],
                     size_t *n) {
    if (!ctx || !out || !n || seg_index >= ctx->n_seg ||
        (prev != 0 && prev != 1))
        return -1;
    *n = 0;
    const nodus_sa_set_t *set = prev ? &ctx->set_prev : &ctx->set_h;
    if (!ctx->hn[prev]) return 0;
    *n = ctx->hn[prev][seg_index];
    for (size_t j = 0; j < *n; j++)
        out[j] = set->fp[ctx->hi[prev][seg_index * NODUS_SA_HOLDER_STRIDE + j]];
    return 0;
}

/* ── member keys ────────────────────────────────────────────────────── */

/* SHA3-512(pk) == fp */
static int key_matches(const uint8_t fp[64], const uint8_t pk[DNAC_PUBKEY_SIZE]) {
    uint8_t d[64];
    return qgp_sha3_512(pk, DNAC_PUBKEY_SIZE, d) == 0 &&
           memcmp(d, fp, 64) == 0;
}

int nodus_sa_keys_check(const uint8_t *rows, size_t len,
                        const uint8_t (*asked)[64], size_t n_asked,
                        nodus_sa_key_t **out, size_t *n_out,
                        size_t *n_rejected, nodus_sa_refusal_t *why) {
    if (why) { why->status = NODUS_SA_OK; why->cls = NODUS_SA_CLASS_NONE; }
    if (out) *out = NULL;
    if (n_out) *n_out = 0;
    if (n_rejected) *n_rejected = 0;
    if (!out || !n_out || !n_rejected || !asked || n_asked < 1 ||
        n_asked > EVM_TRIE_PROOF_MAX_KEYS || (len != 0 && !rows))
        return fail(why, NODUS_SA_ARGUMENT, NODUS_SA_CLASS_CALLER);
    for (size_t i = 1; i < n_asked; i++)
        if (memcmp(asked[i - 1], asked[i], 64) >= 0)
            return fail(why, NODUS_SA_ARGUMENT, NODUS_SA_CLASS_CALLER);
    if (len % NODUS_SA_KEY_ROW_LEN != 0 ||
        len / NODUS_SA_KEY_ROW_LEN > n_asked)
        return fail(why, NODUS_SA_ROWS_SHAPE, NODUS_SA_CLASS_BAD_NODE);
    const size_t n = len / NODUS_SA_KEY_ROW_LEN;
    nodus_sa_key_t *keep = n ? alloc_n(n, sizeof(*keep)) : NULL;
    if (n && !keep) return fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
    size_t kept = 0, rejected = 0;
    for (size_t i = 0; i < n; i++) {
        const uint8_t *p = rows + i * NODUS_SA_KEY_ROW_LEN;
        if ((i > 0 && memcmp(p - NODUS_SA_KEY_ROW_LEN, p, 64) >= 0) ||
            find_fp(asked, n_asked, p) < 0) {
            free(keep);
            return fail(why, NODUS_SA_ROWS_ORDER, NODUS_SA_CLASS_BAD_NODE);
        }
        if (!key_matches(p, p + 64)) { rejected++; continue; }
        memcpy(keep[kept].fp, p, 64);
        memcpy(keep[kept].pk, p + 64, DNAC_PUBKEY_SIZE);
        kept++;
    }
    if (kept == 0) { free(keep); keep = NULL; }
    *out = keep;
    *n_out = kept;
    *n_rejected = rejected;
    return 0;
}

/* the keys of the members of both sets: kept when known and matching,
 * otherwise listed as missing */
static int stage_keys(nodus_sa_ctx_t *c, const nodus_sa_in_t *in,
                      nodus_sa_refusal_t *why) {
    if (in->n_known_keys > 0 &&
        (!in->known_keys ||
         in->n_known_keys > SIZE_MAX / sizeof(*in->known_keys)))
        return fail(why, NODUS_SA_ARGUMENT, NODUS_SA_CLASS_CALLER);
    const size_t total = c->set_h.n + c->set_prev.n;
    if (total == 0) return 0;
    c->keys = alloc_n(total, sizeof(*c->keys));
    c->missing = alloc_n(total, 64);
    if (!c->keys || !c->missing)
        return fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
    for (int b = 0; b < 2; b++) {
        const nodus_sa_set_t *set = b ? &c->set_prev : &c->set_h;
        for (size_t i = 0; i < set->n; i++) {
            const uint8_t *fp = set->fp[i];
            /* a member of both sets is handled with set(H) */
            if (b == 1 && c->have_set_h &&
                find_fp((const uint8_t (*)[64])c->set_h.fp, c->set_h.n, fp)
                    >= 0)
                continue;
            int have = 0;
            for (size_t j = 0; j < in->n_known_keys && !have; j++) {
                if (memcmp(in->known_keys[j].fp, fp, 64) != 0) continue;
                if (key_matches(fp, in->known_keys[j].pk)) {
                    memcpy(c->keys[c->n_keys].fp, fp, 64);
                    memcpy(c->keys[c->n_keys].pk, in->known_keys[j].pk,
                           DNAC_PUBKEY_SIZE);
                    c->n_keys++;
                    have = 1;
                }
            }
            if (!have) memcpy(c->missing[c->n_missing++], fp, 64);
        }
    }
    return 0;
}

const uint8_t *nodus_sa_key_of(const nodus_sa_ctx_t *ctx,
                               const uint8_t fp[64]) {
    if (!ctx || !fp) return NULL;
    for (size_t i = 0; i < ctx->n_keys; i++)
        if (memcmp(ctx->keys[i].fp, fp, 64) == 0) return ctx->keys[i].pk;
    return NULL;
}

/* ── the registry: rows against their proven digests ────────────────── */

static int stage_registry(nodus_sa_ctx_t *c, const nodus_sa_in_t *in,
                          const evm_trie_proof_result_t *res,
                          nodus_sa_refusal_t *why) {
    size_t n;
    if (rows_count(&in->registry, NODUS_SA_REGISTRY_ROW_LEN, &n, why) != 0)
        return -1;
    if (n > in->n_asked)
        return fail(why, NODUS_SA_ROWS_SHAPE, NODUS_SA_CLASS_BAD_NODE);
    c->reg = alloc_n(in->n_asked, sizeof(*c->reg));
    if (!c->reg) return fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
    c->n_reg = in->n_asked;
    /* the rows: ascending, every one of the keys asked, no more than once */
    long row_of[EVM_TRIE_PROOF_MAX_KEYS];
    for (size_t i = 0; i < in->n_asked; i++) row_of[i] = -1;
    for (size_t r = 0; r < n; r++) {
        const uint8_t *p = in->registry.p + r * NODUS_SA_REGISTRY_ROW_LEN;
        if ((r > 0 && memcmp(p - NODUS_SA_REGISTRY_ROW_LEN, p, 64) >= 0))
            return fail(why, NODUS_SA_ROWS_ORDER, NODUS_SA_CLASS_BAD_NODE);
        long at = find_fp(in->asked, in->n_asked, p);
        if (at < 0)
            return fail(why, NODUS_SA_ROWS_ORDER, NODUS_SA_CLASS_BAD_NODE);
        row_of[at] = (long)r;
    }
    for (size_t i = 0; i < in->n_asked; i++) {
        nodus_sa_reg_t *g = &c->reg[i];
        memset(g, 0, sizeof(*g));
        memcpy(g->fp, in->asked[i], 64);
        if (!res[i].found) {
            /* proven absent; a row for it cannot be right */
            if (row_of[i] >= 0)
                return fail_mismatch(why, NODUS_SA_REGISTRY_ROW,
                                     in->registry.h, in->h);
            g->state = NODUS_SA_REG_NOT_REGISTERED;
            continue;
        }
        if (row_of[i] < 0) { g->state = NODUS_SA_REG_UNKNOWN; continue; }
        const uint8_t *p = in->registry.p +
                           (size_t)row_of[i] * NODUS_SA_REGISTRY_ROW_LEN;
        dna_v2_storage_node_row_t *row = &g->row;
        memcpy(row->node_fp, p, 64);
        memcpy(row->payee_fp, p + 64, 64);
        row->bond = rd64(p + 128);
        row->status = p[136];
        row->registered_height = rd64(p + 137);
        row->exit_height = rd64(p + 145);
        row->fail_streak = rd32(p + 153);
        row->grace_until = rd64(p + 157);
        if (row->status < DNA_V2_STORAGE_ACTIVE ||
            row->status > DNA_V2_STORAGE_RELEASED)
            return fail(why, NODUS_SA_ROWS_RANGE, NODUS_SA_CLASS_BAD_NODE);
        uint8_t leaf[64];
        if (dna_v2_storage_node_leaf_hash(row, leaf) != 0)
            return fail(why, NODUS_SA_ROWS_RANGE, NODUS_SA_CLASS_BAD_NODE);
        if (memcmp(leaf, res[i].val, 64) != 0)
            return fail_mismatch(why, NODUS_SA_REGISTRY_ROW,
                                 in->registry.h, in->h);
        g->state = NODUS_SA_REG_PROVEN;
    }
    return 0;
}

const nodus_sa_reg_t *nodus_sa_reg_of(const nodus_sa_ctx_t *ctx,
                                      const uint8_t fp[64]) {
    if (!ctx || !fp) return NULL;
    for (size_t i = 0; i < ctx->n_reg; i++)
        if (memcmp(ctx->reg[i].fp, fp, 64) == 0) return &ctx->reg[i];
    return NULL;
}

/* ── the build ──────────────────────────────────────────────────────── */

static int check_args(const nodus_sa_in_t *in, nodus_sa_refusal_t *why) {
    if (!in->steps || in->n_steps == 0 ||
        in->n_steps > DNA_V2_PROOF_STEPS_MAX ||
        (in->n_nodes > 0 && (!in->nodes || !in->node_lens)) ||
        !in->asked || in->n_asked < 1 ||
        in->n_asked > EVM_TRIE_PROOF_MAX_KEYS)
        return fail(why, NODUS_SA_ARGUMENT, NODUS_SA_CLASS_CALLER);
    for (size_t i = 1; i < in->n_asked; i++)
        if (memcmp(in->asked[i - 1], in->asked[i], 64) >= 0)
            return fail(why, NODUS_SA_ARGUMENT, NODUS_SA_CLASS_CALLER);
    if (find_fp(in->asked, in->n_asked, in->me) < 0)
        return fail(why, NODUS_SA_ARGUMENT, NODUS_SA_CLASS_CALLER);
    return 0;
}

static int build_into(const nodus_sa_in_t *in, nodus_sa_ctx_t *c,
                      nodus_sa_refusal_t *why) {
    if (check_args(in, why) != 0) return -1;
    if (nodus_sa_roots_from_composition(in->h, in->generation, in->lr,
                                        in->steps, in->n_steps,
                                        in->header_height, in->app_hash,
                                        &c->roots, why) != 0)
        return -1;
    c->h = in->h;
    memcpy(c->app_hash, in->app_hash, 64);
    memcpy(c->me, in->me, 64);

    /* the registry keys, proven under the registry root: found with a
     * 64-byte digest, or absent (the bundle is the sender's, the walk and
     * every node's digest are ours) */
    uint8_t paths[EVM_TRIE_PROOF_MAX_KEYS][64];
    evm_trie_proof_result_t res[EVM_TRIE_PROOF_MAX_KEYS];
    for (size_t i = 0; i < in->n_asked; i++)
        if (evm_trie_proof_path_of_key(in->asked[i], 64, paths[i]) != 0)
            return fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
    const int vrc = evm_trie_proof_verify_batch(c->roots.registry, in->nodes,
                                                in->node_lens, in->n_nodes,
                                                (const uint8_t (*)[64])paths,
                                                in->n_asked, res);
    if (vrc == -3)                 /* no memory here: not the node's fault */
        return fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
    if (vrc != 0)
        return fail(why, NODUS_SA_TRIE_PROOF, NODUS_SA_CLASS_BAD_NODE);
    for (size_t i = 0; i < in->n_asked; i++)
        if (res[i].found && res[i].val_len != 64)
            return fail(why, NODUS_SA_TRIE_PROOF, NODUS_SA_CLASS_BAD_NODE);

    /* the chain config first: reading and proving that list does not use
     * the epoch length (plan 5.3) */
    if (stage_chaincfg(c, in, why) != 0) return -1;
    if (stage_epoch(c, why) != 0) return -1;
    /* a setting this program does not know is in effect at H: it cannot judge
     * the rules of that epoch (the full node stops before such a block) */
    if (unknown_setting_in_effect(c, c->boundary))
        return fail(why, NODUS_SA_UNKNOWN_SETTING, NODUS_SA_CLASS_ROLE);
    /* parameter 24 must be in force at H - E (older epochs used another
     * rule); H < E has no H - E at all */
    if (c->boundary < c->epoch_length ||
        !param24_in_force(c, c->boundary - c->epoch_length))
        return fail(why, NODUS_SA_RULESET_NOT_IN_FORCE, NODUS_SA_CLASS_ROLE);
    if (copies_at(c, c->boundary, &c->copies_h) != 0 ||
        copies_at(c, c->boundary - c->epoch_length, &c->copies_prev) != 0)
        return fail(why, NODUS_SA_COPIES_RANGE, NODUS_SA_CLASS_ROLE);
    rule_at(c, c->boundary, &c->rule_h);
    rule_at(c, c->boundary - c->epoch_length, &c->rule_prev);

    if (stage_segments(c, in, why) != 0) return -1;
    if (stage_sets(c, in, why) != 0) return -1;
    if (stage_registry(c, in, res, why) != 0) return -1;
    if (stage_keys(c, in, why) != 0) return -1;
    if (stage_holders(c, 0, why) != 0 || stage_holders(c, 1, why) != 0)
        return -1;

    /* this node's lists */
    c->assigned = c->have_set_h;
    if (c->assigned) {
        if (member_ks_impl(c, c->me, 0, &c->hold, &c->n_hold) < 0 ||
            member_ks_impl(c, c->me, 1, &c->probe, &c->n_probe) < 0)
            return fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
    }
    return 0;
}

int nodus_sa_build(const nodus_sa_in_t *in, nodus_sa_ctx_t **out,
                   nodus_sa_refusal_t *why) {
    if (why) { why->status = NODUS_SA_OK; why->cls = NODUS_SA_CLASS_NONE; }
    if (out) *out = NULL;
    if (!in || !out)
        return fail(why, NODUS_SA_ARGUMENT, NODUS_SA_CLASS_CALLER);
    nodus_sa_ctx_t *c = calloc(1, sizeof(*c));
    if (!c) return fail(why, NODUS_SA_NO_MEMORY, NODUS_SA_CLASS_CALLER);
    if (build_into(in, c, why) != 0) {
        nodus_sa_ctx_free(c);
        return -1;
    }
    *out = c;
    return 0;
}
