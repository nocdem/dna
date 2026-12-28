/**
 * @file nodus_storage_assign.h
 * @brief Light storage node, package 2 — the shared verification that turns
 *        a state proof and the rows around it into the list of segment
 *        files a storage node must hold (plan docs/plans/approved/
 *        2026-12-23-light-storage-node.md §5.2, §5.3, §6.1, §6.2).
 *
 * PURE. No witness database, no socket, no clock, no file, no thread: the
 * caller (the light node) hands in what came over the wire, this file
 * decides whether it is believed and what follows from it. The ONE entry,
 * nodus_sa_build(), returns either a complete verified context or one named
 * refusal; a refusal leaves nothing behind.
 *
 * ── WHAT IS TRUSTED, AND WHAT IS NOT ─────────────────────────────────────
 *  Trusted from outside: only `app_hash` and `header_height` — the
 *  app_hash of a header the light client verified (cometbft light client,
 *  pinned). Everything else (the composition steps, the trie nodes, every
 *  row) is hostile until it is bound to that app_hash:
 *   1. the composition of the leg-5 proof is verified by
 *      dna_v2_state_proof_cp_verify_v9 against `app_hash`; the sibling
 *      roots (the 4 of the storage composition, the 16 of the SYSTEM
 *      composition) are then read at their compiled positions;
 *   2. the registry rows asked for are verified as keys of the trie under
 *      the registry root (evm_trie_proof_verify_batch): "found" with a
 *      64-byte digest, or "not found";
 *   3. every list is recomputed from its rows and compared with its proven
 *      root: members (SYSTEM leg 11, dna_v2_stmem_root), set headers
 *      (storage leg 1, dna_v2_storage_sets_root, each S(H) re-derived from
 *      the members), segments (trie leg 6) and chain config (trie leg 13);
 *   4. a registry row is used only if dna_v2_storage_node_leaf_hash of it
 *      equals the digest the proof gave; a row left out means "unknown",
 *      never "absent";
 *   5. a member key is kept only if SHA3-512(key) equals the fingerprint.
 *
 * ── THE REFUSAL AND ITS CLASS ────────────────────────────────────────────
 *  A refusal carries a class that tells the caller what to do next:
 *   CALLER     the call itself is wrong (argument, a header of another
 *              height than h + 1, allocation);
 *   BAD_NODE   the answer cannot come from an honest node at the proof's
 *              height: drop it, ask another node, count this one as bad
 *              (a recomputed root differs at EQUAL height; a malformed or
 *              unordered list; a proof that does not verify);
 *   ASK_AGAIN  a recomputed root differs but the rows answer names ANOTHER
 *              height than the proof: no fault, ask again for a proof and
 *              the rows (plan 5.2 step 5);
 *   ROLE       the chain, as proven, cannot carry the role (generation,
 *              epoch length, parameter 24 not in force at H - E, a copy
 *              count outside 4..16, rows of the chain that disagree with
 *              each other): stop or refuse the role, another node does not
 *              help.
 *  A malformed shape (length, order, range) is never excused by a different
 *  height: it is BAD_NODE.
 *
 * ── SIZES ────────────────────────────────────────────────────────────────
 *  No fixed total. Every list is sized by the rows handed in: counts are
 *  length / row size after the length is checked to be a whole number of
 *  rows, and an allocation is made only after the multiplication is checked
 *  against SIZE_MAX. Bounds the chain itself fixes are used where they
 *  exist and are named at the use: at most 3 frozen sets are retained
 *  (nodus_witness_storage_prune keeps epoch_start >= B - 2E,
 *  nodus_witness_v2_storage.c) with at most
 *  DNA_V2_STORAGE_SET_LIMIT_GEN6 members each; at most
 *  EVM_TRIE_PROOF_MAX_KEYS registry keys per proof. The number of segments
 *  and of chain-config rows has no chain-fixed bound: it follows the length
 *  of the rows handed in (the caller already holds those bytes), so the
 *  memory used is a small constant multiple of the input.
 *
 * ── WHAT IT LEANS ON (existing code, not rewritten here) ─────────────────
 *  shared/dnac/ledger_roots_v2: dna_v2_state_proof_cp_verify_v9,
 *  dna_v2_stmem_root, dna_v2_storage_set_hash_lim,
 *  dna_v2_storage_sets_root, dna_v2_segment_leaf_hash_v2,
 *  dna_v2_chain_config_leaf_hash, dna_v2_storage_node_leaf_hash,
 *  dna_v2_segment_assign_key, dna_v2_segment_holders_hrw;
 *  shared/evm/trie: evm_trie_full_root, evm_trie_proof_verify_batch;
 *  nodus_storage_in_grace (nodus_storage_pure.h).
 *  The chain-config reads the witness does through its database
 *  (nodus_witness_storage_gen6_at, nodus_witness_storage_copies_at) are done
 *  here over the verified chain-config rows, with the same rule: the latest
 *  row with effective_block <= X (param 24: any row; param 25: its value,
 *  default DNAC_STORAGE_COPIES_DEFAULT, range DNAC_CFG_MIN_STORAGE_COPIES ..
 *  DNAC_CFG_MAX_STORAGE_COPIES; param 28 STORAGE_FAIL_LIMIT: a row found,
 *  its value through nodus_storage_rule_of — no row or a value outside
 *  3..72 is the OLD rule, NOT a refusal, as in
 *  nodus_witness_storage_rule_at).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_STORAGE_ASSIGN_H
#define NODUS_STORAGE_ASSIGN_H

#include <stddef.h>
#include <stdint.h>

#include "dnac/dnac.h"             /* DNAC_PUBKEY_SIZE */
#include "dnac/ledger_roots_v2.h"  /* dna_v2_proof_step_t, node row, roots */
#include "storage/nodus_storage_pure.h"   /* nodus_storage_rule_t        */

#ifdef __cplusplus
extern "C" {
#endif

/** The rule-set generation this file understands: the SYSTEM composition
 *  "NDS.SYS.v9" (16 legs) and the storage composition "NDS.STOR.v3". */
#define NODUS_SA_RULESET_GEN        8

/** Row sizes of dnac_storage_rows (plan 6.1; tables 1, 2, 3, 4, 5, 7). */
#define NODUS_SA_MEMBER_ROW_LEN     84u   /* epoch_start 8 fp 64 fail 4 grace 8 */
#define NODUS_SA_SETHDR_ROW_LEN     72u   /* epoch_start 8 set_hash 64          */
#define NODUS_SA_SEGMENT_ROW_LEN    80u   /* k 8 root 64 published_height 8     */
#define NODUS_SA_CHAINCFG_ROW_LEN   33u   /* param 1 value 8 eff 8 commit 8 nonce 8 */
#define NODUS_SA_REGISTRY_ROW_LEN   165u  /* the registry leaf preimage, no key */
#define NODUS_SA_KEY_ROW_LEN        (64u + DNAC_PUBKEY_SIZE)

/** The chain-config row that carries the epoch length (plan 5.3); the .c
 *  file asserts it equals NODUS_CC_ECON_EPOCH_LENGTH. */
#define NODUS_SA_EPOCH_PARAM_ID     202u

/** Frozen sets retained by the chain: B - 2E, B - E, B. */
#define NODUS_SA_MAX_SETS           3u

/* ── refusals ────────────────────────────────────────────────────────── */

typedef enum {
    NODUS_SA_OK = 0,
    /* CALLER */
    NODUS_SA_ARGUMENT,            /* NULL, count or order of an argument    */
    NODUS_SA_HEADER_HEIGHT,       /* header_height != h + 1                 */
    NODUS_SA_NO_MEMORY,
    /* the proof */
    NODUS_SA_GENERATION,          /* ROLE: not rule-set generation 8        */
    NODUS_SA_COMPOSITION,         /* composition does not reach app_hash    */
    NODUS_SA_TRIE_PROOF,          /* the registry trie proof does not verify */
    /* the shape of a list (never excused by a height) */
    NODUS_SA_ROWS_SHAPE,          /* not a whole number of rows, too many   */
    NODUS_SA_ROWS_ORDER,          /* not strictly ascending, a gap, doubled */
    NODUS_SA_ROWS_RANGE,          /* a field outside its range              */
    /* a recomputed root differs from the proven one */
    NODUS_SA_ROOT_CHAINCFG,
    NODUS_SA_ROOT_MEMBERS,
    NODUS_SA_ROOT_SETS,
    NODUS_SA_ROOT_SEGMENTS,
    NODUS_SA_REGISTRY_ROW,        /* a registry row does not hash to its
                                   * proven digest                          */
    /* the chain cannot carry the role */
    NODUS_SA_EPOCH_ROW_MISSING,   /* no row 202 at effective block 0        */
    NODUS_SA_EPOCH_ROW_DOUBLED,   /* more than one row 202                  */
    NODUS_SA_EPOCH_LENGTH_DIFFERS,/* row 202 != the compiled epoch length   */
    NODUS_SA_RULESET_NOT_IN_FORCE,/* parameter 24 not in force at H - E     */
    NODUS_SA_COPIES_RANGE,        /* parameter 25 outside 4..16             */
    NODUS_SA_SET_COUNT,           /* more than 3 frozen sets                */
    NODUS_SA_SET_EPOCHS,          /* set epochs off the boundary grid       */
    NODUS_SA_SET_ORPHAN,          /* members of an epoch with no header     */
    NODUS_SA_SET_HASH,            /* S(H) does not re-derive from members   */
    NODUS_SA_UNKNOWN_SETTING      /* ROLE: a chain setting this program does
                                   * not know is in effect at the boundary
                                   * (a row of an id above DNAC_CFG_PARAM_MAX_ID
                                   * outside the economic band, effective
                                   * <= H): the network has a newer release.
                                   * The light program says "update required"
                                   * (storage-offline plan 5.4 point 5);
                                   * mirrors nodus_chain_config_param_unknown,
                                   * which stops a full node the same way.
                                   * A row that takes effect LATER refuses
                                   * nothing yet                            */
} nodus_sa_status_t;

typedef enum {
    NODUS_SA_CLASS_NONE = 0,
    NODUS_SA_CLASS_CALLER,
    NODUS_SA_CLASS_BAD_NODE,
    NODUS_SA_CLASS_ASK_AGAIN,
    NODUS_SA_CLASS_ROLE
} nodus_sa_class_t;

typedef struct {
    nodus_sa_status_t status;
    nodus_sa_class_t  cls;
} nodus_sa_refusal_t;

/** The refusal's name as a fixed string ("ROOT_MEMBERS", ...). */
const char *nodus_sa_status_name(nodus_sa_status_t s);
const char *nodus_sa_class_name(nodus_sa_class_t c);

/* ── input ───────────────────────────────────────────────────────────── */

/** One list as it came over the wire: the concatenated row bytes (tables
 *  1 to 5 of dnac_storage_rows, every page of the list, in order), and the
 *  committed height the answer named (`h` of the response; of the newest
 *  page when the list was assembled from pages). */
typedef struct {
    const uint8_t *p;
    size_t         len;
    uint64_t       h;
} nodus_sa_rows_t;

/** A member key already verified (see nodus_sa_keys_check) or kept from an
 *  earlier context; nodus_sa_build() hashes it again before it keeps it. */
typedef struct {
    uint8_t fp[64];
    uint8_t pk[DNAC_PUBKEY_SIZE];
} nodus_sa_key_t;

typedef struct {
    /* the proof of leg 5 (registry), decoded; none of it is trusted */
    uint64_t                   h;           /* committed height named      */
    int                        generation;  /* NODUS_SA_RULESET_GEN        */
    uint8_t                    lr[64];      /* the leg root                */
    const dna_v2_proof_step_t *steps;       /* the composition             */
    size_t                     n_steps;
    const uint8_t *const      *nodes;       /* the trie node bundle        */
    const size_t              *node_lens;
    size_t                     n_nodes;
    const uint8_t            (*asked)[64];  /* registry keys asked: strictly
                                             * ascending, 1..128, contains
                                             * `me`                        */
    size_t                     n_asked;

    /* the one trusted pair: the verified header h + 1 */
    uint64_t                   header_height;
    uint8_t                    app_hash[64];

    /* the lists (plan 6.1 tables 1 to 5); `registry` holds the rows found,
     * ascending by fingerprint, rows not present left out */
    nodus_sa_rows_t            members, sets, segments, chaincfg, registry;

    /* this node, and the keys known so far */
    uint8_t                    me[64];
    const nodus_sa_key_t      *known_keys;
    size_t                     n_known_keys;
} nodus_sa_in_t;

/* ── context (read-only after nodus_sa_build) ────────────────────────── */

typedef struct {
    uint64_t epoch_start;
    uint8_t  set_hash[64];
    size_t   n;
    uint8_t  (*fp)[64];             /* ascending                          */
    uint32_t *fail_streak;
    uint64_t *grace_until;
} nodus_sa_set_t;

typedef struct {
    uint64_t k;
    uint8_t  root[64];
    uint64_t published_height;
} nodus_sa_segment_t;

typedef struct {
    uint8_t  param_id;
    uint64_t new_value, effective_block, commit_block, proposal_nonce;
} nodus_sa_cc_t;

typedef enum {
    NODUS_SA_REG_NOT_REGISTERED = 1,  /* proven absent                     */
    NODUS_SA_REG_PROVEN,              /* present, the row matches its proof */
    NODUS_SA_REG_UNKNOWN              /* present, the row was left out     */
} nodus_sa_reg_state_t;

typedef struct {
    uint8_t                   fp[64];
    nodus_sa_reg_state_t      state;
    dna_v2_storage_node_row_t row;    /* valid only when state == PROVEN   */
} nodus_sa_reg_t;

typedef struct {
    uint8_t registry[64], sets[64], segments[64], chaincfg[64], stmem[64];
} nodus_sa_roots_t;

typedef struct nodus_sa_ctx {
    uint64_t         h;              /* the proof height                   */
    uint64_t         epoch_length;   /* E, from row 202                    */
    uint64_t         boundary;       /* H = floor(h / E) * E               */
    uint8_t          app_hash[64];   /* of the header h + 1                */
    nodus_sa_roots_t roots;          /* the proven roots that were used    */

    int              have_set_h;     /* set(H) is among the frozen sets    */
    int              have_set_prev;  /* set(H - E) is                      */
    nodus_sa_set_t   set_h, set_prev;
    uint32_t         copies_h, copies_prev;   /* R(H), R(H - E)            */
    nodus_storage_rule_t rule_h, rule_prev;   /* the storage rule at H and
                                               * at H - E: the latest param-
                                               * 28 row with effective <= X
                                               * (nodus_storage_rule_of;
                                               * no row or a value outside
                                               * 3..72 = the old rule). The
                                               * limit of rule_h / rule_prev
                                               * governs who holds files at
                                               * that boundary; rule_h also
                                               * decides whether grace
                                               * removes this node from its
                                               * probe list              */

    nodus_sa_segment_t *seg;         /* every published segment, k = 1..n  */
    size_t              n_seg;
    nodus_sa_cc_t      *cc;          /* the whole chain-config list        */
    size_t              n_cc;

    nodus_sa_key_t     *keys;        /* verified keys of members           */
    size_t              n_keys;
    uint8_t           (*missing)[64];/* members without a key: those of
                                      * set(H), then those only in
                                      * set(H - E), each ascending        */
    size_t              n_missing;

    nodus_sa_reg_t     *reg;         /* one per asked key, in asked order  */
    size_t              n_reg;

    uint8_t          me[64];
    int              assigned;       /* set(H) exists: the lists below are
                                      * an assignment; 0 = "no assignment,
                                      * delete nothing"                    */
    uint64_t        *hold;           /* ks `me` must hold, ascending       */
    size_t           n_hold;
    uint64_t        *probe;          /* ks `me` is probed on: hold, empty
                                      * while not in set(H) or in grace    */
    size_t           n_probe;

    /* private: holders of every segment at both boundaries */
    uint8_t         *hn[2];          /* [0] = H, [1] = H - E; per segment  */
    uint16_t        *hi[2];          /* NODUS_SA_HOLDER_STRIDE per segment */
} nodus_sa_ctx_t;

#define NODUS_SA_HOLDER_STRIDE  DNA_V2_STORAGE_HOLDERS_CAP

/* ── functions ───────────────────────────────────────────────────────── */

/** Verify and build. @return 0 with *out set (free with nodus_sa_ctx_free),
 *  or -1 with *out NULL and `why` (may be NULL) naming the one refusal. */
int nodus_sa_build(const nodus_sa_in_t *in, nodus_sa_ctx_t **out,
                   nodus_sa_refusal_t *why);

void nodus_sa_ctx_free(nodus_sa_ctx_t *ctx);

/** The roots of the verified composition of a leg-5 proof (the 5 this file
 *  uses out of its 20), after dna_v2_state_proof_cp_verify_v9 accepted it.
 *  Exposed for the callers that must know them before they fetch rows
 *  (which list changed since the last context). @return 0 / -1 (status in
 *  `why`: GENERATION, COMPOSITION, HEADER_HEIGHT, ARGUMENT). */
int nodus_sa_roots_from_composition(uint64_t h, int generation,
                                    const uint8_t lr[64],
                                    const dna_v2_proof_step_t *steps,
                                    size_t n_steps, uint64_t header_height,
                                    const uint8_t app_hash[64],
                                    nodus_sa_roots_t *out,
                                    nodus_sa_refusal_t *why);

/** One answer of table 7 (member keys): `rows` = n x NODUS_SA_KEY_ROW_LEN
 *  bytes, `asked` the fingerprints requested (strictly ascending, 1..128).
 *  Shape refusals (length, order, a fingerprint that was not asked) refuse
 *  the answer; a key whose SHA3-512 is not its fingerprint is dropped and
 *  counted in *n_rejected. *out is malloc'd (NULL when 0 kept), the caller
 *  frees it. @return 0 / -1 (status in `why`). */
int nodus_sa_keys_check(const uint8_t *rows, size_t len,
                        const uint8_t (*asked)[64], size_t n_asked,
                        nodus_sa_key_t **out, size_t *n_out,
                        size_t *n_rejected, nodus_sa_refusal_t *why);

/** The segments (k ascending) `fp` must hold at the context's boundary:
 *  published at or before H with fp in holders(set(H), R(H)), or published
 *  at or before H - E with fp in holders(set(H - E), R(H - E)), each
 *  holders() over the members below the limit of the storage rule at that
 *  boundary (ctx->rule_h / rule_prev). *ks is
 *  malloc'd (NULL when none). @return 0 ok, 1 no assignment (set(H) is
 *  missing: delete nothing), -1 error. */
int nodus_sa_member_ks(const nodus_sa_ctx_t *ctx, const uint8_t fp[64],
                       uint64_t **ks, size_t *n);

/** The same list restricted as the probe restricts it: empty while fp is
 *  not in set(H) and, under the OLD storage rule only, while it is in
 *  grace (nodus_storage_grace_gate at H, rule_h); under the new rule a
 *  member in grace is asked over its hold list like any other. Same
 *  return values. */
int nodus_sa_probe_ks(const nodus_sa_ctx_t *ctx, const uint8_t fp[64],
                      uint64_t **ks, size_t *n);

/** The holders of segment index `seg_index` (0-based into ctx->seg) at H
 *  (prev = 0) or at H - E (prev = 1): pointers into the set's fingerprints,
 *  rank 0 first; *n is 0 for a segment published after that boundary or a
 *  missing set. @return 0 / -1 (bad index). */
int nodus_sa_holders(const nodus_sa_ctx_t *ctx, size_t seg_index, int prev,
                     const uint8_t *out[DNA_V2_STORAGE_HOLDERS_CAP],
                     size_t *n);

/** The verified key (DNAC_PUBKEY_SIZE bytes) of a member, or NULL. */
const uint8_t *nodus_sa_key_of(const nodus_sa_ctx_t *ctx,
                               const uint8_t fp[64]);

/** The registry result of an asked fingerprint, or NULL when it was not
 *  asked. */
const nodus_sa_reg_t *nodus_sa_reg_of(const nodus_sa_ctx_t *ctx,
                                      const uint8_t fp[64]);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_STORAGE_ASSIGN_H */
