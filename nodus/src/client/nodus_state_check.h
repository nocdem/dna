/**
 * @file nodus/src/client/nodus_state_check.h
 * @brief Pure checks of ONE received `dnac_state_proof` answer (and the rows
 *        that belong to it) against ONE verified header: the wallet's way of
 *        knowing what a node told it (plan docs/plans/approved/2026-12-29-
 *        wallet-node-list.md 5.1, 5.2, 6.2, 9.1, 9.3). Package L1.
 *
 * ── WHAT THIS FILE IS ──────────────────────────────────────────────────
 * The module that CHECKS is not the module that ASKED (the light module has
 * no session of the wallet's, 6.1, 6.4 point 6): the caller hands in the
 * answer exactly as it was received (nodus_client_dnac_state_proof_raw), the
 * header the light client verified, and the claim to compare. Nothing here
 * reads a clock, a file or a socket, prints, spawns a thread or keeps state
 * between calls; it compiles in the browser module too. It writes no hash,
 * no leaf and no tree walk of its own: the composition is
 * dna_v2_state_proof_cp_verify_v9, the trie walk evm_trie_proof_verify_batch,
 * the leaves dnac_utxo_compute_leaf_hash (+ dnac_merkle_verify_proof with no
 * sibling, which is exactly SHA3-512(0x00 || D) = the value of leg 1),
 * dna_v2_name_leaf_hash, dna_v2_storage_node_leaf_hash,
 * dna_v2_stmem_root, dna_v2_storage_sets_root, dna_v2_storage_set_hash_lim,
 * dna_v2_chain_config_leaf_hash, evm_trie_full_root, and the sibling roots
 * of a leg-5 composition come from nodus_sa_roots_from_composition
 * (storage/nodus_storage_assign.h). What is new is only the order of the
 * checks, the parsing of the row lists, and the classes below.
 *
 * ── HOW IT IS USED (three steps) ───────────────────────────────────────
 *   1. nodus_sc_proof_read    — the node's generation (its word) and the raw
 *      answer: refuse a generation this build does not know BEFORE reading,
 *      decode, learn the proof's height h. The caller then fetches and
 *      verifies the light block h + 1 (nodus_light_provider / cmt_light_*).
 *   2. nodus_sc_proof_verify  — the leg, the keys asked and the verified
 *      header: composition, trie walk, the 30-block age rule (9.3).
 *   3. one content check for the leg: nodus_sc_proof_coins (leg 1),
 *      nodus_sc_proof_name (leg 4), nodus_sc_proof_registry /
 *      nodus_sc_proof_members / nodus_sc_proof_settings (leg 5 and the rows
 *      of dnac_storage_rows tables 1, 2, 4, 5).
 *
 * ── THE CLASSES (plan 5.2 and 9.3) ─────────────────────────────────────
 * Every function returns one class; nobody is marked for anything but
 * BAD_NODE, and a class other than RIGHT means NOTHING of the answer may be
 * used:
 *   RIGHT               everything this function says it compares was
 *                       compared and agrees. A per-key state (coins, names,
 *                       registry rows) is a RESULT of a right proof, not a
 *                       fault: "this coin has other fields" is a true
 *                       statement about the chain, not a bad node.
 *   BAD_NODE            the node's generation is the known one (or the
 *                       caller said so with `node_generation`) and the
 *                       answer cannot come from an honest node: it does not
 *                       decode, the composition or the trie walk fails, a
 *                       list is out of order, a recomputed root differs at
 *                       the SAME height. The caller marks the node (7 days,
 *                       5.2) and asks another.
 *   UNKNOWN_GENERATION  the node names a rule-set generation this build
 *                       does not know. Nothing is judged, nobody is marked
 *                       (an entry node that names it too is what causes the
 *                       "update your wallet" notice, 5.2 — the caller's).
 *   TOO_OLD             the proof is true but its height is more than
 *                       NODUS_SC_MAX_AGE_BLOCKS below the newest verified
 *                       height (9.3). Ask another node; nobody is marked.
 *   NOT_READABLE        the answer cannot be judged and the node's
 *                       generation is not known (`node_generation` 0): a
 *                       proof that does not decode or verify might be a
 *                       newer rule set's. Also: the chain's own lists
 *                       disagree with each other in a way a node cannot
 *                       cause (a set hash that does not re-derive, members
 *                       with no set header). Nobody is marked.
 *   ASK_AGAIN           a recomputed root differs but the ROWS named another
 *                       height than the proof: no fault, ask for rows again.
 *   CALLER              the call itself is wrong (NULL, a count, a header of
 *                       another height than h + 1, duplicate keys, a name of
 *                       a length the chain cannot hold). Never about a node.
 *
 * ── THE MEANING OF THE GENERATION ──────────────────────────────────────
 * The proof does not carry its generation; it is the node's word
 * (dnac_ruleset_info), which the caller asks BEFORE it judges a proof, also
 * one that could not be read (5.2). This build knows exactly one:
 * NODUS_SA_RULESET_GEN (8, storage/nodus_storage_assign.h). 0 means "the
 * node did not say"; then a failure is NOT_READABLE, never BAD_NODE.
 * What the caller must still compare itself, because a proof cannot say it:
 * who the node is (its key hash: nodus_client_server_fp), whether the header
 * h + 1 it passed really is the light client's verified one, and what the
 * answer "means" for the wallet (for a coin: the caller built the claim).
 *
 * ── HOSTILE INPUT ──────────────────────────────────────────────────────
 * Everything read out of an answer is a stranger's. Every count is checked
 * against the bytes that remain and against the bound the chain fixes
 * before it sizes an allocation or a loop; every list is checked for shape,
 * order and range before it is hashed. A refusal leaves nothing behind
 * (every output is zeroed first, an allocation is freed).
 *
 * LIFETIME: the proof object points INTO the raw answer (the trie nodes):
 * `raw` must stay valid until nodus_sc_proof_free. Row lists are read inside
 * the call that gets them; the outputs of members and settings are copies.
 *
 * Governing records: docs/plans/approved/2026-11-04-hf9.md (4.2 the legs,
 * 10.2 the proof service, 10.3 the composition); docs/plans/decisions/2026-
 * 10-16-kurultay-25-summary.md; docs/plans/approved/2026-12-23-light-storage-
 * node.md 5.2, 6.1.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_STATE_CHECK_H
#define NODUS_STATE_CHECK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodus/nodus.h"                   /* the wire limits, the decoder  */
#include "dnac/ledger_roots_v2.h"          /* dna_v2_storage_node_row_t     */

#ifdef __cplusplus
extern "C" {
#endif

/** A proof counts only if its height is at most this many blocks below the
 *  newest height the light client had verified before the question was asked
 *  (plan 9.3; the distance at which a node is left, 5.1). */
#define NODUS_SC_MAX_AGE_BLOCKS 30u

/** The most bytes of one list, all its pages joined, that are judged (the
 *  bound of the light storage program for the same lists,
 *  NLSC_LIST_MAX_BYTES): a longer one is ROWS_SHAPE. */
#define NODUS_SC_LIST_MAX_BYTES (16u * 1024u * 1024u)

typedef enum {
    NODUS_SC_RIGHT = 0,
    NODUS_SC_BAD_NODE,
    NODUS_SC_UNKNOWN_GENERATION,
    NODUS_SC_TOO_OLD,
    NODUS_SC_NOT_READABLE,
    NODUS_SC_ASK_AGAIN,
    NODUS_SC_CALLER
} nodus_sc_class_t;

/** The one reason behind a class (for logs and for tests that must check
 *  that a refusal came from the cause they meant). */
typedef enum {
    NODUS_SC_WHY_NONE = 0,
    NODUS_SC_WHY_ARGUMENT,          /* NULL, a count, a length, a bad leg    */
    NODUS_SC_WHY_GENERATION,        /* the node names another generation     */
    NODUS_SC_WHY_DECODE,            /* the answer does not decode            */
    NODUS_SC_WHY_HEIGHT,            /* h above 2^63 - 1                      */
    NODUS_SC_WHY_HEADER_HEIGHT,     /* header is not the one of h + 1        */
    NODUS_SC_WHY_COMPOSITION,       /* the composition does not reach the
                                       header's app hash                     */
    NODUS_SC_WHY_TRIE_PROOF,        /* the trie walk fails                   */
    NODUS_SC_WHY_RESULT_MISMATCH,   /* the answer's own "res" differs from
                                       what the walk proves                  */
    NODUS_SC_WHY_AGE,               /* older than the 30-block rule          */
    NODUS_SC_WHY_ROWS_SHAPE,        /* not a whole number of rows, too many  */
    NODUS_SC_WHY_ROWS_ORDER,        /* not strictly ascending, doubled       */
    NODUS_SC_WHY_ROWS_RANGE,        /* a field outside its range             */
    NODUS_SC_WHY_ROOT_MEMBERS,      /* member rows do not hash to the root   */
    NODUS_SC_WHY_ROOT_SETS,         /* set headers do not hash to the root   */
    NODUS_SC_WHY_ROOT_SETTINGS,     /* settings do not hash to the root      */
    NODUS_SC_WHY_REGISTRY_ROW,      /* a registry row is not its proven leaf */
    NODUS_SC_WHY_SET_COUNT,         /* more than 3 frozen sets               */
    NODUS_SC_WHY_SET_HASH,          /* S(H) does not re-derive from members  */
    NODUS_SC_WHY_SET_ORPHAN,        /* members of an epoch with no header    */
    NODUS_SC_WHY_LEG,               /* this proof is not of the leg the
                                       check is for                          */
    NODUS_SC_WHY_NO_MEMORY
} nodus_sc_why_t;

const char *nodus_sc_class_name(nodus_sc_class_t c);
const char *nodus_sc_why_name(nodus_sc_why_t w);

/* ── the header the proof is checked against ─────────────────────────── */

typedef struct {
    uint64_t header_height;      /* the light block the light client VERIFIED:
                                  * its height, = the proof's h + 1           */
    uint8_t  app_hash[64];       /* that header's AppHash                     */
    uint64_t newest_verified;    /* the newest height the light client had
                                  * verified BEFORE the question was asked; any
                                  * value (the node is often ahead of the
                                  * wallet, so it may lie below h). The proof
                                  * is too old only when this is more than
                                  * NODUS_SC_MAX_AGE_BLOCKS above its h       */
} nodus_sc_anchor_t;

/* ── one received proof ──────────────────────────────────────────────── */

typedef struct nodus_sc_proof nodus_sc_proof_t;

/** Step 1. Judge the node's generation, then read the answer.
 *  @param raw, raw_len     the reply frame as received (nodus_client_dnac_
 *                          state_proof_raw); must outlive the proof
 *  @param n_keys           the number of keys asked (1..128)
 *  @param node_generation  the node's own word, 0 = it did not say
 *  @param out              on RIGHT: a proof object (free it); else NULL
 *  @return RIGHT: readable, nothing verified yet (the proof's height is
 *          nodus_sc_proof_height). UNKNOWN_GENERATION: `node_generation` is
 *          not the known one — the answer is not even read. BAD_NODE: does
 *          not decode, generation known. NOT_READABLE: does not decode,
 *          generation not known. CALLER: arguments. */
nodus_sc_class_t nodus_sc_proof_read(const uint8_t *raw, size_t raw_len,
                                     size_t n_keys, int node_generation,
                                     nodus_sc_proof_t **out,
                                     nodus_sc_why_t *why);

/** The height the node named: its answer ends at the header h + 1. */
uint64_t nodus_sc_proof_height(const nodus_sc_proof_t *p);

void nodus_sc_proof_free(nodus_sc_proof_t *p);

/** Step 2. Verify against the light client's header.
 *  `leg` is 1 (coins), 4 (names) or 5 (registry, members, settings);
 *  `keys` / `key_lens` / the number of keys are the request's, in order
 *  (leg 1 and 5: 64 bytes each; leg 4: 3..36, the name's bytes; no
 *  repeat). Checks, in this order: the header is h + 1; the composition
 *  reaches the header's app hash (dna_v2_state_proof_cp_verify_v9); the
 *  trie nodes prove every key under the leg root; the answer's own "res"
 *  agrees with what the walk proves (a node that claims otherwise is lying
 *  in the body of a true proof); and only then the age rule.
 *  @return RIGHT; BAD_NODE / NOT_READABLE (composition, trie, "res");
 *  TOO_OLD (the proof is true but older than 30 blocks); CALLER. */
nodus_sc_class_t nodus_sc_proof_verify(nodus_sc_proof_t *p, int leg,
                                       const uint8_t *const *keys,
                                       const size_t *key_lens,
                                       const nodus_sc_anchor_t *anchor,
                                       nodus_sc_why_t *why);

/* ── leg 1: coins, with ALL fields of the leaf (9, 9.1) ───────────────── */

/** What the caller knows of one coin. EVERY field is hashed into the leaf:
 *  the wallet must hold all six (the coin list hands them out, 6.4 point 8);
 *  a value the wallet does not know cannot be checked, and a check that
 *  left it out would "prove" something else. */
typedef struct {
    uint8_t  id[64];             /* the coin's key in the trie (nullifier)   */
    char     owner[129];         /* 128 hex characters, NUL-terminated       */
    uint64_t amount;
    uint8_t  token_id[64];
    uint8_t  tx_hash[64];
    uint32_t output_index;
    uint64_t unlock_block;
    /* The height at which this coin was last PROVEN PRESENT, 0 = never.
     * "Gone" counts only at a height ABOVE it (9.3): a proof at or below
     * that height cannot say the coin was spent since. */
    uint64_t proven_present_height;
} nodus_sc_coin_t;

typedef enum {
    NODUS_SC_COIN_NOT_JUDGED = 0,
    NODUS_SC_COIN_PRESENT,       /* in the chain with exactly these fields   */
    NODUS_SC_COIN_DIFFERENT,     /* in the chain, but its leaf is not the
                                  * one these fields give: the claim is
                                  * about something else ("says nothing
                                  * about this payment", 9.1)                */
    NODUS_SC_COIN_GONE,          /* not in the chain, and it was proven
                                  * present at a LOWER height: spent since   */
    NODUS_SC_COIN_ABSENT_NOT_AFTER, /* not in the chain, but the proof is not
                                  * above the height it was proven present
                                  * at: no conclusion                        */
    NODUS_SC_COIN_ABSENT_NEVER_SEEN /* not in the chain and never proven
                                  * present: it may never have existed
                                  * (9.1 step 8): no conclusion              */
} nodus_sc_coin_state_t;

/** Step 3, leg 1. The proof must be verified for leg 1 with the keys
 *  `coins[i].id`, in that order. `states` receives one entry per coin.
 *  @return RIGHT (the states are valid); TOO_OLD, CALLER (the proof is not
 *  verified, not of leg 1, other keys, an owner that is not a NUL-terminated
 *  text of at most 128 characters). */
nodus_sc_class_t nodus_sc_proof_coins(const nodus_sc_proof_t *p,
                                      const nodus_sc_coin_t *coins, size_t n,
                                      nodus_sc_coin_state_t *states,
                                      nodus_sc_why_t *why);

/* ── leg 4: a name and its owner ──────────────────────────────────────── */

typedef enum {
    NODUS_SC_NAME_NOT_JUDGED = 0,
    NODUS_SC_NAME_OWNED,         /* registered, to this owner, at this
                                  * height: what the node said is true       */
    NODUS_SC_NAME_OTHER,         /* registered, but not like that: another
                                  * owner or another registration            */
    NODUS_SC_NAME_FREE           /* not registered at this height            */
} nodus_sc_name_state_t;

/** Step 3, leg 4: the claim of one key of the proof (`index`): the name
 *  (the same bytes as the key), the owner (128 lowercase hex characters, as
 *  dnac_name_lookup gives it) and the height at which the name was
 *  registered. All three are in the leaf; one the caller did not get cannot
 *  be checked. @return RIGHT (`*state` valid), TOO_OLD, CALLER. */
nodus_sc_class_t nodus_sc_proof_name(const nodus_sc_proof_t *p, size_t index,
                                     const char *name,
                                     const char *owner_hex,
                                     uint64_t registered_height,
                                     nodus_sc_name_state_t *state,
                                     nodus_sc_why_t *why);

/* ── rows as received (dnac_storage_rows tables 1, 2, 4, 5) ───────────── */

typedef struct {
    const uint8_t *p;            /* the concatenated row bytes of the list,
                                  * every page of it, in order               */
    size_t         len;
    uint64_t       h;            /* the committed height the answer named
                                  * (the newest page's)                      */
} nodus_sc_rows_t;

/* ── leg 5: the registry rows, with the owner ─────────────────────────── */

typedef enum {
    NODUS_SC_REG_NOT_REGISTERED = 1, /* proven absent                        */
    NODUS_SC_REG_PROVEN,             /* present and the row matches          */
    NODUS_SC_REG_UNKNOWN             /* present, the row was left out        */
} nodus_sc_reg_state_t;

typedef struct {
    uint8_t                   fp[64];     /* the key hash asked            */
    nodus_sc_reg_state_t      state;
    dna_v2_storage_node_row_t row;        /* valid only when PROVEN; the
                                           * owner is row.payee_fp         */
} nodus_sc_reg_t;

/** Step 3, leg 5: table 5 (165-byte rows) for the keys of the proof, which
 *  are the key hashes asked, ascending. `out` receives one entry per key.
 *  A row left out means "unknown", never "absent" (the proof says which).
 *  @return RIGHT; BAD_NODE (rows out of order / a key not asked / a row
 *  that is not its proven leaf at the proof's height); ASK_AGAIN (the same,
 *  rows of ANOTHER height); TOO_OLD; CALLER. */
nodus_sc_class_t nodus_sc_proof_registry(const nodus_sc_proof_t *p,
                                         const nodus_sc_rows_t *rows,
                                         nodus_sc_reg_t *out, size_t n_out,
                                         nodus_sc_why_t *why);

/* ── leg 5: the storage members and their set headers ─────────────────── */

typedef struct {
    bool       have_set;         /* a set header exists                      */
    uint64_t   epoch_start;      /* the NEWEST set: the header with the
                                  * highest epoch, also when it has no
                                  * members (then n == 0 and nothing enters) */
    uint8_t    set_hash[64];
    size_t     n;
    uint8_t  (*fp)[64];          /* the members, ascending; malloc'd         */
    uint32_t  *fail_streak;      /* their failed epochs, in the same order:
                                  * those with failures are tried last       */
} nodus_sc_members_t;

void nodus_sc_members_free(nodus_sc_members_t *m);

/** Step 3, leg 5: tables 1 (member rows, 84 bytes) and 2 (set headers, 72
 *  bytes). Both lists are hashed to the roots the composition proved
 *  (stmem and storage sets), each set's own hash is re-derived from its
 *  members, and the members of the NEWEST set are returned. Rows of another
 *  height are not used: they are accepted only if they hash to the proven
 *  roots, which is the same as being the rows of the proof's height.
 *  @return RIGHT (`out` filled; free it); BAD_NODE; ASK_AGAIN; NOT_READABLE
 *  (the chain's own lists disagree); TOO_OLD; CALLER. */
nodus_sc_class_t nodus_sc_proof_members(const nodus_sc_proof_t *p,
                                        const nodus_sc_rows_t *members,
                                        const nodus_sc_rows_t *sets,
                                        nodus_sc_members_t *out,
                                        nodus_sc_why_t *why);

/* ── leg 5: the chain's settings, as a whole ──────────────────────────── */

typedef struct {
    uint8_t  param_id;
    uint64_t new_value, effective_block, commit_block, proposal_nonce;
} nodus_sc_setting_t;

typedef struct {
    uint64_t            h;       /* the proof's height                        */
    size_t              n;
    nodus_sc_setting_t *rows;    /* ascending by (param_id, effective);
                                  * malloc'd                                  */
} nodus_sc_settings_t;

void nodus_sc_settings_free(nodus_sc_settings_t *s);

/** Step 3, leg 5: table 4 (33-byte rows, the whole list) hashed to the
 *  chain-settings root the composition proved. A price read from a list
 *  that was not proven whole is never used (9), so there is no partial
 *  form. @return RIGHT (`out` filled; free it); BAD_NODE; ASK_AGAIN;
 *  TOO_OLD; CALLER. */
nodus_sc_class_t nodus_sc_proof_settings(const nodus_sc_proof_t *p,
                                         const nodus_sc_rows_t *rows,
                                         nodus_sc_settings_t *out,
                                         nodus_sc_why_t *why);

/** The value of `param_id` in force at `height`: the latest row with
 *  effective_block <= height (the rule the witness reads a setting by).
 *  @return 1 and `*value`; 0 when there is no such row. */
int nodus_sc_settings_at(const nodus_sc_settings_t *s, uint8_t param_id,
                         uint64_t height, uint64_t *value);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_STATE_CHECK_H */
