/**
 * @file nodus_chain_config.h
 * @brief Hard-Fork v1 — witness-side chain_config support
 *
 * See `dnac/docs/plans/2026-04-19-hard-fork-mechanism-design.md`.
 *
 * Public API for:
 *   - Active-override lookup (consumed by finalize_block in Stage D)
 *   - chain_config_root merkle tree construction
 *   - the CHAIN_CONFIG rule authorities (scalar + stateful) the SYSTEM
 *     runtime judges with (the legacy tx apply, nodus_chain_config_apply,
 *     is deleted — HF-4 review L1 F1)
 *   - DB schema migration (CREATE TABLE chain_config_history)
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_CHAIN_CONFIG_H
#define NODUS_CHAIN_CONFIG_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Forward decl — avoids a witness header dependency in this API. */
typedef struct nodus_witness nodus_witness_t;

/* ============================================================================
 * DB Schema
 *
 * CREATE TABLE chain_config_history (
 *     param_id          INTEGER NOT NULL,
 *     new_value         INTEGER NOT NULL,
 *     effective_block   INTEGER NOT NULL,
 *     commit_block      INTEGER NOT NULL,
 *     tx_hash           BLOB    NOT NULL,    -- 64 bytes
 *     proposal_nonce    INTEGER NOT NULL,
 *     created_at_unix   INTEGER NOT NULL,
 *     PRIMARY KEY (param_id, effective_block)
 * );
 *
 * CREATE INDEX idx_chain_config_active
 *     ON chain_config_history (param_id, effective_block);
 * ========================================================================== */

/* ============================================================================
 * RESERVED param_id BAND — GENESIS ECONOMICS (O15J Faz 2 Block 2C)
 *
 * ids 1..DNAC_CFG_PARAM_MAX_ID are the GOVERNANCE space: a committee can
 * vote them. The band below is the opposite — values written ONCE, by the
 * pure-V2 genesis builder, that no vote may ever change.
 *
 * WHY THIS TABLE. These parameters must be (a) readable by the runtime,
 * (b) committed into a state root, and (c) carried to a joiner.
 * chain_config_history is the only store in the tree that is all three:
 * nodus_chain_config_compute_root scans it WITHOUT a param_id filter and
 * its root is a SYSTEM leg (nodus_witness_roots_v2.c:266, :285), and
 * nodus_witness_v2_bundle.c:47 replicates it to joiners.
 *
 * WHY GOVERNANCE CANNOT REACH IT. nodus_chain_config_scalar_rules rejects
 * every id outside 1..CC_PARAM_MAX_ID and its switch has no case for these
 * (nodus_witness_chain_config.c:497, :515-516), so no CHAIN_CONFIG tx can
 * insert or replace a band row on either lane. (tokenomics-v3 P2: the
 * emission schedule this used to protect is gone — nothing mints; the
 * band stays because blocks_per_year / decimal_unit / epoch_length are
 * still committed build identity, and epoch_length's refusal is still
 * checked on every block, nodus_witness_v2_econ_params_load.)
 *
 * WHY 200+. The band must never collide with a future
 * DNAC_CFG_* allocation, which grows upward from 1 (currently 25 —
 * HF-9's RULESET_GEN_TRIE = 24 and STORAGE_COPIES = 25,
 * the ML-DSA-87 precompile's MLDSA_ACTIVE = 23,
 * HF-7's RULESET_GEN_ROOTS = 22, HF-6's RULESET_GEN_ROLES = 18, STAKE_MIN = 19, POWER_CAP_BPS = 20,
 * STORAGE_BOND = 21, after HF-8's DELEGATE_NAME_REQUIRED = 17,
 * storage reward v1's (RETIRED by HF-6)
 * RULESET_GEN_STORAGE = 16 and Nodus EVM's
 * EVM_ACTIVE = 14 / EVM_BLOCK_GAS_LIMIT = 15, HF-4's
 * RULESET_GEN2 = 9 and NAME_PRICE_3P..6P = 10-13, HF-3's
 * HF3_ACTIVE = 8, HF-2's HF2_ACTIVE = 7, W-C's TOKEN_CREATE_FEE_RAW = 6
 * and HF-1's GAS_PRICE_RAW_PER_UNIT = 5). Starting at 200 leaves 176 free
 * governance ids; a future allocation that reaches
 * this band collides with THIS COMMENT rather than silently overwriting a
 * committed economic parameter. The ids fit uint8_t, which is what the
 * merkle leaf preimage stores (nodus_witness_chain_config.c:387).
 *
 * NOT cached: cc_cache_warm_from_db skips every id >= CC_PARAM_SLOTS
 * (nodus_witness_chain_config.c:195) and nodus_chain_config_get_u64
 * returns default_value for them (:245). Band rows are therefore read by
 * their own loader, nodus_witness_v2_econ_params_load.
 * ========================================================================== */

/** Blocks per tokenomic year — the committed DNAC_BLOCKS_PER_YEAR (the
 *  halving period of the retired mint; still committed build identity). */
#define NODUS_CC_ECON_BLOCKS_PER_YEAR   200u
/** Raw base units per 1 DNAC — the committed DNAC_DECIMAL_UNIT. */
#define NODUS_CC_ECON_DECIMAL_UNIT      201u
/** Blocks per epoch — the committed DNAC_EPOCH_LENGTH. */
#define NODUS_CC_ECON_EPOCH_LENGTH      202u

/** Inclusive band bounds, for range assertions. */
#define NODUS_CC_ECON_PARAM_MIN         NODUS_CC_ECON_BLOCKS_PER_YEAR
#define NODUS_CC_ECON_PARAM_MAX         NODUS_CC_ECON_EPOCH_LENGTH

/** Every band row is committed at genesis, so its effective_block is 0. */
#define NODUS_CC_ECON_EFFECTIVE_BLOCK   0ULL

/**
 * Idempotent CREATE TABLE migration. Uses IF NOT EXISTS so a second run on
 * an already-migrated DB is a no-op (CC-OPS-001 mitigation). Aborts on
 * genuine SQLite failures with the pinned `MIGRATION FAILURE` log literal
 * so the cluster's log-tripwire fires.
 *
 * @param w  Witness context (w->db must be open).
 * @return 0 on success, -1 on null arg. abort() on SQL failure.
 */
int nodus_chain_config_db_migrate(nodus_witness_t *w);

/* ============================================================================
 * Active-Override Lookup
 * ========================================================================== */

/**
 * Read the currently-active value for `param_id` at `current_block`.
 * Monotonic "latest effective_block wins" lookup — matches the canonical
 * SQL query in design §5.9.
 *
 * ── THREE-VALUED SINCE O15J BLOCK 2 (A2). ────────────────────────────
 * This function used to return `uint64_t` and had NO error channel: a
 * prepare failure or a failed step handed the caller `default_value`,
 * indistinguishable from "no override is active". Under an
 * IOERR/CORRUPT class fault one node therefore used the DEFAULT
 * fee / block-interval / inflation-start while its healthy peers used
 * the governance-voted override — a consensus split with no Byzantine
 * actor. The source named this itself as a "KNOWN REMAINING HOLE"
 * (nodus_witness_chain_config.c, cc_cache_warm_from_db docblock).
 *
 * The contract is now the one `nodus_witness_supply_get` has carried
 * since v0.18.19: ABSENT and FAULT are different answers.
 *
 *   0  an override row is active at `current_block`;
 *      *value_out = that row's new_value.
 *   1  no override row is active — genuinely absent (empty table, no
 *      row at or below `current_block`, or the table does not exist on
 *      a pre-migration fixture); *value_out = `default_value`, so a
 *      caller that only cares about the value can use it directly.
 *  -1  the answer could not be determined (null args, out-of-range
 *      param id, no open DB, or any SQLite prepare/step failure).
 *      *value_out is left UNTOUCHED. The caller MUST fail closed —
 *      it must not vote, propose, seal or commit on a guess.
 *
 * Production consumer sites, all fail-closed on -1:
 *   - epoch seat count:         nodus_witness_committee.c (committee),
 *                               nodus_witness_vset.c (snapshot builder)
 *   - proposer batch cap:       nodus_witness_bft.c (abstain from the
 *                               round; no block on a guessed cap)
 * R3 W4-C delta 2 (operator "kaldır" 2026-09-18): the former
 * "block tx-count validation: nodus_witness_v2_apply.c" consumer is
 * GONE — DNAC_CFG_MAX_TXS_PER_BLOCK (param id 1) is retired from
 * governance entirely (nodus_witness_chain_config.c's scalar_rules and
 * grace_for_param both refuse id 1 unconditionally now); the engine's
 * envelope-count ceiling is a derived MEMORY bound
 * (NODUS_V2_ENV_BATCH_MAX, nodus_witness_v2_apply.h), never read
 * through this function. There is NO production reader of
 * DNAC_CFG_BLOCK_INTERVAL_SEC through
 * this function — the "proposer timer" consumer this docblock used to
 * list does not exist in the tree (grep, O15J Block 2 A2). Since 0.20.3
 * a NEW id-2 proposal is refused (scalar_rules consults dnac.h's
 * dnac_cfg_param_read_by_consensus, which lists 4, 5 and 6) and nodus-cli no
 * longer names it; an id-2 row committed before that stays readable
 * through this function — it never consults the read list.
 * tokenomics-v3 P2 (P2-4): the two "inflation gate" consumers this list
 * used to name are GONE — the V1 lane's with nodus_witness_bft.c (R3
 * W4), the V2 lane's with the per-block mint
 * (nodus_witness_v2_emission_apply, deleted) — and
 * DNAC_CFG_INFLATION_START_BLOCK (param id 3) is retired from governance
 * exactly as id 1 was (scalar_rules and grace_for_param refuse it).
 *
 * @param w              Witness context (w->db must be open).
 * @param param_id       dnac_chain_config_param_id_t value
 *                       (1..DNAC_CFG_PARAM_MAX_ID; 4 = TARGET_ACTIVE_COUNT
 *                       since Ledger V2 S3). Out-of-range ids are a
 *                       caller bug and return -1.
 * @param current_block  Chain height at which to evaluate the override.
 * @param default_value  Written to *value_out when the answer is 1.
 * @param value_out      [out] must be non-NULL.
 * @return 0 override present, 1 genuinely absent, -1 cannot determine.
 */
int nodus_chain_config_get_u64(nodus_witness_t *w,
                                uint8_t param_id,
                                uint64_t current_block,
                                uint64_t default_value,
                                uint64_t *value_out);

/* ============================================================================
 * Merkle Root (state_root contributor)
 * ========================================================================== */

/**
 * Build the `chain_config_root` from `chain_config_history` rows.
 *
 * Leaves are built from:
 *     SHA3-512( param_id(1) || new_value_BE(8) || effective_block_BE(8)
 *               || commit_block_BE(8) || proposal_nonce_BE(8) )
 *
 * Rows sorted by (effective_block ASC, param_id ASC, commit_block ASC,
 * proposal_nonce ASC) — deterministic across all 7 witnesses. An empty
 * table returns `nodus_merkle_empty_root(NODUS_TREE_TAG_CHAIN_CONFIG)`
 * (CC-AUDIT-003 mitigation: tagged empty sentinel, NOT 64 zeros).
 *
 * @param w        Witness context (w->db must be open).
 * @param out_root [out] 64-byte merkle root.
 * @return 0 on success, -1 on null args / SQL error.
 */
int nodus_chain_config_compute_root(nodus_witness_t *w, uint8_t out_root[64]);

/* chain_config_tx Apply — nodus_chain_config_apply, the legacy tx-lane
 * apply, is DELETED (HF-4 review L1 F1): no caller since R3 W4 deleted
 * nodus_witness_bft.c. The one apply path is the SYSTEM CHAIN_CONFIG
 * runtime, judging through nodus_chain_config_scalar_rules +
 * nodus_chain_config_stateful_rules. */

/* ============================================================================
 * Vote primitives (Stage C — pure functions used by CLI + RPC handlers)
 * ========================================================================== */

/** Size constants mirror dnac.h — kept local so the nodus standalone build
 *  does not need libdna. Verified against dnac constants in test. */
#define NODUS_CC_PUBKEY_SIZE     2592  /* Dilithium5 pubkey */
#define NODUS_CC_SECKEY_SIZE     4896  /* Dilithium5 secret key */
#define NODUS_CC_SIG_SIZE        4627  /* Dilithium5 signature */
#define NODUS_CC_DIGEST_SIZE     64    /* SHA3-512 proposal digest */
#define NODUS_CC_WITNESS_ID_SIZE 32    /* first 32B of SHA3-512(pubkey) */

/**
 * The SCALAR half of the CHAIN_CONFIG local rules: param allowlist,
 * per-param value bounds, and the signing/validity window shape
 * (signed_at != 0; valid_before > effective; valid_before > signed_at),
 * and the int64 bound: proposal_nonce, signed_at, valid_before and
 * effective are each <= INT64_MAX (decision 2026-09-30-chain-config-
 * int64-bounds.md — chain_config_history stores them as SQLite int64).
 * Since 0.20.3 the allowlist is the RUNNING consensus's read list —
 * dnac.h dnac_cfg_param_read_by_consensus (4, 5 and 6), shared with the
 * client mirror dnac_tx_verify_chain_config_rules — so a proposal for an
 * id this consensus does not read (2) is refused like the retired 1 and 3.
 * Pure function — the ONE authority the Ledger V2 native SYSTEM runtime
 * and the client mirror judge with (the legacy apply path that also
 * consumed it is deleted — HF-4 review L1 F1). Vote-shape rules
 * (sig-count window, distinct witness_ids) and the quorum decision are
 * deliberately NOT here — they need the committee context.
 * @return 0 legal / -1.
 */
int nodus_chain_config_scalar_rules(uint8_t param_id, uint64_t new_value,
                                    uint64_t signed_at_block,
                                    uint64_t valid_before_block,
                                    uint64_t effective_block_height,
                                    uint64_t proposal_nonce);

/**
 * "Update required" (design docs/plans/2026-10-20-update-required-warning-
 * design.md §1 C) — is `param_id` an id THIS BUILD does not know?
 *
 * Known = 1..CC_PARAM_MAX_ID (== DNAC_CFG_PARAM_MAX_ID: every id there is
 * either read by the running consensus, dnac_cfg_param_read_by_consensus,
 * or one this build names and refuses — 1, 2, 3, 16) plus the genesis
 * economic band NODUS_CC_ECON_PARAM_MIN..MAX. 0 is not unknown (no build
 * allocates it). Everything else — an id a newer release added — is
 * unknown. Pure; node-local; no verdict reads it.
 */
bool nodus_chain_config_param_unknown(int64_t param_id);

/**
 * Startup scan of `chain_config_history` for committed rows whose param id
 * this build does not know (nodus_chain_config_param_unknown). Each
 * distinct unknown id gets the "UPDATE REQUIRED" QGP_LOG_ERROR line once
 * per process (the same once-per-id limit as the refusal point in
 * nodus_chain_config_scalar_rules). Read-only SQL; never refuses a start.
 * Catches a database that holds a newer release's row — a downgraded
 * binary, a copied data directory, a database delivered by a peer. A node
 * that REFUSED the row in its own block apply holds no such row (the item
 * failed) and is warned at the refusal point instead.
 *
 * @param w  Witness context (w->db must be open).
 * @return number of distinct unknown param ids (0 = none, or no
 *         chain_config_history table); -1 if the table could not be read
 *         (NULL args, no open DB, SQLite failure).
 */
int nodus_chain_config_scan_unknown_params(nodus_witness_t *w);

/**
 * HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4 §1.2)
 * — the STATEFUL half of the CHAIN_CONFIG rules, over facts the caller
 * derives from committed state (the pure half is
 * nodus_chain_config_scalar_rules, which the caller runs first).
 *
 * The 4th argument is the SINGLE-USE fact OF THE PARAM BEING VOTED: "any
 * committed param-9 row" for a param-9 vote, "any committed param-18 row"
 * for a param-18 vote (HF-6, design docs/plans/2026-10-03-hf5-validator-
 * owner-stake-design.md rev 6 §8), "any committed param-22 row" for a
 * param-22 vote (HF-7 P1d), "any committed param-23 row" for a param-23
 * vote (the ML-DSA-87 precompile) — this form fills ALL FOUR of those
 * nodus_cc_state_facts_t members from it; its "any param-16 row" fact is
 * 0 (only the _ex form sets it). TEST-ONLY. The caller passes the fact
 * matching `param_id`:
 *   - param 9 RULESET_GEN2: refused if (a) the 4th argument is set (any
 *     param-9 row is committed — single use), (b) !`hf2_active` (HF-2
 *     not active at the vote height), or (c) effective - 1 is an epoch
 *     boundary (nonzero multiple of DNAC_EPOCH_LENGTH);
 *   - params 10-13 NAME_PRICE_*: refused unless `judging_generation` >= 2
 *     (the runtime that judges the vote; 0 for a synthetic or unresolved
 *     runtime);
 *   - param 18 RULESET_GEN_ROLES, param 22 RULESET_GEN_ROOTS, param 23
 *     MLDSA_ACTIVE, param 24 RULESET_GEN_TRIE, param 25 STORAGE_COPIES:
 *     see the _ex form below;
 *   - ids 1-8: no stateful rule (0);
 *   - any other id (RETIRED 16 included): -1.
 * THREE sites apply it with the same facts: the SYSTEM CHAIN_CONFIG exec
 * (engine-filled ctx.hf2_active, ctx.ruleset_gen2_voted (param 9) /
 * ctx.ruleset_gen_roles_voted (param 18) / ctx.ruleset_gen_storage_voted
 * (any param-16 row) / ctx.ruleset_gen_roots_voted (param 22) /
 * ctx.mldsa_active_voted (param 23) and the resolved runtime's
 * generation — CheckTx reaches it through the dry run's exec), and the
 * 0x71 approval responder at its candidate height (its own reads of the
 * same facts).
 * The client mirror (dnac verify.c) has no chain state and cannot apply
 * it — the documented divergence from decision 2026-09-23 item 1's "same
 * list". Pure function. @return 0 legal / -1.
 */
int nodus_chain_config_stateful_rules(uint8_t param_id,
                                      uint64_t effective_block_height,
                                      uint8_t hf2_active,
                                      uint8_t ruleset_gen2_voted,
                                      uint32_t judging_generation);

/**
 * Nodus EVM (design docs/plans/2026-10-04-nodus-evm-chain-integration-design.md rev
 * 3 §9) — the chain-state FACTS the stateful rules read. Every member is
 * derived by the caller from committed state at the vote's height, with
 * the engine's read discipline (an unanswerable read refuses, never
 * defaults).
 */
typedef struct {
    uint8_t  hf2_active;          /* param 7 active at the vote height    */
    uint8_t  hf3_active;          /* param 8 active at the vote height    */
    uint8_t  gas_price_on;        /* a NON-ZERO param-5 row active there  */
    uint8_t  ruleset_gen2_voted;  /* any param-9 row, any height          */
    uint8_t  evm_active_voted;    /* any param-14 row, any height         */
    uint8_t  ruleset_gen_storage_voted; /* any param-16 (RETIRED
                                   * RULESET_GEN_STORAGE) row, any
                                   * height — a refusal condition of the
                                   * param-18 vote (HF-6 rule (a'))       */
    uint8_t  ruleset_gen_roles_voted; /* HF-6: any param-18 row, any
                                   * height — the param-18 single use     */
    uint8_t  ruleset_gen_roots_voted; /* HF-7: any param-22 row, any
                                   * height — the param-22 single use.
                                   * Filled by the 0x71 approval
                                   * responder (nodus_witness_chain_
                                   * config.c) and, since HF-7 P1d-FIX,
                                   * by the SYSTEM CHAIN_CONFIG exec from
                                   * ctx.ruleset_gen_roots_voted (engine
                                   * env_ruleset_gen_roots_voted)         */
    uint8_t  mldsa_active_voted;  /* ML-DSA-87 precompile: any param-23
                                   * row, at any effective height — the
                                   * param-23 single use. Filled by the
                                   * 0x71 approval responder (nodus_
                                   * witness_chain_config.c) and by the
                                   * SYSTEM CHAIN_CONFIG exec from
                                   * ctx.mldsa_active_voted (engine
                                   * env_evm_facts)                       */
    uint8_t  ruleset_gen_trie_voted; /* HF-9: any param-24 row, any
                                   * height — the param-24 single use.
                                   * Filled by the 0x71 approval
                                   * responder (nodus_witness_chain_
                                   * config.c) and by the SYSTEM
                                   * CHAIN_CONFIG exec from
                                   * ctx.ruleset_gen_trie_voted (engine
                                   * env_ruleset_gen_trie_voted)          */
    uint8_t  ruleset_gen_slash_voted; /* HF-10: any param-26 row, any
                                   * height — the param-26 single use.
                                   * Filled by the 0x71 approval
                                   * responder (nodus_witness_chain_
                                   * config.c) and by the SYSTEM
                                   * CHAIN_CONFIG exec from
                                   * ctx.ruleset_gen_slash_voted (engine
                                   * env_ruleset_gen_slash_voted)         */
    uint8_t  ruleset_gen_gov_voted; /* HF-11: any param-27 row, any
                                   * height — the param-27 single use.
                                   * Filled by the 0x71 approval
                                   * responder (nodus_witness_chain_
                                   * config.c) and by the SYSTEM
                                   * CHAIN_CONFIG exec from
                                   * ctx.ruleset_gen_gov_voted (engine
                                   * env_ruleset_gen_gov_voted)           */
    uint8_t  storage_limit_defined; /* storage-offline rule (plan docs/
                                   * plans/approved/2026-12-25-storage-
                                   * offline.md §5.6): setting 28 is
                                   * DEFINED at the height of the block
                                   * that is judged — a committed row of
                                   * 28 with a value in [3, 72] has
                                   * effective_block <= that height
                                   * (nodus_chain_config_storage_limit_
                                   * defined). Filled ONLY on the
                                   * GOV_PROPOSE path (exec_one_env →
                                   * ctx.storage_limit_defined) and read
                                   * only by param 28's case below; the
                                   * committee-approved CHAIN_CONFIG path
                                   * (0x71 responder, CHAIN_CONFIG exec)
                                   * leaves it 0, so it refuses 28 at
                                   * every height                         */
    uint32_t judging_generation;  /* the SYSTEM runtime judging the vote
                                   * (0 = synthetic / unresolved)         */
    /* red-team 1 F5: the chain's FIRST block height, derived from the
     * stored genesis DOCUMENT (its initial_height, completed 0 → 1 the
     * way the reference completes it) — never the node's oldest block
     * row, which retention may move. 0 = not derived: the EVM_ACTIVE
     * rule refuses (fail closed). Read only for param 14. */
    uint64_t chain_initial_height;
} nodus_cc_state_facts_t;

/** The BLOCKHASH window of an EVM block (design §3, §10): the 256 heights
 *  below it — nodus_witness_v2_apply.c v2rd_blockhash, [H-256, H-1]. */
#define NODUS_CC_EVM_BLOCKHASH_WINDOW 256u

/**
 * The stateful rules over the full fact set. For ids 1..13 the answer is
 * EXACTLY nodus_chain_config_stateful_rules's (the new facts are not
 * read); in addition:
 *   - param 14 EVM_ACTIVE: refused if `evm_active_voted` (single use — a
 *     far-future effective retires it for good), !`hf2_active`,
 *     !`hf3_active`, !`gas_price_on`, `judging_generation` is not
 *     NODUS_RT_GEN_EVM_BASE (the switch at H-1 moves the registry FROM
 *     that generation — any other one would FAULT every node there),
 *     effective - 1 is an epoch boundary / effective == 0, or (red-team 1
 *     F5) the FIRST execution window is not wholly on the chain:
 *     `chain_initial_height` is 0 (not derived) or effective <
 *     chain_initial_height + NODUS_CC_EVM_BLOCKHASH_WINDOW — the first EVM
 *     block is `effective` (the registry switches at the end of
 *     effective - 1), its BLOCKHASH window is [effective - 256,
 *     effective - 1], and every height of it must have a block, or every
 *     node FAULTs there (v2rd_blockhash); later windows only move up;
 *   - param 15 EVM_BLOCK_GAS_LIMIT: no stateful rule (0);
 *   - param 16 RULESET_GEN_STORAGE: RETIRED (HF-6 slice 8c) — no case,
 *     -1 (the scalar rules refuse it first);
 *   - param 18 RULESET_GEN_ROLES (HF-6, design docs/plans/2026-10-03-
 *     hf5-validator-owner-stake-design.md rev 6 §8): refused if (a)
 *     `ruleset_gen_roles_voted` (single use), (a') `ruleset_gen_storage_
 *     voted` (a param-16 row is committed at any height), (b)
 *     !`hf2_active`, (c) `judging_generation` is not
 *     NODUS_RT_GEN_STORAGE_BASE (exactly 3 — the switch it schedules is
 *     GEN_EVM -> generation 4, so the vote can never be judged before the
 *     EVM edge has passed, and the two edges never fall in the same
 *     block), (d) effective == 0 or effective - 1 is an epoch boundary,
 *     or (e) effective itself is an epoch boundary (nonzero multiple of
 *     DNAC_EPOCH_LENGTH);
 *   - param 17 DELEGATE_NAME_REQUIRED (HF-8, design 2026-10-07-delegate-
 *     name-required-design.md rev 2 §1): refused unless
 *     `judging_generation` >= 2 (the NAME_PRICE rule — names must exist).
 *     No single-use rule (the value domain {1} is one-way already);
 *   - params 19 STAKE_MIN / 20 POWER_CAP_BPS / 21 STORAGE_BOND (HF-6,
 *     design 2026-10-03-hf5-validator-owner-stake-design.md rev 6 §8):
 *     refused unless `judging_generation` >= NODUS_RT_GEN_STORAGE (4 —
 *     the generation with the owner/node roles). No single-use rule, no
 *     other fact read;
 *   - param 22 RULESET_GEN_ROOTS (HF-7, design docs/plans/2026-09-11-
 *     nodus-ledger-snapshot-design.md §10.2 item 1, §10.11): param 18's
 *     rules over the generation-5 facts — refused if (a)
 *     `ruleset_gen_roots_voted` (single use), (b) !`hf2_active`, (c)
 *     `judging_generation` is not NODUS_RT_GEN_ROOTS_BASE (exactly 4 —
 *     the switch it schedules is GEN_STORAGE -> generation 5), (d)
 *     effective == 0 or effective - 1 is an epoch boundary, or (e)
 *     effective itself is an epoch boundary. Param 18's (a') has no
 *     analogue;
 *   - param 23 MLDSA_ACTIVE (the ML-DSA-87 precompile, decision
 *     2026-10-21-mldsa87-evm-precompile.md Route B; design rev 2 §1.7):
 *     refused if (a) `mldsa_active_voted` (single use — any committed
 *     param-23 row, a far-future effective included), (b)
 *     `judging_generation` < NODUS_RT_GEN_EVM (3 — the EVM domain must
 *     exist; generations 3, 4 and 5 all judge it, Route B moves no
 *     registry generation), or (c) effective == 0 or effective - 1 is an
 *     epoch boundary (param 14's rule). Effective itself MAY be a
 *     boundary: Route B runs no procedure at H (no param-22 rule (e)).
 *     No other fact is read;
 *   - param 24 RULESET_GEN_TRIE (HF-9, plan docs/plans/approved/2026-11-
 *     04-hf9.md §7.1, §15 AD-12): param 22's rules over the generation-6
 *     facts — refused if (a) `ruleset_gen_trie_voted` (single use), (b)
 *     !`hf2_active`, (c) `judging_generation` is not NODUS_RT_GEN_TRIE_
 *     BASE (exactly 5 — the switch it schedules is GEN_ROOTS ->
 *     generation 6), (d) effective == 0 or effective - 1 is an epoch
 *     boundary, or (e) effective itself is an epoch boundary;
 *   - param 26 RULESET_GEN_SLASH (HF-10, plan docs/plans/approved/2026-12-
 *     04-hf10.md §4.1): param 24's rules over the generation-7 facts —
 *     refused if (a) `ruleset_gen_slash_voted` (single use), (b)
 *     !`hf2_active`, (c) `judging_generation` is not NODUS_RT_GEN_SLASH_
 *     BASE (exactly 6), (d) effective == 0 or effective - 1 is an epoch
 *     boundary, or (e) effective itself is an epoch boundary;
 *   - param 27 RULESET_GEN_GOV (HF-11, plan docs/plans/approved/2026-12-
 *     09-hf11.md §2.4): param 26's rules over the generation-8 facts —
 *     refused if (a) `ruleset_gen_gov_voted` (single use), (b)
 *     !`hf2_active`, (c) `judging_generation` is not NODUS_RT_GEN_GOV_BASE
 *     (exactly 7), (d) effective == 0 or effective - 1 is an epoch
 *     boundary, or (e) effective itself is an epoch boundary;
 *   - param 28 STORAGE_FAIL_LIMIT (storage-offline rule, plan §5.6):
 *     refused unless `storage_limit_defined` — a fact only the GOV_PROPOSE
 *     path fills. No other fact is read; the range [3, 72] is a scalar
 *     rule. The committee-approved path never fills it, so it refuses 28
 *     below generation 8 (where its transition gate is off) as well;
 *   - param 25 STORAGE_COPIES (HF-9, plan §7.1): refused unless
 *     `judging_generation` >= NODUS_RT_GEN_TRIE (6). No single-use rule,
 *     no other fact read; the range [4, 16] is a scalar rule.
 * The 5-argument function above is this with hf3 / gas price / EVM-voted /
 * param-16-row all 0 and the param-9, param-18, param-22, param-23 and
 * param-24 single-use facts set from its 4th argument (so it refuses
 * every EVM_ACTIVE vote).
 * Pure.
 * @return 0 / -1.
 */
int nodus_chain_config_stateful_rules_ex(uint8_t param_id,
                                         uint64_t effective_block_height,
                                         const nodus_cc_state_facts_t *facts);

/**
 * Per-param grace minimum in blocks (Q4 Option B tiers): the earliest
 * legal effective_block_height for a proposal committed at height H is
 * H + nodus_chain_config_grace_for_param(param_id). Pure function,
 * exported for the same single-authority reason.
 */
uint64_t nodus_chain_config_grace_for_param(uint8_t param_id);

/* ============================================================================
 * HF-11 — on-chain governance rules (plan docs/plans/approved/2026-12-09-
 * hf11.md §2.5 steps 1a, 3, 4, 5; operator answers 2026-12-08 / 2026-12-09).
 * ========================================================================== */

/**
 * The id-INDEPENDENT bound step of every CHAIN_CONFIG-shaped call (plan step
 * 1a (iii) rule (1); decision 2026-09-30-chain-config-int64-bounds.md): the
 * tail of nodus_chain_config_scalar_rules — signed_at != 0, valid_before >
 * effective, valid_before > signed_at, and nonce / signed_at / valid_before
 * / effective each <= INT64_MAX. nodus_chain_config_scalar_rules calls it as
 * its last step, so no pre-HF-11 verdict changes. Pure.
 * @return 0 legal / -1.
 */
int nodus_cc_bounds_rules(uint64_t signed_at_block,
                          uint64_t valid_before_block,
                          uint64_t effective_block_height,
                          uint64_t proposal_nonce);

/**
 * The id-AGNOSTIC rule (plan step 1a (iii) rule (3); operator A4 "Tamam
 * oneri ile", 2026-12-09): effective == 0 refused; with h1 = effective - 1,
 * refused when h1 != 0 and h1 mod E == 0 (A-1 is not an epoch boundary; h1
 * == 0 is exempt); refused when effective mod E == 0 (A is not an epoch
 * boundary); E = the build's DNAC_EPOCH_LENGTH. A pure function of
 * `effective`. @return 0 / -1.
 */
int nodus_cc_id_agnostic_rules(uint64_t effective_block_height);

/**
 * Is `param_id` DEFINED by rule-set `generation`? 1 when generation >= 8,
 * the id is not retired (1, 2, 3, 16) and param_id <= the generation's
 * highest id (dnac_cfg_gen_highest_id: 8 -> 27); else 0. Pure. Id 28
 * (STORAGE_FAIL_LIMIT) is KNOWN to this build (DNAC_CFG_PARAM_MAX_ID) but
 * NOT defined by generation 8, so this answers 0 for it: its first vote is
 * judged as an undefined id (id-agnostic rule, single use, wait 17280, the
 * value not looked at, chain-rule class) by every build, old or new.
 */
int nodus_cc_id_defined(uint8_t param_id, uint32_t generation);

/**
 * Storage-offline rule, plan docs/plans/approved/2026-12-25-storage-offline.md
 * §5.6 and build conditions (docs/plans/2026-12-25-storage-offline-build-
 * conditions.md §3 "Package 5"): is `param_id` defined for the block that is
 * judged, counting the one fact beside the generation? 1 when
 * nodus_cc_id_defined(param_id, generation) is 1, or when param_id is 28
 * (STORAGE_FAIL_LIMIT), generation >= 8 and `storage_limit_defined` (the
 * fact of nodus_chain_config_storage_limit_defined at THE HEIGHT OF THAT
 * BLOCK) is non-zero; else 0. nodus_cc_id_defined and the static class table
 * stay as they are: every verdict on 28 before its first row is in effect is
 * the undefined id's, on every build. Pure.
 */
int nodus_cc_id_defined_at(uint8_t param_id, uint32_t generation,
                           uint8_t storage_limit_defined);

/**
 * The pass class of `param_id` for the block that is judged: the static
 * table (dnac_cfg_gov_class) except param 28 once defined
 * (nodus_cc_id_defined_at's fact, generation 8 or above implied by the
 * caller), which counts as a settings value (yes > no). Returns the
 * dnac_gov_class_t value (0 refused, 1 chain rule, 2 settings). Pure.
 */
int nodus_cc_gov_class_at(uint8_t param_id, uint8_t storage_limit_defined);

/**
 * The fact "setting 28 is defined at `height`": a committed
 * chain_config_history row of param 28 with a value in [3, 72] has
 * effective_block <= `height`, where `height` is the height of the block
 * that is being judged (never height + 1). It is the SAME read as the
 * storage rule's (nodus_witness_storage_rule_at: the latest row of 28 with
 * effective_block <= height, its value in range), so "defined" and "the new
 * rule is in force" cannot differ. Once true it stays true for every later
 * height (rows are never removed). Reads committed rows through
 * nodus_chain_config_get_u64; a read fault is a node fault, never
 * "undefined" and never "defined".
 * @return 0 (*defined_out = 0/1) / -1 read fault.
 */
int nodus_chain_config_storage_limit_defined(nodus_witness_t *w,
                                             uint64_t height,
                                             uint8_t *defined_out);

/**
 * GOV_PROPOSE admission rules in the plan's order (step 1a (iii)): (1) the
 * id-independent bounds; (2) id 0, the retired ids and the economic band
 * 200-202 refused; for an id DEFINED by facts->judging_generation (the
 * block-START generation; param 28 also once facts->storage_limit_defined,
 * nodus_cc_id_defined_at: its value is then judged [3, 72] and `id_history_
 * rows` is not looked at) the full scalar rules, the V2 active-set ceiling
 * and the stateful rules over `facts`; for an id NOT defined by it the
 * id-agnostic rule (3) and (4) single use — refused when
 * `id_history_rows` (the number of committed chain_config_history rows of
 * that id, any effective height) is non-zero. The value of an undefined id
 * is not judged. The history-KEY probe and the proposal row are the exec's
 * reads and effect, not this function's. Pure. @return 0 / -1.
 */
int nodus_gov_propose_rules(uint8_t param_id, uint64_t new_value,
                            uint64_t signed_at_block,
                            uint64_t valid_before_block,
                            uint64_t effective_block_height,
                            uint64_t proposal_nonce,
                            const nodus_cc_state_facts_t *facts,
                            uint64_t id_history_rows);

/**
 * The count-time re-judge of a passed proposal (plan step 4): the grace
 * floor effective >= T + 1 + grace(param) and the upper bound effective <=
 * T + B (B = DNAC_GOV_MAX_AHEAD_BLOCKS = 241 920), both with checked add.
 * `generation` is the block-start generation at T; an id it does not define
 * has the SAFETY grace. Pure. @return 0 / -1.
 */
int nodus_gov_effective_rules(uint8_t param_id, uint32_t generation,
                              uint64_t tally_height,
                              uint64_t effective_block_height);

/** The weighed result of one proposal's votes at its tally block. Every
 *  field is voting power (the governing snapshot's, capped — the unit of
 *  the HF-2 quorum). */
typedef struct {
    uint64_t yes;
    uint64_t no;
    uint64_t abstain;
    uint64_t veto;                /* no-with-veto                        */
    uint64_t total_power;         /* the whole governing committee's     */
} nodus_gov_counts_t;

/**
 * The tally decision (operator answers 2026-12-08 Q-2, Q-5, G3; order of
 * cosmos-sdk v0.53.4 x/gov/keeper/tally.go:145-210): no committee power
 * fails; the power that voted (yes + no + abstain + veto) below 1/3 of the
 * committee's fails; nothing but abstentions fails; no-with-veto above 1/3
 * of the power that voted fails; yes + no + veto = 0 fails; then the
 * chain-rule class passes at 3 * yes >= 2 * (yes + no + veto) and the
 * settings class at yes > no + veto (abstain outside both; no-with-veto
 * counts against the proposal like a no, tally.go:204). Every sum and
 * product is checked; an overflow can pass nothing. Pure.
 * @return 1 pass / 0 fail / -1 NULL argument.
 */
int nodus_gov_tally_decide(int chain_rule_class,
                           const nodus_gov_counts_t *counts);

/**
 * The transition gate of the committee-approved CHAIN_CONFIG path (plan
 * step 5; operator Q-12 and A5): below rule-set generation 8 it gates
 * nothing (0). From generation 8 the path is kept for DNAC_GOV_TRANSITION_
 * BLOCKS (241 920) after A(HF-11) = `activation_height` — refused from
 * height activation_height + 241 920 — accepts only ids DEFINED BY THE
 * COMMITTED generation (dnac_cfg_gen_highest_id) and applies the upper
 * bound effective <= height + 241 920. `activation_height` 0 at generation
 * >= 8 fails closed. Pure; checked arithmetic. @return 0 allowed / -1.
 */
int nodus_cc_transition_rules(uint8_t param_id, uint32_t generation,
                              uint64_t height, uint64_t activation_height,
                              uint64_t effective_block_height);

/**
 * The committed param-27 row's effective height A(HF-11) — the transition
 * clock of nodus_cc_transition_rules. One PRIMARY KEY range read (single
 * use: at most one row). @return 0 found (*effective_out set) / 1 none / -1
 * read failure.
 */
int nodus_chain_config_gov_activation(nodus_witness_t *w,
                                      uint64_t *effective_out);

/**
 * The number of committed chain_config_history rows of `param_id`, any
 * effective height — the single-use input of an id the generation in force
 * does not define (plan step 1a (iii) rule (4), re-checked at tally). One
 * PRIMARY KEY prefix read. @return 0 (*rows_out set) / -1.
 */
int nodus_chain_config_id_rows(nodus_witness_t *w, uint8_t param_id,
                               uint64_t *rows_out);

/**
 * Plan step 8 (lagging binary stop): is there a committed
 * chain_config_history row, effective <= `at_or_before`, for an id this
 * build does not know (nodus_chain_config_param_unknown)? PRIMARY KEY
 * range reads over the ids above this build's id space and above the
 * economic band (and a corrupt negative id) — bounded by the distinct
 * unknown ids (single use), not by chain age (G13). The lowest such row is
 * reported.
 * @return 1 found (*param_id_out, *effective_out set) / 0 none / -1 read
 *         failure.
 */
int nodus_chain_config_unknown_row_due(nodus_witness_t *w,
                                       uint64_t at_or_before,
                                       uint8_t *param_id_out,
                                       uint64_t *effective_out);

/**
 * Compute the proposal-preimage digest that committee members sign.
 *
 *   digest = SHA3-512( DNAC_CHAIN_CONFIG_PURPOSE_TAG(16) || chain_id(32) ||
 *                      param_id(1) || new_value_BE(8) ||
 *                      effective_block_height_BE(8) || proposal_nonce_BE(8) ||
 *                      signed_at_block_BE(8) || valid_before_block_BE(8) )
 *
 * All multi-byte integers are big-endian (CC-AUDIT-007). Pure function.
 *
 * @return 0 on success, -1 on null args or OpenSSL failure.
 */
int nodus_chain_config_compute_digest(const uint8_t chain_id[32],
                                       uint8_t  param_id,
                                       uint64_t new_value,
                                       uint64_t effective_block_height,
                                       uint64_t proposal_nonce,
                                       uint64_t signed_at_block,
                                       uint64_t valid_before_block,
                                       uint8_t  out_digest[NODUS_CC_DIGEST_SIZE]);

/**
 * Sign a proposal digest with a committee member's Dilithium5 secret key.
 * Populates out_witness_id = first 32B of SHA3-512(pubkey). Pure function —
 * takes raw key material so it can be called from a CLI tool, RPC handler,
 * or test scaffold without needing a live witness context.
 *
 * @return 0 on success, -1 on null args or sign failure.
 */
int nodus_chain_config_sign_vote(const uint8_t pubkey[NODUS_CC_PUBKEY_SIZE],
                                  const uint8_t seckey[NODUS_CC_SECKEY_SIZE],
                                  const uint8_t digest[NODUS_CC_DIGEST_SIZE],
                                  uint8_t out_witness_id[NODUS_CC_WITNESS_ID_SIZE],
                                  uint8_t out_signature[NODUS_CC_SIG_SIZE]);

/**
 * Verify a vote signature against a committee member's Dilithium5 pubkey.
 * Pure function. Returns 0 on valid signature, -1 on mismatch or null args.
 */
int nodus_chain_config_verify_vote(const uint8_t pubkey[NODUS_CC_PUBKEY_SIZE],
                                    const uint8_t digest[NODUS_CC_DIGEST_SIZE],
                                    const uint8_t signature[NODUS_CC_SIG_SIZE]);

/**
 * Derive a witness_id from a Dilithium5 pubkey — first 32 bytes of
 * SHA3-512(pubkey). Matches the on-wire witness_id in
 * dnac_chain_config_vote_t. Pure function.
 *
 * @return 0 on success, -1 on null args or OpenSSL failure.
 */
int nodus_chain_config_derive_witness_id(const uint8_t pubkey[NODUS_CC_PUBKEY_SIZE],
                                          uint8_t out_witness_id[NODUS_CC_WITNESS_ID_SIZE]);

/**
 * Handle an incoming governance approval request (D-16 rev 7, W4-CC;
 * since P2P-PORT F5 a message on the 4004 channel 0x71, the former verb
 * w_cc_appr_req). Peer-side of the
 * SYSTEM-governance approval-collection RPC that replaces the retired
 * Stage C.2 vote-collect pair (verbs 14-15): the request carries a
 * PRE-AUTH single-leg SYSTEM-governance envelope (today exactly
 * CHAIN_CONFIG); this handler decodes it through the engine's own
 * preflight seam (never a private decoder), applies the SAME rules the
 * op's exec applies at the local tip, rate-limits per proposer, resolves
 * the governing committee, finds this node's own seat, computes the
 * "NDS.CCAPPR.v1" approval digest itself from the seam-derived leg
 * auth_digest, signs it, and replies with a w_cc_appr_rsp carrying
 * (seat, signature, resolved-set hash, epoch) — or a refusal with a
 * reason. It never signs a digest it did not compute. CHAIN BINDING
 * (verifier finding on W4-CC, ORCHESTRATOR ORC-10): the envelope WIRE
 * carries no chain id (shared/dnac/env_wire.h — `chain_id` is
 * CONTEXTUAL, hashed into the AUTHCTX preimage), so there is nothing
 * in `e` to compare against; the preflight seam derives THIS node's
 * own chain id and hashes it into `auth_digest[0]`, and the signature
 * below therefore verifies ONLY where the auth hook derives the same
 * commitment — on this chain. A foreign chain is refused one layer
 * lower as well: the requester's connection was admitted only with this
 * chain's id (the secret connection's N9 check and NodeInfo
 * CompatibleWith), which replaced the tier-3 header's frame gate.
 *
 * The reply goes back on channel 0x71 to the connected p2p peer `peer_id`.
 * `peer_wid` is SHA3-512(that connection's AUTHENTICATED ML-DSA-87 key)
 * [0..31] — the per-proposer rate limit keys on it, never on a decoded
 * field.
 *
 * `req` is a `const nodus_t3_cc_appr_req_t *`, declared `const void *` to
 * avoid a circular include with nodus_tier3.h.
 */
int nodus_witness_handle_cc_appr_req(nodus_witness_t *w,
                                     const char *peer_id,
                                     const uint8_t peer_wid[NODUS_CC_WITNESS_ID_SIZE],
                                     const void *req);

/* ============================================================================
 * Stage C.3 — per-proposer rate-limit on w_cc_appr_req (CC-OPS-003 / Q15;
 * written for the retired w_cc_vote_req, unchanged by W4-CC's rewire)
 *
 * Prevents a hostile or buggy committee peer from amplifying load by
 * spamming w_cc_appr_req. Per-sender cooldown of NODUS_CC_RATE_LIMIT_
 * WINDOW_MS milliseconds between accepted requests.
 *
 * Scope note: the design doc (§Q15) calls for BOTH a 5s timeout AND
 * "1 in-flight per epoch". Only the 5s cooldown is implemented here —
 * the per-epoch hard cap is implicitly covered by the existing
 * (param_id, effective_block) PRIMARY KEY replay rejection of
 * chain_config_history (the SYSTEM CHAIN_CONFIG runtime's PRE_ABSENT
 * CREATE), which no duplicate proposal can bypass even if a
 * proposer floods the network within one epoch.
 *
 * In-memory only (by design — a persisted table would have to flush on
 * every accepted request and restarts can reset the counter safely).
 * ========================================================================== */

#define NODUS_CC_RATE_LIMIT_WINDOW_MS        5000u
/* One slot per potentially-active validator (S3: was 7 = the initial seat
 * count). Sized to DNA_MAX_ACTIVE_VALIDATORS so a committee larger than the
 * bootstrap 7 cannot force LRU eviction between legitimate proposers. Kept
 * as a literal — this header is deliberately free of shared/ and dnac/
 * includes so libnodus builds standalone; the value is pinned against
 * DNA_MAX_ACTIVE_VALIDATORS by a _Static_assert in
 * nodus_witness_chain_config.c, alongside the other CC_* mirror pins. */
#define NODUS_CC_RATE_LIMIT_MAX_PROPOSERS    128u

/** One tracked proposer. `in_use` false = free slot. */
typedef struct {
    uint8_t   witness_id[NODUS_CC_WITNESS_ID_SIZE];
    uint64_t  last_accepted_ms;
    bool      in_use;
} nodus_cc_rate_limit_slot_t;

/** Per-witness state — embed one copy in nodus_witness_t. */
typedef struct {
    nodus_cc_rate_limit_slot_t slots[NODUS_CC_RATE_LIMIT_MAX_PROPOSERS];
    uint64_t                    rate_limited_count;  /* lifetime total */
} nodus_cc_rate_limit_table_t;

/**
 * Decide whether to accept a new w_cc_appr_req from `sender_id` at `now_ms`.
 *
 * Side-effect-free: no slot mutation. Call nodus_cc_rate_limit_record() on
 * the accept path AFTER all other validation passes, so rejected-by-rule
 * requests do not starve future valid requests from the same sender.
 *
 * @param t              Table (must be zero-initialized before first use).
 * @param sender_id      Proposer witness_id (first 32B of SHA3-512(pk)).
 * @param now_ms         Current monotonic wall clock (nodus_time_now_ms()).
 * @param elapsed_ms_out (optional) When rate-limited, populated with ms
 *                       since last accepted request from this sender.
 *                       Not touched on accept.
 *
 * @return  0 — allow (no cooldown hit)
 *         -1 — rate-limited (reject with cooldown message)
 */
int nodus_cc_rate_limit_check(nodus_cc_rate_limit_table_t *t,
                               const uint8_t sender_id[NODUS_CC_WITNESS_ID_SIZE],
                               uint64_t now_ms,
                               uint64_t *elapsed_ms_out);

/**
 * Record an accepted w_cc_appr_req. Upserts into an existing slot if
 * `sender_id` is already tracked, else claims the first free slot, else
 * evicts the oldest entry (LRU) — the table is sized to the maximum active
 * validator set, so eviction only happens if a non-committee witness_id
 * somehow slips through, in which case the oldest legitimate entry is
 * preserved.
 *
 * The rate_limited_count counter is NOT touched here — only on reject.
 */
void nodus_cc_rate_limit_record(nodus_cc_rate_limit_table_t *t,
                                 const uint8_t sender_id[NODUS_CC_WITNESS_ID_SIZE],
                                 uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_CHAIN_CONFIG_H */
