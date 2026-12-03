/**
 * @file validator.h
 * @brief DNAC - Validator / Delegation Merkle-tree record types
 *
 * Defines the Merkle-tree leaf record structs used by the witness stake
 * & delegation v1 system:
 *
 * - dnac_validator_record_t  (validator tree, one leaf per validator)
 * - dnac_delegation_record_t (delegation tree, one leaf per (delegator, validator) pair)
 *
 * (v0.16: dnac_reward_record_t and its tree were removed with the
 * accumulator-based reward system; push-per-epoch settlement holds no
 * per-validator reward state.)
 *
 * Field layouts are frozen — they feed the deterministic CBOR serializer
 * which in turn feeds the Merkle leaf hashes. Any reorder is consensus-breaking.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef DNAC_VALIDATOR_H
#define DNAC_VALIDATOR_H

#include <stdint.h>
#include <stddef.h>

#include "dnac/dnac.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Validator Status
 * ========================================================================== */

/**
 * @brief Validator lifecycle status.
 *
 * Values are wire-stable — serialized as a single byte in the validator record
 * and used across CBOR, Merkle, and TX pipelines. Do not renumber.
 *
 * ── FULL LIFECYCLE (Ledger V2 S3) ──────────────────────────────────────
 *
 *   STAKE (min self-bond)
 *        │
 *        ▼
 *   PENDING            — DERIVED, NOT STORED. A row whose stored status is
 *                        ACTIVE but whose active_since_block has not yet
 *                        cleared DNAC_MIN_TENURE_BLOCKS. The committee
 *                        selector's tenure gate (nodus_validator_top_n)
 *                        excludes it; no separate byte value exists.
 *        │ tenure cleared, NOT selected at the boundary
 *        ▼
 *   ELIGIBLE  ◄────────────────────┐  not selected at a boundary
 *        │                         │
 *        │ selected at a boundary  │
 *        ▼                         │
 *   ACTIVE  ───────────────────────┘
 *        │
 *        │ UNSTAKE / Rule N
 *        ▼
 *   RETIRING → UNSTAKED   |   AUTO_RETIRED
 *
 * Membership changes ONLY at epoch boundaries, inside the block DB
 * transaction (nodus_witness_vset_apply_boundary_flips). Both ACTIVE and
 * ELIGIBLE are BONDED states: the self-bond stays locked, the bond is
 * still counted by the supply invariant, and both remain candidates for
 * the next boundary's selection. The exit rules (UNSTAKE → RETIRING,
 * VALIDATOR_UPDATE, DELEGATE targeting) treat the two identically;
 * committee-scoped rules (attendance, Rule N liveness/auto-retire,
 * reward settlement) apply to ACTIVE only — which is precisely what the
 * boundary flips make the status byte mean.
 */
typedef enum {
    DNAC_VALIDATOR_ACTIVE       = 0,  /**< In the active set of the current epoch. */
    DNAC_VALIDATOR_RETIRING     = 1,  /**< UNSTAKE requested, cooldown in progress. */
    DNAC_VALIDATOR_UNSTAKED     = 2,  /**< Cooldown complete, self-stake withdrawn. */
    DNAC_VALIDATOR_AUTO_RETIRED = 3,  /**< Auto-retired (Rule N liveness failure). */
    /** Bonded, tenured, candidate — NOT in the active set of the current
     *  epoch; bond remains locked. Became distinguishable from ACTIVE in
     *  Ledger V2 S3: before S3 the active set was always the whole bonded
     *  set (top-7 of 7), so one value covered both meanings. Appended, so
     *  every previously encoded byte keeps its meaning. */
    DNAC_VALIDATOR_ELIGIBLE     = 4
} dnac_validator_status_t;

/* ============================================================================
 * Validator Record — design §3.2
 * ========================================================================== */

/**
 * @brief Validator tree leaf value.
 *
 * One record per validator, keyed by Dilithium5 pubkey hash. Field order is
 * consensus-critical — it defines the CBOR serialization order and therefore
 * the Merkle leaf hash.
 */
typedef struct {
    /** Validator Dilithium5 pubkey (used for SPEND verify of the locked self-stake UTXO). */
    uint8_t  pubkey[DNAC_PUBKEY_SIZE];

    /** The validator's OWN bond, raw units; zeroed post-UNSTAKE.
     *
     * Final pre-testnet wipe, W-B (decision 2026-09-28-treasury-pools-and-
     * exact-self-stake.md item 5): the witness STAKE rule accepts EXACTLY
     * DNAC_SELF_STAKE_AMOUNT (rtn_stake_exec), so every row a STAKE or the
     * genesis (Rule P.1) writes holds exactly that value; the earlier S3
     * ">= DNAC_SELF_STAKE_AMOUNT" rule (owner decision O-3) is superseded.
     * Consumers that pay the bond back (UNSTAKE graduation) still read this
     * field, never the macro: the row is the committed value. */
    uint64_t self_stake;

    /** Σ of all delegations to this validator, a SELF-delegation included
     *  (allowed since W-B, decision item 6 — Rule S is gone). */
    uint64_t total_delegated;

    /** The delegation bucket ranking and voting power add to self_stake
     *  (self_stake + external_delegated). Legacy NAME: since W-B it counts
     *  EVERY delegation, the validator's own self-delegation included, and
     *  every writer moves it together with total_delegated, so the two are
     *  equal. */
    uint64_t external_delegated;

    /** Current commission rate, basis points (0..DNAC_COMMISSION_BPS_MAX = 5000). */
    uint16_t commission_bps;

    /** Pending commission rate (0 = no pending change). */
    uint16_t pending_commission_bps;

    /** Block height at which pending_commission_bps takes effect (0 = no pending). */
    uint64_t pending_effective_block;

    /** dnac_validator_status_t value. */
    uint8_t  status;

    /** Block height when validator entered ACTIVE status. */
    uint64_t active_since_block;

    /** Block height when UNSTAKE was committed (0 if not unstaking). */
    uint64_t unstake_commit_block;

    /** Fingerprint that receives the post-cooldown UTXO. */
    uint8_t  unstake_destination_fp[DNAC_FINGERPRINT_SIZE];

    /** Pubkey used to SPEND the locked self-stake UTXO after cooldown. */
    uint8_t  unstake_destination_pubkey[DNAC_PUBKEY_SIZE];

    /** Last block where a VALIDATOR_UPDATE from this validator was accepted (Rule K cooldown). */
    uint64_t last_validator_update_block;

    /** Consecutive epochs where liveness threshold was missed (Rule N).
     *
     * tokenomics-v3 P1: the two per-block attendance counters
     * (`last_signed_block`, `signed_blocks_this_epoch`) are REMOVED from
     * this record — attendance now lives out-of-root in `v2_attendance`
     * (voter_id = SHA3-512(pubkey)[0..31], keyed by the cometbft address;
     * see `nodus_witness_v2_epoch.c`). Rule N (`v2ep_rule_n`) reads that
     * table at the epoch boundary and writes ONLY its RESULT here: this
     * field, incremented on a miss and reset to 0 on a pass, evaluated
     * for every ACTIVE row (no base-leader blame, no tenure gate). */
    uint64_t consecutive_missed_epochs;
} dnac_validator_record_t;

/* ============================================================================
 * Delegation Record — design §3.3
 * ========================================================================== */

/**
 * @brief Delegation tree leaf value.
 *
 * One record per (delegator, validator) pair. Tracks the delegated amount
 * and the block it was created/updated at (for Rule O min-hold enforcement).
 */
typedef struct {
    /** Delegator Dilithium5 pubkey. */
    uint8_t  delegator_pubkey[DNAC_PUBKEY_SIZE];

    /** Target validator Dilithium5 pubkey. */
    uint8_t  validator_pubkey[DNAC_PUBKEY_SIZE];

    /** Delegated amount in raw units (8 decimals). */
    uint64_t amount;

    /** Block height this delegation was created/last-modified (Rule O min-hold tracker). */
    uint64_t delegated_at_block;
} dnac_delegation_record_t;

#ifdef __cplusplus
}
#endif

#endif /* DNAC_VALIDATOR_H */
