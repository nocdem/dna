/**
 * Nodus — HF-10 WP3: the penalty (slashing) state machine of the ledger
 * engine (Z-12 part B).
 *
 * Governing records: docs/plans/decisions/2026-11-25-z12-double-vote-
 * penalty.md (R1 timing, R2 rate, R3 destination, R19 bond coin, R23 all
 * slashed); approved plan docs/plans/approved/2026-12-04-hf10.md §5.3,
 * §5.5, §6; operator answers docs/plans/decisions/2026-12-04-hf10-
 * blueteam-answers.md items 4 (P-4 option 1), 6 (P-rows), 8 (L11 widths).
 * Pinned references: consensus-specs v1.6.1 phase0 beacon-chain.md
 * slash_validator :1225-1252, decrease_balance :1190-1196, is_slashable
 * :744-755; electra beacon-chain.md process_slashings :899-919.
 *
 * ── THE TWO ENTRY POINTS ────────────────────────────────────────────────
 *  nodus_witness_v2_slash_record_block  — phase 6d' of a block (after the
 *      attendance credit, before the epoch boundary): records each
 *      misbehavior item as a v2_slash_record row (once per validator) and
 *      each evidence item as a v2_evidence_committed row.
 *  nodus_witness_v2_slash_boundary      — step 1d of the epoch boundary
 *      (between 1c payday and 2 graduation): cuts every record whose
 *      cut_boundary is this boundary, then prunes the committed-evidence
 *      set.
 *
 * ── GENERATION GATE ─────────────────────────────────────────────────────
 * Neither function checks a generation: the CALLER gates. Phase 6d' runs
 * only when the generation of the committed registry at the START of the
 * block is >= NODUS_RT_GEN_SLASH (block A-1, whose working generation is 7
 * only after its own edge, records nothing — plan §4.2 boundary row); step
 * 1d runs only when the boundary's one key-generation read is >=
 * NODUS_RT_GEN_SLASH. Below it neither writes, so every root, result and
 * row is byte-identical to a build without this module.
 *
 * ── FAULT, NEVER A VERDICT ──────────────────────────────────────────────
 * Every non-zero return is a NODE FAULT (-2): the caller rolls the block
 * back and does not vote. There is no verdict class: the inputs are the
 * decided block's own misbehavior list and committed state. An offender
 * that cannot be resolved from ONE rooted snapshot, a snapshot that is
 * absent, a row that is malformed, an UNSTAKED offender whose bond coin is
 * absent (U-14 answered: only the CORE executors delete utxo_set rows and
 * all refuse a locked input) are broken invariants, identical on every
 * node.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_V2_SLASH_H
#define NODUS_WITNESS_V2_SLASH_H

#include "witness/nodus_witness.h"
#include "dnac/ledger_ids.h"        /* DNA_CHAIN_ID_LEN                  */
#include "dnac/dnac.h"              /* DNAC_EPOCH_LENGTH                 */

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── chain constants (plan §6.4, §6.5; bound into the generation-7 vote as
 *    HF10_VOTE_CONSTS). The ONE source is dnac.h (DNAC_HF10_*): the vote
 *    literal D7, this module and the host's evidence parameters all read
 *    those names, so the vote binds exactly what the engine computes. ──── */

/** S = 2^32, the fixed-point scale of q and of the correlation (P-8). */
#define NODUS_V2_SLASH_SCALE            ((uint64_t)1 << 32)
/** Base cut: floor(B · 1 / 100) (R2: 1%). */
#define NODUS_V2_SLASH_BASE_NUM         ((uint64_t)DNAC_HF10_BASE_CUT_NUM)
#define NODUS_V2_SLASH_BASE_DEN         ((uint64_t)DNAC_HF10_BASE_CUT_DEN)
/** Correlation multiplier: min(3 · Q, S) (R2, electra process_slashings). */
#define NODUS_V2_SLASH_CORR_MULT        ((uint64_t)DNAC_HF10_CORR_MULT)
/** W = ceil(N / E) + 1 = 84 epochs: the correlation window (P-9). */
#define NODUS_V2_SLASH_WINDOW_EPOCHS    ((uint64_t)DNAC_HF10_WINDOW_EPOCHS)
/** N = 83 E - 1 blocks, the evidence max age (P-12). The same number the
 *  host binds as nodus_cmt_hf10_max_age_blocks (WP2). */
#define NODUS_V2_SLASH_MAX_AGE_BLOCKS \
    ((uint64_t)DNAC_HF10_MAX_AGE_BLOCKS)
/** D = 1 ns, the evidence max-age duration (P-12, DV-18): both halves of
 *  the reference's expiry must be exceeded, so with strictly increasing
 *  block time the block half N alone decides. */
#define NODUS_V2_SLASH_MAX_AGE_DURATION_NS \
    ((int64_t)DNAC_HF10_MAX_AGE_DURATION_NS)
_Static_assert(DNAC_HF10_BASE_CUT_NUM == 1u,
               "the base cut is floor(B / DEN): the engine computes it "
               "without the numerator, so the vote's numerator is 1");
/** The bound-coin probe covers at most floor((N + 2) / E) + 1 = 84
 *  boundaries (plan §6.6, P-18). */
#define NODUS_V2_SLASH_COIN_PROBE_MAX   ((uint64_t)84)

/** v2_slash_record.kind */
#define NODUS_V2_SLASH_KIND_DVE         1
#define NODUS_V2_SLASH_KIND_LCA         2
/** v2_slash_record.status */
#define NODUS_V2_SLASH_ST_RECORDED      1
#define NODUS_V2_SLASH_ST_CUT           2
/** v2_slash_record.cut_source (0 = not cut yet) */
#define NODUS_V2_SLASH_SRC_NONE         0
#define NODUS_V2_SLASH_SRC_SELF_STAKE   1
#define NODUS_V2_SLASH_SRC_BOND_COIN    2

/* ── the hand-off from the host (plan §5.3) ────────────────────────────── */

/** One Misbehavior entry as the host hands it to the application
 *  (nodus_abci_misbehavior_t, copied by the app; the engine layer does not
 *  include the host header). `conflicting_height` is the P-4 option 1
 *  field: 0 for a duplicate vote, the conflicting block's height for a
 *  light-client attack. Every value is the host's, from verified evidence;
 *  the engine validates the ranges when it records (fault, never a skip). */
typedef struct {
    uint8_t  type;                  /* 1 duplicate vote, 2 light-client attack */
    uint8_t  address[32];           /* the offender's CometBFT address       */
    size_t   address_len;           /* must be 32                            */
    int64_t  height;                /* DVE: vote height; LCA: common height  */
    int64_t  conflicting_height;    /* LCA only (P-4 option 1)               */
    int64_t  power;                 /* ValidatorPower of the evidence        */
    int64_t  total_voting_power;    /* TotalVotingPower of the evidence      */
} nodus_v2_misbehavior_t;

/** One evidence item of the block: its hash and ITS OWN height
 *  (Evidence.Height(): the vote height, or the common height for a
 *  light-client attack — never the committing block's, plan §5.5). */
typedef struct {
    uint8_t  hash[64];
    int64_t  height;
} nodus_v2_evidence_item_t;

/* ── pure arithmetic (plan §6.4) ───────────────────────────────────────── */

/**
 * q = floor(V · S / T) with a 128-bit intermediate, uncapped (plan §6.4).
 * A crafted P-4 option 1 equivocation can give V > T (plan §5.3), so q may
 * exceed S; the cut is bounded by min(3 · Q, S) in nodus_v2_slash_cut.
 * @return 0; -1 for V < 0, T <= 0, or a q that does not fit u64 (V / T >=
 * 2^32, unreachable from chain state).
 */
int nodus_v2_slash_q(int64_t power, int64_t total_power, uint64_t *q_out);

/**
 * cut = min(B, floor(B / 100) + floor(B · min(3 · Q, S) / S)) — checked
 * arithmetic (dna_ck_*), 128-bit intermediate. @return 0; -1 on overflow
 * (unreachable for B <= INT64_MAX and Q <= u64: the 3 · Q product is
 * checked, never wrapped).
 */
int nodus_v2_slash_cut(uint64_t bond, uint64_t q_sum, uint64_t *cut_out);

/**
 * X = the first epoch boundary STRICTLY above b (plan §6.3, revision 2
 * B-4): X = b + E when b is itself a boundary, otherwise the next one;
 * X <= b + E. @return 0; -1 on overflow of the 64-bit height.
 */
int nodus_v2_slash_cut_boundary(uint64_t block_height, uint64_t *x_out);

/* ── phase 6d' ─────────────────────────────────────────────────────────── */

/**
 * Record the block's misbehavior and evidence (plan §5.3, §5.5, §6.2).
 *
 * For each misbehavior entry, in block order: resolve the offender's
 * validator_id from ROOTED state only — the ONE snapshot of the epoch
 * containing m - 2 (heights below 2 use epoch 0), m = `height`; for a
 * light-client attack not found there, the snapshot at m = `conflicting_
 * height` (P-4 option 1). Zero or two matches inside one snapshot, an
 * absent / unreadable snapshot, an offender found in neither, or a
 * validator_id with no validators row is a node FAULT. Then insert a
 * v2_slash_record (status 1, X = cut boundary of `block_height`, q per
 * §6.4) only if none exists for that validator_id (plain SELECT then
 * INSERT). Then insert one v2_evidence_committed row per `items` entry
 * with its own height; a duplicate hash is a FAULT (check_evidence already
 * refused committed evidence — a clash is a broken invariant).
 *
 * @param n_rows_out  v2_slash_record + v2_evidence_committed rows written
 *                    (the caller declares SYSTEM touched when > 0).
 * @return 0; -2 node fault.
 */
int nodus_witness_v2_slash_record_block(
        nodus_witness_t *w, uint64_t block_height,
        const uint8_t chain_id[DNA_CHAIN_ID_LEN],
        const nodus_v2_misbehavior_t *mis, size_t n_mis,
        const nodus_v2_evidence_item_t *items, size_t n_items,
        uint32_t *n_rows_out);

/* ── step 1d of the epoch boundary ─────────────────────────────────────── */

typedef struct {
    uint32_t n_cut;        /* records cut at this boundary                  */
    uint32_t n_retired;    /* ACTIVE / ELIGIBLE rows moved to AUTO_RETIRED  */
    uint64_t cut_total;    /* Σ cut, credited to supply_tracking.reward_pool */
    uint64_t n_pruned;     /* v2_evidence_committed rows deleted            */
} nodus_v2_slash_result_t;

/**
 * Step 1d (plan §6.3, §6.4, §6.6, §5.5) at boundary `boundary_height`.
 *
 * Records with cut_boundary == boundary and status 1, validator_id ASC.
 * Q_X is the sum of q over every record whose cut_boundary lies in
 * [X - (W-1) E, X] (each validator once, validator_id ASC, checked adds),
 * computed ONCE before any cut. Per record: B = the offender's self_stake,
 * or for an UNSTAKED offender the amount of its bond coin found by the
 * bounded nullifier probe (cut_source 2; absent coin = FAULT); cut =
 * nodus_v2_slash_cut; self_stake -= cut, or the coin is deleted (100%) /
 * its amount reduced in place; status 2 with cut_source and cut_amount
 * written; ACTIVE / ELIGIBLE -> AUTO_RETIRED with active_count - 1 once;
 * RETIRING, AUTO_RETIRED and UNSTAKED keep their status. After the loop
 * supply_tracking.reward_pool += Σ cut (absolute write bound to the
 * observed value), then v2_evidence_committed rows with height < H - 1 - N
 * are deleted (every boundary, records or not; plan §5.5).
 *
 * @return 0; -2 node fault.
 */
int nodus_witness_v2_slash_boundary(
        nodus_witness_t *w, uint64_t boundary_height,
        const uint8_t chain_id[DNA_CHAIN_ID_LEN],
        nodus_v2_slash_result_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_V2_SLASH_H */
