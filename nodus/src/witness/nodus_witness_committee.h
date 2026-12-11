/**
 * Nodus — Witness Committee Election (Phase 10)
 *
 * Deterministic committee computation per design §3.6.
 *
 * Selection rule:
 *   lookback_block = E_start - EPOCH_LENGTH - 1
 *   snapshot_root  = block_at(lookback_block).validator_tree_root
 *   state_seed     = block_at(lookback_block).state_root
 *   tenure_anchor  = E_start        (S3 fix — see committee.c; the old
 *                    lookback anchor made epochs (E, 3E] unsatisfiable
 *                    even for the genesis seed set, and the empty result
 *                    silently fell back to the gossip roster pre-S3)
 *
 *   eligible = validators with
 *     status IN (ACTIVE, ELIGIBLE)            // S3: both are BONDED
 *     AND (active_since_block + MIN_TENURE_BLOCKS <= E_start
 *          OR active_since_block <= 1)   — genesis seed set: always tenured
 *
 *   rank by the FROZEN total in copy(E_start − 2·EPOCH_LENGTH) DESC
 *     — tokenomics-v3 P3-1 "okuma B": the candidate's own copy row + Σ
 *     its delegator rows, absent = 0 (nodus_witness_v2_balance_copy_
 *     frozen); a candidate whose frozen total is 0 is not seated. Status
 *     and tenure above stay LIVE. (Before P3 the key was the live
 *     self_stake + external_delegated.)
 *   tiebreak by SHA3-512(0x02 || pubkey || state_seed) ASC (byte-lex).
 *
 *   committee = eligible[:target]
 *
 * S3: the cut is `target`, not a literal 7 — see
 * nodus_committee_compute_for_epoch below. `target` is the
 * DNAC_CFG_TARGET_ACTIVE_COUNT chain-config value read at the epoch
 * START height, defaulting to DNAC_TARGET_ACTIVE_DEFAULT (32 since
 * tokenomics-v3 P3-7; it was DNAC_COMMITTEE_SIZE). The bootstrap
 * epochs (0 and EPOCH_LENGTH) rank the LIVE genesis rows. Status ACTIVE vs
 * ELIGIBLE is the marker for "was in the previous boundary's set"; both
 * are candidates here, so a validator that sat out one epoch is not
 * excluded from the next.
 *
 * The state_seed tiebreak (F-CRYPTO-11) prevents pubkey-grinding attacks:
 * priority changes every epoch.
 *
 * During bootstrap (first epochs after genesis where lookback would
 * underflow) the committee comes from genesis-seeded validators with the
 * MIN_TENURE gate relaxed — see nodus_committee_bootstrap_for_epoch.
 *
 * @file nodus_witness_committee.h
 */

#ifndef NODUS_WITNESS_COMMITTEE_H
#define NODUS_WITNESS_COMMITTEE_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_validator.h" /* NODUS_V2_*_LEN (HF-6 5c) */
#include "dnac/validator.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Committee member entry — subset of dnac_validator_record_t sufficient
 * for BFT roster + reward distribution math.
 *
 * `self_stake` (Ledger V2 S3) carries the validator's OWN bond into the
 * validator-set snapshot (shared/dnac/vset_wire.h self_bond). Every
 * producer reports the REAL bond: compute_for_epoch and
 * bootstrap_for_epoch read it from the validator record, and
 * nodus_committee_get_for_block serves it from the
 * cached_committee_self_stakes parallel array on a cache hit. The
 * earlier "0 on the cached path" pin is GONE — a cache hit and a cache
 * miss now produce identical members. */
typedef struct {
    uint8_t  pubkey[DNAC_PUBKEY_SIZE];
    uint64_t total_stake;        /* the ranked total: frozen copy total
                                  * (P3-1), live at bootstrap          */
    uint64_t self_stake;         /* the validator's own bond (frozen /
                                  * live, same rule)                   */
    uint16_t commission_bps;
    uint64_t power;              /* HF-6 5b: the seat's VOTING POWER, from
                                  * nodus_witness_vset_powers over the
                                  * served snapshot (ruleset 1: total /
                                  * DNAC_DECIMAL_UNIT; ruleset 2: the
                                  * counted, capped power). Set ONLY by
                                  * nodus_committee_get_for_block — on a
                                  * cache hit and a cache miss alike
                                  * (cached_committee_powers). Left 0 by
                                  * compute_for_epoch / bootstrap_for_epoch
                                  * (emit_member): the snapshot builder
                                  * never reads it.                     */
    /* HF-6 slice 5c (ORCHESTRATOR decision D6, plan tasks/hf6-slice5-
     * plan.md §5): the member's v2 identity, for the SNAPSHOT BUILDER
     * ONLY (nodus_witness_vset_entry_from_member writes them into a
     * ruleset-2 entry). Set by compute_for_epoch (emit_member) from the
     * candidate's v2 row at key generation >= NODUS_RT_GEN_STORAGE; all
     * zero below it and on the bootstrap path (no v2 row exists there).
     * NOT CACHED: nodus_committee_get_for_block returns them ALL ZERO on
     * a cache hit and on a cache miss alike — the snapshot-served miss
     * included, even when the snapshot's entries carry ids — so a hit and
     * a miss produce the same member (the S3 symmetry above). A consumer
     * that needs an id reads it from the snapshot entry. */
    uint8_t  validator_id[NODUS_V2_VALIDATOR_ID_LEN];
    uint8_t  owner_fp[NODUS_V2_OWNER_FP_LEN];
} nodus_committee_member_t;

/**
 * Compute the committee for the epoch starting at e_start using the
 * post-commit lookback rule (design §3.6).
 *
 * For e_start >= EPOCH_LENGTH + 1 the helper reads state_root of
 * block (e_start - EPOCH_LENGTH - 1) as state_seed and ranks the bonded
 * (ACTIVE or ELIGIBLE) + MIN_TENURE-gated validators. For earlier epochs
 * the bootstrap variant is invoked internally.
 *
 * ── S3: THE SET SIZE COMES FROM CHAIN STATE ────────────────────────────
 * The per-epoch target is derived INTERNALLY, not from max_entries:
 *
 *     nodus_chain_config_get_u64(w, DNAC_CFG_TARGET_ACTIVE_COUNT,
 *                                e_start, DNAC_TARGET_ACTIVE_DEFAULT,
 *                                &target)
 *                   clamped to [1, DNAC_MAX_ACTIVE_VALIDATORS]
 *     final_count = min(cand_count, target, max_entries)
 *
 * The lookup is keyed on `e_start` — NOT on the querying block height —
 * so every block of an epoch sees ONE value and a chain_config row whose
 * effective_block falls mid-epoch cannot resize a live committee.
 * nodus_chain_config_get_u64 reads committed chain_config_history rows,
 * which is the same deterministic, cross-node source the
 * INFLATION_START_BLOCK consumer already uses in finalize_block
 * (nodus_witness_bft.c).
 *
 * O15J Block 2 (A2) — the lookup is THREE-VALUED and this function fails
 * closed on its fault code. "No governance row" (every chain today) yields
 * the default (DNAC_TARGET_ACTIVE_DEFAULT since P3-7); "the override
 * is unreadable" now returns -1 instead of quietly selecting a
 * default-sized committee that a healthy peer would not have selected.
 *
 * max_entries remains a pure BUFFER capacity: it can only shrink the
 * result, never grow it past the chain-derived target.
 *
 * HF-6 slice 5c: at key generation >= NODUS_RT_GEN_STORAGE each member
 * carries its v2 row's validator_id and owner_fp; below it, and on the
 * bootstrap path, both are all zero. `power` is left 0.
 *
 * HF-6 slice 5d (ORCHESTRATOR decision D4 (i)): the key generation is
 * the CALLER's — this function no longer reads the registry. A boundary
 * passes its one read (nodus_witness_v2_epoch_boundary_apply), so the
 * candidates, the tiebreak, the emitted ids and the snapshot's
 * selection_ruleset (nodus_witness_vset.c) all come from ONE value; a
 * caller outside a boundary reads nodus_witness_v2_key_generation once
 * and passes it. At `key_gen >= NODUS_RT_GEN_STORAGE` the tiebreak
 * inside equal frozen totals is SHA3-512(0x02 ‖ validator_id[64] ‖
 * state_seed[64]) (129 bytes, 0x02 = NODUS_TREE_TAG_VALIDATOR; design
 * rev 6 §7.8, the khan's decision 2026-10-12); below it
 * SHA3-512(0x02 ‖ pubkey[DNAC_PUBKEY_SIZE] ‖ state_seed[64]), byte for
 * byte as before. The bootstrap path (e_start < EPOCH_LENGTH + 1) reads
 * `key_gen` only to choose its row shape: below NODUS_RT_GEN_STORAGE it is
 * nodus_committee_bootstrap_for_epoch (pubkey rows, ids zero — every chain
 * born at generation 1); from it, a chain BORN there (mainnet genesis)
 * takes the v2-row arm that carries each member's validator_id / owner_fp
 * and the validator_id tiebreak. No existing chain reaches that arm:
 * boundaries are at heights >= E, so their next epoch starts at >= 2E.
 *
 * @param w           Witness context (DB must be open)
 * @param e_start     Epoch start block height
 * @param key_gen     The key generation the caller resolved
 *                    (nodus_witness_v2_key_generation; NODUS_RT_GEN_*)
 * @param out         Caller-allocated array of >= max_entries members
 * @param max_entries out[] capacity (heap-size it to DNAC_MAX_ACTIVE_VALIDATORS)
 * @param count_out   [out] Number of members populated (may be < max_entries)
 * @return 0 on success, -1 on error
 */
int nodus_committee_compute_for_epoch(nodus_witness_t *w,
                                        uint64_t e_start,
                                        uint32_t key_gen,
                                        nodus_committee_member_t *out,
                                        int max_entries,
                                        int *count_out);

/**
 * Bootstrap path for epochs too young to use the post-commit lookback
 * rule (e_start < EPOCH_LENGTH + 1). Uses the genesis block's state_root
 * as state_seed and admits every ACTIVE validator regardless of
 * MIN_TENURE (the gate is meaningless on a fresh chain).
 *
 * Task 52: DB-query implementation; Task 56 will add optional
 * chain_def.initial_validators resolution once the field exists.
 *
 * @return 0 on success, -1 on error.
 */
int nodus_committee_bootstrap_for_epoch(nodus_witness_t *w,
                                          uint64_t e_start,
                                          nodus_committee_member_t *out,
                                          int max_entries,
                                          int *count_out);

/**
 * Return the committee active for a given block height, consulting the
 * per-epoch cache on *w. Computes + caches on first call within an
 * epoch; subsequent calls in the same epoch return the cached result.
 *
 * Task 53: cache consumer + populator.
 *
 * HF-6 slice 5c: `validator_id` / `owner_fp` are ALWAYS returned all zero
 * here (hit and miss alike — builder-only fields, ORCHESTRATOR decision
 * D6).
 *
 * HF-6 slice 5b: every returned member carries `power` (hit and miss
 * alike). An epoch served from its snapshot row gets
 * nodus_witness_vset_powers over that row (-1 there is -1 here); an
 * epoch WITHOUT a row is recomputed only below key generation
 * NODUS_RT_GEN_STORAGE, with power = total_stake / DNAC_DECIMAL_UNIT —
 * at generation >= 4 (or an unreadable generation) it is -1, the cache
 * left invalid (ORCHESTRATOR decision D5, plan tasks/hf6-slice5-plan.md).
 *
 * @return 0 on success, -1 on error.
 */
int nodus_committee_get_for_block(nodus_witness_t *w,
                                    uint64_t block_height,
                                    nodus_committee_member_t *out,
                                    int max_entries,
                                    int *count_out);

/**
 * Heap-allocating wrapper around nodus_committee_get_for_block (S3).
 *
 * nodus_committee_member_t is 2752 B since HF-6 5c (power + the two
 * 64-byte ids), so a DNAC_MAX_ACTIVE_VALIDATORS array is ~344 KB — far
 * past any stack budget in this tree. Every
 * consumer that used to declare `nodus_committee_member_t x[DNAC_COMMITTEE_SIZE]`
 * on the stack calls this instead, so the ceiling lives in exactly one
 * place.
 *
 * On success *members_out is a calloc'd array of DNAC_MAX_ACTIVE_VALIDATORS
 * entries (NOT of *count_out entries) which the caller MUST free() on
 * every path. On failure *members_out is NULL, *count_out is 0, and
 * there is nothing to free.
 *
 * @return 0 on success, -1 on allocation or lookup error.
 */
int nodus_committee_get_for_block_alloc(nodus_witness_t *w,
                                          uint64_t block_height,
                                          nodus_committee_member_t **members_out,
                                          int *count_out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_COMMITTEE_H */
