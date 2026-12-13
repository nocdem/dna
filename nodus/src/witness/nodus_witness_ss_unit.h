/**
 * @file nodus_witness_ss_unit.h
 * @brief State sync SS-4: the restore's DURABLE UNIT, the backfill store
 *        writes and the adoption step (plan docs/plans/approved/2026-12-10-
 *        statesync.md §5.3.4, §5.4 items 4, 5 and 7, DV-5, DV-10, DV-13).
 *
 * THE UNIT (DV-5). Everything the CometBFT stores and the ledger need to
 * resume at S + 1 is written into the restore database `R` in ONE
 * transaction, before R is adopted:
 *   - the genesis document row ("genesisDoc" of cmt_state) and the
 *     `v2_genesis_bundle` copied from the live database the pinned join
 *     verified (ATTACHed read-only);
 *   - the consensus state at S (`nodus_cmt_ss_bootstrap`: the state row and
 *     the validator / params rows for S+1 and S+2 the reference writes);
 *   - the seen commit of S (`SC:S`);
 *   - the OFFLINE HEIGHT S (kept until block S+1 is saved, DV-10);
 *   - the snapshot-origin record (AD-8) and the `v2_blocks` tip;
 *   - the backfilled header / commit / validator-set rows of [L, S] and
 *     `backfill_low` (written as they were verified, by
 *     nodus_ss_unit_put_backfill, in their own transaction before the unit).
 * A crash leaves either the old live database or the complete restored one
 * (the rename of `adopt` is the only adoption step): the temporary database
 * is deleted at the next start (`nodus_ss_restore_discard`).
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_UNIT_H
#define NODUS_WITNESS_SS_UNIT_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_cmt_store.h"

#include "dnac/cmt_block.h"
#include "dnac/cmt_state.h"
#include "dnac/cmt_validator_set.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ══ backfill store writes (nodus_witness_cmt_store.c) ═════════════════ */

/** The cmt_state key holding the lowest backfilled height (8 bytes BE). */
#define NSS_BACKFILL_LOW_KEY "ssBackfillLow"

/** Write one VERIFIED backfill row below the block-store base: the BlockMeta
 *  `H:h` (block id, header; block_size and num_txs are 0 — the block itself
 *  is not held), the commit `C:h` and the validator set of h as a FULL row
 *  (`last_height_changed` = h, so no loader replays proposer priorities
 *  from a neighbour, SS-3 handover note). Lowers `backfill_low`. The caller
 *  owns the transaction. @return CMT_OK / CMT_FAULT / CMT_REJECT. */
int nodus_cmt_ss_backfill_put(nodus_cmt_store_t *s, int64_t height,
                              const cmt_block_id_t *block_id,
                              const cmt_header_t *header,
                              const cmt_commit_t *commit,
                              const cmt_validator_set_t *set);

/** The lowest backfilled height; *low = 0 when none. @return CMT_OK/FAULT. */
int nodus_cmt_ss_backfill_low(nodus_cmt_store_t *s, int64_t *low);

/** Delete the backfilled rows whose evidence has expired (DV-13 a): from
 *  `backfill_low` upward, `H:h`, `C:h` and `validatorsKey:h` are deleted
 *  while `nodus_cmt_is_evidence_expired` holds for h, except height 1;
 *  `backfill_low` follows. Called by nodus_cmt_bs_prune_blocks; a no-op
 *  (no write) when no backfill exists. SS-R hook: the retained R1
 *  change-height rows are exempted HERE (see the marked line in the .c). */
int nodus_cmt_ss_backfill_prune(nodus_cmt_store_t *s, const cmt_state_t *state);

/* ══ the durable unit ═════════════════════════════════════════════════ */

typedef enum {
    NSS_UNIT_FAIL_NONE = 0,
    NSS_UNIT_FAIL_AFTER_GENESIS,     /* genesis doc + bundle copied          */
    NSS_UNIT_FAIL_AFTER_BOOTSTRAP,   /* state at S bootstrapped              */
    NSS_UNIT_FAIL_AFTER_SEEN_COMMIT,
    NSS_UNIT_FAIL_AFTER_OFFLINE,     /* offline height S written             */
    NSS_UNIT_FAIL_AFTER_ORIGIN,      /* origin record + v2_blocks tip        */
    NSS_UNIT_FAIL_BEFORE_COMMIT
} nss_unit_fail_t;

typedef struct {
    uint64_t           S;
    uint8_t            snapshot_hash[64];
    uint8_t            app_hash[64];        /* AppHash of header S+1        */
    const cmt_state_t *state;               /* state at S (provider)        */
    const cmt_commit_t *seen_commit;        /* commit of S (provider)       */
    const cmt_header_t *header_s;           /* header S and its block id,   */
    const cmt_block_id_t *block_id_s;       /*   for the v2_blocks tip row  */
    const char        *live_db_path;        /* genesis-only db to copy from */
    nss_unit_fail_t    fail_at;             /* test: abort here             */
} nodus_ss_unit_in_t;

/** Write the unit into `R` in ONE transaction (BEGIN IMMEDIATE .. COMMIT);
 *  any failure, including `fail_at`, rolls everything back and leaves R as
 *  `nodus_ss_restore_finish` returned it. @return 0 / -1. */
int nodus_ss_unit_write(nodus_witness_t *R, const nodus_ss_unit_in_t *in);

/** The `v2_blocks` row of a height whose header was light-verified
 *  (plan §5.4 item 4): block_id = the header hash, prev_block_id = the
 *  header's LastBlockID, vset_hash = ValidatorsHash, global_root = the
 *  AppHash of the NEXT header (`app_hash_after`), epoch from the height; the
 *  columns no header carries (tx_root, domain_updates_root, domains_root,
 *  tx_count) are zero / 0. `first_block`: `height` is the chain's
 *  initial height, whose header carries the reference's empty LastBlockID;
 *  prev_block_id is then 64 zero bytes, as the normal commit path writes
 *  it. INSERT OR REPLACE. @return 0 / -1. */
int nodus_ss_unit_put_v2_block(nodus_witness_t *R, int64_t height,
                               bool first_block,
                               const cmt_header_t *header,
                               const uint8_t app_hash_after[64]);

/** Close R, then rename it over `live_path` (the genesis-only database the
 *  joiner adopted): the live database's -wal / -shm sidecars are removed
 *  first. Atomic: a crash leaves either file. @return 0 / -1. */
int nodus_ss_unit_adopt(const char *restore_path, const char *live_path);

/** Delete a stale restore database and its sidecars (a crashed attempt,
 *  possibly of another S). @return 0 / -1. */
int nodus_ss_restore_discard(const char *restore_path);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_UNIT_H */
