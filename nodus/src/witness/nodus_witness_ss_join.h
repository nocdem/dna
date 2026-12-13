/**
 * @file nodus_witness_ss_join.h
 * @brief State sync SS-3 / SS-4 glue for the joiner: the backfill walk's
 *        `emit_row` and `rooted_block_id` host rows written onto the restore
 *        database, and the finishing sequence (durable unit, close, adopt).
 *        Plan docs/plans/approved/2026-12-10-statesync.md §5.3 item 4,
 *        §5.4 items 4, 5, 7, DV-5, DV-9, DV-13.
 *
 * BACKFILL STORE (`nodus_ss_bf_store_*`). The SS-3 walk
 * (nodus_witness_ss_backfill.h) is sans-I/O and calls `emit_row` once per
 * VERIFIED height, from S downwards. Each row is written into the restore
 * database `R` as: the BlockMeta `H:h`, the commit `C:h` and the validator
 * set of h as a full row (nodus_cmt_ss_backfill_put, which lowers
 * `backfill_low`), and the `v2_blocks` row of h with block_id = the header
 * hash and global_root = the AppHash of header h+1 (nodus_ss_unit_put_v2_
 * block; the anchor of the walk is the light-verified header S+1, so the
 * first `app_hash_after` is the trusted AppHash and each later one is the
 * AppHash of the row just written). Writes are grouped in transactions of
 * NSS_BF_BATCH rows; `nodus_ss_bf_store_close` commits or rolls back the
 * open one. `rooted_block_id` answers AD-9: a height whose `v2_blocks` row
 * the decoder already wrote from a rooted segment record has its rooted
 * block id (the walk requires hash(header h) to equal it).
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_JOIN_H
#define NODUS_WITNESS_SS_JOIN_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_ss_backfill.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Rows per transaction of the backfill writes. */
#define NSS_BF_BATCH 512u

typedef struct {
    nodus_witness_t *R;               /* the restore database (borrowed)   */
    nodus_cmt_store_t store;          /* the CometBFT stores on R->db      */
    bool     store_ok;
    bool     txn_open;
    unsigned in_batch;
    uint64_t rows;                    /* rows written                      */
    uint8_t  app_hash_after[64];      /* AppHash of header (next height)   */
    int64_t  initial_height;          /* the genesis document's initial
                                       * height; 0 = unknown (no row is
                                       * then treated as the first block)  */
} nodus_ss_bf_store_t;

/** Open the stores on `R`; `anchor_app_hash` = the trusted AppHash of
 *  header S+1 (the global_root of height S). @return 0 / -1. */
int nodus_ss_bf_store_open(nodus_ss_bf_store_t *s, nodus_witness_t *R,
                           const uint8_t anchor_app_hash[64]);

/** nodus_ss_bf_host_t.emit_row. CMT_OK, or CMT_FAULT (the walk aborts). */
int nodus_ss_bf_store_emit(void *ctx, const nodus_ss_bf_row_t *row);

/** nodus_ss_bf_host_t.rooted_block_id (AD-9). */
int nodus_ss_bf_store_rooted_id(void *ctx, int64_t height,
                                uint8_t out[64], bool *found);

/** End the writes: COMMIT the open batch (`ok` true) or ROLLBACK, release
 *  the stores. @return 0 / -1 (a failed COMMIT). */
int nodus_ss_bf_store_close(nodus_ss_bf_store_t *s, bool ok);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_JOIN_H */
