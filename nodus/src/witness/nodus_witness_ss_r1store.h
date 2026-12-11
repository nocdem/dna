/**
 * @file nodus_witness_ss_r1store.h
 * @brief State sync SS-R retention (plan docs/plans/approved/2026-12-10-
 *        statesync.md section 4.3 item 3, DV-13 b): the node-local table of
 *        retained change-height light blocks, the loop's retention tick and
 *        the R1 host rows over a database.
 *
 * WHAT IS RETAINED. The light blocks (header, canonical commit, validator
 * set, as the AD-5 codec encodes them) of the initial height and of both
 * blocks (c-1, c) of every height c whose header's ValidatorsHash differs
 * from its predecessor's; at most one per epoch. They are never pruned: the
 * table is the node's own, outside the CometBFT stores, so the reference's
 * prune loops and the validator-set checkpointing are untouched and no
 * reference loader returns anything different. AD-5 serves them below the
 * block-store base (nodus_ss_bf_serve_range).
 *
 * TABLE `cmt_ss_r1(height INTEGER PRIMARY KEY, lb BLOB NOT NULL)`: heights
 * >= 1 are blocks; height 0 holds the scan watermark (8 bytes BE: the last
 * height examined) and height -1 the one-time-fill marker. The table is
 * created only when the node setting state_sync_serve or state_sync_join is
 * on (`nss_r1store_ensure`): a node with both off creates nothing and reads
 * nothing, so its stored data is byte for byte as today's.
 *
 * THE TICK (`nodus_witness_ss_r1_retain_tick`, witness loop). Examines at
 * most NSS_R1_SCAN_BUDGET heights per call, from the watermark up to the tip
 * minus one (the canonical commit of a height exists once its successor is
 * saved), in ONE transaction with the watermark. It never runs inside an
 * open transaction and starts work only when at least NSS_R1_SCAN_MIN new
 * heights exist (a store object over the live connection is allocated per
 * working call). Heights below the block-store base that were never scanned
 * are not recoverable here: the one-time fill is a walk of the R1 object
 * against peers (nodus_witness_ss_r1.h).
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_R1STORE_H
#define NODUS_WITNESS_SS_R1STORE_H

#include <sqlite3.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_ss_r1.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NSS_R1_SCAN_BUDGET  64u    /* heights examined per tick              */
#define NSS_R1_SCAN_MIN      8u    /* new heights before a tick works        */

#define NSS_R1_ROW_SCAN     0      /* the watermark row                       */
#define NSS_R1_ROW_FILL   (-1)     /* the one-time-fill marker row            */

/** CREATE TABLE IF NOT EXISTS. @return 0 / -1. */
int nss_r1store_ensure(sqlite3 *db);

/** INSERT OR REPLACE row `height` (a block `lb` of `len` bytes, or a meta
 *  row). @return 0 / -1. */
int nss_r1store_put(sqlite3 *db, int64_t height, const uint8_t *lb, size_t len);

/** Read row `height` (malloc'd `*lb`, caller frees); `*found` false when
 *  absent or the table does not exist. @return 0 / -1 (a read fault). */
int nss_r1store_get(sqlite3 *db, int64_t height, uint8_t **lb, size_t *len,
                    bool *found);

/** The retained block with the greatest height <= `height` (>= 1): its
 *  height in `*at` and bytes in `*lb`. `*found` false when none. */
int nss_r1store_floor(sqlite3 *db, int64_t height, int64_t *at, uint8_t **lb,
                      size_t *len, bool *found);

/** The least retained height >= max(from, 1); 0 when none or the table does
 *  not exist. Exactly one statement per call. */
int64_t nss_r1store_next(sqlite3 *db, int64_t from);

/** Number of retained blocks (rows with height >= 1); -1 on a fault. */
int64_t nss_r1store_count(sqlite3 *db);

/** The watermark (0 = none). @return 0 / -1. */
int nss_r1store_scan_get(sqlite3 *db, int64_t *w);
int nss_r1store_scan_put(sqlite3 *db, int64_t w);

/* ── R1 host rows over a database ─────────────────────────────────────── */

typedef struct {
    sqlite3 *db;
    uint64_t block_protocol;
} nss_r1store_ctx_t;

/** nss_r1_host_t.pair_put / .pair_floor with ctx = nss_r1store_ctx_t *. The
 *  caller owns the transaction around a run of puts. */
int nss_r1store_put_row(void *ctx, const cmt_light_block_t *lb);
int nss_r1store_floor_row(void *ctx, int64_t height,
                          cmt_light_block_buf_t *out, bool *found);

/** Copy every retained row (height >= 1) of `src` into `dst` (both ensured).
 *  @return the number copied; -1 on a fault. */
int64_t nss_r1store_copy(sqlite3 *src, sqlite3 *dst);

/* ── the loop's retention tick ────────────────────────────────────────── */

/** See the file header. @return 0 (also when there was nothing to do or the
 *  setting is off), -1 on a fault (logged; the next tick retries). */
int nodus_witness_ss_r1_retain_tick(nodus_witness_t *w);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_R1STORE_H */
