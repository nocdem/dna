/**
 * @file nodus_witness_ss_r1mem.h
 * @brief State sync SS-R: an in-memory store of retained change-height light
 *        blocks (encoded, ascending by height) - the examine walk's private
 *        pair store and the tests' store. The node's own retention is
 *        nodus_witness_ss_r1store.h (SQLite). Plan docs/plans/approved/
 *        2026-12-10-statesync.md section 4.3 items 2 and 3.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_R1MEM_H
#define NODUS_WITNESS_SS_R1MEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dnac/cmt_light_block.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct nss_r1_mem nss_r1_mem_t;

/** `block_protocol` is the value Version.Block must equal when a block is
 *  decoded again. NULL on allocation failure. */
nss_r1_mem_t *nss_r1_mem_new(uint64_t block_protocol);
void nss_r1_mem_free(nss_r1_mem_t *m);

/** Store (a copy of the encoding of) `lb`; the same height replaces.
 *  @return CMT_OK / CMT_FAULT. */
int nss_r1_mem_put(nss_r1_mem_t *m, const cmt_light_block_t *lb);

/** The stored block with the greatest height <= `height` into `out`;
 *  `*found` false when none. @return CMT_OK / CMT_FAULT. */
int nss_r1_mem_floor(nss_r1_mem_t *m, int64_t height,
                     cmt_light_block_buf_t *out, bool *found);

/** Number of stored blocks, and the height of the i-th (ascending); 0 for an
 *  index out of range. */
size_t  nss_r1_mem_count(const nss_r1_mem_t *m);
int64_t nss_r1_mem_height_at(const nss_r1_mem_t *m, size_t i);

/** The `pair_put` / `pair_floor` rows of nss_r1_host_t over a store passed as
 *  the host context. */
int nss_r1_mem_put_row(void *ctx, const cmt_light_block_t *lb);
int nss_r1_mem_floor_row(void *ctx, int64_t height,
                         cmt_light_block_buf_t *out, bool *found);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_R1MEM_H */
