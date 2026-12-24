/**
 * @file nodus_storage_pure.h
 * @brief The storage functions a program WITHOUT a witness database needs,
 *        moved unchanged out of nodus_witness_v2_storage.c (the position →
 *        height map) and nodus_witness_storage_segment_export.c (one 0x72
 *        sample read from a held segment file). The second of those files
 *        is in the Linux-only source list (it needs the block store), so a
 *        Windows program could not link the sample function there; the
 *        first compiles on Windows but carries the witness database. This
 *        pair needs neither. The witness calls them through this header
 *        (nodus_witness_v2_storage.h and nodus_witness_storage_segment.h
 *        include it); nothing about their behaviour changed by the move.
 *
 * DETERMINISM: no clock, no locale, no randomness, no unordered result;
 * the same inputs give the same bytes on every platform.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_STORAGE_PURE_H
#define NODUS_STORAGE_PURE_H

#include "witness/nodus_witness_storage_probe.h"   /* nodus_stprobe_code_t */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Position → height within the eligible blocks (pure): the blocks of
 *  ks[0..n) (k strictly ascending) in ascending height; position p is
 *  height (ks[p / P] − 1)·P + 1 + p % P. @return 0 / -1 (out of range,
 *  a non-ascending list, overflow). */
int nodus_storage_eligible_height(const uint64_t *ks, size_t n,
                                  uint64_t position, uint64_t *height_out);

/** 1 iff epoch (H, H+E] is in grace for a member whose grace_until (the
 *  value frozen with storage_set(H), i.e. AFTER the update at H) is
 *  `grace_until`: H < grace_until. Pure. */
int nodus_storage_in_grace(uint64_t H, uint64_t grace_until);

/**
 * One 0x72 SAMPLE for height h from the held segment of h in `dir`:
 * header(h+1) and part index (x mod B, mod the part count — bytes doc §6)
 * with its proof, appended at *off exactly as
 * nodus_stprobe_sample_from_store would. @return NODUS_STPROBE_OK,
 * NODUS_STPROBE_REF_NOT_HELD (the segment is not held here),
 * NODUS_STPROBE_REF_FAULT.
 */
nodus_stprobe_code_t nodus_seg_probe_sample(const char *dir,
                                            const uint8_t x[64], uint64_t B,
                                            uint64_t h, uint8_t *out,
                                            size_t cap, size_t *off);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_STORAGE_PURE_H */
