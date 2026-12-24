/**
 * @file nodus_storage_pure.c
 * @brief The storage functions that need no witness database — contract in
 *        nodus_storage_pure.h. The bodies are the ones that stood in
 *        nodus_witness_v2_storage.c and nodus_witness_storage_segment_export.c.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "storage/nodus_storage_pure.h"
#include "witness/nodus_witness_storage_segment.h"

#include "dnac/cmt_block.h"
#include "dnac/ledger_roots_v2.h"   /* DNA_V2_SEGMENT_BLOCKS,
                                    * dna_v2_storage_sample_index */

#include <stdlib.h>
#include <string.h>

#define ST_P          ((uint64_t)DNA_V2_SEGMENT_BLOCKS)

int nodus_storage_eligible_height(const uint64_t *ks, size_t n,
                                  uint64_t position, uint64_t *height_out) {
    if (!ks || !height_out || n == 0) return -1;
    for (size_t i = 1; i < n; i++)
        if (ks[i - 1] >= ks[i]) return -1;
    const uint64_t seg = position / ST_P;
    if (seg >= (uint64_t)n) return -1;
    const uint64_t k = ks[seg];
    if (k == 0 || k > UINT64_MAX / ST_P) return -1;
    *height_out = (k - 1) * ST_P + 1 + position % ST_P;
    return 0;
}

int nodus_storage_in_grace(uint64_t H, uint64_t grace_until) {
    return H < grace_until ? 1 : 0;
}

nodus_stprobe_code_t nodus_seg_probe_sample(const char *dir,
                                            const uint8_t x[64], uint64_t B,
                                            uint64_t h, uint8_t *out,
                                            size_t cap, size_t *off) {
    if (!dir || !x || !out || !off || B == 0 || h == 0)
        return NODUS_STPROBE_REF_FAULT;
    nodus_seg_reader_t *r = NULL;
    int rc = nodus_seg_reader_open(dir, nodus_seg_of_height(h), &r);
    if (rc == 1) return NODUS_STPROBE_REF_NOT_HELD;
    if (rc != 0) return NODUS_STPROBE_REF_FAULT;

    nodus_stprobe_code_t ret = NODUS_STPROBE_REF_FAULT;
    uint8_t *hdr = malloc(NODUS_SEG_HEADER_MAX);
    uint8_t *proto = malloc(NODUS_SEG_PART_PROTO_MAX);
    uint8_t *part = malloc(CMT_BLOCK_PART_SIZE_BYTES);
    uint8_t *proof = malloc(NODUS_STPROBE_PROOF_MAX);
    size_t hl = 0, pl = 0, bl = 0, prl = 0;
    uint32_t n = 0, pi = 0;
    if (!hdr || !proto || !part || !proof) goto done;
    /* the part count first (the index needs it), then the part */
    if (nodus_seg_reader_get(r, h, NULL, NULL, &n, 0, NULL, NULL) != 0)
        goto done;
    if (dna_v2_storage_sample_index(x, B, n, NULL, &pi) != 0) goto done;
    if (nodus_seg_reader_get(r, h, hdr, &hl, &n, pi, proto, &pl) != 0)
        goto done;
    if (nodus_seg_part_split(proto, pl, part, &bl, proof, &prl, NULL) != 0)
        goto done;
    if (nodus_stprobe_sample_put(out, cap, off, hdr, hl, part, bl, proof,
                                 prl) != 0)
        goto done;
    ret = NODUS_STPROBE_OK;
done:
    free(proof);
    free(part);
    free(proto);
    free(hdr);
    nodus_seg_reader_close(r);
    return ret;
}
