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

_Static_assert(NODUS_STORAGE_RULE_OLD_LIMIT == DNA_V2_STORAGE_FAIL_LIMIT,
               "the old rule's limit is the shared selector's constant");

int nodus_storage_rule_of(int have_row, uint64_t value,
                          nodus_storage_rule_t *out) {
    if (!out) return -1;
    if (have_row && value >= (uint64_t)NODUS_STORAGE_RULE_LIMIT_MIN &&
        value <= (uint64_t)NODUS_STORAGE_RULE_LIMIT_MAX) {
        out->fail_limit = (uint32_t)value;
        out->paid_in_grace = 1;
    } else {                              /* no row / out of range: old   */
        out->fail_limit = NODUS_STORAGE_RULE_OLD_LIMIT;
        out->paid_in_grace = 0;
    }
    return 0;
}

uint32_t nodus_storage_fail_streak_step(const nodus_storage_rule_t *rule,
                                        uint32_t old, int hold,
                                        int in_grace,
                                        nodus_storage_epoch_t verdict) {
    if (!rule->paid_in_grace) {
        /* the OLD rule — K5 + K5a as before, with the two gates of the
         * old settlement loop folded in: a member in grace, and a
         * NO_EVIDENCE member, are left unchanged whatever their value */
        if (in_grace || verdict == NODUS_ST_EPOCH_NO_EVIDENCE) return old;
        if (hold && verdict == NODUS_ST_EPOCH_OK) return 0;   /* K5a      */
        if (old >= NODUS_STORAGE_RULE_OLD_LIMIT) {            /* K5       */
            if (old >= NODUS_STORAGE_RULE_OLD_RETURN - 1u) return 0u;
            return old + 1u;
        }
        if (!hold) return old;
        return old + 1u;                       /* weight, NOT OK          */
    }
    /* the NEW rule at L = rule->fail_limit (build conditions §2) */
    const uint32_t L = rule->fail_limit;
    const uint32_t park = L + 11u;             /* L <= 72: no wrap        */
    if (verdict == NODUS_ST_EPOCH_NO_EVIDENCE) return old;
    if (hold) {
        if (verdict == NODUS_ST_EPOCH_OK) return 0u;
        /* NOT OK: a counter of 0 in grace stays 0; otherwise STEP */
        if (in_grace && old == 0u) return 0u;
        return old <= park - 1u ? old + 1u : park;
    }
    if (old < L) return old;                   /* nothing to answer for  */
    if (verdict == NODUS_ST_EPOCH_OK)          /* seen (presence)         */
        return old <= park - 1u ? old + 1u : 0u;
    return old <= park - 1u ? old + 1u : park; /* NOT OK: STEP            */
}

int nodus_storage_presence_question(const nodus_storage_rule_t *rule,
                                    uint32_t frozen_counter, size_t n_hold) {
    if (!rule || !rule->paid_in_grace) return 0;     /* the old rule: none */
    return frozen_counter >= rule->fail_limit && n_hold == 0 ? 1 : 0;
}

int nodus_storage_weight_counts(const nodus_storage_rule_t *rule,
                                int in_grace, nodus_storage_epoch_t verdict) {
    if (!in_grace) return 1;
    return rule->paid_in_grace && verdict == NODUS_ST_EPOCH_OK ? 1 : 0;
}

int nodus_storage_grace_gate(const nodus_storage_rule_t *rule, uint64_t H,
                             uint64_t grace_until) {
    return !rule->paid_in_grace && nodus_storage_in_grace(H, grace_until);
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
