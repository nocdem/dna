/**
 * @file shared/dnac/ledger_roots_v2.c
 * @brief Ledger V2 Season 2 — tagged state-root hierarchy implementation.
 *
 * The version-3 chain's state root (its global_state_root is the block
 * app_hash — ledger_roots_v2.h ACTIVATION). See ledger_roots_v2.h for the
 * exact tag table, preimages, and Merkle rules.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "ledger_roots_v2.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/hash/qgp_sha3.h"

/* Archive bytes item 1: count = 17280 at the shipped epoch length. P is
 * 24 epochs (ledger_roots_v2.h DNA_V2_SEGMENT_BLOCKS); only a test build
 * that overrides DNAC_EPOCH_LENGTH (the Genesis Protocol short-epoch
 * build) gets another P. A production build whose P is not 17280 does
 * not compile. (A C expression, not #if: an undefined epoch length must
 * fail the build, never skip the check.) */
_Static_assert(DNAC_EPOCH_LENGTH != 720 || DNA_V2_SEGMENT_BLOCKS == 17280u,
               "archive bytes item 1: count = 17280 at E = 720");
_Static_assert(DNA_V2_SEGMENT_BLOCKS > 0u &&
               DNA_V2_SEGMENT_BLOCKS <= 0xFFFFFFFFu,
               "the segment preimage carries count as a u32 (bytes item 1)");

/* All tags are EXACTLY 16 bytes, zero-padded ASCII. */
#define TAG_LEN 16

/* tokenomics-v3 P1 (D-4, S-2): "NDS.SYS.v1" -> "NDS.SYS.v2" — the 8th
 * leg (attendance_root). Root-layout round (K2, 2026-09-25):
 * "NDS.SYS.v2" -> "NDS.SYS.v3" — the epoch_state leg is removed (7
 * legs). Final pre-testnet wipe (W-A): "NDS.SYS.v3" -> "NDS.SYS.v4" —
 * treasury_root appended as the 8th and last leg. A changed preimage is
 * never hashed under the OLD tag. */
static const uint8_t TAG_SYS[TAG_LEN]     = "NDS.SYS.v4\0\0\0\0\0";
/* tokenomics-v3 P2 (P2-8): "NDS.CORE.v1" -> "NDS.CORE.v2" — the 7th leg
 * (accrual_root) changes the composition; "NDS.SUPPLY.v1" ->
 * "NDS.SUPPLY.v2" — the leaf gained reward_pool. A changed preimage is
 * never hashed under the OLD tag. */
static const uint8_t TAG_CORE[TAG_LEN]    = "NDS.CORE.v2\0\0\0\0";
static const uint8_t TAG_GLOBAL[TAG_LEN]  = "NDS.GLOBAL.v1\0\0";
static const uint8_t TAG_SUPPLY[TAG_LEN]  = "NDS.SUPPLY.v2\0\0";
static const uint8_t TAG_TOKLEAF[TAG_LEN] = "NDS.TOKLEAF.v1\0";
static const uint8_t TAG_TOKNODE[TAG_LEN] = "NDS.TOKNODE.v1\0";
/* Root-layout round (K2): TAG_EPOCH "NDS.EPOCH.v2" and TAG_EPNODE
 * "NDS.EPNODE.v2" DELETED with the epoch_state leg — retired, never
 * reused (ledger_roots_v2.h TAG TABLE). */
static const uint8_t TAG_DOMHEAD[TAG_LEN] = "NDS.DOMHEAD.v1\0";
static const uint8_t TAG_DOMNODE[TAG_LEN] = "NDS.DOMNODE.v1\0";
static const uint8_t TAG_VSLEAF[TAG_LEN]  = "NDS.VSLEAF.v1\0\0";
static const uint8_t TAG_VSNODE[TAG_LEN]  = "NDS.VSNODE.v1\0\0";
/* tokenomics-v3 P1 (D-4, S-2) — collision-scanned against every NDS.*
 * tag in the tree before adoption (see the ledger_roots_v2.h "TAG TABLE"
 * comment and the P1 executor report's grep). */
static const uint8_t TAG_ATTEP[TAG_LEN]   = "NDS.ATTEP.v1\0\0\0";
static const uint8_t TAG_ATLEAF[TAG_LEN]  = "NDS.ATLEAF.v1\0\0";
static const uint8_t TAG_ATNODE[TAG_LEN]  = "NDS.ATNODE.v1\0\0";
/* tokenomics-v3 P2 (P2-8) — collision-scanned against every NDS.* tag in
 * the tree before adoption (grep "NDS\.AC", "NDS\.E\.ACC": no other
 * consumer). SELF-CONSISTENT, not externally referenced — the P1 ATTEP
 * precedent (ledger_roots_v2_attendance_oracle.py PROVENANCE). */
static const uint8_t TAG_ACLEAF[TAG_LEN]  = "NDS.ACLEAF.v1\0\0";
static const uint8_t TAG_ACNODE[TAG_LEN]  = "NDS.ACNODE.v1\0\0";
/* Final pre-testnet wipe, W-A (decision
 * 2026-09-28-treasury-pools-and-exact-self-stake.md answer 12, operator
 * "1 ok") — collision-scanned against every NDS.* tag in the tree before
 * adoption (git grep "NDS\.TR", "NDS\.E\.TREAS", "TRLEAF", "TRNODE": no
 * prior use). SELF-CONSISTENT, not externally referenced — proven by an
 * independent oracle KAT, the ACLEAF precedent above. */
/* HF-4 (decision 2026-10-02-onchain-names.md item 18, operator "4 ok";
 * collision scan 2026-10-02: no other "NDS.NM" tag in the tree). */
static const uint8_t TAG_NMLEAF[TAG_LEN]  = "NDS.NMLEAF.v1\0\0";
static const uint8_t TAG_NMNODE[TAG_LEN]  = "NDS.NMNODE.v1\0\0";
static const uint8_t TAG_TRLEAF[TAG_LEN]  = "NDS.TRLEAF.v1\0\0";
static const uint8_t TAG_TRNODE[TAG_LEN]  = "NDS.TRNODE.v1\0\0";
/* Storage reward v1 (decision 2026-10-04-storage-reward-approved.md;
 * bytes doc docs/plans/2026-10-04-storage-reward-bytes.md items 1-6) —
 * collision scan 2026-10-04: `git grep -F` of each tag over the whole
 * tree and every branch, no prior use. SELF-CONSISTENT, not externally
 * referenced — proven by an independent oracle KAT before merge. */
static const uint8_t TAG_SYS_V5[TAG_LEN]   = "NDS.SYS.v5\0\0\0\0\0";
/* Archive reward (decision 2026-10-05-archive-reward-bytes-approved.md;
 * bytes doc docs/plans/2026-10-05-archive-reward-bytes.md items 4-5):
 * "NDS.STOR.v1" (3 legs) and "NDS.STLEAF.v1" (no fail_streak) were
 * replaced before any activation — retired, never reused. */
static const uint8_t TAG_STOR[TAG_LEN]     = "NDS.STOR.v2\0\0\0\0";
static const uint8_t TAG_STLEAF[TAG_LEN]   = "NDS.STLEAF.v2\0\0";
static const uint8_t TAG_STRNODE[TAG_LEN]  = "NDS.STRNODE.v1\0";
static const uint8_t TAG_STSET[TAG_LEN]    = "NDS.STSET.v1\0\0\0";
static const uint8_t TAG_STSLEAF[TAG_LEN]  = "NDS.STSLEAF.v1\0";
static const uint8_t TAG_STSNODE[TAG_LEN]  = "NDS.STSNODE.v1\0";
static const uint8_t TAG_STREP[TAG_LEN]    = "NDS.STREP.v1\0\0\0";
static const uint8_t TAG_STRPNODE[TAG_LEN] = "NDS.STRPNODE.v1";
static const uint8_t TAG_STEXIT[TAG_LEN]   = "NDS.STEXIT.v1\0\0";
/* Archive reward (bytes doc 2026-10-05 items 1-3, §6) — collision scan
 * 2026-10-05: `git grep -E` over the tree (oracle vectors excluded), no
 * prior use. SELF-CONSISTENT; the independent oracle KAT
 * (nodus/tests/vectors/archive_reward_kat.json) is the proof. */
static const uint8_t TAG_STSEG[TAG_LEN]    = "NDS.STSEG.v1\0\0\0\0";
static const uint8_t TAG_STSGLEAF[TAG_LEN] = "NDS.STSGLEAF.v1";
static const uint8_t TAG_STSGNODE[TAG_LEN] = "NDS.STSGNODE.v1";
static const uint8_t TAG_STASGN[TAG_LEN]   = "NDS.STASGN.v1\0\0\0";
static const uint8_t TAG_STSAMP[TAG_LEN]   = "NDS.STSAMP.v1\0\0\0";
/* HF-9 rendezvous score (plan §8.3, AD-5). Collision scan: see the tag
 * table in ledger_roots_v2.h (git grep -nF over the tracked tree and the
 * docs/plans grep, two runs, 0 hits in C code before WP4). The
 * independent oracle is nodus/tests/vectors/hf9_kat_oracle.py. */
static const uint8_t TAG_STHRW[TAG_LEN]    = "NDS.STHRW.v1\0\0\0\0";
/* HF-7 roots (snapshot design §8.9 S1-S8, APPROVED 2026-10-15) —
 * collision scan 2026-10-20: `git grep -nF` of each tag over the tree,
 * found only in the independent oracle and its KAT
 * (nodus/tests/vectors/hf7_root_coverage_*). SELF-CONSISTENT. */
static const uint8_t TAG_BCLEAF[TAG_LEN]    = "NDS.BCLEAF.v1\0\0";
static const uint8_t TAG_BCNODE[TAG_LEN]    = "NDS.BCNODE.v1\0\0";
static const uint8_t TAG_VSTAT[TAG_LEN]     = "NDS.VSTAT.v1\0\0\0";
static const uint8_t TAG_SMLEAF[TAG_LEN]    = "NDS.SMLEAF.v1\0\0";
static const uint8_t TAG_SMNODE[TAG_LEN]    = "NDS.SMNODE.v1\0\0";
static const uint8_t TAG_SYS_V6[TAG_LEN]    = "NDS.SYS.v6\0\0\0\0\0";
static const uint8_t TAG_STSGLEAF2[TAG_LEN] = "NDS.STSGLEAF.v2";
static const uint8_t TAG_DOMHEAD2[TAG_LEN]  = "NDS.DOMHEAD.v2\0";
static const uint8_t TAG_RPLEAF[TAG_LEN]    = "NDS.RPLEAF.v1\0\0";
static const uint8_t TAG_RPNODE[TAG_LEN]    = "NDS.RPNODE.v1\0\0";
static const uint8_t TAG_GLOBAL2[TAG_LEN]   = "NDS.GLOBAL.v2\0\0";
/* HF-9 (plan docs/plans/approved/2026-11-04-hf9.md §6, AD-4; D23 "NDS.CORE.v4"):
 * the three generation-6 composition tags. Collision scan and checked
 * commits: the tag table in ledger_roots_v2.h. SELF-CONSISTENT; the
 * independent oracle is nodus/tests/vectors/hf9_kat_oracle.py. */
static const uint8_t TAG_CORE_V4[TAG_LEN]   = "NDS.CORE.v4\0\0\0\0";
static const uint8_t TAG_SYS_V7[TAG_LEN]    = "NDS.SYS.v7\0\0\0\0\0";
static const uint8_t TAG_STOR_V3[TAG_LEN]   = "NDS.STOR.v3\0\0\0\0";
/* HF-10 WP1 (plan docs/plans/approved/2026-12-04-hf10.md §7.2, §7.3, P-5 /
 * P-14): the SYSTEM composition v8 and the committed-evidence leaf. Collision
 * scan: the tag table in ledger_roots_v2.h (dna_v2_system_root_v8). */
static const uint8_t TAG_SYS_V8[TAG_LEN]    = "NDS.SYS.v8\0\0\0\0\0";
static const uint8_t TAG_SYS_V9[TAG_LEN]    = "NDS.SYS.v9\0\0\0\0\0";
static const uint8_t TAG_EVCOMMIT[TAG_LEN]  = "NDS.EVCOMMIT.v1";
static const uint8_t TAG_SLASHREC[TAG_LEN]  = "NDS.SLASHREC.v1";

static const uint8_t TAG_EMPTY[DNA_V2_EMPTY__COUNT][TAG_LEN] = {
    "NDS.E.VSET.v1\0\0",   /* DNA_V2_EMPTY_VSET     */
    "NDS.E.DOMREG.v1",     /* DNA_V2_EMPTY_DOMREG   */
    "NDS.E.MANIF.v1\0",    /* DNA_V2_EMPTY_MANIFEST */
    "NDS.E.POOLS.v1\0",    /* DNA_V2_EMPTY_POOLS    */
    "NDS.E.CLAIMS.v1",     /* DNA_V2_EMPTY_CLAIMS   */
    "NDS.E.NAMES.v1\0",    /* DNA_V2_EMPTY_NAMES    */
    "NDS.E.TOKENS.v1",     /* DNA_V2_EMPTY_TOKENS   */
    /* "NDS.E.EPOCH.v2" — DELETED, root-layout round K2 */
    "NDS.E.ATTND.v1\0",   /* DNA_V2_EMPTY_ATTENDANCE (P1) */
    "NDS.E.ACCRU.v1\0",    /* DNA_V2_EMPTY_ACCRUAL (P2)    */
    "NDS.E.TREAS.v1\0",    /* DNA_V2_EMPTY_TREASURY (W-A)  */
    "NDS.E.STREG.v1\0",    /* DNA_V2_EMPTY_STORAGE_REG     */
    "NDS.E.STSET.v1\0",    /* DNA_V2_EMPTY_STORAGE_SETS    */
    "NDS.E.STREP.v1\0",    /* DNA_V2_EMPTY_STORAGE_REPORTS */
    "NDS.E.STSEG.v1\0",    /* DNA_V2_EMPTY_STORAGE_SEGS (archive) */
    "NDS.E.BCOPY.v1\0",    /* DNA_V2_EMPTY_BCOPY  (HF-7 §8.9 S1) */
    "NDS.E.STMEM.v1\0",    /* DNA_V2_EMPTY_STMEM  (HF-7 §8.9 S3) */
    "NDS.E.REPLAY.v1",     /* DNA_V2_EMPTY_REPLAY (HF-7 §8.9 S7) */
};

static void put_be32(uint32_t v, uint8_t out[4]) {
    out[0] = (uint8_t)(v >> 24); out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);  out[3] = (uint8_t)v;
}
static void put_be64(uint64_t v, uint8_t out[8]) {
    for (int i = 7; i >= 0; i--) { out[i] = (uint8_t)(v & 0xff); v >>= 8; }
}

int dna_v2_empty_root(dna_v2_empty_kind_t kind, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (int)kind < 0 || kind >= DNA_V2_EMPTY__COUNT) return -1;
    return qgp_sha3_512(TAG_EMPTY[kind], TAG_LEN, out) == 0 ? 0 : -1;
}

int dna_v2_supply_root(uint64_t genesis_supply_raw,
                       uint64_t total_minted_raw,
                       uint64_t total_burned_raw,
                       uint64_t reward_pool_raw,
                       uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out) return -1;
    uint8_t pre[TAG_LEN + 32];
    memcpy(pre, TAG_SUPPLY, TAG_LEN);
    put_be64(genesis_supply_raw, pre + TAG_LEN);
    put_be64(total_minted_raw,   pre + TAG_LEN + 8);
    put_be64(total_burned_raw,   pre + TAG_LEN + 16);
    put_be64(reward_pool_raw,    pre + TAG_LEN + 24);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* Nodus EVM — the EVM generation's supply leaf (contract: ledger_roots_v2.h). */
int dna_v2_supply_root_evm(uint64_t genesis_supply_raw,
                           uint64_t total_minted_raw,
                           uint64_t total_burned_raw,
                           uint64_t reward_pool_raw,
                           uint64_t evm_reserve_raw,
                           uint8_t out[DNA_V2_ROOT_LEN]) {
    static const char tag_src[] = DNA_V2_SUPPLY_TAG_EVM;
    _Static_assert(sizeof(tag_src) - 1 < TAG_LEN,
                   "the EVM supply tag must fit 16 bytes with padding");
    if (!out) return -1;
    uint8_t pre[TAG_LEN + 40];
    memset(pre, 0, TAG_LEN);
    memcpy(pre, tag_src, sizeof(tag_src) - 1);
    put_be64(genesis_supply_raw, pre + TAG_LEN);
    put_be64(total_minted_raw,   pre + TAG_LEN + 8);
    put_be64(total_burned_raw,   pre + TAG_LEN + 16);
    put_be64(reward_pool_raw,    pre + TAG_LEN + 24);
    put_be64(evm_reserve_raw,    pre + TAG_LEN + 32);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── Generic RFC6962-style tree over already-tagged 64-byte leaves ────
 * inner = SHA3-512(node_tag ‖ L ‖ R); odd node PROMOTED (never
 * duplicated); n==1 → the leaf itself. Caller guarantees n >= 1. */
static int tagged_merkle(const uint8_t node_tag[TAG_LEN],
                         uint8_t (*level)[DNA_V2_ROOT_LEN], size_t n,
                         uint8_t out[DNA_V2_ROOT_LEN]) {
    while (n > 1) {
        size_t next = 0;
        for (size_t i = 0; i + 1 < n; i += 2) {
            uint8_t pre[TAG_LEN + 2 * DNA_V2_ROOT_LEN];
            memcpy(pre, node_tag, TAG_LEN);
            memcpy(pre + TAG_LEN, level[i], DNA_V2_ROOT_LEN);
            memcpy(pre + TAG_LEN + DNA_V2_ROOT_LEN, level[i + 1],
                   DNA_V2_ROOT_LEN);
            if (qgp_sha3_512(pre, sizeof(pre), level[next]) != 0) return -1;
            next++;
        }
        if (n & 1) {                       /* promote the unpaired node */
            memcpy(level[next], level[n - 1], DNA_V2_ROOT_LEN);
            next++;
        }
        n = next;
    }
    memcpy(out, level[0], DNA_V2_ROOT_LEN);
    return 0;
}

/* ── token_root ─────────────────────────────────────────────────────── */

int dna_v2_token_leaf_hash(const dna_v2_token_leaf_t *leaf,
                           uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!leaf || !out) return -1;
    if (!leaf->name || !leaf->symbol || !leaf->creator_fp) return -1;
    if (leaf->name_len > DNA_V2_TOKEN_STR_MAX ||
        leaf->symbol_len > DNA_V2_TOKEN_STR_MAX ||
        leaf->creator_fp_len > DNA_V2_TOKEN_STR_MAX)
        return -1;

    size_t pre_len = TAG_LEN + DNA_V2_TOKEN_ID_LEN + 1 + 1 + 8 + 8
                   + 2 + leaf->name_len + 2 + leaf->symbol_len
                   + 2 + leaf->creator_fp_len;
    uint8_t *pre = (uint8_t *)malloc(pre_len);
    if (!pre) return -1;
    uint8_t *p = pre;
    memcpy(p, TAG_TOKLEAF, TAG_LEN);               p += TAG_LEN;
    memcpy(p, leaf->token_id, DNA_V2_TOKEN_ID_LEN); p += DNA_V2_TOKEN_ID_LEN;
    *p++ = leaf->decimals;
    *p++ = leaf->flags;
    put_be64(leaf->supply, p);       p += 8;
    put_be64(leaf->block_height, p); p += 8;
    p[0] = (uint8_t)(leaf->name_len >> 8); p[1] = (uint8_t)leaf->name_len;
    p += 2;
    memcpy(p, leaf->name, leaf->name_len);          p += leaf->name_len;
    p[0] = (uint8_t)(leaf->symbol_len >> 8); p[1] = (uint8_t)leaf->symbol_len;
    p += 2;
    memcpy(p, leaf->symbol, leaf->symbol_len);      p += leaf->symbol_len;
    p[0] = (uint8_t)(leaf->creator_fp_len >> 8);
    p[1] = (uint8_t)leaf->creator_fp_len;
    p += 2;
    memcpy(p, leaf->creator_fp, leaf->creator_fp_len);
    p += leaf->creator_fp_len;

    int rc = qgp_sha3_512(pre, (size_t)(p - pre), out);
    free(pre);
    return rc == 0 ? 0 : -1;
}

int dna_v2_token_root(const dna_v2_token_leaf_t *leaves, size_t n,
                      uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && !leaves)) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_TOKENS, out);

    /* Strictly ascending token_id: rejects duplicates AND any
     * non-canonical order, so no input ordering can influence the root. */
    for (size_t i = 1; i < n; i++) {
        if (memcmp(leaves[i - 1].token_id, leaves[i].token_id,
                   DNA_V2_TOKEN_ID_LEN) >= 0)
            return -1;
    }
    uint8_t (*hashes)[DNA_V2_ROOT_LEN] =
        malloc(n * sizeof(*hashes));
    if (!hashes) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_token_leaf_hash(&leaves[i], hashes[i]) != 0) {
            free(hashes);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_TOKNODE, hashes, n, out);
    free(hashes);
    return rc;
}

/* ── validator_set_root (S3) ────────────────────────────────────────── */

int dna_v2_vset_leaf_hash(uint64_t epoch,
                          const uint8_t snapshot_hash[DNA_V2_ROOT_LEN],
                          uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!snapshot_hash || !out) return -1;
    uint8_t pre[TAG_LEN + 8 + DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_VSLEAF, TAG_LEN);
    put_be64(epoch, pre + TAG_LEN);
    memcpy(pre + TAG_LEN + 8, snapshot_hash, DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_vset_root(const uint64_t *epochs,
                     const uint8_t (*snapshot_hashes)[DNA_V2_ROOT_LEN],
                     size_t n, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && (!epochs || !snapshot_hashes))) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_VSET, out);

    /* Strictly ascending epoch: rejects duplicates AND any non-canonical
     * order, so no input ordering can influence the root. */
    for (size_t i = 1; i < n; i++)
        if (epochs[i - 1] >= epochs[i]) return -1;

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_vset_leaf_hash(epochs[i], snapshot_hashes[i],
                                  level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_VSNODE, level, n, out);
    free(level);
    return rc;
}

/* ── attendance_root (tokenomics-v3 P1, D-4 / S-2) ────────────────────
 * Contract, both layers: ledger_roots_v2.h. */

int dna_v2_attendance_digest(uint64_t epoch_start,
                             const dna_v2_attendance_row_t *rows, size_t n,
                             uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && !rows)) return -1;
    if (n > UINT32_MAX) return -1;
    for (size_t i = 1; i < n; i++)
        if (memcmp(rows[i - 1].voter_id, rows[i].voter_id, 32) >= 0)
            return -1;                    /* strictly ascending, no dups */

    size_t pre_len = (size_t)TAG_LEN + 8 + 4 + n * 48;
    uint8_t *pre = malloc(pre_len);
    if (!pre) return -1;
    size_t off = 0;
    memcpy(pre + off, TAG_ATTEP, TAG_LEN); off += TAG_LEN;
    put_be64(epoch_start, pre + off);      off += 8;
    put_be32((uint32_t)n, pre + off);      off += 4;
    for (size_t i = 0; i < n; i++) {
        memcpy(pre + off, rows[i].voter_id, 32);        off += 32;
        put_be64(rows[i].signed_count, pre + off);      off += 8;
        put_be64(rows[i].last_signed_height, pre + off); off += 8;
    }
    int rc = qgp_sha3_512(pre, pre_len, out) == 0 ? 0 : -1;
    free(pre);
    return rc;
}

int dna_v2_attendance_leaf_hash(uint64_t epoch_start,
                                const uint8_t digest[DNA_V2_ROOT_LEN],
                                uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!digest || !out) return -1;
    uint8_t pre[TAG_LEN + 8 + DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_ATLEAF, TAG_LEN);
    put_be64(epoch_start, pre + TAG_LEN);
    memcpy(pre + TAG_LEN + 8, digest, DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_attendance_root(const uint64_t *epoch_starts,
                           const uint8_t (*digests)[DNA_V2_ROOT_LEN],
                           size_t n, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && (!epoch_starts || !digests))) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_ATTENDANCE, out);
    for (size_t i = 1; i < n; i++)
        if (epoch_starts[i - 1] >= epoch_starts[i]) return -1;

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_attendance_leaf_hash(epoch_starts[i], digests[i],
                                        level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_ATNODE, level, n, out);
    free(level);
    return rc;
}

/* ── accrual_root (tokenomics-v3 P2, P2-8) ────────────────────────────
 * Contract: ledger_roots_v2.h. */

int dna_v2_accrual_leaf_hash(const uint8_t owner_fp[DNA_V2_ROOT_LEN],
                             uint64_t amount,
                             uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!owner_fp || !out) return -1;
    uint8_t pre[TAG_LEN + DNA_V2_ROOT_LEN + 8];
    memcpy(pre, TAG_ACLEAF, TAG_LEN);
    memcpy(pre + TAG_LEN, owner_fp, DNA_V2_ROOT_LEN);
    put_be64(amount, pre + TAG_LEN + DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_accrual_root(const uint8_t (*owner_fps)[DNA_V2_ROOT_LEN],
                        const uint64_t *amounts, size_t n,
                        uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && (!owner_fps || !amounts))) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_ACCRUAL, out);
    /* Strictly ascending owner_fp: rejects duplicates AND any
     * non-canonical order, so no input ordering can influence the root. */
    for (size_t i = 1; i < n; i++)
        if (memcmp(owner_fps[i - 1], owner_fps[i], DNA_V2_ROOT_LEN) >= 0)
            return -1;

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_accrual_leaf_hash(owner_fps[i], amounts[i],
                                     level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_ACNODE, level, n, out);
    free(level);
    return rc;
}

/* ── name_root (HF-4) ─────────────────────────────────────────────────
 * Contract: ledger_roots_v2.h. */

int dna_v2_name_cmp(const uint8_t *a, size_t a_len,
                    const uint8_t *b, size_t b_len) {
    size_t m = a_len < b_len ? a_len : b_len;
    int c = m ? memcmp(a, b, m) : 0;
    if (c != 0) return c;
    if (a_len == b_len) return 0;
    return a_len < b_len ? -1 : 1;
}

int dna_v2_name_leaf_hash(const dna_v2_name_row_t *row,
                          uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!row || !out) return -1;
    if (row->name_len == 0 || row->name_len > DNA_V2_NAME_MAX_LEN) return -1;
    uint8_t pre[TAG_LEN + 1 + DNA_V2_NAME_MAX_LEN + DNA_V2_ROOT_LEN + 8];
    size_t off = 0;
    memcpy(pre, TAG_NMLEAF, TAG_LEN);              off += TAG_LEN;
    pre[off++] = row->name_len;
    memcpy(pre + off, row->name, row->name_len);   off += row->name_len;
    memcpy(pre + off, row->owner, DNA_V2_ROOT_LEN); off += DNA_V2_ROOT_LEN;
    put_be64(row->registered_height, pre + off);   off += 8;
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -1;
}

int dna_v2_names_root(const dna_v2_name_row_t *rows, size_t n,
                      uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && !rows)) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_NAMES, out);
    for (size_t i = 1; i < n; i++)
        if (dna_v2_name_cmp(rows[i - 1].name, rows[i - 1].name_len,
                            rows[i].name, rows[i].name_len) >= 0)
            return -1;                     /* strictly ascending only    */
    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_name_leaf_hash(&rows[i], level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_NMNODE, level, n, out);
    free(level);
    return rc;
}

/* ── treasury_root (final pre-testnet wipe, W-A) ──────────────────────
 * Contract: ledger_roots_v2.h. The accrual leg's exact shape. */

int dna_v2_treasury_leaf_hash(uint32_t pool_id, uint64_t balance,
                              uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out) return -1;
    uint8_t pre[TAG_LEN + 4 + 8];
    memcpy(pre, TAG_TRLEAF, TAG_LEN);
    put_be32(pool_id, pre + TAG_LEN);
    put_be64(balance, pre + TAG_LEN + 4);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_treasury_root(const uint32_t *pool_ids, const uint64_t *balances,
                         size_t n, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && (!pool_ids || !balances))) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_TREASURY, out);
    /* Strictly ascending pool_id: rejects duplicates AND any
     * non-canonical order, so no input ordering can influence the root. */
    for (size_t i = 1; i < n; i++)
        if (pool_ids[i - 1] >= pool_ids[i]) return -1;

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_treasury_leaf_hash(pool_ids[i], balances[i],
                                      level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_TRNODE, level, n, out);
    free(level);
    return rc;
}

/* ── storage_root (storage reward v1) ─────────────────────────────────
 * Contract: ledger_roots_v2.h ("Composition preimages", storage block). */

int dna_v2_storage_node_leaf_hash(const dna_v2_storage_node_row_t *row,
                                  uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!row || !out) return -1;
    if (row->status < DNA_V2_STORAGE_ACTIVE ||
        row->status > DNA_V2_STORAGE_RELEASED)
        return -1;                         /* 0 / unknown: never hashed  */
    /* archive bytes item 4: the v1 preimage + fail_streak(4 BE), then
     * (K9, decision 2026-10-05-storage-reward-is-for-archive.md)
     * grace_until(8 BE), last — 181 bytes */
    uint8_t pre[TAG_LEN + 2 * DNA_V2_ROOT_LEN + 8 + 1 + 8 + 8 + 4 + 8];
    size_t off = 0;
    memcpy(pre + off, TAG_STLEAF, TAG_LEN);              off += TAG_LEN;
    memcpy(pre + off, row->node_fp, DNA_V2_ROOT_LEN);    off += DNA_V2_ROOT_LEN;
    memcpy(pre + off, row->payee_fp, DNA_V2_ROOT_LEN);   off += DNA_V2_ROOT_LEN;
    put_be64(row->bond, pre + off);                      off += 8;
    pre[off++] = row->status;
    put_be64(row->registered_height, pre + off);         off += 8;
    put_be64(row->exit_height, pre + off);               off += 8;
    put_be32(row->fail_streak, pre + off);               off += 4;
    put_be64(row->grace_until, pre + off);               off += 8;
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -1;
}

int dna_v2_storage_registry_root(const dna_v2_storage_node_row_t *rows,
                                 size_t n, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && !rows)) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_STORAGE_REG, out);
    /* Strictly ascending node_fp: rejects duplicates AND any
     * non-canonical order, so no input ordering can influence the root. */
    for (size_t i = 1; i < n; i++)
        if (memcmp(rows[i - 1].node_fp, rows[i].node_fp,
                   DNA_V2_ROOT_LEN) >= 0)
            return -1;

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_storage_node_leaf_hash(&rows[i], level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_STRNODE, level, n, out);
    free(level);
    return rc;
}

int dna_v2_storage_set_hash(uint64_t epoch_start,
                            const uint8_t (*node_fps)[DNA_V2_ROOT_LEN],
                            size_t count, uint8_t out[DNA_V2_ROOT_LEN]) {
    return dna_v2_storage_set_hash_lim(epoch_start, node_fps, count,
                                       DNA_V2_STORAGE_SET_MAX, out);
}

int dna_v2_storage_set_hash_lim(uint64_t epoch_start,
                                const uint8_t (*node_fps)[DNA_V2_ROOT_LEN],
                                size_t count, size_t max_count,
                                uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (count > 0 && !node_fps)) return -1;
    if (max_count > DNA_V2_STORAGE_SET_CAP) return -1;
    if (count > max_count) return -1;
    for (size_t i = 1; i < count; i++)
        if (memcmp(node_fps[i - 1], node_fps[i], DNA_V2_ROOT_LEN) >= 0)
            return -1;                    /* strictly ascending, no dups */

    /* Bounded preimage: 16 + 8 + 4 + max_count × 64 bytes (16412 at the
     * historical 256, 65564 at the generation-6 capacity 1024). */
    size_t pre_len = (size_t)TAG_LEN + 8 + 4 + count * DNA_V2_ROOT_LEN;
    uint8_t *pre = malloc(pre_len);
    if (!pre) return -1;
    size_t off = 0;
    memcpy(pre + off, TAG_STSET, TAG_LEN);  off += TAG_LEN;
    put_be64(epoch_start, pre + off);       off += 8;
    put_be32((uint32_t)count, pre + off);   off += 4;
    for (size_t i = 0; i < count; i++) {
        memcpy(pre + off, node_fps[i], DNA_V2_ROOT_LEN);
        off += DNA_V2_ROOT_LEN;
    }
    int rc = qgp_sha3_512(pre, pre_len, out) == 0 ? 0 : -1;
    free(pre);
    return rc;
}

int dna_v2_storage_sets_leaf_hash(uint64_t epoch_start,
                                  const uint8_t set_hash[DNA_V2_ROOT_LEN],
                                  uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!set_hash || !out) return -1;
    uint8_t pre[TAG_LEN + 8 + DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_STSLEAF, TAG_LEN);
    put_be64(epoch_start, pre + TAG_LEN);
    memcpy(pre + TAG_LEN + 8, set_hash, DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_storage_sets_root(const uint64_t *epoch_starts,
                             const uint8_t (*set_hashes)[DNA_V2_ROOT_LEN],
                             size_t n, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && (!epoch_starts || !set_hashes))) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_STORAGE_SETS, out);
    for (size_t i = 1; i < n; i++)
        if (epoch_starts[i - 1] >= epoch_starts[i]) return -1;

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_storage_sets_leaf_hash(epoch_starts[i], set_hashes[i],
                                          level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_STSNODE, level, n, out);
    free(level);
    return rc;
}

int dna_v2_storage_report_leaf_hash(const dna_v2_storage_report_t *rep,
                                    uint8_t out[DNA_V2_ROOT_LEN]) {
    return dna_v2_storage_report_leaf_hash_lim(rep,
                                               DNA_V2_STORAGE_BITMAP_MAX,
                                               out);
}

int dna_v2_storage_report_leaf_hash_lim(const dna_v2_storage_report_t *rep,
                                        size_t max_bitmap,
                                        uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!rep || !out) return -1;
    if (max_bitmap > DNA_V2_STORAGE_BITMAP_CAP) return -1;
    if (rep->bitmap_len > max_bitmap) return -1;
    uint8_t pre[TAG_LEN + 8 + 4 + DNA_V2_ROOT_LEN + 2
                + DNA_V2_STORAGE_BITMAP_CAP];
    size_t off = 0;
    memcpy(pre + off, TAG_STREP, TAG_LEN);              off += TAG_LEN;
    put_be64(rep->epoch_start, pre + off);              off += 8;
    put_be32(rep->seat, pre + off);                     off += 4;
    memcpy(pre + off, rep->set_hash, DNA_V2_ROOT_LEN);  off += DNA_V2_ROOT_LEN;
    pre[off]     = (uint8_t)(rep->bitmap_len >> 8);
    pre[off + 1] = (uint8_t)rep->bitmap_len;            off += 2;
    memcpy(pre + off, rep->bitmap, rep->bitmap_len);    off += rep->bitmap_len;
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -1;
}

int dna_v2_storage_reports_root(const dna_v2_storage_report_t *reps,
                                size_t n, uint8_t out[DNA_V2_ROOT_LEN]) {
    return dna_v2_storage_reports_root_lim(reps, n,
                                           DNA_V2_STORAGE_BITMAP_MAX, out);
}

int dna_v2_storage_reports_root_lim(const dna_v2_storage_report_t *reps,
                                    size_t n, size_t max_bitmap,
                                    uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && !reps)) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_STORAGE_REPORTS, out);
    /* Strictly ascending (epoch_start, seat), lexicographic: an equal
     * pair (the duplicate (H, seat)) or any descending step rejects. */
    for (size_t i = 1; i < n; i++) {
        const dna_v2_storage_report_t *a = &reps[i - 1], *b = &reps[i];
        if (a->epoch_start > b->epoch_start) return -1;
        if (a->epoch_start == b->epoch_start && a->seat >= b->seat)
            return -1;
    }

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_storage_report_leaf_hash_lim(&reps[i], max_bitmap,
                                                level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_STRPNODE, level, n, out);
    free(level);
    return rc;
}

int dna_v2_storage_root(const uint8_t registry_root[DNA_V2_ROOT_LEN],
                        const uint8_t sets_root[DNA_V2_ROOT_LEN],
                        const uint8_t reports_root[DNA_V2_ROOT_LEN],
                        const uint8_t segments_root[DNA_V2_ROOT_LEN],
                        uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!registry_root || !sets_root || !reports_root || !segments_root ||
        !out)
        return -1;
    /* archive bytes item 5: leg order registry, sets, reports, segments */
    uint8_t pre[TAG_LEN + 4 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_STOR, TAG_LEN);
    memcpy(pre + TAG_LEN, registry_root, DNA_V2_ROOT_LEN);
    memcpy(pre + TAG_LEN + DNA_V2_ROOT_LEN, sets_root, DNA_V2_ROOT_LEN);
    memcpy(pre + TAG_LEN + 2 * DNA_V2_ROOT_LEN, reports_root,
           DNA_V2_ROOT_LEN);
    memcpy(pre + TAG_LEN + 3 * DNA_V2_ROOT_LEN, segments_root,
           DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* HF-9: "NDS.STOR.v3" — the "NDS.STOR.v2" legs in the same order under the
 * new tag. dna_v2_storage_root is untouched. */
int dna_v2_storage_root_v3(const uint8_t registry_root[DNA_V2_ROOT_LEN],
                           const uint8_t sets_root[DNA_V2_ROOT_LEN],
                           const uint8_t reports_root[DNA_V2_ROOT_LEN],
                           const uint8_t segments_root[DNA_V2_ROOT_LEN],
                           uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!registry_root || !sets_root || !reports_root || !segments_root ||
        !out)
        return -1;
    uint8_t pre[TAG_LEN + 4 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_STOR_V3, TAG_LEN);
    memcpy(pre + TAG_LEN, registry_root, DNA_V2_ROOT_LEN);
    memcpy(pre + TAG_LEN + DNA_V2_ROOT_LEN, sets_root, DNA_V2_ROOT_LEN);
    memcpy(pre + TAG_LEN + 2 * DNA_V2_ROOT_LEN, reports_root,
           DNA_V2_ROOT_LEN);
    memcpy(pre + TAG_LEN + 3 * DNA_V2_ROOT_LEN, segments_root,
           DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── archive reward (storage reward v1 rev 4) ──────────────────────────
 * Contract: ledger_roots_v2.h ("Composition preimages", archive block). */

int dna_v2_segment_root(uint64_t k,
                        const uint8_t (*hashes)[DNA_V2_ROOT_LEN],
                        uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!hashes || !out) return -1;
    if (k == 0) return -1;                       /* height 0: no segment */
    if (k > UINT64_MAX / DNA_V2_SEGMENT_BLOCKS) return -1;   /* k·P fits */
    /* tag(16) ‖ k(8) ‖ count(4) ‖ 17280 × 64 = 1,105,948 bytes */
    const size_t pre_len = (size_t)TAG_LEN + 8 + 4 +
                           (size_t)DNA_V2_SEGMENT_BLOCKS * DNA_V2_ROOT_LEN;
    uint8_t *pre = malloc(pre_len);
    if (!pre) return -1;
    size_t off = 0;
    memcpy(pre + off, TAG_STSEG, TAG_LEN);              off += TAG_LEN;
    put_be64(k, pre + off);                             off += 8;
    put_be32(DNA_V2_SEGMENT_BLOCKS, pre + off);         off += 4;
    memcpy(pre + off, hashes,
           (size_t)DNA_V2_SEGMENT_BLOCKS * DNA_V2_ROOT_LEN);
    int rc = qgp_sha3_512(pre, pre_len, out) == 0 ? 0 : -1;
    free(pre);
    return rc;
}

int dna_v2_segment_leaf_hash(uint64_t k,
                             const uint8_t root[DNA_V2_ROOT_LEN],
                             uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!root || !out) return -1;
    uint8_t pre[TAG_LEN + 8 + DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_STSGLEAF, TAG_LEN);
    put_be64(k, pre + TAG_LEN);
    memcpy(pre + TAG_LEN + 8, root, DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_segments_root(const uint64_t *ks,
                         const uint8_t (*roots)[DNA_V2_ROOT_LEN],
                         size_t n, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && (!ks || !roots))) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_STORAGE_SEGS, out);
    for (size_t i = 1; i < n; i++)
        if (ks[i - 1] >= ks[i]) return -1;   /* strictly ascending k     */

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_segment_leaf_hash(ks[i], roots[i], level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_STSGNODE, level, n, out);
    free(level);
    return rc;
}

int dna_v2_segment_assign_key(const uint8_t root[DNA_V2_ROOT_LEN],
                              uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!root || !out) return -1;
    uint8_t pre[TAG_LEN + DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_STASGN, TAG_LEN);
    memcpy(pre + TAG_LEN, root, DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* XOR distance of member i, written to d (64 bytes, big-endian integer:
 * memcmp order IS the unsigned integer order). */
static void seg_distance(const uint8_t a[DNA_V2_ROOT_LEN],
                         const uint8_t fp[DNA_V2_ROOT_LEN],
                         uint8_t d[DNA_V2_ROOT_LEN]) {
    for (size_t b = 0; b < DNA_V2_ROOT_LEN; b++) d[b] = a[b] ^ fp[b];
}

int dna_v2_segment_holders(const uint8_t a_key[DNA_V2_ROOT_LEN],
                           const uint8_t (*node_fps)[DNA_V2_ROOT_LEN],
                           const uint32_t *fail_streaks, size_t n,
                           size_t out_idx[DNA_V2_STORAGE_HOLDERS],
                           size_t *n_out) {
    if (!a_key || !out_idx || !n_out) return -1;
    if (n > 0 && (!node_fps || !fail_streaks)) return -1;
    if (n > DNA_V2_STORAGE_SET_MAX) return -1;
    *n_out = 0;
    /* duplicates: no tie rule exists (bytes item 3 relies on distinct
     * node hashes), so any equal pair refuses — every member, eligible
     * or not, is checked. O(n^2) over n <= 256. */
    for (size_t i = 0; i < n; i++)
        for (size_t j = i + 1; j < n; j++)
            if (memcmp(node_fps[i], node_fps[j], DNA_V2_ROOT_LEN) == 0)
                return -1;

    /* Selection of the R smallest distances by insertion into a sorted
     * array of at most R — the order is a TOTAL order (distinct fps give
     * distinct distances under XOR with one key), so the result does not
     * depend on the input order. */
    uint8_t best_d[DNA_V2_STORAGE_HOLDERS][DNA_V2_ROOT_LEN];
    size_t best_i[DNA_V2_STORAGE_HOLDERS];
    size_t nb = 0;
    for (size_t i = 0; i < n; i++) {
        if (fail_streaks[i] >= DNA_V2_STORAGE_FAIL_LIMIT) continue;
        uint8_t d[DNA_V2_ROOT_LEN];
        seg_distance(a_key, node_fps[i], d);
        size_t pos = nb;
        while (pos > 0 &&
               memcmp(best_d[pos - 1], d, DNA_V2_ROOT_LEN) > 0)
            pos--;
        if (pos >= DNA_V2_STORAGE_HOLDERS) continue;   /* not in the top R */
        size_t last = nb < DNA_V2_STORAGE_HOLDERS ? nb
                                                  : DNA_V2_STORAGE_HOLDERS - 1;
        for (size_t s = last; s > pos; s--) {
            memcpy(best_d[s], best_d[s - 1], DNA_V2_ROOT_LEN);
            best_i[s] = best_i[s - 1];
        }
        memcpy(best_d[pos], d, DNA_V2_ROOT_LEN);
        best_i[pos] = i;
        if (nb < DNA_V2_STORAGE_HOLDERS) nb++;
    }
    for (size_t s = 0; s < nb; s++) out_idx[s] = best_i[s];
    *n_out = nb;
    return 0;
}

int dna_v2_segment_score(const uint8_t a_key[DNA_V2_ROOT_LEN],
                         const uint8_t node_fp[DNA_V2_ROOT_LEN],
                         uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!a_key || !node_fp || !out) return -1;
    uint8_t pre[TAG_LEN + DNA_V2_ROOT_LEN + DNA_V2_ROOT_LEN];   /* 144 */
    memcpy(pre, TAG_STHRW, TAG_LEN);
    memcpy(pre + TAG_LEN, a_key, DNA_V2_ROOT_LEN);              /* object */
    memcpy(pre + TAG_LEN + DNA_V2_ROOT_LEN, node_fp,
           DNA_V2_ROOT_LEN);                                    /* server */
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_hrw_rank_cmp(const uint8_t score_a[DNA_V2_ROOT_LEN],
                        const uint8_t fp_a[DNA_V2_ROOT_LEN],
                        const uint8_t score_b[DNA_V2_ROOT_LEN],
                        const uint8_t fp_b[DNA_V2_ROOT_LEN]) {
    int c = memcmp(score_a, score_b, DNA_V2_ROOT_LEN);
    if (c == 0) c = memcmp(fp_a, fp_b, DNA_V2_ROOT_LEN);
    return c;                       /* higher score, then higher fp, first */
}

int dna_v2_segment_holders_hrw(const uint8_t a_key[DNA_V2_ROOT_LEN],
                               const uint8_t (*node_fps)[DNA_V2_ROOT_LEN],
                               const uint32_t *fail_streaks, size_t n,
                               uint32_t fail_limit, size_t copies,
                               size_t out_idx[DNA_V2_STORAGE_HOLDERS_CAP],
                               size_t *n_out) {
    if (n_out) *n_out = 0;
    if (!a_key || !out_idx || !n_out) return -1;
    if (fail_limit < 1u) return -1;       /* limit 0 would skip everybody */
    if (n > 0 && (!node_fps || !fail_streaks)) return -1;
    if (copies < 1 || copies > DNA_V2_STORAGE_HOLDERS_CAP) return -1;
    if (n > DNA_V2_STORAGE_SET_CAP) return -1;
    /* strict ascent once, O(n): a duplicate or a descending neighbour
     * anywhere in the list — eligible or not — refuses (no tie rule for
     * equal fingerprints; the frozen set's contract is strict ascent) */
    for (size_t i = 1; i < n; i++)
        if (memcmp(node_fps[i - 1], node_fps[i], DNA_V2_ROOT_LEN) >= 0)
            return -1;

    uint8_t best_s[DNA_V2_STORAGE_HOLDERS_CAP][DNA_V2_ROOT_LEN];
    size_t best_i[DNA_V2_STORAGE_HOLDERS_CAP];
    size_t nb = 0;
    for (size_t i = 0; i < n; i++) {
        if (fail_streaks[i] >= fail_limit) continue;
        uint8_t s[DNA_V2_ROOT_LEN];
        if (dna_v2_segment_score(a_key, node_fps[i], s) != 0) return -1;
        /* insertion position among the nb kept (rank order) */
        size_t pos = nb;
        while (pos > 0 &&
               dna_v2_hrw_rank_cmp(s, node_fps[i], best_s[pos - 1],
                                   node_fps[best_i[pos - 1]]) > 0)
            pos--;
        if (pos >= copies) continue;                  /* not in the top R */
        size_t last = nb < copies ? nb : copies - 1;
        for (size_t t = last; t > pos; t--) {
            memcpy(best_s[t], best_s[t - 1], DNA_V2_ROOT_LEN);
            best_i[t] = best_i[t - 1];
        }
        memcpy(best_s[pos], s, DNA_V2_ROOT_LEN);
        best_i[pos] = i;
        if (nb < copies) nb++;
    }
    for (size_t t = 0; t < nb; t++) out_idx[t] = best_i[t];
    *n_out = nb;
    return 0;
}

int dna_v2_storage_sample_x(const uint8_t nonce[DNA_V2_STORAGE_NONCE_LEN],
                            const uint8_t target_fp[DNA_V2_ROOT_LEN],
                            uint32_t i, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!nonce || !target_fp || !out) return -1;
    uint8_t pre[TAG_LEN + DNA_V2_STORAGE_NONCE_LEN + DNA_V2_ROOT_LEN + 4];
    size_t off = 0;
    memcpy(pre + off, TAG_STSAMP, TAG_LEN);           off += TAG_LEN;
    memcpy(pre + off, nonce, DNA_V2_STORAGE_NONCE_LEN);
    off += DNA_V2_STORAGE_NONCE_LEN;
    memcpy(pre + off, target_fp, DNA_V2_ROOT_LEN);    off += DNA_V2_ROOT_LEN;
    put_be32(i, pre + off);                           off += 4;
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -1;
}

int dna_v2_storage_sample_index(const uint8_t x[DNA_V2_ROOT_LEN],
                                uint64_t eligible_blocks,
                                uint32_t parts_total,
                                uint64_t *block_index,
                                uint32_t *part_index) {
    if (!x) return -1;
    if (eligible_blocks == 0 || parts_total == 0) return -1;
    uint64_t b = 0;
    for (int j = 0; j < 8; j++) b = (b << 8) | x[j];
    uint32_t p = ((uint32_t)x[8] << 24) | ((uint32_t)x[9] << 16) |
                 ((uint32_t)x[10] << 8) | (uint32_t)x[11];
    if (block_index) *block_index = b % eligible_blocks;
    if (part_index)  *part_index = p % parts_total;
    return 0;
}

/* The EPGRAD identity pattern (nodus_witness_v2_epoch.c grad_id /
 * grad_nullifier) with its own tag, kind byte and output index. node_fp
 * is SHA3-512(node_pk) as given — no tree-tag prefix. */
int dna_v2_storage_exit_id(const uint8_t chain_id[DNA_CHAIN_ID_LEN],
                           uint64_t release_height,
                           const uint8_t node_fp[DNA_V2_ROOT_LEN],
                           uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!chain_id || !node_fp || !out) return -1;
    /* tag(16) ‖ chain_id(32) ‖ domain(4) ‖ height(8) ‖ node_fp(64) */
    uint8_t pre[TAG_LEN + DNA_CHAIN_ID_LEN + 4 + 8 + DNA_V2_ROOT_LEN];
    size_t off = 0;
    memcpy(pre + off, TAG_STEXIT, TAG_LEN);           off += TAG_LEN;
    memcpy(pre + off, chain_id, DNA_CHAIN_ID_LEN);    off += DNA_CHAIN_ID_LEN;
    put_be32(DNA_DOMAIN_CORE, pre + off);             off += 4;
    put_be64(release_height, pre + off);              off += 8;
    memcpy(pre + off, node_fp, DNA_V2_ROOT_LEN);      off += DNA_V2_ROOT_LEN;
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -1;
}

int dna_v2_storage_exit_nullifier(const uint8_t exit_id[DNA_V2_ROOT_LEN],
                                  uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!exit_id || !out) return -1;
    uint8_t pre[DNA_V2_ROOT_LEN + 1 + 4];
    memcpy(pre, exit_id, DNA_V2_ROOT_LEN);
    pre[DNA_V2_ROOT_LEN] = DNA_V2_STORAGE_EXIT_KIND;
    put_be32(DNA_V2_STORAGE_EXIT_OUT_IDX, pre + DNA_V2_ROOT_LEN + 1);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── DomainHead + domains_root ──────────────────────────────────────── */

int dna_v2_domain_head_encode(const dna_v2_domain_head_t *head,
                              uint8_t out[DNA_V2_DOMHEAD_ENC_LEN]) {
    if (!head || !out) return -1;
    put_be32(head->domain_id, out);
    memcpy(out + 4, head->domain_state_root, DNA_V2_ROOT_LEN);
    put_be64(head->domain_height, out + 68);
    put_be64(head->last_updated_global_height, out + 76);
    put_be32(head->ruleset_version, out + 84);
    out[88] = head->status;
    return 0;
}

int dna_v2_domain_head_hash(const dna_v2_domain_head_t *head,
                            uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!head || !out) return -1;
    uint8_t pre[TAG_LEN + DNA_V2_DOMHEAD_ENC_LEN];
    memcpy(pre, TAG_DOMHEAD, TAG_LEN);
    if (dna_v2_domain_head_encode(head, pre + TAG_LEN) != 0) return -1;
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_domains_root(const dna_v2_domain_head_t *heads, size_t n,
                        uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!heads || !out || n == 0) return -1;   /* SYSTEM mandatory — an
                                                * empty list is an ERROR,
                                                * not an empty tree. */
    if (heads[0].domain_id != DNA_DOMAIN_SYSTEM) return -1;
    for (size_t i = 1; i < n; i++)
        if (heads[i - 1].domain_id >= heads[i].domain_id) return -1;
    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_domain_head_hash(&heads[i], level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_DOMNODE, level, n, out);
    free(level);
    return rc;
}

/* ── Composition ────────────────────────────────────────────────────── */

/* supply_root is a CORE leg, never a SYSTEM leg: native issuance is the
 * DNA_CORE runtime's asset commitment (header ownership note). */
int dna_v2_system_root(const uint8_t validator_root[64],
                       const uint8_t delegation_root[64],
                       const uint8_t chain_config_root[64],
                       const uint8_t validator_set_root[64],
                       const uint8_t domain_registry_root[64],
                       const uint8_t manifest_root[64],
                       const uint8_t attendance_root[64],
                       const uint8_t treasury_root[64],
                       uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!validator_root || !delegation_root ||
        !chain_config_root || !validator_set_root || !domain_registry_root ||
        !manifest_root || !attendance_root || !treasury_root || !out)
        return -1;
    uint8_t pre[TAG_LEN + 8 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_SYS, TAG_LEN);
    /* W-A: treasury_root is the 8th and LAST leg ("NDS.SYS.v4"). */
    const uint8_t *parts[8] = {
        validator_root, delegation_root, chain_config_root,
        validator_set_root, domain_registry_root, manifest_root,
        attendance_root, treasury_root
    };
    for (int i = 0; i < 8; i++)
        memcpy(pre + TAG_LEN + (size_t)i * DNA_V2_ROOT_LEN, parts[i],
               DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* Storage reward v1: "NDS.SYS.v5" — the 8 v4 legs in v4 order, then
 * storage_root. dna_v2_system_root above ("NDS.SYS.v4") is untouched. */
int dna_v2_system_root_v5(const uint8_t validator_root[64],
                          const uint8_t delegation_root[64],
                          const uint8_t chain_config_root[64],
                          const uint8_t validator_set_root[64],
                          const uint8_t domain_registry_root[64],
                          const uint8_t manifest_root[64],
                          const uint8_t attendance_root[64],
                          const uint8_t treasury_root[64],
                          const uint8_t storage_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!validator_root || !delegation_root ||
        !chain_config_root || !validator_set_root || !domain_registry_root ||
        !manifest_root || !attendance_root || !treasury_root ||
        !storage_root || !out)
        return -1;
    uint8_t pre[TAG_LEN + 9 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_SYS_V5, TAG_LEN);
    const uint8_t *parts[9] = {
        validator_root, delegation_root, chain_config_root,
        validator_set_root, domain_registry_root, manifest_root,
        attendance_root, treasury_root, storage_root
    };
    for (int i = 0; i < 9; i++)
        memcpy(pre + TAG_LEN + (size_t)i * DNA_V2_ROOT_LEN, parts[i],
               DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_core_root(const uint8_t utxo_root[64],
                     const uint8_t token_root[64],
                     const uint8_t pools_root[64],
                     const uint8_t claims_root[64],
                     const uint8_t name_root[64],
                     const uint8_t supply_root[64],
                     const uint8_t accrual_root[64],
                     uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!utxo_root || !token_root || !pools_root || !claims_root ||
        !name_root || !supply_root || !accrual_root || !out)
        return -1;
    uint8_t pre[TAG_LEN + 7 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_CORE, TAG_LEN);
    const uint8_t *parts[7] = {
        utxo_root, token_root, pools_root, claims_root, name_root,
        supply_root, accrual_root
    };
    for (int i = 0; i < 7; i++)
        memcpy(pre + TAG_LEN + (size_t)i * DNA_V2_ROOT_LEN, parts[i],
               DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* HF-9: "NDS.CORE.v4" — the seven "NDS.CORE.v2" legs in the same order
 * under the new tag. dna_v2_core_root is untouched. */
int dna_v2_core_root_v4(const uint8_t utxo_root[64],
                        const uint8_t token_root[64],
                        const uint8_t pools_root[64],
                        const uint8_t claims_root[64],
                        const uint8_t name_root[64],
                        const uint8_t supply_root[64],
                        const uint8_t accrual_root[64],
                        uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!utxo_root || !token_root || !pools_root || !claims_root ||
        !name_root || !supply_root || !accrual_root || !out)
        return -1;
    uint8_t pre[TAG_LEN + 7 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_CORE_V4, TAG_LEN);
    const uint8_t *parts[7] = {
        utxo_root, token_root, pools_root, claims_root, name_root,
        supply_root, accrual_root
    };
    for (int i = 0; i < 7; i++)
        memcpy(pre + TAG_LEN + (size_t)i * DNA_V2_ROOT_LEN, parts[i],
               DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_global_root(const uint8_t domains_root[64],
                       uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!domains_root || !out) return -1;
    uint8_t pre[TAG_LEN + DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_GLOBAL, TAG_LEN);
    memcpy(pre + TAG_LEN, domains_root, DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── SYSTEM payload root (S5 genesis cycle break) ───────────────────── */

/* Root-layout round (K2): "NDS.SYSPAYL.v1" (5 legs) -> "NDS.SYSPAYL.v2"
 * (4 legs, the epoch_state leg removed). Final pre-testnet wipe (W-A):
 * "NDS.SYSPAYL.v2" -> "NDS.SYSPAYL.v3" (5 legs, treasury_root appended
 * LAST — the treasury is seeded at genesis). */
static const uint8_t TAG_SYSPAYL[TAG_LEN] = "NDS.SYSPAYL.v3\0";

int dna_v2_system_payload_root(const uint8_t validator_root[64],
                               const uint8_t delegation_root[64],
                               const uint8_t chain_config_root[64],
                               const uint8_t validator_set_root[64],
                               const uint8_t treasury_root[64],
                               uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!validator_root || !delegation_root ||
        !chain_config_root || !validator_set_root || !treasury_root || !out)
        return -1;
    uint8_t pre[TAG_LEN + 5 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_SYSPAYL, TAG_LEN);
    const uint8_t *parts[5] = {
        validator_root, delegation_root, chain_config_root,
        validator_set_root, treasury_root
    };
    for (int i = 0; i < 5; i++)
        memcpy(pre + TAG_LEN + (size_t)i * DNA_V2_ROOT_LEN, parts[i],
               DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── HF-7 roots (snapshot design §8.9 S1-S8) ───────────────────────────
 * Contract: ledger_roots_v2.h ("HF-7 roots"). Pure; no caller in P1a.
 * C3: every range is checked BEFORE encoding — nothing is narrowed or
 * wrapped. C5: strict ascending order is checked, never established. */

/* ── S1 balance-copy leg ─────────────────────────────────────────────── */

int dna_v2_bcopy_leaf_hash(const dna_v2_bcopy_row_t *row,
                           uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!row || !out) return -1;
    if (row->epoch_start > DNA_V2_HF7_U63_MAX) return -1;
    if (row->kind > 1) return -1;                  /* kind ∈ {0, 1}      */
    if (row->amount > DNA_V2_HF7_U63_MAX) return -1;
    /* tag(16) ‖ epoch_start(8) ‖ validator_fp(64) ‖ owner_fp(64) ‖
     * kind(1) ‖ amount(8) = 161 bytes */
    uint8_t pre[TAG_LEN + 8 + 2 * DNA_V2_ROOT_LEN + 1 + 8];
    size_t off = 0;
    memcpy(pre + off, TAG_BCLEAF, TAG_LEN);              off += TAG_LEN;
    put_be64(row->epoch_start, pre + off);               off += 8;
    memcpy(pre + off, row->validator_fp, DNA_V2_ROOT_LEN);
    off += DNA_V2_ROOT_LEN;
    memcpy(pre + off, row->owner_fp, DNA_V2_ROOT_LEN);   off += DNA_V2_ROOT_LEN;
    pre[off++] = (uint8_t)row->kind;
    put_be64(row->amount, pre + off);                    off += 8;
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -1;
}

/* <0 / 0 / >0 over the S1 key (epoch_start, validator_fp, owner_fp,
 * kind), field by field (C5). */
static int bcopy_key_cmp(const dna_v2_bcopy_row_t *a,
                         const dna_v2_bcopy_row_t *b) {
    if (a->epoch_start != b->epoch_start)
        return a->epoch_start < b->epoch_start ? -1 : 1;
    int c = memcmp(a->validator_fp, b->validator_fp, DNA_V2_ROOT_LEN);
    if (c != 0) return c;
    c = memcmp(a->owner_fp, b->owner_fp, DNA_V2_ROOT_LEN);
    if (c != 0) return c;
    if (a->kind != b->kind) return a->kind < b->kind ? -1 : 1;
    return 0;
}

int dna_v2_bcopy_root(const dna_v2_bcopy_row_t *rows, size_t n,
                      uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && !rows)) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_BCOPY, out);
    for (size_t i = 1; i < n; i++)
        if (bcopy_key_cmp(&rows[i - 1], &rows[i]) >= 0)
            return -1;                     /* strictly ascending, no dups */

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_bcopy_leaf_hash(&rows[i], level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_BCNODE, level, n, out);
    free(level);
    return rc;
}

/* ── S2 active-count leg ─────────────────────────────────────────────── */

int dna_v2_vstat_hash(const uint64_t *active_count,
                      uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!active_count || !out) return -1;          /* absent row = ERROR */
    if (*active_count > DNA_V2_HF7_U63_MAX) return -1;
    uint8_t pre[TAG_LEN + 8];
    memcpy(pre, TAG_VSTAT, TAG_LEN);
    put_be64(*active_count, pre + TAG_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── S3 storage-member leg ───────────────────────────────────────────── */

int dna_v2_stmem_leaf_hash(const dna_v2_stmem_row_t *row,
                           uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!row || !out) return -1;
    if (row->epoch_start == 0 || row->epoch_start > DNA_V2_HF7_U63_MAX)
        return -1;                                 /* 1..2^63−1          */
    if (row->fail_streak > UINT32_MAX) return -1;  /* 0..2^32−1          */
    if (row->grace_until > DNA_V2_HF7_U63_MAX) return -1;
    /* tag(16) ‖ epoch_start(8) ‖ node_fp(64) ‖ fail_streak(4) ‖
     * grace_until(8) = 100 bytes */
    uint8_t pre[TAG_LEN + 8 + DNA_V2_ROOT_LEN + 4 + 8];
    size_t off = 0;
    memcpy(pre + off, TAG_SMLEAF, TAG_LEN);              off += TAG_LEN;
    put_be64(row->epoch_start, pre + off);               off += 8;
    memcpy(pre + off, row->node_fp, DNA_V2_ROOT_LEN);    off += DNA_V2_ROOT_LEN;
    put_be32((uint32_t)row->fail_streak, pre + off);     off += 4;
    put_be64(row->grace_until, pre + off);               off += 8;
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -1;
}

int dna_v2_stmem_root(const dna_v2_stmem_row_t *rows, size_t n,
                      uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && !rows)) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_STMEM, out);
    /* Strictly ascending (epoch_start, node_fp): an equal pair or a
     * descending neighbour rejects. */
    for (size_t i = 1; i < n; i++) {
        const dna_v2_stmem_row_t *a = &rows[i - 1], *b = &rows[i];
        if (a->epoch_start > b->epoch_start) return -1;
        if (a->epoch_start == b->epoch_start &&
            memcmp(a->node_fp, b->node_fp, DNA_V2_ROOT_LEN) >= 0)
            return -1;
    }

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_stmem_leaf_hash(&rows[i], level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_SMNODE, level, n, out);
    free(level);
    return rc;
}

/* ── S4 SYSTEM composition v6 ────────────────────────────────────────── */

/* "NDS.SYS.v6" — the nine "NDS.SYS.v5" legs in v5 order, then
 * bcopy_root, vstat, stmem_root. dna_v2_system_root_v5 is untouched. */
int dna_v2_system_root_v6(const uint8_t validator_root[64],
                          const uint8_t delegation_root[64],
                          const uint8_t chain_config_root[64],
                          const uint8_t validator_set_root[64],
                          const uint8_t domain_registry_root[64],
                          const uint8_t manifest_root[64],
                          const uint8_t attendance_root[64],
                          const uint8_t treasury_root[64],
                          const uint8_t storage_root[64],
                          const uint8_t bcopy_root[64],
                          const uint8_t vstat[64],
                          const uint8_t stmem_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!validator_root || !delegation_root ||
        !chain_config_root || !validator_set_root || !domain_registry_root ||
        !manifest_root || !attendance_root || !treasury_root ||
        !storage_root || !bcopy_root || !vstat || !stmem_root || !out)
        return -1;
    uint8_t pre[TAG_LEN + 12 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_SYS_V6, TAG_LEN);
    const uint8_t *parts[12] = {
        validator_root, delegation_root, chain_config_root,
        validator_set_root, domain_registry_root, manifest_root,
        attendance_root, treasury_root, storage_root,
        bcopy_root, vstat, stmem_root
    };
    for (int i = 0; i < 12; i++)
        memcpy(pre + TAG_LEN + (size_t)i * DNA_V2_ROOT_LEN, parts[i],
               DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── HF-9 SYSTEM composition v7 ──────────────────────────────────────── */

/* "NDS.SYS.v7" — the twelve "NDS.SYS.v6" legs in v6 order under the new
 * tag. dna_v2_system_root_v6 is untouched. */
int dna_v2_system_root_v7(const uint8_t validator_root[64],
                          const uint8_t delegation_root[64],
                          const uint8_t chain_config_root[64],
                          const uint8_t validator_set_root[64],
                          const uint8_t domain_registry_root[64],
                          const uint8_t manifest_root[64],
                          const uint8_t attendance_root[64],
                          const uint8_t treasury_root[64],
                          const uint8_t storage_root[64],
                          const uint8_t bcopy_root[64],
                          const uint8_t vstat[64],
                          const uint8_t stmem_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!validator_root || !delegation_root ||
        !chain_config_root || !validator_set_root || !domain_registry_root ||
        !manifest_root || !attendance_root || !treasury_root ||
        !storage_root || !bcopy_root || !vstat || !stmem_root || !out)
        return -1;
    uint8_t pre[TAG_LEN + 12 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_SYS_V7, TAG_LEN);
    const uint8_t *parts[12] = {
        validator_root, delegation_root, chain_config_root,
        validator_set_root, domain_registry_root, manifest_root,
        attendance_root, treasury_root, storage_root,
        bcopy_root, vstat, stmem_root
    };
    for (int i = 0; i < 12; i++)
        memcpy(pre + TAG_LEN + (size_t)i * DNA_V2_ROOT_LEN, parts[i],
               DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── HF-10 SYSTEM composition v8 ─────────────────────────────────────── */

/* "NDS.SYS.v8" — fourteen legs: the twelve "NDS.SYS.v7" positions (legs 1-2
 * the L9 / L10 roots, the chain-config position the L13 root, the rest as
 * v7), then the L11 and L12 roots appended. dna_v2_system_root_v7 is
 * untouched. */
int dna_v2_system_root_v8(const uint8_t validator_root[64],
                          const uint8_t delegation_root[64],
                          const uint8_t chain_config_root[64],
                          const uint8_t validator_set_root[64],
                          const uint8_t domain_registry_root[64],
                          const uint8_t manifest_root[64],
                          const uint8_t attendance_root[64],
                          const uint8_t treasury_root[64],
                          const uint8_t storage_root[64],
                          const uint8_t bcopy_root[64],
                          const uint8_t vstat[64],
                          const uint8_t stmem_root[64],
                          const uint8_t slash_record_root[64],
                          const uint8_t committed_evidence_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!validator_root || !delegation_root ||
        !chain_config_root || !validator_set_root || !domain_registry_root ||
        !manifest_root || !attendance_root || !treasury_root ||
        !storage_root || !bcopy_root || !vstat || !stmem_root ||
        !slash_record_root || !committed_evidence_root || !out)
        return -1;
    uint8_t pre[TAG_LEN + 14 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_SYS_V8, TAG_LEN);
    const uint8_t *parts[14] = {
        validator_root, delegation_root, chain_config_root,
        validator_set_root, domain_registry_root, manifest_root,
        attendance_root, treasury_root, storage_root,
        bcopy_root, vstat, stmem_root,
        slash_record_root, committed_evidence_root
    };
    for (int i = 0; i < 14; i++)
        memcpy(pre + TAG_LEN + (size_t)i * DNA_V2_ROOT_LEN, parts[i],
               DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── HF-11 SYSTEM composition v9 ─────────────────────────────────────── */

/* "NDS.SYS.v9" — sixteen legs: the fourteen "NDS.SYS.v8" positions, then
 * the L14 governance-proposal root and the L15 governance-vote root
 * appended (the v7 -> v8 rule: same constructor, same tag family, the new
 * legs after the last). dna_v2_system_root_v8 is untouched. */
int dna_v2_system_root_v9(const uint8_t validator_root[64],
                          const uint8_t delegation_root[64],
                          const uint8_t chain_config_root[64],
                          const uint8_t validator_set_root[64],
                          const uint8_t domain_registry_root[64],
                          const uint8_t manifest_root[64],
                          const uint8_t attendance_root[64],
                          const uint8_t treasury_root[64],
                          const uint8_t storage_root[64],
                          const uint8_t bcopy_root[64],
                          const uint8_t vstat[64],
                          const uint8_t stmem_root[64],
                          const uint8_t slash_record_root[64],
                          const uint8_t committed_evidence_root[64],
                          const uint8_t gov_proposal_root[64],
                          const uint8_t gov_vote_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!validator_root || !delegation_root ||
        !chain_config_root || !validator_set_root || !domain_registry_root ||
        !manifest_root || !attendance_root || !treasury_root ||
        !storage_root || !bcopy_root || !vstat || !stmem_root ||
        !slash_record_root || !committed_evidence_root ||
        !gov_proposal_root || !gov_vote_root || !out)
        return -1;
    uint8_t pre[TAG_LEN + 16 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_SYS_V9, TAG_LEN);
    const uint8_t *parts[16] = {
        validator_root, delegation_root, chain_config_root,
        validator_set_root, domain_registry_root, manifest_root,
        attendance_root, treasury_root, storage_root,
        bcopy_root, vstat, stmem_root,
        slash_record_root, committed_evidence_root,
        gov_proposal_root, gov_vote_root
    };
    for (int i = 0; i < 16; i++)
        memcpy(pre + TAG_LEN + (size_t)i * DNA_V2_ROOT_LEN, parts[i],
               DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* HF-10 committed-evidence leaf (L12): the INNER hash, see the header. */
int dna_v2_evcommit_leaf_hash(const uint8_t hash[DNA_V2_ROOT_LEN],
                              uint64_t evidence_height,
                              uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!hash || !out) return -1;
    uint8_t pre[TAG_LEN + DNA_V2_ROOT_LEN + 8];
    memcpy(pre, TAG_EVCOMMIT, TAG_LEN);
    memcpy(pre + TAG_LEN, hash, DNA_V2_ROOT_LEN);
    put_be64(evidence_height, pre + TAG_LEN + DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_slashrec_leaf_hash(const uint8_t validator_id[DNA_V2_ROOT_LEN],
                              uint8_t kind, uint64_t infraction_height,
                              uint64_t evidence_block, uint64_t cut_boundary,
                              uint64_t q, uint8_t status, uint8_t cut_source,
                              uint64_t cut_amount,
                              uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!validator_id || !out) return -1;
    if ((kind != 1 && kind != 2) || (status != 1 && status != 2) ||
        cut_source > 2)
        return -1;
    /* tag(16) ‖ vid(64) ‖ kind(1) ‖ 4 × BE8 ‖ status(1) ‖ cut_source(1) ‖
     * cut_amount BE8 = 123 bytes, the plan §6.2 column order */
    uint8_t pre[TAG_LEN + DNA_V2_ROOT_LEN + 1 + 4 * 8 + 1 + 1 + 8];
    size_t  o = 0;
    memcpy(pre, TAG_SLASHREC, TAG_LEN);                 o += TAG_LEN;
    memcpy(pre + o, validator_id, DNA_V2_ROOT_LEN);     o += DNA_V2_ROOT_LEN;
    pre[o++] = kind;
    put_be64(infraction_height, pre + o);               o += 8;
    put_be64(evidence_block, pre + o);                  o += 8;
    put_be64(cut_boundary, pre + o);                    o += 8;
    put_be64(q, pre + o);                               o += 8;
    pre[o++] = status;
    pre[o++] = cut_source;
    put_be64(cut_amount, pre + o);                      o += 8;
    if (o != sizeof(pre)) return -1;
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── S5 segment leaf v2 ──────────────────────────────────────────────── */

int dna_v2_segment_leaf_hash_v2(uint64_t k,
                                const uint8_t root[DNA_V2_ROOT_LEN],
                                uint64_t published_height,
                                uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!root || !out) return -1;
    if (k == 0 || k > DNA_V2_HF7_U63_MAX) return -1;            /* 1..2^63−1 */
    if (published_height == 0 || published_height > DNA_V2_HF7_U63_MAX)
        return -1;                                              /* 1..2^63−1 */
    /* tag(16) ‖ k(8) ‖ Root(k)(64) ‖ published_height(8) = 96 bytes */
    uint8_t pre[TAG_LEN + 8 + DNA_V2_ROOT_LEN + 8];
    memcpy(pre, TAG_STSGLEAF2, TAG_LEN);
    put_be64(k, pre + TAG_LEN);
    memcpy(pre + TAG_LEN + 8, root, DNA_V2_ROOT_LEN);
    put_be64(published_height, pre + TAG_LEN + 8 + DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── the chain-config history leaf (contract: ledger_roots_v2.h) ──────── */

int dna_v2_chain_config_leaf_hash(uint8_t param_id, uint64_t new_value,
                                  uint64_t effective_block,
                                  uint64_t commit_block,
                                  uint64_t proposal_nonce,
                                  uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out) return -1;
    uint8_t pre[1 + 1 + 8 * 4];
    pre[0] = 0x00;                                /* leaf prefix          */
    pre[1] = param_id;
    put_be64(new_value,       pre + 2);
    put_be64(effective_block, pre + 10);
    put_be64(commit_block,    pre + 18);
    put_be64(proposal_nonce,  pre + 26);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_segments_root_v2(const uint64_t *ks,
                            const uint8_t (*roots)[DNA_V2_ROOT_LEN],
                            const uint64_t *published_heights,
                            size_t n, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && (!ks || !roots || !published_heights))) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_STORAGE_SEGS, out);
    for (size_t i = 1; i < n; i++)
        if (ks[i - 1] >= ks[i]) return -1;   /* strictly ascending k     */

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_segment_leaf_hash_v2(ks[i], roots[i],
                                        published_heights[i],
                                        level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_STSGNODE, level, n, out);   /* UNCHANGED */
    free(level);
    return rc;
}

/* ── S6 DomainHead v2 ────────────────────────────────────────────────── */

int dna_v2_domain_head_hash_v2(const dna_v2_domain_head_t *head,
                               const uint8_t last_upd_hash[DNA_V2_ROOT_LEN],
                               uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!head || !last_upd_hash || !out) return -1;
    /* tag(16) ‖ enc89 ‖ last_upd_hash(64) = 169 bytes */
    uint8_t pre[TAG_LEN + DNA_V2_DOMHEAD_ENC_LEN + DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_DOMHEAD2, TAG_LEN);
    if (dna_v2_domain_head_encode(head, pre + TAG_LEN) != 0) return -1;
    memcpy(pre + TAG_LEN + DNA_V2_DOMHEAD_ENC_LEN, last_upd_hash,
           DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_domains_root_v2(const dna_v2_domain_head_t *heads,
                           const uint8_t (*last_upd_hashes)[DNA_V2_ROOT_LEN],
                           size_t n, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!heads || !last_upd_hashes || !out || n == 0)
        return -1;                         /* SYSTEM mandatory — an empty
                                            * list is an ERROR, not an
                                            * empty tree. */
    if (heads[0].domain_id != DNA_DOMAIN_SYSTEM) return -1;
    for (size_t i = 1; i < n; i++)
        if (heads[i - 1].domain_id >= heads[i].domain_id) return -1;
    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    for (size_t i = 0; i < n; i++) {
        if (dna_v2_domain_head_hash_v2(&heads[i], last_upd_hashes[i],
                                       level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_DOMNODE, level, n, out);    /* UNCHANGED */
    free(level);
    return rc;
}

/* ── S7 replay leg ───────────────────────────────────────────────────── */

int dna_v2_replay_leaf_hash(const dna_v2_replay_row_t *row,
                            uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!row || !out) return -1;
    if (row->expiry_height == 0) return -1;        /* 1..2^64−1          */
    /* tag(16) ‖ tx_id(64) ‖ intent_id(64) ‖ expiry_height(8) = 152 */
    uint8_t pre[TAG_LEN + 2 * DNA_V2_ROOT_LEN + 8];
    memcpy(pre, TAG_RPLEAF, TAG_LEN);
    memcpy(pre + TAG_LEN, row->tx_id, DNA_V2_ROOT_LEN);
    memcpy(pre + TAG_LEN + DNA_V2_ROOT_LEN, row->intent_id, DNA_V2_ROOT_LEN);
    put_be64(row->expiry_height, pre + TAG_LEN + 2 * DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

static int id64_cmp(const void *a, const void *b) {
    return memcmp(a, b, DNA_V2_ROOT_LEN);
}

int dna_v2_replay_root(const dna_v2_replay_row_t *rows, size_t n,
                       uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!out || (n > 0 && !rows)) return -1;
    if (n == 0)
        return dna_v2_empty_root(DNA_V2_EMPTY_REPLAY, out);
    /* Key tx_id: strictly ascending (an equal tx_id is the duplicate
     * key, a descending neighbour the unsorted key). */
    for (size_t i = 1; i < n; i++)
        if (memcmp(rows[i - 1].tx_id, rows[i].tx_id, DNA_V2_ROOT_LEN) >= 0)
            return -1;

    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    /* intent_id unique across the set: a sorted COPY, then neighbours.
     * Only equality is read from the sorted copy, and equal keys are
     * byte-identical, so the sort's tie order cannot change the answer.
     * O(n log n), bounded by n; the copy reuses `level` before the
     * leaves overwrite it. */
    for (size_t i = 0; i < n; i++)
        memcpy(level[i], rows[i].intent_id, DNA_V2_ROOT_LEN);
    qsort(level, n, sizeof(*level), id64_cmp);
    for (size_t i = 1; i < n; i++) {
        if (memcmp(level[i - 1], level[i], DNA_V2_ROOT_LEN) == 0) {
            free(level);
            return -1;                     /* repeated intent_id         */
        }
    }

    for (size_t i = 0; i < n; i++) {
        if (dna_v2_replay_leaf_hash(&rows[i], level[i]) != 0) {
            free(level);
            return -1;
        }
    }
    int rc = tagged_merkle(TAG_RPNODE, level, n, out);
    free(level);
    return rc;
}

/* ── S8 GLOBAL composition v2 ────────────────────────────────────────── */

int dna_v2_global_root_v2(const uint8_t domains_root[64],
                          const uint8_t replay_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!domains_root || !replay_root || !out) return -1;
    uint8_t pre[TAG_LEN + 2 * DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_GLOBAL2, TAG_LEN);
    memcpy(pre + TAG_LEN, domains_root, DNA_V2_ROOT_LEN);
    memcpy(pre + TAG_LEN + DNA_V2_ROOT_LEN, replay_root, DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

/* ── HF-9 WP6 — the composition proof (contract: ledger_roots_v2.h) ──────
 * Plan docs/plans/approved/2026-11-04-hf9.md §10.3 (AD-10), Kurultay 55
 * A13 / F-26 / F-27 / F-28. Every preimage below is the one the composition
 * functions above hash (dna_v2_core_root_v4, dna_v2_storage_root_v3,
 * dna_v2_system_root_v7, dna_v2_domain_head_hash_v2, dna_v2_domains_root_v2,
 * dna_v2_global_root_v2): the same tag, the same leg order. */

/* The tagged Merkle sibling path (the tree of tagged_merkle above: pairs
 * (0,1), (2,3) ...; the unpaired last node of an odd level is PROMOTED). */
int dna_v2_merkle_path(const uint8_t node_tag[16],
                       const uint8_t (*leaves)[DNA_V2_ROOT_LEN], size_t n,
                       size_t i, uint8_t (*sib)[DNA_V2_ROOT_LEN],
                       size_t sib_cap, size_t *n_sib,
                       uint8_t root_out[DNA_V2_ROOT_LEN]) {
    if (!node_tag || !leaves || !n_sib || n == 0 || i >= n ||
        (sib_cap > 0 && !sib))
        return -1;
    *n_sib = 0;
    if (n > SIZE_MAX / DNA_V2_ROOT_LEN) return -1;
    uint8_t (*level)[DNA_V2_ROOT_LEN] = malloc(n * sizeof(*level));
    if (!level) return -1;
    memcpy(level, leaves, n * DNA_V2_ROOT_LEN);

    size_t cnt = n, idx = i, used = 0;
    int rc = -1;
    while (cnt > 1) {
        if ((idx & 1) == 0) {
            if (idx + 1 < cnt) {                     /* right partner       */
                if (used >= sib_cap) goto done;
                memcpy(sib[used++], level[idx + 1], DNA_V2_ROOT_LEN);
            }                                        /* else: promoted      */
        } else {                                     /* left partner        */
            if (used >= sib_cap) goto done;
            memcpy(sib[used++], level[idx - 1], DNA_V2_ROOT_LEN);
        }
        size_t next = 0;
        for (size_t j = 0; j + 1 < cnt; j += 2) {
            uint8_t pre[TAG_LEN + 2 * DNA_V2_ROOT_LEN];
            memcpy(pre, node_tag, TAG_LEN);
            memcpy(pre + TAG_LEN, level[j], DNA_V2_ROOT_LEN);
            memcpy(pre + TAG_LEN + DNA_V2_ROOT_LEN, level[j + 1],
                   DNA_V2_ROOT_LEN);
            if (qgp_sha3_512(pre, sizeof(pre), level[next]) != 0) goto done;
            next++;
        }
        if (cnt & 1) {
            memcpy(level[next], level[cnt - 1], DNA_V2_ROOT_LEN);
            next++;
        }
        cnt = next;
        idx >>= 1;
    }
    if (root_out) memcpy(root_out, level[0], DNA_V2_ROOT_LEN);
    *n_sib = used;
    rc = 0;
done:
    free(level);
    return rc;
}

/* The MERKLE step rule (plan §10.3, F-27), written level by level. */
int dna_v2_merkle_apply(const uint8_t node_tag[16],
                        const uint8_t leaf[DNA_V2_ROOT_LEN], uint64_t n,
                        uint64_t i, const uint8_t (*sib)[DNA_V2_ROOT_LEN],
                        size_t n_sib, uint8_t out[DNA_V2_ROOT_LEN]) {
    if (!node_tag || !leaf || !out || (n_sib > 0 && !sib) || n == 0 ||
        i >= n || n_sib > DNA_V2_PROOF_SIB_MAX)
        return -1;
    uint8_t x[DNA_V2_ROOT_LEN];
    memcpy(x, leaf, DNA_V2_ROOT_LEN);
    uint64_t cn = n, ci = i;
    size_t used = 0;
    while (cn > 1) {
        uint8_t pre[TAG_LEN + 2 * DNA_V2_ROOT_LEN];
        memcpy(pre, node_tag, TAG_LEN);
        if ((ci & 1) == 0) {
            if (ci + 1 < cn) {                       /* i even, partner right */
                if (used >= n_sib) return -1;
                memcpy(pre + TAG_LEN, x, DNA_V2_ROOT_LEN);
                memcpy(pre + TAG_LEN + DNA_V2_ROOT_LEN, sib[used++],
                       DNA_V2_ROOT_LEN);
                if (qgp_sha3_512(pre, sizeof(pre), x) != 0) return -1;
            }                                        /* i = n - 1, n odd: x kept */
        } else {                                     /* i odd, partner left   */
            if (used >= n_sib) return -1;
            memcpy(pre + TAG_LEN, sib[used++], DNA_V2_ROOT_LEN);
            memcpy(pre + TAG_LEN + DNA_V2_ROOT_LEN, x, DNA_V2_ROOT_LEN);
            if (qgp_sha3_512(pre, sizeof(pre), x) != 0) return -1;
        }
        cn = (cn >> 1) + (cn & 1);                   /* ceil(n / 2)           */
        ci >>= 1;                                    /* floor(i / 2)          */
    }
    if (used != n_sib) return -1;                    /* exact sibling count   */
    memcpy(out, x, DNA_V2_ROOT_LEN);
    return 0;
}

/* The compiled contract: the step sequence of each leg (plan §10.3). */
enum { CPSRC_CORE = 1, CPSRC_STOR, CPSRC_SYS, CPSRC_GLOBAL };

typedef struct {
    uint32_t       kind;     /* DNA_V2_PROOF_STEP_*                         */
    const uint8_t *tag;      /* COMPOSE, MERKLE                             */
    uint32_t       src;      /* COMPOSE: CPSRC_*                            */
    uint32_t       n_legs;   /* COMPOSE                                     */
    uint32_t       pos;      /* COMPOSE                                     */
} cp_spec_t;

#define CP_CORE(p) { DNA_V2_PROOF_STEP_COMPOSE, TAG_CORE_V4, CPSRC_CORE, 7,  p }
#define CP_STOR(p) { DNA_V2_PROOF_STEP_COMPOSE, TAG_STOR_V3, CPSRC_STOR, 4,  p }
#define CP_SYS(p)  { DNA_V2_PROOF_STEP_COMPOSE, TAG_SYS_V7,  CPSRC_SYS,  12, p }
/* HF-10: the generation-7 SYSTEM composition, 14 legs */
#define CP_SYS8(p) { DNA_V2_PROOF_STEP_COMPOSE, TAG_SYS_V8,  CPSRC_SYS,  14, p }
/* HF-11: the generation-8 SYSTEM composition, 16 legs */
#define CP_SYS9(p) { DNA_V2_PROOF_STEP_COMPOSE, TAG_SYS_V9,  CPSRC_SYS,  16, p }
#define CP_HEAD    { DNA_V2_PROOF_STEP_HEAD,    NULL,        0,          0,  0 }
#define CP_MERKLE  { DNA_V2_PROOF_STEP_MERKLE,  TAG_DOMNODE, 0,          0,  0 }
#define CP_GLOBAL  { DNA_V2_PROOF_STEP_COMPOSE, TAG_GLOBAL2, CPSRC_GLOBAL, 2, 0 }

typedef struct {
    size_t    n;
    uint32_t  domain;        /* the HEAD step's domain id                   */
    cp_spec_t s[DNA_V2_PROOF_STEPS_MAX];
} cp_seq_t;

static const cp_seq_t CP_SEQ[9] = {
    [1] = { 4, DNA_DOMAIN_CORE,   { CP_CORE(0), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [2] = { 4, DNA_DOMAIN_CORE,   { CP_CORE(1), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [3] = { 4, DNA_DOMAIN_CORE,   { CP_CORE(3), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [4] = { 4, DNA_DOMAIN_CORE,   { CP_CORE(4), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [5] = { 5, DNA_DOMAIN_SYSTEM, { CP_STOR(0), CP_SYS(8), CP_HEAD, CP_MERKLE,
                                    CP_GLOBAL } },
    [6] = { 5, DNA_DOMAIN_SYSTEM, { CP_STOR(3), CP_SYS(8), CP_HEAD, CP_MERKLE,
                                    CP_GLOBAL } },
    [7] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS(3), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [8] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS(6), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
};

/* HF-10 (plan §7.3): the sequences of generation 7. Legs 1-4 (CORE) and the
 * STOR step of legs 5 / 6 are the generation-6 ones; every SYSTEM
 * composition is "NDS.SYS.v8" (14 legs, positions of dna_v2_system_root_v8:
 * validator 0, delegation 1, chain_config 2, validator_set 3, storage 8,
 * attendance 6, slash_record 12, committed_evidence 13). */
static const cp_seq_t CP_SEQ8[14] = {
    [1]  = { 4, DNA_DOMAIN_CORE,   { CP_CORE(0), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [2]  = { 4, DNA_DOMAIN_CORE,   { CP_CORE(1), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [3]  = { 4, DNA_DOMAIN_CORE,   { CP_CORE(3), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [4]  = { 4, DNA_DOMAIN_CORE,   { CP_CORE(4), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [5]  = { 5, DNA_DOMAIN_SYSTEM, { CP_STOR(0), CP_SYS8(8), CP_HEAD,
                                     CP_MERKLE, CP_GLOBAL } },
    [6]  = { 5, DNA_DOMAIN_SYSTEM, { CP_STOR(3), CP_SYS8(8), CP_HEAD,
                                     CP_MERKLE, CP_GLOBAL } },
    [7]  = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS8(3), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [8]  = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS8(6), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [9]  = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS8(0), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [10] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS8(1), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [11] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS8(12), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [12] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS8(13), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [13] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS8(2), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
};

/* HF-11: the sequences of generation 8. The SYSTEM composition is
 * "NDS.SYS.v9" (16 legs: the v8 positions, then the L14 proposal root at 14
 * and the L15 vote root at 15); legs 14 and 15 are the new proofs. */
static const cp_seq_t CP_SEQ9[16] = {
    [1]  = { 4, DNA_DOMAIN_CORE,   { CP_CORE(0), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [2]  = { 4, DNA_DOMAIN_CORE,   { CP_CORE(1), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [3]  = { 4, DNA_DOMAIN_CORE,   { CP_CORE(3), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [4]  = { 4, DNA_DOMAIN_CORE,   { CP_CORE(4), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [5]  = { 5, DNA_DOMAIN_SYSTEM, { CP_STOR(0), CP_SYS9(8), CP_HEAD,
                                     CP_MERKLE, CP_GLOBAL } },
    [6]  = { 5, DNA_DOMAIN_SYSTEM, { CP_STOR(3), CP_SYS9(8), CP_HEAD,
                                     CP_MERKLE, CP_GLOBAL } },
    [7]  = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS9(3), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [8]  = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS9(6), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [9]  = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS9(0), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [10] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS9(1), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [11] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS9(12), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [12] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS9(13), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [13] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS9(2), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [14] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS9(14), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
    [15] = { 4, DNA_DOMAIN_SYSTEM, { CP_SYS9(15), CP_HEAD, CP_MERKLE, CP_GLOBAL } },
};

/* the compiled sequence of `leg` for the SYSTEM composition in force
 * (`comp` 0 = v7, 1 = v8, 2 = v9), or NULL for a leg outside the
 * generation's range (1..8 below the SLASH generation, 1..13 from it,
 * 1..15 from the GOV generation) */
static const cp_seq_t *cp_seq_of(int leg, int comp) {
    if (comp == 2) return (leg >= 1 && leg <= 15) ? &CP_SEQ9[leg] : NULL;
    if (comp == 1) return (leg >= 1 && leg <= 13) ? &CP_SEQ8[leg] : NULL;
    return (leg >= 1 && leg <= 8) ? &CP_SEQ[leg] : NULL;
}

static int cp_compose_hash(const uint8_t *tag,
                           const uint8_t (*legs)[DNA_V2_ROOT_LEN], size_t n,
                           uint8_t out[DNA_V2_ROOT_LEN]) {
    uint8_t pre[TAG_LEN + DNA_V2_PROOF_LEGS_MAX * DNA_V2_ROOT_LEN];
    if (n == 0 || n > DNA_V2_PROOF_LEGS_MAX) return -1;
    memcpy(pre, tag, TAG_LEN);
    for (size_t k = 0; k < n; k++)
        memcpy(pre + TAG_LEN + k * DNA_V2_ROOT_LEN, legs[k], DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, TAG_LEN + n * DNA_V2_ROOT_LEN, out) == 0 ? 0 : -1;
}

/* x := SHA3-512("NDS.DOMHEAD.v2" ‖ head ‖ luh), dna_v2_domain_head_hash_v2's
 * preimage over the already-encoded head. */
static int cp_head_hash(const uint8_t head[DNA_V2_DOMHEAD_ENC_LEN],
                        const uint8_t luh[DNA_V2_ROOT_LEN],
                        uint8_t out[DNA_V2_ROOT_LEN]) {
    uint8_t pre[TAG_LEN + DNA_V2_DOMHEAD_ENC_LEN + DNA_V2_ROOT_LEN];
    memcpy(pre, TAG_DOMHEAD2, TAG_LEN);
    memcpy(pre + TAG_LEN, head, DNA_V2_DOMHEAD_ENC_LEN);
    memcpy(pre + TAG_LEN + DNA_V2_DOMHEAD_ENC_LEN, luh, DNA_V2_ROOT_LEN);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -1;
}

int dna_v2_state_proof_cp_build(int leg, const dna_v2_proof_legs_t *in,
                                dna_v2_proof_step_t *steps, size_t *n_steps,
                                uint8_t lr_out[DNA_V2_ROOT_LEN],
                                uint8_t app_hash_out[DNA_V2_ROOT_LEN]) {
    if (n_steps) *n_steps = 0;
    const cp_seq_t *seq =
        in ? cp_seq_of(leg, in->sys_v9 ? 2 : (in->sys_v8 ? 1 : 0)) : NULL;
    if (!seq || !steps || !n_steps || !in->core ||
        !in->stor || !in->sys || !in->heads || !in->luh || in->n_heads == 0)
        return -1;
    const size_t ns = seq->n;
    /* the heads are the committed ones: SYSTEM first, strictly ascending id
     * (dna_v2_domains_root_v2's own preconditions) */
    if (in->heads[0].domain_id != DNA_DOMAIN_SYSTEM) return -1;
    for (size_t k = 1; k < in->n_heads; k++)
        if (in->heads[k - 1].domain_id >= in->heads[k].domain_id) return -1;

    uint8_t x[DNA_V2_ROOT_LEN];
    int have_x = 0;
    size_t head_idx = 0;
    int rc = -1;
    uint8_t (*leaves)[DNA_V2_ROOT_LEN] = NULL;
    memset(steps, 0, ns * sizeof(*steps));

    for (size_t s = 0; s < ns; s++) {
        const cp_spec_t *sp = &seq->s[s];
        dna_v2_proof_step_t *st = &steps[s];
        st->t = sp->kind;
        if (sp->kind == DNA_V2_PROOF_STEP_COMPOSE) {
            memcpy(st->tag, sp->tag, TAG_LEN);
            st->n_legs = sp->n_legs;
            st->i = sp->pos;
            if (sp->src == CPSRC_GLOBAL) {
                if (!have_x) goto done;
                memcpy(st->legs[0], x, DNA_V2_ROOT_LEN);     /* domains_root */
                memcpy(st->legs[1], in->replay, DNA_V2_ROOT_LEN);
            } else {
                const uint8_t (*src)[DNA_V2_ROOT_LEN] =
                    sp->src == CPSRC_CORE ? in->core
                    : sp->src == CPSRC_STOR ? in->stor : in->sys;
                for (uint32_t k = 0; k < sp->n_legs; k++)
                    memcpy(st->legs[k], src[k], DNA_V2_ROOT_LEN);
                if (!have_x) {                              /* the leg root  */
                    memcpy(x, st->legs[sp->pos], DNA_V2_ROOT_LEN);
                    if (lr_out) memcpy(lr_out, x, DNA_V2_ROOT_LEN);
                    have_x = 1;
                } else if (memcmp(st->legs[sp->pos], x, DNA_V2_ROOT_LEN) != 0) {
                    goto done;      /* the legs disagree with the chain       */
                }
            }
            if (cp_compose_hash(sp->tag,
                                (const uint8_t (*)[DNA_V2_ROOT_LEN])st->legs,
                                sp->n_legs, x) != 0)
                goto done;
        } else if (sp->kind == DNA_V2_PROOF_STEP_HEAD) {
            if (!have_x) goto done;
            size_t j = in->n_heads;
            for (size_t k = 0; k < in->n_heads; k++)
                if (in->heads[k].domain_id == seq->domain) { j = k; break; }
            if (j == in->n_heads) goto done;                 /* no such head  */
            if (memcmp(in->heads[j].domain_state_root, x, DNA_V2_ROOT_LEN) != 0)
                goto done;          /* the head commits another state root    */
            if (dna_v2_domain_head_encode(&in->heads[j], st->head) != 0)
                goto done;
            memcpy(st->luh, in->luh[j], DNA_V2_ROOT_LEN);
            head_idx = j;
            if (cp_head_hash(st->head, st->luh, x) != 0) goto done;
        } else {                                              /* MERKLE        */
            if (!have_x) goto done;
            if (in->n_heads > SIZE_MAX / DNA_V2_ROOT_LEN) goto done;
            leaves = malloc(in->n_heads * sizeof(*leaves));
            if (!leaves) goto done;
            for (size_t k = 0; k < in->n_heads; k++)
                if (dna_v2_domain_head_hash_v2(&in->heads[k], in->luh[k],
                                               leaves[k]) != 0)
                    goto done;
            if (memcmp(leaves[head_idx], x, DNA_V2_ROOT_LEN) != 0) goto done;
            size_t nsib = 0;
            if (dna_v2_merkle_path(sp->tag,
                                   (const uint8_t (*)[DNA_V2_ROOT_LEN])leaves,
                                   in->n_heads, head_idx, st->sib,
                                   DNA_V2_PROOF_SIB_MAX, &nsib, x) != 0)
                goto done;
            memcpy(st->tag, sp->tag, TAG_LEN);
            st->n = in->n_heads;
            st->i = head_idx;
            st->n_sib = (uint32_t)nsib;
            free(leaves);
            leaves = NULL;
        }
    }
    if (app_hash_out) memcpy(app_hash_out, x, DNA_V2_ROOT_LEN);
    *n_steps = ns;
    rc = 0;
done:
    free(leaves);
    return rc;
}

static int cp_verify_impl(int leg, int comp, const uint8_t lr[DNA_V2_ROOT_LEN],
                          const dna_v2_proof_step_t *steps, size_t n_steps,
                          const uint8_t app_hash[DNA_V2_ROOT_LEN]) {
    const cp_seq_t *seq = cp_seq_of(leg, comp);
    if (!seq || !lr || !steps || !app_hash) return -1;
    if (n_steps != seq->n) return -1;              /* the compiled sequence  */
    uint8_t x[DNA_V2_ROOT_LEN];
    memcpy(x, lr, DNA_V2_ROOT_LEN);

    for (size_t s = 0; s < n_steps; s++) {
        const cp_spec_t *sp = &seq->s[s];
        const dna_v2_proof_step_t *st = &steps[s];
        if (st->t != sp->kind) return -1;
        if (sp->kind == DNA_V2_PROOF_STEP_COMPOSE) {
            if (memcmp(st->tag, sp->tag, TAG_LEN) != 0) return -1;
            if (st->n_legs != sp->n_legs || st->i != sp->pos) return -1;
            if (memcmp(st->legs[sp->pos], x, DNA_V2_ROOT_LEN) != 0) return -1;
            if (cp_compose_hash(sp->tag,
                                (const uint8_t (*)[DNA_V2_ROOT_LEN])st->legs,
                                sp->n_legs, x) != 0)
                return -1;
        } else if (sp->kind == DNA_V2_PROOF_STEP_HEAD) {
            const uint32_t dom = ((uint32_t)st->head[0] << 24) |
                                 ((uint32_t)st->head[1] << 16) |
                                 ((uint32_t)st->head[2] << 8) | st->head[3];
            if (dom != seq->domain) return -1;            /* the leg's domain */
            if (memcmp(st->head + 4, x, DNA_V2_ROOT_LEN) != 0) return -1;
            if (cp_head_hash(st->head, st->luh, x) != 0) return -1;
        } else {
            if (memcmp(st->tag, sp->tag, TAG_LEN) != 0) return -1;
            if (dna_v2_merkle_apply(sp->tag, x, st->n, st->i,
                                    (const uint8_t (*)[DNA_V2_ROOT_LEN])st->sib,
                                    st->n_sib, x) != 0)
                return -1;
        }
    }
    return memcmp(x, app_hash, DNA_V2_ROOT_LEN) == 0 ? 0 : -1;
}

int dna_v2_state_proof_cp_verify(int leg, const uint8_t lr[DNA_V2_ROOT_LEN],
                                 const dna_v2_proof_step_t *steps,
                                 size_t n_steps,
                                 const uint8_t app_hash[DNA_V2_ROOT_LEN]) {
    return cp_verify_impl(leg, 0, lr, steps, n_steps, app_hash);
}

int dna_v2_state_proof_cp_verify_v8(int leg, const uint8_t lr[DNA_V2_ROOT_LEN],
                                    const dna_v2_proof_step_t *steps,
                                    size_t n_steps,
                                    const uint8_t app_hash[DNA_V2_ROOT_LEN]) {
    return cp_verify_impl(leg, 1, lr, steps, n_steps, app_hash);
}

int dna_v2_state_proof_cp_verify_v9(int leg, const uint8_t lr[DNA_V2_ROOT_LEN],
                                    const dna_v2_proof_step_t *steps,
                                    size_t n_steps,
                                    const uint8_t app_hash[DNA_V2_ROOT_LEN]) {
    return cp_verify_impl(leg, 2, lr, steps, n_steps, app_hash);
}
