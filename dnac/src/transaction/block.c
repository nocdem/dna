/**
 * @file block.c
 * @brief DNAC block header hashing and link verification.
 *
 * Implements the client-side block hash used by dnac to anchor Merkle proofs.
 * Deterministic preimage (little-endian integer encoding):
 *
 *   SHA3-512(
 *     height(8 LE) ||
 *     prev_block_hash(64) ||
 *     state_root(64) ||
 *     tx_root(64) ||
 *     tx_count(4 LE) ||
 *     timestamp(8 LE) ||
 *     proposer_id(32)
 *     [ IF is_genesis: chain_def fields appended — see below ]
 *   )
 *
 * Genesis-only extension (appended only when block->is_genesis == true):
 *
 *   chain_name(32) ||
 *   protocol_version(4 LE) ||
 *   parent_chain_id(64) ||
 *   genesis_message(64) ||
 *   witness_count(4 LE) ||
 *   max_active_witnesses(4 LE) ||
 *   witness_pubkeys[0..witness_count-1] (witness_count * 2592) ||
 *   block_interval_sec(4 LE) ||
 *   max_txs_per_block(4 LE) ||
 *   view_change_timeout_ms(4 LE) ||
 *   token_symbol(8) ||
 *   token_decimals(1) ||
 *   initial_supply_raw(8 LE) ||
 *   native_token_id(64) ||
 *   fee_recipient(32)
 *
 * `is_genesis` itself is NOT part of the preimage — the presence of chain_def
 * bytes IS the commitment. Only `witness_count` pubkeys are hashed (empty
 * slots in the compile-time-capped array are excluded).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/block.h"
#include "dnac/chain_def_codec.h"

#include <string.h>

#include <openssl/evp.h>

#include "crypto/utils/qgp_log.h"

#define LOG_TAG "DNAC_BLOCK"

/* ============================================================================
 * Little-endian integer encoding helpers
 * ========================================================================== */

static inline void enc_u32_le(uint32_t v, uint8_t out[4]) {
    out[0] = (uint8_t)(v & 0xff);
    out[1] = (uint8_t)((v >> 8) & 0xff);
    out[2] = (uint8_t)((v >> 16) & 0xff);
    out[3] = (uint8_t)((v >> 24) & 0xff);
}

static inline void enc_u64_le(uint64_t v, uint8_t out[8]) {
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)((v >> (i * 8)) & 0xff);
    }
}

static inline uint32_t dec_u32_le(const uint8_t in[4]) {
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

static inline uint64_t dec_u64_le(const uint8_t in[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)in[i]) << (i * 8);
    return v;
}

/* Standard header layout matches the hash preimage exactly:
 *   height(8 LE) || prev_block_hash(64) || state_root(64) || tx_root(64)
 *   || tx_count(4 LE) || proposer_id(32)  = 236 bytes
 *
 * PR 2 (2026-05-03): timestamp was REMOVED from the preimage. The
 * `block.timestamp` field stays in the struct + DB for display only
 * (see header doc). Rationale: leader's `time(NULL)` at start_round
 * differed from broadcast `hdr.timestamp`; followers stored
 * hdr.timestamp; leader stored its own time(NULL); divergent
 * block_hash → cascading prev_hash divergence (live: chain
 * `e154cff9` EU-4 block 193+ corruption). See
 * docs/plans/2026-05-03-pr2-timestamp-determinism-impl.md. */
#define DNAC_BLOCK_HEADER_BYTES 236

/* ============================================================================
 * Block hash
 * ========================================================================== */

int dnac_block_compute_hash(dnac_block_t *block) {
    if (!block) return -1;

    /* Guard against a corrupted chain_def that would walk past the
     * compile-time-capped witness_pubkeys / initial_validators arrays. */
    if (block->is_genesis &&
        block->chain_def.witness_count > DNAC_MAX_WITNESSES_COMPILE_CAP) {
        QGP_LOG_ERROR(LOG_TAG,
                      "genesis witness_count %u exceeds compile cap %u",
                      block->chain_def.witness_count,
                      (unsigned)DNAC_MAX_WITNESSES_COMPILE_CAP);
        return -1;
    }
    if (block->is_genesis &&
        block->chain_def.initial_validator_count > DNAC_COMMITTEE_SIZE) {
        QGP_LOG_ERROR(LOG_TAG,
                      "genesis initial_validator_count %u exceeds committee cap %u",
                      (unsigned)block->chain_def.initial_validator_count,
                      (unsigned)DNAC_COMMITTEE_SIZE);
        return -1;
    }

    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) return -1;
    if (EVP_DigestInit_ex(md, EVP_sha3_512(), NULL) != 1) {
        EVP_MD_CTX_free(md);
        return -1;
    }

#define UPD(ptr, len) do { \
    if (EVP_DigestUpdate(md, (ptr), (len)) != 1) { \
        EVP_MD_CTX_free(md); \
        return -1; \
    } \
} while (0)

    /* Standard header (unchanged for non-genesis blocks). */
    uint8_t height_le[8];
    enc_u64_le(block->block_height, height_le);
    UPD(height_le, 8);

    UPD(block->prev_block_hash, DNAC_BLOCK_HASH_SIZE);
    UPD(block->state_root, DNAC_BLOCK_HASH_SIZE);
    UPD(block->tx_root, DNAC_BLOCK_HASH_SIZE);

    uint8_t tx_count_le[4];
    enc_u32_le(block->tx_count, tx_count_le);
    UPD(tx_count_le, 4);

    /* PR 2 (2026-05-03): timestamp dropped from preimage. See
     * DNAC_BLOCK_HEADER_BYTES comment above. */

    UPD(block->proposer_id, DNAC_BLOCK_PROPOSER_SIZE);

    /* Genesis-only chain_def fields — see file header for the exact order. */
    if (block->is_genesis) {
        const dnac_chain_definition_t *cd = &block->chain_def;

        UPD(cd->chain_name, DNAC_CHAIN_NAME_LEN);

        uint8_t pv_le[4];
        enc_u32_le(cd->protocol_version, pv_le);
        UPD(pv_le, 4);

        UPD(cd->parent_chain_id, DNAC_BLOCK_HASH_SIZE);
        UPD(cd->genesis_message, DNAC_GENESIS_MESSAGE_LEN);

        uint8_t wc_le[4];
        enc_u32_le(cd->witness_count, wc_le);
        UPD(wc_le, 4);

        uint8_t maw_le[4];
        enc_u32_le(cd->max_active_witnesses, maw_le);
        UPD(maw_le, 4);

        /* Only witness_count pubkeys hashed — empty slots excluded. */
        for (uint32_t i = 0; i < cd->witness_count; i++) {
            UPD(cd->witness_pubkeys[i], DNAC_PUBKEY_SIZE);
        }

        uint8_t bis_le[4], mtb_le[4], vct_le[4];
        enc_u32_le(cd->block_interval_sec, bis_le);
        enc_u32_le(cd->max_txs_per_block, mtb_le);
        enc_u32_le(cd->view_change_timeout_ms, vct_le);
        UPD(bis_le, 4);
        UPD(mtb_le, 4);
        UPD(vct_le, 4);

        UPD(cd->token_symbol, DNAC_TOKEN_SYMBOL_LEN);
        UPD(&cd->token_decimals, 1);

        uint8_t isr_le[8];
        enc_u64_le(cd->initial_supply_raw, isr_le);
        UPD(isr_le, 8);

        UPD(cd->native_token_id, DNAC_TOKEN_ID_SIZE);
        UPD(cd->fee_recipient, DNAC_FEE_RECIPIENT_SIZE);

        /* Phase 12 Task 56 — initial_validators trailer.
         *
         * Hash layout (matches dnac_chain_def_encode byte-for-byte):
         *   initial_validator_count(1) ||
         *   iv[0..count-1] ×
         *     pubkey(2592) || unstake_destination_fp(129) ||
         *     commission_bps(u16 BE) || endpoint(128)
         *
         * The full fixed-size fp/endpoint buffers participate so post-NUL
         * padding bytes can't be mutated without changing the chain_id. */
        UPD(&cd->initial_validator_count, 1);
        for (uint8_t i = 0; i < cd->initial_validator_count; i++) {
            const dnac_chain_initial_validator_t *iv = &cd->initial_validators[i];

            UPD(iv->pubkey, DNAC_PUBKEY_SIZE);
            UPD(iv->unstake_destination_fp, DNAC_FINGERPRINT_SIZE);

            uint8_t cbps_be[2];
            cbps_be[0] = (uint8_t)((iv->commission_bps >> 8) & 0xff);
            cbps_be[1] = (uint8_t)(iv->commission_bps & 0xff);
            UPD(cbps_be, 2);

            UPD(iv->endpoint, DNAC_INITIAL_VALIDATOR_ENDPOINT_LEN);
        }
    }

    uint8_t tmp[DNAC_BLOCK_HASH_SIZE];
    unsigned int hash_len = 0;
    int ok = EVP_DigestFinal_ex(md, tmp, &hash_len);
    EVP_MD_CTX_free(md);
    if (ok != 1 || hash_len != DNAC_BLOCK_HASH_SIZE) return -1;
    memcpy(block->block_hash, tmp, DNAC_BLOCK_HASH_SIZE);
    return 0;

#undef UPD
}

/* ============================================================================
 * Genesis construction helper
 * ========================================================================== */

int dnac_block_set_genesis_def(dnac_block_t *block,
                                const dnac_chain_definition_t *chain_def) {
    if (!block || !chain_def) return -1;
    if (chain_def->witness_count > DNAC_MAX_WITNESSES_COMPILE_CAP) {
        QGP_LOG_ERROR(LOG_TAG,
                      "chain_def witness_count %u exceeds compile cap %u",
                      chain_def->witness_count,
                      (unsigned)DNAC_MAX_WITNESSES_COMPILE_CAP);
        return -1;
    }
    if (chain_def->initial_validator_count > DNAC_COMMITTEE_SIZE) {
        QGP_LOG_ERROR(LOG_TAG,
                      "chain_def initial_validator_count %u exceeds committee cap %u",
                      (unsigned)chain_def->initial_validator_count,
                      (unsigned)DNAC_COMMITTEE_SIZE);
        return -1;
    }
    block->is_genesis = true;
    memcpy(&block->chain_def, chain_def, sizeof(*chain_def));
    return 0;
}

/* ============================================================================
 * Block encode / decode (Phase 5 — Task 26)
 *
 * Wire layout (byte-exact):
 *   header(244) || is_genesis_byte(1) [|| chain_def_bytes(var)] || block_hash(64)
 *
 * The is_genesis byte is wire-format only — it tells the decoder whether
 * to expect a chain_def section. It is NOT part of the hash preimage
 * (see dnac_block_compute_hash, which uses the struct field instead).
 * ========================================================================== */

int dnac_block_encode(const dnac_block_t *block,
                       uint8_t *out, size_t cap, size_t *len) {
    if (!block || !out || !len) return -1;

    size_t needed = DNAC_BLOCK_HEADER_BYTES + 1 + DNAC_BLOCK_HASH_SIZE;
    size_t cd_len = 0;
    if (block->is_genesis) {
        cd_len = dnac_chain_def_encoded_size(&block->chain_def);
        if (cd_len == 0) return -1;  /* invalid chain_def */
        needed += cd_len;
    }
    if (cap < needed) return -1;

    uint8_t *p = out;
    uint8_t tmp8[8];
    uint8_t tmp4[4];

    /* Standard header — same order as hash preimage */
    enc_u64_le(block->block_height, tmp8);
    memcpy(p, tmp8, 8); p += 8;

    memcpy(p, block->prev_block_hash, DNAC_BLOCK_HASH_SIZE);
    p += DNAC_BLOCK_HASH_SIZE;
    memcpy(p, block->state_root, DNAC_BLOCK_HASH_SIZE);
    p += DNAC_BLOCK_HASH_SIZE;
    memcpy(p, block->tx_root, DNAC_BLOCK_HASH_SIZE);
    p += DNAC_BLOCK_HASH_SIZE;

    enc_u32_le(block->tx_count, tmp4);
    memcpy(p, tmp4, 4); p += 4;

    enc_u64_le(block->timestamp, tmp8);
    memcpy(p, tmp8, 8); p += 8;

    memcpy(p, block->proposer_id, DNAC_BLOCK_PROPOSER_SIZE);
    p += DNAC_BLOCK_PROPOSER_SIZE;

    /* is_genesis flag byte (wire-format only) */
    *p++ = block->is_genesis ? 1 : 0;

    /* Optional chain_def */
    if (block->is_genesis) {
        size_t written = 0;
        int rc = dnac_chain_def_encode(&block->chain_def, p,
                                        cap - (size_t)(p - out), &written);
        if (rc != 0) return -1;
        if (written != cd_len) return -1;
        p += written;
    }

    /* Block hash trailer */
    memcpy(p, block->block_hash, DNAC_BLOCK_HASH_SIZE);
    p += DNAC_BLOCK_HASH_SIZE;

    *len = (size_t)(p - out);
    return 0;
}

int dnac_block_decode(const uint8_t *bytes, size_t len,
                       dnac_block_t *block_out) {
    if (!bytes || !block_out) return -1;

    /* Minimum size: header + is_genesis byte + block_hash */
    const size_t min_size = DNAC_BLOCK_HEADER_BYTES + 1 + DNAC_BLOCK_HASH_SIZE;
    if (len < min_size) return -1;

    memset(block_out, 0, sizeof(*block_out));

    const uint8_t *p = bytes;
    const uint8_t *end = bytes + len;

    /* Standard header */
    block_out->block_height = dec_u64_le(p); p += 8;

    memcpy(block_out->prev_block_hash, p, DNAC_BLOCK_HASH_SIZE);
    p += DNAC_BLOCK_HASH_SIZE;
    memcpy(block_out->state_root, p, DNAC_BLOCK_HASH_SIZE);
    p += DNAC_BLOCK_HASH_SIZE;
    memcpy(block_out->tx_root, p, DNAC_BLOCK_HASH_SIZE);
    p += DNAC_BLOCK_HASH_SIZE;

    block_out->tx_count = dec_u32_le(p); p += 4;
    block_out->timestamp = dec_u64_le(p); p += 8;

    memcpy(block_out->proposer_id, p, DNAC_BLOCK_PROPOSER_SIZE);
    p += DNAC_BLOCK_PROPOSER_SIZE;

    /* is_genesis flag byte */
    uint8_t is_genesis_byte = *p++;
    if (is_genesis_byte != 0 && is_genesis_byte != 1) return -1;
    block_out->is_genesis = (is_genesis_byte == 1);

    /* Optional chain_def */
    if (block_out->is_genesis) {
        /* Remaining bytes = chain_def + block_hash trailer */
        if ((size_t)(end - p) < DNAC_BLOCK_HASH_SIZE) return -1;
        size_t cd_bytes_available = (size_t)(end - p) - DNAC_BLOCK_HASH_SIZE;

        if (dnac_chain_def_decode(p, cd_bytes_available,
                                   &block_out->chain_def) != 0) {
            return -1;
        }
        p += cd_bytes_available;
    }

    /* Block hash trailer */
    if ((size_t)(end - p) != DNAC_BLOCK_HASH_SIZE) return -1;
    memcpy(block_out->block_hash, p, DNAC_BLOCK_HASH_SIZE);
    p += DNAC_BLOCK_HASH_SIZE;

    if (p != end) return -1;
    return 0;
}

