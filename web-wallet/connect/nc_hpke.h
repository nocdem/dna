/* Nodus Connect — HPKE single-shot seal and open for ONE suite:
 * RFC 9180 Base mode with ML-KEM-1024 (0x0042), HKDF-SHA384 (0x0002) and
 * AES-256-GCM (0x0002), the suite of test vector A.2 of
 * draft-ietf-hpke-pq-03 (plan docs/plans/approved/2026-12-23-contact-
 * request-privacy.md, sections 3 and 5.4).
 *
 * It knows nothing about requests or agreement records: two calls only, seal
 * once and open once, with the caller's `info`. Sequence number 0, empty
 * associated data, no exporter. Opening has three results: opened, refused
 * (the GCM integrity check failed) and local failure (memory, the crypto
 * library, or the own key failing the hash check of FIPS 203 section 7.3).
 *
 * Test-only entries (caller-chosen KEM randomness, associated data, another
 * sequence number, derived keys, the step at which opening failed, the
 * intermediate values) exist only when compiled with -DNC_HPKE_TEST; the
 * shipped objects (nc_core, the browser module) carry none of them.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NC_HPKE_H
#define NC_HPKE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NC_HPKE_PK_LEN    1568   /* ML-KEM-1024 encapsulation key            */
#define NC_HPKE_SK_LEN    3168   /* ML-KEM-1024 decapsulation key            */
#define NC_HPKE_ENC_LEN   1568   /* the KEM ciphertext                       */
#define NC_HPKE_TAG_LEN   16     /* the GCM tag                              */
#define NC_HPKE_FP_LEN    64     /* a raw fingerprint                        */
#define NC_HPKE_TAG_BYTES 16     /* the 16-byte format tag                   */

/* Output of nc_hpke_seal for a plaintext of n bytes: enc || ciphertext || tag. */
#define NC_HPKE_SEALED_LEN(n) ((size_t)NC_HPKE_ENC_LEN + (n) + NC_HPKE_TAG_LEN)

/* "NDS.CREQ.v3" and "NDS.CSAL.v3", each padded with zero bytes to 16 (plan
 * 5.1). */
extern const uint8_t NC_HPKE_TAG_CREQ[NC_HPKE_TAG_BYTES];
extern const uint8_t NC_HPKE_TAG_CSAL[NC_HPKE_TAG_BYTES];

/* info = tag || fp1 || fp2 [|| fp3]: 144 bytes with two fingerprints (the
 * request: sender, recipient), 208 with three (the agreement record: writer,
 * other party, the party the seal is for). `out` holds 208 bytes. Returns
 * the length. */
#define NC_HPKE_INFO_MAX 208
size_t nc_hpke_make_info(const uint8_t tag[NC_HPKE_TAG_BYTES],
                         const uint8_t fp1[NC_HPKE_FP_LEN],
                         const uint8_t fp2[NC_HPKE_FP_LEN],
                         const uint8_t *fp3_or_null,
                         uint8_t out[NC_HPKE_INFO_MAX]);

/**
 * Seal `pt` (pt_len bytes) to the ML-KEM-1024 key `recipient_pk` with the
 * caller's `info`. `out` receives NC_HPKE_SEALED_LEN(pt_len) bytes. The key
 * is checked first (FIPS 203 section 7.2). 0, or -1 (bad argument, bad key,
 * crypto failure, memory); nothing usable is written on -1.
 */
int nc_hpke_seal(const uint8_t recipient_pk[NC_HPKE_PK_LEN],
                 const uint8_t *info, size_t info_len,
                 const uint8_t *pt, size_t pt_len, uint8_t *out);

typedef enum {
    NC_HPKE_OPENED  = 0,   /* the plaintext is in pt_out                       */
    NC_HPKE_REFUSED = 1,   /* the integrity check failed: not for this pair    */
    NC_HPKE_LOCAL   = 2    /* memory, crypto library, or the own key's check   */
} nc_hpke_result_t;

/**
 * Open `in` (in_len = NC_HPKE_SEALED_LEN(pt_len) exactly, else REFUSED) with
 * the own decapsulation key and the same `info`. On NC_HPKE_OPENED `pt_out`
 * holds pt_len bytes; on any other result it is wiped.
 */
nc_hpke_result_t nc_hpke_open(const uint8_t sk[NC_HPKE_SK_LEN],
                              const uint8_t *in, size_t in_len,
                              const uint8_t *info, size_t info_len,
                              uint8_t *pt_out, size_t pt_len);

#ifdef NC_HPKE_TEST
/* ── test entries (never in the shipped objects) ─────────────────────── */

/* The intermediate values of the last seal or open (plan 5.4). */
typedef struct {
    uint8_t ss[32];
    uint8_t psk_id_hash[48];
    uint8_t info_hash[48];
    uint8_t ctx[97];
    uint8_t secret[48];
    uint8_t key[32];
    uint8_t nonce[12];
} nc_hpke_trace_t;
extern nc_hpke_trace_t nc_hpke_test_trace;

/* Fixed KEM randomness: while nc_hpke_test_m_left > 0, each seal consumes the
 * next 32 bytes at nc_hpke_test_m as the randomness m
 * (qgp_mlkem1024_encapsulate_derand) and advances the cursor. */
extern const uint8_t *nc_hpke_test_m;
extern size_t nc_hpke_test_m_left;

/* The step at which the last open stopped: 0 none (opened), 1 length,
 * 2 decapsulation (the own key's check), 3 key schedule, 4 the GCM check. */
extern int nc_hpke_test_step;

/* key and nonce from a shared secret and an info (RFC 9180 section 5.1,
 * Base mode, the suite above). 0 / -1. */
int nc_hpke_test_schedule(const uint8_t ss[32], const uint8_t *info, size_t info_len,
                          uint8_t key[32], uint8_t nonce[12]);

/* AES-256-GCM with the nonce of sequence number `seq` (base nonce XOR seq),
 * with associated data. out = ciphertext || tag. 0 / -1. */
int nc_hpke_test_seal_aead(const uint8_t key[32], const uint8_t nonce[12], uint64_t seq,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len, uint8_t *out);
nc_hpke_result_t nc_hpke_test_open_aead(const uint8_t key[32], const uint8_t nonce[12],
                                        uint64_t seq, const uint8_t *aad, size_t aad_len,
                                        const uint8_t *in, size_t in_len, uint8_t *pt_out);
#endif /* NC_HPKE_TEST */

#ifdef __cplusplus
}
#endif

#endif /* NC_HPKE_H */
