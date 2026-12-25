/* Nodus Connect — HPKE single-shot seal and open (nc_hpke.h).
 *
 * The derivation is section 5.4 of docs/plans/approved/2026-12-23-contact-
 * request-privacy.md, which is RFC 9180 section 5.1 (key schedule, Base
 * mode, empty psk) and section 4 (labeled extract and expand) written out
 * for this one suite; HKDF is RFC 5869 (extract = HMAC(salt, ikm), expand
 * with one block, because every output is at most 48 bytes). Every input
 * length of the plan's table is checked in code (28, 170 / 234, 97, 23,
 * 120, 127).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nc_hpke.h"

#include "crypto/enc/qgp_mlkem.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <string.h>

extern void qgp_secure_memzero(void *ptr, size_t len);

const uint8_t NC_HPKE_TAG_CREQ[NC_HPKE_TAG_BYTES] = {
    'N', 'D', 'S', '.', 'C', 'R', 'E', 'Q', '.', 'v', '3', 0, 0, 0, 0, 0 };
const uint8_t NC_HPKE_TAG_CSAL[NC_HPKE_TAG_BYTES] = {
    'N', 'D', 'S', '.', 'C', 'S', 'A', 'L', '.', 'v', '3', 0, 0, 0, 0, 0 };

/* suite_id = "HPKE" || KEM 0x0042 || KDF 0x0002 || AEAD 0x0002 (plan 5.1) */
static const uint8_t SUITE_ID[10] = { 'H', 'P', 'K', 'E', 0x00, 0x42, 0x00, 0x02, 0x00, 0x02 };
/* V = "HPKE-v1" */
static const uint8_t V[7] = { 'H', 'P', 'K', 'E', '-', 'v', '1' };
/* Z: 48 zero bytes, the value RFC 5869 section 2.2 gives an absent salt */
static const uint8_t Z[48] = { 0 };

#define HASH_LEN  48
#define KEY_LEN   32
#define NONCE_LEN 12
#define SS_LEN    32

size_t nc_hpke_make_info(const uint8_t tag[NC_HPKE_TAG_BYTES],
                         const uint8_t fp1[NC_HPKE_FP_LEN],
                         const uint8_t fp2[NC_HPKE_FP_LEN],
                         const uint8_t *fp3_or_null,
                         uint8_t out[NC_HPKE_INFO_MAX]) {
    memcpy(out, tag, NC_HPKE_TAG_BYTES);
#ifdef NC_HPKE_TEST_NO_BIND
    /* Negative control (plan T-11): info = the tag only. It exists only in the
     * test build that proves the tests really check the binding. */
    (void)fp1; (void)fp2; (void)fp3_or_null;
    return NC_HPKE_TAG_BYTES;
#else
    size_t n = NC_HPKE_TAG_BYTES;
    memcpy(out + n, fp1, NC_HPKE_FP_LEN); n += NC_HPKE_FP_LEN;
    memcpy(out + n, fp2, NC_HPKE_FP_LEN); n += NC_HPKE_FP_LEN;
    if (fp3_or_null) { memcpy(out + n, fp3_or_null, NC_HPKE_FP_LEN); n += NC_HPKE_FP_LEN; }
    return n;
#endif
}

static int hmac384(const uint8_t *key, size_t klen, const uint8_t *data, size_t dlen,
                   uint8_t out[HASH_LEN]) {
    unsigned int n = 0;
    if (!HMAC(EVP_sha384(), key, (int)klen, data, dlen, out, &n) || n != HASH_LEN) return -1;
    return 0;
}

#ifdef NC_HPKE_TEST
nc_hpke_trace_t nc_hpke_test_trace;
const uint8_t *nc_hpke_test_m;
size_t nc_hpke_test_m_left;
int nc_hpke_test_step;
#define TRACE(field, src, len) memcpy(nc_hpke_test_trace.field, (src), (len))
#else
#define TRACE(field, src, len) ((void)0)
#endif

/* RFC 9180 section 5.1 for Base mode and empty psk: key and base_nonce from
 * the KEM shared secret and `info`. 0 / -1. */
static int schedule(const uint8_t ss[SS_LEN], const uint8_t *info, size_t info_len,
                    uint8_t key[KEY_LEN], uint8_t nonce[NONCE_LEN]) {
    uint8_t buf[7 + 10 + 9 + NC_HPKE_INFO_MAX + 8];
    uint8_t psk_id_hash[HASH_LEN], info_hash[HASH_LEN], ctx[1 + 2 * HASH_LEN];
    uint8_t secret[HASH_LEN], t[HASH_LEN];
    size_t n;
    int rc = -1;
    if (!info || info_len == 0 || info_len > NC_HPKE_INFO_MAX) return -1;

    /* psk_id_hash = HMAC(Z, V || suite_id || "psk_id_hash")        input 28 */
    n = 0;
    memcpy(buf + n, V, sizeof(V)); n += sizeof(V);
    memcpy(buf + n, SUITE_ID, sizeof(SUITE_ID)); n += sizeof(SUITE_ID);
    memcpy(buf + n, "psk_id_hash", 11); n += 11;
    if (n != 28 || hmac384(Z, sizeof(Z), buf, n, psk_id_hash) != 0) goto done;

    /* info_hash = HMAC(Z, V || suite_id || "info_hash" || info)     input 170 for
     * 144 bytes of info, 234 for 208 */
    n = 0;
    memcpy(buf + n, V, sizeof(V)); n += sizeof(V);
    memcpy(buf + n, SUITE_ID, sizeof(SUITE_ID)); n += sizeof(SUITE_ID);
    memcpy(buf + n, "info_hash", 9); n += 9;
    memcpy(buf + n, info, info_len); n += info_len;
    if (n != 26 + info_len || hmac384(Z, sizeof(Z), buf, n, info_hash) != 0) goto done;

    /* ctx = 00 || psk_id_hash || info_hash                           97 bytes */
    ctx[0] = 0x00;
    memcpy(ctx + 1, psk_id_hash, HASH_LEN);
    memcpy(ctx + 1 + HASH_LEN, info_hash, HASH_LEN);

    /* secret = HMAC(ss, V || suite_id || "secret")                    input 23 */
    n = 0;
    memcpy(buf + n, V, sizeof(V)); n += sizeof(V);
    memcpy(buf + n, SUITE_ID, sizeof(SUITE_ID)); n += sizeof(SUITE_ID);
    memcpy(buf + n, "secret", 6); n += 6;
    if (n != 23 || hmac384(ss, SS_LEN, buf, n, secret) != 0) goto done;

    /* key = first 32 of HMAC(secret, 00 20 || V || suite_id || "key" || ctx || 01)
     *                                                                 input 120 */
    n = 0;
    buf[n++] = 0x00; buf[n++] = 0x20;
    memcpy(buf + n, V, sizeof(V)); n += sizeof(V);
    memcpy(buf + n, SUITE_ID, sizeof(SUITE_ID)); n += sizeof(SUITE_ID);
    memcpy(buf + n, "key", 3); n += 3;
    memcpy(buf + n, ctx, sizeof(ctx)); n += sizeof(ctx);
    buf[n++] = 0x01;
    if (n != 120 || hmac384(secret, HASH_LEN, buf, n, t) != 0) goto done;
    memcpy(key, t, KEY_LEN);

    /* nonce = first 12 of HMAC(secret, 00 0c || V || suite_id || "base_nonce" || ctx || 01)
     *                                                                 input 127 */
    n = 0;
    buf[n++] = 0x00; buf[n++] = 0x0c;
    memcpy(buf + n, V, sizeof(V)); n += sizeof(V);
    memcpy(buf + n, SUITE_ID, sizeof(SUITE_ID)); n += sizeof(SUITE_ID);
    memcpy(buf + n, "base_nonce", 10); n += 10;
    memcpy(buf + n, ctx, sizeof(ctx)); n += sizeof(ctx);
    buf[n++] = 0x01;
    if (n != 127 || hmac384(secret, HASH_LEN, buf, n, t) != 0) goto done;
    memcpy(nonce, t, NONCE_LEN);

    TRACE(ss, ss, SS_LEN);
    TRACE(psk_id_hash, psk_id_hash, HASH_LEN);
    TRACE(info_hash, info_hash, HASH_LEN);
    TRACE(ctx, ctx, sizeof(ctx));
    TRACE(secret, secret, HASH_LEN);
    TRACE(key, key, KEY_LEN);
    TRACE(nonce, nonce, NONCE_LEN);
    rc = 0;
done:
    qgp_secure_memzero(buf, sizeof(buf));
    qgp_secure_memzero(secret, sizeof(secret));
    qgp_secure_memzero(t, sizeof(t));
    if (rc != 0) {
        qgp_secure_memzero(key, KEY_LEN);
        qgp_secure_memzero(nonce, NONCE_LEN);
    }
    return rc;
}

/* AES-256-GCM, 12-byte nonce, 16-byte tag, associated data `aad`. */
static int gcm_seal(const uint8_t key[KEY_LEN], const uint8_t nonce[NONCE_LEN],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt, size_t n, uint8_t *out) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int len = 0, rc = -1;
    if (!c) return -1;
    if (EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, NULL) != 1 ||
        EVP_EncryptInit_ex(c, NULL, NULL, key, nonce) != 1)
        goto done;
    if (aad_len && EVP_EncryptUpdate(c, NULL, &len, aad, (int)aad_len) != 1) goto done;
    if (n && (EVP_EncryptUpdate(c, out, &len, pt, (int)n) != 1 || (size_t)len != n)) goto done;
    if (EVP_EncryptFinal_ex(c, out + n, &len) != 1 || len != 0) goto done;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, NC_HPKE_TAG_LEN, out + n) != 1) goto done;
    rc = 0;
done:
    EVP_CIPHER_CTX_free(c);
    return rc;
}

/* `in` = ciphertext (n bytes) || tag. REFUSED only when the tag check itself
 * fails; every other failure is LOCAL. */
static nc_hpke_result_t gcm_open(const uint8_t key[KEY_LEN], const uint8_t nonce[NONCE_LEN],
                                 const uint8_t *aad, size_t aad_len,
                                 const uint8_t *in, size_t n, uint8_t *pt_out) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int len = 0;
    nc_hpke_result_t rc = NC_HPKE_LOCAL;
    uint8_t tag[NC_HPKE_TAG_LEN];
    if (!c) return NC_HPKE_LOCAL;
    memcpy(tag, in + n, NC_HPKE_TAG_LEN);
    if (EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, NULL) != 1 ||
        EVP_DecryptInit_ex(c, NULL, NULL, key, nonce) != 1)
        goto done;
    if (aad_len && EVP_DecryptUpdate(c, NULL, &len, aad, (int)aad_len) != 1) goto done;
    if (n && (EVP_DecryptUpdate(c, pt_out, &len, in, (int)n) != 1 || (size_t)len != n)) goto done;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, NC_HPKE_TAG_LEN, tag) != 1) goto done;
    rc = EVP_DecryptFinal_ex(c, pt_out + n, &len) > 0 ? NC_HPKE_OPENED : NC_HPKE_REFUSED;
done:
    EVP_CIPHER_CTX_free(c);
    qgp_secure_memzero(tag, sizeof(tag));
    if (rc != NC_HPKE_OPENED && n) qgp_secure_memzero(pt_out, n);
    return rc;
}

int nc_hpke_seal(const uint8_t recipient_pk[NC_HPKE_PK_LEN],
                 const uint8_t *info, size_t info_len,
                 const uint8_t *pt, size_t pt_len, uint8_t *out) {
    if (!recipient_pk || !info || !pt || !out || pt_len == 0) return -1;
    uint8_t ss[SS_LEN], key[KEY_LEN], nonce[NONCE_LEN];
    int rc = -1;
#ifdef NC_HPKE_TEST
    if (nc_hpke_test_m && nc_hpke_test_m_left > 0) {
        const uint8_t *m = nc_hpke_test_m;
        nc_hpke_test_m += 32;
        nc_hpke_test_m_left--;
        if (qgp_mlkem1024_encapsulate_derand(out, ss, recipient_pk, m) != 0) goto done;
    } else
#endif
    if (qgp_mlkem1024_encapsulate(out, ss, recipient_pk) != 0) goto done;
    if (schedule(ss, info, info_len, key, nonce) != 0) goto done;
    if (gcm_seal(key, nonce, NULL, 0, pt, pt_len, out + NC_HPKE_ENC_LEN) != 0) goto done;
    rc = 0;
done:
    qgp_secure_memzero(ss, sizeof(ss));
    qgp_secure_memzero(key, sizeof(key));
    qgp_secure_memzero(nonce, sizeof(nonce));
    if (rc != 0) qgp_secure_memzero(out, NC_HPKE_SEALED_LEN(pt_len));
    return rc;
}

nc_hpke_result_t nc_hpke_open(const uint8_t sk[NC_HPKE_SK_LEN],
                              const uint8_t *in, size_t in_len,
                              const uint8_t *info, size_t info_len,
                              uint8_t *pt_out, size_t pt_len) {
    uint8_t ss[SS_LEN], key[KEY_LEN], nonce[NONCE_LEN];
    nc_hpke_result_t rc = NC_HPKE_LOCAL;
#ifdef NC_HPKE_TEST
    nc_hpke_test_step = 1;
#endif
    if (!pt_out || pt_len == 0) return NC_HPKE_LOCAL;
    if (!sk || !in || !info || in_len != NC_HPKE_SEALED_LEN(pt_len)) {
        qgp_secure_memzero(pt_out, pt_len);
        return !sk || !in || !info ? NC_HPKE_LOCAL : NC_HPKE_REFUSED;
    }
#ifdef NC_HPKE_TEST
    nc_hpke_test_step = 2;
#endif
    /* a failure here is the own key's hash check (FIPS 203 section 7.3) or the
     * library: never a statement about the sender */
    if (qgp_mlkem1024_decapsulate(ss, in, sk) != 0) goto done;
#ifdef NC_HPKE_TEST
    nc_hpke_test_step = 3;
#endif
    if (schedule(ss, info, info_len, key, nonce) != 0) goto done;
#ifdef NC_HPKE_TEST
    nc_hpke_test_step = 4;
#endif
    rc = gcm_open(key, nonce, NULL, 0, in + NC_HPKE_ENC_LEN, pt_len, pt_out);
#ifdef NC_HPKE_TEST
    if (rc == NC_HPKE_OPENED) nc_hpke_test_step = 0;
#endif
done:
    if (rc != NC_HPKE_OPENED) qgp_secure_memzero(pt_out, pt_len);
    qgp_secure_memzero(ss, sizeof(ss));
    qgp_secure_memzero(key, sizeof(key));
    qgp_secure_memzero(nonce, sizeof(nonce));
    return rc;
}

#ifdef NC_HPKE_TEST
int nc_hpke_test_schedule(const uint8_t ss[32], const uint8_t *info, size_t info_len,
                          uint8_t key[32], uint8_t nonce[12]) {
    return schedule(ss, info, info_len, key, nonce);
}

static void nonce_for(const uint8_t base[NONCE_LEN], uint64_t seq, uint8_t out[NONCE_LEN]) {
    memcpy(out, base, NONCE_LEN);
    for (int i = 0; i < 8; i++) out[NONCE_LEN - 1 - i] ^= (uint8_t)(seq >> (8 * i));
}

int nc_hpke_test_seal_aead(const uint8_t key[32], const uint8_t nonce[12], uint64_t seq,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len, uint8_t *out) {
    uint8_t nn[NONCE_LEN];
    nonce_for(nonce, seq, nn);
    return gcm_seal(key, nn, aad, aad_len, pt, pt_len, out);
}

nc_hpke_result_t nc_hpke_test_open_aead(const uint8_t key[32], const uint8_t nonce[12],
                                        uint64_t seq, const uint8_t *aad, size_t aad_len,
                                        const uint8_t *in, size_t in_len, uint8_t *pt_out) {
    if (in_len < NC_HPKE_TAG_LEN) return NC_HPKE_REFUSED;
    uint8_t nn[NONCE_LEN];
    nonce_for(nonce, seq, nn);
    return gcm_open(key, nn, aad, aad_len, in, in_len - NC_HPKE_TAG_LEN, pt_out);
}
#endif
