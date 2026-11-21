/**
 * Nodus — Dilithium5 Crypto Wrapper
 *
 * Wraps shared/crypto qgp_dsa87_* functions with Nodus-typed API.
 * See nodus_sign.h for domain separation rationale (C2 fix).
 */

#include "crypto/nodus_sign.h"
#include "crypto/sign/qgp_dilithium.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_platform.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */

/* ───── Raw API (legacy + TX_HASH) ──────────────────────────────────── */

int nodus_sign(nodus_sig_t *sig_out,
               const uint8_t *data, size_t data_len,
               const nodus_seckey_t *sk) {
    if (!sig_out || !data || !sk)
        return -1;

    size_t siglen = 0;
    int rc = qgp_dsa87_sign(sig_out->bytes, &siglen, data, data_len, sk->bytes);
    if (rc != 0)
        return -1;

    return 0;
}

int nodus_verify(const nodus_sig_t *sig,
                 const uint8_t *data, size_t data_len,
                 const nodus_pubkey_t *pk) {
    if (!sig || !data || !pk)
        return -1;

    return qgp_dsa87_verify(sig->bytes, NODUS_SIG_BYTES, data, data_len, pk->bytes);
}

/* ───── Tagged preimage builder ─────────────────────────────────────── */

/* Build tagged preimage into buf. Returns bytes written, or 0 on error.
 * Caller must ensure buf has at least NODUS_SIGN_HEADER_LEN + data_len bytes.
 *
 * Layout: "NDS1" (4) || purpose (1) || data_len_be (4) || data (data_len).
 * data_len is u32 BE to rule out truncation attacks and SIZE_MAX overflow
 * on 32-bit platforms.
 */
static size_t build_tagged_preimage(uint8_t *buf, size_t buf_cap,
                                    uint8_t purpose,
                                    const uint8_t *data, size_t data_len) {
    if (!buf || !data) return 0;
    if (data_len > UINT32_MAX) return 0;
    if (buf_cap < NODUS_SIGN_HEADER_LEN + data_len) return 0;

    memcpy(buf, NODUS_SIGN_MAGIC, NODUS_SIGN_MAGIC_LEN);
    buf[NODUS_SIGN_MAGIC_LEN] = purpose;

    uint32_t dl = (uint32_t)data_len;
    buf[NODUS_SIGN_MAGIC_LEN + 1 + 0] = (uint8_t)(dl >> 24);
    buf[NODUS_SIGN_MAGIC_LEN + 1 + 1] = (uint8_t)(dl >> 16);
    buf[NODUS_SIGN_MAGIC_LEN + 1 + 2] = (uint8_t)(dl >> 8);
    buf[NODUS_SIGN_MAGIC_LEN + 1 + 3] = (uint8_t)(dl & 0xff);

    memcpy(buf + NODUS_SIGN_HEADER_LEN, data, data_len);
    return NODUS_SIGN_HEADER_LEN + data_len;
}

/* ───── Strictness predicate ────────────────────────────────────────── */

/* The purposes where the NDS1 tag is MANDATORY.
 *
 * ⚠ BOTH SIDES OR IT IS THEATRE. nodus_sign_tagged() and
 * nodus_verify_tagged() below each consult THIS ONE predicate. Making only
 * the signer strict would change nothing an attacker must defeat — the
 * verifier's raw fallback would still accept a signature made over the
 * undecorated bytes, so the domain separation would exist on paper only.
 * If you ever add a purpose here, it becomes strict on both sides at once;
 * that indivisibility is the point of routing both through one function.
 *
 * Purposes 0x01-0x05 are deliberately NOT here: the compat bridge for
 * clients shipped before 11467980 stays exactly as wide as it was.
 *
 * NODUS_PURPOSE_MLKEM_BIND (0x09) IS here, unlike its sibling KYBER_BIND
 * (0x02) — this is a DELIBERATE divergence from the "mirror kyber_bind"
 * plan, corrected 2026-09-23 (N1 delta 1, D2): without this, non-strict
 * nodus_sign_tagged() signs the RAW (mlkem_pk || nonce) bytes with no
 * purpose tag at all (see the COMPAT branch below), which is the EXACT
 * same 1600-byte preimage shape (1568 + 32) that KYBER_BIND signs. That
 * makes kpk_sig and mpk_sig interchangeable ciphertext-independent
 * signatures over the same bytes — an on-path attacker can swap one for
 * the other and force a verify failure (DoS on the handshake), and the
 * "new purpose byte = domain separation" claim documented elsewhere for
 * mpk_sig would be false. Adding 0x09 here is SAFE for the rolling
 * deploy this migration depends on: MLKEM_BIND is BRAND NEW in this same
 * change — no shipped binary has ever produced or verified a 0x09
 * signature, so there is no pre-existing wide compat behaviour to
 * preserve (unlike 0x01-0x05, which predate the NDS1 tag itself). An old
 * peer that doesn't understand `mpk`/`mpk_sig` never calls into this
 * purpose at all; it just skips those CBOR keys (nodus_t2_decode()).
 *
 * NODUS_PURPOSE_SESSION_AUTH (0x0A) and NODUS_PURPOSE_WITNESS_ADDR (0x0B)
 * ARE here (decision record docs/plans/decisions/2026-09-26-witness-port-
 * session.md: "oturum imzası yeni katı imza türü 0x0A"; "yeni KATI amaç
 * 0x0B"), for the same reason as 0x09: both are brand new in the 4004
 * session package — no shipped binary has ever produced or verified a
 * 0x0A/0x0B signature — so strict costs no compatibility. Without the
 * tag, 0x0A's raw preimage (a 32-byte challenge) would be byte-shape-
 * identical to AUTH_CHALLENGE's (0x01) 32-byte nonce, whose raw fallback
 * stays open — a session signature and an auth-challenge signature would
 * verify against each other's bytes. 0x0B is the session design's
 * "same strict class as 0x0A" (§2R3 N7 FINAL).
 *
 * SITE_MESSAGE (0x0C), docs/plans/decisions/2026-10-28-extension-nodus-
 * site-signing.md, requires the NDS1 tag too. Same brand-new strict class
 * as 0x0A/0x0B: no raw signatures to preserve. The shared predicate keeps
 * both signing and verification strict. */
bool nodus_sign_purpose_is_strict(uint8_t purpose) {
    return purpose == NODUS_PURPOSE_PREPARED ||
           purpose == NODUS_PURPOSE_VIEWOK ||
           purpose == NODUS_PURPOSE_MLKEM_BIND ||
           purpose == NODUS_PURPOSE_SESSION_AUTH ||
           purpose == NODUS_PURPOSE_WITNESS_ADDR ||
           purpose == NODUS_PURPOSE_SITE_MESSAGE;
}

/* ───── Tagged sign/verify (internal engine) ────────────────────────── */

int nodus_sign_tagged(nodus_sig_t *sig_out,
                      uint8_t purpose,
                      const uint8_t *data, size_t data_len,
                      const nodus_seckey_t *sk) {
    if (!sig_out || !data || !sk) return -1;

    if (nodus_sign_purpose_is_strict(purpose)) {
        /* STRICT: sign the NDS1-tagged preimage. Its verify counterpart
         * refuses the raw fallback for exactly these purposes, so signer
         * and verifier move together. No compat concern for
         * PREPARED/VIEWOK — those domains are witness-to-witness on port
         * 4004 and never reach a shipped client; the wire break rode
         * NODUS_T3_BFT_PROTOCOL_VER (deleted in P2P-PORT F5 — P2P
         * protocol version 8 is the 4004 gate now). MLKEM_BIND (0x09) IS
         * tier-2 (ports 4001/4002) and DOES reach every client — but it is brand
         * new in this same migration (N1 delta 1, D2/D8), so there is no
         * shipped verifier expecting a raw signature for it to break;
         * "no compat concern" holds for it too, for that reason instead. */
        if (data_len > (SIZE_MAX - NODUS_SIGN_HEADER_LEN)) return -1;

        const size_t preimage_len = NODUS_SIGN_HEADER_LEN + data_len;
        if (preimage_len < data_len) return -1;

        uint8_t stack_buf[8192];
        uint8_t *buf;
        uint8_t *heap_buf = NULL;

        if (preimage_len <= sizeof(stack_buf)) {
            buf = stack_buf;
        } else {
            heap_buf = (uint8_t *)malloc(preimage_len);
            if (!heap_buf) return -1;
            buf = heap_buf;
        }

        size_t n = build_tagged_preimage(buf, preimage_len, purpose,
                                          data, data_len);
        if (n != preimage_len) {
            if (heap_buf) free(heap_buf);
            return -1;
        }

        size_t slen = 0;
        int srv = qgp_dsa87_sign(sig_out->bytes, &slen, buf, preimage_len,
                                  sk->bytes);

        if (heap_buf) free(heap_buf);

        return (srv == 0) ? 0 : -1;
    }

    /* COMPAT (NON-STRICT PURPOSES ONLY): sign raw (no NDS1 domain tag) so
     * pre-11467980 clients (e.g. shipped Flutter libdna) can verify
     * server-produced signatures. This branch is the only signer for a
     * non-strict purpose, so EVERY signature made here — node or client,
     * new or old build — is raw. The paired nodus_verify_tagged() tries
     * the tagged preimage first and then falls back to raw. Net effect:
     * compat with old clients at the cost of C2 cross-domain reuse for
     * every non-strict purpose.
     * REMOVE this bypass once all deployed clients ship commit 11467980
     * or later. */
    size_t siglen = 0;
    int rc = qgp_dsa87_sign(sig_out->bytes, &siglen, data, data_len, sk->bytes);
    return (rc == 0) ? 0 : -1;
}

int nodus_verify_tagged(const nodus_sig_t *sig,
                        uint8_t purpose,
                        const uint8_t *data, size_t data_len,
                        const nodus_pubkey_t *pk) {
    if (!sig || !data || !pk) return -1;
    if (data_len > (SIZE_MAX - NODUS_SIGN_HEADER_LEN)) return -1;

    const size_t preimage_len = NODUS_SIGN_HEADER_LEN + data_len;
    if (preimage_len < data_len) return -1;

    uint8_t stack_buf[8192];
    uint8_t *buf;
    uint8_t *heap_buf = NULL;

    if (preimage_len <= sizeof(stack_buf)) {
        buf = stack_buf;
    } else {
        heap_buf = (uint8_t *)malloc(preimage_len);
        if (!heap_buf) return -1;
        buf = heap_buf;
    }

    size_t n = build_tagged_preimage(buf, preimage_len, purpose, data, data_len);
    if (n != preimage_len) {
        if (heap_buf) free(heap_buf);
        return -1;
    }

    int rc = qgp_dsa87_verify(sig->bytes, NODUS_SIG_BYTES, buf, preimage_len, pk->bytes);

    if (heap_buf) {
        free(heap_buf);
    }

    if (rc == 0) return 0;

    /* STRICT purposes stop here: the tagged verdict IS the verdict, and the
     * raw fallback below is unreachable for them.
     *
     * ⚠ BOTH SIDES OR IT IS THEATRE. nodus_sign_tagged() signs these
     * purposes under the tag; if this early return were removed, the
     * verifier would once again accept a signature made over the
     * undecorated bytes and the signing-side strictness would buy nothing.
     * The two halves are only meaningful together. */
    if (nodus_sign_purpose_is_strict(purpose)) return -1;

    /* Compat fallback (NON-STRICT PURPOSES ONLY) — accept raw
     * signatures. nodus_sign_tagged() signs every non-strict purpose raw
     * (new and old builds alike), so this fallback is the path those
     * signatures normally verify on, and C2 (cross-domain sig reuse)
     * stays open for non-strict purposes; it was also the bridge for
     * Flutter/mobile builds still shipped with the old libdna. Keep gated
     * by the auth_initiated_by_us rule (H8 oracle stays closed either
     * way). Remove it only after nodus_sign_tagged() signs these purposes
     * tagged and every deployed signer runs such a build. */
    return qgp_dsa87_verify(sig->bytes, NODUS_SIG_BYTES, data, data_len, pk->bytes);
}

/* ───── Domain-specific wrappers ────────────────────────────────────── */

int nodus_sign_auth_challenge(nodus_sig_t *sig_out,
                              const uint8_t *nonce,
                              const nodus_seckey_t *sk) {
    return nodus_sign_tagged(sig_out, NODUS_PURPOSE_AUTH_CHALLENGE,
                              nonce, NODUS_NONCE_LEN, sk);
}

int nodus_verify_auth_challenge(const nodus_sig_t *sig,
                                const uint8_t *nonce,
                                const nodus_pubkey_t *pk) {
    return nodus_verify_tagged(sig, NODUS_PURPOSE_AUTH_CHALLENGE,
                                nonce, NODUS_NONCE_LEN, pk);
}

int nodus_sign_kyber_bind(nodus_sig_t *sig_out,
                          const uint8_t *sign_data, size_t sign_data_len,
                          const nodus_seckey_t *sk) {
    return nodus_sign_tagged(sig_out, NODUS_PURPOSE_KYBER_BIND,
                              sign_data, sign_data_len, sk);
}

int nodus_verify_kyber_bind(const nodus_sig_t *sig,
                            const uint8_t *sign_data, size_t sign_data_len,
                            const nodus_pubkey_t *pk) {
    return nodus_verify_tagged(sig, NODUS_PURPOSE_KYBER_BIND,
                                sign_data, sign_data_len, pk);
}

int nodus_sign_mlkem_bind(nodus_sig_t *sig_out,
                          const uint8_t *sign_data, size_t sign_data_len,
                          const nodus_seckey_t *sk) {
    return nodus_sign_tagged(sig_out, NODUS_PURPOSE_MLKEM_BIND,
                              sign_data, sign_data_len, sk);
}

int nodus_verify_mlkem_bind(const nodus_sig_t *sig,
                            const uint8_t *sign_data, size_t sign_data_len,
                            const nodus_pubkey_t *pk) {
    return nodus_verify_tagged(sig, NODUS_PURPOSE_MLKEM_BIND,
                                sign_data, sign_data_len, pk);
}

int nodus_sign_session_auth(nodus_sig_t *sig_out,
                            const uint8_t *challenge, size_t challenge_len,
                            const nodus_seckey_t *sk) {
    return nodus_sign_tagged(sig_out, NODUS_PURPOSE_SESSION_AUTH,
                              challenge, challenge_len, sk);
}

int nodus_verify_session_auth(const nodus_sig_t *sig,
                              const uint8_t *challenge, size_t challenge_len,
                              const nodus_pubkey_t *pk) {
    return nodus_verify_tagged(sig, NODUS_PURPOSE_SESSION_AUTH,
                                challenge, challenge_len, pk);
}

int nodus_sign_witness_addr(nodus_sig_t *sig_out,
                            const uint8_t *record, size_t record_len,
                            const nodus_seckey_t *sk) {
    return nodus_sign_tagged(sig_out, NODUS_PURPOSE_WITNESS_ADDR,
                              record, record_len, sk);
}

int nodus_verify_witness_addr(const nodus_sig_t *sig,
                              const uint8_t *record, size_t record_len,
                              const nodus_pubkey_t *pk) {
    return nodus_verify_tagged(sig, NODUS_PURPOSE_WITNESS_ADDR,
                                record, record_len, pk);
}

/* Decision docs/plans/decisions/2026-10-28-extension-nodus-site-signing.md,
 * origin addendum: digest = SHA3-512(origin_len_be(4) || origin || message).
 * NDS1 || 0x0C || 00 00 00 40 || digest is always 73 bytes, distinct from
 * raw 32-byte auth nonces / 64-byte TX hashes. */
static int site_message_digest(uint8_t digest[QGP_SHA3_512_DIGEST_LENGTH],
                                const uint8_t *origin, size_t origin_len,
                                const uint8_t *message, size_t message_len) {
    if (!origin || !origin_len || origin_len > UINT32_MAX || !message) return -1;
    if (origin_len > SIZE_MAX - 4 || message_len > SIZE_MAX - 4 - origin_len) return -1;
    const size_t input_len = 4 + origin_len + message_len;
    uint8_t *input = malloc(input_len);
    if (!input) return -1;
    const uint32_t len = (uint32_t)origin_len;
    input[0] = (uint8_t)(len >> 24);
    input[1] = (uint8_t)(len >> 16);
    input[2] = (uint8_t)(len >> 8);
    input[3] = (uint8_t)len;
    memcpy(input + 4, origin, origin_len);
    memcpy(input + 4 + origin_len, message, message_len);
    int rc = qgp_sha3_512(input, input_len, digest);
    qgp_secure_memzero(input, input_len);
    free(input);
    return rc;
}

int nodus_sign_site_message(nodus_sig_t *sig_out,
                            const uint8_t *origin, size_t origin_len,
                            const uint8_t *message, size_t message_len,
                            const nodus_seckey_t *sk) {
    if (!sig_out || !message || !sk) return -1;
    uint8_t digest[QGP_SHA3_512_DIGEST_LENGTH];
    int rc = site_message_digest(digest, origin, origin_len, message, message_len);
    if (rc == 0)
        rc = nodus_sign_tagged(sig_out, NODUS_PURPOSE_SITE_MESSAGE,
                               digest, sizeof(digest), sk);
    qgp_secure_memzero(digest, sizeof(digest));
    return rc;
}

int nodus_verify_site_message(const nodus_sig_t *sig,
                              const uint8_t *origin, size_t origin_len,
                              const uint8_t *message, size_t message_len,
                              const nodus_pubkey_t *pk) {
    if (!sig || !message || !pk) return -1;
    uint8_t digest[QGP_SHA3_512_DIGEST_LENGTH];
    int rc = site_message_digest(digest, origin, origin_len, message, message_len);
    if (rc == 0)
        rc = nodus_verify_tagged(sig, NODUS_PURPOSE_SITE_MESSAGE,
                                 digest, sizeof(digest), pk);
    qgp_secure_memzero(digest, sizeof(digest));
    return rc;
}

/* P2P-PORT F5 — nodus_sign_t3_envelope / nodus_verify_t3_envelope are
 * DELETED with the tier-3 envelope they signed (no caller remained).
 * Purpose 0x03 stays reserved (nodus_sign.h). */

int nodus_sign_value_store(nodus_sig_t *sig_out,
                           const uint8_t *payload, size_t payload_len,
                           const nodus_seckey_t *sk) {
    return nodus_sign_tagged(sig_out, NODUS_PURPOSE_VALUE_STORE,
                              payload, payload_len, sk);
}

int nodus_verify_value_store(const nodus_sig_t *sig,
                             const uint8_t *payload, size_t payload_len,
                             const nodus_pubkey_t *pk) {
    return nodus_verify_tagged(sig, NODUS_PURPOSE_VALUE_STORE,
                                payload, payload_len, pk);
}

int nodus_sign_cert(nodus_sig_t *sig_out,
                    const uint8_t *preimage, size_t preimage_len,
                    const nodus_seckey_t *sk) {
    return nodus_sign_tagged(sig_out, NODUS_PURPOSE_CERT,
                              preimage, preimage_len, sk);
}

int nodus_verify_cert(const nodus_sig_t *sig,
                      const uint8_t *preimage, size_t preimage_len,
                      const nodus_pubkey_t *pk) {
    return nodus_verify_tagged(sig, NODUS_PURPOSE_CERT,
                                preimage, preimage_len, pk);
}

int nodus_sign_prepared_vote(nodus_sig_t *sig_out,
                              const uint8_t *preimage, size_t preimage_len,
                              const nodus_seckey_t *sk) {
    return nodus_sign_tagged(sig_out, NODUS_PURPOSE_PREPARED,
                              preimage, preimage_len, sk);
}

int nodus_verify_prepared_vote(const nodus_sig_t *sig,
                                const uint8_t *preimage, size_t preimage_len,
                                const nodus_pubkey_t *pk) {
    return nodus_verify_tagged(sig, NODUS_PURPOSE_PREPARED,
                                preimage, preimage_len, pk);
}

int nodus_sign_view_ok(nodus_sig_t *sig_out,
                        const uint8_t *preimage, size_t preimage_len,
                        const nodus_seckey_t *sk) {
    return nodus_sign_tagged(sig_out, NODUS_PURPOSE_VIEWOK,
                              preimage, preimage_len, sk);
}

int nodus_verify_view_ok(const nodus_sig_t *sig,
                          const uint8_t *preimage, size_t preimage_len,
                          const nodus_pubkey_t *pk) {
    return nodus_verify_tagged(sig, NODUS_PURPOSE_VIEWOK,
                                preimage, preimage_len, pk);
}

/* ───── Hash / identity helpers (unchanged) ─────────────────────────── */

int nodus_hash(const uint8_t *data, size_t data_len, nodus_key_t *hash_out) {
    if (!data || !hash_out)
        return -1;

    return qgp_sha3_512(data, data_len, hash_out->bytes);
}

int nodus_fingerprint(const nodus_pubkey_t *pk, nodus_key_t *fp_out) {
    if (!pk || !fp_out)
        return -1;

    return qgp_sha3_512(pk->bytes, NODUS_PK_BYTES, fp_out->bytes);
}

int nodus_fingerprint_hex(const nodus_pubkey_t *pk, char *hex_out) {
    if (!pk || !hex_out)
        return -1;

    return qgp_sha3_512_fingerprint(pk->bytes, NODUS_PK_BYTES, hex_out);
}

int nodus_random(uint8_t *buf, size_t len) {
    if (!buf)
        return -1;

    return qgp_platform_random(buf, len);
}
