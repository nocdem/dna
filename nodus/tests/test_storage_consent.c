/**
 * @file nodus/tests/test_storage_consent.c
 * @brief Light storage node, package 7, point 6 (plan docs/plans/approved/
 *        2026-12-23-light-storage-node.md section 11, row 7): the consent
 *        signer that left nodus-cli.c (tools/nodus_storage_consent.c) writes
 *        what nodus-cli wrote before.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  OLD_SIGNER below is the body that stood in nodus-cli.c cmd_validator_
 *  consent after the expiry and chain checks, copied here unchanged in its
 *  calls (message, sign, verify, text encode). For a fixed key (derived from
 *  a fixed seed), fixed chain id, owner and expiry, and each of the two
 *  operations (stake, storage register), the new function's text equals the
 *  old text byte for byte in everything before the `sig` line, has the same
 *  length, and its signature verifies under the key the text names. The
 *  signature itself CANNOT be compared byte for byte: ML-DSA-87 signing in
 *  the vendored reference draws randomness (checked here too: two signatures
 *  over one message differ, so a byte-equal compare of whole texts would be
 *  a test that fails by chance). Refusals: NULL, an operation the codec does
 *  not know (op 2), a subject that breaks the op rule, and a secret key that
 *  does not belong to the embedded public key (NODUS_SC_ERR_SIGN).
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  Seed 32 x 0x5A; chain id, owner, expiry as set in make_consent(). No
 *  environment, no file, no network.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - OLD_SIGNER is a transcription, not the old binary: a later edit of
 *    nodus-cli.c cannot be seen here. It is the same transcription the
 *    review of this package compares with `git diff` of nodus-cli.c.
 *  - The `sig` line is checked by its verification, not by its bytes.
 *
 * ── MUTATION (one line; apply, build, run, expect a failure) ────────────
 *  M1  nodus_storage_consent.c: swap c->chain32 and c->owner_fp in the
 *      dna_valbind_consent_msg call -> the signature no longer verifies
 *      under the message the text names ("new signature verifies").
 *
 * Leaves behind: nothing.
 */

#include "nodus_storage_consent.h"

#include "crypto/sign/qgp_dilithium.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static uint8_t g_pk[DNA_VALBIND_PUBKEY_LEN];
static uint8_t g_sk[DNA_VALBIND_SECKEY_LEN];

static void make_consent(nodus_v2_consent_t *c, uint8_t op) {
    memset(c, 0, sizeof(*c));
    c->op = op;
    memset(c->chain32, 0xC1, sizeof(c->chain32));
    memset(c->owner_fp, 0x0F, sizeof(c->owner_fp));
    memcpy(c->consensus_pk, g_pk, sizeof(g_pk));
    c->expiry = 1413999;
}

/* The body of nodus-cli.c cmd_validator_consent, from "the §6.1 message and
 * its ctx signature" to the end of the encoding, as it was before this
 * package. Returns 0 and the text, or the line number of its failure. */
static int old_signer(nodus_v2_consent_t *c, const uint8_t *sk, char **text,
                      size_t *tl) {
    uint8_t msg[DNA_VALBIND_MSG_LEN];
    size_t sl = 0;
    if (dna_valbind_consent_msg(msg, c->chain32, c->op, c->subject,
                                c->owner_fp, c->consensus_pk,
                                c->expiry) != 0)
        return 1;
    if (dna_valbind_consent_sign(c->sig, &sl, msg, sk) != 0 ||
        sl != DNA_VALBIND_SIG_LEN ||
        dna_valbind_consent_verify(c->sig, sl, msg) != 0)
        return 2;
    if (nodus_v2_consent_text_encode(c, text, tl) != NODUS_V2_SPEND_OK)
        return 3;
    return 0;
}

/* offset of the last line "sig " in a container text, or -1 */
static long sig_line(const char *t, size_t n) {
    for (size_t i = n; i-- > 0;)
        if (i >= 1 && t[i - 1] == '\n' && n - i > 4 &&
            memcmp(t + i, "sig ", 4) == 0)
            return (long)i;
    return -1;
}

static int same_but_sig(uint8_t op, const char *name) {
    nodus_v2_consent_t co, cn;
    char *old_t = NULL, *new_t = NULL;
    size_t old_l = 0, new_l = 0;
    make_consent(&co, op);
    make_consent(&cn, op);
    CHECK(old_signer(&co, g_sk, &old_t, &old_l) == 0, name);
    CHECK(nodus_storage_consent_sign(&cn, g_sk, &new_t, &new_l) ==
          NODUS_SC_OK, name);
    CHECK(old_t && new_t && old_l == new_l, "same length");
    CHECK(new_t[new_l] == '\0', "NUL terminated");
    long so = sig_line(old_t, old_l), sn = sig_line(new_t, new_l);
    CHECK(so > 0 && so == sn, "the sig line is where it was");
    CHECK(memcmp(old_t, new_t, (size_t)so) == 0,
          "every line before sig is byte for byte the old text");

    /* the new text parses, and its signature verifies under its own key */
    nodus_v2_consent_t pn;
    CHECK(nodus_v2_consent_text_parse(new_t, new_l, &pn) == NODUS_V2_SPEND_OK,
          "new text parses");
    CHECK(pn.op == op && pn.expiry == cn.expiry &&
          memcmp(pn.consensus_pk, g_pk, sizeof(g_pk)) == 0 &&
          memcmp(pn.sig, cn.sig, DNA_VALBIND_SIG_LEN) == 0,
          "parsed fields");
    uint8_t msg[DNA_VALBIND_MSG_LEN];
    CHECK(dna_valbind_consent_msg(msg, pn.chain32, pn.op, pn.subject,
                                  pn.owner_fp, pn.consensus_pk,
                                  pn.expiry) == 0, "message of the text");
    CHECK(dna_valbind_consent_verify(pn.sig, DNA_VALBIND_SIG_LEN, msg) == 0,
          "new signature verifies");
    /* and it is not the old signature (randomized signing) */
    CHECK(memcmp(co.sig, cn.sig, DNA_VALBIND_SIG_LEN) != 0,
          "two signatures over one message differ");
    free(old_t);
    free(new_t);
    return 0;
}

int main(void) {
    uint8_t seed[32];
    memset(seed, 0x5A, sizeof(seed));
    if (qgp_dsa87_keypair_derand(g_pk, g_sk, seed) != 0) {
        fprintf(stderr, "key derivation failed\n");
        return 1;
    }

    if (same_but_sig(DNA_VALBIND_OP_STORAGE_REGISTER, "storage")) return 1;
    if (same_but_sig(DNA_VALBIND_OP_STAKE, "stake")) return 1;

    /* refusals */
    {
        nodus_v2_consent_t c;
        char *t = NULL;
        size_t l = 0;
        make_consent(&c, DNA_VALBIND_OP_STORAGE_REGISTER);
        CHECK(nodus_storage_consent_sign(NULL, g_sk, &t, &l) ==
              NODUS_SC_ERR_ARG, "NULL consent");
        CHECK(nodus_storage_consent_sign(&c, NULL, &t, &l) ==
              NODUS_SC_ERR_ARG, "NULL key");
        CHECK(nodus_storage_consent_sign(&c, g_sk, NULL, &l) ==
              NODUS_SC_ERR_ARG, "NULL text");

        make_consent(&c, DNA_VALBIND_OP_ROTATE);  /* the codec knows op 2 only
                                                   * with a non-zero subject */
        CHECK(nodus_storage_consent_sign(&c, g_sk, &t, &l) ==
              NODUS_SC_ERR_MESSAGE && t == NULL, "op 2 with a zero subject");

        make_consent(&c, DNA_VALBIND_OP_STORAGE_REGISTER);
        c.subject[3] = 1;                         /* op 3 needs a zero subject */
        CHECK(nodus_storage_consent_sign(&c, g_sk, &t, &l) ==
              NODUS_SC_ERR_MESSAGE && t == NULL, "subject breaks the rule");

        make_consent(&c, DNA_VALBIND_OP_STORAGE_REGISTER);
        uint8_t pk2[DNA_VALBIND_PUBKEY_LEN], sk2[DNA_VALBIND_SECKEY_LEN];
        uint8_t seed2[32];
        memset(seed2, 0xA5, sizeof(seed2));
        CHECK(qgp_dsa87_keypair_derand(pk2, sk2, seed2) == 0, "second key");
        CHECK(nodus_storage_consent_sign(&c, sk2, &t, &l) ==
              NODUS_SC_ERR_SIGN && t == NULL,
              "a key that is not the embedded one");
    }

    printf("test_storage_consent: %d checks passed\n", g_checks);
    return 0;
}
