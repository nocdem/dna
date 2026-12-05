/**
 * @file nodus/tests/test_hf10_z32.c
 * @brief HF-10 Z-32 (plan docs/plans/approved/2026-12-04-hf10.md §8.1,
 *        §15 T-6; P-3 approved 2026-12-04): the multisig descriptor bound
 *        into what a kind-3 signer signs.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  K1  nodus_rt_msig_auth_digest equals SHA3-512(TAG16 "NDS.MSIGAUTH.v1" ‖
 *      leg_auth_digest ‖ dcount ‖ addr × dcount) — a literal computed with
 *      python3 hashlib.sha3_512 for one and for two addresses, and the
 *      argument bounds (dcount 0 / 8, NULL) are refused.
 *  A1  CONTROL, generation 6 (the compiled GEN_TRIE auth hook): kind-3
 *      signatures over the LEG digest verify, whichever descriptor the blob
 *      carries (the unbound descriptor — the R11 attack of
 *      /opt/dna/BUGS.md:389-392 is open below generation 7): vault B's
 *      signatures with vault A's descriptor (same length, sharing K1, K2)
 *      are ACCEPTED and A reads satisfied.
 *  A2  generation 7 (the same hook, a runtime whose `generation` is 7):
 *      signatures over the descriptor-bound digest verify and the verdict
 *      names the right address / satisfaction; signatures over the leg
 *      digest are REFUSED (-1, verdict zeroed); the descriptor swap — B's
 *      descriptor-bound signatures with A's descriptor in the blob — is
 *      REFUSED, in both directions; an extra unsigned descriptor, a
 *      dropped descriptor and a reordered pair (two descriptors) are each
 *      refused; two descriptors signed over [A, B] verify.
 *  A3  the refusal does not depend on the operation: the same positive and
 *      swap cases for CORE SPEND / BURN / TOKEN_CREATE / NAME_REGISTER /
 *      SYSFUND / EVMFUND and SYSTEM STAKE / UNSTAKE / CHAIN_CONFIG-class
 *      legs (the hook reads the leg header and auth bytes, never the call;
 *      the loop proves every leg shape reaches the one verifier).
 *  A4  kind 1 is untouched at generation 7: signatures over the leg digest
 *      verify; signatures over anything else do not.
 *
 * ── WHAT IT REQUIRES ────────────────────────────────────────────────────
 * Compile flag NODUS_EVM_ENABLED (generation 6 runtimes exist only then).
 * No database, no network, no files, no environment. The generation-7
 * runtime is a COPY of the generation-6 entry with `.generation` = 7 (the
 * compiled generation-7 table entry is WP7's: its ruleset hash comes from
 * the vote oracle).
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * Nothing.
 *
 * ── HOW IT CAN LIE ──────────────────────────────────────────────────────
 *  - The leg digest handed to the hook is a fixed 64-byte value, not a
 *    preflight digest: the hook only verifies signatures over it, so what
 *    is proved is the hook's use of the digest, not the digest's own
 *    derivation (env_wire.c's, unchanged here).
 *  - Hook level: no block is applied, so the exec checks that consume the
 *    verdict (ownership, quorum) are not driven here; T-8 drives them.
 *  - The signer side (nodus_v2_msig.c) is WP8's: it must sign the digest
 *    nodus_rt_msig_auth_digest derives; nothing here proves it does.
 *  - K1's literals were computed by this file's author with a second SHA3
 *    implementation; the independent-oracle review of the preimage is
 *    plan row T-4's.
 *  - Written and compiled, NOT RUN by its author (the BUILDER rule).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "witness/nodus_witness_runtime.h"
#include "nodus/nodus_types.h"
#include "nodus/nodus_chain_config.h"
#include "client/nodus_v2_msig.h"

#include "dnac/dnac.h"
#include "dnac/env_wire.h"
#include "dnac/msig_wire.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

#define PK_LEN   ((size_t)QGP_DSA87_PUBLICKEYBYTES)
#define SIG_CAP  ((size_t)QGP_DSA87_SIGNATUREBYTES)
#define N_KEYS   4
enum { K1, K2, K3, KX };

static uint8_t g_pk[N_KEYS][QGP_DSA87_PUBLICKEYBYTES];
static uint8_t g_sk[N_KEYS][QGP_DSA87_SECRETKEYBYTES];

/* vault A = 2-of-3 {K1, K2, K3}; vault B = 2-of-3 {K1, K2, KX}: the same
 * descriptor length, two shared members */
static uint8_t g_descA[DNA_MSIG_MAX_DESC_LEN], g_descB[DNA_MSIG_MAX_DESC_LEN];
static size_t  g_lenA, g_lenB;
static uint8_t g_addrA[64], g_addrB[64];

static const uint8_t k_leg_digest[64] = {
    0x4C, 0x65, 0x67, 0x44, 0x69, 0x67, 0x65, 0x73, 0x74, 0x31, 0x32, 0x33
};                                       /* the rest zero: any fixed value */

static int hex2bin(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static int setup(void) {
    for (int i = 0; i < N_KEYS; i++) {
        uint8_t seed[32];
        memset(seed, 0xB1 + i, sizeof(seed));
        if (qgp_dsa87_keypair_derand(g_pk[i], g_sk[i], seed) != 0) return -1;
    }
    uint8_t keys[3 * QGP_DSA87_PUBLICKEYBYTES];
    for (int i = 0; i < 3; i++)
        memcpy(keys + (size_t)i * PK_LEN, g_pk[K1 + i], PK_LEN);
    if (nodus_v2_msig_desc_from_keys(2, 3, keys, g_descA, sizeof(g_descA),
                                     &g_lenA, g_addrA) != NODUS_V2_SPEND_OK)
        return -1;
    memcpy(keys + 2u * PK_LEN, g_pk[KX], PK_LEN);
    if (nodus_v2_msig_desc_from_keys(2, 3, keys, g_descB, sizeof(g_descB),
                                     &g_lenB, g_addrB) != NODUS_V2_SPEND_OK ||
        g_lenA != g_lenB || memcmp(g_addrA, g_addrB, 64) == 0)
        return -1;
    return 0;
}

/* ── the digest function ──────────────────────────────────────────────── */

static int test_kat(void) {
    uint8_t d[64], a[2][64], got[64], want[64];
    memset(d, 0x11, 64);
    memset(a[0], 0x22, 64);
    memset(a[1], 0x33, 64);
    CHECK(nodus_rt_msig_auth_digest(d, 1, (const uint8_t (*)[64])a, got) == 0,
          "K1 one");
    CHECK(hex2bin("53a780e1a716cdcee0c8750b566618ece28bde2c59c49b29ed0db7dd"
                  "fd184fa5e5b01b37a014561ff17d8434610a29cb2b904322e641dc33"
                  "6708f1cbd013bc51", want, 64) == 0, "K1 literal");
    CHECK(memcmp(got, want, 64) == 0,
          "K1: dcount 1 equals the python3 SHA3-512 of tag16 || digest || "
          "01 || addr");
    CHECK(nodus_rt_msig_auth_digest(d, 2, (const uint8_t (*)[64])a, got) == 0,
          "K1 two");
    CHECK(hex2bin("25aef5747f536e9d03770c0e521f161376a7941d03280060224498e0"
                  "8f67c1b217be9c1a7aedfe6238923222d4facbff0db5fa11757130b0"
                  "16a4f8b9664b2d84", want, 64) == 0, "K1 literal 2");
    CHECK(memcmp(got, want, 64) == 0,
          "K1: dcount 2 equals the python3 SHA3-512 over both addresses");
    CHECK(nodus_rt_msig_auth_digest(d, 0, (const uint8_t (*)[64])a, got) ==
              -1 &&
          nodus_rt_msig_auth_digest(d, 8, (const uint8_t (*)[64])a, got) ==
              -1 &&
          nodus_rt_msig_auth_digest(NULL, 1, (const uint8_t (*)[64])a,
                                    got) == -1 &&
          nodus_rt_msig_auth_digest(d, 1, NULL, got) == -1 &&
          nodus_rt_msig_auth_digest(d, 1, (const uint8_t (*)[64])a,
                                    NULL) == -1,
          "K1: dcount 0 / 8 and NULL arguments are refused");
    OK();
    return 0;
}

/* ── the auth blob and the one-leg envelope ───────────────────────────── */

typedef struct {
    uint8_t *blob;
    size_t   blob_len;
    uint8_t *bytes;                      /* the encoded envelope           */
    size_t   len;
    dna_env_view_t view;
} fx_t;

static int fx_new(fx_t *f) {
    memset(f, 0, sizeof(*f));
    f->blob = malloc(64 * 1024);
    f->bytes = malloc(96 * 1024);
    return (f->blob && f->bytes) ? 0 : -1;
}
static void fx_free(fx_t *f) { free(f->blob); free(f->bytes); }

/* signers (sorted ascending by public key, as the hook requires) sign
 * `sign_digest`; the blob carries the `nd` descriptors in the given order.
 * @return 0 / -1 */
static int blob_make(fx_t *f, const int *who, int n, const uint8_t sign_digest[64],
                     const uint8_t *const *descs, const size_t *dlens, int nd) {
    int ord[N_KEYS];
    for (int i = 0; i < n; i++) ord[i] = who[i];
    for (int i = 1; i < n; i++) {                 /* insertion sort by pk   */
        int k = ord[i], j = i - 1;
        while (j >= 0 && memcmp(g_pk[ord[j]], g_pk[k], PK_LEN) > 0) {
            ord[j + 1] = ord[j];
            j--;
        }
        ord[j + 1] = k;
    }
    size_t off = 0;
    f->blob[off++] = (uint8_t)n;
    for (int i = 0; i < n; i++) {
        size_t sl = 0;
        memcpy(f->blob + off, g_pk[ord[i]], PK_LEN);
        if (qgp_dsa87_sign(f->blob + off + PK_LEN, &sl, sign_digest, 64,
                           g_sk[ord[i]]) != 0 ||
            sl != NODUS_CC_SIG_SIZE)
            return -1;
        off += NODUS_RT_AUTH_SIGNER_LEN;
    }
    if (nd > 0) {
        f->blob[off++] = (uint8_t)nd;
        for (int i = 0; i < nd; i++) {
            f->blob[off++] = (uint8_t)(dlens[i] >> 8);
            f->blob[off++] = (uint8_t)dlens[i];
            memcpy(f->blob + off, descs[i], dlens[i]);
            off += dlens[i];
        }
    }
    f->blob_len = off;
    return 0;
}

static int env_make(fx_t *f, uint32_t domain, uint32_t op, uint8_t kind,
                    uint32_t ruleset_version) {
    static const uint8_t call[1] = { 0 };       /* the hook never reads it */
    dna_env_leg_in_t leg;
    memset(&leg, 0, sizeof(leg));
    leg.hdr.domain_id = domain;
    leg.hdr.runtime_op = op;
    leg.hdr.ruleset_version = ruleset_version;
    leg.hdr.access_mode = DNA_ENV_ACCESS_INVOKE;
    leg.hdr.auth_kind = kind;
    leg.hdr.call_len = sizeof(call);
    leg.hdr.auth_len = (uint32_t)f->blob_len;
    leg.hdr.res_max_effects = 8;
    leg.hdr.res_max_effect_bytes = 16384;
    leg.call_data = call;
    leg.auth_data = f->blob;
    dna_env_in_t in;
    memset(&in, 0, sizeof(in));
    in.fee_amount = DNAC_MIN_FEE_RAW;
    in.res_max_total_units = 400000;
    in.leg_count = 1;
    in.legs = &leg;
    if (dna_env_encode(&in, f->bytes, 96 * 1024, &f->len) != 0) return -1;
    return dna_env_decode(f->bytes, f->len, &f->view);
}

static int run_hook(const nodus_domain_runtime_t *rt, const fx_t *f,
                    nodus_rt_auth_verdict_t *v) {
    nodus_rt_exec_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.leg_auth_digest = k_leg_digest;
    return nodus_rt_auth_dsa87_v1(rt, &f->view, 0, &ctx, v);
}

static void msd(const uint8_t *const *addrs, int nd, uint8_t out[64]) {
    uint8_t a[NODUS_RT_MSIG_MAX_DESC][64];
    for (int i = 0; i < nd; i++) memcpy(a[i], addrs[i], 64);
    if (nodus_rt_msig_auth_digest(k_leg_digest, (uint8_t)nd,
                                  (const uint8_t (*)[64])a, out) != 0)
        memset(out, 0, 64);
}

/* descriptors A and B in ascending address order (the blob's one canonical
 * order) */
static void ab_order(const uint8_t *d[2], size_t l[2], const uint8_t *a[2]) {
    if (memcmp(g_addrA, g_addrB, 64) < 0) {
        d[0] = g_descA; l[0] = g_lenA; a[0] = g_addrA;
        d[1] = g_descB; l[1] = g_lenB; a[1] = g_addrB;
    } else {
        d[0] = g_descB; l[0] = g_lenB; a[0] = g_addrB;
        d[1] = g_descA; l[1] = g_lenA; a[1] = g_addrA;
    }
}

/* ── A1 / A2 / A4 ─────────────────────────────────────────────────────── */

static int test_hook(void) {
    const nodus_domain_runtime_t *c6 =
        nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_CORE);
    CHECK(c6 != NULL, "the generation-6 CORE runtime is compiled");
    nodus_domain_runtime_t c7 = *c6;
    c7.generation = NODUS_RT_GEN_SLASH;

    fx_t f;
    CHECK(fx_new(&f) == 0, "alloc");
    nodus_rt_auth_verdict_t v;
    const int who[2] = { K1, K2 };
    uint8_t dig_a[64], dig_b[64];
    {
        const uint8_t *ad[1] = { g_addrA }, *bd[1] = { g_addrB };
        msd(ad, 1, dig_a);
        msd(bd, 1, dig_b);
    }
    CHECK(memcmp(dig_a, dig_b, 64) != 0 && memcmp(dig_a, k_leg_digest, 64) != 0,
          "the bound digests differ from each other and from the leg digest");

    /* A1 — generation 6 control: signatures over the leg digest, B's
     * signers with A's descriptor in the blob: accepted */
    {
        const uint8_t *dA[1] = { g_descA };
        const size_t lA[1] = { g_lenA };
        CHECK(blob_make(&f, who, 2, k_leg_digest, dA, lA, 1) == 0, "blob");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1,
                       c6->ruleset_version) == 0, "env");
        memset(&v, 0xEE, sizeof(v));
        CHECK(run_hook(c6, &f, &v) == 0 && v.n_msig == 1 &&
              v.msig_satisfied[0] == 1 &&
              memcmp(v.msig_addr[0], g_addrA, 64) == 0,
              "A1: generation 6 — signatures over the LEG digest verify and "
              "vault A reads satisfied");
        /* the open attack: the same signatures with B's descriptor */
        const uint8_t *dB[1] = { g_descB };
        const size_t lB[1] = { g_lenB };
        CHECK(blob_make(&f, who, 2, k_leg_digest, dB, lB, 1) == 0, "blobB");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1,
                       c6->ruleset_version) == 0, "envB");
        CHECK(run_hook(c6, &f, &v) == 0 &&
              memcmp(v.msig_addr[0], g_addrB, 64) == 0,
              "A1: generation 6 — the SAME signatures verify under the "
              "other descriptor (the descriptor is not signed)");
    }
    OK();

    /* A2 — generation 7 */
    {
        const uint8_t *dA[1] = { g_descA }, *dB[1] = { g_descB };
        const size_t lA[1] = { g_lenA }, lB[1] = { g_lenB };

        CHECK(blob_make(&f, who, 2, dig_a, dA, lA, 1) == 0, "blob7");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1,
                       c7.ruleset_version) == 0, "env7");
        memset(&v, 0xEE, sizeof(v));
        CHECK(run_hook(&c7, &f, &v) == 0 && v.n_signers == 2 &&
              v.n_msig == 1 && v.msig_satisfied[0] == 1 &&
              memcmp(v.msig_addr[0], g_addrA, 64) == 0,
              "A2: descriptor-bound signatures verify (A satisfied)");
        CHECK(run_hook(c6, &f, &v) == -1,
              "A2: the same bytes are refused by the generation-6 hook (the "
              "signatures do not cover the leg digest)");

        /* old signatures (over the leg digest) are refused at 7 */
        CHECK(blob_make(&f, who, 2, k_leg_digest, dA, lA, 1) == 0, "blobo");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1,
                       c7.ruleset_version) == 0, "envo");
        memset(&v, 0xEE, sizeof(v));
        CHECK(run_hook(&c7, &f, &v) == -1 && v.n_signers == 0 &&
              v.n_msig == 0,
              "A2: signatures over the LEG digest are refused, verdict "
              "zeroed");

        /* the descriptor swap, both directions */
        CHECK(blob_make(&f, who, 2, dig_b, dA, lA, 1) == 0, "swap1");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1,
                       c7.ruleset_version) == 0, "swap1e");
        CHECK(run_hook(&c7, &f, &v) == -1,
              "A2: B's signatures with A's descriptor are refused");
        CHECK(blob_make(&f, who, 2, dig_a, dB, lB, 1) == 0, "swap2");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1,
                       c7.ruleset_version) == 0, "swap2e");
        CHECK(run_hook(&c7, &f, &v) == -1,
              "A2: A's signatures with B's descriptor are refused");
    }
    OK();

    /* A2 — the descriptor COUNT and ORDER are bound */
    {
        const uint8_t *d[2], *a[2];
        size_t l[2];
        ab_order(d, l, a);
        uint8_t dig2[64], dig1[64];
        msd(a, 2, dig2);
        {
            const uint8_t *a0[1] = { a[0] };
            msd(a0, 1, dig1);
        }
        /* both descriptors signed over [A, B] in canonical order */
        CHECK(blob_make(&f, who, 2, dig2, d, l, 2) == 0, "two");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1,
                       c7.ruleset_version) == 0, "twoe");
        CHECK(run_hook(&c7, &f, &v) == 0 && v.n_msig == 2,
              "A2: two descriptors signed over both addresses verify");
        /* an extra descriptor the signers did not sign over */
        CHECK(blob_make(&f, who, 2, dig1, d, l, 2) == 0, "extra");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1,
                       c7.ruleset_version) == 0, "extrae");
        CHECK(run_hook(&c7, &f, &v) == -1,
              "A2: an extra unsigned descriptor is refused");
        /* a dropped descriptor */
        CHECK(blob_make(&f, who, 2, dig2, d, l, 1) == 0, "drop");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1,
                       c7.ruleset_version) == 0, "dropp");
        CHECK(run_hook(&c7, &f, &v) == -1,
              "A2: a dropped descriptor is refused");
        /* a reordered pair (descending): rejected by the framing rule, at
         * both generations */
        {
            const uint8_t *dr[2] = { d[1], d[0] };
            const size_t lr[2] = { l[1], l[0] };
            CHECK(blob_make(&f, who, 2, dig2, dr, lr, 2) == 0, "rev");
            CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                           NODUS_RT_AUTHKIND_DSA87_MSIG_V1,
                           c7.ruleset_version) == 0, "reve");
            CHECK(run_hook(&c7, &f, &v) == -1,
                  "A2: descriptors out of ascending order are refused");
        }
    }
    OK();

    /* A4 — kind 1 is unchanged at generation 7 */
    {
        const int one[1] = { K1 };
        CHECK(blob_make(&f, one, 1, k_leg_digest, NULL, NULL, 0) == 0, "k1");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MULTI_V1,
                       c7.ruleset_version) == 0, "k1e");
        CHECK(run_hook(&c7, &f, &v) == 0 && v.n_signers == 1 &&
              v.n_msig == 0,
              "A4: a kind-1 leg signed over the leg digest verifies at 7");
        CHECK(blob_make(&f, one, 1, dig_a, NULL, NULL, 0) == 0, "k1b");
        CHECK(env_make(&f, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                       NODUS_RT_AUTHKIND_DSA87_MULTI_V1,
                       c7.ruleset_version) == 0, "k1be");
        CHECK(run_hook(&c7, &f, &v) == -1,
              "A4: a kind-1 leg signed over anything else is refused");
    }
    OK();
    fx_free(&f);
    return 0;
}

/* ── A3: every operation reaches the one verifier ─────────────────────── */

static int test_ops(void) {
    const nodus_domain_runtime_t *c6 =
        nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_CORE);
    const nodus_domain_runtime_t *s6 =
        nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_SYSTEM);
    CHECK(c6 && s6, "the generation-6 runtimes are compiled");
    nodus_domain_runtime_t c7 = *c6, s7 = *s6;
    c7.generation = s7.generation = NODUS_RT_GEN_SLASH;

    struct { const nodus_domain_runtime_t *rt; uint32_t domain, op; } ops[] = {
        { &c7, DNA_DOMAIN_CORE, DNA_CORERULE_SPEND },
        { &c7, DNA_DOMAIN_CORE, DNA_CORERULE_BURN },
        { &c7, DNA_DOMAIN_CORE, DNA_CORERULE_TOKEN_CREATE },
        { &c7, DNA_DOMAIN_CORE, DNA_CORERULE_NAME_REGISTER },
        { &c7, DNA_DOMAIN_CORE, DNA_CORERULE_SYSFUND },
        { &c7, DNA_DOMAIN_CORE, DNA_CORERULE_EVMFUND },
        { &s7, DNA_DOMAIN_SYSTEM, DNA_SYSRULE_STAKE },
        { &s7, DNA_DOMAIN_SYSTEM, DNA_SYSRULE_UNSTAKE },
        { &s7, DNA_DOMAIN_SYSTEM, DNA_SYSRULE_CHAIN_CONFIG },
    };
    fx_t f;
    CHECK(fx_new(&f) == 0, "alloc");
    const int who[2] = { K1, K2 };
    uint8_t dig_a[64], dig_b[64];
    const uint8_t *ad[1] = { g_addrA }, *bd[1] = { g_addrB };
    msd(ad, 1, dig_a);
    msd(bd, 1, dig_b);
    const uint8_t *dA[1] = { g_descA };
    const size_t lA[1] = { g_lenA };
    for (size_t k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
        nodus_rt_auth_verdict_t v;
        char what[96];
        const uint32_t rv = ops[k].rt->ruleset_version;
        CHECK(blob_make(&f, who, 2, dig_a, dA, lA, 1) == 0, "blob");
        CHECK(env_make(&f, ops[k].domain, ops[k].op,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1, rv) == 0, "env");
        snprintf(what, sizeof(what), "A3 domain %u op %u: bound signatures "
                 "verify", (unsigned)ops[k].domain, (unsigned)ops[k].op);
        CHECK(run_hook(ops[k].rt, &f, &v) == 0 && v.msig_satisfied[0] == 1,
              what);
        CHECK(blob_make(&f, who, 2, dig_b, dA, lA, 1) == 0, "blobs");
        CHECK(env_make(&f, ops[k].domain, ops[k].op,
                       NODUS_RT_AUTHKIND_DSA87_MSIG_V1, rv) == 0, "envs");
        snprintf(what, sizeof(what), "A3 domain %u op %u: the descriptor "
                 "swap is refused", (unsigned)ops[k].domain,
                 (unsigned)ops[k].op);
        CHECK(run_hook(ops[k].rt, &f, &v) == -1, what);
    }
    OK();
    fx_free(&f);
    return 0;
}

int main(void) {
    if (setup() != 0) {
        fprintf(stderr, "setup failed\n");
        return 1;
    }
    if (test_kat() != 0) return 1;
    if (test_hook() != 0) return 1;
    if (test_ops() != 0) return 1;
    printf("test_hf10_z32: %d checks passed\n", g_checks);
    return 0;
}
