/**
 * @file nodus/tests/test_hf10_kat.c
 * @brief HF-10 WP7, plan row T-4 (C side): the generation-7 vote literal D7
 *        with the generation-6 literal D6 as control, and the two
 *        generation-7 ruleset hashes it binds — all as hex / integer
 *        LITERALS typed in this file, compared with what the C code
 *        derives. The independent Python oracle (shared/dnac/tests/
 *        hf10_vote_oracle.py, written by another author after this file) is
 *        the cross-check of the literals; this file is the C half.
 *
 * Plan docs/plans/approved/2026-12-04-hf10.md §4.1 (D7 =
 * dna_rolegen_vote_digest(7, 6, SYS-gen7 hash, CORE-gen7 hash, spec 1,
 * Foundation owner, HF10_VOTE_CONSTS = [1, 100, 3, 84, 83 E - 1, 1])),
 * §6.4, §6.5, §14 P-1 / P-9 / P-12, §15 T-4; the approved HF-9 precedent
 * test_hf9_kat.c.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  1. CONTROL: dna_rolegen_vote_digest(6, 5, S6, C6, 1, K8, [1024, 4, 4,
 *     16]) == 0x1f12a7f0b824ae45 (D6), with S6 / C6 the typed generation-6
 *     ruleset hashes — the constructor and the typed hashes are the ones
 *     the shipped D6 was derived from.
 *  2. The typed generation-7 hashes: SYSTEM v13 =
 *     9610e9f4…19e374 and CORE v12 = 9ae3677a…3299c2 equal (a) the pins
 *     compiled in the runtime table (generation 7 slice) and (b)
 *     dna_ruleset_desc_hash over the compiled generation-7 descriptors,
 *     and each differs from generation 6's.
 *  3. D7: the digest over (7, 6, S7, C7, 1, K8, [1, 100, 3, 84, 83 E - 1,
 *     1]) equals the typed literal for E = 720 (0x71dfb510f0efea1e), E =
 *     15 (0x103c03900c6d770b) and E = 30 (0x625ef29093bf70d9) — the three
 *     epoch lengths a build of this tree is compiled with — the preimage
 *     is 272 bytes, and the dnac.h literal equals the one of the compiled E
 *     where that E is one of the three.
 *  4. One source: the constants the vote binds are the ones the penalty
 *     arithmetic (nodus_witness_v2_slash.h) and the host's evidence
 *     parameters read — numerator 1, denominator 100, multiplier 3,
 *     W = 84, N = 83 E - 1 (the host function and the macro agree), D = 1.
 *  5. Drift: the digest moves with every constant (each of the six changed
 *     by one), the order, the count, the base generation and the spec
 *     version.
 *
 * ── WHAT IT REQUIRES ────────────────────────────────────────────────────
 * Compile flag NODUS_EVM_ENABLED (generation 7 exists only there; the
 * target is registered only in that configuration). Lines 2 and 3's
 * compiled-literal parts are compiled only under
 * DNAC_HF6_FOUNDATION_OWNER_IS_DEFAULT (the owner is hashed). No
 * environment, no files, no fault injection.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * Nothing.
 *
 * ── HOW IT CAN LIE ──────────────────────────────────────────────────────
 *  - The literals were computed by the author of the C code with
 *    hf9_vote_oracle.py's own layout helpers (whose controls reproduce the
 *    pinned generation-4 / -5 / -6 values); the generation-7 values rest
 *    on the plan's rule "only ruleset_version bumped (13 / 12)". Until the
 *    independent oracle is run against them they prove self-consistency of
 *    the C code with that layout, not the layout (the CRYPTO-02 note).
 *  - A build compiled with another DNAC_EPOCH_LENGTH still passes line 3's
 *    three typed values (they are re-derived with the explicit E), and its
 *    compiled literal is only compared when E is one of the three.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_cmt_host.h"
#include "witness/nodus_witness_v2_slash.h"

#include "dnac/dnac.h"
#include "dnac/domain_wire.h"
#include "dnac/ledger_ids.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { \
    if (!(cond)) { fprintf(stderr, "CHECK fail at %s:%d: %s\n", \
        __FILE__, __LINE__, #cond); exit(1); } } while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

/* gen-6 hashes (the hf9 oracle's, typed) and the gen-7 hashes (computed
 * with hf9_vote_oracle.py's layout helpers, SELF-CONSISTENT, see above) */
#define S6_HEX \
    "817ec157033afe44c88a3a01cab796380907f17aa50b55d607de10e620eb4e63" \
    "282aabad563ce4ff43b313de7d51579a76319d95f50c583c7d66bce221c5494f"
#define C6_HEX \
    "2b841a28beddfac9bcdedd4126149a60f1e9c7cfd896c19bd7df7212443a04af" \
    "f5b88a066e6ad6b9741a855656d23620049109f3a545c1ab4a9f30f2c0156b26"
#define S7_HEX \
    "9610e9f473be3fc6bab76c46871af77149742512ea12eb2b556ade78377e98e8" \
    "1aeb0545c27ec3312f4502215fb270c3181dc97168fdedfadbccded38419e374"
#define C7_HEX \
    "9ae3677a1bfc4518428511aa24b33e932fbf80f7f98cacd2cadb8ed20aaf2fc4" \
    "309f344b392358155cb1c5ab83ec49efbccd9451af71f84eb96b6e24673299c2"

#define D6_LIT       0x1f12a7f0b824ae45ULL
#define D7_E720_LIT  0x71dfb510f0efea1eULL
#define D7_E15_LIT   0x103c03900c6d770bULL
#define D7_E30_LIT   0x625ef29093bf70d9ULL

static int nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static void unhex64(const char *h, uint8_t out[64]) {
    CHECK(strlen(h) == 128u);
    for (int i = 0; i < 64; i++) {
        int a = nib(h[2 * i]), b = nib(h[2 * i + 1]);
        CHECK(a >= 0 && b >= 0);
        out[i] = (uint8_t)(a << 4 | b);
    }
}

/* the consts of D7 for an explicit epoch length */
static void consts_for(uint64_t E, uint64_t c[6]) {
    c[0] = 1; c[1] = 100; c[2] = 3; c[3] = 84; c[4] = 83u * E - 1u; c[5] = 1;
}

static uint64_t d7_for(const uint8_t s7[64], const uint8_t c7[64],
                       const uint8_t owner[64], uint32_t gen, uint32_t base,
                       uint32_t spec, const uint64_t *k, uint32_t nk) {
    uint64_t d = 0;
    CHECK(dna_rolegen_vote_digest(gen, base, s7, c7, spec, owner, k, nk, &d)
          == 0);
    return d;
}

int main(void) {
    static const uint8_t owner[] = DNAC_HF6_FOUNDATION_OWNER;
    _Static_assert(sizeof(owner) == 64, "the compiled owner is 64 bytes");
    uint8_t S6[64], C6[64], S7[64], C7[64];
    unhex64(S6_HEX, S6); unhex64(C6_HEX, C6);
    unhex64(S7_HEX, S7); unhex64(C7_HEX, C7);

#ifdef DNAC_HF6_FOUNDATION_OWNER_IS_DEFAULT
    /* 1. CONTROL: D6 */
    {
        const uint64_t k6[4] = { 1024u, 4u, 4u, 16u };
        CHECK(d7_for(S6, C6, owner, 6, 5, 1, k6, 4) == D6_LIT); OK();
        CHECK(D6_LIT == (uint64_t)DNAC_CFG_RULESET_GEN_TRIE_D); OK();
    }
#endif

    /* 2. the typed generation-7 hashes == the compiled pins == the
     *    descriptors' own hash, and not generation 6's */
    {
        const nodus_domain_runtime_t *s =
            nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_SYSTEM);
        const nodus_domain_runtime_t *c =
            nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_CORE);
        uint8_t h[64];
        CHECK(s && c); OK();
        CHECK(s->ruleset_version == 13u && c->ruleset_version == 12u); OK();
        CHECK(S7[0] == 0x96 && S7[63] == 0x74 &&
              C7[0] == 0x9a && C7[63] == 0xc2); OK();
        CHECK(memcmp(s->ruleset_hash, S7, 64) == 0); OK();
        CHECK(memcmp(c->ruleset_hash, C7, 64) == 0); OK();
        CHECK(dna_ruleset_desc_hash(&s->descriptor, h) == 0 &&
              memcmp(h, S7, 64) == 0); OK();
        CHECK(dna_ruleset_desc_hash(&c->descriptor, h) == 0 &&
              memcmp(h, C7, 64) == 0); OK();
        CHECK(memcmp(S7, S6, 64) != 0 && memcmp(C7, C6, 64) != 0); OK();
    }

    /* 3. D7 for the three epoch lengths */
    _Static_assert(DNA_ROLEGEN_PREIMAGE_LEN(6) == 272,
                   "the D7 preimage is 272 bytes");
    OK();
#ifdef DNAC_HF6_FOUNDATION_OWNER_IS_DEFAULT
    {
        uint64_t k[6];
        consts_for(720, k);
        CHECK(d7_for(S7, C7, owner, 7, 6, 1, k, 6) == D7_E720_LIT); OK();
        consts_for(15, k);
        CHECK(d7_for(S7, C7, owner, 7, 6, 1, k, 6) == D7_E15_LIT); OK();
        consts_for(30, k);
        CHECK(d7_for(S7, C7, owner, 7, 6, 1, k, 6) == D7_E30_LIT); OK();
        /* the three differ (N is the only constant that moves) */
        CHECK(D7_E720_LIT != D7_E15_LIT && D7_E720_LIT != D7_E30_LIT &&
              D7_E15_LIT != D7_E30_LIT); OK();
    }
#if DNAC_EPOCH_LENGTH == 720
    CHECK((uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D == D7_E720_LIT); OK();
#elif DNAC_EPOCH_LENGTH == 15
    CHECK((uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D == D7_E15_LIT); OK();
#elif DNAC_EPOCH_LENGTH == 30
    CHECK((uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D == D7_E30_LIT); OK();
#endif
#endif

    /* the compiled wrapper == the constructor over the compiled values */
    {
        uint64_t w = 0;
        uint64_t k[6];
        consts_for((uint64_t)DNAC_EPOCH_LENGTH, k);
        CHECK(nodus_runtime_gen7_vote_digest(&w) == 0); OK();
        CHECK(d7_for(S7, C7, owner, 7, 6, DNAC_HF10_SWITCH_SPEC_VERSION, k, 6)
              == w); OK();
        CHECK(w == (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D); OK();
        CHECK(nodus_runtime_gen7_vote_digest(NULL) == -1); OK();
        CHECK(w <= 0x7FFFFFFFFFFFFFFFULL); OK();
    }

    /* 4. one source for the constants */
    CHECK(NODUS_V2_SLASH_BASE_NUM == 1 && NODUS_V2_SLASH_BASE_DEN == 100 &&
          NODUS_V2_SLASH_CORR_MULT == 3 && NODUS_V2_SLASH_WINDOW_EPOCHS == 84);
    OK();
    CHECK(NODUS_V2_SLASH_MAX_AGE_BLOCKS ==
          83u * (uint64_t)DNAC_EPOCH_LENGTH - 1u); OK();
    CHECK((int64_t)NODUS_V2_SLASH_MAX_AGE_BLOCKS ==
          nodus_cmt_hf10_max_age_blocks((int64_t)DNAC_EPOCH_LENGTH)); OK();
    CHECK(NODUS_V2_SLASH_MAX_AGE_DURATION_NS == 1); OK();
    CHECK(nodus_cmt_hf10_max_age_blocks(720) == 59759 &&
          nodus_cmt_hf10_max_age_blocks(15) == 1244 &&
          nodus_cmt_hf10_max_age_blocks(30) == 2489); OK();

    /* 5. drift: every input of the digest moves it */
    {
        uint64_t k[6], k2[6], d0, d;
        consts_for(720, k);
        d0 = d7_for(S7, C7, owner, 7, 6, 1, k, 6);
        for (int i = 0; i < 6; i++) {
            memcpy(k2, k, sizeof(k));
            k2[i] += 1u;
            d = d7_for(S7, C7, owner, 7, 6, 1, k2, 6);
            CHECK(d != d0); OK();
        }
        memcpy(k2, k, sizeof(k));            /* reordered */
        k2[0] = k[1]; k2[1] = k[0];
        CHECK(d7_for(S7, C7, owner, 7, 6, 1, k2, 6) != d0); OK();
        CHECK(d7_for(S7, C7, owner, 7, 6, 1, k, 5) != d0); OK();   /* count */
        CHECK(d7_for(S7, C7, owner, 7, 5, 1, k, 6) != d0); OK();   /* base  */
        CHECK(d7_for(S7, C7, owner, 6, 6, 1, k, 6) != d0); OK();   /* gen   */
        CHECK(d7_for(S7, C7, owner, 7, 6, 2, k, 6) != d0); OK();   /* spec  */
        CHECK(d7_for(S6, C6, owner, 7, 6, 1, k, 6) != d0); OK();   /* pins  */
    }

    printf("test_hf10_kat: %d checks passed\n", g_checks);
    return 0;
}
