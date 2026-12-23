/**
 * @file test_storage_pure.c
 * @brief Storage package 1 (docs/plans/approved/2026-12-23-light-storage-
 *        node.md §9 "Not a defect, but an obstacle", §10 T1): the pure
 *        storage functions moved to src/storage/nodus_storage_pure.c, and
 *        the sources the light storage node needs (trie proof
 *        verification, full trie rebuild, the segment reader, the probe
 *        module) linked into ONE program on Linux and on Windows.
 *
 * WHAT IT PROVES
 *   A  nodus_storage_eligible_height: values, both borders of each
 *      segment, past the last block, a non-ascending or repeating list,
 *      k = 0, the overflow border (k = UINT64_MAX / P allowed, one more
 *      refused), and that no output is written on a refusal. Before the
 *      move only three points were pinned (test_storage_b2.c, "pure
 *      helper: position -> height"); these values hold before and after
 *      the move, they come from the formula in the header, not from the
 *      code.
 *   B  nodus_stprobe_samples (the probe module, calls A): each sampled
 *      height equals the height derived here from the same x_i with
 *      the formula (position = BE64(x_i[0..8)) mod B), lies inside one of
 *      the listed segments, and the bad arguments are refused.
 *   C  nodus_seg_probe_sample: every argument refusal is FAULT, a
 *      directory that holds no segment is NOT_HELD, and the byte-for-byte
 *      equality of the file answer with the block-store answer stays
 *      pinned by test_storage_segment.c (t_probe_from_file), which runs
 *      the same function from its new file.
 *   D  segment reader / names: seg_of_height borders, name_parse refusals,
 *      seg_held on an absent directory. A full segment build and check is
 *      exercised on Windows by test_seg_file_win (fixture made on Linux by
 *      test_storage_segment, case win_fixture) and on Linux by
 *      test_storage_segment; this file proves they are LINKED here.
 *   E  trie: a trie built and committed through evm_trie_* equals the full
 *      rebuild over the same rows (the witness's own cross-check); the
 *      keccak mode of the full rebuild reproduces the Ethereum empty-trie
 *      root (same vector as shared/evm/trie/test_trie.c); a batch proof
 *      for present and absent keys verifies and returns the leaf values; a
 *      removed node and a flipped node are refused; the empty root takes
 *      an empty bundle.
 *
 * COMPILE FLAGS / ENVIRONMENT: none beyond the build's (the segment size P
 *   is DNA_V2_SEGMENT_BLOCKS of the build; no value here names 17280).
 *   Nothing is written to disk, no network, no clock.
 *
 * HOW IT CAN PASS FALSELY: the trie part uses an in-memory store and 40
 *   keys: it shows the sources link and agree with each other and with the
 *   Ethereum empty root, not production sizes. Part C's NOT_HELD case uses
 *   a directory that does not exist; a held segment is not built here.
 *
 * Linux: ctest test_storage_pure. Windows: a static .exe (no ctest entry),
 *   run natively or under Wine. Exit 0 = all checks passed; the failed
 *   checks are printed.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

/* The two witness headers declare both moved functions on either side of
 * the move (before it: their own definitions' files; after it: through
 * storage/nodus_storage_pure.h), so this test builds unchanged on the
 * parent commit. */
#include "witness/nodus_witness_v2_storage.h"   /* nodus_storage_eligible_height */
#include "witness/nodus_witness_storage_probe.h"
#include "witness/nodus_witness_storage_segment.h"  /* nodus_seg_probe_sample */

#include "dnac/ledger_roots_v2.h"
#include "crypto/hash/qgp_sha3.h"

#include "evm_trie.h"
#include "evm_trie_full.h"
#include "evm_trie_proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;

#define CHECK(cond, ...)                                                    \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                     \
            printf(__VA_ARGS__);                                            \
            printf("\n");                                                   \
            g_fail++;                                                       \
        }                                                                   \
    } while (0)

#define P ((uint64_t)DNA_V2_SEGMENT_BLOCKS)

/* ── A: nodus_storage_eligible_height ───────────────────────────────── */

#define KEEP 0xA5A5A5A5A5A5A5A5ull   /* an output value no call may touch */

static void test_eligible_height(void) {
    uint64_t h = 0;
    const uint64_t ks[2] = { 2, 5 };

    CHECK(nodus_storage_eligible_height(ks, 2, 0, &h) == 0 &&
          h == P + 1, "position 0 is the first height of k = 2");
    CHECK(nodus_storage_eligible_height(ks, 2, P - 1, &h) == 0 &&
          h == 2 * P, "position P-1 is the last height of k = 2");
    CHECK(nodus_storage_eligible_height(ks, 2, P, &h) == 0 &&
          h == 4 * P + 1, "position P is the first height of k = 5");
    CHECK(nodus_storage_eligible_height(ks, 2, 2 * P - 1, &h) == 0 &&
          h == 5 * P, "position 2P-1 is the last height of k = 5");
    h = KEEP;
    CHECK(nodus_storage_eligible_height(ks, 2, 2 * P, &h) != 0 && h == KEEP,
          "position 2P is past the last block, nothing written");
    CHECK(nodus_storage_eligible_height(ks, 2, UINT64_MAX, &h) != 0 && h == KEEP,
          "position UINT64_MAX is past the last block, nothing written");

    const uint64_t k1[1] = { 1 };
    CHECK(nodus_storage_eligible_height(k1, 1, 0, &h) == 0 && h == 1,
          "k = 1, position 0 is height 1");
    CHECK(nodus_storage_eligible_height(k1, 1, P - 1, &h) == 0 && h == P,
          "k = 1, position P-1 is height P");
    h = KEEP;
    CHECK(nodus_storage_eligible_height(k1, 1, P, &h) != 0 && h == KEEP,
          "k = 1 holds P blocks only, nothing written");

    /* only the first n entries are read */
    CHECK(nodus_storage_eligible_height(ks, 1, P, &h) != 0 && h == KEEP,
          "n = 1 hides the second segment, nothing written");

    /* refusals */
    const uint64_t desc[2] = { 5, 2 }, same[2] = { 3, 3 }, zero[1] = { 0 };
    h = KEEP;
    CHECK(nodus_storage_eligible_height(NULL, 1, 0, &h) != 0, "NULL list");
    CHECK(nodus_storage_eligible_height(ks, 2, 0, NULL) != 0, "NULL output");
    CHECK(nodus_storage_eligible_height(ks, 0, 0, &h) != 0, "n = 0");
    CHECK(nodus_storage_eligible_height(desc, 2, 0, &h) != 0,
          "a descending list, even for a position inside the first entry");
    CHECK(nodus_storage_eligible_height(same, 2, 0, &h) != 0,
          "a repeated k");
    CHECK(nodus_storage_eligible_height(zero, 1, 0, &h) != 0, "k = 0");
    CHECK(h == KEEP, "no output written on a refusal");

    /* the overflow border: (k-1)*P + 1 + (P-1) = k*P must not wrap */
    const uint64_t kmax = UINT64_MAX / P;
    const uint64_t big[1] = { kmax };
    const uint64_t over[1] = { kmax + 1 };
    CHECK(nodus_storage_eligible_height(big, 1, 0, &h) == 0 &&
          h == (kmax - 1) * P + 1, "k = UINT64_MAX / P: first height");
    CHECK(nodus_storage_eligible_height(big, 1, P - 1, &h) == 0 &&
          h == kmax * P, "k = UINT64_MAX / P: last height, no wrap");
    h = KEEP;
    CHECK(nodus_storage_eligible_height(over, 1, 0, &h) != 0 && h == KEEP,
          "k = UINT64_MAX / P + 1 refused, nothing written");
}

/* ── B: nodus_stprobe_samples ───────────────────────────────────────── */

static uint64_t be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void test_probe_samples(void) {
    uint8_t nonce[DNA_V2_STORAGE_NONCE_LEN], target[64];
    for (size_t i = 0; i < sizeof(nonce); i++) nonce[i] = (uint8_t)(0xA1 + i);
    for (size_t i = 0; i < sizeof(target); i++) target[i] = (uint8_t)(0xB2 ^ i);
    const uint64_t ks[2] = { 1, 3 };
    const uint64_t B = 2 * P;
    uint8_t x[DNA_V2_STORAGE_SAMPLES][64];
    uint64_t h[DNA_V2_STORAGE_SAMPLES];

    CHECK(nodus_stprobe_samples(nonce, target, ks, 2, x, h) == 0, "samples");
    for (uint32_t i = 0; i < DNA_V2_STORAGE_SAMPLES; i++) {
        uint8_t xi[64];
        CHECK(dna_v2_storage_sample_x(nonce, target, i, xi) == 0 &&
              memcmp(xi, x[i], 64) == 0, "x_%u is the shared derivation",
              (unsigned)i);
        const uint64_t pos = be64(x[i]) % B;
        const uint64_t want = (ks[pos / P] - 1) * P + 1 + pos % P;
        CHECK(h[i] == want, "sample %u: height %llu, formula %llu",
              (unsigned)i, (unsigned long long)h[i],
              (unsigned long long)want);
        const uint64_t seg = (h[i] - 1) / P + 1;
        CHECK(seg == 1 || seg == 3, "sample %u lies in a listed segment",
              (unsigned)i);
    }
    CHECK(nodus_stprobe_samples(NULL, target, ks, 2, x, h) != 0, "no nonce");
    CHECK(nodus_stprobe_samples(nonce, NULL, ks, 2, x, h) != 0, "no target");
    CHECK(nodus_stprobe_samples(nonce, target, NULL, 2, x, h) != 0, "no list");
    CHECK(nodus_stprobe_samples(nonce, target, ks, 0, x, h) != 0, "n = 0");
    /* there is no 4096 cap any more (light storage plan D-4): the only bound
     * is that B = n * P fits a u64 (the old line pinned n = 4097 refused; a
     * list that long is now sized by the data and is tested in
     * test_storage_reporter_h2.c) */
    CHECK(nodus_stprobe_samples(nonce, target, ks,
                                (size_t)(UINT64_MAX /
                                         (uint64_t)DNA_V2_SEGMENT_BLOCKS) + 1u,
                                x, h) != 0,
          "n above the u64 bound of B = n x P");
}

/* ── C: nodus_seg_probe_sample ──────────────────────────────────────── */

static void test_probe_sample_from_file(void) {
    uint8_t x[64], out[64];
    size_t off = 0;
    memset(x, 0x5A, sizeof(x));
    const char *none = "nodus_storage_pure_no_such_directory";

    CHECK(nodus_seg_probe_sample(NULL, x, 1, 1, out, sizeof(out), &off) ==
          NODUS_STPROBE_REF_FAULT, "no directory");
    CHECK(nodus_seg_probe_sample(none, NULL, 1, 1, out, sizeof(out), &off) ==
          NODUS_STPROBE_REF_FAULT, "no x");
    CHECK(nodus_seg_probe_sample(none, x, 1, 1, NULL, sizeof(out), &off) ==
          NODUS_STPROBE_REF_FAULT, "no output");
    CHECK(nodus_seg_probe_sample(none, x, 1, 1, out, sizeof(out), NULL) ==
          NODUS_STPROBE_REF_FAULT, "no offset");
    CHECK(nodus_seg_probe_sample(none, x, 0, 1, out, sizeof(out), &off) ==
          NODUS_STPROBE_REF_FAULT, "B = 0");
    CHECK(nodus_seg_probe_sample(none, x, 1, 0, out, sizeof(out), &off) ==
          NODUS_STPROBE_REF_FAULT, "height 0");
    CHECK(nodus_seg_probe_sample(none, x, 1, 1, out, sizeof(out), &off) ==
          NODUS_STPROBE_REF_NOT_HELD, "a directory with no segment");
    CHECK(off == 0, "nothing appended when nothing is held");
}

/* ── D: segment names and heights ───────────────────────────────────── */

static void test_segment_names(void) {
    uint64_t k = 0;
    CHECK(nodus_seg_of_height(0) == 0, "height 0 has no segment");
    CHECK(nodus_seg_of_height(1) == 1, "height 1 is segment 1");
    CHECK(nodus_seg_of_height(P) == 1, "height P is segment 1");
    CHECK(nodus_seg_of_height(P + 1) == 2, "height P+1 is segment 2");
    CHECK(nodus_seg_name_parse("seg-", &k) != 0, "no number");
    CHECK(nodus_seg_name_parse("seg-0", &k) != 0, "k = 0");
    CHECK(nodus_seg_name_parse("seg-1", &k) != 0, "no suffix");
    CHECK(nodus_seg_name_parse("xyz-1.dat", &k) != 0, "another prefix");
    CHECK(nodus_seg_name_parse(NULL, &k) != 0, "NULL name");
    CHECK(nodus_seg_held("nodus_storage_pure_no_such_directory", 1) == 0,
          "an absent directory holds nothing");
    CHECK(nodus_seg_v_str(NODUS_SEG_V_OK) != NULL, "a name for every verdict");
}

/* ── E: trie proof, full rebuild ────────────────────────────────────── */

typedef struct {
    uint8_t  digest[64];
    uint8_t *data;
    size_t   len;
} slot_t;

typedef struct {
    slot_t *v;
    size_t  n, cap;
} mem_store_t;

static int ms_get(void *ctx, const uint8_t d[64], uint8_t **rlp, size_t *len) {
    mem_store_t *s = ctx;
    for (size_t i = 0; i < s->n; i++) {
        if (memcmp(s->v[i].digest, d, 64) != 0) continue;
        uint8_t *p = malloc(s->v[i].len);
        if (!p) return -2;
        memcpy(p, s->v[i].data, s->v[i].len);
        *rlp = p;
        *len = s->v[i].len;
        return 0;
    }
    return 1;
}

static int ms_put(void *ctx, const uint8_t d[64], const uint8_t *rlp,
                  size_t len) {
    mem_store_t *s = ctx;
    for (size_t i = 0; i < s->n; i++)
        if (memcmp(s->v[i].digest, d, 64) == 0) return 0;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 64;
        slot_t *nv = realloc(s->v, nc * sizeof(*nv));
        if (!nv) return -2;
        s->v = nv;
        s->cap = nc;
    }
    slot_t *e = &s->v[s->n];
    e->data = malloc(len);
    if (!e->data) return -2;
    memcpy(e->data, rlp, len);
    memcpy(e->digest, d, 64);
    e->len = len;
    s->n++;
    return 0;
}

static void ms_free(mem_store_t *s) {
    for (size_t i = 0; i < s->n; i++) free(s->v[i].data);
    free(s->v);
    memset(s, 0, sizeof(*s));
}

/* Verify `set` against `root`, leaving out node `skip` and flipping a bit
 * of node `flip` (SIZE_MAX = none). */
static int verify_set(const uint8_t root[64], const evm_trie_proof_set_t *s,
                      size_t skip, size_t flip, const uint8_t (*paths)[64],
                      size_t nk, evm_trie_proof_result_t *res) {
    const uint8_t **np = calloc(s->n + 1, sizeof(*np));
    size_t *nl = calloc(s->n + 1, sizeof(*nl));
    uint8_t **cp = calloc(s->n + 1, sizeof(*cp));
    size_t n = 0;
    int rc = -100;
    if (np && nl && cp) {
        for (size_t i = 0; i < s->n; i++) {
            if (i == skip) continue;
            const uint8_t *p = s->v[i].rlp;
            if (i == flip) {
                cp[n] = malloc(s->v[i].len);
                if (!cp[n]) goto out;
                memcpy(cp[n], p, s->v[i].len);
                cp[n][0] ^= 1;
                p = cp[n];
            }
            np[n] = p;
            nl[n] = s->v[i].len;
            n++;
        }
        rc = evm_trie_proof_verify_batch(root, np, nl, n, paths, nk, res);
    }
out:
    if (cp) for (size_t i = 0; i < s->n + 1; i++) free(cp[i]);
    free(cp);
    free(np);
    free(nl);
    return rc;
}

static void test_trie(void) {
    enum { N = 40, NK = 5 };
    mem_store_t ms = {0};
    evm_trie_store_t st = { &ms, ms_get, ms_put };
    uint8_t empty[64], root[64], full[64];
    uint8_t keys[N][8], vals[N][64];
    evm_trie_full_kv kvs[N];

    /* the Ethereum empty-trie root, from the full rebuild's keccak mode
     * (the vector of shared/evm/trie/test_trie.c, test_keccak_fixture_roots) */
    {
        static const uint8_t want[32] = {
            0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6,
            0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
            0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0,
            0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21 };
        uint8_t r[32];
        CHECK(evm_trie_full_root(NULL, 0, 1, EVM_TRIE_FULL_KECCAK256, r) == 0 &&
              memcmp(r, want, 32) == 0, "keccak mode: the empty-trie root");
    }

    CHECK(evm_trie_empty_root(empty) == 0, "empty root");

    evm_trie_t *t = NULL;
    int rc = evm_trie_open(&st, empty, &t);
    for (uint32_t i = 0; rc == 0 && i < N; i++) {
        uint8_t pre[9];
        memset(keys[i], 0, 8);
        keys[i][0] = 'K';
        keys[i][7] = (uint8_t)i;
        keys[i][6] = (uint8_t)(i >> 8);
        memcpy(pre, keys[i], 8);
        pre[8] = 'v';
        rc = qgp_sha3_512(pre, 9, vals[i]);
        if (rc == 0) rc = evm_trie_set(t, keys[i], 8, vals[i], 64);
        kvs[i].key = keys[i];
        kvs[i].key_len = 8;
        kvs[i].val = vals[i];
        kvs[i].val_len = 64;
    }
    if (rc == 0) rc = evm_trie_commit(t, root);
    evm_trie_close(t);
    CHECK(rc == 0, "the trie is built and committed");
    if (rc != 0) { ms_free(&ms); return; }

    CHECK(memcmp(root, empty, 64) != 0, "a filled trie is not the empty one");
    CHECK(evm_trie_full_root(kvs, N, 1, EVM_TRIE_FULL_SHA3_512, full) == 0 &&
          memcmp(full, root, 64) == 0,
          "the full rebuild over the same rows equals the committed root");
    kvs[3].val_len = 63;
    CHECK(evm_trie_full_root(kvs, N, 1, EVM_TRIE_FULL_SHA3_512, full) == 0 &&
          memcmp(full, root, 64) != 0,
          "a changed row changes the full rebuild's root");
    kvs[3].val_len = 64;

    /* a batch proof: three present keys and two absent ones */
    static const uint32_t present[3] = { 0, 17, 39 };
    uint8_t rk[NK][8], paths[NK][64];
    for (int j = 0; j < 3; j++) memcpy(rk[j], keys[present[j]], 8);
    for (int j = 3; j < NK; j++) {
        memset(rk[j], 0, 8);
        rk[j][0] = 'A';
        rk[j][7] = (uint8_t)j;
    }
    evm_trie_proof_set_t set = {0};
    for (int j = 0; j < NK; j++) {
        CHECK(evm_trie_proof_path_of_key(rk[j], 8, paths[j]) == 0, "path");
        CHECK(evm_trie_prove_path(&st, root, paths[j], &set) == 0, "prove");
    }
    CHECK(evm_trie_proof_set_finish(&set) == 0 && set.n >= 2, "finish");

    evm_trie_proof_result_t res[NK];
    CHECK(verify_set(root, &set, SIZE_MAX, SIZE_MAX,
                     (const uint8_t (*)[64])paths, NK, res) == 0,
          "the batch verifies");
    for (int j = 0; j < 3; j++)
        CHECK(res[j].found && res[j].val_len == 64 &&
              memcmp(res[j].val, vals[present[j]], 64) == 0,
              "present key %d returns its leaf value", j);
    for (int j = 3; j < NK; j++)
        CHECK(!res[j].found, "absent key %d is proven absent", j);

    CHECK(verify_set(root, &set, 0, SIZE_MAX, (const uint8_t (*)[64])paths,
                     NK, res) == -2,
          "a removed node is refused, not read as absence");
    CHECK(verify_set(root, &set, SIZE_MAX, 0, (const uint8_t (*)[64])paths,
                     NK, res) == -2, "a flipped node is refused");
    {
        uint8_t other[64];
        memcpy(other, root, 64);
        other[0] ^= 1;
        CHECK(verify_set(other, &set, SIZE_MAX, SIZE_MAX,
                         (const uint8_t (*)[64])paths, NK, res) == -2,
              "another root is refused");
    }

    /* the empty root takes an empty bundle and answers absent */
    evm_trie_proof_result_t e1[1];
    CHECK(evm_trie_proof_verify_batch(empty, NULL, NULL, 0,
                                      (const uint8_t (*)[64])paths, 1, e1) == 0
          && !e1[0].found, "empty root: empty bundle, absent");

    evm_trie_proof_set_free(&set);
    ms_free(&ms);
}

int main(void) {
    test_eligible_height();
    test_probe_samples();
    test_probe_sample_from_file();
    test_segment_names();
    test_trie();
    if (g_fail) {
        printf("test_storage_pure: %d check(s) FAILED\n", g_fail);
        return 1;
    }
    printf("test_storage_pure: all checks passed\n");
    return 0;
}
