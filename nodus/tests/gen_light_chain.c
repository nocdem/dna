/**
 * @file nodus/tests/gen_light_chain.c
 * @brief M0 of the wallet node-list plan (docs/plans/2026-12-29-wallet-node-
 *        list-plan.md 12, 6.6): writes a FILE holding a valid chain of
 *        light blocks with real ML-DSA-87 signatures, for the trial module
 *        web-wallet/crypto/nodus-light-wasm.c, so that the light client can
 *        be measured at 7, 32 and 128 validators without a network. Not a
 *        test (no ctest entry): it asserts nothing about timing and prints
 *        what it wrote and what the native light client needs on it.
 *
 * ── USAGE ───────────────────────────────────────────────────────────────
 *   gen_light_chain --validators N --count C --distance D --out FILE
 *                   [--shift S] [--fork-at F --fork-out FILE2]
 *   F  with --fork-out: FILE2 is a SECOND valid history of the same chain (the
 *      same validators and keys; for the heights 1 .. F the very blocks of
 *      FILE, above F other blocks, validly signed): what the light client's
 *      detector must find (write_fork below). FILE is written exactly as
 *      without the option.
 *   N  1..128 validators of equal power (CMT_VALSET_MAX = 128).
 *   C  the number of light blocks in the file: the heights 1 .. C.
 *   D  the block distance over which the validator set rotates (below);
 *      1 <= D <= C - 1. The far target of the measurement is height 1 + D.
 *   S  validators replaced across that distance; default ceil(0.8 * N).
 *      N - S is the overlap of the first and the far set.
 *   Exit 0 only when the file is written and the native light client has
 *   verified both of its targets from it.
 *
 * ── THE CHAIN ───────────────────────────────────────────────────────────
 * Heights 1 .. C, every height present (the skipping verification asks for
 * pivots at heights it picks itself, so the file cannot be sparse). Block
 * time: T0 + 5 s * height. Every block's commit is signed by EVERY
 * validator of the block's set (real signatures over the commit's vote sign
 * bytes), vote time = block time. All validators have power 10.
 * Validator set at height h: keys [off(h), off(h) + N) of a pool of N + S
 * keys, off(h) = S * min(h - 1, D) / D (integer division). So the set
 * rotates gradually over the first D blocks and stays then. Adjacent
 * blocks share at least N - ceil(S / D) validators; heights 1 and 1 + D
 * share N - S. The header of h carries the hash of set(h) and of set(h + 1)
 * as the light client's adjacent check needs.
 * Why the rotation is gradual: the skipping verification (cometbft
 * light/verifier.go VerifyNonAdjacent) trusts a new set only when more than
 * 1/3 of the OLD set's power signed the new commit. With S = ceil(0.8 N) the
 * first and the far set overlap by about 20 %, so the direct step 1 -> 1 + D
 * is refused and the bisection (light/client.go verifySkipping, pivot at
 * 9/16 of the way) has to fetch intermediate blocks; neighbouring pivots
 * overlap by more than 1/3 as long as S / D keeps the stride small. For a
 * D that is too small for the given N (S / D validators per block) the
 * program says so: it verifies both targets natively and refuses to call the
 * file "far" when the native client needed no intermediate step.
 * Keys: ML-DSA-87 from fixed seeds (qgp_dsa87_keypair_derand, seed byte
 * 0x61 + pool index mod 256 repeated, plus the index in the first four
 * bytes), so the validator sets and every header hash are the same on every
 * run; SIGNATURES ARE HEDGED (shared/crypto/sign/dsa/config.h) and differ
 * between runs, so the file BYTES are not reproducible, only the hashes of
 * its headers. No clock is read: the recommended `now` is written to the
 * header of the file.
 *
 * ── THE FILE (all integers little endian) ───────────────────────────────
 *   0   char[8]   "NLCHAIN1"
 *   8   u32       version, 1
 *   12  u32       validators N
 *   16  u32       count C
 *   20  u32       distance D
 *   24  u32       shift S
 *   28  u32       chain id length (<= 64)
 *   32  i64       first height (1)
 *   40  i64       last height (C)
 *   48  i64       recommended now, seconds (the last block's time + 30 s;
 *                 inside the trusting period of every block and not more
 *                 than the light client's clock drift behind any header)
 *   56  u32       recommended now, nanoseconds (0)
 *   60  u32       native primary fetches for the near update (1 -> 2)
 *   64  u32       native primary fetches for the far update (1 -> 1 + D)
 *   68  u32       reserved, 0
 *   72  u8[64]    header hash of the block at the first height (the start
 *                 block the page gives the module)
 *   136 u8[64]    chain id (chain id length bytes, then zero)
 *   200 .. 255    zero
 *   256 C * 16    table of contents: for height 1 + i: u64 offset (from
 *                 the start of the file), u32 length, u32 0
 *   then          the blocks: cmt_light_block_encode (the proto bytes
 *                 nodus_light_provider decodes), one after the other
 *
 * ── WHAT THE NATIVE RUN COUNTS ("steps") ────────────────────────────────
 * The native light client (shared/dnac/cmt_light_client.c over the file
 * as its providers, an SQLite store in a temporary file) is built at
 * height 1 with one primary and two witnesses holding the same file, then
 * runs ONE update with `now` = the recommended now. A "step" is one
 * `light_block` call that the PRIMARY answered during that update (the
 * latest-block request counts, the construction's own request for the
 * start block does not). The module counts the same thing
 * (the trial module's counter of primary fetches; the final module counts
 * light-block requests per session, nl_sess_info(i, 2)), so the two numbers
 * compare.
 * near: the file seen as having tip 2; far: the full file (tip C), where
 * the target is the tip, so C must be 1 + D for a pure distance-D update;
 * with C > 1 + D the far update goes to C.
 *
 * ── WHAT IT REQUIRES / LEAVES BEHIND / HOW IT CAN LIE ───────────────────
 * A default build (links like test_cmt_light_client), no environment. It
 * writes FILE and a temporary SQLite file /tmp/gen_light_chain.XXXXXX
 * (removed with its journal at the end; a crash can leave one). Memory:
 * one block's structures at a time, about 2 MiB. Time: one signature per
 * validator per block. It can lie in two ways: the native step count says
 * how the native client walked THIS file; the browser module may walk it
 * differently only if the code differs, which is what the comparison is
 * for; and equal powers and a smooth rotation are the generator's choice,
 * not the live chain's set changes.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_light_client.h"
#include "dnac/cmt_light_store.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_light_provider.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_vote.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_time.h"
#include "dnac/cmt_tmhash.h"

#include "crypto/sign/qgp_dilithium.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NL_MAGIC          "NLCHAIN1"
#define NL_HEADER_BYTES   256u
#define NL_TOC_ENTRY      16u
#define NL_CHAIN_ID       "nl-trial-chain"
#define NL_T0_SECONDS     ((int64_t)1790000000)
#define NL_BLOCK_SECONDS  ((int64_t)5)
#define NL_NOW_AFTER_SEC  ((int64_t)30)
#define NL_POWER          ((int64_t)10)
#define POOL_MAX          (2u * (unsigned)CMT_VALSET_MAX)
#define TRUSTING_NS       ((int64_t)48 * 3600 * 1000000000LL)

/* ── the key pool ────────────────────────────────────────────────────── */

static uint8_t g_pk[POOL_MAX][QGP_DSA87_PUBLICKEYBYTES];
static uint8_t g_sk[POOL_MAX][QGP_DSA87_SECRETKEYBYTES];
static uint8_t g_addr[POOL_MAX][CMT_ADDRESS_SIZE];

static cmt_valset_scratch_t *g_scratch;

/* 1 while the SECOND history is written (--fork-out): its blocks above the fork
 * height carry another app hash. 0 for the first file, whose blocks are made
 * exactly as before the option existed. */
static int g_fork;

static int build_keys(size_t n)
{
    uint8_t seed[32];

    for (size_t i = 0; i < n; i++) {
        memset(seed, (uint8_t)(0x61 + (i & 0xFF)), sizeof(seed));
        seed[0] = (uint8_t)(i & 0xFF);
        seed[1] = (uint8_t)((i >> 8) & 0xFF);
        seed[2] = 0x4C;     /* 'L': another seed family than the tests' */
        seed[3] = 0x43;     /* 'C' */
        if (qgp_dsa87_keypair_derand(g_pk[i], g_sk[i], seed) != 0 ||
            cmt_pubkey_address(g_pk[i], g_addr[i]) != CMT_OK) {
            fprintf(stderr, "key %zu failed\n", i);
            return 1;
        }
    }
    return 0;
}

static int key_of_address(size_t pool_n, const uint8_t *addr, size_t len)
{
    if (len != (size_t)CMT_ADDRESS_SIZE) return -1;
    for (size_t i = 0; i < pool_n; i++) {
        if (memcmp(g_addr[i], addr, CMT_ADDRESS_SIZE) == 0) return (int)i;
    }
    return -1;
}

/* ── one validator set, one signed header ────────────────────────────── */

typedef struct {
    cmt_validator_t     storage[CMT_VALSET_MAX];
    cmt_validator_set_t vs;
} gset_t;

typedef struct {
    cmt_header_t        h;
    cmt_commit_sig_t    sigs[CMT_VALSET_MAX];
    cmt_commit_t        c;
    cmt_signed_header_t sh;
} gsh_t;

/* The set of keys [off, off + n). */
static int make_set(gset_t *out, size_t off, size_t n)
{
    cmt_validator_t     list[CMT_VALSET_MAX];
    cmt_pb_public_key_t pk;

    if (n > (size_t)CMT_VALSET_MAX) return 1;
    for (size_t i = 0; i < n; i++) {
        memset(&pk, 0, sizeof(pk));
        pk.present = true;
        memcpy(pk.key, g_pk[off + i], QGP_DSA87_PUBLICKEYBYTES);
        if (cmt_validator_new(&pk, NL_POWER, &list[i]) != CMT_OK) return 1;
    }
    if (cmt_validator_set_init(&out->vs, out->storage, CMT_VALSET_MAX)
            != CMT_OK ||
        cmt_validator_set_new(&out->vs, list, n, g_scratch) != CMT_OK) {
        return 1;
    }
    return 0;
}

static int set_hash(cmt_validator_set_t *vs, uint8_t out[CMT_TMHASH_SIZE])
{
    uint8_t          *scratch;
    cmt_merkle_item_t items[CMT_VALSET_MAX];
    int               rc;

    scratch = malloc((size_t)CMT_VALSET_MAX * (size_t)CMT_VALIDATOR_BYTES_MAX);
    if (scratch == NULL) return 1;
    rc = cmt_validator_set_hash(vs, scratch,
                                (size_t)CMT_VALSET_MAX *
                                    (size_t)CMT_VALIDATOR_BYTES_MAX,
                                items, CMT_VALSET_MAX, out);
    free(scratch);
    return rc == CMT_OK ? 0 : 1;
}

static cmt_time_t time_of_height(int64_t h)
{
    cmt_time_t t;

    t.seconds = NL_T0_SECONDS + NL_BLOCK_SECONDS * h;
    t.nanos   = 0;
    return t;
}

static int sign_entry(size_t pool_n, gsh_t *g, gset_t *set, size_t idx)
{
    uint8_t           sb[CMT_VOTE_SIGN_BYTES_MAX];
    size_t            sb_len, siglen;
    cmt_commit_sig_t *cs = &g->sigs[idx];
    int               k;

    memset(cs, 0, sizeof(*cs));
    cs->block_id_flag = (int32_t)CMT_BLOCK_ID_FLAG_COMMIT;
    memcpy(cs->validator_address, set->vs.validators[idx].address,
           CMT_ADDRESS_SIZE);
    cs->validator_address_len = CMT_ADDRESS_SIZE;
    cs->timestamp             = g->h.time;

    k = key_of_address(pool_n, set->vs.validators[idx].address,
                       set->vs.validators[idx].address_len);
    if (k < 0 ||
        cmt_commit_vote_sign_bytes(&g->c, (const uint8_t *)NL_CHAIN_ID,
                                   strlen(NL_CHAIN_ID), (int32_t)idx, sb,
                                   sizeof(sb), &sb_len) != CMT_OK ||
        qgp_dsa87_sign(cs->signature, &siglen, sb, sb_len, g_sk[k]) != 0) {
        fprintf(stderr, "sign entry %zu failed\n", idx);
        return 1;
    }
    cs->signature_len = siglen;
    return 0;
}

/* The header of `height` over set `cur` / `nxt`, its commit signed by every
 * member of `cur`. `last_hash` NULL at the first height. */
static int make_block(size_t pool_n, gsh_t *g, int64_t height, gset_t *cur,
                      gset_t *nxt, const uint8_t *last_hash, size_t n)
{
    cmt_header_t *h = &g->h;

    cmt_pb_header_init(h);
    h->version.block = CMT_BLOCK_PROTOCOL;
    h->version.app   = 0;
    memcpy(h->chain_id, NL_CHAIN_ID, strlen(NL_CHAIN_ID));
    h->chain_id_len = strlen(NL_CHAIN_ID);
    h->height       = height;
    h->time         = time_of_height(height);
    if (last_hash != NULL) {
        memcpy(h->last_block_id.hash, last_hash, CMT_TMHASH_SIZE);
        h->last_block_id.hash_len = CMT_TMHASH_SIZE;
    }
    if (set_hash(&cur->vs, h->validators_hash) != 0 ||
        set_hash(&nxt->vs, h->next_validators_hash) != 0 ||
        cmt_data_hash(NULL, h->data_hash) != CMT_OK ||
        (g_fork
             ? cmt_tmhash_sum((const uint8_t *)"nl-fork-app", 11, h->app_hash)
             : cmt_tmhash_sum((const uint8_t *)"nl-app", 6, h->app_hash))
            != CMT_OK ||
        cmt_tmhash_sum((const uint8_t *)"nl-cons", 7, h->consensus_hash)
            != CMT_OK ||
        cmt_tmhash_sum((const uint8_t *)"nl-results", 10,
                       h->last_results_hash) != CMT_OK) {
        return 1;
    }
    h->validators_hash_len      = CMT_TMHASH_SIZE;
    h->next_validators_hash_len = CMT_TMHASH_SIZE;
    h->data_hash_len            = CMT_TMHASH_SIZE;
    h->app_hash_len             = CMT_TMHASH_SIZE;
    h->consensus_hash_len       = CMT_TMHASH_SIZE;
    h->last_results_hash_len    = CMT_TMHASH_SIZE;
    memcpy(h->proposer_address, cur->vs.validators[0].address,
           CMT_ADDRESS_SIZE);
    h->proposer_address_len = CMT_ADDRESS_SIZE;

    cmt_pb_commit_init(&g->c);
    g->c.height         = height;
    g->c.round          = 1;
    g->c.signatures     = g->sigs;
    g->c.signatures_cap = CMT_VALSET_MAX;
    g->c.signatures_len = n;
    for (size_t i = 0; i < n; i++) cmt_new_commit_sig_absent(&g->sigs[i]);
    if (cmt_header_hash(h, g->c.block_id.hash) != CMT_OK) return 1;
    g->c.block_id.hash_len                 = CMT_TMHASH_SIZE;
    g->c.block_id.part_set_header.total    = 1u;
    for (size_t i = 0; i < CMT_TMHASH_SIZE; i++) {
        g->c.block_id.part_set_header.hash[i] = (uint8_t)(0x5C + 7u * i);
    }
    g->c.block_id.part_set_header.hash_len = CMT_TMHASH_SIZE;
    for (size_t i = 0; i < n; i++) {
        if (sign_entry(pool_n, g, cur, i) != 0) return 1;
    }
    g->sh.header = &g->h;
    g->sh.commit = &g->c;
    return 0;
}

/* ── little endian ───────────────────────────────────────────────────── */

static void put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static void put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;

    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static uint32_t get32(const uint8_t *p)
{
    uint32_t v = 0;

    for (int i = 3; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static int write_all(FILE *f, const void *p, size_t n)
{
    return fwrite(p, 1, n, f) == n ? 0 : 1;
}

/* ── the native light client over the file ───────────────────────────── */

typedef struct {
    FILE    *f;
    uint32_t count;
    uint64_t *off;
    uint32_t *len;
    int64_t  tip;            /* the latest height this provider reports */
    uint32_t fetches;        /* light_block calls answered             */
    bool     record;         /* count only while true                  */
} fprov_t;

static int fp_chain_id(void *ctx, const uint8_t **out, size_t *out_len)
{
    (void)ctx;
    if (out == NULL || out_len == NULL) return CMT_FAULT;
    *out     = (const uint8_t *)NL_CHAIN_ID;
    *out_len = strlen(NL_CHAIN_ID);
    return CMT_OK;
}

static int fp_light_block(void *ctx, int64_t height,
                          cmt_light_block_buf_t *out,
                          cmt_light_provider_error_t *err)
{
    fprov_t *p = ctx;
    uint8_t *buf;
    int      rc;

    if (err != NULL) { err->code = CMT_LIGHT_PROVIDER_ERR_NONE; err->reason = CMT_OK; }
    if (p == NULL || out == NULL || height < 0) return CMT_FAULT;
    (void)cmt_light_block_buf_reset(out);
    if (height == 0) height = p->tip;
    if (height > p->tip) {
        if (err != NULL) err->code = CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH;
        return CMT_REJECT;
    }
    if (height < 1 || (uint64_t)height > p->count) {
        if (err != NULL) err->code = CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND;
        return CMT_REJECT;
    }
    if (p->record) p->fetches++;
    buf = malloc(p->len[height - 1]);
    if (buf == NULL) return CMT_FAULT;
    if (fseek(p->f, (long)p->off[height - 1], SEEK_SET) != 0 ||
        fread(buf, 1, p->len[height - 1], p->f) != p->len[height - 1]) {
        free(buf);
        return CMT_FAULT;
    }
    rc = cmt_light_block_decode(buf, p->len[height - 1], CMT_BLOCK_PROTOCOL,
                                out);
    free(buf);
    if (rc != CMT_OK) {
        if (err != NULL) {
            err->code   = CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK;
            err->reason = rc;
        }
        return CMT_REJECT;
    }
    return CMT_OK;
}

static int fp_report(void *ctx, const cmt_pb_evidence_t *ev)
{
    (void)ev;
    return ctx == NULL ? CMT_FAULT : CMT_OK;
}

static cmt_light_client_peer_t peer_of(fprov_t *p, const char *id)
{
    cmt_light_client_peer_t q;

    memset(&q, 0, sizeof(q));
    q.provider.ctx             = p;
    q.provider.chain_id        = fp_chain_id;
    q.provider.light_block     = fp_light_block;
    q.provider.report_evidence = fp_report;
    q.id                       = (const uint8_t *)id;
    q.id_len                   = strlen(id);
    return q;
}

/* One run: a client at height 1 over the file with tip `tip`, then one
 * update. Returns 0 and the primary's fetch count of that update. */
static int run_steps(const char *path, const uint8_t *start_hash,
                     int64_t tip, int64_t now_seconds, uint32_t *steps,
                     int64_t *reached)
{
    FILE                    *f = fopen(path, "rb");
    uint8_t                  hd[NL_HEADER_BYTES];
    uint8_t                 *toc = NULL;
    fprov_t                  pv[3];
    cmt_light_client_peer_t  prim, wit[2];
    cmt_light_client_options_t opts;
    cmt_light_trust_options_t  trust;
    cmt_light_client_error_t   err;
    cmt_light_client_t        *c = NULL;
    cmt_light_block_buf_t     *out = NULL;
    cmt_light_store_db_t      *db = NULL;
    cmt_light_store_t          st;
    char                       spath[] = "/tmp/gen_light_chain.XXXXXX";
    char                       journal[64];
    bool                       have_spath = false;
    cmt_time_t                 now;
    uint32_t                   count;
    bool                       adv = false;
    int                        fd, rc = 1;

    memset(pv, 0, sizeof(pv));
    if (f == NULL) return 1;
    if (fread(hd, 1, sizeof(hd), f) != sizeof(hd)) goto out;
    count = get32(hd + 16);
    toc   = malloc((size_t)count * NL_TOC_ENTRY);
    if (toc == NULL ||
        fread(toc, NL_TOC_ENTRY, count, f) != count) goto out;
    for (int i = 0; i < 3; i++) {
        pv[i].f     = f;
        pv[i].count = count;
        pv[i].off   = calloc(count, sizeof(uint64_t));
        pv[i].len   = calloc(count, sizeof(uint32_t));
        pv[i].tip   = tip;
        if (pv[i].off == NULL || pv[i].len == NULL) goto out;
        for (uint32_t k = 0; k < count; k++) {
            pv[i].off[k] = get64(toc + (size_t)k * NL_TOC_ENTRY);
            pv[i].len[k] = get32(toc + (size_t)k * NL_TOC_ENTRY + 8);
        }
    }
    out = cmt_light_block_buf_new();
    if (out == NULL) goto out;

    fd = mkstemp(spath);
    if (fd < 0) goto out;
    (void)close(fd);
    have_spath = true;
    if (cmt_light_store_db_open(spath, (const uint8_t *)NL_CHAIN_ID,
                                strlen(NL_CHAIN_ID), CMT_BLOCK_PROTOCOL,
                                &db) != CMT_OK) goto out;
    cmt_light_store_db_bind(db, &st);

    cmt_light_client_options_default(&opts);
    opts.max_trace_len       = 64u;      /* nodus-light.c: the same caps */
    opts.max_verify_steps    = 32u;
    opts.max_skipping_cache  = 64u;
    opts.max_backwards_steps = 1024u;
    memset(&trust, 0, sizeof(trust));
    trust.period   = TRUSTING_NS;
    trust.height   = 1;
    trust.hash     = start_hash;
    trust.hash_len = CMT_TMHASH_SIZE;
    prim   = peer_of(&pv[0], "primary");
    wit[0] = peer_of(&pv[1], "witness-1");
    wit[1] = peer_of(&pv[2], "witness-2");
    memset(&err, 0, sizeof(err));
    if (cmt_light_client_new((const uint8_t *)NL_CHAIN_ID,
                             strlen(NL_CHAIN_ID), &trust, &prim, wit, 2, &st,
                             &opts, &c, &err) != CMT_OK) {
        fprintf(stderr, "light client refused the root: code %d\n", err.code);
        goto out;
    }
    pv[0].record = true;      /* count only the update's own fetches */
    now.seconds = now_seconds;
    now.nanos   = 0;
    memset(&err, 0, sizeof(err));
    if (cmt_light_client_update(c, now, out, &adv, &err) != CMT_OK) {
        fprintf(stderr, "update refused: code %d reason %d\n", err.code,
                err.reason);
        goto out;
    }
    {
        int64_t last = -1;
        (void)cmt_light_client_last_trusted_height(c, &last);
        *reached = last;
    }
    *steps = pv[0].fetches;
    rc = 0;
out:
    cmt_light_client_free(c);
    cmt_light_block_buf_free(out);
    cmt_light_store_db_close(db);
    if (have_spath) {
        (void)unlink(spath);
        (void)snprintf(journal, sizeof(journal), "%s-journal", spath);
        (void)unlink(journal);
    }
    for (int i = 0; i < 3; i++) { free(pv[i].off); free(pv[i].len); }
    free(toc);
    if (f != NULL) fclose(f);
    return rc;
}

/* off(h) = S * min(h - 1, D) / D (the file header). */
static size_t rot_offset(int64_t h, unsigned long dist, unsigned long shift)
{
    unsigned long k = (unsigned long)(h - 1);

    if (k > dist) k = dist;
    return (size_t)(shift * k / dist);
}

/* ── main ────────────────────────────────────────────────────────────── */

static int num(const char *s, unsigned long min, unsigned long max,
               unsigned long *out)
{
    char         *end = NULL;
    unsigned long v;

    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < min || v > max) return 1;
    *out = v;
    return 0;
}

/* ── the second history (--fork-at F --fork-out FILE) ────────────────────
 * The SAME chain: the same validators and keys, the same set rotation, and for
 * the heights 1 .. F the very blocks of the first file (their bytes are copied
 * from it, so their commits are the first file's too). From F + 1 on every
 * header carries another app hash, so another hash, on the same parent, and its
 * commit is validly signed by every validator of its set: a second valid
 * history, the case the light client's detector exists for (test_nodus_light.c
 * builds its fork the same way: "a different header (another app hash), not a
 * different set"). Each block is chained to the one before it IN THIS FILE.
 * The header's reserved u32 at 68 holds F. The native light client then
 * verifies the whole second file from the start block, like the first.
 * The first file is not touched: its blocks are made with g_fork = 0, as
 * before the option existed. */
static int write_fork(const char *a_path, const char *fork_path,
                      unsigned long fork_at, unsigned long n,
                      unsigned long count, unsigned long dist,
                      unsigned long shift, gset_t *cur, gset_t *nxt, gsh_t *g,
                      const uint8_t *start_hash, int64_t now_s)
{
    FILE    *fa = fopen(a_path, "rb"), *f = fopen(fork_path, "wb");
    uint8_t  hd[NL_HEADER_BYTES], prev_hash[CMT_TMHASH_SIZE];
    uint8_t *toc_a = calloc(count, NL_TOC_ENTRY), *toc = calloc(count, NL_TOC_ENTRY);
    uint32_t steps = 0;
    int64_t  reached = 0;
    int      rc = 1;

    if (!fa || !f || !toc_a || !toc ||
        fread(hd, 1, sizeof(hd), fa) != sizeof(hd) ||
        fread(toc_a, NL_TOC_ENTRY, count, fa) != count) {
        fprintf(stderr, "the fork file cannot be prepared\n");
        goto out;
    }
    if (write_all(f, hd, sizeof(hd)) || write_all(f, toc, count * NL_TOC_ENTRY))
        goto out;
    for (int64_t h = 1; h <= (int64_t)count; h++) {
        cmt_light_block_t lb;
        uint8_t          *bytes = NULL;
        size_t            blen = 0;
        long              pos;

        g_fork = h > (int64_t)fork_at;
        if (make_set(cur, rot_offset(h, dist, shift), n) != 0 ||
            make_set(nxt, rot_offset(h + 1, dist, shift), n) != 0 ||
            make_block(n + shift, g, h, cur, nxt, h > 1 ? prev_hash : NULL,
                       n) != 0 ||
            cmt_header_hash(&g->h, prev_hash) != CMT_OK) {
            fprintf(stderr, "fork block %lld failed\n", (long long)h);
            goto out;
        }
        if (h <= (int64_t)fork_at) {      /* the first file's own bytes */
            blen = get32(toc_a + (size_t)(h - 1) * NL_TOC_ENTRY + 8);
            bytes = malloc(blen);
            if (bytes == NULL ||
                fseek(fa, (long)get64(toc_a + (size_t)(h - 1) * NL_TOC_ENTRY), SEEK_SET) != 0 ||
                fread(bytes, 1, blen, fa) != blen) { free(bytes); goto out; }
        } else {
            lb.signed_header = &g->sh;
            lb.validator_set = &cur->vs;
            if (cmt_light_block_encode(&lb, &bytes, &blen) != CMT_OK) goto out;
        }
        pos = ftell(f);
        if (pos < 0 || write_all(f, bytes, blen)) { free(bytes); goto out; }
        put64(toc + (size_t)(h - 1) * NL_TOC_ENTRY, (uint64_t)pos);
        put32(toc + (size_t)(h - 1) * NL_TOC_ENTRY + 8, (uint32_t)blen);
        free(bytes);
    }
    g_fork = 0;
    put32(hd + 68, (uint32_t)fork_at);
    if (fseek(f, 0, SEEK_SET) != 0 || write_all(f, hd, sizeof(hd)) ||
        write_all(f, toc, count * NL_TOC_ENTRY) || fclose(f) != 0) {
        f = NULL;
        goto out;
    }
    f = NULL;
    if (run_steps(fork_path, start_hash, (int64_t)count, now_s, &steps,
                  &reached) != 0 || reached != (int64_t)count) {
        fprintf(stderr, "the native light client did not verify the fork file\n");
        goto out;
    }
    printf("{\"fork_file\":\"%s\",\"fork_at\":%lu}\n", fork_path, fork_at);
    rc = 0;
out:
    g_fork = 0;
    if (fa) fclose(fa);
    if (f) fclose(f);
    free(toc_a);
    free(toc);
    return rc;
}

static void usage(void)
{
    fprintf(stderr,
            "usage: gen_light_chain --validators N --count C --distance D "
            "--out FILE [--shift S] [--fork-at F --fork-out FILE2]\n"
            "  N 1..%d, C 2..100000, D 1..C-1, S 1..N (default ceil(0.8 N)),\n"
            "  F 1..C-1: FILE2 is a second valid history of the same chain: "
            "the blocks of FILE up to F, other blocks above it\n",
            (int)CMT_VALSET_MAX);
}

int main(int argc, char **argv)
{
    unsigned long n = 0, count = 0, dist = 0, shift = 0;
    bool          have_n = false, have_c = false, have_d = false,
                  have_s = false;
    const char   *out_path = NULL, *fork_path = NULL;
    unsigned long fork_at = 0;
    FILE         *f = NULL;
    uint8_t       hd[NL_HEADER_BYTES];
    uint8_t       start_hash[CMT_TMHASH_SIZE], prev_hash[CMT_TMHASH_SIZE];
    uint8_t      *toc = NULL;
    gset_t       *cur = NULL, *nxt = NULL;
    gsh_t        *g = NULL;
    int64_t       now_s;
    uint32_t      near_steps = 0, far_steps = 0;
    int64_t       near_reached = 0, far_reached = 0;
    int           rc = 1;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;

        if (!strcmp(a, "--validators") && v != NULL) {
            if (num(v, 1, (unsigned long)CMT_VALSET_MAX, &n)) { usage(); return 2; }
            have_n = true; i++;
        } else if (!strcmp(a, "--count") && v != NULL) {
            if (num(v, 2, 100000, &count)) { usage(); return 2; }
            have_c = true; i++;
        } else if (!strcmp(a, "--distance") && v != NULL) {
            if (num(v, 1, 99999, &dist)) { usage(); return 2; }
            have_d = true; i++;
        } else if (!strcmp(a, "--shift") && v != NULL) {
            if (num(v, 1, (unsigned long)CMT_VALSET_MAX, &shift)) { usage(); return 2; }
            have_s = true; i++;
        } else if (!strcmp(a, "--out") && v != NULL) {
            out_path = v; i++;
        } else if (!strcmp(a, "--fork-at") && v != NULL) {
            if (num(v, 1, 99999, &fork_at)) { usage(); return 2; }
            i++;
        } else if (!strcmp(a, "--fork-out") && v != NULL) {
            fork_path = v; i++;
        } else {
            usage();
            return 2;
        }
    }
    if (!have_n || !have_c || !have_d || out_path == NULL ||
        dist > count - 1) {
        usage();
        return 2;
    }
    if ((fork_path == NULL) != (fork_at == 0) || (fork_at != 0 && fork_at >= count)) {
        fprintf(stderr, "--fork-at F (1..C-1) and --fork-out FILE go together\n");
        usage();
        return 2;
    }
    if (!have_s) shift = (4 * n + 4) / 5;
    if (shift > n) {
        fprintf(stderr, "--shift above the number of validators\n");
        return 2;
    }

    g_scratch = calloc(1, sizeof(*g_scratch));
    cur = calloc(1, sizeof(*cur));
    nxt = calloc(1, sizeof(*nxt));
    g   = calloc(1, sizeof(*g));
    toc = calloc(count, NL_TOC_ENTRY);
    if (!g_scratch || !cur || !nxt || !g || !toc) goto out;
    if (build_keys(n + shift) != 0) goto out;

    f = fopen(out_path, "wb");
    if (f == NULL) { perror(out_path); goto out; }
    memset(hd, 0, sizeof(hd));
    if (write_all(f, hd, sizeof(hd)) || write_all(f, toc, count * NL_TOC_ENTRY))
        goto out;

    now_s = NL_T0_SECONDS + NL_BLOCK_SECONDS * (int64_t)count +
            NL_NOW_AFTER_SEC;
    for (int64_t h = 1; h <= (int64_t)count; h++) {
        size_t            off_cur = rot_offset(h, dist, shift);
        size_t            off_nxt = rot_offset(h + 1, dist, shift);
        cmt_light_block_t lb;
        uint8_t          *bytes = NULL;
        size_t            blen = 0;
        long              pos;

        if (make_set(cur, off_cur, n) != 0 ||
            make_set(nxt, off_nxt, n) != 0 ||
            make_block(n + shift, g, h, cur, nxt, h > 1 ? prev_hash : NULL,
                       n) != 0) {
            fprintf(stderr, "block %lld failed\n", (long long)h);
            goto out;
        }
        if (cmt_header_hash(&g->h, prev_hash) != CMT_OK) goto out;
        if (h == 1) memcpy(start_hash, prev_hash, CMT_TMHASH_SIZE);
        lb.signed_header = &g->sh;
        lb.validator_set = &cur->vs;
        if (cmt_light_block_encode(&lb, &bytes, &blen) != CMT_OK) {
            fprintf(stderr, "encode of block %lld failed\n", (long long)h);
            goto out;
        }
        pos = ftell(f);
        if (pos < 0 || write_all(f, bytes, blen)) { free(bytes); goto out; }
        put64(toc + (size_t)(h - 1) * NL_TOC_ENTRY, (uint64_t)pos);
        put32(toc + (size_t)(h - 1) * NL_TOC_ENTRY + 8, (uint32_t)blen);
        free(bytes);
    }

    memset(hd, 0, sizeof(hd));
    memcpy(hd, NL_MAGIC, 8);
    put32(hd + 8, 1u);
    put32(hd + 12, (uint32_t)n);
    put32(hd + 16, (uint32_t)count);
    put32(hd + 20, (uint32_t)dist);
    put32(hd + 24, (uint32_t)shift);
    put32(hd + 28, (uint32_t)strlen(NL_CHAIN_ID));
    put64(hd + 32, 1u);
    put64(hd + 40, (uint64_t)count);
    put64(hd + 48, (uint64_t)now_s);
    put32(hd + 56, 0u);
    memcpy(hd + 72, start_hash, CMT_TMHASH_SIZE);
    memcpy(hd + 136, NL_CHAIN_ID, strlen(NL_CHAIN_ID));
    if (fseek(f, 0, SEEK_SET) != 0 || write_all(f, hd, sizeof(hd)) ||
        write_all(f, toc, count * NL_TOC_ENTRY) || fclose(f) != 0) {
        f = NULL;
        fprintf(stderr, "writing %s failed\n", out_path);
        goto out;
    }
    f = NULL;

    /* The native client over the file: near (tip 2) and far (full file). */
    if (run_steps(out_path, start_hash, 2, now_s, &near_steps,
                  &near_reached) != 0 ||
        run_steps(out_path, start_hash, (int64_t)count, now_s, &far_steps,
                  &far_reached) != 0) {
        fprintf(stderr, "the native light client did not verify the file\n");
        goto out;
    }
    /* The two counts go into the header, as the module's file reader and
     * the measurement print them. */
    f = fopen(out_path, "r+b");
    if (f == NULL) goto out;
    put32(hd + 60, near_steps);
    put32(hd + 64, far_steps);
    if (fseek(f, 60, SEEK_SET) != 0 || write_all(f, hd + 60, 8) ||
        fclose(f) != 0) { f = NULL; goto out; }
    f = NULL;

    printf("{\"file\":\"%s\",\"validators\":%lu,\"count\":%lu,\"distance\":%lu,"
           "\"shift\":%lu,\"overlap_first_far\":%lu,"
           "\"recommended_now_seconds\":%lld,"
           "\"native_near_target\":2,\"native_near_reached\":%lld,"
           "\"native_near_primary_fetches\":%u,"
           "\"native_far_target\":%lu,\"native_far_reached\":%lld,"
           "\"native_far_primary_fetches\":%u}\n",
           out_path, n, count, dist, shift, n - shift,
           (long long)now_s, (long long)near_reached, near_steps, count,
           (long long)far_reached, far_steps);
    /* The file is "far" only if the native client needed more than the
     * latest-block request: an intermediate block was fetched. */
    if (far_reached != (int64_t)count || near_reached != 2) {
        fprintf(stderr, "a target was not reached\n");
        goto out;
    }
    if (far_steps <= 1u) {
        fprintf(stderr, "the far update needed no intermediate step: the "
                "rotation over %lu blocks is too slow for %lu validators "
                "(use a smaller --distance or a larger --shift)\n", dist, n);
        goto out;
    }
    if (fork_path != NULL &&
        write_fork(out_path, fork_path, fork_at, n, count, dist, shift, cur,
                   nxt, g, start_hash, now_s) != 0) goto out;
    rc = 0;
out:
    if (f != NULL) fclose(f);
    free(toc);
    free(g);
    free(nxt);
    free(cur);
    free(g_scratch);
    return rc;
}
