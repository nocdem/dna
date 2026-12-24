/**
 * @file ls_segment_fixture.h
 * @brief A generated chain of WHOLE segments for the tests of the light storage
 *        node (header only, static functions, included by one test at a time):
 *        blocks 1 .. NSEG * P + 1 with parts, Merkle proofs, headers that hash to
 *        the block ids, and for every multiple of P a real validator set and a
 *        commit it signed, all in a full node's block store (the cmt store the
 *        export reads) and in a `v2_blocks` table; the files of segment k are
 *        made by the full node's own export (nodus_seg_export_step), so what a
 *        test compares with is what a full node writes.
 *
 * COPIED, not moved, from nodus/tests/test_storage_segment.c (fx_build, vs_build,
 * commit_build, vs_store): that file is not on the whitelist of the package that
 * wrote this header, so it stays as it was; main can make it use this header.
 * What differs: NSEG segments instead of one (the commit and the validator set
 * of every multiple of P), and the functions that make a PARTIAL file (the first
 * heights of a segment only), which the fetch tests resume from.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_TESTS_LS_SEGMENT_FIXTURE_H
#define NODUS_TESTS_LS_SEGMENT_FIXTURE_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_storage_segment.h"
#include "witness/nodus_witness_storage_fetch.h"
#include "witness/nodus_witness_storage_probe.h"

#include "dnac/dnac.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_merkle.h"
#include "dnac/cmt_part_set.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_pb_store.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/cmt_vote.h"
#include "dnac/ledger_roots_v2.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include <inttypes.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LSFX_P ((uint64_t)DNA_V2_SEGMENT_BLOCKS)
#define LSFX_NVALS 4

typedef struct {
    sqlite3           *db;           /* v2_blocks (the build's ledger source)    */
    nodus_cmt_store_t  store;
    uint64_t           nseg;
    uint8_t          (*v2)[64];      /* v2[h], h = 0 .. nseg*P + 1               */
    uint8_t           *commit;       /* scratch                                  */
    size_t             commit_len;
    uint8_t           *vinfo;
    size_t             vinfo_len;
    uint8_t            pk[LSFX_NVALS][QGP_DSA87_PUBLICKEYBYTES];
    uint8_t            sk[LSFX_NVALS][QGP_DSA87_SECRETKEYBYTES];
    cmt_validator_t    vstore[LSFX_NVALS];
    cmt_validator_set_t vs;
    int                key_of[LSFX_NVALS];
} lsfx_t;

static const uint8_t LSFX_CHAIN[32] = {
    0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1,
    0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1,
    0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1,
    0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1 };

static void lsfx_fill(uint8_t *p, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 13u);
}

static int lsfx_vs_build(lsfx_t *g) {
    static const int64_t power[LSFX_NVALS] = { 10, 20, 30, 40 };
    cmt_validator_t *list = calloc(LSFX_NVALS, sizeof(*list));
    cmt_valset_scratch_t *scratch = malloc(sizeof(*scratch));
    int ret = -1;
    if (!list || !scratch) goto done;
    for (int i = 0; i < LSFX_NVALS; i++) {
        uint8_t seed[32];
        cmt_pb_public_key_t pk;
        memset(seed, 0x51 + i, sizeof(seed));
        memset(&pk, 0, sizeof(pk));
        if (qgp_dsa87_keypair_derand(g->pk[i], g->sk[i], seed) != 0) goto done;
        pk.present = true;
        memcpy(pk.key, g->pk[i], QGP_DSA87_PUBLICKEYBYTES);
        if (cmt_validator_new(&pk, power[i], &list[i]) != CMT_OK) goto done;
    }
    if (cmt_validator_set_init(&g->vs, g->vstore, LSFX_NVALS) != CMT_OK ||
        cmt_validator_set_new(&g->vs, list, LSFX_NVALS, scratch) != CMT_OK)
        goto done;
    for (int i = 0; i < LSFX_NVALS; i++) {
        g->key_of[i] = -1;
        for (int j = 0; j < LSFX_NVALS; j++) {
            uint8_t a[32];
            if (cmt_pubkey_address(g->pk[j], a) != CMT_OK) goto done;
            if (g->vs.validators[i].address_len == 32u &&
                memcmp(g->vs.validators[i].address, a, 32) == 0)
                g->key_of[i] = j;
        }
        if (g->key_of[i] < 0) goto done;
    }
    ret = 0;
done:
    free(scratch);
    free(list);
    return ret;
}

static int lsfx_vs_hash(const cmt_validator_set_t *vs, uint8_t out[64]) {
    const size_t n = vs->validators_len;
    uint8_t *scratch = malloc(n * CMT_VALIDATOR_BYTES_MAX);
    cmt_merkle_item_t *items = calloc(n, sizeof(*items));
    int ok = scratch && items &&
             cmt_validator_set_hash(vs, scratch, n * CMT_VALIDATOR_BYTES_MAX,
                                    items, n, out) == CMT_OK;
    free(items);
    free(scratch);
    return ok ? 0 : -1;
}

static int lsfx_v2_put(sqlite3 *db, uint64_t h, const uint8_t id[64]) {
    sqlite3_stmt *st = NULL;
    int rc;
    if (sqlite3_prepare_v2(db, "INSERT INTO v2_blocks (global_height, "
                           "block_id) VALUES (?1, ?2)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
    sqlite3_bind_blob(st, 2, id, 64, SQLITE_TRANSIENT);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static void lsfx_hdr_fill(uint64_t hp1, const uint8_t prev[64],
                          const cmt_part_set_header_t *psh, cmt_pb_header_t *hd) {
    cmt_pb_header_init(hd);
    hd->version.block = CMT_BLOCK_PROTOCOL;
    memcpy(hd->chain_id, LSFX_CHAIN, 32);
    hd->chain_id_len = 32;
    hd->height = (int64_t)hp1;
    hd->time.seconds = 1700000000 + (int64_t)hp1;
    hd->time.nanos = 0;
    memcpy(hd->last_block_id.hash, prev, 64);
    hd->last_block_id.hash_len = 64;
    hd->last_block_id.part_set_header = *psh;
    lsfx_fill(hd->last_commit_hash, 64, 1);      hd->last_commit_hash_len = 64;
    lsfx_fill(hd->data_hash, 64, 2);             hd->data_hash_len = 64;
    lsfx_fill(hd->validators_hash, 64, 3);       hd->validators_hash_len = 64;
    lsfx_fill(hd->next_validators_hash, 64, 4);  hd->next_validators_hash_len = 64;
    lsfx_fill(hd->consensus_hash, 64, 5);        hd->consensus_hash_len = 64;
    lsfx_fill(hd->app_hash, 64, 6);              hd->app_hash_len = 64;
    lsfx_fill(hd->last_results_hash, 64, 7);     hd->last_results_hash_len = 64;
    lsfx_fill(hd->evidence_hash, 64, 8);         hd->evidence_hash_len = 64;
    lsfx_fill(hd->proposer_address, 32, 9);      hd->proposer_address_len = 32;
}

/* The commit of `height` naming block id {bh, psh}, every validator signing. */
static int lsfx_commit_build(lsfx_t *g, uint64_t height, const uint8_t bh[64],
                             const cmt_part_set_header_t *psh, uint8_t chash[64]) {
    cmt_pb_commit_t c;
    cmt_pb_commit_sig_t *sigs = calloc(LSFX_NVALS, sizeof(*sigs));
    int ret = -1;
    if (!sigs) return -1;
    cmt_pb_commit_init(&c);
    c.height = (int64_t)height;
    c.round = 0;
    memcpy(c.block_id.hash, bh, 64);
    c.block_id.hash_len = 64;
    c.block_id.part_set_header = *psh;
    c.signatures = sigs;
    c.signatures_cap = LSFX_NVALS;
    c.signatures_len = LSFX_NVALS;
    for (int i = 0; i < LSFX_NVALS; i++) {
        cmt_pb_commit_sig_init(&sigs[i]);
        sigs[i].block_id_flag = CMT_BLOCK_ID_FLAG_COMMIT;
        memcpy(sigs[i].validator_address, g->vs.validators[i].address, 32);
        sigs[i].validator_address_len = 32;
        sigs[i].timestamp.seconds = 1700000000 + (int64_t)height;
        sigs[i].timestamp.nanos = i;
    }
    for (int i = 0; i < LSFX_NVALS; i++) {
        uint8_t sb[CMT_VOTE_SIGN_BYTES_MAX];
        size_t sbl = 0, sl = 0;
        if (cmt_commit_vote_sign_bytes(&c, LSFX_CHAIN, sizeof(LSFX_CHAIN),
                                       (int32_t)i, sb, sizeof(sb), &sbl) != CMT_OK ||
            qgp_dsa87_sign(sigs[i].signature, &sl, sb, sbl,
                           g->sk[g->key_of[i]]) != 0)
            goto done;
        sigs[i].signature_len = sl;
    }
    if (cmt_pb_commit_marshal(&c, g->commit, NODUS_SEG_COMMIT_MAX,
                              &g->commit_len) != CMT_OK ||
        cmt_commit_hash(&c, chash) != CMT_OK)
        goto done;
    ret = 0;
done:
    free(sigs);
    return ret;
}

/* validators(height) into the STATE table as the cmt state store keeps it. */
static int lsfx_vs_store(lsfx_t *g, uint64_t height) {
    char key[NODUS_CMT_STORE_KEY_MAX];
    cmt_pb_validators_info_t *vi = calloc(1, sizeof(*vi));
    cmt_pb_validator_t *pv = calloc(CMT_VALSET_MAX, sizeof(*pv));
    int ret = -1;
    if (!vi || !pv) goto done;
    vi->validator_set.validators = pv;
    vi->validator_set.validators_cap = CMT_VALSET_MAX;
    cmt_pb_store_validators_info_init(vi);
    vi->last_height_changed = (int64_t)height;
    if (cmt_validator_set_to_proto(&g->vs, &vi->validator_set) != CMT_OK) goto done;
    vi->has_validator_set = true;
    if (cmt_pb_store_validators_info_marshal(vi, g->vinfo, 65536,
                                             &g->vinfo_len) != CMT_OK)
        goto done;
    snprintf(key, sizeof(key), "validatorsKey:%" PRId64, (int64_t)height);
    if (nodus_cmt_store_set(&g->store, true, key, g->vinfo, g->vinfo_len) != CMT_OK)
        goto done;
    ret = 0;
done:
    free(pv);
    free(vi);
    return ret;
}

static void lsfx_free(lsfx_t *g) {
    if (!g) return;
    free(g->v2);
    free(g->commit);
    free(g->vinfo);
    nodus_cmt_store_release(&g->store);
    if (g->db) sqlite3_close(g->db);
    memset(g, 0, sizeof(*g));
}

/** Blocks 1 .. nseg * P + 1. @return 0 / -1. */
static int lsfx_build(lsfx_t *g, uint64_t nseg) {
    uint8_t *data = malloc(70100);
    cmt_part_t *parts = calloc(4, sizeof(*parts));
    cmt_pb_header_t *hd = calloc(1, sizeof(*hd));
    cmt_pb_block_meta_t *bm = calloc(1, sizeof(*bm));
    uint8_t *buf = malloc(90000);
    uint8_t vhash[64];
    int ret = -1;
    char key[NODUS_CMT_STORE_KEY_MAX];
    memset(g, 0, sizeof(*g));
    g->nseg = nseg;
    if (sqlite3_open(":memory:", &g->db) != SQLITE_OK) goto done;
    if (sqlite3_exec(g->db,
            "CREATE TABLE cmt_blockstore (key BLOB PRIMARY KEY, "
            "value BLOB NOT NULL);"
            "CREATE TABLE cmt_state (key BLOB PRIMARY KEY, "
            "value BLOB NOT NULL);"
            "CREATE TABLE v2_blocks (global_height INTEGER PRIMARY KEY, "
            "block_id BLOB NOT NULL);", NULL, NULL, NULL) != SQLITE_OK)
        goto done;
    if (nodus_cmt_store_init(&g->store, g->db, false) != CMT_OK) goto done;
    g->v2 = calloc(nseg * LSFX_P + 2, 64);
    g->commit = malloc(NODUS_SEG_COMMIT_MAX);
    g->vinfo = malloc(65536);
    if (!g->v2 || !g->commit || !g->vinfo || !data || !parts || !hd || !bm || !buf)
        goto done;
    if (lsfx_vs_build(g) != 0 || lsfx_vs_hash(&g->vs, vhash) != 0) goto done;
    if (sqlite3_exec(g->db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) goto done;
    {
        const char seed[] = "ls-segment-fixture-block-0";
        if (qgp_sha3_512((const uint8_t *)seed, sizeof(seed), g->v2[1]) != 0 ||
            lsfx_v2_put(g->db, 1, g->v2[1]) != 0)
            goto done;
    }
    for (uint64_t h = 1; h <= nseg * LSFX_P; h++) {
        const size_t len = (h % 1000u == 7u) ? 70000u + (size_t)(h % 13u)
                                             : 120u + (size_t)(h % 50u);
        cmt_part_set_t ps;
        cmt_part_set_header_t psh;
        size_t n = 0;
        for (size_t j = 0; j < len; j++) data[j] = (uint8_t)(h * 31u + j * 7u);
        if (cmt_new_part_set_from_data(data, len, CMT_BLOCK_PART_SIZE_BYTES,
                                       parts, 4, &ps) != CMT_OK ||
            cmt_part_set_header(&ps, &psh) != CMT_OK)
            goto done;
        for (uint32_t i = 0; i < ps.total; i++) {
            n = 0;
            if (cmt_pb_part_marshal(&parts[i], buf, 90000, &n) != CMT_OK) goto done;
            snprintf(key, sizeof(key), "P:%" PRId64 ":%d", (int64_t)h, (int)i);
            if (nodus_cmt_store_set(&g->store, false, key, buf, n) != CMT_OK)
                goto done;
        }
        lsfx_hdr_fill(h + 1, g->v2[h], &psh, hd);
        if ((h + 1) % LSFX_P == 0)      /* header(kP) names validators(kP)  */
            memcpy(hd->validators_hash, vhash, 64);
        if (h % LSFX_P == 0) {          /* C:kP, and header(kP+1) names it  */
            uint8_t ch[64];
            if (lsfx_commit_build(g, h, g->v2[h], &psh, ch) != 0) goto done;
            memcpy(hd->last_commit_hash, ch, 64);
            snprintf(key, sizeof(key), "C:%" PRId64, (int64_t)h);
            if (nodus_cmt_store_set(&g->store, false, key, g->commit,
                                    g->commit_len) != CMT_OK)
                goto done;
            if (lsfx_vs_store(g, h) != 0) goto done;
        }
        if (cmt_header_hash(hd, g->v2[h + 1]) != CMT_OK ||
            lsfx_v2_put(g->db, h + 1, g->v2[h + 1]) != 0)
            goto done;
        n = 0;
        cmt_pb_store_block_meta_init(bm);
        memcpy(bm->block_id.hash, g->v2[h + 1], 64);
        bm->block_id.hash_len = 64;
        bm->block_id.part_set_header.total = 1;
        lsfx_fill(bm->block_id.part_set_header.hash, 64, 0x77);
        bm->block_id.part_set_header.hash_len = 64;
        bm->header = *hd;
        bm->block_size = 1000;
        if (cmt_pb_store_block_meta_marshal(bm, buf, 90000, &n) != CMT_OK) goto done;
        snprintf(key, sizeof(key), "H:%" PRId64, (int64_t)(h + 1));
        if (nodus_cmt_store_set(&g->store, false, key, buf, n) != CMT_OK) goto done;
    }
    if (sqlite3_exec(g->db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) goto done;
    g->store.base = 1;
    g->store.height = (int64_t)(nseg * LSFX_P) + 1;
    ret = 0;
done:
    free(buf);
    free(bm);
    free(hd);
    free(parts);
    free(data);
    if (ret != 0) lsfx_free(g);
    return ret;
}

/** Root(k) over the fixture's block ids. */
static int lsfx_root(const lsfx_t *g, uint64_t k, uint8_t out[64]) {
    return dna_v2_segment_root(k, (const uint8_t (*)[64])g->v2[(k - 1) * LSFX_P + 1],
                               out);
}

/** The hash list of segment k as table 6 carries it: P x 64 bytes. */
static const uint8_t *lsfx_list(const lsfx_t *g, uint64_t k) {
    return g->v2[(k - 1) * LSFX_P + 1];
}

/** Segment k's file in `dir` as a full node's export writes it. With
 *  `keep_heights` below P only the first heights are exported and the build is
 *  closed: the .dat.tmp stays and is resumed. @return 0 / -1. */
static int lsfx_export(lsfx_t *g, const char *dir, uint64_t k,
                       uint64_t keep_heights) {
    nodus_seg_build_t *b = NULL;
    if (nodus_seg_build_open(dir, k, g->db, &b) != 0 || !b) return -1;
    while (nodus_seg_build_resume_step(b, 4096) == 0) { }
    for (;;) {
        uint64_t h = 0;
        uint32_t part = 0, step = 16;
        bool nh = false;
        int rc;
        if (keep_heights < LSFX_P && nodus_seg_build_next(b, &h, &part, &nh) == 0) {
            /* heights done so far: the build needs height h next; a step never
             * goes past `keep_heights` (and so never reaches the set and the
             * commit that follow the last height) */
            const uint64_t done = h - 1u - (k - 1u) * LSFX_P;
            if (done >= keep_heights) {
                nodus_seg_build_free(b);
                return 0;
            }
            if (keep_heights - done < step) step = (uint32_t)(keep_heights - done);
        }
        rc = nodus_seg_export_step(b, &g->store, step, NULL);
        if (rc == 1) break;
        if (rc < 0) { nodus_seg_build_free(b); return -1; }
    }
    return nodus_seg_build_finish(b);
}

#endif /* NODUS_TESTS_LS_SEGMENT_FIXTURE_H */
