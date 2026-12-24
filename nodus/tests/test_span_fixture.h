/**
 * @file test_span_fixture.h
 * @brief The chain fixture of test_span_fill.c, moved here so that
 *        test_light_storage_fresh.c builds on the SAME chain (nothing in it
 *        changed by the move): a REAL chain of decodable cometbft blocks over
 *        the heights base + 1 … base + n (header with chain id, rising time,
 *        last_block_id naming the block below with its part-set header, one
 *        transaction, an evidence list, a LastCommit that hashes to
 *        header.last_commit_hash; one block carries a REAL terminal commit
 *        signed by four ML-DSA-87 validators), the validator-set protos, the
 *        small file helpers of the two tests, and the block store of a full
 *        node (nodus_seg_export_step) that a light node's segment file is
 *        compared with byte for byte.
 *
 * It holds the state of ONE test program in file-static variables (FX, g_vs,
 * g_dir …): include it in exactly one translation unit. Every function is
 * `static inline`, so a test that does not call one gets no warning.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef TEST_SPAN_FIXTURE_H
#define TEST_SPAN_FIXTURE_H

#include "storage/nodus_span_fill.h"
#include "storage/nodus_storage_db.h"
#include "storage/nodus_fs.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_storage_segment.h"

#include "dnac/dnac.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_bsync_msgs.h"
#include "dnac/cmt_merkle.h"
#include "dnac/cmt_part_set.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_pb_store.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/cmt_vote.h"
#include "dnac/ledger_roots_v2.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int g_checks;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

#define P_LEN  ((uint64_t)DNA_V2_SEGMENT_BLOCKS)
#define MAXB   ((uint64_t)NODUS_SPAN_MAX_BLOCKS)
#define NS(x)  ((int64_t)(x) * 1000000000LL)

static char g_dir[512];

static const uint8_t CHAIN[32] = {
    's','p','a','n','-','f','i','l','l','-','f','i','x','t','u','r',
    'e','-','c','h','a','i','n','-','0','0','0','0','0','0','0','1'
};

static inline void fill(uint8_t *p, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 7u);
}

/* ── directories and files ───────────────────────────────────────────── */

static inline void rm_dir_flat(const char *path) {
    DIR *d = opendir(path);
    struct dirent *e;
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        char p[1024];
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (snprintf(p, sizeof(p), "%s/%s", path, e->d_name) >= (int)sizeof(p))
            continue;                    /* a name that long is not ours */
        unlink(p);
    }
    closedir(d);
    rmdir(path);
}

/* A fresh, empty sub-directory of the test directory. */
static inline int mk_sub(const char *name, char *out, size_t cap) {
    const int n = snprintf(out, cap, "%s/%s", g_dir, name);
    if (n < 0 || (size_t)n >= cap) return -1;
    rm_dir_flat(out);
    return mkdir(out, 0700);
}

static inline void rm_all(void) {
    DIR *d = opendir(g_dir);
    struct dirent *e;
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char p[1024];
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            if (snprintf(p, sizeof(p), "%s/%s", g_dir, e->d_name) >= (int)sizeof(p))
                continue;
            rm_dir_flat(p);          /* a directory */
            unlink(p);               /* or a file   */
        }
        closedir(d);
    }
    rmdir(g_dir);
}

static inline uint8_t *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    uint8_t *b;
    long n;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    b = malloc((size_t)n + 1);
    if (!b || fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); fclose(f); return NULL; }
    fclose(f);
    *len = (size_t)n;
    return b;
}

static inline int files_equal(const char *a, const char *b) {
    size_t la = 0, lb = 0;
    uint8_t *x = slurp(a, &la), *y = slurp(b, &lb);
    int eq = x && y && la == lb && memcmp(x, y, la) == 0;
    free(x);
    free(y);
    return eq;
}

static inline int flip_byte(const char *path, long off) {
    FILE *f = fopen(path, "r+b");
    int c;
    if (!f) return -1;
    if (fseek(f, off, SEEK_SET) != 0 || (c = fgetc(f)) == EOF ||
        fseek(f, off, SEEK_SET) != 0 || fputc(c ^ 0x5a, f) == EOF) {
        fclose(f);
        return -1;
    }
    return fclose(f);
}

static inline long file_size(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 ? (long)st.st_size : -1;
}

static inline int span_file(const char *dir, uint64_t low, uint64_t high,
                            char *out, size_t cap) {
    const int n = snprintf(out, cap, "%s/span-%" PRIu64 "-%" PRIu64 ".tmp", dir,
                           low, high);
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* ── validators(2P): a real set that signs the terminal commit ───────── */

#define NVALS 4

static uint8_t             g_pk[NVALS][QGP_DSA87_PUBLICKEYBYTES];
static uint8_t             g_sk[NVALS][QGP_DSA87_SECRETKEYBYTES];
static cmt_validator_t     g_vstore[NVALS];
static cmt_validator_set_t g_vs;
static int                 g_key_of[NVALS];
static uint8_t             g_vhash[64];
static uint8_t            *g_valset;          /* ValidatorSet proto          */
static size_t              g_valset_len;
static uint8_t            *g_valset_bad;      /* the same with a power moved */
static size_t              g_valset_bad_len;

static inline int vs_build(void) {
    static const int64_t power[NVALS] = { 10, 20, 30, 40 };
    cmt_validator_t *list = calloc(NVALS, sizeof(*list));
    cmt_valset_scratch_t *scratch = malloc(sizeof(*scratch));
    int ret = -1;
    if (!list || !scratch) goto done;
    for (int i = 0; i < NVALS; i++) {
        uint8_t seed[32];
        cmt_pb_public_key_t pk;
        memset(seed, 0x61 + i, sizeof(seed));
        memset(&pk, 0, sizeof(pk));
        if (qgp_dsa87_keypair_derand(g_pk[i], g_sk[i], seed) != 0) goto done;
        pk.present = true;
        memcpy(pk.key, g_pk[i], QGP_DSA87_PUBLICKEYBYTES);
        if (cmt_validator_new(&pk, power[i], &list[i]) != CMT_OK) goto done;
    }
    if (cmt_validator_set_init(&g_vs, g_vstore, NVALS) != CMT_OK ||
        cmt_validator_set_new(&g_vs, list, NVALS, scratch) != CMT_OK)
        goto done;
    for (int i = 0; i < NVALS; i++) {
        g_key_of[i] = -1;
        for (int j = 0; j < NVALS; j++) {
            uint8_t a[32];
            if (cmt_pubkey_address(g_pk[j], a) != CMT_OK) goto done;
            if (g_vs.validators[i].address_len == 32u &&
                memcmp(g_vs.validators[i].address, a, 32) == 0)
                g_key_of[i] = j;
        }
        if (g_key_of[i] < 0) goto done;
    }
    {
        const size_t n = g_vs.validators_len;
        uint8_t *sc = malloc(n * CMT_VALIDATOR_BYTES_MAX);
        cmt_merkle_item_t *items = calloc(n, sizeof(*items));
        int ok = sc && items &&
                 cmt_validator_set_hash(&g_vs, sc, n * CMT_VALIDATOR_BYTES_MAX,
                                        items, n, g_vhash) == CMT_OK;
        free(items);
        free(sc);
        if (!ok) goto done;
    }
    ret = 0;
done:
    free(scratch);
    free(list);
    return ret;
}

/* the ValidatorSet proto of g_vs (and of a copy with one power moved) */
static inline int valset_protos(void) {
    cmt_pb_validator_set_t *pb = calloc(1, sizeof(*pb));
    cmt_pb_validator_t *pv = calloc(CMT_VALSET_MAX, sizeof(*pv));
    int ret = -1;
    if (!pb || !pv) goto done;
    pb->validators = pv;
    pb->validators_cap = CMT_VALSET_MAX;
    g_valset = malloc(NODUS_SEG_VALSET_MAX);
    g_valset_bad = malloc(NODUS_SEG_VALSET_MAX);
    if (!g_valset || !g_valset_bad) goto done;
    if (cmt_validator_set_to_proto(&g_vs, pb) != CMT_OK ||
        cmt_pb_validator_set_marshal(pb, g_valset, NODUS_SEG_VALSET_MAX,
                                     &g_valset_len) != CMT_OK)
        goto done;
    pb->validators[0].voting_power += 1;       /* another set: another hash */
    if (cmt_pb_validator_set_marshal(pb, g_valset_bad, NODUS_SEG_VALSET_MAX,
                                     &g_valset_bad_len) != CMT_OK)
        goto done;
    ret = 0;
done:
    free(pv);
    free(pb);
    return ret;
}

/* ── the chain ───────────────────────────────────────────────────────── */

typedef struct {
    uint8_t  hash[64];
    uint32_t total;
    uint8_t  phash[64];
} fx_id_t;

static struct {
    uint64_t  base;            /* the virtual block `base`: only its id   */
    uint64_t  n;               /* blocks base + 1 … base + n              */
    fx_id_t  *id;              /* [0 … n]                                  */
    uint8_t **blk;             /* [1 … n] the marshalled block            */
    size_t   *len;
    uint8_t **hdr;             /* [1 … n] its header proto                */
    size_t   *hdr_len;
    size_t    big_len;         /* 0 = ordinary sizes, else every tx       */
    uint64_t  sign_h;          /* block sign_h + 1 carries a real commit  */
} FX;

static inline size_t tx_len_of(uint64_t h) {
    if (FX.big_len) return FX.big_len;
    return (h % 1000u == 7u) ? 70000u + (size_t)(h % 13u)
                             : 100u + (size_t)(h % 50u);
}

/* It starts with a text no other field of a block holds: bad_bytes() finds
 * the transaction by its first 16 bytes, and fill()'s pattern (the header's
 * hash fields) has the same step as the bytes after it. */
static inline void tx_fill(uint8_t *tx, size_t n, uint64_t h, int salt) {
    static const char mark[16] = "span-fill tx  >>";
    for (size_t j = 0; j < n; j++)
        tx[j] = j < sizeof(mark) ? (uint8_t)mark[j]
              : (uint8_t)(h * 31u + j * 7u + (uint64_t)salt * 101u + 3u);
}

/* The case "chain_checks" builds a chain whose hashes all link (every block
 * names the hash of the one below it) but in which block g_var_h has another
 * chain id (mode 1) or the same time as its child (mode 2). */
static uint64_t g_var_h;
static int      g_var_mode;

/* Block h on top of `prev`: salt 0 is the chain's, another salt a valid
 * block of the same height and parent with other contents. */
static inline int gen_block(uint64_t h, int salt, const fx_id_t *prev,
                            uint8_t **out, size_t *out_len, fx_id_t *id,
                            uint8_t **hdr_out, size_t *hdr_len) {
    const size_t tl = tx_len_of(h);
    const int sign = FX.sign_h != 0 && h == FX.sign_h + 1;
    uint8_t *tx = malloc(tl);
    cmt_commit_sig_t *sigs = calloc(NVALS, sizeof(*sigs));
    cmt_pb_bytes_t txb;
    cmt_data_t d;
    cmt_pb_commit_t c;
    cmt_block_t b;
    cmt_part_set_t ps;
    cmt_part_t *parts = NULL;
    uint8_t *buf = NULL, *hb = NULL;
    size_t cap = tl + 200000u, n = 0, hl = 0, total;
    int ret = -1;

    if (!tx || !sigs) goto done;
    tx_fill(tx, tl, h, salt);
    cmt_pb_commit_init(&c);
    c.height = (int64_t)(h - 1);
    c.round = 0;
    memcpy(c.block_id.hash, prev->hash, 64);
    c.block_id.hash_len = 64;
    c.block_id.part_set_header.total = prev->total;
    memcpy(c.block_id.part_set_header.hash, prev->phash, 64);
    c.block_id.part_set_header.hash_len = 64;
    c.signatures = sigs;
    c.signatures_cap = NVALS;
    if (sign) {
        c.signatures_len = NVALS;
        for (int i = 0; i < NVALS; i++) {
            cmt_pb_commit_sig_init(&sigs[i]);
            sigs[i].block_id_flag = CMT_BLOCK_ID_FLAG_COMMIT;
            memcpy(sigs[i].validator_address, g_vs.validators[i].address, 32);
            sigs[i].validator_address_len = 32;
            sigs[i].timestamp.seconds = 1700000000 + (int64_t)h - 1;
            sigs[i].timestamp.nanos = i;
        }
        for (int i = 0; i < NVALS; i++) {
            uint8_t sb[CMT_VOTE_SIGN_BYTES_MAX];
            size_t sbl = 0, sl = 0;
            if (cmt_commit_vote_sign_bytes(&c, CHAIN, sizeof(CHAIN), (int32_t)i,
                                           sb, sizeof(sb), &sbl) != CMT_OK ||
                qgp_dsa87_sign(sigs[i].signature, &sl, sb, sbl,
                               g_sk[g_key_of[i]]) != 0)
                goto done;
            sigs[i].signature_len = sl;
        }
    } else {
        c.signatures_len = 1;
        cmt_pb_commit_sig_init(&sigs[0]);
        sigs[0].block_id_flag = CMT_BLOCK_ID_FLAG_ABSENT;
    }

    txb.data = tx;
    txb.len = tl;
    memset(&d, 0, sizeof(d));
    cmt_pb_data_init(&d);
    d.txs = &txb;
    d.txs_cap = 1;
    d.txs_len = 1;
    if (cmt_make_block((int64_t)h, CMT_BLOCK_PROTOCOL, 0, &d, &c, NULL, &b) !=
        CMT_OK)
        goto done;
    memcpy(b.header.chain_id, CHAIN, 32);
    b.header.chain_id_len = 32;
    b.header.time.seconds = 1700000000 + (int64_t)h;
    b.header.time.nanos = 0;
    if (g_var_h && h == g_var_h) {      /* the one block of the "chain_checks" case */
        if (g_var_mode == 1) b.header.chain_id[31] ^= 0x01;   /* another chain id */
        if (g_var_mode == 2) b.header.time.seconds += 1;      /* as late as its child */
    }
    memcpy(b.header.last_block_id.hash, prev->hash, 64);
    b.header.last_block_id.hash_len = 64;
    b.header.last_block_id.part_set_header.total = prev->total;
    memcpy(b.header.last_block_id.part_set_header.hash, prev->phash, 64);
    b.header.last_block_id.part_set_header.hash_len = 64;
    memcpy(b.header.validators_hash, g_vhash, 64);
    b.header.validators_hash_len = 64;
    memcpy(b.header.next_validators_hash, g_vhash, 64);
    b.header.next_validators_hash_len = 64;
    fill(b.header.consensus_hash, 64, 5);   b.header.consensus_hash_len = 64;
    fill(b.header.app_hash, 64, 6);         b.header.app_hash_len = 64;
    fill(b.header.last_results_hash, 64, 7); b.header.last_results_hash_len = 64;
    memcpy(b.header.proposer_address, g_vs.validators[0].address, 32);
    b.header.proposer_address_len = 32;

    buf = malloc(cap);
    hb = malloc(NODUS_SEG_HEADER_MAX);
    if (!buf || !hb) goto done;
    if (cmt_block_marshal(&b, buf, cap, &n) != CMT_OK ||
        cmt_header_hash(&b.header, id->hash) != CMT_OK ||
        cmt_pb_header_marshal(&b.header, hb, NODUS_SEG_HEADER_MAX, &hl) != CMT_OK)
        goto done;
    total = (n + CMT_BLOCK_PART_SIZE_BYTES - 1u) / CMT_BLOCK_PART_SIZE_BYTES;
    parts = calloc(total, sizeof(*parts));
    if (!parts ||
        cmt_new_part_set_from_data(buf, n, CMT_BLOCK_PART_SIZE_BYTES, parts,
                                   total, &ps) != CMT_OK)
        goto done;
    id->total = ps.total;
    memcpy(id->phash, ps.hash, 64);
    *out = realloc(buf, n);
    if (!*out) goto done;
    buf = NULL;
    *out_len = n;
    *hdr_out = hb;
    hb = NULL;
    *hdr_len = hl;
    ret = 0;
done:
    free(parts);
    free(buf);
    free(hb);
    free(sigs);
    free(tx);
    return ret;
}

static inline void fx_free(void) {
    if (FX.blk) for (uint64_t i = 1; i <= FX.n; i++) free(FX.blk[i]);
    if (FX.hdr) for (uint64_t i = 1; i <= FX.n; i++) free(FX.hdr[i]);
    free(FX.id);
    free(FX.blk);
    free(FX.len);
    free(FX.hdr);
    free(FX.hdr_len);
    memset(&FX, 0, sizeof(FX));
}

static inline int fx_build(uint64_t base, uint64_t n, size_t big_len,
                           uint64_t sign_h) {
    fx_free();
    FX.base = base;
    FX.n = n;
    FX.big_len = big_len;
    FX.sign_h = sign_h;
    FX.id = calloc(n + 1, sizeof(*FX.id));
    FX.blk = calloc(n + 1, sizeof(*FX.blk));
    FX.len = calloc(n + 1, sizeof(*FX.len));
    FX.hdr = calloc(n + 1, sizeof(*FX.hdr));
    FX.hdr_len = calloc(n + 1, sizeof(*FX.hdr_len));
    if (!FX.id || !FX.blk || !FX.len || !FX.hdr || !FX.hdr_len) return -1;
    /* the block below the first one: a made-up id (its block is not in
     * the chain; only its hash is named) */
    fill(FX.id[0].hash, 64, 0xe0);
    FX.id[0].total = 1;
    fill(FX.id[0].phash, 64, 0xe1);
    for (uint64_t i = 1; i <= n; i++)
        if (gen_block(base + i, 0, &FX.id[i - 1], &FX.blk[i], &FX.len[i],
                      &FX.id[i], &FX.hdr[i], &FX.hdr_len[i]) != 0) {
            fprintf(stderr, "gen_block %" PRIu64 " failed\n", base + i);
            return -1;
        }
    return 0;
}

static inline uint64_t fx_hi(void) { return FX.base + FX.n; }

static inline nodus_span_top_t top_of(uint64_t h) {
    nodus_span_top_t t;
    const fx_id_t *id = &FX.id[h - FX.base];
    memset(&t, 0, sizeof(t));
    t.height = h;
    memcpy(t.hash, id->hash, 64);
    t.parts_total = id->total;
    memcpy(t.parts_hash, id->phash, 64);
    return t;
}

/* ── the full node's export of a period, for the byte comparison ─────── */

typedef struct {
    sqlite3          *db;
    nodus_cmt_store_t store;
} fxstore_t;

static inline int arr_hash_at(void *ctx, uint64_t h, uint8_t out[64]) {
    (void)ctx;
    if (h < FX.base || h > fx_hi()) return 1;
    memcpy(out, FX.id[h - FX.base].hash, 64);
    return 0;
}

/* The payload of the first length-delimited field `field` of a protobuf
 * message (a Block's field 4 is its last_commit). 0 / -1. */
static inline int block_field(const uint8_t *b, size_t bl, uint64_t field,
                              uint8_t *out, size_t cap, size_t *n) {
    size_t i = 0;
    while (i < bl) {
        uint64_t tag = 0, l = 0;
        unsigned sh = 0;
        for (;;) {
            if (i >= bl || sh > 63) return -1;
            tag |= (uint64_t)(b[i] & 0x7f) << sh;
            sh += 7;
            if (!(b[i++] & 0x80)) break;
        }
        if ((tag & 7) != 2) return -1;
        sh = 0;
        for (;;) {
            if (i >= bl || sh > 63) return -1;
            l |= (uint64_t)(b[i] & 0x7f) << sh;
            sh += 7;
            if (!(b[i++] & 0x80)) break;
        }
        if (l > bl - i) return -1;
        if (tag >> 3 == field) {
            if (l > cap) return -1;
            memcpy(out, b + i, (size_t)l);
            *n = (size_t)l;
            return 0;
        }
        i += (size_t)l;
    }
    return -1;
}

/* Period k: P:h:i, H:(h+1), C:kP, validatorsKey:kP of the fixture. */
static inline int store_build(fxstore_t *fs, uint64_t k) {
    const uint64_t first = (k - 1) * P_LEN + 1, last = k * P_LEN;
    uint8_t *buf = malloc(NODUS_SEG_PART_PROTO_MAX + 100000);
    cmt_pb_block_meta_t *bm = calloc(1, sizeof(*bm));
    cmt_part_t *parts = calloc(CMT_PART_SET_MAX_PARTS, sizeof(*parts));
    cmt_pb_validators_info_t *vi = calloc(1, sizeof(*vi));
    cmt_pb_validator_t *pv = calloc(CMT_VALSET_MAX, sizeof(*pv));
    char key[NODUS_CMT_STORE_KEY_MAX];
    int ret = -1;
    memset(fs, 0, sizeof(*fs));
    if (!buf || !bm || !parts || !vi || !pv) goto done;
    if (sqlite3_open(":memory:", &fs->db) != SQLITE_OK) goto done;
    if (sqlite3_exec(fs->db,
            "CREATE TABLE cmt_blockstore (key BLOB PRIMARY KEY, value BLOB NOT NULL);"
            "CREATE TABLE cmt_state (key BLOB PRIMARY KEY, value BLOB NOT NULL);"
            "CREATE TABLE v2_blocks (global_height INTEGER PRIMARY KEY, "
            "block_id BLOB NOT NULL);", NULL, NULL, NULL) != SQLITE_OK)
        goto done;
    if (nodus_cmt_store_init(&fs->store, fs->db, false) != CMT_OK) goto done;
    if (sqlite3_exec(fs->db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) goto done;
    for (uint64_t h = first; h <= last + 1; h++) {
        cmt_part_set_t ps;
        const size_t bi = (size_t)(h - FX.base);
        const size_t total = (FX.len[bi] + CMT_BLOCK_PART_SIZE_BYTES - 1u) /
                             CMT_BLOCK_PART_SIZE_BYTES;
        size_t n = 0;
        if (h <= last) {
            if (cmt_new_part_set_from_data(FX.blk[bi], FX.len[bi],
                                           CMT_BLOCK_PART_SIZE_BYTES, parts, total, &ps)
                != CMT_OK)
                goto done;
            for (uint32_t i = 0; i < ps.total; i++) {
                if (cmt_pb_part_marshal(&parts[i], buf, NODUS_SEG_PART_PROTO_MAX, &n) != CMT_OK)
                    goto done;
                snprintf(key, sizeof(key), "P:%" PRId64 ":%d", (int64_t)h, (int)i);
                if (nodus_cmt_store_set(&fs->store, false, key, buf, n) != CMT_OK)
                    goto done;
            }
        }
        if (h >= first + 1) {            /* H:h = the meta of block h, header(h) */
            cmt_pb_store_block_meta_init(bm);
            memcpy(bm->block_id.hash, FX.id[bi].hash, 64);
            bm->block_id.hash_len = 64;
            bm->block_id.part_set_header.total = FX.id[bi].total;
            memcpy(bm->block_id.part_set_header.hash, FX.id[bi].phash, 64);
            bm->block_id.part_set_header.hash_len = 64;
            if (cmt_pb_header_unmarshal(FX.hdr[bi], FX.hdr_len[bi], &bm->header) != CMT_OK)
                goto done;
            bm->block_size = (int64_t)FX.len[bi];
            if (cmt_pb_store_block_meta_marshal(bm, buf, NODUS_SEG_PART_PROTO_MAX, &n) != CMT_OK)
                goto done;
            snprintf(key, sizeof(key), "H:%" PRId64, (int64_t)h);
            if (nodus_cmt_store_set(&fs->store, false, key, buf, n) != CMT_OK)
                goto done;
        }
    }
    {
        /* C:last = the last_commit of block last + 1 */
        size_t n = 0;
        uint8_t *cb = malloc(NODUS_SEG_COMMIT_MAX);
        if (!cb) goto done;
        /* the block's field 4 is its last_commit, marshalled as a full
         * node's block store holds it (C:last) */
        if (block_field(FX.blk[last + 1 - FX.base], FX.len[last + 1 - FX.base], 4,
                        cb, NODUS_SEG_COMMIT_MAX, &n) != 0) {
            free(cb);
            goto done;
        }
        snprintf(key, sizeof(key), "C:%" PRId64, (int64_t)last);
        if (nodus_cmt_store_set(&fs->store, false, key, cb, n) != CMT_OK) {
            free(cb);
            goto done;
        }
        free(cb);
    }
    {
        uint8_t *vb = malloc(65536);
        size_t vl = 0;
        if (!vb) goto done;
        vi->validator_set.validators = pv;
        vi->validator_set.validators_cap = CMT_VALSET_MAX;
        cmt_pb_store_validators_info_init(vi);
        vi->last_height_changed = (int64_t)last;
        if (cmt_validator_set_to_proto(&g_vs, &vi->validator_set) != CMT_OK) { free(vb); goto done; }
        vi->has_validator_set = true;
        if (cmt_pb_store_validators_info_marshal(vi, vb, 65536, &vl) != CMT_OK) { free(vb); goto done; }
        snprintf(key, sizeof(key), "validatorsKey:%" PRId64, (int64_t)last);
        if (nodus_cmt_store_set(&fs->store, true, key, vb, vl) != CMT_OK) { free(vb); goto done; }
        free(vb);
    }
    if (sqlite3_exec(fs->db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) goto done;
    fs->store.base = (int64_t)first;
    fs->store.height = (int64_t)last + 1;
    ret = 0;
done:
    free(pv);
    free(vi);
    free(parts);
    free(bm);
    free(buf);
    return ret;
}

static inline void store_free(fxstore_t *fs) {
    if (fs->db) {
        nodus_cmt_store_release(&fs->store);
        sqlite3_close(fs->db);
    }
    memset(fs, 0, sizeof(*fs));
}

/* ── a LightBlock of the fixture, as the light store and the hub give it ─ */

static inline int fx_light_block(uint64_t h, int with_vs, int bad_vs, uint8_t **out, size_t *len) {
    cmt_pb_light_block_t *lb = calloc(1, sizeof(*lb));
    cmt_pb_validator_t *pv = calloc(CMT_VALSET_MAX, sizeof(*pv));
    cmt_commit_sig_t *sig = calloc(1, sizeof(*sig));
    const size_t cap = cmt_pb_light_block_upper_bound(CMT_VALSET_MAX, 1);
    uint8_t *buf = cap ? malloc(cap) : NULL;
    const fx_id_t *id = &FX.id[h - FX.base];
    size_t n = 0;
    int ret = -1;
    if (!lb || !pv || !sig || !buf) goto done;
    lb->validator_set.validators = pv;
    lb->validator_set.validators_cap = CMT_VALSET_MAX;
    lb->signed_header.commit.signatures = sig;
    lb->signed_header.commit.signatures_cap = 1;
    cmt_pb_light_block_init(lb);
    lb->has_signed_header = true;
    lb->signed_header.has_header = true;
    if (cmt_pb_header_unmarshal(FX.hdr[h - FX.base], FX.hdr_len[h - FX.base],
                                &lb->signed_header.header) != CMT_OK)
        goto done;
    lb->signed_header.has_commit = true;
    cmt_pb_commit_sig_init(&sig[0]);
    sig[0].block_id_flag = CMT_BLOCK_ID_FLAG_ABSENT;
    lb->signed_header.commit.height = (int64_t)h;
    lb->signed_header.commit.round = 0;
    memcpy(lb->signed_header.commit.block_id.hash, id->hash, 64);
    lb->signed_header.commit.block_id.hash_len = 64;
    lb->signed_header.commit.block_id.part_set_header.total = id->total;
    memcpy(lb->signed_header.commit.block_id.part_set_header.hash, id->phash, 64);
    lb->signed_header.commit.block_id.part_set_header.hash_len = 64;
    lb->signed_header.commit.signatures_len = 1;
    if (with_vs) {
        lb->has_validator_set = true;
        if (cmt_validator_set_to_proto(&g_vs, &lb->validator_set) != CMT_OK) goto done;
        if (bad_vs) lb->validator_set.validators[0].voting_power += 1;
    }
    if (cmt_pb_light_block_marshal(lb, buf, cap, &n) != CMT_OK) goto done;
    *out = buf;
    *len = n;
    buf = NULL;
    ret = 0;
done:
    free(buf);
    free(sig);
    free(pv);
    free(lb);
    return ret;
}

#endif /* TEST_SPAN_FIXTURE_H */
