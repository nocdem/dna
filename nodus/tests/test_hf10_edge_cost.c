/**
 * @file nodus/tests/test_hf10_edge_cost.c
 * @brief HF-10 WP9, plan row T-5 (docs/plans/approved/2026-12-04-hf10.md
 *        §4.2 step 4, §15 T-5): the cost of the generation-7 edge MEASURED
 *        at the plan's bound of 524 288 delegation rows plus a long history
 *        of UNSTAKED validators. Registered with the label `bench` (slow;
 *        `ctest -LE bench` skips it, `ctest -L bench -R hf10_edge_cost` runs
 *        it).
 *
 * ── WHAT IT MEASURES (wall time, CLOCK_MONOTONIC, PRINTED — no time limit
 *    is asserted, the plan fixes none: "measured at the live counts and at
 *    524 288 delegations") ───────────────────────────────────────────────
 *   - the edge block A7 - 1 through the engine's production lane
 *     (v2x_cmt_apply): the one-time build of legs 9-13 (§4.2 step 4) over
 *     the planted tables, 8-pre's flush included;
 *   - the first ordinary block after it (A7) for comparison;
 *   - the planting and the climb to A7 - 2 (setup, printed, not the edge).
 *
 * ── WHAT IT ASSERTS (correctness only) ──────────────────────────────────
 *   P. the chain really holds what the plan's bound names: delegations ==
 *      T5_VALIDATORS x 2048 == 524 288 rows, validators == T5_ACTIVE +
 *      T5_VALIDATORS + T5_UNSTAKED rows, of which T5_UNSTAKED have status
 *      UNSTAKED;
 *   E. block A7 - 1 completes (rc 0), the engine reports the edge
 *      (out_gen7_edge == 1), the registry is generation 7, the second
 *      capture gate reads 1, both dirty tables are empty, leg 9 and leg 10
 *      have a stored root equal to their incremental AND their full
 *      rebuild (the loaders' row checks, the post-loop SQLITE_DONE and
 *      root_inc == root_full ran over the whole planted tables), leg 10's
 *      root is not the empty-leg root;
 *   A. block A7 commits under generation 7 with the edge flag 0.
 *
 * ── THE SHAPE OF THE PLANTED STATE (and what it is NOT) ─────────────────
 *   T5_ACTIVE (7) ACTIVE validators with real ML-DSA-87 keys (the
 *   committee, so every block carries COMMIT votes), T5_VALIDATORS (256)
 *   AUTO_RETIRED validators with 2048 delegations each (the plan's J
 *   derivation: delegation rows exist only on rows not yet graduated;
 *   256 x 2048 = 524 288), T5_UNSTAKED UNSTAKED validators with no stake and
 *   no delegation (F-62: the validators table keeps every validator ever
 *   staked). Pseudo-keys (test_v2_deleg_cap_bench.c) for the non-ACTIVE
 *   rows: no signature is made or checked for them. The status mix is NOT
 *   claimed to be one production can hold (the plan's bound is <= 128
 *   counted + <= 128 AUTO_RETIRED rows; here every delegation-holding row
 *   is AUTO_RETIRED, so that 256 rows carry the bound's whole 524 288) —
 *   the edge reads rows, not statuses, so the ROW COUNT is what this
 *   measures. V2X_SEED_NOT_REAL_STATUSES says so at the genesis.
 *
 * ── WHAT IT REQUIRES ────────────────────────────────────────────────────
 * HF10_T5_SHAPE=live (environment, optional) plants the live chain's
 * counts instead of the bound: 7 ACTIVE rows carrying 22 delegations and
 * 3 UNSTAKED rows (read 2026-12-05 at tip 1084545 with the chain-read
 * vlist client); P then asserts those counts. Unset = the bound.
 * Compile flag NODUS_EVM_ENABLED (generations 3-7 exist only there; the
 * target is registered only in that configuration). The chain needs
 * E > A7 + 3 (production E = 720: yes; at the short-epoch build -DDNAC_
 * EPOCH_LENGTH=15 the test prints SKIP and exits 0 — missing coverage,
 * never a pass). No environment, no fault injection. DNAC_EPOCH_LENGTH of
 * the build. Disk: the delegation rows carry two 2 592-byte keys each, so
 * the database is about 3 GB (T5_UNSTAKED rows add about 0.3 GB) under
 * /tmp. Duration: planting and the HF-6 migration of 50 000+ rows are the
 * bulk — minutes; the printed numbers are the measurement.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * /tmp/test_hf10_edge_cost_XXXXXX (the ~3 GB chain), removed on success;
 * a failed CHECK leaves it for inspection.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ─────────────────────────────────────
 *  - It measures this machine's SQLite page cache and CPU, one run: a
 *    number, not a bound. Whether it is acceptable against the 4 s
 *    timeout_commit is the operator's judgement (plan §4.2 step 4: the
 *    edge needs its own growth-rule exception line, P-15).
 *  - Fake keys on the non-ACTIVE rows: nothing here proves those rows'
 *    signatures; the edge never reads a signature.
 *  - Under -DDNAC_EPOCH_LENGTH=15 it SKIPs (printed).
 *  - This file is NOT meant to run under ASan (a 3 GB planting under ASan
 *    is hours); the T-5 ASan row (128-byte L10 keys and the blob-keyed legs
 *    9, 11, 12 under the widened trie limits, F-89) is test_hf10_trie_legs.c
 *    built with the ASan configuration named in the stagef README.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_trie.h"
#include "witness/nodus_witness_validator.h"
#include "witness/nodus_witness_delegation.h"
#include "nodus/nodus_chain_config.h"
#include "nodus/nodus_types.h"

#include "dnac/dnac.h"
#include "dnac/cmt_pb.h"
#include "dnac/ledger_ids.h"
#include "dnac/validator.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include "v2_genesis_fixture.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", \
                __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

#define E_LEN   ((uint64_t)DNAC_EPOCH_LENGTH)

/* the plan's bound: 256 rows x 2048 delegators = 524 288 delegation rows */
#define T5_ACTIVE      7
#define T5_VALIDATORS  256
#define T5_PER_VAL     NODUS_MAX_DELEGATORS_PER_VALIDATOR
#define T5_DELEGATIONS ((uint64_t)T5_VALIDATORS * (uint64_t)T5_PER_VAL)
#define T5_UNSTAKED    50000          /* the long UNSTAKED history (F-62) */
#define BOND           ((uint64_t)DNAC_SELF_STAKE_AMOUNT)
#define DAMT           ((uint64_t)DNAC_MIN_DELEGATION)
#define COMM           1000u

_Static_assert(T5_DELEGATIONS == 524288u, "the plan's J bound");

/* The shape planted. Default: the plan's bound (above). With the environment
 * variable HF10_T5_SHAPE=live: the live chain's counts read with the
 * chain-read client (vlist) on 2026-12-05 at tip 1084545 — 10 validators
 * rows (7 ACTIVE carrying 3, 3, 3, 3, 6, 3 and 1 delegations = 22, and 3
 * UNSTAKED), no AUTO_RETIRED row. The plan's U-2 row: "measured in T-5 at
 * the live counts and at 524 288 delegations". */
static const unsigned live_active_deleg[T5_ACTIVE] = { 3, 3, 3, 3, 6, 3, 1 };
static int      g_live;                       /* 1 = the live shape       */
static unsigned g_auto;                       /* AUTO_RETIRED rows        */
static unsigned g_unstaked;                   /* UNSTAKED rows            */
static uint64_t g_delegations;                /* delegation rows in total */

/* the HF-9 ladder of test_hf10_activation.c (params 9 / 14 / 18 / 22 / 24
 * at these blocks; param 26 at A7) */
#define H9 3u
#define HE 5u
#define HS 8u
#define H5 11u
#define HA (E_LEN > 16u ? 14u : 13u)
#define A7 (HA + 3u)

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1.0e6;
}

static int run_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s\n  %s\n", err ? err : "?", sql);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static long long q1(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    long long v = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* ── pseudo-keys (test_v2_deleg_cap_bench.c): no signature is ever made or
 *    checked for them ─────────────────────────────────────────────────── */
static void val_pk(unsigned v, uint8_t out[DNAC_PUBKEY_SIZE]) {
    for (int b = 0; b < DNAC_PUBKEY_SIZE; b++)
        out[b] = (uint8_t)((b * 31u + v * 7u + 11u) & 0xFF);
    out[0] = 0xA0;
    out[1] = (uint8_t)(v >> 8);
    out[2] = (uint8_t)v;
}

static void unstaked_pk(unsigned u, uint8_t out[DNAC_PUBKEY_SIZE]) {
    for (int b = 0; b < DNAC_PUBKEY_SIZE; b++)
        out[b] = (uint8_t)((b * 17u + u * 3u + 5u) & 0xFF);
    out[0] = 0xB0;
    out[1] = (uint8_t)(u >> 16);
    out[2] = (uint8_t)(u >> 8);
    out[3] = (uint8_t)u;
}

static void del_pk(unsigned v, unsigned d, uint8_t out[DNAC_PUBKEY_SIZE]) {
    for (int b = 0; b < DNAC_PUBKEY_SIZE; b++)
        out[b] = (uint8_t)((b * 13u + d * 5u + 3u) & 0xFF);
    out[0] = 0xD0;
    out[1] = (uint8_t)v;
    out[2] = (uint8_t)(d >> 8);
    out[3] = (uint8_t)d;
}

static void fp_hex(const uint8_t pk[DNAC_PUBKEY_SIZE], char out[129]) {
    static const char hexd[] = "0123456789abcdef";
    uint8_t full[64];
    qgp_sha3_512(pk, DNAC_PUBKEY_SIZE, full);
    for (int b = 0; b < 64; b++) {
        out[2 * b]     = hexd[full[b] >> 4];
        out[2 * b + 1] = hexd[full[b] & 0xF];
    }
    out[128] = '\0';
}

typedef struct {
    nodus_witness_t *w;
    char             dir[128];
    uint8_t          chain16[16];
} fixture_t;

static void fx_close(fixture_t *fx) {
    if (!fx->w) return;
    fx->w->v2_runtime_table = NULL;
    fx->w->v2_runtime_table_n = 0;
    if (fx->w->db) sqlite3_close(fx->w->db);
    free(fx->w);
    fx->w = NULL;
    char cmd[200];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", fx->dir);
    if (system(cmd) != 0) { /* best effort */ }
}

static int cc_row(nodus_witness_t *w, unsigned param, uint64_t value,
                  uint64_t effective, uint64_t nonce) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO chain_config_history (param_id, new_value, "
            "effective_block, commit_block, tx_hash, proposal_nonce, "
            "created_at_unix) VALUES (?1, ?2, ?3, 0, zeroblob(64), ?4, 0)",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)param);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)value);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)effective);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)nonce);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    w->chain_config_cache_warm = false;
    return rc == SQLITE_DONE ? 0 : -1;
}

/* the planted state, written between v2x_seed_prepare and the genesis
 * (every row of a root leg must exist BEFORE the genesis, v2_genesis_
 * fixture.h "WHY THE SEAM IS THERE") */
static int plant(nodus_witness_t *w) {
    static uint8_t pk[DNAC_PUBKEY_SIZE];
    static uint8_t dpk[DNAC_PUBKEY_SIZE];
    static uint8_t sk[QGP_DSA87_SECRETKEYBYTES];

    if (run_sql(w->db, "BEGIN IMMEDIATE") != 0) return -1;

    /* the committee: T5_ACTIVE ACTIVE validators, real ML-DSA-87 keys */
    for (unsigned v = 0; v < T5_ACTIVE; v++) {
        dnac_validator_record_t r;
        uint8_t seed[32];
        memset(seed, (int)(0xC0 + v), sizeof(seed));
        memset(&r, 0, sizeof(r));
        if (qgp_dsa87_keypair_derand(r.pubkey, sk, seed) != 0) return -1;
        unsigned nd = g_live ? live_active_deleg[v] : 0u;
        r.self_stake = BOND;
        r.total_delegated = r.external_delegated = (uint64_t)nd * DAMT;
        r.commission_bps = COMM;
        r.status = (uint8_t)DNAC_VALIDATOR_ACTIVE;
        r.active_since_block = 1;
        fp_hex(r.pubkey, (char *)r.unstake_destination_fp);
        memcpy(r.unstake_destination_pubkey, r.pubkey, DNAC_PUBKEY_SIZE);
        if (nodus_validator_insert(w, &r) != 0) return -1;
        /* live shape: the delegations sit on the ACTIVE rows (delegator
         * keys from del_pk with indices no AUTO_RETIRED row uses here) */
        for (unsigned d = 0; d < nd; d++) {
            dnac_delegation_record_t dr;
            memset(&dr, 0, sizeof(dr));
            del_pk(v, d, dpk);
            memcpy(dr.delegator_pubkey, dpk, DNAC_PUBKEY_SIZE);
            memcpy(dr.validator_pubkey, r.pubkey, DNAC_PUBKEY_SIZE);
            dr.amount = DAMT;
            dr.delegated_at_block = 1;
            if (nodus_delegation_insert(w, &dr) != 0) return -1;
        }
    }

    /* g_auto AUTO_RETIRED validators, T5_PER_VAL delegations each */
    for (unsigned v = 0; v < g_auto; v++) {
        dnac_validator_record_t r;
        memset(&r, 0, sizeof(r));
        val_pk(v, r.pubkey);
        r.self_stake = BOND;
        r.total_delegated = r.external_delegated =
            (uint64_t)T5_PER_VAL * DAMT;
        r.commission_bps = COMM;
        r.status = (uint8_t)DNAC_VALIDATOR_AUTO_RETIRED;
        r.active_since_block = 1;
        fp_hex(r.pubkey, (char *)r.unstake_destination_fp);
        memcpy(r.unstake_destination_pubkey, r.pubkey, DNAC_PUBKEY_SIZE);
        if (nodus_validator_insert(w, &r) != 0) return -1;
        for (unsigned d = 0; d < T5_PER_VAL; d++) {
            dnac_delegation_record_t dr;
            memset(&dr, 0, sizeof(dr));
            del_pk(v, d, dpk);
            memcpy(dr.delegator_pubkey, dpk, DNAC_PUBKEY_SIZE);
            memcpy(dr.validator_pubkey, r.pubkey, DNAC_PUBKEY_SIZE);
            dr.amount = DAMT;
            dr.delegated_at_block = 1;
            if (nodus_delegation_insert(w, &dr) != 0) return -1;
        }
    }

    /* the long UNSTAKED history: no stake, no delegation */
    for (unsigned u = 0; u < g_unstaked; u++) {
        dnac_validator_record_t r;
        memset(&r, 0, sizeof(r));
        unstaked_pk(u, pk);
        memcpy(r.pubkey, pk, DNAC_PUBKEY_SIZE);
        r.commission_bps = COMM;
        r.status = (uint8_t)DNAC_VALIDATOR_UNSTAKED;
        r.active_since_block = 1;
        r.unstake_commit_block = 1;
        fp_hex(r.pubkey, (char *)r.unstake_destination_fp);
        memcpy(r.unstake_destination_pubkey, r.pubkey, DNAC_PUBKEY_SIZE);
        if (nodus_validator_insert(w, &r) != 0) return -1;
    }
    return run_sql(w->db, "COMMIT");
}

static int fx_open(fixture_t *fx) {
    memset(fx, 0, sizeof(*fx));
    fx->w = calloc(1, sizeof(*fx->w));      /* multi-MB — ALWAYS heap */
    if (!fx->w) return -1;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_hf10_edge_cost_XXXXXX");
    if (!mkdtemp(fx->dir)) { free(fx->w); fx->w = NULL; return -1; }
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);
    memset(fx->chain16, 0x5E, sizeof(fx->chain16));
    if (v2x_seed_prepare(fx->w, fx->chain16, 0) != 0) return -1;
    {
        uint32_t ver = 0;
        if (nodus_witness_db_migrate_v2s20(fx->w) != 0 ||
            nodus_witness_db_schema_version(fx->w, &ver) != 0 ||
            ver != NODUS_V2_SCHEMA_VERSION_S20)
            return -1;
    }
    if (cc_row(fx->w, DNAC_CFG_HF2_ACTIVE, DNAC_CFG_HF2_ACTIVE_ON, 1, 11) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN2,
               (uint64_t)DNAC_CFG_RULESET_GEN2_D2, H9, 12) ||
        cc_row(fx->w, DNAC_CFG_EVM_ACTIVE,
               (uint64_t)DNAC_CFG_EVM_ACTIVE_D, HE, 14) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN_ROLES,
               (uint64_t)DNAC_CFG_RULESET_GEN_ROLES_D, HS, 13) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN_ROOTS,
               (uint64_t)DNAC_CFG_RULESET_GEN_ROOTS_D, H5, 15) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN_TRIE,
               (uint64_t)DNAC_CFG_RULESET_GEN_TRIE_D, HA, 16) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN_SLASH,
               (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D, A7, 17))
        return -1;
    if (plant(fx->w) != 0) return -1;
    /* not a real genesis: non-ACTIVE validator rows (AUTO_RETIRED,
     * UNSTAKED) are rows derive_v3 never writes (see the header) */
    v2x_seed_not_real(V2X_SEED_NOT_REAL_STATUSES);
    if (v2x_seed_genesis(fx->w, fx->chain16, 0, NULL, 0, NULL) != 0)
        return -1;
    {
        uint32_t ver = 0;
        /* HF-11: the genesis seeder's reopen climbs to the live rung S22 */
        if (nodus_witness_db_migrate_v2s22(fx->w) != 0 ||
            nodus_witness_db_schema_version(fx->w, &ver) != 0 ||
            ver != NODUS_V2_SCHEMA_VERSION_S22)
            return -1;
    }
    return 0;
}

typedef struct {
    nodus_v2_block_t b;
    uint8_t          addrs[16][32];
    int32_t          flags[16];
} blk_t;

/* one block at `h` with a COMMIT vote from every ACTIVE validator
 * (test_hf10_activation.c build_block) */
static int build_block(fixture_t *fx, blk_t *bx, uint64_t h) {
    size_t n = 0;
    memset(bx, 0, sizeof(*bx));
    bx->b.global_height = h;
    bx->b.epoch = nodus_v2_epoch_for_height(h);
    if (h > 1) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(fx->w->db,
                "SELECT pubkey FROM validators WHERE status = 0 "
                "ORDER BY pubkey ASC", -1, &st, NULL) != SQLITE_OK)
            return -1;
        while (sqlite3_step(st) == SQLITE_ROW) {
            uint8_t full[64];
            const void *pk = sqlite3_column_blob(st, 0);
            if (n >= 16 || !pk ||
                sqlite3_column_bytes(st, 0) != DNAC_PUBKEY_SIZE ||
                qgp_sha3_512(pk, DNAC_PUBKEY_SIZE, full) != 0) {
                sqlite3_finalize(st);
                return -1;
            }
            memcpy(bx->addrs[n], full, 32);
            bx->flags[n] = CMT_PB_BLOCK_ID_FLAG_COMMIT;
            n++;
        }
        sqlite3_finalize(st);
        if (n) {
            bx->b.cmt.votes_address = (const uint8_t (*)[32])bx->addrs;
            bx->b.cmt.votes_block_id_flag = bx->flags;
            bx->b.cmt.votes_len = n;
        }
    }
    return 0;
}

static int apply_blk(fixture_t *fx, uint64_t h, int *edge_out) {
    blk_t *bx = calloc(1, sizeof(*bx));
    int rc = -1;
    if (!bx) return -1;
    if (build_block(fx, bx, h) == 0 &&
        v2x_cmt_apply_ok(fx->w, &bx->b) == 0) {
        if (edge_out) *edge_out = bx->b.out_gen7_edge;
        rc = 0;
    }
    free(bx);
    return rc;
}

static int leg_matches(nodus_witness_t *w, int leg) {
    uint8_t stored[64], inc[64], full[64];
    if (nodus_witness_v2_trie_leg_root(w, leg, stored) != 0) return 0;
    if (nodus_witness_v2_trie_build_leg(w, leg, inc, full) != 0) return 0;
    return memcmp(stored, inc, 64) == 0 && memcmp(inc, full, 64) == 0;
}

int main(void) {
    fixture_t fx;
    int edge = -1;
    double t0, t1;

    {
        const char *shape = getenv("HF10_T5_SHAPE");
        g_live = (shape && strcmp(shape, "live") == 0);
        if (shape && !g_live) {
            fprintf(stderr, "HF10_T5_SHAPE='%s': only 'live' is known\n", shape);
            return 2;
        }
        g_auto = g_live ? 0u : T5_VALIDATORS;
        g_unstaked = g_live ? 3u : T5_UNSTAKED;
        g_delegations = (uint64_t)g_auto * T5_PER_VAL;
        if (g_live)
            for (unsigned v = 0; v < T5_ACTIVE; v++)
                g_delegations += live_active_deleg[v];
    }
    if (!(E_LEN > A7 + 3u)) {
        printf("test_hf10_edge_cost: SKIP epoch length %llu <= A7 + 3 = "
               "%llu (missing coverage at this setting)\n",
               (unsigned long long)E_LEN, (unsigned long long)(A7 + 3u));
        return 77; /* CTest SKIP_RETURN_CODE (nodus/CMakeLists.txt) */
    }
    printf("=== HF-10 T-5 (%s shape): the generation-7 edge at %llu "
           "delegation rows + %u UNSTAKED validators (E = %llu, A7 = %u) ===\n",
           g_live ? "LIVE 2026-12-05 tip 1084545" : "the plan's bound",
           (unsigned long long)g_delegations, g_unstaked,
           (unsigned long long)E_LEN, A7);

    t0 = now_ms();
    CHECK(fx_open(&fx) == 0, "plant, seed genesis, S21 migration");
    t1 = now_ms();
    printf("setup (plant + genesis + S21 migration): %.0f ms\n", t1 - t0);

    /* P. the planted bound */
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM delegations") ==
          (long long)g_delegations, "the planted delegation rows "
          "(524 288 at the bound, 22 live)");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM validators") ==
          (long long)(T5_ACTIVE + g_auto + g_unstaked),
          "the planted validators rows");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM validators WHERE status = 2") ==
          (long long)g_unstaked, "the UNSTAKED history");

    /* the climb to A7 - 2 (generation 6 on S21, the HF-6 migration over
     * the planted validators included) */
    t0 = now_ms();
    for (uint64_t h = 1; h <= A7 - 2u; h++) {
        if (apply_blk(&fx, h, NULL) != 0) {
            fprintf(stderr, "block %llu failed\n", (unsigned long long)h);
            fx_close(&fx);
            CHECK(0, "blocks 1 .. A7-2 commit");
        }
    }
    t1 = now_ms();
    printf("climb to A7 - 2 (%u blocks, the HF-6 edge over %lld validators "
           "rows): %.0f ms\n", A7 - 2u,
           q1(fx.w->db, "SELECT COUNT(*) FROM validators"), t1 - t0);
    {
        uint32_t g = 0;
        CHECK(nodus_witness_v2_key_generation(fx.w, &g) == 0 &&
              g == (uint32_t)NODUS_RT_GEN_TRIE, "registry generation 6");
    }

    /* E. THE EDGE */
    t0 = now_ms();
    if (apply_blk(&fx, A7 - 1u, &edge) != 0) {
        fx_close(&fx);
        CHECK(0, "the edge block A7 - 1 completes");
    }
    t1 = now_ms();
    /* the row counts AT the edge (the HF-6 migration adds rows to the
     * planted delegations, so the planted number is not the edge's) */
    printf("EDGE BLOCK %llu (legs 9-13 built over %lld delegation rows and "
           "%lld validators rows, 8-pre flush included): %.0f ms\n",
           (unsigned long long)(A7 - 1u),
           q1(fx.w->db, "SELECT COUNT(*) FROM delegations"),
           q1(fx.w->db, "SELECT COUNT(*) FROM validators"), t1 - t0);
    CHECK(edge == 1, "the engine reported the edge");
    {
        uint32_t g = 0;
        int cap = -1;
        CHECK(nodus_witness_v2_key_generation(fx.w, &g) == 0 &&
              g == (uint32_t)NODUS_RT_GEN_SLASH, "registry generation 7");
        CHECK(nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 &&
              cap == 1, "the second gate reads 1");
    }
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "both dirty tables empty after 8-pre");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg >= 9 "
                       "AND leg <= 13") == 5, "a root row per leg 9-13");
    t0 = now_ms();
    CHECK(leg_matches(fx.w, 9), "leg 9: stored == incremental == full");
    CHECK(leg_matches(fx.w, 10), "leg 10: stored == incremental == full");
    t1 = now_ms();
    printf("verification (legs 9 and 10, full rebuilds of the planted "
           "tables): %.0f ms\n", t1 - t0);
    {
        uint8_t l10[64];
        static const uint8_t empty_marker = 0x80;
        uint8_t empty[64];
        CHECK(nodus_witness_v2_trie_leg_root(fx.w, 10, l10) == 0, "leg 10");
        CHECK(qgp_sha3_512(&empty_marker, 1, empty) == 0, "empty root");
        CHECK(memcmp(l10, empty, 64) != 0,
              "leg 10 is not the empty-leg root");
    }

    /* A. the next block, generation 7, the flag 0 */
    edge = -1;
    t0 = now_ms();
    CHECK(apply_blk(&fx, A7, &edge) == 0, "block A7 commits");
    t1 = now_ms();
    printf("block %u (first ordinary block under generation 7): %.0f ms\n",
           A7, t1 - t0);
    CHECK(edge == 0, "the edge ran exactly once");

    printf("test_hf10_edge_cost: completed (times above are the "
           "measurement; none is asserted)\n");
    fx_close(&fx);
    return 0;
}
