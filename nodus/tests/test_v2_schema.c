/**
 * Nodus — Ledger V2 S5: versioned schema + atomic migration tests
 * (INACTIVE layer). Real witness chain DBs in temp dirs (heap fixture).
 *
 * §20 "Schema and migration" matrix:
 *   1. fresh DB → migrate → user_version 5, all six v2 tables + the
 *      utxo_set.domain_id column exist;
 *   2. S4-shaped DB (current schema) → migrate;
 *   3. legacy/V1-shaped DB (hand-rolled minimal schema WITHOUT the S4
 *      tables) → migrate;
 *   4. repeated migration is a no-op (idempotent);
 *   5. deterministic failure at EVERY migration stage → full rollback:
 *      user_version still 0, no v2 table, no domain_id column, and a
 *      subsequent migration succeeds;
 *   6. restart after successful migration keeps version + schema;
 *   7. malformed/unknown user_version (7) fails closed, nothing changes;
 *   8. pre-existing UTXOs map to DNA_CORE exactly once (NOT NULL single
 *      column — no duplicate, no missing ownership);
 *   9. no CPUNK table or ownership anywhere.
 *
 * @file test_v2_schema.c
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_vset.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "nodus/nodus_chain_config.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"
#include "dnac/manifest_wire.h"
#include "dnac/vset_wire.h"
#include "dnac/block_v2.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "v2_genesis_fixture.h"   /* the seeded version-3 genesis, the
                                   * cometbft-lane host (v2x_cmt_apply) and
                                   * v2x_db_digest — the whole-DB oracle */

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

static void rmrf(const char *path) {
    DIR *d = opendir(path);
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 ||
                strcmp(ent->d_name, "..") == 0) continue;
            char child[1024];
            snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
            struct stat st;
            if (lstat(child, &st) == 0) {
                if (S_ISDIR(st.st_mode)) rmrf(child);
                else (void)unlink(child);
            }
        }
        closedir(d);
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

typedef struct {
    nodus_witness_t *w;
    char             dir[256];
    uint8_t          chain_id16[16];
} fixture_t;

static int fx_open(fixture_t *fx) {
    fx->w = calloc(1, sizeof(*fx->w));   /* multi-MB — ALWAYS heap */
    if (!fx->w) return -1;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_v2_schema_XXXXXX");
    if (!mkdtemp(fx->dir)) { free(fx->w); fx->w = NULL; return -1; }
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);
    memset(fx->chain_id16, 0x22, sizeof(fx->chain_id16));
    if (nodus_witness_create_chain_db(fx->w, fx->chain_id16) != 0) {
        rmrf(fx->dir); free(fx->w); fx->w = NULL;
        return -1;
    }
    return 0;
}

static int fx_reopen(fixture_t *fx) {
    sqlite3_close(fx->w->db);
    fx->w->db = NULL;
    return nodus_witness_create_chain_db(fx->w, fx->chain_id16);
}

static void fx_close(fixture_t *fx) {
    if (!fx->w) return;
    if (fx->w->db) { sqlite3_close(fx->w->db); fx->w->db = NULL; }
    free(fx->w);
    fx->w = NULL;
    rmrf(fx->dir);
}

static int run_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s\n", err ? err : "?");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static int count_q(sqlite3 *db, const char *sql, int *out) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) { sqlite3_finalize(st); return -1; }
    *out = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return 0;
}

static int has_table(sqlite3 *db, const char *name) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_ROW ? 1 : 0;
}

/* 1 = `table` has a column named `col`, 0 = not, -1 = fault. Generic
 * form of has_domain_col below; S13 adds a COLUMN, and a rolled-back
 * stage must be shown to have left none behind. */
static int has_col(sqlite3 *db, const char *table, const char *col) {
    char sql[128];
    snprintf(sql, sizeof(sql), "PRAGMA table_info(\"%s\")", table);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int found = 0, rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const unsigned char *nm = sqlite3_column_text(st, 1);
        if (nm && strcmp((const char *)nm, col) == 0) found = 1;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    return found;
}

static int has_domain_col(sqlite3 *db) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "PRAGMA table_info(utxo_set)", -1, &st,
                           NULL) != SQLITE_OK)
        return -1;
    int found = 0, rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const unsigned char *name = sqlite3_column_text(st, 1);
        if (name && strcmp((const char *)name, "domain_id") == 0) found = 1;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? found : -1;
}

static const char *V2_TABLES[6] = {
    "v2_blocks", "v2_domain_heads", "v2_domain_updates",
    "v2_root_history", "v2_tx_index", "v2_tx_local_index"
};

static int schema_absent(sqlite3 *db) {
    for (int i = 0; i < 6; i++)
        if (has_table(db, V2_TABLES[i]) != 0) return 0;
    if (has_domain_col(db) != 0) return 0;
    return 1;
}

static int schema_present(sqlite3 *db) {
    for (int i = 0; i < 6; i++)
        if (has_table(db, V2_TABLES[i]) != 1) return 0;
    if (has_domain_col(db) != 1) return 0;
    return 1;
}

/* ════════════════════════════════════════════════════════════════════════
 * S12 apply-side fixture: a present-distribution seeded version-3 genesis
 * (the live rung S16 carries the S12 claim tables), then a claim block
 * through the REAL apply engine's cometbft lane — proving phase 12c
 * persists v2_claim_counts (every block) + v2_claim_bytes (byte-equal to
 * the submitted canonical claim), and that F49 (a block-stage point, a
 * node FAULT) rolls both back with the whole-DB digest unchanged.
 * tokenomics-v3 P4: this used to build an S12 LEGACY genesis
 * (nodus_witness_v2_genesis_ex, deleted); the subject — phase-12c
 * persistence — is the cometbft lane's too, so it is kept on the live
 * genesis rather than deleted with the old one. Distribution/claim shape
 * mirrors
 * test_v2_claims.c (the T4 dispatch's "reuse the claim fixtures").
 * ════════════════════════════════════════════════════════════════════ */

#define S12_N_LEAVES 3
static uint8_t s12_pk[S12_N_LEAVES][QGP_DSA87_PUBLICKEYBYTES];
static uint8_t s12_sk[S12_N_LEAVES][QGP_DSA87_SECRETKEYBYTES];
static dna_dist_leaf_t s12_leaf[S12_N_LEAVES];
static uint8_t s12_leaf_hash[S12_N_LEAVES][64];
static uint8_t s12_snapshot_root[64];

/* conv 3/2 FLOOR: 10->15, 5->7, 7->10; sum = 32 */
static const uint64_t s12_src_amount[S12_N_LEAVES] = { 10, 5, 7 };
static const char *s12_src_id[S12_N_LEAVES] =
    { "src-alpha", "src-beta", "src-gamma" };
static const uint8_t s12_native_asset[64] = {0};   /* CORE native token   */

static uint64_t s12_q1(nodus_witness_t *w, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK)
        return UINT64_MAX;
    uint64_t v = UINT64_MAX;
    if (sqlite3_step(st) == SQLITE_ROW)
        v = (uint64_t)sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

static int s12_keys_init(void) {
    for (int i = 0; i < S12_N_LEAVES; i++) {
        uint8_t seed[32];
        memset(seed, (uint8_t)(0x90 + i), sizeof(seed));
        if (qgp_dsa87_keypair_derand(s12_pk[i], s12_sk[i], seed) != 0)
            return -1;
        memset(&s12_leaf[i], 0, sizeof(s12_leaf[i]));
        s12_leaf[i].leaf_version = DNA_DIST_VERSION;
        s12_leaf[i].source_id_len = (uint16_t)strlen(s12_src_id[i]);
        memcpy(s12_leaf[i].source_id, s12_src_id[i], s12_leaf[i].source_id_len);
        s12_leaf[i].source_amount = s12_src_amount[i];
        if (qgp_sha3_512(s12_pk[i], QGP_DSA87_PUBLICKEYBYTES,
                         s12_leaf[i].dest_binding) != 0)
            return -1;
        if (dna_dist_leaf_hash(&s12_leaf[i], s12_leaf_hash[i]) != 0)
            return -1;
    }
    if (dna_dist_snapshot_root(s12_leaf, S12_N_LEAVES, s12_snapshot_root) != 0)
        return -1;
    return dna_dist_check_totals(s12_leaf, S12_N_LEAVES, 3, 2,
                                 DNA_DISTROUND_FLOOR, 32);
}

/* genesis(1000) = CORE utxo(1000-total) + unclaimed distribution(total). */
static int s12_seed_supply(nodus_witness_t *w, uint64_t utxo_amount) {
    char sql[640];
    if (run_sql(w->db,
            "INSERT INTO supply_tracking (id, genesis_supply, total_burned, "
            "total_minted, current_supply, last_tx_hash, last_sequence) "
            "VALUES (1, 1000, 0, 0, 1000, x'00', 0)") != 0)
        return -1;
    snprintf(sql, sizeof(sql),
        "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
        "tx_hash, output_index, block_height, created_at, unlock_block, "
        "domain_id) "
        "VALUES (zeroblob(63)||x'01', 'genesis', %llu, zeroblob(64), "
        "zeroblob(63)||x'aa', 0, 0, 0, 0, 1)",
        (unsigned long long)utxo_amount);
    return run_sql(w->db, sql);
}

/* present-distribution GenesisManifest over the committed SYSTEM/CORE
 * registry hashes (CORE-native target, 3-leaf snapshot). */
static int s12_build_dist_manifest(nodus_witness_t *w, uint8_t *out,
                                   size_t cap, size_t *out_len,
                                   uint8_t out_mh[64]) {
    dna_domain_manifest_t dm;
    uint8_t sys_h[64], core_h[64];
    if (nodus_witness_domreg_get(w, DNA_DOMAIN_SYSTEM, NULL, &dm, NULL) != 0)
        return -1;
    if (dna_domman_hash(&dm, sys_h) != 0) return -1;
    if (nodus_witness_domreg_get(w, DNA_DOMAIN_CORE, NULL, &dm, NULL) != 0)
        return -1;
    if (dna_domman_hash(&dm, core_h) != 0) return -1;

    /* the COMMITTED genesis supply: the seeded genesis adds the
     * document committee's bonds to the 1000 the test declares
     * (v2x_seed_rows), and the manifest must name what is committed */
    uint64_t gs = s12_q1(w, "SELECT genesis_supply FROM supply_tracking");
    if (gs == UINT64_MAX) return -1;

    dna_gman_t m;
    memset(&m, 0, sizeof(m));
    m.manifest_version   = DNA_GMAN_VERSION;
    m.genesis_supply_raw = gs;
    m.domain_count       = 2;
    m.domains[0].domain_id = DNA_DOMAIN_SYSTEM;
    memcpy(m.domains[0].manifest_hash, sys_h, 64);
    m.domains[1].domain_id = DNA_DOMAIN_CORE;
    memcpy(m.domains[1].manifest_hash, core_h, 64);
    m.dist_present       = 1;
    m.dist_version       = DNA_DIST_VERSION;
    m.target_domain_id   = DNA_DOMAIN_CORE;
    m.target_asset_len   = 64;
    memcpy(m.target_asset_ref, s12_native_asset, 64);
    m.source_tag_len     = (uint16_t)strlen("testnet-generic");
    memcpy(m.source_tag, "testnet-generic", m.source_tag_len);
    m.source_commit_len  = 16;
    memset(m.source_commit, 0x77, 16);
    memcpy(m.snapshot_root, s12_snapshot_root, 64);
    m.leaf_count         = S12_N_LEAVES;
    m.conv_numerator     = 3;
    m.conv_denominator   = 2;
    m.rounding_mode      = DNA_DISTROUND_FLOOR;
    m.excluded_amount    = 4;
    m.total_claimable    = 32;
    m.claim_start_height = 1;
    m.claim_end_height   = 1000000;
    m.auth_mode          = DNA_CLAIMAUTH_DNA_NATIVE;
    m.fee_mode           = DNA_CLAIMFEE_NONE;
    m.post_deadline_mode = DNA_POSTDL_RETAIN;

    if (dna_gman_hash(&m, out_mh) != 0) return -1;
    return dna_gman_encode(&m, out, cap, out_len);
}

/* fresh fixture → a present-distribution SEEDED VERSION-3 genesis
 * (tokenomics-v3 P4; v2_genesis_fixture.h): v2x_seed_prepare (the live
 * rung S16, which carries the S12 claim tables), the test's supply +
 * CORE utxo, the document committee's rows (v2x_seed_rows), the
 * registry, then v2x_seed_genesis over the distribution manifest.
 * Reports the derived chain id + the committed manifest hash. */
static int s12_open_dist(fixture_t *fx, uint8_t out_chain[32],
                         uint8_t out_mh[64]) {
    fx->w = calloc(1, sizeof(*fx->w));   /* multi-MB — ALWAYS heap */
    if (!fx->w) return -1;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_v2_schema_XXXXXX");
    if (!mkdtemp(fx->dir)) { free(fx->w); fx->w = NULL; return -1; }
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);
    memset(fx->chain_id16, 0x22, sizeof(fx->chain_id16));
    if (v2x_seed_prepare(fx->w, fx->chain_id16, 0) != 0) return -1;
    /* supply + CORE utxo BEFORE the registry commits genesis roots */
    if (s12_seed_supply(fx->w, 1000 - 32) != 0) return -1;
    /* committee + committed validator authority BEFORE domreg genesis
     * (the validator and vset legs feed the SYSTEM payload root) */
    if (v2x_seed_rows(fx->w, 0) != 0) return -1;
    if (nodus_witness_domreg_init_genesis(fx->w) != 0) return -1;

    uint8_t mbytes[8192];
    size_t mlen = 0;
    if (s12_build_dist_manifest(fx->w, mbytes, sizeof(mbytes), &mlen,
                                out_mh) != 0)
        return -1;
    /* not a real genesis: the non-claimable remainder is ONE spendable
     * genesis UTXO (s12_seed_supply) */
    v2x_seed_not_real(V2X_SEED_NOT_REAL_UTXOS);
    return v2x_seed_genesis(fx->w, fx->chain_id16, 0, mbytes, mlen,
                            out_chain);
}

static int s12_make_claim(dna_claim_t *c, int leaf, const uint8_t chain[32],
                          const uint8_t manifest_hash[64]) {
    memset(c, 0, sizeof(*c));
    c->claim_version = DNA_CLAIM_VERSION;
    memcpy(c->chain_id, chain, 32);
    memcpy(c->manifest_hash, manifest_hash, 64);
    c->leaf_index = (uint64_t)leaf;
    c->source_id_len = s12_leaf[leaf].source_id_len;
    memcpy(c->source_id, s12_leaf[leaf].source_id, c->source_id_len);
    c->source_amount = s12_leaf[leaf].source_amount;
    memcpy(c->dest_binding, s12_leaf[leaf].dest_binding, 64);
    uint16_t ns = 0;
    if (dna_dist_proof_build((const uint8_t (*)[64])s12_leaf_hash,
                             S12_N_LEAVES, (uint64_t)leaf, c->siblings,
                             &ns) != 0)
        return -1;
    c->n_siblings = ns;
    c->auth_mode = DNA_CLAIMAUTH_DNA_NATIVE;
    memcpy(c->pubkey, s12_pk[leaf], QGP_DSA87_PUBLICKEYBYTES);
    uint8_t pre[DNA_CLAIM_PREIMAGE_MAX];
    size_t pre_len = 0;
    if (dna_claim_preimage(c, pre, &pre_len) != 0) return -1;
    size_t siglen = 0;
    if (qgp_dsa87_sign(c->signature, &siglen, pre, pre_len,
                       s12_sk[leaf]) != 0 || siglen != DNA_CLAIM_SIG_LEN)
        return -1;
    return 0;
}

/* canonical wire bytes + SHA3-512 of a claim (the phase-12c persistence
 * contract, computed independently here). */
static int s12_encode_claim(const dna_claim_t *c, uint8_t **out,
                            size_t *out_len, uint8_t hash[64]) {
    size_t need = dna_claim_encoded_len(c);
    if (need == 0) return -1;
    uint8_t *b = malloc(need);
    if (!b) return -1;
    size_t wr = 0;
    if (dna_claim_encode(c, b, need, &wr) != 0 || wr != need) {
        free(b); return -1;
    }
    if (qgp_sha3_512(b, wr, hash) != 0) { free(b); return -1; }
    *out = b; *out_len = wr;
    return 0;
}

static void s12_mk_block(nodus_v2_block_t *b, uint64_t h,
                         const dna_claim_t *claims, size_t n_claims) {
    memset(b, 0, sizeof(*b));
    b->global_height = h;
    b->epoch = 0;                        /* h < DNAC_EPOCH_LENGTH          */
    b->claims = claims;
    b->n_claims = n_claims;
}

/* the persisted claim-bytes row at (h, idx) equals `bytes`/`hash`. */
static int s12_claim_row_equals(nodus_witness_t *w, uint64_t h, uint64_t idx,
                                const uint8_t *bytes, size_t len,
                                const uint8_t hash[64]) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT claim_hash, claim FROM v2_claim_bytes "
            "WHERE global_height=?1 AND claim_index=?2", -1, &st, NULL)
        != SQLITE_OK)
        return 0;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)idx);
    int ok = 0;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const void *hb = sqlite3_column_blob(st, 0);
        int hl = sqlite3_column_bytes(st, 0);
        const void *cb = sqlite3_column_blob(st, 1);
        int cl = sqlite3_column_bytes(st, 1);
        ok = (hl == 64 && hb && memcmp(hb, hash, 64) == 0 &&
              cl == (int)len && cb && memcmp(cb, bytes, len) == 0);
    }
    sqlite3_finalize(st);
    return ok;
}

static int run_s12_apply_matrix(void) {
    CHECK(s12_keys_init() == 0, "s12 distribution leaves"); OK();

    /* ── A. claim-bearing block: counts[h]==n, bytes byte-equal ──────── */
    {
        fixture_t fx;
        uint8_t chain[32], mh[64];
        CHECK(s12_open_dist(&fx, chain, mh) == 0,
              "present-distribution genesis"); OK();
        uint32_t sv = 0;
        /* Nodus EVM F3-C2 made S17 (empty EVM tables) the live rung;
         * HF-6 3a moved it to S18 (+ the empty v2_validator_roles); HF-7
         * P1b to S19 (+ the empty v2_replay and last_upd_hash). S19
         * still carries the S12 claim tables this section checks. HF-9:
         * the live rung is S20 (+ the supply running totals); HF-10 WP1:
         * S21 (+ the slash / committed-evidence tables, the second capture
         * gate and the validator running totals — the production reopen
         * inside v2x_seed_genesis climbs a seeded chain to it). */
        CHECK(nodus_witness_db_schema_version(fx.w, &sv) == 0 &&
              sv == NODUS_V2_SCHEMA_VERSION_S22,
              "fixture DB at the live rung S22 (HF-11: the governance "
              "tables and the third capture gate)"); OK();
        CHECK(has_table(fx.w->db, "v2_claim_bytes") == 1 &&
              has_table(fx.w->db, "v2_claim_counts") == 1,
              "S12 claim tables present"); OK();

        /* genesis is committed by nodus_witness_v2_genesis_cmt, NOT the
         * apply-block phase-12c path — so it carries NO count row.
         * Genesis is served to
         * a joiner as the stored document, never the claim-count seam. */
        CHECK(s12_q1(fx.w, "SELECT COUNT(*) FROM v2_claim_counts "
                           "WHERE global_height=0") == 0,
              "genesis carries no count row (bundle-served)"); OK();

        dna_claim_t c0, c1;
        CHECK(s12_make_claim(&c0, 0, chain, mh) == 0, "claim0");
        CHECK(s12_make_claim(&c1, 1, chain, mh) == 0, "claim1"); OK();
        uint8_t *c0b = NULL, *c1b = NULL; size_t c0n = 0, c1n = 0;
        uint8_t c0h[64], c1h[64];
        CHECK(s12_encode_claim(&c0, &c0b, &c0n, c0h) == 0, "encode c0");
        CHECK(s12_encode_claim(&c1, &c1b, &c1n, c1h) == 0, "encode c1"); OK();

        dna_claim_t claims[2] = { c0, c1 };
        nodus_v2_block_t b;
        s12_mk_block(&b, 1, claims, 2);
        CHECK(v2x_cmt_apply_ok(fx.w, &b) == 0,
              "claim block h=1 commits"); OK();

        CHECK(s12_q1(fx.w, "SELECT n_claims FROM v2_claim_counts "
                           "WHERE global_height=1") == 2,
              "count row h=1 = 2"); OK();
        CHECK(s12_q1(fx.w, "SELECT COUNT(*) FROM v2_claim_bytes "
                           "WHERE global_height=1") == 2,
              "two claim-bytes rows at h=1"); OK();
        CHECK(s12_claim_row_equals(fx.w, 1, 0, c0b, c0n, c0h),
              "claim_index 0 byte-equal + hashed"); OK();
        CHECK(s12_claim_row_equals(fx.w, 1, 1, c1b, c1n, c1h),
              "claim_index 1 byte-equal + hashed"); OK();
        /* the claims actually APPLIED (two nullifiers spent) — the block
         * really committed, not a vacuous count row. */
        CHECK(s12_q1(fx.w, "SELECT COUNT(*) FROM v2_claims_spent") == 2,
              "both claims applied (spent set)"); OK();

        /* ── B. claim-free block: count row 0, no bytes rows ─────────── */
        nodus_v2_block_t b2;
        s12_mk_block(&b2, 2, NULL, 0);
        CHECK(v2x_cmt_apply_ok(fx.w, &b2) == 0,
              "claim-free block h=2 commits"); OK();
        CHECK(s12_q1(fx.w, "SELECT n_claims FROM v2_claim_counts "
                           "WHERE global_height=2") == 0,
              "count row h=2 = 0"); OK();
        CHECK(s12_q1(fx.w, "SELECT COUNT(*) FROM v2_claim_bytes "
                           "WHERE global_height=2") == 0,
              "no claim-bytes rows for a claim-free block"); OK();

        free(c0b); free(c1b);
        fx_close(&fx);
    }

    /* ── C. F49 fault → whole-DB digest-identical rollback + clean retry ─ */
    {
        fixture_t fx;
        uint8_t chain[32], mh[64];
        CHECK(s12_open_dist(&fx, chain, mh) == 0,
              "fixture for F49"); OK();

        dna_claim_t c0, c1;
        CHECK(s12_make_claim(&c0, 0, chain, mh) == 0, "F49 claim0");
        CHECK(s12_make_claim(&c1, 1, chain, mh) == 0, "F49 claim1"); OK();

        uint8_t d_before[64];
        CHECK(v2x_db_digest(fx.w, d_before) == 0, "digest before F49"); OK();

        dna_claim_t claims[2] = { c0, c1 };
        nodus_v2_block_t bf;
        s12_mk_block(&bf, 1, claims, 2);
        bf.fail_at = V2AP_FAIL_AFTER_CLAIM_BYTES;
        /* a BLOCK-stage point: a node FAULT in the cometbft lane (the
         * legacy lane reported it as a verdict, -1) */
        CHECK(v2x_cmt_apply(fx.w, &bf) == NODUS_V2_INTERNAL_FAULT &&
              v2x_reason_is(&bf, V2X_VERDICT, "V2AP_FAIL_AFTER_CLAIM_BYTES")
                  == 0,
              "F49 faults the block"); OK();

        uint8_t d_after[64];
        CHECK(v2x_db_digest(fx.w, d_after) == 0, "digest after F49"); OK();
        CHECK(memcmp(d_before, d_after, 64) == 0,
              "F49 rolled back byte-identically"); OK();
        CHECK(s12_q1(fx.w, "SELECT COUNT(*) FROM v2_claim_counts "
                           "WHERE global_height=1") == 0,
              "no count row survived the fault"); OK();
        CHECK(s12_q1(fx.w, "SELECT COUNT(*) FROM v2_claim_bytes "
                           "WHERE global_height=1") == 0,
              "no claim-bytes row survived the fault"); OK();

        /* clean retry commits — the rolled-back nullifiers were never
         * spent, so the identical block now applies. */
        dna_claim_t claims2[2] = { c0, c1 };
        nodus_v2_block_t bok;
        s12_mk_block(&bok, 1, claims2, 2);
        CHECK(v2x_cmt_apply_ok(fx.w, &bok) == 0,
              "clean retry commits"); OK();
        CHECK(s12_q1(fx.w, "SELECT n_claims FROM v2_claim_counts "
                           "WHERE global_height=1") == 2,
              "retry persisted the count row"); OK();
        CHECK(s12_q1(fx.w, "SELECT COUNT(*) FROM v2_claim_bytes "
                           "WHERE global_height=1") == 2,
              "retry persisted the claim bytes"); OK();

        fx_close(&fx);
    }
    return 0;
}

/* ════════════════════════════════════════════════════════════════════════
 * Nodus EVM red-team 1 F4 — the §18 evm_logs CURSOR SCAN and its indexes
 * (nodus_witness_v2_schema.h): a fresh DB climbed to S17, receipts and
 * logs INSERTED by this test (the node-local index; the apply writer is
 * test_v2_evm.c's), in an order that differs from the block order and
 * with intent ids that sort AGAINST the item order — so every order the
 * scan returns comes from its indexes, not from insertion or the key.
 * ════════════════════════════════════════════════════════════════════════ */

#define LS_A 0xA1
#define LS_B 0xB2
#define LS_C 0xC3
#define LS_T1 0x71
#define LS_T2 0x72
#define LS_T3 0x73

static int ls_rcpt(sqlite3 *db, uint8_t intent_b, uint64_t h, uint64_t x) {
    uint8_t id[64], dg[64];
    memset(id, intent_b, 64);
    memset(dg, 0, 64);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT INTO evm_receipts (intent_id, global_height, item_index, "
            "receipt, digest) VALUES (?1, ?2, ?3, x'01', ?4)", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, id, 64, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)h);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)x);
    sqlite3_bind_blob(st, 4, dg, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

/* data bytes: (k + li) & 0xff for k = 0 .. dl-1 */
static int ls_log(sqlite3 *db, uint8_t intent_b, uint64_t li, uint64_t h,
                  uint8_t addr_b, const uint8_t *topic_b, int nt, int dl) {
    uint8_t id[64], a[32], tp[128];
    static uint8_t data[2048];
    memset(id, intent_b, 64);
    memset(a, addr_b, 32);
    for (int t = 0; t < nt; t++) memset(tp + t * 32, topic_b[t], 32);
    for (int k = 0; k < dl; k++) data[k] = (uint8_t)((k + (int)li) & 0xff);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT INTO evm_logs (intent_id, log_index, global_height, addr, "
            "topics, data) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, id, 64, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)li);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)h);
    sqlite3_bind_blob(st, 4, a, 32, SQLITE_TRANSIENT);
    if (nt) sqlite3_bind_blob(st, 5, tp, nt * 32, SQLITE_TRANSIENT);
    else sqlite3_bind_zeroblob(st, 5, 0);
    if (dl) sqlite3_bind_blob(st, 6, data, dl, SQLITE_TRANSIENT);
    else sqlite3_bind_zeroblob(st, 6, 0);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

typedef struct {
    uint64_t h, x, li;
    uint8_t  addr_b, t0_b;
    int      nt, dl;
} ls_exp_t;

/* the block order of every log above */
static const ls_exp_t LS_ALL[] = {
    { 10, 0, 0, LS_A, LS_T1, 1, 2 },
    { 10, 0, 1, LS_B, LS_T2, 1, 0 },
    { 10, 0, 2, LS_A, LS_T2, 1, 3 },
    { 10, 5, 0, LS_B, LS_T1, 1, 1 },
    { 11, 1, 0, LS_A, 0,     0, 0 },
    { 11, 1, 1, LS_A, LS_T1, 2, 4 },
    { 13, 0, 0, LS_C, LS_T1, 1, 1000 },
};
#define LS_N (sizeof(LS_ALL) / sizeof(LS_ALL[0]))

static int ls_seed(sqlite3 *db) {
    static const uint8_t t1[] = { LS_T1 }, t2[] = { LS_T2 },
                         t13[] = { LS_T1, LS_T3 };
    /* insertion order deliberately NOT the block order; intent ids sort
     * against the item order (0x50 at item 0 … 0x10 at height 13) */
    if (ls_rcpt(db, 0x10, 13, 0) || ls_log(db, 0x10, 0, 13, LS_C, t1, 1, 1000))
        return -1;
    if (ls_rcpt(db, 0x20, 11, 1) || ls_log(db, 0x20, 1, 11, LS_A, t13, 2, 4) ||
        ls_log(db, 0x20, 0, 11, LS_A, NULL, 0, 0))
        return -1;
    if (ls_rcpt(db, 0x30, 10, 5) || ls_log(db, 0x30, 0, 10, LS_B, t1, 1, 1))
        return -1;
    if (ls_rcpt(db, 0x50, 10, 0) || ls_log(db, 0x50, 2, 10, LS_A, t2, 1, 3) ||
        ls_log(db, 0x50, 1, 10, LS_B, t2, 1, 0) ||
        ls_log(db, 0x50, 0, 10, LS_A, t1, 1, 2))
        return -1;
    if (ls_rcpt(db, 0x40, 10, 2)) return -1;           /* no logs        */
    return 0;
}

static int ls_row_is(const nodus_evm_log_row_t *r, const ls_exp_t *e) {
    uint8_t a[32], ib[64];
    memset(a, e->addr_b, 32);
    if (r->h != e->h || r->x != e->x || r->li != e->li ||
        memcmp(r->addr, a, 32) != 0 || r->n_topics != e->nt ||
        r->data_len != (size_t)e->dl)
        return 0;
    if (e->nt && (r->topics[0][0] != e->t0_b || r->topics[0][31] != e->t0_b))
        return 0;
    for (int k = 0; k < e->dl; k++)
        if (r->data[k] != (uint8_t)((k + (int)e->li) & 0xff)) return 0;
    /* the intent id is the receipt's: 0x50 / 0x30 / 0x20 / 0x10 */
    uint8_t want_i = e->h == 13 ? 0x10 : e->h == 11 ? 0x20
                     : e->x == 5 ? 0x30 : 0x50;
    memset(ib, want_i, 64);
    return memcmp(r->intent_id, ib, 64) == 0;
}

/* Page through [fh, th] with the given bounds until a page reaches th;
 * every page checked against the scan's own contract. Returns the
 * concatenated positions in got[] (count in *n), the number of pages in
 * *pages. @return 0 / -1. */
static int ls_page_all(nodus_witness_t *w, uint64_t fh, uint64_t th,
                       const uint8_t *addr, const uint8_t *const topic[4],
                       uint32_t lim, uint64_t max_ex, size_t max_bytes,
                       uint64_t gas_cap, ls_exp_t *got, size_t cap,
                       size_t *n, int *pages) {
    nodus_evm_logs_scan_t q;
    memset(&q, 0, sizeof(q));
    q.from.h = fh;
    q.th = th;
    q.addr = addr;
    for (int t = 0; t < 4; t++) q.topic[t] = topic ? topic[t] : NULL;
    q.lim = lim;
    q.max_examined = max_ex;
    q.max_bytes = max_bytes;
    q.gas_cap = gas_cap;
    *n = 0;
    *pages = 0;
    for (int it = 0; it < 200; it++) {
        nodus_evm_logs_page_t pg;
        if (nodus_witness_evm_logs_scan(w, &q, &pg) != 0) return -1;
        (*pages)++;
        int bad = pg.examined > max_ex || pg.gas > gas_cap ||
                  pg.gas != pg.examined * NODUS_EVM_RPC_GAS_PER_ROW +
                                (uint64_t)pg.bytes * NODUS_EVM_RPC_GAS_PER_BYTE ||
                  pg.n > lim;
        for (size_t k = 0; k < pg.n && !bad; k++) {
            const nodus_evm_log_row_t *r = &pg.rows[k];
            if (*n >= cap) { bad = 1; break; }
            /* the row as the seed wrote it */
            const ls_exp_t *e = NULL;
            for (size_t j = 0; j < LS_N; j++)
                if (LS_ALL[j].h == r->h && LS_ALL[j].x == r->x &&
                    LS_ALL[j].li == r->li)
                    e = &LS_ALL[j];
            if (!e || !ls_row_is(r, e)) { bad = 1; break; }
            got[(*n)++] = *e;
        }
        if (!bad && pg.truncated) {
            /* progress: the cursor is strictly past the page's start */
            const nodus_evm_log_pos_t *a = &q.from, *b = &pg.next;
            int fwd = b->h > a->h || (b->h == a->h && (b->x > a->x ||
                      (b->x == a->x && b->li > a->li)));
            if (!fwd || b->h > th) bad = 1;
            q.from = pg.next;
        }
        int more = pg.truncated;
        nodus_witness_evm_logs_page_free(&pg);
        if (bad) return -1;
        if (!more) return 0;
    }
    return -1;                                   /* no end in 200 pages */
}

/* got[0..n) == the LS_ALL entries selected by `keep`, in order */
static int ls_same(const ls_exp_t *got, size_t n, const int *keep) {
    size_t j = 0;
    for (size_t k = 0; k < LS_N; k++) {
        if (!keep[k]) continue;
        if (j >= n || got[j].h != LS_ALL[k].h || got[j].x != LS_ALL[k].x ||
            got[j].li != LS_ALL[k].li)
            return 0;
        j++;
    }
    return j == n;
}

static int run_s17_log_scan(void) {
    fixture_t fx;
    CHECK(fx_open(&fx) == 0, "s17 scan fixture"); OK();
    CHECK(nodus_witness_db_migrate_v2s17(fx.w) == 0, "0->17"); OK();
    uint32_t ver = 0;
    CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 17,
          "version != 17"); OK();
    int n = -1;
    CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                  "type='index' AND name IN ('evm_receipts_by_pos', "
                  "'evm_logs_by_addr', 'evm_logs_by_height')", &n) == 0 &&
          n == 3, "the S17 rung's three log indexes"); OK();

    /* ── every scan statement is index-served: no full scan, no sort ── */
    for (int k = 0; k < NODUS_EVM_LOGS_SCAN_SQL_N; k++) {
        char sql[640];
        snprintf(sql, sizeof(sql), "EXPLAIN QUERY PLAN %s",
                 nodus_evm_logs_scan_sql[k]);
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(fx.w->db, sql, -1, &st, NULL) == SQLITE_OK,
              "explain");
        int rows = 0, bad = 0, rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            const char *d = (const char *)sqlite3_column_text(st, 3);
            rows++;
            if (!d || strncmp(d, "SEARCH ", 7) != 0 ||
                strstr(d, "TEMP B-TREE") != NULL) {
                fprintf(stderr, "plan of scan statement %d: %s\n", k,
                        d ? d : "(null)");
                bad = 1;
            }
        }
        sqlite3_finalize(st);
        CHECK(rc == SQLITE_DONE && rows > 0 && !bad,
              "a scan statement is not a pure index SEARCH");
    }
    OK();

    /* ── the upgrade path for a DB already at S17 ───────────────────── */
    CHECK(run_sql(fx.w->db, "DROP INDEX evm_receipts_by_pos;"
                            "DROP INDEX evm_logs_by_addr") == 0, "drop");
    CHECK(nodus_witness_db_ensure_v2s17_indexes(fx.w) == 0, "ensure"); OK();
    CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                  "type='index' AND name IN ('evm_receipts_by_pos', "
                  "'evm_logs_by_addr')", &n) == 0 && n == 2,
          "ensure recreated both"); OK();
    CHECK(nodus_witness_db_ensure_v2s17_indexes(fx.w) == 0 &&
          nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 17,
          "ensure is idempotent, the version untouched"); OK();
    CHECK(run_sql(fx.w->db, "DROP INDEX evm_receipts_by_pos;"
                  "CREATE INDEX evm_receipts_by_pos ON "
                  "evm_receipts(item_index, global_height)") == 0,
          "same name, other key order");
    CHECK(nodus_witness_db_ensure_v2s17_indexes(fx.w) == -1,
          "another shape is refused"); OK();
    CHECK(run_sql(fx.w->db, "DROP INDEX evm_receipts_by_pos") == 0 &&
          nodus_witness_db_ensure_v2s17_indexes(fx.w) == 0,
          "restored"); OK();
    {
        fixture_t f0;
        CHECK(fx_open(&f0) == 0, "a version-0 DB");
        CHECK(nodus_witness_db_ensure_v2s17_indexes(f0.w) == 0 &&
              has_table(f0.w->db, "evm_logs") == 0 &&
              count_q(f0.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "type='index' AND name LIKE 'evm_%'", &n) == 0 && n == 0,
              "not S17: ensure does nothing"); OK();
        fx_close(&f0);
    }

    /* ── the scan ───────────────────────────────────────────────────── */
    CHECK(ls_seed(fx.w->db) == 0, "seed receipts + logs"); OK();
    ls_exp_t got[64];
    size_t gn = 0;
    int pages = 0;
    const uint64_t BIG = UINT64_MAX / 4;
    static const int keep_all[LS_N] = { 1, 1, 1, 1, 1, 1, 1 };

    CHECK(ls_page_all(fx.w, 10, 13, NULL, NULL, 1000, 10000, 1u << 20, BIG,
                      got, 64, &gn, &pages) == 0 &&
          pages == 1 && ls_same(got, gn, keep_all),
          "one page: every log in (h, x, li) order"); OK();
    /* lim paging: the concatenation is the one-page answer */
    for (uint32_t lim = 1; lim <= 3; lim++) {
        CHECK(ls_page_all(fx.w, 10, 13, NULL, NULL, lim, 10000, 1u << 20, BIG,
                          got, 64, &gn, &pages) == 0 &&
              ls_same(got, gn, keep_all) && pages >= (int)(LS_N / lim),
              "lim paging skips nothing, repeats nothing");
    }
    OK();
    /* examined-row paging: 4 steps (seek, receipt, log, data) always
     * progress; every bound 4..9 yields the same logs */
    for (uint64_t mx = 4; mx <= 9; mx++) {
        CHECK(ls_page_all(fx.w, 10, 13, NULL, NULL, 1000, mx, 1u << 20, BIG,
                          got, 64, &gn, &pages) == 0 &&
              ls_same(got, gn, keep_all) && pages > 1,
              "examined-row paging skips nothing, repeats nothing");
    }
    OK();
    /* the reply byte budget: the first log always fits, then a page
     * stops — the 1000-byte log comes alone */
    CHECK(ls_page_all(fx.w, 10, 13, NULL, NULL, 1000, 10000, 1, BIG,
                      got, 64, &gn, &pages) == 0 &&
          ls_same(got, gn, keep_all) && pages == (int)LS_N,
          "byte-budget paging: one log per page"); OK();
    /* the gas cap: a handful of rows per page, and just enough bytes for
     * the 1000-byte log's reply estimate (1224) beside four rows */
    CHECK(ls_page_all(fx.w, 10, 13, NULL, NULL, 1000, 10000, 1u << 20,
                      6u * NODUS_EVM_RPC_GAS_PER_ROW +
                          1300u * NODUS_EVM_RPC_GAS_PER_BYTE,
                      got, 64, &gn, &pages) == 0 &&
          ls_same(got, gn, keep_all) && pages > 1,
          "gas-cap paging skips nothing, repeats nothing"); OK();

    /* filters */
    uint8_t A[32], C[32], T1[32], T2[32], T3[32];
    memset(A, LS_A, 32); memset(C, LS_C, 32);
    memset(T1, LS_T1, 32); memset(T2, LS_T2, 32); memset(T3, LS_T3, 32);
    static const int keep_a[LS_N] = { 1, 0, 1, 0, 1, 1, 0 };
    CHECK(ls_page_all(fx.w, 10, 13, A, NULL, 1000, 10000, 1u << 20, BIG,
                      got, 64, &gn, &pages) == 0 && ls_same(got, gn, keep_a),
          "address A"); OK();
    CHECK(ls_page_all(fx.w, 10, 13, A, NULL, 1, 10000, 1u << 20, BIG,
                      got, 64, &gn, &pages) == 0 && ls_same(got, gn, keep_a),
          "address A, one per page"); OK();
    {
        const uint8_t *tp[4] = { T1, NULL, NULL, NULL };
        static const int keep_t1[LS_N] = { 1, 0, 0, 1, 0, 1, 1 };
        CHECK(ls_page_all(fx.w, 10, 13, NULL, tp, 1000, 10000, 1u << 20, BIG,
                          got, 64, &gn, &pages) == 0 &&
              ls_same(got, gn, keep_t1), "topic0 T1"); OK();
        const uint8_t *tp1[4] = { NULL, T3, NULL, NULL };
        static const int keep_t3[LS_N] = { 0, 0, 0, 0, 0, 1, 0 };
        CHECK(ls_page_all(fx.w, 10, 13, NULL, tp1, 1000, 10000, 1u << 20, BIG,
                          got, 64, &gn, &pages) == 0 &&
              ls_same(got, gn, keep_t3), "topic1 T3"); OK();
        const uint8_t *tp2[4] = { T2, NULL, NULL, NULL };
        static const int keep_at2[LS_N] = { 0, 0, 1, 0, 0, 0, 0 };
        CHECK(ls_page_all(fx.w, 10, 13, A, tp2, 1000, 10000, 1u << 20, BIG,
                          got, 64, &gn, &pages) == 0 &&
              ls_same(got, gn, keep_at2), "address A + topic0 T2"); OK();
    }
    /* the address index skips heights without a log of the address:
     * address C's one log at 13 costs a handful of rows, while the
     * unfiltered scan of the same range examines every receipt and log */
    {
        nodus_evm_logs_scan_t q;
        memset(&q, 0, sizeof(q));
        q.from.h = 10;
        q.th = 13;
        q.lim = 1000;
        q.max_examined = 10000;
        q.max_bytes = 1u << 20;
        q.gas_cap = BIG;
        nodus_evm_logs_page_t all, onlyc;
        CHECK(nodus_witness_evm_logs_scan(fx.w, &q, &all) == 0, "all");
        q.addr = C;
        CHECK(nodus_witness_evm_logs_scan(fx.w, &q, &onlyc) == 0, "C");
        CHECK(onlyc.n == 1 && onlyc.rows[0].h == 13 && !onlyc.truncated &&
              onlyc.examined <= 6 && all.examined > onlyc.examined + 6,
              "the address seek skips the heights of other addresses"); OK();
        nodus_witness_evm_logs_page_free(&all);
        nodus_witness_evm_logs_page_free(&onlyc);
    }
    /* ranges and a cursor in the middle */
    static const int keep_11[LS_N] = { 0, 0, 0, 0, 1, 1, 0 };
    CHECK(ls_page_all(fx.w, 11, 11, NULL, NULL, 1000, 10000, 1u << 20, BIG,
                      got, 64, &gn, &pages) == 0 && ls_same(got, gn, keep_11),
          "the range [11, 11]"); OK();
    static const int keep_none[LS_N] = { 0, 0, 0, 0, 0, 0, 0 };
    CHECK(ls_page_all(fx.w, 12, 12, NULL, NULL, 1000, 10000, 1u << 20, BIG,
                      got, 64, &gn, &pages) == 0 && pages == 1 &&
          ls_same(got, gn, keep_none), "an empty height, complete"); OK();
    {
        nodus_evm_logs_scan_t q;
        memset(&q, 0, sizeof(q));
        q.from.h = 10;
        q.from.x = 0;
        q.from.li = 1;
        q.th = 10;
        q.lim = 1000;
        q.max_examined = 10000;
        q.max_bytes = 1u << 20;
        q.gas_cap = BIG;
        nodus_evm_logs_page_t pg;
        CHECK(nodus_witness_evm_logs_scan(fx.w, &q, &pg) == 0 && pg.n == 3 &&
              pg.rows[0].li == 1 && pg.rows[1].li == 2 &&
              pg.rows[2].x == 5 && !pg.truncated,
              "a cursor (10, 0, 1) resumes exactly there"); OK();
        nodus_witness_evm_logs_page_free(&pg);
        /* determinism: the same arguments, the same page */
        nodus_evm_logs_page_t p1, p2;
        q.from.li = 0;
        q.th = 13;
        q.lim = 4;
        CHECK(nodus_witness_evm_logs_scan(fx.w, &q, &p1) == 0 &&
              nodus_witness_evm_logs_scan(fx.w, &q, &p2) == 0 &&
              p1.n == p2.n && p1.examined == p2.examined &&
              p1.gas == p2.gas && p1.truncated == p2.truncated &&
              p1.next.h == p2.next.h && p1.next.x == p2.next.x &&
              p1.next.li == p2.next.li, "two scans, one answer"); OK();
        nodus_witness_evm_logs_page_free(&p1);
        nodus_witness_evm_logs_page_free(&p2);
        /* refused arguments */
        q.lim = 0;
        CHECK(nodus_witness_evm_logs_scan(fx.w, &q, &pg) == -1, "lim 0");
        q.lim = 1;
        q.from.h = 14;
        CHECK(nodus_witness_evm_logs_scan(fx.w, &q, &pg) == -1,
              "a start past th"); OK();
        /* fail closed: a log whose height is not its receipt's */
        q.from.h = 10;
        CHECK(run_sql(fx.w->db, "UPDATE evm_logs SET global_height = 12 "
                      "WHERE log_index = 1 AND global_height = 11") == 0,
              "corrupt one log row");
        q.lim = 1000;
        CHECK(nodus_witness_evm_logs_scan(fx.w, &q, &pg) == -1 &&
              pg.rows == NULL && pg.gas > 0,
              "a row outside its shape is a fault, the work still "
              "reported"); OK();
    }
    fx_close(&fx);
    return 0;
}

/* ══ HF-6 sub-slice 3a — the S18 rung (v2_validator_roles) ════════════
 *
 * Proves: (a) a fresh DB climbs 0 → 18 in one call (the cascade through
 * S17) and ends with v2_validator_roles of the exact four-column shape,
 * empty, idempotently; (b) from a valid S17 database that lacks the table
 * (what the previous binary produced), EVERY fault stage rolls back to a
 * byte-identical S17 database with no table leaked, and the rung then
 * succeeds; (c) a pre-existing v2_validator_roles of another shape is
 * REFUSED (shape verification); (d) an unknown version (19) fails closed,
 * untouched, and the S17 rung refuses an S18 database; (e) the at-open
 * index ensure step still runs at S18 (a database that reached S17 before
 * the evm_logs scan indexes existed is climbed to S18 first).
 *
 * The base schema (nodus_witness.c) creates v2_validator_roles on every
 * open, so a fresh fixture already HAS the table at version 0: the
 * rollback and drift cases drop it first, to stand for a database an
 * older build created. HF-6 slice 4 added the second S18 table
 * v2_consensus_keys (same rung, unreleased): every case checks / drops it
 * alongside, and (c) also refuses a keys table of another shape. */
static int s18_table_shape_ok(sqlite3 *db) {
    static const char *const cols[] = {
        "validator_id", "owner_fp", "pending_consensus_pubkey",
        "consensus_key_effective_epoch" };
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "PRAGMA table_info(\"v2_validator_roles\")",
                           -1, &st, NULL) != SQLITE_OK)
        return -1;
    size_t i = 0;
    int ok = 1, rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const unsigned char *nm = sqlite3_column_text(st, 1);
        int notnull = sqlite3_column_int(st, 3);
        int pk = sqlite3_column_int(st, 5);
        if (i >= 4 || !nm || strcmp((const char *)nm, cols[i]) != 0 ||
            pk != (i == 0 ? 1 : 0) || (i > 0 && notnull != 1))
            ok = 0;
        i++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    return (ok && i == 4) ? 1 : 0;
}

/* HF-6 slice 4 — the second S18 table, v2_consensus_keys
 * (consensus_pk_hash PK, validator_id NOT NULL, role NOT NULL). */
static int s18_keys_shape_ok(sqlite3 *db) {
    static const char *const cols[] = {
        "consensus_pk_hash", "validator_id", "role" };
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "PRAGMA table_info(\"v2_consensus_keys\")",
                           -1, &st, NULL) != SQLITE_OK)
        return -1;
    size_t i = 0;
    int ok = 1, rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const unsigned char *nm = sqlite3_column_text(st, 1);
        int notnull = sqlite3_column_int(st, 3);
        int pk = sqlite3_column_int(st, 5);
        if (i >= 3 || !nm || strcmp((const char *)nm, cols[i]) != 0 ||
            pk != (i == 0 ? 1 : 0) || (i > 0 && notnull != 1))
            ok = 0;
        i++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    return (ok && i == 3) ? 1 : 0;
}

static int run_s18_rung(void) {
    uint32_t ver = 0;
    int n = -1;

    /* (a) fresh 0 → 18, idempotent */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s18 fresh fixture"); OK();
        CHECK(nodus_witness_db_migrate_v2s18(fx.w) == 0, "0->18"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S18, "version != 18"); OK();
        CHECK(s18_table_shape_ok(fx.w->db) == 1,
              "v2_validator_roles: four columns, validator_id the PK, the "
              "other three NOT NULL"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM v2_validator_roles",
                      &n) == 0 && n == 0, "the table is created empty"); OK();
        CHECK(s18_keys_shape_ok(fx.w->db) == 1,
              "v2_consensus_keys (slice 4): three columns, "
              "consensus_pk_hash the PK, the other two NOT NULL"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM v2_consensus_keys",
                      &n) == 0 && n == 0, "the keys table is empty"); OK();
        CHECK(has_table(fx.w->db, "evm_logs") == 1 &&
              has_table(fx.w->db, "v2_evm_reserve") == 1,
              "the cascade ran the S17 rung (EVM tables present)"); OK();
        CHECK(nodus_witness_db_migrate_v2s18(fx.w) == 0 &&
              nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S18,
              "re-run is a no-op"); OK();

        /* (d2) the S17 rung must not touch an S18 database */
        CHECK(nodus_witness_db_migrate_v2s17(fx.w) == -1,
              "migrate_v2s17 on an S18 DB fails closed"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S18, "and leaves it at 18"); OK();

        /* (e) the evm_logs scan indexes are ensured at S18 too */
        CHECK(run_sql(fx.w->db, "DROP INDEX evm_receipts_by_pos;"
                                "DROP INDEX evm_logs_by_addr") == 0,
              "drop the scan indexes");
        CHECK(nodus_witness_db_ensure_v2s17_indexes(fx.w) == 0,
              "ensure at S18"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "type='index' AND name IN ('evm_receipts_by_pos', "
                      "'evm_logs_by_addr')", &n) == 0 && n == 2,
              "ensure recreated both at S18"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S18,
              "ensure left the version at 18"); OK();
        fx_close(&fx);
    }

    /* (b) S17 → S18: every fault stage rolls back byte-identically */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s18 cascade fixture");
        CHECK(nodus_witness_db_migrate_v2s17(fx.w) == 0, "0->17"); OK();
        CHECK(run_sql(fx.w->db, "DROP TABLE v2_validator_roles;"
                                "DROP TABLE v2_consensus_keys") == 0,
              "the previous binary's S17: no roles / keys table");
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S17, "base at 17"); OK();
        uint8_t d17[64];
        CHECK(v2x_db_digest(fx.w, d17) == 0, "S17 digest"); OK();

        for (int stage = V2S18MIG_FAIL_AFTER_BEGIN;
             stage <= V2S18MIG_FAIL_BEFORE_COMMIT; stage++) {
            CHECK(nodus_witness_db_migrate_v2s18_ex(fx.w,
                      (nodus_v2s18_mig_fail_t)stage) == -1,
                  "staged S18 failure did not fail");
            CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
                  ver == NODUS_V2_SCHEMA_VERSION_S17,
                  "failed S18 stage moved the version");
            CHECK(has_table(fx.w->db, "v2_validator_roles") == 0 &&
                  has_table(fx.w->db, "v2_consensus_keys") == 0,
                  "failed S18 stage left a table");
            uint8_t dnow[64];
            CHECK(v2x_db_digest(fx.w, dnow) == 0, "post-stage digest");
            CHECK(memcmp(d17, dnow, 64) == 0,
                  "failed S18 stage mutated the DB");
        }
        OK();

        CHECK(nodus_witness_db_migrate_v2s18(fx.w) == 0, "17->18"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S18,
              "post-fault version != 18"); OK();
        CHECK(s18_table_shape_ok(fx.w->db) == 1 &&
              s18_keys_shape_ok(fx.w->db) == 1,
              "post-fault table shapes"); OK();
        fx_close(&fx);
    }

    /* (c) shape drift: a v2_validator_roles of another shape is refused */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s18 drift fixture");
        CHECK(nodus_witness_db_migrate_v2s17(fx.w) == 0, "0->17");
        CHECK(run_sql(fx.w->db, "DROP TABLE v2_validator_roles;"
                      "CREATE TABLE v2_validator_roles ("
                      "  validator_id BLOB PRIMARY KEY,"
                      "  owner_fp BLOB NOT NULL)") == 0,
              "a two-column table of the same name");
        CHECK(nodus_witness_db_migrate_v2s18(fx.w) == -1,
              "another shape is refused"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S17,
              "a refused rung leaves 17"); OK();
        CHECK(run_sql(fx.w->db, "DROP TABLE v2_validator_roles;"
                      "CREATE TABLE v2_validator_roles ("
                      "  validator_id BLOB PRIMARY KEY,"
                      "  pending_consensus_pubkey BLOB NOT NULL,"
                      "  owner_fp BLOB NOT NULL,"
                      "  consensus_key_effective_epoch INTEGER NOT NULL)")
              == 0, "the four columns, two swapped");
        CHECK(nodus_witness_db_migrate_v2s18(fx.w) == -1,
              "a reordered shape is refused"); OK();
        /* slice 4: a v2_consensus_keys of another shape is refused too */
        CHECK(run_sql(fx.w->db, "DROP TABLE v2_validator_roles;"
                      "DROP TABLE v2_consensus_keys;"
                      "CREATE TABLE v2_consensus_keys ("
                      "  consensus_pk_hash BLOB PRIMARY KEY,"
                      "  validator_id BLOB NOT NULL)") == 0,
              "a two-column keys table of the same name");
        CHECK(nodus_witness_db_migrate_v2s18(fx.w) == -1,
              "another keys-table shape is refused"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S17,
              "a refused rung leaves 17 (keys)"); OK();
        fx_close(&fx);
    }

    /* (d) a newer version (19 — since HF-7 P1b the S19 rung's, still
     * not the S18 rung's to touch) fails closed — nothing changes */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s18 v19 fixture");
        CHECK(run_sql(fx.w->db, "DROP TABLE v2_validator_roles;"
                                "DROP TABLE v2_consensus_keys;"
                                "PRAGMA user_version = 19") == 0, "set 19");
        CHECK(nodus_witness_db_migrate_v2s18(fx.w) == -1,
              "version 19 migrated"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 19,
              "version 19 mutated"); OK();
        CHECK(has_table(fx.w->db, "v2_validator_roles") == 0 &&
              has_table(fx.w->db, "v2_consensus_keys") == 0 &&
              has_table(fx.w->db, "evm_logs") == 0,
              "version 19 got a table"); OK();
        fx_close(&fx);
    }
    return 0;
}

/* ══ HF-7 P1b — the S19 rung (v2_replay + v2_domain_heads.last_upd_hash) ═
 *
 * PROVES: (a) a fresh DB climbs 0 → 19 in one call (the cascade through
 * S18) and ends with v2_replay of the exact shape — tx_id BLOB PK,
 * intent_id BLOB NOT NULL UNIQUE, expiry_height INTEGER NOT NULL — EMPTY,
 * its CHECKs live (a 63-byte id, a blob id stored as text, expiry 0 and
 * an expiry stored as a blob are each refused; a well-formed row is
 * accepted), the index v2_replay_by_expiry over exactly expiry_height,
 * and v2_domain_heads.last_upd_hash (BLOB, nullable, no default) as the
 * fifth column; a re-run is a no-op, the S18 rung refuses the S19
 * database, and the at-open index ensure step still runs at S19;
 * (b) from a valid S18 database holding a head row, EVERY fault stage
 * rolls back to a byte-identical S18 database with no table, index or
 * column leaked, and the rung then succeeds with the head row's values
 * unchanged and its last_upd_hash NULL; (c) shape drift is refused: a
 * constraint-free v2_replay with the same column names, a correctly
 * shaped v2_replay that already holds a row, and a last_upd_hash of
 * another type; (d) an S16 database climbs through S17 and S18 to S19 in
 * one call; (e) an unknown version (20) fails closed, untouched.
 * REQUIRES: a default build (no compile flag, no environment).
 * LEAVES BEHIND: nothing — every fixture is a mkdtemp dir removed by
 * fx_close.
 * HOW IT CAN LIE: these are the rung's own calls on a non-chain fixture
 * (nodus_witness_create_chain_db's at-open rung only runs on a version-3
 * chain with a stored genesis document, which this fixture is not): the
 * PRODUCTION open path climbing a live chain to S19 is covered by
 * test_v2_evm.c's migrate cases (EVM builds only — a non-EVM build skips
 * them). The rollback digest (v2x_db_digest) covers rows; the column and
 * index absence are checked separately below. Nothing here reads or
 * writes v2_replay through the engine — the relation is INERT until HF-7
 * P1c. */
static int s19_replay_shape_ok(sqlite3 *db) {
    static const char *const cols[]  = { "tx_id", "intent_id",
                                         "expiry_height" };
    static const char *const types[] = { "BLOB", "BLOB", "INTEGER" };
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "PRAGMA table_info(\"v2_replay\")", -1, &st,
                           NULL) != SQLITE_OK)
        return -1;
    size_t i = 0;
    int ok = 1, rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const unsigned char *nm = sqlite3_column_text(st, 1);
        const unsigned char *ty = sqlite3_column_text(st, 2);
        int notnull = sqlite3_column_int(st, 3);
        int pk = sqlite3_column_int(st, 5);
        if (i >= 3 || !nm || !ty || strcmp((const char *)nm, cols[i]) != 0 ||
            strcmp((const char *)ty, types[i]) != 0 || notnull != 1 ||
            pk != (i == 0 ? 1 : 0))
            ok = 0;
        i++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    return (ok && i == 3) ? 1 : 0;
}

/* 1 = v2_replay_by_expiry exists on v2_replay over exactly expiry_height */
static int s19_index_ok(sqlite3 *db) {
    int n = -1, m = -1;
    if (count_q(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='index' "
                    "AND name='v2_replay_by_expiry' AND tbl_name='v2_replay'",
                &n) != 0)
        return -1;
    if (n != 1) return 0;
    if (count_q(db, "SELECT COUNT(*) FROM pragma_index_info("
                    "'v2_replay_by_expiry') WHERE seqno = 0 AND "
                    "name = 'expiry_height'", &m) != 0 ||
        count_q(db, "SELECT COUNT(*) FROM pragma_index_info("
                    "'v2_replay_by_expiry')", &n) != 0)
        return -1;
    return (m == 1 && n == 1) ? 1 : 0;
}

/* 1 = last_upd_hash is the FIFTH v2_domain_heads column, BLOB, nullable,
 * no default */
static int s19_heads_col_ok(sqlite3 *db) {
    int n = -1;
    if (count_q(db, "SELECT COUNT(*) FROM pragma_table_info("
                    "'v2_domain_heads') WHERE cid = 4 AND "
                    "name = 'last_upd_hash' AND type = 'BLOB' AND "
                    "\"notnull\" = 0 AND dflt_value IS NULL AND pk = 0",
                &n) != 0)
        return -1;
    int total = -1;
    if (count_q(db, "SELECT COUNT(*) FROM pragma_table_info("
                    "'v2_domain_heads')", &total) != 0)
        return -1;
    return (n == 1 && total == 5) ? 1 : 0;
}

static int run_s19_rung(void) {
    uint32_t ver = 0;
    int n = -1;

    /* (a) fresh 0 → 19, shape, CHECKs, idempotent */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s19 fresh fixture"); OK();
        CHECK(has_table(fx.w->db, "v2_replay") == 0,
              "v2_replay is not in the base schema"); OK();
        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == 0, "0->19"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S19, "version != 19"); OK();
        CHECK(s19_replay_shape_ok(fx.w->db) == 1,
              "v2_replay: tx_id BLOB PK, intent_id BLOB NOT NULL, "
              "expiry_height INTEGER NOT NULL"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM pragma_index_list("
                      "'v2_replay') WHERE \"unique\" = 1 AND origin = 'u'",
                      &n) == 0 && n == 1, "intent_id carries the one "
              "declared UNIQUE index"); OK();
        CHECK(s19_index_ok(fx.w->db) == 1,
              "v2_replay_by_expiry over exactly expiry_height"); OK();
        CHECK(s19_heads_col_ok(fx.w->db) == 1,
              "v2_domain_heads.last_upd_hash: fifth column, BLOB, "
              "nullable, no default"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM v2_replay", &n) == 0 &&
              n == 0, "the table is created empty"); OK();
        CHECK(has_table(fx.w->db, "v2_consensus_keys") == 1 &&
              has_table(fx.w->db, "evm_logs") == 1,
              "the cascade ran the S18 and S17 rungs"); OK();

        /* the CHECKs (khan decision D: expiry an INTEGER, range-checked;
         * one storage class per column) */
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_replay VALUES "
                      "(zeroblob(63), zeroblob(64), 5)") != 0,
              "a 63-byte tx_id is refused"); OK();
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_replay VALUES "
                      "(zeroblob(64), zeroblob(63), 5)") != 0,
              "a 63-byte intent_id is refused"); OK();
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_replay VALUES "
                      "(printf('%064d', 0), zeroblob(64), 5)") != 0,
              "a 64-character TEXT tx_id is refused"); OK();
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_replay VALUES "
                      "(zeroblob(64), zeroblob(64), 0)") != 0,
              "expiry_height 0 is refused"); OK();
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_replay VALUES "
                      "(zeroblob(64), zeroblob(64), x'05')") != 0,
              "an expiry stored as a blob is refused"); OK();
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_replay VALUES "
                      "(zeroblob(64), zeroblob(64), NULL)") != 0,
              "a NULL expiry is refused"); OK();
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_replay VALUES "
                      "(zeroblob(64), zeroblob(64), 1)") == 0,
              "a well-formed row is accepted"); OK();
        /* CAST(text AS BLOB) keeps the storage class BLOB (a `||`
         * concatenation would yield TEXT and be refused by the CHECK, not
         * by the UNIQUE this case is about) */
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_replay VALUES "
                      "(CAST(printf('%064d', 1) AS BLOB), zeroblob(64), 2)")
              != 0, "a second row with the same intent_id is refused"); OK();
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_replay VALUES "
                      "(zeroblob(64), CAST(printf('%064d', 1) AS BLOB), 2)")
              != 0, "a second row with the same tx_id is refused"); OK();
        CHECK(run_sql(fx.w->db, "DELETE FROM v2_replay WHERE "
                      "expiry_height <= 1") == 0 &&
              count_q(fx.w->db, "SELECT COUNT(*) FROM v2_replay", &n) == 0 &&
              n == 0, "an integer-bound prune deletes the row"); OK();

        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == 0 &&
              nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S19,
              "re-run is a no-op"); OK();

        /* the S18 rung must not touch an S19 database */
        CHECK(nodus_witness_db_migrate_v2s18(fx.w) == -1,
              "migrate_v2s18 on an S19 DB fails closed"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S19, "and leaves it at 19"); OK();

        /* the evm_logs scan indexes are ensured at S19 too */
        CHECK(run_sql(fx.w->db, "DROP INDEX evm_receipts_by_pos;"
                                "DROP INDEX evm_logs_by_addr") == 0,
              "drop the scan indexes");
        CHECK(nodus_witness_db_ensure_v2s17_indexes(fx.w) == 0,
              "ensure at S19"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "type='index' AND name IN ('evm_receipts_by_pos', "
                      "'evm_logs_by_addr')", &n) == 0 && n == 2,
              "ensure recreated both at S19"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S19,
              "ensure left the version at 19"); OK();
        fx_close(&fx);
    }

    /* (b) S18 → S19: every fault stage rolls back byte-identically */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s19 cascade fixture");
        CHECK(nodus_witness_db_migrate_v2s18(fx.w) == 0, "0->18"); OK();
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_domain_heads (domain_id, "
                      "head, domain_height, last_updated_global) VALUES "
                      "(7, CAST(printf('%089d', 7) AS BLOB), 3, 11)") == 0,
              "an existing head row");
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S18, "base at 18"); OK();
        CHECK(has_table(fx.w->db, "v2_replay") == 0 &&
              has_col(fx.w->db, "v2_domain_heads", "last_upd_hash") == 0,
              "an S18 database: no v2_replay, no last_upd_hash"); OK();
        uint8_t d18[64];
        CHECK(v2x_db_digest(fx.w, d18) == 0, "S18 digest"); OK();

        for (int stage = V2S19MIG_FAIL_AFTER_BEGIN;
             stage <= V2S19MIG_FAIL_BEFORE_COMMIT; stage++) {
            CHECK(nodus_witness_db_migrate_v2s19_ex(fx.w,
                      (nodus_v2s19_mig_fail_t)stage) == -1,
                  "staged S19 failure did not fail");
            CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
                  ver == NODUS_V2_SCHEMA_VERSION_S18,
                  "failed S19 stage moved the version");
            CHECK(has_table(fx.w->db, "v2_replay") == 0,
                  "failed S19 stage left the table");
            CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master "
                          "WHERE name = 'v2_replay_by_expiry'", &n) == 0 &&
                  n == 0, "failed S19 stage left the index");
            CHECK(has_col(fx.w->db, "v2_domain_heads", "last_upd_hash") == 0,
                  "failed S19 stage left the column");
            uint8_t dnow[64];
            CHECK(v2x_db_digest(fx.w, dnow) == 0, "post-stage digest");
            CHECK(memcmp(d18, dnow, 64) == 0,
                  "failed S19 stage mutated the DB");
        }
        OK();

        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == 0, "18->19"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S19,
              "post-fault version != 19"); OK();
        CHECK(s19_replay_shape_ok(fx.w->db) == 1 &&
              s19_index_ok(fx.w->db) == 1 &&
              s19_heads_col_ok(fx.w->db) == 1,
              "post-fault shapes"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM v2_domain_heads WHERE "
                      "domain_id = 7 AND "
                      "head = CAST(printf('%089d', 7) AS BLOB) AND "
                      "domain_height = 3 AND last_updated_global = 11 AND "
                      "last_upd_hash IS NULL", &n) == 0 && n == 1,
              "the existing head row keeps its values; last_upd_hash "
              "NULL"); OK();
        fx_close(&fx);
    }

    /* (c) shape drift is refused */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s19 drift fixture");
        CHECK(nodus_witness_db_migrate_v2s18(fx.w) == 0, "0->18");
        CHECK(run_sql(fx.w->db, "CREATE TABLE v2_replay ("
                      "  tx_id BLOB NOT NULL PRIMARY KEY,"
                      "  intent_id BLOB NOT NULL UNIQUE,"
                      "  expiry_height INTEGER NOT NULL)") == 0,
              "a constraint-free table of the same names");
        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == -1,
              "a table without the CHECKs is refused"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S18,
              "a refused rung leaves 18"); OK();
        CHECK(has_col(fx.w->db, "v2_domain_heads", "last_upd_hash") == 0,
              "and adds no column"); OK();
        CHECK(run_sql(fx.w->db, "DROP TABLE v2_replay") == 0,
              "drop the drifted table");

        /* a correctly shaped table that already holds a row */
        fixture_t fy;
        CHECK(fx_open(&fy) == 0, "s19 drift fixture 2");
        CHECK(nodus_witness_db_migrate_v2s19(fy.w) == 0, "0->19 (2)");
        CHECK(run_sql(fy.w->db, "INSERT INTO v2_replay VALUES "
                      "(zeroblob(64), zeroblob(64), 9);"
                      "PRAGMA user_version = 18") == 0,
              "a populated v2_replay at version 18");
        CHECK(nodus_witness_db_migrate_v2s19(fy.w) == -1,
              "a non-empty v2_replay is refused"); OK();
        CHECK(nodus_witness_db_schema_version(fy.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S18,
              "a refused rung leaves 18 (populated)"); OK();
        fx_close(&fy);

        /* a last_upd_hash of another type */
        CHECK(run_sql(fx.w->db, "ALTER TABLE v2_domain_heads ADD COLUMN "
                      "last_upd_hash INTEGER") == 0,
              "an INTEGER last_upd_hash");
        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == -1,
              "a last_upd_hash of another type is refused"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S18,
              "a refused rung leaves 18 (column)"); OK();
        CHECK(has_table(fx.w->db, "v2_replay") == 0,
              "the refused rung rolled its table back"); OK();
        fx_close(&fx);
    }

    /* (d) S16 → S19 in one call (through S17 and S18) */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s19 from-S16 fixture");
        CHECK(nodus_witness_db_migrate_v2s16(fx.w) == 0, "0->16"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S16, "base at 16"); OK();
        CHECK(has_table(fx.w->db, "evm_logs") == 0 &&
              has_table(fx.w->db, "v2_replay") == 0,
              "an S16 database: no EVM tables, no v2_replay"); OK();
        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == 0, "16->19"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S19, "climbed to 19"); OK();
        CHECK(has_table(fx.w->db, "evm_logs") == 1 &&
              has_table(fx.w->db, "v2_evm_reserve") == 1 &&
              has_table(fx.w->db, "v2_validator_roles") == 1 &&
              has_table(fx.w->db, "v2_consensus_keys") == 1,
              "every rung on the way ran"); OK();
        CHECK(s19_replay_shape_ok(fx.w->db) == 1 &&
              s19_index_ok(fx.w->db) == 1 &&
              s19_heads_col_ok(fx.w->db) == 1 &&
              count_q(fx.w->db, "SELECT COUNT(*) FROM v2_replay", &n) == 0 &&
              n == 0, "the S19 objects, empty"); OK();
        fx_close(&fx);
    }

    /* (e) unknown/newer version (20) fails closed — nothing changes */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s19 v20 fixture");
        CHECK(run_sql(fx.w->db, "PRAGMA user_version = 20") == 0, "set 20");
        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == -1,
              "version 20 migrated"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 20,
              "version 20 mutated"); OK();
        CHECK(has_table(fx.w->db, "v2_replay") == 0 &&
              has_table(fx.w->db, "evm_logs") == 0,
              "version 20 got a table"); OK();
        fx_close(&fx);
    }
    return 0;
}

/* ── HF-9: the S20 rung (the supply running totals, plan §9.1, §5.5) ────
 * Proves: a fresh 0 -> 20 and an S19 -> 20 climb create both tables, the
 * six triggers (stored SQL equal to this build's), and SEED them from the
 * rows already there; every staged failure rolls the whole stage back
 * (version, tables, triggers, whole-DB digest unchanged); re-run is a
 * no-op; version 21 fails closed; a pre-existing table of another shape
 * is refused; the S19 rung refuses an S20 database; the re-seed rewrites
 * a corrupted total. Flags: none. Leaves: a temp dir per fixture (removed).
 * Can falsely pass: the seed check compares to literal amounts planted by
 * this function; the digest check covers every table the oracle covers
 * (v2x_db_digest). */
static int run_s20_rung(void) {
    uint32_t ver = 0;
    int n = -1;

    /* (a) fresh 0 -> 20 */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s20 fresh fixture");
        CHECK(has_table(fx.w->db, "v2_supply_totals") == 0 &&
              has_table(fx.w->db, "v2_bond_total") == 0,
              "the totals are not in the base schema"); OK();
        CHECK(nodus_witness_db_migrate_v2s20(fx.w) == 0, "0->20"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S20, "climbed to 20"); OK();
        CHECK(has_table(fx.w->db, "v2_supply_totals") == 1 &&
              has_table(fx.w->db, "v2_bond_total") == 1 &&
              has_table(fx.w->db, "v2_replay") == 1,
              "the S20 tables and every rung below"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "type='trigger' AND name LIKE 'v2_supply_%'", &n) == 0
              && n == 6, "six supply triggers"); OK();
        /* HF-9 WP2: the keyed-trie tables, 24 triggers, the capture row */
        CHECK(has_table(fx.w->db, "v2_trie_nodes") == 1 &&
              has_table(fx.w->db, "v2_trie_roots") == 1 &&
              has_table(fx.w->db, "v2_trie_dirty") == 1 &&
              has_table(fx.w->db, "v2_trie_state") == 1 &&
              has_table(fx.w->db, "v2_trie_shadow_state") == 1,
              "the five keyed-trie tables"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "type='trigger' AND name LIKE 'v2_trie_l%'", &n) == 0
              && n == 24, "24 dirty-capture triggers"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM v2_trie_state WHERE "
                      "id = 1 AND capture = 0", &n) == 0 && n == 1 &&
              count_q(fx.w->db, "SELECT COUNT(*) FROM v2_trie_shadow_state",
                      &n) == 0 && n == 0 &&
              count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "type='index' AND name = 'v2_storage_nodes_by_status'",
                      &n) == 0 && n == 1,
              "capture row 0, no shadow row, the status index"); OK();
        CHECK(nodus_witness_db_s20_trie_shape_ok(fx.w) == 1,
              "the stored DDL equals this build's"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM v2_supply_totals "
                      "WHERE token_id = zeroblob(64) AND utxo_total = 0",
                      &n) == 0 && n == 1,
              "the native row exists, 0, on an empty utxo_set"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM v2_bond_total WHERE "
                      "id = 1 AND total = 0", &n) == 0 && n == 1,
              "the bond row exists, 0"); OK();
        CHECK(nodus_witness_db_migrate_v2s20(fx.w) == 0 &&
              nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S20, "re-run is a no-op"); OK();
        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == -1,
              "the S19 rung refuses an S20 database"); OK();
        CHECK(nodus_witness_db_ensure_v2s17_indexes(fx.w) == 0 &&
              count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "type='index' AND name IN ('evm_receipts_by_pos', "
                      "'evm_logs_by_addr')", &n) == 0 && n == 2,
              "the scan indexes are ensured at S20 too"); OK();
        fx_close(&fx);
    }

    /* (b) S19 with rows -> 20: seeded from them; staged failures */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s20 seed fixture");
        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == 0, "0->19"); OK();
        CHECK(run_sql(fx.w->db,
            "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
            " tx_hash, output_index, block_height, created_at, "
            " unlock_block, domain_id) VALUES "
            "(CAST(zeroblob(63)||x'01' AS BLOB), 'a', 100, zeroblob(64), "
            " zeroblob(64), 0, 1, 0, 0, 1),"
            "(CAST(zeroblob(63)||x'02' AS BLOB), 'b', 250, zeroblob(64), "
            " zeroblob(64), 0, 1, 0, 0, 1),"
            "(CAST(zeroblob(63)||x'03' AS BLOB), 'c', 9, "
            " CAST(zeroblob(63)||x'77' AS BLOB), zeroblob(64), 0, 1, 0, "
            " 0, 1);"
            "INSERT INTO v2_storage_nodes (node_fp, node_pk, payee_fp, "
            " bond, status, registered_height, exit_height, fail_streak, "
            " grace_until) VALUES "
            "(CAST(zeroblob(63)||x'01' AS BLOB), zeroblob(2592), "
            " zeroblob(64), 5000, 1, 1, 0, 0, 0),"
            "(CAST(zeroblob(63)||x'02' AS BLOB), zeroblob(2592), "
            " zeroblob(64), 700, 2, 1, 0, 0, 0),"
            "(CAST(zeroblob(63)||x'03' AS BLOB), zeroblob(2592), "
            " zeroblob(64), 40, 3, 1, 0, 0, 0)") == 0, "rows at S19");
        uint8_t d19[64];
        CHECK(v2x_db_digest(fx.w, d19) == 0, "S19 digest"); OK();
        for (int stage = V2S20MIG_FAIL_AFTER_BEGIN;
             stage <= V2S20MIG_FAIL_BEFORE_COMMIT; stage++) {
            CHECK(nodus_witness_db_migrate_v2s20_ex(fx.w,
                      (nodus_v2s20_mig_fail_t)stage) == -1,
                  "staged S20 failure did not fail");
            CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
                  ver == NODUS_V2_SCHEMA_VERSION_S19,
                  "failed S20 stage moved the version");
            CHECK(has_table(fx.w->db, "v2_supply_totals") == 0 &&
                  has_table(fx.w->db, "v2_bond_total") == 0 &&
                  has_table(fx.w->db, "v2_trie_nodes") == 0 &&
                  has_table(fx.w->db, "v2_trie_roots") == 0 &&
                  has_table(fx.w->db, "v2_trie_dirty") == 0 &&
                  has_table(fx.w->db, "v2_trie_state") == 0 &&
                  has_table(fx.w->db, "v2_trie_shadow_state") == 0,
                  "failed S20 stage left a table");
            CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master "
                          "WHERE (type='trigger' AND (name LIKE "
                          "'v2_supply_%' OR name LIKE 'v2_trie_l%')) OR "
                          "name = 'v2_storage_nodes_by_status'", &n) == 0
                  && n == 0, "failed S20 stage left a trigger or the index");
            uint8_t dnow[64];
            CHECK(v2x_db_digest(fx.w, dnow) == 0, "post-stage digest");
            CHECK(memcmp(d19, dnow, 64) == 0,
                  "failed S20 stage mutated the DB");
        }
        OK();
        CHECK(nodus_witness_db_migrate_v2s20(fx.w) == 0, "19->20"); OK();
        CHECK(count_q(fx.w->db, "SELECT utxo_total FROM v2_supply_totals "
                      "WHERE token_id = zeroblob(64)", &n) == 0 && n == 350,
              "native total seeded from the existing rows"); OK();
        CHECK(count_q(fx.w->db, "SELECT utxo_total FROM v2_supply_totals "
                      "WHERE token_id = CAST(zeroblob(63)||x'77' AS BLOB)",
                      &n) == 0 && n == 9,
              "the second token's total seeded"); OK();
        CHECK(count_q(fx.w->db, "SELECT total FROM v2_bond_total WHERE "
                      "id = 1", &n) == 0 && n == 5700,
              "bond total seeded: ACTIVE + EXITING, not RELEASED"); OK();
        /* the re-seed rewrites a corrupted total (the production open path
         * itself is exercised in test_supply_totals: this scratch chain
         * has Comet stores but no genesis document, which the open path
         * refuses) */
        CHECK(run_sql(fx.w->db, "UPDATE v2_bond_total SET total = 1") == 0,
              "corrupt");
        CHECK(nodus_witness_db_s20_reseed(fx.w) == 0 &&
              count_q(fx.w->db, "SELECT total FROM v2_bond_total", &n) == 0
              && n == 5700, "the re-seed rewrote the bond total"); OK();
        fx_close(&fx);
    }

    /* (c) unknown version 21 fails closed; a table of another shape */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s20 v21 fixture");
        CHECK(run_sql(fx.w->db, "PRAGMA user_version = 21") == 0, "set 21");
        CHECK(nodus_witness_db_migrate_v2s20(fx.w) == -1,
              "version 21 migrated"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 21,
              "version 21 mutated");
        CHECK(has_table(fx.w->db, "v2_supply_totals") == 0,
              "version 21 got a table"); OK();
        fx_close(&fx);
    }
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s20 drift fixture");
        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == 0, "0->19");
        CHECK(run_sql(fx.w->db, "CREATE TABLE v2_supply_totals (token_id "
                                "BLOB, utxo_total TEXT)") == 0,
              "a pre-existing table of another shape");
        CHECK(nodus_witness_db_migrate_v2s20(fx.w) == -1,
              "the shape drift is refused"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S19, "and rolled back"); OK();
        fx_close(&fx);
    }
    return 0;
}

/* ── HF-9 WP4: the S20 storage part (plan §8.4, §8.7, §5.5) ─────────────
 * Proves: (a) after the 0 -> 20 climb v2_storage_sets takes member_count
 * 1024 and refuses 1025 (at an UNUSED primary key, so the refusal is the
 * CHECK's and not a duplicate key), v2_storage_reports takes a 128-byte
 * bitmap and refuses 129, the six retained-assignment tables and the two
 * indexes (name, table, columns AND the partial predicate) exist and are
 * empty, the per-open re-check (db_s20_reseed) passes; (b) a database at
 * S19 holding a set, its members and a report: the rung rebuilds the two
 * tables with the rows kept byte-identical, the stored definition of both
 * carries 1024 / 128, every staged failure leaves the historical text;
 * (c) a historical-text sets table put back at S20, a dropped assignment
 * index and an assignment index with a wrong partial predicate are each
 * refused by the per-open re-check; (d) on a SEEDED version-3 chain (stored
 * genesis document, s12_open_dist) the PRODUCTION open path: the S20
 * database reopens with the S20 text of the sets table, and a historical-text sets table at
 * S20 is refused by the shape check (the only refusal reason on that chain,
 * as it has a genesis document). The S19 -> S20 reopen of a live chain
 * (historical text accepted below S20, rung rebuilds it) is test_v2_evm's
 * S16 downgrade case (drop_s20_objects). Flags: none. Leaves: a temp dir
 * per fixture (removed). Can falsely pass: a scratch chain WITHOUT a
 * genesis document is refused by the open gate whatever its shape (that is
 * why (d) uses the seeded chain); the reference text is built from the
 * same macros the production code uses. */
static int run_s20_storage(void) {
    uint32_t ver = 0;
    int n = -1;
    static const char *const SET_INS =
        "INSERT INTO v2_storage_sets (epoch_start, set_hash, member_count) "
        "VALUES (%d, zeroblob(64), %d)";
    char sql[256];

    /* (a) fresh 0 -> 20 */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s20 storage fixture");
        CHECK(nodus_witness_db_migrate_v2s20(fx.w) == 0, "0->20"); OK();
        for (int cnt = 1024; cnt <= 1025; cnt++) {
            /* an UNUSED primary key per row: the 1025 refusal is the
             * CHECK's, not a duplicate epoch_start */
            snprintf(sql, sizeof(sql), SET_INS, cnt == 1024 ? 15 : 16, cnt);
            CHECK((run_sql(fx.w->db, sql) == 0) == (cnt == 1024),
                  "v2_storage_sets: member_count 1024 accepted, 1025 "
                  "refused"); OK();
        }
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_storage_reports "
                      "(epoch_start, seat, set_hash, bitmap) VALUES "
                      "(15, 0, zeroblob(64), zeroblob(128))") == 0,
              "a 128-byte bitmap is accepted"); OK();
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_storage_reports "
                      "(epoch_start, seat, set_hash, bitmap) VALUES "
                      "(15, 1, zeroblob(64), zeroblob(129))") != 0,
              "a 129-byte bitmap is refused"); OK();
        static const char *const T[] = {
            "v2_storage_assign", "v2_storage_assign_basis",
            "v2_storage_assign_state", "v2_storage_held",
            "v2_storage_member_epoch", "v2_storage_xfer_diff" };
        for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
            snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s", T[i]);
            CHECK(has_table(fx.w->db, T[i]) == 1 &&
                  count_q(fx.w->db, sql, &n) == 0 && n == 0,
                  "a retained-assignment table exists and is empty"); OK();
        }
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "type='index' AND name IN ('v2_storage_assign_cur', "
                      "'v2_storage_assign_by_node')", &n) == 0 && n == 2,
              "both assignment indexes exist"); OK();
        CHECK(run_sql(fx.w->db, "DELETE FROM v2_storage_sets; "
                      "DELETE FROM v2_storage_reports") == 0, "clear");
        CHECK(nodus_witness_db_s20_reseed(fx.w) == 0,
              "the per-open re-check passes on the migrated database"); OK();
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S20, "still S20"); OK();
        fx_close(&fx);
    }

    /* (b) S19 with a set and a report -> reopen at S19 -> rung */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s20 storage S19 fixture");
        CHECK(nodus_witness_db_migrate_v2s19(fx.w) == 0, "0->19"); OK();
        CHECK(run_sql(fx.w->db,
            "INSERT INTO v2_storage_sets (epoch_start, set_hash, "
            " member_count) VALUES (30, CAST(zeroblob(63)||x'5a' AS BLOB), "
            " 256);"
            "INSERT INTO v2_storage_reports (epoch_start, seat, set_hash, "
            " bitmap) VALUES (30, 2, CAST(zeroblob(63)||x'5a' AS BLOB), "
            " CAST(zeroblob(31)||x'a5' AS BLOB))") == 0, "rows at S19");
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_storage_sets (epoch_start, "
                      "set_hash, member_count) VALUES (45, zeroblob(64), "
                      "257)") != 0,
              "below S20 the historical bound 256 still holds"); OK();
        uint8_t d19[64];
        CHECK(v2x_db_digest(fx.w, d19) == 0, "S19 digest");
        for (int stage = V2S20MIG_FAIL_AFTER_BEGIN;
             stage <= V2S20MIG_FAIL_BEFORE_COMMIT; stage++) {
            CHECK(nodus_witness_db_migrate_v2s20_ex(fx.w,
                      (nodus_v2s20_mig_fail_t)stage) == -1,
                  "staged S20 failure did not fail");
            CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master "
                          "WHERE name IN ('v2_storage_sets', "
                          "'v2_storage_reports') AND (sql LIKE "
                          "'%BETWEEN 0 AND 256%' OR sql LIKE "
                          "'%length(bitmap) <= 32%')", &n) == 0 && n == 2,
                  "a failed stage left the historical text of both tables");
            CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master "
                          "WHERE name = 'v2_s20_rebuild_tmp' OR name LIKE "
                          "'v2_storage_assign%'", &n) == 0 && n == 0,
                  "a failed stage left no scratch or assignment object");
            uint8_t dn[64];
            CHECK(v2x_db_digest(fx.w, dn) == 0 && memcmp(d19, dn, 64) == 0,
                  "a failed stage mutated the database");
        }
        OK();
        CHECK(nodus_witness_db_migrate_v2s20(fx.w) == 0, "19->20"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM v2_storage_sets WHERE "
                      "epoch_start = 30 AND member_count = 256 AND "
                      "set_hash = CAST(zeroblob(63)||x'5a' AS BLOB)", &n) == 0
              && n == 1, "the set row survived the rebuild unchanged"); OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM v2_storage_reports "
                      "WHERE epoch_start = 30 AND seat = 2 AND "
                      "bitmap = CAST(zeroblob(31)||x'a5' AS BLOB)", &n) == 0
              && n == 1, "the report row survived the rebuild unchanged");
        OK();
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "name = 'v2_storage_sets' AND sql LIKE '%BETWEEN 0 "
                      "AND 1024%'", &n) == 0 && n == 1 &&
              count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "name = 'v2_storage_reports' AND sql LIKE "
                      "'%length(bitmap) <= 128%'", &n) == 0 && n == 1,
              "the stored definitions carry 1024 / 128"); OK();
        fx_close(&fx);
    }

    /* (c) drift at S20 */
    {
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s20 storage drift fixture");
        CHECK(nodus_witness_db_migrate_v2s20(fx.w) == 0, "0->20"); OK();
        CHECK(run_sql(fx.w->db, "DROP INDEX v2_storage_assign_by_node") == 0,
              "drop an index");
        CHECK(nodus_witness_db_s20_reseed(fx.w) == -1,
              "a missing assignment index is refused at open"); OK();
        CHECK(run_sql(fx.w->db, "CREATE INDEX v2_storage_assign_by_node ON "
                      "v2_storage_assign(node_fp, k)") == 0, "restore");
        CHECK(nodus_witness_db_s20_reseed(fx.w) == 0, "restored passes");
        CHECK(run_sql(fx.w->db, "DROP TABLE v2_storage_sets") == 0 &&
              run_sql(fx.w->db, NODUS_V2_STSETS_DDL) == 0,
              "put the historical sets table back at S20");
        CHECK(nodus_witness_db_s20_reseed(fx.w) == -1,
              "a missing rebuild (historical text at S20) is refused by the "
              "per-open re-check"); OK();
        fx_close(&fx);
    }
    {
        /* an index of the right name, table and columns but WITHOUT the
         * partial predicate (and one with another predicate) */
        fixture_t fx;
        CHECK(fx_open(&fx) == 0, "s20 predicate fixture");
        CHECK(nodus_witness_db_migrate_v2s20(fx.w) == 0, "0->20"); OK();
        CHECK(run_sql(fx.w->db, "DROP INDEX v2_storage_assign_cur;"
                      "CREATE INDEX v2_storage_assign_cur ON "
                      "v2_storage_assign(k)") == 0, "index without WHERE");
        CHECK(nodus_witness_db_s20_reseed(fx.w) == -1,
              "an assignment index missing its partial predicate is "
              "refused at open"); OK();
        CHECK(run_sql(fx.w->db, "DROP INDEX v2_storage_assign_cur;"
                      "CREATE INDEX v2_storage_assign_cur ON "
                      "v2_storage_assign(k) WHERE to_h IS NOT NULL") == 0,
              "index with another predicate");
        CHECK(nodus_witness_db_s20_reseed(fx.w) == -1,
              "an assignment index with another predicate is refused"); OK();
        fx_close(&fx);
    }

    /* (d) the PRODUCTION open path on a SEEDED version-3 chain (a stored
     * genesis document exists, so the open gate does not refuse the chain
     * for any reason but a shape) */
    {
        fixture_t fx;
        uint8_t chain[32], mh[64];
        memset(&fx, 0, sizeof(fx));
        CHECK(s12_open_dist(&fx, chain, mh) == 0, "a seeded chain");
        /* no storage row is planted: a set row would move the storage
         * root the open path re-derives against the committed head */
        fx.w->chain_config_cache_warm = false;
        CHECK(fx_reopen(&fx) == 0,
              "the production open path accepts the seeded chain");
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S22, "at S22 after the open "
              "(HF-11: the at-open rung climbs S20 -> S22)");
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "name = 'v2_storage_sets' AND sql LIKE '%BETWEEN 0 "
                      "AND 1024%'", &n) == 0 && n == 1,
              "the stored definition carries 1024"); OK();
        /* HF-10 B-3 b (operator 2026-12-07): the node-local table of
         * committed duplicate-vote pair keys is an S21 table. It is created
         * by the rung, checked by the shape verification (an altered or
         * missing table is refused), keyed (height, semkey), and holds no
         * hash column — the key is the pair's own bytes. */
        CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "type = 'table' AND name = 'v2_evidence_dupkey'", &n)
              == 0 && n == 1 && nodus_witness_db_s21_shape_ok(fx.w) == 1,
              "S21: v2_evidence_dupkey exists and the shape check accepts it");
        CHECK(run_sql(fx.w->db, "INSERT INTO v2_evidence_dupkey(height, "
                      "semkey) VALUES (10, x'0102'), (10, x'0103'), "
                      "(11, x'0102')") == 0 &&
              run_sql(fx.w->db, "INSERT OR IGNORE INTO v2_evidence_dupkey("
                      "height, semkey) VALUES (10, x'0102')") == 0 &&
              count_q(fx.w->db, "SELECT COUNT(*) FROM v2_evidence_dupkey",
                      &n) == 0 && n == 3,
              "S21: the key is (height, semkey): a repeat is ignored, the "
              "same bytes at another height are another row");
        CHECK(run_sql(fx.w->db, "DELETE FROM v2_evidence_dupkey WHERE "
                      "height < 11") == 0 &&
              count_q(fx.w->db, "SELECT COUNT(*) FROM v2_evidence_dupkey",
                      &n) == 0 && n == 1,
              "S21: the pruning delete (height < bound) removes older keys");
        CHECK(run_sql(fx.w->db, "DROP TABLE v2_evidence_dupkey") == 0 &&
              nodus_witness_db_s21_shape_ok(fx.w) == 0,
              "S21: a missing v2_evidence_dupkey fails the shape check");
        CHECK(run_sql(fx.w->db, "CREATE TABLE v2_evidence_dupkey ("
                      "  height INTEGER NOT NULL, semkey BLOB NOT NULL, "
                      "PRIMARY KEY (height, semkey))") == 0 &&
              nodus_witness_db_s21_shape_ok(fx.w) == 0,
              "S21: a v2_evidence_dupkey of another definition fails it");
        CHECK(run_sql(fx.w->db, "DROP TABLE v2_evidence_dupkey") == 0 &&
              run_sql(fx.w->db,
                      "CREATE TABLE IF NOT EXISTS v2_evidence_dupkey ("
                      "  height INTEGER NOT NULL,"
                      "  semkey BLOB NOT NULL,"
                      "  PRIMARY KEY (height, semkey)"
                      ") WITHOUT ROWID") == 0 &&
              nodus_witness_db_s21_shape_ok(fx.w) == 1,
              "S21: restored to this build's definition, the check accepts");
        OK();
        CHECK(run_sql(fx.w->db, "DROP TABLE v2_storage_sets") == 0 &&
              run_sql(fx.w->db, NODUS_V2_STSETS_DDL) == 0,
              "the historical sets table back at S20");
        CHECK(fx_reopen(&fx) != 0,
              "the production open path refuses it (the S20 shape check)");
        OK();
        fx_close(&fx);
    }
    return 0;
}

int main(void) {
    /* ── 1+2. fresh / S4-shaped DB (current production schema) ──────── */
    fixture_t fx;
    CHECK(fx_open(&fx) == 0, "fixture open"); OK();

    uint32_t ver = 99;
    CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 0,
          "fresh DB version != 0"); OK();
    CHECK(schema_absent(fx.w->db), "v2 schema pre-exists"); OK();

    /* pre-existing "legacy" UTXOs (inserted BEFORE the migration, with
     * the production column list — no domain column) */
    CHECK(run_sql(fx.w->db,
        "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
        " tx_hash, output_index, block_height, created_at, unlock_block) "
        "VALUES (x'01', 'fpA', 100, x'00', x'aa', 0, 1, 0, 0),"
        "       (x'02', 'fpB', 250, x'00', x'bb', 0, 1, 0, 0)") == 0,
        "seed utxos"); OK();

    /* ── 5. failure at EVERY stage → full rollback, then success ────── */
    for (int stage = V2MIG_FAIL_AFTER_BEGIN;
         stage <= V2MIG_FAIL_BEFORE_COMMIT; stage++) {
        CHECK(nodus_witness_db_migrate_v2s5_ex(fx.w,
                  (nodus_v2_mig_fail_t)stage) == -1,
              "staged failure did not fail");
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 0,
              "failed migration left a version");
        CHECK(schema_absent(fx.w->db),
              "failed migration left schema fragments");
    }
    OK();

    /* the DB is still fully usable and migrates cleanly afterwards */
    CHECK(nodus_witness_db_migrate_v2s5(fx.w) == 0, "migrate"); OK();
    CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 5,
          "version != 5"); OK();
    CHECK(schema_present(fx.w->db), "schema incomplete"); OK();

    /* ── 4. idempotent re-run ───────────────────────────────────────── */
    CHECK(nodus_witness_db_migrate_v2s5(fx.w) == 0, "re-migrate"); OK();
    CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 5,
          "re-migrate changed version"); OK();

    /* ── 8. every pre-existing UTXO owned by DNA_CORE exactly once ──── */
    int n = -1;
    CHECK(count_q(fx.w->db, "SELECT COUNT(*) FROM utxo_set", &n) == 0 &&
          n == 2, "utxo count"); OK();
    CHECK(count_q(fx.w->db,
          "SELECT COUNT(*) FROM utxo_set WHERE domain_id = 1", &n) == 0 &&
          n == 2, "legacy UTXOs not DNA_CORE-owned"); OK();
    CHECK(count_q(fx.w->db,
          "SELECT COUNT(*) FROM utxo_set WHERE domain_id IS NULL", &n) == 0
          && n == 0, "nullable ownership"); OK();
    /* NO permanent domain default exists: an insert that does not name
     * its owning domain FAILS (NOT NULL, no default) — ownership is
     * always explicit on the generic path. */
    {
        char *err = NULL;
        CHECK(sqlite3_exec(fx.w->db,
            "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
            " tx_hash, output_index, block_height, created_at, "
            "unlock_block) "
            "VALUES (x'03', 'fpC', 7, x'00', x'cc', 0, 2, 0, 0)",
            NULL, NULL, &err) != SQLITE_OK,
            "ownerless insert must fail");
        sqlite3_free(err);
        OK();
    }
    /* the schema itself carries no default for domain_id */
    {
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(fx.w->db,
              "SELECT dflt_value FROM pragma_table_info('utxo_set') "
              "WHERE name='domain_id'", -1, &st, NULL) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_ROW &&
              sqlite3_column_type(st, 0) == SQLITE_NULL,
              "domain_id must have NO schema default");
        sqlite3_finalize(st);
        OK();
    }
    /* an EXPLICITLY-owned insert works */
    CHECK(run_sql(fx.w->db,
        "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
        " tx_hash, output_index, block_height, created_at, unlock_block, "
        "domain_id) "
        "VALUES (x'03', 'fpC', 7, x'00', x'cc', 0, 2, 0, 0, 1)") == 0,
        "explicit-owner insert");
    CHECK(count_q(fx.w->db,
          "SELECT domain_id FROM utxo_set WHERE nullifier = x'03'", &n) == 0
          && n == 1, "explicit UTXO ownership"); OK();

    /* ── 6. restart keeps version + schema + ownership ──────────────── */
    CHECK(fx_reopen(&fx) == 0, "reopen");
    CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 5,
          "restart lost version"); OK();
    CHECK(schema_present(fx.w->db), "restart lost schema"); OK();
    CHECK(count_q(fx.w->db,
          "SELECT COUNT(*) FROM utxo_set WHERE domain_id = 1", &n) == 0 &&
          n == 3, "restart lost ownership"); OK();

    /* ── 9. no CPUNK table or ownership anywhere ────────────────────── */
    CHECK(count_q(fx.w->db,
          "SELECT COUNT(*) FROM sqlite_master "
          "WHERE LOWER(name) LIKE '%cpunk%'", &n) == 0 && n == 0,
          "CPUNK table exists"); OK();
    CHECK(count_q(fx.w->db,
          "SELECT COUNT(*) FROM utxo_set WHERE domain_id NOT IN (0, 1)",
          &n) == 0 && n == 0, "foreign domain ownership"); OK();
    fx_close(&fx);

    /* ── 7. malformed/unknown version fails closed ──────────────────── */
    fixture_t fx2;
    CHECK(fx_open(&fx2) == 0, "fixture 2");
    CHECK(run_sql(fx2.w->db, "PRAGMA user_version = 7") == 0, "set 7");
    CHECK(nodus_witness_db_migrate_v2s5(fx2.w) == -1,
          "unknown version migrated"); OK();
    CHECK(nodus_witness_db_schema_version(fx2.w, &ver) == 0 && ver == 7,
          "unknown version mutated"); OK();
    CHECK(schema_absent(fx2.w->db), "unknown version got schema"); OK();
    fx_close(&fx2);

    /* ── 3. legacy/V1-shaped DB: minimal hand-rolled schema WITHOUT any
     * S4 table — the migration must still succeed (it touches only
     * utxo_set + new tables) ───────────────────────────────────────── */
    {
        nodus_witness_t *w = calloc(1, sizeof(*w));
        CHECK(w != NULL, "alloc");
        CHECK(sqlite3_open(":memory:", &w->db) == SQLITE_OK, "mem db");
        CHECK(run_sql(w->db,
            "CREATE TABLE utxo_set ("
            "  nullifier BLOB PRIMARY KEY, owner TEXT NOT NULL,"
            "  amount INTEGER NOT NULL, token_id BLOB NOT NULL,"
            "  tx_hash BLOB NOT NULL, output_index INTEGER NOT NULL,"
            "  block_height INTEGER NOT NULL DEFAULT 0,"
            "  created_at INTEGER NOT NULL DEFAULT 0,"
            "  unlock_block INTEGER NOT NULL DEFAULT 0);"
            "INSERT INTO utxo_set (nullifier, owner, amount, token_id,"
            " tx_hash, output_index) VALUES (x'aa', 'legacy', 42, x'00',"
            " x'11', 0)") == 0, "legacy schema"); OK();
        CHECK(nodus_witness_db_migrate_v2s5(w) == 0, "legacy migrate");
        OK();
        uint32_t v2 = 0;
        CHECK(nodus_witness_db_schema_version(w, &v2) == 0 && v2 == 5,
              "legacy version"); OK();
        int m = -1;
        CHECK(count_q(w->db,
              "SELECT domain_id FROM utxo_set WHERE nullifier = x'aa'",
              &m) == 0 && m == 1, "legacy UTXO ownership"); OK();
        sqlite3_close(w->db);
        free(w);
    }

    /* ══ INTENT SEASON: the S8 migration matrix (7 → 8) ═════════════ */
    {
        fixture_t f8;
        CHECK(fx_open(&f8) == 0, "fixture 8");

        /* 0 → 8 full chain on a fresh DB */
        CHECK(nodus_witness_db_migrate_v2s8(f8.w) == 0, "0→8"); OK();
        CHECK(nodus_witness_db_schema_version(f8.w, &ver) == 0 &&
              ver == 8, "version != 8"); OK();
        CHECK(has_table(f8.w->db, "v2_intent_index") == 1,
              "v2_intent_index missing"); OK();

        /* idempotent re-run */
        CHECK(nodus_witness_db_migrate_v2s8(f8.w) == 0, "re-run 8"); OK();
        CHECK(nodus_witness_db_schema_version(f8.w, &ver) == 0 &&
              ver == 8, "re-run changed version"); OK();

        /* EARLIER seasons' migrations refuse a v8 DB (no forward
         * reinterpretation) */
        CHECK(nodus_witness_db_migrate_v2s5(f8.w) == -1, "s5 at 8"); OK();
        CHECK(nodus_witness_db_migrate_v2s6(f8.w) == -1, "s6 at 8"); OK();
        CHECK(nodus_witness_db_migrate_v2s7(f8.w) == -1, "s7 at 8"); OK();

        /* UNIQUENESS BACKSTOP: intent_id PK and tx_id UNIQUE both hold */
        CHECK(run_sql(f8.w->db,
              "INSERT INTO v2_intent_index (intent_id, tx_id, "
              "global_height, global_index) "
              "VALUES (x'01', x'aa', 1, 0)") == 0, "seed intent row"); OK();
        {
            char *err = NULL;
            CHECK(sqlite3_exec(f8.w->db,
                  "INSERT INTO v2_intent_index (intent_id, tx_id, "
                  "global_height, global_index) "
                  "VALUES (x'01', x'bb', 2, 0)", NULL, NULL, &err)
                  != SQLITE_OK, "duplicate intent_id accepted");
            sqlite3_free(err);
            err = NULL;
            CHECK(sqlite3_exec(f8.w->db,
                  "INSERT INTO v2_intent_index (intent_id, tx_id, "
                  "global_height, global_index) "
                  "VALUES (x'02', x'aa', 2, 0)", NULL, NULL, &err)
                  != SQLITE_OK, "duplicate wire realization accepted");
            sqlite3_free(err);
            OK();
        }
        fx_close(&f8);
    }
    {
        /* CONSTRAINT VERIFICATION (review-round fix): a pre-existing
         * v2_intent_index whose column NAMES match but which lacks the
         * PK/UNIQUE constraints must REFUSE to migrate — those
         * constraints are the replay backstop, and CREATE TABLE IF NOT
         * EXISTS would otherwise adopt the naked table silently. */
        fixture_t fc;
        CHECK(fx_open(&fc) == 0, "fixture c");
        CHECK(nodus_witness_db_migrate_v2s7(fc.w) == 0, "0→7 c"); OK();
        CHECK(run_sql(fc.w->db,
              "CREATE TABLE v2_intent_index ("
              "  intent_id BLOB NOT NULL,"
              "  tx_id BLOB NOT NULL,"
              "  global_height INTEGER NOT NULL,"
              "  global_index INTEGER NOT NULL)") == 0,
              "plant naked table"); OK();
        CHECK(nodus_witness_db_migrate_v2s8(fc.w) == -1,
              "constraint-free intent table migrated"); OK();
        CHECK(nodus_witness_db_schema_version(fc.w, &ver) == 0 &&
              ver == 7, "refusal moved version"); OK();
        CHECK(run_sql(fc.w->db, "DROP TABLE v2_intent_index") == 0,
              "drop naked table"); OK();
        CHECK(nodus_witness_db_migrate_v2s8(fc.w) == 0,
              "7→8 after drop"); OK();
        fx_close(&fc);
    }
    {
        /* staged fault injection inside 7 → 8: every stage rolls back to
         * a VALID version-7 schema; the migration then succeeds. */
        fixture_t f9;
        CHECK(fx_open(&f9) == 0, "fixture 9");
        CHECK(nodus_witness_db_migrate_v2s7(f9.w) == 0, "0→7"); OK();
        for (int stage = V2S8MIG_FAIL_AFTER_BEGIN;
             stage <= V2S8MIG_FAIL_BEFORE_COMMIT; stage++) {
            CHECK(nodus_witness_db_migrate_v2s8_ex(f9.w,
                      (nodus_v2s8_mig_fail_t)stage) == -1,
                  "staged S8 failure did not fail");
            CHECK(nodus_witness_db_schema_version(f9.w, &ver) == 0 &&
                  ver == 7, "failed S8 stage moved the version");
            CHECK(has_table(f9.w->db, "v2_intent_index") == 0,
                  "failed S8 stage left the intent table");
        }
        OK();

        /* POPULATED-WIRE-INDEX REFUSAL: committed pre-S8 transactions
         * cannot be backfilled with intent identities — fail closed. */
        CHECK(run_sql(f9.w->db,
              "INSERT INTO v2_tx_index (global_height, global_index, "
              "tx_id, owner_domain, touched, wire_version) "
              "VALUES (1, 0, x'aa', 0, x'000100000001', 3)") == 0,
              "seed wire row"); OK();
        CHECK(nodus_witness_db_migrate_v2s8(f9.w) == -1,
              "populated wire index migrated"); OK();
        CHECK(nodus_witness_db_schema_version(f9.w, &ver) == 0 &&
              ver == 7, "refusal moved the version"); OK();
        CHECK(has_table(f9.w->db, "v2_intent_index") == 0,
              "refusal left the intent table"); OK();
        CHECK(run_sql(f9.w->db, "DELETE FROM v2_tx_index") == 0,
              "clear wire index"); OK();
        CHECK(nodus_witness_db_migrate_v2s8(f9.w) == 0,
              "7→8 after clear"); OK();
        CHECK(nodus_witness_db_schema_version(f9.w, &ver) == 0 &&
              ver == 8, "post-clear version"); OK();

        /* restart keeps version + table */
        CHECK(fx_reopen(&f9) == 0, "reopen 9");
        CHECK(nodus_witness_db_schema_version(f9.w, &ver) == 0 &&
              ver == 8, "restart lost v8"); OK();
        CHECK(has_table(f9.w->db, "v2_intent_index") == 1,
              "restart lost intent table"); OK();
        fx_close(&f9);
    }
    {
        /* unknown/newer version (9) fails closed for S8 too */
        fixture_t fa;
        CHECK(fx_open(&fa) == 0, "fixture a");
        CHECK(run_sql(fa.w->db, "PRAGMA user_version = 9") == 0, "set 9");
        CHECK(nodus_witness_db_migrate_v2s8(fa.w) == -1,
              "version 9 migrated"); OK();
        CHECK(nodus_witness_db_schema_version(fa.w, &ver) == 0 &&
              ver == 9, "version 9 mutated"); OK();
        fx_close(&fa);
    }

    /* ════════════════════════════════════════════════════════════════
     * S12 (O15F Task 4) — per-block claim-byte schema migration matrix.
     * ════════════════════════════════════════════════════════════════ */

    /* S12-fresh: 0 → 12 in one call, both tables with the exact shape. */
    {
        fixture_t f12;
        CHECK(fx_open(&f12) == 0, "fixture s12 fresh");
        CHECK(nodus_witness_db_migrate_v2s12(f12.w) == 0, "0->12"); OK();
        CHECK(nodus_witness_db_schema_version(f12.w, &ver) == 0 && ver == 12,
              "version != 12"); OK();
        CHECK(has_table(f12.w->db, "v2_claim_bytes") == 1 &&
              has_table(f12.w->db, "v2_claim_counts") == 1,
              "S12 tables missing"); OK();
        /* the earlier schemas remain present (additive superset) — and
         * the S11 rung is EMPTY since the tokenomics-v3 P4 fix round:
         * `v2_tx_bytes` (no reader, and its UNIQUE tx_id halted the
         * chain on a replayed envelope) is created by no rung */
        CHECK(has_table(f12.w->db, "v2_blocks") == 1,
              "S12 dropped an earlier table"); OK();
        CHECK(has_table(f12.w->db, "v2_tx_bytes") == 0,
              "a fresh database must not get v2_tx_bytes"); OK();
        /* idempotent re-run */
        CHECK(nodus_witness_db_migrate_v2s12(f12.w) == 0, "re-run 12"); OK();
        CHECK(nodus_witness_db_schema_version(f12.w, &ver) == 0 && ver == 12,
              "re-run moved version"); OK();
        /* restart keeps it */
        CHECK(fx_reopen(&f12) == 0, "reopen s12");
        CHECK(nodus_witness_db_schema_version(f12.w, &ver) == 0 && ver == 12,
              "restart lost v12"); OK();
        CHECK(has_table(f12.w->db, "v2_claim_counts") == 1,
              "restart lost claim table"); OK();
        fx_close(&f12);
    }

    /* S12-upgrade + fault stages: from a valid S11 base, EVERY stage rolls
     * back to a byte-identical version-11 database (whole-DB digest oracle
     * + explicit version/table checks — user_version is a pragma, outside
     * the digest, so both are asserted), then the migration succeeds. */
    {
        fixture_t f11;
        CHECK(fx_open(&f11) == 0, "fixture s11 base");
        CHECK(nodus_witness_db_migrate_v2s11(f11.w) == 0, "0->11"); OK();
        CHECK(nodus_witness_db_schema_version(f11.w, &ver) == 0 && ver == 11,
              "base not at 11"); OK();

        uint8_t d11[64];
        CHECK(v2x_db_digest(f11.w, d11) == 0, "S11 base digest"); OK();

        for (int stage = V2S12MIG_FAIL_AFTER_BEGIN;
             stage <= V2S12MIG_FAIL_BEFORE_COMMIT; stage++) {
            CHECK(nodus_witness_db_migrate_v2s12_ex(f11.w,
                      (nodus_v2s12_mig_fail_t)stage) == -1,
                  "staged S12 failure did not fail");
            CHECK(nodus_witness_db_schema_version(f11.w, &ver) == 0 &&
                  ver == 11, "failed S12 stage moved the version");
            CHECK(has_table(f11.w->db, "v2_claim_bytes") == 0 &&
                  has_table(f11.w->db, "v2_claim_counts") == 0,
                  "failed S12 stage left a claim table");
            uint8_t dnow[64];
            CHECK(v2x_db_digest(f11.w, dnow) == 0, "post-stage digest");
            CHECK(memcmp(d11, dnow, 64) == 0,
                  "failed S12 stage mutated the DB");
        }
        OK();

        CHECK(nodus_witness_db_migrate_v2s12(f11.w) == 0, "11->12"); OK();
        CHECK(nodus_witness_db_schema_version(f11.w, &ver) == 0 && ver == 12,
              "post-fault version != 12"); OK();
        CHECK(has_table(f11.w->db, "v2_claim_counts") == 1,
              "post-fault claim table missing"); OK();
        fx_close(&f11);
    }

    /* S12 unknown/newer version (13) fails closed — nothing changes. */
    {
        fixture_t f13;
        CHECK(fx_open(&f13) == 0, "fixture s12 v13");
        CHECK(run_sql(f13.w->db, "PRAGMA user_version = 13") == 0, "set 13");
        CHECK(nodus_witness_db_migrate_v2s12(f13.w) == -1,
              "version 13 migrated"); OK();
        CHECK(nodus_witness_db_schema_version(f13.w, &ver) == 0 &&
              ver == 13, "version 13 mutated"); OK();
        CHECK(has_table(f13.w->db, "v2_claim_bytes") == 0,
              "version 13 got a claim table"); OK();
        fx_close(&f13);
    }

    /* ════════════════════════════════════════════════════════════════
     * S13 (Tendermint T3 wave 1) — tm_wal + tm_state + the canonical
     * commit-certificate column. Same matrix shape as S12: fresh climb,
     * upgrade with every fail stage rolling back to a byte-identical
     * version-12 database, and an unknown newer version failing closed.
     * ════════════════════════════════════════════════════════════════ */

    /* S13-fresh: 0 → 13 in one call; both tables and the column, with the
     * earlier schema still whole underneath. */
    {
        fixture_t s13f;
        CHECK(fx_open(&s13f) == 0, "fixture s13 fresh");
        CHECK(nodus_witness_db_migrate_v2s13(s13f.w) == 0, "0->13"); OK();
        CHECK(nodus_witness_db_schema_version(s13f.w, &ver) == 0 && ver == 13,
              "version != 13"); OK();
        CHECK(has_table(s13f.w->db, "tm_wal") == 1 &&
              has_table(s13f.w->db, "tm_state") == 1,
              "S13 tables missing"); OK();
        /* Shape, not just existence: the migration verifies it internally
         * with table_cols_exact, so the test verifies it independently. */
        CHECK(has_col(s13f.w->db, "tm_wal", "protocol_id") == 1 &&
              has_col(s13f.w->db, "tm_wal", "height") == 1 &&
              has_col(s13f.w->db, "tm_wal", "seq") == 1 &&
              has_col(s13f.w->db, "tm_wal", "kind") == 1 &&
              has_col(s13f.w->db, "tm_wal", "bytes") == 1,
              "tm_wal column shape"); OK();
        CHECK(has_col(s13f.w->db, "tm_state", "protocol_id") == 1 &&
              has_col(s13f.w->db, "tm_state", "bytes") == 1,
              "tm_state column shape"); OK();
        CHECK(has_col(s13f.w->db, "v2_blocks", "commit_cert") == 1,
              "v2_blocks.commit_cert missing"); OK();
        /* The SEEN certificate column stays beside the canonical one —
         * D-17 rev 3 keeps the two apart on purpose. */
        CHECK(has_col(s13f.w->db, "v2_blocks", "qc") == 1,
              "S13 disturbed v2_blocks.qc"); OK();
        /* the earlier schemas remain present (additive superset) */
        CHECK(has_table(s13f.w->db, "v2_claim_bytes") == 1 &&
              has_table(s13f.w->db, "v2_claim_counts") == 1 &&
              has_table(s13f.w->db, "v2_blocks") == 1,
              "S13 dropped an earlier table"); OK();
        CHECK(has_table(s13f.w->db, "v2_tx_bytes") == 0,
              "no rung creates v2_tx_bytes (P4 fix round)"); OK();
        /* idempotent re-run */
        CHECK(nodus_witness_db_migrate_v2s13(s13f.w) == 0, "re-run 13"); OK();
        CHECK(nodus_witness_db_schema_version(s13f.w, &ver) == 0 && ver == 13,
              "re-run moved version"); OK();
        /* restart keeps it */
        CHECK(fx_reopen(&s13f) == 0, "reopen s13");
        CHECK(nodus_witness_db_schema_version(s13f.w, &ver) == 0 && ver == 13,
              "restart lost v13"); OK();
        CHECK(has_table(s13f.w->db, "tm_wal") == 1,
              "restart lost tm_wal"); OK();
        CHECK(has_col(s13f.w->db, "v2_blocks", "commit_cert") == 1,
              "restart lost commit_cert"); OK();
        fx_close(&s13f);
    }

    /* S13-upgrade + fault stages: from a valid S12 base, EVERY stage rolls
     * back to a byte-identical version-12 database — no table AND no
     * column leaked (an ALTER TABLE rolls back with its transaction; that
     * is asserted here, not assumed) — then the migration succeeds. */
    {
        fixture_t s12b;
        CHECK(fx_open(&s12b) == 0, "fixture s12 base for S13");
        CHECK(nodus_witness_db_migrate_v2s12(s12b.w) == 0, "0->12 base"); OK();
        CHECK(nodus_witness_db_schema_version(s12b.w, &ver) == 0 && ver == 12,
              "S13 base not at 12"); OK();

        uint8_t d12[64];
        CHECK(v2x_db_digest(s12b.w, d12) == 0, "S12 base digest"); OK();

        for (int stage = V2S13MIG_FAIL_AFTER_BEGIN;
             stage <= V2S13MIG_FAIL_BEFORE_COMMIT; stage++) {
            CHECK(nodus_witness_db_migrate_v2s13_ex(s12b.w,
                      (nodus_v2s13_mig_fail_t)stage) == -1,
                  "staged S13 failure did not fail");
            CHECK(nodus_witness_db_schema_version(s12b.w, &ver) == 0 &&
                  ver == 12, "failed S13 stage moved the version");
            CHECK(has_table(s12b.w->db, "tm_wal") == 0 &&
                  has_table(s12b.w->db, "tm_state") == 0,
                  "failed S13 stage left a table");
            CHECK(has_col(s12b.w->db, "v2_blocks", "commit_cert") == 0,
                  "failed S13 stage left the column");
            uint8_t dnow[64];
            CHECK(v2x_db_digest(s12b.w, dnow) == 0, "post-stage digest");
            CHECK(memcmp(d12, dnow, 64) == 0,
                  "failed S13 stage mutated the DB");
        }
        OK();

        CHECK(nodus_witness_db_migrate_v2s13(s12b.w) == 0, "12->13"); OK();
        CHECK(nodus_witness_db_schema_version(s12b.w, &ver) == 0 && ver == 13,
              "post-fault version != 13"); OK();
        CHECK(has_table(s12b.w->db, "tm_state") == 1,
              "post-fault tm_state missing"); OK();
        CHECK(has_col(s12b.w->db, "v2_blocks", "commit_cert") == 1,
              "post-fault commit_cert missing"); OK();
        fx_close(&s12b);
    }

    /* S13 unknown/newer version (14) fails closed — nothing changes. */
    {
        fixture_t s13u;
        CHECK(fx_open(&s13u) == 0, "fixture s13 v14");
        CHECK(run_sql(s13u.w->db, "PRAGMA user_version = 14") == 0, "set 14");
        CHECK(nodus_witness_db_migrate_v2s13(s13u.w) == -1,
              "version 14 migrated"); OK();
        CHECK(nodus_witness_db_schema_version(s13u.w, &ver) == 0 &&
              ver == 14, "version 14 mutated"); OK();
        CHECK(has_table(s13u.w->db, "tm_wal") == 0,
              "version 14 got a WAL table"); OK();
        CHECK(has_col(s13u.w->db, "v2_blocks", "commit_cert") == 0,
              "version 14 got the column"); OK();
        fx_close(&s13u);
    }

    /* apply-side: phase 12c persistence + F49 rollback. */
    if (run_s12_apply_matrix() != 0) return 1;

    /* Nodus EVM red-team 1 F4: the evm_logs scan indexes + cursor scan. */
    if (run_s17_log_scan() != 0) return 1;

    /* HF-6 sub-slice 3a: the S18 rung (v2_validator_roles). */
    if (run_s18_rung() != 0) return 1;

    /* HF-7 P1b: the S19 rung (v2_replay + last_upd_hash). */
    if (run_s19_rung() != 0) return 1;

    /* HF-9: the S20 rung (the supply running totals). */
    if (run_s20_rung() != 0) return 1;

    /* HF-9 WP4: the S20 storage part (capacity rebuild, assignment tables) */
    if (run_s20_storage() != 0) return 1;

    printf("test_v2_schema: ALL %d checks passed\n", g_checks);
    return 0;
}
