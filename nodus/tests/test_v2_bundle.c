/**
 * @file nodus/tests/test_v2_bundle.c
 * @brief Ledger V2 O15E Faz D — the genesis bundle codec + pinned join.
 *
 * A SOURCE fixture derives a successor genesis, persists the canonical
 * bundle, and serves it; a JOINER fixture with an empty DB re-derives the
 * genesis from the bundle bytes and adopts it ONLY when the derived
 * BlockID equals the pin. Byte-for-byte comparison of the six base
 * tables (five until the final pre-testnet wipe W-A added `v2_treasury`)
 * and the genesis identity proves the derivation is reproducible;
 * the adversarial matrix proves a wrong pin / malformed bundle is
 * rejected with no adoption.
 *
 * Driven through the REAL production functions
 * (nodus_witness_v2_bundle_persist / _get / _apply) over real committed
 * fixtures — no parallel serializer.
 *
 * HF-11 Z-07 (test_hf11_z07, below test_v3_bundle): a joiner DERIVES the
 * six tables and the manifest from the pin-checked document and refuses a
 * carried section that differs; the contract, what it can falsely pass
 * and the cases expected to be accepted by the unfixed code are in the
 * comment block above test_hf11_z07.
 *
 * HOW IT CAN LIE (R3 W3 delta 7, restated for Z-07): until HF-11 Z-07
 * `nodus_witness_v2_bundle_apply` DELETEd, re-INSERTed and COMMITted the
 * six base tables BEFORE the pin precheck, so a rejected pin left the
 * sender's rows planted on the scratch handle. Since Z-07 the pin is
 * checked before ANY database write and the carried tables are never
 * planted, so a wrong-pin or foreign-bundle refusal leaves the handle
 * untouched; a refusal AFTER the pin (a tampered table or manifest) still
 * leaves a partly derived scratch. The v3
 * wrong-pin case (test_v3_bundle, "adopt with the WRONG pin") and the
 * foreign-bundle case ("foreign bundle") each assert only
 * `v3_has_doc(jw) == 0` afterwards — that proves NO GENESIS DOCUMENT
 * was stored, i.e. adoption did not complete, NOT that the scratch
 * database is byte-unchanged from before `bundle_apply` ran. Do not
 * read a green result there as "zero trace inside this process" —
 * "zero trace" is `nodus_witness_v2_join.c`'s (`join_adopt` /
 * `join_scratch_clear`) property, not this function's, and this test
 * never exercises that discard path (each joiner directory here is
 * `rmrf`'d by the TEST itself, not by the production joiner). The
 * old-magic cases (v1, since the root-layout round the six-table v3,
 * since W-A the five-table v4), by contrast, ARE refused before their
 * own BEGIN
 * (bundle.c's magic check runs before any SQL), so they legitimately
 * assert a whole-DB digest is unchanged.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <dirent.h>

#include "crypto/hash/qgp_sha3.h"

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_validator.h"
#include "witness/nodus_witness_vset.h"
#include "witness/nodus_witness_v2_bundle.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_gen.h"       /* R3 W3 — the v3 fixture */
#include "witness/nodus_witness_runtime.h"      /* WP-1: NODUS_RT_GEN_GOV  */
#include "witness/nodus_witness_cmt_store.h"    /* P4: remove genesisDoc */
#include "witness/nodus_witness_emission.h"     /* DNAC_BLOCKS_PER_YEAR :34,
                                                  * DNAC_DECIMAL_UNIT :42 */
#include "nodus/nodus_chain_config.h"
#include "protocol/nodus_tier3.h"                /* NODUS_T3_V2_GBUNDLE_CHUNK_MAX */

#include "dnac/dnac.h"
#include "dnac/validator.h"

#include "../tests/v2_genesis_fixture.h"

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

/* The JOINER-side fixture: an empty chain database with no genesis. (The
 * version-2 SOURCE half — seed_validators + v2x_genesis_min, N_VAL 3 — is
 * deleted by tokenomics-v3 P4; the source is a real version-3 chain,
 * v2x_chain_open.) */
typedef struct {
    nodus_witness_t *w;
    char             dir[128];
} fixture_t;

static void rmrf(const char *path) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    if (system(cmd) != 0) { /* best effort */ }
}

/* Plain substring search over bytes — NOT memmem(): that is a GNU
 * extension (needs _GNU_SOURCE, absent on Windows), and this tree's
 * tests must not depend on it. A naive O(hay*needle) scan is fine here;
 * `hay` is one bundle (tens of KB), not a hot path.
 * @return a pointer into `hay` at the first match, or NULL. */
static const uint8_t *find_bytes(const uint8_t *hay, size_t hay_len,
                                 const uint8_t *needle, size_t needle_len) {
    if (!hay || !needle || needle_len == 0 || needle_len > hay_len)
        return NULL;
    for (size_t i = 0; i + needle_len <= hay_len; i++)
        if (memcmp(hay + i, needle, needle_len) == 0)
            return hay + i;
    return NULL;
}
static int run_sql(sqlite3 *db, const char *sql) {
    char *e = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &e);
    if (e) sqlite3_free(e);
    return rc == SQLITE_OK ? 0 : -1;
}

/* Open an EMPTY chain DB at S11 — the joiner the old-magic case feeds.
 * (S11 creates no table since the P4 fix round deleted `v2_tx_bytes`;
 * the rung still moves the version.) */
static int fx_open(fixture_t *fx, const char *tag) {
    memset(fx, 0, sizeof(*fx));
    fx->w = calloc(1, sizeof(*fx->w));
    if (!fx->w) return -1;
    fx->w->cached_committee_epoch_start = UINT64_MAX;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_v2_bundle_%s_XXXXXX", tag);
    if (!mkdtemp(fx->dir)) return -1;
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);

    uint8_t cid16[16];
    memset(cid16, 0x7B, sizeof(cid16));
    if (nodus_witness_create_chain_db(fx->w, cid16) != 0) return -1;
    if (nodus_witness_db_migrate_v2s11(fx->w) != 0) return -1;
    if (nodus_chain_config_db_migrate(fx->w) != 0) return -1;
    return 0;
}

static void fx_close(fixture_t *fx) {
    if (fx->w) {
        if (fx->w->db) sqlite3_close(fx->w->db);
        free(fx->w);
        fx->w = NULL;
    }
    if (fx->dir[0]) rmrf(fx->dir);
}

/* Digest of one table's full content in a fixed order. */
static int table_digest(nodus_witness_t *w, const char *name,
                        const char *order, uint8_t out[64]) {
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT quote(t.*) FROM (SELECT * FROM %s "
             "ORDER BY %s) t", name, order);
    /* quote(t.*) is not portable; digest the row values via a scan */
    snprintf(sql, sizeof(sql), "SELECT * FROM %s ORDER BY %s", name, order);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    /* simple rolling hash: concatenate typed column bytes */
    uint8_t acc[64];
    memset(acc, 0, sizeof(acc));
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int nc = sqlite3_column_count(st);
        for (int c = 0; c < nc; c++) {
            int ty = sqlite3_column_type(st, c);
            uint8_t h[64];
            const void *p = NULL;
            int len = 0;
            int64_t iv = 0;
            if (ty == SQLITE_INTEGER) { iv = sqlite3_column_int64(st, c);
                p = &iv; len = 8; }
            else if (ty == SQLITE_TEXT) { p = sqlite3_column_text(st, c);
                len = sqlite3_column_bytes(st, c); }
            else if (ty == SQLITE_BLOB) { p = sqlite3_column_blob(st, c);
                len = sqlite3_column_bytes(st, c); }
            else { p = &ty; len = 1; }   /* NULL/other: type marker */
            uint8_t buf[64 + 4096];
            if (len > 4096) { sqlite3_finalize(st); return -1; }
            memcpy(buf, acc, 64);
            if (p && len) memcpy(buf + 64, p, (size_t)len);
            if (qgp_sha3_512(buf, 64 + (size_t)len, h) != 0) {
                sqlite3_finalize(st); return -1;
            }
            memcpy(acc, h, 64);
        }
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    memcpy(out, acc, 64);
    return 0;
}

/* Whole-database logical digest: every table, every row, in a stable
 * order — the same idiom test_v2_preflight.c's db_digest uses, needed
 * here to prove a REFUSED apply left the scratch DB byte-identical.
 * R3 W3: the version-2-lane byte-for-byte table comparison this file
 * used to run (all_tables_equal, over the five base tables) is REMOVED
 * — it has no caller left now that the version-2 lane cannot produce a
 * bundle to adopt (bundle_persist refuses), and an unused static
 * function is a build error under -Werror=unused-function, not a style
 * nit. `table_digest` itself stays: test_v3_bundle's per-table loop
 * still calls it. */
static int db_digest_all(nodus_witness_t *w, uint8_t out[64]) {
    sqlite3_stmt *tq = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT name FROM sqlite_master WHERE type='table' "
            "ORDER BY name", -1, &tq, NULL) != SQLITE_OK)
        return -1;
    uint8_t acc[64];
    memset(acc, 0, sizeof(acc));
    while (sqlite3_step(tq) == SQLITE_ROW) {
        const char *t = (const char *)sqlite3_column_text(tq, 0);
        char sql[512];
        snprintf(sql, sizeof(sql),
                 "SELECT quote(t.*) FROM (SELECT * FROM \"%s\") t", t);
        sqlite3_stmt *rq = NULL;
        if (sqlite3_prepare_v2(w->db, sql, -1, &rq, NULL) != SQLITE_OK) {
            snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM \"%s\"", t);
            if (sqlite3_prepare_v2(w->db, sql, -1, &rq, NULL) != SQLITE_OK)
                continue;
        }
        while (sqlite3_step(rq) == SQLITE_ROW) {
            const unsigned char *v = sqlite3_column_text(rq, 0);
            uint8_t buf[64];
            if (v) {
                qgp_sha3_512(v, strlen((const char *)v), buf);
                for (int i = 0; i < 64; i++) acc[i] ^= buf[i];
            }
        }
        sqlite3_finalize(rq);
        uint8_t nb[64];
        qgp_sha3_512((const uint8_t *)t, strlen(t), nb);
        for (int i = 0; i < 64; i++) acc[i] ^= nb[i];
    }
    sqlite3_finalize(tq);
    memcpy(out, acc, 64);
    return 0;
}

/* Count rows across the whole DB (a wrong-pin apply must leave the
 * scratch — here the joiner DB — with NO adopted genesis). */
static int has_v2_block0(nodus_witness_t *w) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT COUNT(*) FROM v2_blocks WHERE global_height = 0",
            -1, &st, NULL) != SQLITE_OK) return -1;
    int n = (sqlite3_step(st) == SQLITE_ROW)
                ? (int)sqlite3_column_int64(st, 0) : -1;
    sqlite3_finalize(st);
    return n;
}

/* ════════════════════════════════════════════════════════════════════
 * R3 W3 (D-24 rev 4 (2), D-17 rev 10 (9)) — THE VERSION-3 bundle: the
 * genesis DOCUMENT travels after the base tables under the `NDS.
 * GBUNDLE.v4` magic since the root-layout round (`v3` before it —
 * nodus_witness_v2_bundle.h's layout comment); the
 * version-2 lane cannot be bundled at all any more (bundle_persist
 * refuses with no stored document). The joiner binds BOTH the document
 * (chain_id) and the ledger it actually replanted (app_hash == the
 * genesis_cmt-computed root) before adopting.
 * ══════════════════════════════════════════════════════════════════ */

/* A version-3 config's n_validators MUST equal DNAC_COMMITTEE_SIZE (7)
 * — gen_plan_build's shared rule (Rule P.1, nodus_witness_v2_gen.c).
 * (The 3-validator count this file's deleted version-2 source fixture
 * used bypassed that rule; tokenomics-v3 P4 removed it.) */
#define V3_N_VAL 7
#define V3_TREASURY_RAW 93000000000000000ULL  /* V3_N_VAL self-bonds + this
                                                * == DNAC_DEFAULT_TOTAL_SUPPLY,
                                                * same arithmetic test_v2_gen.c
                                                * pins as TREASURY_RAW */

typedef struct {
    nodus_v2_gen_config_t *cfg;
    nodus_v2_gen_alloc_t  *allocs;
} v3cfgbox_t;

static void v3cfg_free(v3cfgbox_t *b) {
    if (!b) return;
    free(b->cfg);
    free(b->allocs);
    b->cfg = NULL;
    b->allocs = NULL;
}

static void v3_hex_lower_fp(const uint8_t *src, size_t src_len,
                            uint8_t *out129) {
    static const char hexd[] = "0123456789abcdef";
    uint8_t fpr[64];
    qgp_sha3_512(src, src_len, fpr);
    for (int i = 0; i < 64; i++) {
        out129[2 * i]     = (uint8_t)hexd[fpr[i] >> 4];
        out129[2 * i + 1] = (uint8_t)hexd[fpr[i] & 0xF];
    }
    out129[128] = '\0';
}

/* One-allocation, V3_N_VAL-validator config, completed to a version-3
 * document via the SAME two builder calls the ceremony tool uses
 * (nodus_v2_gen_config.c). `salt` perturbs every validator pubkey and
 * the allocation's destination binding, so two calls derive DIFFERENT
 * chains — used below to prove the pin, not the bundle, is authoritative. */
static int v3cfg_make(v3cfgbox_t *b, uint8_t salt) {
    memset(b, 0, sizeof(*b));
    b->cfg    = calloc(1, sizeof(*b->cfg));
    b->allocs = calloc(1, sizeof(*b->allocs));
    if (!b->cfg || !b->allocs) { v3cfg_free(b); return -1; }

    nodus_v2_gen_config_t *c = b->cfg;
    c->config_version        = NODUS_V2_GEN_CONFIG_VERSION_V5;
    c->total_supply_raw      = DNAC_DEFAULT_TOTAL_SUPPLY;
    c->epoch_length          = (uint64_t)DNAC_EPOCH_LENGTH;
    c->blocks_per_year       = (uint64_t)DNAC_BLOCKS_PER_YEAR;
    c->decimal_unit          = (uint64_t)DNAC_DECIMAL_UNIT;
    c->inflation_start_block = 0ULL;   /* tokenomics-v3 P2: RETIRED,
                                        * the only legal value is 0 */
    c->claim_start_height    = 0;
    c->claim_end_height      = UINT64_MAX;
    c->n_validators          = V3_N_VAL;

    for (uint16_t i = 0; i < V3_N_VAL; i++) {
        nodus_v2_gen_validator_t *v = &c->validators[i];
        for (size_t bb = 0; bb < DNAC_PUBKEY_SIZE; bb++) {
            v->pubkey[bb] = (uint8_t)(0x11 * (i + 1) + (bb & 0x3F) + salt);
            v->unstake_destination_pubkey[bb] =
                (uint8_t)(v->pubkey[bb] ^ 0x5A);
        }
        v3_hex_lower_fp(v->unstake_destination_pubkey, DNAC_PUBKEY_SIZE,
                        v->unstake_destination_fp);
        /* general multisig ONAY 2: a genesis row's destination pubkey is
         * ALL ZERO (the fp above is only a shape-valid address) */
        memset(v->unstake_destination_pubkey, 0, DNAC_PUBKEY_SIZE);
        v->self_stake     = DNAC_SELF_STAKE_AMOUNT;
        v->commission_bps = (uint16_t)(100 * (i + 1));
    }

    memset(b->allocs[0].source_id, 0, sizeof(b->allocs[0].source_id));
    b->allocs[0].source_id[0] = 0x30;
    {
        uint8_t owner[DNAC_PUBKEY_SIZE];
        for (size_t bb = 0; bb < sizeof(owner); bb++)
            owner[bb] = (uint8_t)(0xA0 + (bb & 0x1F) + salt);
        qgp_sha3_512(owner, sizeof(owner), b->allocs[0].dest_binding);
    }
    b->allocs[0].amount = V3_TREASURY_RAW;
    c->n_allocs = 1;
    c->allocs   = b->allocs;

    if (nodus_witness_v2_gen_v3_defaults(c) != 0) { v3cfg_free(b); return -1; }
    /* tokenomics-v3 P2 (P2-1): Rule P.2 now counts the reward reserve;
     * this fixture's allocation spends the whole supply and it is not a
     * reward test — no pool reserved. */
    c->reward_pool_initial = 0;
    /* W-A: the treasury pools are NON-ZERO here, so the bundle's
     * `v2_treasury` rows carry real balances a joiner must reproduce
     * (Fable F1) — pool i holds (i + 1) × 10^15 raw (Σ 45 × 10^15), and
     * the allocation shrinks by that sum (Rule P.2). */
    {
        uint64_t sum = 0;
        for (size_t t = 0; t < NODUS_V2_GEN_TREASURY_POOLS; t++) {
            c->treasury[t].balance = (uint64_t)(t + 1) * 1000000000000000ULL;
            sum += c->treasury[t].balance;
        }
        /* General multisig (config_version 5): two GENESIS OUTPUTS the
         * joiner must re-derive from the carried document (not a bundle
         * table) — 3 × 10^15 then 10^15 raw, owners 0xD1…/0xD2… (salted,
         * so a foreign bundle's outputs differ) — carved out of the
         * allocation too (Rule P.2). */
        c->n_genesis_outputs = 2;
        memset(c->genesis_outputs[0].owner, 0xD1 + salt, 64);
        c->genesis_outputs[0].amount = 3000000000000000ULL;
        memset(c->genesis_outputs[1].owner, 0xD2 + salt, 64);
        c->genesis_outputs[1].amount = 1000000000000000ULL;
        sum += 4000000000000000ULL;
        b->allocs[0].amount = V3_TREASURY_RAW - sum;
    }
    c->genesis_time_ms = 1700000000000ULL;
    c->initial_height  = 1;
    if (nodus_witness_v2_gen_v3_fill_comet_rows(c) != 0) {
        v3cfg_free(b);
        return -1;
    }
    return 0;
}

static int v3_mkdir_tmp(char dir[128], const char *tag) {
    snprintf(dir, 128, "/tmp/test_v2_bundle_v3_%s_XXXXXX", tag);
    return mkdtemp(dir) ? 0 : -1;
}

/* Read-only raw open of the single chain database `derive_v3` landed in
 * `dir`, WITHOUT going through nodus_witness_create_chain_db — that
 * function's role-derivation refuses a version-3 chain on REOPEN today
 * (nodus_witness_v2_gen.h's own doc comment on
 * nodus_witness_v2_gen_stored_chain_id says so explicitly, and names it
 * a W3/C1c obligation this package does not own). `nodus_witness_v2_
 * bundle_get` and `nodus_witness_v2_gen_stored_chain_id` both need only
 * `w->db` (their own doc comments), so this fixture sidesteps the whole
 * question the same way nodus-server.c's read_genesis_chain_id does. */
static nodus_witness_t *v3_open_readonly(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return NULL;
    struct dirent *e;
    char path[600];
    int found = 0;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, "witness_", 8) != 0) continue;
        size_t len = strlen(e->d_name);
        if (len < 4 || strcmp(e->d_name + len - 3, ".db") != 0) continue;
        snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        found = 1;
        break;
    }
    closedir(d);
    if (!found) return NULL;

    nodus_witness_t *w = calloc(1, sizeof(*w));
    if (!w) return NULL;
    if (sqlite3_open_v2(path, &w->db, SQLITE_OPEN_READONLY, NULL)
        != SQLITE_OK) {
        if (w->db) sqlite3_close(w->db);
        free(w);
        return NULL;
    }
    return w;
}

/* A FRESH (never-derived) chain database, exactly the shape
 * nodus_witness_v2_join.c's join_adopt creates its scratch DB with —
 * this is the FRESH-CREATE path, not the reopen-an-existing-v3-chain
 * path v3_open_readonly above avoids. */
static nodus_witness_t *v3_open_fresh(const char *dir, uint8_t fill) {
    uint8_t id16[16];
    memset(id16, fill, sizeof(id16));
    nodus_witness_t *w = calloc(1, sizeof(*w));
    if (!w) return NULL;
    w->cached_committee_epoch_start = UINT64_MAX;
    snprintf(w->data_path, sizeof(w->data_path), "%s", dir);
    if (nodus_witness_create_chain_db(w, id16) != 0) { free(w); return NULL; }
    return w;
}

/* Whether `w` has a readable, canonical-strict genesis document — the
 * v3 analogue of has_v2_block0 (a wrong-pin apply must leave neither a
 * block row nor a readable document). */
static int v3_has_doc(nodus_witness_t *w) {
    uint8_t id[NODUS_V2_GEN_CHAIN_ID_LEN];
    return nodus_witness_v2_gen_stored_chain_id(w, id) == 0 ? 1 : 0;
}

/* The SIX base tables the v5 bundle carries (root-layout round K2 —
 * `epoch_state` is gone; W-A — `v2_treasury` appended;
 * nodus_witness_v2_bundle.c BUNDLE_TABLES). */
static const struct { const char *name; const char *order; } V3_TBL[] = {
    { "validators",           "pubkey_hash ASC" },
    { "delegations",          "delegator_hash ASC, validator_hash ASC" },
    { "chain_config_history", "param_id ASC, effective_block ASC" },
    { "supply_tracking",      "id ASC" },
    { "validator_stats",      "key ASC" },
    { "v2_treasury",          "pool_id ASC" },
    /* general multisig (config_version 5): NOT a bundle table — the
     * joiner RE-DERIVES the genesis outputs from the carried document
     * (F4.1); compared here all the same, because the joiner's utxo_set
     * must come out byte-identical to the producer's */
    { "utxo_set",             "nullifier ASC" },
};
#define N_V3_TBL (int)(sizeof(V3_TBL) / sizeof(V3_TBL[0]))

static int test_v3_bundle(void) {
    printf("R3 W3 (D-24 rev 4) — version-3 bundle: document carriage + "
           "ledger binding\n");

    v3cfgbox_t src_cfg;
    CHECK(v3cfg_make(&src_cfg, 0x00) == 0, "v3 source config"); OK();
    char src_dir[128];
    CHECK(v3_mkdir_tmp(src_dir, "src") == 0, "src tmpdir"); OK();
    uint8_t src_chain32[NODUS_V2_GEN_CHAIN_ID_LEN];
    CHECK(nodus_witness_v2_gen_derive_v3(src_dir, src_cfg.cfg, src_chain32)
              == 0, "derive v3 source"); OK();

    nodus_witness_t *src_w = v3_open_readonly(src_dir);
    CHECK(src_w != NULL, "open v3 source read-only"); OK();
    CHECK(v3_has_doc(src_w) == 1, "source has a readable genesis document");
    OK();

    uint8_t *bundle = NULL;
    size_t blen = 0;
    CHECK(nodus_witness_v2_bundle_get(src_w, &bundle, &blen) == 0 &&
              bundle && blen > 0, "v3 bundle_get returns bytes"); OK();
    fprintf(stderr,
            "    v3 bundle size = %zu bytes; gbundle chunks of %u = %zu\n",
            blen, (unsigned)NODUS_T3_V2_GBUNDLE_CHUNK_MAX,
            (blen + NODUS_T3_V2_GBUNDLE_CHUNK_MAX - 1) /
                NODUS_T3_V2_GBUNDLE_CHUNK_MAX);

    /* ── joiner: adopt with the CORRECT pin (the 32-byte chain id) ────── */
    {
        char jdir[128];
        CHECK(v3_mkdir_tmp(jdir, "ok") == 0, "joiner tmpdir"); OK();
        nodus_witness_t *jw = v3_open_fresh(jdir, 0xAA);
        CHECK(jw != NULL, "joiner db"); OK();
        CHECK(v3_has_doc(jw) == 0, "joiner starts with no document"); OK();

        CHECK(nodus_witness_v2_bundle_apply(jw, bundle, blen, src_chain32)
                  == 0, "v3 apply with correct pin ADOPTS"); OK();
        CHECK(v3_has_doc(jw) == 1, "joiner now has a genesis document"); OK();

        uint8_t jchain[NODUS_V2_GEN_CHAIN_ID_LEN];
        CHECK(nodus_witness_v2_gen_stored_chain_id(jw, jchain) == 0,
              "joiner chain id readable"); OK();
        CHECK(memcmp(jchain, src_chain32, NODUS_V2_GEN_CHAIN_ID_LEN) == 0,
              "joiner derived the IDENTICAL chain id"); OK();

        for (int i = 0; i < N_V3_TBL; i++) {
            uint8_t da[64], db[64];
            CHECK(table_digest(src_w, V3_TBL[i].name, V3_TBL[i].order, da)
                      == 0, "digest source table"); OK();
            CHECK(table_digest(jw, V3_TBL[i].name, V3_TBL[i].order, db)
                      == 0, "digest joiner table"); OK();
            CHECK(memcmp(da, db, 64) == 0, "table byte-identical to source");
            OK();
        }
        /* W-A (Fable F1): the joiner holds the SOURCE's nine pools with
         * their non-zero balances — not an empty table that happened to
         * digest equal. */
        {
            sqlite3_stmt *st = NULL;
            CHECK(sqlite3_prepare_v2(jw->db,
                      "SELECT COUNT(*), COALESCE(SUM(balance),-1) "
                      "FROM v2_treasury", -1, &st, NULL) == SQLITE_OK,
                  "treasury probe"); OK();
            CHECK(sqlite3_step(st) == SQLITE_ROW, "treasury probe row");
            int64_t n = sqlite3_column_int64(st, 0);
            int64_t s = sqlite3_column_int64(st, 1);
            sqlite3_finalize(st);
            CHECK(n == (int64_t)NODUS_V2_GEN_TREASURY_POOLS &&
                  s == (int64_t)(45ULL * 1000000000000000ULL),
                  "the joiner replanted the nine non-zero treasury pools");
            OK();
        }
        /* General multisig (F4.1): the joiner RE-DERIVED the two genesis
         * outputs from the document — exactly two coins, 4 × 10^15 raw,
         * each identity SHA3-512("NDS.GENOUT.v1" ‖ source_commit ‖ i)
         * (the utxo_set digest above already proved byte-identity with
         * the producer; this names WHAT was re-derived). */
        {
            uint8_t sc[NODUS_V2_GEN_SRCCOMMIT_LEN], n0[64], n1[64];
            CHECK(nodus_witness_v2_gen_v3_source_commit(src_cfg.cfg, sc)
                      == 0 &&
                  nodus_witness_v2_gen_output_nullifier(sc, 0, n0) == 0 &&
                  nodus_witness_v2_gen_output_nullifier(sc, 1, n1) == 0,
                  "expected genesis-output identities"); OK();
            sqlite3_stmt *st = NULL;
            CHECK(sqlite3_prepare_v2(jw->db,
                      "SELECT COUNT(*), COALESCE(SUM(amount),-1), "
                      "SUM(nullifier = ?1 AND tx_hash = ?1 AND amount = "
                      "3000000000000000), SUM(nullifier = ?2 AND tx_hash = "
                      "?2 AND amount = 1000000000000000) FROM utxo_set",
                      -1, &st, NULL) == SQLITE_OK, "utxo probe"); OK();
            sqlite3_bind_blob(st, 1, n0, 64, SQLITE_TRANSIENT);
            sqlite3_bind_blob(st, 2, n1, 64, SQLITE_TRANSIENT);
            CHECK(sqlite3_step(st) == SQLITE_ROW, "utxo probe row");
            int64_t n = sqlite3_column_int64(st, 0);
            int64_t s = sqlite3_column_int64(st, 1);
            int64_t h0 = sqlite3_column_int64(st, 2);
            int64_t h1 = sqlite3_column_int64(st, 3);
            sqlite3_finalize(st);
            CHECK(n == 2 && s == (int64_t)4000000000000000ULL &&
                  h0 == 1 && h1 == 1,
                  "the joiner re-derived exactly the two genesis outputs "
                  "(identity, tx_hash, amount)");
            OK();
        }

        uint8_t *jb = NULL; size_t jlen = 0;
        CHECK(nodus_witness_v2_bundle_get(jw, &jb, &jlen) == 0,
              "joiner has its own v3 bundle"); OK();
        CHECK(jlen == blen && memcmp(jb, bundle, blen) == 0,
              "joiner's v3 bundle byte-equals the received one"); OK();
        free(jb);

        sqlite3_close(jw->db);
        free(jw);
        rmrf(jdir);
    }

    /* ── joiner: WRONG pin (a byte flipped in the real chain id) ──────── */
    {
        char jdir[128];
        CHECK(v3_mkdir_tmp(jdir, "badpin") == 0, "joiner tmpdir"); OK();
        nodus_witness_t *jw = v3_open_fresh(jdir, 0xAB);
        CHECK(jw != NULL, "joiner db"); OK();

        uint8_t wrong[NODUS_V2_GEN_CHAIN_ID_LEN];
        memcpy(wrong, src_chain32, sizeof(wrong));
        wrong[0] ^= 0xFF;
        CHECK(nodus_witness_v2_bundle_apply(jw, bundle, blen, wrong) != 0,
              "v3 wrong pin REJECTS"); OK();
        /* This proves no genesis DOCUMENT was stored — adoption did not
         * complete. It does NOT prove `jw`'s scratch database is
         * byte-unchanged (a whole-database comparison is not made here);
         * since Z-07 the pin precheck runs before any database write, so
         * it is expected to be, but this CHECK does not show it (see
         * this file's header, HOW IT CAN LIE). "Zero trace" in the
         * message below is the production JOINER's guarantee
         * (join_scratch_clear discards this whole directory), which
         * this test does not exercise. */
        CHECK(v3_has_doc(jw) == 0,
              "wrong pin left NO readable document (zero trace)"); OK();

        sqlite3_close(jw->db);
        free(jw);
        rmrf(jdir);
    }

    /* ── joiner: a TAMPERED replanted table, CORRECT pin. The document
     * is untouched and still hashes to `pin` (chain_id passes); what
     * genesis_cmt actually computes from the REPLANTED tables no longer
     * matches the document's claimed app_hash. Proves the LEDGER-BINDING
     * check specifically (bundle.h's "what pin binds" note) — a
     * self-consistent document is not enough.
     *
     * THE TAMPER, byte-precise: flip one byte of validator[0]'s
     * self_stake field. Located by `find_bytes` (a plain byte-search
     * helper — memmem() is a GNU extension this tree's tests must not
     * depend on) on the validator's own pubkey bytes (the fixture
     * generated that key, so they are known) rather than a guessed
     * absolute offset, because the manifest's encoded length is not a
     * fixed constant this test wants to hand-compute. The ROW LAYOUT is
     * nodus_witness_v2_bundle.c's
     * serialize_table over the validators table's OWN schema order
     * (nodus_witness.c:168-171: pubkey_hash BLOB, pubkey BLOB,
     * self_stake INTEGER — in that order, SELECT * emits columns in
     * schema order). Each column is encoded `type(1B) ‖ value`
     * (serialize_table's switch), so immediately after the pubkey
     * BLOB's own bytes end comes ONE byte — self_stake's own type tag,
     * asserted to read 1 (SQLITE_INTEGER) below — and then its 8-byte
     * big-endian value. Flipping the value's high-order byte changes
     * the stored self_stake by a large amount without touching any
     * length or type field the table decoder parses, so the row still
     * decodes as a normal, syntactically valid row with a different
     * amount. */
    {
        char jdir[128];
        CHECK(v3_mkdir_tmp(jdir, "tamper") == 0, "joiner tmpdir"); OK();
        nodus_witness_t *jw = v3_open_fresh(jdir, 0xAD);
        CHECK(jw != NULL, "joiner db"); OK();

        uint8_t *tampered = malloc(blen);
        CHECK(tampered != NULL, "alloc tampered"); OK();
        memcpy(tampered, bundle, blen);

        const uint8_t *pk = src_cfg.cfg->validators[0].pubkey;
        const uint8_t *found = find_bytes(tampered, blen, pk,
                                          DNAC_PUBKEY_SIZE);
        CHECK(found != NULL,
              "validator[0]'s pubkey bytes found in the bundle"); OK();
        size_t pubkey_off     = (size_t)(found - tampered);
        size_t stake_type_off = pubkey_off + DNAC_PUBKEY_SIZE;
        size_t stake_val_off  = stake_type_off + 1;
        CHECK(stake_type_off < blen && tampered[stake_type_off] == 1,
              "the byte immediately after the pubkey is self_stake's "
              "own SQLITE_INTEGER type tag — the row layout assumption "
              "above holds"); OK();
        CHECK(stake_val_off + 8 <= blen, "the 8-byte stake value fits");
        OK();
        tampered[stake_val_off] ^= 0xFF;

        CHECK(nodus_witness_v2_bundle_apply(jw, tampered, blen, src_chain32)
                  != 0,
              "tampered validator stake + correct pin REJECTS (ledger "
              "binding, not just the document)"); OK();
        /* NOT v3_has_doc here: the pin precheck (document self-hash vs
         * pin) PASSES for this tamper — only the carried table differs.
         * Since Z-07 the joiner derives its own tables and the tamper is
         * caught by the byte comparison of the two serialized frames,
         * AFTER the derivation, genesis_cmt and the document store have
         * run: the "not fully atomic, caller discards the scratch DB"
         * contract (bundle.c's own comment) still applies. What DID NOT
         * happen is the final adoption: the bundle row is stored only
         * after every check in bundle_apply passes, so no bundle row
         * exists on the rejected handle. */
        {
            uint8_t *b3 = NULL; size_t b3len = 0;
            CHECK(nodus_witness_v2_bundle_get(jw, &b3, &b3len) == 1,
                  "tampered apply did not reach adoption — no bundle "
                  "row on the rejected handle"); OK();
        }
        free(tampered);

        sqlite3_close(jw->db);
        free(jw);
        rmrf(jdir);
    }

    /* ── W-A: a TAMPERED `v2_treasury` row, CORRECT pin. The treasury is
     * a leg of the SYSTEM payload root the manifest commits and of the
     * SYSTEM state root inside app_hash, so a joiner that replants a
     * different pool balance must NOT adopt. Located byte-precisely: the
     * table's name bytes, then (serialize_table's layout) row_count u32 ‖
     * col_count u16 ‖ row 0 = type(1) ‖ pool_id(8) ‖ type(1) ‖
     * balance(8); every structural byte is ASSERTED before the flip, and
     * the flip is the balance's LOW byte, so the row stays a valid
     * non-negative INTEGER and only the ledger binding can refuse it.
     * KILLED BY: dropping `v2_treasury` from BUNDLE_TABLES (the joiner
     * then derives from an empty table and the correct bundle stops
     * adopting — the first joiner case) or dropping treasury_root from
     * the SYSTEM compositions (this tamper then adopts). */
    {
        char jdir[128];
        CHECK(v3_mkdir_tmp(jdir, "trtamper") == 0, "joiner tmpdir"); OK();
        nodus_witness_t *jw = v3_open_fresh(jdir, 0xAE);
        CHECK(jw != NULL, "joiner db"); OK();

        uint8_t *tampered = malloc(blen);
        CHECK(tampered != NULL, "alloc tampered"); OK();
        memcpy(tampered, bundle, blen);

        static const char tname[] = "v2_treasury";
        const size_t tnl = sizeof(tname) - 1;
        const uint8_t *found = find_bytes(tampered, blen,
                                          (const uint8_t *)tname, tnl);
        CHECK(found != NULL && found >= tampered + 2,
              "the v2_treasury table name is in the bundle"); OK();
        size_t o = (size_t)(found - tampered);
        CHECK(tampered[o - 2] == 0 && tampered[o - 1] == (uint8_t)tnl,
              "its u16 name_len precedes it"); OK();
        o += tnl;
        CHECK(o + 4 + 2 + 1 + 8 + 1 + 8 <= blen, "row 0 fits"); OK();
        CHECK(tampered[o] == 0 && tampered[o + 1] == 0 &&
              tampered[o + 2] == 0 &&
              tampered[o + 3] == (uint8_t)NODUS_V2_GEN_TREASURY_POOLS,
              "row_count reads 9"); OK();
        o += 4;
        CHECK(tampered[o] == 0 && tampered[o + 1] == 2,
              "col_count reads 2 (pool_id, balance)"); OK();
        o += 2;
        CHECK(tampered[o] == 1 && tampered[o + 8] == 1,
              "row 0 col 0 is an INTEGER holding pool_id 1"); OK();
        o += 9;
        CHECK(tampered[o] == 1, "row 0 col 1 is an INTEGER (balance)"); OK();
        o += 1;
        tampered[o + 7] ^= 0x01;              /* the balance's low byte */

        CHECK(nodus_witness_v2_bundle_apply(jw, tampered, blen, src_chain32)
                  != 0,
              "tampered treasury balance + correct pin REJECTS"); OK();
        {
            uint8_t *b3 = NULL; size_t b3len = 0;
            CHECK(nodus_witness_v2_bundle_get(jw, &b3, &b3len) == 1,
                  "the treasury-tampered apply did not reach adoption");
            OK();
        }
        free(tampered);
        sqlite3_close(jw->db);
        free(jw);
        rmrf(jdir);
    }

    /* ── right pin, WRONG (foreign) bundle: the PIN is the authority.
     * A second source with a DIFFERENT validator/allocation salt derives
     * a PROVABLY DIFFERENT chain id; its bundle against the FIRST
     * chain's pin must reject, and the SAME bundle against its OWN pin
     * must adopt — proving the reject was the pin/document check, not a
     * broken bundle. ─────────────────────────────────────────────────── */
    {
        v3cfgbox_t src2_cfg;
        CHECK(v3cfg_make(&src2_cfg, 0x40) == 0, "v3 source2 config"); OK();
        char src2_dir[128];
        CHECK(v3_mkdir_tmp(src2_dir, "src2") == 0, "src2 tmpdir"); OK();
        uint8_t src2_chain32[NODUS_V2_GEN_CHAIN_ID_LEN];
        CHECK(nodus_witness_v2_gen_derive_v3(src2_dir, src2_cfg.cfg,
                                             src2_chain32) == 0,
              "derive v3 source2"); OK();
        CHECK(memcmp(src2_chain32, src_chain32, NODUS_V2_GEN_CHAIN_ID_LEN)
                  != 0, "the two sources DERIVE DIFFERENT chain ids"); OK();

        nodus_witness_t *src2_w = v3_open_readonly(src2_dir);
        CHECK(src2_w != NULL, "open v3 source2 read-only"); OK();
        uint8_t *b2 = NULL; size_t b2len = 0;
        CHECK(nodus_witness_v2_bundle_get(src2_w, &b2, &b2len) == 0 && b2,
              "src2 bundle bytes"); OK();

        char jdir[128];
        CHECK(v3_mkdir_tmp(jdir, "foreign") == 0, "joiner tmpdir"); OK();
        nodus_witness_t *jw = v3_open_fresh(jdir, 0xAC);
        CHECK(jw != NULL, "joiner db"); OK();

        CHECK(nodus_witness_v2_bundle_apply(jw, b2, b2len, src_chain32) != 0,
              "foreign v3 bundle + our pin REJECTS (pin is authority)");
        OK();
        /* Same caveat as the wrong-pin case above: proves NO DOCUMENT was
         * stored, not a whole-database comparison. The very next line
         * reuses this same `jw` handle successfully, which works because
         * the pin precheck refused the foreign document BEFORE any
         * database write (Z-07), so nothing of it stands in the way of
         * the second apply. */
        CHECK(v3_has_doc(jw) == 0,
              "foreign bundle left NO readable document (zero trace)"); OK();
        CHECK(nodus_witness_v2_bundle_apply(jw, b2, b2len, src2_chain32)
                  == 0, "foreign v3 bundle + its own pin ADOPTS"); OK();

        free(b2);
        sqlite3_close(src2_w->db);
        free(src2_w);
        sqlite3_close(jw->db);
        free(jw);
        rmrf(jdir);
        rmrf(src2_dir);
        v3cfg_free(&src2_cfg);
    }

    free(bundle);
    sqlite3_close(src_w->db);
    free(src_w);
    rmrf(src_dir);
    v3cfg_free(&src_cfg);
    printf("test_v3_bundle: ALL CHECKS PASSED\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * HF-11 package P1 / BUGS.md Z-07 — THE JOINER DERIVES; THE BUNDLE ONLY
 * TRANSPORTS THE DOCUMENT.
 *
 * WHAT IT PROVES. A joiner re-derives the six bundle tables and the
 * genesis manifest from the pin-checked document with the producer's own
 * seeder (nodus_witness_v2_gen_seed_from_doc) and refuses a bundle whose
 * carried tables or manifest differ from what it derived. The test flips
 * ONE thing at a time in an otherwise honest v5 bundle (document and pin
 * untouched, so the pin check and the document hash pass):
 *   1. validator_stats row 0, `value`           (reaches no committed root)
 *   2. chain_config_history row 0, created_at_unix
 *   3. supply_tracking row 0, last_tx_hash      (provenance column)
 *   4. one ADDED delegations row                (table is empty at genesis)
 *   5. the genesis manifest's last byte
 * and requires the apply to be REFUSED and no bundle row to be persisted.
 * Positive: the honest bundle is adopted, EVERY table of the joiner's
 * database digests equal to the producer's, and the joiner's re-serialized
 * bundle byte-equals the received one.
 *
 * EXPECTED ON THE UNFIXED CODE (the orchestrator's red run; PREDICTION
 * from reading bundle_apply, not an observation): cases 1-4 are ACCEPTED,
 * because the unfixed apply plants the carried rows and compares only
 * chain_id == pin and app_hash == computed root, and those columns reach
 * no root. Case 5 is probably already refused (the manifest is an input
 * of genesis_cmt) and is a control that the harness can refuse at all.
 * The positive case passes on the unfixed code except the per-table
 * digest, which also passes there for an honest bundle — it is a
 * regression guard, not a red case.
 *
 * FLAGS vs ENVIRONMENT. No compile flag and no STAGEF_* / NODUS_FAULT_*
 * variable is read; the constants are the build's (DNAC_EPOCH_LENGTH,
 * DNAC_BLOCKS_PER_YEAR are copied into the fixture document).
 * WHAT IT LEAVES BEHIND. Each case makes a /tmp/test_v2_bundle_v3_*
 * directory and removes it with rmrf on the success path; a failed CHECK
 * returns early and leaves its directory.
 * HOW IT CAN FALSELY PASS. A refusal for a reason other than the new
 * equality check (a wrong pin, a malformed frame, a bad document) would
 * satisfy "REFUSED". Guards: the pin is the producer's real chain id, the
 * document bytes are untouched, bundle_scan() re-parses every tampered
 * frame to its exact end, and the same joiner recipe adopts the honest
 * bundle in the positive case. What a guard cannot show is WHICH check
 * refused; that is the log line of the equality check. A tamper that
 * changed nothing would also "pass" only if apply refused the honest
 * frame, so each tamper asserts the bytes differ.
 * ══════════════════════════════════════════════════════════════════ */

#define Z07_MAXT 8
typedef struct {
    char     name[48];
    uint32_t nrows;
    uint16_t ncols;
    size_t   nrows_off;               /* offset of the u32 row_count     */
    size_t   data_off, data_end;      /* the row cells                   */
} z07_tbl_t;
typedef struct {
    size_t    man_off, man_len;
    z07_tbl_t t[Z07_MAXT];
    unsigned  nt;
    size_t    doc_off, doc_len;
} z07_scan_t;

static uint32_t z07_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

/* One cell: type u8 ‖ value (INT 8 B; TEXT/BLOB u32 len ‖ bytes; NULL
 * nothing) — the frame's cell encoding (nodus_witness_v2_bundle.h). */
static int z07_cell(const uint8_t *b, size_t len, size_t *off, uint8_t *ty,
                    size_t *voff, size_t *vlen) {
    if (*off >= len) return -1;
    uint8_t t = b[(*off)++];
    if (ty) *ty = t;
    switch (t) {
    case 0: *voff = *off; *vlen = 0; return 0;
    case 1:
        if (len - *off < 8) return -1;
        *voff = *off; *vlen = 8; *off += 8; return 0;
    case 2:
    case 3: {
        if (len - *off < 4) return -1;
        uint32_t l = z07_be32(b + *off);
        *off += 4;
        if (l > len - *off) return -1;
        *voff = *off; *vlen = l; *off += l; return 0;
    }
    default: return -1;
    }
}

/* Parse a whole v5 frame; 0 only when it is consumed EXACTLY. */
static int z07_scan(const uint8_t *b, size_t len, z07_scan_t *s) {
    memset(s, 0, sizeof(*s));
    size_t off = NODUS_V2_GBUNDLE_MAGIC_LEN;
    if (len < off + 4) return -1;
    uint32_t ml = z07_be32(b + off);
    off += 4;
    if (ml == 0 || ml > len - off) return -1;
    s->man_off = off; s->man_len = ml; off += ml;
    if (len - off < 4) return -1;
    uint32_t nt = z07_be32(b + off);
    off += 4;
    if (nt == 0 || nt > Z07_MAXT) return -1;
    for (uint32_t i = 0; i < nt; i++) {
        z07_tbl_t *t = &s->t[i];
        if (len - off < 2) return -1;
        size_t nl = ((size_t)b[off] << 8) | b[off + 1];
        off += 2;
        if (nl == 0 || nl >= sizeof(t->name) || nl > len - off) return -1;
        memcpy(t->name, b + off, nl);
        t->name[nl] = '\0';
        off += nl;
        if (len - off < 6) return -1;
        t->nrows_off = off;
        t->nrows = z07_be32(b + off);
        t->ncols = (uint16_t)(((unsigned)b[off + 4] << 8) | b[off + 5]);
        off += 6;
        t->data_off = off;
        for (uint32_t r = 0; r < t->nrows; r++)
            for (uint16_t c = 0; c < t->ncols; c++) {
                uint8_t ty; size_t vo, vl;
                if (z07_cell(b, len, &off, &ty, &vo, &vl) != 0) return -1;
            }
        t->data_end = off;
    }
    s->nt = nt;
    if (len - off < 4) return -1;
    uint32_t dl = z07_be32(b + off);
    off += 4;
    if (dl == 0 || dl > len - off) return -1;
    s->doc_off = off; s->doc_len = dl; off += dl;
    return off == len ? 0 : -1;
}

static const z07_tbl_t *z07_find(const z07_scan_t *s, const char *name) {
    for (unsigned i = 0; i < s->nt; i++)
        if (strcmp(s->t[i].name, name) == 0) return &s->t[i];
    return NULL;
}

/* A copy of the frame with the LAST byte of cell (table,row,col)'s value
 * flipped (an INTEGER's low byte; a TEXT/BLOB's last byte) — the lengths
 * and type tags stay untouched, so the frame still parses. */
static uint8_t *z07_flip_cell(const uint8_t *b, size_t len, const char *table,
                              uint32_t row, uint16_t col) {
    z07_scan_t s;
    if (z07_scan(b, len, &s) != 0) return NULL;
    const z07_tbl_t *t = z07_find(&s, table);
    if (!t || row >= t->nrows || col >= t->ncols) return NULL;
    size_t off = t->data_off;
    size_t vo = 0, vl = 0;
    for (uint32_t r = 0; r <= row; r++)
        for (uint16_t c = 0; c < t->ncols; c++) {
            uint8_t ty;
            if (z07_cell(b, len, &off, &ty, &vo, &vl) != 0) return NULL;
            if (r == row && c == col) {
                if (vl == 0) return NULL;
                uint8_t *copy = malloc(len);
                if (!copy) return NULL;
                memcpy(copy, b, len);
                copy[vo + vl - 1] ^= 0x01;
                return copy;
            }
        }
    return NULL;
}

/* A copy of the frame with ONE extra `delegations` row (the table is
 * empty at genesis): 4 BLOB columns (64 B) then 2 INTEGER columns. */
static uint8_t *z07_add_delegation(const uint8_t *b, size_t len,
                                   size_t *out_len) {
    z07_scan_t s;
    if (z07_scan(b, len, &s) != 0) return NULL;
    const z07_tbl_t *t = z07_find(&s, "delegations");
    if (!t || t->ncols != 6) return NULL;
    uint8_t row[4 * (1 + 4 + 64) + 2 * (1 + 8)];
    size_t o = 0;
    for (int c = 0; c < 4; c++) {
        row[o++] = 3;
        row[o++] = 0; row[o++] = 0; row[o++] = 0; row[o++] = 64;
        memset(row + o, 0x60 + c, 64);
        o += 64;
    }
    for (int c = 0; c < 2; c++) {
        row[o++] = 1;
        memset(row + o, 0, 8);
        row[o + 7] = (uint8_t)(c + 1);
        o += 8;
    }
    uint8_t *out = malloc(len + o);
    if (!out) return NULL;
    memcpy(out, b, t->data_end);
    memcpy(out + t->data_end, row, o);
    memcpy(out + t->data_end + o, b + t->data_end, len - t->data_end);
    uint32_t n = t->nrows + 1;
    out[t->nrows_off]     = (uint8_t)(n >> 24);
    out[t->nrows_off + 1] = (uint8_t)(n >> 16);
    out[t->nrows_off + 2] = (uint8_t)(n >> 8);
    out[t->nrows_off + 3] = (uint8_t)n;
    *out_len = len + o;
    return out;
}

/* A copy of the frame with the manifest's last byte flipped. */
static uint8_t *z07_flip_manifest(const uint8_t *b, size_t len) {
    z07_scan_t s;
    if (z07_scan(b, len, &s) != 0) return NULL;
    uint8_t *copy = malloc(len);
    if (!copy) return NULL;
    memcpy(copy, b, len);
    copy[s.man_off + s.man_len - 1] ^= 0x01;
    return copy;
}

/* The production joiner's scratch recipe (nodus_witness_v2_join.c
 * join_adopt): create_chain_db under `prov16`, v2_successor, schema
 * ladder, chain_config table. */
static nodus_witness_t *z07_joiner(const char *dir, const uint8_t prov16[16]) {
    nodus_witness_t *w = calloc(1, sizeof(*w));
    if (!w) return NULL;
    w->cached_committee_epoch_start = UINT64_MAX;
    snprintf(w->data_path, sizeof(w->data_path), "%s", dir);
    if (nodus_witness_create_chain_db(w, prov16) != 0) { free(w); return NULL; }
    w->v2_successor = 1;
    if (nodus_witness_db_migrate_v2s20(w) != 0 ||
        nodus_chain_config_db_migrate(w) != 0) {
        sqlite3_close(w->db);
        free(w);
        return NULL;
    }
    return w;
}

static void z07_joiner_close(nodus_witness_t *w, const char *dir) {
    if (w) {
        if (w->db) sqlite3_close(w->db);
        free(w);
    }
    rmrf(dir);
}

/* Order-insensitive digest of every row of one table (typed columns). */
static int z07_table_digest(nodus_witness_t *w, const char *name,
                            uint8_t out[64], int64_t *nrows) {
    char sql[160];
    snprintf(sql, sizeof(sql), "SELECT * FROM \"%s\"", name);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    uint8_t acc[64];
    memset(acc, 0, sizeof(acc));
    int64_t n = 0;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        size_t cap = 256, used = 0;
        uint8_t *buf = malloc(cap);
        if (!buf) { sqlite3_finalize(st); return -1; }
        for (int c = 0; c < sqlite3_column_count(st); c++) {
            int ty = sqlite3_column_type(st, c);
            const void *p = NULL;
            int l = 0;
            if (ty == SQLITE_BLOB) {
                p = sqlite3_column_blob(st, c);
                l = sqlite3_column_bytes(st, c);
            } else if (ty != SQLITE_NULL) {
                p = sqlite3_column_text(st, c);
                l = sqlite3_column_bytes(st, c);
            }
            if (used + 6 + (size_t)l > cap) {
                while (used + 6 + (size_t)l > cap) cap *= 2;
                uint8_t *nb = realloc(buf, cap);
                if (!nb) { free(buf); sqlite3_finalize(st); return -1; }
                buf = nb;
            }
            buf[used++] = (uint8_t)ty;
            buf[used++] = (uint8_t)((unsigned)l >> 24);
            buf[used++] = (uint8_t)((unsigned)l >> 16);
            buf[used++] = (uint8_t)((unsigned)l >> 8);
            buf[used++] = (uint8_t)l;
            if (l > 0) { memcpy(buf + used, p, (size_t)l); used += (size_t)l; }
        }
        uint8_t h[64];
        int hrc = qgp_sha3_512(buf, used, h);
        free(buf);
        if (hrc != 0) { sqlite3_finalize(st); return -1; }
        for (int i = 0; i < 64; i++) acc[i] ^= h[i];
        n++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    memcpy(out, acc, 64);
    *nrows = n;
    return 0;
}

/* Every table of `a` has an equal table in `b` and the table sets match.
 * Prints the first differing table name. */
static int z07_all_tables_equal(nodus_witness_t *a, nodus_witness_t *b) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(a->db,
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name", -1, &st, NULL)
        != SQLITE_OK) return -1;
    int bad = 0, n = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *nm = (const char *)sqlite3_column_text(st, 0);
        uint8_t da[64], db[64];
        int64_t na = 0, nb = 0;
        n++;
        if (z07_table_digest(a, nm, da, &na) != 0 ||
            z07_table_digest(b, nm, db, &nb) != 0 || na != nb ||
            memcmp(da, db, 64) != 0) {
            fprintf(stderr, "    table differs between producer and "
                    "joiner: %s (%lld vs %lld rows)\n", nm,
                    (long long)na, (long long)nb);
            bad = 1;
        }
    }
    sqlite3_finalize(st);
    int64_t cb = -1;
    {
        sqlite3_stmt *q = NULL;
        if (sqlite3_prepare_v2(b->db,
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'", -1, &q, NULL) == SQLITE_OK &&
            sqlite3_step(q) == SQLITE_ROW)
            cb = sqlite3_column_int64(q, 0);
        sqlite3_finalize(q);
    }
    if (cb != n) {
        fprintf(stderr, "    table count differs: producer %d joiner %lld\n",
                n, (long long)cb);
        bad = 1;
    }
    return bad ? -1 : 0;
}

static int g_z07_accepted = 0;       /* tampered frames apply() adopted */

/* One refusal case: apply `tb` (a tampered frame) with the producer's
 * real pin on a fresh joiner; REFUSED and nothing persisted. A frame that
 * is ACCEPTED is counted in g_z07_accepted, not returned on. Returns
 * non-zero only for a harness fault. */
static int z07_refused(const char *label, const uint8_t *tb, size_t tlen,
                       const uint8_t *orig, size_t olen,
                       const uint8_t pin[32], const uint8_t prov16[16],
                       const char *tag) {
    z07_scan_t s;
    CHECK(tb != NULL, label); OK();
    CHECK(z07_scan(tb, tlen, &s) == 0,
          "the tampered frame still parses to its exact end"); OK();
    CHECK(tlen != olen || memcmp(tb, orig, olen) != 0,
          "the tamper changed the frame"); OK();
    char dir[128];
    CHECK(v3_mkdir_tmp(dir, tag) == 0, "joiner tmpdir"); OK();
    nodus_witness_t *jw = z07_joiner(dir, prov16);
    CHECK(jw != NULL, "joiner db"); OK();
    int rc = nodus_witness_v2_bundle_apply(jw, tb, tlen, pin);
    fprintf(stderr, "    %s: apply rc=%d -> %s\n", label, rc,
            rc != 0 ? "REFUSED" : "ACCEPTED (a defect: must be refused)");
    if (rc == 0) {
        /* Counted, not returned on: every case runs and prints its own
         * verdict, so one run shows which tampers the code accepts. The
         * test fails once, after the last case. */
        g_z07_accepted++;
    } else {
        uint8_t *b3 = NULL; size_t b3len = 0;
        CHECK(nodus_witness_v2_bundle_get(jw, &b3, &b3len) == 1,
              "the refused apply persisted no bundle row"); OK();
    }
    z07_joiner_close(jw, dir);
    return 0;
}

static int test_hf11_z07(void) {
    printf("HF-11 Z-07 — the joiner derives the tables; a carried table "
           "or manifest that differs is refused\n");

    v3cfgbox_t cfg;
    CHECK(v3cfg_make(&cfg, 0x00) == 0, "z07 source config"); OK();
    char sdir[128];
    CHECK(v3_mkdir_tmp(sdir, "z07src") == 0, "z07 src tmpdir"); OK();
    uint8_t chain32[NODUS_V2_GEN_CHAIN_ID_LEN];
    CHECK(nodus_witness_v2_gen_derive_v3(sdir, cfg.cfg, chain32) == 0,
          "z07 derive source"); OK();
    nodus_witness_t *src = v3_open_readonly(sdir);
    CHECK(src != NULL, "z07 open source"); OK();
    uint8_t *bundle = NULL;
    size_t blen = 0;
    CHECK(nodus_witness_v2_bundle_get(src, &bundle, &blen) == 0 && bundle,
          "z07 source bundle"); OK();

    /* the producer's provisional file name id (derive_v3 step 4), so the
     * whole-database comparison sees the same create_chain_db seed */
    uint8_t sc[NODUS_V2_GEN_SRCCOMMIT_LEN], full[64], prov16[16];
    CHECK(nodus_witness_v2_gen_v3_source_commit(cfg.cfg, sc) == 0 &&
          qgp_sha3_512(sc, sizeof(sc), full) == 0, "z07 source commit");
    OK();
    memcpy(prov16, full, 16);

    /* the honest frame must scan, and the tables the cases touch must have
     * a row to touch (a vacuous tamper would prove nothing) */
    z07_scan_t sc0;
    CHECK(z07_scan(bundle, blen, &sc0) == 0, "honest frame scans"); OK();
    CHECK(sc0.nt == 6, "six tables"); OK();
    {
        const z07_tbl_t *tv = z07_find(&sc0, "validator_stats");
        const z07_tbl_t *tc = z07_find(&sc0, "chain_config_history");
        const z07_tbl_t *ts = z07_find(&sc0, "supply_tracking");
        const z07_tbl_t *td = z07_find(&sc0, "delegations");
        CHECK(tv && tv->nrows > 0 && tv->ncols == 2, "validator_stats row");
        CHECK(tc && tc->nrows > 0 && tc->ncols >= 7,
              "chain_config_history row (created_at_unix is column 6)");
        CHECK(ts && ts->nrows > 0 && ts->ncols >= 6,
              "supply_tracking row (last_tx_hash is column 5)");
        CHECK(td && td->nrows == 0, "delegations is empty at genesis");
        OK();
    }

    /* ── positive: the honest frame joins; every table equals the
     * producer's; the joiner's own bundle byte-equals the received one ── */
    {
        char dir[128];
        CHECK(v3_mkdir_tmp(dir, "z07ok") == 0, "joiner tmpdir"); OK();
        nodus_witness_t *jw = z07_joiner(dir, prov16);
        CHECK(jw != NULL, "joiner db"); OK();
        CHECK(nodus_witness_v2_bundle_apply(jw, bundle, blen, chain32) == 0,
              "honest v5 bundle + real pin ADOPTS"); OK();
        CHECK(z07_all_tables_equal(src, jw) == 0,
              "every table of the joiner digests equal to the producer's");
        OK();
        uint8_t *jb = NULL; size_t jlen = 0;
        CHECK(nodus_witness_v2_bundle_get(jw, &jb, &jlen) == 0 &&
              jlen == blen && memcmp(jb, bundle, blen) == 0,
              "the joiner's re-serialized bundle byte-equals the received "
              "one"); OK();
        free(jb);
        z07_joiner_close(jw, dir);
    }

    /* ── negative: one change each, correct pin, untouched document ─── */
    uint8_t *tb;
    size_t tl;
    tb = z07_flip_cell(bundle, blen, "validator_stats", 0, 1);
    if (z07_refused("altered validator_stats.value", tb, blen, bundle, blen,
                    chain32, prov16, "z07vs") != 0) return 1;
    free(tb);
    tb = z07_flip_cell(bundle, blen, "chain_config_history", 0, 6);
    if (z07_refused("altered chain_config_history.created_at_unix", tb, blen,
                    bundle, blen, chain32, prov16, "z07cc") != 0) return 1;
    free(tb);
    tb = z07_flip_cell(bundle, blen, "supply_tracking", 0, 5);
    if (z07_refused("altered supply_tracking.last_tx_hash", tb, blen, bundle,
                    blen, chain32, prov16, "z07st") != 0) return 1;
    free(tb);
    tl = 0;
    tb = z07_add_delegation(bundle, blen, &tl);
    if (z07_refused("an added delegations row", tb, tl, bundle, blen, chain32,
                    prov16, "z07dl") != 0) return 1;
    free(tb);
    tb = z07_flip_manifest(bundle, blen);
    if (z07_refused("altered genesis manifest", tb, blen, bundle, blen,
                    chain32, prov16, "z07mf") != 0) return 1;
    free(tb);

    CHECK(g_z07_accepted == 0,
          "every tampered bundle was REFUSED (see the per-case verdicts "
          "above for the ones that were adopted)"); OK();

    free(bundle);
    sqlite3_close(src->db);
    free(src);
    rmrf(sdir);
    v3cfg_free(&cfg);
    printf("test_hf11_z07: ALL CHECKS PASSED\n");
    return 0;
}

#ifdef NODUS_EVM_ENABLED
/* ════════════════════════════════════════════════════════════════════
 * Mainnet genesis WP-1, plan §7 T-8 — the JOINER'S PIN PRECHECK refuses a
 * version-7 document whose closure values (pins, switch literals) differ
 * from this binary's compiled ones.
 *
 * HOW. The encoder cannot emit such a document (gen_plan_build refuses
 * it), so it is built by raw-byte mutation of a VALID version-7 document
 * and spliced over the document tail of a real bundle (the tail is
 * `doc_len u32 BE ‖ doc`; nothing before the precheck cross-checks the
 * document with the manifest or the tables — bundle.c walks them only
 * structurally). With app_hash and chain_id zero, a version-7 chain id is
 * SHA3-512(document bytes)[0..31], so the test computes the mutated
 * document's SELF-CONSISTENT pin itself: a refusal below is therefore NOT a
 * pin mismatch.
 *
 * WHAT IT PROVES. (a) at function level — the mutated bytes DECODE, but
 * nodus_witness_v2_gen_chain_id (the precheck's own call) refuses them,
 * while the unmutated document decodes and its chain id equals the
 * test-computed hash; (b) the bundle apply refuses the spliced bundle and
 * leaves the joiner's whole database digest unchanged (the precheck runs
 * before any write).
 *
 * WHAT IT DOES NOT PROVE. That a closure-correct version-7 bundle ADOPTS:
 * the late-born derivation exists since WP-2, and its positive control —
 * a producer's bundle adopted by a joiner, byte for byte, with the wrong
 * app_hash and the wrong pin refused — is test_genesis_born (T-3, T-8), not
 * this test.
 * ════════════════════════════════════════════════════════════════════ */

static void be32_put(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

/* `bundle` with its document tail replaced by `doc`. malloc'd, or NULL. */
static uint8_t *splice_doc(const uint8_t *bundle, size_t blen,
                           size_t old_doc_len, const uint8_t *doc,
                           size_t doc_len, size_t *out_len) {
    const size_t keep = blen - old_doc_len - 4;
    uint8_t *o = malloc(keep + 4 + doc_len);
    if (!o) return NULL;
    memcpy(o, bundle, keep);
    be32_put(o + keep, (uint32_t)doc_len);
    memcpy(o + keep + 4, doc, doc_len);
    *out_len = keep + 4 + doc_len;
    return o;
}

static int test_v7_pin_precheck(void) {
    printf("Mainnet genesis WP-1 (T-8) — the joiner's pin precheck refuses "
           "a version-7 closure mismatch\n");

    /* a real source chain and its real bundle (the carrier of the frame) */
    v3cfgbox_t scfg;
    CHECK(v3cfg_make(&scfg, 0x00) == 0, "v7 carrier config"); OK();
    char sdir[128];
    CHECK(v3_mkdir_tmp(sdir, "v7src") == 0, "v7 src tmpdir"); OK();
    uint8_t chain32[NODUS_V2_GEN_CHAIN_ID_LEN];
    CHECK(nodus_witness_v2_gen_derive_v3(sdir, scfg.cfg, chain32) == 0,
          "v7 carrier derives (version 5)"); OK();
    nodus_witness_t *src = v3_open_readonly(sdir);
    CHECK(src != NULL, "open the carrier"); OK();
    uint8_t *bundle = NULL;
    size_t blen = 0;
    CHECK(nodus_witness_v2_bundle_get(src, &bundle, &blen) == 0 && bundle,
          "the carrier's bundle"); OK();

    /* the carried document's length, and proof that the tail really is
     * `doc_len ‖ doc` (so the splice replaces exactly the document) */
    size_t old_len = 0;
    {
        nodus_v2_gen_config_t *sc = calloc(1, sizeof(*sc));
        nodus_v2_gen_alloc_t *sal = NULL;
        uint8_t *sdoc = NULL;
        CHECK(sc != NULL && nodus_witness_v2_gen_stored_doc(src, sc, &sal)
                                == 0, "the carrier's stored document"); OK();
        CHECK(nodus_witness_v2_gen_v3_encode(sc, &sdoc, &old_len) == 0,
              "re-encode"); OK();
        CHECK(old_len + 4 < blen &&
              memcmp(bundle + blen - old_len, sdoc, old_len) == 0 &&
              bundle[blen - old_len - 4] == (uint8_t)(old_len >> 24) &&
              bundle[blen - old_len - 3] == (uint8_t)(old_len >> 16) &&
              bundle[blen - old_len - 2] == (uint8_t)(old_len >> 8) &&
              bundle[blen - old_len - 1] == (uint8_t)old_len,
              "the bundle ends with doc_len u32 BE ‖ the document"); OK();
        free(sdoc);
        free(sal);
        free(sc);
    }

    /* a VALID version-7 document over the same composition (the v5
     * fixture, which carries two genesis outputs), and its mutation */
    v3cfgbox_t vb;
    CHECK(v3cfg_make(&vb, 0x00) == 0, "v7 document config"); OK();
    {
        nodus_v2_gen_config_t *c = vb.cfg;
        c->config_version   = NODUS_V2_GEN_CONFIG_VERSION_V7;
        c->birth_generation = NODUS_RT_GEN_GOV;
        for (uint16_t k = 0; k < c->n_validators; k++)
            memset(c->validators[k].owner, 0x41 + k, 64);
        c->consensus_params.evidence.max_age_num_blocks =
            (int64_t)DNAC_HF10_MAX_AGE_BLOCKS;
        c->consensus_params.evidence.max_age_duration_ns =
            (int64_t)DNAC_HF10_MAX_AGE_DURATION_NS;
        CHECK(nodus_witness_v2_gen_v7_fill_closure(c) == 0 &&
              nodus_witness_v2_gen_v3_fill_comet_rows(c) == 0,
              "the version-7 document is valid"); OK();
    }
    uint8_t *good = NULL;
    size_t glen = 0;
    CHECK(nodus_witness_v2_gen_v3_encode(vb.cfg, &good, &glen) == 0,
          "encode the valid version-7 document"); OK();
    uint8_t *bad = malloc(glen);
    CHECK(bad != NULL, "alloc"); OK();
    memcpy(bad, good, glen);
    {
        /* the last byte of the param-18 (D4) switch literal: the
         * extension is the document's tail, 427 bytes; the 12th of 21
         * rows starts 238 + 11 x 9 bytes in and holds id ‖ value */
        const size_t ext = glen - 427;
        CHECK(bad[ext + 238 + 11 * 9] == 18, "the byte offset names row 18");
        OK();
        bad[ext + 238 + 11 * 9 + 8] ^= 0x01;
    }

    /* (a) function level: the precheck's own two calls */
    {
        uint8_t h[64], want[32], id[32];
        nodus_v2_gen_config_t *rt = calloc(1, sizeof(*rt));
        nodus_v2_gen_alloc_t *al = NULL;
        CHECK(rt != NULL, "alloc"); OK();

        CHECK(qgp_sha3_512(good, glen, h) == 0, "digest"); OK();
        memcpy(want, h, 32);
        CHECK(nodus_witness_v2_gen_v3_decode(good, glen, rt, &al) == 0 &&
              nodus_witness_v2_gen_chain_id(rt, id) == 0 &&
              memcmp(id, want, 32) == 0,
              "the valid document decodes and its chain id equals "
              "SHA3-512(its bytes)[0..31] (app_hash and chain_id are zero)");
        OK();
        free(al); al = NULL;
        memset(rt, 0, sizeof(*rt));
        CHECK(nodus_witness_v2_gen_v3_decode(bad, glen, rt, &al) == 0,
              "the mutated document still DECODES");
        OK();
        CHECK(nodus_witness_v2_gen_chain_id(rt, id) != 0,
              "but the chain-id computation REFUSES it (the closure rule "
              "of gen_plan_build — the precheck's own call)");
        OK();
        free(al);
        free(rt);
    }

    /* (b) the bundle apply: the pin is the mutated document's OWN hash,
     * so only the closure rule can refuse it */
    {
        uint8_t h[64], pin_bad[32];
        CHECK(qgp_sha3_512(bad, glen, h) == 0, "digest"); OK();
        memcpy(pin_bad, h, 32);
        size_t slen = 0;
        uint8_t *spliced = splice_doc(bundle, blen, old_len, bad, glen,
                                      &slen);
        CHECK(spliced != NULL, "splice"); OK();

        char jdir[128];
        CHECK(v3_mkdir_tmp(jdir, "v7joiner") == 0, "joiner tmpdir"); OK();
        nodus_witness_t *jw = v3_open_fresh(jdir, 0xAC);
        CHECK(jw != NULL, "joiner db"); OK();
        uint8_t before[64], after[64];
        CHECK(db_digest_all(jw, before) == 0, "digest before"); OK();
        CHECK(nodus_witness_v2_bundle_apply(jw, spliced, slen, pin_bad) != 0,
              "a version-7 bundle whose document breaks the closure is "
              "REFUSED even with the document's own hash as the pin");
        OK();
        CHECK(db_digest_all(jw, after) == 0, "digest after"); OK();
        CHECK(memcmp(before, after, 64) == 0,
              "the precheck refused before any database write (whole-DB "
              "digest unchanged)");
        OK();
        CHECK(v3_has_doc(jw) == 0, "no genesis document adopted"); OK();
        sqlite3_close(jw->db);
        free(jw);
        rmrf(jdir);
        free(spliced);
    }

    free(bad);
    free(good);
    free(bundle);
    sqlite3_close(src->db);
    free(src);
    rmrf(sdir);
    v3cfg_free(&scfg);
    v3cfg_free(&vb);
    printf("  ok: closure mismatch refused at the joiner's pin precheck\n");
    return 0;
}
#endif /* NODUS_EVM_ENABLED */

int main(void) {
    /* ── R3 W3 (D-17 rev 10 (9) / D-24 rev 4 (2)): A CHAIN WITH NO
     * STORED GENESIS DOCUMENT CANNOT BE BUNDLED — `bundle_persist`
     * refuses instead of producing a document-less bundle. Everything
     * this file proves about the ADOPT/wrong-pin/malformed/foreign-bundle
     * properties lives on the version-3 path (test_v3_bundle, below);
     * this section proves the refusal: persist refuses, no bundle row
     * exists, and an old-binary (`NDS.GBUNDLE.v1`) bundle is refused by
     * its magic with the joiner's whole database left byte-identical.
     *
     * tokenomics-v3 P4: the document-less chain used to be a VERSION-2
     * chain (v2x_genesis_min, which never stores a document). That lane's
     * derivation is deleted, so the same state is now reached from a real
     * version-3 chain (v2_genesis_fixture.h, v2x_chain_open) whose
     * "genesisDoc" row is then removed through the production store API:
     * a chain holding a genesis manifest and every base table, minus the
     * document — exactly the input the refusal exists for. */
    v2x_chain_t src;
    CHECK(v2x_chain_open(&src, "bundle_src", 0x00) == 0,
          "source fixture (version-3 genesis)"); OK();
    {
        nodus_cmt_store_t s;
        CHECK(nodus_cmt_store_init(&s, src.w->db, false) == CMT_OK,
              "store init"); OK();
        int drc = nodus_cmt_store_delete(&s, /*state_table=*/true,
                                         NODUS_V2_GEN_GENESIS_DOC_KEY);
        nodus_cmt_store_release(&s);
        CHECK(drc == CMT_OK, "the stored genesis document is removed"); OK();
        /* The derivation persisted a bundle while the document was
         * still there (nodus_witness_v2_gen_derive_v3 step 12); remove
         * it too, so "no bundle row" below is about THIS persist call. */
        CHECK(run_sql(src.w->db, "DELETE FROM v2_genesis_bundle") == 0,
              "the derivation's bundle is removed"); OK();
        {
            uint8_t *bundle = NULL;
            size_t blen = 0;
            CHECK(nodus_witness_v2_bundle_get(src.w, &bundle, &blen) == 1,
                  "precondition: no bundle row before the persist below");
            OK();
        }
    }

    CHECK(nodus_witness_v2_bundle_persist(src.w) != 0,
          "persist REFUSES a chain with no genesis document"); OK();

    {
        uint8_t *bundle = NULL;
        size_t blen = 0;
        CHECK(nodus_witness_v2_bundle_get(src.w, &bundle, &blen) == 1,
              "no bundle row — persist refused, nothing written"); OK();
    }

    /* an old-binary (version-1 magic) bundle is refused BY ITS MAGIC,
     * before any mutation — the joiner's whole-DB digest is unchanged.
     * The frame does not need to be a valid version-1 bundle past the
     * magic: nodus_witness_v2_bundle_apply's first act is the magic
     * comparison, so anything after it is never read. */
    {
        fixture_t j;
        CHECK(fx_open(&j, "oldmagic") == 0, "joiner fixture"); OK();

        uint8_t old_bundle[64];
        memcpy(old_bundle, NODUS_V2_GBUNDLE_MAGIC_V1_RETIRED,
               NODUS_V2_GBUNDLE_MAGIC_LEN);
        memset(old_bundle + NODUS_V2_GBUNDLE_MAGIC_LEN, 0x42,
               sizeof(old_bundle) - NODUS_V2_GBUNDLE_MAGIC_LEN);
        uint8_t any_pin[32];
        memset(any_pin, 0x99, sizeof(any_pin));

        uint8_t before[64], after[64];
        CHECK(db_digest_all(j.w, before) == 0, "digest before"); OK();
        CHECK(nodus_witness_v2_bundle_apply(j.w, old_bundle,
                                            sizeof(old_bundle),
                                            any_pin) != 0,
              "version-1 magic REFUSED"); OK();
        CHECK(db_digest_all(j.w, after) == 0, "digest after"); OK();
        CHECK(memcmp(before, after, 64) == 0,
              "the refused apply left the joiner's whole database "
              "byte-identical"); OK();
        CHECK(has_v2_block0(j.w) == 0, "no trace"); OK();

        fx_close(&j);
    }

    /* Root-layout round (K2, 2026-09-25): the SIX-table
     * `NDS.GBUNDLE.v3\0\0` format (it carried `epoch_state`) is RETIRED
     * the same way — refused BY ITS MAGIC, before anything past it is
     * read, the joiner's database byte-identical. The body after the
     * magic is a plausible v3 prefix (a manifest length and a table
     * count of SIX) so a regression that dropped the magic check and
     * fell through to the table loop would be reading a real-looking
     * frame, not garbage. KILLED BY: accepting NODUS_V2_GBUNDLE_MAGIC_V3_
     * RETIRED, or leaving NODUS_V2_GBUNDLE_MAGIC at "NDS.GBUNDLE.v3". */
    {
        CHECK(memcmp(NODUS_V2_GBUNDLE_MAGIC, "NDS.GBUNDLE.v5\0\0",
                     NODUS_V2_GBUNDLE_MAGIC_LEN) == 0,
              "the current magic is NDS.GBUNDLE.v5 (W-A)"); OK();
        CHECK(memcmp(NODUS_V2_GBUNDLE_MAGIC_V3_RETIRED, "NDS.GBUNDLE.v3\0\0",
                     NODUS_V2_GBUNDLE_MAGIC_LEN) == 0,
              "the retired magic is NDS.GBUNDLE.v3"); OK();

        fixture_t j;
        CHECK(fx_open(&j, "v3magic") == 0, "joiner fixture"); OK();

        uint8_t v3_bundle[64];
        memset(v3_bundle, 0, sizeof(v3_bundle));
        memcpy(v3_bundle, NODUS_V2_GBUNDLE_MAGIC_V3_RETIRED,
               NODUS_V2_GBUNDLE_MAGIC_LEN);
        size_t off = NODUS_V2_GBUNDLE_MAGIC_LEN;
        v3_bundle[off + 3] = 8;                   /* manifest_len u32 BE = 8 */
        off += 4;
        memset(v3_bundle + off, 0x42, 8);         /* 8 manifest bytes        */
        off += 8;
        v3_bundle[off + 3] = 6;                   /* table_count u32 BE = 6  */
        uint8_t any_pin[32];
        memset(any_pin, 0x99, sizeof(any_pin));

        uint8_t before[64], after[64];
        CHECK(db_digest_all(j.w, before) == 0, "digest before"); OK();
        CHECK(nodus_witness_v2_bundle_apply(j.w, v3_bundle,
                                            sizeof(v3_bundle),
                                            any_pin) != 0,
              "version-3 (six-table) magic REFUSED"); OK();
        CHECK(db_digest_all(j.w, after) == 0, "digest after"); OK();
        CHECK(memcmp(before, after, 64) == 0,
              "the refused v3 apply left the joiner's whole database "
              "byte-identical"); OK();
        CHECK(v3_has_doc(j.w) == 0, "no genesis document adopted"); OK();

        fx_close(&j);
    }

    /* Final pre-testnet wipe, W-A (Fable F1): the FIVE-table
     * `NDS.GBUNDLE.v4\0\0` format (no `v2_treasury`; its chain's document
     * is version 3) is RETIRED the same way — refused BY ITS MAGIC,
     * before anything past it is read, the joiner's database
     * byte-identical. The body after the magic is a plausible v4 prefix
     * (a manifest length and a table count of FIVE). KILLED BY: accepting
     * NODUS_V2_GBUNDLE_MAGIC_V4_RETIRED, or leaving NODUS_V2_GBUNDLE_MAGIC
     * at "NDS.GBUNDLE.v4". */
    {
        CHECK(memcmp(NODUS_V2_GBUNDLE_MAGIC_V4_RETIRED, "NDS.GBUNDLE.v4\0\0",
                     NODUS_V2_GBUNDLE_MAGIC_LEN) == 0,
              "the retired W-A magic is NDS.GBUNDLE.v4"); OK();

        fixture_t j;
        CHECK(fx_open(&j, "v4magic") == 0, "joiner fixture"); OK();

        uint8_t v4_bundle[64];
        memset(v4_bundle, 0, sizeof(v4_bundle));
        memcpy(v4_bundle, NODUS_V2_GBUNDLE_MAGIC_V4_RETIRED,
               NODUS_V2_GBUNDLE_MAGIC_LEN);
        size_t off = NODUS_V2_GBUNDLE_MAGIC_LEN;
        v4_bundle[off + 3] = 8;                   /* manifest_len u32 BE = 8 */
        off += 4;
        memset(v4_bundle + off, 0x42, 8);         /* 8 manifest bytes        */
        off += 8;
        v4_bundle[off + 3] = 5;                   /* table_count u32 BE = 5  */
        uint8_t any_pin[32];
        memset(any_pin, 0x99, sizeof(any_pin));

        uint8_t before[64], after[64];
        CHECK(db_digest_all(j.w, before) == 0, "digest before"); OK();
        CHECK(nodus_witness_v2_bundle_apply(j.w, v4_bundle,
                                            sizeof(v4_bundle),
                                            any_pin) != 0,
              "version-4 (five-table) magic REFUSED"); OK();
        CHECK(db_digest_all(j.w, after) == 0, "digest after"); OK();
        CHECK(memcmp(before, after, 64) == 0,
              "the refused v4 apply left the joiner's whole database "
              "byte-identical"); OK();
        CHECK(v3_has_doc(j.w) == 0, "no genesis document adopted"); OK();

        fx_close(&j);
    }

    v2x_chain_close(&src);

    /* R3 W3 (D-24 rev 4) — the version-3 lane: the only one that can
     * actually produce and adopt a bundle now (see the closure section
     * above). */
    if (test_v3_bundle() != 0) return 1;
    if (test_hf11_z07() != 0) return 1;
#ifdef NODUS_EVM_ENABLED
    if (test_v7_pin_precheck() != 0) return 1;
#endif

    printf("test_v2_bundle: ALL %d CHECKS PASSED\n", g_checks);
    return 0;
}
