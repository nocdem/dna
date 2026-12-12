/**
 * @file nodus/tests/test_v2_gen.c
 * @brief Ledger V2 O15J Faz 1 — the PURE-V2 genesis builder.
 *
 * Drives the REAL production functions (nodus_witness_v2_gen_derive_v3,
 * _config_validate, _v3_source_commit, _is_pure) over real chain
 * databases. No parallel builder, no re-implemented codec.
 * (tokenomics-v3 P4 deleted the version-2 derivation and its two public
 * encoders, OBLIGATION atlas-dec-71525f3b; the sections whose SUBJECT was
 * that lane are deleted with it and named at their old place.)
 *
 * Sections:
 *   §1  the §0 composition derives a COMPLETE genesis
 *   §2  determinism: independent twins, caller-order independence,
 *       config sensitivity
 *   §3  one explicit REJECT per red-team defect (L2-F1 … L2-F6, L1-F1)
 *   §4  fail-closed: a refused derivation leaves NOTHING behind
 *
 * ANTI-VACUITY. Each §3 assertion names the defect it kills and is
 * constructed so that removing the corresponding guard makes it FAIL.
 * Where a check is backstopped by a second, independent guard that is
 * stated too (L2-F2), the comment says so rather than claiming a
 * uniqueness the test does not have.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define _DEFAULT_SOURCE   /* mkdtemp under -std=c11 */

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_bundle.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_emission.h"  /* DNAC_BLOCKS_PER_YEAR,
                                              * DNAC_DECIMAL_UNIT (2C)   */
#include "witness/nodus_witness_v2_econ.h"   /* the committed econ band  */
#include "witness/nodus_witness_runtime.h"   /* §12: the compiled pins    */
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_v2_schema.h"
#include "nodus/nodus_chain_config.h"

#include "dnac/dnac.h"
#include "dnac/manifest_wire.h"
#include "dnac/msig_wire.h"         /* the Foundation multisig address */
#include "dnac/validator.h"

#include "crypto/hash/qgp_sha3.h"

static int g_fail = 0;
static int g_checks = 0;
#define CHECK(cond, msg) do {                                            \
    g_checks++;                                                          \
    if (!(cond)) {                                                       \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,         \
                __LINE__, (msg));                                        \
        g_fail = 1;                                                      \
    } } while (0)
#define OK() do { if (g_fail) return 1; } while (0)

/* ── the §0 composition ──────────────────────────────────────────────── */

#define TREASURY_RAW   93000000000000000ULL          /* 930,000,000 DNAC */
#define SPLIT3_EACH    31000000000000000ULL          /* 3 × = TREASURY   */
#define N_VAL          ((uint16_t)DNAC_COMMITTEE_SIZE)

/* ── helpers ─────────────────────────────────────────────────────────── */

static void rmrf(const char *dir) {
    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) { /* best effort */ }
}

static int run_sql(sqlite3 *db, const char *sql) {
    char *e = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &e);
    if (e) sqlite3_free(e);
    return rc == SQLITE_OK ? 0 : -1;
}

static int64_t q1(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -999;
    int64_t v = (sqlite3_step(st) == SQLITE_ROW)
                    ? sqlite3_column_int64(st, 0) : -999;
    sqlite3_finalize(st);
    return v;
}

static void hex_lower_fp(const uint8_t *src, size_t src_len, uint8_t *out129) {
    static const char hexd[] = "0123456789abcdef";
    uint8_t d[64];
    qgp_sha3_512(src, src_len, d);
    for (int i = 0; i < 64; i++) {
        out129[2 * i]     = (uint8_t)hexd[d[i] >> 4];
        out129[2 * i + 1] = (uint8_t)hexd[d[i] & 0x0F];
    }
    out129[128] = 0;
}

/* HF-4 (v2_names, design 2026-10-02-onchain-names rev 4 §2: WITHOUT
 * ROWID) — the SELECT one whole-database digest reads ONE table with. A
 * rowid table keeps "ORDER BY rowid" byte-for-byte (every existing digest
 * of such a table is unchanged); a table whose stored DDL
 * (sqlite_master.sql) declares WITHOUT ROWID — it has no rowid to order
 * by — is ordered by its PRIMARY KEY columns in pk order
 * (pragma_table_info). Detected from the DDL text (case-insensitive,
 * any whitespace between the two words), never by trying the query. A
 * WITHOUT ROWID table with no pk column, a lookup fault or a buffer too
 * small FAILS (-1): the caller fails its digest, never skips the table.
 * Identical text in every digest helper of nodus/tests (one shape).
 * @return 0 / -1. */
static inline int v2x_digest_select_sql(sqlite3 *db, const char *table,
                                        char *sql, size_t cap) {
    sqlite3_stmt *st = NULL;
    int without = 0, rc, n;
    size_t off;
    if (!db || !table || !sql || cap == 0) return -1;
    if (sqlite3_prepare_v2(db, "SELECT sql FROM sqlite_master WHERE "
                           "type='table' AND name=?1", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_text(st, 1, table, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const char *d = (const char *)sqlite3_column_text(st, 0);
        for (size_t i = 0; d && d[i] && !without; i++) {
            static const char w1[] = "without", w2[] = "rowid";
            size_t j = i, k = 0;
            for (; w1[k] && d[j]; j++, k++)
                if ((d[j] | 0x20) != w1[k]) break;
            if (w1[k] != '\0') continue;
            if (d[j] != ' ' && d[j] != '\t' && d[j] != '\n' && d[j] != '\r')
                continue;
            while (d[j] == ' ' || d[j] == '\t' || d[j] == '\n' ||
                   d[j] == '\r')
                j++;
            for (k = 0; w2[k] && d[j]; j++, k++)
                if ((d[j] | 0x20) != w2[k]) break;
            if (w2[k] == '\0') without = 1;
        }
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) return -1;
    if (!without) {
        n = snprintf(sql, cap, "SELECT * FROM \"%s\" ORDER BY rowid", table);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    n = snprintf(sql, cap, "SELECT * FROM \"%s\" ORDER BY ", table);
    if (n <= 0 || (size_t)n >= cap) return -1;
    off = (size_t)n;
    if (sqlite3_prepare_v2(db, "SELECT name FROM pragma_table_info(?1) "
                           "WHERE pk > 0 ORDER BY pk", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_text(st, 1, table, -1, SQLITE_TRANSIENT);
    int cols = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *c = (const char *)sqlite3_column_text(st, 0);
        if (!c) break;
        n = snprintf(sql + off, cap - off, "%s\"%s\"", cols ? ", " : "", c);
        if (n <= 0 || (size_t)n >= cap - off) break;
        off += (size_t)n;
        cols++;
    }
    sqlite3_finalize(st);
    return (rc == SQLITE_DONE && cols > 0) ? 0 : -1;
}

/* A whole-database LOGICAL digest: every user table plus sqlite_sequence
 * (the AUTOINCREMENT counters), rows in rowid order, each column's
 * storage type and bytes hashed. NOT a raw file hash — the SQLite file
 * image is not a deterministic representation of logical state.
 * Same construction as v2_genesis_fixture.h's v2x_db_digest; kept local
 * so this test compiles without the fixture header's other helpers. */
static int db_digest(sqlite3 *db, uint8_t out[64]) {
    sqlite3_stmt *ts = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT name FROM sqlite_master WHERE type='table' "
            "  AND name NOT LIKE 'sqlite_%' "
            "UNION ALL "
            "SELECT name FROM sqlite_master WHERE type='table' "
            "  AND name = 'sqlite_sequence' "
            "ORDER BY 1", -1, &ts, NULL) != SQLITE_OK)
        return -1;

    uint8_t acc[64];
    memset(acc, 0, sizeof(acc));
    int rc, ret = -1;
    while ((rc = sqlite3_step(ts)) == SQLITE_ROW) {
        const char *name = (const char *)sqlite3_column_text(ts, 0);
        if (!name) goto done;
        {
            uint8_t buf[64 + 128];
            size_t nl = strlen(name);
            if (nl > 127) goto done;
            memcpy(buf, acc, 64);
            memcpy(buf + 64, name, nl + 1);
            if (qgp_sha3_512(buf, 64 + nl + 1, acc) != 0) goto done;
        }
        char sql[256];
        if (v2x_digest_select_sql(db, name, sql, sizeof(sql)) != 0)
            goto done;
        sqlite3_stmt *rs = NULL;
        if (sqlite3_prepare_v2(db, sql, -1, &rs, NULL) != SQLITE_OK)
            goto done;
        int rrc;
        while ((rrc = sqlite3_step(rs)) == SQLITE_ROW) {
            int nc = sqlite3_column_count(rs);
            for (int c = 0; c < nc; c++) {
                int ty = sqlite3_column_type(rs, c);
                const void *p = NULL;
                int len = 0;
                int64_t iv = 0;
                if (ty == SQLITE_INTEGER) {
                    iv = sqlite3_column_int64(rs, c); p = &iv; len = 8;
                } else if (ty == SQLITE_TEXT || ty == SQLITE_BLOB) {
                    p = sqlite3_column_blob(rs, c);
                    len = sqlite3_column_bytes(rs, c);
                }
                uint8_t *buf = malloc(64 + 1 + (size_t)len);
                if (!buf) { sqlite3_finalize(rs); goto done; }
                memcpy(buf, acc, 64);
                buf[64] = (uint8_t)ty;
                if (p && len > 0) memcpy(buf + 65, p, (size_t)len);
                int hrc = qgp_sha3_512(buf, 65 + (size_t)len, acc);
                free(buf);
                if (hrc != 0) { sqlite3_finalize(rs); goto done; }
            }
        }
        sqlite3_finalize(rs);
        if (rrc != SQLITE_DONE) goto done;
    }
    if (rc != SQLITE_DONE) goto done;
    memcpy(out, acc, 64);
    ret = 0;
done:
    sqlite3_finalize(ts);
    return ret;
}

/* ── config construction ─────────────────────────────────────────────── */

typedef struct {
    nodus_v2_gen_config_t *cfg;
    nodus_v2_gen_alloc_t  *allocs;
} cfgbox_t;

static void cfg_free(cfgbox_t *b) {
    if (!b) return;
    free(b->cfg);
    free(b->allocs);
    b->cfg = NULL;
    b->allocs = NULL;
}

/**
 * The §0 composition: `n_alloc` treasury allocations totalling
 * TREASURY_RAW, plus 7 validators each bonding DNAC_SELF_STAKE_AMOUNT —
 * 10^17 raw in total, exactly DNAC_DEFAULT_TOTAL_SUPPLY.
 *
 * @param salt    perturbs every validator pubkey → a DIFFERENT chain.
 * @param reverse fills both arrays in DESCENDING key order, so a
 *                builder that did not sort would derive a different
 *                chain from the same set.
 */
static int cfg_make(cfgbox_t *b, uint8_t salt, uint32_t n_alloc,
                    int reverse) {
    memset(b, 0, sizeof(*b));
    if (n_alloc != 1 && n_alloc != 3) return -1;

    b->cfg = calloc(1, sizeof(*b->cfg));
    b->allocs = calloc(n_alloc, sizeof(*b->allocs));
    if (!b->cfg || !b->allocs) { cfg_free(b); return -1; }

    nodus_v2_gen_config_t *c = b->cfg;
    /* W-A (final pre-testnet wipe): 4 is the only version gen_plan_build
     * accepts (3 since tokenomics-v3 P4); this is the document BODY only —
     * the tail is cfg_make_v3_ex's / cfg_make_v3's. The treasury pool IDS
     * are part of the shared rules (entry i carries pool_id i + 1), so a
     * body-only config states them too; every balance stays 0 — the §0
     * composition spends the supply on the allocation + bonds, and the
     * treasury's own rules live in test_v2_treasury.c. */
    c->config_version     = NODUS_V2_GEN_CONFIG_VERSION_V5;   /* general
                                                  * multisig: 5, no genesis
                                                  * outputs in this body   */
    for (size_t t = 0; t < NODUS_V2_GEN_TREASURY_POOLS; t++)
        c->treasury[t].pool_id = (uint32_t)(t + 1);
    c->total_supply_raw   = DNAC_DEFAULT_TOTAL_SUPPLY;
    c->epoch_length       = (uint64_t)DNAC_EPOCH_LENGTH;
    /* Block 2C — the economic parameters. The three schedule constants
     * MUST equal the compiled ones or the builder refuses. The inflation
     * start was free until tokenomics-v3 P2 retired it: its only legal
     * value is 0 now (gen_plan_build refuses any other). */
    c->blocks_per_year       = (uint64_t)DNAC_BLOCKS_PER_YEAR;
    c->decimal_unit          = (uint64_t)DNAC_DECIMAL_UNIT;
    c->inflation_start_block = 0ULL;
    c->claim_start_height = 0;
    c->claim_end_height   = UINT64_MAX;
    c->n_validators       = N_VAL;

    for (uint16_t k = 0; k < N_VAL; k++) {
        uint16_t i = reverse ? (uint16_t)(N_VAL - 1 - k) : k;
        nodus_v2_gen_validator_t *v = &c->validators[k];
        for (size_t bb = 0; bb < DNAC_PUBKEY_SIZE; bb++) {
            v->pubkey[bb] =
                (uint8_t)(0x11 * (i + 1) + (bb & 0x3F) + salt);
            v->unstake_destination_pubkey[bb] =
                (uint8_t)(v->pubkey[bb] ^ 0x5A);
        }
        hex_lower_fp(v->unstake_destination_pubkey, DNAC_PUBKEY_SIZE,
                     v->unstake_destination_fp);
        /* general multisig ONAY 2: a genesis row's destination pubkey is
         * ALL ZERO (the fp above is only a shape-valid address) */
        memset(v->unstake_destination_pubkey, 0, DNAC_PUBKEY_SIZE);
        v->self_stake     = DNAC_SELF_STAKE_AMOUNT;
        v->commission_bps = (uint16_t)(100 * (i + 1));
    }

    for (uint32_t k = 0; k < n_alloc; k++) {
        uint32_t i = reverse ? (n_alloc - 1 - k) : k;
        nodus_v2_gen_alloc_t *a = &b->allocs[k];
        memset(a->source_id, 0, sizeof(a->source_id));
        a->source_id[0]  = (uint8_t)(0x30 + i);
        a->source_id[63] = (uint8_t)i;
        {
            uint8_t owner[DNAC_PUBKEY_SIZE];
            for (size_t bb = 0; bb < sizeof(owner); bb++)
                owner[bb] = (uint8_t)(0xA0 + i + (bb & 0x1F));
            /* the claim pipeline binds SHA3-512(claimant pubkey) to this
             * field byte-for-byte (nodus_witness_v2_claims.c:510-517) */
            qgp_sha3_512(owner, sizeof(owner), a->dest_binding);
        }
        a->amount = (n_alloc == 1) ? TREASURY_RAW : SPLIT3_EACH;
    }

    c->n_allocs = n_alloc;
    c->allocs   = b->allocs;
    return 0;
}

/* R3 W3 (D-17 rev 10 (8)) — the SAME §0 composition (any salt/n_alloc/
 * reverse combination cfg_make accepts), completed to a version-3
 * document. Defined here, next to cfg_make, rather than reusing the
 * later cfg_make_v3 (§4's KAT fixture, fixed at salt=0x00/n_alloc=1/
 * reverse=0): that one is defined much later in this file (it needs
 * KAT_GENESIS_TIME_MS) and this general form is needed by earlier
 * sections (§1, §2) that vary all three parameters — a forward
 * declaration would work too, but a second small helper next to the
 * composition it varies is clearer than forward-declaring into a KAT
 * fixture. */
static int cfg_make_v3_ex(cfgbox_t *b, uint8_t salt, uint32_t n_alloc,
                          int reverse) {
    if (cfg_make(b, salt, n_alloc, reverse) != 0) return -1;
    if (nodus_witness_v2_gen_v3_defaults(b->cfg) != 0) {
        cfg_free(b);
        return -1;
    }
    /* tokenomics-v3 P2 (P2-1): Rule P.2 counts the reward reserve. The §0
     * composition spends the whole supply on allocations + bonds, and the
     * sections built on this helper are not about the reserve — they
     * reserve none. The reserve's own rule is test_defect_P2_reward_pool
     * (§3.1b). */
    b->cfg->reward_pool_initial = 0;
    b->cfg->genesis_time_ms = 1700000000000ULL;
    b->cfg->initial_height  = 1;
    if (nodus_witness_v2_gen_v3_fill_comet_rows(b->cfg) != 0) {
        cfg_free(b);
        return -1;
    }
    return 0;
}

/* ── chain-db discovery / open ───────────────────────────────────────── */

/* 0 found, 1 none, -1 fault. */
static int find_chain(const char *dir, char out_path[600], uint8_t out16[16]) {
    DIR *d = opendir(dir);
    if (!d) return -1;
    struct dirent *e;
    int found = 1;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, "witness_", 8) != 0) continue;
        size_t len = strlen(e->d_name);
        if (len != 8 + 32 + 3 || strcmp(e->d_name + len - 3, ".db") != 0)
            continue;
        snprintf(out_path, 600, "%s/%s", dir, e->d_name);
        for (int i = 0; i < 16; i++) {
            unsigned bv = 0;
            if (sscanf(e->d_name + 8 + i * 2, "%2x", &bv) != 1) {
                closedir(d);
                return -1;
            }
            out16[i] = (uint8_t)bv;
        }
        found = 0;
        break;
    }
    closedir(d);
    return found;
}

/* Open the single chain DB in `dir`. Caller closes + frees. */
static nodus_witness_t *open_chain(const char *dir, char out_path[600]) {
    uint8_t id16[16];
    char path[600];
    if (find_chain(dir, path, id16) != 0) return NULL;
    if (out_path) memcpy(out_path, path, sizeof(path));
    nodus_witness_t *w = calloc(1, sizeof(*w));
    if (!w) return NULL;
    w->cached_committee_epoch_start = UINT64_MAX;
    snprintf(w->data_path, sizeof(w->data_path), "%s", dir);
    if (nodus_witness_create_chain_db(w, id16) != 0) { free(w); return NULL; }

    /* O15J review R2-F2 — this used to say `w->v2_successor = 1;` here,
     * which MASKED the whole defect: production's role derivation runs
     * inside create_chain_db above and, before the fix, left the flag
     * FALSE for a pure-V2 chain (the probe matched only the ceremony's
     * NDS.LEGACY.TERM.v1 tag). Every consumer then took the legacy
     * branch — height 0 from the empty `blocks` table, a legacy GENESIS
     * transaction admissible into the V2 database, every V2 lane
     * refusing, and a halt at the first non-bootstrap epoch — while this
     * test reported PASS because it had overwritten the answer.
     *
     * The flag is now asserted, not assigned: if the production path
     * stops recognising a pure chain, this returns NULL and every
     * caller fails, which is exactly what should happen. */
    if (!w->v2_successor) {
        fprintf(stderr, "open_chain: production role derivation did NOT "
                        "recognise the pure-V2 chain at %s\n", path);
        if (w->db) sqlite3_close(w->db);
        free(w);
        return NULL;
    }
    return w;
}

static void close_chain(nodus_witness_t *w) {
    if (!w) return;
    if (w->db) { sqlite3_close(w->db); w->db = NULL; }
    free(w);
}

static int mkdir_tmp(char dir[128], const char *tag) {
    snprintf(dir, 128, "/tmp/test_v2_gen_%s_XXXXXX", tag);
    return mkdtemp(dir) ? 0 : -1;
}

/* ════════════════════════════════════════════════════════════════════
 * §1 — the §0 composition derives a COMPLETE genesis
 * ══════════════════════════════════════════════════════════════════ */

/* R3 W3 (D-17 rev 10 (8)/(9)): the merged tree's post-open chain-role
 * gate now refuses a version-2 chain on REOPEN — the closed lane's own
 * approved closure — so §1 derives a VERSION-3 chain instead. The
 * property this section proves (a complete genesis: reserve, bonds,
 * manifest, supply) is a property of the DERIVATION, not of which lane
 * produced it, so it is lane-independent; the ONE assertion that was
 * genuinely version-2-shaped (a committed height-0 `v2_blocks` row) is
 * replaced by its version-3 equivalent (D-19 rev 6 withdrew the block;
 * the identity is the stored genesis DOCUMENT instead). */
static int test_happy_path(void) {
    printf("§1 the §0 composition derives a complete version-3 genesis\n");

    cfgbox_t box;
    CHECK(cfg_make_v3_ex(&box, 0x00, 1, 0) == 0, "config (version 3)");
    OK();

    /* the composition IS the design's: 9.3e16 + 7 × 1e15 == 10^17 */
    CHECK(TREASURY_RAW + 7ULL * DNAC_SELF_STAKE_AMOUNT ==
              DNAC_DEFAULT_TOTAL_SUPPLY,
          "treasury + 7 self-bonds == DNAC_DEFAULT_TOTAL_SUPPLY");

    char dir[128];
    CHECK(mkdir_tmp(dir, "happy") == 0, "tmpdir");
    OK();

    uint8_t chain32[32];
    memset(chain32, 0, sizeof(chain32));
    CHECK(nodus_witness_v2_gen_derive_v3(dir, box.cfg, chain32) == 0,
          "derive succeeds");
    OK();

    char path[600];
    nodus_witness_t *w = open_chain(dir, path);
    CHECK(w != NULL, "the derived chain db opens");
    OK();

    CHECK(q1(w->db, "SELECT COUNT(*) FROM v2_blocks WHERE global_height = 0")
              == 0,
          "NO genesis block row — D-19 rev 6 withdrew it for version 3");
    {
        uint8_t got_chain[32];
        CHECK(nodus_witness_v2_gen_stored_chain_id(w, got_chain) == 0 &&
              memcmp(got_chain, chain32, 32) == 0,
              "the stored genesis document's chain_id matches the "
              "derived one — the document IS the genesis identity now");
    }
    CHECK(q1(w->db, "SELECT COUNT(*) FROM utxo_set") == 0,
          "NO spendable UTXO exists at genesis");
    CHECK(q1(w->db, "SELECT COALESCE(SUM(remaining),-1) FROM v2_dist_state")
              == (int64_t)TREASURY_RAW,
          "the claim reserve holds the whole treasury");
    CHECK(q1(w->db, "SELECT COALESCE(SUM(self_stake),0) FROM validators")
              == (int64_t)(7ULL * DNAC_SELF_STAKE_AMOUNT),
          "the validators hold exactly 7 × 10M bonded");
    CHECK(q1(w->db, "SELECT COUNT(*) FROM validators") == (int64_t)N_VAL,
          "seven validator rows");
    CHECK(q1(w->db, "SELECT genesis_supply FROM supply_tracking WHERE id=1")
              == (int64_t)DNAC_DEFAULT_TOTAL_SUPPLY,
          "supply_tracking carries the committed genesis supply");
    CHECK(q1(w->db, "SELECT value FROM validator_stats "
                    "WHERE key='active_count'") == (int64_t)N_VAL,
          "active_count == 7");
    CHECK(q1(w->db, "SELECT COUNT(*) FROM delegations") == 0,
          "delegations are EMPTY");
    /* Root-layout round K2: the schema no longer creates `epoch_state`
     * at all — a derived chain has no such table. KILLED BY: restoring
     * the CREATE TABLE in WITNESS_DB_SCHEMA (nodus_witness.c). */
    CHECK(q1(w->db, "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type='table' AND name='epoch_state'") == 0,
          "the derived chain has NO epoch_state table");
    /* Block 2C — chain_config_history is NO LONGER empty: it carries the
     * committed economic parameters and NOTHING else. tokenomics-v3 P2:
     * THREE rows now (blocks_per_year, decimal_unit, epoch_length) — the
     * retired INFLATION_START_BLOCK (param 3) is no longer seeded. The
     * exact count is the assertion, so an extra row fails here.
     * W-C (final pre-testnet wipe, Fable F4): FIVE rows — the three
     * economic parameters + the two governed fee parameters, param 5
     * GAS_PRICE_RAW_PER_UNIT = 121 (decision 2026-09-25-gas-price.md
     * "Son wipe paketi") and param 6 TOKEN_CREATE_FEE_RAW = 10^11
     * (decision 2026-09-28-token-create-fee-governance.md), both at
     * effective_block 0 with the document's values (cfg_make_v3_ex runs
     * nodus_witness_v2_gen_v3_defaults). KILLED BY: dropping either row
     * from gen_seed_state's list, or seeding the builder constant instead
     * of the document field (the values are asserted literally). */
    CHECK(q1(w->db, "SELECT COUNT(*) FROM chain_config_history") == 5,
          "chain_config_history holds exactly the 3 economic parameters "
          "+ the 2 governed fee parameters (W-C)");
    CHECK(q1(w->db, "SELECT new_value FROM chain_config_history "
                    "WHERE param_id = 5 AND effective_block = 0") == 121,
          "param 5 GAS_PRICE_RAW_PER_UNIT = 121 is committed at height 0");
    CHECK(q1(w->db, "SELECT new_value FROM chain_config_history "
                    "WHERE param_id = 6 AND effective_block = 0")
              == (int64_t)100000000000LL,
          "param 6 TOKEN_CREATE_FEE_RAW = 10^11 (1 000 NODUS) is "
          "committed at height 0");
    {
        uint64_t gp = 0, tf = 0;
        CHECK(nodus_chain_config_get_u64(
                  w, (uint8_t)DNAC_CFG_GAS_PRICE_RAW_PER_UNIT, 1, 0, &gp)
                  == 0 && gp == 121 &&
              nodus_chain_config_get_u64(
                  w, (uint8_t)DNAC_CFG_TOKEN_CREATE_FEE_RAW, 1, 0, &tf)
                  == 0 && tf == 100000000000ULL,
              "the runtime accessor answers both at the first block");
    }
    CHECK(q1(w->db, "SELECT COUNT(*) FROM chain_config_history "
                    "WHERE param_id IN (5, 6) AND (commit_block != 0 OR "
                    "proposal_nonce != 0 OR created_at_unix != 0)") == 0,
          "the governed genesis rows pin every provenance column to 0 "
          "(no block, no proposal, no wall clock)");
    CHECK(q1(w->db, "SELECT COUNT(*) FROM chain_config_history "
                    "WHERE param_id = 3") == 0,
          "no retired INFLATION_START_BLOCK row is committed");
    /* tokenomics-v3 P2 (P2-5): the engine genesis wrote the epoch-0
     * frozen balance copy — one row per bonded validator, no delegations
     * exist at genesis. */
    CHECK(q1(w->db, "SELECT COUNT(*) FROM v2_balance_copy "
                    "WHERE epoch_start = 0") == (int64_t)N_VAL &&
          q1(w->db, "SELECT COUNT(*) FROM v2_balance_copy "
                    "WHERE validator_fp != owner_fp") == 0,
          "copy(0) holds the seven bonds and nothing else");
    CHECK(q1(w->db, "SELECT COUNT(*) FROM v2_reward_accrual") == 0,
          "nothing is accrued at genesis");
    CHECK(q1(w->db, "SELECT COUNT(*) FROM validator_set_snapshots") == 2,
          "epoch 0 and epoch E snapshots are committed");

    /* the supply equation balances over the derived state */
    CHECK(nodus_witness_v2_supply_check(w) == 0,
          "the CORE conservation invariant holds at genesis");

    /* the committed manifest carries the pure-V2 binding */
    {
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(w->db,
                  "SELECT manifest FROM v2_manifests "
                  "WHERE committed_height = 0 ORDER BY manifest_seq ASC "
                  "LIMIT 1", -1, &st, NULL) == SQLITE_OK, "manifest prep");
        CHECK(sqlite3_step(st) == SQLITE_ROW, "manifest row present");
        dna_gman_t m;
        CHECK(dna_gman_decode(sqlite3_column_blob(st, 0),
                              (size_t)sqlite3_column_bytes(st, 0), &m) == 0,
              "manifest decodes");
        sqlite3_finalize(st);

        CHECK(m.dist_present == 1, "the distribution section is present");
        CHECK(m.source_tag_len == NODUS_V2_GEN_SOURCE_TAG_LEN &&
                  memcmp(m.source_tag, NODUS_V2_GEN_SOURCE_TAG,
                         NODUS_V2_GEN_SOURCE_TAG_LEN) == 0,
              "source_tag is NDS.GENESIS.v1 — NOT a legacy terminal tag");
        CHECK(m.source_commit_len == NODUS_V2_GEN_SRCCOMMIT_LEN,
              "source_commit is a 64-byte digest");
        uint8_t expect[NODUS_V2_GEN_SRCCOMMIT_LEN];
        CHECK(nodus_witness_v2_gen_v3_source_commit(box.cfg, expect) == 0,
              "source_commit recomputes (the version-3 binding)");
        CHECK(memcmp(m.source_commit, expect,
                     NODUS_V2_GEN_SRCCOMMIT_LEN) == 0,
              "the manifest binds SHA3-512(canonical config bytes)");
        CHECK(m.genesis_supply_raw == DNAC_DEFAULT_TOTAL_SUPPLY,
              "the manifest commits the real genesis supply (not 0)");
        CHECK(m.total_claimable == TREASURY_RAW && m.leaf_count == 1,
              "total_claimable and leaf_count match the allocations");
        /* L2-F3: the window that actually landed */
        CHECK(m.claim_start_height == 0 &&
                  m.claim_end_height == UINT64_MAX,
              "the committed claim window is the pinned [0, UINT64_MAX]");
        CHECK(m.conv_numerator == 1 && m.conv_denominator == 1 &&
                  m.rounding_mode == DNA_DISTROUND_FLOOR &&
                  m.excluded_amount == 0,
              "1:1 FLOOR conversion, nothing excluded");
    }

    CHECK(nodus_witness_v2_gen_is_pure(path) == 1,
          "the pure-genesis probe recognises the derived chain (the "
          "manifest's own source_tag check, unaffected by the schema "
          "flip — nodus_witness_v2_gen.c's manifest construction is the "
          "same step for both lanes)");

    close_chain(w);

    /* idempotency: a second derive over the same data_path is a no-op */
    {
        uint8_t again[32];
        memset(again, 0xEE, sizeof(again));
        CHECK(nodus_witness_v2_gen_derive_v3(dir, box.cfg, again) == 0,
              "re-derivation returns success");
        char p2[600];
        uint8_t id2[16];
        CHECK(find_chain(dir, p2, id2) == 0 && strcmp(p2, path) == 0,
              "and left the SAME single chain db (no second chain)");
    }

    rmrf(dir);
    cfg_free(&box);
    OK();
    printf("  ok: complete genesis, reserve, bonds, manifest, supply gate\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §2 — determinism
 * ══════════════════════════════════════════════════════════════════ */

/* R3 W3 (D-17 rev 10 (8)/(9)): derives a VERSION-3 chain — the merged
 * tree's post-open chain-role gate now refuses a version-2 chain on
 * reopen, and determinism is a lane-independent property. Reports chain
 * id, the stored document's app_hash and the whole-database logical
 * digest. app_hash (D-19 rev 6 (1): the ledger's global root) is the
 * version-3 replacement for the version-2 probe's "genesis BlockID" —
 * there is no block row to read one from any more, but app_hash is the
 * same shape of fact: a 64-byte fingerprint of what genesis actually
 * produced, which two independent derivations from equal configs must
 * still agree on. */
static int derive_probe(cfgbox_t *box, const char *tag, char dir[128],
                        uint8_t chain32[32], uint8_t app_hash[64],
                        uint8_t digest[64]) {
    if (mkdir_tmp(dir, tag) != 0) return -1;
    if (nodus_witness_v2_gen_derive_v3(dir, box->cfg, chain32) != 0)
        return -1;
    char path[600];
    nodus_witness_t *w = open_chain(dir, path);
    if (!w) return -1;
    int rc = -1;
    do {
        nodus_v2_gen_config_t *cfg = calloc(1, sizeof(*cfg));
        nodus_v2_gen_alloc_t  *allocs = NULL;
        if (!cfg) break;
        int src = nodus_witness_v2_gen_stored_doc(w, cfg, &allocs);
        if (src == 0) memcpy(app_hash, cfg->app_hash, 64);
        free(allocs);
        free(cfg);
        if (src != 0) break;
        if (db_digest(w->db, digest) != 0) break;
        rc = 0;
    } while (0);
    close_chain(w);
    return rc;
}

static int test_determinism(void) {
    printf("§2 determinism twins, caller-order independence, sensitivity "
           "(version 3)\n");

    cfgbox_t a, b, r, s;
    CHECK(cfg_make_v3_ex(&a, 0x00, 3, 0) == 0, "config a");
    CHECK(cfg_make_v3_ex(&b, 0x00, 3, 0) == 0, "config b (independent, equal)");
    CHECK(cfg_make_v3_ex(&r, 0x00, 3, 1) == 0, "config r (same set, REVERSED)");
    CHECK(cfg_make_v3_ex(&s, 0x01, 3, 0) == 0, "config s (one salted pubkey set)");
    OK();

    char da[128], db_[128], dr[128], ds[128];
    uint8_t ca[32], cb[32], cr[32], cs[32];
    uint8_t ga[64], gb[64], gr[64], gs[64];
    uint8_t ha[64], hb[64], hr[64], hs[64];

    CHECK(derive_probe(&a, "det_a", da, ca, ga, ha) == 0, "derive a");
    CHECK(derive_probe(&b, "det_b", db_, cb, gb, hb) == 0, "derive b");
    CHECK(derive_probe(&r, "det_r", dr, cr, gr, hr) == 0, "derive r");
    CHECK(derive_probe(&s, "det_s", ds, cs, gs, hs) == 0, "derive s");
    OK();

    CHECK(memcmp(ca, cb, 32) == 0,
          "TWIN: two independent derivations from equal configs produce "
          "the SAME chain id");
    CHECK(memcmp(ga, gb, 64) == 0,
          "TWIN: … the SAME app_hash (the version-3 replacement for the "
          "version-2 probe's genesis BlockID — D-19 rev 6)");
    CHECK(memcmp(ha, hb, 64) == 0,
          "TWIN: … and a byte-identical whole-database logical digest");

    /* THE SORTING KILL-ASSERTION. `r` holds the identical validator and
     * allocation SET, filled into the config arrays in the opposite
     * order. A builder that hashed or inserted in caller order would
     * derive a different chain id AND a different rowid layout; the
     * canonical pubkey-ASC / source_id-ASC sort is what makes these
     * equal. */
    CHECK(memcmp(ca, cr, 32) == 0,
          "ORDER: reversing the caller's arrays derives the SAME chain id");
    CHECK(memcmp(ha, hr, 64) == 0,
          "ORDER: … and the SAME whole-database digest (rowid layout too)");

    /* SENSITIVITY: a different validator set is a different chain. */
    CHECK(memcmp(ca, cs, 32) != 0,
          "SENSITIVITY: a different validator set derives a DIFFERENT "
          "chain id");
    CHECK(memcmp(ga, gs, 64) != 0, "SENSITIVITY: … and app_hash");

    rmrf(da); rmrf(db_); rmrf(dr); rmrf(ds);
    cfg_free(&a); cfg_free(&b); cfg_free(&r); cfg_free(&s);
    OK();
    printf("  ok: twins identical, order-independent, set-sensitive\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §3 — one explicit REJECT per red-team defect
 * ══════════════════════════════════════════════════════════════════ */

static int test_defect_L2F6(void) {
    printf("§3.1 L2-F6 — the legacy genesis rules P.1 / P.2 / P.3\n");
    cfgbox_t c;

    /* Rule P.1 — EXACT initial validator count.
     * KILL: drop the n_validators != DNAC_COMMITTEE_SIZE check and a
     * 6-validator config derives a chain the legacy rule forbids. */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    c.cfg->n_validators = (uint16_t)(N_VAL - 1);
    /* keep the arithmetic honest so ONLY P.1 can reject: put the removed
     * validator's bond into the treasury */
    c.allocs[0].amount = TREASURY_RAW + DNAC_SELF_STAKE_AMOUNT;
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "P.1: six validators REJECT (the supply still balances)");
    cfg_free(&c);

    /* Rule P.2 — the supply sum. Both directions. */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    c.allocs[0].amount = TREASURY_RAW + 1;      /* over-allocation */
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "P.2: over-allocation by 1 raw unit REJECTS");
    c.allocs[0].amount = TREASURY_RAW - 1;      /* under-allocation */
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "P.2: under-allocation by 1 raw unit REJECTS");
    c.allocs[0].amount = TREASURY_RAW;
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) == 0,
          "P.2: the exact composition is ACCEPTED (positive control)");
    cfg_free(&c);

    /* a self_stake that is not the exact bond */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    c.cfg->validators[3].self_stake = DNAC_SELF_STAKE_AMOUNT - 1;
    c.allocs[0].amount = TREASURY_RAW + 1;      /* still sums to 10^17 */
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "a non-exact self-bond REJECTS even when the total balances");
    cfg_free(&c);

    /* ... and one raw unit ABOVE it (final pre-testnet wipe, W-B —
     * decision 2026-09-28-treasury-pools-and-exact-self-stake.md item 5:
     * "ne az ne fazla"). Balanced the other way: the allocation shrinks
     * by the unit the bond grew, so Rule P.1's equality is the only
     * violated rule.
     * KILLED BY: Rule P.1 written as `>=` (the pre-W-B chain-side STAKE
     * floor, and check_genesis_conf.sh's former `-ge`). */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    c.cfg->validators[3].self_stake = DNAC_SELF_STAKE_AMOUNT + 1;
    c.allocs[0].amount = TREASURY_RAW - 1;      /* still sums to 10^17 */
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "a self-bond ONE raw unit above the exact bond REJECTS");
    cfg_free(&c);

    /* Rule P.3 — pairwise-distinct pubkeys.
     * KILL: drop the O(N²) loop and this config reaches the DB layer,
     * where the outcome would depend on a storage-layer PK collision
     * rather than on a stated genesis rule. */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    memcpy(c.cfg->validators[5].pubkey, c.cfg->validators[2].pubkey,
           DNAC_PUBKEY_SIZE);
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "P.3: a duplicate validator pubkey REJECTS");
    cfg_free(&c);

    OK();
    printf("  ok: P.1 / P.2 / P.3 all reject\n");
    return 0;
}

/* §3.1b tokenomics-v3 P2 (P2-1) — Rule P.2 COUNTS THE REWARD RESERVE,
 * and the reserve reaches the ledger.
 *
 * The decision fixes the total supply and carves the 200M validator
 * reserve OUT of it (decision file §1: "Toplam arz ... sabit. Yeni token
 * basılmayacak"; "Ödüller sabit arz içindeki 200M NODUS rezervinden
 * karşılanacak"), so
 *   Σ allocations + Σ self_stake + reward_pool_initial == total_supply_raw.
 *
 * RED ON THE PRE-P2 TREE, both halves: the old rule ignored the reserve,
 * so (a) a v3 config whose allocations spend the whole supply AND carry a
 * nonzero reserve was ACCEPTED (over-committing the supply by the
 * reserve), and (b) the accounted composition (allocation shrunk by the
 * reserve) was REFUSED as under-allocation; and the old builder never
 * wrote supply_tracking.reward_pool (the column did not exist).
 *
 * KILLED BY: dropping `pool_init` from either sum in gen_plan_build;
 * seeding supply_init with 0 instead of gen_reward_pool(cfg); dropping
 * the reserve from total_claimable. */
static int test_defect_P2_reward_pool(void) {
    printf("§3.1b P2-1 — Rule P.2 counts the reward reserve\n");
    cfgbox_t c;
    const uint64_t POOL = 200000000ULL * 100000000ULL;   /* the default */

    CHECK(cfg_make_v3_ex(&c, 0, 1, 0) == 0, "cfg");
    OK();
    c.cfg->reward_pool_initial = POOL;
    /* (a) the reserve NOT accounted for — the allocation still spends
     * the whole supply */
    c.allocs[0].amount = TREASURY_RAW;
    CHECK(nodus_witness_v2_gen_v3_validate(c.cfg) != 0,
          "P.2: a reserve on top of a fully-spent supply REJECTS");
    /* (b) accounted by 1 raw too little / too much */
    c.allocs[0].amount = TREASURY_RAW - POOL + 1;
    CHECK(nodus_witness_v2_gen_v3_validate(c.cfg) != 0,
          "P.2: over-allocation by 1 next to the reserve REJECTS");
    c.allocs[0].amount = TREASURY_RAW - POOL - 1;
    CHECK(nodus_witness_v2_gen_v3_validate(c.cfg) != 0,
          "P.2: under-allocation by 1 next to the reserve REJECTS");
    /* (c) the exact composition */
    c.allocs[0].amount = TREASURY_RAW - POOL;
    CHECK(nodus_witness_v2_gen_v3_validate(c.cfg) == 0,
          "P.2: allocations + bonds + reserve == total is ACCEPTED");
    OK();

    /* and it DERIVES: the reserve is the committed pool, it is not
     * claimable, and the conservation invariant closes over it */
    char dir[128];
    CHECK(mkdir_tmp(dir, "p2pool") == 0, "tmpdir");
    OK();
    CHECK(nodus_witness_v2_gen_derive_v3(dir, c.cfg, NULL) == 0,
          "the accounted composition derives");
    OK();
    char path[600];
    nodus_witness_t *w = open_chain(dir, path);
    CHECK(w != NULL, "open");
    OK();
    CHECK(q1(w->db, "SELECT reward_pool FROM supply_tracking WHERE id=1")
              == (int64_t)POOL,
          "supply_tracking.reward_pool is seeded with reward_pool_initial");
    CHECK(q1(w->db, "SELECT genesis_supply FROM supply_tracking WHERE id=1")
              == (int64_t)DNAC_DEFAULT_TOTAL_SUPPLY,
          "the genesis supply is still the FIXED total (the reserve is "
          "carved out of it, never added)");
    CHECK(q1(w->db, "SELECT COALESCE(SUM(remaining),-1) FROM v2_dist_state")
              == (int64_t)(TREASURY_RAW - POOL),
          "the claim reserve is the allocations only — the pool is not "
          "claimable");
    CHECK(nodus_witness_v2_supply_check(w) == 0,
          "genesis == bonds + unclaimed + reward_pool: the invariant "
          "closes at genesis");
    close_chain(w);
    rmrf(dir);

    /* reward_divisor_log2 has ONE legal value (decision: pool / 65 536);
     * payout_interval_epochs must be >= 1 (the payday divides by it). */
    c.cfg->reward_divisor_log2 = 15;
    CHECK(nodus_witness_v2_gen_v3_validate(c.cfg) != 0,
          "a divisor other than 2^16 REJECTS");
    c.cfg->reward_divisor_log2 = NODUS_V2_GEN_REWARD_DIVISOR_LOG2;
    c.cfg->payout_interval_epochs = 0;
    CHECK(nodus_witness_v2_gen_v3_validate(c.cfg) != 0,
          "a zero payout interval REJECTS");
    c.cfg->payout_interval_epochs = 2;
    CHECK(nodus_witness_v2_gen_v3_validate(c.cfg) == 0,
          "any positive payout interval is a legal choice");
    /* the retired inflation start: only 0 */
    c.cfg->inflation_start_block = 1;
    CHECK(nodus_witness_v2_gen_v3_validate(c.cfg) != 0,
          "P2-4: a nonzero (retired) inflation_start_block REJECTS");
    cfg_free(&c);

    OK();
    printf("  ok: the reserve is counted, committed and closed over\n");
    return 0;
}

static int test_defect_L2F4(void) {
    printf("§3.2 L2-F4 — a graduation-malformed validator row\n");
    cfgbox_t c;

    /* An ALL-ZERO fingerprint: the validator merkle leaf legally hashes
     * 128 zero bytes, so genesis would succeed and the chain would then
     * FAULT -2 at its first RETIRING graduation — a deterministic halt.
     * KILL: remove the nodus_witness_v2_epoch_val_rec_ok call and this
     * config derives a complete, permanently-doomed chain. */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    memset(c.cfg->validators[0].unstake_destination_fp, 0,
           DNAC_FINGERPRINT_SIZE);
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "an all-zero unstake_destination_fp REJECTS");
    cfg_free(&c);

    /* a SHORT fingerprint (NUL at 64 instead of 128) */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    memset(c.cfg->validators[1].unstake_destination_fp + 64, 0, 65);
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "a short unstake_destination_fp REJECTS");
    cfg_free(&c);

    /* UPPERCASE hex — accepted by a naive hex check, refused by the
     * graduation predicate (which demands lowercase) */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    /* set an explicit uppercase digit rather than case-flipping whatever
     * the digest happened to produce — the rejection must not depend on
     * the content of a hash */
    c.cfg->validators[2].unstake_destination_fp[7] = 'A';
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "an UPPERCASE-hex character in the fingerprint REJECTS");
    cfg_free(&c);

    /* a missing NUL terminator at index 128 */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    c.cfg->validators[4].unstake_destination_fp[128] = 'a';
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "an unterminated fingerprint REJECTS");
    cfg_free(&c);

    /* General multisig (decision 2026-09-29-general-multisig.md, design
     * F4.4): a genesis row's destination is an ADDRESS checked by SHAPE
     * only — the Foundation MULTISIG address, which no single
     * unstake_destination_pubkey derives, is ACCEPTED on every seat.
     * KILL: restore the former "fp == SHA3-512(dest pubkey)" rule and
     * this config refuses. */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    {
        static const char hexd[] = "0123456789abcdef";
        uint8_t keys[3 * DNAC_PUBKEY_SIZE];
        uint8_t desc[DNA_MSIG_MAX_DESC_LEN];
        uint8_t addr[64];
        size_t dlen = 0;
        for (int k = 0; k < 3; k++)
            memset(keys + (size_t)k * DNAC_PUBKEY_SIZE, 0x31 + k,
                   DNAC_PUBKEY_SIZE);          /* ascending by construction */
        CHECK(dna_msig_desc_encode(2, 3, keys, desc, sizeof(desc),
                                   &dlen) == 0 &&
              dna_msig_address(desc, dlen, addr) == 0,
              "2-of-3 Foundation-style address");
        for (uint16_t i = 0; i < c.cfg->n_validators; i++) {
            uint8_t *fp = c.cfg->validators[i].unstake_destination_fp;
            for (int b = 0; b < 64; b++) {
                fp[2 * b]     = (uint8_t)hexd[addr[b] >> 4];
                fp[2 * b + 1] = (uint8_t)hexd[addr[b] & 0xF];
            }
            fp[128] = 0;
        }
    }
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) == 0,
          "every genesis seat paying the Foundation MULTISIG address is "
          "ACCEPTED (address shape only, no pubkey derivation)");
    cfg_free(&c);

    /* an out-of-range commission */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    c.cfg->validators[6].commission_bps =
        (uint16_t)(DNAC_COMMISSION_BPS_MAX + 1);
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "commission_bps above the maximum REJECTS");
    cfg_free(&c);

    OK();
    printf("  ok: every graduation-malformed row is refused at config time\n");
    return 0;
}

static int test_defect_L2F3(void) {
    printf("§3.3 L2-F3 — the claim height window\n");
    cfgbox_t c;

    /* [0,0]: the codec accepts it (start <= end), the supply equation
     * still balances (the value counts as unclaimed distribution), and
     * the treasury is stranded FOREVER — no block height satisfies the
     * gate, because genesis is height 0 and carries no claims.
     * KILL: remove the window pin and this derives a dead chain. */
    CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
    OK();
    c.cfg->claim_end_height = 0;
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "a [0,0] claim window REJECTS");

    /* a merely NARROW window: satisfiable, but under DNA_POSTDL_RETAIN
     * anything unclaimed at expiry is stranded just the same */
    c.cfg->claim_end_height = 1000;
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "a narrow [0,1000] claim window REJECTS");

    /* a late START strands every claim before it and is equally refused */
    c.cfg->claim_start_height = 5;
    c.cfg->claim_end_height   = UINT64_MAX;
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "a non-zero claim_start_height REJECTS");

    c.cfg->claim_start_height = 0;
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) == 0,
          "[0, UINT64_MAX] is ACCEPTED (positive control)");
    cfg_free(&c);

    OK();
    printf("  ok: only the pinned window derives\n");
    return 0;
}

static int test_defect_L2F2(void) {
    printf("§3.4 L2-F2 — total_claimable is tied to the leaves\n");

    /* PART A — the guard itself, over the exact leaf set the builder
     * hands it. dna_dist_check_totals had ONE production caller and it
     * was inside the seam step this builder replaces; this proves the
     * call is load-bearing on the leaf set, not merely present. */
    {
        dna_dist_leaf_t L[3];
        memset(L, 0, sizeof(L));
        for (int i = 0; i < 3; i++) {
            L[i].leaf_version  = DNA_DIST_VERSION;
            L[i].source_id_len = (uint16_t)NODUS_V2_GEN_SRCID_LEN;
            L[i].source_id[0]  = (uint8_t)(0x30 + i);
            L[i].source_id[63] = (uint8_t)i;
            L[i].source_amount = SPLIT3_EACH;
        }
        CHECK(dna_dist_check_totals(L, 3, 1, 1, DNA_DISTROUND_FLOOR,
                                    TREASURY_RAW) == 0,
              "the leaf set totals the treasury (positive control)");
        CHECK(dna_dist_check_totals(L, 3, 1, 1, DNA_DISTROUND_FLOOR,
                                    TREASURY_RAW + 1) != 0,
              "a total_claimable one raw unit HIGH is caught");
        CHECK(dna_dist_check_totals(L, 3, 1, 1, DNA_DISTROUND_FLOOR,
                                    TREASURY_RAW - 1) != 0,
              "a total_claimable one raw unit LOW is caught");
        /* a zero-amount leaf can never carry claimable value */
        L[1].source_amount = 0;
        CHECK(dna_dist_check_totals(L, 3, 1, 1, DNA_DISTROUND_FLOOR,
                                    SPLIT3_EACH * 2) != 0,
              "a zero-amount leaf is refused, not silently summed as 0");
    }

    /* PART B — through the builder. A leaf set that does not total the
     * supply-derived claimable REJECTS.
     *
     * HONEST ANTI-VACUITY NOTE (rewritten after review R1):
     *
     * PART B's input is ALSO caught by Rule P.2 (§3.1), so deleting the
     * dna_dist_check_totals call would not fail this assertion. That is
     * a real limitation and it is stated rather than papered over.
     *
     * R1 found the counterexample the first version of this note
     * denied: a ZERO-AMOUNT leaf passed P.2 (it contributes nothing to
     * the sum) and passed the duplicate check (dna_dist_leaf_cmp
     * compares source_id ONLY), and was rejected solely inside
     * check_totals → dna_dist_converted. That gap is now closed by an
     * explicit `amount < 1` guard in gen_plan_build, covered by §3.7
     * below — an earlier, clearer refusal than a conversion-time one.
     *
     * With that guard in place and the manifest's committed 1:1 FLOOR
     * conversion, check_totals and P.2 are now genuinely mutually
     * redundant on this path: neither has an input the other misses.
     * The call is therefore DEFENCE IN DEPTH, not a uniquely-triggered
     * check, and it earns its place only against a future conversion
     * ratio that is not 1:1 — where rounding and overflow become
     * reachable and P.2 alone would not see them. Labelled honestly so
     * a later reader does not mistake PART B for a kill it is not. */
    {
        cfgbox_t c;
        CHECK(cfg_make(&c, 0, 3, 0) == 0, "cfg");
        OK();
        c.allocs[2].amount = SPLIT3_EACH - 1000;
        CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
              "a leaf set that under-totals the claimable REJECTS");
        c.allocs[2].amount = SPLIT3_EACH;
        CHECK(nodus_witness_v2_gen_config_validate(c.cfg) == 0,
              "restored (positive control)");

        /* a duplicate source_id would collide two claim identities */
        memcpy(c.allocs[1].source_id, c.allocs[0].source_id,
               NODUS_V2_GEN_SRCID_LEN);
        CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
              "a duplicate allocation source_id REJECTS");
        cfg_free(&c);
    }

    OK();
    printf("  ok: the committed total_claimable cannot lie about the "
           "leaves\n");
    return 0;
}

static int test_defect_L2F1(void) {
    printf("§3.5 L2-F1 — an absent supply row is a FAILURE, not a skip "
           "(version-3 rule: a height-0 row OR a stored genesis document "
           "means a genesis EXISTS)\n");

    /* ── the scoping half: a legacy / pre-genesis DB is UNCHANGED ──── */
    {
        char dir[128];
        CHECK(mkdir_tmp(dir, "f1_legacy") == 0, "tmpdir");
        OK();
        nodus_witness_t *w = calloc(1, sizeof(*w));
        CHECK(w != NULL, "handle");
        OK();
        w->cached_committee_epoch_start = UINT64_MAX;
        snprintf(w->data_path, sizeof(w->data_path), "%s", dir);
        uint8_t id16[16];
        memset(id16, 0x5A, sizeof(id16));
        CHECK(nodus_witness_create_chain_db(w, id16) == 0, "legacy db");
        CHECK(q1(w->db, "SELECT COUNT(*) FROM supply_tracking") == 0,
              "a fresh db has NO supply row (pre-genesis)");
        CHECK(nodus_witness_v2_supply_check(w) == 0,
              "SCOPE: a db with no v2_blocks table still returns 0 — the "
              "legitimate legacy pre-genesis path is NOT weakened");

        /* v2_blocks now EXISTS but holds no genesis: still pre-genesis */
        CHECK(nodus_witness_db_migrate_v2s12(w) == 0, "migrate to S12");
        CHECK(q1(w->db, "SELECT COUNT(*) FROM v2_blocks") == 0,
              "no block committed");
        CHECK(nodus_witness_v2_supply_check(w) == 0,
              "SCOPE: v2_blocks present but empty still returns 0");

        /* R3-W4-S: climb the SAME handle straight to the live rung —
         * S16 since tokenomics-v3 P2 (P1 had moved it from S14 to S15:
         * the Comet stores, the out-of-root attendance tables, and now
         * the reward tables). No genesis document is ever stored here —
         * only the migration ran, never nodus_witness_v2_gen_derive_v3 —
         * so this is the version-3-schema analogue of the S12 case just
         * above: a fresh S16 catalogue with no stored genesisDoc row must
         * stay honest pre-genesis, not be mistaken for a committed
         * genesis merely because the Comet stores now exist. */
        CHECK(nodus_witness_db_migrate_v2s16(w) == 0, "migrate to S16");
        CHECK(q1(w->db, "SELECT COUNT(*) FROM v2_blocks") == 0,
              "still no block committed");
        CHECK(nodus_witness_v2_supply_check(w) == 0,
              "SCOPE: S16 tables (cmt_state included) present, no stored "
              "genesisDoc, no supply row: still honest pre-genesis");
        close_chain(w);
        rmrf(dir);
    }

    /* ── the defect half: a chain WITH a genesis must fail ─────────────
     * R3 W3 (D-17 rev 10 (8)/(9)): version 3 — the merged tree's
     * post-open chain-role gate now refuses a version-2 chain on
     * reopen, and nodus_witness_v2_supply_check's fail-closed property
     * is lane-independent.
     *
     * R3-W4-S (D-17 rev 11 (11), the obligation this closes): a
     * version-3 chain never writes the height-0 v2_blocks row this
     * probe used to depend on exclusively — its genesis lives ONLY as
     * the stored "genesisDoc" document in cmt_state. Before this fix
     * the assertion below was RED: nodus_rt_core_invariant's genesis
     * probe saw no height-0 row, never looked at cmt_state, and
     * returned 0 (SKIPPED) instead of -1 — fail-OPEN on the exact chain
     * shape this whole test derives. */
    {
        cfgbox_t c;
        CHECK(cfg_make_v3_ex(&c, 0, 1, 0) == 0, "cfg (version 3)");
        char dir[128];
        CHECK(mkdir_tmp(dir, "f1_pure") == 0, "tmpdir");
        OK();
        CHECK(nodus_witness_v2_gen_derive_v3(dir, c.cfg, NULL) == 0, "derive");
        OK();
        nodus_witness_t *w = open_chain(dir, NULL);
        CHECK(w != NULL, "open");
        OK();
        CHECK(nodus_witness_v2_supply_check(w) == 0,
              "the gate PASSES on the intact chain (positive control)");

        /* Delete the row the whole invariant is evaluated against.
         * KILL: with the old unconditional `return 0` this check
         * returns 0 and the assertion below FAILS — the invariant was
         * skipped, not failed, for the life of the chain. On a
         * version-3 chain this stayed true even after L2-F1's original
         * fix, because that fix only ever looked for the height-0
         * v2_blocks row, which THIS chain shape never writes. */
        CHECK(run_sql(w->db, "DELETE FROM supply_tracking") == 0, "delete");
        CHECK(q1(w->db, "SELECT COUNT(*) FROM supply_tracking") == 0,
              "the row is gone");
        CHECK(nodus_witness_v2_supply_check(w) != 0,
              "an absent supply row on a version-3 chain that HAS a "
              "stored genesis document FAILS CLOSED (it is no longer "
              "silently skipped just because no height-0 row exists)");
        close_chain(w);
        rmrf(dir);
        cfg_free(&c);
    }

    OK();
    printf("  ok: absent row fails post-genesis (both a height-0 row and a "
           "stored genesis document count as \"genesis exists\"), "
           "unchanged pre-genesis (including a bare S14 climb)\n");
    return 0;
}

/* §3.6 L1-F1 — DELETED by tokenomics-v3 P4 (OBLIGATION
 * atlas-dec-71525f3b). Its SUBJECT was the version-2 lane: it derived a
 * version-2 chain and asserted that the production open path refused to
 * reopen it. The derivation it called is deleted. The property L1-F1
 * originally proved — validator_stats and chain_config_history travel to
 * a JOINER through the genesis bundle — is covered by test_v2_bundle.c's
 * test_v3_bundle (validator_stats is among its V3_TBL digests). */

/* ════════════════════════════════════════════════════════════════════
 * §3.7 — review R1-F4: a zero-amount allocation leaf
 *
 * The gap R1 found: a leaf with amount 0 passed Rule P.2 (it adds
 * nothing to the sum) AND passed the duplicate check (dna_dist_leaf_cmp
 * compares source_id only, shared/dnac/manifest_wire.c:331-339), so
 * nodus_witness_v2_gen_config_validate answered YES for a config that
 * nodus_witness_v2_gen_derive then refused deeper in, inside
 * dna_dist_leaf_hash. An oracle that disagrees with the thing it is an
 * oracle for is worse than no oracle.
 *
 * ANTI-VACUITY STATUS — MEASURED, NOT ASSERTED. Three mutation runs:
 *   M1: `amount < 1` guard disabled          → SURVIVED
 *   M2: dna_dist_check_totals call disabled  → SURVIVED
 *   M3: BOTH disabled together               → KILLED (rc 1, this exact
 *       assertion: "a zero-amount leaf REJECTS even though the totals
 *       balance")
 *
 * So the two guards are MUTUALLY REDUNDANT on this input and neither
 * dies alone — the same shape the O12 M8 and O13 M12 campaigns hit,
 * where a doubly-defended property needs a COMPOUND mutant. There is
 * no third, hidden rejector; an earlier version of this note claimed
 * one existed, and it was wrong because M1 and M2 were only ever run
 * in isolation.
 *
 * What this section therefore proves: the PAIR is load-bearing. Delete
 * either guard and the property still holds; delete both and it does
 * not. That is a real kill, stated at the granularity at which it is
 * true.
 *
 * R1-F4's claim that config_validate ACCEPTS a zero-amount leaf is
 * REFUTED: it rejects, via check_totals → dna_dist_converted even
 * before the explicit guard was added.
 * ══════════════════════════════════════════════════════════════════ */
static int test_zero_amount_leaf(void) {
    printf("§3.7 R1-F4 — a zero-amount allocation leaf REJECTS\n");

    cfgbox_t c;
    CHECK(cfg_make(&c, 0, 3, 0) == 0, "cfg"); OK();

    /* Move leaf[2]'s whole amount onto leaf[1] and zero leaf[2]. The sum
     * is UNCHANGED, so Rule P.2 and dna_dist_check_totals both still
     * balance exactly — only the amount bound can fire. */
    c.allocs[1].amount += c.allocs[2].amount;
    c.allocs[2].amount  = 0;
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
          "a zero-amount leaf REJECTS even though the totals balance");
    OK();

    /* Positive control: restore a non-zero split and it validates, so
     * the rejection above is the amount and not the redistribution. */
    c.allocs[2].amount  = 1;
    c.allocs[1].amount -= 1;
    CHECK(nodus_witness_v2_gen_config_validate(c.cfg) == 0,
          "the same shape with amount 1 validates"); OK();

    cfg_free(&c);
    printf("  ok: config_validate no longer accepts what derive refuses\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §4 — fail-closed
 * ══════════════════════════════════════════════════════════════════ */

/* Does `dir` hold any witness db or a leftover scratch dir? */
static int dir_is_clean(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return -1;
    struct dirent *e;
    int clean = 1;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        clean = 0;
        break;
    }
    closedir(d);
    return clean;
}

static int test_fail_closed(void) {
    printf("§4 a refused derivation leaves NOTHING behind\n");

    /* a config that fails the exact-count rule.
     * tokenomics-v3 P4: derived through the version-3 entry (the
     * version-2 one is deleted), over a COMPLETE document mutated after
     * completion, so the count is its only defect. */
    {
        cfgbox_t c;
        CHECK(cfg_make_v3_ex(&c, 0, 1, 0) == 0, "cfg");
        char dir[128];
        CHECK(mkdir_tmp(dir, "fc_p1") == 0, "tmpdir");
        OK();
        c.cfg->n_validators = (uint16_t)(N_VAL - 1);
        c.allocs[0].amount = TREASURY_RAW + DNAC_SELF_STAKE_AMOUNT;
        CHECK(nodus_witness_v2_gen_derive_v3(dir, c.cfg, NULL) != 0,
              "the derivation is REFUSED");
        CHECK(dir_is_clean(dir) == 1,
              "and the data path is untouched — no chain db, no scratch");
        rmrf(dir);
        cfg_free(&c);
    }

    /* a build whose epoch length disagrees with the config.
     * The config commits DNAC_EPOCH_LENGTH because that value reaches
     * the chain id through the epoch-keyed vset snapshots; a build that
     * disagrees must refuse LOUDLY instead of deriving a silently
     * different chain id from the same config bytes. */
    {
        cfgbox_t c;
        CHECK(cfg_make_v3_ex(&c, 0, 1, 0) == 0, "cfg");
        char dir[128];
        CHECK(mkdir_tmp(dir, "fc_epoch") == 0, "tmpdir");
        OK();
        c.cfg->epoch_length = (uint64_t)DNAC_EPOCH_LENGTH + 1;
        CHECK(nodus_witness_v2_gen_derive_v3(dir, c.cfg, NULL) != 0,
              "an epoch_length this build cannot honour is REFUSED");
        CHECK(dir_is_clean(dir) == 1, "nothing left behind");
        rmrf(dir);
        cfg_free(&c);
    }

    /* an unknown config version — and the RETIRED ones. 5 is a schema
     * that never existed; 3 is the version-3 document W-A retired (no
     * treasury pools); 2 is the pure-V2 schema whose derivation is gone
     * (OBLIGATION atlas-dec-71525f3b).
     * MUTANT KILLED: restoring `config_version == 3` (or 2) in
     * gen_plan_build. */
    {
        cfgbox_t c;
        CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
        OK();
        /* HF-10 WP6: version 6 (vesting unlock_block) is now a known
         * version, so the first unknown one is V6 + 1. */
        c.cfg->config_version = NODUS_V2_GEN_CONFIG_VERSION_V6 + 1;
        CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
              "an unknown config_version REJECTS");
        /* general multisig (ONAY 2): version 4 — W-A/W-C's document
         * without the genesis outputs — is RETIRED.
         * KILLED BY: restoring `config_version == 4` in gen_plan_build. */
        c.cfg->config_version = NODUS_V2_GEN_CONFIG_VERSION_V4;
        CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
              "the retired version-4 schema REJECTS (general multisig)");
        c.cfg->config_version = 3u;
        CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
              "the retired version-3 schema REJECTS (W-A)");
        c.cfg->config_version = 2u;
        CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
              "the deleted version-2 schema REJECTS");
        c.cfg->config_version = NODUS_V2_GEN_CONFIG_VERSION_V5;
        CHECK(nodus_witness_v2_gen_config_validate(c.cfg) == 0,
              "version 5 is ACCEPTED (positive control)");
        cfg_free(&c);
    }

    /* ── A VERSION-3 BODY WITH NO VERSION-3 TAIL.
     *
     * Every tail field is zero (the struct is calloc'd and cfg_make never
     * touches them), which is a document with no consensus protocol and
     * no genesis time.
     *
     * WHERE EACH REFUSAL COMES FROM, named so a future reader does not
     * have to guess which function owns the rule:
     *
     *   nodus_witness_v2_gen_config_validate   ACCEPTS it — and that is
     *       DELIBERATE, not a hole. It answers one question: "do the
     *       SHARED rules (gen_plan_build) hold?" (the @return note in
     *       nodus_witness_v2_gen.h). For this config they do. A 0 here
     *       means "the shared rules pass", never "derivable". Asserting
     *       the 0 pins that scope: if someone later makes this function
     *       tail-aware, this line fails and points them here.
     *   nodus_witness_v2_gen_v3_validate       REFUSES, and for the
     *       RIGHT reason — consensus_protocol is 0, not cometbft. It is
     *       the version-3 verdict, and nodus_witness_v2_gen_derive_v3
     *       runs it first.
     *
     * (Before tokenomics-v3 P4 this case also asserted that the version-2
     * encoder, source binding and derivation refused this config; all
     * three are deleted.) */
    {
        cfgbox_t c;
        CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
        OK();

        CHECK(c.cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V5 &&
              c.cfg->consensus_protocol == 0 &&
              c.cfg->genesis_time_ms == 0 &&
              c.cfg->n_comet_validators == 0,
              "the tail fields of a body-only config are all zero");
        CHECK(nodus_witness_v2_gen_config_validate(c.cfg) == 0,
              "config_validate answers the SHARED rules only, and they "
              "hold — it is not the version-3 verdict");
        CHECK(nodus_witness_v2_gen_v3_validate(c.cfg) != 0,
              "the version-3 verdict REFUSES it: consensus_protocol is 0, "
              "and a genesis that does not name its consensus has no "
              "validity rules");

        char dir[128];
        CHECK(mkdir_tmp(dir, "v2body_v3ver") == 0, "tmpdir");
        OK();
        CHECK(nodus_witness_v2_gen_derive_v3(dir, c.cfg, NULL) != 0,
              "the derivation is REFUSED");
        CHECK(dir_is_clean(dir) == 1, "and left nothing behind");
        rmrf(dir);
        cfg_free(&c);
    }

    /* zero allocations: a distribution with no leaves has no identity */
    {
        cfgbox_t c;
        CHECK(cfg_make(&c, 0, 1, 0) == 0, "cfg");
        OK();
        c.cfg->n_allocs = 0;
        CHECK(nodus_witness_v2_gen_config_validate(c.cfg) != 0,
              "zero allocations REJECT");
        cfg_free(&c);
    }

    /* the canonical encoding is stable and order-independent.
     * tokenomics-v3 P4: asserted on the version-3 DOCUMENT (the
     * version-2 encoder of the body alone is deleted); the Comet rows are
     * filled in canonical order by _v3_fill_comet_rows, so the whole
     * document — body and tail — must be byte-identical. */
    {
        cfgbox_t f, r;
        CHECK(cfg_make_v3_ex(&f, 0, 3, 0) == 0, "cfg forward");
        CHECK(cfg_make_v3_ex(&r, 0, 3, 1) == 0, "cfg reversed");
        OK();
        uint8_t *bf = NULL, *br = NULL;
        size_t lf = 0, lr = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(f.cfg, &bf, &lf) == 0 &&
              nodus_witness_v2_gen_v3_encode(r.cfg, &br, &lr) == 0,
              "both configs encode");
        CHECK(lf == lr && bf && br && memcmp(bf, br, lf) == 0,
              "the canonical encoding is byte-identical regardless of the "
              "caller's array order");
        /* and it is not trivially empty */
        CHECK(lf > NODUS_V2_GEN_CFG_TAG_LEN + 30, "the encoding is real");
        free(bf);
        free(br);
        cfg_free(&f);
        cfg_free(&r);
    }

    OK();
    printf("  ok: every refusal is total; the encoding is canonical\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §5-§11 — THE VERSION-3 GENESIS DOCUMENT (D-18 rev 4, W2 / R3-C1b)
 *
 * Every vector below comes from shared/dnac/tests/genesis_v3_oracle.py,
 * which re-derives the layout in Python from the byte table in
 * nodus_witness_v2_gen.h and NEVER calls this C.  Its stage-1 control leg
 * is §5 here: the same constant, over the body the version-3 document
 * carries (the version-2 encoder that wrote it alone is deleted).  If
 * §5 fails, the oracle's model of the container is wrong and no §6 vector
 * means anything — which is exactly why §5 runs first and says so.
 *
 * ⚠ THE KAT SECTIONS DEPEND ON THE BUILD'S ECONOMIC CONSTANTS.
 * DNAC_EPOCH_LENGTH, DNAC_BLOCKS_PER_YEAR and DNAC_DECIMAL_UNIT are
 * `#ifndef`-guarded and reach the encoding, so a binary built with -D
 * overrides (the Genesis Protocol short-epoch scenarios do exactly that)
 * encodes different bytes.  Those sections then DO NOT RUN and say so on
 * stdout and in the summary.  A skip is not a pass: the count is printed
 * separately and the relative checks (§7 sensitivity, §8 rejects, §9
 * document, §10 derivation, §11 row equality) run at ANY constants.
 * ══════════════════════════════════════════════════════════════════ */

static int g_kat_skipped = 0;

/* The constants the vectors were generated at (the shipped defaults:
 * dnac.h:72, :137, :172, :187 and nodus_witness_emission.h:48, :53 —
 * the header's lines since tokenomics-v3 P2 cut it down). */
static int kat_constants_match(void) {
    return (uint64_t)DNAC_EPOCH_LENGTH        == 720ULL &&
           (uint64_t)DNAC_BLOCKS_PER_YEAR     == 6307200ULL &&
           (uint64_t)DNAC_DECIMAL_UNIT        == 100000000ULL &&
           (uint64_t)DNAC_SELF_STAKE_AMOUNT   == 1000000000000000ULL &&
           (uint64_t)DNAC_DEFAULT_TOTAL_SUPPLY == 100000000000000000ULL &&
           (unsigned)DNAC_COMMITTEE_SIZE      == 7u;
}

static void kat_announce_skip(const char *section) {
    g_kat_skipped++;
    printf("  ⚠ %s NOT RUN — this binary's economic constants differ from "
           "the vectors' (epoch=%llu blocks_per_year=%llu decimal=%llu). "
           "That coverage did NOT happen.\n", section,
           (unsigned long long)DNAC_EPOCH_LENGTH,
           (unsigned long long)DNAC_BLOCKS_PER_YEAR,
           (unsigned long long)DNAC_DECIMAL_UNIT);
}

/* Compare raw bytes against a lowercase-hex literal. */
static int hex_eq(const uint8_t *b, size_t n, const char *hex) {
    static const char d[] = "0123456789abcdef";
    if (strlen(hex) != n * 2) return 0;
    for (size_t i = 0; i < n; i++) {
        if (hex[2 * i]     != d[b[i] >> 4])   return 0;
        if (hex[2 * i + 1] != d[b[i] & 0x0F]) return 0;
    }
    return 1;
}

/* ── the oracle's vectors ────────────────────────────────────────────
 * genesis_v3_oracle.py, stage 1 and stage 2 output — RE-PINNED
 * 2026-09-24 (tokenomics-v3 P2) by the ORCHESTRATOR: the oracle's
 * fixtures were moved to the SAME legal composition as the C fixtures
 * below (inflation_start_block 0; the single treasury allocation reduced
 * by exactly reward_pool_initial — Rule P.2 counts the reserve); the
 * control constant was first checked against the C encoder (§5 passed
 * with it) and only then written into the oracle, which then emitted
 * A-D. The lengths did not change (no field added or removed). Honest
 * label: the oracle is an independent transcription of the layout, but
 * the P2 fixture change was made in both by the same session — the
 * vectors are cross-implementation for the ENCODING, self-consistent
 * for the fixture composition. */

#define KAT_GENESIS_TIME_MS  1767225600000ULL   /* 2026-01-01T00:00:00Z */
/* The BODY length for the §0 composition (7 validators, 1 allocation) —
 * a pure function of the field widths, so it holds at any economic
 * constants. It was the whole length of the version-2 encoding, which is
 * where the constant's name comes from; since tokenomics-v3 P4 deleted
 * that encoder it is used as "where the version-3 tail begins". W-A does
 * not change the body's LENGTH (only its config_version field reads 4). */
#define KAT_V2_ENC_LEN       37481u
/* W-A: the treasury block appended after payout_interval_epochs —
 * 9 × (pool_id u32 + balance u64) = 108 bytes, no count field
 * (nodus_witness_v2_gen.h layout table). */
#define KAT_TREASURY_LEN     108u
/* W-C: the two governed fee parameters appended after the treasury block
 * — gas_price_raw_per_unit u64be ‖ token_create_fee_raw u64be = 16 bytes
 * (nodus_witness_v2_gen.h layout table). The document now ENDS with
 * them, so the treasury block sits KAT_FEE_LEN bytes before the end. */
#define KAT_FEE_LEN          16u
/* Document lengths: the version-3 lengths the oracle pinned (A/D 56121,
 * B 56130, C 56131) + KAT_TREASURY_LEN + KAT_FEE_LEN — ARITHMETIC on the
 * header's layout table, not a value read back from this build. The
 * oracle must reproduce them. */
/* General multisig (config_version 5, decision ONAY 2): the genesis
 * outputs section — genesis_output_count u32be then 72 bytes each —
 * appended after the fee fields. The A-D fixtures carry NO outputs, so
 * it is the 4-byte zero count and the document now ENDS with it. */
#define KAT_GENOUT_LEN       4u
#define KAT_A_ENC_LEN        (56121u + KAT_TREASURY_LEN + KAT_FEE_LEN + \
                              KAT_GENOUT_LEN)
#define KAT_B_ENC_LEN        (56130u + KAT_TREASURY_LEN + KAT_FEE_LEN + \
                              KAT_GENOUT_LEN)
#define KAT_C_ENC_LEN        (56131u + KAT_TREASURY_LEN + KAT_FEE_LEN + \
                              KAT_GENOUT_LEN)
#define KAT_D_ENC_LEN        (56121u + KAT_TREASURY_LEN + KAT_FEE_LEN + \
                              KAT_GENOUT_LEN)

/* §5 CONTROL (general multisig, ONAY 2): every fixture validator's
 * unstake_destination_pubkey is ALL ZERO (a genesis row must carry zeros —
 * decision ONAY 2 item 2), and those 7 × 2592 bytes are part of the body
 * it hashes (config_version rewritten to 2). PINNED 2026-09-29 from
 * shared/dnac/tests/genesis_v3_oracle.py stage 5 (written by an agent that
 * did not read this C). RETIRED value (dest pubkey = pubkey ^ 0x5A, the
 * oracle's control leg):
 *   0cbe6f4e880dc2c6a0de91d5071388c9a42be63a4aac2d44ab76f467a936d50c
 *   f8a591d9c91044e77f276b9878884de976753de7f98e07cb1d51dc713961b349 */
static const char *KAT_V2_ENC_SHA =
    "142c5ea8484e20972b62cbb661abf8d4d8f82f3d9762abe67bc09bc6c16b838b"
    "c2e7d233bda95954e6c667b48dafd4b2dd8bdc0400e5b05e4e8e3de9f9a7fe02";

/* ═══ A-D history (final pre-testnet wipe) ═══════════════════════════════
 * The A-D vectors moved three times in this package, each time re-emitted
 * by shared/dnac/tests/genesis_v3_oracle.py (author != auditor), never by
 * the executor that wrote this C:
 *   W-A — config_version 4, the 108-byte treasury block appended (A, C, D:
 *         nine zero balances, pool_id 1..9; B: the decision's nine
 *         balances — see cfg_make_v3_b);
 *   W-C — gas_price_raw_per_unit u64be ‖ token_create_fee_raw u64be after
 *         the treasury block (A-D carry the builder defaults 121 and 10^11);
 *   ONAY 2 — config_version 5, the genesis-output section, zeroed
 *         destination pubkeys (below).
 * RETIRED version-3 values (the oracle's stage-1b control legs):
 *   A enc  a5934c09…5ce4502f  (chain id / src commit coincide with it)
 *   B enc  fa31562c…b6e3bffc  id d0a9867a…462be5e0  src c3c53638…ff57bb32
 *   C enc  b0a098ec…04394b92  (chain id coincides)
 *   D enc  b7ceb634…5ebbba07  id 61b3aaa2…9b0ccc1b
 * RETIRED W-A (config_version 4 without the fee fields) values — the
 * oracle's stage-1c control legs:
 *   A enc ac56a97e7f667214901778e0902d12112f6f6254bf5499ddeb70efdab964c1e4
 *         15cff91f260ff90b012c4b6ae6708e140cc89069e981fe6c4c23f4a4c36a8ac8
 *         (chain id / src commit coincide with it)
 *   B enc 9cbeb91319daf8824edf5beec9edab8b9f351972dbde46b8156649adcfbd9724
 *         f8301804ba0b3300d055485ad7d6935268ad73ffecf7e62d9be583168890add8
 *     id  7cf8754ec6d5d6a50861467cda6c9ae099b2aef6a7a17a7e5b7615896c3cdf5e
 *     src 885dbfea8e85e49b8b1df57a06bac1e7536e4e37bc53bf2604a615437e4906fe
 *         25d74c3b2c7c6744a4bd5ca89e6c9a4b498052192b49a77ca5a451fd0e9d0041
 *   C enc dd200e6cadde21220a3742240699b5568b7db364fb7e64d303650304cdc3e5f3
 *         0f8939ef658321cc35d6075f56a3975e6f0c6e65e116b3571a1e3d7bf8ed14eb
 *         (chain id coincides)
 *   D enc e1a72f175f15a704f327565f4f836f62882602d6e2521a31e8349d57d647ba79
 *         51a21f436c787e6afbd87ffda811d39fa097025c224dfa31b34bd77bb97f9ab0
 *     id  697cf6c3d4f57e1fcb95c83722aa4f6d938467ab4c4757d6996bc6cf90058ece
 * ════════════════════════════════════════════════════════════════════════ */
/* General multisig (ONAY 2) — the current A-D vectors:
 * config_version reads 5, the 4-byte genesis-output count (0 for A-D)
 * ends the document, and every validator's unstake_destination_pubkey
 * is all zero. PINNED 2026-09-29 from shared/dnac/tests/genesis_v3_oracle.py
 * stage 5 (V5_A-D; written by an agent that did not read this C). */
static const char *KAT_A_ENC_SHA =
    "19e04a18fa53e9fc2db78e815a88ff82edde51b3e480ecd47d0bbd76fd8fb973"
    "596f78a639039c59dea63e16b7a61e6335e56ec5e1b5c51832c93567441e59bb";
static const char *KAT_A_CHAIN_ID =
    "19e04a18fa53e9fc2db78e815a88ff82edde51b3e480ecd47d0bbd76fd8fb973";
static const char *KAT_A_SRC_COMMIT =
    "19e04a18fa53e9fc2db78e815a88ff82edde51b3e480ecd47d0bbd76fd8fb973"
    "596f78a639039c59dea63e16b7a61e6335e56ec5e1b5c51832c93567441e59bb";

static const char *KAT_B_ENC_SHA =
    "0fed9c2a47f1df772e8b656c9857fd43163628010b26f591f39b74d28bce51a5"
    "cf48f8991eb55a1d3d8281f2000bec411d33e93071b7ca627213833c5512df72";
static const char *KAT_B_CHAIN_ID =
    "c4a338ca082da8e3fbdd80eb0f202e1fba8bf23fbd10b23c39cb797b860190c5";
static const char *KAT_B_SRC_COMMIT =
    "4267e21c9e78b297b19a5d6055440e151bb1d88b2675658f9ca42deadcf56d8f"
    "a8606596be9901a31d56c5de2e4aa6d0ccab91f011abb890108367a193f24a63";

static const char *KAT_C_ENC_SHA =
    "306af641e45ae046c996430a09b2b40e3a8cba7696aec5dfeb041452e6afde83"
    "8dd30fe551c0e98c44f7812d4ca88844086db96c4117e67d94a059d032ecdf3d";
static const char *KAT_C_CHAIN_ID =
    "306af641e45ae046c996430a09b2b40e3a8cba7696aec5dfeb041452e6afde83";

static const char *KAT_D_ENC_SHA =
    "c7215e04ac1989c158cd64aeebba31b201ef3c9d3040415aa210194dfb0cd557"
    "92483fbc2090fb9232356beb71da0702aff147d5e59a03cc828a8a5488aea971";
static const char *KAT_D_CHAIN_ID =
    "f13ef90d5e3c14b1834617f2311f7a392f33435d5ab7571100afcfda3a7be6a9";

/* ── the version-3 fixtures (the oracle's make_v3, transcribed) ─────── */

/* A — the DEFAULTS document: default consensus params, default
 * tokenomics, empty names, app_hash and chain_id still zero (an
 * operator's config, before any derivation has completed it). */
static int cfg_make_v3(cfgbox_t *b) {
    if (cfg_make(b, 0x00, 1, 0) != 0) return -1;
    if (nodus_witness_v2_gen_v3_defaults(b->cfg) != 0) { cfg_free(b); return -1; }
    /* tokenomics-v3 P2 (P2-1): the default 200M reserve is carved out of
     * the fixed supply, so the treasury allocation shrinks by it (Rule
     * P.2). ⚠ This changes the vector bytes: every KAT_* below MUST be
     * re-derived from genesis_v3_oracle.py with the SAME composition
     * change (inflation_start_block 0, allocation TREASURY − pool) —
     * see the RE-PIN note above the constants. */
    b->allocs[0].amount = TREASURY_RAW - b->cfg->reward_pool_initial;
    b->cfg->genesis_time_ms = KAT_GENESIS_TIME_MS;
    b->cfg->initial_height  = 1;
    if (nodus_witness_v2_gen_v3_fill_comet_rows(b->cfg) != 0) {
        cfg_free(b);
        return -1;
    }
    return 0;
}

/* B — EVERY appended field away from its default. */
static int cfg_make_v3_b(cfgbox_t *b) {
    if (cfg_make_v3(b) != 0) return -1;
    nodus_v2_gen_config_t *c = b->cfg;
    c->genesis_time_ms = 1234567890123ULL;
    c->initial_height  = 12345ULL;
    c->consensus_params.block.max_bytes              = 1234567;
    c->consensus_params.block.max_gas                = 99;
    c->consensus_params.evidence.max_age_num_blocks  = 7;
    c->consensus_params.evidence.max_age_duration_ns =
        (int64_t)3600 * 1000000000;
    c->consensus_params.evidence.max_bytes           = 4096;
    memset(c->consensus_params.validator.pub_key_types, 0,
           sizeof(c->consensus_params.validator.pub_key_types));
    snprintf(c->consensus_params.validator.pub_key_types[0],
             CMT_PARAMS_PUBKEY_TYPE_MAX, "%s", "mldsa87");
    snprintf(c->consensus_params.validator.pub_key_types[1],
             CMT_PARAMS_PUBKEY_TYPE_MAX, "%s", "testkey");
    c->consensus_params.validator.pub_key_types_len = 2;
    c->consensus_params.version.app = 9;
    c->consensus_params.abci.vote_extensions_enable_height = 5;
    for (int i = 0; i < 64; i++) c->app_hash[i] = (uint8_t)(0x77 + i * 7);
    for (int i = 0; i < 32; i++) c->chain_id[i] = (uint8_t)(0x99 + i * 5);
    c->reward_pool_initial    = 123456789ULL;
    /* tokenomics-v3 P2 (P2-1): Rule P.2 — the allocation carries what the
     * reserve does not. (reward_divisor_log2 = 15 is fine for ENCODING,
     * which checks shape and the shared rules only; the version-3
     * content rule that pins it to 16 is nodus_witness_v2_gen_v3_validate,
     * which this vector never calls.) */
    c->reward_divisor_log2    = 15ULL;
    c->payout_interval_epochs = 7ULL;
    /* W-A: the treasury block away from its all-zero default too — the
     * decision's nine pool amounts (decision 2026-09-28-treasury-pools-
     * and-exact-self-stake.md §Karar 1, pool order = answer 11), raw
     * ×10^8: 100M, 100M, 50M, 50M, 50M, 150M, 100M, 30M, 50M (Σ 680M).
     * Rule P.2: the allocation carries what the reserve and the pools do
     * not — TREASURY_RAW − 123456789 − 680M × 10^8. The oracle's B fixture
     * must set exactly these values. */
    {
        static const uint64_t whole[NODUS_V2_GEN_TREASURY_POOLS] = {
            100000000ULL, 100000000ULL, 50000000ULL, 50000000ULL,
            50000000ULL, 150000000ULL, 100000000ULL, 30000000ULL,
            50000000ULL
        };
        uint64_t sum = 0;
        for (size_t t = 0; t < NODUS_V2_GEN_TREASURY_POOLS; t++) {
            c->treasury[t].balance = whole[t] * 100000000ULL;
            sum += c->treasury[t].balance;
        }
        b->allocs[0].amount = TREASURY_RAW - 123456789ULL - sum;
    }
    return 0;
}

/* C — two named rows and one explicitly empty. */
static int cfg_make_v3_c(cfgbox_t *b) {
    if (cfg_make_v3(b) != 0) return -1;
    nodus_v2_gen_config_t *c = b->cfg;
    snprintf(c->comet_validators[0].name, NODUS_V2_GEN_CMT_NAME_MAX,
             "%s", "alpha");
    c->comet_validators[0].name_len = 5;
    snprintf(c->comet_validators[1].name, NODUS_V2_GEN_CMT_NAME_MAX,
             "%s", "bravo");
    c->comet_validators[1].name_len = 5;
    c->comet_validators[2].name[0] = '\0';
    c->comet_validators[2].name_len = 0;
    return 0;
}

/* D — a COMPLETED document: app_hash present and chain_id holding its
 * own value, the shape the derivation stores under "genesisDoc". */
static int cfg_make_v3_d(cfgbox_t *b) {
    if (cfg_make_v3(b) != 0) return -1;
    for (int i = 0; i < 64; i++)
        b->cfg->app_hash[i] = (uint8_t)(0x20 + i * 3);
    uint8_t id[32];
    if (nodus_witness_v2_gen_chain_id(b->cfg, id) != 0) {
        cfg_free(b);
        return -1;
    }
    memcpy(b->cfg->chain_id, id, 32);
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §5 — THE CONTROL LEG: the oracle's model of the BODY equals the C
 *      body encoder byte for byte.
 *
 * PROVES  the Python model of the canonical container equals the C that
 *         has been deriving chains since O15J. Without it, every §6
 *         vector is an echo of an unverified model.
 * SOURCE  genesis_v3_oracle.py stage 1 (CONTROL_V2_ENC_SHA / _LEN) —
 *         SHA3-512 of the body with config_version = 2, the version-2
 *         encoding the oracle was validated against.
 * HOW, SINCE tokenomics-v3 P4. The version-2 encoder this leg used to
 *         call (nodus_witness_v2_gen_config_encode) is DELETED. The body
 *         it wrote is still produced — by the SAME gen_encode_planned —
 *         as the first KAT_V2_ENC_LEN bytes of the version-3 document
 *         (D-18 rev 4: "the version-2 body is byte-identical ... with
 *         config_version reading 3"; nodus_witness_v2_gen.c
 *         gen_v3_encode_planned). So the control constant is re-checked
 *         over that prefix with its 4-byte config_version field (offset
 *         16, after the 16-byte tag) written back to 2. The tail must
 *         begin exactly at KAT_V2_ENC_LEN (consensus_protocol == 1), or
 *         the prefix is not the body.
 * LIES?   only if this build's economic constants differ — in which case
 *         it DOES NOT RUN and says so.
 * AT BASE red: the fixture is unchanged but this assertion is new.
 * ══════════════════════════════════════════════════════════════════ */

static int test_v3_control(void) {
    printf("§5 the oracle reproduces the body encoding\n");
    if (!kat_constants_match()) {
        kat_announce_skip("§5 (and with it every §6 vector)");
        return 0;
    }
    /* the oracle's control composition: TREASURY_RAW in one allocation,
     * no reward reserve — cfg_make_v3_ex's composition exactly */
    cfgbox_t box;
    CHECK(cfg_make_v3_ex(&box, 0x00, 1, 0) == 0, "config");
    OK();
    uint8_t *enc = NULL;
    size_t   len = 0;
    CHECK(nodus_witness_v2_gen_v3_encode(box.cfg, &enc, &len) == 0,
          "the version-3 document encodes");
    OK();
    CHECK(len > KAT_V2_ENC_LEN + 4, "the document extends past its body");
    OK();
    CHECK(enc[KAT_V2_ENC_LEN]     == 0 && enc[KAT_V2_ENC_LEN + 1] == 0 &&
          enc[KAT_V2_ENC_LEN + 2] == 0 &&
          enc[KAT_V2_ENC_LEN + 3] == NODUS_V2_GEN_CONSENSUS_COMETBFT,
          "the tail begins exactly at the 37481-byte body boundary");
    CHECK(enc[16] == 0 && enc[17] == 0 && enc[18] == 0 &&
          enc[19] == NODUS_V2_GEN_CONFIG_VERSION_V5,
          "the body's config_version field reads 5 (general multisig)");
    /* General multisig: the document ENDS with the genesis-output count,
     * 0 for this fixture (u32 BE). */
    CHECK(len > KAT_GENOUT_LEN &&
          enc[len - 4] == 0 && enc[len - 3] == 0 &&
          enc[len - 2] == 0 && enc[len - 1] == 0,
          "the document ends with a zero genesis-output count (v5)");
    /* W-C: the two governed fee parameters precede it —
     * gas_price_raw_per_unit (121 = 0x79) then token_create_fee_raw
     * (10^11 = 0x17_4876_E800), each u64 BE; cfg_make_v3 carries the
     * builder defaults. */
    {
        static const uint8_t want_fee[16] = {
            0, 0, 0, 0, 0, 0, 0, 0x79,
            0, 0, 0, 0x17, 0x48, 0x76, 0xE8, 0x00
        };
        CHECK(len > KAT_FEE_LEN + KAT_GENOUT_LEN &&
              memcmp(enc + len - KAT_GENOUT_LEN - KAT_FEE_LEN, want_fee,
                     KAT_FEE_LEN) == 0,
              "gas price 121 ‖ token fee 10^11 sit just before the "
              "genesis-output count (W-C)");
    }
    /* W-A: the 108-byte treasury block precedes them — its last entry is
     * pool_id 9 (u32 BE) followed by its 8-byte balance. */
    {
        const size_t tend = len - KAT_GENOUT_LEN - KAT_FEE_LEN; /* end of
                                                  * the treasury           */
        CHECK(tend > KAT_TREASURY_LEN &&
              enc[tend - 12] == 0 && enc[tend - 11] == 0 &&
              enc[tend - 10] == 0 && enc[tend - 9] == 9,
              "the last treasury entry is pool 9, just before the fee "
              "fields");
        CHECK(enc[tend - KAT_TREASURY_LEN]     == 0 &&
              enc[tend - KAT_TREASURY_LEN + 1] == 0 &&
              enc[tend - KAT_TREASURY_LEN + 2] == 0 &&
              enc[tend - KAT_TREASURY_LEN + 3] == 1,
              "the treasury block starts with pool 1, 108 bytes before "
              "the fee fields");
    }
    uint8_t *body = malloc(KAT_V2_ENC_LEN);
    CHECK(body != NULL, "alloc");
    OK();
    memcpy(body, enc, KAT_V2_ENC_LEN);
    body[19] = 2u;     /* the oracle's stage-1 container is version 2 */
    uint8_t d[64];
    CHECK(qgp_sha3_512(body, KAT_V2_ENC_LEN, d) == 0, "digest");
    CHECK(hex_eq(d, 64, KAT_V2_ENC_SHA),
          "SHA3-512(the body, version field 2) == the oracle's control "
          "constant");
    free(body);
    free(enc);
    cfg_free(&box);
    OK();
    printf("  ok: the oracle and the body encoder agree\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §6 — the version-3 KAT vectors.
 *
 * PROVES  the C writes the bytes D-18 rev 4 specifies: four documents,
 *         their encodings, their chain ids and their source commits.
 * SOURCE  genesis_v3_oracle.py stage 2 (A, B, C, D).
 * LIES?   if the build's constants differ it does not run (see §5). A
 *         and C carry a zero app_hash and a zero chain_id, so for them
 *         the document, the chain-id preimage and the source-commit
 *         preimage are the SAME bytes and the three numbers coincide —
 *         that is a property, not a bug, and B and D are the vectors
 *         where all three differ.
 * AT BASE red: none of these functions exists.
 * ══════════════════════════════════════════════════════════════════ */

static int v3_vector(const char *tag, cfgbox_t *box, size_t want_len,
                     const char *enc_sha, const char *chain_hex,
                     const char *src_hex) {
    uint8_t *enc = NULL;
    size_t   len = 0;
    if (nodus_witness_v2_gen_v3_encode(box->cfg, &enc, &len) != 0) {
        fprintf(stderr, "vector %s: encode failed\n", tag);
        g_fail = 1;
        return -1;
    }
    g_checks++;
    if (len != want_len) {
        fprintf(stderr, "vector %s: length %zu != %zu\n", tag, len, want_len);
        g_fail = 1;
    }
    uint8_t d[64];
    g_checks++;
    if (qgp_sha3_512(enc, len, d) != 0 || !hex_eq(d, 64, enc_sha)) {
        fprintf(stderr, "vector %s: encoding digest mismatch\n", tag);
        g_fail = 1;
    }
    free(enc);

    uint8_t id[32];
    g_checks++;
    if (nodus_witness_v2_gen_chain_id(box->cfg, id) != 0 ||
        !hex_eq(id, 32, chain_hex)) {
        fprintf(stderr, "vector %s: chain id mismatch\n", tag);
        g_fail = 1;
    }
    if (src_hex) {
        uint8_t sc[NODUS_V2_GEN_SRCCOMMIT_LEN];
        g_checks++;
        if (nodus_witness_v2_gen_v3_source_commit(box->cfg, sc) != 0 ||
            !hex_eq(sc, 64, src_hex)) {
            fprintf(stderr, "vector %s: source_commit mismatch\n", tag);
            g_fail = 1;
        }
    }
    return 0;
}

static int test_v3_vectors(void) {
    printf("§6 the version-3 KAT vectors\n");
    if (!kat_constants_match()) {
        kat_announce_skip("§6");
        return 0;
    }
    cfgbox_t a, b, c, d;
    CHECK(cfg_make_v3(&a)   == 0, "fixture A");
    CHECK(cfg_make_v3_b(&b) == 0, "fixture B");
    CHECK(cfg_make_v3_c(&c) == 0, "fixture C");
    CHECK(cfg_make_v3_d(&d) == 0, "fixture D");
    OK();

    v3_vector("A", &a, KAT_A_ENC_LEN, KAT_A_ENC_SHA, KAT_A_CHAIN_ID,
              KAT_A_SRC_COMMIT);
    v3_vector("B", &b, KAT_B_ENC_LEN, KAT_B_ENC_SHA, KAT_B_CHAIN_ID,
              KAT_B_SRC_COMMIT);
    v3_vector("C", &c, KAT_C_ENC_LEN, KAT_C_ENC_SHA, KAT_C_CHAIN_ID, NULL);
    v3_vector("D", &d, KAT_D_ENC_LEN, KAT_D_ENC_SHA, KAT_D_CHAIN_ID, NULL);

    /* D differs from A ONLY in app_hash and chain_id — both blanked in
     * the source-commit preimage — so their source commits MUST be the
     * same value, and their chain ids must not be. */
    {
        uint8_t sa[64], sd[64], ia[32], id[32];
        CHECK(nodus_witness_v2_gen_v3_source_commit(a.cfg, sa) == 0 &&
              nodus_witness_v2_gen_v3_source_commit(d.cfg, sd) == 0,
              "both source commits compute");
        CHECK(memcmp(sa, sd, 64) == 0,
              "app_hash and chain_id are outside the source_commit preimage");
        CHECK(nodus_witness_v2_gen_chain_id(a.cfg, ia) == 0 &&
              nodus_witness_v2_gen_chain_id(d.cfg, id) == 0, "both ids");
        CHECK(memcmp(ia, id, 32) != 0,
              "app_hash IS inside the chain-id preimage");
    }

    /* (The "version-2 encoder refuses a version-3 config" leg that stood
     * here is deleted with the version-2 encoder, tokenomics-v3 P4.) */

    cfg_free(&a); cfg_free(&b); cfg_free(&c); cfg_free(&d);
    OK();
    printf("  ok: four documents, their ids and their commits\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §7 — every field reaches the chain id, and the two zeroing rules.
 *
 * PROVES  no appended field is decorative: flipping ANY one of them
 *         alone changes the chain id, so two configs that differ
 *         anywhere derive different chains. And the two rules the header
 *         states: the chain_id field itself does not change the chain
 *         id, app_hash does not change the source commit.
 * SOURCE  D-18 rev 4 HASHES; the oracle's sensitivity table.
 * LIES?   it would still pass if the encoder hashed the whole config
 *         struct instead of the canonical bytes — §6 is what pins the
 *         BYTES. The two together are the claim.
 * AT BASE red: the functions do not exist.
 * ══════════════════════════════════════════════════════════════════ */

#define V3_SENS(label, mutation) do {                                     \
    cfgbox_t m;                                                           \
    if (cfg_make_v3(&m) != 0) { g_fail = 1; break; }                      \
    { nodus_v2_gen_config_t *c = m.cfg; (void)c; mutation; }              \
    uint8_t got[32];                                                      \
    g_checks++;                                                           \
    if (nodus_witness_v2_gen_chain_id(m.cfg, got) != 0 ||                 \
        memcmp(got, base, 32) == 0) {                                     \
        fprintf(stderr, "sensitivity: %s does NOT reach the chain id\n",  \
                (label));                                                 \
        g_fail = 1;                                                       \
    }                                                                     \
    cfg_free(&m);                                                         \
} while (0)

static int test_v3_sensitivity(void) {
    printf("§7 every appended field reaches the chain id\n");

    cfgbox_t a;
    CHECK(cfg_make_v3(&a) == 0, "fixture A");
    OK();
    uint8_t base[32];
    CHECK(nodus_witness_v2_gen_chain_id(a.cfg, base) == 0, "base id");
    OK();

    /* one version-2 field. inflation_start_block USED to be the free one
     * flipped here; tokenomics-v3 P2 retired it (only 0 is legal, so a
     * flip is refused before any byte is encoded). A validator's
     * commission stays inside the shared rules and isolates the encoding
     * the same way. */
    V3_SENS("validators[0].commission_bps",
            c->validators[0].commission_bps = 777);

    V3_SENS("consensus_protocol", c->consensus_protocol = 2);
    V3_SENS("genesis_time_ms",    c->genesis_time_ms = KAT_GENESIS_TIME_MS + 1);
    V3_SENS("initial_height",     c->initial_height = 2);
    V3_SENS("block.max_bytes",    c->consensus_params.block.max_bytes = 22020097);
    V3_SENS("block.max_gas",      c->consensus_params.block.max_gas = -2);
    V3_SENS("evidence.max_age_num_blocks",
            c->consensus_params.evidence.max_age_num_blocks = 100001);
    V3_SENS("evidence.max_age_duration",
            c->consensus_params.evidence.max_age_duration_ns += 1);
    V3_SENS("evidence.max_bytes",
            c->consensus_params.evidence.max_bytes = 1048577);
    V3_SENS("pub_key_types", c->consensus_params.validator.pub_key_types[0][6] = '8');
    V3_SENS("version.app",   c->consensus_params.version.app = 1);
    V3_SENS("abci.vote_extensions_enable_height",
            c->consensus_params.abci.vote_extensions_enable_height = 1);
    V3_SENS("comet row power",   c->comet_validators[0].power = 1);
    V3_SENS("comet row address", c->comet_validators[0].address[0] ^= 0xFF);
    V3_SENS("comet row name",
            { c->comet_validators[0].name[0] = 'x';
              c->comet_validators[0].name[1] = '\0';
              c->comet_validators[0].name_len = 1; });
    V3_SENS("app_hash",          c->app_hash[0] ^= 0xFF);
    /* tokenomics-v3 P2 (P2-1): Rule P.2 binds the reserve to the
     * allocations, so a reserve flip alone is REFUSED before encoding —
     * the allocation moves by the same amount the other way, keeping the
     * sum, and the reserve's own bytes are what must reach the id. */
    V3_SENS("reward_pool_initial",
            (c->reward_pool_initial -= 1, m.allocs[0].amount += 1));
    V3_SENS("reward_divisor_log2",    c->reward_divisor_log2 = 17);
    V3_SENS("payout_interval_epochs", c->payout_interval_epochs = 25);
    /* W-A: a treasury balance — Rule P.2 binds it to the allocations the
     * way it binds the reserve, so the allocation moves the other way. */
    V3_SENS("treasury[7].balance (Foundation)",
            (c->treasury[7].balance += 1, m.allocs[0].amount -= 1));
    V3_SENS("treasury[0].balance (Storage)",
            (c->treasury[0].balance += 5, m.allocs[0].amount -= 5));

    /* THE TWO ZEROING RULES. */
    {
        cfgbox_t z;
        CHECK(cfg_make_v3(&z) == 0, "fixture");
        OK();
        memset(z.cfg->chain_id, 0x42, 32);
        uint8_t got[32];
        CHECK(nodus_witness_v2_gen_chain_id(z.cfg, got) == 0 &&
              memcmp(got, base, 32) == 0,
              "the chain_id FIELD is blanked in its own preimage");
        cfg_free(&z);
    }
    {
        cfgbox_t p, q;
        CHECK(cfg_make_v3(&p) == 0 && cfg_make_v3(&q) == 0, "fixtures");
        OK();
        memset(q.cfg->app_hash, 0x11, 64);
        uint8_t sp[64], sq[64];
        CHECK(nodus_witness_v2_gen_v3_source_commit(p.cfg, sp) == 0 &&
              nodus_witness_v2_gen_v3_source_commit(q.cfg, sq) == 0,
              "both commits");
        CHECK(memcmp(sp, sq, 64) == 0,
              "app_hash is blanked in the source_commit preimage");
        /* and the source commit is NOT insensitive to everything else */
        memset(q.cfg->app_hash, 0, 64);
        q.cfg->reward_divisor_log2 = 17;
        CHECK(nodus_witness_v2_gen_v3_source_commit(q.cfg, sq) == 0 &&
              memcmp(sp, sq, 64) != 0,
              "but every other field still reaches it");
        cfg_free(&p);
        cfg_free(&q);
    }

    cfg_free(&a);
    OK();
    printf("  ok: 21 fields reach the id; the two blankings hold\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §8 — the decoder is strict.
 *
 * PROVES  a document round-trips exactly, and every malformed byte
 *         sequence the layout forbids is REFUSED rather than read as a
 *         prefix, a default or a truncation.
 * SOURCE  the header's decoder contract (D-18 rev 4 + the port's own
 *         bounds: CMT_PARAMS_MAX_PUBKEY_TYPES, name_len <= 63).
 * LIES?   a decoder that refused EVERYTHING would pass every reject case
 *         — the round-trip leg is what stops that, so it runs first and
 *         its failure is fatal to the section.
 * AT BASE red: the decoder does not exist.
 * ══════════════════════════════════════════════════════════════════ */

static int v3_reject(const char *what, const uint8_t *buf, size_t len) {
    nodus_v2_gen_config_t *cfg = calloc(1, sizeof(*cfg));
    nodus_v2_gen_alloc_t  *al  = NULL;
    g_checks++;
    if (!cfg) { g_fail = 1; return -1; }
    int rc = nodus_witness_v2_gen_v3_decode(buf, len, cfg, &al);
    if (rc == 0) {
        fprintf(stderr, "decoder ACCEPTED what it must refuse: %s\n", what);
        g_fail = 1;
    }
    free(al);
    free(cfg);
    return 0;
}

static int test_v3_decode(void) {
    printf("§8 the version-3 decoder is strict\n");

    cfgbox_t d;
    CHECK(cfg_make_v3_d(&d) == 0, "fixture D (a completed document)");
    OK();
    uint8_t *enc = NULL;
    size_t   len = 0;
    CHECK(nodus_witness_v2_gen_v3_encode(d.cfg, &enc, &len) == 0, "encode");
    OK();

    /* ── round trip: decode, then RE-ENCODE and compare bytes. Field-by
     * field equality would miss a field the decoder dropped; the bytes
     * cannot. */
    {
        nodus_v2_gen_config_t *back = calloc(1, sizeof(*back));
        nodus_v2_gen_alloc_t  *al = NULL;
        CHECK(back != NULL, "alloc");
        OK();
        CHECK(nodus_witness_v2_gen_v3_decode(enc, len, back, &al) == 0,
              "the document decodes");
        OK();
        uint8_t *again = NULL;
        size_t   alen = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(back, &again, &alen) == 0,
              "the decoded config re-encodes");
        CHECK(alen == len && again && memcmp(again, enc, len) == 0,
              "byte-for-byte the same document");
        /* and the scalars a reader will actually act on */
        CHECK(back->config_version == NODUS_V2_GEN_CONFIG_VERSION_V5 &&
              back->consensus_protocol == NODUS_V2_GEN_CONSENSUS_COMETBFT &&
              back->genesis_time_ms == KAT_GENESIS_TIME_MS &&
              back->initial_height == 1 &&
              back->n_validators == N_VAL &&
              back->n_comet_validators == N_VAL &&
              back->n_allocs == 1,
              "the decoded scalars are the config's");
        CHECK(memcmp(back->chain_id, d.cfg->chain_id, 32) == 0 &&
              memcmp(back->app_hash, d.cfg->app_hash, 64) == 0,
              "app_hash and chain_id survive the round trip");
        CHECK(memcmp(&back->consensus_params, &d.cfg->consensus_params,
                     sizeof(back->consensus_params)) == 0,
              "and so do the consensus parameters, byte for byte");
        {
            int tr_ok = 1;
            for (size_t t = 0; t < NODUS_V2_GEN_TREASURY_POOLS; t++)
                if (back->treasury[t].pool_id != d.cfg->treasury[t].pool_id ||
                    back->treasury[t].balance != d.cfg->treasury[t].balance)
                    tr_ok = 0;
            CHECK(tr_ok, "and so does the W-A treasury block");
        }
        CHECK(back->gas_price_raw_per_unit == d.cfg->gas_price_raw_per_unit &&
              back->token_create_fee_raw   == d.cfg->token_create_fee_raw &&
              back->token_create_fee_raw   != 0,
              "and so do the W-C fee parameters (nonzero, so a decoder "
              "that dropped them cannot pass)");
        free(again);
        free(al);
        free(back);
        OK();
    }

    /* ── truncation at three boundaries ─────────────────────────────── */
    v3_reject("one byte short", enc, len - 1);
    v3_reject("the whole tail missing", enc, KAT_V2_ENC_LEN);
    v3_reject("mid-tail", enc, KAT_V2_ENC_LEN + 10);

    /* ── a trailing byte ────────────────────────────────────────────── */
    {
        uint8_t *longer = malloc(len + 1);
        CHECK(longer != NULL, "alloc");
        OK();
        memcpy(longer, enc, len);
        longer[len] = 0x00;
        v3_reject("a trailing byte", longer, len + 1);
        free(longer);
    }

    /* ── a version-2 encoding fed to the version-3 decoder ──────────── *
     * tokenomics-v3 P4: the version-2 encoder is deleted, so the
     * version-2 encoding is built from what it was — the body alone,
     * config_version 2 — out of this very document's first
     * KAT_V2_ENC_LEN bytes (see §5 for why that prefix IS the body). */
    {
        CHECK(len > KAT_V2_ENC_LEN, "the document is longer than its body");
        OK();
        uint8_t *v2enc = malloc(KAT_V2_ENC_LEN);
        CHECK(v2enc != NULL, "alloc");
        OK();
        memcpy(v2enc, enc, KAT_V2_ENC_LEN);
        v2enc[16] = 0; v2enc[17] = 0; v2enc[18] = 0; v2enc[19] = 2u;
        v3_reject("a version-2 encoding", v2enc, KAT_V2_ENC_LEN);
        free(v2enc);
    }

    /* ── W-A: the RETIRED version-3 document, and the treasury rule ──
     * A version-3 document is this document minus its 108-byte treasury
     * block with the version field reading 3 — refused by its VERSION,
     * never read as a prefix. The same bytes reading 4 are refused for
     * their LENGTH (the block is missing). And inside a well-formed
     * version-4 document, a pool_id that is not its index + 1 — the last
     * entry's, patched to 8 (a duplicate) and to 10 (out of the set) —
     * is refused.
     * KILLED BY: accepting config_version 3; reading a missing treasury
     * block as zeros; not checking pool_id in the decoder. */
    {
        /* W-C: the fee fields follow the treasury block, and (general
         * multisig) the 4-byte genesis-output count follows them, so the
         * treasury ends KAT_GENOUT_LEN + KAT_FEE_LEN bytes before the
         * document does. */
        const size_t tend  = len - KAT_GENOUT_LEN - KAT_FEE_LEN;
        const size_t v3len = tend - KAT_TREASURY_LEN;
        uint8_t *m = malloc(len);
        CHECK(m != NULL, "alloc");
        OK();
        memcpy(m, enc, len);
        m[19] = 3u;
        v3_reject("a retired version-3 document (no treasury block)", m,
                  v3len);
        /* General multisig (ONAY 2): the RETIRED version-4 document is
         * exactly this one without its genesis-output section — refused
         * by its VERSION, never read as a prefix.
         * KILLED BY: accepting config_version 4 in the decoder. */
        m[19] = (uint8_t)NODUS_V2_GEN_CONFIG_VERSION_V4;
        v3_reject("a retired version-4 document (no genesis outputs)", m,
                  len - KAT_GENOUT_LEN);
        m[19] = (uint8_t)NODUS_V2_GEN_CONFIG_VERSION_V5;
        v3_reject("a version-5 document missing its genesis-output count",
                  m, len - KAT_GENOUT_LEN);
        v3_reject("a version-5 document missing its treasury block", m,
                  v3len);
        /* W-C: a layout without the fee fields is refused for its
         * LENGTH, never read with a defaulted fee; so is a document cut
         * inside the fee fields.
         * KILLED BY: a decoder that skips the fee fields when absent. */
        v3_reject("a version-5 document missing its fee fields", m, tend);
        v3_reject("a version-5 document cut inside its fee fields", m,
                  tend + 8);
        CHECK(m[tend - 9] == 9, "the last entry's pool_id low byte is 9");
        OK();
        m[tend - 9] = 8;
        v3_reject("treasury entry 9 carrying pool_id 8 (duplicate)", m, len);
        m[tend - 9] = 10;
        v3_reject("treasury entry 9 carrying pool_id 10", m, len);
        m[tend - 9] = 9;
        m[tend - KAT_TREASURY_LEN + 3] = 0;
        v3_reject("treasury entry 1 carrying pool_id 0", m, len);
        free(m);
    }

    /* ── values the encoder can write and a DOCUMENT may not carry ─── */
    {
        cfgbox_t m;
        uint8_t *e = NULL;
        size_t   l = 0;

        CHECK(cfg_make_v3(&m) == 0, "fixture"); OK();
        m.cfg->consensus_protocol = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(m.cfg, &e, &l) == 0,
              "consensus_protocol 0 is WRITABLE (shape, not validity)");
        if (e) { v3_reject("consensus_protocol 0", e, l); free(e); e = NULL; }
        cfg_free(&m);

        CHECK(cfg_make_v3(&m) == 0, "fixture"); OK();
        m.cfg->genesis_time_ms = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(m.cfg, &e, &l) == 0, "writable");
        if (e) { v3_reject("a zero genesis time", e, l); free(e); e = NULL; }
        cfg_free(&m);

        CHECK(cfg_make_v3(&m) == 0, "fixture"); OK();
        m.cfg->initial_height = UINT64_MAX;
        CHECK(nodus_witness_v2_gen_v3_encode(m.cfg, &e, &l) == 0, "writable");
        if (e) { v3_reject("initial_height past INT64_MAX", e, l);
                 free(e); e = NULL; }
        cfg_free(&m);

        CHECK(cfg_make_v3(&m) == 0, "fixture"); OK();
        m.cfg->consensus_params.validator.pub_key_types_len = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(m.cfg, &e, &l) == 0, "writable");
        if (e) { v3_reject("an empty key-type list", e, l);
                 free(e); e = NULL; }
        cfg_free(&m);

        CHECK(cfg_make_v3(&m) == 0, "fixture"); OK();
        m.cfg->consensus_params.validator.pub_key_types[0][2] = 0x01;
        CHECK(nodus_witness_v2_gen_v3_encode(m.cfg, &e, &l) == 0, "writable");
        if (e) { v3_reject("a control byte in a key type", e, l);
                 free(e); e = NULL; }
        cfg_free(&m);

        CHECK(cfg_make_v3(&m) == 0, "fixture"); OK();
        m.cfg->n_comet_validators = (uint16_t)(N_VAL - 1);
        CHECK(nodus_witness_v2_gen_v3_encode(m.cfg, &e, &l) == 0, "writable");
        if (e) { v3_reject("fewer comet rows than validators", e, l);
                 free(e); e = NULL; }
        cfg_free(&m);
    }

    /* ── a name_len the ENCODER refuses outright (storage bound) ───── */
    {
        cfgbox_t m;
        CHECK(cfg_make_v3(&m) == 0, "fixture");
        OK();
        m.cfg->comet_validators[0].name_len =
            (uint8_t)(NODUS_V2_GEN_CMT_NAME_LEN_MAX + 1);
        uint8_t *e = NULL;
        size_t   l = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(m.cfg, &e, &l) != 0 && e == NULL,
              "a name longer than 63 is not writable at all");
        cfg_free(&m);
    }

    /* ── a patched name_len inside otherwise valid bytes ─────────────
     * The offset is computed from the LAYOUT, which makes it a second,
     * independent statement of the table: body + protocol(4) + time(8) +
     * height(8) + 5 params(40) + type count(2) + one type(2 + 7) +
     * app(8) + abci(8) + row count(2) + address(32) + key(2592) +
     * power(8) lands exactly on row 0's name_len. */
    {
        const size_t off = (size_t)KAT_V2_ENC_LEN + 4 + 8 + 8 + 40 + 2 +
                           (2 + 7) + 8 + 8 + 2 + 32 + 2592 + 8;
        uint8_t *m = malloc(len);
        CHECK(m != NULL, "alloc");
        OK();
        memcpy(m, enc, len);
        CHECK(off < len && m[off] == 0,
              "the computed offset really is row 0's name_len (0 in D)");
        m[off] = (uint8_t)200;
        v3_reject("name_len 200", m, len);
        free(m);
    }

    /* ── a patched allocation source_id_len ─────────────────────────── */
    {
        const size_t off = 78 + 7 * 5323 + 4;   /* head + 7 validators +
                                                 * the allocation count  */
        uint8_t *m = malloc(len);
        CHECK(m != NULL, "alloc");
        OK();
        memcpy(m, enc, len);
        CHECK(off + 1 < len && m[off] == 0 && m[off + 1] == 64,
              "the computed offset really is source_id_len (64)");
        m[off + 1] = 63;
        v3_reject("source_id_len 63", m, len);
        free(m);
    }

    /* ── a wrong domain tag ─────────────────────────────────────────── */
    {
        uint8_t *m = malloc(len);
        CHECK(m != NULL, "alloc");
        OK();
        memcpy(m, enc, len);
        m[0] ^= 0xFF;
        v3_reject("a foreign domain tag", m, len);
        free(m);
    }

    free(enc);
    cfg_free(&d);
    OK();
    printf("  ok: the round trip, and every malformed document refused\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §9 — the port's genesis document, and the parameter defaults.
 *
 * PROVES  a version-3 config projects onto cmt_genesis_doc_t and passes
 *         the reference's ValidateAndComplete (types/genesis.go:69-106)
 *         with every field equal to the config's; and that
 *         _v3_defaults writes cmt_default_consensus_params VERBATIM.
 * SOURCE  cmt_genesis.h:119-131, cmt_params.c:47-110.
 * LIES?   the defaults comparison would pass trivially if both sides
 *         were zero — the KAT in §6 pins the ENCODED default parameters,
 *         which are not zero (22020096 / -1 / 100000 / 48h / 1MB).
 * AT BASE red: to_cmt_doc does not exist.
 * ══════════════════════════════════════════════════════════════════ */

static int test_v3_cmt_doc(void) {
    printf("§9 the document the port validates, and the defaults\n");

    /* the defaults are the PORT's own, byte for byte */
    {
        cfgbox_t a;
        CHECK(cfg_make_v3(&a) == 0, "fixture");
        OK();
        cmt_consensus_params_t want;
        cmt_default_consensus_params(&want);
        CHECK(memcmp(&a.cfg->consensus_params, &want, sizeof(want)) == 0,
              "_v3_defaults installs cmt_default_consensus_params verbatim");
        CHECK(want.block.max_bytes == 22020096 && want.block.max_gas == -1 &&
              want.evidence.max_age_num_blocks == 100000 &&
              want.evidence.max_age_duration_ns ==
                  (int64_t)48 * 3600 * 1000000000 &&
              want.evidence.max_bytes == 1048576 &&
              want.validator.pub_key_types_len == 1 &&
              strcmp(want.validator.pub_key_types[0],
                     CMT_PUBKEY_TYPE_MLDSA87_NAME) == 0 &&
              want.version.app == 0 &&
              want.abci.vote_extensions_enable_height == 0,
              "and those defaults are the reference's own values");
        /* the tokenomics defaults of the APPROVED record */
        CHECK(a.cfg->reward_pool_initial == 200000000ULL * 100000000ULL &&
              a.cfg->reward_divisor_log2 == 16ULL &&
              a.cfg->payout_interval_epochs == 24ULL,
              "tokenomics v2: 200M reserve, pool >> 16, 24-epoch payout");
        cfg_free(&a);
    }

    /* the document itself */
    {
        cfgbox_t d;
        CHECK(cfg_make_v3_d(&d) == 0, "completed fixture");
        OK();
        cmt_genesis_doc_t doc;
        cmt_genesis_validator_t vals[NODUS_V2_GEN_MAX_VALIDATORS];
        memset(&doc, 0, sizeof(doc));
        memset(vals, 0, sizeof(vals));
        CHECK(nodus_witness_v2_gen_to_cmt_doc(d.cfg, &doc, vals,
                                              NODUS_V2_GEN_MAX_VALIDATORS)
              == 0, "the port accepts the document");
        OK();
        CHECK(doc.chain_id_len == 32 &&
              memcmp(doc.chain_id, d.cfg->chain_id, 32) == 0,
              "chain_id is the 32 raw bytes of the config's");
        CHECK(doc.initial_height == 1, "initial_height");
        CHECK(doc.genesis_time.seconds == 1767225600LL &&
              doc.genesis_time.nanos == 0,
              "the milliseconds become {seconds, nanos}");
        CHECK(doc.has_consensus_params &&
              memcmp(&doc.consensus_params, &d.cfg->consensus_params,
                     sizeof(doc.consensus_params)) == 0,
              "the consensus parameters are carried unchanged");
        CHECK(doc.app_hash_len == 64 &&
              memcmp(doc.app_hash, d.cfg->app_hash, 64) == 0, "app_hash");
        CHECK(doc.validators_len == (size_t)N_VAL, "seven validators");
        int rows_ok = 1;
        for (uint16_t i = 0; i < N_VAL; i++) {
            const nodus_v2_gen_cmt_validator_t *r =
                &d.cfg->comet_validators[i];
            if (vals[i].address_len != 32 ||
                memcmp(vals[i].address, r->address, 32) != 0 ||
                !vals[i].pub_key.present ||
                memcmp(vals[i].pub_key.key, r->pub_key, 2592) != 0 ||
                vals[i].power != r->power)
                rows_ok = 0;
        }
        CHECK(rows_ok, "every row's address, key and power are the config's");
        /* Power is the whole-NODUS stake. Computed from THIS BUILD's own
         * constants — the same two values cfg_make seeds the config with
         * — so it runs at any -D settings instead of skipping silently
         * (which is what it did, and a silent skip reports coverage that
         * did not happen). At the shipped constants the expectation is
         * 10^15 / 10^8 = 10 000 000. */
        {
            int64_t want_power = (int64_t)((uint64_t)DNAC_SELF_STAKE_AMOUNT /
                                           (uint64_t)DNAC_DECIMAL_UNIT);
            CHECK(vals[0].power == want_power,
                  "power is self_stake / decimal_unit, in whole NODUS");
            CHECK(want_power > 0,
                  "and the build's constants make that a positive power — "
                  "a zero power would be refused by the port "
                  "(types/genesis.go:90-92)");
        }
        cfg_free(&d);
    }

    /* an initial_height of 0 is COMPLETED to 1 — genesis.go:79-81 */
    {
        cfgbox_t z;
        CHECK(cfg_make_v3(&z) == 0, "fixture");
        OK();
        z.cfg->initial_height = 0;
        cmt_genesis_doc_t doc;
        cmt_genesis_validator_t vals[NODUS_V2_GEN_MAX_VALIDATORS];
        memset(&doc, 0, sizeof(doc));
        memset(vals, 0, sizeof(vals));
        CHECK(nodus_witness_v2_gen_to_cmt_doc(z.cfg, &doc, vals,
                                              NODUS_V2_GEN_MAX_VALIDATORS)
              == 0 && doc.initial_height == 1,
              "a zero initial_height is completed to 1, as the reference "
              "completes it");
        cfg_free(&z);
    }

    /* refusals */
    {
        cfgbox_t z;
        cmt_genesis_doc_t doc;
        cmt_genesis_validator_t vals[NODUS_V2_GEN_MAX_VALIDATORS];

        CHECK(cfg_make_v3(&z) == 0, "fixture");
        OK();
        z.cfg->genesis_time_ms = 0;
        CHECK(nodus_witness_v2_gen_to_cmt_doc(z.cfg, &doc, vals,
                                              NODUS_V2_GEN_MAX_VALIDATORS)
              != 0,
              "a zero genesis time is refused — never filled from a clock");
        z.cfg->genesis_time_ms = KAT_GENESIS_TIME_MS;
        CHECK(nodus_witness_v2_gen_to_cmt_doc(z.cfg, &doc, vals, 3) != 0,
              "storage too small for the rows is refused, never truncated");
        cfg_free(&z);

        /* THE SHAPE GUARD, on the two fields that would otherwise write
         * past a buffer. This is a PUBLIC function: a caller may hand it
         * a hand-built config that never went through the decoder or the
         * validator, and `name_len` is a uint8_t copied into a char[64].
         * Neither case is reachable through decode→validate today —
         * which is exactly why it is asserted here rather than assumed
         * away. */
        CHECK(cfg_make_v3(&z) == 0, "fixture");
        OK();
        z.cfg->comet_validators[0].name_len =
            (uint8_t)(NODUS_V2_GEN_CMT_NAME_LEN_MAX + 1);
        CHECK(nodus_witness_v2_gen_to_cmt_doc(z.cfg, &doc, vals,
                                              NODUS_V2_GEN_MAX_VALIDATORS)
              != 0,
              "a name_len past the storage bound is REFUSED, never copied");
        z.cfg->comet_validators[0].name_len = 0;
        z.cfg->n_comet_validators =
            (uint16_t)(NODUS_V2_GEN_MAX_VALIDATORS + 1);
        {
            /* Storage that REALLY holds one row more than the config
             * array does, heap-allocated: the point is that the refusal
             * comes from the config's own bound and not from the
             * caller's capacity, so the capacity must genuinely be
             * large enough. Passing a bigger `cap` than `vals` holds
             * would be a lie to the API even though the function
             * refuses before touching it. */
            cmt_genesis_validator_t *big =
                calloc(NODUS_V2_GEN_MAX_VALIDATORS + 1, sizeof(*big));
            CHECK(big != NULL, "alloc");
            if (big) {
                CHECK(nodus_witness_v2_gen_to_cmt_doc(
                          z.cfg, &doc, big,
                          NODUS_V2_GEN_MAX_VALIDATORS + 1) != 0,
                      "more rows than the config array holds is REFUSED "
                      "even when the caller's storage would fit them");
                free(big);
            }
        }
        cfg_free(&z);
    }

    OK();
    printf("  ok: the document, the completion, the defaults\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §10 — the version-3 derivation, end to end.
 *
 * PROVES  a version-3 config derives a chain that ENDS at schema S14
 *         with NO height-0 block row, whose completed genesis document
 *         is stored under "genesisDoc", whose file name is the first 16
 *         bytes of the chain id, and whose stored id reads back through
 *         the accessor W3 will rewire the live chain id onto.
 * SOURCE  D-18 rev 4 STORAGE; node/setup.go:551; D-17 rev 7 (S14).
 * LIES?   TWO WAYS, both stated rather than hidden.
 *         (1) It CANNOT use open_chain(): nodus_witness_create_chain_db
 *         refuses a version-3 chain today, because its role derivation
 *         calls nodus_witness_v2_chain_id, which reads the height-0 row
 *         that no longer exists (nodus_witness.c:775-800,
 *         nodus_witness_v2_claims.c:186-203). That is a W3 item and is
 *         recorded as one; this test opens the database READ-ONLY, so a
 *         green here is NOT a statement that a node can boot the chain.
 *         (2) `user_version == 14` at the END does not mean the LEDGER
 *         GENESIS ran at S14 — it did not, and cannot in W2: the CORE
 *         `state_init` gate stops at S12
 *         (nodus_witness_v2_pools.c:1174-1182, W3's to widen), so the
 *         derivation applies the genesis at S12 and climbs afterwards.
 *         What this section proves is the END STATE and the order's
 *         losslessness, not that the Comet genesis works at S14. The
 *         first run that proves THAT is W3's, after the pool gate moves.
 * AT BASE red: derive_v3 does not exist.
 * ══════════════════════════════════════════════════════════════════ */

/* Open the single chain db in `dir` READ-ONLY, without the production
 * open path — see the LIES? note above. */
static sqlite3 *open_db_ro(const char *dir, uint8_t out16[16]) {
    char path[600];
    if (find_chain(dir, path, out16) != 0) return NULL;
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return NULL;
    }
    return db;
}

static int test_v3_derive(void) {
    printf("§10 the version-3 derivation\n");

    cfgbox_t box;
    CHECK(cfg_make_v3(&box) == 0, "fixture A");
    OK();
    CHECK(nodus_witness_v2_gen_v3_validate(box.cfg) == 0,
          "the fixture is a derivable version-3 config");
    OK();

    char dir[128];
    CHECK(mkdir_tmp(dir, "v3") == 0, "tmpdir");
    OK();

    uint8_t chain32[32];
    memset(chain32, 0, sizeof(chain32));
    CHECK(nodus_witness_v2_gen_derive_v3(dir, box.cfg, chain32) == 0,
          "the derivation succeeds");
    OK();

    uint8_t id16[16];
    sqlite3 *db = open_db_ro(dir, id16);
    CHECK(db != NULL, "the derived database opens read-only");
    OK();

    CHECK(memcmp(id16, chain32, 16) == 0,
          "the file name is the first 16 bytes of the chain id");
    CHECK(q1(db, "PRAGMA user_version") == (int64_t)NODUS_V2_SCHEMA_VERSION_S20,
          "the chain is at schema S20 (HF-9: + the supply running totals "
          "v2_supply_totals / v2_bond_total, seeded) — the Comet stores, the "
          "out-of-root attendance tables (tokenomics-v3 P1), the "
          "reward tables (P2), the empty EVM tables + the CORE EVM "
          "reserve row (Nodus EVM), the empty v2_validator_roles "
          "(HF-6 3a) and the empty v2_replay + the NULL "
          "v2_domain_heads.last_upd_hash (HF-7 P1b, the live rung) "
          "exist");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_validator_roles") == 0,
          "a genesis writes no validator role (must_be_empty)");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_replay") == 0,
          "a genesis writes no replay row (must_be_empty)");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_domain_heads WHERE "
                 "last_upd_hash IS NOT NULL") == 0,
          "a genesis writes no head's last_upd_hash (inert before "
          "HF-7 P1c)");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_blocks") == 0,
          "there is NO genesis block row — of any height (D-19 rev 6)");
    /* ⚠ THE KEY COLUMN IS A BLOB (schema S14: `key BLOB PRIMARY KEY`)
     * and the store binds it with sqlite3_bind_blob, so a comparison
     * against a TEXT literal would compare two different storage classes
     * and match NOTHING — the query would report 0 rows for a row that is
     * there. CAST(... AS BLOB) is what makes this assertion real. */
    CHECK(q1(db, "SELECT COUNT(*) FROM cmt_state "
                 "WHERE key = CAST('genesisDoc' AS BLOB)") == 1,
          "the completed document is stored under the reference's key");
    CHECK(q1(db, "SELECT COUNT(*) FROM cmt_state "
                 "WHERE key = CAST('stateKey' AS BLOB)") == 0,
          "and stateKey is NOT written at derivation — the node's first "
          "start makes the State (node/setup.go:581)");
    CHECK(q1(db, "SELECT COUNT(*) FROM validators") == (int64_t)N_VAL,
          "seven validator rows");
    CHECK(q1(db, "SELECT COUNT(*) FROM chain_config_history") == 5,
          "the three committed economic parameters (tokenomics-v3 P2 "
          "retired the fourth, INFLATION_START_BLOCK) + the two governed "
          "fee parameters 5 and 6 (W-C)");
    CHECK(q1(db, "SELECT COALESCE(SUM(remaining),-1) FROM v2_dist_state")
              == (int64_t)(TREASURY_RAW - 200000000ULL * 100000000ULL),
          "the claim reserve holds the treasury less the reward reserve "
          "(fixture A carves the default 200M out, Rule P.2)");
    CHECK(q1(db, "SELECT reward_pool FROM supply_tracking WHERE id = 1")
              == (int64_t)(200000000ULL * 100000000ULL),
          "and the reward reserve is the committed pool");
    /* W-A: the treasury table holds EXACTLY the pool set, as the
     * document states it (fixture A: nine zero balances). */
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_treasury") ==
              (int64_t)NODUS_V2_GEN_TREASURY_POOLS &&
          q1(db, "SELECT COUNT(*) FROM v2_treasury WHERE pool_id "
                 "BETWEEN 1 AND 9") ==
              (int64_t)NODUS_V2_GEN_TREASURY_POOLS &&
          q1(db, "SELECT COALESCE(SUM(balance),-1) FROM v2_treasury") == 0,
          "v2_treasury is seeded with the document's nine pools");

    /* the stored document IS the derived chain's identity.
     *
     * The accessor opens the store module on this READ-ONLY handle, and
     * that module prepares its INSERT and DELETE statements up front.
     * SQLite prepares them on a read-only connection without complaint
     * and refuses only at execution (measured), so a reader never
     * touches the write path — which is what lets this assertion run at
     * all, given that the production open path cannot open a version-3
     * chain yet (see the LIES? note above). */
    {
        nodus_witness_t *w = calloc(1, sizeof(*w));
        CHECK(w != NULL, "alloc");
        OK();
        w->db = db;
        uint8_t got[32];
        CHECK(nodus_witness_v2_gen_stored_chain_id(w, got) == 0 &&
              memcmp(got, chain32, 32) == 0,
              "the accessor returns the document's own chain_id");
        w->db = NULL;                 /* the db is closed below, not here */
        free(w);
    }

    /* the stored bytes decode, and the id recomputes to itself */
    {
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db,
                  "SELECT value FROM cmt_state "
                  "WHERE key = CAST('genesisDoc' AS BLOB)",
                  -1, &st, NULL) == SQLITE_OK, "prepare");
        CHECK(sqlite3_step(st) == SQLITE_ROW, "the row is there");
        const uint8_t *blob = sqlite3_column_blob(st, 0);
        size_t blen = (size_t)sqlite3_column_bytes(st, 0);
        nodus_v2_gen_config_t *dec = calloc(1, sizeof(*dec));
        nodus_v2_gen_alloc_t  *al = NULL;
        CHECK(dec != NULL && blob != NULL, "alloc");
        OK();
        CHECK(nodus_witness_v2_gen_v3_decode(blob, blen, dec, &al) == 0,
              "the stored document decodes STRICTLY");
        OK();
        uint8_t again[32];
        CHECK(nodus_witness_v2_gen_chain_id(dec, again) == 0 &&
              memcmp(again, chain32, 32) == 0 &&
              memcmp(dec->chain_id, chain32, 32) == 0,
              "its chain_id recomputes to itself");
        CHECK(nodus_witness_v2_gen_v3_validate(dec) == 0,
              "and its Comet rows still equal the derived rows");
        /* app_hash is the ledger's global root, not zero */
        uint8_t zero64[64];
        memset(zero64, 0, sizeof(zero64));
        CHECK(memcmp(dec->app_hash, zero64, 64) != 0,
              "app_hash carries the ledger root the apply produced");
        /* the genesis-time and tokenomics fields survived */
        CHECK(dec->genesis_time_ms == KAT_GENESIS_TIME_MS &&
              dec->reward_pool_initial == 200000000ULL * 100000000ULL,
              "the document's own fields are the config's");
        free(al);
        free(dec);
        sqlite3_finalize(st);
    }

    sqlite3_close(db);

    /* idempotency: the same config again is a no-op, not a second chain */
    {
        uint8_t again[32];
        memset(again, 0xEE, sizeof(again));
        CHECK(nodus_witness_v2_gen_derive_v3(dir, box.cfg, again) == 0,
              "a re-derivation from THIS config reports success");
        char p2[600];
        uint8_t id2[16];
        CHECK(find_chain(dir, p2, id2) == 0 && memcmp(id2, chain32, 16) == 0,
              "and left the SAME single chain db");
    }

    /* ── A TAMPERED genesisDoc ROW IS NOT AN IDENTITY ────────────────
     *
     * The accessor is the function W3 rewires the live chain id onto, so
     * what it does with a row that has been EDITED is the whole question.
     * Both cases run on a COPY of the derived database — the derivation
     * itself is never weakened to make them reachable, and the real
     * chain is untouched.
     *
     *   (a) one byte flipped inside the chain_id FIELD. It decodes, its
     *       content rules hold, and it is in canonical form — the
     *       flipped field round-trips through the encoder — so it
     *       reaches and exercises check 4 alone: the field must hash to
     *       its own document.
     *   (b) two validator entries swapped in the body. This one is the
     *       reason check 3 exists, and an earlier cut of this test
     *       asserted the wrong mechanism for it. The document DECODES
     *       (the decoder checks bounds, not order); its content rules
     *       PASS, because gen_plan_build SORTS an unsorted array instead
     *       of refusing it, so the Comet rows and the validators are
     *       both normalised before they are compared; and its id
     *       RE-HASHES to the stored field, because the re-encode sorts
     *       them back too. It fails on check 3 and nothing else: the
     *       stored bytes are not the canonical encoding of what they
     *       decode to. A field-only checksum would miss it.
     */
    {
        char src[600];
        uint8_t id16b[16];
        CHECK(find_chain(dir, src, id16b) == 0, "the derived db is there");
        OK();

        for (int tcase = 0; tcase < 2; tcase++) {
            char cdir[128];
            CHECK(mkdir_tmp(cdir, "v3tamper") == 0, "tmpdir");
            OK();
            char dst[700], cmd[1500];
            snprintf(dst, sizeof(dst), "%s/witness_copy.db", cdir);
            snprintf(cmd, sizeof(cmd), "cp '%s' '%s'", src, dst);
            CHECK(system(cmd) == 0, "the database copies");
            OK();

            sqlite3 *cdb = NULL;
            CHECK(sqlite3_open_v2(dst, &cdb, SQLITE_OPEN_READWRITE, NULL)
                  == SQLITE_OK, "the copy opens read-write");
            OK();

            /* read the stored document out */
            uint8_t *doc = NULL;
            size_t   dlen = 0;
            {
                sqlite3_stmt *st = NULL;
                CHECK(sqlite3_prepare_v2(cdb,
                          "SELECT value FROM cmt_state "
                          "WHERE key = CAST('genesisDoc' AS BLOB)",
                          -1, &st, NULL) == SQLITE_OK, "prepare");
                CHECK(sqlite3_step(st) == SQLITE_ROW, "the row is there");
                dlen = (size_t)sqlite3_column_bytes(st, 0);
                doc = malloc(dlen);
                CHECK(doc != NULL && dlen > 0, "alloc");
                if (doc) memcpy(doc, sqlite3_column_blob(st, 0), dlen);
                sqlite3_finalize(st);
            }
            OK();

            if (tcase == 0) {
                /* The chain_id field is the 32 bytes that sit 24 bytes
                 * (the three tokenomics u64s) + KAT_TREASURY_LEN (the W-A
                 * treasury block) + KAT_FEE_LEN (the W-C fee fields) +
                 * KAT_GENOUT_LEN (the v5 genesis-output count, 0 outputs)
                 * before the end. The offset is ASSERTED
                 * against the known id before anything is flipped, so a
                 * layout drift fails here instead of silently patching
                 * some other field. */
                const size_t off = dlen - KAT_GENOUT_LEN - KAT_FEE_LEN -
                                   KAT_TREASURY_LEN - 24 - 32;
                CHECK(memcmp(doc + off, chain32, 32) == 0,
                      "the computed offset really is the chain_id field");
                doc[off] ^= 0x01;
            } else {
                /* Validator entries 0 and 1 of the body, 5323 bytes each
                 * from offset 78. Swapping them breaks the pubkey-ASC
                 * order the encoding requires. */
                const size_t v0 = 78, v1 = 78 + 5323, vlen = 5323;
                CHECK(memcmp(doc + v0, doc + v1, vlen) != 0,
                      "the two validator entries differ to begin with");
                uint8_t *tmp = malloc(vlen);
                CHECK(tmp != NULL, "alloc");
                OK();
                memcpy(tmp, doc + v0, vlen);
                memcpy(doc + v0, doc + v1, vlen);
                memcpy(doc + v1, tmp, vlen);
                free(tmp);
            }

            {
                sqlite3_stmt *st = NULL;
                CHECK(sqlite3_prepare_v2(cdb,
                          "UPDATE cmt_state SET value = ?1 "
                          "WHERE key = CAST('genesisDoc' AS BLOB)",
                          -1, &st, NULL) == SQLITE_OK, "prepare update");
                sqlite3_bind_blob(st, 1, doc, (int)dlen, SQLITE_STATIC);
                CHECK(sqlite3_step(st) == SQLITE_DONE, "the row is rewritten");
                sqlite3_finalize(st);
            }
            OK();

            nodus_witness_t *w = calloc(1, sizeof(*w));
            CHECK(w != NULL, "alloc");
            OK();
            w->db = cdb;
            uint8_t got[32];
            memset(got, 0xAB, sizeof(got));
            CHECK(nodus_witness_v2_gen_stored_chain_id(w, got) != 0,
                  tcase == 0
                      ? "a chain_id field that does not hash to its own "
                        "document is REFUSED, not returned"
                      : "a document that is not in CANONICAL FORM (its "
                        "validators are stored out of order) is REFUSED, "
                        "not returned");
            {
                uint8_t untouched[32];
                memset(untouched, 0xAB, sizeof(untouched));
                CHECK(memcmp(got, untouched, 32) == 0,
                      "and the caller's buffer was not written");
            }
            w->db = NULL;
            free(w);
            free(doc);
            sqlite3_close(cdb);
            rmrf(cdir);
        }

        /* the UNTAMPERED database still answers, so the two refusals
         * above are the tampering and not the copy */
        {
            char dst[700], cmd[1500], cdir[128];
            CHECK(mkdir_tmp(cdir, "v3copy") == 0, "tmpdir");
            OK();
            snprintf(dst, sizeof(dst), "%s/witness_copy.db", cdir);
            snprintf(cmd, sizeof(cmd), "cp '%s' '%s'", src, dst);
            CHECK(system(cmd) == 0, "the database copies");
            sqlite3 *cdb = NULL;
            CHECK(sqlite3_open_v2(dst, &cdb, SQLITE_OPEN_READONLY, NULL)
                  == SQLITE_OK, "the copy opens");
            OK();
            nodus_witness_t *w = calloc(1, sizeof(*w));
            CHECK(w != NULL, "alloc");
            OK();
            w->db = cdb;
            uint8_t got[32];
            CHECK(nodus_witness_v2_gen_stored_chain_id(w, got) == 0 &&
                  memcmp(got, chain32, 32) == 0,
                  "an untouched copy still yields the chain id");
            w->db = NULL;
            free(w);
            sqlite3_close(cdb);
            rmrf(cdir);
        }
    }

    rmrf(dir);
    cfg_free(&box);
    OK();
    printf("  ok: S14, no block row, genesisDoc, the id from the document\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §11 — a carried Comet row that disagrees with its stake entry.
 *
 * PROVES  the rows are carried but NOT authoritative: a document whose
 *         committee does not equal the one the stake entries produce is
 *         refused, and the refusal leaves nothing behind.
 * SOURCE  D-18 rev 4 RULES ("a mismatch refuses derivation").
 * LIES?   if the ENCODER refused such a config, §7's row-sensitivity
 *         cases could not exist — so the split is asserted here too: the
 *         same config ENCODES and is REFUSED by validate and derive.
 * AT BASE red: v3_validate does not exist.
 * ══════════════════════════════════════════════════════════════════ */

static int test_v3_row_equality(void) {
    printf("§11 a Comet row that disagrees with its stake entry\n");

    struct { const char *what; int which; } cases[] = {
        { "a power that is not the stake",  0 },
        { "an address that is not the key", 1 },
        { "a key that is not the validator at that position", 2 },
        { "one row too few",                3 },
    };

    for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
        cfgbox_t m;
        CHECK(cfg_make_v3(&m) == 0, "fixture");
        OK();
        switch (cases[k].which) {
            case 0: m.cfg->comet_validators[0].power += 1; break;
            case 1: m.cfg->comet_validators[0].address[0] ^= 0xFF; break;
            case 2: m.cfg->comet_validators[0].pub_key[0] ^= 0xFF; break;
            default: m.cfg->n_comet_validators =
                         (uint16_t)(m.cfg->n_comet_validators - 1); break;
        }
        CHECK(nodus_witness_v2_gen_v3_validate(m.cfg) != 0,
              cases[k].what);

        /* the ENCODER still writes it — shape, not validity */
        uint8_t *e = NULL;
        size_t   l = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(m.cfg, &e, &l) == 0 && e,
              "and the encoder still writes those bytes (shape vs rule)");
        free(e);

        char dir[128];
        CHECK(mkdir_tmp(dir, "v3rows") == 0, "tmpdir");
        OK();
        CHECK(nodus_witness_v2_gen_derive_v3(dir, m.cfg, NULL) != 0,
              "the derivation is REFUSED");
        CHECK(dir_is_clean(dir) == 1,
              "and the data path is untouched — no chain db, no scratch");
        rmrf(dir);
        cfg_free(&m);
    }

    /* a version-2 config must NOT derive through the version-3 entry.
     * (The reverse leg — a version-3 config through the version-2 entry
     * — is deleted with that entry, tokenomics-v3 P4.) */
    {
        cfgbox_t v2;
        char dir[128];
        CHECK(cfg_make(&v2, 0x00, 1, 0) == 0, "fixture");
        v2.cfg->config_version = 2u;
        CHECK(mkdir_tmp(dir, "v3cross") == 0, "tmpdir");
        OK();
        CHECK(nodus_witness_v2_gen_derive_v3(dir, v2.cfg, NULL) != 0,
              "the version-3 derivation refuses a version-2 config");
        CHECK(dir_is_clean(dir) == 1, "and left nothing behind");
        rmrf(dir);
        cfg_free(&v2);
    }
    /* W-A: nor a COMPLETE version-3 config — the retired document. */
    {
        cfgbox_t v3;
        char dir[128];
        CHECK(cfg_make_v3(&v3) == 0, "fixture");
        v3.cfg->config_version = 3u;
        CHECK(mkdir_tmp(dir, "v3retired") == 0, "tmpdir");
        OK();
        CHECK(nodus_witness_v2_gen_derive_v3(dir, v3.cfg, NULL) != 0,
              "the derivation refuses a retired version-3 config (W-A)");
        CHECK(dir_is_clean(dir) == 1, "and left nothing behind");
        rmrf(dir);
        cfg_free(&v3);
    }

    OK();
    printf("  ok: carried, checked, and refused when it lies\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════ */

/* ════════════════════════════════════════════════════════════════════
 * §12 — THE VERSION-7 DOCUMENT (mainnet genesis, work package WP-1)
 *
 * Plan docs/plans/approved/2026-12-11-mainnet-genesis.md D1 (the byte
 * table V7-1..V7-8 and the chain-id rule), §7 rows T-1, T-2 and the T-8
 * rows WP-1 owns, §13 C-2 and C-3.
 *
 * §12a  T-1  versions 5 and 6 are untouched: the chain id still contains
 *            app_hash, a nonzero version-7 field is REFUSED (never
 *            dropped), and the C-2 unlock_block gate reads "version >= 6".
 * §12b  T-2  the version-7 codec: layout offsets, round trip, the chain id
 *            equals source_commit[0..31] and ignores app_hash, the table
 *            values asserted against dnac.h / the runtime tuples (not
 *            against the filler's own table), the oracle vectors.
 * §12c  T-2  the strict decoder (C-3: both counts bounded before any
 *            array write).
 * §12d  T-8  the refusals: birth generation, owners, pins, parameter rows,
 *            evidence parameters — each refused by validate, by the
 *            chain-id computation and by the encoder (the three callers
 *            of gen_plan_build); the stored reader (closure mismatch, and
 *            the D12 item 2 app_hash contract change); a version-7
 *            derivation is REFUSED and leaves the directory clean.
 *            (The joiner's pin precheck row is in test_v2_bundle.c.)
 *
 * HOW IT CAN LIE.
 *  - The version-7 vectors are emitted by genesis_v3_oracle.py, written by
 *    the SAME session as this C (a builder), from the transcribed layout:
 *    they prove the C matches the written spec, NOT that the spec is right
 *    (CRYPTO-02). They are pinned only after the oracle's own stage 1/1b/
 *    1c controls (the versions 3-5 pins) stayed green.
 *  - The fixture is filled by nodus_witness_v2_gen_v7_fill_closure, so a
 *    wrong compiled table would make the fixture and the checker agree.
 *    That is why §12b asserts the rows against dnac.h literals and the pins
 *    against nodus_runtime_for_generation tuples written out HERE, not read
 *    from the filler.
 *  - The version-7 vectors depend on D4-D8, which bind the compiled
 *    Foundation owner and the epoch length / governance window: the
 *    section SKIPS (loudly) at other constants, never passes.
 *  - Flipping a pin, birth_generation or switch-row byte is observable
 *    only as a REFUSAL (the build's tables must equal them); their place
 *    in the preimage is the oracle vectors'. No sensitivity leg is faked.
 *  - Not here: the version-7 STATE (WP-2): §12d only derives one document
 *    and checks its chain id; rows, roles, registry, tries, determinism
 *    and the joiner are test_genesis_born.
 * ══════════════════════════════════════════════════════════════════ */

/* §12a — runs in every build (a non-EVM build has no version-7 birth
 * generation, but versions 5 and 6 must be unchanged there too). */

/* A mutated COPY of a fixture, refused by every caller of gen_plan_build. */
static nodus_v2_gen_config_t *v7_copy(const cfgbox_t *b) {
    nodus_v2_gen_config_t *m = malloc(sizeof(*m));
    if (m) memcpy(m, b->cfg, sizeof(*m));
    return m;
}

/* 0 = refused by validate, by the chain-id computation AND by the encoder
 * (the three callers of gen_plan_build); 1 = at least one accepted. */
static int v7_refused_everywhere(const char *label,
                                 const nodus_v2_gen_config_t *c) {
    uint8_t id[32];
    uint8_t *enc = NULL;
    size_t   len = 0;
    int bad = 0;
    g_checks += 3;
    if (nodus_witness_v2_gen_v3_validate(c) == 0) {
        fprintf(stderr, "§12: %s ACCEPTED by v3_validate\n", label);
        bad = 1;
    }
    if (nodus_witness_v2_gen_chain_id(c, id) == 0) {
        fprintf(stderr, "§12: %s ACCEPTED by the chain-id computation\n",
                label);
        bad = 1;
    }
    if (nodus_witness_v2_gen_v3_encode(c, &enc, &len) == 0) {
        fprintf(stderr, "§12: %s ACCEPTED by the encoder\n", label);
        free(enc);
        bad = 1;
    }
    if (bad) g_fail = 1;
    return bad;
}

static int test_v7_t1_unchanged(void) {
    printf("§12a T-1 versions 5 and 6 are unchanged by the version-7 work\n");

    for (uint32_t ver = NODUS_V2_GEN_CONFIG_VERSION_V5;
         ver <= NODUS_V2_GEN_CONFIG_VERSION_V6; ver++) {
        cfgbox_t a, d;
        CHECK(cfg_make_v3(&a) == 0 && cfg_make_v3(&d) == 0, "fixtures");
        OK();
        a.cfg->config_version = ver;
        d.cfg->config_version = ver;
        for (int i = 0; i < 64; i++)
            d.cfg->app_hash[i] = (uint8_t)(0x20 + i * 3);

        uint8_t ia[32], id[32], sa[64], sd[64];
        CHECK(nodus_witness_v2_gen_chain_id(a.cfg, ia) == 0 &&
              nodus_witness_v2_gen_chain_id(d.cfg, id) == 0 &&
              nodus_witness_v2_gen_v3_source_commit(a.cfg, sa) == 0 &&
              nodus_witness_v2_gen_v3_source_commit(d.cfg, sd) == 0,
              "ids and commits compute");
        OK();
        /* THE EXPLICIT ASSERTION of plan §7 T-1: a version-5 / version-6
         * chain id still CHANGES when app_hash changes. */
        CHECK(memcmp(ia, id, 32) != 0,
              ver == 5 ? "version 5: app_hash IS inside the chain-id "
                         "preimage (the testnet rule is untouched)"
                       : "version 6: app_hash IS inside the chain-id "
                         "preimage (the testnet rule is untouched)");
        CHECK(memcmp(sa, sd, 64) == 0,
              "app_hash stays OUTSIDE the source_commit preimage");
        /* VACUITY GUARD: with a zero app_hash the id equals the source
         * commit's prefix for every version, so only a COMPLETED document
         * can tell the two rules apart — this is the leg that does. */
        CHECK(memcmp(ia, sa, 32) == 0,
              "(control) with a zero app_hash the two preimages coincide — "
              "which is why a zero-app_hash fixture proves nothing");
        CHECK(memcmp(id, sd, 32) != 0,
              "a COMPLETED version-5/6 document's chain id is NOT "
              "source_commit[0..31]");
        OK();

        /* a nonzero version-7 field is REFUSED, never dropped */
        nodus_v2_gen_config_t *m;
        m = v7_copy(&a); CHECK(m != NULL, "alloc"); OK();
        m->birth_generation = 8;
        v7_refused_everywhere("birth_generation under version 5/6", m);
        free(m);
        m = v7_copy(&a); CHECK(m != NULL, "alloc"); OK();
        m->pin_count = 1;
        v7_refused_everywhere("pin_count under version 5/6", m);
        free(m);
        m = v7_copy(&a); CHECK(m != NULL, "alloc"); OK();
        m->param_row_count = 1;
        v7_refused_everywhere("param_row_count under version 5/6", m);
        free(m);
        m = v7_copy(&a); CHECK(m != NULL, "alloc"); OK();
        m->validators[3].owner[17] = 0x01;
        v7_refused_everywhere("a validator owner under version 5/6", m);
        free(m);
        cfg_free(&a);
        cfg_free(&d);
        OK();
    }

    /* C-2: the unlock_block gate reads "version >= 6" everywhere. A lock
     * under version 5 is refused (unchanged); under version 6 it encodes
     * with the 80-byte entry (unchanged). */
    {
        cfgbox_t b5, b6;
        CHECK(cfg_make_v3(&b5) == 0 && cfg_make_v3(&b6) == 0, "fixtures");
        OK();
        for (int k = 0; k < 2; k++) {
            nodus_v2_gen_config_t *c = k ? b6.cfg : b5.cfg;
            c->config_version = k ? 6u : 5u;
            c->n_genesis_outputs = 1;
            memset(c->genesis_outputs[0].owner, 0xC7, 64);
            c->genesis_outputs[0].amount = 1000;
            c->genesis_outputs[0].unlock_block = 5000;
            (k ? b6.allocs : b5.allocs)[0].amount -= 1000;
        }
        uint8_t *enc = NULL;
        size_t len = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(b5.cfg, &enc, &len) != 0,
              "version 5: a nonzero unlock_block is REFUSED (unchanged)");
        CHECK(nodus_witness_v2_gen_v3_encode(b6.cfg, &enc, &len) == 0,
              "version 6: a nonzero unlock_block encodes (unchanged)");
        free(enc);
        cfg_free(&b5);
        cfg_free(&b6);
        OK();
    }
    printf("  ok: the version-5/6 chain-id rule, the zero-extension rule "
           "and the unlock gate are as before\n");
    return 0;
}

#ifdef NODUS_EVM_ENABLED

/* ── the version-7 fixtures ──────────────────────────────────────────── */

#define V7_EXT_LEN  427u     /* 4 + 1 + 3 x 77 + 2 + 21 x 9 (D1, birth 8) */
/* bytes from the app_hash field to the end of a document with NO genesis
 * outputs, ext excluded: app_hash 64 + chain_id 32 + three u64 + the
 * treasury block + the fee fields + the zero output count. */
#define V7_AFTER_APP (64u + 32u + 24u + KAT_TREASURY_LEN + KAT_FEE_LEN + \
                      KAT_GENOUT_LEN)

static void v7_fill_owner(uint8_t out[64], int k) {
    for (int b = 0; b < 64; b++)
        out[b] = (uint8_t)(0x40 + 7 * k + (b & 0x1F));
}

/* The §0 composition A (cfg_make_v3) at version 7: owners, the birth
 * generation, the generation-7 evidence parameters, then the build-filled
 * closure — in that order, BEFORE fill_comet_rows (which runs the
 * version-7 rules). `completed`: app_hash set and chain_id holding its own
 * value (the oracle's D shape). `with_outputs`: the oracle's E shape — two
 * genesis outputs, the second locked until 5000. */
static int cfg_make_v7_ex(cfgbox_t *b, int completed, int with_outputs) {
    if (cfg_make_v3(b) != 0) return -1;
    nodus_v2_gen_config_t *c = b->cfg;
    if (with_outputs) {
        c->n_genesis_outputs = 2;
        for (int j = 0; j < 64; j++) {
            c->genesis_outputs[0].owner[j] = (uint8_t)(0xE1 + 3 * j);
            c->genesis_outputs[1].owner[j] = (uint8_t)(0xC0 + j);
        }
        c->genesis_outputs[0].amount = 150000000ULL * 100000000ULL;
        c->genesis_outputs[0].unlock_block = 0;
        c->genesis_outputs[1].amount = 7;
        c->genesis_outputs[1].unlock_block = 5000;
        b->allocs[0].amount -= c->genesis_outputs[0].amount + 7;
    }
    c->config_version   = NODUS_V2_GEN_CONFIG_VERSION_V7;
    c->birth_generation = NODUS_RT_GEN_GOV;
    for (uint16_t k = 0; k < c->n_validators; k++)
        v7_fill_owner(c->validators[k].owner, (int)k);
    c->consensus_params.evidence.max_age_num_blocks =
        (int64_t)DNAC_HF10_MAX_AGE_BLOCKS;
    c->consensus_params.evidence.max_age_duration_ns =
        (int64_t)DNAC_HF10_MAX_AGE_DURATION_NS;
    if (nodus_witness_v2_gen_v7_fill_closure(c) != 0 ||
        nodus_witness_v2_gen_v3_fill_comet_rows(c) != 0) {
        cfg_free(b);
        return -1;
    }
    if (completed) {
        for (int i = 0; i < 64; i++) c->app_hash[i] = (uint8_t)(0x20 + i * 3);
        uint8_t id[32];
        if (nodus_witness_v2_gen_chain_id(c, id) != 0) {
            cfg_free(b);
            return -1;
        }
        memcpy(c->chain_id, id, 32);
    }
    return 0;
}

/* What a birth-generation-8 document MUST carry, written out from dnac.h
 * and the tables — NOT read from the filler (see HOW IT CAN LIE). */
static const struct { uint8_t id; uint64_t value; } V7_WANT_ROWS[21] = {
    {  4, DNAC_TARGET_ACTIVE_DEFAULT },
    {  7, DNAC_CFG_HF2_ACTIVE_ON },
    {  8, DNAC_CFG_HF3_ACTIVE_ON },
    {  9, DNAC_CFG_RULESET_GEN2_D2 },
    { 10, DNAC_NAME_PRICE_3P_DEFAULT },
    { 11, DNAC_NAME_PRICE_4P_DEFAULT },
    { 12, DNAC_NAME_PRICE_5P_DEFAULT },
    { 13, DNAC_NAME_PRICE_6P_DEFAULT },
    { 14, DNAC_CFG_EVM_ACTIVE_D },
    { 15, DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT },
    { 17, DNAC_CFG_DELEGATE_NAME_REQUIRED_ON },
    { 18, DNAC_CFG_RULESET_GEN_ROLES_D },
    { 19, DNAC_HF6_STAKE_MIN_DEFAULT },
    { 20, DNAC_HF6_POWER_CAP_BPS_DEFAULT },
    { 21, DNAC_HF6_STORAGE_BOND_DEFAULT },
    { 22, DNAC_CFG_RULESET_GEN_ROOTS_D },
    { 23, DNAC_CFG_MLDSA_ACTIVE_D },
    { 24, DNAC_CFG_RULESET_GEN_TRIE_D },
    { 25, DNAC_STORAGE_COPIES_DEFAULT },
    { 26, DNAC_CFG_RULESET_GEN_SLASH_D },
    { 27, DNAC_CFG_RULESET_GEN_GOV_D },
};

static uint64_t be64_at(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static uint32_t be32_at(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* ── §12b T-2 the codec ──────────────────────────────────────────────── */

static int test_v7_codec(void) {
    printf("§12b T-2 the version-7 codec and the chain-id rule\n");

    cfgbox_t d;                  /* COMPLETED: app_hash and chain_id set */
    CHECK(cfg_make_v7_ex(&d, 1, 0) == 0, "version-7 fixture (completed)");
    OK();
    CHECK(nodus_witness_v2_gen_v3_validate(d.cfg) == 0,
          "the fixture is a valid version-7 document");
    OK();

    uint8_t *enc = NULL;
    size_t   len = 0;
    CHECK(nodus_witness_v2_gen_v3_encode(d.cfg, &enc, &len) == 0,
          "the version-7 document encodes");
    OK();

    /* D1 arithmetic: the version-6 twin of the SAME fixture, + 7 x 64
     * owner bytes + the 427-byte extension. */
    {
        cfgbox_t t;
        CHECK(cfg_make_v3(&t) == 0, "twin");
        OK();
        t.cfg->config_version = NODUS_V2_GEN_CONFIG_VERSION_V6;
        uint8_t *e6 = NULL;
        size_t   l6 = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(t.cfg, &e6, &l6) == 0,
              "the version-6 twin encodes");
        OK();
        CHECK(len == l6 + 7u * 64u + V7_EXT_LEN,
              "length = the version-6 twin + 7 x 64 + 427 (D1)");
        free(e6);
        cfg_free(&t);
    }

    /* the body's first validator entry ends with its owner (V7-2) */
    {
        const size_t v0 = 78;                 /* the body head          */
        const size_t v0_end = v0 + 5323;      /* the version-6 entry    */
        uint8_t want[64];
        v7_fill_owner(want, 0);
        CHECK(memcmp(enc + v0_end, want, 64) == 0,
              "V7-2: validator 0's owner closes its entry (after the "
              "commission)");
        v7_fill_owner(want, 1);
        CHECK(memcmp(enc + v0_end + 64 + 5323, want, 64) == 0,
              "V7-2: validator 1's owner, one 5387-byte entry later");
        CHECK(memcmp(enc + v0_end + 64, d.cfg->validators[1].pubkey, 2592)
                  == 0,
              "validator 1's pubkey follows validator 0's owner");
    }

    /* the extension, byte by byte (V7-4 .. V7-8) */
    const size_t ext = len - V7_EXT_LEN;
    CHECK(be32_at(enc + ext) == 8u, "V7-4: birth_generation reads 8");
    CHECK(enc[ext + 4] == 3, "V7-5: pin_count reads 3");
    {
        const nodus_domain_runtime_t *s = nodus_runtime_for_generation(8, 0);
        const nodus_domain_runtime_t *c = nodus_runtime_for_generation(8, 1);
        const nodus_domain_runtime_t *e = nodus_runtime_for_generation(3, 2);
        CHECK(s && c && e, "the compiled generation-8 SYSTEM / CORE and "
                           "generation-3 EVM entries exist");
        OK();
        CHECK(nodus_runtime_for_generation(8, 2) == NULL,
              "generation 8 has NO EVM slot (the EVM pin is generation 3's)");
        const nodus_domain_runtime_t *pr[3] = { s, c, e };
        for (int i = 0; i < 3; i++) {
            const uint8_t *p = enc + ext + 5 + (size_t)i * 77;
            CHECK(be32_at(p) == (uint32_t)i, "V7-6: ascending domain_id");
            CHECK(p[4] == pr[i]->runtime_kind, "V7-6: runtime_kind");
            CHECK(be32_at(p + 5) == pr[i]->runtime_abi, "V7-6: runtime_abi");
            CHECK(be32_at(p + 9) == pr[i]->ruleset_version,
                  "V7-6: ruleset_version");
            CHECK(memcmp(p + 13, pr[i]->ruleset_hash, 64) == 0,
                  "V7-6: ruleset_hash is the compiled hash");
        }
        CHECK(be32_at(enc + ext + 5 + 2 * 77 + 5) == 2u &&
              be32_at(enc + ext + 5 + 2 * 77 + 9) == 2u,
              "the EVM pin names runtime_abi 2 and ruleset_version 2");
    }
    CHECK(enc[ext + 236] == 0 && enc[ext + 237] == 21,
          "V7-7: param_row_count reads 21");
    for (int i = 0; i < 21; i++) {
        const uint8_t *p = enc + ext + 238 + (size_t)i * 9;
        CHECK(p[0] == V7_WANT_ROWS[i].id, "V7-8: ids strictly ascending, "
                                          "exactly the 21 required");
        CHECK(be64_at(p + 1) == V7_WANT_ROWS[i].value,
              "V7-8: each row's value is the dnac.h literal / default");
    }
    OK();

    /* round trip, and the decoder's output re-encodes to the same bytes */
    {
        nodus_v2_gen_config_t *rt = calloc(1, sizeof(*rt));
        nodus_v2_gen_alloc_t *al = NULL;
        CHECK(rt != NULL, "alloc");
        OK();
        CHECK(nodus_witness_v2_gen_v3_decode(enc, len, rt, &al) == 0,
              "the document decodes");
        OK();
        CHECK(rt->config_version == 7 && rt->birth_generation == 8 &&
              rt->pin_count == 3 && rt->param_row_count == 21,
              "the extension survives the round trip");
        CHECK(memcmp(rt->validators[5].owner, d.cfg->validators[5].owner,
                     64) == 0, "owners survive the round trip");
        uint8_t *again = NULL;
        size_t alen = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(rt, &again, &alen) == 0 &&
              alen == len && memcmp(again, enc, len) == 0,
              "decode -> encode reproduces the bytes exactly");
        free(again);
        free(al);
        free(rt);
        OK();
    }

    /* THE CHAIN-ID RULE, by an independent byte-level model: zero the
     * app_hash and chain_id fields at their offsets in the encoded
     * document and hash. The offsets come from the layout (the tail's
     * widths), not from the code under test. */
    {
        const size_t app = len - V7_EXT_LEN - V7_AFTER_APP;
        CHECK(memcmp(enc + app, d.cfg->app_hash, 64) == 0 &&
              memcmp(enc + app + 64, d.cfg->chain_id, 32) == 0,
              "the computed offsets really are the app_hash and chain_id "
              "fields");
        OK();
        uint8_t *z = malloc(len);
        CHECK(z != NULL, "alloc");
        OK();
        uint8_t h[64], id[32], sc[64];
        memcpy(z, enc, len);
        memset(z + app, 0, 64 + 32);                /* BOTH blanked       */
        CHECK(qgp_sha3_512(z, len, h) == 0, "digest");
        CHECK(nodus_witness_v2_gen_chain_id(d.cfg, id) == 0 &&
              memcmp(id, h, 32) == 0,
              "version 7: chain id == SHA3-512(app_hash AND chain_id "
              "blanked)[0..31]");
        CHECK(nodus_witness_v2_gen_v3_source_commit(d.cfg, sc) == 0 &&
              memcmp(sc, h, 64) == 0 && memcmp(id, sc, 32) == 0,
              "version 7: chain id == source_commit[0..31] byte for byte");
        CHECK(memcmp(d.cfg->chain_id, id, 32) == 0,
              "the fixture's chain_id field is its own id");
        /* NEGATIVE CONTROL on the rule: blanking ONLY chain_id (the
         * version-5/6 preimage) gives a DIFFERENT value on this completed
         * document, so the equality above is not a coincidence of zero
         * fields. */
        memcpy(z, enc, len);
        memset(z + app + 64, 0, 32);
        CHECK(qgp_sha3_512(z, len, h) == 0 && memcmp(id, h, 32) != 0,
              "(control) the version-5/6 preimage would give another id");
        free(z);
        OK();

        /* app_hash alone does not move it; the chain_id field does not */
        nodus_v2_gen_config_t *m = v7_copy(&d);
        CHECK(m != NULL, "alloc");
        OK();
        uint8_t id2[32];
        m->app_hash[0] ^= 0xFF;
        CHECK(nodus_witness_v2_gen_chain_id(m, id2) == 0 &&
              memcmp(id2, id, 32) == 0,
              "a different app_hash leaves the version-7 chain id unchanged");
        m->chain_id[0] ^= 0xFF;
        CHECK(nodus_witness_v2_gen_chain_id(m, id2) == 0 &&
              memcmp(id2, id, 32) == 0,
              "the chain_id field is blanked in its own preimage");
        free(m);
    }

    /* sensitivity: the fields whose edit leaves a VALID document — an
     * owner byte and a governed value — reach the id. (Pins, the birth
     * generation and the switch rows are refused when they differ from
     * the build's, so their reach is the oracle vectors' — §12e.) */
    {
        uint8_t base[32], got[32];
        CHECK(nodus_witness_v2_gen_chain_id(d.cfg, base) == 0, "base");
        nodus_v2_gen_config_t *m = v7_copy(&d);
        CHECK(m != NULL, "alloc");
        OK();
        m->validators[2].owner[63] ^= 0x01;
        CHECK(nodus_witness_v2_gen_chain_id(m, got) == 0 &&
              memcmp(got, base, 32) != 0,
              "an owner byte reaches the chain id");
        memcpy(m, d.cfg, sizeof(*m));
        for (uint16_t i = 0; i < m->param_row_count; i++)
            if (m->param_rows[i].param_id == 25) m->param_rows[i].value = 5;
        CHECK(nodus_witness_v2_gen_v3_validate(m) == 0 &&
              nodus_witness_v2_gen_chain_id(m, got) == 0 &&
              memcmp(got, base, 32) != 0,
              "a governed value (storage copies 4 -> 5) reaches the chain "
              "id (Q-2 a)");
        free(m);
    }

    /* C-2 on version 7: the 80-byte output entry with a lock is accepted,
     * and its lock survives the round trip */
    {
        cfgbox_t e;
        CHECK(cfg_make_v7_ex(&e, 0, 1) == 0, "version-7 fixture with outputs");
        OK();
        uint8_t *e7 = NULL;
        size_t l7 = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(e.cfg, &e7, &l7) == 0,
              "a version-7 document with a locked output encodes (C-2)");
        OK();
        nodus_v2_gen_config_t *rt = calloc(1, sizeof(*rt));
        nodus_v2_gen_alloc_t *al = NULL;
        CHECK(rt != NULL && nodus_witness_v2_gen_v3_decode(e7, l7, rt, &al)
                                == 0, "it decodes");
        OK();
        CHECK(rt->n_genesis_outputs == 2 &&
              rt->genesis_outputs[0].unlock_block == 0 &&
              rt->genesis_outputs[1].unlock_block == 5000,
              "the version-7 unlock_block round-trips (80-byte entries)");
        free(al);
        free(rt);
        free(e7);
        cfg_free(&e);
        OK();
    }

    free(enc);
    cfg_free(&d);
    printf("  ok: layout, offsets, round trip and the chain-id rule\n");
    return 0;
}

/* ── §12c the strict decoder ─────────────────────────────────────────── */

static int test_v7_decoder(void) {
    printf("§12c the version-7 decoder is strict (C-3)\n");
    cfgbox_t a;
    CHECK(cfg_make_v7_ex(&a, 0, 0) == 0, "fixture");
    OK();
    uint8_t *enc = NULL;
    size_t   len = 0;
    CHECK(nodus_witness_v2_gen_v3_encode(a.cfg, &enc, &len) == 0, "encode");
    OK();
    const size_t ext = len - V7_EXT_LEN;

    uint8_t *m = malloc(len + 1);
    CHECK(m != NULL, "alloc");
    OK();

    memcpy(m, enc, len);
    m[len] = 0x00;
    v3_reject("a trailing byte after the version-7 extension", m, len + 1);
    memcpy(m, enc, len);
    v3_reject("a document one byte short", m, len - 1);
    v3_reject("a document cut inside the pin list", m, ext + 5 + 100);
    v3_reject("a document cut inside the parameter rows", m, len - 4);

    /* C-3: both counts are bounded against the config's array capacity
     * BEFORE any element is read into it. The mutated counts are
     * constructible by anyone who can write the stored row. */
    const uint8_t pin_bad[] = { NODUS_V2_GEN_MAX_PINS + 1, 0x80, 0xFF };
    for (size_t i = 0; i < sizeof(pin_bad); i++) {
        memcpy(m, enc, len);
        m[ext + 4] = pin_bad[i];
        v3_reject("a pin_count above the array capacity", m, len);
    }
    const uint16_t rows_bad[] = { NODUS_V2_GEN_MAX_PARAM_ROWS + 1, 0x0100,
                                  0xFFFF };
    for (size_t i = 0; i < sizeof(rows_bad) / sizeof(rows_bad[0]); i++) {
        memcpy(m, enc, len);
        m[ext + 236] = (uint8_t)(rows_bad[i] >> 8);
        m[ext + 237] = (uint8_t)rows_bad[i];
        v3_reject("a param_row_count above the array capacity", m, len);
    }

    /* a version field that disagrees with the layout is not read as a
     * prefix or a default */
    memcpy(m, enc, len);
    m[19] = 6;
    v3_reject("a version-7 body claiming version 6", m, len);
    {
        cfgbox_t t;
        CHECK(cfg_make_v3(&t) == 0, "version-5 twin");
        OK();
        uint8_t *e5 = NULL;
        size_t l5 = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(t.cfg, &e5, &l5) == 0, "e5");
        OK();
        e5[19] = 7;
        v3_reject("a version-5 document claiming version 7", e5, l5);
        free(e5);
        cfg_free(&t);
    }

    /* control: the unmutated bytes decode, so each refusal above is the
     * mutation's, not the fixture's */
    {
        nodus_v2_gen_config_t *rt = calloc(1, sizeof(*rt));
        nodus_v2_gen_alloc_t *al = NULL;
        CHECK(rt != NULL &&
              nodus_witness_v2_gen_v3_decode(enc, len, rt, &al) == 0,
              "(control) the unmutated document decodes");
        free(al);
        free(rt);
    }
    free(m);
    free(enc);
    cfg_free(&a);
    OK();
    printf("  ok: bounds, truncation, trailing bytes, version mismatch\n");
    return 0;
}

/* ── §12d T-8 the refusals ───────────────────────────────────────────── */

static int test_v7_refusals(void) {
    printf("§12d T-8 version-7 refusals (plan build = every caller)\n");
    cfgbox_t a;
    CHECK(cfg_make_v7_ex(&a, 0, 0) == 0, "fixture");
    OK();
    CHECK(nodus_witness_v2_gen_v3_validate(a.cfg) == 0 &&
          nodus_witness_v2_gen_config_validate(a.cfg) == 0,
          "(control) the unmutated fixture is accepted");
    OK();

    nodus_v2_gen_config_t *m;
#define V7_MUT(label, stmt) do {                                           \
        m = v7_copy(&a);                                                    \
        if (!m) { g_fail = 1; break; }                                      \
        { nodus_v2_gen_config_t *c = m; (void)c; stmt; }                    \
        v7_refused_everywhere(label, m);                                    \
        free(m);                                                            \
    } while (0)

    /* birth generation */
    V7_MUT("birth_generation 0", c->birth_generation = 0);
    V7_MUT("birth_generation 1", c->birth_generation = 1);
    V7_MUT("birth_generation 7 (no compiled table)", c->birth_generation = 7);
    V7_MUT("birth_generation 9 (above the compiled maximum)",
           c->birth_generation = 9);
    V7_MUT("birth_generation UINT32_MAX", c->birth_generation = UINT32_MAX);
    /* owners (V7-2) */
    V7_MUT("an all-zero owner", memset(c->validators[3].owner, 0, 64));
    /* pins (V7-5, V7-6) */
    V7_MUT("pin_count 2", c->pin_count = 2);
    V7_MUT("pin_count 4", c->pin_count = 4);
    V7_MUT("a flipped ruleset_hash byte", c->pins[0].ruleset_hash[31] ^= 1);
    V7_MUT("a pin ruleset_version + 1", c->pins[1].ruleset_version += 1);
    V7_MUT("a pin runtime_abi changed", c->pins[2].runtime_abi = 1);
    V7_MUT("a pin runtime_kind changed", c->pins[0].runtime_kind = 2);
    V7_MUT("pins in the wrong order",
           { nodus_v2_gen_pin_t t = c->pins[0]; c->pins[0] = c->pins[1];
             c->pins[1] = t; });
    V7_MUT("the EVM pin naming another ruleset_version",
           c->pins[2].ruleset_version = 3);
    /* rows (V7-7, V7-8) */
    V7_MUT("param_row_count 20 (a required row missing)",
           c->param_row_count = 20);
    V7_MUT("param_row_count 22", c->param_row_count = 22);
    V7_MUT("a duplicate id", c->param_rows[1].param_id = c->param_rows[0].param_id);
    V7_MUT("out-of-order rows",
           { nodus_v2_gen_param_row_t t = c->param_rows[1];
             c->param_rows[1] = c->param_rows[2]; c->param_rows[2] = t; });
    V7_MUT("foreign id 0", c->param_rows[0].param_id = 0);
    V7_MUT("foreign id 1 (retired)", c->param_rows[0].param_id = 1);
    V7_MUT("foreign id 2 (retired)", c->param_rows[0].param_id = 2);
    V7_MUT("foreign id 3 (retired)", c->param_rows[0].param_id = 3);
    V7_MUT("foreign id 5 (a fixed field of the document)",
           c->param_rows[0].param_id = 5);
    V7_MUT("foreign id 6 (a fixed field of the document)",
           c->param_rows[0].param_id = 6);
    V7_MUT("foreign id 16 (retired)", c->param_rows[9].param_id = 16);
    V7_MUT("foreign id 200 (the economic band)",
           c->param_rows[20].param_id = 200);
    V7_MUT("foreign id 201 (the economic band)",
           c->param_rows[20].param_id = 201);
    V7_MUT("foreign id 202 (the economic band)",
           c->param_rows[20].param_id = 202);
    V7_MUT("a switch literal + 1 (param 18, D4)",
           c->param_rows[11].value += 1);
    V7_MUT("a switch literal + 1 (param 27, D8)",
           c->param_rows[20].value += 1);
    V7_MUT("the EVM activation literal flipped (param 14, E7)",
           c->param_rows[8].value ^= 0x100);
    V7_MUT("a one-way switch row of 0 (param 7)", c->param_rows[1].value = 0);
    V7_MUT("a governed value below its range (power cap 100 bps)",
           c->param_rows[13].value = 100);
    V7_MUT("a governed value above its range (storage copies 17)",
           c->param_rows[18].value = 17);
    V7_MUT("a governed value of 0 (target active)",
           c->param_rows[0].value = 0);
    /* D6 */
    V7_MUT("evidence max_age_num_blocks + 1",
           c->consensus_params.evidence.max_age_num_blocks += 1);
    V7_MUT("evidence max_age_duration_ns 2",
           c->consensus_params.evidence.max_age_duration_ns = 2);
#undef V7_MUT
    cfg_free(&a);
    OK();

    /* the ids really are where the mutations assumed (an off-by-one in
     * an index above would make a mutation test the wrong row) */
    {
        cfgbox_t b;
        CHECK(cfg_make_v7_ex(&b, 0, 0) == 0, "fixture");
        OK();
        CHECK(b.cfg->param_rows[0].param_id == 4 &&
              b.cfg->param_rows[1].param_id == 7 &&
              b.cfg->param_rows[8].param_id == 14 &&
              b.cfg->param_rows[9].param_id == 15 &&
              b.cfg->param_rows[11].param_id == 18 &&
              b.cfg->param_rows[13].param_id == 20 &&
              b.cfg->param_rows[18].param_id == 25 &&
              b.cfg->param_rows[20].param_id == 27,
              "the mutation indices above name the rows they claim");
        cfg_free(&b);
        OK();
    }

    /* fill_closure refuses what it must refuse (the config tool's call) */
    {
        cfgbox_t b;
        CHECK(cfg_make_v3(&b) == 0, "fixture");
        OK();
        nodus_v2_gen_config_t *c = b.cfg;
        c->config_version = 7;
        c->birth_generation = 8;
        CHECK(nodus_witness_v2_gen_v7_fill_closure(c) == 0,
              "fill_closure succeeds on an empty config");
        CHECK(c->pin_count == 3 && c->param_row_count == 21,
              "and writes 3 pins and 21 rows");
        CHECK(nodus_witness_v2_gen_v7_fill_closure(c) != 0,
              "a second fill is REFUSED (the switch rows are not the "
              "caller's to name)");
        c->param_row_count = 0;
        c->param_rows[0].param_id = 25;  c->param_rows[0].value = 6;
        c->param_rows[1].param_id = 25;  c->param_rows[1].value = 7;
        c->param_row_count = 2;
        CHECK(nodus_witness_v2_gen_v7_fill_closure(c) != 0,
              "a repeated governed id is REFUSED, not last-wins");
        c->param_rows[1].param_id = 5;
        CHECK(nodus_witness_v2_gen_v7_fill_closure(c) != 0,
              "a foreign id is REFUSED, not dropped");
        c->param_rows[1].param_id = 27;
        CHECK(nodus_witness_v2_gen_v7_fill_closure(c) != 0,
              "a caller-named switch row is REFUSED");
        c->param_row_count = 1;
        c->param_rows[0].param_id = 25;  c->param_rows[0].value = 6;
        CHECK(nodus_witness_v2_gen_v7_fill_closure(c) == 0,
              "a caller-named governed value is accepted");
        {
            int found = 0;
            for (uint16_t i = 0; i < c->param_row_count; i++)
                if (c->param_rows[i].param_id == 25) {
                    found = 1;
                    CHECK(c->param_rows[i].value == 6,
                          "and KEPT (not overwritten by the default 4)");
                }
            CHECK(found, "row 25 present");
        }
        c->birth_generation = 7;
        c->param_row_count = 0;
        CHECK(nodus_witness_v2_gen_v7_fill_closure(c) != 0,
              "an unaccepted birth generation is refused");
        c->config_version = 5;
        c->birth_generation = 8;
        CHECK(nodus_witness_v2_gen_v7_fill_closure(c) != 0,
              "fill_closure on a non-version-7 config is refused");
        cfg_free(&b);
        OK();
    }
    printf("  ok: every closure and shape rule refuses at validate, at the "
           "chain-id computation and at the encoder\n");
    return 0;
}

/* ── the stored reader, and the contract change of D12 item 2 ───────── */

/* Write `doc` over the stored genesisDoc row of a COPY of the derived
 * chain in `src_dir`, and read the chain id through the production
 * canonical-strict accessor. Returns that accessor's result (0 / -1), or
 * -2 on a fixture fault. */
static int v7_stored_read(const char *src_dir, const uint8_t *doc,
                          size_t dlen, uint8_t out32[32]) {
    char src[600];
    uint8_t id16[16];
    if (find_chain(src_dir, src, id16) != 0) return -2;
    char cdir[128];
    if (mkdir_tmp(cdir, "v7sr") != 0) return -2;
    char dst[700], cmd[1500];
    snprintf(dst, sizeof(dst), "%s/witness_copy.db", cdir);
    snprintf(cmd, sizeof(cmd), "cp '%s' '%s'", src, dst);
    int rc = -2;
    sqlite3 *cdb = NULL;
    if (system(cmd) == 0 &&
        sqlite3_open_v2(dst, &cdb, SQLITE_OPEN_READWRITE, NULL)
            == SQLITE_OK) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(cdb,
                "UPDATE cmt_state SET value = ?1 "
                "WHERE key = CAST('genesisDoc' AS BLOB)", -1, &st, NULL)
                == SQLITE_OK) {
            sqlite3_bind_blob(st, 1, doc, (int)dlen, SQLITE_STATIC);
            int srv = sqlite3_step(st);
            sqlite3_finalize(st);
            if (srv == SQLITE_DONE) {
                nodus_witness_t *w = calloc(1, sizeof(*w));
                if (w) {
                    w->db = cdb;
                    rc = nodus_witness_v2_gen_stored_chain_id(w, out32);
                    w->db = NULL;
                    free(w);
                }
            }
        }
    }
    if (cdb) sqlite3_close(cdb);
    rmrf(cdir);
    return rc;
}

static int test_v7_stored_reader(void) {
    printf("§12d T-8 the stored reader: closure mismatch, and the app_hash "
           "contract change (D12 item 2)\n");

    /* any derived chain will do as the carrier: only its genesisDoc row is
     * replaced, and the reader never looks at the ledger */
    cfgbox_t src;
    CHECK(cfg_make_v3(&src) == 0, "carrier config");
    OK();
    char dir[128];
    CHECK(mkdir_tmp(dir, "v7carrier") == 0, "tmpdir");
    uint8_t c32[32];
    CHECK(nodus_witness_v2_gen_derive_v3(dir, src.cfg, c32) == 0,
          "carrier chain derives (version 5)");
    OK();

    cfgbox_t d;
    CHECK(cfg_make_v7_ex(&d, 1, 0) == 0, "version-7 completed fixture");
    OK();
    uint8_t *doc = NULL;
    size_t   dlen = 0;
    CHECK(nodus_witness_v2_gen_v3_encode(d.cfg, &doc, &dlen) == 0, "encode");
    OK();
    uint8_t want[32];
    CHECK(nodus_witness_v2_gen_chain_id(d.cfg, want) == 0, "id");
    OK();

    uint8_t got[32];
    memset(got, 0, sizeof(got));
    CHECK(v7_stored_read(dir, doc, dlen, got) == 0 &&
          memcmp(got, want, 32) == 0,
          "(control) an honest version-7 document passes the four checks "
          "and yields its chain id");
    OK();

    const size_t ext = dlen - V7_EXT_LEN;
    const size_t app = ext - V7_AFTER_APP;

    /* closure mismatch at the stored reader (T-8): the bytes DECODE (the
     * decoder reads what is a document), the chain_id field is still the
     * honest one, and only the rules refuse */
    {
        uint8_t *m = malloc(dlen);
        CHECK(m != NULL, "alloc");
        OK();
        struct { const char *what; size_t off; } mut[] = {
            { "a flipped switch literal (param 18)", ext + 238 + 11 * 9 + 8 },
            { "a flipped pin ruleset_hash byte",     ext + 5 + 40 },
            { "a flipped pin ruleset_version",       ext + 5 + 12 },
            { "a flipped birth generation",          ext + 3 },
        };
        for (size_t i = 0; i < sizeof(mut) / sizeof(mut[0]); i++) {
            memcpy(m, doc, dlen);
            m[mut[i].off] ^= 0x01;
            nodus_v2_gen_config_t *rt = calloc(1, sizeof(*rt));
            nodus_v2_gen_alloc_t *al = NULL;
            CHECK(rt != NULL &&
                  nodus_witness_v2_gen_v3_decode(m, dlen, rt, &al) == 0,
                  "the mutated bytes still DECODE — the refusal below is "
                  "the closure rule's, not the decoder's");
            free(al);
            free(rt);
            memset(got, 0xAB, sizeof(got));
            CHECK(v7_stored_read(dir, m, dlen, got) == -1,
                  mut[i].what);
            CHECK(got[0] == 0xAB && got[31] == 0xAB,
                  "and the caller's buffer was not written");
        }
        free(m);
        OK();
    }

    /* D12 item 2: an altered app_hash field of a stored VERSION-7 document
     * is NOT detected by the stored reader (it is outside the chain-id
     * preimage); preflight check 5 and InitChain detect it. The same edit
     * of a VERSION-6 document IS refused (its preimage contains it). */
    {
        uint8_t *m = malloc(dlen);
        CHECK(m != NULL, "alloc");
        OK();
        memcpy(m, doc, dlen);
        m[app + 7] ^= 0xFF;
        memset(got, 0, sizeof(got));
        CHECK(v7_stored_read(dir, m, dlen, got) == 0 &&
              memcmp(got, want, 32) == 0,
              "version 7: an altered app_hash field passes the stored "
              "reader and the id is unchanged (D12 item 2)");
        /* but any OTHER one-byte edit is still a refusal */
        memcpy(m, doc, dlen);
        m[app + 64 + 3] ^= 0xFF;                 /* the chain_id field */
        CHECK(v7_stored_read(dir, m, dlen, got) == -1,
              "version 7: an altered chain_id field is still refused");
        memcpy(m, doc, dlen);
        m[78 + 5323 + 10] ^= 0x01;               /* validator 0's owner */
        CHECK(v7_stored_read(dir, m, dlen, got) == -1,
              "version 7: an altered owner byte is still refused");
        free(m);

        cfgbox_t d6;
        CHECK(cfg_make_v3(&d6) == 0, "version-6 twin");
        OK();
        d6.cfg->config_version = NODUS_V2_GEN_CONFIG_VERSION_V6;
        for (int i = 0; i < 64; i++)
            d6.cfg->app_hash[i] = (uint8_t)(0x20 + i * 3);
        uint8_t id6[32];
        CHECK(nodus_witness_v2_gen_chain_id(d6.cfg, id6) == 0, "id6");
        memcpy(d6.cfg->chain_id, id6, 32);
        uint8_t *e6 = NULL;
        size_t l6 = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(d6.cfg, &e6, &l6) == 0, "e6");
        OK();
        CHECK(v7_stored_read(dir, e6, l6, got) == 0 &&
              memcmp(got, id6, 32) == 0,
              "(control) an honest version-6 document is read");
        {
            const size_t app6 = l6 - V7_AFTER_APP;
            e6[app6 + 7] ^= 0xFF;
            CHECK(v7_stored_read(dir, e6, l6, got) == -1,
                  "version 6: the same app_hash edit IS refused (the "
                  "testnet rule is untouched)");
        }
        free(e6);
        cfg_free(&d6);
        OK();
    }

    free(doc);
    cfg_free(&d);
    cfg_free(&src);
    rmrf(dir);
    printf("  ok: closure mismatches refuse at the stored reader; the "
           "app_hash edit passes only under version 7\n");
    return 0;
}

/* A version-7 document IS derived by this build: WP-2 replaced the WP-1
 * refusal that stood here ("derive_v3 REFUSES a version-7 document").
 * This is the positive control at the unit the document codec lives in; the
 * late-born STATE (rows, roles, registry, tries, determinism, the joiner)
 * is proved by test_genesis_born. */
static int test_v7_derive_adopts(void) {
    printf("§12d a version-7 document is derived under its own chain id\n");
    cfgbox_t a;
    CHECK(cfg_make_v7_ex(&a, 0, 0) == 0, "fixture");
    OK();
    CHECK(nodus_witness_v2_gen_v3_validate(a.cfg) == 0,
          "the document is VALID");
    OK();
    uint8_t want[32], commit[64];
    CHECK(nodus_witness_v2_gen_chain_id(a.cfg, want) == 0 &&
          nodus_witness_v2_gen_v3_source_commit(a.cfg, commit) == 0 &&
          memcmp(want, commit, 32) == 0,
          "the version-7 chain id is known BEFORE the derivation and is "
          "source_commit[0..31]");
    OK();
    char dir[128];
    CHECK(mkdir_tmp(dir, "v7derive") == 0, "tmpdir");
    OK();
    uint8_t chain32[32];
    memset(chain32, 0x5A, sizeof(chain32));
    CHECK(nodus_witness_v2_gen_derive_v3(dir, a.cfg, chain32) == 0,
          "derive_v3 derives the version-7 document");
    CHECK(memcmp(chain32, want, 32) == 0,
          "under exactly the chain id computed before it ran");
    uint8_t again[32];
    memset(again, 0x5A, sizeof(again));
    CHECK(nodus_witness_v2_gen_derive_v3(dir, a.cfg, again) == 0,
          "a second derivation of the same document is the idempotent "
          "success");
    cfg_free(&a);
    rmrf(dir);
    OK();
    printf("  ok: a version-7 document derives under its own chain id\n");
    return 0;
}

/* ── §12e the oracle vectors ─────────────────────────────────────────── */

/* genesis_v3_oracle.py stage 6 output (V7_A, V7_D, V7_E), emitted
 * 2026-12-11 by the same session that wrote the C (a builder): it proves
 * the C writes the layout the oracle transcribes from plan D1 — the pins
 * and literals the oracle holds are checked against THIS build by §12b and
 * by gen_plan_build, not by the oracle. */
#define KAT_V7_A_ENC_LEN  57124u
#define KAT_V7_E_ENC_LEN  57284u
static const char *KAT_V7_A_ENC_SHA =
    "4355015e6e6371c7ef5854f3f84675257444f24bd280a547898d4b45070e5376"
    "682b71a8d52ad6012fb086882160171259f2811c4c553594408bc8c20c302067";
static const char *KAT_V7_A_CHAIN_ID =
    "4355015e6e6371c7ef5854f3f84675257444f24bd280a547898d4b45070e5376";
static const char *KAT_V7_A_SRC_COMMIT =
    "4355015e6e6371c7ef5854f3f84675257444f24bd280a547898d4b45070e5376"
    "682b71a8d52ad6012fb086882160171259f2811c4c553594408bc8c20c302067";
static const char *KAT_V7_D_ENC_SHA =
    "25f2837db8ab3b4c689a4fc1ed46f0ea65e6a88675dfd40e9bea726e4adaee1c"
    "035ae8656eb2069536af9b0c0ae814f918bc8ae249fdd8ce34f36174054306d2";
static const char *KAT_V7_D_CHAIN_ID =
    "4355015e6e6371c7ef5854f3f84675257444f24bd280a547898d4b45070e5376";
static const char *KAT_V7_D_SRC_COMMIT =
    "4355015e6e6371c7ef5854f3f84675257444f24bd280a547898d4b45070e5376"
    "682b71a8d52ad6012fb086882160171259f2811c4c553594408bc8c20c302067";
static const char *KAT_V7_E_ENC_SHA =
    "2901824ce51028152e0c8bd60619b84195d659c34b1947d6a4dd85a4f073833c"
    "24dfed563bf07d5bed382a177b9dcd9612294e067b2aadfe2f25bfc08cdd709b";
static const char *KAT_V7_E_CHAIN_ID =
    "2901824ce51028152e0c8bd60619b84195d659c34b1947d6a4dd85a4f073833c";
static const char *KAT_V7_E_SRC_COMMIT =
    "2901824ce51028152e0c8bd60619b84195d659c34b1947d6a4dd85a4f073833c"
    "24dfed563bf07d5bed382a177b9dcd9612294e067b2aadfe2f25bfc08cdd709b";

/* The vectors hold only at the shipped constants AND at the compiled
 * literals the oracle transcribed: D4-D8 bind the compiled Foundation
 * owner and the epoch length / governance window. */
static int kat_v7_constants_match(void) {
    return kat_constants_match() &&
           (uint64_t)DNAC_CFG_RULESET_GEN_ROLES_D == 0x642af9b4bf735409ULL &&
           (uint64_t)DNAC_CFG_RULESET_GEN_ROOTS_D == 0x6f4c60640dd57094ULL &&
           (uint64_t)DNAC_CFG_RULESET_GEN_TRIE_D  == 0x1f12a7f0b824ae45ULL &&
           (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D == 0x71dfb510f0efea1eULL &&
           (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D   == 0x1c67d5b82b9debccULL;
}

static int test_v7_vectors(void) {
    printf("§12e the version-7 oracle vectors\n");
    if (!kat_v7_constants_match()) {
        kat_announce_skip("§12e (the version-7 vectors: D4-D8 or the "
                          "economic constants differ from the oracle's)");
        return 0;
    }
    cfgbox_t a, d, e;
    CHECK(cfg_make_v7_ex(&a, 0, 0) == 0, "fixture V7_A");
    CHECK(cfg_make_v7_ex(&d, 1, 0) == 0, "fixture V7_D");
    CHECK(cfg_make_v7_ex(&e, 0, 1) == 0, "fixture V7_E");
    OK();
    v3_vector("V7_A", &a, KAT_V7_A_ENC_LEN, KAT_V7_A_ENC_SHA,
              KAT_V7_A_CHAIN_ID, KAT_V7_A_SRC_COMMIT);
    v3_vector("V7_D", &d, KAT_V7_A_ENC_LEN, KAT_V7_D_ENC_SHA,
              KAT_V7_D_CHAIN_ID, KAT_V7_D_SRC_COMMIT);
    v3_vector("V7_E", &e, KAT_V7_E_ENC_LEN, KAT_V7_E_ENC_SHA,
              KAT_V7_E_CHAIN_ID, KAT_V7_E_SRC_COMMIT);
    /* the discriminating pair: D differs from A in app_hash and chain_id
     * only, and under version 7 BOTH are outside the id */
    {
        uint8_t ia[32], id[32];
        CHECK(nodus_witness_v2_gen_chain_id(a.cfg, ia) == 0 &&
              nodus_witness_v2_gen_chain_id(d.cfg, id) == 0 &&
              memcmp(ia, id, 32) == 0,
              "V7_D (a completed document) and V7_A have the SAME chain id");
        CHECK(memcmp(a.cfg->app_hash, d.cfg->app_hash, 64) != 0,
              "(control) their app_hash fields differ");
    }
    cfg_free(&a);
    cfg_free(&d);
    cfg_free(&e);
    OK();
    printf("  ok: three documents, their ids and their commits\n");
    return 0;
}

#else  /* !NODUS_EVM_ENABLED */

/* A build without the EVM runtime has NODUS_RT_GEN_MAX = 2: no birth
 * generation is accepted, so no version-7 document can exist. */
static int test_v7_non_evm(void) {
    printf("§12 (non-EVM build) no birth generation is accepted\n");
    cfgbox_t a;
    CHECK(cfg_make_v3(&a) == 0, "fixture");
    OK();
    a.cfg->config_version = NODUS_V2_GEN_CONFIG_VERSION_V7;
    a.cfg->birth_generation = 8;
    for (uint16_t k = 0; k < a.cfg->n_validators; k++)
        memset(a.cfg->validators[k].owner, 0x41, 64);
    CHECK(nodus_witness_v2_gen_v7_fill_closure(a.cfg) != 0,
          "fill_closure refuses birth generation 8");
    CHECK(nodus_witness_v2_gen_v3_validate(a.cfg) != 0,
          "validate refuses a version-7 document");
    cfg_free(&a);
    OK();
    kat_announce_skip("§12b-§12e (the version-7 sections need the EVM "
                      "build; this build has none)");
    return 0;
}

#endif /* NODUS_EVM_ENABLED */

int main(void) {
    printf("=== Ledger V2 O15J Faz 1 — the pure-V2 genesis builder ===\n\n");
    if (test_happy_path())    return 1;
    if (test_determinism())   return 1;
    if (test_defect_L2F6())   return 1;
    if (test_defect_P2_reward_pool()) return 1;
    if (test_defect_L2F4())   return 1;
    if (test_defect_L2F3())   return 1;
    if (test_defect_L2F2())   return 1;
    if (test_defect_L2F1())   return 1;
    if (test_zero_amount_leaf()) return 1;   /* O15J review R1-F4 */
    if (test_fail_closed())   return 1;
    printf("\n=== W2 / R3-C1b — the version-3 genesis document ===\n\n");
    if (test_v3_control())     return 1;
    if (test_v3_vectors())     return 1;
    if (test_v3_sensitivity()) return 1;
    if (test_v3_decode())      return 1;
    if (test_v3_cmt_doc())     return 1;
    if (test_v3_derive())      return 1;
    if (test_v3_row_equality()) return 1;
    printf("\n=== mainnet genesis WP-1 — the version-7 document ===\n\n");
    if (test_v7_t1_unchanged()) return 1;
#ifdef NODUS_EVM_ENABLED
    if (test_v7_codec())        return 1;
    if (test_v7_decoder())      return 1;
    if (test_v7_refusals())     return 1;
    if (test_v7_stored_reader()) return 1;
    if (test_v7_derive_adopts()) return 1;
    if (test_v7_vectors())      return 1;
#else
    if (test_v7_non_evm())      return 1;
#endif
    printf("\nALL O15J FAZ 1 + W2 GENESIS TESTS PASSED (%d checks)\n",
           g_checks);
    if (g_kat_skipped > 0)
        printf("⚠ %d KAT section(s) DID NOT RUN at this build's economic "
               "constants — that coverage is ABSENT, not green.\n",
               g_kat_skipped);
    return 0;
}
