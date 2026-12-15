/**
 * @file nodus/tests/test_ss_catalog.c
 * @brief State sync SS-1, plan row T-CAT (docs/plans/approved/2026-12-10-
 *        statesync.md §3.2, §3.4, §5.1.1, §6): the frozen table / column
 *        catalog (src/witness/nodus_witness_ss_catalog.[ch]) against the
 *        live schema, the plan's class table and the stored data.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  1. Every table and every column of a freshly derived version-3 witness
 *     chain at schema S22 (v2x_chain_open: the ceremony's derivation + the
 *     production open path; user_version asserted == S22) is in the catalog
 *     AND every catalogued table that must be on such a chain is there
 *     (both directions, column by column). A table the schema adds later
 *     fails this test until it is catalogued with a class and a reason.
 *  2. The class of every table equals the class this file writes BY HAND
 *     from plan §3.2 (EXP_CLASS below) - the catalog is not compared with a
 *     list generated from itself or from the schema. The same for the
 *     number of columns of every table (the third field of EXP_FRESH:
 *     taken from a PRAGMA table_info dump of an S22 witness database left
 *     by an earlier test run, NOT from this binary's schema code - so it
 *     is a second source, but the dump itself is not proof the DDL says the
 *     same) and for the set of STREAMED columns of every class A / A*
 *     table (EXP_STREAMED, written from the trie reader SELECTs
 *     nodus_witness_v2_trie.c:196-266 and the validator / delegation leaf
 *     bodies), for an EMPTY set of columns whose length bound is still a
 *     placeholder, and for the writer-derived bound of each former
 *     placeholder column (WBOUNDS, never below the SS-0 item 8 maximum; the
 *     manifest bound is checked against dna_gman_encoded_len of a maximal
 *     manifest).
 *  3. Internal rules of the catalog (every table a reason; a streamed column
 *     a storage class, nullability and a length rule consistent with it; no
 *     class B; a class C / D table streams nothing; every CONST / DCOL /
 *     DERIVED / OPEN column a note).
 *  4. Every streamed column of every table that has rows on the fresh chain
 *     holds only the catalogued storage class, no NULL unless nullable and
 *     no value longer / different from the catalogued exact or maximum
 *     length (the A-3 / B-4 rules). A negative control proves the checker
 *     does flag a TEXT value in a BLOB column and an over-long value.
 *  5. domain_readiness: the table is empty on the fresh chain, and the
 *     production sources (nodus/src, scanned from NODUS_SRC_DIR) have no
 *     caller of the readiness / schedule / boundary operations outside
 *     nodus_witness_domreg.c - the day one appears the table is read by
 *     execution, becomes class B, and this test fails (plan §3.2, §6). The
 *     scan proves it sees the sources by requiring the known callers of the
 *     read-only domreg functions and the table's DDL.
 *  Every mismatch is printed before the test fails once, so one run shows
 *  them all.
 *
 * ── FLAGS vs ENVIRONMENT ─────────────────────────────────────────────────
 *  Compile flags: NODUS_EVM_ENABLED (the target exists only there: the
 *  chain fixture is EVM-only), NODUS_SRC_DIR (CMake: <nodus>/src). The
 *  epoch length is read from the build (DNAC_EPOCH_LENGTH) and is not used
 *  by any check. No environment variable, no fault injection.
 *
 * ── WHAT IT LEAVES BEHIND ────────────────────────────────────────────────
 *  /tmp/v2x_sscat_XXXXXX (the fixture chain), removed on exit.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ──────────────────────────────────────
 *  - The fresh chain holds rows in only some tables; a column of an empty
 *    table is checked for its NAME only (check 4 sees no value). Check 4
 *    counts the checked columns and prints how many had no row.
 *  - The class table is typed from the plan by one author; a wrong class in
 *    BOTH the plan transcription and the catalog passes. Evidence for each
 *    class is in the catalog's reason strings.
 *  - Tables created lazily (shadow, genesis bundle) are checked only when
 *    present.
 *  - The source scan is textual: a caller written through a function
 *    pointer or a macro is not seen.
 *  - It never skips: a missing prerequisite is a failure.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_merkle.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_trie.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_validator.h"
#include "witness/nodus_witness_delegation.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_ss_catalog.h"
#include "nodus/nodus_chain_config.h"
#include "nodus/nodus_v2_spend.h"

#include "dnac/dnac.h"
#include "dnac/domain_wire.h"
#include "dnac/effect_wire.h"
#include "dnac/env_wire.h"
#include "dnac/env_preflight.h"
#include "dnac/ledger_ids.h"
#include "dnac/ledger_roots_v2.h"
#include "dnac/manifest_wire.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include "v2_genesis_fixture.h"

#include <ftw.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

#ifndef NODUS_SRC_DIR
#error "NODUS_SRC_DIR must be defined by CMake (<nodus>/src)"
#endif

static int g_errors = 0;

/* A failed expectation: printed, counted, the run continues. */
static void err(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "T-CAT MISMATCH: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    g_errors++;
}

/* ══ the hand-written expectations ═══════════════════════════════════════
 * Written from plan §3.2 (class), from the DDL (column count) and from the
 * trie reader SELECTs (streamed columns). Class letters: 'A', 'S' = A*,
 * 'C', 'D'. */

typedef struct { const char *table; char cls; int ncols; } exp_t;

/* Tables that exist on a fresh chain (presence FRESH). */
static const exp_t EXP_FRESH[] = {
    /* A (plan §3.2 rows 1-14) */
    { "utxo_set", 'A', 10 }, { "tokens", 'A', 9 },
    { "v2_claims_spent", 'A', 8 }, { "v2_names", 'A', 3 },
    { "v2_storage_nodes", 'A', 9 }, { "v2_storage_segments", 'A', 3 },
    { "validator_set_snapshots", 'A', 5 }, { "v2_attendance_epoch", 'A', 2 },
    { "validators", 'A', 15 }, { "v2_validator_roles", 'A', 4 },
    { "delegations", 'A', 6 }, { "v2_slash_record", 'A', 9 },
    { "v2_evidence_committed", 'A', 2 }, { "chain_config_history", 'A', 7 },
    { "v2_gov_proposals", 'A', 7 }, { "v2_gov_votes", 'A', 3 },
    { "domain_registry", 'A', 4 }, { "v2_manifests", 'A', 4 },
    { "v2_treasury", 'A', 2 }, { "v2_storage_sets", 'A', 3 },
    { "v2_storage_reports", 'A', 4 }, { "v2_balance_copy", 'A', 5 },
    { "validator_stats", 'A', 2 }, { "v2_storage_set_members", 'A', 4 },
    { "v2_pools", 'A', 14 }, { "v2_pool_roots", 'A', 5 },
    { "supply_tracking", 'A', 8 }, { "v2_evm_reserve", 'A', 2 },
    { "v2_reward_accrual", 'A', 2 }, { "evm_meta", 'A', 6 },
    { "v2_domain_heads", 'A', 5 }, { "v2_replay", 'A', 3 },
    { "evm_accounts", 'A', 8 }, { "evm_slots", 'A', 3 },
    { "evm_code", 'A', 3 }, { "evm_tickets", 'A', 3 },
    { "v2_pool_notes", 'A', 7 }, { "v2_pool_nullifiers", 'A', 7 },
    /* A* */
    { "v2_attendance", 'S', 3 },
    /* C */
    { "evm_code_refs", 'C', 3 }, { "evm_trie_nodes", 'C', 2 },
    { "v2_trie_nodes", 'C', 2 }, { "v2_trie_roots", 'C', 2 },
    { "v2_trie_state", 'C', 2 }, { "v2_trie_state_g7", 'C', 2 },
    { "v2_trie_state_g8", 'C', 2 }, { "v2_supply_totals", 'C', 2 },
    { "v2_bond_total", 'C', 2 }, { "v2_validator_totals", 'C', 3 },
    { "v2_consensus_keys", 'C', 3 }, { "v2_dist_state", 'C', 4 },
    { "v2_storage_assign", 'C', 5 }, { "v2_storage_assign_basis", 'C', 1 },
    { "v2_storage_assign_state", 'C', 4 }, { "v2_storage_held", 'C', 2 },
    { "v2_storage_member_epoch", 'C', 4 },
    { "v2_storage_xfer_diff", 'C', 3 }, { "v2_blocks", 'C', 10 },
    { "v2_evidence_dupkey", 'C', 2 },
    /* D */
    { "v2_evidence_pending", 'D', 3 }, { "v2_trie_dirty", 'D', 2 },
    { "v2_trie_dirty2", 'D', 3 }, { "v2_trie_shadow_state", 'D', 2 },
    { "v2_intent_index", 'D', 4 }, { "v2_tx_index", 'D', 6 },
    { "v2_domain_updates", 'D', 4 }, { "v2_root_history", 'D', 7 },
    { "v2_claim_counts", 'D', 2 }, { "v2_claim_bytes", 'D', 4 },
    { "v2_tx_local_index", 'D', 4 }, { "evm_receipts", 'D', 5 },
    { "evm_logs", 'D', 6 }, { "domain_readiness", 'D', 3 },
    { "blocks", 'D', 9 }, { "nullifiers", 'D', 3 },
    { "commit_certificates", 'D', 4 }, { "genesis_state", 'D', 5 },
    { "ledger_entries", 'D', 6 }, { "tx_outputs", 'D', 5 },
    { "committed_transactions", 'D', 13 }, { "addr_history", 'D', 11 },
    { "addr_history_mark", 'D', 3 }, { "cmt_blockstore", 'D', 2 },
    { "cmt_state", 'D', 2 }, { "cmt_light", 'D', 2 },
    { "cmt_wal", 'D', 5 }, { "cmt_wal_sync", 'D', 2 },
};
#define N_EXP_FRESH (sizeof(EXP_FRESH) / sizeof(EXP_FRESH[0]))

/* Tables that are NOT on a fresh chain but are in the catalog: class only
 * (ncols -1 = not checked here). */
static const exp_t EXP_OTHER[] = {
    { "v2_trie_shadow_nodes", 'D', -1 }, { "v2_trie_shadow_roots", 'D', -1 },
    { "v2_trie_shadow_rows", 'D', -1 }, { "v2_trie_shadow_log", 'D', -1 },
    { "v2_attendance_prereset", 'D', 4 }, { "v2_evidence_body_cache", 'D', 3 },
    { "cmt_ss_r1", 'D', 2 },
    { "v2_genesis_bundle", 'D', -1 }, { "cmt_light_block", 'D', -1 },
    { "cmt_light_size", 'D', -1 }, { "cmt_light_attack", 'D', -1 },
    { "tm_wal", 'D', -1 }, { "tm_state", 'D', -1 },
    { "nodus_values", 'D', -1 }, { "hinted_handoff", 'D', -1 },
    { "dht_hint_totals", 'D', -1 }, { "dht_hinted_handoff", 'D', -1 },
    { "channel_meta", 'D', -1 }, { "channel_pending_push", 'D', -1 },
    { "channel_push_targets", 'D', -1 }, { "media_chunks", 'D', -1 },
    { "media_meta", 'D', -1 }, { "utxo_set_v2mig", 'D', -1 },
    { "v2_s20_rebuild_tmp", 'D', -1 },
};
#define N_EXP_OTHER (sizeof(EXP_OTHER) / sizeof(EXP_OTHER[0]))

/* The STREAMED columns (roles LEAF + BOUND) of every class A / A* table,
 * comma separated. From the readers (see the header). */
typedef struct { const char *table; const char *cols; } streamed_t;
static const streamed_t EXP_STREAMED[] = {
    { "utxo_set", "nullifier,owner,amount,token_id,tx_hash,output_index,"
                  "unlock_block" },
    { "tokens", "token_id,name,symbol,decimals,supply,creator_fp,flags,"
                "block_height" },
    { "v2_claims_spent", "nullifier,manifest_hash,leaf_index,amount,"
                         "claimed_height" },
    { "v2_names", "name,owner,registered_height" },
    { "v2_storage_nodes", "node_fp,node_pk,payee_fp,bond,status,"
                          "registered_height,exit_height,fail_streak,"
                          "grace_until" },
    { "v2_storage_segments", "k,root,published_height" },
    { "validator_set_snapshots", "epoch_start,snapshot_hash,snapshot_blob" },
    { "v2_attendance_epoch", "epoch_start,digest" },
    { "validators", "pubkey_hash,pubkey,self_stake,total_delegated,"
                    "external_delegated,commission_bps,"
                    "pending_commission_bps,pending_effective_block,status,"
                    "active_since_block,unstake_commit_block,"
                    "last_validator_update_block,consecutive_missed_epochs" },
    { "v2_validator_roles", "validator_id,owner_fp,pending_consensus_pubkey,"
                            "consensus_key_effective_epoch" },
    { "delegations", "delegator_hash,validator_hash,amount,"
                     "delegated_at_block" },
    { "v2_slash_record", "validator_id,kind,infraction_height,"
                         "evidence_block,cut_boundary,q,status,cut_source,"
                         "cut_amount" },
    { "v2_evidence_committed", "hash,height" },
    { "chain_config_history", "param_id,new_value,effective_block,"
                              "commit_block,proposal_nonce" },
    { "v2_gov_proposals", "pkey,new_value,proposal_height,nonce,proposer,"
                          "tx_hash,status" },
    { "v2_gov_votes", "pkey,opt,vote_height" },
    { "domain_registry", "domain_id,record,current_manifest,"
                         "pending_manifest" },
    { "v2_manifests", "manifest_hash,manifest" },
    { "v2_treasury", "pool_id,balance" },
    { "v2_storage_sets", "epoch_start,set_hash,member_count" },
    { "v2_storage_reports", "epoch_start,seat,set_hash,bitmap" },
    { "v2_balance_copy", "epoch_start,validator_fp,owner_fp,kind,amount" },
    { "validator_stats", "value" },
    { "v2_storage_set_members", "epoch_start,node_fp,fail_streak,"
                                "grace_until" },
    { "v2_pools", "domain_id,pool_id,config_version,tree_depth,"
                  "history_limit,asset_ref,note_count,note_root,frontier,"
                  "nul_count,nul_root,balance,hist_count,hist_next_seq" },
    { "v2_pool_roots", "domain_id,pool_id,seq,note_root,global_height" },
    { "v2_pool_notes", "domain_id,pool_id,position,commitment" },
    { "v2_pool_nullifiers", "domain_id,pool_id,nullifier,position" },
    { "supply_tracking", "genesis_supply,total_burned,total_minted,"
                         "reward_pool" },
    { "v2_evm_reserve", "reserve_raw" },
    { "v2_reward_accrual", "owner_fp,amount" },
    { "evm_meta", "wei_live,wei_tickets,wei_lost,account_trie_root,"
                  "tickets_root" },
    { "evm_accounts", "addr,nonce,balance,code_hash,code_size,code_digest,"
                      "storage_count,storage_root" },
    { "evm_slots", "addr,slot,value" },
    { "evm_code", "digest,chunk,bytes" },
    { "evm_tickets", "ticket_id,amount_raw,dest_fp" },
    { "v2_domain_heads", "domain_id,head,last_upd_hash" },
    { "v2_replay", "tx_id,intent_id,expiry_height" },
    { "v2_attendance", "voter_id,signed_count,last_signed_height" },
};
#define N_EXP_STREAMED (sizeof(EXP_STREAMED) / sizeof(EXP_STREAMED[0]))

/* The streamed columns whose length bound is still a placeholder: NONE.
 * Every former placeholder (plan §5.0 items (7) / (8)) now carries the bound
 * of the code that writes the column (check_write_side_bounds below pins
 * each one); a column that ever becomes PENDING again fails this test. */

static char cls_letter(nodus_ss_class_t c) {
    switch (c) {
    case NSS_CLASS_A:     return 'A';
    case NSS_CLASS_ASTAR: return 'S';
    case NSS_CLASS_B:     return 'B';
    case NSS_CLASS_C:     return 'C';
    case NSS_CLASS_D:     return 'D';
    }
    return '?';
}

/* ══ small helpers ═══════════════════════════════════════════════════════ */

static int list_has(const char *csv, const char *name) {
    size_t n = strlen(name);
    const char *p = csv;
    while (*p) {
        const char *e = strchr(p, ',');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l == n && strncmp(p, name, n) == 0) return 1;
        if (!e) break;
        p = e + 1;
    }
    return 0;
}

static int list_len(const char *csv) {
    int n = 1;
    for (const char *p = csv; *p; p++)
        if (*p == ',') n++;
    return n;
}

static sqlite3_int64 q1(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    sqlite3_int64 v = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -2;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* ══ the stored-data checker (rules A-3 / B-4) ═══════════════════════════
 * How many rows of `table` violate the catalogued rule of `col`: a value of
 * another storage class, a NULL where none is allowed, a length differing
 * from an exact length or above a maximum. -1 = could not run. */
static long long violations(sqlite3 *db, const char *table,
                            const nodus_ss_col_t *col) {
    const char *want = col->storage == NSS_ST_INTEGER ? "integer"
                     : col->storage == NSS_ST_BLOB    ? "blob"
                     : col->storage == NSS_ST_TEXT    ? "text" : NULL;
    if (!want) return -1;
    /* one predicate per rule, one COUNT over their OR, so a row breaking
     * two rules is counted once */
    char type_bad[256], len_bad[256], sql[640];
    if (col->nullable)
        snprintf(type_bad, sizeof(type_bad),
                 "NOT (typeof(\"%s\") = '%s' OR \"%s\" IS NULL)",
                 col->name, want, col->name);
    else
        snprintf(type_bad, sizeof(type_bad), "typeof(\"%s\") != '%s'",
                 col->name, want);
    if (col->storage != NSS_ST_INTEGER &&
        (col->len_kind == NSS_LEN_EXACT || col->len_kind == NSS_LEN_MAX))
        snprintf(len_bad, sizeof(len_bad),
                 "(\"%s\" IS NOT NULL AND length(CAST(\"%s\" AS BLOB)) %s %u)",
                 col->name, col->name,
                 col->len_kind == NSS_LEN_EXACT ? "!=" : ">",
                 (unsigned)col->len);
    else
        snprintf(len_bad, sizeof(len_bad), "0");
    snprintf(sql, sizeof(sql),
             "SELECT COUNT(*) FROM \"%s\" WHERE (%s) OR (%s)",
             table, type_bad, len_bad);
    sqlite3_int64 bad = q1(db, sql);
    return bad < 0 ? -1 : bad;
}

/* ══ the live schema ═════════════════════════════════════════════════════ */

#define MAX_LIVE 256
#define MAX_COLS 64
typedef struct {
    char name[96];
    char cols[MAX_COLS][96];
    int  ncols;
} live_t;
static live_t g_live[MAX_LIVE];
static int    g_nlive;

static int read_live(sqlite3 *db) {
    sqlite3_stmt *st = NULL;
    g_nlive = 0;
    if (sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE "
            "type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            -1, &st, NULL) != SQLITE_OK) return -1;
    while (sqlite3_step(st) == SQLITE_ROW) {
        if (g_nlive >= MAX_LIVE) { sqlite3_finalize(st); return -1; }
        snprintf(g_live[g_nlive].name, sizeof(g_live[g_nlive].name), "%s",
                 (const char *)sqlite3_column_text(st, 0));
        g_nlive++;
    }
    sqlite3_finalize(st);
    for (int i = 0; i < g_nlive; i++) {
        sqlite3_stmt *c = NULL;
        if (sqlite3_prepare_v2(db, "SELECT name FROM pragma_table_info(?1) "
                "ORDER BY cid", -1, &c, NULL) != SQLITE_OK) return -1;
        sqlite3_bind_text(c, 1, g_live[i].name, -1, SQLITE_STATIC);
        g_live[i].ncols = 0;
        while (sqlite3_step(c) == SQLITE_ROW) {
            if (g_live[i].ncols >= MAX_COLS) { sqlite3_finalize(c); return -1; }
            snprintf(g_live[i].cols[g_live[i].ncols],
                     sizeof(g_live[i].cols[0]), "%s",
                     (const char *)sqlite3_column_text(c, 0));
            g_live[i].ncols++;
        }
        sqlite3_finalize(c);
    }
    return 0;
}

static const live_t *live_find(const char *name) {
    for (int i = 0; i < g_nlive; i++)
        if (strcmp(g_live[i].name, name) == 0) return &g_live[i];
    return NULL;
}

/* ══ the source scan (domain_readiness) ══════════════════════════════════ */

static const char *const DOMREG_ALLOWED_CALLS[] = {
    /* the read-side and genesis / generation functions the engine calls
     * today (grep over nodus/src at this base). init_genesis_gen is the
     * genesis seed for a chain born at any generation (mainnet genesis
     * tool, plan docs/plans/approved/2026-12-11-mainnet-genesis.md D4); it
     * calls init_genesis itself for generation 1 inside nodus_witness_
     * domreg.c and touches no readiness / schedule / boundary row
     * (nodus_witness_domreg.c nodus_witness_domreg_init_genesis_gen), so
     * init_genesis no longer has a caller outside that file. */
    "get", "root", "init_genesis_gen", "generation_switch", "register_active",
};
#define N_DOMREG_ALLOWED \
    (sizeof(DOMREG_ALLOWED_CALLS) / sizeof(DOMREG_ALLOWED_CALLS[0]))

static int g_files_scanned;
static int g_allowed_seen[N_DOMREG_ALLOWED];
static int g_readiness_in_domreg;       /* domreg.c holds the SQL name     */
static int g_readiness_in_ddl;          /* nodus_witness.c holds the DDL   */
static int g_scan_failed;

static const char *base_of(const char *p) {
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static int scan_cb(const char *path, const struct stat *sb, int flag,
                   struct FTW *ftw) {
    (void)sb; (void)ftw;
    if (flag != FTW_F) return 0;
    size_t pl = strlen(path);
    if (pl < 2 || strcmp(path + pl - 2, ".c") != 0) return 0;
    const char *b = base_of(path);
    FILE *f = fopen(path, "rb");
    if (!f) { g_scan_failed++; err("cannot open %s", path); return 0; }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = n >= 0 ? malloc((size_t)n + 1) : NULL;
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        g_scan_failed++;
        err("cannot read %s", path);
        free(buf);
        fclose(f);
        return 0;
    }
    buf[n] = 0;
    fclose(f);
    g_files_scanned++;

    const int is_domreg  = strcmp(b, "nodus_witness_domreg.c") == 0;
    const int is_ddl     = strcmp(b, "nodus_witness.c") == 0;
    const int is_catalog = strcmp(b, "nodus_witness_ss_catalog.c") == 0;

    if (strstr(buf, "domain_readiness")) {
        if (is_domreg) g_readiness_in_domreg = 1;
        else if (is_ddl) g_readiness_in_ddl = 1;
        else if (!is_catalog)
            err("domain_readiness is named in %s: a new reader or writer "
                "of the table - it may now be read by execution (class B)",
                path);
    }
    if (!is_domreg && !is_catalog) {
        static const char P[] = "nodus_witness_domreg_";
        for (const char *p = buf; (p = strstr(p, P)) != NULL; ) {
            const char *id = p + sizeof(P) - 1;
            size_t l = 0;
            while ((id[l] >= 'a' && id[l] <= 'z') || id[l] == '_') l++;
            if (id[l] == '(') {
                int ok = 0;
                for (size_t i = 0; i < N_DOMREG_ALLOWED; i++)
                    if (strlen(DOMREG_ALLOWED_CALLS[i]) == l &&
                        strncmp(id, DOMREG_ALLOWED_CALLS[i], l) == 0) {
                        ok = 1;
                        g_allowed_seen[i] = 1;
                    }
                if (!ok)
                    err("%s calls nodus_witness_domreg_%.*s(: a caller of "
                        "the readiness / schedule / boundary operations "
                        "outside nodus_witness_domreg.c - domain_readiness "
                        "becomes class B", path, (int)l, id);
            }
            p = id;
        }
    }
    free(buf);
    return 0;
}

static void check_domain_readiness(sqlite3 *db) {
    if (q1(db, "SELECT COUNT(*) FROM domain_readiness") != 0)
        err("domain_readiness is not empty on a fresh chain");
    if (nftw(NODUS_SRC_DIR, scan_cb, 16, FTW_PHYS) != 0 || g_scan_failed)
        err("the source scan of %s did not complete", NODUS_SRC_DIR);
    if (g_files_scanned < 50)
        err("the source scan saw only %d files under %s - it is not "
            "looking at the sources", g_files_scanned, NODUS_SRC_DIR);
    for (size_t i = 0; i < N_DOMREG_ALLOWED; i++)
        if (!g_allowed_seen[i])
            err("scan self-check: no call of nodus_witness_domreg_%s( "
                "found outside nodus_witness_domreg.c, but the engine "
                "calls it today - the scan is blind", DOMREG_ALLOWED_CALLS[i]);
    if (!g_readiness_in_domreg || !g_readiness_in_ddl)
        err("scan self-check: the table name was not found in %s / %s",
            "nodus_witness_domreg.c", "nodus_witness.c");
}

/* ══ the negative control of the stored-data checker ══════════════════════ */

static void checker_negative_control(void) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        err("negative control: no in-memory database");
        return;
    }
    sqlite3_exec(db, "CREATE TABLE t (b BLOB, i INTEGER, n BLOB);"
                     "INSERT INTO t VALUES (x'0102', 7, NULL);"
                     "INSERT INTO t VALUES ('text', 8, x'00');"          /* TEXT in a BLOB column */
                     "INSERT INTO t VALUES (x'010203', 'seven', x'00');", /* long; TEXT in INTEGER */
                 NULL, NULL, NULL);
    nodus_ss_col_t exact = { "b", NSS_ROLE_LEAF, NSS_ST_BLOB, false,
                             NSS_LEN_EXACT, 2, NULL };
    nodus_ss_col_t maxl  = { "b", NSS_ROLE_LEAF, NSS_ST_BLOB, false,
                             NSS_LEN_MAX, 3, NULL };
    nodus_ss_col_t intc  = { "i", NSS_ROLE_LEAF, NSS_ST_INTEGER, false,
                             NSS_LEN_NONE, 0, NULL };
    nodus_ss_col_t nonnull = { "n", NSS_ROLE_LEAF, NSS_ST_BLOB, false,
                               NSS_LEN_NONE, 0, NULL };
    nodus_ss_col_t nulok   = { "n", NSS_ROLE_LEAF, NSS_ST_BLOB, true,
                               NSS_LEN_NONE, 0, NULL };
    /* rows: (0102), ('text'), (010203): exact 2 -> 'text' (TEXT class) and
     * 010203 (length 3) both fail = 2; max 3 -> only 'text' fails = 1 */
    if (violations(db, "t", &exact) != 2)
        err("negative control: exact-length / storage-class checker did "
            "not flag the TEXT value and the over-long value");
    if (violations(db, "t", &maxl) != 1)
        err("negative control: maximum-length checker answered %lld, "
            "expected 1 (the TEXT value)",
            (long long)violations(db, "t", &maxl));
    if (violations(db, "t", &intc) != 1)
        err("negative control: INTEGER checker did not flag 'seven'");
    if (violations(db, "t", &nonnull) != 1)
        err("negative control: NOT NULL checker did not flag the NULL");
    if (violations(db, "t", &nulok) != 0)
        err("negative control: a nullable column was flagged for NULL");
    sqlite3_close(db);
}

/* ══ the test ════════════════════════════════════════════════════════════ */

static void check_catalog_internal(void) {
    const size_t nt = nodus_ss_catalog_table_count();
    for (size_t i = 0; i < nt; i++) {
        const nodus_ss_table_t *t = nodus_ss_catalog_table_at(i);
        if (!t || !t->name || !t->name[0]) { err("table %zu: no name", i); continue; }
        if (!t->reason || !t->reason[0]) err("%s: no reason", t->name);
        for (size_t j = i + 1; j < nt; j++)
            if (strcmp(t->name, nodus_ss_catalog_table_at(j)->name) == 0)
                err("%s: listed twice", t->name);
        if (t->cls == NSS_CLASS_B)
            err("%s: class B is catalogued - a hard-fork item (plan §3.4) "
                "needs the operator's decision, not a catalog row", t->name);
        if (t->presence == NSS_PRESENT_OTHER_DB ||
            t->presence == NSS_PRESENT_TRANSIENT) {
            if (t->ncols != 0 || t->cols != NULL)
                err("%s: an other-database / transient table lists columns",
                    t->name);
            continue;
        }
        if (t->ncols == 0 || !t->cols) { err("%s: no columns", t->name); continue; }
        const int streams = t->cls == NSS_CLASS_A || t->cls == NSS_CLASS_ASTAR;
        for (size_t c = 0; c < t->ncols; c++) {
            const nodus_ss_col_t *k = &t->cols[c];
            char id[200];
            snprintf(id, sizeof(id), "%s.%s", t->name, k->name);
            for (size_t d = c + 1; d < t->ncols; d++)
                if (strcmp(k->name, t->cols[d].name) == 0)
                    err("%s: column listed twice", id);
            if (nodus_ss_role_is_streamed(k->role)) {
                if (!streams) err("%s: a class %c table streams a column", id, cls_letter(t->cls));
                if (k->storage == NSS_ST_NONE) err("%s: streamed, no storage class", id);
                if (k->storage == NSS_ST_INTEGER) {
                    if (k->len_kind != NSS_LEN_NONE) err("%s: INTEGER with a length rule", id);
                } else {
                    if (k->len_kind == NSS_LEN_NONE) err("%s: BLOB / TEXT without a length rule", id);
                }
                if (k->len_kind == NSS_LEN_PENDING && k->len != NSS_LEN_PENDING_SS0)
                    err("%s: PENDING length is not the placeholder sentinel", id);
                if ((k->len_kind == NSS_LEN_EXACT || k->len_kind == NSS_LEN_MAX) &&
                    (k->len == 0 || k->len == NSS_LEN_PENDING_SS0))
                    err("%s: EXACT / MAX length is 0 or the placeholder", id);
            } else {
                if (k->storage != NSS_ST_NONE || k->len_kind != NSS_LEN_NONE)
                    err("%s: a non-streamed column carries a storage / length rule", id);
                if (k->role == NSS_ROLE_UNSTREAMED) {
                    if (streams) err("%s: UNSTREAMED column in a class %c table", id, cls_letter(t->cls));
                } else {
                    if (!streams) err("%s: role %d in a class %c table", id, (int)k->role, cls_letter(t->cls));
                    if (!k->note || !k->note[0]) err("%s: non-streamed role without a note", id);
                }
            }
        }
    }
}

static void check_against_plan(void) {
    /* every expectation is in the catalog with the same class / ncols /
     * presence, and every catalog table has an expectation */
    for (size_t i = 0; i < N_EXP_FRESH + N_EXP_OTHER; i++) {
        const exp_t *e = i < N_EXP_FRESH ? &EXP_FRESH[i] : &EXP_OTHER[i - N_EXP_FRESH];
        const nodus_ss_table_t *t = nodus_ss_catalog_find(e->table);
        if (!t) { err("%s: in the plan table, not in the catalog", e->table); continue; }
        if (cls_letter(t->cls) != e->cls)
            err("%s: catalog class %c, plan §3.2 class %c", e->table, cls_letter(t->cls), e->cls);
        if (e->ncols >= 0 && (int)t->ncols != e->ncols)
            err("%s: catalog lists %zu columns, the DDL has %d", e->table, t->ncols, e->ncols);
        if (i < N_EXP_FRESH && t->presence != NSS_PRESENT_FRESH)
            err("%s: must be FRESH in the catalog", e->table);
        if (i >= N_EXP_FRESH && t->presence == NSS_PRESENT_FRESH)
            err("%s: FRESH in the catalog but not on the plan's fresh list", e->table);
    }
    for (size_t i = 0; i < nodus_ss_catalog_table_count(); i++) {
        const nodus_ss_table_t *t = nodus_ss_catalog_table_at(i);
        int found = 0;
        for (size_t j = 0; j < N_EXP_FRESH; j++)
            if (strcmp(t->name, EXP_FRESH[j].table) == 0) found = 1;
        for (size_t j = 0; j < N_EXP_OTHER; j++)
            if (strcmp(t->name, EXP_OTHER[j].table) == 0) found = 1;
        if (!found) err("%s: in the catalog, not in the plan table", t->name);
    }

    /* streamed column sets of every A / A* table */
    for (size_t i = 0; i < N_EXP_STREAMED; i++) {
        const streamed_t *s = &EXP_STREAMED[i];
        const nodus_ss_table_t *t = nodus_ss_catalog_find(s->table);
        if (!t) { err("%s: streamed list names a table not in the catalog", s->table); continue; }
        int got = 0;
        for (size_t c = 0; c < t->ncols; c++) {
            if (!nodus_ss_role_is_streamed(t->cols[c].role)) continue;
            got++;
            if (!list_has(s->cols, t->cols[c].name))
                err("%s.%s: catalogued as streamed, not in the reader's leaf columns",
                    s->table, t->cols[c].name);
        }
        if (got != list_len(s->cols))
            err("%s: %d streamed columns in the catalog, %d in the reader list",
                s->table, got, list_len(s->cols));
    }
    for (size_t i = 0; i < nodus_ss_catalog_table_count(); i++) {
        const nodus_ss_table_t *t = nodus_ss_catalog_table_at(i);
        if (t->cls != NSS_CLASS_A && t->cls != NSS_CLASS_ASTAR) continue;
        int listed = 0;
        for (size_t j = 0; j < N_EXP_STREAMED; j++)
            if (strcmp(EXP_STREAMED[j].table, t->name) == 0) listed = 1;
        if (!listed) err("%s: class A / A* table without a reader leaf-column list", t->name);
    }

    /* the pending set is EMPTY: every streamed BLOB / TEXT column has an
     * exact or maximum length taken from its writer */
    for (size_t i = 0; i < nodus_ss_catalog_table_count(); i++) {
        const nodus_ss_table_t *t = nodus_ss_catalog_table_at(i);
        for (size_t c = 0; c < t->ncols; c++) {
            const nodus_ss_col_t *k = &t->cols[c];
            if (k->len_kind == NSS_LEN_PENDING)
                err("%s.%s: pending length (every bound must come from the "
                    "column's writer)", t->name, k->name);
        }
    }
}

typedef struct {
    const char *table, *col;
    nodus_ss_len_kind_t kind;
    uint32_t len;
    uint32_t observed;          /* SS-0 item 8 maximum, 0 = no row seen */
} wbound_t;

/* The bounds the former PENDING columns now carry, each from its writer
 * (sources are cited in nodus_witness_ss_catalog.c). `observed` is SS-0
 * item 8 (docs/plans/2026-12-11-statesync-ss0-results.md): an observed
 * maximum is only a floor the bound must clear, never the bound itself. */
static const wbound_t WBOUNDS[] = {
    { "tokens", "name",            NSS_LEN_MAX,   32, 9 },
    { "tokens", "symbol",          NSS_LEN_MAX,   8,  5 },
    { "tokens", "creator_fp",      NSS_LEN_MAX,   128, 128 },
    { "v2_manifests", "manifest",  NSS_LEN_MAX,   4889, 431 },
    { "v2_pool_notes", "commitment",     NSS_LEN_EXACT, 32, 0 },
    { "v2_pool_nullifiers", "nullifier", NSS_LEN_EXACT, 32, 0 },
    { "evm_meta", "wei_live",      NSS_LEN_EXACT, 32, 32 },
    { "evm_meta", "wei_tickets",   NSS_LEN_EXACT, 32, 32 },
    { "evm_meta", "wei_lost",      NSS_LEN_EXACT, 32, 32 },
    { "evm_meta", "account_trie_root", NSS_LEN_EXACT, 64, 64 },
    { "evm_meta", "tickets_root",  NSS_LEN_EXACT, 64, 64 },
    { "evm_accounts", "addr",      NSS_LEN_EXACT, 32, 32 },
    { "evm_accounts", "balance",   NSS_LEN_EXACT, 32, 32 },
    { "evm_accounts", "code_hash", NSS_LEN_EXACT, 32, 32 },
    { "evm_accounts", "code_digest", NSS_LEN_EXACT, 64, 64 },
    { "evm_accounts", "storage_root", NSS_LEN_EXACT, 64, 64 },
    { "evm_slots", "addr",         NSS_LEN_EXACT, 32, 32 },
    { "evm_slots", "slot",         NSS_LEN_EXACT, 32, 32 },
    { "evm_slots", "value",        NSS_LEN_EXACT, 32, 32 },
    { "evm_code", "digest",        NSS_LEN_EXACT, 64, 64 },
    { "evm_code", "bytes",         NSS_LEN_MAX,   8192, 5942 },
    { "evm_tickets", "ticket_id",  NSS_LEN_EXACT, 64, 0 },
    { "evm_tickets", "dest_fp",    NSS_LEN_EXACT, 64, 0 },
};

static void check_write_side_bounds(void) {
    for (size_t i = 0; i < sizeof(WBOUNDS) / sizeof(WBOUNDS[0]); i++) {
        const wbound_t *b = &WBOUNDS[i];
        const nodus_ss_table_t *t = nodus_ss_catalog_find(b->table);
        const nodus_ss_col_t *k = NULL;
        if (t)
            for (size_t c = 0; c < t->ncols; c++)
                if (strcmp(t->cols[c].name, b->col) == 0) k = &t->cols[c];
        if (!k) { err("%s.%s: not in the catalog", b->table, b->col); continue; }
        if (k->len_kind != b->kind || k->len != b->len)
            err("%s.%s: catalog bound kind %d len %u, writer bound kind %d len %u",
                b->table, b->col, (int)k->len_kind, (unsigned)k->len,
                (int)b->kind, (unsigned)b->len);
        if (k->len < b->observed)
            err("%s.%s: bound %u is below the SS-0 observed maximum %u",
                b->table, b->col, (unsigned)k->len, (unsigned)b->observed);
    }

    /* v2_manifests.manifest: the longest encoding dna_gman_decode accepts.
     * A maximal manifest (64 domains, every variable run at its maximum)
     * must encode to exactly the catalog's bound, and decode back. */
    dna_gman_t *m = calloc(1, sizeof(*m));
    uint8_t *buf = malloc(8192);
    if (!m || !buf) { err("allocation"); free(m); free(buf); return; }
    m->manifest_version = DNA_GMAN_VERSION;
    m->genesis_supply_raw = 1;
    m->domain_count = DNA_GMAN_MAX_DOMAINS;
    for (uint16_t d = 0; d < DNA_GMAN_MAX_DOMAINS; d++) {
        m->domains[d].domain_id = (uint32_t)d + DNA_DOMAIN_SYSTEM;
        memset(m->domains[d].manifest_hash, (int)(d + 1), 64);
    }
    m->dist_present = 1;
    m->dist_version = DNA_DIST_VERSION;
    m->target_domain_id = DNA_DOMAIN_SYSTEM;
    m->target_asset_len = DNA_GMAN_ASSETREF_MAX;
    m->source_tag_len = DNA_GMAN_SRCTAG_MAX;
    m->source_commit_len = DNA_GMAN_SRCCOMMIT_MAX;
    m->leaf_count = 1;
    m->conv_numerator = 1;
    m->conv_denominator = 1;
    m->rounding_mode = DNA_DISTROUND_FLOOR;
    m->total_claimable = 1;
    m->claim_start_height = 1;
    m->claim_end_height = 2;
    m->auth_mode = DNA_CLAIMAUTH_DNA_NATIVE;
    m->fee_mode = DNA_CLAIMFEE_NONE;
    m->post_deadline_mode = DNA_POSTDL_RETAIN;
    size_t want = dna_gman_encoded_len(m), wrote = 0;
    const nodus_ss_table_t *mt = nodus_ss_catalog_find("v2_manifests");
    uint32_t cat = 0;
    if (mt)
        for (size_t c = 0; c < mt->ncols; c++)
            if (strcmp(mt->cols[c].name, "manifest") == 0) cat = mt->cols[c].len;
    if (want == 0)
        err("the maximal manifest fixture is not valid (the test is wrong)");
    else if (want != cat)
        err("v2_manifests.manifest: catalog bound %u, longest valid encoding %zu",
            (unsigned)cat, want);
    if (want != 0 && (dna_gman_encode(m, buf, 8192, &wrote) != 0 || wrote != want))
        err("the maximal manifest does not encode");
    /* one byte more is refused by the strict decoder (trailing bytes) */
    if (want != 0 && want < 8192) {
        dna_gman_t *d = calloc(1, sizeof(*d));
        buf[want] = 0;
        if (d && dna_gman_decode(buf, want, d) != 0)
            err("the maximal manifest does not decode");
        if (d && dna_gman_decode(buf, want + 1, d) == 0)
            err("a manifest with a trailing byte decoded (the bound would not be a bound)");
        free(d);
    }
    free(m);
    free(buf);
}

static void check_against_live(sqlite3 *db) {
    if (read_live(db) != 0) { err("cannot read the live schema"); return; }

    /* live -> catalog (tables, columns) */
    for (int i = 0; i < g_nlive; i++) {
        const live_t *l = &g_live[i];
        const nodus_ss_table_t *t = nodus_ss_catalog_find(l->name);
        if (!t) { err("live table %s is not in the catalog", l->name); continue; }
        if (t->presence == NSS_PRESENT_OTHER_DB || t->presence == NSS_PRESENT_TRANSIENT) {
            err("live table %s is catalogued as %s", l->name,
                t->presence == NSS_PRESENT_TRANSIENT ? "a migration scratch table" : "another database's table");
            continue;
        }
        for (int c = 0; c < l->ncols; c++)
            if (!nodus_ss_catalog_find_col(t, l->cols[c]))
                err("live column %s.%s is not in the catalog", l->name, l->cols[c]);
        for (size_t c = 0; c < t->ncols; c++) {
            int in = 0;
            for (int k = 0; k < l->ncols; k++)
                if (strcmp(l->cols[k], t->cols[c].name) == 0) in = 1;
            if (!in) err("catalogued column %s.%s is not in the live table", l->name, t->cols[c].name);
        }
    }
    /* catalog -> live (tables that must be there) */
    for (size_t i = 0; i < nodus_ss_catalog_table_count(); i++) {
        const nodus_ss_table_t *t = nodus_ss_catalog_table_at(i);
        if (t->presence == NSS_PRESENT_FRESH && !live_find(t->name))
            err("catalogued table %s is not in the live schema", t->name);
    }

    /* stored data against the per-column rules */
    int checked = 0, no_rows = 0, bad_cols = 0;
    for (size_t i = 0; i < nodus_ss_catalog_table_count(); i++) {
        const nodus_ss_table_t *t = nodus_ss_catalog_table_at(i);
        if (!live_find(t->name) || !t->cols) continue;
        char sql[200];
        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM \"%s\"", t->name);
        sqlite3_int64 rows = q1(db, sql);
        for (size_t c = 0; c < t->ncols; c++) {
            const nodus_ss_col_t *k = &t->cols[c];
            if (!nodus_ss_role_is_streamed(k->role)) continue;
            checked++;
            if (rows <= 0) { no_rows++; continue; }
            long long v = violations(db, t->name, k);
            if (v != 0) {
                bad_cols++;
                err("%s.%s: %lld stored value(s) break the catalogued rule "
                    "(storage class / NULL / length)", t->name, k->name, v);
            }
        }
    }
    printf("T-CAT stored data: %d streamed columns checked, %d of them had no row, %d violated\n",
           checked, no_rows, bad_cols);
}

int main(void) {
    int classes[6] = { 0 };

    /* the catalog by itself */
    check_catalog_internal();
    check_against_plan();
    check_write_side_bounds();
    checker_negative_control();
    for (size_t i = 0; i < nodus_ss_catalog_table_count(); i++)
        classes[nodus_ss_catalog_table_at(i)->cls]++;
    printf("T-CAT catalog: %zu tables: A %d, A* %d, B %d, C %d, D %d\n",
           nodus_ss_catalog_table_count(), classes[NSS_CLASS_A],
           classes[NSS_CLASS_ASTAR], classes[NSS_CLASS_B],
           classes[NSS_CLASS_C], classes[NSS_CLASS_D]);

    /* the live schema: a freshly derived version-3 chain, production open */
    v2x_chain_t c;
    if (v2x_chain_open(&c, "sscat", 0x3C) != 0) {
        fprintf(stderr, "T-CAT FAIL: the fresh chain fixture did not open\n");
        return 1;
    }
    uint32_t ver = 0;
    if (nodus_witness_db_schema_version(c.w, &ver) != 0 ||
        ver != NODUS_V2_SCHEMA_VERSION_S22)
        err("the fresh chain is at schema %u, not S22 (%u)", (unsigned)ver,
            (unsigned)NODUS_V2_SCHEMA_VERSION_S22);
    check_against_live(c.w->db);
    check_domain_readiness(c.w->db);
    v2x_chain_close(&c);

    if (g_errors) {
        fprintf(stderr, "T-CAT FAIL: %d mismatch(es) above\n", g_errors);
        return 1;
    }
    printf("T-CAT PASS: %zu tables, %zu live tables compared, "
           "DNAC_EPOCH_LENGTH %u (unused)\n",
           nodus_ss_catalog_table_count(), (size_t)g_nlive,
           (unsigned)DNAC_EPOCH_LENGTH);
    return 0;
}
