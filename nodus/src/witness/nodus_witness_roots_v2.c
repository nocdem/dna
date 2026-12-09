/**
 * Nodus — Ledger V2: witness-side V2 root loaders (the version-3 chain's
 * state root — see nodus_witness_roots_v2.h ACTIVATION).
 *
 * See nodus_witness_roots_v2.h. Every reader follows the fail-closed
 * shape of nodus_chain_config_compute_root: the step loop's final rc is
 * checked against SQLITE_DONE, a malformed row fails the computation,
 * and no leg is ever replaced by a sentinel.
 *
 * @file nodus_witness_roots_v2.c
 */

#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_merkle.h"
#include "witness/nodus_witness_vset.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_pools.h"
#include "witness/nodus_witness_v2_storage.h"   /* archive-leg loaders */
#include "witness/nodus_witness_runtime.h"      /* HF-7: NODUS_RT_GEN_ROOTS */
#include "nodus/nodus_chain_config.h"
#include "dnac/dnac.h"                  /* DNAC_PUBKEY_SIZE (storage rows) */
#include "crypto/hash/qgp_sha3.h"       /* storage rows: node_fp check     */
#include "crypto/utils/qgp_log.h"

#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef NODUS_EVM_ENABLED
#include "witness/nodus_witness_v2_trie.h"      /* HF-9: the leg roots    */
#endif

#define LOG_TAG "ROOTS-V2"

/* HF-9 WP3 (plan docs/plans/approved/2026-11-04-hf9.md §5.3): the committed
 * root of keyed-trie leg `leg` (1..8) — the one reader every generation-6
 * composition below uses. It refuses (-1) while a dirty key of the leg is
 * pending (the head_activate guard), for a missing or malformed
 * v2_trie_roots row and for any read fault: never a stale or substituted
 * root. The tries are EVM-only (nodus_witness_v2_trie.c); a build without
 * NODUS_EVM_ENABLED never reaches generation 6 (it never passes the EVM
 * edge), so there the answer is -1. */
static int trie_leg_root(nodus_witness_t *w, int leg, uint8_t out[64]) {
#ifdef NODUS_EVM_ENABLED
    return nodus_witness_v2_trie_leg_root(w, leg, out);
#else
    (void)w; (void)leg; (void)out;
    return -1;
#endif
}

/* HF-9 WP5 (plan §11): the leg source of the SHADOW compositions. `mode`
 * 1 = the committed v2_trie_roots (trie_leg_root above), 2 = the shadow
 * run's v2_trie_shadow_roots. The mode is a per-call argument, never state,
 * so no consensus read can pick up a shadow root: only the *_shadow entry
 * points below pass 2. */
static int trie_leg_root_m(nodus_witness_t *w, int mode, int leg,
                           uint8_t out[64]) {
#ifdef NODUS_EVM_ENABLED
    if (mode == 2) return nodus_witness_v2_trie_shadow_leg_root(w, leg, out);
#endif
    return trie_leg_root(w, leg, out);
}

/* ── token_root ─────────────────────────────────────────────────────── */

int nodus_witness_token_root_v2(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(w->db,
        "SELECT token_id, name, symbol, decimals, supply, creator_fp, "
        "flags, block_height FROM tokens ORDER BY token_id ASC",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "token scan prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }

    size_t cap = 4, n = 0;
    dna_v2_token_leaf_t *leaves = calloc(cap, sizeof(*leaves));
    char **owned = calloc(cap * 3, sizeof(char *)); /* name/symbol/fp per row */
    if (!leaves || !owned) {
        free(leaves); free(owned); sqlite3_finalize(stmt);
        return -1;
    }
    int fail = 0;

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (n >= cap) {
            size_t nc = cap * 2;
            dna_v2_token_leaf_t *nl = realloc(leaves, nc * sizeof(*nl));
            if (nl) leaves = nl;
            char **no = nl ? realloc(owned, nc * 3 * sizeof(char *)) : NULL;
            if (no) owned = no;
            if (!nl || !no) {
                /* OOM: free every strdup'd string before the containers
                 * (leak found by the S2 isolation verifier). */
                for (size_t i = 0; i < n * 3; i++) free(owned[i]);
                free(owned);
                free(leaves);
                sqlite3_finalize(stmt);
                return -1;
            }
            memset(owned + cap * 3, 0, (nc - cap) * 3 * sizeof(char *));
            cap = nc;
        }
        const void *tid = sqlite3_column_blob(stmt, 0);
        int tid_len     = sqlite3_column_bytes(stmt, 0);
        const unsigned char *name   = sqlite3_column_text(stmt, 1);
        const unsigned char *symbol = sqlite3_column_text(stmt, 2);
        const unsigned char *cfp    = sqlite3_column_text(stmt, 5);
        if (!tid || tid_len != DNA_V2_TOKEN_ID_LEN ||
            !name || !symbol || !cfp) {
            /* Malformed row = corruption: FAIL the root, never skip. */
            QGP_LOG_ERROR(LOG_TAG, "token row %zu malformed — failing root", n);
            fail = 1;
            break;
        }
        dna_v2_token_leaf_t *L = &leaves[n];
        memcpy(L->token_id, tid, DNA_V2_TOKEN_ID_LEN);
        owned[n * 3 + 0] = strdup((const char *)name);
        owned[n * 3 + 1] = strdup((const char *)symbol);
        owned[n * 3 + 2] = strdup((const char *)cfp);
        if (!owned[n * 3] || !owned[n * 3 + 1] || !owned[n * 3 + 2]) {
            fail = 1;
            n++;             /* count the row so its strings get freed */
            break;
        }
        L->name           = owned[n * 3 + 0];
        L->name_len       = strlen(L->name);
        L->symbol         = owned[n * 3 + 1];
        L->symbol_len     = strlen(L->symbol);
        L->creator_fp     = owned[n * 3 + 2];
        L->creator_fp_len = strlen(L->creator_fp);
        /* Range-check before the u8 narrowing: an out-of-range column is
         * corruption and FAILS the root (S2 verifier finding — silent
         * truncation would hash a value the row does not hold). */
        int dec = sqlite3_column_int(stmt, 3);
        int flg = sqlite3_column_int(stmt, 6);
        if (dec < 0 || dec > 255 || flg < 0 || flg > 255) {
            QGP_LOG_ERROR(LOG_TAG, "token row %zu out-of-range "
                          "decimals/flags — failing root", n);
            fail = 1;
            n++;             /* count the row so its strings get freed */
            break;
        }
        L->decimals     = (uint8_t)dec;
        L->supply       = (uint64_t)sqlite3_column_int64(stmt, 4);
        L->flags        = (uint8_t)flg;
        L->block_height = (uint64_t)sqlite3_column_int64(stmt, 7);
        n++;
    }
    /* Fail-close: a mid-scan error must not truncate to a "valid" root. */
    if (!fail && rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "token scan aborted mid-stream (rc=%d) — "
                      "failing root", rc);
        fail = 1;
    }
    sqlite3_finalize(stmt);

    int ret = -1;
    if (!fail)
        ret = dna_v2_token_root(leaves, n, out);
    for (size_t i = 0; i < n; i++) {
        free(owned[i * 3 + 0]);
        free(owned[i * 3 + 1]);
        free(owned[i * 3 + 2]);
    }
    free(owned);
    free(leaves);
    return ret;
}

/* Root-layout round (K2, 2026-09-25): the epoch_state leg
 * (nodus_witness_epoch_root_v2) is DELETED together with the
 * `epoch_state` table — no writer of it remained after tokenomics-v3
 * P2, so the leg was a constant. SYSTEM was 7 legs ("NDS.SYS.v3");
 * W-A appended treasury_root, so it is 8 legs ("NDS.SYS.v4"). */

/* ── supply_root ────────────────────────────────────────────────────── */

int nodus_witness_supply_root_v2(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !out) return -1;
    nodus_witness_supply_t sup;
    memset(&sup, 0, sizeof(sup));
    int rc = nodus_witness_supply_get(w, &sup);
    if (rc < 0) {
        /* Three-valued read (D1): a DB error is NOT pre-genesis. */
        QGP_LOG_ERROR(LOG_TAG, "supply_get DB error — failing supply_root");
        return -1;
    }
    /* rc == 1: row genuinely absent (pre-genesis) — zeros are the honest
     * values; `sup` is already zeroed. tokenomics-v3 P2 (P2-8): the leaf
     * commits the reward pool too ("NDS.SUPPLY.v2"). */
    return dna_v2_supply_root(sup.genesis_supply, sup.total_minted,
                              sup.total_burned, sup.reward_pool, out);
}

/* ── accrual_root (tokenomics-v3 P2, P2-8) ─────────────────────────────
 * The attendance leg's fail-closed shape: a malformed row FAILS
 * the computation, a scan fault is never a shorter table. No
 * sqlite_master probe: `v2_reward_accrual` is in WITNESS_DB_SCHEMA
 * (nodus_witness.c) and the S16 rung, so a missing table on a DB this
 * build opened is a fault, not an empty state. */
int nodus_witness_accrual_root_v2(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(w->db,
        "SELECT owner_fp, amount FROM v2_reward_accrual "
        "ORDER BY owner_fp ASC", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "accrual scan prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }

    size_t cap = 16, n = 0;
    uint8_t (*fps)[64] = malloc(cap * sizeof(*fps));
    uint64_t *amts = malloc(cap * sizeof(uint64_t));
    if (!fps || !amts) {
        free(fps); free(amts); sqlite3_finalize(stmt);
        return -1;
    }
    int fail = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (n >= cap) {
            size_t nc = cap * 2;
            uint8_t (*nf)[64] = realloc(fps, nc * sizeof(*nf));
            if (nf) fps = nf;
            uint64_t *na = nf ? realloc(amts, nc * sizeof(uint64_t)) : NULL;
            if (na) amts = na;
            if (!nf || !na) {
                free(fps); free(amts); sqlite3_finalize(stmt);
                return -1;
            }
            cap = nc;
        }
        const void *fp = sqlite3_column_blob(stmt, 0);
        int fp_len     = sqlite3_column_bytes(stmt, 0);
        sqlite3_int64 a = sqlite3_column_int64(stmt, 1);
        /* The distribution writes 64-byte owner_fps and strictly positive
         * amounts only (a zero accrual is never written, a paid row is
         * DELETED) — anything else is corruption. FAIL, never skip. */
        if (!fp || fp_len != 64 || a <= 0) {
            QGP_LOG_ERROR(LOG_TAG, "accrual row %zu malformed "
                          "(owner_fp %d bytes, amount %lld) — failing root",
                          n, fp_len, (long long)a);
            fail = 1;
            break;
        }
        memcpy(fps[n], fp, 64);
        amts[n] = (uint64_t)a;
        n++;
    }
    if (!fail && rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "accrual scan aborted mid-stream (rc=%d) — "
                      "failing root", rc);
        fail = 1;
    }
    sqlite3_finalize(stmt);

    int ret = -1;
    if (!fail)
        ret = dna_v2_accrual_root((const uint8_t (*)[64])fps, amts, n, out);
    free(fps);
    free(amts);
    return ret;
}

/* ── name_root (HF-4) ──────────────────────────────────────────────────
 * Design docs/plans/2026-10-02-onchain-names-design.md rev 4 §2
 * "name_root". The accrual leg's fail-closed shape: `v2_names` is in the
 * base schema (nodus_witness.h NODUS_V2_NAMES_DDL), so a missing table is
 * a FAULT (prepare fails), never an empty leg; a scan fault is never a
 * shorter table. Per row it checks ONLY what the leaf needs to be well
 * defined — storage type, length, the a-z0-9 alphabet — and the strict
 * BINARY order (dna_v2_names_root); the hex-like rule is the parse's
 * (it never wrote such a row), deliberately not re-judged here.
 * Static: nodus_witness_roots_v2.h was outside the HF-4 file set; the
 * one caller is nodus_witness_core_root_v2 below. */
static int names_root_v2(nodus_witness_t *w, uint8_t out[64]) {
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(w->db,
        "SELECT name, owner, registered_height, typeof(name), "
        "typeof(owner), typeof(registered_height) FROM v2_names "
        "ORDER BY name ASC", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "names scan prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }
    size_t cap = 16, n = 0;
    dna_v2_name_row_t *rows = malloc(cap * sizeof(*rows));
    if (!rows) { sqlite3_finalize(stmt); return -1; }
    int fail = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (n >= cap) {
            dna_v2_name_row_t *nr = realloc(rows, cap * 2 * sizeof(*rows));
            if (!nr) { fail = 1; break; }
            rows = nr;
            cap *= 2;
        }
        const uint8_t *nm = sqlite3_column_blob(stmt, 0);
        int nl = sqlite3_column_bytes(stmt, 0);
        const uint8_t *ow = sqlite3_column_blob(stmt, 1);
        int ol = sqlite3_column_bytes(stmt, 1);
        sqlite3_int64 h = sqlite3_column_int64(stmt, 2);
        const char *tn = (const char *)sqlite3_column_text(stmt, 3);
        const char *to = (const char *)sqlite3_column_text(stmt, 4);
        const char *th = (const char *)sqlite3_column_text(stmt, 5);
        int ok = nm && ow && tn && to && th &&
                 strcmp(tn, "blob") == 0 && strcmp(to, "blob") == 0 &&
                 strcmp(th, "integer") == 0 &&
                 nl >= 3 && nl <= (int)DNA_V2_NAME_MAX_LEN && ol == 64 &&
                 h >= 1;
        for (int i = 0; ok && i < nl; i++)
            ok = (nm[i] >= 'a' && nm[i] <= 'z') ||
                 (nm[i] >= '0' && nm[i] <= '9');
        if (!ok) {
            QGP_LOG_ERROR(LOG_TAG, "v2_names row %zu malformed — failing "
                          "root", n);
            fail = 1;
            break;
        }
        memset(&rows[n], 0, sizeof(rows[n]));
        rows[n].name_len = (uint8_t)nl;
        memcpy(rows[n].name, nm, (size_t)nl);
        memcpy(rows[n].owner, ow, 64);
        rows[n].registered_height = (uint64_t)h;
        n++;
    }
    if (!fail && rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "names scan aborted mid-stream (rc=%d) — "
                      "failing root", rc);
        fail = 1;
    }
    sqlite3_finalize(stmt);
    int ret = fail ? -1 : dna_v2_names_root(rows, n, out);
    free(rows);
    return ret;
}

/* ── treasury (final pre-testnet wipe, W-A) ────────────────────────────
 * Contract: nodus_witness_roots_v2.h. The accrual leg's fail-closed
 * shape, with one scan used by the root AND the supply term so the two
 * can never disagree on which rows are well-formed. No sqlite_master
 * probe: `v2_treasury` is in WITNESS_DB_SCHEMA (nodus_witness.c) and
 * the S16 rung, so a missing table on a DB this build opened is a
 * fault, not an empty state. */

/* Scan every row, pool_id ASC. On success *ids / *bals are malloc'd
 * (NULL when n == 0) and *n_out holds the row count. A malformed row —
 * pool_id outside [MIN, MAX], a negative balance, a non-INTEGER column
 * — FAILS the scan; it is never skipped. */
static int treasury_scan(nodus_witness_t *w, uint32_t **ids,
                         uint64_t **bals, size_t *n_out) {
    *ids = NULL;
    *bals = NULL;
    *n_out = 0;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(w->db,
        "SELECT pool_id, balance FROM v2_treasury ORDER BY pool_id ASC",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "treasury scan prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }
    /* The pool set is fixed at NODUS_TREASURY_POOL_COUNT; a table with
     * more rows than that cannot pass the range check below anyway (the
     * key is unique), so this bound is also the array bound. */
    uint32_t *pid = malloc(NODUS_TREASURY_POOL_COUNT * sizeof(uint32_t));
    uint64_t *bal = malloc(NODUS_TREASURY_POOL_COUNT * sizeof(uint64_t));
    if (!pid || !bal) {
        free(pid); free(bal); sqlite3_finalize(stmt);
        return -1;
    }
    size_t n = 0;
    int fail = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (sqlite3_column_type(stmt, 0) != SQLITE_INTEGER ||
            sqlite3_column_type(stmt, 1) != SQLITE_INTEGER) {
            QGP_LOG_ERROR(LOG_TAG, "treasury row %zu has a non-INTEGER "
                          "column — failing", n);
            fail = 1;
            break;
        }
        sqlite3_int64 id = sqlite3_column_int64(stmt, 0);
        sqlite3_int64 b  = sqlite3_column_int64(stmt, 1);
        if (id < (sqlite3_int64)NODUS_TREASURY_POOL_MIN ||
            id > (sqlite3_int64)NODUS_TREASURY_POOL_MAX || b < 0 ||
            n >= NODUS_TREASURY_POOL_COUNT) {
            QGP_LOG_ERROR(LOG_TAG, "treasury row %zu malformed (pool_id "
                          "%lld, balance %lld) — failing", n,
                          (long long)id, (long long)b);
            fail = 1;
            break;
        }
        pid[n] = (uint32_t)id;
        bal[n] = (uint64_t)b;
        n++;
    }
    if (!fail && rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "treasury scan aborted mid-stream (rc=%d) — "
                      "failing", rc);
        fail = 1;
    }
    sqlite3_finalize(stmt);
    if (fail) {
        free(pid);
        free(bal);
        return -1;
    }
    *ids = pid;
    *bals = bal;
    *n_out = n;
    return 0;
}

int nodus_witness_treasury_root_v2(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;
    uint32_t *ids = NULL;
    uint64_t *bals = NULL;
    size_t n = 0;
    if (treasury_scan(w, &ids, &bals, &n) != 0) return -1;
    int ret = dna_v2_treasury_root(ids, bals, n, out);
    free(ids);
    free(bals);
    return ret;
}

int nodus_witness_treasury_total(nodus_witness_t *w, uint64_t *out) {
    if (!w || !w->db || !out) return -1;
    uint32_t *ids = NULL;
    uint64_t *bals = NULL;
    size_t n = 0;
    if (treasury_scan(w, &ids, &bals, &n) != 0) return -1;
    uint64_t sum = 0;
    int ret = 0;
    for (size_t i = 0; i < n; i++) {
        if (bals[i] > UINT64_MAX - sum) { ret = -1; break; }
        sum += bals[i];
    }
    free(ids);
    free(bals);
    if (ret == 0) *out = sum;
    return ret;
}

/* ── storage registry (storage reward v1, package B1) ─────────────────
 * Contract: nodus_witness_roots_v2.h. The treasury shape: ONE scan used
 * by the registry root AND the supply term, so the two can never disagree
 * on which rows are well-formed; no sqlite_master probe (the table is in
 * the base schema — a missing table is a fault). Rows come back node_fp
 * ASC: SQLite orders BLOBs with memcmp, which is the unsigned bytewise
 * order dna_v2_storage_registry_root requires (strict ascent is
 * re-checked there — a duplicate cannot exist under the PRIMARY KEY, and
 * if it did the root would fail, never skip). */

/* Scan every row. On success *rows is malloc'd (NULL when n == 0) and
 * the caller frees it. @return 0 / -1.
 * Archive reward (bytes 2026-10-05 item 4): the 8th column fail_streak
 * (u32 range) and the 9th grace_until (K9; 0..INT64_MAX, the stored
 * INTEGER bound every u64 column here follows), read with the same
 * typed-column discipline. */
#define STORAGE_SCAN_COLS 9
/* HF-9 WP4 (plan §8.8): the same scan and row checks restricted to one
 * status or one node_fp, so the generation-6 boundary reads only the rows
 * it needs (the status index / the primary key). mode 0 = every row, 1 =
 * `status == arg_status`, 2 = `node_fp == arg_fp`. */
enum { STSCAN_ALL = 0, STSCAN_STATUS = 1, STSCAN_FP = 2 };
static int storage_scan(nodus_witness_t *w, dna_v2_storage_node_row_t **rows,
                        size_t *n_out, int mode, int arg_status,
                        const uint8_t *arg_fp) {
    static const char *const want_type[STORAGE_SCAN_COLS] = {
        "blob", "blob", "blob", "integer", "integer", "integer", "integer",
        "integer", "integer"
    };
    *rows = NULL;
    *n_out = 0;
    sqlite3_stmt *st = NULL;
#define STSCAN_SELECT                                                      \
        "SELECT node_fp, node_pk, payee_fp, bond, status, "                \
        "registered_height, exit_height, fail_streak, grace_until, "       \
        "typeof(node_fp), typeof(node_pk), typeof(payee_fp), typeof(bond), "\
        "typeof(status), typeof(registered_height), typeof(exit_height), " \
        "typeof(fail_streak), typeof(grace_until) FROM v2_storage_nodes "
    /* one statement text per mode, so each is served by its own index
     * (the status index / the primary key) - never a flag-controlled OR */
    const char *sql =
        mode == STSCAN_STATUS
            ? STSCAN_SELECT "WHERE status = ?1 ORDER BY node_fp ASC"
        : mode == STSCAN_FP
            ? STSCAN_SELECT "WHERE node_fp = ?1 ORDER BY node_fp ASC"
            : STSCAN_SELECT "ORDER BY node_fp ASC";
    int rc = sqlite3_prepare_v2(w->db, sql, -1, &st, NULL);
#undef STSCAN_SELECT
    if (rc == SQLITE_OK && mode == STSCAN_STATUS)
        rc = sqlite3_bind_int(st, 1, arg_status);
    else if (rc == SQLITE_OK && mode == STSCAN_FP)
        rc = sqlite3_bind_blob(st, 1, arg_fp, 64, SQLITE_STATIC);
    if (rc != SQLITE_OK) {
        if (st) sqlite3_finalize(st);
        QGP_LOG_ERROR(LOG_TAG, "storage registry scan prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }
    size_t cap = 8, n = 0;
    dna_v2_storage_node_row_t *r = malloc(cap * sizeof(*r));
    if (!r) { sqlite3_finalize(st); return -1; }
    int fail = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (n >= cap) {
            dna_v2_storage_node_row_t *nr = realloc(r, cap * 2 * sizeof(*r));
            if (!nr) { fail = 1; break; }
            r = nr;
            cap *= 2;
        }
        int ok = 1;
        for (int c = 0; c < STORAGE_SCAN_COLS && ok; c++) {
            const char *t = (const char *)sqlite3_column_text(
                                st, STORAGE_SCAN_COLS + c);
            ok = t && strcmp(t, want_type[c]) == 0;
        }
        const uint8_t *fp = sqlite3_column_blob(st, 0);
        const uint8_t *pk = sqlite3_column_blob(st, 1);
        const uint8_t *py = sqlite3_column_blob(st, 2);
        sqlite3_int64 bond = sqlite3_column_int64(st, 3);
        sqlite3_int64 stat = sqlite3_column_int64(st, 4);
        sqlite3_int64 rh   = sqlite3_column_int64(st, 5);
        sqlite3_int64 eh   = sqlite3_column_int64(st, 6);
        sqlite3_int64 fs   = sqlite3_column_int64(st, 7);
        sqlite3_int64 gu   = sqlite3_column_int64(st, 8);
        ok = ok && fp && pk && py &&
             sqlite3_column_bytes(st, 0) == 64 &&
             sqlite3_column_bytes(st, 1) == DNAC_PUBKEY_SIZE &&
             sqlite3_column_bytes(st, 2) == 64 &&
             bond >= 0 && rh >= 1 && eh >= 0 &&
             fs >= 0 && fs <= (sqlite3_int64)UINT32_MAX && gu >= 0 &&
             stat >= (sqlite3_int64)DNA_V2_STORAGE_ACTIVE &&
             stat <= (sqlite3_int64)DNA_V2_STORAGE_RELEASED;
        if (ok) {
            /* the key IS the hash of the key material it names — a row
             * filed under another node's fingerprint is corrupt state */
            uint8_t want_fp[64];
            if (qgp_sha3_512(pk, DNAC_PUBKEY_SIZE, want_fp) != 0) {
                fail = 1;
                break;
            }
            ok = memcmp(want_fp, fp, 64) == 0;
        }
        if (!ok) {
            QGP_LOG_ERROR(LOG_TAG, "v2_storage_nodes row %zu malformed — "
                          "failing root", n);
            fail = 1;
            break;
        }
        memset(&r[n], 0, sizeof(r[n]));
        memcpy(r[n].node_fp, fp, 64);
        memcpy(r[n].payee_fp, py, 64);
        r[n].bond = (uint64_t)bond;
        r[n].status = (uint8_t)stat;
        r[n].registered_height = (uint64_t)rh;
        r[n].exit_height = (uint64_t)eh;
        r[n].fail_streak = (uint32_t)fs;
        r[n].grace_until = (uint64_t)gu;
        n++;
    }
    if (!fail && rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "storage registry scan aborted mid-stream "
                      "(rc=%d) — failing root", rc);
        fail = 1;
    }
    /* work actually EXAMINED, not rows returned (T-9, Sol rows 12 and
     * round-3 5): SQLite's own virtual-machine step count of this
     * statement. It is deterministic, non-zero for any query and grows
     * with every row the plan visits, so a status query that scans the
     * registry (instead of the status index) steps once per registry row.
     * (The FULLSCAN_STEP statistic stayed 0 for an ordered primary-key
     * scan of this WITHOUT ROWID table, so it cannot see that case.)
     * Counted for the restricted variants only (the generation-6
     * boundary's reads). */
    if (mode != STSCAN_ALL)
        g_nodus_storage_work.registry_vm_steps += (uint64_t)
            sqlite3_stmt_status(st, SQLITE_STMTSTATUS_VM_STEP, 0);
    sqlite3_finalize(st);
    if (fail) { free(r); return -1; }
    if (n == 0) { free(r); r = NULL; }
    *rows = r;
    *n_out = n;
    return 0;
}

int nodus_witness_storage_registry_load(nodus_witness_t *w,
                                        dna_v2_storage_node_row_t **rows,
                                        size_t *n_out) {
    if (!w || !w->db || !rows || !n_out) return -1;
    return storage_scan(w, rows, n_out, STSCAN_ALL, 0, NULL);
}

int nodus_witness_storage_registry_load_status(nodus_witness_t *w,
                                               uint8_t status,
                                               dna_v2_storage_node_row_t **rows,
                                               size_t *n_out) {
    if (!w || !w->db || !rows || !n_out) return -1;
    if (status < DNA_V2_STORAGE_ACTIVE || status > DNA_V2_STORAGE_RELEASED)
        return -1;
    return storage_scan(w, rows, n_out, STSCAN_STATUS, (int)status, NULL);
}

int nodus_witness_storage_registry_get(nodus_witness_t *w,
                                       const uint8_t node_fp[64],
                                       dna_v2_storage_node_row_t *out) {
    if (!w || !w->db || !node_fp || !out) return -1;
    dna_v2_storage_node_row_t *rows = NULL;
    size_t n = 0;
    if (storage_scan(w, &rows, &n, STSCAN_FP, 0, node_fp) != 0) return -1;
    int ret = 1;
    if (n == 1) {
        *out = rows[0];
        ret = 0;
    } else if (n > 1) {
        ret = -1;                          /* the PRIMARY KEY forbids it  */
    }
    free(rows);
    return ret;
}

int nodus_witness_storage_registry_root(nodus_witness_t *w,
                                        uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;
    dna_v2_storage_node_row_t *rows = NULL;
    size_t n = 0;
    if (storage_scan(w, &rows, &n, STSCAN_ALL, 0, NULL) != 0) return -1;
    int ret = dna_v2_storage_registry_root(rows, n, out);
    free(rows);
    return ret;
}

int nodus_witness_storage_bond_total(nodus_witness_t *w, uint64_t *out) {
    if (!w || !w->db || !out) return -1;
    dna_v2_storage_node_row_t *rows = NULL;
    size_t n = 0;
    if (storage_scan(w, &rows, &n, STSCAN_ALL, 0, NULL) != 0) return -1;
    uint64_t sum = 0;
    int ret = 0;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].status != DNA_V2_STORAGE_ACTIVE &&
            rows[i].status != DNA_V2_STORAGE_EXITING)
            continue;                    /* RELEASED: bond left as a UTXO */
        if (rows[i].bond > UINT64_MAX - sum) { ret = -1; break; }
        sum += rows[i].bond;
    }
    free(rows);
    if (ret == 0) *out = sum;
    return ret;
}

/* The body of both storage_root variants: `seg_v2` 0 = the v1 segment
 * leaves (every generation before the ROOTS one — byte-identical to
 * before HF-7), 1 = the §8.9 S5 v2 leaves (published_height in the leaf).
 * The composition "NDS.STOR.v2" and the other three legs are shared. */
static int storage_root_impl(nodus_witness_t *w, int seg_v2,
                             uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;
    uint8_t reg[64], sets[64], reps[64], segs[64];
    /* archive reward (bytes 2026-10-05 item 5): the four legs in the
     * approved order, each from its own table (the loaders of the three
     * archive tables: nodus_witness_v2_storage.c) */
    if (nodus_witness_storage_registry_root(w, reg) != 0) return -1;
    if (nodus_witness_storage_sets_root(w, sets) != 0) return -1;
    if (nodus_witness_storage_reports_root(w, reps) != 0) return -1;
    if (seg_v2) {
        if (nodus_witness_storage_segments_root_v2(w, segs) != 0) return -1;
    } else {
        if (nodus_witness_storage_segments_root(w, segs) != 0) return -1;
    }
    return dna_v2_storage_root(reg, sets, reps, segs, out);
}

int nodus_witness_storage_root_v2(nodus_witness_t *w, uint8_t out[64]) {
    return storage_root_impl(w, 0, out);
}

/* HF-7 P1c-1 — contract: nodus_witness_roots_v2.h. */
int nodus_witness_storage_root_segv2(nodus_witness_t *w, uint8_t out[64]) {
    return storage_root_impl(w, 1, out);
}

/* HF-9 WP3 — contract: nodus_witness_roots_v2.h. "NDS.STOR.v3": the four
 * legs in the "NDS.STOR.v2" order; registry (L5) and segments (L6) are the
 * committed keyed-trie roots, sets and reports are read as before. */
static int storage_legs_v3(nodus_witness_t *w, int mode, uint8_t legs[4][64]) {
    if (!w || !w->db || !legs) return -1;
    /* registry (trie L5), sets, reports, segments (trie L6) */
    if (trie_leg_root_m(w, mode, 5, legs[0]) != 0) return -1;
    if (nodus_witness_storage_sets_root(w, legs[1]) != 0) return -1;
    if (nodus_witness_storage_reports_root(w, legs[2]) != 0) return -1;
    if (trie_leg_root_m(w, mode, 6, legs[3]) != 0) return -1;
    return 0;
}

static int storage_root_v3_impl(nodus_witness_t *w, int mode,
                                uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;
    uint8_t l[4][64];
    if (storage_legs_v3(w, mode, l) != 0) return -1;
    return dna_v2_storage_root_v3(l[0], l[1], l[2], l[3], out);
}

int nodus_witness_storage_root_v3(nodus_witness_t *w, uint8_t out[64]) {
    return storage_root_v3_impl(w, 1, out);
}

/* HF-9 WP5 - contract: nodus_witness_roots_v2.h. */
int nodus_witness_storage_root_v3_shadow(nodus_witness_t *w,
                                         uint8_t out[64]) {
    return storage_root_v3_impl(w, 2, out);
}

/* ── attendance_root (tokenomics-v3 P1, D-4 / S-2) ─────────────────────
 * Follows the (now deleted) epoch leg's pattern: "no such table" via
 * sqlite_master probe = the honest EMPTY
 * state (pre-P1 database, or a chain that has not reached its first
 * boundary yet), a probe FAULT is never reported as empty, and a
 * malformed row FAILS the whole computation — never substituted.
 * Round 2 (R2-1): both attendance tables now also live in the BASE
 * schema, so on every database THIS build creates the prepare above
 * simply succeeds — this probe stays because it is still the honest
 * answer for a database an OLDER build (pre-R2-1, or pre-S15) created
 * and has not yet migrated forward. */

int nodus_witness_attendance_root(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(w->db,
        "SELECT epoch_start, digest FROM v2_attendance_epoch "
        "ORDER BY epoch_start ASC", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_stmt *chk = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='v2_attendance_epoch'", -1, &chk, NULL)
            != SQLITE_OK) {
            QGP_LOG_ERROR(LOG_TAG, "attendance table probe failed: %s",
                          sqlite3_errmsg(w->db));
            return -1;                       /* probe fault != empty */
        }
        int step = sqlite3_step(chk);
        sqlite3_finalize(chk);
        if (step == SQLITE_DONE)             /* table genuinely absent */
            return dna_v2_empty_root(DNA_V2_EMPTY_ATTENDANCE, out);
        if (step != SQLITE_ROW) {
            QGP_LOG_ERROR(LOG_TAG,
                          "attendance table probe step failed (rc=%d)",
                          step);
            return -1;                       /* probe fault != empty */
        }
        QGP_LOG_ERROR(LOG_TAG, "attendance scan prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }

    size_t cap = 4, n = 0;
    uint64_t *starts = malloc(cap * sizeof(uint64_t));
    uint8_t (*digests)[64] = malloc(cap * sizeof(*digests));
    if (!starts || !digests) {
        free(starts); free(digests); sqlite3_finalize(stmt);
        return -1;
    }
    int fail = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (n >= cap) {
            size_t nc = cap * 2;
            uint64_t *ns = realloc(starts, nc * sizeof(uint64_t));
            uint8_t (*nd)[64] = realloc(digests, nc * sizeof(*nd));
            if (!ns || !nd) {
                free(ns ? ns : starts);
                free(nd ? nd : digests);
                sqlite3_finalize(stmt);
                return -1;
            }
            starts = ns; digests = nd; cap = nc;
        }
        const void *dg = sqlite3_column_blob(stmt, 1);
        int dg_len     = sqlite3_column_bytes(stmt, 1);
        if (!dg || dg_len != 64) {
            /* Always written full-length (nodus_witness_v2_epoch.c) — a
             * NULL or short blob is corruption. FAIL, never substitute. */
            QGP_LOG_ERROR(LOG_TAG, "attendance row %zu digest malformed "
                          "— failing root", n);
            fail = 1;
            break;
        }
        starts[n] = (uint64_t)sqlite3_column_int64(stmt, 0);
        memcpy(digests[n], dg, 64);
        n++;
    }
    if (!fail && rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "attendance scan aborted mid-stream "
                      "(rc=%d) — failing root", rc);
        fail = 1;
    }
    sqlite3_finalize(stmt);

    int ret = -1;
    if (!fail)
        ret = dna_v2_attendance_root(starts, digests, n, out);
    free(starts);
    free(digests);
    return ret;
}

/* ── Composition ────────────────────────────────────────────────────── */

int nodus_witness_system_payload_root_v2(nodus_witness_t *w,
                                         uint8_t out[64]) {
    if (!w || !out) return -1;
    uint8_t validator_root[64], delegation_root[64];
    uint8_t chain_config_root[64], vset[64], treasury[64];
    if (nodus_witness_merkle_compute_validator_root(w, validator_root) != 0)
        return -1;
    if (nodus_witness_merkle_compute_delegation_root(w, delegation_root) != 0)
        return -1;
    if (nodus_chain_config_compute_root(w, chain_config_root) != 0)
        return -1;
    if (nodus_witness_vset_root(w, vset) != 0)
        return -1;
    if (nodus_witness_treasury_root_v2(w, treasury) != 0)
        return -1;
    /* "NDS.SYSPAYL.v3", 5 legs (W-A: treasury_root appended last). */
    return dna_v2_system_payload_root(validator_root, delegation_root,
                                      chain_config_root, vset, treasury,
                                      out);
}

/* The 8 v4 SYSTEM legs, in v4 order — shared by the v4 composition and
 * (storage reward v1) the v5 composition, so both read the SAME legs the
 * SAME way; the comments are the legs' history. @return 0 / -1.
 *
 * HF-6 sub-slice 3d: `v2_leaves` chooses the validator / delegation leaf
 * version — 0 the v1 loaders (pubkey-keyed preimages), 1 the §6.3 / §6.4
 * loaders over the re-keyed rows. It is NOT a free input: the v4
 * composition passes 0 and the v5 composition 1, so the leaf version is
 * tied to the composition, which nodus_rt_system_state_root
 * (nodus_witness_v2_claims.c) already chooses by the resolved runtime's
 * generation — one dynamic input, not two. Every other leg is identical. */
typedef struct {
    uint8_t validator_root[64], delegation_root[64];
    uint8_t chain_config_root[64], vset[64], domreg[64], manifest[64];
    uint8_t attendance[64], treasury[64];
} sys_legs_v4_t;

/* HF-9 WP3: `trie_legs` (generation >= NODUS_RT_GEN_TRIE, composition
 * "NDS.SYS.v7") takes the validator-set leg (L7) and the attendance leg
 * (L8) from the committed keyed-trie roots (nodus_witness_v2_trie_leg_root,
 * which refuses while a dirty key of the leg is pending) instead of
 * scanning the two tables — no scan of a migrated table (plan §5.6). It
 * implies the v2 validator / delegation leaves (a generation-6 chain is
 * past generation 4). Every other leg is read exactly as before. */
static int system_legs_v4(nodus_witness_t *w, sys_legs_v4_t *l,
                          int v2_leaves, int trie_legs) {
    uint8_t *validator_root = l->validator_root;
    uint8_t *delegation_root = l->delegation_root;
    uint8_t *chain_config_root = l->chain_config_root;
    uint8_t *vset = l->vset, *domreg = l->domreg, *manifest = l->manifest;
    uint8_t *attendance = l->attendance, *treasury = l->treasury;
    if (v2_leaves) {
        if (nodus_witness_merkle_compute_validator_root_v2(w, validator_root)
                != 0)
            return -1;
        if (nodus_witness_merkle_compute_delegation_root_v2(w,
                                                            delegation_root)
                != 0)
            return -1;
    } else {
        if (nodus_witness_merkle_compute_validator_root(w, validator_root)
                != 0)
            return -1;
        if (nodus_witness_merkle_compute_delegation_root(w, delegation_root)
                != 0)
            return -1;
    }
    /* Root-layout round (K2): the epoch_state leg that sat here is
     * DELETED; the composition tag moved "NDS.SYS.v2" -> "NDS.SYS.v3". */
    if (nodus_chain_config_compute_root(w, chain_config_root) != 0)
        return -1;
    /* S3: the real validator-set leg. An EMPTY validator_set_snapshots
     * table yields the SAME tagged empty root the S2 placeholder emitted
     * (nodus_witness_vset_root → dna_v2_vset_root n==0 → DNA_V2_EMPTY_VSET),
     * so a pre-snapshot chain's system_state_root is byte-unchanged.
     * HF-9: under the trie composition this leg is trie L7. */
    if (trie_legs) {
        if (trie_leg_root_m(w, trie_legs, 7, vset) != 0) return -1;
    } else if (nodus_witness_vset_root(w, vset) != 0) {
        return -1;
    }
    /* S4: the domain-registry leg is REAL — nodus_witness_domreg_root
     * over the domain_registry table. An empty table (every pre-V2 chain)
     * returns exactly the DNA_V2_EMPTY_DOMREG tagged root the S2
     * placeholder returned, so this root is byte-unchanged for every
     * pre-registry chain. */
    if (nodus_witness_domreg_root(w, domreg) != 0)
        return -1;
    /* S6: the manifest leg is REAL — nodus_witness_manifest_root_v2
     * over the v2_manifests table. An absent (pre-S6) or empty table
     * returns exactly the DNA_V2_EMPTY_MANIFEST tagged root the S2
     * placeholder returned, so this root is byte-unchanged for every
     * pre-manifest chain. */
    if (nodus_witness_manifest_root_v2(w, manifest) != 0)
        return -1;
    /* tokenomics-v3 P1 (D-4, S-2): the attendance leg (8th under
     * "NDS.SYS.v2", 7th under "NDS.SYS.v3" since the root-layout round
     * removed the epoch_state leg). An empty
     * `v2_attendance_epoch` (every pre-P1 chain, and every P1 chain
     * before its first epoch boundary) returns the SAME tagged empty
     * root DNA_V2_EMPTY_ATTENDANCE regardless — but the COMPOSITION tag
     * still changed ("NDS.SYS.v1" -> "NDS.SYS.v2"), so this root is NOT
     * byte-unchanged for a pre-P1 chain the way the vset/domreg/manifest
     * legs were for THEIR predecessors: every state_root changes at this
     * package (devnet wipe + stop-all, decision file §2 "F1-F4, F8, F9,
     * F12 ve F13-b" class). HF-9: under the trie composition this leg
     * is trie L8. */
    if (trie_legs) {
        if (trie_leg_root_m(w, trie_legs, 8, attendance) != 0) return -1;
    } else if (nodus_witness_attendance_root(w, attendance) != 0) {
        return -1;
    }
    /* Final pre-testnet wipe, W-A: the keyless treasury pools, the 8th
     * and LAST leg under "NDS.SYS.v4". A SYSTEM leg (not CORE) because
     * a future exit rule will be a SYSTEM leg with a CORE sibling
     * (UNDELEGATE precedent — design §7 F2). There is NO writer after
     * genesis in this build: general multisig (decision 2026-09-29-
     * general-multisig.md) withdrew W-A's genesis graduation refund —
     * a genesis seat releases a UTXO to its destination, the Foundation
     * multisig address. */
    if (nodus_witness_treasury_root_v2(w, treasury) != 0)
        return -1;
    return 0;
}

int nodus_witness_system_root_v2(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !out) return -1;
    sys_legs_v4_t l;
    if (system_legs_v4(w, &l, /*v2_leaves=*/0, /*trie_legs=*/0) != 0)
        return -1;
    /* GENERICITY CORRECTION (locked): the native supply_root is NOT a
     * SYSTEM leg — issuance belongs to the DNA_CORE runtime and is
     * committed by ITS state root below. */
    return dna_v2_system_root(l.validator_root, l.delegation_root,
                              l.chain_config_root, l.vset, l.domreg,
                              l.manifest, l.attendance, l.treasury, out);
}

/* Storage reward v1 (contract: nodus_witness_roots_v2.h; bytes doc item
 * 4): the same 8 legs, then storage_root, under "NDS.SYS.v5".
 * HF-6 sub-slice 3d: the validator and delegation legs are the
 * generation-4 leaves (design 2026-10-03-hf5-validator-owner-stake rev 6
 * §6.3 / §6.4) — unconditionally: v5 is the HF-6 generation's composition
 * and is computed only over migrated tables (its one production caller,
 * nodus_rt_system_state_root, is generation-gated, and the generation-4
 * edge migrates the rows in the same transaction that switches the
 * registry). The tags 0x02 / 0x03 and the composition tag "NDS.SYS.v5"
 * are unchanged (§6.3: a different preimage under the same tag). */
int nodus_witness_system_root_v5(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !out) return -1;
    sys_legs_v4_t l;
    uint8_t storage[64];
    if (system_legs_v4(w, &l, /*v2_leaves=*/1, /*trie_legs=*/0) != 0)
        return -1;
    if (nodus_witness_storage_root_v2(w, storage) != 0) return -1;
    return dna_v2_system_root_v5(l.validator_root, l.delegation_root,
                                 l.chain_config_root, l.vset, l.domreg,
                                 l.manifest, l.attendance, l.treasury,
                                 storage, out);
}

/* ── HF-7 P1c-1: the three new SYSTEM legs and the replay leg ──────────
 * Snapshot design §8.9 S1-S3 / S7 (APPROVED 2026-10-15). The storage
 * registry's fail-closed shape: every column's storage class is checked
 * (typeof), every integer is range-checked HERE, before it reaches a
 * narrower field or the shared layer — a negative or out-of-range value
 * is a FAULT of this node's state, never a cast — and the strict key
 * order the SQL ORDER BY produces is re-checked by the shared function
 * (an equal or descending neighbour refuses). No sqlite_master probe:
 * v2_balance_copy, validator_stats and v2_storage_set_members are in the
 * base schema (nodus_witness.c / nodus_witness.h), v2_replay is S19 —
 * the only generation that reads these legs requires S19 — so a missing
 * table is a fault, never the empty state. */

/* typeof() of `n` columns starting at `first`, against `want`. */
static int col_types_are(sqlite3_stmt *st, int first, int n,
                         const char *const *want) {
    for (int c = 0; c < n; c++) {
        const char *t = (const char *)sqlite3_column_text(st, first + c);
        if (!t || strcmp(t, want[c]) != 0) return 0;
    }
    return 1;
}

/* HF-7 P1c review F4 (snapshot design §10.12): the row count of one S1 /
 * S3 / S7 relation, read on the SAME connection immediately before the
 * row scan, so the three loaders below allocate their row buffer exactly
 * once instead of doubling it (the S7 worst case, ≈ 2.2 M rows, would
 * otherwise hold ≈ 570 MB plus a realloc peak). The callers that matter
 * (phase 13, the genesis) run inside the block transaction, so the count
 * and the scan see one snapshot; every loader still FAULTs if the scan
 * yields a different number of rows than counted (a row past the count is
 * refused before it is written), so a count that disagrees with the scan
 * is a node-local -1, never a shorter or longer table. A negative count or
 * one whose buffer size overflows size_t is a FAULT. @return 0 / -1. */
static int scan_count(nodus_witness_t *w, const char *sql, size_t elem,
                      size_t *out) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "row count prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }
    int ret = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        sqlite3_int64 c = sqlite3_column_int64(st, 0);
        if (c >= 0 && (uint64_t)c <= (uint64_t)(SIZE_MAX / elem)) {
            *out = (size_t)c;
            ret = 0;
        } else {
            QGP_LOG_ERROR(LOG_TAG, "row count %lld out of range — failing "
                          "root", (long long)c);
        }
    } else {
        QGP_LOG_ERROR(LOG_TAG, "%s", "row count read failed — failing root");
    }
    sqlite3_finalize(st);
    return ret;
}

int nodus_witness_bcopy_root(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;
    static const char *const want[5] = {
        "integer", "blob", "blob", "integer", "integer"
    };
    size_t cnt = 0;
    if (scan_count(w, "SELECT COUNT(*) FROM v2_balance_copy",
                   sizeof(dna_v2_bcopy_row_t), &cnt) != 0)
        return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT epoch_start, validator_fp, owner_fp, kind, amount, "
            "typeof(epoch_start), typeof(validator_fp), typeof(owner_fp), "
            "typeof(kind), typeof(amount) FROM v2_balance_copy "
            "ORDER BY epoch_start ASC, validator_fp ASC, owner_fp ASC, "
            "kind ASC", -1, &st, NULL) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "balance-copy scan prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }
    size_t n = 0;
    dna_v2_bcopy_row_t *r = malloc((cnt ? cnt : 1) * sizeof(*r));
    if (!r) { sqlite3_finalize(st); return -1; }
    int rc, fail = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (n >= cnt) {
            QGP_LOG_ERROR(LOG_TAG, "v2_balance_copy scan yields more than "
                          "the %zu counted rows — failing root", cnt);
            fail = 1;
            break;
        }
        sqlite3_int64 es = sqlite3_column_int64(st, 0);
        sqlite3_int64 kd = sqlite3_column_int64(st, 3);
        sqlite3_int64 am = sqlite3_column_int64(st, 4);
        const uint8_t *vfp = sqlite3_column_blob(st, 1);
        const uint8_t *ofp = sqlite3_column_blob(st, 2);
        /* §8.9 S1 ranges: epoch_start 0..2^63−1, kind {0, 1}, amount
         * 0..2^63−1 (an int64 is never above 2^63−1) */
        int ok = col_types_are(st, 5, 5, want) && vfp && ofp &&
                 sqlite3_column_bytes(st, 1) == 64 &&
                 sqlite3_column_bytes(st, 2) == 64 &&
                 es >= 0 && (kd == 0 || kd == 1) && am >= 0;
        if (!ok) {
            QGP_LOG_ERROR(LOG_TAG, "v2_balance_copy row %zu malformed "
                          "(epoch_start %lld, kind %lld, amount %lld) — "
                          "failing root", n, (long long)es, (long long)kd,
                          (long long)am);
            fail = 1;
            break;
        }
        r[n].epoch_start = (uint64_t)es;
        memcpy(r[n].validator_fp, vfp, 64);
        memcpy(r[n].owner_fp, ofp, 64);
        r[n].kind = (uint64_t)kd;
        r[n].amount = (uint64_t)am;
        n++;
    }
    if (!fail && rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "balance-copy scan aborted mid-stream "
                      "(rc=%d) — failing root", rc);
        fail = 1;
    }
    if (!fail && n != cnt) {
        QGP_LOG_ERROR(LOG_TAG, "v2_balance_copy scan read %zu rows, %zu "
                      "counted — failing root", n, cnt);
        fail = 1;
    }
    sqlite3_finalize(st);
    int ret = fail ? -1 : dna_v2_bcopy_root(r, n, out);
    free(r);
    return ret;
}

int nodus_witness_vstat_hash(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT value, typeof(value) FROM validator_stats "
            "WHERE key = 'active_count'", -1, &st, NULL) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "active_count read prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }
    int rc = sqlite3_step(st);
    int ret = -1;
    if (rc == SQLITE_ROW) {
        const char *t = (const char *)sqlite3_column_text(st, 1);
        sqlite3_int64 v = sqlite3_column_int64(st, 0);
        /* §8.9 S2: active_count 0..2^63−1 */
        if (t && strcmp(t, "integer") == 0 && v >= 0) {
            uint64_t ac = (uint64_t)v;
            ret = dna_v2_vstat_hash(&ac, out);
        } else {
            QGP_LOG_ERROR(LOG_TAG, "validator_stats 'active_count' is not "
                          "a non-negative INTEGER — failing root");
        }
    } else if (rc == SQLITE_DONE) {
        /* §8.9 S2: the row is MANDATORY — absent is an ERROR, never 0 */
        QGP_LOG_ERROR(LOG_TAG, "%s", "validator_stats 'active_count' row "
                      "is absent — failing root");
    } else {
        QGP_LOG_ERROR(LOG_TAG, "active_count read failed (rc=%d) — failing "
                      "root", rc);
    }
    sqlite3_finalize(st);
    return ret;
}

int nodus_witness_stmem_root(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;
    static const char *const want[4] = {
        "integer", "blob", "integer", "integer"
    };
    size_t cnt = 0;
    if (scan_count(w, "SELECT COUNT(*) FROM v2_storage_set_members",
                   sizeof(dna_v2_stmem_row_t), &cnt) != 0)
        return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT epoch_start, node_fp, fail_streak, grace_until, "
            "typeof(epoch_start), typeof(node_fp), typeof(fail_streak), "
            "typeof(grace_until) FROM v2_storage_set_members "
            "ORDER BY epoch_start ASC, node_fp ASC", -1, &st, NULL)
        != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "storage-member scan prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }
    size_t n = 0;
    dna_v2_stmem_row_t *r = malloc((cnt ? cnt : 1) * sizeof(*r));
    if (!r) { sqlite3_finalize(st); return -1; }
    int rc, fail = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (n >= cnt) {
            QGP_LOG_ERROR(LOG_TAG, "v2_storage_set_members scan yields more "
                          "than the %zu counted rows — failing root", cnt);
            fail = 1;
            break;
        }
        sqlite3_int64 es = sqlite3_column_int64(st, 0);
        sqlite3_int64 fs = sqlite3_column_int64(st, 2);
        sqlite3_int64 gu = sqlite3_column_int64(st, 3);
        const uint8_t *fp = sqlite3_column_blob(st, 1);
        /* §8.9 S3 ranges: epoch_start 1..2^63−1, fail_streak 0..2^32−1,
         * grace_until 0..2^63−1 */
        int ok = col_types_are(st, 4, 4, want) && fp &&
                 sqlite3_column_bytes(st, 1) == 64 &&
                 es >= 1 && fs >= 0 && fs <= (sqlite3_int64)UINT32_MAX &&
                 gu >= 0;
        if (!ok) {
            QGP_LOG_ERROR(LOG_TAG, "v2_storage_set_members row %zu "
                          "malformed — failing root", n);
            fail = 1;
            break;
        }
        r[n].epoch_start = (uint64_t)es;
        memcpy(r[n].node_fp, fp, 64);
        r[n].fail_streak = (uint64_t)fs;
        r[n].grace_until = (uint64_t)gu;
        n++;
    }
    if (!fail && rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "storage-member scan aborted mid-stream "
                      "(rc=%d) — failing root", rc);
        fail = 1;
    }
    if (!fail && n != cnt) {
        QGP_LOG_ERROR(LOG_TAG, "v2_storage_set_members scan read %zu rows, "
                      "%zu counted — failing root", n, cnt);
        fail = 1;
    }
    sqlite3_finalize(st);
    int ret = fail ? -1 : dna_v2_stmem_root(r, n, out);
    free(r);
    return ret;
}

int nodus_witness_replay_root(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;
    static const char *const want[3] = { "blob", "blob", "integer" };
    size_t cnt = 0;
    if (scan_count(w, "SELECT COUNT(*) FROM v2_replay",
                   sizeof(dna_v2_replay_row_t), &cnt) != 0)
        return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT tx_id, intent_id, expiry_height, typeof(tx_id), "
            "typeof(intent_id), typeof(expiry_height) FROM v2_replay "
            "ORDER BY tx_id ASC", -1, &st, NULL) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "replay scan prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -1;
    }
    size_t n = 0;
    dna_v2_replay_row_t *r = malloc((cnt ? cnt : 1) * sizeof(*r));
    if (!r) { sqlite3_finalize(st); return -1; }
    int rc, fail = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (n >= cnt) {
            QGP_LOG_ERROR(LOG_TAG, "v2_replay scan yields more than the %zu "
                          "counted rows — failing root", cnt);
            fail = 1;
            break;
        }
        const uint8_t *tx = sqlite3_column_blob(st, 0);
        const uint8_t *in = sqlite3_column_blob(st, 1);
        sqlite3_int64 ex = sqlite3_column_int64(st, 2);
        /* §8.9 S7: expiry_height 1..2^64−1; a stored INTEGER is at most
         * 2^63−1, and a negative one is refused here — never cast into
         * the upper half of the u64 domain (P1a audit finding B: the S19
         * CHECK is the first guard, this is the second) */
        int ok = col_types_are(st, 3, 3, want) && tx && in &&
                 sqlite3_column_bytes(st, 0) == 64 &&
                 sqlite3_column_bytes(st, 1) == 64 && ex >= 1;
        if (!ok) {
            QGP_LOG_ERROR(LOG_TAG, "v2_replay row %zu malformed — failing "
                          "root", n);
            fail = 1;
            break;
        }
        memcpy(r[n].tx_id, tx, 64);
        memcpy(r[n].intent_id, in, 64);
        r[n].expiry_height = (uint64_t)ex;
        n++;
    }
    if (!fail && rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "replay scan aborted mid-stream (rc=%d) — "
                      "failing root", rc);
        fail = 1;
    }
    if (!fail && n != cnt) {
        QGP_LOG_ERROR(LOG_TAG, "v2_replay scan read %zu rows, %zu counted "
                      "— failing root", n, cnt);
        fail = 1;
    }
    sqlite3_finalize(st);
    int ret = fail ? -1 : dna_v2_replay_root(r, n, out);
    free(r);
    return ret;
}

/* HF-7 P1c-1 (§8.9 S4) — contract: nodus_witness_roots_v2.h. The nine v5
 * legs read EXACTLY as nodus_witness_system_root_v5 reads them (the
 * generation-4 leaves), except the storage leg's segments, which are the
 * S5 v2 leaves; then the three new legs. */
int nodus_witness_system_root_v6(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !out) return -1;
    sys_legs_v4_t l;
    uint8_t storage[64], bcopy[64], vstat[64], stmem[64];
    if (system_legs_v4(w, &l, /*v2_leaves=*/1, /*trie_legs=*/0) != 0)
        return -1;
    if (nodus_witness_storage_root_segv2(w, storage) != 0) return -1;
    if (nodus_witness_bcopy_root(w, bcopy) != 0) return -1;
    if (nodus_witness_vstat_hash(w, vstat) != 0) return -1;
    if (nodus_witness_stmem_root(w, stmem) != 0) return -1;
    return dna_v2_system_root_v6(l.validator_root, l.delegation_root,
                                 l.chain_config_root, l.vset, l.domreg,
                                 l.manifest, l.attendance, l.treasury,
                                 storage, bcopy, vstat, stmem, out);
}

/* HF-9 WP3 — contract: nodus_witness_roots_v2.h. "NDS.SYS.v7": the twelve
 * v6 legs in v6 order, read EXACTLY as nodus_witness_system_root_v6 reads
 * them except the three that move to the keyed tries — validator_set_root
 * (L7) and attendance_root (L8) through system_legs_v4's trie mode, and
 * storage_root as "NDS.STOR.v3" (registry L5, segments L6;
 * nodus_witness_storage_root_v3). */
/* The twelve legs of "NDS.SYS.v7" in composition order (validator,
 * delegation, chain_config, validator_set, domain_registry, manifest,
 * attendance, treasury, storage, bcopy, vstat, stmem). */
static int system_legs_v7(nodus_witness_t *w, int mode, uint8_t legs[12][64]) {
    if (!w || !legs) return -1;
    sys_legs_v4_t l;
    if (system_legs_v4(w, &l, /*v2_leaves=*/1, /*trie_legs=*/mode) != 0)
        return -1;
    memcpy(legs[0], l.validator_root, 64);
    memcpy(legs[1], l.delegation_root, 64);
    memcpy(legs[2], l.chain_config_root, 64);
    memcpy(legs[3], l.vset, 64);
    memcpy(legs[4], l.domreg, 64);
    memcpy(legs[5], l.manifest, 64);
    memcpy(legs[6], l.attendance, 64);
    memcpy(legs[7], l.treasury, 64);
    if (storage_root_v3_impl(w, mode, legs[8]) != 0) return -1;
    if (nodus_witness_bcopy_root(w, legs[9]) != 0) return -1;
    if (nodus_witness_vstat_hash(w, legs[10]) != 0) return -1;
    if (nodus_witness_stmem_root(w, legs[11]) != 0) return -1;
    return 0;
}

static int system_root_v7_impl(nodus_witness_t *w, int mode,
                               uint8_t out[64]) {
    if (!w || !out) return -1;
    uint8_t l[12][64];
    if (system_legs_v7(w, mode, l) != 0) return -1;
    return dna_v2_system_root_v7(l[0], l[1], l[2], l[3], l[4], l[5], l[6],
                                 l[7], l[8], l[9], l[10], l[11], out);
}

int nodus_witness_system_root_v7(nodus_witness_t *w, uint8_t out[64]) {
    return system_root_v7_impl(w, 1, out);
}

/* HF-9 WP5 - contract: nodus_witness_roots_v2.h. */
int nodus_witness_system_root_v7_shadow(nodus_witness_t *w, uint8_t out[64]) {
    return system_root_v7_impl(w, 2, out);
}

/* HF-10 WP1 (plan docs/plans/approved/2026-12-04-hf10.md §7.2, §7.3, P-5
 * approved): "NDS.SYS.v8" — the fourteen legs of dna_v2_system_root_v8.
 * Read EXACTLY as the v7 legs are read except the five that move to the
 * keyed tries: validator_root (L9), delegation_root (L10) and
 * chain_config_root (L13) take the committed trie roots instead of the
 * full-table scans (so no per-block scan of a table that grows with chain
 * age, R26 / R27), and the two new legs, slash_record_root (L11) and
 * committed_evidence_root (L12), are appended. Every trie root is read
 * through nodus_witness_v2_trie_leg_root, which refuses while a dirty key of
 * the leg is pending. Consensus mode only (no shadow form: the HF-9 shadow
 * keeps the eight HF-9 legs). Callers: the generation >= NODUS_RT_GEN_SLASH
 * dispatch of nodus_rt_system_state_root and the proof service's leg loader
 * (nodus_witness_proof_legs_load), both through system_legs_v8, so the
 * proofs cannot drift from the root. */
#ifndef NODUS_EVM_ENABLED
/* the tries are EVM-only: a build without NODUS_EVM_ENABLED never reaches
 * generation 6, let alone 7 (trie_leg_root's rule) */
static int system_legs_v8(nodus_witness_t *w, uint8_t l[14][64]) {
    (void)w; (void)l;
    return -1;
}
#else
/* The fourteen legs of "NDS.SYS.v8" in composition order (validator,
 * delegation, chain_config, validator_set, domain_registry, manifest,
 * attendance, treasury, storage, bcopy, vstat, stmem, slash_record,
 * committed_evidence). */
static int system_legs_v8(nodus_witness_t *w, uint8_t l[14][64]) {
    if (!w || !l) return -1;
    if (trie_leg_root_m(w, 1, NODUS_V2_TRIE_LEG_VALIDATOR, l[0]) != 0)
        return -1;
    if (trie_leg_root_m(w, 1, NODUS_V2_TRIE_LEG_DELEGATION, l[1]) != 0)
        return -1;
    if (trie_leg_root_m(w, 1, NODUS_V2_TRIE_LEG_CHAINCFG, l[2]) != 0)
        return -1;
    if (trie_leg_root_m(w, 1, NODUS_V2_TRIE_LEG_VSET, l[3]) != 0) return -1;
    if (nodus_witness_domreg_root(w, l[4]) != 0) return -1;
    if (nodus_witness_manifest_root_v2(w, l[5]) != 0) return -1;
    if (trie_leg_root_m(w, 1, NODUS_V2_TRIE_LEG_ATTENDANCE, l[6]) != 0)
        return -1;
    if (nodus_witness_treasury_root_v2(w, l[7]) != 0) return -1;
    if (storage_root_v3_impl(w, 1, l[8]) != 0) return -1;
    if (nodus_witness_bcopy_root(w, l[9]) != 0) return -1;
    if (nodus_witness_vstat_hash(w, l[10]) != 0) return -1;
    if (nodus_witness_stmem_root(w, l[11]) != 0) return -1;
    if (trie_leg_root_m(w, 1, NODUS_V2_TRIE_LEG_SLASH, l[12]) != 0) return -1;
    if (trie_leg_root_m(w, 1, NODUS_V2_TRIE_LEG_EVCOMMIT, l[13]) != 0)
        return -1;
    return 0;
}
#endif

int nodus_witness_system_root_v8(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !out) return -1;
    uint8_t l[14][64];
    if (system_legs_v8(w, l) != 0) return -1;
    return dna_v2_system_root_v8(l[0], l[1], l[2], l[3], l[4], l[5], l[6],
                                 l[7], l[8], l[9], l[10], l[11], l[12],
                                 l[13], out);
}

/* HF-11 (plan docs/plans/approved/2026-12-09-hf11.md §2.5 step 6): "NDS.SYS.v9"
 * — the sixteen legs of dna_v2_system_root_v9: the fourteen v8 legs read
 * exactly as system_legs_v8 reads them, then the two governance trie roots
 * (L14 proposals, L15 votes), each through nodus_witness_v2_trie_leg_root
 * (which refuses while a dirty key of the leg is pending). Callers: the
 * generation >= NODUS_RT_GEN_GOV dispatch of nodus_rt_system_state_root and
 * the proof service's leg loader, both through system_legs_v9. */
#ifndef NODUS_EVM_ENABLED
static int system_legs_v9(nodus_witness_t *w, uint8_t l[16][64]) {
    (void)w; (void)l;
    return -1;
}
#else
static int system_legs_v9(nodus_witness_t *w, uint8_t l[16][64]) {
    uint8_t v8[14][64];
    if (!w || !l) return -1;
    if (system_legs_v8(w, v8) != 0) return -1;
    memcpy(l, v8, sizeof(v8));
    if (trie_leg_root_m(w, 1, NODUS_V2_TRIE_LEG_GOVPROP, l[14]) != 0)
        return -1;
    if (trie_leg_root_m(w, 1, NODUS_V2_TRIE_LEG_GOVVOTE, l[15]) != 0)
        return -1;
    return 0;
}
#endif

int nodus_witness_system_root_v9(nodus_witness_t *w, uint8_t out[64]) {
    if (!w || !out) return -1;
    uint8_t l[16][64];
    if (system_legs_v9(w, l) != 0) return -1;
    return dna_v2_system_root_v9(l[0], l[1], l[2], l[3], l[4], l[5], l[6],
                                 l[7], l[8], l[9], l[10], l[11], l[12],
                                 l[13], l[14], l[15], out);
}

/* The body of both CORE root variants: `with_evm_reserve` 0 = every
 * generation before the EVM one (the supply leg exactly
 * nodus_witness_supply_root_v2 — byte-identical to before Nodus EVM), 1 = the
 * EVM generation (the supply leg gains the CORE EVM reserve under
 * "NDS.SUPPLY.v3"). Every other leg and the composition are shared.
 * HF-9 WP3: `trie` (generation >= NODUS_RT_GEN_TRIE, composition
 * "NDS.CORE.v4"; always with the EVM supply leaf) takes the utxo, token,
 * claims and name legs from the committed keyed-trie roots L1-L4
 * (trie_leg_root) instead of scanning the four tables; pools, supply and
 * accrual are read as before. */
static int core_legs_impl(nodus_witness_t *w, int with_evm_reserve,
                          int trie, uint8_t legs[7][64]) {
    if (!w || !legs) return -1;
    /* the seven legs in composition order (dna_v2_core_root_v4): utxo,
     * token, pools, claims, name, supply, accrual */
    uint8_t *utxo_root = legs[0], *token_root = legs[1], *pools = legs[2];
    uint8_t *claims = legs[3], *names = legs[4], *supply = legs[5];
    uint8_t *accrual = legs[6];
    if (trie) {
        if (!with_evm_reserve) return -1;
        if (trie_leg_root_m(w, trie, 1, utxo_root) != 0) return -1;
        if (trie_leg_root_m(w, trie, 2, token_root) != 0) return -1;
    } else {
        if (nodus_witness_merkle_compute_utxo_root(w, utxo_root) != 0)
            return -1;
        if (nodus_witness_token_root_v2(w, token_root) != 0)
            return -1;
    }
    /* S7: the pools leg is REAL — nodus_witness_pools_root_v2 over the
     * v2_pools rows OWNED BY THIS DOMAIN (each runtime commits the pool
     * state of its own domain; a foreign domain's pool can never enter
     * this root). An absent table (pre-S7 DB) or a zero-pool domain
     * reproduces the frozen S2 tagged-empty root byte-identically. */
    if (nodus_witness_pools_root_v2(w, DNA_DOMAIN_CORE, pools) != 0)
        return -1;
    /* S6: the claims leg is REAL — nodus_witness_claims_root_v2 over
     * the v2_claims_spent rows TARGETING THIS DOMAIN (each runtime owns
     * the claims commitment of its own domain — this is the CORE
     * runtime's root, so it covers CORE-targeted claims only).
     * Absent/empty tables reproduce the S2 tagged-empty root
     * byte-identically (pre-S6 chains unchanged). HF-9: under the trie
     * composition this leg is trie L3 — the CORE-targeted rows only, the
     * one trie of the one caller (plan §4.2 row L3). */
    if (trie) {
        if (trie_leg_root_m(w, trie, 3, claims) != 0) return -1;
    } else if (nodus_witness_claims_root_v2(w, DNA_DOMAIN_CORE, claims)
               != 0) {
        return -1;
    }
    /* HF-4: the name leg is REAL — names_root_v2 over v2_names. An empty
     * table (every chain before its first registration) is exactly the
     * tagged-empty root this leg held since S2, so no pre-H root moves
     * and the composition tag stays "NDS.CORE.v2". HF-9: under the trie
     * composition this leg is trie L4. */
    if (trie) {
        if (trie_leg_root_m(w, trie, 4, names) != 0) return -1;
    } else if (names_root_v2(w, names) != 0) {
        return -1;
    }
    /* Native issuance (genesis/minted/burned) is the CORE runtime's OWN
     * asset commitment — the supply leg lives HERE (locked ownership).
     * Nodus EVM: the EVM generation's leaf also commits the reserve bucket. */
    if (!with_evm_reserve) {
        if (nodus_witness_supply_root_v2(w, supply) != 0)
            return -1;
    } else {
        nodus_witness_supply_t sup;
        uint64_t reserve = 0;
        memset(&sup, 0, sizeof(sup));
        if (nodus_witness_supply_get(w, &sup) < 0) return -1;
        /* the EVM generation never runs below S17: the row is there */
        if (nodus_witness_core_evm_reserve_get(w, &reserve) != 0)
            return -1;
        if (dna_v2_supply_root_evm(sup.genesis_supply, sup.total_minted,
                                   sup.total_burned, sup.reward_pool,
                                   reserve, supply) != 0)
            return -1;
    }
    /* tokenomics-v3 P2 (P2-8): the 7th leg — the per-recipient reward
     * accrual, under the new composition tag "NDS.CORE.v2". An empty
     * table (every chain before its first paying boundary, and right
     * after every payday) is the tagged empty root. */
    if (nodus_witness_accrual_root_v2(w, accrual) != 0)
        return -1;
    return 0;
}

static int core_root_impl(nodus_witness_t *w, int with_evm_reserve,
                          int trie, uint8_t out[64]) {
    if (!w || !out) return -1;
    uint8_t l[7][64];
    if (core_legs_impl(w, with_evm_reserve, trie, l) != 0) return -1;
    if (trie)
        return dna_v2_core_root_v4(l[0], l[1], l[2], l[3], l[4], l[5], l[6],
                                   out);
    return dna_v2_core_root(l[0], l[1], l[2], l[3], l[4], l[5], l[6], out);
}

int nodus_witness_core_root_v2(nodus_witness_t *w, uint8_t out[64]) {
    return core_root_impl(w, 0, 0, out);
}

/* Nodus EVM — contract: nodus_witness_roots_v2.h. */
int nodus_witness_core_root_v2_evm(nodus_witness_t *w, uint8_t out[64]) {
    return core_root_impl(w, 1, 0, out);
}

/* HF-9 WP3 — contract: nodus_witness_roots_v2.h. */
int nodus_witness_core_root_v4(nodus_witness_t *w, uint8_t out[64]) {
    return core_root_impl(w, 1, 1, out);
}

/* HF-9 WP5 - contract: nodus_witness_roots_v2.h. */
int nodus_witness_core_root_v4_shadow(nodus_witness_t *w, uint8_t out[64]) {
    return core_root_impl(w, 1, 2, out);
}

/* Decode the 89-byte canonical head blob (layout: ledger_roots_v2.h). */
static void head_blob_decode(const uint8_t enc[DNA_V2_DOMHEAD_ENC_LEN],
                             dna_v2_domain_head_t *h) {
    memset(h, 0, sizeof(*h));
    h->domain_id = ((uint32_t)enc[0] << 24) | ((uint32_t)enc[1] << 16) |
                   ((uint32_t)enc[2] << 8) | enc[3];
    memcpy(h->domain_state_root, enc + 4, 64);
    for (int i = 0; i < 8; i++)
        h->domain_height = (h->domain_height << 8) | enc[68 + i];
    for (int i = 0; i < 8; i++)
        h->last_updated_global_height =
            (h->last_updated_global_height << 8) | enc[76 + i];
    h->ruleset_version = ((uint32_t)enc[84] << 24) |
                         ((uint32_t)enc[85] << 16) |
                         ((uint32_t)enc[86] << 8) | enc[87];
    h->status = enc[88];
}

/* HF-7 P1c-1 — contract: nodus_witness_roots_v2.h. THE one GLOBAL
 * composition every site uses (phase 13, the no-block-row recompute, the
 * genesis, nodus_witness_global_root_v2), so the sites cannot move apart:
 * a generation below ROOTS composes exactly dna_v2_domains_root +
 * dna_v2_global_root (the bytes before HF-7; last_upd_hashes unread), the
 * ROOTS generation dna_v2_domains_root_v2 over the head-authoritative
 * last_upd_hash column + the replay leg read NOW (phase 13 calls it after
 * phase 12, so after the replay relation's prune). */
int nodus_witness_global_compose(nodus_witness_t *w, int roots_v2,
                                 const dna_v2_domain_head_t *heads,
                                 const uint8_t (*last_upd_hashes)[64],
                                 size_t n, uint8_t out_domains[64],
                                 uint8_t out_global[64]) {
    if (!w || !heads || !out_domains || !out_global) return -1;
    if (!roots_v2) {
        if (dna_v2_domains_root(heads, n, out_domains) != 0) return -1;
        return dna_v2_global_root(out_domains, out_global);
    }
    if (!last_upd_hashes) return -1;
    uint8_t replay[64];
    if (dna_v2_domains_root_v2(heads, last_upd_hashes, n, out_domains) != 0)
        return -1;
    if (nodus_witness_replay_root(w, replay) != 0) return -1;
    return dna_v2_global_root_v2(out_domains, replay, out_global);
}

/* 1 = the committed SYSTEM registry row resolves to a runtime of the
 * ROOTS generation or later, 0 = an older one OR no resolvable runtime —
 * the SYSTEM state-root hook's own NULL rule (nodus_rt_system_state_root
 * keeps the older answer for a NULL runtime rather than guessing a newer
 * composition). */
static int roots_generation_on(nodus_witness_t *w) {
    const nodus_domain_runtime_t *rt = NULL;
    if (nodus_witness_v2_runtime_for(w, DNA_DOMAIN_SYSTEM, 0, &rt) != 0 ||
        !rt)
        return 0;
    return rt->generation >= NODUS_RT_GEN_ROOTS;
}

/* `shadow` (HF-9 WP5, plan §11) 0 = the committed compositions exactly as
 * before; 1 = the shadow run's GLOBAL v2' recipe: the SYSTEM and CORE
 * roots are the shadow compositions (SYS v7' and CORE v4' over the shadow
 * legs) and replace the domain_state_root of the SYSTEM and CORE heads;
 * every other byte (the other domains' heads, every head's ruleset
 * version, status and heights, the head-authoritative last_upd_hash
 * column, the replay root) is the COMMITTED one. Only the head-bearing
 * ROOTS-generation composition is a shadow subject (a chain without
 * heads, or below the ROOTS generation, answers -1). */
static int global_root_v2_impl(nodus_witness_t *w, int shadow,
                               uint8_t out_global[64],
                               uint8_t out_domains[64],
                               uint8_t out_system[64],
                               uint8_t out_core[64]) {
    if (!w || !out_global) return -1;
    uint8_t sys[64], core[64], domains[64];
    if (shadow) {
        if (nodus_witness_system_root_v7_shadow(w, sys) != 0) return -1;
        if (nodus_witness_core_root_v4_shadow(w, core) != 0) return -1;
    } else {
        if (nodus_witness_system_root_v2(w, sys) != 0) return -1;
        if (nodus_witness_core_root_v2(w, core) != 0) return -1;
    }

    /* When S5 head persistence exists (v2_domain_heads with rows), the
     * COMMITTED heads are the authority — ANY registered domain count,
     * never a fixed two. The pre-S5 fixture composition below survives
     * only for head-less databases (byte-identical to the frozen S2
     * KATs). Probe fault ≠ empty: fail closed. */
    int have_heads = 0;
    {
        sqlite3_stmt *chk = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT 1 FROM sqlite_master WHERE type='table' AND "
                "name='v2_domain_heads'", -1, &chk, NULL) != SQLITE_OK)
            return -1;
        int rc = sqlite3_step(chk);
        sqlite3_finalize(chk);
        if (rc == SQLITE_ROW) {
            sqlite3_stmt *cnt = NULL;
            if (sqlite3_prepare_v2(w->db,
                    "SELECT COUNT(*) FROM v2_domain_heads", -1, &cnt,
                    NULL) != SQLITE_OK)
                return -1;
            rc = sqlite3_step(cnt);
            if (rc != SQLITE_ROW) { sqlite3_finalize(cnt); return -1; }
            have_heads = sqlite3_column_int64(cnt, 0) > 0;
            sqlite3_finalize(cnt);
        } else if (rc != SQLITE_DONE) {
            return -1;
        }
    }

    if (have_heads) {
        /* HF-7 P1c-1: under the ROOTS generation the heads are DomainHead
         * v2 (+ the head-authoritative last_upd_hash column) and GLOBAL
         * is v2 (+ the replay leg) — the same composer phase 13 uses.
         * Below it the SELECT and the bytes are exactly the old ones. */
        const int roots_v2 = roots_generation_on(w);
        if (shadow && !roots_v2) return -1;
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db, roots_v2
                ? "SELECT head, last_upd_hash, typeof(last_upd_hash) "
                  "FROM v2_domain_heads ORDER BY domain_id ASC"
                : "SELECT head FROM v2_domain_heads ORDER BY domain_id ASC",
                -1, &st, NULL) != SQLITE_OK)
            return -1;
        size_t cap = 4, n = 0;
        dna_v2_domain_head_t *heads = malloc(cap * sizeof(*heads));
        uint8_t (*luh)[64] = malloc(cap * sizeof(*luh));
        if (!heads || !luh) {
            free(heads); free(luh); sqlite3_finalize(st);
            return -1;
        }
        int rc, fail = 0;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            if (n >= cap) {
                size_t nc = cap * 2;
                dna_v2_domain_head_t *nh =
                    realloc(heads, nc * sizeof(*nh));
                if (nh) heads = nh;
                uint8_t (*nl)[64] = nh ? realloc(luh, nc * sizeof(*nl))
                                       : NULL;
                if (nl) luh = nl;
                if (!nh || !nl) {
                    free(heads); free(luh); sqlite3_finalize(st);
                    return -1;
                }
                cap = nc;
            }
            if (sqlite3_column_bytes(st, 0) != DNA_V2_DOMHEAD_ENC_LEN) {
                fail = 1;
                break;
            }
            head_blob_decode(sqlite3_column_blob(st, 0), &heads[n]);
            if (shadow && heads[n].domain_id == DNA_DOMAIN_SYSTEM)
                memcpy(heads[n].domain_state_root, sys, 64);
            else if (shadow && heads[n].domain_id == DNA_DOMAIN_CORE)
                memcpy(heads[n].domain_state_root, core, 64);
            if (roots_v2) {
                /* the column is mandatory under the ROOTS generation: NULL
                 * means the edge never seeded it — a fault, never a
                 * fallback to the history table */
                const char *t = (const char *)sqlite3_column_text(st, 2);
                if (!t || strcmp(t, "blob") != 0 ||
                    sqlite3_column_bytes(st, 1) != 64) {
                    fail = 1;
                    break;
                }
                memcpy(luh[n], sqlite3_column_blob(st, 1), 64);
            }
            n++;
        }
        if (!fail && rc != SQLITE_DONE) fail = 1;
        sqlite3_finalize(st);
        int ret = -1;
        if (!fail &&
            nodus_witness_global_compose(w, roots_v2, heads,
                                         (const uint8_t (*)[64])luh, n,
                                         domains, out_global) == 0)
            ret = 0;
        free(heads);
        free(luh);
        if (ret != 0) return -1;
    } else {
        if (shadow) return -1;      /* a head-less chain is no shadow subject */
        /* Pre-S5 fixture composition (frozen S2 KAT behavior). */
        dna_v2_domain_head_t heads[2];
        memset(heads, 0, sizeof(heads));
        heads[0].domain_id = DNA_DOMAIN_SYSTEM;
        memcpy(heads[0].domain_state_root, sys, 64);
        heads[0].ruleset_version = 1;
        heads[1].domain_id = DNA_DOMAIN_CORE;
        memcpy(heads[1].domain_state_root, core, 64);
        heads[1].ruleset_version = 1;
        if (dna_v2_domains_root(heads, 2, domains) != 0) return -1;
        if (dna_v2_global_root(domains, out_global) != 0) return -1;
    }

    if (out_domains) memcpy(out_domains, domains, 64);
    if (out_system)  memcpy(out_system, sys, 64);
    if (out_core)    memcpy(out_core, core, 64);
    return 0;
}

int nodus_witness_global_root_v2(nodus_witness_t *w,
                                 uint8_t out_global[64],
                                 uint8_t out_domains[64],
                                 uint8_t out_system[64],
                                 uint8_t out_core[64]) {
    return global_root_v2_impl(w, 0, out_global, out_domains, out_system,
                               out_core);
}

/* HF-9 WP5 - contract: nodus_witness_roots_v2.h. */
int nodus_witness_global_root_v2_shadow(nodus_witness_t *w,
                                        uint8_t out_global[64],
                                        uint8_t out_domains[64],
                                        uint8_t out_system[64],
                                        uint8_t out_core[64]) {
    return global_root_v2_impl(w, 1, out_global, out_domains, out_system,
                               out_core);
}

/* HF-9 WP6 - contract: nodus_witness_roots_v2.h. The legs of the committed
 * generation-6 compositions, read by the SAME leg readers the roots above use
 * (core_legs_impl / storage_legs_v3 / system_legs_v7 are the bodies of
 * nodus_witness_core_root_v4 / _storage_root_v3 / _system_root_v7), and the
 * committed heads exactly as global_root_v2_impl reads them under the ROOTS
 * generation. */
void nodus_witness_proof_legs_free(nodus_witness_proof_legs_t *p) {
    if (!p) return;
    free(p->heads);
    free(p->luh);
    memset(p, 0, sizeof(*p));
}

int nodus_witness_proof_legs_load(nodus_witness_t *w,
                                  nodus_witness_proof_legs_t *p) {
    if (!w || !w->db || !p) return -1;
    memset(p, 0, sizeof(*p));
    const nodus_domain_runtime_t *rt = NULL;
    /* "below generation 6" (answer 1) is returned ONLY after the committed
     * SYSTEM runtime was resolved and is of an older generation. A failure to
     * resolve it - a database fault or an unknown tuple, which
     * nodus_witness_v2_runtime_for does not tell apart - is a fault (-1),
     * never an older generation (plan §10.2: NOT_FOUND for the snapshot
     * below generation 6, INTERNAL_ERROR for a read fault). */
    if (nodus_witness_v2_runtime_for(w, DNA_DOMAIN_SYSTEM, 0, &rt) != 0 || !rt)
        return -1;
    if (rt->generation < NODUS_RT_GEN_TRIE)
        return 1;

    if (core_legs_impl(w, 1, 1, p->core) != 0) return -1;
    if (storage_legs_v3(w, 1, p->stor) != 0) return -1;
    /* HF-10 WP1 (plan §7.3): from the SLASH generation the SYSTEM root is
     * "NDS.SYS.v8" (14 legs) and the proofs compose through it; below it
     * the load is the unchanged generation-6 one (sys_v8 = 0, 12 legs) */
    if (rt->generation >= NODUS_RT_GEN_GOV) {
        /* HF-11: from the GOV generation "NDS.SYS.v9" (16 legs) */
        if (system_legs_v9(w, p->sys) != 0) return -1;
        p->sys_v8 = 1;
        p->sys_v9 = 1;
    } else if (rt->generation >= NODUS_RT_GEN_SLASH) {
        if (system_legs_v8(w, p->sys) != 0) return -1;
        p->sys_v8 = 1;
    } else if (system_legs_v7(w, 1, p->sys) != 0) {
        return -1;
    }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT head, last_upd_hash, typeof(last_upd_hash) "
            "FROM v2_domain_heads ORDER BY domain_id ASC", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    size_t cap = 4;
    p->heads = malloc(cap * sizeof(*p->heads));
    p->luh = malloc(cap * sizeof(*p->luh));
    if (!p->heads || !p->luh) {
        sqlite3_finalize(st);
        nodus_witness_proof_legs_free(p);
        return -1;
    }
    int rc, fail = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (p->n_heads >= cap) {
            size_t nc = cap * 2;
            dna_v2_domain_head_t *nh = realloc(p->heads, nc * sizeof(*nh));
            if (nh) p->heads = nh;
            uint8_t (*nl)[64] = nh ? realloc(p->luh, nc * sizeof(*nl)) : NULL;
            if (nl) p->luh = nl;
            if (!nh || !nl) { fail = 1; break; }
            cap = nc;
        }
        const char *t = (const char *)sqlite3_column_text(st, 2);
        if (sqlite3_column_bytes(st, 0) != DNA_V2_DOMHEAD_ENC_LEN || !t ||
            strcmp(t, "blob") != 0 || sqlite3_column_bytes(st, 1) != 64) {
            fail = 1;
            break;
        }
        head_blob_decode(sqlite3_column_blob(st, 0), &p->heads[p->n_heads]);
        memcpy(p->luh[p->n_heads], sqlite3_column_blob(st, 1), 64);
        p->n_heads++;
    }
    if (!fail && rc != SQLITE_DONE) fail = 1;
    sqlite3_finalize(st);
    if (fail || p->n_heads == 0 ||
        nodus_witness_replay_root(w, p->replay) != 0 ||
        dna_v2_domains_root_v2(p->heads, (const uint8_t (*)[64])p->luh,
                               p->n_heads, p->domains_root) != 0 ||
        dna_v2_global_root_v2(p->domains_root, p->replay, p->global_root)
            != 0) {
        nodus_witness_proof_legs_free(p);
        return -1;
    }
    return 0;
}
