/**
 * @file nodus_witness_ss_restore.c
 * @brief State sync SS-4: the restore verifier and rebuilders. Contract and
 *        step list: nodus_witness_ss_restore.h; plan docs/plans/approved/
 *        2026-12-10-statesync.md §5.4 item 3.
 */

#include "witness/nodus_witness_ss_restore.h"
#include "witness/nodus_witness_ss_catalog.h"
#include "witness/nodus_witness_ss_evm.h"
#include "witness/nodus_witness_ss_fault.h"
#include "witness/nodus_witness_ss_pools.h"
#include "witness/nodus_witness_ss_storage_rebuild.h"
#include "witness/nodus_witness_ss_tables.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_trie.h"
#include "witness/nodus_witness_validator.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"
#include "dnac/cmt_evidence.h"
#include "dnac/cmt_evpool.h"
#include "dnac/cmt_pb.h"
#include "dnac/dnac.h"
#include "dnac/ledger_ids.h"
#include "dnac/ledger_roots_v2.h"
#include "dnac/manifest_wire.h"

#include <inttypes.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_SS_RESTORE"

const char *nsr_err_name(int e) {
    switch (e) {
    case NSR_OK: return "ok";
    case NSR_LOCAL: return "local";
    case NSR_BAD_INPUT: return "bad_input";
    case NSR_ATTENDANCE: return "attendance";
    case NSR_EVIDENCE: return "evidence";
    case NSR_UNSUPPORTED: return "unsupported";
    case NSR_KEYS: return "keys";
    case NSR_DIST: return "dist";
    case NSR_STORAGE: return "storage";
    case NSR_TRIE: return "trie";
    case NSR_HEAD_ROOT: return "head_root";
    case NSR_GLOBAL_ROOT: return "global_root";
    case NSR_GENERATION: return "generation";
    case NSR_STORAGE_CLASS: return "storage_class";
    case NSR_POOLS: return "pools";
    case NSR_EVM: return "evm";
    default: return "?";
    }
}

/* ── the side-section collector (decoder callbacks) ───────────────────── */

void nodus_ss_restore_ctx_init(nodus_ss_restore_ctx_t *c, nodus_witness_t *R,
                               uint64_t S, int64_t min_evidence_height) {
    memset(c, 0, sizeof(*c));
    c->R = R;
    c->S = S;
    c->min_evidence_height = min_evidence_height;
}

/* AD-7 record: a duplicate-vote item bound to a rooted committed hash */
static int on_evidence(void *ud, const uint8_t hash[64], const uint8_t *body,
                       size_t len) {
    nodus_ss_restore_ctx_t *c = ud;
    sqlite3 *db = c->R->db;
    int ret = -1;
    sqlite3_stmt *st = NULL;
    uint8_t arena_buf[1u << 16];
    cmt_pb_arena_t ar = { arena_buf, sizeof(arena_buf), 0 };
    cmt_pb_evidence_t ev;
    cmt_pb_evidence_init(&ev);
    int64_t height = 0;
    uint8_t h[CMT_TMHASH_SIZE];
    uint8_t key[CMT_EVPOOL_DUPKEY_MAX];
    size_t klen = 0;

    /* rooted: the hash is a committed row at or above the window floor */
    if (sqlite3_prepare_v2(db, "SELECT height FROM v2_evidence_committed "
                               "WHERE hash = ?1", -1, &st, NULL) != SQLITE_OK)
        goto out;
    sqlite3_bind_blob(st, 1, hash, 64, SQLITE_STATIC);
    if (sqlite3_step(st) != SQLITE_ROW) { c->evidence_error = NSR_EVIDENCE; goto out; }
    height = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st); st = NULL;
    if (height < c->min_evidence_height) { c->evidence_error = NSR_EVIDENCE; goto out; }

    /* the body hashes to the key and is a duplicate-vote item */
    if (cmt_pb_evidence_unmarshal(body, len, &ev, &ar) != CMT_OK ||
        cmt_evidence_item_validate(&ev) != CMT_OK ||
        cmt_evidence_item_hash(&ev, h) != CMT_OK ||
        memcmp(h, hash, 64) != 0 || !cmt_evpool_dup_key(&ev, key, &klen)) {
        c->evidence_error = NSR_EVIDENCE;
        goto out;
    }
    int64_t eh = 0;
    if (cmt_evidence_item_height(&ev, &eh) != CMT_OK || eh != height) {
        c->evidence_error = NSR_EVIDENCE;
        goto out;
    }
    if (sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO v2_evidence_dupkey "
                               "(height, semkey) VALUES (?1, ?2)", -1, &st,
                           NULL) != SQLITE_OK) goto out;
    sqlite3_bind_int64(st, 1, height);
    sqlite3_bind_blob(st, 2, key, (int)klen, SQLITE_STATIC);
    if (sqlite3_step(st) != SQLITE_DONE) goto out;
    sqlite3_finalize(st); st = NULL;
    /* v2_evidence_body_cache exists from database open (no DDL here) */
    if (sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO v2_evidence_body_cache "
                               "(hash, height, bytes) VALUES (?1, ?2, ?3)", -1,
                           &st, NULL) != SQLITE_OK) goto out;
    sqlite3_bind_blob(st, 1, hash, 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, height);
    sqlite3_bind_blob(st, 3, body, (int)len, SQLITE_STATIC);
    if (sqlite3_step(st) != SQLITE_DONE) goto out;
    c->n_evidence++;
    ret = 0;
out:
    if (st) sqlite3_finalize(st);
    return ret;
}

/* AD-9 record whose root the decoder verified: written as id-only
 * v2_blocks rows (plan §5.4 item 4; prev_block_id = the id of h - 1, the
 * first height's linkage is zero). The decoder hands the segments over in
 * strictly ascending k; the first row of segment k >= 2 links to the last id
 * of segment k - 1, kept in the context. A stream whose segment is not the
 * direct successor of the previous one (or does not start at k = 1) has no
 * id for h - 1 and is refused: AD-9 carries EVERY published segment. */
static int on_segment(void *ud, uint64_t k, const uint8_t *ids, size_t n) {
    nodus_ss_restore_ctx_t *c = ud;
    sqlite3_stmt *st = NULL;
    static const uint8_t zero64[64] = { 0 };
    const uint64_t first = (k - 1) * (uint64_t)n + 1;
    if (k == 0 || n == 0 || c->seg_prev_k != k - 1) {
        QGP_LOG_ERROR(LOG_TAG, "AD-9 segment %" PRIu64 " does not follow "
                      "segment %" PRIu64 ": no id for the height before it",
                      k, c->seg_prev_k);
        return -1;
    }
    const uint8_t *prev0 = k == 1 ? zero64 : c->seg_last_id;
    if (sqlite3_prepare_v2(c->R->db,
            "INSERT OR REPLACE INTO v2_blocks (global_height, block_id, "
            "prev_block_id, epoch, tx_root, domain_updates_root, "
            "domains_root, global_root, vset_hash, tx_count) VALUES "
            "(?1, ?2, ?3, ?4, zeroblob(64), zeroblob(64), zeroblob(64), "
            "zeroblob(64), zeroblob(64), 0)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int ret = 0;
    for (size_t i = 0; i < n && ret == 0; i++) {
        const uint64_t h = first + i;
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
        sqlite3_bind_blob(st, 2, ids + i * 64, 64, SQLITE_STATIC);
        sqlite3_bind_blob(st, 3, i ? ids + (i - 1) * 64 : prev0, 64,
                          SQLITE_STATIC);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)(h / DNAC_EPOCH_LENGTH));
                                        /* nodus_v2_epoch_for_height */
        if (sqlite3_step(st) != SQLITE_DONE) ret = -1;
    }
    sqlite3_finalize(st);
    if (ret == 0) {
        c->n_segments++;
        c->seg_prev_k = k;
        memcpy(c->seg_last_id, ids + (n - 1) * 64, 64);
    }
    return ret;
}

nss_dec_host_t nodus_ss_restore_dec_host(nodus_ss_restore_ctx_t *c) {
    nss_dec_host_t h = { c, on_evidence, on_segment };
    return h;
}

/* ── the snapshot-origin record (AD-8) ───────────────────────────────── */

int nodus_ss_origin_write(sqlite3 *db, uint64_t S,
                          const uint8_t snapshot_hash[64],
                          const uint8_t app_hash[64]) {
    uint8_t v[NSS_ORIGIN_VALUE_LEN];
    for (int i = 0; i < 8; i++) v[i] = (uint8_t)(S >> (8 * (7 - i)));
    memcpy(v + 8, snapshot_hash, 64);
    memcpy(v + 72, app_hash, 64);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO cmt_state (key, value) "
                               "VALUES (?1, ?2)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, NSS_ORIGIN_KEY, 8, SQLITE_STATIC);
    sqlite3_bind_blob(st, 2, v, sizeof(v), SQLITE_STATIC);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

int nodus_ss_origin_read(sqlite3 *db, uint64_t *S, uint8_t snapshot_hash[64],
                         uint8_t app_hash[64]) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT value FROM cmt_state WHERE key = ?1",
                           -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_blob(st, 1, NSS_ORIGIN_KEY, 8, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    int ret = -1;
    if (rc == SQLITE_DONE) {
        ret = 1;
    } else if (rc == SQLITE_ROW &&
               sqlite3_column_bytes(st, 0) == NSS_ORIGIN_VALUE_LEN) {
        const uint8_t *v = sqlite3_column_blob(st, 0);
        uint64_t s = 0;
        for (int i = 0; i < 8; i++) s = (s << 8) | v[i];
        if (S) *S = s;
        if (snapshot_hash) memcpy(snapshot_hash, v + 8, 64);
        if (app_hash) memcpy(app_hash, v + 72, 64);
        ret = 0;
    }
    sqlite3_finalize(st);
    return ret;
}

int nodus_ss_origin_present(sqlite3 *db) {
    return nodus_ss_origin_read(db, NULL, NULL, NULL) == 0 ? 1 : 0;
}

/* ── small SQL helpers ───────────────────────────────────────────────── */

static int exec(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "SQL failed: %s", err ? err : "?");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static int set_detail(nodus_ss_restore_report_t *rep, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
#include <stdarg.h>
static int set_detail(nodus_ss_restore_report_t *rep, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (rep) vsnprintf(rep->detail, sizeof(rep->detail), fmt, ap);
    va_end(ap);
    return 0;
}

/* ── step a: derived columns ─────────────────────────────────────────── */

static int step_derived(sqlite3 *db) {
    sqlite3_stmt *sel = NULL, *upd = NULL;
    int ret = -1;
    /* validator_set_snapshots.active_count = the blob header's u16 at 8..9
     * (nodus_witness_vset.c:177-181) */
    if (sqlite3_prepare_v2(db, "SELECT epoch_start, snapshot_blob FROM "
                               "validator_set_snapshots", -1, &sel, NULL)
            != SQLITE_OK ||
        sqlite3_prepare_v2(db, "UPDATE validator_set_snapshots SET "
                               "active_count = ?2 WHERE epoch_start = ?1", -1,
                           &upd, NULL) != SQLITE_OK) goto out;
    int rc;
    while ((rc = sqlite3_step(sel)) == SQLITE_ROW) {
        const uint8_t *b = sqlite3_column_blob(sel, 1);
        int n = sqlite3_column_bytes(sel, 1);
        if (!b || n < 10) goto out;
        sqlite3_reset(upd);
        sqlite3_bind_int64(upd, 1, sqlite3_column_int64(sel, 0));
        sqlite3_bind_int(upd, 2, (int)(((unsigned)b[8] << 8) | b[9]));
        if (sqlite3_step(upd) != SQLITE_DONE) goto out;
    }
    if (rc != SQLITE_DONE) goto out;
    sqlite3_finalize(sel); sel = NULL;
    sqlite3_finalize(upd); upd = NULL;

    /* v2_domain_heads.domain_height / last_updated_global = the head's own
     * fields (89-byte head: domain_id u32, root 64, height u64 at 68,
     * last_updated u64 at 76) */
    if (sqlite3_prepare_v2(db, "SELECT domain_id, head FROM v2_domain_heads",
                           -1, &sel, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, "UPDATE v2_domain_heads SET domain_height = "
                               "?2, last_updated_global = ?3 WHERE "
                               "domain_id = ?1", -1, &upd, NULL) != SQLITE_OK)
        goto out;
    while ((rc = sqlite3_step(sel)) == SQLITE_ROW) {
        const uint8_t *hd = sqlite3_column_blob(sel, 1);
        if (!hd || sqlite3_column_bytes(sel, 1) != DNA_V2_DOMHEAD_ENC_LEN)
            goto out;
        uint64_t dh = 0, lu = 0;
        for (int i = 0; i < 8; i++) { dh = (dh << 8) | hd[68 + i];
                                      lu = (lu << 8) | hd[76 + i]; }
        sqlite3_reset(upd);
        sqlite3_bind_int64(upd, 1, sqlite3_column_int64(sel, 0));
        sqlite3_bind_int64(upd, 2, (sqlite3_int64)dh);
        sqlite3_bind_int64(upd, 3, (sqlite3_int64)lu);
        if (sqlite3_step(upd) != SQLITE_DONE) goto out;
    }
    if (rc != SQLITE_DONE) goto out;
    ret = 0;
out:
    if (sel) sqlite3_finalize(sel);
    if (upd) sqlite3_finalize(upd);
    return ret;
}

/* ── step b: attendance ───────────────────────────────────────────────── */

static int step_attendance(nodus_witness_t *R, uint64_t S,
                           nodus_ss_restore_report_t *rep) {
    sqlite3 *db = R->db;
    sqlite3_stmt *st = NULL;
    dna_v2_attendance_row_t *rows = NULL;
    size_t n = 0, cap = 0;
    int ret = NSR_LOCAL;
    if (sqlite3_prepare_v2(db, "SELECT voter_id, signed_count, "
            "last_signed_height FROM v2_attendance ORDER BY voter_id ASC", -1,
            &st, NULL) != SQLITE_OK) goto out;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 16;
            dna_v2_attendance_row_t *g = realloc(rows, nc * sizeof(*g));
            if (!g) goto out;
            rows = g; cap = nc;
        }
        if (sqlite3_column_bytes(st, 0) != 32) goto out;
        memcpy(rows[n].voter_id, sqlite3_column_blob(st, 0), 32);
        rows[n].signed_count = (uint64_t)sqlite3_column_int64(st, 1);
        rows[n].last_signed_height = (uint64_t)sqlite3_column_int64(st, 2);
        n++;
    }
    if (rc != SQLITE_DONE) goto out;
    sqlite3_finalize(st); st = NULL;

    uint8_t dig[64];
    if (dna_v2_attendance_digest(S - DNAC_EPOCH_LENGTH, rows, n, dig) != 0)
        goto out;
    uint8_t want[64];
    if (sqlite3_prepare_v2(db, "SELECT digest FROM v2_attendance_epoch "
                               "WHERE epoch_start = ?1", -1, &st, NULL)
        != SQLITE_OK) goto out;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)(S - DNAC_EPOCH_LENGTH));
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW || sqlite3_column_bytes(st, 0) != 64) {
        set_detail(rep, "no v2_attendance_epoch row for %llu",
                   (unsigned long long)(S - DNAC_EPOCH_LENGTH));
        ret = NSR_ATTENDANCE;
        goto out;
    }
    memcpy(want, sqlite3_column_blob(st, 0), 64);
    sqlite3_finalize(st); st = NULL;
    if (memcmp(dig, want, 64) != 0) {
        set_detail(rep, "pre-reset attendance digest differs from the "
                   "rooted v2_attendance_epoch(%llu)",
                   (unsigned long long)(S - DNAC_EPOCH_LENGTH));
        ret = NSR_ATTENDANCE;
        goto out;
    }
    /* keep the pre-reset rows (this node can then serve the snapshot at S),
     * then apply the boundary's reset (v2_attendance_prereset exists from
     * database open: no DDL here) */
    if (exec(db, "DELETE FROM v2_attendance_prereset") != 0) goto out;
    {
        sqlite3_stmt *ins = NULL;
        if (sqlite3_prepare_v2(db, "INSERT INTO v2_attendance_prereset "
                "(voter_id, signed_count, last_signed_height, "
                "boundary_height) SELECT voter_id, signed_count, "
                "last_signed_height, ?1 FROM v2_attendance", -1, &ins, NULL)
            != SQLITE_OK) goto out;
        sqlite3_bind_int64(ins, 1, (sqlite3_int64)S);
        int ir = sqlite3_step(ins);
        sqlite3_finalize(ins);
        if (ir != SQLITE_DONE) goto out;
    }
    if (exec(db, "UPDATE v2_attendance SET signed_count = 0 "
                 "WHERE signed_count > 0") != 0) goto out;
    ret = NSR_OK;
out:
    if (st) sqlite3_finalize(st);
    free(rows);
    return ret;
}

/* ── step d: consensus keys, distribution state ───────────────────────── */

static int keys_visit(const nodus_v2_validator_row_t *row, void *ud) {
    sqlite3_stmt *ins = ud;
    uint8_t kh[64];
    if (qgp_sha3_512(row->rec.pubkey, DNAC_PUBKEY_SIZE, kh) != 0) return -1;
    sqlite3_reset(ins);
    sqlite3_bind_blob(ins, 1, kh, 64, SQLITE_TRANSIENT);
    sqlite3_bind_blob(ins, 2, row->validator_id, NODUS_V2_VALIDATOR_ID_LEN,
                      SQLITE_TRANSIENT);
    sqlite3_bind_int(ins, 3, (int)NODUS_V2_KEY_ROLE_ACTIVE);
    return sqlite3_step(ins) == SQLITE_DONE ? 0 : -1;
}

static int step_keys(nodus_witness_t *R) {
    sqlite3_stmt *ins = NULL;
    if (exec(R->db, "DELETE FROM v2_consensus_keys") != 0) return NSR_LOCAL;
    if (sqlite3_prepare_v2(R->db, "INSERT INTO v2_consensus_keys "
            "(consensus_pk_hash, validator_id, role) VALUES (?1, ?2, ?3)", -1,
            &ins, NULL) != SQLITE_OK) return NSR_LOCAL;
    int rc = nodus_validator_v2_scan(R, keys_visit, ins);
    sqlite3_finalize(ins);
    if (rc != 0) return NSR_KEYS;
    size_t diff = 1;
    if (nodus_witness_v2_keyres_diff(R, &diff) != 0 || diff != 0)
        return NSR_KEYS;
    return NSR_OK;
}

static int step_dist(sqlite3 *db) {
    sqlite3_stmt *ms = NULL, *cl = NULL, *ins = NULL;
    int ret = NSR_LOCAL;
    if (exec(db, "DELETE FROM v2_dist_state") != 0) return NSR_LOCAL;
    if (sqlite3_prepare_v2(db, "SELECT manifest_hash, manifest FROM "
                               "v2_manifests ORDER BY manifest_hash", -1, &ms,
                           NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, "SELECT COUNT(*), COALESCE(SUM(amount), 0), "
                               "MIN(amount) FROM v2_claims_spent WHERE "
                               "manifest_hash = ?1", -1, &cl, NULL)
            != SQLITE_OK ||
        sqlite3_prepare_v2(db, "INSERT INTO v2_dist_state (manifest_hash, "
                               "target_domain_id, target_asset_ref, "
                               "remaining) VALUES (?1, ?2, ?3, ?4)", -1, &ins,
                           NULL) != SQLITE_OK) goto out;
    int rc;
    while ((rc = sqlite3_step(ms)) == SQLITE_ROW) {
        const uint8_t *mh = sqlite3_column_blob(ms, 0);
        const uint8_t *mb = sqlite3_column_blob(ms, 1);
        int ml = sqlite3_column_bytes(ms, 1);
        dna_gman_t *m = calloc(1, sizeof(*m));
        if (!m) goto out;
        uint8_t h2[64];
        if (!mh || sqlite3_column_bytes(ms, 0) != 64 || !mb ||
            dna_gman_decode(mb, (size_t)ml, m) != 0 ||
            dna_gman_hash(m, h2) != 0 || memcmp(h2, mh, 64) != 0) {
            free(m); ret = NSR_DIST; goto out;
        }
        if (m->dist_present == 1) {
            sqlite3_reset(cl);
            sqlite3_bind_blob(cl, 1, mh, 64, SQLITE_STATIC);
            if (sqlite3_step(cl) != SQLITE_ROW) { free(m); goto out; }
            int64_t sum = sqlite3_column_int64(cl, 1);
            if (sum < 0 || (uint64_t)sum > m->total_claimable) {
                free(m); ret = NSR_DIST; goto out;
            }
            sqlite3_reset(ins);
            sqlite3_bind_blob(ins, 1, mh, 64, SQLITE_STATIC);
            sqlite3_bind_int64(ins, 2, (sqlite3_int64)m->target_domain_id);
            sqlite3_bind_blob(ins, 3, m->target_asset_ref,
                              (int)m->target_asset_len, SQLITE_STATIC);
            sqlite3_bind_int64(ins, 4,
                (sqlite3_int64)(m->total_claimable - (uint64_t)sum));
            if (sqlite3_step(ins) != SQLITE_DONE) { free(m); goto out; }
        }
        free(m);
    }
    if (rc != SQLITE_DONE) goto out;
    ret = NSR_OK;
out:
    if (ms) sqlite3_finalize(ms);
    if (cl) sqlite3_finalize(cl);
    if (ins) sqlite3_finalize(ins);
    return ret;
}

/* ── steps f, g: domain roots and the GLOBAL root ─────────────────────── */

static int step_roots(nodus_witness_t *R, const uint8_t trusted[64],
                      nodus_ss_restore_report_t *rep) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(R->db, "SELECT domain_id, head, last_upd_hash, "
            "typeof(last_upd_hash) FROM v2_domain_heads ORDER BY domain_id "
            "ASC", -1, &st, NULL) != SQLITE_OK) return NSR_LOCAL;
    dna_v2_domain_head_t heads[32];
    uint8_t luh[32][64];
    size_t n = 0;
    int ret = NSR_LOCAL, rc;
    const nodus_domain_runtime_t *sysrt = NULL;
    int roots_v2 = nodus_witness_v2_runtime_for(R, DNA_DOMAIN_SYSTEM, 0,
                                                &sysrt) == 0 && sysrt &&
                   sysrt->generation >= NODUS_RT_GEN_ROOTS;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (n >= 32 || sqlite3_column_bytes(st, 1) != DNA_V2_DOMHEAD_ENC_LEN)
            goto out;
        const uint8_t *hd = sqlite3_column_blob(st, 1);
        memset(&heads[n], 0, sizeof(heads[n]));
        heads[n].domain_id = ((uint32_t)hd[0] << 24) | ((uint32_t)hd[1] << 16) |
                             ((uint32_t)hd[2] << 8) | hd[3];
        memcpy(heads[n].domain_state_root, hd + 4, 64);
        for (int i = 0; i < 8; i++) {
            heads[n].domain_height = (heads[n].domain_height << 8) | hd[68 + i];
            heads[n].last_updated_global_height =
                (heads[n].last_updated_global_height << 8) | hd[76 + i];
        }
        heads[n].ruleset_version = ((uint32_t)hd[84] << 24) |
            ((uint32_t)hd[85] << 16) | ((uint32_t)hd[86] << 8) | hd[87];
        heads[n].status = hd[88];
        if (roots_v2) {
            const char *t = (const char *)sqlite3_column_text(st, 3);
            if (!t || strcmp(t, "blob") != 0 ||
                sqlite3_column_bytes(st, 2) != 64) goto out;
            memcpy(luh[n], sqlite3_column_blob(st, 2), 64);
        }
        /* f: the stored root against the runtime's recomputation */
        const nodus_domain_runtime_t *rt = NULL;
        uint8_t rec[64];
        if (nodus_witness_v2_runtime_for(R, heads[n].domain_id, 0, &rt) != 0 ||
            !rt || !rt->state_root || rt->state_root(rt, R, rec) != 0) {
            set_detail(rep, "domain %u: no runtime to recompute its root",
                       (unsigned)heads[n].domain_id);
            ret = NSR_HEAD_ROOT;
            goto out;
        }
        if (memcmp(rec, heads[n].domain_state_root, 64) != 0) {
            set_detail(rep, "domain %u: the stored head root differs from "
                       "the root recomputed from the tables",
                       (unsigned)heads[n].domain_id);
            ret = NSR_HEAD_ROOT;
            goto out;
        }
        n++;
    }
    if (rc != SQLITE_DONE || n == 0) goto out;
    uint8_t dom[64], glob[64];
    if (nodus_witness_global_compose(R, roots_v2, heads,
            (const uint8_t (*)[64])luh, n, dom, glob) != 0) goto out;
    memcpy(rep->global_root, glob, 64);
    if (memcmp(glob, trusted, 64) != 0) {
        set_detail(rep, "the composed GLOBAL root differs from the trusted "
                   "AppHash of header S+1");
        ret = NSR_GLOBAL_ROOT;
        goto out;
    }
    ret = NSR_OK;
out:
    sqlite3_finalize(st);
    return ret;
}

/* ── step h: the storage-class re-check (plan §5.4.2) ────────────────── */

int nodus_ss_restore_storage_check(nodus_witness_t *R, char *detail,
                                   size_t detail_cap) {
    if (!R || !R->db) return NSR_LOCAL;
    for (size_t ti = 0; ti < nss_stream_table_count(); ti++) {
        const char *tn = nss_stream_table_name(ti);
        const nodus_ss_table_t *t = tn ? nodus_ss_catalog_find(tn) : NULL;
        if (!t) return NSR_LOCAL;
        for (size_t ci = 0; ci < t->ncols; ci++) {
            const nodus_ss_col_t *c = &t->cols[ci];
            if (!nodus_ss_role_is_streamed(c->role)) continue;
            const char *want = c->storage == NSS_ST_INTEGER ? "integer"
                             : c->storage == NSS_ST_BLOB ? "blob"
                             : c->storage == NSS_ST_TEXT ? "text" : NULL;
            if (!want) return NSR_LOCAL;
            char sql[640];
            int n = snprintf(sql, sizeof(sql),
                "SELECT COUNT(*) FROM %s WHERE typeof(%s) NOT IN ('%s'%s)",
                t->name, c->name, want, c->nullable ? ",'null'" : "");
            if (n <= 0 || (size_t)n >= sizeof(sql)) return NSR_LOCAL;
            if (c->storage != NSS_ST_INTEGER &&
                (c->len_kind == NSS_LEN_EXACT || c->len_kind == NSS_LEN_MAX) &&
                c->len != NSS_LEN_PENDING_SS0) {
                n += snprintf(sql + n, sizeof(sql) - (size_t)n,
                    " OR (typeof(%s) IN ('blob','text') AND "
                    "length(CAST(%s AS BLOB)) %s %u)", c->name, c->name,
                    c->len_kind == NSS_LEN_EXACT ? "<>" : ">",
                    (unsigned)c->len);
                if ((size_t)n >= sizeof(sql)) return NSR_LOCAL;
            }
            sqlite3_stmt *st = NULL;
            if (sqlite3_prepare_v2(R->db, sql, -1, &st, NULL) != SQLITE_OK)
                return NSR_LOCAL;
            int rc = sqlite3_step(st);
            int64_t bad = rc == SQLITE_ROW ? sqlite3_column_int64(st, 0) : -1;
            sqlite3_finalize(st);
            if (bad < 0) return NSR_LOCAL;
            if (bad > 0) {
                if (detail && detail_cap)
                    snprintf(detail, detail_cap, "%s.%s: %lld stored value(s) "
                             "break the catalog storage class / length",
                             t->name, c->name, (long long)bad);
                return NSR_STORAGE_CLASS;
            }
        }
    }
    return NSR_OK;
}

/* ── the keyed-trie step (step 5) ────────────────────────────────────── */

int nodus_ss_restore_build_tries(nodus_witness_t *R, uint32_t gen) {
    if (nodus_witness_v2_trie_build_all(R) != 0 ||
        nodus_witness_v2_trie_set_capture(R, 1) != 0 ||
        nodus_witness_v2_trie_g7_edge(R) != 0 ||
        (gen >= NODUS_RT_GEN_GOV && nodus_witness_v2_trie_g8_edge(R) != 0))
        return -1;
    return 0;
}

/* ── the whole sequence ──────────────────────────────────────────────── */

int nodus_ss_restore_finish(nodus_ss_restore_ctx_t *c,
                            const uint8_t trusted_app_hash[64],
                            nodus_ss_restore_report_t *rep) {
    nodus_witness_t *R = c ? c->R : NULL;
    nodus_ss_restore_report_t local;
    if (!rep) rep = &local;
    memset(rep, 0, sizeof(*rep));
    if (!R || !R->db || !trusted_app_hash) return NSR_BAD_INPUT;
    const uint64_t E = DNAC_EPOCH_LENGTH;
    if (c->S == 0 || c->S % E != 0 || c->S < 3 * E) {
        set_detail(rep, "S %llu is not a multiple of E at or above 3E",
                   (unsigned long long)c->S);
        return NSR_BAD_INPUT;
    }
    if (c->evidence_error) {
        set_detail(rep, "an evidence body failed its checks");
        return NSR_EVIDENCE;
    }
    if (exec(R->db, "BEGIN IMMEDIATE") != 0) return NSR_LOCAL;
    int r;
    uint32_t gen = 0;

    rep->step = 1;
    if (step_derived(R->db) != 0) { r = NSR_LOCAL; goto fail; }
    if (nodus_witness_v2_key_generation(R, &gen) != 0) {
        r = NSR_GENERATION; goto fail;
    }
    rep->generation = (int)gen;
    if (gen < NODUS_RT_GEN_SLASH) {
        set_detail(rep, "generation %u is below 7: not a snapshot "
                   "generation", (unsigned)gen);
        r = NSR_GENERATION; goto fail;
    }
    rep->step = 2;
    if ((r = step_attendance(R, c->S, rep)) != NSR_OK) goto fail;

    rep->step = 4;
    if ((r = step_keys(R)) != NSR_OK) goto fail;
    if ((r = step_dist(R->db)) != NSR_OK) goto fail;
    if (nodus_witness_db_ss_reseed_totals(R) != 0) { r = NSR_LOCAL; goto fail; }
    {   /* pool note tree rebuilt from the rows, nullifier logs replayed */
        int pr = nodus_ss_pools_verify(R, rep->detail, sizeof(rep->detail));
        if (pr != 0) { r = pr > 0 ? NSR_POOLS : NSR_LOCAL; goto fail; }
    }
    NSS_FAULT_POINT("restore.rebuild");              /* hit 1: after pools */
    {   /* EVM tries and code rebuilt from the flat rows, roots recomputed */
        int er = nodus_ss_evm_rebuild(R, rep->detail, sizeof(rep->detail));
        if (er != 0) { r = er > 0 ? NSR_EVM : NSR_LOCAL; goto fail; }
    }
    NSS_FAULT_POINT("restore.rebuild");              /* hit 2: after evm */
    if (nodus_witness_ss_storage_rebuild(R, c->S) != 0) {
        set_detail(rep, "the storage-assignment rebuild refused S");
        r = NSR_STORAGE; goto fail;
    }
    NSS_FAULT_POINT("restore.rebuild");              /* hit 3: after storage */

    rep->step = 5;
    if (nodus_ss_restore_build_tries(R, gen) != 0) {
        set_detail(rep, "a keyed-trie build or capture-gate step refused");
        r = NSR_TRIE; goto fail;
    }
    NSS_FAULT_POINT("restore.rebuild");              /* hit 4: after the tries */

    rep->step = 6;
    if ((r = step_roots(R, trusted_app_hash, rep)) != NSR_OK) goto fail;

    /* h: the stored storage classes once more, BEFORE adoption (plan
     * §5.4.2): the roots above do not bind them */
    if ((r = nodus_ss_restore_storage_check(R, rep->detail,
                                            sizeof(rep->detail))) != NSR_OK)
        goto fail;

    if (exec(R->db, "COMMIT") != 0) { r = NSR_LOCAL; goto fail; }
    rep->step = 7;
    return NSR_OK;
fail:
    exec(R->db, "ROLLBACK");
    return r;
}
