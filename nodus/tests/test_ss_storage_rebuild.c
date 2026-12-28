/**
 * @file nodus/tests/test_ss_storage_rebuild.c
 * @brief State sync plan row T-SA (docs/plans/approved/2026-12-10-
 *        statesync.md §3.3 PO-1, §5.4 item d, §6 row T-SA): the storage-
 *        assignment family rebuilt by nodus_witness_ss_storage_rebuild
 *        from rooted inputs equals the family of a node that replayed
 *        every boundary.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  Two scratch S20 chain databases. The REPLAY chain is driven boundary by
 *  boundary through the real generation-6 path (the edge's storage
 *  transition, then nodus_witness_storage_prune + nodus_witness_storage_
 *  freeze_gen6 at each boundary, as nodus_witness_storage_boundary_apply
 *  orders them) with 10 members, R = 4, one segment published at each
 *  boundary. The TARGET chain gets ONLY the rooted inputs a snapshot
 *  carries (chain_config_history, v2_storage_segments, v2_storage_sets and
 *  v2_storage_set_members of S-2E, S-E, S) and then
 *  nodus_witness_ss_storage_rebuild(S). At EVERY boundary S >= B1 + 2E the
 *  two chains are dumped and compared byte for byte over:
 *   (i)   the current rows (to_h IS NULL): (k, node_fp, score);
 *   (ii)  v2_storage_held;
 *   (iii) v2_storage_assign_basis and v2_storage_assign_state;
 *   (iv)  v2_storage_member_epoch of the epochs S-E and S;
 *   (v)   nodus_witness_storage_holders_at(k, root, X) for every segment
 *         and X in {S-2E, S-E, S};
 *   (vi)  nodus_witness_storage_member_ks(H, m) for every fixture member
 *         and H in {S-E, S}.
 *  The history contains, singly then together: a member arrival (E7, E12),
 *  a departure (E8, E12), an eligibility change through fail_streak
 *  (E9 crossing out, E11 recovery, E13 crossing out), a limit that differs
 *  between the boundaries of one window (param 28: none, 24 at E12, out of
 *  range at E13, 24 at E14, so the first boundary under the new rule stands at
 *  S, S-E and S-2E in turn) and a copy-count
 *  change (E10 4 -> 6, E12 6 -> 5; E = DNAC_EPOCH_LENGTH). The final S
 *  (13E) has all four inside its last two epochs (S-E: arrival +
 *  departure + copy-count change; S: a crossing at an unchanged copy
 *  count: the member stays in set(S), so its lost segments count as ended
 *  and a replacement takes each, giving held_union > held and n_new > 0
 *  at S), with segments published at S-E and S. A guard asserts the
 *  replay side ENDED or INSERTED rows at each event boundary, so the comparison is not over an unchanged assignment.
 *  Positive controls (same comparator): one byte of one current-row score
 *  flipped in the rebuilt chain, then one n_new incremented, are each
 *  detected; restoring the byte makes the dumps equal again.
 *  Negative checks: a second rebuild into the filled target and a rebuild
 *  at a height before B1 + 2E return -1 and leave the target unchanged.
 *
 * ── WHAT IT DOES NOT COVER (and why) ────────────────────────────────────
 *  - from_h of CURRENT rows: a replaying node keeps the original insert
 *    height (possibly before S-2E); the plan's PROPOSAL writes the first
 *    window boundary. Equality is therefore asserted on answers (v, vi)
 *    and on (k, node_fp, score), never on from_h (PO-1 "Ended rows and
 *    from_h", plan line 310-319).
 *  - member_ks(H = S-2E) reads the rows at S-3E, outside the window whose
 *    set is already pruned; it is not asserted (open item).
 *  - member_epoch(S-2E) exists on a replaying node and is not rebuilt
 *    (plan item (iv) lists S-E and S only); it is not compared.
 *  - The fixture applies no block: no settlement, no real reports.
 *    fail_streak is seeded by a registry UPDATE (as test_storage_hrw_
 *    runtime does); the edge's generation-5 history is the planted sets
 *    3E..5E. The transition boundary B1 (6E) is never a snapshot height.
 *
 * ── FLAGS ───────────────────────────────────────────────────────────────
 *  register_witness_test (NODUS_WITNESS_INTERNAL_API), only where the EVM
 *  runtime is (generation-6 tables). Epoch-length agnostic: boundaries are
 *  multiples of DNAC_EPOCH_LENGTH, nothing needs a short-epoch build. No
 *  environment. Leaves /tmp/test_ss_storage_rebuild_XXXXXX and per-S
 *  target directories (removed at exit).
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ─────────────────────────────────────
 *  - The rebuild and the replay both call dna_v2_segment_holders_hrw and
 *    dna_v2_segment_score (required: one function); an error in that
 *    shared function would be invisible here (pinned elsewhere by
 *    test_hf9_kat). The independent part is the induction: the replay
 *    reaches its rows through the join rule and stored scores, the
 *    rebuild through full scoring only.
 *  - A dump with no rows would compare equal: the test asserts the dump
 *    holds current rows, held rows and member_epoch rows, and the event
 *    guards above.
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_ss_storage_rebuild.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_storage.h"
#include "nodus/nodus_chain_config.h"

#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"
#include "crypto/hash/qgp_sha3.h"

#include <dirent.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, \
                __LINE__, (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static int g_checks = 0;
static char g_ctx[96] = "(setup)";

#define E_LEN  ((uint64_t)DNAC_EPOCH_LENGTH)
#define NMEM   12u
#define NSEG   16u
#define RMAX   DNA_V2_STORAGE_HOLDERS_CAP

static nodus_witness_t *g_w;
static char g_dir[128];
static uint8_t g_pk[NMEM][DNAC_PUBKEY_SIZE];
static uint8_t g_fp[NMEM][64];
static unsigned g_nseg;

/* chain_config_history rows written to the replay chain, copied to every
 * target (the rooted param history a snapshot carries) */
typedef struct { unsigned param; uint64_t value, effective, nonce; } cc_t;
static cc_t g_cc[8];
static unsigned g_ncc;

static void rmrf(const char *path) {
    DIR *d = opendir(path);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            char c[512];
            snprintf(c, sizeof(c), "%s/%s", path, e->d_name);
            struct stat st;
            if (lstat(c, &st) == 0) {
                if (S_ISDIR(st.st_mode)) rmrf(c); else (void)unlink(c);
            }
        }
        closedir(d);
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int sqlx(nodus_witness_t *w, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(w->db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s [%s]\n", err ? err : "?", sql);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static int cc_put(nodus_witness_t *w, const cc_t *c) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO chain_config_history (param_id, new_value, "
            "effective_block, commit_block, tx_hash, proposal_nonce, "
            "created_at_unix) VALUES (?1, ?2, ?3, 0, zeroblob(64), ?4, 0)",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)c->param);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)c->value);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)c->effective);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)c->nonce);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    w->chain_config_cache_warm = false;
    return rc == SQLITE_DONE ? 0 : -1;
}

static int cc_row(unsigned param, uint64_t value, uint64_t effective,
                  uint64_t nonce) {
    if (g_ncc >= sizeof(g_cc) / sizeof(g_cc[0])) return -1;
    g_cc[g_ncc] = (cc_t){ param, value, effective, nonce };
    return cc_put(g_w, &g_cc[g_ncc++]);
}

static int reg_put(unsigned i, int status, unsigned fs) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db,
            "UPDATE v2_storage_nodes SET status = ?3, exit_height = ?4, "
            "fail_streak = ?5 WHERE node_fp = ?1", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, g_fp[i], 64, SQLITE_STATIC);
    sqlite3_bind_int(st, 3, status);
    sqlite3_bind_int(st, 4, status == 1 ? 0 : 1);
    sqlite3_bind_int(st, 5, (int)fs);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    if (sqlite3_changes(g_w->db) == 1) return 0;
    st = NULL;
    if (sqlite3_prepare_v2(g_w->db,
            "INSERT INTO v2_storage_nodes (node_fp, node_pk, payee_fp, "
            "bond, status, registered_height, exit_height, fail_streak, "
            "grace_until) VALUES (?1, ?2, zeroblob(64), 1000, ?3, 1, ?4, "
            "?5, 0)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, g_fp[i], 64, SQLITE_STATIC);
    sqlite3_bind_blob(st, 2, g_pk[i], DNAC_PUBKEY_SIZE, SQLITE_STATIC);
    sqlite3_bind_int(st, 3, status);
    sqlite3_bind_int(st, 4, status == 1 ? 0 : 1);
    sqlite3_bind_int(st, 5, (int)fs);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static void seg_root(unsigned k, uint8_t out[64]) {
    uint8_t pre[16] = "ss-po1-seg.....";
    pre[12] = (uint8_t)k;
    qgp_sha3_512(pre, sizeof(pre), out);
}

static int seg_put(unsigned k, uint64_t pub) {
    uint8_t r[64];
    seg_root(k, r);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_segments (k, "
                           "root, published_height) VALUES (?1, ?2, ?3)",
                           -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int(st, 1, (int)k);
    sqlite3_bind_blob(st, 2, r, 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)pub);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    g_nseg = k;
    return rc == SQLITE_DONE ? 0 : -1;
}

static void sort_fps(uint8_t (*l)[64], size_t n) {
    for (size_t i = 1; i < n; i++)
        for (size_t j = i; j > 0 && memcmp(l[j - 1], l[j], 64) > 0; j--) {
            uint8_t t[64];
            memcpy(t, l[j], 64);
            memcpy(l[j], l[j - 1], 64);
            memcpy(l[j - 1], t, 64);
        }
}

/* the generation-5 history (sets 3E..5E): members 0..count-1, fail 0 */
static int plant_set(uint64_t H, unsigned count) {
    uint8_t fps[NMEM][64];
    for (unsigned i = 0; i < count; i++) memcpy(fps[i], g_fp[i], 64);
    sort_fps(fps, count);
    uint8_t sh[64];
    if (dna_v2_storage_set_hash(H, (const uint8_t (*)[64])fps, count, sh))
        return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_sets "
            "(epoch_start, set_hash, member_count) VALUES (?1, ?2, ?3)", -1,
            &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
    sqlite3_bind_blob(st, 2, sh, 64, SQLITE_STATIC);
    sqlite3_bind_int(st, 3, (int)count);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    for (unsigned i = 0; i < count; i++) {
        st = NULL;
        if (sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_set_members "
                "(epoch_start, node_fp, fail_streak, grace_until) VALUES "
                "(?1, ?2, 0, 0)", -1, &st, NULL) != SQLITE_OK)
            return -1;
        sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
        sqlite3_bind_blob(st, 2, fps[i], 64, SQLITE_STATIC);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return -1;
    }
    return 0;
}

/* One boundary on the replay chain, in the order of nodus_witness_storage_
 * boundary_apply: prune (so the chain holds only what a snapshot would),
 * publish n_new_seg segments, freeze_gen6. */
static int freeze(uint64_t B, size_t R, unsigned n_new_seg) {
    for (unsigned i = 0; i < n_new_seg; i++)
        if (seg_put(g_nseg + 1, B) != 0) return -1;
    nodus_storage_boundary_t out;
    memset(&out, 0, sizeof(out));
    out.n_published = n_new_seg;
    nodus_storage_rule_t rl;          /* the node's reading of param 28 at B */
    if (sqlx(g_w, "BEGIN IMMEDIATE") != 0) return -1;
    if (nodus_witness_storage_prune(g_w, B, 1) != 0 ||
        nodus_witness_storage_rule_at(g_w, B, &rl) != 0 ||
        nodus_witness_storage_freeze_gen6_rule(
            g_w, B, (uint32_t)R, rl.fail_limit,
            DNA_V2_STORAGE_SET_LIMIT_GEN6, &out) != 0) {
        (void)sqlx(g_w, "ROLLBACK");
        return -1;
    }
    return sqlx(g_w, "COMMIT");
}

static int64_t count1(nodus_witness_t *w, const char *sql, uint64_t a) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)a);
    int64_t v = sqlite3_step(st) == SQLITE_ROW
                    ? (int64_t)sqlite3_column_int64(st, 0) : -1;
    sqlite3_finalize(st);
    return v;
}

/* the active member holding the most current rows, as a fixture index */
/* rows of member i whose COL (from_h or to_h) is H; -1 on a fault */
static int64_t rows_of(unsigned i, const char *col, uint64_t H) {
    char sql[160];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM v2_storage_assign WHERE "
             "node_fp = ?1 AND %s = ?2", col);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_blob(st, 1, g_fp[i], 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)H);
    int64_t n = sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int64(st, 0) : -1;
    sqlite3_finalize(st);
    return n;
}
/* rows of member i that are still open; -1 on a fault */
static int64_t open_rows_of(unsigned i) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                           "node_fp = ?1 AND to_h IS NULL", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, g_fp[i], 64, SQLITE_STATIC);
    int64_t n = sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int64(st, 0) : -1;
    sqlite3_finalize(st);
    return n;
}
static int top_holder(void) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db,
            "SELECT node_fp FROM v2_storage_held ORDER BY held DESC, "
            "node_fp ASC LIMIT 1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int idx = -1;
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 0) == 64)
        for (unsigned i = 0; i < NMEM; i++)
            if (memcmp(sqlite3_column_blob(st, 0), g_fp[i], 64) == 0)
                idx = (int)i;
    sqlite3_finalize(st);
    return idx;
}

/* ── the dump: every item compared, as one byte string ───────────────── */

typedef struct {
    uint8_t *p;
    size_t   n, cap;
    size_t   sec_at[8];
    const char *sec_name[8];
    size_t   n_sec;
    size_t   n_cur, n_held, n_me;       /* non-vacuity */
} dump_t;

static int d_put(dump_t *d, const void *b, size_t n) {
    if (d->n + n > d->cap) {
        size_t nc = d->cap ? d->cap * 2 : 4096;
        while (nc < d->n + n) nc *= 2;
        uint8_t *np = realloc(d->p, nc);
        if (!np) return -1;
        d->p = np;
        d->cap = nc;
    }
    memcpy(d->p + d->n, b, n);
    d->n += n;
    return 0;
}

static int d_u64(dump_t *d, uint64_t v) {
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (56 - 8 * i));
    return d_put(d, b, 8);
}

static void d_sec(dump_t *d, const char *name) {
    d->sec_at[d->n_sec] = d->n;
    d->sec_name[d->n_sec++] = name;
}

/* every column of every row of `sql` (one int64 bound as ?1 when has_arg) */
static int d_query(dump_t *d, nodus_witness_t *w, const char *sql,
                   int has_arg, uint64_t a, uint64_t b, size_t *rows) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    if (has_arg) {
        sqlite3_bind_int64(st, 1, (sqlite3_int64)a);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)b);
    }
    int rc, ret = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && ret == 0) {
        if (rows) (*rows)++;
        for (int c = 0; c < sqlite3_column_count(st) && ret == 0; c++) {
            if (sqlite3_column_type(st, c) == SQLITE_BLOB) {
                ret = d_u64(d, (uint64_t)sqlite3_column_bytes(st, c)) ||
                      d_put(d, sqlite3_column_blob(st, c),
                            (size_t)sqlite3_column_bytes(st, c));
            } else {
                ret = d_u64(d, (uint64_t)sqlite3_column_int64(st, c));
            }
        }
    }
    sqlite3_finalize(st);
    return (ret || rc != SQLITE_DONE) ? -1 : 0;
}

static int dump(nodus_witness_t *w, uint64_t S, dump_t *d) {
    memset(d, 0, sizeof(*d));
    d_sec(d, "current rows (k, node_fp, score)");
    if (d_query(d, w, "SELECT k, node_fp, score FROM v2_storage_assign "
                "WHERE to_h IS NULL ORDER BY k, node_fp", 0, 0, 0,
                &d->n_cur) != 0) return -1;
    d_sec(d, "held");
    if (d_query(d, w, "SELECT node_fp, held FROM v2_storage_held "
                "ORDER BY node_fp", 0, 0, 0, &d->n_held) != 0) return -1;
    d_sec(d, "basis");
    if (d_query(d, w, "SELECT node_fp FROM v2_storage_assign_basis "
                "ORDER BY node_fp", 0, 0, 0, NULL) != 0) return -1;
    d_sec(d, "state");
    if (d_query(d, w, "SELECT id, copies, boundary, xfer FROM "
                "v2_storage_assign_state", 0, 0, 0, NULL) != 0) return -1;
    d_sec(d, "member_epoch(S-E, S)");
    if (d_query(d, w, "SELECT epoch_start, node_fp, held_union, n_new FROM "
                "v2_storage_member_epoch WHERE epoch_start IN (?1, ?2) "
                "ORDER BY epoch_start, node_fp", 1, S - E_LEN, S,
                &d->n_me) != 0) return -1;

    d_sec(d, "holders_at(k, X in S-2E,S-E,S)");
    sqlite3_stmt *sg = NULL;
    if (sqlite3_prepare_v2(w->db, "SELECT k, root FROM v2_storage_segments "
                           "ORDER BY k", -1, &sg, NULL) != SQLITE_OK)
        return -1;
    int rc, bad = 0;
    while ((rc = sqlite3_step(sg)) == SQLITE_ROW && !bad) {
        const uint64_t k = (uint64_t)sqlite3_column_int64(sg, 0);
        uint8_t root[64];
        if (sqlite3_column_bytes(sg, 1) != 64) { bad = 1; break; }
        memcpy(root, sqlite3_column_blob(sg, 1), 64);
        for (int i = 0; i < 3 && !bad; i++) {
            const uint64_t X = S - (uint64_t)(2 - i) * E_LEN;
            uint8_t hf[RMAX][64];
            size_t nh = 0;
            if (nodus_witness_storage_holders_at(w, k, root, X, hf, &nh)
                != 0) { bad = 1; break; }
            if (d_u64(d, k) || d_u64(d, X) || d_u64(d, nh)) bad = 1;
            for (size_t j = 0; j < nh && !bad; j++)
                if (d_put(d, hf[j], 64)) bad = 1;
        }
    }
    sqlite3_finalize(sg);
    if (bad || rc != SQLITE_DONE) return -1;

    d_sec(d, "member_ks(H in S-E,S)");
    for (unsigned m = 0; m < NMEM; m++)
        for (int i = 1; i < 3; i++) {
            const uint64_t H = S - (uint64_t)(2 - i) * E_LEN;
            uint64_t *ks = NULL;
            size_t n = 0;
            if (nodus_witness_storage_member_ks(w, H, g_fp[m], &ks, &n) != 0)
                return -1;
            int e = d_u64(d, m) || d_u64(d, H) || d_u64(d, n);
            for (size_t j = 0; j < n && !e; j++) e = d_u64(d, ks[j]);
            free(ks);
            if (e) return -1;
        }
    d->sec_at[d->n_sec] = d->n;          /* end sentinel */
    return 0;
}

/* @return 0 equal; 1 different (*where = the section of the first
 * differing byte). Used by the checks AND by the positive controls. */
static int dump_diff(const dump_t *a, const dump_t *b, const char **where) {
    size_t n = a->n < b->n ? a->n : b->n, at = n;
    for (size_t i = 0; i < n; i++)
        if (a->p[i] != b->p[i]) { at = i; break; }
    if (at == n && a->n == b->n) return 0;
    *where = "(length)";
    for (size_t s = 0; s < a->n_sec; s++)
        if (at >= a->sec_at[s]) *where = a->sec_name[s];
    return 1;
}

/* Print where two unequal dumps first differ: section, offset in it and
 * 24 bytes of each side (diagnostic only; the verdict is dump_diff's). */
static void dump_report(const dump_t *a, const dump_t *b) {
    size_t n = a->n < b->n ? a->n : b->n, at = n;
    for (size_t i = 0; i < n; i++)
        if (a->p[i] != b->p[i]) { at = i; break; }
    size_t s = 0;
    for (size_t i = 0; i < a->n_sec; i++)
        if (at >= a->sec_at[i]) s = i;
    fprintf(stderr, "first difference: section '%s', offset %zu in it "
            "(dump offset %zu; lengths replay %zu rebuilt %zu)\n",
            a->n_sec ? a->sec_name[s] : "?",
            at - (a->n_sec ? a->sec_at[s] : 0), at, a->n, b->n);
    for (int side = 0; side < 2; side++) {
        const dump_t *d = side ? b : a;
        fprintf(stderr, "  %s:", side ? "rebuilt" : "replay ");
        for (size_t i = at; i < at + 24 && i < d->n; i++)
            fprintf(stderr, " %02x", d->p[i]);
        fprintf(stderr, "\n");
    }
}

/* ── the target chain: only the rooted inputs, then the rebuild ──────── */

static int copy_rows(nodus_witness_t *src, nodus_witness_t *dst,
                     const char *sel, int has_arg, uint64_t arg,
                     const char *ins) {
    sqlite3_stmt *a = NULL, *b = NULL;
    if (sqlite3_prepare_v2(src->db, sel, -1, &a, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(dst->db, ins, -1, &b, NULL) != SQLITE_OK) {
        sqlite3_finalize(a);
        return -1;
    }
    if (has_arg) sqlite3_bind_int64(a, 1, (sqlite3_int64)arg);
    int rc, ret = 0;
    while ((rc = sqlite3_step(a)) == SQLITE_ROW && ret == 0) {
        sqlite3_reset(b);
        for (int c = 0; c < sqlite3_column_count(a); c++) {
            if (sqlite3_column_type(a, c) == SQLITE_BLOB)
                sqlite3_bind_blob(b, c + 1, sqlite3_column_blob(a, c),
                                  sqlite3_column_bytes(a, c), SQLITE_STATIC);
            else
                sqlite3_bind_int64(b, c + 1, sqlite3_column_int64(a, c));
        }
        if (sqlite3_step(b) != SQLITE_DONE) ret = -1;
    }
    sqlite3_finalize(a);
    sqlite3_finalize(b);
    return (ret || rc != SQLITE_DONE) ? -1 : 0;
}

typedef struct { nodus_witness_t *w; char dir[128]; } target_t;

static int target_open(target_t *t, uint64_t S) {
    uint8_t c16[16];
    memset(c16, 0x46, sizeof(c16));
    t->w = calloc(1, sizeof(*t->w));
    if (!t->w) return -1;
    snprintf(t->dir, sizeof(t->dir), "/tmp/test_ss_storage_rebuild_tgt_XXXXXX");
    if (!mkdtemp(t->dir)) return -1;
    snprintf(t->w->data_path, sizeof(t->w->data_path), "%s", t->dir);
    if (nodus_witness_create_chain_db(t->w, c16) != 0 ||
        nodus_witness_db_migrate_v2s20(t->w) != 0)
        return -1;
    for (unsigned i = 0; i < g_ncc; i++)
        if (cc_put(t->w, &g_cc[i]) != 0) return -1;
    if (copy_rows(g_w, t->w, "SELECT k, root, published_height FROM "
                  "v2_storage_segments ORDER BY k", 0, 0,
                  "INSERT INTO v2_storage_segments (k, root, "
                  "published_height) VALUES (?1, ?2, ?3)") != 0)
        return -1;
    for (int i = 0; i < 3; i++) {
        const uint64_t X = S - (uint64_t)(2 - i) * E_LEN;
        if (copy_rows(g_w, t->w, "SELECT epoch_start, set_hash, "
                      "member_count FROM v2_storage_sets WHERE "
                      "epoch_start = ?1", 1, X,
                      "INSERT INTO v2_storage_sets (epoch_start, set_hash, "
                      "member_count) VALUES (?1, ?2, ?3)") != 0 ||
            copy_rows(g_w, t->w, "SELECT epoch_start, node_fp, fail_streak, "
                      "grace_until FROM v2_storage_set_members WHERE "
                      "epoch_start = ?1 ORDER BY node_fp", 1, X,
                      "INSERT INTO v2_storage_set_members (epoch_start, "
                      "node_fp, fail_streak, grace_until) VALUES "
                      "(?1, ?2, ?3, ?4)") != 0)
            return -1;
    }
    return 0;
}

static void target_close(target_t *t) {
    if (t->w && t->w->db) sqlite3_close(t->w->db);
    free(t->w);
    if (t->dir[0]) rmrf(t->dir);
    memset(t, 0, sizeof(*t));
}

/* Compare the replay chain with a freshly rebuilt target at S. */
static int compare_at(uint64_t S, int final_controls) {
    target_t t;
    memset(&t, 0, sizeof(t));
    dump_t dr, dt;
    memset(&dr, 0, sizeof(dr));
    memset(&dt, 0, sizeof(dt));
    CHECK(target_open(&t, S) == 0, "target chain with the rooted inputs");
    CHECK(dump(g_w, S, &dr) == 0, "dump of the replay chain");
    CHECK(dr.n_cur > 0 && dr.n_held > 0 && dr.n_me > 0,
          "the dump is not empty (current rows, held, member_epoch)");

    /* a rebuild before B1 + 2E (param 24 not in effect at S - 2E) is
     * refused and writes nothing; checked at the first S (8E = B1 + 2E,
     * so 7E has param 24 absent at 5E) */
    CHECK(S != 8 * E_LEN ||
          nodus_witness_ss_storage_rebuild(t.w, S - E_LEN) == -1,
          "S - E = B1 + E is not a valid snapshot height");
    CHECK(count1(t.w, "SELECT COUNT(*) + ?1 FROM v2_storage_assign", 0) == 0,
          "a refused rebuild leaves v2_storage_assign empty");
    CHECK(count1(t.w, "SELECT COUNT(*) + ?1 FROM v2_storage_member_epoch",
                 0) == 0, "a refused rebuild leaves member_epoch empty");

    CHECK(sqlx(t.w, "BEGIN IMMEDIATE") == 0, "begin");
    CHECK(nodus_witness_ss_storage_rebuild(t.w, S) == 0, "rebuild at S");
    CHECK(sqlx(t.w, "COMMIT") == 0, "commit");
    CHECK(dump(t.w, S, &dt) == 0, "dump of the rebuilt chain");
    const char *where = "";
    int diff = dump_diff(&dr, &dt, &where);
    if (diff) {
        fprintf(stderr, "DIFFERENCE in section: %s\n", where);
        dump_report(&dr, &dt);
    }
    CHECK(diff == 0, "rebuilt family == replayed family, byte for byte");
    printf("S=%llu (%llu E): rebuilt == replayed, %zu bytes, current rows "
           "%zu, held rows %zu, member_epoch rows %zu; sections:",
           (unsigned long long)S, (unsigned long long)(S / E_LEN), dr.n,
           dr.n_cur, dr.n_held, dr.n_me);
    for (size_t i = 0; i < dr.n_sec; i++) printf(" [%s]", dr.sec_name[i]);
    printf("\n");

    /* U-12 (plan §3.3 PO-1): below the window (X < S - 2E) a restored node
     * holds no frozen set; holders_at on the generation-6 branch must answer
     * "unknown set" (-1), not "no holders" (0 rows, rc 0) - only asserted
     * where param 24 is in effect at X (the generation-6 branch) */
    {
        const uint64_t X = S - 3 * E_LEN;
        uint8_t root[64], hf[RMAX][64];
        size_t nh = 99;
        seg_root(1, root);
        if (nodus_witness_storage_gen6_at(t.w, X) == 1) {
            CHECK(nodus_witness_storage_holders_at(t.w, 1, root, X, hf, &nh)
                  == -1, "U-12: holders_at below the retained window is "
                  "'unknown set', not an empty holder list");
        } else {
            printf("S=%llu: U-12 not applicable (param 24 not in effect at "
                   "S - 3E)\n", (unsigned long long)S);
        }
        /* inside the window the answer is unchanged: equal to the replay
         * chain (the dump compares it, section holders_at) */
        CHECK(nodus_witness_storage_holders_at(t.w, 1, root, S, hf, &nh) == 0,
              "holders_at(S) still answers on the restored node");
    }

    /* the filled target is not a restore target again; nothing changes */
    CHECK(nodus_witness_ss_storage_rebuild(t.w, S) == -1,
          "a second rebuild into a filled target is refused");
    {
        dump_t d2;
        CHECK(dump(t.w, S, &d2) == 0 && dump_diff(&dt, &d2, &where) == 0,
              "a refused second rebuild changes nothing");
        free(d2.p);
    }

    if (final_controls) {
        /* positive control 1: one byte of one current-row score */
        sqlite3_stmt *st = NULL;
        uint8_t sc[64], fp[64];
        int64_t k = 0;
        CHECK(sqlite3_prepare_v2(t.w->db, "SELECT k, node_fp, score FROM "
              "v2_storage_assign WHERE to_h IS NULL ORDER BY k, node_fp "
              "LIMIT 1", -1, &st, NULL) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_ROW, "a current row");
        k = sqlite3_column_int64(st, 0);
        memcpy(fp, sqlite3_column_blob(st, 1), 64);
        memcpy(sc, sqlite3_column_blob(st, 2), 64);
        sqlite3_finalize(st);
        for (int pass = 0; pass < 2; pass++) {       /* flip, then restore */
            uint8_t v[64];
            memcpy(v, sc, 64);
            if (pass == 0) v[63] ^= 0x01;
            st = NULL;
            CHECK(sqlite3_prepare_v2(t.w->db, "UPDATE v2_storage_assign SET "
                  "score = ?3 WHERE k = ?1 AND node_fp = ?2 AND to_h IS NULL",
                  -1, &st, NULL) == SQLITE_OK, "prepare");
            sqlite3_bind_int64(st, 1, (sqlite3_int64)k);
            sqlite3_bind_blob(st, 2, fp, 64, SQLITE_STATIC);
            sqlite3_bind_blob(st, 3, v, 64, SQLITE_STATIC);
            CHECK(sqlite3_step(st) == SQLITE_DONE, "update");
            sqlite3_finalize(st);
            dump_t dc;
            CHECK(dump(t.w, S, &dc) == 0, "dump after the control");
            int dd = dump_diff(&dr, &dc, &where);
            if (pass == 0)
                CHECK(dd == 1 && strncmp(where, "current rows", 12) == 0,
                      "POSITIVE CONTROL: a one-byte score difference is "
                      "detected, in the current-rows section");
            else
                CHECK(dd == 0, "the restored byte makes the dumps equal "
                      "again (the control changed exactly that byte)");
            free(dc.p);
        }
        /* positive control 2: one n_new of one member_epoch row */
        CHECK(sqlx(t.w, "UPDATE v2_storage_member_epoch SET n_new = n_new + "
                   "1 WHERE epoch_start = (SELECT MAX(epoch_start) FROM "
                   "v2_storage_member_epoch) AND node_fp = (SELECT "
                   "MIN(node_fp) FROM v2_storage_member_epoch WHERE "
                   "epoch_start = (SELECT MAX(epoch_start) FROM "
                   "v2_storage_member_epoch))") == 0, "bump n_new");
        {
            dump_t dc;
            CHECK(dump(t.w, S, &dc) == 0, "dump after the control");
            CHECK(dump_diff(&dr, &dc, &where) == 1 &&
                  strncmp(where, "member_epoch", 12) == 0,
                  "POSITIVE CONTROL: a member_epoch difference is detected");
            free(dc.p);
        }
        /* the guard's inputs: every member_epoch row of the final S on the
         * replay chain (held = current rows after the boundary) */
        {
            sqlite3_stmt *ps = NULL;
            CHECK(sqlite3_prepare_v2(g_w->db, "SELECT me.node_fp, "
                  "me.held_union, me.n_new, COALESCE((SELECT h.held FROM "
                  "v2_storage_held h WHERE h.node_fp = me.node_fp), 0) "
                  "FROM v2_storage_member_epoch me WHERE me.epoch_start = "
                  "?1 ORDER BY me.node_fp", -1, &ps, NULL) == SQLITE_OK,
                  "prepare member_epoch listing");
            sqlite3_bind_int64(ps, 1, (sqlite3_int64)S);
            while (sqlite3_step(ps) == SQLITE_ROW) {
                const uint8_t *f = sqlite3_column_blob(ps, 0);
                printf("member_epoch(%llu) node_fp %02x%02x%02x%02x  "
                       "held_union %lld  n_new %lld  held %lld\n",
                       (unsigned long long)S, f[0], f[1], f[2], f[3],
                       (long long)sqlite3_column_int64(ps, 1),
                       (long long)sqlite3_column_int64(ps, 2),
                       (long long)sqlite3_column_int64(ps, 3));
            }
            sqlite3_finalize(ps);
        }
        /* the final S must exercise ended and new counts (not all-zero) */
        CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_member_epoch "
                     "WHERE epoch_start = ?1 AND n_new > 0", S) > 0,
              "n_new > 0 occurs at the final S");
        CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_member_epoch me "
                     "WHERE me.epoch_start = ?1 AND me.held_union > "
                     "COALESCE((SELECT h.held FROM v2_storage_held h WHERE "
                     "h.node_fp = me.node_fp), 0)", S) > 0,
              "ended segments occur at the final S (held_union > held)");
    }
    free(dr.p);
    free(dt.p);
    target_close(&t);
    return 0;
}

int main(void) {
    for (unsigned i = 0; i < NMEM; i++) {
        for (size_t j = 0; j < DNAC_PUBKEY_SIZE; j++)
            g_pk[i][j] = (uint8_t)(i * 41u + j * 13u + 7u);
        g_pk[i][0] = (uint8_t)i;
        g_pk[i][1] = 0xB3;
        if (qgp_sha3_512(g_pk[i], DNAC_PUBKEY_SIZE, g_fp[i]) != 0) return 1;
    }
    g_w = calloc(1, sizeof(*g_w));
    CHECK(g_w != NULL, "alloc");
    snprintf(g_dir, sizeof(g_dir), "/tmp/test_ss_storage_rebuild_XXXXXX");
    CHECK(mkdtemp(g_dir) != NULL, "tmpdir");
    snprintf(g_w->data_path, sizeof(g_w->data_path), "%s", g_dir);
    uint8_t c16[16];
    memset(c16, 0x45, sizeof(c16));
    CHECK(nodus_witness_create_chain_db(g_w, c16) == 0 &&
          nodus_witness_db_migrate_v2s20(g_w) == 0, "fixture");

    /* the generation-5 history: sets 3E, 4E, 5E (= H2); segments 1..4 */
    CHECK(plant_set(3 * E_LEN, 8) == 0 && plant_set(4 * E_LEN, 9) == 0 &&
          plant_set(5 * E_LEN, 10) == 0, "sets");
    for (unsigned i = 0; i < 10; i++) CHECK(reg_put(i, 1, 0) == 0, "reg");
    for (unsigned k = 1; k <= 4; k++)
        CHECK(seg_put(k, k <= 2 ? 4 * E_LEN : 5 * E_LEN) == 0, "segments");
    CHECK(cc_row(DNAC_CFG_RULESET_GEN_ROLES, 1, 1, 1) == 0 &&
          cc_row(DNAC_CFG_RULESET_GEN_TRIE, 1, 5 * E_LEN + 2, 2) == 0,
          "params");
    CHECK(sqlx(g_w, "BEGIN IMMEDIATE") == 0 &&
          nodus_witness_storage_gen6_transition(g_w, 5 * E_LEN + 1) == 0 &&
          sqlx(g_w, "COMMIT") == 0, "the edge's storage transition");

    /* B1 (6E) is never a snapshot height (S >= B1 + 2E) */
    uint64_t B = 6 * E_LEN;
    snprintf(g_ctx, sizeof(g_ctx), "B1");
    CHECK(freeze(B, 4, 2) == 0, "B1 freeze");

    /* 7E: arrival of M10 */
    snprintf(g_ctx, sizeof(g_ctx), "E7 arrival");
    B += E_LEN;
    CHECK(reg_put(10, 1, 0) == 0, "M10 registers");
    CHECK(freeze(B, 4, 1) == 0, "freeze");
    CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                 "from_h = ?1", B) > 0, "the arrival got rows (guard)");

    /* 8E: departure of the member holding the most rows; first S */
    snprintf(g_ctx, sizeof(g_ctx), "E8 departure");
    B += E_LEN;
    int d1 = top_holder();
    CHECK(d1 >= 0 && reg_put((unsigned)d1, 2, 0) == 0, "departure");
    CHECK(freeze(B, 4, 1) == 0, "freeze");
    CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                 "to_h = ?1", B) > 0, "the departure ended rows (guard)");
    CHECK(compare_at(B, 0) == 0, "compare at 8E");

    /* 9E: eligibility crossing (fail_streak 3) of the top holder */
    snprintf(g_ctx, sizeof(g_ctx), "E9 crossing");
    B += E_LEN;
    int c1 = top_holder();
    CHECK(c1 >= 0 && reg_put((unsigned)c1, 1, 3) == 0, "crossing");
    CHECK(freeze(B, 4, 1) == 0, "freeze");
    CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                 "to_h = ?1", B) > 0, "the crossing ended rows (guard)");
    CHECK(compare_at(B, 0) == 0, "compare at 9E");

    /* 10E: copy count 4 -> 6 */
    snprintf(g_ctx, sizeof(g_ctx), "E10 R 4->6");
    B += E_LEN;
    CHECK(cc_row(DNAC_CFG_STORAGE_COPIES, 6, B, 3) == 0, "param 25 = 6");
    CHECK(freeze(B, 6, 1) == 0, "freeze");
    CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                 "from_h = ?1", B) > 0, "R 4->6 inserted rows (guard)");
    CHECK(compare_at(B, 0) == 0, "compare at 10E");

    /* 11E: eligibility recovery */
    snprintf(g_ctx, sizeof(g_ctx), "E11 recovery");
    B += E_LEN;
    CHECK(reg_put((unsigned)c1, 1, 0) == 0, "recovery");
    CHECK(freeze(B, 6, 1) == 0, "freeze");
    CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                 "from_h = ?1", B) > 0, "the recovery took rows (guard)");
    CHECK(compare_at(B, 0) == 0, "compare at 11E");

    /* 12E = S - E of the final snapshot: arrival of M11, a departure AND
     * the copy count 6 -> 5 */
    snprintf(g_ctx, sizeof(g_ctx), "E12 arrival + departure + R 6->5");
    B += E_LEN;
    CHECK(reg_put(11, 1, 0) == 0, "M11 registers");
    /* the fail limit differs at the three window boundaries (storage-
     * offline rule, param 28): the old rule at 11E (no row), 24 from 12E
     * (M9 at fail_streak 5 is placed), the old rule again from 13E (a row
     * of 73 is out of range: M9 is out). A rebuild that read one limit for
     * the whole window computes another assignment at one of them. */
    CHECK(reg_put(9, 1, 5) == 0, "M9 at fail_streak 5");
    CHECK(cc_row(DNAC_CFG_STORAGE_FAIL_LIMIT, 24, B, 5) == 0, "param 28 = 24");
    int d2 = top_holder();
    CHECK(d2 >= 0 && d2 != d1 && reg_put((unsigned)d2, 2, 0) == 0,
          "departure");
    CHECK(cc_row(DNAC_CFG_STORAGE_COPIES, 5, B, 4) == 0, "param 25 = 5");
    CHECK(freeze(B, 5, 1) == 0, "freeze");
    CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                 "from_h = ?1", B) > 0, "arrival: rows inserted (guard)");
    CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                 "to_h = ?1", B) > 0, "departure: rows ended (guard)");
    CHECK(compare_at(B, 0) == 0, "compare at 12E");

    /* 13E = S: an eligibility crossing of the member holding the most
     * rows, at an unchanged copy count. The member STAYS in set(S) (it is
     * ACTIVE, only ineligible), so the segments it loses are counted as
     * ended (held_union > held, v2_storage.c:2290-2308) and a replacement
     * takes each (n_new > 0). A departure would not do: the leaver is not
     * in set(S), so its ended count is dropped (find_fp < 0, :2297-2300).
     * A segment is published at S. */
    snprintf(g_ctx, sizeof(g_ctx), "E13 crossing (final S)");
    B += E_LEN;
    int c3 = top_holder();
    CHECK(c3 >= 0 && reg_put((unsigned)c3, 1, 3) == 0, "crossing");
    CHECK(cc_row(DNAC_CFG_STORAGE_FAIL_LIMIT, 73, B, 6) == 0,
          "param 28 = 73 (out of range: the old rule)");
    CHECK(freeze(B, 5, 1) == 0, "freeze");
    CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                 "to_h = ?1", B) > 0, "crossing: rows ended (guard)");
    CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                 "from_h = ?1", B) > 0, "crossing: replacement rows (guard)");
    CHECK(compare_at(B, 1) == 0, "compare at 13E (all four events inside "
          "the last two epochs) with the positive controls");

    /* 14E: the third place of the first boundary under the new rule in the
     * restored window, S - 2E (12E; it was S at 12E and S - E at 13E). The
     * limit is 24 at 12E, the old rule at 13E, 24 again from 14E: M9 comes
     * back, so a rebuild with one limit for the window differs here too.
     * Both sides of the limit in one boundary: M9 at 23 = L - 1 is placed,
     * the member holding the most rows, at 24 = L, is skipped. */
    snprintf(g_ctx, sizeof(g_ctx), "E14 new rule at S - 2E and at S");
    B += E_LEN;
    CHECK(cc_row(DNAC_CFG_STORAGE_FAIL_LIMIT, 24, B, 7) == 0,
          "param 28 = 24 again");
    int c4 = top_holder();
    CHECK(c4 >= 0 && c4 != 9 && reg_put((unsigned)c4, 1, 24) == 0 &&
          reg_put(9, 1, 23) == 0, "counters 24 and 23 at the limit 24");
    CHECK(freeze(B, 5, 1) == 0, "freeze");
    CHECK(count1(g_w, "SELECT COUNT(*) FROM v2_storage_assign WHERE "
                 "from_h = ?1", B) > 0, "M9 is placed again: rows (guard)");
    CHECK(rows_of(9, "from_h", B) > 0, "counter 23 < 24: M9 got rows (guard)");
    CHECK(rows_of((unsigned)c4, "to_h", B) > 0 && open_rows_of((unsigned)c4) == 0,
          "counter 24 >= 24: every row of that member ended (guard)");
    CHECK(compare_at(B, 0) == 0, "compare at 14E");

    sqlite3_close(g_w->db);
    free(g_w);
    rmrf(g_dir);
    printf("test_ss_storage_rebuild: ALL %d checks passed\n", g_checks);
    return 0;
}
