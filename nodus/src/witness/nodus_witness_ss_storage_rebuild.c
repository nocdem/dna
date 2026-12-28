/**
 * @file nodus_witness_ss_storage_rebuild.c
 * @brief State sync PO-1: the storage-assignment family rebuilt from rooted
 *        inputs (fresh rendezvous). Contract: nodus_witness_ss_storage_
 *        rebuild.h; plan docs/plans/approved/2026-12-10-statesync.md §3.3.
 *
 * The three window boundaries are X0 = S - 2E, X1 = S - E, X2 = S. For
 * every published segment k the holders at Xi are
 *   dna_v2_segment_holders_hrw(assign_key(root(k)), set(Xi).fps,
 *                              set(Xi).fail_streak, |set(Xi)|, L(Xi), R(Xi))
 * where L(Xi) is the limit of the storage rule AT Xi (chain setting 28,
 * nodus_witness_storage_rule_at; 3 under the old rule), stored per window
 * boundary exactly like R(Xi)
 * - the function the chain's boundary calls for full scoring
 * (nodus_witness_v2_storage.c st_assign_boundary) - for segments with
 * published_height <= Xi, none otherwise. Score and order come only from
 * the shared library; this file never compares scores.
 */

#include "witness/nodus_witness_ss_storage_rebuild.h"
#include "witness/nodus_witness_v2_storage.h"

#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"
#include "crypto/utils/qgp_log.h"

#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_SS_STORAGE"

#define RB_CAP  DNA_V2_STORAGE_HOLDERS_CAP
#define RB_WIN  3                               /* X0, X1, X2 */

/* holders of one segment at one window boundary */
typedef struct {
    size_t        n;
    const uint8_t *fp[RB_CAP];                  /* into the set's fps  */
    long          mi[RB_CAP];                   /* index into the set  */
} rb_list_t;

typedef struct {
    nodus_witness_t     *w;
    uint64_t             X[RB_WIN];
    uint32_t             R[RB_WIN];
    uint32_t             L[RB_WIN];             /* fail limit at Xi        */
    nodus_storage_set_t *set[RB_WIN];
    /* member_epoch inputs for X1 and X2, indexed by member of set(Xi) */
    uint64_t            *held[RB_WIN];
    uint64_t            *ended[RB_WIN];
    uint64_t            *fresh[RB_WIN];
} rb_t;

/* index of fp in the ascending set, -1 when absent */
static long rb_find(const nodus_storage_set_t *s, const uint8_t fp[64]) {
    size_t lo = 0, hi = s->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = memcmp(s->fps[mid], fp, 64);
        if (c == 0) return (long)mid;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return -1;
}

static int rb_in(const rb_list_t *l, const uint8_t fp[64]) {
    for (size_t i = 0; i < l->n; i++)
        if (memcmp(l->fp[i], fp, 64) == 0) return 1;
    return 0;
}

static int rb_exec(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "sql failed: %s", err ? err : "?");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

/* one assign row; to_h = 0 binds NULL (a current row) */
static int rb_row(sqlite3_stmt *st, uint64_t k, const uint8_t fp[64],
                  const uint8_t score[64], uint64_t from_h, uint64_t to_h) {
    sqlite3_reset(st);
    sqlite3_clear_bindings(st);
    sqlite3_bind_int64(st, 1, (sqlite3_int64)k);
    sqlite3_bind_blob(st, 2, fp, 64, SQLITE_STATIC);
    sqlite3_bind_blob(st, 3, score, 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)from_h);
    if (to_h) sqlite3_bind_int64(st, 5, (sqlite3_int64)to_h);
    else sqlite3_bind_null(st, 5);
    return sqlite3_step(st) == SQLITE_DONE ? 0 : -1;
}

/* The target must be a restore target: the five tables empty. */
static int rb_targets_empty(sqlite3 *db) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT (SELECT COUNT(*) FROM v2_storage_assign) + "
            "(SELECT COUNT(*) FROM v2_storage_held) + "
            "(SELECT COUNT(*) FROM v2_storage_assign_basis) + "
            "(SELECT COUNT(*) FROM v2_storage_assign_state) + "
            "(SELECT COUNT(*) FROM v2_storage_member_epoch)", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    int ok = sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 0;
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

/* Holders of k at window boundary i (empty when not yet published). */
static int rb_holders(const rb_t *r, int i, uint64_t pub,
                      const uint8_t a_key[64], rb_list_t *out) {
    out->n = 0;
    if (pub > r->X[i]) return 0;
    size_t idx[RB_CAP], nh = 0;
    const nodus_storage_set_t *s = r->set[i];
    if (dna_v2_segment_holders_hrw(a_key, (const uint8_t (*)[64])s->fps,
                                   s->fail_streak, s->count, r->L[i],
                                   r->R[i], idx, &nh) != 0)
        return -1;
    for (size_t j = 0; j < nh; j++) {
        out->fp[j] = s->fps[idx[j]];
        out->mi[j] = (long)idx[j];
    }
    out->n = nh;
    return 0;
}

/* Fold one segment into the member_epoch counters of boundary i (1, 2):
 * cur = holders at Xi, prev = holders at X(i-1). K9a: the ended / new
 * counts only for a segment published at or before X(i-1). */
static int rb_count(rb_t *r, int i, uint64_t pub, const rb_list_t *prev,
                    const rb_list_t *cur) {
    const nodus_storage_set_t *s = r->set[i];
    for (size_t j = 0; j < cur->n; j++) r->held[i][cur->mi[j]]++;
    if (pub > r->X[i - 1]) return 0;
    for (size_t j = 0; j < prev->n; j++)
        if (!rb_in(cur, prev->fp[j])) {
            long m = rb_find(s, prev->fp[j]);
            if (m >= 0) r->ended[i][m]++;
        }
    for (size_t j = 0; j < cur->n; j++)
        if (!rb_in(prev, cur->fp[j])) r->fresh[i][cur->mi[j]]++;
    return 0;
}

/* The assignment rows of one segment: one row per (member, interval of
 * consecutive window boundaries in which the member holds k). */
static int rb_intervals(rb_t *r, sqlite3_stmt *ins, uint64_t k,
                        const uint8_t a_key[64], const rb_list_t h[RB_WIN]) {
    for (int i = 0; i < RB_WIN; i++)
        for (size_t j = 0; j < h[i].n; j++) {
            const uint8_t *fp = h[i].fp[j];
            int seen = 0;                       /* a distinct member once */
            for (int p = 0; p < i && !seen; p++) seen = rb_in(&h[p], fp);
            if (seen) continue;
            int f[RB_WIN];
            for (int x = 0; x < RB_WIN; x++) f[x] = rb_in(&h[x], fp);
            uint8_t sc[64];
            if (dna_v2_segment_score(a_key, fp, sc) != 0) return -1;
            for (int x = i; x < RB_WIN; x++) {
                if (!f[x]) continue;
                int e = x;
                while (e + 1 < RB_WIN && f[e + 1]) e++;
                /* the interval [X[x], X[e]] ends at X[e+1] (current at S) */
                if (rb_row(ins, k, fp, sc, r->X[x],
                           e + 1 < RB_WIN ? r->X[e + 1] : 0) != 0)
                    return -1;
                x = e;
            }
        }
    return 0;
}

static int rb_member_epoch(rb_t *r, int i) {
    const nodus_storage_set_t *s = r->set[i];
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(r->w->db,
            "INSERT INTO v2_storage_member_epoch (epoch_start, node_fp, "
            "held_union, n_new) VALUES (?1, ?2, ?3, ?4)", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    int ret = 0;
    for (uint32_t m = 0; m < s->count && ret == 0; m++) {
        const uint64_t hu = r->held[i][m] + r->ended[i][m];
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, (sqlite3_int64)r->X[i]);
        sqlite3_bind_blob(st, 2, s->fps[m], 64, SQLITE_STATIC);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)hu);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)r->fresh[i][m]);
        if (hu > (uint64_t)INT64_MAX ||
            sqlite3_step(st) != SQLITE_DONE)
            ret = -1;
    }
    sqlite3_finalize(st);
    return ret;
}

static int rb_held_basis_state(rb_t *r) {
    const nodus_storage_set_t *s = r->set[2];
    sqlite3_stmt *st = NULL;
    int ret = 0;
    if (sqlite3_prepare_v2(r->w->db,
            "INSERT INTO v2_storage_held (node_fp, held) VALUES (?1, ?2)",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    for (uint32_t m = 0; m < s->count && ret == 0; m++) {
        if (r->held[2][m] == 0) continue;      /* no row for a non-holder */
        sqlite3_reset(st);
        sqlite3_bind_blob(st, 1, s->fps[m], 64, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)r->held[2][m]);
        if (sqlite3_step(st) != SQLITE_DONE) ret = -1;
    }
    sqlite3_finalize(st);
    if (ret != 0) return -1;
    st = NULL;
    if (sqlite3_prepare_v2(r->w->db,
            "INSERT INTO v2_storage_assign_basis (node_fp) VALUES (?1)", -1,
            &st, NULL) != SQLITE_OK)
        return -1;
    for (uint32_t m = 0; m < s->count && ret == 0; m++) {
        if (s->fail_streak[m] >= r->L[2]) continue;   /* the limit at S */
        sqlite3_reset(st);
        sqlite3_bind_blob(st, 1, s->fps[m], 64, SQLITE_STATIC);
        if (sqlite3_step(st) != SQLITE_DONE) ret = -1;
    }
    sqlite3_finalize(st);
    if (ret != 0) return -1;
    st = NULL;
    if (sqlite3_prepare_v2(r->w->db,
            "INSERT INTO v2_storage_assign_state (id, copies, boundary, "
            "xfer) VALUES (1, ?1, ?2, 0)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)r->R[2]);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)r->X[2]);
    ret = sqlite3_step(st) == SQLITE_DONE ? 0 : -1;
    sqlite3_finalize(st);
    return ret;
}

static int rb_run(rb_t *r) {
    sqlite3 *db = r->w->db;
    sqlite3_stmt *seg = NULL, *ins = NULL;
    int ret = -1;
    if (sqlite3_prepare_v2(db,
            "SELECT k, root, published_height FROM v2_storage_segments "
            "ORDER BY k ASC", -1, &seg, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db,
            "INSERT INTO v2_storage_assign (k, node_fp, score, from_h, "
            "to_h) VALUES (?1, ?2, ?3, ?4, ?5)", -1, &ins, NULL)
            != SQLITE_OK)
        goto done;
    uint64_t expect = 1;
    int rc;
    while ((rc = sqlite3_step(seg)) == SQLITE_ROW) {
        const sqlite3_int64 k = sqlite3_column_int64(seg, 0);
        const sqlite3_int64 ph = sqlite3_column_int64(seg, 2);
        if (sqlite3_column_type(seg, 0) != SQLITE_INTEGER ||
            sqlite3_column_type(seg, 2) != SQLITE_INTEGER ||
            sqlite3_column_type(seg, 1) != SQLITE_BLOB ||
            sqlite3_column_bytes(seg, 1) != 64 ||
            (uint64_t)k != expect || ph < 1 || (uint64_t)ph > r->X[2]) {
            QGP_LOG_ERROR(LOG_TAG, "v2_storage_segments row %llu malformed, "
                          "non-contiguous or published after S",
                          (unsigned long long)expect);
            goto done;
        }
        expect++;
        uint8_t a_key[64];
        rb_list_t h[RB_WIN];
        if (dna_v2_segment_assign_key(sqlite3_column_blob(seg, 1), a_key)
            != 0)
            goto done;
        for (int i = 0; i < RB_WIN; i++)
            if (rb_holders(r, i, (uint64_t)ph, a_key, &h[i]) != 0)
                goto done;
        if (rb_count(r, 1, (uint64_t)ph, &h[0], &h[1]) != 0 ||
            rb_count(r, 2, (uint64_t)ph, &h[1], &h[2]) != 0 ||
            rb_intervals(r, ins, (uint64_t)k, a_key, h) != 0)
            goto done;
    }
    if (rc != SQLITE_DONE) goto done;
    if (rb_member_epoch(r, 1) != 0 || rb_member_epoch(r, 2) != 0 ||
        rb_held_basis_state(r) != 0)
        goto done;
    ret = 0;
done:
    if (seg) sqlite3_finalize(seg);
    if (ins) sqlite3_finalize(ins);
    return ret;
}

int nodus_witness_ss_storage_rebuild(nodus_witness_t *w, uint64_t S) {
    if (!w || !w->db) return -1;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    if (S == 0 || (S % E) != 0 || S < 3 * E) return -1;
    rb_t *r = calloc(1, sizeof(*r));
    int ret = -1, sp = 0;
    if (!r) return -1;
    r->w = w;
    for (int i = 0; i < RB_WIN; i++) {
        r->X[i] = S - (uint64_t)(2 - i) * E;
        r->set[i] = calloc(1, sizeof(*r->set[i]));
        r->held[i] = calloc(DNA_V2_STORAGE_SET_CAP, sizeof(uint64_t));
        r->ended[i] = calloc(DNA_V2_STORAGE_SET_CAP, sizeof(uint64_t));
        r->fresh[i] = calloc(DNA_V2_STORAGE_SET_CAP, sizeof(uint64_t));
        if (!r->set[i] || !r->held[i] || !r->ended[i] || !r->fresh[i])
            goto done;
    }
    /* S >= B1 + 2E: param 24 in effect at S - 2E (B1 = its first boundary) */
    if (nodus_witness_storage_gen6_at(w, r->X[0]) != 1) {
        QGP_LOG_ERROR(LOG_TAG, "snapshot height %llu is less than two epochs "
                      "after the generation-6 transition",
                      (unsigned long long)S);
        goto done;
    }
    for (int i = 0; i < RB_WIN; i++) {
        if (nodus_witness_storage_set_get(w, r->X[i], r->set[i]) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "storage_set(%llu) absent or malformed",
                          (unsigned long long)r->X[i]);
            goto done;
        }
        if (nodus_witness_storage_copies_at(w, r->X[i], &r->R[i]) != 0)
            goto done;
        {
            nodus_storage_rule_t rule;
            if (nodus_witness_storage_rule_at(w, r->X[i], &rule) != 0)
                goto done;
            r->L[i] = rule.fail_limit;
        }
    }
    if (rb_targets_empty(w->db) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the storage-assignment tables are not "
                      "empty: not a restore target");
        goto done;
    }
    if (rb_exec(w->db, "SAVEPOINT ss_storage_rebuild") != 0) goto done;
    sp = 1;
    if (rb_run(r) != 0) goto done;
    ret = 0;
done:
    if (sp) {
        if (ret == 0) {
            if (rb_exec(w->db, "RELEASE ss_storage_rebuild") != 0) ret = -1;
        } else {
            (void)rb_exec(w->db, "ROLLBACK TO ss_storage_rebuild");
            (void)rb_exec(w->db, "RELEASE ss_storage_rebuild");
        }
    }
    for (int i = 0; i < RB_WIN; i++) {
        free(r->set[i]);
        free(r->held[i]);
        free(r->ended[i]);
        free(r->fresh[i]);
    }
    free(r);
    return ret;
}
