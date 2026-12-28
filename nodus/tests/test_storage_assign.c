/**
 * @file nodus/tests/test_storage_assign.c
 * @brief Light storage node, package 2, plan row T2
 *        (docs/plans/approved/2026-12-23-light-storage-node.md §10): the
 *        hold list, the probe list and the holders of every segment that
 *        nodus_sa_build() derives from a state proof and its rows equal the
 *        WITNESS's own assignment table, over joins, exits, fail streaks,
 *        changes of R, a node only in set(H - E), set(H) missing, all
 *        members skipped and the border of the two generations.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  A chain database (S21 schema) is driven boundary by boundary through
 *  the witness's real generation-6 path: the edge's storage transition,
 *  then nodus_witness_storage_prune + nodus_witness_storage_freeze_gen6 at
 *  every boundary (the order of nodus_witness_storage_boundary_apply) —
 *  the same fixture driver as test_ss_storage_rebuild. That path keeps the
 *  assignment in v2_storage_assign by the JOIN RULE (stored rows and
 *  arrivals), never by the full rendezvous the pure side computes.
 *  At every boundary B >= B1 + E (7E, so that H - E = B1 is the first
 *  boundary with generation-6 rows) the test takes the rooted rows out of
 *  that database as the bytes dnac_storage_rows would carry (tables 1 to 4
 *  and 5), builds the leg-5 proof (a trie over v2_storage_nodes, the
 *  composition through "NDS.STOR.v3" and "NDS.SYS.v9") at the proof height
 *  h = B + 3, runs nodus_sa_build() and compares, for every fixture member
 *  and a stranger:
 *   (1) the hold list with nodus_witness_storage_member_ks(B);
 *   (2) the probe list with nodus_witness_storage_eligible_segments(B);
 *   (3) the holders of every segment at B and at B - E with
 *       nodus_witness_storage_holders_at (witness: ascending by
 *       fingerprint; pure: rank order, sorted before the compare);
 *   (4) the registry results with the rows of v2_storage_nodes;
 *  and the roots the module recomputes from the rows with the roots of the
 *  witness's own loaders: nodus_witness_stmem_root, nodus_witness_storage_
 *  sets_root and nodus_witness_v2_trie_build_leg for legs 5, 6 and 13 (the
 *  witness's incremental trie over its tables, full rebuild checked inside).
 *  At the first boundary (6E = B1, H - E = 5E is below B1) the module must
 *  REFUSE (RULESET_NOT_IN_FORCE): the witness answers there from the
 *  generation-5 XOR rule, which the light node does not implement.
 *  Also at every boundary: a proof height h' = B + E + 1 with the same rows
 *  — set(H') is missing — gives "no assignment" while the witness answers
 *  "no set" (eligible_segments = 1, set_get = 1).
 *
 * ── SCENARIOS (parameters) ──────────────────────────────────────────────
 *   single   1 member, R 4          no event (two asked keys: me, a stranger)
 *   two      2 members, R 4         no event
 *   four     4 members, R 4 -> 5    exit, crossing, recovery
 *   five     5 + 1 members, R 4 -> 5 -> 5   arrival, exit, crossing, R
 *   twelve   10 + 2 members, R 4 -> 6 -> 5 (the test_ss_storage_rebuild
 *            history: arrival, exit, crossing, recovery, R changes)
 *   skipped  5 members, every member at fail_streak 3 at 9E (no holder at
 *            all), recovery at 11E
 *   large    1024 members (the set cap; no arrival, no exit, so every set
 *            holds exactly 1024), crossings only, R 4 -> 16 -> 5, compared
 *            at the last two boundaries only (cost)
 *  E = DNAC_EPOCH_LENGTH of the build (720; the Genesis short-epoch build
 *  runs the same); every boundary is a multiple of it.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The pure side and the witness both call dna_v2_segment_score and
 *    dna_v2_hrw_rank_cmp; a fault inside those would be invisible here
 *    (pinned by test_hf9_kat). What is independent is the REACHING of the
 *    holders: the witness by the join rule over stored scores, the pure
 *    side by full scoring (PO-1, docs/plans/approved/2026-12-10-
 *    statesync.md §3.3), and the EXTRACTION of rows, roots and proofs.
 *  - A history without effect on the holders would compare equal: the test
 *    asserts that the witness chain ENDED or INSERTED rows at each event
 *    boundary (guards) and that the held lists are not empty overall.
 *  - The witness's own roots are compared too: a pure side that recomputed
 *    the wrong root would be refused by the honest composition, so a silent
 *    pass needs the composition and the rows to be wrong in the same way.
 *  - The fixture has no genesis: the chain-config row id 202 (the epoch
 *    length, effective block 0) that genesis writes is inserted by hand.
 *    The witness never reads it.
 *
 * ── MUTATIONS (one line each; apply, build, run, expect a failure) ──────
 *  M1  nodus_storage_assign.c  member_ks_impl: drop the `|| is_holder(c, 1,
 *      s, ip)` term (the H - E union)                 -> (1) at every event
 *  M2  copies_at: `<=` -> `<` in the effective_block test        -> R changes
 *  M3  stage_holders: `published_height > X` -> `>= X`     -> (3) at B1 + E
 *  M4  member_ks_impl: grace test `c->boundary` -> `c->boundary + 1`
 *      -> (2) for a member whose grace_until == H + 1
 *  M5  dna_v2_segment_holders_hrw call: pass c->copies_prev for set(H)
 *      -> (3) at the R changes
 *  M6  nodus_sa_holders: `ctx->hn[prev]` -> `ctx->hn[0]` in the count
 *      -> (3) at B - E
 *
 * Flags: register_witness_test (NODUS_WITNESS_INTERNAL_API), EVM runtime
 * only (the generation-6 tables). No environment. Leaves
 * /tmp/test_storage_assign_XXXXXX behind only after a failure (the database
 * of the scenario that failed); a passing scenario removes its own.
 */

#include "storage/nodus_storage_assign.h"

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_storage.h"
#include "witness/nodus_witness_v2_trie.h"
#include "nodus/nodus_chain_config.h"

#include "crypto/hash/qgp_sha3.h"
#include "dnac/dnac.h"
#include "dnac/domain_wire.h"
#include "dnac/ledger_ids.h"
#include "dnac/ledger_roots_v2.h"
#include "evm/trie/evm_trie.h"
#include "evm/trie/evm_trie_full.h"
#include "evm/trie/evm_trie_proof.h"

#include <dirent.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define E_LEN  ((uint64_t)DNAC_EPOCH_LENGTH)
#define NMX    1030u

static int g_checks = 0;
static char g_ctx[128] = "(setup)";

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, \
                __LINE__, (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static nodus_witness_t *g_w;
static char g_dir[128];
static uint8_t g_pk[NMX][DNAC_PUBKEY_SIZE];
static uint8_t g_fp[NMX][64];
static uint8_t g_stranger[64];
static unsigned g_nreg;                 /* registered fixture members      */
static unsigned g_nseg;

typedef struct { unsigned param; uint64_t value, effective, nonce; } cc_t;
static cc_t g_cc[8];
static unsigned g_ncc;

static void put_be64(uint64_t v, uint8_t *o) {
    for (int i = 7; i >= 0; i--) { o[i] = (uint8_t)v; v >>= 8; }
}
static void put_be32(uint32_t v, uint8_t *o) {
    o[0] = (uint8_t)(v >> 24); o[1] = (uint8_t)(v >> 16);
    o[2] = (uint8_t)(v >> 8);  o[3] = (uint8_t)v;
}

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

/* ── the replay chain (the fixture driver of test_ss_storage_rebuild) ── */

static int cc_row(unsigned param, uint64_t value, uint64_t effective,
                  uint64_t nonce) {
    if (g_ncc >= sizeof(g_cc) / sizeof(g_cc[0])) return -1;
    g_cc[g_ncc] = (cc_t){ param, value, effective, nonce };
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db,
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
    g_w->chain_config_cache_warm = false;
    g_ncc++;
    return rc == SQLITE_DONE ? 0 : -1;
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
    if (rc == SQLITE_DONE && i + 1 > g_nreg) g_nreg = i + 1;
    return rc == SQLITE_DONE ? 0 : -1;
}

static void seg_root(unsigned k, uint8_t out[64]) {
    uint8_t pre[16] = "t2-seg.........";
    pre[12] = (uint8_t)k;
    (void)qgp_sha3_512(pre, sizeof(pre), out);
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

/* the generation-5 history: the set of H with members 0..count-1 */
static int plant_set(uint64_t H, unsigned count) {
    uint8_t (*fps)[64] = malloc((count ? count : 1) * 64);
    if (!fps) return -1;
    for (unsigned i = 0; i < count; i++) memcpy(fps[i], g_fp[i], 64);
    sort_fps(fps, count);
    uint8_t sh[64];
    if (dna_v2_storage_set_hash_lim(H, (const uint8_t (*)[64])fps, count,
                                    DNA_V2_STORAGE_SET_LIMIT_GEN6, sh)) {
        free(fps);
        return -1;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_sets "
            "(epoch_start, set_hash, member_count) VALUES (?1, ?2, ?3)", -1,
            &st, NULL) != SQLITE_OK) { free(fps); return -1; }
    sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
    sqlite3_bind_blob(st, 2, sh, 64, SQLITE_STATIC);
    sqlite3_bind_int(st, 3, (int)count);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) { free(fps); return -1; }
    for (unsigned i = 0; i < count; i++) {
        st = NULL;
        if (sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_set_members "
                "(epoch_start, node_fp, fail_streak, grace_until) VALUES "
                "(?1, ?2, 0, 0)", -1, &st, NULL) != SQLITE_OK) {
            free(fps);
            return -1;
        }
        sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
        sqlite3_bind_blob(st, 2, fps[i], 64, SQLITE_STATIC);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) { free(fps); return -1; }
    }
    free(fps);
    return 0;
}

/* one boundary on the replay chain: prune, publish n_new_seg segments,
 * freeze_gen6 (the order of nodus_witness_storage_boundary_apply) */
static int freeze(uint64_t B, size_t R, unsigned n_new_seg) {
    for (unsigned i = 0; i < n_new_seg; i++)
        if (seg_put(g_nseg + 1, B) != 0) return -1;
    nodus_storage_boundary_t out;
    memset(&out, 0, sizeof(out));
    out.n_published = n_new_seg;
    if (sqlx(g_w, "BEGIN IMMEDIATE") != 0) return -1;
    nodus_storage_rule_t rl;       /* the node's reading of param 28 at B */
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

static int64_t count1(const char *sql, uint64_t a) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db, sql, -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)a);
    int64_t v = sqlite3_step(st) == SQLITE_ROW
                    ? (int64_t)sqlite3_column_int64(st, 0) : -1;
    sqlite3_finalize(st);
    return v;
}

/* the active member holding the most current rows, as a fixture index */
static int top_holder(int not_this) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db,
            "SELECT node_fp FROM v2_storage_held ORDER BY held DESC, "
            "node_fp ASC", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int idx = -1;
    while (idx < 0 && sqlite3_step(st) == SQLITE_ROW &&
           sqlite3_column_bytes(st, 0) == 64)
        for (unsigned i = 0; i < g_nreg; i++)
            if (memcmp(sqlite3_column_blob(st, 0), g_fp[i], 64) == 0 &&
                (int)i != not_this) {
                idx = (int)i;
                break;
            }
    sqlite3_finalize(st);
    return idx;
}

/* ── the registry trie store (in memory) ─────────────────────────────── */

typedef struct { uint8_t d[64]; uint8_t *rlp; size_t n; } mnode_t;
typedef struct { mnode_t *v; size_t n, cap; } mstore_t;

static int ms_get(void *ctx, const uint8_t dg[64], uint8_t **rlp, size_t *len) {
    mstore_t *s = ctx;
    for (size_t i = 0; i < s->n; i++)
        if (memcmp(s->v[i].d, dg, 64) == 0) {
            uint8_t *c = malloc(s->v[i].n);
            if (!c) return -2;
            memcpy(c, s->v[i].rlp, s->v[i].n);
            *rlp = c;
            *len = s->v[i].n;
            return 0;
        }
    return 1;
}

static int ms_put(void *ctx, const uint8_t dg[64], const uint8_t *rlp,
                  size_t len) {
    mstore_t *s = ctx;
    for (size_t i = 0; i < s->n; i++)
        if (memcmp(s->v[i].d, dg, 64) == 0) return 0;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 64;
        mnode_t *nv = realloc(s->v, nc * sizeof(*nv));
        if (!nv) return -2;
        s->v = nv;
        s->cap = nc;
    }
    s->v[s->n].rlp = malloc(len);
    if (!s->v[s->n].rlp) return -2;
    memcpy(s->v[s->n].rlp, rlp, len);
    memcpy(s->v[s->n].d, dg, 64);
    s->v[s->n].n = len;
    s->n++;
    return 0;
}

static void ms_free(mstore_t *s) {
    for (size_t i = 0; i < s->n; i++) free(s->v[i].rlp);
    free(s->v);
    memset(s, 0, sizeof(*s));
}

/* ── rows out of the witness database, as the bytes of dnac_storage_rows ─ */

typedef struct { uint8_t *p; size_t n; } buf_t;

/* columns: 'B' a blob (its bytes), 'u' u64 BE, 'w' u32 BE, 'c' one byte */
static int q_rows(const char *sql, const char *cols, buf_t *out) {
    sqlite3_stmt *st = NULL;
    memset(out, 0, sizeof(*out));
    if (sqlite3_prepare_v2(g_w->db, sql, -1, &st, NULL) != SQLITE_OK)
        return -1;
    size_t cap = 0;
    int rc, ret = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && ret == 0) {
        size_t need = 0;
        for (int c = 0; cols[c]; c++)
            need += cols[c] == 'B' ? (size_t)sqlite3_column_bytes(st, c)
                  : cols[c] == 'u' ? 8 : cols[c] == 'w' ? 4 : 1;
        if (out->n + need > cap) {
            size_t nc = cap ? cap * 2 : 4096;
            while (nc < out->n + need) nc *= 2;
            uint8_t *np = realloc(out->p, nc);
            if (!np) { ret = -1; break; }
            out->p = np;
            cap = nc;
        }
        for (int c = 0; cols[c]; c++) {
            uint8_t *o = out->p + out->n;
            if (cols[c] == 'B') {
                size_t b = (size_t)sqlite3_column_bytes(st, c);
                if (b) memcpy(o, sqlite3_column_blob(st, c), b);
                out->n += b;
            } else if (cols[c] == 'u') {
                put_be64((uint64_t)sqlite3_column_int64(st, c), o);
                out->n += 8;
            } else if (cols[c] == 'w') {
                put_be32((uint32_t)sqlite3_column_int64(st, c), o);
                out->n += 4;
            } else {
                *o = (uint8_t)sqlite3_column_int64(st, c);
                out->n += 1;
            }
        }
    }
    sqlite3_finalize(st);
    if (ret != 0 || rc != SQLITE_DONE) { free(out->p); memset(out, 0, sizeof(*out)); return -1; }
    return 0;
}

/* a trie over (key, value) pairs: the root, and the store kept for proofs.
 * The incremental root and the full rebuild must agree. */
static int trie_root2(const uint8_t *keys, size_t klen,
                      const uint8_t (*vals)[64], size_t n, uint8_t root[64],
                      mstore_t *keep) {
    mstore_t ms;
    memset(&ms, 0, sizeof(ms));
    evm_trie_store_t st = { &ms, ms_get, ms_put };
    uint8_t empty[64], inc[64], full[64];
    evm_trie_t *t = NULL;
    int rc = -1;
    if (evm_trie_empty_root(empty) != 0 ||
        evm_trie_open(&st, empty, &t) != 0)
        goto out;
    for (size_t i = 0; i < n; i++)
        if (evm_trie_set(t, keys + i * klen, klen, vals[i], 64) != 0)
            goto out;
    if (evm_trie_commit(t, inc) != 0) goto out;
    {
        evm_trie_full_kv *kv = n ? malloc(n * sizeof(*kv)) : NULL;
        if (n && !kv) goto out;
        for (size_t i = 0; i < n; i++) {
            kv[i].key = keys + i * klen;
            kv[i].key_len = klen;
            kv[i].val = vals[i];
            kv[i].val_len = 64;
        }
        int frc = evm_trie_full_root(kv, n, 1, EVM_TRIE_FULL_SHA3_512, full);
        free(kv);
        if (frc != 0 || memcmp(inc, full, 64) != 0) goto out;
    }
    memcpy(root, inc, 64);
    rc = 0;
out:
    evm_trie_close(t);
    if (rc == 0 && keep) *keep = ms; else ms_free(&ms);
    return rc;
}

/* ── one comparison ──────────────────────────────────────────────────── */

typedef struct {
    buf_t members, sets, segs, cc, reg;
    uint8_t reg_root[64];
    uint8_t asked[3][64];
    unsigned asked_id[3];                 /* fixture index, NMX = stranger */
    size_t n_asked;
    const uint8_t **np;
    size_t *nl;
    uint8_t **node_own;
    size_t n_nodes;
    dna_v2_proof_step_t steps[DNA_V2_PROOF_STEPS_MAX];
    size_t n_steps;
    uint8_t lr[64], app_hash[64];
    uint8_t roots[5][64];                 /* registry sets segs cc stmem   */
} cx_t;

static void cx_free(cx_t *x) {
    free(x->members.p); free(x->sets.p); free(x->segs.p); free(x->cc.p);
    free(x->reg.p);
    for (size_t i = 0; i < x->n_nodes; i++) free(x->node_own[i]);
    free(x->node_own); free(x->np); free(x->nl);
    memset(x, 0, sizeof(*x));
}

/* the chain's tries over the witness's tables, and the proof of leg 5 for
 * `asked` at proof height h */
static int cx_make(cx_t *x, uint64_t h, unsigned me, unsigned other) {
    memset(x, 0, sizeof(*x));
    if (q_rows("SELECT epoch_start, node_fp, fail_streak, grace_until FROM "
               "v2_storage_set_members ORDER BY epoch_start ASC, node_fp ASC",
               "uBwu", &x->members) ||
        q_rows("SELECT epoch_start, set_hash FROM v2_storage_sets ORDER BY "
               "epoch_start ASC", "uB", &x->sets) ||
        q_rows("SELECT k, root, published_height FROM v2_storage_segments "
               "ORDER BY k ASC", "uBu", &x->segs) ||
        q_rows("SELECT param_id, new_value, effective_block, commit_block, "
               "proposal_nonce FROM chain_config_history ORDER BY param_id "
               "ASC, effective_block ASC", "cuuuu", &x->cc))
        return -1;

    /* the registry: a trie over every row of v2_storage_nodes */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db,
            "SELECT node_fp, payee_fp, bond, status, registered_height, "
            "exit_height, fail_streak, grace_until FROM v2_storage_nodes "
            "ORDER BY node_fp ASC", -1, &st, NULL) != SQLITE_OK)
        return -1;
    size_t n = 0, cap = 64;
    uint8_t *keys = malloc(cap * 64);
    uint8_t (*vals)[64] = malloc(cap * 64);
    uint8_t (*rows)[NODUS_SA_REGISTRY_ROW_LEN] = malloc(cap * NODUS_SA_REGISTRY_ROW_LEN);
    if (!keys || !vals || !rows) return -1;
    while (sqlite3_step(st) == SQLITE_ROW) {
        if (n == cap) {
            cap *= 2;
            keys = realloc(keys, cap * 64);
            vals = realloc(vals, cap * 64);
            rows = realloc(rows, cap * NODUS_SA_REGISTRY_ROW_LEN);
            if (!keys || !vals || !rows) return -1;
        }
        uint8_t *r = rows[n];
        memcpy(r, sqlite3_column_blob(st, 0), 64);
        memcpy(r + 64, sqlite3_column_blob(st, 1), 64);
        put_be64((uint64_t)sqlite3_column_int64(st, 2), r + 128);
        r[136] = (uint8_t)sqlite3_column_int64(st, 3);
        put_be64((uint64_t)sqlite3_column_int64(st, 4), r + 137);
        put_be64((uint64_t)sqlite3_column_int64(st, 5), r + 145);
        put_be32((uint32_t)sqlite3_column_int64(st, 6), r + 153);
        put_be64((uint64_t)sqlite3_column_int64(st, 7), r + 157);
        dna_v2_storage_node_row_t d;
        memcpy(d.node_fp, r, 64);
        memcpy(d.payee_fp, r + 64, 64);
        d.bond = (uint64_t)sqlite3_column_int64(st, 2);
        d.status = r[136];
        d.registered_height = (uint64_t)sqlite3_column_int64(st, 4);
        d.exit_height = (uint64_t)sqlite3_column_int64(st, 5);
        d.fail_streak = (uint32_t)sqlite3_column_int64(st, 6);
        d.grace_until = (uint64_t)sqlite3_column_int64(st, 7);
        memcpy(keys + n * 64, r, 64);
        if (dna_v2_storage_node_leaf_hash(&d, vals[n]) != 0) return -1;
        n++;
    }
    sqlite3_finalize(st);
    mstore_t ms;
    if (trie_root2(keys, 64, (const uint8_t (*)[64])vals, n, x->roots[0],
                   &ms) != 0)
        return -1;

    /* asked: me, another registered member, a stranger — ascending */
    const uint8_t *a[3] = { g_fp[me], g_fp[other], g_stranger };
    unsigned id[3] = { me, other, NMX };
    x->n_asked = 3;
    if (other == me) {                     /* one registered member only */
        a[1] = g_stranger;
        id[1] = NMX;
        x->n_asked = 2;
    }
    for (size_t i = 1; i < x->n_asked; i++)
        for (size_t j = i; j > 0 && memcmp(a[j - 1], a[j], 64) > 0; j--) {
            const uint8_t *tp = a[j]; a[j] = a[j - 1]; a[j - 1] = tp;
            unsigned tu = id[j]; id[j] = id[j - 1]; id[j - 1] = tu;
        }
    evm_trie_store_t es = { &ms, ms_get, ms_put };
    evm_trie_proof_set_t set = {0};
    x->reg.p = malloc(3 * NODUS_SA_REGISTRY_ROW_LEN);
    if (!x->reg.p) return -1;
    for (size_t i = 0; i < x->n_asked; i++) {
        memcpy(x->asked[i], a[i], 64);
        x->asked_id[i] = id[i];
        uint8_t path[64];
        if (evm_trie_proof_path_of_key(a[i], 64, path) != 0 ||
            evm_trie_prove_path(&es, x->roots[0], path, &set) != 0)
            return -1;
        for (size_t r = 0; r < n; r++)
            if (memcmp(rows[r], a[i], 64) == 0) {
                memcpy(x->reg.p + x->reg.n, rows[r],
                       NODUS_SA_REGISTRY_ROW_LEN);
                x->reg.n += NODUS_SA_REGISTRY_ROW_LEN;
            }
    }
    if (evm_trie_proof_set_finish(&set) != 0) return -1;
    x->n_nodes = set.n;
    x->node_own = calloc(set.n + 1, sizeof(*x->node_own));
    x->np = calloc(set.n + 1, sizeof(*x->np));
    x->nl = calloc(set.n + 1, sizeof(*x->nl));
    if (!x->node_own || !x->np || !x->nl) return -1;
    for (size_t i = 0; i < set.n; i++) {
        x->node_own[i] = malloc(set.v[i].len);
        if (!x->node_own[i]) return -1;
        memcpy(x->node_own[i], set.v[i].rlp, set.v[i].len);
        x->np[i] = x->node_own[i];
        x->nl[i] = set.v[i].len;
    }
    evm_trie_proof_set_free(&set);
    ms_free(&ms);
    free(keys); free(vals); free(rows);

    /* the other roots: the witness's own loaders and legs */
    uint8_t inc[64], full[64];
    if (nodus_witness_stmem_root(g_w, x->roots[4]) != 0 ||
        nodus_witness_storage_sets_root(g_w, x->roots[1]) != 0 ||
        nodus_witness_v2_trie_build_leg(g_w, 5, inc, full) != 0 ||
        memcmp(inc, x->roots[0], 64) != 0 || memcmp(full, inc, 64) != 0 ||
        nodus_witness_v2_trie_build_leg(g_w, 6, inc, full) != 0 ||
        memcmp(inc, full, 64) != 0 ||
        (memcpy(x->roots[2], inc, 64), 0) ||
        nodus_witness_v2_trie_build_leg(g_w, 13, inc, full) != 0 ||
        memcmp(inc, full, 64) != 0 ||
        (memcpy(x->roots[3], inc, 64), 0))
        return -1;

    /* the composition (as the proof service builds it): legs, a synthetic
     * SYSTEM head, the chain of leg 5 */
    uint8_t core[7][64], stor[4][64], sys[16][64], luh[1][64];
    for (int i = 0; i < 7; i++) memset(core[i], 0x10 + i, 64);
    for (int i = 0; i < 16; i++) memset(sys[i], 0x40 + i, 64);
    memcpy(stor[0], x->roots[0], 64);
    memcpy(stor[1], x->roots[1], 64);
    memset(stor[2], 0xA5, 64);
    memcpy(stor[3], x->roots[2], 64);
    memcpy(sys[2], x->roots[3], 64);
    memcpy(sys[11], x->roots[4], 64);
    if (dna_v2_storage_root_v3(stor[0], stor[1], stor[2], stor[3], sys[8]) != 0)
        return -1;
    dna_v2_domain_head_t head;
    memset(&head, 0, sizeof(head));
    head.domain_id = DNA_DOMAIN_SYSTEM;
    head.domain_height = h;
    head.last_updated_global_height = h;
    head.ruleset_version = 14;
    head.status = (uint8_t)DNA_DOMST_ACTIVE;
    if (dna_v2_system_root_v9(sys[0], sys[1], sys[2], sys[3], sys[4], sys[5],
            sys[6], sys[7], sys[8], sys[9], sys[10], sys[11], sys[12],
            sys[13], sys[14], sys[15], head.domain_state_root) != 0)
        return -1;
    memset(luh[0], 0x77, 64);
    dna_v2_proof_legs_t in;
    memset(&in, 0, sizeof(in));
    in.core = (const uint8_t (*)[64])core;
    in.stor = (const uint8_t (*)[64])stor;
    in.sys = (const uint8_t (*)[64])sys;
    in.heads = &head;
    in.luh = (const uint8_t (*)[64])luh;
    in.n_heads = 1;
    memset(in.replay, 0x88, 64);
    in.sys_v8 = 1;
    in.sys_v9 = 1;
    if (dna_v2_state_proof_cp_build(5, &in, x->steps, &x->n_steps, x->lr,
                                    x->app_hash) != 0)
        return -1;
    return 0;
}

static void cx_in(const cx_t *x, uint64_t h, const uint8_t me[64],
                  nodus_sa_in_t *in) {
    memset(in, 0, sizeof(*in));
    in->h = h;
    in->generation = NODUS_SA_RULESET_GEN;
    memcpy(in->lr, x->lr, 64);
    in->steps = x->steps;
    in->n_steps = x->n_steps;
    in->nodes = x->np;
    in->node_lens = x->nl;
    in->n_nodes = x->n_nodes;
    in->asked = (const uint8_t (*)[64])x->asked;
    in->n_asked = x->n_asked;
    in->header_height = h + 1;
    memcpy(in->app_hash, x->app_hash, 64);
    in->members = (nodus_sa_rows_t){ x->members.p, x->members.n, h };
    in->sets = (nodus_sa_rows_t){ x->sets.p, x->sets.n, h };
    in->segments = (nodus_sa_rows_t){ x->segs.p, x->segs.n, h };
    in->chaincfg = (nodus_sa_rows_t){ x->cc.p, x->cc.n, h };
    in->registry = (nodus_sa_rows_t){ x->reg.p, x->reg.n, h };
    memcpy(in->me, me, 64);
}

static int cmp_fp(const void *a, const void *b) {
    return memcmp(a, b, 64);
}

/* mine and the witness's, at boundary B, for every fixture member */
static int compare_at(uint64_t B, unsigned me, unsigned other, int *events,
                      int allow_empty) {
    cx_t x;
    nodus_sa_in_t in;
    nodus_sa_ctx_t *c = NULL;
    nodus_sa_refusal_t why;
    snprintf(g_ctx, sizeof(g_ctx), "B = %lluE", (unsigned long long)(B / E_LEN));
    const uint64_t h = B + 3;
    CHECK(cx_make(&x, h, me, other) == 0,
          "the rows, tries and proof out of the witness database");
    cx_in(&x, h, g_fp[me], &in);
    int rc = nodus_sa_build(&in, &c, &why);
    if (rc != 0) {
        fprintf(stderr, "refused: %s / %s\n", nodus_sa_status_name(why.status),
                nodus_sa_class_name(why.cls));
        return 1;
    }
    CHECK(c->boundary == B && c->epoch_length == E_LEN, "H and E");
    CHECK(c->have_set_h && c->have_set_prev, "set(H) and set(H - E)");

    /* the registry: the rows of the database */
    for (size_t i = 0; i < x.n_asked; i++) {
        const nodus_sa_reg_t *r = nodus_sa_reg_of(c, x.asked[i]);
        CHECK(r != NULL, "an asked key has a result");
        if (x.asked_id[i] == NMX) {
            CHECK(r->state == NODUS_SA_REG_NOT_REGISTERED, "stranger absent");
        } else {
            CHECK(r->state == NODUS_SA_REG_PROVEN, "registered: proven");
            sqlite3_stmt *st = NULL;
            CHECK(sqlite3_prepare_v2(g_w->db, "SELECT status, fail_streak, "
                  "bond FROM v2_storage_nodes WHERE node_fp = ?1", -1, &st,
                  NULL) == SQLITE_OK, "prepare");
            sqlite3_bind_blob(st, 1, x.asked[i], 64, SQLITE_STATIC);
            CHECK(sqlite3_step(st) == SQLITE_ROW &&
                  r->row.status == (uint8_t)sqlite3_column_int(st, 0) &&
                  r->row.fail_streak == (uint32_t)sqlite3_column_int(st, 1) &&
                  r->row.bond == (uint64_t)sqlite3_column_int64(st, 2),
                  "the proven row equals the database row");
            sqlite3_finalize(st);
        }
    }

    size_t total = 0, n_probe_cut = 0;
    for (unsigned m = 0; m <= g_nreg; m++) {
        const uint8_t *fp = m < g_nreg ? g_fp[m] : g_stranger;
        uint64_t *mine = NULL, *wit = NULL, *pm = NULL;
        size_t nm = 0, nw = 0, npm = 0;
        CHECK(nodus_sa_member_ks(c, fp, &mine, &nm) == 0, "mine: hold list");
        CHECK(nodus_witness_storage_member_ks(g_w, B, fp, &wit, &nw) == 0,
              "witness: member_ks");
        CHECK(nm == nw, "hold list: the same number of segments");
        for (size_t i = 0; i < nm; i++)
            CHECK(mine[i] == wit[i], "hold list: the same segment k");
        total += nm;

        uint64_t *wp = malloc((g_nseg + 1) * sizeof(*wp));
        size_t nwp = 0;
        CHECK(wp != NULL, "alloc");
        CHECK(nodus_sa_probe_ks(c, fp, &pm, &npm) == 0, "mine: probe list");
        int wrc = nodus_witness_storage_eligible_segments(g_w, B, fp, wp,
                                                          g_nseg + 1, &nwp);
        CHECK(wrc == 0, "witness: eligible_segments");
        CHECK(npm == nwp, "probe list: the same number of segments");
        for (size_t i = 0; i < npm; i++)
            CHECK(pm[i] == wp[i], "probe list: the same segment k");
        if (npm < nm) n_probe_cut++;
        free(mine); free(wit); free(pm); free(wp);
    }
    /* where every member of both sets is skipped nothing is held: that is
     * the case of the `skipped` scenario at 10E, nowhere else */
    CHECK(allow_empty ? total == 0 : total > 0,
          "the held lists are empty only where every member is skipped");

    /* the holders of every segment at B and at B - E */
    for (size_t s = 0; s < c->n_seg; s++) {
        for (int prev = 0; prev < 2; prev++) {
            const uint64_t X = prev ? B - E_LEN : B;
            const uint8_t *hp[DNA_V2_STORAGE_HOLDERS_CAP];
            size_t nh = 0;
            uint8_t mine[DNA_V2_STORAGE_HOLDERS_CAP][64];
            uint8_t wit[DNA_V2_STORAGE_HOLDERS_CAP][64];
            size_t nwh = 0;
            CHECK(nodus_sa_holders(c, s, prev, hp, &nh) == 0, "holders");
            for (size_t j = 0; j < nh; j++) memcpy(mine[j], hp[j], 64);
            qsort(mine, nh, 64, cmp_fp);
            CHECK(nodus_witness_storage_holders_at(g_w, c->seg[s].k,
                      c->seg[s].root, X, wit, &nwh) == 0, "witness holders_at");
            CHECK(nh == nwh, "holders: the same number");
            for (size_t j = 0; j < nh; j++)
                CHECK(memcmp(mine[j], wit[j], 64) == 0, "holders: the same fp");
        }
    }
    printf("B=%lluE: hold lists equal (%zu entries), probe lists equal "
           "(%zu members probed on less than they hold), %zu segments\n",
           (unsigned long long)(B / E_LEN), total, n_probe_cut, c->n_seg);
    if (events) *events += (int)n_probe_cut;
    nodus_sa_ctx_free(c);

    /* the same rows claimed at h' = B + E + 1: set(H') is not there */
    {
        cx_t y;
        const uint64_t h2 = B + E_LEN + 1;
        CHECK(cx_make(&y, h2, me, other) == 0, "the proof at h'");
        cx_in(&y, h2, g_fp[me], &in);
        CHECK(nodus_sa_build(&in, &c, &why) == 0, "built at h'");
        CHECK(!c->have_set_h && c->have_set_prev && !c->assigned &&
              c->boundary == B + E_LEN, "set(H') missing, set(H' - E) there");
        uint64_t *ks = NULL;
        size_t n = 0, ne = 0;
        uint64_t one[1];
        CHECK(nodus_sa_member_ks(c, g_fp[me], &ks, &n) == 1 && !ks && n == 0,
              "mine: no assignment");
        nodus_storage_set_t *probe = calloc(1, sizeof(*probe));
        CHECK(probe != NULL, "alloc");
        CHECK(nodus_witness_storage_set_get(g_w, B + E_LEN, probe) == 1,
              "witness: no set at H'");
        free(probe);
        CHECK(nodus_witness_storage_eligible_segments(g_w, B + E_LEN,
                                                      g_fp[me], one, 1,
                                                      &ne) == 1,
              "witness: eligible_segments = 1 (no set)");
        nodus_sa_ctx_free(c);
        cx_free(&y);
    }
    cx_free(&x);
    return 0;
}

/* the first generation-6 boundary: H - E is below B1, the pure side refuses */
static int refusal_at(uint64_t B, unsigned me, unsigned other) {
    cx_t x;
    nodus_sa_in_t in;
    nodus_sa_ctx_t *c = NULL;
    nodus_sa_refusal_t why;
    snprintf(g_ctx, sizeof(g_ctx), "B1 = %lluE", (unsigned long long)(B / E_LEN));
    CHECK(cx_make(&x, B + 3, me, other) == 0, "proof at B1");
    cx_in(&x, B + 3, g_fp[me], &in);
    CHECK(nodus_sa_build(&in, &c, &why) == -1 && c == NULL &&
          why.status == NODUS_SA_RULESET_NOT_IN_FORCE &&
          why.cls == NODUS_SA_CLASS_ROLE,
          "H - E below the first generation-6 boundary: refused");
    cx_free(&x);
    return 0;
}

/* ── the scenarios ───────────────────────────────────────────────────── */

typedef struct {
    const char *name;
    unsigned base, extra;
    unsigned R1, R2;            /* param 25 at 10E and 12E; 0 = no row    */
    int departures, crossings, all_skipped;
    int compare_from;           /* first boundary compared, in E units    */
    unsigned L1, L2;            /* param 28 (STORAGE_FAIL_LIMIT) at 10E and
                                 * 12E; 0 = no row. 24 is a value in range
                                 * (the new rule), 73 is out of range (the
                                 * old rule — NOT an error on either side) */
} scn_t;

static int open_chain(void) {
    g_w = calloc(1, sizeof(*g_w));
    if (!g_w) return -1;
    snprintf(g_dir, sizeof(g_dir), "/tmp/test_storage_assign_XXXXXX");
    if (!mkdtemp(g_dir)) return -1;
    snprintf(g_w->data_path, sizeof(g_w->data_path), "%s", g_dir);
    uint8_t c16[16];
    memset(c16, 0x47, sizeof(c16));
    if (nodus_witness_create_chain_db(g_w, c16) != 0 ||
        nodus_witness_db_migrate_v2s20(g_w) != 0 ||
        nodus_witness_db_migrate_v2s21(g_w) != 0)
        return -1;
    return 0;
}

static void close_chain(void) {
    if (g_w && g_w->db) sqlite3_close(g_w->db);
    free(g_w);
    g_w = NULL;
    if (g_dir[0]) rmrf(g_dir);
    g_dir[0] = 0;
    g_ncc = 0;
    g_nseg = 0;
    g_nreg = 0;
}

static int run_scenario(const scn_t *s) {
    snprintf(g_ctx, sizeof(g_ctx), "%s: setup", s->name);
    CHECK(open_chain() == 0, "the chain database (S21)");
    printf("-- scenario %s: %u + %u members, R 4 -> %u -> %u\n", s->name,
           s->base, s->extra, s->R1 ? s->R1 : 4, s->R2 ? s->R2 : (s->R1 ? s->R1 : 4));

    /* the generation-5 history: sets 3E, 4E, 5E, segments 1..4, the params */
    /* generation-5 sets hold at most 256 members (the cap of that
     * generation: nodus_witness_storage_limits_at) */
    const unsigned old_n = s->base > 200 ? 200 : s->base;
    CHECK(plant_set(3 * E_LEN, old_n) == 0 &&
          plant_set(4 * E_LEN, old_n) == 0 &&
          plant_set(5 * E_LEN, old_n) == 0, "sets");
    for (unsigned i = 0; i < s->base; i++) CHECK(reg_put(i, 1, 0) == 0, "reg");
    for (unsigned k = 1; k <= 4; k++)
        CHECK(seg_put(k, k <= 2 ? 4 * E_LEN : 5 * E_LEN) == 0, "segments");
    /* no genesis here: the epoch-length row genesis writes, by hand */
    CHECK(cc_row(NODUS_SA_EPOCH_PARAM_ID, E_LEN, 0, 0) == 0, "row 202");
    CHECK(cc_row(DNAC_CFG_RULESET_GEN_ROLES, 1, 1, 1) == 0 &&
          cc_row(DNAC_CFG_RULESET_GEN_TRIE, 1, 5 * E_LEN + 2, 2) == 0,
          "params");
    CHECK(sqlx(g_w, "BEGIN IMMEDIATE") == 0 &&
          nodus_witness_storage_gen6_transition(g_w, 5 * E_LEN + 1) == 0 &&
          sqlx(g_w, "COMMIT") == 0, "the edge's storage transition");

    unsigned R = 4;
    uint64_t B = 6 * E_LEN;
    int events = 0;
    /* the proof asks for member 0, member 1 (when there is one) and a
     * stranger */
    const unsigned me = 0, other = s->base > 1 ? 1 : 0;

    /* B1: the first boundary; the pure side refuses */
    snprintf(g_ctx, sizeof(g_ctx), "%s: B1", s->name);
    CHECK(freeze(B, R, 2) == 0, "B1 freeze");
    CHECK(refusal_at(B, me, other) == 0, "refusal at B1");

    int d1 = -1, c1 = -1;
    for (int e = 7; e <= 13; e++) {
        B += E_LEN;
        snprintf(g_ctx, sizeof(g_ctx), "%s: %dE", s->name, e);
        unsigned n_seg = 1;
        if (e == 7 && s->extra >= 1)
            CHECK(reg_put(s->base, 1, 0) == 0, "arrival");
        if (e == 8 && s->departures && s->base >= 3) {
            d1 = top_holder(-1);
            CHECK(d1 >= 0 && reg_put((unsigned)d1, 2, 0) == 0, "departure");
        }
        if (e == 9) {
            if (s->all_skipped) {
                for (unsigned i = 0; i < g_nreg; i++)
                    CHECK(reg_put(i, 1, 3) == 0, "skip every member");
            } else if (s->crossings && s->base >= 3) {
                c1 = top_holder(d1);
                CHECK(c1 >= 0 && reg_put((unsigned)c1, 1, 3) == 0, "crossing");
            }
        }
        if (e == 10 && s->R1) {
            CHECK(cc_row(DNAC_CFG_STORAGE_COPIES, s->R1, B, 3) == 0, "R1");
            R = s->R1;
        }
        if (e == 10 && s->L1)
            CHECK(cc_row(DNAC_CFG_STORAGE_FAIL_LIMIT, s->L1, B, 5) == 0, "L1");
        if (e == 12 && s->L2)
            CHECK(cc_row(DNAC_CFG_STORAGE_FAIL_LIMIT, s->L2, B, 6) == 0, "L2");
        if (e == 11) {
            if (s->all_skipped) {
                for (unsigned i = 0; i < g_nreg; i++)
                    if ((int)i != d1) CHECK(reg_put(i, 1, 0) == 0, "recover");
            } else if (c1 >= 0)
                CHECK(reg_put((unsigned)c1, 1, 0) == 0, "recovery");
        }
        if (e == 12) {
            if (s->extra >= 2) CHECK(reg_put(s->base + 1, 1, 0) == 0, "arrival 2");
            if (s->departures && s->base >= 4) {
                int d2 = top_holder(d1);
                CHECK(d2 >= 0 && reg_put((unsigned)d2, 2, 0) == 0, "departure 2");
            }
            if (s->R2) {
                CHECK(cc_row(DNAC_CFG_STORAGE_COPIES, s->R2, B, 4) == 0, "R2");
                R = s->R2;
            }
        }
        if (e == 13 && s->crossings && s->base >= 3) {
            int c3 = top_holder(d1);
            CHECK(c3 >= 0 && reg_put((unsigned)c3, 1, 3) == 0, "crossing 2");
        }
        CHECK(freeze(B, R, n_seg) == 0, "freeze");
        /* guards: the member that held the most rows left or crossed, so the
         * chain ENDED rows at this boundary — the comparison is not over an
         * unchanged assignment */
        if ((e == 8 && d1 >= 0) ||
            (e == 9 && c1 >= 0 && !s->all_skipped))
            CHECK(count1("SELECT COUNT(*) FROM v2_storage_assign WHERE "
                         "to_h = ?1", B) > 0, "the event ended rows (guard)");
        if (e >= s->compare_from) {
            snprintf(g_ctx, sizeof(g_ctx), "%s: compare at %dE", s->name, e);
            CHECK(compare_at(B, me, other, &events,
                             s->all_skipped && e == 10) == 0, "compare");
        }
    }
    close_chain();
    return 0;
}

int main(void) {
    for (unsigned i = 0; i < NMX; i++) {
        for (size_t j = 0; j < DNAC_PUBKEY_SIZE; j++)
            g_pk[i][j] = (uint8_t)(i * 41u + j * 13u + 7u);
        g_pk[i][0] = (uint8_t)(i & 0xff);
        g_pk[i][1] = (uint8_t)(i >> 8);
        g_pk[i][2] = 0xB3;
        if (qgp_sha3_512(g_pk[i], DNAC_PUBKEY_SIZE, g_fp[i]) != 0) return 1;
    }
    const uint8_t sn[] = "t2-stranger";
    if (qgp_sha3_512(sn, sizeof(sn), g_stranger) != 0) return 1;

    static const scn_t S[] = {
        { "single",  1,    0, 0,  0,  0, 0, 0, 7,  0, 0 },
        { "two",     2,    0, 0,  0,  0, 0, 0, 7,  0, 0 },
        { "four",    4,    0, 5,  0,  1, 1, 0, 7,  0, 0 },
        { "five",    5,    1, 5,  5,  1, 1, 0, 7,  0, 0 },
        { "twelve",  10,   2, 6,  5,  1, 1, 0, 7,  0, 0 },
        { "skipped", 5,    0, 0,  0,  0, 0, 1, 7,  0, 0 },
        { "large",   1024, 0, 16, 5,  0, 1, 0, 12, 0, 0 },
        /* the storage-offline rule: a row of 24 at 10E (the member that
         * crossed at 9E, fail_streak 3, is placed again under limit 24 and
         * out under the old rule; recovered at 11E), a row of 73 at 12E
         * (out of range: the old rule again; the crossing at 13E, fail_streak
         * 3, takes that member out) — the witness and the light program must
         * agree at every boundary, rule included */
        { "limit",   5,    1, 0,  0,  1, 1, 0, 7, 24, 73 },
    };
    for (size_t i = 0; i < sizeof(S) / sizeof(S[0]); i++)
        if (run_scenario(&S[i]) != 0) {
            fprintf(stderr, "test_storage_assign: FAIL\n");
            return 1;
        }
    printf("test_storage_assign: ALL %d checks passed\n", g_checks);
    return 0;
}
