/**
 * @file nodus/tests/test_v2_slash.c
 * @brief HF-10 WP3 (plan docs/plans/approved/2026-12-04-hf10.md §5.3, §5.5,
 *        §6, §15 row T-3): the penalty state machine — phase 6d' (slash
 *        records and committed-evidence rows), boundary step 1d (the cut),
 *        the formula, the window, the UNSTAKED bond-coin cut.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  A. ARITHMETIC (plan §6.4, no database). q = floor(V·S/T) with S = 2^32
 *     uncapped; cut = min(B, floor(B/100) + floor(B·min(3Q, S)/S)).
 *     KATs computed OUTSIDE the C code (python3 integer arithmetic, written
 *     in as literals): power 1/8 alone -> 38.5 %; 7 equal validators, one
 *     alone -> 3 069 999 997 of 7 000 000 000; three together -> 100 %; a
 *     validator capped at 30 % power -> 91 %; saturation at Q = 2^64 - 1 and
 *     at B = 2^63 - 1; B = 0, 1, 99, 100; V > T (crafted P-4 option 1
 *     equivocation) gives q = 2S and the same cut as q = S; a q above u64
 *     (V = 2^63 - 1, T = 1), V < 0 or T <= 0 refused. The cut
 *     boundary X is the first boundary STRICTLY above b (b a boundary ->
 *     b + E; b = k·E + 1 -> b + E - 1), refused above INT64_MAX. The probe
 *     bound floor((N + 2) / E) + 1 equals the compiled 84 and W - 1 epochs
 *     cover the plan's ceiling.
 *  B. PHASE 6d' (plan §5.3, §5.5) on a seeded database: the offender is
 *     resolved from ONE snapshot of the epoch containing m - 2 — validator
 *     v0 (in snapshots 0 and E, not in 2E) is found at m = 2E + 1 and is
 *     NOT found at m = 2E + 2; v4 (only in 2E) the other way round; v3 at
 *     m = 2E (epoch E), m = 1 and m = 0 use the epoch-0 snapshot; a
 *     continuing validator (v1, in every snapshot) is one match, not an
 *     ambiguity; a ruleset-1 snapshot resolves through the migrated
 *     validator_id; a light-client attack not found at the common height is
 *     found at the conflicting height (P-4 option 1). The record carries
 *     kind, the evidence's infraction height, b, X (= b + E for a boundary
 *     b, = b + E - 1 for b = k·E + 1), q, status 1. Once per validator (in
 *     the block and across blocks), one evidence row per item with its OWN
 *     height, a duplicate hash is a fault, and every unresolvable case
 *     (absent / wrong-snapshot address, missing snapshot, malformed entry)
 *     is a fault.
 *  C. STEP 1d on a seeded database. The 38.5 % cut moves stake to the pool
 *     (Σ self_stake + reward_pool conserved), leaves delegations and
 *     total_delegated alone, sets AUTO_RETIRED and decrements active_count
 *     once for ACTIVE / ELIGIBLE and not for RETIRING / AUTO_RETIRED; one Q
 *     serves every record of the boundary; the window [X - (W-1)E, X]
 *     includes the epoch 83E back, excludes 84E back and the future;
 *     saturation takes the whole stake; the UNSTAKED offender's bond coin is
 *     found by the probe at BOTH extremes of plan §6.5 step 5 — evidence at
 *     age N in a non-boundary block with X = unlock, and a boundary block b
 *     = H_grad + 83E with X = b + E — each with the whole 84-boundary
 *     interval, cut partially (amount reduced in place, same nullifier,
 *     same unlock) and 100 % (coin deleted); coin absent, an interval of 85
 *     boundaries, an active_count of 0, a non-boundary height are faults;
 *     the committed-evidence prune keeps height == H - 1 - N and deletes
 *     below it, and does nothing when H - 1 <= N.
 *  D. THE GENERATION GATE ON A REAL CHAIN (plan §4.2 boundary row, §4.4).
 *     Twin version-3 chains (generation 1 — the compiled build resolves no
 *     higher): chain A's block 2 carries a misbehavior list and an
 *     evidence item, and a due slash record is planted for the first
 *     boundary; chain B carries neither. Both are driven through the real
 *     engine to the first boundary: block 2 and the boundary have the SAME
 *     global root on both, no v2_slash_record row is written or cut, no
 *     v2_evidence_committed row exists, the planted record is still status
 *     1 — the byte-identical behaviour below generation 7 (block A-1 judges
 *     the same way: its block-start generation is 6).
 *
 * ── FLAGS / ENVIRONMENT ─────────────────────────────────────────────────
 *  register_witness_test (NODUS_WITNESS_INTERNAL_API); registered under
 *  NODUS_EVM_ENABLED beside test_hf10_trie_legs, whose S21 fixture it
 *  reuses (the trie module the S21 triggers feed is EVM-only; nothing in
 *  slash.c is). The cases
 *  are written in terms of the COMPILED DNAC_EPOCH_LENGTH: the default build
 *  runs them at E = 720; the short-epoch run is the whole-build flag
 *  -DDNAC_EPOCH_LENGTH=15 (there is no per-target define — the library and
 *  the test must agree on E). No environment, no fault injection.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 *  /tmp/test_v2_slash_XXXXXX and /tmp/v2x_slash*_XXXXXX directories,
 *  removed on exit (a crash leaves one).
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ─────────────────────────────────────
 *  - Sections B and C drive nodus_witness_v2_slash_record_block /
 *    nodus_witness_v2_slash_boundary directly with the generation as the
 *    caller's decision: generation 7 has no compiled registry entry before
 *    HF-10 WP4 / WP7 (NODUS_RT_GEN_MAX), so the engine path at generation 7
 *    — block A-1, the A block, a boundary through phases 6d' / 6e, the
 *    cut's touched declarations, roots at SYS v8 — is NOT covered here
 *    (section D covers the generation <= 6 side only). The 1d slot's
 *    position between payday and graduation, the graduation scan bound of
 *    256 and "all members slashed -> an empty next set -> the block fails"
 *    need a generation >= 4 chain driven through the real boundary and
 *    are NOT covered either.
 *  - The seeded snapshots are crafted (not built by commit_next); they pass
 *    the production reader's hash / decode checks, which is all the
 *    resolver reads.
 *  - The grad_id / nullifier of the coin are the epoch module's own
 *    (nodus_witness_v2_epoch_grad_id, covered by test_v2_epoch); a coin
 *    seeded at a wrong boundary would show as a FAULT, never a pass.
 *  - A mutant that recomputes Q after each cut is not distinguished from
 *    the plan's rule by these cases (Q does not filter on status).
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_slash.h"
#include "witness/nodus_witness_validator.h"
#include "witness/nodus_witness_vset.h"
#include "dnac/dnac.h"
#include "dnac/valbind_wire.h"
#include "dnac/vset_wire.h"
#include "crypto/hash/qgp_sha3.h"

#include "v2_genesis_fixture.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", \
                __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

#define E   ((uint64_t)DNAC_EPOCH_LENGTH)
#define S32 ((uint64_t)1 << 32)

/* ── small SQL helpers ─────────────────────────────────────────────────── */

static int sql(sqlite3 *db, const char *s) {
    char *err = NULL;
    if (sqlite3_exec(db, s, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s: %s\n", s, err ? err : "?");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static long long qi(sqlite3 *db, const char *s) {
    sqlite3_stmt *st = NULL;
    long long v = -1;
    if (sqlite3_prepare_v2(db, s, -1, &st, NULL) != SQLITE_OK) return -1;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* ── deterministic keys ────────────────────────────────────────────────── */

#define NV 8
static uint8_t g_pk[NV][DNAC_PUBKEY_SIZE];
static uint8_t g_vid[NV][64];
static uint8_t g_own[NV][64];
static uint8_t g_addr[NV][32];
static uint8_t g_chain[DNA_CHAIN_ID_LEN];

static void keys_init(void) {
    memset(g_chain, 0x6C, sizeof(g_chain));
    for (int k = 0; k < NV; k++) {
        for (int b = 0; b < DNAC_PUBKEY_SIZE; b++)
            g_pk[k][b] = (uint8_t)((b * 31u + (unsigned)k * 7u + 11u) & 0xFF);
        g_pk[k][0] = (uint8_t)(0x10 + k);
        uint8_t pre[2] = { 'V', (uint8_t)k };
        qgp_sha3_512(pre, 2, g_vid[k]);
        pre[0] = 'O';
        qgp_sha3_512(pre, 2, g_own[k]);
        uint8_t full[64];
        qgp_sha3_512(g_pk[k], DNAC_PUBKEY_SIZE, full);
        memcpy(g_addr[k], full, 32);          /* the address, SHA3-512 [0..31] */
    }
}

/* ── fixture: an S21 database with the base tables ─────────────────────── */

typedef struct {
    nodus_witness_t *w;
    char             dir[256];
} fx_t;

static void rmrf(const char *dir) {
    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) { /* best effort */ }
}

static void fx_close(fx_t *fx) {
    if (!fx->w) return;
    if (fx->w->db) sqlite3_close(fx->w->db);
    free(fx->w);
    fx->w = NULL;
    rmrf(fx->dir);
}

static int fx_open(fx_t *fx, long long pool, int active_count) {
    memset(fx, 0, sizeof(*fx));
    fx->w = calloc(1, sizeof(*fx->w));
    if (!fx->w) return -1;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_v2_slash_XXXXXX");
    if (!mkdtemp(fx->dir)) { free(fx->w); fx->w = NULL; return -1; }
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);
    uint8_t id16[16];
    memset(id16, 0x4C, sizeof(id16));
    if (nodus_witness_create_chain_db(fx->w, id16) != 0) return -1;
    if (nodus_witness_db_migrate_v2s20(fx->w) != 0) return -1;
    if (nodus_witness_db_migrate_v2s21(fx->w) != 0) return -1;
    char s[400];
    snprintf(s, sizeof(s),
             "INSERT INTO supply_tracking (id, genesis_supply, total_burned, "
             "total_minted, current_supply, last_tx_hash, last_sequence, "
             "reward_pool) VALUES (1, 0, 0, 0, 0, zeroblob(64), 0, %lld)",
             pool);
    if (sql(fx->w->db, s) != 0) return -1;
    snprintf(s, sizeof(s), "INSERT OR REPLACE INTO validator_stats "
             "(key, value) VALUES ('active_count', %d)", active_count);
    return sql(fx->w->db, s);
}

static int begin(fx_t *fx)    { return sql(fx->w->db, "BEGIN IMMEDIATE"); }
static int commit(fx_t *fx)   { return sql(fx->w->db, "COMMIT"); }
static int rollback(fx_t *fx) { return sql(fx->w->db, "ROLLBACK"); }

/* A v2 validators row + roles row (the statement shapes of the HF-10 WP1
 * trie test). `vid` NULL = g_vid[k]. */
static int seed_val(fx_t *fx, int k, long long stake, long long deleg,
                    int status, const uint8_t *vid) {
    sqlite3_stmt *st = NULL;
    char fp[129];
    memset(fp, 'a', 128);
    fp[128] = '\0';
    if (!vid) vid = g_vid[k];
    if (sqlite3_prepare_v2(fx->w->db,
            "INSERT INTO validators (pubkey_hash, pubkey, self_stake, "
            "total_delegated, external_delegated, commission_bps, "
            "pending_commission_bps, pending_effective_block, status, "
            "active_since_block, unstake_commit_block, "
            "unstake_destination_fp, unstake_destination_pubkey, "
            "last_validator_update_block, consecutive_missed_epochs) VALUES "
            "(?1, ?2, ?3, ?4, ?4, 500, 0, 0, ?5, 1, 0, ?6, x'', 0, 0)", -1,
            &st, NULL) != SQLITE_OK) return -1;
    int ok = sqlite3_bind_blob(st, 1, vid, 64, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_blob(st, 2, g_pk[k], DNAC_PUBKEY_SIZE,
                               SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_int64(st, 3, stake) == SQLITE_OK &&
             sqlite3_bind_int64(st, 4, deleg) == SQLITE_OK &&
             sqlite3_bind_int(st, 5, status) == SQLITE_OK &&
             sqlite3_bind_text(st, 6, fp, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    if (!ok) return -1;
    if (sqlite3_prepare_v2(fx->w->db,
            "INSERT INTO v2_validator_roles (validator_id, owner_fp, "
            "pending_consensus_pubkey, consensus_key_effective_epoch) "
            "VALUES (?1, ?2, zeroblob(2592), 0)", -1, &st, NULL)
        != SQLITE_OK) return -1;
    ok = sqlite3_bind_blob(st, 1, vid, 64, SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_bind_blob(st, 2, g_own[k], 64, SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

/* A snapshot at `epoch_start` of the validators `ks` (ruleset 2, or 1 with
 * no validator_id / owner_fp). */
static int seed_snap(fx_t *fx, uint64_t epoch_start, const int *ks, int n,
                     int ruleset) {
    dna_vset_snapshot_t *s = dna_vset_alloc((uint16_t)n);
    if (!s) return -1;
    s->epoch = epoch_start;
    s->selection_ruleset = (uint32_t)ruleset;
    for (int i = 0; i < n; i++) {
        dna_vset_entry_t *e = &s->entries[i];
        memcpy(e->pubkey, g_pk[ks[i]], DNA_VSET_PUBKEY_LEN);
        memcpy(e->voter_id, g_addr[ks[i]], DNA_VSET_VOTER_ID_LEN);
        if (ruleset == 2) {
            memcpy(e->validator_id, g_vid[ks[i]], 64);
            memcpy(e->owner_fp, g_own[ks[i]], 64);
        }
        e->total_stake = 1000u + (uint64_t)ks[i];
        e->self_bond = 1000u;
        e->commission_bps = 100;
    }
    uint8_t *buf = malloc(DNA_VSET_MAX_ENC_LEN_V2);
    uint8_t hash[DNA_VSET_HASH_LEN];
    size_t len = 0;
    int rc = -1;
    if (buf &&
        dna_vset_encode_ex(s, 2, buf, DNA_VSET_MAX_ENC_LEN_V2, &len) == 0 &&
        dna_vset_hash_ex(s, 2, hash) == 0)
        rc = nodus_witness_vset_insert(fx->w, epoch_start, buf, len, hash, 0);
    free(buf);
    dna_vset_free(&s);
    return rc == 0 ? 0 : -1;
}

static int rec_sql_db(sqlite3 *db, int k, int kind, long long h_e,
                      long long b, long long x, long long q, int status,
                      int src, long long amt) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT INTO v2_slash_record (validator_id, kind, "
            "infraction_height, evidence_block, cut_boundary, q, status, "
            "cut_source, cut_amount) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, "
            "?8, ?9)", -1, &st, NULL) != SQLITE_OK) return -1;
    int ok = sqlite3_bind_blob(st, 1, g_vid[k], 64, SQLITE_STATIC) ==
                 SQLITE_OK &&
             sqlite3_bind_int(st, 2, kind) == SQLITE_OK &&
             sqlite3_bind_int64(st, 3, h_e) == SQLITE_OK &&
             sqlite3_bind_int64(st, 4, b) == SQLITE_OK &&
             sqlite3_bind_int64(st, 5, x) == SQLITE_OK &&
             sqlite3_bind_int64(st, 6, q) == SQLITE_OK &&
             sqlite3_bind_int(st, 7, status) == SQLITE_OK &&
             sqlite3_bind_int(st, 8, src) == SQLITE_OK &&
             sqlite3_bind_int64(st, 9, amt) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

static int rec_sql(fx_t *fx, int k, int kind, long long h_e, long long b,
                   long long x, long long q, int status, int src,
                   long long amt) {
    return rec_sql_db(fx->w->db, k, kind, h_e, b, x, q, status, src, amt);
}

static long long vq(fx_t *fx, int k, const char *col) {
    char s[200];
    char hex[129];
    for (int i = 0; i < 64; i++) snprintf(hex + 2 * i, 3, "%02x", g_vid[k][i]);
    snprintf(s, sizeof(s), "SELECT %s FROM validators WHERE pubkey_hash = "
             "x'%s'", col, hex);
    return qi(fx->w->db, s);
}

static long long rq(fx_t *fx, int k, const char *col) {
    char s[200];
    char hex[129];
    for (int i = 0; i < 64; i++) snprintf(hex + 2 * i, 3, "%02x", g_vid[k][i]);
    snprintf(s, sizeof(s), "SELECT %s FROM v2_slash_record WHERE "
             "validator_id = x'%s'", col, hex);
    return qi(fx->w->db, s);
}

static long long pool_of(fx_t *fx) {
    return qi(fx->w->db, "SELECT reward_pool FROM supply_tracking");
}
static long long active_of(fx_t *fx) {
    return qi(fx->w->db,
              "SELECT value FROM validator_stats WHERE key='active_count'");
}

static nodus_v2_misbehavior_t mk_mis(int type, int k, int64_t h, int64_t conf,
                                     int64_t power, int64_t total) {
    nodus_v2_misbehavior_t m;
    memset(&m, 0, sizeof(m));
    m.type = (uint8_t)type;
    memcpy(m.address, g_addr[k], 32);
    m.address_len = 32;
    m.height = h;
    m.conflicting_height = conf;
    m.power = power;
    m.total_voting_power = total;
    return m;
}

/* ── A. arithmetic ─────────────────────────────────────────────────────── */

static int cut_of(uint64_t b, uint64_t q, uint64_t *out) {
    return nodus_v2_slash_cut(b, q, out);
}

static int test_arith(void) {
    uint64_t q = 0, c = 0, x = 0;

    CHECK(nodus_v2_slash_q(1, 8, &q) == 0 && q == 536870912ull,
          "A1: q(1/8) = 2^29");
    CHECK(cut_of(10000000000ull, q, &c) == 0 && c == 3850000000ull,
          "A1: KAT: power 1/8 alone = 38.5 % (1 % + 37.5 %)");
    OK();

    CHECK(nodus_v2_slash_q(1, 7, &q) == 0 && q == 613566756ull,
          "A2: q(1/7)");
    CHECK(cut_of(7000000000ull, q, &c) == 0 && c == 3069999997ull,
          "A2: 7 equal validators, one alone (1 % + 3/7, rounded down)");
    CHECK(cut_of(7000000000ull, 3 * q, &c) == 0 && c == 7000000000ull,
          "A2: three together: 3 x 3/7 > 1 -> the whole stake");
    OK();

    CHECK(nodus_v2_slash_q(3, 10, &q) == 0 && q == 1288490188ull,
          "A3: q(30 %)");
    CHECK(cut_of(10000000000ull, q, &c) == 0 && c == 9099999994ull,
          "A3: a validator capped at 30 % power, alone -> 91 %");
    OK();

    CHECK(nodus_v2_slash_q(20, 10, &q) == 0 && q == 2 * S32,
          "A4: V > T (crafted option-1 equivocation): q = 2S, uncapped");
    {
        uint64_t c_2s = 0, c_s = 0;
        CHECK(cut_of(10000000000ull, q, &c_2s) == 0 &&
              cut_of(10000000000ull, S32, &c_s) == 0 &&
              c_2s == c_s && c_s == 10000000000ull,
              "A4: q = 2S cuts exactly what q = S cuts (min(3Q, S))");
    }
    CHECK(nodus_v2_slash_q(-1, 10, &q) != 0 &&
          nodus_v2_slash_q(1, 0, &q) != 0 &&
          nodus_v2_slash_q(1, -5, &q) != 0, "A4: V < 0 or T <= 0 refused");
    CHECK(nodus_v2_slash_q(INT64_MAX, 1, &q) != 0,
          "A4: V = 2^63 - 1, T = 1: q does not fit u64 -> refused");
    OK();

    CHECK(cut_of(0, S32, &c) == 0 && c == 0, "A5: B = 0");
    CHECK(cut_of(1, S32 / 3, &c) == 0 && c == 0, "A5: B = 1 rounds to 0");
    CHECK(cut_of(99, 0, &c) == 0 && c == 0 &&
          cut_of(100, 0, &c) == 0 && c == 1, "A5: base floor(B / 100)");
    CHECK(cut_of(123456789ull, 1ull << 28, &c) == 0 && c == 24382714ull,
          "A5: rounding (KAT)");
    CHECK(cut_of(10000000000ull, UINT64_MAX, &c) == 0 &&
          c == 10000000000ull, "A5: Q = 2^64 - 1: 3Q overflows u64, the "
          "whole stake");
    CHECK(cut_of((uint64_t)INT64_MAX, S32, &c) == 0 &&
          c == (uint64_t)INT64_MAX, "A5: B = 2^63 - 1, saturated");
    CHECK(cut_of(1000000000ull, 3 * (1ull << 28), &c) == 0 &&
          c == 572500000ull, "A5: Q = 3 * 2^28 -> 57.25 %");
    OK();

    CHECK(nodus_v2_slash_cut_boundary(0, &x) == 0 && x == E,
          "A6: b = 0 -> E");
    CHECK(nodus_v2_slash_cut_boundary(E, &x) == 0 && x == 2 * E,
          "A6: b a boundary -> b + E (no cut in the carrying block)");
    CHECK(nodus_v2_slash_cut_boundary(E - 1, &x) == 0 && x == E,
          "A6: b = E - 1 -> E");
    CHECK(nodus_v2_slash_cut_boundary(E + 1, &x) == 0 && x == 2 * E &&
          x == (E + 1) + E - 1, "A6: b = E + 1 -> b + E - 1 (the worst case)");
    CHECK(nodus_v2_slash_cut_boundary(7 * E + 3, &x) == 0 && x == 8 * E,
          "A6: mid-epoch");
    CHECK(nodus_v2_slash_cut_boundary((uint64_t)INT64_MAX, &x) != 0,
          "A6: the cut boundary must fit the stored INTEGER");
    OK();

    CHECK((NODUS_V2_SLASH_MAX_AGE_BLOCKS + 2) / E + 1 ==
              NODUS_V2_SLASH_COIN_PROBE_MAX &&
          NODUS_V2_SLASH_COIN_PROBE_MAX == 84 &&
          NODUS_V2_SLASH_WINDOW_EPOCHS == 84 &&
          NODUS_V2_SLASH_MAX_AGE_BLOCKS == 83 * E - 1,
          "A7: N = 83E - 1, 84 probe boundaries, W = 84");
    OK();
    return 0;
}

/* ── B. phase 6d' ──────────────────────────────────────────────────────── */

static int rec_block(fx_t *fx, uint64_t b, const nodus_v2_misbehavior_t *m,
                     size_t nm, const nodus_v2_evidence_item_t *it,
                     size_t ni, uint32_t *rows) {
    return nodus_witness_v2_slash_record_block(fx->w, b, g_chain, m, nm, it,
                                               ni, rows);
}

/* one misbehavior in its own committed transaction; rc and rows out */
static int rec_one(fx_t *fx, uint64_t b, nodus_v2_misbehavior_t m,
                   uint32_t *rows) {
    if (begin(fx) != 0) return -99;
    int rc = rec_block(fx, b, &m, 1, NULL, 0, rows);
    if (rc == 0) {
        if (commit(fx) != 0) return -99;
    } else if (rollback(fx) != 0) {
        return -99;
    }
    return rc;
}

static int test_record(void) {
    fx_t fx;
    CHECK(fx_open(&fx, 0, 8) == 0, "B0: fixture");
    for (int k = 0; k < 7; k++)
        CHECK(seed_val(&fx, k, 1000000000, 0, 0, NULL) == 0, "B0: validator");
    /* v7: the validator_id of a pre-HF-6 (ruleset 1) snapshot entry is the
     * migrated one */
    {
        uint8_t mid[64];
        CHECK(dna_validator_id_migrated(mid, g_chain, g_pk[7]) == 0,
              "B0: migrated id");
        CHECK(seed_val(&fx, 7, 1000000000, 0, 0, mid) == 0, "B0: v7");
        memcpy(g_vid[7], mid, 64);   /* the row key, for the readers below */
    }
    const int s0[]  = { 0, 1, 2 };
    const int sE[]  = { 0, 1, 3 };
    const int s2E[] = { 1, 3, 4, 6 };
    const int s3E[] = { 7 };
    CHECK(seed_snap(&fx, 0, s0, 3, 2) == 0, "B0: snapshot 0");
    CHECK(seed_snap(&fx, E, sE, 3, 2) == 0, "B0: snapshot E");
    CHECK(seed_snap(&fx, 2 * E, s2E, 4, 2) == 0, "B0: snapshot 2E");
    CHECK(seed_snap(&fx, 3 * E, s3E, 1, 1) == 0, "B0: ruleset-1 snapshot 3E");
    uint32_t rows = 0;
    const int64_t P = 1, T = 8;

    /* lag: m = 2E resolves in snapshot E (epoch of m - 2), not 2E */
    CHECK(rec_one(&fx, 2 * E + 5, mk_mis(1, 3, (int64_t)(2 * E), 0, P, T),
                  &rows) == 0 && rows == 1,
          "B1: v3 at m = 2E (snapshot E)");
    CHECK(rq(&fx, 3, "kind") == 1 && rq(&fx, 3, "infraction_height") ==
              (long long)(2 * E) &&
          rq(&fx, 3, "evidence_block") == (long long)(2 * E + 5) &&
          rq(&fx, 3, "cut_boundary") == (long long)(3 * E) &&
          rq(&fx, 3, "q") == (long long)(S32 / 8) &&
          rq(&fx, 3, "status") == 1 && rq(&fx, 3, "cut_source") == 0 &&
          rq(&fx, 3, "cut_amount") == 0,
          "B1: the record's columns (X = 3E for b = 2E + 5)");
    /* m = 2E + 1 still reads snapshot E: v0 (in E, not in 2E) is found */
    CHECK(rec_one(&fx, 3 * E, mk_mis(1, 0, (int64_t)(2 * E + 1), 0, P, T),
                  &rows) == 0 && rows == 1,
          "B2: v0 at m = 2E + 1 (snapshot E)");
    CHECK(rq(&fx, 0, "cut_boundary") == (long long)(4 * E),
          "B2: b a boundary -> X = b + E");
    /* m = 2E + 2 reads snapshot 2E: v0 absent there -> fault, v4 found */
    CHECK(rec_one(&fx, 2 * E + 9, mk_mis(1, 0, (int64_t)(2 * E + 2), 0, P, T),
                  &rows) == -2, "B3: v0 at m = 2E + 2 is not in snapshot 2E: "
          "fault");
    CHECK(rec_one(&fx, 2 * E + 9, mk_mis(1, 4, (int64_t)(2 * E + 1), 0, P, T),
                  &rows) == -2, "B3: v4 at m = 2E + 1 is not in snapshot E: "
          "fault");
    CHECK(rec_one(&fx, 2 * E + 3, mk_mis(1, 4, (int64_t)(2 * E + 2), 0, P, T),
                  &rows) == 0 && rows == 1 &&
          rq(&fx, 4, "cut_boundary") == (long long)(3 * E),
          "B3: v4 at m = 2E + 2 (snapshot 2E)");
    /* heights below 2 use the epoch-0 snapshot; b = E + 1 -> X = b + E - 1 */
    CHECK(rec_one(&fx, E + 1, mk_mis(1, 2, 1, 0, P, T), &rows) == 0 &&
          rows == 1 && rq(&fx, 2, "cut_boundary") == (long long)(2 * E) &&
          rq(&fx, 2, "cut_boundary") == rq(&fx, 2, "evidence_block") +
              (long long)E - 1, "B4: m = 1 -> epoch 0; X = b + E - 1");
    CHECK(rec_one(&fx, 5, mk_mis(1, 1, 0, 0, P, T), &rows) == 0 &&
          rows == 1, "B4: m = 0 -> epoch 0 (v1)");
    /* a continuing validator (v1: in 0, E, 2E) is one match: second item is
     * a no-op (once per validator) */
    CHECK(rec_one(&fx, E + 20, mk_mis(1, 1, (int64_t)(E + 2), 0, P, T),
                  &rows) == 0 && rows == 0 &&
          rq(&fx, 1, "evidence_block") == 5,
          "B5: once per validator across blocks; the first record stays");
    /* ruleset 1: the migrated validator_id */
    CHECK(rec_one(&fx, 3 * E + 5, mk_mis(1, 7, (int64_t)(3 * E + 2), 0, P, T),
                  &rows) == 0 && rows == 1,
          "B6: a ruleset-1 snapshot entry resolves through the migrated id");
    /* LCA: not at the common height, found at the conflicting one */
    CHECK(rec_one(&fx, 2 * E + 20,
                  mk_mis(2, 6, (int64_t)(E + 3), (int64_t)(2 * E + 2), P, T),
                  &rows) == 0 && rows == 1 && rq(&fx, 6, "kind") == 2 &&
          rq(&fx, 6, "infraction_height") == (long long)(E + 3),
          "B7: P-4 option 1: absent at the common height, found at the "
          "conflicting height; infraction = the common height");
    /* a DVE with a conflicting height ignores it (not an LCA): v6 recorded
     * already, use a fresh fixture state below */

    /* once per validator inside ONE block: two items, one row */
    {
        fx_t f2;
        CHECK(fx_open(&f2, 0, 8) == 0, "B8: fixture");
        CHECK(seed_val(&f2, 1, 1000000000, 0, 0, NULL) == 0, "B8: v1");
        CHECK(seed_snap(&f2, 0, s0, 3, 2) == 0,
              "B8: snapshot 0 (only v1's row is read)");
        nodus_v2_misbehavior_t two[2] = {
            mk_mis(1, 1, 3, 0, P, T), mk_mis(1, 1, 4, 0, P, T) };
        CHECK(begin(&f2) == 0, "B8: begin");
        CHECK(rec_block(&f2, 20, two, 2, NULL, 0, &rows) == 0 && rows == 1,
              "B8: two items for one validator in one block: one record");
        CHECK(commit(&f2) == 0, "B8: commit");
        CHECK(rq(&f2, 1, "infraction_height") == 3,
              "B8: the first item of the block wins");
        fx_close(&f2);
    }

    /* faults — each rolled back, nothing left */
    {
        nodus_v2_misbehavior_t m;
        long long before = qi(fx.w->db, "SELECT COUNT(*) FROM "
                              "v2_slash_record");
        m = mk_mis(1, 2, 1, 0, P, T);
        memset(m.address, 0xEE, 32);
        CHECK(rec_one(&fx, 100, m, &rows) == -2,
              "B9: an address in no snapshot entry is a fault");
        CHECK(rec_one(&fx, 9 * E + 5, mk_mis(1, 1, (int64_t)(9 * E), 0, P, T),
                      &rows) == -2, "B9: the snapshot of the epoch holding "
              "m - 2 is absent: a fault, never a skip");
        m = mk_mis(1, 5, 1, 0, P, T);                 /* v5 has a validators
                                                       * row but is in no
                                                       * snapshot */
        CHECK(rec_one(&fx, 100, m, &rows) == -2, "B9: a validator that is "
              "in no snapshot entry cannot be resolved");
        m = mk_mis(1, 2, 1, 0, P, T); m.address_len = 31;
        CHECK(rec_one(&fx, 100, m, &rows) == -2, "B9: address_len != 32");
        m = mk_mis(0, 2, 1, 0, P, T);
        CHECK(rec_one(&fx, 100, m, &rows) == -2, "B9: unknown type");
        m = mk_mis(1, 2, 1, 0, -1, T);
        CHECK(rec_one(&fx, 100, m, &rows) == -2, "B9: negative power");
        m = mk_mis(1, 2, 1, 0, P, 0);
        CHECK(rec_one(&fx, 100, m, &rows) == -2, "B9: zero total power");
        m = mk_mis(1, 2, -1, 0, P, T);
        CHECK(rec_one(&fx, 100, m, &rows) == -2, "B9: negative height");
        CHECK(qi(fx.w->db, "SELECT COUNT(*) FROM v2_slash_record") == before,
              "B9: no fault left a row");
    }
    OK();

    /* committed evidence: one row per item with its OWN height */
    {
        nodus_v2_evidence_item_t it[2];
        memset(it, 0, sizeof(it));
        memset(it[0].hash, 0xA1, 64);
        it[0].height = 5;
        memset(it[1].hash, 0xA2, 64);
        it[1].height = 7;
        CHECK(begin(&fx) == 0, "B10: begin");
        CHECK(rec_block(&fx, 50, NULL, 0, it, 2, &rows) == 0 && rows == 2,
              "B10: two evidence rows");
        CHECK(commit(&fx) == 0, "B10: commit");
        CHECK(qi(fx.w->db, "SELECT height FROM v2_evidence_committed "
                 "ORDER BY hash ASC LIMIT 1") == 5 &&
              qi(fx.w->db, "SELECT height FROM v2_evidence_committed "
                 "ORDER BY hash DESC LIMIT 1") == 7 &&
              qi(fx.w->db, "SELECT COUNT(*) FROM v2_evidence_committed") == 2,
              "B10: each row carries the evidence's own height, not b (50)");
        CHECK(begin(&fx) == 0, "B10: begin 2");
        CHECK(rec_block(&fx, 51, NULL, 0, it, 1, &rows) == -2,
              "B10: a hash already committed is a fault");
        CHECK(rollback(&fx) == 0, "B10: rollback");
        it[0].height = -1;
        memset(it[0].hash, 0xA3, 64);
        CHECK(begin(&fx) == 0, "B10: begin 3");
        CHECK(rec_block(&fx, 51, NULL, 0, it, 1, &rows) == -2,
              "B10: a negative evidence height is a fault");
        CHECK(rollback(&fx) == 0, "B10: rollback 3");
    }
    OK();
    fx_close(&fx);
    return 0;
}

/* ── C. step 1d ────────────────────────────────────────────────────────── */

static int run_1d(fx_t *fx, uint64_t x, nodus_v2_slash_result_t *r) {
    if (begin(fx) != 0) return -99;
    int rc = nodus_witness_v2_slash_boundary(fx->w, x, g_chain, r);
    if (rc == 0) {
        if (commit(fx) != 0) return -99;
    } else if (rollback(fx) != 0) {
        return -99;
    }
    return rc;
}

static int test_cut_self(void) {
    const uint64_t X = 90 * E;
    nodus_v2_slash_result_t r;
    fx_t fx;

    /* C1: KAT 38.5 %, delegators uncut, supply moved not created */
    CHECK(fx_open(&fx, 1000, 3) == 0, "C1: fixture");
    CHECK(seed_val(&fx, 0, 10000000000ll, 5000000000ll, 0, NULL) == 0,
          "C1: validator");
    CHECK(sql(fx.w->db, "INSERT INTO delegations (delegator_hash, "
              "validator_hash, delegator_pubkey, validator_pubkey, amount, "
              "delegated_at_block) VALUES (zeroblob(64), zeroblob(64), x'', "
              "x'', 5000000000, 1)") == 0, "C1: delegation row");
    CHECK(rec_sql(&fx, 0, 1, 100, 200, (long long)X, (long long)(S32 / 8), 1,
                  0, 0) == 0, "C1: record");
    long long tot0 = vq(&fx, 0, "self_stake") + pool_of(&fx);
    CHECK(run_1d(&fx, X, &r) == 0, "C1: step 1d");
    CHECK(r.n_cut == 1 && r.n_retired == 1 && r.cut_total == 3850000000ull,
          "C1: one record, 38.5 % of 10^10");
    CHECK(vq(&fx, 0, "self_stake") == 6150000000ll &&
          vq(&fx, 0, "total_delegated") == 5000000000ll &&
          vq(&fx, 0, "external_delegated") == 5000000000ll,
          "C1: self-stake cut, delegated totals untouched (R2)");
    CHECK(qi(fx.w->db, "SELECT amount FROM delegations") == 5000000000ll,
          "C1: the delegation row is uncut");
    CHECK(vq(&fx, 0, "status") == 3 && active_of(&fx) == 2,
          "C1: ACTIVE -> AUTO_RETIRED, active_count - 1");
    CHECK(pool_of(&fx) == 1000 + 3850000000ll &&
          vq(&fx, 0, "self_stake") + pool_of(&fx) == tot0,
          "C1: the cut went to reward_pool; Σ stake + pool conserved");
    CHECK(rq(&fx, 0, "status") == 2 && rq(&fx, 0, "cut_source") == 1 &&
          rq(&fx, 0, "cut_amount") == 3850000000ll, "C1: record cut");
    fx_close(&fx);
    OK();

    /* C2: statuses; one Q for every record of the boundary */
    CHECK(fx_open(&fx, 0, 5) == 0, "C2: fixture");
    CHECK(seed_val(&fx, 0, 1000000000, 0, 4, NULL) == 0, "C2: ELIGIBLE");
    CHECK(seed_val(&fx, 1, 1000000000, 0, 1, NULL) == 0, "C2: RETIRING");
    CHECK(seed_val(&fx, 2, 1000000000, 0, 3, NULL) == 0, "C2: AUTO_RETIRED");
    for (int k = 0; k < 3; k++)
        CHECK(rec_sql(&fx, k, 1, 100, 200, (long long)X,
                      (long long)(1ull << 28), 1, 0, 0) == 0, "C2: record");
    CHECK(run_1d(&fx, X, &r) == 0, "C2: step 1d");
    CHECK(r.n_cut == 3 && r.n_retired == 1 &&
          r.cut_total == 3 * 572500000ull,
          "C2: Q = 3 x 2^28 serves all three (57.25 % each)");
    CHECK(vq(&fx, 0, "status") == 3 && vq(&fx, 1, "status") == 1 &&
          vq(&fx, 2, "status") == 3,
          "C2: ELIGIBLE -> AUTO_RETIRED; RETIRING and AUTO_RETIRED keep "
          "their status");
    CHECK(active_of(&fx) == 4, "C2: active_count decremented once, for the "
          "ELIGIBLE row only");
    for (int k = 0; k < 3; k++)
        CHECK(vq(&fx, k, "self_stake") == 1000000000ll - 572500000ll &&
              rq(&fx, k, "status") == 2, "C2: each cut the same");
    fx_close(&fx);
    OK();

    /* C3: the window [X - 83E, X] */
    CHECK(fx_open(&fx, 0, 5) == 0, "C3: fixture");
    CHECK(seed_val(&fx, 0, 10000000000ll, 0, 0, NULL) == 0, "C3: target");
    CHECK(seed_val(&fx, 1, 1, 0, 3, NULL) == 0, "C3: in-window earlier");
    CHECK(seed_val(&fx, 2, 1, 0, 3, NULL) == 0, "C3: 84 epochs back");
    CHECK(seed_val(&fx, 3, 1, 0, 0, NULL) == 0, "C3: future");
    CHECK(rec_sql(&fx, 1, 1, 1, 2, (long long)(X - 83 * E),
                  (long long)(1ull << 28), 2, 1, 0) == 0, "C3: R0");
    CHECK(rec_sql(&fx, 2, 1, 1, 2, (long long)(X - 84 * E),
                  (long long)(1ull << 28), 2, 1, 0) == 0, "C3: R1");
    CHECK(rec_sql(&fx, 3, 1, 1, 2, (long long)(X + E),
                  (long long)(1ull << 28), 1, 0, 0) == 0, "C3: future rec");
    CHECK(rec_sql(&fx, 0, 1, 100, 200, (long long)X, (long long)(1ull << 28),
                  1, 0, 0) == 0, "C3: target record");
    CHECK(run_1d(&fx, X, &r) == 0, "C3: step 1d");
    CHECK(r.n_cut == 1 && r.cut_total == 3850000000ull,
          "C3: Q = q(X-83E) + q(X) = 2^29 -> 38.5 %; the record 84E back "
          "and the future one are outside");
    CHECK(rq(&fx, 3, "status") == 1 && vq(&fx, 3, "self_stake") == 1,
          "C3: a record due at X + E is not cut at X");
    fx_close(&fx);
    OK();

    /* C3b: X below the window's span: no underflow */
    CHECK(fx_open(&fx, 0, 5) == 0, "C3b: fixture");
    CHECK(seed_val(&fx, 0, 10000000000ll, 0, 0, NULL) == 0, "C3b: target");
    CHECK(rec_sql(&fx, 0, 1, 1, 2, (long long)(2 * E), (long long)(S32 / 8),
                  1, 0, 0) == 0, "C3b: record");
    CHECK(run_1d(&fx, 2 * E, &r) == 0 && r.cut_total == 3850000000ull,
          "C3b: X = 2E < (W-1)E is fine");
    fx_close(&fx);
    OK();

    /* C4: saturation; a zero stake */
    CHECK(fx_open(&fx, 0, 5) == 0, "C4: fixture");
    CHECK(seed_val(&fx, 0, 1000000000, 0, 0, NULL) == 0, "C4: full");
    CHECK(seed_val(&fx, 1, 0, 0, 0, NULL) == 0, "C4: zero stake");
    CHECK(rec_sql(&fx, 0, 1, 1, 2, (long long)X, (long long)S32, 1, 0, 0)
          == 0 &&
          rec_sql(&fx, 1, 1, 1, 2, (long long)X, (long long)S32, 1, 0, 0)
          == 0, "C4: records");
    CHECK(run_1d(&fx, X, &r) == 0 && r.n_cut == 2 &&
          r.cut_total == 1000000000ull, "C4: the whole stake");
    CHECK(vq(&fx, 0, "self_stake") == 0 && vq(&fx, 0, "status") == 3 &&
          vq(&fx, 1, "self_stake") == 0 && rq(&fx, 1, "cut_amount") == 0,
          "C4: saturated to zero, a zero stake cuts zero");
    fx_close(&fx);
    OK();

    /* C6: active_count 0 cannot absorb the exit */
    CHECK(fx_open(&fx, 0, 0) == 0, "C6: fixture");
    CHECK(seed_val(&fx, 0, 1000000000, 0, 0, NULL) == 0, "C6: validator");
    CHECK(rec_sql(&fx, 0, 1, 1, 2, (long long)X, (long long)S32, 1, 0, 0)
          == 0, "C6: record");
    CHECK(run_1d(&fx, X, &r) == -2, "C6: active_count 0 is a fault");
    CHECK(rq(&fx, 0, "status") == 1 && vq(&fx, 0, "self_stake") ==
          1000000000ll, "C6: nothing landed");
    CHECK(run_1d(&fx, X + 1, &r) == -2 && run_1d(&fx, 0, &r) == -2,
          "C6: a non-boundary height and height 0 are faults");
    fx_close(&fx);
    OK();

    /* C7: the committed-evidence prune */
    CHECK(fx_open(&fx, 0, 0) == 0, "C7: fixture");
    {
        const long long below = (long long)(X - 1 - NODUS_V2_SLASH_MAX_AGE_BLOCKS);
        const long long hs[] = { 0, below - 1, below, (long long)X - 1 };
        for (int i = 0; i < 4; i++) {
            sqlite3_stmt *st = NULL;
            uint8_t h[64];
            memset(h, i + 1, sizeof(h));
            CHECK(sqlite3_prepare_v2(fx.w->db, "INSERT INTO "
                      "v2_evidence_committed (hash, height) VALUES (?1, ?2)",
                      -1, &st, NULL) == SQLITE_OK, "C7: prepare");
            sqlite3_bind_blob(st, 1, h, 64, SQLITE_STATIC);
            sqlite3_bind_int64(st, 2, hs[i]);
            int ok = sqlite3_step(st) == SQLITE_DONE;
            sqlite3_finalize(st);
            CHECK(ok, "C7: seed");
        }
        CHECK(below == (long long)(7 * E), "C7: H - 1 - N = 7E for H = 90E");
        CHECK(run_1d(&fx, X, &r) == 0 && r.n_pruned == 2,
              "C7: heights 0 and below - 1 are pruned");
        CHECK(qi(fx.w->db, "SELECT COUNT(*) FROM v2_evidence_committed "
                 "WHERE height >= 0") == 2 &&
              qi(fx.w->db, "SELECT MIN(height) FROM v2_evidence_committed")
                  == below,
              "C7: height == H - 1 - N stays (not yet expired for a block "
              "after H)");
        CHECK(run_1d(&fx, E, &r) == 0 && r.n_pruned == 0 &&
              qi(fx.w->db, "SELECT COUNT(*) FROM v2_evidence_committed") == 2,
              "C7: H - 1 <= N: nothing is pruned");
    }
    fx_close(&fx);
    OK();
    return 0;
}

/* The bond coin of validator k graduated at boundary hg: the row the
 * graduation writes (column set of nodus_witness_v2_epoch.c v2ep_release_utxo) */
static int seed_coin(fx_t *fx, int k, uint64_t hg, long long amount,
                     uint8_t nul_out[64]) {
    uint8_t gid[64];
    if (nodus_witness_v2_epoch_grad_id(g_chain, hg, g_pk[k], gid) != 0 ||
        nodus_witness_v2_epoch_grad_nullifier(gid, nul_out) != 0)
        return -1;
    char owner[129];
    memset(owner, 'b', 128);
    owner[128] = '\0';
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(fx->w->db,
            "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
            "tx_hash, output_index, block_height, created_at, unlock_block, "
            "domain_id) VALUES (?1, ?2, ?3, zeroblob(64), ?4, 0, ?5, 0, ?6, "
            "1)", -1, &st, NULL) != SQLITE_OK) return -1;
    int ok = sqlite3_bind_blob(st, 1, nul_out, 64, SQLITE_STATIC) ==
                 SQLITE_OK &&
             sqlite3_bind_text(st, 2, owner, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_int64(st, 3, amount) == SQLITE_OK &&
             sqlite3_bind_blob(st, 4, gid, 64, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_int64(st, 5, (sqlite3_int64)hg) == SQLITE_OK &&
             sqlite3_bind_int64(st, 6, (sqlite3_int64)(hg +
                 NODUS_V2_SLASH_WINDOW_EPOCHS * E)) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

static long long coin_amount(fx_t *fx, const uint8_t nul[64]) {
    sqlite3_stmt *st = NULL;
    long long v = -1;
    if (sqlite3_prepare_v2(fx->w->db,
            "SELECT amount FROM utxo_set WHERE nullifier = ?1", -1, &st,
            NULL) != SQLITE_OK) return -2;
    sqlite3_bind_blob(st, 1, nul, 64, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* One UNSTAKED case: the offender graduated at hg; the record carries
 * infraction h_e, block b and X; the coin is cut with q. */
static int coin_case(const char *tag, uint64_t hg, uint64_t h_e, uint64_t b,
                     uint64_t x, uint64_t q, long long amount,
                     long long want_left) {
    fx_t fx;
    nodus_v2_slash_result_t r;
    uint8_t nul[64];
    if (fx_open(&fx, 500, 3) != 0) { fprintf(stderr, "%s: fixture\n", tag);
                                     return 1; }
    int bad = 0;
    long long pool0 = pool_of(&fx);
    /* the probe covers every boundary from ceil((h_e - 1) / E) · E to
     * X - E: the plan's interval, 84 boundaries at both extremes */
    if (seed_val(&fx, 0, 0, 0, 2, NULL) != 0 ||
        seed_coin(&fx, 0, hg, amount, nul) != 0 ||
        rec_sql(&fx, 0, 1, (long long)h_e, (long long)b, (long long)x,
                (long long)q, 1, 0, 0) != 0) bad = 1;
    /* R19: the coin is still locked at X (unlock >= X) */
    if (!bad && !(hg + NODUS_V2_SLASH_WINDOW_EPOCHS * E >= x)) bad = 2;
    if (!bad && run_1d(&fx, x, &r) != 0) bad = 3;
    if (!bad && !(r.n_cut == 1 && r.n_retired == 0 &&
                  r.cut_total == (uint64_t)(amount - want_left))) bad = 4;
    /* coin_amount answers -1 for an ABSENT row: a 100 % cut deletes it */
    if (!bad && coin_amount(&fx, nul) != (want_left > 0 ? want_left : -1))
        bad = 5;
    if (!bad && pool_of(&fx) != pool0 + (amount - want_left)) bad = 6;
    if (!bad && !(rq(&fx, 0, "status") == 2 && rq(&fx, 0, "cut_source") == 2
                  && rq(&fx, 0, "cut_amount") == amount - want_left))
        bad = 7;
    if (!bad && !(vq(&fx, 0, "status") == 2 && vq(&fx, 0, "self_stake") == 0
                  && active_of(&fx) == 3)) bad = 8;
    if (!bad && want_left > 0 &&
        qi(fx.w->db, "SELECT unlock_block FROM utxo_set") !=
            (long long)(hg + NODUS_V2_SLASH_WINDOW_EPOCHS * E)) bad = 9;
    if (!bad && want_left == 0 &&
        qi(fx.w->db, "SELECT COUNT(*) FROM utxo_set") != 0) bad = 10;
    if (bad) fprintf(stderr, "%s: failed at step %d\n", tag, bad);
    fx_close(&fx);
    return bad;
}

static int test_cut_coin(void) {
    const uint64_t Hg = 5 * E;
    /* extreme 1 (plan §6.5 step 5): evidence at age N in a NON-boundary
     * block: h_e = Hg + 1 (the last height the graduate signs), b = h_e +
     * N + 1 (age (b - 1) - h_e = N), X = Hg + 84E = unlock */
    const uint64_t he1 = Hg + 1;
    const uint64_t b1  = he1 + NODUS_V2_SLASH_MAX_AGE_BLOCKS + 1;
    uint64_t x1 = 0;
    CHECK(nodus_v2_slash_cut_boundary(b1, &x1) == 0 && x1 == Hg + 84 * E &&
          (b1 % E) != 0, "C8: extreme 1: X = unlock, b not a boundary");
    CHECK(coin_case("C8 partial", Hg, he1, b1, x1, S32 / 8, 10000000000ll,
                    6150000000ll) == 0,
          "C8: extreme 1, partial: 38.5 % of the coin, same row, same unlock");
    CHECK(coin_case("C8 full", Hg, he1, b1, x1, S32, 10000000000ll, 0) == 0,
          "C8: extreme 1, 100 %: the coin is deleted");
    OK();
    /* extreme 2: a BOUNDARY block b = Hg + 83E, h_e = Hg, X = b + E */
    const uint64_t b2 = Hg + 83 * E;
    uint64_t x2 = 0;
    CHECK(nodus_v2_slash_cut_boundary(b2, &x2) == 0 && x2 == b2 + E &&
          x2 == Hg + 84 * E, "C9: extreme 2: X = b + E = unlock");
    CHECK(coin_case("C9 partial", Hg, Hg, b2, x2, S32 / 8, 10000000000ll,
                    6150000000ll) == 0, "C9: extreme 2, partial");
    CHECK(coin_case("C9 full", Hg, Hg, b2, x2, S32, 10000000000ll, 0) == 0,
          "C9: extreme 2, 100 %");
    OK();
    /* a graduation in the middle of the interval */
    CHECK(coin_case("C10", Hg + 40 * E, Hg, b2, x2, S32 / 8, 777777777ll,
                    478333334ll) == 0,
          "C10: a coin graduated mid-interval is found (cut 299 444 443)");

    /* coin absent: the probe finds nothing -> fault */
    {
        fx_t fx;
        nodus_v2_slash_result_t r;
        CHECK(fx_open(&fx, 0, 3) == 0, "C11: fixture");
        CHECK(seed_val(&fx, 0, 0, 0, 2, NULL) == 0, "C11: UNSTAKED row");
        CHECK(rec_sql(&fx, 0, 1, (long long)Hg, (long long)b2, (long long)x2,
                      (long long)S32, 1, 0, 0) == 0, "C11: record");
        CHECK(run_1d(&fx, x2, &r) == -2, "C11: coin absent = node fault");
        CHECK(rq(&fx, 0, "status") == 1, "C11: nothing landed");
        fx_close(&fx);
    }
    /* an interval of 85 boundaries is outside the bound -> fault, even with
     * the coin present */
    {
        fx_t fx;
        nodus_v2_slash_result_t r;
        uint8_t nul[64];
        CHECK(fx_open(&fx, 0, 3) == 0, "C12: fixture");
        CHECK(seed_val(&fx, 0, 0, 0, 2, NULL) == 0, "C12: UNSTAKED row");
        CHECK(seed_coin(&fx, 0, E, 1000000, nul) == 0, "C12: coin at E");
        CHECK(rec_sql(&fx, 0, 1, 1, 2, (long long)(86 * E), (long long)S32,
                      1, 0, 0) == 0, "C12: record");
        CHECK(run_1d(&fx, 86 * E, &r) == -2,
              "C12: [E, 85E] is 85 boundaries: a fault, not a silent find");
        CHECK(coin_amount(&fx, nul) == 1000000, "C12: the coin is intact");
        fx_close(&fx);
    }
    OK();
    return 0;
}

/* ── D. the generation gate on a real chain ────────────────────────────── */

static int apply_idle(nodus_witness_t *w, uint64_t h,
                      const nodus_v2_misbehavior_t *m, size_t nm,
                      const nodus_v2_evidence_item_t *it, size_t ni,
                      uint8_t root_out[64]) {
    nodus_v2_block_t b;
    memset(&b, 0, sizeof(b));
    b.global_height = h;
    b.epoch = nodus_v2_epoch_for_height(h);
    b.cmt.misbehavior = m;
    b.cmt.misbehavior_len = nm;
    b.cmt.evidence = it;
    b.cmt.evidence_len = ni;
    if (v2x_cmt_apply_ok(w, &b) != 0) return -1;
    if (root_out) memcpy(root_out, b.out_global_root, 64);
    return 0;
}

static int test_gate_engine(void) {
    v2x_chain_t a, b;
    CHECK(v2x_chain_open(&a, "slashA", 0x5C) == 0, "D0: chain A");
    if (v2x_chain_open(&b, "slashB", 0x5C) != 0) {
        v2x_chain_close(&a);
        CHECK(0, "D0: chain B");
    }
    uint8_t ra[64], rb[64];
    nodus_v2_misbehavior_t m = mk_mis(1, 2, 1, 0, 1, 8);
    nodus_v2_evidence_item_t it;
    memset(&it, 0, sizeof(it));
    memset(it.hash, 0xC7, 64);
    it.height = 1;
    int rc = 0;

    /* a planted record due at the first boundary — below generation 7 the
     * boundary's step 1d does not run */
    if (rec_sql_db(a.w->db, 0, 1, 1, 2, (long long)E, (long long)S32, 1, 0, 0)
        != 0) rc = 1;

    if (!rc && (apply_idle(a.w, 1, NULL, 0, NULL, 0, NULL) != 0 ||
                apply_idle(b.w, 1, NULL, 0, NULL, 0, NULL) != 0)) rc = 2;
    if (!rc && (apply_idle(a.w, 2, &m, 1, &it, 1, ra) != 0 ||
                apply_idle(b.w, 2, NULL, 0, NULL, 0, rb) != 0)) rc = 3;
    if (!rc && memcmp(ra, rb, 64) != 0) rc = 4;
    for (uint64_t h = 3; !rc && h <= E; h++) {
        if (apply_idle(a.w, h, NULL, 0, NULL, 0, ra) != 0 ||
            apply_idle(b.w, h, NULL, 0, NULL, 0, rb) != 0) rc = 5;
        else if (memcmp(ra, rb, 64) != 0) rc = 6;
    }
    if (!rc && qi(a.w->db, "SELECT COUNT(*) FROM v2_slash_record") != 1) rc = 7;
    if (!rc && qi(a.w->db, "SELECT status FROM v2_slash_record") != 1) rc = 8;
    if (!rc && qi(a.w->db, "SELECT COUNT(*) FROM v2_evidence_committed") != 0)
        rc = 9;
    if (!rc && qi(a.w->db, "SELECT SUM(self_stake) FROM validators") !=
                   qi(b.w->db, "SELECT SUM(self_stake) FROM validators"))
        rc = 10;
    v2x_chain_close(&a);
    v2x_chain_close(&b);
    if (rc) fprintf(stderr, "test_gate_engine: failed at step %d\n", rc);
    CHECK(rc == 0, "D1: below generation 7 the evidence list and a due "
          "record change no root, row or stake over the first boundary");
    OK();
    return 0;
}

int main(void) {
    keys_init();
    int rc = 0;
    rc = test_arith();
    if (!rc) rc = test_record();
    if (!rc) rc = test_cut_self();
    if (!rc) rc = test_cut_coin();
    if (!rc) rc = test_gate_engine();
    if (rc) {
        fprintf(stderr, "test_v2_slash: FAILED\n");
        return 1;
    }
    printf("test_v2_slash: %d checks passed\n", g_checks);
    return 0;
}
