/**
 * @file test_storage_db.c
 * @brief Light storage node, package 6 — storage.db (src/storage/
 *        nodus_storage_db.h; plan docs/plans/approved/2026-12-23-light-
 *        storage-node.md §6.4, §5.10 rows "storage.db lost or damaged" and
 *        "Directory belongs to another chain", T9's storage.db part).
 *
 * PARAMETERS: schema 1; the chain id is 32 bytes of 0x11 (another: 0x22);
 * every list is small (3 segments, 4 chain-config rows, 2 sets of 3 and 2
 * members, 3 keys, 3 registry rows — one proven absent, one proven, one
 * left out), the hash tests use 5 and 200 heights. Real ML-DSA public keys
 * are not needed: a key row is DNAC_PUBKEY_SIZE bytes of pattern, because
 * the table stores bytes and the verification is nodus_sa_keys_check's.
 *
 * Every case names the ONE-LINE BREAK that makes it fail (a mutation of
 * nodus_storage_db.c), what it leaves behind and how it could pass falsely.
 * All cases write under one mkdtemp directory in $TMPDIR (removed at the
 * end, also after a failure); nothing else is left behind; no environment.
 *
 *  tables       write every table (proven, segments, chain config, sets with
 *               members, registry in the three states, keys, files, hashes)
 *               in ONE transaction, close, open again (state OK, not
 *               CREATED), read every table back: every field equal, sets
 *               and members in order, the registry row's every scalar.
 *               Break: in nodus_sdb_get_registry read `status` from column
 *               4 instead of 5 → the proven row's status differs. Falsely:
 *               a fixture whose neighbouring fields are equal (the fixture
 *               gives every field its own value).
 *  store_ctx    nodus_sdb_store_context of a hand-built context writes what
 *               the context holds — set(H - E) before set(H), keys and
 *               registry — and nothing of a set the context lacks. (The
 *               loader sorts by epoch_start, so the ORDER of writing is not
 *               what is tested; WHICH set is stored under which epoch is.)
 *               Break: in nodus_sdb_store_context write `c->set_h` where
 *               `c->set_prev` goes → set(H - E) reads back with set(H)'s
 *               hash and members and the equality check fails. Falsely: a
 *               context with one set only (this one has both and a second
 *               case with have_set_prev = 0).
 *  replace      a second put of a list REPLACES it (segments, chain config,
 *               sets, registry); keys are MERGED (the old key stays, a
 *               changed key is replaced). Break: drop the DELETE in
 *               nodus_sdb_put_segments → the old rows stay. Falsely: a
 *               second list that is longer than the first (this is shorter).
 *  hashes       put, read, a height never stored is NONE; the same hash
 *               again is fine; ANOTHER hash at a stored height is
 *               ERR_CONFLICT and the whole call stores nothing, also inside
 *               the caller's transaction; prune removes only below; the
 *               segment build's hash source answers 0 / 1 and -1 for no db.
 *               Break: in nodus_sdb_put_hashes use INSERT OR REPLACE → the
 *               conflict is silently taken. Falsely: a conflicting call
 *               whose conflict is its first row (here it is its third row
 *               and the first two must not stay).
 *  files        put / get / replace / delete / list ascending. Break: ORDER
 *               BY removed from the list → rows come in insertion order
 *               (the fixture inserts out of order).
 *  tx_rollback  begin, put, rollback: nothing; begin, put, commit: kept; a
 *               second begin inside a transaction is refused; a put outside
 *               a transaction commits by itself. Break: make rollback a
 *               no-op → the rolled-back rows remain.
 *  tx_cut       a transaction cut in the middle: a child process opens the
 *               file, begins, writes a list and some hashes, and dies with
 *               _exit(0) without commit; the parent opens the file: the
 *               rows committed before are all there, none of the cut
 *               transaction. Break: run `COMMIT` at the end of
 *               nodus_sdb_begin (or open the connection in autocommit
 *               mode) → the cut transaction's rows are there. Falsely: if
 *               the child died before writing anything (it checks every
 *               write and exits 2 otherwise, which the parent checks).
 *  damaged      a file of 1 000 garbage bytes → ERR_DAMAGED; a real file
 *               whose first 16 bytes are overwritten → ERR_DAMAGED; a valid
 *               SQLite file that has other tables → ERR_DAMAGED; an empty
 *               file → CREATED (it is a lost file); after nodus_sdb_delete
 *               the same path opens CREATED. A path in a directory that
 *               does not exist → ERR_IO, NEVER ERR_DAMAGED (a full disk or a
 *               missing directory must not delete a good database). Break:
 *               classify() answering DAMAGED for the default case → the IO
 *               check fails. Falsely: only ever feeding garbage.
 *  other_chain  a file written for chain A opened with chain B →
 *               ERR_OTHER_CHAIN and the file is unchanged (opened with A it
 *               is OK and holds the rows); schema 2 in meta → ERR_SCHEMA.
 *               Break: compare only the first 16 bytes of the chain id
 *               (the fixture's two ids differ in the LAST byte only).
 *  table_shape  a blob of the wrong length in a table (a 63-byte root, a
 *               short key) is ERR_DAMAGED at load, never a short copy.
 *               Break: col_blob without the length check.
 *  types        a numeric column that holds TEXT or a REAL (proven.h,
 *               segments.published_height, chain_config.new_value,
 *               registry.state / bond / fail_streak, set_members.fail_streak
 *               out of range) is ERR_DAMAGED at load, never a converted
 *               number. Break: remove the `!= SQLITE_INTEGER` test in
 *               col_int → the text 'bad' is read as 0. Falsely: a value that
 *               looks like a number ('12') is converted by the column's
 *               affinity before the loader sees it: the fixture uses 'bad'
 *               and 1.5.
 *  positions    chain_config positions 0, 1, 2 … without a gap (a deleted
 *               row, a list that starts at 1) and set_members positions per
 *               epoch the same: ERR_DAMAGED. Break: drop the `pos != n` test
 *               in nodus_sdb_get_chain_config.
 *  open_shape   a missing table, an added column, a renamed column: found by
 *               nodus_sdb_open at once (ERR_DAMAGED). Break: return OK
 *               instead of check_tables() at the end of check_existing.
 *  bounds       the row bounds of the loaders, at the bound (loads) and one
 *               over (ERR_DAMAGED): chain_config 2^20, sets 3, members of a
 *               set 1024, registry 128. (Segments, files and keys are
 *               bounded the same way by 2^22 / 2^22 / 2^20 rows; filling
 *               them would take gigabytes, so those three bounds and the
 *               overflow checks of `grow` are not run.) Break: `>=` to `>` on
 *               any of the four tests.
 *
 * WHAT IT DOES NOT COVER (how it can lie): a disk that is really full
 * (ERR_IO is shown by a missing directory and a read-only open of a
 * directory, not by ENOSPC); a bit flipped inside a stored value (SQLite
 * has no page checksum; the plan gives the file the trust of light.db and
 * every root is recomputed against a proof after a restart); the Windows
 * file layer (the library builds there; this test runs on Linux only).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "storage/nodus_storage_db.h"
#include "storage/nodus_fs.h"

#include <dirent.h>
#include <inttypes.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_checks;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static char g_dir[512];
static uint8_t CHAIN_A[32], CHAIN_B[32];

static void fill(uint8_t *p, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 7u);
}

static void path_of(const char *name, char *out, size_t cap) {
    snprintf(out, cap, "%s/%s", g_dir, name);
}

/* every file of the (flat) test directory, then the directory */
static void rm_tree(void) {
    DIR *d = opendir(g_dir);
    struct dirent *e;
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        char p[1024];
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(p, sizeof(p), "%s/%s", g_dir, e->d_name);
        unlink(p);
    }
    closedir(d);
    rmdir(g_dir);
}

static int open_ok(const char *name, const uint8_t *chain, nodus_sdb_rc_t want,
                   nodus_sdb_t **out) {
    char p[1024];
    path_of(name, p, sizeof(p));
    nodus_sdb_rc_t rc = nodus_sdb_open(p, chain, out);
    if (rc != want)
        fprintf(stderr, "open %s: %s, wanted %s\n", name, nodus_sdb_rc_name(rc),
                nodus_sdb_rc_name(want));
    return rc == want ? 0 : -1;
}

/* ── the fixture ─────────────────────────────────────────────────────── */

#define N_SEG  3
#define N_CC   4
#define N_REG  3
#define N_KEY  3

static nodus_sa_segment_t g_seg[N_SEG];
static nodus_sa_cc_t      g_cc[N_CC];
static nodus_sa_reg_t     g_reg[N_REG];
static nodus_sa_key_t     g_key[N_KEY];
static nodus_sa_set_t     g_sets[2];
static uint8_t            g_set_fp[2][3][64];
static uint32_t           g_set_fail[2][3];
static uint64_t           g_set_grace[2][3];
static nodus_sdb_proven_t g_proven;

static void fixture(void) {
    memset(CHAIN_A, 0x11, sizeof(CHAIN_A));
    memset(CHAIN_B, 0x11, sizeof(CHAIN_B));
    CHAIN_B[31] = 0x22;                      /* differs in the LAST byte */

    for (size_t i = 0; i < N_SEG; i++) {
        g_seg[i].k = i + 1;
        fill(g_seg[i].root, 64, (uint8_t)(0x10 + i));
        g_seg[i].published_height = 1000 * (i + 1) + 5;
    }
    for (size_t i = 0; i < N_CC; i++) {
        g_cc[i].param_id = (uint8_t)(24 + i);
        g_cc[i].new_value = 100 + i;
        g_cc[i].effective_block = 200 + i;
        g_cc[i].commit_block = 300 + i;
        g_cc[i].proposal_nonce = UINT64_MAX - i;   /* above 2^63: 64 bits kept */
    }
    for (size_t s = 0; s < 2; s++) {
        size_t n = s == 0 ? 3 : 2;
        for (size_t i = 0; i < n; i++) {
            fill(g_set_fp[s][i], 64, (uint8_t)(0x40 + s * 16 + i));
            g_set_fail[s][i] = (uint32_t)(i + 1 + s);
            g_set_grace[s][i] = 7000 + s * 100 + i;
        }
        memset(&g_sets[s], 0, sizeof(g_sets[s]));
        g_sets[s].epoch_start = 720u * (s + 1);
        fill(g_sets[s].set_hash, 64, (uint8_t)(0x60 + s));
        g_sets[s].n = n;
        g_sets[s].fp = g_set_fp[s];
        g_sets[s].fail_streak = g_set_fail[s];
        g_sets[s].grace_until = g_set_grace[s];
    }
    memset(g_reg, 0, sizeof(g_reg));
    fill(g_reg[0].fp, 64, 0x01);
    g_reg[0].state = NODUS_SA_REG_NOT_REGISTERED;
    fill(g_reg[1].fp, 64, 0x02);
    g_reg[1].state = NODUS_SA_REG_PROVEN;
    memcpy(g_reg[1].row.node_fp, g_reg[1].fp, 64);
    fill(g_reg[1].row.payee_fp, 64, 0x70);
    g_reg[1].row.bond = 100000;
    g_reg[1].row.status = 2;
    g_reg[1].row.registered_height = 4711;
    g_reg[1].row.exit_height = 99;
    g_reg[1].row.fail_streak = 2;
    g_reg[1].row.grace_until = 5150;
    fill(g_reg[2].fp, 64, 0x03);
    g_reg[2].state = NODUS_SA_REG_UNKNOWN;
    for (size_t i = 0; i < N_KEY; i++) {
        fill(g_key[i].fp, 64, (uint8_t)(0x80 + i));
        fill(g_key[i].pk, DNAC_PUBKEY_SIZE, (uint8_t)(0x90 + i));
    }
    memset(&g_proven, 0, sizeof(g_proven));
    g_proven.h = 12345;
    g_proven.header_height = 12346;
    fill(g_proven.app_hash, 64, 0xa0);
    g_proven.epoch_length = 720;
    fill(g_proven.roots.registry, 64, 0xb0);
    fill(g_proven.roots.sets, 64, 0xb1);
    fill(g_proven.roots.segments, 64, 0xb2);
    fill(g_proven.roots.chaincfg, 64, 0xb3);
    fill(g_proven.roots.stmem, 64, 0xb4);
}

static int same_set(const nodus_sa_set_t *a, const nodus_sa_set_t *b) {
    if (a->epoch_start != b->epoch_start || a->n != b->n ||
        memcmp(a->set_hash, b->set_hash, 64) != 0)
        return 0;
    for (size_t i = 0; i < a->n; i++)
        if (memcmp(a->fp[i], b->fp[i], 64) || a->fail_streak[i] != b->fail_streak[i] ||
            a->grace_until[i] != b->grace_until[i])
            return 0;
    return 1;
}

static int same_reg(const nodus_sa_reg_t *a, const nodus_sa_reg_t *b) {
    if (memcmp(a->fp, b->fp, 64) || a->state != b->state) return 0;
    if (a->state != NODUS_SA_REG_PROVEN) return 1;
    return memcmp(a->row.node_fp, b->row.node_fp, 64) == 0 &&
           memcmp(a->row.payee_fp, b->row.payee_fp, 64) == 0 &&
           a->row.bond == b->row.bond && a->row.status == b->row.status &&
           a->row.registered_height == b->row.registered_height &&
           a->row.exit_height == b->row.exit_height &&
           a->row.fail_streak == b->row.fail_streak &&
           a->row.grace_until == b->row.grace_until;
}

/* every list of the fixture, read back from `db`, equal */
static int check_lists(nodus_sdb_t *db, size_t n_sets) {
    nodus_sa_segment_t *seg = NULL;
    nodus_sa_cc_t *cc = NULL;
    nodus_sa_set_t *sets = NULL;
    nodus_sa_reg_t *reg = NULL;
    nodus_sa_key_t *key = NULL;
    nodus_sdb_proven_t pr;
    size_t n;

    CHECK(nodus_sdb_get_proven(db, &pr) == NODUS_SDB_OK, "proven read");
    CHECK(pr.h == g_proven.h && pr.header_height == g_proven.header_height &&
          pr.epoch_length == g_proven.epoch_length &&
          !memcmp(pr.app_hash, g_proven.app_hash, 64) &&
          !memcmp(&pr.roots, &g_proven.roots, sizeof(pr.roots)),
          "proven equal");

    CHECK(nodus_sdb_get_segments(db, &seg, &n) == NODUS_SDB_OK && n == N_SEG,
          "segments count");
    for (size_t i = 0; i < N_SEG; i++)
        CHECK(seg[i].k == g_seg[i].k && !memcmp(seg[i].root, g_seg[i].root, 64) &&
              seg[i].published_height == g_seg[i].published_height,
              "segment equal");
    free(seg);

    CHECK(nodus_sdb_get_chain_config(db, &cc, &n) == NODUS_SDB_OK && n == N_CC,
          "chain config count");
    for (size_t i = 0; i < N_CC; i++)
        CHECK(cc[i].param_id == g_cc[i].param_id &&
              cc[i].new_value == g_cc[i].new_value &&
              cc[i].effective_block == g_cc[i].effective_block &&
              cc[i].commit_block == g_cc[i].commit_block &&
              cc[i].proposal_nonce == g_cc[i].proposal_nonce,
              "chain config row equal (all 64 bits)");
    free(cc);

    CHECK(nodus_sdb_get_sets(db, &sets, &n) == NODUS_SDB_OK && n == n_sets,
          "set count");
    for (size_t i = 0; i < n_sets; i++)
        CHECK(same_set(&sets[i], &g_sets[i]), "set and members equal, in order");
    nodus_sdb_sets_free(sets, n);

    CHECK(nodus_sdb_get_registry(db, &reg, &n) == NODUS_SDB_OK && n == N_REG,
          "registry count");
    /* read back ORDER BY fp: the fixture's fingerprints ascend (0x01 < 0x02 < 0x03) */
    for (size_t i = 0; i < N_REG; i++)
        CHECK(same_reg(&reg[i], &g_reg[i]), "registry row equal");
    free(reg);

    CHECK(nodus_sdb_get_keys(db, &key, &n) == NODUS_SDB_OK && n == N_KEY,
          "key count");
    for (size_t i = 0; i < N_KEY; i++)
        CHECK(!memcmp(key[i].fp, g_key[i].fp, 64) &&
              !memcmp(key[i].pk, g_key[i].pk, DNAC_PUBKEY_SIZE),
              "key equal");
    free(key);
    return 0;
}

/* ── cases ───────────────────────────────────────────────────────────── */

static int t_tables(void) {
    nodus_sdb_t *db = NULL;
    uint8_t root[64], h[64];
    uint8_t hashes[5][64];

    CHECK(open_ok("tables.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created");
    CHECK(nodus_sdb_get_proven(db, &(nodus_sdb_proven_t){0}) == NODUS_SDB_NONE,
          "nothing proven yet is NONE");
    CHECK(nodus_sdb_begin(db) == NODUS_SDB_OK, "begin");
    CHECK(nodus_sdb_put_proven(db, &g_proven) == NODUS_SDB_OK, "put proven");
    CHECK(nodus_sdb_put_segments(db, g_seg, N_SEG) == NODUS_SDB_OK, "put segments");
    CHECK(nodus_sdb_put_chain_config(db, g_cc, N_CC) == NODUS_SDB_OK, "put cc");
    CHECK(nodus_sdb_put_sets(db, g_sets, 2) == NODUS_SDB_OK, "put sets");
    CHECK(nodus_sdb_put_registry(db, g_reg, N_REG) == NODUS_SDB_OK, "put registry");
    CHECK(nodus_sdb_put_keys(db, g_key, N_KEY) == NODUS_SDB_OK, "put keys");
    fill(root, 64, 0xc0);
    CHECK(nodus_sdb_put_file(db, 5, root) == NODUS_SDB_OK, "put file");
    for (size_t i = 0; i < 5; i++) fill(hashes[i], 64, (uint8_t)(0xd0 + i));
    CHECK(nodus_sdb_put_hashes(db, 17281, (const uint8_t (*)[64])hashes, 5) ==
          NODUS_SDB_OK, "put hashes");
    CHECK(nodus_sdb_commit(db) == NODUS_SDB_OK, "commit");
    CHECK(check_lists(db, 2) == 0, "read back in the same session");
    nodus_sdb_close(db);

    /* a restart */
    CHECK(open_ok("tables.db", CHAIN_A, NODUS_SDB_OK, &db) == 0,
          "reopened (OK, not CREATED)");
    CHECK(check_lists(db, 2) == 0, "read back after the restart");
    CHECK(nodus_sdb_get_file(db, 5, h) == NODUS_SDB_OK && !memcmp(h, root, 64),
          "file root after the restart");
    CHECK(nodus_sdb_hash_at(db, 17283, h) == NODUS_SDB_OK &&
          !memcmp(h, hashes[2], 64), "hash after the restart");
    nodus_sdb_close(db);
    return 0;
}

static int t_store_ctx(void) {
    nodus_sdb_t *db = NULL;
    nodus_sa_ctx_t ctx;
    nodus_sa_set_t *sets = NULL;
    size_t n;

    memset(&ctx, 0, sizeof(ctx));
    ctx.h = g_proven.h;
    ctx.epoch_length = g_proven.epoch_length;
    memcpy(ctx.app_hash, g_proven.app_hash, 64);
    ctx.roots = g_proven.roots;
    /* set(H - E) = g_sets[0] (epoch 720), set(H) = g_sets[1] (epoch 1440) */
    ctx.have_set_prev = 1;
    ctx.set_prev = g_sets[0];
    ctx.have_set_h = 1;
    ctx.set_h = g_sets[1];
    ctx.seg = g_seg;
    ctx.n_seg = N_SEG;
    ctx.cc = g_cc;
    ctx.n_cc = N_CC;
    ctx.keys = g_key;
    ctx.n_keys = N_KEY;
    ctx.reg = g_reg;
    ctx.n_reg = N_REG;

    CHECK(open_ok("ctx.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created");
    CHECK(nodus_sdb_store_context(db, &ctx) == NODUS_SDB_OK, "store context");
    CHECK(nodus_sdb_get_sets(db, &sets, &n) == NODUS_SDB_OK && n == 2,
          "two sets stored");
    CHECK(sets[0].epoch_start == 720 && sets[1].epoch_start == 1440,
          "set(H - E) first, set(H) second");
    CHECK(same_set(&sets[0], &g_sets[0]) && same_set(&sets[1], &g_sets[1]),
          "members equal");
    nodus_sdb_sets_free(sets, n);
    {
        nodus_sdb_proven_t pr;
        CHECK(nodus_sdb_get_proven(db, &pr) == NODUS_SDB_OK &&
              pr.h == ctx.h && pr.header_height == ctx.h + 1,
              "header height is h + 1");
    }

    /* a context without set(H - E) stores one set */
    ctx.have_set_prev = 0;
    CHECK(nodus_sdb_store_context(db, &ctx) == NODUS_SDB_OK, "store again");
    CHECK(nodus_sdb_get_sets(db, &sets, &n) == NODUS_SDB_OK && n == 1 &&
          sets[0].epoch_start == 1440, "only the set the context holds");
    nodus_sdb_sets_free(sets, n);
    nodus_sdb_close(db);
    return 0;
}

static int t_replace(void) {
    nodus_sdb_t *db = NULL;
    nodus_sa_segment_t *seg = NULL;
    nodus_sa_key_t *key = NULL, k2;
    nodus_sa_reg_t *reg = NULL;
    nodus_sa_set_t *sets = NULL;
    size_t n;

    CHECK(open_ok("replace.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created");
    CHECK(nodus_sdb_put_segments(db, g_seg, N_SEG) == NODUS_SDB_OK, "3 segments");
    CHECK(nodus_sdb_put_segments(db, g_seg + 1, 1) == NODUS_SDB_OK, "1 segment");
    CHECK(nodus_sdb_get_segments(db, &seg, &n) == NODUS_SDB_OK && n == 1 &&
          seg[0].k == 2, "the second put replaced the first");
    free(seg);
    CHECK(nodus_sdb_put_segments(db, NULL, 0) == NODUS_SDB_OK, "empty list");
    CHECK(nodus_sdb_get_segments(db, &seg, &n) == NODUS_SDB_OK && n == 0 && !seg,
          "an empty list reads back empty");

    CHECK(nodus_sdb_put_sets(db, g_sets, 2) == NODUS_SDB_OK, "2 sets");
    CHECK(nodus_sdb_put_sets(db, g_sets + 1, 1) == NODUS_SDB_OK, "1 set");
    CHECK(nodus_sdb_get_sets(db, &sets, &n) == NODUS_SDB_OK && n == 1 &&
          same_set(&sets[0], &g_sets[1]), "one set, and none of the old members");
    nodus_sdb_sets_free(sets, n);

    CHECK(nodus_sdb_put_registry(db, g_reg, N_REG) == NODUS_SDB_OK, "3 rows");
    CHECK(nodus_sdb_put_registry(db, g_reg, 1) == NODUS_SDB_OK, "1 row");
    CHECK(nodus_sdb_get_registry(db, &reg, &n) == NODUS_SDB_OK && n == 1, "1 row read");
    free(reg);

    /* keys merge: the old ones stay, a changed one is replaced */
    CHECK(nodus_sdb_put_keys(db, g_key, N_KEY) == NODUS_SDB_OK, "3 keys");
    k2 = g_key[1];
    k2.pk[0] ^= 0xff;
    CHECK(nodus_sdb_put_keys(db, &k2, 1) == NODUS_SDB_OK, "one changed key");
    CHECK(nodus_sdb_get_keys(db, &key, &n) == NODUS_SDB_OK && n == N_KEY,
          "all three keys are still there");
    CHECK(!memcmp(key[0].pk, g_key[0].pk, DNAC_PUBKEY_SIZE) &&
          !memcmp(key[1].pk, k2.pk, DNAC_PUBKEY_SIZE) &&
          !memcmp(key[2].pk, g_key[2].pk, DNAC_PUBKEY_SIZE),
          "the changed key replaced, the others untouched");
    free(key);
    nodus_sdb_close(db);
    return 0;
}

static int t_hashes(void) {
    nodus_sdb_t *db = NULL;
    uint8_t hs[8][64], got[64];
    nodus_seg_hash_src_t src;

    for (size_t i = 0; i < 8; i++) fill(hs[i], 64, (uint8_t)(0x20 + i));
    CHECK(open_ok("hashes.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created");
    CHECK(nodus_sdb_put_hashes(db, 100, (const uint8_t (*)[64])hs, 5) ==
          NODUS_SDB_OK, "heights 100..104");
    CHECK(nodus_sdb_hash_at(db, 102, got) == NODUS_SDB_OK && !memcmp(got, hs[2], 64),
          "height 102");
    CHECK(nodus_sdb_hash_at(db, 105, got) == NODUS_SDB_NONE, "105 never stored");
    CHECK(nodus_sdb_hash_at(db, 99, got) == NODUS_SDB_NONE, "99 never stored");
    /* the same hashes again, and an overlap that agrees */
    CHECK(nodus_sdb_put_hashes(db, 100, (const uint8_t (*)[64])hs, 5) ==
          NODUS_SDB_OK, "the same again");
    CHECK(nodus_sdb_put_hashes(db, 103, (const uint8_t (*)[64])(hs + 3), 5) ==
          NODUS_SDB_OK, "an overlap that agrees extends the range");
    CHECK(nodus_sdb_hash_at(db, 107, got) == NODUS_SDB_OK && !memcmp(got, hs[7], 64),
          "107 stored by the overlap");

    /* A conflict at the THIRD row of a call: the two new rows before it must
     * not stay. Height 150 is stored first, so that the call 148 .. 150 has
     * two new heights below a height that disagrees. */
    {
        uint8_t row[3][64];
        fill(row[0], 64, 0x31);                     /* 148: new            */
        fill(row[1], 64, 0x32);                     /* 149: new            */
        fill(row[2], 64, 0x33);                     /* 150: stored below   */
        CHECK(nodus_sdb_put_hashes(db, 150, (const uint8_t (*)[64])(row + 2), 1) ==
              NODUS_SDB_OK, "height 150 alone");
        row[2][9] ^= 1;                             /* now another hash    */
        CHECK(nodus_sdb_put_hashes(db, 148, (const uint8_t (*)[64])row, 3) ==
              NODUS_SDB_ERR_CONFLICT, "150 is another hash: conflict");
        CHECK(nodus_sdb_hash_at(db, 148, got) == NODUS_SDB_NONE &&
              nodus_sdb_hash_at(db, 149, got) == NODUS_SDB_NONE,
              "the two new rows before the conflict did not stay");
    }

    /* the same inside the caller's transaction: all of the call or none of
     * it, and what the transaction held before the call stays until the
     * caller decides */
    {
        uint8_t row[3][64];
        fill(row[0], 64, 0x41);                     /* 348: new            */
        fill(row[1], 64, 0x42);                     /* 349: new            */
        fill(row[2], 64, 0x43);                     /* 350                 */
        CHECK(nodus_sdb_put_hashes(db, 350, (const uint8_t (*)[64])(row + 2), 1) ==
              NODUS_SDB_OK, "height 350 alone");
        CHECK(nodus_sdb_begin(db) == NODUS_SDB_OK, "begin");
        CHECK(nodus_sdb_put_hashes(db, 300, (const uint8_t (*)[64])row, 1) ==
              NODUS_SDB_OK, "300 inside the transaction");
        row[2][9] ^= 1;
        CHECK(nodus_sdb_put_hashes(db, 348, (const uint8_t (*)[64])row, 3) ==
              NODUS_SDB_ERR_CONFLICT, "350 is another hash: conflict");
        CHECK(nodus_sdb_hash_at(db, 348, got) == NODUS_SDB_NONE &&
              nodus_sdb_hash_at(db, 349, got) == NODUS_SDB_NONE,
              "nothing of the failed call, inside the transaction");
        CHECK(nodus_sdb_hash_at(db, 300, got) == NODUS_SDB_OK,
              "what the transaction held before the call is still there");
        nodus_sdb_rollback(db);
        CHECK(nodus_sdb_hash_at(db, 300, got) == NODUS_SDB_NONE, "rolled back");
    }

    /* prune only below */
    CHECK(nodus_sdb_prune_hashes_below(db, 104) == NODUS_SDB_OK, "prune below 104");
    CHECK(nodus_sdb_hash_at(db, 103, got) == NODUS_SDB_NONE, "103 gone");
    CHECK(nodus_sdb_hash_at(db, 104, got) == NODUS_SDB_OK, "104 stays");

    /* the segment build's source */
    src = nodus_sdb_hash_src(db);
    CHECK(src.hash_at(src.ctx, 104, got) == 0 && !memcmp(got, hs[4], 64), "found = 0");
    CHECK(src.hash_at(src.ctx, 103, got) == 1, "absent = 1");
    src = nodus_sdb_hash_src(NULL);
    CHECK(src.hash_at(src.ctx, 104, got) == -1, "no db = -1");
    nodus_sdb_close(db);
    return 0;
}

static int t_files(void) {
    nodus_sdb_t *db = NULL;
    uint8_t r5[64], r3[64], r9[64], got[64];
    uint64_t *ks = NULL;
    uint8_t (*roots)[64] = NULL;
    size_t n;

    fill(r5, 64, 5);
    fill(r3, 64, 3);
    fill(r9, 64, 9);
    CHECK(open_ok("files.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created");
    CHECK(nodus_sdb_put_file(db, 5, r5) == NODUS_SDB_OK, "5");
    CHECK(nodus_sdb_put_file(db, 9, r9) == NODUS_SDB_OK, "9");
    CHECK(nodus_sdb_put_file(db, 3, r3) == NODUS_SDB_OK, "3 (out of order)");
    CHECK(nodus_sdb_put_file(db, 0, r3) == NODUS_SDB_ERR_ARG, "k = 0 refused");
    CHECK(nodus_sdb_list_files(db, &ks, &roots, &n) == NODUS_SDB_OK && n == 3 &&
          ks[0] == 3 && ks[1] == 5 && ks[2] == 9, "ascending");
    CHECK(!memcmp(roots[0], r3, 64) && !memcmp(roots[1], r5, 64) &&
          !memcmp(roots[2], r9, 64), "roots follow their k");
    free(ks);
    free(roots);
    CHECK(nodus_sdb_put_file(db, 5, r9) == NODUS_SDB_OK, "5 again, another root");
    CHECK(nodus_sdb_get_file(db, 5, got) == NODUS_SDB_OK && !memcmp(got, r9, 64),
          "replaced");
    CHECK(nodus_sdb_del_file(db, 5) == NODUS_SDB_OK, "delete 5");
    CHECK(nodus_sdb_get_file(db, 5, got) == NODUS_SDB_NONE, "5 gone");
    CHECK(nodus_sdb_del_file(db, 5) == NODUS_SDB_OK, "deleting an absent file is fine");
    nodus_sdb_close(db);
    return 0;
}

static int t_tx_rollback(void) {
    nodus_sdb_t *db = NULL;
    nodus_sa_segment_t *seg = NULL;
    size_t n;

    CHECK(open_ok("tx.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created");
    CHECK(nodus_sdb_begin(db) == NODUS_SDB_OK, "begin");
    CHECK(nodus_sdb_begin(db) == NODUS_SDB_ERR_ARG, "a second begin is refused");
    CHECK(nodus_sdb_put_segments(db, g_seg, N_SEG) == NODUS_SDB_OK, "put");
    nodus_sdb_rollback(db);
    CHECK(nodus_sdb_get_segments(db, &seg, &n) == NODUS_SDB_OK && n == 0,
          "rolled back: nothing");
    CHECK(nodus_sdb_commit(db) == NODUS_SDB_ERR_ARG, "commit without begin is refused");

    CHECK(nodus_sdb_begin(db) == NODUS_SDB_OK, "begin");
    CHECK(nodus_sdb_put_segments(db, g_seg, N_SEG) == NODUS_SDB_OK, "put");
    CHECK(nodus_sdb_commit(db) == NODUS_SDB_OK, "commit");
    CHECK(nodus_sdb_get_segments(db, &seg, &n) == NODUS_SDB_OK && n == N_SEG,
          "committed");
    free(seg);

    /* a put outside a transaction commits by itself */
    CHECK(nodus_sdb_put_segments(db, g_seg, 2) == NODUS_SDB_OK, "bare put");
    nodus_sdb_close(db);
    CHECK(open_ok("tx.db", CHAIN_A, NODUS_SDB_OK, &db) == 0, "reopen");
    CHECK(nodus_sdb_get_segments(db, &seg, &n) == NODUS_SDB_OK && n == 2,
          "the bare put is on disk");
    free(seg);
    nodus_sdb_close(db);
    return 0;
}

static int t_tx_cut(void) {
    nodus_sdb_t *db = NULL;
    nodus_sa_segment_t *seg = NULL;
    nodus_sa_cc_t *cc = NULL;
    uint8_t got[64];
    size_t n;
    pid_t pid;
    int st = 0;

    CHECK(open_ok("cut.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created");
    CHECK(nodus_sdb_put_segments(db, g_seg, 1) == NODUS_SDB_OK, "committed: 1 segment");
    nodus_sdb_close(db);

    fflush(NULL);
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        /* the child: write a whole refresh, never commit, die */
        uint8_t hs[50][64];
        nodus_sdb_t *c = NULL;
        char p[1024];
        for (size_t i = 0; i < 50; i++) fill(hs[i], 64, (uint8_t)i);
        path_of("cut.db", p, sizeof(p));
        if (nodus_sdb_open(p, CHAIN_A, &c) != NODUS_SDB_OK) _exit(2);
        if (nodus_sdb_begin(c) != NODUS_SDB_OK) _exit(2);
        if (nodus_sdb_put_segments(c, g_seg, N_SEG) != NODUS_SDB_OK) _exit(2);
        if (nodus_sdb_put_chain_config(c, g_cc, N_CC) != NODUS_SDB_OK) _exit(2);
        if (nodus_sdb_put_hashes(c, 1000, (const uint8_t (*)[64])hs, 50) !=
            NODUS_SDB_OK) _exit(2);
        _exit(0);                         /* no commit, no close */
    }
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "the child wrote its whole transaction and died without a commit");

    CHECK(open_ok("cut.db", CHAIN_A, NODUS_SDB_OK, &db) == 0, "open after the cut");
    CHECK(nodus_sdb_get_segments(db, &seg, &n) == NODUS_SDB_OK && n == 1 &&
          seg[0].k == 1, "the committed segment is there, the cut ones are not");
    free(seg);
    CHECK(nodus_sdb_get_chain_config(db, &cc, &n) == NODUS_SDB_OK && n == 0,
          "no chain config of the cut transaction");
    CHECK(nodus_sdb_hash_at(db, 1000, got) == NODUS_SDB_NONE &&
          nodus_sdb_hash_at(db, 1049, got) == NODUS_SDB_NONE,
          "no hash of the cut transaction");
    /* and the file works afterwards */
    CHECK(nodus_sdb_put_segments(db, g_seg, N_SEG) == NODUS_SDB_OK, "a new put");
    nodus_sdb_close(db);
    return 0;
}

static int write_file(const char *name, const void *p, size_t n) {
    char path[1024];
    FILE *f;
    path_of(name, path, sizeof(path));
    f = fopen(path, "wb");
    if (!f) return -1;
    if (fwrite(p, 1, n, f) != n) { fclose(f); return -1; }
    return fclose(f);
}

static int t_damaged(void) {
    nodus_sdb_t *db = NULL;
    uint8_t junk[1000];
    char path[1024];
    sqlite3 *raw;

    for (size_t i = 0; i < sizeof(junk); i++) junk[i] = (uint8_t)(i * 31u + 7u);
    CHECK(write_file("garbage.db", junk, sizeof(junk)) == 0, "write garbage");
    CHECK(open_ok("garbage.db", CHAIN_A, NODUS_SDB_ERR_DAMAGED, &db) == 0 && !db,
          "a file of garbage is DAMAGED");

    /* a real file with its first 16 bytes overwritten */
    CHECK(open_ok("magic.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created");
    CHECK(nodus_sdb_put_segments(db, g_seg, N_SEG) == NODUS_SDB_OK, "rows");
    nodus_sdb_close(db);
    path_of("magic.db", path, sizeof(path));
    {
        FILE *f = fopen(path, "r+b");
        CHECK(f != NULL, "open magic.db");
        CHECK(fwrite(junk, 1, 16, f) == 16, "overwrite the header");
        fclose(f);
    }
    CHECK(open_ok("magic.db", CHAIN_A, NODUS_SDB_ERR_DAMAGED, &db) == 0,
          "a overwritten SQLite header is DAMAGED");

    /* a valid SQLite file that is not a storage.db */
    path_of("other.db", path, sizeof(path));
    CHECK(sqlite3_open(path, &raw) == SQLITE_OK, "raw open");
    CHECK(sqlite3_exec(raw, "CREATE TABLE x(a); INSERT INTO x VALUES(1)", NULL, NULL,
                       NULL) == SQLITE_OK, "raw table");
    sqlite3_close(raw);
    CHECK(open_ok("other.db", CHAIN_A, NODUS_SDB_ERR_DAMAGED, &db) == 0,
          "tables that are not ours: DAMAGED");

    /* a valid file whose meta is there but a table is not: found at once */
    CHECK(open_ok("notable.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created");
    nodus_sdb_close(db);
    path_of("notable.db", path, sizeof(path));
    CHECK(sqlite3_open(path, &raw) == SQLITE_OK, "raw open");
    CHECK(sqlite3_exec(raw, "DROP TABLE segments", NULL, NULL, NULL) == SQLITE_OK,
          "drop a table");
    sqlite3_close(raw);
    CHECK(open_ok("notable.db", CHAIN_A, NODUS_SDB_ERR_DAMAGED, &db) == 0 && !db,
          "a missing table is DAMAGED at open, not at the first load");

    /* an empty file is a lost file: a new database */
    CHECK(write_file("empty.db", "", 0) == 0, "empty file");
    CHECK(open_ok("empty.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "empty = CREATED");
    nodus_sdb_close(db);

    /* damaged → delete → create */
    path_of("garbage.db", path, sizeof(path));
    CHECK(nodus_sdb_delete(path) == 0, "delete");
    CHECK(open_ok("garbage.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0,
          "after the delete the path opens CREATED");
    nodus_sdb_close(db);
    CHECK(nodus_sdb_delete(path) == 0 && nodus_sdb_delete(path) == 0,
          "deleting an absent file is fine");

    /* the disk, not the file: a directory that is not there */
    snprintf(path, sizeof(path), "%s/nope/storage.db", g_dir);
    CHECK(nodus_sdb_open(path, CHAIN_A, &db) == NODUS_SDB_ERR_IO && !db,
          "an unreachable path is ERR_IO, never DAMAGED");
    /* a directory where the file should be */
    snprintf(path, sizeof(path), "%s", g_dir);
    CHECK(nodus_sdb_open(path, CHAIN_A, &db) == NODUS_SDB_ERR_IO,
          "a directory in place of the file is ERR_IO");
    return 0;
}

static int t_other_chain(void) {
    nodus_sdb_t *db = NULL;
    nodus_sa_segment_t *seg = NULL;
    char path[1024];
    sqlite3 *raw;
    size_t n;
    struct stat a, b;

    CHECK(open_ok("chain.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created for A");
    CHECK(nodus_sdb_put_segments(db, g_seg, N_SEG) == NODUS_SDB_OK, "rows");
    nodus_sdb_close(db);
    path_of("chain.db", path, sizeof(path));
    CHECK(stat(path, &a) == 0, "stat");
    CHECK(open_ok("chain.db", CHAIN_B, NODUS_SDB_ERR_OTHER_CHAIN, &db) == 0 && !db,
          "chain B refused (the ids differ in the last byte)");
    CHECK(stat(path, &b) == 0 && a.st_size == b.st_size && a.st_mtime == b.st_mtime,
          "the refused file is untouched");
    CHECK(open_ok("chain.db", CHAIN_A, NODUS_SDB_OK, &db) == 0, "A opens");
    CHECK(nodus_sdb_get_segments(db, &seg, &n) == NODUS_SDB_OK && n == N_SEG,
          "and holds its rows");
    free(seg);
    nodus_sdb_close(db);

    CHECK(sqlite3_open(path, &raw) == SQLITE_OK, "raw open");
    CHECK(sqlite3_exec(raw, "UPDATE meta SET value=x'00000002' WHERE key='schema'",
                       NULL, NULL, NULL) == SQLITE_OK, "schema 2");
    sqlite3_close(raw);
    CHECK(open_ok("chain.db", CHAIN_A, NODUS_SDB_ERR_SCHEMA, &db) == 0 && !db,
          "another schema number is refused as such");
    return 0;
}

static int t_table_shape(void) {
    nodus_sdb_t *db = NULL;
    nodus_sa_segment_t *seg = NULL;
    nodus_sa_key_t *key = NULL;
    char path[1024];
    sqlite3 *raw;
    size_t n;

    CHECK(open_ok("shape.db", CHAIN_A, NODUS_SDB_CREATED, &db) == 0, "created");
    CHECK(nodus_sdb_put_segments(db, g_seg, N_SEG) == NODUS_SDB_OK, "segments");
    CHECK(nodus_sdb_put_keys(db, g_key, N_KEY) == NODUS_SDB_OK, "keys");
    nodus_sdb_close(db);
    path_of("shape.db", path, sizeof(path));
    CHECK(sqlite3_open(path, &raw) == SQLITE_OK, "raw open");
    CHECK(sqlite3_exec(raw, "UPDATE segments SET root=substr(root,1,63) WHERE k=2; "
                            "UPDATE member_keys SET pk=substr(pk,1,100)",
                       NULL, NULL, NULL) == SQLITE_OK, "shorten two columns");
    sqlite3_close(raw);
    CHECK(open_ok("shape.db", CHAIN_A, NODUS_SDB_OK, &db) == 0, "opens (meta fine)");
    CHECK(nodus_sdb_get_segments(db, &seg, &n) == NODUS_SDB_ERR_DAMAGED && !seg,
          "a 63-byte root is DAMAGED, not a short copy");
    CHECK(nodus_sdb_get_keys(db, &key, &n) == NODUS_SDB_ERR_DAMAGED && !key,
          "a short key is DAMAGED");
    nodus_sdb_close(db);
    return 0;
}

/* a fresh file filled with the fixture, then `sql` run on it raw, then the
 * file opened again */
static int raw_mod(const char *name, const char *sql, nodus_sdb_t **db) {
    nodus_sdb_t *d = NULL;
    char path[1024];
    sqlite3 *raw;
    if (open_ok(name, CHAIN_A, NODUS_SDB_CREATED, &d) != 0) return -1;
    if (nodus_sdb_put_proven(d, &g_proven) != NODUS_SDB_OK ||
        nodus_sdb_put_segments(d, g_seg, N_SEG) != NODUS_SDB_OK ||
        nodus_sdb_put_chain_config(d, g_cc, N_CC) != NODUS_SDB_OK ||
        nodus_sdb_put_sets(d, g_sets, 2) != NODUS_SDB_OK ||
        nodus_sdb_put_registry(d, g_reg, N_REG) != NODUS_SDB_OK ||
        nodus_sdb_put_keys(d, g_key, N_KEY) != NODUS_SDB_OK) {
        nodus_sdb_close(d);
        return -1;
    }
    nodus_sdb_close(d);
    path_of(name, path, sizeof(path));
    if (sqlite3_open(path, &raw) != SQLITE_OK) return -1;
    if (sqlite3_exec(raw, sql, NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "raw sql failed: %s\n", sqlite3_errmsg(raw));
        sqlite3_close(raw);
        return -1;
    }
    sqlite3_close(raw);
    return db ? (nodus_sdb_open(path, CHAIN_A, db) == NODUS_SDB_OK ? 0 : -1) : 0;
}

typedef enum { G_PROVEN, G_SEG, G_CC, G_SETS, G_REG, G_KEYS } getter_t;

static nodus_sdb_rc_t get_one(nodus_sdb_t *db, getter_t g) {
    nodus_sdb_rc_t rc = NODUS_SDB_ERR_ARG;
    switch (g) {
    case G_PROVEN: { nodus_sdb_proven_t p; rc = nodus_sdb_get_proven(db, &p); break; }
    case G_SEG:    { nodus_sa_segment_t *a = NULL; size_t n; rc = nodus_sdb_get_segments(db, &a, &n); free(a); break; }
    case G_CC:     { nodus_sa_cc_t *a = NULL; size_t n; rc = nodus_sdb_get_chain_config(db, &a, &n); free(a); break; }
    case G_SETS:   { nodus_sa_set_t *a = NULL; size_t n; rc = nodus_sdb_get_sets(db, &a, &n); nodus_sdb_sets_free(a, n); break; }
    case G_REG:    { nodus_sa_reg_t *a = NULL; size_t n; rc = nodus_sdb_get_registry(db, &a, &n); free(a); break; }
    case G_KEYS:   { nodus_sa_key_t *a = NULL; size_t n; rc = nodus_sdb_get_keys(db, &a, &n); free(a); break; }
    }
    return rc;
}

static int t_types(void) {
    static const struct { const char *sql; getter_t g; const char *what; } c[] = {
        { "UPDATE proven SET h='bad'", G_PROVEN, "TEXT in proven.h" },
        { "UPDATE proven SET header_height=1.5", G_PROVEN, "REAL in proven.header_height" },
        { "UPDATE segments SET published_height='x' WHERE k=2", G_SEG, "TEXT in segments" },
        { "UPDATE chain_config SET new_value=2.5 WHERE pos=1", G_CC, "REAL in chain_config" },
        { "UPDATE chain_config SET param_id=256 WHERE pos=0", G_CC, "param_id above 255" },
        { "UPDATE set_members SET fail_streak=-1 WHERE pos=0", G_SETS, "fail_streak below 0" },
        { "UPDATE set_members SET fail_streak=8589934592 WHERE pos=0", G_SETS, "fail_streak above 2^32 - 1" },
        { "UPDATE set_members SET grace_until='x' WHERE pos=0", G_SETS, "TEXT in set_members" },
        { "UPDATE registry SET state='bad'", G_REG, "TEXT in registry.state" },
        { "UPDATE registry SET bond='bad' WHERE state=2", G_REG, "TEXT in registry.bond" },
        { "UPDATE registry SET fail_streak=5.5 WHERE state=2", G_REG, "REAL in registry.fail_streak" },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        nodus_sdb_t *db = NULL;
        char name[32];
        snprintf(name, sizeof(name), "types%zu.db", i);
        CHECK(raw_mod(name, c[i].sql, &db) == 0, c[i].what);
        CHECK(get_one(db, c[i].g) == NODUS_SDB_ERR_DAMAGED, c[i].what);
        nodus_sdb_close(db);
    }
    return 0;
}

static int t_positions(void) {
    static const struct { const char *sql; getter_t g; const char *what; } c[] = {
        { "DELETE FROM chain_config WHERE pos=1", G_CC, "chain_config with a hole" },
        /* moved in two steps: pos is unique, and a row-by-row +1 collides */
        { "UPDATE chain_config SET pos=pos+1000; UPDATE chain_config SET pos=pos-999",
          G_CC, "chain_config that starts at 1" },
        { "DELETE FROM set_members WHERE pos=1 AND epoch_start=720", G_SETS,
          "set_members with a hole" },
        { "UPDATE set_members SET pos=pos+1000 WHERE epoch_start=1440; "
          "UPDATE set_members SET pos=pos-999 WHERE epoch_start=1440", G_SETS,
          "set_members that start at 1" },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        nodus_sdb_t *db = NULL;
        char name[32];
        snprintf(name, sizeof(name), "pos%zu.db", i);
        CHECK(raw_mod(name, c[i].sql, &db) == 0, c[i].what);
        CHECK(get_one(db, c[i].g) == NODUS_SDB_ERR_DAMAGED, c[i].what);
        nodus_sdb_close(db);
    }
    /* untouched, the same loaders are fine */
    {
        nodus_sdb_t *db = NULL;
        CHECK(raw_mod("pos_ok.db", "SELECT 1", &db) == 0, "fixture file");
        CHECK(get_one(db, G_CC) == NODUS_SDB_OK && get_one(db, G_SETS) == NODUS_SDB_OK,
              "an unmodified file loads");
        nodus_sdb_close(db);
    }
    return 0;
}

static int t_open_shape(void) {
    static const struct { const char *sql; const char *what; } c[] = {
        { "DROP TABLE files", "a missing table" },
        { "ALTER TABLE files ADD COLUMN extra", "an added column" },
        { "ALTER TABLE files RENAME COLUMN root TO digest", "a renamed column" },
        { "DROP TABLE member_keys; CREATE TABLE member_keys(pk BLOB, fp BLOB)",
          "the columns in another order" },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        nodus_sdb_t *db = NULL;
        char name[32];
        snprintf(name, sizeof(name), "shape%zu.db", i);
        CHECK(raw_mod(name, c[i].sql, NULL) == 0, c[i].what);
        CHECK(open_ok(name, CHAIN_A, NODUS_SDB_ERR_DAMAGED, &db) == 0 && !db, c[i].what);
    }
    return 0;
}

/* `sql` is run raw on a fresh file with the fixture, then the loader is called */
static int bound_case(const char *name, const char *sql, getter_t g,
                      nodus_sdb_rc_t want, const char *what) {
    nodus_sdb_t *db = NULL;
    if (raw_mod(name, sql, &db) != 0) { fprintf(stderr, "bound: %s: setup\n", what); return 1; }
    if (get_one(db, g) != want) { fprintf(stderr, "bound: %s: wrong answer\n", what); nodus_sdb_close(db); return 1; }
    nodus_sdb_close(db);
    g_checks++;
    return 0;
}

static int t_bounds(void) {
    /* chain_config: 2^20 rows load, 2^20 + 1 do not */
    CHECK(bound_case("b_cc0.db",
        "DELETE FROM chain_config; WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 "
        "FROM c WHERE i < 1048575) INSERT INTO chain_config SELECT i, 24, i, 0, 0, 0 FROM c",
        G_CC, NODUS_SDB_OK, "2^20 chain_config rows") == 0, "2^20 rows");
    CHECK(bound_case("b_cc1.db",
        "DELETE FROM chain_config; WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 "
        "FROM c WHERE i < 1048576) INSERT INTO chain_config SELECT i, 24, i, 0, 0, 0 FROM c",
        G_CC, NODUS_SDB_ERR_DAMAGED, "2^20 + 1 chain_config rows") == 0, "2^20 + 1 rows");
    /* sets: 3 headers load, 4 do not */
    CHECK(bound_case("b_s3.db",
        "DELETE FROM set_members; DELETE FROM set_headers; "
        "INSERT INTO set_headers VALUES (1, zeroblob(64)), (2, zeroblob(64)), (3, zeroblob(64))",
        G_SETS, NODUS_SDB_OK, "3 sets") == 0, "3 sets");
    CHECK(bound_case("b_s4.db",
        "DELETE FROM set_members; DELETE FROM set_headers; "
        "INSERT INTO set_headers VALUES (1, zeroblob(64)), (2, zeroblob(64)), (3, zeroblob(64)), "
        "(4, zeroblob(64))",
        G_SETS, NODUS_SDB_ERR_DAMAGED, "4 sets") == 0, "4 sets");
    /* members of one set: 1024 load, 1025 do not */
    CHECK(bound_case("b_m0.db",
        "DELETE FROM set_members; DELETE FROM set_headers; "
        "INSERT INTO set_headers VALUES (7, zeroblob(64)); "
        "WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 1023) "
        "INSERT INTO set_members SELECT 7, i, zeroblob(64), 0, 0 FROM c",
        G_SETS, NODUS_SDB_OK, "1024 members") == 0, "1024 members");
    CHECK(bound_case("b_m1.db",
        "DELETE FROM set_members; DELETE FROM set_headers; "
        "INSERT INTO set_headers VALUES (7, zeroblob(64)); "
        "WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 1024) "
        "INSERT INTO set_members SELECT 7, i, zeroblob(64), 0, 0 FROM c",
        G_SETS, NODUS_SDB_ERR_DAMAGED, "1025 members") == 0, "1025 members");
    /* registry: 128 rows load, 129 do not */
    CHECK(bound_case("b_r0.db",
        "DELETE FROM registry; WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c "
        "WHERE i < 127) INSERT INTO registry(fp, state) "
        "SELECT CAST(printf('%064d', i) AS BLOB), 1 FROM c",
        G_REG, NODUS_SDB_OK, "128 registry rows") == 0, "128 rows");
    CHECK(bound_case("b_r1.db",
        "DELETE FROM registry; WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c "
        "WHERE i < 128) INSERT INTO registry(fp, state) "
        "SELECT CAST(printf('%064d', i) AS BLOB), 1 FROM c",
        G_REG, NODUS_SDB_ERR_DAMAGED, "129 registry rows") == 0, "129 rows");
    return 0;
}

int main(void) {
    const char *tmp = getenv("TMPDIR");
    int rc = 0;
    snprintf(g_dir, sizeof(g_dir), "%s/test_storage_db.XXXXXX",
             tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) {
        perror("mkdtemp");
        return 1;
    }
    fixture();
    struct { const char *name; int (*fn)(void); } cases[] = {
        {"tables", t_tables},         {"store_ctx", t_store_ctx},
        {"replace", t_replace},       {"hashes", t_hashes},
        {"files", t_files},           {"tx_rollback", t_tx_rollback},
        {"tx_cut", t_tx_cut},         {"damaged", t_damaged},
        {"other_chain", t_other_chain}, {"table_shape", t_table_shape},
        {"types", t_types},           {"positions", t_positions},
        {"open_shape", t_open_shape}, {"bounds", t_bounds},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int r = cases[i].fn();
        printf("%-12s %s\n", cases[i].name, r ? "FAIL" : "ok");
        if (r) { rc = 1; break; }
    }
    rm_tree();
    printf("%d checks, %s\n", g_checks, rc ? "FAILED" : "all passed");
    return rc;
}
