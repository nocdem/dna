/**
 * @file nodus/tests/test_ss_serve.c
 * @brief State sync AD-5 serving (plan docs/plans/approved/2026-12-10-
 *        statesync.md §5.3 item 5, U-8, U-19): the light-block range answer
 *        built on a reader thread, the pool's bounds and U-19 - a request
 *        flood plus a backfill against a node whose writer keeps committing.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  BUILD   nodus_ss_bf_serve_range on a PRIVATE READ-ONLY connection (the
 *          reader thread's) inside one read transaction (U-19: a light block
 *          CAN be built there): the rows come out as decodable, ascending,
 *          consecutive LightBlocks with the right headers; a range above the
 *          tip or below the base is empty; the answer is capped at
 *          max_count with `more` set exactly when held heights remain; the
 *          tip is served from its SEEN commit; the initial height below the
 *          base is served ONLY when it is the initial height; and rows
 *          BACKFILLED below the base are never served (U-8) - heights 2..
 *          base-1 exist in the fixture and are asked for.
 *  BOUNDS  the pool, with the stage hook holding every reader INSIDE its
 *          read transaction: the per-requester in-flight bound, the
 *          node-wide table bound, the requester-table bound, each refusal
 *          counted and answered BUSY by the caller; round-robin service
 *          (one reader, three requesters with two requests each are served
 *          1,2,3,1,2,3 - FIFO would serve 1,1,2,2,3,3); the token buckets
 *          counted in builds with an INJECTED monotonic clock the test steps
 *          itself (per-requester and node-wide refusals, refill by time);
 *          the queued-bytes bound (a finished answer over it is replaced by
 *          BUSY); no job ever runs on the creating thread (loop_runs 0).
 *  U-19    while two builds are held inside their read transactions, the
 *          "loop" (this thread) runs K iterations of {commit a block to the
 *          database, submit a flood request, poll} and ALL K complete before
 *          the latch is released: the loop is not blocked by builds in
 *          flight, the writer commits (WAL) under open readers, and every
 *          flood request over the bounds is refused at once. Afterwards a
 *          backfill from one requester walks the whole chain in windows of
 *          NSS_BF_M while the writer keeps adding blocks: every window is a
 *          consistent snapshot (consecutive heights, decodable), the tip
 *          grows between windows, and commit progress equals K + extension.
 *          Progress is COUNTED (iterations, commits, builds), never timed.
 *  CHUNKS  0x60 / 0x61 serving off the loop (the pool nodus_ss_serve_svc_* and
 *          the reactor's serve row), over snapshot files written by hand:
 *          the pool's answers for a held chunk, an absent chunk (`missing`)
 *          and the snapshot list are BYTE-IDENTICAL to the inline reactor's
 *          and the reactor with a serve row sends nothing itself and calls no
 *          file-reading host row; a refused request is dropped; with the
 *          worker held before any file access, the table bound, the
 *          per-requester bound (1) and the reserved-bytes bound refuse at
 *          admission (counted: `started` stays at the admitted jobs) while a
 *          second and third requester are still served afterwards; at most
 *          `deliver_per_tick` answers leave per poll; a requester that left
 *          has its queued job removed and its running job discarded, with the
 *          reservation released; shutdown with jobs running and queued joins
 *          without a leak (run under ASan/TSan by the orchestrator).
 *
 * FALSE-PASS RISKS of CHUNKS: the fixture chunks are 4 KiB, not 8 MiB, so the
 * byte bound is proved on the reservation constants, not on real memory; the
 * round-robin pick of the serving pool is not asserted; the DEFAULT
 * per-requester bound is asserted to admit one joiner's
 * CMT_SS_DEFAULT_CHUNK_FETCHERS concurrent chunk requests (t_serve_bounds
 * (3)), not measured against a real joiner; the reactor's stop path and the
 * p2p host wiring (nodus_witness_p2p.c ss_serve_row, nodus_witness_read_svc.c
 * ss_serve_tick) are NOT exercised here: a bug in that glue (the hook not
 * installed, the tick not delivering) would pass this test.
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  None. In-process: a database file under /tmp (mkdtemp), reader threads,
 *  no network, no port, no randomness.
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  The temporary directory is removed on exit.
 * ── HOW IT CAN FALSELY PASS OR HIDE ────────────────────────────────────
 *  The fixture uses 3 validators and 64-byte stand-in signatures: it proves
 *  the plumbing, the snapshot and the bounds, NOT the build cost (SS-0
 *  item 6 measured 2.7 ms on a live copy at 7 validators) nor the size at
 *  128 validators (test_ss_bfwire). The loop thread of this test is not the
 *  witness loop: that no BUILD runs on the witness loop is proved by the
 *  `loop_runs` counter (a job run on the pool's creating thread) staying 0
 *  and by the service having no inline path. A hung test is the failure mode
 *  of a blocked loop (ctest's timeout), by design: no wall-clock bound is
 *  asserted.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE

#include "witness/nodus_witness_read_svc.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_ss_bfclient.h"
#include "witness/nodus_witness_ss_bffetch.h"
#include "witness/nodus_witness_ss_bfwire.h"
#include "witness/nodus_witness_ss_unit.h"   /* nodus_cmt_ss_backfill_put */
#include "witness/nodus_witness_ss_r1store.h"
#include "witness/nodus_witness_ss_app.h"    /* nodus_ss_app_serve_request */
#include "witness/nodus_witness_ss_stream.h"

#include "dnac/cmt_ss_messages.h"
#include "dnac/cmt_ss_reactor.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_merkle.h"
#include "dnac/cmt_params.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_pb_store.h"
#include "dnac/cmt_tmhash.h"
#include "dnac/cmt_validator_set.h"

#include <ftw.h>
#include <pthread.h>
#include <sched.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; \
    fprintf(stderr, "T-SERVE FAIL %s:%d: ", __FILE__, __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

/* ══ the chain fixture (the builder of test_ss_backfill.c, reduced) ═════ */

#define NK         4
#define SET_SIZE   3
#define CHAIN_ID   "ss-serve-chain"
#define T0         ((int64_t)1700000000)

static cmt_pb_public_key_t g_pk[NK];
static uint8_t g_cons_hash[CMT_TMHASH_SIZE];

static void pat(uint8_t *dst, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) dst[i] = (uint8_t)((seed + 7u * (unsigned)i) & 0xFFu);
}

static void set_block_id(cmt_block_id_t *bid, const uint8_t *hash, uint8_t seed) {
    memset(bid, 0, sizeof(*bid));
    memcpy(bid->hash, hash, CMT_TMHASH_SIZE);
    bid->hash_len = CMT_TMHASH_SIZE;
    bid->part_set_header.total = 1;
    pat(bid->part_set_header.hash, CMT_TMHASH_SIZE, seed);
    bid->part_set_header.hash_len = CMT_TMHASH_SIZE;
}

static void fill_set(cmt_light_block_buf_t *b) {
    cmt_validator_set_t *vs = &b->validator_set;
    int64_t total = 0;
    for (int i = 0; i < SET_SIZE; i++) {
        (void)cmt_validator_new(&g_pk[i], 10 + i, &b->validators[i]);
        b->validators[i].proposer_priority = (int64_t)(i * 5) - 5;
        total += 10 + i;
    }
    vs->validators_len = SET_SIZE;
    vs->has_proposer = true;
    vs->proposer = b->validators[0];
    vs->total_voting_power = total;
    vs->all_keys_have_same_type = true;
}

static int set_hash_of(const cmt_validator_set_t *vs, uint8_t out[CMT_TMHASH_SIZE]) {
    uint8_t *scratch = malloc(SET_SIZE * (size_t)CMT_VALIDATOR_BYTES_MAX);
    cmt_merkle_item_t items[SET_SIZE];
    if (!scratch) return -1;
    int rc = cmt_validator_set_hash(vs, scratch,
                                    SET_SIZE * (size_t)CMT_VALIDATOR_BYTES_MAX,
                                    items, SET_SIZE, out);
    free(scratch);
    return rc == CMT_OK ? 0 : -1;
}

/* one consistent light block of height h (hash-linked to the caller's prev) */
static int make_block(cmt_light_block_buf_t *b, int64_t h, cmt_block_id_t *prev_bid,
                      uint8_t prev_commit_hash[CMT_TMHASH_SIZE]) {
    uint8_t vh[CMT_TMHASH_SIZE], hhash[CMT_TMHASH_SIZE];
    (void)cmt_light_block_buf_reset(b);
    fill_set(b);
    if (set_hash_of(&b->validator_set, vh) != 0) return -1;
    cmt_header_t *hd = &b->header;
    cmt_pb_header_init(hd);
    hd->version.block = CMT_BLOCK_PROTOCOL;
    memcpy(hd->chain_id, CHAIN_ID, strlen(CHAIN_ID));
    hd->chain_id_len = strlen(CHAIN_ID);
    hd->height = h;
    hd->time.seconds = T0 + h * 5;
    hd->last_block_id = *prev_bid;
    memcpy(hd->last_commit_hash, prev_commit_hash, CMT_TMHASH_SIZE);
    hd->last_commit_hash_len = CMT_TMHASH_SIZE;
    pat(hd->data_hash, CMT_TMHASH_SIZE, 0x10);
    hd->data_hash_len = CMT_TMHASH_SIZE;
    memcpy(hd->validators_hash, vh, CMT_TMHASH_SIZE);
    hd->validators_hash_len = CMT_TMHASH_SIZE;
    memcpy(hd->next_validators_hash, vh, CMT_TMHASH_SIZE);
    hd->next_validators_hash_len = CMT_TMHASH_SIZE;
    memcpy(hd->consensus_hash, g_cons_hash, CMT_TMHASH_SIZE);
    hd->consensus_hash_len = CMT_TMHASH_SIZE;
    pat(hd->app_hash, CMT_TMHASH_SIZE, (uint8_t)(0x40 + h));
    hd->app_hash_len = CMT_TMHASH_SIZE;
    pat(hd->last_results_hash, CMT_TMHASH_SIZE, (uint8_t)(0x60 + h));
    hd->last_results_hash_len = CMT_TMHASH_SIZE;
    pat(hd->evidence_hash, CMT_TMHASH_SIZE, 0x11);
    hd->evidence_hash_len = CMT_TMHASH_SIZE;
    memcpy(hd->proposer_address, b->validators[0].address, CMT_ADDRESS_SIZE);
    hd->proposer_address_len = CMT_ADDRESS_SIZE;
    if (cmt_header_hash(hd, hhash) != CMT_OK) return -1;

    cmt_commit_t *cm = &b->commit;
    cmt_pb_commit_init(cm);
    cm->signatures = b->sigs;
    cm->signatures_cap = (size_t)CMT_VALSET_MAX;
    cm->signatures_len = SET_SIZE;
    cm->height = h;
    set_block_id(&cm->block_id, hhash, (uint8_t)(0x70 + h));
    for (int i = 0; i < SET_SIZE; i++) {
        cmt_commit_sig_t *cs = &cm->signatures[i];
        memset(cs, 0, sizeof(*cs));
        cs->block_id_flag = (int32_t)CMT_BLOCK_ID_FLAG_COMMIT;
        memcpy(cs->validator_address, b->validators[i].address, CMT_ADDRESS_SIZE);
        cs->validator_address_len = CMT_ADDRESS_SIZE;
        cs->timestamp.seconds = hd->time.seconds + 1;
        pat(cs->signature, 64, (uint8_t)(h + i));
        cs->signature_len = 64;
    }
    *prev_bid = cm->block_id;
    if (cmt_commit_hash(cm, prev_commit_hash) != CMT_OK) return -1;
    b->signed_header.header = &b->header;
    b->signed_header.commit = &b->commit;
    b->lb.signed_header = &b->signed_header;
    b->lb.validator_set = &b->validator_set;
    return 0;
}

/* ══ the database fixture ══════════════════════════════════════════════ */

#define BASE      11          /* block-store base: rows 1..10 are "backfilled" */
#define TIP0      40

typedef struct {
    char dir[64];
    char path[96];
    sqlite3 *w;                       /* the writer ("the loop's connection") */
    nodus_cmt_store_t st;
    int st_ok;
    int64_t tip;
    cmt_block_id_t prev_bid;
    uint8_t prev_commit_hash[CMT_TMHASH_SIZE];
    cmt_light_block_buf_t *b;
    uint8_t *scratch;
    size_t scratch_cap;
} fx_t;

static int rm_cb(const char *p, const struct stat *s, int t, struct FTW *f) {
    (void)s; (void)t; (void)f;
    return remove(p);
}

static int exec(sqlite3 *db, const char *sql) {
    char *e = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &e);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "sql: %s: %s\n", sql, e ? e : "?");
        sqlite3_free(e);
    }
    return rc;
}

/* write height h's rows (H:h, C:h, validators) through the production writer */
static int put_height(fx_t *f, int64_t h) {
    if (make_block(f->b, h, &f->prev_bid, f->prev_commit_hash) != 0) return -1;
    cmt_block_id_t bid = f->b->commit.block_id;
    return nodus_cmt_ss_backfill_put(&f->st, h, &bid, &f->b->header,
                                     &f->b->commit, &f->b->validator_set) == CMT_OK
               ? 0 : -1;
}

/* the tip's SEEN commit and the block-store state (base, height) */
static int publish_tip(fx_t *f, int64_t base, int64_t tip) {
    cmt_pb_block_store_state_t bss = { base, tip };
    if (nodus_cmt_bs_save_seen_commit(&f->st, tip, &f->b->commit, f->scratch,
                                      f->scratch_cap) != CMT_OK) return -1;
    if (nodus_cmt_bs_save_block_store_state(&f->st, &bss) != CMT_OK) return -1;
    f->tip = tip;
    return 0;
}

static int fx_init(fx_t *f) {
    memset(f, 0, sizeof(*f));
    snprintf(f->dir, sizeof(f->dir), "/tmp/ss_serve_XXXXXX");
    if (!mkdtemp(f->dir)) return -1;
    snprintf(f->path, sizeof(f->path), "%s/db", f->dir);
    if (sqlite3_open_v2(f->path, &f->w, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                        NULL) != SQLITE_OK) return -1;
    if (exec(f->w, "PRAGMA journal_mode=WAL") != SQLITE_OK ||
        exec(f->w, "CREATE TABLE cmt_blockstore (key BLOB PRIMARY KEY, value BLOB NOT NULL)") != SQLITE_OK ||
        exec(f->w, "CREATE TABLE cmt_state (key BLOB PRIMARY KEY, value BLOB NOT NULL)") != SQLITE_OK ||
        exec(f->w, "CREATE TABLE loop_ticks (n INTEGER PRIMARY KEY, v BLOB)") != SQLITE_OK)
        return -1;
    f->b = cmt_light_block_buf_new();
    f->scratch_cap = 1u << 20;
    f->scratch = malloc(f->scratch_cap);
    if (!f->b || !f->scratch) return -1;
    if (nodus_cmt_store_init(&f->st, f->w, false) != CMT_OK) return -1;
    f->st_ok = 1;
    pat(f->prev_commit_hash, CMT_TMHASH_SIZE, 0x03);
    uint8_t z[CMT_TMHASH_SIZE];
    pat(z, sizeof(z), 0x01);
    set_block_id(&f->prev_bid, z, 0x02);
    return 0;
}

static int fx_open(fx_t *f) {
    if (fx_init(f) != 0) return -1;
    for (int64_t h = 1; h <= TIP0; h++)
        if (put_height(f, h) != 0) return -1;
    return publish_tip(f, BASE, TIP0);
}

static void fx_close(fx_t *f) {
    if (f->st_ok) nodus_cmt_store_release(&f->st);
    if (f->w) sqlite3_close(f->w);
    cmt_light_block_buf_free(f->b);
    free(f->scratch);
    if (f->dir[0]) nftw(f->dir, rm_cb, 8, FTW_DEPTH | FTW_PHYS);
}

/* extend the chain by one committed block: rows, seen commit, store state */
static int fx_extend(fx_t *f) {
    int64_t h = f->tip + 1;
    if (put_height(f, h) != 0) return -1;
    return publish_tip(f, BASE, h);
}

/* a "loop" commit of its own: an explicit write transaction */
static int loop_commit(fx_t *f, int64_t n) {
    char sql[160];
    snprintf(sql, sizeof(sql),
             "BEGIN IMMEDIATE; INSERT INTO loop_ticks (n, v) VALUES (%lld, "
             "zeroblob(64)); COMMIT", (long long)n);
    return exec(f->w, sql);
}

/* ══ reading answers ═══════════════════════════════════════════════════ */

typedef struct {
    int64_t heights[NSS_BF_M];
    size_t  n;
    bool    more, busy;
    uint64_t request_id;
    int     bad;
} ans_t;

/* decode a response message; every block must be a valid LightBlock */
static void decode_answer(const uint8_t *msg, size_t len, ans_t *a) {
    nss_bf_resp_t r;
    memset(a, 0, sizeof(*a));
    if (nss_bf_resp_decode(msg, len, &r) != 0) { a->bad = 1; return; }
    a->request_id = r.request_id;
    a->more = r.more;
    a->busy = r.busy;
    cmt_light_block_buf_t *b = cmt_light_block_buf_new();
    if (!b) { a->bad = 1; return; }
    for (size_t i = 0; i < r.n; i++) {
        if (cmt_light_block_decode(r.lb[i], r.lb_len[i], CMT_BLOCK_PROTOCOL, b) != CMT_OK) {
            a->bad = 1;
            break;
        }
        a->heights[a->n++] = b->header.height;
        if (b->commit.height != b->header.height) a->bad = 1;
    }
    cmt_light_block_buf_free(b);
}

/* serve on a fresh read-only connection inside one read transaction */
static int serve_ro_ex(const fx_t *f, int64_t initial, nss_bf_req_t q, ans_t *a,
                       int64_t (*hk)(void *, int64_t), void *hctx,
                       unsigned *examined) {
    sqlite3 *ro = NULL;
    uint8_t *msg = NULL;
    size_t len = 0;
    unsigned built = 0;
    int rc = -1;
    if (sqlite3_open_v2(f->path, &ro, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK)
        return -1;
    if (exec(ro, "BEGIN") == SQLITE_OK && exec(ro, "SELECT 1 FROM sqlite_master LIMIT 1") == SQLITE_OK) {
        rc = nodus_ss_bf_serve_range(ro, initial, &q, hk, hctx, &msg, &len, &built,
                                     examined);
        exec(ro, "ROLLBACK");
    }
    sqlite3_close(ro);
    if (rc == 0) {
        decode_answer(msg, len, a);
        CHECK(a->n == built, "built %u, answered %zu", built, a->n);
        CHECK(a->request_id == q.request_id, "request id echoed");
    }
    free(msg);
    return rc;
}

static int serve_ro(const fx_t *f, int64_t initial, nss_bf_req_t q, ans_t *a) {
    return serve_ro_ex(f, initial, q, a, NULL, NULL, NULL);
}

static bool consecutive(const ans_t *a) {
    for (size_t i = 1; i < a->n; i++)
        if (a->heights[i] != a->heights[i - 1] + 1) return false;
    return true;
}

static void t_build(fx_t *f) {
    ans_t a;
    nss_bf_req_t q;

    q = (nss_bf_req_t){ 1, BASE, BASE + 20, 8 };
    CHECK(serve_ro(f, 0, q, &a) == 0 && !a.bad && a.n == 8 && a.heights[0] == BASE &&
          a.heights[7] == BASE + 7 && consecutive(&a) && a.more && !a.busy,
          "a full window from the base: n=%zu first=%lld more=%d", a.n,
          (long long)a.heights[0], (int)a.more);

    q = (nss_bf_req_t){ 2, BASE, BASE + 2, 8 };
    CHECK(serve_ro(f, 0, q, &a) == 0 && a.n == 3 && !a.more && consecutive(&a),
          "a short range: 3 blocks, no more (n=%zu more=%d)", a.n, (int)a.more);

    q = (nss_bf_req_t){ 3, BASE + 3, BASE + 20, 2 };
    CHECK(serve_ro(f, 0, q, &a) == 0 && a.n == 2 && a.more,
          "max_count 2: two blocks and more held above");

    /* U-8: the backfilled rows 2..BASE-1 exist in the store and are never
     * served (the initial height is 0 here: not even row 1) */
    q = (nss_bf_req_t){ 4, 3, BASE - 1, 8 };
    CHECK(serve_ro(f, 0, q, &a) == 0 && a.n == 0 && !a.more && !a.busy,
          "rows below the base are not served (n=%zu)", a.n);
    q = (nss_bf_req_t){ 5, 1, BASE + 3, 8 };
    CHECK(serve_ro(f, 0, q, &a) == 0 && a.n == 4 && a.heights[0] == BASE,
          "a range across the base starts AT the base (first %lld)",
          (long long)a.heights[0]);
    /* the initial height below the base, and only it */
    q = (nss_bf_req_t){ 6, 1, BASE + 1, 8 };
    CHECK(serve_ro(f, 1, q, &a) == 0 && a.n == 3 && a.heights[0] == 1 &&
          a.heights[1] == BASE && a.heights[2] == BASE + 1,
          "the initial height 1, then the base: no row 2..%d (n=%zu)", BASE - 1,
          a.n);
    q = (nss_bf_req_t){ 7, 2, BASE + 1, 8 };
    CHECK(serve_ro(f, 1, q, &a) == 0 && a.n == 2 && a.heights[0] == BASE,
          "the initial height outside the asked range is not added");

    /* the tip, from its seen commit, and above it */
    q = (nss_bf_req_t){ 8, TIP0 - 2, TIP0 + 50, 8 };
    CHECK(serve_ro(f, 0, q, &a) == 0 && a.n == 3 && a.heights[2] == TIP0 &&
          !a.more && !a.bad, "up to the tip: 3 blocks incl. the tip");
    q = (nss_bf_req_t){ 9, TIP0 + 1, TIP0 + 9, 8 };
    CHECK(serve_ro(f, 0, q, &a) == 0 && a.n == 0 && !a.more,
          "above the tip: empty");
    /* an exactly-full window ending at the tip: no `more` */
    q = (nss_bf_req_t){ 10, TIP0 - 7, TIP0 + 9, 8 };
    CHECK(serve_ro(f, 0, q, &a) == 0 && a.n == 8 && !a.more,
          "a full window that ends at the tip says no more (more=%d)", (int)a.more);
}

/* ══ the work bound: heights EXAMINED, not only blocks built ═══════════ */

static int g_hk_calls;
static int64_t hk_pairs(void *ctx, int64_t from) {
    static const int64_t held[2] = { 500, 501 };
    (void)ctx;
    g_hk_calls++;
    for (int i = 0; i < 2; i++)
        if (held[i] >= from) return held[i];
    return 0;
}

static void t_bounded_scan(void) {
    enum { T = 1000000 };
    fx_t g;
    ans_t a;
    unsigned ex = 0;
    int rc;
    if (fx_init(&g) != 0) { CHECK(0, "sparse fixture"); fx_close(&g); return; }
    /* a PRUNED store: base T, tip T+100; rows only at 500, 501 (retained
     * change pairs), T, T+1 and T+100 - a gap of 98 heights between */
    const int64_t rows[] = { 500, 501, T, T + 1, T + 100 };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
        if (put_height(&g, rows[i]) != 0) CHECK(0, "put %lld", (long long)rows[i]);
    CHECK(publish_tip(&g, T, T + 100) == 0, "publish");

    /* A: [1, base-1], nothing held below the base: ZERO store reads, ZERO
     * hook calls, a valid empty answer, no `more` */
    g_hk_calls = 0;
    rc = serve_ro_ex(&g, 0, (nss_bf_req_t){ 1, 1, T - 1, 8 }, &a, NULL, NULL, &ex);
    CHECK(rc == 0 && a.n == 0 && !a.more && !a.bad && ex == 0,
          "A: [1,base-1] examined %u (rc %d, n %zu)", ex, rc, a.n);
    /* B: the SS-R enumerator: one call per candidate (+ the end), two reads */
    g_hk_calls = 0;
    rc = serve_ro_ex(&g, 0, (nss_bf_req_t){ 2, 1, T - 1, 8 }, &a, hk_pairs, NULL, &ex);
    CHECK(rc == 0 && a.n == 2 && a.heights[0] == 500 && a.heights[1] == 501 &&
          !a.more && ex == 2 && g_hk_calls == 3,
          "B: enumerator: %zu blocks, examined %u, %d hook calls (not ~%d)", a.n,
          ex, g_hk_calls, T);
    /* C: the initial height, absent here: one read */
    rc = serve_ro_ex(&g, 1, (nss_bf_req_t){ 3, 1, T - 1, 8 }, &a, NULL, NULL, &ex);
    CHECK(rc == 0 && a.n == 0 && !a.more && ex == 1, "C: examined %u", ex);
    /* D: a gap above the base longer than the bound: BUSY (rc 1), reads
     * capped at max_count x NSS_BF_EXAM_FACTOR = 32 */
    rc = serve_ro_ex(&g, 0, (nss_bf_req_t){ 4, T + 2, T + 100, 8 }, &a, NULL, NULL, &ex);
    CHECK(rc == 1 && ex == 8 * NSS_BF_EXAM_FACTOR,
          "D: gap: rc %d, examined %u of a 99-height range", rc, ex);
    /* E: blocks found, then the gap: the bound stops the scan and `more` says
     * held heights may remain */
    rc = serve_ro_ex(&g, 0, (nss_bf_req_t){ 5, T, T + 100, 8 }, &a, NULL, NULL, &ex);
    CHECK(rc == 0 && a.n == 2 && a.heights[0] == T && a.heights[1] == T + 1 &&
          a.more && ex == 8 * NSS_BF_EXAM_FACTOR,
          "E: n %zu more %d examined %u", a.n, (int)a.more, ex);
    /* F: the bound scales with max_count: 2 x 4 = 8 reads */
    rc = serve_ro_ex(&g, 0, (nss_bf_req_t){ 6, T + 50, T + 100, 2 }, &a, NULL, NULL, &ex);
    CHECK(rc == 1 && ex == 2 * NSS_BF_EXAM_FACTOR, "F: examined %u", ex);
    /* G: the tip itself is reachable: a range ending at it, short gap-free */
    rc = serve_ro_ex(&g, 0, (nss_bf_req_t){ 7, T + 100, T + 100, 8 }, &a, NULL, NULL, &ex);
    CHECK(rc == 0 && a.n == 1 && a.heights[0] == T + 100 && !a.more && ex == 1,
          "G: the tip");
    fx_close(&g);
}

/* SS-R retention (plan 4.3.3): below the base the node's own table of
 * retained change-height blocks is served, as stored, without a hook. The
 * stores hold rows at 700 and 701 only; the TABLE holds their bytes under
 * 500 and 501, so an answer that decodes to 700 / 701 for a request of
 * 500..501 can only have come from the table. A node without the table (the
 * state sync settings off) answers as before (t_bounded_scan A). */
static void t_retained(void) {
    enum { T = 1000000 };
    fx_t g;
    ans_t a;
    unsigned ex = 0;
    uint8_t *b700 = NULL, *b701 = NULL;
    size_t l700 = 0, l701 = 0;
    int rc;
    if (fx_init(&g) != 0) { CHECK(0, "sparse fixture"); fx_close(&g); return; }
    const int64_t rows[] = { 700, 701, T, T + 1, T + 100 };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
        if (put_height(&g, rows[i]) != 0) CHECK(0, "put %lld", (long long)rows[i]);
    CHECK(publish_tip(&g, T, T + 100) == 0, "publish");
    CHECK(nodus_ss_light_block_bytes(&g.st, 700, T + 100, &b700, &l700) == 1 &&
          nodus_ss_light_block_bytes(&g.st, 701, T + 100, &b701, &l701) == 1,
          "the bytes of two rows");
    CHECK(nss_r1store_ensure(g.w) == 0 &&
          nss_r1store_put(g.w, 500, b700, l700) == 0 &&
          nss_r1store_put(g.w, 501, b701, l701) == 0 &&
          nss_r1store_put(g.w, T + 1, b701, l701) == 0, "the table rows");
    CHECK(nss_r1store_next(g.w, 1) == 500 && nss_r1store_next(g.w, 501) == 501 &&
          nss_r1store_next(g.w, 502) == T + 1 && nss_r1store_count(g.w) == 3,
          "the enumerator and the count");
    /* [1, base-1], no hook: the two retained rows, as stored, 2 reads, no
     * store row of 500 / 501 exists */
    rc = serve_ro_ex(&g, 0, (nss_bf_req_t){ 1, 1, T - 1, 8 }, &a, NULL, NULL, &ex);
    CHECK(rc == 0 && a.n == 2 && a.heights[0] == 700 && a.heights[1] == 701 &&
          !a.more && ex == 2,
          "retained rows served: n %zu first %lld examined %u", a.n,
          a.n ? (long long)a.heights[0] : 0LL, ex);
    /* a request that starts after the first row */
    rc = serve_ro_ex(&g, 0, (nss_bf_req_t){ 2, 501, T - 1, 8 }, &a, NULL, NULL, &ex);
    CHECK(rc == 0 && a.n == 1 && a.heights[0] == 701, "from 501: one row");
    /* a retained row ABOVE the base is not served twice: the normal rows are
     * served, the table row at T+1 is ignored */
    rc = serve_ro_ex(&g, 0, (nss_bf_req_t){ 3, T, T + 1, 8 }, &a, NULL, NULL, &ex);
    CHECK(rc == 0 && a.n == 2 && a.heights[0] == T && a.heights[1] == T + 1,
          "above the base: the store rows");
    free(b700);
    free(b701);
    fx_close(&g);
}

/* ══ the pool: a hook that holds readers inside their transaction ═══════ */

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_hold, g_permits, g_entered;
static char g_order[64][NODUS_SS_BF_PEER_ID_CAP];

static void hook(void *ctx, const char *peer, uint64_t rid) {
    (void)ctx; (void)rid;
    pthread_mutex_lock(&g_mu);
    if (g_entered < 64) snprintf(g_order[g_entered], sizeof(g_order[0]), "%s", peer);
    g_entered++;
    pthread_cond_broadcast(&g_cv);
    while (g_hold && g_permits == 0) pthread_cond_wait(&g_cv, &g_mu);
    if (g_hold) g_permits--;
    pthread_mutex_unlock(&g_mu);
}
static void wait_entered(int n) {
    pthread_mutex_lock(&g_mu);
    while (g_entered < n) pthread_cond_wait(&g_cv, &g_mu);
    pthread_mutex_unlock(&g_mu);
}
static void release_all(void) {
    pthread_mutex_lock(&g_mu);
    g_hold = 0;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
}
static void release_one(void) {
    pthread_mutex_lock(&g_mu);
    g_permits++;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
}
static void hold_reset(int hold) {
    pthread_mutex_lock(&g_mu);
    g_hold = hold;
    g_permits = 0;
    g_entered = 0;
    memset(g_order, 0, sizeof(g_order));
    pthread_mutex_unlock(&g_mu);
}

typedef struct {
    int count;
    ans_t last;
    char peers[256][NODUS_SS_BF_PEER_ID_CAP];
    ans_t answers[256];
} sink_t;
static void sink_cb(void *user, const char *peer, const uint8_t *msg, size_t len) {
    sink_t *s = user;
    if (s->count < 256) {
        snprintf(s->peers[s->count], sizeof(s->peers[0]), "%s", peer);
        decode_answer(msg, len, &s->answers[s->count]);
    }
    s->count++;
}
/* poll until `want` answers arrived in total (bounded yield loop on the pool's
 * own published count: no sleep) */
static void drain(nodus_ss_bf_svc_t *svc, sink_t *s, int want) {
    for (long i = 0; s->count < want && i < 400000000L; i++) {
        nodus_ss_bf_svc_poll(svc, sink_cb, s);
        if (s->count < want) sched_yield();
    }
    CHECK(s->count >= want, "drained %d of %d answers", s->count, want);
}

static int64_t g_now;
static int64_t clock_cb(void *ctx) { (void)ctx; return __atomic_load_n(&g_now, __ATOMIC_ACQUIRE); }

static nodus_ss_bf_svc_limits_t limits(unsigned readers, unsigned qcap) {
    nodus_ss_bf_svc_limits_t l;
    nodus_ss_bf_svc_limits_default(&l);
    l.readers = readers;
    l.queue_cap = qcap;
    l.now_ns = clock_cb;
    /* generous buckets unless a test narrows them */
    l.node_rate = 100000; l.node_burst = 100000;
    l.peer_rate = 100000; l.peer_burst = 100000;
    return l;
}

static nss_bf_req_t rq(uint64_t id, int64_t from, int64_t to, uint32_t cnt) {
    nss_bf_req_t r = { id, from, to, cnt };
    return r;
}

static void t_bounds(fx_t *f) {
    nodus_ss_bf_svc_limits_t l = limits(2, 6);
    l.peers_max = 4;
    l.peer_inflight_max = 2;
    nodus_ss_bf_svc_t *svc = nodus_ss_bf_svc_new(f->path, &l);
    CHECK(svc != NULL, "pool");
    if (!svc) return;
    g_now = 1000000000LL;
    hold_reset(1);
    nodus_ss_bf_svc_set_stage_hook(hook, NULL);

    /* P1, P2: two readers go inside their transactions and stay there */
    CHECK(nodus_ss_bf_svc_submit(svc, "P1", &(nss_bf_req_t){ 1, BASE, BASE + 3, 4 }, 1) == 0, "P1 a");
    CHECK(nodus_ss_bf_svc_submit(svc, "P2", &(nss_bf_req_t){ 2, BASE, BASE + 3, 4 }, 1) == 0, "P2 a");
    wait_entered(2);
    CHECK(nodus_ss_bf_svc_running(svc) == 2, "two builds in flight, running=%zu",
          nodus_ss_bf_svc_running(svc));
    /* the requester bound */
    nss_bf_req_t q = rq(3, BASE, BASE + 3, 4);
    CHECK(nodus_ss_bf_svc_submit(svc, "P1", &q, 1) == 0, "P1 second in flight");
    CHECK(nodus_ss_bf_svc_submit(svc, "P1", &q, 1) == NODUS_SS_BF_SUBMIT_BUSY_PEER,
          "P1 third refused: the per-requester in-flight bound");
    /* the table bound: 2 running + P1 queued = 3; fill to 6 */
    CHECK(nodus_ss_bf_svc_submit(svc, "P2", &q, 1) == 0, "P2 second");
    CHECK(nodus_ss_bf_svc_submit(svc, "P3", &q, 1) == 0, "P3 a");
    CHECK(nodus_ss_bf_svc_submit(svc, "P3", &q, 1) == 0, "P3 b");
    CHECK(nodus_ss_bf_svc_submit(svc, "P4", &q, 1) == NODUS_SS_BF_SUBMIT_BUSY_FULL,
          "the table is full (queue_cap 6): refused at once");
    CHECK(nodus_ss_bf_svc_inflight(svc, "P1") == 2 && nodus_ss_bf_svc_inflight(svc, "P3") == 2,
          "in-flight accounting per requester");
    nodus_ss_bf_counters_t c = nodus_ss_bf_svc_counters(svc);
    CHECK(c.submitted == 6 && c.refused_peer == 1 && c.refused_full == 1 &&
          c.loop_runs == 0, "counters: submitted %llu refused_peer %llu full %llu",
          (unsigned long long)c.submitted, (unsigned long long)c.refused_peer,
          (unsigned long long)c.refused_full);
    release_all();
    sink_t *s = calloc(1, sizeof(*s));
    drain(svc, s, 6);
    int ok = 0;
    for (int i = 0; i < s->count && i < 256; i++)
        if (!s->answers[i].bad && !s->answers[i].busy && s->answers[i].n == 4) ok++;
    CHECK(ok == 6, "all six admitted requests were answered with 4 blocks (%d)", ok);
    c = nodus_ss_bf_svc_counters(svc);
    CHECK(c.loop_runs == 0 && c.built == 24 && nodus_ss_bf_svc_inflight(svc, "P1") == 0,
          "no job ran on the creating thread; built %llu", (unsigned long long)c.built);
    /* the requester table: 4 slots, all idle now -> a fifth id reclaims one */
    CHECK(nodus_ss_bf_svc_submit(svc, "P5", &q, 1) == 0, "an idle requester slot is reclaimed");
    drain(svc, s, 7);
    free(s);
    nodus_ss_bf_svc_set_stage_hook(NULL, NULL);
    nodus_ss_bf_svc_free(svc);
}

static void t_round_robin(fx_t *f) {
    nodus_ss_bf_svc_limits_t l = limits(1, 8);
    l.peers_max = 4;
    l.peer_inflight_max = 2;
    nodus_ss_bf_svc_t *svc = nodus_ss_bf_svc_new(f->path, &l);
    CHECK(svc != NULL, "pool (one reader)");
    if (!svc) return;
    hold_reset(1);
    nodus_ss_bf_svc_set_stage_hook(hook, NULL);
    nss_bf_req_t q = rq(1, BASE, BASE + 1, 2);
    CHECK(nodus_ss_bf_svc_submit(svc, "P1", &q, 1) == 0, "P1 1");
    wait_entered(1);                       /* the reader holds P1's first job */
    CHECK(nodus_ss_bf_svc_submit(svc, "P1", &q, 1) == 0, "P1 2");
    CHECK(nodus_ss_bf_svc_submit(svc, "P2", &q, 1) == 0, "P2 1");
    CHECK(nodus_ss_bf_svc_submit(svc, "P2", &q, 1) == 0, "P2 2");
    CHECK(nodus_ss_bf_svc_submit(svc, "P3", &q, 1) == 0, "P3 1");
    CHECK(nodus_ss_bf_svc_submit(svc, "P3", &q, 1) == 0, "P3 2");
    for (int i = 2; i <= 6; i++) {         /* one job at a time */
        release_one();
        wait_entered(i);
    }
    release_all();
    sink_t *s = calloc(1, sizeof(*s));
    drain(svc, s, 6);
    free(s);
    pthread_mutex_lock(&g_mu);
    const char *want[6] = { "P1", "P2", "P3", "P1", "P2", "P3" };
    for (int i = 0; i < 6; i++)
        CHECK(strcmp(g_order[i], want[i]) == 0,
              "service order %d is %s, round robin wants %s (FIFO would give "
              "P1 P1 P2 P2 P3 P3)", i, g_order[i], want[i]);
    pthread_mutex_unlock(&g_mu);
    nodus_ss_bf_svc_set_stage_hook(NULL, NULL);
    nodus_ss_bf_svc_free(svc);
}

/* the per-requester bucket (the node-wide one is generous) */
static void t_rate_peer(fx_t *f) {
    nodus_ss_bf_svc_limits_t l = limits(1, 8);
    l.peer_rate = 4; l.peer_burst = 4;           /* builds per second, depth */
    nodus_ss_bf_svc_t *svc = nodus_ss_bf_svc_new(f->path, &l);
    CHECK(svc != NULL, "pool");
    if (!svc) return;
    __atomic_store_n(&g_now, 5000000000LL, __ATOMIC_RELEASE);
    sink_t *s = calloc(1, sizeof(*s));
    nss_bf_req_t q4 = rq(1, BASE, BASE + 3, 4);          /* cost 4 builds */
    CHECK(nodus_ss_bf_svc_submit(svc, "A", &q4, 1) == 0, "A: 4 builds from a burst of 4");
    CHECK(nodus_ss_bf_svc_submit(svc, "A", &q4, 1) == NODUS_SS_BF_SUBMIT_BUSY_RATE,
          "A again: its bucket is empty");
    nodus_ss_bf_counters_t c = nodus_ss_bf_svc_counters(svc);
    CHECK(c.refused_rate_peer == 1 && c.refused_rate_node == 0,
          "the refusal is the requester's own bucket (%llu / %llu)",
          (unsigned long long)c.refused_rate_peer,
          (unsigned long long)c.refused_rate_node);
    /* another requester has its own bucket */
    CHECK(nodus_ss_bf_svc_submit(svc, "B", &q4, 1) == 0, "B is not charged for A");
    drain(svc, s, 2);
    /* one second refills the whole burst of 4 (rate 4 per second) */
    __atomic_store_n(&g_now, 6000000000LL, __ATOMIC_RELEASE);
    CHECK(nodus_ss_bf_svc_submit(svc, "A", &q4, 1) == 0, "A after one second");
    drain(svc, s, 3);
    /* half a second refills 2 builds: a request of 4 is still refused, one
     * of 2 is served, and the refusal cost nothing */
    __atomic_store_n(&g_now, 6500000000LL, __ATOMIC_RELEASE);
    CHECK(nodus_ss_bf_svc_submit(svc, "A", &q4, 1) == NODUS_SS_BF_SUBMIT_BUSY_RATE,
          "A after half a second: 2 builds of 4 available");
    CHECK(nodus_ss_bf_svc_submit(svc, "A", &(nss_bf_req_t){ 3, BASE, BASE + 1, 2 }, 1) == 0,
          "A: exactly the 2 builds refilled");
    drain(svc, s, 4);
    free(s);
    nodus_ss_bf_svc_free(svc);
}

/* the node-wide bucket (the per-requester ones are generous) */
static void t_rate_node(fx_t *f) {
    nodus_ss_bf_svc_limits_t l = limits(1, 8);
    l.node_rate = 6; l.node_burst = 6;
    nodus_ss_bf_svc_t *svc = nodus_ss_bf_svc_new(f->path, &l);
    CHECK(svc != NULL, "pool");
    if (!svc) return;
    __atomic_store_n(&g_now, 9000000000LL, __ATOMIC_RELEASE);
    sink_t *s = calloc(1, sizeof(*s));
    nss_bf_req_t q4 = rq(1, BASE, BASE + 3, 4);
    CHECK(nodus_ss_bf_svc_submit(svc, "A", &q4, 1) == 0, "A: 4 of the node's 6");
    CHECK(nodus_ss_bf_svc_submit(svc, "B", &q4, 1) == NODUS_SS_BF_SUBMIT_BUSY_RATE,
          "B: 2 builds left node-wide, 4 asked");
    nodus_ss_bf_counters_t c = nodus_ss_bf_svc_counters(svc);
    CHECK(c.refused_rate_node == 1 && c.refused_rate_peer == 0,
          "the refusal is the node-wide bucket (%llu / %llu)",
          (unsigned long long)c.refused_rate_node,
          (unsigned long long)c.refused_rate_peer);
    CHECK(nodus_ss_bf_svc_submit(svc, "B", &(nss_bf_req_t){ 2, BASE, BASE + 1, 2 }, 1) == 0,
          "B: the 2 builds the refusal left");
    drain(svc, s, 2);
    __atomic_store_n(&g_now, 10000000000LL, __ATOMIC_RELEASE);   /* +6 builds */
    CHECK(nodus_ss_bf_svc_submit(svc, "C", &q4, 1) == 0, "C after one second");
    drain(svc, s, 3);
    free(s);
    nodus_ss_bf_svc_free(svc);
}

static void t_held_bytes(fx_t *f) {
    nodus_ss_bf_svc_limits_t l = limits(1, 4);
    l.held_bytes_max = 1000;                /* below one 4-block answer */
    nodus_ss_bf_svc_t *svc = nodus_ss_bf_svc_new(f->path, &l);
    CHECK(svc != NULL, "pool");
    if (!svc) return;
    sink_t *s = calloc(1, sizeof(*s));
    CHECK(nodus_ss_bf_svc_submit(svc, "A", &(nss_bf_req_t){ 1, BASE, BASE + 3, 4 }, 1) == 0, "submit");
    drain(svc, s, 1);
    nodus_ss_bf_counters_t c = nodus_ss_bf_svc_counters(svc);
    CHECK(s->answers[0].busy && s->answers[0].n == 0 && c.refused_held == 1,
          "an answer over the queued-bytes bound is replaced by BUSY");
    CHECK(c.held_bytes == 0, "nothing is left held after delivery");
    free(s);
    nodus_ss_bf_svc_free(svc);
}

/* ══ T-LOOP: serve -> request table -> fetch -> the backfill walk ═══════ */

typedef struct {
    nss_bf_client_t *c;
    nodus_ss_bf_svc_t *svc;
    int stop;                    /* atomic: set by the test, read by the loop thread */
    int delivered_busy;
} loop_t;

/* the production glue of nodus_witness_ss_bf_receive, minus the 4004 host:
 * a request goes to the pool as peer "SRV", a refusal is answered BUSY */
static bool lp_send(void *ctx, const char *peer, const uint8_t *msg, size_t len) {
    loop_t *l = ctx;
    nss_bf_req_t q;
    (void)peer;
    if (nss_bf_req_decode(msg, len, &q) != 0) return false;
    if (nodus_ss_bf_svc_submit(l->svc, "SRV", &q, 1) != NODUS_SS_BF_SUBMIT_OK) {
        uint8_t b[32];
        nss_bf_resp_t r;
        memset(&r, 0, sizeof(r));
        r.request_id = q.request_id;
        r.busy = true;
        size_t n = nss_bf_resp_encode(&r, b, sizeof(b));
        l->delivered_busy++;
        (void)nss_bf_client_receive(l->c, "SRV", b, n);
    }
    return true;
}
static bool lp_has(void *ctx, const char *peer) { (void)ctx; return strcmp(peer, "SRV") == 0; }
static size_t lp_peers(void *ctx, char (*ids)[NSS_BFC_PEER_CAP], size_t cap) {
    (void)ctx;
    if (cap < 1) return 0;
    snprintf(ids[0], NSS_BFC_PEER_CAP, "SRV");
    return 1;
}
static void lp_deliver(void *user, const char *peer, const uint8_t *msg, size_t len) {
    loop_t *l = user;
    (void)nss_bf_client_receive(l->c, peer, msg, len);
}
static void *lp_thread(void *a) {
    loop_t *l = a;
    nss_bf_io_t io = { l, lp_send, lp_has, lp_peers };
    while (!__atomic_load_n(&l->stop, __ATOMIC_ACQUIRE)) {   /* the "loop": pump and poll */
        nss_bf_client_pump(l->c, &io);
        nodus_ss_bf_svc_poll(l->svc, lp_deliver, l);
        sched_yield();
    }
    return NULL;
}

typedef struct { int64_t heights[64]; size_t n; int bad; } rows_t;
/* the walk hands ONE ctx to fetch and emit_row: the fetcher is the first
 * member, so nss_bf_fetch_window reads the same pointer as the fetcher */
typedef struct { nss_bf_fetch_t fe; rows_t rows; } lpctx_t;
static int lp_emit(void *ctx, const nodus_ss_bf_row_t *row) {
    rows_t *r = &((lpctx_t *)ctx)->rows;
    if (r->n < 64) r->heights[r->n] = row->height;
    r->n++;
    if (!row->priorities_unbound || row->header->height != row->height ||
        memcmp(row->block_hash, row->commit->block_id.hash, CMT_TMHASH_SIZE) != 0)
        r->bad++;
    return CMT_OK;
}

static void t_loop(fx_t *f) {
    nodus_ss_bf_svc_limits_t l = limits(2, 8);
    nodus_ss_bf_svc_t *svc = nodus_ss_bf_svc_new(f->path, &l);
    nss_bf_client_t *c = nss_bf_client_new();
    CHECK(svc && c, "pool and client");
    if (!svc || !c) return;
    loop_t lp = { c, svc, 0, 0 };
    pthread_t th;
    pthread_create(&th, NULL, lp_thread, &lp);
    /* the worker (this thread) needs the peer snapshot the loop publishes */
    char ids[2][NSS_BFC_PEER_CAP];
    for (long i = 0; nss_bf_client_peers(c, ids, 2) == 0 && i < 400000000L; i++)
        sched_yield();
    lpctx_t *X = calloc(1, sizeof(*X));
    nss_bf_fetch_t *fe_p = &X->fe;
    nss_bf_fetch_init(fe_p, c, CMT_BLOCK_PROTOCOL);
#define fe (*fe_p)
    CHECK(fe.n_peers == 1, "one peer in the snapshot");

    /* one light block through the provider row */
    cmt_light_block_buf_t *one = cmt_light_block_buf_new();
    cmt_light_provider_error_t perr;
    CHECK(nss_bf_fetch_light_block(&fe, 0, BASE + 4, one, &perr) == CMT_OK &&
          one->header.height == BASE + 4, "light_block(BASE+4) through 0x62");
    CHECK(nss_bf_fetch_light_block(&fe, 0, 3, one, &perr) == CMT_REJECT &&
          perr.code == CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND,
          "a backfilled row below the base: NOT_FOUND, not served");
    CHECK(nss_bf_fetch_light_block(&fe, 0, 0, one, &perr) == CMT_REJECT &&
          perr.code == CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND,
          "height 0 (latest) is not an AD-5 request");
    cmt_light_block_buf_free(one);

    /* the backfill walk over the whole path: anchor = header(tip) */
    nodus_ss_bf_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.chain_id = (const uint8_t *)CHAIN_ID;
    cfg.chain_id_len = strlen(CHAIN_ID);
    cfg.block_protocol = CMT_BLOCK_PROTOCOL;
    cfg.limits = (nodus_ss_bf_limits_t){ NSS_BF_M, 1000, 1000, 1000, 1000 };
    nodus_ss_bf_host_t host;
    memset(&host, 0, sizeof(host));
    host.ctx = X;
    host.peer_count = fe.n_peers;
    host.fetch = nss_bf_fetch_window;
    host.reject_peer = nss_bf_fetch_reject;
    host.emit_row = lp_emit;
    nodus_ss_bf_result_t res;
    int rc = nodus_ss_bf_run(&cfg, &host, &f->b->header, BASE, &res);
    CHECK(rc == CMT_OK && res.code == NODUS_SS_BF_OK,
          "the backfill walk over 0x62 finished (rc %d code %d next %lld)", rc,
          res.code, (long long)res.next_height);
    __atomic_store_n(&lp.stop, 1, __ATOMIC_RELEASE);
    pthread_join(th, NULL);
    nodus_ss_bf_counters_t cn = nodus_ss_bf_svc_counters(svc);
    CHECK(cn.loop_runs == 0 && cn.built >= (uint64_t)(TIP0 - 1 - BASE + 1),
          "built %llu blocks, none on the creating thread",
          (unsigned long long)cn.built);
    CHECK(res.blocks_received == (uint64_t)(TIP0 - BASE) && res.requests >= 4,
          "29 heights in windows of M (%llu blocks, %llu requests)",
          (unsigned long long)res.blocks_received, (unsigned long long)res.requests);
    CHECK(X->rows.n == (size_t)(TIP0 - BASE) && X->rows.bad == 0 &&
          X->rows.heights[0] == TIP0 - 1 &&
          X->rows.heights[X->rows.n - 1] == BASE,
          "every height TIP-1 .. BASE emitted once, top down, verified (%zu rows, "
          "%d bad)", X->rows.n, X->rows.bad);
    printf("T-SERVE loop: backfill %llu blocks in %llu requests over the "
           "0x62 table (busy answers seen: %llu, silent: %llu)\n",
           (unsigned long long)res.blocks_received,
           (unsigned long long)res.requests, (unsigned long long)fe.busy_seen,
           (unsigned long long)fe.silent);
#undef fe
    free(X);
    nss_bf_client_free(c);
    nodus_ss_bf_svc_free(svc);
}

/* ══ U-19 ═══════════════════════════════════════════════════════════════ */

static void t_u19(fx_t *f) {
    enum { K = 120 };
    nodus_ss_bf_svc_limits_t l = limits(2, 6);
    l.peers_max = 8;
    l.peer_inflight_max = 2;
    nodus_ss_bf_svc_t *svc = nodus_ss_bf_svc_new(f->path, &l);
    CHECK(svc != NULL, "pool");
    if (!svc) return;
    hold_reset(1);
    nodus_ss_bf_svc_set_stage_hook(hook, NULL);
    sink_t *s = calloc(1, sizeof(*s));

    /* two builds go inside their read transactions and stay there */
    nss_bf_req_t q = rq(1, BASE, BASE + 7, 8);
    CHECK(nodus_ss_bf_svc_submit(svc, "F1", &q, 1) == 0, "F1");
    CHECK(nodus_ss_bf_svc_submit(svc, "F2", &q, 1) == 0, "F2");
    wait_entered(2);

    /* THE LOOP: K iterations of {commit a block, flood request, poll} while
     * both readers sit inside their transactions. A loop blocked by a build
     * would never get past the first iteration and this test would hang. */
    int iterations = 0, commits = 0, admitted = 0, refused = 0;
    int64_t tip_before = f->tip;
    for (int i = 0; i < K; i++) {
        if (i % 4 == 0 && fx_extend(f) == 0) commits++;     /* a new block */
        if (loop_commit(f, i + 1) == SQLITE_OK) commits++;  /* the loop's own */
        char who[16];
        snprintf(who, sizeof(who), "F%d", 1 + i % 5);
        int rc = nodus_ss_bf_svc_submit(svc, who, &q, 1);
        if (rc == 0) admitted++; else refused++;
        nodus_ss_bf_svc_poll(svc, sink_cb, s);
        iterations++;
    }
    nodus_ss_bf_counters_t c = nodus_ss_bf_svc_counters(svc);
    CHECK(iterations == K, "the loop ran %d of %d iterations with builds in flight",
          iterations, K);
    CHECK(commits == K + K / 4, "commit progress: %d of %d commits landed under "
          "open read transactions", commits, K + K / 4);
    CHECK(f->tip == tip_before + K / 4, "the chain advanced by %d blocks", K / 4);
    CHECK(c.started == 2 && nodus_ss_bf_svc_running(svc) == 2,
          "only the two held builds ever started (%llu)", (unsigned long long)c.started);
    CHECK(admitted <= 4 && refused >= K - 4,
          "the flood is bounded by the table: %d admitted, %d refused at once",
          admitted, refused);
    CHECK(c.loop_runs == 0, "no job ran on the creating thread");
    CHECK(c.refused_full + c.refused_peer + c.refused_peers == (uint64_t)refused,
          "every refusal is counted (%llu vs %d)",
          (unsigned long long)(c.refused_full + c.refused_peer + c.refused_peers), refused);

    release_all();
    drain(svc, s, 2 + admitted);
    for (int i = 0; i < s->count && i < 256; i++)
        CHECK(!s->answers[i].bad && !s->answers[i].busy && s->answers[i].n == 8 &&
              consecutive(&s->answers[i]), "flood answer %d is a clean window", i);
    nodus_ss_bf_svc_set_stage_hook(NULL, NULL);

    /* THE BACKFILL: one requester walks the whole served chain top-down in
     * windows of M while the writer keeps adding blocks; every window is a
     * consistent snapshot */
    int64_t hi = f->tip;
    int64_t total = 0, windows = 0;
    int64_t next = BASE;
    int64_t last_seen_tip = hi;
    bool gap = false;
    while (next <= f->tip) {
        s->count = 0;
        nss_bf_req_t w = rq((uint64_t)(100 + windows), next, next + NSS_BF_M - 1, NSS_BF_M);
        int rc;
        for (long spin = 0; (rc = nodus_ss_bf_svc_submit(svc, "BF", &w, 1)) != 0 && spin < 100000000L; spin++) {
            nodus_ss_bf_svc_poll(svc, sink_cb, s);       /* drain, then retry */
            sched_yield();
        }
        CHECK(rc == 0, "the backfill window was admitted");
        s->count = 0;
        drain(svc, s, 1);
        ans_t *a = &s->answers[0];
        if (a->bad || a->busy || a->n == 0 || a->heights[0] != next || !consecutive(a)) { gap = true; break; }
        total += (int64_t)a->n;
        next += (int64_t)a->n;
        windows++;
        if (windows % 2 == 0) (void)fx_extend(f);        /* the writer keeps committing */
        if (f->tip > last_seen_tip) last_seen_tip = f->tip;
    }
    CHECK(!gap, "every backfill window was consecutive and decodable");
    CHECK(next > hi && total >= hi - BASE + 1,
          "the walk covered BASE..%lld and kept up with a growing chain (%lld blocks, "
          "%lld windows, tip now %lld)", (long long)hi, (long long)total,
          (long long)windows, (long long)f->tip);
    c = nodus_ss_bf_svc_counters(svc);
    CHECK(c.loop_runs == 0, "still no job on the creating thread");
    printf("T-SERVE U-19: %d loop iterations / %d commits with 2 builds held; "
           "flood %d admitted %d refused; backfill %lld blocks in %lld windows; "
           "built %llu started %llu\n", iterations, commits, admitted, refused,
           (long long)total, (long long)windows, (unsigned long long)c.built,
           (unsigned long long)c.started);
    free(s);
    nodus_ss_bf_svc_free(svc);
}

/* ══ 0x60 / 0x61 serving off the loop (plan §5.1 "Serving cost bounded") ═══
 * The pool of nodus_witness_read_svc.h (nodus_ss_serve_svc_*) and the
 * reactor's serve row (cmt_ss_reactor_set_serve). Snapshot files are written
 * by hand into a temporary directory: meta (format, chunk count, hash,
 * metadata) and chunk.<i>. Progress is COUNTED (stage hook, counters), never
 * timed. */

#define SV_S1      100u
#define SV_S2      200u
#define SV_CHUNKS  3u

static pthread_mutex_t g_lm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_lc = PTHREAD_COND_INITIALIZER;
static int             g_open;      /* 1: the workers pass the hook          */
static int             g_in;        /* workers that reached the hook         */

/* TEST SEAM: holds a worker after it began a job and before it reads a file */
static void latch_hook(void *ctx, const char *peer, uint8_t channel) {
    (void)ctx; (void)peer; (void)channel;
    pthread_mutex_lock(&g_lm);
    g_in++;
    while (!g_open) pthread_cond_wait(&g_lc, &g_lm);
    pthread_mutex_unlock(&g_lm);
}
static void latch_close(void) {
    pthread_mutex_lock(&g_lm);
    g_open = 0; g_in = 0;
    pthread_mutex_unlock(&g_lm);
    nodus_ss_serve_svc_set_stage_hook(latch_hook, NULL);
}
static void latch_open(void) {
    pthread_mutex_lock(&g_lm);
    g_open = 1;
    pthread_cond_broadcast(&g_lc);
    pthread_mutex_unlock(&g_lm);
}
static void latch_wait_in(int n) {
    for (;;) {
        int v;
        pthread_mutex_lock(&g_lm);
        v = g_in;
        pthread_mutex_unlock(&g_lm);
        if (v >= n) return;
        sched_yield();
    }
}

static void sv_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static int sv_write(const char *path, const uint8_t *d, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    int ok = fwrite(d, 1, n, f) == n;
    return (fclose(f) == 0 && ok) ? 0 : -1;
}

/* one finished snapshot S: meta + SV_CHUNKS chunk files of different sizes */
static int sv_snapshot(const char *dir, uint64_t S) {
    char p[256];
    uint8_t meta[16 + NSS_HASH_LEN + 4 + 64 * SV_CHUNKS];
    uint8_t chunk[4096 + 64];
    memset(meta, 0, sizeof(meta));
    sv_be32(meta + 8, NSS_SNAPSHOT_FORMAT);
    sv_be32(meta + 12, SV_CHUNKS);
    pat(meta + 16, NSS_HASH_LEN, (uint8_t)S);
    pat(meta + 16 + NSS_HASH_LEN, 4 + 64 * SV_CHUNKS, (uint8_t)(S + 1));
    snprintf(p, sizeof(p), "%s/%llu", dir, (unsigned long long)S);
    if (mkdir(p, 0700) != 0) return -1;
    snprintf(p, sizeof(p), "%s/%llu/meta", dir, (unsigned long long)S);
    if (sv_write(p, meta, sizeof(meta)) != 0) return -1;
    for (uint32_t i = 0; i < SV_CHUNKS; i++) {
        snprintf(p, sizeof(p), "%s/%llu/chunk.%u", dir, (unsigned long long)S, i);
        pat(chunk, sizeof(chunk), (uint8_t)(S + i));
        if (sv_write(p, chunk, 4096u + 8u * i) != 0) return -1;
    }
    return 0;
}

typedef struct { char dir[64]; } svfx_t;

static int sv_fx_open(svfx_t *f) {
    memset(f, 0, sizeof(*f));
    snprintf(f->dir, sizeof(f->dir), "/tmp/ss-serve-snap-XXXXXX");
    if (!mkdtemp(f->dir)) { f->dir[0] = 0; return -1; }
    return (sv_snapshot(f->dir, SV_S1) == 0 && sv_snapshot(f->dir, SV_S2) == 0)
               ? 0 : -1;
}
static void sv_fx_close(svfx_t *f) {
    if (f->dir[0]) nftw(f->dir, rm_cb, 8, FTW_DEPTH | FTW_PHYS);
}

/* what a send / delivery captured */
#define CAP_MAX 16
typedef struct {
    size_t   n;
    uint8_t  ch[CAP_MAX];
    uint8_t *b[CAP_MAX];
    size_t   l[CAP_MAX];
    char     peer[CAP_MAX][80];
} cap_t;
static cap_t g_inl, g_pool;      /* the inline reactor's sends, the pool's */
static int   g_row_loads, g_row_lists;   /* the host rows' (file reading) calls */

static void cap_add(cap_t *c, const char *peer, uint8_t ch, const uint8_t *m, size_t l) {
    if (c->n >= CAP_MAX) return;
    c->b[c->n] = malloc(l ? l : 1u);
    if (!c->b[c->n]) return;
    memcpy(c->b[c->n], m, l);
    c->l[c->n] = l;
    c->ch[c->n] = ch;
    snprintf(c->peer[c->n], sizeof(c->peer[0]), "%s", peer);
    c->n++;
}
static void cap_reset(cap_t *c) {
    for (size_t i = 0; i < c->n; i++) free(c->b[i]);
    memset(c, 0, sizeof(*c));
}
static bool cap_same(const cap_t *a, const cap_t *b) {
    if (a->n != b->n) return false;
    for (size_t i = 0; i < a->n; i++)
        if (a->ch[i] != b->ch[i] || a->l[i] != b->l[i] ||
            memcmp(a->b[i], b->b[i], a->l[i]) != 0) return false;
    return true;
}

static bool sv_send(void *ctx, const char *peer, uint8_t ch, const uint8_t *m, size_t l) {
    (void)ctx;
    cap_add(&g_inl, peer, ch, m, l);
    return true;
}
static void sv_bcast(void *ctx, uint8_t ch, const uint8_t *m, size_t l) {
    (void)ctx; (void)ch; (void)m; (void)l;
}
static void sv_stop(void *ctx, const char *peer, int reason) {
    (void)ctx; (void)peer; (void)reason;
}
static int sv_open(void *u, uint64_t S, nodus_witness_t **R) {
    (void)u; (void)S; *R = NULL;
    return -1;
}
static void sv_close(void *u, nodus_witness_t *R) { (void)u; (void)R; }

/* host rows that COUNT the file-reading calls and answer a fault: a reactor
 * that has handed serving to the pool must never reach them */
static int sv_count_list(void *c, const cmt_ss_snapshot_t **o, size_t *n) {
    (void)c; (void)o; (void)n;
    g_row_lists++;
    return CMT_FAULT;
}
static int sv_count_load(void *c, uint64_t h, uint32_t f, uint32_t i,
                         const uint8_t **ck, size_t *l, bool *found) {
    (void)c; (void)h; (void)f; (void)i; (void)ck; (void)l; (void)found;
    g_row_loads++;
    return CMT_FAULT;
}

static nodus_ss_app_t *sv_app(const char *dir) {
    nodus_ss_app_cfg_t c;
    memset(&c, 0, sizeof(c));
    c.epoch_length = 1;
    c.max_chunks = 16;
    c.max_chunk_bytes = 8u * 1024u * 1024u;
    c.limits.max_stream_bytes = 1;
    c.limits.max_rows_per_table = 1;
    c.limits.max_evidence_len = 1;
    c.max_restore_attempts = 1;
    c.max_download_bytes = 1;
    c.snapshot_dir = dir;
    c.open_restore = sv_open;
    c.close_restore = sv_close;
    return nodus_ss_app_new(&c);
}

/* a reactor over the adapter's real rows (inline answers) or, with
 * `counting`, over rows that only count (the pool answers) */
static int sv_reactor(cmt_ss_reactor_t *r, nodus_ss_app_t *a, bool counting) {
    cmt_ss_host_t h;
    cmt_ss_config_t cc;
    memset(&h, 0, sizeof(h));
    nodus_ss_app_fill_host(a, &h);
    h.send = sv_send;
    h.broadcast = sv_bcast;
    h.stop_peer_for_error = sv_stop;
    if (counting) {
        h.list_snapshots = sv_count_list;
        h.load_snapshot_chunk = sv_count_load;
    }
    cmt_ss_config_default(&cc);
    if (cmt_ss_reactor_init(r, &cc, &h) != CMT_OK) return -1;
    return cmt_ss_reactor_start(r) == CMT_OK ? 0 : -1;
}

static size_t sv_encode(const cmt_ss_msg_t *m, uint8_t *buf, size_t cap) {
    size_t n = cmt_ss_msg_size(m), w = 0;
    if (n == 0 || n > cap || cmt_ss_msg_marshal(m, buf, cap, &w) != CMT_OK) return 0;
    return w;
}

/* feed a validated request to a reactor */
static int sv_feed_chunk(cmt_ss_reactor_t *r, const char *peer, uint64_t S, uint32_t idx) {
    uint8_t buf[64];
    cmt_ss_msg_t m;
    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_CHUNK_REQUEST;
    m.height = S; m.format = NSS_SNAPSHOT_FORMAT; m.index = idx;
    size_t n = sv_encode(&m, buf, sizeof(buf));
    return n ? cmt_ss_reactor_receive(r, CMT_SS_CHUNK_CHANNEL, peer, buf, n) : CMT_FAULT;
}
static int sv_feed_list(cmt_ss_reactor_t *r, const char *peer) {
    uint8_t buf[64];
    cmt_ss_msg_t m;
    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_SNAPSHOTS_REQUEST;
    size_t n = sv_encode(&m, buf, sizeof(buf));
    return n ? cmt_ss_reactor_receive(r, CMT_SS_SNAPSHOT_CHANNEL, peer, buf, n) : CMT_FAULT;
}

/* the reactor's serve row -> the pool */
static int sv_serve_row(void *ctx, const char *peer, uint8_t ch, uint64_t h,
                        uint32_t f, uint32_t i) {
    return nodus_ss_serve_svc_submit((nodus_ss_serve_svc_t *)ctx, peer, ch, h, f, i)
               == NODUS_SS_SERVE_SUBMIT_OK ? CMT_OK : CMT_REJECT;
}
static int sv_refuse_row(void *ctx, const char *peer, uint8_t ch, uint64_t h,
                         uint32_t f, uint32_t i) {
    (void)ctx; (void)peer; (void)ch; (void)h; (void)f; (void)i;
    return CMT_REJECT;
}

static void sv_done(void *user, const char *peer, uint8_t ch, const uint8_t *m, size_t l) {
    (void)user;
    cap_add(&g_pool, peer, ch, m, l);
}

/* poll until `n` jobs are delivered or discarded in total */
static void sv_drain(nodus_ss_serve_svc_t *svc) {
    while (nodus_ss_serve_svc_queued(svc) + nodus_ss_serve_svc_running(svc) +
           nodus_ss_serve_svc_published(svc) > 0) {
        (void)nodus_ss_serve_svc_poll(svc, sv_done, NULL);
        sched_yield();
    }
}

static nodus_ss_serve_limits_t sv_lim(unsigned workers, unsigned queue,
                                      uint64_t held) {
    nodus_ss_serve_limits_t l;
    nodus_ss_serve_limits_default(&l);
    l.workers = workers;
    l.queue_cap = queue;
    l.held_bytes_max = held;
    return l;
}

/* The pool's answer is BYTE-IDENTICAL to the inline reactor's, for a held
 * chunk, a missing chunk and the snapshot list; the reactor with a serve row
 * answers nothing itself and calls no file-reading row. */
static void t_serve_identical(void) {
    svfx_t f;
    nodus_ss_app_t *a = NULL;
    cmt_ss_reactor_t inl, via;
    nodus_ss_serve_svc_t *svc = NULL;
    nodus_ss_serve_limits_t lim;
    int inl_ok = 0, via_ok = 0;

    nodus_ss_serve_svc_set_stage_hook(NULL, NULL);
    cap_reset(&g_inl); cap_reset(&g_pool);
    g_row_loads = g_row_lists = 0;
    if (sv_fx_open(&f) != 0 || !(a = sv_app(f.dir))) {
        CHECK(0, "the serving fixture did not open");
        goto out;
    }
    inl_ok = sv_reactor(&inl, a, false) == 0;
    via_ok = sv_reactor(&via, a, true) == 0;
    CHECK(inl_ok && via_ok, "reactors up");
    if (!inl_ok || !via_ok) goto out;
    lim = sv_lim(2, 8, NODUS_SS_SERVE_DEFAULT_HELD_BYTES);
    svc = nodus_ss_serve_svc_new(f.dir, &lim);
    CHECK(svc != NULL, "the pool starts");
    if (!svc) goto out;
    cmt_ss_reactor_set_serve(&via, sv_serve_row, svc);

    /* a held chunk, an absent chunk (the `missing` answer), the list */
    CHECK(sv_feed_chunk(&inl, "peerA", SV_S2, 1) == CMT_OK && g_inl.n == 1,
          "inline chunk answer");
    CHECK(sv_feed_chunk(&via, "peerA", SV_S2, 1) == CMT_OK && g_inl.n == 1,
          "the serve row answers nothing on the receive thread");
    sv_drain(svc);
    CHECK(g_pool.n == 1 && g_inl.n == 1 && g_pool.ch[0] == CMT_SS_CHUNK_CHANNEL &&
          g_pool.l[0] == g_inl.l[0] && memcmp(g_pool.b[0], g_inl.b[0], g_inl.l[0]) == 0,
          "a held chunk: byte-identical");
    cap_reset(&g_inl); cap_reset(&g_pool);

    CHECK(sv_feed_chunk(&inl, "peerA", SV_S2, 9) == CMT_OK && g_inl.n == 1, "inline missing");
    CHECK(sv_feed_chunk(&via, "peerA", SV_S2, 9) == CMT_OK, "missing, pool");
    sv_drain(svc);
    CHECK(cap_same(&g_inl, &g_pool) && g_pool.n == 1, "an absent chunk: the same `missing` answer");
    cap_reset(&g_inl); cap_reset(&g_pool);

    CHECK(sv_feed_list(&inl, "peerA") == CMT_OK && g_inl.n == 2, "inline list: two snapshots");
    CHECK(sv_feed_list(&via, "peerA") == CMT_OK, "list, pool");
    sv_drain(svc);
    CHECK(cap_same(&g_inl, &g_pool) && g_pool.n == 2, "the snapshot list: the same two messages, same order");
    CHECK(g_row_loads == 0 && g_row_lists == 0,
          "no file-reading row was called on the receive thread");
    {
        nodus_ss_serve_counters_t c = nodus_ss_serve_svc_counters(svc);
        CHECK(c.submitted == 3 && c.delivered == 3 && c.loop_runs == 0 &&
              c.reserved_bytes == 0, "three admitted and delivered, none on the creator, reservation released");
    }

    /* a row that refuses: the request is dropped, nothing answered, no row called */
    cap_reset(&g_inl); cap_reset(&g_pool);
    cmt_ss_reactor_set_serve(&via, sv_refuse_row, NULL);
    CHECK(sv_feed_chunk(&via, "peerA", SV_S2, 1) == CMT_OK &&
          sv_feed_list(&via, "peerA") == CMT_OK && g_inl.n == 0 &&
          g_row_loads == 0 && g_row_lists == 0,
          "a refused request is dropped: nothing sent, nothing read");
out:
    nodus_ss_serve_svc_free(svc);
    if (inl_ok) cmt_ss_reactor_free(&inl);
    if (via_ok) cmt_ss_reactor_free(&via);
    nodus_ss_app_free(a);
    sv_fx_close(&f);
    cap_reset(&g_inl); cap_reset(&g_pool);
}

/* Saturation is refused BEFORE any file access (counted: the worker's
 * `started` never grows past the admitted jobs), one requester cannot hold
 * more than its in-flight bound, a second requester is still served, and the
 * reserved-bytes bound refuses a job that would not fit. */
static void t_serve_bounds(void) {
    svfx_t f;
    nodus_ss_serve_svc_t *svc = NULL;
    nodus_ss_serve_limits_t lim;
    nodus_ss_serve_counters_t c;

    cap_reset(&g_pool);
    if (sv_fx_open(&f) != 0) { CHECK(0, "fixture"); goto out; }

    /* (1) the table bound and the per-requester bound (set to 1 here to
     * prove the mechanism; the default is (3) below), the worker held */
    lim = sv_lim(1, 3, 8ull * NODUS_SS_SERVE_CHUNK_RESERVE);
    lim.peer_inflight_max = 1;
    latch_close();
    svc = nodus_ss_serve_svc_new(f.dir, &lim);
    CHECK(svc != NULL, "pool (1)");
    if (!svc) goto out;
    CHECK(nodus_ss_serve_svc_submit(svc, "p1", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 0) == 0,
          "p1 admitted");
    latch_wait_in(1);                            /* the worker is inside job 1 */
    CHECK(nodus_ss_serve_svc_submit(svc, "p1", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 1) ==
          NODUS_SS_SERVE_SUBMIT_BUSY_PEER, "p1 may not hold a second job");
    CHECK(nodus_ss_serve_svc_inflight(svc, "p1") == 1, "p1 in flight: 1");
    CHECK(nodus_ss_serve_svc_submit(svc, "p2", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 2) == 0 &&
          nodus_ss_serve_svc_submit(svc, "p3", CMT_SS_SNAPSHOT_CHANNEL, 0, 0, 0) == 0,
          "legitimate second and third requesters are admitted");
    CHECK(nodus_ss_serve_svc_submit(svc, "p4", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 0) ==
              NODUS_SS_SERVE_SUBMIT_BUSY_FULL &&
          nodus_ss_serve_svc_submit(svc, "p5", CMT_SS_SNAPSHOT_CHANNEL, 0, 0, 0) ==
              NODUS_SS_SERVE_SUBMIT_BUSY_FULL, "the table bound refuses");
    c = nodus_ss_serve_svc_counters(svc);
    CHECK(c.submitted == 3 && c.refused_peer == 1 && c.refused_full == 2 && c.started == 1,
          "refusals counted; only the admitted, started job reached a worker");
    CHECK(nodus_ss_serve_svc_running(svc) == 1 && nodus_ss_serve_svc_queued(svc) == 2,
          "one running, two queued");
    latch_open();
    sv_drain(svc);
    c = nodus_ss_serve_svc_counters(svc);
    CHECK(c.delivered == 3 && c.started == 3 && c.finished == 3 && c.loop_runs == 0,
          "p1, p2 and p3 are served after the refusals; none on the creating thread");
    CHECK(g_pool.n >= 3, "their answers were delivered");
    nodus_ss_serve_svc_free(svc);
    svc = NULL;
    cap_reset(&g_pool);

    /* (2) the reserved-bytes bound: one chunk job and one list job fit, a
     * further chunk or list does not; nothing is read for the refused */
    lim = sv_lim(1, 8, NODUS_SS_SERVE_CHUNK_RESERVE + NODUS_SS_SERVE_LIST_RESERVE);
    latch_close();
    svc = nodus_ss_serve_svc_new(f.dir, &lim);
    CHECK(svc != NULL, "pool (2)");
    if (!svc) goto out;
    CHECK(nodus_ss_serve_svc_submit(svc, "p1", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 0) == 0,
          "a chunk job fits");
    latch_wait_in(1);
    CHECK(nodus_ss_serve_svc_submit(svc, "p2", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 0) ==
          NODUS_SS_SERVE_SUBMIT_BUSY_BYTES, "a second chunk job does not fit");
    CHECK(nodus_ss_serve_svc_submit(svc, "p3", CMT_SS_SNAPSHOT_CHANNEL, 0, 0, 0) == 0,
          "a list job still fits");
    CHECK(nodus_ss_serve_svc_submit(svc, "p4", CMT_SS_SNAPSHOT_CHANNEL, 0, 0, 0) ==
          NODUS_SS_SERVE_SUBMIT_BUSY_BYTES, "a second list job does not");
    c = nodus_ss_serve_svc_counters(svc);
    CHECK(c.refused_bytes == 2 && c.reserved_bytes == lim.held_bytes_max &&
          c.started == 1, "two refused by the byte bound, the reservation at its bound, one started");
    latch_open();
    sv_drain(svc);
    c = nodus_ss_serve_svc_counters(svc);
    CHECK(c.reserved_bytes == 0 && c.reserved_peak == lim.held_bytes_max,
          "the reservation is released on delivery");
    nodus_ss_serve_svc_free(svc);
    svc = NULL;
    cap_reset(&g_pool);

    /* (3) the DEFAULT limits admit one joiner's concurrent chunk requests to
     * one peer (its CMT_SS_DEFAULT_CHUNK_FETCHERS fetchers) and refuse only
     * the request beyond them: a normal joiner loses no request to a drop */
    nodus_ss_serve_limits_default(&lim);
    latch_close();
    svc = nodus_ss_serve_svc_new(f.dir, &lim);
    CHECK(svc != NULL, "pool (3)");
    if (!svc) goto out;
    for (uint32_t i = 0; i < CMT_SS_DEFAULT_CHUNK_FETCHERS; i++)
        CHECK(nodus_ss_serve_svc_submit(svc, "joiner", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, i % 3u) == 0,
              "each of the joiner's concurrent chunk requests is admitted");
    CHECK(nodus_ss_serve_svc_submit(svc, "joiner", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 0) ==
          NODUS_SS_SERVE_SUBMIT_BUSY_PEER, "a request beyond its fetchers is refused");
    latch_open();
    sv_drain(svc);
    c = nodus_ss_serve_svc_counters(svc);
    CHECK(c.delivered == CMT_SS_DEFAULT_CHUNK_FETCHERS && c.refused_peer == 1 &&
          c.reserved_bytes == 0, "all four answered, one refused, nothing reserved after");
    nodus_ss_serve_svc_free(svc);
    svc = NULL;
    cap_reset(&g_pool);
out:
    nodus_ss_serve_svc_set_stage_hook(NULL, NULL);
    latch_open();
    nodus_ss_serve_svc_free(svc);
    sv_fx_close(&f);
    cap_reset(&g_pool);
}

/* At most `deliver_per_tick` answers go out per poll; a requester that
 * disconnects has its queued job removed and its running job discarded. */
static void t_serve_tick_and_gone(void) {
    svfx_t f;
    nodus_ss_serve_svc_t *svc = NULL;
    nodus_ss_serve_limits_t lim;
    nodus_ss_serve_counters_t c;
    char id[8];

    cap_reset(&g_pool);
    nodus_ss_serve_svc_set_stage_hook(NULL, NULL);
    if (sv_fx_open(&f) != 0) { CHECK(0, "fixture"); goto out; }

    /* (1) four finished answers, two delivered per poll */
    lim = sv_lim(2, 8, NODUS_SS_SERVE_DEFAULT_HELD_BYTES);
    lim.deliver_per_tick = 2;
    svc = nodus_ss_serve_svc_new(f.dir, &lim);
    CHECK(svc != NULL, "pool (1)");
    if (!svc) goto out;
    for (int i = 0; i < 4; i++) {
        snprintf(id, sizeof(id), "q%d", i);
        CHECK(nodus_ss_serve_svc_submit(svc, id, CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 0) == 0, "admit");
    }
    while (nodus_ss_serve_svc_published(svc) < 4) sched_yield();
    CHECK(nodus_ss_serve_svc_poll(svc, sv_done, NULL) == 2 && g_pool.n == 2,
          "one poll delivers at most deliver_per_tick answers");
    CHECK(nodus_ss_serve_svc_poll(svc, sv_done, NULL) == 2 && g_pool.n == 4,
          "the next poll delivers the rest");
    nodus_ss_serve_svc_free(svc);
    svc = NULL;
    cap_reset(&g_pool);

    /* (2) a requester that left: queued job removed, running job discarded */
    lim = sv_lim(1, 4, NODUS_SS_SERVE_DEFAULT_HELD_BYTES);
    latch_close();
    svc = nodus_ss_serve_svc_new(f.dir, &lim);
    CHECK(svc != NULL, "pool (2)");
    if (!svc) goto out;
    CHECK(nodus_ss_serve_svc_submit(svc, "gone-running", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 0) == 0,
          "admit running");
    latch_wait_in(1);
    CHECK(nodus_ss_serve_svc_submit(svc, "gone-queued", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 1) == 0 &&
          nodus_ss_serve_svc_submit(svc, "stays", CMT_SS_CHUNK_CHANNEL, SV_S1, 1, 2) == 0,
          "admit queued");
    nodus_ss_serve_svc_peer_gone(svc, "gone-queued");
    nodus_ss_serve_svc_peer_gone(svc, "gone-running");
    CHECK(nodus_ss_serve_svc_inflight(svc, "gone-queued") == 0 &&
          nodus_ss_serve_svc_queued(svc) == 1, "the queued job is removed at once");
    latch_open();
    sv_drain(svc);
    c = nodus_ss_serve_svc_counters(svc);
    CHECK(c.delivered == 1 && c.discarded == 1 && c.started == 2 && c.reserved_bytes == 0,
          "only the remaining requester is answered; the running job was discarded; no reservation left");
    CHECK(g_pool.n == 1 && strcmp(g_pool.peer[0], "stays") == 0, "the answer went to the right peer");
out:
    nodus_ss_serve_svc_set_stage_hook(NULL, NULL);
    latch_open();
    nodus_ss_serve_svc_free(svc);
    sv_fx_close(&f);
    cap_reset(&g_pool);
}

/* Shutdown with jobs in flight: running jobs finish, queued and finished
 * answers are dropped, nothing leaks (the sanitizers' check) and nothing hangs. */
static void t_serve_shutdown(void) {
    svfx_t f;
    nodus_ss_serve_svc_t *svc;
    nodus_ss_serve_limits_t lim = sv_lim(2, 8, NODUS_SS_SERVE_DEFAULT_HELD_BYTES);
    char id[8];

    nodus_ss_serve_svc_set_stage_hook(NULL, NULL);
    if (sv_fx_open(&f) != 0) { CHECK(0, "fixture"); return; }
    latch_close();
    nodus_ss_serve_svc_set_stage_hook(latch_hook, NULL);
    svc = nodus_ss_serve_svc_new(f.dir, &lim);
    CHECK(svc != NULL, "pool");
    if (svc) {
        for (int i = 0; i < 6; i++) {
            snprintf(id, sizeof(id), "s%d", i);
            (void)nodus_ss_serve_svc_submit(svc, id, CMT_SS_CHUNK_CHANNEL, SV_S1, 1,
                                            (uint32_t)(i % 3));
        }
        latch_wait_in(2);                /* two jobs running, four queued */
        latch_open();
        nodus_ss_serve_svc_free(svc);    /* joins: a running job finishes */
    }
    nodus_ss_serve_svc_set_stage_hook(NULL, NULL);
    sv_fx_close(&f);
}

int main(void) {
    cmt_consensus_params_t p;
    for (int k = 0; k < NK; k++) {
        memset(&g_pk[k], 0, sizeof(g_pk[k]));
        g_pk[k].present = true;
        pat(g_pk[k].key, sizeof(g_pk[k].key), (uint8_t)(0x20 + k));
    }
    cmt_default_consensus_params(&p);
    if (cmt_consensus_params_hash(&p, g_cons_hash) != CMT_OK) {
        fprintf(stderr, "T-SERVE FAIL: fixture\n");
        return 1;
    }
    fx_t f;
    if (fx_open(&f) != 0) {
        fprintf(stderr, "T-SERVE FAIL: the database fixture did not open\n");
        fx_close(&f);
        return 1;
    }
    t_build(&f);
    t_bounded_scan();
    t_retained();
    t_loop(&f);
    t_bounds(&f);
    t_round_robin(&f);
    t_rate_peer(&f);
    t_rate_node(&f);
    t_held_bytes(&f);
    t_u19(&f);
    t_serve_identical();
    t_serve_bounds();
    t_serve_tick_and_gone();
    t_serve_shutdown();
    fx_close(&f);
    if (g_fail) {
        fprintf(stderr, "T-SERVE FAIL: %d check(s)\n", g_fail);
        return 1;
    }
    printf("T-SERVE PASS\n");
    return 0;
}
