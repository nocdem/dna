/**
 * @file nodus/tests/test_ss_app.c
 * @brief State sync SS-4 / SS-1: the ABCI snapshot application over the
 *        syncer's host rows (nodus_witness_ss_app.h; plan
 *        docs/plans/approved/2026-12-10-statesync.md §5.4 items 1-3, DV-16,
 *        §5.1 item 7, §6 T-NEG).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  PART 1 (no chain; schema-only databases, fast)
 *   OFFER   wrong format / zero chunks / over the chunk cap -> REJECT_FORMAT;
 *           S not a multiple of E, S below 3E, S not above the local height,
 *           a missing trusted app hash -> REJECT; an advertised hash that is
 *           not SHA3-512 of its metadata (or metadata of the wrong length)
 *           -> REJECT_SENDER; a good advertisement -> ACCEPT and the restore
 *           database is opened once.
 *   APPLY   a chunk whose SHA3-512 differs from the metadata -> RETRY with
 *           refetch [index] and exactly that sender rejected, the decoder
 *           untouched; chunks with correct hashes but content that is not a
 *           snapshot stream -> REJECT_SNAPSHOT, every sender of the stream
 *           rejected, the restore database closed (DV-16 as implemented:
 *           senders, not advertisers - header of the adapter).
 *   BOUND   after `max_restore_attempts` offers the next offer is ABORT
 *           (the join stops); the download byte bound answers ABORT at apply.
 *   SERVE   list_snapshots / load_snapshot_chunk over the files of
 *           nodus_ss_produce: newest first, bytes equal the file, an unknown
 *           height or an unfinished directory is the nil chunk, format != 1
 *           is the nil chunk.
 *   INFO    before a restore: height 0 and no hash.
 *  PART 2 (the T-RES chain to S = 22E, as test_ss_roundtrip.c; minutes)
 *   RESTORE the stream of the chain at S is fed chunk by chunk (1 MiB) through
 *           the rows: every chunk ACCEPT; Info answers (S, the GLOBAL root
 *           composed from the restored tables, equal to the chain's root and
 *           to the trusted AppHash); the restore database is handed out by
 *           nodus_ss_app_take_result and is NOT closed by the adapter.
 *           The same stream with the trusted AppHash flipped is
 *           REJECT_SNAPSHOT (the composed root differs), the restore database
 *           is closed and Info answers no height.
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  Compile flags: NODUS_EVM_ENABLED (target registered only then);
 *  DNAC_EPOCH_LENGTH read from the build (720 production, 15 short epoch).
 *  No environment variable, no fault injection.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_residual_* chain and restore directories and
 *  /tmp/test_ss_app_* snapshot directories, removed on a clean exit.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ────────────────────────────────────
 *  - The syncer itself (queue, retries, pool blacklists) is not exercised
 *    here: the rows are called directly, in the order the syncer calls them;
 *    its handling of the answers is test_cmt_ss_syncer.c.
 *  - PART 2 shares the chain, the stream and the restore verifier with
 *    test_ss_roundtrip.c: a defect common to both is caught only by the
 *    roundtrip's later blocks, not here.
 *  - The invalid-content case uses a stream that is not a snapshot at all
 *    (bad tag): it proves the mapping to REJECT_SNAPSHOT + senders, not each
 *    decoder rule (test_ss_stream.c asserts those by reason code).
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#define SS_STREAM_LIB 1
#include "test_ss_stream.c"

#include "witness/nodus_witness_ss_app.h"
#include "witness/nodus_witness_ss_pools.h"
#include "witness/nodus_witness_ss_producer.h"
#include "witness/nodus_witness_v2_pools.h"

static int ap_bad;
#define ACHECK(c, ...) do { if (!(c)) { ap_bad++; \
    fprintf(stderr, "T-SSAPP FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

/* the restore database of the host rows: one fixture at a time */
static fixture_t g_R;
static int g_open, g_close;
static int host_open(void *ud, uint64_t S, nodus_witness_t **R) {
    (void)ud; (void)S;
    char tag[32];
    snprintf(tag, sizeof(tag), "app%d", g_open);
    if (fresh_schema(&g_R, tag) != 0) return -1;
    g_open++;
    *R = g_R.w;
    return 0;
}
static void host_close(void *ud, nodus_witness_t *R) {
    (void)ud; (void)R;
    g_close++;
    fx_close(&g_R);
}

static nodus_ss_app_cfg_t cfg_base(const char *dir) {
    nodus_ss_app_cfg_t c;
    memset(&c, 0, sizeof(c));
    c.epoch_length = E_LEN;
    c.local_height = 0;
    c.max_chunks = 4096;
    c.max_chunk_bytes = 8u << 20;
    c.evidence_window_n = 59759;
    c.limits = LIM;
    c.max_restore_attempts = 3;
    c.max_download_bytes = 1ull << 32;
    c.snapshot_dir = dir;
    c.open_restore = host_open;
    c.close_restore = host_close;
    return c;
}

/* a synthetic snapshot of `n` chunks with consistent hash / metadata */
typedef struct {
    cmt_ss_snapshot_t s;
    uint8_t *meta;
    uint8_t hash[64];
    uint8_t **chunk;
    size_t   *len;
} snap_t;

static int snap_make(snap_t *t, uint64_t S, uint32_t n, uint8_t fill) {
    memset(t, 0, sizeof(*t));
    t->meta = malloc(4 + 64 * (size_t)n);
    t->chunk = calloc(n, sizeof(*t->chunk));
    t->len = calloc(n, sizeof(*t->len));
    if (!t->meta || !t->chunk || !t->len) return -1;
    t->meta[0] = (uint8_t)(n >> 24); t->meta[1] = (uint8_t)(n >> 16);
    t->meta[2] = (uint8_t)(n >> 8);  t->meta[3] = (uint8_t)n;
    for (uint32_t i = 0; i < n; i++) {
        t->len[i] = 64;
        t->chunk[i] = malloc(64);
        memset(t->chunk[i], fill + (uint8_t)i, 64);     /* not a stream */
        qgp_sha3_512(t->chunk[i], 64, t->meta + 4 + 64 * (size_t)i);
    }
    qgp_sha3_512(t->meta, 4 + 64 * (size_t)n, t->hash);
    cmt_ss_snapshot_init(&t->s);
    t->s.height = S;
    t->s.format = 1;
    t->s.chunks = n;
    t->s.hash = t->hash;
    t->s.hash_len = 64;
    t->s.metadata = t->meta;
    t->s.metadata_len = 4 + 64 * (size_t)n;
    memset(t->s.trusted_app_hash, 0x77, 64);
    t->s.trusted_app_hash_len = 64;
    return 0;
}

static void snap_free(snap_t *t, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) free(t->chunk[i]);
    free(t->chunk); free(t->len); free(t->meta);
}

static int has(const cmt_ss_apply_resp_t *r, const char *who) {
    for (size_t i = 0; i < r->n_reject_senders; i++)
        if (strcmp(r->reject_senders[i], who) == 0) return 1;
    return 0;
}

static void part1(void) {
    char dir[256];
    snprintf(dir, sizeof(dir), "/tmp/test_ss_app_%d", (int)getpid());
    nodus_ss_app_cfg_t c = cfg_base(dir);
    c.local_height = E_LEN;
    nodus_ss_app_t *a = nodus_ss_app_new(&c);
    ACHECK(a != NULL, "adapter");
    if (!a) return;
    int res = -1;
    snap_t t;
    const uint64_t S = 22 * E_LEN;
    ACHECK(snap_make(&t, S, 3, 0x10) == 0, "synthetic snapshot");

    /* ── OFFER ────────────────────────────────────────────────────────── */
    cmt_ss_snapshot_t s = t.s;
    s.format = 2;
    ACHECK(nodus_ss_app_row_offer(a, &s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_REJECT_FORMAT, "format 2 -> REJECT_FORMAT (%d)", res);
    s = t.s; s.chunks = 0;
    ACHECK(nodus_ss_app_row_offer(a, &s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_REJECT_FORMAT, "0 chunks -> REJECT_FORMAT (%d)", res);
    s = t.s; s.chunks = 4097;
    ACHECK(nodus_ss_app_row_offer(a, &s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_REJECT_FORMAT, "over the cap -> REJECT_FORMAT (%d)", res);
    s = t.s; s.height = S + 1;
    ACHECK(nodus_ss_app_row_offer(a, &s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_REJECT, "S not a multiple of E -> REJECT (%d)", res);
    s = t.s; s.height = 2 * E_LEN;
    ACHECK(nodus_ss_app_row_offer(a, &s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_REJECT, "S below 3E -> REJECT (%d)", res);
    s = t.s; s.height = E_LEN;
    ACHECK(nodus_ss_app_row_offer(a, &s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_REJECT, "S not above the local height -> REJECT (%d)", res);
    s = t.s; s.trusted_app_hash_len = 0;
    ACHECK(nodus_ss_app_row_offer(a, &s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_REJECT, "no trusted app hash -> REJECT (%d)", res);
    {
        uint8_t bad[64];
        memcpy(bad, t.hash, 64); bad[0] ^= 1;
        s = t.s; s.hash = bad;
        ACHECK(nodus_ss_app_row_offer(a, &s, &res) == CMT_OK &&
               res == CMT_SS_OFFER_REJECT_SENDER,
               "hash != SHA3-512(metadata) -> REJECT_SENDER (%d)", res);
        s = t.s; s.metadata_len -= 1;
        ACHECK(nodus_ss_app_row_offer(a, &s, &res) == CMT_OK &&
               res == CMT_SS_OFFER_REJECT_SENDER,
               "metadata of the wrong length -> REJECT_SENDER (%d)", res);
    }
    ACHECK(g_open == 0, "no restore database was opened by any refusal (%d)", g_open);

    /* ── INFO before a restore ────────────────────────────────────────── */
    {
        cmt_ss_info_t in;
        ACHECK(nodus_ss_app_row_info(a, &in) == CMT_OK &&
               in.last_block_height == 0 && in.last_block_app_hash_len == 0,
               "Info before a restore: height 0, no hash");
    }

    /* ── ACCEPT, then a chunk whose hash is not in the metadata ───────── */
    ACHECK(nodus_ss_app_row_offer(a, &t.s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_ACCEPT, "a good advertisement is accepted (%d)", res);
    ACHECK(g_open == 1, "exactly one restore database opened (%d)", g_open);
    {
        cmt_ss_apply_resp_t r;
        uint8_t bogus[64];
        memset(bogus, 0xEE, 64);
        ACHECK(nodus_ss_app_row_apply(a, 0, bogus, 64, "peerBAD", &r) == CMT_OK &&
               r.result == CMT_SS_APPLY_RETRY && r.n_refetch == 1 &&
               r.refetch_chunks[0] == 0 && r.n_reject_senders == 1 &&
               has(&r, "peerBAD"),
               "a chunk off the metadata: RETRY, refetch [0], reject only its sender");
        /* the right bytes, but not a snapshot stream: chunk 0 and 1 are
         * consumed by the decoder, chunk 0 already breaks the grammar */
        ACHECK(nodus_ss_app_row_apply(a, 0, t.chunk[0], t.len[0], "peerA", &r)
               == CMT_OK && r.result == CMT_SS_APPLY_REJECT_SNAPSHOT &&
               has(&r, "peerA"),
               "invalid content: REJECT_SNAPSHOT and the sender rejected "
               "(result %d, %zu senders)", r.result, r.n_reject_senders);
        ACHECK(g_close == 1, "the restore database was closed (%d)", g_close);
    }

    /* ── the failed-work bound: attempts ──────────────────────────────── */
    ACHECK(nodus_ss_app_row_offer(a, &t.s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_ACCEPT, "second attempt accepted");
    ACHECK(nodus_ss_app_row_offer(a, &t.s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_ACCEPT, "third attempt accepted (a new offer "
           "supersedes the open one)");
    ACHECK(nodus_ss_app_row_offer(a, &t.s, &res) == CMT_OK &&
           res == CMT_SS_OFFER_ABORT,
           "the fourth offer is ABORT: the join stops (%d)", res);
    {
        unsigned att = 0; uint64_t by = 0;
        nodus_ss_app_work(a, &att, &by);
        ACHECK(att == 3, "three restores attempted (%u)", att);
    }
    nodus_ss_app_free(a);
    snap_free(&t, 3);

    /* ── the failed-work bound: bytes ─────────────────────────────────── */
    {
        nodus_ss_app_cfg_t cb = cfg_base(dir);
        cb.max_download_bytes = 100;
        nodus_ss_app_t *b = nodus_ss_app_new(&cb);
        snap_t u;
        ACHECK(b && snap_make(&u, S, 2, 0x30) == 0, "second adapter");
        if (b) {
            ACHECK(nodus_ss_app_row_offer(b, &u.s, &res) == CMT_OK &&
                   res == CMT_SS_OFFER_ACCEPT, "accepted");
            cmt_ss_apply_resp_t r;
            ACHECK(nodus_ss_app_row_apply(b, 0, u.chunk[0], u.len[0], "p1", &r)
                   == CMT_OK && r.result == CMT_SS_APPLY_REJECT_SNAPSHOT,
                   "64 bytes: under the bound, content refused");
            ACHECK(nodus_ss_app_row_offer(b, &u.s, &res) == CMT_OK &&
                   res == CMT_SS_OFFER_ACCEPT, "re-offered");
            ACHECK(nodus_ss_app_row_apply(b, 0, u.chunk[0], u.len[0], "p2", &r)
                   == CMT_OK && r.result == CMT_SS_APPLY_ABORT,
                   "128 bytes downloaded > 100: ABORT (result %d)", r.result);
            nodus_ss_app_free(b);
            snap_free(&u, 2);
        }
    }

    /* ── the storage-class re-check (plan §5.4.2, step h) ─────────────── */
    {
        fixture_t D;
        char det[200] = { 0 };
        ACHECK(fresh_schema(&D, "stc") == 0, "schema-only database");
        ACHECK(nodus_ss_restore_storage_check(D.w, det, sizeof(det)) == NSR_OK,
               "an empty restore database passes (%s)", det);
        /* the schema's own CHECKs would refuse these rows: switch them off
         * on this scratch connection to plant what a forged restore could
         * leave (same bytes, wrong storage class / wrong length) */
        ACHECK(sqlite3_exec(D.w->db, "PRAGMA ignore_check_constraints = ON",
                            NULL, NULL, NULL) == SQLITE_OK, "pragma");
        ACHECK(sqlite3_exec(D.w->db, "INSERT INTO v2_evidence_committed "
               "(hash, height) VALUES ('abcdefghabcdefghabcdefghabcdefgh"
               "abcdefghabcdefghabcdefghabcdefgh', 7)", NULL, NULL, NULL)
               == SQLITE_OK, "plant a TEXT-tagged hash of 64 bytes");
        int r = nodus_ss_restore_storage_check(D.w, det, sizeof(det));
        ACHECK(r == NSR_STORAGE_CLASS && strstr(det, "v2_evidence_committed.hash"),
               "a TEXT-tagged 64-byte hash is refused by reason (%s: %s)",
               nsr_err_name(r), det);
        ACHECK(sqlite3_exec(D.w->db, "DELETE FROM v2_evidence_committed", NULL,
                            NULL, NULL) == SQLITE_OK &&
               sqlite3_exec(D.w->db, "INSERT INTO v2_evidence_committed "
               "(hash, height) VALUES (zeroblob(63), 7)", NULL, NULL, NULL)
               == SQLITE_OK, "plant a 63-byte BLOB hash");
        r = nodus_ss_restore_storage_check(D.w, det, sizeof(det));
        ACHECK(r == NSR_STORAGE_CLASS && strstr(det, "v2_evidence_committed.hash"),
               "a 63-byte hash breaks its EXACT 64 bound (%s: %s)",
               nsr_err_name(r), det);
        ACHECK(sqlite3_exec(D.w->db, "DELETE FROM v2_evidence_committed", NULL,
                            NULL, NULL) == SQLITE_OK &&
               sqlite3_exec(D.w->db, "INSERT INTO v2_evidence_committed "
               "(hash, height) VALUES (zeroblob(64), 7)", NULL, NULL, NULL)
               == SQLITE_OK, "plant a good row");
        ACHECK(nodus_ss_restore_storage_check(D.w, det, sizeof(det)) == NSR_OK,
               "a conforming row passes (%s)", det);
        fx_close(&D);
    }

    /* ── POOLS: the note tree rebuilt from the rows, the nullifier log ─── */
    {
        fixture_t D;
        char det[200] = { 0 };
        ACHECK(fresh_schema(&D, "pls") == 0, "schema-only database");
        ACHECK(nodus_ss_pools_verify(D.w, det, sizeof(det)) == 0,
               "no pool: verified trivially (%s)", det);
        dna_pool_config_t cfg = {
            .domain_id = 1, .pool_id = 1, .config_version = 1,
            .tree_depth = 24, .history_limit = 720,
            .asset_ref_len = 64, .asset_ref = { 0 },
        };
        ACHECK(nodus_witness_v2_pool_create(D.w, &cfg, 0) == 0, "create pool");
        nodus_v2_pool_out_t outs[3];
        nodus_v2_pool_in_t ins[2];
        memset(outs, 0, sizeof(outs));
        memset(ins, 0, sizeof(ins));
        for (int i = 0; i < 3; i++) {                  /* canonical lanes */
            for (int l = 0; l < 4; l++) {
                uint64_t v = (uint64_t)(i * 4 + l + 1);
                for (int b = 7; b >= 0; b--) {
                    outs[i].commitment[l * 8 + b] = (uint8_t)(v & 0xff);
                    v >>= 8;
                }
            }
            outs[i].tx_index = 0;
            outs[i].output_slot = (uint16_t)i;
        }
        for (int i = 0; i < 2; i++) {
            memset(ins[i].nullifier, 0x40 + i, 32);
            ins[i].tx_index = 0;
            ins[i].input_slot = (uint16_t)i;
        }
        nodus_v2_pool_mut_t m;
        memset(&m, 0, sizeof(m));
        m.domain_id = 1; m.pool_id = 1;
        m.outs = outs; m.n_outs = 3;
        m.ins = ins; m.n_ins = 2;
        m.balance_add = 1000;
        ACHECK(sqlite3_exec(D.w->db, "BEGIN IMMEDIATE", NULL, NULL, NULL)
               == SQLITE_OK && nodus_witness_v2_pool_apply(D.w, &m, 5, NULL, NULL)
               == 0 && sqlite3_exec(D.w->db, "COMMIT", NULL, NULL, NULL)
               == SQLITE_OK, "apply a batch of 3 notes and 2 nullifiers");
        ACHECK(nodus_ss_pools_verify(D.w, det, sizeof(det)) == 0,
               "the honest pool verifies (%s)", det);
        /* a note commitment changed to another canonical value */
        ACHECK(sqlite3_exec(D.w->db, "UPDATE v2_pool_notes SET commitment = "
               "x'0000000000000009000000000000000A000000000000000B"
               "000000000000000C' WHERE position = 1", NULL, NULL, NULL)
               == SQLITE_OK, "tamper a note");
        int r = nodus_ss_pools_verify(D.w, det, sizeof(det));
        ACHECK(r == 1 && strstr(det, "note tree"),
               "a forged note: the rebuilt tree has another root (%d: %s)", r, det);
        ACHECK(sqlite3_exec(D.w->db, "UPDATE v2_pool_notes SET commitment = "
               "x'0000000000000005000000000000000600000000000000070000000000000008' "
               "WHERE position = 1", NULL, NULL, NULL) == SQLITE_OK,
               "restore the note");
        ACHECK(nodus_ss_pools_verify(D.w, det, sizeof(det)) == 0,
               "the restored note verifies again (%s)", det);
        /* a nullifier byte changed: the replayed log leaves nul_root */
        ACHECK(sqlite3_exec(D.w->db, "UPDATE v2_pool_nullifiers SET nullifier "
               "= zeroblob(32) WHERE position = 0", NULL, NULL, NULL)
               == SQLITE_OK, "tamper a nullifier");
        r = nodus_ss_pools_verify(D.w, det, sizeof(det));
        ACHECK(r == 1 && strstr(det, "nullifier"),
               "a forged nullifier: the replayed log differs (%d: %s)", r, det);
        /* an unexpected schema version must FAIL, not pass silently (the
         * startup check it delegates to skips versions it does not know) */
        ACHECK(sqlite3_exec(D.w->db, "UPDATE v2_pool_nullifiers SET nullifier "
               "= x'4040404040404040404040404040404040404040404040404040404040404040'"
               " WHERE position = 0", NULL, NULL, NULL) == SQLITE_OK,
               "restore the nullifier");
        ACHECK(nodus_ss_pools_verify(D.w, det, sizeof(det)) == 0, "verifies");
        ACHECK(sqlite3_exec(D.w->db, "PRAGMA user_version = 23", NULL, NULL,
                            NULL) == SQLITE_OK, "set an unknown version");
        r = nodus_ss_pools_verify(D.w, det, sizeof(det));
        ACHECK(r == -1 && strstr(det, "schema version 23"),
               "an unknown schema version fails closed (%d: %s)", r, det);
        fx_close(&D);
    }

    /* ── SERVE: a snapshot of the schema-only database, as files ──────── */
    {
        fixture_t D;
        ACHECK(fresh_schema(&D, "srv") == 0, "serving source database");
        const char *p = sqlite3_db_filename(D.w->db, "main");
        nss_enc_params_t P = { 0 };
        char sd[300];
        snprintf(sd, sizeof(sd), "%s/serve", dir);
        (void)mkdir(dir, 0700);                 /* the producer makes `sd` only */
        nodus_ss_snap_info_t i1, i2;
        memset(&i1, 0, sizeof(i1)); memset(&i2, 0, sizeof(i2));
        ACHECK(nodus_ss_produce(p, sd, 3 * E_LEN, 4096, &P, NULL, &i1) == 0 &&
               nodus_ss_produce(p, sd, 4 * E_LEN, 4096, &P, NULL, &i2) == 0,
               "two snapshots on disk");
        nodus_ss_app_cfg_t cs = cfg_base(sd);
        nodus_ss_app_t *sv = nodus_ss_app_new(&cs);
        const cmt_ss_snapshot_t *lst = NULL;
        size_t nl = 0;
        ACHECK(sv && nodus_ss_app_row_list(sv, &lst, &nl) == CMT_OK && nl == 2 &&
               lst[0].height == 4 * E_LEN && lst[1].height == 3 * E_LEN &&
               lst[0].chunks == i2.chunks && lst[0].hash_len == 64 &&
               memcmp(lst[0].hash, i2.hash, 64) == 0 &&
               lst[0].metadata_len == i2.metadata_len,
               "list: newest first, hash and metadata of the file (%zu)", nl);
        const uint8_t *ck = NULL; size_t cl = 0; bool fnd = false;
        ACHECK(sv && nodus_ss_app_row_load_chunk(sv, 4 * E_LEN, 1, 0, &ck, &cl,
                                                 &fnd) == CMT_OK && fnd && cl > 0,
               "chunk 0 of the newest snapshot is served");
        if (fnd) {
            uint8_t h[64];
            qgp_sha3_512(ck, cl, h);
            ACHECK(memcmp(h, i2.metadata + 4, 64) == 0,
                   "the served chunk hashes to the metadata entry");
        }
        ACHECK(sv && nodus_ss_app_row_load_chunk(sv, 5 * E_LEN, 1, 0, &ck, &cl,
                                                 &fnd) == CMT_OK && !fnd,
               "an unknown height is the nil chunk");
        ACHECK(sv && nodus_ss_app_row_load_chunk(sv, 4 * E_LEN, 2, 0, &ck, &cl,
                                                 &fnd) == CMT_OK && !fnd,
               "format 2 is the nil chunk");
        ACHECK(sv && nodus_ss_app_row_load_chunk(sv, 4 * E_LEN, 1, 9999, &ck,
                                                 &cl, &fnd) == CMT_OK && !fnd,
               "a chunk index past the end is the nil chunk");
        nodus_ss_app_free(sv);
        free(i1.metadata); free(i2.metadata);
        fx_close(&D);
        char cmd[400];
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
        if (system(cmd) != 0) { /* leftover reported by ls */ }
    }
}

/* PART 2 ------------------------------------------------------------------ */

typedef struct { uint8_t *p[512]; size_t l[512]; uint32_t n; } chunks_t;
static int chunks_cb(void *ud, uint32_t index, const uint8_t *data, size_t len,
                     const uint8_t hash[64]) {
    chunks_t *c = ud;
    (void)hash;
    if (index >= 512) return -1;
    c->p[index] = malloc(len);
    if (!c->p[index]) return -1;
    memcpy(c->p[index], data, len);
    c->l[index] = len;
    c->n = index + 1;
    return 0;
}

static void part2(void) {
    fixture_t A;
    uint64_t divh = 0, iv = 0;
    const uint64_t S = 22 * E_LEN;
    g_aroot = calloc(LAST_H + 2, 64);
    if (!g_aroot || fx_open(&A, "appc") != 0) { ap_bad++; return; }
    if (nodus_witness_v2_payout_interval(A.w, &iv) != 0 || iv == 0) { ap_bad++; return; }
    if (run(&A, NULL, H_MUT, S, iv * E_LEN, &divh) != 0) {
        fprintf(stderr, "T-SSAPP FAIL: the chain did not reach S\n");
        ap_bad++;
        return;
    }
    uint8_t root_s[64];
    ACHECK(nodus_witness_v2_committed_global_root(A.w, root_s) == 0, "root at S");
    buf_t st = { 0 };
    {
        sqlite3 *d = ro_open(&A);
        nss_enc_params_t P = { 0 };
        ACHECK(d && stream_of(d, &P, &st) == 0, "encode at S");
        if (d) sqlite3_close(d);
    }
    chunks_t ck;
    memset(&ck, 0, sizeof(ck));
    nss_chunker_t *ch = nss_chunker_new(1u << 20, chunks_cb, &ck);
    ACHECK(ch && nss_chunker_write(ch, st.p, st.n) == 0 &&
           nss_chunker_finish(ch) == 0, "chunker");
    uint8_t *meta = NULL; size_t mlen = 0; uint8_t shash[64];
    ACHECK(nss_chunker_metadata(ch, &meta, &mlen) == 0 &&
           nss_chunker_snapshot_hash(ch, shash) == 0, "metadata");

    for (int pass = 0; pass < 2; pass++) {
        nodus_ss_app_cfg_t c = cfg_base(NULL);
        c.limits.pending_len_cap = LIM.pending_len_cap;
        nodus_ss_app_t *a = nodus_ss_app_new(&c);
        cmt_ss_snapshot_t s;
        cmt_ss_snapshot_init(&s);
        s.height = S; s.format = 1; s.chunks = ck.n;
        s.hash = shash; s.hash_len = 64;
        s.metadata = meta; s.metadata_len = mlen;
        memcpy(s.trusted_app_hash, root_s, 64);
        if (pass == 1) s.trusted_app_hash[0] ^= 0x01;   /* the wrong AppHash */
        s.trusted_app_hash_len = 64;
        int res = -1;
        int closed_before = g_close;
        ACHECK(a && nodus_ss_app_row_offer(a, &s, &res) == CMT_OK &&
               res == CMT_SS_OFFER_ACCEPT, "offer (pass %d)", pass);
        int last = -1;
        for (uint32_t i = 0; i < ck.n && a; i++) {
            cmt_ss_apply_resp_t r;
            ACHECK(nodus_ss_app_row_apply(a, i, ck.p[i], ck.l[i], "peerX", &r)
                   == CMT_OK, "apply %u", (unsigned)i);
            last = r.result;
            if (i + 1 < ck.n)
                ACHECK(r.result == CMT_SS_APPLY_ACCEPT,
                       "chunk %u of %u accepted (pass %d, result %d)",
                       (unsigned)i, (unsigned)ck.n, pass, r.result);
            else if (pass == 0)
                ACHECK(r.result == CMT_SS_APPLY_ACCEPT,
                       "the last chunk completes the restore (result %d)", r.result);
            else
                ACHECK(r.result == CMT_SS_APPLY_REJECT_SNAPSHOT &&
                       has(&r, "peerX"),
                       "wrong trusted AppHash: REJECT_SNAPSHOT + the sender "
                       "(result %d)", r.result);
        }
        cmt_ss_info_t in;
        ACHECK(a && nodus_ss_app_row_info(a, &in) == CMT_OK, "info");
        if (pass == 0) {
            ACHECK(in.last_block_height == (int64_t)S &&
                   in.last_block_app_hash_len == 64 &&
                   memcmp(in.last_block_app_hash, root_s, 64) == 0 &&
                   in.app_version == 0,
                   "Info = (S, the composed GLOBAL root == the chain's root)");
            nodus_ss_app_result_t out;
            ACHECK(nodus_ss_app_take_result(a, &out) == 0 && out.R == g_R.w &&
                   out.S == S && memcmp(out.app_hash, root_s, 64) == 0 &&
                   memcmp(out.snapshot_hash, shash, 64) == 0,
                   "the restore database is handed out");
            ACHECK(g_close == closed_before,
                   "the adapter did not close the restored database");
            nodus_ss_app_free(a);
            fx_close(&g_R);                       /* the caller's now */
        } else {
            ACHECK(in.last_block_height == 0 && in.last_block_app_hash_len == 0,
                   "after the rejection Info answers no height");
            ACHECK(g_close == closed_before + 1,
                   "the rejected restore database was closed");
            nodus_ss_app_free(a);
        }
        (void)last;
    }
    for (uint32_t i = 0; i < ck.n; i++) free(ck.p[i]);
    free(meta);
    nss_chunker_free(ch);
    free(st.p);
    fx_close(&A);
    free(g_aroot);
}

int main(void) {
    if (E_LEN < 8 || keys_make() != 0) { fprintf(stderr, "setup\n"); return 1; }
    part1();
    printf("T-SSAPP: part 1 %s (E = %llu)\n", ap_bad ? "FAILED" : "ok",
           (unsigned long long)E_LEN);
    part2();
    if (ap_bad) { fprintf(stderr, "T-SSAPP: %d failure(s)\n", ap_bad); return 1; }
    printf("T-SSAPP: PASS\n");
    return 0;
}
