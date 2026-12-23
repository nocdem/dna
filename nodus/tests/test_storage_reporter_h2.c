/**
 * @file nodus/tests/test_storage_reporter_h2.c
 * @brief T6 of the light storage node plan (package 3): the reporter sends no
 *        probe before H + 2, and the lists of the storage functions are sized
 *        by the data (defects D-3, D-4, D-8).
 *
 * Plan docs/plans/approved/2026-12-23-light-storage-node.md §5.11 item 1, §9
 * (D-3, D-4, D-8), §10 row T6; operator 2026-10-21 (K29 Q1 "Witness'lar H+2'yi
 * beklesin", Q4 "Olmaz bu").
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  A. nodus_stprobe_probe_due, the predicate the reporter's probes_due asks
 *     for every target: for E = 720 and E = 15 (the functions take E as an
 *     argument, so both run in one binary) and n = 5, 8 and 1024 targets, for
 *     EVERY target j (the rotated order of the reporter included, (i + seat) %
 *     n, which puts a different target on the slot H): no probe is due at the
 *     tips H, H + 1 whatever the slot; the target whose slot is H (or
 *     H + 1) becomes due exactly at tip H + 2; a target whose slot is above
 *     H + 2 becomes due exactly at its slot (the last slots are unchanged), not
 *     a block earlier, not later; and an H near the top of the u64 range is
 *     never due (no wrap).
 *  B. The slot arithmetic with 1024 targets (D-8): the last target's slot is
 *     H + floor(1023 x floor(3E/4) / 1024), slots never decrease with j and the
 *     product does not wrap.
 *  C. D-4: a database with ONE member and 5000 segments (above the old cap of
 *     4096). nodus_witness_stprobe_eligible_alloc and
 *     nodus_witness_sthold_must_hold_alloc return the full list of 5000, equal
 *     to what the unsized functions give with a buffer of 8192 entries
 *     (nodus_witness_storage_eligible_segments / _sthold_must_hold); the list is
 *     strictly ascending; nodus_stprobe_samples accepts it (B = 5000 x P) and
 *     its sampled heights lie inside the segments listed; must_hold with a
 *     buffer of 3 answers -1 and says 5000 in *n_out (the contract of the
 *     two-call sizing). The fixture asserts n > 4096 itself: a fixture that
 *     yields fewer fails and does not pass falsely.
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  E = 720 and 15 for A and B (pure); C runs at the build's
 *  DNAC_EPOCH_LENGTH (sets at 3E, 4E, 5E; the query boundary is 5E).
 *  register_witness_test (NODUS_WITNESS_INTERNAL_API); no environment.
 *
 * ── LEFT BEHIND ─────────────────────────────────────────────────────────
 *  /tmp/test_storage_reporter_h2_XXXXXX, removed at exit.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  A "target with a late slot" is the plan's named false pass: the loop below
 *  tests EVERY j, so the early-slot targets that the rule is about are in it;
 *  the assertion that some target has slot == H is made and fails if none has.
 *  The one line that fails A: `tip >= H + NODUS_STPROBE_FIRST_PROBE_OFFSET` in
 *  nodus_stprobe_probe_due (change it to `tip >= H` and A fails at tip H).
 *  The one line that fails C: the cap in nodus_witness_stprobe_eligible_alloc
 *  (a fixed buffer of 4096 fails at n = 5000).
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_storage_holder.h"
#include "witness/nodus_witness_storage_probe.h"
#include "witness/nodus_witness_storage_reporter.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_storage.h"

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

static int g_checks = 0;
static char g_ctx[96] = "(setup)";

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

static void rmrf(const char *path) {
    DIR *d = opendir(path);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            char c[512];
            struct stat st;
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(c, sizeof(c), "%s/%s", path, e->d_name);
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

static int sqlx(const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(g_w->db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s [%s]\n", err ? err : "?", sql);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

/* ── A and B: the pure predicate and the slot arithmetic ────────────── */

static int run_due(uint64_t E, size_t n) {
    const uint64_t H = 5 * E;
    int saw_h_slot = 0;
    for (size_t j = 0; j < n; j++) {
        const uint64_t slot = nodus_stprobe_slot_height(H, E, j, n);
        CHECK(slot >= H && slot <= H + E, "a slot lies inside the epoch");
        if (slot == H) saw_h_slot = 1;
        CHECK(!nodus_stprobe_probe_due(H, slot, H), "no probe at tip H");
        CHECK(!nodus_stprobe_probe_due(H, slot, H + 1), "no probe at tip H + 1");
        CHECK(!nodus_stprobe_probe_due(H, slot, H - 1), "no probe before H");
        if (slot <= H + 2) {
            CHECK(nodus_stprobe_probe_due(H, slot, H + 2),
                  "an early slot is due at H + 2");
        } else {
            CHECK(!nodus_stprobe_probe_due(H, slot, slot - 1) &&
                  nodus_stprobe_probe_due(H, slot, slot),
                  "a later slot is due at its own slot, unchanged");
        }
        CHECK(nodus_stprobe_probe_due(H, slot, H + E),
              "every target is due by the end of the epoch");
    }
    CHECK(saw_h_slot, "some target has its slot at H (else this test proves nothing)");
    return 0;
}

int main(void) {
    snprintf(g_ctx, sizeof(g_ctx), "A due");
    {
        static const uint64_t Es[2] = { 720, 15 };
        static const size_t ns[3] = { 5, 8, 1024 };
        for (int e = 0; e < 2; e++)
            for (int i = 0; i < 3; i++)
                if (run_due(Es[e], ns[i]) != 0) return 1;
        CHECK(!nodus_stprobe_probe_due(UINT64_MAX - 1, UINT64_MAX - 1, UINT64_MAX),
              "an H near the top of the range is never due, and does not wrap");
        CHECK(!nodus_stprobe_probe_due(UINT64_MAX, UINT64_MAX, UINT64_MAX),
              "H = UINT64_MAX is never due");
        /* the reporter rotates the order by its seat: every rotation has the
         * same set of slots, so every target is the slot-H one for some seat */
        const uint64_t H = 5 * 720;
        for (size_t seat = 0; seat < 8; seat++) {
            int h_slot = 0;
            for (size_t i = 0; i < 8; i++) {
                const uint64_t slot = nodus_stprobe_slot_height(H, 720, (i + seat) % 8, 8);
                if (slot == H) {
                    h_slot = 1;
                    CHECK(!nodus_stprobe_probe_due(H, slot, H + 1) &&
                          nodus_stprobe_probe_due(H, slot, H + 2),
                          "the rotated slot-H target waits for H + 2");
                }
            }
            CHECK(h_slot, "a seat has a slot-H target");
        }
    }
    /* A2: the SENDING PATH, not only the predicate: the reporter's own pass
     * (probes_due_with, the function the tick runs) over targets whose slots
     * are H, H + 1, H + 2 and H + 8, at the committed tips H, H + 1, H + 2,
     * H + 7, H + 8. Break: change probes_due_with to test only `slot <= tip`
     * (the old rule): it then sends at tip H. */
    snprintf(g_ctx, sizeof(g_ctx), "A2 sending pass");
    {
        const uint64_t H = 5 * 720;
        const uint64_t slots[4] = { H, H + 1, H + 2, H + 8 };
        static const struct { uint64_t dt; size_t want; uint8_t who[4]; } T[] = {
            { 0, 0, { 0, 0, 0, 0 } },       /* tip H: nothing, whatever the slot */
            { 1, 0, { 0, 0, 0, 0 } },       /* tip H + 1: nothing */
            { 2, 3, { 1, 1, 1, 0 } },       /* tip H + 2: the three early slots */
            { 7, 3, { 1, 1, 1, 0 } },       /* the last slot waits for its own */
            { 8, 4, { 1, 1, 1, 1 } },       /* and leaves at it */
        };
        for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
            uint8_t sent[4] = { 9, 9, 9, 9 };
            size_t n = nodus_witness_stprobe_test_sending_pass(H, slots, 4, H + T[i].dt, sent);
            CHECK(n == T[i].want, "the number of probes the pass sends");
            for (size_t j = 0; j < 4; j++)
                CHECK(sent[j] == T[i].who[j], "which targets leave");
        }
    }
    snprintf(g_ctx, sizeof(g_ctx), "B slots");
    {
        const uint64_t E = 720, H = 5 * E, span = (E / 4) * 3;
        uint64_t prev = 0;
        CHECK(nodus_stprobe_slot_height(H, E, 1023, 1024) ==
              H + (1023 * span) / 1024, "the last of 1024 targets");
        for (size_t j = 0; j < 1024; j++) {
            const uint64_t s = nodus_stprobe_slot_height(H, E, j, 1024);
            CHECK(s >= prev, "slots never decrease with j");
            prev = s;
        }
    }

    /* ── C: lists sized by the data ───────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "C setup");
    {
        const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
        static uint8_t pk[DNAC_PUBKEY_SIZE];
        uint8_t fp[64];
        g_w = calloc(1, sizeof(*g_w));
        CHECK(g_w != NULL, "alloc");
        snprintf(g_dir, sizeof(g_dir), "/tmp/test_storage_reporter_h2_XXXXXX");
        CHECK(mkdtemp(g_dir) != NULL, "tmpdir");
        snprintf(g_w->data_path, sizeof(g_w->data_path), "%s", g_dir);
        uint8_t c16[16];
        memset(c16, 0x47, sizeof(c16));
        CHECK(nodus_witness_create_chain_db(g_w, c16) == 0 &&
              nodus_witness_db_migrate_v2s20(g_w) == 0, "fixture database");
        for (size_t j = 0; j < sizeof(pk); j++) pk[j] = (uint8_t)(j * 5u + 3u);
        CHECK(qgp_sha3_512(pk, sizeof(pk), fp) == 0, "fp");

        /* the sets 3E, 4E, 5E, each with this one member */
        for (uint64_t k = 3; k <= 5; k++) {
            uint8_t sh[64];
            sqlite3_stmt *st = NULL;
            CHECK(dna_v2_storage_set_hash(k * E, (const uint8_t (*)[64])fp, 1, sh) == 0,
                  "set hash");
            CHECK(sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_sets "
                  "(epoch_start, set_hash, member_count) VALUES (?1, ?2, 1)",
                  -1, &st, NULL) == SQLITE_OK, "prepare");
            sqlite3_bind_int64(st, 1, (sqlite3_int64)(k * E));
            sqlite3_bind_blob(st, 2, sh, 64, SQLITE_STATIC);
            CHECK(sqlite3_step(st) == SQLITE_DONE, "set row");
            sqlite3_finalize(st);
            CHECK(sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_set_members "
                  "(epoch_start, node_fp, fail_streak, grace_until) VALUES "
                  "(?1, ?2, 0, 0)", -1, &st, NULL) == SQLITE_OK, "prepare");
            sqlite3_bind_int64(st, 1, (sqlite3_int64)(k * E));
            sqlite3_bind_blob(st, 2, fp, 64, SQLITE_STATIC);
            CHECK(sqlite3_step(st) == SQLITE_DONE, "member row");
            sqlite3_finalize(st);
        }
        /* 5000 segments, published at 2E: every one is held by the one member */
        CHECK(sqlx("BEGIN") == 0, "begin");
        {
            sqlite3_stmt *st = NULL;
            CHECK(sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_segments "
                  "(k, root, published_height) VALUES (?1, ?2, ?3)", -1, &st,
                  NULL) == SQLITE_OK, "prepare");
            for (unsigned k = 1; k <= 5000; k++) {
                uint8_t pre[8] = "h2-seg..", r[64];
                pre[6] = (uint8_t)(k >> 8); pre[7] = (uint8_t)k;
                CHECK(qgp_sha3_512(pre, sizeof(pre), r) == 0, "root");
                sqlite3_reset(st);
                sqlite3_bind_int(st, 1, (int)k);
                sqlite3_bind_blob(st, 2, r, 64, SQLITE_STATIC);
                sqlite3_bind_int64(st, 3, (sqlite3_int64)(2 * E));
                CHECK(sqlite3_step(st) == SQLITE_DONE, "segment row");
            }
            sqlite3_finalize(st);
        }
        CHECK(sqlx("COMMIT") == 0, "commit");

        snprintf(g_ctx, sizeof(g_ctx), "C lists");
        const uint64_t H = 5 * E;
        static uint64_t big[8192], ref[8192];
        size_t nref = 0, nmh = 0;
        uint64_t *ks = NULL;
        size_t n = 0;
        CHECK(nodus_witness_storage_eligible_segments(g_w, H, fp, big, 8192, &nref) == 0,
              "the unsized function with a big buffer");
        CHECK(nref > 4096, "the fixture really goes above the old cap of 4096");
        CHECK(nodus_witness_stprobe_eligible_alloc(g_w, H, fp, &ks, &n) == 0 &&
              n == nref && memcmp(ks, big, n * sizeof(*ks)) == 0,
              "eligible_alloc gives the whole list, equal to the big-buffer one");
        for (size_t i = 1; i < n; i++)
            CHECK(ks[i - 1] < ks[i], "strictly ascending");
        {
            uint8_t nonce[DNA_V2_STORAGE_NONCE_LEN], x[DNA_V2_STORAGE_SAMPLES][64];
            uint64_t h[DNA_V2_STORAGE_SAMPLES];
            memset(nonce, 0x77, sizeof(nonce));
            CHECK(nodus_stprobe_samples(nonce, fp, ks, n, x, h) == 0,
                  "a list above 4096 is sampled");
            for (unsigned i = 0; i < DNA_V2_STORAGE_SAMPLES; i++) {
                const uint64_t seg = (h[i] - 1) / DNA_V2_SEGMENT_BLOCKS + 1;
                CHECK(seg >= 1 && seg <= 5000, "a sampled height lies in a listed segment");
            }
        }
        free(ks);
        ks = NULL;
        CHECK(nodus_witness_sthold_must_hold(g_w, H, fp, big, 3, &nmh) == -1 &&
              nmh > 4096, "a buffer too small: -1 and the full count");
        CHECK(nodus_witness_sthold_must_hold(g_w, H, fp, ref, 8192, &nmh) == 0,
              "must_hold with a big buffer");
        CHECK(nodus_witness_sthold_must_hold_alloc(g_w, H, fp, &ks, &n) == 0 &&
              n == nmh && memcmp(ks, ref, n * sizeof(*ks)) == 0,
              "must_hold_alloc gives the whole list, equal to the big-buffer one");
        free(ks);
        /* a boundary with no set: "no set" (1), nothing allocated */
        ks = (uint64_t *)1;
        CHECK(nodus_witness_sthold_must_hold_alloc(g_w, 9 * E, fp, &ks, &n) == 1 &&
              ks == NULL && n == 0, "no storage set: 1 and an empty answer");
    }

    sqlite3_close(g_w->db);
    free(g_w);
    rmrf(g_dir);
    printf("test_storage_reporter_h2: %d checks passed\n", g_checks);
    return 0;
}
