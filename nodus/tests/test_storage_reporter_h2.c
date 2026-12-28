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
 *  D. Storage-offline rule, package 4 (the presence question): over the
 *     database of C plus a set(6E) of two members (counters 0 and 30, the
 *     second with no assignment rows): nodus_witness_storage_epoch_rule is
 *     the OLD rule at 6E while generation 6 is in force but NO row of 28
 *     exists (no presence question for any counter: nothing changes), the OLD
 *     rule at 5E although a row of 28 is in effect there (generation 6
 *     starts at 6E), L = 24 and the new rule at 6E, the old rule for a voted
 *     2 and 73 and the new rule at L = 3 for a voted 3; the member with no
 *     files has an EMPTY hold list read without a fault
 *     (nodus_witness_stprobe_eligible_alloc, the list the serving side
 *     answers over) and nodus_storage_presence_question says PRESENCE for it
 *     at its frozen counter 30 and at 24 but not at 23, and never under the
 *     old rule; the member of C, which has a hold list, is never a presence
 *     question whatever its counter. The composition of these three calls
 *     is epoch_open of the reporter (it needs the node's identity and a
 *     validator snapshot, so the harness runs it; this unit runs each part
 *     on real rows).
 *  E. The reporter's own judgment of one answer, by kind, through
 *     nodus_witness_stprobe_test_judge (the answer goes through
 *     nodus_witness_stprobe_on_msg, the entry a live answer takes, then the
 *     dial evidence is closed and the bit made by report_bits): a FILES
 *     question answered with code 9 is bit 0 (a member that holds files
 *     cannot buy a bit); a PRESENCE question answered with code 9 in time
 *     from the registered key is bit 1; from another key, with another
 *     code, late, or to another request it is bit 0; with the closed-port
 *     rule on (`required`) it is bit 0 without the validator's own dial in
 *     the epoch, bit 1 with it and bit 0 again when the member's record
 *     changed after the dial; a FILES question stays bit 0 with the dial.
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  E = 720 and 15 for A and B (pure); C and D run at the build's
 *  DNAC_EPOCH_LENGTH (sets at 3E, 4E, 5E and 6E; the query boundary is 5E;
 *  rows of settings 24 and 28 at 5E..9E).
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
 *  D: an empty hold list also comes from a member that is not in the set;
 *  the test reads set(6E) back and requires both members and both counters
 *  before it asks, and requires the member of C to have a list of more than
 *  4096 segments in the same database. The rule is read at the heights where
 *  rows start, one block earlier is not read (the node-side reader at B - 1
 *  is test_storage_hrw's).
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

/* a chain_config_history row (the shape the node's own reader reads) */
static int cc_row(unsigned param, uint64_t value, uint64_t effective,
                  uint64_t nonce) {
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
    return rc == SQLITE_DONE ? 0 : -1;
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

    /* ── D: what the reporter reads to decide the presence question ──────
     * Package 4 of the storage-offline rule. Over the real database of C
     * (sets 3E..5E, one member, 5000 segments) a set(6E) with two members:
     * `fp` (counter 0) and `fz` (counter 30, no assignment rows, so an
     * empty hold list at 6E). The reporter's decision when it opens epoch
     * H is the composition of three calls, each run here on the real rows:
     * nodus_witness_storage_epoch_rule (the rule at H, generation-gated),
     * nodus_witness_stprobe_eligible_alloc (the hold list, the very
     * function the serving side's answer uses) and the pure
     * nodus_storage_presence_question with the counter FROZEN in set(H).
     * The composition itself sits in epoch_open (it needs an identity and
     * a validator snapshot): the harness runs it, not this unit. */
    snprintf(g_ctx, sizeof(g_ctx), "D presence question");
    {
        const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
        static uint8_t pk[DNAC_PUBKEY_SIZE];
        uint8_t fps[2][64];
        nodus_storage_rule_t r5, r6;
        nodus_storage_set_t *set = calloc(1, sizeof(*set));
        CHECK(set != NULL, "alloc");
        for (size_t j = 0; j < sizeof(pk); j++) pk[j] = (uint8_t)(j * 5u + 3u);
        CHECK(qgp_sha3_512(pk, sizeof(pk), fps[0]) == 0, "fp");
        for (size_t j = 0; j < sizeof(pk); j++) pk[j] = (uint8_t)(j * 7u + 11u);
        CHECK(qgp_sha3_512(pk, sizeof(pk), fps[1]) == 0, "fz");
        const uint8_t *fp = fps[0], *fz = fps[1];
        {   /* set(6E) = {fp, fz}, rows in ascending fingerprint order */
            const int fp_first = memcmp(fps[0], fps[1], 64) < 0;
            uint8_t sorted[2][64];
            uint8_t sh[64];
            sqlite3_stmt *st = NULL;
            if (fp_first) {
                memcpy(sorted[0], fps[0], 64);
                memcpy(sorted[1], fps[1], 64);
            } else {
                memcpy(sorted[0], fps[1], 64);
                memcpy(sorted[1], fps[0], 64);
            }
            CHECK(dna_v2_storage_set_hash(6 * E, (const uint8_t (*)[64])sorted,
                                          2, sh) == 0, "set hash");
            CHECK(sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_sets "
                  "(epoch_start, set_hash, member_count) VALUES (?1, ?2, 2)",
                  -1, &st, NULL) == SQLITE_OK, "prepare");
            sqlite3_bind_int64(st, 1, (sqlite3_int64)(6 * E));
            sqlite3_bind_blob(st, 2, sh, 64, SQLITE_STATIC);
            CHECK(sqlite3_step(st) == SQLITE_DONE, "set row");
            sqlite3_finalize(st);
            for (int m = 0; m < 2; m++) {
                const int is_fz = memcmp(sorted[m], fz, 64) == 0;
                CHECK(sqlite3_prepare_v2(g_w->db, "INSERT INTO "
                      "v2_storage_set_members (epoch_start, node_fp, "
                      "fail_streak, grace_until) VALUES (?1, ?2, ?3, 0)", -1,
                      &st, NULL) == SQLITE_OK, "prepare");
                sqlite3_bind_int64(st, 1, (sqlite3_int64)(6 * E));
                sqlite3_bind_blob(st, 2, sorted[m], 64, SQLITE_STATIC);
                sqlite3_bind_int(st, 3, is_fz ? 30 : 0);
                CHECK(sqlite3_step(st) == SQLITE_DONE, "member row");
                sqlite3_finalize(st);
            }
        }
        /* a chain WITHOUT a row of setting 28, generation 6 in force: the
         * old rule, no presence question for any counter (nothing changes) */
        {
            nodus_storage_rule_t r0;
            CHECK(cc_row(DNAC_CFG_RULESET_GEN_TRIE, 1, 6 * E, 11) == 0 &&
                  nodus_witness_storage_epoch_rule(g_w, 6 * E, &r0) == 0 &&
                  r0.fail_limit == 3 && r0.paid_in_grace == 0 &&
                  nodus_storage_presence_question(&r0, 30, 0) == 0 &&
                  nodus_storage_presence_question(&r0, 3, 0) == 0,
                  "D0: generation 6 with NO row of 28: the old rule and no "
                  "presence question");
        }
        /* param 28 = 24 in effect from 5E, but generation 6 (param 24) only
         * from 6E: the epoch 5E still follows the old rule */
        CHECK(cc_row(DNAC_CFG_STORAGE_FAIL_LIMIT, 24, 5 * E, 10) == 0,
              "param 28 = 24 from 5E");
        CHECK(nodus_witness_storage_epoch_rule(g_w, 5 * E, &r5) == 0 &&
              r5.fail_limit == 3 && r5.paid_in_grace == 0,
              "D1: a row of 28 below generation 6 is the old rule");
        CHECK(nodus_witness_storage_epoch_rule(g_w, 6 * E, &r6) == 0 &&
              r6.fail_limit == 24 && r6.paid_in_grace == 1,
              "D2: generation 6 and the row: L = 24, the new rule");

        CHECK(nodus_witness_storage_set_get(g_w, 6 * E, set) == 0 &&
              set->count == 2, "set(6E) reads back with two members");
        uint32_t cnt_fp = UINT32_MAX, cnt_fz = UINT32_MAX;
        for (uint32_t i = 0; i < set->count; i++) {
            if (memcmp(set->fps[i], fp, 64) == 0) cnt_fp = set->fail_streak[i];
            if (memcmp(set->fps[i], fz, 64) == 0) cnt_fz = set->fail_streak[i];
        }
        CHECK(cnt_fp == 0 && cnt_fz == 30, "the frozen counters are 0 and 30");

        uint64_t *ks = (uint64_t *)1;
        size_t n = 99;
        CHECK(nodus_witness_stprobe_eligible_alloc(g_w, 6 * E, fz, &ks, &n) ==
              0 && n == 0 && ks == NULL,
              "D3: fz holds nothing at 6E: an empty hold list, read without "
              "a fault");
        CHECK(nodus_storage_presence_question(&r6, cnt_fz, n) == 1,
              "D3: counter 30 >= 24, empty list, new rule: PRESENCE");
        CHECK(nodus_storage_presence_question(&r6, 23, n) == 0 &&
              nodus_storage_presence_question(&r6, 24, n) == 1,
              "D3: the frozen counter 23 is not asked, 24 is");
        CHECK(nodus_storage_presence_question(&r5, cnt_fz, n) == 0,
              "D3: the same member under the old rule (epoch 5E): no "
              "question at all");
        ks = NULL;
        n = 0;
        CHECK(nodus_witness_stprobe_eligible_alloc(g_w, 5 * E, fp, &ks, &n) ==
              0 && n > 4096 && ks != NULL,
              "D4: a member with a hold list (the one of C) has a list");
        CHECK(nodus_storage_presence_question(&r5, 30, n) == 0 &&
              nodus_storage_presence_question(&r6, 30, n) == 0,
              "D4: a member WITH a hold list is a files question, never "
              "presence, whatever its counter");
        free(ks);

        /* values outside [3, 72] leave the new rule; a row of 3 is the new
         * rule at L = 3 */
        CHECK(cc_row(DNAC_CFG_STORAGE_FAIL_LIMIT, 2, 7 * E, 12) == 0 &&
              cc_row(DNAC_CFG_STORAGE_FAIL_LIMIT, 3, 8 * E, 13) == 0 &&
              cc_row(DNAC_CFG_STORAGE_FAIL_LIMIT, 73, 9 * E, 14) == 0,
              "rows 2 (7E), 3 (8E), 73 (9E)");
        nodus_storage_rule_t r7, r8, r9;
        CHECK(nodus_witness_storage_epoch_rule(g_w, 7 * E, &r7) == 0 &&
              r7.fail_limit == 3 && r7.paid_in_grace == 0,
              "D5: a voted 2 is the old rule");
        CHECK(nodus_witness_storage_epoch_rule(g_w, 8 * E, &r8) == 0 &&
              r8.fail_limit == 3 && r8.paid_in_grace == 1,
              "D5: a voted 3 is the NEW rule at L = 3");
        CHECK(nodus_witness_storage_epoch_rule(g_w, 9 * E, &r9) == 0 &&
              r9.fail_limit == 3 && r9.paid_in_grace == 0,
              "D5: a voted 73 is the old rule");
        CHECK(nodus_storage_presence_question(&r7, 30, 0) == 0 &&
              nodus_storage_presence_question(&r8, 3, 0) == 1 &&
              nodus_storage_presence_question(&r8, 2, 0) == 0 &&
              nodus_storage_presence_question(&r9, 30, 0) == 0,
              "D5: presence follows the rule: none under 2 and 73, at "
              "counter >= 3 under the row of 3");
        free(set);
    }

    /* ── E: the reporter's own judgment of an answer, by kind ─────────────
     * Package 4. nodus_witness_stprobe_test_judge puts one target of a kind
     * in "request sent" and hands the answer to nodus_witness_stprobe_on_msg
     * (the entry a live answer takes: key and rq match, deadline,
     * nodus_stprobe_answer_bit), then closes the dial evidence and makes the
     * bit with report_bits, `required` standing for NODUS_STPAY_REQUIRED
     * (the closed-port rule). */
    snprintf(g_ctx, sizeof(g_ctx), "E judgment");
    {
        const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
        const uint64_t H = 7 * E;
        static uint8_t pk[DNAC_PUBKEY_SIZE];
        uint8_t ta[64], tb[64], other[64], rq[64], rq2[64];
        uint8_t nine[NODUS_STPROBE_REFUSAL_LEN], ten[NODUS_STPROBE_REFUSAL_LEN];
        uint8_t nine_rq2[NODUS_STPROBE_REFUSAL_LEN];
        for (size_t j = 0; j < sizeof(pk); j++) pk[j] = (uint8_t)(j * 3u + 1u);
        CHECK(qgp_sha3_512(pk, sizeof(pk), ta) == 0, "target A");
        for (size_t j = 0; j < sizeof(pk); j++) pk[j] = (uint8_t)(j * 9u + 5u);
        CHECK(qgp_sha3_512(pk, sizeof(pk), tb) == 0, "target B");
        for (size_t j = 0; j < sizeof(pk); j++) pk[j] = (uint8_t)(j * 11u + 7u);
        CHECK(qgp_sha3_512(pk, sizeof(pk), other) == 0, "another key");
        for (size_t j = 0; j < 64; j++) {
            rq[j] = (uint8_t)(0x21 + j);
            rq2[j] = (uint8_t)(0x91 + j);
        }
        CHECK(nodus_stprobe_ans_refusal(rq, NODUS_STPROBE_REF_NO_BLOCKS,
                                        nine) == 0 &&
              nodus_stprobe_ans_refusal(rq, NODUS_STPROBE_REF_NOT_HELD,
                                        ten) == 0 &&
              nodus_stprobe_ans_refusal(rq2, NODUS_STPROBE_REF_NO_BLOCKS,
                                        nine_rq2) == 0, "answers");
        bool bit = true;
#define JUDGE(kind, tfp, sender, ans, budget, seq, req, want, what)          \
        do {                                                                   \
            bit = !(want);                                                     \
            CHECK(nodus_witness_stprobe_test_judge(g_w, H, (kind), (tfp),      \
                      (sender), rq, (ans), NODUS_STPROBE_REFUSAL_LEN,          \
                      (budget), (seq), (req), &bit) == 0 && bit == (want),     \
                  what);                                                       \
        } while (0)

        /* without the closed-port rule: the probe alone decides */
        JUDGE(NODUS_STPROBE_Q_FILES, ta, ta, nine, 10000, 0, false, false,
              "E1: a FILES question (the member holds files) answered with "
              "code 9: bit 0");
        JUDGE(NODUS_STPROBE_Q_PRESENCE, ta, ta, nine, 10000, 0, false, true,
              "E2: a PRESENCE question answered with code 9 in time from the "
              "registered key: bit 1");
        JUDGE(NODUS_STPROBE_Q_PRESENCE, ta, other, nine, 10000, 0, false,
              false, "E3: code 9 from ANOTHER key: bit 0");
        JUDGE(NODUS_STPROBE_Q_PRESENCE, ta, ta, ten, 10000, 0, false, false,
              "E4: a PRESENCE question answered with another code: bit 0");
        JUDGE(NODUS_STPROBE_Q_PRESENCE, ta, ta, nine, -1000, 0, false, false,
              "E5: code 9 past the deadline: bit 0");
        JUDGE(NODUS_STPROBE_Q_PRESENCE, ta, ta, nine_rq2, 10000, 0, false,
              false, "E6: code 9 answering another request: bit 0");
        /* the closed-port rule switched on: a positive bit needs the
         * validator's own acknowledged dial in the same epoch, for this bit
         * as for every other */
        JUDGE(NODUS_STPROBE_Q_PRESENCE, ta, ta, nine, 10000, 0, true, false,
              "E7: PRESENCE + code 9, dial required, no dial: bit 0");
        {
            static const uint8_t ip[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                            0xff, 0xff, 10, 0, 0, 7 };
            char peer[65];                  /* hex of fp[0..31] + NUL */
            static const char hexd[] = "0123456789abcdef";
            for (int i = 0; i < 32; i++) {
                peer[2 * i] = hexd[tb[i] >> 4];
                peer[2 * i + 1] = hexd[tb[i] & 0x0F];
            }
            peer[64] = '\0';
            nodus_witness_stprobe_on_member_check(g_w, peer, 0, true, H + 1,
                                                  H + 2, 7, ip, 4004);
        }
        JUDGE(NODUS_STPROBE_Q_PRESENCE, tb, tb, nine, 10000, 7, true, true,
              "E8: PRESENCE + code 9, dial required, dialed in the epoch: "
              "bit 1");
        JUDGE(NODUS_STPROBE_Q_PRESENCE, tb, tb, nine, 10000, 8, true, false,
              "E9: the same, but the member's record changed after the "
              "dial: bit 0");
        JUDGE(NODUS_STPROBE_Q_FILES, tb, tb, nine, 10000, 7, true, false,
              "E10: a FILES question answered with code 9 stays bit 0 even "
              "with a dial");
#undef JUDGE
        nodus_witness_stprobe_free(g_w);
    }

    sqlite3_close(g_w->db);
    free(g_w);
    rmrf(g_dir);
    printf("test_storage_reporter_h2: %d checks passed\n", g_checks);
    return 0;
}
