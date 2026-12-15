/**
 * @file nodus/tests/test_ss_config.c
 * @brief State sync SS-1: the nodus.json keys "snapshot_interval_epochs" and
 *        "snapshot_keep" through the real loader (nodus_node_config_load_
 *        storage, the same JSON pass nodus-server runs) - plan
 *        docs/plans/approved/2026-12-10-statesync.md §5.1 items 3, 7.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  No key: both settings 0 = snapshot production OFF. Both keys: used. One
 *  key: the other stays 0. A string, a fraction, a negative, a value over 32
 *  bits, a boolean or null makes the load fail (return 1, not -1 = start).
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  No compile flag besides NODUS_WITNESS_INTERNAL_API; no environment.
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_config_* directory, removed on exit.
 * ── HOW IT CAN FALSELY PASS ────────────────────────────────────────────
 *  If the loader refused every file the positive cases would fail first
 *  (return 1 instead of -1).
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "nodus_node_config.h"
#include "witness/nodus_witness.h"

static int g_bad;
#define CHECK(c, ...) do { if (!(c)) { g_bad++; \
    fprintf(stderr, "T-SSCONFIG FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

static int load(const char *path, const char *json, nodus_server_config_t *cfg) {
    char *argv[] = {"nodus-test", "-c", (char *)path, NULL};
    FILE *f = fopen(path, "wb");
    if (!f) return -99;
    fputs(json, f);
    fclose(f);
    memset(cfg, 0, sizeof(*cfg));
    optind = 1;
    return nodus_node_config_load_storage(3, argv, "Nodus Test", cfg);
}

int main(void) {
    char dir[128], path[160];
    snprintf(dir, sizeof(dir), "/tmp/test_ss_config_XXXXXX");
    if (!mkdtemp(dir)) return 1;
    snprintf(path, sizeof(path), "%s/nodus.json", dir);
    nodus_server_config_t cfg;

    CHECK(load(path, "{}", &cfg) == -1, "no keys loads");
    CHECK(cfg.witness.snapshot_interval_epochs == 0 &&
          cfg.witness.snapshot_keep == 0, "no keys: snapshot production OFF");
    CHECK(load(path, "{\"snapshot_interval_epochs\":4,\"snapshot_keep\":3}",
               &cfg) == -1, "both keys load");
    CHECK(cfg.witness.snapshot_interval_epochs == 4 &&
          cfg.witness.snapshot_keep == 3, "both keys are used");
    CHECK(load(path, "{\"snapshot_interval_epochs\":2}", &cfg) == -1,
          "one key loads");
    CHECK(cfg.witness.snapshot_interval_epochs == 2 &&
          cfg.witness.snapshot_keep == 0, "the other key stays 0");
    CHECK(load(path, "{\"snapshot_interval_epochs\":0}", &cfg) == -1 &&
          cfg.witness.snapshot_interval_epochs == 0, "0 = off");

    static const char *const bad[] = {
        "{\"snapshot_interval_epochs\":\"4\"}",
        "{\"snapshot_interval_epochs\":2.5}",
        "{\"snapshot_interval_epochs\":-1}",
        "{\"snapshot_interval_epochs\":4294967296}",
        "{\"snapshot_interval_epochs\":true}",
        "{\"snapshot_keep\":\"3\"}",
        "{\"snapshot_keep\":2.5}",
        "{\"snapshot_keep\":-1}",
        "{\"snapshot_keep\":4294967296}",
        "{\"snapshot_keep\":null}",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        int rc = load(path, bad[i], &cfg);
        if (rc != 1) fprintf(stderr, "accepted: %s (rc %d)\n", bad[i], rc);
        CHECK(rc == 1, "a malformed value makes the load fail");
    }
    /* the reactor settings: default OFF, booleans only */
    CHECK(load(path, "{}", &cfg) == -1 && !cfg.witness.state_sync_serve &&
          !cfg.witness.state_sync_join, "no keys: state sync serve / join OFF");
    CHECK(load(path, "{\"state_sync_serve\":true}", &cfg) == -1 &&
          cfg.witness.state_sync_serve && !cfg.witness.state_sync_join,
          "serve only");
    CHECK(load(path, "{\"state_sync_join\":true,\"state_sync_serve\":false}",
               &cfg) == -1 && !cfg.witness.state_sync_serve &&
          cfg.witness.state_sync_join, "join only");
    CHECK(load(path, "{\"state_sync_serve\":true,\"state_sync_join\":true}",
               &cfg) == -1 && cfg.witness.state_sync_serve &&
          cfg.witness.state_sync_join, "both");
    {
        static const char *const badb[] = {
            "{\"state_sync_serve\":1}", "{\"state_sync_serve\":\"true\"}",
            "{\"state_sync_join\":0}", "{\"state_sync_join\":null}",
        };
        for (size_t i = 0; i < sizeof(badb) / sizeof(badb[0]); i++) {
            int rc = load(path, badb[i], &cfg);
            if (rc != 1) fprintf(stderr, "accepted: %s (rc %d)\n", badb[i], rc);
            CHECK(rc == 1, "a non-boolean state sync setting refuses the start");
        }
    }
    /* the manual root (plan 4.3 item 6, K25-1): both keys together or none */
    {
        char good[300];
        static const char hx[] =
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            "0123456789abcdefABCDEF0123456789abcdefABCDEF0123456789abcdefABCD";
        CHECK(strlen(hx) == 128, "fixture hash is 128 hex characters");
        CHECK(load(path, "{}", &cfg) == -1 &&
              cfg.witness.state_sync_trust_height == 0 &&
              cfg.witness.state_sync_backwards_cap == 0,
              "no keys: no manual root (the automatic root)");
        snprintf(good, sizeof(good), "{\"state_sync_trust_height\":1234,"
                 "\"state_sync_trust_hash\":\"%s\",\"state_sync_backwards_cap\""
                 ":777}", hx);
        CHECK(load(path, good, &cfg) == -1 &&
              cfg.witness.state_sync_trust_height == 1234 &&
              cfg.witness.state_sync_backwards_cap == 777 &&
              cfg.witness.state_sync_trust_hash[0] == 0x00 &&
              cfg.witness.state_sync_trust_hash[1] == 0x11 &&
              cfg.witness.state_sync_trust_hash[32] == 0x01 &&
              cfg.witness.state_sync_trust_hash[63] == 0xcd,
              "a manual root is read, hash bytes in order");
        static const char *const badm[] = {
            "{\"state_sync_trust_height\":5}",
            "{\"state_sync_trust_hash\":\"00\"}",
            "{\"state_sync_trust_height\":0,\"state_sync_trust_hash\":\"%s\"}",
            "{\"state_sync_trust_height\":\"5\",\"state_sync_trust_hash\":\"%s\"}",
            "{\"state_sync_trust_height\":5,\"state_sync_trust_hash\":\"zz\"}",
            "{\"state_sync_trust_height\":5,\"state_sync_trust_hash\":7}",
            "{\"state_sync_backwards_cap\":0}",
            "{\"state_sync_backwards_cap\":\"9\"}",
        };
        for (size_t i = 0; i < sizeof(badm) / sizeof(badm[0]); i++) {
            char js[400];
            snprintf(js, sizeof(js), badm[i], hx);
            int rc = load(path, js, &cfg);
            if (rc != 1) fprintf(stderr, "accepted: %s (rc %d)\n", js, rc);
            CHECK(rc == 1, "a malformed or lonely manual-root key refuses the "
                  "start");
        }
    }
    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) { /* leftover reported by ls */ }
    if (g_bad) { fprintf(stderr, "T-SSCONFIG: %d failure(s)\n", g_bad); return 1; }
    printf("T-SSCONFIG: PASS\n");
    return 0;
}
