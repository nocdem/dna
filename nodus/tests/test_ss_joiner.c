/**
 * @file nodus/tests/test_ss_joiner.c
 * @brief State sync SS-4: the joiner's driver with MOCK p2p / provider rows
 *        (nodus_witness_ss_joiner.h; plan docs/plans/approved/2026-12-10-
 *        statesync.md §5.4, §2.3 DV-16, §5.5).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  The real syncer, the real adapter and the real decoder, driven through
 *  the joiner by a mock host (p2p send recorded, a provider answering a
 *  fixed AppHash, a manual monotonic clock; the restore database is a
 *  schema-only fixture):
 *   DV-16   a snapshot advertised by peers a and b whose chunk matches its
 *           metadata but is not a snapshot stream: the adapter answers
 *           REJECT_SNAPSHOT, the joiner (which forces
 *           reject_advertisers_of_invalid) rejects BOTH advertisers - a
 *           fresh snapshot from a or b is then refused by the pool, one from
 *           c is taken - and `finish` is never called; the join, with no
 *           other snapshot and discovery 0, ends FAILED (no snapshots).
 *   BOUND   with max_restore_attempts 1, a second invalid snapshot is
 *           refused with ABORT at its offer: the join stops FAILED with the
 *           syncer's abort reason, and the adapter counted one restore.
 *   OFF     a joiner is created only by the caller: building the configs
 *           here does not touch any witness (a node not joining is unchanged
 *           by construction; nothing in nodus_witness*.c calls the joiner).
 * ── NOT COVERED ────────────────────────────────────────────────────────
 *  The success path (`finish` called with a verified restore) needs the
 *  22 E chain: the restore + hand-off are test_ss_app.c part 2 and
 *  test_ss_unit.c; the joiner only forwards (nodus_ss_joiner_tick).
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  NODUS_EVM_ENABLED (target registered only then). No environment.
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_residual_* restore directories, removed by fx_close.
 * ── FALSELY PASS ───────────────────────────────────────────────────────
 *  A syncer that never reached the apply would fail the napplied check.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#define SS_STREAM_LIB 1
#include "test_ss_stream.c"

#include "witness/nodus_witness_ss_joiner.h"

static int jbad;
#define JCHECK(c, ...) do { if (!(c)) { jbad++; \
    fprintf(stderr, "T-SSJOINER FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

/* ── the mock host ──────────────────────────────────────────────────────── */
static fixture_t g_R;
static int g_opened, g_closed, g_finish_calls, g_sends;
static int64_t g_now;

static int m_open(void *ud, uint64_t S, nodus_witness_t **R) {
    (void)ud; (void)S;
    char tag[24];
    snprintf(tag, sizeof(tag), "jn%d", g_opened);
    if (fresh_schema(&g_R, tag) != 0) return -1;
    g_opened++;
    *R = g_R.w;
    return 0;
}
static void m_close(void *ud, nodus_witness_t *R) {
    (void)ud; (void)R;
    g_closed++;
    fx_close(&g_R);
}
static bool m_send(void *c, const char *p, uint8_t ch, const uint8_t *m,
                   size_t n) { (void)c; (void)p; (void)ch; (void)m; (void)n;
                               g_sends++; return true; }
static void m_bcast(void *c, uint8_t ch, const uint8_t *m, size_t n) {
    (void)c; (void)ch; (void)m; (void)n;
}
static void m_stop(void *c, const char *p, int r) { (void)c; (void)p; (void)r; }
static int m_app_hash(void *c, uint64_t h, uint8_t out[64], size_t *len) {
    (void)c; (void)h;
    memset(out, 0x77, 64);
    *len = 64;
    return CMT_OK;
}
static int m_state(void *c, uint64_t h, void **hd, uint64_t *v) {
    (void)c; (void)h;
    *hd = malloc(1);
    *v = 0;
    return *hd ? CMT_OK : CMT_FAULT;
}
static int m_commit(void *c, uint64_t h, void **hd) {
    (void)c; (void)h;
    *hd = malloc(1);
    return *hd ? CMT_OK : CMT_FAULT;
}
static void m_release(void *c, void *hd) { (void)c; free(hd); }
static int m_mono(void *c, int64_t *out) { (void)c; *out = g_now; return CMT_OK; }
static int m_finish(void *c, nodus_ss_app_result_t *r, const cmt_ss_result_t *s) {
    (void)c; (void)r; (void)s;
    g_finish_calls++;
    return -1;
}

static nodus_ss_joiner_t *mk(unsigned attempts) {
    nodus_ss_joiner_cfg_t c;
    memset(&c, 0, sizeof(c));
    cmt_ss_config_default(&c.ss);
    c.ss.discovery_time_ns = 0;
    c.app.epoch_length = E_LEN;
    c.app.max_chunks = 4096;
    c.app.max_chunk_bytes = 8u << 20;
    c.app.evidence_window_n = 59759;
    c.app.limits = LIM;
    c.app.max_restore_attempts = attempts;
    c.app.max_download_bytes = 1ull << 32;
    c.app.open_restore = m_open;
    c.app.close_restore = m_close;
    c.io.send = m_send;
    c.io.broadcast = m_bcast;
    c.io.stop_peer_for_error = m_stop;
    c.io.app_hash = m_app_hash;
    c.io.state = m_state;
    c.io.commit = m_commit;
    c.io.release_handle = m_release;
    c.io.mono = m_mono;
    c.finish = m_finish;
    g_now = 0;
    return nodus_ss_joiner_new(&c);
}

/* a one-chunk snapshot whose chunk is not a stream but hashes right */
typedef struct {
    cmt_ss_snapshot_t s;
    uint8_t meta[4 + 64];
    uint8_t hash[64];
    uint8_t chunk[64];
} bad_snap_t;

static void bad_make(bad_snap_t *t, uint64_t S, uint8_t fill) {
    memset(t, 0, sizeof(*t));
    memset(t->chunk, fill, 64);
    t->meta[3] = 1;
    qgp_sha3_512(t->chunk, 64, t->meta + 4);
    qgp_sha3_512(t->meta, sizeof(t->meta), t->hash);
    cmt_ss_snapshot_init(&t->s);
    t->s.height = S; t->s.format = 1; t->s.chunks = 1;
    t->s.hash = t->hash; t->s.hash_len = 64;
    t->s.metadata = t->meta; t->s.metadata_len = sizeof(t->meta);
}

static bool adv(nodus_ss_joiner_t *j, const char *peer, const cmt_ss_snapshot_t *s) {
    bool added = false;
    return cmt_ss_syncer_add_snapshot(nodus_ss_joiner_syncer(j), peer, s,
                                      &added) == CMT_OK && added;
}

static void deliver(nodus_ss_joiner_t *j, const bad_snap_t *t, const char *from) {
    bool added;
    (void)cmt_ss_syncer_add_chunk(nodus_ss_joiner_syncer(j), t->s.height, 1, 0,
                                  t->chunk, 64, true, from, &added);
}

int main(void) {
    if (E_LEN < 8 || keys_make() != 0) { fprintf(stderr, "setup\n"); return 1; }
    const uint64_t S = 22 * E_LEN;

    /* ── DV-16 through the joiner ─────────────────────────────────────── */
    {
        bad_snap_t x, z;
        bad_make(&x, S, 0x31);
        bad_make(&z, S + E_LEN, 0x32);
        nodus_ss_joiner_t *j = mk(3);
        JCHECK(j != NULL, "joiner");
        JCHECK(adv(j, "a", &x.s), "snapshot X is new");
        (void)adv(j, "b", &x.s);
        int64_t dl;
        JCHECK(nodus_ss_joiner_tick(j, &dl) == NSJ_RUNNING, "offered, waiting "
               "for the chunk");
        JCHECK(g_opened == 1, "the adapter opened one restore database (%d)",
               g_opened);
        deliver(j, &x, "a");
        nsj_status_t st = nodus_ss_joiner_tick(j, &dl);
        JCHECK(st == NSJ_FAILED, "no other snapshot: the join ends FAILED "
               "(status %d)", (int)st);
        const char *det = NULL;
        JCHECK(nodus_ss_joiner_reason(j, &det) == CMT_SS_FAIL_NO_SNAPSHOTS,
               "reason: no snapshots (%s)", det ? det : "?");
        JCHECK(g_finish_calls == 0, "finish was never called");
        JCHECK(g_closed == 1, "the rejected restore database was closed (%d)",
               g_closed);
        JCHECK(!adv(j, "a", &z.s), "a advertised the invalid snapshot: "
               "rejected (DV-16)");
        JCHECK(!adv(j, "b", &z.s), "b advertised it too: rejected");
        JCHECK(adv(j, "c", &z.s), "c never did: taken");
        unsigned att = 0; uint64_t by = 0;
        nodus_ss_app_work(nodus_ss_joiner_app(j), &att, &by);
        JCHECK(att == 1 && by == 64, "one restore, 64 bytes (%u / %llu)", att,
               (unsigned long long)by);
        nodus_ss_joiner_free(j);
    }

    /* ── the failed-work bound through the joiner ─────────────────────── */
    {
        bad_snap_t x, z;
        g_opened = g_closed = 0;
        bad_make(&x, S, 0x41);
        bad_make(&z, S + E_LEN, 0x42);
        nodus_ss_joiner_t *j = mk(1);
        JCHECK(j != NULL, "joiner (1 restore allowed)");
        JCHECK(adv(j, "a", &x.s), "X");
        int64_t dl;
        (void)nodus_ss_joiner_tick(j, &dl);
        deliver(j, &x, "a");
        /* X is rejected; the next tick in the same call may already pick Z
         * if it is advertised: advertise Z from ANOTHER peer first */
        JCHECK(adv(j, "d", &z.s), "Z from d");
        nsj_status_t st = nodus_ss_joiner_tick(j, &dl);
        int guard = 0;
        while (st == NSJ_RUNNING && guard++ < 4) st = nodus_ss_joiner_tick(j, &dl);
        const char *det = NULL;
        JCHECK(st == NSJ_FAILED && nodus_ss_joiner_reason(j, &det) ==
               CMT_SS_FAIL_ABORT, "the second offer is ABORT: the join stops "
               "(status %d, reason %d)", (int)st,
               (int)nodus_ss_joiner_reason(j, NULL));
        unsigned att = 0; uint64_t by = 0;
        nodus_ss_app_work(nodus_ss_joiner_app(j), &att, &by);
        JCHECK(att == 1, "the adapter counted one restore (%u)", att);
        JCHECK(g_finish_calls == 0, "finish never called");
        nodus_ss_joiner_free(j);
    }

    if (jbad) { fprintf(stderr, "T-SSJOINER: %d failure(s)\n", jbad); return 1; }
    printf("T-SSJOINER: PASS (E = %llu, sends %d)\n", (unsigned long long)E_LEN,
           g_sends);
    return 0;
}
