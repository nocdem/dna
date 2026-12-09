/**
 * @file nodus/tests/test_gov_rpc.c
 * @brief HF-11 part 2 (plan docs/plans/approved/2026-12-09-hf11.md §2.5
 *        steps 9, 10; §2.6): the read RPCs `dnac_gov_proposals` and
 *        `dnac_upgrade_gauge`, the client decoders, and the call bytes
 *        nodus-cli puts into its GOV_PROPOSE / GOV_VOTE legs.
 *
 * Governing records: docs/plans/approved/2026-12-09-hf11.md (the plan and
 * the operator answers of 2026-12-08 / 2026-12-09: Q-1 window 17 280, Q-8
 * one vote per validator, Q-11 (a) the gauge is display only and gates
 * nothing, Q-16 one open proposal per proposer), reference cosmos-sdk
 * v0.53.4 x/gov (proposal status numbers, the tally set).
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  A. The call bytes (nodus_client_gov.h: nodus_gov_propose_call,
 *     nodus_gov_vote_call, nodus_cc_call_encode): equal to a hand-written
 *     byte restatement of the layouts (45 / 17 / 41 bytes, big-endian),
 *     and accepted by the CHAIN's own hooks — an envelope shaped as
 *     nodus-cli builds it (one SYSTEM leg, auth kind 1, one signer, fee 0,
 *     4 effects / 4096 bytes) is decoded and run through
 *     nodus_rt_system_read_plan / nodus_rt_system_exec of the generation-8
 *     SYSTEM runtime over fabricated reads: the read plan names the
 *     proposal key and the seat, the exec writes the proposal row / vote row
 *     with the proposer / voter = the signer. A call one byte short and a
 *     generation-7 runtime refuse.
 *  B. dnac_gov_proposals through the REAL dispatcher
 *     (nodus_witness_handle_dnac over a socketpair) against a real S22
 *     database: an OPEN proposal weighed in the set governing tip + 1
 *     ("so far", src 1), decided proposals weighed in the snapshot of the
 *     tally block T - 1 (src 2, a different set with different powers), a
 *     decided proposal whose snapshot is not stored (src 0, counts 0), a
 *     voter that is not a seat of the weighing set counted in `votes` but
 *     adding no power, newest-proposal-height-first order, the status /
 *     parameter filters, a refused filter value, the 32-row cap with
 *     "more", an S22-less database answering an empty list (tb = 0), and
 *     the database's total_changes unchanged across every call (no write).
 *  C. dnac_upgrade_gauge through the same dispatcher: connected peers,
 *     this node's own seat and an unknown seat (the lookup is replaced by
 *     a fixture — no 4004 host here), the power summed per announced build
 *     (ascending), the unknown power, a lookup answering a code outside
 *     {0, 1} read as unknown, epoch 0 (no snapshot) = NOT_FOUND, and no
 *     write.
 *  D. The client decoders over the node's real bytes (every field equals
 *     what was planted) and over crafted refusals: a truncated reply, a
 *     repeated key, a missing key, a proposal map with an extra key, a
 *     status outside 2..5, an unknown seat that announced a version, a
 *     per-build row that does not add up to its seats.
 *
 * ── FLAGS vs ENVIRONMENT ────────────────────────────────────────────────
 *  Compile flags: NODUS_EVM_ENABLED selects the generation-8 runtime table
 *  the hooks of section A need (without it A prints SKIPPED and the run is
 *  NOT a pass of A); DNAC_EPOCH_LENGTH (15 short-epoch / 720 production —
 *  the test reads the compiled value and derives every epoch from it). No
 *  environment variable is read.
 *
 * ── WHAT IT LEAVES ──────────────────────────────────────────────────────
 *  One temporary data directory under /tmp, removed on exit.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ─────────────────────────────────────
 *  - Section A without NODUS_EVM_ENABLED is compiled out (printed).
 *  - A feeds the hooks FABRICATED reads and restates the leg shape nodus-cli
 *    builds (cc_appr_build_pass1_ex in tools/nodus-cli.c is static and not
 *    linkable): it proves the call bytes and the hook's parse, not the
 *    CLI's own leg header. The CLI's leg is tied to the hook by the
 *    operator-visible harness scenario test_cmt_hf11.sh.
 *  - The gauge's seat lookup is a fixture: the real lookup
 *    (nodus_witness_p2p_build_by_pk over a 4004 host) is driven only by
 *    the harness scenario.
 *  - Expected powers are written by hand from the planted stakes; a wrong
 *    rule in the node AND in the same hand calculation could agree.
 *  - Nothing here was RUN by its author (BUILDER: compile only).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sqlite3.h>

#include "nodus/nodus.h"
#include "nodus/nodus_client_gov.h"
#include "nodus/nodus_types.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_emission.h"   /* DNAC_DECIMAL_UNIT */
#include "witness/nodus_witness_handlers.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_rt_native.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_vset.h"
#include "crypto/hash/qgp_sha3.h"
#include "dnac/dnac.h"
#include "dnac/effect_wire.h"
#include "dnac/env_wire.h"
#include "dnac/vset_wire.h"
#include "transport/nodus_tcp.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"
#include "protocol/nodus_wire.h"

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK fail at %s:%d: %s\n", \
                __FILE__, __LINE__, #cond); \
        printf("CHECK fail at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        fflush(stdout); fflush(stderr); exit(1); } } while (0)

#define E_LEN   ((uint64_t)DNAC_EPOCH_LENGTH)
#define W_LEN   ((uint64_t)DNAC_GOV_WINDOW_BLOCKS)
#define PK_LEN  ((size_t)DNAC_PUBKEY_SIZE)
#define AUTH_LEN (1u + NODUS_RT_AUTH_SIGNER_LEN)

/* the client's and the node's caps must be one number */
_Static_assert(NODUS_GAUGE_SEATS_MAX == DNAC_MAX_ACTIVE_VALIDATORS,
               "gauge seat cap = the committee ceiling");
_Static_assert(NODUS_GAUGE_VER_CAP == NODUS_W_P2P_BUILD_VER_CAP,
               "client version cap = the node's");

static inline void put64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static inline void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static inline uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

/* ═══ A. the call bytes, through the chain's own hooks ═════════════════ */

static void t_call_bytes(void) {
    /* hand-written layouts: param 5, value 100, effective 7, nonce 1,
     * signed_at 1, valid_before 100000 (0x186A0), seat 2 */
    static const uint8_t want_prop[45] = {
        0x05,
        0, 0, 0, 0, 0, 0, 0, 0x64,
        0, 0, 0, 0, 0, 0, 0, 0x07,
        0, 0, 0, 0, 0, 0, 0, 0x01,
        0, 0, 0, 0, 0, 0, 0, 0x01,
        0, 0, 0, 0, 0, 0x01, 0x86, 0xA0,
        0, 0, 0, 0x02 };
    static const uint8_t want_vote[17] = {
        0, 0, 0, 0x05,
        0, 0, 0, 0, 0, 0, 0, 0x07,
        0x01,
        0, 0, 0, 0x02 };
    uint8_t p[NODUS_GOV_PROPOSE_CALL_LEN], v[NODUS_GOV_VOTE_CALL_LEN];
    uint8_t c[NODUS_CC_CALL_LEN];
    CHECK(NODUS_GOV_PROPOSE_CALL_LEN == 45 && NODUS_GOV_VOTE_CALL_LEN == 17 &&
          NODUS_CC_CALL_LEN == 41);
    nodus_gov_propose_call(p, 5, 100, 7, 1, 1, 100000, 2);
    CHECK(memcmp(p, want_prop, 45) == 0);
    nodus_cc_call_encode(c, 5, 100, 7, 1, 1, 100000);
    CHECK(memcmp(c, want_prop, 41) == 0);        /* GOV_PROPOSE = CC call ‖ seat */
    nodus_gov_vote_call(v, 5, 7, DNAC_GOV_OPT_YES, 2);
    CHECK(memcmp(v, want_vote, 17) == 0);
    /* the high bytes are not truncated */
    nodus_gov_propose_call(p, 255, UINT64_MAX >> 1, 0x0102030405060708ULL,
                           0x1112131415161718ULL, 0x2122232425262728ULL,
                           0x3132333435363738ULL, 0xA1B2C3D4u);
    CHECK(p[0] == 255 && p[1] == 0x7F && p[8] == 0xFF &&
          get64(p + 9) == 0x0102030405060708ULL &&
          get64(p + 17) == 0x1112131415161718ULL &&
          get64(p + 25) == 0x2122232425262728ULL &&
          get64(p + 33) == 0x3132333435363738ULL &&
          p[41] == 0xA1 && p[42] == 0xB2 && p[43] == 0xC3 && p[44] == 0xD4);
}

#ifdef NODUS_EVM_ENABLED

typedef struct {
    uint8_t  call[64];
    uint8_t  auth[AUTH_LEN];
    uint8_t  bytes[AUTH_LEN + 4096];
    size_t   len;
    dna_env_view_t view;
} cenv_t;

/* The envelope exactly as nodus-cli's builder shapes it: ONE SYSTEM leg,
 * INVOKE, auth kind 1 with one signer's blob (1 + pk + sig), 4 effects /
 * 4096 effect bytes, fee 0. */
static int cenv(cenv_t *e, const nodus_domain_runtime_t *rt, uint32_t op,
                uint32_t call_len) {
    dna_env_leg_in_t lg;
    memset(&lg, 0, sizeof(lg));
    lg.hdr.domain_id = DNA_DOMAIN_SYSTEM;
    lg.hdr.runtime_op = op;
    lg.hdr.ruleset_version = rt->ruleset_version;
    lg.hdr.access_mode = DNA_ENV_ACCESS_INVOKE;
    lg.hdr.auth_kind = NODUS_RT_AUTHKIND_DSA87_MULTI_V1;
    lg.hdr.call_len = call_len;
    lg.hdr.auth_len = AUTH_LEN;
    lg.hdr.res_max_effects = 4;
    lg.hdr.res_max_effect_bytes = 4096;
    lg.call_data = e->call;
    lg.auth_data = e->auth;
    dna_env_in_t in;
    memset(&in, 0, sizeof(in));
    in.fee_amount = 0;
    in.res_max_total_units = 200000;
    in.leg_count = 1;
    in.legs = &lg;
    if (dna_env_encode(&in, e->bytes, sizeof(e->bytes), &e->len) != 0)
        return -1;
    return dna_env_decode(e->bytes, e->len, &e->view);
}

static uint8_t g_pk[8][PK_LEN];
static uint8_t g_fp[8][64];

static nodus_rt_auth_verdict_t g_av;
static nodus_rt_exec_ctx_t     g_ctx;
static uint8_t g_chain[DNA_CHAIN_ID_LEN], g_intent[64], g_dig[64];
static nodus_rt_read_res_t g_reads[4];
static uint8_t g_res[DNA_EFFECT_MAX_TOTAL_LEN];

static void h_ctx(int signer, uint64_t height) {
    memset(&g_av, 0, sizeof(g_av));
    g_av.n_signers = 1;
    memcpy(g_av.signer_fp[0], g_fp[signer], 64);
    memset(&g_ctx, 0, sizeof(g_ctx));
    memset(g_intent, 0x6E, sizeof(g_intent));
    g_ctx.chain_id = g_chain;
    g_ctx.global_height = height;
    g_ctx.epoch = height / E_LEN;
    g_ctx.wire_id = g_intent;
    g_ctx.intent_id = g_intent;
    g_ctx.auth_context_commit = g_dig;
    g_ctx.leg_auth_digest = g_dig;
    g_ctx.auth = &g_av;
    g_ctx.hf2_active = 1;
}

static int hexec(const nodus_domain_runtime_t *rt, const cenv_t *e,
                 uint16_t nr, dna_effect_view_t *ev) {
    size_t rl = 0;
    int rc = nodus_rt_system_exec(rt, &e->view, 0, &g_ctx, g_reads, nr,
                                  g_res, sizeof(g_res), &rl);
    if (rc == 0 && ev && dna_effect_result_decode(g_res, rl, ev) != 0)
        return -9;
    return rc;
}

static void t_hooks_accept_cli_calls(void) {
    for (int i = 0; i < 8; i++) {
        memset(g_pk[i], 0x30 + i, PK_LEN);
        CHECK(qgp_sha3_512(g_pk[i], PK_LEN, g_fp[i]) == 0);
    }
    memset(g_chain, 0x11, sizeof(g_chain));
    memset(g_dig, 0x22, sizeof(g_dig));
    const nodus_domain_runtime_t *s8 =
        nodus_runtime_for_generation(NODUS_RT_GEN_GOV, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *s7 =
        nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_SYSTEM);
    CHECK(s8 && s7);
    static cenv_t e;
    dna_effect_view_t ev;
    nodus_rt_read_req_t rq[NODUS_RT_MAX_READS];
    uint16_t nr = 0;
    const uint64_t H = 3 * E_LEN + 5;           /* governing epoch 3E       */
    const uint64_t EG = 3 * E_LEN;

    /* ── GOV_PROPOSE built the way `governance propose` builds it ── */
    nodus_gov_propose_call(e.call, 5, 100, 7, 1, 1, 100000, 1);
    CHECK(cenv(&e, s8, DNA_SYSRULE_GOV_PROPOSE,
               NODUS_GOV_PROPOSE_CALL_LEN) == 0);
    h_ctx(1, H);
    CHECK(nodus_rt_system_read_plan(s8, &e.view, 0, &g_ctx, rq,
                                    NODUS_RT_MAX_READS, &nr) == 0 && nr == 4);
    CHECK(rq[0].key_len == 12 && rq[0].key[3] == 5 &&
          get64(rq[0].key + 4) == 7);                  /* the history key   */
    CHECK(rq[1].key_len == 12 && get64(rq[1].key) == EG &&
          rq[1].key[11] == 1);                         /* the seat in call  */
    CHECK(rq[2].key_len == 64 && memcmp(rq[2].key, g_fp[1], 64) == 0);
    memset(g_reads, 0, sizeof(g_reads));
    g_reads[1].present = 1;                            /* seat 1's key      */
    g_reads[1].value_len = (uint32_t)PK_LEN;
    memcpy(g_reads[1].value, g_pk[1], PK_LEN);
    g_reads[2].present = 1; g_reads[2].value_len = 8; put64(g_reads[2].value, 0);
    g_reads[3].present = 1; g_reads[3].value_len = 8; put64(g_reads[3].value, 0);
    CHECK(hexec(s8, &e, 4, &ev) == 0);
    CHECK(ev.effect_count == 1 && ev.eff[0].effect_kind == DNA_EFFECT_CREATE &&
          ev.eff[0].precond_tag == DNA_EFFECT_PRE_ABSENT &&
          ev.eff[0].key_len == 12);
    {
        const uint8_t *k = ev.buf + ev.key_off[0];
        const uint8_t *v = ev.buf + ev.val_off[0];
        CHECK(k[3] == 5 && get64(k + 4) == 7);          /* (param, effective) */
        CHECK(get64(v) == 100 && get64(v + 8) == H && get64(v + 16) == 1);
        CHECK(memcmp(v + 24, g_fp[1], 64) == 0);        /* proposer = signer  */
        CHECK(v[152] == DNAC_GOV_STATUS_OPEN);
    }
    CHECK(hexec(s7, &e, 4, NULL) == -1);                /* generation 7       */
    CHECK(cenv(&e, s8, DNA_SYSRULE_GOV_PROPOSE,
               NODUS_GOV_PROPOSE_CALL_LEN - 1u) == 0);
    CHECK(hexec(s8, &e, 4, NULL) == -1);                /* one byte short     */

    /* ── GOV_VOTE built the way `governance vote` builds it ── */
    const uint64_t PH = 3 * E_LEN;
    nodus_gov_vote_call(e.call, 5, 7, DNAC_GOV_OPT_YES, 2);
    CHECK(cenv(&e, s8, DNA_SYSRULE_GOV_VOTE, NODUS_GOV_VOTE_CALL_LEN) == 0);
    h_ctx(2, PH + 3);
    CHECK(nodus_rt_system_read_plan(s8, &e.view, 0, &g_ctx, rq,
                                    NODUS_RT_MAX_READS, &nr) == 0 && nr == 3);
    CHECK(rq[1].key_len == 12 && rq[1].key[3] == 5 &&
          get64(rq[1].key + 4) == 7);                  /* the proposal key   */
    CHECK(rq[2].key_len == 76 && memcmp(rq[2].key, rq[1].key, 12) == 0 &&
          memcmp(rq[2].key + 12, g_fp[2], 64) == 0);   /* ‖ the voter        */
    memset(g_reads, 0, sizeof(g_reads));
    g_reads[0].present = 1;                            /* seat 2's key       */
    g_reads[0].value_len = (uint32_t)PK_LEN;
    memcpy(g_reads[0].value, g_pk[2], PK_LEN);
    g_reads[1].present = 1;                            /* the open proposal  */
    g_reads[1].value_len = 153;
    put64(g_reads[1].value + 8, PH);
    g_reads[1].value[152] = (uint8_t)DNAC_GOV_STATUS_OPEN;
    CHECK(hexec(s8, &e, 3, &ev) == 0);
    CHECK(ev.effect_count == 1 && ev.eff[0].key_len == 76 &&
          ev.eff[0].value_len == 9);
    {
        const uint8_t *k = ev.buf + ev.key_off[0];
        const uint8_t *v = ev.buf + ev.val_off[0];
        CHECK(k[3] == 5 && get64(k + 4) == 7 &&
              memcmp(k + 12, g_fp[2], 64) == 0);
        CHECK(v[0] == DNAC_GOV_OPT_YES && get64(v + 1) == PH + 3);
    }
    CHECK(cenv(&e, s8, DNA_SYSRULE_GOV_VOTE,
               NODUS_GOV_VOTE_CALL_LEN - 1u) == 0);
    CHECK(hexec(s8, &e, 3, NULL) == -1);                /* one byte short     */
    printf("  A. call bytes == layouts; the chain's hooks accept them  OK\n");
}

#endif /* NODUS_EVM_ENABLED */

/* ═══ the fixture: a real S22 database, a socketpair, the dispatcher ═══ */

typedef struct {
    char              dir[64];
    nodus_witness_t  *w;
    int               sv[2];
    nodus_tcp_conn_t *conn;
} fx_t;

static fx_t g_fx;

static void run_sql(const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(g_fx.w->db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s\n  %s\n", err ? err : "?", sql);
        exit(1);
    }
}

static void fx_open(void) {
    memset(&g_fx, 0, sizeof(g_fx));
    g_fx.sv[0] = g_fx.sv[1] = -1;
    snprintf(g_fx.dir, sizeof(g_fx.dir), "/tmp/test_gov_rpc_XXXXXX");
    CHECK(mkdtemp(g_fx.dir) != NULL);
    g_fx.w = calloc(1, sizeof(*g_fx.w));          /* multi-MB: never stack */
    CHECK(g_fx.w != NULL);
    g_fx.w->cached_committee_epoch_start = UINT64_MAX;
    snprintf(g_fx.w->data_path, sizeof(g_fx.w->data_path), "%s", g_fx.dir);
    uint8_t chain_id16[16];
    memset(chain_id16, 0x7a, sizeof(chain_id16));
    CHECK(nodus_witness_create_chain_db(g_fx.w, chain_id16) == 0);
    CHECK(nodus_witness_db_migrate_v2s22(g_fx.w) == 0);
    g_fx.w->v2_successor = 1;
    memset(g_fx.w->v2_chain32, 0xC1, sizeof(g_fx.w->v2_chain32));
    g_fx.w->v2_chain32_valid = true;

    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, g_fx.sv) == 0);
    CHECK(fcntl(g_fx.sv[0], F_SETFL, O_NONBLOCK) == 0 &&
          fcntl(g_fx.sv[1], F_SETFL, O_NONBLOCK) == 0);
    g_fx.conn = calloc(1, sizeof(*g_fx.conn));
    CHECK(g_fx.conn != NULL);
    g_fx.conn->fd = g_fx.sv[0];
    g_fx.conn->state = NODUS_CONN_CONNECTED;
}

static void fx_close(void) {
    char cmd[128];
    if (g_fx.conn) {
        free(g_fx.conn->wbuf);
        free(g_fx.conn->rbuf);
        free(g_fx.conn);
    }
    if (g_fx.sv[0] >= 0) close(g_fx.sv[0]);
    if (g_fx.sv[1] >= 0) close(g_fx.sv[1]);
    if (g_fx.w) {
        if (g_fx.w->db) sqlite3_close(g_fx.w->db);
        free(g_fx.w);
    }
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_fx.dir);
    if (system(cmd) != 0) printf("note: could not remove %s\n", g_fx.dir);
}

/* the committed tip: one v2_blocks row at height T */
static void set_tip(uint64_t T) {
    sqlite3_stmt *st = NULL;
    run_sql("DELETE FROM v2_blocks");
    if (sqlite3_prepare_v2(g_fx.w->db,
            "INSERT INTO v2_blocks (global_height, block_id, prev_block_id, "
            "epoch, tx_root, domain_updates_root, domains_root, global_root, "
            "vset_hash, tx_count, header) VALUES (?1, ?2, zeroblob(64), 0, "
            "zeroblob(64), zeroblob(64), zeroblob(64), zeroblob(64), "
            "zeroblob(64), 0, zeroblob(8))", -1, &st, NULL) != SQLITE_OK) {
        sqlite3_finalize(st);
        st = NULL;
        CHECK(sqlite3_prepare_v2(g_fx.w->db,
                "INSERT INTO v2_blocks (global_height, block_id, "
                "prev_block_id, epoch, tx_root, domain_updates_root, "
                "domains_root, global_root, vset_hash, tx_count) VALUES "
                "(?1, ?2, zeroblob(64), 0, zeroblob(64), zeroblob(64), "
                "zeroblob(64), zeroblob(64), zeroblob(64), 0)", -1, &st,
                NULL) == SQLITE_OK);
    }
    uint8_t bh[64];
    memset(bh, 0x42, sizeof(bh));
    sqlite3_bind_int64(st, 1, (sqlite3_int64)T);
    sqlite3_bind_blob(st, 2, bh, 64, SQLITE_TRANSIENT);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
}

/* seat keys: pk(i) = PK_LEN bytes of 0x40 + i */
static void seat_pk(int i, uint8_t pk[2592]) { memset(pk, 0x40 + i, 2592); }
static void seat_fp(int i, uint8_t fp[64]) {
    uint8_t pk[2592];
    seat_pk(i, pk);
    CHECK(qgp_sha3_512(pk, sizeof(pk), fp) == 0);
}

/* snapshot(epoch): `n` seats, seat k = key index idx[k], total_stake =
 * coins[k] whole coins (ruleset 1: power = total_stake / DNAC_DECIMAL_UNIT).
 * Replaces a stored row. */
static void plant_snapshot(uint64_t epoch, int n, const int *idx,
                           const uint64_t *coins) {
    dna_vset_snapshot_t *snap = dna_vset_alloc((uint16_t)n);
    CHECK(snap != NULL);
    snap->epoch = epoch;
    for (int i = 0; i < n; i++) {
        dna_vset_entry_t *e = &snap->entries[i];
        uint8_t pk[2592], h[64];
        seat_pk(idx[i], pk);
        CHECK(qgp_sha3_512(pk, sizeof(pk), h) == 0);
        memcpy(e->voter_id, h, DNA_VSET_VOTER_ID_LEN);
        memcpy(e->pubkey, pk, DNA_VSET_PUBKEY_LEN);
        e->total_stake = coins[i] * (uint64_t)DNAC_DECIMAL_UNIT;
        e->self_bond = e->total_stake;
        e->commission_bps = 500;
    }
    size_t len = dna_vset_encoded_len(snap);
    uint8_t *blob = malloc(len);
    uint8_t hash[DNA_VSET_HASH_LEN];
    size_t written = 0;
    CHECK(blob && len > 0 &&
          dna_vset_encode(snap, blob, len, &written) == 0 && written == len &&
          dna_vset_hash(snap, hash) == 0);
    char sql[128];
    snprintf(sql, sizeof(sql),
             "DELETE FROM validator_set_snapshots WHERE epoch_start = %llu",
             (unsigned long long)epoch);
    run_sql(sql);
    CHECK(nodus_witness_vset_insert(g_fx.w, epoch, blob, len, hash, 1) == 0);
    free(blob);
    dna_vset_free(&snap);
}

static void ins_prop(uint32_t pid, uint64_t eff, uint64_t nv, uint64_t ph,
                     uint8_t who, int status) {
    uint8_t k[12], pr[64], tx[64];
    put32(k, pid);
    put64(k + 4, eff);
    memset(pr, who, 64);
    memset(tx, (uint8_t)(0x80 + who), 64);
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(g_fx.w->db,
            "INSERT INTO v2_gov_proposals (pkey, new_value, proposal_height, "
            "nonce, proposer, tx_hash, status) VALUES (?1, ?2, ?3, 9, ?4, "
            "?5, ?6)", -1, &st, NULL) == SQLITE_OK);
    sqlite3_bind_blob(st, 1, k, 12, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)nv);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)ph);
    sqlite3_bind_blob(st, 4, pr, 64, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 5, tx, 64, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 6, status);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
}

/* a vote of seat key `ki` (any index, seat or not) */
static void ins_vote(uint32_t pid, uint64_t eff, int ki, int opt) {
    uint8_t k[76];
    put32(k, pid);
    put64(k + 4, eff);
    seat_fp(ki, k + 12);
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(g_fx.w->db,
            "INSERT INTO v2_gov_votes (pkey, opt, vote_height) VALUES "
            "(?1, ?2, 77)", -1, &st, NULL) == SQLITE_OK);
    sqlite3_bind_blob(st, 1, k, 76, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 2, opt);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
}

/* ── requests and replies ────────────────────────────────────────────── */

static uint8_t g_req[512];
static uint8_t g_rx[1 << 17];

typedef struct {
    uint8_t payload[1 << 17];
    size_t  len;
    char    type;             /* 'r' / 'e' */
    int     code;
} reply_t;

static reply_t g_rep;

/* {t:7, y:"q", q:<method>, a:{ [st], [p] }} — a negative value is absent */
static size_t build_req(const char *method, int st, int p) {
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, g_req, sizeof(g_req));
    cbor_encode_map(&enc, 4);
    cbor_encode_cstr(&enc, "t"); cbor_encode_uint(&enc, 7);
    cbor_encode_cstr(&enc, "y"); cbor_encode_cstr(&enc, "q");
    cbor_encode_cstr(&enc, "q"); cbor_encode_cstr(&enc, method);
    cbor_encode_cstr(&enc, "a");
    cbor_encode_map(&enc, (size_t)((st >= 0) + (p >= 0)));
    if (st >= 0) { cbor_encode_cstr(&enc, "st"); cbor_encode_uint(&enc, (uint64_t)st); }
    if (p >= 0)  { cbor_encode_cstr(&enc, "p");  cbor_encode_uint(&enc, (uint64_t)p); }
    size_t len = cbor_encoder_len(&enc);
    CHECK(len > 0);
    return len;
}

/* Dispatch one request through the REAL dispatcher and read its one framed
 * reply. The database's total_changes must not move across the call. */
static reply_t *call(const char *method, int st, int p) {
    size_t have = 0;
    nodus_frame_t fr;
    size_t req_len = build_req(method, st, p);
    const int changes_before = sqlite3_total_changes(g_fx.w->db);

    nodus_witness_handle_dnac(g_fx.w, g_fx.conn, g_req, req_len, method, 7);
    CHECK(sqlite3_total_changes(g_fx.w->db) == changes_before);   /* no write */
    for (;;) {
        ssize_t n = read(g_fx.sv[1], g_rx + have, sizeof(g_rx) - have);
        if (n > 0) { have += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (g_fx.conn->wpos < g_fx.conn->wlen) {
            ssize_t w = write(g_fx.sv[0], g_fx.conn->wbuf + g_fx.conn->wpos,
                              g_fx.conn->wlen - g_fx.conn->wpos);
            if (w > 0) { g_fx.conn->wpos += (size_t)w; continue; }
            CHECK(w < 0 && (errno == EAGAIN || errno == EINTR));
            continue;
        }
        break;
    }
    CHECK(have > 0);
    CHECK(nodus_frame_decode(g_rx, have, &fr) == (int)have);
    memset(&g_rep, 0, sizeof(g_rep));
    CHECK(fr.payload_len <= sizeof(g_rep.payload));
    memcpy(g_rep.payload, fr.payload, fr.payload_len);
    g_rep.len = fr.payload_len;
    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    {
        const int drc = nodus_t2_decode(g_rep.payload, g_rep.len, &msg);
        if (drc != 0) {
            fprintf(stderr, "nodus_t2_decode rc=%d, reply length %zu, first "
                    "bytes:", drc, g_rep.len);
            for (size_t i = 0; i < g_rep.len && i < 32; i++)
                fprintf(stderr, " %02x", g_rep.payload[i]);
            fprintf(stderr, "\n");
        }
        CHECK(drc == 0);
    }
    g_rep.type = msg.type;
    g_rep.code = msg.error_code;
    nodus_t2_msg_free(&msg);
    return &g_rep;
}

static nodus_gov_proposals_t g_pl;

static void ask_props(int st, int p) {
    reply_t *r = call("dnac_gov_proposals", st, p);
    CHECK(r->type == 'r');
    CHECK(nodus_gov_proposals_decode(r->payload, r->len, &g_pl) == 0);
}

static const nodus_gov_proposal_t *find_prop(uint32_t pid, uint64_t eff) {
    for (uint32_t i = 0; i < g_pl.count; i++)
        if (g_pl.props[i].param_id == pid && g_pl.props[i].effective == eff)
            return &g_pl.props[i];
    return NULL;
}

/* ═══ B. dnac_gov_proposals ═══════════════════════════════════════════ */

#define TIPE   (4000ull * E_LEN)          /* the tip's epoch start          */
#define TIP    (TIPE + 3ull)

static uint64_t epoch_of_block(uint64_t b) { return (b / E_LEN) * E_LEN; }

static void t_proposals(void) {
    set_tip(TIP);
    /* the set governing the votes of tip + 1: snapshot(epoch of tip), four
     * seats keys 0..3 with powers 10, 20, 30, 40 */
    const int    a_idx[4]   = { 0, 1, 2, 3 };
    const uint64_t a_coins[4] = { 10, 20, 30, 40 };
    plant_snapshot(TIPE, 4, a_idx, a_coins);
    /* the set a decided proposal was weighed in (tally block T - 1): keys
     * 1, 0, 3 with powers 7, 11, 13 — another order, another membership */
    const int    b_idx[3]   = { 1, 0, 3 };
    const uint64_t b_coins[3] = { 7, 11, 13 };

    /* the proposals (param, effective, value, proposal height, proposer,
     * status) — five, newest proposal height first when listed */
    const uint64_t ph_open = TIP - 2;
    ins_prop(5, TIP + W_LEN + 500, 100, ph_open, 0x01, DNAC_GOV_STATUS_OPEN);
    ins_prop(6, 5000, 55, 17000, 0x02, DNAC_GOV_STATUS_PASSED); /* no snap */
    ins_prop(5, 999999, 9, 300, 0x03, DNAC_GOV_STATUS_FAILED);
    ins_prop(4, 77777, 8, 200, 0x04, DNAC_GOV_STATUS_REJECTED);
    ins_prop(28, 123456, 1, 100, 0x05, DNAC_GOV_STATUS_PASSED);
    plant_snapshot(epoch_of_block(100 + W_LEN - 1), 3, b_idx, b_coins);
    plant_snapshot(epoch_of_block(200 + W_LEN - 1), 3, b_idx, b_coins);
    plant_snapshot(epoch_of_block(300 + W_LEN - 1), 3, b_idx, b_coins);
    CHECK(epoch_of_block(17000 + W_LEN - 1) != TIPE &&
          epoch_of_block(17000 + W_LEN - 1) != epoch_of_block(100 + W_LEN - 1) &&
          epoch_of_block(17000 + W_LEN - 1) != epoch_of_block(300 + W_LEN - 1));
    /* votes — the OPEN one: k0 yes, k1 no, k2 no-with-veto, k5 yes (not a
     * seat); the passed (28): k1 yes, k0 abstain, k3 no, k2 yes (not a seat
     * of B) */
    ins_vote(5, TIP + W_LEN + 500, 0, DNAC_GOV_OPT_YES);
    ins_vote(5, TIP + W_LEN + 500, 1, DNAC_GOV_OPT_NO);
    ins_vote(5, TIP + W_LEN + 500, 2, DNAC_GOV_OPT_NO_WITH_VETO);
    ins_vote(5, TIP + W_LEN + 500, 5, DNAC_GOV_OPT_YES);
    ins_vote(28, 123456, 1, DNAC_GOV_OPT_YES);
    ins_vote(28, 123456, 0, DNAC_GOV_OPT_ABSTAIN);
    ins_vote(28, 123456, 3, DNAC_GOV_OPT_NO);
    ins_vote(28, 123456, 2, DNAC_GOV_OPT_YES);

    /* unfiltered: five, newest proposal height first */
    ask_props(-1, -1);
    CHECK(g_pl.tip == TIP && g_pl.tables == 1 && g_pl.total_power == 100 &&
          g_pl.more == 0 && g_pl.count == 5);
    CHECK(g_pl.props[0].proposal_height == ph_open &&
          g_pl.props[1].proposal_height == 17000 &&
          g_pl.props[2].proposal_height == 300 &&
          g_pl.props[3].proposal_height == 200 &&
          g_pl.props[4].proposal_height == 100);
    {   /* the OPEN proposal, weighed in the set governing tip + 1 */
        const nodus_gov_proposal_t *p = find_prop(5, TIP + W_LEN + 500);
        uint8_t fp[64];
        CHECK(p && p->status == DNAC_GOV_STATUS_OPEN && p->new_value == 100 &&
              p->tally_height == ph_open + W_LEN && p->nonce == 9);
        memset(fp, 0x01, 64);                 /* proposer bytes 0x01 x 64   */
        CHECK(memcmp(p->proposer, fp, 64) == 0);
        CHECK(p->weighed == 1 && p->votes == 4);
        CHECK(p->yes == 10 && p->no == 20 && p->abstain == 0 &&
              p->veto == 30 && p->total_power == 100);       /* k5 adds 0   */
    }
    {   /* a decided proposal, weighed in snapshot(T - 1) */
        const nodus_gov_proposal_t *p = find_prop(28, 123456);
        CHECK(p && p->status == DNAC_GOV_STATUS_PASSED && p->weighed == 2 &&
              p->tally_height == 100 + W_LEN && p->votes == 4);
        CHECK(p->yes == 7 && p->abstain == 11 && p->no == 13 &&
              p->veto == 0 && p->total_power == 31);        /* k2 not in B  */
    }
    {   /* a decided proposal with no vote rows */
        const nodus_gov_proposal_t *p = find_prop(4, 77777);
        CHECK(p && p->status == DNAC_GOV_STATUS_REJECTED && p->weighed == 2 &&
              p->votes == 0 && p->yes == 0 && p->no == 0 &&
              p->abstain == 0 && p->veto == 0 && p->total_power == 31);
    }
    {   /* a decided proposal whose snapshot is not stored */
        const nodus_gov_proposal_t *p = find_prop(6, 5000);
        CHECK(p && p->status == DNAC_GOV_STATUS_PASSED && p->weighed == 0 &&
              p->total_power == 0 && p->yes == 0);
    }
    /* filters */
    ask_props((int)DNAC_GOV_STATUS_PASSED, -1);
    CHECK(g_pl.count == 2 && g_pl.props[0].param_id == 6 &&
          g_pl.props[1].param_id == 28);
    ask_props(-1, 5);
    CHECK(g_pl.count == 2 && g_pl.props[0].param_id == 5 &&
          g_pl.props[0].status == DNAC_GOV_STATUS_OPEN &&
          g_pl.props[1].status == DNAC_GOV_STATUS_FAILED);
    ask_props((int)DNAC_GOV_STATUS_FAILED, 5);
    CHECK(g_pl.count == 1 && g_pl.props[0].effective == 999999);
    ask_props((int)DNAC_GOV_STATUS_OPEN, 6);
    CHECK(g_pl.count == 0 && g_pl.tables == 1);
    ask_props(-1, 0);                       /* parameter 0: nothing         */
    CHECK(g_pl.count == 0);
    /* a refused filter value is an error reply, never a silent default */
    {
        reply_t *r = call("dnac_gov_proposals", 7, -1);
        CHECK(r->type == 'e' && r->code == NODUS_ERR_PROTOCOL_ERROR);
        r = call("dnac_gov_proposals", 1, -1);
        CHECK(r->type == 'e' && r->code == NODUS_ERR_PROTOCOL_ERROR);
        r = call("dnac_gov_proposals", -1, 256);
        CHECK(r->type == 'e' && r->code == NODUS_ERR_PROTOCOL_ERROR);
    }

    /* the cap: 40 more OPEN rows of other proposers, heights between the
     * old ones and the tip */
    for (uint32_t i = 0; i < 40; i++)
        ins_prop(7, 1000 + i, 1, 30000 + i, (uint8_t)(0x10 + i),
                 DNAC_GOV_STATUS_OPEN);
    ask_props(-1, -1);
    CHECK(g_pl.count == NODUS_GOV_PROPOSALS_MAX && g_pl.more == 1);
    CHECK(g_pl.props[0].proposal_height == ph_open);
    for (uint32_t i = 1; i < g_pl.count; i++)
        CHECK(g_pl.props[i].proposal_height == 30000 + 40 - i);
    ask_props((int)DNAC_GOV_STATUS_PASSED, -1);        /* paged by filter   */
    CHECK(g_pl.count == 2 && g_pl.more == 0);
    run_sql("DELETE FROM v2_gov_proposals WHERE pkey >= x'00000007' AND "
            "pkey < x'00000008'");

    /* a node without the S22 tables: an empty list, not a fault */
    run_sql("DROP TABLE v2_gov_votes");
    run_sql("DROP TABLE v2_gov_proposals");
    ask_props(-1, -1);
    CHECK(g_pl.tables == 0 && g_pl.count == 0 && g_pl.more == 0);
    printf("  B. dnac_gov_proposals: sets, order, filters, cap, no write  OK\n");
}

/* ═══ C. dnac_upgrade_gauge ═══════════════════════════════════════════ */

static int g_lookup_mode;

static int lookup_fx(nodus_witness_t *w, const uint8_t pk[NODUS_PK_BYTES],
                     nodus_witness_p2p_build_t *out) {
    (void)w;
    memset(out, 0, sizeof(*out));
    int ki = -1;
    for (int i = 0; i < 4; i++) {
        uint8_t k[2592];
        seat_pk(i, k);
        if (memcmp(k, pk, NODUS_PK_BYTES) == 0) ki = i;
    }
    CHECK(ki >= 0);
    if (g_lookup_mode == 1) return ki == 1 ? 9 : 2;     /* a garbage code    */
    if (g_lookup_mode == 2) return 2;                   /* nobody connected  */
    switch (ki) {
    case 0: snprintf(out->version, sizeof(out->version), "0.26.37");
            out->app = 0; return 0;
    case 1: snprintf(out->version, sizeof(out->version), "0.26.40");
            out->app = 0; return 1;
    case 3: snprintf(out->version, sizeof(out->version), "0.26.37");
            out->app = 0; return 0;
    default: return 2;
    }
}

static nodus_upgrade_gauge_t g_ug;

static void ask_gauge(void) {
    reply_t *r = call("dnac_upgrade_gauge", -1, -1);
    CHECK(r->type == 'r');
    CHECK(nodus_upgrade_gauge_decode(r->payload, r->len, &g_ug) == 0);
}

static void t_gauge(void) {
    nodus_witness_gauge_lookup_set(lookup_fx);
    g_lookup_mode = 0;
    /* the table above was dropped; the S22 tables are not read here. The
     * tip's snapshot is still planted (t_proposals). */
    ask_gauge();
    CHECK(g_ug.tip == TIP && g_ug.total_power == 100 && g_ug.n_seats == 4);
    {
        uint8_t fp[64];
        for (int i = 0; i < 4; i++) {
            seat_fp(i, fp);
            CHECK(memcmp(g_ug.seats[i].fingerprint, fp, 64) == 0);
            CHECK(g_ug.seats[i].power == (uint64_t)(10 * (i + 1)));
        }
    }
    CHECK(g_ug.seats[0].state == NODUS_GAUGE_SEAT_PEER &&
          strcmp(g_ug.seats[0].version, "0.26.37") == 0);
    CHECK(g_ug.seats[1].state == NODUS_GAUGE_SEAT_SELF &&
          strcmp(g_ug.seats[1].version, "0.26.40") == 0);
    CHECK(g_ug.seats[2].state == NODUS_GAUGE_SEAT_UNKNOWN &&
          g_ug.seats[2].version[0] == '\0' && g_ug.seats[2].app == 0);
    CHECK(g_ug.seats[3].state == NODUS_GAUGE_SEAT_PEER);
    CHECK(g_ug.n_builds == 2);
    CHECK(strcmp(g_ug.builds[0].version, "0.26.37") == 0 &&
          g_ug.builds[0].power == 50 && g_ug.builds[0].seats == 2);
    CHECK(strcmp(g_ug.builds[1].version, "0.26.40") == 0 &&
          g_ug.builds[1].power == 20 && g_ug.builds[1].seats == 1);
    CHECK(g_ug.unknown_power == 30 && g_ug.unknown_seats == 1);

    /* a lookup code outside {0, 1} reads as unknown (nothing to show) */
    g_lookup_mode = 1;
    ask_gauge();
    CHECK(g_ug.n_builds == 0 && g_ug.unknown_seats == 4 &&
          g_ug.unknown_power == 100);
    for (uint32_t i = 0; i < g_ug.n_seats; i++)
        CHECK(g_ug.seats[i].state == NODUS_GAUGE_SEAT_UNKNOWN);
    /* nobody connected: every seat unknown, the power still listed */
    g_lookup_mode = 2;
    ask_gauge();
    CHECK(g_ug.n_builds == 0 && g_ug.unknown_seats == 4 &&
          g_ug.total_power == 100);

    /* the gauge gates nothing: this node's own handlers keep answering the
     * proposals read the same way after it */
    ask_props(-1, -1);

    /* epoch 0 has no stored snapshot: NOT_FOUND, not a made-up answer (the
     * row is deleted first so the case does not depend on whether a fresh
     * chain database seeds one) */
    run_sql("DELETE FROM validator_set_snapshots WHERE epoch_start = 0");
    set_tip(3);
    {
        reply_t *r = call("dnac_upgrade_gauge", -1, -1);
        CHECK(r->type == 'e' && r->code == NODUS_ERR_NOT_FOUND);
    }
    set_tip(TIP);
    nodus_witness_gauge_lookup_set(NULL);
    printf("  C. dnac_upgrade_gauge: builds, unknown seats, epoch 0, "
           "no write  OK\n");
}

/* ═══ D. decoder refusals over crafted replies ════════════════════════ */

static uint8_t g_cr[1 << 15];
static size_t  g_cr_len;

/* {t:7, y:"r", q:<method>, r:<map of `n` keys, the caller writes them>} */
static void cr_begin(cbor_encoder_t *enc, const char *method, size_t n) {
    cbor_encoder_init(enc, g_cr, sizeof(g_cr));
    cbor_encode_map(enc, 4);
    cbor_encode_cstr(enc, "t"); cbor_encode_uint(enc, 7);
    cbor_encode_cstr(enc, "y"); cbor_encode_cstr(enc, "r");
    cbor_encode_cstr(enc, "q"); cbor_encode_cstr(enc, method);
    cbor_encode_cstr(enc, "r"); cbor_encode_map(enc, n);
}

static void cr_prop(cbor_encoder_t *enc, int status, int extra_key) {
    cbor_encode_map(enc, extra_key ? 16 : 15);
    cbor_encode_cstr(enc, "pid");  cbor_encode_uint(enc, 5);
    cbor_encode_cstr(enc, "eff");  cbor_encode_uint(enc, 77);
    cbor_encode_cstr(enc, "nv");   cbor_encode_uint(enc, 1);
    cbor_encode_cstr(enc, "ph");   cbor_encode_uint(enc, 2);
    cbor_encode_cstr(enc, "t");    cbor_encode_uint(enc, 3);
    cbor_encode_cstr(enc, "nc");   cbor_encode_uint(enc, 4);
    uint8_t pr[64];
    memset(pr, 0x5A, sizeof(pr));
    cbor_encode_cstr(enc, "pr");   cbor_encode_bstr(enc, pr, 64);
    cbor_encode_cstr(enc, "st");   cbor_encode_uint(enc, (uint64_t)status);
    cbor_encode_cstr(enc, "nvt");  cbor_encode_uint(enc, 0);
    cbor_encode_cstr(enc, "src");  cbor_encode_uint(enc, 1);
    cbor_encode_cstr(enc, "y");    cbor_encode_uint(enc, 0);
    cbor_encode_cstr(enc, "n");    cbor_encode_uint(enc, 0);
    cbor_encode_cstr(enc, "a");    cbor_encode_uint(enc, 0);
    cbor_encode_cstr(enc, "v");    cbor_encode_uint(enc, 0);
    cbor_encode_cstr(enc, "tot");  cbor_encode_uint(enc, 10);
    if (extra_key) { cbor_encode_cstr(enc, "zz"); cbor_encode_uint(enc, 1); }
}

/* variant: 0 valid; 1 status 7; 2 a proposal map with an extra key; 3 the
 * top map repeats "tip"; 4 "props" missing */
static size_t craft_props(int variant) {
    cbor_encoder_t enc;
    cr_begin(&enc, "dnac_gov_proposals", variant == 3 ? 6 : 5);
    cbor_encode_cstr(&enc, "tip");  cbor_encode_uint(&enc, 10);
    if (variant == 3) { cbor_encode_cstr(&enc, "tip"); cbor_encode_uint(&enc, 11); }
    cbor_encode_cstr(&enc, "tb");   cbor_encode_uint(&enc, 1);
    cbor_encode_cstr(&enc, "tp");   cbor_encode_uint(&enc, 10);
    cbor_encode_cstr(&enc, "more"); cbor_encode_bool(&enc, false);
    if (variant == 4) {
        cbor_encode_cstr(&enc, "zz"); cbor_encode_uint(&enc, 0);
    } else {
        cbor_encode_cstr(&enc, "props");
        cbor_encode_array(&enc, 1);
        cr_prop(&enc, variant == 1 ? 7 : 3, variant == 2);
    }
    g_cr_len = cbor_encoder_len(&enc);
    CHECK(g_cr_len > 0);
    return g_cr_len;
}

static void cr_seat(cbor_encoder_t *enc, int ki, uint64_t pw, int state,
                    const char *ver) {
    uint8_t fp[64];
    seat_fp(ki, fp);
    cbor_encode_map(enc, 5);
    cbor_encode_cstr(enc, "fp");  cbor_encode_bstr(enc, fp, 64);
    cbor_encode_cstr(enc, "pw");  cbor_encode_uint(enc, pw);
    cbor_encode_cstr(enc, "st");  cbor_encode_uint(enc, (uint64_t)state);
    cbor_encode_cstr(enc, "ver"); cbor_encode_cstr(enc, ver);
    cbor_encode_cstr(enc, "app"); cbor_encode_uint(enc, 0);
}

/* two seats (powers 10 and 20): one on "v1", one unknown. variant: 0 valid;
 * 1 the unknown seat announced "x"; 2 the build row's power is 11; 3 the
 * build row's seat count is 2; 4 the "unk" row is missing; 5 total power
 * does not add up; 6 an out-of-range state (3) */
static size_t craft_gauge(int variant) {
    cbor_encoder_t enc;
    cr_begin(&enc, "dnac_upgrade_gauge", variant == 4 ? 4 : 5);
    cbor_encode_cstr(&enc, "tip");  cbor_encode_uint(&enc, 10);
    cbor_encode_cstr(&enc, "tp");
    cbor_encode_uint(&enc, variant == 5 ? 31 : 30);
    cbor_encode_cstr(&enc, "seats");
    cbor_encode_array(&enc, 2);
    cr_seat(&enc, 0, 10, variant == 6 ? 3 : 0, "v1");
    cr_seat(&enc, 1, 20, 2, variant == 1 ? "x" : "");
    cbor_encode_cstr(&enc, "vers");
    cbor_encode_array(&enc, 1);
    cbor_encode_map(&enc, 4);
    cbor_encode_cstr(&enc, "ver"); cbor_encode_cstr(&enc, "v1");
    cbor_encode_cstr(&enc, "app"); cbor_encode_uint(&enc, 0);
    cbor_encode_cstr(&enc, "pw");  cbor_encode_uint(&enc, variant == 2 ? 11 : 10);
    cbor_encode_cstr(&enc, "n");   cbor_encode_uint(&enc, variant == 3 ? 2 : 1);
    if (variant != 4) {
        cbor_encode_cstr(&enc, "unk");
        cbor_encode_map(&enc, 2);
        cbor_encode_cstr(&enc, "pw"); cbor_encode_uint(&enc, 20);
        cbor_encode_cstr(&enc, "n");  cbor_encode_uint(&enc, 1);
    }
    g_cr_len = cbor_encoder_len(&enc);
    CHECK(g_cr_len > 0);
    return g_cr_len;
}

static void t_decoders(void) {
    static nodus_gov_proposals_t pl;
    static nodus_upgrade_gauge_t ug;
    /* the control: the valid crafted replies decode (a refusal below is the
     * variant's, not the builder's) */
    CHECK(nodus_gov_proposals_decode(g_cr, craft_props(0), &pl) == 0 &&
          pl.count == 1 && pl.props[0].status == 3 && pl.props[0].param_id == 5);
    CHECK(nodus_upgrade_gauge_decode(g_cr, craft_gauge(0), &ug) == 0 &&
          ug.n_seats == 2 && ug.n_builds == 1 && ug.unknown_seats == 1 &&
          ug.unknown_power == 20 && ug.total_power == 30);
    /* proposals */
    for (int v = 1; v <= 4; v++) {
        size_t n = craft_props(v);
        CHECK(nodus_gov_proposals_decode(g_cr, n, &pl) == -1);
        CHECK(pl.count == 0 && pl.tip == 0);               /* zeroed on -1  */
    }
    {
        size_t n = craft_props(0);
        CHECK(nodus_gov_proposals_decode(g_cr, n - 1, &pl) == -1);   /* cut */
        CHECK(nodus_gov_proposals_decode(g_cr, 0, &pl) == -1);
        CHECK(nodus_gov_proposals_decode(NULL, 10, &pl) == -1);
    }
    /* gauge */
    for (int v = 1; v <= 6; v++) {
        size_t n = craft_gauge(v);
        CHECK(nodus_upgrade_gauge_decode(g_cr, n, &ug) == -1);
        CHECK(ug.n_seats == 0 && ug.tip == 0);
    }
    {
        size_t n = craft_gauge(0);
        CHECK(nodus_upgrade_gauge_decode(g_cr, n - 1, &ug) == -1);
    }
    printf("  D. decoders: the node's bytes round-trip (B, C); crafted "
           "refusals  OK\n");
}

int main(void) {
    printf("test_gov_rpc (epoch length %u, window %u)\n",
           (unsigned)E_LEN, (unsigned)W_LEN);
    t_call_bytes();
#ifdef NODUS_EVM_ENABLED
    t_hooks_accept_cli_calls();
#else
    printf("  A (hooks). SKIPPED: built without NODUS_EVM_ENABLED — NOT a "
           "pass of the hook half\n");
#endif
    fx_open();
    t_proposals();
    t_gauge();
    fx_close();
    t_decoders();
    printf("ALL PASSED\n");
    return 0;
}
