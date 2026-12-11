/**
 * @file nodus/tests/test_ss_wire.c
 * @brief State sync: the 0x60 / 0x61 reactor registration behind node
 *        settings and the pinned joiner's decision (nodus_witness_p2p.h "the
 *        state sync reactor", nodus_witness_ss_wire.h; plan docs/plans/
 *        approved/2026-12-10-statesync.md §5.2, §5.4.5, U-17, DV-16).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  CHANNELS  three REAL p2p hosts (real keys, loopback listener, no peer
 *            dialed): both settings off, state_sync_serve on, state_sync_join
 *            on. The NodeInfo channel list they advertise (read from the
 *            NodeInfo bytes, nodus_witness_p2p_node_channels): the host with
 *            both OFF lists exactly today's set (0x40, 0x20-0x23, 0x30,
 *            0x70-0x73, 0x38) and none of 0x60 / 0x61 / 0x62; serve-on and
 *            join-on list that same set in the same order followed by 0x60,
 *            0x61 and the AD-5 range channel 0x62.
 *            nodus_witness_p2p_ss_channels is pure and agrees.
 *   BIND     the off host refuses a bind (CMT_REJECT: not registered); a
 *            registered host is not bound until a bind is made. (A bind with
 *            real rows is exercised by the witness init path; not covered
 *            here.)
 *   DECISION nodus_ss_wire_decide, the join's table: setting off, no
 *            reactor, an attempt already made or a non-empty store -> today's
 *            path; setting on + reactor + empty store + no attempt -> start;
 *            running -> wait; failed / no outcome / refused hand-off ->
 *            fallback; verified restore with a successful hand-off ->
 *            restored.
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  None (loopback sockets on ephemeral ports). ── LEAVES BEHIND ── /tmp/
 *  test_ss_wire_* removed on exit.
 * ── FALSELY PASS ───────────────────────────────────────────────────────
 *  The "today's set" is written here by hand from the file header of
 *  nodus_witness_p2p.h; a deliberate change of today's set must change this
 *  test too (that is the point: it pins the advertisement).
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "crypto/enc/qgp_mlkem.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_p2p.h"
#include "witness/nodus_witness_ss_wire.h"

static int g_bad;
#define CHECK(c, ...) do { if (!(c)) { g_bad++; \
    fprintf(stderr, "T-SSWIRE FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

/* ── the decision table ─────────────────────────────────────────────────── */
static void t_decide(void) {
    nss_join_in_t in;
    memset(&in, 0, sizeof(in));
    in.setting_join = true; in.reactor_registered = true; in.store_empty = true;
    CHECK(nodus_ss_wire_decide(&in) == NSS_JOIN_START, "on + reactor + empty "
          "store -> start");
    nss_join_in_t o = in; o.setting_join = false;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_TODAY, "setting off -> today");
    o = in; o.reactor_registered = false;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_TODAY, "no reactor -> today");
    o = in; o.tried = true;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_TODAY, "already tried -> today");
    o = in; o.store_empty = false;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_TODAY, "store not empty -> today");
    CHECK(nodus_ss_wire_decide(NULL) == NSS_JOIN_TODAY, "NULL -> today");
    o = in; o.active = true; o.syncing = true;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_WAIT, "running -> wait");
    o = in; o.active = true; o.outcome = 2;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_FALLBACK, "failed -> fallback");
    o = in; o.active = true; o.outcome = 0;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_FALLBACK, "no outcome -> fallback");
    o = in; o.active = true; o.outcome = 1; o.finish_ok = false;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_FALLBACK, "refused hand-off -> "
          "fallback");
    o = in; o.active = true; o.outcome = 1; o.finish_ok = true;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_RESTORED, "verified restore + "
          "hand-off -> restored");
    /* the attack lock (plan 4.4 item 3, K25-10): a locked node that would
     * start an attempt is refused; the lock changes nothing for a node that
     * would not join by state sync anyway, nor for a running attempt */
    o = in; o.locked = true;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_REFUSE, "locked + would "
          "start -> refused (no attempt, no adoption)");
    o = in; o.locked = true; o.setting_join = false;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_TODAY, "locked, setting off "
          "-> today (the lock is state sync's)");
    o = in; o.locked = true; o.tried = true;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_TODAY, "locked, already "
          "tried -> today");
    o = in; o.locked = true; o.active = true; o.syncing = true;
    CHECK(nodus_ss_wire_decide(&o) == NSS_JOIN_WAIT, "locked flag does not "
          "stop a running attempt (the caller never sets it then)");
}

/* ── hosts ──────────────────────────────────────────────────────────────── */
static uint8_t g_pk[QGP_DSA87_PUBLICKEYBYTES], g_sk[QGP_DSA87_SECRETKEYBYTES];
static char g_root[128];

static int ident_make(nodus_identity_t *id, int k) {
    uint8_t seed[32], coins[QGP_MLKEM1024_COINS_BYTES];
    memset(seed, 0x40 + k, sizeof(seed));
    if (qgp_dsa87_keypair_derand(g_pk, g_sk, seed) != 0) return -1;
    memset(id, 0, sizeof(*id));
    memcpy(id->pk.bytes, g_pk, NODUS_PK_BYTES);
    memcpy(id->sk.bytes, g_sk, QGP_DSA87_SECRETKEYBYTES);
    if (qgp_sha3_512(id->pk.bytes, NODUS_PK_BYTES, id->node_id.bytes) != 0)
        return -1;
    memset(coins, 0x90 + k, sizeof(coins));
    if (qgp_mlkem1024_keypair_derand(id->mlkem_pk, id->mlkem_sk, coins) != 0)
        return -1;
    id->has_mlkem = true;
    return 0;
}

static nodus_witness_p2p_t *host(nodus_witness_t *w, const nodus_identity_t *id,
                                 const char *tag) {
    static nodus_p2p_config_t cfg;
    uint8_t chain[32];
    char dir[200];
    memset(chain, 0x5C, sizeof(chain));
    snprintf(dir, sizeof(dir), "%s/%s", g_root, tag);
    mkdir(dir, 0700);
    nodus_p2p_config_default(&cfg);
    cfg.pex = false;
    cfg.addr_book_strict = false;
    cfg.allow_duplicate_ip = true;
    nodus_witness_p2p_params_t prm;
    memset(&prm, 0, sizeof(prm));
    prm.identity = id;
    prm.chain_id = chain;
    prm.cfg = &cfg;
    prm.listen_ip = "127.0.0.1";
    prm.listen_port = 0;
    prm.external_ip = "";
    prm.data_path = dir;
    prm.seq_dir = dir;
    prm.open_listener = true;
    return nodus_witness_p2p_new(w, &prm);
}

static int ab_list(const nodus_witness_p2p_t *p, uint8_t *out) {
    return (int)nodus_witness_p2p_node_channels(p, out);
}

static void t_hosts(void) {
    nodus_identity_t *id = calloc(1, sizeof(*id));
    nodus_witness_t *wo = calloc(1, sizeof(*wo));
    nodus_witness_t *ws = calloc(1, sizeof(*ws));
    nodus_witness_t *wj = calloc(1, sizeof(*wj));
    CHECK(id && wo && ws && wj, "alloc");
    if (!id || !wo || !ws || !wj) return;
    CHECK(ident_make(id, 1) == 0, "identity");
    ws->config.state_sync_serve = true;
    wj->config.state_sync_join = true;

    nodus_witness_p2p_t *po = host(wo, id, "off");
    nodus_witness_p2p_t *ps = host(ws, id, "serve");
    nodus_witness_p2p_t *pj = host(wj, id, "join");
    CHECK(po && ps && pj, "three hosts");
    if (!po || !ps || !pj) return;

    uint8_t lo[CMT_P2P_MAX_NUM_CHANNELS], ls[CMT_P2P_MAX_NUM_CHANNELS],
            lj[CMT_P2P_MAX_NUM_CHANNELS];
    int no = ab_list(po, lo), ns = ab_list(ps, ls), nj = ab_list(pj, lj);
    CHECK(no > 0, "the off host advertises channels (%d)", no);
    /* today's set (nodus_witness_p2p.h file header): block sync, the four
     * consensus channels, the mempool, the nodus reactors and evidence; PEX
     * (0x00) is appended by the host only when PEX is on (off here) */
    static const uint8_t today[] = { 0x40, 0x20, 0x21, 0x22, 0x23, 0x30,
                                     0x70, 0x71, 0x72, 0x73, 0x38 };
    const int nt = (int)sizeof(today);
    CHECK(no >= nt && memcmp(lo, today, sizeof(today)) == 0,
          "both settings off: today's channel list leads the NodeInfo (%d)", no);
    /* anything after today's set is the host's own trailer (PEX 0x00 when
     * on): it must stay LAST, after the state sync channels */
    for (int i = 0; i < no; i++)
        CHECK(lo[i] != 0x60 && lo[i] != 0x61 && lo[i] != 0x62,
              "off host lists 0x%02x", lo[i]);
    CHECK(ns == no + 3 && no >= nt && memcmp(ls, today, sizeof(today)) == 0 &&
          ls[nt] == 0x60 && ls[nt + 1] == 0x61 && ls[nt + 2] == 0x62 &&
          memcmp(ls + nt + 3, lo + nt, (size_t)(no - nt)) == 0,
          "serve on: today's list, 0x60, 0x61, 0x62, then the host's trailer (%d)",
          ns);
    CHECK(nj == no + 3 && no >= nt && memcmp(lj, today, sizeof(today)) == 0 &&
          lj[nt] == 0x60 && lj[nt + 1] == 0x61 && lj[nt + 2] == 0x62 &&
          memcmp(lj + nt + 3, lo + nt, (size_t)(no - nt)) == 0,
          "join on: today's list, 0x60, 0x61, 0x62, then the host's trailer (%d)",
          nj);
    CHECK(!nodus_witness_p2p_ss_enabled(po) && nodus_witness_p2p_ss_enabled(ps) &&
          nodus_witness_p2p_ss_enabled(pj), "registered only with a setting");

    uint8_t ids[3];
    CHECK(nodus_witness_p2p_ss_channels(false, false, ids) == 0 &&
          nodus_witness_p2p_ss_channels(true, false, ids) == 3 &&
          ids[0] == 0x60 && ids[1] == 0x61 && ids[2] == 0x62 &&
          nodus_witness_p2p_ss_channels(false, true, ids) == 3 &&
          nodus_witness_p2p_ss_channels(true, true, ids) == 3,
          "the pure channel function");

    /* bind: refused without registration; once with it */
    cmt_ss_config_t cc;
    cmt_ss_config_default(&cc);
    cmt_ss_host_t rows;
    memset(&rows, 0, sizeof(rows));
    CHECK(nodus_witness_p2p_ss_bind(po, &cc, &rows) == CMT_REJECT,
          "the off host refuses a bind");
    CHECK(!nodus_witness_p2p_ss_bound(ps), "not bound yet");
    nodus_witness_p2p_free(po);
    nodus_witness_p2p_free(ps);
    nodus_witness_p2p_free(pj);
    free(wo); free(ws); free(wj); free(id);
}

int main(void) {
    snprintf(g_root, sizeof(g_root), "/tmp/test_ss_wire_XXXXXX");
    if (!mkdtemp(g_root)) return 1;
    t_decide();
    t_hosts();
    char cmd[200];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    if (system(cmd) != 0) { /* leftover reported by ls */ }
    if (g_bad) { fprintf(stderr, "T-SSWIRE: %d failure(s)\n", g_bad); return 1; }
    printf("T-SSWIRE: PASS\n");
    return 0;
}
