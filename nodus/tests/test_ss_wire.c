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
 *   PEER CH  two connected hosts (A serve on, B off; B dials A): each reads
 *            the OTHER's NodeInfo through nodus_witness_p2p_peer_has_channel -
 *            B sees 0x60 / 0x61 / 0x62 on A, A sees none of them on B, both
 *            see 0x70; an unknown peer / no host / no id answers false. The
 *            poll loop is bounded by a count of rounds.
 *   LOCK     nodus_ss_wire_try_begin with the attack lock file in the data
 *            directory (plan 4.4 item 3): returns 2, the joiner is halted
 *            and the bundle dropped, nothing derived / started / adopted, the
 *            lock stays; a second call does nothing; with the setting OFF the
 *            call touches nothing (0, no attempt recorded).
 *   DECISION also the NSS_JOIN_REFUSE rows (locked).
 *   ARM      (plan 5.5 G-C2) nodus_witness_v2_join_arm removes the scratch
 *            directories of a killed attempt (.v2join.restore, .v2join.tmp,
 *            with files, a sidecar and the nested archive directory) for a
 *            node with the pin - still a joiner with state_sync_join off, and
 *            a node that already holds the adopted chain - and leaves a node
 *            with no pin alone.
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
#include "witness/nodus_witness_host.h"
#include "witness/nodus_witness_v2_join.h"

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

/* nodus_witness_p2p_peer_has_channel over a live connection (plan 4.4 item 1:
 * a witness is a peer that ANSWERS the range request). A has state_sync_serve
 * on, B has both settings off; B dials A. Each side reads the OTHER's
 * NodeInfo: B sees 0x62 on A (and 0x70, today's channel), A does not see 0x62
 * on B (but sees 0x70); an unknown peer and a missing host answer false.
 * The poll loop is bounded by a COUNT of rounds, not by time. */
static void t_peer_channel(void) {
    nodus_identity_t *ia = calloc(1, sizeof(*ia)), *ib = calloc(1, sizeof(*ib));
    nodus_witness_t *wa = calloc(1, sizeof(*wa)), *wb = calloc(1, sizeof(*wb));
    nodus_witness_p2p_t *pa = NULL, *pb = NULL;
    static nodus_p2p_config_t cfgb;
    nodus_witness_p2p_params_t prm;
    uint8_t chain[32];
    char dirb[200], dial[CMT_P2P_NETADDR_STR_MAX];
    char ida[CMT_P2P_ID_CAP], idb[CMT_P2P_ID_CAP];
    int i;

    CHECK(ia && ib && wa && wb, "alloc");
    if (!ia || !ib || !wa || !wb) return;
    CHECK(ident_make(ia, 4) == 0 && ident_make(ib, 5) == 0, "identities");
    wa->config.state_sync_serve = true;
    pa = host(wa, ia, "pcA");
    CHECK(pa != NULL, "host A (serve on)");
    if (!pa) goto out;
    snprintf(ida, sizeof(ida), "%s", nodus_witness_p2p_id(pa));
    snprintf(dial, sizeof(dial), "%s@127.0.0.1:%u", ida,
             (unsigned)nodus_witness_p2p_listen_port(pa));

    memset(chain, 0x5C, sizeof(chain));
    snprintf(dirb, sizeof(dirb), "%s/pcB", g_root);
    (void)mkdir(dirb, 0700);
    nodus_p2p_config_default(&cfgb);
    cfgb.pex = false;
    cfgb.addr_book_strict = false;
    cfgb.allow_duplicate_ip = true;
    CHECK(nodus_p2p_config_add_persistent(&cfgb, dial) == 0, "B dials A");
    memset(&prm, 0, sizeof(prm));
    prm.identity = ib;
    prm.chain_id = chain;
    prm.cfg = &cfgb;
    prm.listen_ip = "127.0.0.1";
    prm.listen_port = 0;
    prm.external_ip = "";
    prm.data_path = dirb;
    prm.seq_dir = dirb;
    prm.open_listener = true;
    pb = nodus_witness_p2p_new(wb, &prm);
    CHECK(pb != NULL, "host B (both settings off)");
    if (!pb) goto out;
    snprintf(idb, sizeof(idb), "%s", nodus_witness_p2p_id(pb));

    for (i = 0; i < 400; i++) {
        nodus_witness_p2p_poll(pa, 10);
        nodus_witness_p2p_poll(pb, 10);
        if (nodus_witness_p2p_has_peer(pb, ida) &&
            nodus_witness_p2p_has_peer(pa, idb))
            break;
    }
    CHECK(nodus_witness_p2p_has_peer(pb, ida) &&
          nodus_witness_p2p_has_peer(pa, idb), "B and A are connected");
    CHECK(nodus_witness_p2p_peer_has_channel(pb, ida, 0x62) &&
          nodus_witness_p2p_peer_has_channel(pb, ida, 0x60),
          "B sees the state sync channels on A");
    CHECK(nodus_witness_p2p_peer_has_channel(pb, ida, 0x70),
          "and today's channels");
    CHECK(!nodus_witness_p2p_peer_has_channel(pa, idb, 0x62) &&
          !nodus_witness_p2p_peer_has_channel(pa, idb, 0x60),
          "A does NOT see 0x62 on B: B cannot answer a range request");
    CHECK(nodus_witness_p2p_peer_has_channel(pa, idb, 0x70),
          "A sees today's channels on B");
    CHECK(!nodus_witness_p2p_peer_has_channel(pa, "no-such-peer", 0x70) &&
          !nodus_witness_p2p_peer_has_channel(NULL, ida, 0x70) &&
          !nodus_witness_p2p_peer_has_channel(pa, NULL, 0x70),
          "an unknown peer, no host, no id: false");
out:
    nodus_witness_p2p_free(pa);
    nodus_witness_p2p_free(pb);
    free(wa); free(wb); free(ia); free(ib);
}

/* The attack lock through try_begin (plan 4.4 item 3, K25-10): a join-on node
 * with a complete bundle and the lock file in its data directory is REFUSED
 * (2): the joiner is halted, the bundle dropped, nothing derived, nothing
 * adopted, nothing started; a node with the setting OFF is not touched at all
 * (0, no attempt recorded). The lock is read from the data directory only:
 * no chain, no peer, no derivation is needed. */
static void t_lock(void) {
    nodus_identity_t *id = calloc(1, sizeof(*id));
    nodus_witness_t *wj = calloc(1, sizeof(*wj));
    nodus_witness_t *wf = calloc(1, sizeof(*wf));
    char dir[200], lock[260];
    FILE *f;

    CHECK(id && wj && wf, "alloc");
    if (!id || !wj || !wf) return;
    CHECK(ident_make(id, 3) == 0, "identity");
    snprintf(dir, sizeof(dir), "%s/lockdir", g_root);
    CHECK(mkdir(dir, 0700) == 0, "data directory");
    snprintf(lock, sizeof(lock), "%s/%s", dir, NSS_WIRE_LOCK_FILE);
    f = fopen(lock, "w");
    CHECK(f != NULL, "the lock file");
    if (f) { fputs("state sync attack lock\n", f); fclose(f); }

    wj->config.state_sync_join = true;
    snprintf(wj->data_path, sizeof(wj->data_path), "%s", dir);
    wj->p2p = host(wj, id, "lockhost");
    CHECK(wj->p2p != NULL && nodus_ss_wire_bind(wj) == 0 &&
          wj->ss_app != NULL && nodus_witness_p2p_ss_bound(wj->p2p),
          "a join-on host with the reactor bound");
    if (wj->p2p == NULL) goto out;
    wj->v2_join.active = 1;
    wj->v2_join.acc = malloc(8);
    wj->v2_join.acc_len = wj->v2_join.acc_total = 8;
    if (wj->v2_join.acc) memset(wj->v2_join.acc, 0x5a, 8);
    CHECK(nodus_ss_wire_try_begin(wj) == 2, "locked: the join is refused");
    CHECK(!wj->v2_join.active && wj->v2_join.acc == NULL &&
          wj->v2_join.acc_len == 0, "the joiner is halted and the bundle "
          "dropped");
    CHECK(wj->v2_join.ss_tried && !wj->v2_join.ss_active &&
          wj->v2_join.ss_derived == NULL && wj->v2_join.ss_run == NULL &&
          wj->ss_bf_client == NULL, "nothing derived, nothing started");
    CHECK(access(lock, F_OK) == 0, "the lock stays until the operator wipes it");
    CHECK(nodus_ss_wire_try_begin(wj) == 0, "a second call does nothing");

    /* the setting OFF: the lock file is not even read */
    wf->config.state_sync_join = false;
    snprintf(wf->data_path, sizeof(wf->data_path), "%s", dir);
    wf->v2_join.active = 1;
    CHECK(nodus_ss_wire_try_begin(wf) == 0 && wf->v2_join.active &&
          !wf->v2_join.ss_tried, "setting off: today's path, untouched");
out:
    /* the production order: the host first, then the application */
    nodus_witness_p2p_free(wj->p2p);
    wj->p2p = NULL;
    nodus_ss_wire_free(wj);
    free(wj->v2_join.acc);
    free(wj); free(wf); free(id);
}

/* SS-5 (plan 5.5, G-C2: a crash never requires manual deletion). The scratch
 * of a join attempt that was killed - the restore database directory and the
 * derivation directory - is removed at the next start of a node that has the
 * pin: while it is still a joiner, and also after it already holds the
 * adopted chain, and also with state_sync_join off. A node with NO pin is not
 * touched, and a node that never ran a join (no such directories) is
 * unchanged. The directories are real, with files and a nested `archive`
 * directory as create_chain_db leaves them. */
static int mkfile(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fputs("x", f);
    fclose(f);
    return 0;
}

static void plant_scratch(const char *data)
{
    char p[300];

    snprintf(p, sizeof(p), "%s/.v2join.restore", data);
    (void)mkdir(p, 0700);
    snprintf(p, sizeof(p), "%s/.v2join.restore/witness_ab.db", data);
    (void)mkfile(p);
    snprintf(p, sizeof(p), "%s/.v2join.restore/witness_ab.db-wal", data);
    (void)mkfile(p);
    snprintf(p, sizeof(p), "%s/.v2join.tmp", data);
    (void)mkdir(p, 0700);
    snprintf(p, sizeof(p), "%s/.v2join.tmp/archive", data);
    (void)mkdir(p, 0700);
    snprintf(p, sizeof(p), "%s/.v2join.tmp/archive/a", data);
    (void)mkfile(p);
    snprintf(p, sizeof(p), "%s/.v2join.tmp/witness_ab.db", data);
    (void)mkfile(p);
}

static bool scratch_present(const char *data)
{
    char p[300];

    snprintf(p, sizeof(p), "%s/.v2join.restore", data);
    if (access(p, F_OK) == 0) return true;
    snprintf(p, sizeof(p), "%s/.v2join.tmp", data);
    return access(p, F_OK) == 0;
}

static void t_arm_clears_scratch(void)
{
    nodus_witness_t *w = calloc(1, sizeof(*w));
    nodus_witness_host_t host;
    char dir[200];
    int rc;

    CHECK(w != NULL, "alloc");
    if (!w) return;
    memset(&host, 0, sizeof(host));
    w->host = &host;
    snprintf(dir, sizeof(dir), "%s/armdir", g_root);
    CHECK(mkdir(dir, 0700) == 0, "data directory");
    snprintf(w->data_path, sizeof(w->data_path), "%s", dir);

    /* no pin: not a joiner, nothing touched */
    plant_scratch(dir);
    CHECK(nodus_witness_v2_join_arm(w) == 0 && scratch_present(dir),
          "no pin: the scratch is left alone");

    /* a pin, still a joiner (no chain open), state_sync_join OFF */
    host.config.has_v2_genesis_pin = true;
    w->config.state_sync_join = false;
    rc = nodus_witness_v2_join_arm(w);
    CHECK(rc == 1 && !scratch_present(dir), "a pinned joiner: the scratch of "
          "the killed attempt is removed (setting off)");
    nodus_witness_v2_join_halt(w);

    /* a pin and a chain already open (the attempt got as far as adoption) */
    plant_scratch(dir);
    CHECK(scratch_present(dir), "scratch planted again");
    {
        sqlite3 *db = NULL;
        CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "a database");
        w->db = db;
        rc = nodus_witness_v2_join_arm(w);
        CHECK(rc == 0 && !scratch_present(dir), "a node that holds the "
              "adopted chain: the scratch is removed, not a joiner");
        w->db = NULL;
        if (db) sqlite3_close(db);
    }

    /* nothing to clear: unchanged */
    rc = nodus_witness_v2_join_arm(w);
    CHECK(rc == 1 && !scratch_present(dir), "no scratch: nothing happens");
    nodus_witness_v2_join_halt(w);
    free(w);
}

int main(void) {
    snprintf(g_root, sizeof(g_root), "/tmp/test_ss_wire_XXXXXX");
    if (!mkdtemp(g_root)) return 1;
    t_decide();
    t_hosts();
    t_peer_channel();
    t_lock();
    t_arm_clears_scratch();
    char cmd[200];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    if (system(cmd) != 0) { /* leftover reported by ls */ }
    if (g_bad) { fprintf(stderr, "T-SSWIRE: %d failure(s)\n", g_bad); return 1; }
    printf("T-SSWIRE: PASS\n");
    return 0;
}
