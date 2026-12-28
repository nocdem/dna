/**
 * @file nodus/tests/test_light_storage_host.c
 * @brief Light storage node, package 7 step 2, plan rows T11 to T13 (and the
 *        host side of T9) of docs/plans/approved/2026-12-23-light-storage-
 *        node.md section 10: tools/nodus_light_storage_host.c, compiled into
 *        this test with the hub and the chain side.
 *
 * ── THE CONTEXT ─────────────────────────────────────────────────────────
 * The test is the chain thread. Contexts are built BY HAND with exactly the
 * fields the host reads (set(H), set(H-E), the published segments, the holders
 * of each, the hold list, the proven registry rows of the askers, the seats of
 * H + 2) and published to the hub. How a context is built from proofs is T3
 * (test_storage_assign_verify) and test_light_storage_chain; this test proves
 * what the host does with one. The context is freed by nodus_sa_ctx_free.
 *
 * ── THE CASES ───────────────────────────────────────────────────────────
 *  table    every row of the table of 5.10 (every state of the hub) with the
 *           eight things it decides; the disk and the lost database as rows.
 *  probe    nlsh_probe_check, the checks of nodus_witness_stprobe_serve in its
 *           order, one refusal each; an epoch not verified yet and seats not
 *           known are HELD, never refused; an older epoch is UNKNOWN_SET.
 *  file     nlsh_file_check, the order of 5.9 "Files", one refusal each; a
 *           stranger never reaches the hub's table; paused from a verified
 *           header of a NEWER EPOCH (a newer header of the same epoch pauses
 *           nothing); an asker whose status is not in the proof is
 *           handed to the hub; the hold list decides the last.
 *  delete   nlsh_delete_next: the table's "no", every condition of the
 *           retention, the height that moved.
 *  db       both threads on ONE handle of storage.db under ONE mutex: no
 *           false disk error; the negative control opens a second handle and
 *           shows the error the mutex prevents (the busy time-out is 0).
 *
 *  wire 1-9 REAL hosts: the validator is dialled, a member connects, a
 *           stranger is dropped (1); status heights, asked once (2); 0x40
 *           no status and no block (3); a probe held until its context comes
 *           (4) and one whose deadline passes (5); a file: unknown set before
 *           any read, no database row = no read, one read after admission,
 *           paused by a header of a newer epoch (6); a peer that enters the sets
 *           connects and one that leaves is dropped (7); seats not known are
 *           held and probes are not paused by a newer header (8; probes were
 *           never paused by a header, files are paused by a newer epoch); locked
 *           client closes the host (9).
 *  wire 10-11 (P1, P2) the gap of a probe is stamped at intake: a refused
 *           probe limits the next (RATE, nothing read), after the gap it is
 *           looked at again, a held probe is not refused by its own stamp; only
 *           a validator or pin's held probe asks the chain side for a refresh,
 *           and one whose hold ended behind a newer context that does not
 *           reach its epoch is blocked for NLSH_WISH_BLOCK_NS.
 *  reach 1-3 four checkers dial back: reachable, the address taken once; the
 *           listener shut: PORT CLOSED, no address; two checkers: unknown. In 2
 *           and 3 the node is not registered: only mode 0 can answer.
 *  reach K3-K5 the same registered node while it runs: its port closes and opens
 *           again (the checkers' question of the epoch says so); it opens again
 *           within the epoch (the checkers' own repeat finds it, no check in mode
 *           0 comes in between; the light host's clock is moved 301 s ahead); its
 *           address changes while there is always a checker connected (noticed
 *           because four checkers see another address, not because one or three
 *           do; taken after a check in mode 0;
 *           the checkers then dial the new record's address in mode 1).
 *  reach K6 (runs before K5) it stays closed for all three dials of an epoch:
 *           after the third, not before, the light node's own timer runs again.
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  E = DNAC_EPOCH_LENGTH of the build. Hosts on 127.0.0.2 to 127.0.0.13, ports
 *  chosen by the kernel, production filters (allow_duplicate_ip off), only
 *  addr_book_strict off; PEX with its production period. Waits are bounded by a condition
 *  and a time in ms, never by a count of passes (a message costs the 100 ms
 *  flush throttle). reach 3 waits the 20 s round of the module by the clock.
 *
 * ── LEAVES ──────────────────────────────────────────────────────────────
 *  A mkdtemp directory under $TMPDIR (host address books, sequence files, two
 *  storage.db files, empty segment directories), removed at the end.
 *
 * ── HOW A CASE CAN PASS FALSELY ─────────────────────────────────────────
 *  The hand-built context is not what the chain thread publishes: the two are
 *  checked against each other only by the host using the real nodus_sa_*
 *  functions on a real nodus_sa_ctx_t. The stranger's refusal could be a dial
 *  that never happened: wire 7 makes the same host connect once it is a
 *  member (the control). A held probe answered "no blocks" proves the order,
 *  not a sample from a file: no segment file exists in this test (so the
 *  answer of a real sample and nlsh_file_piece against the full node's reader
 *  are NOT covered here).
 *
 * ── THE SINGLE LINE THAT BREAKS EACH CASE (tools/nodus_light_storage_host.c)
 *  table   nlsh_decide: `c.files = 1` on the NLS_ST_NO_PROOF row.
 *  probe   nlsh_probe_check: return ANSWER where seats are unknown; swap the
 *          order of set hash and membership; `req->epoch_start < c->boundary`
 *          to `<=`.
 *  file    nlsh_file_check: move nls_request_asker above the membership test
 *          (stranger reaches the hub); drop the nls_files_allowed test; test
 *          `g->state != PROVEN` removed.
 *  delete  nlsh_delete_next: drop the `!caps->del` line.
 *  wire 1  pol_peer_class: return PEER_CLASS_MEMBER always.
 *  wire 4  run_probe: refuse instead of hold when the epoch is above.
 *  wire 5  poll_held: drop the `now >= p->hold_until_ns` test.
 *  wire 6  r_recv_73: file_trusted returns 1; or drop the second
 *          nls_files_allowed.
 *  wire 7  refresh_view: skip nodus_p2p_host_sets_changed.
 *  wire 8  nlsh_probe_check: seats unknown refuses instead of holding.
 *  wire 10 run_probe: stamp `p->last_probe_ns` only in answer_probe again.
 *  wire 11 probe_wish: drop the `!e->pin` test (a member causes a refresh);
 *          or drop the `w->block_until_ns` test / wish_judge in poll_held (b);
 *          `w->hh` taken anew with every probe (c); r_remove_peer clearing
 *          h->wishes (d); the `now - w->since_ns` test (e).
 *  wire 12 nlsh_poll: drop the nlsb_record line before nodus_p2p_host_poll (the
 *          probe that waited is answered "not held", nothing is read).
 *  wire 9  nlsh_poll: drop the `!h->caps.listener` branch.
 *  reach K3 nlsh_new: `rc.policy.checker_height` left NULL (every checker is
 *          taken to be in this node's epoch and asked at once).
 *  reach K4 reach_tick: the timers without the nodus_p2p_reach_record_pending test
 *          (a check in mode 0 after 300 s takes the place of the checkers' repeat).
 *  reach K6 nodus_p2p_reach_record_pending: drop `a->fails >= ...` (the timers wait
 *          for a fourth dial that never comes).
 *  reach K5 reach_tick: the nodus_p2p_reach_other_address test removed, or
 *          `>= 1` in place of NODUS_REACH_VERDICT_MIN (one
 *          checker is always connected, so nothing else notices the change).
 *  reach 1 reach_verdict_read: `h->have_addr = 1;` removed. (The REACHABLE test
 *          of reach_take_address breaks nothing alone: have_addr is set for a
 *          reachable address only.)
 *  reach 2 reach_verdict_read: UNREACHABLE mapped to UNKNOWN.
 *  reach 3 NODUS_REACH_VERDICT_MIN lowered to 2 (nodus_p2p_reach_wire.h).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_light_storage_host.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"
#include "crypto/enc/qgp_mlkem.h"
#include "dnac/cmt_bsync_msgs.h"

#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define E_LEN ((uint64_t)DNAC_EPOCH_LENGTH)

static int g_checks = 0;
static char g_ctx[160] = "(setup)";

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, \
                __LINE__, (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

/* ── the hand-built context ──────────────────────────────────────────── */

#define NM 6u          /* members of set(H)                                   */
#define NSEG 5u        /* published segments 1..NSEG                          */

static uint8_t g_fp[NM + 3][64];   /* sorted ascending: members, then outsiders */

static int fp_cmp(const void *a, const void *b) { return memcmp(a, b, 64); }

static int fps_init(void) {
    for (unsigned i = 0; i < NM + 3; i++) {
        uint8_t s[4] = { 'f', 'p', (uint8_t)i, 7 };
        if (qgp_sha3_512(s, sizeof(s), g_fp[i]) != 0) return -1;
    }
    qsort(g_fp, NM, 64, fp_cmp);                 /* the members ascending     */
    return 0;
}

typedef struct {
    unsigned me;             /* index in set(H), or NM = not a member          */
    uint64_t boundary;       /* H                                              */
    int      seats_known;
    unsigned hold_n;         /* this node holds segments 1..hold_n             */
    int      asker_state[NM];/* 0 not asked, 1 proven ACTIVE, 2 unknown,
                              * 3 proven absent, 4 proven EXITING              */
    uint64_t grace;          /* own grace_until (in grace while > H)           */
    uint32_t fail;           /* own fail_streak in set(H)                      */
    uint32_t limit;          /* the value of chain setting 28 at H: 0 = no row,
                              * the OLD rule (limit 3); 3..72 = the new rule   */
    unsigned seat_n;         /* seats of H + 2: this many of seat_idx; 0 = the
                              * members 0, 1, 2                                */
    unsigned seat_idx[4];
} cspec_t;

static uint8_t g_set_hash[64];
static uint8_t g_chain[32];

static nls_ctx_t *ctx_make(nls_t *hub, const cspec_t *s, uint64_t h) {
    nodus_sa_ctx_t *sa = calloc(1, sizeof(*sa));
    nls_seats_t seats;
    uint8_t app[64];
    nls_ctx_t *c;
    if (!sa) return NULL;
    sa->h = h;
    sa->epoch_length = E_LEN;
    sa->boundary = s->boundary;
    sa->have_set_h = 1;
    sa->set_h.epoch_start = s->boundary;
    memcpy(sa->set_h.set_hash, g_set_hash, 64);
    sa->set_h.n = NM;
    sa->set_h.fp = calloc(NM, 64);
    sa->set_h.fail_streak = calloc(NM, sizeof(uint32_t));
    sa->set_h.grace_until = calloc(NM, sizeof(uint64_t));
    memcpy(sa->set_h.fp, g_fp, (size_t)NM * 64);
    if (s->me < NM) sa->set_h.grace_until[s->me] = s->grace;
    if (s->me < NM) sa->set_h.fail_streak[s->me] = s->fail;
    /* the storage rule at H, as nodus_sa_build computes it from the chain
     * config rows: no row = the old rule, else the value of setting 28 */
    (void)nodus_storage_rule_of(s->limit != 0, s->limit, &sa->rule_h);
    sa->rule_prev = sa->rule_h;
    sa->n_seg = NSEG;
    sa->seg = calloc(NSEG, sizeof(*sa->seg));
    sa->hn[0] = calloc(NSEG, 1);
    sa->hi[0] = calloc((size_t)NSEG * NODUS_SA_HOLDER_STRIDE, sizeof(uint16_t));
    sa->hold = calloc(NSEG, sizeof(uint64_t));
    if (!sa->set_h.fp || !sa->seg || !sa->hn[0] || !sa->hi[0] || !sa->hold)
        return NULL;
    for (unsigned k = 0; k < NSEG; k++) {
        sa->seg[k].k = k + 1;
        sa->seg[k].published_height = s->boundary - 1;
        if (s->me < NM && k < s->hold_n) {
            sa->hn[0][k] = 1;
            sa->hi[0][(size_t)k * NODUS_SA_HOLDER_STRIDE] = (uint16_t)s->me;
            sa->hold[sa->n_hold++] = k + 1;
        }
    }
    sa->assigned = 1;
    memcpy(sa->me, s->me < NM ? g_fp[s->me] : g_fp[NM], 64);
    sa->reg = calloc(NM, sizeof(*sa->reg));
    for (unsigned i = 0; i < NM && sa->reg; i++) {
        if (s->asker_state[i] == 0) continue;
        nodus_sa_reg_t *g = &sa->reg[sa->n_reg++];
        memcpy(g->fp, g_fp[i], 64);
        g->state = s->asker_state[i] == 2 ? NODUS_SA_REG_UNKNOWN
                 : s->asker_state[i] == 3 ? NODUS_SA_REG_NOT_REGISTERED
                                          : NODUS_SA_REG_PROVEN;
        g->row.status = s->asker_state[i] == 4 ? DNA_V2_STORAGE_EXITING
                                               : DNA_V2_STORAGE_ACTIVE;
    }
    memset(&seats, 0, sizeof(seats));
    seats.height = s->boundary + 2;
    seats.known = s->seats_known;
    uint8_t (*sf)[64] = NULL;
    if (seats.known) {
        const unsigned n = s->seat_n ? s->seat_n : 3;
        sf = calloc(n, 64);
        if (!sf) return NULL;
        for (unsigned i = 0; i < n; i++)
            memcpy(sf[i], g_fp[s->seat_n ? s->seat_idx[i] : i], 64);
        seats.n = n;
        seats.fp = sf;
    }
    memset(app, 0x5a, sizeof(app));
    c = nls_ctx_new(hub, sa, h, app, NODUS_SA_RULESET_GEN, s->boundary,
                    E_LEN, &seats, 0, NULL);
    free(sf);                                /* the context deep-copied it     */
    if (!c) nodus_sa_ctx_free(sa);
    return c;
}

/* ── group: the table of 5.10 ────────────────────────────────────────── */

typedef struct {
    nls_state_t st;
    int listener, probes, files, build, fresh, del, role_refused;
} trow_t;

static int group_table(void) {
    /* One row per state of the hub. Columns: listener probes files build fresh
     * del role_refused, for a hub that has a context. */
    static const trow_t T[] = {
        { NLS_ST_STARTING,        1, 1, 0, 1, 1, 0, 0 },
        { NLS_ST_NO_PROOF,        1, 1, 0, 1, 1, 0, 0 },
        { NLS_ST_UPDATE_REQUIRED, 1, 1, 0, 1, 1, 0, 0 },
        { NLS_ST_EPOCH_DIFFERS,   0, 0, 0, 0, 0, 0, 1 },
        { NLS_ST_ROLE_REFUSED,    0, 0, 0, 0, 0, 0, 1 },
        { NLS_ST_NOT_REGISTERED,  1, 0, 0, 0, 0, 0, 0 },
        { NLS_ST_WAITING,         1, 1, 0, 1, 1, 0, 0 },    /* K5 */
        { NLS_ST_ACTIVE,          1, 1, 1, 1, 1, 1, 0 },
        { NLS_ST_EXITING,         1, 1, 1, 1, 1, 0, 0 },
        { NLS_ST_RELEASED_PREV,   1, 0, 1, 0, 0, 0, 0 },
        { NLS_ST_RELEASED_OUT,    1, 0, 0, 0, 0, 0, 0 },
        { NLS_ST_SKIPPED,         1, 1, 1, 1, 1, 0, 0 },
        { NLS_ST_STATUS_UNKNOWN,  1, 1, 0, 1, 1, 0, 0 },
        { NLS_ST_DISK,            1, 1, 1, 0, 0, 0, 0 },
        { NLS_ST_OTHER_CHAIN,     0, 0, 0, 0, 0, 0, 1 },
        { NLS_ST_NEWER_DIRECTORY, 0, 0, 0, 0, 0, 0, 1 },
        { NLS_ST_LOCKED,          0, 0, 0, 0, 0, 0, 0 },
        { NLS_ST_TRUST_EXPIRED,   1, 0, 0, 0, 0, 0, 0 },
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        nlsh_decide_in_t in;
        nlsh_caps_t c;
        memset(&in, 0, sizeof(in));
        in.state = T[i].st;
        in.have_ctx = 1;
        c = nlsh_decide(&in);
        snprintf(g_ctx, sizeof(g_ctx), "table row %s", nls_state_text(T[i].st));
        CHECK(c.listener == T[i].listener, "listener");
        CHECK(c.probes == T[i].probes, "probes");
        CHECK(c.files == T[i].files, "files");
        CHECK(c.build == T[i].build, "build");
        CHECK(c.fresh == T[i].fresh, "fresh");
        CHECK(c.del == T[i].del, "delete");
        CHECK(c.role_refused == T[i].role_refused, "role refused");
    }
    /* K4: paused is not silence (STARTING only once a context exists); K5: a
     * state that serves no probe still HOLDS one of a newer epoch */
    {
        static const struct { nls_state_t st; int have; int paused, hold; } P[] = {
            { NLS_ST_NO_PROOF, 0, 1, 0 }, { NLS_ST_UPDATE_REQUIRED, 0, 1, 0 },
            { NLS_ST_STATUS_UNKNOWN, 0, 1, 0 }, { NLS_ST_STARTING, 1, 1, 0 },
            { NLS_ST_STARTING, 0, 0, 0 }, { NLS_ST_ACTIVE, 1, 0, 0 },
            { NLS_ST_WAITING, 1, 0, 0 }, { NLS_ST_NOT_REGISTERED, 1, 0, 1 },
            { NLS_ST_RELEASED_OUT, 1, 0, 1 }, { NLS_ST_RELEASED_PREV, 1, 0, 1 },
            { NLS_ST_TRUST_EXPIRED, 1, 0, 1 }, { NLS_ST_LOCKED, 1, 0, 0 },
            { NLS_ST_EPOCH_DIFFERS, 1, 0, 0 },
        };
        for (size_t i = 0; i < sizeof(P) / sizeof(P[0]); i++) {
            nlsh_decide_in_t in;
            nlsh_caps_t c;
            memset(&in, 0, sizeof(in));
            in.state = P[i].st;
            in.have_ctx = P[i].have;
            c = nlsh_decide(&in);
            snprintf(g_ctx, sizeof(g_ctx), "table K4/K5 row %s",
                     nls_state_text(P[i].st));
            CHECK(c.files_paused == P[i].paused, "files_paused");
            CHECK(c.probes_hold == P[i].hold, "probes_hold");
        }
    }
    /* the rows with no context: nothing is built or downloaded for lack of a
     * verified header; probes are still taken (held) */
    {
        nlsh_decide_in_t in;
        nlsh_caps_t c;
        memset(&in, 0, sizeof(in));
        in.state = NLS_ST_NO_PROOF;
        c = nlsh_decide(&in);
        snprintf(g_ctx, sizeof(g_ctx), "table: no proof, no context");
        CHECK(c.probes == 1 && !c.build && !c.fresh && !c.files, "no ctx");
    }
    /* Port closed: serves what reaches it, shows PORT CLOSED */
    {
        nlsh_decide_in_t in;
        nlsh_caps_t c;
        memset(&in, 0, sizeof(in));
        in.state = NLS_ST_ACTIVE;
        in.have_ctx = 1;
        in.verdict = NLSH_V_CLOSED;
        c = nlsh_decide(&in);
        snprintf(g_ctx, sizeof(g_ctx), "table: port closed");
        CHECK(c.port_closed && c.probes && c.files && c.del, "closed port row");
    }
    /* A write error or a full disk stops building and deleting wherever it
     * happens; the node keeps serving what is complete */
    {
        nlsh_decide_in_t in;
        nlsh_caps_t c;
        memset(&in, 0, sizeof(in));
        in.state = NLS_ST_ACTIVE;
        in.have_ctx = 1;
        in.disk_error = 1;
        c = nlsh_decide(&in);
        snprintf(g_ctx, sizeof(g_ctx), "table: disk error");
        CHECK(!c.build && !c.fresh && !c.del && c.probes && c.files,
              "disk error row");
    }
    /* a database that takes nothing (a full disk): no building, and the
     * deletion the proven state allows goes on, in that state only */
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        nlsh_decide_in_t in;
        nlsh_caps_t c;
        memset(&in, 0, sizeof(in));
        in.state = T[i].st;
        in.have_ctx = 1;
        in.db_failed = 1;
        c = nlsh_decide(&in);
        snprintf(g_ctx, sizeof(g_ctx), "table: database error, %s",
                 nls_state_text(T[i].st));
        CHECK(!c.build && !c.fresh && c.del == T[i].del &&
              c.probes == T[i].probes && c.files == T[i].files &&
              c.listener == T[i].listener, "database error row");
    }
    /* storage.db lost: "serves after the check" is no field of the table: the
     * file path serves only a file the database says this program completed
     * (wire 6: no row, no read) */
    return 0;
}

/* ── group: a probe ──────────────────────────────────────────────────── */

static void preq(nodus_stprobe_req_t *r, uint64_t epoch, unsigned sender,
                 unsigned target) {
    memset(r, 0, sizeof(*r));
    memcpy(r->chain_id, g_chain, 32);
    r->epoch_start = epoch;
    memcpy(r->set_hash, g_set_hash, 64);
    memcpy(r->target_fp, g_fp[target], 64);
    memcpy(r->reporter_fp, g_fp[sender], 64);
    r->deadline_ms = 1000000;
}

static int group_probe(void) {
    nls_t *hub = nls_new();
    nlsh_decide_in_t in;
    nlsh_caps_t caps;
    cspec_t s;
    nls_ctx_t *c;
    nodus_stprobe_req_t rq;
    nlsh_probe_res_t r;
    uint64_t *ks = NULL;
    size_t n = 0;
    const uint64_t H = 4 * E_LEN;
    const unsigned ME_I = 3;
    memset(&in, 0, sizeof(in));
    in.state = NLS_ST_ACTIVE;
    in.have_ctx = 1;
    caps = nlsh_decide(&in);
    memset(&s, 0, sizeof(s));
    s.me = ME_I;
    s.boundary = H;
    s.seats_known = 1;
    s.hold_n = 3;
    c = ctx_make(hub, &s, H + 5);
    CHECK(hub && c, "setup");
    (void)nls_publish(hub, c);
    c = nls_acquire(hub);
    CHECK(c, "acquire");

#define PROBE(sender, req) \
    nlsh_probe_check(&caps, c, &(req), g_fp[ME_I], g_chain, g_fp[sender], \
                     E_LEN, 500, &ks, &n)

    snprintf(g_ctx, sizeof(g_ctx), "probe: every check passes");
    preq(&rq, H, 1, ME_I);                       /* member 1 holds a seat      */
    r = PROBE(1, rq);
    CHECK(r.act == NLSH_PROBE_ANSWER && n == 3 && ks && ks[0] == 1 &&
          ks[2] == 3, "answer with the probe list 1..3");
    free(ks); ks = NULL; n = 0;

    snprintf(g_ctx, sizeof(g_ctx), "probe: the table serves none");
    {
        nlsh_caps_t none = caps;
        none.probes = 0;
        r = nlsh_probe_check(&none, c, &rq, g_fp[ME_I], g_chain, g_fp[1],
                             E_LEN, 500, &ks, &n);
        CHECK(r.act == NLSH_PROBE_DROP && !ks, "drop");
    }
    snprintf(g_ctx, sizeof(g_ctx), "probe 1: wrong chain");
    preq(&rq, H, 1, ME_I);
    rq.chain_id[0] ^= 1;
    r = PROBE(1, rq);
    CHECK(r.act == NLSH_PROBE_REFUSE && r.code == NODUS_STPROBE_REF_WRONG_CHAIN,
          "wrong chain");
    snprintf(g_ctx, sizeof(g_ctx), "probe 1: not addressed");
    preq(&rq, H, 1, 2);
    r = PROBE(1, rq);
    CHECK(r.code == NODUS_STPROBE_REF_NOT_ADDRESSED, "not addressed");
    snprintf(g_ctx, sizeof(g_ctx), "probe 1: not the reporter");
    preq(&rq, H, 1, ME_I);
    r = PROBE(2, rq);
    CHECK(r.code == NODUS_STPROBE_REF_NOT_REPORTER, "not the reporter");
    snprintf(g_ctx, sizeof(g_ctx), "probe 1: late");
    preq(&rq, H, 1, ME_I);
    rq.deadline_ms = 100;
    r = PROBE(1, rq);
    CHECK(r.code == NODUS_STPROBE_REF_LATE, "late");
    snprintf(g_ctx, sizeof(g_ctx), "probe 1: epoch off the grid");
    preq(&rq, H + 1, 1, ME_I);
    r = PROBE(1, rq);
    CHECK(r.code == NODUS_STPROBE_REF_MALFORMED, "malformed");

    snprintf(g_ctx, sizeof(g_ctx), "probe 2: an epoch not verified yet is held");
    preq(&rq, H + E_LEN, 1, ME_I);
    r = PROBE(1, rq);
    CHECK(r.act == NLSH_PROBE_HOLD && r.want_epoch == H + E_LEN,
          "held, the chain side is asked for the epoch");
    snprintf(g_ctx, sizeof(g_ctx), "probe 2: an older epoch");
    preq(&rq, H - E_LEN, 1, ME_I);
    r = PROBE(1, rq);
    CHECK(r.act == NLSH_PROBE_REFUSE && r.code == NODUS_STPROBE_REF_UNKNOWN_SET,
          "older epoch: unknown set");
    snprintf(g_ctx, sizeof(g_ctx), "probe 2: no context at all is held");
    r = nlsh_probe_check(&caps, NULL, &rq, g_fp[ME_I], g_chain, g_fp[1], E_LEN,
                         500, &ks, &n);
    CHECK(r.act == NLSH_PROBE_HOLD && r.want_epoch == rq.epoch_start, "none");
    snprintf(g_ctx, sizeof(g_ctx), "probe 2: other set hash");
    preq(&rq, H, 1, ME_I);
    rq.set_hash[0] ^= 1;
    r = PROBE(1, rq);
    CHECK(r.code == NODUS_STPROBE_REF_SET_MISMATCH, "set mismatch");
    nls_ctx_release(c);

    snprintf(g_ctx, sizeof(g_ctx), "probe 2: this node is not in set(H)");
    memset(&s, 0, sizeof(s));
    s.me = NM;                                   /* an outsider                */
    s.boundary = H;
    s.seats_known = 1;
    c = ctx_make(hub, &s, H + 6);
    CHECK(c, "ctx");
    (void)nls_publish(hub, c);
    c = nls_acquire(hub);
    preq(&rq, H, 1, NM);
    r = nlsh_probe_check(&caps, c, &rq, g_fp[NM], g_chain, g_fp[1], E_LEN, 500,
                         &ks, &n);
    CHECK(r.code == NODUS_STPROBE_REF_NOT_MEMBER, "not a member");
    nls_ctx_release(c);

    snprintf(g_ctx, sizeof(g_ctx), "probe 3: nothing to hold: no blocks");
    memset(&s, 0, sizeof(s));
    s.me = ME_I;
    s.boundary = H;
    s.seats_known = 1;
    s.hold_n = 0;
    c = ctx_make(hub, &s, H + 7);
    (void)nls_publish(hub, c);
    c = nls_acquire(hub);
    preq(&rq, H, 1, ME_I);
    r = PROBE(1, rq);
    CHECK(r.code == NODUS_STPROBE_REF_NO_BLOCKS, "no blocks");
    nls_ctx_release(c);

    snprintf(g_ctx, sizeof(g_ctx), "probe 3: in grace: probe list empty");
    memset(&s, 0, sizeof(s));
    s.me = ME_I;
    s.boundary = H;
    s.seats_known = 1;
    s.hold_n = 2;
    s.grace = H + 10;
    c = ctx_make(hub, &s, H + 8);
    (void)nls_publish(hub, c);
    c = nls_acquire(hub);
    r = PROBE(1, rq);
    CHECK(r.code == NODUS_STPROBE_REF_NO_BLOCKS, "grace: no blocks");
    nls_ctx_release(c);

    snprintf(g_ctx, sizeof(g_ctx), "probe 4: seats not known are HELD");
    memset(&s, 0, sizeof(s));
    s.me = ME_I;
    s.boundary = H;
    s.seats_known = 0;
    s.hold_n = 2;
    c = ctx_make(hub, &s, H + 9);
    (void)nls_publish(hub, c);
    c = nls_acquire(hub);
    r = PROBE(1, rq);
    CHECK(r.act == NLSH_PROBE_HOLD && r.want_epoch == 0, "seats unknown: held");
    nls_ctx_release(c);

    snprintf(g_ctx, sizeof(g_ctx), "probe 4: not seated");
    s.seats_known = 1;
    c = ctx_make(hub, &s, H + 10);
    (void)nls_publish(hub, c);
    c = nls_acquire(hub);
    preq(&rq, H, 4, ME_I);                       /* member 4 holds no seat     */
    r = PROBE(4, rq);
    CHECK(r.code == NODUS_STPROBE_REF_NOT_SEATED, "not seated");
    nls_ctx_release(c);
#undef PROBE

    /* K5: a state that serves no probe (written after a refresh, so it may
     * lag the node's real role) HOLDS a probe of an epoch above the context's
     * and drops one it could only refuse */
    snprintf(g_ctx, sizeof(g_ctx), "probe K5: hold-only state");
    {
        nlsh_decide_in_t i2;
        nlsh_caps_t hc;
        memset(&i2, 0, sizeof(i2));
        i2.state = NLS_ST_NOT_REGISTERED;
        i2.have_ctx = 1;
        hc = nlsh_decide(&i2);
        CHECK(!hc.probes && hc.probes_hold, "hold-only row");
        memset(&s, 0, sizeof(s));
        s.me = ME_I;
        s.boundary = H;
        s.seats_known = 1;
        s.hold_n = 3;
        c = ctx_make(hub, &s, H + 11);
        (void)nls_publish(hub, c);
        c = nls_acquire(hub);
        preq(&rq, H + E_LEN, 1, ME_I);
        r = nlsh_probe_check(&hc, c, &rq, g_fp[ME_I], g_chain, g_fp[1], E_LEN,
                             500, &ks, &n);
        CHECK(r.act == NLSH_PROBE_HOLD && r.want_epoch == H + E_LEN,
              "a newer epoch is held");
        preq(&rq, H, 1, ME_I);
        r = nlsh_probe_check(&hc, c, &rq, g_fp[ME_I], g_chain, g_fp[1], E_LEN,
                             500, &ks, &n);
        CHECK(r.act == NLSH_PROBE_DROP && !ks, "the verified epoch: dropped");
        r = nlsh_probe_check(&hc, NULL, &rq, g_fp[ME_I], g_chain, g_fp[1],
                             E_LEN, 500, &ks, &n);
        CHECK(r.act == NLSH_PROBE_HOLD, "no context yet: held");
        nls_ctx_release(c);
    }
    nls_free(hub);
    return 0;
}

/* ── group: a file piece ─────────────────────────────────────────────── */

static int group_file(void) {
    nls_t *hub = nls_new();
    nlsh_decide_in_t in;
    nlsh_caps_t caps;
    cspec_t s;
    nls_ctx_t *c;
    nodus_stfetch_req_t rq;
    nlsh_file_res_t r;
    const uint64_t H = 4 * E_LEN;
    const unsigned ME_I = 3;
    const uint64_t P = DNA_V2_SEGMENT_BLOCKS;
    nls_status_t st;
    memset(&in, 0, sizeof(in));
    in.state = NLS_ST_ACTIVE;
    in.have_ctx = 1;
    caps = nlsh_decide(&in);
    memset(&s, 0, sizeof(s));
    s.me = ME_I;
    s.boundary = H;
    s.seats_known = 1;
    s.hold_n = 3;
    s.asker_state[1] = 1;                        /* member 1: proven ACTIVE    */
    s.asker_state[2] = 2;                        /* member 2: row left out     */
    s.asker_state[4] = 4;                        /* member 4: proven EXITING   */
    s.asker_state[5] = 3;                        /* member 5: proven absent    */
    c = ctx_make(hub, &s, H + 5);
    CHECK(hub && c, "setup");
    (void)nls_publish(hub, c);
    c = nls_acquire(hub);
    (void)nls_note_trusted(hub, H + 6);          /* the header of this context */
    memset(&rq, 0, sizeof(rq));
    rq.k = 2;
    rq.h = P + 1;
    rq.part = 0;
    rq.cont = 0;
    CHECK(nodus_stfetch_req_valid(&rq), "request valid");
    nls_status_get(hub, &st);

    snprintf(g_ctx, sizeof(g_ctx), "file: admitted");
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[1], 7);
    CHECK(r.act == NLSH_FILE_ANSWER && !r.hand_to_hub, "answer");
    /* CHANGED by the decision 2026-12-25: an asker whose status IS in the proof
     * is remembered (the next proof carries it) but is no "unknown asker": only
     * hand_to_hub makes one */
    {
        uint8_t pk[4][64];
        CHECK(nls_askers_unserved(hub, g_fp[ME_I]) == 0,
              "a member whose status is in the proof causes no refresh");
        CHECK(nls_askers_pick(hub, g_fp[ME_I], pk, 4) == 1 &&
                  memcmp(pk[0], g_fp[1], 64) == 0,
              "but the member asker is in the hub's table");
    }

    snprintf(g_ctx, sizeof(g_ctx), "file 1: a stranger is never in the hub");
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[NM + 1], 8);
    CHECK(r.act == NLSH_FILE_REFUSE && r.code == NODUS_STFETCH_REF_NOT_MEMBER,
          "stranger: not a member");
    {
        uint8_t pk[4][64];
        CHECK(nls_askers_pick(hub, g_fp[ME_I], pk, 4) == 1,
              "the stranger did not reach the table");
    }

    /* CHANGED: a newer verified header of the SAME epoch no longer pauses the
     * files (before: any newer header did, and the context was remade at it) */
    snprintf(g_ctx, sizeof(g_ctx), "file 2: a newer header of the same epoch");
    (void)nls_note_trusted(hub, H + 7);
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[1], 9);
    CHECK(r.act == NLSH_FILE_ANSWER, "files go on");

    snprintf(g_ctx, sizeof(g_ctx), "file 3: status not in the proof");
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[2], 11);
    CHECK(r.code == NODUS_STFETCH_REF_UNKNOWN_SET && r.hand_to_hub,
          "unknown: handed to the hub");
    CHECK(nls_askers_unserved(hub, g_fp[ME_I]) == 1,
          "and it is an unknown asker, against this context");
    snprintf(g_ctx, sizeof(g_ctx), "file 3: proven absent");
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[5], 12);
    CHECK(r.code == NODUS_STFETCH_REF_NOT_MEMBER, "absent: refused");
    snprintf(g_ctx, sizeof(g_ctx), "file 3: an asker that became EXITING");
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[4], 13);
    CHECK(r.code == NODUS_STFETCH_REF_NOT_MEMBER, "exiting: refused");
    snprintf(g_ctx, sizeof(g_ctx), "file 3: not asked in this proof");
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[0], 14);
    CHECK(r.code == NODUS_STFETCH_REF_UNKNOWN_SET && r.hand_to_hub,
          "not in the proof: unknown, handed to the hub");

    snprintf(g_ctx, sizeof(g_ctx), "file 4: not published");
    rq.k = NSEG + 1;
    rq.h = (uint64_t)NSEG * P + 1;
    CHECK(nodus_stfetch_req_valid(&rq), "valid");
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[1], 15);
    CHECK(r.code == NODUS_STFETCH_REF_NOT_PUBLISHED, "not published");
    snprintf(g_ctx, sizeof(g_ctx), "file 5: published but not in the hold list");
    rq.k = 4;
    rq.h = 3 * P + 1;
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[1], 16);
    CHECK(r.code == NODUS_STFETCH_REF_NOT_HELD, "not held");

    snprintf(g_ctx, sizeof(g_ctx), "file: the table serves none");
    {
        nlsh_caps_t none = caps;
        none.files = 0;
        rq.k = 2;
        rq.h = P + 1;
        r = nlsh_file_check(&none, hub, c, &rq, g_fp[1], 17);
        CHECK(r.act == NLSH_FILE_DROP, "dropped");
    }
    snprintf(g_ctx, sizeof(g_ctx), "file: no context");
    r = nlsh_file_check(&caps, hub, NULL, &rq, g_fp[1], 18);
    CHECK(r.code == NODUS_STFETCH_REF_UNKNOWN_SET, "none: unknown set");

    /* K4: paused is an answer, not silence */
    snprintf(g_ctx, sizeof(g_ctx), "file K4: paused rows answer");
    {
        nlsh_decide_in_t i2;
        nlsh_caps_t pc;
        memset(&i2, 0, sizeof(i2));
        i2.state = NLS_ST_NO_PROOF;
        i2.have_ctx = 1;
        pc = nlsh_decide(&i2);
        CHECK(!pc.files && pc.files_paused, "paused row");
        r = nlsh_file_check(&pc, hub, c, &rq, g_fp[1], 19);
        CHECK(r.act == NLSH_FILE_REFUSE && r.code == NODUS_STFETCH_REF_UNKNOWN_SET,
              "a member: unknown set");
        r = nlsh_file_check(&pc, hub, c, &rq, g_fp[NM + 1], 20);
        CHECK(r.act == NLSH_FILE_REFUSE && r.code == NODUS_STFETCH_REF_NOT_MEMBER,
              "a stranger: not a member");
        i2.state = NLS_ST_WAITING;
        pc = nlsh_decide(&i2);
        r = nlsh_file_check(&pc, hub, c, &rq, g_fp[1], 21);
        CHECK(r.act == NLSH_FILE_DROP, "'serves no' stays silent");
    }

    /* the pause now comes from a verified header of the NEXT epoch only; a member
     * asking meanwhile whose status is not in this context is handed to the hub,
     * one whose status is in it is only remembered (the same rule as above) */
    snprintf(g_ctx, sizeof(g_ctx), "file 2: paused from a header of the next epoch");
    (void)nls_note_trusted(hub, H + E_LEN);          /* its own last block */
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[1], 22);
    CHECK(r.act == NLSH_FILE_ANSWER, "the last block of the epoch: files go on");
    (void)nls_note_trusted(hub, H + E_LEN + 1);
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[1], 23);
    CHECK(r.act == NLSH_FILE_REFUSE && r.code == NODUS_STFETCH_REF_UNKNOWN_SET &&
              !r.hand_to_hub,
          "unknown set while the proof lags; its status is in this context");
    r = nlsh_file_check(&caps, hub, c, &rq, g_fp[0], 24);
    CHECK(r.act == NLSH_FILE_REFUSE && r.code == NODUS_STFETCH_REF_UNKNOWN_SET,
          "paused: a member with no status in the proof is told the same");
    nls_ctx_release(c);
    nls_free(hub);
    return 0;
}

/* ── group: deletion ─────────────────────────────────────────────────── */

static int group_delete(void) {
    nls_t *hub = nls_new();
    nlsh_decide_in_t in;
    nlsh_caps_t caps;
    cspec_t s;
    nls_ctx_t *c;
    const uint64_t H = 4 * E_LEN;
    const unsigned ME_I = 3;
    uint64_t k = 0;
    /* ten period files on disk: 1..10; the node holds 1..3; segments 1..5 are
     * published, so only 4 and 5 are deletable, and not among the newest
     * seven files on disk (1..10 are all within seven of 10 above 3) */
    uint64_t disk[10] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    memset(&in, 0, sizeof(in));
    in.state = NLS_ST_ACTIVE;
    in.have_ctx = 1;
    caps = nlsh_decide(&in);
    memset(&s, 0, sizeof(s));
    s.me = ME_I;
    s.boundary = H;
    s.seats_known = 1;
    s.hold_n = 3;
    c = ctx_make(hub, &s, H + 5);
    (void)nls_publish(hub, c);
    c = nls_acquire(hub);
    (void)nls_note_trusted(hub, H + 6);

    snprintf(g_ctx, sizeof(g_ctx), "delete: the table says no");
    {
        nlsh_caps_t no = caps;
        no.del = 0;
        CHECK(nlsh_delete_next(hub, c, &no, 1, disk, 10, NULL, 0, g_fp[ME_I],
                               &k) == NODUS_RETAIN_NOTHING, "table: no");
    }
    snprintf(g_ctx, sizeof(g_ctx), "delete: no complete refresh in this run");
    CHECK(nlsh_delete_next(hub, c, &caps, 0, disk, 10, NULL, 0, g_fp[ME_I], &k)
          == NODUS_RETAIN_NOT_VERIFIED, "not verified");
    snprintf(g_ctx, sizeof(g_ctx), "delete: window of seven");
    {
        /* with 10 files on disk the newest seven are 4..10: nothing of 4 and
         * 5 may go, the oldest three are the hold list */
        nodus_retain_why_t w = nlsh_delete_next(hub, c, &caps, 1, disk, 10,
                                                NULL, 0, g_fp[ME_I], &k);
        CHECK(w == NODUS_RETAIN_NOTHING, "nothing outside the window");
    }
    snprintf(g_ctx, sizeof(g_ctx), "delete: a file outside the window goes");
    {
        uint64_t d2[10] = { 4, 5, 20, 21, 22, 23, 24, 25, 26, 27 };
        nodus_retain_why_t w = nlsh_delete_next(hub, c, &caps, 1, d2, 10, NULL,
                                                0, g_fp[ME_I], &k);
        CHECK(w == NODUS_RETAIN_DELETE && k == 4, "4 is next");
        {   /* busy: an open build of 4 is never chosen */
            uint64_t busy[1] = { 4 };
            w = nlsh_delete_next(hub, c, &caps, 1, d2, 10, busy, 1,
                                 g_fp[ME_I], &k);
            CHECK(w == NODUS_RETAIN_DELETE && k == 5, "busy 4: 5 is next");
        }
        /* CHANGED (decision 2026-12-25): a newer header of the same epoch moves
         * nothing the decision reads (set(H), the hold list, the published
         * list change at a boundary only) */
        (void)nls_note_trusted(hub, H + 7);
        w = nlsh_delete_next(hub, c, &caps, 1, d2, 10, NULL, 0, g_fp[ME_I], &k);
        CHECK(w == NODUS_RETAIN_DELETE && k == 4, "same epoch: the decision stands");
        /* a header of the next epoch between two files: the decision is read
         * again and says no */
        (void)nls_note_trusted(hub, H + E_LEN + 1);
        w = nlsh_delete_next(hub, c, &caps, 1, d2, 10, NULL, 0, g_fp[ME_I], &k);
        CHECK(w == NODUS_RETAIN_HEIGHT_MOVED, "the epoch moved: no deletion");
    }
    nls_ctx_release(c);
    nls_free(hub);

    /* the limit is the chain's (setting 28), read from the context's rule at H:
     * a node that still holds its place deletes, one that lost it keeps its
     * files, whichever limit is in force. Counters from 3 to below the limit
     * and at or above it; L = 24 beside the old rule and a row of 3. */
    {
        static const struct { uint32_t limit, fail; nodus_retain_why_t want;
                              const char *what; } t[] = {
            { 0, 2, NODUS_RETAIN_DELETE,  "old rule, counter 2: it is placed" },
            { 0, 3, NODUS_RETAIN_SKIPPED, "old rule, counter 3: skipped, keeps" },
            { 0, 5, NODUS_RETAIN_SKIPPED, "old rule, counter 5: skipped, keeps" },
            { 3, 2, NODUS_RETAIN_DELETE,  "a row of 3, counter 2: placed" },
            { 3, 3, NODUS_RETAIN_SKIPPED, "a row of 3, counter 3: skipped" },
            { 24, 3, NODUS_RETAIN_DELETE,  "L = 24, counter 3: still placed, deletes" },
            { 24, 5, NODUS_RETAIN_DELETE,  "L = 24, counter 5: still placed, deletes" },
            { 24, 23, NODUS_RETAIN_DELETE, "L = 24, counter 23: one below, deletes" },
            { 24, 24, NODUS_RETAIN_SKIPPED, "L = 24, counter 24: skipped, keeps" },
            { 24, 35, NODUS_RETAIN_SKIPPED, "L = 24, counter 35 (L + 11): keeps" },
            { 72, 71, NODUS_RETAIN_DELETE,  "L = 72, counter 71: deletes" },
            { 72, 72, NODUS_RETAIN_SKIPPED, "L = 72, counter 72: keeps" },
        };
        uint64_t d3[10] = { 4, 5, 20, 21, 22, 23, 24, 25, 26, 27 };

        for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
            nls_t *h2 = nls_new();
            nls_ctx_t *c2;

            memset(&s, 0, sizeof(s));
            s.me = ME_I;
            s.boundary = H;
            s.seats_known = 1;
            s.hold_n = 3;
            s.fail = t[i].fail;
            s.limit = t[i].limit;
            c2 = ctx_make(h2, &s, H + 5);
            (void)nls_publish(h2, c2);
            c2 = nls_acquire(h2);
            (void)nls_note_trusted(h2, H + 6);
            snprintf(g_ctx, sizeof(g_ctx), "delete by the limit: %s", t[i].what);
            CHECK(nlsh_delete_next(h2, c2, &caps, 1, d3, 10, NULL, 0,
                                   g_fp[ME_I], &k) == t[i].want, t[i].what);
            nls_ctx_release(c2);
            nls_free(h2);
        }
    }
    return 0;
}

/* ── group: storage.db under one mutex ───────────────────────────────── */

static char g_dir[256];

typedef struct {
    nlsh_db_t *d;
    int        id;
    int        iters;
    int        bad;
} dbt_t;

#define DB_ITERS 200

static void *db_writer(void *p) {
    dbt_t *t = p;
    uint8_t hs[4][64];
    for (int i = 0; i < t->iters; i++) {
        nodus_sdb_rc_t rc;
        memset(hs, (uint8_t)(i + 1), sizeof(hs));
        nlsh_db_lock(t->d);              /* the whole transaction              */
        rc = nodus_sdb_begin(nlsh_db_handle(t->d));
        if (rc == NODUS_SDB_OK)
            rc = nodus_sdb_put_hashes(nlsh_db_handle(t->d),
                                      (uint64_t)i * 4 + 1,
                                      (const uint8_t (*)[64])hs, 4);
        if (rc == NODUS_SDB_OK) rc = nodus_sdb_commit(nlsh_db_handle(t->d));
        else nodus_sdb_rollback(nlsh_db_handle(t->d));
        nlsh_db_unlock(t->d);
        if (rc != NODUS_SDB_OK) t->bad++;
    }
    return NULL;
}

static void *db_reader(void *p) {
    dbt_t *t = p;
    nodus_seg_hash_src_t src = nlsh_db_hash_src(t->d);
    uint8_t out[64];
    for (int i = 0; i < t->iters * 4; i++) {
        int r = src.hash_at(src.ctx, (uint64_t)(i % 800) + 1, out);
        if (r < 0) t->bad++;             /* a fault; 0 found and 1 absent: ok  */
    }
    return NULL;
}

static int group_db(void) {
    static const uint8_t chain[NODUS_SDB_CHAIN_ID_LEN] = { 9 };
    char path[320];
    nodus_sdb_t *db = NULL;
    nlsh_db_t *d;
    pthread_t a, b;
    dbt_t ta, tb;
    snprintf(path, sizeof(path), "%s/host.db", g_dir);
    (void)unlink(path);
    CHECK(nodus_sdb_open(path, chain, &db) == NODUS_SDB_CREATED, "open db");
    d = nlsh_db_new(db, 1);
    CHECK(d, "wrapper");
    snprintf(g_ctx, sizeof(g_ctx), "db: two threads, one handle, one mutex");
    ta = (dbt_t){ d, 1, DB_ITERS, 0 };
    tb = (dbt_t){ d, 2, DB_ITERS, 0 };
    CHECK(pthread_create(&a, NULL, db_writer, &ta) == 0 &&
          pthread_create(&b, NULL, db_reader, &tb) == 0, "threads");
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    CHECK(ta.bad == 0, "no transaction failed");
    CHECK(tb.bad == 0, "no read reported a fault");

    /* the negative control: a SECOND handle on the same file while a
     * transaction is open on the first: the busy time-out is 0, so the second
     * reports an error that is no disk fault (nodus_storage_db.c:397) */
    snprintf(g_ctx, sizeof(g_ctx), "db: a second handle reports the false error");
    {
        nodus_sdb_t *db2 = NULL;
        nodus_sdb_rc_t r2;
        uint8_t hs[1][64];
        memset(hs, 7, sizeof(hs));
        CHECK(nodus_sdb_begin(db) == NODUS_SDB_OK, "begin on the first");
        r2 = nodus_sdb_open(path, chain, &db2);
        if (r2 == NODUS_SDB_OK || r2 == NODUS_SDB_CREATED) {
            r2 = nodus_sdb_begin(db2);
            CHECK(r2 != NODUS_SDB_OK, "the second handle cannot begin: busy");
            nodus_sdb_rollback(db2);
            nodus_sdb_close(db2);
        } else {
            CHECK(r2 != NODUS_SDB_OK, "the second handle cannot even open");
        }
        nodus_sdb_rollback(db);
    }
    nlsh_db_free(d);
    (void)unlink(path);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * REAL HOSTS on loopback (T11 to T13)
 *
 * The light node L (nlsh) and raw hosts that play the validators, the members
 * and a stranger. Every host has its own 127.0.0.x and the production filters
 * (allow_duplicate_ip off); only addr_book_strict is off. PEX is on with its
 * production period (30 s), and a raw host may have no outbound peer of its own
 * (max_num_outbound_peers 0, read by PEX alone), so it neither dials nor asks
 * for addresses, and it knows no address but L's: a connection exists only
 * because the dial list made it. The period is not made longer: a raw host drops
 * a peer that asks for addresses again, or sends its record again, within a third
 * of it, L picks the peer it asks at random every 30 s, and these cases move the
 * clock by minutes. With an hour (20 minutes) a second question to the same host
 * cost the connection at a random place of a case. A message waits for the 100 ms
 * flush throttle: every wait below is a loop with a bound in milliseconds and a
 * condition; the expiry of a bound FAILS the case.
 * ════════════════════════════════════════════════════════════════════ */

#define RAW_MAX 8
#define QN 16

typedef struct {
    uint8_t  ch;
    size_t   len;
    uint8_t  buf[2048];
} qmsg_t;

typedef struct {
    nodus_p2p_host_t   h;
    nodus_identity_t   id;
    char               sid[CMT_P2P_ID_CAP];
    uint8_t            fp[64];
    char               ip[16];
    char               dir[300];
    uint16_t           port;
    int                built;
    int                checker;          /* answers reachability requests     */
    int64_t            status_height;    /* the height its status announces   */
    qmsg_t             q[QN];
    int                nq;
    cmt_p2p_ch_desc_t  desc[3];
    uint8_t            chans[3];
} raw_t;

static raw_t R[RAW_MAX];
#define PROBE_GAP_MS ((int)(NLSH_PROBE_GAP_NS / 1000000LL) + 150)
static int64_t g_chk_height;             /* what a checker's status announces
                                         * when its status_height is -1       */
static char g_member_sid[CMT_P2P_ID_CAP]; /* the id the checkers know as a member */

static uint64_t raw_height(void *ctx) {
    (void)ctx;
    return g_chk_height > 0 ? (uint64_t)g_chk_height - 1 : 0;
}

static bool raw_member(void *ctx, const char *id) {
    (void)ctx;
    return g_member_sid[0] && strcmp(id, g_member_sid) == 0;
}
static int g_dials;                      /* dials for the light node's record ... */
static uint8_t g_check_ip[16];           /* ... that ended, and the last one's    */
static int g_check_code = -1;            /* address and result                    */

static void raw_check(void *ctx, const nodus_p2p_reach_check_t *c) {
    (void)ctx;
    g_dials++;
    memcpy(g_check_ip, c->ip, sizeof(g_check_ip));
    g_check_code = (int)c->code;
}
static nlsh_t *g_L;
static nls_t *g_hub;
static uint64_t g_wall = 500;
static nlsh_pinned_t g_pins[8];
static size_t g_npins;
static uint64_t g_pin_gen = 1;
static int g_dirs;
static nlsh_db_t *g_db;

static int64_t now_ms(void) { return nodus_p2p_mono_ns(NULL) / 1000000; }

static int ident_make(nodus_identity_t *id, uint8_t dsa_seed, uint8_t kem_coin) {
    uint8_t seed[32];
    uint8_t coins[QGP_MLKEM1024_COINS_BYTES];
    memset(id, 0, sizeof(*id));
    memset(seed, dsa_seed, sizeof(seed));
    if (qgp_dsa87_keypair_derand(id->pk.bytes, id->sk.bytes, seed) != 0 ||
        qgp_sha3_512(id->pk.bytes, NODUS_PK_BYTES, id->node_id.bytes) != 0)
        return -1;
    memset(coins, kem_coin, sizeof(coins));
    if (qgp_mlkem1024_keypair_derand(id->mlkem_pk, id->mlkem_sk, coins) != 0)
        return -1;
    id->has_mlkem = true;
    return 0;
}

/* a raw host's reactor: every message of 0x40 / 0x72 / 0x73 is kept; a status
 * request is answered with the host's announced height (a validator) */
static void raw_recv(void *ctx, cmt_p2p_peer_t *src, uint8_t ch_id,
                     const uint8_t *msg, size_t len) {
    raw_t *r = ctx;
    if (ch_id == NLSH_CH_BLOCKSYNC && len <= 16) {
        cmt_bsync_msg_t m;
        cmt_bsync_msg_init(&m);
        if (cmt_bsync_msg_unmarshal(msg, len, &m) == CMT_OK &&
            m.kind == CMT_BSYNC_MSG_STATUS_REQUEST &&
            (r->status_height < 0 ? g_chk_height : r->status_height) > 0) {
            cmt_bsync_msg_t a;
            uint8_t buf[32];
            size_t n = 0;
            cmt_bsync_msg_init(&a);
            a.kind = CMT_BSYNC_MSG_STATUS_RESPONSE;
            a.height = r->status_height < 0 ? g_chk_height : r->status_height;
            a.base = 1;
            if (cmt_bsync_msg_marshal(&a, buf, sizeof(buf), &n) == CMT_OK)
                (void)nodus_p2p_host_send(&r->h, cmt_p2p_peer_id(src), ch_id,
                                          buf, n);
            cmt_bsync_msg_release(&m);
            return;
        }
        cmt_bsync_msg_release(&m);
    }
    if (r->nq < QN && len <= sizeof(r->q[0].buf)) {
        r->q[r->nq].ch = ch_id;
        r->q[r->nq].len = len;
        memcpy(r->q[r->nq].buf, msg, len);
        r->nq++;
    }
}

/* every identity of the world: the address book of PEX believes only a record
 * signed by a key this row returns (host header (e)) */
static bool raw_pubkey(void *ctx, const char *id,
                       uint8_t pk[QGP_DSA87_PUBLICKEYBYTES]) {
    (void)ctx;
    for (int i = 0; i < RAW_MAX; i++)
        if (R[i].sid[0] && strcmp(R[i].sid, id) == 0) {
            memcpy(pk, R[i].id.pk.bytes, QGP_DSA87_PUBLICKEYBYTES);
            return true;
        }
    return false;
}

static const cmt_p2p_ch_desc_t *raw_chan(void *ctx, int *n) {
    *n = 3;
    return ((raw_t *)ctx)->desc;
}
static void raw_nop_peer(void *ctx, cmt_p2p_peer_t *p) { (void)ctx; (void)p; }
static void raw_nop_rm(void *ctx, cmt_p2p_peer_t *p, int rs) {
    (void)ctx; (void)p; (void)rs;
}

static int raw_build(int i, const char *ip, int checker, int64_t status_height) {
    raw_t *r = &R[i];
    nodus_p2p_host_params_t prm;
    nodus_p2p_reach_cfg_t rc;
    nodus_p2p_config_t cfg;
    cmt_p2p_reactor_t re;
    memset(r, 0, sizeof(*r));
    snprintf(r->dir, sizeof(r->dir), "%s/R%d", g_dir, g_dirs++);
    snprintf(r->ip, sizeof(r->ip), "%s", ip);
    r->checker = checker;
    r->status_height = status_height;
    if (mkdir(r->dir, 0700) != 0 ||
        ident_make(&r->id, (uint8_t)(0x61 + i), (uint8_t)(0xb1 + i)) != 0 ||
        cmt_p2p_pubkey_to_id(r->id.pk.bytes, r->sid) != CMT_OK)
        return -1;
    memcpy(r->fp, r->id.node_id.bytes, 64);
    r->chans[0] = NLSH_CH_BLOCKSYNC;
    r->chans[1] = NLSH_CH_STPROBE;
    r->chans[2] = NLSH_CH_STFETCH;
    for (int k = 0; k < 3; k++) {
        r->desc[k].id = r->chans[k];
        r->desc[k].priority = 1;
        r->desc[k].send_queue_capacity = 8;
        r->desc[k].recv_message_capacity = 1 << 20;
    }
    nodus_p2p_config_default(&cfg);
    cfg.pex = true;
    cfg.addr_book_strict = false;
    cfg.allow_duplicate_ip = false;
    cfg.max_num_outbound_peers = 0;         /* PEX dials nobody and asks nobody */
    memset(&re, 0, sizeof(re));
    re.name = "RAW";
    re.ctx = r;
    re.get_channels = raw_chan;
    re.add_peer = raw_nop_peer;
    re.remove_peer = raw_nop_rm;
    re.receive = raw_recv;
    memset(&prm, 0, sizeof(prm));
    prm.identity = &r->id;
    prm.chain_id = g_chain;
    prm.cfg = &cfg;
    prm.listen_ip = ip;
    prm.listen_port = 0;
    prm.external_ip = "";
    prm.data_path = r->dir;
    prm.seq_dir = r->dir;
    prm.open_listener = true;
    prm.reach_channel = true;
    prm.channels = r->chans;
    prm.n_channels = 3;
    prm.reactors = &re;
    prm.n_reactors = 1;
    prm.policy.bonded_pubkey = raw_pubkey;
    r->built = 1;
    if (nodus_p2p_host_init(&r->h, &prm) != 0 ||
        nodus_p2p_host_set_dial_source(&r->h, ip) != 0)
        return -1;
    memset(&rc, 0, sizeof(rc));
    rc.checker = checker != 0;
    rc.policy.is_member = raw_member;       /* the light node is a member      */
    rc.policy.height = raw_height;          /* the checker's own epoch         */
    rc.policy.member_check = raw_check;
    rc.epoch_len = E_LEN;
    if (nodus_p2p_reach_enable(&r->h, &rc) != 0 ||
        nodus_p2p_host_start(&r->h) != 0)
        return -1;
    r->port = nodus_p2p_host_listen_port(&r->h);
    return r->port ? 0 : -1;
}

static void raw_free_all(void) {
    for (int i = 0; i < RAW_MAX; i++)
        if (R[i].built) {
            nodus_p2p_host_free(&R[i].h);
            R[i].built = 0;
        }
}

static void pump(int ms) {
    int64_t end = now_ms() + ms;
    do {
        if (g_L) nlsh_poll(g_L, 2);
        for (int i = 0; i < RAW_MAX; i++)
            if (R[i].built) (void)nodus_p2p_host_poll(&R[i].h, 2);
    } while (now_ms() < end);
}

#define WAIT(cond, ms, msg) do { \
    int64_t e_ = now_ms() + (ms); \
    while (!(cond)) { \
        if (now_ms() > e_) { CHECK(0, "timeout: " msg); } \
        pump(10); \
    } \
    g_checks++; \
} while (0)

static int64_t g_skew;      /* the light host's clock runs ahead by this (ns) */
static int64_t emb_mono(void *u) { (void)u; return nodus_p2p_mono_ns(NULL) + g_skew; }
static uint64_t emb_wall(void *u) { (void)u; return g_wall; }
static uint64_t emb_pin_gen(void *u) { (void)u; return g_pin_gen; }
static int emb_pin_get(void *u, nlsh_pinned_t **out, size_t *n) {
    nlsh_pinned_t *v = calloc(g_npins ? g_npins : 1, sizeof(*v));
    (void)u;
    if (!v) return -1;
    memcpy(v, g_pins, g_npins * sizeof(*v));
    *out = v;
    *n = g_npins;
    return 0;
}

/* with it the host has the fresh-block module (wire 12); no height is ever
 * known, and the published periods of ctx_make lie above every context, so the
 * module opens no span and builds nothing */
static int g_with_fresh;
static int emb_light_block(void *u, uint64_t height, uint8_t **bytes, size_t *len) {
    (void)u; (void)height; (void)bytes; (void)len;
    return NLSB_LB_LATER;
}

static void pin_add(const raw_t *r) {
    nlsh_pinned_t *p = &g_pins[g_npins++];
    memset(p, 0, sizeof(*p));
    memcpy(p->fp, r->fp, 64);
    memcpy(p->pk, r->id.pk.bytes, NODUS_PK_BYTES);
    snprintf(p->addr, sizeof(p->addr), "%s@%s:%u", r->sid, r->ip,
             (unsigned)r->port);
    g_pin_gen++;
}

static int light_build(const char *ip, nodus_identity_t *id, int start) {
    nlsh_params_t p;
    char dir[320], seg[360];
    snprintf(dir, sizeof(dir), "%s/L%d", g_dir, g_dirs++);
    snprintf(seg, sizeof(seg), "%s/seg", dir);
    if (mkdir(dir, 0700) != 0 || mkdir(seg, 0700) != 0) return -1;
    memset(&p, 0, sizeof(p));
    p.identity = id;
    p.chain_id = g_chain;
    p.listen_ip = ip;
    p.listen_port = 0;
    p.external_ip = "";
    p.data_path = dir;
    p.seq_dir = dir;
    p.seg_dir = seg;
    p.epoch_length = E_LEN;
    p.hub = g_hub;
    p.db = g_db;
    p.embed.mono_ns = emb_mono;
    p.embed.wall_ms = emb_wall;
    p.embed.pinned_gen = emb_pin_gen;
    p.embed.pinned_get = emb_pin_get;
    if (g_with_fresh) p.embed.light_block = emb_light_block;
    p.test_lax = true;
    p.test_dial_src = ip;
    g_L = nlsh_new(&p);
    if (!g_L) return -1;
    if (!start) return 0;
    return nlsh_start(g_L) == 0 ? 0 : -1;
}

static int has(raw_t *r) {      /* is the light node connected to raw host r  */
    return g_L && nlsh_host(g_L) &&
           nodus_p2p_host_has_peer(nlsh_host(g_L), r->sid);
}

/* the sorted member list: L, the members given and fillers */
static void members_set(const uint8_t *named[], size_t nn) {
    for (size_t i = 0; i < NM; i++) {
        if (i < nn) memcpy(g_fp[i], named[i], 64);
        else {
            uint8_t s[4] = { 'x', 'y', (uint8_t)i, 9 };
            (void)qgp_sha3_512(s, sizeof(s), g_fp[i]);
        }
    }
    qsort(g_fp, NM, 64, fp_cmp);
}

static unsigned idx_of(const uint8_t fp[64]) {
    for (unsigned i = 0; i < NM + 3; i++)
        if (memcmp(g_fp[i], fp, 64) == 0) return i;
    return NM + 3;
}

static int publish(const cspec_t *s, uint64_t h) {
    nls_ctx_t *c = ctx_make(g_hub, s, h);
    if (!c) return -1;
    (void)nls_publish(g_hub, c);
    (void)nls_note_trusted(g_hub, h + 1);
    return 0;
}

static int raw_take(raw_t *r, uint8_t ch, qmsg_t *out) {
    for (int i = 0; i < r->nq; i++)
        if (r->q[i].ch == ch) {
            *out = r->q[i];
            memmove(&r->q[i], &r->q[i + 1], (size_t)(r->nq - i - 1) * sizeof(qmsg_t));
            r->nq--;
            return 1;
        }
    return 0;
}

static int raw_dial(raw_t *r, const char *id, const char *ip, uint16_t port) {
    char a[200];
    const char *addrs[1] = { a };
    snprintf(a, sizeof(a), "%s@%s:%u", id, ip, (unsigned)port);
    return nodus_p2p_host_set_dial_list(&r->h, addrs, 1);
}

enum { IV = 0, IM = 1, IS = 2, IL = 3, IV2 = 4, IV3 = 5 };   /* the indexes in R: validator, member,
                                            * stranger; the light node's own key
                                            * is R[IL] with no host              */

static int group_wire(void) {
    const uint64_t H = 4 * E_LEN;
    cspec_t s;
    nlsh_stats_t st;
    qmsg_t q;
    char lid[CMT_P2P_ID_CAP];
    uint64_t hh = 0;
    int64_t t_connected = 0;
    const uint8_t *named[3];
    snprintf(g_ctx, sizeof(g_ctx), "wire: setup");
    g_hub = nls_new();
    g_npins = 0;
    CHECK(g_hub, "hub");
    {   /* the chain side says: ACTIVE */
        nls_status_t ns;
        memset(&ns, 0, sizeof(ns));
        ns.state = NLS_ST_ACTIVE;
        nls_status_update(g_hub, &ns);
    }
    CHECK(raw_build(IV, "127.0.0.3", 0, 100) == 0, "validator host");
    CHECK(raw_build(IM, "127.0.0.4", 0, 0) == 0, "member host");
    CHECK(raw_build(IS, "127.0.0.5", 0, 0) == 0, "stranger host");
    CHECK(ident_make(&R[IL].id, 0x61 + IL, 0xb1 + IL) == 0, "light identity");
    CHECK(cmt_p2p_pubkey_to_id(R[IL].id.pk.bytes, R[IL].sid) == CMT_OK, "id");
    memcpy(R[IL].fp, R[IL].id.node_id.bytes, 64);
    pin_add(&R[IV]);
    /* context 0: the light node is NOT in set(H) yet (K2: it connects first) */
    named[0] = R[IM].fp;
    members_set(named, 1);
    memcpy(g_fp[NM], R[IL].fp, 64);            /* the outsider is this node   */
    memset(&s, 0, sizeof(s));
    s.me = NM;
    s.boundary = H;
    s.seats_known = 1;
    s.seat_n = 1;
    s.seat_idx[0] = idx_of(R[IM].fp);
    s.hold_n = 0;
    CHECK(s.seat_idx[0] < NM, "member placed");
    CHECK(publish(&s, H + 5) == 0, "context 0");
    {   /* storage.db: the files this program completed (none yet) */
        char path[320];
        nodus_sdb_t *db = NULL;
        snprintf(path, sizeof(path), "%s/wire.db", g_dir);
        (void)unlink(path);
        CHECK(nodus_sdb_open(path, g_chain, &db) == NODUS_SDB_CREATED, "db");
        g_db = nlsh_db_new(db, 1);
        CHECK(g_db, "db wrapper");
    }
    g_with_fresh = 1;
    CHECK(light_build("127.0.0.2", &R[IL].id, 1) == 0, "light node");
    strcpy(lid, nodus_p2p_host_id(nlsh_host(g_L)));

    snprintf(g_ctx, sizeof(g_ctx), "wire 1: the validator is dialled, the "
             "member connects, the stranger is dropped");
    WAIT(has(&R[IV]), 15000, "the light node dials its validator");
    t_connected = now_ms();
    CHECK(raw_dial(&R[IM], lid, "127.0.0.2", nlsh_port(g_L)) == 0, "dial m");
    CHECK(raw_dial(&R[IS], lid, "127.0.0.2", nlsh_port(g_L)) == 0, "dial s");
    WAIT(has(&R[IM]), 15000, "the member connects");
    pump(1500);                                  /* the stranger had its time  */
    CHECK(!has(&R[IS]), "a stranger is no peer of the light node");
    /* The refusal comes after the handshake and the stranger's switch dials a
     * persistent peer again at once (switch.go:357, :415), so its own side may
     * hold the new connection for the moment until it is closed: it stops
     * dialling first, and then it is left without one. */
    CHECK(nodus_p2p_host_set_dial_list(&R[IS].h, NULL, 0) == 0, "stop dialling");
    WAIT(!nodus_p2p_host_has_peer(&R[IS].h, lid), 10000,
         "and its own host holds no peer either");

    snprintf(g_ctx, sizeof(g_ctx), "wire 1b (K2): a node that connected before "
             "it was in set(H) pushes its record when it enters");
    CHECK(cmt_p2p_addrbook_record(R[IV].h.book, lid, NULL) == NULL,
          "the validator holds no record yet (the push found 'not bonded')");
    named[0] = R[IL].fp;
    named[1] = R[IM].fp;
    members_set(named, 2);
    s.me = idx_of(R[IL].fp);
    s.seat_n = 2;
    s.seat_idx[0] = s.me;
    s.seat_idx[1] = idx_of(R[IM].fp);          /* the member is a reporter    */
    CHECK(s.me < NM && s.seat_idx[1] < NM, "members placed");
    CHECK(publish(&s, H + 6) == 0, "context 1: now in set(H)");
    WAIT(cmt_p2p_addrbook_record(R[IV].h.book, lid, NULL) != NULL, 20000,
         "the validator holds the record after the node entered set(H)");

    snprintf(g_ctx, sizeof(g_ctx), "wire 2: status heights, asked once");
    WAIT(nlsh_peer_height(g_L, R[IV].sid, &hh), 15000, "the validator's status");
    CHECK(hh == 100, "its announced height");
    CHECK(nlsh_checker_height(g_L, R[IV].sid, &hh) && hh == 99,
          "committed = announced - 1");
    CHECK(!nlsh_checker_height(g_L, R[IM].sid, &hh), "a member has no height");
    nlsh_stats(g_L, &st);
    /* asked when it connected, and again only every NLSH_STATUS_ASK_NS while
     * it is behind this node's epoch: never twice inside that time, and the
     * member, which is no checker, never */
    CHECK(st.status_asked >= 1 &&
          (int64_t)st.status_asked <=
              1 + (now_ms() - t_connected) / (NLSH_STATUS_ASK_NS / 1000000LL),
          "the validator is asked once per interval, nobody else");

    snprintf(g_ctx, sizeof(g_ctx), "wire 3: 0x40 no status, no block");
    {
        cmt_bsync_msg_t m;
        uint8_t buf[32];
        size_t n = 0;
        cmt_bsync_msg_init(&m);
        m.kind = CMT_BSYNC_MSG_STATUS_REQUEST;
        CHECK(cmt_bsync_msg_marshal(&m, buf, sizeof(buf), &n) == CMT_OK, "enc");
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_BLOCKSYNC, buf, n),
              "send status request");
        cmt_bsync_msg_init(&m);
        m.kind = CMT_BSYNC_MSG_BLOCK_REQUEST;
        m.height = 7;
        CHECK(cmt_bsync_msg_marshal(&m, buf, sizeof(buf), &n) == CMT_OK, "enc");
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_BLOCKSYNC, buf, n),
              "send block request");
        /* the first message that comes back is the answer to the SECOND
         * request (one channel, in order): the first got none */
        WAIT(raw_take(&R[IM], NLSH_CH_BLOCKSYNC, &q), 10000, "no block");
        cmt_bsync_msg_init(&m);
        CHECK(cmt_bsync_msg_unmarshal(q.buf, q.len, &m) == CMT_OK &&
              m.kind == CMT_BSYNC_MSG_NO_BLOCK_RESPONSE && m.height == 7,
              "no block for height 7");
        cmt_bsync_msg_release(&m);
    }

    snprintf(g_ctx, sizeof(g_ctx), "wire 4: a probe of an epoch not verified "
             "yet is held until its context comes");
    {
        nodus_stprobe_req_t rq;
        uint8_t msg[NODUS_STPROBE_REQ_MSG_LEN];
        nodus_stprobe_ans_view_t a;
        /* from the VALIDATOR: only a verified validator or a pin may cause a
         * refresh (P2 a); wire 11 shows what a plain member cannot */
        preq(&rq, H + E_LEN, idx_of(R[IM].fp), s.me);
        memcpy(rq.target_fp, R[IL].fp, 64);
        memcpy(rq.reporter_fp, R[IV].fp, 64);
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        CHECK(nodus_p2p_host_send(&R[IV].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "send probe");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 1), 10000, "held");
        CHECK(nls_epoch_wanted(g_hub) == H + E_LEN,
              "the chain side is asked for the epoch");
        pump(600);
        CHECK(!raw_take(&R[IV], NLSH_CH_STPROBE, &q), "no answer yet");
        s.boundary = H + E_LEN;
        s.seat_idx[0] = s.me;
        CHECK(publish(&s, H + E_LEN + 5) == 0, "context of the next epoch");
        WAIT(raw_take(&R[IV], NLSH_CH_STPROBE, &q), 10000, "the answer");
        CHECK(nodus_stprobe_ans_decode(q.buf, q.len, &a) == 0 &&
              a.code == NODUS_STPROBE_REF_NO_BLOCKS,
              "answered when the context came (this node holds nothing)");
        nlsh_stats(g_L, &st);
        CHECK(st.held_now == 0 && st.probes_refused == 1, "no longer held");

        snprintf(g_ctx, sizeof(g_ctx), "wire 5: a held probe whose deadline "
                 "passes is dropped");
        preq(&rq, H + 3 * E_LEN, idx_of(R[IM].fp), s.me);
        memcpy(rq.target_fp, R[IL].fp, 64);
        memcpy(rq.reporter_fp, R[IM].fp, 64);
        rq.deadline_ms = g_wall + 300;
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "send probe");
        WAIT((nlsh_stats(g_L, &st), st.probes_held_late == 1), 15000,
             "the deadline passed");
        /* (the last publication cleared the hub's wish; what a wish of this
         * member would have left is still there) */
        CHECK(nls_epoch_wanted(g_hub) == 0,
              "a member that is no validator caused no refresh");
        pump(300);
        CHECK(!raw_take(&R[IM], NLSH_CH_STPROBE, &q), "nothing was sent");
        nlsh_stats(g_L, &st);
        /* K1: each probe is counted held ONCE however many passes it waited,
         * and the hold ended at its deadline (it did not start anew each
         * pass): wire 4's probe and this one */
        CHECK(st.probes_held == 2 && st.held_now == 0,
              "two probes were held, once each, and none is held now");
    }

    snprintf(g_ctx, sizeof(g_ctx), "wire 6: a file: refusals before a read, "
             "and one read after admission");
    {
        nodus_stfetch_req_t rq;
        uint8_t msg[NODUS_STFETCH_REQ_MSG_LEN];
        uint64_t reads0;
        memset(&rq, 0, sizeof(rq));
        rq.k = 2;
        rq.h = (uint64_t)DNA_V2_SEGMENT_BLOCKS + 1;
        CHECK(nodus_stfetch_req_encode(&rq, msg) == 0, "encode");
        s.boundary = H + E_LEN;
        s.hold_n = 3;
        s.asker_state[idx_of(R[IM].fp)] = 0;     /* its status is not proven  */
        CHECK(publish(&s, H + E_LEN + 6) == 0, "context, asker not in proof");
        nlsh_stats(g_L, &st);
        reads0 = st.disk_reads;
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STFETCH, msg,
                                  sizeof(msg)), "send");
        WAIT(raw_take(&R[IM], NLSH_CH_STFETCH, &q), 10000, "refusal");
        {
            nodus_stfetch_ans_view_t a;
            CHECK(nodus_stfetch_ans_decode(q.buf, q.len, &a) == 0 &&
                  a.code == NODUS_STFETCH_REF_UNKNOWN_SET,
                  "unknown set: status not in the proof");
        }
        nlsh_stats(g_L, &st);
        CHECK(st.disk_reads == reads0, "no file was read");
        CHECK(nls_askers_unserved(g_hub, R[IL].fp) == 1,
              "the member is in the hub's table, as an unknown asker of this context");
        s.asker_state[idx_of(R[IM].fp)] = 1;     /* now proven ACTIVE          */
        CHECK(publish(&s, H + E_LEN + 7) == 0, "context, asker proven");
        /* admitted by the context, but storage.db has no row that this
         * program completed segment 2: a file that is there (copied in) is
         * not used unchecked, nothing is read */
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STFETCH, msg,
                                  sizeof(msg)), "send");
        WAIT(raw_take(&R[IM], NLSH_CH_STFETCH, &q), 10000, "refusal 2a");
        {
            nodus_stfetch_ans_view_t a;
            CHECK(nodus_stfetch_ans_decode(q.buf, q.len, &a) == 0 &&
                  a.code == NODUS_STFETCH_REF_NOT_HELD,
                  "no database row: not held");
        }
        nlsh_stats(g_L, &st);
        CHECK(st.disk_reads == reads0, "and no file was read");
        {   /* the database now says this program completed segment 2 with the
             * root the context proves (the hand-built root is all zero) */
            uint8_t zero[64];
            memset(zero, 0, sizeof(zero));
            nlsh_db_lock(g_db);
            CHECK(nodus_sdb_put_file(nlsh_db_handle(g_db), 2, zero) ==
                  NODUS_SDB_OK, "put_file");
            nlsh_db_unlock(g_db);
        }
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STFETCH, msg,
                                  sizeof(msg)), "send");
        WAIT(raw_take(&R[IM], NLSH_CH_STFETCH, &q), 10000, "refusal 2");
        {
            nodus_stfetch_ans_view_t a;
            CHECK(nodus_stfetch_ans_decode(q.buf, q.len, &a) == 0 &&
                  a.code == NODUS_STFETCH_REF_NOT_HELD,
                  "admitted, trusted, but no file on this disk: not held");
        }
        nlsh_stats(g_L, &st);
        CHECK(st.disk_reads == reads0 + 1, "exactly one read, after admission");
        /* a verified header of the NEXT epoch between publication and the read
         * pauses the files and nothing is read (CHANGED, decision 2026-12-25:
         * a newer header of the same epoch, H + E + 9 here, paused them before) */
        (void)nls_note_trusted(g_hub, H + E_LEN + 9);
        (void)nls_note_trusted(g_hub, H + 2 * E_LEN + 1);
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STFETCH, msg,
                                  sizeof(msg)), "send");
        WAIT(raw_take(&R[IM], NLSH_CH_STFETCH, &q), 10000, "refusal 3");
        {
            nodus_stfetch_ans_view_t a;
            CHECK(nodus_stfetch_ans_decode(q.buf, q.len, &a) == 0 &&
                  a.code == NODUS_STFETCH_REF_UNKNOWN_SET, "paused");
        }
        nlsh_stats(g_L, &st);
        CHECK(st.disk_reads == reads0 + 1, "the pause read nothing");
    }

    snprintf(g_ctx, sizeof(g_ctx), "wire 7: a peer that enters the sets "
             "connects, one that leaves them is dropped");
    {
        named[0] = R[IL].fp;
        named[1] = R[IM].fp;
        named[2] = R[IS].fp;
        members_set(named, 3);
        s.me = idx_of(R[IL].fp);
        s.boundary = H + E_LEN;
        s.hold_n = 0;
        memset(s.asker_state, 0, sizeof(s.asker_state));
        s.seat_n = 1;
        s.seat_idx[0] = s.me;
        CHECK(publish(&s, H + E_LEN + 20) == 0, "context with the stranger in");
        /* its first dial was refused (not eligible) and a refused dial is not
         * redialled: it dials again, as a member would */
        CHECK(nodus_p2p_host_set_dial_list(&R[IS].h, NULL, 0) == 0, "clear");
        CHECK(raw_dial(&R[IS], lid, "127.0.0.2", nlsh_port(g_L)) == 0, "dial");
        WAIT(has(&R[IS]), 20000, "it connects once it is a member");
        members_set(named, 2);                   /* the stranger leaves        */
        s.me = idx_of(R[IL].fp);
        s.seat_idx[0] = s.me;
        CHECK(publish(&s, H + E_LEN + 30) == 0, "context without it");
        WAIT(!has(&R[IS]), 20000, "it is dropped when it leaves the sets");
        CHECK(has(&R[IM]) && has(&R[IV]),
              "the member that stays and the validator stay");
    }

    snprintf(g_ctx, sizeof(g_ctx), "wire 8: seats not known: held; probes are "
             "not paused by a newer header; then answered from the disk");
    {
        nodus_stprobe_req_t rq;
        uint8_t msg[NODUS_STPROBE_REQ_MSG_LEN];
        nodus_stprobe_ans_view_t a;
        uint64_t reads0, sample_k[DNA_V2_STORAGE_SAMPLES];
        {   /* which segments the samples of this request fall into: stated,
             * not assumed (P = 17280 or 360 move them). An earlier case left a
             * row for segment 2: no row for either segment now. */
            uint8_t sx[DNA_V2_STORAGE_SAMPLES][64];
            uint64_t sh[DNA_V2_STORAGE_SAMPLES], hk[2] = { 1, 2 };
            nodus_stprobe_req_t z;
            memset(&z, 0, sizeof(z));          /* the nonce of preq is zero  */
            CHECK(nodus_stprobe_samples(z.nonce, R[IL].fp, hk, 2, sx, sh) == 0,
                  "samples");
            for (unsigned i = 0; i < DNA_V2_STORAGE_SAMPLES; i++)
                sample_k[i] = (sh[i] - 1) / (uint64_t)DNA_V2_SEGMENT_BLOCKS + 1;
            nlsh_db_lock(g_db);
            CHECK(nodus_sdb_del_file(nlsh_db_handle(g_db), 1) == NODUS_SDB_OK &&
                  nodus_sdb_del_file(nlsh_db_handle(g_db), 2) == NODUS_SDB_OK,
                  "no database row for either segment");
            nlsh_db_unlock(g_db);
        }
        s.seats_known = 0;
        s.hold_n = 2;
        s.seat_n = 2;
        s.seat_idx[0] = s.me;
        s.seat_idx[1] = idx_of(R[IM].fp);
        CHECK(publish(&s, H + E_LEN + 40) == 0, "context without seats");
        (void)nls_note_trusted(g_hub, H + 3 * E_LEN + 1);   /* a newer epoch */
        {
            nls_ctx_t *cc = nls_acquire(g_hub);
            CHECK(cc && !nls_files_allowed(g_hub, cc), "files are paused");
            nls_ctx_release(cc);
        }
        preq(&rq, H + E_LEN, idx_of(R[IM].fp), s.me);
        memcpy(rq.target_fp, R[IL].fp, 64);
        memcpy(rq.reporter_fp, R[IM].fp, 64);
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        pump(PROBE_GAP_MS);                /* the member's last probe is older
                                            * than the gap (P1)              */
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "send probe");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 1), 10000,
             "held for the seats, not refused");
        nlsh_stats(g_L, &st);
        reads0 = st.disk_reads;
        s.seats_known = 1;
        CHECK(publish(&s, H + E_LEN + 91) == 0, "context with seats");
        WAIT(raw_take(&R[IM], NLSH_CH_STPROBE, &q), 10000, "the answer");
        CHECK(nodus_stprobe_ans_decode(q.buf, q.len, &a) == 0 &&
              a.code == NODUS_STPROBE_REF_NOT_HELD,
              "every check passed; storage.db vouches for no file");
        nlsh_stats(g_L, &st);
        CHECK(st.disk_reads == reads0 && st.held_now == 0,
              "K7: no database row for the sampled segment: nothing was read");
        {   /* the database says this program completed the segment of the
             * FIRST sample (the others have no row: the read stops there) */
            uint8_t zero[64];
            memset(zero, 0, sizeof(zero));
            nlsh_db_lock(g_db);
            CHECK(nodus_sdb_put_file(nlsh_db_handle(g_db), sample_k[0], zero) ==
                  NODUS_SDB_OK, "put_file of the first sample's segment");
            nlsh_db_unlock(g_db);
        }
        pump(PROBE_GAP_MS);
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "send probe again");
        WAIT(raw_take(&R[IM], NLSH_CH_STPROBE, &q), 10000, "the answer 2");
        CHECK(nodus_stprobe_ans_decode(q.buf, q.len, &a) == 0 &&
              a.code == NODUS_STPROBE_REF_NOT_HELD,
              "vouched, but the file is not on this disk");
        nlsh_stats(g_L, &st);
        CHECK(st.disk_reads == reads0 + 1,
              "now the disk was read once, after the last check");
    }

    snprintf(g_ctx, sizeof(g_ctx), "wire 10 (P1): the gap between two probes "
             "of one peer is stamped when a probe is taken in");
    {
        nodus_stprobe_req_t rq;
        uint8_t msg[NODUS_STPROBE_REQ_MSG_LEN];
        nodus_stprobe_ans_view_t a;
        uint64_t reads0;
        /* the context: epoch H + E, seats known, this node holds 2 segments,
         * the member is seated: a GOOD probe would be read from the disk */
        s.boundary = H + E_LEN;
        s.seats_known = 1;
        CHECK(publish(&s, H + 10 * E_LEN + 1) == 0, "context");   /* heights above
                                            * every earlier one, for any E     */
        pump(PROBE_GAP_MS);
        /* probe 1: a wrong set hash, refused; probe 2, at once, a good one:
         * RATE, and nothing was computed or read for it */
        preq(&rq, H + E_LEN, idx_of(R[IM].fp), s.me);
        memcpy(rq.target_fp, R[IL].fp, 64);
        memcpy(rq.reporter_fp, R[IM].fp, 64);
        rq.set_hash[0] ^= 1;
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        nlsh_stats(g_L, &st);
        reads0 = st.disk_reads;
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "send the refused probe");
        WAIT(raw_take(&R[IM], NLSH_CH_STPROBE, &q), 10000, "refusal");
        CHECK(nodus_stprobe_ans_decode(q.buf, q.len, &a) == 0 &&
              a.code == NODUS_STPROBE_REF_SET_MISMATCH, "set mismatch");
        preq(&rq, H + E_LEN, idx_of(R[IM].fp), s.me);
        memcpy(rq.target_fp, R[IL].fp, 64);
        memcpy(rq.reporter_fp, R[IM].fp, 64);
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "send the good probe at once");
        WAIT(raw_take(&R[IM], NLSH_CH_STPROBE, &q), 10000, "second answer");
        CHECK(nodus_stprobe_ans_decode(q.buf, q.len, &a) == 0 &&
              a.code == NODUS_STPROBE_REF_RATE,
              "the second probe inside the gap: RATE, though the first was "
              "refused and never answered");
        nlsh_stats(g_L, &st);
        CHECK(st.disk_reads == reads0, "nothing was read for it");
        /* after the gap the next one is looked at again */
        pump(PROBE_GAP_MS);
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "send after the gap");
        WAIT(raw_take(&R[IM], NLSH_CH_STPROBE, &q), 10000, "third answer");
        CHECK(nodus_stprobe_ans_decode(q.buf, q.len, &a) == 0 &&
              a.code != NODUS_STPROBE_REF_RATE, "looked at again after the gap");
        /* a probe that is held and then answered is not refused by its own
         * stamp */
        pump(PROBE_GAP_MS);
        preq(&rq, H + 2 * E_LEN, idx_of(R[IM].fp), s.me);
        memcpy(rq.target_fp, R[IL].fp, 64);
        memcpy(rq.reporter_fp, R[IM].fp, 64);
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "send the probe of the next epoch");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 1), 10000, "held");
        pump(300);
        s.boundary = H + 2 * E_LEN;
        CHECK(publish(&s, H + 10 * E_LEN + 2) == 0, "context of that epoch");
        WAIT(raw_take(&R[IM], NLSH_CH_STPROBE, &q), 10000, "held, then answered");
        CHECK(nodus_stprobe_ans_decode(q.buf, q.len, &a) == 0 &&
              a.code != NODUS_STPROBE_REF_RATE,
              "the held probe is not refused by its own stamp");
    }

    snprintf(g_ctx, sizeof(g_ctx), "wire 11 (P2): only a validator may cause a "
             "refresh; one that names an epoch the chain has not reached is "
             "blocked for a while");
    {
        nodus_stprobe_req_t rq;
        uint8_t msg[NODUS_STPROBE_REQ_MSG_LEN];
        const uint64_t X = H + 9 * E_LEN;      /* far above every context    */
        uint64_t late0;
        CHECK(raw_build(IV2, "127.0.0.6", 0, 100) == 0, "second validator");
        pin_add(&R[IV2]);
        WAIT(has(&R[IV2]), 20000, "the second validator is dialled");
        /* a) a member that is no validator: held, nothing is asked for */
        pump(PROBE_GAP_MS);
        preq(&rq, X, idx_of(R[IM].fp), s.me);
        memcpy(rq.target_fp, R[IL].fp, 64);
        memcpy(rq.reporter_fp, R[IM].fp, 64);
        rq.deadline_ms = g_wall + 800;
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "member probe");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 1), 10000, "held");
        pump(400);
        CHECK(nls_epoch_wanted(g_hub) == 0,
              "a member that is no validator causes no refresh");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 0), 10000, "its hold ends");
        /* b) a validator: the wish is there; a newer context that still does
         * not reach the epoch, then the end of the hold, blocks it */
        nlsh_stats(g_L, &st);
        late0 = st.probes_held_late;
        preq(&rq, X, idx_of(R[IM].fp), s.me);
        memcpy(rq.target_fp, R[IL].fp, 64);
        memcpy(rq.reporter_fp, R[IV].fp, 64);
        rq.deadline_ms = g_wall + 2500;
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        CHECK(nodus_p2p_host_send(&R[IV].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "validator probe");
        WAIT(nls_epoch_wanted(g_hub) == X, 10000,
             "a validator's held probe asks for the epoch");
        s.boundary = H + 2 * E_LEN;
        CHECK(publish(&s, H + 10 * E_LEN + 3) == 0,
              "a newer context that does not reach X");
        WAIT((nlsh_stats(g_L, &st), st.probes_held_late == late0 + 1), 15000,
             "the hold ends");
        /* the held probe asked again in every pass until its hold ended, and
         * the hub keeps the wish until the next publication: this one clears it
         * (and is a context too, so the block is not set by it) */
        CHECK(publish(&s, H + 10 * E_LEN + 4) == 0, "a context after the hold");
        CHECK(nls_epoch_wanted(g_hub) == 0, "no wish is left");
        pump(PROBE_GAP_MS);
        CHECK(nodus_p2p_host_send(&R[IV].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "the same validator again");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 1), 10000, "held again");
        pump(400);
        CHECK(nls_epoch_wanted(g_hub) == 0,
              "its next probe asks for nothing (blocked)");
        /* a second validator's probe for the same epoch still does */
        preq(&rq, X, idx_of(R[IM].fp), s.me);
        memcpy(rq.target_fp, R[IL].fp, 64);
        memcpy(rq.reporter_fp, R[IV2].fp, 64);
        rq.deadline_ms = g_wall + 2500;
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        CHECK(nodus_p2p_host_send(&R[IV2].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "second validator's probe");
        WAIT(nls_epoch_wanted(g_hub) == X, 10000,
             "another validator is not blocked");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 0), 15000, "holds end");
        /* c) that validator keeps its holds so short that no context comes
         * within one: the newer context counts from the FIRST time it named X */
        CHECK(publish(&s, H + 10 * E_LEN + 5) == 0, "a newer context between two holds");
        pump(PROBE_GAP_MS);
        CHECK(nodus_p2p_host_send(&R[IV2].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "again");
        WAIT(nls_epoch_wanted(g_hub) == X, 10000, "it is not blocked yet");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 0), 15000, "the second hold ends");
        CHECK(publish(&s, H + 10 * E_LEN + 6) == 0, "the wish is cleared");
        pump(PROBE_GAP_MS);
        CHECK(nodus_p2p_host_send(&R[IV2].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "a third time");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 1), 10000, "held");
        pump(400);
        CHECK(nls_epoch_wanted(g_hub) == 0, "now it is blocked");
        /* d) a new connection does not end the block */
        nodus_p2p_host_free(&R[IV2].h);
        R[IV2].built = 0;
        WAIT((nlsh_stats(g_L, &st), st.held_now == 0), 15000, "its probe went with it");
        CHECK(raw_build(IV2, "127.0.0.6", 0, 100) == 0, "the same validator is back");
        snprintf(g_pins[g_npins - 1].addr, sizeof(g_pins[0].addr), "%s@%s:%u",
                 R[IV2].sid, R[IV2].ip, (unsigned)R[IV2].port);
        g_pin_gen++;
        WAIT(has(&R[IV2]) && nodus_p2p_host_has_peer(&R[IV2].h, lid), 40000,
             "and connected");
        pump(PROBE_GAP_MS);
        CHECK(nodus_p2p_host_send(&R[IV2].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "its probe");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 1), 10000, "held");
        pump(400);
        CHECK(nls_epoch_wanted(g_hub) == 0, "still blocked");
        /* e) a validator that replaces its held probe before the end, so that
         * no hold of it ever ends */
        CHECK(raw_build(IV3, "127.0.0.7", 0, 100) == 0, "third validator");
        pin_add(&R[IV3]);
        WAIT(has(&R[IV3]), 20000, "the third validator is dialled");
        WAIT((nlsh_stats(g_L, &st), st.held_now == 0), 15000, "nothing is held");
        late0 = st.probes_held_late;
        memcpy(rq.reporter_fp, R[IV3].fp, 64);
        rq.deadline_ms = g_wall + 10000;
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        for (int64_t t0 = now_ms(), first = 1;
             first || now_ms() - t0 < NLSH_HOLD_MAX_NS / 1000000LL + 500; first = 0) {
            CHECK(nodus_p2p_host_send(&R[IV3].h, lid, NLSH_CH_STPROBE, msg,
                                      sizeof(msg)), "a probe in place of the last");
            if (first) {
                WAIT(nls_epoch_wanted(g_hub) == X, 10000, "the first one asks");
                CHECK(publish(&s, H + 10 * E_LEN + 7) == 0, "a newer context");
            }
            pump(PROBE_GAP_MS);
        }
        CHECK(publish(&s, H + 10 * E_LEN + 8) == 0, "the wish is cleared");
        pump(400);
        nlsh_stats(g_L, &st);
        CHECK(st.held_now == 1 && st.probes_held_late == late0,
              "no hold of it has ended, one is there");
        CHECK(nls_epoch_wanted(g_hub) == 0, "and it asks for nothing any more");
    }

    snprintf(g_ctx, sizeof(g_ctx), "wire 12: a segment built from fresh blocks "
             "is held in the pass in which its context comes");
    {
        nodus_stprobe_req_t rq;
        uint8_t msg[NODUS_STPROBE_REQ_MSG_LEN], zero[64];
        nodus_stprobe_ans_view_t a;
        uint64_t reads0, held0;
        memset(zero, 0, sizeof(zero));        /* the published root of ctx_make */
        nlsh_db_lock(g_db);
        CHECK(nodus_sdb_del_file(nlsh_db_handle(g_db), 1) == NODUS_SDB_OK &&
              nodus_sdb_del_file(nlsh_db_handle(g_db), 2) == NODUS_SDB_OK,
              "no database row for either segment");
        nlsh_db_unlock(g_db);
        pump(PROBE_GAP_MS);
        preq(&rq, H + 3 * E_LEN, idx_of(R[IM].fp), s.me);
        memcpy(rq.target_fp, R[IL].fp, 64);
        memcpy(rq.reporter_fp, R[IM].fp, 64);
        CHECK(nodus_stprobe_req_encode(&rq, msg) == 0, "encode");
        nlsh_stats(g_L, &st);
        held0 = st.probes_held;            /* (one of wire 11 is still held)   */
        CHECK(nodus_p2p_host_send(&R[IM].h, lid, NLSH_CH_STPROBE, msg,
                                  sizeof(msg)), "send the probe of the next epoch");
        WAIT((nlsh_stats(g_L, &st), st.probes_held == held0 + 1), 10000, "held");
        reads0 = st.disk_reads;
        CHECK(nlsh_fresh(g_L) != NULL, "the host has the fresh-block module");
        /* no pass of the host between these three */
        nlsb_test_built(nlsh_fresh(g_L), 1, zero);
        nlsb_test_built(nlsh_fresh(g_L), 2, zero);
        s.boundary = H + 3 * E_LEN;
        CHECK(publish(&s, H + 10 * E_LEN + 9) == 0, "context of that epoch");
        WAIT(raw_take(&R[IM], NLSH_CH_STPROBE, &q), 10000, "answered");
        CHECK(nodus_stprobe_ans_decode(q.buf, q.len, &a) == 0 &&
              a.code == NODUS_STPROBE_REF_NOT_HELD,
              "(there is no such file on this disk)");
        nlsh_stats(g_L, &st);
        CHECK(st.disk_reads == reads0 + 1,
              "the segment was recorded before the probe was answered");
    }

    /* wire 13: a write error is tried again NLSH_DISK_RETRY_NS after it was set,
     * with no new context. What it proves: the flag is set (nlsh_test_disk_error
     * does what a files or fresh-block report does), it is NOT cleared before the
     * time, a second report of the same error does not move the time (the files
     * module reports it on every pass), and it is cleared after the time with the
     * same context. Flags: none; leaves nothing; the clock is g_skew. Falsely
     * passes if the hook sets another flag than the module reports: the hook calls
     * the same function as fb_report. */
    snprintf(g_ctx, sizeof(g_ctx), "wire 13: a write error is tried again after "
             "a minute, without a new context");
    {
        nlsh_stats_t st2;
        nlsh_stats(g_L, &st2);
        CHECK(!st2.disk_error, "no write error before");
        nlsh_test_disk_error(g_L);
        pump(100);
        nlsh_stats(g_L, &st2);
        CHECK(st2.disk_error, "the error stops building");
        g_skew += NLSH_DISK_RETRY_NS - 5LL * 1000000000LL;
        nlsh_test_disk_error(g_L);                 /* the same error again       */
        pump(100);
        nlsh_stats(g_L, &st2);
        CHECK(st2.disk_error, "not yet: the minute is not over");
        g_skew += 6LL * 1000000000LL;
        pump(100);
        nlsh_stats(g_L, &st2);
        CHECK(!st2.disk_error,
              "a minute after the FIRST report it is cleared (the second did not "
              "move the time), and no context came");
    }

    snprintf(g_ctx, sizeof(g_ctx), "wire 9: the light client is locked: the "
             "host closes and drops everybody");
    {
        nls_status_t ns;
        memset(&ns, 0, sizeof(ns));
        ns.state = NLS_ST_LOCKED;
        nls_status_update(g_hub, &ns);
        /* K9: the whole 4004 host is freed; the other side sees the
         * connections end, and a new connection is refused */
        WAIT(!nodus_p2p_host_has_peer(&R[IM].h, lid) &&
             !nodus_p2p_host_has_peer(&R[IV].h, lid), 20000,
             "the peers see every connection end");
        CHECK(nlsh_host(g_L) == NULL, "the host is gone");
        CHECK(raw_dial(&R[IS], lid, "127.0.0.2", nlsh_port(g_L)) == 0, "dial");
        pump(1500);
        CHECK(!nodus_p2p_host_has_peer(&R[IS].h, lid),
              "a new connection is refused");
        {   /* every accessor is safe after it */
            nlsh_stats_t cs;
            nlsh_reach_t cr;
            nlsh_stats(g_L, &cs);
            nlsh_reach_get(g_L, &cr);
            nlsh_poll(g_L, 0);
            CHECK(nlsh_port(g_L) != 0 && nlsh_me(g_L) != NULL,
                  "the accessors still answer");
        }
    }
    nlsh_free(g_L);
    g_L = NULL;
    nlsh_db_free(g_db);
    g_db = NULL;
    raw_free_all();
    nls_free(g_hub);
    g_hub = NULL;
    return 0;
}

/* ── reachability: four checkers ─────────────────────────────────────── */

/* `member`: this node is in set(H) and has a record the checkers can dial (mode
 * 1). Without it the world is a computer that is not registered yet (`check`
 * and `consent`): nobody holds a record of it, so the verdict can come from the
 * check in mode 0 alone. */
static int reach_world(int close_listener, int nchk, int member,
                       nlsh_reach_t *out) {
    int n = 0;
    nlsh_stats_t st;
    g_hub = nls_new();
    g_npins = 0;
    CHECK(g_hub, "hub");
    for (int i = 0; i < nchk; i++) {
        char ip[16];
        snprintf(ip, sizeof(ip), "127.0.0.%u", (unsigned)(10 + i) & 0xffu);
        CHECK(raw_build(i, ip, 1, -1) == 0, "checker host");
        pin_add(&R[i]);
    }
    CHECK(ident_make(&R[IL + 1].id, 0x70, 0xc0) == 0, "light identity");
    CHECK(cmt_p2p_pubkey_to_id(R[IL + 1].id.pk.bytes, R[IL + 1].sid) == CMT_OK,
          "id");
    snprintf(g_member_sid, sizeof(g_member_sid), "%s", R[IL + 1].sid);
    g_chk_height = 0;
    if (member) {   /* in set(H): only then it hands its record to the peer
         * exchange (nodus_p2p_host.c h_own_record: self_bonded), and a checker
         * answers mode 1 only for a record it holds (code 6 without one) */
        const uint8_t *named[1];
        cspec_t s;
        memcpy(R[IL + 1].fp, R[IL + 1].id.node_id.bytes, 64);
        named[0] = R[IL + 1].fp;
        members_set(named, 1);
        memcpy(g_fp[NM], R[IL + 1].fp, 64);
        memset(&s, 0, sizeof(s));
        s.me = idx_of(R[IL + 1].fp);
        s.boundary = 4 * E_LEN;
        s.seats_known = 1;
        s.seat_n = 1;
        s.seat_idx[0] = s.me;
        CHECK(s.me < NM, "member placed");
        CHECK(publish(&s, 4 * E_LEN + 5) == 0, "context with this node in set(H)");
    }
    CHECK(light_build("127.0.0.2", &R[IL + 1].id, 0) == 0, "light node");
    CHECK(nlsh_start(g_L) == 0, "start");
    if (close_listener) {
        /* a real closed port: the socket the checkers must dial is shut */
        nodus_p2p_host_t *hh = nlsh_host(g_L);
        nodus_net_close(hh->io.listen_fd);
        hh->io.listen_fd = NODUS_SOCK_INVALID;
    }
    if (nchk >= NODUS_REACH_VERDICT_MIN) {
        WAIT((nlsh_reach_get(g_L, out), out->verdict != NLSH_V_UNKNOWN), 60000,
             "the verdict");
    } else {
        /* too few checkers for a verdict: the round (NLSH_REACH_ROUND_NS =
         * 20 s) ends without one; waited for by the clock of the round */
        WAIT((nlsh_stats(g_L, &st), st.checks_mode0 == (uint64_t)nchk), 30000,
             "every checker was asked");
        pump(22000);
        nlsh_reach_get(g_L, out);
    }
    nlsh_stats(g_L, &st);
    n = (int)st.checks_mode0;
    CHECK(n == nchk, "each checker was asked once");
    return 0;
}

static int group_reach(void) {
    nlsh_reach_t rr;
    snprintf(g_ctx, sizeof(g_ctx), "reach 1: four checkers dial back: reachable");
    CHECK(reach_world(0, 4, 1, &rr) == 0, "world");
    CHECK(rr.verdict == NLSH_V_REACHABLE && rr.have_addr &&
          strcmp(rr.ip, "127.0.0.2") == 0 && rr.port == nlsh_port(g_L),
          "reachable at the address the checkers saw");
    CHECK(rr.code_n[NODUS_REACH_CODE_REACHED] >= NODUS_REACH_VERDICT_MIN &&
          rr.code_n[NODUS_REACH_CODE_NO_CONN] == 0,
          "the answers are counted by their code");
    {
        nlsh_stats_t st;
        nlsh_stats(g_L, &st);
        CHECK(st.addr_set == 1, "the address is taken once, after reachable");
        pump(1500);
        nlsh_stats(g_L, &st);
        CHECK(st.addr_set == 1 && st.checks_mode0 == 4,
              "and not again (one signed record per address)");
    }
    /* K3: a port that closes while the program runs. The epoch question of
     * mode 1 (answers about the RECORDED address) turns the verdict to
     * CLOSED, and back when the port is open again. */
    snprintf(g_ctx, sizeof(g_ctx), "reach K3: reachable, then closed by mode 1, "
             "then reachable again");
    {
        nodus_p2p_host_t *hh = nlsh_host(g_L);
        const uint16_t port = nlsh_port(g_L);
        nlsh_reach_t r2;
        const char *lid2 = nodus_p2p_host_id(hh);
        /* every checker holds the record of this node before the port is shut:
         * without it a checker answers 6 and the case would prove nothing */
        WAIT(cmt_p2p_addrbook_record(R[0].h.book, lid2, NULL) &&
             cmt_p2p_addrbook_record(R[1].h.book, lid2, NULL) &&
             cmt_p2p_addrbook_record(R[2].h.book, lid2, NULL) &&
             cmt_p2p_addrbook_record(R[3].h.book, lid2, NULL), 30000,
             "the four checkers hold the record of the light node");
        {   /* no checker has announced a height yet: the question of the epoch
             * is tied to THEIR epoch, so none is out, although this node's own
             * is known and its CURRENT record has left. (The verdict made it
             * sign a second record; peer exchange sends that one 30 s after the
             * first, and nobody is asked before.) */
            nodus_p2p_reach_stats_t rs;
            WAIT(nodus_p2p_host_own_record_state(hh, R[0].sid, NULL) == NODUS_P2P_OWNREC_LEFT &&
                 nodus_p2p_host_own_record_state(hh, R[1].sid, NULL) == NODUS_P2P_OWNREC_LEFT &&
                 nodus_p2p_host_own_record_state(hh, R[2].sid, NULL) == NODUS_P2P_OWNREC_LEFT &&
                 nodus_p2p_host_own_record_state(hh, R[3].sid, NULL) == NODUS_P2P_OWNREC_LEFT,
                 60000, "the current record has left to all four");
            pump(600);
            nodus_p2p_reach_stats(hh, &rs);
            CHECK(rs.asks == 0, "a checker of unknown height is not asked");
        }
        g_chk_height = 5 * (int64_t)E_LEN + 1;   /* the checkers are at epoch 5 */
        (void)nls_note_trusted(g_hub, 5 * E_LEN);
        (void)nodus_net_close(hh->io.listen_fd);
        hh->io.listen_fd = NODUS_SOCK_INVALID;
        WAIT((nlsh_reach_get(g_L, &r2), r2.verdict == NLSH_V_CLOSED), 90000,
             "mode 1 says the recorded address is closed");
        CHECK(nodus_p2p_io_listen(&hh->io, "127.0.0.2", port) == 0, "relisten");
        g_chk_height = 6 * (int64_t)E_LEN + 1;
        (void)nls_note_trusted(g_hub, 6 * E_LEN);
        WAIT((nlsh_reach_get(g_L, &r2), r2.verdict == NLSH_V_REACHABLE), 90000,
             "mode 1 says it is open again");

        /* K4: closed at the dial of the epoch, open again before the checkers'
         * own repeat a quarter of an epoch later. The epoch's pay hangs on that
         * repeat, so no check in mode 0 may take its place meanwhile, however
         * long the light node's own timer has been over. */
        snprintf(g_ctx, sizeof(g_ctx), "reach K4: the checkers' repeat is left alone");
        {
            nlsh_stats_t st;
            uint64_t before;
            nlsh_stats(g_L, &st);
            before = st.checks_mode0;
            (void)nodus_net_close(hh->io.listen_fd);
            hh->io.listen_fd = NODUS_SOCK_INVALID;
            g_chk_height = 7 * (int64_t)E_LEN + 1;
            (void)nls_note_trusted(g_hub, 7 * E_LEN);
            WAIT((nlsh_reach_get(g_L, &r2), r2.verdict == NLSH_V_CLOSED), 90000,
                 "closed at the dial of epoch 7");
            g_skew += 301LL * 1000000000LL;
            pump(4000);
            nlsh_stats(g_L, &st);
            CHECK(st.checks_mode0 == before, "no check in mode 0 while they repeat");
            CHECK(nodus_p2p_io_listen(&hh->io, "127.0.0.2", port) == 0, "relisten");
            g_chk_height += (int64_t)E_LEN / 4 + 1;           /* still epoch 7 */
            WAIT((nlsh_reach_get(g_L, &r2), r2.verdict == NLSH_V_REACHABLE), 60000,
                 "their repeat finds it open, in the same epoch");
            nlsh_stats(g_L, &st);
            CHECK(st.checks_mode0 == before, "and nothing else was asked");
        }

        /* K6: closed for a whole epoch. After the third failed dial the checkers
         * are done with it until the next epoch, so from then on this node looks
         * itself again: an owner who opens the port must not wait for the next
         * epoch to see it. */
        snprintf(g_ctx, sizeof(g_ctx), "reach K6: after their last dial it looks itself");
        {
            nlsh_stats_t st;
            uint64_t before;
            nlsh_stats(g_L, &st);
            before = st.checks_mode0;
            (void)nodus_net_close(hh->io.listen_fd);
            hh->io.listen_fd = NODUS_SOCK_INVALID;
            g_dials = 0;
            g_chk_height = 8 * (int64_t)E_LEN + 1;
            (void)nls_note_trusted(g_hub, 8 * E_LEN);
            WAIT((nlsh_reach_get(g_L, &r2), r2.verdict == NLSH_V_CLOSED && g_dials >= 4),
                 90000, "closed at the first dial of epoch 8");
            g_chk_height += (int64_t)E_LEN / 4 + 1;
            WAIT(g_dials >= 8, 60000, "the second dial of all four");
            g_skew += 301LL * 1000000000LL;
            pump(2000);
            nlsh_stats(g_L, &st);
            CHECK(st.checks_mode0 == before, "a third dial is to come: no check in mode 0");
            g_chk_height += (int64_t)E_LEN / 4 + 1;           /* still epoch 8 */
            WAIT(g_dials >= 12, 60000, "the third dial of all four");
            WAIT((nlsh_stats(g_L, &st), st.checks_mode0 >= before + 4), 20000,
                 "then the light node looks itself");
            pump(3000);
            nlsh_reach_get(g_L, &r2);
            CHECK(r2.verdict == NLSH_V_CLOSED, "still closed");
            CHECK(nodus_p2p_io_listen(&hh->io, "127.0.0.2", port) == 0, "relisten");
            g_skew += 301LL * 1000000000LL;
            WAIT((nlsh_reach_get(g_L, &r2), r2.verdict == NLSH_V_REACHABLE), 30000,
                 "open again in the same epoch, seen by its own check");
        }

        /* K5: this node's address changes. The connections end one after the
         * other, so there is always a checker connected; each one that is
         * connected again sees another address than the record's and asks for dial
         * data. That is how the change is noticed: a check in mode 0, a new
         * record, and the question in mode 1 again. */
        snprintf(g_ctx, sizeof(g_ctx), "reach K5: a changed address is noticed");
        {
            nlsh_stats_t st;
            uint64_t before;
            nlsh_stats(g_L, &st);
            before = st.addr_set;
            CHECK(nodus_p2p_host_set_dial_source(hh, "127.0.0.3") == 0, "another address");
            (void)nodus_net_close(hh->io.listen_fd);
            hh->io.listen_fd = NODUS_SOCK_INVALID;
            CHECK(nodus_p2p_io_listen(&hh->io, "127.0.0.3", port) == 0, "listen there");
            for (int i = 0; i < 4; i++) {
                char ip[16];
                snprintf(ip, sizeof(ip), "127.0.0.%u", (unsigned)(10 + i) & 0xffu);
                nodus_p2p_host_free(&R[i].h);
                R[i].built = 0;
                WAIT(!has(&R[i]), 30000, "one connection ends");
                CHECK(has(&R[(i + 1) % 4]) && has(&R[(i + 2) % 4]) &&
                      has(&R[(i + 3) % 4]), "the other three stayed");
                CHECK(raw_build(i, ip, 1, -1) == 0, "the checker is back");
                snprintf(g_pins[i].addr, sizeof(g_pins[0].addr), "%s@%s:%u",
                         R[i].sid, R[i].ip, (unsigned)R[i].port);
                g_pin_gen++;
                WAIT(has(&R[i]), 60000, "and connected");
                if (i < 3) {        /* fewer than a verdict needs: one checker, or
                                     * three, can say it falsely               */
                    nlsh_stats_t s0;
                    uint64_t m0;
                    WAIT(nodus_p2p_reach_other_address(hh) == i + 1, 60000,
                         "asked at once, it sees another address");
                    nlsh_stats(g_L, &s0);
                    m0 = s0.checks_mode0;
                    g_skew += 66LL * 1000000000LL;  /* NLSH_REACH_RETRY_NS + 1 s */
                    pump(2000);
                    nlsh_stats(g_L, &s0);
                    CHECK(s0.checks_mode0 == m0, "that alone starts no check");
                }
            }
            /* The fourth says it too: that starts the check. The verdict stays
             * REACHABLE on a refused question, so no timer runs here. */
            g_skew += 66LL * 1000000000LL;
            WAIT((nlsh_reach_get(g_L, &r2), strcmp(r2.ip, "127.0.0.3") == 0 &&
                  r2.verdict == NLSH_V_REACHABLE), 90000, "reachable at the new address");
            nlsh_stats(g_L, &st);
            CHECK(st.addr_set == before + 1, "it is this node's address now");
            WAIT(cmt_p2p_addrbook_record(R[0].h.book, lid2, NULL) != NULL &&
                 nodus_p2p_host_own_record_state(hh, R[0].sid, NULL) == NODUS_P2P_OWNREC_LEFT,
                 60000, "the new record goes out");
            WAIT(g_check_code == 0 && memcmp(g_check_ip, hh->own_ip.b, 16) == 0, 60000,
                 "and is what they dial in mode 1");
        }
    }
    nlsh_free(g_L);
    g_L = NULL;
    raw_free_all();
    nls_free(g_hub);
    g_hub = NULL;
    g_npins = 0;

    snprintf(g_ctx, sizeof(g_ctx), "reach 2: a closed port: PORT CLOSED, and "
             "no address is taken");
    CHECK(reach_world(1, 4, 0, &rr) == 0, "world");
    CHECK(rr.verdict == NLSH_V_CLOSED, "closed");
    CHECK(rr.code_n[NODUS_REACH_CODE_NO_CONN] >= NODUS_REACH_VERDICT_MIN &&
          rr.code_n[NODUS_REACH_CODE_REACHED] == 0,
          "\"no connection\" is told apart from the other answers");
    {
        nlsh_stats_t st;
        nlsh_stats(g_L, &st);
        CHECK(st.addr_set == 0, "no address is taken from a closed verdict");
        {   /* the fact `status` shows: the table row with this verdict */
            nlsh_decide_in_t in;
            memset(&in, 0, sizeof(in));
            in.state = NLS_ST_ACTIVE;
            in.have_ctx = 1;
            in.verdict = rr.verdict;
            CHECK(nlsh_decide(&in).port_closed, "PORT CLOSED is shown");
        }
    }
    nlsh_free(g_L);
    g_L = NULL;
    raw_free_all();
    nls_free(g_hub);
    g_hub = NULL;
    g_npins = 0;

    snprintf(g_ctx, sizeof(g_ctx), "reach 3: two checkers only: unknown, no "
             "address");
    CHECK(reach_world(0, 2, 0, &rr) == 0, "world");
    CHECK(rr.verdict == NLSH_V_UNKNOWN && !rr.have_addr, "unknown");
    {
        nlsh_stats_t st;
        nlsh_stats(g_L, &st);
        CHECK(st.addr_set == 0, "no address from an unknown verdict");
    }
    nlsh_free(g_L);
    g_L = NULL;
    raw_free_all();
    nls_free(g_hub);
    g_hub = NULL;
    return 0;
}

/* ── main ────────────────────────────────────────────────────────────── */

/* Remove the test's own directory tree (the hosts' address books, sequence
 * files, the light node's directories, the databases). */
static void rm_tree(const char *path) {
    DIR *d = opendir(path);
    struct dirent *e;
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        char p[1024];
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(p, sizeof(p), "%s/%s", path, e->d_name);
        if (unlink(p) != 0) rm_tree(p);
    }
    closedir(d);
    (void)rmdir(path);
}

/* ── group: the announced height (decision 2026-12-25) ────────────────── */

#define SEC_NS(x) ((int64_t)(x) * 1000000000LL)

/* ann: the lower median of the heights of the peers that answered within 180 s;
 * the height the reach module is given; how often a peer is asked.
 * Proves: the values with 1, 2, 3 and 8 peers, one liar high and one liar low
 * (3 or more: the median stays), stale answers left out (and the newest stamp
 * still counted), nobody answered; the cap of two epochs above the trusted
 * height; the gaps of 2 s (within 3 blocks of the next multiple of E), 10 s
 * (within 15) and 60 s (else), for a peer in this node's epoch, behind it and
 * ahead of it, in both builds (E = 15 has no 60 s band). Flags: none. Leaves
 * nothing. Falsely passes only if the function and these numbers were wrong the
 * same way. */
static int group_announce(void) {
    nlsh_ann_peer_t v[8];
    int64_t newest = 0;
    const int64_t now = SEC_NS(1000);
    const uint64_t E = E_LEN;

    snprintf(g_ctx, sizeof(g_ctx), "announce: the lower median");
    memset(v, 0, sizeof(v));
    CHECK(nlsh_announced_height(v, 0, now, &newest) == 0 && newest == -1,
          "no peer: nothing, no stamp");
    for (int i = 0; i < 8; i++) { v[i].have = 1; v[i].height = 5000 + (uint64_t)i;
                                  v[i].answered_ns = now - SEC_NS(10); }
    CHECK(nlsh_announced_height(v, 1, now, &newest) == 5000 && newest == now - SEC_NS(10),
          "1 peer: its height");
    CHECK(nlsh_announced_height(v, 2, now, &newest) == 5000, "2 peers: the lower");
    CHECK(nlsh_announced_height(v, 3, now, &newest) == 5001, "3 peers: the middle");
    CHECK(nlsh_announced_height(v, 8, now, &newest) == 5003,
          "8 peers: the lower of the two in the middle");
    /* one liar moves the median by one place among the honest heights, never
     * out of their range (honest: 5000..5007 here) */
    v[2].height = 1u << 30;                       /* one liar, high             */
    CHECK(nlsh_announced_height(v, 8, now, &newest) == 5004,
          "8 peers, one liar high: the next honest height");
    v[0].height = 1;                              /* and one low                */
    CHECK(nlsh_announced_height(v, 8, now, &newest) == 5004,
          "8 peers, a liar high and one low: still an honest height");
    for (int i = 0; i < 3; i++) { v[i].have = 1; v[i].height = 5000 + (uint64_t)i; }
    v[1].height = 1u << 30;                       /* 3 peers: one liar high     */
    CHECK(nlsh_announced_height(v, 3, now, &newest) == 5002,
          "3 peers, one high liar: the highest honest one, never beyond it");
    v[1].height = 1;                              /* 3 peers: one liar low      */
    CHECK(nlsh_announced_height(v, 3, now, &newest) == 5000,
          "3 peers, one low liar: the lowest honest one, never below it");

    snprintf(g_ctx, sizeof(g_ctx), "announce: stale answers");
    for (int i = 0; i < 3; i++) { v[i].height = 5000 + (uint64_t)i;
                                  v[i].answered_ns = now - SEC_NS(10); }
    v[0].answered_ns = now - SEC_NS(181);
    v[1].answered_ns = now - SEC_NS(180);
    CHECK(nlsh_announced_height(v, 3, now, &newest) == 5001 &&
              newest == now - SEC_NS(10),
          "181 s old: left out; 180 s old: counted; the stamp is the newest of all");
    for (int i = 0; i < 3; i++) v[i].answered_ns = now - SEC_NS(200 + i);
    CHECK(nlsh_announced_height(v, 3, now, &newest) == 0 &&
              newest == now - SEC_NS(200),
          "every answer stale: no height, but the newest stamp is told");
    v[1].have = 0;
    CHECK(nlsh_announced_height(v, 3, now, NULL) == 0, "NULL stamp out is allowed");

    snprintf(g_ctx, sizeof(g_ctx), "announce: the height the reach module gets");
    CHECK(nlsh_reach_height_of(1000, 0, E) == 1000, "nothing announced");
    CHECK(nlsh_reach_height_of(1000, 900, E) == 1000, "below: the trusted one");
    CHECK(nlsh_reach_height_of(1000, 1000 + E, E) == 1000 + E, "inside the cap");
    CHECK(nlsh_reach_height_of(1000, 1000 + 2 * E, E) == 1000 + 2 * E, "on the cap");
    CHECK(nlsh_reach_height_of(1000, 1000 + 2 * E + 1, E) == 1000 + 2 * E,
          "above it: two epochs above the trusted height, no more");
    CHECK(nlsh_reach_height_of(1000, UINT64_MAX, E) == 1000 + 2 * E, "a wild height");

    /* the gaps by the blocks `to` before the next multiple of E (the numbers are
     * written out here, not read from the constants, so that a change of a
     * constant shows; the constants are checked against them as well). The same
     * test runs in both builds: at E = 15 `to` never passes 15, so the 60 s band
     * is not reached and the assertions below choose the band by `to`. */
    snprintf(g_ctx, sizeof(g_ctx), "announce: how often a peer is asked");
    CHECK(NLSH_STATUS_ASK_NS == SEC_NS(10) && NLSH_STATUS_ASK_IN_EPOCH_NS == SEC_NS(60) &&
              NLSH_STATUS_ASK_NEAR_NS == SEC_NS(2) &&
              NLSH_STATUS_ASK_SOON_NS == SEC_NS(10) &&
              NLSH_STATUS_NEAR_BLOCKS == 3 && NLSH_STATUS_SOON_BLOCKS == 15,
          "the named numbers: 2 s within 3 blocks, 10 s within 15, else 60 s");
    CHECK(nlsh_status_ask_gap_ns(0, 0, 5 * E, E) == SEC_NS(10),
          "no answer yet: every 10 s");
    {
        static const uint64_t tos[] = { 1, 2, 3, 4, 5, 14, 15, 16, 17, 100, 700 };
        for (size_t i = 0; i < sizeof(tos) / sizeof(tos[0]); i++) {
            const uint64_t to = tos[i];
            const int64_t want = to <= 3 ? SEC_NS(2) : to <= 15 ? SEC_NS(10) : SEC_NS(60);
            if (to >= E - 1) continue;           /* the peer must stay in the epoch */
            snprintf(g_ctx, sizeof(g_ctx), "announce: in this node's epoch, %llu "
                     "blocks before the next multiple", (unsigned long long)to);
            CHECK(nlsh_status_ask_gap_ns(1, 6 * E - to, 5 * E + 3, E) == want,
                  "2 s within 3 blocks, 10 s within 15, else every 60 s");
        }
    }
    snprintf(g_ctx, sizeof(g_ctx), "announce: how often a peer is asked, the other cases");
    CHECK(nlsh_status_ask_gap_ns(1, 3 * E + 5, 5 * E + 3, E) == SEC_NS(10),
          "behind this node's epoch: every 10 s");
    CHECK(nlsh_status_ask_gap_ns(1, 4 * E - 2, 5 * E + 3, E) == SEC_NS(2),
          "behind this node's epoch, 2 blocks before its next epoch: every 2 s");
    CHECK(nlsh_status_ask_gap_ns(1, 6 * E - 3, 5 * E + 3, E) == SEC_NS(2),
          "3 blocks before the next epoch: 2 s (the first block that names it)");
    CHECK(nlsh_status_ask_gap_ns(1, 6 * E - 4, 5 * E + 3, E) == SEC_NS(10),
          "4 blocks before: 10 s");
    CHECK(nlsh_status_ask_gap_ns(1, 6 * E + 5, 5 * E + 3, E) ==
              nlsh_status_ask_gap_ns(1, 5 * E + 5, 5 * E + 3, E),
          "ahead of this node's epoch: asked by the same rule as one inside it");
    CHECK(nlsh_status_ask_gap_ns(1, 5 * E + 5, 5 * E + 3, 0) == SEC_NS(10),
          "no epoch length known: 10 s");
    if (E <= NLSH_STATUS_SOON_BLOCKS) {
        for (uint64_t to = 1; to + 1 < E; to++)
            CHECK(nlsh_status_ask_gap_ns(1, 6 * E - to, 5 * E + 3, E) <= SEC_NS(10),
                  "short-epoch build: never the 60 s band, 10 s at the slowest");
    } else {
        CHECK(nlsh_status_ask_gap_ns(1, 5 * E + 5, 5 * E + 3, E) == SEC_NS(60),
              "production epoch: the middle of an epoch is asked once a minute");
    }
    return 0;
}

int main(void) {
    const char *tmp = getenv("TMPDIR");
    int rc = 0;
    memset(g_set_hash, 0xA5, sizeof(g_set_hash));
    memset(g_chain, 0x42, sizeof(g_chain));
    if (fps_init() != 0) { fprintf(stderr, "fps_init\n"); return 1; }
    snprintf(g_dir, sizeof(g_dir), "%s/lshost-XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) { fprintf(stderr, "mkdtemp\n"); return 1; }
    if (group_table() || group_announce() || group_probe() || group_file() ||
        group_delete() || group_db() || group_wire() || group_reach())
        rc = 1;
    else
        printf("test_light_storage_host: %d checks passed\n", g_checks);
    rm_tree(g_dir);
    return rc;
}
