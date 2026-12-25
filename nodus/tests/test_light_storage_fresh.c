/**
 * @file test_light_storage_fresh.c
 * @brief Light storage node, package 7, second step, point 6: the driver of
 *        the downloader (tools/nodus_light_storage_fresh.{h,c}) and the
 *        resumable re-check of a span file (nodus_span_open_begin / _step in
 *        src/storage/nodus_span_fill.c). Plan docs/plans/approved/2026-12-23-
 *        light-storage-node.md 5.6, 5.10 "Deletion", 6.4, section 10 T9.
 *
 * THE FIXTURE is the chain of test_span_fixture.h (the one test_span_fill.c
 * uses): real, decodable blocks P + 1 … P + MAX (P = DNA_V2_SEGMENT_BLOCKS,
 * MAX = NODUS_SPAN_MAX_BLOCKS = P + 2E; 17 280 / 18 720 in production, 360 /
 * 390 at epoch length 15), block 2P + 1 carrying the REAL signed commit of
 * 2P. The "host" is this file: the rows of nlsb_cfg_t (send, close, peers,
 * light block, report, the lock) are plain functions over fake
 * 0x40 peers that answer from the chain in the real message encoding; the
 * chain thread's part of the hub (nls_lb_take / nls_lb_done) is a function
 * called once per round; the time is a counter (100 ms a round, advanced by
 * the case where it needs to jump). No socket, no thread, no clock, no
 * environment. All files go under one mkdtemp directory in $TMPDIR, removed
 * at the end (also after a failure).
 *
 * The seams: -Wl,--wrap=nodus_fs_pwrite_all fails the next N writes (a span
 * file, a segment build); everything else is the real code. The context of
 * a pass (nls_ctx_t) is built by hand: published segments with roots, the
 * header height T.
 *
 * Each case below says what it proves, its parameters, what it leaves behind
 * and how it could pass falsely. "Break" names the single line of
 * nodus_light_storage_fresh.c (or nodus_span_fill.c) whose change makes the
 * case fail. NOTHING HERE WAS RUN by its author (the orchestrator runs it).
 *
 *  first    from an EMPTY directory to the first complete segment file: one
 *           span of the longest length (T = P + MAX, 18 720 blocks) from four
 *           honest peers, hashes into storage.db, the period writer with the
 *           validator set of 2P from the light store; seg-2.{dat,idx,ok} are
 *           BYTE-EQUAL to a full node's export of the same blocks. The file is
 *           NOT recorded while the context shows segment 2 unpublished; a
 *           context that publishes it with the same root records it
 *           (nodus_sdb_get_file gives that root). No pass of the builder moves
 *           more than NLSB_STEP_PIECES heights; claims(2) is 1 while it builds
 *           and 0 once built; the lock of storage.db is never held while the
 *           hash source runs (the lock rows count). Break: record before the
 *           root comparison (record_one) → "not recorded" fails; hold the lock
 *           in build_step → the dead-lock flag. Falsely: a hash source that
 *           takes no lock (this one does, and flags a re-entry).
 *  mismatch the same built file, a context that publishes another root:
 *           never recorded, the file stays where it is (deletion is the host's
 *           alone), no second build, claims 0. Break: `== 0` to `!= 0` on the
 *           memcmp in record_one.
 *  spans    a span of exactly E, then the next epochs one by one, and a complete
 *           file of ONE block resumed at the start: hashes of every height are
 *           in storage.db and equal the chain's; one span per EPOCH, not per
 *           header: with c a multiple of E the first context of the next epoch
 *           opens one although its T is only E - 1 above c (the old rule waited a
 *           whole epoch), a second context of that epoch none, and the
 *           next epoch's span starts where the last ended; (decision
 *           2026-12-25) a T that is a little LESS than E above c but in the next
 *           epoch opens one (E - 12 in production), a second context of that
 *           epoch none. Break: span_due() `T > c && boundary_of(T) >= c` to
 *           `boundary_of(T) > c` (the cases with c a multiple of E fail) or to
 *           `T >= c + EPOCH` (the E - 12 case fails) or to `T > c` (the
 *           same-epoch cases fail).
 *  periodend the last block of a period waits for block kP + 1 of the next
 *           span: after the span (P, 2P] there is no build; after the span
 *           (2P, 2P + E] the writer runs and finishes (the set from the
 *           store). Two guards hold this (build_start and nodus_spanw_open):
 *           the case fails only when both are broken.
 *  restart  (a) a span cut in the middle resumes with slices (at most
 *           NLSB_REPLAY_BLOCKS records each) and completes with the right
 *           hashes and bytes; (b) a complete span file and a restart between
 *           two spans: re-checked, hashes written again, the next span opens;
 *           (c) a restart in the middle of a segment build resumes the
 *           temporary files and the published file is byte-equal; (d) the
 *           top header is no longer in the light store: the file is removed,
 *           and a later span downloads the blocks again; (e) the light
 *           client does not know yet whether it has that header (the first
 *           seconds of a program, its cache in memory is empty): the file
 *           stays and is resumed when it knows; in (c) the validator set is
 *           waited for in the same way and no node is asked. Break: the
 *           `top_at` test of resume_next → (d) keeps a file it cannot bind;
 *           its NLSB_LB_LATER line → (e) loses the file.
 *  valset   the validator set of kP not in the store: ONE request through the
 *           hub, a WRONG set refused and asked again, a FAILED request asked
 *           again, the right one accepted. Break: delete `nls_lb_request` in
 *           valset_step → the build never ends.
 *  peers    a peer that sends a wrong top block is closed (BAD_BLOCK, height)
 *           and banned for NLSB_BAN_NS; a silent one closed TIMEOUT at 15 s
 *           and its late answer changes nothing; a block nobody asked for
 *           closes its sender (UNSOLICITED); an id the table does not know is
 *           ignored; a block with no span open is dropped, nobody is closed;
 *           all peers gone for a while and back: no request while none is
 *           there, the span completes; each peer is asked for its status once
 *           per connection; a peer's own StatusRequest gets no second answer
 *           from here (the host answers it). Falsely: a peer never asked for the height (the
 *           bad peer is the only one until it is closed).
 *  caps     fresh to 0 in the middle: the span is closed, nothing is sent,
 *           the file stays, and when fresh returns it resumes and completes;
 *           the same with an honest peer that needs 5 s for a block: its
 *           answers to the closed span arrive after `fresh` is back and close
 *           nobody (break: late_until_ns in span_stop);
 *           build to 0 in the middle of a build, and back; a write error in a
 *           span file: reported once, nothing more is asked for, the next
 *           context tries again and completes; a write error in the build:
 *           the same. Break: delete `requeue_front` → the file is not taken up
 *           again after the caps.
 *  claims   claims(k) is 1 exactly while the spool and the live spans reach
 *           block kP + 1. (a) the longest span is under way: 1 for period 2,
 *           0 for 1 and 3; no block for 11 minutes: 0; the peers are back and
 *           it completes: 1 again; the spool gone: 0. (b) the blocks of
 *           period 2 are in two files, re-checked 8 records a pass and then
 *           completed one after the other: 1 in EVERY pass from the first one
 *           to the end of the build, also while the second file is re-checked
 *           (once with the first file complete, once with both unfinished). (c) the same first file and nothing behind it
 *           (the computer was off): 0, somebody else has to deliver it. (d) in
 *           caps_d: a build opens one pass after its period was claimed. (e)
 *           nobody gives the validator set: after 10 minutes the build is
 *           given up and the claim ends. Breaks: delete the NLSB_LOST_NS test
 *           in nlsb_claims (a); `with_spans(f, to)` to `to`, the loop over
 *           reach[] in span_done (b); return 1 at
 *           the end of nlsb_claims (c); delete the `announced` test in
 *           build_start (d); delete the NLSB_LOST_NS test in build_step (e).
 *  longoff  the computer was off for more than a period: the newest published
 *           segment is 5, an incomplete old span file entirely below 5P is
 *           removed, a complete one in the window is kept, the new span is
 *           (5P, T] and nothing between is downloaded. Break: delete the
 *           `info[i].high <= k0 * PER` test in start_scan. The old spans lie
 *           in the first 170 blocks of the period, so that they exist at
 *           epoch length 15 too (a period of 360 blocks).
 *
 * WHAT IT DOES NOT COVER (how it can lie): no real clock or socket; the
 * peers are written by the same author as the machine; the light store is a
 * function (a real light store prunes); the hub's chain thread is a loop in
 * this file, not a thread (the thread cases are those of test_light_storage_
 * chain); sizes are the fixture's (blocks of about 300 bytes, not 42 000),
 * so no time is measured and a pass here costs far less than on the chain;
 * the Windows file layer is only compiled.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "test_span_fixture.h"

#include "nodus_light_storage.h"
#include "nodus_light_storage_fresh.h"

#include "dnac/cmt_light_block.h"

/* ── the write seam ──────────────────────────────────────────────────── */

extern int __real_nodus_fs_pwrite_all(int fd, const uint8_t *p, size_t n,
                                      uint64_t off);
static int g_wr_fail;              /* the next this many writes fail */
int __wrap_nodus_fs_pwrite_all(int fd, const uint8_t *p, size_t n, uint64_t off) {
    if (g_wr_fail > 0) {
        g_wr_fail--;
        return -1;
    }
    return __real_nodus_fs_pwrite_all(fd, p, n, off);
}

/* ── small file helpers ──────────────────────────────────────────────── */

static int write_file(const char *path, const uint8_t *b, size_t n) {
    FILE *f = fopen(path, "wb");
    int ok;
    if (!f) return -1;
    ok = fwrite(b, 1, n, f) == n;
    return (fclose(f) == 0 && ok) ? 0 : -1;
}

static int copy_file(const char *from, const char *to) {
    size_t n = 0;
    uint8_t *b = slurp(from, &n);
    int rc;
    if (!b) return -1;
    rc = write_file(to, b, n);
    free(b);
    return rc;
}

static void be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static void be32(uint8_t *p, uint32_t v) {
    for (int i = 3; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

/* A span file of (low, high] written by hand, as the machine writes it:
 * records height u64 BE ‖ length u32 BE ‖ block, descending from `high`;
 * only the first `n_rec` records (n_rec = high - low is complete); `tear`
 * bytes are cut from the end. */
static int write_span(const char *dir, uint64_t low, uint64_t high,
                      uint64_t n_rec, size_t tear) {
    char path[600];
    size_t total = 0, pos = 0;
    uint8_t *b;
    int rc;
    for (uint64_t i = 0; i < n_rec; i++) total += 12u + FX.len[high - i - FX.base];
    b = malloc(total ? total : 1);
    if (!b) return -1;
    for (uint64_t i = 0; i < n_rec; i++) {
        const uint64_t h = high - i;
        be64(b + pos, h);
        be32(b + pos + 8, (uint32_t)FX.len[h - FX.base]);
        memcpy(b + pos + 12, FX.blk[h - FX.base], FX.len[h - FX.base]);
        pos += 12u + FX.len[h - FX.base];
    }
    span_file(dir, low, high, path, sizeof(path));
    rc = write_file(path, b, total >= tear ? total - tear : 0);
    free(b);
    return rc;
}

/* ── the host: rows over fake peers ──────────────────────────────────── */

typedef enum { TP_HONEST = 0, TP_SILENT, TP_LATE, TP_SLOW, TP_BAD_AT } tmode_t;

typedef struct { int64_t at; uint8_t *msg; size_t len; } tmsg_t;

#define MAXP 8
typedef struct {
    char     id[16];
    int      up;
    tmode_t  mode;
    uint64_t bad_h;
    int64_t  base, height;
    int      closed, close_code, close_detail;
    uint64_t close_h;
    unsigned closes, status_reqs, block_reqs;
    tmsg_t  *q;
    size_t   nq, cq;
} tpeer_t;

typedef struct {
    char          dir[512];
    char          dbpath[600];
    nls_t        *hub;
    nodus_sdb_t  *db;
    nlsb_t       *f;
    nls_ctx_t    *ctx;
    int           build, fresh;
    int64_t       now;
    tpeer_t       p[MAXP];
    size_t        np;
    uint64_t      hide_h;           /* the light store has no block of this height */
    uint64_t      later_h;          /* "not looked up yet" for this height ...     */
    unsigned      later_left;       /* ... this many more times                    */
    uint64_t      store_vs_h;       /* the store's block of this height has the set */
    int           hub_bad_left;     /* answers with a wrong set */
    int           hub_fail_left;    /* requests that fail */
    unsigned      hub_requests;
    unsigned      reports[8];
    unsigned      sends;
    int           locked, dead;
    uint32_t      replay_blocks;    /* 0 = the plan's number */
} th_t;

static const uint8_t CHAIN_ID[32] = { 0x44 };

static tpeer_t *tp_by_id(th_t *t, const char *id) {
    for (size_t i = 0; i < t->np; i++)
        if (strcmp(t->p[i].id, id) == 0) return &t->p[i];
    return NULL;
}

static int enc_msg(const cmt_bsync_msg_t *m, uint8_t **out, size_t *len) {
    size_t cap = cmt_bsync_msg_size(m) + 16;
    *out = malloc(cap);
    if (!*out) return -1;
    return cmt_bsync_msg_marshal(m, *out, cap, len) == CMT_OK ? 0 : -1;
}

static void tp_queue(tpeer_t *p, int64_t at, const cmt_bsync_msg_t *m) {
    uint8_t *b;
    size_t n;
    if (enc_msg(m, &b, &n) != 0) return;
    if (p->nq == p->cq) {
        size_t nc = p->cq ? p->cq * 2 : 32;
        tmsg_t *g = realloc(p->q, nc * sizeof(*g));
        if (!g) { free(b); return; }
        p->q = g;
        p->cq = nc;
    }
    p->q[p->nq].at = at;
    p->q[p->nq].msg = b;
    p->q[p->nq].len = n;
    p->nq++;
}

/* the right block with one byte of its transaction changed */
static uint8_t *bad_copy(uint64_t h, size_t *len) {
    static const char needle[16] = "span-fill tx  >>";
    const size_t n = FX.len[h - FX.base];
    uint8_t *b = malloc(n);
    if (!b) return NULL;
    memcpy(b, FX.blk[h - FX.base], n);
    for (size_t off = 0; off + 21 <= n; off++)
        if (memcmp(b + off, needle, 16) == 0) {
            b[off + 20] ^= 0x40;
            *len = n;
            return b;
        }
    free(b);
    return NULL;
}

static void tp_serve(th_t *t, tpeer_t *p, uint64_t h) {
    cmt_bsync_msg_t r;
    int64_t at = t->now;
    if (p->mode == TP_SILENT) return;
    if (p->mode == TP_LATE) at += NS(20);          /* above the 15 s limit */
    if (p->mode == TP_SLOW) at += NS(5);           /* below it             */
    cmt_bsync_msg_init(&r);
    if (h <= FX.base || h > fx_hi()) {
        r.kind = CMT_BSYNC_MSG_NO_BLOCK_RESPONSE;
        r.height = (int64_t)h;
        tp_queue(p, at, &r);
        return;
    }
    if (p->mode == TP_BAD_AT && h == p->bad_h) {
        size_t bl = 0;
        uint8_t *b = bad_copy(h, &bl);
        if (!b) return;
        r.kind = CMT_BSYNC_MSG_BLOCK_RESPONSE;
        r.has_block = true;
        r.block = b;
        r.block_len = bl;
        tp_queue(p, at, &r);
        free(b);
        return;
    }
    r.kind = CMT_BSYNC_MSG_BLOCK_RESPONSE;
    r.has_block = true;
    r.block = FX.blk[h - FX.base];
    r.block_len = FX.len[h - FX.base];
    tp_queue(p, at, &r);
}

static int row_send(void *u, const char *id, const uint8_t *msg, size_t len) {
    th_t *t = u;
    tpeer_t *p = tp_by_id(t, id);
    cmt_bsync_msg_t r;
    if (!p || !p->up) return -1;
    t->sends++;
    cmt_bsync_msg_init(&r);
    if (cmt_bsync_msg_unmarshal(msg, len, &r) != CMT_OK) return -1;
    if (r.kind == CMT_BSYNC_MSG_STATUS_REQUEST) {
        cmt_bsync_msg_t a;
        p->status_reqs++;
        cmt_bsync_msg_init(&a);
        a.kind = CMT_BSYNC_MSG_STATUS_RESPONSE;
        a.base = p->base;
        a.height = p->height;
        tp_queue(p, t->now, &a);
    } else if (r.kind == CMT_BSYNC_MSG_BLOCK_REQUEST) {
        p->block_reqs++;
        tp_serve(t, p, (uint64_t)r.height);
    }
    cmt_bsync_msg_release(&r);
    return 0;
}

static void row_close(void *u, const char *id, int code, int detail, uint64_t h) {
    th_t *t = u;
    tpeer_t *p = tp_by_id(t, id);
    if (!p) return;
    p->closed = 1;
    p->up = 0;
    p->closes++;
    p->close_code = code;
    p->close_detail = detail;
    p->close_h = h;
}

static size_t row_peers(void *u, char (*ids)[NLSB_PEER_ID_MAX], size_t cap) {
    th_t *t = u;
    size_t n = 0;
    for (size_t i = 0; i < t->np && n < cap; i++)
        if (t->p[i].up) snprintf(ids[n++], NLSB_PEER_ID_MAX, "%s", t->p[i].id);
    return n;
}

static int row_light_block(void *u, uint64_t h, uint8_t **b, size_t *n) {
    th_t *t = u;
    if (h == t->later_h && t->later_left > 0) {
        t->later_left--;
        return NLSB_LB_LATER;
    }
    if (h == t->hide_h || h <= FX.base || h > fx_hi()) return NLSB_LB_NONE;
    return fx_light_block(h, t->store_vs_h && h == t->store_vs_h, 0, b, n) == 0
               ? NLSB_LB_FOUND : NLSB_LB_NONE;
}

static void row_report(void *u, nlsb_rep_t what, uint64_t h) {
    th_t *t = u;
    (void)h;
    if ((unsigned)what < 8) t->reports[what]++;
}

static void row_lock(void *u) {
    th_t *t = u;
    if (++t->locked > 1) t->dead = 1;
}
static void row_unlock(void *u) {
    th_t *t = u;
    t->locked--;
}

/* the build's hash source: locks like the host's, and a call under the
 * module's own lock is the dead-lock the real one would be */
static int row_hash_at(void *ctx, uint64_t h, uint8_t out[64]) {
    th_t *t = ctx;
    nodus_sdb_rc_t rc;
    row_lock(t);
    rc = nodus_sdb_hash_at(t->db, h, out);
    row_unlock(t);
    return rc == NODUS_SDB_OK ? 0 : rc == NODUS_SDB_NONE ? 1 : -1;
}

/* ── contexts ────────────────────────────────────────────────────────── */

static void ctx_free(nodus_sa_ctx_t *sa) {
    if (!sa) return;
    free(sa->seg);
    free(sa);
}

/* Root(k) of the fixture's ids (k = 2: heights P + 1 … 2P). */
static int real_root(uint64_t k, uint8_t root[64]) {
    uint8_t (*all)[64] = malloc((size_t)P_LEN * 64);
    int rc;
    if (!all) return -1;
    for (uint64_t i = 0; i < P_LEN; i++)
        memcpy(all[i], FX.id[(k - 1u) * P_LEN + 1u + i - FX.base].hash, 64);
    rc = dna_v2_segment_root(k, (const uint8_t (*)[64])all, root);
    free(all);
    return rc;
}

/* A context of the hub's table: segments 1 … n_seg published (segment 2 with
 * `root2` when it is given), the header T = hdr. */
static nls_ctx_t *mk_ctx(th_t *t, size_t n_seg, uint64_t hdr, const uint8_t *root2) {
    nodus_sa_ctx_t *sa = calloc(1, sizeof(*sa));
    nls_seats_t seats;
    uint8_t app[64];
    nls_ctx_t *c;
    if (!sa) return NULL;
    sa->seg = calloc(n_seg ? n_seg : 1, sizeof(*sa->seg));
    if (!sa->seg) { free(sa); return NULL; }
    sa->n_seg = n_seg;
    for (size_t i = 0; i < n_seg; i++) {
        sa->seg[i].k = i + 1u;
        memset(sa->seg[i].root, (int)(0x30 + i), 64);
        sa->seg[i].published_height = (i + 1u) * P_LEN + 2u * (uint64_t)DNAC_EPOCH_LENGTH;
        if (i == 1 && root2) memcpy(sa->seg[i].root, root2, 64);
    }
    memset(&seats, 0, sizeof(seats));
    memset(app, 0x77, sizeof(app));
    c = nls_ctx_new(t->hub, sa, hdr - 1u, app, 8,
                    ((hdr - 1u) / DNAC_EPOCH_LENGTH) * DNAC_EPOCH_LENGTH,
                    DNAC_EPOCH_LENGTH, &seats, 0, ctx_free);
    if (!c) ctx_free(sa);
    return c;
}

static int th_set_ctx(th_t *t, size_t n_seg, uint64_t hdr, const uint8_t *root2) {
    nls_ctx_t *c = mk_ctx(t, n_seg, hdr, root2);
    if (!c) return -1;
    if (t->ctx) nls_ctx_release(t->ctx);
    t->ctx = c;
    return 0;
}

/* ── the host object ─────────────────────────────────────────────────── */

static int th_new_fresh(th_t *t) {
    nlsb_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.seg_dir = t->dir;
    cfg.hub = t->hub;
    cfg.db = t->db;
    cfg.hash_src.ctx = t;
    cfg.hash_src.hash_at = row_hash_at;
    cfg.db_lock = row_lock;
    cfg.db_unlock = row_unlock;
    cfg.db_ctx = t;
    cfg.rows.user = t;
    cfg.rows.send = row_send;
    cfg.rows.close_peer = row_close;
    cfg.rows.peers = row_peers;
    cfg.rows.light_block = row_light_block;
    cfg.rows.report = row_report;
    cfg.replay_blocks = t->replay_blocks;
    t->f = nlsb_new(&cfg);
    return t->f ? 0 : -1;
}

/* A directory, a database, a hub, `np` honest peers, a context. */
static int th_init(th_t *t, const char *name, size_t np, size_t n_seg,
                   uint64_t hdr, int real2) {
    uint8_t r2[64];
    memset(t, 0, sizeof(*t));
    if (mk_sub(name, t->dir, sizeof(t->dir)) != 0) return -1;
    snprintf(t->dbpath, sizeof(t->dbpath), "%s/storage.db", t->dir);
    if (nodus_sdb_open(t->dbpath, CHAIN_ID, &t->db) != NODUS_SDB_CREATED) return -1;
    t->hub = nls_new();
    if (!t->hub) return -1;
    t->build = t->fresh = 1;
    t->now = NS(100000);            /* a computer that has been on for a day */
    for (size_t i = 0; i < np && i < MAXP; i++) {
        snprintf(t->p[i].id, sizeof(t->p[i].id), "p%zu", i);
        t->p[i].up = 1;
        t->p[i].base = (int64_t)FX.base + 1;
        t->p[i].height = (int64_t)fx_hi();
    }
    t->np = np;
    if (real2 && real_root(2, r2) != 0) return -1;
    if (th_set_ctx(t, n_seg, hdr, real2 ? r2 : NULL) != 0) return -1;
    return th_new_fresh(t);
}

static void th_drop_fresh(th_t *t) {
    nlsb_free(t->f);
    t->f = NULL;
}

static void th_free(th_t *t) {
    th_drop_fresh(t);
    for (size_t i = 0; i < t->np; i++) {
        for (size_t j = 0; j < t->p[i].nq; j++) free(t->p[i].q[j].msg);
        free(t->p[i].q);
    }
    if (t->ctx) nls_ctx_release(t->ctx);
    if (t->db) nodus_sdb_close(t->db);
    if (t->hub) nls_free(t->hub);
    memset(t, 0, sizeof(*t));
}

/* the chain thread's part of the hub: the light blocks the downloader asked for */
static void th_chain(th_t *t) {
    uint64_t h;
    while (nls_lb_take(t->hub, &h)) {
        uint8_t *b = NULL;
        size_t n = 0;
        t->hub_requests++;
        if (t->hub_fail_left > 0) {
            t->hub_fail_left--;
            nls_lb_done(t->hub, h, NULL, 0);
            continue;
        }
        if (h <= FX.base || h > fx_hi() ||
            fx_light_block(h, 1, t->hub_bad_left > 0, &b, &n) != 0) {
            nls_lb_done(t->hub, h, NULL, 0);
            continue;
        }
        if (t->hub_bad_left > 0) t->hub_bad_left--;
        nls_lb_done(t->hub, h, b, n);
    }
}

static void th_deliver(th_t *t) {
    for (size_t i = 0; i < t->np; i++) {
        tpeer_t *p = &t->p[i];
        size_t w = 0;
        for (size_t j = 0; j < p->nq; j++) {
            tmsg_t m = p->q[j];
            if (m.at <= t->now) {
                if (t->f) nlsb_on_message(t->f, p->id, m.msg, m.len, t->now);
                free(m.msg);
            } else {
                p->q[w++] = m;
            }
        }
        p->nq = w;
    }
}

static void th_round(th_t *t) {
    if (t->f) nlsb_pass(t->f, t->ctx, t->build, t->fresh, t->now);
    th_chain(t);
    th_deliver(t);
    t->now += 100000000LL;
}

typedef enum {
    W_SPANS_DONE, W_BUILDS_OPEN, W_BUILDS_FIN, W_RECORDED, W_STEPS, W_CLOSES,
    W_OPENED, W_REPLAY, W_DISCARDED, W_FILES_REFUSED, W_HASHES
} what_t;

static uint64_t stat_of(th_t *t, what_t w) {
    nlsb_stats_t st;
    nlsb_stats(t->f, &st);
    switch (w) {
    case W_SPANS_DONE:    return st.spans_completed;
    case W_BUILDS_OPEN:   return st.builds_opened;
    case W_BUILDS_FIN:    return st.builds_finished;
    case W_RECORDED:      return st.recorded;
    case W_STEPS:         return st.build_steps;
    case W_CLOSES:        return st.closes;
    case W_OPENED:        return st.spans_opened;
    case W_REPLAY:        return st.replay_slices;
    case W_DISCARDED:     return st.spans_discarded;
    case W_FILES_REFUSED: return st.files_refused;
    case W_HASHES:        return st.hashes_stored;
    }
    return 0;
}

/* Rounds until the counter reaches n. 0 / -1 (not reached). */
static int run_until(th_t *t, what_t w, uint64_t n, size_t max_rounds) {
    for (size_t r = 0; r < max_rounds; r++) {
        if (stat_of(t, w) >= n) return 0;
        th_round(t);
    }
    return stat_of(t, w) >= n ? 0 : -1;
}

static void run_rounds(th_t *t, size_t n) {
    for (size_t i = 0; i < n; i++) th_round(t);
}

/* Rounds until the open span has accepted at least n blocks (and is still
 * open). 0 / -1. */
static int run_accepted(th_t *t, uint64_t n, size_t max_rounds) {
    for (size_t r = 0; r < max_rounds; r++) {
        nlsb_stats_t st;
        nlsb_stats(t->f, &st);
        if (st.span_open && st.span_accepted >= n) return 0;
        th_round(t);
    }
    return -1;
}

/* every height low … high has the fixture's hash in storage.db */
static int hashes_equal(th_t *t, uint64_t low, uint64_t high) {
    for (uint64_t h = low; h <= high; h++) {
        uint8_t got[64];
        CHECK(nodus_sdb_hash_at(t->db, h, got) == NODUS_SDB_OK, "hash stored");
        CHECK(memcmp(got, FX.id[h - FX.base].hash, 64) == 0,
              "stored hash is the chain's");
    }
    return 0;
}

/* the spool holds every block low + 1 … high byte-equal to the fixture */
static int spool_equal(th_t *t, uint64_t low, uint64_t high) {
    nodus_spool_t *sp = NULL;
    CHECK(nodus_spool_open(t->dir, &sp) == 0 && sp, "spool open");
    for (uint64_t h = low + 1; h <= high; h++) {
        uint8_t *b = NULL;
        size_t bl = 0;
        CHECK(nodus_spool_get(sp, h, &b, &bl) == 0, "block in the spool");
        CHECK(bl == FX.len[h - FX.base] && !memcmp(b, FX.blk[h - FX.base], bl),
              "the spool holds the block as marshalled");
        free(b);
    }
    nodus_spool_close(sp);
    return 0;
}

/* seg-k.{dat,idx,ok} of `dir` are byte-equal to a full node's export */
static int export_equal(const char *dir, uint64_t k) {
    char dir2[512], p1[600], p2[600];
    fxstore_t fs;
    nodus_seg_build_t *b = NULL;
    nodus_seg_hash_src_t src;
    static const char *const ext[3] = { "dat", "idx", "ok" };
    int rc;
    CHECK(mk_sub("export", dir2, sizeof(dir2)) == 0, "dir of the export");
    CHECK(store_build(&fs, k) == 0, "the block store of a full node");
    src.ctx = NULL;
    src.hash_at = arr_hash_at;
    CHECK(nodus_seg_build_open_src(dir2, k, &src, &b) == 0 && b, "export build");
    while (nodus_seg_build_resume_step(b, 4096) == 0) { }
    for (;;) {
        rc = nodus_seg_export_step(b, &fs.store, 4096, NULL);
        if (rc == 1) break;
        CHECK(rc == 0, "export step");
    }
    CHECK(nodus_seg_build_finish(b) == 0, "export published");
    store_free(&fs);
    for (int i = 0; i < 3; i++) {
        snprintf(p1, sizeof(p1), "%s/seg-%" PRIu64 ".%s", dir, k, ext[i]);
        snprintf(p2, sizeof(p2), "%s/seg-%" PRIu64 ".%s", dir2, k, ext[i]);
        CHECK(file_size(p1) > 0 && files_equal(p1, p2),
              "the light node's segment file is byte-equal to the full node's");
    }
    return 0;
}

/* ── the longest span, kept for the cases that need a complete file ──── */

static char g_big[600];
#define BIG_LOW  (P_LEN)
#define BIG_HIGH (P_LEN + MAXB)

static int place_big(const char *dir) {
    char dst[600];
    span_file(dir, BIG_LOW, BIG_HIGH, dst, sizeof(dst));
    return copy_file(g_big, dst);
}

/* ── first ───────────────────────────────────────────────────────────── */

static int t_first(void) {
    th_t t;
    nlsb_stats_t st;
    uint8_t root[64], got[64];
    size_t rounds = 0;
    uint64_t last_at = 0, max_move = 0, last_steps = 0;
    int saw_claim = 0;
    char src[600];

    CHECK(th_init(&t, "first", 4, 1, BIG_HIGH, 1) == 0, "setup");
    CHECK(real_root(2, root) == 0, "Root(2)");
    t.store_vs_h = 2 * P_LEN;                 /* the set of 2P is in the store */
    /* the span of the longest length, then the build */
    while (stat_of(&t, W_BUILDS_FIN) < 1 && rounds++ < 60000) {
        th_round(&t);
        nlsb_stats(t.f, &st);
        if (st.builds_opened > 0 && st.builds_finished == 0 && !saw_claim) {
            CHECK(nlsb_claims(t.f, 2) == 1, "claims(2) while it builds it");
            CHECK(nlsb_claims(t.f, 1) == 0, "claims(1): not a period it can build");
            saw_claim = 1;
        }
        if (st.build_steps != last_steps) {
            const uint64_t d = st.build_at > last_at ? st.build_at - last_at
                                                    : last_at - st.build_at;
            if (last_at && d > max_move) max_move = d;
            last_at = st.build_at;
            last_steps = st.build_steps;
        }
    }
    nlsb_stats(t.f, &st);
    CHECK(st.builds_finished == 1 && st.builds_refused == 0, "the build ended");
    CHECK(st.span_low == BIG_LOW && st.span_high == BIG_HIGH,
          "one span of the longest length");
    CHECK(st.spans_opened == 1 && st.spans_completed == 1, "one span, completed");
    CHECK(max_move <= NLSB_STEP_PIECES, "no pass of the builder moved more heights "
          "than NLSB_STEP_PIECES");
    CHECK(saw_claim, "claims were looked at during the build");
    CHECK(!t.dead, "storage.db's lock was never held across the hash source");
    CHECK(nodus_seg_held(t.dir, 2) == 1, "segment 2 is held");
    CHECK(nlsb_claims(t.f, 2) == 0, "claims(2) after it is built");
    CHECK(hashes_equal(&t, P_LEN + 1, 2 * P_LEN + 1) == 0, "hashes of the period");
    /* not recorded: the context shows segment 2 unpublished */
    run_rounds(&t, 200);
    CHECK(nodus_sdb_get_file(t.db, 2, got) == NODUS_SDB_NONE,
          "the file is NOT recorded while its segment is not published");
    CHECK(export_equal(t.dir, 2) == 0, "byte-equal to a full node's export");
    /* the context publishes it with the same root */
    CHECK(th_set_ctx(&t, 2, BIG_HIGH + 1, root) == 0, "next context");
    CHECK(run_until(&t, W_RECORDED, 1, 400) == 0, "recorded");
    CHECK(nodus_sdb_get_file(t.db, 2, got) == NODUS_SDB_OK && !memcmp(got, root, 64),
          "recorded with the published root");
    nlsb_stats(t.f, &st);
    CHECK(st.files_refused == 0, "nothing refused");
    CHECK(!t.dead, "no dead-lock flag");
    /* the span file is kept for the cases that need a complete file */
    span_file(t.dir, BIG_LOW, BIG_HIGH, src, sizeof(src));
    snprintf(g_big, sizeof(g_big), "%s/big-span.bin", g_dir);
    CHECK(copy_file(src, g_big) == 0, "the longest span file is kept");
    th_free(&t);
    return 0;
}

/* ── mismatch ────────────────────────────────────────────────────────── */

static int t_mismatch(void) {
    th_t t;
    nlsb_stats_t st;
    uint8_t root[64], wrong[64], got[64];
    CHECK(th_init(&t, "mismatch", 0, 1, BIG_HIGH, 1) == 0, "setup");
    CHECK(real_root(2, root) == 0, "Root(2)");
    memcpy(wrong, root, 64);
    wrong[5] ^= 1;
    t.store_vs_h = 2 * P_LEN;
    CHECK(place_big(t.dir) == 0, "the complete span file");
    CHECK(run_until(&t, W_BUILDS_FIN, 1, 20000) == 0, "built from the file");
    CHECK(th_set_ctx(&t, 2, BIG_HIGH + 1, wrong) == 0, "a context with another root");
    run_rounds(&t, 100);
    nlsb_stats(t.f, &st);
    CHECK(st.recorded == 0 && nodus_sdb_get_file(t.db, 2, got) == NODUS_SDB_NONE,
          "a different published root: not recorded");
    CHECK(st.files_refused == 1 && nodus_seg_held(t.dir, 2) == 1,
          "counted; the file is not deleted");
    CHECK(nlsb_claims(t.f, 2) == 0, "no claim on a refused period");
    run_rounds(&t, 300);
    nlsb_stats(t.f, &st);
    CHECK(st.builds_opened == 1, "not built again");
    th_free(&t);
    return 0;
}

/* ── spans ───────────────────────────────────────────────────────────── */

static int t_spans(void) {
    th_t t;
    nlsb_stats_t st;
    const uint64_t E = DNAC_EPOCH_LENGTH;

    /* c is a multiple of E after a span of exactly E: the FIRST context of the
     * next epoch opens a span although its header is only E - 1 above c (CHANGED:
     * the old rule waited for a header E above, a whole epoch); a second header of
     * that epoch opens none; the next epoch opens the third, from where the second
     * ended. */
    CHECK(th_init(&t, "spans", 4, 1, P_LEN + E, 0) == 0, "setup");
    CHECK(run_until(&t, W_SPANS_DONE, 1, 6000) == 0, "a span of E blocks");
    nlsb_stats(t.f, &st);
    CHECK(st.span_low == P_LEN && st.span_high == P_LEN + E, "(P, P + E]");
    CHECK(hashes_equal(&t, P_LEN, P_LEN + E) == 0, "its hashes");
    CHECK(th_set_ctx(&t, 1, P_LEN + 2 * E - 1, NULL) == 0,
          "the first header of the next epoch, E - 1 above c");
    CHECK(run_until(&t, W_SPANS_DONE, 2, 6000) == 0,
          "c is a multiple of E: this epoch opens a span");
    nlsb_stats(t.f, &st);
    CHECK(st.span_low == P_LEN + E && st.span_high == P_LEN + 2 * E - 1,
          "(P + E, P + 2E - 1]");
    CHECK(th_set_ctx(&t, 1, P_LEN + 2 * E, NULL) == 0, "T = P + 2E, the same epoch");
    run_rounds(&t, 300);
    CHECK(stat_of(&t, W_OPENED) == 2, "never two spans in one epoch, not per header");
    CHECK(th_set_ctx(&t, 1, P_LEN + 2 * E + 1, NULL) == 0, "T = P + 2E + 1, the next epoch");
    CHECK(run_until(&t, W_SPANS_DONE, 3, 6000) == 0, "the third span");
    nlsb_stats(t.f, &st);
    CHECK(st.span_low == P_LEN + 2 * E - 1 && st.span_high == P_LEN + 2 * E + 1,
          "each span starts where the last one ended");
    CHECK(hashes_equal(&t, P_LEN, P_LEN + 2 * E + 1) == 0, "all hashes, no gap");
    CHECK(spool_equal(&t, P_LEN, P_LEN + 2 * E + 1) == 0, "the spool equals the chain");
    th_free(&t);

    /* The decision 2026-12-25 (one proof per epoch): a context's header lies a few
     * blocks after its boundary, and the one before it a few blocks later, so
     * T' - c can be just under E (E - 12 in production). The new rule: a span
     * opens when the epoch of T' is above c; a second context of that epoch
     * opens none. (The cases above keep T = c + kE, where the old `T >= c + E`
     * also holds.) */
    {
        const uint64_t d = E >= 36 ? 12 : E / 3;      /* the shortfall            */
        const uint64_t a = d + 5;                     /* T of the first span      */
        const uint64_t T1 = P_LEN + E + a;            /* epoch (P + E, P + 2E]    */
        const uint64_t T2 = T1 + E - d;               /* epoch (P + 2E, P + 3E]   */
        CHECK(th_init(&t, "spans_epoch", 4, 1, T1, 0) == 0, "setup");
        CHECK(run_until(&t, W_SPANS_DONE, 1, 6000) == 0, "the first span, (P, T1]");
        nlsb_stats(t.f, &st);
        CHECK(st.span_low == P_LEN && st.span_high == T1, "(P, T1]");
        CHECK(th_set_ctx(&t, 1, T1 + 3, NULL) == 0, "a second context of the same epoch");
        run_rounds(&t, 300);
        CHECK(stat_of(&t, W_OPENED) == 1, "the same epoch opens no second span");
        CHECK(th_set_ctx(&t, 1, T2, NULL) == 0, "T' = c + E - 12, in the next epoch");
        CHECK(T2 - T1 == E - d && T2 < T1 + E, "less than E above c");
        CHECK(run_until(&t, W_SPANS_DONE, 2, 6000) == 0,
              "a span opens although T' is less than E above c");
        nlsb_stats(t.f, &st);
        CHECK(st.span_low == T1 && st.span_high == T2, "(T1, T']");
        CHECK(th_set_ctx(&t, 1, T2 + 2, NULL) == 0, "a second context of that epoch");
        run_rounds(&t, 300);
        CHECK(stat_of(&t, W_OPENED) == 2, "never two spans in one epoch");
        CHECK(hashes_equal(&t, P_LEN, T2) == 0, "all hashes, no gap");
        th_free(&t);
    }

    /* a complete file of ONE block, resumed at the start */
    CHECK(th_init(&t, "span1", 0, 1, P_LEN + 5, 0) == 0, "setup");
    th_drop_fresh(&t);
    CHECK(write_span(t.dir, P_LEN + 100, P_LEN + 101, 1, 0) == 0, "a span of 1");
    CHECK(th_new_fresh(&t) == 0, "restart");
    CHECK(run_until(&t, W_SPANS_DONE, 1, 200) == 0, "re-checked and complete");
    nlsb_stats(t.f, &st);
    CHECK(st.span_low == P_LEN + 100 && st.span_high == P_LEN + 101, "(low, low + 1]");
    CHECK(hashes_equal(&t, P_LEN + 100, P_LEN + 101) == 0, "hashes of the span of 1");
    th_free(&t);
    return 0;
}

/* ── periodend ───────────────────────────────────────────────────────── */

static int t_periodend(void) {
    th_t t;
    nlsb_stats_t st;
    const uint64_t E = DNAC_EPOCH_LENGTH;
    CHECK(th_init(&t, "periodend", 4, 1, 2 * P_LEN, 1) == 0, "setup");
    t.store_vs_h = 2 * P_LEN;
    CHECK(run_until(&t, W_SPANS_DONE, 1, 6000) == 0, "the span (P, 2P]");
    run_rounds(&t, 300);
    nlsb_stats(t.f, &st);
    CHECK(st.builds_opened == 0, "block 2P + 1 is missing: no build");
    CHECK(nlsb_claims(t.f, 2) == 0, "nothing claims period 2 yet");
    CHECK(th_set_ctx(&t, 1, 2 * P_LEN + E, NULL) == 0, "T = 2P + E");
    CHECK(run_until(&t, W_BUILDS_FIN, 1, 20000) == 0, "the next span, then the build");
    nlsb_stats(t.f, &st);
    CHECK(st.span_low == 2 * P_LEN && st.span_high == 2 * P_LEN + E,
          "the span (2P, 2P + E] brought block 2P + 1");
    CHECK(st.valset_from_store == 1 && st.valset_from_hub == 0, "the set came from the store");
    CHECK(nodus_seg_held(t.dir, 2) == 1, "segment 2 is held");
    th_free(&t);
    return 0;
}

/* ── restart ─────────────────────────────────────────────────────────── */

static int t_restart(void) {
    th_t t;
    nlsb_stats_t st;
    const uint64_t E = DNAC_EPOCH_LENGTH;
    char path[600];

    /* (a) in the middle of a span */
    CHECK(th_init(&t, "restart_a", 4, 1, P_LEN + 3 * E, 0) == 0, "setup");
    th_drop_fresh(&t);
    t.replay_blocks = 8;                           /* many slices, whatever E is */
    CHECK(th_new_fresh(&t) == 0, "a host object with small slices");
    CHECK(run_accepted(&t, E, 8000) == 0, "a third of the span is in");
    CHECK(stat_of(&t, W_SPANS_DONE) == 0, "the span is not complete");
    th_drop_fresh(&t);
    for (size_t i = 0; i < t.np; i++) {            /* nothing is in flight */
        for (size_t j = 0; j < t.p[i].nq; j++) free(t.p[i].q[j].msg);
        t.p[i].nq = 0;
    }
    CHECK(th_new_fresh(&t) == 0, "restart");
    CHECK(run_until(&t, W_SPANS_DONE, 1, 8000) == 0, "resumed and complete");
    nlsb_stats(t.f, &st);
    CHECK(st.replay_slices >= 2, "the re-check ran in slices");
    CHECK(st.replay_blocks_max <= t.replay_blocks, "no slice above its bound");
    CHECK(hashes_equal(&t, P_LEN, P_LEN + 3 * E) == 0, "hashes");
    CHECK(spool_equal(&t, P_LEN, P_LEN + 3 * E) == 0, "bytes");
    th_free(&t);

    /* (b) between two spans */
    CHECK(th_init(&t, "restart_b", 4, 1, P_LEN + E, 0) == 0, "setup");
    CHECK(run_until(&t, W_SPANS_DONE, 1, 6000) == 0, "the first span");
    th_drop_fresh(&t);
    CHECK(th_set_ctx(&t, 1, P_LEN + 2 * E, NULL) == 0, "a later header");
    CHECK(th_new_fresh(&t) == 0, "restart");
    CHECK(run_until(&t, W_SPANS_DONE, 2, 8000) == 0,
          "the first file re-checked, the second span downloaded");
    nlsb_stats(t.f, &st);
    CHECK(st.span_low == P_LEN + E && st.span_high == P_LEN + 2 * E, "the next span");
    CHECK(hashes_equal(&t, P_LEN, P_LEN + 2 * E) == 0, "hashes of both");
    th_free(&t);

    /* (c) in the middle of a segment build */
    CHECK(th_init(&t, "restart_c", 0, 1, BIG_HIGH, 1) == 0, "setup");
    t.store_vs_h = 2 * P_LEN;
    CHECK(place_big(t.dir) == 0, "the complete span file");
    CHECK(run_until(&t, W_STEPS, 12, 20000) == 0, "the build is under way");
    CHECK(stat_of(&t, W_BUILDS_FIN) == 0, "not finished");
    th_drop_fresh(&t);
    t.later_h = 2 * P_LEN;                         /* the set's height */
    t.later_left = 3;
    CHECK(th_new_fresh(&t) == 0, "restart");
    CHECK(run_until(&t, W_BUILDS_FIN, 1, 30000) == 0, "the build resumed and ended");
    CHECK(export_equal(t.dir, 2) == 0, "byte-equal to a full node's export");
    CHECK(t.later_left == 0 && t.hub_requests == 0,
          "it waited for the light store and asked no node");
    th_free(&t);

    /* (d) the top header is no longer in the light store */
    CHECK(th_init(&t, "restart_d", 4, 1, P_LEN + 3 * E, 0) == 0, "setup");
    CHECK(run_accepted(&t, E, 8000) == 0, "a third of the span is in");
    th_drop_fresh(&t);
    t.hide_h = P_LEN + 3 * E;
    CHECK(th_new_fresh(&t) == 0, "restart");
    run_rounds(&t, 5);
    CHECK(stat_of(&t, W_DISCARDED) == 1, "the span file was removed");
    span_file(t.dir, P_LEN, P_LEN + 3 * E, path, sizeof(path));
    CHECK(file_size(path) < 0, "it is gone from the disk");
    t.hide_h = 0;
    CHECK(run_until(&t, W_SPANS_DONE, 1, 12000) == 0, "the blocks are downloaded again");
    CHECK(hashes_equal(&t, P_LEN, P_LEN + 3 * E) == 0, "hashes");
    th_free(&t);

    /* (e) the light client does not know yet whether it has the top header (a
     * program that has just started): the file stays until it knows */
    CHECK(th_init(&t, "restart_e", 4, 1, P_LEN + 3 * E, 0) == 0, "setup");
    CHECK(run_accepted(&t, E, 8000) == 0, "a third of the span is in");
    th_drop_fresh(&t);
    t.later_h = P_LEN + 3 * E;
    t.later_left = 60;
    CHECK(th_new_fresh(&t) == 0, "restart");
    run_rounds(&t, 20);
    CHECK(t.later_left > 0 && t.later_left < 60, "asked, and not known yet");
    CHECK(stat_of(&t, W_DISCARDED) == 0, "nothing is thrown away");
    span_file(t.dir, P_LEN, P_LEN + 3 * E, path, sizeof(path));
    CHECK(file_size(path) > 0, "the file is still there");
    CHECK(run_until(&t, W_SPANS_DONE, 1, 12000) == 0, "then it is resumed and completed");
    CHECK(stat_of(&t, W_DISCARDED) == 0, "never thrown away");
    CHECK(hashes_equal(&t, P_LEN, P_LEN + 3 * E) == 0, "hashes");
    th_free(&t);
    return 0;
}

/* ── valset ──────────────────────────────────────────────────────────── */

static int t_valset(void) {
    th_t t;
    nlsb_stats_t st;
    CHECK(th_init(&t, "valset", 0, 1, BIG_HIGH, 1) == 0, "setup");
    CHECK(place_big(t.dir) == 0, "the complete span file");
    t.store_vs_h = 0;                          /* the store has no set */
    t.hub_fail_left = 1;                       /* the first request fails */
    t.hub_bad_left = 1;                        /* the second answer is a wrong set */
    CHECK(run_until(&t, W_BUILDS_FIN, 1, 30000) == 0, "built through the hub");
    nlsb_stats(t.f, &st);
    CHECK(t.hub_requests == 3, "failed, wrong set, right set: three requests");
    CHECK(st.valset_refused == 1 && st.valset_from_hub == 1 && st.valset_from_store == 0,
          "the wrong set was refused, the right one accepted");
    CHECK(nodus_seg_held(t.dir, 2) == 1, "segment 2 is held");
    CHECK(!t.dead, "no dead-lock flag");
    th_free(&t);
    return 0;
}

/* ── peers ───────────────────────────────────────────────────────────── */

static int t_peers(void) {
    th_t t;
    nlsb_stats_t st;
    const uint64_t E = DNAC_EPOCH_LENGTH, T = P_LEN + E;
    uint8_t *msg = NULL;
    size_t ml = 0;
    cmt_bsync_msg_t r;

    /* a wrong top block: the only peer is asked for it and closed */
    CHECK(th_init(&t, "peers", 3, 1, T, 0) == 0, "setup");
    t.p[0].mode = TP_BAD_AT;
    t.p[0].bad_h = T;
    t.p[1].up = t.p[2].up = 0;
    CHECK(run_until(&t, W_CLOSES, 1, 400) == 0, "the bad peer is closed");
    CHECK(t.p[0].closed && t.p[0].close_code == NODUS_SPAN_CLOSE_BAD_BLOCK &&
          t.p[0].close_h == T, "BAD_BLOCK at the top height");
    t.p[0].up = 1;                             /* the host lists it again */
    run_rounds(&t, 20);
    CHECK(t.p[0].status_reqs == 1, "a closed peer is not taken again at once");
    /* a slow peer next to an honest one: closed by the 15 s limit, its late
     * answer changes nothing */
    t.p[2].mode = TP_LATE;
    t.p[1].up = t.p[2].up = 1;
    run_rounds(&t, 4);                         /* p2 now has requests out */
    t.now += NS(16);
    run_rounds(&t, 2);
    CHECK(t.p[2].closes == 1 && t.p[2].close_code == NODUS_SPAN_CLOSE_TIMEOUT,
          "the slow peer was closed by the 15 s limit, once");
    CHECK(run_until(&t, W_SPANS_DONE, 1, 8000) == 0, "the honest peer completes it");
    run_rounds(&t, 250);                       /* its late answers are delivered */
    CHECK(t.p[2].closes == 1, "the late answer closed nobody and was not read");
    CHECK(t.p[1].status_reqs == 1, "its status was asked once");
    CHECK(spool_equal(&t, P_LEN, T) == 0, "nothing of the wrong block was written");
    nlsb_stats(t.f, &st);
    CHECK(st.closes == 2, "two peers were closed, no more");
    /* a block with no span open: dropped, nobody closed */
    cmt_bsync_msg_init(&r);
    r.kind = CMT_BSYNC_MSG_BLOCK_RESPONSE;
    r.has_block = true;
    r.block = FX.blk[5];
    r.block_len = FX.len[5];
    CHECK(enc_msg(&r, &msg, &ml) == 0, "encode");
    nlsb_on_message(t.f, "p1", msg, ml, t.now);
    nlsb_stats(t.f, &st);
    CHECK(st.messages_dropped >= 1 && st.closes == 2, "dropped unread, nobody closed");
    free(msg);
    th_free(&t);

    /* a block nobody asked for, an unknown id, all peers gone and back */
    CHECK(th_init(&t, "peers2", 2, 1, P_LEN + 3 * E, 0) == 0, "setup");
    t.p[0].mode = TP_SILENT;                   /* it never answers: its window stays full */
    run_rounds(&t, 5);
    cmt_bsync_msg_init(&r);
    r.kind = CMT_BSYNC_MSG_BLOCK_RESPONSE;
    r.has_block = true;
    r.block = FX.blk[2];                       /* height P + 2: nowhere near the window */
    r.block_len = FX.len[2];
    CHECK(enc_msg(&r, &msg, &ml) == 0, "encode");
    nlsb_on_message(t.f, "nobody", msg, ml, t.now);       /* an id the table lacks */
    nlsb_stats(t.f, &st);
    CHECK(st.closes == 0, "an unknown id is ignored");
    {   /* p1 asks for our status: the host answers that, not this object */
        const unsigned s0 = t.sends;
        const uint64_t d0 = st.answers_dropped;
        cmt_bsync_msg_t q;
        uint8_t *qm = NULL;
        size_t ql = 0;
        cmt_bsync_msg_init(&q);
        q.kind = CMT_BSYNC_MSG_STATUS_REQUEST;
        CHECK(enc_msg(&q, &qm, &ql) == 0, "encode");
        nlsb_on_message(t.f, "p1", qm, ql, t.now);
        free(qm);
        nlsb_stats(t.f, &st);
        CHECK(t.sends == s0 && st.answers_dropped == d0 + 1 && st.closes == 0,
              "no second answer to a peer's question");
    }
    nlsb_on_message(t.f, "p1", msg, ml, t.now);           /* p1 was not asked for height 10 */
    free(msg);
    nlsb_stats(t.f, &st);
    CHECK(st.closes == 1 && t.p[1].closed && t.p[1].close_code == NODUS_SPAN_CLOSE_UNSOLICITED,
          "a block nobody asked for closes its sender");
    th_free(&t);

    CHECK(th_init(&t, "peers3", 2, 1, P_LEN + 3 * E, 0) == 0, "setup");
    CHECK(run_accepted(&t, 5, 400) == 0, "the span is under way");
    CHECK(stat_of(&t, W_SPANS_DONE) == 0, "and not complete");
    for (size_t i = 0; i < t.np; i++) t.p[i].up = 0;      /* all peers gone */
    run_rounds(&t, 5);                                    /* in-flight answers land */
    {
        const unsigned s0 = t.sends;
        run_rounds(&t, 30);
        CHECK(t.sends == s0, "nothing is sent while no peer is there");
    }
    for (size_t i = 0; i < t.np; i++) t.p[i].up = 1;      /* and back */
    CHECK(run_until(&t, W_SPANS_DONE, 1, 8000) == 0, "the span completes");
    CHECK(t.p[0].status_reqs == 2 && t.p[1].status_reqs == 2,
          "each peer was asked for its status once per connection");
    CHECK(spool_equal(&t, P_LEN, P_LEN + 3 * E) == 0, "bytes");
    th_free(&t);
    return 0;
}

/* ── caps ────────────────────────────────────────────────────────────── */

static int t_caps(void) {
    th_t t;
    nlsb_stats_t st;
    const uint64_t E = DNAC_EPOCH_LENGTH;
    unsigned s0;
    uint64_t steps;

    /* fresh to 0 in the middle, and back */
    CHECK(th_init(&t, "caps_a", 4, 1, P_LEN + 3 * E, 0) == 0, "setup");
    CHECK(run_accepted(&t, 5, 400) == 0, "the span is under way");
    t.fresh = 0;
    run_rounds(&t, 2);
    nlsb_stats(t.f, &st);
    CHECK(!st.span_open, "the span is closed");
    s0 = t.sends;
    run_rounds(&t, 30);
    CHECK(t.sends == s0, "nothing more is asked for");
    t.fresh = 1;
    CHECK(run_until(&t, W_SPANS_DONE, 1, 8000) == 0, "resumed and complete");
    CHECK(stat_of(&t, W_DISCARDED) == 0, "nothing was thrown away");
    CHECK(hashes_equal(&t, P_LEN, P_LEN + 3 * E) == 0, "hashes");
    th_free(&t);

    /* answers to a span that was closed come 5 s later, from an honest peer */
    CHECK(th_init(&t, "caps_late", 2, 1, P_LEN + E, 0) == 0, "setup");
    t.p[0].mode = TP_SLOW;
    t.p[1].up = 0;
    run_rounds(&t, 5);
    CHECK(t.p[0].block_reqs > 1 && t.p[0].nq > 1, "p0 has requests out");
    t.fresh = 0;
    run_rounds(&t, 2);
    t.fresh = 1;
    t.p[1].up = 1;                              /* p1 is asked for a part of them */
    CHECK(run_until(&t, W_SPANS_DONE, 1, 20000) == 0, "the span completes");
    CHECK(t.p[0].closes == 0 && t.p[1].closes == 0, "nobody was closed for a late answer");
    CHECK(hashes_equal(&t, P_LEN, P_LEN + E) == 0, "hashes");
    th_free(&t);

    /* build to 0 in the middle of a build, and back */
    CHECK(th_init(&t, "caps_b", 0, 1, BIG_HIGH, 1) == 0, "setup");
    t.store_vs_h = 2 * P_LEN;
    CHECK(place_big(t.dir) == 0, "the complete span file");
    CHECK(run_until(&t, W_STEPS, 8, 20000) == 0, "the build is under way");
    t.build = 0;
    run_rounds(&t, 2);
    steps = stat_of(&t, W_STEPS);
    run_rounds(&t, 30);
    CHECK(stat_of(&t, W_STEPS) == steps, "no step while the cap is 0");
    CHECK(nlsb_claims(t.f, 2) == 0, "no claim while it cannot build");
    t.build = 1;
    CHECK(run_until(&t, W_BUILDS_FIN, 1, 30000) == 0, "the build resumed and ended");
    th_free(&t);

    /* a write error in a span file */
    CHECK(th_init(&t, "caps_c", 4, 1, P_LEN + 3 * E, 0) == 0, "setup");
    CHECK(run_accepted(&t, 5, 400) == 0, "the span is under way");
    g_wr_fail = 1;
    run_rounds(&t, 5);
    CHECK(t.reports[NLSB_REP_SPAN_WRITE] == 1, "reported once");
    nlsb_stats(t.f, &st);
    CHECK(st.failed && !st.span_open, "nothing more is asked for");
    s0 = t.sends;
    run_rounds(&t, 30);
    CHECK(t.sends == s0 && t.reports[NLSB_REP_SPAN_WRITE] == 1, "and nothing more is said");
    CHECK(th_set_ctx(&t, 1, P_LEN + 3 * E + 1, NULL) == 0, "the next context");
    CHECK(run_until(&t, W_SPANS_DONE, 1, 8000) == 0, "it tries again and completes");
    CHECK(hashes_equal(&t, P_LEN, P_LEN + 3 * E) == 0, "hashes");
    CHECK(spool_equal(&t, P_LEN, P_LEN + 3 * E) == 0, "bytes");
    th_free(&t);

    /* a write error in a span file is tried again NLSB_FAILED_RETRY_NS after it,
     * with no new context (a context comes once per epoch). What it proves: it
     * stays failed before the time, is cleared after it, the log line (the
     * report row) is not repeated, and the span goes on to completion with
     * the same hashes and bytes. Flags: none; leaves the spool of the case
     * (removed by th_free). Falsely passes if the context moved on its own:
     * none is published in this case. */
    CHECK(th_init(&t, "caps_e", 4, 1, P_LEN + 3 * E, 0) == 0, "setup");
    CHECK(run_accepted(&t, 5, 400) == 0, "the span is under way");
    g_wr_fail = 1;
    run_rounds(&t, 5);
    CHECK(t.reports[NLSB_REP_SPAN_WRITE] == 1, "reported once");
    nlsb_stats(t.f, &st);
    CHECK(st.failed && !st.span_open, "failed, nothing asked for");
    t.now += NLSB_FAILED_RETRY_NS - NS(5);
    run_rounds(&t, 5);
    nlsb_stats(t.f, &st);
    CHECK(st.failed, "still failed before the minute is over");
    t.now += NS(6);
    run_rounds(&t, 2);
    nlsb_stats(t.f, &st);
    CHECK(!st.failed, "tried again after the minute, no context came");
    CHECK(t.reports[NLSB_REP_SPAN_WRITE] == 1, "and the report was not repeated");
    CHECK(run_until(&t, W_SPANS_DONE, 1, 8000) == 0, "the span completes");
    CHECK(hashes_equal(&t, P_LEN, P_LEN + 3 * E) == 0, "hashes");
    CHECK(spool_equal(&t, P_LEN, P_LEN + 3 * E) == 0, "bytes");
    th_free(&t);

    /* a write error in the build */
    CHECK(th_init(&t, "caps_d", 0, 1, BIG_HIGH, 1) == 0, "setup");
    t.store_vs_h = 2 * P_LEN;
    CHECK(place_big(t.dir) == 0, "the complete span file");
    CHECK(run_until(&t, W_STEPS, 12, 20000) == 0, "the build is under way");
    g_wr_fail = 1;
    run_rounds(&t, 5);
    CHECK(t.reports[NLSB_REP_BUILD_IO] == 1, "reported once");
    CHECK(nlsb_claims(t.f, 2) == 0, "no claim while nothing is tried");
    CHECK(th_set_ctx(&t, 1, BIG_HIGH + 1, NULL) == 0, "the next context");
    run_rounds(&t, 1);
    CHECK(nlsb_claims(t.f, 2) == 1 && stat_of(&t, W_BUILDS_OPEN) == 1,
          "the period is claimed one pass before its build opens the file");
    run_rounds(&t, 1);
    CHECK(stat_of(&t, W_BUILDS_OPEN) == 2, "and the next pass opens it");
    CHECK(run_until(&t, W_BUILDS_FIN, 1, 30000) == 0, "the build is taken up again");
    CHECK(nodus_seg_held(t.dir, 2) == 1, "segment 2 is held");
    th_free(&t);
    return 0;
}

/* ── claims ──────────────────────────────────────────────────────────── */

static int t_claims(void) {
    th_t t;
    const uint64_t E = DNAC_EPOCH_LENGTH;
    char path[600];
    /* (a) one span over the whole period and the block after it */
    CHECK(th_init(&t, "claims", 4, 1, BIG_HIGH, 0) == 0, "setup");
    CHECK(run_accepted(&t, 5, 400) == 0, "the span is under way");
    CHECK(nlsb_claims(t.f, 2) == 1, "claims(2): the span supplies its blocks");
    CHECK(nlsb_claims(t.f, 1) == 0, "claims(1): its blocks are not supplied");
    CHECK(nlsb_claims(t.f, 3) == 0, "claims(3): not outside the window");
    for (size_t i = 0; i < t.np; i++) t.p[i].up = 0;
    run_rounds(&t, 20);
    t.now += NS(660);                           /* eleven minutes without a block */
    run_rounds(&t, 2);
    CHECK(nlsb_claims(t.f, 2) == 0, "a span that was lost does not claim for ever");
    for (size_t i = 0; i < t.np; i++) t.p[i].up = 1;
    CHECK(run_until(&t, W_SPANS_DONE, 1, 60000) == 0, "and it completes when peers come back");
    CHECK(nlsb_claims(t.f, 2) == 1, "its blocks are all here: claimed again");
    th_drop_fresh(&t);
    span_file(t.dir, BIG_LOW, BIG_HIGH, path, sizeof(path));
    CHECK(unlink(path) == 0, "the spool is lost");
    t.fresh = 0;                                /* only the spool can claim now */
    CHECK(th_new_fresh(&t) == 0, "restart");
    run_rounds(&t, 5);
    CHECK(nlsb_claims(t.f, 2) == 0, "nothing claims from a spool that is gone");
    t.fresh = 1;
    run_rounds(&t, 3);
    CHECK(stat_of(&t, W_OPENED) == 1 && nlsb_claims(t.f, 2) == 1,
          "a new span over the same heights claims them again");
    th_free(&t);

    /* (b) two files; the second one is unfinished. v = 0: period 2 is
     * published and the first file is complete. v = 1: period 2 is not
     * published yet and the first file is 5 blocks short, so the scan runs
     * while it is filled and the second one is still queued */
    for (int v = 0; v < 2; v++) {
        CHECK(th_init(&t, v ? "claims_b1" : "claims_b0", 4, v ? 1 : 2, BIG_HIGH, 0) == 0,
              "setup");
        th_drop_fresh(&t);
        t.store_vs_h = 2 * P_LEN;
        t.replay_blocks = 8;
        CHECK(write_span(t.dir, P_LEN, P_LEN + E, v ? E - 5 : E, 0) == 0, "the first file");
        CHECK(write_span(t.dir, P_LEN + E, BIG_HIGH, 40, 0) == 0, "the second, 40 records");
        CHECK(th_new_fresh(&t) == 0, "start");
        for (size_t i = 0; stat_of(&t, W_BUILDS_FIN) < 1; i++) {
            CHECK(i < 60000, "the build ends");
            th_round(&t);
            CHECK(nlsb_claims(t.f, 2) == 1 || stat_of(&t, W_BUILDS_FIN) == 1,
                  "claimed in every pass from the first one to the end of the build");
        }
        CHECK(stat_of(&t, W_SPANS_DONE) == 2, "both files were used");
        CHECK(nlsb_claims(t.f, 2) == 0, "and not after it");
        th_free(&t);
    }

    /* (c) the same first file, and nothing that continues it: the new span
     * starts at 2P, so blocks of period 2 stay missing */
    CHECK(th_init(&t, "claims_c", 4, 2, BIG_HIGH, 0) == 0, "setup");
    th_drop_fresh(&t);
    CHECK(write_span(t.dir, P_LEN, P_LEN + E, E, 0) == 0, "the first file, complete");
    CHECK(th_new_fresh(&t) == 0, "start");
    CHECK(run_until(&t, W_SPANS_DONE, 1, 8000) == 0, "the file is re-checked");
    CHECK(run_accepted(&t, 1, 400) == 0, "the new span is under way");
    CHECK(nlsb_claims(t.f, 2) == 0, "a hole that no span covers is not claimed");
    CHECK(run_until(&t, W_SPANS_DONE, 2, 8000) == 0, "the new span ends");
    run_rounds(&t, 5);
    CHECK(nlsb_claims(t.f, 2) == 0 && stat_of(&t, W_BUILDS_OPEN) == 0,
          "nor afterwards: the fetch of assigned files has to bring it");
    th_free(&t);

    /* (e) nobody gives the validator set */
    CHECK(th_init(&t, "claims_e", 0, 1, BIG_HIGH, 1) == 0, "setup");
    CHECK(place_big(t.dir) == 0, "the complete span file");
    t.hub_fail_left = 1000000;
    for (size_t i = 0; t.hub_requests < 2; i++) {
        CHECK(i < 60000, "the build reaches the validator set");
        th_round(&t);
    }
    CHECK(nlsb_claims(t.f, 2) == 1, "claimed while the build waits for the set");
    t.now += NS(660);
    run_rounds(&t, 3);
    {
        nlsb_stats_t st;
        nlsb_stats(t.f, &st);
        CHECK(st.builds_given_up == 1 && st.builds_finished == 0, "given up");
    }
    CHECK(nlsb_claims(t.f, 2) == 0, "and no longer claimed");
    run_rounds(&t, 200);
    CHECK(stat_of(&t, W_BUILDS_OPEN) == 1, "and not opened again");
    th_free(&t);
    return 0;
}

/* ── longoff ─────────────────────────────────────────────────────────── */

static int t_longoff(void) {
    th_t t;
    nlsb_stats_t st;
    const uint64_t E = DNAC_EPOCH_LENGTH, K0 = 5, base = K0 * P_LEN;
    char path[600];
    CHECK(fx_build(4 * P_LEN, MAXB, 0, 0) == 0, "the second chain");
    CHECK(th_init(&t, "longoff", 4, K0, base + E, 0) == 0, "setup");
    th_drop_fresh(&t);
    /* an incomplete old span entirely below the published periods, a complete
     * one inside the window */
    CHECK(write_span(t.dir, 4 * P_LEN, 4 * P_LEN + 100, 20, 0) == 0, "an old unfinished span");
    CHECK(write_span(t.dir, 4 * P_LEN + 120, 4 * P_LEN + 170, 50, 0) == 0, "an old complete span");
    CHECK(th_new_fresh(&t) == 0, "start");
    CHECK(run_until(&t, W_SPANS_DONE, 2, 8000) == 0, "the complete one resumed, the new one done");
    nlsb_stats(t.f, &st);
    CHECK(st.spans_discarded == 1, "the unfinished old span was thrown away");
    span_file(t.dir, 4 * P_LEN, 4 * P_LEN + 100, path, sizeof(path));
    CHECK(file_size(path) < 0, "its file is gone");
    span_file(t.dir, 4 * P_LEN + 120, 4 * P_LEN + 170, path, sizeof(path));
    CHECK(file_size(path) > 0, "the complete one is kept");
    CHECK(st.span_low == base && st.span_high == base + E,
          "the new span starts at kP of the newest published segment");
    CHECK(hashes_equal(&t, base, base + E) == 0, "hashes of the new span");
    {
        uint8_t h[64];
        CHECK(nodus_sdb_hash_at(t.db, 4 * P_LEN + 200, h) == NODUS_SDB_NONE,
              "nothing between was downloaded");
    }
    th_free(&t);
    return 0;
}

/* ── main ────────────────────────────────────────────────────────────── */

int main(void) {
    const char *tmp = getenv("TMPDIR");
    int rc = 0;
    snprintf(g_dir, sizeof(g_dir), "%s/test_light_storage_fresh.XXXXXX",
             tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) {
        perror("mkdtemp");
        return 1;
    }
    if (vs_build() != 0 || valset_protos() != 0 ||
        fx_build(P_LEN, MAXB, 0, 2 * P_LEN) != 0) {
        fprintf(stderr, "the fixture could not be built\n");
        rm_all();
        return 1;
    }
    {
        struct { const char *name; int (*fn)(void); } cases[] = {
            {"first", t_first},       {"mismatch", t_mismatch},
            {"spans", t_spans},       {"periodend", t_periodend},
            {"restart", t_restart},   {"valset", t_valset},
            {"peers", t_peers},       {"caps", t_caps},
            {"claims", t_claims},     {"longoff", t_longoff},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            int r = cases[i].fn();
            printf("%-10s %s\n", cases[i].name, r ? "FAIL" : "ok");
            fflush(stdout);
            if (r) { rc = 1; break; }
        }
    }
    fx_free();
    free(g_valset);
    free(g_valset_bad);
    rm_all();
    printf("%d checks, %s\n", g_checks, rc ? "FAILED" : "all passed");
    return rc;
}
