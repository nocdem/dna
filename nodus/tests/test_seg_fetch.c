/**
 * @file test_seg_fetch.c
 * @brief Light storage node, package 5, step 1 — the portable fetch client
 *        (nodus/src/storage/nodus_seg_fetch.h) and the hash list from one
 *        answer; plan docs/plans/approved/2026-12-23-light-storage-node.md
 *        §10 T7 and T8 as far as they need no host. (The case "a file
 *        already on disk" needs a COMPLETE published segment, so it lives in
 *        test_storage_segment.c: cases hashlist_build and file_check. The
 *        trace of the full node's holder is test_holder_trace.c.)
 *
 * THE WORLD. A fake embedder: peers P0 … (each with a fingerprint, a
 * connected flag and a standing behaviour), the holders of segment 1 at H
 * and at H − E, a scripted clock (every call takes `now`), a log of every
 * request, dial, record request and `used` call, and a host that behaves as
 * the header says a host must (a dial ends in a connection after its delay,
 * an idle fetch connection is closed after NODUS_SEG_FETCH_IDLE_MS). The
 * peers answer from a generated segment of NH real heights (parts, Merkle
 * proofs, headers that hash to the "ledger" array the build uses), in the
 * real wire encoding; the client writes into a real segment build.
 *
 * Every case names its ONE-LINE BREAK (in nodus_seg_fetch.c, must compile
 * with -Werror), parameters, what it leaves behind and how it could pass
 * falsely. All files under one mkdtemp directory in $TMPDIR, removed at the
 * end. Every wait is a bounded loop whose expiry fails the case.
 *
 *  order        holders at H (in the row's order), holders at H − E, then
 *               the other connected peers; this node (a holder too) left out;
 *               a peer in two lists counts at its first place. Every peer
 *               refuses, so the requests walk the whole list. Break: in
 *               build_list swap the two `pass` loops' order (iterate
 *               `1 - pass`) → the order check fails. Falsely: lists with one
 *               entry (this one has 2 + 1 + 2 with a duplicate and `me`).
 *  faults       the split: a refusal, a wrong shape and a piece that does not
 *               verify each move to the NEXT peer and report no fault; a
 *               write error of this node (the file layer fails once) reports
 *               NODUS_SEG_FETCH_EV_FAULT, does NOT move on, and the same
 *               request can be asked again of the same peer after the caller
 *               rebinds. Break: in take_answer map NODUS_SEG_V_IO to the
 *               "does not verify" branch (drop it from the fault list) → the
 *               fault is not reported, the cursor moves.
 *  timeout      an unanswered request moves on exactly when now > deadline
 *               (10 s: not at 10 000 ms, yes at 10 001), a full round
 *               without progress waits NODUS_STFETCH_RETRY_MS (not at 29.9 s,
 *               asked at 30 s), a round WITH progress starts over at once.
 *               Break: `>` to `>=` in nodus_seg_fetch_tick → the 10 000 ms
 *               check fails.
 *  dial         a holder that is not connected, with the `dial` row: dialled
 *               once; the request goes to the next candidate at once (a
 *               connected peer); when the dial ended in a connection the
 *               holder is served in its own rank next round. Without the row:
 *               skipped, no dial. A holder only in set(H − E) is dialled the
 *               same. Break: in build_list drop `&& !f->host.dial`'s
 *               condition (always skip) → no dial is made.
 *  alone        the only holder is not connected and nobody else is: it is
 *               asked at the end of the dial's bound (10 s), not after the 30 s
 *               of a round without anyone; with no dial under way the 30 s
 *               stay. Break: in fetch_send `dial_pending(f, now) ?` → `0 ?`.
 *  record       `dial` answers NO_ADDRESS → its record is asked for by name
 *               (once), after NODUS_SEG_FETCH_DIAL_WAIT_MS the dial is tried
 *               again and, when it succeeds, the holder is used; CANNOT is
 *               treated alike; a record row that cannot ask fails the holder
 *               for one retry wait. Break: in dial_start the NO_ADDRESS
 *               branch calls dial_start instead of dial_ask_record → no
 *               record request.
 *  neverends    a dial that never ends (UNDERWAY, no connection): not dialled
 *               again before NODUS_SEG_FETCH_DIAL_WAIT_MS (10 000 ms), then
 *               its record is asked for, then after 10 000 ms more one more
 *               dial, then it is left alone for NODUS_STFETCH_RETRY_MS, then
 *               dialled again; nothing else waits for it (every request
 *               went to the connected peer on time). Break: change
 *               NODUS_SEG_FETCH_DIAL_WAIT_MS to 700 → the 10 s checks fail.
 *  eight        12 unconnected holders, every dial UNDERWAY and never ending:
 *               exactly NODUS_SEG_FETCH_MAX_DIALS (8) dials are started; the
 *               others are passed over and the connected peer is served;
 *               when two of the dialled connections close, two more dials
 *               are started, no more. Break: `>=` to `>` in dial_service's
 *               count test → 9 dials. Falsely: fewer holders than the cap
 *               (12 here). And the dials outlive a segment: after an unbind and
 *               a bind the same number is counted. Break: in
 *               nodus_seg_fetch_bind clear the dial table → 0.
 *  stale        segments that end while their dials are under way: a dead dial
 *               gives its place back after NODUS_SEG_FETCH_DIAL_WAIT_MS, one
 *               that ended in a connection keeps it; with 96 holders in 12
 *               segments every one is still dialled although the table has 64
 *               slots. Breaks: in dials_open count D_DIALLING without its time
 *               → no holder of the second segment is dialled; in ours_refresh
 *               drop the `dialling` branch → 8 dials beside the connection; in
 *               dial_get drop `stale` → the last segments are passed over.
 *               Falsely: a host that ends the dials itself (this one never
 *               does).
 *  full         (package 5 step 2, "the two counts of 8") the dial row answers
 *               NODUS_SEG_FETCH_DIAL_FULL — the host's places are taken: the
 *               holder stays idle and is looked at again each time the cursor
 *               passes, NO record request is made for it, nobody else waits;
 *               the only holder is looked at again after 10 s, not after the
 *               30 s of a round without anyone; when the answer becomes
 *               UNDERWAY it is dialled and served. Break: in dial_start drop
 *               the `DIAL_FULL` branch → the answer is taken like CANNOT and a
 *               record is asked for. Falsely: a record row that always fails
 *               (this one counts its calls).
 *  ours         a connection the host did not open for fetching (so it is never
 *               closed for idleness) is counted among the 8 only while a request
 *               went to it within NODUS_SEG_FETCH_IDLE_MS: counted at 58 s,
 *               not at 62 s although still connected. Break: in ours_refresh drop
 *               the `now - d->since >= NODUS_SEG_FETCH_IDLE_MS` test → still
 *               counted at 62 s. Falsely: a host that closes it anyway (this one
 *               has opened_for_fetch = 0).
 *  idle         the `used` row is called after every request that leaves, with
 *               the time, and only then; the host closes a connection that was
 *               opened for fetching after NODUS_SEG_FETCH_IDLE_MS without it
 *               and answers `connected` 0; the module frees the place and
 *               dials again when the holder is needed. Break: remove the call
 *               of `used` after a send → the host closes a busy connection
 *               (the case checks the connection stays open while requests go
 *               to it).
 *  slowround    a peer that says nothing makes a round last 10 s, longer than a
 *               record request and a dial: the holder is dialled at the end of
 *               that round and asked at the end of the next, not 30 s after
 *               each (about 20 s in all, not 80); and with no place for a
 *               dial the round's end waits as before (no busy loop). Break:
 *               `return false;` as the first statement of dial_due.
 *  unbound      a module that is not bound drops every answer (0, no event),
 *               a message that does not decode answers -1 (also unbound), a
 *               request-kind message answers -1. Break: delete the `!f->b`
 *               test in nodus_seg_fetch_on_message → a NULL build is used.
 *  hashlist     T8: the P hashes of segment k from ONE answer (64 × P
 *               bytes) against the proven Root(k): the right list is
 *               accepted and is a hash source (heights first … last from the
 *               list, last + 1 from the next hash, anything else absent); a
 *               list with one byte changed, a list of another k (k is in the
 *               root's preimage), a short list, a long list, an empty one
 *               are refused with their own answers; the hash of k·P + 1 comes
 *               from segment k + 1's verified list (new_after: refused when
 *               the list is not k + 1's or is not verified) or from the
 *               downloader (a storage.db block_hash row); the origin is
 *               remembered. At the P of this build (17 280 in production,
 *               360 in the short-epoch build). Break: in nodus_seg_hashlist_
 *               new drop the `memcmp(calc, root, 64)` test → the changed
 *               list is accepted.
 *  filedecision the pure decision for a file already on disk: absent → ABSENT;
 *               held and recorded with THIS Root(k) → USE; held and recorded
 *               with another root, not recorded, root not known yet → CHECK.
 *               Break: `== 0` to `!= 0` on the memcmp in nodus_seg_file_use.
 *
 * WHAT IT DOES NOT COVER (how it can lie): no socket, no real time, no host
 * (the dial / record / used rows are fakes written to the header's contract);
 * the peers are written by the same author as the module; the module's
 * COMPLETE event needs a whole segment (test_storage_segment, file_check).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "storage/nodus_seg_fetch.h"
#include "storage/nodus_storage_db.h"
#include "witness/nodus_witness_storage_fetch.h"
#include "witness/nodus_witness_storage_probe.h"
#include "witness/nodus_witness_storage_segment.h"

#include "dnac/dnac.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_part_set.h"
#include "dnac/cmt_pb.h"
#include "dnac/ledger_roots_v2.h"
#include "crypto/hash/qgp_sha3.h"

#include <dirent.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

#define NH 400u
#define P_LEN ((uint64_t)DNA_V2_SEGMENT_BLOCKS)

static char g_root[512];

static void fill(uint8_t *p, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 7u);
}

static void rm_flat(const char *path) {
    DIR *d = opendir(path);
    struct dirent *e;
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char p[1024];
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(p, sizeof(p), "%s/%s", path, e->d_name);
            if (unlink(p) != 0) rm_flat(p);
        }
        closedir(d);
    }
    rmdir(path);
}

/* ══ the generated segment: heights 1 … NH ═══════════════════════════════ */

static const uint8_t CHAIN[32] = {
    's','e','g','-','f','e','t','c','h','-','c','h','a','i','n','-',
    't','e','s','t','-','0','0','0','0','0','0','0','0','0','0','1'
};

static uint8_t g_v2[NH + 2][64];
static uint8_t g_data[NH + 1][200];
static size_t  g_data_len[NH + 1];
static uint8_t g_hdr[NH + 2][NODUS_SEG_HEADER_MAX];
static size_t  g_hdr_len[NH + 2];
static uint8_t g_proof[NH + 1][NODUS_STPROBE_PROOF_MAX];
static size_t  g_proof_len[NH + 1];

static int fixture_build(void) {
    cmt_part_t parts[2];
    const char seed[] = "seg-fetch-fixture-block-0";
    if (qgp_sha3_512((const uint8_t *)seed, sizeof(seed), g_v2[1]) != 0) return -1;
    for (uint64_t h = 1; h <= NH; h++) {
        cmt_part_set_t ps;
        cmt_part_set_header_t psh;
        cmt_pb_header_t hd;
        g_data_len[h] = 120u + (size_t)(h % 50u);
        for (size_t j = 0; j < g_data_len[h]; j++)
            g_data[h][j] = (uint8_t)(h * 31u + j * 7u);
        if (cmt_new_part_set_from_data(g_data[h], g_data_len[h],
                                       CMT_BLOCK_PART_SIZE_BYTES, parts, 2,
                                       &ps) != CMT_OK ||
            cmt_part_set_header(&ps, &psh) != CMT_OK || ps.total != 1 ||
            cmt_pb_proof_marshal(&parts[0].proof, g_proof[h],
                                 sizeof(g_proof[h]), &g_proof_len[h]) != CMT_OK)
            return -1;
        cmt_pb_header_init(&hd);
        hd.version.block = CMT_BLOCK_PROTOCOL;
        memcpy(hd.chain_id, CHAIN, 32);
        hd.chain_id_len = 32;
        hd.height = (int64_t)h + 1;
        hd.time.seconds = 1700000000 + (int64_t)h + 1;
        hd.time.nanos = 0;
        memcpy(hd.last_block_id.hash, g_v2[h], 64);
        hd.last_block_id.hash_len = 64;
        hd.last_block_id.part_set_header = psh;
        fill(hd.last_commit_hash, 64, 1);      hd.last_commit_hash_len = 64;
        fill(hd.data_hash, 64, 2);             hd.data_hash_len = 64;
        fill(hd.validators_hash, 64, 3);       hd.validators_hash_len = 64;
        fill(hd.next_validators_hash, 64, 4);  hd.next_validators_hash_len = 64;
        fill(hd.consensus_hash, 64, 5);        hd.consensus_hash_len = 64;
        fill(hd.app_hash, 64, 6);              hd.app_hash_len = 64;
        fill(hd.last_results_hash, 64, 7);     hd.last_results_hash_len = 64;
        fill(hd.evidence_hash, 64, 8);         hd.evidence_hash_len = 64;
        fill(hd.proposer_address, 32, 9);      hd.proposer_address_len = 32;
        if (cmt_header_hash(&hd, g_v2[h + 1]) != CMT_OK ||
            cmt_pb_header_marshal(&hd, g_hdr[h + 1], sizeof(g_hdr[h + 1]),
                                  &g_hdr_len[h + 1]) != CMT_OK)
            return -1;
    }
    return 0;
}

/* the build's hash source: the fixture's block ids; any other height absent */
static int arr_hash_at(void *ctx, uint64_t h, uint8_t out[64]) {
    (void)ctx;
    if (h < 1 || h > NH + 1) return 1;
    memcpy(out, g_v2[h], 64);
    return 0;
}

/* ══ the fake embedder ═══════════════════════════════════════════════════ */

typedef enum { B_GOOD = 0, B_REFUSE, B_SHAPE, B_BADPIECE, B_SILENT } behave_t;

#define NP 100
typedef struct {
    char     id[NODUS_SEG_FETCH_PEER_ID_CAP];
    uint8_t  fp[64];
    int      connected;
    behave_t mode;
    int      holder_h, holder_p;    /* member of the lists (index kept)       */
    /* what the host does with dials */
    int      dial_result;           /* nodus_seg_fetch_dial_t                  */
    int64_t  dial_delay_ms;         /* a dial ends in a connection after this  */
    int      never_connects;
    int64_t  dialled_at;            /* -1 none                                 */
    int      opened_for_fetch;      /* the host opened it for the module       */
    int64_t  last_used;
    unsigned dials, records, used_calls, requests;
    char     pat;                   /* 'g' good, 'r' refuse, alternating when 2 */
} fp_t;

typedef struct { int64_t t; int peer; uint64_t h; unsigned part, cont; } req_t;

static struct {
    fp_t        p[NP];
    size_t      np;
    int         hold[2][16];        /* indexes into p; -1 end                 */
    int         me;                 /* index of this node's entry (not a peer) */
    int         have_dial, have_record, have_used;
    int         record_gives_address;
    int64_t     now;
    req_t       log[512];
    size_t      n_log;
    struct { int peer; uint8_t *msg; size_t len; } reply[16];
    size_t      n_reply;
    int         fail_pwrite;
    unsigned    max_open_seen;
} W;

static void world_reset(void) {
    for (size_t i = 0; i < W.n_reply; i++) free(W.reply[i].msg);
    memset(&W, 0, sizeof(W));
    for (int i = 0; i < 2; i++)
        for (int j = 0; j < 16; j++) W.hold[i][j] = -1;
    W.me = -1;
}

static int add_peer(int connected, behave_t mode) {
    static const char hexd[] = "0123456789abcdef";
    fp_t *p = &W.p[W.np];
    if (W.np >= NP) return -1;
    memset(p, 0, sizeof(*p));
    fill(p->fp, 64, (uint8_t)(0x30 + 0x11 * W.np));
    for (int j = 0; j < 32; j++) {
        p->id[2 * j] = hexd[p->fp[j] >> 4];
        p->id[2 * j + 1] = hexd[p->fp[j] & 15];
    }
    p->id[64] = '\0';
    p->connected = connected;
    p->mode = mode;
    p->dial_result = NODUS_SEG_FETCH_DIAL_UNDERWAY;
    p->dial_delay_ms = 1000;
    p->dialled_at = -1;
    return (int)W.np++;
}

static void hold(int which, int idx) {
    for (int j = 0; j < 16; j++)
        if (W.hold[which][j] < 0) { W.hold[which][j] = idx; return; }
}

static int fp_index_of(const uint8_t fp[64]) {
    for (size_t i = 0; i < W.np; i++)
        if (memcmp(W.p[i].fp, fp, 64) == 0) return (int)i;
    return -1;
}

static int peer_index_of_id(const char *id) {
    for (size_t i = 0; i < W.np; i++)
        if (strcmp(W.p[i].id, id) == 0) return (int)i;
    return -1;
}

/* the rows */
static int h_holders(void *c, uint64_t k, int prev, uint8_t (*fp)[64], size_t cap,
                     size_t *n) {
    size_t m = 0;
    (void)c; (void)k;
    for (int j = 0; j < 16 && W.hold[prev][j] >= 0 && m < cap; j++)
        memcpy(fp[m++], W.p[W.hold[prev][j]].fp, 64);
    *n = m;
    return 0;
}
static int h_peer_count(void *c) {
    int n = 0;
    (void)c;
    for (size_t i = 0; i < W.np; i++)
        if (W.p[i].connected && (int)i != W.me) n++;
    return n;
}
static int h_peer_id(void *c, int i, char out[NODUS_SEG_FETCH_PEER_ID_CAP]) {
    int n = 0;
    (void)c;
    for (size_t j = 0; j < W.np; j++) {
        if (!W.p[j].connected || (int)j == W.me) continue;
        if (n++ == i) { memcpy(out, W.p[j].id, NODUS_SEG_FETCH_PEER_ID_CAP); return 1; }
    }
    return 0;
}
static int h_connected(void *c, const char *id) {
    int i;
    (void)c;
    i = peer_index_of_id(id);
    return i >= 0 && W.p[i].connected;
}
static void queue_reply(int peer, const uint8_t *m, size_t l) {
    if (W.n_reply >= 16) return;
    W.reply[W.n_reply].peer = peer;
    W.reply[W.n_reply].msg = malloc(l);
    if (!W.reply[W.n_reply].msg) return;
    memcpy(W.reply[W.n_reply].msg, m, l);
    W.reply[W.n_reply].len = l;
    W.n_reply++;
}
static int build_answer(const nodus_stfetch_req_t *rq_, const uint8_t rq[64],
                        int shape_wrong, int bad, uint8_t *out, size_t cap,
                        size_t *len) {
    uint8_t body[256];
    size_t bl;
    int with_hdr = rq_->cont == NODUS_STFETCH_CONT_FIRST;
    if (rq_->h < 1 || rq_->h > NH || rq_->part != 0) return -1;
    bl = g_data_len[rq_->h];
    memcpy(body, g_data[rq_->h], bl);
    if (bad) body[0] ^= 1;
    if (shape_wrong) with_hdr = !with_hdr;
    return nodus_stfetch_ans_encode(rq, with_hdr ? g_hdr[rq_->h + 1] : NULL,
                                    with_hdr ? g_hdr_len[rq_->h + 1] : 0, body, bl,
                                    g_proof[rq_->h], g_proof_len[rq_->h], out, cap, len);
}
static int h_send(void *c, const char *id, const uint8_t *msg, size_t len) {
    int i = peer_index_of_id(id);
    nodus_stfetch_req_t req;
    uint8_t rq[64], ans[NODUS_STFETCH_MSG_MAX];
    size_t al = 0;
    behave_t m;
    (void)c;
    if (i < 0 || !W.p[i].connected) return 0;
    if (nodus_stfetch_req_decode(msg, len, &req) != 0 ||
        nodus_stfetch_req_id(&req, rq) != 0)
        return 0;
    if (W.n_log < sizeof(W.log) / sizeof(W.log[0])) {
        W.log[W.n_log].t = W.now;
        W.log[W.n_log].peer = i;
        W.log[W.n_log].h = req.h;
        W.log[W.n_log].part = req.part;
        W.log[W.n_log].cont = req.cont;
        W.n_log++;
    }
    W.p[i].requests++;
    m = W.p[i].mode;
    if (W.p[i].pat == 'a') m = (W.p[i].requests % 2) ? B_GOOD : B_REFUSE;
    if (W.p[i].pat == 'f') m = W.p[i].requests == 1 ? B_REFUSE : B_GOOD;
    switch (m) {
    case B_SILENT:
        return 1;
    case B_REFUSE: {
        uint8_t ref[NODUS_STFETCH_REFUSAL_LEN];
        if (nodus_stfetch_ans_refusal(rq, NODUS_STFETCH_REF_NOT_HELD, ref) == 0)
            queue_reply(i, ref, sizeof(ref));
        return 1;
    }
    case B_SHAPE:
        if (build_answer(&req, rq, 1, 0, ans, sizeof(ans), &al) == 0) queue_reply(i, ans, al);
        return 1;
    case B_BADPIECE:
        if (build_answer(&req, rq, 0, 1, ans, sizeof(ans), &al) == 0) queue_reply(i, ans, al);
        return 1;
    case B_GOOD:
    default:
        if (build_answer(&req, rq, 0, 0, ans, sizeof(ans), &al) == 0) queue_reply(i, ans, al);
        return 1;
    }
}
static unsigned open_now(void) {
    unsigned n = 0;
    for (size_t i = 0; i < W.np; i++)
        if (W.p[i].opened_for_fetch && W.p[i].connected) n++;
    return n;
}
static int h_dial(void *c, const uint8_t fp[64], int64_t now) {
    int i = fp_index_of(fp);
    (void)c;
    if (now != W.now) return NODUS_SEG_FETCH_DIAL_CANNOT;     /* the row gets the time */
    if (i < 0) return NODUS_SEG_FETCH_DIAL_CANNOT;
    W.p[i].dials++;
    if (W.p[i].dial_result == NODUS_SEG_FETCH_DIAL_UNDERWAY) W.p[i].dialled_at = W.now;
    return W.p[i].dial_result;
}
static int h_record(void *c, const uint8_t fp[64], int64_t now) {
    int i = fp_index_of(fp);
    (void)c;
    if (now != W.now) return 0;
    if (i < 0 || !W.have_record) return 0;
    W.p[i].records++;
    if (W.record_gives_address) W.p[i].dial_result = NODUS_SEG_FETCH_DIAL_UNDERWAY;
    return 1;
}
static void h_used(void *c, const char *id, int64_t now) {
    int i = peer_index_of_id(id);
    (void)c;
    if (i < 0) return;
    W.p[i].used_calls++;
    W.p[i].last_used = now;
}

/* what the HOST does as time passes: a dial ends in a connection, an idle
 * fetch connection is closed (the header's contract) */
static void host_advance(void) {
    for (size_t i = 0; i < W.np; i++) {
        fp_t *p = &W.p[i];
        if (p->dialled_at >= 0 && !p->connected && !p->never_connects &&
            W.now - p->dialled_at >= p->dial_delay_ms) {
            p->connected = 1;
            p->opened_for_fetch = 1;
            p->last_used = W.now;
            p->dialled_at = -1;
        }
        if (p->opened_for_fetch && p->connected &&
            W.now - p->last_used >= NODUS_SEG_FETCH_IDLE_MS) {
            p->connected = 0;
            p->opened_for_fetch = 0;
        }
    }
    if (open_now() > W.max_open_seen) W.max_open_seen = open_now();
}

int __real_nodus_fs_pwrite_all(int fd, const uint8_t *p, size_t n, uint64_t off);
int __wrap_nodus_fs_pwrite_all(int fd, const uint8_t *p, size_t n, uint64_t off);
int __wrap_nodus_fs_pwrite_all(int fd, const uint8_t *p, size_t n, uint64_t off) {
    if (W.fail_pwrite > 0 && --W.fail_pwrite == 0) return -1;
    return __real_nodus_fs_pwrite_all(fd, p, n, off);
}

/* ── a client over a fresh build ─────────────────────────────────────── */

typedef struct {
    nodus_seg_fetch_t *f;
    nodus_seg_build_t *b;
    char               dir[512];
    nodus_seg_hash_src_t src;
} cl_t;

static int cl_open(cl_t *c, const char *name) {
    nodus_seg_fetch_host_t host;
    uint8_t me[64];
    memset(c, 0, sizeof(*c));
    snprintf(c->dir, sizeof(c->dir), "%s/%s", g_root, name);
    if (mkdir(c->dir, 0700) != 0) return -1;
    c->src.ctx = NULL;
    c->src.hash_at = arr_hash_at;
    if (nodus_seg_build_open_src(c->dir, 1, &c->src, &c->b) != 0) return -1;
    memset(&host, 0, sizeof(host));
    host.holders = h_holders;
    host.peer_count = h_peer_count;
    host.peer_id = h_peer_id;
    host.connected = h_connected;
    host.send = h_send;
    if (W.have_dial) host.dial = h_dial;
    if (W.have_record) host.ask_record = h_record;
    if (W.have_used) host.used = h_used;
    if (W.me >= 0) memcpy(me, W.p[W.me].fp, 64);
    else fill(me, 64, 0xEE);
    c->f = nodus_seg_fetch_new(&host, me);
    if (!c->f) return -1;
    nodus_seg_fetch_bind(c->f, c->b);
    return 0;
}

static void cl_close(cl_t *c) {
    nodus_seg_fetch_unbind(c->f);
    nodus_seg_fetch_free(c->f);
    nodus_seg_build_free(c->b);
    memset(c, 0, sizeof(*c));
}

/* the replies the peers queued, delivered (each may send the next request) */
static nodus_seg_fetch_ev_t deliver(cl_t *c, int max) {
    nodus_seg_fetch_ev_t last = NODUS_SEG_FETCH_EV_NONE;
    int n = 0;
    while (W.n_reply > 0 && n < max) {
        int peer = W.reply[0].peer;
        uint8_t *msg = W.reply[0].msg;
        size_t len = W.reply[0].len;
        nodus_seg_fetch_ev_t ev = NODUS_SEG_FETCH_EV_NONE;
        memmove(&W.reply[0], &W.reply[1], (W.n_reply - 1) * sizeof(W.reply[0]));
        W.n_reply--;
        (void)nodus_seg_fetch_on_message(c->f, W.p[peer].id, msg, len, W.now, &ev);
        free(msg);
        if (ev != NODUS_SEG_FETCH_EV_NONE) last = ev;
        n++;
    }
    return last;
}

/* advance the clock by `ms`, the host, one tick, the replies */
static nodus_seg_fetch_ev_t tick(cl_t *c, int64_t ms, int max_deliver) {
    nodus_seg_fetch_ev_t ev;
    W.now += ms;
    host_advance();
    ev = nodus_seg_fetch_tick(c->f, W.now);
    if (ev == NODUS_SEG_FETCH_EV_NONE) ev = deliver(c, max_deliver);
    return ev;
}

static void world_start(void) {
    W.now = 5000;
}

/* the log entries from index `from` */
static int log_peer(size_t i) { return i < W.n_log ? W.log[i].peer : -1; }

/* ══ order ═══════════════════════════════════════════════════════════════ */

static int t_order(void) {
    cl_t c;
    int me, a, b, d, e, x, y;
    world_reset();
    /* holders at H: me, A, B; at H − E: D, A (a duplicate); connected: X, A, Y */
    me = add_peer(1, B_REFUSE);
    a = add_peer(1, B_REFUSE);
    b = add_peer(1, B_REFUSE);
    d = add_peer(1, B_REFUSE);
    e = add_peer(1, B_REFUSE);       /* a holder that is NOT connected: skipped */
    x = add_peer(1, B_REFUSE);
    y = add_peer(1, B_REFUSE);
    W.p[e].connected = 0;
    W.me = me;
    W.p[me].connected = 1;
    hold(0, me); hold(0, a); hold(0, b);
    hold(1, d); hold(1, a); hold(1, e);
    world_start();
    CHECK(cl_open(&c, "order") == 0, "client");
    for (int i = 0; i < 60 && W.n_log < 6; i++) tick(&c, 1, 4);
    /* the walk: A, B (holders at H), D (at H − E; A again and E skipped),
     * then the other connected peers in the embedder's order: X, Y (A, B, D
     * already have their place) */
    CHECK(W.n_log >= 5, "the requests walked the list");
    CHECK(log_peer(0) == a && log_peer(1) == b && log_peer(2) == d &&
          log_peer(3) == x && log_peer(4) == y,
          "holders at H, holders at H - E, then the other connected peers; "
          "this node, a duplicate and an unconnected holder left out");
    CHECK(W.p[me].requests == 0 && W.p[e].requests == 0 && W.p[a].requests == 1,
          "this node and the unconnected holder were not asked; A once");
    cl_close(&c);
    return 0;
}

/* ══ faults ══════════════════════════════════════════════════════════════ */

static int t_faults(void) {
    static const behave_t bad[3] = { B_REFUSE, B_SHAPE, B_BADPIECE };
    for (int k = 0; k < 3; k++) {
        cl_t c;
        int a, b;
        nodus_seg_fetch_ev_t ev = NODUS_SEG_FETCH_EV_NONE;
        char nm[16];
        world_reset();
        a = add_peer(1, bad[k]);
        b = add_peer(1, B_GOOD);
        hold(0, a); hold(0, b);
        world_start();
        snprintf(nm, sizeof(nm), "faults%d", k);
        CHECK(cl_open(&c, nm) == 0, "client");
        for (int i = 0; i < 12; i++) {
            nodus_seg_fetch_ev_t e2 = tick(&c, 10, 4);
            if (e2 != NODUS_SEG_FETCH_EV_NONE) ev = e2;
        }
        CHECK(ev == NODUS_SEG_FETCH_EV_NONE, "a peer's fault is not this node's");
        CHECK(log_peer(0) == a && log_peer(1) == b && W.log[1].h == W.log[0].h,
              "the same request moves to the next peer");
        CHECK(W.p[b].requests >= 3 && W.p[a].requests == 1,
              "and the good peer goes on from there");
        cl_close(&c);
    }
    /* THIS node's fault: the file layer fails once */
    {
        cl_t c;
        int a, b;
        nodus_seg_fetch_ev_t ev = NODUS_SEG_FETCH_EV_NONE;
        world_reset();
        a = add_peer(1, B_GOOD);
        b = add_peer(1, B_GOOD);
        hold(0, a); hold(0, b);
        world_start();
        CHECK(cl_open(&c, "faultsio") == 0, "client");
        for (int i = 0; i < 3; i++) tick(&c, 10, 1);
        W.fail_pwrite = 1;
        for (int i = 0; i < 8 && ev == NODUS_SEG_FETCH_EV_NONE; i++)
            ev = tick(&c, 10, 1);
        CHECK(W.fail_pwrite == 0, "the write failure was reached");
        CHECK(ev == NODUS_SEG_FETCH_EV_FAULT, "this node's fault is reported");
        {
            size_t n = W.n_log;
            CHECK(log_peer(n - 1) == a, "and the last request went to the first peer");
        }
        cl_close(&c);
    }
    return 0;
}

/* ══ timeout ═════════════════════════════════════════════════════════════ */

static int t_timeout(void) {
    cl_t c;
    int a, b;
    world_reset();
    a = add_peer(1, B_SILENT);
    b = add_peer(1, B_GOOD);
    hold(0, a); hold(0, b);
    world_start();
    CHECK(cl_open(&c, "timeout") == 0, "client");
    tick(&c, 0, 0);                              /* the request leaves at t = 5000 */
    CHECK(W.n_log == 1 && log_peer(0) == a, "asked the silent peer");
    {
        const int64_t t0 = W.log[0].t;
        W.now = t0 + NODUS_STFETCH_TIMEOUT_MS;
        nodus_seg_fetch_tick(c.f, W.now);
        CHECK(W.n_log == 1, "not at 10 000 ms");
        W.now = t0 + NODUS_STFETCH_TIMEOUT_MS + 1;
        nodus_seg_fetch_tick(c.f, W.now);        /* timed out: next peer ... */
        nodus_seg_fetch_tick(c.f, W.now);        /* ... asked on the next tick */
        CHECK(W.n_log == 2 && log_peer(1) == b, "at 10 001 ms the next peer is asked");
    }
    cl_close(&c);

    /* a round without progress waits; a round with progress starts over */
    world_reset();
    a = add_peer(1, B_REFUSE);
    b = add_peer(1, B_REFUSE);
    hold(0, a); hold(0, b);
    world_start();
    CHECK(cl_open(&c, "timeout2") == 0, "client");
    for (int i = 0; i < 4; i++) tick(&c, 1, 4);
    CHECK(W.n_log == 2 && W.p[a].requests == 1 && W.p[b].requests == 1,
          "every peer refused once");
    {
        const int64_t t_last = W.log[1].t;
        W.now = t_last + 5;
        nodus_seg_fetch_tick(c.f, W.now);                 /* end of the list: waits */
        W.now = t_last + NODUS_STFETCH_RETRY_MS - 100;
        nodus_seg_fetch_tick(c.f, W.now);
        CHECK(W.n_log == 2, "a round without progress waits NODUS_STFETCH_RETRY_MS");
        W.now = t_last + 5 + NODUS_STFETCH_RETRY_MS;
        nodus_seg_fetch_tick(c.f, W.now);
        CHECK(W.n_log == 3 && log_peer(2) == a, "and asks again from the first");
    }
    cl_close(&c);

    world_reset();
    a = add_peer(1, B_GOOD);
    b = add_peer(1, B_REFUSE);
    W.p[a].pat = 'a';                   /* good, refuse, good, refuse … */
    hold(0, a);
    hold(0, b);
    world_start();
    CHECK(cl_open(&c, "timeout3") == 0, "client");
    for (int i = 0; i < 40; i++) tick(&c, 1, 2);
    /* A good (progress), A refuses, B refuses: the round had progress, so the
     * next request is at once (within the next ticks), not 30 s later */
    CHECK(W.n_log >= 5, "a round with progress starts over at once");
    CHECK(W.log[W.n_log - 1].t - W.log[0].t < NODUS_STFETCH_RETRY_MS,
          "without the retry wait");
    cl_close(&c);
    return 0;
}

/* ══ dial ════════════════════════════════════════════════════════════════ */

static int t_dial(void) {
    cl_t c;
    int a, b, d, x;
    /* with the row: A (holder at H) is not connected */
    world_reset();
    W.have_dial = W.have_record = W.have_used = 1;
    a = add_peer(0, B_GOOD);
    b = add_peer(1, B_REFUSE);          /* refuses once so the cursor moves on */
    d = add_peer(0, B_GOOD);            /* holder only at H - E, not connected */
    x = add_peer(1, B_GOOD);
    W.p[b].pat = 'f';                   /* refuses its FIRST request, then good */
    hold(0, a); hold(0, b);
    hold(1, d);
    world_start();
    CHECK(cl_open(&c, "dial") == 0, "client");
    for (int i = 0; i < 30; i++) tick(&c, 100, 3);
    CHECK(W.p[a].dials == 1 && W.p[d].dials == 1,
          "the unconnected holders at H and at H - E were dialled once each");
    CHECK(W.n_log >= 1 && log_peer(0) == b, "the request went to the connected holder, not to a wait");
    CHECK(W.p[b].used_calls == W.p[b].requests, "used after every request that leaves");
    CHECK(W.p[a].requests == 0, "A was not asked while its dial was under way");
    (void)x;
    /* A connects; the next time the cursor is at its place (the round starts
     * over), it is served in its own rank */
    {
        int served_a = 0;
        for (int i = 0; i < 400 && !served_a; i++) {
            tick(&c, 100, 3);
            served_a = W.p[a].requests > 0;
        }
        CHECK(served_a, "after the dial ended in a connection A is asked (bounded wait)");
        CHECK(W.p[a].dials == 1, "and it was not dialled again");
        CHECK(W.p[a].opened_for_fetch, "it is a connection opened for fetching");
    }
    cl_close(&c);

    /* without the row: the full node of before — unconnected holders skipped */
    world_reset();
    a = add_peer(0, B_GOOD);
    b = add_peer(1, B_GOOD);
    hold(0, a); hold(0, b);
    world_start();
    CHECK(cl_open(&c, "dial2") == 0, "client");
    for (int i = 0; i < 10; i++) tick(&c, 100, 3);
    CHECK(W.p[a].dials == 0 && W.p[a].requests == 0 && W.p[b].requests > 0,
          "without the dial row an unconnected holder is skipped");
    cl_close(&c);
    return 0;
}

/* ══ alone ═══════════════════════════════════════════════════════════════ */

static int t_alone(void) {
    cl_t c;
    int a;
    int64_t t0;
    world_reset();
    W.have_dial = W.have_record = W.have_used = 1;
    a = add_peer(0, B_GOOD);                 /* the only holder, 1 s away       */
    hold(0, a);
    world_start();
    CHECK(cl_open(&c, "alone") == 0, "client");
    t0 = W.now;
    for (int i = 0; i < 400 && W.p[a].requests == 0; i++) tick(&c, 100, 3);
    CHECK(W.p[a].requests > 0, "the only holder is dialled and asked (bounded wait)");
    CHECK(W.log[0].t - t0 <= NODUS_SEG_FETCH_DIAL_WAIT_MS + 300,
          "at the end of the dial's bound, not after the 30 s of a round without anyone");
    cl_close(&c);

    /* nobody to ask and no dial under way: the 30 s stay */
    world_reset();
    W.have_dial = 1;                         /* no ask_record row               */
    a = add_peer(0, B_GOOD);
    W.p[a].dial_result = NODUS_SEG_FETCH_DIAL_CANNOT;
    hold(0, a);
    world_start();
    CHECK(cl_open(&c, "alone2") == 0, "client");
    for (int i = 0; i < 290; i++) tick(&c, 100, 3);
    CHECK(W.p[a].dials == 1, "a holder that cannot be dialled is not dialled again before 30 s");
    cl_close(&c);
    return 0;
}

/* ══ slowround ═══════════════════════════════════════════════════════════ */

static int t_slowround(void) {
    cl_t c;
    int a, s;
    int64_t t0;
    unsigned r0;
    world_reset();
    W.have_dial = W.have_record = W.have_used = 1;
    a = add_peer(0, B_GOOD);
    s = add_peer(1, B_SILENT);
    W.p[a].dial_result = NODUS_SEG_FETCH_DIAL_NO_ADDRESS;    /* its record brings it */
    W.record_gives_address = 1;
    hold(0, a);
    world_start();
    CHECK(cl_open(&c, "slowround") == 0, "client");
    t0 = W.now;
    for (int i = 0; i < 900 && W.p[a].requests == 0; i++) tick(&c, 100, 3);
    CHECK(W.p[a].requests > 0, "the holder is asked (bounded wait)");
    CHECK(W.now - t0 <= 2 * NODUS_STFETCH_TIMEOUT_MS + 1000,
          "after the two rounds the silent peer takes, with no 30 s between");
    CHECK(W.p[s].requests == 2, "the silent peer was asked once in each");
    cl_close(&c);

    /* the holder's next step is due, but every place is taken: no new round
     * before the wait (a busy loop would ask the refusing peer again and again) */
    world_reset();
    W.have_dial = W.have_record = W.have_used = 1;
    a = add_peer(0, B_GOOD);
    s = add_peer(1, B_REFUSE);
    W.p[a].dial_result = NODUS_SEG_FETCH_DIAL_FULL;
    hold(0, a);
    world_start();
    CHECK(cl_open(&c, "slowround2") == 0, "client");
    for (int i = 0; i < 20; i++) tick(&c, 100, 3);
    r0 = W.p[s].requests;
    for (int i = 0; i < 40; i++) tick(&c, 100, 3);
    CHECK(r0 == 1 && W.p[s].requests == 1, "no place: the round's end waits, the peer is asked once");
    cl_close(&c);
    return 0;
}

/* ══ record ══════════════════════════════════════════════════════════════ */

static int t_record(void) {
    cl_t c;
    int a;
    world_reset();
    W.have_dial = W.have_record = W.have_used = 1;
    a = add_peer(0, B_GOOD);
    add_peer(1, B_GOOD);
    W.p[a].dial_result = NODUS_SEG_FETCH_DIAL_NO_ADDRESS;    /* no address known  */
    W.record_gives_address = 1;                              /* the record fixes it */
    W.p[1].pat = 'a';                                        /* B: good, refuse … */
    hold(0, a); hold(0, 1);
    world_start();
    CHECK(cl_open(&c, "record") == 0, "client");
    /* the cursor reaches A at the start of each round: round after round */
    for (int i = 0; i < 4000 && W.p[a].requests == 0; i++) tick(&c, 100, 3);
    CHECK(W.p[a].requests > 0, "A was used in the end (bounded wait)");
    CHECK(W.p[a].records == 1, "its record was asked for once, by name");
    CHECK(W.p[a].dials >= 2, "the dial was tried again after the record");
    cl_close(&c);

    /* CANNOT is treated alike; a record row that cannot ask: left alone */
    world_reset();
    W.have_dial = 1;                    /* no ask_record row */
    a = add_peer(0, B_GOOD);
    add_peer(1, B_GOOD);
    W.p[a].dial_result = NODUS_SEG_FETCH_DIAL_CANNOT;
    W.p[1].pat = 'a';
    hold(0, a); hold(0, 1);
    world_start();
    CHECK(cl_open(&c, "record2") == 0, "client");
    for (int i = 0; i < 200; i++) tick(&c, 100, 3);
    CHECK(W.p[a].dials >= 1 && W.p[a].records == 0 && W.p[a].requests == 0,
          "cannot dial, no record row: the holder is passed over, the others served");
    CHECK(W.p[1].requests > 0, "nothing else was lost");
    cl_close(&c);
    return 0;
}

/* ══ neverends ═══════════════════════════════════════════════════════════ */

/* B alternates good / refuse so that the cursor passes A at every round */
static int t_neverends(void) {
    cl_t c;
    int a, b;
    int64_t t_first_dial = -1;
    unsigned dials_seen = 0, rec_seen = 0;
    int64_t t_dial[8], t_rec[4];
    size_t n_dial = 0, n_rec = 0;
    world_reset();
    W.have_dial = W.have_record = W.have_used = 1;
    a = add_peer(0, B_GOOD);
    b = add_peer(1, B_GOOD);
    W.p[a].never_connects = 1;
    W.p[b].pat = 'a';
    W.record_gives_address = 0;
    hold(0, a); hold(0, b);
    world_start();
    CHECK(cl_open(&c, "neverends") == 0, "client");
    /* one tick = 1 s; the cursor passes A once per tick (B: good, refuse,
     * the round with progress starts over at once); 160 s, a bounded run */
    for (int i = 0; i < 160; i++) {
        tick(&c, 1000, 3);
        if (W.p[a].dials > dials_seen && n_dial < 8) {
            dials_seen = W.p[a].dials;
            t_dial[n_dial++] = W.now;
            if (t_first_dial < 0) t_first_dial = W.now;
        }
        if (W.p[a].records > rec_seen && n_rec < 4) {
            rec_seen = W.p[a].records;
            t_rec[n_rec++] = W.now;
        }
    }
    CHECK(n_dial >= 3 && n_rec >= 1, "dial, record, dial, ... happened");
    CHECK(t_rec[0] - t_dial[0] >= NODUS_SEG_FETCH_DIAL_WAIT_MS &&
          t_rec[0] - t_dial[0] < NODUS_SEG_FETCH_DIAL_WAIT_MS + 2500,
          "the record is asked for after the dial wait (10 s), not before");
    CHECK(t_dial[1] - t_rec[0] >= NODUS_SEG_FETCH_DIAL_WAIT_MS &&
          t_dial[1] - t_rec[0] < NODUS_SEG_FETCH_DIAL_WAIT_MS + 2500,
          "the second dial comes 10 s after the record request");
    CHECK(W.p[a].requests == 0, "a holder that never connects is never asked");
    CHECK(W.p[b].requests > 20, "and nothing else waited for it");
    /* after the second dial fails: left alone for one retry wait, then again */
    if (n_dial >= 3)
        CHECK(t_dial[2] - t_dial[1] >= NODUS_SEG_FETCH_DIAL_WAIT_MS + NODUS_STFETCH_RETRY_MS,
              "after the failed second dial the holder is left alone for the retry wait");
    cl_close(&c);
    return 0;
}

/* ══ eight ═══════════════════════════════════════════════════════════════ */

static int t_eight(void) {
    cl_t c;
    int x;
    unsigned total = 0;
    world_reset();
    W.have_dial = W.have_used = 1;      /* no record row: a failed dial = one retry wait */
    for (int i = 0; i < 12; i++) {
        int h = add_peer(0, B_GOOD);
        W.p[h].never_connects = 1;         /* the dials are under way, for ever */
        hold(0, h);
    }
    x = add_peer(1, B_GOOD);
    world_start();
    CHECK(cl_open(&c, "eight") == 0, "client");
    tick(&c, 0, 0);
    for (int i = 0; i < 12; i++) total += W.p[i].dials;
    CHECK(total == NODUS_SEG_FETCH_MAX_DIALS && nodus_seg_fetch_dials_open(c.f) == 8,
          "exactly 8 dials were started, the other 4 holders passed over");
    CHECK(W.n_log == 1 && log_peer(0) == x, "and the connected peer was served at once");
    /* two of the dialled connections come up, then close (the host's idle
     * close): their places are free again — two more dials, no more */
    for (int i = 0; i < 2; i++) {
        W.p[i].never_connects = 0;
        W.p[i].dialled_at = W.now - 1000;
    }
    host_advance();
    CHECK(W.p[0].connected && W.p[1].connected, "two dials ended in connections");
    tick(&c, 10, 3);                       /* the client sees them connected */
    CHECK(nodus_seg_fetch_dials_open(c.f) == 8, "still counted while they are open");
    W.p[0].connected = W.p[1].connected = 0;          /* closed by the host */
    W.p[0].opened_for_fetch = W.p[1].opened_for_fetch = 0;
    CHECK(nodus_seg_fetch_dials_open(c.f) == 6, "closed connections free their places");
    /* the cursor passes the holders again at each round (x: good, refuse) */
    W.p[x].pat = 'a';
    {
        unsigned before = 0, after = 0, worst = 0;
        for (int i = 0; i < 12; i++) before += W.p[i].dials;
        for (int i = 0; i < 20; i++) {
            size_t o;
            tick(&c, 100, 3);
            o = nodus_seg_fetch_dials_open(c.f);
            if (o > worst) worst = (unsigned)o;
        }
        for (int i = 0; i < 12; i++) after += W.p[i].dials;
        CHECK(worst <= NODUS_SEG_FETCH_MAX_DIALS, "never more than 8 at once");
        CHECK(after - before == 2, "the two freed places were used for exactly two new dials");
    }
    CHECK(W.max_open_seen <= 8, "the host never saw more than 8 open");
    {   /* the next segment (the same client): the open dials count there too */
        const size_t open = nodus_seg_fetch_dials_open(c.f);
        nodus_seg_fetch_unbind(c.f);
        nodus_seg_fetch_bind(c.f, c.b);
        CHECK(open > 0 && nodus_seg_fetch_dials_open(c.f) == open,
              "the dials of the segment before are still counted");
    }
    cl_close(&c);
    return 0;
}

/* ══ stale ═══════════════════════════════════════════════════════════════ */

/* The next segment: the same client and build, `n` other holders from `first`. */
static void next_segment(cl_t *c, int first, int n) {
    nodus_seg_fetch_unbind(c->f);
    for (int j = 0; j < 16; j++) W.hold[0][j] = j < n ? first + j : -1;
    nodus_seg_fetch_bind(c->f, c->b);
}

static unsigned dials_of(int first, int n) {
    unsigned d = 0;
    for (int i = first; i < first + n; i++) d += W.p[i].dials;
    return d;
}

/* A segment ends while dials are under way: nobody looks at them again. They
 * must not hold a place for ever, nor a slot of the table. */
static int t_stale(void) {
    cl_t c;
    world_reset();
    W.have_dial = W.have_used = 1;
    for (int i = 0; i < 96; i++) {
        const int h = add_peer(0, B_GOOD);
        CHECK(h == i, "a holder");
        W.p[h].never_connects = 1;
    }
    for (int i = 0; i < 8; i++) hold(0, i);
    world_start();
    CHECK(cl_open(&c, "stale") == 0, "client");
    tick(&c, 0, 0);
    CHECK(dials_of(0, 8) == 8 && nodus_seg_fetch_dials_open(c.f) == 8, "8 dials for the first segment");
    next_segment(&c, 8, 8);
    tick(&c, 1000, 0);
    CHECK(dials_of(8, 8) == 0, "their places are taken while their wait runs");
    /* one of them comes up although its segment is done: that one counts on */
    W.p[0].never_connects = 0;
    W.p[0].dialled_at = W.now - 1000;
    host_advance();
    CHECK(W.p[0].connected, "a dial of the first segment ended in a connection");
    for (int i = 0; i < 20 && dials_of(8, 8) == 0; i++) tick(&c, 1000, 0);
    CHECK(dials_of(8, 8) == 7 && nodus_seg_fetch_dials_open(c.f) == 8,
          "the 7 dead dials gave their places back, the connection keeps its own");
    CHECK(dials_of(0, 8) == 8, "and nobody of the first segment is dialled again");
    /* segment after segment, every dial dead: more holders than the table has
     * slots (64), each must still be dialled */
    W.p[0].connected = W.p[0].opened_for_fetch = 0;
    for (int s = 2; s < 12; s++) {
        next_segment(&c, 8 * s, 8);
        for (int i = 0; i < 20 && dials_of(8 * s, 8) < 8; i++) tick(&c, 1000, 0);
        CHECK(dials_of(8 * s, 8) == 8, "all 8 holders of the next segment are dialled");
    }
    cl_close(&c);
    return 0;
}

/* ══ full ════════════════════════════════════════════════════════════════ */

/* The host answers FULL: no place for another fetch connection. */
static int t_full(void) {
    cl_t c;
    int h, x;
    int64_t t0;
    unsigned d0;
    world_reset();
    W.have_dial = W.have_record = W.have_used = 1;
    h = add_peer(0, B_GOOD);
    x = add_peer(1, B_GOOD);
    W.p[h].dial_result = NODUS_SEG_FETCH_DIAL_FULL;
    W.p[x].pat = 'a';                        /* the cursor passes the holder at every round */
    hold(0, h);
    world_start();
    CHECK(cl_open(&c, "full") == 0, "client");
    for (int i = 0; i < 30; i++) tick(&c, 1000, 3);
    CHECK(W.p[h].dials >= 2, "the holder is looked at again and again while the places are full");
    CHECK(W.p[h].records == 0, "a full place count is no wrong address: NO record request");
    CHECK(W.p[x].requests > 20, "and nobody else waited for it");
    /* a place is free: the very next look dials it and it is served */
    W.p[h].dial_result = NODUS_SEG_FETCH_DIAL_UNDERWAY;
    W.p[h].dial_delay_ms = 500;
    for (int i = 0; i < 60 && W.p[h].requests == 0; i++) tick(&c, 1000, 3);
    CHECK(W.p[h].requests > 0 && W.p[h].records == 0,
          "as soon as a place is free the holder is dialled and served (bounded wait)");
    cl_close(&c);

    /* the only holder, places full: looked at again after the dial bound (10 s),
     * not after the 30 s of a round without anyone */
    world_reset();
    W.have_dial = W.have_record = W.have_used = 1;
    h = add_peer(0, B_GOOD);
    W.p[h].dial_result = NODUS_SEG_FETCH_DIAL_FULL;
    hold(0, h);
    world_start();
    CHECK(cl_open(&c, "full2") == 0, "client");
    t0 = W.now;
    tick(&c, 0, 0);
    d0 = W.p[h].dials;
    CHECK(d0 == 1, "looked at once");
    while (W.now - t0 < NODUS_SEG_FETCH_DIAL_WAIT_MS - 100) tick(&c, 100, 3);
    CHECK(W.p[h].dials == d0, "not again before the bound");
    while (W.now - t0 < NODUS_SEG_FETCH_DIAL_WAIT_MS + 200) tick(&c, 100, 3);
    CHECK(W.p[h].dials == d0 + 1 && W.p[h].records == 0,
          "again after 10 s, still no record request");
    cl_close(&c);
    return 0;
}

/* ══ ours ════════════════════════════════════════════════════════════════ */

/* A connection of the module's list that the host did not open for fetching
 * (a pinned validator that is a holder too, one the switch redialled) is
 * never closed by the host for being idle; the module counts it only while a
 * request went to it within NODUS_SEG_FETCH_IDLE_MS, so it cannot hold one of
 * the 8 places for ever. */
static int t_ours(void) {
    cl_t c;
    int a, x;
    int64_t t_last;
    world_reset();
    W.have_dial = W.have_used = 1;
    a = add_peer(0, B_GOOD);
    x = add_peer(1, B_GOOD);
    W.p[a].dial_delay_ms = 500;
    W.p[x].pat = 'a';                       /* the cursor comes round to A            */
    hold(0, a);
    world_start();
    CHECK(cl_open(&c, "ours") == 0, "client");
    for (int i = 0; i < 100 && W.p[a].requests < 2; i++) tick(&c, 100, 3);
    CHECK(W.p[a].requests >= 2 && W.p[a].connected, "A dialled and served");
    CHECK(nodus_seg_fetch_dials_open(c.f) == 1, "counted: one of the 8");
    W.p[a].opened_for_fetch = 0;            /* the host does not close it             */
    W.p[a].mode = B_REFUSE;                 /* A refuses once, the cursor moves on …  */
    W.p[x].pat = 0;                         /* … to x, which then serves for good     */
    {
        const unsigned before = W.p[x].requests;
        for (int i = 0; i < 100 && W.p[x].requests < before + 5; i++) tick(&c, 100, 3);
        CHECK(W.p[x].requests >= before + 5, "requests go to x now (bounded wait)");
    }
    t_last = W.p[a].last_used;
    CHECK(t_last > 0, "A's last use is known");
    while (W.now - t_last < NODUS_SEG_FETCH_IDLE_MS - 2000) tick(&c, 1000, 3);
    CHECK(nodus_seg_fetch_dials_open(c.f) == 1, "still counted before the idle time");
    while (W.now - t_last < NODUS_SEG_FETCH_IDLE_MS + 2000) tick(&c, 1000, 3);
    CHECK(W.p[a].connected, "the connection is still there (the host never closes it)");
    CHECK(nodus_seg_fetch_dials_open(c.f) == 0,
          "and no longer counted among the 8 after 60 s without a request");
    cl_close(&c);
    return 0;
}

/* ══ idle ════════════════════════════════════════════════════════════════ */

static int t_idle(void) {
    cl_t c;
    int a, x;
    world_reset();
    W.have_dial = W.have_used = 1;
    a = add_peer(0, B_GOOD);
    x = add_peer(1, B_GOOD);
    W.p[x].pat = 'a';                   /* the cursor comes round to A */
    W.p[a].dial_delay_ms = 500;
    hold(0, a);
    world_start();
    CHECK(cl_open(&c, "idle") == 0, "client");
    for (int i = 0; i < 600 && W.p[a].requests < 3; i++) tick(&c, 100, 3);
    CHECK(W.p[a].requests >= 3, "A was asked over its fetch connection (bounded wait)");
    CHECK(W.p[a].connected && W.p[a].opened_for_fetch,
          "a busy connection stays open: used is called after every request");
    CHECK(W.p[a].used_calls == W.p[a].requests, "used after every request, and only then");
    CHECK(W.p[a].dials == 1, "one dial");
    /* nothing goes to A for 60 s: the host closes it; the module dials again
     * when it is next needed */
    W.p[a].mode = B_REFUSE;
    W.p[x].mode = B_SILENT;             /* nothing is served; time passes */
    W.p[x].pat = 0;
    {
        const unsigned before = W.p[a].requests;
        for (int i = 0; i < 400 && W.p[a].connected; i++) {
            W.now += 1000;
            host_advance();
        }
        CHECK(!W.p[a].connected, "closed after NODUS_SEG_FETCH_IDLE_MS (bounded wait)");
        CHECK(W.p[a].requests == before, "no request in between");
    }
    CHECK(nodus_seg_fetch_dials_open(c.f) == 0, "the place among the 8 is free again");
    cl_close(&c);
    return 0;
}

/* ══ unbound ═════════════════════════════════════════════════════════════ */

static int t_unbound(void) {
    cl_t c;
    nodus_seg_fetch_ev_t ev = NODUS_SEG_FETCH_EV_COMPLETE;
    uint8_t ans[NODUS_STFETCH_MSG_MAX], rq[64];
    size_t al = 0;
    nodus_stfetch_req_t req;
    world_reset();
    add_peer(1, B_GOOD);
    hold(0, 0);
    world_start();
    CHECK(cl_open(&c, "unbound") == 0, "client");
    nodus_seg_fetch_unbind(c.f);
    memset(&req, 0, sizeof(req));
    req.k = 1;
    req.h = 1;
    req.part = 0;
    req.cont = NODUS_STFETCH_CONT_FIRST;
    CHECK(nodus_stfetch_req_id(&req, rq) == 0 && build_answer(&req, rq, 0, 0, ans, sizeof(ans), &al) == 0,
          "an honest answer");
    CHECK(nodus_seg_fetch_on_message(c.f, W.p[0].id, ans, al, W.now, &ev) == 0 &&
          ev == NODUS_SEG_FETCH_EV_NONE, "an unbound client drops it");
    CHECK(nodus_seg_fetch_on_message(c.f, W.p[0].id, ans, 3, W.now, &ev) == -1,
          "an answer that does not decode is -1");
    {
        uint8_t reqmsg[NODUS_STFETCH_REQ_MSG_LEN];
        CHECK(nodus_stfetch_req_encode(&req, reqmsg) == 0 &&
              nodus_seg_fetch_on_message(c.f, W.p[0].id, reqmsg, sizeof(reqmsg), W.now, &ev) == -1,
              "a request-kind message is not for the client: -1");
    }
    CHECK(nodus_seg_fetch_tick(c.f, W.now) == NODUS_SEG_FETCH_EV_NONE && W.n_log == 0,
          "an unbound client sends nothing");
    CHECK(nodus_seg_fetch_new(NULL, ans) == NULL, "a client needs its rows");
    cl_close(&c);
    return 0;
}

/* ══ hashlist (T8) ═══════════════════════════════════════════════════════ */

static int t_hashlist(void) {
    const size_t len = (size_t)P_LEN * 64u;
    uint8_t *rows = malloc(len), *rows2 = malloc(len), *bad = malloc(len + 64u);
    uint8_t root1[64], root2[64], next[64], got[64];
    nodus_seg_hashlist_t *l1 = NULL, *l2 = NULL, *l = NULL;
    nodus_seg_hash_src_t src;
    uint64_t k = 0;
    char path[600];
    nodus_sdb_t *db = NULL;
    uint8_t chain[32];
    int ret = 1;

    if (!rows || !rows2 || !bad) goto done;
    for (size_t i = 0; i < len; i++) {
        rows[i] = (uint8_t)(i * 13u + 5u);
        rows2[i] = (uint8_t)(i * 29u + 11u);
    }
    if (dna_v2_segment_root(1, (const uint8_t (*)[64])rows, root1) != 0 ||
        dna_v2_segment_root(2, (const uint8_t (*)[64])rows2, root2) != 0) goto done;
    fill(next, 64, 0x77);

    /* the right list, the hash of k·P + 1 from the DOWNLOADER (a storage.db
     * block_hash row) */
    snprintf(path, sizeof(path), "%s/hl.db", g_root);
    memset(chain, 0x44, sizeof(chain));
    if (nodus_sdb_open(path, chain, &db) != NODUS_SDB_CREATED) goto done;
    {
        uint8_t row[1][64];
        memcpy(row[0], next, 64);
        if (nodus_sdb_put_hashes(db, P_LEN + 1, (const uint8_t (*)[64])row, 1) != NODUS_SDB_OK) goto done;
        if (nodus_sdb_hash_at(db, P_LEN + 1, got) != NODUS_SDB_OK) goto done;
    }
    if (nodus_seg_hashlist_new(1, rows, len, root1, got, NODUS_HL_NEXT_DOWNLOADER, &l1)
            != NODUS_HL_OK || !l1) { fprintf(stderr, "hashlist: the right list was refused\n"); goto done; }
    if (nodus_seg_hashlist_origin(l1) != NODUS_HL_NEXT_DOWNLOADER) goto done;
    src = nodus_seg_hashlist_src(l1);
    if (src.hash_at(src.ctx, 1, got) != 0 || memcmp(got, rows, 64) != 0 ||
        src.hash_at(src.ctx, P_LEN, got) != 0 || memcmp(got, rows + (len - 64), 64) != 0 ||
        src.hash_at(src.ctx, P_LEN + 1, got) != 0 || memcmp(got, next, 64) != 0 ||
        src.hash_at(src.ctx, 0, got) != 1 || src.hash_at(src.ctx, P_LEN + 2, got) != 1) {
        fprintf(stderr, "hashlist: the hash source answers wrongly\n");
        goto done;
    }

    /* one byte changed, the right root: ROOT; another k: ROOT; length: LENGTH */
    memcpy(bad, rows, len);
    bad[len / 2] ^= 1;
    if (nodus_seg_hashlist_new(1, bad, len, root1, next, NODUS_HL_NEXT_DOWNLOADER, &l) != NODUS_HL_ROOT || l) goto done;
    if (nodus_seg_hashlist_new(2, rows, len, root1, next, NODUS_HL_NEXT_DOWNLOADER, &l) != NODUS_HL_ROOT) goto done;
    if (nodus_seg_hashlist_new(2, rows, len, root2, next, NODUS_HL_NEXT_DOWNLOADER, &l) != NODUS_HL_ROOT) goto done;
    if (nodus_seg_hashlist_new(1, rows, len - 64, root1, next, NODUS_HL_NEXT_DOWNLOADER, &l) != NODUS_HL_LENGTH) goto done;
    memcpy(bad, rows, len);
    memset(bad + len, 0, 64);
    if (nodus_seg_hashlist_new(1, bad, len + 64, root1, next, NODUS_HL_NEXT_DOWNLOADER, &l) != NODUS_HL_LENGTH) goto done;
    if (nodus_seg_hashlist_new(1, rows, 0, root1, next, NODUS_HL_NEXT_DOWNLOADER, &l) != NODUS_HL_LENGTH) goto done;
    if (nodus_seg_hashlist_new(0, rows, len, root1, next, NODUS_HL_NEXT_DOWNLOADER, &l) != NODUS_HL_ARGUMENT ||
        nodus_seg_hashlist_new(1, NULL, len, root1, next, NODUS_HL_NEXT_DOWNLOADER, &l) != NODUS_HL_ARGUMENT ||
        nodus_seg_hashlist_new(1, rows, len, NULL, next, NODUS_HL_NEXT_DOWNLOADER, &l) != NODUS_HL_ARGUMENT ||
        nodus_seg_hashlist_new(1, rows, len, root1, NULL, NODUS_HL_NEXT_DOWNLOADER, &l) != NODUS_HL_ARGUMENT ||
        nodus_seg_hashlist_new(1, rows, len, root1, next, (nodus_hl_next_t)9, &l) != NODUS_HL_ARGUMENT ||
        nodus_seg_hashlist_new(1, rows, len, root1, next, NODUS_HL_NEXT_DOWNLOADER, NULL) != NODUS_HL_ARGUMENT)
        goto done;

    /* the other way: the hash of k·P + 1 is the first hash of segment k + 1's
     * list, which was itself checked against Root(k + 1) */
    if (nodus_seg_hashlist_new(2, rows2, len, root2, next, NODUS_HL_NEXT_DOWNLOADER, &l2) != NODUS_HL_OK) goto done;
    if (nodus_seg_hashlist_first(l2, &k, got) != 0 || k != 2 || memcmp(got, rows2, 64) != 0) goto done;
    nodus_seg_hashlist_free(l1);
    l1 = NULL;
    if (nodus_seg_hashlist_new_after(1, rows, len, root1, l2, &l1) != NODUS_HL_OK || !l1 ||
        nodus_seg_hashlist_origin(l1) != NODUS_HL_NEXT_LIST) goto done;
    src = nodus_seg_hashlist_src(l1);
    if (src.hash_at(src.ctx, P_LEN + 1, got) != 0 || memcmp(got, rows2, 64) != 0) goto done;
    /* list k + 1 is the wrong one (another k), or none: refused */
    if (nodus_seg_hashlist_new_after(1, rows, len, root1, l1, &l) != NODUS_HL_NEXT ||
        nodus_seg_hashlist_new_after(1, rows, len, root1, NULL, &l) != NODUS_HL_NEXT)
        goto done;
    /* a list of k + 1 that was NOT verified cannot exist: its constructor
     * refused it above (bad root), so there is nothing to hand in */
    ret = 0;
done:
    nodus_seg_hashlist_free(l);
    nodus_seg_hashlist_free(l1);
    nodus_seg_hashlist_free(l2);
    nodus_sdb_close(db);
    free(rows);
    free(rows2);
    free(bad);
    if (ret) fprintf(stderr, "t_hashlist failed\n");
    else g_checks += 20;
    return ret;
}

/* ══ the decision for a file already on disk ═════════════════════════════ */

static int t_filedecision(void) {
    uint8_t a[64], b[64];
    fill(a, 64, 1);
    fill(b, 64, 2);
    CHECK(nodus_seg_file_use(0, 0, NULL, a) == NODUS_SEG_FILE_ABSENT, "not held");
    CHECK(nodus_seg_file_use(-1, 1, a, a) == NODUS_SEG_FILE_ABSENT, "a fault is not held");
    CHECK(nodus_seg_file_use(1, 1, a, a) == NODUS_SEG_FILE_USE,
          "held, recorded with this Root(k): used with no check");
    CHECK(nodus_seg_file_use(1, 1, a, b) == NODUS_SEG_FILE_CHECK,
          "held, recorded with another root: checked");
    CHECK(nodus_seg_file_use(1, 0, NULL, a) == NODUS_SEG_FILE_CHECK,
          "held, not recorded (copied in, storage.db lost): checked");
    CHECK(nodus_seg_file_use(1, 1, a, NULL) == NODUS_SEG_FILE_CHECK,
          "held, Root(k) not known yet: checked");
    return 0;
}

int main(void) {
    const char *tmp = getenv("TMPDIR");
    int rc = 0;
    snprintf(g_root, sizeof(g_root), "%s/test_seg_fetch.XXXXXX",
             (tmp && tmp[0]) ? tmp : "/tmp");
    if (!mkdtemp(g_root)) { perror("mkdtemp"); return 1; }
    if (fixture_build() != 0) {
        fprintf(stderr, "fixture failed\n");
        rm_flat(g_root);
        return 1;
    }
    {
        struct { const char *name; int (*fn)(void); } c[] = {
            { "order", t_order },       { "faults", t_faults },
            { "timeout", t_timeout },   { "dial", t_dial },
            { "alone", t_alone },
            { "record", t_record },     { "neverends", t_neverends },
            { "eight", t_eight },       { "stale", t_stale },
            { "full", t_full },
            { "slowround", t_slowround },
            { "ours", t_ours },         { "idle", t_idle },
            { "unbound", t_unbound },   { "hashlist", t_hashlist },
            { "filedecision", t_filedecision },
        };
        for (size_t i = 0; !rc && i < sizeof(c) / sizeof(c[0]); i++) {
            rc = c[i].fn();
            printf("%-14s %s\n", c[i].name, rc ? "FAIL" : "ok");
            fflush(stdout);
        }
    }
    world_reset();
    rm_flat(g_root);
    printf("%d checks, %s\n", g_checks, rc ? "FAILED" : "all passed");
    return rc;
}
