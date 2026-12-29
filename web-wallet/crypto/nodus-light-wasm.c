/* NODUS light module, final form — package L2 of docs/plans/approved/2026-12-29-
 * wallet-node-list.md (6.1 to 6.3, 4.1, 4.4, 5.1, 5.2, 9.2, 9.3, 20). The light
 * client of the C tree (shared/dnac/cmt_light_{client,detector,verifier,block}.c,
 * unchanged) and the wallet's own checks of what a node tells it
 * (nodus/src/client/nodus_state_check.c, nodus_light_root.c: package L1),
 * built for the browser as a module of its own. The JavaScript side is
 * src/nodus/light.js (loading, the Web Lock, the tabs), src/nodus/light-store.js
 * (IndexedDB) and src/nodus/light-module.js (this file's Emscripten glue).
 *
 * NO KEY OF THE WALLET ENTERS THIS MODULE. Its sessions use ONE throw-away
 * ML-DSA-87 identity made inside it from the browser's secure random source
 * (getentropy: emsdk 6.0.10 system/lib/libc/musl/src/misc/getentropy.c:22), as
 * nodus-light does. No export takes a key, a seed or a phrase.
 *
 * Governing records (docs/plans/decisions/): 2026-10-16-kurultay-25-summary.md
 * (K25-1 the root is the caller's, K25-2 48 h, K25-8 the provider is a pinned
 * session, K25-9 one light client, K25-10 the attack lock, K25-11 the list,
 * K25-12 the automatic root), 2026-10-02-device-cache-only-when-saved.md,
 * 2026-09-25-web-wallet-nodus-send-transport.md (one thread, Asyncify),
 * 2026-12-29-wallet-node-list-answers.md.
 *
 * ── WHAT IS HERE ────────────────────────────────────────────────────────
 *  1. SESSIONS. One nodus_client_t per provider, ONE address and ONE server
 *     key pin each (nodus_client_config_t.server_pins, plan 6.4 point 1), the
 *     pinned provider of nodus/src/client/nodus_light_provider.c with the
 *     memory of departure D4. A module opens one session at a time (Asyncify
 *     allows one suspended call): the first start therefore opens SEVERAL
 *     MODULE INSTANCES side by side, one session each (plan section 20, M5);
 *     they only fetch. The instance that decides carries the tally.
 *  2. THE STORE. The table of functions of shared/dnac/cmt_light_store.h over
 *     rows the PAGE loaded at the start (nl_store_*). Every write goes to the
 *     page (Module.nlStore: putBlock, deleteBlocks, putRecord, clearRecords),
 *     is awaited through the same suspension the network calls use, and the
 *     module's copy changes ONLY AFTER the page reports the transaction
 *     complete (plan 6.3, K25-10: a record reported as saved survives a
 *     restart). A failed write leaves the copy as it was.
 *  3. THE ROOT. nodus_light_root_decide (where the starting block comes
 *     from), the tally of nodus_light_root_tally_* (K25-12: at least two
 *     different nodes, one hash), and the time rule of the starting block
 *     (less than 48 h old, less than 10 s ahead of the device's clock, both
 *     through cmt_light_header_expired / cmt_time_*).
 *  4. THE STEP (5.1, D9). The newest height is the primary's word
 *     (dnac_supply tip, no light block); the block asked is the one TWO
 *     BELOW IT and is verified with cmt_light_client_verify_light_block_at_
 *     height. While a witness's wait is open the SAME height is asked again.
 *     The client object is never rebuilt while a wait is open.
 *  5. THE CLEAR (4.4, D7). nl_try_clear compares the clear number of the
 *     build with the stored one, reads every uncleared record back and clears
 *     only when each conflicting block lies at or below the examined height;
 *     the clear and the number are ONE page write (clearRecords).
 *  6. WHAT IT ANSWERS: newest trusted height and time, the validators' key
 *     hashes, the storage members with owners and the chain's settings (a
 *     list refresh over one session: dnac_state_proof leg 5, dnac_storage_rows
 *     tables 1, 2, 4, 5, all checked by nodus_state_check.c), the check of a
 *     proof another session received (coins, name), the addresses of nodes
 *     (dnac_node_addrs) and the one test of an untested node.
 *
 * TWO BUILDS (scripts/build-nodus-light-wasm.sh). NODUS_LIGHT_RELEASE is the
 * shipped module. NODUS_LIGHT_TEST adds the scripted provider (a chain FILE
 * of nodus/tests/gen_light_chain.c served from the page's memory, with a tip,
 * "busy", "behind" and "other proposer priorities" set by nl_script) so that
 * the L2 rows of plan 12.1 can be produced in node without a network. The
 * test exports are inside #ifdef NODUS_LIGHT_TEST; the release build refuses
 * to compile with the test define (#error) and its objects are checked for
 * test symbols by the script. A test of this module says which build it ran.
 *
 * THE CLOCK. This file reads no clock. Every call that needs the time takes
 * the device's `now` (seconds, nanoseconds) from the page, which reads it in
 * ONE place (light.js).
 *
 * EXPORTS: all nl_*, listed at their definitions. The ones that may wait
 * (nl_sess_open, nl_test_node, nl_client_open, nl_try_clear, nl_step,
 * nl_probe_tip, nl_probe_block, nl_proof_verify, nl_refresh_list,
 * nl_node_addrs) are called with ccall { async: true }; no two calls run at
 * once on one instance.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef __EMSCRIPTEN__
#error "the light module is built with emcc only (scripts/build-nodus-light-wasm.sh)"
#endif
#if defined(NODUS_LIGHT_RELEASE) && defined(NODUS_LIGHT_TEST)
#error "NODUS_LIGHT_TEST must never be compiled into the shipped light module"
#endif
#if !defined(NODUS_LIGHT_RELEASE) && !defined(NODUS_LIGHT_TEST)
#error "define NODUS_LIGHT_RELEASE (shipped) or NODUS_LIGHT_TEST (node tests)"
#endif

#include <emscripten.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "nodus/nodus.h"
#include "client/nodus_light_provider.h"
#include "client/nodus_light_root.h"
#include "client/nodus_state_check.h"
#include "crypto/nodus_identity.h"
#include "storage/nodus_storage_assign.h"

#include "dnac/cmt_light_client.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_light_detector.h"
#include "dnac/cmt_light_provider.h"
#include "dnac/cmt_light_store.h"
#include "dnac/cmt_light_verifier.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_time.h"
#include "dnac/cmt_tmhash.h"

#include "crypto/utils/qgp_fingerprint.h"

/* ══ platform functions the shared C sources call ═══════════════════════
 * qgp_platform_<os>.c is not linked (as in nodus-send-wasm.c): the two
 * functions it would define are here. */

void qgp_secure_memzero(void *ptr, size_t len)
{
    volatile uint8_t *v = (volatile uint8_t *)ptr;

    if (ptr == NULL) return;
    while (len--) *v++ = 0;
}

int qgp_platform_random(uint8_t *buf, size_t len)
{
    if (!buf || len == 0) return -1;
    while (len > 0) {                 /* getentropy: at most 256 bytes */
        size_t n = len > 256 ? 256 : len;

        if (getentropy(buf, n) != 0) return -1;
        buf += n;
        len -= n;
    }
    return 0;
}

/* ══ results ═════════════════════════════════════════════════════════════
 * The codes the exports return. A function that can fail in more than one way
 * returns one of these (negative) or its own non-negative value. */

#define NL_R_OK          0
#define NL_R_ARG        (-1)   /* a wrong call (NULL, a range, a state)      */
#define NL_R_NO_ANSWER  (-2)   /* silence, a closed connection, a timeout    */
#define NL_R_BUSY       (-3)   /* the node's limit for strangers (RATE_LIMITED):
                                  not a bad node (plan 5.1)                  */
#define NL_R_FAULT      (-4)   /* a local fault (allocation, store write)    */
#define NL_R_BAD_NODE   (-5)   /* the node can be marked (5.2)               */
#define NL_R_PUBLIC     (-6)   /* the address is not a public IPv4 address   */
#define NL_R_KEY        (-7)   /* the node's key is not the pin              */
#define NL_R_NEWER_GEN  (-8)   /* the node names a newer rule-set generation:
                                  no mark (5.2)                              */
#define NL_R_BEHIND     (-9)   /* the node's tip is more than 30 behind      */
#define NL_R_TOO_OLD   (-10)   /* a starting block 48 h old or older         */
#define NL_R_AHEAD     (-11)   /* a block 10 s or more ahead of the clock    */
#define NL_R_NOT_ENOUGH (-12)  /* fewer than two nodes agree                 */
#define NL_R_LOCK_UNSAVED (-21) /* the client is locked and its attack record
                                  is NOT in the store: it is not freed        */
#define NL_R_ATTACK    (-22)   /* a header fetch for a proof found two signed
                                  histories (or the client is locked): the
                                  page does what it does for NL_S_ATTACK      */
#define NL_R_DIVERGE   (-23)   /* a header fetch ended on other proposer
                                  priorities: nl_res RES_PRIMARY / RES_WITNESS
                                  name the pair                               */
#define NL_R_OLDER_GEN (-24)   /* the node names a LOWER rule-set generation
                                  than this build knows: no mark, not "newer"  */

/* The codes of nl_step. */
#define NL_S_NO_CLIENT   (-1)
#define NL_S_SAME          0   /* nothing newer to verify                    */
#define NL_S_ADVANCED      1   /* a block was verified and saved             */
#define NL_S_BEHIND        2   /* a witness is behind: the wait is open, ask
                                  again for the SAME height after 30 s       */
#define NL_S_ATTACK        3   /* two histories found now: locked            */
#define NL_S_LOCKED        4   /* locked already                             */
#define NL_S_DIVERGE       5   /* proposer priorities differ                 */
#define NL_S_HELD_BACK     6   /* the primary stands still, another node is
                                  ahead                                      */
#define NL_S_NO_TIP        7   /* no session named a tip                     */
#define NL_S_EXPIRED       8   /* the trusted block is 48 h old or older     */
#define NL_S_CLOCK         9   /* a block is 10 s or more ahead: the device's
                                  clock is wrong                             */
#define NL_S_FAILED       10   /* another refusal: nl_res(RES_ERR...)         */
#define NL_S_FAULT        11   /* a local fault                              */
#define NL_S_NO_ANSWER    12   /* the providers did not answer               */
#define NL_S_STORE        13   /* a store write did not complete: nothing was
                                  saved, the module's copy is as it was       */

/* nl_res(k) */
#define RES_CODE         0
#define RES_ERR_CODE     1     /* CMT_LIGHT_CLIENT_ERR_*                      */
#define RES_ERR_REASON   2
#define RES_VERIFY_CODE  3
#define RES_PROVIDER_CODE 4
#define RES_PRIMARY      5     /* session index of the primary now, -1        */
#define RES_WITNESS      6     /* DIVERGE: the witness's session index, -1    */
#define RES_ALT          7     /* HELD_BACK: the session that is ahead        */
#define RES_ASKED        8     /* the height asked                            */
#define RES_TRUSTED      9     /* the trusted height now, -1                  */
#define RES_TIP          10    /* the primary's tip                           */
#define RES_ADVANCED     11
#define RES_LOCKED       12
#define RES_WAIT_OPEN    13
#define RES_TRUSTED_TIME 14    /* the trusted block's time, seconds           */
#define RES_NODE_TIP     15    /* nl_test_node: the node's tip                */
#define RES_NODE_GEN     16    /* nl_test_node: the node's generation         */
#define RES_BLOCK_TIME   17    /* nl_probe_block: the block's time, seconds   */
#define RES_PROOF_H      18    /* nl_proof_height                             */
#define RES_WHY          19    /* nodus_sc_why_t of the last check            */
#define RES_WITNESS_TOTAL 20   /* witnesses the object holds now              */
#define RES_RECORD_SAVED 21    /* 1 when the attack record of a locked client
                                  is in the store (an uncleared record of the
                                  module's copy); 0 when it is locked and the
                                  write did not complete                      */
#define RES_N            24

static double g_res[RES_N];

static void res_clear(void)
{
    for (int i = 0; i < RES_N; i++) g_res[i] = 0;
    g_res[RES_PRIMARY] = -1;
    g_res[RES_WITNESS] = -1;
    g_res[RES_ALT]     = -1;
    g_res[RES_TRUSTED] = -1;
}

/* nl_res(k): the field k of the last result (see RES_*); 0 for an unknown k. */
EMSCRIPTEN_KEEPALIVE double nl_res(int k)
{
    return (k >= 0 && k < RES_N) ? g_res[k] : 0;
}

/* ══ the page's side: the store writes ═══════════════════════════════════ */

#define ST_PUT_BLOCK     0   /* a = height, p/n = the encoded block        */
#define ST_DELETE_BLOCKS 1   /* p/n = n/8 little-endian doubles (heights)  */
#define ST_PUT_RECORD    2   /* a = seq, p/n = the encoded record          */
#define ST_CLEAR         3   /* a = the clear number (0 = none to write)   */

/* One write to the page's store (light-store.js). Resolves only when the
 * transaction is COMPLETE. The bytes are copied before the suspension, as
 * the page may touch the heap while it waits. 0 on success. */
EM_ASYNC_JS(int, nl_js_store, (int op, double a, const uint8_t *p, size_t n), {
  var S = Module.nlStore;
  if (!S) return -1;
  try {
    if (op === 0) await S.putBlock(a, HEAPU8.slice(p, p + n));
    else if (op === 1) await S.deleteBlocks(Array.from(new Float64Array(HEAPU8.slice(p, p + n).buffer)));
    else if (op === 2) await S.putRecord(a, HEAPU8.slice(p, p + n));
    else if (op === 3) await S.clearRecords(a);
    else return -2;
    return 0;
  } catch (e) {
    return -3;
  }
});

/* ══ the module's state ═════════════════════════════════════════════════ */

#define NL_MAX_SESS   12u
#define NL_IO_BYTES   512u
#define NL_CHAIN_MAX  64u                /* CMT_MAX_CHAIN_ID_LEN            */
#define NL_CHAIN_NET  32u                /* the id a network session carries */
#define NL_PIN_LEN    64u
#define NL_NODE_CONNECT_MS 4000          /* plan 5.1: 4 s to connect        */

static uint8_t g_io[NL_IO_BYTES];
static uint8_t g_chain[NL_CHAIN_MAX];
static size_t  g_chain_len;              /* 0 = not set                     */

/* options (nl_set_option) */
static uint64_t g_opt_pruning     = 8;        /* plan 6.3: kept blocks: 8   */
static uint64_t g_opt_verify      = 32;       /* nodus-light.c: the same caps */
static uint64_t g_opt_trace       = 64;
static uint64_t g_opt_cache       = 64;
static uint64_t g_opt_backwards   = 1024;
static int64_t  g_opt_period_ns   = (int64_t)48 * 3600 * 1000000000LL;  /* K25-2 */
static int64_t  g_opt_ahead_ns    = (int64_t)10 * 1000000000LL;  /* verifier.go:170-180 */

static nodus_identity_t *g_id;                /* the throw-away session key */

#ifdef NODUS_LIGHT_TEST
static bool g_allow_local;                    /* loopback sessions (tests)  */
#endif

/* ── the rows of the page's store, as the module's copy ───────────────── */

typedef struct { int64_t h; uint8_t *bz; size_t n; } nl_row_t;
typedef struct { uint64_t seq; bool cleared; uint8_t *bz; size_t n; } nl_rec_t;

static nl_row_t *g_rows;
static size_t    g_nrows, g_rows_cap;
static nl_rec_t *g_recs;
static size_t    g_nrecs, g_recs_cap;
static double    g_clear_pending;             /* written with the next clear */
static uint64_t  g_store_writes;
static bool      g_store_fault;               /* a write failed since the flag was
                                                 last cleared (a step, a build) */
static bool      g_readonly;                  /* a tab without the Web Lock: it
                                                 reads the store, verifies and
                                                 writes nothing (plan 6.3) —
                                                 st_durable refuses, whatever
                                                 the library asks            */

static size_t row_find(int64_t h)             /* index of the first row >= h */
{
    size_t lo = 0, hi = g_nrows;

    while (lo < hi) {
        size_t mid = (lo + hi) / 2;

        if (g_rows[mid].h < h) lo = mid + 1; else hi = mid;
    }
    return lo;
}

/* One durable write; the copy is changed by the caller only on CMT_OK. */
static int st_durable(int op, double a, const void *p, size_t n)
{
    if (g_readonly) return CMT_FAULT;      /* never a write from a tab without the lock */
    g_store_writes++;
    if (nl_js_store(op, a, (const uint8_t *)p, n) != 0) {
        g_store_fault = true;              /* the caller tells it from another fault */
        return CMT_FAULT;
    }
    return CMT_OK;
}

static int rows_reserve(void)
{
    if (g_nrows < g_rows_cap) return CMT_OK;
    {
        size_t    cap = g_rows_cap ? g_rows_cap * 2 : 16;
        nl_row_t *r = realloc(g_rows, cap * sizeof(*r));

        if (r == NULL) return CMT_FAULT;
        g_rows = r;
        g_rows_cap = cap;
    }
    return CMT_OK;
}

static int recs_reserve(void)
{
    if (g_nrecs < g_recs_cap) return CMT_OK;
    {
        size_t    cap = g_recs_cap ? g_recs_cap * 2 : 4;
        nl_rec_t *r = realloc(g_recs, cap * sizeof(*r));

        if (r == NULL) return CMT_FAULT;
        g_recs = r;
        g_recs_cap = cap;
    }
    return CMT_OK;
}

static int st_save(void *ctx, const cmt_light_block_t *lb)
{
    uint8_t *bz = NULL;
    size_t   n = 0, i;
    int64_t  h;
    int      rc;

    (void)ctx;
    if (lb == NULL || lb->signed_header == NULL ||
        lb->signed_header->header == NULL) return CMT_FAULT;
    h = lb->signed_header->header->height;
    if (h <= 0) return CMT_FAULT;
    rc = cmt_light_block_encode(lb, &bz, &n);
    if (rc != CMT_OK) return rc;
    if (rows_reserve() != CMT_OK) { free(bz); return CMT_FAULT; }
    /* durable FIRST: the copy must never be ahead of the disk */
    rc = st_durable(ST_PUT_BLOCK, (double)h, bz, n);
    if (rc != CMT_OK) { free(bz); return rc; }
    i = row_find(h);
    if (i < g_nrows && g_rows[i].h == h) {
        free(g_rows[i].bz);
    } else {
        memmove(&g_rows[i + 1], &g_rows[i], (g_nrows - i) * sizeof(*g_rows));
        g_nrows++;
    }
    g_rows[i].h  = h;
    g_rows[i].bz = bz;
    g_rows[i].n  = n;
    return CMT_OK;
}

static int st_delete(void *ctx, int64_t h)
{
    double d = (double)h;
    size_t i;
    int    rc;

    (void)ctx;
    if (h <= 0) return CMT_FAULT;
    rc = st_durable(ST_DELETE_BLOCKS, 0, &d, sizeof(d));
    if (rc != CMT_OK) return rc;
    i = row_find(h);
    if (i < g_nrows && g_rows[i].h == h) {
        free(g_rows[i].bz);
        memmove(&g_rows[i], &g_rows[i + 1],
                (g_nrows - i - 1) * sizeof(*g_rows));
        g_nrows--;
    }
    return CMT_OK;
}

static int st_read(size_t i, cmt_light_block_buf_t *out, bool *found)
{
    int rc = cmt_light_block_decode(g_rows[i].bz, g_rows[i].n,
                                    CMT_BLOCK_PROTOCOL, out);

    if (rc != CMT_OK) { *found = false; return rc; }
    *found = true;
    return CMT_OK;
}

static int st_light_block(void *ctx, int64_t h, cmt_light_block_buf_t *out,
                          bool *found)
{
    size_t i;

    (void)ctx;
    *found = false;
    if (h <= 0 || out == NULL) return CMT_FAULT;
    (void)cmt_light_block_buf_reset(out);
    i = row_find(h);
    if (i >= g_nrows || g_rows[i].h != h) return CMT_OK;
    return st_read(i, out, found);
}

static int st_last(void *ctx, int64_t *out)
{
    (void)ctx;
    *out = g_nrows ? g_rows[g_nrows - 1].h : -1;
    return CMT_OK;
}

static int st_first(void *ctx, int64_t *out)
{
    (void)ctx;
    *out = g_nrows ? g_rows[0].h : -1;
    return CMT_OK;
}

static int st_before(void *ctx, int64_t h, cmt_light_block_buf_t *out,
                     bool *found)
{
    size_t i;

    (void)ctx;
    *found = false;
    if (h <= 0 || out == NULL) return CMT_FAULT;
    (void)cmt_light_block_buf_reset(out);
    i = row_find(h);                       /* first row >= h */
    if (i == 0) return CMT_OK;
    return st_read(i - 1, out, found);
}

static int st_prune(void *ctx, uint64_t size)
{
    double *gone;
    size_t  drop, k;
    int     rc;

    (void)ctx;
    if (g_nrows <= size) return CMT_OK;
    drop = g_nrows - (size_t)size;
    gone = malloc(drop * sizeof(*gone));
    if (gone == NULL) return CMT_FAULT;
    for (k = 0; k < drop; k++) gone[k] = (double)g_rows[k].h;
    rc = st_durable(ST_DELETE_BLOCKS, 0, gone, drop * sizeof(*gone));
    free(gone);
    if (rc != CMT_OK) return rc;
    for (k = 0; k < drop; k++) free(g_rows[k].bz);
    memmove(&g_rows[0], &g_rows[drop], (g_nrows - drop) * sizeof(*g_rows));
    g_nrows -= drop;
    return CMT_OK;
}

static int st_size(void *ctx, uint64_t *out)
{
    (void)ctx;
    *out = g_nrows;
    return CMT_OK;
}

static int st_save_record(void *ctx, const uint8_t *bz, size_t len,
                          uint64_t *seq)
{
    uint64_t next = 1;
    uint8_t *copy;
    int      rc;

    (void)ctx;
    if (bz == NULL || len == 0 || seq == NULL) return CMT_REJECT;
    for (size_t i = 0; i < g_nrecs; i++) {
        if (!g_recs[i].cleared && g_recs[i].n == len &&
            memcmp(g_recs[i].bz, bz, len) == 0) {
            *seq = g_recs[i].seq;          /* idempotent while not cleared */
            return CMT_OK;
        }
        if (g_recs[i].seq >= next) next = g_recs[i].seq + 1;
    }
    if (recs_reserve() != CMT_OK) return CMT_FAULT;
    copy = malloc(len);
    if (copy == NULL) return CMT_FAULT;
    memcpy(copy, bz, len);
    /* The lock is money-relevant: the record counts as saved only after the
     * page's transaction is complete (the library retries a record that is
     * not durable, cmt_light_client.h D20). */
    rc = st_durable(ST_PUT_RECORD, (double)next, copy, len);
    if (rc != CMT_OK) { free(copy); return rc; }
    g_recs[g_nrecs].seq     = next;
    g_recs[g_nrecs].cleared = false;
    g_recs[g_nrecs].bz      = copy;
    g_recs[g_nrecs].n       = len;
    g_nrecs++;
    *seq = next;
    return CMT_OK;
}

static int st_records(void *ctx, uint64_t *total, uint64_t *uncleared)
{
    (void)ctx;
    *total = g_nrecs;
    *uncleared = 0;
    for (size_t i = 0; i < g_nrecs; i++) {
        if (!g_recs[i].cleared) (*uncleared)++;
    }
    return CMT_OK;
}

/* The clear: the records AND the clear number in ONE page transaction
 * (plan 4.4 "one write"), then the copy. */
static int st_clear_records(void *ctx)
{
    int rc;

    (void)ctx;
    rc = st_durable(ST_CLEAR, g_clear_pending, NULL, 0);
    if (rc != CMT_OK) return rc;
    for (size_t i = 0; i < g_nrecs; i++) g_recs[i].cleared = true;
    return CMT_OK;
}

static int st_record(void *ctx, uint64_t seq, uint8_t **out, size_t *len,
                     bool *cleared, bool *found)
{
    (void)ctx;
    *out = NULL;
    *found = false;
    for (size_t i = 0; i < g_nrecs; i++) {
        if (g_recs[i].seq == seq) {
            *out = malloc(g_recs[i].n);
            if (*out == NULL) return CMT_FAULT;
            memcpy(*out, g_recs[i].bz, g_recs[i].n);
            *len = g_recs[i].n;
            *cleared = g_recs[i].cleared;
            *found = true;
            break;
        }
    }
    return CMT_OK;
}

static cmt_light_store_t store_table(void)
{
    cmt_light_store_t t;

    memset(&t, 0, sizeof(t));
    t.save_light_block         = st_save;
    t.delete_light_block       = st_delete;
    t.light_block              = st_light_block;
    t.last_light_block_height  = st_last;
    t.first_light_block_height = st_first;
    t.light_block_before       = st_before;
    t.prune                    = st_prune;
    t.size                     = st_size;
    t.save_attack_record       = st_save_record;
    t.attack_records           = st_records;
    t.clear_attack_records     = st_clear_records;
    t.attack_record            = st_record;
    return t;
}

static void store_clear(void)
{
    for (size_t i = 0; i < g_nrows; i++) free(g_rows[i].bz);
    for (size_t i = 0; i < g_nrecs; i++) free(g_recs[i].bz);
    free(g_rows);
    free(g_recs);
    g_rows = NULL; g_nrows = g_rows_cap = 0;
    g_recs = NULL; g_nrecs = g_recs_cap = 0;
}

/* nl_store_begin: forget the module's copy; the page loads the rows it holds
 * with nl_store_block / nl_store_record (the page's rows are the truth). */
EMSCRIPTEN_KEEPALIVE int nl_store_begin(void)
{
    store_clear();
    return 0;
}

/* nl_store_block(height, bytes, len): one stored block as the page holds it
 * (the bytes cmt_light_block_encode wrote). Heights come in ascending order.
 * The bytes are copied. 0, or NL_R_ARG / NL_R_FAULT. */
EMSCRIPTEN_KEEPALIVE int nl_store_block(double height, const uint8_t *p,
                                        size_t n)
{
    int64_t h = (int64_t)height;
    size_t  i;

    if (p == NULL || n == 0 || h <= 0 || height != (double)h) return NL_R_ARG;
    if (g_nrows && g_rows[g_nrows - 1].h >= h) return NL_R_ARG;
    if (rows_reserve() != CMT_OK) return NL_R_FAULT;
    i = g_nrows;
    g_rows[i].bz = malloc(n);
    if (g_rows[i].bz == NULL) return NL_R_FAULT;
    memcpy(g_rows[i].bz, p, n);
    g_rows[i].h = h;
    g_rows[i].n = n;
    g_nrows++;
    return 0;
}

/* nl_store_record(seq, cleared, bytes, len): one attack record as the page
 * holds it. 0, or NL_R_ARG / NL_R_FAULT. */
EMSCRIPTEN_KEEPALIVE int nl_store_record(double seq, int cleared,
                                         const uint8_t *p, size_t n)
{
    uint64_t s = (uint64_t)seq;

    if (p == NULL || n == 0 || seq < 1 || seq != (double)s) return NL_R_ARG;
    if (recs_reserve() != CMT_OK) return NL_R_FAULT;
    g_recs[g_nrecs].bz = malloc(n);
    if (g_recs[g_nrecs].bz == NULL) return NL_R_FAULT;
    memcpy(g_recs[g_nrecs].bz, p, n);
    g_recs[g_nrecs].seq     = s;
    g_recs[g_nrecs].cleared = cleared != 0;
    g_recs[g_nrecs].n       = n;
    g_nrecs++;
    return 0;
}

/* nl_store_info(k): 0 the number of stored blocks, 1 the newest stored
 * height (-1 none), 2 attack records, 3 uncleared attack records, 4 store
 * writes made since the module started. */
EMSCRIPTEN_KEEPALIVE double nl_store_info(int k)
{
    uint64_t total, unc;

    switch (k) {
    case 0: return (double)g_nrows;
    case 1: return g_nrows ? (double)g_rows[g_nrows - 1].h : -1;
    case 2: (void)st_records(NULL, &total, &unc); return (double)total;
    case 3: (void)st_records(NULL, &total, &unc); return (double)unc;
    case 4: return (double)g_store_writes;
    default: return -1;
    }
}

/* ══ the public IPv4 rule ════════════════════════════════════════════════
 * A node's "routable" field of the reference (netaddress.go:253-259) does not
 * exclude 100.64/10, multicast and the other special ranges, so the module
 * refuses an address that is not a public IPv4 address BEFORE it dials
 * (plan 7.1, 5.1). The refused ranges are those of the IANA IPv4 special-
 * purpose registry that are not globally reachable: 0/8, 10/8, 100.64/10,
 * 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24, 192.168/16, 198.18/15,
 * 198.51.100/24, 203.0.113/24, 224/4 (multicast) and 240/4 (reserved, with the
 * broadcast address). The list is ours; the reference's is narrower. The
 * text must be a canonical dotted quad (no leading zeros, no spaces). */

static bool parse_ipv4(const char *s, uint8_t a[4])
{
    int n = 0;

    if (s == NULL) return false;
    for (;;) {
        unsigned v = 0, digits = 0;

        if (n == 4) return false;
        while (*s >= '0' && *s <= '9') {
            v = v * 10u + (unsigned)(*s - '0');
            digits++;
            if (digits > 3 || v > 255u) return false;
            s++;
        }
        if (digits == 0) return false;
        if (digits > 1 && s[-(int)digits] == '0') return false;
        a[n++] = (uint8_t)v;
        if (*s == '.') { s++; continue; }
        break;
    }
    return n == 4 && *s == '\0';
}

static bool public_ipv4(const uint8_t a[4])
{
    if (a[0] == 0 || a[0] == 10 || a[0] == 127) return false;
    if (a[0] >= 224) return false;                        /* 224/4, 240/4   */
    if (a[0] == 100 && a[1] >= 64 && a[1] <= 127) return false;
    if (a[0] == 169 && a[1] == 254) return false;
    if (a[0] == 172 && a[1] >= 16 && a[1] <= 31) return false;
    if (a[0] == 192 && a[1] == 0 && a[2] == 0) return false;
    if (a[0] == 192 && a[1] == 0 && a[2] == 2) return false;
    if (a[0] == 192 && a[1] == 168) return false;
    if (a[0] == 198 && (a[1] == 18 || a[1] == 19)) return false;
    if (a[0] == 198 && a[1] == 51 && a[2] == 100) return false;
    if (a[0] == 203 && a[1] == 0 && a[2] == 113) return false;
    return true;
}

/* ══ sessions and providers ══════════════════════════════════════════════ */

#define NL_KIND_NET   1
#define NL_KIND_TEST  2

typedef struct {
    bool                   used;
    int                    kind;
    bool                   entry;          /* one of the nodes written into the
                                              program (plan 4.3)             */
    char                   host[64];
    int                    port;
    nodus_key_t            pin;            /* the one key accepted here      */
    nodus_client_t        *client;
    int                    state;          /* 0 closed, 1 initialised, 2 open */
    nodus_light_provider_t lp;             /* the pinned provider (D4 memory) */
    cmt_light_provider_t   net_table;      /* its rows                       */
    uint64_t               n_fetch;        /* light-block requests made      */
#ifdef NODUS_LIGHT_TEST
    int64_t                t_tip;          /* nl_script 0                    */
    bool                   t_busy;         /* 1: every request is "busy"     */
    bool                   t_refuse;       /* 2: the session cannot be opened */
    int64_t                t_behind;       /* 3: the newest block it serves  */
    bool                   t_prio;         /* 4: other proposer priorities   */
    int                    t_gen;          /* 5: the rule-set generation     */
#endif
} nl_sess_t;

static nl_sess_t g_sess[NL_MAX_SESS];
static size_t    g_nsess;

static void perr_set(cmt_light_provider_error_t *err, int code, int reason)
{
    if (err != NULL) { err->code = code; err->reason = reason; }
}

#ifdef NODUS_LIGHT_TEST
/* The scripted provider's blocks: the page's chain FILE of that session
 * (Module.nlFiles[session index], else Module.nlFile; the layout of
 * nodus/tests/gen_light_chain.c). A file per session lets two nodes hold two
 * histories of one chain (gen_light_chain --fork-out). One block's bytes are
 * copied in per request, as a session's reply frame would be. */
EM_JS(int, nl_file_len_js, (int sess, double height), {
  var f = (Module.nlFiles && Module.nlFiles[sess]) || Module.nlFile;
  if (!f || height < 1) return -1;
  var dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
  if (height > dv.getUint32(16, true)) return -1;
  return dv.getUint32(256 + (height - 1) * 16 + 8, true);
});

EM_JS(int, nl_file_copy_js, (int sess, double height, uint8_t *dst, int cap), {
  var f = (Module.nlFiles && Module.nlFiles[sess]) || Module.nlFile;
  if (!f || height < 1) return -1;
  var dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
  if (height > dv.getUint32(16, true)) return -1;
  var e = 256 + (height - 1) * 16;
  var off = dv.getUint32(e, true) + dv.getUint32(e + 4, true) * 4294967296;
  var len = dv.getUint32(e + 8, true);
  if (len > cap) return -2;
  HEAPU8.set(f.subarray(off, off + len), dst);
  return len;
});

static int test_light_block(nl_sess_t *s, int64_t height,
                            cmt_light_block_buf_t *out,
                            cmt_light_provider_error_t *err)
{
    int64_t  cap = s->t_behind > 0 ? s->t_behind : s->t_tip;
    uint8_t *buf;
    int      len, rc;

    perr_set(err, CMT_LIGHT_PROVIDER_ERR_NONE, CMT_OK);
    if (out == NULL || height < 0) return CMT_FAULT;
    (void)cmt_light_block_buf_reset(out);
    s->n_fetch++;
    if (s->t_busy || s->state != 2) {
        perr_set(err, CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE, CMT_OK);
        return CMT_REJECT;
    }
    if (height == 0) height = cap;
    if (height > cap) {
        perr_set(err, CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH, CMT_OK);
        return CMT_REJECT;
    }
    len = nl_file_len_js((int)(s - g_sess), (double)height);
    if (len < 0) {
        perr_set(err, CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND, CMT_OK);
        return CMT_REJECT;
    }
    buf = malloc((size_t)len);
    if (buf == NULL) return CMT_FAULT;
    if (nl_file_copy_js((int)(s - g_sess), (double)height, buf, len) != len) {
        free(buf);
        return CMT_FAULT;
    }
    rc = cmt_light_block_decode(buf, (size_t)len, CMT_BLOCK_PROTOCOL, out);
    free(buf);
    if (rc != CMT_OK) {
        perr_set(err, CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK, rc);
        return CMT_REJECT;
    }
    if (s->t_prio && out->lb.validator_set != NULL &&
        out->lb.validator_set->validators_len > 0) {
        /* another proposer priority: not in the block's hash, so the block
         * verifies, and the detector's comparison must refuse (D8) */
        out->lb.validator_set->validators[0].proposer_priority += 1;
    }
    return CMT_OK;
}
#endif

static int w_chain_id(void *ctx, const uint8_t **out, size_t *out_len)
{
    (void)ctx;
    if (out == NULL || out_len == NULL) return CMT_FAULT;
    *out     = g_chain;
    *out_len = g_chain_len;
    return CMT_OK;
}

static int w_light_block(void *ctx, int64_t height, cmt_light_block_buf_t *out,
                         cmt_light_provider_error_t *err)
{
    nl_sess_t *s = ctx;

    if (s == NULL || out == NULL) return CMT_FAULT;
#ifdef NODUS_LIGHT_TEST
    if (s->kind == NL_KIND_TEST) return test_light_block(s, height, out, err);
#endif
    s->n_fetch++;
    if (s->state != 2 || s->net_table.light_block == NULL) {
        /* a closed session answers nothing: the benign class, as the
         * provider maps a client that is not ready (Z-45) */
        (void)cmt_light_block_buf_reset(out);
        perr_set(err, CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE, CMT_OK);
        return CMT_REJECT;
    }
    return s->net_table.light_block(s->net_table.ctx, height, out, err);
}

static int w_report(void *ctx, const cmt_pb_evidence_t *ev)
{
    nl_sess_t *s = ctx;

    if (s == NULL) return CMT_FAULT;
    if (s->kind != NL_KIND_NET || s->state != 2 ||
        s->net_table.report_evidence == NULL) return CMT_OK;
    return s->net_table.report_evidence(s->net_table.ctx, ev);
}

static int w_record(void *ctx, const cmt_pb_evidence_t *ev)
{
    nl_sess_t *s = ctx;

    if (s == NULL) return CMT_FAULT;
    if (s->kind != NL_KIND_NET || s->net_table.record_evidence == NULL)
        return CMT_OK;
    return s->net_table.record_evidence(s->net_table.ctx, ev);
}

static int w_send(void *ctx, const cmt_pb_evidence_t *ev, bool *settled)
{
    nl_sess_t *s = ctx;

    if (s == NULL || settled == NULL) return CMT_FAULT;
    *settled = false;
    if (s->kind != NL_KIND_NET || s->state != 2 ||
        s->net_table.send_evidence == NULL) return CMT_OK;
    return s->net_table.send_evidence(s->net_table.ctx, ev, settled);
}

static cmt_light_provider_t sess_table(nl_sess_t *s)
{
    cmt_light_provider_t t;

    memset(&t, 0, sizeof(t));
    t.ctx             = s;
    t.chain_id        = w_chain_id;
    t.light_block     = w_light_block;
    t.report_evidence = w_report;
    t.record_evidence = w_record;
    t.send_evidence   = w_send;
    return t;
}

static int sess_client_init(nl_sess_t *s)
{
    nodus_client_config_t cfg;

    memset(s->client, 0, sizeof(*s->client));
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.servers[0].ip, sizeof(cfg.servers[0].ip), "%s", s->host);
    cfg.servers[0].port        = (uint16_t)s->port;
    cfg.server_count           = 1;
    cfg.auto_reconnect         = false;      /* the page decides when to dial */
    cfg.connect_timeout_ms     = NL_NODE_CONNECT_MS;
    cfg.server_pins            = &s->pin;    /* ONE key for this address      */
    memcpy(cfg.chain_id, g_chain, sizeof(cfg.chain_id));
    cfg.has_chain_id           = true;
    if (!nodus_light_provider_config_pinned(&cfg)) return -1;
    return nodus_client_init(s->client, &cfg, g_id) == 0 ? 0 : -1;
}

/* Close a session; the object (client memory, provider) stays, so a light
 * client that holds its table is not left with a dangling pointer. */
static void sess_close(nl_sess_t *s)
{
    if (s == NULL || !s->used) return;
    if (s->kind == NL_KIND_NET && s->state >= 1 && s->client != NULL) {
        nodus_client_close(s->client);
        nodus_light_provider_release(&s->lp);       /* D4: only within one start */
    }
    s->state = 0;
}

static nl_sess_t *sess_at(int i)
{
    if (i < 0 || (size_t)i >= g_nsess || !g_sess[i].used) return NULL;
    return &g_sess[i];
}

/* Open a session: client, connect, and the check that the key that answered
 * IS the pin (the handshake already refuses another; this is the read-back). */
static int sess_open(nl_sess_t *s)
{
    nodus_key_t fp;

    if (s->state == 2) return NL_R_OK;
#ifdef NODUS_LIGHT_TEST
    if (s->kind == NL_KIND_TEST) {
        if (s->t_refuse) return NL_R_NO_ANSWER;
        s->state = 2;
        return NL_R_OK;
    }
#endif
    if (s->state == 0 && sess_client_init(s) != 0) return NL_R_FAULT;
    s->state = 1;
    if (nodus_client_connect(s->client) != 0) {
        /* another key answered at this address, or nothing did */
        const int rc = nodus_client_key_refused(s->client) ? NL_R_KEY : NL_R_NO_ANSWER;
        sess_close(s);
        return rc;
    }
    if (nodus_client_server_fp(s->client, &fp) != 0 ||
        memcmp(fp.bytes, s->pin.bytes, sizeof(fp.bytes)) != 0) {
        sess_close(s);
        return NL_R_KEY;
    }
    s->state = 2;
    return NL_R_OK;
}

/* The node's newest height: dnac_supply "tip" (plan 5.1, D9: it costs no
 * light block). */
static int sess_tip(nl_sess_t *s, uint64_t *tip)
{
    bool has = false;
    int  rc;

    *tip = 0;
#ifdef NODUS_LIGHT_TEST
    if (s->kind == NL_KIND_TEST) {
        if (s->state != 2 || s->t_busy) return s->t_busy ? NL_R_BUSY : NL_R_NO_ANSWER;
        *tip = (uint64_t)(s->t_behind > 0 ? s->t_behind : s->t_tip);
        return NL_R_OK;
    }
#endif
    if (s->state != 2) return NL_R_NO_ANSWER;
    rc = nodus_client_dnac_supply_tip(s->client, &has, tip);
    if (rc == NODUS_ERR_RATE_LIMITED) return NL_R_BUSY;
    if (rc != 0 || !has || *tip == 0) return NL_R_NO_ANSWER;
    return NL_R_OK;
}

/* The node's rule-set generation (its word, plan 5.2). 0 = it did not say. */
static int sess_generation(nl_sess_t *s, int *gen)
{
    nodus_dnac_ruleset_info_t ri;
    int rc;

    *gen = 0;
#ifdef NODUS_LIGHT_TEST
    if (s->kind == NL_KIND_TEST) { *gen = s->t_gen; return NL_R_OK; }
#endif
    if (s->state != 2) return NL_R_NO_ANSWER;
    memset(&ri, 0, sizeof(ri));
    rc = nodus_client_dnac_ruleset_info(s->client, &ri);
    if (rc == NODUS_ERR_RATE_LIMITED) return NL_R_BUSY;
    if (rc != 0) return NL_R_NO_ANSWER;
    *gen = (int)ri.generation;
    return NL_R_OK;
}

static int sess_by_id(const uint8_t *id, size_t len)
{
    if (id == NULL || len != NL_PIN_LEN) return -1;
    for (size_t i = 0; i < g_nsess; i++) {
        if (g_sess[i].used && memcmp(g_sess[i].pin.bytes, id, NL_PIN_LEN) == 0)
            return (int)i;
    }
    return -1;
}

/* ── the session exports ──────────────────────────────────────────────── */

/* The page's scratch buffer: chain id, the root hash, small answers.
 * NL_IO_BYTES bytes. Layout of each call is at that call. */
EMSCRIPTEN_KEEPALIVE uint8_t *nl_io(void) { return g_io; }

/* nl_set_chain(ptr, len): the chain id, 1..64 bytes (a network session needs
 * exactly 32, nl_add_session checks). Once, before any session; the same id
 * again is accepted, another one is refused. */
EMSCRIPTEN_KEEPALIVE int nl_set_chain(const uint8_t *id, int len)
{
    if (id == NULL || len < 1 || (size_t)len > NL_CHAIN_MAX) return NL_R_ARG;
    if (g_chain_len != 0 && ((size_t)len != g_chain_len ||
                             memcmp(g_chain, id, g_chain_len) != 0))
        return NL_R_ARG;
    memcpy(g_chain, id, (size_t)len);
    g_chain_len = (size_t)len;
    return 0;
}

/* nl_set_option(id, value): 1 kept blocks (pruning size), 2 verify steps cap,
 * 4 trace cap, 5 skipping cache cap, 6 backwards cap, 8 trusting period in
 * seconds, 9 the "ahead of the clock" limit in seconds. -1 for a value out of
 * range or an unknown id. Before nl_client_open. */
EMSCRIPTEN_KEEPALIVE int nl_set_option(int id, double value)
{
    if (!(value >= 0)) return -1;
    switch (id) {
    case 1: g_opt_pruning   = (uint64_t)value; return value >= 2 ? 0 : -1;
    case 2: g_opt_verify    = (uint64_t)value; return value >= 1 ? 0 : -1;
    case 4: g_opt_trace     = (uint64_t)value; return value >= 1 ? 0 : -1;
    case 5: g_opt_cache     = (uint64_t)value; return value >= 1 ? 0 : -1;
    case 6: g_opt_backwards = (uint64_t)value; return value >= 1 ? 0 : -1;
    case 8: g_opt_period_ns = (int64_t)value * 1000000000LL;
            return value >= 1 ? 0 : -1;
    case 9: g_opt_ahead_ns  = (int64_t)value * 1000000000LL;
            return value >= 1 ? 0 : -1;
    default: return -1;
    }
}

static int identity_make(void)
{
    if (g_id != NULL) return 0;
    g_id = calloc(1, sizeof(*g_id));
    if (g_id == NULL) return -1;
    if (nodus_identity_generate(g_id) != 0) {     /* throw-away, in here */
        free(g_id);
        g_id = NULL;
        return -1;
    }
    return 0;
}

/* nl_add_session(host, port, pin, entry): a session provider. `host` is a
 * NUL-terminated dotted IPv4 address that must be PUBLIC (NL_R_PUBLIC
 * otherwise); `pin` the 64-byte SHA3-512 of the node's ML-DSA-87 key — the
 * ONE key accepted at this address; `entry` 1 for a node written into the
 * program. Nothing connects here. Returns the index, or NL_R_ARG / NL_R_PUBLIC
 * / NL_R_FAULT. */
EMSCRIPTEN_KEEPALIVE int nl_add_session(const char *host, int port,
                                        const uint8_t *pin, int entry)
{
    nl_sess_t *s;
    uint8_t    a[4];

    if (g_chain_len != NL_CHAIN_NET || host == NULL || pin == NULL || port < 1 ||
        port > 65535 || g_nsess >= NL_MAX_SESS) return NL_R_ARG;
    if (!parse_ipv4(host, a)) return NL_R_ARG;
    if (!public_ipv4(a)
#ifdef NODUS_LIGHT_TEST
        && !(g_allow_local && a[0] == 127)
#endif
        ) return NL_R_PUBLIC;
    if (strlen(host) >= sizeof(s->host)) return NL_R_ARG;
    for (size_t i = 0; i < g_nsess; i++) {            /* one pin, one session */
        if (g_sess[i].used && memcmp(g_sess[i].pin.bytes, pin, NL_PIN_LEN) == 0)
            return NL_R_ARG;
    }
    if (identity_make() != 0) return NL_R_FAULT;
    s = &g_sess[g_nsess];
    memset(s, 0, sizeof(*s));
    s->kind  = NL_KIND_NET;
    s->entry = entry != 0;
    snprintf(s->host, sizeof(s->host), "%s", host);
    s->port = port;
    memcpy(s->pin.bytes, pin, NL_PIN_LEN);
    s->client = calloc(1, sizeof(*s->client));
    if (s->client == NULL) return NL_R_FAULT;
    if (sess_client_init(s) != 0) { free(s->client); s->client = NULL; return NL_R_FAULT; }
    if (nodus_light_provider_init(&s->lp, s->client, g_chain, g_chain_len,
                                  CMT_BLOCK_PROTOCOL, &s->net_table) != CMT_OK) {
        nodus_client_close(s->client);
        free(s->client);
        s->client = NULL;
        return NL_R_FAULT;
    }
    (void)nodus_light_provider_set_memory(&s->lp, true);          /* D4 */
    s->state = 1;
    s->used  = true;
    g_nsess++;
    return (int)(s - g_sess);
}

/* nl_sess_open(i) (ASYNC): connect session i. 0, NL_R_NO_ANSWER, NL_R_KEY,
 * NL_R_ARG. A node's limit shows at the first request, not here. */
EMSCRIPTEN_KEEPALIVE int nl_sess_open(int i)
{
    nl_sess_t *s = sess_at(i);

    return s == NULL ? NL_R_ARG : sess_open(s);
}

/* nl_sess_close(i): close session i (the object stays; nl_sess_open opens it
 * again). */
EMSCRIPTEN_KEEPALIVE int nl_sess_close(int i)
{
    nl_sess_t *s = sess_at(i);

    if (s == NULL) return NL_R_ARG;
    sess_close(s);
    return 0;
}

/* nl_sess_close_all: close every session. The light client object, if any,
 * is not touched: it may hold a witness's wait (plan 5.1). */
EMSCRIPTEN_KEEPALIVE void nl_sess_close_all(void)
{
    for (size_t i = 0; i < g_nsess; i++) sess_close(&g_sess[i]);
}

/* nl_sess_info(i, k): 0 state (0 closed, 1 initialised, 2 open; -1 no such
 * session), 1 entry (0/1), 2 light-block requests made, 3 the D4 memory hits. */
EMSCRIPTEN_KEEPALIVE double nl_sess_info(int i, int k)
{
    nl_sess_t *s = sess_at(i);

    if (s == NULL) return -1;
    switch (k) {
    case 0: return s->state;
    case 1: return s->entry ? 1 : 0;
    case 2: return (double)s->n_fetch;
    case 3: return (double)s->lp.mem_hits;
    default: return -1;
    }
}

/* nl_sess_count: the sessions added. */
EMSCRIPTEN_KEEPALIVE int nl_sess_count(void) { return (int)g_nsess; }

/* nl_sess_fp(i, out64): the key hash of the node session i is connected to
 * NOW (never one connected earlier). 0, NL_R_NO_ANSWER when not open. */
EMSCRIPTEN_KEEPALIVE int nl_sess_fp(int i, uint8_t *out)
{
    nl_sess_t  *s = sess_at(i);
    nodus_key_t fp;

    if (s == NULL || out == NULL) return NL_R_ARG;
    if (s->state != 2) return NL_R_NO_ANSWER;
#ifdef NODUS_LIGHT_TEST
    if (s->kind == NL_KIND_TEST) { memcpy(out, s->pin.bytes, NL_PIN_LEN); return 0; }
#endif
    if (nodus_client_server_fp(s->client, &fp) != 0) return NL_R_NO_ANSWER;
    memcpy(out, fp.bytes, NL_PIN_LEN);
    return 0;
}

/* nl_test_node(i, verified_height) (ASYNC): the one test of an untested node
 * (plan 5.1 "Trying"): it connects with the right key (the pin) on the right
 * chain (the handshake carries the chain id), its tip is not more than 30
 * blocks behind `verified_height`, and it names no newer rule-set generation.
 * 0 = good (nl_res RES_NODE_TIP, RES_NODE_GEN); NL_R_NO_ANSWER; NL_R_BUSY (a
 * limit, no mark); NL_R_KEY; NL_R_NEWER_GEN (no mark); NL_R_BEHIND. The
 * session stays open; the caller closes it. */
EMSCRIPTEN_KEEPALIVE int nl_test_node(int i, double verified_height)
{
    nl_sess_t *s = sess_at(i);
    uint64_t   tip = 0;
    int        rc, gen = 0;

    res_clear();
    if (s == NULL || !(verified_height >= 0)) return NL_R_ARG;
    rc = sess_open(s);
    if (rc != NL_R_OK) return rc;
    rc = sess_generation(s, &gen);
    if (rc != NL_R_OK) return rc;
    g_res[RES_NODE_GEN] = gen;
    if (gen > NODUS_SA_RULESET_GEN) return NL_R_NEWER_GEN;
    if (gen < NODUS_SA_RULESET_GEN) return NL_R_OLDER_GEN;      /* an older node: no mark */
    rc = sess_tip(s, &tip);
    if (rc != NL_R_OK) return rc;
    g_res[RES_NODE_TIP] = (double)tip;
    if (verified_height > (double)tip && verified_height - (double)tip >
        (double)NODUS_SC_MAX_AGE_BLOCKS) return NL_R_BEHIND;
    return NL_R_OK;
}

/* ══ the root, the client, the step ══════════════════════════════════════ */

#define NL_R_WAIT_OPEN  (-13)  /* a witness's wait is open: nothing is rebuilt */
#define NL_R_DISAGREE   (-15)  /* two nodes gave different blocks: no root     */
#define NL_R_REFUSED    (-14)  /* the light client refused: nl_res(RES_ERR_*)  */
#define NL_R_EMPTY      (-16)  /* no stored block                              */
#define NL_R_STORE      (-20)  /* a store write did not complete (no space, a
                                  closed database): nothing was saved, the
                                  module's copy is as it was                  */
/* NL_WAIT_FAILS_MAX: how many asks that FAIL (any answer but "a witness is
 * behind") a witness's open wait survives. What it means for the user: the
 * wait is 30 s, light.js sleeps 31 s before it asks for the same height again;
 * if that ask fails (a witness that was behind once and then stays silent, no
 * other one matches) the wait stays open and the next update() asks again,
 * and so on; at the THIRD failed ask the wait is given up and the object may be
 * rebuilt. So at most 31 s plus two more update() calls (6.5: the next
 * occasion, not a timer) pass before a dead witness stops holding the check;
 * no clock decides it. Nothing is counted as waited that was not: a rebuilt
 * object starts a new wait (5.1). The number is ours (no reference). */
#define NL_WAIT_FAILS_MAX 3

static cmt_light_client_t       *g_client;
static cmt_light_block_buf_t    *g_out;
static cmt_light_block_buf_t    *g_aux;
static cmt_light_client_error_t  g_err;
static int                       g_order[NL_MAX_SESS];
static int                       g_norder;
static bool                      g_wait_open;
static int64_t                   g_wait_height;
static int                       g_wait_fails;
static uint64_t                  g_clients_built, g_steps;
static nodus_light_root_tally_t   g_tally;

static int bufs_make(void)
{
    if (g_out == NULL) g_out = cmt_light_block_buf_new();
    if (g_aux == NULL) g_aux = cmt_light_block_buf_new();
    return (g_out != NULL && g_aux != NULL) ? 0 : -1;
}

static cmt_time_t now_of(double s, int ns)
{
    cmt_time_t t;

    t.seconds = (int64_t)s;
    t.nanos   = ns;
    return t;
}

static int block_summary(const cmt_light_block_buf_t *b, int64_t *height,
                         uint8_t hash[CMT_TMHASH_SIZE], cmt_time_t *t)
{
    const cmt_header_t *h;

    if (b == NULL || b->lb.signed_header == NULL ||
        b->lb.signed_header->header == NULL) return -1;
    h = b->lb.signed_header->header;
    if (hash != NULL && cmt_header_hash(h, hash) != CMT_OK) return -1;
    if (height != NULL) *height = h->height;
    if (t != NULL) *t = h->time;
    return 0;
}

/* The time rule of a STARTING block (plan 4.1, case 1): less than 48 hours
 * old (an expiry equal to now has expired: verifier.go:206-210, through
 * cmt_light_header_expired) and less than 10 s ahead of the device's clock
 * (verifier.go:170-180: the block's time must be strictly before now + drift). */
static int root_time_rule(const cmt_light_block_buf_t *b, cmt_time_t now)
{
    bool       expired = false;
    cmt_time_t bt;

    if (b == NULL || block_summary(b, NULL, NULL, &bt) != 0) return NL_R_FAULT;
    if (cmt_light_header_expired(b->lb.signed_header, g_opt_period_ns, now,
                                 &expired) != CMT_OK) return NL_R_FAULT;
    if (expired) return NL_R_TOO_OLD;
    if (!cmt_time_after(cmt_time_add_ns(now, g_opt_ahead_ns), bt))
        return NL_R_AHEAD;
    return NL_R_OK;
}

static bool err_is_expired(const cmt_light_client_error_t *e)
{
    return (e->code == CMT_LIGHT_CLIENT_ERR_VERIFICATION_FAILED &&
            e->reason == CMT_LIGHT_CLIENT_REASON_VERIFIER &&
            e->verify.code == CMT_LIGHT_ERR_OLD_HEADER_EXPIRED) ||
           (e->code == CMT_LIGHT_CLIENT_ERR_VERIFIER &&
            e->verify.code == CMT_LIGHT_ERR_OLD_HEADER_EXPIRED);
}

static void err_to_res(const cmt_light_client_error_t *e)
{
    g_res[RES_ERR_CODE]      = e->code;
    g_res[RES_ERR_REASON]    = e->reason;
    g_res[RES_VERIFY_CODE]   = e->verify.code;
    g_res[RES_PROVIDER_CODE] = e->provider.code;
}

/* Fill the fields every step result carries: the primary now (the library
 * may have replaced it), the witnesses left, the trusted height, the lock. */
static void res_client(void)
{
    const uint8_t *id = NULL;
    size_t         len = 0;
    int64_t        h = -1;

    if (g_client == NULL) return;
    g_res[RES_LOCKED]        = cmt_light_client_attack_locked(g_client) ? 1 : 0;
    g_res[RES_WAIT_OPEN]     = g_wait_open ? 1 : 0;
    g_res[RES_WITNESS_TOTAL] = (double)cmt_light_client_witness_count(g_client);
    if (cmt_light_client_primary_id(g_client, &id, &len) == CMT_OK)
        g_res[RES_PRIMARY] = sess_by_id(id, len);
    if (cmt_light_client_last_trusted_height(g_client, &h) == CMT_OK)
        g_res[RES_TRUSTED] = (double)h;
}

/* A locked client whose attack record is not in the store (the write did not
 * complete: the lock lives in memory only, cmt_light_client.h D20). While this
 * holds, nothing may free or rebuild the object: it is the only holder of the
 * lock and of the record the library writes again on every locked call. */
static bool lock_unsaved(void)
{
    uint64_t total = 0, unc = 0;

    if (g_client == NULL || !cmt_light_client_attack_locked(g_client)) return false;
    (void)st_records(NULL, &total, &unc);
    return unc == 0;
}

static int step_done(int code)
{
    uint64_t total = 0, unc = 0;

    g_res[RES_CODE] = code;
    res_client();
    (void)st_records(NULL, &total, &unc);
    g_res[RES_RECORD_SAVED] = unc > 0 ? 1 : 0;
    return code;
}

/* The pair of a divergence (D8): the primary now and the witness the error
 * names, resolved right after the failing call (the list may shift). */
static void note_diverge(const cmt_light_client_error_t *e)
{
    const uint8_t *id = NULL;
    size_t         len = 0;

    res_client();
    if (cmt_light_client_witness_id(g_client, e->witness_index, &id, &len) == CMT_OK)
        g_res[RES_WITNESS] = sess_by_id(id, len);
}

/* ONE wait (the library keeps a single one, cmt_light_detector.c:1537-1551): the
 * step and the header fetch of a proof both open it and both count the asks
 * that fail while it is open, so neither pushes the other's out. */
static void wait_opened(int64_t height)
{
    g_wait_open   = true;
    g_wait_height = height;
    g_wait_fails  = 0;
}

static void wait_closed(void)
{
    g_wait_open  = false;
    g_wait_fails = 0;
}

static void wait_ask_failed(void)
{
    if (g_wait_open && ++g_wait_fails >= NL_WAIT_FAILS_MAX) wait_closed();
}

static void client_drop(void)
{
    cmt_light_client_free(g_client);
    g_client = NULL;
    g_wait_open = false;
    g_wait_height = 0;
    g_wait_fails = 0;
}

static bool confirm_yes(void *ctx, int action, int64_t a, int64_t b)
{
    /* The automatic root: the agreement of the nodes that answered IS the
     * confirmation (K25-12), as nodus-light's confirm_reroot treats it. */
    (void)ctx; (void)action; (void)a; (void)b;
    return true;
}

/* nl_set_readonly(on): a module of a tab that does not hold the Web Lock
 * (plan 6.3). It may read the stored blocks and the lock, check a proof against
 * a header that is KEPT, and nothing else: no step, no clear, no new block is
 * verified, so no write reaches the store. */
EMSCRIPTEN_KEEPALIVE int nl_set_readonly(int on)
{
    g_readonly = on != 0;
    return 0;
}

/* nl_client_free(force) -> 0, or NL_R_WAIT_OPEN while a witness's wait is open
 * and `force` is 0 (plan 5.1: the object is never freed while a wait is open;
 * sessions may close, the object may not), or NL_R_LOCK_UNSAVED while the client
 * is locked and its attack record is not in the store. force 1 is for a page
 * that ends: the wait then begins again, nothing is counted as waited that was
 * not. */
EMSCRIPTEN_KEEPALIVE int nl_client_free(int force)
{
    /* a locked client whose record is not in the store is the only holder of the
     * lock: not freed without force (light.js forces it nowhere but close()) */
    if (!force && lock_unsaved()) return NL_R_LOCK_UNSAVED;
    if (g_client != NULL && g_wait_open && !force) return NL_R_WAIT_OPEN;
    client_drop();
    return 0;
}

/* nl_root_mode(now_s, now_ns, no_auto): where the starting block comes from
 * (plan 4.1, nodus_light_root_decide over facts read from the module's copy
 * of the store): 1 the stored block (fresh, or a locked store), 2 ask the
 * nodes (nothing stored, or the stored block is 48 h old or older), 0 the
 * operator's (never used by the wallet). -1 on a fault. The reason
 * (NODUS_LIGHT_ROOT_WHY_*) is nl_res(RES_ERR_CODE). */
EMSCRIPTEN_KEEPALIVE int nl_root_mode(double now_s, int now_ns, int no_auto)
{
    nodus_light_root_in_t   in;
    nodus_light_root_mode_t mode = NODUS_LIGHT_ROOT_FROM_AUTO;
    nodus_light_root_why_t  why  = NODUS_LIGHT_ROOT_WHY_AUTO_FIRST;
    uint64_t                total = 0, unc = 0;
    cmt_time_t              now = now_of(now_s, now_ns);

    res_clear();
    if (bufs_make() != 0) return -1;
    memset(&in, 0, sizeof(in));
    (void)st_records(NULL, &total, &unc);
    in.attack_uncleared = unc;
    if (g_nrows > 0) {
        bool expired = false;

        if (cmt_light_block_decode(g_rows[g_nrows - 1].bz,
                                   g_rows[g_nrows - 1].n, CMT_BLOCK_PROTOCOL,
                                   g_aux) != CMT_OK ||
            g_aux->lb.signed_header == NULL ||
            cmt_light_header_expired(g_aux->lb.signed_header, g_opt_period_ns,
                                     now, &expired) != CMT_OK) {
            /* an unreadable stored block cannot be trusted: no block */
            in.have_stored_block = false;
        } else {
            in.have_stored_block = true;
            in.stored_expired    = expired;
        }
    }
    in.no_auto_root = no_auto != 0;
    if (nodus_light_root_decide(&in, &mode, &why) != 0) return -1;
    g_res[RES_CODE]     = mode;
    g_res[RES_ERR_CODE] = why;
    return (int)mode;
}

/* ── first start: tip, block, tally ───────────────────────────────────── */

/* nl_probe_tip(i) (ASYNC): the newest height session i names (dnac_supply,
 * no light block). 0 and nl_res(RES_TIP); NL_R_NO_ANSWER; NL_R_BUSY. */
EMSCRIPTEN_KEEPALIVE int nl_probe_tip(int i)
{
    nl_sess_t *s = sess_at(i);
    uint64_t   tip = 0;
    int        rc;

    res_clear();
    if (s == NULL) return NL_R_ARG;
    rc = sess_tip(s, &tip);
    if (rc == NL_R_OK) g_res[RES_TIP] = (double)tip;
    return rc;
}

/* nl_probe_block(i, height, now_s, now_ns) (ASYNC): session i's block at
 * `height` for the starting block. It must be that height, must decode, and
 * must pass the time rule (48 h, 10 s). The header hash is io[0..64), the
 * answering node's key hash io[64..128) and nl_res(RES_BLOCK_TIME) the block's
 * time on 0 AND ALSO on NL_R_TOO_OLD / NL_R_AHEAD: "all must agree" (K25-12)
 * is about every block that decoded at the height asked, so the page compares
 * those first and only then looks at the time. NL_R_NO_ANSWER / NL_R_BUSY
 * (silence, a limit: not an answer either way), NL_R_BAD_NODE (a block that is
 * not the height asked, or does not decode). */
EMSCRIPTEN_KEEPALIVE int nl_probe_block(int i, double height, double now_s,
                                        int now_ns)
{
    nl_sess_t                 *s = sess_at(i);
    cmt_light_provider_error_t pe;
    cmt_light_provider_t       t;
    cmt_time_t                 bt;
    int64_t                    h = 0;
    uint8_t                    hash[CMT_TMHASH_SIZE];
    int                        rc;

    res_clear();
    if (s == NULL || !(height >= 1) || bufs_make() != 0) return NL_R_ARG;
    if (s->state != 2) return NL_R_NO_ANSWER;
    t = sess_table(s);
    memset(&pe, 0, sizeof(pe));
    rc = t.light_block(t.ctx, (int64_t)height, g_out, &pe);
    if (rc == CMT_FAULT) return NL_R_FAULT;
    if (rc != CMT_OK) {
        g_res[RES_PROVIDER_CODE] = pe.code;
        /* a refusal for rate is "busy" (the provider maps it to NO_RESPONSE,
         * so the two cannot be told apart here: both count neither way) */
        return pe.code == CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK
                   ? NL_R_BAD_NODE : NL_R_NO_ANSWER;
    }
    if (block_summary(g_out, &h, hash, &bt) != 0 || h != (int64_t)height)
        return NL_R_BAD_NODE;
    rc = root_time_rule(g_out, now_of(now_s, now_ns));
    memcpy(g_io, hash, CMT_TMHASH_SIZE);
    if (nl_sess_fp(i, g_io + 64) != 0) return NL_R_NO_ANSWER;
    g_res[RES_BLOCK_TIME] = (double)bt.seconds;
    return rc;                       /* OK, TOO_OLD, AHEAD or a fault; the hash is there */
}

/* The tally of K25-12 (nodus_light_root_tally_*). The page carries (id, hash)
 * from the instances that fetched to the instance that decides, and compares
 * nothing itself. */
EMSCRIPTEN_KEEPALIVE void nl_tally_reset(void)
{
    nodus_light_root_tally_init(&g_tally);
}

/* nl_tally_add(id64, hash64): one answer. 0 counted, 1 the same node and
 * hash again (not counted twice), NL_R_DISAGREE (a different hash: no root,
 * no majority), NL_R_ARG. */
EMSCRIPTEN_KEEPALIVE int nl_tally_add(const uint8_t *id, const uint8_t *hash)
{
    if (id == NULL || hash == NULL) return NL_R_ARG;
    switch (nodus_light_root_tally_add(&g_tally, id, hash)) {
    case NODUS_LIGHT_ROOT_TALLY_COUNTED:  return 0;
    case NODUS_LIGHT_ROOT_TALLY_REPEAT:   return 1;
    case NODUS_LIGHT_ROOT_TALLY_DISAGREE: return NL_R_DISAGREE;
    default:                              return NL_R_ARG;
    }
}

/* nl_tally_take(min): when at least `min` different nodes answered and none
 * disagreed, the agreed hash into io[0..64) and the number of nodes; else
 * NL_R_DISAGREE or NL_R_NOT_ENOUGH. The plan's minimum is 2 (K25-12). */
EMSCRIPTEN_KEEPALIVE int nl_tally_take(int min)
{
    if (g_tally.disagreed) return NL_R_DISAGREE;
    if (min < 2 || !nodus_light_root_tally_enough(&g_tally, (size_t)min))
        return NL_R_NOT_ENOUGH;
    memcpy(g_io, g_tally.hash, CMT_TMHASH_SIZE);
    return (int)g_tally.answers;
}

/* ── building the client ──────────────────────────────────────────────── */

/* nl_client_open(mode, root_height, order, n, now_s, now_ns) (ASYNC): build
 * the light client object. `order` is n session indices (2..8), the FIRST the
 * primary, the others the witnesses in that order (plan 5.1); every one must
 * exist (it need not be open: a closed session answers "no response").
 *   mode 0: from the stored blocks (cmt_light_client_new_from_trusted_store,
 *           the constructor that dials nobody: it is the one that reads the
 *           lock from the store, plan 4.1 case 2 and 7). NL_R_EMPTY when
 *           nothing is stored.
 *   mode 1: on a new root (cmt_light_client_new): `root_height` and the root
 *           hash at io[0..64) (the tally's, nl_tally_take); the agreement of
 *           two (K25-12) is the library's.
 * NL_R_WAIT_OPEN while a wait is open, NL_R_LOCK_UNSAVED while a locked
 * client's attack record is not in the store (the object is not rebuilt). On a
 * refusal NL_R_NOT_ENOUGH ("try again": the library's agreement was short or
 * no provider answered) or NL_R_REFUSED, with nl_res(RES_ERR_*). */
EMSCRIPTEN_KEEPALIVE int nl_client_open(int mode, double root_height,
                                        const uint8_t *order, int n,
                                        double now_s, int now_ns)
{
    cmt_light_client_options_t opts;
    cmt_light_trust_options_t  trust;
    cmt_light_client_peer_t    prim, wit[NL_MAX_SESS];
    cmt_light_store_t          st = store_table();
    uint8_t                    root[CMT_TMHASH_SIZE];
    int                        rc;

    (void)now_s; (void)now_ns;
    res_clear();
    if (lock_unsaved()) return NL_R_LOCK_UNSAVED;   /* the only holder of the lock stays */
    if (g_client != NULL && g_wait_open) return NL_R_WAIT_OPEN;
    if (order == NULL || n < 2 || n > (int)NL_MAX_SESS || (mode != 0 && mode != 1) ||
        bufs_make() != 0) return NL_R_ARG;
    if (mode == 1 && (!(root_height >= 1) || g_readonly)) return NL_R_ARG;
    if (mode == 0 && g_nrows == 0) return NL_R_EMPTY;
    g_store_fault = false;
    for (int k = 0; k < n; k++) {
        nl_sess_t *s = sess_at(order[k]);

        if (s == NULL) return NL_R_ARG;
        for (int j = 0; j < k; j++) if (order[j] == order[k]) return NL_R_ARG;
        memset(k == 0 ? &prim : &wit[k - 1], 0, sizeof(prim));
        {
            cmt_light_client_peer_t *p = k == 0 ? &prim : &wit[k - 1];

            p->provider = sess_table(s);
            p->id       = s->pin.bytes;
            p->id_len   = NL_PIN_LEN;
        }
        g_order[k] = order[k];
    }
    g_norder = n;
    memcpy(root, g_io, sizeof(root));
    client_drop();                         /* one client object per store (D20) */
    cmt_light_client_options_default(&opts);
    opts.pruning_size        = g_opt_pruning;
    opts.min_init_agreement  = CMT_LIGHT_CLIENT_MIN_INIT_AGREEMENT;
    opts.max_trace_len       = g_opt_trace;
    opts.max_verify_steps    = g_opt_verify;
    opts.max_skipping_cache  = g_opt_cache;
    opts.max_backwards_steps = g_opt_backwards;
    opts.confirm             = confirm_yes;
    memset(&g_err, 0, sizeof(g_err));
    if (mode == 0) {
        rc = cmt_light_client_new_from_trusted_store(
                g_chain, g_chain_len, g_opt_period_ns, &prim, wit,
                (size_t)(n - 1), &st, &opts, &g_client, &g_err);
    } else {
        memset(&trust, 0, sizeof(trust));
        trust.period   = g_opt_period_ns;
        trust.height   = (int64_t)root_height;
        trust.hash     = root;
        trust.hash_len = CMT_TMHASH_SIZE;
        rc = cmt_light_client_new(g_chain, g_chain_len, &trust, &prim, wit,
                                  (size_t)(n - 1), &st, &opts, &g_client,
                                  &g_err);
    }
    if (rc == CMT_FAULT || (rc != CMT_OK && g_err.code == CMT_LIGHT_CLIENT_ERR_STORE)) {
        g_client = NULL;
        return g_store_fault || g_err.code == CMT_LIGHT_CLIENT_ERR_STORE ? NL_R_STORE : NL_R_FAULT;
    }
    if (rc != CMT_OK) {
        g_client = NULL;
        err_to_res(&g_err);
        if (g_err.code == CMT_LIGHT_CLIENT_ERR_INIT_AGREEMENT_SHORT ||
            (g_err.code == CMT_LIGHT_CLIENT_ERR_PROVIDER &&
             (g_err.provider.code == CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE ||
              g_err.provider.code == CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH)))
            return NL_R_NOT_ENOUGH;
        return NL_R_REFUSED;
    }
    g_clients_built++;
    res_client();
    return NL_R_OK;
}

/* nl_trusted: the newest trusted block: nl_res(RES_TRUSTED) its height (-1
 * none), RES_TRUSTED_TIME its time (seconds), its header hash at io[0..64).
 * 0, or NL_R_ARG (no client / no block). */
EMSCRIPTEN_KEEPALIVE int nl_trusted(void)
{
    cmt_light_client_error_t e;
    cmt_time_t               t;
    int64_t                  h = 0;
    uint8_t                  hash[CMT_TMHASH_SIZE];

    if (g_client == NULL || bufs_make() != 0) return NL_R_ARG;
    memset(&e, 0, sizeof(e));
    if (cmt_light_client_trusted_light_block(g_client, 0, g_aux, &e) != CMT_OK ||
        block_summary(g_aux, &h, hash, &t) != 0) return NL_R_ARG;
    g_res[RES_TRUSTED]      = (double)h;
    g_res[RES_TRUSTED_TIME] = (double)t.seconds;
    memcpy(g_io, hash, CMT_TMHASH_SIZE);
    return 0;
}

/* nl_stored_block_time: the time of the newest STORED block (the module's
 * copy of the store), seconds, or -1 when none: for the text of case 3
 * without a client. */
EMSCRIPTEN_KEEPALIVE double nl_stored_block_time(void)
{
    cmt_time_t t;

    if (g_nrows == 0 || bufs_make() != 0) return -1;
    if (cmt_light_block_decode(g_rows[g_nrows - 1].bz, g_rows[g_nrows - 1].n,
                               CMT_BLOCK_PROTOCOL, g_aux) != CMT_OK ||
        block_summary(g_aux, NULL, NULL, &t) != 0) return -1;
    return (double)t.seconds;
}

/* nl_valset_pins(out, max): the key hashes (pins, SHA3-512 of the key) of the
 * validators of the newest trusted block (K25-11); `out` has room for `max`
 * x 64 bytes. Returns the number written (0..128), or NL_R_ARG. */
EMSCRIPTEN_KEEPALIVE int nl_valset_pins(uint8_t *out, int max)
{
    cmt_light_client_error_t e;
    const cmt_validator_set_t *vs;
    int                       n = 0;

    if (g_client == NULL || out == NULL || max < 1 || bufs_make() != 0)
        return NL_R_ARG;
    memset(&e, 0, sizeof(e));
    if (cmt_light_client_trusted_light_block(g_client, 0, g_aux, &e) != CMT_OK)
        return NL_R_ARG;
    vs = g_aux->lb.validator_set;
    if (vs == NULL) return NL_R_ARG;
    for (size_t k = 0; k < vs->validators_len && n < max; k++) {
        if (!vs->validators[k].pub_key.present) continue;
        if (nodus_light_root_pin_of(vs->validators[k].pub_key.key,
                                    out + (size_t)n * 64u) != 0)
            return NL_R_FAULT;
        n++;
    }
    return n;
}

/* ── the clear (plan 4.4, D7) ─────────────────────────────────────────── */

/* The height of the conflicting block of a stored record: the highest of the
 * blocks its evidences name. 0 on success. */
static int record_conflict_height(const nl_rec_t *r, int64_t *out)
{
    cmt_light_attack_record_t *rec = NULL;
    int64_t                    hmax = 0;
    int                        rc = -1;

    if (cmt_light_attack_record_decode(r->bz, r->n, CMT_BLOCK_PROTOCOL,
                                       &rec) != CMT_OK || rec == NULL)
        return -1;
    if (!(rec->missing & CMT_LIGHT_ATTACK_MISSING_AGAINST_PRIMARY) &&
        rec->against_primary.conflicting_block != NULL) {
        int64_t h = 0;

        if (block_summary(rec->against_primary.conflicting_block, &h, NULL,
                          NULL) != 0) goto out;
        if (h > hmax) hmax = h;
    } else if (!(rec->missing & CMT_LIGHT_ATTACK_MISSING_AGAINST_PRIMARY)) {
        goto out;
    }
    if (rec->has_against_witness) {
        int64_t h = 0;

        if (rec->against_witness.conflicting_block == NULL ||
            block_summary(rec->against_witness.conflicting_block, &h, NULL,
                          NULL) != 0) goto out;
        if (h > hmax) hmax = h;
    }
    if (hmax <= 0) goto out;             /* no evidence names a block */
    *out = hmax;
    rc = 0;
out:
    cmt_light_attack_record_free(rec);
    return rc;
}

#define NL_CLEAR_DONE      0   /* cleared; the number is written              */
#define NL_CLEAR_NOTHING   1   /* not locked, or the build's number is not
                                  higher than the stored one                  */
#define NL_CLEAR_STAYS     2   /* locked: a record lies above the examined
                                  height, or cannot be read                   */

/* nl_try_clear(build_number, stored_number, examined_height) (ASYNC): plan 4.4.
 * Needs the client (nl_client_open mode 0) and asks no node. When the client is
 * locked and `build_number` is higher than `stored_number`: every record that
 * is not cleared must name a conflicting block at or below `examined_height`;
 * then the library's clear runs, and its store row writes the records' mark AND
 * `build_number` in ONE page transaction (clearRecords). Otherwise nothing is
 * cleared. Returns NL_CLEAR_DONE / NL_CLEAR_NOTHING / NL_CLEAR_STAYS, or
 * NL_R_ARG / NL_R_STORE (the write did not complete: still locked, the number
 * is not used up) / NL_R_FAULT. */
EMSCRIPTEN_KEEPALIVE int nl_try_clear(double build_number,
                                      double stored_number,
                                      double examined_height)
{
    int64_t ex = (int64_t)examined_height;

    res_clear();
    if (g_client == NULL || g_readonly) return NL_R_ARG;
    if (!(build_number >= 0) || !(stored_number >= 0) || !(examined_height >= 0))
        return NL_R_ARG;
    if (!cmt_light_client_attack_locked(g_client) ||
        build_number <= stored_number) return NL_CLEAR_NOTHING;
    for (size_t i = 0; i < g_nrecs; i++) {
        int64_t h = 0;

        if (g_recs[i].cleared) continue;
        if (record_conflict_height(&g_recs[i], &h) != 0 || h > ex)
            return NL_CLEAR_STAYS;
    }
    g_clear_pending = build_number;
    g_store_fault = false;
    if (cmt_light_client_attack_clear(g_client) != CMT_OK) {
        g_clear_pending = 0;
        return g_store_fault ? NL_R_STORE : NL_R_FAULT;
    }
    g_clear_pending = 0;
    res_client();
    return NL_CLEAR_DONE;
}

/* ── the step ─────────────────────────────────────────────────────────── */

static bool clock_is_wrong(int64_t target, cmt_time_t now)
{
    /* A header the verifier refused: is it the device's clock? Ask the
     * sessions of the object for the same block and compare its time with
     * the device's clock (plan 4.1 "A wrong device clock"). */
    for (int k = 0; k < g_norder; k++) {
        nl_sess_t                 *s = sess_at(g_order[k]);
        cmt_light_provider_t       t;
        cmt_light_provider_error_t pe;
        cmt_time_t                 bt;

        if (s == NULL || s->state != 2) continue;
        t = sess_table(s);
        memset(&pe, 0, sizeof(pe));
        if (t.light_block(t.ctx, target, g_aux, &pe) != CMT_OK) continue;
        if (block_summary(g_aux, NULL, NULL, &bt) != 0) continue;
        return !cmt_time_after(cmt_time_add_ns(now, g_opt_ahead_ns), bt);
    }
    return false;
}

/* The newest height the object's providers name, the primary's word first
 * (plan 5.1: only the primary says which block is the newest). `*from` is the
 * position in g_order of the session that answered; `*others_best` the
 * highest tip of any OTHER open session and `*alt` that session. */
static int step_tip(uint64_t *tip, int *from, uint64_t *others_best, int *alt)
{
    bool           busy = false;
    int            seq[NL_MAX_SESS + 1], n = 0, cur = -1;
    const uint8_t *id = NULL;
    size_t         id_len = 0;

    *tip = 0; *from = -1; *others_best = 0; *alt = -1;
    /* the library's PRESENT primary first (it may have replaced the one the
     * order began with), then the others in the order */
    if (g_client != NULL &&
        cmt_light_client_primary_id(g_client, &id, &id_len) == CMT_OK)
        cur = sess_by_id(id, id_len);
    if (cur >= 0) seq[n++] = cur;
    for (int k = 0; k < g_norder; k++) if (g_order[k] != cur) seq[n++] = g_order[k];
    for (int k = 0; k < n; k++) {
        nl_sess_t *s = sess_at(seq[k]);
        uint64_t   t = 0;
        int        rc;

        if (s == NULL || s->state != 2) continue;
        rc = sess_tip(s, &t);
        if (rc == NL_R_BUSY) busy = true;
        if (rc != NL_R_OK) continue;
        if (*from < 0) {
            *from = k;
            *tip  = t;
        } else if (t > *others_best) {
            *others_best = t;
            *alt = seq[k];
        }
    }
    if (*from < 0) return busy ? NL_R_BUSY : NL_R_NO_ANSWER;
    return NL_R_OK;
}

/* nl_step(now_s, now_ns) (ASYNC): one step forward (plan 5.1, D9).
 *  - locked: the library's evidence resend runs (it is the same call), nothing
 *    is verified: NL_S_LOCKED;
 *  - a wait is open: the SAME height is asked again (the library holds a wait
 *    only for exactly that height, cmt_light_client.c:2154-2160);
 *  - otherwise: the tip is the PRIMARY's (the first open session of the
 *    object's order that answers), the block asked is TWO BELOW IT (one block
 *    when the tip is 1 or 2), verified from the trusted block by
 *    cmt_light_client_verify_light_block_at_height. When that is not above the
 *    trusted block, another node ahead of the primary gives NL_S_HELD_BACK
 *    with nl_res(RES_ALT), else NL_S_SAME.
 * Every result names its class (NL_S_*); the fields are nl_res(). The object
 * is never rebuilt here. */
EMSCRIPTEN_KEEPALIVE int nl_step(double now_s, int now_ns)
{
    cmt_time_t now = now_of(now_s, now_ns);
    int64_t    trusted = -1, target;
    uint64_t   tip = 0, others = 0;
    int        from = -1, alt = -1, rc, code;

    res_clear();
    g_store_fault = false;
    if (g_client == NULL || g_readonly) return NL_S_NO_CLIENT;
    if (bufs_make() != 0) return NL_S_FAULT;
    g_steps++;
    if (cmt_light_client_last_trusted_height(g_client, &trusted) != CMT_OK)
        trusted = -1;
    g_res[RES_TRUSTED] = (double)trusted;

    if (cmt_light_client_attack_locked(g_client)) {
        /* K25-10: no new block is verified while locked; this call is the
         * library's own retry of the durable record and of the resend */
        memset(&g_err, 0, sizeof(g_err));
        (void)cmt_light_client_verify_light_block_at_height(
                g_client, trusted > 0 ? trusted : 1, now, g_out, &g_err);
        return step_done(NL_S_LOCKED);
    }

    if (g_wait_open) {
        target = g_wait_height;                        /* the SAME height */
    } else {
        rc = step_tip(&tip, &from, &others, &alt);
        if (rc != NL_R_OK) {
            g_res[RES_PROVIDER_CODE] = rc == NL_R_BUSY ? 1 : 0;
            return step_done(NL_S_NO_TIP);
        }
        g_res[RES_TIP] = (double)tip;
        target = tip > 2 ? (int64_t)tip - 2 : (int64_t)tip;
        if (target <= trusted) {
            if (others > 2 && (int64_t)others - 2 > trusted) {
                g_res[RES_ALT] = alt;
                return step_done(NL_S_HELD_BACK);
            }
            return step_done(NL_S_SAME);
        }
    }
    g_res[RES_ASKED] = (double)target;

    memset(&g_err, 0, sizeof(g_err));
    rc = cmt_light_client_verify_light_block_at_height(g_client, target, now,
                                                       g_out, &g_err);
    if (rc == CMT_OK) {
        int64_t after = -1;

        g_wait_open = false;
        g_wait_fails = 0;
        (void)cmt_light_client_last_trusted_height(g_client, &after);
        g_res[RES_ADVANCED] = after > trusted ? 1 : 0;
        return step_done(after > trusted ? NL_S_ADVANCED : NL_S_SAME);
    }
    /* An attack comes BEFORE a store fault: two signed histories were found, the
     * client is locked (in memory at least), and what the page must do — close
     * the learned sessions, tell the other tabs — does not wait for the record's
     * write. RES_RECORD_SAVED says whether the record is in the store; while it
     * is not, nothing frees or rebuilds the object (nl_client_free). */
    if (g_err.code == CMT_LIGHT_CLIENT_ERR_LIGHT_CLIENT_ATTACK ||
        g_err.code == CMT_LIGHT_CLIENT_ERR_ATTACK_LOCKED ||
        cmt_light_client_attack_locked(g_client)) {
        err_to_res(&g_err);
        wait_closed();
        return step_done(g_err.code == CMT_LIGHT_CLIENT_ERR_ATTACK_LOCKED
                             ? NL_S_LOCKED : NL_S_ATTACK);
    }
    /* A store write that did not complete is its own result. A block the library
     * wrote BEFORE the failing write (the block itself, when only the pruning of
     * old blocks failed) stays written and stays in the module's copy; what a
     * failed write never does is change the copy. The page reads the trusted
     * block again (nl_trusted) to know where it stands. The next step works
     * again when the write works. */
    if (g_store_fault || g_err.code == CMT_LIGHT_CLIENT_ERR_STORE)
        return step_done(NL_S_STORE);
    if (rc == CMT_FAULT) return step_done(NL_S_FAULT);

    err_to_res(&g_err);
    switch (g_err.code) {
    case CMT_LIGHT_CLIENT_ERR_WITNESS_BEHIND:
        wait_opened(target);
        return step_done(NL_S_BEHIND);
    case CMT_LIGHT_CLIENT_ERR_PROPOSER_PRIORITIES_DIVERGE:
        /* the check is over (the library saved nothing): the object may be
         * rebuilt from its store; the pair is named for the page (D8) */
        wait_closed();
        note_diverge(&g_err);
        g_res[RES_CODE] = NL_S_DIVERGE;
        return NL_S_DIVERGE;
    default:
        break;
    }
    /* a failed ask while a wait is open (counted on both paths: a step and a
     * proof's header fetch share the one wait): at the NL_WAIT_FAILS_MAX-th the
     * wait is given up so that the page can rebuild the object */
    wait_ask_failed();
    if (err_is_expired(&g_err)) return step_done(NL_S_EXPIRED);
    if (g_err.code == CMT_LIGHT_CLIENT_ERR_VERIFICATION_FAILED ||
        g_err.code == CMT_LIGHT_CLIENT_ERR_VERIFIER) {
        if (g_err.verify.code == CMT_LIGHT_ERR_INVALID_HEADER &&
            clock_is_wrong(target, now)) return step_done(NL_S_CLOCK);
    }
    code = NL_S_FAILED;
    if (g_err.code == CMT_LIGHT_CLIENT_ERR_PROVIDER ||
        g_err.reason == CMT_LIGHT_CLIENT_REASON_PROVIDER ||
        g_err.code == CMT_LIGHT_CLIENT_ERR_NO_WITNESSES) {
        int pc = g_err.provider.code;

        if (pc == CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE ||
            pc == CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH ||
            pc == CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND)
            code = NL_S_NO_ANSWER;
    }
    return step_done(code);
}

/* ══ checking a proof another session received (plan 9, 9.3) ═════════════
 * The module that CHECKS is not the module that ASKED: the wallet's own
 * module asked over its main or second session and hands the answer here
 * exactly as it was received (nodus_client_dnac_state_proof_raw). Nothing
 * here asks for a coin or a name; it only fetches and verifies the header
 * h + 1 through the light client when it is not kept (9.3). The classes of
 * nodus_state_check.h are returned as they are (0 RIGHT, 1 BAD_NODE,
 * 2 UNKNOWN_GENERATION, 3 TOO_OLD, 4 NOT_READABLE, 5 ASK_AGAIN, 6 CALLER);
 * nobody is marked here, the page marks and only for BAD_NODE (5.2). */

#define NL_R_NO_HEADER   (-17) /* the header h + 1 is not verified yet        */
#define NL_R_UNSUPPORTED (-18) /* an older node: it knows no such method      */
#define NL_R_UNUSABLE    (-19) /* the answer is unreadable or too old (nl_res
                                  RES_CODE: the class): nothing of it was
                                  used, nobody is marked, ask another node    */
#define NL_COIN_BYTES    348u  /* one coin of nl_proof_coins' blob            */
#define NL_ROWS_PAGES_MAX 64u
#define NL_ROWS_BYTES_MAX NODUS_SC_LIST_MAX_BYTES   /* one bound for the same lists */

static uint8_t          *g_praw;
static size_t            g_praw_len;
static nodus_sc_proof_t *g_proof;
static bool              g_proof_verified;
static int               g_proof_leg;

static void proof_drop(void)
{
    nodus_sc_proof_free(g_proof);
    g_proof = NULL;
    free(g_praw);
    g_praw = NULL;
    g_praw_len = 0;
    g_proof_verified = false;
    g_proof_leg = 0;
}

/* nl_proof_read(raw, len, n_keys, node_generation): step 1 of
 * nodus_state_check.h. `node_generation` is the node's own word (0 = it did
 * not say). The bytes are copied. Returns the class; on 0 (RIGHT)
 * nl_res(RES_PROOF_H) is the proof's height h. nl_res(RES_WHY) is the reason. */
EMSCRIPTEN_KEEPALIVE int nl_proof_read(const uint8_t *raw, size_t len,
                                       int n_keys, int node_generation)
{
    nodus_sc_why_t why = NODUS_SC_WHY_NONE;
    int            cls;

    res_clear();
    proof_drop();
    if (raw == NULL || len == 0 || n_keys < 1 || n_keys > 128)
        return NODUS_SC_CALLER;
    g_praw = malloc(len);
    if (g_praw == NULL) return NL_R_FAULT;
    memcpy(g_praw, raw, len);
    g_praw_len = len;
    cls = nodus_sc_proof_read(g_praw, g_praw_len, (size_t)n_keys,
                              node_generation, &g_proof, &why);
    g_res[RES_WHY] = why;
    if (cls != NODUS_SC_RIGHT) { proof_drop(); return cls; }
    g_res[RES_PROOF_H] = (double)nodus_sc_proof_height(g_proof);
    return cls;
}

EMSCRIPTEN_KEEPALIVE void nl_proof_free(void) { proof_drop(); }

/* The verified light block h + 1, kept or fetched (9.3, 6.3). While locked a
 * block already kept is still read (K25-10: stored blocks can be read), a new
 * one is not verified. 0 and the block in `g_out`. Every outcome of the fetch
 * keeps its meaning (it is the same call a step makes):
 *   two signed histories, or a client that is locked  -> NL_R_ATTACK (the page
 *       does what it does for NL_S_ATTACK; the caller gets no header);
 *   other proposer priorities -> NL_R_DIVERGE, the pair in RES_PRIMARY /
 *       RES_WITNESS (the page notes it, the next update() rebuilds);
 *   a witness is behind -> the ONE wait is opened for this height (a step then
 *       asks for it), NL_R_NO_HEADER: the caller asks again;
 *   a store write failed -> NL_R_STORE;
 *   anything else -> NL_R_NO_HEADER (counted against an open wait).
 * While a wait is open for ANOTHER height the library is not called at all
 * (it keeps one wait, cmt_light_detector.c:1537-1551, and a second call would
 * push the first out): NL_R_NO_HEADER. */
static int header_for(uint64_t header_height, cmt_time_t now)
{
    cmt_light_client_error_t e;
    int64_t                  hh = (int64_t)header_height;
    int                      rc;

    if (g_client == NULL || bufs_make() != 0) return NL_R_ARG;
    if (header_height > (uint64_t)INT64_MAX) return NL_R_NO_HEADER;
    memset(&e, 0, sizeof(e));
    if (cmt_light_client_trusted_light_block(g_client, hh, g_out, &e) == CMT_OK)
        return 0;
    if (g_readonly) return NL_R_NO_HEADER;
    if (cmt_light_client_attack_locked(g_client)) return NL_R_ATTACK;
    if (g_wait_open && g_wait_height != hh) return NL_R_NO_HEADER;
    g_store_fault = false;
    memset(&e, 0, sizeof(e));
    rc = cmt_light_client_verify_light_block_at_height(g_client, hh, now, g_out, &e);
    if (rc == CMT_OK) {
        if (g_wait_open && g_wait_height == hh) wait_closed();
        return 0;
    }
    if (e.code == CMT_LIGHT_CLIENT_ERR_LIGHT_CLIENT_ATTACK ||
        e.code == CMT_LIGHT_CLIENT_ERR_ATTACK_LOCKED ||
        cmt_light_client_attack_locked(g_client)) {
        wait_closed();
        res_client();
        return NL_R_ATTACK;
    }
    if (g_store_fault || e.code == CMT_LIGHT_CLIENT_ERR_STORE) return NL_R_STORE;
    if (e.code == CMT_LIGHT_CLIENT_ERR_PROPOSER_PRIORITIES_DIVERGE) {
        wait_closed();
        note_diverge(&e);
        return NL_R_DIVERGE;
    }
    if (e.code == CMT_LIGHT_CLIENT_ERR_WITNESS_BEHIND) {
        wait_opened(hh);
        return NL_R_NO_HEADER;
    }
    wait_ask_failed();
    return NL_R_NO_HEADER;
}

static int anchor_from(const cmt_light_block_buf_t *b, uint64_t newest,
                       nodus_sc_anchor_t *a)
{
    const cmt_header_t *h;

    if (b == NULL || b->lb.signed_header == NULL ||
        b->lb.signed_header->header == NULL) return -1;
    h = b->lb.signed_header->header;
    if (h->app_hash_len != sizeof(a->app_hash) || h->height <= 0) return -1;
    a->header_height   = (uint64_t)h->height;
    memcpy(a->app_hash, h->app_hash, sizeof(a->app_hash));
    a->newest_verified = newest;
    return 0;
}

/* Step 2 for a proof object, the header fetched as 9.3 says. */
static int proof_verify_obj(nodus_sc_proof_t *p, int leg,
                            const uint8_t *const *keys, const size_t *lens,
                            uint64_t newest, cmt_time_t now,
                            nodus_sc_why_t *why)
{
    nodus_sc_anchor_t a;
    uint64_t          h = nodus_sc_proof_height(p);
    int               rc;

    /* The age rule BEFORE any fetch (9.3): a node that names a very old h would
     * otherwise make the light client walk backwards for up to g_opt_backwards
     * single fetches while the module's only queue is blocked. The check of
     * nodus_state_check.c is the same (more than NODUS_SC_MAX_AGE_BLOCKS
     * below the newest verified height); it is made again there. */
    if (newest > h && newest - h > NODUS_SC_MAX_AGE_BLOCKS) {
        if (why != NULL) *why = NODUS_SC_WHY_AGE;
        return NODUS_SC_TOO_OLD;
    }
    rc = header_for(h + 1u, now);
    if (rc != 0) return rc;
    if (anchor_from(g_out, newest, &a) != 0) return NODUS_SC_CALLER;
    return (int)nodus_sc_proof_verify(p, leg, keys, lens, &a, why);
}

/* nl_proof_verify(leg, keys, lens, n_keys, newest_verified, now_s, now_ns)
 * (ASYNC): step 2. `keys` is the concatenation of the n_keys keys asked, in
 * request order; `lens` n_keys uint32 lengths (leg 1 and 5: 64 each; leg 4: the
 * name's 3..36 bytes). `newest_verified` is the newest height the light client
 * had verified BEFORE the question was asked — the CALLER reads it
 * (nl_trusted) before it sends the question: fetching the header h + 1 raises
 * the trusted height, and read at check time it would make "too old"
 * unreachable (9.3). Returns the class (0 RIGHT, 3 TOO_OLD, ...), or
 * NL_R_NO_HEADER: the header h + 1 is not verified yet (a proof at the tip:
 * about three blocks, 6.5; or no provider answers) — ask again later, nobody
 * is marked. */
EMSCRIPTEN_KEEPALIVE int nl_proof_verify(int leg, const uint8_t *keys,
                                         const uint32_t *lens, int n_keys,
                                         double newest_verified, double now_s,
                                         int now_ns)
{
    const uint8_t *kp[128];
    size_t         kl[128];
    size_t         off = 0;
    nodus_sc_why_t why = NODUS_SC_WHY_NONE;
    int            cls;

    g_res[RES_WHY] = 0;
    if (g_proof == NULL || keys == NULL || lens == NULL || n_keys < 1 ||
        n_keys > 128 || !(newest_verified >= 0)) return NODUS_SC_CALLER;
    for (int k = 0; k < n_keys; k++) {
        kl[k] = lens[k];
        if (kl[k] == 0 || kl[k] > 128) return NODUS_SC_CALLER;
        kp[k] = keys + off;
        off += kl[k];
    }
    cls = proof_verify_obj(g_proof, leg, kp, kl, (uint64_t)newest_verified,
                           now_of(now_s, now_ns), &why);
    g_res[RES_WHY] = why;
    if (cls == NODUS_SC_RIGHT) { g_proof_verified = true; g_proof_leg = leg; }
    return cls;
}

static uint64_t le64(const uint8_t *p)
{
    uint64_t v;

    memcpy(&v, p, sizeof(v));               /* wasm is little endian */
    return v;
}

/* nl_proof_coins(coins, n, states): step 3, leg 1. `coins` n records of
 * NL_COIN_BYTES: id 64 | owner 128 hex characters | amount u64 LE | token 64 |
 * tx hash 64 | output index u32 LE | unlock u64 LE | proven-present height u64
 * LE (0 = never). `states` receives n bytes (nodus_sc_coin_state_t: 1 PRESENT,
 * 2 DIFFERENT, 3 GONE, 4 ABSENT_NOT_AFTER, 5 ABSENT_NEVER_SEEN). Returns the
 * class; the states are valid only on 0. */
EMSCRIPTEN_KEEPALIVE int nl_proof_coins(const uint8_t *blob, int n,
                                        uint8_t *states)
{
    nodus_sc_coin_t       *coins;
    nodus_sc_coin_state_t *st;
    nodus_sc_why_t         why = NODUS_SC_WHY_NONE;
    int                    cls;

    if (g_proof == NULL || !g_proof_verified || g_proof_leg != 1 || blob == NULL ||
        states == NULL || n < 1 || n > 128) return NODUS_SC_CALLER;
    coins = calloc((size_t)n, sizeof(*coins));
    st    = calloc((size_t)n, sizeof(*st));
    if (coins == NULL || st == NULL) { free(coins); free(st); return NL_R_FAULT; }
    for (int k = 0; k < n; k++) {
        const uint8_t *r = blob + (size_t)k * NL_COIN_BYTES;
        uint32_t       idx;

        memcpy(coins[k].id, r, 64);
        memcpy(coins[k].owner, r + 64, 128);
        coins[k].owner[128] = '\0';
        coins[k].amount = le64(r + 192);
        memcpy(coins[k].token_id, r + 200, 64);
        memcpy(coins[k].tx_hash, r + 264, 64);
        memcpy(&idx, r + 328, sizeof(idx));
        coins[k].output_index  = idx;
        coins[k].unlock_block  = le64(r + 332);
        coins[k].proven_present_height = le64(r + 340);
    }
    cls = (int)nodus_sc_proof_coins(g_proof, coins, (size_t)n, st, &why);
    g_res[RES_WHY] = why;
    if (cls == NODUS_SC_RIGHT)
        for (int k = 0; k < n; k++) states[k] = (uint8_t)st[k];
    free(coins);
    free(st);
    return cls;
}

/* nl_proof_name(index, name, owner_hex, registered_height): step 3, leg 4,
 * for key `index` of the proof. `name` and `owner_hex` (128 lowercase hex) are
 * NUL-terminated. Returns the class; on 0 nl_res(RES_CODE) is the state
 * (1 OWNED, 2 OTHER, 3 FREE). */
EMSCRIPTEN_KEEPALIVE int nl_proof_name(int index, const char *name,
                                       const char *owner_hex,
                                       double registered_height)
{
    nodus_sc_name_state_t st = NODUS_SC_NAME_NOT_JUDGED;
    nodus_sc_why_t        why = NODUS_SC_WHY_NONE;
    int                   cls;

    if (g_proof == NULL || !g_proof_verified || g_proof_leg != 4 || name == NULL ||
        owner_hex == NULL || index < 0 || !(registered_height >= 0))
        return NODUS_SC_CALLER;
    cls = (int)nodus_sc_proof_name(g_proof, (size_t)index, name, owner_hex,
                                   (uint64_t)registered_height, &st, &why);
    g_res[RES_WHY] = why;
    if (cls == NODUS_SC_RIGHT) g_res[RES_CODE] = st;
    return cls;
}

/* ══ the list refresh (plan 5.1): members, owners, settings ══════════════ */

#define NL_LIST_REC       136u   /* fp 64 | owner 64 | fail_streak u32 | state u8 | pad 3 */
#define NL_SET_REC         40u   /* param u64 | new_value | effective | commit | nonce      */
#define NL_ADDR_REC        96u   /* fp 64 | addr 24 (NUL padded) | web u8 | pad 7           */

static uint8_t            *g_list;
static size_t              g_list_n;
static nodus_sc_settings_t g_set;
static uint8_t            *g_set_out;
static size_t              g_set_out_n;
static uint8_t             g_addrs[NODUS_DNAC_NODE_ADDRS_MAX_FPS * NL_ADDR_REC];
static size_t              g_addrs_n;
static double              g_list_h, g_list_epoch;

static void list_drop(void)
{
    free(g_list);
    g_list = NULL;
    g_list_n = 0;
    nodus_sc_settings_free(&g_set);
    memset(&g_set, 0, sizeof(g_set));
    free(g_set_out);
    g_set_out = NULL;
    g_set_out_n = 0;
    g_list_h = g_list_epoch = 0;
}

/* The result of a failed request. `rc` is the client call's return, `serr` the
 * error code the NODE sent (0 when the node sent none). A code the node sent
 * never marks it: an older honest node answers PROTOCOL_ERROR for a method it
 * does not know (nodus.h, nodus_client_dnac_storage_rows), so that is
 * "unsupported", RATE_LIMITED is "busy", anything else "no answer". Only a
 * reply this client refused (serr == 0, rc PROTOCOL_ERROR) can be a node that
 * lies about the shape, and only that is BAD_NODE (plan 5.2: the generation is
 * known here, the caller asked for it first). */
static int rows_rc(int rc, int serr)
{
    if (serr != 0) {
        if (serr == NODUS_ERR_RATE_LIMITED) return NL_R_BUSY;
        if (serr == NODUS_ERR_PROTOCOL_ERROR) return NL_R_UNSUPPORTED;
        return NL_R_NO_ANSWER;
    }
    if (rc == NODUS_CLIENT_ERR_METHOD_UNSUPPORTED) return NL_R_UNSUPPORTED;
    if (rc == NODUS_ERR_RATE_LIMITED) return NL_R_BUSY;
    if (rc == NODUS_ERR_PROTOCOL_ERROR) return NL_R_BAD_NODE;
    return NL_R_NO_ANSWER;
}

/* All pages of table `t` (1, 2 or 4) from one session, as one list. The rows
 * of every page must be from ONE height: when a block came in between two
 * pages `*moved` is set and the result is NL_R_NO_ANSWER — nobody's fault, the
 * caller asks again. Bounded by pages and bytes (a stranger's answer). */
static int fetch_table(nl_sess_t *s, unsigned t, uint8_t **out, size_t *out_len,
                       uint64_t *h_out, bool *moved)
{
    const size_t rl = nodus_dnac_storage_rows_row_len(t);
    const size_t kl = nodus_dnac_storage_rows_key_len(t);
    uint8_t     *buf = NULL;
    size_t       len = 0, cap = 0;
    uint8_t      after[72];
    size_t       after_len = 0;
    uint64_t     h0 = 0;

    *out = NULL; *out_len = 0; *h_out = 0; *moved = false;
    if (rl == 0 || kl == 0) return NL_R_ARG;
    for (unsigned page = 0; page < NL_ROWS_PAGES_MAX; page++) {
        nodus_dnac_storage_rows_t r;
        uint8_t                  *raw = NULL;
        int                       serr = 0, rc;

        memset(&r, 0, sizeof(r));
        rc = nodus_client_dnac_storage_rows(s->client, t,
                                            after_len ? after : NULL, after_len,
                                            NULL, 0, 0, 0, &r, &raw, &serr);
        if (rc != 0) {
            free(raw);
            free(buf);
            return rows_rc(rc, serr);
        }
        if (page == 0) h0 = r.height;
        else if (r.height != h0) { free(raw); free(buf); *moved = true; return NL_R_NO_ANSWER; }
        if (len + r.rows_len > NL_ROWS_BYTES_MAX) { free(raw); free(buf); return NL_R_BAD_NODE; }
        if (len + r.rows_len > cap) {
            size_t   ncap = (len + r.rows_len) * 2u + 64u;
            uint8_t *nb = realloc(buf, ncap);

            if (nb == NULL) { free(raw); free(buf); return NL_R_FAULT; }
            buf = nb;
            cap = ncap;
        }
        if (r.rows_len) memcpy(buf + len, r.rows, r.rows_len);
        len += r.rows_len;
        if (!r.more) { free(raw); break; }
        if (r.rows_len < rl) { free(raw); free(buf); return NL_R_BAD_NODE; }
        {   /* the key of the last row: the decoder's own rule (nodus_client.c
             * sr_row_key): table 4's is param_id || effective_block */
            const uint8_t *last = r.rows + r.rows_len - rl;

            if (t == NODUS_DNAC_STORAGE_ROWS_T_CONFIG) {
                after[0] = last[0];
                memcpy(after + 1, last + 9, 8);
            } else {
                memcpy(after, last, kl);
            }
            after_len = kl;
        }
        free(raw);
        if (page + 1 == NL_ROWS_PAGES_MAX) { free(buf); return NL_R_BAD_NODE; }
    }
    *out = buf; *out_len = len; *h_out = h0;
    return NL_R_OK;
}

/* One leg-5 proof for `n` keys over session `s`: asked and read, NOT verified.
 * The header h + 1 it is checked against is made after the answer (9.3), so
 * the check is a step of its own (judge_list). The raw answer stays in *raw
 * until the proof is freed by the caller. Returns the class, or an NL_R_*;
 * nothing is left to free unless it is NODUS_SC_RIGHT. */
static int ask_proof5(nl_sess_t *s, const uint8_t *keys, size_t n, int gen,
                      nodus_sc_proof_t **proof, uint8_t **raw)
{
    const uint8_t *kp[128];
    size_t         kl[128], raw_len = 0;
    nodus_sc_why_t why = NODUS_SC_WHY_NONE;
    int            serr = 0, rc, cls;

    *proof = NULL; *raw = NULL;
    if (n < 1 || n > 128) return NODUS_SC_CALLER;
    for (size_t k = 0; k < n; k++) { kp[k] = keys + k * 64u; kl[k] = 64u; }
    rc = nodus_client_dnac_state_proof_raw(s->client, 5, kp, kl, n, raw,
                                           &raw_len, &serr);
    if (rc != 0) { free(*raw); *raw = NULL; return rows_rc(rc, serr); }
    cls = (int)nodus_sc_proof_read(*raw, raw_len, n, gen, proof, &why);
    g_res[RES_WHY] = why;
    if (cls != NODUS_SC_RIGHT) { free(*raw); *raw = NULL; }
    return cls;
}

static uint64_t be64(const uint8_t *p)
{
    uint64_t v = 0;

    for (int b = 0; b < 8; b++) v = (v << 8) | p[b];
    return v;
}

/* A class of nodus_state_check.h (or an NL_R_* an earlier step returned) as the
 * module's result. Only BAD_NODE marks a node (5.2): NOT_READABLE and TOO_OLD
 * are NL_R_UNUSABLE (nothing of the answer was used, ask another node),
 * ASK_AGAIN sets *again (the rows and the proof named different heights). */
static int class_rc(int cls, bool *again)
{
    if (cls < 0) return cls;
    switch (cls) {
    case NODUS_SC_RIGHT:              return NL_R_OK;
    case NODUS_SC_BAD_NODE:           return NL_R_BAD_NODE;
    /* A generation other than the known one is judged BEFORE any proof is read
     * (nl_refresh_list, nl_test_node: NEWER_GEN or OLDER_GEN). The class cannot
     * come from there; were it to, it is not a lie and not "update": unusable. */
    case NODUS_SC_UNKNOWN_GENERATION:
    case NODUS_SC_NOT_READABLE:
    case NODUS_SC_TOO_OLD:            g_res[RES_CODE] = cls; return NL_R_UNUSABLE;
    case NODUS_SC_ASK_AGAIN:          *again = true; return NL_R_NO_ANSWER;
    default:                          return NL_R_ARG;
    }
}

/* THE ANSWER OF A LIST REFRESH. A node proves its newest height h, and the root
 * of that state stands in the header of h + 1 (9.3), so right after the answer
 * that header does not exist yet; on a quiet chain it comes up to a minute
 * later. Everything the refresh needs is therefore asked AT ONCE (ask_list) and
 * kept here; the check (judge_list) waits for that one block. Asking again
 * would only give the next unfinished height and would use up the share of a
 * stranger. The registry rows (the OWNER of a node, plan 2.4) are proven for
 * at most 128 keys in one proof, so a set of up to 1024 members has up to eight
 * groups, each a proof and its rows of table 5. Were the later groups asked
 * after the wait for the first, each would need a further block, and a set of
 * more than 128 members could never be learned on a quiet chain.
 * One answer at a time. It is dropped when it is used, by nl_refresh_drop, and
 * by a refresh over another session, at another node or over a session that is
 * closed.
 * NL_GROUP_KEYS: the keys of one group. A trial build may set it lower to see
 * several groups on a network with few storage nodes. */
#ifndef NL_GROUP_KEYS
#define NL_GROUP_KEYS 128u
#endif
_Static_assert(NL_GROUP_KEYS >= 1u && NL_GROUP_KEYS <= 128u,
               "one proof has 1..128 keys");
#define NL_GROUPS_MAX ((NODUS_DNAC_STORAGE_SET_MAX + NL_GROUP_KEYS - 1u) / NL_GROUP_KEYS)
/* A node gives strangers a few proofs a second (NODUS_ADM_PROOF_STRANGER_*):
 * "busy" at a further group is waited out for a moment, not taken as the end. */
#define NL_BUSY_MS    500u
#define NL_BUSY_TRIES 6u

typedef struct {
    nodus_sc_proof_t         *proof;          /* points into raw               */
    uint8_t                  *raw, *rraw;
    nodus_dnac_storage_rows_t rows;           /* points into rraw              */
    bool                      verified;
} nl_group_t;

typedef struct {
    bool        on;
    int         sess, gen;
    uint8_t     pin[64];                      /* the node that gave it         */
    uint64_t    newest;                       /* verified BEFORE the question  */
    uint8_t    *m_rows, *s_rows, *c_rows;
    size_t      m_len, s_len, c_len;
    uint64_t    m_h, s_h, c_h;
    uint8_t    *keys;                         /* the members, 64 bytes each    */
    size_t      n_keys, n_grp;
    nl_group_t  grp[NL_GROUPS_MAX];
} nl_pend_t;
static nl_pend_t g_pend;

static void pend_drop(void)
{
    for (size_t g = 0; g < g_pend.n_grp; g++) {
        nodus_sc_proof_free(g_pend.grp[g].proof);
        free(g_pend.grp[g].raw);
        free(g_pend.grp[g].rraw);
    }
    free(g_pend.m_rows); free(g_pend.s_rows); free(g_pend.c_rows);
    free(g_pend.keys);
    memset(&g_pend, 0, sizeof(g_pend));
}

/* nl_refresh_drop(): forget an answer that waits for its next block. */
EMSCRIPTEN_KEEPALIVE void nl_refresh_drop(void) { pend_drop(); }

/* The proof of one group and the registry rows of its keys, asked one after
 * the other so that both are of one height unless a block came in between. */
static int ask_group(nl_sess_t *s, const uint8_t *keys, size_t n, int gen,
                     nl_group_t *g)
{
    int serr = 0, rc;

    if (g->proof == NULL) {
        rc = ask_proof5(s, keys, n, gen, &g->proof, &g->raw);
        if (rc != NODUS_SC_RIGHT) return rc;
    }
    rc = nodus_client_dnac_storage_rows(s->client,
                                        NODUS_DNAC_STORAGE_ROWS_T_REGISTRY,
                                        NULL, 0, (const uint8_t (*)[64])keys,
                                        n, 0, 0, &g->rows, &g->rraw, &serr);
    if (rc == 0) return NODUS_SC_RIGHT;
    free(g->rraw);
    g->rraw = NULL;
    return rows_rc(rc, serr);
}

/* Everything one refresh asks the node, into the empty g_pend. The keys of the
 * proofs are the members of the newest set as the rows say (a hint only: the
 * proofs and the checks decide what is true); a chain with none is asked about
 * this node's own key hash. -> NL_R_OK (g_pend.on), or an NL_R_* with *again
 * when a block came in between two pages. */
static int ask_list(nl_sess_t *s, int i, int gen, uint64_t newest, bool *again)
{
    nl_pend_t *a = &g_pend;
    uint64_t   newest_epoch = 0;
    size_t     n = 0;
    int        rc;

    a->sess = i; a->gen = gen; a->newest = newest;
    memcpy(a->pin, s->pin.bytes, 64u);
    rc = fetch_table(s, NODUS_DNAC_STORAGE_ROWS_T_MEMBERS, &a->m_rows, &a->m_len, &a->m_h, again);
    if (rc == NL_R_OK) rc = fetch_table(s, NODUS_DNAC_STORAGE_ROWS_T_SETS, &a->s_rows, &a->s_len, &a->s_h, again);
    if (rc == NL_R_OK) rc = fetch_table(s, NODUS_DNAC_STORAGE_ROWS_T_CONFIG, &a->c_rows, &a->c_len, &a->c_h, again);
    if (rc != NL_R_OK) return rc;

    a->keys = malloc((size_t)NODUS_DNAC_STORAGE_SET_MAX * 64u);
    if (a->keys == NULL) return NL_R_FAULT;
    if (a->s_len >= 72u && a->m_len % 84u == 0 && a->s_len % 72u == 0) {
        for (size_t k = 0; k < a->s_len / 72u; k++) {
            uint64_t e = be64(a->s_rows + k * 72u);

            if (e > newest_epoch) newest_epoch = e;
        }
        for (size_t k = 0; k < a->m_len / 84u && n < NODUS_DNAC_STORAGE_SET_MAX; k++) {
            if (be64(a->m_rows + k * 84u) == newest_epoch)
                memcpy(a->keys + n++ * 64u, a->m_rows + k * 84u + 8u, 64u);
        }
    }
    if (n == 0) { memcpy(a->keys, s->pin.bytes, 64u); n = 1; }
    a->n_keys = n;

    for (size_t base = 0; base < n; base += NL_GROUP_KEYS) {
        size_t      cn = n - base < NL_GROUP_KEYS ? n - base : NL_GROUP_KEYS;
        nl_group_t *g = &a->grp[a->n_grp++];

        for (unsigned t = 0; ; t++) {
            rc = ask_group(s, a->keys + base * 64u, cn, gen, g);
            if (rc != NL_R_BUSY || base == 0 || t == NL_BUSY_TRIES) break;
            emscripten_sleep(NL_BUSY_MS);
        }
        if (rc != NODUS_SC_RIGHT) return class_rc(rc, again);
    }
    a->on = true;
    return NL_R_OK;
}

/* The check of the kept answer: every proof against its header h + 1, the
 * lists against the first one, the registry rows against their own group's.
 * -> NL_R_OK with the lists set; NL_R_NO_HEADER (g_pend stays; RES_PROOF_H =
 * the highest height among the proofs, the block after it is the last one
 * missing); otherwise the class as an NL_R_*, *again as class_rc says. */
static int judge_list(cmt_time_t now, bool *again)
{
    nl_pend_t          *a = &g_pend;
    nodus_sc_members_t  mem;
    nodus_sc_settings_t set;
    nodus_sc_why_t      why = NODUS_SC_WHY_NONE;
    nodus_sc_reg_t     *reg = NULL;
    uint8_t            *list = NULL;
    uint64_t            top = 0;
    int                 cls, rc;

    for (size_t g = 0; g < a->n_grp; g++) {
        uint64_t h = nodus_sc_proof_height(a->grp[g].proof);

        if (h > top) top = h;
    }
    g_res[RES_PROOF_H] = (double)top;
    for (size_t g = 0; g < a->n_grp; g++) {
        const uint8_t *kp[128];
        size_t         kl[128], base = g * NL_GROUP_KEYS;
        size_t         cn = a->n_keys - base < NL_GROUP_KEYS ? a->n_keys - base : NL_GROUP_KEYS;

        if (a->grp[g].verified) continue;
        for (size_t k = 0; k < cn; k++) { kp[k] = a->keys + (base + k) * 64u; kl[k] = 64u; }
        cls = proof_verify_obj(a->grp[g].proof, 5, kp, kl, a->newest, now, &why);
        g_res[RES_WHY] = why;
        if (cls != NODUS_SC_RIGHT) return class_rc(cls, again);    /* NL_R_NO_HEADER too */
        a->grp[g].verified = true;
    }

    memset(&mem, 0, sizeof(mem));
    memset(&set, 0, sizeof(set));
    {
        nodus_sc_rows_t mr = { a->m_rows, a->m_len, a->m_h };
        nodus_sc_rows_t sr = { a->s_rows, a->s_len, a->s_h };
        nodus_sc_rows_t cr = { a->c_rows, a->c_len, a->c_h };

        cls = (int)nodus_sc_proof_members(a->grp[0].proof, &mr, &sr, &mem, &why);
        if (cls == NODUS_SC_RIGHT)
            cls = (int)nodus_sc_proof_settings(a->grp[0].proof, &cr, &set, &why);
        g_res[RES_WHY] = why;
    }
    if (cls != NODUS_SC_RIGHT) { rc = class_rc(cls, again); goto done; }
    /* the keys were taken from the same rows, now proven: the same members in
     * the same order. (None: the one key asked was the node's own.) */
    if (mem.n != 0 && (mem.n != a->n_keys || memcmp(a->keys, mem.fp, mem.n * 64u) != 0)) {
        rc = NL_R_NO_ANSWER;
        goto done;
    }

    list = calloc(mem.n ? mem.n : 1u, NL_LIST_REC);
    reg = calloc(NL_GROUP_KEYS, sizeof(*reg));
    g_set_out = malloc(set.n ? set.n * NL_SET_REC : 1u);
    if (list == NULL || reg == NULL || g_set_out == NULL) { rc = NL_R_FAULT; goto done; }
    for (size_t base = 0; base < mem.n; base += NL_GROUP_KEYS) {
        nl_group_t     *g = &a->grp[base / NL_GROUP_KEYS];
        size_t          cn = mem.n - base < NL_GROUP_KEYS ? mem.n - base : NL_GROUP_KEYS;
        nodus_sc_rows_t rr = { g->rows.rows, g->rows.rows_len, g->rows.height };

        cls = (int)nodus_sc_proof_registry(g->proof, &rr, reg, cn, &why);
        g_res[RES_WHY] = why;
        if (cls != NODUS_SC_RIGHT) { rc = class_rc(cls, again); goto done; }
        for (size_t k = 0; k < cn; k++) {
            uint8_t *rec = list + (base + k) * NL_LIST_REC;

            memcpy(rec, mem.fp[base + k], 64u);
            if (reg[k].state == NODUS_SC_REG_PROVEN)
                memcpy(rec + 64, reg[k].row.payee_fp, 64u);
            memcpy(rec + 128, &mem.fail_streak[base + k], 4u);
            rec[132] = (uint8_t)reg[k].state;
        }
    }
    /* the settings, as rows of NL_SET_REC bytes */
    for (size_t k = 0; k < set.n; k++) {
        uint64_t v[5];

        v[0] = set.rows[k].param_id;
        v[1] = set.rows[k].new_value;
        v[2] = set.rows[k].effective_block;
        v[3] = set.rows[k].commit_block;
        v[4] = set.rows[k].proposal_nonce;
        memcpy(g_set_out + k * NL_SET_REC, v, NL_SET_REC);
    }
    g_set_out_n = set.n;
    g_set = set;                             /* kept for nl_settings_at */
    memset(&set, 0, sizeof(set));
    g_list = list;
    list = NULL;
    g_list_n = mem.n;
    g_list_h = g_res[RES_PROOF_H] = (double)nodus_sc_proof_height(a->grp[0].proof);
    g_list_epoch = mem.have_set ? (double)mem.epoch_start : 0;
    rc = NL_R_OK;
done:
    if (rc != NL_R_OK) { free(g_set_out); g_set_out = NULL; }
    free(list);
    free(reg);
    nodus_sc_members_free(&mem);
    nodus_sc_settings_free(&set);
    return rc;
}

/* nl_refresh_list(i, newest_verified, now_s, now_ns) (ASYNC): learn the nodes
 * of the chain over open session `i` (plan 5.1 "Entries"): dnac_storage_rows
 * tables 1 (member rows), 2 (set headers) and 4 (chain settings), the leg-5
 * proofs of the members and table 5 (registry rows with the owner), then the
 * header h + 1 through the light client — every list hashed to the roots the
 * proof gave, by nodus_state_check.c; nothing of an answer is used unless its
 * class is RIGHT. The node's rule-set generation is asked first (5.2): a newer
 * one is NL_R_NEWER_GEN, no mark. `newest_verified` is the caller's (see
 * nl_proof_verify). Retried up to 3 times when the rows and the proof name
 * different heights (a block came in between: nobody's fault).
 * Returns 0 and the lists (nl_list_*, nl_settings_*; nl_res(RES_PROOF_H) the
 * proof's height); a class of nodus_state_check as
 * NL_R_BAD_NODE (the node may be marked), NL_R_NO_HEADER, NL_R_BUSY,
 * NL_R_NO_ANSWER, NL_R_UNSUPPORTED (an older node), NL_R_NEWER_GEN.
 * NL_R_NO_HEADER keeps the answer (g_pend, nl_res(RES_PROOF_H) = h): the caller
 * waits for block h + 1 and calls again with the same session. */
EMSCRIPTEN_KEEPALIVE int nl_refresh_list(int i, double newest_verified,
                                         double now_s, int now_ns)
{
    nl_sess_t *s = sess_at(i);
    cmt_time_t now = now_of(now_s, now_ns);
    int        gen = 0, rc;

    res_clear();
    list_drop();
    if (g_pend.on && (s == NULL || s->state != 2 || g_pend.sess != i ||
                      memcmp(g_pend.pin, s->pin.bytes, 64u) != 0)) pend_drop();
    if (s == NULL || s->state != 2 || s->kind != NL_KIND_NET ||
        !(newest_verified >= 0) || g_client == NULL) return NL_R_ARG;
    if (!g_pend.on) {
        rc = sess_generation(s, &gen);
        if (rc != NL_R_OK) return rc;
        if (gen > NODUS_SA_RULESET_GEN) return NL_R_NEWER_GEN;
        if (gen == 0) return NL_R_NO_ANSWER;
        /* only the KNOWN generation can lead to BAD_NODE (5.2): a lower one is
         * an older node, not a liar, and not a reason for "update your wallet" */
        if (gen < NODUS_SA_RULESET_GEN) return NL_R_OLDER_GEN;
    } else {
        gen = g_pend.gen;
    }
    for (int attempt = 0; ; attempt++) {
        bool again = false;

        rc = g_pend.on ? NL_R_OK
                       : ask_list(s, i, gen, (uint64_t)newest_verified, &again);
        if (rc == NL_R_OK) rc = judge_list(now, &again);
        if (rc == NL_R_NO_HEADER) return rc;               /* kept */
        pend_drop();
        if (!again || attempt == 2) return rc;
    }
}

/* nl_list_count / nl_list_ptr: the learned members, NL_LIST_REC bytes each:
 * key hash 64 | owner 64 (the registry row's payee, zeros when unknown) |
 * failed epochs u32 LE | registry state u8 (1 not registered, 2 proven, 3 the
 * row was left out: owner unknown) | 3 zero. Members with failed epochs are
 * tried last by the page (5.1). Valid until the next refresh. */
EMSCRIPTEN_KEEPALIVE int nl_list_count(void) { return (int)g_list_n; }
EMSCRIPTEN_KEEPALIVE const uint8_t *nl_list_ptr(void) { return g_list; }
EMSCRIPTEN_KEEPALIVE double nl_list_info(int k)
{
    return k == 0 ? g_list_h : (k == 1 ? g_list_epoch : -1);
}

/* nl_settings_count / nl_settings_ptr: the chain's settings, NL_SET_REC bytes
 * each (five u64 LE: param id, new value, effective block, commit block,
 * proposal nonce), ascending by (param, effective). */
EMSCRIPTEN_KEEPALIVE int nl_settings_count(void) { return (int)g_set_out_n; }
EMSCRIPTEN_KEEPALIVE const uint8_t *nl_settings_ptr(void) { return g_set_out; }

/* nl_settings_at(param, height): the value in force at `height` (the rule the
 * witness reads a setting by). 1 and io[0..8) = the value (u64 LE); 0 none. */
EMSCRIPTEN_KEEPALIVE int nl_settings_at(int param, double height)
{
    uint64_t v = 0;

    if (param < 0 || param > 255 || !(height >= 0) || g_set.rows == NULL) return 0;
    if (!nodus_sc_settings_at(&g_set, (uint8_t)param, (uint64_t)height, &v))
        return 0;
    memcpy(g_io, &v, sizeof(v));
    return 1;
}

/* ══ the addresses of nodes (plan 7.1) ═══════════════════════════════════ */

/* nl_node_addrs(i, fps, n) (ASYNC): ask open session `i` where the nodes with
 * the key hashes `fps` (n x 64 bytes, strictly ascending, 1..64) can be
 * reached (dnac_node_addrs). Only PUBLIC IPv4 addresses are kept; the rest
 * are dropped before anything can dial them. Returns the number of rows kept
 * (0..64) and the rows at nl_addrs_ptr (NL_ADDR_REC bytes: key hash 64 |
 * "a.b.c.d:port" 24, NUL padded | web u8 | 7 zero); NL_R_UNSUPPORTED for an
 * older node, NL_R_BUSY, NL_R_NO_ANSWER, NL_R_BAD_NODE (an answer the strict
 * decoder refuses). */
EMSCRIPTEN_KEEPALIVE int nl_node_addrs(int i, const uint8_t *fps, int n)
{
    nl_sess_t               *s = sess_at(i);
    nodus_dnac_node_addrs_t *out;
    int                      rc;

    g_addrs_n = 0;
    if (s == NULL || fps == NULL || n < 1 ||
        n > (int)NODUS_DNAC_NODE_ADDRS_MAX_FPS) return NL_R_ARG;
    if (s->state != 2 || s->kind != NL_KIND_NET) return NL_R_NO_ANSWER;
    out = calloc(1, sizeof(*out));
    if (out == NULL) return NL_R_FAULT;
    rc = nodus_client_dnac_node_addrs(s->client, (const uint8_t (*)[64])fps,
                                      (size_t)n, out);
    if (rc != 0) {
        free(out);
        if (rc == NODUS_CLIENT_ERR_METHOD_UNSUPPORTED) return NL_R_UNSUPPORTED;
        if (rc == NODUS_ERR_RATE_LIMITED) return NL_R_BUSY;
        /* PROTOCOL_ERROR is either an older node's "unknown method" (the client
         * turns exactly that into METHOD_UNSUPPORTED) or a reply the decoder
         * refused; the call cannot tell a node's malformed-request error from
         * the latter, and addresses are hints that decide no money: no mark */
        if (rc == NODUS_ERR_PROTOCOL_ERROR) return NL_R_UNUSABLE;
        return NL_R_NO_ANSWER;
    }
    memset(g_addrs, 0, sizeof(g_addrs));
    for (size_t k = 0; k < out->n_rows; k++) {
        char     host[NODUS_DNAC_NODE_ADDR_CAP];
        uint8_t  a[4];
        char    *colon;

        memcpy(host, out->rows[k].addr, sizeof(host));
        host[sizeof(host) - 1] = '\0';
        colon = strchr(host, ':');
        if (colon == NULL) continue;
        *colon = '\0';
        if (!parse_ipv4(host, a) || !public_ipv4(a)) continue;   /* dropped */
        memcpy(g_addrs + g_addrs_n * NL_ADDR_REC, out->rows[k].fp, 64);
        memcpy(g_addrs + g_addrs_n * NL_ADDR_REC + 64, out->rows[k].addr,
               sizeof(out->rows[k].addr));
        g_addrs[g_addrs_n * NL_ADDR_REC + 88] = out->rows[k].web ? 1 : 0;
        g_addrs_n++;
    }
    free(out);
    return (int)g_addrs_n;
}

EMSCRIPTEN_KEEPALIVE const uint8_t *nl_addrs_ptr(void) { return g_addrs; }

/* ══ counters, the scripted provider (tests), reset ══════════════════════ */

/* nl_stat(k): 0 light client objects built since the module started (a test
 * that must show "the object was not rebuilt" counts these), 1 steps, 2 store
 * writes, 3 1 while a witness's wait is open, 4 light-block requests made over
 * all sessions, 5 1 while a client object exists, 6 1 while the client is locked
 * and its attack record is NOT in the store, 7 the height of the open wait (0
 * none). */
EMSCRIPTEN_KEEPALIVE double nl_stat(int k)
{
    double n = 0;

    switch (k) {
    case 0: return (double)g_clients_built;
    case 1: return (double)g_steps;
    case 2: return (double)g_store_writes;
    case 3: return g_wait_open ? 1 : 0;
    case 4: for (size_t i = 0; i < g_nsess; i++) n += (double)g_sess[i].n_fetch;
            return n;
    case 5: return g_client != NULL ? 1 : 0;
    case 6: return lock_unsaved() ? 1 : 0;
    case 7: return g_wait_open ? (double)g_wait_height : 0;
    default: return -1;
    }
}

#ifdef NODUS_LIGHT_TEST
/* nl_test_allow_local(1): let sessions use 127.0.0.1 (the localhost harness). */
EMSCRIPTEN_KEEPALIVE void nl_test_allow_local(int on) { g_allow_local = on != 0; }

/* nl_add_scripted(pin, entry): a scripted session over its file (nlFiles[i]
 * or Module.nlFile, see nl_file_len_js). Returns
 * the index or NL_R_ARG. It is "open" at once unless nl_script(.., 2, 1). */
EMSCRIPTEN_KEEPALIVE int nl_add_scripted(const uint8_t *pin, int entry)
{
    nl_sess_t *s;

    if (g_chain_len == 0 || pin == NULL || g_nsess >= NL_MAX_SESS) return NL_R_ARG;
    for (size_t i = 0; i < g_nsess; i++)
        if (g_sess[i].used && memcmp(g_sess[i].pin.bytes, pin, NL_PIN_LEN) == 0)
            return NL_R_ARG;
    s = &g_sess[g_nsess];
    memset(s, 0, sizeof(*s));
    s->kind  = NL_KIND_TEST;
    s->entry = entry != 0;
    snprintf(s->host, sizeof(s->host), "scripted-%u", (unsigned)g_nsess);
    s->port  = 1;
    memcpy(s->pin.bytes, pin, NL_PIN_LEN);
    s->t_gen = NODUS_SA_RULESET_GEN;
    s->state = 0;
    s->used  = true;
    g_nsess++;
    return (int)(s - g_sess);
}

/* nl_script(i, what, value): 0 the tip, 1 busy (0/1), 2 refuse to open (0/1),
 * 3 the newest block it serves (a node that is behind; 0 = none), 4 other
 * proposer priorities (0/1), 5 the rule-set generation. */
EMSCRIPTEN_KEEPALIVE int nl_script(int i, int what, double value)
{
    nl_sess_t *s = sess_at(i);

    if (s == NULL || s->kind != NL_KIND_TEST || !(value >= 0)) return NL_R_ARG;
    switch (what) {
    case 0: s->t_tip = (int64_t)value; return 0;
    case 1: s->t_busy = value != 0; return 0;
    case 2: s->t_refuse = value != 0; return 0;
    case 3: s->t_behind = (int64_t)value; return 0;
    case 4: s->t_prio = value != 0; return 0;
    case 5: s->t_gen = (int)value; return 0;
    default: return NL_R_ARG;
    }
}
#endif

/* nl_reset: forget the client object (also while a wait is open: the module is
 * being dropped), the sessions, the store copy, the lists and the tally. The
 * chain id, the options and the identity stay. */
EMSCRIPTEN_KEEPALIVE int nl_reset(void)
{
    proof_drop();
    list_drop();
    pend_drop();
    client_drop();
    for (size_t i = 0; i < g_nsess; i++) {
        sess_close(&g_sess[i]);
        if (g_sess[i].kind == NL_KIND_NET && g_sess[i].client != NULL)
            free(g_sess[i].client);
    }
    memset(g_sess, 0, sizeof(g_sess));
    g_nsess = 0;
    g_norder = 0;
    store_clear();
    cmt_light_block_buf_free(g_out);
    cmt_light_block_buf_free(g_aux);
    g_out = g_aux = NULL;
    nodus_light_root_tally_init(&g_tally);
    return 0;
}
