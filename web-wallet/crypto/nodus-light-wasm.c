/* NODUS light module, TRIAL form — package M0 of docs/plans/2026-12-29-wallet-
 * node-list-plan.md (12, 6.1, 6.6). The existing light client of the C tree
 * (shared/dnac/cmt_light_{client,detector,verifier,block}.c, unchanged) built
 * for the browser as a module of its own, with the programs that measure it
 * (web-wallet/test/measure-light.mjs; the chain files come from
 * nodus/tests/gen_light_chain.c). NOTHING LOADS THIS MODULE: no page of the
 * wallet, no extension and no node uses it; it exists to print numbers
 * (plan 6.6 M1 to M5) before other code depends on them.
 *
 * Governing records (docs/plans/decisions/): 2026-10-16-kurultay-25-summary.md
 * (K25-1 the root is the caller's, K25-8 the provider is always a pinned
 * session, K25-9 one light client, K25-12 the automatic root: two answers,
 * one hash), 2026-09-25-web-wallet-nodus-send-transport.md (one thread,
 * Asyncify), 2026-12-29-wallet-node-list-answers.md and 2026-12-29-kurultay-
 * 63-wallet-node-list-summary.md (the plan's answers).
 *
 * WHAT IS HERE
 *  - Providers behind the light client's own provider table
 *    (shared/dnac/cmt_light_provider.h), two kinds:
 *      SESSION: one nodus_client_t per provider, one address, one server key
 *        pin, the pinned provider of nodus/src/client/nodus_light_provider.c.
 *        The session identity is a throw-away key made INSIDE the module
 *        (nodus_identity_generate, as nodus-light does); no export takes a
 *        key, a seed or a phrase, and the wallet's private key never enters
 *        this module.
 *      MEMORY: the blocks of a file made by gen_light_chain. The file is NOT
 *        in this module's memory: the page holds it (Module.nlFile, a
 *        Uint8Array) and each request copies ONE block's bytes in (a
 *        malloc of that block's length, freed after the decode), as a
 *        session's reply frame would be. So 32 and 128 validators run
 *        without a network. This path lacks the nodus_client frames that
 *        sit between the light client and emscripten_sleep on the session
 *        path (wait_response, the reply decoder): a depth measured here is
 *        the light client's own part, and the session path adds those
 *        frames (measure it there as well, M5 runs).
 *  - A light store (the table of functions of shared/dnac/cmt_light_store.h)
 *    with its rows in memory, kept as the ENCODED block (cmt_light_block_
 *    encode: the same bytes a durable row would hold) and decoded on a read.
 *    Its writing functions can WAIT for a real IndexedDB transaction to
 *    complete before they return (nl_set_waits): M2 asks whether a wait
 *    works inside the light client's nested calls. The bytes written to
 *    IndexedDB are the encoded block.
 *  - exports (all nl_*), listed at "EXPORTS" below.
 *
 * THE MEASUREMENT HOOKS (what each one proves and how it can lie)
 *  M2 Asyncify buffer use: nl_probe_install wraps Asyncify.handleSleep
 *    (emsdk 6.0.10 src/lib/libasync.js:332-440). At the moment a sleep is
 *    woken after its unwind, the buffer's position word (libasync.js:265-
 *    268, the word the unwind advanced) minus its value before the unwind
 *    is the number of bytes the unwind used; the same pair emscripten_scan_
 *    registers reads (libasync.js:510-511). The maximum is kept per SITE
 *    (0 any wait of the client library, i.e. the network; 1 the primary's
 *    answer; 2 a witness's answer, which in an update is the detector's
 *    comparison; 3 a store write). A site is set by C (nl_probe_site)
 *    before it waits; waits inside nodus_client.c (emscripten_sleep) are
 *    site 0. LIES: a deeper chain that never waits is not seen; a wait that
 *    is woken synchronously does not unwind and is not counted. The trial
 *    build uses an Asyncify buffer far above the shipped 16384 (the build
 *    script says how much), because an overflow traps and gives no number.
 *  M2/M3 C stack: nl_stack_paint fills the unused stack with 0xA5 words,
 *    nl_counter(9) scans for the first changed word (the deepest byte the
 *    run touched, from the stack base). LIES: a frame that never wrote a
 *    word different from the pattern is not seen; the paint stops 1 KiB
 *    below the stack pointer of the call that painted.
 *  M3 memory: malloc, calloc, realloc, free and memalign are replaced here
 *    (see "memory accounting"): the allocated bytes (malloc_usable_size)
 *    and their peak; the sbrk high water (dlmalloc grows the heap with
 *    sbrk, and the heap is not given back: MORECORE_CANNOT_TRIM, emsdk
 *    6.0.10 system/lib/dlmalloc.c:10); the size of the wasm memory. The
 *    glue's allocations (the Asyncify buffer of each sleep) go through the
 *    same exported malloc and are counted. LIES: the allocated figure is
 *    usable bytes, which is above the requested bytes by dlmalloc's
 *    rounding; aligned_alloc / posix_memalign blocks are not counted when
 *    allocated; the peak is sampled at each allocation, not at each store.
 *  Timing is NOT taken in C: this file reads no clock (the light client's
 *    `now` is the page's value). nl_verify_run only runs N signature checks;
 *    the page times it.
 *
 * COMPILE FLAGS: the Asyncify trial buffer and the memory limits are link
 * options of scripts/build-nodus-light-wasm.sh; environment: none.
 * LEAVES BEHIND: an IndexedDB database named by the page when the store
 * wait is IndexedDB (nl_set_waits); nl_idb_drop deletes it.
 *
 * EXPORTS
 *   nl_init, nl_io, nl_set_chain, nl_set_option, nl_set_waits, nl_add_session,
 *   nl_add_memory, nl_mem_set_tip, nl_connect, nl_root_auto, nl_root_height,
 *   nl_start, nl_update, nl_trusted_height, nl_trusted_hash, nl_error_name,
 *   nl_error_field, nl_verify_prepare, nl_verify_run, nl_counter,
 *   nl_reset_counters, nl_probe_read, nl_probe_reset, nl_stack_paint,
 *   nl_reset, nl_idb_drop. Each is described at its definition. The ones
 *   that may wait (nl_set_waits, nl_connect, nl_root_auto, nl_start,
 *   nl_update, nl_reset) are called with ccall { async: true }.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef __EMSCRIPTEN__
#error "the light trial module is built with emcc only (scripts/build-nodus-light-wasm.sh)"
#endif

#include <emscripten.h>
#include <emscripten/heap.h>
#include <emscripten/stack.h>
#include <malloc.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "nodus/nodus.h"
#include "client/nodus_light_provider.h"
#include "crypto/nodus_identity.h"

#include "dnac/cmt_light_client.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_light_provider.h"
#include "dnac/cmt_light_store.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_time.h"
#include "dnac/cmt_tmhash.h"

#include "crypto/sign/qgp_dilithium.h"
#include "crypto/utils/qgp_fingerprint.h"

/* ══ platform functions the shared C sources call ═══════════════════════
 * qgp_platform_<os>.c is not linked (as in nodus-send-wasm.c): the two
 * functions it would define are here. Randomness is getentropy(), which
 * Emscripten routes to the browser CSPRNG (emsdk 6.0.10 system/lib/libc/
 * musl/src/misc/getentropy.c:22); node's glue does the same through
 * crypto.getRandomValues. */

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

/* ══ memory accounting (see the file header) ════════════════════════════
 * malloc, calloc, realloc, free and memalign are REPLACED by the functions
 * below, which call the system allocator through the names Emscripten
 * provides for exactly this (emsdk 6.0.10 system/include/emscripten/heap.h:
 * 47-54, system/lib/dlmalloc.c:6073-6087). The glue's own calls (the
 * Asyncify buffers) reach them too: they go through the exported malloc.
 * posix_memalign and aligned_alloc are not replaced; a block they gave is
 * not counted when allocated, and freeing it lowers the count (never below
 * zero). */

static size_t g_alloc_cur, g_alloc_peak, g_sbrk_peak;

static void acc_sample(void)
{
    size_t s = (size_t)(uintptr_t)sbrk(0);

    if (g_alloc_cur > g_alloc_peak) g_alloc_peak = g_alloc_cur;
    if (s > g_sbrk_peak) g_sbrk_peak = s;
}

static void acc_add(void *p)
{
    if (p != NULL) {
        g_alloc_cur += malloc_usable_size(p);
        acc_sample();
    }
}

static void acc_sub(void *p)
{
    size_t n;

    if (p == NULL) return;
    n = malloc_usable_size(p);
    g_alloc_cur = g_alloc_cur >= n ? g_alloc_cur - n : 0;
}

void *malloc(size_t n)
{
    void *p = emscripten_builtin_malloc(n);

    acc_add(p);
    return p;
}

void *calloc(size_t a, size_t b)
{
    void *p = emscripten_builtin_calloc(a, b);

    acc_add(p);
    return p;
}

void *realloc(void *p, size_t n)
{
    void *q;

    acc_sub(p);
    q = emscripten_builtin_realloc(p, n);
    if (q == NULL && n != 0) acc_add(p);   /* the old block is still there */
    else acc_add(q);
    return q;
}

void free(void *p)
{
    acc_sub(p);
    emscripten_builtin_free(p);
}

void *memalign(size_t al, size_t n)
{
    void *p = emscripten_builtin_memalign(al, n);

    acc_add(p);
    return p;
}

/* ══ the JavaScript side: waits and the Asyncify probe ══════════════════ */

#define NL_SITE_NETWORK  0   /* a wait inside the client library          */
#define NL_SITE_PRIMARY  1   /* the primary's answer                      */
#define NL_SITE_WITNESS  2   /* a witness's answer (the detector)         */
#define NL_SITE_STORE    3   /* a store write                             */
#define NL_SITES         4

#define NL_WAIT_NONE     0
#define NL_WAIT_TIMER    1   /* a macrotask: setTimeout(0)                */
#define NL_WAIT_IDB      2   /* a real IndexedDB transaction to complete  */

#define NL_OP_PUT        0   /* the row `key` gets the bytes              */
#define NL_OP_DELETE     1   /* the row `key` is deleted                  */
#define NL_OP_DELETE_MANY 2  /* `n / 4` int32 keys at `p` are deleted     */

EM_JS_DEPS(nl_probe_deps, "$Asyncify,$UTF8ToString");

/* Wrap Asyncify.handleSleep once: the max of the bytes an unwind used, and
 * how many unwinds, per site (the file header, M2). */
EM_JS(void, nl_probe_install, (void), {
  if (Module.nlProbe) return;
  var P = Module.nlProbe = { site: 0, max: [0, 0, 0, 0], count: [0, 0, 0, 0],
                             idb: null, idbName: "" };
  var orig = Asyncify.handleSleep;
  Asyncify.handleSleep = function (startAsync) {
    if (Asyncify.state !== Asyncify.State.Normal) {
      return orig.call(Asyncify, startAsync);
    }
    var site = P.site, begin = -1;
    var r = orig.call(Asyncify, function (wakeUp) {
      startAsync(function (v) {
        if (begin >= 0 && Asyncify.currData) {
          var used = HEAPU32[Asyncify.currData >> 2] - begin;
          if (used > P.max[site]) P.max[site] = used;
          P.count[site]++;
        }
        wakeUp(v);
      });
    });
    if (Asyncify.state === Asyncify.State.Unwinding && Asyncify.currData) {
      begin = HEAPU32[Asyncify.currData >> 2];
    }
    return r;
  };
});

EM_JS(void, nl_probe_site, (int site), { Module.nlProbe.site = site; });

EM_JS(double, nl_probe_get, (int site, int what), {
  var P = Module.nlProbe;
  if (!P || site < 0 || site > 3) return -1;
  return what === 0 ? P.max[site] : P.count[site];
});

EM_JS(void, nl_probe_clear, (void), {
  var P = Module.nlProbe;
  if (P) { P.max = [0, 0, 0, 0]; P.count = [0, 0, 0, 0]; }
});

/* IndexedDB: open the database (nl_set_waits with the store wait IDB). */
EM_ASYNC_JS(int, nl_idb_open_js, (const char *name), {
  var P = Module.nlProbe;
  if (typeof indexedDB === "undefined") return -1;
  P.idbName = UTF8ToString(name);
  P.idb = await new Promise(function (res, rej) {
    var rq = indexedDB.open(P.idbName, 1);
    rq.onupgradeneeded = function () { rq.result.createObjectStore("rows"); };
    rq.onsuccess = function () { res(rq.result); };
    rq.onerror = function () { rej(rq.error); };
  }).catch(function () { return null; });
  return P.idb ? 0 : -2;
});

EM_ASYNC_JS(int, nl_idb_drop_js, (void), {
  var P = Module.nlProbe;
  if (!P || !P.idb) return 0;
  P.idb.close();
  P.idb = null;
  return await new Promise(function (res) {
    var rq = indexedDB.deleteDatabase(P.idbName);
    rq.onsuccess = function () { res(0); };
    rq.onerror = function () { res(-1); };
    rq.onblocked = function () { res(-2); };
  });
});

/* The wait itself. kind TIMER: one macrotask. kind IDB: ONE readwrite
 * transaction, resolved only at its `complete` event (so the data is
 * durable when the C function returns). The bytes are copied before the
 * suspension, as the page may touch the heap while it waits. */
EM_ASYNC_JS(int, nl_wait_js, (int kind, int op, int key, const uint8_t *p, size_t n), {
  var P = Module.nlProbe;
  try {
    if (kind === 1) {
      await new Promise(function (r) { setTimeout(r, 0); });
      return 0;
    }
    if (kind === 2) {
      if (!P.idb) return -1;
      var bytes = op === 0 ? HEAPU8.slice(p, p + n) : null;
      var keys = null;
      if (op === 2) { keys = Array.from(new Int32Array(HEAPU8.slice(p, p + n).buffer)); }
      await new Promise(function (res, rej) {
        var tx = P.idb.transaction("rows", "readwrite");
        var os = tx.objectStore("rows");
        if (op === 0) os.put(bytes, key);
        else if (op === 1) os.delete(key);
        else keys.forEach(function (k) { os.delete(k); });
        tx.oncomplete = function () { res(); };
        tx.onerror = tx.onabort = function () { rej(tx.error); };
      });
      return 0;
    }
    return -2;
  } catch (e) {
    return -3;
  }
});

/* The memory provider's block: length, then a copy of its bytes out of the
 * page's file (Module.nlFile; layout in nodus/tests/gen_light_chain.c). */
EM_JS(int, nl_mem_len_js, (int height), {
  var f = Module.nlFile;
  if (!f || height < 1) return -1;
  var dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
  if (height > dv.getUint32(16, true)) return -1;
  return dv.getUint32(256 + (height - 1) * 16 + 8, true);
});

EM_JS(int, nl_mem_count_js, (void), {
  var f = Module.nlFile;
  if (!f) return 0;
  return new DataView(f.buffer, f.byteOffset, f.byteLength).getUint32(16, true);
});

EM_JS(int, nl_mem_copy_js, (int height, uint8_t *dst, int cap), {
  var f = Module.nlFile;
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

static int g_wait_primary, g_wait_witness, g_wait_store;
static uint64_t g_waits;

/* One wait at `site`, or none. 0 on success. */
static int nl_wait(int kind, int site, int op, int key, const void *p,
                   size_t n)
{
    int rc;

    if (kind == NL_WAIT_NONE) return 0;
    nl_probe_site(site);
    g_waits++;
    rc = nl_wait_js(kind, op, key, (const uint8_t *)p, n);
    nl_probe_site(NL_SITE_NETWORK);
    return rc;
}

/* ══ the module's state ═════════════════════════════════════════════════ */

#define NL_MAX_PROV   8u
#define NL_IO_BYTES   512u
#define NL_CHAIN_MAX  64u

static uint8_t  g_io[NL_IO_BYTES];
static uint8_t  g_chain[NL_CHAIN_MAX];
static size_t   g_chain_len;
static bool     g_probe_installed;

/* options (nl_set_option) */
static uint64_t g_opt_pruning     = 8;      /* plan 6.3: kept blocks: 8    */
static uint64_t g_opt_verify      = 32;     /* nodus-light.c: the same caps */
static uint64_t g_opt_trace       = 64;
static uint64_t g_opt_cache       = 64;
static uint64_t g_opt_backwards   = 1024;
static uint64_t g_opt_min_agree   = CMT_LIGHT_CLIENT_MIN_INIT_AGREEMENT;
static int      g_opt_mode        = CMT_LIGHT_CLIENT_MODE_SKIPPING;
static int64_t  g_opt_period_ns   = (int64_t)48 * 3600 * 1000000000LL;

static nodus_identity_t *g_id;              /* the throw-away session key  */

typedef struct {
    int                  kind;              /* 0 free, 1 session, 2 memory */
    bool                 ready;             /* may be asked                */
    uint8_t              id[CMT_LIGHT_CLIENT_PEER_ID_MAX];
    size_t               id_len;
    cmt_light_provider_t table;
    /* session */
    nodus_client_t      *client;
    bool                 client_inited;
    nodus_light_provider_t lp;
    nodus_key_t          pin;
    char                 host[64];
    int                  port;
    /* memory */
    int64_t              tip;
} nl_prov_t;

static nl_prov_t g_prov[NL_MAX_PROV];
static size_t    g_nprov;
static size_t    g_primary = (size_t)-1;     /* the client's primary        */
static uint64_t  g_fetch_primary, g_fetch_witness;

static cmt_light_client_t       *g_client;
static cmt_light_block_buf_t    *g_out;
static cmt_light_client_error_t  g_err;
static int64_t                   g_root_height;
static uint8_t                   g_root_hash[CMT_TMHASH_SIZE];

/* ── the in-memory light store (shared/dnac/cmt_light_store.h) ───────── */

typedef struct { int64_t h; uint8_t *bz; size_t n; } nl_row_t;
typedef struct { uint64_t seq; bool cleared; uint8_t *bz; size_t n; } nl_rec_t;

static nl_row_t *g_rows;
static size_t    g_nrows, g_rows_cap;
static nl_rec_t *g_recs;
static size_t    g_nrecs, g_recs_cap;
static uint64_t  g_store_writes;

static size_t row_find(int64_t h)             /* index of the first row >= h */
{
    size_t lo = 0, hi = g_nrows;

    while (lo < hi) {
        size_t mid = (lo + hi) / 2;

        if (g_rows[mid].h < h) lo = mid + 1; else hi = mid;
    }
    return lo;
}

static int st_wait(int op, int key, const void *p, size_t n)
{
    g_store_writes++;
    return nl_wait(g_wait_store, NL_SITE_STORE, op, key, p, n) == 0
               ? CMT_OK : CMT_FAULT;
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
    i = row_find(h);
    if (i < g_nrows && g_rows[i].h == h) {
        free(g_rows[i].bz);
    } else {
        if (g_nrows == g_rows_cap) {
            size_t   cap = g_rows_cap ? g_rows_cap * 2 : 16;
            nl_row_t *r = realloc(g_rows, cap * sizeof(*r));

            if (r == NULL) { free(bz); return CMT_FAULT; }
            g_rows = r;
            g_rows_cap = cap;
        }
        memmove(&g_rows[i + 1], &g_rows[i], (g_nrows - i) * sizeof(*g_rows));
        g_nrows++;
    }
    g_rows[i].h  = h;
    g_rows[i].bz = bz;
    g_rows[i].n  = n;
    return st_wait(NL_OP_PUT, (int)h, bz, n);
}

static int st_delete(void *ctx, int64_t h)
{
    size_t i;

    (void)ctx;
    if (h <= 0) return CMT_FAULT;
    i = row_find(h);
    if (i < g_nrows && g_rows[i].h == h) {
        free(g_rows[i].bz);
        memmove(&g_rows[i], &g_rows[i + 1],
                (g_nrows - i - 1) * sizeof(*g_rows));
        g_nrows--;
    }
    return st_wait(NL_OP_DELETE, (int)h, NULL, 0);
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
    int32_t *gone;
    size_t   drop, k;
    int      rc;

    (void)ctx;
    if (g_nrows <= size) return CMT_OK;
    drop = g_nrows - (size_t)size;
    gone = malloc(drop * sizeof(*gone));
    if (gone == NULL) return CMT_FAULT;
    for (k = 0; k < drop; k++) {
        gone[k] = (int32_t)g_rows[k].h;
        free(g_rows[k].bz);
    }
    memmove(&g_rows[0], &g_rows[drop], (g_nrows - drop) * sizeof(*g_rows));
    g_nrows -= drop;
    rc = st_wait(NL_OP_DELETE_MANY, 0, gone, drop * sizeof(*gone));
    free(gone);
    return rc;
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
    copy = malloc(len);
    if (copy == NULL) return CMT_FAULT;
    memcpy(copy, bz, len);
    if (g_nrecs == g_recs_cap) {
        size_t    cap = g_recs_cap ? g_recs_cap * 2 : 4;
        nl_rec_t *r = realloc(g_recs, cap * sizeof(*r));

        if (r == NULL) { free(copy); return CMT_FAULT; }
        g_recs = r;
        g_recs_cap = cap;
    }
    g_recs[g_nrecs].seq     = next;
    g_recs[g_nrecs].cleared = false;
    g_recs[g_nrecs].bz      = copy;
    g_recs[g_nrecs].n       = len;
    g_nrecs++;
    *seq = next;
    return st_wait(NL_OP_PUT, 1000000 + (int)next, copy, len);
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

static int st_clear_records(void *ctx)
{
    (void)ctx;
    for (size_t i = 0; i < g_nrecs; i++) g_recs[i].cleared = true;
    return st_wait(NL_OP_PUT, 2000000, "cleared", 7);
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
    t.save_light_block        = st_save;
    t.delete_light_block      = st_delete;
    t.light_block             = st_light_block;
    t.last_light_block_height = st_last;
    t.first_light_block_height = st_first;
    t.light_block_before      = st_before;
    t.prune                   = st_prune;
    t.size                    = st_size;
    t.save_attack_record      = st_save_record;
    t.attack_records          = st_records;
    t.clear_attack_records    = st_clear_records;
    t.attack_record           = st_record;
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

/* ── the memory provider ─────────────────────────────────────────────── */

static int mem_chain_id(void *ctx, const uint8_t **out, size_t *out_len)
{
    (void)ctx;
    if (out == NULL || out_len == NULL) return CMT_FAULT;
    *out     = g_chain;
    *out_len = g_chain_len;
    return CMT_OK;
}

static void perr(cmt_light_provider_error_t *err, int code, int reason)
{
    if (err != NULL) { err->code = code; err->reason = reason; }
}

static int mem_light_block(void *ctx, int64_t height,
                           cmt_light_block_buf_t *out,
                           cmt_light_provider_error_t *err)
{
    nl_prov_t *p = ctx;
    bool       primary;
    uint8_t   *buf;
    int        len, rc;

    perr(err, CMT_LIGHT_PROVIDER_ERR_NONE, CMT_OK);
    if (p == NULL || out == NULL || height < 0) return CMT_FAULT;
    (void)cmt_light_block_buf_reset(out);
    if (height == 0) height = p->tip;
    if (height > p->tip) {
        perr(err, CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH, CMT_OK);
        return CMT_REJECT;
    }
    len = nl_mem_len_js((int)height);
    if (len < 0) {
        perr(err, CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND, CMT_OK);
        return CMT_REJECT;
    }
    primary = (size_t)(p - g_prov) == g_primary;
    if (primary) g_fetch_primary++; else g_fetch_witness++;
    if (nl_wait(primary ? g_wait_primary : g_wait_witness,
                primary ? NL_SITE_PRIMARY : NL_SITE_WITNESS, NL_OP_PUT, 0,
                NULL, 0) != 0) {
        perr(err, CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE, CMT_OK);
        return CMT_REJECT;
    }
    buf = malloc((size_t)len);
    if (buf == NULL) return CMT_FAULT;
    if (nl_mem_copy_js((int)height, buf, len) != len) {
        free(buf);
        return CMT_FAULT;
    }
    rc = cmt_light_block_decode(buf, (size_t)len, CMT_BLOCK_PROTOCOL, out);
    free(buf);
    if (rc != CMT_OK) {
        perr(err, CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK, rc);
        return CMT_REJECT;
    }
    return CMT_OK;
}

static int mem_report(void *ctx, const cmt_pb_evidence_t *ev)
{
    (void)ev;
    return ctx == NULL ? CMT_FAULT : CMT_OK;
}

/* ══ exports ════════════════════════════════════════════════════════════ */

static void alloc_out(void)
{
    if (g_out == NULL) g_out = cmt_light_block_buf_new();
}

/* nl_init: install the Asyncify probe. 0. Call first, once; then
 * nl_stack_paint if the C stack's depth is wanted. */
EMSCRIPTEN_KEEPALIVE int nl_init(void)
{
    if (!g_probe_installed) {
        nl_probe_install();
        g_probe_installed = true;
    }
    return 0;
}

/* The page's scratch buffer (chain id, hashes, host, pin text, the IndexedDB
 * name). NL_IO_BYTES bytes. */
EMSCRIPTEN_KEEPALIVE uint8_t *nl_io(void) { return g_io; }

/* nl_set_chain(len): the chain id is io[0..len). 1..64 bytes; the session
 * kind needs exactly 32. */
EMSCRIPTEN_KEEPALIVE int nl_set_chain(int len)
{
    if (len < 1 || (size_t)len > NL_CHAIN_MAX) return -1;
    memcpy(g_chain, g_io, (size_t)len);
    g_chain_len = (size_t)len;
    return 0;
}

/* nl_set_option(id, value): 1 pruning size, 2 max verify steps, 3 minimum
 * init agreement, 4 trace cap, 5 skipping cache cap, 6 backwards cap, 7
 * verification mode (1 sequential, 2 skipping), 8 trusting period in
 * seconds. -1 for a value out of range or an unknown id. Before nl_start. */
EMSCRIPTEN_KEEPALIVE int nl_set_option(int id, double value)
{
    if (value < 0) return -1;
    switch (id) {
    case 1: g_opt_pruning   = (uint64_t)value; return 0;
    case 2: g_opt_verify    = (uint64_t)value; return value >= 1 ? 0 : -1;
    case 3: g_opt_min_agree = (uint64_t)value; return 0;
    case 4: g_opt_trace     = (uint64_t)value; return value >= 1 ? 0 : -1;
    case 5: g_opt_cache     = (uint64_t)value; return value >= 1 ? 0 : -1;
    case 6: g_opt_backwards = (uint64_t)value; return value >= 1 ? 0 : -1;
    case 7: g_opt_mode      = (int)value;
            return (g_opt_mode == 1 || g_opt_mode == 2) ? 0 : -1;
    case 8: g_opt_period_ns = (int64_t)value * 1000000000LL;
            return value >= 1 ? 0 : -1;
    default: return -1;
    }
}

/* nl_set_waits(primary, witness, store): what a provider answer of the
 * primary / of a witness (memory kind only) and a store write wait for
 * (0 nothing, 1 a macrotask, 2 an IndexedDB transaction — store only). With
 * the store at 2 the database name is the NUL-terminated string at io[0].
 * 0 on success; -1 a value out of range; -2 IndexedDB is not there (node). */
EMSCRIPTEN_KEEPALIVE int nl_set_waits(int primary, int witness, int store)
{
    if (primary < 0 || primary > 1 || witness < 0 || witness > 1 ||
        store < 0 || store > 2) return -1;
    if (store == NL_WAIT_IDB) {
        g_io[NL_IO_BYTES - 1] = '\0';
        if (nl_idb_open_js((const char *)g_io) != 0) return -2;
    }
    g_wait_primary = primary;
    g_wait_witness = witness;
    g_wait_store   = store;
    return 0;
}

static nl_prov_t *prov_new(int kind)
{
    nl_prov_t *p;

    if (g_nprov >= NL_MAX_PROV) return NULL;
    p = &g_prov[g_nprov++];
    memset(p, 0, sizeof(*p));
    p->kind = kind;
    return p;
}

/* nl_add_session(port): a session provider. The host (NUL-terminated, an
 * address as the client library takes it) is at io[0..64), the server key
 * pin as 128 hex characters (SHA3-512 of the node's ML-DSA-87 key) at
 * io[64..]. The chain id must be set and 32 bytes. Returns the provider's
 * index, -1 on a refusal. Nothing connects here. */
EMSCRIPTEN_KEEPALIVE int nl_add_session(int port)
{
    nl_prov_t            *p;
    nodus_client_config_t cfg;
    char                  hex[129];

    if (g_chain_len != 32 || port < 1 || port > 65535) return -1;
    g_io[63] = '\0';
    memcpy(hex, g_io + 64, 128);
    hex[128] = '\0';
    p = prov_new(1);
    if (p == NULL) return -1;
    snprintf(p->host, sizeof(p->host), "%s", (const char *)g_io);
    p->port = port;
    if (qgp_fp_hex_to_raw(hex, p->pin.bytes) != 0) { g_nprov--; return -1; }
    memcpy(p->id, p->pin.bytes, sizeof(p->pin.bytes));
    p->id_len = sizeof(p->pin.bytes);
    if (g_id == NULL) {
        g_id = calloc(1, sizeof(*g_id));
        if (g_id == NULL || nodus_identity_generate(g_id) != 0) {
            free(g_id);
            g_id = NULL;
            g_nprov--;
            return -1;
        }
    }
    p->client = calloc(1, sizeof(*p->client));
    if (p->client == NULL) { g_nprov--; return -1; }
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.servers[0].ip, sizeof(cfg.servers[0].ip), "%s", p->host);
    cfg.servers[0].port        = (uint16_t)port;
    cfg.server_count           = 1;
    cfg.auto_reconnect         = false;       /* the trial runs are short */
    cfg.pinned_server_fps      = &p->pin;
    cfg.pinned_server_fp_count = 1;
    memcpy(cfg.chain_id, g_chain, sizeof(cfg.chain_id));
    cfg.has_chain_id           = true;
    if (nodus_client_init(p->client, &cfg, g_id) != 0) {
        free(p->client);
        p->client = NULL;
        g_nprov--;
        return -1;
    }
    p->client_inited = true;
    if (nodus_light_provider_init(&p->lp, p->client, g_chain, g_chain_len,
                                  CMT_BLOCK_PROTOCOL, &p->table) != CMT_OK) {
        nodus_client_close(p->client);
        free(p->client);
        p->client = NULL;
        g_nprov--;
        return -1;
    }
    return (int)(p - g_prov);
}

/* nl_add_memory(tip): a memory provider over Module.nlFile; `tip` the
 * latest height it reports (0: the file's last). Its identity is made from
 * its index. Returns its index, -1 on a refusal. */
EMSCRIPTEN_KEEPALIVE int nl_add_memory(int tip)
{
    nl_prov_t *p;

    if (g_chain_len < 1) return -1;
    p = prov_new(2);
    if (p == NULL) return -1;
    if (tip <= 0) tip = nl_mem_count_js();       /* the file's last height */
    if (tip < 1 || nl_mem_len_js(tip) < 0) { g_nprov--; return -1; }
    p->tip   = tip;
    p->ready = true;
    snprintf((char *)p->id, sizeof(p->id), "nl-memory-provider-%02u",
             (unsigned)(p - g_prov));
    p->id_len = CMT_LIGHT_CLIENT_PEER_ID_MAX;
    p->table.ctx             = p;
    p->table.chain_id        = mem_chain_id;
    p->table.light_block     = mem_light_block;
    p->table.report_evidence = mem_report;
    return (int)(p - g_prov);
}

/* nl_mem_set_tip(i, tip): the latest height memory provider i reports. */
EMSCRIPTEN_KEEPALIVE int nl_mem_set_tip(int i, int tip)
{
    if (i < 0 || (size_t)i >= g_nprov || g_prov[i].kind != 2 || tip < 1)
        return -1;
    g_prov[i].tip = tip;
    return 0;
}

/* nl_connect(i): connect session provider i (ASYNC). 0 ready, -1 failed.
 * One call at a time per module instance: Asyncify allows one suspended call
 * (the plan's M5). */
EMSCRIPTEN_KEEPALIVE int nl_connect(int i)
{
    nl_prov_t *p;

    if (i < 0 || (size_t)i >= g_nprov || g_prov[i].kind != 1) return -1;
    p = &g_prov[i];
    if (p->ready) return 0;
    if (nodus_client_connect(p->client) != 0) return -1;
    p->ready = true;
    return 0;
}

/* ── the root (nodus-light.c root_auto, K25-12) and the client ───────── */

static int block_summary(const cmt_light_block_buf_t *b, int64_t *height,
                         uint8_t hash[CMT_TMHASH_SIZE])
{
    const cmt_header_t *h;

    if (b == NULL || b->lb.signed_header == NULL ||
        b->lb.signed_header->header == NULL) return -1;
    h = b->lb.signed_header->header;
    if (cmt_header_hash(h, hash) != CMT_OK) return -1;
    *height = h->height;
    return 0;
}

/* nl_root_auto: the automatic root as nodus-light's root_auto takes it
 * (nodus/tools/nodus-light.c:1840-1935): the first ready provider gives its
 * latest block, height H; the target is H - 2 (H when H <= 2); EVERY ready
 * provider is asked for the target; at least 2 answers, all with one header
 * hash. Silence and an answer that does not decode count neither way. The
 * (height, hash) stay in the module (nl_root_height, io[0..64) = the hash).
 * Returns the number of answers (>= 2); -1 no ready provider; -2 the first
 * gave no latest block; -3 two hashes differ (nothing is taken, no
 * majority); -4 fewer than 2 answers; -5 a local fault. ASYNC. */
EMSCRIPTEN_KEEPALIVE int nl_root_auto(void)
{
    cmt_light_provider_error_t pe;
    uint8_t                    hash[CMT_TMHASH_SIZE], first_hash[CMT_TMHASH_SIZE];
    int64_t                    latest = 0, h = 0, target;
    size_t                     first = g_nprov;
    int                        answers = 0, rc;

    alloc_out();
    if (g_out == NULL) return -5;
    for (size_t i = 0; i < g_nprov; i++) {
        if (g_prov[i].ready) { first = i; break; }
    }
    if (first == g_nprov) return -1;
    g_primary = first;
    memset(&pe, 0, sizeof(pe));
    rc = g_prov[first].table.light_block(g_prov[first].table.ctx, 0, g_out, &pe);
    if (rc == CMT_FAULT) return -5;
    if (rc != CMT_OK || block_summary(g_out, &latest, hash) != 0 || latest <= 0)
        return -2;
    target = latest > 2 ? latest - 2 : latest;
    for (size_t i = 0; i < g_nprov; i++) {
        if (!g_prov[i].ready) continue;
        memset(&pe, 0, sizeof(pe));
        rc = g_prov[i].table.light_block(g_prov[i].table.ctx, target, g_out, &pe);
        if (rc == CMT_FAULT) return -5;
        if (rc != CMT_OK) continue;
        if (block_summary(g_out, &h, hash) != 0 || h != target) continue;
        if (answers == 0) {
            memcpy(first_hash, hash, CMT_TMHASH_SIZE);
        } else if (memcmp(first_hash, hash, CMT_TMHASH_SIZE) != 0) {
            return -3;
        }
        answers++;
    }
    if (answers < 2) return -4;
    g_root_height = target;
    memcpy(g_root_hash, first_hash, CMT_TMHASH_SIZE);
    memcpy(g_io, g_root_hash, CMT_TMHASH_SIZE);
    return answers;
}

EMSCRIPTEN_KEEPALIVE double nl_root_height(void) { return (double)g_root_height; }

static void client_drop(void)
{
    cmt_light_client_free(g_client);
    g_client = NULL;
}

/* nl_start(height): build the light client on the root (height, the hash at
 * io[0..64), both the page's; K25-1). The first ready provider is the
 * primary, every other ready provider a witness, in index order. The store
 * is the in-memory one. 0 on success, -1 refused (nl_error_name says why),
 * -2 nothing to start with. ASYNC (the constructor fetches). */
EMSCRIPTEN_KEEPALIVE int nl_start(double height)
{
    cmt_light_client_options_t opts;
    cmt_light_trust_options_t  trust;
    cmt_light_client_peer_t    prim, wit[NL_MAX_PROV];
    cmt_light_store_t          st = store_table();
    size_t                     nw = 0, first = g_nprov;
    int                        rc;

    alloc_out();
    if (g_out == NULL) return -2;
    client_drop();
    for (size_t i = 0; i < g_nprov; i++) {
        if (!g_prov[i].ready) continue;
        if (first == g_nprov) {
            first = i;
            memset(&prim, 0, sizeof(prim));
            prim.provider = g_prov[i].table;
            prim.id       = g_prov[i].id;
            prim.id_len   = g_prov[i].id_len;
        } else {
            memset(&wit[nw], 0, sizeof(wit[nw]));
            wit[nw].provider = g_prov[i].table;
            wit[nw].id       = g_prov[i].id;
            wit[nw].id_len   = g_prov[i].id_len;
            nw++;
        }
    }
    if (first == g_nprov || nw < 1) return -2;
    g_primary = first;

    cmt_light_client_options_default(&opts);
    opts.verification_mode   = g_opt_mode;
    opts.pruning_size        = g_opt_pruning;
    opts.min_init_agreement  = (size_t)g_opt_min_agree;
    opts.max_trace_len       = g_opt_trace;
    opts.max_verify_steps    = g_opt_verify;
    opts.max_skipping_cache  = g_opt_cache;
    opts.max_backwards_steps = g_opt_backwards;
    memset(&trust, 0, sizeof(trust));
    trust.period   = g_opt_period_ns;
    trust.height   = (int64_t)height;
    trust.hash     = g_io;
    trust.hash_len = CMT_TMHASH_SIZE;
    memset(&g_err, 0, sizeof(g_err));
    rc = cmt_light_client_new(g_chain, g_chain_len, &trust, &prim, wit, nw,
                              &st, &opts, &g_client, &g_err);
    return rc == CMT_OK ? 0 : -1;
}

/* nl_update(now_seconds, now_nanos): one cmt_light_client_update with the
 * page's `now`. 1 advanced, 0 not advanced, -1 refused (nl_error_name),
 * -2 no client. ASYNC. */
EMSCRIPTEN_KEEPALIVE int nl_update(double now_seconds, int now_nanos)
{
    cmt_time_t now;
    bool       advanced = false;
    int        rc;

    if (g_client == NULL || g_out == NULL) return -2;
    now.seconds = (int64_t)now_seconds;
    now.nanos   = now_nanos;
    memset(&g_err, 0, sizeof(g_err));
    rc = cmt_light_client_update(g_client, now, g_out, &advanced, &g_err);
    if (rc != CMT_OK) return -1;
    return advanced ? 1 : 0;
}

/* The newest trusted block: its height (-1 none), and its header hash into
 * io[0..64) (0 on success). */
EMSCRIPTEN_KEEPALIVE double nl_trusted_height(void)
{
    int64_t h = -1;

    if (g_client == NULL) return -1;
    if (cmt_light_client_last_trusted_height(g_client, &h) != CMT_OK) return -1;
    return (double)h;
}

EMSCRIPTEN_KEEPALIVE int nl_trusted_hash(void)
{
    cmt_light_client_error_t e;
    int64_t                  h = 0;
    uint8_t                  hash[CMT_TMHASH_SIZE];

    if (g_client == NULL) return -1;
    alloc_out();
    if (g_out == NULL) return -1;
    memset(&e, 0, sizeof(e));
    if (cmt_light_client_trusted_light_block(g_client, 0, g_out, &e) != CMT_OK ||
        block_summary(g_out, &h, hash) != 0) return -1;
    memcpy(g_io, hash, CMT_TMHASH_SIZE);
    return 0;
}

/* ── the last error ──────────────────────────────────────────────────── */

#define ERRN(x) case CMT_LIGHT_CLIENT_ERR_##x: return #x

static const char *err_name(int code)
{
    switch (code) {
    ERRN(NONE); ERRN(INVALID_TRUST_OPTIONS); ERRN(NO_WITNESSES);
    ERRN(WITNESS_WRONG_CHAIN); ERRN(INVALID_TRUST_LEVEL); ERRN(INVALID_OPTIONS);
    ERRN(VERIFICATION_FAILED); ERRN(VERIFIER); ERRN(PROVIDER);
    ERRN(INVALID_LIGHT_BLOCK); ERRN(HASH_MISMATCH); ERRN(INVALID_COMMIT);
    ERRN(CONFLICTING_HEADERS); ERRN(PROPOSER_PRIORITIES_DIVERGE);
    ERRN(INIT_AGREEMENT_SHORT); ERRN(NO_HEADERS); ERRN(UNVERIFIED_HEIGHT);
    ERRN(BAD_HEIGHT); ERRN(NOT_FOUND); ERRN(STORE); ERRN(REFUSED_CLEANUP);
    ERRN(LIGHT_CLIENT_ATTACK); ERRN(SHORT_TRACE); ERRN(CAP_TRACE);
    ERRN(CAP_VERIFY_STEPS); ERRN(CAP_SKIPPING_CACHE); ERRN(CAP_BACKWARDS_STEPS);
    ERRN(FAILED_HEADER_CROSS_REFERENCING); ERRN(WITNESS_BEHIND);
    ERRN(ATTACK_LOCKED);
    default: return "UNKNOWN";
    }
}

/* The name of the last client error (a static string; "NONE" when none). */
EMSCRIPTEN_KEEPALIVE const char *nl_error_name(void)
{
    return err_name(g_err.code);
}

/* The last error's fields: 0 code, 1 reason, 2 verifier code, 3 provider
 * code, 4 witness index. */
EMSCRIPTEN_KEEPALIVE int nl_error_field(int k)
{
    switch (k) {
    case 0: return g_err.code;
    case 1: return g_err.reason;
    case 2: return g_err.verify.code;
    case 3: return g_err.provider.code;
    case 4: return (int)g_err.witness_index;
    default: return -1;
    }
}

/* ── one signature check, for the page to time ───────────────────────── */

static uint8_t g_vpk[QGP_DSA87_PUBLICKEYBYTES];
static uint8_t g_vsig[QGP_DSA87_SIGNATURE_BYTES];
static size_t  g_vsiglen;
static uint8_t g_vmsg[96];

/* nl_verify_prepare: a key pair from a FIXED seed (a measurement fixture,
 * not a wallet key) and one signature over a fixed 96-byte message. 0. */
EMSCRIPTEN_KEEPALIVE int nl_verify_prepare(void)
{
    uint8_t seed[32];
    uint8_t sk[QGP_DSA87_SECRETKEYBYTES];
    int     rc;

    memset(seed, 0x4C, sizeof(seed));
    for (size_t i = 0; i < sizeof(g_vmsg); i++) g_vmsg[i] = (uint8_t)(i * 7u + 3u);
    rc = qgp_dsa87_keypair_derand(g_vpk, sk, seed);
    if (rc == 0) {
        rc = qgp_dsa87_sign(g_vsig, &g_vsiglen, g_vmsg, sizeof(g_vmsg), sk);
    }
    qgp_secure_memzero(sk, sizeof(sk));
    return rc == 0 ? 0 : -1;
}

/* nl_verify_run(n): n checks of that signature with qgp_dsa87_verify, the
 * function the light client's commit verification calls
 * (shared/dnac/cmt_validation.c:256). Returns how many passed (n). */
EMSCRIPTEN_KEEPALIVE int nl_verify_run(int n)
{
    int ok = 0;

    for (int i = 0; i < n; i++) {
        if (qgp_dsa87_verify(g_vsig, g_vsiglen, g_vmsg, sizeof(g_vmsg), g_vpk) == 0)
            ok++;
    }
    return ok;
}

/* ── counters and probes ─────────────────────────────────────────────── */

static uint32_t *g_paint_lo;
static size_t    g_paint_depth_at;

/* nl_stack_paint: fill the unused stack with a pattern (see the header). */
EMSCRIPTEN_KEEPALIVE int nl_stack_paint(void)
{
    uintptr_t end = (uintptr_t)emscripten_stack_get_end();
    uintptr_t cur = (uintptr_t)emscripten_stack_get_current();
    uintptr_t top = cur > 1024 ? cur - 1024 : cur;

    end = (end + 3u) & ~(uintptr_t)3u;
    top &= ~(uintptr_t)3u;
    if (top <= end) return -1;
    for (uint32_t *p = (uint32_t *)end; (uintptr_t)p < top; p++) *p = 0xA5A5A5A5u;
    g_paint_lo = (uint32_t *)end;
    g_paint_depth_at = (size_t)((uintptr_t)emscripten_stack_get_base() - cur);
    return 0;
}

static double stack_highwater(void)
{
    uint32_t *p = g_paint_lo;
    uintptr_t base = (uintptr_t)emscripten_stack_get_base();

    if (p == NULL) return -1;
    while ((uintptr_t)p < base && *p == 0xA5A5A5A5u) p++;
    return (double)(base - (uintptr_t)p);
}

/* nl_counter(id): 0 primary fetches (memory kind) since the last reset, 1
 * witness fetches, 2 store writes, 3 waits made by C, 4 allocated bytes now,
 * 5 allocated bytes, peak, 6 sbrk now, 7 sbrk peak, 8 wasm memory size, 9
 * the C stack's deepest use from its base (needs nl_stack_paint), 10 stack
 * depth at the paint, 11 sizeof(cmt_light_block_buf_t), 12
 * sizeof(nodus_client_t), 13 the C stack's size, 14 stored rows, 15 bytes of
 * the stored rows. -1 for an unknown id. */
EMSCRIPTEN_KEEPALIVE double nl_counter(int id)
{
    double s = 0;

    switch (id) {
    case 0:  return (double)g_fetch_primary;
    case 1:  return (double)g_fetch_witness;
    case 2:  return (double)g_store_writes;
    case 3:  return (double)g_waits;
    case 4:  return (double)g_alloc_cur;
    case 5:  acc_sample(); return (double)g_alloc_peak;
    case 6:  return (double)(uintptr_t)sbrk(0);
    case 7:  acc_sample(); return (double)g_sbrk_peak;
    case 8:  return (double)emscripten_get_heap_size();
    case 9:  return stack_highwater();
    case 10: return (double)g_paint_depth_at;
    case 11: return (double)sizeof(cmt_light_block_buf_t);
    case 12: return (double)sizeof(nodus_client_t);
    case 13: return (double)((uintptr_t)emscripten_stack_get_base() -
                             (uintptr_t)emscripten_stack_get_end());
    case 14: return (double)g_nrows;
    case 15: for (size_t i = 0; i < g_nrows; i++) s += (double)g_rows[i].n;
             return s;
    default: return -1;
    }
}

/* nl_reset_counters: the fetch, write and wait counts to 0 and the two
 * peaks to what they are now. */
EMSCRIPTEN_KEEPALIVE void nl_reset_counters(void)
{
    g_fetch_primary = g_fetch_witness = g_store_writes = g_waits = 0;
    g_alloc_peak = g_alloc_cur;
    g_sbrk_peak = (size_t)(uintptr_t)sbrk(0);
}

/* nl_probe_read(site, what): the Asyncify probe: what 0 the most bytes an
 * unwind used at that site, 1 how many unwinds. nl_probe_reset clears it. */
EMSCRIPTEN_KEEPALIVE double nl_probe_read(int site, int what)
{
    return nl_probe_get(site, what);
}

EMSCRIPTEN_KEEPALIVE void nl_probe_reset(void) { nl_probe_clear(); }

/* nl_reset (ASYNC): forget the client, the providers (their sessions are
 * closed) and the store; the options, the chain id and the waits stay. */
EMSCRIPTEN_KEEPALIVE int nl_reset(void)
{
    client_drop();
    for (size_t i = 0; i < g_nprov; i++) {
        if (g_prov[i].kind == 1 && g_prov[i].client != NULL) {
            nodus_client_close(g_prov[i].client);
            free(g_prov[i].client);
        }
    }
    memset(g_prov, 0, sizeof(g_prov));
    g_nprov = 0;
    g_primary = (size_t)-1;
    store_clear();
    cmt_light_block_buf_free(g_out);
    g_out = NULL;
    return 0;
}

/* nl_idb_drop (ASYNC): delete the IndexedDB database nl_set_waits opened. */
EMSCRIPTEN_KEEPALIVE int nl_idb_drop(void)
{
    return nl_idb_drop_js();
}
