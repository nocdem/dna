/**
 * @file nodus/tools/nodus-light.c
 * @brief nodus-light — the light client as a program: it follows the
 *        Nodus chain over pinned TCP 4001 sessions with the cometbft
 *        light client port (shared/dnac/cmt_light_client.h), executing
 *        no block.
 *
 * Usage:
 *   nodus-light run --data <dir>          ← the normal case: nothing else
 *   nodus-light run --data <dir> [--trust-height H --trust-hash HEX]
 *                   [--node host:port:pinfp]... [--interval S] [--chain-id HEX]
 *   nodus-light status --data <dir> [--chain-id HEX]
 *   nodus-light clear-attack --data <dir> [--node host:port:pinfp]... [--chain-id HEX]
 *   nodus-light storage init|check|consent <code>|run|status --data <dir>
 *                       [--node host:port:pinfp]... [--chain-id HEX]
 *   (--chain-id: 64 hex; default the compiled testnet chain — another chain,
 *    e.g. a local harness or a new genesis, passes its id with its --node list)
 *   --trust-height / --trust-hash are an operator's own root (K25-1); an
 *   ordinary user never types them (K25-12, THE TRUST ROOT below).
 *
 * ── THE STORAGE ROLE (`nodus-light storage ...`) ───────────────────────
 * The same program can also be a LIGHT STORAGE NODE: it keeps and serves
 * assigned segment files of the chain and fetches the fresh blocks of the last
 * days, behind a forwarded TCP port 4004 (plan docs/plans/approved/2026-12-23-
 * light-storage-node.md; commands in tools/nodus_light_storage_cmd.h):
 *   init     the folder, the node key (<dir>/identity, NEVER overwritten),
 *            storage.db, <dir>/segments and its marker of the chain
 *   check    can other computers reach this one on port 4004? (reachable /
 *            not reachable / not enough answers: exit 0 / 3 / 4)
 *   consent  sign the registration text for the code Nodus Connect shows, only
 *            when the check says reachable; the text goes to stdout or --out
 *   run      the two threads: the CHAIN thread (this light client, the 4001
 *            sessions with the NODE key, the proofs) and the HOST thread (the
 *            4004 host, the files, the downloader); Ctrl-C ends both in order
 *   status   what the running node writes to <dir>/storage.status, read
 *            without touching storage.db
 * `run`, `status` and `clear-attack` above behave as they always did; the
 * functions they share with the storage role (light_core_*, nodus_light_core.h)
 * print through light_printf, which is printf unless the storage role has
 * switched the console off (its lines then go to the log).
 *
 * ── WHAT IT IS BUILT ON ────────────────────────────────────────────────
 *   · the light client (cmt_light_client.{h,c}) with its detector, the
 *     SQLite light store (cmt_light_store.{h,c}) and the pinned provider
 *     over `dnac_light_block` (nodus/src/client/nodus_light_provider.h).
 *   · ONE nodus_client_t per node, each with exactly ONE server and that
 *     server's key pin; the provider refuses an unpinned client (Kurultay
 *     #25 item 8, "never an unpinned provider"). The provider identity the
 *     light client counts agreement by is the pin (item 9 R2).
 *   · the session's own identity is a fresh ML-DSA-87 key generated in
 *     memory for each run and never written: it only authenticates THIS
 *     client to the node; trust comes from the pins and the light client's
 *     checks, never from it. It is kept in memory for the run (a node
 *     added by the refresh below opens its session with it) and cleared
 *     when the program stops.
 *
 * ── GOVERNING RECORDS ──────────────────────────────────────────────────
 * docs/plans/decisions/2026-10-16-kurultay-25-summary.md:
 *   · K25-12 (operator 2026-10-19), AMENDING K25-1: the end user types
 *     nothing — with no operator root and no usable stored block, the
 *     root comes from the pinned nodes (THE TRUST ROOT below). Operator
 *     input (--trust-height / --trust-hash, from any source the operator
 *     chooses) stays, K25-1. The release default checkpoint of K25-1 is
 *     not carried (nodus_light_checkpoint.h). The library's own "≥ 2
 *     peers agree" init rule still runs on every root.
 *   · K25-2 trusting period 48 h (NODUS_LIGHT_TRUSTING_PERIOD_NS).
 *   · item 8 pinned 4001 providers only.
 *   · item 9 / D20 ONE client object per store prefix: `run` and
 *     `clear-attack` hold an exclusive lock on <dir> for their lifetime
 *     (qgp_platform_acquire_identity_lock — <dir>/identity.lock), so two
 *     processes can never open two client objects on the same store.
 *   · K25-10 a detected attack locks the client until the operator runs
 *     `clear-attack`; `run` keeps calling Update while locked, because a
 *     record whose store write failed is written again at the start of
 *     every locked call (cmt_light_client.h D20).
 *   · K25-11 the node list is refreshed from the VERIFIED validator set
 *     only (THE NODE-LIST REFRESH below).
 * docs/plans/decisions/2026-10-16-dnac-light-block-rpc.md — the RPC.
 *
 * ── THE TRUST ROOT (K25-1 operator input, K25-12 automatic) ────────────
 * `run` picks its root in this order (root_pick):
 *   1. --trust-height / --trust-hash given → that root (operator input).
 *   2. the store holds an UNCLEARED attack record → the store, locked: no
 *      new root is taken over a lock (K25-10); the operator runs
 *      `clear-attack` first. (cmt_light_client_new would refuse the
 *      locked store anyway, cmt_light_client.h D20.)
 *   3. the store's latest block is still inside the 48 h trusting period
 *      (cmt_light_header_expired, the reference's HeaderExpired) → resume
 *      from it.
 *   4. otherwise — an empty store, or a stored block that has expired —
 *      the AUTOMATIC ROOT (root_auto): the primary (the first pinned node
 *      that connected) gives its latest light block, height H; the target
 *      is T = H − 2 (H when H ≤ 2), a little below the tip so every node
 *      holds it; EVERY connected node of the compiled / --node list —
 *      never a node added by the refresh (none exists yet: the refresh
 *      runs only after the client is built) — is asked for the light
 *      block at T, decoded by its provider (cmt_light_block_decode with
 *      CMT_BLOCK_PROTOCOL), and its header hash taken (cmt_header_hash).
 *        · ≥ 2 answers, all the same hash → the root is (T, that hash).
 *        · fewer than 2 answers → nothing is taken; the whole step runs
 *          again after the update interval (the user does not restart).
 *        · ANY two different hashes → the program STOPS, non-zero. No
 *          majority is taken.
 *      Silence (no answer, not found, too high) and an answer that does
 *      not decode are not answers; they count neither for nor against.
 *      The client is then built with cmt_light_client_new over (T, hash)
 *      exactly as for operator input, so the library checks the
 *      primary's block at T against the hash, runs its own ≥ 2 agreement
 *      and handles an expired store as the reference does (a stored block
 *      the primary still confirms is kept; one it does not is removed,
 *      confirm_reroot). From the root on every block is verified by the
 *      light client itself.
 *   Requests: this step sends two to the primary (latest, then T) and one
 *   to each other node per attempt; cmt_light_client_new then asks the
 *   primary for T again (and, on an expired store, for the stored height
 *   first) and the witnesses for T. A node's dnac_light_block limit is a
 *   NODE-WIDE token bucket of 4, refilled 4/s, shared by every client
 *   (nodus_witness_handlers.h NODUS_LIGHT_BLOCK_RATE_PER_SEC): a node at
 *   its limit answers RATE_LIMITED, which the provider maps to
 *   NO_RESPONSE (nodus_light_provider.h, BUGS Z-45) — silence here, and
 *   retried (auto_construct_retryable).
 *
 * ── THE NODE-LIST REFRESH (K25-11, operator 2026-10-19) ────────────────
 * Every NODUS_LIGHT_REFRESH_EVERY_S (first NODUS_LIGHT_REFRESH_FIRST_S
 * after start) `run` asks ONE connected node — rotating over the table —
 * for `dnac_roster` (nodus_witness_handlers.c handle_dnac_roster: per row
 * the ML-DSA-87 key, the validator's own signed "<host>:<witness port>"
 * address). A row is ADDED only when its key is, byte for byte, the key
 * of a validator in the validator set of the light client's latest
 * trusted light block — a set this client verified itself (> 2/3 of the
 * trusted power signed it), never the answering node's word. The pin of
 * the added node is SHA3-512 of that verified key (= nodus_fingerprint,
 * nodus_sign.c; the consensus key IS the node identity key,
 * nodus_witness_cmt_node.c `memcpy(n->pv->pub_key,
 * w->host->identity->pk.bytes`). The address is still the node's word:
 * a wrong one gives a session that fails the pin check
 * (nodus_client.c pin_check_auth_ok) — a node that cannot be reached,
 * never one that is trusted wrongly. The host part of the address is
 * kept (an IPv4 literal only — the client does no name lookup,
 * roster_addr_host); the client port is the row's witness port minus the
 * default offset (4004 → 4001; the harness's 14004 → 14001): a validator
 * using another offset, or listed by a hostname, is reached only through
 * --node. The compiled list and the
 * --node entries are never removed; added nodes are never removed either
 * (until the program stops). The light client is then REBUILT over the
 * same store (light_rebuild) — the reference has no runtime AddProvider
 * (light/client.go:856-869), and the library is not changed.
 *
 * ── THE UPDATE-REQUIRED WARNING (design 2026-10-20 §1 B) ───────────────
 * At start (on the primary) and on each node-list refresh (on the node
 * the refresh asks) `run` sends one `dnac_ruleset_info` and judges it
 * with nodus_ruleset_compat against NODUS_LIGHT_GEN_MAX, the newest
 * rule-set generation this program knows. "Update required" (the network
 * runs a newer generation) or "Update soon" (a switch to one is
 * committed), in nodus-light's own words, is logged as a WARN line once per
 * distinct (outcome, generation, next generation, next height)
 * (light_compat_judge). One node's word; it decides nothing here.
 *
 * ── THE STORE ──────────────────────────────────────────────────────────
 * <dir>/light.db, one SQLite file; the store prefix is the 32-byte chain
 * id, so a file is bound to one chain.
 *
 * ── THE CLOCK ──────────────────────────────────────────────────────────
 * `now` for the light client is this machine's wall clock (C11
 * timespec_get, UTC) — what cometbft's light client takes from
 * time.Now(). It decides only what THIS light client trusts and when it
 * calls again; it is node-local and on no consensus path. The loop's
 * waits (the Update interval, the reconnect pacing) are on the monotonic
 * clock (nodus_time_mono_ms) and decide nothing.
 *
 * ── DETERMINISM ────────────────────────────────────────────────────────
 * Nothing here enters a block, a vote, a state root or replication.
 * Nodes are visited in table order; the primary is the first that
 * connects at start.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#endif

#include "nodus/nodus.h"
#include "nodus/nodus_types.h"
#include "crypto/nodus_identity.h"
#include "client/nodus_light_provider.h"
#include "client/nodus_light_root.h"        /* the trust-root decisions    */
#include "transport/nodus_tcp.h"            /* nodus_time_mono_ms          */
#include "witness/nodus_witness_runtime.h"  /* NODUS_RT_GEN_* (macros only) */
#include "dnac/cmt_block.h"                 /* CMT_BLOCK_PROTOCOL,
                                               cmt_header_hash            */
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_light_client.h"
#include "dnac/cmt_light_detector.h"        /* the attack record's fields  */
#include "dnac/cmt_light_store.h"
#include "dnac/cmt_light_verifier.h"        /* cmt_light_header_expired    */
#include "dnac/cmt_time.h"
#include "dnac/cmt_pb.h"                    /* CMT_PB_PUBKEY_LEN           */
#include "crypto/hash/qgp_sha3.h"           /* qgp_sha3_512 — the pin      */
#include "crypto/utils/qgp_log.h"
#include "crypto/utils/qgp_platform.h"
#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard  */
#include "nodus_light_checkpoint.h"
#include "nodus_light_core.h"   /* the types and calls shared with the storage role */

#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LOG_TAG "NODUS_LIGHT"

/* ── console or log ──────────────────────────────────────────────────────
 * Every line the functions below print goes through light_printf /
 * light_fprintf (the two macros, undone before main). Normally they are
 * printf and fprintf, byte for byte. With light_set_quiet(1), the storage
 * role's setting, a line meant for stdout or stderr goes to the log instead:
 * that role prints only what its own front end chooses to. */
static _Atomic int g_light_quiet = 0;

/* One line is often printed in pieces (a hash is one call per byte), and a log
 * entry is a whole line: the pieces are collected, per thread, until the one
 * that ends the line. A longer line is cut off. */
static _Thread_local struct {
    char   text[512];
    size_t len;
} g_light_line;

static int light_vfprintf(FILE *f, const char *fmt, va_list ap)
{
    if (atomic_load(&g_light_quiet) && (f == stdout || f == stderr)) {
        char  *t   = g_light_line.text;
        size_t len = g_light_line.len;
        const size_t cap = sizeof(g_light_line.text);
        int    n   = vsnprintf(t + len, cap - len, fmt, ap);
        bool   end;

        if (n < 0) {
            t[len] = '\0';
            return n;
        }
        end = (size_t)n >= cap - len;                          /* cut off */
        len = end ? cap - 1 : len + (size_t)n;
        end = end || (len > 0 && t[len - 1] == '\n');
        if (!end) {
            g_light_line.len = len;
            return n;
        }
        while (len > 0 && (t[len - 1] == '\n' || t[len - 1] == '\r')) {
            t[--len] = '\0';
        }
        g_light_line.len = 0;
        if (len > 0) QGP_LOG_INFO(LOG_TAG, "%s", t);
        return n;
    }
    return vfprintf(f, fmt, ap);
}

static int light_fprintf(FILE *f, const char *fmt, ...)
{
    va_list ap;
    int     n;

    va_start(ap, fmt);
    n = light_vfprintf(f, fmt, ap);
    va_end(ap);
    return n;
}

static int light_printf(const char *fmt, ...)
{
    va_list ap;
    int     n;

    va_start(ap, fmt);
    n = light_vfprintf(stdout, fmt, ap);
    va_end(ap);
    return n;
}

void light_set_quiet(int quiet)
{
    atomic_store(&g_light_quiet, quiet != 0);
}

#define printf(...)  light_printf(__VA_ARGS__)
#define fprintf(...) light_fprintf(__VA_ARGS__)

/* ── constants ───────────────────────────────────────────────────────── */

/** K25-2 (operator 2026-10-16, "48 saat"): the trusting period, an
 *  operational freshness limit (not a safety bound — nothing punishes a
 *  double signer today, BUGS Z-12). Go time.Duration = nanoseconds. */
#define NODUS_LIGHT_TRUSTING_PERIOD_NS ((int64_t)48 * 3600 * 1000000000LL)

/* The four caps of cmt_light_client.h D3, which have NO default.
 *
 * MEMORY is bounded by max_verify_steps alone: one forward verification
 * keeps about 2 light-block buffers per verify step, and one buffer is
 * sizeof(cmt_light_block_buf_t) = 945 856 bytes (cmt_light_client.h D3,
 * read there from a compile-time diagnostic), so ~1.8 MiB per step.
 *
 * max_verify_steps = 32 → at most ~58 MiB per Update, well under 100 MiB.
 *   Skipping verification bisects at 9/16 (client.go:28-32): across the
 *   48 h trusting period (~35 000 blocks at a ~5 s pace) the bisection
 *   depth to reach any height is ~16 when the trusted set keeps 1/3 of
 *   the power, so 32 leaves the other half for re-runs after a primary
 *   replacement (counted against the same cap, D3). Reaching it is a
 *   named refusal (CAP_VERIFY_STEPS), never a silent stop. */
#define NODUS_LIGHT_MAX_VERIFY_STEPS    32u
/* max_trace_len = 64: the trace holds pointers into the pool, not
 *   buffers (D3), so it costs nothing; a skipping trace has at most
 *   verify steps + 1 entries, so 2 × steps is never the binding cap.
 *   (Sequential mode, where the trace is the whole gap, is not used.) */
#define NODUS_LIGHT_MAX_TRACE_LEN       64u
/* max_skipping_cache = 64: the bisection cache holds pointers; Q1
 *   appends a fetched pivot TWICE (client.go:754 and :765), so it needs
 *   2 × max_verify_steps to never bind before the step cap does. */
#define NODUS_LIGHT_MAX_SKIPPING_CACHE  64u
/* max_backwards_steps = 1024: a backwards walk uses four buffers whatever
 *   its length (D3), so this is a TIME cap, not a memory cap: 1024
 *   fetches at a node's 4/s dnac_light_block limit
 *   (NODUS_LIGHT_BLOCK_RATE_PER_SEC) is ~4.3 minutes. `run` only calls
 *   Update, which never walks backwards; the value is set because the
 *   library refuses a zero cap. */
#define NODUS_LIGHT_MAX_BACKWARDS_STEPS 1024u
/* max_clock_drift and max_block_lag are the reference defaults set by
 * cmt_light_client_options_default: 10 s each (client.go:38, :41 —
 * CMT_LIGHT_CLIENT_DEFAULT_MAX_CLOCK_DRIFT / _MAX_BLOCK_LAG). The lagging
 * witness wait is 2 × drift + lag = 30 s (detector.go:168). */

/** Default Update interval, seconds. */
#define NODUS_LIGHT_DEFAULT_INTERVAL_S  10u
#define NODUS_LIGHT_MAX_INTERVAL_S      86400u
/** The loop sleeps in slices so a stop request is seen promptly. */
#define NODUS_LIGHT_SLEEP_SLICE_MS      200u
/** A node that could not be reached at start has no read thread and so
 *  no auto-reconnect (nodus_client_connect, nodus_client.c); the loop
 *  tries it again at most this often. */
#define NODUS_LIGHT_RETRY_CONNECT_MS    60000u
/** At least two nodes: a primary and one witness (the library refuses
 *  zero witnesses, client.go:242-244; item 9 needs two agreeing ids). */
#define NODUS_LIGHT_MIN_NODES           2u
/* NODUS_LIGHT_MAX_NODES, _HOST_MAX and _CHAIN_ID_LEN: nodus_light_core.h */
#define NODUS_LIGHT_STORE_FILE          "light.db"
/** Header-hash bytes shown in a status line (hex 16 characters). */
#define NODUS_LIGHT_HASH_PREFIX_BYTES   8u

/** K25-11 — the node-list refresh period, seconds. 600 s: an epoch is
 *  DNAC_EPOCH_LENGTH = 720 blocks (dnac.h), about an hour at the ~5 s
 *  pace used above, so a validator that has entered the verified set is
 *  found within a fraction of an epoch; the cost is ONE dnac_roster
 *  request per 10 minutes to one node. Nothing depends on the value for
 *  safety: a row is added only from the verified set, whatever the
 *  period. */
#define NODUS_LIGHT_REFRESH_EVERY_S     600u
/** The first refresh, seconds after start: after the first Updates, so
 *  the set it reads is that of a recent trusted block, and soon enough
 *  that a client started from the short compiled list widens it early. */
#define NODUS_LIGHT_REFRESH_FIRST_S     30u
/** Pin bytes shown in an added node's label: "roster:" + 8 hex = 15
 *  characters, the whole of light_node_t.label[16]. */
#define NODUS_LIGHT_LABEL_PIN_BYTES     4u

/** K25-12 — the automatic root's target is this many blocks below the
 *  primary's latest height, so every node that is close to the tip holds
 *  it ("a few blocks below the tip"). At or below this height the latest
 *  block itself is the target. */
#define NODUS_LIGHT_AUTO_ROOT_BELOW_TIP 2
/** K25-12 — at least this many nodes must answer, all with the same
 *  hash, before a block is taken as the automatic root. */
#define NODUS_LIGHT_AUTO_ROOT_MIN_ANSWERS 2u

/** The update-required line's buffer (one English line of under 300
 *  characters; snprintf truncates to fit). */
#define NODUS_LIGHT_COMPAT_MSG_MAX      384u

/** The newest rule-set generation whose root composition this nodus-light
 *  knows — the maximum the update-required warning judges by. A macro
 *  from the header (generation 6, HF-9 plan §7.1, changes the application
 *  root composition, not header verification, plan §7.3, and nodus-light
 *  computes no root; generation 7, HF-10 plan §4, changes slashing,
 *  evidence, output ids and the SYSTEM composition — again not header
 *  verification, and nodus-light still computes no root; its evidence
 *  sending is HF-10 WP8's; generation 8, HF-11 plan §2.5, adds the
 *  governance ops GOV_PROPOSE / GOV_VOTE and the SYSTEM composition
 *  NDS.SYS.v9 — again not header verification, and nodus-light still
 *  computes no root), independent of the EVM flag: a build without
 *  NODUS_EVM_ENABLED (every Windows build) compiles only generations 1-2
 *  of the runtime table (nodus_witness_runtime.c GEN_SLICES), and that
 *  table does not link into the Windows program, so its count is not
 *  used here. */
#define NODUS_LIGHT_GEN_MAX             NODUS_RT_GEN_GOV
#ifdef NODUS_EVM_ENABLED
/* The EVM build's newest compiled generation is NODUS_RT_GEN_MAX: a new
 * generation stops this build until the line above is decided again. */
_Static_assert(NODUS_RT_GEN_MAX == NODUS_LIGHT_GEN_MAX,
               "a new rule-set generation: decide what nodus-light knows "
               "(NODUS_LIGHT_GEN_MAX)");
#endif

/* A roster row's key is compared with a verified validator's key byte for
 * byte; the two sizes must be the same 2592 (nodus_types.h, cmt_pb.h). */
_Static_assert(NODUS_PK_BYTES == CMT_PB_PUBKEY_LEN,
               "roster key and validator key differ in size");

/* ── stop flag ───────────────────────────────────────────────────────── */

static _Atomic int g_stop = 0;   /* an atomic: both threads of the storage role read it */

_Atomic int *light_stop_flag(void)
{
    return &g_stop;
}

#ifdef _WIN32
/* Set when main has freed everything; the console handler waits for it on
 * a close / logoff / shutdown event, after which Windows ends the
 * process as soon as the handler returns. */
static volatile LONG g_done = 0;

static BOOL WINAPI light_console_handler(DWORD type)
{
    g_stop = 1;
    if (type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT ||
        type == CTRL_SHUTDOWN_EVENT) {
        /* Windows allows a handler about 5 s for these events. */
        for (int i = 0; i < 45 && InterlockedCompareExchange(&g_done, 0, 0) == 0; i++) {
            Sleep(100);
        }
    }
    return TRUE;
}
#else
static void light_on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}
#endif

void light_install_stop_handlers(void)
{
#ifdef _WIN32
    SetConsoleCtrlHandler(light_console_handler, TRUE);
#else
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = light_on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
#endif
}

void light_mark_done(void)
{
#ifdef _WIN32
    InterlockedExchange(&g_done, 1);
#endif
}

/* ── small helpers ───────────────────────────────────────────────────── */

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode exactly `want` bytes from `hex` (2 × want characters). */
static int hex_decode_exact(const char *hex, uint8_t *out, size_t want)
{
    if (hex == NULL || strlen(hex) != want * 2u) return -1;
    for (size_t i = 0; i < want; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void print_hex(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

static int parse_u64(const char *s, uint64_t max, uint64_t *out)
{
    char *end = NULL;
    unsigned long long v;

    if (s == NULL || *s == '\0' || *s == '-' || *s == '+') return -1;
    v = strtoull(s, &end, 10);
    if (end == NULL || *end != '\0' || v > max) return -1;
    *out = (uint64_t)v;
    return 0;
}

/* The wall clock as the light client's `now` (see the file header). */
static int wall_now(cmt_time_t *out)
{
    struct timespec ts;

    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) return -1;
    out->seconds = (int64_t)ts.tv_sec;
    out->nanos   = (int32_t)ts.tv_nsec;
    return cmt_time_validate(*out) == CMT_OK ? 0 : -1;
}

static void format_utc(int64_t seconds, char *buf, size_t cap)
{
    time_t     t = (time_t)seconds;
    struct tm *tm = gmtime(&t);

    if (tm == NULL || strftime(buf, cap, "%Y-%m-%d %H:%M:%S UTC", tm) == 0) {
        snprintf(buf, cap, "%lld (unix seconds)", (long long)seconds);
    }
}

/* ── the node list ───────────────────────────────────────────────────── */

/* light_node_t: nodus_light_core.h */

/* `host:port:pinfp`, parsed from the right so a host may hold colons. */
static int parse_node_arg(const char *arg, light_node_t *out)
{
    const char *pin_sep;
    const char *port_sep;
    char        port_buf[8];
    size_t      host_len;
    size_t      port_len;
    uint64_t    port;

    memset(out, 0, sizeof(*out));
    pin_sep = strrchr(arg, ':');
    if (pin_sep == NULL || pin_sep == arg) return -1;
    port_sep = pin_sep - 1;
    while (port_sep > arg && *port_sep != ':') port_sep--;
    if (*port_sep != ':' || port_sep == arg) return -1;

    host_len = (size_t)(port_sep - arg);
    port_len = (size_t)(pin_sep - port_sep - 1);
    if (host_len >= sizeof(out->host) || port_len == 0 ||
        port_len >= sizeof(port_buf)) {
        return -1;
    }
    memcpy(out->host, arg, host_len);
    out->host[host_len] = '\0';
    memcpy(port_buf, port_sep + 1, port_len);
    port_buf[port_len] = '\0';
    if (parse_u64(port_buf, 65535u, &port) != 0 || port == 0) return -1;
    out->port = (uint16_t)port;
    if (hex_decode_exact(pin_sep + 1, out->pin.bytes,
                         sizeof(out->pin.bytes)) != 0) {
        return -1;
    }
    snprintf(out->label, sizeof(out->label), "node");
    return 0;
}

static int load_default_nodes(light_node_t *nodes, size_t cap, size_t *n)
{
    *n = 0;
    for (size_t i = 0; i < NODUS_LIGHT_DEFAULT_NODE_COUNT && i < cap; i++) {
        const nodus_light_default_node_t *d = &NODUS_LIGHT_DEFAULT_NODES[i];
        light_node_t *o = &nodes[*n];
        memset(o, 0, sizeof(*o));
        snprintf(o->label, sizeof(o->label), "%s", d->label);
        snprintf(o->host, sizeof(o->host), "%s", d->host);
        o->port = d->port;
        if (hex_decode_exact(d->pin_hex, o->pin.bytes,
                             sizeof(o->pin.bytes)) != 0) {
            fprintf(stderr, "internal: default pin of %s does not decode\n",
                    d->label);
            return -1;
        }
        (*n)++;
    }
    return 0;
}

/* ── command line ────────────────────────────────────────────────────── */

/* light_args_t: nodus_light_core.h */

static void usage(void)
{
    fprintf(stderr,
        "Usage:\n"
        "  nodus-light run --data <dir>\n"
        "      the normal case: nothing else is needed. The first start (and\n"
        "      a start after more than 48 h off) takes its starting block\n"
        "      from the built-in nodes when they all agree.\n"
        "  nodus-light run --data <dir> [--trust-height H --trust-hash HEX]\n"
        "                  [--node host:port:pinfp]... [--interval S]\n"
        "                  [--chain-id HEX]\n"
        "  nodus-light status --data <dir> [--chain-id HEX]\n"
        "  nodus-light clear-attack --data <dir> [--node host:port:pinfp]...\n"
        "                           [--chain-id HEX]\n"
        "\n"
        "  run           follow the chain as a light client (Ctrl-C stops)\n"
        "  status        the last trusted block, the lock, the attack records\n"
        "  clear-attack  the operator's clear of an attack lock\n"
        "\n"
        "  --data DIR        the light store directory (DIR/" NODUS_LIGHT_STORE_FILE ")\n"
        "  --trust-height H  optional, for an operator: your own starting\n"
        "  --trust-hash HEX  block — its height and header hash (128 hex),\n"
        "                    from any source you choose — instead of the one\n"
        "                    the nodes agree on\n"
        "  --node H:P:FP     a node (host, TCP port, 128-hex server key pin);\n"
        "                    repeat; default: the %u compiled testnet nodes on 4001\n"
        "  --interval S      seconds between updates (default %u)\n"
        "  --chain-id HEX    the chain id (64 hex); default: the compiled testnet\n"
        "                    chain. Pass the matching --node list with it.\n",
        (unsigned)NODUS_LIGHT_DEFAULT_NODE_COUNT,
        (unsigned)NODUS_LIGHT_DEFAULT_INTERVAL_S);
}

static int parse_args(int argc, char **argv, int first, bool allow_trust,
                      bool allow_nodes, bool allow_interval,
                      light_args_t *a)
{
    memset(a, 0, sizeof(*a));
    a->interval_s   = NODUS_LIGHT_DEFAULT_INTERVAL_S;
    a->chain_id_hex = NODUS_LIGHT_CHAIN_ID_HEX;

    for (int i = first; i < argc; i++) {
        const char *opt = argv[i];
        const char *val = (i + 1 < argc) ? argv[i + 1] : NULL;

        if (strcmp(opt, "--data") == 0 && val) {
            a->data_dir = val; i++;
        } else if (strcmp(opt, "--chain-id") == 0 && val) {
            a->chain_id_hex = val; i++;
        } else if (allow_trust && strcmp(opt, "--trust-height") == 0 && val) {
            if (parse_u64(val, (uint64_t)INT64_MAX, &a->trust_height) != 0 ||
                a->trust_height == 0) {
                fprintf(stderr, "--trust-height: a height >= 1 is required\n");
                return -1;
            }
            a->have_trust_height = true; i++;
        } else if (allow_trust && strcmp(opt, "--trust-hash") == 0 && val) {
            a->trust_hash_hex = val; i++;
        } else if (allow_nodes && strcmp(opt, "--node") == 0 && val) {
            if (a->n_nodes >= NODUS_LIGHT_MAX_NODES) {
                fprintf(stderr, "--node: at most %u nodes\n",
                        (unsigned)NODUS_LIGHT_MAX_NODES);
                return -1;
            }
            if (parse_node_arg(val, &a->nodes[a->n_nodes]) != 0) {
                fprintf(stderr, "--node %s: expected host:port:pinfp with a "
                        "128-hex pin\n", val);
                return -1;
            }
            /* K25-12 asks for two NODES: the same key twice would count as
             * two answers and fill both the primary and the witness */
            for (size_t j = 0; j < a->n_nodes; j++) {
                if (memcmp(a->nodes[j].pin.bytes,
                           a->nodes[a->n_nodes].pin.bytes,
                           sizeof(a->nodes[j].pin.bytes)) == 0) {
                    fprintf(stderr, "--node %s: this key is already given "
                            "with another --node; two nodes are needed\n",
                            val);
                    return -1;
                }
            }
            snprintf(a->nodes[a->n_nodes].label,
                     sizeof(a->nodes[a->n_nodes].label), "node%u",
                     (unsigned)(a->n_nodes + 1));
            a->n_nodes++; i++;
        } else if (allow_interval && strcmp(opt, "--interval") == 0 && val) {
            if (parse_u64(val, NODUS_LIGHT_MAX_INTERVAL_S, &a->interval_s) != 0 ||
                a->interval_s == 0) {
                fprintf(stderr, "--interval: 1..%u seconds\n",
                        (unsigned)NODUS_LIGHT_MAX_INTERVAL_S);
                return -1;
            }
            i++;
        } else {
            fprintf(stderr, "unknown or incomplete option: %s\n", opt);
            return -1;
        }
    }
    if (a->data_dir == NULL) {
        fprintf(stderr, "--data <dir> is required\n");
        return -1;
    }
    if (a->have_trust_height != (a->trust_hash_hex != NULL)) {
        fprintf(stderr, "--trust-height and --trust-hash go together\n");
        return -1;
    }
    if (allow_nodes && a->n_nodes == 0 &&
        load_default_nodes(a->nodes, NODUS_LIGHT_MAX_NODES, &a->n_nodes) != 0) {
        return -1;
    }
    if (allow_nodes && a->n_nodes < NODUS_LIGHT_MIN_NODES) {
        fprintf(stderr, "at least %u nodes are needed (a primary and a "
                "witness); give another --node\n",
                (unsigned)NODUS_LIGHT_MIN_NODES);
        return -1;
    }
    return 0;
}

/* ── error text ──────────────────────────────────────────────────────── */

static const char *client_err_name(int code)
{
    switch (code) {
    case CMT_LIGHT_CLIENT_ERR_NONE:                      return "none";
    case CMT_LIGHT_CLIENT_ERR_INVALID_TRUST_OPTIONS:     return "invalid trust options";
    case CMT_LIGHT_CLIENT_ERR_NO_WITNESSES:              return "no witnesses left";
    case CMT_LIGHT_CLIENT_ERR_WITNESS_WRONG_CHAIN:       return "a witness is on another chain";
    case CMT_LIGHT_CLIENT_ERR_INVALID_TRUST_LEVEL:       return "invalid trust level";
    case CMT_LIGHT_CLIENT_ERR_INVALID_OPTIONS:           return "invalid options";
    case CMT_LIGHT_CLIENT_ERR_VERIFICATION_FAILED:       return "verification failed";
    case CMT_LIGHT_CLIENT_ERR_VERIFIER:                  return "verifier refused";
    case CMT_LIGHT_CLIENT_ERR_PROVIDER:                  return "provider error";
    case CMT_LIGHT_CLIENT_ERR_INVALID_LIGHT_BLOCK:       return "invalid light block";
    case CMT_LIGHT_CLIENT_ERR_HASH_MISMATCH:             return "the block at the trust height has another hash";
    case CMT_LIGHT_CLIENT_ERR_INVALID_COMMIT:            return "invalid commit";
    case CMT_LIGHT_CLIENT_ERR_CONFLICTING_HEADERS:       return "a witness holds a conflicting header";
    case CMT_LIGHT_CLIENT_ERR_PROPOSER_PRIORITIES_DIVERGE: return "a witness's proposer priorities differ";
    case CMT_LIGHT_CLIENT_ERR_INIT_AGREEMENT_SHORT:      return "too few nodes agree on the trust root block";
    case CMT_LIGHT_CLIENT_ERR_NO_HEADERS:                return "no trusted headers";
    case CMT_LIGHT_CLIENT_ERR_UNVERIFIED_HEIGHT:         return "unverified height";
    case CMT_LIGHT_CLIENT_ERR_BAD_HEIGHT:                return "bad height";
    case CMT_LIGHT_CLIENT_ERR_NOT_FOUND:                 return "not found";
    case CMT_LIGHT_CLIENT_ERR_STORE:                     return "unreadable store row";
    case CMT_LIGHT_CLIENT_ERR_REFUSED_CLEANUP:           return "cleanup refused";
    case CMT_LIGHT_CLIENT_ERR_LIGHT_CLIENT_ATTACK:       return "LIGHT CLIENT ATTACK";
    case CMT_LIGHT_CLIENT_ERR_SHORT_TRACE:               return "short trace";
    case CMT_LIGHT_CLIENT_ERR_CAP_TRACE:                 return "trace cap reached";
    case CMT_LIGHT_CLIENT_ERR_CAP_VERIFY_STEPS:          return "verify-step cap reached";
    case CMT_LIGHT_CLIENT_ERR_CAP_SKIPPING_CACHE:        return "skipping-cache cap reached";
    case CMT_LIGHT_CLIENT_ERR_CAP_BACKWARDS_STEPS:       return "backwards-step cap reached";
    case CMT_LIGHT_CLIENT_ERR_FAILED_HEADER_CROSS_REFERENCING:
                                                         return "no witness holds the same block";
    case CMT_LIGHT_CLIENT_ERR_WITNESS_BEHIND:            return "a witness is behind";
    case CMT_LIGHT_CLIENT_ERR_ATTACK_LOCKED:             return "locked by an attack record";
    default:                                             return "unknown";
    }
}

static const char *provider_err_name(int code)
{
    switch (code) {
    case CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH:
        return "the node has no block at that height yet";
    case CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND:
        return "the node does not hold that block (pruned or not held)";
    case CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE:
        return "no answer (unreachable, timed out or at its rate limit)";
    case CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK:
        return "the node sent an invalid light block";
    default:
        return "the node refused";
    }
}

static bool err_is_expired(const cmt_light_client_error_t *e)
{
    return (e->code == CMT_LIGHT_CLIENT_ERR_VERIFICATION_FAILED &&
            e->reason == CMT_LIGHT_CLIENT_REASON_VERIFIER &&
            e->verify.code == CMT_LIGHT_ERR_OLD_HEADER_EXPIRED) ||
           (e->code == CMT_LIGHT_CLIENT_ERR_VERIFIER &&
            e->verify.code == CMT_LIGHT_ERR_OLD_HEADER_EXPIRED);
}

/* ── the light block line ────────────────────────────────────────────── */

static int block_summary(const cmt_light_block_buf_t *b, int64_t *height,
                         uint8_t hash[CMT_TMHASH_SIZE], cmt_time_t *t)
{
    const cmt_header_t *h;

    if (b == NULL || b->lb.signed_header == NULL ||
        b->lb.signed_header->header == NULL) {
        return -1;
    }
    h = b->lb.signed_header->header;
    if (cmt_header_hash(h, hash) != CMT_OK) return -1;
    *height = h->height;
    *t      = h->time;
    return 0;
}

static void print_block_line(const char *what, const cmt_light_block_buf_t *b,
                             size_t n_witnesses)
{
    int64_t    height = 0;
    uint8_t    hash[CMT_TMHASH_SIZE];
    cmt_time_t t;
    char       when[64];

    if (block_summary(b, &height, hash, &t) != 0) {
        printf("%s: (the block could not be read)\n", what);
        return;
    }
    format_utc(t.seconds, when, sizeof(when));
    printf("%s height %lld hash ", what, (long long)height);
    print_hex(hash, NODUS_LIGHT_HASH_PREFIX_BYTES);
    printf("... time %s witnesses %u\n", when, (unsigned)n_witnesses);
    fflush(stdout);
}

/* ── the update-required warning ─────────────────────────────────────── */

/* Design docs/plans/2026-10-20-update-required-warning-design.md §1 B:
 * nodus-light logs, at start and on each node-list refresh, whether the
 * network runs (2) or has committed a switch to (1) a rule-set generation
 * this build does not carry (nodus_ruleset_compat, nodus.h). The answer
 * is one node's word (design §3: it can show or hide the line); the line
 * decides nothing — nodus-light builds no transaction, and the light
 * client's verification does not read it. The last judged state, so the
 * same line is logged once, not on every refresh. */
/* (light_compat_state_t: nodus_light_core.h) */

/* Judge one dnac_ruleset_info answer against the newest generation `max`
 * this program knows and record it in `st`. The outcome is
 * nodus_ruleset_compat's; the line is nodus-light's own — it builds no
 * transaction, so it names what it knows and claims nothing about what
 * stops working. The key is (outcome, generation, next generation, next
 * height) — never the text, whose "in N blocks" changes with the tip.
 * Pure: no network, no clock.
 * @return true when `msg` holds a line to log now (outcome 1 or 2, and a
 *         state other than the last one judged); false otherwise (msg ""). */
static bool light_compat_judge(light_compat_state_t *st,
                               const nodus_dnac_ruleset_info_t *ri,
                               uint32_t max, char *msg, size_t msg_len)
{
    int  outcome;
    bool same;

    if (msg != NULL && msg_len > 0) msg[0] = '\0';
    if (st == NULL || ri == NULL) return false;
    outcome = nodus_ruleset_compat(ri, max, NULL, 0);
    if (outcome < 0) return false;
    if (msg != NULL && msg_len > 0) {
        if (outcome == 2) {
            snprintf(msg, msg_len,
                     "Update required: the Nodus network runs rule-set "
                     "generation %u; this nodus-light knows up to %u. "
                     "Install the current release.",
                     (unsigned)ri->generation, (unsigned)max);
        } else if (outcome == 1) {
            const uint64_t left = ri->next_height - ri->tip;   /* >= 1 */
            snprintf(msg, msg_len,
                     "Update soon: the Nodus network switches to rule-set "
                     "generation %u at block %llu (in %llu %s); this "
                     "nodus-light knows up to %u. Install the current "
                     "release.",
                     (unsigned)ri->next_generation,
                     (unsigned long long)ri->next_height,
                     (unsigned long long)left,
                     left == 1u ? "block" : "blocks", (unsigned)max);
        }
    }
    same = st->seen && st->outcome == outcome &&
           st->generation == ri->generation &&
           st->next_generation == ri->next_generation &&
           st->next_height == ri->next_height;
    st->seen            = true;
    st->outcome         = outcome;
    st->generation      = ri->generation;
    st->next_generation = ri->next_generation;
    st->next_height     = ri->next_height;
    if (outcome == 0 || same) {
        if (msg != NULL && msg_len > 0) msg[0] = '\0';
        return false;
    }
    return true;
}

/* ── the network side: one pinned client + provider per node ─────────── */

/* light_net_t: nodus_light_core.h (the arrays are allocated once at
 * NODUS_LIGHT_MAX_NODES slots and never moved). */

static void net_free(light_net_t *net)
{
    if (net->clients && net->inited) {
        for (size_t i = 0; i < net->n; i++) {
            if (net->inited[i]) nodus_client_close(&net->clients[i]);
        }
    }
    if (net->id) {
        nodus_identity_clear(net->id);
        free(net->id);
    }
    free(net->clients);
    free(net->inited);
    free(net->started);
    free(net->providers);
    free(net->tables);
    free(net->witnesses);
    free(net->pending);
    memset(net, 0, sizeof(*net));
}

/* Initialise the client and provider of slot `i` (net->nodes[i]); nothing
 * connects here. */
static int net_init_slot(light_net_t *net, size_t i)
{
    light_node_t         *nd = &net->nodes[i];
    nodus_client_config_t cfg;
    int                   prc;

    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.servers[0].ip, sizeof(cfg.servers[0].ip), "%s", nd->host);
    cfg.servers[0].port        = nd->port;
    cfg.server_count           = 1;
    cfg.auto_reconnect         = true;
    cfg.pinned_server_fps      = &nd->pin;   /* item 8 */
    cfg.pinned_server_fp_count = 1;
    /* The 4001 secret connection carries the chain id in its first message
     * (design A3): the one this run was given (--chain-id or the compiled id). */
    _Static_assert(NODUS_LIGHT_CHAIN_ID_LEN == sizeof(cfg.chain_id),
                   "the light chain id is the 32-byte session chain id");
    memcpy(cfg.chain_id, net->chain_id, sizeof(cfg.chain_id));
    cfg.has_chain_id           = true;
    if (nodus_client_init(&net->clients[i], &cfg, net->id) != 0) {
        fprintf(stderr, "%s (%s:%u): client init failed\n", nd->label,
                nd->host, (unsigned)nd->port);
        return -1;
    }
    net->inited[i] = true;
    prc = nodus_light_provider_init(&net->providers[i], &net->clients[i],
                                    net->chain_id, NODUS_LIGHT_CHAIN_ID_LEN,
                                    CMT_BLOCK_PROTOCOL, &net->tables[i]);
    if (prc != CMT_OK) {
        fprintf(stderr, "%s: the light provider refused the client "
                "(rc %d)\n", nd->label, prc);
        return -1;
    }
    return 0;
}

/* Initialise every client and provider; nothing connects here. `given_id`:
 * the session key to use (a copy is kept in memory and cleared at the end);
 * NULL = a fresh throw-away key, as `run` has always used. */
static int net_init_with_id(light_net_t *net, light_node_t *nodes, size_t n,
                            const uint8_t chain_id[NODUS_LIGHT_CHAIN_ID_LEN],
                            const nodus_identity_t *given_id)
{
    const size_t cap = NODUS_LIGHT_MAX_NODES;
    int          rc  = -1;

    memset(net, 0, sizeof(*net));
    if (n > cap) {
        fprintf(stderr, "internal: %u nodes, at most %u\n", (unsigned)n,
                (unsigned)cap);
        return -1;
    }
    net->n         = n;
    net->nodes     = nodes;
    memcpy(net->chain_id, chain_id, NODUS_LIGHT_CHAIN_ID_LEN);
    net->clients   = calloc(cap, sizeof(*net->clients));
    net->inited    = calloc(cap, sizeof(*net->inited));
    net->started   = calloc(cap, sizeof(*net->started));
    net->providers = calloc(cap, sizeof(*net->providers));
    net->tables    = calloc(cap, sizeof(*net->tables));
    net->witnesses = calloc(cap, sizeof(*net->witnesses));
    net->pending   = calloc(cap, sizeof(*net->pending));
    net->id        = calloc(1, sizeof(*net->id));
    if (!net->clients || !net->inited || !net->started || !net->providers ||
        !net->tables || !net->witnesses || !net->pending || !net->id) {
        fprintf(stderr, "out of memory\n");
        goto out;
    }
    /* The session key: in memory only (see the file header). */
    if (given_id != NULL) {
        memcpy(net->id, given_id, sizeof(*net->id));
        net->id_is_given = true;
    } else if (nodus_identity_generate(net->id) != 0) {
        fprintf(stderr, "could not generate the session key\n");
        goto out;
    }
    for (size_t i = 0; i < n; i++) {
        if (net_init_slot(net, i) != 0) goto out;
    }
    rc = 0;
out:
    if (rc != 0) net_free(net);
    return rc;
}

static int net_init(light_net_t *net, light_node_t *nodes, size_t n,
                    const uint8_t chain_id[NODUS_LIGHT_CHAIN_ID_LEN])
{
    return net_init_with_id(net, nodes, n, chain_id, NULL);
}

/* Fill `primary` / `witnesses` with node `p` as the primary and every
 * other node, in table order, as a witness. */
static void net_assign(light_net_t *net, size_t p)
{
    size_t w = 0;

    net->primary_idx      = p;
    net->primary.provider = net->tables[p];
    net->primary.id       = net->nodes[p].pin.bytes;
    net->primary.id_len   = sizeof(net->nodes[p].pin.bytes);
    for (size_t i = 0; i < net->n; i++) {
        if (i == p) continue;
        net->witnesses[w].provider = net->tables[i];
        net->witnesses[w].id       = net->nodes[i].pin.bytes;
        net->witnesses[w].id_len   = sizeof(net->nodes[i].pin.bytes);
        w++;
    }
    net->n_witnesses = w;
}

/* Connect every node in table order; the first that connects is the
 * primary. A node that does not connect stays a witness (its provider
 * answers NO_RESPONSE, the benign class) and is retried by the loop. */
static int net_connect(light_net_t *net)
{
    bool have_primary = false;

    for (size_t i = 0; i < net->n && !g_stop; i++) {
        light_node_t *nd = &net->nodes[i];
        if (nodus_client_connect(&net->clients[i]) == 0) {
            net->started[i] = true;
            printf("connected: %s %s:%u (pinned)\n", nd->label, nd->host,
                   (unsigned)nd->port);
            if (!have_primary) {
                net_assign(net, i);
                have_primary = true;
            }
        } else {
            printf("not reachable now: %s %s:%u (will retry)\n", nd->label,
                   nd->host, (unsigned)nd->port);
        }
        fflush(stdout);
    }
    net->last_retry_ms = nodus_time_mono_ms();
    if (!have_primary) {
        fprintf(stderr, "no node could be reached; nothing to follow\n");
        return -1;
    }
    return 0;
}

static void net_retry_unstarted(light_net_t *net)
{
    uint64_t now_ms = nodus_time_mono_ms();

    if (now_ms - net->last_retry_ms < NODUS_LIGHT_RETRY_CONNECT_MS) return;
    net->last_retry_ms = now_ms;
    for (size_t i = 0; i < net->n && !g_stop; i++) {
        if (net->started[i]) continue;
        if (nodus_client_connect(&net->clients[i]) == 0) {
            net->started[i] = true;
            printf("connected: %s %s:%u (pinned)\n", net->nodes[i].label,
                   net->nodes[i].host, (unsigned)net->nodes[i].port);
            fflush(stdout);
        }
    }
}

static const char *net_label_of_id(const light_net_t *net, const uint8_t *id,
                                   size_t id_len)
{
    for (size_t i = 0; i < net->n; i++) {
        if (id_len == sizeof(net->nodes[i].pin.bytes) &&
            memcmp(id, net->nodes[i].pin.bytes, id_len) == 0) {
            return net->nodes[i].label;
        }
    }
    return "?";
}

/* The slot whose pin is `id`, or net->n when none. */
static size_t net_slot_of_id(const light_net_t *net, const uint8_t *id,
                             size_t id_len)
{
    for (size_t i = 0; i < net->n; i++) {
        if (id_len == sizeof(net->nodes[i].pin.bytes) &&
            memcmp(id, net->nodes[i].pin.bytes, id_len) == 0) {
            return i;
        }
    }
    return net->n;
}

bool net_slot_ready(const light_net_t *net, size_t i)
{
    return i < net->n && net->started[i] &&
           nodus_client_is_ready(&net->clients[i]);
}

/* The update-required check (light_compat_judge above) over slot `i`'s
 * session: one dnac_ruleset_info request. A slot that is not connected,
 * a node older than the method, a storage-only node or no answer logs
 * nothing (the next refresh asks again). */
static void light_compat_check(light_net_t *net, size_t i)
{
    nodus_dnac_ruleset_info_t ri;
    char                      msg[NODUS_LIGHT_COMPAT_MSG_MAX];

    if (!net_slot_ready(net, i)) return;
    if (nodus_client_dnac_ruleset_info(&net->clients[i], &ri) != 0) return;
    if (light_compat_judge(&net->compat, &ri, NODUS_LIGHT_GEN_MAX, msg,
                           sizeof(msg))) {
        QGP_LOG_WARN(LOG_TAG, "%s (answer of %s)", msg, net->nodes[i].label);
    }
}

/* ── K25-11: the node-list refresh (file header) ─────────────────────── */

/* "Is this key a validator of the set, and what is its pin" is
 * nodus_light_root_valset_pin (client/nodus_light_root.h): the decision is
 * shared with the browser module, this program only calls it. */

/* True when s[0..len) is a dotted IPv4 literal: four groups of 1..3
 * decimal digits, each 0..255. */
static bool is_ipv4_literal(const char *s, size_t len)
{
    size_t   groups = 0, digits = 0;
    unsigned value  = 0;

    for (size_t i = 0; i <= len; i++) {
        if (i == len || s[i] == '.') {
            if (digits == 0 || value > 255u) return false;
            groups++;
            digits = 0;
            value  = 0;
        } else if (s[i] >= '0' && s[i] <= '9') {
            if (++digits > 3u) return false;
            value = value * 10u + (unsigned)(s[i] - '0');
        } else {
            return false;
        }
    }
    return groups == 4u;
}

/* The host of a roster address "<host>:<port>" (handle_dnac_roster →
 * witness_reply_addr writes "%s:%u"). The port must be 1..5 digits; it is
 * the node's WITNESS port, returned in *wport (the caller derives the client
 * port from it — see light_refresh). The host must be a dotted IPv4
 * literal: the client connects to IPv4 literals only (nodus_tcp.c
 * nodus_tcp_connect, inet_pton AF_INET, no name lookup), so a hostname or
 * an IPv6 address would only fill a slot that can never connect; such a
 * validator is reached through --node. Anything else is refused as
 * malformed. */
static int roster_addr_host(const char *addr, size_t addr_cap,
                            char host[NODUS_LIGHT_HOST_MAX], uint16_t *wport)
{
    uint32_t    pv = 0;
    size_t      len = 0;
    const char *colon = NULL;
    size_t      host_len;
    size_t      port_len;

    while (len < addr_cap && addr[len] != '\0') len++;
    if (len == 0 || len == addr_cap) return -1;
    for (size_t i = 0; i < len; i++) {
        if (addr[i] == ':') colon = &addr[i];
    }
    if (colon == NULL) return -1;
    host_len = (size_t)(colon - addr);
    port_len = len - host_len - 1u;
    if (host_len == 0 || host_len >= NODUS_LIGHT_HOST_MAX ||
        port_len == 0 || port_len > 5u ||
        !is_ipv4_literal(addr, host_len)) {
        return -1;
    }
    for (size_t i = host_len + 1u; i < len; i++) {
        if (addr[i] < '0' || addr[i] > '9') return -1;
        pv = pv * 10u + (uint32_t)(addr[i] - '0');
    }
    if (pv == 0 || pv > 65535u) return -1;
    *wport = (uint16_t)pv;
    memcpy(host, addr, host_len);
    host[host_len] = '\0';
    /* A node with no external_ip lists ITS OWN row with its bind address
     * (witness_reply_addr), which may be the unspecified 0.0.0.0. */
    if (strcmp(host, "0.0.0.0") == 0) return -1;
    return 0;
}

/* Ask ONE ready node (rotating) for dnac_roster and append every row that
 * passes the K25-11 rule to the table: initialised, connected (a node that
 * does not connect now is retried by net_retry_unstarted) and marked
 * `pending` for the next rebuild. `vbuf` is scratch for the trusted light
 * block. The compiled and --node entries are never touched. Returns the
 * number of nodes added. */
static size_t light_refresh(cmt_light_client_t *c, light_net_t *net,
                            cmt_light_block_buf_t *vbuf)
{
    cmt_light_client_error_t     err;
    nodus_dnac_roster_result_t  *roster = NULL;
    const cmt_validator_set_t   *vs;
    size_t                       ask = net->n;
    size_t                       added = 0, not_in_set = 0, listed = 0;
    size_t                       bad_addr = 0, full = 0;
    int64_t                      height = 0;
    int                          rows;
    int                          rc;

    for (size_t k = 0; k < net->n; k++) {
        size_t i = (net->roster_next + k) % net->n;
        if (net_slot_ready(net, i)) {
            ask = i;
            break;
        }
    }
    if (ask == net->n) {
        QGP_LOG_INFO(LOG_TAG, "node-list refresh: no node is connected; "
                     "next try in %u s", (unsigned)NODUS_LIGHT_REFRESH_EVERY_S);
        return 0;
    }
    net->roster_next = (ask + 1u) % net->n;
    /* The update-required warning rides on the refresh (design
     * 2026-10-20 §1 B), over the same node. */
    light_compat_check(net, ask);

    /* The verified set: the validator set of the latest trusted light
     * block (reads answer while locked too, cmt_light_client.h D20). */
    memset(&err, 0, sizeof(err));
    if (cmt_light_client_trusted_light_block(c, 0, vbuf, &err) != CMT_OK ||
        vbuf->lb.validator_set == NULL || vbuf->lb.signed_header == NULL ||
        vbuf->lb.signed_header->header == NULL) {
        QGP_LOG_WARN(LOG_TAG, "node-list refresh: the trusted light block "
                     "cannot be read (code %d); skipped", err.code);
        return 0;
    }
    vs     = vbuf->lb.validator_set;
    height = vbuf->lb.signed_header->header->height;

    roster = calloc(1, sizeof(*roster));   /* ~370 KB: never the stack */
    if (roster == NULL) {
        QGP_LOG_ERROR(LOG_TAG, "node-list refresh: out of memory");
        return 0;
    }
    rc = nodus_client_dnac_roster(&net->clients[ask], roster);
    if (rc != 0) {
        QGP_LOG_WARN(LOG_TAG, "node-list refresh: %s gave no roster (rc %d); "
                     "next try in %u s", net->nodes[ask].label, rc,
                     (unsigned)NODUS_LIGHT_REFRESH_EVERY_S);
        free(roster);
        return 0;
    }
    rows = roster->count;
    if (rows < 0) rows = 0;
    if (rows > NODUS_T3_MAX_WITNESSES) rows = NODUS_T3_MAX_WITNESSES;

    for (int r = 0; r < rows; r++) {
        const nodus_dnac_roster_entry_t *e = &roster->entries[r];
        nodus_key_t                      fp;
        char                             host[NODUS_LIGHT_HOST_MAX];
        uint16_t                         wport = 0;
        light_node_t                    *nd;
        size_t                           slot;

        /* K25-11: a member of the set THIS client verified, by key. */
        {
            const int pin_rc = nodus_light_root_valset_pin(vs, e->pubkey,
                                                           fp.bytes);
            if (pin_rc == 0) {
                not_in_set++;
                continue;
            }
            if (pin_rc < 0) {
                QGP_LOG_ERROR(LOG_TAG, "node-list refresh: SHA3-512 failed");
                break;
            }
        }
        if (net_slot_of_id(net, fp.bytes, sizeof(fp.bytes)) < net->n) {
            listed++;
            continue;
        }
        /* The client port is derived from the WITNESS port in the row: the
         * node default layout puts the client port 3 below the witness port
         * (NODUS_DEFAULT_TCP_PORT 4001 / NODUS_DEFAULT_WITNESS_PORT 4004,
         * nodus_types.h; the Genesis Protocol harness keeps the same offset
         * in its 10-port stride, 14001 / 14004 …). A node configured with
         * another offset is reached only through --node. */
        if (roster_addr_host(e->address, sizeof(e->address), host,
                             &wport) != 0 ||
            wport <= (uint16_t)(NODUS_DEFAULT_WITNESS_PORT -
                                NODUS_DEFAULT_TCP_PORT)) {
            bad_addr++;
            continue;
        }
        if (net->n >= NODUS_LIGHT_MAX_NODES) {
            full++;
            continue;
        }

        slot = net->n;
        nd   = &net->nodes[slot];
        memset(nd, 0, sizeof(*nd));
        snprintf(nd->label, sizeof(nd->label), "roster:%02x%02x%02x%02x",
                 fp.bytes[0], fp.bytes[1], fp.bytes[2], fp.bytes[3]);
        snprintf(nd->host, sizeof(nd->host), "%s", host);
        nd->port = (uint16_t)(wport - (NODUS_DEFAULT_WITNESS_PORT -
                                       NODUS_DEFAULT_TCP_PORT));
        nd->pin  = fp;
        if (net_init_slot(net, slot) != 0) {
            if (net->inited[slot]) nodus_client_close(&net->clients[slot]);
            net->inited[slot] = false;
            memset(nd, 0, sizeof(*nd));
            continue;
        }
        net->n++;
        net->pending[slot] = true;
        added++;
        printf("node added: %s %s:%u (a validator of the trusted block at "
               "height %lld; roster from %s)\n", nd->label, nd->host,
               (unsigned)nd->port, (long long)height, net->nodes[ask].label);
        if (!g_stop && nodus_client_connect(&net->clients[slot]) == 0) {
            net->started[slot] = true;
            printf("connected: %s %s:%u (pinned)\n", nd->label, nd->host,
                   (unsigned)nd->port);
        } else {
            printf("not reachable now: %s %s:%u (will retry)\n", nd->label,
                   nd->host, (unsigned)nd->port);
        }
        fflush(stdout);
    }
    QGP_LOG_INFO(LOG_TAG, "node-list refresh from %s: %d rows, %u added, "
                 "%u not in the verified set of height %lld, %u already "
                 "listed, %u malformed address, %u over the %u-node cap",
                 net->nodes[ask].label, rows, (unsigned)added,
                 (unsigned)not_in_set, (long long)height, (unsigned)listed,
                 (unsigned)bad_addr, (unsigned)full,
                 (unsigned)NODUS_LIGHT_MAX_NODES);
    free(roster);
    return added;
}

static bool net_any_pending(const light_net_t *net)
{
    for (size_t i = 0; i < net->n; i++) {
        if (net->pending[i]) return true;
    }
    return false;
}

/* ── store + directory lock ──────────────────────────────────────────── */

/* light_store_t: nodus_light_core.h */

static int store_open(light_store_t *s, const char *dir,
                      const uint8_t chain_id[NODUS_LIGHT_CHAIN_ID_LEN])
{
    int rc;

    memset(s, 0, sizeof(*s));
    s->path = qgp_platform_join_path(dir, NODUS_LIGHT_STORE_FILE);
    if (s->path == NULL) {
        fprintf(stderr, "out of memory\n");
        return -1;
    }
    rc = cmt_light_store_db_open(s->path, chain_id, NODUS_LIGHT_CHAIN_ID_LEN,
                                 CMT_BLOCK_PROTOCOL, &s->db);
    if (rc != CMT_OK) {
        fprintf(stderr, "cannot open the light store %s (%s)\n", s->path,
                rc == CMT_REJECT ? "its block count does not match its rows"
                                 : "SQLite failure or the file is busy");
        free(s->path);
        s->path = NULL;
        return -1;
    }
    cmt_light_store_db_bind(s->db, &s->store);
    return 0;
}

static void store_close(light_store_t *s)
{
    cmt_light_store_db_close(s->db);
    free(s->path);
    memset(s, 0, sizeof(*s));
}

/* D20 — ONE client object per store: an exclusive lock on the directory
 * for the life of the process. */
static intptr_t dir_lock(const char *dir)
{
    intptr_t lk = qgp_platform_acquire_identity_lock(dir);

    if (lk < 0) {
        fprintf(stderr, "%s is in use by another nodus-light (or its lock "
                "file cannot be opened): one light client per store. Stop "
                "the other one first.\n", dir);
    }
    return lk;
}

static void print_attack_counts(const light_store_t *s)
{
    uint64_t total = 0, uncleared = 0;

    if (cmt_light_store_db_attack_records(s->db, &total, &uncleared) == CMT_OK) {
        printf("attack records: %llu (uncleared %llu)\n",
               (unsigned long long)total, (unsigned long long)uncleared);
    } else {
        printf("attack records: (unreadable)\n");
    }
}

static void print_clear_hint(const char *dir)
{
    printf("The light client is LOCKED: it verifies and saves nothing until "
           "the operator clears it.\n"
           "Inspect the record (nodus-light status --data %s), then stop this "
           "program and run:\n"
           "  nodus-light clear-attack --data %s\n", dir, dir);
    fflush(stdout);
}

static void print_attack(const cmt_light_client_t *c, const light_net_t *net)
{
    const cmt_light_attack_record_t *r = cmt_light_client_attack_record(c);

    printf("*** ATTACK DETECTED: a witness holds a conflicting block that "
           "verifies. Nothing was saved; nothing was sent to any node.\n");
    if (r != NULL) {
        printf("    primary %s (pin ", net_label_of_id(net, r->primary_id,
                                                       r->primary_id_len));
        print_hex(r->primary_id, r->primary_id_len < 8 ? r->primary_id_len : 8);
        printf("...), witness %s (pin ", net_label_of_id(net, r->witness_id,
                                                         r->witness_id_len));
        print_hex(r->witness_id, r->witness_id_len < 8 ? r->witness_id_len : 8);
        printf("...)\n");
        if ((r->missing & CMT_LIGHT_ATTACK_MISSING_AGAINST_PRIMARY) == 0) {
            printf("    common height %lld, byzantine validators named %u\n",
                   (long long)r->against_primary.common_height,
                   (unsigned)r->against_primary.n_byzantine);
        }
        printf("    record %s\n", r->durable
               ? "written to the light store"
               : "NOT yet written to the store (retried on every call; the "
                 "clear refuses until it is)");
    }
    fflush(stdout);
}

/* ── run ─────────────────────────────────────────────────────────────── */

/* `ctx` points at a bool: true when the root is the automatic one
 * (K25-12), false for operator input. */
static bool confirm_reroot(void *ctx, int action, int64_t a, int64_t b)
{
    bool is_auto = ctx != NULL && *(const bool *)ctx;

    /* Operator input: the root given on the command line is the
     * confirmation (client.go:320-324, :344-347). The automatic root: the
     * agreement of every answering pinned node is (K25-12), as it is for
     * the root itself. */
    if (action == CMT_LIGHT_CLIENT_ACTION_ROLLBACK) {
        printf("new starting point: removing stored blocks above %lld (up "
               "to %lld)\n", (long long)a, (long long)b);
    } else if (is_auto) {
        printf("new starting point: the network no longer confirms the "
               "stored block at %lld; removing all stored blocks\n",
               (long long)a);
    } else {
        printf("re-rooting: the stored block at %lld does not match the "
               "given root; removing all stored blocks\n", (long long)a);
    }
    fflush(stdout);
    return true;
}

/* `is_auto`: the root is the automatic one (K25-12) — the messages then
 * speak of the nodes' starting block, not of a hash the user gave. */
static void print_construct_error(const char *what,
                                  const cmt_light_client_error_t *e,
                                  const light_net_t *net, const char *dir,
                                  bool is_auto)
{
    fprintf(stderr, "%s refused: %s (code %d)\n", what,
            client_err_name(e->code), e->code);
    switch (e->code) {
    case CMT_LIGHT_CLIENT_ERR_ATTACK_LOCKED:
        fprintf(stderr, "The store holds an uncleared attack record. Inspect "
                "it (nodus-light status --data %s) and clear it with "
                "nodus-light clear-attack --data %s first.\n", dir, dir);
        break;
    case CMT_LIGHT_CLIENT_ERR_INIT_AGREEMENT_SHORT:
        if (is_auto) {
            fprintf(stderr, "Only %u node(s) returned the starting block; at "
                    "least %u are needed.\n", (unsigned)e->agreeing,
                    (unsigned)CMT_LIGHT_CLIENT_MIN_INIT_AGREEMENT);
        } else {
            fprintf(stderr, "Only %u distinct node(s) returned the same block "
                    "at the trust height; at least %u are needed (a "
                    "consistency check, the root is your hash). Retry when "
                    "more nodes are reachable.\n", (unsigned)e->agreeing,
                    (unsigned)CMT_LIGHT_CLIENT_MIN_INIT_AGREEMENT);
        }
        break;
    case CMT_LIGHT_CLIENT_ERR_CONFLICTING_HEADERS:
    case CMT_LIGHT_CLIENT_ERR_PROPOSER_PRIORITIES_DIVERGE:
        if (e->witness_index < net->n_witnesses) {
            const cmt_light_client_peer_t *w = &net->witnesses[e->witness_index];
            fprintf(stderr, "Disagreeing node: %s. Nothing was saved; %s\n",
                    net_label_of_id(net, w->id, w->id_len),
                    is_auto ? "not starting; contact the operator."
                            : "decide which source to trust.");
        }
        break;
    case CMT_LIGHT_CLIENT_ERR_HASH_MISMATCH:
        if (is_auto) {
            fprintf(stderr, "A node answered the starting block differently "
                    "when it was asked again. Not starting; contact the "
                    "operator.\n");
        } else {
            fprintf(stderr, "The primary's block at --trust-height has "
                    "another hash than --trust-hash. Check the root you were "
                    "given.\n");
        }
        break;
    case CMT_LIGHT_CLIENT_ERR_PROVIDER:
        if (is_auto) {
            fprintf(stderr, "A node did not deliver a block needed to "
                    "start: %s (provider error %d).%s\n",
                    provider_err_name(e->provider.code), e->provider.code,
                    e->provider.code ==
                            CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND
                        ? " The stored blocks may be older than the nodes "
                          "keep; contact the operator." : "");
        } else {
            fprintf(stderr, "The primary did not deliver the trust-height "
                    "block: %s (provider error %d).%s\n",
                    provider_err_name(e->provider.code), e->provider.code,
                    e->provider.code ==
                            CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND
                        ? " Choose a more recent trust root." : "");
        }
        break;
    default:
        break;
    }
}

/* light_rebuild's outcomes. */
#define LIGHT_REBUILD_DONE       0   /* the new object holds the new nodes */
#define LIGHT_REBUILD_POSTPONED  1   /* nothing changed; try later        */
#define LIGHT_REBUILD_KEPT_OLD   2   /* rebuilt over the previous list    */
#define LIGHT_REBUILD_NO_CLIENT  3   /* no object could be built: stop    */

/* Fill `primary` / `witnesses` from slot list `slots` with slot `p` as the
 * primary; `p` must be in the list. */
static size_t peers_from_slots(const light_net_t *net, const size_t *slots,
                               size_t n_slots, size_t p,
                               cmt_light_client_peer_t *primary,
                               cmt_light_client_peer_t *witnesses)
{
    size_t w = 0;

    primary->provider = net->tables[p];
    primary->id       = net->nodes[p].pin.bytes;
    primary->id_len   = sizeof(net->nodes[p].pin.bytes);
    for (size_t k = 0; k < n_slots; k++) {
        size_t i = slots[k];
        if (i == p) continue;
        witnesses[w].provider = net->tables[i];
        witnesses[w].id       = net->nodes[i].pin.bytes;
        witnesses[w].id_len   = sizeof(net->nodes[i].pin.bytes);
        w++;
    }
    return w;
}

/*
 * K25-11 — rebuild the light client object with the `pending` slots added
 * (the reference has no runtime AddProvider, light/client.go:856-869).
 *
 * WHICH NODES. The new object gets the OLD OBJECT's primary and witnesses
 * (read through cmt_light_client_primary_id / _witness_id, so a witness
 * the library removed for bad answers stays removed and a replaced
 * primary stays replaced), then the pending slots in table order. The
 * primary stays the old object's primary while it is connected, else the
 * first connected node of that list.
 *
 * ONE OBJECT PER STORE (item 9 / D20). The old object is FREED BEFORE the
 * new one is constructed, so two objects are never alive at once. The
 * constructor is always cmt_light_client_new_from_trusted_store over the
 * SAME store: it restores the trusted block, loads the K25-10 lock from
 * the store (an uncleared record → locked) and writes nothing — exactly
 * what a restart does. If it fails, the object is built again over the
 * previous list (KEPT_OLD; the pending slots stay pending and are retried
 * at the next refresh). The constructor asks a provider only for its
 * configured chain id, which is this program's, so after the first failure
 * only a store read or an allocation can fail the second; if it does,
 * there is no object and the caller stops (NO_CLIENT) — the same outcome
 * as a restart that cannot open the store.
 *
 * THE LOCK SURVIVES. A lock whose record is NOT yet in the store (its
 * write failed; cmt_light_client.h D20 retries it on every call) lives
 * only in the old object and would be lost by the free. So while the old
 * object is locked the rebuild runs only when the store itself holds an
 * uncleared record; otherwise it is POSTPONED. After a rebuild a new
 * object that is unlocked where the old one was locked is refused
 * (NO_CLIENT) — it cannot happen after that check, and the program must
 * not continue unlocked if it did.
 */
static int light_rebuild(cmt_light_client_t **cp, light_net_t *net,
                         const light_store_t *st,
                         const cmt_light_client_options_t *opts)
{
    cmt_light_client_t      *old = *cp;
    cmt_light_client_t      *nc  = NULL;
    cmt_light_client_error_t err;
    cmt_light_client_peer_t  prim, old_prim;
    cmt_light_client_peer_t  wit[NODUS_LIGHT_MAX_NODES];
    cmt_light_client_peer_t  old_wit[NODUS_LIGHT_MAX_NODES];
    size_t                   slots[NODUS_LIGHT_MAX_NODES];
    size_t                   n_slots = 0, n_old, n_wit, n_old_wit, old_p, p;
    const uint8_t           *id = NULL;
    size_t                   id_len = 0;
    bool                     was_locked = cmt_light_client_attack_locked(old);
    int                      rc;
    int                      outcome = LIGHT_REBUILD_DONE;

    if (was_locked) {
        const cmt_light_attack_record_t *r = cmt_light_client_attack_record(old);
        uint64_t total = 0, uncleared = 0;
        if ((r != NULL && !r->durable) ||
            cmt_light_store_db_attack_records(st->db, &total,
                                              &uncleared) != CMT_OK ||
            uncleared == 0) {
            QGP_LOG_WARN(LOG_TAG, "rebuild postponed: the client is locked "
                         "and its record is not yet in the store");
            return LIGHT_REBUILD_POSTPONED;
        }
    }

    /* The old object's list, before it is freed (it owns the ids). */
    if (cmt_light_client_primary_id(old, &id, &id_len) != CMT_OK ||
        (old_p = net_slot_of_id(net, id, id_len)) >= net->n) {
        QGP_LOG_ERROR(LOG_TAG, "rebuild postponed: the primary is not in "
                      "the node table");
        return LIGHT_REBUILD_POSTPONED;
    }
    slots[n_slots++] = old_p;
    for (size_t k = 0; k < cmt_light_client_witness_count(old); k++) {
        size_t s;
        if (cmt_light_client_witness_id(old, k, &id, &id_len) != CMT_OK ||
            (s = net_slot_of_id(net, id, id_len)) >= net->n) {
            QGP_LOG_ERROR(LOG_TAG, "rebuild postponed: witness %u is not in "
                          "the node table", (unsigned)k);
            return LIGHT_REBUILD_POSTPONED;
        }
        slots[n_slots++] = s;
    }
    n_old = n_slots;
    for (size_t i = 0; i < net->n && n_slots < NODUS_LIGHT_MAX_NODES; i++) {
        if (net->pending[i]) slots[n_slots++] = i;
    }
    if (n_slots == n_old) return LIGHT_REBUILD_POSTPONED;   /* nothing new */

    p = old_p;
    if (!net_slot_ready(net, p)) {
        for (size_t k = 0; k < n_slots; k++) {
            if (net_slot_ready(net, slots[k])) { p = slots[k]; break; }
        }
    }
    n_wit = peers_from_slots(net, slots, n_slots, p, &prim, wit);
    n_old_wit = peers_from_slots(net, slots, n_old, old_p, &old_prim, old_wit);

    /* D20: never two objects — the old one goes first. */
    cmt_light_client_free(old);
    *cp = NULL;

    memset(&err, 0, sizeof(err));
    rc = cmt_light_client_new_from_trusted_store(
            net->chain_id, sizeof(net->chain_id),
            NODUS_LIGHT_TRUSTING_PERIOD_NS, &prim, wit, n_wit, &st->store,
            opts, &nc, &err);
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "rebuild with %u nodes refused (rc %d, code "
                      "%d: %s); rebuilding over the previous %u nodes",
                      (unsigned)n_slots, rc, err.code,
                      client_err_name(err.code), (unsigned)n_old);
        fprintf(stderr, "node list: the light client could not be rebuilt "
                "with the new node(s) (%s); keeping the previous list\n",
                client_err_name(err.code));
        memset(&err, 0, sizeof(err));
        nc = NULL;
        rc = cmt_light_client_new_from_trusted_store(
                net->chain_id, sizeof(net->chain_id),
                NODUS_LIGHT_TRUSTING_PERIOD_NS, &old_prim, old_wit,
                n_old_wit, &st->store, opts, &nc, &err);
        if (rc != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "rebuild over the previous list refused "
                          "too (rc %d, code %d)", rc, err.code);
            fprintf(stderr, "the light client could not be rebuilt over the "
                    "previous node list either (%s); stopping\n",
                    client_err_name(err.code));
            return LIGHT_REBUILD_NO_CLIENT;
        }
        outcome = LIGHT_REBUILD_KEPT_OLD;
        p       = old_p;
        n_slots = n_old;
        prim    = old_prim;
        n_wit   = n_old_wit;
        memcpy(wit, old_wit, n_wit * sizeof(wit[0]));
    }
    if (was_locked && !cmt_light_client_attack_locked(nc)) {
        QGP_LOG_ERROR(LOG_TAG, "rebuilt client is unlocked where the old "
                      "one was locked; stopping (K25-10)");
        fprintf(stderr, "the rebuilt light client lost its attack lock; "
                "stopping\n");
        cmt_light_client_free(nc);
        return LIGHT_REBUILD_NO_CLIENT;
    }

    *cp              = nc;
    net->primary     = prim;
    net->primary_idx = p;
    memcpy(net->witnesses, wit, n_wit * sizeof(wit[0]));
    net->n_witnesses = n_wit;
    if (outcome == LIGHT_REBUILD_DONE) {
        for (size_t k = n_old; k < n_slots; k++) net->pending[slots[k]] = false;
        printf("node list: the light client now uses %u nodes (primary %s, "
               "%u witness(es))\n", (unsigned)n_slots, net->nodes[p].label,
               (unsigned)n_wit);
        fflush(stdout);
    }
    QGP_LOG_INFO(LOG_TAG, "light client rebuilt over the same store: %u "
                 "nodes, primary %s%s", (unsigned)n_slots,
                 net->nodes[p].label,
                 cmt_light_client_attack_locked(nc) ? ", LOCKED" : "");
    return outcome;
}

/* ── the trust root (file header, THE TRUST ROOT) ────────────────────── */

/* root_pick's answers: where the root comes from. The values are those of
 * nodus_light_root_mode_t (client/nodus_light_root.h), which decides. */
#define LIGHT_ROOT_OPERATOR  0   /* --trust-height / --trust-hash        */
#define LIGHT_ROOT_STORE     1   /* the stored block (or a locked store) */
#define LIGHT_ROOT_AUTO      2   /* K25-12, root_auto                    */
_Static_assert(LIGHT_ROOT_OPERATOR == (int)NODUS_LIGHT_ROOT_FROM_OPERATOR &&
               LIGHT_ROOT_STORE == (int)NODUS_LIGHT_ROOT_FROM_STORE &&
               LIGHT_ROOT_AUTO == (int)NODUS_LIGHT_ROOT_FROM_AUTO,
               "the root modes are the shared decision's values");

/*
 * Steps 1-4 of THE TRUST ROOT, before any network call. `buf` is scratch
 * for the stored block. `now_fn` reads `now` (root_pick passes wall_now;
 * the unit test tests/test_nodus_light.c passes a fixed clock); it is
 * called only when the store holds a block, at the same point as before.
 * Returns 0 with *mode set; -1 when the store or the clock cannot be read
 * (the reason is printed). The reads, the clock and the lines printed are
 * here; WHICH step applies is nodus_light_root_decide's.
 */
static int root_pick_at(const light_args_t *a, light_store_t *st,
                        int64_t stored_last, cmt_light_block_buf_t *buf,
                        int (*now_fn)(cmt_time_t *out), int *mode)
{
    uint64_t                total = 0, uncleared = 0;
    bool                    found = false, expired = false;
    cmt_time_t              now;
    nodus_light_root_in_t   in;
    nodus_light_root_mode_t m = NODUS_LIGHT_ROOT_FROM_STORE;
    nodus_light_root_why_t  why = NODUS_LIGHT_ROOT_WHY_OPERATOR;

    memset(&in, 0, sizeof(in));
    in.have_trust_height = a->have_trust_height;
    in.no_auto_root      = a->no_auto_root;
    if (in.have_trust_height) {                              /* step 1 */
        (void)nodus_light_root_decide(&in, &m, &why);
        *mode = (int)m;
        return 0;
    }
    if (cmt_light_store_db_attack_records(st->db, &total,
                                          &uncleared) != CMT_OK) {
        fprintf(stderr, "the light store cannot be read\n");
        return -1;
    }
    if (stored_last > 0) {
        if (cmt_light_store_db_light_block(st->db, stored_last, buf,
                                           &found) != CMT_OK || !found ||
            buf->lb.signed_header == NULL) {
            fprintf(stderr, "the stored block at %lld cannot be read\n",
                    (long long)stored_last);
            return -1;
        }
        if (now_fn(&now) != 0) {
            fprintf(stderr, "the wall clock cannot be read\n");
            return -1;
        }
        /* The reference's HeaderExpired (verifier.go:206-210): an expiry
         * equal to `now` has expired. */
        if (cmt_light_header_expired(buf->lb.signed_header,
                                     NODUS_LIGHT_TRUSTING_PERIOD_NS, now,
                                     &expired) != CMT_OK) {
            fprintf(stderr, "the stored block at %lld cannot be read\n",
                    (long long)stored_last);
            return -1;
        }
    }
    in.attack_uncleared  = uncleared;
    in.have_stored_block = stored_last > 0;
    in.stored_expired    = expired;
    if (nodus_light_root_decide(&in, &m, &why) != 0) {
        /* why == NODUS_LIGHT_ROOT_WHY_REFUSED_OLD_ROOT: the only refusal */
        fprintf(stderr, "the trusted block is older than 48 hours; it was "
                "given with --trust-height: start again with a new one\n");
        return -1;
    }
    switch (why) {
    case NODUS_LIGHT_ROOT_WHY_LOCKED:            /* step 2 (K25-10) */
        printf("The light client is locked by an attack record, so it takes "
               "no new starting point until the operator clears it.\n");
        fflush(stdout);
        break;
    case NODUS_LIGHT_ROOT_WHY_AUTO_EXPIRED:      /* step 4 */
        printf("The last trusted block is older than 48 hours: taking a new "
               "starting point from the network.\n");
        fflush(stdout);
        break;
    case NODUS_LIGHT_ROOT_WHY_AUTO_FIRST:        /* step 4 */
        printf("First start: taking a starting point from the network.\n");
        fflush(stdout);
        break;
    default:                                     /* step 3: nothing printed */
        break;
    }
    *mode = (int)m;
    return 0;
}

/* root_pick_at with this machine's wall clock (file header, THE CLOCK). */
static int root_pick(const light_args_t *a, light_store_t *st,
                     int64_t stored_last, cmt_light_block_buf_t *buf,
                     int *mode)
{
    return root_pick_at(a, st, stored_last, buf, wall_now, mode);
}

/* root_auto's outcomes. */
#define LIGHT_AUTO_OK        0   /* *t_out / hash_out hold the root      */
#define LIGHT_AUTO_SHORT     1   /* fewer than 2 answers: try again      */
#define LIGHT_AUTO_DISAGREE  2   /* two answers differ: STOP             */
#define LIGHT_AUTO_FAULT     3   /* a local fault: stop                  */

/*
 * K25-12 — step 4 of THE TRUST ROOT. Only slots below `n_pinned` (the
 * compiled / --node list) are asked. The primary is the first of them
 * that is connected now, in table order; when that is not the current
 * primary the assignment is redone (net_assign), so the client is built
 * with the same primary. `buf` is scratch, reused for every node (the
 * provider resets it on entry). On LIGHT_AUTO_OK `*answers_out` is the
 * number of agreeing nodes.
 */
static int root_auto(light_net_t *net, size_t n_pinned,
                     cmt_light_block_buf_t *buf, int64_t *t_out,
                     uint8_t hash_out[CMT_TMHASH_SIZE], size_t *answers_out)
{
    cmt_light_provider_error_t perr;
    uint8_t                    hash[CMT_TMHASH_SIZE];
    cmt_time_t                 bt;
    size_t                     p = n_pinned, first = n_pinned, answers = 0;
    int64_t                    h_latest = 0, h = 0, target;
    int                        prc;
    nodus_light_root_tally_t   tally;

    nodus_light_root_tally_init(&tally);
    for (size_t i = 0; i < n_pinned; i++) {
        if (net_slot_ready(net, i)) { p = i; break; }
    }
    if (p == n_pinned) {
        QGP_LOG_INFO(LOG_TAG, "automatic root: no pinned node is connected");
        return LIGHT_AUTO_SHORT;
    }
    if (p != net->primary_idx || net->primary.provider.light_block == NULL) {
        net_assign(net, p);
    }

    /* The primary's latest light block (height 0 = the latest). */
    memset(&perr, 0, sizeof(perr));
    prc = net->tables[p].light_block(net->tables[p].ctx, 0, buf, &perr);
    if (prc == CMT_FAULT) {
        QGP_LOG_ERROR(LOG_TAG, "automatic root: local fault asking %s for "
                      "its latest block", net->nodes[p].label);
        return LIGHT_AUTO_FAULT;
    }
    if (prc != CMT_OK || block_summary(buf, &h_latest, hash, &bt) != 0 ||
        h_latest <= 0) {
        QGP_LOG_INFO(LOG_TAG, "automatic root: %s gave no latest block "
                     "(rc %d: %s)", net->nodes[p].label, prc,
                     provider_err_name(perr.code));
        return LIGHT_AUTO_SHORT;
    }
    target = h_latest > NODUS_LIGHT_AUTO_ROOT_BELOW_TIP
             ? h_latest - NODUS_LIGHT_AUTO_ROOT_BELOW_TIP : h_latest;

    /* Every connected pinned node, the primary included, at `target`. */
    for (size_t i = 0; i < n_pinned && !g_stop; i++) {
        if (!net_slot_ready(net, i)) continue;
        memset(&perr, 0, sizeof(perr));
        prc = net->tables[i].light_block(net->tables[i].ctx, target, buf,
                                         &perr);
        if (prc == CMT_FAULT) {
            QGP_LOG_ERROR(LOG_TAG, "automatic root: local fault asking %s "
                          "for block %lld", net->nodes[i].label,
                          (long long)target);
            return LIGHT_AUTO_FAULT;
        }
        if (prc != CMT_OK) {
            /* Silence, or a block that does not decode: not an answer. */
            QGP_LOG_INFO(LOG_TAG, "automatic root: %s gave no block %lld: %s",
                         net->nodes[i].label, (long long)target,
                         provider_err_name(perr.code));
            continue;
        }
        if (block_summary(buf, &h, hash, &bt) != 0 || h != target) {
            QGP_LOG_WARN(LOG_TAG, "automatic root: %s sent a block that is "
                         "not block %lld; not counted", net->nodes[i].label,
                         (long long)target);
            continue;
        }
        /* The agreement is nodus_light_root_tally_*: no id is passed, so
         * every slot that answers counts, as before. */
        switch (nodus_light_root_tally_add(&tally, NULL, hash)) {
        case NODUS_LIGHT_ROOT_TALLY_COUNTED:
            if (tally.answers == 1u) {
                memcpy(hash_out, hash, CMT_TMHASH_SIZE);
                first = i;
            }
            break;
        case NODUS_LIGHT_ROOT_TALLY_DISAGREE:
            /* No majority is taken (K25-12). */
            QGP_LOG_ERROR(LOG_TAG, "automatic root: %s and %s hold different "
                          "blocks at %lld", net->nodes[first].label,
                          net->nodes[i].label, (long long)target);
            fprintf(stderr, "The network nodes disagree about block %lld — "
                    "not starting; contact the operator.\n"
                    "(%s and %s answered with different blocks.)\n",
                    (long long)target, net->nodes[first].label,
                    net->nodes[i].label);
            return LIGHT_AUTO_DISAGREE;
        default:                    /* not reachable without a node id */
            QGP_LOG_ERROR(LOG_TAG, "automatic root: the agreement tally "
                          "refused an answer of %s", net->nodes[i].label);
            return LIGHT_AUTO_FAULT;
        }
        answers = tally.answers;
    }
    if (!nodus_light_root_tally_enough(&tally,
                                       NODUS_LIGHT_AUTO_ROOT_MIN_ANSWERS)) {
        QGP_LOG_INFO(LOG_TAG, "automatic root: %u node(s) answered block "
                     "%lld, %u needed", (unsigned)answers, (long long)target,
                     (unsigned)NODUS_LIGHT_AUTO_ROOT_MIN_ANSWERS);
        return LIGHT_AUTO_SHORT;
    }
    *t_out       = target;
    *answers_out = answers;
    return LIGHT_AUTO_OK;
}

/* An automatic-root construction refusal that means "not enough nodes
 * answered just now" — the step is tried again, as for LIGHT_AUTO_SHORT:
 *   · INIT_AGREEMENT_SHORT — the library's own ≥ 2 agreement (R6) was
 *     not reached; nothing is saved.
 *   · PROVIDER with NO_RESPONSE or HEIGHT_TOO_HIGH — no node delivered a
 *     block the constructor asked for: light_block_from_primary
 *     (cmt_light_client.c:485-507) replaces a silent primary through
 *     find_new_primary (:414-476), which asks every witness and, when
 *     none answers, returns PROVIDER with the LAST witness's error
 *     (:470-474). A node at its dnac_light_block limit is NO_RESPONSE
 *     through the provider's mapping (nodus_light_provider.h, BUGS Z-45).
 * PROVIDER with LIGHT_BLOCK_NOT_FOUND is NOT retried: the target was just
 * served by ≥ 2 nodes, so the missing block is most likely the expired
 * store's old height, which check_trusted_header_using_options asks the
 * primary for first (cmt_light_client.c:1559-1572) and which waiting does
 * not bring back. Any other refusal stops the program too. */
static bool auto_construct_retryable(int rc, const cmt_light_client_error_t *e)
{
    return rc == CMT_REJECT &&
           (e->code == CMT_LIGHT_CLIENT_ERR_INIT_AGREEMENT_SHORT ||
            (e->code == CMT_LIGHT_CLIENT_ERR_PROVIDER &&
             (e->provider.code == CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE ||
              e->provider.code == CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH)));
}

/* ── one running light client (light_core_t, nodus_light_core.h) ──────── */

static void core_sessions(light_core_t *core)
{
    if (core->on_sessions != NULL) core->on_sessions(core->hook_ctx);
}

/* K25-12 — take the starting block from the pinned nodes and build the client
 * over it, trying until a root is taken or the nodes disagree. Used by the
 * first start and by a new start after the trusted header has expired. The
 * client is built into core->c. */
static int core_take_auto_root(light_core_t *core)
{
    const light_args_t *a = core->a;
    bool                told_short = false;

    for (;;) {
        int64_t target = 0;
        size_t  answers = 0;
        int     rc;
        int     arc = root_auto(&core->net, core->n_pinned, core->out,
                                &target, core->trust_hash, &answers);

        if (g_stop) return LIGHT_CORE_STOPPED;
        if (arc == LIGHT_AUTO_DISAGREE) return LIGHT_CORE_FAIL;
        if (arc == LIGHT_AUTO_FAULT) {
            fprintf(stderr, "starting failed (a local fault); see the "
                    "log\n");
            return LIGHT_CORE_FAIL;
        }
        if (arc == LIGHT_AUTO_OK) {
            core->trust.height = target;
            memset(&core->err, 0, sizeof(core->err));
            rc = cmt_light_client_new(core->chain_id, sizeof(core->chain_id),
                                      &core->trust, &core->net.primary,
                                      core->net.witnesses,
                                      core->net.n_witnesses, &core->st.store,
                                      &core->opts, &core->c, &core->err);
            if (rc == CMT_OK) {
                printf("starting point: block %lld taken from %u nodes "
                       "that all agree\n", (long long)target,
                       (unsigned)answers);
                fflush(stdout);
                return LIGHT_CORE_OK;
            }
            if (!auto_construct_retryable(rc, &core->err)) {
                if (rc == CMT_REJECT) {
                    print_construct_error("starting the light client",
                                          &core->err, &core->net,
                                          a->data_dir, true);
                } else {
                    fprintf(stderr, "starting the light client failed (a "
                            "local fault: store, allocation or "
                            "provider)\n");
                }
                return LIGHT_CORE_FAIL;
            }
            QGP_LOG_INFO(LOG_TAG, "automatic root at %lld refused by the "
                         "light client (code %d: %s); trying again",
                         (long long)target, core->err.code,
                         client_err_name(core->err.code));
        }
        if (!told_short) {
            printf("could not reach enough nodes to start; check the "
                   "internet connection (trying again every %llu s)\n",
                   (unsigned long long)a->interval_s);
            fflush(stdout);
            told_short = true;
            if (core->on_no_network != NULL)
                core->on_no_network(core->on_no_network_ctx);
        }
        for (uint64_t slept = 0;
             !g_stop && slept < a->interval_s * 1000u;
             slept += NODUS_LIGHT_SLEEP_SLICE_MS) {
            if (core->on_wait != NULL) core->on_wait(core->hook_ctx);
            qgp_platform_sleep_ms(NODUS_LIGHT_SLEEP_SLICE_MS);
        }
        if (g_stop) return LIGHT_CORE_STOPPED;
        net_retry_unstarted(&core->net);
        core_sessions(core);
        if (g_stop) return LIGHT_CORE_STOPPED;
    }
}

void light_core_close(light_core_t *core)
{
    if (core->on_close != NULL) core->on_close(core->hook_ctx);
    cmt_light_client_free(core->c);
    core->c = NULL;
    if (core->net_up) net_free(&core->net);
    core->net_up = false;
    cmt_light_block_buf_free(core->out);
    cmt_light_block_buf_free(core->vbuf);
    core->out = core->vbuf = NULL;
    if (core->st_open) store_close(&core->st);
    core->st_open = false;
    if (!core->lk_given) qgp_platform_release_identity_lock(core->lk);
    core->lk = -1;
}

int light_core_open(light_core_t *core, const nodus_identity_t *session_id,
                    int quiet)
{
    const light_args_t *a = core->a;
    int                 root_mode = LIGHT_ROOT_STORE;
    const char         *root_source = NULL;
    int                 rc;

    light_set_quiet(quiet);
    core->c = NULL;
    core->out = core->vbuf = NULL;
    core->st_open = false;
    core->net_up = false;
    core->stored_last = -1;
    core->n_pinned = a->n_nodes;
    core->last_rc = CMT_OK;
    core->last_code = CMT_LIGHT_CLIENT_ERR_NONE;
    core->told_postponed = false;
    core->rebuild_due = false;
    memset(&core->trust, 0, sizeof(core->trust));
    memset(&core->st, 0, sizeof(core->st));
    memset(&core->net, 0, sizeof(core->net));
    if (!core->lk_given) core->lk = -1;

    if (a->trust_hash_hex != NULL &&
        hex_decode_exact(a->trust_hash_hex, core->trust_hash,
                         sizeof(core->trust_hash)) != 0) {
        return LIGHT_CORE_FAIL;     /* the callers check this before */
    }
    if (!core->lk_given) {
        core->lk = dir_lock(a->data_dir);
        if (core->lk < 0) return LIGHT_CORE_FAIL;
    }
    if (store_open(&core->st, a->data_dir, core->chain_id) != 0) goto fail;
    core->st_open = true;
    if (cmt_light_store_db_last_light_block_height(core->st.db,
                                                   &core->stored_last) != CMT_OK) {
        fprintf(stderr, "the light store cannot be read\n");
        goto fail;
    }
    core->out  = cmt_light_block_buf_new();
    core->vbuf = cmt_light_block_buf_new();
    if (core->out == NULL || core->vbuf == NULL) {
        fprintf(stderr, "out of memory\n");
        goto fail;
    }

    /* The trust root (file header, THE TRUST ROOT): where it comes from
     * is decided before any network call; the automatic root itself needs
     * the nodes, so it is fetched after they connect. */
    if (root_pick(a, &core->st, core->stored_last, core->out,
                  &root_mode) != 0) goto fail;
    core->is_auto = (root_mode == LIGHT_ROOT_AUTO);
    if (root_mode == LIGHT_ROOT_OPERATOR) {
        root_source        = "operator input";
        core->trust.height = (int64_t)a->trust_height;
    } else if (root_mode == LIGHT_ROOT_STORE) {
        root_source        = "the light store";
    } else {
        root_source        = "the network nodes";
    }
    core->trust.hash     = core->trust_hash;
    core->trust.period   = NODUS_LIGHT_TRUSTING_PERIOD_NS;   /* K25-2 */
    core->trust.hash_len = sizeof(core->trust_hash);

    cmt_light_client_options_default(&core->opts);
    core->opts.max_trace_len       = NODUS_LIGHT_MAX_TRACE_LEN;
    core->opts.max_verify_steps    = NODUS_LIGHT_MAX_VERIFY_STEPS;
    core->opts.max_skipping_cache  = NODUS_LIGHT_MAX_SKIPPING_CACHE;
    core->opts.max_backwards_steps = NODUS_LIGHT_MAX_BACKWARDS_STEPS;
    core->opts.confirm             = confirm_reroot;
    core->opts.confirm_ctx         = &core->is_auto;

    if (net_init_with_id(&core->net, (light_node_t *)a->nodes, a->n_nodes,
                         core->chain_id, session_id) != 0) goto fail;
    core->net_up = true;
    /* The automatic root retries until nodes answer (below), so no node
     * reachable yet does not end the program on that path. */
    rc = net_connect(&core->net);
    core_sessions(core);
    if (g_stop) { light_core_close(core); return LIGHT_CORE_STOPPED; }
    if (rc != 0 && !core->is_auto) {
        light_core_close(core);
        return LIGHT_CORE_NO_NETWORK;
    }
    /* The update-required warning at start (design 2026-10-20 §1 B), on
     * the primary; with no node connected yet it waits for the refresh. */
    light_compat_check(&core->net, core->net.primary_idx);

    if (core->is_auto) {
        rc = core_take_auto_root(core);
        if (rc == LIGHT_CORE_STOPPED) { light_core_close(core); return rc; }
        if (rc != LIGHT_CORE_OK) goto fail;
    } else {
        memset(&core->err, 0, sizeof(core->err));
        if (root_mode == LIGHT_ROOT_OPERATOR) {
            rc = cmt_light_client_new(core->chain_id, sizeof(core->chain_id),
                                      &core->trust, &core->net.primary,
                                      core->net.witnesses,
                                      core->net.n_witnesses, &core->st.store,
                                      &core->opts, &core->c, &core->err);
        } else {
            rc = cmt_light_client_new_from_trusted_store(
                    core->chain_id, sizeof(core->chain_id),
                    NODUS_LIGHT_TRUSTING_PERIOD_NS, &core->net.primary,
                    core->net.witnesses, core->net.n_witnesses,
                    &core->st.store, &core->opts, &core->c, &core->err);
        }
        if (rc != CMT_OK) {
            if (rc == CMT_REJECT) {
                print_construct_error("starting the light client", &core->err,
                                      &core->net, a->data_dir, false);
            } else {
                fprintf(stderr, "starting the light client failed (a local "
                        "fault: store, allocation or provider)\n");
            }
            if (g_stop || auto_construct_retryable(rc, &core->err)) {
                light_core_close(core);
                return g_stop ? LIGHT_CORE_STOPPED : LIGHT_CORE_NO_NETWORK;
            }
            goto fail;
        }
    }
    QGP_LOG_INFO(LOG_TAG, "light client started: root from %s, %u nodes",
                 root_source, (unsigned)core->net.n);
    if (core->print_start) {
        printf("nodus-light: chain ");
        print_hex(core->chain_id, NODUS_LIGHT_HASH_PREFIX_BYTES);
        printf("..., root from %s, primary %s, %u witness(es), trusting "
               "period 48 h, update every %llu s\n", root_source,
               core->net.nodes[core->net.primary_idx].label,
               (unsigned)cmt_light_client_witness_count(core->c),
               (unsigned long long)a->interval_s);
        if (cmt_light_client_trusted_light_block(core->c, 0, core->out,
                                                 &core->err) == CMT_OK) {
            print_block_line("trusted", core->out,
                             cmt_light_client_witness_count(core->c));
        }
    }
    if (cmt_light_client_attack_locked(core->c)) {
        print_attack_counts(&core->st);
        print_clear_hint(a->data_dir);
    }
    core->locked = cmt_light_client_attack_locked(core->c);
    core->last_wc = cmt_light_client_witness_count(core->c);
    core->last_primary = core->net.nodes[core->net.primary_idx].label;
    core->next_refresh_ms = nodus_time_mono_ms() + core->refresh_first_ms;
    return LIGHT_CORE_OK;

fail:
    light_core_close(core);
    return LIGHT_CORE_FAIL;
}

int light_core_reroot(light_core_t *core)
{
    int rc;

    if (core->c != NULL && cmt_light_client_attack_locked(core->c)) {
        return LIGHT_CORE_FAIL;     /* no new root is taken over a lock */
    }
    /* D20: one client object per store: the old one goes first */
    cmt_light_client_free(core->c);
    core->c = NULL;
    for (size_t i = 0; i < core->net.n; i++) core->net.pending[i] = false;
    core->is_auto = true;
    printf("The last trusted block is older than 48 hours: taking a new "
           "starting point from the network.\n");
    fflush(stdout);
    net_assign(&core->net, core->net.primary_idx < core->net.n
                               ? core->net.primary_idx : 0);
    rc = core_take_auto_root(core);
    if (rc == LIGHT_CORE_OK) {
        core->expired = false;
        core->last_rc = CMT_OK;
        core->last_code = CMT_LIGHT_CLIENT_ERR_NONE;
        core->last_wc = cmt_light_client_witness_count(core->c);
        core->last_primary = core->net.nodes[core->net.primary_idx].label;
    }
    return rc;
}

int light_core_update(light_core_t *core)
{
    cmt_time_t      now;
    size_t          wc;
    const uint8_t  *pid = NULL;
    size_t          pid_len = 0;
    cmt_light_client_t *c = core->c;
    const light_args_t *a = core->a;

    core->advanced = false;
    core->expired  = false;
    net_retry_unstarted(&core->net);
    core_sessions(core);
    if (g_stop) return 0;
    if (c == NULL) {          /* a re-root failed: only a new one helps */
        core->expired = true;
        return 0;
    }
    if (wall_now(&now) != 0) {
        fprintf(stderr, "the wall clock cannot be read; stopping\n");
        return -1;
    }
    memset(&core->err, 0, sizeof(core->err));
    core->rc = cmt_light_client_update(c, now, core->out, &core->advanced,
                                       &core->err);
    wc = cmt_light_client_witness_count(c);

    if (cmt_light_client_primary_id(c, &pid, &pid_len) == CMT_OK) {
        const char *lbl = net_label_of_id(&core->net, pid, pid_len);
        if (strcmp(lbl, core->last_primary) != 0) {
            printf("primary replaced: now %s\n", lbl);
            core->last_primary = lbl;
        }
    }
    if (core->rc == CMT_OK) {
        if (core->advanced || wc != core->last_wc) {
            if (core->advanced) {
                print_block_line("trusted", core->out, wc);
            } else {
                printf("witnesses %u\n", (unsigned)wc);
            }
        }
        if (core->last_rc != CMT_OK) {
            printf("updates resume\n");
        }
    } else if (core->rc == CMT_REJECT &&
               (core->rc != core->last_rc ||
                core->err.code != core->last_code)) {
        switch (core->err.code) {
        case CMT_LIGHT_CLIENT_ERR_WITNESS_BEHIND:
            printf("a witness is behind: waiting (the same target "
                   "block is judged once 2 x clock drift + block lag "
                   "= 30 s have passed)\n");
            break;
        case CMT_LIGHT_CLIENT_ERR_LIGHT_CLIENT_ATTACK:
            QGP_LOG_WARN(LOG_TAG, "light client attack detected; "
                         "the client is locked until the operator "
                         "clears it (K25-10)");
            print_attack(c, &core->net);
            print_attack_counts(&core->st);
            print_clear_hint(a->data_dir);
            break;
        case CMT_LIGHT_CLIENT_ERR_ATTACK_LOCKED:
            print_clear_hint(a->data_dir);
            break;
        case CMT_LIGHT_CLIENT_ERR_NO_WITNESSES:
            fprintf(stderr, "every witness was removed for bad "
                    "answers; no cross-check is possible. Stopping "
                    "(a restart rebuilds the node list).\n");
            core->fatal = true;
            return -1;
        default:
            if (err_is_expired(&core->err)) {
                printf("the last trusted block is older than 48 "
                       "hours. Restart nodus-light: it then takes a "
                       "new starting point from the network by "
                       "itself.\n");
            } else {
                printf("update refused: %s (code %d",
                       client_err_name(core->err.code), core->err.code);
                if (core->err.code == CMT_LIGHT_CLIENT_ERR_PROVIDER ||
                    core->err.reason == CMT_LIGHT_CLIENT_REASON_PROVIDER) {
                    printf(", provider: %s",
                           provider_err_name(core->err.provider.code));
                }
                printf("); retrying every %llu s\n",
                       (unsigned long long)a->interval_s);
            }
            break;
        }
    } else if (core->rc != CMT_OK && core->rc != CMT_REJECT) {
        QGP_LOG_ERROR(LOG_TAG, "update: local fault rc=%d", core->rc);
        fprintf(stderr, "update failed: a local fault (store or "
                "allocation); see the log\n");
    }
    fflush(stdout);
    if (core->rc == CMT_REJECT) core->expired = err_is_expired(&core->err);
    core->locked = cmt_light_client_attack_locked(c);
    core->last_rc   = core->rc;
    core->last_code = (core->rc == CMT_REJECT) ? core->err.code
                                               : CMT_LIGHT_CLIENT_ERR_NONE;
    core->last_wc   = wc;
    return 0;
}

int light_core_maintain(light_core_t *core)
{
    if (core->c == NULL) return 0;
    /* A node that has never connected has no read thread that would bring it
     * back. Here as well as in light_core_update (at most once a minute for
     * both), because the storage role looks for a header only for a reason and
     * may run an epoch without an Update. */
    net_retry_unstarted(&core->net);
    /* K25-11 — the node-list refresh (file header). */
    if (!g_stop && nodus_time_mono_ms() >= core->next_refresh_ms) {
        core->next_refresh_ms = nodus_time_mono_ms() + core->refresh_every_ms;
        (void)light_refresh(core->c, &core->net, core->vbuf);
        /* Also a rebuild that failed or was postponed earlier. */
        core->rebuild_due = net_any_pending(&core->net);
    }
    /* The rebuild waits while this Update returned WITNESS_BEHIND:
     * the object then holds a recorded wait (cmt_light_client.h
     * D21) that lives in memory only, and a new object would drop
     * it and start the wait again on a newly fetched target — safe
     * (nothing is trusted on it) but slower. The wait is 2 x drift
     * + lag = 30 s, the refresh period 600 s, so the deferral is
     * short; once an Update returns anything else, the judged
     * record is cleared (D21) and the rebuild runs. */
    if (core->rebuild_due && !g_stop) {
        if (core->rc == CMT_REJECT &&
            core->err.code == CMT_LIGHT_CLIENT_ERR_WITNESS_BEHIND) {
            if (!core->told_postponed) {
                QGP_LOG_INFO(LOG_TAG, "rebuild postponed: a "
                             "witness-behind wait is recorded");
                core->told_postponed = true;
            }
        } else {
            int out_rc = light_rebuild(&core->c, &core->net, &core->st,
                                       &core->opts);
            core->told_postponed = false;
            core->rebuild_due    = false;   /* retried at the next refresh */
            if (out_rc == LIGHT_REBUILD_NO_CLIENT) {
                core->fatal = true;
                return -1;
            }
            if (out_rc == LIGHT_REBUILD_DONE ||
                out_rc == LIGHT_REBUILD_KEPT_OLD) {
                core->last_wc      = cmt_light_client_witness_count(core->c);
                core->last_primary = core->net.nodes[core->net.primary_idx].label;
            }
        }
    }
    return 0;
}

int light_parse_args(int argc, char **argv, int first, bool allow_trust,
                     bool allow_nodes, bool allow_interval, light_args_t *a)
{
    return parse_args(argc, argv, first, allow_trust, allow_nodes,
                      allow_interval, a);
}

int light_hex_decode_exact(const char *hex, uint8_t *out, size_t want)
{
    return hex_decode_exact(hex, out, want);
}

static int cmd_run(int argc, char **argv)
{
    light_args_t               *a;
    light_core_t                core;
    uint8_t                     chain_id[NODUS_LIGHT_CHAIN_ID_LEN];
    uint8_t                     trust_hash[CMT_TMHASH_SIZE];
    int                         ret = 1;
    int                         rc;
    bool                        opened = false;

    memset(&core, 0, sizeof(core));
    core.lk = -1;
    a = calloc(1, sizeof(*a));
    if (a == NULL) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    if (parse_args(argc, argv, 2, true, true, true, a) != 0) {
        usage();
        free(a);
        return 2;
    }
    if (hex_decode_exact(a->chain_id_hex, chain_id,
                         sizeof(chain_id)) != 0) {
        fprintf(stderr, "--chain-id: 64 hex characters (32 bytes) required\n");
        goto done;
    }
    if (a->trust_hash_hex != NULL &&
        hex_decode_exact(a->trust_hash_hex, trust_hash,
                         sizeof(trust_hash)) != 0) {
        fprintf(stderr, "--trust-hash: %u hex characters (the block's header "
                "hash) are required\n", (unsigned)(2u * sizeof(trust_hash)));
        ret = 2;
        goto done;
    }

    if (!qgp_platform_is_directory(a->data_dir) &&
        qgp_platform_mkdir(a->data_dir) != 0) {
        fprintf(stderr, "cannot create %s\n", a->data_dir);
        goto done;
    }
    core.a                = a;
    memcpy(core.chain_id, chain_id, sizeof(chain_id));
    core.print_start      = 1;
    core.refresh_first_ms = (uint64_t)NODUS_LIGHT_REFRESH_FIRST_S * 1000u;
    core.refresh_every_ms = (uint64_t)NODUS_LIGHT_REFRESH_EVERY_S * 1000u;
    light_install_stop_handlers();
    rc = light_core_open(&core, NULL, 0);
    if (rc == LIGHT_CORE_STOPPED) { ret = 0; goto done; }
    if (rc != LIGHT_CORE_OK) goto done;
    opened = true;

    /* ── the loop ── */
    {
        while (!g_stop) {
            if (light_core_update(&core) != 0) goto done;
            if (g_stop) break;
            if (light_core_maintain(&core) != 0) goto done;

            for (uint64_t slept = 0;
                 !g_stop && slept < a->interval_s * 1000u;
                 slept += NODUS_LIGHT_SLEEP_SLICE_MS) {
                qgp_platform_sleep_ms(NODUS_LIGHT_SLEEP_SLICE_MS);
            }
        }
    }
    printf("stopping\n");
    ret = 0;

done:
    if (opened) light_core_close(&core);
    free(a);
    light_mark_done();
    return ret;
}

/* ── status ──────────────────────────────────────────────────────────── */

static int cmd_status(int argc, char **argv)
{
    light_args_t          *a;
    uint8_t                chain_id[NODUS_LIGHT_CHAIN_ID_LEN];
    light_store_t          st;
    bool                   st_open = false;
    cmt_light_block_buf_t *b = NULL;
    char                  *path = NULL;
    int64_t                first = -1, last = -1;
    uint64_t               size = 0, total = 0, uncleared = 0;
    int                    ret = 1;

    memset(&st, 0, sizeof(st));
    a = calloc(1, sizeof(*a));
    if (a == NULL) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    if (parse_args(argc, argv, 2, false, false, false, a) != 0) {
        usage();
        free(a);
        return 2;
    }
    if (hex_decode_exact(a->chain_id_hex, chain_id,
                         sizeof(chain_id)) != 0) {
        goto done;
    }
    /* Opening creates a file; status must not, so look first. */
    path = qgp_platform_join_path(a->data_dir, NODUS_LIGHT_STORE_FILE);
    if (path == NULL || !qgp_platform_file_exists(path)) {
        printf("no light store in %s\n", a->data_dir);
        ret = path ? 0 : 1;
        goto done;
    }
    if (store_open(&st, a->data_dir, chain_id) != 0) goto done;
    st_open = true;
    if (cmt_light_store_db_last_light_block_height(st.db, &last) != CMT_OK ||
        cmt_light_store_db_first_light_block_height(st.db, &first) != CMT_OK ||
        cmt_light_store_db_size(st.db, &size) != CMT_OK ||
        cmt_light_store_db_attack_records(st.db, &total, &uncleared) != CMT_OK) {
        fprintf(stderr, "the light store cannot be read\n");
        goto done;
    }

    printf("store:          %s\n", st.path);
    printf("chain:          ");
    print_hex(chain_id, NODUS_LIGHT_HASH_PREFIX_BYTES);
    printf("...\n");
    if (last <= 0) {
        printf("trusted block:  none\n");
    } else {
        bool        found = false;
        int64_t     h = 0;
        uint8_t     hash[CMT_TMHASH_SIZE];
        cmt_time_t  t, now, until;
        char        when[64], until_s[64];

        b = cmt_light_block_buf_new();
        if (b == NULL ||
            cmt_light_store_db_light_block(st.db, last, b, &found) != CMT_OK ||
            !found || block_summary(b, &h, hash, &t) != 0) {
            fprintf(stderr, "the trusted block at %lld cannot be read\n",
                    (long long)last);
            goto done;
        }
        format_utc(t.seconds, when, sizeof(when));
        until = cmt_time_add_ns(t, NODUS_LIGHT_TRUSTING_PERIOD_NS);
        format_utc(until.seconds, until_s, sizeof(until_s));
        printf("trusted height: %lld\n", (long long)h);
        printf("trusted hash:   ");
        print_hex(hash, sizeof(hash));
        printf("\n");
        printf("block time:     %s\n", when);
        /* HeaderExpired: expiry == now is already expired. */
        if (wall_now(&now) == 0) {
            printf("trusted until:  %s (48 h trusting period)%s\n", until_s,
                   cmt_time_after(until, now) ? "" : " — EXPIRED; the next "
                   "`run` takes a new starting point from the network "
                   "(not while locked)");
        } else {
            printf("trusted until:  %s (48 h trusting period)\n", until_s);
        }
        printf("stored blocks:  %llu (heights %lld .. %lld)\n",
               (unsigned long long)size, (long long)first, (long long)last);
    }
    printf("lock:           %s\n", uncleared > 0
           ? "LOCKED by an attack record (nodus-light clear-attack)"
           : "not locked");
    printf("attack records: %llu, uncleared %llu\n",
           (unsigned long long)total, (unsigned long long)uncleared);
    ret = 0;

done:
    cmt_light_block_buf_free(b);
    if (st_open) store_close(&st);
    free(path);
    free(a);
    return ret;
}

/* ── clear-attack ────────────────────────────────────────────────────── */

static int cmd_clear_attack(int argc, char **argv)
{
    light_args_t               *a;
    uint8_t                     chain_id[NODUS_LIGHT_CHAIN_ID_LEN];
    char                       *path = NULL;
    intptr_t                    lk = -1;
    light_store_t               st;
    bool                        st_open = false;
    light_net_t                 net;
    bool                        net_up = false;
    cmt_light_client_options_t  opts;
    cmt_light_client_t         *c = NULL;
    cmt_light_client_error_t    err;
    int                         ret = 1;
    int                         rc;

    memset(&st, 0, sizeof(st));
    memset(&net, 0, sizeof(net));
    a = calloc(1, sizeof(*a));
    if (a == NULL) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    if (parse_args(argc, argv, 2, false, true, false, a) != 0) {
        usage();
        free(a);
        return 2;
    }
    if (hex_decode_exact(a->chain_id_hex, chain_id,
                         sizeof(chain_id)) != 0) {
        goto done;
    }
    path = qgp_platform_join_path(a->data_dir, NODUS_LIGHT_STORE_FILE);
    if (path == NULL || !qgp_platform_file_exists(path)) {
        fprintf(stderr, "no light store in %s\n", a->data_dir);
        goto done;
    }
    lk = dir_lock(a->data_dir);
    if (lk < 0) goto done;
    if (store_open(&st, a->data_dir, chain_id) != 0) goto done;
    st_open = true;
    print_attack_counts(&st);

    /* The clear goes through the client (cmt_light_client_attack_clear),
     * which refuses while a record is not durable. Its constructor needs
     * providers but asks them only for their configured chain id, so the
     * clients are initialised and never connected: nothing is sent. */
    cmt_light_client_options_default(&opts);
    opts.max_trace_len       = NODUS_LIGHT_MAX_TRACE_LEN;
    opts.max_verify_steps    = NODUS_LIGHT_MAX_VERIFY_STEPS;
    opts.max_skipping_cache  = NODUS_LIGHT_MAX_SKIPPING_CACHE;
    opts.max_backwards_steps = NODUS_LIGHT_MAX_BACKWARDS_STEPS;
    if (net_init(&net, a->nodes, a->n_nodes, chain_id) != 0) goto done;
    net_up = true;
    net_assign(&net, 0);

    memset(&err, 0, sizeof(err));
    rc = cmt_light_client_new_from_trusted_store(
            chain_id, sizeof(chain_id), NODUS_LIGHT_TRUSTING_PERIOD_NS,
            &net.primary, net.witnesses, net.n_witnesses, &st.store, &opts,
            &c, &err);
    if (rc != CMT_OK) {
        if (rc == CMT_REJECT) {
            print_construct_error("opening the light client", &err, &net,
                                  a->data_dir, false);
        } else {
            fprintf(stderr, "opening the light client failed (a local "
                    "fault: store or allocation)\n");
        }
        goto done;
    }
    if (!cmt_light_client_attack_locked(c)) {
        printf("not locked: there is no uncleared attack record\n");
        ret = 0;
        goto done;
    }
    rc = cmt_light_client_attack_clear(c);
    if (rc == CMT_REJECT) {
        fprintf(stderr, "clear refused: an attack record is not yet written "
                "to the store; the client stays locked\n");
        goto done;
    }
    if (rc != CMT_OK) {
        fprintf(stderr, "clear failed (store failure); the client stays "
                "locked\n");
        goto done;
    }
    printf("cleared: the light client is unlocked (every record is kept, "
           "marked cleared)\n");
    print_attack_counts(&st);
    ret = 0;

done:
    cmt_light_client_free(c);
    if (net_up) net_free(&net);
    if (st_open) store_close(&st);
    qgp_platform_release_identity_lock(lk);
    free(path);
    free(a);
    return ret;
}

/* ── main ────────────────────────────────────────────────────────────── */

/* tests/test_nodus_light.c includes this file with NODUS_LIGHT_NO_MAIN
 * defined, to call the static functions above; the program itself is
 * built without it. */
#undef printf     /* the two macros of "console or log" end here */
#undef fprintf

#ifndef NODUS_LIGHT_NO_MAIN
#include "nodus_light_storage_cmd.h"

int main(int argc, char **argv)
{
#ifdef _WIN32
    /* a library loaded by its name only comes from the system folder, never from
     * the folder of this program or the current one (CMakeLists.txt covers the
     * load-time imports) */
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_USER_DIRS);
#endif
    if (argc < 2) {
        usage();
        return 2;
    }
    if (strcmp(argv[1], "storage") == 0) {
        int rc;

        light_install_stop_handlers();
        rc = nlcmd_text_main(argc, argv, light_stop_flag());
        light_mark_done();
        return rc;
    }
    if (strcmp(argv[1], "run") == 0) return cmd_run(argc, argv);
    if (strcmp(argv[1], "status") == 0) return cmd_status(argc, argv);
    if (strcmp(argv[1], "clear-attack") == 0) return cmd_clear_attack(argc, argv);
    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[1], "help") == 0) {
        usage();
        return 0;
    }
    fprintf(stderr, "unknown command: %s\n", argv[1]);
    usage();
    return 2;
}
#endif /* NODUS_LIGHT_NO_MAIN */
