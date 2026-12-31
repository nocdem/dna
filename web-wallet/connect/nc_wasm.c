/* Nodus Connect thin core — the browser entry (packages NC-2 / NC-4b of
 * docs/plans/2026-09-24-web-connect-design.md rev 5, §1.1, §1.8, §1.9).
 *
 * LINKED INTO THE WALLET'S ONE MODULE (NC-4b). This file owns no session:
 * scripts/build-nodus-send-wasm.sh links it (and the library nc_*.c) into
 * src/nodus/send.wasm, whose crypto/nodus-send-wasm.c owns the identity's
 * ONE tier-2 session, the op bracket and the cancel flag, and hands them
 * over through the "Host" functions of nc_core.h. Two sessions of one
 * identity to one node knock each other off (nodus_auth.c:95-116, design
 * §1.1); the module that built them no longer exists.
 *
 * Keys: the session identity is the send module's (nodus_identity_from_seed
 * of the signing seed). The Messages KEM key (ML-KEM-1024 from the master
 * seed, nc_keys_from_words; there is no round-3 Kyber key)
 * cannot be derived from that seed, so nc_unlock takes the words once,
 * derives nc_keys_t, and refuses unless its ML-DSA-87 public key IS the
 * session's. nc_keys_t carries its own copy of the ML-DSA key (the
 * library's nc_ctx_t signs with keys->id); both copies are wiped by the
 * wallet's lock (nsw_lock -> nc_session_wipe) and by nc_lock.
 *
 * Call model (the send module's, nodus-send-wasm.c "op bracket"):
 *   - every async export (may reach emscripten_sleep) runs inside
 *     nc_begin/nc_end, which enter the SEND MODULE'S bracket: one export
 *     of the whole module at a time, none after its cancel/lock;
 *   - nc_lock, nc_salt_pick and nc_day_today are synchronous and never
 *     reach emscripten_sleep, so JS may call them while another export is
 *     suspended; the module's cancel / lock are nsw_cancel / nsw_lock;
 *   - the state codec exports nc_state_in_alloc / nc_state_project /
 *     nc_state_load (P7, connect/nc_state.h) are synchronous and pure too:
 *     no network, no session material, outside the bracket;
 *   - the groups codec exports (nc_group_*, package G2) are synchronous and
 *     pure (no network). Those that hold no session material
 *     (nc_group_addr_str, nc_group_salt, nc_group_record_read,
 *     nc_group_accept, nc_group_json_read, and G3's nc_group_random,
 *     nc_group_leave, nc_group_in_alloc) run outside the bracket, like
 *     nc_salt_pick; every one that uses the session's keys or the verified
 *     peer cache runs inside it, like nc_hist_*. G3's nc_group_get,
 *     nc_group_put, nc_group_bucket_send and nc_group_bucket_fetch reach
 *     the network (inside the bracket, session_ok);
 *   - each async export does ONE bounded network step (one GET, one GET_ALL
 *     or one PUT, each bounded by the client's request timeout) so the JS
 *     queue can put a wallet operation between two sync steps (design §6.4
 *     F7). The exceptions are the gated writes — nc_profile_update,
 *     nc_salt_reconcile, nc_contacts_add, nc_group_put,
 *     nc_group_bucket_send: a read then at most one write, and both once
 *     more when the store is answered STALE (at most four request timeouts)
 *     — the store must not be split from the read it is based on (§6.4 F4). No export loops over groups; two loop over keys:
 *     - nc_outbox_get_days (web 0.1.73) over days: up to NC_READ_MANY_MAX
 *       (8) day buckets of ONE contact, read with the same strict request
 *       per day, first pages pipelined NC_READ_PIPELINE (4) at a time —
 *       about one request timeout per wave of 4 (two waves at most), plus
 *       the sequential later pages of a day that has more (as
 *       nc_outbox_get), the cancel flag checked before every wave and every
 *       later page. One request per day would cost a round trip per day.
 *     - nc_contact_reads (web 0.1.74) over contacts: the READS of up to
 *       NC_CONTACT_READS_MAX (4) contacts' message checks — per contact the
 *       ACK (nc_ack_get's read) and up to 8 day buckets (nc_outbox_get_days'
 *       reads), the same strict request and checks per key. Up to
 *       NC_CONTACT_READS_KEYS (36) keys, first pages pipelined
 *       NC_READ_PIPELINE (4) at a time and never more in flight (the node's
 *       16 forwarded-lookup slots, NODUS_BF_MAX_BATCHES, are shared by
 *       every user of that node): worst case 9 waves, about 9 request
 *       timeouts (10 s default, nodus.h nodus_client_config_t
 *       request_timeout_ms), plus the sequential later pages of a key that
 *       has more; the usual check (3 days per contact) is 16 keys, 4 waves.
 *       The cancel flag is checked before every wave and every later page.
 *       No write: the salt step (nc_salt_reconcile, a gated read + write)
 *       and every publish stay one contact per call.
 *   - results are one JSON object (json-c), read with nc_result(); u64
 *     values cross as decimal strings, bytes as lowercase hex.
 *
 * RANDOMNESS: the module's one qgp_platform_random (nodus-send-wasm.c:
 * getentropy() -> crypto.getRandomValues in the shipped build) is the only
 * source; this file defines none, nor qgp_secure_memzero.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef __EMSCRIPTEN__
#error "nc_wasm.c is the browser entry; native tests link the library files only"
#endif
#if !defined(NODUS_SEND_RELEASE) && !defined(NODUS_SEND_TEST_FIXED_RANDOM)
#error "nc_wasm.c is linked into the send module only (scripts/build-nodus-send-wasm.sh)"
#endif

#include "nc_core.h"
#include "nc_group.h"
#include "nc_group_net.h"
#include "nc_history.h"
#include "nc_memory.h"

#include "dht/shared/dht_dm_outbox.h"
#include "crypto/nodus_identity.h"
#include "crypto/utils/qgp_log.h"
#include "crypto/utils/qgp_platform.h"      /* qgp_platform_random (the
                                             * module's, nodus-send-wasm.c) */

#include <emscripten.h>
#include <json-c/json.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>                           /* nc_begin: g_ctx.now           */

#define LOG_TAG "NC_WASM"

/* A history record's plaintext cap. Until web 0.1.112 a record crossed
 * ccall as a hex string, which Emscripten copies onto the 1 MiB C stack
 * (stringToUTF8OnStack), so the cap was 64 KiB (128 KiB of hex) — and the
 * one 'state' record outgrew it at about 60 contacts (BUGS W-15). Since
 * 0.1.112 the record's bytes (plaintext to seal, ciphertext to open) cross
 * through the heap input buffer (nc_group_in_alloc below), so the cap is
 * the buffer's: 1 MiB. Records already stored are unchanged (same AAD,
 * same layout); only larger ones become possible. */
#define NC_HIST_PT_MAX 1048576u

static void nc_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* dna_context_new (messenger/dna_api.c:132-150) refuses to build a context
 * without a home directory; it only records "<home>/.qgp" and the Seal code
 * this module calls never reads it. qgp_platform_linux.c is not linked (its
 * qgp_platform_random would replace the module's), so the linux body is
 * given here minus the getpwuid fallback, which Emscripten has no passwd
 * database for: Emscripten's environment sets HOME (/home/web_user). */
const char *qgp_platform_home_dir(void) {
    return getenv("HOME");
}

/* ── error / result ─────────────────────────────────────────────────── */

static char  g_error[256];
static char *g_result;
static size_t g_result_len;
/* 1 while g_error is the "network is busy" text: a send's node answered
 * NODUS_ERR_RATE_LIMITED (fail_rc), or the host's reason copied in
 * (fail_host) carried the send module's busy mark (nsw_error_busy). Read by
 * src/connect/core.js through nc_error_busy() (error.busy) instead of the
 * English text. Every fail() clears it; nc_begin clears it with g_error. */
static int   g_error_busy;

/* nodus-send-wasm.c "Messages host": the busy mark of nc_host_error()
 * (declared here, not in nc_core.h, which is outside this change). */
int nc_host_error_busy(void);

const char *nc_error(void)  { return g_error; }
int nc_error_busy(void)     { return g_error_busy; }
const char *nc_result(void) { return g_result ? g_result : "{}"; }

static nc_ctx_t g_ctx;                  /* what every library call gets     */

static void result_drop(void) {
    if (g_result) { nc_wipe(g_result, g_result_len); free(g_result); }
    g_result = NULL;
    g_result_len = 0;
}

static int fail(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_error, sizeof(g_error), fmt, ap);
    va_end(ap);
    g_error_busy = 0;
    QGP_LOG_WARN(LOG_TAG, "%s", g_error);
    return -1;
}

/* A send whose library rc may be a node's answer code (nc_put returns
 * nodus_client_dput's rc unchanged, nc_read.c nc_put; the NC_ERR_* codes
 * are negative). NODUS_ERR_RATE_LIMITED -> the wallet's busy text (the same
 * words as nodus-send-wasm.c NSW_BUSY_TEXT) and the busy mark; any other rc
 * -> `fmt` exactly as fail() would. @return -1. */
__attribute__((format(printf, 2, 3)))
static int fail_rc(int rc, const char *fmt, ...) {
    if (rc == NODUS_ERR_RATE_LIMITED) {
        snprintf(g_error, sizeof(g_error), "%s",
                 "The network is busy right now. Try again in a few seconds.");
        g_error_busy = 1;
            QGP_LOG_WARN(LOG_TAG, "%s (rc=%d)", g_error, rc);
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_error, sizeof(g_error), fmt, ap);
    va_end(ap);
    g_error_busy = 0;
    QGP_LOG_WARN(LOG_TAG, "%s", g_error);
    return -1;
}

/* nc_outbox_send for a person whose verified profile has no ML-KEM-1024 key
 * (NC_ERR_NO_KEY): the same words as NO_KEY_SEND_TEXT in
 * src/connect/ui/text.js, which the page compares the error against
 * (test/connect-ui.test.js reads both). */
#define NC_NO_KEY_SEND_TEXT \
    "This person has to open Nodus Connect once with a current version before " \
    "they can get your messages. Nothing was sent. The message stays on this " \
    "device."

/* A write that did not end STORED, in plain words (plan 7.5, item 8): this
 * node refused the record as too long-lived, or the nodes asked did ("not
 * stored"), for a record this module signed at the limit: the clock of this
 * device is ahead; any other failure
 * is "could not store" with nothing lost (the text stays on the device and
 * is tried again by the caller, as before). No codes, no counts. */
static int fail_put(int rc, const nc_put_t *p) {
    if (rc == NODUS_ERR_RATE_LIMITED)
        return fail_rc(rc, "unused");
    if (p && (p->outcome == NODUS_DPUT_REFUSED || p->outcome == NODUS_DPUT_NOT_STORED) &&
        p->reason == KAD_REASON_LIFE_TOO_LONG && p->end != 0)
        return fail("Check the clock of this device. It is set too far ahead, "
                    "so the network refused this. Nothing was lost.");
    return fail("Could not store this on the network right now. Nothing was "
                "lost; it stays on this device and will be tried again.");
}

/* The host's reason (nc_host_error) as this export's, with its busy mark. */
static int fail_host(void) {
    fail("%s", nc_host_error());
    g_error_busy = nc_host_error_busy();
    return -1;
}

/* What could not be put into the result counts as lost memory (nc_memory.h),
 * and set_result then answers "Out of memory.": a list that is short or a
 * field that is missing never reaches the page as the whole result.
 *
 * Appends `item` to `list`; takes ownership of `item`. */
static void list_add(json_object *list, json_object *item) {
    if (list && item && json_object_array_add(list, item) == 0) return;
    if (item) json_object_put(item);
    nc_memory_failed();
}

/* Puts `v` into `o`; takes ownership of `v`. NULL is lost memory here (every
 * maker of a value answers NULL for nothing else); json-c would store it as
 * JSON null, and it asserts on a NULL object. */
static void obj_add(json_object *o, const char *key, json_object *v) {
    if (o && v && json_object_object_add(o, key, v) == 0) return;
    if (v) json_object_put(v);
    nc_memory_failed();
}

/* The same for a field that may say "there is none": JSON null when `present`
 * is false (`v` is NULL then). */
static void obj_add_opt(json_object *o, const char *key, bool present, json_object *v) {
    if (present) { obj_add(o, key, v); return; }
    if (!o || json_object_object_add(o, key, NULL) != 0) nc_memory_failed();
}

/* Takes ownership of `o`. `since` = nc_memory_failures() at the start of the
 * call: anything lost since then, the text of the result included, makes the
 * call fail. */
static int set_result_since(json_object *o, unsigned long since) {
    result_drop();
    const char *s = o ? json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN) : NULL;
    size_t len = s ? strlen(s) + 1 : 0;
    char *copy = s ? malloc(len) : NULL;
    if (copy) memcpy(copy, s, len);
    if (o) json_object_put(o);
    if (!copy || nc_memory_failures() != since) {
        if (copy) nc_wipe(copy, len);
        free(copy);
        return fail("Out of memory.");
    }
    g_result = copy;
    g_result_len = len;
    return 0;
}

/* The same for a call that began with nc_begin. */
static int set_result(json_object *o) { return set_result_since(o, g_ctx.mem_failures); }

static json_object *jstr_u64(uint64_t v) {
    char b[21];
    snprintf(b, sizeof(b), "%llu", (unsigned long long)v);
    return json_object_new_string(b);
}

static json_object *jhex(const uint8_t *p, size_t n) {
    static const char d[] = "0123456789abcdef";
    char *s = malloc(2 * n + 1);
    if (!s) return NULL;
    for (size_t i = 0; i < n; i++) { s[2*i] = d[p[i] >> 4]; s[2*i+1] = d[p[i] & 15]; }
    s[2 * n] = '\0';
    json_object *o = json_object_new_string(s);
    nc_wipe(s, 2 * n);
    free(s);
    return o;
}

static void add_read(json_object *o, nc_outcome_t outcome, nc_why_t why) {
    obj_add(o, "outcome",
                           json_object_new_string(nc_outcome_str(outcome)));
    obj_add(o, "why", json_object_new_string(nc_why_str(why)));
}

/* The writer an OPEN read continues after, from the page: "" = from the
 * beginning (*out stays NULL), else exactly 128 lowercase hex characters
 * (nc_fp_parse). Anything else, a missing string included, is refused: a
 * continuation that is not a writer must never read from the beginning in its
 * place. */
static int parse_after(const char *hex, nodus_key_t *key, const nodus_key_t **out) {
    *out = NULL;
    if (!hex) return -1;
    if (hex[0] == '\0') return 0;
    if (nc_fp_parse(hex, key) != 0) return -1;
    *out = key;
    return 0;
}

/* "next" of an OPEN read (nc_open_t): null when the end of the key was
 * reached, else the writer the next call continues after as 128 lowercase hex
 * characters, or "" when the read stopped before any page and was given none
 * (the next call starts from the beginning, as this one did). */
static void add_next(json_object *o, const nc_open_t *op) {
    json_object *v = NULL;
    if (op->more) v = op->has_next ? jhex(op->next.bytes, NODUS_KEY_BYTES)
                                   : json_object_new_string("");
    obj_add_opt(o, "next", op->more, v);
}

/* The reason a node gave for a refusal or a store that no node took, in
 * words of the page's own (the screen text is the page's, plan 7.5). */
static const char *reason_str(uint8_t r) {
    switch (r) {
    case KAD_REASON_NONE:             return "none";
    case KAD_REASON_INVALID:          return "invalid";
    case KAD_REASON_KEY_MISMATCH:     return "key_mismatch";
    case KAD_REASON_EXPIRED:          return "expired";
    case KAD_REASON_LIFE_TOO_LONG:    return "life_too_long";
    case KAD_REASON_BODY_TOO_LARGE:   return "body_too_large";
    case KAD_REASON_OWNER_FULL:       return "owner_full";
    case KAD_REASON_NODE_FULL:        return "node_full";
    case KAD_REASON_CHAIN_UNREADABLE: return "chain_unreadable";
    case KAD_REASON_BUSY:             return "busy";
    case KAD_REASON_LOOKUP_CUT:       return "lookup_cut";
    }
    return "unknown";
}

static const char *dput_str(nodus_dput_outcome_t o) {
    switch (o) {
    case NODUS_DPUT_STORED:     return "stored";
    case NODUS_DPUT_STALE:      return "stale";
    case NODUS_DPUT_NOT_STORED: return "not_stored";
    case NODUS_DPUT_REFUSED:    return "refused";
    default:                    return "could_not";
    }
}

/* What a store ended as (plan 4.7: stored / stale / not stored / refused,
 * with the counts and the reason), as the "put" member of a result. `rc` is
 * the library's return, kept as "put_rc" for the page. */
static void add_put(json_object *o, const nc_put_t *p) {
    json_object *j = json_object_new_object();
    obj_add(j, "outcome", json_object_new_string(dput_str(p->outcome)));
    obj_add(j, "stored_by", json_object_new_int(p->stored_by));
    obj_add(j, "asked", json_object_new_int(p->asked));
    obj_add(j, "reason", json_object_new_string(reason_str(p->reason)));
    obj_add(j, "seq", jstr_u64(p->seq));
    obj_add(j, "end", jstr_u64(p->end));
    obj_add(j, "retried", json_object_new_boolean(p->retried));
    obj_add(o, "put", j);
    obj_add(o, "put_rc", json_object_new_int(p->rc));
}

static int parse_salt(const char *hex, uint8_t out[NC_SALT_LEN]) {
    if (!hex || strnlen(hex, 2 * NC_SALT_LEN + 1) != 2 * NC_SALT_LEN) return -1;
    for (size_t i = 0; i < NC_SALT_LEN; i++) {
        int v[2];
        for (int j = 0; j < 2; j++) {
            char c = hex[2 * i + (size_t)j];
            v[j] = (c >= '0' && c <= '9') ? c - '0'
                 : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
            if (v[j] < 0) return -1;
        }
        out[i] = (uint8_t)(v[0] << 4 | v[1]);
    }
    return 0;
}

static int parse_u64(const char *s, uint64_t *out) {
    if (!s) return -1;
    size_t n = strnlen(s, 21);
    if (n == 0 || n > 20 || (n > 1 && s[0] == '0')) return -1;
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10u) return -1;
        v = v * 10u + d;
    }
    *out = v;
    return 0;
}

/* Lowercase hex of 1..max bytes -> a malloc'd buffer (caller wipes and
 * frees). */
static int parse_hex_var(const char *hex, size_t max, uint8_t **out, size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    if (!hex) return -1;
    size_t h = strnlen(hex, 2 * max + 1);
    if (h == 0 || h > 2 * max || (h & 1u)) return -1;
    uint8_t *b = malloc(h / 2);
    if (!b) return -1;
    for (size_t i = 0; i < h / 2; i++) {
        int v[2];
        for (int j = 0; j < 2; j++) {
            char c = hex[2 * i + (size_t)j];
            v[j] = (c >= '0' && c <= '9') ? c - '0'
                 : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
            if (v[j] < 0) { nc_wipe(b, h / 2); free(b); return -1; }
        }
        b[i] = (uint8_t)(v[0] << 4 | v[1]);
    }
    *out = b;
    *out_len = h / 2;
    return 0;
}

static int parse_hex_fixed(const char *hex, uint8_t *out, size_t n) {
    uint8_t *b;
    size_t len;
    if (parse_hex_var(hex, n, &b, &len) != 0) return -1;
    int rc = len == n ? 0 : -1;
    if (rc == 0) memcpy(out, b, n);
    nc_wipe(b, len);
    free(b);
    return rc;
}

/* ── Messages state (the session itself is the host's) ──────────────── */

static nc_keys_t      g_keys;
/* The highest sequence number this module signed per key, kept for the
 * session (nc_seqmem_t): two writes of one key in one second get different
 * numbers (plan 4.10). */
static nc_seqmem_t    g_seqmem;
static char          *g_words;          /* the caller's words, until unlock */
static size_t         g_words_len;
static uint8_t        g_hist_key[NC_HISTORY_KEY_LEN];
static int g_used;                      /* nc_unlock ran (success or not)   */
static int g_unlocked;                  /* keys derived and checked         */
static int g_closed;                    /* nc_lock ran: terminal            */
static int g_inside;                    /* an nc export is in the bracket   */
static int g_hist_ok;                   /* g_hist_key holds K               */

static int nc_begin(void) {
    if (g_closed) return fail("Messages is locked.");
    if (nc_host_begin() != 0) return fail_host();
    g_inside = 1;
    g_error[0] = '\0';
    g_error_busy = 0;
    result_drop();
    g_ctx.mem_failures = nc_memory_failures();
    // The library reads no clock (nc_ctx_t now): the browser entry gives it
    // the page's time once per export, as the library's own time(NULL) calls
    // read it before (Kurultay #17 item 5).
    g_ctx.now = (uint64_t)time(NULL);
    return 0;
}

static int nc_end(int rc) {
    g_inside = 0;
    int stopped = nc_host_end();
    if (g_closed) nc_session_wipe();        /* nc_lock ran meanwhile       */
    if (stopped || g_closed) { result_drop(); return fail("Wallet is locked."); }
    return rc;
}

/* Every export that SENDS. Messages unlocks on the identity alone (the
 * wallet may not be connected yet), so the client is bound here, on each
 * call: the host's one client exists only once its connect succeeded and
 * its chain was checked (nc_host_client), and the same check the wallet's
 * own exports run (nc_host_session_ok) gates every send. */
static int session_ok(void) {
    if (!g_unlocked) return fail("Messages is not connected.");
    if (nc_host_session_ok() != 0) return fail_host();
    nodus_client_t *client = nc_host_client();
    if (!client || !nodus_client_is_ready(client))
        return fail("Nodus connection is not ready. Try again shortly.");
    g_ctx.client = client;
    return 0;
}

/* ── peer cache: verified profile keys, in memory until lock ────────── */

static nc_peers_t g_peers;                   /* nc_core.h: 64 people      */

static const nc_peer_t *peer_find(const char *fp) { return nc_peers_find(&g_peers, fp); }
static void peer_store(const nc_peer_t *p) { nc_peers_store(&g_peers, p); }

static const nc_peer_t *peer_need(const char *fp) {
    const nc_peer_t *p = peer_find(fp);
    if (!p) fail("Load this contact's profile first.");
    return p;
}

/* ── unlock ─────────────────────────────────────────────────────────── */

/* The words: a buffer of `len` bytes the page fills (UTF-8, NFKD as the
 * wallet normalises them); a NUL follows. nc_unlock wipes and frees it on
 * every path. */
char *nc_words_alloc(int len) {
    if (g_words) { nc_wipe(g_words, g_words_len); free(g_words); g_words = NULL; }
    if (len <= 0 || len > 4096 || g_used || g_closed) return NULL;
    g_words = calloc(1, (size_t)len + 1);
    g_words_len = g_words ? (size_t)len + 1 : 0;
    return g_words;
}

static void words_drop(void) {
    if (g_words) { nc_wipe(g_words, g_words_len); free(g_words); }
    g_words = NULL;
    g_words_len = 0;
}

/* Runs after the wallet's nsw_identify (or nsw_unlock), on ITS identity:
 * no client is created and nothing is sent — the wallet need not be
 * connected yet; the exports that send bind its client later (session_ok).
 * Derives the Messages keys from the words and refuses unless they belong
 * to the session identity. Synchronous in practice (PBKDF2 + key
 * generation, no network wait), bracketed like the others. */
int nc_unlock(int fresh) {
    if (nc_begin() != 0) { words_drop(); return -1; }
    if (g_used) { words_drop(); return nc_end(fail("This Messages connection was already used.")); }
    g_used = 1;
    const nodus_identity_t *session_id = nc_host_identity();
    if (!session_id) {
        words_drop();
        return nc_end(fail("Open the wallet first."));
    }
    if (!g_words) return nc_end(fail("Recovery phrase is missing."));
    int rc = nc_keys_from_words(g_words, &g_keys);
    words_drop();
    if (rc != NC_OK) return nc_end(fail("Recovery phrase was refused."));
    if (memcmp(g_keys.id.pk.bytes, session_id->pk.bytes, sizeof(session_id->pk.bytes)) != 0) {
        nc_keys_wipe(&g_keys);
        return nc_end(fail("These words belong to another Nodus address. Nothing was connected."));
    }

    g_ctx.client = NULL;                    /* bound by session_ok          */
    g_ctx.keys = &g_keys;
    /* A first record is created only by a call that carries the permission
     * (first_begin): the session's "words generated here" flag is only told
     * to the page, so no call without two valid answers can create one. */
    g_ctx.fresh = false;
    memset(&g_seqmem, 0, sizeof(g_seqmem));
    g_ctx.seqmem = &g_seqmem;
    g_ctx.cancel = nc_host_cancel();
    g_unlocked = 1;

    json_object *o = json_object_new_object();
    obj_add(o, "fingerprint", json_object_new_string(g_keys.fp));
    obj_add(o, "fresh", json_object_new_boolean(fresh ? true : false));
    return nc_end(set_result(o));
}

/* First-time records (W-04; thin-core decision Q1, addendum 2026-10-09).
 * The core writes a FIRST record of a gated kind only when ctx->fresh is
 * set for the call (nc_profile.c, nc_contactlist.c, nc_salt.c). Until
 * 0.1.88 that was the session's "words generated in this tab" flag only,
 * because a node answered "could not look" as "empty"; since DHT package A
 * (0c814d70) an EMPTY strict answer means at least one replica answered
 * (nodus_dht_server.c nodus_dht_read_outcome) and "could not look" is
 * UNREADABLE. The page decides per call: `first_ok` 1 = this device never
 * saw the record on the network (its own memory, src/connect/ui/text.js
 * firstRecordAllowed) and two nodes of different owners said it does not
 * exist (src/connect/second-nodes.js), so an EMPTY may create it. The flag
 * is never set between calls: g_ctx.fresh is false outside this bracket. */
static bool first_begin(int first_ok) {
    bool was = g_ctx.fresh;
    if (first_ok) g_ctx.fresh = true;
    return was;
}

/* What the page knows about the own account, given before the writes of the
 * own profile and contact list (synchronous, no network, outside the op
 * bracket like nc_salt_pick):
 *   named      1 only when the page READ this identity's chain name and it is
 *              not empty (R11, src/connect/ui/messages.js chainNameOf); 0 for
 *              no name and for a name that could not be read. Only 1 lets a
 *              record be signed with "no end" (plan 7.3, L8).
 *   floor_dec  the highest sequence number of the own profile this device has
 *              seen or signed, decimal, "" or "0" = none (plan 4.10 item 2).
 *   renew_list 1 when the own contact list read last has less than 10 days
 *              left: the next nc_contacts_add stores the union again even
 *              when it holds nothing new (plan 7.3, L10). 2: it is stored
 *              again whenever it ends (nc_core.h store_again).
 * @return 0, or -1 (nc_error). */
int nc_own_set(int named, const char *floor_dec, int renew_list) {
    uint64_t f = 0;
    if (floor_dec && floor_dec[0] && parse_u64(floor_dec, &f) != 0)
        return fail("Invalid sequence number.");
    g_ctx.named = named ? true : false;
    g_ctx.profile_floor = f;
    g_ctx.renew_list = renew_list ? true : false;
    g_ctx.store_again = renew_list == 2;
    return 0;
}

/* ── R1 ─────────────────────────────────────────────────────────────── */

static json_object *profile_json(const dna_unified_identity_t *id) {
    json_object *p = json_object_new_object();
    obj_add(p, "fingerprint", json_object_new_string(id->fingerprint));
    /* registered_name is shown as a name only after the name->fingerprint
     * check (design §1.9 G9) — NC-4's job; here it is a claim. */
    obj_add(p, "claimed_name",
                           json_object_new_string(id->has_registered_name ? id->registered_name : ""));
    obj_add(p, "bio", json_object_new_string(id->bio));
    obj_add(p, "location", json_object_new_string(id->location));
    obj_add(p, "website", json_object_new_string(id->website));
    obj_add(p, "avatar_base64", json_object_new_string(id->avatar_base64));
    json_object *w = json_object_new_object();
    obj_add(w, "backbone", json_object_new_string(id->wallets.backbone));
    obj_add(w, "eth", json_object_new_string(id->wallets.eth));
    obj_add(w, "sol", json_object_new_string(id->wallets.sol));
    obj_add(w, "trx", json_object_new_string(id->wallets.trx));
    obj_add(w, "bsc", json_object_new_string(id->wallets.bsc));
    obj_add(p, "wallets", w);
    json_object *s = json_object_new_object();
    obj_add(s, "telegram", json_object_new_string(id->socials.telegram));
    obj_add(s, "x", json_object_new_string(id->socials.x));
    obj_add(s, "github", json_object_new_string(id->socials.github));
    obj_add(s, "facebook", json_object_new_string(id->socials.facebook));
    obj_add(s, "instagram", json_object_new_string(id->socials.instagram));
    obj_add(s, "linkedin", json_object_new_string(id->socials.linkedin));
    obj_add(s, "google", json_object_new_string(id->socials.google));
    obj_add(p, "socials", s);
    obj_add(p, "has_mlkem", json_object_new_boolean(id->has_mlkem_pubkey));
    obj_add(p, "version", jstr_u64(id->version));
    obj_add(p, "timestamp", jstr_u64(id->timestamp));
    return p;
}

int nc_profile_get(const char *fp) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    nodus_key_t chk;
    if (nc_fp_parse(fp, &chk) != 0) return nc_end(fail("Invalid Nodus address."));
    nc_read_t raw;
    dna_unified_identity_t *id = NULL;
    nc_peer_t peer;
    nc_profile_read(&g_ctx, fp, &raw, &id, &peer);
    json_object *o = json_object_new_object();
    add_read(o, raw.outcome, raw.why);
    if (raw.outcome == NC_FOUND && id) {
        json_object *p = profile_json(id);
        /* "name": the "<name>:lookup" row that proved a registered name has
         * no label in table K2 (plan 7.3), so nothing here can prove one:
         * "" and the UI shows the ID with the claim beside it; a chain name
         * comes from the chain (ui/chain-names.js). */
        obj_add(p, "name", json_object_new_string(""));
        obj_add(p, "seq", jstr_u64(raw.value->seq));
        /* the end time of the record read (0 = no end): what the page keeps
         * to renew the own profile before it ends (plan 7.3, L10) */
        obj_add(p, "end", jstr_u64(raw.value->end));
        obj_add(o, "profile", p);
        /* the signed row as read, for the page's profile cache
         * (nc_profile_load); it is checked again when loaded */
        obj_add(o, "record",
                               json_object_new_string_len((const char *)raw.value->data,
                                                          (int)raw.value->data_len));
        if (strcmp(fp, g_keys.fp) != 0) peer_store(&peer);
    }
    dna_identity_free(id);
    nc_read_clear(&raw);
    return nc_end(set_result(o));
}

/* A profile row the page kept from an earlier nc_profile_get ("record") —
 * the app keeps profiles 7 days (profile_cache.h:40). No network: the same
 * record checks as a read (nc_profile_check), then the peer's keys are
 * held as after a read. `name`: the name nc_name_verify proved when the row
 * was read; kept only if it is still the row's registered name. */
#define NC_PROFILE_RECORD_MAX 65536
int nc_profile_load(const char *fp, const char *record, const char *name) {
    if (nc_begin() != 0) return -1;
    if (!g_unlocked) return nc_end(fail("Messages is not connected."));
    nodus_key_t chk;
    if (nc_fp_parse(fp, &chk) != 0) return nc_end(fail("Invalid Nodus address."));
    size_t len = record ? strnlen(record, NC_PROFILE_RECORD_MAX + 1) : 0;
    if (len == 0 || len > NC_PROFILE_RECORD_MAX || !name)
        return nc_end(fail("Invalid stored profile."));
    dna_unified_identity_t *id = NULL;
    nc_peer_t peer;
    int chk_rc = nc_profile_check(fp, (const uint8_t *)record, len, &id, &peer);
    /* out of memory here says nothing about the stored profile */
    if (chk_rc == NC_ERR_INTERNAL) return nc_end(fail("Out of memory."));
    if (chk_rc != 0) return nc_end(fail("The stored profile failed its checks."));
    json_object *p = profile_json(id);
    bool keep = name[0] && id->has_registered_name &&
                strcmp(name, id->registered_name) == 0;
    obj_add(p, "name", json_object_new_string(keep ? name : ""));
    json_object *o = json_object_new_object();
    obj_add(o, "profile", p);
    if (strcmp(fp, g_keys.fp) != 0) peer_store(&peer);
    dna_identity_free(id);
    return nc_end(set_result(o));
}

/* `first_ok`: first_begin above. */
int nc_profile_update(const char *patch_json, int first_ok) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    nc_profile_result_t r;
    bool was = first_begin(first_ok);
    int rc = nc_profile_publish(&g_ctx, patch_json, &r);
    g_ctx.fresh = was;
    if (rc != NC_OK) return nc_end(fail("Profile update did not run (%d).", rc));
    static const char *const ST[] = { "published", "wait", "failed", "bad_patch" };
    json_object *o = json_object_new_object();
    obj_add(o, "status", json_object_new_string(ST[r.status]));
    json_object *rd = json_object_new_object();
    add_read(rd, r.read.outcome, r.read.why);
    obj_add(o, "read", rd);
    obj_add(o, "created", json_object_new_boolean(r.created));
    add_put(o, &r.put);
    obj_add(o, "version", jstr_u64(r.version));
    obj_add(o, "read_seq", jstr_u64(r.read_seq));
    return nc_end(set_result(o));
}

/* ── R2 ─────────────────────────────────────────────────────────────── */

/* One step of the own request box (nc_requests_fetch_from): `after_hex` is
 * the writer the step continues after, "" from the beginning, else 128
 * lowercase hex characters (anything else is refused, nothing is read).
 * "next" in the result: null when the end of the box was reached, else the
 * writer to continue after in the next check ("" when no page was read and
 * none was given). A continuing step whose first answer is EMPTY says
 * "empty" with "next" null: the end of the box, not an empty box; the page
 * keeps what the earlier steps found (src/connect/open-scan.js). */
int nc_requests_get(const char *after_hex) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    nodus_key_t after_key;
    const nodus_key_t *after;
    if (parse_after(after_hex, &after_key, &after) != 0)
        return nc_end(fail("Invalid request box continuation."));
    nc_requests_t r;
    int rc = nc_requests_fetch_from(&g_ctx, after, &r);
    if (rc != NC_OK) return nc_end(fail("Contact requests could not be read (%d).", rc));
    json_object *o = json_object_new_object();
    add_read(o, r.read.outcome, r.read.why);
    add_next(o, &r.read);
    /* One step of the box, at most NC_READ_MAX_PAGES pages (9.3a): a cut-short
     * read is "unreadable", and "requests" then holds those of the pages that
     * were read; "next" says where the next check goes on. The counts say how
     * the read went. */
    obj_add(o, "partial", json_object_new_boolean(false));
    obj_add(o, "truncated", json_object_new_boolean(false));
    obj_add(o, "pages", jstr_u64(r.read.pages));
    obj_add(o, "expired", jstr_u64(r.read.expired));
    json_object *c = json_object_new_object();
    obj_add(c, "bad_request", jstr_u64(r.bad_request));
    obj_add(c, "cancelled", jstr_u64(r.cancelled));
    /* entries in the old format: counted, never opened (plan 4.3) */
    obj_add(c, "old_format", jstr_u64(r.old_format));
    obj_add(o, "dropped", c);
    json_object *a = json_object_new_array();
    for (size_t i = 0; i < r.count; i++) {
        const nc_request_t *q = &r.items[i];
        json_object *e = json_object_new_object();
        obj_add(e, "sender", json_object_new_string(q->sender_fp));
        obj_add(e, "claimed_name", json_object_new_string(q->sender_name));
        obj_add(e, "message", json_object_new_string(q->message));
        obj_add(e, "timestamp", jstr_u64(q->timestamp));
        obj_add(e, "expiry", jstr_u64(q->expiry));
        obj_add_opt(e, "salt", q->has_salt, q->has_salt ? jhex(q->salt, NC_SALT_LEN) : NULL);
        obj_add(e, "acceptance", json_object_new_boolean(q->is_acceptance));
        /* the salt of the request an acceptance answers; null for a request */
        obj_add_opt(e, "answers", q->has_answers, q->has_answers ? jhex(q->answers, NC_SALT_LEN) : NULL);
        list_add(a, e);
    }
    obj_add(o, "requests", a);
    /* the writers of the old-format entries of this step, each once (128 hex) */
    json_object *olds = json_object_new_array();
    for (size_t i = 0; i < r.n_old_senders; i++)
        list_add(olds, json_object_new_string(r.old_senders[i].fp));
    obj_add(o, "old_format", olds);
    nc_requests_clear(&r);
    return nc_end(set_result(o));
}

/* The result of the three request calls (plan 4.2, 4.4, D-3): the export
 * succeeds whenever the call decided, and "status" says what happened (one
 * exception: a withdrawal whose box could not be read fails, see there), one of
 * sent, no_key, busy, unreadable, clock, not_sent, not_confirmed. When the
 * recipient's profile was read in this call, how that read ended is there too
 * (add_read); after a tried write, how the store ended (add_put). */
static void add_req_result(json_object *o, const nc_req_result_t *r) {
    obj_add(o, "status", json_object_new_string(nc_req_status_str(r->status)));
    if (r->status != NC_REQ_SENT)
        /* "key": nothing was written (busy then means nothing was sent);
         * "store": a write was tried (busy then means uncertain) */
        obj_add(o, "stage", json_object_new_string(r->store_tried ? "store" : "key"));
    /* how the key lookup ended, for the log (only when the profile was read) */
    if (r->looked_up) add_read(o, r->key_outcome, r->key_why);
    if (r->store_tried) add_put(o, &r->put);
}

/* The answer of a request or an acceptance. By now the write is decided:
 * `r->status` is a plain value, and memory lost before this point is part of it
 * (nc_put stores nothing then: not_sent). The page must hear that nothing left
 * this device (it takes its "accepting" mark back, plan 4.4), so the count
 * starts anew here: only what is lost while the answer is written makes the
 * call fail, and the page then takes the attempt as uncertain. `salt` (may be
 * NULL) goes into the answer when the request was sent. */
static int req_answer(const nc_req_result_t *r, const uint8_t *salt) {
    const unsigned long since = nc_memory_failures();
    json_object *o = json_object_new_object();
    if (salt && r->status == NC_REQ_SENT) obj_add(o, "salt", jhex(salt, NC_SALT_LEN));
    add_req_result(o, r);
    return set_result_since(o, since);
}

#ifdef NODUS_SEND_TEST_FIXED_RANDOM
/* TEST ONLY (the parity build's test module, test/connect-memory-wasm.test.js):
 * the answer of a write that ended `status` in a call that lost memory. */
int nc_test_req_answer(int status);
int nc_test_req_answer(int status) {
    nc_req_result_t r;
    memset(&r, 0, sizeof(r));
    r.status = (nc_req_status_t)status;
    r.store_tried = true;
    nc_memory_failed();
    return req_answer(&r, NULL);
}
#endif

/* A held profile of `fp` for the key lookup, and keeping the one a lookup
 * read (the module's memory of verified profiles holds 64 people). */
static const nc_peer_t *peer_held(const char *fp) { return peer_find(fp); }

static void req_keep_peer(const nc_req_result_t *r) {
    if (r->peer_valid) peer_store(&r->peer);
}

/* NEW: `message` is a C string, valid UTF-8 and at most 255 bytes (the page
 * refuses a zero byte before the call: a C string cannot carry one). The salt
 * is drawn here, as the app does (dna_engine_contacts.c:349-356); the result
 * carries it as "salt" when the status is "sent". */
int nc_request_new(const char *fp, const char *message) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    uint8_t salt[NC_SALT_LEN];
    if (qgp_platform_random(salt, sizeof(salt)) != 0)
        return nc_end(fail("No randomness available."));
    nc_req_result_t *res = calloc(1, sizeof(*res));
    if (!res) { nc_wipe(salt, sizeof(salt)); return nc_end(fail("Out of memory.")); }
    int rc = nc_request_send(&g_ctx, fp, message && message[0] ? message : NULL, salt,
                             peer_held(fp), res);
    if (rc != NC_OK) {
        nc_wipe(salt, sizeof(salt));
        free(res);
        return nc_end(fail("This request was refused before anything was read."));
    }
    req_keep_peer(res);
    rc = req_answer(res, salt);
    nc_wipe(salt, sizeof(salt));
    free(res);
    return nc_end(rc);
}

/* APPROVE: `salt_hex` the salt the pair will use, `answers_hex` the salt the
 * request offered (both mandatory, 64 lowercase hex characters, not all
 * zero). */
int nc_request_approve(const char *fp, const char *salt_hex, const char *answers_hex) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    uint8_t salt[NC_SALT_LEN], answers[NC_SALT_LEN];
    if (parse_salt(salt_hex, salt) != 0 || parse_salt(answers_hex, answers) != 0) {
        nc_wipe(salt, sizeof(salt));
        nc_wipe(answers, sizeof(answers));
        return nc_end(fail("Invalid salt."));
    }
    nc_req_result_t *res = calloc(1, sizeof(*res));
    if (!res) {
        nc_wipe(salt, sizeof(salt));
        nc_wipe(answers, sizeof(answers));
        return nc_end(fail("Out of memory."));
    }
    int rc = nc_request_accept(&g_ctx, fp, salt, answers, peer_held(fp), res);
    nc_wipe(salt, sizeof(salt));
    nc_wipe(answers, sizeof(answers));
    if (rc != NC_OK) { free(res); return nc_end(fail("Invalid salt.")); }
    req_keep_peer(res);
    rc = req_answer(res, NULL);
    free(res);
    return nc_end(rc);
}

/* The withdrawal is an empty body with the same end time as the entry it
 * withdraws (plan 4.6); the entry is read first. Nothing to withdraw is a
 * success (status "sent", no store result). A box that could not be read
 * writes nothing: the call fails (rc != 0), never taken as "no request". */
int nc_request_withdraw(const char *fp) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    nc_req_result_t *res = calloc(1, sizeof(*res));
    if (!res) return nc_end(fail("Out of memory."));
    int rc = nc_request_cancel(&g_ctx, fp, res);
    if (rc != NC_OK) { free(res); return nc_end(fail("Invalid Nodus address.")); }
    if (res->status == NC_REQ_UNREADABLE) {
        free(res);
        return nc_end(fail("Could not check the request on the network right "
                           "now. Nothing was changed."));
    }
    /* the strict count (from the start of the call): "nothing to withdraw" is
     * read from the box, and a read that lost memory must not say it */
    json_object *o = json_object_new_object();
    add_req_result(o, res);
    free(res);
    return nc_end(set_result(o));
}

/* The own entry in `fp`'s request box (plan 4.7), one read, no write:
 * { outcome, why, format }: outcome found | empty | unreadable; format "old"
 * (written with an older version of Connect), "new", or "none" (absent, empty
 * or withdrawn, and when the box could not be read: the page asks again). */
int nc_request_own(const char *fp) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    nc_req_own_t own;
    int rc = nc_request_own_read(&g_ctx, fp, &own);
    if (rc != NC_OK) return nc_end(fail("Invalid Nodus address."));
    json_object *o = json_object_new_object();
    add_read(o, own.read.outcome, own.read.why);
    const char *st = own.read.outcome != NC_UNREADABLE && own.present ? (own.old_format ? "old" : "new") : "none";
    obj_add(o, "format", json_object_new_string(st));
    nc_req_own_clear(&own);
    return nc_end(set_result(o));
}

/* ── R3 ─────────────────────────────────────────────────────────────── */

int nc_salt_get(const char *fp) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    const nc_peer_t *peer = peer_need(fp);
    if (!peer) return nc_end(-1);
    nc_salt_read_t r;
    int rc = nc_salt_read(&g_ctx, peer, &r);
    if (rc != NC_OK) return nc_end(fail("Salt could not be read (%d).", rc));
    json_object *o = json_object_new_object();
    add_read(o, r.read.outcome, r.read.why);
    obj_add(o, "partial", json_object_new_boolean(true));
    obj_add(o, "found", json_object_new_boolean(r.found));
    obj_add_opt(o, "salt", r.found, r.found ? jhex(r.salt, NC_SALT_LEN) : NULL);
    obj_add(o, "authenticated", jstr_u64(r.authenticated));
    obj_add(o, "wrong_pair", jstr_u64(r.wrong_pair));
    obj_add(o, "old_packets", jstr_u64(r.old_packets));
    nc_salt_read_clear(&r);
    return nc_end(set_result(o));
}

/* Synchronous and pure: the native reconcile rule. */
int nc_salt_pick(const char *local_hex, const char *dht_hex) {
    const unsigned long since = nc_memory_failures();
    uint8_t l[NC_SALT_LEN], d[NC_SALT_LEN], c[NC_SALT_LEN];
    const uint8_t *lp = NULL, *dp = NULL;
    if (local_hex && local_hex[0]) { if (parse_salt(local_hex, l) != 0) return fail("Invalid salt."); lp = l; }
    if (dht_hex && dht_hex[0]) { if (parse_salt(dht_hex, d) != 0) return fail("Invalid salt."); dp = d; }
    bool republish = false;
    nc_salt_choice_t ch = nc_salt_choose(lp, dp, c, &republish);
    static const char *const CH[] = { "keep_local", "take_dht", "none" };
    json_object *o = json_object_new_object();
    obj_add(o, "choice", json_object_new_string(CH[ch]));
    obj_add_opt(o, "salt", ch != NC_SALT_NONE, ch == NC_SALT_NONE ? NULL : jhex(c, NC_SALT_LEN));
    obj_add(o, "republish_wanted", json_object_new_boolean(republish));
    nc_wipe(l, sizeof(l)); nc_wipe(d, sizeof(d)); nc_wipe(c, sizeof(c));
    return set_result_since(o, since);
}

/* What nc_salt_sync ended with, for the page. "salt" is null while the salt
 * has to wait (the page keeps its own) and when neither side has one. Clears
 * `s`. */
static json_object *salt_answer(nc_salt_sync_t *s) {
    static const char *const ST[] = { "nothing_to_write", "published", "wait", "failed" };
    static const char *const CH[] = { "keep_local", "take_dht", "none" };
    const bool has = s->status != NC_SALT_SYNC_WAIT && s->choice != NC_SALT_NONE;
    json_object *o = json_object_new_object();
    obj_add(o, "status", json_object_new_string(ST[s->status]));
    add_read(o, s->read.read.outcome, s->read.read.why);
    obj_add(o, "wrong_pair", jstr_u64(s->read.wrong_pair));
    obj_add(o, "old_packets", jstr_u64(s->read.old_packets));
    obj_add(o, "choice", json_object_new_string(CH[s->choice]));
    obj_add_opt(o, "salt", has, has ? jhex(s->chosen, NC_SALT_LEN) : NULL);
    add_put(o, &s->put);
    nc_salt_sync_clear(s);
    return o;
}

#ifdef NODUS_SEND_TEST_FIXED_RANDOM
/* TEST ONLY (as nc_test_req_answer): the answer of a salt step that ended with
 * `status` and `choice`, the chosen salt all 0x5a. */
int nc_test_salt_answer(int status, int choice);
int nc_test_salt_answer(int status, int choice) {
    const unsigned long since = nc_memory_failures();
    nc_salt_sync_t s;
    memset(&s, 0, sizeof(s));
    s.status = (nc_salt_sync_status_t)status;
    s.choice = (nc_salt_choice_t)choice;
    memset(s.chosen, 0x5a, sizeof(s.chosen));
    return set_result_since(salt_answer(&s), since);
}
#endif

/* Read + reconcile + (gated) publish; local_hex "" = no local salt. The
 * page stores "salt" unless status is "wait". An EMPTY read publishes the
 * local salt for every identity (first_begin(1), W-04): the record is this
 * identity's own EPHEMERAL row (30-day TTL, dht_salt_agreement.h:45) that
 * expires on its own, and the salt it carries is the one this device
 * already uses — the app republishes it the same way. */
int nc_salt_reconcile(const char *fp, const char *local_hex) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    const nc_peer_t *peer = peer_need(fp);
    if (!peer) return nc_end(-1);
    uint8_t l[NC_SALT_LEN];
    const uint8_t *lp = NULL;
    if (local_hex && local_hex[0]) {
        if (parse_salt(local_hex, l) != 0) return nc_end(fail("Invalid salt."));
        lp = l;
    }
    nc_salt_sync_t s;
    bool was = first_begin(1);
    int rc = nc_salt_sync(&g_ctx, peer, lp, &s);
    g_ctx.fresh = was;
    nc_wipe(l, sizeof(l));
    if (rc != NC_OK) { nc_salt_sync_clear(&s); return nc_end(fail("Salt could not be reconciled (%d).", rc)); }
    return nc_end(set_result(salt_answer(&s)));
}

/* ── R4 ─────────────────────────────────────────────────────────────── */

int nc_contacts_get(void) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    nc_contactlist_t l;
    nc_contactlist_read(&g_ctx, &l);
    json_object *o = json_object_new_object();
    add_read(o, l.read.outcome, l.read.why);
    obj_add(o, "invalid", jstr_u64(l.invalid));
    obj_add(o, "timestamp", jstr_u64(l.timestamp));
    /* true: the list on the network is valid but in the old method (round-3
     * Kyber), recognised and never opened: no contacts in it. The page offers
     * the contacts of this device again (offerMissingContacts). */
    obj_add(o, "old_format", json_object_new_boolean(l.old_format));
    /* sequence number and end time of the record read (end 0 = no end): the
     * page keeps the end to renew the list before it ends (plan 7.3, L10) */
    obj_add(o, "seq", jstr_u64(l.seq));
    obj_add(o, "end", jstr_u64(l.end));
    json_object *a = json_object_new_array();
    for (size_t i = 0; i < l.count; i++) {
        json_object *e = json_object_new_object();
        obj_add(e, "fp", json_object_new_string(l.items[i].fp));
        obj_add_opt(e, "salt", l.items[i].has_salt, l.items[i].has_salt ? jhex(l.items[i].salt, NC_SALT_LEN) : NULL);
        list_add(a, e);
    }
    obj_add(o, "contacts", a);
    nc_contactlist_clear(&l);
    return nc_end(set_result(o));
}

/* add_json: [{"fp":"<128 hex>","salt":"<64 hex>"|null}, ...] — merged into
 * the list read in the same call (merge only). `first_ok`: first_begin. */
int nc_contacts_add(const char *add_json, int first_ok) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    json_object *arr = add_json ? json_tokener_parse(add_json) : NULL;
    size_t n = arr && json_object_is_type(arr, json_type_array) ? json_object_array_length(arr) : 0;
    /* [] renews the list as it is (nc_own_set renew_list) */
    if (!arr || !json_object_is_type(arr, json_type_array) ||
        (n == 0 && !g_ctx.renew_list) || n > 4096) {
        if (arr) json_object_put(arr);
        return nc_end(fail("Invalid contact list."));
    }
    nc_contact_t *c = calloc(n ? n : 1, sizeof(*c));
    if (!c) { json_object_put(arr); return nc_end(fail("Out of memory.")); }
    for (size_t i = 0; i < n; i++) {
        json_object *e = json_object_array_get_idx(arr, i), *jf, *js;
        const char *fp = (e && json_object_object_get_ex(e, "fp", &jf) &&
                          json_object_is_type(jf, json_type_string))
                             ? json_object_get_string(jf) : NULL;
        nodus_key_t chk;
        if (!fp || nc_fp_parse(fp, &chk) != 0) {
            nc_wipe(c, n * sizeof(*c)); free(c); json_object_put(arr);
            return nc_end(fail("Invalid contact list."));
        }
        memcpy(c[i].fp, fp, NC_FP_HEX_LEN);
        if (json_object_object_get_ex(e, "salt", &js) && js &&
            !json_object_is_type(js, json_type_null)) {
            if (!json_object_is_type(js, json_type_string) ||
                parse_salt(json_object_get_string(js), c[i].salt) != 0) {
                nc_wipe(c, n * sizeof(*c)); free(c); json_object_put(arr);
                return nc_end(fail("Invalid salt."));
            }
            c[i].has_salt = true;
        }
    }
    json_object_put(arr);
    nc_list_result_t r;
    bool was = first_begin(first_ok);
    int rc = nc_contactlist_add(&g_ctx, c, n, &r);
    g_ctx.fresh = was;
    nc_wipe(c, n * sizeof(*c));
    free(c);
    if (rc != NC_OK) return nc_end(fail("Contact list update did not run (%d).", rc));
    static const char *const ST[] = { "published", "unchanged", "wait", "failed", "refused" };
    json_object *o = json_object_new_object();
    obj_add(o, "status", json_object_new_string(ST[r.status]));
    add_read(o, r.read_outcome, r.read_why);
    obj_add(o, "created", json_object_new_boolean(r.created));
    obj_add(o, "count_before", jstr_u64(r.count_before));
    obj_add(o, "count_after", jstr_u64(r.count_after));
    obj_add(o, "salt_kept", jstr_u64(r.salt_kept));
    obj_add(o, "read_seq", jstr_u64(r.read_seq));
    add_put(o, &r.put);
    return nc_end(set_result(o));
}

/* ── R5 ─────────────────────────────────────────────────────────────── */

static char g_day[21];
const char *nc_day_today(void) {
    snprintf(g_day, sizeof(g_day), "%llu",
             (unsigned long long)dht_dm_outbox_get_day_bucket());
    return g_day;
}

static int day_arg(const char *day_dec, uint64_t *day) {
    if (!day_dec || !day_dec[0]) { *day = dht_dm_outbox_get_day_bucket(); return 0; }
    return parse_u64(day_dec, day);
}

/* msgs_json: [{"seq":"<u64>","ts":"<u64>","text":"<utf-8>"}, ...] — the
 * whole pending set for this recipient (design §1.4 R5). */
int nc_outbox_send(const char *fp, const char *salt_hex, const char *msgs_json) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    const nc_peer_t *peer = peer_need(fp);
    if (!peer) return nc_end(-1);
    uint8_t salt[NC_SALT_LEN];
    if (parse_salt(salt_hex, salt) != 0) return nc_end(fail("No salt for this contact: nothing is sent."));
    json_object *arr = msgs_json ? json_tokener_parse(msgs_json) : NULL;
    size_t n = arr && json_object_is_type(arr, json_type_array) ? json_object_array_length(arr) : 0;
    if (n == 0 || n > NC_OUTBOX_MAX_MESSAGES) {
        if (arr) json_object_put(arr);
        return nc_end(fail("Invalid message list."));
    }
    nc_outmsg_t *m = calloc(n, sizeof(*m));
    if (!m) { json_object_put(arr); return nc_end(fail("Out of memory.")); }
    for (size_t i = 0; i < n; i++) {
        json_object *e = json_object_array_get_idx(arr, i), *js, *jt, *jx;
        if (!e || !json_object_object_get_ex(e, "seq", &js) ||
            !json_object_object_get_ex(e, "ts", &jt) ||
            !json_object_object_get_ex(e, "text", &jx) ||
            !json_object_is_type(jx, json_type_string) ||
            parse_u64(json_object_get_string(js), &m[i].seq) != 0 ||
            parse_u64(json_object_get_string(jt), &m[i].timestamp) != 0) {
            free(m); json_object_put(arr);
            return nc_end(fail("Invalid message list."));
        }
        m[i].text = json_object_get_string(jx);
    }
    uint64_t day = dht_dm_outbox_get_day_bucket();
    uint8_t alg = 0;
    nc_put_t put = { 0 };
    int rc = nc_outbox_publish(&g_ctx, peer, salt, day, m, n, &alg, &put);
    free(m);
    json_object_put(arr);
    nc_wipe(salt, sizeof(salt));
    if (rc == NC_ERR_NO_KEY) return nc_end(fail("%s", NC_NO_KEY_SEND_TEXT));
    if (rc != 0) return nc_end(fail_put(rc, &put));
    json_object *o = json_object_new_object();
    add_put(o, &put);
    obj_add(o, "day", jstr_u64(day));
    obj_add(o, "alg", json_object_new_int(alg));
    obj_add(o, "count", jstr_u64(n));
    return nc_end(set_result(o));
}

/* Wipes the plaintexts of one day's answer, then frees it. */
static void inbox_wipe_clear(nc_inbox_t *in) {
    for (size_t i = 0; i < in->count; i++)
        nc_wipe(in->items[i].plaintext, in->items[i].plaintext_len);
    nc_inbox_clear(in);
}

/* One day's answer as nc_outbox_get returns it; consumes `in` (wiped and
 * cleared). Shared by nc_outbox_get and nc_outbox_get_days. */
static json_object *inbox_json(uint64_t day, nc_inbox_t *in) {
    json_object *o = json_object_new_object();
    add_read(o, in->read.outcome, in->read.why);
    obj_add(o, "day", jstr_u64(day));
    if (in->read.outcome == NC_FOUND) obj_add(o, "blob", jhex(in->blob, sizeof(in->blob)));
    obj_add(o, "unchanged", json_object_new_boolean(in->unchanged));
    obj_add(o, "dropped", jstr_u64(in->dropped));
    /* authentic non-chat payloads: counted, never returned as text */
    obj_add(o, "other", jstr_u64(in->other));
    json_object *a = json_object_new_array();
    for (size_t i = 0; i < in->count; i++) {
        json_object *e = json_object_new_object();
        obj_add(e, "seq", jstr_u64(in->items[i].seq));
        obj_add(e, "sender_ts", jstr_u64(in->items[i].sender_timestamp));
        obj_add(e, "text_hex", jhex(in->items[i].plaintext, in->items[i].plaintext_len));
        /* web 0.1.89: chat text, or a reaction / delete notice the page
         * applies to an earlier message (nc_plaintext_kind) */
        obj_add(e, "kind", json_object_new_string(
            in->items[i].kind == NC_MSG_REACTION ? "reaction" :
            in->items[i].kind == NC_MSG_DELETE ? "delete" :
            in->items[i].kind == NC_MSG_TRANSFER ? "transfer" : "chat"));
        list_add(a, e);
    }
    obj_add(o, "messages", a);
    inbox_wipe_clear(in);
    return o;
}

/* skip_hex: "" or the 64-hex "blob" of an earlier answer for this day whose
 * messages the page has stored (nc_core.h nc_outbox_fetch_day). */
int nc_outbox_get(const char *fp, const char *salt_hex, const char *day_dec,
                  const char *skip_hex) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    const nc_peer_t *peer = peer_need(fp);
    if (!peer) return nc_end(-1);
    uint8_t salt[NC_SALT_LEN], skip[32];
    uint64_t day;
    bool has_skip = skip_hex && skip_hex[0];
    if (parse_salt(salt_hex, salt) != 0 || day_arg(day_dec, &day) != 0 ||
        (has_skip && parse_hex_fixed(skip_hex, skip, sizeof(skip)) != 0))
        return nc_end(fail("Invalid salt, day or blob."));
    nc_inbox_t in;
    int rc = nc_outbox_fetch_day(&g_ctx, peer, salt, day,
                                 has_skip ? skip : NULL, &in);
    nc_wipe(salt, sizeof(salt));
    if (rc != NC_OK) return nc_end(fail("Messages could not be read (%d).", rc));
    return nc_end(set_result(inbox_json(day, &in)));
}

/* Up to NC_READ_MANY_MAX day buckets of ONE contact's outbox in one call
 * (nc_core.h nc_outbox_fetch_days: the first pages pipelined,
 * NC_READ_PIPELINE at once; each day read and processed exactly as
 * nc_outbox_get does). days_json: [{"day":"<u64>","skip":"" | "<64 hex>"},
 * ...], 1..NC_READ_MANY_MAX entries, "skip" as nc_outbox_get's skip_hex.
 * Result: {"days":[<nc_outbox_get's object>, ...]} in the order asked.
 * A day that could not be processed (nc_outbox_get would fail) fails the
 * whole call, nothing returned. */
int nc_outbox_get_days(const char *fp, const char *salt_hex, const char *days_json) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    const nc_peer_t *peer = peer_need(fp);
    if (!peer) return nc_end(-1);
    uint8_t salt[NC_SALT_LEN];
    if (parse_salt(salt_hex, salt) != 0) return nc_end(fail("Invalid salt, day or blob."));
    json_object *arr = days_json ? json_tokener_parse(days_json) : NULL;
    size_t n = arr && json_object_is_type(arr, json_type_array) ? json_object_array_length(arr) : 0;
    if (n == 0 || n > NC_READ_MANY_MAX) {
        if (arr) json_object_put(arr);
        nc_wipe(salt, sizeof(salt));
        return nc_end(fail("Invalid salt, day or blob."));
    }
    nc_outbox_day_req_t req[NC_READ_MANY_MAX];
    uint8_t skip[NC_READ_MANY_MAX][32];
    for (size_t i = 0; i < n; i++) {
        json_object *e = json_object_array_get_idx(arr, i), *jd, *js;
        const char *skip_hex = NULL;
        if (!e || !json_object_object_get_ex(e, "day", &jd) ||
            !json_object_is_type(jd, json_type_string) ||
            parse_u64(json_object_get_string(jd), &req[i].day) != 0 ||
            (json_object_object_get_ex(e, "skip", &js) &&
             !json_object_is_type(js, json_type_string))) {
            json_object_put(arr);
            nc_wipe(salt, sizeof(salt));
            return nc_end(fail("Invalid salt, day or blob."));
        }
        if (json_object_object_get_ex(e, "skip", &js)) skip_hex = json_object_get_string(js);
        req[i].skip_blob = NULL;
        if (skip_hex && skip_hex[0]) {
            if (parse_hex_fixed(skip_hex, skip[i], sizeof(skip[i])) != 0) {
                json_object_put(arr);
                nc_wipe(salt, sizeof(salt));
                return nc_end(fail("Invalid salt, day or blob."));
            }
            req[i].skip_blob = skip[i];
        }
    }
    json_object_put(arr);
    nc_inbox_t *in = calloc(n, sizeof(*in));
    int *rcs = calloc(n, sizeof(*rcs));
    if (!in || !rcs) {
        free(in); free(rcs);
        nc_wipe(salt, sizeof(salt));
        return nc_end(fail("Out of memory."));
    }
    int rc = nc_outbox_fetch_days(&g_ctx, peer, salt, req, n, in, rcs);
    nc_wipe(salt, sizeof(salt));
    for (size_t i = 0; rc == NC_OK && i < n; i++)
        if (rcs[i] != NC_OK) rc = rcs[i];
    json_object *o = NULL, *a = NULL;
    if (rc == NC_OK) {
        o = json_object_new_object();
        a = json_object_new_array();
        if (!a) nc_memory_failed();
    }
    for (size_t i = 0; i < n; i++) {
        if (a) list_add(a, inbox_json(req[i].day, &in[i]));
        else inbox_wipe_clear(&in[i]);
    }
    free(in);
    free(rcs);
    if (!o) return nc_end(fail("Messages could not be read (%d).", rc));
    obj_add(o, "days", a);
    return nc_end(set_result(o));
}

/* ack_ts_dec: the newest sender timestamp (decimal unix seconds, > 0) of
 * this contact's messages the page has durably stored — never a clock
 * (nc_core.h nc_ack_publish, design §5 G11). */
int nc_ack_send(const char *fp, const char *salt_hex, const char *ack_ts_dec) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    uint8_t salt[NC_SALT_LEN];
    uint64_t ack_ts;
    if (parse_u64(ack_ts_dec, &ack_ts) != 0 || ack_ts == 0)
        return nc_end(fail("Invalid delivery confirmation."));
    if (parse_salt(salt_hex, salt) != 0) return nc_end(fail("Invalid salt."));
    nc_put_t put = { 0 };
    int rc = nc_ack_publish(&g_ctx, fp, salt, ack_ts, &put);
    nc_wipe(salt, sizeof(salt));
    if (rc != 0) return nc_end(fail_put(rc, &put));
    json_object *o = json_object_new_object();
    add_put(o, &put);
    return nc_end(set_result(o));
}

int nc_ack_get(const char *fp, const char *salt_hex) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    uint8_t salt[NC_SALT_LEN];
    if (parse_salt(salt_hex, salt) != 0) return nc_end(fail("Invalid salt."));
    nc_read_t raw;
    uint64_t ts = 0;
    nc_ack_read(&g_ctx, fp, salt, &raw, &ts);
    nc_wipe(salt, sizeof(salt));
    json_object *o = json_object_new_object();
    add_read(o, raw.outcome, raw.why);
    obj_add_opt(o, "ack_ts", raw.outcome == NC_FOUND, raw.outcome == NC_FOUND ? jstr_u64(ts) : NULL);
    nc_read_clear(&raw);
    return nc_end(set_result(o));
}

/* One day list of nc_contact_reads (nc_outbox_get_days' days_json shape)
 * into req[] / skip[]. 0 / -1. */
static int parse_days(json_object *arr, nc_outbox_day_req_t req[NC_READ_MANY_MAX],
                      uint8_t skip[NC_READ_MANY_MAX][32], size_t *n_out) {
    size_t n = arr && json_object_is_type(arr, json_type_array) ? json_object_array_length(arr) : 0;
    if (n == 0 || n > NC_READ_MANY_MAX) return -1;
    for (size_t i = 0; i < n; i++) {
        json_object *e = json_object_array_get_idx(arr, i), *jd, *js;
        if (!e || !json_object_object_get_ex(e, "day", &jd) ||
            !json_object_is_type(jd, json_type_string) ||
            parse_u64(json_object_get_string(jd), &req[i].day) != 0)
            return -1;
        req[i].skip_blob = NULL;
        if (json_object_object_get_ex(e, "skip", &js)) {
            if (!json_object_is_type(js, json_type_string)) return -1;
            const char *skip_hex = json_object_get_string(js);
            if (skip_hex && skip_hex[0]) {
                if (parse_hex_fixed(skip_hex, skip[i], sizeof(skip[i])) != 0) return -1;
                req[i].skip_blob = skip[i];
            }
        }
    }
    *n_out = n;
    return 0;
}

/* The read phase of up to NC_CONTACT_READS_MAX contacts' message checks in
 * ONE call (web 0.1.74; nc_core.h nc_contact_reads_many): per contact its
 * ACK (nc_ack_get) and its day buckets (nc_outbox_get_days), every key read
 * with the same strict request and checks as those two exports, the first
 * pages pipelined NC_READ_PIPELINE at once across all the contacts. No
 * write. reads_json: [{"fp":"<128 hex>","salt":"<64 hex>","days":[<as
 * nc_outbox_get_days' days_json>]}, ...], 1..NC_CONTACT_READS_MAX contacts.
 * Result: {"contacts":[{"ack":<nc_ack_get's object>,"days":[<nc_outbox_get's
 * object>, ...]} | {"error":"<text>"}, ...]} in the order asked. "error":
 * that contact only — what its nc_outbox_get_days call would have failed
 * with (no verified profile loaded, or a day that could not be processed);
 * the other contacts' answers stand. Malformed input fails the whole call,
 * nothing read. */
int nc_contact_reads(const char *reads_json) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    json_object *arr = reads_json ? json_tokener_parse(reads_json) : NULL;
    size_t n = arr && json_object_is_type(arr, json_type_array) ? json_object_array_length(arr) : 0;
    if (n == 0 || n > NC_CONTACT_READS_MAX) {
        if (arr) json_object_put(arr);
        return nc_end(fail("Invalid contact, salt, day or blob."));
    }
    nc_contact_reads_t c[NC_CONTACT_READS_MAX];
    nc_outbox_day_req_t req[NC_CONTACT_READS_MAX][NC_READ_MANY_MAX];
    uint8_t skip[NC_CONTACT_READS_MAX][NC_READ_MANY_MAX][32];
    uint8_t salt[NC_CONTACT_READS_MAX][NC_SALT_LEN];
    const char *missing[NC_CONTACT_READS_MAX];   /* no verified profile    */
    memset(c, 0, sizeof(c));
    memset(missing, 0, sizeof(missing));
    int bad = 0;
    for (size_t i = 0; i < n && !bad; i++) {
        json_object *e = json_object_array_get_idx(arr, i), *jf, *js, *jd;
        const char *fp = (e && json_object_object_get_ex(e, "fp", &jf) &&
                          json_object_is_type(jf, json_type_string))
                             ? json_object_get_string(jf) : NULL;
        nodus_key_t chk;
        if (!fp || nc_fp_parse(fp, &chk) != 0 ||
            !json_object_object_get_ex(e, "salt", &js) ||
            !json_object_is_type(js, json_type_string) ||
            parse_salt(json_object_get_string(js), salt[i]) != 0 ||
            !json_object_object_get_ex(e, "days", &jd) ||
            parse_days(jd, req[i], skip[i], &c[i].n_days) != 0) {
            bad = 1;
            break;
        }
        c[i].peer = peer_find(fp);
        if (!c[i].peer) missing[i] = "Load this contact's profile first.";
        c[i].salt = salt[i];
        c[i].days = req[i];
    }
    json_object_put(arr);
    if (bad) {
        nc_wipe(salt, sizeof(salt));
        return nc_end(fail("Invalid contact, salt, day or blob."));
    }
    /* Only the contacts whose profile is loaded are read (compacted). */
    nc_contact_reads_t r[NC_CONTACT_READS_MAX];
    size_t m = 0;
    int rc = NC_OK;
    for (size_t i = 0; i < n; i++) {
        if (missing[i]) continue;
        r[m] = c[i];
        r[m].outs = calloc(c[i].n_days, sizeof(nc_inbox_t));
        r[m].rcs = calloc(c[i].n_days, sizeof(int));
        if (!r[m].outs || !r[m].rcs) rc = NC_ERR_INTERNAL;
        m++;
    }
    if (rc == NC_OK && m > 0) rc = nc_contact_reads_many(&g_ctx, r, m);
    nc_wipe(salt, sizeof(salt));
    json_object *o = NULL, *a = NULL;
    if (rc == NC_OK) {
        o = json_object_new_object();
        a = json_object_new_array();
        if (!a) nc_memory_failed();
    }
    size_t j = 0;
    for (size_t i = 0; i < n; i++) {
        json_object *e = a ? json_object_new_object() : NULL;
        if (missing[i]) {
            if (e) obj_add(e, "error", json_object_new_string(missing[i]));
            if (a) list_add(a, e);
            continue;
        }
        nc_contact_reads_t *x = &r[j++];
        int day_rc = x->rc;
        for (size_t d = 0; day_rc == NC_OK && x->rcs && d < x->n_days; d++)
            if (x->rcs[d] != NC_OK) day_rc = x->rcs[d];
        if (e && day_rc == NC_OK) {
            /* nc_ack_get's object, then nc_outbox_get_days' days (each
             * inbox consumed — wiped and cleared — by inbox_json) */
            json_object *ack = json_object_new_object();
            add_read(ack, x->ack.outcome, x->ack.why);
            obj_add_opt(ack, "ack_ts", x->ack.outcome == NC_FOUND, x->ack.outcome == NC_FOUND ? jstr_u64(x->ack_ts) : NULL);
            json_object *days = json_object_new_array();
            for (size_t d = 0; d < x->n_days; d++)
                list_add(days, inbox_json(x->days[d].day, &x->outs[d]));
            obj_add(e, "ack", ack);
            obj_add(e, "days", days);
        } else {
            if (e) {
                char msg[64];
                snprintf(msg, sizeof(msg), "Messages could not be read (%d).", day_rc);
                obj_add(e, "error", json_object_new_string(msg));
            }
            for (size_t d = 0; x->outs && d < x->n_days; d++) inbox_wipe_clear(&x->outs[d]);
        }
        nc_read_clear(&x->ack);
        free(x->outs);
        free(x->rcs);
        if (a) list_add(a, e);
    }
    if (!o) return nc_end(fail("Messages could not be read (%d).", rc));
    obj_add(o, "contacts", a);
    return nc_end(set_result(o));
}

/* ── history at rest (NC-4a crypto, decision 2026-09-30-connect-history-
 *    at-rest.md rev 2): K stays in this module; no network ────────────── */

/* K = nc_history_derive_key(session ML-DSA-87 sk, vault id). vault_id_hex:
 * the wallet vault's 16-byte id (src/vault.js), 32 lowercase hex. A second
 * call replaces K. */
int nc_hist_key(const char *vault_id_hex) {
    if (nc_begin() != 0) return -1;
    if (!g_unlocked) return nc_end(fail("Messages is not connected."));
    const nodus_identity_t *session_id = nc_host_identity();
    if (!session_id) return nc_end(fail("Messages is not connected."));
    uint8_t vid[NC_HISTORY_VAULT_ID_LEN];
    if (parse_hex_fixed(vault_id_hex, vid, sizeof(vid)) != 0)
        return nc_end(fail("Invalid vault id."));
    g_hist_ok = 0;
    int rc = nc_history_derive_key(session_id->sk.bytes, sizeof(session_id->sk.bytes),
                                   vid, g_hist_key);
    nc_wipe(vid, sizeof(vid));
    if (rc != NC_HISTORY_OK) return nc_end(fail("History key could not be derived (%d).", rc));
    g_hist_ok = 1;
    return nc_end(set_result(json_object_new_object()));
}

/* The heap input buffer (nc_group_in_alloc) is defined with the groups
 * below; the history exports take it too. */
static uint8_t *in_take(size_t *len);
static void in_free(uint8_t *b, size_t len);

/* One record. store / id: UTF-8 strings (the AAD, nc_history.h); the
 * plaintext: 1..NC_HIST_PT_MAX bytes the page put in the heap input buffer
 * (nc_group_in_alloc) in the same queue slot (web 0.1.112, BUGS W-15);
 * counter_dec: the vault's invocation counter. The buffer is taken first,
 * so it is wiped and freed on every path. Result { nonce, ct, tag (hex),
 * counter (decimal, +1) }. */
int nc_hist_encrypt(const char *store, const char *id, const char *counter_dec) {
    size_t pt_len;
    uint8_t *pt = in_take(&pt_len);
    if (nc_begin() != 0) { in_free(pt, pt_len); return -1; }
    if (!g_unlocked || !g_hist_ok) { in_free(pt, pt_len); return nc_end(fail("History key is not ready.")); }
    uint64_t counter;
    if (!store || !id || parse_u64(counter_dec, &counter) != 0 ||
        !pt || pt_len == 0 || pt_len > NC_HIST_PT_MAX) {
        in_free(pt, pt_len);
        return nc_end(fail("Invalid history record."));
    }
    uint8_t *ct = malloc(pt_len);
    if (!ct) { nc_wipe(pt, pt_len); free(pt); return nc_end(fail("Out of memory.")); }
    uint8_t nonce[NC_HISTORY_NONCE_LEN], tag[NC_HISTORY_TAG_LEN];
    int rc = nc_history_encrypt(g_hist_key, &counter,
                                (const uint8_t *)store, strlen(store),
                                (const uint8_t *)id, strlen(id),
                                pt, pt_len, ct, nonce, tag);
    nc_wipe(pt, pt_len);
    free(pt);
    if (rc != NC_HISTORY_OK) {
        free(ct);
        return nc_end(rc == NC_HISTORY_REFUSED
                      ? fail("History record refused (budget used up or invalid input).")
                      : fail("History record could not be sealed."));
    }
    json_object *o = json_object_new_object();
    obj_add(o, "nonce", jhex(nonce, sizeof(nonce)));
    obj_add(o, "ct", jhex(ct, pt_len));
    obj_add(o, "tag", jhex(tag, sizeof(tag)));
    obj_add(o, "counter", jstr_u64(counter));
    free(ct);
    return nc_end(set_result(o));
}

/* The ciphertext: 1..NC_HIST_PT_MAX bytes in the heap input buffer, as for
 * nc_hist_encrypt. Result { pt (hex) }; a record that does not
 * authenticate is an error. */
int nc_hist_decrypt(const char *store, const char *id, const char *nonce_hex,
                    const char *tag_hex) {
    size_t ct_len;
    uint8_t *ct = in_take(&ct_len);
    if (nc_begin() != 0) { in_free(ct, ct_len); return -1; }
    if (!g_unlocked || !g_hist_ok) { in_free(ct, ct_len); return nc_end(fail("History key is not ready.")); }
    uint8_t nonce[NC_HISTORY_NONCE_LEN], tag[NC_HISTORY_TAG_LEN];
    if (!store || !id || parse_hex_fixed(nonce_hex, nonce, sizeof(nonce)) != 0 ||
        parse_hex_fixed(tag_hex, tag, sizeof(tag)) != 0 ||
        !ct || ct_len == 0 || ct_len > NC_HIST_PT_MAX) {
        in_free(ct, ct_len);
        return nc_end(fail("Invalid history record."));
    }
    uint8_t *pt = malloc(ct_len);
    if (!pt) { free(ct); return nc_end(fail("Out of memory.")); }
    int rc = nc_history_decrypt(g_hist_key,
                                (const uint8_t *)store, strlen(store),
                                (const uint8_t *)id, strlen(id),
                                ct, ct_len, nonce, tag, pt);
    free(ct);
    if (rc != NC_HISTORY_OK) {
        free(pt);                           /* wiped by nc_history_decrypt */
        return nc_end(fail("History record did not open."));
    }
    json_object *o = json_object_new_object();
    obj_add(o, "pt", jhex(pt, ct_len));
    nc_wipe(pt, ct_len);
    free(pt);
    return nc_end(set_result(o));
}

/* ── groups codec (package G2): synchronous, pure, no network ───────────
 *
 * The codec and every rule: nc_group.h. Governing records:
 * docs/plans/2026-10-05-connect-groups-bytes.md items 1-7 + REV 2
 * (approved, decisions/2026-10-05-groups-apt-bytes-approved.md);
 * decisions/2026-10-04-connect-groups.md items 1-11 (item 11: message text
 * >= 1 byte).
 *
 * Crossing: bytes as lowercase hex; v, day, count, key_version and the
 * millisecond timestamps as decimal strings; fingerprints in the 128-hex
 * form. A group key, addr_secret or salt_v crosses as hex like the 1:1
 * salts — the page holds them; every copy this file makes is wiped.
 *
 * KEY BINDING (nc_group.h): no signer's or member's key is ever taken from
 * the page. The own fingerprint uses the session's Messages keys (g_keys:
 * ML-DSA-87 signs and verifies, ML-KEM-1024 decapsulates); every other
 * fingerprint resolves through the peer cache above, which only
 * nc_profile_get / nc_profile_load fill (nc_profile_read / nc_profile_check:
 * SHA3-512(pk) == fp on the owner-filtered profile). A fingerprint not in it
 * is refused ("Load this contact's profile first.").
 *
 * Readers (kp_read, record_read, head_read, bucket_read, json_read) answer 0
 * with a "status" — the codec's verdict on the bytes; a bad argument, a
 * value over its size cap or a fault is an error (-1, nc_error()), and the
 * page treats such a value as refused. Writers (the *_new exports, invite,
 * accept, welcome) answer the bytes or an error.
 *
 * Hex inputs are copied onto the 1 MiB C stack by ccall (NC_HIST_PT_MAX
 * above). Caps: a key packet of 64 members is 107,795 B (215,590 hex); a
 * record <= 4,255 B; a HEAD 4,817 B; a bucket is read up to
 * NC_GROUP_BKT_IN_MAX — see there. */

_Static_assert(sizeof(((nc_keys_t *)0)->id.pk.bytes) == NC_GROUP_DSA_PK_LEN, "ML-DSA-87 pk");
_Static_assert(sizeof(((nc_keys_t *)0)->id.sk.bytes) == NC_GROUP_DSA_SK_LEN, "ML-DSA-87 sk");
_Static_assert(sizeof(((nc_keys_t *)0)->id.node_id.bytes) == NC_GROUP_FP_LEN, "fingerprint");
_Static_assert(sizeof(((nc_keys_t *)0)->mlkem_pk) == NC_GROUP_KEM_PK_LEN, "ML-KEM-1024 ek");
_Static_assert(sizeof(((nc_keys_t *)0)->mlkem_sk) == NC_GROUP_KEM_SK_LEN, "ML-KEM-1024 dk");
_Static_assert(sizeof(((nc_peer_t *)0)->dsa_pk) == NC_GROUP_DSA_PK_LEN, "peer ML-DSA-87 pk");
_Static_assert(sizeof(((nc_peer_t *)0)->mlkem_pk) == NC_GROUP_KEM_PK_LEN, "peer ML-KEM-1024 ek");
_Static_assert(NC_FP_HEX_LEN == 2 * NC_GROUP_FP_LEN, "fingerprint hex");

#define NC_GROUP_KP_MAX  (NC_GROUP_KP_HEADER_LEN + NC_GROUP_MAX_MEMBERS * NC_GROUP_ENTRY_LEN + \
                          2 + NC_GROUP_SIG_LEN)
#define NC_GROUP_REC_MAX (NC_GROUP_REC_HEADER_LEN + NC_GROUP_RECORD_PT_MAX + NC_GROUP_GCM_TAG_LEN)
/* A bucket may hold up to 1 MiB (NC_GROUP_BUCKET_MAX) = 2 MiB of hex, more
 * than the whole C stack ccall copies it onto. As a hex ARGUMENT a bucket is
 * read up to 256 KiB (512 KiB of hex, leaving half the stack for the frames
 * below — the deepest is the ML-DSA-87 verify; its peak is not measured, the
 * signing peak is ~121 KB per scripts/build-mldsa87-sign-wasm.sh). A larger
 * one is passed through the heap input buffer (nc_group_in_alloc, G3) and
 * read up to the full 1 MiB; never a partial read. */
#define NC_GROUP_BKT_IN_MAX (256u * 1024u)

/* ── large inputs (G3): one heap buffer, the nsw_req_env_alloc form ──────
 * The page asks for `len` bytes (nc_group_in_alloc), fills them through
 * HEAPU8 and calls the export that consumes them IN THE SAME queue slot
 * (src/connect/core.js): that export takes the buffer (in_take) before
 * anything else, so it is wiped and freed on every path, and a buffer is
 * never read twice. Up to NC_GROUP_BUCKET_MAX (1 MiB): a whole day bucket,
 * a key packet (107,795 B at 64 members) or the own items of one bucket. */
static uint8_t *g_in;
static size_t   g_in_len;

static void in_drop(void) {
    if (g_in) { nc_wipe(g_in, g_in_len); free(g_in); }
    g_in = NULL;
    g_in_len = 0;
}

uint8_t *nc_group_in_alloc(int len) {
    in_drop();
    if (len <= 0 || (size_t)len > NC_GROUP_BUCKET_MAX || g_closed) return NULL;
    g_in = malloc((size_t)len);
    if (g_in) g_in_len = (size_t)len;
    return g_in;
}

/* The buffer, now owned by the caller (wipe + free), or NULL. */
static uint8_t *in_take(size_t *len) {
    uint8_t *b = g_in;
    *len = b ? g_in_len : 0;
    g_in = NULL;
    g_in_len = 0;
    return b;
}

static void in_free(uint8_t *b, size_t len) {
    if (b) { nc_wipe(b, len); free(b); }
}

static int parse_u32_dec(const char *s, uint32_t *out) {
    uint64_t v;
    if (parse_u64(s, &v) != 0 || v > UINT32_MAX) return -1;
    *out = (uint32_t)v;
    return 0;
}

static int own_fp_is(const char *fp) {
    return fp && strcmp(fp, g_keys.fp) == 0;
}

/* The ML-DSA-87 key (and ML-KEM-1024 key, NULL when the profile carries
 * none) of `fp`: the session's own, or the verified peer cache's. The
 * pointers stay valid for the export (no group export stores a peer). */
static int group_keys_of(const char *fp, uint8_t fp_out[NC_GROUP_FP_LEN],
                         const uint8_t **dsa_pk, const uint8_t **kem_pk) {
    nodus_key_t k;
    if (nc_fp_parse(fp, &k) != 0) return fail("Invalid Nodus address.");
    memcpy(fp_out, k.bytes, NC_GROUP_FP_LEN);
    if (own_fp_is(fp)) {
        if (dsa_pk) *dsa_pk = g_keys.id.pk.bytes;
        if (kem_pk) *kem_pk = g_keys.mlkem_pk;
        return 0;
    }
    const nc_peer_t *p = peer_need(fp);
    if (!p) return -1;
    if (dsa_pk) *dsa_pk = p->dsa_pk;
    if (kem_pk) *kem_pk = p->has_mlkem ? p->mlkem_pk : NULL;
    return 0;
}

typedef struct {
    uint8_t fp[NC_GROUP_FP_LEN];
    char    hex[NC_FP_HEX_LEN + 1];
} group_member_t;

static int member_cmp(const void *a, const void *b) {
    return memcmp(((const group_member_t *)a)->fp, ((const group_member_t *)b)->fp,
                  NC_GROUP_FP_LEN);
}

/* members_json: ["<128 hex>", ...], 1..64 entries. Sorted here into the
 * codec's order (fingerprints ascending, memcmp — nc_group.h); a duplicate
 * or a list without the owner is then refused by the codec. */
static int parse_members(const char *members_json, group_member_t m[NC_GROUP_MAX_MEMBERS],
                         size_t *n) {
    *n = 0;
    json_object *arr = members_json ? json_tokener_parse(members_json) : NULL;
    size_t c = arr && json_object_is_type(arr, json_type_array) ? json_object_array_length(arr) : 0;
    if (c == 0 || c > NC_GROUP_MAX_MEMBERS) {
        if (arr) json_object_put(arr);
        return fail("Invalid member list (1 to 64 Nodus addresses).");
    }
    for (size_t i = 0; i < c; i++) {
        json_object *e = json_object_array_get_idx(arr, i);
        const char *fp = e && json_object_is_type(e, json_type_string)
                             ? json_object_get_string(e) : NULL;
        nodus_key_t k;
        if (!fp || nc_fp_parse(fp, &k) != 0) {     /* exactly 128 lowercase hex */
            json_object_put(arr);
            return fail("Invalid member list (1 to 64 Nodus addresses).");
        }
        memcpy(m[i].fp, k.bytes, NC_GROUP_FP_LEN);
        memcpy(m[i].hex, fp, NC_FP_HEX_LEN);
        m[i].hex[NC_FP_HEX_LEN] = '\0';
    }
    json_object_put(arr);
    qsort(m, c, sizeof(*m), member_cmp);
    *n = c;
    return 0;
}

/* K for (purpose 1 HEAD | 2 KEY PACKET | 3 RECORD | 4 OUTBOX, group_id,
 * secret = addr_secret (1, 2) or salt_v (3, 4), x = 0 | v | v | day).
 * Result { key: "ncg:" + 128 hex } — the DHT layer hashes that string once
 * more (nc_key_str), not done here. */
int nc_group_addr_str(int purpose, const char *group_id_hex, const char *secret_hex,
                      const char *x_dec) {
    const unsigned long since = nc_memory_failures();
    uint8_t gid[NC_GROUP_ID_LEN], sec[NC_GROUP_SECRET_LEN], k[NC_GROUP_DIGEST_LEN];
    char s[NC_GROUP_ADDR_STR_LEN + 1];
    uint64_t x;
    if (purpose < NC_GROUP_PURPOSE_HEAD || purpose > NC_GROUP_PURPOSE_OUTBOX ||
        parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0 ||
        parse_hex_fixed(secret_hex, sec, sizeof(sec)) != 0 || parse_u64(x_dec, &x) != 0) {
        nc_wipe(sec, sizeof(sec));
        return fail("Invalid group address input.");
    }
    int rc = nc_group_addr((nc_group_purpose_t)purpose, gid, sec, x, k, s);
    nc_wipe(sec, sizeof(sec));
    if (rc != NC_GROUP_OK)
        return fail(rc == NC_GROUP_REFUSED
                    ? "Group address input refused (version or day out of range)."
                    : "Group address could not be derived.");
    json_object *o = json_object_new_object();
    obj_add(o, "key", json_object_new_string(s));
    return set_result_since(o, since);
}

/* Result { salt: 64 hex } = salt_v of (group_id, group_key_v, v). */
int nc_group_salt(const char *group_id_hex, const char *group_key_hex, const char *v_dec) {
    const unsigned long since = nc_memory_failures();
    uint8_t gid[NC_GROUP_ID_LEN], gk[NC_GROUP_KEY_LEN], salt[NC_GROUP_SECRET_LEN];
    uint32_t v;
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0 ||
        parse_hex_fixed(group_key_hex, gk, sizeof(gk)) != 0 || parse_u32_dec(v_dec, &v) != 0) {
        nc_wipe(gk, sizeof(gk));
        return fail("Invalid group key input.");
    }
    int rc = nc_group_salt_v(gid, gk, v, salt);
    nc_wipe(gk, sizeof(gk));
    if (rc != NC_GROUP_OK) {
        nc_wipe(salt, sizeof(salt));
        return fail(rc == NC_GROUP_REFUSED ? "Group key version must be at least 1."
                                           : "Group salt could not be derived.");
    }
    json_object *o = json_object_new_object();
    obj_add(o, "salt", jhex(salt, sizeof(salt)));
    nc_wipe(salt, sizeof(salt));
    return set_result_since(o, since);
}

/* The owner's key packet for version v: owner = the session; members_json
 * as parse_members (must include the own fingerprint); each member's
 * ML-KEM-1024 key from the verified peer cache (the own from g_keys) — a
 * member without one fails the whole build, as a key failing ek_check does
 * (design §3: never skipped). prev_digest_hex: "" for v = 1, required for
 * v > 1 (digest of packet v-1). Result { packet, digest (hex), count }. */
int nc_group_kp_new(const char *group_id_hex, const char *v_dec, const char *prev_digest_hex,
                    const char *record_digest_hex, const char *issued_at_dec,
                    const char *group_key_hex, const char *members_json) {
    if (nc_begin() != 0) return -1;
    if (!g_unlocked) return nc_end(fail("Messages is not connected."));
    nc_group_kp_hdr_t h;
    memset(&h, 0, sizeof(h));
    bool has_prev = prev_digest_hex && prev_digest_hex[0];
    if (parse_hex_fixed(group_id_hex, h.group_id, sizeof(h.group_id)) != 0 ||
        parse_u32_dec(v_dec, &h.v) != 0 || h.v == 0 ||
        (h.v == 1 && has_prev) || (h.v > 1 && !has_prev) ||
        (has_prev && parse_hex_fixed(prev_digest_hex, h.prev_digest, sizeof(h.prev_digest)) != 0) ||
        parse_hex_fixed(record_digest_hex, h.record_digest, sizeof(h.record_digest)) != 0 ||
        parse_u64(issued_at_dec, &h.issued_at_ms) != 0)
        return nc_end(fail("Invalid key packet input (version 1 has no previous digest, "
                           "a later version needs one)."));
    memcpy(h.owner_fp, g_keys.id.node_id.bytes, NC_GROUP_FP_LEN);
    uint8_t gk[NC_GROUP_KEY_LEN];
    if (parse_hex_fixed(group_key_hex, gk, sizeof(gk)) != 0)
        return nc_end(fail("Invalid group key."));
    group_member_t m[NC_GROUP_MAX_MEMBERS];
    uint8_t fps[NC_GROUP_MAX_MEMBERS][NC_GROUP_FP_LEN];
    size_t n = 0;
    if (parse_members(members_json, m, &n) != 0) {
        nc_wipe(gk, sizeof(gk));
        return nc_end(-1);
    }
    uint8_t (*eks)[NC_GROUP_KEM_PK_LEN] = malloc(n * NC_GROUP_KEM_PK_LEN);
    if (!eks) {
        nc_wipe(gk, sizeof(gk));
        return nc_end(fail("Out of memory."));
    }
    for (size_t i = 0; i < n; i++) {
        const uint8_t *kem = NULL;
        int krc = group_keys_of(m[i].hex, fps[i], NULL, &kem);
        if (krc == 0 && !kem)
            krc = fail("A member's profile has no ML-KEM-1024 key: nothing was built.");
        if (krc != 0) {
            free(eks);
            nc_wipe(gk, sizeof(gk));
            return nc_end(-1);
        }
        memcpy(eks[i], kem, NC_GROUP_KEM_PK_LEN);
    }
    uint8_t *pkt = NULL, dig[NC_GROUP_DIGEST_LEN];
    size_t pl = 0;
    int rc = nc_group_kp_build(&h, gk, (const uint8_t (*)[NC_GROUP_FP_LEN])fps,
                               (const uint8_t (*)[NC_GROUP_KEM_PK_LEN])eks, n,
                               g_keys.id.pk.bytes, g_keys.id.sk.bytes, &pkt, &pl, dig);
    nc_wipe(gk, sizeof(gk));
    free(eks);
    if (rc != NC_GROUP_OK)
        return nc_end(rc == NC_GROUP_REFUSED
                      ? fail("Key packet refused: the members must be distinct and include "
                             "you, and every member's ML-KEM-1024 key must pass its check.")
                      : fail("Key packet could not be built."));
    json_object *o = json_object_new_object();
    obj_add(o, "packet", jhex(pkt, pl));
    obj_add(o, "digest", jhex(dig, sizeof(dig)));
    obj_add(o, "count", jstr_u64(n));
    free(pkt);                                 /* ciphertexts and wraps only */
    return nc_end(set_result(o));
}

/* A member reads the key packet of version v (nc_group_kp_open order:
 * structure, owner signature FIRST, group / version / owner, prev_digest,
 * trial unwrap with the session's ML-KEM-1024 key). owner_fp: the pinned
 * owner (own or verified peer cache). prev_digest_hex: the stored digest of
 * packet v-1, "" when not held (v > 1 then answers "prev_unavailable").
 * pinned_digest_hex (G3): "" or the welcome's kp_digest of v — the packet a
 * new member is welcomed into, opened with nc_group_kp_open_pinned (its
 * digest must equal it, prev_digest is not checked; prev_digest_hex must
 * then be ""). Result { status: ok | bad_structure | bad_sig | mismatch |
 * prev_conflict | prev_unavailable | no_entry } and, once the signature
 * verified, v, count, digest, prev_digest, record_digest, issued_at_ms;
 * group_key only on ok. */
int nc_group_kp_read(const char *packet_hex, const char *owner_fp, const char *group_id_hex,
                     const char *v_dec, const char *prev_digest_hex,
                     const char *pinned_digest_hex) {
    if (nc_begin() != 0) return -1;
    if (!g_unlocked) return nc_end(fail("Messages is not connected."));
    uint8_t gid[NC_GROUP_ID_LEN], ofp[NC_GROUP_FP_LEN], prev[NC_GROUP_DIGEST_LEN];
    uint8_t pin[NC_GROUP_DIGEST_LEN];
    uint32_t v;
    bool has_prev = prev_digest_hex && prev_digest_hex[0];
    bool has_pin = pinned_digest_hex && pinned_digest_hex[0];
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0 || parse_u32_dec(v_dec, &v) != 0 ||
        (has_prev && has_pin) ||
        (has_prev && parse_hex_fixed(prev_digest_hex, prev, sizeof(prev)) != 0) ||
        (has_pin && parse_hex_fixed(pinned_digest_hex, pin, sizeof(pin)) != 0))
        return nc_end(fail("Invalid key packet input."));
    const uint8_t *opk = NULL;
    if (group_keys_of(owner_fp, ofp, &opk, NULL) != 0) return nc_end(-1);
    uint8_t *pkt;
    size_t pl;
    if (parse_hex_var(packet_hex, NC_GROUP_KP_MAX, &pkt, &pl) != 0)
        return nc_end(fail("Invalid key packet (not hex, or over %u bytes).",
                           (unsigned)NC_GROUP_KP_MAX));
    nc_group_kp_open_t r;
    nc_group_kp_status_t st = has_pin
        ? nc_group_kp_open_pinned(pkt, pl, opk, gid, ofp, v, pin, g_keys.id.node_id.bytes,
                                  nc_group_decap_mlkem, g_keys.mlkem_sk, &r)
        : nc_group_kp_open(pkt, pl, opk, gid, ofp, v, has_prev ? prev : NULL,
                           g_keys.id.node_id.bytes, nc_group_decap_mlkem, g_keys.mlkem_sk, &r);
    free(pkt);                                 /* public bytes */
    static const char *const ST[] = { "ok", "bad_structure", "bad_sig", "mismatch",
                                      "prev_conflict", "prev_unavailable", "no_entry" };
    if ((unsigned)st >= sizeof(ST) / sizeof(ST[0])) {
        nc_wipe(&r, sizeof(r));
        return nc_end(fail("Key packet could not be read (fault)."));
    }
    json_object *o = json_object_new_object();
    obj_add(o, "status", json_object_new_string(ST[st]));
    if (st != NC_GROUP_KP_BAD_STRUCTURE && st != NC_GROUP_KP_BAD_SIG) {
        obj_add(o, "v", jstr_u64(r.hdr.v));
        obj_add(o, "count", jstr_u64(r.count));
        obj_add(o, "digest", jhex(r.digest, sizeof(r.digest)));
        obj_add(o, "prev_digest", jhex(r.hdr.prev_digest, sizeof(r.hdr.prev_digest)));
        obj_add(o, "record_digest",
                               jhex(r.hdr.record_digest, sizeof(r.hdr.record_digest)));
        obj_add(o, "issued_at_ms", jstr_u64(r.hdr.issued_at_ms));
    }
    if (st == NC_GROUP_KP_OK)
        obj_add(o, "group_key", jhex(r.group_key, sizeof(r.group_key)));
    nc_wipe(&r, sizeof(r));
    return nc_end(set_result(o));
}

/* The owner's member record for version v: owner = the session; name: the
 * group name, UTF-8, <= 64 bytes ("" allowed); members_json as
 * parse_members (must include the own fingerprint). Result { record,
 * digest (hex) } — digest = the record_digest the key packet carries. */
int nc_group_record_new(const char *group_id_hex, const char *v_dec, const char *group_key_hex,
                        const char *name, const char *members_json, const char *created_at_dec) {
    if (nc_begin() != 0) return -1;
    if (!g_unlocked) return nc_end(fail("Messages is not connected."));
    uint8_t gid[NC_GROUP_ID_LEN], gk[NC_GROUP_KEY_LEN];
    uint32_t v;
    uint64_t created;
    size_t name_len = name ? strnlen(name, NC_GROUP_NAME_MAX + 1) : 0;
    if (!name || name_len > NC_GROUP_NAME_MAX)
        return nc_end(fail("Group name must be at most 64 bytes."));
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0 || parse_u32_dec(v_dec, &v) != 0 ||
        parse_u64(created_at_dec, &created) != 0)
        return nc_end(fail("Invalid group record input."));
    if (parse_hex_fixed(group_key_hex, gk, sizeof(gk)) != 0)
        return nc_end(fail("Invalid group key."));
    group_member_t m[NC_GROUP_MAX_MEMBERS];
    uint8_t fps[NC_GROUP_MAX_MEMBERS][NC_GROUP_FP_LEN];
    size_t n = 0;
    if (parse_members(members_json, m, &n) != 0) {
        nc_wipe(gk, sizeof(gk));
        return nc_end(-1);
    }
    for (size_t i = 0; i < n; i++) memcpy(fps[i], m[i].fp, NC_GROUP_FP_LEN);
    uint8_t *rec = NULL, dig[NC_GROUP_DIGEST_LEN];
    size_t rl = 0;
    int rc = nc_group_record_seal(gid, v, gk, g_keys.id.node_id.bytes,
                                  (const uint8_t *)name, name_len,
                                  (const uint8_t (*)[NC_GROUP_FP_LEN])fps, n, created,
                                  &rec, &rl, dig);
    nc_wipe(gk, sizeof(gk));
    if (rc != NC_GROUP_OK)
        return nc_end(rc == NC_GROUP_REFUSED
                      ? fail("Group record refused: version 1 or later, members distinct "
                             "and including you.")
                      : fail("Group record could not be sealed."));
    json_object *o = json_object_new_object();
    obj_add(o, "record", jhex(rec, rl));
    obj_add(o, "digest", jhex(dig, sizeof(dig)));
    free(rec);                                 /* ciphertext only */
    return nc_end(set_result(o));
}

/* Open the record read at RECORD(v) (nc_group_record_open order).
 * digest_hex / count_dec: the record_digest and count of the key packet of
 * v that passed nc_group_kp_read; owner_fp: the group's owner. No session
 * key is used. Result { status: ok | bad_structure | mismatch | bad_digest
 * | bad_auth | bad_plaintext | count | no_owner } and, on ok, name_hex (the
 * raw name bytes — not validated as UTF-8, nc_group.h), members (128 hex
 * each, ascending) and created_at_ms. */
int nc_group_record_read(const char *record_hex, const char *group_key_hex,
                         const char *group_id_hex, const char *v_dec, const char *digest_hex,
                         const char *count_dec, const char *owner_fp) {
    const unsigned long since = nc_memory_failures();
    uint8_t gk[NC_GROUP_KEY_LEN], gid[NC_GROUP_ID_LEN], dig[NC_GROUP_DIGEST_LEN];
    uint32_t v;
    uint64_t count;
    nodus_key_t ofp;
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0 || parse_u32_dec(v_dec, &v) != 0 ||
        parse_hex_fixed(digest_hex, dig, sizeof(dig)) != 0 || parse_u64(count_dec, &count) != 0 ||
        count < 1 || count > NC_GROUP_MAX_MEMBERS || nc_fp_parse(owner_fp, &ofp) != 0)
        return fail("Invalid group record input.");
    if (parse_hex_fixed(group_key_hex, gk, sizeof(gk)) != 0) return fail("Invalid group key.");
    uint8_t *rec;
    size_t rl;
    if (parse_hex_var(record_hex, NC_GROUP_REC_MAX, &rec, &rl) != 0) {
        nc_wipe(gk, sizeof(gk));
        return fail("Invalid group record (not hex, or over %u bytes).",
                    (unsigned)NC_GROUP_REC_MAX);
    }
    nc_group_record_t r;
    nc_group_rec_status_t st = nc_group_record_open(rec, rl, gk, gid, v, dig, (size_t)count,
                                                    ofp.bytes, &r);
    nc_wipe(gk, sizeof(gk));
    free(rec);                                 /* ciphertext */
    static const char *const ST[] = { "ok", "bad_structure", "mismatch", "bad_digest",
                                      "bad_auth", "bad_plaintext", "count", "no_owner" };
    if ((unsigned)st >= sizeof(ST) / sizeof(ST[0])) {
        nc_wipe(&r, sizeof(r));
        return fail("Group record could not be read (fault).");
    }
    json_object *o = json_object_new_object();
    obj_add(o, "status", json_object_new_string(ST[st]));
    if (st == NC_GROUP_REC_OK) {
        obj_add(o, "name_hex", jhex(r.name, r.name_len));
        json_object *a = json_object_new_array();
        for (size_t i = 0; i < r.count; i++) list_add(a, jhex(r.members[i], NC_GROUP_FP_LEN));
        obj_add(o, "members", a);
        obj_add(o, "created_at_ms", jstr_u64(r.created_at_ms));
    }
    nc_wipe(&r, sizeof(r));
    return set_result_since(o, since);
}

/* The owner's HEAD: owner = the session. Result { head (hex, 4,817 B) }. */
int nc_group_head_new(const char *group_id_hex, const char *v_dec, const char *kp_digest_hex,
                      const char *issued_at_dec) {
    if (nc_begin() != 0) return -1;
    if (!g_unlocked) return nc_end(fail("Messages is not connected."));
    nc_group_head_t h;
    memset(&h, 0, sizeof(h));
    if (parse_hex_fixed(group_id_hex, h.group_id, sizeof(h.group_id)) != 0 ||
        parse_u32_dec(v_dec, &h.v) != 0 ||
        parse_hex_fixed(kp_digest_hex, h.kp_digest, sizeof(h.kp_digest)) != 0 ||
        parse_u64(issued_at_dec, &h.issued_at_ms) != 0)
        return nc_end(fail("Invalid group head input."));
    memcpy(h.owner_fp, g_keys.id.node_id.bytes, NC_GROUP_FP_LEN);
    uint8_t *out = malloc(NC_GROUP_HEAD_LEN);
    if (!out) return nc_end(fail("Out of memory."));
    int rc = nc_group_head_build(&h, g_keys.id.pk.bytes, g_keys.id.sk.bytes, out);
    if (rc != NC_GROUP_OK) {
        free(out);
        return nc_end(rc == NC_GROUP_REFUSED ? fail("Group head refused: version must be at least 1.")
                                             : fail("Group head could not be signed."));
    }
    json_object *o = json_object_new_object();
    obj_add(o, "head", jhex(out, NC_GROUP_HEAD_LEN));
    free(out);
    return nc_end(set_result(o));
}

/* Verify a HEAD under the pinned owner (own or verified peer cache).
 * Result { status: ok | bad_structure | bad_sig | mismatch } and, on ok,
 * v, kp_digest, issued_at_ms. The forward-only rule (v above the stored
 * high-water mark, kp_digest == the digest of packet v) is the page's: it
 * holds that state (nc_group.h nc_group_head_verify). */
int nc_group_head_read(const char *head_hex, const char *owner_fp, const char *group_id_hex) {
    if (nc_begin() != 0) return -1;
    if (!g_unlocked) return nc_end(fail("Messages is not connected."));
    uint8_t gid[NC_GROUP_ID_LEN], ofp[NC_GROUP_FP_LEN];
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0)
        return nc_end(fail("Invalid group head input."));
    const uint8_t *opk = NULL;
    if (group_keys_of(owner_fp, ofp, &opk, NULL) != 0) return nc_end(-1);
    uint8_t *hb;
    size_t hl;
    if (parse_hex_var(head_hex, NC_GROUP_HEAD_LEN + 1, &hb, &hl) != 0)
        return nc_end(fail("Invalid group head (not hex, or too long)."));
    nc_group_head_t h;
    nc_group_head_status_t st = nc_group_head_verify(hb, hl, opk, gid, ofp, &h);
    free(hb);
    static const char *const ST[] = { "ok", "bad_structure", "bad_sig", "mismatch" };
    if ((unsigned)st >= sizeof(ST) / sizeof(ST[0]))
        return nc_end(fail("Group head could not be read (fault)."));
    json_object *o = json_object_new_object();
    obj_add(o, "status", json_object_new_string(ST[st]));
    if (st == NC_GROUP_HEAD_OK) {
        obj_add(o, "v", jstr_u64(h.v));
        obj_add(o, "kp_digest", jhex(h.kp_digest, sizeof(h.kp_digest)));
        obj_add(o, "issued_at_ms", jstr_u64(h.issued_at_ms));
    }
    return nc_end(set_result(o));
}

/* Seal and sign one group message: sender = the session; text: UTF-8,
 * 1..4,000 bytes (decision 11: >= 1). The day bucket is not built here.
 * Result { item (hex), message_id (32 hex), day }. */
int nc_group_msg_new(const char *group_key_hex, const char *group_id_hex, const char *v_dec,
                     const char *timestamp_dec, const char *text) {
    if (nc_begin() != 0) return -1;
    if (!g_unlocked) return nc_end(fail("Messages is not connected."));
    size_t tl = text ? strnlen(text, NC_GROUP_TEXT_MAX + 1) : 0;
    if (tl == 0) return nc_end(fail("Message text must be at least 1 byte."));
    if (tl > NC_GROUP_TEXT_MAX) return nc_end(fail("Message text is over 4,000 bytes."));
    uint8_t gid[NC_GROUP_ID_LEN], gk[NC_GROUP_KEY_LEN], mid[NC_GROUP_MSG_ID_LEN];
    uint32_t v, day;
    uint64_t ts;
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0 || parse_u32_dec(v_dec, &v) != 0 ||
        parse_u64(timestamp_dec, &ts) != 0 || nc_group_day(ts, &day) != NC_GROUP_OK)
        return nc_end(fail("Invalid group message input."));
    if (parse_hex_fixed(group_key_hex, gk, sizeof(gk)) != 0)
        return nc_end(fail("Invalid group key."));
    uint8_t *item = NULL;
    size_t il = 0;
    int rc = nc_group_msg_seal(gk, gid, v, g_keys.id.node_id.bytes, ts,
                               (const uint8_t *)text, tl,
                               g_keys.id.pk.bytes, g_keys.id.sk.bytes, mid, &item, &il);
    nc_wipe(gk, sizeof(gk));
    if (rc != NC_GROUP_OK)
        return nc_end(rc == NC_GROUP_REFUSED ? fail("Group message refused (version must be "
                                                    "at least 1).")
                                             : fail("Group message could not be sealed."));
    json_object *o = json_object_new_object();
    obj_add(o, "item", jhex(item, il));
    obj_add(o, "message_id", jhex(mid, sizeof(mid)));
    obj_add(o, "day", jstr_u64(day));
    free(item);                                /* ciphertext only */
    return nc_end(set_result(o));
}

static void fp_hex(const uint8_t fp[NC_GROUP_FP_LEN], char out[NC_FP_HEX_LEN + 1]) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < NC_GROUP_FP_LEN; i++) {
        out[2 * i] = d[fp[i] >> 4];
        out[2 * i + 1] = d[fp[i] & 15];
    }
    out[NC_FP_HEX_LEN] = '\0';
}

/* One day bucket into `o`: decode (nc_group_bucket_decode: group / v / day
 * equal the address inputs, one sender, unique message_ids, caps) and open
 * every item with the sender's key (own or verified peer cache) and
 * group_key_v. Adds "status": ok | bad_structure | wrong_owner |
 * sender_unknown, "sender" (when items exist) and "messages". `owner`: the
 * DHT value's owner — when given, the items' sender must be it (design §6:
 * the value's owner == sender_fp), else "wrong_owner" and nothing is
 * opened; NULL leaves that check to the caller. 0, or -1 on a fault. */
static int bucket_entry(json_object *o, const uint8_t *b, size_t bl,
                        const uint8_t gid[NC_GROUP_ID_LEN], uint32_t v, uint32_t day,
                        const uint8_t gk[NC_GROUP_KEY_LEN], const uint8_t *owner) {
    nc_group_msg_t *items = NULL;
    size_t n = 0;
    int rc = nc_group_bucket_decode(b, bl, gid, v, day, &items, &n);
    if (rc == NC_GROUP_FAULT) return -1;
    json_object *a = json_object_new_array();
    const char *status = rc == NC_GROUP_OK ? "ok" : "bad_structure";
    if (rc == NC_GROUP_OK && n > 0) {
        char sender[NC_FP_HEX_LEN + 1];
        fp_hex(items[0].sender_fp, sender);
        obj_add(o, "sender", json_object_new_string(sender));
        const uint8_t *spk = NULL;
        if (owner && memcmp(owner, items[0].sender_fp, NC_GROUP_FP_LEN) != 0) {
            status = "wrong_owner";
        } else if (own_fp_is(sender)) {
            spk = g_keys.id.pk.bytes;
        } else {
            const nc_peer_t *p = peer_find(sender);
            if (p) spk = p->dsa_pk;
            else status = "sender_unknown";
        }
        if (spk) {
            static const char *const ST[] = { "ok", "bad_sig", "bad_auth", "refused", "fault" };
            uint8_t text[NC_GROUP_TEXT_MAX];
            for (size_t i = 0; i < n; i++) {
                size_t tl = 0;
                nc_group_msg_status_t st = nc_group_msg_open(&items[i], gk, spk, text, &tl);
                json_object *e = json_object_new_object();
                obj_add(e, "message_id",
                                       jhex(items[i].message_id, NC_GROUP_MSG_ID_LEN));
                obj_add(e, "timestamp_ms", jstr_u64(items[i].timestamp_ms));
                obj_add(e, "status", json_object_new_string(
                    (unsigned)st < sizeof(ST) / sizeof(ST[0]) ? ST[st] : "fault"));
                if (st == NC_GROUP_MSG_OK)
                    obj_add(e, "text_hex", jhex(text, tl));
                list_add(a, e);
                nc_wipe(text, sizeof(text));
            }
        }
    }
    obj_add(o, "status", json_object_new_string(status));
    obj_add(o, "messages", a);
    free(items);                               /* pointers into b */
    return 0;
}

/* Decode a day bucket read at OUTBOX(salt_v, day) and open every item with
 * the sender's key (own or verified peer cache) and group_key_v.
 * bucket_hex: the bucket as hex (up to NC_GROUP_BKT_IN_MAX), or "" = the
 * bytes the page put in the heap input buffer (nc_group_in_alloc, up to
 * 1 MiB — G3). Result { status: ok | bad_structure | sender_unknown, sender
 * (128 hex, when items exist), messages: [{ message_id, timestamp_ms,
 * status: ok | bad_sig | bad_auth | refused, text_hex (ok only) }] }.
 * "sender_unknown": load that profile (nc_profile_get), then read again.
 * NOT checked here, the page's (nc_group.h nc_group_bucket_decode): the DHT
 * value's owner == sender (nc_group_bucket_fetch does check it), and the
 * membership rule (nc_group_msg_accept, decision 6). */
int nc_group_bucket_read(const char *bucket_hex, const char *group_id_hex, const char *v_dec,
                         const char *day_dec, const char *group_key_hex) {
    size_t inl;
    uint8_t *in = in_take(&inl);
    if (nc_begin() != 0) { in_free(in, inl); return -1; }
    if (!g_unlocked) { in_free(in, inl); return nc_end(fail("Messages is not connected.")); }
    uint8_t gid[NC_GROUP_ID_LEN], gk[NC_GROUP_KEY_LEN];
    uint32_t v, day;
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0 || parse_u32_dec(v_dec, &v) != 0 ||
        parse_u32_dec(day_dec, &day) != 0) {
        in_free(in, inl);
        return nc_end(fail("Invalid group bucket input."));
    }
    uint8_t *b;
    size_t bl;
    if (bucket_hex && bucket_hex[0]) {
        in_free(in, inl);
        if (parse_hex_var(bucket_hex, NC_GROUP_BKT_IN_MAX, &b, &bl) != 0)
            return nc_end(fail("Invalid group bucket (not hex, or over %u bytes).",
                               (unsigned)NC_GROUP_BKT_IN_MAX));
    } else {
        if (!in) return nc_end(fail("No group bucket was given."));
        b = in;
        bl = inl;
    }
    if (parse_hex_fixed(group_key_hex, gk, sizeof(gk)) != 0) {
        in_free(b, bl);
        return nc_end(fail("Invalid group key."));
    }
    json_object *o = json_object_new_object();
    int rc = bucket_entry(o, b, bl, gid, v, day, gk, NULL);
    in_free(b, bl);
    nc_wipe(gk, sizeof(gk));
    if (rc != 0) {
        json_object_put(o);
        return nc_end(fail("Group bucket could not be read (fault)."));
    }
    return nc_end(set_result(o));
}

/* The owner's invite (1:1 plaintext, contacts only — decision 8): owner =
 * the session; invite_id = 16 fresh bytes (the module's one random source).
 * name: UTF-8, <= 64 bytes. Result { json, invite_id (32 hex) } — the page
 * keeps invite_id as pending for that contact. */
int nc_group_invite(const char *group_id_hex, const char *name) {
    if (nc_begin() != 0) return -1;
    if (!g_unlocked) return nc_end(fail("Messages is not connected."));
    uint8_t gid[NC_GROUP_ID_LEN], iid[NC_GROUP_INVITE_ID_LEN];
    size_t name_len = name ? strnlen(name, NC_GROUP_NAME_MAX + 1) : 0;
    if (!name || name_len > NC_GROUP_NAME_MAX)
        return nc_end(fail("Group name must be at most 64 bytes."));
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0)
        return nc_end(fail("Invalid group id."));
    if (qgp_platform_random(iid, sizeof(iid)) != 0)
        return nc_end(fail("No randomness available."));
    char *js = NULL;
    size_t jl = 0;
    int rc = nc_group_invite_encode(gid, g_keys.id.node_id.bytes, name, name_len, iid, &js, &jl);
    if (rc != NC_GROUP_OK)
        return nc_end(rc == NC_GROUP_REFUSED ? fail("Group invite refused (the name must be "
                                                    "valid UTF-8).")
                                             : fail("Group invite could not be written."));
    json_object *o = json_object_new_object();
    obj_add(o, "json", json_object_new_string_len(js, (int)jl));
    obj_add(o, "invite_id", jhex(iid, sizeof(iid)));
    free(js);
    return nc_end(set_result(o));
}

/* A member's answer to an invite. No session key. Result { json }. */
int nc_group_accept(const char *group_id_hex, const char *invite_id_hex) {
    const unsigned long since = nc_memory_failures();
    uint8_t gid[NC_GROUP_ID_LEN], iid[NC_GROUP_INVITE_ID_LEN];
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0 ||
        parse_hex_fixed(invite_id_hex, iid, sizeof(iid)) != 0)
        return fail("Invalid group accept input.");
    char *js = NULL;
    size_t jl = 0;
    if (nc_group_accept_encode(gid, iid, &js, &jl) != NC_GROUP_OK)
        return fail("Group accept could not be written.");
    json_object *o = json_object_new_object();
    obj_add(o, "json", json_object_new_string_len(js, (int)jl));
    free(js);
    return set_result_since(o, since);
}

/* The owner's welcome (carries addr_secret: SECRET): owner = the session.
 * key_version: the current v (>= 1); kp_digest: digest of packet v.
 * Result { json }. */
int nc_group_welcome(const char *group_id_hex, const char *addr_secret_hex,
                     const char *key_version_dec, const char *kp_digest_hex,
                     const char *invite_id_hex) {
    if (nc_begin() != 0) return -1;
    if (!g_unlocked) return nc_end(fail("Messages is not connected."));
    uint8_t gid[NC_GROUP_ID_LEN], sec[NC_GROUP_SECRET_LEN], dig[NC_GROUP_DIGEST_LEN];
    uint8_t iid[NC_GROUP_INVITE_ID_LEN];
    uint32_t kv;
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0 ||
        parse_u32_dec(key_version_dec, &kv) != 0 || kv == 0 ||
        parse_hex_fixed(kp_digest_hex, dig, sizeof(dig)) != 0 ||
        parse_hex_fixed(invite_id_hex, iid, sizeof(iid)) != 0)
        return nc_end(fail("Invalid group welcome input."));
    if (parse_hex_fixed(addr_secret_hex, sec, sizeof(sec)) != 0)
        return nc_end(fail("Invalid group address secret."));
    char *js = NULL;
    size_t jl = 0;
    int rc = nc_group_welcome_encode(gid, g_keys.id.node_id.bytes, sec, kv, dig, iid, &js, &jl);
    nc_wipe(sec, sizeof(sec));
    if (rc != NC_GROUP_OK) return nc_end(fail("Group welcome could not be written."));
    json_object *o = json_object_new_object();
    obj_add(o, "json", json_object_new_string_len(js, (int)jl));
    nc_wipe(js, jl);
    free(js);
    return nc_end(set_result(o));
}

/* Strict parse of one decrypted 1:1 plaintext (nc_group_json_parse). No
 * session key. Result { status: ok | refused } and, on ok, type (invite |
 * accept | welcome | leave), group_id; invite_id (not for leave); invite /
 * welcome: owner; invite: name (UTF-8 checked by the parser); welcome:
 * addr_secret, key_version, kp_digest. Who may send which (invite / welcome
 * only from the pinned owner == the authenticated 1:1 sender; accept only
 * for a pending invite_id of that contact, consumed once; leave only from a
 * current member, decision 13) is the page's. */
int nc_group_json_read(const char *json) {
    const unsigned long since = nc_memory_failures();
    if (!json) return fail("Invalid group message.");
    size_t len = strnlen(json, NC_GROUP_JSON_MAX + 1);   /* over the cap: refused */
    nc_group_json_t j;
    int rc = nc_group_json_parse(json, len, &j);
    if (rc == NC_GROUP_FAULT) {
        nc_wipe(&j, sizeof(j));
        return fail("Group message could not be read (fault).");
    }
    json_object *o = json_object_new_object();
    obj_add(o, "status", json_object_new_string(rc == NC_GROUP_OK ? "ok" : "refused"));
    if (rc == NC_GROUP_OK) {
        static const char *const TY[] = { "", "invite", "accept", "welcome", "leave" };
        obj_add(o, "type", json_object_new_string(TY[j.type]));
        obj_add(o, "group_id", jhex(j.group_id, sizeof(j.group_id)));
        if (j.type != NC_GROUP_JSON_LEAVE)
            obj_add(o, "invite_id", jhex(j.invite_id, sizeof(j.invite_id)));
        if (j.type == NC_GROUP_JSON_INVITE || j.type == NC_GROUP_JSON_WELCOME)
            obj_add(o, "owner", jhex(j.owner_fp, sizeof(j.owner_fp)));
        if (j.type == NC_GROUP_JSON_INVITE)
            obj_add(o, "name", json_object_new_string_len(j.name, (int)j.name_len));
        if (j.type == NC_GROUP_JSON_WELCOME) {
            obj_add(o, "addr_secret", jhex(j.addr_secret, sizeof(j.addr_secret)));
            obj_add(o, "key_version", jstr_u64(j.key_version));
            obj_add(o, "kp_digest", jhex(j.kp_digest, sizeof(j.kp_digest)));
        }
    }
    nc_wipe(&j, sizeof(j));
    return set_result_since(o, since);
}

/* ── groups (package G3): secrets, the leave, and the network ───────────
 *
 * Governing records: design docs/plans/2026-10-04-connect-groups-design.md
 * rev 1 §3, §6; bytes items 1-7 + REV 2 (R2-4: HEAD / packet / record read
 * with the pinned owner, HEAD written EXCLUSIVE; R2-5: buckets read
 * owner-less, owner == sender checked here); decisions/2026-10-04-connect-
 * groups.md item 10 (packets, records, HEAD PERMANENT — HEAD EXCLUSIVE,
 * which is permanent too, nodus_types.h:438 — day buckets EPHEMERAL 7 days)
 * and item 13 (leave); decisions/2026-09-30-nodus-connect-thin-core.md S3
 * (every read three outcomes, "could not read" never leads to a write) and
 * design rev 5 §6.4 F4 (a PUT is never split from the read it is based on).
 *
 * The three writes (nc_group_put, nc_group_bucket_send) read this
 * identity's own row at the address IN THE SAME CALL, then write at most
 * once. A read that returned only rows of OTHER owners (nc_read_one:
 * UNREADABLE(WRONG_OWNER)) is a complete answer about this identity's row
 * as much as EMPTY is (both are "the node returned no row of mine", F5),
 * and is treated as EMPTY for the own write: a removed member still knows
 * addr_secret (bytes §1) and could otherwise park a row at the next packet
 * address and stop the owner from ever publishing it; the readers never
 * see such rows (they read with the owner, R2-4). Every other UNREADABLE
 * is "wait": nothing written. */

/* The record address of (purpose, group_id, secret, x) on the new DHT (plan
 * 7.3, table K2): the label is the 64 bytes nc_group_addr returns, unchanged.
 * HEAD, key packet and record are OWNED by the group owner (`owner`, the
 * pinned owner for a read, this identity for a write; the owner is in the
 * key, so nobody else can hold the address); the day bucket is OPEN, one
 * entry per writer (`owner` = NULL: the whole key). */
static int group_addr_of(int purpose, const char *group_id_hex, const char *secret_hex,
                         uint64_t x, uint8_t gid[NC_GROUP_ID_LEN],
                         const nodus_key_t *owner, nc_addr_t *addr) {
    uint8_t sec[NC_GROUP_SECRET_LEN], k[NC_GROUP_DIGEST_LEN];
    if (purpose < NC_GROUP_PURPOSE_HEAD || purpose > NC_GROUP_PURPOSE_OUTBOX ||
        parse_hex_fixed(group_id_hex, gid, NC_GROUP_ID_LEN) != 0 ||
        parse_hex_fixed(secret_hex, sec, sizeof(sec)) != 0) {
        nc_wipe(sec, sizeof(sec));
        return fail("Invalid group address input.");
    }
    int rc = nc_group_addr((nc_group_purpose_t)purpose, gid, sec, x, k, NULL);
    nc_wipe(sec, sizeof(sec));
    if (rc != NC_GROUP_OK) return fail("Group address input refused (version or day out of range).");
    if (purpose == NC_GROUP_PURPOSE_OUTBOX)
        rc = nc_addr_group_bucket(k, owner, addr);
    else
        rc = owner ? nc_addr_group_owned(k, owner, addr) : -1;
    nc_wipe(k, sizeof(k));
    return rc == 0 ? 0 : fail("Invalid group address input.");
}

/* The end of a group record this identity writes: "no end" only when the
 * page named this identity's chain name (plan 7.3, K2, 7.4: "the owner has a
 * chain name"). Without one nothing is written (the caller's "no_name"):
 * the plan does not say what an owner without a name does, and a record
 * that expires after 30 days would silently lose the group. */
static bool group_end_ok(uint64_t *end) {
    *end = 0;
    return g_ctx.named;
}

/* Fresh group secrets from the module's one random source (nodus-send-
 * wasm.c qgp_platform_random). Synchronous, no session. Result { group_id,
 * group_key, addr_secret } (32 bytes each, hex): a new group takes all
 * three (bytes "Secrets per group"); a rotation takes group_key only. */
int nc_group_random(void) {
    const unsigned long since = nc_memory_failures();
    uint8_t b[NC_GROUP_ID_LEN + NC_GROUP_KEY_LEN + NC_GROUP_SECRET_LEN];
    if (qgp_platform_random(b, sizeof(b)) != 0) return fail("No randomness available.");
    json_object *o = json_object_new_object();
    obj_add(o, "group_id", jhex(b, NC_GROUP_ID_LEN));
    obj_add(o, "group_key", jhex(b + NC_GROUP_ID_LEN, NC_GROUP_KEY_LEN));
    obj_add(o, "addr_secret",
                           jhex(b + NC_GROUP_ID_LEN + NC_GROUP_KEY_LEN, NC_GROUP_SECRET_LEN));
    nc_wipe(b, sizeof(b));
    return set_result_since(o, since);
}

/* A member's leave (decision 13), sent to the owner over 1:1. No session
 * key. Result { json }. */
int nc_group_leave(const char *group_id_hex) {
    const unsigned long since = nc_memory_failures();
    uint8_t gid[NC_GROUP_ID_LEN];
    if (parse_hex_fixed(group_id_hex, gid, sizeof(gid)) != 0) return fail("Invalid group id.");
    char *js = NULL;
    size_t jl = 0;
    if (nc_group_leave_encode(gid, &js, &jl) != NC_GROUP_OK)
        return fail("Group leave could not be written.");
    json_object *o = json_object_new_object();
    obj_add(o, "json", json_object_new_string_len(js, (int)jl));
    free(js);
    return set_result_since(o, since);
}

/* ONE value at a HEAD (1), KEY PACKET (2) or RECORD (3) address: the OWNED
 * record of the pinned owner (the key is derived from the owner, so a
 * stranger's row cannot be at it). secret_hex: addr_secret (1, 2) or salt_v
 * (3); x_dec: 0 | v | v. owner_fp: the pinned owner. One bounded network
 * step. Result { outcome: found | empty | unreadable, why, data (hex, found
 * only) }. A found value over its structure's size (HEAD 4,817 B, a packet
 * of 64 members, a record of 64) is "unreadable" / "bad_record". */
int nc_group_get(int purpose, const char *group_id_hex, const char *secret_hex,
                 const char *x_dec, const char *owner_fp) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    if (purpose == NC_GROUP_PURPOSE_OUTBOX)
        return nc_end(fail("Day buckets are read with nc_group_bucket_fetch."));
    uint8_t gid[NC_GROUP_ID_LEN];
    uint64_t x;
    nodus_key_t owner;
    nc_addr_t addr;
    if (parse_u64(x_dec, &x) != 0) return nc_end(fail("Invalid group address input."));
    if (nc_fp_parse(owner_fp, &owner) != 0) return nc_end(fail("Invalid Nodus address."));
    if (group_addr_of(purpose, group_id_hex, secret_hex, x, gid, &owner, &addr) != 0) return nc_end(-1);
    nc_read_t raw;
    nc_read_one(&g_ctx, &addr, &raw);
    size_t cap = purpose == NC_GROUP_PURPOSE_HEAD ? NC_GROUP_HEAD_LEN
               : purpose == NC_GROUP_PURPOSE_KEY_PACKET ? NC_GROUP_KP_MAX : NC_GROUP_REC_MAX;
    json_object *o = json_object_new_object();
    if (raw.outcome == NC_FOUND && raw.value &&
        (raw.value->data_len == 0 || raw.value->data_len > cap)) {
        add_read(o, NC_UNREADABLE, NC_WHY_BAD_RECORD);
    } else {
        add_read(o, raw.outcome, raw.why);
        if (raw.outcome == NC_FOUND && raw.value)
            obj_add(o, "data", jhex(raw.value->data, raw.value->data_len));
    }
    nc_read_clear(&raw);
    return nc_end(set_result(o));
}

/* A row FOUND at the address, against the bytes to be stored: the status, or
 * NULL when it may be replaced (an older head, or a row that is no head of
 * this group). */
static const char *group_found(int purpose, const nc_row_t *f, const uint8_t *val,
                               size_t vl, const nc_group_head_t *mine,
                               const uint8_t *gid, const uint8_t *own) {
    nc_group_head_t found;
    if (f->data_len == vl && memcmp(f->data, val, vl) == 0) return "unchanged";
    if (purpose != NC_GROUP_PURPOSE_HEAD) return "conflict";
    if (nc_group_head_verify(f->data, f->data_len, g_keys.id.pk.bytes, gid, own,
                             &found) != NC_GROUP_HEAD_OK || found.v < mine->v)
        return NULL;
    if (found.v > mine->v) return "stale";
    return memcmp(found.kp_digest, mine->kp_digest, NC_GROUP_DIGEST_LEN) == 0
               ? "unchanged" : "conflict";
}

/* The owner publishes its HEAD (1), key packet (2) or record (3) of a
 * version: the value is in the heap input buffer (nc_group_in_alloc —
 * a packet of 64 members is 107,795 B). Owner = the session. The bytes are
 * checked to be this owner's for that address (HEAD: verifies under the
 * session key for this group, x = 0; packet: parses, version x, this
 * group, this owner; record: tag, this group, version x, size), then the
 * own row is read IN THIS CALL (nc_read_one, owner = self):
 *   unreadable (other than "only other owners' rows")      -> wait
 *   found, same bytes                                      -> unchanged
 *   found HEAD of a higher version                         -> stale (never
 *     rolled back: another device of this owner moved on)
 *   found HEAD of the same version: same packet digest -> unchanged,
 *     another digest -> conflict
 *   found packet / record with other bytes                 -> conflict (a
 *     version is never replaced, design §3; R2-2: the owner republishes the
 *     exact staged bytes)
 *   empty, or an older HEAD                                -> store the own
 *     OWNED record, "no end" (decision item 10: permanent; plan 7.3).
 * `first` says where the group is: 0 = a later version (its record and packet
 * addresses are empty by nature, the group's head decides), 1 = the FIRST
 * version of a new group and nobody has confirmed that nothing is there: an
 * EMPTY read answers "empty" and writes nothing, 2 = the first version, and
 * two nodes of different owners said "does not exist" (src/connect/
 * second-nodes.js): an EMPTY read is stored as in 0. 3 = as 2, and the same
 * bytes are stored again where they are already: a first version that two other
 * nodes did not find is stored once more through the next main session before it
 * is read back. The bytes of a version 1 given with 0 are treated as 1: the
 * permission is never assumed.
 * The group's own checks of the head's version and digest above are kept
 * unchanged (plan 4.10, item 3). Result { status: published | unchanged |
 * wait | empty | stale | conflict | no_name | failed, outcome, why, put }. "no_name":
 * the page did not give a chain name for this identity (nc_own_set), so
 * nothing was written. The old "taken" does not exist: the key is the
 * owner's own. A store the holders refuse as STALE is read once more and judged
 * like the first read: "stale" is said only of a verified head of a higher
 * version, "unchanged" of the same bytes; where the older head is still shown
 * the answer is "wait". */
int nc_group_put(int purpose, const char *group_id_hex, const char *secret_hex,
                 const char *x_dec, int first) {
    size_t vl;
    uint8_t *val = in_take(&vl);
    if (nc_begin() != 0) { in_free(val, vl); return -1; }
    if (session_ok() != 0) { in_free(val, vl); return nc_end(-1); }
    if (first < 0 || first > 3) { in_free(val, vl); return nc_end(fail("Invalid group write.")); }
    uint8_t gid[NC_GROUP_ID_LEN];
    uint64_t x;
    nc_addr_t addr;
    if (!val) return nc_end(fail("Nothing to publish."));
    if (purpose == NC_GROUP_PURPOSE_OUTBOX) {
        in_free(val, vl);
        return nc_end(fail("Day buckets are sent with nc_group_bucket_send."));
    }
    if (parse_u64(x_dec, &x) != 0 ||
        group_addr_of(purpose, group_id_hex, secret_hex, x, gid, &g_keys.id.node_id, &addr) != 0) {
        in_free(val, vl);
        return nc_end(g_error[0] ? -1 : fail("Invalid group address input."));
    }
    const uint8_t *own = g_keys.id.node_id.bytes;
    bool ok = false;
    nc_group_head_t mine;
    memset(&mine, 0, sizeof(mine));
    if (purpose == NC_GROUP_PURPOSE_HEAD) {
        ok = x == 0 && nc_group_head_verify(val, vl, g_keys.id.pk.bytes, gid, own, &mine) ==
                       NC_GROUP_HEAD_OK;
    } else if (purpose == NC_GROUP_PURPOSE_KEY_PACKET) {
        nc_group_kp_hdr_t h;
        ok = nc_group_kp_parse(val, vl, &h, NULL) == NC_GROUP_OK && h.v == x &&
             memcmp(h.group_id, gid, NC_GROUP_ID_LEN) == 0 &&
             memcmp(h.owner_fp, own, NC_GROUP_FP_LEN) == 0;
    } else {
        ok = vl >= NC_GROUP_REC_HEADER_LEN + NC_GROUP_GCM_TAG_LEN && vl <= NC_GROUP_REC_MAX &&
             memcmp(val, nc_group_tag(NC_GROUP_TAG_GREC), NC_GROUP_TAG_LEN) == 0 &&
             memcmp(val + NC_GROUP_TAG_LEN, gid, NC_GROUP_ID_LEN) == 0 &&
             ((uint64_t)val[48] << 24 | (uint64_t)val[49] << 16 |
              (uint64_t)val[50] << 8 | (uint64_t)val[51]) == x;
    }
    if (!ok) {
        in_free(val, vl);
        return nc_end(fail("These group bytes do not belong at this address: nothing was published."));
    }

    /* version 1 is the first record of a new group whatever the page says of
     * it: only `first` 2 creates it */
    const bool version_1 = (purpose == NC_GROUP_PURPOSE_HEAD ? (uint64_t)mine.v : x) == 1;

    nc_read_t raw;
    nc_read_one(&g_ctx, &addr, &raw);
    const char *status = NULL;
    bool put = false;
    if (raw.outcome == NC_UNREADABLE) {
        status = "wait";
    } else if (raw.outcome == NC_EMPTY && (first == 1 || (first == 0 && version_1))) {
        status = "empty";                        /* the first version: nothing is created yet */
    } else if (raw.outcome == NC_FOUND && raw.value) {
        const nc_row_t *f = raw.value;
        status = group_found(purpose, f, val, vl, &mine, gid, own);
        put = !status;
        if (first == 3 && f->data_len == vl && memcmp(f->data, val, vl) == 0) {
            status = NULL;                       /* the same bytes once more */
            put = true;
        }
    } else {
        put = true;                              /* empty */
    }
    nc_put_t pr;
    memset(&pr, 0, sizeof(pr));
    uint64_t end;
    if (put && !group_end_ok(&end)) {
        status = "no_name";
        put = false;
    }
    if (put) {
        /* base = the record read in this same call (a replaced HEAD is signed
         * above its number); STALE reads it again once (4.10) */
        uint64_t base = raw.outcome == NC_FOUND && raw.value ? raw.value->seq : 0;
        int rc = nc_put(&g_ctx, &addr, val, vl, end, base, &pr);
        if (rc == 0 && pr.outcome == NODUS_DPUT_STALE) {
            nc_read_t again;
            nc_read_one(&g_ctx, &addr, &again);
            if (again.outcome == NC_FOUND && again.value) {
                /* group code's own checks stay: what another device of this
                 * owner wrote meanwhile is not overwritten blindly. The older
                 * head shown again says only that the newer row was not read:
                 * nothing is decided on it */
                status = group_found(purpose, again.value, val, vl, &mine, gid, own);
                if (!status) status = "wait";
            } else {
                status = "failed";
            }
            nc_read_clear(&again);
        } else {
            status = rc == 0 && pr.outcome == NODUS_DPUT_STORED ? "published" : "failed";
        }
    }
    in_free(val, vl);
    json_object *o = json_object_new_object();
    obj_add(o, "status", json_object_new_string(status));
    add_read(o, raw.outcome, raw.why);
    add_put(o, &pr);
    nc_read_clear(&raw);
    return nc_end(set_result(o));
}

static int u32_args(const char *v_dec, const char *day_dec, uint32_t *v, uint32_t *day) {
    return parse_u32_dec(v_dec, v) != 0 || *v == 0 || parse_u32_dec(day_dec, day) != 0 ? -1 : 0;
}

/* The sender's own day bucket of (group, v, day), read before it is
 * written, IN THIS CALL (design §6: "own bucket write: base = a read made in
 * the same call; UNREADABLE -> wait, never write"). The heap input buffer
 * (nc_group_in_alloc) holds the page's OWN items for this bucket — every one
 * this device keeps for (group, v, day), each as nc_group_msg_new made it,
 * concatenated; each must parse (nc_group_msg_parse), carry this group /
 * v / day and the session as sender. salt_hex: salt_v of v. Then:
 *   own row unreadable (other than "only other owners' rows") -> wait;
 *   own row found -> decoded (nc_group_bucket_decode, this group / v / day,
 *     this identity as its one sender); a row that does not decode is NOT
 *     overwritten -> refused;
 *   the bucket = the row's items in their order, then the page's items
 *     whose message_id it lacks (so a node that answered "empty" for an
 *     existing row loses nothing this device sent); nothing new ->
 *     unchanged (no PUT); over 100 items or 1 MiB -> full (nothing written);
 *   stored as the own OPEN entry of the day, 7 days (nc_group_net.h
 *     nc_group_bucket_add, which does all of the above).
 * Result { status: published | unchanged | wait | refused | full | failed,
 * outcome, why, count, put_rc, ids: [message_id hex of the bucket on the
 * network after this call — published / unchanged only] }. */
int nc_group_bucket_send(const char *group_id_hex, const char *salt_hex, const char *v_dec,
                         const char *day_dec) {
    size_t il;
    uint8_t *in = in_take(&il);
    if (nc_begin() != 0) { in_free(in, il); return -1; }
    if (session_ok() != 0) { in_free(in, il); return nc_end(-1); }
    uint8_t gid[NC_GROUP_ID_LEN];
    uint32_t v, day;
    nc_addr_t addr;
    if (!in) return nc_end(fail("No group message to send."));
    if (u32_args(v_dec, day_dec, &v, &day) != 0 ||
        group_addr_of(NC_GROUP_PURPOSE_OUTBOX, group_id_hex, salt_hex, day, gid,
                      &g_keys.id.node_id, &addr) != 0) {
        in_free(in, il);
        return nc_end(g_error[0] ? -1 : fail("Invalid group bucket input."));
    }
    nc_bucket_result_t *r = calloc(1, sizeof(*r));
    if (!r) { in_free(in, il); return nc_end(fail("Out of memory.")); }
    int rc = nc_group_bucket_add(&g_ctx, &addr, gid, v, day, in, il, r);
    in_free(in, il);
    if (rc != NC_OK) {
        free(r);
        return nc_end(rc == NC_ERR_ARG
                          ? fail("A group message to send is not this bucket's: nothing was sent.")
                          : fail("Group bucket could not be written (fault)."));
    }
    static const char *const ST[] = { "published", "unchanged", "wait", "refused", "full", "failed" };
    json_object *o = json_object_new_object();
    obj_add(o, "status", json_object_new_string(ST[r->status]));
    add_read(o, r->outcome, r->why);
    add_put(o, &r->put);
    obj_add(o, "count", jstr_u64(r->count));
    json_object *ids = json_object_new_array();
    for (size_t i = 0; i < r->count; i++)
        list_add(ids, jhex(r->ids[i], NC_GROUP_MSG_ID_LEN));
    obj_add(o, "ids", ids);
    free(r);
    return nc_end(set_result(o));
}

/* What nc_group_bucket_fetch keeps while the pages of the key go by. */
typedef struct {
    json_object   *a;                  /* the opened entries                  */
    const uint8_t *gid;
    uint32_t       v, day;
    const uint8_t *gk;
    int            fault;
} bucket_walk_t;

/* One page of the day key: each entry is opened at once (its writer is the
 * entry's owner, plan 4.7: an OPEN entry is signed by its writer); a page
 * is borrowed and is gone when this returns. A withdrawn (empty) entry is
 * an entry that does not decode and shows as "bad_structure", as any bucket
 * that is not one does. Non-zero stops the walk (a fault). */
static int bucket_page(void *user, const nc_row_t *rows, size_t n) {
    bucket_walk_t *w = user;
    for (size_t i = 0; i < n; i++) {
        json_object *e = json_object_new_object();
        char owner[NC_FP_HEX_LEN + 1];
        fp_hex(rows[i].owner_fp.bytes, owner);
        obj_add(e, "owner", json_object_new_string(owner));
        if (bucket_entry(e, rows[i].data, rows[i].data_len, w->gid, w->v, w->day,
                         w->gk, rows[i].owner_fp.bytes) != 0)
            w->fault = 1;
        list_add(w->a, e);
        if (w->fault) return 1;
    }
    return 0;
}

/* One step of the day bucket of (group, v, day): an owner-less paged read of
 * at most NC_READ_MAX_PAGES pages, from `after_hex` ("" = the beginning, else
 * 128 lowercase hex characters of the writer to continue after; anything
 * else is refused and nothing is read). "next" in the result: null when the
 * end of the key was reached, else the writer the next check continues after
 * ("" when no page was read and none was given). A continuing step whose
 * first answer is EMPTY says "empty" with "next" null: the end of the key. A
 * bucket's entries are idempotent for the page (deduplicated by message id),
 * so a step that is repeated adds nothing twice. Per row: the row's owner,
 * its bucket decoded against this group / v / day, its one sender == the
 * row's owner (design
 * §6; else "wrong_owner", nothing opened), each item verified with the
 * sender's key (own or verified peer cache) and opened with group_key_v.
 * NOT applied here, the page's: the membership rule (sender in record(v)
 * and, when record(v+1) is held, in it too — decision 6), deduplication.
 * Result { outcome, why, truncated, dropped: { undecodable, bad_signature,
 * wrong_key }, buckets: [{ owner, status: ok | bad_structure | wrong_owner
 * | sender_unknown, sender?, messages: [{ message_id, timestamp_ms, status,
 * text_hex? }] }], next }. "sender_unknown": load that profile, then read
 * again (the same step: pass the same `after_hex`). */
int nc_group_bucket_fetch(const char *group_id_hex, const char *salt_hex, const char *v_dec,
                          const char *day_dec, const char *group_key_hex,
                          const char *after_hex) {
    if (nc_begin() != 0) return -1;
    if (session_ok() != 0) return nc_end(-1);
    uint8_t gid[NC_GROUP_ID_LEN], gk[NC_GROUP_KEY_LEN];
    uint32_t v, day;
    nc_addr_t addr;
    nodus_key_t after_key;
    const nodus_key_t *after;
    if (u32_args(v_dec, day_dec, &v, &day) != 0)
        return nc_end(fail("Invalid group bucket input."));
    if (parse_after(after_hex, &after_key, &after) != 0)
        return nc_end(fail("Invalid group bucket continuation."));
    if (group_addr_of(NC_GROUP_PURPOSE_OUTBOX, group_id_hex, salt_hex, day, gid,
                      NULL, &addr) != 0)
        return nc_end(-1);
    if (parse_hex_fixed(group_key_hex, gk, sizeof(gk)) != 0)
        return nc_end(fail("Invalid group key."));
    /* One step of the OPEN key, from `after` and at most NC_READ_MAX_PAGES
     * pages (plan 9.3a): each page's entries are opened as they arrive and
     * only the opened result is kept, so the memory held is the result and
     * one page, never every page. A read cut short is "unreadable", never
     * "no more messages"; "next" says where the next check goes on. */
    bucket_walk_t w;
    memset(&w, 0, sizeof(w));
    w.a = json_object_new_array();
    w.gid = gid; w.v = v; w.day = day; w.gk = gk;
    nc_open_t open;
    nc_read_open(&g_ctx, &addr, bucket_page, &w, after, &open);
    json_object *o = json_object_new_object();
    add_read(o, open.outcome, open.why);
    add_next(o, &open);
    obj_add(o, "truncated", json_object_new_boolean(false));
    obj_add(o, "pages", jstr_u64(open.pages));
    obj_add(o, "expired", jstr_u64(open.expired));
    obj_add(o, "buckets", w.a);
    nc_wipe(gk, sizeof(gk));
    if (w.fault || !w.a) {
        json_object_put(o);
        return nc_end(fail("Group bucket could not be read (fault)."));
    }
    return nc_end(set_result(o));
}

/* ── P7: the state schema v2 codec (connect/nc_state.h) ────────────────
 * Design docs/plans/2026-10-13-connect-core-p7-state-design.md rev 2
 * (§2.0, §2.1, §2.2, §2.5, D1, D2) and rev 2.1. Used by the web storage
 * backend (src/connect/store.js, through src/connect/core.js stateProject /
 * stateLoad) since stage 2.
 *
 * Synchronous and pure, like nc_salt_pick: no network (never reaches
 * emscripten_sleep), no session material, outside the op bracket. The
 * input crosses through the STATE input buffer (nc_state_in_alloc below,
 * up to NC_STATE_IN_MAX = 8 MiB — rev 2.1 item 2: the whole v1 state and
 * the previous map are one input, no ccall string, so no 1 MiB cap applies
 * to the state as a whole; each SEALED record stays ≤ NC_HIST_PT_MAX),
 * filled by the page and taken here first, so it is wiped and freed on
 * every path; a missing buffer reads as empty input (-> "invalid" /
 * "damaged"). The result is the codec's JSON text, put in its OWN result
 * g_state_result as it is (no json-c re-serialisation: the header and
 * record texts inside it are the exact bytes to seal), read with
 * nc_state_result() (below). A state call therefore no longer replaces an
 * async export's nc_result while that export is between its return and the
 * page's nc_result read (P1 red-team R13, fixed in P7 stage 2); the page
 * still calls these through the wallet's synchronous slot
 * (src/connect/core.js sync). */
#include "nc_state.h"

#define NC_STATE_IN_MAX (8u * 1024u * 1024u)

/* Its own buffer, apart from nc_group_in_alloc's (1 MiB): the page fills
 * it and calls nc_state_project / nc_state_load in the same synchronous
 * slot; those take it first. Wiped by nc_session_wipe (lock). */
static uint8_t *g_state_in;
static size_t   g_state_in_len;

static void state_in_drop(void) {
    if (g_state_in) { nc_wipe(g_state_in, g_state_in_len); free(g_state_in); }
    g_state_in = NULL;
    g_state_in_len = 0;
}

/* `len` bytes (1..NC_STATE_IN_MAX) for the next nc_state_* call; NULL when
 * out of range, out of memory or after nc_lock. A previous unused buffer
 * is wiped and freed. */
uint8_t *nc_state_in_alloc(int len) {
    state_in_drop();
    if (len <= 0 || (size_t)len > NC_STATE_IN_MAX || g_closed) return NULL;
    g_state_in = malloc((size_t)len);
    if (g_state_in) g_state_in_len = (size_t)len;
    return g_state_in;
}

/* The buffer, now owned by the caller (in_free), or NULL. */
static uint8_t *state_in_take(size_t *len) {
    uint8_t *b = g_state_in;
    *len = b ? g_state_in_len : 0;
    g_state_in = NULL;
    g_state_in_len = 0;
    return b;
}

/* The state exports' OWN result (P7; Kurultay #19 / builder R13): they are
 * synchronous and run on every save, so writing the shared g_result could
 * replace an asynchronous export's result between its return and the page's
 * nc_result read (the page reads it in the continuation after `await`, and
 * another continuation may run a save first). nc_state_result() is read only
 * by the state calls of src/connect/core.js. Wiped like g_result. */
static char  *g_state_result;
static size_t g_state_result_len;

const char *nc_state_result(void) { return g_state_result ? g_state_result : "{}"; }

static void state_result_drop(void) {
    if (g_state_result) { nc_wipe(g_state_result, g_state_result_len); free(g_state_result); }
    g_state_result = NULL;
    g_state_result_len = 0;
}

/* Takes ownership of `s` (malloc'd, NUL-terminated, `len` bytes). */
static int set_state_result(char *s, size_t len) {
    state_result_drop();
    if (!s) return fail("Out of memory.");
    g_state_result = s;
    g_state_result_len = len + 1;
    return 0;
}

/* { "state": "<the v1 state as JSON text>", "map": "<the previous fp -> id
 * map as JSON text>" } ("{}" on migration) in the state input buffer.
 * Result: nc_state.h PROJECTION (nc_state_project_wrapped_json). */
int nc_state_project(void) {
    size_t len;
    uint8_t *in = state_in_take(&len);
    if (g_closed) { in_free(in, len); return fail("Messages is locked."); }
    char *out = NULL;
    size_t out_len = 0;
    int rc = nc_state_project_wrapped_json(in ? (const char *)in : "", len, &out, &out_len);
    in_free(in, len);
    if (rc != 0) return fail("Out of memory.");
    return set_state_result(out, out_len);
}

/* { "header": "<text>", "records": [ { "id", "json" }, … ] } in the state
 * input buffer. Result: nc_state.h LOAD ("ok" or "damaged"). */
int nc_state_load(void) {
    size_t len;
    uint8_t *in = state_in_take(&len);
    if (g_closed) { in_free(in, len); return fail("Messages is locked."); }
    char *out = NULL;
    size_t out_len = 0;
    int rc = nc_state_load_json(in ? (const char *)in : "", len, &out, &out_len);
    in_free(in, len);
    if (rc != 0) return fail("Out of memory.");
    return set_state_result(out, out_len);
}

#ifdef NODUS_SEND_TEST_FIXED_RANDOM
/* ── P1 rules: the parity build's vector entry (TEST ONLY) ─────────────
 * Design docs/plans/2026-10-12-connect-core-p1-rules-design.md rev 2: the
 * shared vectors (test/vectors/connect-rules/) run through the SAME
 * dispatcher as native ctest (nc_rules_json.h nc_rule_call), here in wasm
 * (test/connect-rules-vectors.test.js). Compiled only with
 * NODUS_SEND_TEST_FIXED_RANDOM — never in the shipped NODUS_SEND_RELEASE
 * module (the web is not switched to C in P1) — and exported only by the
 * parity build (scripts/build-nodus-send-wasm.sh exports_test).
 *
 * Synchronous and pure: no network (never reaches emscripten_sleep), no
 * session material, no op bracket, no g_result. The input does not cross
 * as a ccall string (copied onto the 1 MiB C stack, design §R R1): the page
 * asks for `len` bytes (nc_rule_in_alloc, up to NC_RULE_IN_MAX + 1 so the
 * dispatcher's own cap check is reachable), fills them through HEAPU8 and
 * calls nc_rule_test(name), which takes and frees the buffer. The result is
 * this entry's OWN buffer (valid until the next nc_rule_test): a JSON text
 * without a raw NUL (the writer escapes it), so the page reads it up to the
 * NUL as bytes. */
#include "nc_rules_json.h"

static char  *g_rule_in;
static size_t g_rule_in_len;
static char  *g_rule_out;

char *nc_rule_in_alloc(int len) {
    free(g_rule_in);
    g_rule_in = NULL;
    g_rule_in_len = 0;
    if (len < 0 || (size_t)len > NC_RULE_IN_MAX + 1u) return NULL;
    g_rule_in = malloc(len ? (size_t)len : 1u);
    if (g_rule_in) g_rule_in_len = (size_t)len;
    return g_rule_in;
}

/* The result JSON (nc_rules_json.h), or NULL when out of memory. Without a
 * prior nc_rule_in_alloc the input is empty (-> "invalid JSON"). */
const char *nc_rule_test(const char *name) {
    char  *in = g_rule_in;
    size_t len = g_rule_in_len;
    g_rule_in = NULL;
    g_rule_in_len = 0;
    free(g_rule_out);
    g_rule_out = NULL;
    if (nc_rule_call(name, in, len, &g_rule_out) != 0) g_rule_out = NULL;
    free(in);
    return g_rule_out;
}
#endif /* NODUS_SEND_TEST_FIXED_RANDOM */

/* ── lock: synchronous, never reaches emscripten_sleep ───────────────── */

/* Every Messages secret and cache. Called by the host's lock (nsw_lock,
 * which then closes the session; JS zeroes the linear memory and aborts
 * the instance) and by nc_lock / nc_end below. */
void nc_session_wipe(void) {
    nc_keys_wipe(&g_keys);
    words_drop();
    in_drop();
    state_in_drop();
    result_drop();
    state_result_drop();
    nc_wipe(g_hist_key, sizeof(g_hist_key));
    g_hist_ok = 0;
    nc_wipe(&g_peers, sizeof(g_peers));
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_unlocked = 0;
}

/* Always set: the context's cancel flag once Messages is closed. */
static volatile const int g_stopped = 1;

/* Closes Messages only; the wallet's session stays (its lock is nsw_lock).
 * Terminal for this module instance. With an nc export suspended in the
 * bracket, the wipe runs when it returns (nc_end), so the resumed export
 * never touches wiped keys — and the context's cancel now reads the set
 * flag above instead of the wallet's (which nc_lock does not set), so a
 * suspended gated export (read, then PUT) refuses its PUT, and any further
 * read, with NC_ERR_CANCELLED (nc_read.c checks ctx->cancel before every
 * network call). Before nc_lock the pointer is the wallet's cancel flag
 * (nc_unlock), so the wallet's cancel/lock stops Messages too. */
void nc_lock(void) {
    g_closed = 1;
    g_ctx.cancel = &g_stopped;
    if (!g_inside) nc_session_wipe();
}
