/**
 * @file nodus_seg_fetch.h
 * @brief Light storage node, package 5 — the FETCH CLIENT of the published
 *        segment files as a portable module, and the hash list of one
 *        segment from one answer (plan docs/plans/approved/2026-12-23-light-
 *        storage-node.md §5.4, §5.10 rows on files, §6.4, §9 D-7, §10 T7 and
 *        T8, §11 package 5).
 *
 * Governing: decision K29 item 9 ("fetch client lifted portable with
 * adapters"), item 10 ("existing files re-verified or refused"),
 * docs/plans/decisions/2026-10-21-kurultay-29-summary.md; storage reward v1
 * rev 4 (docs/plans/decisions/2026-10-05-storage-reward-is-for-archive.md
 * K6a, K9; 2026-10-05-kurultay-7-archive-reward-summary.md items 4, 5, 7).
 *
 * ── WHAT THIS IS ─────────────────────────────────────────────────────────
 * What nodus_witness_storage_holder.c did from "THE FETCH CLIENT" — send one
 * 0x73 request, take the answer from that peer for that request, write the
 * piece into the open segment build, move to the next peer on a refusal, a
 * wrong shape, a piece that does not verify or NODUS_STFETCH_TIMEOUT_MS of
 * silence, wait NODUS_STFETCH_RETRY_MS after a full round without progress,
 * and tell the peer's fault from this node's fault — for ONE open segment
 * build (nodus_seg_build_t). The full node's holder and the light node both
 * use it.
 *
 * No socket, thread, clock, database or witness type of its own. The
 * EMBEDDER hands in the time with every call and supplies the rows of
 * nodus_seg_fetch_host_t below; the module never reads a clock and never
 * opens a connection itself.
 *
 * ── ONE REQUEST IN FLIGHT, THE CANDIDATE ORDER ───────────────────────────
 * One request is outstanding at a time (one block, from one peer). The
 * candidates, rebuilt before every send:
 *   1. the holders of segment k at H, in the order the row gives them
 *      (rank 0 first), this node itself left out;
 *   2. the holders of segment k at H − E, the same;
 *   3. every other connected peer, in the embedder's order — a full archive
 *      node (EU-6, US-1) or any node whose store still has the blocks.
 * A peer that is in the list twice counts once (its first place). Without
 * the OPTIONAL rows only CONNECTED holders are candidates (what the full
 * node did before this module, plan 9 D-7 "the full node fetches only from
 * peers it happens to be connected to"). With the optional `dial` row a
 * holder that is not connected stays in the list at its place and is
 * dialled (below).
 * The cursor moves only on a failure (or past a holder that is being
 * dialled): a good peer is asked again and again until it fails. A verified
 * answer is written and the next request leaves at once. After the end of
 * the list a round WITH progress starts over at once; a round WITHOUT any,
 * or nobody to ask, waits NODUS_STFETCH_RETRY_MS — or, while a dial or a
 * record request is under way, only its bound (NODUS_SEG_FETCH_DIAL_WAIT_MS):
 * the holder it brings may be the only one there is. A round that took longer
 * than such a wait (a silent peer takes 10 s) starts over at once when a holder
 * of the list has become connected meanwhile or its next step is due.
 *
 * ── DIALLING OF KNOWN HOLDERS (only when the `dial` row is set) ──────────
 * A holder that is not connected is no longer skipped:
 *   - `dial(fp)` answers NODUS_SEG_FETCH_DIAL_UNDERWAY (a dial was started),
 *     _NO_ADDRESS (its signed address is not known) or _CANNOT;
 *   - on _NO_ADDRESS or _CANNOT, or a dial that did not end in a connection
 *     within NODUS_SEG_FETCH_DIAL_WAIT_MS, its signed RECORD is asked for BY
 *     NAME (`ask_record(fp)`, row optional too) and, after
 *     NODUS_SEG_FETCH_DIAL_WAIT_MS more, the dial is tried ONE more time;
 *   - if that fails as well the holder is left alone for
 *     NODUS_STFETCH_RETRY_MS (one round's wait) and tried again after it.
 * The wait for a dial is bounded: NODUS_SEG_FETCH_DIAL_WAIT_MS = 10 000 ms =
 * the host's random wait before the dial leaves, below 3 s (nodus_p2p_host.h
 * budget.holder_jitter_ns) + the transport's dial timeout 1 s (transport.go:20, nodus/shared/dnac/
 * cmt_p2p_transport.h CMT_P2P_DEFAULT_DIAL_TIMEOUT_NS) + its handshake 3 s
 * for the secret connection + 3 s for the NodeInfo exchange
 * (CMT_P2P_DEFAULT_HANDSHAKE_TIMEOUT_NS, "once ... and once more", same
 * header). The wait for a record answer uses the same bound; that is this
 * module's choice (a record travels over an existing connection and has no
 * constant of its own).
 * WHILE A DIAL IS UNDER WAY NOTHING ELSE IS LOST: the client does not wait
 * for it. The holder stays at its place in the list, the cursor passes over
 * it and the request goes to the NEXT candidate at once (a connected peer);
 * the dial is looked at again each time the cursor reaches the holder, and
 * when a round starts over (with or without progress) it is connected and
 * served in its own rank. Reason: a dial takes up to 10 s and the file's
 * grace is counted in epochs; one idle request slot per unconnected holder
 * would cost more than the dial wins (plan 5.4: "Two passes of 17280
 * requests allow a round trip of at most 98 ms"), and an unreachable holder
 * must not stop the others.
 * THE TWO COUNTS OF 8 (plan 5.4, 5.7 "socket budget"). The module counts at
 * most NODUS_SEG_FETCH_MAX_DIALS = 8 connections opened FOR FETCHING; the
 * HOST (nodus_p2p_host.h budget.holder_places) holds at most 8 places and
 * frees one only after NODUS_SEG_FETCH_IDLE_MS without a request. A dial
 * that the module started and whose holder is still dialling or connected
 * counts; a ninth is not started. The two counts differ in these states, and
 * each is solved here:
 *   1. the module's count is lower than the host's (places still held for
 *      holders of an EARLIER segment; the module's states outlive
 *      bind/unbind, so those count here too; places of a module that was
 *      freed): the host answers NODUS_SEG_FETCH_DIAL_FULL.
 *   2. a place is taken but the address is right (FULL, or the module's own
 *      count at 8): the holder stays as it was (idle), NO record request is
 *      made and no round waits NODUS_STFETCH_RETRY_MS for it: it is passed
 *      over and looked at again after NODUS_SEG_FETCH_DIAL_WAIT_MS, as a
 *      place is free again once another holder has had no request for 60 s.
 *   3. a connection of the module's list that the host did not open for
 *      fetching (a pinned validator that is a holder too, or one the switch
 *      redialled): the host takes no place for it and never closes it for
 *      idleness. The module counts it only while a request went to it within
 *      NODUS_SEG_FETCH_IDLE_MS (the same rule the host applies to its
 *      places), so it cannot hold one of the 8 for ever.
 *   4. the host gave a failed dial's place back at once but the module still
 *      waits for it (up to NODUS_SEG_FETCH_DIAL_WAIT_MS, also when its
 *      holder belongs to a segment that is done): the module counts more than
 *      the host. A dial the host still tries after that time counts at the
 *      host only (state 1).
 *   5. a holder connected by a fetch dial of an earlier segment: the module
 *      sees it as connected (no dial, its place is the host's), uses it in
 *      its rank and calls `used` for it, which restarts the host's idle time.
 *   6. a connection the host closed for idleness: `connected` answers 0, the
 *      module frees its place and dials again when the holder is needed.
 * A holder that was already connected before the module looked is not
 * counted and never dialled.
 * Idle close is the HOST's: a connection opened for fetching is closed
 * after NODUS_SEG_FETCH_IDLE_MS = 60 000 ms without a request. The module
 * calls the optional `used(id, now)` row after every request it sends to a
 * peer; the host row must close an idle fetch connection itself (the
 * module has no close row) and answer `connected` false afterwards, which
 * is what makes the module free its place among the 8 and dial again when
 * the holder is next needed.
 *
 * ── THE SPLIT OF FAULTS ──────────────────────────────────────────────────
 * The PEER's fault (next peer): a refusal, an answer of another shape, a
 * piece that does not verify (also a validator set or a commit that does
 * not verify, K8a), no answer in NODUS_STFETCH_TIMEOUT_MS, a send the host
 * refuses. THIS NODE's fault (NODUS_SEG_FETCH_EV_FAULT, the caller closes
 * the build, its partial file stays and is resumed, and waits
 * NODUS_STFETCH_RETRY_MS): the build answers I/O, memory, "no hash source
 * answer" or "not the piece the build needs next".
 *
 * ── THE HASH LIST FROM ONE ANSWER (plan 5.4 "The hashes") ────────────────
 * nodus_seg_hashlist_new: the P hashes of segment k from ONE table-6 answer
 * (64 × P bytes), accepted only if their length is right and
 * dna_v2_segment_root(k, hashes) equals the PROVEN Root(k); a wrong list, a
 * list of another k (k is in the root's preimage), a short or a long list
 * is refused. The hash of height kP + 1 is not in the list: it is the first
 * hash of segment k + 1's list (itself checked against Root(k + 1)) or comes
 * from the downloader (nodus_span_fill hashes / nodus_storage_db block_hash);
 * the caller says which and the list remembers it. nodus_seg_hashlist_src
 * gives the nodus_seg_hash_src_t that nodus_seg_build_open_src takes.
 *
 * ── A FILE ALREADY ON DISK (plan 5.4 last paragraph, K29 item 10) ────────
 * nodus_seg_file_use decides from what the caller KNOWS: used without a new
 * check only if storage.db recorded that this program completed it with this
 * Root(k); any other held file (copied in, storage.db lost) is checked in
 * full; nodus_seg_open_checked does that check with the existing build: the
 * segment leaves the published state (marker first) and is opened as a
 * build, whose resume scan verifies every record, cuts at the first bad one
 * and leaves the rest to be fetched. During the check the segment does not
 * count as held. The data file of a published segment IS what the resume
 * scan reads (nodus_witness_storage_segment.c nodus_seg_build_finish: the
 * .dat.tmp is truncated to its size and renamed, never rewritten).
 *
 * DETERMINISM: node-local I/O and scheduling; nothing here is read by a root,
 * a vote or a block.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_SEG_FETCH_H
#define NODUS_SEG_FETCH_H

#include "witness/nodus_witness_storage_fetch.h"
#include "witness/nodus_witness_storage_segment.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A fetch request unanswered this long moves to the next peer.
 *  ⚠ NOT GROUNDED — one answer is at most ≈ 610 KB. (Value unchanged: it
 *  stood in nodus_witness_storage_holder.h.) */
#define NODUS_STFETCH_TIMEOUT_MS     10000
/** After a full round of peers without progress. ⚠ NOT GROUNDED. (Value
 *  unchanged.) */
#define NODUS_STFETCH_RETRY_MS       30000

/** The bound of a dial: below 3 s before it leaves + 1 s dial + 3 s
 *  secret-connection handshake + 3 s NodeInfo handshake
 *  (cmt_p2p_transport.h:168-172). */
#define NODUS_SEG_FETCH_DIAL_WAIT_MS 10000
/** Connections opened for fetching at once (plan 5.4). */
#define NODUS_SEG_FETCH_MAX_DIALS    8u
/** A fetch connection is closed by the host after this long without a
 *  request (plan 5.4). */
#define NODUS_SEG_FETCH_IDLE_MS      60000

/** A peer's ID as text: the hex of the registered node_fp[0..31] and a NUL. */
#define NODUS_SEG_FETCH_PEER_ID_CAP  65u
/** The most holders of one segment at one boundary. */
#define NODUS_SEG_FETCH_HOLDERS_CAP  16u

typedef enum {
    NODUS_SEG_FETCH_DIAL_UNDERWAY = 1,  /* a dial was started (or the holder
                                         * is held / being dialled already)  */
    NODUS_SEG_FETCH_DIAL_NO_ADDRESS,    /* no signed address is known        */
    NODUS_SEG_FETCH_DIAL_CANNOT,        /* refused (a bad address, no place
                                         * at all, another peer on that IP)  */
    NODUS_SEG_FETCH_DIAL_FULL           /* every place for fetch connections
                                         * is taken: the ADDRESS is no worse
                                         * for it — no record request, no
                                         * long wait (header, "THE TWO COUNTS
                                         * OF 8")                            */
} nodus_seg_fetch_dial_t;

/** The embedder's rows. `ctx` goes to the first five rows (required) and
 *  `opt_ctx` to the three optional ones (`dial`, `ask_record`, `used`; NULL
 *  = not there): with `dial` NULL the client is the full node's of before.
 *  The optional rows may also be attached or taken away while the client
 *  lives (nodus_seg_fetch_set_optional_rows). */
typedef struct {
    void *ctx;
    void *opt_ctx;
    /** The holders of segment k at H (prev = 0) or at H − E (prev = 1) as
     *  64-byte fingerprints, rank 0 first, into fp[0..cap); *n_out their
     *  number (0 when there are none or they cannot be told). @return 0, or
     *  -1: THE CALLER'S OWN STATE IS NOT READABLE (no tip): nothing is sent
     *  this time. */
    int  (*holders)(void *ctx, uint64_t k, int prev,
                    uint8_t (*fp)[64], size_t cap, size_t *n_out);
    /** The number of connected peers. */
    int  (*peer_count)(void *ctx);
    /** The ID of the i-th connected peer. @return 1 / 0. */
    int  (*peer_id)(void *ctx, int i, char out[NODUS_SEG_FETCH_PEER_ID_CAP]);
    /** Whether the peer with this ID is connected now. @return 1 / 0. */
    int  (*connected)(void *ctx, const char *id);
    /** Send `msg` to the connected peer on channel 0x73. @return 1 queued /
     *  0 refused. */
    int  (*send)(void *ctx, const char *id, const uint8_t *msg, size_t len);
    /** Optional: start a dial to the holder with this fingerprint at `now_ms`
     *  (a nodus_seg_fetch_dial_t). */
    int  (*dial)(void *opt_ctx, const uint8_t fp[64], int64_t now_ms);
    /** Optional: ask for this holder's signed record by name at `now_ms`
     *  (the answer, if any, only changes what the next `dial` finds).
     *  @return 1 asked / 0 could not. */
    int  (*ask_record)(void *opt_ctx, const uint8_t fp[64], int64_t now_ms);
    /** Optional: the connection to `id` was used for a request at `now_ms`
     *  (the host's idle close counts from here). */
    void (*used)(void *opt_ctx, const char *id, int64_t now_ms);
} nodus_seg_fetch_host_t;

typedef struct nodus_seg_fetch nodus_seg_fetch_t;

/** A new client. `host` is copied (its rows must outlive the client), `me`
 *  is this node's fingerprint (left out of the candidates). NULL when a
 *  required row is missing or memory is short. */
nodus_seg_fetch_t *nodus_seg_fetch_new(const nodus_seg_fetch_host_t *host,
                                       const uint8_t me[64]);
void nodus_seg_fetch_free(nodus_seg_fetch_t *f);

/** Attach (or, with all NULL, take away) the three optional rows of a client
 *  that lives already; the dial states it holds stay. The full node's
 *  holder does this when its 4004 host's adapter is there
 *  (nodus_seg_fetch_p2p.h). */
void nodus_seg_fetch_set_optional_rows(nodus_seg_fetch_t *f, void *opt_ctx,
                                       int (*dial)(void *, const uint8_t[64], int64_t),
                                       int (*ask_record)(void *, const uint8_t[64], int64_t),
                                       void (*used)(void *, const char *, int64_t));

/** Start fetching for the open build `b` (not owned; the caller keeps it
 *  until nodus_seg_fetch_unbind). Resets the round, the cursor and the
 *  outstanding request. A module that is not bound drops every answer. */
void nodus_seg_fetch_bind(nodus_seg_fetch_t *f, nodus_seg_build_t *b);
void nodus_seg_fetch_unbind(nodus_seg_fetch_t *f);

typedef enum {
    NODUS_SEG_FETCH_EV_NONE = 0,
    NODUS_SEG_FETCH_EV_COMPLETE,   /* every piece is in: the caller calls
                                    * nodus_seg_build_finish             */
    NODUS_SEG_FETCH_EV_FAULT       /* THIS node's fault: close the build
                                    * (its file stays), wait RETRY_MS   */
} nodus_seg_fetch_ev_t;

/** Time passes (the holder's tick). Times out an outstanding request, waits
 *  out a retry, sends the next request. */
nodus_seg_fetch_ev_t nodus_seg_fetch_tick(nodus_seg_fetch_t *f, int64_t now_ms);

/** A 0x73 message from `peer_id`. An undecodable message answers -1 (the
 *  caller stops the peer); anything that is not the answer to the
 *  outstanding request from that peer is dropped (0, *ev NONE). A good
 *  answer is written and the next request leaves at once. */
int nodus_seg_fetch_on_message(nodus_seg_fetch_t *f, const char *peer_id,
                               const uint8_t *msg, size_t len, int64_t now_ms,
                               nodus_seg_fetch_ev_t *ev);

/** Whether a request is outstanding (tests). */
bool nodus_seg_fetch_outstanding(const nodus_seg_fetch_t *f);
/** How many connections the module has opened for fetching and counts now
 *  (tests; at most NODUS_SEG_FETCH_MAX_DIALS). */
size_t nodus_seg_fetch_dials_open(const nodus_seg_fetch_t *f);

/* ── the hash list from one answer ───────────────────────────────────── */

typedef struct nodus_seg_hashlist nodus_seg_hashlist_t;

typedef enum {
    NODUS_HL_OK = 0,
    NODUS_HL_ARGUMENT,
    NODUS_HL_LENGTH,        /* not exactly P hashes of 64 bytes             */
    NODUS_HL_ROOT,          /* dna_v2_segment_root(k, list) != Root(k)      */
    NODUS_HL_NEXT,          /* the list of k + 1 is not the one after k     */
    NODUS_HL_NOMEM
} nodus_hl_rc_t;

/** Where the hash of height k·P + 1 came from. */
typedef enum {
    NODUS_HL_NEXT_LIST = 1,        /* the first hash of segment k+1's list   */
    NODUS_HL_NEXT_DOWNLOADER       /* nodus_span_fill / nodus_storage_db     */
} nodus_hl_next_t;

/** The list of segment k from `rows` (`len` bytes of 64 × P) against the
 *  proven `root`, with the hash `next_hash` of height k·P + 1 from
 *  `origin`. */
nodus_hl_rc_t nodus_seg_hashlist_new(uint64_t k, const uint8_t *rows, size_t len,
                                     const uint8_t root[64],
                                     const uint8_t next_hash[64],
                                     nodus_hl_next_t origin,
                                     nodus_seg_hashlist_t **out);
/** The same with the hash of k·P + 1 taken from the (already verified) list
 *  of segment k + 1: refused with NODUS_HL_NEXT when `next` is not k + 1's. */
nodus_hl_rc_t nodus_seg_hashlist_new_after(uint64_t k, const uint8_t *rows,
                                           size_t len, const uint8_t root[64],
                                           const nodus_seg_hashlist_t *next,
                                           nodus_seg_hashlist_t **out);
/** The first hash of the list (height (k-1)·P + 1) and its k. @return 0/-1. */
int nodus_seg_hashlist_first(const nodus_seg_hashlist_t *l, uint64_t *k_out,
                             uint8_t out[64]);
nodus_hl_next_t nodus_seg_hashlist_origin(const nodus_seg_hashlist_t *l);
/** The hash source for nodus_seg_build_open_src: heights (k-1)·P + 1 … k·P
 *  from the list, k·P + 1 from the next hash, any other: absent (1). `l`
 *  must outlive the build. */
nodus_seg_hash_src_t nodus_seg_hashlist_src(nodus_seg_hashlist_t *l);
void nodus_seg_hashlist_free(nodus_seg_hashlist_t *l);

/* ── a file already on disk ──────────────────────────────────────────── */

typedef enum {
    NODUS_SEG_FILE_ABSENT = 0,   /* no published file: build it (fetch)     */
    NODUS_SEG_FILE_USE,          /* held and this program completed it with
                                  * this Root(k): used with no check        */
    NODUS_SEG_FILE_CHECK         /* held, any other way: check it in full
                                  * (nodus_seg_open_checked)                 */
} nodus_seg_filestate_t;

/** The decision. `held` is nodus_seg_held's answer for the file;
 *  `recorded` says storage.db's `files` row for k exists, `recorded_root`
 *  is its root; `expected_root` is the proven Root(k) (NULL when it is not
 *  known yet: a held file is then checked). */
nodus_seg_filestate_t nodus_seg_file_use(int held, int recorded,
                                         const uint8_t recorded_root[64],
                                         const uint8_t *expected_root);

/** Open segment k of `dir` as a build whatever its state is: a held
 *  segment first leaves the published state (nodus_seg_unpublish: the
 *  marker goes first), then nodus_seg_build_open_src finds the data file
 *  and the resume scan (nodus_seg_build_resume_step, which the caller runs
 *  to its end) verifies every record and cuts at the first bad one. The
 *  segment does not count as held from the first step. @return 0 / -1. */
int nodus_seg_open_checked(const char *dir, uint64_t k,
                           const nodus_seg_hash_src_t *src,
                           nodus_seg_build_t **out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_SEG_FETCH_H */
