/**
 * @file nodus_span_fill.h
 * @brief Light storage node, package 6 — the downloader of fresh blocks: the
 *        span algorithm of plan docs/plans/approved/2026-12-23-light-storage-
 *        node.md §5.6 (steps 1 to 5) as a state machine without a socket, a
 *        thread or a clock of its own, the spool file of §6.4, the period
 *        writer that feeds the existing segment build, and the retention
 *        decision of §5.6 / §5.10 "Deletion".
 *
 * Governing: decision K25-6 (docs/plans/decisions/2026-10-16-kurultay-25-
 * summary.md: an execution-free body downloader, "download block bodies,
 * bind each one to a light-verified block ID and commit, execute nothing,
 * and keep the last 7 paydays on disk"); K25-9 (one light client: the top
 * header comes from it, never from a second verifier). References:
 * cometbft v0.38.27 light/verifier.go:210-245 (VerifyBackwards, through
 * cmt_light_verify_backwards), blocksync/pool.go:32-60 (bounded requests per
 * peer, the 15 s peer time-out), blocksync/reactor.go:558-605 (the part set
 * is rebuilt from the block and compared with the block id a commit signs).
 * Ours, without a pinned reference (plan 4.1 item 5): the descending spool.
 * Nothing here is consensus; no root, vote or block depends on it.
 *
 * ── THE BINDING ──────────────────────────────────────────────────────────
 * The reference accepts block h because the validators signed its id in the
 * commit of h + 1. Here the light client's verified header T (its commit
 * signs T's block id, hash and part-set header) binds every block below it:
 *   top block (height of T)  header hash == T.hash, and the part set rebuilt
 *                            from the block == the part-set header of T's
 *                            block id;
 *   every lower block h      cmt_light_verify_backwards(header(h), header(
 *                            h+1)) passes (same chain id, strictly earlier
 *                            time, hash == last_block_id.hash of the block
 *                            above), height == the one above - 1, and the
 *                            part set rebuilt from the block == the part-set
 *                            header the block above names.
 *   every block              passes cmt_block_from_proto, which ends in the
 *                            block's own ValidateBasic.
 * The bytes that go to disk are the block RE-MARSHALLED after decoding (what
 * cmt_block_marshal makes of it), and the part set that is compared is the
 * one of those bytes: what was verified is what was written.
 *
 * ── LIMITS (plan 5.6 item 3) ─────────────────────────────────────────────
 *   16 heights ahead of the next needed one, 4 requests in flight per peer,
 *   15 s per request (the peer is closed when it runs out), at most 64 MB of
 *   blocks that arrived early and wait for their hash. The next needed
 *   height is always asked for and always admitted: only blocks BEYOND it
 *   wait, and a block that does not fit is dropped and asked for again later
 *   (no fault of the peer). Decoding one block needs scratch of about three
 *   times its size on top of the waiting bytes (the raw bytes, the decoded
 *   payload arena, the re-marshalled bytes); the largest block is the
 *   chain's own, 22 020 096 bytes.
 *
 * ── WHAT THE MACHINE DOES NOT DO ─────────────────────────────────────────
 * No socket, thread, clock or allocation of its own timing: the caller hands
 * in the time (monotonic nanoseconds) with every call that needs it. It
 * answers a peer's 0x40 StatusRequest with height 0, base 0 and a
 * BlockRequest with "no block" (plan 5.6: the node never offers blocks); the
 * caller sends what nodus_span_take() returns.
 *
 * ── THE SPOOL ────────────────────────────────────────────────────────────
 * `<dir>/span-<low>-<high>.tmp`, one file per span: records
 *   height u64 BE ‖ length u32 BE ‖ the block's bytes [length]
 * in DESCENDING height from `high`, one after the other, no gap. A span
 * covers the heights low + 1 … high, so `low` is the highest height that was
 * already complete when it started. After a restart nodus_span_open() on the
 * same (low, high) re-checks the file from its top block against the top
 * header the caller supplies, cutting the file at the first record that is
 * torn or does not verify; a caller that no longer has the top header
 * (the light store pruned it) calls nodus_span_discard() instead. A span
 * file is kept until the segment file that needs its blocks, and the block
 * after it, is complete (nodus_span_gc).
 *
 * ── THE PERIOD WRITER ────────────────────────────────────────────────────
 * Segment k covers the heights (k-1)·P + 1 … k·P; its build wants, for each
 * height h, the header of block h + 1 and the parts of block h, and at k·P
 * the validator set of k·P and the commit that block k·P + 1 carries as its
 * last_commit (nodus_witness_storage_segment.h). The writer reads the blocks
 * (k-1)·P + 1 … k·P + 1 from the spool, so block k·P + 1 — the lowest block
 * of the next span — must be there: the TOP block of a span can never go
 * into a file before the next span has brought the block above it.
 * The validator set of k·P is the caller's input (the writer says
 * NODUS_SPANW_NEED_VALSET): from the light store when it holds height k·P,
 * otherwise from one `dnac_light_block` request for k·P; either way the
 * build accepts it only when its hash equals validators_hash in header(k·P),
 * which the span already proved (plan 5.6 item 5). A wrong set is refused
 * (nodus_spanw_put_valset) and the caller asks another source.
 *
 * ── WHAT PACKAGE 7 HAS TO CALL, IN THIS ORDER ────────────────────────────
 *  1. Start:    nodus_sdb_open(storage.db). DAMAGED: nodus_sdb_delete and
 *               open again (every file on disk is then checked before use);
 *               OTHER_CHAIN / SCHEMA: refuse the role.
 *  2. Spool:    nodus_spool_open(dir) is only a LIST of the files (and a
 *               snapshot of their framing): read it with nodus_spool_files,
 *               then nodus_spool_close it. For every file listed, look up the
 *               light block at `high`. Found: nodus_span_top_from_signed and
 *               nodus_span_open (the resume check, which re-verifies the file
 *               and may CUT it; finish it like a new span, then
 *               nodus_span_free). Not found: nodus_span_discard(dir, low,
 *               high). Only AFTER all of these: nodus_spool_open again for
 *               nodus_spool_complete_to / nodus_spool_have / the writer.
 *               An index is stale after nodus_span_open (it creates or cuts a
 *               file), after a span accepted a block (it appends), after
 *               nodus_span_discard and nodus_span_gc: close it and open it
 *               again; never keep one across them. Old files: nodus_span_gc
 *               after each published segment.
 *  3. A span:   each refresh gives a verified header T = h + 1 and its
 *               commit. Do NOT open a span per header: a period needs its
 *               blocks only when its segment is published (k·P + 2E), so one
 *               span per E blocks is enough and keeps the file count at a few
 *               dozen. low = nodus_spool_complete_to(sp, kP of the newest
 *               published segment k); at a first start that is kP, and the
 *               span kP + 1 … T is at most P + 2E = NODUS_SPAN_MAX_BLOCKS
 *               long. Finish an incomplete span file before opening a newer
 *               one (nodus_span_open refuses a range that overlaps another
 *               file).
 *  4. Peers:    for every connected peer that is eligible on 4004 (plan 5.7):
 *               nodus_span_peer_add; nodus_span_peer_gone when it leaves.
 *               Feed every 0x40 message with nodus_span_on_message; call
 *               nodus_span_poll at least once a second; send, close and log
 *               what nodus_span_take returns, until it answers 0.
 *  5. Complete: NODUS_SPAN_EV_COMPLETE (nodus_span_state == COMPLETE; the
 *               file is already fsynced). In ONE storage.db transaction
 *               (nodus_sdb_begin … commit): nodus_sdb_put_hashes(first,
 *               nodus_span_hashes). Then free the span.
 *  6. Periods:  for each period k whose blocks (k-1)·P + 1 … k·P + 1 are all
 *               in the spool and whose segment file is not held:
 *               nodus_spanw_open, nodus_spanw_step until READY (answer
 *               NEED_VALSET with nodus_spanw_put_valset), nodus_spanw_finish
 *               (gives Root(k)), then nodus_sdb_put_file(k, Root(k)) — after
 *               comparing Root(k) with the published root once the chain
 *               has published segment k. Then nodus_span_gc(dir, k·P + 1)
 *               and nodus_sdb_prune_hashes_below at most to the first height
 *               of the oldest period not yet complete.
 *  7. Retention: nodus_retain_next_delete (below) after every refresh that
 *               verified completely; delete with nodus_seg_delete; call it
 *               again (the caller compares the latest trusted height before
 *               each file). nodus_retain_count gives the "3 of 7" of `status`.
 *  A write error stops the span (NODUS_SPAN_EV_STOPPED_IO): the complete
 *  files stay, the caller says so and retries later.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_SPAN_FILL_H
#define NODUS_SPAN_FILL_H

#include "dnac/cmt_light_verifier.h"               /* cmt_signed_header_t  */
#include "dnac/dnac.h"                             /* DNAC_EPOCH_LENGTH    */
#include "dnac/ledger_roots_v2.h"                  /* DNA_V2_SEGMENT_BLOCKS */
#include "witness/nodus_witness_storage_segment.h" /* the build, hash src  */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── the numbers of plan 5.6 ─────────────────────────────────────────── */

/** Heights asked for ahead of the next needed one (the window is 16 wide:
 *  the next needed height and the 15 below it). */
#define NODUS_SPAN_AHEAD            16u
/** Requests in flight to one peer. */
#define NODUS_SPAN_PER_PEER         4u
/** A request that is not answered in this time closes its peer. */
#define NODUS_SPAN_TIMEOUT_NS       (15 * 1000000000LL)
/** Bytes of blocks that arrived early and wait in memory. */
#define NODUS_SPAN_WAIT_BYTES       (64u * 1024u * 1024u)
/** The chain's default maximum block size (cmt_params.c:102). A block
 *  response whose block is larger is refused. */
#define NODUS_SPAN_MAX_BLOCK_BYTES  22020096u
/** Evidence items one block may carry on this node (the executor's own
 *  default, nodus_witness_cmt_node.c:60). */
#define NODUS_SPAN_MAX_EVIDENCE     8u
/** The longest span: published segment k ends at k·P and is published at
 *  k·P + 2E, so the newest header T is at most P + 2E above it. 18720 in
 *  production, 390 at epoch length 15. */
#define NODUS_SPAN_MAX_BLOCKS       ((uint64_t)DNA_V2_SEGMENT_BLOCKS + \
                                     2u * (uint64_t)DNAC_EPOCH_LENGTH)
/** The days a node keeps on disk whatever the assignment says (K25-6). */
#define NODUS_SPAN_RETAIN_PERIODS   7u
/** The most peers the machine tracks at once. */
#define NODUS_SPAN_MAX_PEERS        1024u

/* ── the top block ───────────────────────────────────────────────────── */

/** What the light client's verified header T says about its block: the
 *  height, the hash of the header, and the part-set header of the block id
 *  T's commit signs. */
typedef struct {
    uint64_t height;
    uint8_t  hash[64];
    uint32_t parts_total;
    uint8_t  parts_hash[64];
} nodus_span_top_t;

/** From a signed header the light client verified. Refused (-1) when the
 *  commit does not belong to the header (height, or block id hash != the
 *  header's hash), a hash or part-set hash is not 64 bytes, or the part
 *  count is 0 or above CMT_PART_SET_MAX_PARTS. @return 0 / -1. */
int nodus_span_top_from_signed(const cmt_signed_header_t *sh,
                               nodus_span_top_t *out);

/* ── the span ────────────────────────────────────────────────────────── */

/** Every field 0 = the plan's number. Tests lower them. */
typedef struct {
    uint64_t wait_bytes;        /* NODUS_SPAN_WAIT_BYTES        */
    uint64_t max_block_bytes;   /* NODUS_SPAN_MAX_BLOCK_BYTES   */
    size_t   max_evidence;      /* NODUS_SPAN_MAX_EVIDENCE      */
} nodus_span_cfg_t;

typedef struct nodus_span nodus_span_t;

typedef enum {
    NODUS_SPAN_OK = 0,
    NODUS_SPAN_ERR_ARGUMENT,  /* NULL, low >= high, a span longer than
                               * NODUS_SPAN_MAX_BLOCKS, a path too long     */
    NODUS_SPAN_ERR_OVERLAP,   /* another span file covers some of these
                               * heights                                    */
    NODUS_SPAN_ERR_NOMEM,
    NODUS_SPAN_ERR_IO         /* the file could not be opened, read or cut  */
} nodus_span_rc_t;

/**
 * Start (or, over an existing `span-<low>-<high>.tmp`, resume) the span of
 * the heights low + 1 … top->height. `low_hash`, when not NULL, is the
 * trusted hash of height `low`; the lowest block must name it as its
 * last_block_id. A resumed file is re-checked from the top: every record is
 * verified as when it arrived, and the file is cut at the first one that is
 * torn, out of order or fails. A file that is already complete answers
 * state COMPLETE at once. *out is heap (nodus_span_free).
 */
nodus_span_rc_t nodus_span_open(const nodus_span_cfg_t *cfg, const char *dir,
                                const nodus_span_top_t *top, uint64_t low,
                                const uint8_t low_hash[64],
                                nodus_span_t **out);
/** Close; the file stays and is resumable. NULL-safe. */
void nodus_span_free(nodus_span_t *s);

typedef enum {
    NODUS_SPAN_ACTIVE = 0,
    NODUS_SPAN_COMPLETE,      /* every block low + 1 … top is in the spool */
    NODUS_SPAN_STOPPED,       /* a write error: nothing more is asked for  */
    NODUS_SPAN_REPLAYING      /* nodus_span_open_begin: the file is being
                               * re-checked, nodus_span_open_step to go on;
                               * peers, messages and poll do nothing yet   */
} nodus_span_state_t;
nodus_span_state_t nodus_span_state(const nodus_span_t *s);

/**
 * The same as nodus_span_open, in pieces. nodus_span_open re-checks an
 * EXISTING file in one synchronous call: every record is read, decoded and
 * hashed (a first-start span is up to NODUS_SPAN_MAX_BLOCKS blocks, about
 * 0.8 GB at today's block sizes), which a thread that also answers probes
 * with a 10 s limit cannot afford while it is running (a restart after a
 * write error, a span that was closed and opens again). _begin does what is
 * cheap (the checks, the overlap test, opening the file, its framing index)
 * and answers state REPLAYING when the file has records to re-check, ACTIVE
 * (nothing to re-check) or COMPLETE. _step re-checks records in the order
 * of the file until it has done `max_blocks` of them or at least `max_bytes`
 * bytes of them (whichever comes first, after at least one record), then
 * returns; *done is 1 when the re-check has ended and the state is ACTIVE or
 * COMPLETE. A step is exactly the loop of nodus_span_open cut into slices:
 * the file ends up cut at the same record, the cursor and the hashes are the
 * same. @return NODUS_SPAN_OK, or NODUS_SPAN_ERR_IO (a read, the cut or
 * the final fsync failed: the caller frees the span; the file keeps what it
 * had, as with nodus_span_open). */
nodus_span_rc_t nodus_span_open_begin(const nodus_span_cfg_t *cfg,
                                      const char *dir,
                                      const nodus_span_top_t *top, uint64_t low,
                                      const uint8_t low_hash[64],
                                      nodus_span_t **out);
nodus_span_rc_t nodus_span_open_step(nodus_span_t *s, uint32_t max_blocks,
                                     uint64_t max_bytes, int *done);

/** A peer the caller is connected to. The machine asks it for its status
 *  first; it is asked for blocks only when its status covers the height. */
int nodus_span_peer_add(nodus_span_t *s, uint32_t peer, int64_t now_ns);
/** The caller lost the connection. Its requests are asked again. */
void nodus_span_peer_gone(nodus_span_t *s, uint32_t peer);

/** One whole 0x40 message from `peer`. Anything that follows (a request to
 *  send, a peer to close, an event) is read with nodus_span_take. A message
 *  longer than the largest valid one (the block limit + 5, plan section 8:
 *  22 020 101 bytes) closes its peer (TOO_BIG) before anything is decoded.
 *  A failure of THIS machine while decoding (memory) closes nobody: the
 *  peer's open requests go back to "not asked" and are asked again. */
void nodus_span_on_message(nodus_span_t *s, uint32_t peer, const uint8_t *msg,
                           size_t len, int64_t now_ns);

/** Time passes: requests that ran out are answered by closing their peer,
 *  free window places are asked for. Call at least once a second. */
void nodus_span_poll(nodus_span_t *s, int64_t now_ns);

typedef enum {
    NODUS_SPAN_OUT_SEND = 1,  /* send msg[0..msg_len) to `peer` on 0x40     */
    NODUS_SPAN_OUT_CLOSE,     /* close the connection to `peer` (`code`)    */
    NODUS_SPAN_OUT_EVENT      /* something the caller reports (`code`)      */
} nodus_span_out_kind_t;

typedef enum {                 /* NODUS_SPAN_OUT_CLOSE: why                 */
    NODUS_SPAN_CLOSE_TIMEOUT = 1,   /* a request ran 15 s without an answer */
    NODUS_SPAN_CLOSE_MALFORMED,     /* the message does not decode          */
    NODUS_SPAN_CLOSE_UNSOLICITED,   /* a block nobody asked this peer for   */
    NODUS_SPAN_CLOSE_TOO_BIG,       /* a block above the size limit         */
    NODUS_SPAN_CLOSE_BAD_BLOCK      /* a block that fails the checks;
                                     * `detail` says which                  */
} nodus_span_close_t;

typedef enum {                 /* NODUS_SPAN_OUT_EVENT                      */
    NODUS_SPAN_EV_COMPLETE = 1,     /* the span is complete                 */
    NODUS_SPAN_EV_STOPPED_IO,       /* a write error stopped the span       */
    NODUS_SPAN_EV_NO_PEER           /* the next height has no peer to ask   */
} nodus_span_event_t;

typedef enum {                 /* why a block failed (`detail`)             */
    NODUS_SPAN_V_OK = 0,
    NODUS_SPAN_V_DECODE,       /* not a block, or its ValidateBasic refused */
    NODUS_SPAN_V_HEIGHT,       /* not the height that was asked for         */
    NODUS_SPAN_V_TOP_HASH,     /* the top block does not hash to T          */
    NODUS_SPAN_V_CHAIN,        /* cmt_light_verify_backwards refused, or the
                                * hash does not match the block above       */
    NODUS_SPAN_V_PARTS,        /* the part set is not the one signed        */
    NODUS_SPAN_V_LOW,          /* the lowest block does not name low_hash   */
    NODUS_SPAN_V_SIZE,         /* the re-marshalled block is over the limit */
    NODUS_SPAN_V_FAULT         /* allocation or hash backend on THIS machine:
                                * no peer is closed for it, no file is cut  */
} nodus_span_v_t;

typedef struct {
    nodus_span_out_kind_t kind;
    uint32_t peer;             /* SEND, CLOSE                               */
    int      code;             /* CLOSE: nodus_span_close_t; EVENT: event   */
    int      detail;           /* CLOSE BAD_BLOCK: nodus_span_v_t           */
    uint64_t height;           /* the height concerned, 0 when none         */
    uint8_t  msg[24];          /* SEND                                      */
    size_t   msg_len;
    int      answer;           /* SEND: 1 = an answer to the peer's own
                                * question (our status, "no block"), which
                                * the machine drops beyond
                                * NODUS_SPAN_ANSWER_QUEUE_MAX undrained ones;
                                * requests, closes, events: 0, never dropped */
} nodus_span_out_t;

/** The most answers to a peer's questions that may wait undrained in the
 *  output queue. A peer that asks without end cannot grow the queue. */
#define NODUS_SPAN_ANSWER_QUEUE_MAX  64u

/** The next output, oldest first. @return 1 (*o filled) / 0 none. */
int nodus_span_take(nodus_span_t *s, nodus_span_out_t *o);

typedef struct {
    uint64_t next_height;      /* the next height that must be accepted;
                                * low when complete                         */
    uint64_t accepted;         /* blocks accepted (and written) so far      */
    uint64_t waiting_bytes;    /* early blocks held in memory now           */
    uint64_t waiting_peak;     /* the most that was ever held               */
    uint64_t dropped_for_memory; /* early blocks that did not fit           */
    uint32_t in_flight;        /* requests sent, not answered               */
    uint32_t peers;
    nodus_span_v_t last_refusal; /* the last block that failed              */
} nodus_span_stats_t;
void nodus_span_stats(const nodus_span_t *s, nodus_span_stats_t *out);

/** The block hashes the span proved: first = low, hashes[i] is the hash of
 *  height low + i, up to top->height. Valid only when the state is
 *  COMPLETE; NULL before. *n is the count. */
const uint8_t (*nodus_span_hashes(const nodus_span_t *s, uint64_t *first,
                                  size_t *n))[64];

/** fsync the spool file. @return 0 / -1. */
int nodus_span_sync(nodus_span_t *s);

/** Delete the span file of (low, high). Absent is not an error. */
int nodus_span_discard(const char *dir, uint64_t low, uint64_t high);
/** Delete every span file whose `high` is below `first_needed`: nothing
 *  that is still needed lies below it. @return files deleted, or -1. */
int nodus_span_gc(const char *dir, uint64_t first_needed);

/* ── the spool as a whole ────────────────────────────────────────────── */

typedef struct nodus_spool nodus_spool_t;

typedef struct {
    uint64_t low;              /* from the name                              */
    uint64_t high;             /* from the name                              */
    uint64_t lowest;           /* lowest height with a whole record, or
                                * high + 1 when there is none               */
    uint64_t bytes;            /* file size                                  */
} nodus_span_info_t;

/** Index every `span-<low>-<high>.tmp` of `dir` (only the framing is read:
 *  records must descend by one from `high`; a torn tail is ignored, not
 *  cut; at most high - low records are taken, any more is a torn tail). A
 *  file that cannot be read now is left out with a warning and stays
 *  on disk (nodus_span_open refuses its heights as OVERLAP, so nothing is
 *  fetched twice beside it). Sorted by `high` ascending. A directory listing
 *  that fails in the middle is an error (-1), not a shorter list.
 *  THE INDEX IS A SNAPSHOT: it does not follow the files. It is stale after
 *  nodus_span_open (creates or cuts a file, even when it fails), after any
 *  span accepted a block, and after nodus_span_discard / nodus_span_gc.
 *  Close it and open a new one; the writer and complete_to answer from the
 *  snapshot only. @return 0 / -1. */
int nodus_spool_open(const char *dir, nodus_spool_t **out);
void nodus_spool_close(nodus_spool_t *sp);
size_t nodus_spool_files(const nodus_spool_t *sp, nodus_span_info_t *out,
                         size_t cap);
/** 1 when a whole record for height h is in the spool. */
int nodus_spool_have(const nodus_spool_t *sp, uint64_t h);
/** The highest height g >= from such that every height from + 1 … g is in
 *  the spool (= from when from + 1 is missing). */
uint64_t nodus_spool_complete_to(const nodus_spool_t *sp, uint64_t from);
/** The block of height h (heap, free it). @return 0 / 1 absent / -1. */
int nodus_spool_get(const nodus_spool_t *sp, uint64_t h, uint8_t **bytes,
                    size_t *len);

/* ── the period writer ───────────────────────────────────────────────── */

typedef struct nodus_spanw nodus_spanw_t;

typedef enum {
    NODUS_SPANW_OPEN_OK = 0,
    NODUS_SPANW_OPEN_HELD,       /* the segment file is already complete   */
    NODUS_SPANW_OPEN_NOT_READY,  /* a block of (k-1)·P + 1 … k·P + 1 is
                                  * missing from the spool                 */
    NODUS_SPANW_OPEN_FAULT       /* I/O, memory, bad argument              */
} nodus_spanw_open_t;

/** Open the build of segment k in `seg_dir`, blocks from `sp` (which must
 *  outlive the writer), trusted hashes from `hs` (nodus_sdb_hash_src). */
nodus_spanw_open_t nodus_spanw_open(const nodus_spool_t *sp,
                                    const char *seg_dir, uint64_t k,
                                    const nodus_seg_hash_src_t *hs,
                                    nodus_spanw_t **out);
void nodus_spanw_free(nodus_spanw_t *w);      /* the .dat.tmp stays        */
void nodus_spanw_discard(nodus_spanw_t *w);   /* and its temporaries go    */

typedef enum {
    NODUS_SPANW_MORE = 0,        /* call again                             */
    NODUS_SPANW_NEED_VALSET,     /* give validators(k·P): put_valset       */
    NODUS_SPANW_READY,           /* call nodus_spanw_finish                */
    NODUS_SPANW_REFUSED,         /* the build refused a piece: *why        */
    NODUS_SPANW_FAULT            /* I/O or memory                          */
} nodus_spanw_status_t;

/** Up to `max_heights` pieces of work (a header, a part, the commit; a
 *  height with one part is two pieces; the resume scan counts heights). On
 *  REFUSED the spool or a stored hash is wrong at *at_height:
 *  the caller discards the blocks of that height and fetches them again
 *  (or rebuilds storage.db). `why` and `at_height` may be NULL. */
nodus_spanw_status_t nodus_spanw_step(nodus_spanw_t *w, uint32_t max_heights,
                                      nodus_seg_v_t *why,
                                      uint64_t *at_height);

/** validators(k·P) as a ValidatorSet proto. OK: accepted (the writer then
 *  adds the commit itself on the next step). Anything else: refused, the
 *  caller asks another source. */
nodus_seg_v_t nodus_spanw_put_valset(nodus_spanw_t *w, const uint8_t *vs,
                                     size_t len);

/** Publish the complete build, give Root(k) (SHA3-512 over k, the count and
 *  the P hashes of the period: dna_v2_segment_root) and free the writer.
 *  @return 0 / -1 (not complete, I/O — the writer stays open). */
int nodus_spanw_finish(nodus_spanw_t *w, uint8_t root[64]);

/* ── retention (plan 5.6 "Retention", 5.10 "Deletion") ───────────────── */

typedef struct {
    /* the caller's conditions of 5.10 "Deletion" */
    int             refresh_verified;  /* a refresh verified completely in
                                        * THIS run                          */
    int             height_unchanged;  /* the latest trusted height is still
                                        * the one of that refresh (compared
                                        * again before each file)           */
    int             assigned;          /* nodus_sa_ctx_t.assigned: set(H)
                                        * exists, `hold` is an assignment   */
    int             own_in_set;        /* the node's own row is in the
                                        * verified set(H)                   */
    uint32_t        own_fail_streak;   /* ... and this is its fail_streak   */
    uint32_t        own_fail_limit;    /* the limit of the storage rule at the
                                        * boundary of set(H) (nodus_sa_ctx_t.
                                        * rule_h.fail_limit: the value of chain
                                        * setting 28, or 3 under the old rule).
                                        * HANDED IN BY THE CALLER, never
                                        * compiled in: a counter at or above it
                                        * means the node is skipped and keeps
                                        * its files. 3..72, else BAD_INPUT
                                        * (delete nothing)                  */
    uint64_t        newest_published;  /* highest published segment, 0 none */
    const uint64_t *hold;              /* the hold list, ascending          */
    size_t          n_hold;
    const uint64_t *on_disk;           /* the COMPLETE period files, ascending */
    size_t          n_disk;
    const uint64_t *busy;              /* files being read or built: never
                                        * chosen                            */
    size_t          n_busy;
} nodus_retain_in_t;

typedef enum {
    NODUS_RETAIN_DELETE = 0,           /* *k_out may be deleted now         */
    NODUS_RETAIN_NOTHING,              /* nothing is deletable              */
    NODUS_RETAIN_NOT_VERIFIED,         /* no complete refresh in this run   */
    NODUS_RETAIN_HEIGHT_MOVED,         /* the latest trusted height moved   */
    NODUS_RETAIN_NO_ASSIGNMENT,        /* set(H) missing: delete nothing    */
    NODUS_RETAIN_NOT_IN_SET,           /* own row not in the verified set(H) */
    NODUS_RETAIN_SKIPPED,              /* fail_streak >= own_fail_limit: keeps
                                        * its files                          */
    NODUS_RETAIN_BAD_INPUT
} nodus_retain_why_t;

/* The fail streak at which a node is skipped at placement is NOT a constant
 * here any more (plan 5.10; storage-offline plan §4 "Windows program,
 * deleting"): it is the limit of the storage rule at the boundary, chain
 * setting 28, handed in as nodus_retain_in_t.own_fail_limit. A wrong value
 * would make a node that still holds its place delete files (limit too low
 * for its counter) or a node that has lost its place never delete (limit too
 * high), so both sides are tested (test_span_fill). */

/** A pure decision. The smallest k that may go: it is published (<=
 *  newest_published, never a number above it), is not in the hold list, is
 *  not among the NODUS_SPAN_RETAIN_PERIODS newest complete files on disk,
 *  and is not busy; and only while all the caller's conditions hold.
 *  @return the reason; NODUS_RETAIN_DELETE gives *k_out. */
nodus_retain_why_t nodus_retain_next_delete(const nodus_retain_in_t *in,
                                            uint64_t *k_out);

/** The count `status` shows ("3 of 7"): how many of the periods
 *  top - 6 … top are among `on_disk` (ascending), where top is the highest
 *  of `newest_published` and the highest file on disk. *of is
 *  NODUS_SPAN_RETAIN_PERIODS. */
size_t nodus_retain_count(const uint64_t *on_disk, size_t n_disk,
                          uint64_t newest_published, size_t *of);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_SPAN_FILL_H */
