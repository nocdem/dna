/**
 * @file nodus_light_storage_files.h
 * @brief Light storage node, package 7, second step, part 2a: getting the
 *        ASSIGNED FILES (plan docs/plans/approved/2026-12-23-light-storage-node.md
 *        5.4, 5.10 "Deletion", 6.1 table 6, 6.4, T7, T8, T13) as a module of
 *        its own, owned by the host object (nodus_light_storage_host.c) and
 *        polled once per pass of the HOST THREAD.
 *
 * ── WHAT IT DOES ─────────────────────────────────────────────────────────
 *  For every k of the hold list of the current context whose file this
 *  program has not completed: the hash list of k (4001 table 6, over the hub:
 *  nls_hl_*, served by the chain thread, compared with the proven Root(k)
 *  there and again here by nodus_seg_hashlist_new), the segment build over that
 *  list, the pieces over 0x73 from the holders (the fetch client of package 5
 *  and its adapter nodus_seg_fetch_p2p), and at the end nodus_seg_build_finish,
 *  the comparison of the root with the CURRENT context's proven Root(k), and
 *  nodus_sdb_put_file. Until that row is written nothing of the file is served
 *  (the host's file_trusted).
 *
 * ── WHICH k, AND IN WHAT ORDER ───────────────────────────────────────────
 *  nodus_seg_file_use decides per k: USE (storage.db says this program
 *  completed it with this Root(k)): nothing to do. ABSENT: fetch. CHECK (a file
 *  that was copied in, or the database was lost): nodus_seg_open_checked and
 *  the resume scan in steps; what verifies stays, the rest is fetched.
 *  ORDER: every CHECK first, then the absent ones ascending. Why: a check
 *  needs no peer and turns a file that is already on the disk into one that is
 *  served; the plan's grace counts assignments, not files, so the order loses a
 *  node in grace nothing; ascending, because the hash of height k*P + 1 of the
 *  newest published segment comes from the fresh-block module (storage.db
 *  block_hash), which has had the longest time for it when that segment comes
 *  last. A k that has no next hash yet is put back (1 s), the others go on.
 *  A k that the fresh-block module claims (`claimed`) is not fetched; a build
 *  of ours that becomes claimed is closed at once (the spool file is theirs).
 *  The same question is asked once more when a k is taken up, because the list
 *  is older than the disk: USE by then is finished with no work; a file planned
 *  as ABSENT that is there and not recorded becomes a CHECK and waits once
 *  (1 s), because the fresh-block module records its own file in the next pass.
 *
 * ── THE HASH OF HEIGHT k*P + 1 (NODUS_HL_NEXT_*) ─────────────────────────
 *  The build needs it; the list of k does not carry it.
 *   1. storage.db block_hash (the downloader's rows, window of 7 periods):
 *      NODUS_HL_NEXT_DOWNLOADER. Needed for the NEWEST published segment, whose
 *      successor has no published list; it appears once the fresh-block module
 *      has the first block of the next period.
 *   2. otherwise, when segment k + 1 is published: the list of k + 1 is
 *      requested over the hub (the chain thread serves it because k is in the
 *      hold list), checked against Root(k + 1) here, and its first hash is the
 *      hash: NODUS_HL_NEXT_LIST. (The list of k + 1 is not kept: the build of
 *      k + 1, when it comes, requests it again.)
 *   3. neither: k waits (the answer of 1 later).
 *
 * ── ONE BUILD AT A TIME, STEPS ───────────────────────────────────────────
 *  One build open at once: the fetch client keeps ONE request in flight in all,
 *  and one segment is up to 1.1 GB: a second build would only split the same
 *  holders' answers and double the half-written files. Each call of
 *  nlsf_poll does ONE step. The longest are the following; their times are
 *  ESTIMATES from what each does, NOT MEASURED (the report names them as
 *  such): nodus_seg_build_finish (data and index fsync and two renames: a disk
 *  sync, tens of milliseconds expected) and the resume scan of
 *  NLSF_SCAN_HEIGHTS = 32 heights (the full node's number; each record is one
 *  header and its parts verified, a few milliseconds for 32 blocks of the size
 *  the chain makes today; it grows with the block size, up to the 22 MB
 *  maximum block, where one step would take seconds); then
 *  nodus_seg_hashlist_new (one SHA3-512 over 1.1 MB plus its copy: some
 *  milliseconds) and the planning of NLSF_PLAN_STEP = 8 files of the hold list
 *  (one marker and index read each, about 200 KB of SHA3-512 each). A piece is
 *  handled in the message callback: one part verified (at most 64 KB) and
 *  written.
 *
 * ── 0x73 IN BOTH DIRECTIONS ──────────────────────────────────────────────
 *  The host feeds every ANSWER (kind 0x01) to nlsf_on_message and keeps serving
 *  the requests of others itself. The send queue of 0x73 holds one message
 *  that is allowed to wait (can_send) plus a second place (the descriptor says
 *  2) that only the `send` row here uses: this node's answer to a holder never
 *  costs its own request a rotation (nodus_seg_fetch.c rotates and, with one
 *  holder, waits NODUS_STFETCH_RETRY_MS = 30 s when `send` answers false).
 *  The host answers a peer only while that peer has no answer waiting
 *  (can_send), so a peer still has at most one answer in flight.
 *
 * ── STOPPING IN ORDER ────────────────────────────────────────────────────
 *  `build` going to 0, k leaving the hold list, a changed Root(k), a claim, a
 *  write error, nlsf_free: the fetch client is unbound, the open build is closed
 *  (its file stays and is resumed), the hash-list requests are cancelled. The
 *  adapter is detached from the client and freed BEFORE the host it borrows
 *  (nlsf_free is called before nodus_p2p_host_free).
 *
 * ── A WRITE ERROR ────────────────────────────────────────────────────────
 *  Any fault of THIS node (a write, a rename, a database row, a hash source
 *  read) closes the build, sets nlsf_write_error() and stops all building; the
 *  host reads it into its disk_error. A complete file keeps being served. The
 *  host clears it with nlsf_clear_error when a new context comes or
 *  NLSH_DISK_RETRY_NS after it was set, whichever is first (the next try).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_LIGHT_STORAGE_FILES_H
#define NODUS_LIGHT_STORAGE_FILES_H

#include "nodus_light_storage.h"

#include "net/nodus_p2p_host.h"
#include "net/nodus_p2p_reach.h"
#include "storage/nodus_seg_fetch.h"
#include "storage/nodus_seg_fetch_p2p.h"
#include "storage/nodus_storage_db.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** CHOSEN: heights of one step of the resume scan (the full node's
 *  NODUS_STHOLD_SCAN_HEIGHTS). */
#define NLSF_SCAN_HEIGHTS   32u
/** CHOSEN: files of the hold list looked at (one marker and index read each) in
 *  one pass while the list of work is made. */
#define NLSF_PLAN_STEP      8u
/** CHOSEN: a k that cannot start yet (no next hash, or a file that is there and
 *  not recorded yet) is looked at again after this long; the others go on
 *  meanwhile. */
#define NLSF_DEFER_NS       (1000000000LL)
/** CHOSEN: a hash list that failed (every node wrong or silent) is asked for
 *  again after this long, starting at the next node. */
#define NLSF_LIST_RETRY_NS  (10LL * 1000000000LL)
/** Files that did not verify against their proven root and are not asked for
 *  again until the root of that k changes. */
#define NLSF_REJECT_MAX     16u

typedef struct nlsf nlsf_t;

typedef struct {
    nodus_p2p_host_t *host;       /* borrowed; outlives the object              */
    nls_t            *hub;        /* borrowed                                   */
    const char       *seg_dir;    /* copied                                     */
    uint8_t           me[64];
    /** storage.db: ONE handle under ONE mutex (nodus_light_storage_host.h
     *  nlsh_db_*). `db` NULL: nothing is trusted, so nothing is built. */
    nodus_sdb_t      *db;
    void            (*db_lock)(void *ctx);
    void            (*db_unlock)(void *ctx);
    void             *db_ctx;
    /** A connected peer that is a verified validator or pin: asked for the
     *  record of a holder (the adapter's `is_asked`). */
    bool            (*is_asked)(void *ctx, const char *peer_id);
    void             *is_asked_ctx;
    /** The fresh-block module builds, or can build, segment k from its spool
     *  (NULL = never). */
    bool            (*claimed)(void *ctx, uint64_t k);
    void             *claimed_ctx;
} nlsf_cfg_t;

/** NULL on a missing row or memory. */
nlsf_t *nlsf_new(const nlsf_cfg_t *cfg);
/** Unbinds, closes the build, detaches the adapter and frees everything. */
void nlsf_free(nlsf_t *f);

/** The host thread's context of this pass (borrowed; the host calls this the
 *  moment it takes a new one, before it releases the old). Closes the open
 *  build when its k left the hold list, is no longer published or its proven
 *  root changed. NULL = none. */
void nlsf_set_context(nlsf_t *f, const nls_ctx_t *c);

/** One step. `build` is the table's cap (0: the open build is closed, nothing
 *  starts). The context is the one given to nlsf_set_context. */
void nlsf_poll(nlsf_t *f, int build, int64_t now_ns);

/** An ANSWER of 0x73 from `peer_id`. @return 0, or -1 when it cannot be
 *  decoded (the host stops the peer). */
int nlsf_on_message(nlsf_t *f, const char *peer_id, const uint8_t *msg,
                    size_t len, int64_t now_ns);

/** An event of nodus_p2p_reach_next_event (the adapter takes the RECORD ones). */
void nlsf_on_event(nlsf_t *f, const nodus_p2p_reach_event_t *ev, int64_t now_ns);

/** The k whose build is open (0 = none): `busy` for the deletion loop. */
uint64_t nlsf_open_k(const nlsf_t *f);
/** Close the open build now (its file stays and is resumed). */
void nlsf_close_build(nlsf_t *f);

/** A fault of this node stopped building (see the header). */
int nlsf_write_error(const nlsf_t *f);
void nlsf_clear_error(nlsf_t *f);

/** Counts a test reads. `files_done` rises with every file recorded in
 *  storage.db: the host recounts "3 of 7" when it changes. */
typedef struct {
    uint64_t requests_sent;      /* 0x73 requests that left                    */
    uint64_t requests_refused;   /* the send row said no (queue full)          */
    uint64_t builds_opened, checks_opened;
    uint64_t files_done;         /* completed, root equal, row written         */
    uint64_t files_rejected;     /* complete but root != the proven one        */
    uint64_t lists_requested, lists_bad;
    uint64_t write_errors;
    uint64_t closed_early;       /* builds closed before they finished         */
    uint64_t dials;              /* holder dials the host accepted (adapter)   */
    uint64_t open_k;             /* 0 = none                                   */
    int      state;
} nlsf_stats_t;
void nlsf_stats(const nlsf_t *f, nlsf_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_LIGHT_STORAGE_FILES_H */
