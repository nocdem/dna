/**
 * @file shared/dnac/cmt_ss_chunks.h
 * @brief cometbft @v0.38.27 `statesync/chunks.go` ported to C — the chunk
 *        queue of one snapshot restore: chunks are written to a private
 *        temporary directory as they arrive (never held in memory: a
 *        snapshot is up to 4 096 chunks of 8 MiB), handed out for fetching
 *        (`Allocate`), returned in index order for applying (`Next`), and
 *        can be discarded for refetching or retried.
 *
 * Governing plan: docs/plans/approved/2026-12-10-statesync.md §2.2 A3,
 * §5.2.
 *
 * ── GOROUTINES → A TICK ────────────────────────────────────────────────
 * The reference's `Next()` BLOCKS until the next chunk arrives (up to
 * `chunkTimeout`, chunks.go:226-260, :246) and `WaitFor` hands out a channel.
 * Nothing here blocks: `cmt_ss_chunkq_next` answers CMT_SS_WAIT with the
 * index it is waiting for, and the SYNCER measures the 2-minute timeout
 * from the monotonic clock (cmt_ss_syncer.h). `WaitFor` is
 * `cmt_ss_chunkq_has`. The mutex is not needed: one event loop owns the
 * queue.
 *
 * ── ON DISK ────────────────────────────────────────────────────────────
 * `mkdtemp` makes `<temp_dir>/tm-statesync-XXXXXX` (mode 0700); chunk `i`
 * is the file `<dir>/<i>` created with mode 0600 (chunks.go:44, :86).
 * `cmt_ss_chunkq_close` removes every chunk file and the directory. A
 * crash can leave the directory behind (the reference too): it holds only
 * chunk bytes that a restart downloads again.
 *
 * ── DEVIATIONS ─────────────────────────────────────────────────────────
 * None in behaviour. `Add` takes the sender as the peer's ID string and a
 * `has_data` flag for the reference's `chunk.Chunk == nil` (a present
 * empty chunk is stored, a nil one is refused, :64-66).
 *
 * Reference @v0.38.27: statesync/chunks.go 320 lines
 * (/home/nocdem/refs/cometbft-v0.38.27; byte-identical in v0.38.26).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_SS_CHUNKS_H
#define SHARED_DNAC_CMT_SS_CHUNKS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_ss_snapshots.h"   /* cmt_ss_snapshot_t, CMT_P2P_ID_CAP, CMT_OK */

#ifdef __cplusplus
extern "C" {
#endif

/** chunks.go:16 — `errDone`: the queue has completed (or is closed). */
#define CMT_SS_DONE 1
/** C-only: `Next()` has no chunk yet (the reference blocks here). */
#define CMT_SS_WAIT 2

/** Longest temporary directory path, NUL included. */
#define CMT_SS_PATH_CAP 512

/** chunks.go:29-38 — `type chunkQueue struct`, as arrays. Private. */
typedef struct {
    uint64_t height;
    uint32_t format;
    uint32_t chunks;
    bool     open;                          /* `snapshot != nil` */
    char     dir[CMT_SS_PATH_CAP];
    uint8_t *has;                           /* chunkFiles[i] != ""   */
    uint8_t *allocated;                     /* chunkAllocated        */
    uint8_t *returned;                      /* chunkReturned         */
    char   (*sender)[CMT_P2P_ID_CAP];       /* chunkSenders          */
} cmt_ss_chunkq_t;

/**
 * chunks.go:43-60 — `newChunkQueue(snapshot, tempDir)`.
 * @param temp_dir NULL or "" is the system temporary directory ($TMPDIR or
 *        /tmp), as `os.MkdirTemp("", …)` does.
 * @return CMT_OK; CMT_REJECT for a snapshot with no chunks (:48-50); CMT_FAULT
 *         on NULL, an over-long path, a failed `mkdtemp` or allocation.
 */
int cmt_ss_chunkq_init(cmt_ss_chunkq_t *q, const cmt_ss_snapshot_t *snap,
                       const char *temp_dir);

/**
 * chunks.go:63-102 — `Add`. A chunk of the wrong height / format / index,
 * or `has_data` false, is the reference's error (CMT_REJECT). A chunk
 * already queued, or a closed queue, is `false, nil` (CMT_OK, *added false).
 * @param data may be NULL when `len` is 0.
 * @return CMT_OK; CMT_REJECT; CMT_FAULT on NULL or a failed write (the
 *         partial file is removed).
 */
int cmt_ss_chunkq_add(cmt_ss_chunkq_t *q, uint64_t height, uint32_t format,
                      uint32_t index, const uint8_t *data, size_t len,
                      bool has_data, const char *sender, bool *added);

/** chunks.go:105-122 — `Allocate`: the lowest chunk index not yet allocated.
 *  @return CMT_OK with `*index`; CMT_SS_DONE when none is left or closed. */
int cmt_ss_chunkq_allocate(cmt_ss_chunkq_t *q, uint32_t *index);

/** chunks.go:124-145 — `Close`: removes the files and the directory. Closing
 *  twice is fine. @return CMT_OK; CMT_FAULT when removal failed (the queue is
 *  closed regardless, as the reference's is). */
int cmt_ss_chunkq_close(cmt_ss_chunkq_t *q);

/** chunks.go:147-172 — `Discard(index)`: drops a chunk that is in the queue
 *  and makes it allocatable again; nothing when absent or closed.
 *  @return CMT_OK; CMT_FAULT when the file could not be removed. */
int cmt_ss_chunkq_discard(cmt_ss_chunkq_t *q, uint32_t index);

/** chunks.go:174-189 — `DiscardSender`: discards every chunk from `sender`
 *  that `Next` has NOT returned yet. @return CMT_OK; CMT_FAULT. */
int cmt_ss_chunkq_discard_sender(cmt_ss_chunkq_t *q, const char *sender);

/** chunks.go:191-196 — `GetSender`. @return the sender ID, "" when none. */
const char *cmt_ss_chunkq_get_sender(const cmt_ss_chunkq_t *q, uint32_t index);

/** chunks.go:198-203 — `Has`; also `WaitFor`'s "already arrived". */
bool cmt_ss_chunkq_has(const cmt_ss_chunkq_t *q, uint32_t index);

/**
 * chunks.go:226-273 — `Next` + `nextUp`, without the blocking: the next chunk not yet
 * returned, loaded from disk into a fresh heap buffer the caller frees.
 * @param data   receives the buffer (NULL for an empty chunk).
 * @param index  receives the chunk's index; on CMT_SS_WAIT, the index the
 *               queue is waiting for.
 * @param sender receives the sender ID ("" when unknown); may be NULL.
 * @return CMT_OK (a chunk, marked returned); CMT_SS_WAIT; CMT_SS_DONE when
 *         every chunk has been returned or the queue is closed; CMT_FAULT
 *         when the file cannot be read (the reference's "failed to load chunk").
 */
int cmt_ss_chunkq_next(cmt_ss_chunkq_t *q, uint8_t **data, size_t *len,
                       uint32_t *index, char sender[CMT_P2P_ID_CAP]);

/** chunks.go:275-279 — `Retry(index)`: `Next` returns it again, no refetch. */
void cmt_ss_chunkq_retry(cmt_ss_chunkq_t *q, uint32_t index);

/** chunks.go:282-286 — `RetryAll`. */
void cmt_ss_chunkq_retry_all(cmt_ss_chunkq_t *q);

/** chunks.go:289-297 — `Size`: the snapshot's chunk count, 0 when closed. */
uint32_t cmt_ss_chunkq_size(const cmt_ss_chunkq_t *q);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_SS_CHUNKS_H */
