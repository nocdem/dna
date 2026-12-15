/**
 * @file nodus_witness_ss_producer.h
 * @brief State sync SS-1: the snapshot producer's file layer (plan
 *        docs/plans/approved/2026-12-10-statesync.md §5.1 items 3, 4, 7).
 *
 * `nodus_ss_produce` opens ONE read transaction on a read-only connection to
 * the witness database (WAL: the writer is never blocked), streams the
 * canonical snapshot of the committed state (nodus_witness_ss_stream.h) into
 * `<dir>/<S>/chunk.<i>` files and writes `<dir>/<S>/meta` LAST, so a
 * directory without `meta` is an unfinished production and is never listed.
 * It never writes a consensus table. The caller (a worker thread started
 * from the block-saved hook, NOT yet wired - see the report) decides WHEN:
 * only at S % E == 0, every I epochs, S >= B1 + 2E, generation >= 7.
 *
 * A snapshot of more than CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS (4096) chunks
 * is NOT produced (a QGP_LOG_WARN, the partial directory removed, -1): the
 * joiner's reactor stops a peer that advertises more (cmt_ss_messages.c
 * validate), so such a snapshot could never be fetched.
 *
 * `meta` = u64 S BE ‖ u32 format ‖ u32 chunk count ‖ snapshot hash (64) ‖
 * AD-3 metadata (4 + 64n). Listing and chunk loading serve the reactor's
 * list_snapshots / load_snapshot_chunk rows.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_PRODUCER_H
#define NODUS_WITNESS_SS_PRODUCER_H

#include "witness/nodus_witness_ss_stream.h"

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t S;
    uint32_t format;
    uint32_t chunks;
    uint8_t  hash[NSS_HASH_LEN];
    uint8_t *metadata;          /* 4 + 64 * chunks, malloc'd */
    size_t   metadata_len;
} nodus_ss_snap_info_t;

/** Produce the snapshot of the database at `db_path` into `dir`. `chunk_size`
 *  is the AD-3 chunk size (NSS_CHUNK_SIZE_DEFAULT in production). On success
 *  `info` (optional) is filled; the caller frees info->metadata.
 *  @return 0 / -1 (a partial directory is removed). */
int nodus_ss_produce(const char *db_path, const char *dir, uint64_t S,
                     size_t chunk_size, const nss_enc_params_t *params,
                     const nss_enc_host_t *host, nodus_ss_snap_info_t *info);

/** Produce from a connection whose READ TRANSACTION the caller already
 *  opened and PINNED with a first read (the block-saved hook does this on
 *  the loop thread, between the commit of block S and the start of block
 *  S+1, then hands the connection to the producer worker: a deferred BEGIN
 *  pins nothing until the first read, so opening the connection later on
 *  the worker could see S+1). Ends the transaction (COMMIT of a read-only
 *  transaction), never closes the connection. @return 0 / -1 (a partial
 *  directory is removed; -1 also when no transaction is open). */
int nodus_ss_produce_pinned(sqlite3 *db, const char *dir, uint64_t S,
                            size_t chunk_size, const nss_enc_params_t *params,
                            const nss_enc_host_t *host,
                            nodus_ss_snap_info_t *info);

/** The finished snapshots under `dir`, newest first, at most `max`
 *  (the reference's recentSnapshots = 10). Fills `out[i].metadata` (malloc'd,
 *  caller frees). @return count / -1. */
int nodus_ss_list(const char *dir, nodus_ss_snap_info_t *out, size_t max);

/** Read chunk `index` of snapshot `S`: malloc'd bytes. @return 0 found,
 *  1 missing (the reference's nil chunk), -1 fault. */
int nodus_ss_load_chunk(const char *dir, uint64_t S, uint32_t index,
                        uint8_t **data, size_t *len);

/** Keep the newest `keep` finished snapshots, delete the rest (and any
 *  unfinished directory). @return 0 / -1. */
int nodus_ss_prune(const char *dir, size_t keep);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_PRODUCER_H */
