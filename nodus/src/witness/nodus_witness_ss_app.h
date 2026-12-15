/**
 * @file nodus_witness_ss_app.h
 * @brief State sync SS-4 / SS-1: the ABCI snapshot application over the
 *        statesync syncer's host rows (plan docs/plans/approved/2026-12-10-
 *        statesync.md §5.4 items 1-3, §2.3 DV-16, §5.1 item 7; reference
 *        statesync/syncer.go:328-419, :491-522, abci types.proto:291-317).
 *
 * The adapter implements five rows of `cmt_ss_host_t` (shared/dnac/
 * cmt_ss_syncer.h) and nothing else: list_snapshots / load_snapshot_chunk
 * (SERVING, from the snapshot files of nodus_witness_ss_producer.h) and
 * offer_snapshot / apply_snapshot_chunk / info (RESTORING, over the decoder
 * and the restore verifier). The p2p rows, the state provider rows and the
 * clock are the joiner's (nodus_witness_v2_join.c); `nodus_ss_app_fill_host`
 * touches none of them.
 *
 * OFFER (item 1). REJECT_FORMAT unless format 1 and 1 <= chunks <= the cap;
 * REJECT unless S % E == 0, S >= 3E, S > the local height and the trusted
 * app hash of header S+1 is present; REJECT_SENDER when the advertised hash
 * is not SHA3-512 of the advertised metadata or the metadata does not carry
 * `chunks` hashes (the advertisement binds nothing: its advertisers lied);
 * ABORT once the failed-work bound is reached. Then the restore database is
 * opened through the host (`open_restore`: the schema-only database of the
 * joiner's scratch directory) and the streaming decoder is created.
 *
 * APPLY (item 2). Chunk hash vs the metadata (RETRY + refetch + reject the
 * sender); chunks are fed to the decoder strictly in order; after the last
 * chunk the decoder finishes and nodus_ss_restore_finish runs steps a..g.
 *   - invalid content (a decoder rule or any restore check): REJECT_SNAPSHOT
 *     and every peer that SENT a chunk of it is rejected (DV-16: the
 *     reference's own errRejectSender path, syncer.go:219-222);
 *   - local failure (NSS_DEC_LOCAL, NSR_LOCAL: I/O, allocation): RETRY_SNAPSHOT
 *     and nobody is rejected;
 *   - the failed-work bound (restores attempted, bytes downloaded, per join
 *     attempt) reached: ABORT - the join stops and reports.
 * DEVIATION from DV-16 as written: the rejected peers are the SENDERS of the
 * invalid stream, not every peer that ADVERTISED it - an apply row sees the
 * senders only, and a host row may not re-enter the syncer (cmt_ss_syncer.h).
 * A peer that only advertised never supplied the bytes; the snapshot itself
 * is blacklisted by hash by the syncer's own REJECT_SNAPSHOT path, and fresh
 * invalid variants are cut off by the failed-work bound.
 *
 * INFO (verifyApp). After a successful restore: (S, the GLOBAL root COMPOSED
 * from the restored tables, app version 0); before it: height 0 and no hash,
 * so verifyApp fails. No catalog column is PENDING any more (each bound is
 * its writer's, nodus_witness_ss_catalog.c), so production keeps
 * `limits.pending_len_cap = 0`: it is a refusal of a column that would ever
 * be added without a bound, not a limit any current column meets.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_APP_H
#define NODUS_WITNESS_SS_APP_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_ss_restore.h"
#include "witness/nodus_witness_ss_stream.h"

#include "dnac/cmt_ss_reactor.h"
#include "dnac/cmt_ss_syncer.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t epoch_length;          /* E (DNAC_EPOCH_LENGTH in production)   */
    uint64_t local_height;          /* a snapshot must be above it           */
    uint32_t max_chunks;            /* node setting; <= the 4 096 cap (G3)   */
    uint32_t max_chunk_bytes;       /* longest chunk accepted (AD-3: 8 MiB)  */
    int64_t  evidence_window_n;     /* N (DNAC_HF10_MAX_AGE_BLOCKS)          */
    nss_dec_limits_t limits;        /* decoder bounds; pending_len_cap 0 in
                                     * production (see above)                */
    /* the failed-work bound, per join attempt: 0 = no bound is a config
     * error, so both must be set */
    unsigned max_restore_attempts;
    uint64_t max_download_bytes;
    /* serving: the directory of nodus_witness_ss_producer.h; NULL = this
     * node serves no snapshot */
    const char *snapshot_dir;
    /* the restore database: schema-only, genesis-less, opened by the host
     * for the snapshot height S; the adapter closes it again through
     * close_restore (a rejected or superseded attempt, or nodus_ss_app_free) */
    void *host_ud;
    int  (*open_restore)(void *ud, uint64_t S, nodus_witness_t **R);
    void (*close_restore)(void *ud, nodus_witness_t *R);
} nodus_ss_app_cfg_t;

typedef struct nodus_ss_app nodus_ss_app_t;

/** NULL on a bad config (a zero bound, a NULL open/close row) or allocation
 *  failure. The adapter copies `cfg`; `snapshot_dir` is copied too. */
nodus_ss_app_t *nodus_ss_app_new(const nodus_ss_app_cfg_t *cfg);
void nodus_ss_app_free(nodus_ss_app_t *a);

/** The five ABCI rows. `ctx` is the nodus_ss_app_t. cmt_ss_host_t has ONE
 *  `ctx` for every row, so a host that has other rows of its own (the
 *  joiner: p2p, provider, clock) keeps its own context and forwards these. */
int  nodus_ss_app_row_list(void *ctx, const cmt_ss_snapshot_t **out, size_t *n);
int  nodus_ss_app_row_load_chunk(void *ctx, uint64_t height, uint32_t format,
                                 uint32_t index, const uint8_t **chunk,
                                 size_t *len, bool *found);
int  nodus_ss_app_row_offer(void *ctx, const cmt_ss_snapshot_t *snap,
                            int *result);
int  nodus_ss_app_row_apply(void *ctx, uint32_t index, const uint8_t *chunk,
                            size_t len, const char *sender,
                            cmt_ss_apply_resp_t *resp);
int  nodus_ss_app_row_info(void *ctx, cmt_ss_info_t *out);

/** The directory this adapter serves snapshots from (owned by the adapter),
 *  NULL when the node serves none. */
const char *nodus_ss_app_snapshot_dir(const nodus_ss_app_t *a);

/**
 * Serving a request off the consensus loop (plan section 5.1 "Serving cost
 * bounded"; cmt_ss_reactor_set_serve). Reads `snapshot_dir`'s files and
 * builds the answer to ONE validated request, with no adapter state, so the
 * serving worker threads (nodus_witness_read_svc.h, nodus_ss_serve_svc) call
 * it concurrently; the rows above share its core, so an inline answer and a
 * worker's are byte-identical.
 *   channel 0x60: the SnapshotsResponses (at most CMT_SS_RECENT_SNAPSHOTS),
 *   channel 0x61: the ChunkResponse for (height, format, index); an absent
 *                 chunk is the `missing` answer.
 * `out[0 .. *n_out)` are filled; the caller frees each `bytes`.
 * @return CMT_OK; CMT_FAULT on a read fault (nothing to send, as the inline
 *         path logs and sends nothing); CMT_REJECT for another channel.
 */
int nodus_ss_app_serve_request(const char *snapshot_dir, uint8_t channel,
                               uint64_t height, uint32_t format, uint32_t index,
                               cmt_ss_out_msg_t out[CMT_SS_RECENT_SNAPSHOTS],
                               size_t *n_out);

/** Convenience for a host with no other rows (tests): sets `ctx` to `a` and
 *  the five rows; every other row is left as it was. */
void nodus_ss_app_fill_host(nodus_ss_app_t *a, cmt_ss_host_t *host);

/** A successful restore, taken out of the adapter (ownership of `R` goes to
 *  the caller). @return 0, 1 when no restore has completed. */
typedef struct {
    nodus_witness_t *R;
    uint64_t         S;
    uint8_t          snapshot_hash[64];
    uint8_t          app_hash[64];      /* the trusted AppHash of header S+1 */
    uint64_t         n_evidence;        /* AD-7 bodies written               */
    nodus_ss_restore_report_t report;
} nodus_ss_app_result_t;
int nodus_ss_app_take_result(nodus_ss_app_t *a, nodus_ss_app_result_t *out);

/** The `host_ud` the adapter was configured with (the provider rows of a
 *  host whose rows share the adapter's context find their witness here). */
void *nodus_ss_app_host_ud(const nodus_ss_app_t *a);

/** Failed-work counters (tests, the join's report). */
void nodus_ss_app_work(const nodus_ss_app_t *a, unsigned *attempts,
                       uint64_t *bytes);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_APP_H */
