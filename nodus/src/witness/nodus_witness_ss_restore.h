/**
 * @file nodus_witness_ss_restore.h
 * @brief State sync SS-4: the restore verifier and the rebuilders that run
 *        on a freshly decoded snapshot (plan docs/plans/approved/2026-12-10-
 *        statesync.md §5.4 item 3, §3.2, §3.3).
 *
 * WHERE IT RUNS. The decoder (nodus_witness_ss_stream.h) has filled the
 * class A / A* tables of a SCHEMA-ONLY restore database `R` (an open
 * nodus_witness_t, schema S22, the genesis-less shape the joiner creates).
 * `nodus_ss_restore_finish` then makes R a complete, verified ledger:
 *
 *   a. the DERIVED columns the stream does not carry
 *      (validator_set_snapshots.active_count, v2_domain_heads.domain_height /
 *      last_updated_global) are computed from the streamed blobs; the
 *      catalog fillers of the D-columns were written at insert;
 *   b. attendance: the digest of the streamed PRE-RESET rows must equal the
 *      rooted v2_attendance_epoch(S - E) row, then the reset the boundary
 *      applied is applied (signed_count = 0), and the pre-reset rows are
 *      kept in v2_attendance_prereset so that this node can itself serve
 *      the snapshot at S;
 *   c. evidence bodies (AD-7, collected while decoding): every record is a
 *      duplicate-vote item whose hash is a rooted v2_evidence_committed row
 *      with height >= S - N; written to v2_evidence_dupkey (semantic key)
 *      and v2_evidence_body_cache;
 *   d. C rebuilders: v2_consensus_keys (the existing derivation, then
 *      compared row for row), v2_dist_state (K24 r3 rule), the running
 *      totals (re-seed), the storage-assignment family (PO-1,
 *      nodus_witness_ss_storage_rebuild);
 *   e. the keyed tries: build_all, then the three capture gates in the
 *      order the chain's own edges set them (build_all + gate 1, the g7 edge,
 *      the g8 edge) up to the generation in force;
 *   f. every domain head's stored state root is compared with the root the
 *      domain's runtime recomputes from the tables - a stored root is never
 *      proof;
 *   g. the GLOBAL root composed by the consensus composer from the heads and
 *      the replay leg must equal the light-verified AppHash of header S+1;
 *   h. (plan §5.4.2) the storage class of every STORED value of every
 *      streamed column is checked once more against the catalog - root
 *      equality does not bind it (a TEXT-tagged nullifier hashes like the
 *      BLOB). Exposed as nodus_ss_restore_storage_check so a test can run it
 *      on a database it tampered with.
 * Everything runs in ONE transaction on R: any failure rolls it back and R
 * is discarded by the caller (nothing of R is ever adopted before this
 * returns NSR_OK).
 *
 * POOLS (step d): the pool note tree is rebuilt from `v2_pool_notes` and
 * compared with the stored root and frontier, the nullifier log is replayed
 * against `nul_root` (nodus_witness_ss_pools.h); NSR_POOLS on a difference.
 *
 * EVM (step d): the storage, account and tickets tries are rebuilt from the
 * flat rows into evm_trie_nodes with the engine's own encoders, each root
 * compared with the stored one, code chunks hashed against their digests,
 * evm_code_refs written (nodus_witness_ss_evm.h); NSR_EVM on a difference.
 * (NSR_UNSUPPORTED is no longer returned.)
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_RESTORE_H
#define NODUS_WITNESS_SS_RESTORE_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_ss_stream.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NSR_OK = 0,
    NSR_LOCAL = -1,
    NSR_BAD_INPUT = 1,       /* S not a multiple of E, S < 3E, ...           */
    NSR_ATTENDANCE,          /* pre-reset digest != rooted digest            */
    NSR_EVIDENCE,            /* a body fails its checks                      */
    NSR_UNSUPPORTED,         /* EVM / pool state present (see header)        */
    NSR_KEYS,                /* consensus-key derivation differs             */
    NSR_DIST,                /* distribution state not derivable             */
    NSR_STORAGE,             /* PO-1 rebuild refused                         */
    NSR_TRIE,                /* a trie build / gate step refused             */
    NSR_HEAD_ROOT,           /* a head's root != the recomputed domain root  */
    NSR_GLOBAL_ROOT,         /* composed GLOBAL root != the trusted AppHash  */
    NSR_GENERATION,          /* the generation in force is below 7 / unknown */
    NSR_STORAGE_CLASS,       /* a stored value breaks its catalog storage
                              * class, nullability or length bound (the
                              * typeof() re-check, plan §5.4.2)              */
    NSR_POOLS,               /* a pool's note tree or nullifier log does not
                              * reproduce its stored roots                   */
    NSR_EVM                  /* the EVM flat rows do not reproduce the stored
                              * storage / account / tickets roots or code
                              * digests (nodus_witness_ss_evm.h)             */
} nsr_err_t;

const char *nsr_err_name(int e);

/** Collector for the two side sections of the stream; pass its decode host
 *  (nodus_ss_restore_dec_host) to nss_dec_new. `S` is the snapshot height,
 *  `min_evidence_height` = S - N clamped at 0. */
typedef struct {
    nodus_witness_t *R;
    uint64_t S;
    int64_t  min_evidence_height;
    uint64_t n_evidence;
    uint64_t n_segments;
    int      evidence_error;        /* the first NSR_EVIDENCE reason, else 0 */
    uint64_t seg_prev_k;            /* AD-9 linkage: the last segment written
                                     * (0 = none yet) ...                    */
    uint8_t  seg_last_id[64];       /* ... and its last block id, the
                                     * prev_block_id of the next segment's
                                     * first row                             */
} nodus_ss_restore_ctx_t;

void nodus_ss_restore_ctx_init(nodus_ss_restore_ctx_t *c, nodus_witness_t *R,
                               uint64_t S, int64_t min_evidence_height);
nss_dec_host_t nodus_ss_restore_dec_host(nodus_ss_restore_ctx_t *c);

typedef struct {
    int      generation;            /* key generation read at S              */
    int      step;                  /* last step reached (a..g as 1..7)      */
    char     detail[160];           /* the failing check, for the log        */
    uint8_t  global_root[64];       /* the GLOBAL root COMPOSED from the
                                     * restored tables (set at step g; equal
                                     * to the trusted AppHash on NSR_OK) -
                                     * what the ABCI Info of the restored app
                                     * answers (plan §5.4, A3 verifyApp)     */
} nodus_ss_restore_report_t;

/** Step h: for every streamed catalog table and every streamed column, no
 *  stored value may have another `typeof()` than the catalog's storage class
 *  (NULL only where the column is nullable) nor break an EXACT / MAX length
 *  bound (bytes; a PENDING bound is not checked here - the decoder refused
 *  it or took the host's cap). Reads only; usable inside the restore
 *  transaction or on its own. @return NSR_OK, NSR_STORAGE_CLASS (`detail`,
 *  when non-NULL, names table.column), NSR_LOCAL. */
int nodus_ss_restore_storage_check(nodus_witness_t *R, char *detail,
                                   size_t detail_cap);

/** Step e (step 5 of nodus_ss_restore_finish): the keyed tries and the
 *  capture gates of the restored rows, inside the caller's transaction:
 *  nodus_witness_v2_trie_build_all (L1-L8), nodus_witness_v2_trie_set_
 *  capture(1), nodus_witness_v2_trie_g7_edge (L9-L13), and from generation
 *  NODUS_RT_GEN_GOV nodus_witness_v2_trie_g8_edge (L14-L15). `gen` is the
 *  restored chain's key generation, which the caller has already checked is
 *  >= NODUS_RT_GEN_SLASH (this function does not: the g7 edge is
 *  unconditional). The sequence nodus_ss_restore_finish runs, exported so
 *  that the genesis test (plan T-5c) calls the same code and not a copy.
 *  @return 0, or -1 when any build / edge / gate step refused (the reason is
 *  in the trie module's log); the caller rolls the transaction back. */
int nodus_ss_restore_build_tries(nodus_witness_t *R, uint32_t gen);

/** Steps a..h above. `trusted_app_hash` = AppHash of the light-verified
 *  header S+1 (= the GLOBAL root after block S). @return NSR_OK or the
 *  reason; R is rolled back on failure. */
int nodus_ss_restore_finish(nodus_ss_restore_ctx_t *c,
                            const uint8_t trusted_app_hash[64],
                            nodus_ss_restore_report_t *rep);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_RESTORE_H */
