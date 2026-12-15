/**
 * @file nodus_witness_ss_provider.h
 * @brief State sync SS-3 core - the state provider: the consensus-state
 *        mapping of a snapshot height, the pluggable root source and the
 *        light-provider binding to a pinned 4004 peer.
 *
 * GOVERNING RECORDS.
 *   docs/plans/approved/2026-12-10-statesync.md (APPROVED 2026-12-10):
 *     section 2.2 row A5, section 2.3 rows DV-2, DV-3, DV-11, section 4.3
 *     item 5 (the pluggable root source), section 5.3 items 1-3, section 6
 *     row T-SP.
 *   docs/plans/decisions/2026-10-16-kurultay-25-summary.md K25-3 (the
 *     full proposer-priority vector comparison, reused here through
 *     cmt_light_priorities_equal) and K25-9 (ONE light client).
 *   Reference: cometbft v0.38.27 (commit 5c01e19cd89342a8f9687000be177786f1014b2a)
 *     statesync/stateprovider.go:88-122 (AppHash, Commit) and :125-171
 *     (State); the files are byte-identical in v0.38.26 (plan section 2.1).
 *
 * WHAT THIS MODULE IS. A sans-I/O library: no thread, no clock read, no
 * store write, no network. Everything that touches the outside goes through
 * a host callback table (the shape of cmt_light_provider_t and cmt_mem_app_t).
 * Single caller; the reference's mutex is not ported.
 *
 * WHAT IT IS NOT (kept out on purpose, plan section 7 "SS-3 core"):
 *   - the AD-5 channel (0x62) and its codec: the host's `fetch` callback
 *     below is where it will plug in;
 *   - the R1 walk driver (SS-R): an R1 root is one more implementation of
 *     nodus_ss_root_source_t;
 *   - any write to the CometBFT stores.
 *
 * DEVIATIONS FROM THE REFERENCE (each one labelled; the plan's own rows are
 * cited, the others are listed in the SS-3 report):
 *   DV-2  The consensus parameters are not fetched from a primary's RPC.
 *         The host derives them (genesis document + the HF-10 evidence
 *         update, a fixed function) and this module requires their
 *         ConsensusHash to equal header(S+1).ConsensusHash. A mismatch is
 *         NODUS_SS_ERR_PARAMS_MISMATCH and nothing is returned.
 *   DV-3  Light blocks come from 4004 peers, not HTTP RPC servers.
 *   DV-11 Whenever any of S, S+1, S+2 was reached BACKWARDS by the root
 *         source, the full ProposerPriority vector of the three sets is
 *         compared with at least `min_witnesses` witnesses (K25-3). A source
 *         whose own detector compares header hashes only (R1) sets
 *         `priority_cross_check`: the same comparison then runs on forward
 *         blocks too, against witnesses that did not supply them.
 *   D-1   Software = CMT_SOFTWARE_VERSION (this node's own Nodus version,
 *         record atlas-dec-157739c22040e385e1096932fc7d3a63, cmt_state.h),
 *         where the reference writes version.TMCoreSemVer.
 *   D-2   (defensive, no consensus byte) The three light blocks are
 *         checked to link: hash(header S) = header(S+1).LastBlockID.Hash,
 *         hash(header S+1) = header(S+2).LastBlockID.Hash, commit(S).BlockID
 *         = header(S+1).LastBlockID, and the set at S+2 hashes to
 *         header(S+1).NextValidatorsHash. The reference relies on the light
 *         client alone and checks none of these here.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_PROVIDER_H
#define NODUS_WITNESS_SS_PROVIDER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dnac/cmt_light_block.h"
#include "dnac/cmt_light_provider.h"
#include "dnac/cmt_params.h"
#include "dnac/cmt_state.h"
#include "dnac/cmt_tmhash.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ══ error codes (the `code` of nodus_ss_error_t) ═════════════════════ */

#define NODUS_SS_ERR_NONE                0
/** The root source refused (an expired manual root, a locked client, a
 *  failed step, a missing height ...). `root_code` carries ITS code. */
#define NODUS_SS_ERR_ROOT                1
/** A block the root source returned is incomplete, at another height, on
 *  another chain, or fails LightBlock.ValidateBasic. */
#define NODUS_SS_ERR_BAD_BLOCK           2
/** S, S+1, S+2 do not link (D-2). `height` names the later block. */
#define NODUS_SS_ERR_NOT_LINKED          3
/** The set at S+2 does not hash to header(S+1).NextValidatorsHash. */
#define NODUS_SS_ERR_NEXT_SET            4
/** The host could not derive the consensus parameters. */
#define NODUS_SS_ERR_PARAMS_UNAVAILABLE  5
/** DV-2: ConsensusHash(derived params) != header(S+1).ConsensusHash. */
#define NODUS_SS_ERR_PARAMS_MISMATCH     6
/** DV-11: a witness holds another header at `height` (`index` = witness). */
#define NODUS_SS_ERR_WITNESS_CONFLICT    7
/** DV-11: same header, different ProposerPriority vector (K25-3). */
#define NODUS_SS_ERR_PRIORITIES_DIVERGE  8
/** DV-11: fewer than `min_witnesses` witnesses agreed at `height`. */
#define NODUS_SS_ERR_WITNESS_SHORT       9

typedef struct {
    int     code;        /* NODUS_SS_ERR_*                           */
    int64_t height;      /* the height the error is about, else 0    */
    size_t  index;       /* WITNESS_CONFLICT / DIVERGE: witness index */
    int     root_code;   /* ROOT: the source's own code, opaque here  */
} nodus_ss_error_t;

/* ══ the root source (plan section 4.3 item 5) ════════════════════════ */

/** Which implementation stands behind a root source. Informational: the
 *  provider treats the three alike (plan section 4.3 item 5). */
#define NODUS_SS_ROOT_R1       1   /* automatic, validator majority (SS-R) */
#define NODUS_SS_ROOT_MANUAL   2   /* --trust-height / --trust-hash        */
#define NODUS_SS_ROOT_STORED   3   /* restart with a stored light block    */

/**
 * The interface the state provider takes its trust from. EVERY row is
 * required. A block a source returns has already been VERIFIED by it
 * against its root (light-client verification, the R1 step list, or the
 * stored trusted block); this module re-checks only the structure and the
 * links listed in the file header.
 */
typedef struct {
    void *ctx;
    int   kind;                      /* NODUS_SS_ROOT_* */

    /** true: the source's own detector compares header hashes only (R1,
     *  DV-14), so the provider runs the DV-11 ProposerPriority cross-check
     *  (K25-3) on S, S+1, S+2 even when they were reached forwards. The
     *  light client's detector (manual / stored roots) compares the full
     *  vector itself (light/detector.go:211-216), so those leave it false. */
    bool  priority_cross_check;

    /** The verified light block at `height`, into caller-owned `out`.
     *  `*backwards` is set true when the source reached the height by the
     *  BACKWARDS hash-chain walk (reference light/client.go:933-979), which
     *  runs no detector (DV-11), false when it was verified forwards with
     *  the detector. `*root_code` is the source's own code on CMT_REJECT.
     *  @return CMT_OK, CMT_REJECT, CMT_FAULT. */
    int (*light_block)(void *ctx, int64_t height,
                       cmt_light_block_buf_t *out,
                       bool *backwards, int *root_code);

    /** The number of witnesses DV-11 may ask. */
    size_t (*witness_count)(void *ctx);

    /** Witness `i`'s light block at `height`. Silence (NO_RESPONSE,
     *  LIGHT_BLOCK_NOT_FOUND, HEIGHT_TOO_HIGH) adds nothing to the
     *  agreement; BAD_LIGHT_BLOCK or an unnamed reject adds nothing either
     *  (the K25 item 9 rules R3-R5, cmt_light_client.h).
     *  @return CMT_OK, CMT_REJECT with `err->code`, CMT_FAULT. */
    int (*witness_light_block)(void *ctx, size_t i, int64_t height,
                               cmt_light_block_buf_t *out,
                               cmt_light_provider_error_t *err);
} nodus_ss_root_source_t;

/* ══ the state provider ═══════════════════════════════════════════════ */

typedef struct {
    /** The chain id every block must carry (copied). */
    const uint8_t *chain_id;
    size_t         chain_id_len;
    /** The genesis document's initial height; 0 means 1, as the
     *  reference's `state.InitialHeight == 0` default (stateprovider.go:134-136). */
    int64_t        initial_height;
    /** The value Version.Block must equal (cmt_light_verifier.h:47-53). */
    uint64_t       block_protocol;
    /** DV-11: the least number of AGREEING witnesses per height when a
     *  height was reached backwards. Must be >= 1 (plan section 2.3). */
    size_t         min_witnesses;
    nodus_ss_root_source_t root;
    /** DV-2: the consensus parameters in force at `height`, derived by the
     *  host from the genesis document and the fixed HF-10 update. Required.
     *  @return CMT_OK, CMT_REJECT (cannot derive), CMT_FAULT. */
    int (*consensus_params)(void *ctx, int64_t height,
                            cmt_consensus_params_t *out);
    void *params_ctx;
} nodus_ss_provider_config_t;

typedef struct nodus_ss_provider nodus_ss_provider_t;

/** What a successful State() call learned beyond the state itself. */
typedef struct {
    bool reached_backwards;   /* any of S, S+1, S+2 came from a backward walk */
    bool cross_checked;       /* DV-11 ran (and every witness check passed)   */
    size_t witnesses_agreed;  /* the least agreeing count over the 3 heights   */
} nodus_ss_state_info_t;

/**
 * Validate `cfg` (every required row present, chain id 1..CMT_PB_CHAINID_MAX
 * bytes, block_protocol, min_witnesses >= 1) and copy it.
 * @return CMT_OK; CMT_REJECT on an invalid configuration; CMT_FAULT on NULL
 *         or allocation failure.
 */
int nodus_ss_provider_new(const nodus_ss_provider_config_t *cfg,
                          nodus_ss_provider_t **out);

/** Free the provider. NULL is a no-op. */
void nodus_ss_provider_free(nodus_ss_provider_t *p);

/**
 * stateprovider.go:88-122 `AppHash(height)`: the AppHash of header(height+1)
 * after verifying BOTH height+1 and height+2 ("so that we do not restore a
 * snapshot before H+2 exists"). `out` receives the bytes (the app hash may
 * be shorter than CMT_TMHASH_SIZE), `*out_len` their length.
 * @return CMT_OK; CMT_REJECT with `err`; CMT_FAULT.
 */
int nodus_ss_provider_app_hash(nodus_ss_provider_t *p, int64_t height,
                               uint8_t out[CMT_TMHASH_SIZE], size_t *out_len,
                               nodus_ss_error_t *err);

/**
 * stateprovider.go:100-109 `Commit(height)`: the verified light block at
 * `height`, whose `lb.signed_header->commit` is the commit the hand-off
 * saves as the seen commit (plan A6). `out` is caller-owned (over 1 MB:
 * cmt_light_block_buf_new).
 * @return CMT_OK; CMT_REJECT with `err`; CMT_FAULT.
 */
int nodus_ss_provider_commit(nodus_ss_provider_t *p, int64_t height,
                             cmt_light_block_buf_t *out,
                             nodus_ss_error_t *err);

/**
 * stateprovider.go:125-171 `State(height)` (plan section 5.3 item 2).
 * `out` must be cmt_state_init'ed over caller-owned storage that outlives
 * it (cmt_state_storage_t is over 1 MB: heap). The three sets are bound
 * and filled here:
 *   LastValidators = set(S), Validators = set(S+1), NextValidators =
 *   set(S+2), LastHeightValidatorsChanged = S+2, LastBlockHeight/Time =
 *   header(S), LastBlockID = commit(S).BlockID, AppHash and
 *   LastResultsHash from header(S+1), Version.Consensus = header(S+1).Version
 *   (App included, never hardcoded), ConsensusParams per DV-2,
 *   LastHeightConsensusParamsChanged = S+1.
 * On any failure `out` is left as cmt_state_init made it (empty).
 * @param info may be NULL.
 * @return CMT_OK; CMT_REJECT with `err`; CMT_FAULT.
 */
int nodus_ss_provider_state(nodus_ss_provider_t *p, int64_t height,
                            cmt_state_t *out, nodus_ss_state_info_t *info,
                            nodus_ss_error_t *err);

/* ══ the light-provider binding to ONE pinned 4004 peer ═══════════════ */

/**
 * The host's calls for one peer. The AD-5 channel is not here; `fetch` is
 * where its request / response plugs in, and it MUST bound its own wait and
 * answer CMT_REJECT with CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE when it runs
 * out (cmt_light_provider.h file header).
 */
typedef struct {
    void *ctx;
    /** The peer's light block at `height` (0 = latest). Required. */
    int (*fetch)(void *ctx, int64_t height, cmt_light_block_buf_t *out,
                 cmt_light_provider_error_t *err);
    /** The LOCAL RECORD of a light-client-attack evidence. Required: an
     *  attack that is not recorded must not be swallowed. */
    int (*record_evidence)(void *ctx, const cmt_pb_evidence_t *ev);
    /** OPTIONAL: one best-effort send of the evidence to this peer. When
     *  non-NULL, the table's two HF-10 resend rows are set; else both NULL
     *  (cmt_light_provider.h). */
    int (*send_evidence)(void *ctx, const cmt_pb_evidence_t *ev,
                         bool *settled);
} nodus_ss_peer_t;

/** Storage the provider table's `ctx` points at; keep it alive as long as
 *  the table is used. */
typedef struct {
    uint8_t         chain_id[CMT_PB_CHAINID_MAX];
    size_t          chain_id_len;
    nodus_ss_peer_t peer;
} nodus_ss_peer_provider_t;

/**
 * Bind `peer` to the reference's Provider interface (light/provider/
 * provider.go:9-29): fills `holder` and the callback table `out`.
 * `light_block` refuses a negative height with CMT_FAULT (the interface's
 * own rule) and otherwise forwards to `fetch`; `report_evidence` records
 * and then, if the peer can, sends once, ignoring the send's outcome.
 * @return CMT_OK; CMT_REJECT on a bad chain id; CMT_FAULT on NULL or a
 *         missing required row.
 */
int nodus_ss_peer_provider_init(nodus_ss_peer_provider_t *holder,
                                const uint8_t *chain_id, size_t chain_id_len,
                                const nodus_ss_peer_t *peer,
                                cmt_light_provider_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_PROVIDER_H */
