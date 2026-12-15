/**
 * @file nodus_witness_ss_root.h
 * @brief State sync SS-R: the three implementations of the state provider's
 *        pluggable root source (nodus_ss_root_source_t, plan
 *        docs/plans/approved/2026-12-10-statesync.md section 4.3 item 5 and
 *        item 6, section 5.3 item 1): R1 (automatic), manual
 *        (`--trust-height` / `--trust-hash`) and "already trusted" (a
 *        restart over the stored light block).
 *
 * GOVERNING RECORDS.
 *   The plan above: section 4.3 (items 5 and 6), section 4.4 (outcomes),
 *   rows DV-11 (backwards walk: the proposer priorities are compared with
 *   the witnesses), DV-12 (no trusting period inside the R1 walk only),
 *   DV-14 and DV-15. docs/plans/decisions/2026-10-16-kurultay-25-summary.md
 *   K25-1 (operator root), K25-2 (48 h trusting period), K25-8 (backwards
 *   target check), K25-9 (ONE light client), K25-10 (an attack locks the
 *   client until the operator clears it).
 *   Reference: cometbft v0.38.27 light/client.go :360-393 (initialisation),
 *   :575-605 (VerifyLightBlockAtHeight), :933-979 (backwards), light/
 *   verifier.go :221-240 (VerifyBackwards: no expiry check).
 *
 * WHAT THIS MODULE IS. Sans-I/O adapters; no thread, no socket. The R1
 * adapter wraps nodus_witness_ss_r1.h; the manual and stored roots wrap the
 * ONE light client (cmt_light_client.h) built over caller-supplied
 * providers and a light store. A block a source returns has been VERIFIED
 * against its root (the provider re-checks only structure and links).
 *
 * R1 (automatic). `nss_root_r1_walk` anchors at the genesis document and
 * walks to a target (phase one of a join: it needs no snapshot and is the
 * long part); `nss_root_r1_prepare(S)` then makes the heights S, S+1, S+2
 * available: it walks on to S+2 when needed, applies the recency rule
 * (plan 4.4 item 2) and runs the detector (DV-14) at S+2 and at the newest
 * height. Its outcome is LATCHED: an ATTACK or an UNRESOLVED answer is
 * terminal for the object (every later call answers it again), because a
 * row of the provider can only answer "reject" and the join must tell the
 * outcomes apart (plan 4.4 items 3-4: ATTACK stops and locks; UNRESOLVED
 * stops without a lock; every other failure is a failed attempt only).
 * `light_block` answers only for a prepared, accepted S, and never
 * reports `backwards` (S..S+2 are reached forwards). The R1 detector
 * compares header hashes only, and no hash binds ProposerPriority, so the
 * source sets `priority_cross_check`: the provider compares the full
 * ProposerPriority vector (DV-11, K25-3) of S, S+1 and S+2 with the peers
 * that supplied none of S, S+1, S+2 (`witness_count` / `witness_light_block`,
 * nss_r1_witness_*); with none answering the set is not adopted.
 *
 * MANUAL / STORED (item 6). `nss_root_lc_*` over cmt_light_client:
 *   - root at or below S: the reference rules as they are - a trusted
 *     header older than the trusting period is refused (the verifier's own
 *     expiry check), S, S+1, S+2 are verified forwards and the client's
 *     detector runs;
 *   - root above S: S is reached by the BACKWARDS walk, one light block per
 *     height, no expiry check on that path, counted against
 *     `max_backwards_steps`; `*backwards` is then true, so the provider
 *     compares the full ProposerPriority vector with the witnesses (DV-11,
 *     K25-3).
 * The two constructors differ only in where the root comes from: operator
 * input (trust options) or the stored trusted block.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_ROOT_H
#define NODUS_WITNESS_SS_ROOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "witness/nodus_witness_ss_provider.h"
#include "witness/nodus_witness_ss_r1.h"

#include "dnac/cmt_light_client.h"

#ifdef __cplusplus
extern "C" {
#endif

/** `root_code` values of the adapters beyond the underlying codes
 *  (NSS_R1_* for R1; CMT_LIGHT_CLIENT_ERR_* for the light client). */
#define NSS_ROOT_R1_NOT_PREPARED   100   /* light_block before prepare(S)    */
#define NSS_ROOT_R1_STALE          101   /* the recency rule (4.4 item 2)    */

/* ══ R1 ═══════════════════════════════════════════════════════════════ */

typedef struct nss_root_r1 nss_root_r1_t;

/** `recent_window` / `recent_margin`: nss_r1_snapshot_recent's arguments (a
 *  retention window of an honest pruned node and the margin). The object
 *  owns an nss_r1_t built from `cfg` / `host` (their contexts, the chain id
 *  and the genesis set must outlive it). NULL on a bad configuration. */
nss_root_r1_t *nss_root_r1_new(const nss_r1_config_t *cfg,
                               const nss_r1_host_t *host,
                               int64_t recent_window, int64_t recent_margin);
void nss_root_r1_free(nss_root_r1_t *r);

/** Phase one: anchor (once) and walk to `target` (>= the trusted height; a
 *  target at or below it is a success). @return CMT_OK; CMT_REJECT with
 *  `res`; CMT_FAULT. */
int nss_root_r1_walk(nss_root_r1_t *r, int64_t target, nss_r1_result_t *res);

/** Between phase one and phase two, before the syncer asks for any
 *  snapshot: the detector (DV-14) at the newest trusted height only - the
 *  newest-height compare of plan 4.4 item 2, the examination of item 3 and
 *  the removal of item 4. A conflicting witness is examined by a walk from
 *  the pinned genesis whose length grows with the chain (79 s at height
 *  ~1487, epoch length 15, T-HX15 RUN B2); run inside a provider row it
 *  would outlast the syncer's 30 s deadline of every snapshot offered
 *  during it. Here it runs under the root phase's budget instead, and a
 *  witness found bad stays removed for the rest of the join, so the rows'
 *  own detection (prepare) does not examine it again. ATTACK and
 *  UNRESOLVED latch exactly as in prepare. Every other outcome (e.g. no
 *  witness matched yet) decides nothing: each prepare(S) still runs the
 *  full detection at S+2 and the newest height.
 *  @return CMT_OK (`res` carries the detector's counts); CMT_REJECT with
 *  `res` for ATTACK / UNRESOLVED; CMT_FAULT. */
int nss_root_r1_screen(nss_root_r1_t *r, nss_r1_result_t *res);

/** Phase two for the snapshot at height `S` (idempotent for the same S).
 *  @return CMT_OK (S, S+1, S+2 may be asked from the source); CMT_REJECT
 *  with `res` (code NSS_R1_FAILED for a failed attempt including the
 *  recency rule, NSS_R1_ATTACK / NSS_R1_UNRESOLVED for the terminal
 *  outcomes); CMT_FAULT. */
int nss_root_r1_prepare(nss_root_r1_t *r, int64_t S, nss_r1_result_t *res);

/** The latched terminal outcome: NSS_R1_ATTACK or NSS_R1_UNRESOLVED once one
 *  occurred (copied to `res`), NSS_R1_OK before. */
int nss_root_r1_terminal(const nss_root_r1_t *r, nss_r1_result_t *res);

/** The height of the newest trusted block (0 before the anchor). */
int64_t nss_root_r1_trusted_height(const nss_root_r1_t *r);

/** The provider's root source over `r` (kind NODUS_SS_ROOT_R1). */
void nss_root_r1_source(nss_root_r1_t *r, nodus_ss_root_source_t *out);

/* ══ manual and stored roots (the one light client) ═══════════════════ */

typedef struct nss_root_lc nss_root_lc_t;

typedef struct {
    const uint8_t *chain_id;
    size_t         chain_id_len;
    /** K25-2: 48 h in production (nanoseconds); > 0. */
    int64_t        trusting_period_ns;
    /** MANUAL root: `has_root` true with `trust_height` and the 64-byte
     *  `trust_hash` (the operator's own source, K25-1). STORED root:
     *  `has_root` false - the client restarts over the stored block. */
    bool           has_root;
    int64_t        trust_height;
    uint8_t        trust_hash[CMT_TMHASH_SIZE];
    cmt_light_client_peer_t        primary;
    const cmt_light_client_peer_t *witnesses;   /* copied */
    size_t                         n_witnesses;
    const cmt_light_store_t       *store;       /* borrowed, outlives */
    cmt_light_client_options_t     opts;        /* caps set by the caller;
                                                 * block_protocol too     */
    /** The reference's clock read (light/client.go): the caller's wall
     *  clock. Required. */
    cmt_time_t   (*now)(void *ctx);
    void          *now_ctx;
} nss_root_lc_config_t;

/** @return CMT_OK; CMT_REJECT with the light client's error in `*err`
 *  (an expired, locked or inconsistent store, no agreement at init, ...);
 *  CMT_FAULT. */
int nss_root_lc_new(const nss_root_lc_config_t *cfg, nss_root_lc_t **out,
                    cmt_light_client_error_t *err);
void nss_root_lc_free(nss_root_lc_t *c);

/** Whether the client is locked by an attack record (K25-10). */
bool nss_root_lc_locked(const nss_root_lc_t *c);

/** The provider's root source over `c` (kind MANUAL or STORED). */
void nss_root_lc_source(nss_root_lc_t *c, nodus_ss_root_source_t *out);

/** The light client's last error of `light_block` (code, for the log). */
int nss_root_lc_last_error(const nss_root_lc_t *c);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_ROOT_H */
