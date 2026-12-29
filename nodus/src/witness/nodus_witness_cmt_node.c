/**
 * @file nodus/src/witness/nodus_witness_cmt_node.c
 * @brief THE STARTUP TABLE — see nodus_witness_cmt_node.h for what is
 *        here, what is not, whose the missing halves are, and the
 *        governing records. Every function below carries the
 *        `cometbft@v0.38.26 <file>:<lines>` it was ported from.
 *
 * ⚠ LINE NUMBERS. Every citation in this file is the line range as it
 * reads in cometbft v0.38.26 (moved from 709fd12b, pin rev 19). Where a
 * dispatch prose quoted a slightly different range for the same function
 * the FILE was taken as the authority.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_cmt_node.h"
#include "witness/nodus_witness_ss_fault.h"  /* NSS_FAULT_POINT (test builds) */

#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <errno.h>
#include <sys/stat.h>       /* `cmtos.FileExists`' os.Stat (os.go:58-61) */

#include <sqlite3.h>

#include "crypto/utils/qgp_log.h"

#include "dnac/cmt_merkle.h"
#include "dnac/cmt_params.h"
#include "dnac/cmt_tmhash.h"
#include "dnac/cmt_validator_set.h"
/* ORCHESTRATOR delta 1, item B — DNA_ENV_FIXED_HEAD/DNA_ENV_LEG_HDR_LEN
 * for the SAME byte-bound derivation nodus_witness_cmt_app.c runs (see
 * that file's nodus_cmt_app_ledger_init for the arithmetic this mirrors
 * and why it cannot simply READ ctx->env_bound instead — n->app_ctx is
 * not built yet at this point in this function). */
#include "dnac/env_wire.h"

#include "witness/nodus_witness_host.h"        /* w->host->identity      */
#include "witness/nodus_witness_v2_apply.h"    /* committed_global_root  */
#include "witness/nodus_witness_v2_epoch.h"    /* nodus_witness_v2_key_generation */
#include "witness/nodus_witness_runtime.h"     /* NODUS_RT_GEN_SLASH      */
#include "dnac/dnac.h"                         /* DNAC_EPOCH_LENGTH       */
#include "witness/nodus_witness_v2_produce.h"  /* tip_height             */
#ifdef NODUS_EVM_ENABLED
#include "witness/nodus_witness_v2_shadow.h"   /* HF-9 WP5: the shadow job */
#endif
#include "witness/nodus_witness_ss_worker.h"   /* state sync SS-1 producer */
#include "witness/nodus_witness_handlers.h"    /* N-a: the kept light blocks */
#include "nodus/nodus_chain_config.h"            /* nodus_chain_config_get_u64 (median rule) */

#define LOG_TAG "CMT_NODE"

/** The default evidence bound of `nodus_cmt_node_init`. The reference
 *  bounds evidence by `Evidence.MaxBytes` alone; this port sizes arrays,
 *  and the chain's own evidence lane is W3's, so a small explicit bound
 *  is used and named rather than derived from a parameter nothing here
 *  reads yet. */
#define NODE_DEFAULT_MAX_EVIDENCE 8u

/* ═══════════════════════════════════════════════════════════════════════
 * Info — abci/types/application.go:11, proxy/app_conn.go:42
 * ═══════════════════════════════════════════════════════════════════════ */

int nodus_cmt_node_app_info(nodus_witness_t *w, nodus_cmt_app_info_t *out)
{
    uint64_t tip = 0;

    if (!w || !out) {
        return CMT_FAULT;
    }
    memset(out, 0, sizeof(*out));

    /* The last block this APPLICATION has applied — the successor tip.
     * A chain whose only committed state is its genesis answers 0, which
     * is exactly what sends the Handshaker down the InitChain branch
     * (replay.go:320). */
    if (nodus_witness_v2_tip_height(w, &tip) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s",
                      "Info: the ledger's tip height is unreadable");
        return CMT_FAULT;
    }
    if (tip > (uint64_t)INT64_MAX) {
        /* replay.go:256-258 refuses a NEGATIVE height from the app; a
         * uint64 tip above INT64_MAX would become one. The ledger is
         * this node's own database, so this is a node-local invariant
         * broken — umbrella rev 6's panic rule. */
        QGP_LOG_ERROR(LOG_TAG, "Info: the ledger tip %" PRIu64 " does not fit "
                      "an int64 block height", tip);
        return CMT_FAULT;
    }
    out->last_block_height = (int64_t)tip;

    /* The root after that block: the stored row's, or the genesis
     * composition where no row exists (nodus_witness_v2_apply.h:992-1020).
     * This is the SAME reader the application's InitChain uses — one
     * quantity, one reader. */
    if (nodus_witness_v2_committed_global_root(w, out->last_block_app_hash)
        != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s",
                      "Info: the ledger's committed global root is unreadable");
        return CMT_FAULT;
    }
    out->last_block_app_hash_len = 64u;

    /* ResponseInfo field 3. This application declares no ABCI app
     * version, and D-4 rev 3 (2) writes `Version.App 0` into the genesis
     * document, so the two agree by construction. */
    out->app_version = 0u;
    /* Field 2 — the port's counterpart of `version.TMCoreSemVer`
     * (proxy/version.go:12): the build's own string, which
     * `cmt_state_make_genesis` also writes into `State.Version.Software`
     * (cmt_state.c:423-424). */
    out->version = CMT_SOFTWARE_VERSION;
    return CMT_OK;
}

/* ═══════════════════════════════════════════════════════════════════════
 * Node-local block retention — decision 2026-10-03-block-pruning-7-
 * paydays.md item 1 (no reference counterpart: cometbft leaves the
 * retain height entirely to the application)
 * ═══════════════════════════════════════════════════════════════════════ */

int nodus_cmt_node_check_retain_blocks(int64_t retain_blocks,
                                       const cmt_evidence_params_t *ev)
{
    if (!ev) {
        return CMT_FAULT;
    }
    if (retain_blocks == 0) {
        return CMT_OK;                    /* archive: nothing is pruned */
    }
    if (retain_blocks < 0 || retain_blocks <= ev->max_age_num_blocks) {
        return CMT_REJECT;
    }
    return CMT_OK;
}

/* ═══════════════════════════════════════════════════════════════════════
 * The mock application — consensus/replay_stubs.go:60-79
 * ═══════════════════════════════════════════════════════════════════════ */

/** replay_stubs.go:77-79 — `FinalizeBlock` returns the stored response,
 *  unchanged, for every request. The request is not read at all: the
 *  reference's parameters are both `_`. */
static int mock_finalize_block(void *vctx,
                               const nodus_abci_request_finalize_block_t *req,
                               nodus_abci_response_finalize_block_t *resp)
{
    nodus_cmt_mock_app_t *m = (nodus_cmt_mock_app_t *)vctx;

    (void)req;
    if (!m || !resp) {
        return CMT_FAULT;
    }
    m->finalize_calls++;
    /* A shallow copy, which is what returning the Go pointer is: the
     * arrays stay the mock's and must outlive the caller's use of
     * `resp` — the same ownership rule every row in this port has
     * (proxy/app_conn.go). */
    *resp = m->resp;
    return CMT_OK;
}

/**
 * The COMMIT of the transaction the host opened before `finalize_block`
 * (D-23 rev 5 (5)). See nodus_witness_cmt_node.h's note on
 * `nodus_cmt_mock_app_t` for why this is NOT BaseApplication's empty
 * answer (application.go:56-58).
 *
 * `retain_height` stays 0: the reference's mock returns an empty
 * `ResponseCommit` and no pruning happens on a replay.
 */
static int mock_commit(void *vctx, nodus_abci_response_commit_t *resp)
{
    nodus_cmt_mock_app_t *m = (nodus_cmt_mock_app_t *)vctx;
    char *err = NULL;

    if (!m || !resp) {
        return CMT_FAULT;
    }
    memset(resp, 0, sizeof(*resp));
    if (!m->db) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "mock Commit: no ledger connection");
        return CMT_FAULT;
    }
    if (sqlite3_get_autocommit(m->db)) {
        /* The host ALWAYS opens the transaction before calling us
         * (nodus_witness_cmt_host.c:1459, :1624). Finding none is a
         * node-local invariant broken, never a peer's doing. */
        QGP_LOG_ERROR(LOG_TAG, "%s", "mock Commit: no open transaction to "
                      "commit — the host's bracket was not entered");
        return CMT_FAULT;
    }
    if (sqlite3_exec(m->db, "COMMIT", NULL, NULL, &err) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "mock Commit: COMMIT failed: %s",
                      err ? err : "?");
        sqlite3_free(err);
        return CMT_FAULT;
    }
    m->commit_calls++;
    return CMT_OK;
}

/** abci/types/application.go:64-66 — `BaseApplication.InitChain` returns
 *  an empty `ResponseInitChain`. */
static int mock_init_chain(void *ctx,
                           const nodus_abci_request_init_chain_t *req,
                           nodus_abci_response_init_chain_t *resp)
{
    (void)ctx;
    (void)req;
    if (!resp) {
        return CMT_FAULT;
    }
    memset(resp, 0, sizeof(*resp));
    return CMT_OK;
}

/** abci/types/application.go:84-95 — `BaseApplication.PrepareProposal`
 *  echoes the request's transactions, stopping at the FIRST one whose
 *  inclusion would push the running total past `MaxTxBytes` (:89-91:
 *  the total is incremented BEFORE the test, so the transaction that
 *  crosses the bound is excluded and the loop breaks). */
static int mock_prepare_proposal(
        void *ctx, const nodus_abci_request_prepare_proposal_t *req,
        nodus_abci_response_prepare_proposal_t *resp)
{
    nodus_cmt_mock_app_t *m = (nodus_cmt_mock_app_t *)ctx;
    int64_t total = 0;
    size_t  i;

    if (!m || !req || !resp) {
        return CMT_FAULT;
    }
    memset(resp, 0, sizeof(*resp));
    for (i = 0; i < req->txs_len; i++) {
        total += (int64_t)req->txs[i].len;                       /* :88 */
        if (total > req->max_tx_bytes) {                         /* :89 */
            break;                                               /* :90 */
        }
    }
    resp->txs     = req->txs;                                    /* :92 */
    resp->txs_len = i;
    return CMT_OK;
}

/** abci/types/application.go:97-99 — ACCEPT. */
static int mock_process_proposal(
        void *ctx, const nodus_abci_request_process_proposal_t *req,
        nodus_abci_response_process_proposal_t *resp)
{
    (void)ctx;
    (void)req;
    if (!resp) {
        return CMT_FAULT;
    }
    memset(resp, 0, sizeof(*resp));
    resp->status = (int32_t)NODUS_ABCI_PROPOSAL_STATUS_ACCEPT;
    return CMT_OK;
}

/** abci/types/application.go:101-103 — an EMPTY `ResponseExtendVote`. */
static int mock_extend_vote(void *ctx,
                            const nodus_abci_request_extend_vote_t *req,
                            nodus_abci_response_extend_vote_t *resp)
{
    (void)ctx;
    (void)req;
    if (!resp) {
        return CMT_FAULT;
    }
    memset(resp, 0, sizeof(*resp));
    return CMT_OK;
}

/** abci/types/application.go:105-109 — status ACCEPT. */
static int mock_verify_vote_extension(
        void *ctx, const nodus_abci_request_verify_vote_extension_t *req,
        nodus_abci_response_verify_vote_extension_t *resp)
{
    (void)ctx;
    (void)req;
    if (!resp) {
        return CMT_FAULT;
    }
    memset(resp, 0, sizeof(*resp));
    resp->status = (int32_t)NODUS_ABCI_VERIFY_STATUS_ACCEPT;
    return CMT_OK;
}

int nodus_cmt_mock_app_build(nodus_cmt_app_t *out, nodus_cmt_mock_app_t *m)
{
    if (!out || !m) {
        return CMT_FAULT;
    }
    memset(out, 0, sizeof(*out));
    out->ctx                   = m;
    out->init_chain            = mock_init_chain;
    out->prepare_proposal      = mock_prepare_proposal;
    out->process_proposal      = mock_process_proposal;
    out->extend_vote           = mock_extend_vote;
    out->verify_vote_extension = mock_verify_vote_extension;
    out->finalize_block        = mock_finalize_block;
    out->commit                = mock_commit;
    return CMT_OK;
}

void nodus_cmt_mock_app_close(nodus_cmt_mock_app_t *m)
{
    if (!m) {
        return;
    }
    free(m->pool_events);
    free(m->pool_attributes);
    free(m->pool_tx_results);
    free(m->pool_validator_updates);
    free(m->arena.buf);
    memset(m, 0, sizeof(*m));
}

int nodus_cmt_mock_app_open(nodus_cmt_mock_app_t *m, nodus_cmt_store_t *store,
                            sqlite3 *db, int64_t height,
                            const uint8_t *info_app_hash,
                            size_t info_app_hash_len, size_t max_txs)
{
    size_t n_events, n_attrs, arena_cap;
    int    rc;

    if (!m || !store || !db || max_txs == 0) {
        return CMT_FAULT;
    }
    memset(m, 0, sizeof(*m));
    m->db = db;

    /* THE POOL BOUNDS. The response being loaded is this node's OWN
     * FinalizeBlock product, written by the ledger application at the
     * height being replayed — never a peer's message. So the bounds
     * below are the application's own, and a stored response above them
     * is a node-local invariant broken (the decoder REFUSES, and this
     * function reports CMT_FAULT):
     *   tx_results        the application's per-request item bound;
     *   validator_updates the validator-set bound the state carries;
     *   events            the ledger application emits NONE
     *                     (nodus_witness_cmt_app.h's "WHAT THIS LANE
     *                     DOES NOT DO YET"), so the pool exists only so
     *                     that a response carrying one decodes rather
     *                     than being silently dropped. */
    n_events  = max_txs + 8u;
    n_attrs   = 4u * n_events;
    arena_cap = (64u * 1024u) + (256u * max_txs);

    m->pool_events = (cmt_pb_event_t *)calloc(n_events, sizeof(cmt_pb_event_t));
    m->pool_attributes = (cmt_pb_event_attribute_t *)
        calloc(n_attrs, sizeof(cmt_pb_event_attribute_t));
    m->pool_tx_results = (cmt_pb_stored_exec_tx_result_t *)
        calloc(max_txs, sizeof(cmt_pb_stored_exec_tx_result_t));
    m->pool_validator_updates = (cmt_pb_validator_update_t *)
        calloc(CMT_VALSET_MAX, sizeof(cmt_pb_validator_update_t));
    m->arena.buf = (uint8_t *)malloc(arena_cap);
    m->arena.cap = arena_cap;
    if (!m->pool_events || !m->pool_attributes || !m->pool_tx_results ||
        !m->pool_validator_updates || !m->arena.buf) {
        nodus_cmt_mock_app_close(m);
        return CMT_FAULT;
    }
    m->storage.events                = m->pool_events;
    m->storage.events_cap            = n_events;
    m->storage.attributes            = m->pool_attributes;
    m->storage.attributes_cap        = n_attrs;
    m->storage.tx_results            = m->pool_tx_results;
    m->storage.tx_results_cap        = max_txs;
    m->storage.validator_updates     = m->pool_validator_updates;
    m->storage.validator_updates_cap = CMT_VALSET_MAX;
    m->storage.arena                 = &m->arena;

    /* replay.go:439 — LoadLastFinalizeBlockResponse(storeBlockHeight). */
    rc = nodus_cmt_ss_load_last_finalize_block_response(store, height,
                                                        &m->storage, &m->resp);
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "no stored FinalizeBlock response at height %"
                      PRId64 " (rc %d) — the \"ran Commit, didn't save the "
                      "state\" branch cannot be replayed", height, rc);
        /* :440-442 returns the store's error and the handshake fails.
         * CMT_REJECT is kept distinct from CMT_FAULT here so the caller
         * can say WHICH happened; both stop the node. */
        nodus_cmt_mock_app_close(m);
        return rc;
    }
    /* :443-449 — the rare upgrade edge case: a response saved without an
     * app hash takes the one the Info handshake returned. Ported because
     * the reference has it; on this chain the application always writes
     * one, so it is expected to be unreachable. */
    if (m->resp.app_hash_len == 0 && info_app_hash && info_app_hash_len > 0) {
        if (info_app_hash_len > CMT_PB_HASH_MAX) {
            nodus_cmt_mock_app_close(m);
            return CMT_FAULT;
        }
        memcpy(m->resp.app_hash, info_app_hash, info_app_hash_len);
        m->resp.app_hash_len = info_app_hash_len;
    }
    return CMT_OK;
}

/* ═══════════════════════════════════════════════════════════════════════
 * The Handshaker — consensus/replay.go:201-565
 * ═══════════════════════════════════════════════════════════════════════ */

/**
 * replay.go:545-553 — `assertAppHashEqualsOneFromBlock`. The reference
 * PANICS; umbrella rev 6's rule maps a node-local invariant to
 * CMT_FAULT, and this one is node-local by construction: both sides come
 * from this node's own database.
 */
static int hs_assert_app_hash_from_block(const uint8_t *app_hash, size_t len,
                                         const cmt_block_t *block)
{
    if (len != block->header.app_hash_len ||
        (len > 0 && memcmp(app_hash, block->header.app_hash, len) != 0)) {
        QGP_LOG_ERROR(LOG_TAG, "block.AppHash does not match AppHash after "
                      "replay at height %" PRId64, block->header.height);
        return CMT_FAULT;
    }
    return CMT_OK;
}

/** replay.go:555-565 — `assertAppHashEqualsOneFromState`. Same class. */
static int hs_assert_app_hash_from_state(const uint8_t *app_hash, size_t len,
                                         const cmt_state_t *state)
{
    if (len != state->app_hash_len ||
        (len > 0 && memcmp(app_hash, state->app_hash, len) != 0)) {
        QGP_LOG_ERROR(LOG_TAG, "state.AppHash does not match AppHash after "
                      "replay (state height %" PRId64 "). Did you reset the "
                      "consensus store without resetting the ledger?",
                      state->last_block_height);
        return CMT_FAULT;
    }
    return CMT_OK;
}

/**
 * `sm.NewBlockExecutor(h.stateStore, h.logger, proxyApp, emptyMempool{},
 * sm.EmptyEvidencePool{}, h.store)` — replay.go:531, and the same
 * collaborators ExecCommitBlock needs at :503.
 *
 * The reference constructs one per `replayBlock` call because Go's
 * constructor allocates nothing; this port's allocates every scratch
 * buffer, so the object is built where the reference builds it and
 * released immediately after. `slots`, `ext_arena`, `wal` and `pv` are
 * NULL: none of the rows reached on a replay path touches them
 * (nodus_witness_cmt_host.c:366-390 stores them without dereferencing,
 * and test_cmt_app.c:804 drives the same construction). PACKAGE W4-X
 * (register R3-W3-C2e-4): `ext_arena` is now a two-element array
 * parameter, and this call still passes a single NULL for the whole
 * pair — not `{NULL, NULL}` — which `nodus_cmt_blockexec_init` treats as
 * "no arenas at all" (both `ctx->ext_arena[0]` and `[1]` stay NULL); this
 * handshaker's throwaway executor never calls `extend_vote`, so the
 * invariant that held before this package (no arena reachable here)
 * still holds after it.
 *
 * THE CLOCKS ARE NOT NULL, and they are not read either. `blockexec_init`
 * refuses a NULL `now` or `mono` outright, so both must be passed. The
 * one reader of `ctx->mono` in the whole host is `host_timer_arm`, the
 * `cmt_cs` seam's ticker row (decision 2026-09-30-monotonic-waits.md);
 * the readers of `ctx->now` are `host_now`, the seam's clock row —
 * neither row reachable from `ExecCommitBlock` or `ApplyBlock`, the only
 * entries a replay uses — and the block time tolerance in
 * `nodus_cmt_validate_block` (cometbft@v0.38.26 state/validation.go:
 * 124-129), which `ApplyBlock` does reach but which reads the clock only
 * when the executor's tolerance is > 0. This executor never gets one:
 * cometbft@v0.38.26 consensus/replay.go:531 builds the Handshaker's
 * executor WITHOUT `BlockExecutorWithBlockTimeTolerance`, so its
 * tolerance is the zero value, and so is this one's
 * (`nodus_cmt_blockexec_init` zeroes it; nothing here sets it). The
 * handshake therefore reads no clock, exactly as the reference's does.
 */
/* The executor's after-ROLLBACK hook (nodus_cmt_blockexec_t.on_rollback),
 * bound to the witness: a chain_config lookup cache warmed inside the
 * rolled-back ledger transaction may hold rows that are gone — cold, so
 * the next lookup re-reads the database (HF-6 red-team round 1
 * close-out). Node-local; a NULL witness is nothing. */
static void node_ledger_rolled_back(void *arg)
{
    nodus_witness_t *w = (nodus_witness_t *)arg;

    if (w) {
        w->chain_config_cache_warm = false;
    }
}

/* The executor's after-block-saved hook (nodus_cmt_blockexec_t.
 * on_block_saved): fires on the witness loop after the COMMIT, the state save
 * and the pruning of a block, with no transaction open. Three node-local jobs
 * share the one slot, none a consensus input:
 *   - HF-9 WP5 shadow run (EVM builds; gated inside by `hf9_shadow`);
 *   - state sync SS-1 snapshot trigger (plan §5.1.4): returns before reading
 *     anything when `w->ss_worker` is NULL (snapshot_interval_epochs 0);
 *   - wallet node list N-a: the finished light block below the saved one is
 *     built once and kept (nodus_witness_lb_keep_after_save). */
static void node_block_saved(void *arg)
{
    nodus_witness_t *w = (nodus_witness_t *)arg;

#ifdef NODUS_EVM_ENABLED
    nodus_witness_v2_shadow_after_commit(w);
#endif
    if (w && w->ss_worker) {
        (void)nodus_ss_worker_after_block(w);
    }
    /* Wallet node list plan 7.3 N-a: keep the light block of the height
     * below the block just saved (it is finished now). A third node-local
     * job of this one slot: it only READS the block and state stores, writes
     * nothing a block, vote or root reads, and returns nothing - a failure
     * is logged inside and never reaches the block. */
    nodus_witness_lb_keep_after_save(w);
}

/* The executor's block-time median rule (nodus_cmt_blockexec_t.
 * median_rule; HF-11 / CometBFT GHSA-xhmq-g59g-c4cv, decision
 * docs/plans/decisions/2026-12-10-cometbft-v0.38.27-median-hf11.md),
 * bound to the witness: STRICT (v0.38.27 MedianTime) when a committed
 * chain_config param-27 (RULESET_GEN_GOV) row is in force at `height` —
 * the block's own height, the generation-8 clock of phase_6b_gen8_edge
 * (nodus_witness_v2_apply.c), which switches the rule set for blocks
 * >= A(HF-11) — else LEGACY (the v0.38.26 rule). Read through
 * nodus_chain_config_get_u64, the cached accessor every other HF gate
 * uses (no new database read on the consensus loop once the cache is
 * warm). An unanswerable read is CMT_FAULT, never a guessed rule. */
static int node_median_rule(void *arg, int64_t height, cmt_median_rule_t *out)
{
    nodus_witness_t *w = (nodus_witness_t *)arg;
    uint64_t         v = 0;
    int              rc;

    if (!w || !out || height < 0) {
        return CMT_FAULT;
    }
    rc = nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_RULESET_GEN_GOV,
                                    (uint64_t)height, 0ULL, &v);
    if (rc < 0) {
        return CMT_FAULT;
    }
    *out = (rc == 0) ? CMT_MEDIAN_RULE_STRICT : CMT_MEDIAN_RULE_LEGACY;
    return CMT_OK;
}

static int hs_exec_open(nodus_cmt_handshaker_t *h, nodus_cmt_app_t *app,
                        nodus_cmt_blockexec_t **out)
{
    nodus_cmt_blockexec_t *be;

    *out = NULL;
    be = (nodus_cmt_blockexec_t *)calloc(1, sizeof(*be));
    if (!be) {
        return CMT_FAULT;
    }
    if (nodus_cmt_blockexec_init(be, h->store, app, &h->nop_mempool,
                                 &h->empty_evpool, NULL, NULL,
                                 h->now, h->now_ctx, h->mono, h->mono_ctx,
                                 NULL, NULL, &h->limits) != CMT_OK) {
        free(be);
        return CMT_FAULT;
    }
    (void)nodus_cmt_blockexec_set_rollback_hook(be, node_ledger_rolled_back,
                                                h->w);
    (void)nodus_cmt_blockexec_set_median_rule_hook(be, node_median_rule,
                                                   h->w);
    *out = be;
    return CMT_OK;
}

static void hs_exec_close(nodus_cmt_blockexec_t *be)
{
    if (be) {
        nodus_cmt_blockexec_release(be);
        free(be);
    }
}

/** store.go:137-167 `LoadBlock(height)` into the handshaker's storage.
 *  The reference panics on a missing block inside `replayBlocks`'
 *  loop (it dereferences the nil); a height the store said it has and
 *  then cannot produce is node-local — CMT_FAULT. */
static int hs_load_block(nodus_cmt_handshaker_t *h, int64_t height,
                         cmt_block_t *out)
{
    bool found = false;

    h->dec_arena.used = 0;
    if (nodus_cmt_bs_load_block(h->store, height, h->dec_buf, h->dec_buf_cap,
                                &h->dec, out, &found) != CMT_OK) {
        return CMT_FAULT;
    }
    if (!found) {
        QGP_LOG_ERROR(LOG_TAG, "the block store has no block at height %"
                      PRId64 " it claims to hold", height);
        return CMT_FAULT;
    }
    return CMT_OK;
}

/**
 * replay.go:525-543 — `replayBlock(state, height, proxyApp)`: the block
 * and its meta from the store, a fresh BlockExecutor over the stubs, and
 * `ApplyBlock(state, meta.BlockID, block)`.
 *
 * `state` is mutated in place; the reference returns a new `sm.State`
 * and its caller assigns it to the same variable (:434, :452, :513).
 */
static int hs_replay_block(nodus_cmt_handshaker_t *h, cmt_state_t *state,
                           int64_t height, nodus_cmt_app_t *app)
{
    nodus_cmt_blockexec_t *be = NULL;
    nodus_cmt_block_meta_t *meta;
    cmt_block_t            *block;
    bool                    found = false;
    int                     rc;

    block = (cmt_block_t *)calloc(1, sizeof(*block));
    meta  = (nodus_cmt_block_meta_t *)calloc(1, sizeof(*meta));
    if (!block || !meta) {
        free(block);
        free(meta);
        return CMT_FAULT;
    }
    rc = hs_load_block(h, height, block);                            /* :526 */
    if (rc != CMT_OK) {
        goto done;
    }
    rc = nodus_cmt_bs_load_block_meta(h->store, height, meta, &found); /* :527 */
    if (rc != CMT_OK || !found) {
        QGP_LOG_ERROR(LOG_TAG, "no block meta at height %" PRId64, height);
        rc = CMT_FAULT;
        goto done;
    }
    rc = hs_exec_open(h, app, &be);                                  /* :531 */
    if (rc != CMT_OK) {
        goto done;
    }
    /* :535 — ApplyBlock, which VALIDATES the block first
     * (execution.go:246) and then applies it inside the host's ledger
     * transaction. A REJECT here means this node's own stored block does
     * not validate against its own stored state: node-local, CMT_FAULT.
     * :536-538's error return makes NewNode fail either way. */
    rc = nodus_cmt_blockexec_apply_block(be, &meta->block_id, block, state);
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "replaying block %" PRId64 " failed (rc %d)",
                      height, rc);
        rc = CMT_FAULT;
        goto done;
    }
    h->nblocks++;                                                    /* :540 */
done:
    hs_exec_close(be);
    free(block);
    free(meta);
    return rc;
}

/**
 * replay.go:462-522 — `replayBlocks(ctx, state, proxyApp, appBlockHeight,
 * storeBlockHeight, mutateState)`.
 *
 * `io_app_hash` carries the reference's local `appHash` in and out: it
 * arrives EMPTY (`var appHash []byte`, :479) and is written by every
 * `ExecCommitBlock`.
 */
static int hs_replay_blocks(nodus_cmt_handshaker_t *h, cmt_state_t *state,
                            nodus_cmt_app_t *app, int64_t app_block_height,
                            int64_t store_block_height, bool mutate_state,
                            uint8_t *io_app_hash, size_t *io_app_hash_len)
{
    nodus_cmt_blockexec_t *be = NULL;
    cmt_block_t           *block;
    int64_t                final_block, first_block, i;
    int                    rc;

    /* :479-480 — appHash starts EMPTY for this function, whatever the
     * caller's Info answer was. */
    *io_app_hash_len = 0;

    final_block = store_block_height;                                /* :481 */
    if (mutate_state) {
        final_block--;                                               /* :483 */
    }
    first_block = app_block_height + 1;                              /* :485 */
    if (first_block == 1) {
        first_block = state->initial_height;                         /* :487 */
    }

    block = (cmt_block_t *)calloc(1, sizeof(*block));
    if (!block) {
        return CMT_FAULT;
    }
    /* ⚠ DEVIATION R3-C1c-3, reported: ONE executor for the whole loop —
     * a stated substitution, not a
     * shape change: the reference calls `sm.ExecCommitBlock(
     * proxyApp.Consensus(), …)` (:503) with no executor at all, but this
     * port's `nodus_cmt_exec_commit_block` needs the scratch its
     * BlockExecutor owns. The collaborators are the ones :503 has
     * (the real application; no mempool, no evidence pool), so nothing
     * the loop can observe differs. */
    rc = hs_exec_open(h, app, &be);
    if (rc != CMT_OK) {
        free(block);
        return rc;
    }
    for (i = first_block; i <= final_block; i++) {                   /* :489 */
        QGP_LOG_INFO(LOG_TAG, "applying block %" PRId64, i);         /* :496 */
        rc = hs_load_block(h, i, block);                             /* :497 */
        if (rc != CMT_OK) {
            goto done;
        }
        if (*io_app_hash_len > 0) {                                  /* :499 */
            rc = hs_assert_app_hash_from_block(io_app_hash, *io_app_hash_len,
                                               block);              /* :500 */
            if (rc != CMT_OK) {
                goto done;
            }
        }
        /* :503 — ExecCommitBlock(proxyApp.Consensus(), block, logger,
         * stateStore, genDoc.InitialHeight). */
        rc = nodus_cmt_exec_commit_block(be, block, h->gendoc->initial_height,
                                         io_app_hash, io_app_hash_len);
        if (rc != CMT_OK) {                                          /* :504-506 */
            QGP_LOG_ERROR(LOG_TAG, "ExecCommitBlock failed at height %" PRId64
                          " (rc %d)", i, rc);
            rc = CMT_FAULT;
            goto done;
        }
        h->nblocks++;                                                /* :508 */
    }
    /* The loop's executor is released BEFORE `replayBlock` builds its
     * own, so the two never hold the ledger at once — the reference's
     * `replayBlock` likewise constructs a fresh executor at :531. */
    hs_exec_close(be);
    be = NULL;

    if (mutate_state) {                                              /* :511 */
        rc = hs_replay_block(h, state, store_block_height, app);     /* :513 */
        if (rc != CMT_OK) {                                          /* :514-516 */
            goto done;
        }
        memcpy(io_app_hash, state->app_hash, state->app_hash_len);   /* :517 */
        *io_app_hash_len = state->app_hash_len;
    }
    rc = hs_assert_app_hash_from_state(io_app_hash, *io_app_hash_len, state);
                                                                     /* :520 */
done:
    hs_exec_close(be);
    free(block);
    return rc;
}

/** types/params.go:328-349 — `(params *ConsensusParams) ToProto()`. All
 *  five sub-messages are non-nil in the reference's literal, so all five
 *  `has_*` flags are true. */
static void hs_params_to_proto(const cmt_consensus_params_t *in,
                               cmt_pb_consensus_params_t *out)
{
    memset(out, 0, sizeof(*out));
    out->has_block    = true;  out->block    = in->block;      /* :330-333 */
    out->has_evidence = true;  out->evidence = in->evidence;   /* :334-338 */
    out->has_validator = true; out->validator = in->validator; /* :339-341 */
    out->has_version  = true;  out->version  = in->version;    /* :342-344 */
    out->has_abci     = true;  out->abci     = in->abci;       /* :345-347 */
}

/**
 * replay.go:320-373 — the `appBlockHeight == 0` InitChain branch.
 *
 * `state` is the replay's working state; `io_app_hash` carries `appHash`
 * in and out (:341).
 */
static int hs_init_chain(nodus_cmt_handshaker_t *h, cmt_state_t *state,
                         nodus_cmt_app_t *app, int64_t state_block_height,
                         uint8_t *io_app_hash, size_t *io_app_hash_len)
{
    nodus_abci_request_init_chain_t  req;
    nodus_abci_response_init_chain_t resp;
    cmt_pb_consensus_params_t        pbparams;
    cmt_validator_t                 *valz = NULL;
    cmt_validator_t                 *vstor = NULL;
    cmt_pb_validator_update_t       *next_vals = NULL;
    cmt_validator_set_t              vset;
    cmt_valset_scratch_t            *scratch = NULL;
    size_t                           n, i;
    int                              rc = CMT_FAULT;

    n = h->gendoc->validators_len;

    /* :321-325 — one `types.NewValidator(val.PubKey, val.Power)` per
     * genesis entry, then `NewValidatorSet(validators)`. The SET's order
     * (ValidatorsByVotingPower, after one IncrementProposerPriority) is
     * what TM2PB then emits, and it is not the document's order — which
     * is why the application's InitChain compares the two lists as
     * MULTISETS (nodus_witness_cmt_app.c's check 3).
     *
     * `vstor` is storage SEPARATE from `valz`: `cmt_validator_set_new`
     * copies the source list into the set's storage, and letting the two
     * alias would be a self-copy. The tests build a set the same way
     * (test_cmt_host.c:692-719 `valset_make`). */
    valz      = (cmt_validator_t *)calloc(n ? n : 1, sizeof(cmt_validator_t));
    vstor     = (cmt_validator_t *)calloc(n ? n : 1, sizeof(cmt_validator_t));
    next_vals = (cmt_pb_validator_update_t *)
        calloc(n ? n : 1, sizeof(cmt_pb_validator_update_t));
    scratch   = (cmt_valset_scratch_t *)calloc(1, sizeof(*scratch));
    if (!valz || !vstor || !next_vals || !scratch) {
        goto done;
    }
    for (i = 0; i < n; i++) {
        if (cmt_validator_new(&h->gendoc->validators[i].pub_key,
                              h->gendoc->validators[i].power,
                              &valz[i]) != CMT_OK) {                 /* :323 */
            QGP_LOG_ERROR(LOG_TAG, "genesis validator %zu is not a validator "
                          "this port can build", i);
            goto done;
        }
    }
    if (cmt_validator_set_init(&vset, vstor, n ? n : 1) != CMT_OK ||
        cmt_validator_set_new(&vset, valz, n, scratch) != CMT_OK) {  /* :325 */
        QGP_LOG_ERROR(LOG_TAG, "%s", "the genesis validator set is not a set "
                      "this port can build");
        goto done;
    }
    /* :326 — types/protobuf.go:75-81 TM2PB.ValidatorUpdates, which is
     * :63-72 TM2PB.ValidatorUpdate per member: {PubKey, VotingPower}. */
    for (i = 0; i < vset.validators_len; i++) {
        next_vals[i].pub_key = vset.validators[i].pub_key;           /* :69 */
        next_vals[i].power   = vset.validators[i].voting_power;      /* :70 */
    }
    hs_params_to_proto(&h->gendoc->consensus_params, &pbparams);     /* :327 */

    /* :328-335 — the six fields RequestInitChain carries, and no more.
     * `app_state_bytes` is EMPTY: this chain's genesis is applied by the
     * derivation, not by the application (D-18 rev 4, D-23 rev 5 (7)),
     * and the version-3 document carries no AppState. */
    memset(&req, 0, sizeof(req));
    req.time = h->gendoc->genesis_time;                              /* :329 */
    if (h->gendoc->chain_id_len > CMT_PB_CHAINID_MAX) {
        goto done;
    }
    memcpy(req.chain_id, h->gendoc->chain_id, h->gendoc->chain_id_len);
    req.chain_id_len          = h->gendoc->chain_id_len;             /* :330 */
    req.initial_height        = h->gendoc->initial_height;           /* :331 */
    req.has_consensus_params  = true;                                /* :332 */
    req.consensus_params      = pbparams;
    req.validators            = next_vals;                           /* :333 */
    req.validators_len        = vset.validators_len;
    req.app_state_bytes.data  = NULL;                                /* :334 */
    req.app_state_bytes.len   = 0;

    memset(&resp, 0, sizeof(resp));
    if (app->init_chain(app->ctx, &req, &resp) != CMT_OK) {          /* :336 */
        QGP_LOG_ERROR(LOG_TAG, "%s", "InitChain was refused by the "
                      "application — the committed genesis state is not the "
                      "one the stored document describes");
        goto done;                                                   /* :337-339 */
    }
    /* :341 */
    if (resp.app_hash_len > CMT_PB_HASH_MAX) {
        goto done;
    }
    memcpy(io_app_hash, resp.app_hash, resp.app_hash_len);
    *io_app_hash_len = resp.app_hash_len;

    if (state_block_height == 0) {                                   /* :343 */
        /* :344-349 — only a NON-EMPTY app hash replaces the document's. */
        if (resp.app_hash_len > 0) {
            memcpy(state->app_hash, resp.app_hash, resp.app_hash_len);
            state->app_hash_len = resp.app_hash_len;
        }
        /* :350-361 — validator updates from InitChain. The C1a
         * application returns NONE (nodus_witness_cmt_app.h's "WHAT THIS
         * LANE DOES NOT DO YET"), and the genesis document's validator
         * list is non-empty on every chain this port can open (the
         * version-3 rules refuse a document without validators), so
         * :358-360's "validator set is nil in genesis and still empty
         * after InitChain" is UNREACHABLE here. It is ported anyway,
         * because a document with no validators is a shape this function
         * must not silently accept if a later wave produces one. */
        if (resp.validators_len > 0) {                               /* :351 */
            cmt_validator_t *changes = (cmt_validator_t *)
                calloc(resp.validators_len, sizeof(cmt_validator_t));

            if (!changes) {
                goto done;
            }
            if (nodus_cmt_pb2tm_validator_updates(resp.validators,
                                                  resp.validators_len,
                                                  changes,
                                                  resp.validators_len)
                != CMT_OK) {                                         /* :352 */
                free(changes);
                QGP_LOG_ERROR(LOG_TAG, "%s", "InitChain returned validator "
                              "updates this port cannot convert");
                goto done;                                           /* :353-355 */
            }
            if (cmt_validator_set_init(&state->validators,
                                       state->storage->validators,
                                       CMT_VALSET_MAX) != CMT_OK ||
                cmt_validator_set_new(&state->validators, changes,
                                      resp.validators_len, scratch)
                    != CMT_OK ||                                     /* :356 */
                cmt_validator_set_init(&state->next_validators,
                                       state->storage->next_validators,
                                       CMT_VALSET_MAX) != CMT_OK ||
                cmt_validator_set_new(&state->next_validators, changes,
                                      resp.validators_len, scratch)
                    != CMT_OK ||
                cmt_validator_set_increment_proposer_priority(
                        &state->next_validators, 1) != CMT_OK) {     /* :357 */
                free(changes);
                goto done;
            }
            free(changes);
        } else if (h->gendoc->validators_len == 0) {                 /* :358 */
            QGP_LOG_ERROR(LOG_TAG, "%s", "validator set is nil in genesis and "
                          "still empty after InitChain");
            goto done;                                               /* :360 */
        }
        if (resp.has_consensus_params) {                             /* :363 */
            cmt_consensus_params_t updated;

            if (cmt_consensus_params_update(&state->consensus_params,
                                            &resp.consensus_params,
                                            &updated) != CMT_OK) {   /* :364 */
                goto done;
            }
            state->consensus_params     = updated;
            state->version.consensus.app = updated.version.app;      /* :365 */
        }
        /* :367-368 — "We update the last results hash with the empty
         * hash, to conform with RFC-6962": merkle.HashFromByteSlices(nil)
         * = crypto/merkle/hash.go:16-18 emptyHash() = H(""). */
        if (cmt_merkle_empty_hash(state->last_results_hash) != CMT_OK) {
            goto done;
        }
        state->last_results_hash_len = CMT_TMHASH_SIZE;
        if (nodus_cmt_ss_save(h->store, state) != CMT_OK) {          /* :369 */
            QGP_LOG_ERROR(LOG_TAG, "%s", "the genesis state could not be "
                          "saved");
            goto done;                                               /* :370 */
        }
    }
    rc = CMT_OK;
done:
    free(valz);
    free(vstor);
    free(next_vals);
    free(scratch);
    return rc;
}

/**
 * replay.go:300-460 — `ReplayBlocksWithContext(ctx, state, appHash,
 * appBlockHeight, proxyApp)`.
 *
 * ── THE FAULT CLASSES, ONCE ────────────────────────────────────────────
 * Five of the reference's exits below are `panic` and three are `return
 * …, err`. All eight become CMT_FAULT, and the reason is the same for
 * every one: the handshake has NO PEER INPUT. Its three heights come
 * from this node's own ledger, its own block store and its own state
 * store, and its genesis document from its own `cmt_state` row. CMT_REJECT
 * in this port is a verdict about somebody else's bytes (umbrella rev 6);
 * there are none here. The `return …, err` cases differ from the panics
 * only in that the reference unwinds instead of aborting — in both,
 * `NewNode` fails and the node does not start, which is what CMT_FAULT
 * means to this function's caller.
 */
static int hs_replay_blocks_with_context(nodus_cmt_handshaker_t *h,
                                         cmt_state_t *state,
                                         nodus_cmt_app_t *app,
                                         int64_t app_block_height,
                                         uint8_t *io_app_hash,
                                         size_t *io_app_hash_len)
{
    int64_t store_block_base   = nodus_cmt_bs_base(h->store);        /* :307 */
    int64_t store_block_height = nodus_cmt_bs_height(h->store);      /* :308 */
    int64_t state_block_height = state->last_block_height;           /* :309 */
    int     rc;

    QGP_LOG_INFO(LOG_TAG, "ABCI replay blocks: app %" PRId64 ", store %" PRId64
                 ", state %" PRId64, app_block_height, store_block_height,
                 state_block_height);

    if (app_block_height == 0) {                                     /* :320 */
        rc = hs_init_chain(h, state, app, state_block_height,
                           io_app_hash, io_app_hash_len);
        if (rc != CMT_OK) {
            return CMT_FAULT;
        }
    }

    /* :376-400 — the edge cases, in the reference's order. */
    if (store_block_height == 0) {                                   /* :377 */
        return hs_assert_app_hash_from_state(io_app_hash, *io_app_hash_len,
                                             state);                 /* :378-379 */
    }
    if (app_block_height == 0 && state->initial_height < store_block_base) {
        /* :381-383 ErrAppBlockHeightTooLow — the app has no state and
         * the block store is truncated above the initial height. */
        QGP_LOG_ERROR(LOG_TAG, "app block height %" PRId64 " is too low for a "
                      "block store based at %" PRId64, app_block_height,
                      store_block_base);
        return CMT_FAULT;
    }
    if (app_block_height > 0 && app_block_height < store_block_base - 1) {
        /* :385-387 ErrAppBlockHeightTooLow. */
        QGP_LOG_ERROR(LOG_TAG, "app block height %" PRId64 " is too far behind "
                      "a block store based at %" PRId64, app_block_height,
                      store_block_base);
        return CMT_FAULT;
    }
    if (store_block_height < app_block_height) {
        /* :389-391 ErrAppBlockHeightTooHigh — "the app should never be
         * ahead of the store (but this is under app's control)". In this
         * port the application IS this node's ledger, so "under the
         * app's control" still means node-local. */
        QGP_LOG_ERROR(LOG_TAG, "the ledger is at height %" PRId64 " but the "
                      "block store only at %" PRId64, app_block_height,
                      store_block_height);
        return CMT_FAULT;
    }
    if (store_block_height < state_block_height) {
        QGP_LOG_ERROR(LOG_TAG, "state block height (%" PRId64 ") > store block "
                      "height (%" PRId64 ")", state_block_height,
                      store_block_height);
        return CMT_FAULT;                                            /* :393-395 */
    }
    if (store_block_height > state_block_height + 1) {
        QGP_LOG_ERROR(LOG_TAG, "store block height (%" PRId64 ") > state block "
                      "height + 1 (%" PRId64 ")", store_block_height,
                      state_block_height + 1);
        return CMT_FAULT;                                            /* :397-399 */
    }

    /* :405-456 — the store is equal to the state, or one ahead. */
    if (store_block_height == state_block_height) {                  /* :406 */
        if (app_block_height < store_block_height) {                 /* :409 */
            /* :411 — replay, no WAL: the state is already at the store. */
            return hs_replay_blocks(h, state, app, app_block_height,
                                    store_block_height, false,
                                    io_app_hash, io_app_hash_len);
        }
        if (app_block_height == store_block_height) {                /* :413 */
            return hs_assert_app_hash_from_state(io_app_hash,
                                                 *io_app_hash_len, state);
                                                                     /* :415-416 */
        }
    } else if (store_block_height == state_block_height + 1) {       /* :419 */
        if (app_block_height < state_block_height) {                 /* :423 */
            /* :426 — replay, leaving the last block to the WAL. */
            return hs_replay_blocks(h, state, app, app_block_height,
                                    store_block_height, true,
                                    io_app_hash, io_app_hash_len);
        }
        if (app_block_height == state_block_height) {                /* :428 */
            /* :429-435 — we never ran Commit; replay the last block with
             * the REAL application. */
            QGP_LOG_INFO(LOG_TAG, "%s", "replay last block using real app");
            rc = hs_replay_block(h, state, store_block_height, app);
            if (rc != CMT_OK) {
                return rc;
            }
            memcpy(io_app_hash, state->app_hash, state->app_hash_len);
            *io_app_hash_len = state->app_hash_len;
            return CMT_OK;
        }
        if (app_block_height == store_block_height) {                /* :437 */
            /* :438-453 — we ran Commit but did not save the state;
             * replay the last block with the MOCK application over the
             * stored response, so the ledger is not committed twice. */
            nodus_cmt_mock_app_t *mock;
            nodus_cmt_app_t       mock_if;

            mock = (nodus_cmt_mock_app_t *)calloc(1, sizeof(*mock));
            if (!mock) {
                return CMT_FAULT;
            }
            rc = nodus_cmt_mock_app_open(mock, h->store, h->store->db,
                                         store_block_height, io_app_hash,
                                         *io_app_hash_len, h->limits.max_txs);
            if (rc != CMT_OK) {                                      /* :440-442 */
                free(mock);
                return CMT_FAULT;
            }
            if (nodus_cmt_mock_app_build(&mock_if, mock) != CMT_OK) { /* :450 */
                nodus_cmt_mock_app_close(mock);
                free(mock);
                return CMT_FAULT;
            }
            QGP_LOG_INFO(LOG_TAG, "%s", "replay last block using mock app");
            rc = hs_replay_block(h, state, store_block_height, &mock_if);
                                                                     /* :452 */
            if (rc == CMT_OK) {
                memcpy(io_app_hash, state->app_hash, state->app_hash_len);
                *io_app_hash_len = state->app_hash_len;
            }
            nodus_cmt_mock_app_close(mock);
            free(mock);
            return rc;
        }
    }
    /* :458-459 — "uncovered case!". */
    QGP_LOG_ERROR(LOG_TAG, "uncovered case! app %" PRId64 ", store %" PRId64
                  ", state %" PRId64, app_block_height, store_block_height,
                  state_block_height);
    return CMT_FAULT;
}

int nodus_cmt_handshaker_init(nodus_cmt_handshaker_t *h,
                              nodus_cmt_store_t *store,
                              const cmt_state_t *state,
                              const cmt_genesis_doc_t *gendoc,
                              nodus_witness_t *w,
                              cmt_now_fn now, void *now_ctx,
                              cmt_mono_fn mono, void *mono_ctx,
                              const nodus_cmt_host_limits_t *limits)
{
    int rc;

    if (!h || !store || !state || !gendoc || !w || !now || !mono ||
        !limits || limits->max_txs == 0 || limits->tx_arena_cap == 0) {
        return CMT_FAULT;
    }
    memset(h, 0, sizeof(*h));
    h->store        = store;                                    /* :216-218 */
    h->gendoc       = gendoc;                                   /* :220     */
    h->w            = w;
    h->now          = now;
    h->now_ctx      = now_ctx;
    h->mono         = mono;
    h->mono_ctx     = mono_ctx;
    h->limits       = *limits;
    h->nblocks      = 0;                                        /* :222     */
    h->nop_mempool  = nodus_cmt_nop_mempool;                    /* :531     */
    h->empty_evpool = nodus_cmt_empty_evpool;

    h->initial_storage = (cmt_state_storage_t *)
        calloc(1, sizeof(cmt_state_storage_t));
    h->initial_state = (cmt_state_t *)calloc(1, sizeof(cmt_state_t));
    if (!h->initial_storage || !h->initial_state) {
        nodus_cmt_handshaker_release(h);
        return CMT_FAULT;
    }
    if (cmt_state_init(h->initial_state, h->initial_storage) != CMT_OK) {
        nodus_cmt_handshaker_release(h);
        return CMT_FAULT;
    }
    /* :217 `initialState: state` — Go copies the struct by value. */
    rc = cmt_state_copy(state, h->initial_state);
    if (rc != CMT_OK) {
        nodus_cmt_handshaker_release(h);
        return rc;
    }

    /* The `LoadBlock` storage (store.go:137-167). */
    h->dec.txs = (cmt_pb_bytes_t *)
        calloc(limits->max_txs, sizeof(cmt_pb_bytes_t));
    h->dec.txs_cap = limits->max_txs;
    h->dec.pb_evidence = (cmt_pb_evidence_t *)
        calloc(limits->max_evidence ? limits->max_evidence : 1,
               sizeof(cmt_pb_evidence_t));
    h->dec.pb_evidence_cap = limits->max_evidence;
    h->dec.evidence = (cmt_pb_evidence_t *)
        calloc(limits->max_evidence ? limits->max_evidence : 1,
               sizeof(cmt_pb_evidence_t));
    h->dec.evidence_cap = limits->max_evidence;
    h->dec.pb_sigs = (cmt_commit_sig_t *)
        calloc(CMT_VALSET_MAX, sizeof(cmt_commit_sig_t));
    h->dec.pb_sigs_cap = CMT_VALSET_MAX;
    h->dec.sigs = (cmt_commit_sig_t *)
        calloc(CMT_VALSET_MAX, sizeof(cmt_commit_sig_t));
    h->dec.sigs_cap = CMT_VALSET_MAX;
    h->dec_arena.buf = (uint8_t *)malloc(limits->tx_arena_cap);
    h->dec_arena.cap = limits->tx_arena_cap;
    h->dec.arena     = &h->dec_arena;
    h->dec_buf       = (uint8_t *)malloc(limits->tx_arena_cap);
    h->dec_buf_cap   = limits->tx_arena_cap;
    if (!h->dec.txs || !h->dec.pb_evidence || !h->dec.evidence ||
        !h->dec.pb_sigs || !h->dec.sigs || !h->dec_arena.buf || !h->dec_buf) {
        nodus_cmt_handshaker_release(h);
        return CMT_FAULT;
    }
    return CMT_OK;
}

void nodus_cmt_handshaker_release(nodus_cmt_handshaker_t *h)
{
    if (!h) {
        return;
    }
    free(h->initial_state);
    free(h->initial_storage);
    free(h->dec.txs);
    free(h->dec.pb_evidence);
    free(h->dec.evidence);
    free(h->dec.pb_sigs);
    free(h->dec.sigs);
    free(h->dec_arena.buf);
    free(h->dec_buf);
    memset(h, 0, sizeof(*h));
}

int nodus_cmt_handshaker_handshake(nodus_cmt_handshaker_t *h,
                                   nodus_cmt_app_t *app)
{
    nodus_cmt_app_info_t info;
    uint8_t              app_hash[CMT_PB_HASH_MAX];
    size_t               app_hash_len;
    int                  rc;

    if (!h || !app || !h->initial_state) {
        return CMT_FAULT;
    }
    /* :250 — the handshake is an ABCI Info on the query connection. */
    if (nodus_cmt_node_app_info(h->w, &info) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "error calling Info");
        return CMT_FAULT;                                            /* :251-253 */
    }
    if (info.last_block_height < 0) {                                /* :256 */
        QGP_LOG_ERROR(LOG_TAG, "got a negative last block height (%" PRId64
                      ") from the app", info.last_block_height);
        return CMT_FAULT;                                            /* :257 */
    }
    memcpy(app_hash, info.last_block_app_hash, info.last_block_app_hash_len);
    app_hash_len = info.last_block_app_hash_len;                     /* :259 */

    QGP_LOG_INFO(LOG_TAG, "ABCI handshake app info: height %" PRId64
                 ", software-version %s, protocol-version %" PRIu64,
                 info.last_block_height,
                 info.version ? info.version : "?", info.app_version);
                                                                     /* :261-266 */
    /* :268-271 — only set the version if there is no existing state. */
    if (h->initial_state->last_block_height == 0) {
        h->initial_state->version.consensus.app = info.app_version;
    }
    /* :274 — replay blocks up to the latest in the block store. */
    rc = hs_replay_blocks_with_context(h, h->initial_state, app,
                                       info.last_block_height,
                                       app_hash, &app_hash_len);
    if (rc != CMT_OK) {                                              /* :275-277 */
        QGP_LOG_ERROR(LOG_TAG, "error on replay (rc %d)", rc);
        return CMT_FAULT;
    }
    QGP_LOG_INFO(LOG_TAG, "completed ABCI handshake — consensus and the "
                 "ledger are synced at height %" PRId64,
                 info.last_block_height);                            /* :279-280 */
    return CMT_OK;
}

/* ═══════════════════════════════════════════════════════════════════════
 * The mempool adapter — mempool/mempool.go:31-102 over cmt_mem
 * ═══════════════════════════════════════════════════════════════════════ */

/** mempool.go:46 — `ReapMaxBytesMaxGas(maxBytes, maxGas) Txs`. */
static int node_mem_reap(void *vctx, int64_t max_bytes, int64_t max_gas,
                         cmt_pb_bytes_t *out, size_t out_cap, size_t *out_len)
{
    nodus_cmt_node_mempool_t *c = (nodus_cmt_node_mempool_t *)vctx;

    if (!c || !c->mem) {
        return CMT_FAULT;
    }
    return cmt_mem_reap_max_bytes_max_gas(c->mem, max_bytes, max_gas, out,
                                          out_cap, out_len);
}

/** mempool.go:57 — `Lock()`. The reference returns nothing; `cmt_mem_lock`
 *  returns what clist_mempool.go:156 LOGS (whether `recheckFull`
 *  flipped), which this row discards exactly as the reference's caller
 *  does. */
static void node_mem_lock(void *vctx)
{
    nodus_cmt_node_mempool_t *c = (nodus_cmt_node_mempool_t *)vctx;

    if (c && c->mem) {
        (void)cmt_mem_lock(c->mem);
    }
}

/** mempool.go:60 — `Unlock()`. */
static void node_mem_unlock(void *vctx)
{
    nodus_cmt_node_mempool_t *c = (nodus_cmt_node_mempool_t *)vctx;

    if (c && c->mem) {
        cmt_mem_unlock(c->mem);
    }
}

/** mempool.go:68-74 — `Update(height, txs, txResults, preCheck, postCheck)`. */
static int node_mem_update(void *vctx, int64_t height,
                           const cmt_pb_bytes_t *txs, size_t txs_len,
                           const cmt_pb_stored_exec_tx_result_t *tx_results,
                           size_t tx_results_len, nodus_cmt_pre_check_t pre,
                           nodus_cmt_post_check_t post)
{
    nodus_cmt_node_mempool_t *c = (nodus_cmt_node_mempool_t *)vctx;
    cmt_mem_pre_check_t       pre_fn;
    cmt_mem_post_check_t      post_fn;
    size_t                    i;

    if (!c || !c->mem) {
        return CMT_FAULT;
    }
    if (tx_results_len > c->det_cap) {
        /* The results are this node's own FinalizeBlock product and the
         * pool is sized to the executor's transaction bound; more of
         * them than that is a node-local invariant broken. */
        QGP_LOG_ERROR(LOG_TAG, "mempool update: %zu results exceed the %zu the "
                      "adapter is sized for", tx_results_len, c->det_cap);
        return CMT_FAULT;
    }
    /* The STORED eight-field result carries the deterministic four in
     * `.det` (cmt_pb_store.h:270-278), which is the form
     * `cmt_mem_update` takes (clist_mempool.go:603 reads only `Code`). */
    for (i = 0; i < tx_results_len; i++) {
        c->det[i] = tx_results[i].det;
    }
    /* state/tx_filter.go:10-26's two closures, rebuilt from the captured
     * values the host row hands over. Their storage is the context's, not
     * this frame's: the mempool KEEPS the pair (clist_mempool.go:595-600)
     * and calls it on every later CheckTx. */
    if (cmt_mem_pre_check_max_bytes(pre.max_bytes, &c->pre_storage, &pre_fn)
            != CMT_OK ||
        cmt_mem_post_check_max_gas(post.max_gas, &c->post_storage, &post_fn)
            != CMT_OK) {
        return CMT_FAULT;
    }
    return cmt_mem_update(c->mem, height, txs, txs_len, c->det,
                          tx_results_len, &pre_fn, &post_fn);
}

/** mempool.go:81 — `FlushAppConn()`. */
static int node_mem_flush_app_conn(void *vctx)
{
    nodus_cmt_node_mempool_t *c = (nodus_cmt_node_mempool_t *)vctx;
    cmt_mem_error_t           err;

    if (!c || !c->mem) {
        return CMT_FAULT;
    }
    cmt_mem_error_init(&err);
    return cmt_mem_flush_app_conn(c->mem, &err);
}

static void node_mem_table(nodus_cmt_mempool_if_t *t,
                           nodus_cmt_node_mempool_t *c)
{
    memset(t, 0, sizeof(*t));
    t->ctx                    = c;
    t->reap_max_bytes_max_gas = node_mem_reap;
    t->lock                   = node_mem_lock;
    t->unlock                 = node_mem_unlock;
    t->update                 = node_mem_update;
    t->flush_app_conn         = node_mem_flush_app_conn;
}

/* ═══════════════════════════════════════════════════════════════════════
 * The genesis document — node/setup.go:551-611
 * ═══════════════════════════════════════════════════════════════════════ */

/**
 * `LoadStateFromDBOrGenesisDocProvider` (setup.go:556-587) with the port's
 * substitutions, in the reference's ORDER.
 *
 * :561 `loadGenesisDoc(stateDB)` is the ROW PROBE plus
 * `nodus_witness_v2_gen_stored_doc` — the canonical-strict reader of
 * D-18 rev 5 (3) (rev 5 is PROPOSED; rev 4 is the APPROVED revision).
 * The reader is the same four checks the chain-id
 * accessor runs, because it IS that accessor's body (gen.c).
 *
 * ── THE THREE-WAY TABLE OF `loadGenesisDoc` (setup.go:589-603) ─────────
 * The reference distinguishes THREE outcomes, and only ONE of them
 * reaches the provider. This port must distinguish them too, because
 * `..._stored_doc` answers -1 for all three (an absent row and every one
 * of the four refusals), and treating a refused row as an absent one
 * would let a provider OVERWRITE a stored document — a thing the
 * reference cannot do at all:
 *
 *   · `db.Get` FAILS (:590-593 `panic(err)`) → CMT_FAULT. A read error on
 *     this node's own database is node-local, so it is a FAULT and not a
 *     REJECT (umbrella rev 6). Here: `nodus_cmt_store_get` != CMT_OK.
 *   · THE ROW IS ABSENT (:594-596, `len(b) == 0` → an error the CALLER
 *     turns into the provider call at :563) → the provider path below.
 *     Here: `nodus_cmt_store_get` returns CMT_OK with `*out_len == 0`,
 *     which is the store's own rendering of `len(bz) == 0`
 *     (nodus_witness_cmt_store.c:107-109).
 *   · THE ROW IS PRESENT AND UNREADABLE (:597-601, `panic` on the
 *     unmarshal error) → CMT_FAULT, the provider is NOT consulted and
 *     NOTHING is written. Here: a present row that any of the four checks
 *     refuses. The reference panics rather than replacing the document
 *     because a chain's genesis is not a thing a start-up argument may
 *     silently change, and neither is it here.
 *
 * :563 the provider is `opts->genesis_doc_bytes`, and it is therefore
 * consulted ONLY in the second case — a document that is already stored
 * is authority, readable or not.
 *
 * ── HOW THE PROVIDER'S BYTES ARE ACCEPTED, AND WHY IN THAT ORDER ───────
 * ⚠ DEVIATION R3-C1c-4, reported. It applies to the ABSENT-ROW case
 * ONLY: nothing below runs when a row is present.
 * The reference validates the provided document IN MEMORY (:567-571
 * `ValidateAndComplete`) and then saves it (:574). This port's acceptance
 * test is `..._stored_doc`, which reads the ROW — there is no in-memory
 * form of it, and writing a second composition of the four checks here
 * would be a second reader of one rule (the thing D-18 rev 5 (3) exists
 * to prevent). So the bytes are written inside a transaction, read back
 * through the ONE reader, and the transaction is ROLLED BACK if the
 * reader refuses. Nothing is ever stored that would not have passed, so
 * the observable outcome is the reference's; only the order inside the
 * refusal path differs, and it differs so that one rule keeps one
 * implementation.
 */
static int node_load_genesis_doc(nodus_cmt_node_t *n,
                                 const nodus_cmt_node_opts_t *opts)
{
    const uint8_t *row     = NULL;
    size_t         row_len = 0;
    char          *err     = NULL;
    int            rc;

    /* :590 `b, err := db.Get(genesisDocKey)` — the SAME reader, the same
     * table and the same key the canonical-strict loader itself reads
     * with (nodus_witness_v2_gen.c:2600-2605), so "present" here means
     * exactly what it means there. */
    if (nodus_cmt_store_get(&n->store, /*state_table=*/true,
                            NODUS_V2_GEN_GENESIS_DOC_KEY, &row, &row_len)
        != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the genesis document row could not be "
                      "read from this chain's database");
        return CMT_FAULT;                                            /* :591-593 */
    }

    if (row_len > 0) {
        /* A ROW EXISTS. Whatever it says, this chain's genesis is stored
         * and the provider is out of the picture (:597-602). `row` is a
         * pointer into a live statement and the loader below steps its
         * own; it is not touched again. */
        rc = nodus_witness_v2_gen_stored_doc(n->w, n->gen_cfg, &n->gen_allocs);
        if (rc != 0) {
            free(n->gen_allocs);
            n->gen_allocs = NULL;
            /* :598-600 `panic(...)`. The row is LEFT AS IT IS: a start-up
             * argument does not get to replace a chain's genesis
             * document, and the operator is told which row to look at. */
            QGP_LOG_ERROR(LOG_TAG,
                          "this chain's stored genesis document (%zu bytes "
                          "under \"%s\") is not one this build accepts — "
                          "refusing to start, and leaving it untouched",
                          row_len, NODUS_V2_GEN_GENESIS_DOC_KEY);
            return CMT_FAULT;
        }
        return CMT_OK;                                               /* :561 */
    }

    /* :594-596 — the row is absent, so the caller consults the provider
     * (:563). */
    if (!opts->genesis_doc_bytes || opts->genesis_doc_len == 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s",
                      "this chain has no stored genesis document and no "
                      "document was supplied — refusing to start");
        return CMT_FAULT;                                            /* :564-566 */
    }
    if (sqlite3_exec(n->w->db, "BEGIN IMMEDIATE", NULL, NULL, &err)
        != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "genesis document: BEGIN IMMEDIATE failed: %s",
                      err ? err : "?");
        sqlite3_free(err);
        return CMT_FAULT;
    }
    /* :574 / :606-611 saveGenesisDoc — `db.SetSync(genesisDocKey, b)`. */
    if (nodus_cmt_store_set(&n->store, /*state_table=*/true,
                            NODUS_V2_GEN_GENESIS_DOC_KEY,
                            opts->genesis_doc_bytes,
                            opts->genesis_doc_len) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the supplied genesis document could not "
                      "be stored");
        (void)sqlite3_exec(n->w->db, "ROLLBACK", NULL, NULL, NULL);
        n->w->chain_config_cache_warm = false;   /* see below */
        return CMT_FAULT;
    }
    /* :567-571 ValidateAndComplete, as the four checks of D-18 rev 5 (3)
     * (PROPOSED) — read back through the ONE reader (see the function
     * header). */
    rc = nodus_witness_v2_gen_stored_doc(n->w, n->gen_cfg, &n->gen_allocs);
    if (rc != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the supplied genesis document is not one "
                      "this build accepts — nothing was stored");
        free(n->gen_allocs);
        n->gen_allocs = NULL;
        (void)sqlite3_exec(n->w->db, "ROLLBACK", NULL, NULL, NULL);
        /* HF-6 red-team round 1 close-out: a chain_config lookup cache
         * warmed inside the rolled-back transaction may hold rows that
         * are gone — cold, so the next lookup re-reads the database */
        n->w->chain_config_cache_warm = false;
        return CMT_FAULT;                                            /* :572 */
    }
    if (sqlite3_exec(n->w->db, "COMMIT", NULL, NULL, &err) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "genesis document: COMMIT failed: %s",
                      err ? err : "?");
        sqlite3_free(err);
        /* A failed COMMIT can leave the transaction open; close it so the
         * caller's release does not run against one. */
        (void)sqlite3_exec(n->w->db, "ROLLBACK", NULL, NULL, NULL);
        n->w->chain_config_cache_warm = false;   /* as above */
        free(n->gen_allocs);
        n->gen_allocs = NULL;
        return CMT_FAULT;                                            /* :575-577 */
    }
    QGP_LOG_INFO(LOG_TAG, "%s", "the supplied genesis document was accepted "
                 "and stored");
    return CMT_OK;
}

/* ═══════════════════════════════════════════════════════════════════════
 * The node — node/node.go:283-421
 * ═══════════════════════════════════════════════════════════════════════ */

void nodus_cmt_node_release(nodus_cmt_node_t *n)
{
    if (!n) {
        return;
    }
    /* Reverse construction order. The state machine stops FIRST so that
     * nothing writes to the WAL after it is closed. */
    if (n->cs_ready) {
        if (n->cs_started) {
            (void)cmt_cs_stop(n->cs);          /* state.go:432-441 OnStop */
            n->cs_started = false;
        }
        cmt_cs_free(n->cs);
        n->cs_ready = false;
    }
    free(n->cs);
    n->cs = NULL;
    free(n->cs_storage);
    n->cs_storage = NULL;
    free(n->cs_scratch_storage);
    n->cs_scratch_storage = NULL;

    if (n->wal_open) {
        /* delta 7, item A — UNBIND before CLOSE: `ctx->wal` must never
         * point at a WAL object this call is about to close underneath
         * it, even transiently. `nodus_cmt_blockexec_set_wal(n->be,
         * NULL)` is the host's own nilWAL rebinding, mirroring the
         * reference's construction-time state (state.go:174,
         * `cs.wal = nilWAL{}`) — safe to call even before `n->be_ready`
         * (the setter only NULL-checks `ctx` itself); if `n->be` is
         * NULL entirely (an early init failure), there is nothing to
         * unbind. */
        if (n->be) {
            (void)nodus_cmt_blockexec_set_wal(n->be, NULL);
        }
        nodus_cmt_wal_close(&n->wal);          /* wal.go:164-173 OnStop,
                                                * FlushAndSync at :166   */
        n->wal_open = false;
    }
    if (n->be_ready) {
        nodus_cmt_blockexec_release(n->be);
        n->be_ready = false;
    }
    /* the snapshot worker (state sync SS-1): after the executor, so its hook
     * can no longer fire; joins the thread after the running job */
    if (n->w && n->w->ss_worker) {
        nodus_ss_worker_free(n->w->ss_worker);
        n->w->ss_worker = NULL;
    }
    free(n->be);
    n->be = NULL;
    if (n->slots) {
        int k;

        for (k = 0; k < CMT_CS_BLOCK_SLOTS; k++) {
            free(n->slots->parts[k]);
            free(n->slots->payload[k]);
            free(n->slots->part_bytes[k]);   /* package C2e, R3-A-5 */
        }
        free(n->slots->marshal_parts);
        free(n->slots->marshal_scratch);
        free(n->slots);
        n->slots = NULL;
    }
    /* PACKAGE W4-X (register R3-W3-C2e-4): two arenas, freed both. */
    free(n->ext_arena[0].buf);
    n->ext_arena[0].buf = NULL;
    n->ext_arena[0].cap = 0;
    free(n->ext_arena[1].buf);
    n->ext_arena[1].buf = NULL;
    n->ext_arena[1].cap = 0;

    if (n->mem_ready) {
        cmt_mem_free(n->mem);
        n->mem_ready = false;
    }
    free(n->mem);
    n->mem = NULL;
    free(n->mem_ctx.det);
    n->mem_ctx.det = NULL;

    if (n->pv_file_open) {
        nodus_cmt_privval_close(&n->pv_file);
        n->pv_file_open = false;
    }
    free(n->pv);
    n->pv = NULL;

    /* ORCHESTRATOR delta 1, item B — the application context now owns
     * heap arrays of its own (nodus_cmt_app_ledger_init); release them
     * before freeing the context struct itself. NULL-safe. */
    nodus_cmt_app_ledger_release(n->app_ctx);
    free(n->app_ctx);
    n->app_ctx = NULL;

    nodus_cmt_evbind_release(n->evbind);
    free(n->evbind);
    n->evbind = NULL;
    free(n->state);
    n->state = NULL;
    free(n->state_storage);
    n->state_storage = NULL;
    free(n->gvals);
    n->gvals = NULL;
    free(n->gen_allocs);
    n->gen_allocs = NULL;
    free(n->gen_cfg);
    n->gen_cfg = NULL;

    if (n->store_ready) {
        nodus_cmt_store_release(&n->store);
        n->store_ready = false;
    }
    memset(n, 0, sizeof(*n));
}

/**
 * ORCHESTRATOR delta 1, item B — the SAME byte-bound derivation
 * nodus_witness_cmt_app.c's nodus_cmt_app_ledger_init runs for its own
 * `env_bound`: MaxDataBytes (types/block.go:281-300, ported as
 * cmt_max_data_bytes_no_evidence) at the smallest possible committee
 * (vals_count = 1, the largest possible byte budget and therefore the
 * safe upper bound for an array/limit sized once and never revisited as
 * the committee grows), divided by an envelope's own framing minimum
 * (DNA_ENV_FIXED_HEAD + DNA_ENV_LEG_HDR_LEN = 43 + 30 = 73 bytes,
 * env_wire.h:198-199 — smaller by two orders of magnitude than a
 * claim's own minimum, so envelope-only is always the worst case for
 * TOTAL item count). Factored here, not duplicated, because
 * `nodus_cmt_node_init` needs this value TWICE (the default and the
 * ceiling check) before `n->app_ctx` exists to read it from.
 * @return CMT_OK with `*out` the derived bound; CMT_FAULT on a
 *         `block_max_bytes` too small to be believed or an arithmetic
 *         failure.
 */
static int node_derive_env_bound(int64_t block_max_bytes, size_t *out)
{
    int64_t max_data_bytes = 0;
    int64_t min_env_proto  = 0;

    if (!out) {
        return CMT_FAULT;
    }
    *out = 0;
    if (block_max_bytes <= 0) {
        return CMT_FAULT;
    }
    if (cmt_max_data_bytes_no_evidence(block_max_bytes, (int64_t)1,
                                       &max_data_bytes) != CMT_OK ||
        max_data_bytes <= 0) {
        return CMT_FAULT;
    }
    min_env_proto = nodus_cmt_compute_proto_size_for_tx(
        (size_t)(DNA_ENV_FIXED_HEAD + DNA_ENV_LEG_HDR_LEN));
    if (min_env_proto <= 0) {
        return CMT_FAULT;
    }
    *out = (size_t)(max_data_bytes / min_env_proto);
    return (*out > 0) ? CMT_OK : CMT_FAULT;
}

/** The three block slots of cmt_cs.h "OWNERSHIP" (1) plus the proposer's
 *  own marshal target. `payload_cap` must cover `Block.MaxBytes`, which
 *  is what `limits.tx_arena_cap` is (see the header's DETERMINISM note
 *  on `nodus_cmt_node_opts_t.limits`).
 *
 *  PACKAGE C2e (register R3-A-5): each of the three slots ALSO gets a
 *  `part_bytes[k]` store, sized `parts_cap * CMT_BLOCK_PART_SIZE_BYTES`
 *  (cmt_cs.h's field comment) — essentially the SAME size as `payload[k]`
 *  (both are bounded by `payload_cap`, since `parts_cap` is derived from
 *  it), so this roughly DOUBLES the per-slot memory: ≈ 22 MB
 *  (`payload_cap`, this node's `tx_arena_cap`) for the assembled image
 *  plus ≈ 22 MB for the per-part store, times three slots, ≈ 132 MB
 *  total — against the 1 MiB the receive arena now costs (package C2e's
 *  bound, down from the pre-package 64 MiB runway). Bound with
 *  `cmt_part_set_bind_payload_store` by `cs_new_part_set_from_header`
 *  (cmt_cs.c), never here directly. */
static int node_slots_alloc(nodus_cmt_node_t *n)
{
    size_t payload_cap = n->limits.tx_arena_cap;
    size_t parts_cap   = (payload_cap / (size_t)CMT_BLOCK_PART_SIZE_BYTES) + 1u;
    size_t part_bytes_cap;
    int    k;

    if (parts_cap > (size_t)CMT_PART_SET_MAX_PARTS) {
        parts_cap = (size_t)CMT_PART_SET_MAX_PARTS;
    }
    part_bytes_cap = parts_cap * (size_t)CMT_BLOCK_PART_SIZE_BYTES;
    n->slots = (cmt_cs_slots_t *)calloc(1, sizeof(*n->slots));
    if (!n->slots) {
        return CMT_FAULT;
    }
    for (k = 0; k < CMT_CS_BLOCK_SLOTS; k++) {
        n->slots->parts[k] = (cmt_part_t *)calloc(parts_cap, sizeof(cmt_part_t));
        n->slots->parts_cap[k] = parts_cap;
        n->slots->payload[k] = (uint8_t *)malloc(payload_cap);
        n->slots->payload_cap[k] = payload_cap;
        n->slots->part_bytes[k] = (uint8_t *)malloc(part_bytes_cap);
        n->slots->part_bytes_cap[k] = part_bytes_cap;
        if (!n->slots->parts[k] || !n->slots->payload[k] ||
            !n->slots->part_bytes[k]) {
            return CMT_FAULT;
        }
    }
    n->slots->marshal_parts = (cmt_part_t *)calloc(parts_cap, sizeof(cmt_part_t));
    n->slots->marshal_parts_cap = parts_cap;
    n->slots->marshal_scratch = (uint8_t *)malloc(payload_cap);
    n->slots->marshal_scratch_cap = payload_cap;
    if (!n->slots->marshal_parts || !n->slots->marshal_scratch) {
        return CMT_FAULT;
    }
    return CMT_OK;
}

/* tokenomics-v3 P1 (D-5) — the real `TxsAvailable` consumer. Fires from
 * inside the mempool's CheckTx path (cmt_mem.h "the channel's reader");
 * `cmt_cs_notify_txs_available` (shared/dnac/cmt_cs.c:895-899) only sets
 * `cs->txs_available = true` — no re-entry into the mempool, no lock, no
 * further call. `ctx` is the node itself: `n->cs` is bound at step 9
 * below (cmt_cs_init), AFTER this callback is merely REGISTERED here at
 * step 7a — it does not need to be bound yet, only by the time a
 * transaction can actually reach CheckTx, which is after
 * nodus_cmt_node_init has returned. A NULL `n->cs` at fire time is
 * therefore unreachable in production; logged, not dereferenced, if it
 * ever is. No consensus value moves (clist_mempool.go:510-521 ->
 * state.go:1028). */
static void node_txs_available_cb(void *ctx)
{
    nodus_cmt_node_t *n = (nodus_cmt_node_t *)ctx;

    if (!n || !n->cs) {
        QGP_LOG_ERROR(LOG_TAG, "%s",
                      "TxsAvailable fired with no bound consensus state "
                      "— dropping the signal");
        return;
    }
    cmt_cs_notify_txs_available(n->cs);
}

/* HF-10 (plan §4.4): the evidence pool is active when the generation of the
 * COMMITTED registry is >= NODUS_RT_GEN_SLASH — the reader phase 6d' uses
 * (nodus_witness_v2_key_generation). A read failure is CMT_FAULT, never
 * "inactive". Called outside any open block transaction (WP0 note U-15). */
static int node_ev_active(void *ctx, bool *active)
{
    uint32_t gen = 0;

    *active = false;
    if (ctx == NULL ||
        nodus_witness_v2_key_generation((nodus_witness_t *)ctx, &gen) != 0) {
        return CMT_FAULT;
    }
    *active = gen >= NODUS_RT_GEN_SLASH;
    return CMT_OK;
}

int nodus_cmt_node_init(nodus_cmt_node_t *n, nodus_witness_t *w,
                        const nodus_cmt_node_opts_t *opts)
{
    nodus_cmt_handshaker_t *hs = NULL;
    cmt_valset_scratch_t   *scratch = NULL;
    cmt_lss_t              *lss = NULL;
    /* PACKAGE W4-X (register R3-W3-C2e-4): the two arenas' addresses,
     * handed to both the block executor and cmt_cs so they share the
     * identical pair — the storage itself is `n->ext_arena[2]`. */
    cmt_pb_arena_t         *ext_arena_pair[2];
    int                     rc = CMT_FAULT;

    if (!n || !w || !w->db || !opts || !opts->now || !opts->mono ||
        !opts->privval_state_path || !opts->privval_state_path[0]) {
        return CMT_FAULT;
    }
    memset(n, 0, sizeof(*n));
    n->w        = w;
    n->now      = opts->now;
    n->now_ctx  = opts->now_ctx;
    n->mono     = opts->mono;
    n->mono_ctx = opts->mono_ctx;

    /* ── 1. node.go:294-301 — initDBs + NewStore ──────────────────────
     * `DiscardABCIResponses` is false, config/config.go:1175's default
     * — and it MUST be: the Handshaker's "ran Commit, didn't save the
     * state" branch replays through the stored response. */
    if (nodus_cmt_store_init(&n->store, w->db, /*discard=*/false) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the Comet stores could not be opened");
        goto fail;
    }
    n->store_ready = true;

    /* ── 2. node.go:303 — LoadStateFromDBOrGenesisDocProvider ────────── */
    n->gen_cfg = (nodus_v2_gen_config_t *)calloc(1, sizeof(*n->gen_cfg));
    if (!n->gen_cfg) {
        goto fail;
    }
    if (node_load_genesis_doc(n, opts) != CMT_OK) {
        goto fail;
    }
    n->gvals = (cmt_genesis_validator_t *)
        calloc(NODUS_V2_GEN_MAX_VALIDATORS, sizeof(cmt_genesis_validator_t));
    if (!n->gvals) {
        goto fail;
    }
    /* setup.go:568 `genDoc.ValidateAndComplete()` — inside
     * `nodus_witness_v2_gen_to_cmt_doc`, which projects the version-3
     * document onto the port's `cmt_genesis_doc_t` and runs
     * types/genesis.go:69-106 over it. */
    if (nodus_witness_v2_gen_to_cmt_doc(n->gen_cfg, &n->doc, n->gvals,
                                        NODUS_V2_GEN_MAX_VALIDATORS) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the stored genesis document is not a "
                      "document this port can complete");
        goto fail;
    }

    /* The capacity bounds every allocation below is sized from. */
    n->limits = opts->limits;
    if (n->limits.tx_arena_cap == 0) {
        int64_t mb = n->doc.consensus_params.block.max_bytes;

        if (mb <= 0) {
            QGP_LOG_ERROR(LOG_TAG, "the genesis document's Block.MaxBytes is %"
                          PRId64 " — there is no block size to size for", mb);
            goto fail;
        }
        n->limits.tx_arena_cap = (size_t)mb;
    }
    /* ── ORCHESTRATOR delta 1, item B — max_txs follows the SAME
     * byte-bound derivation nodus_witness_cmt_app.c's
     * nodus_cmt_app_ledger_init runs for its own env_bound: MaxDataBytes
     * at the smallest possible committee, divided by an envelope's
     * 73-byte framing minimum (node_derive_env_bound, above).
     * Recomputed HERE rather than read from n->app_ctx->env_bound
     * because the application is not built yet at this point in this
     * function (node.go's own order: limits before
     * createAndStartProxyAppConns). Both computations share the SAME
     * static helper now, so there is no second formula to drift. */
    {
        size_t derived_env_bound = 0;

        if (node_derive_env_bound(n->doc.consensus_params.block.max_bytes,
                                  &derived_env_bound) != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "%s",
                          "the byte-bound executor transaction bound could "
                          "not be derived from this chain's Block.MaxBytes");
            goto fail;
        }
        if (n->limits.max_txs == 0) {
            n->limits.max_txs = derived_env_bound;
        }
        /* INVARIANT (found by C1a), delta 1 form: the application
         * REFUSES a FinalizeBlock request above its OWN env_bound
         * (the SAME derived_env_bound, since both call the same
         * helper), so an executor sized larger would build blocks its
         * own application faults on. This can only fail when a caller
         * supplied opts->limits.max_txs explicitly with a value this
         * chain's own consensus params could never produce. */
        if (n->limits.max_txs > derived_env_bound) {
            QGP_LOG_ERROR(LOG_TAG, "the executor's transaction bound %zu is "
                          "above the application's derived bound %zu",
                          n->limits.max_txs, derived_env_bound);
            goto fail;
        }
    }
    if (n->limits.max_evidence == 0) {
        n->limits.max_evidence = NODE_DEFAULT_MAX_EVIDENCE;
    }

    /* ── THE CONSENSUS CONFIG ─────────────────────────────────────────
     * Built here rather than at `createConsensusReactor` because the
     * reference's `config` is a PARAMETER of NewNodeWithContext
     * (node.go:284) and is read before then — `WaitForTxs()` at
     * setup.go:252 decides whether the mempool signals, which happens
     * earlier than :395. It is a pure function of compile-time values,
     * so building it early changes nothing.
     *
     * `cmt_config_default` is config/config.go:1034-1052 verbatim; the
     * project overrides exactly the two values D-4 rev 3 (4) names —
     * both cometbft NODE settings, both compile-time constants of this
     * build (changed only by a build plus a stop-all deploy). The old
     * lane's `DNAC_CFG_BLOCK_INTERVAL_SEC` (param 2) has NO effect on
     * this lane and is not read. */
    if (cmt_config_default(&n->config) != CMT_OK) {
        goto fail;
    }
    /* tokenomics-v3 P1 round 5 (operator decision S-7, decision file §1
     * line 57's 2026-09-23 note: "Commit beklemesi 5 saniye. (2026-09-23:
     * hedef epoch ~ 60 dk -> düğüm ayarı 4 saniye; operatör)"): 5000 -> 4000. */
    n->config.timeout_commit               = 4000 * CMT_MILLISECOND;
    n->config.create_empty_blocks_interval = 60000 * CMT_MILLISECOND;
    /* cometbft@v0.38.26 config/config.go:1117-1157 — the checks the
     * reference's config loader runs, on the values just built. The
     * tolerance keeps the reference's 60 s default (:1050); :1153-1155
     * refuses a zero or negative one. Refusal stops the node here, before
     * anything is opened. */
    if (cmt_config_validate_basic(&n->config) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the consensus configuration is "
                      "invalid (ConsensusConfig.ValidateBasic)");
        goto fail;
    }
    /* The store's SeenCommit window = this config's
     * `double_sign_check_height` (decision 2026-10-03-block-pruning-7-
     * paydays.md item 2; nodus_witness_cmt_store.c `save_block_to_batch`).
     * Set here, after the config is final and before the handshake —
     * the first point at which this node could save a block. */
    if (nodus_cmt_bs_set_seen_commit_window(
            &n->store, n->config.double_sign_check_height) != CMT_OK) {
        goto fail;
    }

    /* node.go:303's second product — `stateStore.LoadFromDBOrGenesisDoc`
     * (setup.go:581, state/store.go:136-151). */
    n->state_storage = (cmt_state_storage_t *)
        calloc(1, sizeof(cmt_state_storage_t));
    n->state   = (cmt_state_t *)calloc(1, sizeof(cmt_state_t));
    scratch    = (cmt_valset_scratch_t *)calloc(1, sizeof(*scratch));
    if (!n->state_storage || !n->state || !scratch) {
        goto fail;
    }
    if (cmt_state_init(n->state, n->state_storage) != CMT_OK) {
        goto fail;
    }
    /* ⚠ THE CLOCK IS PASSED AS NULL, DELIBERATELY. The only clock under
     * this call is `ValidateAndComplete`'s genesis_time completion
     * (cmt_genesis.c:145-155, genesis.go:101-103), and D-18 rev 2 makes
     * genesis_time MANDATORY on this chain, so reaching it means the
     * stored document is malformed. With NULL that branch is a CMT_FAULT
     * instead of an invented time — the same argument, and the same
     * argument value, as the two call sites that already exist
     * (nodus_witness_v2_gen.c:2570, test_cmt_app.c:810). The node's own
     * `n->now` is for the vote stamp and the other stamps (its timeouts
     * run on `n->mono`, decision 2026-09-30-monotonic-waits.md), never
     * for this. */
    rc = nodus_cmt_ss_load_from_db_or_genesis_doc(&n->store, &n->doc,
                                                  NULL, NULL,
                                                  scratch, n->state);
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "the state could not be loaded or made from "
                      "the genesis document (rc %d)", rc);
        goto fail;
    }
    /* Node-local block retention floor (decision 2026-10-03-block-pruning-
     * 7-paydays.md item 1), checked against the chain's STORED consensus
     * params — the live ones: this application never returns a
     * consensus-param update (nodus_witness_cmt_app.c, InitChain and
     * FinalizeBlock both answer `has_consensus_param(_update)s = false`).
     * Before the handshake, whose block replay already prunes. */
    if (nodus_cmt_node_check_retain_blocks(
            w->config.retain_blocks,
            &n->state->consensus_params.evidence) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "retain_blocks %" PRId64 " refused: it must "
                      "be 0 (keep every block) or greater than this chain's "
                      "evidence window max_age_num_blocks %" PRId64
                      " — recommended 120960 (7 paydays)",
                      w->config.retain_blocks,
                      n->state->consensus_params.evidence.max_age_num_blocks);
        goto fail;
    }
    if (w->config.retain_blocks > 0) {
        QGP_LOG_INFO(LOG_TAG, "block retention: the last %" PRId64 " blocks "
                     "are kept (evidence window %" PRId64 " blocks)",
                     w->config.retain_blocks,
                     n->state->consensus_params.evidence.max_age_num_blocks);
    }

    /* ── 3. node.go:311 — createAndStartProxyAppConns ─────────────────
     * The EventBus and the indexer of :315-327 are NOT PORTED: this
     * build has no indexer and no RPC to serve one, so there is nothing
     * for them to feed (file header). */
    n->app_ctx = (nodus_cmt_app_ledger_t *)calloc(1, sizeof(*n->app_ctx));
    if (!n->app_ctx) {
        goto fail;
    }
    if (nodus_cmt_app_ledger_init(n->app_ctx, w, &n->doc) != CMT_OK ||
        nodus_cmt_app_ledger_build(&n->app_if, n->app_ctx) != CMT_OK ||
        nodus_cmt_app_ledger_build_mempool(&n->app_mem_if, n->app_ctx)
            != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the application could not be bound to "
                      "this ledger");
        goto fail;
    }
    /* BUGS.md Z-39: the operator's nodus.json settings for the gossip work
     * cap and the refused-verdict partition (nodus_witness.h; 0 = off).
     * Without the loader's marker the compiled-in placeholders that
     * nodus_cmt_app_ledger_init installed stay. NODE-LOCAL, never a
     * consensus input. */
    if (w->config.gossip_limits_set) {
        nodus_cmt_app_gossip_set_work_cap(n->app_ctx, w->config.gossip_work_cap);
        n->app_ctx->rcache_max = (size_t)w->config.refused_verdict_max;
    }
    /* INVARIANT (found by C1a): the host opens its transaction on the
     * STORE's connection and the ledger apply runs on the APPLICATION's.
     * Two handles would make the bracket a lie — the apply would commit
     * on one connection while the bracket rolled back the other. */
    if (n->app_ctx->w->db != n->store.db) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the application and the consensus store "
                      "are on different SQLite connections");
        goto fail;
    }
    /* Role-based retention (decision 2026-10-14-role-based-pruning.md;
     * nodus_witness_role_prune.h): AUTO's 7 paydays against the same
     * evidence-window floor an explicit value must clear. Below it
     * (reached only by a short-epoch build) AUTO keeps everything rather
     * than refusing the start — fail closed for data, and a start
     * refusal would stop every unconfigured node at once. Before the
     * handshake, whose block replay already prunes. */
    if (w->config.retain_blocks == 0 && w->config.retain_blocks_auto) {
        const int64_t max_age =
            n->state->consensus_params.evidence.max_age_num_blocks;
        if (NODUS_PRUNE_AUTO_RETAIN > max_age) {
            n->app_ctx->prune_rt.auto_blocks = NODUS_PRUNE_AUTO_RETAIN;
            QGP_LOG_INFO(LOG_TAG, "block retention: AUTO by role "
                         "(retain_blocks not set) — a bonded validator or a "
                         "storage member keeps the last %" PRId64 " blocks "
                         "(7 paydays; a storage member never below an "
                         "incomplete segment file), a node with no role "
                         "keeps everything (evidence window %" PRId64
                         " blocks)", NODUS_PRUNE_AUTO_RETAIN, max_age);
        } else {
            n->app_ctx->prune_rt.auto_blocks = 0;
            QGP_LOG_WARN(LOG_TAG, "block retention: AUTO by role is OFF — "
                         "7 paydays (%" PRId64 " blocks at this build's "
                         "epoch length) does not exceed this chain's "
                         "evidence window max_age_num_blocks %" PRId64
                         "; every block is kept",
                         NODUS_PRUNE_AUTO_RETAIN, max_age);
        }
    } else if (w->config.retain_blocks == 0) {
        QGP_LOG_INFO(LOG_TAG, "%s", "block retention: ARCHIVE "
                     "(retain_blocks 0) — every block is kept");
    }

    /* ── 4. node.go:331-345 — the private validator ───────────────────
     * FilePVKey (privval/file.go:47-53) is not ported: this chain never
     * writes a private key to disk (PQ POLICY). What IS loaded is the
     * LAST-SIGN STATE, which is what stops a double sign across a
     * restart, and `raw_sign` is the caller's (R3-C2's in production).
     * `PrivValidatorListenAddr` (:342-347, an external signer socket)
     * has no counterpart here.
     *
     * `NewNodeWithContext` receives an ALREADY-BUILT privValidator; the
     * caller that builds it is `DefaultNewNode`, and it builds it with
     * `privval.LoadOrGenFilePV` (setup.go:71). That function is what
     * decides between loading and generating, so it is ported HERE —
     * without it a first boot cannot come up at all, which is how this
     * was found (the run died on a missing state file).
     *
     * ⚠ DEVIATION R3-C1c-5, reported. `LoadOrGenFilePV`
     * (file.go:237-245) takes its predicate on the KEY file:
     * `cmtos.FileExists(keyFilePath)` → LoadFilePV (:240), else
     * GenFilePV + `pv.Save()` (:242-243). This port has NO key file —
     * the private key is never written to disk — so the predicate is
     * taken on the STATE file, the only file it has. `FileExists`
     * (libs/os/os.go:58-61) is `os.Stat` plus `!os.IsNotExist(err)`, so
     * it is TRUE for every stat outcome EXCEPT ENOENT; that is
     * reproduced exactly, and it matters: a state file that exists but
     * cannot be statted must NOT be silently regenerated over.
     */
    n->pv  = (cmt_file_pv_t *)calloc(1, sizeof(*n->pv));
    lss    = (cmt_lss_t *)calloc(1, sizeof(*lss));
    if (!n->pv || !lss) {
        goto fail;
    }
    {
        struct stat sb;
        bool        exists;

        /* os.go:59-60 — `os.Stat`, then `!os.IsNotExist(err)`. */
        errno  = 0;
        exists = (stat(opts->privval_state_path, &sb) == 0) ||
                 (errno != ENOENT);
        if (nodus_cmt_privval_open(&n->pv_file, opts->privval_state_path,
                                   n->now, n->now_ctx,
                                   /*load_state=*/exists, lss) != CMT_OK) {
            /* :240 LoadFilePV on a present file: unreadable or malformed
             * is the reference's `cmtos.Exit` (:219, :223). */
            QGP_LOG_ERROR(LOG_TAG, "%s", "the last-sign state file could not be "
                          "opened");
            goto fail;
        }
        n->pv_file_open = true;
        if (!exists) {
            /* :242-243 `GenFilePV(...); pv.Save()`. The state is the
             * empty one `NewFilePV` builds — `Step: stepNone` and
             * nothing else (file.go:171-174) — which is exactly what
             * `..._privval_open` just produced with load_state false.
             * Save it, so a first boot leaves the file on disk the way
             * the reference's does; a failure there is `Save`'s panic
             * (file.go:138, :142, :146) → CMT_FAULT. */
            if (nodus_cmt_privval_save_lss(&n->pv_file, lss) != CMT_OK) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the last-sign state file could "
                              "not be created on this node's first start");
                goto fail;
            }
            QGP_LOG_INFO(LOG_TAG, "%s", "no last-sign state file existed: an "
                         "empty one was generated and saved (file.go:242-243)");
        }
    }
    n->pv->last_sign_state = *lss;                       /* file.go:159 */
    n->pv->raw_sign            = opts->raw_sign;         /* file.go:50  */
    n->pv->sign_ctx            = opts->sign_ctx;
    n->pv->save_last_sign_state = nodus_cmt_privval_save_lss; /* :421   */
    n->pv->save_ctx            = &n->pv_file;
    n->pv->now                 = n->now;                 /* :441, :461  */
    n->pv->now_ctx             = n->now_ctx;
    /* node.go:341-345 `privValidator.GetPubKey()` — this node's own
     * identity key, which is what the address is derived from
     * (types/validator.go:29). The server identity is the one the ledger
     * seams already sign with. */
    if (!w->host) {
        /* node.go:341-343 returns an error on `can't get pubkey`, so a
         * node with no identity to sign with does NOT come up. Leaving
         * `pub_key` zero and continuing would hand `cmt_cs` an all-zero
         * validator address that matches no member of the set: it would
         * start, believe it is not a validator, and never say so. */
        QGP_LOG_ERROR(LOG_TAG, "%s", "this node has no identity: the private "
                      "validator's public key cannot be taken (node.go:343)");
        goto fail;
    }
    memcpy(n->pv->pub_key, w->host->identity->pk.bytes,
           (size_t)CMT_PB_PUBKEY_LEN);
    {
        cmt_pb_public_key_t pk;

        memset(&pk, 0, sizeof(pk));
        pk.present = true;
        memcpy(pk.key, n->pv->pub_key, (size_t)CMT_PB_PUBKEY_LEN);
        if (cmt_pub_key_address(&pk, n->pv->address) != CMT_OK) {   /* :346 */
            QGP_LOG_ERROR(LOG_TAG, "%s", "this node's validator address is "
                          "not derivable from its identity key");
            goto fail;
        }
    }
    free(lss);
    lss = NULL;

    /* ── 5. node.go:354-360 — doHandshake (setup.go:173-190) ──────────
     * Every ledger apply the handshake performs COMMITS before it
     * returns; nothing below it opens a transaction. */
    hs = (nodus_cmt_handshaker_t *)calloc(1, sizeof(*hs));
    if (!hs) {
        goto fail;
    }
    if (nodus_cmt_handshaker_init(hs, &n->store, n->state, &n->doc, w,
                                  n->now, n->now_ctx, n->mono, n->mono_ctx,
                                  &n->limits) != CMT_OK) {
        goto fail;
    }
    if (nodus_cmt_handshaker_handshake(hs, &n->app_if) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "error during handshake");
        nodus_cmt_handshaker_release(hs);
        free(hs);
        hs = NULL;
        goto fail;                                       /* setup.go:186-188 */
    }
    n->handshake_nblocks = hs->nblocks;
    nodus_cmt_handshaker_release(hs);
    free(hs);
    hs = NULL;

    /* ── 6. node.go:362-368 — reload the state ────────────────────────
     * "It will have the Version.Consensus.App set by the Handshake, and
     * may have other modifications as well (ie. depending on what
     * happened during block replay)." */
    if (nodus_cmt_ss_load(&n->store, n->state) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "cannot load state");
        goto fail;                                       /* node.go:366-368 */
    }

    /* ── 7a. node.go:377 — createMempoolAndMempoolReactor ─────────────
     * The Flood mempool (setup.go:237-257) on cometbft's defaults
     * (D-4 rev 3 (1)). The REACTOR (:248-251) is W3's and is NOT built:
     * a mempool with no reactor accepts transactions from this node and
     * gossips none, which is exactly the W2 state. */
    if (cmt_mempool_config_default(&n->mem_config) != CMT_OK) {
        goto fail;
    }
    /* Z-49: a refused input-absent entry must not stay in the duplicate cache */
    n->mem_config.keep_invalid_txs_in_cache = false;
    n->mem = (cmt_mem_t *)calloc(1, sizeof(*n->mem));
    n->mem_ctx.det = (cmt_pb_exec_tx_result_t *)
        calloc(n->limits.max_txs, sizeof(cmt_pb_exec_tx_result_t));
    n->mem_ctx.det_cap = n->limits.max_txs;
    if (!n->mem || !n->mem_ctx.det) {
        goto fail;
    }
    {
        nodus_cmt_pre_check_t  pre;
        nodus_cmt_post_check_t post;
        cmt_mem_pre_check_t    pre_fn;
        cmt_mem_post_check_t   post_fn;

        /* setup.go:244-245 — WithPreCheck(sm.TxPreCheck(state)) /
         * WithPostCheck(sm.TxPostCheck(state)), over the state as it is
         * AFTER the handshake. */
        if (nodus_cmt_tx_pre_check(n->state, &pre) != CMT_OK) {
            goto fail;
        }
        post = nodus_cmt_tx_post_check(n->state);
        if (cmt_mem_pre_check_max_bytes(pre.max_bytes, &n->mem_ctx.pre_storage,
                                        &pre_fn) != CMT_OK ||
            cmt_mem_post_check_max_gas(post.max_gas, &n->mem_ctx.post_storage,
                                       &post_fn) != CMT_OK) {
            goto fail;
        }
        /* :239-246 NewCListMempool(cfg, proxyApp.Mempool(),
         * state.LastBlockHeight, …). */
        if (cmt_mem_init(n->mem, &n->mem_config, &n->app_mem_if,
                         n->state->last_block_height, &pre_fn, &post_fn)
            != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the mempool could not be built");
            goto fail;
        }
    }
    n->mem_ready   = true;
    n->mem_ctx.mem = n->mem;
    node_mem_table(&n->mem_if, &n->mem_ctx);
    /* setup.go:252-254 — `if config.Consensus.WaitForTxs() {
     * mp.EnableTxsAvailable() }`. Under this chain's settings
     * (CreateEmptyBlocks true, CreateEmptyBlocksInterval 60 000 ms) the
     * predicate is TRUE (config.go:1072-1075), so the signal is enabled.
     * tokenomics-v3 P1 (D-5): the CONSUMER is now real —
     * `node_txs_available_cb` above calls `cmt_cs_notify_txs_available`,
     * matching the reference's channel read by the consensus state's
     * event loop (W3). */
    if (cmt_config_wait_for_txs(&n->config)) {
        if (cmt_mem_enable_txs_available(n->mem, node_txs_available_cb, n)
            != CMT_OK) {
            goto fail;
        }
    }

    /* ── 7b. node.go:379 — createEvidenceReactor ──────────────────────
     * HF-10 WP2 / WP7 (plan §4.4): the evidence pool bound to this node's
     * stores. Its `active` answer is the COMMITTED rule-set registry
     * generation >= NODUS_RT_GEN_SLASH (node_ev_active below); while it is
     * false the pool behaves EXACTLY as the empty pool did (pending none,
     * add ignored, check_evidence accepts any duplicate-vote list and
     * refuses branch 2, no gossip: cmt_evpool.c is_active rows). From the
     * generation-7 edge on it verifies every item. A binding failure stops
     * the node: running generation 7 on the empty pool would record
     * unverified evidence. */
    n->evbind = (nodus_cmt_evbind_t *)calloc(1, sizeof(*n->evbind));
    if (!n->evbind) {
        goto fail;
    }
    if (nodus_cmt_evbind_init(n->evbind, &n->store, n->doc.chain_id,
                              n->doc.chain_id_len,
                              nodus_cmt_hf10_max_age_blocks(
                                  (int64_t)DNAC_EPOCH_LENGTH),
                              node_ev_active, n->w) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the evidence pool could not be bound");
        free(n->evbind);
        n->evbind = NULL;
        goto fail;
    }
    n->ev_if = *nodus_cmt_evbind_if(n->evbind);

    /* ── 7c. node.go:384-394 — NewBlockExecutor + the host table ──────
     * DELTA 7, ITEM A CORRECTION: the WAL is bound with NULL here, NOT
     * `&n->wal` — mirroring the reference's `cs.wal = nilWAL{}` at
     * CONSTRUCTION (state.go:174), not the unopened `n->wal` object this
     * comment previously claimed was harmless to hand over early. It was
     * not: `cmt_cs_init` below (step 9) runs `cs_wal_write_round_state`
     * during INIT ITSELF (not "inside the event loop, which cannot turn
     * before start" — that claim was the bug), so a bound-but-unopened
     * WAL object made every `nodus_cmt_wal_write` on it fail and log an
     * error on every single init. `nodus_cmt_node_start` now binds the
     * REAL wal via `nodus_cmt_blockexec_set_wal` only AFTER
     * `nodus_cmt_wal_open` + `nodus_cmt_wal_start` both succeed —
     * mirroring the reference's OnStart (state.go:318-329's
     * `loadWalFile`: `cs.OpenWAL` then `cs.wal = wal`). Every
     * `host_wal_*` row (nodus_witness_cmt_host.c) already treats a NULL
     * `ctx->wal` as the reference's nilWAL would (see each row's own
     * comment). */
    /* PACKAGE W4-X (register R3-W3-C2e-4): two arenas alternating by
     * height parity, each sized as the single arena was before. */
    n->ext_arena[0].cap = 64u * 1024u;
    n->ext_arena[0].buf = (uint8_t *)malloc(n->ext_arena[0].cap);
    n->ext_arena[1].cap = 64u * 1024u;
    n->ext_arena[1].buf = (uint8_t *)malloc(n->ext_arena[1].cap);
    n->be               = (nodus_cmt_blockexec_t *)calloc(1, sizeof(*n->be));
    if (!n->ext_arena[0].buf || !n->ext_arena[1].buf || !n->be) {
        goto fail;
    }
    if (node_slots_alloc(n) != CMT_OK) {
        goto fail;
    }
    ext_arena_pair[0] = &n->ext_arena[0];
    ext_arena_pair[1] = &n->ext_arena[1];
    if (nodus_cmt_blockexec_init(n->be, &n->store, &n->app_if, &n->mem_if,
                                 &n->ev_if, NULL, n->pv, n->now,
                                 n->now_ctx, n->mono, n->mono_ctx,
                                 n->slots, ext_arena_pair,
                                 &n->limits) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the block executor could not be built");
        goto fail;
    }
    n->be_ready = true;
    (void)nodus_cmt_blockexec_set_rollback_hook(n->be, node_ledger_rolled_back,
                                                n->w);
    (void)nodus_cmt_blockexec_set_median_rule_hook(n->be, node_median_rule,
                                                   n->w);
    /* State sync SS-1 (plan docs/plans/approved/2026-12-10-statesync.md
     * §5.1.4): the snapshot producer worker, created ONLY when the
     * node-local `snapshot_interval_epochs` setting is non-zero (a node that
     * is not configured creates nothing). It reads limits only. */
    if (n->w && !n->w->ss_worker) {
        n->w->ss_worker = nodus_ss_worker_new(n->w, &n->limits);
        if (n->w->config.snapshot_interval_epochs != 0 && !n->w->ss_worker) {
            QGP_LOG_WARN(LOG_TAG, "%s", "snapshot production is configured "
                         "but the worker could not be created: this node "
                         "serves no snapshot");
        }
    }
    /* The block-saved hook has ONE slot: this executor's job list runs the
     * HF-9 shadow job (EVM builds, gated inside by `hf9_shadow`) and the
     * snapshot trigger (a no-op without a worker). On THIS executor only,
     * not the handshaker's replay executor (hs_exec_open): both jobs are
     * state based, so the next live block covers a replayed height. */
    (void)nodus_cmt_blockexec_set_block_saved_hook(n->be, node_block_saved,
                                                   n->w);
    /* cometbft@v0.38.26 node/node.go:393 —
     * `sm.BlockExecutorWithBlockTimeTolerance(config.Consensus.BlockTimeTolerance)`
     * (state/execution.go:59-63). */
    if (nodus_cmt_blockexec_set_block_time_tolerance(
            n->be, n->config.block_time_tolerance) != CMT_OK) {
        goto fail;
    }
    if (nodus_cmt_host_build(&n->host, n->be) != CMT_OK) {
        goto fail;
    }

    /* ── 8. node.go:396-402 — offlineStateSyncHeight ──────────────────
     * The reference reads it only when the block store is empty and
     * tolerates exactly one error, the string "value empty" (node.go:399
     * — verified against the reference; the OLD comment here cited
     * :388, which is wrong) — ANY other error PANICS (:400), including a
     * negative stored height.
     *
     * R3-C1c-2 CLOSED (delta 1): `nodus_cmt_ss_get_offline_state_sync_
     * height` (nodus_witness_cmt_store.c) now returns a THIRD-state
     * contract that DOES distinguish the two: CMT_OK with `*out = 0` for
     * "value empty" (state/store.go:745-747's silent tolerance), CMT_FAULT
     * for a NEGATIVE stored height (state/store.go:750-752's panic,
     * mapped to this port's node-local-fault convention) or any other
     * store-read failure. The caller below already matches the
     * reference's own branching exactly: CMT_OK is accepted (height 0 or
     * the real value), CMT_FAULT stops node construction (`goto fail`) —
     * this port's equivalent of the reference's panic, since a C
     * constructor cannot panic the process out from under its caller. */
    n->offline_state_sync_height = 0;
    if (nodus_cmt_bs_height(&n->store) == 0) {                       /* :386 */
        int64_t h = 0;

        rc = nodus_cmt_ss_get_offline_state_sync_height(&n->store, &h);
        if (rc == CMT_OK) {
            n->offline_state_sync_height = h;
        } else if (rc == CMT_FAULT) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "failed to retrieve the state-synced "
                          "height from the store");
            goto fail;                                               /* :389-391 */
        }
    }

    /* ── 9. node.go:409-412 — createConsensusReactor → NewState ───────
     * The REACTOR (setup.go:334-338) is W3's; `cmt_cs_init` is
     * consensus/state.go:154-208 and is all that is built here. The
     * config it is given was built above, with its two project
     * overrides. */
    n->cs_storage = (cmt_state_storage_t *)
        calloc(1, sizeof(cmt_state_storage_t));
    n->cs_scratch_storage = (cmt_state_storage_t *)
        calloc(1, sizeof(cmt_state_storage_t));
    n->cs = (cmt_cs_t *)calloc(1, sizeof(*n->cs));
    if (!n->cs_storage || !n->cs_scratch_storage || !n->cs) {
        goto fail;
    }
    /* :396 `state.Copy()` — `cmt_cs_init` copies the state it is given
     * into `state_storage`, so the node's own `n->state` stays the
     * node's (cmt_cs.h:877-892). */
    rc = cmt_cs_init(n->cs, &n->config, n->state, &n->host, n->be, n->slots,
                     n->cs_storage, n->cs_scratch_storage, ext_arena_pair,
                     n->offline_state_sync_height);
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "the consensus state could not be built (rc %d)",
                      rc);
        goto fail;
    }
    n->cs_ready = true;
    /* setup.go:331-333 — SetPrivValidator when there is one. There
     * always is here: the last-sign state file opened above IS the
     * private validator's file half, and the public key is this node's
     * identity. `cmt_cs_set_priv_validator` memoizes the key through the
     * host's `get_pub_key` row (state.go:291). */
    if (cmt_cs_set_priv_validator(n->cs, true) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the private validator could not be set");
        goto fail;
    }

    /* ── 10. node.go:414-417 — SetOfflineStateSyncHeight(0) ───────────
     * The reference PANICS on failure; node-local, CMT_FAULT. */
    /* State sync (plan docs/plans/approved/2026-12-10-statesync.md DV-10,
     * §5.4 item 7): the reference resets the key on EVERY start, so a
     * restart between the restore's bootstrap and the first saved block
     * would find the key at 0 with an empty store and panic ("the operator
     * needs to manually delete the state and blockstores", node.go:254-
     * 255). Here the key set by the restore is KEPT while the block store
     * is still empty and the key is non-zero; it is reset at the first
     * start after block S+1 is saved (store height > 0). Every other node
     * (a store with blocks, or an empty store with no key) resets exactly
     * as before. */
    if (nodus_cmt_bs_height(&n->store) == 0 &&
        n->offline_state_sync_height > 0) {
        /* test builds only: the start that KEPT the key ends here, before
         * any block is saved (the second crash between adoption and S+1 of
         * test_ss_join.sh RUN D) */
        NSS_FAULT_POINT("start.offline_kept");
    }
    if (!(nodus_cmt_bs_height(&n->store) == 0 &&
          n->offline_state_sync_height > 0) &&
        nodus_cmt_ss_set_offline_state_sync_height(&n->store, 0) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "failed to reset the offline state sync "
                      "height");
        goto fail;
    }

    /* ── THE W3 SEAM ──────────────────────────────────────────────────
     * node.go:404-407 builds the blocksync reactor, :409-412 the
     * consensus reactor (its NewState half is ported above), :422-469
     * the state-sync reactor and the p2p switch; OnStart (node.go:517-584)
     * starts them. W3
     * registers the consensus reactor's three callbacks here with
     * `cmt_cs_add_listener(n->cs, &listener, ctx)` (reactor.go:420-442,
     * cmt_cs.h:912-928) and drives `cmt_cs_step` from the tick. Nothing
     * else in this file changes when it does. */

    free(scratch);
    return CMT_OK;

fail:
    free(lss);
    free(scratch);
    if (hs) {
        nodus_cmt_handshaker_release(hs);
        free(hs);
    }
    nodus_cmt_node_release(n);
    return CMT_FAULT;
}

int nodus_cmt_node_start(nodus_cmt_node_t *n)
{
    if (!n || !n->cs_ready || !n->store_ready) {
        return CMT_FAULT;
    }
    if (n->cs_started || n->wal_open) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "this node has already been started");
        return CMT_FAULT;
    }
    /* ── state.go:319-325 — OpenWAL ───────────────────────────────────
     * The reference opens its FILE WAL inside `OnStart`
     * (state.go:319-325 → :420-461 `OpenWAL(cs.config.WalFile())`);
     * so does this, at the reference's default location under the data
     * dir: config.go:1036 `filepath.Join(DefaultDataDir, "cs.wal",
     * "wal")`, the witness's data_path being that data dir
     * (decision 2026-09-26-cmt-wal-file-group.md item 1). It is opened
     * HERE, and not in `nodus_cmt_node_init`, because the reference's
     * order is node.go:358 (the Handshaker) before state.go:319. An empty
     * data_path is refused: it would put the WAL at `/cs.wal/wal`. */
    {
        char walfile[NODUS_CMT_AUTOFILE_PATH_MAX];
        int  pn;

        if (!n->w->data_path[0]) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "start: the witness has no data "
                          "path — nowhere to put the consensus WAL");
            return CMT_FAULT;
        }
        pn = snprintf(walfile, sizeof(walfile), "%s/cs.wal/wal",
                      n->w->data_path);
        if (pn < 0 || (size_t)pn >= sizeof(walfile)) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "start: the data path is too long "
                          "for the consensus WAL path");
            return CMT_FAULT;
        }
        /* ⚠ NOT GROUNDED (the reference never migrates WAL storage) —
         * decision 2026-09-26-cmt-wal-file-group.md item 6, AMENDED
         * 2026-09-27: at the first start of the file-WAL build, the tail
         * of the SQLite-era `cmt_wal` rows (from the latest EndHeight) is
         * carried into an absent/empty head BEFORE NewWAL, so a node that
         * signed at the tip before a stop-all upgrade replays its own
         * signed messages instead of starting at (H, round 0) against a
         * privval that refuses to sign again. A bad row refuses the start
         * like an open failure: the rows are untouched and recovery is
         * manual (nodus_witness_cmt_wal.h). */
        if (nodus_cmt_wal_carry_sqlite(n->w->db, walfile, NULL) != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the SQLite-era consensus WAL "
                          "could not be carried into the file WAL — "
                          "refusing to start");
            return CMT_FAULT;
        }
        if (nodus_cmt_wal_open(&n->wal, walfile, n->now, n->now_ctx,
                               n->mono, n->mono_ctx) != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the consensus WAL could not be "
                          "opened");
            return CMT_FAULT;
        }
    }
    n->wal_open = true;
    /* wal.go:124-131 — the EndHeight{0} seed when the log is empty. */
    if (nodus_cmt_wal_start(&n->wal) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the consensus WAL could not be started");
        return CMT_FAULT;
    }
    /* delta 7, item A — BIND the real WAL only NOW, both `open` and
     * `start` having succeeded: mirrors the reference's OnStart binding
     * (state.go:318-329's `loadWalFile`, `cs.OpenWAL` then `cs.wal =
     * wal`) exactly, replacing the construction-time nilWAL
     * (`nodus_cmt_blockexec_init`'s own `wal = NULL`, step 7c above)
     * with the opened-and-started one. Every `host_wal_*` row now reads
     * the REAL WAL for the first time from here on. */
    if (nodus_cmt_blockexec_set_wal(n->be, &n->wal) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the consensus WAL could not be bound "
                      "to the block executor");
        return CMT_FAULT;
    }

    /* ── FLEET-TM-R3 W3 (D-23 rev 7 item 17, package C2a) — cmt_cs_start
     * IS NO LONGER CALLED HERE ────────────────────────────────────────
     *
     * state.go:332-402's ticker start (:332-334), catch-up replay
     * (:338-343 / :344-350), double-sign check (:393-395) and
     * `scheduleRound0` (:402) all live inside `cmt_cs_start`
     * (shared/dnac/cmt_cs.h:960-982), and the reference reaches it only
     * through `conR.conS.Start()` — `(*Reactor) OnStart`
     * (consensus/reactor.go:74-91), which this port's `cmt_conr_start`
     * ports verbatim: it calls `cmt_cs_start(conR->cs)` itself, exactly
     * once, when `!conR->wait_sync` (cmt_conr.c:464-470). `wait_sync` is
     * node.go:373's `blockSync` since the blocksync port (decision
     * 2026-09-29-blocksync-before-testnet.md, which removed D-23 rev 7
     * item 18's "always false" deviation): a node that is not the only
     * validator starts with `wait_sync` true, and `cmt_cs_start` is then
     * reached later through `cmt_conr_switch_to_consensus`
     * (consensus/reactor.go:107-141), called by the block sync reactor
     * once it has caught up (blocksync/reactor.go:500-508).
     *
     * `nodus_cmt_node_t` does not own a `cmt_conr_t`: the reactor's host
     * table (`cmt_conr_host_t`) belongs to the 4004 p2p host
     * (nodus_witness_p2p.h, P2P-PORT F5; package C2b's
     * nodus_witness_cmt_net held it before), which this module has no
     * reason to depend on. The caller (nodus_witness_init) therefore
     * builds `cmt_conr_t` itself, over `n->cs`, AFTER this function
     * returns, and starts it — which is what reaches `cmt_cs_start`
     * (directly, or at the switch from block sync). This
     * is a discrepancy from D-23 rev 7 (17)'s literal text ("then calls
     * cmt_conr_start and cmt_memr_start"), which was written before the
     * glue's host-table ownership was fixed by C2b; flagged as a
     * QUESTION for the ORCHESTRATOR, not resolved by editing that
     * decision.
     *
     * The WAL repair loop (:338-386) is ported inside `cmt_cs_start`
     * (host row `wal_repair`, decision 2026-09-26-cmt-wal-file-group 4b).
     * NOT ported here and not by the caller either: `evsw.Start` (:388)
     * and `go cs.receiveRoutine` (:398) — the caller drives `cmt_cs_step`,
     * which is W3's tick. */
    return CMT_OK;
}
