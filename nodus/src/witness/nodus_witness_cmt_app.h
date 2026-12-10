/**
 * @file nodus/src/witness/nodus_witness_cmt_app.h
 * @brief The APPLICATION behind cometbft's `AppConnConsensus`
 *        (proxy/app_conn.go:18-27) and `AppConnMempool`
 *        (proxy/app_conn.go:29-36), implemented over the Ledger V2
 *        engine — cometbft @v0.38.26 `abci/types/application.go:11-34`
 *        method set, D-23 rev 5.
 *
 * ═══ STATUS: LIVE ═══════════════════════════════════════════════════════
 * FLEET-TM-R3 wave W2, package R3-C1a. Reached on every version-3 node:
 * the startup table builds it (nodus_witness_cmt_node.c:1901-1903,
 * nodus_cmt_node_init) since THE LIVE FLIP (4a43e3a96, v0.19.61).
 * ════════════════════════════════════════════════════════════════════════
 *
 * ── WHAT IS HERE ───────────────────────────────────────────────────────
 * All seven `AppConnConsensus` rows over the ledger — `init_chain`,
 * `prepare_proposal`, `process_proposal`, `extend_vote`,
 * `verify_vote_extension`, `finalize_block`, `commit` — plus
 * `AppConnMempool`'s `check_tx`. `finalize_block` drives the ledger's
 * COMETBFT APPLY LANE (`nodus_v2_block_t.cmt`, apply.h): every item is
 * executed inside its own SAVEPOINT, a failing item gets a nonzero
 * `nodus_v2_tx_code_t` and the block goes on, and `app_hash` is the
 * ledger's global root after the block.
 *
 * ── WHAT THIS LANE DOES NOT DO YET (named, not hidden) ─────────────────
 *   · `ExecTxResult.data` is EMPTY — the engine retains no per-item
 *     effect bytes.
 * VALIDATOR UPDATES ARE WIRED (round 2, §A, tokenomics-v3 P1 D-1/G1):
 * `finalize_block` returns a diff of the committed authority for the
 * epoch boundary height against the previous boundary's authority — see
 * `nodus_cmt_app_finalize_block`'s own comment and `ctx->val_updates`.
 * CLAIMS ARE APPLIED: a claim-classified item is decoded here and
 * applied by the engine inside its own SAVEPOINT, exactly as an
 * envelope is. Only bytes that do not DECODE are coded at this
 * boundary.
 *
 * ── THE TRANSACTION (D-23 rev 5 (5)) ───────────────────────────────────
 * `commit` issues the `COMMIT` of the ONE transaction the HOST opened
 * before `finalize_block` (nodus_witness_cmt_host.c `apply_block`). The
 * application never issues `BEGIN` and never issues `ROLLBACK`: a failure
 * before the commit leaves the open transaction to the host, which rolls
 * it back and stops the node (CMT_FAULT). `commit` called outside a
 * transaction is a node-local invariant broken — CMT_FAULT, umbrella
 * rev 6's panic rule.
 *
 * ── DETERMINISM ────────────────────────────────────────────────────────
 * No clock is read here (D-20 rev 3: the application is not a clock
 * consumer). `prepare_proposal` sorts by a STABLE insertion sort over a
 * total key — fee descending, ties in arrival order — so the output is a
 * function of the request's bytes and their order alone. The ledger seams
 * this module calls (`nodus_witness_v2_block_ctx_build`,
 * `nodus_witness_v2_env_preflight_batch`,
 * `nodus_witness_v2_produce_batch_check_ex`) read committed state in a
 * stable total order and write nothing. No randomness, no hash-map
 * iteration, no wall-clock branch.
 *
 * Reference @v0.38.26 (read for the rules cited at each site):
 *   proxy/app_conn.go        the two connection interfaces
 *   abci/types/application.go the method set and BaseApplication's
 *                            defaults
 *   consensus/replay.go:318-373  the InitChain call
 *   state/execution.go:110-354   the caller of every row here
 * Governing records: D-23 rev 5 (atlas-dec-cb08dde681aa3c4ab1d1f1b33cdb68e1,
 * APPROVED; rev 6 PROPOSED records the lane as built), D-17 rev 7
 * (atlas-dec-9d96e2ec31ad4840cf258df21732b67f, APPROVED; rev 9 PROPOSED),
 * D-19 rev 6 (atlas-dec-d106407a31d7d16d49d51990b75c36c6),
 * D-4 rev 3 (atlas-dec-d5ddcba654eb48d861c03a0ecd170718), umbrella rev 6
 * (atlas-dec-d5e766defde138eb6dd02e5b81e735a8), pin rev 19
 * (atlas-dec-483ec17cbb352ef0ec2267ccd953339c).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_CMT_APP_H
#define NODUS_WITNESS_CMT_APP_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdatomic.h>                 /* gossip_work_* (BUGS.md Z-39)    */

#include "dnac/cmt_genesis.h"
#include "dnac/cmt_mem.h"
#include "dnac/cmt_pb.h"

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_cmt_host.h"
/* R3 W4 — nodus_witness_mempool.h is DROPPED with the closed consensus
 * lane: nothing in this file used a mempool.h symbol. */
#include "witness/nodus_witness_v2_apply.h"   /* the Comet apply lane   */
#include "witness/nodus_witness_v2_env.h"     /* nodus_v2_envelope_t    */
#include "witness/nodus_witness_role_prune.h" /* nodus_role_prune_rt_t  */

#ifdef __cplusplus
extern "C" {
#endif

/**
 * ORCHESTRATOR delta 1+2, item B (D-23 rev 7 (24), APPROVED, CLOSED) —
 * THE BYTE-BOUND CAPACITY SEAM, replacing NODUS_CMT_APP_MAX_TXS
 * (= NODUS_W_MAX_BLOCK_TXS = 10, the old lane's per-block cap that D-4
 * rev 3 (2) explicitly retires for the Comet lane).
 *
 * delta 2 — PER-REQUEST, NOT INIT-TIME: the record's own words are "over
 * heap-allocated PER-REQUEST arrays" (D-23 rev 7 (24)). delta 1's first
 * pass pre-allocated every scratch array ONCE, at bind time, sized to
 * the worst case — ≈118 MiB resident for the life of the node, always,
 * whether or not a request ever approaches that size. delta 2 instead
 * allocates every WORKING-SCRATCH array (`prep_fee`/`class`/`is_cc`/
 * `order`, the seam's item view, `fb_class`/`of`/`env`/`claim`/`results`)
 * fresh, INSIDE each ABCI row, sized to THAT REQUEST's own
 * `req->txs_len` (or a classified subcount, where one is meaningful —
 * `fb_claim`'s size is the number of CLAIM-classified items in the block,
 * not the whole block), and frees it before returning on every path
 * (goto-cleanup). Only TWO arrays remain context-owned across calls
 * (`prep_txs`, `fb_pb` — see their own fields below): the ABCI ownership
 * rule ("app-owned until the next call of the same method",
 * proxy/app_conn.go) requires the RESPONSE the caller reads AFTER this
 * row returns to stay valid, so those two are reallocated per request
 * but never freed within the same call that fills them.
 *
 * THREE BOUNDS remain, now used as REFUSAL CEILINGS rather than array
 * sizes — a request whose OWN count exceeds one is refused (a verdict,
 * not a crash) before anything is allocated for it:
 *
 *   PREP_BOUND — `nodus_cmt_app_ledger_t.prep_bound`, from
 *   `cmt_mempool_config_default()`'s own `.size` (5 000, config.go:804,
 *   D-4 rev 3): the largest batch PrepareProposal can EVER be handed
 *   (`ReapMaxBytesMaxGas` walks at most `mem.txs.Len()`, itself capped at
 *   `size` — mempool/clist_mempool.go:536). `req->txs_len > prep_bound`
 *   in PrepareProposal is CMT_FAULT (a node-local mempool/executor
 *   mismatch, unchanged from delta 1). delta 2 DROPS this bound's use in
 *   ProcessProposal: with per-request sizing there is no fixed array it
 *   protects any more, and the reference imposes no such rule there —
 *   ProcessProposal's own ceiling is env_bound (below), the true
 *   byte-derived limit, exactly as FinalizeBlock's already was.
 *
 *   ENV_BOUND — `nodus_cmt_app_ledger_t.env_bound`. `MaxDataBytes`
 *   (types/block.go:281-300, ported as `cmt_max_data_bytes_no_evidence`,
 *   shared/dnac/cmt_block.c:1747-1752) divided by the SMALLEST canonical
 *   item the chain's own codecs accept — an envelope of
 *   `DNA_ENV_FIXED_HEAD + DNA_ENV_LEG_HDR_LEN` = 43 + 30 = 73 bytes
 *   (shared/dnac/env_wire.h:198-199; a claim's own fixed minimum,
 *   DNA_CLAIM_FIXED_LEN = 7 404 bytes, manifest_wire.h:452-454, is two
 *   orders of magnitude larger, so an envelope-only block is always the
 *   worst case for TOTAL item count). Computed at `vals_count = 1` — the
 *   smallest possible committee, the largest possible byte budget, the
 *   safe UPPER bound regardless of how large the committee grows toward
 *   DNAC_MAX_ACTIVE_VALIDATORS. At Block.MaxBytes = 22 020 096 (D-4
 *   rev 3) this is 293 525 (the arithmetic, every constant cited, is in
 *   `nodus_cmt_app_ledger_init`). `req->txs_len > env_bound` in
 *   ProcessProposal is REJECT (a malformed-block verdict — physically
 *   impossible under this chain's own consensus params); in
 *   FinalizeBlock it is CMT_FAULT (a decided block is never refused a
 *   verdict, so a request that could not exist under the params is this
 *   node's own invariant broken).
 *
 *   CLAIM_BOUND — `nodus_cmt_app_ledger_t.claim_bound`, `MaxDataBytes`
 *   divided by a claim's own minimum wire size (DNA_CLAIM_FIXED_LEN),
 *   ~2 972 at the same `vals_count = 1`. Used as FinalizeBlock's
 *   defensive ceiling on the CLASSIFIED claim subcount within one
 *   request (`fb_claim`'s per-request size) AND, since R3 W4 package C,
 *   as one half of the PER-CLASS admission ceiling `nodus_cmt_app_
 *   prepare_proposal`/`process_proposal` enforce (`min(claim_bound,
 *   NODUS_V2_APPLY_MAX_CLAIMS)` — this chain's own byte-derived claim
 *   capacity is the smaller of the two at `Block.MaxBytes` = 22 020 096,
 *   D-4 rev 3, so it is the binding figure in practice; the engine's own
 *   14 162 only binds a chain whose genesis document permits a bigger
 *   block than D-4 rev 3's default).
 *
 * A FOURTH AND FIFTH bound join these three (ORCHESTRATOR delta 11,
 * R3-W3-C2a-19; R3-W4 package C split the fourth into a per-class pair
 * and re-derived the fifth), unlike them in kind: neither is a
 * `nodus_cmt_app_ledger_t` field or derived from this chain's genesis
 * document at bind time — both are compile-time properties of THIS
 * BUILD of the engine, exactly like `MAX_DOMS` elsewhere in this port —
 *
 *   PER-CLASS CAPS — `NODUS_V2_ENV_BATCH_MAX` (nodus_witness_v2_apply.h,
 *   moved here from nodus_witness_v2_env.h in delta 2 — 3 075 since
 *   general multisig grew the auth verdict (3 209 before), DERIVED
 *   from a MEMORY budget: `NODUS_V2_APPLY_SCRATCH_BUDGET_BYTES` 64 MiB /
 *   `NODUS_V2_APPLY_ENV_COST_BYTES` 21 824 B (20 908 B before; HF-2 froze the bound at
 *   3 075 and raised the budget to 65 MiB for its 21 856 B cost); NOT the chain-config hard
 *   cap delta 1 briefly tied it to — `MAX_TXS_PER_BLOCK` (id 1) and its
 *   `DNAC_CFG_MAX_TXS_HARD_CAP` are RETIRED/deleted as of delta 2/3)
 *   bounds envelopes; `min(claim_bound, NODUS_V2_APPLY_MAX_
 *   CLAIMS)` (14 162 — the most claims cometbft's own `MaxBlockSizeBytes`
 *   can carry, nodus_witness_v2_apply.h) bounds claims. Both are
 *   PER-CLASS, unlike the single mixed cap below: `nodus_cmt_app_
 *   prepare_proposal` keeps, for each class, only its own highest-fee
 *   entries up to its cap (a single fee-order pass, after the byte
 *   budget, before the mixed cap and the engine's own admission seam);
 *   `nodus_cmt_app_process_proposal` REJECTs any proposal exceeding
 *   either class's cap, before any per-item work.
 *
 *   MIXED ITEM_CAP — the compile-time constant `NODUS_V2_APPLY_MAX_OPS`
 *   (nodus_witness_v2_apply.h, the SUM of the two per-class caps above,
 *   17 371), the engine's own RELEASE RESOURCE bound on its per-block
 *   scratch — heap since R3 W4 package C, sized to the BLOCK's own
 *   n_envs/n_claims/leg counts, never to this compile-time figure; the
 *   figure itself survives as the ceiling that scratch must never be
 *   asked to exceed. Kept as DEFENSE-IN-DEPTH after the per-class caps:
 *   with both classes already within their own bound, their sum can
 *   never exceed this one, so in practice this trim/REJECT is a no-op —
 *   it existed FIRST (delta 11, R3-W3-C2a-19) as the ONLY gate, before
 *   the per-class split. Before delta 11 NEITHER gate existed: the
 *   Comet lane's own count cap (the retired `NODUS_CMT_APP_MAX_TXS` = 10)
 *   happened to keep every block inside this bound by accident until
 *   D-4 rev 3 (2) retired it, and the Genesis Protocol harness then
 *   decided a 40-claim block that FAULTED every node's FinalizeBlock at
 *   height 7 (`/tmp/stagef-20260917T034259Z`) — the live defect this
 *   bound closes, and the reason a fixed MAX_OPS-sized array could not
 *   simply grow to cover it (17 371 × 64 domains × 64 bytes alone would
 *   have been tens of megabytes of ALWAYS-RESIDENT stack/heap; package C
 *   made the scratch track the block instead). The derived-bounds log
 *   line in `nodus_cmt_app_ledger_init` reports `env_batch_max`,
 *   `claim_cap` and `mixed_item_cap` beside the three DERIVED bounds so
 *   an operator reading the log sees all five together, even though only
 *   three are computed there.
 *
 * NODUS_CMT_APP_MAX_TXS is RETIRED. It does not survive as a compile-
 * time bound anywhere in this file, this file's tests, or
 * nodus_witness_cmt_node.c's `limits.max_txs` derivation — replaced by
 * the SAME three runtime bounds, read from the application context that
 * already computed them once.
 */

/**
 * The application's context: the ledger handle, the genesis document,
 * the three derived bounds, and the THREE response buffers the ABCI
 * ownership rule requires to persist past the call that fills them
 * (round 2, R2-unblocked §A adds `val_updates` alongside `prep_txs` /
 * `fb_pb`). One instance per node; the rows are single-threaded (the
 * consensus event loop calls them in line).
 *
 * `w` and `gendoc` are BORROWED and must outlive the context.
 *
 * delta 2 — PER-REQUEST, NOT PRE-ALLOCATED: every WORKING-SCRATCH array
 * delta 1 kept here (`prep_fee`/`class`/`is_cc`/`order`, the seam's item
 * view, `fb_class`/`of`/`env`/`claim`/`results`) is now a LOCAL variable
 * inside the row that needs it, calloc'd at the top of the call sized to
 * that request, freed via goto-cleanup before every return — see
 * `nodus_cmt_app_prepare_proposal` / `_process_proposal` /
 * `_finalize_block` in the .c file. Only `prep_txs`, `fb_pb` and (round 2)
 * `val_updates` remain context fields, because the RESPONSE each row
 * returns points into them and proxy/app_conn.go's ownership rule keeps
 * that pointer valid until the NEXT call to the SAME method — each row
 * frees its own previous buffer at the TOP of its next call (not at the
 * bottom of the call that filled it) and reallocates sized to what THIS
 * call produces. `nodus_cmt_app_ledger_init` no longer allocates
 * anything; it only computes the three bounds. `nodus_cmt_app_ledger_
 * release` frees whichever of `prep_txs` / `fb_pb` / `val_updates`
 * happen to be non-NULL at teardown.
 */
/* CHECKTX-P1 — opaque node-local mempool-state records (the .c owns
 * their layout; see the context fields below). */
struct nodus_cmt_app_pkey;
struct nodus_cmt_app_acache;

typedef struct {
    nodus_witness_t         *w;       /* the ledger                       */
    const cmt_genesis_doc_t *gendoc;  /* BORROWED; InitChain's app_hash   */

    /* The three bounds this context was built for — see the block
     * comment above. Set ONCE, at init; every row below trusts these
     * over any compile-time constant. */
    size_t prep_bound;
    size_t env_bound;
    size_t claim_bound;

    /* ── prepare_proposal's RESPONSE (app-owned until the next call of
     * the same method, proxy/app_conn.go's ownership rule) — REALLOCATED
     * per request, sized to the KEPT count (after byte-budget trimming
     * and the seam's own drops), never to prep_bound. `prep_txs_cap` is
     * the capacity currently allocated, so the next call knows whether
     * it must grow or may reuse — it always reallocates fresh, so this
     * is bookkeeping for the free/alloc pair, not a growth heuristic. */
    cmt_pb_bytes_t *prep_txs;
    size_t          prep_txs_len;
    size_t          prep_txs_cap;

    /**
     * TEST-ONLY fault injection, runtime, off by default — the same
     * discipline as the engine's own `V2AP_FAIL_*`
     * (nodus_witness_v2_apply.h): a field a test sets, never a
     * production caller. `finalize_block` copies it into the block it
     * hands the engine, which is the ONLY way a test can reach a fault
     * point inside the apply — the block struct is built here, not by
     * the caller. `V2AP_FAIL_NONE` (0) means no injection, so a zeroed
     * context injects nothing. The two index fields select WHICH item
     * and which of its effects a point that takes an index fires on
     * (F27, F37, F38); they are the engine's own `fail_env_index` /
     * `fail_effect_index` and carry the same meaning.
     *
     * ⚠ delta 2 / register R3-C2a-B: THESE THREE FIELDS ARE STICKY. They
     * are set by a test and never cleared by any production row, so a
     * fixture that shares one `nodus_cmt_app_ledger_t` (or one block
     * built from it) across cases MUST reset them itself before a case
     * that expects an un-injected FinalizeBlock — see
     * `test_cmt_app.c`'s own fix for exactly this (a shared `blk->cmt`
     * fault field surviving into `t_byte_bound_prepare_and_process`).
     */
    nodus_v2_apply_fail_t          test_fail_at;
    uint32_t                       test_fail_env_index;
    uint32_t                       test_fail_effect_index;

    /* ── finalize_block's RESPONSE (app-owned until the next call of the
     * same method, same rule as prep_txs above) — REALLOCATED per
     * request, sized to `req->txs_len` (one result per block position),
     * never to env_bound. */
    cmt_pb_stored_exec_tx_result_t *fb_pb;
    size_t                          fb_pb_cap;

    /* ── finalize_block's SECOND response buffer, tokenomics-v3 P1 §A
     * (round 2, previously BLOCKED — this field is what unblocked it):
     * the ABCI ValidatorUpdates list at an epoch boundary. Same ownership
     * rule and same lifecycle as `fb_pb` immediately above — REALLOCATED
     * per boundary call, freed at the TOP of the NEXT FinalizeBlock (not
     * at the bottom of the call that filled it), sized to that
     * boundary's own update count (never to CMT_VALSET_MAX_CHANGES; that
     * constant is only the REFUSAL ceiling — nodus_witness_cmt_app.c's
     * `nodus_cmt_app_finalize_block`). NULL/0 on every non-boundary
     * height and on a quiet boundary (no member added, changed or
     * removed) — the caller need not distinguish the two: both are the
     * legal "no update" response replay.go:346-360 already treats as
     * "leave the current set". */
    cmt_pb_validator_update_t      *val_updates;
    size_t                          val_updates_cap;

    /* ── CHECKTX-P1 — NODE-LOCAL mempool admission state. Nothing below
     * is consensus data: no row, root, block or vote reads it. It shapes
     * only which transactions THIS node's mempool holds.
     *
     * THE PENDING CONFLICT SET (`pend`, an open-addressing hash table of
     * `pend_cap` slots holding `pend_n` keys): every key an ADMITTED
     * mempool entry claims — its envelope intent_id, its claim
     * nullifier, and every ROW-IDENTITY row its dry-run effects claim
     * (every DELETE and every PRE_ABSENT CREATE — domain, adapter op, key;
     * apply.h `nodus_v2_dry_run_row_t`) — with the entry's own identity
     * as the key's OWNER. CheckTx (new and recheck) refuses an entry any
     * of whose keys another entry already owns; the same owner
     * re-checked is not a conflict. CLEARED in `nodus_cmt_app_commit`,
     * after the COMMIT, and repopulated by the mempool's recheck in FIFO
     * order (the host calls commit THEN mempool update,
     * nodus_witness_cmt_host.c `blockexec_commit`). `pend_max` bounds it:
     * `prep_bound × (1 + n_rt × DNA_EFFECT_MAX_COUNT)`, n_rt = the
     * compiled runtime count (a leg's domain is distinct per envelope and
     * must have a compiled runtime) — no admitted entry can claim more.
     *
     * THE VERIFIED-AUTH CACHE (`acache`, sorted by wire_id): the
     * auth_kind-1 leg verdicts of an admitted envelope, reused by a
     * RECHECK of the SAME wire_id (which commits every byte, the
     * signatures included) so the recheck after every block does not
     * re-verify ML-DSA-87 signatures whose answer cannot have changed.
     * auth_kind 2 is never cached. Generation-swept at commit:
     * `acache_gen` advances at every commit and an entry neither
     * admitted nor rechecked since the previous commit is dropped, so the
     * cache holds at most the entries touched in two consecutive
     * inter-commit windows; `acache_max` (2 × prep_bound) is a hard cap —
     * at the cap an entry is simply not cached (a miss re-verifies; no
     * verdict ever depends on the cache). */
    struct nodus_cmt_app_pkey     **pend;
    size_t                          pend_n;
    size_t                          pend_cap;
    size_t                          pend_max;
    struct nodus_cmt_app_acache   **acache;
    size_t                          acache_n;
    size_t                          acache_cap;
    size_t                          acache_max;
    uint64_t                        acache_gen;

    /* BUGS.md Z-39 C1 (1) — THE REFUSED-ITEM VERDICT PARTITION (`rcache`,
     * sorted by wire_id, the same entry shape as `acache`): the auth_kind-1
     * and kind-3 leg verdicts of an envelope whose authorization PASSED
     * and a LATER stage refused. Looked up by a FIRST-TIME CheckTx of the
     * same wire_id (the refusal removed the bytes from the mempool's
     * duplicate cache), which offers them to the dry run; a verdict is
     * accepted only when the leg's auth digest matches, and every
     * state-dependent stage is re-run, so a hit and a miss give the same
     * code. Its OWN bound `rcache_max` (placeholder
     * NODUS_CMT_APP_REFUSED_CACHE_MAX, this writer's choice — not a plan
     * number): at the bound an entry is simply not stored, so a flood of
     * refused items can never crowd out `acache`, whose entries are
     * admitted items'. Swept at Commit with `acache`'s generation. */
    struct nodus_cmt_app_acache   **rcache;
    size_t                          rcache_n;
    size_t                          rcache_cap;
    size_t                          rcache_max;

    /* BUGS.md Z-39 C1 (2) — the per-committed-height work counter of
     * non-exempt 4004 gossip (see `nodus_cmt_app_gossip_begin`). NODE
     * SETTINGS: `gossip_work_cap` (0 = no cap) is set by the host. Today
     * the 4004 gossip receive (nodus_witness_p2p_poll) and Commit (the
     * consensus tick) run in turn on the one witness loop thread
     * (nodus_witness.c main loop), like every row of this context; the
     * _Atomic type only keeps the counters safe if an RPC-thread CheckTx
     * ever reads them, and is not a statement that two threads write. */
    _Atomic uint64_t                gossip_work_cap;
    _Atomic uint64_t                gossip_work_used;

    /* Node-local block retention (decision 2026-10-03-block-pruning-7-
     * paydays.md): the height of the last SUCCESSFUL FinalizeBlock, i.e.
     * the height the following Commit commits — `nodus_cmt_app_commit`'s
     * input to `nodus_cmt_app_retain_height`. 0 before the first
     * FinalizeBlock (Commit then asks for no pruning). */
    int64_t                         fb_height;

    /* Role-based retention (decision 2026-10-14-role-based-pruning.md;
     * nodus_witness_role_prune.h): the must-hold cache and the mode log
     * of `nodus_role_prune_commit`. NODE-LOCAL. Zeroed by
     * nodus_cmt_app_ledger_init (AUTO disabled); nodus_cmt_node_init
     * sets `prune_rt.auto_blocks` against the evidence window; its cache
     * is freed by nodus_cmt_app_ledger_release. */
    nodus_role_prune_rt_t           prune_rt;
} nodus_cmt_app_ledger_t;

/**
 * Frees `prep_txs`, `fb_pb` and `val_updates` if any is non-NULL — the
 * only three arrays this context still owns across calls (delta 2; §A
 * round 2 adds the third). Does NOT free `ctx` itself (production
 * callers heap-allocate the context and free it themselves —
 * nodus_witness_cmt_node.c's `nodus_cmt_node_release`). NULL-safe
 * throughout; a partially-built or freshly-bound context (no row has
 * run yet) is safe to release.
 */
void nodus_cmt_app_ledger_release(nodus_cmt_app_ledger_t *ctx);

/**
 * Bind the application to a ledger.
 *
 * ORCHESTRATOR delta 1, item B (delta 2 narrows this): this is where
 * `prep_bound` / `env_bound` / `claim_bound` are COMPUTED (from
 * `gendoc`'s own `consensus_params.block.max_bytes` and a local
 * `cmt_mempool_config_default()` call — the real mempool config is not
 * built yet at this point in `nodus_cmt_node_init`'s sequence, but the
 * default is a pure function of no state, so calling it here for the
 * bound and again later for the real mempool yields the identical
 * value). delta 2: NOTHING IS ALLOCATED HERE any more — `prep_txs` and
 * `fb_pb` start NULL and are built by their own rows on first use, sized
 * to that call's own request, exactly like every other row's now-local
 * scratch. This function's only failure modes are the bound computation
 * itself.
 *
 * @param ctx    zeroed and filled.
 * @param w      the witness handle; `w->db` must be open and the chain
 *               must be a Ledger V2 successor (`w->v2_successor`) — every
 *               seam this module calls refuses otherwise, so binding a
 *               legacy chain here would produce a table whose rows all
 *               fault. Refused at bind time instead.
 * @param gendoc the genesis document, BORROWED. Mandatory for ONE
 *               comparison: `init_chain` checks the ledger's committed
 *               global root against the document's `app_hash`, and
 *               cometbft's `RequestInitChain` (abci/types.proto:76-83)
 *               carries no app_hash field to compare against (verified
 *               at consensus/replay.go:326-334 — the reference sends
 *               Time/ChainId/InitialHeight/ConsensusParams/Validators/
 *               AppStateBytes and nothing else). DEVIATION R3-C1a-1,
 *               now HALF its round-1 size: the CHAIN ID no longer comes
 *               from here but from the stored document
 *               (`nodus_witness_v2_gen_stored_chain_id`). The app_hash
 *               still does, because no accessor returns the stored
 *               document's app_hash — `..._stored_chain_id` loads and
 *               decodes it but yields only the chain id, and
 *               reproducing that load here would be a second reader of
 *               the same row. ALSO now mandatory for `block.max_bytes`,
 *               the byte-bound seam's own input.
 * @return CMT_OK, CMT_FAULT on NULL / a closed db / a non-successor chain /
 *         a `block.max_bytes` too small to be believed / the mempool
 *         default config being unreadable.
 */
int nodus_cmt_app_ledger_init(nodus_cmt_app_ledger_t *ctx, nodus_witness_t *w,
                              const cmt_genesis_doc_t *gendoc);

/**
 * Fill all seven rows of `out` (proxy/app_conn.go:18-27). `ctx` becomes
 * the table's `ctx`. @return CMT_OK, CMT_FAULT on NULL.
 */
int nodus_cmt_app_ledger_build(nodus_cmt_app_t *out,
                               nodus_cmt_app_ledger_t *ctx);

/**
 * Fill the `check_tx`, `error` and `flush` rows of the MEMPOOL connection
 * (proxy/app_conn.go:29-36, `cmt_mem_app_t`). Same context object: the
 * reference's two connections speak to ONE application.
 * @return CMT_OK, CMT_FAULT on NULL.
 */
int nodus_cmt_app_ledger_build_mempool(cmt_mem_app_t *out,
                                       nodus_cmt_app_ledger_t *ctx);

/* ── the rows, exposed so the tests drive exactly what the host calls ── */

/** consensus/replay.go:318-373's callee — D-23 rev 5 (7). */
int nodus_cmt_app_init_chain(void *ctx,
                             const nodus_abci_request_init_chain_t *req,
                             nodus_abci_response_init_chain_t *resp);

/** state/execution.go:141-165's callee — D-4 rev 3 (3)'s two rules. */
int nodus_cmt_app_prepare_proposal(
        void *ctx, const nodus_abci_request_prepare_proposal_t *req,
        nodus_abci_response_prepare_proposal_t *resp);

/** state/execution.go:174-200's callee — the ledger's whole-block check. */
int nodus_cmt_app_process_proposal(
        void *ctx, const nodus_abci_request_process_proposal_t *req,
        nodus_abci_response_process_proposal_t *resp);

/** abci/types/application.go:100-102 — `BaseApplication.ExtendVote`
 *  returns an EMPTY `ResponseExtendVote`. */
int nodus_cmt_app_extend_vote(void *ctx,
                              const nodus_abci_request_extend_vote_t *req,
                              nodus_abci_response_extend_vote_t *resp);

/** abci/types/application.go:104-108 —
 *  `BaseApplication.VerifyVoteExtension` returns Status ACCEPT. */
int nodus_cmt_app_verify_vote_extension(
        void *ctx, const nodus_abci_request_verify_vote_extension_t *req,
        nodus_abci_response_verify_vote_extension_t *resp);

/**
 * state/execution.go:255-289's callee: the ledger's Comet apply lane.
 * Returns one `ExecTxResult` per item in block order; a failing item is
 * a nonzero code and does NOT fail the block. CMT_FAULT means the ledger
 * could not APPLY a decided block — the host rolls back and stops.
 */
int nodus_cmt_app_finalize_block(void *ctx,
                                 const nodus_abci_request_finalize_block_t *req,
                                 nodus_abci_response_finalize_block_t *resp);

/** abci/types/application.go's `Commit` — the COMMIT of the host's ONE
 *  transaction (D-23 rev 5 (5)). `retain_height` =
 *  `nodus_role_prune_commit(w, &prune_rt, fb_height)` — the setting, this
 *  node's roles and its segment files decide; 0 on an archive node
 *  (decisions 2026-10-03-block-pruning-7-paydays.md, 2026-10-14-role-
 *  based-pruning.md; nodus_witness_role_prune.h).
 *  CHECKTX-P1: after the COMMIT, clears the pending conflict set and
 *  sweeps the verified-auth cache (node-local; see the context fields). */
int nodus_cmt_app_commit(void *ctx, nodus_abci_response_commit_t *resp);

/**
 * The Commit response's `retain_height` for a node that keeps the last
 * `retain_blocks` blocks (decision 2026-10-03-block-pruning-7-paydays.md).
 * `PruneBlocks(R)` keeps [R, height], so R = height − retain_blocks + 1
 * leaves exactly `retain_blocks` blocks. Pure: no clock, no state. The
 * base it is given comes from nodus_role_prune_retain_height.
 *
 * @param height        the height being committed.
 * @param retain_blocks the base to keep; 0 (or negative) = keep all.
 * @return 0 (no pruning) when `retain_blocks <= 0` or
 *         `height <= retain_blocks`; else `height - retain_blocks + 1`.
 */
int64_t nodus_cmt_app_retain_height(int64_t height, int64_t retain_blocks);

/** proxy/app_conn.go:33-34 — `CheckTx`, the ledger's ADMISSION check
 *  (D-23 rev 5 (9)).
 *
 *  CHECKTX-P1 — after the admission lane (`nodus_witness_verify_
 *  transaction`, ADMISSION mode), an ENVELOPE must carry an expiry in
 *  (tip, tip + NODUS_CMT_APP_MAX_EXPIRY_AHEAD] (nodus_types.h; decision
 *  2026-09-25-mempool-policy.md, 1), then runs the apply engine's
 *  per-item DRY RUN at tip + 1 (`nodus_witness_v2_env_dry_run`: replay,
 *  per-leg admission, reservation against a fresh block budget,
 *  authorization, read/exec/decode/charge/probe — no write), and every
 *  entry's conflict keys are checked against and added to the pending
 *  conflict set. On `req->type == CMT_MEM_CHECK_TX_TYPE_RECHECK` the
 *  cached auth_kind-1 verdicts of the same wire_id are reused; every
 *  state-dependent stage is re-run. A refusal is a nonzero code;
 *  CMT_FAULT only for a node-local fault. */
int nodus_cmt_app_check_tx(void *ctx, const cmt_mem_request_check_tx_t *req,
                           cmt_mem_response_check_tx_t *res);

/**
 * BUGS.md Z-39 (docs/plans/approved/2026-12-09-hf11.md §6.4) — the
 * application's side of the per-peer CheckTx refusal budget on 4004
 * gossip. NODE-LOCAL: no consensus byte depends on any of it.
 *
 * CHECKTX CODE SPACE (ResponseCheckTx.Code; see nodus_witness_cmt_app.c):
 *   1   REJECTED      every other refusal               not counted
 *   100 GENERATION    generation / ruleset not in force not counted
 *   101 INPUT_ABSENT  an input of the native CORE leg is
 *                     not in committed state (Z-49)     not counted
 *   102 MALFORMED     the strict envelope codec refuses
 *                     the bytes (env_preflight.c:43)    COUNTED
 *   103 BAD_SIGNATURE (a) an envelope whose every leg is kind 1 or 3 and
 *                     whose authorization stage refused one, or (b) a
 *                     CLAIM refused because its dsa87 signature failed
 *                     the verify in claim_admit: verdicts the bytes
 *                     (and committed manifest data) alone decide  COUNTED
 * Everything else — expiry, kind-2 (committee-snapshot) authorization,
 * replay, state and execution refusals, every other claim refusal (shape,
 * chain, manifest, window, Merkle proof, destination binding, already
 * spent, cover, runtime), bytes without the envelope marker that are not a
 * decodable claim, and any code not listed — is NOT counted.
 *
 * The work cap counts one unit per claim signature verification too
 * (a claim whose signature was reached, good or bad); a claim refused
 * before that step costs nothing. Claims have no leg verdict / digest, so
 * they take no part in the refused-verdict reuse below.
 *
 * @return true when a refusal with `code` counts against a peer's budget
 *         (102 and 103 only). The reactor reads it through its host row.
 */
bool nodus_cmt_app_refusal_counts(uint32_t code);

/** PLACEHOLDER defaults, NOT decided values (operator rule: the real
 *  numbers are set after the 4004 flood tool's measurement,
 *  nodus/tests/integration/stagef/tools/p2p_flood.c). Defined once, in
 *  nodus_witness.h beside the nodus.json settings they default
 *  (nodus_witness_config_t gossip_work_cap / refused_verdict_max). */
#define NODUS_CMT_APP_GOSSIP_WORK_CAP_DEFAULT NODUS_GOSSIP_WORK_CAP_DEFAULT
#define NODUS_CMT_APP_REFUSED_CACHE_MAX       ((size_t)NODUS_REFUSED_VERDICT_MAX_DEFAULT)

/**
 * Per-height cap on the signature work a NON-EXEMPT 4004 gossip peer may
 * cause (Z-39 C1 (2)). The unit is one signature verification the
 * authorization hook actually attempted (plan docs/plans/approved/
 * 2026-12-09-hf11.md: a leg carrying K signatures costs K; the attempts
 * made before an authorization failure in the same leg count; a leg whose
 * verdict was reused costs 0; a refusal before the authorization stage —
 * input absent, expiry, replay — costs 0). The hook reports each attempt
 * through nodus_rt_auth_note_verifications; nothing is inferred from the
 * verdicts. `cap` 0 = no cap. A NODE
 * SETTING, never a chain value; default
 * NODUS_CMT_APP_GOSSIP_WORK_CAP_DEFAULT.
 */
void nodus_cmt_app_gossip_set_work_cap(nodus_cmt_app_ledger_t *ctx,
                                       uint64_t cap);

/**
 * Open a gossip scope on the CALLING THREAD: the CheckTx calls made on this
 * thread until `nodus_cmt_app_gossip_end` are 4004 gossip. With
 * `non_exempt` their verifications are counted against the cap.
 * @return false when `non_exempt` and the cap is reached (the caller drops
 *         the tx BEFORE CheckTx; no scope is opened); true otherwise (an
 *         exempt scope always opens). The scope is thread-local, so an RPC
 *         CheckTx on another thread is never counted.
 */
bool nodus_cmt_app_gossip_begin(nodus_cmt_app_ledger_t *ctx, bool non_exempt);

/** Close the calling thread's gossip scope. */
void nodus_cmt_app_gossip_end(nodus_cmt_app_ledger_t *ctx);

/** The work counted since the last Commit (the cap's numerator). */
uint64_t nodus_cmt_app_gossip_work_used(const nodus_cmt_app_ledger_t *ctx);

/**
 * ENGINE-INTERNAL, exposed for direct test: the identity
 * `nodus_witness_verify_transaction` demands for one candidate entry —
 * SHA3-512 of the bytes for a CLAIM (nodus_witness_verify.c:564-572), the
 * DERIVED `wire_id` for an ENVELOPE (:750, `memcmp(tx_hash,
 * pf->wire_id, …)`). `*out_class` receives the byte-driven entry class
 * (`nodus_witness_v2_classify_entry`).
 *
 * @return CMT_OK; CMT_REJECT when the bytes cannot yield an identity (a
 *         malformed envelope), CMT_FAULT on a node-local failure.
 */
int nodus_cmt_app_entry_identity(nodus_cmt_app_ledger_t *ctx,
                                 const uint8_t *bytes, size_t len,
                                 uint8_t out_id[64], uint8_t *out_class);

/**
 * TEMPORARY (decision docs/plans/decisions/2026-11-06-hf9-boundary-leg-root-log.md;
 * its removal is the operator's word): the log line `nodus_cmt_app_commit`
 * writes at an epoch boundary under the keyed trie (generation 6), exposed
 * for direct test. Fills `line` (at least NODUS_CMT_BOUNDARY_ROOT_LINE_MAX
 * bytes) with
 *   HF9-BOUNDARY-ROOTS h=<height> global=<128 hex> leg1=<128 hex> ... leg8=<128 hex>
 * (lower-case hex; the global root and the eight leg roots of the COMMITTED
 * state, in leg order 1..8). Writes nothing to the database and reads no
 * clock.
 *
 * @return 1 `line` is filled; 0 there is no line (height 0, not a boundary
 *         `height % DNAC_EPOCH_LENGTH == 0`, the SYSTEM runtime below
 *         generation 6 or unresolved — doms_trie_on's own rule, so an
 *         unresolved SYSTEM runtime is 0 and gives no warning — or a build
 *         without NODUS_EVM_ENABLED); -1 the global-root or a leg-root read
 *         failed (`line` empty; the Commit logs one WARN).
 */
#define NODUS_CMT_BOUNDARY_ROOT_LINE_MAX 1400
int nodus_cmt_app_boundary_root_line(nodus_witness_t *w, uint64_t height,
                                     char *line, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_CMT_APP_H */
