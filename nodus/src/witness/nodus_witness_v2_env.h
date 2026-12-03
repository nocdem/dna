/**
 * @file nodus_witness_v2_env.h
 * @brief Ledger V2 — the witness-side ENVELOPE PREFLIGHT SEAM: the one
 *        place the engine turns candidate envelope bytes into DERIVED
 *        transaction identities (INACTIVE).
 *
 * ═══ STATUS: LIVE ═══════════════════════════════════════════════════════
 * Reached on every version-3 node: the application's CheckTx preflights
 * each envelope through it (nodus_witness_cmt_app.c:727
 * `nodus_witness_v2_env_preflight_batch`, in
 * nodus_cmt_app_entry_identity ← nodus_cmt_app_check_tx :1175).
 * ════════════════════════════════════════════════════════════════════════
 *
 * ── Why this module exists ────────────────────────────────────────────
 * The S5 apply engine used to accept a transaction identity from its
 * CALLER (the retired nodus_v2_op_t.tx_id). That was a test-surface
 * shape: a caller-asserted id cannot be checked against the bytes it
 * claims to identify, so two different transactions could be presented
 * under one id, or one transaction under two. This seam removes the
 * choice — an id here is DERIVED from the envelope bytes, the chain
 * identity and the contextual ruleset set, and from nothing else. The
 * execution-season engine consumes ONLY these derived identities.
 *
 * Note that nodus_v2_envelope_t deliberately has NO tx_id field. The
 * absence is the mechanism: there is no way to hand this API an identity,
 * so there is no way for a caller-chosen one to reach the engine.
 *
 * ── The switch sites (derived-ID adoption — DONE, execution season) ────
 * The apply engine now consumes ONLY the derived dna_env_preflight_t
 * identities: batch dedup is this seam's ERR_DUP/ERR_DUP_INTENT, the
 * per-domain id lists / tx_batch_root / v2_tx_index / v2_tx_local_index /
 * block tx_root are all filled from pf[i].wire_id (the FULL-WIRE
 * identity), the semantic replay guard and v2_intent_index are filled
 * from pf[i].intent_id (intent season), and the old silent `lidx = 0`
 * local-index default is retired — the lookup is the fail-closed helper
 * nodus_witness_v2_local_index_find (nodus_witness_v2_apply.h): a miss
 * rejects, it never aliases transaction zero. nodus_v2_op_t itself (the
 * caller-asserted-id, raw-SQL op shape) no longer exists.
 *
 * ── NOT implemented this season (the caller's remaining obligations) ───
 * A NODUS_V2_ENV_OK from this seam means "these envelopes are well-formed,
 * unexpired against the candidate height, correctly contextualised, and
 * their derived identities are distinct". It does NOT mean any of the
 * following, all of which stay with the later caller:
 *
 *   - DOMAIN ACTIVE-STATE ENFORCEMENT — whether each leg's domain is
 *     registered and ACTIVE at block entry (today apply.c:744);
 *   - OPERATION OWNERSHIP — whether runtime_op belongs to that domain's
 *     committed ruleset at all;
 *   - RUNTIME READINESS / TABLE RESOLUTION — whether this build can
 *     resolve the domain's committed runtime tuple
 *     (nodus_witness_v2_runtime_for);
 *   - MID-BLOCK LIFECYCLE — a domain activated by this very block does
 *     not execute in it; the seam is height-agnostic about that;
 *   - HEIGHT CONTINUITY — the replay/linkage matrix stays where it is
 *     (apply.c:694); this seam only COMPARES against the candidate
 *     height it is handed, it never decides what that height should be;
 *   - BLOCK-START RULESET-SNAPSHOT CONSTRUCTION — the `rulesets` table
 *     below is an INPUT. Building it once per block from the committed
 *     registry, and proving it is the right snapshot, is the caller's;
 *   - AUTHORIZATION — auth_kind interpretation, signature verification,
 *     and every other question about whether a leg is permitted;
 *   - COMMITTED-INTENT REPLAY ACROSS BLOCKS — in-batch dedup now runs at
 *     BOTH levels (intent season): wire_id (byte-identical resubmission,
 *     ERR_DUP) AND intent_id (two authorization realizations of one
 *     semantic transaction, ERR_DUP_INTENT — the witness-INDEPENDENT
 *     identity dna_env_intent_id, which auth_context_commit is not: it
 *     commits per-leg auth_len). What stays with the caller is the
 *     COMMITTED-set check: whether either identity already committed in
 *     an EARLIER block (the apply engine's pre-BEGIN replay guard +
 *     the v2_tx_index/v2_intent_index uniqueness backstops);
 *   - FAULT vs VERDICT — a preflight ERR_HASH is a NODE-LOCAL fault
 *     (see env_preflight.h's ERR_HASH note), not a statement about the
 *     envelope. A consensus caller must fail ITS OWN operation on it
 *     (do not vote), never convert it into a transaction rejection —
 *     one witness under memory pressure voting "reject" while the rest
 *     vote "accept" is a confident wrong answer, not silence;
 *   - EXECUTION — nothing here runs, mutates or prices anything.
 *
 * ── Determinism ───────────────────────────────────────────────────────
 * The only input this module reads that is not an argument is the
 * committed genesis row, through nodus_witness_v2_chain_id — a read-only
 * point SELECT on `global_height = 0`. There is no clock, no RNG, no
 * unordered iteration, and no write of any kind. Two witnesses handed the
 * same batch, on the same chain, at the same candidate height, WITH THE
 * SAME CONTEXTUAL RULESET TABLE, produce byte-identical results. That
 * last condition is load-bearing, not decorative: ruleset_hash flows
 * call_commit → auth_context_commit → tx_id, so witnesses whose tables
 * come from registry snapshots taken at different moments derive
 * DIFFERENT identities for byte-identical envelopes. The guarantee is
 * therefore CONDITIONAL on the block-start snapshot obligation above —
 * it does not discharge it.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_V2_ENV_H
#define NODUS_WITNESS_V2_ENV_H

#include "witness/nodus_witness.h"
#include "dnac/env_preflight.h"
#include "dnac/res_meter.h"

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Largest ENVELOPE batch this seam preflights in one call.
 *
 * R3 W4-C delta 2 (operator "kaldır" 2026-09-18;
 * atlas-dec-5b7568512b95e6d2e671c4eaad2c1879 rev 1): NO LONGER derived
 * from the chain-config governance parameter `MAX_TXS_PER_BLOCK` — that
 * parameter is RETIRED (nodus_witness_chain_config.c refuses id 1
 * unconditionally now), so a block's capacity is bytes and units only.
 * `NODUS_V2_ENV_BATCH_MAX` moved to `nodus_witness_v2_apply.h`, derived
 * instead from a per-block MEMORY budget (`NODUS_V2_APPLY_SCRATCH_
 * BUDGET_BYTES` / `NODUS_V2_APPLY_ENV_COST_BYTES`) — a release resource
 * bound, never a consensus parameter. Defined there (not here) because
 * the cost formula needs `dna_meter_t` and `nodus_rt_auth_verdict_t`,
 * both already visible wherever `nodus_witness_v2_apply.h` is included
 * — which every production and test consumer of this bound already
 * does. See that header for the full derivation.
 *
 * This is an ENVELOPE-only bound. CLAIMS have their own, much larger,
 * bound — NODUS_V2_APPLY_MAX_CLAIMS (nodus_witness_v2_apply.h) —
 * because a claim is not a chain-config-metered transaction and
 * cometbft's own block-size ceiling is the only thing that limits how
 * many can fit in one block.
 */

/**
 * One candidate envelope: bytes and length, nothing else.
 *
 * There is deliberately NO tx_id field — see "Why this module exists".
 * The bytes are BORROWED for the duration of the call and by the
 * resulting dna_env_preflight_t.view afterwards (env_preflight.h's
 * LIFETIME RULE); they must outlive any use of that view.
 */
typedef struct {
    const uint8_t *env_bytes;
    size_t         env_len;
} nodus_v2_envelope_t;

/** Why the batch was rejected. */
typedef enum {
    NODUS_V2_ENV_OK = 0,
    NODUS_V2_ENV_ERR_ARG,          /* NULL/one out-of-range argument       */
    NODUS_V2_ENV_ERR_CHAIN,        /* authoritative chain id underivable
                                    * (no committed V2 genesis)            */
    NODUS_V2_ENV_ERR_RULESETS,     /* context table NULL or not strictly
                                    * ascending by domain_id               */
    NODUS_V2_ENV_ERR_CTX_MISSING,  /* a decoded leg's domain has no entry
                                    * in the context table                 */
    NODUS_V2_ENV_ERR_PREFLIGHT,    /* dna_env_preflight rejected — the
                                    * exact reason is in pf_status_out     */
    NODUS_V2_ENV_ERR_DUP,          /* duplicate DERIVED tx_id in the batch */
    NODUS_V2_ENV_ERR_METER,        /* metering/reservation rejected — the
                                    * exact reason is in meter_status_out.
                                    * APPENDED for the metering season;
                                    * every earlier value is unmoved.     */
    NODUS_V2_ENV_ERR_BLOCK_BYTES,  /* the batch's summed envelope bytes
                                    * exceed the policy's ABSOLUTE
                                    * max_block_env_bytes bound (or the
                                    * checked sum overflowed). APPENDED
                                    * for the capacity season; every
                                    * earlier value is unmoved. Fires
                                    * BEFORE any reservation — a byte-
                                    * rejected batch never touches the
                                    * budget.                            */
    NODUS_V2_ENV_ERR_DUP_INTENT    /* duplicate DERIVED intent_id in the
                                    * batch: two wire realizations of ONE
                                    * semantic transaction (e.g. the same
                                    * envelope under two different valid
                                    * authorization witnesses). APPENDED
                                    * for the intent season; every
                                    * earlier value is unmoved.          */
} nodus_v2_env_status_t;

/**
 * WHY a batch was refused, collapsed to what a PRODUCER can act on.
 *
 * The seam answers "which rule did this batch break". A leader shaping a
 * proposal needs one bit more than that: is the offender BAD (drop it and
 * move on) or is the BLOCK FULL (keep it, propose less)? Those two demand
 * opposite handling, and collapsing them is exactly the defect this
 * classification exists to close — a full block used to be handled as a
 * bad entry, so a valid transaction was destroyed to make room that a
 * shorter batch would have had anyway.
 *
 * The split is NOT invented here: it mirrors the apply engine's own
 * FAULT-vs-VERDICT routing (nodus_witness_v2_apply.c, the seam-rejection
 * branch after preflight_reserve_batch) one-for-one, so the propose-time
 * answer and the commit-time answer cannot disagree about which rejects
 * are this node failing to compute and which are statements about the
 * bytes.
 */
typedef enum {
    NODUS_V2_BATCH_FAIL_NONE = 0,       /* the batch was accepted         */
    /** A specific ENTRY is invalid — a deterministic verdict about its
     *  bytes (malformed, expired, unregistered/inactive domain, duplicate
     *  wire or intent id, unpriceable op, over-declared effects). The
     *  offender is named by fail_index and will never become valid, so a
     *  producer drops it. */
    NODUS_V2_BATCH_FAIL_ENTRY_INVALID,
    /** The BLOCK ran out of metered UNITS at fail_index: every entry
     *  BEFORE that index reserved successfully, the one AT it did not
     *  (DNA_METER_ERR_GLOBAL_BUDGET / DNA_METER_ERR_DOMAIN_BUDGET).
     *  fail_index IS meaningful and IS the fit boundary. */
    NODUS_V2_BATCH_FAIL_CAPACITY_UNITS,
    /** The BLOCK's summed envelope BYTES exceed the policy's absolute
     *  max_block_env_bytes. This gate is a whole-batch SUM taken before
     *  any reservation, so it names no offender: fail_index reads 0 and
     *  that zero is NOT an accusation of entry 0 (nodus_witness_v2_env.c,
     *  the step-4b reject sets it to 0 regardless of which envelope
     *  crossed the bound). A producer must shrink the batch, not trust
     *  the index. */
    NODUS_V2_BATCH_FAIL_CAPACITY_BYTES,
    /** THIS NODE could not compute (unreadable committed state, an
     *  underivable chain id, an allocation failure, a meter accounting
     *  invariant break). Never a statement about the batch: a producer
     *  must not destroy anything on it. */
    NODUS_V2_BATCH_FAIL_FAULT
} nodus_v2_batch_fail_kind_t;

/** The classified refusal, with the raw statuses kept for logs/tests. */
typedef struct {
    nodus_v2_batch_fail_kind_t kind;
    nodus_v2_env_status_t      env_status;   /* the seam's own status     */
    dna_env_preflight_status_t pf_status;    /* meaningful on ERR_PREFLIGHT*/
    dna_meter_status_t         meter_status; /* meaningful on ERR_METER   */
} nodus_v2_batch_check_result_t;

/**
 * PURE classification of one seam refusal. No arguments beyond the three
 * statuses, so it is directly unit-testable and there is exactly ONE
 * table mapping seam statuses onto producer actions.
 *
 * `pf` is consulted ONLY for NODUS_V2_ENV_ERR_PREFLIGHT and `ms` ONLY for
 * NODUS_V2_ENV_ERR_METER — the seam's own contract says every other
 * outcome leaves them at their OK values, so routing on the env status
 * first is mandatory, not stylistic.
 *
 * @return NODUS_V2_BATCH_FAIL_NONE for NODUS_V2_ENV_OK.
 */
nodus_v2_batch_fail_kind_t nodus_witness_v2_env_fail_kind(
    nodus_v2_env_status_t st,
    dna_env_preflight_status_t pf,
    dna_meter_status_t ms);

/**
 * Engine bound on registered domains carried by one block-start context.
 * MUST equal the apply engine's own MAX_DOMS — a _Static_assert in
 * nodus_witness_v2_apply.c proves it, so the two cannot drift silently.
 */
#define NODUS_V2_BLOCK_CTX_MAX_DOMS 64

/**
 * THE frozen block-start execution context: the contextual ruleset table,
 * the engine-owned unit budgets and the committed metering policy that
 * together decide what a candidate block may contain.
 *
 * There is ONE builder for this (nodus_witness_v2_block_ctx_build below,
 * whose body the apply engine itself calls) and that is the whole point.
 * A second, "equivalent" construction on the propose path is precisely
 * how a leader ends up proposing batches the commit engine deterministic-
 * ally rejects: the propose-time table would have to re-derive per-domain
 * budgets, the SYSTEM-runtime policy and the ACTIVE-domain filter, and
 * any drift in any of the three is a burnt round.
 *
 * ~5.7 KB. Callers HEAP-allocate unless they already own a block-sized
 * frame (the engine does).
 */
typedef struct {
    dna_env_leg_ctx_t  rulesets[NODUS_V2_BLOCK_CTX_MAX_DOMS];
    size_t             n_rulesets;
    dna_meter_budget_t budget;              /* engine-owned remainders    */
    const dna_meter_policy_t *policy;       /* BORROWED from the resolved
                                             * SYSTEM runtime — outlives
                                             * this struct (the runtime
                                             * registry owns it)          */
    /* HF-3 (design docs/plans/2026-10-01-hf3-comet-block-bounds-design.md
     * rev 3, D2): the COMMITTED chain_config param 8 (HF3_ACTIVE) at the
     * height this context was built for, 0 or 1 — resolved ONCE, by the
     * builder, and carried from here to every consumer: the seam's byte
     * step (skip_byte_bound), the budget's unbounded flags (set by the
     * builder itself), PrepareProposal's envelope-byte bound, the
     * res_max_total_units <= INT64_MAX rule and the seam's fee check.
     * No consumer re-reads the switch. */
    uint8_t            hf3_active;
    /* Nodus EVM (design docs/plans/2026-10-04-nodus-evm-chain-integration-design.md
     * rev 3 §8): the block-start EVM facts, resolved ONCE by the builder
     * from the same ACTIVE-domain walk as the ruleset table:
     *   evm_active          1 when an ACTIVE domain's runtime is ABI 2
     *                       (the EVM domain) — 0 on every chain before the
     *                       EVM edge, which keeps every consumer below
     *                       byte-inert there;
     *   evm_domain_id       that domain (meaningful when evm_active);
     *   evm_block_gas_limit chain_config param 15 at the context's
     *                       height, or DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT
     *                       (read only when evm_active).
     * Consumers: the streamed leg of every reservation (PrepareProposal's
     * pack, the seam) and the block gas sum (the pack, the seam that
     * PrepareProposal's drop loop and ProcessProposal share, and the
     * FinalizeBlock re-check). */
    uint8_t            evm_active;
    uint32_t           evm_domain_id;
    uint64_t           evm_block_gas_limit;
    /* HF-7 P1c-2 (design docs/plans/2026-09-11-nodus-ledger-snapshot-
     * design.md §10.3, §10.9; Kurultay #27 summary items 3-5): THE
     * BLOCK-START GENERATION — the rule-set generation of the resolved
     * SYSTEM runtime the builder already reads for the metering policy
     * (the same registry tuple nodus_witness_v2_key_generation resolves).
     * Resolved ONCE, before the block mutates anything, so block A−1
     * (whose phase-6b edge runs at its END) is judged by generation 4 and
     * block A by generation 5. Consumers, all `>= NODUS_RT_GEN_ROOTS`
     * tests: the replay guard's table (nodus_witness_v2_replay_guard),
     * the v2_replay insert and prune of the item loop / phase 12d, and
     * the D2 expiry predicate at the seam and FinalizeBlock's phase 0d.
     * No consumer re-reads the registry. */
    uint32_t           generation;
} nodus_witness_v2_block_ctx_t;

/** Nodus EVM: the streamed leg of `v` under `ctx` for dna_meter_reserve_ex — 0
 *  unless ctx->evm_active and a leg names ctx->evm_domain_id, then 1 +
 *  that leg's index (one leg per domain, env_wire.c). The engine's own
 *  item loop derives the same value from its working set
 *  (nodus_witness_v2_apply.c env_stream_leg). */
uint16_t nodus_witness_v2_ctx_stream_leg(
    const nodus_witness_v2_block_ctx_t *ctx, const dna_env_view_t *v);

/** Nodus EVM: add `v`'s EVM block-gas share (nodus_rt_evm_env_block_gas) to
 *  *sum under `ctx` — a no-op unless ctx->evm_active.
 *  @return 0 the running sum still fits ctx->evm_block_gas_limit,
 *          -1 it does not (or the checked add overflowed). */
int nodus_witness_v2_ctx_block_gas_add(
    const nodus_witness_v2_block_ctx_t *ctx, const dna_env_view_t *v,
    uint64_t *sum);

/**
 * Build the block-start execution context from COMMITTED state alone.
 *
 * Loads every registered domain under the STRICT ACTIVE preconditions
 * (each ACTIVE domain resolves to exactly one runtime and has exactly one
 * persisted head), then fills the context through the same body the apply
 * engine runs — see the engine's block-start snapshot section.
 *
 * `height` (HF-3) is the height of the block this context judges — the
 * caller's candidate height (tip + 1) on every pre-commit path, the
 * block's own height in FinalizeBlock. It selects ONE input: the HF-3
 * switch (chain_config param 8, effective_block <= height), which sets
 * ctx->hf3_active and, when 1, marks the global budget and every
 * quota-0 domain's budget unbounded (res_meter.h flags). With no param-8
 * row the context is byte-identical to the pre-HF-3 one.
 *
 * Determinism: registry rows are read ORDER BY domain_id ASC, the ruleset
 * table and the budget's domain array come out strictly ascending by
 * construction, and the only other inputs are the SYSTEM runtime's SEALED
 * compiled policy (verified against its descriptor-committed digest) and
 * the committed param-8 row at `height`. No clock, no RNG, no unordered
 * iteration, no write.
 *
 * @return  0 built;
 *         -1 CHAIN-STATE VERDICT: SYSTEM is not ACTIVE / not runtime-
 *            backed, so no block on this chain is appliable;
 *         -2 NODE-LOCAL FAULT: registry/head/runtime state unreadable,
 *            an engine array bound exceeded, a broken/mutated/digest-
 *            mismatched compiled policy, or the param-8 row unreadable /
 *            holding a value no committed row can hold, on THIS node. A
 *            caller must not turn this into a verdict about anyone's
 *            transaction.
 */
int nodus_witness_v2_block_ctx_build(nodus_witness_t *w, uint64_t height,
                                     nodus_witness_v2_block_ctx_t *ctx);

/**
 * PURE checked block-byte admission: sum the n envelope lengths with
 * dna_ck_add_u64 and compare against the INCLUSIVE absolute bound.
 * Exposed so the arithmetic is directly unit-testable with synthetic
 * lengths (no envelopes needed) — the reserve seam below is its one
 * production caller.
 *
 * @return 0 admitted (sum <= max_block_env_bytes, no overflow);
 *         -1 rejected (NULL lens with n>0, n == 0, bound == 0, checked
 *         overflow, or sum above the bound).
 */
int nodus_witness_v2_block_bytes_check(const size_t *lens, size_t n,
                                       uint64_t max_block_env_bytes);

/**
 * Preflight a whole batch of candidate envelopes against ONE chain
 * identity and ONE contextual ruleset table.
 *
 * ── FROZEN behaviour ──────────────────────────────────────────────────
 *   1. Argument gates (w, w->db, rulesets non-NULL with n_rulesets >= 1,
 *      envs, out, n_envs in [1, NODUS_V2_ENV_BATCH_MAX]) -> ERR_ARG. The
 *      ENTIRE out array is zeroed immediately after the out NULL check
 *      AND the n_envs range gate — an unvalidated count must never drive
 *      a write, so on `out == NULL` or an out-of-range n_envs the
 *      function returns ERR_ARG WITHOUT touching the caller's buffer.
 *      From every later reject the whole array is (re)zeroed.
 *   2. The chain id is DERIVED, via nodus_witness_v2_chain_id (the
 *      committed genesis v2_blocks row -> dna_bh2_derive_chain_id). That
 *      is the ONLY source: never w->chain_id (the LEGACY 16-byte-derived
 *      value whose bytes 16..31 are zero — nodus_witness.c:265-280), never
 *      a parameter, never a fallback. Underivable -> ERR_CHAIN.
 *   3. The context table must be STRICTLY ascending by domain_id
 *      (duplicates and descending both reject) -> ERR_RULESETS. Ascending
 *      is what makes "the entry for this domain" unambiguous.
 *   4. Per envelope, in index order: resolve each decoded leg's domain to
 *      a table entry (missing -> ERR_CTX_MISSING) and preflight through
 *      dna_env_preflight with the POSITIONAL context that produces.
 *   5. A preflight rejection -> ERR_PREFLIGHT, with the shared status in
 *      *pf_status_out and the envelope index in *fail_index_out.
 *   6. Only after ALL envelopes succeed: duplicate detection over the
 *      DERIVED ids, pairwise, EXACTLY DNA_ENV_HASH_LEN bytes, at BOTH
 *      identity levels — FIRST wire_id (byte-identical resubmission ->
 *      ERR_DUP), THEN intent_id (one semantic transaction under two
 *      authorization realizations -> ERR_DUP_INTENT). *fail_index_out is
 *      the SECOND member of the pair (the first is the one that was
 *      already legitimately there). The order is frozen: a batch that is
 *      duplicated at both levels reports ERR_DUP.
 *   7. NODUS_V2_ENV_OK.
 *
 * ON ANY REJECTION past the out/n_envs gates the ENTIRE out array is
 * zeroed — including entries that had already succeeded. A failed batch
 * publishes NOTHING: partial results are how a rejected block leaks a
 * usable identity. (The two gate rejects in step 1 are the deliberate
 * exception: they return before any write, so a caller buffer keeps
 * whatever it held — never treat an ERR_ARG'd buffer as cleared.)
 *
 * No table is written, no runtime is invoked, no state is mutated. The
 * only SQL executed is the read-only genesis lookup inside
 * nodus_witness_v2_chain_id.
 *
 * @param w                     witness handle; w->db must be open.
 * @param proposed_global_height the CANDIDATE block's height, passed
 *                              through to the expiry gate unchanged.
 * @param rulesets              engine-owned IMMUTABLE per-domain context
 *                              table, STRICTLY ascending by domain_id.
 * @param n_rulesets            >= 1.
 * @param envs                  n_envs candidate envelopes.
 * @param n_envs                1 .. NODUS_V2_ENV_BATCH_MAX.
 * @param out                   caller array of n_envs entries. Each is
 *                              multi-KB (see env_preflight.h's size
 *                              audit) — callers and tests HEAP-allocate.
 * @param fail_index_out        OPTIONAL. MEANINGFUL ONLY for per-envelope
 *                              failures (a NULL env_bytes ERR_ARG,
 *                              ERR_CTX_MISSING, ERR_PREFLIGHT, and the
 *                              SECOND member of an ERR_DUP pair); for
 *                              batch-level rejects (other ERR_ARG causes,
 *                              ERR_CHAIN, ERR_RULESETS) it reads 0 —
 *                              which is NOT an accusation of envelope 0.
 *                              Written only after the out/n_envs gates;
 *                              untouched on those two earliest rejects.
 * @param pf_status_out         OPTIONAL. MEANINGFUL ONLY when the return
 *                              is ERR_PREFLIGHT; on every other outcome
 *                              it reads DNA_ENV_PF_OK and must not be
 *                              consulted — route on the RETURN status
 *                              first, always. Written only after the
 *                              out/n_envs gates.
 * @return a nodus_v2_env_status_t.
 */
nodus_v2_env_status_t nodus_witness_v2_env_preflight_batch(
    nodus_witness_t *w,
    uint64_t proposed_global_height,
    const dna_env_leg_ctx_t *rulesets, size_t n_rulesets,
    const nodus_v2_envelope_t *envs, size_t n_envs,
    dna_env_preflight_t *out,
    size_t *fail_index_out,
    dna_env_preflight_status_t *pf_status_out);

/**
 * Preflight a batch AND reserve its deterministic resource plans — the
 * METERING season's seam entry (INACTIVE; no live consensus caller).
 *
 * ── FROZEN behaviour ──────────────────────────────────────────────────
 *   1. `out` NULL, `meters_out` NULL, or n_envs outside
 *      [1, NODUS_V2_ENV_BATCH_MAX] -> ERR_ARG WITHOUT touching either
 *      caller buffer (the unvalidated-count rule of the base entry).
 *      Once legal, BOTH arrays are zeroed in full.
 *   2. `policy` / `budget` NULL -> ERR_ARG.
 *   3. The ENTIRE base preflight runs first, unchanged:
 *      nodus_witness_v2_env_preflight_batch — derived chain id (never
 *      the legacy half-zero w->chain_id), strict decode, expiry against
 *      the candidate height, positional contexts, commitments, DERIVED
 *      tx_id batch dedup. Its rejection propagates verbatim (same
 *      status, same fail_index_out / pf_status_out meaning), with
 *      meters_out zeroed too.
 *   4. Policy self-check (dna_meter_policy_check) — failure ->
 *      ERR_METER with *meter_status_out = DNA_METER_ERR_POLICY. One
 *      check for the whole batch; dna_meter_reserve re-runs it per
 *      envelope (defence in depth, same frozen answer).
 *   4b. ABSOLUTE BLOCK-BYTE ADMISSION (capacity season): the checked sum
 *      of every ACCEPTED envelope's exact byte length
 *      (out[i].view.env_len) must fit the policy's
 *      max_block_env_bytes (INCLUSIVE) —
 *      nodus_witness_v2_block_bytes_check. Failure ->
 *      ERR_BLOCK_BYTES. ORDER IS LOAD-BEARING: this fires BEFORE any
 *      reservation, so a byte-rejected batch cannot partially consume —
 *      or even transiently touch — the unit budget, and the distinct
 *      status cannot be masked by unit exhaustion (at placeholder
 *      weight-1 economics w_authbyte×bytes ≈ bytes, so a post-reserve
 *      check could never fire). This is a RAW WIRE-BYTE bound, separate
 *      from metered execution units by construction.
 *      HONEST LABEL (review note, unreachable today): the base
 *      preflight in step 3 derives every envelope's commitments BEFORE
 *      this gate can reject the batch — worst case 16 × 1 MiB of SHA3
 *      work pre-gate. Inherent (dedup needs tx_id) and unreachable
 *      while no transport admits > 64 KiB frames; the season that
 *      wires a live V2 ingress MUST add its own per-frame byte check
 *      ahead of this seam rather than rely on the per-block sum here.
 *      HF-3: when `skip_byte_bound` is nonzero this whole step is
 *      SKIPPED (no sum, no allocation, never ERR_BLOCK_BYTES) — from the
 *      HF-3 height the block is bounded by the cometbft consensus params
 *      alone (Block.MaxBytes, cmt_cs.c). 0 = the step runs exactly as
 *      described above; every caller below the HF-3 height passes 0.
 *   5. Per envelope, in index order: dna_meter_reserve(&meters_out[i],
 *      policy, &out[i].view, budget) — plan build + ATOMIC debit of the
 *      global ceiling and each leg's static units. Envelope i+1 is
 *      therefore judged against the budget AFTER envelope i's
 *      reservation: a batch reserves sequentially and deterministically.
 *   6. NODUS_V2_ENV_OK. On success `budget` holds the post-reservation
 *      remainders and each meters_out[i] is RESERVED, bound to `budget`,
 *      carrying its immutable plan.
 *
 * ON ANY REJECTION past the step-1 gates: BOTH arrays are fully zeroed
 * AND `budget` is restored byte-identically to its entry value (the
 * partial reservations of earlier envelopes are released by struct
 * restore — deterministic, no partial batch publishes anything).
 *
 * The metering verdict changes NOTHING about the base contract: batch
 * dedup still uses only engine-derived transaction ids, and the caller
 * still receives the verified preflight results — now paired with their
 * reservation meters — only on a fully green batch.
 *
 * @param policy           engine-supplied SEALED policy snapshot
 *                         (res_meter.h authority model). BORROWED for
 *                         the call only; the plans pin their weights.
 * @param budget           engine-owned remaining block/domain budget
 *                         view; mutated ONLY on NODUS_V2_ENV_OK.
 *                         BORROWED by every returned meter (res_meter.h
 *                         lifetime rule).
 * @param skip_byte_bound  HF-3: 0 = step 4b runs (today's behaviour);
 *                         nonzero = step 4b is skipped. The caller takes
 *                         it from the block-start context's hf3_active
 *                         (nodus_witness_v2_block_ctx_t) — never from a
 *                         second read of the switch.
 * @param meters_out       caller array of n_envs meters; each RESERVED
 *                         on success. Zeroed on every post-gate reject.
 * @param meter_status_out OPTIONAL. MEANINGFUL ONLY when the return is
 *                         ERR_METER; DNA_METER_OK otherwise. Written
 *                         only after the step-1 gates.
 * Remaining parameters: identical to nodus_witness_v2_env_preflight_batch,
 * including fail_index_out's batch-level-reject reading of 0.
 * @return a nodus_v2_env_status_t.
 */
nodus_v2_env_status_t nodus_witness_v2_env_preflight_reserve_batch(
    nodus_witness_t *w,
    uint64_t proposed_global_height,
    const dna_env_leg_ctx_t *rulesets, size_t n_rulesets,
    const dna_meter_policy_t *policy,
    dna_meter_budget_t *budget,
    int skip_byte_bound,
    const nodus_v2_envelope_t *envs, size_t n_envs,
    dna_env_preflight_t *out,
    dna_meter_t *meters_out,
    size_t *fail_index_out,
    dna_env_preflight_status_t *pf_status_out,
    dna_meter_status_t *meter_status_out);

/** Nodus EVM: nodus_witness_v2_env_preflight_reserve_batch with every
 *  envelope's leg naming `stream_domain` reserved as the plan's STREAMED
 *  leg (dna_meter_reserve_ex) when `stream_on` — the item loop's own rule
 *  (nodus_witness_v2_apply.c env_stream_leg), so the seam never refuses an
 *  EVM envelope the engine would reserve. `stream_on` 0 is exactly the
 *  function above (its body). Callers pass ctx->evm_active /
 *  ctx->evm_domain_id. */
nodus_v2_env_status_t nodus_witness_v2_env_preflight_reserve_batch_ex(
    nodus_witness_t *w,
    uint64_t proposed_global_height,
    const dna_env_leg_ctx_t *rulesets, size_t n_rulesets,
    const dna_meter_policy_t *policy,
    dna_meter_budget_t *budget,
    int skip_byte_bound,
    int stream_on, uint32_t stream_domain,
    const nodus_v2_envelope_t *envs, size_t n_envs,
    dna_env_preflight_t *out,
    dna_meter_t *meters_out,
    size_t *fail_index_out,
    dna_env_preflight_status_t *pf_status_out,
    dna_meter_status_t *meter_status_out);

/* R3 W4 — nodus_witness_v2_produce_batch_check_ex is DELETED with the
 * closed consensus lane: it took nodus_witness_mempool_entry_t **, a type
 * from nodus_witness_mempool.h, itself deleted, and its only production
 * caller (the legacy leader's batch shaping, nodus_witness_bft.c) is
 * gone. nodus_witness_v2_produce_batch_check_capped
 * (nodus_witness_v2_produce.h) is the surviving seam call. */

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_V2_ENV_H */
