/**
 * @file nodus_witness_rt_native.c
 * @brief Ledger V2 — native authorization + the first PRODUCTION
 *        SYSTEM/DNA_CORE runtime vertical slices.
 *
 * ═══ STATUS: LIVE ═══════════════════════════════════════════════════════
 * The compiled production runtime table binds these hooks
 * (nodus_witness_runtime.c:815 `.exec = nodus_rt_core_exec`), and the V2
 * apply engine invokes them on every committed block
 * (nodus_witness_v2_apply.c:2704 `rt->exec`, in exec_one_env ←
 * nodus_witness_v2_apply_block ← nodus_witness_cmt_app.c:2731).
 * ════════════════════════════════════════════════════════════════════════
 *
 * LEGACY CITATIONS: nodus_witness_bft.c (the legacy apply lane) was deleted
 * in e72d8cb5c. Every `nodus_witness_bft.c@17a89f929:<line>` below cites
 * that file as it stood at commit 17a89f929 (read it with
 * `git show 17a89f929:nodus/src/witness/nodus_witness_bft.c`).
 *
 * WHAT IS IMPLEMENTED (source-existing operations only — the burn season
 * added 3 and 4, O11 added 5-7, O12 S1 adds 8):
 *
 *   1. SYSTEM  / DNA_SYSRULE_CHAIN_CONFIG (runtime_op 6, legacy tx 10):
 *      the committee-voted consensus-parameter change. The SOURCE
 *      authority is preserved: quorum = dna_bft_quorum(committee at the
 *      signing height H-1) — and from the HF-2 height (chain_config
 *      param 7) approving voting power > 2/3 of that committee's power
 *      instead (nodus_rt_system_exec) — votes are ML-DSA-87 signatures
 *      over the ONE
 *      shipped proposal digest (nodus_chain_config_compute_digest),
 *      scalar rules / grace tiers come from the SAME exported helpers
 *      the legacy apply consumed (nodus_chain_config_scalar_rules /
 *      nodus_chain_config_grace_for_param), freshness was mirrored 1:1
 *      from the legacy nodus_chain_config_apply (deleted in the HF-4
 *      review, L1 F1 — this runtime is now the only apply path).
 *      The INFLATION_START monotonicity rule left with parameter id 3
 *      (tokenomics-v3 P2, P2-4 — RETIRED, refused by the scalar rules).
 *      Since 0.20.3 the scalar rules also refuse every id the running
 *      consensus does not read (dnac.h dnac_cfg_param_read_by_consensus:
 *      4, 5, — final pre-testnet wipe W-C — 6 and — HF-2 — 7), so an
 *      id-2 (BLOCK_INTERVAL_SEC) leg is an item refusal
 *      here, in block apply — no chain_config_history row is written.
 *
 *   2. DNA_CORE / DNA_CORERULE_SPEND (runtime_op 1, legacy tx 1): the
 *      canonical transparent DNAC UTXO transfer. Source semantics
 *      preserved: inputs exist+unspent (utxo_set row present), lock rule
 *      (unlock_block >= H rejects — the legacy "unlock > tip" gate,
 *      nodus_witness_verify.c:731), ownership = UTXO owner fingerprint
 *      is one of the VERIFIED signers (verify.c:740-751) — or, since
 *      general multisig (auth_kind 3), a carried M-of-N address whose
 *      >= M keys signed (rtn_input_owned, the ONE predicate), output
 *      identity = SHA3-512(owner_fp_128 ‖ seed_32) (the update_utxo_set
 *      derivation of the retired legacy lane, whose source file no longer
 *      exists; no chain id in the preimage), fee =
 *      Σnative_in − Σnative_out, must equal the envelope's committed
 *      fee_amount and satisfy BOTH shipped floors (DNAC_MIN_FEE_RAW,
 *      verify.c:540; NODUS_W_BASE_TX_FEE, verify.c:833 — equal today,
 *      enforced as a conjunction so neither can silently drift), and the
 *      fee is credited exactly once to supply_tracking.reward_pool
 *      (tokenomics-v3 P2, P2-3 — decision §1: every transaction fee,
 *      TOKEN_CREATE included, goes to the reward pool and is never
 *      burned; before P2 it was burned into total_burned, the legacy
 *      route_tx_fee rule).
 *
 *   3. DNA_CORE / DNA_CORERULE_BURN (runtime_op 2, legacy tx 2): the
 *      explicit native destruction. The legacy lane has NO type-2
 *      branch anywhere — verify runs the SAME SPEND balance path
 *      (nodus_witness_verify.c:791-866) and apply the SAME
 *      update_utxo_set + route_tx_fee (nodus_witness_bft.c@17a89f929:752-921),
 *      so a legacy "burn" IS a fee-shaped destruction into the ONE
 *      committed counter supply_tracking.total_burned. The V2 call
 *      splits the DECLARATION (explicit burn_amount, >= 1) from the
 *      fee: Σnative_in == Σnative_out + fee + burn_amount, and —
 *      tokenomics-v3 P2 (P2-3) — total_burned += burn_amount and
 *      reward_pool += fee (two SETs, each bound to its observed
 *      counter; before P2 both went to total_burned). Non-native tokens
 *      must balance exactly — an explicit TOKEN burn is inexpressible
 *      in the legacy lane (nothing ever decrements tokens.supply) and
 *      is fail-closed here, never invented.
 *
 *   4. DNA_CORE / DNA_CORERULE_TOKEN_CREATE (runtime_op 3, legacy
 *      tx 3): custom-token registration. Source semantics preserved:
 *      output[0] is the token genesis output and the registry commits
 *      exactly its (token_id, amount, fp) (nodus_witness_bft.c@17a89f929:
 *      2243-2281); the creation fee must meet the governed floor —
 *      chain_config param 6 at the block's height, handed in by the
 *      engine as ctx->token_create_fee (final pre-testnet wipe W-C;
 *      before it, the compiled NODUS_W_TOKEN_CREATE_FEE, verify.c:
 *      776-789, which is still the no-row value) — and equal
 *      what the native inputs release (the block-level supply
 *      invariant rule, enforced per transaction here); metadata bounds
 *      are the client builder's (token_create.c:52-56 — name 1..32,
 *      symbol 1..8, decimals <= 18; JUDGMENT: the legacy witness never
 *      checked them). Honest fail-closed divergences: duplicate
 *      token_id REJECTS (legacy INSERT OR IGNORE dropped it silently),
 *      the token id must not be the native all-zero id, funding inputs
 *      must be native, non-genesis outputs native-only, and the
 *      registry row's timestamp is written 0 (wall-clock audit column,
 *      EXCLUDED from the token merkle leaf — roots_v2.c:36-37). The
 *      token id itself stays an OPAQUE caller-chosen 64-byte value,
 *      exactly the legacy wire behavior (the client derives it from a
 *      wall clock CLIENT-side; consensus never re-derives it — chain
 *      binding rides the envelope identities, not the token id).
 *
 *   5. SYSTEM / DNA_SYSRULE_STAKE (runtime_op 1, legacy tx 4 — O11):
 *      validator registration. Source semantics preserved from
 *      apply_stake (nodus_witness_bft.c@17a89f929:1505-1620) with ONE
 *      narrowing:
 *      the bond must EQUAL DNAC_SELF_STAKE_AMOUNT (the legacy floor
 *      :1568 was `>=`; final pre-testnet wipe W-B, decision
 *      2026-09-28-treasury-pools-and-exact-self-stake.md item 5), a new
 *      ACTIVE row with
 *      active_since = the executing height (:1583), the unstake
 *      destination fingerprint stored as 128 hex chars and the
 *      destination PUBKEY populated only when the fingerprint derives
 *      from the staker's own key (:1596-1600), every other column zero,
 *      validator_stats.active_count + 1 (:1610), and Rule I (one row per
 *      pubkey) as a mediated ABSENT read plus the CREATE/ABSENT
 *      precondition behind it. LABELED NARROWING: commission_bps <=
 *      DNAC_COMMISSION_BPS_MAX is now WITNESS-enforced — the legacy
 *      apply copied it unchecked and only the client lane bounded it.
 *
 *   6. DNA_CORE / DNA_CORERULE_SYSFUND (runtime_op 7 — O11): the
 *      funding/release half of every SYSTEM stake-lifecycle envelope.
 *      It carries NO amounts: the lock (STAKE bond / DELEGATE amount)
 *      and the release (UNDELEGATE amount) are derived from the SIBLING
 *      SYSTEM leg's call bytes, so record and funding cannot disagree
 *      and neither leg can be replayed against a different partner. It
 *      enforces the legacy consistency equation with the state amount
 *      named on the side it belongs to —
 *      Σnative_in == Σchange + fee + lock — and credits the fee and ONLY
 *      the fee to the reward pool (tokenomics-v3 P2; burned before P2)
 *      (a lock MOVES value into a supply bucket the conservation
 *      equation already counts; a RELEASE is not netted against the
 *      funding inputs at all — see rtn_sysfund_exec). The release UTXO
 *      reproduces the shipped synthetic-UTXO derivation
 *      (emit_synthetic_utxo, bft.c:1720-1729): kind 0x01, output_index
 *      100, owner = the delegator's fingerprint — but it is born LOCKED
 *      to L(h) + DNAC_UNDELEGATE_LOCK_EPOCHS · E (tokenomics-v3 P2-10,
 *      DIVERGENCE from the legacy unlock 0; rtn_sysfund_exec). LABELED
 *      NARROWING: native-token-only on both sides (the legacy staking
 *      applies summed only native DNAC and silently ignored any other
 *      token riding along). HF-8 (chain_config param 17, inert until
 *      voted): while it is active, the funding leg of a non-self
 *      DELEGATE also reads the delegator's v2_names row by owner (CORE
 *      NAMEOWN) and refuses a nameless delegator; its inputs are then
 *      1..14 (rtn_sysfund_name_gate). Generations 1-3 only: under the
 *      HF-6 generation (sub-slice 3e, decision D3) the rule — exemption
 *      delegator_fp == owner_fp(validator_id) — is the SYSTEM DELEGATE
 *      leg's (op 16 NAMEOWN2, rtn_delegate2_exec) and this leg is
 *      ungated.
 *
 *   7. SYSTEM / DNA_SYSRULE_DELEGATE (2) · DNA_SYSRULE_UNSTAKE (3) ·
 *      DNA_SYSRULE_UNDELEGATE (4) (legacy tx 5/6/7 — O11 S2+S3): the
 *      rest of the stake lifecycle, each documented at its own executor
 *      (rtn_delegate_exec / rtn_unstake_exec / rtn_undelegate_exec) with
 *      the apply_* site it preserves. All five SYSTEM record ops (1-5)
 *      share the 2-leg envelope shape, the one-signer call-identity
 *      authority rule and the CORE funding leg; they differ only in which
 *      rows they read and which columns they move. Every
 *      validator/delegation row they write is built FROM the record the
 *      mediated read observed and bound to it by EXISTS_VHASH, so a
 *      transition can only change the columns it names.
 *
 *   8. SYSTEM / DNA_SYSRULE_VALIDATOR_UPDATE (runtime_op 5, legacy tx 9
 *      — O12 S1): the validator's own commission change. Source
 *      semantics preserved from apply_validator_update
 *      (nodus_witness_bft.c@17a89f929:1934-2003): the row must exist and
 *      be in an
 *      updatable status (ACTIVE / ELIGIBLE / RETIRING — UNSTAKED and
 *      AUTO_RETIRED have frozen stake, :1970-1976); an INCREASE is
 *      DEFERRED one full epoch of delegator notice
 *      (pending_commission_bps + pending_effective_block, :1978-1987);
 *      a DECREASE (or an equal value) takes effect immediately and
 *      CLEARS any stale pending entry (:1987-1992); and
 *      last_validator_update_block always records the executing height
 *      (Rule K cooldown, :1993). Nothing else moves — no stake, no
 *      delegation total, no counter, no supply, no snapshot. Its funding
 *      leg is FEE-ONLY (lock = release = 0, the UNSTAKE shape).
 *
 * Every OTHER runtime_op the two descriptors own is a DETERMINISTIC
 * REJECT in these hooks until its own migration slice — ownership is
 * expressible, execution is fail-closed. Today that is CORE 4..6 (the
 * three C3 boundary rules).
 *
 * ── The verified authorization boundary ───────────────────────────────
 * nodus_rt_auth_dsa87_v1 is the ONE compiled implementation of
 * auth_kind 1 (both production entries bind the same symbol — scheme
 * verification cannot fork per domain). It verifies every signature
 * against the ENGINE-derived leg auth_digest, which commits — through
 * auth_context_commit (env_wire.h) — the chain identity, expiry, fee,
 * resource ceilings, and every leg's domain / runtime_op / ruleset
 * identity / call bytes. Changing ANY of them invalidates every
 * signature; the signature bytes themselves are covered only by the
 * full-wire wire_id (non-circularity). The verdict is ENGINE-owned: the caller cannot
 * supply one (no envelope field exists), the runtime cannot declare one
 * (exec only READS ctx->auth), and authorization work is priced once by
 * w_authbyte at reservation (no second charge anywhere).
 *
 * ── Canonical call_data encodings (JUDGMENT, independently tested) ────
 * The envelope framing layer treats call_data as opaque; the layouts
 * below are THIS release's canonical operation encodings, built by the
 * repository's standard conventions (fixed-width big-endian, exact
 * lengths, strictly ascending iteration, fail-closed decode).
 *
 * SPEND call v1 (exact length = 2 + 64*in + 232*out):
 *   in_count  u8   1..15   ── 15, not the legacy 16: the read budget is
 *                             NODUS_RT_MAX_READS(16) = 15 input reads +
 *                             1 supply read (honest narrowing, labeled)
 *   in_count × nullifier[64]              STRICTLY ascending
 *   out_count u8   1..16   (NODUS_T3_MAX_TX_OUTPUTS)
 *   out_count × ( owner_fp[128]           lowercase hex, exactly 128
 *               ‖ amount u64 BE
 *               ‖ token_id[64]            all-zero = native DNAC
 *               ‖ seed[32] )
 *
 * BURN call v1 (exact length = 2 + 64*in + 232*out + 8 — burn season;
 * CORE ruleset_version 2 enables ops 2 and 3, see runtime.c):
 *   the SPEND transfer section (in_count 1..15, out_count 0..16 — a
 *   full-value burn creates nothing) ‖ burn_amount u64 BE (>= 1; a
 *   zero burn IS a SPEND and has exactly one canonical encoding)
 *
 * TOKEN_CREATE call v1 (exact length = 109-fixed-max + 64*in + 232*out
 * — burn season):
 *   token_id[64]  (the NEW token — never the all-zero native id)
 *   ‖ name_len u8 (1..32) ‖ name  (printable ASCII minus ':')
 *   ‖ sym_len  u8 (1..8)  ‖ sym   (same rule)
 *   ‖ decimals u8 (0..18)
 *   ‖ transfer section (in_count 1..14 — the read budget funds 14
 *     input reads + 1 supply read + 1 registry read; out_count 1..16,
 *     output[0] = the token genesis output, outputs[1..] native)
 *
 * SYSFUND call v1 (exact length = 2 + 64*in + 232*out — O11): EXACTLY
 * the SPEND transfer section, in_count 1..15, out_count 0..16 (a bond
 * that consumes the whole input set creates no change — the BURN
 * precedent), every output NATIVE. No amount field of its own.
 * HF-8 (design docs/plans/2026-10-07-delegate-name-required-design.md rev
 * 2 §1): from the chain_config param-17 activation height on, the
 * funding leg of a DELEGATE whose delegator is not the validator itself
 * (rtn_sysfund_name_gate) takes in_count 1..14 — the read budget funds 14
 * input reads + 1 pool read + 1 NAMEOWN read of the delegator — and is
 * refused unless the delegator owns a v2_names row. The framing bound
 * stays 1..15 (a gated 15-input leg is refused by the hooks, not by the
 * decoder); every other sibling, a self-delegation and every block below
 * the activation height keep 1..15. Under the HF-6 generation (sub-slice
 * 3e, decision D3) the funding leg of a DELEGATE is never gated (1..15):
 * the name read is the SYSTEM leg's (op 16), see rtn_deleg2_name_gate.
 *
 * SYSTEM stake-lifecycle calls v1 (O11 — all BE, all exact-length; the
 * shared decoder block below the auth section holds the parsers, since
 * both domains' hooks consume them):
 *   STAKE      (op 1) staker_pubkey[2592] ‖ commission_bps u16
 *                     ‖ bond u64 ‖ unstake_destination_fp[64 raw] = 2666
 *   DELEGATE   (op 2) delegator_pubkey[2592] ‖ validator_pubkey[2592]
 *                     ‖ amount u64                                 = 5192
 *   UNSTAKE    (op 3) validator_pubkey[2592]                       = 2592
 *   UNDELEGATE (op 4) same layout as DELEGATE                      = 5192
 *   VALIDATOR_UPDATE (op 5, O12 S1)
 *                     identity_pubkey[2592] ‖ new_commission_bps u16
 *                                                                 = 2594
 * All five EXECUTE (S1 shipped op 1; S2+S3 the rest; O12 S1 op 5). The
 * CORE funding leg derives its lock/release from these same layouts,
 * through the same compiled parsers. These are the layouts of
 * GENERATIONS 1-3. HF-6 sub-slice 3c: under the HF-6 generation (>=
 * NODUS_RT_GEN_STORAGE) ops 2-5 take the 64-byte-identity layouts of
 * design rev 6 §2 (136 / 128 / 136 / 130 bytes — "the generation-4 calls
 * of ops 2-5" block below; UNSTAKE and VALIDATOR_UPDATE carry the owner,
 * khan decision 2026-10-13 "C2"), authorized by the row / delegation
 * OWNER (rtn_sys_owner_auth, kind 1 or kind 3), on adapter ops 13 / 14 /
 * 15;
 * HF-6 slice 4: STAKE takes the 7301-byte owner + node-consent layout
 * (owner_fp ‖ consensus_pk ‖ consent_sig ‖ expiry ‖ commission ‖ bond)
 * on adapter ops 7 / 13 / 17 (rtn_stake2_exec; + the read-only op 16 of
 * the staker's name under the HF-8 gate). ROTATE_CONSENSUS_KEY
 * (op 10) is NOT a call of any generation: the khan removed it from HF-6
 * (decision docs/plans/decisions/2026-10-13-kurultay-18-summary.md item
 * 1) — no descriptor owns op 10, so admission refuses it like any unowned
 * op, and no hook below decodes it. A consensus key is changed by
 * UNSTAKE + a new STAKE under a fresh key.
 *
 * ⚠ DELIBERATELY DROPPED on V2 — the legacy VALIDATOR_UPDATE wire also
 * carried `signed_at_block[8 BE]` after the bps field (bft.c:1913,
 * 1944). The witness NEVER read it: apply_validator_update decodes the
 * bps and states outright that signed_at_block is "a verify-time field
 * (freshness); not consumed here" (bft.c:1932, 1951). On V2 that role
 * belongs to the ENVELOPE — expiry_height is committed by
 * auth_context_commit and the committed-intent replay guard closes
 * re-submission — so carrying a second, runtime-owned freshness field
 * would be inventing a rule the source never enforced and giving one
 * intent many encodings. The call is 2594 bytes, exactly.
 *
 * CHAIN_CONFIG call v2 (exact length = 41 — capacity season; SYSTEM
 * ruleset_version IS the call-format version, the repository's
 * versioning axis for runtime-call semantics):
 *   param_id u8 ‖ new_value u64 ‖ effective u64 ‖ nonce u64
 *   ‖ signed_at u64 ‖ valid_before u64
 *   The call now carries ONLY the canonical proposal. Committee
 *   approval evidence — formerly vote_count(5..8) × (pubkey ‖ sig)
 *   INSIDE these call bytes, capped by the old 64 KiB envelope fit —
 *   moved into versioned AUTHORIZATION evidence: auth_kind 2
 *   (NODUS_RT_AUTHKIND_DSA87_CC_V1, nodus_witness_runtime.h), which
 *   references the ENGINE-resolved governing snapshot by index and so
 *   scales to the full release validator ceiling
 *   (DNA_MAX_ACTIVE_VALIDATORS) under the derived 1 MiB envelope bound.
 *   The v1 call format is RETIRED with SYSTEM ruleset v1 (no committed
 *   consumer exists — Ledger V2 is inactive); v1 bytes are never
 *   reinterpreted: a v1 leg names ruleset_version 1, which no compiled
 *   runtime resolves any more.
 *
 * ── Capacity derivation (the DNA_ENV_MAX_TOTAL_LEN proof) ─────────────
 * The _Static_asserts below pin the worst-case LEGAL envelope shapes
 * against the constants they derive from; the independent oracle
 * (shared/dnac/tests/env_wire_oracle.py) reproduces the same numbers:
 *   single leg, CHAIN_CONFIG carrying ALL 128 release-ceiling approvals:
 *     43 + 30 + 41 + (1 + 15×7219) + (2 + 128×4629) = 700,914
 *   plus a maximal 15-distinct-owner / 16-output SPEND leg (the largest
 *   legal multi-leg composition under the per-runtime auth-kind
 *   allowlists — CORE legs carry kind 1 only):
 *     + 30 + (2 + 15×64 + 16×232) + (1 + 15×7219) = 813,904
 *   both <= 1,048,576 = DNA_ENV_MAX_TOTAL_LEN = 2^20 (the smallest
 *   power of two containing the worst case).
 * These two are HISTORY: O11 (DELEGATE under kind 2, 819,098), then
 * general multisig (CORE admits auth_kind 3 — a TOKEN_CREATE leg under
 * the maximal kind-3 blob beside that DELEGATE leg, 858,119) and then
 * HF-6 slice 4 (the 7301-byte generation-4 STAKE replaces the DELEGATE
 * leg, 860,228) dominate them; the governing asserts are the "O11
 * capacity derivation" and "General-multisig capacity derivation" blocks
 * below. 2^20 still holds.
 *
 * ── Honest divergences from the legacy lane (all fail-closed) ─────────
 *   - PER-TOKEN conservation: Σin == Σout per non-native token and
 *     Σnative_in == Σnative_out + fee. The legacy verify sums tokens
 *     blindly (verify.c:753-758 / 792); the block-level supply gate is
 *     what caught native imbalance there. Here no value can be created
 *     or destroyed per token, at the transaction boundary.
 *   - NO spent-nullifier audit insert: V2 replay protection is the
 *     UTXO row itself (spend deletes it; re-spend = missing input) plus
 *     the engine's derived-id replay matrix. The legacy `nullifiers`
 *     table stays a legacy-lane structure.
 *   - Duplicate output identity REJECTS (legacy utxo_add dropped the
 *     row silently); an output whose identity equals a still-live row
 *     (including one of this leg's own inputs) rejects via the
 *     CREATE/ABSENT precondition — canonical order applies CREATEs
 *     before DELETEs.
 *   - created_at / created_at_unix are written 0: deterministic lane,
 *     no wall clock (both columns are audit-only — neither enters the
 *     UTXO merkle leaf (nodus_witness_merkle.c:136) nor the
 *     chain-config leaf (nodus_witness_chain_config.c:389)).
 *   - supply_tracking.last_tx_hash is left unchanged (audit column;
 *     the typed effect carries no side-band audit payload).
 *   - a SYSTEM CHAIN_CONFIG leg requires envelope fee_amount == 0:
 *     the legacy lane funds its fee from CORE inputs inside the same
 *     transaction; a single-leg SYSTEM envelope has no funding leg, and
 *     inventing a SYSTEM fee sink would be inventing economics. The
 *     cross-domain fee leg is a later season.
 *
 * ── Purity ────────────────────────────────────────────────────────────
 * The auth/read_plan/exec hooks touch NO database, NO clock, NO RNG and
 * allocate NOTHING (a hook has no node-fault-free failure channel for
 * allocation; -2 is reserved for hash/crypto backend failure). The
 * compiled adapters at the bottom are the ONLY storage-touching code,
 * reached exclusively through the engine's mediated read / validated
 * effect paths, always scoped by the resolved runtime's own domain id.
 *
 * @file nodus_witness_rt_native.c
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_rt_native.h"   /* scan-v3 describer   */
#include "witness/nodus_witness_v2_claims.h"   /* nodus_witness_v2_chain_id */
#include "witness/nodus_witness_v2_adapter.h"
#include "witness/nodus_witness_delegation.h"
                            /* NODUS_MAX_DELEGATORS_PER_VALIDATOR — the
                             * ONE authority for the per-validator
                             * delegator cap. This file already binds the
                             * `delegations` table directly (the
                             * rtn_sys_del_fetch / rtn_sys_delegcnt_fetch
                             * hooks below), so taking the module's own
                             * policy constant from its header is the
                             * honest coupling; a second literal 64 here
                             * is exactly the drift that produced the bug
                             * this cap fixes (O15J Block 2). */
#include "witness/nodus_witness_v2_epoch.h"
                            /* nodus_v2_power_exit_boundary — L(h), the
                             * ONE authority for where the UNDELEGATE
                             * release lock starts (tokenomics-v3 P2-10) */
#include "witness/nodus_witness_v2_econ.h"
                            /* NODUS_V2_SETTLE_OUT_IDX_BASE — the payday
                             * base the storage exit index sits below */
#include "witness/nodus_witness_v2_storage.h"
                            /* HF-9 WP4: nodus_witness_storage_limits_at —
                             * the generation's set / bitmap limit of a
                             * committed row */
#include "witness/nodus_witness_roots_v2.h"
                            /* storage reward v1: NODUS_STORAGE_SET_MAX,
                             * the DNA_V2_STORAGE_* status bytes and the
                             * exit index (dnac/ledger_roots_v2.h) */
#include "nodus/nodus_chain_config.h"

#include "dnac/dnac.h"                 /* DNAC_MIN_FEE_RAW, DNAC_CFG_*   */
#include "dnac/validator.h"            /* DNAC_VALIDATOR_ACTIVE (O11)    */
#include "dnac/ledger_ids.h"           /* dna_bft_quorum                 */
#include "dnac/effect_wire.h"
#include "dnac/msig_wire.h"            /* auth_kind 3 descriptors        */
#include "dnac/valbind_wire.h"         /* HF-6 slice 4: STAKE consent,
                                        * validator_id (design §6.1/§6.2) */
#include "witness/nodus_witness_validator.h"
                            /* HF-6 slice 4: NODUS_V2_KEY_* — the
                             * consensus-key reservation (op 17) */
#include "dnac/res_meter.h"            /* dna_ck_add_u64                 */
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h" /* qgp_dsa87_verify               */

#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

/* ── Local wire helpers (BE, the shared/dnac discipline) ────────────── */
static uint64_t rtn_get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static void rtn_put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}
static void rtn_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
/* archive reward (STORAGE_REPORT call / storage record) */
static uint32_t rtn_get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint16_t rtn_get16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

/* ══════════════════════════════════════════════════════════════════════
 * The shared authorization implementation — kinds 1, 2 and 3
 * (contract: runtime.h; ONE compiled symbol for both production
 * entries, so scheme verification cannot fork per domain)
 * ════════════════════════════════════════════════════════════════════ */

/* The operation-shape bounds participate in the capacity derivation, so
 * they are defined HERE, ahead of the asserts that consume them (their
 * consumers live in the CORE/SYSTEM sections below). */
#define RTN_SPEND_MAX_IN      15u  /* NODUS_RT_MAX_READS - 1 supply read */
#define RTN_SPEND_MAX_OUT     16u  /* NODUS_T3_MAX_TX_OUTPUTS            */
#define RTN_SPEND_OUT_LEN     232u /* fp128 + amount8 + token64 + seed32 */
/* BURN call v1 = the SPEND transfer surface + one explicit trailing
 * burn_amount u64 (burn season). Same read budget, and out_count may be
 * 0 (a full-value burn creates nothing). */
#define RTN_BURN_MAX_IN       RTN_SPEND_MAX_IN
#define RTN_BURN_MAX_OUT      RTN_SPEND_MAX_OUT
/* TOKEN_CREATE call v1 (burn season): the read budget funds in_count
 * input reads + 1 supply read + 1 token-registry read, so the input
 * ceiling narrows to NODUS_RT_MAX_READS(16) − 2 = 14 (the SPEND 15-of-16
 * honest-narrowing precedent). Field bounds are the CLIENT builder's
 * rules (dnac/src/transaction/token_create.c:52-56 — the one shipped
 * producer; the legacy witness never checked them: JUDGMENT, fail-closed
 * direction). */
#define RTN_TC_MAX_IN         14u
#define RTN_TC_MAX_OUT        16u  /* NODUS_T3_MAX_TX_OUTPUTS            */
#define RTN_TC_NAME_MAX       32u
#define RTN_TC_SYM_MAX        8u
#define RTN_TC_DECIMALS_MAX   18u
/** CHAIN_CONFIG call v2: the canonical PROPOSAL, nothing else (header
 *  block — approval evidence lives in auth_kind 2). Exact length. */
#define RTN_CC_CALL_LEN  41u
/* HF-4 NAME_REGISTER call v1 (design docs/plans/2026-10-02-onchain-names-
 * design.md rev 4 §2 "Call"): name_len u8 ‖ name ‖ price u64 BE ‖
 * transfer section. The read budget funds in_count input reads + the
 * reward pool + NAME(name) + OWNER(owner) = NODUS_RT_MAX_READS (16), so
 * the input ceiling is 13 (the TOKEN_CREATE 14-of-16 precedent); out
 * 0..16, every output native. */
#define RTN_NAME_MAX_IN       13u
#define RTN_NAME_MAX_OUT      16u
/* HF-8 (design docs/plans/2026-10-07-delegate-name-required-design.md rev
 * 2 §1): under the name gate (rtn_sysfund_name_gate) the SYSFUND funding
 * leg of a DELEGATE reads in_count inputs + the reward pool + the
 * delegator's NAMEOWN row = NODUS_RT_MAX_READS (16), so its input ceiling
 * is 14 (the TOKEN_CREATE 14-of-16 precedent). Without the gate — before
 * the activation height, a self-delegation, every other SYSFUND sibling —
 * it stays RTN_SPEND_MAX_IN (15). The call's FRAMING bound is unchanged
 * (rtn_sysfund_parse still admits 15): the narrowing is a state-dependent
 * refusal of the hooks, so the capacity derivations below keep their
 * 15-input worst case. */
#define RTN_SYSFUND_DLG_MAX_IN 14u
#define RTN_NAME_REC_LEN      72u  /* owner 64 ‖ registered_height u64 BE */

/* Capacity-derivation pins (header block above). Every participating
 * bound enters BY MACRO — a drift in any of them re-derives, or breaks,
 * the envelope ceiling visibly (review finding: literals would go
 * drift-blind on the call-shape side). */
_Static_assert(NODUS_RT_AUTH_APPROVAL_LEN == 2u + (unsigned)NODUS_CC_SIG_SIZE,
               "kind-2 approval unit drifted");
_Static_assert((unsigned)DNA_ENV_FIXED_HEAD + DNA_ENV_LEG_HDR_LEN +
                   RTN_CC_CALL_LEN +
                   (1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                             NODUS_RT_AUTH_SIGNER_LEN) +
                   (2u + (unsigned)DNA_MAX_ACTIVE_VALIDATORS *
                             NODUS_RT_AUTH_APPROVAL_LEN) == 700914u,
               "worst-case single-leg CHAIN_CONFIG envelope drifted");
_Static_assert(700914u + DNA_ENV_LEG_HDR_LEN +
                   (2u + RTN_SPEND_MAX_IN * 64u +
                    RTN_SPEND_MAX_OUT * RTN_SPEND_OUT_LEN) +
                   (1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                             NODUS_RT_AUTH_SIGNER_LEN) == 813904u,
               "worst-case CC+SPEND two-leg envelope drifted");
/* Burn season: the worst CORE leg is now TOKEN_CREATE (its call is 43
 * bytes longer than the maximal SPEND call: 109 fixed + 14*64 + 16*232
 * = 4717 vs 4674), so the worst framing-legal envelope is CC + one
 * maximal TOKEN_CREATE leg. The BURN call (SPEND + 8) sits between the
 * two and is dominated. */
_Static_assert((64u + 1u + RTN_TC_NAME_MAX + 1u + RTN_TC_SYM_MAX + 1u +
                1u + RTN_TC_MAX_IN * 64u +
                1u + RTN_TC_MAX_OUT * RTN_SPEND_OUT_LEN) == 4717u,
               "maximal TOKEN_CREATE call drifted");
_Static_assert(700914u + DNA_ENV_LEG_HDR_LEN + 4717u +
                   (1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                             NODUS_RT_AUTH_SIGNER_LEN) == 813947u,
               "worst-case CC+TOKEN_CREATE two-leg envelope drifted");
/* HF-4: the maximal NAME_REGISTER call (1 + 36 + 8 + 1 + 13·64 + 1 +
 * 16·232 = 4591) is SHORTER than the maximal TOKEN_CREATE call (4717),
 * so the worst-case envelope derivations above (and the O11 ones below)
 * stay the governing bounds — pinned, not assumed. */
_Static_assert((1u + DNAC_NAME_MAX_LEN + 8u + 1u + RTN_NAME_MAX_IN * 64u +
                1u + RTN_NAME_MAX_OUT * RTN_SPEND_OUT_LEN) == 4591u &&
               4591u < 4717u,
               "a maximal NAME_REGISTER call no longer fits under the "
               "TOKEN_CREATE capacity derivation");
_Static_assert(RTN_NAME_MAX_IN + 3u == NODUS_RT_MAX_READS,
               "NAME_REGISTER reads: inputs + pool + NAME + OWNER");
_Static_assert(RTN_SYSFUND_DLG_MAX_IN + 2u == NODUS_RT_MAX_READS &&
                   RTN_SYSFUND_DLG_MAX_IN < RTN_SPEND_MAX_IN,
               "HF-8 gated SYSFUND reads: inputs + pool + NAMEOWN");
/* "Worst case" means worst FRAMING-AND-ALLOWLIST-legal: an envelope the
 * pre-BEGIN admission scan and the authorization stage accept and the
 * block therefore RESERVES AND PAYS FOR, whether or not exec later
 * rejects it (the CC+TC pair above can never execute — fee rules are
 * mutually exclusive; the O11 stake shapes below verify their kind-2
 * signatures and die only at exec's own authority rule). Over-covering
 * is the conservative direction for an admission bound.
 *
 * O11: the CC-carrying shapes above are now DOMINATED — a SYSTEM
 * DELEGATE/UNDELEGATE leg carries a 5192-byte call under the same
 * maximal kind-2 blob (SYSTEM's allowlist permits carriage; the op's
 * exec rejects kind 2, AFTER the block already accounted for it). The
 * governing worst-case asserts live with the stake call macros below
 * (search: "O11 capacity derivation"); the two shapes here stay pinned
 * as identities because the oracle and test_v2_capacity re-derive both
 * as control legs. */
/* TOKEN_CREATE checks ONLY its own creation floor: that is sound iff the
 * creation fee dominates BOTH generic floors — pinned, not assumed. The
 * compiled constant is the floor when no param-6 row is active. */
_Static_assert(NODUS_W_TOKEN_CREATE_FEE >= DNAC_MIN_FEE_RAW &&
                   NODUS_W_TOKEN_CREATE_FEE >= NODUS_W_BASE_TX_FEE,
               "the TOKEN_CREATE fee floor no longer dominates the "
               "generic fee floors — re-derive the rtn_tc_exec fee gate");
/* Final pre-testnet wipe W-C: the SAME soundness condition for the
 * governed floor (chain_config param 6, TOKEN_CREATE_FEE_RAW): the LOWEST
 * value governance may vote (DNAC_CFG_MIN_TOKEN_CREATE_FEE) must still
 * dominate both generic floors, or a legal vote would let a TOKEN_CREATE
 * pay less than a plain transfer. Its ceiling is the compiled constant
 * above — the value the chain charged before the parameter existed. */
_Static_assert(DNAC_CFG_MIN_TOKEN_CREATE_FEE >= DNAC_MIN_FEE_RAW &&
                   DNAC_CFG_MIN_TOKEN_CREATE_FEE >= NODUS_W_BASE_TX_FEE,
               "the governed TOKEN_CREATE fee floor can be voted below a "
               "generic fee floor — re-derive DNAC_CFG_MIN_TOKEN_CREATE_FEE");
_Static_assert(DNAC_CFG_MAX_TOKEN_CREATE_FEE == NODUS_W_TOKEN_CREATE_FEE,
               "the governed TOKEN_CREATE fee ceiling is no longer the "
               "pre-governance compiled fee (design §1 W-C range)");

/* ── Capacity-season tags (each EXACTLY 16 bytes, zero-padded ASCII —
 *    the env_wire.c discipline; collision-scanned against the full
 *    "NDS.*" namespace, 64 tags at introduction time). ──────────────── */

/** "NDS.CCSET.v1" (12 chars) + 4 zero bytes — resolved-committee-set
 *  hash. */
static const uint8_t TAG_CCSET[16] = {
    'N','D','S','.','C','C','S','E','T','.','v','1', 0, 0, 0, 0
};
/** "NDS.CCAPPR.v1" (13 chars) + 3 zero bytes — committee approval
 *  digest. */
static const uint8_t TAG_CCAPPR[16] = {
    'N','D','S','.','C','C','A','P','P','R','.','v','1', 0, 0, 0
};

int nodus_rt_committee_set_hash(const uint8_t (*fps)[64], uint32_t count,
                                uint8_t out[64]) {
    if (!fps || !out) return -1;
    if (count == 0 || count > DNA_MAX_ACTIVE_VALIDATORS) return -1;
    /* preimage: tag(16) ‖ count u16 BE ‖ count × fp[64] — the fps in
     * COMMITTEE ORDER (the stake-ranked order the resolution returns),
     * so the hash commits both membership AND seat positions. Stack:
     * 18 + 128×64 = 8210 bytes max. */
    uint8_t pre[16 + 2 + (size_t)DNA_MAX_ACTIVE_VALIDATORS * 64];
    size_t off = 0;
    memcpy(pre + off, TAG_CCSET, 16); off += 16;
    pre[off++] = (uint8_t)(count >> 8);
    pre[off++] = (uint8_t)count;
    for (uint32_t i = 0; i < count; i++) {
        memcpy(pre + off, fps[i], 64);
        off += 64;
    }
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -1;
}

int nodus_rt_cc_approval_digest(const uint8_t leg_auth_digest[64],
                                const uint8_t set_hash[64],
                                uint64_t epoch, uint16_t index,
                                uint8_t out[64]) {
    if (!leg_auth_digest || !set_hash || !out) return -1;
    /* preimage: tag(16) ‖ leg_auth_digest(64) ‖ set_hash(64)
     * ‖ epoch u64 BE ‖ index u16 BE = 154 bytes. Binds everything the
     * submitter signature binds (through leg_auth_digest →
     * auth_context_commit: chain, domain, runtime_op, ruleset identity,
     * proposal call bytes, fee, expiry, resource ceilings) PLUS the
     * exact governing snapshot (set hash + epoch) and the signer's own
     * seat — a vote cannot be replayed against another committee,
     * another epoch, or from another seat. */
    uint8_t pre[16 + 64 + 64 + 8 + 2];
    size_t off = 0;
    memcpy(pre + off, TAG_CCAPPR, 16); off += 16;
    memcpy(pre + off, leg_auth_digest, 64); off += 64;
    memcpy(pre + off, set_hash, 64); off += 64;
    rtn_put64(pre + off, epoch); off += 8;
    pre[off++] = (uint8_t)(index >> 8);
    pre[off++] = (uint8_t)index;
    if (off != sizeof(pre)) return -1;   /* final-offset proof           */
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -1;
}

/* Signature-verification accounting (declared in nodus_witness_runtime.h).
 * Thread-local, node-local, read by CheckTx only. */
static _Thread_local uint64_t tl_auth_verifications = 0;

void nodus_rt_auth_note_verifications(uint32_t n) {
    tl_auth_verifications += n;
}

uint64_t nodus_rt_auth_take_verifications(void) {
    uint64_t n = tl_auth_verifications;
    tl_auth_verifications = 0;
    return n;
}

/**
 * Parse + verify the SUBMITTER section (the whole kind-1 body; kind 2's
 * leading section). Fills the verdict's signer fields.
 * @param exact  non-zero = the section must consume alen EXACTLY
 *               (kind 1); zero = a tail may follow (kind 2).
 * @param verify non-zero = every signature is checked against `digest`
 *               (the auth hook — ALWAYS 1 there); zero = framing only,
 *               `digest` unused — ONLY for an item the chain already
 *               APPLIED (nodus_rt_native_committed_signer_fp, scan),
 *               whose signatures the apply verified.
 * @return 0 with *consumed_out set / -1 reject / -2 node fault.
 */
static int rtn_auth_submitters(const uint8_t *a, uint32_t alen,
                               const uint8_t digest[64], int exact,
                               int verify,
                               nodus_rt_auth_verdict_t *out,
                               uint64_t *consumed_out) {
    if (alen < 1) return -1;
    uint32_t n = a[0];
    if (n < 1 || n > NODUS_RT_AUTH_MAX_SIGNERS) return -1;
    /* checked framing arithmetic (mutation target: a truncating
     * multiply must break the LEGAL maximum shape, not overflow) */
    uint64_t body = 0, need = 0;
    if (dna_ck_mul_u64((uint64_t)n, NODUS_RT_AUTH_SIGNER_LEN, &body) != 0 ||
        dna_ck_add_u64(1u, body, &need) != 0)
        return -1;
    if (exact ? ((uint64_t)alen != need) : ((uint64_t)alen < need))
        return -1;
    const uint8_t *prev_pk = NULL;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *pk  = a + 1 + (size_t)i * NODUS_RT_AUTH_SIGNER_LEN;
        const uint8_t *sig = pk + NODUS_CC_PUBKEY_SIZE;
        /* zero-pubkey reject (the verify.c:657 discipline: first 32
         * bytes all zero marks a null key) */
        int allz = 1;
        for (int k = 0; k < 32 && allz; k++)
            if (pk[k] != 0) allz = 0;
        if (allz) return -1;
        /* strictly ascending pubkeys: ONE canonical encoding per signer
         * set — duplicates and disorder both reject */
        if (prev_pk && memcmp(prev_pk, pk, NODUS_CC_PUBKEY_SIZE) >= 0)
            return -1;
        prev_pk = pk;
        if (verify) {
            nodus_rt_auth_note_verifications(1);
            if (qgp_dsa87_verify(sig, NODUS_CC_SIG_SIZE, digest, 64, pk) != 0)
                return -1;               /* invalid signature: reject    */
        }
        if (qgp_sha3_512(pk, NODUS_CC_PUBKEY_SIZE,
                         out->signer_fp[i]) != 0)
            return -2;                   /* hash backend: NODE fault     */
    }
    out->n_signers = (uint16_t)n;
    *consumed_out = need;
    return 0;
}

/**
 * auth_kind 3 (general multisig — decision 2026-09-29-general-multisig.md,
 * design §7 rev 2): parse the DESCRIPTOR section that follows the signer
 * section (`off` = its first byte) and fill the verdict's multisig fields.
 * The signer section is already verified (out->n_signers set; its
 * pubkeys sit at a + 1 + i × NODUS_RT_AUTH_SIGNER_LEN, strictly
 * ascending).
 *
 *   dcount u8 (1 .. NODUS_RT_MSIG_MAX_DESC — 0 would be a second spelling
 *              of kind 1)
 *   dcount × ( dlen u16 BE ‖ descriptor[dlen] )
 *
 * Every descriptor passes dna_msig_desc_parse (tag, 2 <= N <= 7,
 * 1 <= M <= N, dlen == 18 + N × 2592 EXACTLY, strictly ascending keys,
 * no zero key — the signer section's own zero-key rule); descriptors are
 * STRICTLY ascending by address (one canonical encoding, no duplicate);
 * Σ N <= NODUS_RT_MSIG_MAX_KEYS (F3.1); the blob is consumed EXACTLY.
 * Satisfaction (>= M of the descriptor's keys among the verified signer
 * keys) is RECORDED, never judged here: use and ownership are exec's
 * (F1.2). The key match is a byte-exact merge of two strictly ascending
 * lists — no hashing, one comparison per step.
 * @return 0 / -1 reject / -2 hash-backend NODE fault.
 */
static int rtn_auth_msig(const uint8_t *a, uint32_t alen, uint64_t off,
                         nodus_rt_auth_verdict_t *out) {
    if (off >= (uint64_t)alen) return -1;           /* no dcount byte   */
    uint32_t dc = a[off];
    off += 1;
    if (dc < 1 || dc > NODUS_RT_MSIG_MAX_DESC) return -1;
    const uint8_t *signers = a + 1;
    const uint32_t ns = out->n_signers;
    uint32_t sum_n = 0;
    for (uint32_t i = 0; i < dc; i++) {
        if ((uint64_t)alen - off < 2u) return -1;   /* truncated dlen   */
        uint32_t dlen = ((uint32_t)a[off] << 8) | a[off + 1];
        off += 2;
        if ((uint64_t)alen - off < (uint64_t)dlen) return -1;
        const uint8_t *d = a + off;
        uint8_t m = 0, n = 0;
        const uint8_t *keys = NULL;
        if (dna_msig_desc_parse(d, dlen, &m, &n, &keys) != 0) return -1;
        sum_n += n;
        if (sum_n > (uint32_t)NODUS_RT_MSIG_MAX_KEYS) return -1;
        if (qgp_sha3_512(d, dlen, out->msig_addr[i]) != 0) return -2;
        if (i > 0 && memcmp(out->msig_addr[i - 1], out->msig_addr[i],
                            64) >= 0)
            return -1;                   /* duplicate or disorder        */
        uint32_t hit = 0, si = 0, ki = 0;
        while (si < ns && ki < n) {
            int c = memcmp(signers + (size_t)si * NODUS_RT_AUTH_SIGNER_LEN,
                           keys + (size_t)ki * DNA_MSIG_PUBKEY_LEN,
                           DNA_MSIG_PUBKEY_LEN);
            if (c == 0) { hit++; si++; ki++; }
            else if (c < 0) si++;
            else ki++;
        }
        out->msig_satisfied[i] = (hit >= m) ? 1u : 0u;
        /* HF-6 3c (D6): recorded, never judged here — every verified
         * signer matched one of THIS descriptor's keys (the merge counts
         * each signer at most once: both lists strictly ascending) */
        if (hit == ns)
            out->msig_signers_in_desc |= (uint8_t)(1u << i);
        off += dlen;
    }
    if (off != (uint64_t)alen) return -1;           /* trailing bytes   */
    out->n_msig = (uint16_t)dc;
    return 0;
}

/* HF-10 Z-32 (plan docs/plans/approved/2026-12-04-hf10.md §8.1, P-3
 * approved 2026-12-04): the digest a kind-3 signer signs from generation 7,
 *   msig_digest = SHA3-512(TAG16 "NDS.MSIGAUTH.v1" ‖ leg_auth_digest[64] ‖
 *                          dcount u8 ‖ addr[64] × dcount)
 * TAG16 = the 15 ASCII tag bytes then one zero byte; the addresses are the
 * SHA3-512 of each carried descriptor, in the carried (strictly ascending)
 * order. A descriptor swapped after signing changes an address, so every
 * signature fails (the R11 attack, T-6). The leg digest itself — AUTHCTX,
 * intent_id, tx_id — is unchanged: descriptors are not signatures, so the
 * signing context stays non-circular (F-35). Exported so the wallet-side
 * builders and the tests derive the same bytes.
 * @return 0 / -1 NULL argument or dcount outside 1..NODUS_RT_MSIG_MAX_DESC /
 *         -2 hash-backend fault. */
int nodus_rt_msig_auth_digest(const uint8_t leg_auth_digest[64],
                              uint8_t dcount,
                              const uint8_t addr[][64], uint8_t out[64]) {
    if (!leg_auth_digest || !addr || !out || dcount < 1 ||
        dcount > NODUS_RT_MSIG_MAX_DESC)
        return -1;
    uint8_t pre[16 + 64 + 1 + (size_t)NODUS_RT_MSIG_MAX_DESC * 64];
    size_t off = 0;
    memset(pre, 0, 16);
    memcpy(pre, "NDS.MSIGAUTH.v1", 15);
    off = 16;
    memcpy(pre + off, leg_auth_digest, 64);
    off += 64;
    pre[off++] = dcount;
    for (uint8_t i = 0; i < dcount; i++) {
        memcpy(pre + off, addr[i], 64);
        off += 64;
    }
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -2;
}

/* The signature half of rtn_auth_submitters, run AFTER the framing and the
 * descriptor section are parsed (generation 7, kind 3): every signer's
 * signature is verified against `digest`. The caller already framed the
 * section (n signers, strictly ascending keys), so only the signature
 * check remains. @return 0 / -1 an invalid signature. */
static int rtn_auth_verify_signers(const uint8_t *a, uint32_t n,
                                   const uint8_t digest[64]) {
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *pk  = a + 1 + (size_t)i * NODUS_RT_AUTH_SIGNER_LEN;
        const uint8_t *sig = pk + NODUS_CC_PUBKEY_SIZE;
        nodus_rt_auth_note_verifications(1);
        if (qgp_dsa87_verify(sig, NODUS_CC_SIG_SIZE, digest, 64, pk) != 0)
            return -1;
    }
    return 0;
}

int nodus_rt_auth_dsa87_v1(const nodus_domain_runtime_t *rt,
                           const dna_env_view_t *env, uint16_t leg_index,
                           const nodus_rt_exec_ctx_t *ctx,
                           nodus_rt_auth_verdict_t *out) {
    if (!env || !ctx || !ctx->leg_auth_digest || !out) return -2;
    memset(out, 0, sizeof(*out));
    if (leg_index >= env->leg_count || !env->buf) return -2;

    const dna_env_leg_hdr_t *h = &env->leg[leg_index];
    const uint8_t *a = env->buf + env->auth_off[leg_index];
    uint32_t alen = h->auth_len;

    if (h->auth_kind == NODUS_RT_AUTHKIND_DSA87_MULTI_V1) {
        uint64_t consumed = 0;
        int rc = rtn_auth_submitters(a, alen, ctx->leg_auth_digest,
                                     /*exact=*/1, /*verify=*/1, out,
                                     &consumed);
        if (rc != 0) { memset(out, 0, sizeof(*out)); return rc; }
        return 0;
    }

    if (h->auth_kind == NODUS_RT_AUTHKIND_DSA87_MSIG_V1) {
        uint64_t consumed = 0;
        if (rt && rt->generation >= NODUS_RT_GEN_SLASH) {
            /* HF-10 Z-32 (P-3): the order is reversed — frame the signer
             * section WITHOUT verifying, parse the descriptors (their
             * addresses), derive the descriptor-bound digest, THEN verify
             * every signature against it. Framing and descriptor rejects
             * are -1 as before; an invalid signature is -1. */
            uint8_t msd[64];
            int rc = rtn_auth_submitters(a, alen, NULL, /*exact=*/0,
                                         /*verify=*/0, out, &consumed);
            if (rc == 0) rc = rtn_auth_msig(a, alen, consumed, out);
            if (rc == 0 && out->n_msig >= 1 && out->n_msig <= 255)
                rc = nodus_rt_msig_auth_digest(
                         ctx->leg_auth_digest, (uint8_t)out->n_msig,
                         (const uint8_t (*)[64])out->msig_addr, msd);
            else if (rc == 0)
                rc = -1;
            if (rc == 0) rc = rtn_auth_verify_signers(a, out->n_signers, msd);
            if (rc != 0) { memset(out, 0, sizeof(*out)); return rc; }
            return 0;
        }
        /* general multisig: the kind-1 body (same signatures over the
         * same leg digest — no new preimage), then the descriptors */
        int rc = rtn_auth_submitters(a, alen, ctx->leg_auth_digest,
                                     /*exact=*/0, /*verify=*/1, out,
                                     &consumed);
        if (rc == 0) rc = rtn_auth_msig(a, alen, consumed, out);
        if (rc != 0) { memset(out, 0, sizeof(*out)); return rc; }
        return 0;
    }

    if (h->auth_kind == NODUS_RT_AUTHKIND_DSA87_CC_V1) {
        /* the ENGINE-resolved governing snapshot is this kind's one
         * extra input; the engine provides it for every kind-2 leg, so
         * a missing view is a broken engine invariant on THIS node */
        const nodus_rt_committee_t *cm = ctx->committee;
        if (!cm) { memset(out, 0, sizeof(*out)); return -2; }
        if (cm->count == 0 || cm->count > DNA_MAX_ACTIVE_VALIDATORS ||
            !cm->pubkeys || !cm->powers) {
            /* a chain with no committee cannot carry committee
             * evidence — deterministic reject, never a fault. (`count`
             * is tested FIRST, so an empty committee refuses for the
             * same reason it always did; a non-empty view without its
             * power array — HF-2 — refuses the same way.) */
            memset(out, 0, sizeof(*out));
            return -1;
        }

        uint64_t consumed = 0;
        int rc = rtn_auth_submitters(a, alen, ctx->leg_auth_digest,
                                     /*exact=*/0, /*verify=*/1, out,
                                     &consumed);
        if (rc != 0) { memset(out, 0, sizeof(*out)); return rc; }

        /* approval section: count u16 BE ‖ count × (idx u16 ‖ sig) —
         * EXACT framing, checked arithmetic throughout */
        if ((uint64_t)alen < consumed + 2) {
            memset(out, 0, sizeof(*out));
            return -1;
        }
        const uint8_t *ap = a + consumed;
        uint32_t ac = ((uint32_t)ap[0] << 8) | ap[1];
        if (ac < 1 || ac > cm->count) {
            memset(out, 0, sizeof(*out));
            return -1;                   /* more approvals than seats    */
        }
        uint64_t abody = 0, total = 0;
        if (dna_ck_mul_u64((uint64_t)ac, NODUS_RT_AUTH_APPROVAL_LEN,
                           &abody) != 0 ||
            dna_ck_add_u64(consumed + 2, abody, &total) != 0 ||
            (uint64_t)alen != total) {
            memset(out, 0, sizeof(*out));
            return -1;                   /* truncated / trailing bytes   */
        }
        /* HF-2 (GW-1): the committee's whole voting power, summed in
         * seat order with checked u64 adds. Computed whether or not HF-2
         * is active; only the SYSTEM exec decides whether to read it, so
         * NOTHING here may change this hook's answer — with HF-2 off the
         * verdict must be the pre-HF-2 verdict for every input. An
         * overflow therefore does not reject: it leaves BOTH sums 0
         * ("unweighable"), which the exec refuses under HF-2 exactly as
         * it refuses a zero-power committee (committee_power > 0 is
         * required). The view is committed state, so every node computes
         * the same sums. An overflow cannot happen on an honest chain:
         * every power is floor(total_stake / 10^8) and the stakes are
         * bounded by the supply (the CORE conservation equation,
         * nodus_rt_core_invariant). */
        uint64_t committee_power = 0, approved_power = 0;
        int      power_ok = 1;
        for (uint32_t s = 0; s < cm->count && power_ok; s++) {
            if (dna_ck_add_u64(committee_power, cm->powers[s],
                               &committee_power) != 0)
                power_ok = 0;
        }
        int32_t prev_idx = -1;
        for (uint32_t v = 0; v < ac; v++) {
            const uint8_t *slot = ap + 2 +
                                  (size_t)v * NODUS_RT_AUTH_APPROVAL_LEN;
            uint16_t idx = (uint16_t)(((uint16_t)slot[0] << 8) | slot[1]);
            /* STRICTLY increasing seats: duplicates and disorder reject
             * — one-validator-one-vote is structural, not counted */
            if ((int32_t)idx <= prev_idx) {
                memset(out, 0, sizeof(*out));
                return -1;
            }
            prev_idx = (int32_t)idx;
            if ((uint32_t)idx >= cm->count) {
                memset(out, 0, sizeof(*out));
                return -1;               /* seat outside the snapshot    */
            }
            uint8_t adigest[64];
            if (nodus_rt_cc_approval_digest(ctx->leg_auth_digest,
                                            cm->set_hash, cm->epoch, idx,
                                            adigest) != 0) {
                memset(out, 0, sizeof(*out));
                return -2;               /* hash backend: NODE fault     */
            }
            /* the pubkey comes from the SNAPSHOT — the wire carries
             * only the seat index */
            const uint8_t *pk = cm->pubkeys +
                                (size_t)idx * NODUS_CC_PUBKEY_SIZE;
            nodus_rt_auth_note_verifications(1);
            if (qgp_dsa87_verify(slot + 2, NODUS_CC_SIG_SIZE, adigest,
                                 64, pk) != 0) {
                memset(out, 0, sizeof(*out));
                return -1;               /* invalid approval: reject     */
            }
            /* a VERIFIED, distinct seat's power (strictly increasing
             * seats above) — a subset of the committee sum, so this add
             * cannot overflow when that one did not; checked all the
             * same, with the same "unweighable" answer */
            if (power_ok &&
                dna_ck_add_u64(approved_power, cm->powers[idx],
                               &approved_power) != 0)
                power_ok = 0;
        }
        out->n_approvals = (uint16_t)ac;
        out->committee_n = (uint16_t)cm->count;
        out->approved_power = power_ok ? approved_power : 0;
        out->committee_power = power_ok ? committee_power : 0;
        return 0;
    }

    return -1;                           /* unsupported scheme: reject   */
}

/* ══════════════════════════════════════════════════════════════════════
 * The SYSTEM validator-record CALL layer (O11; O12 S1 appends op 5) —
 * decoded by BOTH domains
 *
 * Placed AHEAD of the DNA_CORE section deliberately: the CORE funding op
 * DNA_CORERULE_SYSFUND carries NO amounts of its own — what a staking
 * envelope LOCKS or RELEASES is derived from the SIBLING SYSTEM leg's
 * CALL BYTES. Both hooks therefore decode these five layouts through the
 * SAME compiled parsers, so no second decoder exists that could disagree
 * with the first about what a record leg requested (the record leg and
 * the funding leg are one intent, split across two domains).
 *
 * All BE, all EXACT-LENGTH (a prefix is never accepted), all five bound
 * by DNAC_PUBKEY_SIZE so a key-size change re-derives them visibly.
 * ════════════════════════════════════════════════════════════════════ */

/** STAKE (op 1): staker_pubkey ‖ commission_bps u16 ‖ bond u64 ‖
 *  unstake_destination_fp[64 RAW SHA3-512 bytes]. */
#define RTN_SYS_STAKE_CALL_LEN       ((uint32_t)DNAC_PUBKEY_SIZE + 2u + 8u + 64u)
/** DELEGATE (op 2): delegator_pubkey ‖ validator_pubkey ‖ amount u64. */
#define RTN_SYS_DELEGATE_CALL_LEN    (2u * (uint32_t)DNAC_PUBKEY_SIZE + 8u)
/** UNSTAKE (op 3): validator_pubkey. */
#define RTN_SYS_UNSTAKE_CALL_LEN     ((uint32_t)DNAC_PUBKEY_SIZE)
/** UNDELEGATE (op 4): same shape as DELEGATE (a different rule reading
 *  the same three fields — one layout, two ops, never one "generic"
 *  op with a mode byte). */
#define RTN_SYS_UNDELEGATE_CALL_LEN  RTN_SYS_DELEGATE_CALL_LEN
/** VALIDATOR_UPDATE (op 5, O12 S1): identity_pubkey ‖
 *  new_commission_bps u16. The legacy wire's trailing signed_at_block[8]
 *  is DELIBERATELY DROPPED — see the "DELIBERATELY DROPPED" block in the
 *  file header for why (the witness never read it; the ENVELOPE owns
 *  freshness on V2). */
#define RTN_SYS_VUPD_CALL_LEN        ((uint32_t)DNAC_PUBKEY_SIZE + 2u)
/** HF-6 slice 4 — STAKE (op 1) under the HF-6 generation (design docs/
 *  plans/2026-10-03-hf5-validator-owner-stake-design.md rev 6 §2, layouts
 *  APPROVED K7): owner_fp[64] ‖ consensus_pk[2592] ‖ consent_sig[4627] ‖
 *  consent_expiry u64 ‖ commission u16 ‖ bond u64 = 7301 bytes. It is the
 *  LONGEST call any compiled SYSTEM hook accepts (design §2: "en uzun
 *  SYSTEM çağrısı STAKE olur"), so it governs the capacity derivation
 *  below (RTN_SYS_MAX_CALL_LEN); every other SYSTEM call is pinned to be
 *  no longer. */
#define RTN_SYS_STAKE_V2_CALL_LEN    ((uint32_t)DNA_VALBIND_OWNER_FP_LEN +  \
                                      (uint32_t)DNA_VALBIND_PUBKEY_LEN +    \
                                      (uint32_t)DNA_VALBIND_SIG_LEN +       \
                                      8u + 2u + 8u)
#define RTN_SYS_MAX_CALL_LEN         RTN_SYS_STAKE_V2_CALL_LEN
_Static_assert(DNA_VALBIND_PUBKEY_LEN == DNAC_PUBKEY_SIZE,
               "the consent key width is the consensus key width");
_Static_assert(RTN_SYS_STAKE_V2_CALL_LEN == 7301u,
               "generation-4 STAKE call length drifted from design §2 (K7)");
_Static_assert(RTN_SYS_STAKE_CALL_LEN == 2666u,
               "STAKE call length drifted");
_Static_assert(RTN_SYS_DELEGATE_CALL_LEN == 5192u,
               "DELEGATE/UNDELEGATE call length drifted");
_Static_assert(RTN_SYS_UNSTAKE_CALL_LEN == 2592u,
               "UNSTAKE call length drifted");
_Static_assert(RTN_SYS_VUPD_CALL_LEN == 2594u,
               "VALIDATOR_UPDATE call length drifted");
/** HF-6 slice 6b-1 — the storage record calls under generation 4 (design
 *  rev 6 §2 table and §11.3 / §11.5; layouts APPROVED, Kurultay #16 khan
 *  decision 1 "REGISTER 7299 / EXIT 64"; EXIT grew to 128 by the khan
 *  decision of 2026-10-13, below), the only storage layouts any
 *  generation accepts (the ops exist only from generation 4; the storage-
 *  reward-v1 node-key layouts, 2664 / 2592 bytes, were never accepted on a
 *  chain and are gone):
 *    STORAGE_REGISTER (op 7) owner_fp[64] ‖ node_pk[2592] ‖
 *                            consent_sig[4627] ‖ consent_expiry u64 ‖
 *                            bond u64 = 7299 bytes;
 *    STORAGE_EXIT     (op 8) node_fp[64] ‖ owner_fp[64] = 128 bytes (the
 *                            registry key and the owner the signers act
 *                            for — khan decision 2026-10-13, Kurultay #18
 *                            item 2 "C2": the kind-3 descriptor is not in
 *                            the signed context, so the owner is named in
 *                            the signed call bytes and the exec requires it
 *                            to equal the committed row's owner).
 *  Both exact-length, both decoded here for BOTH domains' hooks (the CORE
 *  funding leg reads the bond from the SIBLING call through
 *  rtn_sys_call_flow). REGISTER is two bytes shorter than the generation-4
 *  STAKE (no commission), so the capacity derivation below does not move. */
#define RTN_SYS_STREG2_CALL_LEN      ((uint32_t)DNA_VALBIND_OWNER_FP_LEN +  \
                                      (uint32_t)DNA_VALBIND_PUBKEY_LEN +    \
                                      (uint32_t)DNA_VALBIND_SIG_LEN +       \
                                      8u + 8u)
#define RTN_SYS_STEXIT2_CALL_LEN     (64u + 64u)
_Static_assert(RTN_SYS_STREG2_CALL_LEN == 7299u,
               "STORAGE_REGISTER call length drifted from design §2 / "
               "§11.3 (7299)");
_Static_assert(RTN_SYS_STEXIT2_CALL_LEN == 128u,
               "STORAGE_EXIT call length drifted from design §2 (khan "
               "decision 2026-10-13: node_fp ‖ owner_fp = 128)");
_Static_assert(RTN_SYS_STAKE_CALL_LEN < RTN_SYS_MAX_CALL_LEN &&
                   RTN_SYS_DELEGATE_CALL_LEN < RTN_SYS_MAX_CALL_LEN &&
                   RTN_SYS_UNSTAKE_CALL_LEN < RTN_SYS_MAX_CALL_LEN &&
                   RTN_SYS_VUPD_CALL_LEN < RTN_SYS_MAX_CALL_LEN &&
                   RTN_SYS_STREG2_CALL_LEN < RTN_SYS_MAX_CALL_LEN &&
                   RTN_SYS_STEXIT2_CALL_LEN < RTN_SYS_MAX_CALL_LEN,
               "a validator-record or storage record call is no longer "
               "dominated by the generation-4 STAKE call — re-derive the "
               "worst-case envelope asserts below (they stay the governing "
               "bounds only while it is)");

/* ── O11 capacity derivation — the governing worst case ──────────────
 * Every bound enters BY MACRO (the capacity-season discipline). The
 * worst framing-and-allowlist-legal SINGLE leg is a SYSTEM leg carrying
 * the longest call any compiled runtime accepts under the maximal kind-2
 * authorization blob (15-signer submitter body + all 128 release-ceiling
 * approvals — SYSTEM's allowlist permits the CARRIAGE in every
 * generation; the op's exec rejects kind 2 only after admission and
 * authorization already priced it). The worst envelope pairs it with the
 * largest CORE leg the same standard admits.
 * ⚠ That is TOKEN_CREATE (call 4717), NOT the SYSFUND sibling (4674):
 * the SYSFUND-sibling requirement lives in the read_plan/exec hooks
 * (rtn_sys_stake_shape), NOT in rt_admit_common — admission inspects
 * only (tx_type, pool), so a {STAKE(kind-2), TOKEN_CREATE(kind-1)}
 * envelope is admission-legal, PRICED at reservation, and dies only at
 * exec (O11 R1 review finding: the SYSFUND pairing is DOMINATED by the
 * mixed shape below).
 * HF-6 slice 4: the longest call is now the generation-4 STAKE
 * (RTN_SYS_MAX_CALL_LEN = 7301, design rev 6 §2 note), 2109 bytes over the
 * legacy DELEGATE / UNDELEGATE call (5192) that governed from O11 to
 * slice 3. The DELEGATE shapes (706,065 / 819,055 / 819,098 / 858,119)
 * stay pinned below as DOMINATED controls.
 * Re-derived independently by test_v2_capacity.c and
 * shared/dnac/tests/env_wire_oracle.py — all three must agree. */
_Static_assert((unsigned)DNA_ENV_FIXED_HEAD + DNA_ENV_LEG_HDR_LEN +
                   RTN_SYS_MAX_CALL_LEN +
                   ((1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                              NODUS_RT_AUTH_SIGNER_LEN) +
                    (2u + (unsigned)DNA_MAX_ACTIVE_VALIDATORS *
                              NODUS_RT_AUTH_APPROVAL_LEN)) == 708174u,
               "worst-case single-leg SYSTEM envelope (generation-4 STAKE "
               "under the maximal kind-2 blob) drifted");
_Static_assert((unsigned)DNA_ENV_FIXED_HEAD + DNA_ENV_LEG_HDR_LEN +
                   RTN_SYS_DELEGATE_CALL_LEN +
                   ((1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                              NODUS_RT_AUTH_SIGNER_LEN) +
                    (2u + (unsigned)DNA_MAX_ACTIVE_VALIDATORS *
                              NODUS_RT_AUTH_APPROVAL_LEN)) == 706065u &&
                   706065u < 708174u,
               "the legacy DELEGATE single leg (O11 governing shape) "
               "drifted or is no longer dominated by the gen-4 STAKE leg");
_Static_assert((2u + RTN_SPEND_MAX_IN * 64u +
                RTN_SPEND_MAX_OUT * RTN_SPEND_OUT_LEN) == 4674u,
               "maximal SYSFUND/SPEND transfer-section call drifted");
_Static_assert(708174u + DNA_ENV_LEG_HDR_LEN + 4674u +
                   (1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                             NODUS_RT_AUTH_SIGNER_LEN) == 821164u,
               "STAKE+SYSFUND two-leg shape drifted (dominated)");
_Static_assert(708174u + DNA_ENV_LEG_HDR_LEN + 4717u +
                   (1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                             NODUS_RT_AUTH_SIGNER_LEN) == 821207u,
               "worst-case STAKE+TOKEN_CREATE (kind 1) two-leg envelope "
               "drifted");
_Static_assert(706065u + DNA_ENV_LEG_HDR_LEN + 4674u +
                   (1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                             NODUS_RT_AUTH_SIGNER_LEN) == 819055u &&
               706065u + DNA_ENV_LEG_HDR_LEN + 4717u +
                   (1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                             NODUS_RT_AUTH_SIGNER_LEN) == 819098u,
               "the legacy DELEGATE pairs (dominated controls) drifted");
_Static_assert(821207u > 821164u && 821207u > 819098u &&
                   821207u > 813947u,
               "the mixed STAKE+TOKEN_CREATE shape no longer dominates the "
               "kind-1 pairs — re-derive which pair governs");

/* ── General-multisig capacity derivation (decision 2026-09-29-general-
 * multisig.md, design §7 rev 2 / F3.1) — the governing worst case NOW.
 * CORE's allowlist admits auth_kind 3, so the largest CORE leg carries
 * the kind-1 body at its 15-signer maximum PLUS the descriptor section
 * at its maximum. With Σ N <= NODUS_RT_MSIG_MAX_KEYS = 15 fixed, the
 * section length is 1 + Σ (2 + 18 + N × 2592) = 1 + 20·dcount + 2592·ΣN,
 * maximal at ΣN = 15 and the LARGEST dcount, 7 (six N=2 descriptors and
 * one N=3 — NODUS_RT_MSIG_MAX_DESC = floor(15 / DNA_MSIG_MIN_N)):
 *   kind-3 blob = (1 + 15 × 7219) + 1 + 7 × (2 + 18) + 15 × 2592
 *               = 108,286 + 1 + 140 + 38,880 = 147,307
 * (the oracle's "MAX blob" closed form, multisig_oracle.py). The worst
 * envelope is the worst single SYSTEM leg above (708,174 since HF-6 slice
 * 4 — the generation-4 STAKE, kind 2; 706,065 before, the DELEGATE leg)
 * plus the largest admission-legal CORE leg — TOKEN_CREATE (4,717) —
 * under that blob:
 *   708,174 + 30 + 4,717 + 147,307 = 860,228   (was 858,119)
 *   524,288 = 2^19 < 860,228 <= 2^20 = 1,048,576 — DNA_ENV_MAX_TOTAL_LEN
 *   UNCHANGED, still the smallest containing power of two.
 * Generations 1-3 keep SYSTEM at {1,2}. HF-6 sub-slice 3c (design rev 6
 * §1.3) widens the generation-4 SYSTEM allowlist to {1,2,3}, so a kind-3
 * blob CAN now ride a SYSTEM leg of that generation — but the maximal
 * kind-3 blob (147,307) is SMALLER than the maximal kind-2 blob the same
 * leg may already carry (108,286 + 2 + 128 × 4,629 = 700,800), so the
 * 708,174-byte single leg above still dominates every kind-3 SYSTEM leg
 * and the pair derivation is unchanged; a single envelope still has at
 * most one leg per domain (legs strictly ascending by domain_id), so no
 * second CORE leg exists to add. Pinned below. */
_Static_assert(147307u <
                   (1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                             NODUS_RT_AUTH_SIGNER_LEN) +
                   (2u + (unsigned)DNA_MAX_ACTIVE_VALIDATORS *
                             NODUS_RT_AUTH_APPROVAL_LEN),
               "a maximal kind-3 blob no longer fits under the kind-2 blob "
               "on the same SYSTEM leg — re-derive the gen-4 SYSTEM "
               "capacity");
/* HF-6 3c (D6): the verdict's msig_signers_in_desc is a one-byte bitmask,
 * one bit per descriptor a leg may carry. */
_Static_assert(NODUS_RT_MSIG_MAX_DESC <= 8,
               "msig_signers_in_desc no longer holds one bit per "
               "descriptor");
_Static_assert(DNA_MSIG_PUBKEY_LEN == (unsigned)NODUS_CC_PUBKEY_SIZE,
               "multisig descriptor key width != the ML-DSA-87 key width");
_Static_assert(NODUS_RT_MSIG_MAX_DESC ==
                   (unsigned)NODUS_RT_MSIG_MAX_KEYS / DNA_MSIG_MIN_N,
               "NODUS_RT_MSIG_MAX_DESC is no longer the derived "
               "floor(max keys / min N)");
_Static_assert(DNA_MSIG_MAX_N <= (unsigned)NODUS_RT_MSIG_MAX_KEYS,
               "one address may not need more keys than a leg may carry");
_Static_assert((1u + (unsigned)NODUS_RT_AUTH_MAX_SIGNERS *
                         NODUS_RT_AUTH_SIGNER_LEN) + 1u +
                   (unsigned)NODUS_RT_MSIG_MAX_DESC *
                       (2u + (unsigned)DNA_MSIG_HDR_LEN) +
                   (unsigned)NODUS_RT_MSIG_MAX_KEYS * DNA_MSIG_PUBKEY_LEN
                   == 147307u,
               "maximal auth_kind-3 blob drifted");
_Static_assert(708174u + DNA_ENV_LEG_HDR_LEN + 4717u + 147307u == 860228u,
               "worst-case STAKE(kind 2)+TOKEN_CREATE(kind 3) envelope "
               "drifted");
_Static_assert(706065u + DNA_ENV_LEG_HDR_LEN + 4717u + 147307u == 858119u &&
                   858119u < 860228u,
               "the legacy DELEGATE(kind 2)+TOKEN_CREATE(kind 3) control "
               "drifted or is no longer dominated");
_Static_assert(860228u > 821207u,
               "the kind-3 CORE shape no longer dominates — re-derive "
               "which pair governs the ceiling");
_Static_assert(860228u <= (unsigned)DNA_ENV_MAX_TOTAL_LEN,
               "envelope ceiling no longer contains the worst legal "
               "envelope — re-derive DNA_ENV_MAX_TOTAL_LEN");
_Static_assert(860228u > (unsigned)DNA_ENV_MAX_TOTAL_LEN / 2u,
               "the ceiling is no longer the SMALLEST containing power "
               "of two — re-derive DNA_ENV_MAX_TOTAL_LEN");

typedef struct {
    const uint8_t *staker_pubkey;        /* [DNAC_PUBKEY_SIZE]           */
    uint16_t       commission_bps;
    uint64_t       bond;
    const uint8_t *dest_fp;              /* [64] RAW fingerprint bytes   */
} rtn_stake_call_t;

typedef struct {
    const uint8_t *delegator_pubkey;     /* [DNAC_PUBKEY_SIZE]           */
    const uint8_t *validator_pubkey;     /* [DNAC_PUBKEY_SIZE]           */
    uint64_t       amount;
} rtn_deleg_call_t;

typedef struct {
    const uint8_t *validator_pubkey;     /* [DNAC_PUBKEY_SIZE]           */
    uint16_t       new_commission_bps;
} rtn_vupd_call_t;

static int rtn_stake_parse(const uint8_t *p, uint32_t len,
                           rtn_stake_call_t *c) {
    if (len != RTN_SYS_STAKE_CALL_LEN) return -1;
    c->staker_pubkey  = p;
    c->commission_bps = (uint16_t)(((uint16_t)p[DNAC_PUBKEY_SIZE] << 8) |
                                   p[DNAC_PUBKEY_SIZE + 1]);
    c->bond           = rtn_get64(p + DNAC_PUBKEY_SIZE + 2);
    c->dest_fp        = p + DNAC_PUBKEY_SIZE + 10;
    return 0;
}

static int rtn_deleg_parse(const uint8_t *p, uint32_t len,
                           rtn_deleg_call_t *c) {
    if (len != RTN_SYS_DELEGATE_CALL_LEN) return -1;
    c->delegator_pubkey = p;
    c->validator_pubkey = p + DNAC_PUBKEY_SIZE;
    c->amount           = rtn_get64(p + 2 * DNAC_PUBKEY_SIZE);
    return 0;
}

/**
 * VALIDATOR_UPDATE (op 5, O12 S1). Three rejects live in the DECODER
 * rather than in exec, so BOTH domains' hooks agree about a malformed
 * record call before either of them writes anything:
 *   - exact length (never a prefix, never the legacy 2602-byte form);
 *   - new_commission_bps <= DNAC_COMMISSION_BPS_MAX — the bound
 *     apply_validator_update itself enforces (bft.c:1953-1957), so this
 *     one is SOURCE-preserved rather than the labeled narrowing STAKE
 *     carries;
 *   - an all-zero identity pubkey: no ML-DSA-87 key hashes to the
 *     fingerprint of the zero key that any signer could produce, so an
 *     all-zero identity can only ever be a malformed call. Fail-closed at
 *     the decoder instead of relying on the authority gate's memcmp.
 * @return 0 / -1 deterministic reject.
 */
static int rtn_vupd_parse(const uint8_t *p, uint32_t len,
                          rtn_vupd_call_t *c) {
    static const uint8_t zero_pk[DNAC_PUBKEY_SIZE] = { 0 };
    if (len != RTN_SYS_VUPD_CALL_LEN) return -1;
    if (memcmp(p, zero_pk, DNAC_PUBKEY_SIZE) == 0) return -1;
    c->validator_pubkey    = p;
    c->new_commission_bps  = (uint16_t)(((uint16_t)p[DNAC_PUBKEY_SIZE] << 8) |
                                        p[DNAC_PUBKEY_SIZE + 1]);
    if (c->new_commission_bps > DNAC_COMMISSION_BPS_MAX) return -1;
    return 0;
}

/* ── HF-6 sub-slice 3c — the generation-4 calls of ops 2-5 ─────────────
 * Design docs/plans/2026-10-03-hf5-validator-owner-stake-design.md rev 6
 * §2 (APPROVED, K7): every identity is a 64-byte value, never a pubkey —
 *   DELEGATE   (op 2) delegator_fp[64] ‖ validator_id[64] ‖ amount u64 = 136
 *   UNDELEGATE (op 4) same layout                                    = 136
 *   UNSTAKE    (op 3) validator_id[64] ‖ owner_fp[64]                = 128
 *   VALIDATOR_UPDATE (op 5) validator_id[64] ‖ owner_fp[64] ‖
 *                      commission u16                                = 130
 * BE, exact length. UNSTAKE and VALIDATOR_UPDATE carry the OWNER the
 * signers act for (khan decision 2026-10-13, Kurultay #18 item 2 "C2";
 * design §2 "DEĞİŞİKLİK — han kararı 2026-10-13"): the kind-3 descriptor
 * bytes are not in the signed auth context (shared/dnac/env_wire.c — only
 * auth_len is), so an owner taken from committed state alone would let the
 * signatures of co-members of two vaults be replayed under the other
 * vault's descriptor; with owner_fp in the intent-committed call the exec
 * requires owner_fp == the committed row's owner (-1 otherwise) and
 * authorizes against owner_fp. Under generation >= NODUS_RT_GEN_STORAGE
 * (the HF-6 generation — design §8: ONE generation 4 carries storage and
 * the validator role) these are the ONLY accepted layouts of ops 2-5 and
 * the legacy pubkey layouts above are refused; under generations 1-3 the
 * reverse. The two length sets are disjoint (136/128/130 vs
 * 5192/2592/2594), which is what lets the read-only describer tell an
 * APPLIED leg's format from its length alone (rtn_sys_call_gen_of). STAKE
 * (op 1) gets its generation-4 layout in slice 4 (RTN_SYS_STAKE_V2_CALL_LEN,
 * 7301 — disjoint from the legacy 2666; rtn_stake2_parse below). */
#define RTN_SYS_DELEGATE_V2_CALL_LEN  (64u + 64u + 8u)
#define RTN_SYS_UNSTAKE_V2_CALL_LEN   (64u + 64u)
#define RTN_SYS_VUPD_V2_CALL_LEN      (64u + 64u + 2u)
_Static_assert(RTN_SYS_DELEGATE_V2_CALL_LEN == 136u &&
               RTN_SYS_UNSTAKE_V2_CALL_LEN == 128u &&
               RTN_SYS_VUPD_V2_CALL_LEN == 130u,
               "generation-4 call lengths drifted from design §2 (khan "
               "decision 2026-10-13: UNSTAKE 128, VALIDATOR_UPDATE 130)");
_Static_assert(RTN_SYS_DELEGATE_V2_CALL_LEN != RTN_SYS_DELEGATE_CALL_LEN &&
               RTN_SYS_UNSTAKE_V2_CALL_LEN != RTN_SYS_UNSTAKE_CALL_LEN &&
               RTN_SYS_VUPD_V2_CALL_LEN != RTN_SYS_VUPD_CALL_LEN &&
               RTN_SYS_STAKE_V2_CALL_LEN != RTN_SYS_STAKE_CALL_LEN &&
               RTN_SYS_DELEGATE_V2_CALL_LEN < RTN_SYS_MAX_CALL_LEN &&
               RTN_SYS_UNSTAKE_V2_CALL_LEN < RTN_SYS_MAX_CALL_LEN &&
               RTN_SYS_VUPD_V2_CALL_LEN < RTN_SYS_MAX_CALL_LEN,
               "the generation-4 and legacy call lengths must stay disjoint "
               "(the describer dispatches on them) and dominated by the "
               "generation-4 STAKE call (the capacity asserts above)");

typedef struct {
    const uint8_t *delegator_fp;         /* [64]                         */
    const uint8_t *validator_id;         /* [64]                         */
    uint64_t       amount;
} rtn_deleg2_call_t;

typedef struct {
    const uint8_t *validator_id;         /* [64]                         */
    const uint8_t *owner_fp;             /* [64] the owner the signers
                                          * act for (C2)                 */
    uint16_t       new_commission_bps;
} rtn_vupd2_call_t;

typedef struct {
    const uint8_t *validator_id;         /* [64]                         */
    const uint8_t *owner_fp;             /* [64] (C2)                    */
} rtn_unstake2_call_t;

/** DELEGATE / UNDELEGATE (gen 4): exact length only — the amount rules
 *  are exec's VERDICTs, as for the legacy layout. @return 0 / -1. */
static int rtn_deleg_parse_v2(const uint8_t *p, uint32_t len,
                              rtn_deleg2_call_t *c) {
    if (len != RTN_SYS_DELEGATE_V2_CALL_LEN) return -1;
    c->delegator_fp = p;
    c->validator_id = p + 64;
    c->amount       = rtn_get64(p + 128);
    return 0;
}

/** UNSTAKE (gen 4): exact length only — the owner equality and authority
 *  are the exec's VERDICTs (rtn_unstake2_exec). @return 0 / -1. */
static int rtn_unstake_parse_v2(const uint8_t *p, uint32_t len,
                                rtn_unstake2_call_t *c) {
    if (len != RTN_SYS_UNSTAKE_V2_CALL_LEN) return -1;
    c->validator_id = p;
    c->owner_fp     = p + 64;
    return 0;
}

/** VALIDATOR_UPDATE (gen 4): the legacy decoder's three rejects, on the
 *  new layout — exact length, an all-zero identity (no SHA3-512 output a
 *  STAKE or the migration writes is all zero), and the bps bound
 *  (rtn_vupd_parse's rationale). The owner equality and authority are the
 *  exec's VERDICTs (rtn_vupd2_exec). @return 0 / -1. */
static int rtn_vupd_parse_v2(const uint8_t *p, uint32_t len,
                             rtn_vupd2_call_t *c) {
    static const uint8_t zero_id[64] = { 0 };
    if (len != RTN_SYS_VUPD_V2_CALL_LEN) return -1;
    if (memcmp(p, zero_id, 64) == 0) return -1;
    c->validator_id       = p;
    c->owner_fp           = p + 64;
    c->new_commission_bps = rtn_get16(p + 128);
    if (c->new_commission_bps > DNAC_COMMISSION_BPS_MAX) return -1;
    return 0;
}

/* ── HF-6 slice 4 — STAKE (op 1) under generation 4 ────────────────────
 * Design rev 6 §2 (K7): owner_fp[64] ‖ consensus_pk[2592] ‖
 * consent_sig[4627] ‖ consent_expiry u64 ‖ commission u16 ‖ bond u64 =
 * 7301 bytes, BE, EXACT length (a prefix or a trailing byte is refused).
 * runtime_op sits in the envelope, never in the call. The decoder judges
 * the framing only: every rule (owner authority, consent, expiry, the
 * bond window, the commission bound) is the exec's VERDICT, so a call
 * that parses here can still be refused there — and the CORE funding leg
 * (rtn_sys_call_flow) decodes the SAME bytes through this one function. */
#define RTN_STAKE2_OWNER_OFF   0u
#define RTN_STAKE2_PK_OFF      (RTN_STAKE2_OWNER_OFF + 64u)
#define RTN_STAKE2_SIG_OFF     (RTN_STAKE2_PK_OFF + (uint32_t)DNAC_PUBKEY_SIZE)
#define RTN_STAKE2_EXP_OFF     (RTN_STAKE2_SIG_OFF + \
                                (uint32_t)DNA_VALBIND_SIG_LEN)
#define RTN_STAKE2_COMM_OFF    (RTN_STAKE2_EXP_OFF + 8u)
#define RTN_STAKE2_BOND_OFF    (RTN_STAKE2_COMM_OFF + 2u)
_Static_assert(RTN_STAKE2_BOND_OFF + 8u == RTN_SYS_STAKE_V2_CALL_LEN,
               "generation-4 STAKE field offsets do not sum to the call");

typedef struct {
    const uint8_t *owner_fp;             /* [64]                         */
    const uint8_t *consensus_pk;         /* [DNAC_PUBKEY_SIZE]           */
    const uint8_t *consent_sig;          /* [DNA_VALBIND_SIG_LEN]        */
    uint64_t       consent_expiry;
    uint16_t       commission_bps;
    uint64_t       bond;
} rtn_stake2_call_t;

/** STAKE (gen 4): exact length only. @return 0 / -1. */
static int rtn_stake2_parse(const uint8_t *p, uint32_t len,
                            rtn_stake2_call_t *c) {
    if (len != RTN_SYS_STAKE_V2_CALL_LEN) return -1;
    c->owner_fp       = p + RTN_STAKE2_OWNER_OFF;
    c->consensus_pk   = p + RTN_STAKE2_PK_OFF;
    c->consent_sig    = p + RTN_STAKE2_SIG_OFF;
    c->consent_expiry = rtn_get64(p + RTN_STAKE2_EXP_OFF);
    c->commission_bps = rtn_get16(p + RTN_STAKE2_COMM_OFF);
    c->bond           = rtn_get64(p + RTN_STAKE2_BOND_OFF);
    return 0;
}

/** Is `generation` the HF-6 generation or later (the gen-4 call layouts,
 *  owner authority, ops 13-15)? NODUS_RT_GEN_STORAGE IS the HF-6
 *  generation (design §8: one generation 4). */
static int rtn_gen_roles(uint32_t generation) {
    return generation >= NODUS_RT_GEN_STORAGE;
}

/** The validator-record runtime ops this layer decodes. O12 S1 appended
 *  VALIDATOR_UPDATE: it is not a stake-lifecycle transition, but it IS a
 *  validator-record op and shares the family's whole envelope contract —
 *  the 2-leg shape, the CORE funding sibling (fee-only, lock = release =
 *  0) and, under generations 1-3, the one-signer call-identity authority
 *  rule. An EXPLICIT set: ROTATE_CONSENSUS_KEY (10), which joined it in
 *  HF-6 slice 6b, was removed from HF-6 by the khan (decision
 *  2026-10-13-kurultay-18-summary.md item 1) and is no member — no
 *  generation owns op 10. */
static int rtn_sys_is_stake_op(uint32_t op) {
    switch (op) {
    case DNA_SYSRULE_STAKE:
    case DNA_SYSRULE_DELEGATE:
    case DNA_SYSRULE_UNSTAKE:
    case DNA_SYSRULE_UNDELEGATE:
    case DNA_SYSRULE_VALIDATOR_UPDATE:
        return 1;
    default:
        return 0;
    }
}

/** Storage reward v1 — the two storage RECORD ops (design rev 2.2 §1):
 *  they share the validator-record family's envelope contract — the
 *  2-leg shape with a CORE SYSFUND sibling. HF-6 slice 6b-1: their
 *  authority is the OWNER (rtn_sys_owner_auth — REGISTER the call's
 *  owner_fp, EXIT the row's; design rev 6 §11.3 / §11.5), no longer the
 *  node key's one-signer call identity. STORAGE_REPORT is NOT one of
 *  them: it is a single-leg, fee-0 SYSTEM op authorized by a consensus
 *  key (design §4), package B2. */
static int rtn_sys_is_storage_op(uint32_t op) {
    return op == DNA_SYSRULE_STORAGE_REGISTER ||
           op == DNA_SYSRULE_STORAGE_EXIT;
}

/** Storage reward v1: the storage ops (and SYSFUND's pairing with them)
 *  exist only under GEN_STORAGE or a later generation — the NAME_REGISTER
 *  precedent (`!rt || rt->generation < NODUS_RT_GEN_2`). A NULL or
 *  synthetic runtime reads as an earlier generation. The descriptor gate
 *  (nodus_witness_v2_apply.c rt_owns_runtime_op) already refuses ops 7..9
 *  under generations 1 and 2; this is the hook-side second line, so the
 *  shared hooks never execute a storage op for an older rule set. */
static int rtn_gen_storage(const nodus_domain_runtime_t *rt) {
    return rt != NULL && rt->generation >= NODUS_RT_GEN_STORAGE;
}

/** The judging generation of a hook's runtime: a NULL or synthetic
 *  runtime reads as generation 0 (older than every compiled one — the
 *  rtn_gen_storage convention). */
static uint32_t rtn_gen_of(const nodus_domain_runtime_t *rt) {
    return rt ? rt->generation : 0u;
}

/** HF-9 WP4: does this runtime judge under the rendezvous-storage
 *  generation (6) - member cap 1024, report bitmap 128 bytes (plan §8.7)?
 *  A NULL or synthetic runtime reads as an earlier generation. */
static int rtn_gen_trie(const nodus_domain_runtime_t *rt) {
    return rt != NULL && rt->generation >= NODUS_RT_GEN_TRIE;
}

/* ── HF-6 slice 6b-1 — STORAGE_REGISTER (op 7) / STORAGE_EXIT (op 8) ──
 * Design rev 6 §2 / §11.3 / §11.5 (layouts APPROVED, Kurultay #16): the
 * STAKE discipline — framing only, every rule (owner authority, consent,
 * expiry, the exact bond, the re-registration rule) is the exec's
 * VERDICT; the CORE funding leg (rtn_sys_call_flow) and the read-only
 * describer decode the SAME bytes through these two functions. */
#define RTN_STREG2_OWNER_OFF   0u
#define RTN_STREG2_PK_OFF      (RTN_STREG2_OWNER_OFF + 64u)
#define RTN_STREG2_SIG_OFF     (RTN_STREG2_PK_OFF + (uint32_t)DNAC_PUBKEY_SIZE)
#define RTN_STREG2_EXP_OFF     (RTN_STREG2_SIG_OFF + \
                                (uint32_t)DNA_VALBIND_SIG_LEN)
#define RTN_STREG2_BOND_OFF    (RTN_STREG2_EXP_OFF + 8u)
_Static_assert(RTN_STREG2_BOND_OFF + 8u == RTN_SYS_STREG2_CALL_LEN,
               "STORAGE_REGISTER field offsets do not sum to the call");

typedef struct {
    const uint8_t *owner_fp;             /* [64] RAW fingerprint bytes   */
    const uint8_t *node_pk;              /* [DNAC_PUBKEY_SIZE]           */
    const uint8_t *consent_sig;          /* [DNA_VALBIND_SIG_LEN]        */
    uint64_t       consent_expiry;
    uint64_t       bond;
} rtn_streg2_call_t;

/** STORAGE_REGISTER (op 7, generation 4): exact length only.
 *  @return 0 / -1. */
static int rtn_streg2_parse(const uint8_t *p, uint32_t len,
                            rtn_streg2_call_t *c) {
    if (len != RTN_SYS_STREG2_CALL_LEN) return -1;
    c->owner_fp       = p + RTN_STREG2_OWNER_OFF;
    c->node_pk        = p + RTN_STREG2_PK_OFF;
    c->consent_sig    = p + RTN_STREG2_SIG_OFF;
    c->consent_expiry = rtn_get64(p + RTN_STREG2_EXP_OFF);
    c->bond           = rtn_get64(p + RTN_STREG2_BOND_OFF);
    return 0;
}

typedef struct {
    const uint8_t *node_fp;              /* [64] the registry key        */
    const uint8_t *owner_fp;             /* [64] the owner the signers
                                          * act for (C2)                 */
} rtn_stexit2_call_t;

/** STORAGE_EXIT (op 8, generation 4): node_fp[64] (the registry key) ‖
 *  owner_fp[64]; exact length only — the owner equality and authority are
 *  the exec's VERDICTs (rtn_storage_exit_exec). @return 0 / -1 with both
 *  pointers borrowed from the call. */
static int rtn_stexit2_parse(const uint8_t *p, uint32_t len,
                             rtn_stexit2_call_t *c) {
    if (len != RTN_SYS_STEXIT2_CALL_LEN) return -1;
    c->node_fp  = p;
    c->owner_fp = p + 64;
    return 0;
}

/**
 * The AUTHORIZING identity of one stake-lifecycle op, taken from its
 * CALL bytes — never from the envelope's authorization section. The call
 * is intent-committed (dna_env_call_commit → intent_leg_commit), so the
 * identity a row is written for is fixed BEFORE any witness signs; the
 * verdict only GATES it (see rtn_sys_stake_auth). Per legacy site:
 * STAKE signer[0] = staker (bft.c:1576), DELEGATE = delegator
 * (bft.c:1443), UNSTAKE = the validator itself (bft.c:1652),
 * UNDELEGATE = delegator (bft.c:1845), VALIDATOR_UPDATE = the validator
 * itself (bft.c:1939-1960 resolves the row by the SIGNER's pubkey — the
 * legacy wire had no identity field at all, so a V2 call that carries one
 * must bind it to the signer, which rtn_sys_stake_auth does).
 *
 * HF-6 sub-slice 3c: under the HF-6 generation (`generation` >=
 * NODUS_RT_GEN_STORAGE) ops 1..5 carry NO pubkey identity — their
 * authority is the row/call OWNER (rtn_sys_owner_auth; slice 4: STAKE by
 * the call's owner_fp, its consensus key by the node consent) — so they
 * REFUSE here (-1): a legacy pubkey call can never be authorized under
 * generation 4 through this path. HF-6 slice 6b-1: the storage record
 * ops (7, 8) carry no pubkey identity either (REGISTER is authorized by
 * the call's owner_fp, EXIT by the row's — rtn_sys_owner_auth), so they
 * fall to the default refusal in every generation, like ops 1..5 under
 * generation 4.
 * @return 0 with *pk_out borrowed from the call / -1 reject.
 */
static int rtn_sys_call_identity(uint32_t op, const uint8_t *p,
                                 uint32_t len, uint32_t generation,
                                 const uint8_t **pk_out) {
    if (rtn_gen_roles(generation) && rtn_sys_is_stake_op(op)) return -1;
    switch (op) {
    case DNA_SYSRULE_STAKE: {
        rtn_stake_call_t c;
        if (rtn_stake_parse(p, len, &c) != 0) return -1;
        *pk_out = c.staker_pubkey;
        return 0;
    }
    case DNA_SYSRULE_DELEGATE:
    case DNA_SYSRULE_UNDELEGATE: {
        rtn_deleg_call_t c;
        if (rtn_deleg_parse(p, len, &c) != 0) return -1;
        *pk_out = c.delegator_pubkey;
        return 0;
    }
    case DNA_SYSRULE_UNSTAKE:
        if (len != RTN_SYS_UNSTAKE_CALL_LEN) return -1;
        *pk_out = p;
        return 0;
    case DNA_SYSRULE_VALIDATOR_UPDATE: {
        rtn_vupd_call_t c;
        if (rtn_vupd_parse(p, len, &c) != 0) return -1;
        *pk_out = c.validator_pubkey;
        return 0;
    }
    default:
        return -1;
    }
}

/**
 * The value flow one stake-lifecycle op imposes on its CORE funding leg,
 * derived from the SYSTEM call bytes alone (design §4.3):
 *   STAKE       lock = bond      release = 0
 *   DELEGATE    lock = amount    release = 0
 *   UNSTAKE     lock = 0         release = 0  (fee-only funding; the
 *               principal is released at epoch-boundary graduation,
 *               bft.c:2404-2560 — a DEFERRED season, not silently
 *               reproduced here)
 *   UNDELEGATE  lock = 0         release = amount (the principal UTXO is
 *               created in the same block, bft.c:1873-1877, but LOCKED
 *               to L(h) + 12 epochs — tokenomics-v3 P2-10,
 *               rtn_sysfund_exec)
 *   VALIDATOR_UPDATE
 *               lock = 0         release = 0  (O12 S1: a commission
 *               change moves NO value at all — the funding leg exists
 *               only to pay the fee, exactly the UNSTAKE lock=0 side)
 *   STORAGE_REGISTER (generation 4 only; layout HF-6 slice 6b-1)
 *               lock = bond      release = 0
 *   STORAGE_EXIT (generation 4 only; layout HF-6 slice 6b-1)
 *               lock = 0         release = 0  (the bond comes back at the
 *               next epoch boundary, nodus_witness_v2_storage.c)
 *
 * HF-6 sub-slice 3c: under the HF-6 generation (`generation` >=
 * NODUS_RT_GEN_STORAGE) ops 2-5 decode their generation-4 layouts (design
 * §2) with the SAME flow per op. HF-6 slice 4: STAKE decodes its 7301-byte
 * generation-4 layout (rtn_stake2_parse) — lock = the call's bond, the
 * legacy flow (design §1.5: the bond is the call's bond field; anything
 * above it is a separate self-delegation). Generations 1-3 decode exactly
 * as before. ROTATE_CONSENSUS_KEY (10) is a foreign op under every
 * generation (-1, the default — removed from HF-6, decision
 * 2026-10-13-kurultay-18-summary.md item 1). HF-6 slice 6b-1: the storage ops decode their
 * 7299 / 128-byte layouts under generation 4 only — the storage-reward-v1
 * node-key arms of the legacy switch are gone (unreachable: the ops are
 * owned only by generation 4, and rtn_sysfund_shape refuses the pairing
 * below it).
 * @return 0 / -1 (unparseable or foreign op).
 */
static int rtn_sys_call_flow(uint32_t op, const uint8_t *p, uint32_t len,
                             uint32_t generation,
                             uint64_t *lock_out, uint64_t *release_out) {
    *lock_out = 0;
    *release_out = 0;
    if (rtn_gen_roles(generation)) {
        switch (op) {
        case DNA_SYSRULE_STAKE: {
            rtn_stake2_call_t c;
            if (rtn_stake2_parse(p, len, &c) != 0) return -1;
            *lock_out = c.bond;
            return 0;
        }
        case DNA_SYSRULE_DELEGATE: {
            rtn_deleg2_call_t c;
            if (rtn_deleg_parse_v2(p, len, &c) != 0) return -1;
            *lock_out = c.amount;
            return 0;
        }
        case DNA_SYSRULE_UNSTAKE: {
            rtn_unstake2_call_t c;
            return rtn_unstake_parse_v2(p, len, &c);     /* fee-only     */
        }
        case DNA_SYSRULE_UNDELEGATE: {
            rtn_deleg2_call_t c;
            if (rtn_deleg_parse_v2(p, len, &c) != 0) return -1;
            *release_out = c.amount;
            return 0;
        }
        case DNA_SYSRULE_VALIDATOR_UPDATE: {
            rtn_vupd2_call_t c;
            return rtn_vupd_parse_v2(p, len, &c);        /* fee-only     */
        }
        /* storage reward v1 (design rev 2.2 §1), layouts HF-6 slice 6b-1:
         * REGISTER locks the bond (utxo -> the storage bond bucket, the
         * claims.c supply term); EXIT moves NO value in its own block —
         * the bond is released as ONE locked UTXO at the next epoch
         * boundary (package B2) — so its funding leg is fee-only, the
         * UNSTAKE shape. */
        case DNA_SYSRULE_STORAGE_REGISTER: {
            rtn_streg2_call_t c;
            if (rtn_streg2_parse(p, len, &c) != 0) return -1;
            *lock_out = c.bond;
            return 0;
        }
        case DNA_SYSRULE_STORAGE_EXIT: {
            rtn_stexit2_call_t c;
            return rtn_stexit2_parse(p, len, &c);        /* fee-only     */
        }
        default:
            break;                       /* the legacy switch below      */
        }
    }
    switch (op) {
    case DNA_SYSRULE_STAKE: {
        rtn_stake_call_t c;
        if (rtn_stake_parse(p, len, &c) != 0) return -1;
        *lock_out = c.bond;
        return 0;
    }
    case DNA_SYSRULE_DELEGATE: {
        rtn_deleg_call_t c;
        if (rtn_deleg_parse(p, len, &c) != 0) return -1;
        *lock_out = c.amount;
        return 0;
    }
    case DNA_SYSRULE_UNSTAKE:
        return len == RTN_SYS_UNSTAKE_CALL_LEN ? 0 : -1;
    case DNA_SYSRULE_UNDELEGATE: {
        rtn_deleg_call_t c;
        if (rtn_deleg_parse(p, len, &c) != 0) return -1;
        *release_out = c.amount;
        return 0;
    }
    case DNA_SYSRULE_VALIDATOR_UPDATE: {
        rtn_vupd_call_t c;
        return rtn_vupd_parse(p, len, &c);   /* fee-only: both stay 0    */
    }
    default:
        return -1;                       /* the storage ops exist only
                                          * from generation 4 (above)    */
    }
}

/**
 * The tag-prefixed row key SHA3-512(tree_tag ‖ pubkey) — byte-identical
 * to nodus_merkle_leaf_key(tag, pubkey, DNAC_PUBKEY_SIZE, out), which is
 * what nodus_witness_validator.c compute_pubkey_hash and
 * nodus_witness_delegation.c delegation_row_hash both call. Reproduced
 * here for two reasons: a hook receives NO witness handle (and the
 * merkle module is a witness module), and nodus_merkle_leaf_key
 * ZERO-FILLS its output on a digest failure and returns void — a hook
 * must fail closed instead, never publish a substituted key.
 * @return 0 / -2 hash-backend NODE fault.
 */
static int rtn_tag_key(uint8_t tree_tag, const uint8_t *pubkey,
                       uint8_t out[64]) {
    uint8_t pre[1 + DNAC_PUBKEY_SIZE];
    pre[0] = tree_tag;
    memcpy(pre + 1, pubkey, DNAC_PUBKEY_SIZE);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -2;
}

/**
 * The canonical 2-leg staking envelope shape, checked from the SYSTEM
 * side (design §4.1): leg0 = the SYSTEM record leg, leg1 = the CORE
 * DNA_CORERULE_SYSFUND funding leg. Single-leg forms and every other
 * sibling REJECT — a record without funding, or funding without a
 * record, is not expressible. Legs are strictly ascending by domain_id
 * (env_wire.h), and DNA_DOMAIN_SYSTEM < DNA_DOMAIN_CORE, so this is the
 * ONLY legal ordering.
 * @return 0 / -1 deterministic reject.
 */
static int rtn_sys_stake_shape(const dna_env_view_t *env,
                               uint16_t leg_index) {
    /* storage reward v1: the two storage record ops share the shape
     * (design rev 2.2 §1 "a 2-leg envelope … leg 1 CORE funding"); their
     * callers gate the generation (rtn_gen_storage) before reaching here */
    if (!rtn_sys_is_stake_op(env->leg[leg_index].runtime_op) &&
        !rtn_sys_is_storage_op(env->leg[leg_index].runtime_op))
        return -1;
    if (env->leg_count != 2 || leg_index != 0) return -1;
    if (env->leg[1].domain_id != DNA_DOMAIN_CORE) return -1;
    if (env->leg[1].runtime_op != DNA_CORERULE_SYSFUND) return -1;
    return 0;
}

/**
 * The authority rule EVERY stake-lifecycle op decides for itself
 * (runtime.h auth-kind-2 SCOPING NOTE): the leg must carry the ordinary
 * submitter scheme, the verdict must name EXACTLY ONE verified signer,
 * and that signer's fingerprint must equal SHA3-512 of the identity
 * pubkey the CALL carries. Consequences, both deliberate:
 *   - a kind-2 leg REJECTS here (SYSTEM's allowlist permits CARRIAGE;
 *     committee approval certifies no staking policy);
 *   - an extra-signer kind-1 twin REJECTS rather than writing a
 *     divergent row — the consensus row derives from call bytes only,
 *     so twin-stability is structural and this gate keeps the accepted
 *     witness set canonical too.
 * The identity comes from rtn_sys_call_identity, so the op → signer
 * mapping exists in exactly one place for all four operations.
 * @param fp_out receives SHA3-512(identity pubkey) (the caller reuses
 *        it — STAKE compares it against the destination fingerprint).
 * @param generation the judging generation (HF-6 3c: under generation 4
 *        ops 1..5 have no pubkey identity and refuse here — their gate is
 *        rtn_sys_owner_auth; HF-6 6b-1: so do the storage ops 7 / 8, in
 *        every generation — this rule serves generations 1-3 only).
 * @return 0 / -1 verdict / -2 hash-backend NODE fault.
 */
static int rtn_sys_stake_auth(const dna_env_view_t *env, uint16_t leg_index,
                              const nodus_rt_exec_ctx_t *ctx,
                              uint32_t generation,
                              uint8_t fp_out[64]) {
    const uint8_t *identity_pk = NULL;
    if (!ctx->auth) return -1;
    if (env->leg[leg_index].auth_kind != NODUS_RT_AUTHKIND_DSA87_MULTI_V1)
        return -1;
    if (ctx->auth->n_signers != 1) return -1;
    if (rtn_sys_call_identity(env->leg[leg_index].runtime_op,
                              env->buf + env->call_off[leg_index],
                              env->leg[leg_index].call_len, generation,
                              &identity_pk) != 0)
        return -1;
    if (qgp_sha3_512(identity_pk, DNAC_PUBKEY_SIZE, fp_out) != 0)
        return -2;
    if (memcmp(fp_out, ctx->auth->signer_fp[0], 64) != 0) return -1;
    return 0;
}

/**
 * HF-6 sub-slice 3c — THE ONE OWNER-AUTHORITY RULE of the generation-4
 * SYSTEM validator-record ops 2..5 (design rev 6 §1.3 "Owner yetkisi"),
 * against `want_fp` = the address that must authorize:
 *   DELEGATE / UNDELEGATE  the call's delegator_fp (decided BEFORE any
 *                          read — the call alone names it);
 *   UNSTAKE / VALIDATOR_UPDATE
 *                          the committed row's owner_fp (decided AFTER the
 *                          mediated read that observed the row).
 * Slice 4 added STAKE; slice 6b-1 the storage ops (design
 * rev 6 §11.3 / §11.5): STORAGE_REGISTER against the call's owner_fp
 * (before any read), STORAGE_EXIT against the registry row's owner_fp
 * (after the read).
 *
 *   kind 1  exactly ONE verified signer, no descriptor, and
 *           SHA3-512(signer pk) == want_fp (the rtn_name_owner shape);
 *   kind 3  exactly ONE carried descriptor, SATISFIED (>= M of its keys
 *           signed), ITS ADDRESS == want_fp, and EVERY verified signer is
 *           one of its keys (verdict bit 0 of msig_signers_in_desc —
 *           decision D6). The address equality is MANDATORY (§1.3): the
 *           verifier only records satisfaction (rtn_auth_msig), so without
 *           it any satisfied but unrelated multisig would govern every
 *           validator. One descriptor and no foreign signer keep ONE
 *           canonical authorization per intent (the extra-signer twin rule
 *           of rtn_sys_stake_auth, applied to kind 3);
 *   kind 2  REFUSED — the SYSTEM allowlist permits its CARRIAGE (the
 *           CHAIN_CONFIG committee carrier), committee approval certifies
 *           no stake policy (runtime.h auth-kind-2 SCOPING NOTE);
 *   other   REFUSED.
 * A missing verdict is a refusal, as in rtn_sys_stake_auth. Pure: reads
 * only the engine verdict and the leg header.
 * HF-10 Z-04 (U-16): every refusal below that depends on the VERDICT (the
 * signer set, the descriptor facts) is NODUS_RT_REFUSE_AUTHBIND (-3); the
 * kind-2 / other-kind refusal reads only the leg header and stays -1. The
 * hooks' entry points fold -3 back to -1 below generation 7
 * (rtn_authbind_fold). @return 0 / -1 / -3.
 */
static int rtn_sys_owner_auth(const dna_env_view_t *env, uint16_t leg_index,
                              const nodus_rt_exec_ctx_t *ctx,
                              const uint8_t want_fp[64]) {
    const nodus_rt_auth_verdict_t *a = ctx->auth;
    if (!want_fp) return -1;
    if (!a) return NODUS_RT_REFUSE_AUTHBIND;
    switch (env->leg[leg_index].auth_kind) {
    case NODUS_RT_AUTHKIND_DSA87_MULTI_V1:
        if (a->n_signers != 1 || a->n_msig != 0)
            return NODUS_RT_REFUSE_AUTHBIND;
        return memcmp(a->signer_fp[0], want_fp, 64) == 0
                   ? 0 : NODUS_RT_REFUSE_AUTHBIND;
    case NODUS_RT_AUTHKIND_DSA87_MSIG_V1:
        if (a->n_signers < 1 || a->n_msig != 1)
            return NODUS_RT_REFUSE_AUTHBIND;
        if (!a->msig_satisfied[0])                      /* < M signed   */
            return NODUS_RT_REFUSE_AUTHBIND;
        if ((a->msig_signers_in_desc & 1u) == 0)        /* foreign
                                          * signer rode along (D6)       */
            return NODUS_RT_REFUSE_AUTHBIND;
        return memcmp(a->msig_addr[0], want_fp, 64) == 0
                   ? 0 : NODUS_RT_REFUSE_AUTHBIND;
    default:
        return -1;                       /* kind 2: carriage, not policy */
    }
}

/* HF-10 Z-04: below generation NODUS_RT_GEN_SLASH a hook never returns
 * NODUS_RT_REFUSE_AUTHBIND — the entry points fold it back to the -1 every
 * earlier generation returned. `generation` is the judging runtime's. */
static int rtn_authbind_fold(int rc, uint32_t generation) {
    return (rc == NODUS_RT_REFUSE_AUTHBIND &&
            generation < NODUS_RT_GEN_SLASH) ? -1 : rc;
}

/* ══════════════════════════════════════════════════════════════════════
 * DNA_CORE — DNA_CORERULE_SPEND / DNA_CORERULE_BURN /
 *            DNA_CORERULE_TOKEN_CREATE (burn season) /
 *            DNA_CORERULE_SYSFUND (O11)
 * ════════════════════════════════════════════════════════════════════ */

/* Compiled CORE adapter op ids (this adapter's own namespace). */
#define RTN_CORE_OP_UTXO    1u   /* CREATE + mediated read: utxo_set row */
#define RTN_CORE_OP_UTXDEL  2u   /* DELETE: utxo_set row                 */
#define RTN_CORE_OP_SUPPLY  3u   /* SET + mediated read: burned counter  */
#define RTN_CORE_OP_TOKEN   4u   /* CREATE + mediated read: tokens row
                                  * (burn season — TOKEN_CREATE registry)*/
/* HF-4 (design §2 "First wins, one per ID, permanent"): the v2_names
 * table. NAME is keyed by the name bytes (3..36); NAMEOWN is a READ-ONLY
 * view of the SAME table keyed by the 64-byte raw owner fingerprint
 * (allowed_kinds 0 — the SYSTEM DELEGCNT precedent): one CREATE on NAME
 * is the only write, so two effects can never target one row. */
#define RTN_CORE_OP_NAME    5u   /* CREATE + mediated read: v2_names row */
#define RTN_CORE_OP_NAMEOWN 6u   /* READ-ONLY: v2_names row by owner     */

/* The canonical UTXO record value (exact 284 bytes):
 *   [0..127]   owner fingerprint, exactly 128 lowercase-hex chars
 *   [128..135] amount        u64 BE
 *   [136..199] token_id      64 B (all-zero = native DNAC)
 *   [200..263] tx_hash       64 B (V2: the engine-derived INTENT
 *                            identity ctx->intent_id — witness-stable
 *                            provenance; NEVER the full-wire wire_id)
 *   [264..267] output_index  u32 BE
 *   [268..275] block_height  u64 BE
 *   [276..283] unlock_block  u64 BE
 * Exactly the utxo_set columns the UTXO merkle leaf consumes
 * (nullifier ‖ owner ‖ amount ‖ token_id ‖ tx_hash ‖ output_index —
 * nodus_witness_merkle.c:136) plus the two spendability/provenance
 * columns; created_at is deliberately excluded (wall-clock audit). */
#define RTN_UTXO_REC_LEN      284u
/* O15J Faz 2 — the SAME length, exported so an engine-internal producer
 * of CORE UTXOs (the epoch settlement) can size its value buffer against
 * this runtime's own authority instead of a copied literal that could
 * drift out of step with the layout above. The assert is the anti-drift
 * proof: the two names can never disagree. */
_Static_assert(NODUS_RT_CORE_UTXO_REC_LEN == RTN_UTXO_REC_LEN,
               "the exported CORE UTXO record length must equal the "
               "adapter's own RTN_UTXO_REC_LEN");
#define RTN_UTXO_OWNER_OFF    0u
#define RTN_UTXO_AMOUNT_OFF   128u
#define RTN_UTXO_TOKEN_OFF    136u
#define RTN_UTXO_TXH_OFF      200u
#define RTN_UTXO_OIDX_OFF     264u
#define RTN_UTXO_BH_OFF       268u
#define RTN_UTXO_UNLOCK_OFF   276u

/* The supply selector keys: byte 2 = total_burned, byte 3 = reward_pool
 * (tokenomics-v3 P2, P2-3: every fee is credited to the reward pool,
 * only an explicit BURN's burn_amount still reaches total_burned).
 * Selector 1 = total_minted is reserved, unimplemented — nothing mints
 * (decision §1 "Yeni token basılmayacak"). Ascending selector order is
 * the effect codec's canonical key order for two SETs on op 3. */
#define RTN_SUPPLY_SEL_BURNED 2u
#define RTN_SUPPLY_SEL_POOL   3u
/* Nodus EVM (design docs/plans/2026-10-04-nodus-evm-chain-integration-design.md rev
 * 3 §5): selector 4 = the CORE EVM RESERVE bucket (v2_evm_reserve,
 * schema S17). Named ONLY by the EVM generation's EVMFUND (rtn_evmfund_*);
 * no older CORE hook emits it, so the adapter's new selector changes no
 * older generation's reads or writes. */
#define RTN_SUPPLY_SEL_EVM_RESERVE 4u

/* The canonical token-registry record value (exact 188 bytes — burn
 * season). Exactly the `tokens` columns the token merkle leaf consumes
 * (token_id ‖ name ‖ symbol ‖ decimals ‖ supply ‖ creator_fp ‖ flags ‖
 * block_height — nodus_witness_roots_v2.c:36-37); the wall-clock
 * `timestamp` column is deliberately EXCLUDED (audit-only; leaf-excluded)
 * and the adapter writes it 0 — deterministic lane, exactly the
 * created_at rule for utxo rows. Name/symbol are zero-padded to their
 * maxima so exactly ONE encoding exists per registry row (padding bytes
 * MUST be zero — validated on both build and fetch).
 *   [0..7]     supply        u64 BE (the registered initial supply)
 *   [8]        decimals      u8
 *   [9]        flags         u8     (0 this release — no flag semantics)
 *   [10..17]   block_height  u64 BE
 *   [18..145]  creator_fp    128 lowercase-hex chars
 *   [146]      name_len      u8     1..32
 *   [147..178] name          32 B, zero-padded past name_len
 *   [179]      symbol_len    u8     1..8
 *   [180..187] symbol        8 B, zero-padded past symbol_len
 *
 * ⚠ MIGRATION OBLIGATION (review round, MEDIUM — owned by the V2
 * ACTIVATION season, not this slice): the `tokens` table is shared with
 * the LIVE legacy lane, whose writer never enforced this slice's write
 * rules. A legacy chain can therefore hold (a) token UTXO value whose
 * id has NO registry row (the legacy memo parse was conditional,
 * bft.c:2254-2272 — registration silently skipped), (b) duplicate
 * registrations dropped by INSERT OR IGNORE while the second genesis
 * UTXO was still created, and (c) rows whose name/symbol exceed the
 * 32/8 bounds (the legacy memo carrier allowed up to ~253 bytes). Under
 * (a)/(b) the V2 registry-absent read cannot distinguish "never
 * registered" from "value already exists"; under (c)
 * rtn_core_token_fetch fails CLOSED (node fault) for that id. All
 * deterministic across nodes (no split; a liveness/griefing edge on
 * specific ids at worst). The activation/migration season must
 * reconcile the tokens table (register-or-quarantine orphaned token
 * value, bound legacy rows) BEFORE the V2 lane goes live. There is
 * also NO committed cross-check that a registered supply equals the
 * token's UTXO sum in EITHER lane (both supply gates are native-only);
 * the identity holds inductively through this slice's per-transaction
 * rules and any future token-moving op must preserve it explicitly. */
#define RTN_TOKEN_REC_LEN     188u
#define RTN_TOKEN_SUPPLY_OFF  0u
#define RTN_TOKEN_DEC_OFF     8u
#define RTN_TOKEN_FLAGS_OFF   9u
#define RTN_TOKEN_BH_OFF      10u
#define RTN_TOKEN_CFP_OFF     18u
#define RTN_TOKEN_NLEN_OFF    146u
#define RTN_TOKEN_NAME_OFF    147u
#define RTN_TOKEN_SLEN_OFF    179u
#define RTN_TOKEN_SYM_OFF     180u

/* SPEND call v1 bounds: RTN_SPEND_MAX_IN / _MAX_OUT / _OUT_LEN — defined
 * with the capacity-derivation asserts near the top of this file (they
 * participate in the envelope-ceiling arithmetic). */

typedef struct {
    uint8_t        in_count;
    uint8_t        out_count;
    const uint8_t *ins;      /* in_count  × 64                          */
    const uint8_t *outs;     /* out_count × RTN_SPEND_OUT_LEN           */
} rtn_spend_call_t;

static int rtn_hex_lower_ok(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return 0;
    }
    return 1;
}

/* Parse + validate ONE transfer section (`in_count u8 ‖ nullifiers ‖
 * out_count u8 ‖ output records`) at p[0..len) — the surface SPEND,
 * BURN and TOKEN_CREATE share (burn season: factored out of the SPEND
 * parser byte-for-byte). Enforces strictly ascending inputs (canonical
 * form + free dedup), exactly-128 lowercase-hex owner fingerprints and
 * a non-zero amount — the transparent-leg §6 rule (tx_wire.h:
 * `amount u64 BE ≥1`): a zero-value output names dust the ledger would
 * carry forever (R2/R4 review convergence; the legacy lane had no floor
 * — honest, fail-closed divergence).
 * @param min_out 0 only for BURN (a full-value burn creates nothing).
 * @return consumed byte count (> 0), or 0 = deterministic reject. */
static size_t rtn_xfer_section_parse(const uint8_t *p, size_t len,
                                     uint8_t max_in, uint8_t max_out,
                                     uint8_t min_out,
                                     rtn_spend_call_t *c) {
    if (len < 2) return 0;
    uint8_t ic = p[0];
    if (ic < 1 || ic > max_in) return 0;
    size_t off = 1 + (size_t)ic * 64u;
    if (len < off + 1) return 0;
    uint8_t oc = p[off];
    if (oc < min_out || oc > max_out) return 0;
    size_t need = off + 1 + (size_t)oc * RTN_SPEND_OUT_LEN;
    if (len < need) return 0;
    c->in_count = ic;
    c->out_count = oc;
    c->ins = p + 1;
    c->outs = p + off + 1;
    for (uint8_t i = 1; i < ic; i++)
        if (memcmp(c->ins + (size_t)(i - 1) * 64,
                   c->ins + (size_t)i * 64, 64) >= 0)
            return 0;
    for (uint8_t o = 0; o < oc; o++) {
        const uint8_t *rec = c->outs + (size_t)o * RTN_SPEND_OUT_LEN;
        if (!rtn_hex_lower_ok(rec, 128)) return 0;
        if (rtn_get64(rec + 128) == 0) return 0;
    }
    return need;
}

/* Strict SPEND call parse — the ONE decoder both hooks consume.
 * @return 0 / -1 (deterministic reject). */
static int rtn_spend_parse(const dna_env_view_t *env, uint16_t leg,
                           rtn_spend_call_t *c) {
    const uint8_t *p = env->buf + env->call_off[leg];
    uint32_t len = env->leg[leg].call_len;
    size_t used = rtn_xfer_section_parse(p, len, RTN_SPEND_MAX_IN,
                                         RTN_SPEND_MAX_OUT, 1, c);
    if (used == 0 || used != (size_t)len)
        return -1;                       /* exact length, never a prefix */
    return 0;
}

/* Strict BURN call v1 parse (burn season): transfer section ‖ explicit
 * `burn_amount u64 BE` (>= 1 — a zero burn IS a SPEND and has exactly
 * one canonical encoding, the SPEND call). out_count 0 is legal: a
 * full-value burn creates nothing. @return 0 / -1. */
static int rtn_burn_parse(const dna_env_view_t *env, uint16_t leg,
                          rtn_spend_call_t *c, uint64_t *burn_out) {
    const uint8_t *p = env->buf + env->call_off[leg];
    uint32_t len = env->leg[leg].call_len;
    size_t used = rtn_xfer_section_parse(p, len, RTN_BURN_MAX_IN,
                                         RTN_BURN_MAX_OUT, 0, c);
    if (used == 0 || (size_t)len != used + 8)
        return -1;                       /* exact length, never a prefix */
    uint64_t b = rtn_get64(p + used);
    if (b == 0) return -1;
    *burn_out = b;
    return 0;
}

/* TOKEN_CREATE call v1 (burn season). */
typedef struct {
    const uint8_t *token_id;             /* [64] the NEW token id        */
    const uint8_t *name;                 /* name_len bytes               */
    const uint8_t *sym;                  /* sym_len bytes                */
    uint8_t  name_len, sym_len, decimals;
    rtn_spend_call_t xfer;               /* funding inputs + outputs     */
} rtn_tc_call_t;

/* Registry text rule: printable ASCII (0x20..0x7e) minus ':'. Grounded
 * two ways: the legacy carrier was the memo string "name:symbol:decimals"
 * parsed with strchr (nodus_witness_bft.c@17a89f929:2264-2272), so a ':' or NUL
 * inside either field was UNREPRESENTABLE; and the token merkle-leaf
 * loader reads both columns via strlen (nodus_witness_roots_v2.c:96-98),
 * so an embedded NUL would silently truncate what the root commits.
 * Restricting the remainder to printable ASCII is the fail-closed
 * narrowing (JUDGMENT — the legacy witness checked nothing else). */
static int rtn_tc_text_ok(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i] < 0x20 || p[i] > 0x7e || p[i] == ':')
            return 0;
    return 1;
}

/* Strict TOKEN_CREATE call v1 parse:
 *   token_id[64] ‖ name_len u8 (1..32) ‖ name ‖ sym_len u8 (1..8) ‖ sym
 *   ‖ decimals u8 (0..18) ‖ transfer section (in 1..14, out 1..16)
 * output[0] IS the token genesis output — the legacy apply registers
 * exactly output[0]'s (token_id, amount, fp) (nodus_witness_bft.c@17a89f929:
 * 2243-2281) — so its token_id must equal the declared new token, and
 * every OTHER output must be native change: a second output carrying
 * the new token would inflate the token's UTXO sum above the registered
 * supply, and any third token has no funding leg here (fail-closed —
 * the legacy verify summed tokens blindly, verify.c:753-758).
 * @return 0 / -1. */
static int rtn_tc_parse(const dna_env_view_t *env, uint16_t leg,
                        rtn_tc_call_t *t) {
    static const uint8_t native_tok[64] = { 0 };
    const uint8_t *p = env->buf + env->call_off[leg];
    uint32_t len = env->leg[leg].call_len;
    size_t off = 0;
    if (len < 64 + 2) return -1;
    t->token_id = p;
    off += 64;
    if (memcmp(t->token_id, native_tok, 64) == 0)
        return -1;                       /* the native id is not a token */
    uint8_t nl = p[off++];
    if (nl < 1 || nl > RTN_TC_NAME_MAX) return -1;
    if ((size_t)len < off + nl + 1) return -1;
    t->name = p + off;
    t->name_len = nl;
    off += nl;
    uint8_t sl = p[off++];
    if (sl < 1 || sl > RTN_TC_SYM_MAX) return -1;
    if ((size_t)len < off + sl + 1) return -1;
    t->sym = p + off;
    t->sym_len = sl;
    off += sl;
    t->decimals = p[off++];
    if (t->decimals > RTN_TC_DECIMALS_MAX) return -1;
    if (!rtn_tc_text_ok(t->name, nl) || !rtn_tc_text_ok(t->sym, sl))
        return -1;
    size_t used = rtn_xfer_section_parse(p + off, len - off,
                                         RTN_TC_MAX_IN, RTN_TC_MAX_OUT,
                                         1, &t->xfer);
    if (used == 0 || off + used != (size_t)len)
        return -1;                       /* exact length, never a prefix */
    const uint8_t *o0 = t->xfer.outs;
    if (memcmp(o0 + 136, t->token_id, 64) != 0)
        return -1;                       /* output[0] carries the token  */
    /* Registered supply is stored in an SQLite INTEGER column; a value
     * above INT64_MAX would round-trip negative and poison every later
     * read of the row (the fetch fails closed on negatives). Bound it
     * at the source — the S7 pool-balance INT64_MAX storage-bound
     * precedent. */
    if (rtn_get64(o0 + 128) > (uint64_t)INT64_MAX)
        return -1;
    for (uint8_t o = 1; o < t->xfer.out_count; o++) {
        const uint8_t *rec = t->xfer.outs + (size_t)o * RTN_SPEND_OUT_LEN;
        if (memcmp(rec + 136, native_tok, 64) != 0)
            return -1;                   /* change is native-only        */
    }
    return 0;
}

/* ── DNA_CORERULE_NAME_REGISTER (HF-4) ───────────────────────────────
 *
 * call v1 (design docs/plans/2026-10-02-onchain-names-design.md rev 4 §2;
 * decision 2026-10-02-onchain-names.md items 2-6, 10, 11):
 *   name_len u8 (3..36) ‖ name ‖ price u64 BE
 *   ‖ transfer section (in 1..13, out 0..16)
 * exact length. The name bytes pass dnac_name_bytes_ok (dnac.h — a-z0-9,
 * no hex-only name of 8+ bytes): the rule lives HERE in the parse, which
 * read_plan and exec both call, never only in mempool admission (a
 * proposer would bypass that). Every output is native — the leg pays a
 * native fee and a native price and creates native change only. */
typedef struct {
    const uint8_t *name;
    uint8_t        name_len;
    uint64_t       price;                /* the DECLARED price            */
    rtn_spend_call_t xfer;
} rtn_name_call_t;

static int rtn_name_parse(const dna_env_view_t *env, uint16_t leg,
                          rtn_name_call_t *n) {
    static const uint8_t native_tok[64] = { 0 };
    uint32_t len = env->leg[leg].call_len;
    if (len < 1 || !env->buf) return -1;
    const uint8_t *p = env->buf + env->call_off[leg];
    uint8_t nl = p[0];
    if (nl < DNAC_NAME_MIN_LEN || nl > DNAC_NAME_MAX_LEN) return -1;
    size_t off = 1;
    if ((size_t)len < off + nl + 8) return -1;
    n->name = p + off;
    n->name_len = nl;
    if (!dnac_name_bytes_ok(n->name, nl)) return -1;
    off += nl;
    n->price = rtn_get64(p + off);
    off += 8;
    size_t used = rtn_xfer_section_parse(p + off, len - off,
                                         RTN_NAME_MAX_IN, RTN_NAME_MAX_OUT,
                                         0, &n->xfer);
    if (used == 0 || off + used != (size_t)len)
        return -1;                       /* exact length, never a prefix */
    for (uint8_t o = 0; o < n->xfer.out_count; o++)
        if (memcmp(n->xfer.outs + (size_t)o * RTN_SPEND_OUT_LEN + 136,
                   native_tok, 64) != 0)
            return -1;                   /* native change only           */
    return 0;
}

static int rtn_deleg2_name_gate(const nodus_rt_exec_ctx_t *ctx);

/* THE ONE OWNER DERIVATION of a registration (design §2 "Owner"; HF-8
 * decision docs/plans/decisions/2026-10-21-hf8-activation.md amendment,
 * operator "ekle." — design 2026-10-07-delegate-name-required-design.md
 * rev 3 item 3), from the leg's verified verdict `a`:
 *   kind 1  EXACTLY one signer and no multisig facts — owner =
 *           signer_fp[0], the 64 raw SHA3-512 bytes (the stake-auth
 *           precedent, rtn_sys_stake_auth);
 *   kind 3  only when `kind3_ok` — the shape rtn_sys_owner_auth's kind-3
 *           branch accepts: >= 1 verified signer, EXACTLY one carried
 *           descriptor, SATISFIED (>= M of its keys signed), and EVERY
 *           verified signer one of its keys (verdict bit 0 of
 *           msig_signers_in_desc, decision D6) — owner = msig_addr[0], the
 *           vault address (the same derivation the owner authority uses;
 *           never a co-signer's fingerprint);
 *   other   (no verdict, kind 2, kind 3 while !kind3_ok, several kind-1
 *           signers, a kind-3 shape that fails a condition) — REFUSAL (-1),
 *           never a fault: the owner key the read plan derives cannot be
 *           guessed.
 * Three callers derive through this function and nothing else, so the
 * read plan's OWNER key, the exec's stored owner and the CheckTx conflict
 * key cannot disagree: rtn_name_owner (plan + exec, kind3_ok = the HF-8
 * gate) and nodus_rt_core_name_owner_key (kind3_ok = 1, see there).
 * Pure: reads only the verdict and the leg header.
 * HF-10 Z-04 (U-16): a refusal that depends on the VERDICT is
 * NODUS_RT_REFUSE_AUTHBIND (-3; folded to -1 below generation 7 by the
 * hooks' entry points); the not-yet-HF-8 kind-3 refusal and kind 2 read
 * the leg header / a chain fact only and stay -1. @return 0 / -1 / -3. */
static int rtn_name_owner_of(const dna_env_view_t *env, uint16_t leg,
                             const nodus_rt_auth_verdict_t *a, int kind3_ok,
                             const uint8_t **owner_out) {
    if (!a) return NODUS_RT_REFUSE_AUTHBIND;
    switch (env->leg[leg].auth_kind) {
    case NODUS_RT_AUTHKIND_DSA87_MULTI_V1:
        if (a->n_signers != 1 || a->n_msig != 0)
            return NODUS_RT_REFUSE_AUTHBIND;
        *owner_out = a->signer_fp[0];
        return 0;
    case NODUS_RT_AUTHKIND_DSA87_MSIG_V1:
        if (!kind3_ok) return -1;        /* before HF-8: single key only */
        if (a->n_signers < 1 || a->n_msig != 1)
            return NODUS_RT_REFUSE_AUTHBIND;
        if (!a->msig_satisfied[0])                      /* < M signed   */
            return NODUS_RT_REFUSE_AUTHBIND;
        if ((a->msig_signers_in_desc & 1u) == 0)        /* foreign
                                          * signer rode along (D6)       */
            return NODUS_RT_REFUSE_AUTHBIND;
        *owner_out = a->msig_addr[0];
        return 0;
    default:
        return -1;                       /* kind 2: carriage, not policy */
    }
}

/* The OWNER of a registration as the read plan and the exec see it:
 * rtn_name_owner_of over the engine verdict, kind 3 admitted only under
 * the HF-8 gate (rtn_deleg2_name_gate — the committed param-17 fact at the
 * block height, the same predicate the generation-4 DELEGATE and STAKE
 * read). With the gate 0 this is the pre-HF-8 rule byte for byte.
 * @return 0 / -1. */
static int rtn_name_owner(const dna_env_view_t *env, uint16_t leg,
                          const nodus_rt_exec_ctx_t *ctx,
                          const uint8_t **owner_out) {
    if (!ctx) return -1;
    return rtn_name_owner_of(env, leg, ctx->auth, rtn_deleg2_name_gate(ctx),
                             owner_out);
}

/* ── DNA_CORERULE_SYSFUND (O11) — the staking funding/release leg ────
 *
 * call v1 = EXACTLY the SPEND transfer section, and nothing else:
 *   in_count u8 1..15 ‖ nullifiers (strictly ascending)
 *   ‖ out_count u8 0..16 ‖ change outputs
 * (HF-8: 1..14 inputs under the name gate — a hook rule, not this
 * decoder's; see rtn_sysfund_name_gate.)
 * out_count 0 is legal (a bond that consumes the whole input set creates
 * no change — the BURN precedent). There are NO amount fields: what this
 * leg locks or releases comes from the SIBLING SYSTEM leg's call bytes
 * (rtn_sys_call_flow), so the two legs cannot disagree about the amount
 * and neither leg can be replayed against a different partner.
 *
 * NATIVE-ONLY (LABELED NARROWING): every change output must carry the
 * all-zero native token id. The legacy staking applies were token-BLIND
 * — apply_delegate and apply_stake derive their amounts through
 * sum_native_dnac_in_out (nodus_witness_bft.c@17a89f929:1389, 1549),
 * apply_undelegate reads its amount from the appended bytes (:1831-1841)
 * and none of them looks at any other token that rode along, so a custom
 * token could enter or leave a staking transaction unaccounted. The four
 * staking identities are native-only by construction; carrying a foreign
 * token here is fail-closed rather than silently unbalanced. (Inputs are
 * checked in exec against the same rule, where the mediated read holds
 * the stored token id.)
 * @return 0 / -1 deterministic reject. */
static int rtn_sysfund_parse(const dna_env_view_t *env, uint16_t leg,
                             rtn_spend_call_t *c) {
    static const uint8_t native_tok[64] = { 0 };
    const uint8_t *p = env->buf + env->call_off[leg];
    uint32_t len = env->leg[leg].call_len;
    size_t used = rtn_xfer_section_parse(p, len, RTN_SPEND_MAX_IN,
                                         RTN_SPEND_MAX_OUT, 0, c);
    if (used == 0 || used != (size_t)len)
        return -1;                       /* exact length, never a prefix */
    for (uint8_t o = 0; o < c->out_count; o++)
        if (memcmp(c->outs + (size_t)o * RTN_SPEND_OUT_LEN + 136,
                   native_tok, 64) != 0)
            return -1;                   /* native-only (label above)    */
    return 0;
}

/* The canonical 2-leg staking envelope shape, checked from the CORE
 * side — the mirror of rtn_sys_stake_shape: leg1 is THIS leg, leg0 is a
 * SYSTEM validator-record leg (ops 1..5 — rtn_sys_is_stake_op; O12 S1
 * added VALIDATOR_UPDATE, whose flow is lock = release = 0, so this leg
 * degenerates to a pure fee payment there).
 *
 * Storage reward v1 (design rev 2.2 §1: "`rtn_sysfund_shape` and the CORE
 * decode/flow tables are extended to pair with the new op ids"): when
 * `allow_storage` is set leg0 may also be STORAGE_REGISTER (lock = bond)
 * or STORAGE_EXIT (fee-only) — under `generation` >= NODUS_RT_GEN_STORAGE;
 * under generations 1-3 the pairing is refused exactly as before.
 *
 * HF-6 sub-slice 3c refused a STAKE sibling under the HF-6 generation
 * until slice 4; slice 4 pairs it like ops 2..5 (the 7301-byte call is
 * decoded by rtn_sys_call_flow at exec — a call of another length is
 * refused there, the legacy-UNSTAKE-sibling precedent: the shape is the
 * op id, the call is judged where the value moves).
 *
 * The exec and read-plan callers pass their runtime's generation
 * (rtn_gen_of); the read-only describer passes the generation the APPLIED
 * leg's call bytes prove (rtn_sys_call_gen_of) — it re-judges nothing.
 * ROTATE_CONSENSUS_KEY (10) is no member of either set (removed from HF-6,
 * decision 2026-10-13-kurultay-18-summary.md item 1), so its pairing is
 * refused under every generation.
 * @return 0 / -1. */
static int rtn_sysfund_shape(const dna_env_view_t *env, uint16_t leg_index,
                             uint32_t generation) {
    if (env->leg_count != 2 || leg_index != 1) return -1;
    if (env->leg[0].domain_id != DNA_DOMAIN_SYSTEM) return -1;
    if (rtn_sys_is_stake_op(env->leg[0].runtime_op)) return 0;
    if (generation >= NODUS_RT_GEN_STORAGE &&
        rtn_sys_is_storage_op(env->leg[0].runtime_op))
        return 0;
    return -1;
}

/* The generation an APPLIED SYSTEM record leg's call bytes prove, for the
 * read-only describer, which holds no runtime (HF-6 3c): ops 1..5 at a
 * generation-4 length (design §2 — 7301 / 136 / 128 / 130, disjoint from
 * every legacy length; STAKE since slice 4) and the storage record ops
 * (which exist only from NODUS_RT_GEN_STORAGE) read as
 * NODUS_RT_GEN_STORAGE; everything else as the last pre-HF-6 generation,
 * NODUS_RT_GEN_EVM. A function of the applied bytes alone; it decides no
 * validity (the leg already applied). */
static uint32_t rtn_sys_call_gen_of(uint32_t op, uint32_t len) {
    switch (op) {
    case DNA_SYSRULE_STAKE:
        return len == RTN_SYS_STAKE_V2_CALL_LEN ? NODUS_RT_GEN_STORAGE
                                                : NODUS_RT_GEN_EVM;
    case DNA_SYSRULE_DELEGATE:
    case DNA_SYSRULE_UNDELEGATE:
        return len == RTN_SYS_DELEGATE_V2_CALL_LEN ? NODUS_RT_GEN_STORAGE
                                                   : NODUS_RT_GEN_EVM;
    case DNA_SYSRULE_UNSTAKE:
        return len == RTN_SYS_UNSTAKE_V2_CALL_LEN ? NODUS_RT_GEN_STORAGE
                                                  : NODUS_RT_GEN_EVM;
    case DNA_SYSRULE_VALIDATOR_UPDATE:
        return len == RTN_SYS_VUPD_V2_CALL_LEN ? NODUS_RT_GEN_STORAGE
                                               : NODUS_RT_GEN_EVM;
    case DNA_SYSRULE_STORAGE_REGISTER:
    case DNA_SYSRULE_STORAGE_EXIT:
        return NODUS_RT_GEN_STORAGE;
    default:
        return NODUS_RT_GEN_EVM;
    }
}

/* The SIGNED owner field of a generation-4 SYSTEM record call — the
 * identity its intent-committed call bytes name as the one the signers
 * act for (design rev 6 §2 / §1.3 "Owner yetkisi"):
 *   STAKE / STORAGE_REGISTER / UNSTAKE / VALIDATOR_UPDATE / STORAGE_EXIT
 *                          the call's owner_fp;
 *   DELEGATE / UNDELEGATE  the call's delegator_fp.
 * Parsed with each op's ONE generation-4 decoder (exact length). Pure over
 * the call bytes. @return 0 with *owner_out borrowed from the call / -1
 * (malformed call, or an op that is not a generation-4 record op). */
static int rtn_sys_call_owner_v2(uint32_t op, const uint8_t *p, uint32_t len,
                                 const uint8_t **owner_out) {
    switch (op) {
    case DNA_SYSRULE_STAKE: {
        rtn_stake2_call_t c;
        if (rtn_stake2_parse(p, len, &c) != 0) return -1;
        *owner_out = c.owner_fp;
        return 0;
    }
    case DNA_SYSRULE_DELEGATE:
    case DNA_SYSRULE_UNDELEGATE: {
        rtn_deleg2_call_t c;
        if (rtn_deleg_parse_v2(p, len, &c) != 0) return -1;
        *owner_out = c.delegator_fp;
        return 0;
    }
    case DNA_SYSRULE_UNSTAKE: {
        rtn_unstake2_call_t c;
        if (rtn_unstake_parse_v2(p, len, &c) != 0) return -1;
        *owner_out = c.owner_fp;
        return 0;
    }
    case DNA_SYSRULE_VALIDATOR_UPDATE: {
        rtn_vupd2_call_t c;
        if (rtn_vupd_parse_v2(p, len, &c) != 0) return -1;
        *owner_out = c.owner_fp;
        return 0;
    }
    case DNA_SYSRULE_STORAGE_REGISTER: {
        rtn_streg2_call_t c;
        if (rtn_streg2_parse(p, len, &c) != 0) return -1;
        *owner_out = c.owner_fp;
        return 0;
    }
    case DNA_SYSRULE_STORAGE_EXIT: {
        rtn_stexit2_call_t c;
        if (rtn_stexit2_parse(p, len, &c) != 0) return -1;
        *owner_out = c.owner_fp;
        return 0;
    }
    default:
        return -1;
    }
}

/* THE PAYER BINDING of the SYSFUND funding leg (design docs/plans/
 * 2026-10-03-hf5-validator-owner-stake-design.md §2 "ÖDEYİCİ BAĞLAMA —
 * han kararı 2026-10-13", operator "Yap"; red-team round 3).
 *
 * The kind-3 descriptor bytes are not in the signed auth context
 * (shared/dnac/env_wire.c — only auth_len is), so before this rule the
 * co-members of two vaults could sign a SYSTEM record op for vault B and
 * have its fee / bond paid from vault A's coins by swapping the CORE leg's
 * carried descriptor after signing ("ücreti/bond'u A öder, işlem B'nin").
 * Generation 4 binds the payer through the signed owner field instead —
 * no new byte:
 *   CORE leg auth_kind 3  ⇒  EVERY carried descriptor's address == the
 *                            SYSTEM call's signed owner
 *                            (rtn_sys_call_owner_v2), else -1.
 * "Every" — not only msig_addr[0]: rtn_owners_init admits several
 * descriptors on a CORE leg and rtn_owners_all_used only requires each to
 * own an input, so a second descriptor (vault A) could still pay for vault
 * B's op. Descriptor addresses are strictly ascending (rtn_auth_msig), so
 * this is exactly "n_msig == 1 and msig_addr[0] == owner". A kind-3 CORE
 * leg funding a kind-1 owner is therefore refused (no vault address equals
 * a single key's fingerprint, barring a SHA3-512 collision): multisig
 * THIRD-PARTY funding closes. kind-1 CORE funding (no descriptor — the
 * signers are the payers, bound by their own signatures) and kind-1
 * third-party funding are UNCHANGED. Generations 1-3: no rule (they decode
 * the legacy layouts; the caller gates on rtn_gen_roles).
 *
 * Pure: the intent-committed SYSTEM call bytes and the ENGINE auth verdict
 * only — no read, no clock, no cache, no height branch; every node judges
 * the same bytes the same way. Caller contract: rtn_sysfund_shape accepted
 * the envelope (leg 0 SYSTEM, leg 1 this CORE leg) and rtn_owners_init
 * accepted the verdict for the leg's auth_kind.
 * @return 0 bound (or not a kind-3 leg) / -1 verdict. */
static int rtn_sysfund_payer_bound(const dna_env_view_t *env,
                                   const nodus_rt_exec_ctx_t *ctx) {
    if (env->leg[1].auth_kind != NODUS_RT_AUTHKIND_DSA87_MSIG_V1) return 0;
    const nodus_rt_auth_verdict_t *a = ctx->auth;
    if (!a || a->n_msig < 1 || a->n_msig > NODUS_RT_MSIG_MAX_DESC)
        return NODUS_RT_REFUSE_AUTHBIND;     /* reads the verdict (Z-04)  */
    const uint8_t *owner = NULL;
    if (rtn_sys_call_owner_v2(env->leg[0].runtime_op,
                              env->buf + env->call_off[0],
                              env->leg[0].call_len, &owner) != 0)
        return -1;                       /* malformed record call        */
    for (uint16_t m = 0; m < a->n_msig; m++)
        if (memcmp(a->msig_addr[m], owner, 64) != 0)
            return NODUS_RT_REFUSE_AUTHBIND;   /* a vault other than the
                                          * signed owner's pays: refused;
                                          * reads the verdict (Z-04)     */
    return 0;
}

/* HF-8 — THE ONE NAME-GATE PREDICATE of the SYSFUND funding leg (design
 * docs/plans/2026-10-07-delegate-name-required-design.md rev 2 §1;
 * Kurultay #11 change 5). Is this funding leg's DELEGATE required to name
 * a delegator that owns a v2_names row?
 *
 *   gated  ⇔  ctx->delegate_name_required (the engine fact, chain_config
 *             param 17 at the block's height)
 *           ∧ leg 0 is SYSTEM DELEGATE (op 2 — never UNDELEGATE, STAKE,
 *             UNSTAKE, VALIDATOR_UPDATE or a storage op)
 *           ∧ the call's delegator_pubkey != its validator_pubkey (byte
 *             compare — a self-delegation is exempt).
 *
 * The delegator is the SIBLING SYSTEM call's call-carried identity (the
 * key the SYSTEM leg's own auth gate binds to its one verified signer,
 * rtn_sys_stake_auth) — NEVER this leg's signers: third-party funding is
 * legal (rtn_sysfund_exec's input loop), so keying on the funder would
 * judge the wrong address.
 *
 * BOTH hooks decide through this one function — the read plan (append
 * ONE NAMEOWN request) and the exec (expect that read, judge it) — so the
 * planned read count and the exec's expected count can never disagree
 * (a disagreement would be rtn_sysfund_exec's n_reads FAULT on every
 * node). Pure over (env bytes, ctx fact): no read, no clock, no cache.
 *
 * `owner_out` (may be NULL — the exec does not re-derive the key; the
 * read plan fixed it): receives SHA3-512(delegator_pubkey), the raw
 * fingerprint v2_names.owner stores (rtn_name_owner's derivation).
 * Caller contract: rtn_sysfund_shape accepted the envelope.
 *
 * HF-6 (`generation` = the CORE runtime's): under the HF-6 generation the
 * sibling DELEGATE carries the generation-4 layout (design §2), parsed
 * with ITS decoder (a malformed call is still -1 here). The
 * self-delegation exemption is KEPT under generation 4 but means
 * delegator_fp == owner_fp(validator_id) (decision D3, Kurultay #16
 * summary, operator "a"), and owner_fp lives only in the SYSTEM row — so
 * from sub-slice 3e the WHOLE generation-4 rule (the name read, the
 * refusal, the exemption) is the SYSTEM DELEGATE exec's
 * (rtn_deleg2_name_gate / rtn_delegate2_exec, op 16 NAMEOWN2) and this
 * CORE leg is NOT gated under generation 4: no CORE NAMEOWN read, the
 * input ceiling stays 15. Generations 1-3 are unchanged (the arm sits
 * under rtn_gen_roles).
 * @return 1 gated / 0 not gated / -1 verdict (a DELEGATE sibling whose
 *         call does not parse) / -2 hash-backend NODE fault. */
static int rtn_sysfund_name_gate(const dna_env_view_t *env,
                                 const nodus_rt_exec_ctx_t *ctx,
                                 uint32_t generation,
                                 uint8_t owner_out[64]) {
    rtn_deleg_call_t d;
    if (!ctx->delegate_name_required) return 0;
    if (env->leg_count != 2 || env->leg[0].domain_id != DNA_DOMAIN_SYSTEM)
        return -1;                       /* rtn_sysfund_shape's contract */
    if (env->leg[0].runtime_op != DNA_SYSRULE_DELEGATE) return 0;
    if (rtn_gen_roles(generation)) {
        rtn_deleg2_call_t d2;
        if (rtn_deleg_parse_v2(env->buf + env->call_off[0],
                               env->leg[0].call_len, &d2) != 0)
            return -1;                   /* malformed record call        */
        return 0;                        /* D3 (3e): the SYSTEM leg
                                          * judges the name and the
                                          * owner exemption
                                          * (rtn_delegate2_exec)         */
    }
    if (rtn_deleg_parse(env->buf + env->call_off[0], env->leg[0].call_len,
                        &d) != 0)
        return -1;                       /* malformed record call        */
    if (memcmp(d.delegator_pubkey, d.validator_pubkey,
               DNAC_PUBKEY_SIZE) == 0)
        return 0;                        /* self-delegation: exempt      */
    if (owner_out &&
        qgp_sha3_512(d.delegator_pubkey, DNAC_PUBKEY_SIZE, owner_out) != 0)
        return -2;
    return 1;
}

/* ── DNA_CORERULE_EVMFUND (Nodus EVM) — the CORE half of an EVM envelope ────
 *
 * Design docs/plans/2026-10-04-nodus-evm-chain-integration-design.md rev 3
 * §2, §5; decision 2026-10-04-nodus-evm-kurultay-k1.md operator items 1
 * (the fee is a CORE-funded declared ceiling, to the reward pool, never
 * burned), 3 (q = 10^10 — on the EVM side; CORE moves raw units only) and
 * 4 (explicit 64-byte recipient + tickets).
 *
 * call v1:  ver u8 (= NODUS_RT_EVMFUND_CALL_VER) ‖ role u8
 *           ‖ the SYSFUND transfer section (in_count 1..15 ‖ nullifiers
 *             strictly ascending ‖ out_count 0..16 ‖ change outputs,
 *             every output NATIVE)
 * EXACT length. NO amount, NO recipient: both come from the SIBLING EVM
 * leg's call bytes through the ONE call-head decoder
 * (nodus_rt_evm_call_head, nodus_witness_runtime.c) — the bytes the EVM
 * runtime itself decodes, and, for REDEEM, matches EXACTLY against the
 * ticket row (a mismatch refuses the EVM leg, and the item rolls back
 * with this leg's release in it).
 *
 *   role FEE      (EVM CALL / CREATE):  Σin == Σchange + fee
 *   role DEPOSIT  (EVM DEPOSIT):        Σin == Σchange + fee + amount;
 *                                       reserve += amount
 *   role RELEASE  (EVM WITHDRAW/REDEEM): Σin == Σchange + fee;
 *                                       a UTXO of amount to dest_fp,
 *                                       reserve -= amount
 * The fee — and only the fee — is credited to the reward pool (the
 * SYSFUND rule). Generation >= NODUS_RT_GEN_EVM only; older generations
 * do not own op 9 (admission refuses it) and the hooks refuse it too. */
typedef struct {
    uint8_t          role;
    rtn_spend_call_t xfer;
} rtn_evmfund_call_t;

/* ONE CODEC (Nodus EVM Faz 4): the EVMFUND call is decoded by the shared codec
 * (shared/dnac/evm_call_wire.c dna_evmfund_decode) the wallet and
 * nodus-cli encode with — ver 1, role 1..3, the SPEND transfer section
 * with 1..15 strictly ascending inputs and 0..16 NATIVE change outputs
 * (lowercase-hex owner, amount > 0), EXACT length. Its bounds are this
 * file's own, pinned here. */
_Static_assert(DNA_EVMFUND_MAX_IN == RTN_SPEND_MAX_IN &&
               DNA_EVMFUND_MAX_OUT == RTN_SPEND_MAX_OUT &&
               DNA_EVMFUND_OUT_LEN == RTN_SPEND_OUT_LEN,
               "the shared EVMFUND codec's transfer bounds drifted");

static int rtn_evmfund_parse(const dna_env_view_t *env, uint16_t leg,
                             rtn_evmfund_call_t *f) {
    dna_evmfund_call_t d;
    if (dna_evmfund_decode(env->buf + env->call_off[leg],
                           env->leg[leg].call_len, &d) != 0)
        return -1;
    memset(f, 0, sizeof(*f));
    f->role = d.role;
    f->xfer.in_count = d.n_in;
    f->xfer.out_count = d.n_out;
    f->xfer.ins = d.in_nul;
    f->xfer.outs = d.outs;
    return 0;
}

/* The pairing rule from the CORE side (the EVM runtime applies the SAME
 * function from its side): this leg is leg 0, the envelope is exactly
 * [CORE EVMFUND] + [EVM op] and the role matches the EVM op; and only a
 * runtime of the EVM generation executes op 9. @return 0 / -1. */
static int rtn_evmfund_shape(const nodus_domain_runtime_t *rt,
                             const dna_env_view_t *env, uint16_t leg_index) {
    if (!rt || rt->generation < NODUS_RT_GEN_EVM) return -1;
    if (leg_index != 0) return -1;
    return nodus_rt_evm_pair_check(env);
}

/* Emit the shared transfer-read prefix: one UTXO read per input (keys
 * already strictly ascending by the parse) then the supply counter
 * reads — ascending (op_id, key), the engine's canonical order.
 *
 * tokenomics-v3 P2 (P2-3): every leg reads the REWARD POOL (selector 3),
 * because every fee is credited to it; only an explicit BURN
 * (`with_burned`) also reads the burned counter (selector 2), because
 * only its burn_amount is destroyed. Selector 2 sorts before selector 3,
 * so the burned read (when present) is at [in_count] and the pool read
 * at the LAST supply slot. @return the number of supply reads emitted
 * (1 or 2). */
static uint16_t rtn_xfer_reads(const rtn_spend_call_t *c, int with_burned,
                               nodus_rt_read_req_t *reqs_out) {
    for (uint8_t i = 0; i < c->in_count; i++) {
        memset(&reqs_out[i], 0, sizeof(reqs_out[i]));
        reqs_out[i].op_id = RTN_CORE_OP_UTXO;
        reqs_out[i].key_len = 64;
        memcpy(reqs_out[i].key, c->ins + (size_t)i * 64, 64);
    }
    uint16_t k = c->in_count;
    if (with_burned) {
        memset(&reqs_out[k], 0, sizeof(reqs_out[0]));
        reqs_out[k].op_id = RTN_CORE_OP_SUPPLY;
        reqs_out[k].key_len = 1;
        reqs_out[k].key[0] = RTN_SUPPLY_SEL_BURNED;
        k++;
    }
    memset(&reqs_out[k], 0, sizeof(reqs_out[0]));
    reqs_out[k].op_id = RTN_CORE_OP_SUPPLY;
    reqs_out[k].key_len = 1;
    reqs_out[k].key[0] = RTN_SUPPLY_SEL_POOL;
    return with_burned ? 2u : 1u;
}

static int rtn_core_read_plan_impl(const nodus_domain_runtime_t *rt,
                                   const dna_env_view_t *env,
                                   uint16_t leg_index,
                                   const nodus_rt_exec_ctx_t *ctx,
                                   nodus_rt_read_req_t *reqs_out,
                                   uint16_t max_reqs, uint16_t *n_out) {
    /* `rt` is read by NAME_REGISTER only (HF-4: its generation) */
    if (!env || !ctx || !reqs_out || !n_out) return -2;
    if (leg_index >= env->leg_count) return -2;
    switch (env->leg[leg_index].runtime_op) {
    case DNA_CORERULE_SPEND: {
        rtn_spend_call_t c;
        if (rtn_spend_parse(env, leg_index, &c) != 0) return -1;
        uint16_t need = (uint16_t)(c.in_count + 1);   /* + the pool */
        if (need > max_reqs) return -1;
        (void)rtn_xfer_reads(&c, 0, reqs_out);
        *n_out = need;
        return 0;
    }
    case DNA_CORERULE_BURN: {
        rtn_spend_call_t c;
        uint64_t burn = 0;
        if (rtn_burn_parse(env, leg_index, &c, &burn) != 0) return -1;
        (void)burn;                      /* validated; consumed at exec  */
        /* tokenomics-v3 P2: + the burned counter AND the pool — the fee
         * goes to the pool, the burn_amount to total_burned. */
        uint16_t need = (uint16_t)(c.in_count + 2);
        if (need > max_reqs) return -1;
        (void)rtn_xfer_reads(&c, 1, reqs_out);
        *n_out = need;
        return 0;
    }
    case DNA_CORERULE_TOKEN_CREATE: {
        rtn_tc_call_t t;
        if (rtn_tc_parse(env, leg_index, &t) != 0) return -1;
        /* inputs + the pool + the registry-uniqueness read (op 4 last —
         * ascending op_id keeps the canonical request order) */
        uint16_t need = (uint16_t)(t.xfer.in_count + 2);
        if (need > max_reqs) return -1;
        (void)rtn_xfer_reads(&t.xfer, 0, reqs_out);
        memset(&reqs_out[t.xfer.in_count + 1], 0, sizeof(reqs_out[0]));
        reqs_out[t.xfer.in_count + 1].op_id = RTN_CORE_OP_TOKEN;
        reqs_out[t.xfer.in_count + 1].key_len = 64;
        memcpy(reqs_out[t.xfer.in_count + 1].key, t.token_id, 64);
        *n_out = need;
        return 0;
    }
    case DNA_CORERULE_SYSFUND: {
        rtn_spend_call_t c;
        if (rtn_sysfund_shape(env, leg_index, rtn_gen_of(rt)) != 0)
            return -1;
        if (rtn_sysfund_parse(env, leg_index, &c) != 0) return -1;
        /* HF-8: the name gate (the ONE predicate rtn_sysfund_exec
         * consults too) — decided before anything is written */
        uint8_t dlg_fp[64];
        int gate = rtn_sysfund_name_gate(env, ctx, rtn_gen_of(rt), dlg_fp);
        if (gate < 0) return gate;
        if (gate && c.in_count > RTN_SYSFUND_DLG_MAX_IN)
            return -1;                   /* the gated read budget (14)   */
        /* the SPEND read shape exactly: one UTXO read per input plus the
         * ONE reward-pool read (tokenomics-v3 P2 — the fee's
         * destination; the release UTXO is CREATED, never read) — and,
         * under the HF-8 gate, the delegator's NAMEOWN row LAST (op 6 >
         * op 3: ascending (op_id, key), the canonical order) */
        uint16_t need = (uint16_t)(c.in_count + 1 + (gate ? 1 : 0));
        if (need > max_reqs) return -1;
        (void)rtn_xfer_reads(&c, 0, reqs_out);
        if (gate) {
            nodus_rt_read_req_t *ro = &reqs_out[c.in_count + 1];
            memset(ro, 0, sizeof(*ro));
            ro->op_id = RTN_CORE_OP_NAMEOWN;
            ro->key_len = 64;
            memcpy(ro->key, dlg_fp, 64);
        }
        *n_out = need;
        return 0;
    }
    case DNA_CORERULE_EVMFUND: {
        /* Nodus EVM: inputs + the pool (the fee's destination) + — DEPOSIT /
         * RELEASE only — the reserve (selector 4 > 3: ascending (op,
         * key), the canonical order). FEE reads no reserve. */
        rtn_evmfund_call_t f;
        if (rtn_evmfund_shape(rt, env, leg_index) != 0) return -1;
        if (rtn_evmfund_parse(env, leg_index, &f) != 0) return -1;
        int with_rsv = (f.role != NODUS_RT_EVMFUND_ROLE_FEE);
        uint16_t need = (uint16_t)(f.xfer.in_count + 1 + (with_rsv ? 1 : 0));
        if (need > max_reqs) return -1;
        (void)rtn_xfer_reads(&f.xfer, 0, reqs_out);
        if (with_rsv) {
            nodus_rt_read_req_t *rr = &reqs_out[f.xfer.in_count + 1];
            memset(rr, 0, sizeof(*rr));
            rr->op_id = RTN_CORE_OP_SUPPLY;
            rr->key_len = 1;
            rr->key[0] = RTN_SUPPLY_SEL_EVM_RESERVE;
        }
        *n_out = need;
        return 0;
    }
    case DNA_CORERULE_NAME_REGISTER: {
        /* HF-4: generation 2 only — generation 1's descriptor does not
         * own op 8 (admission refuses it), and the shared hook refuses
         * it too, so a NULL or synthetic runtime reads as "not gen 2" */
        rtn_name_call_t nc;
        const uint8_t *owner = NULL;
        if (!rt || rt->generation < NODUS_RT_GEN_2) return -1;
        if (rtn_name_parse(env, leg_index, &nc) != 0) return -1;
        {
            int orc = rtn_name_owner(env, leg_index, ctx, &owner);
            if (orc != 0) return orc;    /* -1, or -3 (verdict-reading) */
        }
        /* inputs (op 1, ascending) + the pool (op 3) + NAME (op 5) +
         * OWNER (op 6) — ascending (op_id, key), the canonical order;
         * the OWNER key comes from the verified verdict, not the call */
        uint16_t need = (uint16_t)(nc.xfer.in_count + 3);
        if (need > max_reqs) return -1;
        (void)rtn_xfer_reads(&nc.xfer, 0, reqs_out);
        nodus_rt_read_req_t *rn = &reqs_out[nc.xfer.in_count + 1];
        memset(rn, 0, sizeof(*rn));
        rn->op_id = RTN_CORE_OP_NAME;
        rn->key_len = nc.name_len;
        memcpy(rn->key, nc.name, nc.name_len);
        nodus_rt_read_req_t *ro = &reqs_out[nc.xfer.in_count + 2];
        memset(ro, 0, sizeof(*ro));
        ro->op_id = RTN_CORE_OP_NAMEOWN;
        ro->key_len = 64;
        memcpy(ro->key, owner, 64);
        *n_out = need;
        return 0;
    }
    default:
        return -1;                       /* un-migrated op: fail closed  */
    }
}

/* One (token_id → in/out sums) accumulator slot. */
typedef struct {
    const uint8_t *token;                /* borrowed 64-byte id          */
    uint64_t in_sum, out_sum;
} rtn_tok_sum_t;

static int rtn_tok_add(rtn_tok_sum_t *t, size_t *n, size_t cap,
                       const uint8_t *token, uint64_t amount, int is_in) {
    for (size_t i = 0; i < *n; i++) {
        if (memcmp(t[i].token, token, 64) == 0) {
            uint64_t *s = is_in ? &t[i].in_sum : &t[i].out_sum;
            uint64_t nv;
            if (dna_ck_add_u64(*s, amount, &nv) != 0) return -1;
            *s = nv;
            return 0;
        }
    }
    if (*n >= cap) return -1;
    t[*n].token = token;
    t[*n].in_sum = is_in ? amount : 0;
    t[*n].out_sum = is_in ? 0 : amount;
    (*n)++;
    return 0;
}

/* The ONE raw-fingerprint → 128-char lowercase-hex conversion in this
 * file (the qgp_fp_raw_to_hex form the legacy lane writes into every
 * owner / fingerprint TEXT column, minus its NUL — these buffers are
 * fixed-width fields, never C strings). */
static void rtn_fp_hex(const uint8_t raw[64], uint8_t out[128]) {
    static const char hexd[] = "0123456789abcdef";
    for (int b = 0; b < 64; b++) {
        out[2 * b]     = (uint8_t)hexd[raw[b] >> 4];
        out[2 * b + 1] = (uint8_t)hexd[raw[b] & 0xF];
    }
}

/* ── THE ONE INPUT-OWNERSHIP PREDICATE (general multisig, design F2.1) ─
 * WHO may spend, as the CORE exec sees it: the VERIFIED signers'
 * fingerprints plus — auth_kind 3 only — every carried multisig address
 * with its satisfied flag, all rendered once as the 128-char lowercase
 * hex the utxo_set `owner` column holds. Built ONCE per leg from the
 * ENGINE verdict, never from envelope bytes. SPEND, BURN, TOKEN_CREATE
 * and SYSFUND all decide "is this input owned" through rtn_input_owned
 * below and nothing else, so a multisig coin funds every CORE operation
 * (transfers, burns, token-creation fees, stake/delegate bonds) under
 * one rule:
 *   owned  ⇔  owner ∈ { verified signer fps }
 *          ∨  owner == a carried descriptor's address whose >= M keys
 *             are verified signers.
 * And every carried descriptor must be USED — equal to the owner of at
 * least one input — or the leg is refused (rtn_owners_all_used; F1.2:
 * one canonical witness, no free-riding bytes; decided HERE at exec,
 * after the hook already priced the bytes). */
typedef struct {
    uint16_t n_sig;
    uint8_t  sig[NODUS_RT_AUTH_MAX_SIGNERS][128];
    uint16_t n_msig;
    uint8_t  msig[NODUS_RT_MSIG_MAX_DESC][128];
    uint8_t  sat[NODUS_RT_MSIG_MAX_DESC];
    uint8_t  used[NODUS_RT_MSIG_MAX_DESC];
} rtn_owners_t;

/* @return 0 / -2 the verdict is not a well-formed verdict for this leg's
 * auth_kind. The ENGINE builds the verdict and refuses to execute a leg
 * it did not verify (nodus_witness_v2_apply.c, the "empty authorization
 * verdict slot" FAULT), so a missing, empty, oversized or kind-mismatched
 * verdict here is an engine invariant broken on THIS node — a node
 * FAULT (-2), never a deterministic verdict about the envelope. Fail
 * closed either way: a broken verdict is never ownership. */
static int rtn_owners_init(const dna_env_view_t *env, uint16_t leg,
                           const nodus_rt_exec_ctx_t *ctx,
                           rtn_owners_t *o) {
    memset(o, 0, sizeof(*o));
    const nodus_rt_auth_verdict_t *v = ctx->auth;
    if (!v || v->n_signers < 1 || v->n_signers > NODUS_RT_AUTH_MAX_SIGNERS)
        return -2;
    if (env->leg[leg].auth_kind == NODUS_RT_AUTHKIND_DSA87_MSIG_V1) {
        if (v->n_msig < 1 || v->n_msig > NODUS_RT_MSIG_MAX_DESC) return -2;
    } else if (v->n_msig != 0) {
        return -2;                       /* multisig facts on a non-msig
                                          * leg: broken verdict          */
    }
    o->n_sig = v->n_signers;
    for (uint16_t s = 0; s < v->n_signers; s++)
        rtn_fp_hex(v->signer_fp[s], o->sig[s]);
    o->n_msig = v->n_msig;
    for (uint16_t m = 0; m < v->n_msig; m++) {
        rtn_fp_hex(v->msig_addr[m], o->msig[m]);
        o->sat[m] = v->msig_satisfied[m] ? 1u : 0u;
    }
    return 0;
}

/* @return 1 owned / 0 not owned. Marks a matched descriptor USED. */
static int rtn_input_owned(rtn_owners_t *o, const uint8_t owner128[128]) {
    for (uint16_t s = 0; s < o->n_sig; s++)
        if (memcmp(owner128, o->sig[s], 128) == 0) return 1;
    for (uint16_t m = 0; m < o->n_msig; m++) {
        if (memcmp(owner128, o->msig[m], 128) == 0) {
            o->used[m] = 1;
            return o->sat[m] ? 1 : 0;    /* < M signers: not owned       */
        }
    }
    return 0;
}

/* @return 1 every carried descriptor owns >= 1 input / 0 one is unused. */
static int rtn_owners_all_used(const rtn_owners_t *o) {
    for (uint16_t m = 0; m < o->n_msig; m++)
        if (!o->used[m]) return 0;
    return 1;
}

/* HF-10 Z-22 (plan docs/plans/approved/2026-12-04-hf10.md §8.2, P-2
 * approved 2026-12-04): the wire output id from generation 7 on is
 *   SHA3-512(TAG16 "NDS.OUTID.v1" ‖ chain_id[32] ‖ fp_hex[128] ‖ seed[32])
 * TAG16 = the 12 ASCII tag bytes followed by four zero bytes (the 16-byte
 * zero-padded tag of "NDS.GENOUT.v1", nodus_witness_v2_gen.h). A NULL
 * `chain_id` is every earlier generation: SHA3-512(fp_hex ‖ seed), the
 * source derivation, byte for byte. Existing coins keep their keys (the
 * L1 trie is keyed by nullifier); only an output created from generation
 * 7 carries the new id. Exported so the tests pin the bytes.
 * @return 0 / -1 NULL argument / -2 hash-backend fault. */
int nodus_rt_core_wire_out_id(const uint8_t fp_hex[128],
                              const uint8_t seed[32],
                              const uint8_t *chain_id, uint8_t out[64]) {
    if (!fp_hex || !seed || !out) return -1;
    if (!chain_id) {
        uint8_t pre[128 + 32];
        memcpy(pre, fp_hex, 128);
        memcpy(pre + 128, seed, 32);
        return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -2;
    }
    uint8_t pre[16 + DNA_CHAIN_ID_LEN + 128 + 32];
    memset(pre, 0, 16);
    memcpy(pre, "NDS.OUTID.v1", 12);
    memcpy(pre + 16, chain_id, DNA_CHAIN_ID_LEN);
    memcpy(pre + 16 + DNA_CHAIN_ID_LEN, fp_hex, 128);
    memcpy(pre + 16 + DNA_CHAIN_ID_LEN + 128, seed, 32);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -2;
}

/* Deterministic output identities — the SOURCE derivation
 * SHA3-512(fp_128hex ‖ seed_32) below generation 7 (the update_utxo_set
 * rule of the retired legacy lane, whose source file no longer exists; the
 * preimage carries no chain id — nodus_rt_core_wire_out_id adds it from
 * generation 7: `chain_id` non-NULL) — plus the duplicate-identity reject
 * (fail-closed divergence: legacy utxo_add dropped duplicates silently).
 * Fills nul[o] per output and sorted[] (output indices ascending by id).
 * @return 0 / -1 duplicate / -2 hash backend fault. */
static int rtn_out_ids(const rtn_spend_call_t *c, const uint8_t *chain_id,
                       uint8_t nul[][64], uint8_t *sorted) {
    for (uint8_t o = 0; o < c->out_count; o++) {
        const uint8_t *rec = c->outs + (size_t)o * RTN_SPEND_OUT_LEN;
        if (nodus_rt_core_wire_out_id(rec, rec + 200, chain_id,
                                      nul[o]) != 0)
            return -2;
        sorted[o] = o;
    }
    for (uint8_t a = 1; a < c->out_count; a++) {     /* insertion sort   */
        uint8_t key = sorted[a];
        int b = a - 1;
        while (b >= 0 && memcmp(nul[sorted[b]], nul[key], 64) > 0) {
            sorted[b + 1] = sorted[b];
            b--;
        }
        sorted[b + 1] = key;
    }
    for (uint8_t a = 1; a < c->out_count; a++)
        if (memcmp(nul[sorted[a - 1]], nul[sorted[a]], 64) == 0)
            return -1;                   /* duplicate output identity    */
    return 0;
}

/* Append one canonical UTXO CREATE record/effect (shared builder).
 * `unlock_block` is the caller's: 0 for every wire output (SPEND, BURN,
 * TOKEN_CREATE and the SYSFUND change), and the P2-10 lock height for
 * the UNDELEGATE release UTXO (rtn_sysfund_exec). */
static void rtn_utxo_create_eff(dna_effect_in_t *eff, uint8_t *v,
                                const uint8_t *rec, uint8_t o,
                                const uint8_t *out_id,
                                const nodus_rt_exec_ctx_t *ctx,
                                uint64_t unlock_block) {
    memcpy(v + RTN_UTXO_OWNER_OFF, rec, 128);
    memcpy(v + RTN_UTXO_AMOUNT_OFF, rec + 128, 8);   /* already BE   */
    memcpy(v + RTN_UTXO_TOKEN_OFF, rec + 136, 64);
    /* PROVENANCE = the canonical INTENT identity (intent season):
     * this row is consensus state (the UTXO merkle leaf commits
     * tx_hash — nodus_witness_merkle.c:136), so two valid
     * authorization realizations of the same operation must write
     * byte-identical rows. The full-wire ctx->wire_id would differ
     * between them and fork the CORE state root. */
    memcpy(v + RTN_UTXO_TXH_OFF, ctx->intent_id, 64);
    rtn_put32(v + RTN_UTXO_OIDX_OFF, (uint32_t)o);
    rtn_put64(v + RTN_UTXO_BH_OFF, ctx->global_height);
    rtn_put64(v + RTN_UTXO_UNLOCK_OFF, unlock_block);
    eff->hdr.op_id = RTN_CORE_OP_UTXO;
    eff->hdr.effect_kind = DNA_EFFECT_CREATE;
    eff->hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;
    eff->hdr.key_len = 64;
    eff->hdr.value_len = RTN_UTXO_REC_LEN;
    eff->key = out_id;
    eff->value = v;
}

/* O15J Faz 2 — the SAME canonical CORE UTXO CREATE effect, built from
 * EXPLICIT fields instead of a spend leg's output record.
 *
 * The epoch settlement (nodus_witness_v2_econ.c) is an ENGINE-internal
 * producer of CORE UTXOs: it has no envelope, no leg and no intent_id, so
 * it cannot go through rtn_utxo_create_eff — but it must write rows that
 * are byte-identical in SHAPE to every other CORE UTXO, or the CORE state
 * root would depend on which producer wrote the row. Sharing this builder
 * (and the offsets above) is what makes that structural rather than
 * asserted: there is ONE encoder of the 284-byte record in the tree.
 *
 * Every field is the caller's, deliberately: settlement's tx_hash is the
 * V1 "settlement" digest and its unlock_block is 0, neither of which this
 * runtime can derive. What the runtime still OWNS is the op id, the kind,
 * the precondition and the two lengths — the parts a caller must not be
 * able to choose.
 *
 * `value` must be NODUS_RT_CORE_UTXO_REC_LEN bytes and must outlive the
 * effect (effect_wire.h LIFETIME RULE). `owner_fp_hex` is exactly 128
 * lowercase-hex chars, NOT NUL-terminated here.
 *
 * @return 0 / -1 on a NULL argument. */
int nodus_rt_core_utxo_create_eff(dna_effect_in_t *eff, uint8_t *value,
                                  const uint8_t nullifier[64],
                                  const char *owner_fp_hex,
                                  uint64_t amount,
                                  const uint8_t token_id[64],
                                  const uint8_t tx_hash[64],
                                  uint32_t output_index,
                                  uint64_t block_height,
                                  uint64_t unlock_block) {
    if (!eff || !value || !nullifier || !owner_fp_hex || !token_id ||
        !tx_hash)
        return -1;
    memset(eff, 0, sizeof(*eff));
    memcpy(value + RTN_UTXO_OWNER_OFF, owner_fp_hex, 128);
    rtn_put64(value + RTN_UTXO_AMOUNT_OFF, amount);
    memcpy(value + RTN_UTXO_TOKEN_OFF, token_id, 64);
    memcpy(value + RTN_UTXO_TXH_OFF, tx_hash, 64);
    rtn_put32(value + RTN_UTXO_OIDX_OFF, output_index);
    rtn_put64(value + RTN_UTXO_BH_OFF, block_height);
    rtn_put64(value + RTN_UTXO_UNLOCK_OFF, unlock_block);
    eff->hdr.op_id = RTN_CORE_OP_UTXO;
    eff->hdr.effect_kind = DNA_EFFECT_CREATE;
    eff->hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;
    eff->hdr.key_len = 64;
    eff->hdr.value_len = RTN_UTXO_REC_LEN;
    eff->key = nullifier;
    eff->value = value;
    return 0;
}

/* Append ONE supply-counter SET — `sel` names the counter
 * (RTN_SUPPLY_SEL_BURNED / RTN_SUPPLY_SEL_POOL) — bound to the observed
 * pre-state counter (EXISTS_VERSION): an absolute write of old + delta,
 * never a blind relative UPDATE.
 *
 * tokenomics-v3 P2 (P2-3, decision §1 "TOKEN_CREATE dahil işlem
 * ücretlerinin tamamı ödül havuzuna aktarılacak; yakılmayacak"): EVERY
 * fee — SPEND, BURN, TOKEN_CREATE, SYSFUND — is now credited to the
 * reward pool (sel 3), and ONLY an explicit BURN's burn_amount is still
 * destroyed into total_burned (sel 2). Before P2 both went to the ONE
 * burned counter (the legacy route_tx_fee accounting,
 * nodus_witness_bft.c@17a89f929:731-733). @return 0 / -1 verdict / -2 fault. */
static int rtn_supply_add_eff(dna_effect_in_t *eff, uint8_t supv[8],
                              const nodus_rt_read_res_t *r,
                              uint64_t delta, uint8_t sel) {
    static const uint8_t sel_burned[1] = { RTN_SUPPLY_SEL_BURNED };
    static const uint8_t sel_pool[1]   = { RTN_SUPPLY_SEL_POOL };
    if (!r->present) return -1;          /* no supply row: unfunded chain*/
    if (r->value_len != 8) return -2;
    uint64_t old_v = rtn_get64(r->value);
    uint64_t new_v;
    if (dna_ck_add_u64(old_v, delta, &new_v) != 0)
        return -1;
    rtn_put64(supv, new_v);
    eff->hdr.op_id = RTN_CORE_OP_SUPPLY;
    eff->hdr.effect_kind = DNA_EFFECT_SET;
    eff->hdr.precond_tag = DNA_EFFECT_PRE_EXISTS_VERSION;
    eff->hdr.expected_version = old_v;
    eff->hdr.key_len = 1;
    eff->hdr.value_len = 8;
    eff->key = (sel == RTN_SUPPLY_SEL_BURNED) ? sel_burned : sel_pool;
    eff->value = supv;
    return 0;
}

/* Append one input DELETE, bound by EXISTS_VHASH to the exact record
 * the mediated read observed — the read and the mutation cannot
 * disagree about the row. @return 0 / -2 fault. */
static int rtn_utxo_delete_eff(dna_effect_in_t *eff, uint8_t dvh[64],
                               const nodus_rt_read_res_t *r,
                               const uint8_t *key) {
    if (dna_effect_value_hash(r->value, RTN_UTXO_REC_LEN, dvh) != 0)
        return -2;
    eff->hdr.op_id = RTN_CORE_OP_UTXDEL;
    eff->hdr.effect_kind = DNA_EFFECT_DELETE;
    eff->hdr.precond_tag = DNA_EFFECT_PRE_EXISTS_VHASH;
    memcpy(eff->hdr.expected_vhash, dvh, 64);
    eff->hdr.key_len = 64;
    eff->hdr.value_len = 0;
    eff->key = key;
    eff->value = NULL;
    return 0;
}

/* The shared transparent-transfer executor — SPEND (burn_amount == 0)
 * and BURN (burn_amount >= 1, parsed from the call — rtn_burn_parse
 * refuses 0, so burn_amount > 0 IS the BURN leg) differ ONLY in the
 * native conservation equation and the supply deltas (tokenomics-v3 P2,
 * P2-3 — the fee is credited to the reward pool, never burned):
 *   SPEND:  Σnative_in == Σnative_out + fee         ; pool += fee
 *   BURN:   Σnative_in == Σnative_out + fee + burn  ; pool += fee,
 *                                                     burned += burn
 * Every non-native token balances EXACTLY in both — an explicit token
 * burn is NOT expressible: the legacy lane cannot represent one either
 * (its verify sums tokens blindly, verify.c:753-758, and nothing ever
 * decrements tokens.supply — a token-value imbalance would break the
 * per-token registered-supply identity the registry commits), so V2
 * fails it closed rather than inventing token-supply mechanics.
 * @return 0 / -1 verdict / -2 node fault. */
static int rtn_xfer_exec(const rtn_spend_call_t *c, uint64_t burn_amount,
                         const dna_env_view_t *env,
                         const nodus_rt_exec_ctx_t *ctx,
                         const uint8_t *oid_chain,
                         rtn_owners_t *own,
                         const nodus_rt_read_res_t *reads, uint16_t n_reads,
                         uint8_t *res_out, size_t res_cap,
                         size_t *res_len_out) {
    /* the read plan's shape (rtn_xfer_reads): inputs, then the burned
     * counter for BURN only, then the pool */
    const int is_burn = (burn_amount > 0);
    const uint16_t n_sup = is_burn ? 2u : 1u;
    if (!reads || n_reads != (uint16_t)(c->in_count + n_sup)) return -2;
    const nodus_rt_read_res_t *r_burned = is_burn ? &reads[c->in_count]
                                                  : NULL;
    const nodus_rt_read_res_t *r_pool = &reads[c->in_count + n_sup - 1];

    static const uint8_t native_token[64] = { 0 };
    rtn_tok_sum_t toks[RTN_SPEND_MAX_IN + RTN_SPEND_MAX_OUT + 1];
    size_t n_toks = 0;
    memset(toks, 0, sizeof(toks));
    /* seed the native slot so a token-only flow still faces the native
     * fee equation below */
    toks[0].token = native_token;
    n_toks = 1;

    /* ── inputs: exist, unlocked, OWNED (rtn_input_owned — a verified
     *    signer, or a satisfied carried multisig address) ──────────── */
    for (uint8_t i = 0; i < c->in_count; i++) {
        const nodus_rt_read_res_t *r = &reads[i];
        if (!r->present) return -1;      /* missing OR already spent     */
        if (r->value_len != RTN_UTXO_REC_LEN) return -2;   /* own adapter
                                          * out of contract: node fault  */
        const uint8_t *rec = r->value;
        uint64_t unlock = rtn_get64(rec + RTN_UTXO_UNLOCK_OFF);
        if (unlock >= ctx->global_height) return -1;   /* locked (the
                                          * legacy unlock > tip gate)    */
        if (!rtn_input_owned(own, rec + RTN_UTXO_OWNER_OFF))
            return NODUS_RT_REFUSE_AUTHBIND;   /* wrong owner / < M signers
                                          * (reads the verdict, Z-04)    */
        if (rtn_tok_add(toks, &n_toks,
                        sizeof(toks) / sizeof(toks[0]),
                        rec + RTN_UTXO_TOKEN_OFF,
                        rtn_get64(rec + RTN_UTXO_AMOUNT_OFF), 1) != 0)
            return -1;                   /* checked-add overflow         */
    }
    if (!rtn_owners_all_used(own))
        return NODUS_RT_REFUSE_AUTHBIND;   /* a carried descriptor owns no
                                          * input (F1.2; reads the
                                          * verdict's descriptors, Z-04) */

    /* ── outputs ────────────────────────────────────────────────────── */
    for (uint8_t o = 0; o < c->out_count; o++) {
        const uint8_t *rec = c->outs + (size_t)o * RTN_SPEND_OUT_LEN;
        if (rtn_tok_add(toks, &n_toks,
                        sizeof(toks) / sizeof(toks[0]),
                        rec + 136, rtn_get64(rec + 128), 0) != 0)
            return -1;
    }

    /* ── conservation: native pays fee + burn, every token balances ─── */
    uint64_t fee = env->fee_amount;
    if (fee < DNAC_MIN_FEE_RAW || fee < NODUS_W_BASE_TX_FEE)
        return -1;                       /* BOTH shipped floors          */
    uint64_t destroyed;                  /* fee + explicit burn: what
                                          * leaves the native UTXOs (the
                                          * fee to the pool, the burn
                                          * destroyed — P2-3)            */
    if (dna_ck_add_u64(fee, burn_amount, &destroyed) != 0) return -1;
    for (size_t t = 0; t < n_toks; t++) {
        if (memcmp(toks[t].token, native_token, 64) == 0) {
            uint64_t need;
            if (dna_ck_add_u64(toks[t].out_sum, destroyed, &need) != 0)
                return -1;
            if (toks[t].in_sum != need) return -1;   /* value mismatch /
                                          * fee != committed declaration */
        } else {
            if (toks[t].in_sum != toks[t].out_sum) return -1;
        }
    }

    /* ── deterministic output identities + duplicate reject ─────────── */
    uint8_t nul[RTN_SPEND_MAX_OUT][64];
    uint8_t sorted[RTN_SPEND_MAX_OUT];   /* output index, sorted by nul  */
    if (c->out_count > 0) {
        int rc = rtn_out_ids(c, oid_chain, nul, sorted);
        if (rc != 0) return rc;
    }

    /* ── canonical typed-effect result ──────────────────────────────── */
    dna_effect_in_t effs[RTN_SPEND_MAX_OUT + 2 + RTN_SPEND_MAX_IN];
    uint8_t crv[RTN_SPEND_MAX_OUT][RTN_UTXO_REC_LEN];
    uint8_t dvh[RTN_SPEND_MAX_IN][64];
    uint8_t supv_burned[8], supv_pool[8];
    uint16_t ne = 0;
    memset(effs, 0, sizeof(effs));

    /* CREATEs first (kind 1), keys ascending */
    for (uint8_t a = 0; a < c->out_count; a++) {
        uint8_t o = sorted[a];
        rtn_utxo_create_eff(&effs[ne], crv[a],
                            c->outs + (size_t)o * RTN_SPEND_OUT_LEN, o,
                            nul[o], ctx, 0);
        ne++;
    }
    /* the supply SETs (kind 2), each bound to its observed pre-state
     * counter, in ascending selector order (2 burned, then 3 pool — the
     * codec's canonical key order): the explicit burn_amount is
     * destroyed, the fee is credited to the reward pool. */
    if (is_burn) {
        int rc = rtn_supply_add_eff(&effs[ne], supv_burned, r_burned,
                                    burn_amount, RTN_SUPPLY_SEL_BURNED);
        if (rc != 0) return rc;
        ne++;
    }
    {
        int rc = rtn_supply_add_eff(&effs[ne], supv_pool, r_pool, fee,
                                    RTN_SUPPLY_SEL_POOL);
        if (rc != 0) return rc;
        ne++;
    }
    /* DELETEs last (kind 3), keys ascending (= input order) */
    for (uint8_t i = 0; i < c->in_count; i++) {
        if (rtn_utxo_delete_eff(&effs[ne], dvh[i], &reads[i],
                                c->ins + (size_t)i * 64) != 0)
            return -2;
        ne++;
    }

    if (dna_effect_result_encode(effs, ne, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;                       /* unreachable for a leg this
                                          * function built: node fault   */
    return 0;
}

/* TOKEN_CREATE executor (burn season). Source semantics preserved:
 * inputs are the NATIVE fee payment (the client builder funds exactly
 * the creation fee from native UTXOs, dnac/src/transaction/
 * token_create.c:98-123 — a non-native input is fail-closed here,
 * where the legacy verify summed it blindly); output[0] is the token
 * genesis output whose (token_id, amount, fp) the registry commits
 * (nodus_witness_bft.c@17a89f929:2243-2281: supply = output[0].amount,
 * creator_fp = output[0].fp); the creation fee must meet the governed
 * floor ctx->token_create_fee (W-C: chain_config param 6 at the block's
 * height, engine-read; the legacy verify.c:776-789 checked BOTH
 * total_input and declared_fee against the compiled
 * NODUS_W_TOKEN_CREATE_FEE, still the no-row value) and — the block-level rule
 * the legacy supply invariant enforces (bft.c:998) — equal exactly what
 * the native inputs release: Σnative_in == Σnative_out + fee. Registry
 * uniqueness is a HARD reject (fail-closed divergence from the legacy
 * INSERT OR IGNORE, nodus_witness_db.c:1503 — silently dropping a
 * registration under an existing id is the duplicate-output bug class).
 * @return 0 / -1 verdict / -2 node fault. */
static int rtn_tc_exec(const rtn_tc_call_t *t,
                       const dna_env_view_t *env,
                       const nodus_rt_exec_ctx_t *ctx,
                       const uint8_t *oid_chain,
                       rtn_owners_t *own,
                       const nodus_rt_read_res_t *reads, uint16_t n_reads,
                       uint8_t *res_out, size_t res_cap,
                       size_t *res_len_out) {
    const rtn_spend_call_t *c = &t->xfer;
    if (!reads || n_reads != (uint16_t)(c->in_count + 2)) return -2;

    static const uint8_t native_token[64] = { 0 };

    /* ── registry uniqueness: the token read MUST be absent ─────────── */
    {
        const nodus_rt_read_res_t *r = &reads[c->in_count + 1];
        if (r->present) return -1;       /* duplicate token id           */
    }

    /* ── inputs: exist, unlocked, owned, NATIVE-only ────────────────── */
    uint64_t native_in = 0;
    for (uint8_t i = 0; i < c->in_count; i++) {
        const nodus_rt_read_res_t *r = &reads[i];
        if (!r->present) return -1;      /* missing OR already spent     */
        if (r->value_len != RTN_UTXO_REC_LEN) return -2;
        const uint8_t *rec = r->value;
        uint64_t unlock = rtn_get64(rec + RTN_UTXO_UNLOCK_OFF);
        if (unlock >= ctx->global_height) return -1;
        if (!rtn_input_owned(own, rec + RTN_UTXO_OWNER_OFF))
            return NODUS_RT_REFUSE_AUTHBIND;   /* wrong owner / < M signers
                                          * (reads the verdict, Z-04)    */
        if (memcmp(rec + RTN_UTXO_TOKEN_OFF, native_token, 64) != 0)
            return -1;                   /* fee funding is native-only   */
        if (dna_ck_add_u64(native_in,
                           rtn_get64(rec + RTN_UTXO_AMOUNT_OFF),
                           &native_in) != 0)
            return -1;
    }
    if (!rtn_owners_all_used(own))
        return NODUS_RT_REFUSE_AUTHBIND;   /* unused descriptor (F1.2;
                                          * reads the verdict, Z-04)     */

    /* ── fee + conservation ─────────────────────────────────────────── */
    uint64_t fee = env->fee_amount;
    /* Final pre-testnet wipe W-C (decision 2026-09-28-token-create-fee-
     * governance.md; CORE ruleset 4): the creation floor is the COMMITTED
     * chain_config param 6 (TOKEN_CREATE_FEE_RAW) active at
     * ctx->global_height — read by the ENGINE (nodus_witness_v2_apply.c
     * env_token_create_fee; this hook stays pure) and handed in as
     * ctx->token_create_fee; the compiled NODUS_W_TOKEN_CREATE_FEE when
     * no row is active. The governed range's floor
     * (DNAC_CFG_MIN_TOKEN_CREATE_FEE, pinned above) keeps it above the
     * generic DNAC_MIN_FEE_RAW / NODUS_W_BASE_TX_FEE floors, so this ONE
     * check still subsumes them. A ctx value below that floor cannot
     * come from a committed row (scalar_rules / the genesis verdict
     * refuse it) — it is an engine fault, never a cheaper creation. */
    if (ctx->token_create_fee < DNAC_CFG_MIN_TOKEN_CREATE_FEE)
        return -2;
    if (fee < ctx->token_create_fee)
        return -1;                       /* below the governed floor     */
    uint64_t native_out = 0;             /* outputs[1..] are native by
                                          * the parse; output[0] is the
                                          * new token's genesis supply   */
    for (uint8_t o = 1; o < c->out_count; o++) {
        const uint8_t *rec = c->outs + (size_t)o * RTN_SPEND_OUT_LEN;
        if (dna_ck_add_u64(native_out, rtn_get64(rec + 128),
                           &native_out) != 0)
            return -1;
    }
    {
        uint64_t need;
        if (dna_ck_add_u64(native_out, fee, &need) != 0) return -1;
        if (native_in != need) return -1;    /* fee != what inputs release.
                                          * FAIL-CLOSED NARROWING (review
                                          * round): legacy never enforced
                                          * this per transaction — its
                                          * verify checked only the two
                                          * fee floors, and only the
                                          * block-level native supply
                                          * gate caught the imbalance by
                                          * rejecting the WHOLE block.
                                          * Same accepted block set,
                                          * finer rejection granularity. */
    }

    /* ── output identities + duplicate reject (all outputs, token
     *    genesis included — the legacy update_utxo_set derives every
     *    output's identity the same way) ──────────────────────────── */
    uint8_t nul[RTN_SPEND_MAX_OUT][64];
    uint8_t sorted[RTN_SPEND_MAX_OUT];
    {
        int rc = rtn_out_ids(c, oid_chain, nul, sorted);
        if (rc != 0) return rc;
    }

    /* ── canonical typed-effect result ──────────────────────────────── */
    dna_effect_in_t effs[RTN_TC_MAX_OUT + 2 + RTN_TC_MAX_IN];
    uint8_t crv[RTN_TC_MAX_OUT][RTN_UTXO_REC_LEN];
    uint8_t tokv[RTN_TOKEN_REC_LEN];
    uint8_t dvh[RTN_TC_MAX_IN][64];
    uint8_t supv[8];
    uint16_t ne = 0;
    memset(effs, 0, sizeof(effs));
    memset(tokv, 0, sizeof(tokv));

    /* CREATEs first (kind 1): op 1 utxo rows (keys ascending), then the
     * op 4 registry row — ascending op_id inside the kind, the effect
     * codec's canonical order */
    for (uint8_t a = 0; a < c->out_count; a++) {
        uint8_t o = sorted[a];
        rtn_utxo_create_eff(&effs[ne], crv[a],
                            c->outs + (size_t)o * RTN_SPEND_OUT_LEN, o,
                            nul[o], ctx, 0);
        ne++;
    }
    {
        const uint8_t *o0 = c->outs;     /* the token genesis output     */
        rtn_put64(tokv + RTN_TOKEN_SUPPLY_OFF, rtn_get64(o0 + 128));
        tokv[RTN_TOKEN_DEC_OFF] = t->decimals;
        tokv[RTN_TOKEN_FLAGS_OFF] = 0;   /* no flag semantics shipped    */
        rtn_put64(tokv + RTN_TOKEN_BH_OFF, ctx->global_height);
        memcpy(tokv + RTN_TOKEN_CFP_OFF, o0, 128);   /* creator = o0 fp  */
        tokv[RTN_TOKEN_NLEN_OFF] = t->name_len;
        memcpy(tokv + RTN_TOKEN_NAME_OFF, t->name, t->name_len);
        tokv[RTN_TOKEN_SLEN_OFF] = t->sym_len;
        memcpy(tokv + RTN_TOKEN_SYM_OFF, t->sym, t->sym_len);
        effs[ne].hdr.op_id = RTN_CORE_OP_TOKEN;
        effs[ne].hdr.effect_kind = DNA_EFFECT_CREATE;
        effs[ne].hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;   /* uniqueness
                                          * re-checked at apply          */
        effs[ne].hdr.key_len = 64;
        effs[ne].hdr.value_len = RTN_TOKEN_REC_LEN;
        effs[ne].key = t->token_id;
        effs[ne].value = tokv;
        ne++;
    }
    /* the ONE fee credit (kind 2) — tokenomics-v3 P2 (P2-3): the
     * creation fee goes to the reward pool, never burned (decision §1
     * names TOKEN_CREATE explicitly). */
    {
        int rc = rtn_supply_add_eff(&effs[ne], supv, &reads[c->in_count],
                                    fee, RTN_SUPPLY_SEL_POOL);
        if (rc != 0) return rc;
        ne++;
    }
    /* DELETEs last (kind 3) */
    for (uint8_t i = 0; i < c->in_count; i++) {
        if (rtn_utxo_delete_eff(&effs[ne], dvh[i], &reads[i],
                                c->ins + (size_t)i * 64) != 0)
            return -2;
        ne++;
    }

    if (dna_effect_result_encode(effs, ne, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* NAME_REGISTER executor (HF-4; design docs/plans/2026-10-02-onchain-
 * names-design.md rev 4 §2). The BURN shape with the price in place of
 * burn_amount — but the price is CREDITED, not destroyed:
 *   - envelope: exactly ONE leg; fee_amount >= max(DNAC_MIN_FEE_RAW,
 *     NODUS_W_BASE_TX_FEE) checked HERE (the engine's gas check returns
 *     before that floor when the gas price is 0, and governance may vote
 *     0);
 *   - first wins, one per ID, permanent: the NAME and OWNER reads must
 *     both be ABSENT; ONE PRE_ABSENT CREATE on NAME(name) is the only
 *     name write (the adapter re-checks absence at apply);
 *   - price: call.price == dnac_name_price_for_len(ctx->name_price,
 *     name_len), the tiers at the block's height (engine-read);
 *   - inputs: present, UNLOCKED (unlock >= height refused — change is
 *     created unlocked, so the lock rule is what stops a locked coin
 *     escaping early), owned (rtn_input_owned), native-only — the
 *     TOKEN_CREATE input loop;
 *   - Σnative_in == Σnative_out + fee + price (checked adds); fee + price
 *     credited to the reward pool in ONE checked SET (tokenomics-v3
 *     decision: every fee goes to the pool; the name price likewise —
 *     design §2, decision item 6).
 * `owner` is rtn_name_owner's derivation: the verdict's signer_fp[0]
 * (kind 1) or, under the HF-8 gate, the satisfied vault's msig_addr[0]
 * (kind 3); every input must be owned by exactly that address.
 * @return 0 / -1 verdict / -2 node fault. */
static int rtn_name_exec(const rtn_name_call_t *nc, const uint8_t *owner,
                         const dna_env_view_t *env,
                         const nodus_rt_exec_ctx_t *ctx,
                         const uint8_t *oid_chain,
                         rtn_owners_t *own,
                         const nodus_rt_read_res_t *reads, uint16_t n_reads,
                         uint8_t *res_out, size_t res_cap,
                         size_t *res_len_out) {
    const rtn_spend_call_t *c = &nc->xfer;
    static const uint8_t native_token[64] = { 0 };
    if (!reads || n_reads != (uint16_t)(c->in_count + 3)) return -2;
    const nodus_rt_read_res_t *r_pool  = &reads[c->in_count];
    const nodus_rt_read_res_t *r_name  = &reads[c->in_count + 1];
    const nodus_rt_read_res_t *r_owner = &reads[c->in_count + 2];

    if (env->leg_count != 1) return -1;          /* single CORE leg      */

    /* ── first wins, one per ID ─────────────────────────────────────── */
    if (r_name->present) return -1;              /* the name is taken    */
    if (r_owner->present) return -1;             /* this ID has a name   */

    /* ── fee floor and price ────────────────────────────────────────── */
    uint64_t fee = env->fee_amount;
    if (fee < DNAC_MIN_FEE_RAW || fee < NODUS_W_BASE_TX_FEE) return -1;
    for (int k = 0; k < 4; k++)
        if (ctx->name_price[k] < DNAC_CFG_MIN_NAME_PRICE ||
            ctx->name_price[k] > DNAC_CFG_MAX_NAME_PRICE)
            return -2;                           /* engine fill broken   */
    uint64_t price = dnac_name_price_for_len(ctx->name_price,
                                             nc->name_len);
    if (price == 0) return -2;                   /* parse bounded len    */
    if (nc->price != price) return -1;           /* wrong declared price */

    /* ── inputs: exist, unlocked, owned, native-only — and every one the
     *    REGISTERING OWNER's own coin (HF-8, operator "Yalnız kasanın
     *    parası", decision 2026-10-21-hf8-activation.md: a vault name is
     *    paid from the vault's coins only, never a member's). For kind 1
     *    the owner is the one signer, whose coins are the only ones
     *    rtn_input_owned accepts there (no descriptor), so the equality
     *    adds no refusal and every pre-HF-8 verdict is unchanged; for
     *    kind 3 it refuses a member's coin the ownership predicate would
     *    accept. rtn_input_owned still runs first: it marks the
     *    descriptor USED (rtn_owners_all_used below). ─────────────────── */
    uint8_t owner_hex[128];
    rtn_fp_hex(owner, owner_hex);
    uint64_t native_in = 0;
    for (uint8_t i = 0; i < c->in_count; i++) {
        const nodus_rt_read_res_t *r = &reads[i];
        if (!r->present) return -1;              /* missing OR spent     */
        if (r->value_len != RTN_UTXO_REC_LEN) return -2;
        const uint8_t *rec = r->value;
        uint64_t unlock = rtn_get64(rec + RTN_UTXO_UNLOCK_OFF);
        if (unlock >= ctx->global_height) return -1;   /* locked         */
        if (!rtn_input_owned(own, rec + RTN_UTXO_OWNER_OFF))
            return NODUS_RT_REFUSE_AUTHBIND;     /* not the signer's
                                                  * (reads the verdict,
                                                  * Z-04)                */
        if (memcmp(rec + RTN_UTXO_OWNER_OFF, owner_hex, 128) != 0)
            return NODUS_RT_REFUSE_AUTHBIND;     /* not the owner's own
                                                  * coin (a member's);
                                                  * `owner` is the
                                                  * verdict's (Z-04)     */
        if (memcmp(rec + RTN_UTXO_TOKEN_OFF, native_token, 64) != 0)
            return -1;                           /* native-only          */
        if (dna_ck_add_u64(native_in,
                           rtn_get64(rec + RTN_UTXO_AMOUNT_OFF),
                           &native_in) != 0)
            return -1;
    }
    if (!rtn_owners_all_used(own))
        return NODUS_RT_REFUSE_AUTHBIND;   /* reads the verdict (Z-04)    */

    /* ── conservation: Σin == Σout + fee + price ────────────────────── */
    uint64_t native_out = 0, credit = 0, need = 0;
    for (uint8_t o = 0; o < c->out_count; o++) {
        const uint8_t *rec = c->outs + (size_t)o * RTN_SPEND_OUT_LEN;
        if (dna_ck_add_u64(native_out, rtn_get64(rec + 128),
                           &native_out) != 0)
            return -1;
    }
    if (dna_ck_add_u64(fee, price, &credit) != 0) return -1;
    if (dna_ck_add_u64(native_out, credit, &need) != 0) return -1;
    if (native_in != need) return -1;

    /* ── output identities + duplicate reject ───────────────────────── */
    uint8_t nul[RTN_NAME_MAX_OUT][64];
    uint8_t sorted[RTN_NAME_MAX_OUT];
    if (c->out_count > 0) {
        int rc = rtn_out_ids(c, oid_chain, nul, sorted);
        if (rc != 0) return rc;
    }

    /* ── canonical typed-effect result: CREATEs (op 1 asc, then op 5),
     *    the ONE pool SET (op 3), DELETEs (op 2) ─────────────────────── */
    dna_effect_in_t effs[RTN_NAME_MAX_OUT + 2 + RTN_NAME_MAX_IN];
    uint8_t crv[RTN_NAME_MAX_OUT][RTN_UTXO_REC_LEN];
    uint8_t namev[RTN_NAME_REC_LEN];
    uint8_t dvh[RTN_NAME_MAX_IN][64];
    uint8_t supv[8];
    uint16_t ne = 0;
    memset(effs, 0, sizeof(effs));

    for (uint8_t a = 0; a < c->out_count; a++) {
        uint8_t o = sorted[a];
        rtn_utxo_create_eff(&effs[ne], crv[a],
                            c->outs + (size_t)o * RTN_SPEND_OUT_LEN, o,
                            nul[o], ctx, 0);
        ne++;
    }
    memcpy(namev, owner, 64);
    rtn_put64(namev + 64, ctx->global_height);   /* registered_height    */
    effs[ne].hdr.op_id = RTN_CORE_OP_NAME;
    effs[ne].hdr.effect_kind = DNA_EFFECT_CREATE;
    effs[ne].hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;
    effs[ne].hdr.key_len = nc->name_len;
    effs[ne].hdr.value_len = RTN_NAME_REC_LEN;
    effs[ne].key = nc->name;
    effs[ne].value = namev;
    ne++;
    {
        int rc = rtn_supply_add_eff(&effs[ne], supv, r_pool, credit,
                                    RTN_SUPPLY_SEL_POOL);
        if (rc != 0) return rc;
        ne++;
    }
    for (uint8_t i = 0; i < c->in_count; i++) {
        if (rtn_utxo_delete_eff(&effs[ne], dvh[i], &reads[i],
                                c->ins + (size_t)i * 64) != 0)
            return -2;
        ne++;
    }
    if (dna_effect_result_encode(effs, ne, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* The release UTXO's provenance constants — the SOURCE synthetic-UTXO
 * derivation of the legacy UNDELEGATE payout (emit_synthetic_utxo,
 * nodus_witness_bft.c@17a89f929:1720-1729 + the call site at :1873-1877): kind
 * byte 0x01 = "principal", output_index 100 = the high base that can
 * never collide with a wire output index (which start at 0 and are
 * bounded by RTN_SPEND_MAX_OUT). */
#define RTN_SYSFUND_REL_KIND   ((uint8_t)0x01)
#define RTN_SYSFUND_REL_INDEX  ((uint32_t)100)
_Static_assert(RTN_SYSFUND_REL_INDEX >= RTN_SPEND_MAX_OUT,
               "the release output index can collide with a wire output");
/* the rest of the synthetic ladder (nodus_witness_v2_epoch.h "THE INDEX
 * BAND"): 100 < the graduation bond release 200 < … < 0x40000000 */
_Static_assert(RTN_SYSFUND_REL_INDEX < NODUS_V2_EPGRAD_OUT_IDX,
               "the UNDELEGATE release index must sit below the bond "
               "release index");
/* storage reward v1 (bytes doc item 6; package A's unused check): the
 * storage exit release index 201 joins the ladder BETWEEN the graduation
 * bond release (200) and the payday base (400) — 100 < 200 < 201 < 400 */
_Static_assert(NODUS_V2_EPGRAD_OUT_IDX < DNA_V2_STORAGE_EXIT_OUT_IDX &&
                   DNA_V2_STORAGE_EXIT_OUT_IDX < NODUS_V2_SETTLE_OUT_IDX_BASE,
               "the storage exit release index must sit between the bond "
               "release index and the payday base");

/* The UNDELEGATE release coin — its lock height, identity and record.
 * The ONE derivation, called by rtn_sysfund_exec (which creates the row)
 * and by nodus_rt_native_describe_leg (scan-v3, which reports it); moved
 * here from rtn_sysfund_exec's body byte-for-byte, so the two can never
 * disagree about which coin an UNDELEGATE created.
 *
 * THE RELEASE IS BORN LOCKED (tokenomics-v3 P2-10; design §7.1;
 * decision file §1 "Stake çözme" — "Delegator bekleme süresi 12
 * epoch", the wait starting where the stake leaves the voting
 * power — and §3 2026-09-24 "DELEGATOR = VALIDATOR GİBİ"):
 *
 *   unlock = L(h) + DNAC_UNDELEGATE_LOCK_EPOCHS · E
 *
 * with h = the executing height and L(h) the boundary at which a
 * set that no longer counts this stake takes effect
 * (nodus_v2_power_exit_boundary — the derivation lives there,
 * and only there). The withdrawn amount keeps earning until L(h)
 * (it stays in the governing snapshot and in the source copy the
 * distribution reads), so it must not be spendable before it has
 * stopped earning; with the lock it cannot be spent, re-delegated
 * or moved to another validator (the SYSFUND input gate refuses a
 * locked funding coin) before L(h) + 12E + 1 — the spend gates
 * refuse while unlock >= height (rtn_xfer_exec, rtn_tc_exec and
 * rtn_sysfund_exec's input loop). Same shape as the validator
 * graduation's locked releases (nodus_witness_v2_epoch.c
 * v2ep_graduate: the bond at H + DNAC_VALIDATOR_UNBOND_EPOCHS · E,
 * each remaining delegation at H + DNAC_UNDELEGATE_LOCK_EPOCHS ·
 * E — tokenomics-v3 P3-3 / P3-4).
 *
 * Every step is checked, and the result is bounded by the SQLite
 * INTEGER maximum: an unlock that round-trips NEGATIVE would be
 * refused by the row reader (rtn_core_row_record) as a malformed
 * row forever. An overflow here is a VERDICT, like every checked
 * add in rtn_sysfund_exec: it is a deterministic function of the
 * block height, identical on every node.
 *
 * `spc`/`spl` are the SIBLING SYSTEM leg's call bytes (the UNDELEGATE
 * record); `rel_rec` receives the owner fp (128 hex) and the amount in
 * the wire-output record layout, token left as the caller zeroed it.
 * HF-6 sub-slice 3c: under the HF-6 generation (`generation` >=
 * NODUS_RT_GEN_STORAGE) the call CARRIES the delegator's address
 * (delegator_fp, design §2), so the owner is that value directly — no
 * hashing; generations 1-3 hash the call's delegator_pubkey as before.
 * @return 0 / -1 verdict / -2 hash-backend fault. */
static int rtn_sysfund_release_coin(const uint8_t *spc, uint32_t spl,
                                    uint32_t generation,
                                    uint64_t global_height,
                                    const uint8_t intent_id[64],
                                    uint64_t release,
                                    uint8_t rel_id[64],
                                    uint8_t rel_rec[RTN_SPEND_OUT_LEN],
                                    uint64_t *rel_unlock) {
    uint64_t exit_b = 0, lock_len = 0;
    if (nodus_v2_power_exit_boundary(global_height, &exit_b) != 0)
        return -1;
    if ((uint64_t)DNAC_UNDELEGATE_LOCK_EPOCHS >
        UINT64_MAX / (uint64_t)DNAC_EPOCH_LENGTH)
        return -1;
    lock_len = (uint64_t)DNAC_UNDELEGATE_LOCK_EPOCHS *
               (uint64_t)DNAC_EPOCH_LENGTH;
    if (dna_ck_add_u64(exit_b, lock_len, rel_unlock) != 0 ||
        *rel_unlock > (uint64_t)INT64_MAX)
        return -1;
    /* identity = SHA3-512(tx_hash ‖ kind ‖ u32be(index)) with
     * tx_hash = the canonical INTENT identity: this row is consensus
     * state (the UTXO merkle leaf commits tx_hash), so two valid
     * authorization realizations must derive the SAME nullifier. */
    uint8_t pre[64 + 1 + 4];
    memcpy(pre, intent_id, 64);
    pre[64] = RTN_SYSFUND_REL_KIND;
    rtn_put32(pre + 65, RTN_SYSFUND_REL_INDEX);
    if (qgp_sha3_512(pre, sizeof(pre), rel_id) != 0) return -2;
    /* owner = the DELEGATOR named in the SYSTEM call (bft.c:1873
     * pays signer_pubkey; here the call-carried identity, which the
     * SYSTEM leg's own auth gate binds to the verified signer; under
     * generation 4 the call's delegator_fp, which the SYSTEM leg's
     * owner rule — rtn_sys_owner_auth — binds to the verdict) */
    uint8_t ofp[64];
    if (rtn_gen_roles(generation)) {
        rtn_deleg2_call_t d2;
        if (rtn_deleg_parse_v2(spc, spl, &d2) != 0) return -1;
        memcpy(ofp, d2.delegator_fp, 64);
    } else {
        rtn_deleg_call_t d;
        if (rtn_deleg_parse(spc, spl, &d) != 0) return -1;
        if (qgp_sha3_512(d.delegator_pubkey, DNAC_PUBKEY_SIZE, ofp) != 0)
            return -2;
    }
    rtn_fp_hex(ofp, rel_rec);                    /* owner fp (128)   */
    rtn_put64(rel_rec + 128, release);           /* amount           */
    /* token stays the 64 native zeros; the seed window is unused —
     * this row's identity is passed explicitly, not derived from a
     * seed (the synthetic-UTXO rule, not the wire-output rule) */
    return 0;
}

/* The staking funding/release executor (O11) — the CORE half of every
 * SYSTEM stake-lifecycle envelope.
 *
 * It owns exactly the transparent value movement the legacy applies
 * performed through update_utxo_set + route_tx_fee, with the amounts
 * taken from the SIBLING SYSTEM leg instead of inferred:
 *
 *   Σnative_in == Σchange_out + fee + lock                 (checked u64)
 *
 * which is the legacy consistency equation with the state amount named
 * explicitly on the side it belongs to: apply_delegate enforces
 * in == out + fee + delegation_amount (bft.c:1397-1414), apply_stake
 * derives bond = in − out − fee and requires bond >= the self-bond floor
 * (bft.c:1548-1570), apply_undelegate emits the principal as a synthetic
 * UTXO outside the wire outputs (bft.c:1873-1877). Everything DESTROYED
 * is the fee and only the fee: a lock MOVES value into
 * validators.self_stake / delegations.amount (both supply buckets,
 * v2_claims.c:787), it is never burned.
 *
 * HF-6 sub-slice 3c: `generation` (the CORE runtime's) selects how the
 * sibling record call is decoded (rtn_sys_call_flow — gen 4: the §2
 * layouts, STAKE's since slice 4), how the release owner is derived
 * (rtn_sysfund_release_coin) and the name gate's generation-4 arm.
 * Generation 4 (CORE v9) also binds a kind-3 payer to the SYSTEM call's
 * signed owner (rtn_sysfund_payer_bound — design §2 "ÖDEYİCİ BAĞLAMA").
 *
 * @return 0 / -1 verdict / -2 node fault. */
static int rtn_sysfund_exec(const rtn_spend_call_t *c,
                            uint32_t generation,
                            const dna_env_view_t *env,
                            const nodus_rt_exec_ctx_t *ctx,
                            const uint8_t *oid_chain,
                            rtn_owners_t *own,
                            const nodus_rt_read_res_t *reads,
                            uint16_t n_reads,
                            uint8_t *res_out, size_t res_cap,
                            size_t *res_len_out) {
    /* HF-8: the same predicate the read plan used decides how many reads
     * the plan made — inputs + pool, + the delegator's NAMEOWN row under
     * the gate. A count that disagrees is this node's engine/plan
     * invariant broken: a FAULT, never a verdict. */
    int gate = rtn_sysfund_name_gate(env, ctx, generation, NULL);
    if (gate < 0) return gate;
    if (!reads ||
        n_reads != (uint16_t)(c->in_count + 1 + (gate ? 1 : 0)))
        return -2;
    if (gate) {
        /* the gated input ceiling, restated where the value moves (the
         * plan refused a 15-input gated leg before any read) */
        if (c->in_count > RTN_SYSFUND_DLG_MAX_IN) return -1;
        /* G1: the delegator must own a v2_names row. ABSENT is the
         * deterministic verdict (every node reads the same committed row,
         * earlier items of this block included); a PRESENT answer outside
         * the adapter's contract (3..36 name bytes, rtn_core_nameown_fetch)
         * is this node's adapter broken — a FAULT. */
        const nodus_rt_read_res_t *r_name = &reads[c->in_count + 1];
        if (!r_name->present) return -1;         /* nameless delegator   */
        if (r_name->value_len < (uint32_t)DNAC_NAME_MIN_LEN ||
            r_name->value_len > (uint32_t)DNAC_NAME_MAX_LEN)
            return -2;
    }

    /* ── the SIBLING SYSTEM leg decides the flow, from CALL BYTES ───── */
    const uint8_t *spc = env->buf + env->call_off[0];
    uint32_t       spl = env->leg[0].call_len;
    uint64_t lock = 0, release = 0;
    if (rtn_sys_call_flow(env->leg[0].runtime_op, spc, spl, generation,
                          &lock, &release) != 0)
        return -1;                       /* unparseable record leg       */

    /* ── generation 4: a kind-3 payer is the signed owner's vault ───── */
    if (rtn_gen_roles(generation)) {
        int prc = rtn_sysfund_payer_bound(env, ctx);
        if (prc != 0) return prc;        /* -1, or -3 (verdict-reading)  */
    }

    static const uint8_t native_token[64] = { 0 };

    /* ── inputs: exist, unlocked, OWNED (rtn_input_owned), NATIVE ───── */
    uint64_t native_in = 0;
    for (uint8_t i = 0; i < c->in_count; i++) {
        const nodus_rt_read_res_t *r = &reads[i];
        if (!r->present) return -1;      /* missing OR already spent     */
        if (r->value_len != RTN_UTXO_REC_LEN) return -2;   /* own adapter
                                          * out of contract: node fault  */
        const uint8_t *rec = r->value;
        uint64_t unlock = rtn_get64(rec + RTN_UTXO_UNLOCK_OFF);
        if (unlock >= ctx->global_height) return -1;   /* the legacy
                                          * unlock > tip gate, verbatim  */
        if (!rtn_input_owned(own, rec + RTN_UTXO_OWNER_OFF))
            return NODUS_RT_REFUSE_AUTHBIND;   /* wrong owner / < M signers
                                          * (reads the verdict, Z-04)    */
        /* HONEST LABEL (O11 R2): the funding owners are THIS leg's
         * verified signers (general multisig: or a satisfied multisig
         * address this leg carries — a multisig coin can fund a bond or
         * a delegation); the record identity is the SIBLING leg's.
         * Third-party funding (F funds X's bond/delegation) is therefore
         * expressible — as it already was on the legacy WITNESS surface
         * (multi-signer wire, inputs owned by ANY signer,
         * nodus_witness_verify.c CRITICAL-4 loop; only the CLIENT lane
         * pinned signer_count==1). X still signs the record leg and the
         * lock still binds to X's identity, so this widens who may PAY,
         * never who OWNS. Generation 4 narrows it for kind 3: a carried
         * descriptor must be the SYSTEM call's signed owner
         * (rtn_sysfund_payer_bound, above) — kind-1 third-party funding
         * stays. */
        if (memcmp(rec + RTN_UTXO_TOKEN_OFF, native_token, 64) != 0)
            return -1;                   /* native-only (rtn_sysfund_parse
                                          * carries the same label)      */
        if (dna_ck_add_u64(native_in,
                           rtn_get64(rec + RTN_UTXO_AMOUNT_OFF),
                           &native_in) != 0)
            return -1;
    }
    if (!rtn_owners_all_used(own))
        return NODUS_RT_REFUSE_AUTHBIND;   /* unused descriptor (F1.2;
                                          * reads the verdict, Z-04)     */

    /* ── fee floors (BOTH shipped, as a conjunction) ────────────────── */
    uint64_t fee = env->fee_amount;
    if (fee < DNAC_MIN_FEE_RAW || fee < NODUS_W_BASE_TX_FEE)
        return -1;

    /* ── conservation, checked u64 ──────────────────────────────────── */
    uint64_t change_out = 0;
    for (uint8_t o = 0; o < c->out_count; o++) {
        const uint8_t *rec = c->outs + (size_t)o * RTN_SPEND_OUT_LEN;
        if (dna_ck_add_u64(change_out, rtn_get64(rec + 128),
                           &change_out) != 0)
            return -1;
    }
    {
        /* Σnative_in == Σchange_out + fee + lock.
         *
         * `release` is DELIBERATELY ABSENT from this equation. A release
         * does not fund anything: it MOVES value out of the delegated
         * bucket into a brand-new UTXO, and BOTH sides of that move sit
         * outside the funding inputs — the SYSTEM leg decrements
         * validators.total_delegated by exactly the amount this leg
         * creates as the release UTXO. Netting it against the funding
         * inputs would count the released value twice in Σutxo and break
         * the CORE supply identity (v2_claims.c:787).
         *
         * Derivation, per op (matches the season design's supply map):
         *   STAKE/DELEGATE  Σutxo −(lock+fee), bucket +lock, pool +fee
         *   UNSTAKE         Σutxo −fee,                      pool +fee
         *   UNDELEGATE      Σutxo +(release−fee), delegated −release,
         *                                                    pool +fee
         * (tokenomics-v3 P2, P2-3: "pool" is supply_tracking.reward_pool;
         * before P2 every fee went to total_burned instead),
         * each of which is exactly this equation plus the SYSTEM leg's
         * bucket move. The legacy lane enforced the same thing implicitly:
         * apply_undelegate performs NO balance check of its own, the
         * generic update_utxo_set/route_tx_fee path balances
         * Σin == Σout + fee, and emit_synthetic_utxo's principal
         * (bft.c:1873-1877) is covered by the delegation-row decrement. */
        uint64_t rhs = 0;
        if (dna_ck_add_u64(change_out, fee, &rhs) != 0) return -1;
        if (dna_ck_add_u64(rhs, lock, &rhs) != 0) return -1;
        if (native_in != rhs) return -1; /* value mismatch / fee != the
                                          * committed declaration        */
    }

    /* ── the release UTXO (UNDELEGATE only) ─────────────────────────── */
    uint8_t rel_id[64];
    uint8_t rel_rec[RTN_SPEND_OUT_LEN];
    uint64_t rel_unlock = 0;
    memset(rel_id, 0, sizeof(rel_id));
    memset(rel_rec, 0, sizeof(rel_rec));
    if (release > 0) {
        /* THE RELEASE IS BORN LOCKED — the lock, the identity and the
         * record are derived by rtn_sysfund_release_coin (above), the ONE
         * derivation this exec and the read-only describer share. */
        int rrc = rtn_sysfund_release_coin(spc, spl, generation,
                                           ctx->global_height,
                                           ctx->intent_id, release, rel_id,
                                           rel_rec, &rel_unlock);
        if (rrc != 0) return rrc;
    }

    /* ── the CREATE run: change outputs AND the release UTXO ─────────
     * All of them are (DNA_EFFECT_CREATE, RTN_CORE_OP_UTXO) records, and
     * the effect codec orders records by (kind, op_id, key) STRICTLY
     * ascending (effect_wire.h "CANONICAL ORDER"). They are therefore
     * ONE key-sorted run, NOT "the change outputs, then the release":
     * the release id sorts wherever its bytes fall. The duplicate check
     * covers the release id too and returns a VERDICT — letting the
     * encoder catch it would surface an attacker-reachable collision as
     * a node fault (-2), which is the wrong class. */
    uint8_t        nul[RTN_SPEND_MAX_OUT + 1][64];
    const uint8_t *crec[RTN_SPEND_MAX_OUT + 1];
    uint8_t        cidx[RTN_SPEND_MAX_OUT + 1];
    uint8_t        order[RTN_SPEND_MAX_OUT + 1];
    uint8_t        nc = 0;
    for (uint8_t o = 0; o < c->out_count; o++) {
        const uint8_t *rec = c->outs + (size_t)o * RTN_SPEND_OUT_LEN;
        /* fp (128 hex) ‖ seed — generation 7: with the chain id (Z-22) */
        if (nodus_rt_core_wire_out_id(rec, rec + 200, oid_chain,
                                      nul[nc]) != 0)
            return -2;
        crec[nc] = rec;
        cidx[nc] = o;
        order[nc] = nc;
        nc++;
    }
    if (release > 0) {
        memcpy(nul[nc], rel_id, 64);
        crec[nc] = rel_rec;
        cidx[nc] = (uint8_t)RTN_SYSFUND_REL_INDEX;
        order[nc] = nc;
        nc++;
    }
    for (uint8_t a = 1; a < nc; a++) {               /* insertion sort   */
        uint8_t key = order[a];
        int b = a - 1;
        while (b >= 0 && memcmp(nul[order[b]], nul[key], 64) > 0) {
            order[b + 1] = order[b];
            b--;
        }
        order[b + 1] = key;
    }
    for (uint8_t a = 1; a < nc; a++)
        if (memcmp(nul[order[a - 1]], nul[order[a]], 64) == 0)
            return -1;                   /* duplicate output identity    */

    /* ── canonical typed-effect result ──────────────────────────────── */
    dna_effect_in_t effs[RTN_SPEND_MAX_OUT + 2 + RTN_SPEND_MAX_IN];
    uint8_t crv[RTN_SPEND_MAX_OUT + 1][RTN_UTXO_REC_LEN];
    uint8_t dvh[RTN_SPEND_MAX_IN][64];
    uint8_t supv[8];
    uint16_t ne = 0;
    memset(effs, 0, sizeof(effs));

    for (uint8_t a = 0; a < nc; a++) {               /* CREATEs (kind 1) */
        uint8_t s = order[a];
        /* the change outputs are unlocked; the release (crec == rel_rec,
         * set before the key sort, so the identity survives it) carries
         * the P2-10 lock computed above */
        rtn_utxo_create_eff(&effs[ne], crv[a], crec[s], cidx[s],
                            nul[s], ctx,
                            crec[s] == rel_rec ? rel_unlock : 0);
        ne++;
    }
    /* the ONE fee credit (kind 2): the FEE ONLY, to the reward pool
     * (tokenomics-v3 P2, P2-3). A locked bond is not moved here — it
     * moves into a validator/delegation bucket the supply equation
     * already counts. */
    {
        int rc = rtn_supply_add_eff(&effs[ne], supv, &reads[c->in_count],
                                    fee, RTN_SUPPLY_SEL_POOL);
        if (rc != 0) return rc;
        ne++;
    }
    for (uint8_t i = 0; i < c->in_count; i++) {      /* DELETEs (kind 3) */
        if (rtn_utxo_delete_eff(&effs[ne], dvh[i], &reads[i],
                                c->ins + (size_t)i * 64) != 0)
            return -2;
        ne++;
    }

    if (dna_effect_result_encode(effs, ne, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;                       /* unreachable for a leg this
                                          * function built: node fault   */
    return 0;
}

/* The EVM RELEASE UTXO's provenance constants (Nodus EVM): kind byte 0x02 =
 * "EVM release", output_index 101 — above every wire output index
 * (0 .. RTN_SPEND_MAX_OUT-1) of the same intent and distinct from the
 * UNDELEGATE release (0x01 / 100, which never shares an intent with an
 * EVM envelope: the shapes are disjoint), below the graduation band. */
#define RTN_EVMFUND_REL_KIND   ((uint8_t)0x02)
#define RTN_EVMFUND_REL_INDEX  ((uint32_t)101)
_Static_assert(RTN_EVMFUND_REL_INDEX >= RTN_SPEND_MAX_OUT &&
               RTN_EVMFUND_REL_INDEX != RTN_SYSFUND_REL_INDEX &&
               RTN_EVMFUND_REL_INDEX < NODUS_V2_EPGRAD_OUT_IDX,
               "the EVM release index collides with another output band");

/* The EVMFUND RELEASE coin — its identity and record. The ONE derivation,
 * called by rtn_evmfund_exec (which creates the row) and by the scan
 * describer (rtn_desc_core, which reports it) — the
 * rtn_sysfund_release_coin discipline, so the two can never disagree
 * about which coin a WITHDRAW / REDEEM released.
 * Identity = SHA3-512(intent ‖ 0x02 ‖ u32be(101)) — the SYSFUND
 * synthetic-UTXO shape; owner = `dest_fp` (128 hex), amount = `release`,
 * unlocked; the token window stays the native zeros the caller set and
 * the seed window is unused (explicit id).
 * @return 0 / -2 hash-backend fault. */
static int rtn_evmfund_release_coin(const uint8_t intent_id[64],
                                    const uint8_t dest_fp[64],
                                    uint64_t release,
                                    uint8_t rel_id[64],
                                    uint8_t rel_rec[RTN_SPEND_OUT_LEN]) {
    uint8_t pre[64 + 1 + 4];
    memcpy(pre, intent_id, 64);
    pre[64] = RTN_EVMFUND_REL_KIND;
    rtn_put32(pre + 65, RTN_EVMFUND_REL_INDEX);
    if (qgp_sha3_512(pre, sizeof(pre), rel_id) != 0) return -2;
    rtn_fp_hex(dest_fp, rel_rec);                     /* owner (128 hex) */
    rtn_put64(rel_rec + 128, release);                /* amount          */
    return 0;
}

/* The EVMFUND executor (Nodus EVM — the header block at rtn_evmfund_parse).
 * @return 0 / -1 verdict / -2 node fault. */
static int rtn_evmfund_exec(const rtn_evmfund_call_t *f,
                            const dna_env_view_t *env,
                            const nodus_rt_exec_ctx_t *ctx,
                            const uint8_t *oid_chain,
                            rtn_owners_t *own,
                            const nodus_rt_read_res_t *reads,
                            uint16_t n_reads,
                            uint8_t *res_out, size_t res_cap,
                            size_t *res_len_out) {
    const rtn_spend_call_t *c = &f->xfer;
    const int with_rsv = (f->role != NODUS_RT_EVMFUND_ROLE_FEE);
    if (!reads ||
        n_reads != (uint16_t)(c->in_count + 1 + (with_rsv ? 1 : 0)))
        return -2;
    const nodus_rt_read_res_t *r_pool = &reads[c->in_count];
    const nodus_rt_read_res_t *r_rsv = with_rsv ? &reads[c->in_count + 1]
                                                : NULL;

    /* ── the SIBLING EVM leg (leg 1) decides amount and recipient ───── */
    nodus_rt_evm_head_t hd;
    if (nodus_rt_evm_call_head(env->leg[1].runtime_op,
                               env->buf + env->call_off[1],
                               env->leg[1].call_len, &hd) != 0)
        return -1;                       /* the EVM leg refuses it too   */
    uint64_t lock = 0, release = 0;
    if (f->role == NODUS_RT_EVMFUND_ROLE_DEPOSIT) {
        if (hd.amount_raw == 0) return -1;
        lock = hd.amount_raw;
    } else if (f->role == NODUS_RT_EVMFUND_ROLE_RELEASE) {
        if (hd.amount_raw == 0 || !hd.dest_fp) return -1;
        release = hd.amount_raw;
    }

    static const uint8_t native_token[64] = { 0 };

    /* ── inputs: exist, unlocked, OWNED, NATIVE (the SYSFUND gates) ─── */
    uint64_t native_in = 0;
    for (uint8_t i = 0; i < c->in_count; i++) {
        const nodus_rt_read_res_t *r = &reads[i];
        if (!r->present) return -1;
        if (r->value_len != RTN_UTXO_REC_LEN) return -2;
        const uint8_t *rec = r->value;
        if (rtn_get64(rec + RTN_UTXO_UNLOCK_OFF) >= ctx->global_height)
            return -1;
        if (!rtn_input_owned(own, rec + RTN_UTXO_OWNER_OFF))
            return NODUS_RT_REFUSE_AUTHBIND;   /* reads the verdict (Z-04) */
        if (memcmp(rec + RTN_UTXO_TOKEN_OFF, native_token, 64) != 0)
            return -1;
        if (dna_ck_add_u64(native_in, rtn_get64(rec + RTN_UTXO_AMOUNT_OFF),
                           &native_in) != 0)
            return -1;
    }
    if (!rtn_owners_all_used(own))
        return NODUS_RT_REFUSE_AUTHBIND;   /* reads the verdict (Z-04)    */

    /* ── fee floors (BOTH shipped, as a conjunction) ────────────────── */
    uint64_t fee = env->fee_amount;
    if (fee < DNAC_MIN_FEE_RAW || fee < NODUS_W_BASE_TX_FEE) return -1;

    /* ── conservation: Σin == Σchange + fee + lock (release is NOT
     *    netted — it leaves the reserve, the SYSFUND release rule) ──── */
    {
        uint64_t rhs = 0;
        for (uint8_t o = 0; o < c->out_count; o++)
            if (dna_ck_add_u64(rhs, rtn_get64(c->outs +
                                   (size_t)o * RTN_SPEND_OUT_LEN + 128),
                               &rhs) != 0)
                return -1;
        if (dna_ck_add_u64(rhs, fee, &rhs) != 0) return -1;
        if (dna_ck_add_u64(rhs, lock, &rhs) != 0) return -1;
        if (native_in != rhs) return -1;
    }

    /* ── the reserve move (DEPOSIT +lock / RELEASE -release) ────────── */
    uint64_t rsv_old = 0, rsv_new = 0;
    if (with_rsv) {
        if (!r_rsv->present) return -2;  /* S17 wrote the row: absence is
                                          * this node's state            */
        if (r_rsv->value_len != 8) return -2;
        rsv_old = rtn_get64(r_rsv->value);
        if (f->role == NODUS_RT_EVMFUND_ROLE_DEPOSIT) {
            if (dna_ck_add_u64(rsv_old, lock, &rsv_new) != 0 ||
                rsv_new > (uint64_t)INT64_MAX)
                return -1;               /* the INTEGER column's bound   */
        } else {
            if (rsv_old < release) return -1;   /* more than is locked   */
            rsv_new = rsv_old - release;
        }
    }

    /* ── the release UTXO (RELEASE only): owner = dest_fp, amount =
     *    the sibling's amount_raw, unlocked; identity = SHA3-512(intent
     *    ‖ 0x02 ‖ u32be(101)) — the SYSFUND synthetic-UTXO shape ────── */
    uint8_t rel_id[64];
    uint8_t rel_rec[RTN_SPEND_OUT_LEN];
    memset(rel_id, 0, sizeof(rel_id));
    memset(rel_rec, 0, sizeof(rel_rec));
    if (release > 0) {
        int rrc = rtn_evmfund_release_coin(ctx->intent_id, hd.dest_fp,
                                           release, rel_id, rel_rec);
        if (rrc != 0) return rrc;
    }

    /* ── the CREATE run: change outputs and the release, one key-sorted
     *    run (the SYSFUND discipline) ──────────────────────────────── */
    uint8_t        nul[RTN_SPEND_MAX_OUT + 1][64];
    const uint8_t *crec[RTN_SPEND_MAX_OUT + 1];
    uint8_t        cidx[RTN_SPEND_MAX_OUT + 1];
    uint8_t        order[RTN_SPEND_MAX_OUT + 1];
    uint8_t        nc = 0;
    for (uint8_t o = 0; o < c->out_count; o++) {
        const uint8_t *rec = c->outs + (size_t)o * RTN_SPEND_OUT_LEN;
        if (nodus_rt_core_wire_out_id(rec, rec + 200, oid_chain,
                                      nul[nc]) != 0)
            return -2;
        crec[nc] = rec;
        cidx[nc] = o;
        order[nc] = nc;
        nc++;
    }
    if (release > 0) {
        memcpy(nul[nc], rel_id, 64);
        crec[nc] = rel_rec;
        cidx[nc] = (uint8_t)RTN_EVMFUND_REL_INDEX;
        order[nc] = nc;
        nc++;
    }
    for (uint8_t a = 1; a < nc; a++) {               /* insertion sort   */
        uint8_t key = order[a];
        int b = a - 1;
        while (b >= 0 && memcmp(nul[order[b]], nul[key], 64) > 0) {
            order[b + 1] = order[b];
            b--;
        }
        order[b + 1] = key;
    }
    for (uint8_t a = 1; a < nc; a++)
        if (memcmp(nul[order[a - 1]], nul[order[a]], 64) == 0)
            return -1;                   /* duplicate output identity    */

    /* ── canonical typed-effect result ──────────────────────────────── */
    static const uint8_t sel_rsv[1] = { RTN_SUPPLY_SEL_EVM_RESERVE };
    dna_effect_in_t effs[RTN_SPEND_MAX_OUT + 3 + RTN_SPEND_MAX_IN];
    uint8_t crv[RTN_SPEND_MAX_OUT + 1][RTN_UTXO_REC_LEN];
    uint8_t dvh[RTN_SPEND_MAX_IN][64];
    uint8_t supv[8], rsvv[8];
    uint16_t ne = 0;
    memset(effs, 0, sizeof(effs));

    for (uint8_t a = 0; a < nc; a++) {               /* CREATEs (kind 1) */
        uint8_t s = order[a];
        rtn_utxo_create_eff(&effs[ne], crv[a], crec[s], cidx[s], nul[s],
                            ctx, 0);
        ne++;
    }
    /* SETs (kind 2), op SUPPLY, selector 3 (the fee) then 4 (reserve) */
    {
        int rc = rtn_supply_add_eff(&effs[ne], supv, r_pool, fee,
                                    RTN_SUPPLY_SEL_POOL);
        if (rc != 0) return rc;
        ne++;
    }
    if (with_rsv) {
        rtn_put64(rsvv, rsv_new);
        dna_effect_in_t *e = &effs[ne++];
        e->hdr.op_id = RTN_CORE_OP_SUPPLY;
        e->hdr.effect_kind = DNA_EFFECT_SET;
        e->hdr.precond_tag = DNA_EFFECT_PRE_EXISTS_VERSION;
        e->hdr.expected_version = rsv_old;   /* bound to the observed row */
        e->hdr.key_len = 1;
        e->hdr.value_len = 8;
        e->key = sel_rsv;
        e->value = rsvv;
    }
    for (uint8_t i = 0; i < c->in_count; i++) {      /* DELETEs (kind 3) */
        if (rtn_utxo_delete_eff(&effs[ne], dvh[i], &reads[i],
                                c->ins + (size_t)i * 64) != 0)
            return -2;
        ne++;
    }
    if (dna_effect_result_encode(effs, ne, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

static int rtn_core_exec_impl(const nodus_domain_runtime_t *rt,
                              const dna_env_view_t *env, uint16_t leg_index,
                              const nodus_rt_exec_ctx_t *ctx,
                              const nodus_rt_read_res_t *reads,
                              uint16_t n_reads,
                              uint8_t *res_out, size_t res_cap,
                              size_t *res_len_out) {
    if (!env || !ctx || !ctx->intent_id || !res_out || !res_len_out)
        return -2;
    if (leg_index >= env->leg_count) return -2;

    /* HF-10 Z-22: from generation NODUS_RT_GEN_SLASH a wire output's id
     * commits the chain id (nodus_rt_core_wire_out_id); below it NULL keeps
     * the source derivation byte for byte. A generation-7 ctx without its
     * chain id is the engine's invariant broken on this node: a FAULT. */
    const uint8_t *oid_chain = NULL;
    if (rtn_gen_of(rt) >= NODUS_RT_GEN_SLASH) {
        if (!ctx->chain_id) return -2;
        oid_chain = ctx->chain_id;
    }

    /* HF-4 NAME_REGISTER: decided BEFORE the generic verdict check below,
     * because every owner-shape problem of a registration (no verdict,
     * kind 2, kind 3 before HF-8 or not one satisfied vault, several
     * kind-1 signers) is a REFUSAL (-1), never the fault (-2)
     * rtn_owners_init answers for a missing verdict. Generation 2 only
     * (`rt` — NULL or a synthetic runtime reads as not generation 2). */
    const uint8_t *name_owner = NULL;
    rtn_name_call_t nc;
    if (env->leg[leg_index].runtime_op == DNA_CORERULE_NAME_REGISTER) {
        if (!rt || rt->generation < NODUS_RT_GEN_2) return -1;
        {
            int orc = rtn_name_owner(env, leg_index, ctx, &name_owner);
            if (orc != 0) return orc;    /* -1, or -3 (verdict-reading) */
        }
        if (rtn_name_parse(env, leg_index, &nc) != 0) return -1;
    }

    /* The ENGINE-verified authorization verdict is the ONLY ownership
     * authority. A commitment without a verdict never reaches here —
     * the engine refuses to execute an unverified leg — and this hook
     * additionally fails closed on a missing/empty verdict — and on a
     * verdict whose multisig facts disagree with the leg's auth_kind
     * (rtn_owners_init) — a node FAULT (-2), propagated as-is. */
    rtn_owners_t own;
    {
        int orc = rtn_owners_init(env, leg_index, ctx, &own);
        if (orc != 0) return orc;
    }

    switch (env->leg[leg_index].runtime_op) {
    case DNA_CORERULE_SPEND: {
        rtn_spend_call_t c;
        if (rtn_spend_parse(env, leg_index, &c) != 0) return -1;
        return rtn_xfer_exec(&c, 0, env, ctx, oid_chain, &own, reads,
                             n_reads, res_out, res_cap, res_len_out);
    }
    case DNA_CORERULE_BURN: {
        rtn_spend_call_t c;
        uint64_t burn = 0;
        if (rtn_burn_parse(env, leg_index, &c, &burn) != 0) return -1;
        return rtn_xfer_exec(&c, burn, env, ctx, oid_chain, &own, reads,
                             n_reads, res_out, res_cap, res_len_out);
    }
    case DNA_CORERULE_TOKEN_CREATE: {
        rtn_tc_call_t t;
        if (rtn_tc_parse(env, leg_index, &t) != 0) return -1;
        return rtn_tc_exec(&t, env, ctx, oid_chain, &own, reads, n_reads,
                           res_out, res_cap, res_len_out);
    }
    case DNA_CORERULE_SYSFUND: {
        rtn_spend_call_t c;
        if (rtn_sysfund_shape(env, leg_index, rtn_gen_of(rt)) != 0)
            return -1;
        if (rtn_sysfund_parse(env, leg_index, &c) != 0) return -1;
        return rtn_sysfund_exec(&c, rtn_gen_of(rt), env, ctx, oid_chain,
                                &own, reads, n_reads, res_out, res_cap,
                                res_len_out);
    }
    case DNA_CORERULE_NAME_REGISTER:
        /* gen, owner and parse decided above (before the verdict check) */
        return rtn_name_exec(&nc, name_owner, env, ctx, oid_chain, &own,
                             reads, n_reads, res_out, res_cap,
                             res_len_out);
    case DNA_CORERULE_EVMFUND: {
        /* Nodus EVM: the EVM generation only; exactly [CORE EVMFUND] + [EVM
         * op] with the matching role (the pairing rule, both sides) */
        rtn_evmfund_call_t f;
        if (rtn_evmfund_shape(rt, env, leg_index) != 0) return -1;
        if (rtn_evmfund_parse(env, leg_index, &f) != 0) return -1;
        return rtn_evmfund_exec(&f, env, ctx, oid_chain, &own, reads,
                                n_reads, res_out, res_cap, res_len_out);
    }
    default:
        return -1;                       /* un-migrated op: fail closed  */
    }
}

/* HF-4 (contract: nodus_witness_rt_native.h) — the CheckTx synthetic
 * OWNER conflict key of a NAME_REGISTER leg: (CORE, NAMEOWN op, owner).
 * The op id stays this file's own; the dry run only copies it.
 * HF-8 (Kurultay #33, Fable r1 fix 2 / Astra r1 fix 1): the owner is
 * derived by rtn_name_owner_of — the SAME function the read plan and the
 * exec use — so a multisig registration's conflict key is its vault
 * address. It is called with kind3_ok = 1 and needs no flag of its own:
 * its one caller (nodus_witness_v2_apply.c, the CheckTx dry run's
 * synthetic-row branch) reaches it only AFTER nodus_rt_core_exec accepted
 * the leg, and that exec refuses a kind-3 registration (-1, a verdict)
 * while the HF-8 gate is 0 (rtn_name_owner). So a kind-3 leg arrives here
 * only when the gate admitted it, and an accepted leg's owner is always
 * derivable — the dry run's "underivable owner key" FAULT stays an engine
 * invariant, never something peer input can trigger. */
int nodus_rt_core_name_owner_key(const dna_env_view_t *env,
                                 uint16_t leg_index,
                                 const nodus_rt_auth_verdict_t *verdict,
                                 uint32_t *op_id_out,
                                 uint8_t key_out[64]) {
    if (!env || !verdict || !op_id_out || !key_out) return -1;
    if (leg_index >= env->leg_count) return -1;
    if (env->leg[leg_index].domain_id != DNA_DOMAIN_CORE ||
        env->leg[leg_index].runtime_op != DNA_CORERULE_NAME_REGISTER)
        return 1;
    const uint8_t *owner = NULL;
    if (rtn_name_owner_of(env, leg_index, verdict, /*kind3_ok=*/1,
                          &owner) != 0)
        return -1;
    *op_id_out = RTN_CORE_OP_NAMEOWN;
    memcpy(key_out, owner, 64);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * HF-10 Z-04 — a failed item pays its fee (plan docs/plans/approved/
 * 2026-12-04-hf10.md §8.3; P-7 and P-20 approved 2026-12-04; decision
 * docs/plans/decisions/2026-09-25-failed-tx-pays-fee.md).
 *
 * The CORE side of the rule: P_fee (the one predicate CheckTx and the
 * charge share) and the charge's canonical effect list. The ENGINE
 * (nodus_witness_v2_apply.c) owns the reads, the savepoint, the replay row
 * and the touched set; nothing here reads state — the rows arrive through
 * the caller's reader.
 * ════════════════════════════════════════════════════════════════════ */

/* The refund coin's identity: SHA3-512(intent_id ‖ 0x24 ‖ u32be(300)) —
 * the SYSFUND release derivation (rtn_sysfund_release_coin) with kind 0x24
 * and index 300 (plan §8.3, F-42; the scan of every kind byte and index in
 * use found neither). tx_hash = intent_id, output_index = 300. */
#define RTN_FEEREF_KIND   ((uint8_t)0x24)
#define RTN_FEEREF_INDEX  ((uint32_t)300)
_Static_assert(RTN_FEEREF_INDEX >= RTN_SPEND_MAX_OUT &&
               RTN_FEEREF_INDEX > DNA_V2_STORAGE_EXIT_OUT_IDX &&
               RTN_FEEREF_INDEX < NODUS_V2_SETTLE_OUT_IDX_BASE,
               "the Z-04 refund index must sit between the storage exit "
               "release (201) and the payday base (400)");

/* the transfer section of the leg's call: the first CORE leg that carries
 * inputs is the one P_fee reads. @return 1 inputs found (*c set), 0 the op
 * carries no inputs, -1 the call does not parse. */
static int rtn_leg_inputs(const dna_env_view_t *env, uint16_t leg,
                          rtn_spend_call_t *c) {
    switch (env->leg[leg].runtime_op) {
    case DNA_CORERULE_SPEND:
        return rtn_spend_parse(env, leg, c) == 0 ? 1 : -1;
    case DNA_CORERULE_BURN: {
        uint64_t burn = 0;
        return rtn_burn_parse(env, leg, c, &burn) == 0 ? 1 : -1;
    }
    case DNA_CORERULE_TOKEN_CREATE: {
        rtn_tc_call_t t;
        if (rtn_tc_parse(env, leg, &t) != 0) return -1;
        *c = t.xfer;
        return 1;
    }
    case DNA_CORERULE_NAME_REGISTER: {
        rtn_name_call_t nc;
        if (rtn_name_parse(env, leg, &nc) != 0) return -1;
        *c = nc.xfer;
        return 1;
    }
    case DNA_CORERULE_SYSFUND:
        return rtn_sysfund_parse(env, leg, c) == 0 ? 1 : -1;
    case DNA_CORERULE_EVMFUND: {
        rtn_evmfund_call_t f;
        if (rtn_evmfund_parse(env, leg, &f) != 0) return -1;
        *c = f.xfer;
        return 1;
    }
    default:
        return 0;
    }
}

/* Contract: nodus_witness_runtime.h. */
int nodus_rt_core_leg_input_keys(const dna_env_view_t *env, uint16_t leg,
                                 const uint8_t **ins, uint8_t *n) {
    rtn_spend_call_t c;
    if (!env || !ins || !n || leg >= env->leg_count) return -1;
    int ic = rtn_leg_inputs(env, leg, &c);
    if (ic != 1) return ic;
    *ins = c.ins;
    *n = c.in_count;
    return 1;
}

void nodus_rt_core_utxo_read_req(nodus_rt_read_req_t *req,
                                 const uint8_t nullifier[64]) {
    memset(req, 0, sizeof(*req));
    req->op_id = RTN_CORE_OP_UTXO;
    req->key_len = 64;
    memcpy(req->key, nullifier, 64);
}

void nodus_rt_core_pool_read_req(nodus_rt_read_req_t *req) {
    memset(req, 0, sizeof(*req));
    req->op_id = RTN_CORE_OP_SUPPLY;
    req->key_len = 1;
    req->key[0] = RTN_SUPPLY_SEL_POOL;
}

int nodus_rt_core_fee_coin(const dna_env_view_t *env,
                           const nodus_rt_auth_verdict_t *auths,
                           uint64_t global_height,
                           nodus_rt_utxo_read_fn rd, void *rd_ud,
                           nodus_rt_fee_coin_t *out) {
    static const uint8_t native_token[64] = { 0 };
    if (!env || !auths || !rd || !out) return -2;
    if (env->fee_amount == 0) return NODUS_RT_FEE_NONE;   /* pays nothing */
    const uint64_t fee = env->fee_amount;

    /* the envelope's first CORE leg that carries inputs */
    uint16_t leg = 0;
    rtn_spend_call_t c;
    int found = 0;
    for (uint16_t l = 0; l < env->leg_count && !found; l++) {
        if (env->leg[l].domain_id != DNA_DOMAIN_CORE) continue;
        int ic = rtn_leg_inputs(env, l, &c);
        if (ic < 0) return NODUS_RT_FEE_NO;   /* cannot name a fee coin   */
        if (ic == 1) { leg = l; found = 1; }
    }
    if (!found) return NODUS_RT_FEE_NO;

    /* the ownership facts of THAT leg's verdict (the rtn_input_owned
     * rules, F-37) */
    rtn_owners_t own;
    {
        nodus_rt_exec_ctx_t tmp;
        memset(&tmp, 0, sizeof(tmp));
        tmp.auth = &auths[leg];
        if (rtn_owners_init(env, leg, &tmp, &own) != 0) return -2;
    }

    /* inputs in list (ascending nullifier) order: every one up to and
     * including the first NATIVE input must be present — an absent one
     * before it means NO charge (R10(3), the literal rule; skipping it
     * could charge a later native input that is not the list's first) */
    /* one 8 KB read result, on the heap: this runs inside FinalizeBlock,
     * whose own read buffers are heap too */
    nodus_rt_read_res_t *r = calloc(1, sizeof(*r));
    if (!r) return -2;
    int ret = NODUS_RT_FEE_NO;            /* no native input at all       */
    for (uint8_t i = 0; i < c.in_count; i++) {
        const uint8_t *nul = c.ins + (size_t)i * 64;
        memset(r, 0, sizeof(*r));
        if (rd(rd_ud, nul, r) != 0) { ret = -2; break; }
        if (!r->present) { ret = NODUS_RT_FEE_NO; break; }
        if (r->value_len != RTN_UTXO_REC_LEN) { ret = -2; break; }
        if (memcmp(r->value + RTN_UTXO_TOKEN_OFF, native_token, 64) != 0)
            continue;                     /* a token input: not the fee
                                          * coin, never touched          */
        /* the first native input is THE fee coin */
        if (rtn_get64(r->value + RTN_UTXO_UNLOCK_OFF) >= global_height ||
            !rtn_input_owned(&own, r->value + RTN_UTXO_OWNER_OFF) ||
            rtn_get64(r->value + RTN_UTXO_AMOUNT_OFF) < fee) {
            ret = NODUS_RT_FEE_NO;        /* locked / not owned by the
                                          * leg's verdict / does not
                                          * cover the fee ALONE          */
            break;
        }
        memset(out, 0, sizeof(*out));
        out->leg = leg;
        memcpy(out->nullifier, nul, 64);
        memcpy(out->record, r->value, RTN_UTXO_REC_LEN);
        ret = NODUS_RT_FEE_HOLDS;
        break;
    }
    free(r);
    return ret;
}

int nodus_rt_core_fee_refund_id(const uint8_t intent_id[64],
                                uint8_t out[64]) {
    if (!intent_id || !out) return -1;
    uint8_t pre[64 + 1 + 4];
    memcpy(pre, intent_id, 64);
    pre[64] = RTN_FEEREF_KIND;
    rtn_put32(pre + 65, RTN_FEEREF_INDEX);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0 ? 0 : -2;
}

int nodus_rt_core_fee_charge_result(const nodus_rt_fee_coin_t *coin,
                                    uint64_t fee,
                                    const uint8_t intent_id[64],
                                    uint64_t global_height,
                                    uint64_t pool_value,
                                    uint8_t *res_out, size_t res_cap,
                                    size_t *res_len_out) {
    static const uint8_t native_token[64] = { 0 };
    if (!coin || !intent_id || !res_out || !res_len_out || fee == 0)
        return -2;
    const uint64_t amount = rtn_get64(coin->record + RTN_UTXO_AMOUNT_OFF);
    if (amount < fee) return -2;          /* P_fee established the cover  */
    const uint64_t remainder = amount - fee;

    dna_effect_in_t effs[3];
    uint8_t refund_id[64];
    uint8_t refund_rec[RTN_UTXO_REC_LEN];
    uint8_t supv[8];
    uint8_t dvh[64];
    uint16_t ne = 0;
    memset(effs, 0, sizeof(effs));

    /* CREATE (kind 1): the remainder, to the fee coin's owner */
    if (remainder > 0) {
        if (nodus_rt_core_fee_refund_id(intent_id, refund_id) != 0)
            return -2;
        if (nodus_rt_core_utxo_create_eff(&effs[ne], refund_rec, refund_id,
                                          (const char *)coin->record +
                                              RTN_UTXO_OWNER_OFF,
                                          remainder, native_token,
                                          intent_id, RTN_FEEREF_INDEX,
                                          global_height, 0) != 0)
            return -2;
        ne++;
    }
    /* SET (kind 2): the reward pool += fee, bound to the observed counter */
    {
        uint64_t new_pool = 0;
        static const uint8_t sel_pool[1] = { RTN_SUPPLY_SEL_POOL };
        if (dna_ck_add_u64(pool_value, fee, &new_pool) != 0) return -2;
        rtn_put64(supv, new_pool);
        effs[ne].hdr.op_id = RTN_CORE_OP_SUPPLY;
        effs[ne].hdr.effect_kind = DNA_EFFECT_SET;
        effs[ne].hdr.precond_tag = DNA_EFFECT_PRE_EXISTS_VERSION;
        effs[ne].hdr.expected_version = pool_value;
        effs[ne].hdr.key_len = 1;
        effs[ne].hdr.value_len = 8;
        effs[ne].key = sel_pool;
        effs[ne].value = supv;
        ne++;
    }
    /* DELETE (kind 3): the fee coin, bound to the exact record read */
    {
        /* the rtn_utxo_delete_eff shape, over the record P_fee read */
        if (dna_effect_value_hash(coin->record, RTN_UTXO_REC_LEN, dvh) != 0)
            return -2;
        effs[ne].hdr.op_id = RTN_CORE_OP_UTXDEL;
        effs[ne].hdr.effect_kind = DNA_EFFECT_DELETE;
        effs[ne].hdr.precond_tag = DNA_EFFECT_PRE_EXISTS_VHASH;
        memcpy(effs[ne].hdr.expected_vhash, dvh, 64);
        effs[ne].hdr.key_len = 64;
        effs[ne].hdr.value_len = 0;
        effs[ne].key = coin->nullifier;
        effs[ne].value = NULL;
        ne++;
    }
    if (dna_effect_result_encode(effs, ne, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* ── The compiled CORE storage adapter ──────────────────────────────── */

/* Build the canonical 284-byte record from one utxo_set row statement
 * positioned on a row (columns: owner, amount, token_id, tx_hash,
 * output_index, block_height, unlock_block). @return 0 / -1 malformed. */
static int rtn_core_row_record(sqlite3_stmt *st, uint8_t rec[RTN_UTXO_REC_LEN]) {
    const unsigned char *owner = sqlite3_column_text(st, 0);
    const uint8_t *token = sqlite3_column_blob(st, 2);
    const uint8_t *txh = sqlite3_column_blob(st, 3);
    if (!owner || strlen((const char *)owner) != 128) return -1;
    if (!token || sqlite3_column_bytes(st, 2) != 64) return -1;
    if (!txh || sqlite3_column_bytes(st, 3) != 64) return -1;
    /* a NEGATIVE stored integer is a malformed row: surfacing it as a
     * huge u64 would be a silent value (the "DB failure is never a
     * value" rule) — fail closed instead (R4 review) */
    sqlite3_int64 amount = sqlite3_column_int64(st, 1);
    sqlite3_int64 oidx   = sqlite3_column_int64(st, 4);
    sqlite3_int64 bh     = sqlite3_column_int64(st, 5);
    sqlite3_int64 unlock = sqlite3_column_int64(st, 6);
    if (amount < 0 || oidx < 0 || oidx > (sqlite3_int64)UINT32_MAX ||
        bh < 0 || unlock < 0)
        return -1;
    memcpy(rec + RTN_UTXO_OWNER_OFF, owner, 128);
    rtn_put64(rec + RTN_UTXO_AMOUNT_OFF, (uint64_t)amount);
    memcpy(rec + RTN_UTXO_TOKEN_OFF, token, 64);
    memcpy(rec + RTN_UTXO_TXH_OFF, txh, 64);
    rtn_put32(rec + RTN_UTXO_OIDX_OFF, (uint32_t)oidx);
    rtn_put64(rec + RTN_UTXO_BH_OFF, (uint64_t)bh);
    rtn_put64(rec + RTN_UTXO_UNLOCK_OFF, (uint64_t)unlock);
    return 0;
}

/* 0 = record built, 1 = absent, -1 = fault. */
static int rtn_core_utxo_fetch(nodus_witness_t *w, uint32_t dom,
                               const uint8_t *key, uint16_t key_len,
                               uint8_t rec[RTN_UTXO_REC_LEN]) {
    if (key_len != 64) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT owner, amount, token_id, tx_hash, output_index, "
            "block_height, unlock_block FROM utxo_set "
            "WHERE nullifier = ?1 AND domain_id = ?2", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    /* a failed bind leaves the parameter NULL, the step finds no row and
     * the fault would read as "absent" - never a value */
    if (sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, (sqlite3_int64)dom) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int rc = sqlite3_step(st);
    int out;
    if (rc == SQLITE_ROW)
        out = rtn_core_row_record(st, rec) == 0 ? 0 : -1;
    else
        out = rc == SQLITE_DONE ? 1 : -1;
    sqlite3_finalize(st);
    return out;
}

/* Build the canonical 188-byte registry record from one tokens row.
 * Fail-closed on every malformed shape (the rtn_core_row_record rule:
 * a corrupt row is never surfaced as a value). The `tokens` table is
 * CORE-LOCAL LEGACY STATE with no domain_id column — it is reachable
 * only through THIS adapter, which only the compiled DNA_CORE runtime
 * entry binds, so the domain scope is the binding itself.
 * 0 = record built, 1 = absent, -1 = fault. */
static int rtn_core_token_fetch(nodus_witness_t *w, const uint8_t *key,
                                uint16_t key_len,
                                uint8_t rec[RTN_TOKEN_REC_LEN]) {
    if (key_len != 64) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT name, symbol, decimals, supply, creator_fp, flags, "
            "block_height FROM tokens WHERE token_id = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE) {
        sqlite3_finalize(st);
        return 1;
    }
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return -1;
    }
    const unsigned char *name = sqlite3_column_text(st, 0);
    const unsigned char *sym  = sqlite3_column_text(st, 1);
    const unsigned char *cfp  = sqlite3_column_text(st, 4);
    size_t nl = name ? strlen((const char *)name) : 0;
    size_t sl = sym ? strlen((const char *)sym) : 0;
    sqlite3_int64 dec = sqlite3_column_int64(st, 2);
    sqlite3_int64 sup = sqlite3_column_int64(st, 3);
    sqlite3_int64 flg = sqlite3_column_int64(st, 5);
    sqlite3_int64 bh  = sqlite3_column_int64(st, 6);
    int out = -1;
    if (name && sym && cfp && strlen((const char *)cfp) == 128 &&
        nl >= 1 && nl <= RTN_TC_NAME_MAX &&
        sl >= 1 && sl <= RTN_TC_SYM_MAX &&
        dec >= 0 && dec <= 255 && flg >= 0 && flg <= 255 &&
        sup >= 0 && bh >= 0) {
        memset(rec, 0, RTN_TOKEN_REC_LEN);
        rtn_put64(rec + RTN_TOKEN_SUPPLY_OFF, (uint64_t)sup);
        rec[RTN_TOKEN_DEC_OFF] = (uint8_t)dec;
        rec[RTN_TOKEN_FLAGS_OFF] = (uint8_t)flg;
        rtn_put64(rec + RTN_TOKEN_BH_OFF, (uint64_t)bh);
        memcpy(rec + RTN_TOKEN_CFP_OFF, cfp, 128);
        rec[RTN_TOKEN_NLEN_OFF] = (uint8_t)nl;
        memcpy(rec + RTN_TOKEN_NAME_OFF, name, nl);
        rec[RTN_TOKEN_SLEN_OFF] = (uint8_t)sl;
        memcpy(rec + RTN_TOKEN_SYM_OFF, sym, sl);
        out = 0;
    }
    sqlite3_finalize(st);
    return out;
}

/* Validate one canonical 188-byte registry record on the MUTATE side:
 * exactly ONE encoding per row — lengths in range, zero padding
 * actually zero, canonical text, AND the numeric storage bounds
 * (supply/block_height fit the SQLite INTEGER column, decimals within
 * the client rule, flags 0 — no flag semantics shipped). The fetch
 * side (rtn_core_token_fetch) enforces the SHAPE bounds (lengths,
 * non-negative integers) but deliberately NOT the text canonicality —
 * legacy-lane rows never faced these write rules and must stay
 * readable (review round: the two validators are asymmetric BY
 * DESIGN, each honest about its own side). */
static int rtn_token_rec_ok(const uint8_t *v) {
    uint8_t nl = v[RTN_TOKEN_NLEN_OFF];
    uint8_t sl = v[RTN_TOKEN_SLEN_OFF];
    if (nl < 1 || nl > RTN_TC_NAME_MAX) return 0;
    if (sl < 1 || sl > RTN_TC_SYM_MAX) return 0;
    if (!rtn_tc_text_ok(v + RTN_TOKEN_NAME_OFF, nl) ||
        !rtn_tc_text_ok(v + RTN_TOKEN_SYM_OFF, sl))
        return 0;
    for (size_t i = RTN_TOKEN_NAME_OFF + nl;
         i < RTN_TOKEN_NAME_OFF + RTN_TC_NAME_MAX; i++)
        if (v[i] != 0) return 0;
    for (size_t i = RTN_TOKEN_SYM_OFF + sl; i < RTN_TOKEN_REC_LEN; i++)
        if (v[i] != 0) return 0;
    if (!rtn_hex_lower_ok(v + RTN_TOKEN_CFP_OFF, 128)) return 0;
    /* numeric storage bounds — a value above INT64_MAX would round-trip
     * negative through the INTEGER column and poison every later fetch
     * of the row (the parse-side gate is the first defense; this is the
     * mutate-side mirror the review round asked for) */
    if (rtn_get64(v + RTN_TOKEN_SUPPLY_OFF) > (uint64_t)INT64_MAX)
        return 0;
    if (rtn_get64(v + RTN_TOKEN_BH_OFF) > (uint64_t)INT64_MAX) return 0;
    if (v[RTN_TOKEN_DEC_OFF] > RTN_TC_DECIMALS_MAX) return 0;
    if (v[RTN_TOKEN_FLAGS_OFF] != 0) return 0;
    return 1;
}

/* One supply counter by selector (RTN_SUPPLY_SEL_BURNED ->
 * total_burned, RTN_SUPPLY_SEL_POOL -> reward_pool — tokenomics-v3 P2).
 * Any other selector is a fault: the op table admits exactly 1-byte
 * keys, and only these two name a counter this adapter owns.
 * 0 = value fetched, 1 = absent, -1 = fault. */
static int rtn_core_supply_fetch(nodus_witness_t *w, uint8_t sel,
                                 uint64_t *out) {
    const char *sql;
    if (sel == RTN_SUPPLY_SEL_BURNED)
        sql = "SELECT total_burned FROM supply_tracking WHERE id = 1";
    else if (sel == RTN_SUPPLY_SEL_POOL)
        sql = "SELECT reward_pool FROM supply_tracking WHERE id = 1";
    else if (sel == RTN_SUPPLY_SEL_EVM_RESERVE)   /* Nodus EVM, S17 */
        sql = "SELECT reserve_raw FROM v2_evm_reserve WHERE id = 1";
    else
        return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        sqlite3_int64 v = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
        if (v < 0) return -1;
        *out = (uint64_t)v;
        return 0;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 1 : -1;
}

/* HF-4 — one v2_names row by NAME (the 3..36-byte key, bound as a BLOB:
 * a key bound as TEXT would compare unequal to the stored BLOB, read
 * "absent", and the INSERT would then hit the primary key — a FAULT on
 * every node at once, design §2). The canonical 72-byte record is
 * owner[64] ‖ registered_height u64 BE. Shape-checked: a malformed row is
 * never surfaced as a value. 0 = record built, 1 = absent, -1 = fault. */
static int rtn_core_name_fetch(nodus_witness_t *w, const uint8_t *key,
                               uint16_t key_len,
                               uint8_t rec[RTN_NAME_REC_LEN]) {
    if (key_len < DNAC_NAME_MIN_LEN || key_len > DNAC_NAME_MAX_LEN)
        return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT owner, registered_height FROM v2_names WHERE name = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, key, key_len, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_DONE) {
        out = 1;
    } else if (rc == SQLITE_ROW) {
        const uint8_t *own = sqlite3_column_blob(st, 0);
        sqlite3_int64 h = sqlite3_column_int64(st, 1);
        if (own && sqlite3_column_bytes(st, 0) == 64 && h >= 1) {
            memcpy(rec, own, 64);
            rtn_put64(rec + 64, (uint64_t)h);
            out = 0;
        }
    }
    sqlite3_finalize(st);
    return out;
}

/* HF-4 — the READ-ONLY OWNER view: the name this 64-byte raw owner holds,
 * if any (owner is UNIQUE in v2_names). `name_out` holds up to
 * DNAC_NAME_MAX_LEN bytes. 0 = found, 1 = absent, -1 = fault. */
static int rtn_core_nameown_fetch(nodus_witness_t *w, const uint8_t *key,
                                  uint16_t key_len, uint8_t *name_out,
                                  uint32_t *name_len_out) {
    if (key_len != 64) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT name FROM v2_names WHERE owner = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_DONE) {
        out = 1;
    } else if (rc == SQLITE_ROW) {
        const uint8_t *nm = sqlite3_column_blob(st, 0);
        int nl = sqlite3_column_bytes(st, 0);
        if (nm && nl >= (int)DNAC_NAME_MIN_LEN &&
            nl <= (int)DNAC_NAME_MAX_LEN) {
            memcpy(name_out, nm, (size_t)nl);
            *name_len_out = (uint32_t)nl;
            out = 0;
        }
    }
    sqlite3_finalize(st);
    return out;
}

static nodus_adapter_status_t rtn_core_probe(
        const nodus_domain_adapter_t *ad, struct nodus_witness *wns,
        uint32_t dom, const nodus_adapter_op_t *op,
        const uint8_t *key, uint16_t key_len,
        nodus_adapter_row_facts_t *f) {
    (void)ad;
    nodus_witness_t *w = (nodus_witness_t *)wns;
    if (op->op_id == RTN_CORE_OP_UTXO || op->op_id == RTN_CORE_OP_UTXDEL) {
        uint8_t rec[RTN_UTXO_REC_LEN];
        int rc = rtn_core_utxo_fetch(w, dom, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = rtn_get64(rec + RTN_UTXO_AMOUNT_OFF);
            if (dna_effect_value_hash(rec, RTN_UTXO_REC_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_CORE_OP_SUPPLY) {
        if (key_len != 1) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        uint64_t v = 0;
        int rc = rtn_core_supply_fetch(w, key[0], &v);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            uint8_t vb[8];
            rtn_put64(vb, v);
            f->version = v;
            if (dna_effect_value_hash(vb, 8, f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_CORE_OP_TOKEN) {
        uint8_t rec[RTN_TOKEN_REC_LEN];
        int rc = rtn_core_token_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = rtn_get64(rec + RTN_TOKEN_SUPPLY_OFF);
            if (dna_effect_value_hash(rec, RTN_TOKEN_REC_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_CORE_OP_NAME) {
        uint8_t rec[RTN_NAME_REC_LEN];
        int rc = rtn_core_name_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = rtn_get64(rec + 64);    /* registered_height    */
            if (dna_effect_value_hash(rec, RTN_NAME_REC_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    /* RTN_CORE_OP_NAMEOWN is read-only (allowed_kinds 0): no effect can
     * name it, so a probe of it is an engine invariant broken here. */
    return NODUS_ADAPTER_ERR_STORAGE_FAULT;
}

static nodus_adapter_status_t rtn_core_read(
        const nodus_domain_adapter_t *ad, struct nodus_witness *wns,
        uint32_t dom, const nodus_adapter_op_t *op,
        const uint8_t *key, uint16_t key_len,
        int *present, uint8_t *value, uint32_t cap, uint32_t *vlen) {
    (void)ad;
    nodus_witness_t *w = (nodus_witness_t *)wns;
    *present = 0;
    *vlen = 0;
    if (op->op_id == RTN_CORE_OP_UTXO || op->op_id == RTN_CORE_OP_UTXDEL) {
        uint8_t rec[RTN_UTXO_REC_LEN];
        int rc = rtn_core_utxo_fetch(w, dom, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_UTXO_REC_LEN)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_UTXO_REC_LEN);
        *present = 1;
        *vlen = RTN_UTXO_REC_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_CORE_OP_SUPPLY) {
        if (key_len != 1) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        uint64_t v = 0;
        int rc = rtn_core_supply_fetch(w, key[0], &v);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;
        if (cap < 8) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        rtn_put64(value, v);
        *present = 1;
        *vlen = 8;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_CORE_OP_TOKEN) {
        uint8_t rec[RTN_TOKEN_REC_LEN];
        int rc = rtn_core_token_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_TOKEN_REC_LEN)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_TOKEN_REC_LEN);
        *present = 1;
        *vlen = RTN_TOKEN_REC_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_CORE_OP_NAME) {
        uint8_t rec[RTN_NAME_REC_LEN];
        int rc = rtn_core_name_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_NAME_REC_LEN) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_NAME_REC_LEN);
        *present = 1;
        *vlen = RTN_NAME_REC_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_CORE_OP_NAMEOWN) {
        uint8_t nm[DNAC_NAME_MAX_LEN];
        uint32_t nl = 0;
        int rc = rtn_core_nameown_fetch(w, key, key_len, nm, &nl);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* no name held     */
        if (cap < nl) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, nm, nl);
        *present = 1;
        *vlen = nl;
        return NODUS_ADAPTER_OK;
    }
    return NODUS_ADAPTER_ERR_STORAGE_FAULT;
}

static nodus_adapter_status_t rtn_core_mutate(
        const nodus_domain_adapter_t *ad, struct nodus_witness *wns,
        uint32_t dom, const nodus_adapter_op_t *op, uint8_t kind,
        const uint8_t *key, uint16_t key_len,
        const uint8_t *value, uint32_t value_len) {
    (void)ad;
    nodus_witness_t *w = (nodus_witness_t *)wns;
    sqlite3_stmt *st = NULL;
    if (op->op_id == RTN_CORE_OP_UTXO && kind == DNA_EFFECT_CREATE) {
        if (key_len != 64 || value_len != RTN_UTXO_REC_LEN || !value)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO utxo_set (nullifier, owner, amount, "
                "token_id, tx_hash, output_index, block_height, "
                "created_at, unlock_block, domain_id) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, (const char *)(value + RTN_UTXO_OWNER_OFF),
                          128, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 3,
            (sqlite3_int64)rtn_get64(value + RTN_UTXO_AMOUNT_OFF));
        sqlite3_bind_blob(st, 4, value + RTN_UTXO_TOKEN_OFF, 64,
                          SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 5, value + RTN_UTXO_TXH_OFF, 64,
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)(
            ((uint32_t)value[RTN_UTXO_OIDX_OFF] << 24) |
            ((uint32_t)value[RTN_UTXO_OIDX_OFF + 1] << 16) |
            ((uint32_t)value[RTN_UTXO_OIDX_OFF + 2] << 8) |
            (uint32_t)value[RTN_UTXO_OIDX_OFF + 3]));
        sqlite3_bind_int64(st, 7,
            (sqlite3_int64)rtn_get64(value + RTN_UTXO_BH_OFF));
        sqlite3_bind_int64(st, 8,
            (sqlite3_int64)rtn_get64(value + RTN_UTXO_UNLOCK_OFF));
        sqlite3_bind_int64(st, 9, (sqlite3_int64)dom);
    } else if (op->op_id == RTN_CORE_OP_UTXDEL &&
               kind == DNA_EFFECT_DELETE) {
        if (key_len != 64) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "DELETE FROM utxo_set WHERE nullifier = ?1 AND "
                "domain_id = ?2", -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)dom);
    } else if (op->op_id == RTN_CORE_OP_SUPPLY &&
               kind == DNA_EFFECT_SET) {
        if (key_len != 1 || value_len != 8 || !value)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        /* A value above INT64_MAX would round-trip NEGATIVE through the
         * INTEGER column and poison every later fetch — the token
         * record's storage-bound rule (rtn_token_rec_ok). Every counter
         * is bounded by the chain's total supply, so this is
         * unreachable by an honest chain: a fault, never a verdict. */
        if (rtn_get64(value) > (uint64_t)INT64_MAX)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        const char *sql;
        if (key[0] == RTN_SUPPLY_SEL_BURNED) {
            /* absolute new counter; current_supply kept coherent by the
             * same derivation the legacy burn maintains (genesis +
             * minted − burned); last_tx_hash is audit-only and stays
             * unchanged */
            sql = "UPDATE supply_tracking SET total_burned = ?1, "
                  "current_supply = genesis_supply + total_minted - ?1, "
                  "last_sequence = last_sequence + 1 WHERE id = 1";
        } else if (key[0] == RTN_SUPPLY_SEL_POOL) {
            /* tokenomics-v3 P2 (P2-3): the reward pool, absolute. A fee
             * credited to the pool is NOT destroyed, so current_supply
             * (genesis + minted − burned) does not move. */
            sql = "UPDATE supply_tracking SET reward_pool = ?1, "
                  "last_sequence = last_sequence + 1 WHERE id = 1";
        } else if (key[0] == RTN_SUPPLY_SEL_EVM_RESERVE) {
            /* Nodus EVM: the CORE EVM reserve, absolute. A lock moves value
             * utxo -> reserve and a release back; neither destroys
             * anything, so current_supply does not move. */
            sql = "UPDATE v2_evm_reserve SET reserve_raw = ?1 WHERE id = 1";
        } else {
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_int64(st, 1, (sqlite3_int64)rtn_get64(value));
    } else if (op->op_id == RTN_CORE_OP_TOKEN &&
               kind == DNA_EFFECT_CREATE) {
        if (key_len != 64 || value_len != RTN_TOKEN_REC_LEN || !value ||
            !rtn_token_rec_ok(value))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        /* STRICT insert — never the legacy INSERT OR IGNORE
         * (nodus_witness_db.c:1503): the ABSENT precondition already
         * ruled inside this transaction, so a conflicting row here is a
         * broken invariant on THIS node, never a silent drop.
         * timestamp is written 0: deterministic lane, audit-only column
         * EXCLUDED from the token merkle leaf
         * (nodus_witness_roots_v2.c:36-37). */
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO tokens (token_id, name, symbol, decimals, "
                "supply, creator_fp, flags, block_height, timestamp) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2,
                          (const char *)(value + RTN_TOKEN_NAME_OFF),
                          (int)value[RTN_TOKEN_NLEN_OFF],
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3,
                          (const char *)(value + RTN_TOKEN_SYM_OFF),
                          (int)value[RTN_TOKEN_SLEN_OFF],
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)value[RTN_TOKEN_DEC_OFF]);
        sqlite3_bind_int64(st, 5,
            (sqlite3_int64)rtn_get64(value + RTN_TOKEN_SUPPLY_OFF));
        sqlite3_bind_text(st, 6,
                          (const char *)(value + RTN_TOKEN_CFP_OFF), 128,
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 7,
                           (sqlite3_int64)value[RTN_TOKEN_FLAGS_OFF]);
        sqlite3_bind_int64(st, 8,
            (sqlite3_int64)rtn_get64(value + RTN_TOKEN_BH_OFF));
    } else if (op->op_id == RTN_CORE_OP_NAME &&
               kind == DNA_EFFECT_CREATE) {
        /* HF-4: the ONE name write. The key passes the consensus byte
         * rule again and the height fits the INTEGER column (>= 1 — the
         * table's CHECK); every key is bound as a BLOB. STRICT insert:
         * the PRE_ABSENT precondition already ruled for NAME, and exec
         * refused a present OWNER — a UNIQUE conflict here is a broken
         * invariant on THIS node (a fault), never a silent drop. */
        if (value_len != RTN_NAME_REC_LEN || !value ||
            !dnac_name_bytes_ok(key, key_len))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        uint64_t rh = rtn_get64(value + 64);
        if (rh < 1 || rh > (uint64_t)INT64_MAX)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_names (name, owner, registered_height) "
                "VALUES (?1, ?2, ?3)", -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_blob(st, 1, key, key_len, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, value, 64, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)rh);
    } else {
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    }
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    if (sqlite3_changes(w->db) != 1)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    return NODUS_ADAPTER_OK;
}

static const nodus_adapter_op_t RTN_CORE_OPS[6] = {
    { RTN_CORE_OP_UTXO,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE),
      NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT),
      64, 64, RTN_UTXO_REC_LEN, RTN_UTXO_REC_LEN },
    { RTN_CORE_OP_UTXDEL,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_DELETE),
      (uint8_t)(NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS) |
                NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS_VERSION) |
                NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS_VHASH)),
      64, 64, 0, 0 },
    { RTN_CORE_OP_SUPPLY,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_SET),
      (uint8_t)(NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS) |
                NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS_VERSION)),
      1, 1, 8, 8 },
    /* burn season — the TOKEN_CREATE registry row (tokens table) */
    { RTN_CORE_OP_TOKEN,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE),
      NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT),
      64, 64, RTN_TOKEN_REC_LEN, RTN_TOKEN_REC_LEN },
    /* HF-4 — the v2_names row by name (NAME_REGISTER's one write) */
    { RTN_CORE_OP_NAME,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE),
      NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT),
      DNAC_NAME_MIN_LEN, DNAC_NAME_MAX_LEN,
      RTN_NAME_REC_LEN, RTN_NAME_REC_LEN },
    /* HF-4 — READ-ONLY view by owner (the DELEGCNT shape): no kind, no
     * precondition; the answer is the held name (3..36 bytes) */
    { RTN_CORE_OP_NAMEOWN, 0, 0, 64, 64, 0, DNAC_NAME_MAX_LEN }
};

const nodus_domain_adapter_t NODUS_RT_CORE_ADAPTER = {
    .adapter_version = NODUS_DOMAIN_ADAPTER_V1,
    .ops = RTN_CORE_OPS,
    .n_ops = 6,
    .probe = rtn_core_probe,
    .mutate = rtn_core_mutate,
    .read = rtn_core_read
};

/* ══════════════════════════════════════════════════════════════════════
 * SYSTEM — DNA_SYSRULE_STAKE (O11) / DNA_SYSRULE_CHAIN_CONFIG
 * ════════════════════════════════════════════════════════════════════ */

#define RTN_SYS_OP_CC        1u  /* CREATE: chain_config_history row     */
/* op id 2 (the mediated committee witness-id read) is RETIRED with the
 * capacity season: committee membership and signatures verify at the
 * AUTHORIZATION boundary against the engine-resolved snapshot
 * (auth_kind 2), so the exec phase no longer reads the committee at
 * all. The id is not reused. */
/* op id 3 (READ-ONLY: the latest nonzero chain-config value, the
 * INFLATION_START monotonicity input) is RETIRED by tokenomics-v3 P2
 * (P2-4) together with parameter id 3 — its only read plan was that
 * rule. The id is not reused. */
/* O11 — the stake-lifecycle rows. Ids are APPENDED strictly ascending;
 * 1 and 3 are frozen (an op id is part of every committed effect). */
#define RTN_SYS_OP_VAL       4u  /* CREATE|SET + read: validators row    */
#define RTN_SYS_OP_DELEG     5u  /* CREATE|SET|DELETE + read: delegation */
#define RTN_SYS_OP_DELEGCNT  6u  /* READ-ONLY: delegations by validator  */
#define RTN_SYS_OP_STATS     7u  /* SET + read: validator_stats counter  */
/* Storage reward v1 (package B1) — the storage registry, appended. */
#define RTN_SYS_OP_STOR      8u  /* CREATE|SET + read: v2_storage_nodes  */
#define RTN_SYS_OP_STORCNT   9u  /* READ-ONLY: live (ACTIVE + EXITING)
                                  * row count, the cap admission input   */
/* Archive reward (storage reward v1 rev 4, package B2a) — the
 * STORAGE_REPORT reads and its row, appended. */
#define RTN_SYS_OP_STSET    10u  /* READ-ONLY: frozen storage_set(H)
                                  * header — S(H) ‖ count u32 BE         */
#define RTN_SYS_OP_SNAPSEAT 11u  /* READ-ONLY: snapshot(H) seat pubkey
                                  * (rev 2.2 §4 "new mediated SYSTEM
                                  * read: validator snapshot by
                                  * epoch_start")                        */
#define RTN_SYS_OP_STREP    12u  /* CREATE + read: v2_storage_reports    */
/* HF-6 sub-slice 3c — the generation-4 validator-record rows, appended
 * after the last used id (12). Ops 4/5/6 keep their pubkey-keyed meaning
 * for generations 1-3 and are never named by a generation-4 hook; under
 * generation 4 the rows are keyed by validator_id / (delegator_fp,
 * validator_id) (design rev 6 §1.1, §6.3, §6.4; plan §2 "3c"), so they get
 * NEW ids — an op id is part of every committed effect, and one id must
 * never mean two row encodings. */
#define RTN_SYS_OP_VAL2     13u  /* SET + read: validators ⋈
                                  * v2_validator_roles, by validator_id   */
#define RTN_SYS_OP_DELEG2   14u  /* CREATE|SET|DELETE + read: delegation,
                                  * by (delegator_fp, validator_id)       */
#define RTN_SYS_OP_DELEGCNT2 15u /* READ-ONLY: delegations by validator_id */
/* HF-6 sub-slice 3e (decision D3, Kurultay #16 summary, operator "a"): the
 * HF-8 name rule of a generation-4 DELEGATE is judged on the SYSTEM leg,
 * where the validator row (and so owner_fp) is read. Its name read is a
 * READ-ONLY view of the v2_names row by owner — the SAME row, through the
 * SAME fetch (rtn_core_nameown_fetch), the CORE NAMEOWN (op 6) serves.
 * ⚠ LABELED SCOPE CHANGE: v2_names is CORE state (written only by the
 * CORE NAME_REGISTER, committed in the CORE name root); until 3e only the
 * CORE adapter bound it. This op makes it the first table bound by TWO
 * compiled adapters — READ-ONLY on the SYSTEM side (allowed_kinds 0: no
 * SYSTEM effect can ever name it, the adapter selfcheck's read-only
 * rule). The read is a pure function of committed state at the item (the
 * engine's same-block observation rule: earlier items of the block
 * included), so every node answers it alike. Appended after the last
 * used id (15); ids 1 and 3 stay frozen. */
#define RTN_SYS_OP_NAMEOWN2  16u /* READ-ONLY: v2_names row by owner fp  */
/* HF-6 slice 4 (design rev 6 §4 "Tekillik"): the consensus-key
 * reservation — the ONE table whose unique key column makes "a consensus
 * key appears at most once" a primary-key fact (v2_consensus_keys,
 * nodus_witness_validator.h). STAKE reads it through this MEDIATED read
 * ("Exec'te DB yok") and CREATEs its row behind an ABSENT precondition.
 * Nothing ever releases a row: the index is PERMANENT and append-only — a
 * consensus key that ever appeared in a validators row (any status,
 * UNSTAKED included) can never be STAKEd again (khan decision,
 * docs/plans/decisions/2026-10-13-kurultay-18-summary.md items 1 and 4).
 * Key = SHA3-512(consensus pubkey), UNTAGGED (64); value =
 * validator_id[64] ‖ role u8 (65), role always 1.
 * Appended after the last used id (16); ids 1 and 3 stay frozen. */
#define RTN_SYS_OP_KEYRES    17u /* CREATE + read: v2_consensus_keys row */
/* HF-11 (plan docs/plans/approved/2026-12-09-hf11.md §2.5 steps 1, 2, 6) —
 * the governance rows, appended after the last used id (17). Named only by
 * the generation-8 GOV_PROPOSE / GOV_VOTE hooks; an op id is part of every
 * committed effect and never changes meaning.
 *   GOVPROP  CREATE + read: v2_gov_proposals row, key = param_id u32 BE ‖
 *            effective u64 BE (the CHAIN_CONFIG history key encoding,
 *            RTN_CC_KEY_LEN), value RTN_GOVPROP_VAL_LEN. CREATE / ABSENT
 *            only: the tally phase moves a row's status by direct SQL (the
 *            storage-report pruning precedent), never by an effect;
 *   GOVVOTE  CREATE + read: v2_gov_votes row, key = proposal key ‖ voter
 *            fingerprint[64] (RTN_GOVVOTE_KEY_LEN), value option u8 ‖
 *            vote height u64 BE;
 *   GOVOPEN  READ-ONLY: the number of OPEN proposals of one proposer, key =
 *            the proposer fingerprint[64] (the Q-16 cap input);
 *   CCIDCNT  READ-ONLY: the number of committed chain_config_history rows
 *            of one parameter id, key = param_id u32 BE (the single-use
 *            input of an id the generation in force does not define). */
#define RTN_SYS_OP_GOVPROP   18u /* CREATE + read: v2_gov_proposals row  */
#define RTN_SYS_OP_GOVVOTE   19u /* CREATE + read: v2_gov_votes row      */
#define RTN_SYS_OP_GOVOPEN   20u /* READ-ONLY: open proposals of one proposer */
#define RTN_SYS_OP_CCIDCNT   21u /* READ-ONLY: history rows of one param id   */

/* HF-11 byte layouts. Every field reuses an encoding this file already
 * has: 8-byte big-endian integers (rtn_put64 / rtn_get64), 32-bit big-endian
 * ids (rtn_put32), 64-byte SHA3-512 fingerprints, the CHAIN_CONFIG history
 * key (RTN_CC_KEY_LEN: param_id u32 BE ‖ effective u64 BE) and the
 * STORAGE_REPORT seat key (RTN_STREP_KEY_LEN: u64 BE ‖ u32 BE).
 *
 * GOV_PROPOSE call (exact 45 bytes) = the CHAIN_CONFIG call v2 (41 bytes:
 *   param_id u8 ‖ new_value u64 ‖ effective u64 ‖ nonce u64 ‖ signed_at u64
 *   ‖ valid_before u64) ‖ seat u32 BE.
 * GOV_VOTE call (exact 17 bytes) = param_id u32 BE ‖ effective u64 BE (the
 *   proposal key) ‖ option u8 ‖ seat u32 BE.
 * `seat` is the signer's index in the governing snapshot, read through the
 * STORAGE_REPORT seat read (SNAPSEAT); the single MULTI_V1 signer must be
 * that seat's consensus key.
 *
 * GOVPROP row value (exact 153 bytes): new_value u64 [0..7] ‖
 *   proposal_height u64 [8..15] ‖ nonce u64 [16..23] ‖ proposer fingerprint
 *   [24..87] ‖ intent id [88..151] ‖ status u8 [152].
 * GOVVOTE row key (76) = proposal key ‖ voter fingerprint[64]; value (9) =
 *   option u8 ‖ vote height u64 BE. */
#define RTN_GOVPROP_CALL_LEN  (RTN_CC_CALL_LEN + 4u)
#define RTN_GOVVOTE_CALL_LEN  17u
#define RTN_GOVPROP_KEY_LEN   12u
#define RTN_GOVPROP_VAL_LEN   153u
#define RTN_GOVPROP_HEIGHT_OFF 8u
#define RTN_GOVPROP_NONCE_OFF  16u
#define RTN_GOVPROP_PROPOSER_OFF 24u
#define RTN_GOVPROP_INTENT_OFF 88u
#define RTN_GOVPROP_STATUS_OFF 152u
#define RTN_GOVVOTE_KEY_LEN   76u
#define RTN_GOVVOTE_VAL_LEN   9u
#define RTN_GOVOPEN_KEY_LEN   64u
#define RTN_CCIDCNT_KEY_LEN   4u

/* The canonical validator record (exact 5381 bytes — RTN_VAL_REC_LEN,
 * pinned by the static assert below; O11 shipped it at 5397, see the
 * tokenomics-v3 P1 note further down). It is
 * EXACTLY the sixteen columns the validator merkle leaf hashes, in leaf
 * order (nodus_witness_merkle.c:880-896 / load_validator_leaves), so the
 * mediated read serves precisely what the state root commits and nothing
 * else. The `pubkey_hash` PK is the effect KEY, not part of the value
 * (it is a pure function of the pubkey — rtn_tag_key).
 *   [0..2591]     pubkey                       DNAC_PUBKEY_SIZE
 *   [2592..2599]  self_stake                   u64 BE
 *   [2600..2607]  total_delegated              u64 BE
 *   [2608..2615]  external_delegated           u64 BE
 *   [2616..2617]  commission_bps               u16 BE
 *   [2618..2619]  pending_commission_bps       u16 BE
 *   [2620..2627]  pending_effective_block      u64 BE
 *   [2628]        status                       u8
 *   [2629..2636]  active_since_block           u64 BE
 *   [2637..2644]  unstake_commit_block         u64 BE
 *   [2645..2772]  unstake_destination_fp       128 B, the ZERO-PADDED
 *                 window the leaf hashes (merkle.c:975-1036) — NOT a C
 *                 string; a legacy row shorter than 128 chars pads with
 *                 zeros exactly as the leaf loader does
 *   [2773..5364]  unstake_destination_pubkey   DNAC_PUBKEY_SIZE
 *   [5365..5372]  last_validator_update_block  u64 BE
 *   [5373..5380]  consecutive_missed_epochs    u64 BE
 *
 * tokenomics-v3 P1 (Q2, clean path): the two trailing per-block
 * attendance counters that used to occupy [5381..5396]
 * (`last_signed_block`, `signed_blocks_this_epoch`) are REMOVED — the
 * canonical record is now 5381 bytes, not 5397. Attendance lives
 * out-of-root in `v2_attendance` (nodus_witness_v2_epoch.c) and never
 * enters this typed effect value.
 *
 * ⚠ SPEC NOTE (historical): the O11 design doc §4.4 stated the pre-P1
 * total as 5417, when the shipped layout summed to 5397 — 2×2592 + 128 +
 * 10×u64 + 2×u16 + 1×u8. The LAYOUT was always authoritative; this note
 * is kept so a reader hunting for "5417" or "5397" in old text finds the
 * explanation instead of a silent renumbering. */
#define RTN_VAL_PK_OFF        0u
#define RTN_VAL_SELF_OFF      ((uint32_t)DNAC_PUBKEY_SIZE)
#define RTN_VAL_TOTDEL_OFF    (RTN_VAL_SELF_OFF + 8u)
#define RTN_VAL_EXTDEL_OFF    (RTN_VAL_TOTDEL_OFF + 8u)
#define RTN_VAL_COMM_OFF      (RTN_VAL_EXTDEL_OFF + 8u)
#define RTN_VAL_PCOMM_OFF     (RTN_VAL_COMM_OFF + 2u)
#define RTN_VAL_PEFF_OFF      (RTN_VAL_PCOMM_OFF + 2u)
#define RTN_VAL_STATUS_OFF    (RTN_VAL_PEFF_OFF + 8u)
#define RTN_VAL_SINCE_OFF     (RTN_VAL_STATUS_OFF + 1u)
#define RTN_VAL_UCOMMIT_OFF   (RTN_VAL_SINCE_OFF + 8u)
#define RTN_VAL_DFP_OFF       (RTN_VAL_UCOMMIT_OFF + 8u)
#define RTN_VAL_DFP_LEN       128u
#define RTN_VAL_DPK_OFF       (RTN_VAL_DFP_OFF + RTN_VAL_DFP_LEN)
#define RTN_VAL_LASTUPD_OFF   (RTN_VAL_DPK_OFF + (uint32_t)DNAC_PUBKEY_SIZE)
#define RTN_VAL_MISSED_OFF    (RTN_VAL_LASTUPD_OFF + 8u)
#define RTN_VAL_REC_LEN       (RTN_VAL_MISSED_OFF + 8u)
_Static_assert(RTN_VAL_REC_LEN == 5381u,
               "validator record layout drifted — re-derive from the "
               "merkle leaf column list");
_Static_assert(RTN_VAL_REC_LEN <= (uint32_t)DNA_EFFECT_MAX_VALUE_LEN,
               "validator record no longer fits one typed effect value");
#define RTN_VAL_KEY_LEN       64u   /* the validator-tree leaf key       */

/* The canonical delegation record (exact 5200 bytes — O11): exactly the
 * four columns the delegation merkle leaf hashes, in leaf order
 * (nodus_witness_merkle.c:1116-1119). The composite key is the PK pair,
 * not part of the value.
 *   [0..2591]     delegator_pubkey   DNAC_PUBKEY_SIZE
 *   [2592..5183]  validator_pubkey   DNAC_PUBKEY_SIZE
 *   [5184..5191]  amount             u64 BE
 *   [5192..5199]  delegated_at_block u64 BE */
#define RTN_DEL_DPK_OFF       0u
#define RTN_DEL_VPK_OFF       ((uint32_t)DNAC_PUBKEY_SIZE)
#define RTN_DEL_AMT_OFF       (2u * (uint32_t)DNAC_PUBKEY_SIZE)
#define RTN_DEL_AT_OFF        (RTN_DEL_AMT_OFF + 8u)
#define RTN_DEL_REC_LEN       (RTN_DEL_AT_OFF + 8u)
_Static_assert(RTN_DEL_REC_LEN == 5200u, "delegation record drifted");
_Static_assert(RTN_DEL_REC_LEN <= (uint32_t)DNA_EFFECT_MAX_VALUE_LEN,
               "delegation record no longer fits one typed effect value");
/** delegator_hash[64] ‖ validator_hash[64] — the delegations PK, in the
 *  same order the shipped table declares it (nodus_witness_delegation.c
 *  delegation_row_hash on each side). Exactly DNA_EFFECT_MAX_KEY_LEN. */
#define RTN_DEL_KEY_LEN       128u
_Static_assert(RTN_DEL_KEY_LEN <= (uint32_t)DNA_EFFECT_MAX_KEY_LEN,
               "delegation key no longer fits the effect codec");

/* HF-6 sub-slice 3c — the generation-4 validator record (op 13, exact
 * 5389 bytes): the design §6.3 validator leaf v2 WITHOUT its 0x02 tree
 * tag, in leaf order — so the mediated read serves exactly the columns the
 * generation-4 validator leaf commits (the v1 discipline above). The KEY is
 * validator_id (64), and the record repeats it at [0..63]: rtn_val2_rec_ok
 * binds the two. `unstake_destination_*` are NOT in it (they leave the
 * leaf, §6.3; decision D4: left untouched) — a SET therefore never writes
 * them.
 *   [0..63]       validator_id                   64
 *   [64..127]     owner_fp                       64 (immutable — K3)
 *   [128..2719]   consensus_pubkey               DNAC_PUBKEY_SIZE
 *                                                (= validators.pubkey)
 *   [2720..5311]  pending_consensus_pubkey       DNAC_PUBKEY_SIZE
 *   [5312..5319]  consensus_key_effective_epoch  u64 BE
 *   [5320..5327]  self_stake                     u64 BE
 *   [5328..5335]  total_delegated                u64 BE
 *   [5336..5343]  external_delegated             u64 BE
 *   [5344..5345]  commission_bps                 u16 BE
 *   [5346..5347]  pending_commission_bps         u16 BE
 *   [5348..5355]  pending_effective_block        u64 BE
 *   [5356]        status                         u8
 *   [5357..5364]  active_since_block             u64 BE
 *   [5365..5372]  unstake_commit_block           u64 BE
 *   [5373..5380]  last_validator_update_block    u64 BE
 *   [5381..5388]  consecutive_missed_epochs      u64 BE
 * The two pending fields are ALWAYS zero — 2592 × 0x00 AND epoch 0 (the
 * §6.3 bytes are kept; HF-6 has no key rotation, khan decision
 * 2026-10-13-kurultay-18-summary.md item 4): rtn_val2_rec_ok refuses any
 * other value. */
#define RTN_VAL2_ID_OFF       0u
#define RTN_VAL2_OWNER_OFF    64u
#define RTN_VAL2_CPK_OFF      128u
#define RTN_VAL2_PPK_OFF      (RTN_VAL2_CPK_OFF + (uint32_t)DNAC_PUBKEY_SIZE)
#define RTN_VAL2_KEFF_OFF     (RTN_VAL2_PPK_OFF + (uint32_t)DNAC_PUBKEY_SIZE)
#define RTN_VAL2_SELF_OFF     (RTN_VAL2_KEFF_OFF + 8u)
#define RTN_VAL2_TOTDEL_OFF   (RTN_VAL2_SELF_OFF + 8u)
#define RTN_VAL2_EXTDEL_OFF   (RTN_VAL2_TOTDEL_OFF + 8u)
#define RTN_VAL2_COMM_OFF     (RTN_VAL2_EXTDEL_OFF + 8u)
#define RTN_VAL2_PCOMM_OFF    (RTN_VAL2_COMM_OFF + 2u)
#define RTN_VAL2_PEFF_OFF     (RTN_VAL2_PCOMM_OFF + 2u)
#define RTN_VAL2_STATUS_OFF   (RTN_VAL2_PEFF_OFF + 8u)
#define RTN_VAL2_SINCE_OFF    (RTN_VAL2_STATUS_OFF + 1u)
#define RTN_VAL2_UCOMMIT_OFF  (RTN_VAL2_SINCE_OFF + 8u)
#define RTN_VAL2_LASTUPD_OFF  (RTN_VAL2_UCOMMIT_OFF + 8u)
#define RTN_VAL2_MISSED_OFF   (RTN_VAL2_LASTUPD_OFF + 8u)
#define RTN_VAL2_REC_LEN      (RTN_VAL2_MISSED_OFF + 8u)
#define RTN_VAL2_KEY_LEN      64u
_Static_assert(RTN_VAL2_REC_LEN == 5389u,
               "generation-4 validator record drifted from design §6.3 "
               "(5390-byte leaf minus its tag byte)");
_Static_assert(RTN_VAL2_REC_LEN <= (uint32_t)DNA_EFFECT_MAX_VALUE_LEN,
               "generation-4 validator record no longer fits one value");

/* HF-6 sub-slice 3c — the generation-4 delegation record (op 14, exact
 * 144 bytes): the design §6.4 delegation leaf v2 without its tag, in leaf
 * order. The KEY is delegator_fp ‖ validator_id (128 — the delegations
 * PK, re-valued at the edge); the record repeats both halves
 * (rtn_del2_rec_ok binds them).
 *   [0..63]    delegator_fp        64
 *   [64..127]  validator_id        64
 *   [128..135] amount              u64 BE
 *   [136..143] delegated_at_block  u64 BE */
#define RTN_DEL2_DFP_OFF      0u
#define RTN_DEL2_VID_OFF      64u
#define RTN_DEL2_AMT_OFF      128u
#define RTN_DEL2_AT_OFF       136u
#define RTN_DEL2_REC_LEN      144u
#define RTN_DEL2_KEY_LEN      128u
_Static_assert(RTN_DEL2_KEY_LEN <= (uint32_t)DNA_EFFECT_MAX_KEY_LEN,
               "generation-4 delegation key no longer fits the codec");

/* HF-6 slice 4 — the consensus-key reservation record (op 17, exact 65
 * bytes): validator_id[64] ‖ role u8 (1 active, 2 pending — slice 6). The
 * KEY is SHA3-512(consensus pubkey), untagged (64). */
#define RTN_KEYRES_VID_OFF    0u
#define RTN_KEYRES_ROLE_OFF   64u
#define RTN_KEYRES_REC_LEN    65u
#define RTN_KEYRES_KEY_LEN    64u
_Static_assert(RTN_KEYRES_KEY_LEN == NODUS_V2_KEY_HASH_LEN &&
                   RTN_KEYRES_VID_OFF + 64u == RTN_KEYRES_ROLE_OFF &&
                   RTN_KEYRES_ROLE_OFF + 1u == RTN_KEYRES_REC_LEN,
               "consensus-key reservation record drifted");

/** validator_stats selector: 1 = 'active_count' (the ONE counter this
 *  slice consumes; the table is a key/value store, so the selector byte
 *  is the compiled name→key mapping and an unknown selector fails
 *  closed). */
#define RTN_STATS_SEL_ACTIVE  1u

/* CC row canonical value (exact 88 bytes):
 *   [0..7]   new_value       u64 BE
 *   [8..15]  commit_block    u64 BE (the executing global height)
 *   [16..23] proposal_nonce  u64 BE
 *   [24..87] tx_hash         64 B  (V2: the engine-derived INTENT
 *                            identity ctx->intent_id — witness-stable
 *                            provenance; NEVER the full-wire wire_id)
 * Exactly the columns the chain-config merkle leaf consumes
 * (param_id/new_value/effective/commit_block/nonce —
 * nodus_witness_chain_config.c:389) plus the provenance tx_hash (leaf-
 * excluded, but a consensus-owned row — intent keeps it twin-stable);
 * created_at_unix is written 0 (deterministic lane, audit-only). */
#define RTN_CC_VAL_LEN   88u
#define RTN_CC_KEY_LEN   12u     /* param_id u32 BE ‖ effective u64 BE  */

/* Storage reward v1 — the canonical storage registry record (exact 2693
 * bytes): every v2_storage_nodes column except the key, in table order.
 *   [0..2591]     node_pk             DNAC_PUBKEY_SIZE
 *   [2592..2655]  payee_fp            64 B raw — since HF-6 (slice 6b-1,
 *                                     design rev 6 §11.2) the OWNER: the
 *                                     address REGISTER v2 names and that
 *                                     authorizes EXIT; the reward and the
 *                                     released bond go to it. The SQL
 *                                     column keeps its name (the DDL text
 *                                     is shape-checked on every open) —
 *                                     a meaning change, no byte change.
 *   [2656..2663]  bond                u64 BE
 *   [2664]        status              u8 (DNA_V2_STORAGE_ACTIVE..RELEASED)
 *   [2665..2672]  registered_height   u64 BE
 *   [2673..2680]  exit_height         u64 BE
 *   [2681..2684]  fail_streak         u32 BE (archive reward, bytes doc
 *                                     2026-10-05 item 4 — written by the
 *                                     storage boundary only; REGISTER
 *                                     writes 0, EXIT copies it)
 *   [2685..2692]  grace_until         u64 BE (K9, decision 2026-10-05-
 *                                     storage-reward-is-for-archive.md
 *                                     — written by the storage boundary
 *                                     only; REGISTER writes 0, EXIT
 *                                     copies it; <= INT64_MAX)
 * The KEY is node_fp = SHA3-512(node_pk) (64 B, untagged — the bytes doc
 * clarification "node_fp = SHA3-512(node_pk) with NO prefix"), a pure
 * function of the value's node_pk, so key and value cannot disagree
 * (rtn_stor_rec_ok). The registry LEAF (v2) hashes node_fp, payee_fp
 * and the six scalar columns — the roots loader, not this record. */
#define RTN_STOR_PK_OFF      0u
#define RTN_STOR_OWNER_OFF   ((uint32_t)DNAC_PUBKEY_SIZE)   /* payee_fp */
#define RTN_STOR_BOND_OFF    (RTN_STOR_OWNER_OFF + 64u)
#define RTN_STOR_STATUS_OFF  (RTN_STOR_BOND_OFF + 8u)
#define RTN_STOR_REGH_OFF    (RTN_STOR_STATUS_OFF + 1u)
#define RTN_STOR_EXITH_OFF   (RTN_STOR_REGH_OFF + 8u)
#define RTN_STOR_FAIL_OFF    (RTN_STOR_EXITH_OFF + 8u)
#define RTN_STOR_GRACE_OFF   (RTN_STOR_FAIL_OFF + 4u)
#define RTN_STOR_REC_LEN     (RTN_STOR_GRACE_OFF + 8u)
#define RTN_STOR_KEY_LEN     64u
_Static_assert(RTN_STOR_REC_LEN == 2693u, "storage record layout drifted");
_Static_assert(RTN_STOR_REC_LEN <= (uint32_t)DNA_EFFECT_MAX_VALUE_LEN,
               "storage record no longer fits one typed effect value");
/** STORCNT selector: 1 = the LIVE rows (status ACTIVE or EXITING) — the
 *  set the design's cap counts ("ACTIVE+EXITING rows =
 *  NODUS_STORAGE_SET_MAX", rev 2.2 §1). Any other selector fails closed. */
#define RTN_STORCNT_SEL_LIVE 1u

/* Archive reward (storage reward v1 rev 4) — STORAGE_REPORT (op 9).
 * Call (bytes doc docs/plans/2026-10-04-storage-reward-bytes.md item 3,
 * untagged): epoch_start u64 BE ‖ seat u32 BE ‖ S(H)[64] ‖ bitmap_len
 * u16 BE ‖ bitmap[bitmap_len], bitmap_len 0..32 — 78..110 bytes.
 * Reads / row:
 *   STSET    key epoch_start(8)              value S(H)[64] ‖ count(4)
 *   SNAPSEAT key epoch_start(8) ‖ seat(4)    value the seat's pubkey
 *   STREP    key epoch_start(8) ‖ seat(4)    value S(H)[64] ‖
 *                                            bitmap_len(2) ‖ bitmap */
#define RTN_STREP_FIXED_LEN   (8u + 4u + 64u + 2u)
#define RTN_STREP_CALL_MAX    (RTN_STREP_FIXED_LEN + DNA_V2_STORAGE_BITMAP_MAX)
#define RTN_STSET_KEY_LEN     8u
#define RTN_STSET_VAL_LEN     (64u + 4u)
#define RTN_STREP_KEY_LEN     12u
#define RTN_STREP_VAL_MIN     (64u + 2u)
#define RTN_STREP_VAL_MAX     (64u + 2u + DNA_V2_STORAGE_BITMAP_MAX)
_Static_assert(RTN_STREP_CALL_MAX == 110u, "report call bound drifted");
_Static_assert(RTN_STREP_CALL_MAX < RTN_SYS_MAX_CALL_LEN,
               "the report call is no longer dominated by the generation-4 "
               "STAKE call — re-derive the worst-case envelope asserts");
/* HF-9 WP4 (plan §8.7): RTN_STREP_CALL_MAX / _VAL_MAX above are the
 * HISTORICAL bounds (bitmap 0..32, generations <= 5) and keep governing
 * those generations; the CAPACITY bounds below (bitmap 0..128, from
 * generation 6) size buffers and bound the generation-6 rules, which
 * receive their limit through the `gen6` argument - never a compile
 * maximum as the rule. */
#define RTN_STREP_CALL_CAP    (RTN_STREP_FIXED_LEN + DNA_V2_STORAGE_BITMAP_CAP)
#define RTN_STREP_VAL_CAP     (64u + 2u + DNA_V2_STORAGE_BITMAP_CAP)
_Static_assert(RTN_STREP_CALL_CAP == 206u, "report call capacity drifted");
_Static_assert(RTN_STREP_CALL_CAP < RTN_SYS_MAX_CALL_LEN,
               "the generation-6 report call is no longer dominated by the "
               "generation-4 STAKE call — re-derive the worst-case "
               "envelope asserts");
_Static_assert(RTN_STREP_VAL_CAP <= (uint32_t)DNA_EFFECT_MAX_VALUE_LEN,
               "the generation-6 report row no longer fits one typed "
               "effect value");

/* CHAIN_CONFIG call v2 exact length: RTN_CC_CALL_LEN — defined with the
 * capacity-derivation asserts near the top of this file. */

typedef struct {
    uint8_t  param_id;
    uint64_t new_value, effective, nonce, signed_at, valid_before;
} rtn_cc_call_t;

static int rtn_cc_parse(const dna_env_view_t *env, uint16_t leg,
                        rtn_cc_call_t *c) {
    const uint8_t *p = env->buf + env->call_off[leg];
    uint32_t len = env->leg[leg].call_len;
    if (len != RTN_CC_CALL_LEN) return -1;   /* exact, never a prefix    */
    c->param_id     = p[0];
    c->new_value    = rtn_get64(p + 1);
    c->effective    = rtn_get64(p + 9);
    c->nonce        = rtn_get64(p + 17);
    c->signed_at    = rtn_get64(p + 25);
    c->valid_before = rtn_get64(p + 33);
    return 0;
}

/* The delegations composite key: delegator_hash ‖ validator_hash, each
 * SHA3-512(NODUS_TREE_TAG_DELEGATION ‖ pubkey). BOTH halves use the
 * DELEGATION tag — nodus_witness_delegation.c delegation_row_hash
 * (:37-42) wraps nodus_merkle_leaf_key with that one tag for the
 * delegator side AND the validator side, which is why a validator's
 * delegations key half is NOT its validator-tree leaf key.
 * @return 0 / -2 hash-backend NODE fault. */
static int rtn_deleg_key(const uint8_t *dpk, const uint8_t *vpk,
                         uint8_t out[RTN_DEL_KEY_LEN]) {
    if (rtn_tag_key(NODUS_TREE_TAG_DELEGATION, dpk, out) != 0) return -2;
    if (rtn_tag_key(NODUS_TREE_TAG_DELEGATION, vpk, out + 64) != 0)
        return -2;
    return 0;
}

/* Checked add PLUS the SQLite INTEGER storage bound, as ONE verdict.
 * Every u64 column these ops write round-trips through an INTEGER
 * column, so a value above INT64_MAX would come back negative and
 * poison every later read; bounding it at the source keeps the
 * rejection a VERDICT instead of the mutate-side node fault
 * (the rtn_stake_exec / rtn_tc_parse precedent). @return 0 / -1. */
static int rtn_add_bounded(uint64_t a, uint64_t b, uint64_t *out) {
    if (dna_ck_add_u64(a, b, out) != 0) return -1;
    if (*out > (uint64_t)INT64_MAX) return -1;
    return 0;
}

/* Bind one SET to the EXACT record the mediated read observed: the new
 * value is built FROM that record by the caller, and the precondition is
 * that record's value hash, so (a) a transition can only change the
 * columns it explicitly writes and (b) the read and the mutation can
 * never disagree about the row (the rtn_utxo_delete_eff discipline,
 * generalized to the SYSTEM rows). @return 0 / -2 node fault. */
static int rtn_row_set_eff(dna_effect_in_t *eff, uint32_t op_id,
                           const nodus_rt_read_res_t *r, uint32_t rec_len,
                           const uint8_t *key, uint16_t key_len,
                           const uint8_t *newrec) {
    if (r->value_len != rec_len) return -2;
    if (dna_effect_value_hash(r->value, rec_len,
                              eff->hdr.expected_vhash) != 0)
        return -2;
    eff->hdr.op_id = op_id;
    eff->hdr.effect_kind = DNA_EFFECT_SET;
    eff->hdr.precond_tag = DNA_EFFECT_PRE_EXISTS_VHASH;
    eff->hdr.key_len = key_len;
    eff->hdr.value_len = rec_len;
    eff->key = key;
    eff->value = newrec;
    return 0;
}

/* The delegation-row DELETE, bound the same way (a fully drained
 * delegation is REMOVED — bft.c:1879-1881). @return 0 / -2. */
static int rtn_deleg_del_eff(dna_effect_in_t *eff,
                             const nodus_rt_read_res_t *r,
                             const uint8_t *key) {
    if (r->value_len != RTN_DEL_REC_LEN) return -2;
    if (dna_effect_value_hash(r->value, RTN_DEL_REC_LEN,
                              eff->hdr.expected_vhash) != 0)
        return -2;
    eff->hdr.op_id = RTN_SYS_OP_DELEG;
    eff->hdr.effect_kind = DNA_EFFECT_DELETE;
    eff->hdr.precond_tag = DNA_EFFECT_PRE_EXISTS_VHASH;
    eff->hdr.key_len = (uint16_t)RTN_DEL_KEY_LEN;
    eff->hdr.value_len = 0;
    eff->key = key;
    eff->value = NULL;
    return 0;
}

/* STAKE (O11) read plan: the validator row this operation creates (Rule
 * I — it must be ABSENT) and the active-validator counter it increments.
 * Ascending (op_id, key) by construction: op 4 before op 7. */
static int rtn_stake_read_plan(const dna_env_view_t *env,
                               uint16_t leg_index,
                               nodus_rt_read_req_t *reqs_out,
                               uint16_t max_reqs, uint16_t *n_out) {
    rtn_stake_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_stake_parse(env->buf + env->call_off[leg_index],
                        env->leg[leg_index].call_len, &c) != 0)
        return -1;
    if (max_reqs < 2) return -1;
    memset(&reqs_out[0], 0, sizeof(reqs_out[0]));
    reqs_out[0].op_id = RTN_SYS_OP_VAL;
    reqs_out[0].key_len = (uint16_t)RTN_VAL_KEY_LEN;
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, c.staker_pubkey,
                    reqs_out[0].key) != 0)
        return -2;                       /* hash backend: NODE fault     */
    memset(&reqs_out[1], 0, sizeof(reqs_out[1]));
    reqs_out[1].op_id = RTN_SYS_OP_STATS;
    reqs_out[1].key_len = 1;
    reqs_out[1].key[0] = RTN_STATS_SEL_ACTIVE;
    *n_out = 2;
    return 0;
}

/* UNDELEGATE (O11) read plan: the target validator row and the
 * (delegator, validator) delegation row. Ascending (op_id, key) by
 * construction: op 4 before op 5.
 *
 * O15J Block 2: DELEGATE used to SHARE this plan. It no longer does —
 * it needs a third read (the delegator COUNT) that UNDELEGATE has no
 * use for, and handing UNDELEGATE a read it does not consume would
 * trip its own `n_reads != 2` contract in rtn_undelegate_exec, i.e.
 * turn every UNDELEGATE into a node fault. Splitting the plans is what
 * keeps that op byte-for-byte unchanged; see rtn_delegate_read_plan. */
static int rtn_deleg_pair_read_plan(const dna_env_view_t *env,
                                    uint16_t leg_index,
                                    nodus_rt_read_req_t *reqs_out,
                                    uint16_t max_reqs, uint16_t *n_out) {
    rtn_deleg_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_deleg_parse(env->buf + env->call_off[leg_index],
                        env->leg[leg_index].call_len, &c) != 0)
        return -1;
    if (max_reqs < 2) return -1;
    memset(&reqs_out[0], 0, sizeof(reqs_out[0]));
    reqs_out[0].op_id = RTN_SYS_OP_VAL;
    reqs_out[0].key_len = (uint16_t)RTN_VAL_KEY_LEN;
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, c.validator_pubkey,
                    reqs_out[0].key) != 0)
        return -2;
    memset(&reqs_out[1], 0, sizeof(reqs_out[1]));
    reqs_out[1].op_id = RTN_SYS_OP_DELEG;
    reqs_out[1].key_len = (uint16_t)RTN_DEL_KEY_LEN;
    if (rtn_deleg_key(c.delegator_pubkey, c.validator_pubkey,
                      reqs_out[1].key) != 0)
        return -2;
    *n_out = 2;
    return 0;
}

/* DELEGATE (O15J Block 2) read plan: UNDELEGATE's two reads PLUS the
 * target validator's delegator COUNT, which is the input to the
 * per-validator cap (NODUS_MAX_DELEGATORS_PER_VALIDATOR).
 *
 * Three reads, ascending (op_id, key) by construction: op 4 (validator
 * row) before op 5 (the delegation row) before op 6 (the count). The
 * engine enforces STRICT ascent over the plan
 * (nodus_witness_v2_apply.c read_req_cmp, which compares op_id first),
 * so the op ids alone order this list and no key comparison is reached.
 *
 * The count key is the DELEGATION-tag hash of the validator pubkey —
 * a different derivation from reqs_out[0]'s VALIDATOR-tag hash of the
 * same pubkey, exactly as rtn_unstake_read_plan already pairs them.
 *
 * COST NOTE, deterministic and identical on every node: DELEGATE now
 * charges one additional w_read (nodus_witness_v2_apply.c
 * dna_meter_charge_read, one charge per executed read). That is a
 * uniform +1 read for every DELEGATE on every witness, not a
 * node-local difference. */
static int rtn_delegate_read_plan(const dna_env_view_t *env,
                                  uint16_t leg_index,
                                  nodus_rt_read_req_t *reqs_out,
                                  uint16_t max_reqs, uint16_t *n_out) {
    rtn_deleg_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_deleg_parse(env->buf + env->call_off[leg_index],
                        env->leg[leg_index].call_len, &c) != 0)
        return -1;
    if (max_reqs < 3) return -1;
    memset(&reqs_out[0], 0, sizeof(reqs_out[0]));
    reqs_out[0].op_id = RTN_SYS_OP_VAL;
    reqs_out[0].key_len = (uint16_t)RTN_VAL_KEY_LEN;
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, c.validator_pubkey,
                    reqs_out[0].key) != 0)
        return -2;                       /* hash backend: NODE fault     */
    memset(&reqs_out[1], 0, sizeof(reqs_out[1]));
    reqs_out[1].op_id = RTN_SYS_OP_DELEG;
    reqs_out[1].key_len = (uint16_t)RTN_DEL_KEY_LEN;
    if (rtn_deleg_key(c.delegator_pubkey, c.validator_pubkey,
                      reqs_out[1].key) != 0)
        return -2;
    memset(&reqs_out[2], 0, sizeof(reqs_out[2]));
    reqs_out[2].op_id = RTN_SYS_OP_DELEGCNT;
    reqs_out[2].key_len = 64;
    if (rtn_tag_key(NODUS_TREE_TAG_DELEGATION, c.validator_pubkey,
                    reqs_out[2].key) != 0)
        return -2;
    *n_out = 3;
    return 0;
}

/* UNSTAKE (O11) read plan: the validator's own row — ONE read.
 *
 * tokenomics-v3 P3-4 (decision file §3 2026-09-24 "P3 soruları" (3)):
 * Rule A ("no delegation may still reference the validator") is REMOVED,
 * and with it the second read this plan used to carry (the op-6
 * delegation COUNT, its only input). Keeping a read no rule consumes
 * would be dead code that still charges a w_read; the plan and the
 * exec's `n_reads != 1` contract move together. */
static int rtn_unstake_read_plan(const dna_env_view_t *env,
                                 uint16_t leg_index, uint32_t gen,
                                 nodus_rt_read_req_t *reqs_out,
                                 uint16_t max_reqs, uint16_t *n_out) {
    const uint8_t *vpk = NULL;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_sys_call_identity(DNA_SYSRULE_UNSTAKE,
                              env->buf + env->call_off[leg_index],
                              env->leg[leg_index].call_len, gen,
                              &vpk) != 0)
        return -1;
    if (max_reqs < 1) return -1;
    memset(&reqs_out[0], 0, sizeof(reqs_out[0]));
    reqs_out[0].op_id = RTN_SYS_OP_VAL;
    reqs_out[0].key_len = (uint16_t)RTN_VAL_KEY_LEN;
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, vpk, reqs_out[0].key) != 0)
        return -2;
    *n_out = 1;
    return 0;
}

/* VALIDATOR_UPDATE (O12 S1) read plan: ONE mediated read — the validator
 * row named by the call's identity pubkey. It is the only row this op
 * touches; nothing else is consulted (no counter, no delegation count, no
 * snapshot), because nothing else moves. */
static int rtn_vupd_read_plan(const dna_env_view_t *env,
                              uint16_t leg_index,
                              nodus_rt_read_req_t *reqs_out,
                              uint16_t max_reqs, uint16_t *n_out) {
    rtn_vupd_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_vupd_parse(env->buf + env->call_off[leg_index],
                       env->leg[leg_index].call_len, &c) != 0)
        return -1;
    if (max_reqs < 1) return -1;
    memset(&reqs_out[0], 0, sizeof(reqs_out[0]));
    reqs_out[0].op_id = RTN_SYS_OP_VAL;
    reqs_out[0].key_len = (uint16_t)RTN_VAL_KEY_LEN;
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, c.validator_pubkey,
                    reqs_out[0].key) != 0)
        return -2;                           /* hash backend: NODE fault */
    *n_out = 1;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * SYSTEM — HF-6 sub-slice 3c: ops 2..5 under the HF-6 generation
 *
 * Design docs/plans/2026-10-03-hf5-validator-owner-stake-design.md rev 6
 * §1.3 (owner authority), §2 (call layouts), §6.3/§6.4 (row values); plan
 * tasks/hf6-slice3-plan.md §2 "3c". The SAME rules as the legacy execs
 * below (each documented at its legacy twin: rtn_delegate_exec,
 * rtn_unstake_exec, rtn_undelegate_exec, rtn_vupd_exec) — the minimum
 * delegation, the per-validator delegator cap, BONDED targeting, the
 * deferred commission increase, the underflow and writable-shape VERDICTs
 * — with three differences:
 *   - the rows are keyed by validator_id / (delegator_fp, validator_id)
 *     (re-valued at the generation-4 edge, sub-slice 3b) and read through
 *     the NEW adapter ops 13 / 14 / 15 only (+ the read-only op 16 of a
 *     DELEGATE under the HF-8 gate, sub-slice 3e): a generation-4 effect
 *     never names op 4, 5 or 6;
 *   - authority is rtn_sys_owner_auth: DELEGATE / UNDELEGATE by the call's
 *     delegator_fp, decided BEFORE the reads are judged; UNSTAKE /
 *     VALIDATOR_UPDATE by the call's owner_fp, which must EQUAL the
 *     observed row's owner_fp (a VERDICT, decided AFTER the mediated read
 *     — khan decision 2026-10-13, Kurultay #18 item 2 "C2": the owner is
 *     named in the signed call bytes, so a signature is bound to the vault
 *     it was given for, not to whichever descriptor rides along);
 *   - the pending consensus-key fields (always zero — no key rotation in
 *     HF-6, khan decision 2026-10-13-kurultay-18-summary.md item 4) and
 *     owner_fp are carried through byte for byte (owner_fp is immutable —
 *     K3).
 * ════════════════════════════════════════════════════════════════════ */

static int rtn_val2_rec_ok(const uint8_t *v, const uint8_t *key);
static int rtn_del2_rec_ok(const uint8_t *v, const uint8_t *key);

/* One mediated-read request (op, key). */
static void rtn_req_set(nodus_rt_read_req_t *r, uint32_t op,
                        const uint8_t *key, uint16_t key_len) {
    memset(r, 0, sizeof(*r));
    r->op_id = op;
    r->key_len = key_len;
    memcpy(r->key, key, key_len);
}

/* HF-6 sub-slice 3e — THE ONE NAME-GATE PREDICATE of the generation-4
 * SYSTEM DELEGATE (decision D3, Kurultay #16 summary, operator "a"; HF-8
 * design docs/plans/2026-10-07-delegate-name-required-design.md rev 2 §1
 * for the rule itself). Does this DELEGATE leg read the delegator's name?
 *
 *   reads  ⇔  ctx->delegate_name_required (the engine fact: the
 *             COMMITTED chain_config param 17 active at the block's
 *             height — nodus_witness_v2_apply.c env_delegate_name_required,
 *             filled on every ctx; the CORE leg's rtn_sysfund_name_gate
 *             reads the same fact)
 *
 * The self-delegation exemption (delegator_fp == the validator row's
 * owner_fp) CANNOT shape the plan: owner_fp is the row's, observed only
 * by the VAL2 read the same plan makes. So under the gate EVERY
 * generation-4 DELEGATE plans the one name read, and the exec decides
 * exemption from the observed row (the read is then charged and unused —
 * the price of a plan that is a pure function of the envelope and the
 * ctx fact). The plan and the exec both decide through this function, so
 * the planned and expected read counts never disagree (a disagreement is
 * the exec's n_reads FAULT on every node). Pure: no read, no clock.
 * HF-8 rev 3 (decision 2026-10-21-hf8-activation.md amendment: "all
 * three switch on together at param 17's height"): the SAME predicate
 * also decides the generation-4 STAKE's name read (rtn_stake2_read_plan /
 * rtn_stake2_exec) and whether a NAME_REGISTER may be authorised by a
 * multisig (rtn_name_owner). Generation scope: the STAKE and DELEGATE
 * arms exist only at generation >= 4; the NAME_REGISTER owner rule at
 * every generation >= 2 the flag can be active in. */
static int rtn_deleg2_name_gate(const nodus_rt_exec_ctx_t *ctx) {
    return ctx && ctx->delegate_name_required ? 1 : 0;
}

/* DELEGATE (gen 4): [VAL2(vid)] [DELEG2(dfp ‖ vid)] [DELEGCNT2(vid)] —
 * ascending (op_id, key) by construction (13 < 14 < 15) — and, under the
 * HF-8 gate (rtn_deleg2_name_gate, `with_name`), [NAMEOWN2(dfp)] LAST
 * (16 > 15). UNDELEGATE (gen 4): the first two, never a name. */
static int rtn_deleg2_read_plan(const dna_env_view_t *env,
                                uint16_t leg_index, int with_count,
                                int with_name,
                                nodus_rt_read_req_t *reqs_out,
                                uint16_t max_reqs, uint16_t *n_out) {
    rtn_deleg2_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_deleg_parse_v2(env->buf + env->call_off[leg_index],
                           env->leg[leg_index].call_len, &c) != 0)
        return -1;
    const uint16_t need = (uint16_t)((with_count ? 3u : 2u) +
                                     (with_name ? 1u : 0u));
    if (max_reqs < need) return -1;
    rtn_req_set(&reqs_out[0], RTN_SYS_OP_VAL2, c.validator_id,
                (uint16_t)RTN_VAL2_KEY_LEN);
    uint8_t dkey[RTN_DEL2_KEY_LEN];
    memcpy(dkey, c.delegator_fp, 64);
    memcpy(dkey + 64, c.validator_id, 64);
    rtn_req_set(&reqs_out[1], RTN_SYS_OP_DELEG2, dkey,
                (uint16_t)RTN_DEL2_KEY_LEN);
    if (with_count)
        rtn_req_set(&reqs_out[2], RTN_SYS_OP_DELEGCNT2, c.validator_id,
                    (uint16_t)RTN_VAL2_KEY_LEN);
    if (with_name)
        rtn_req_set(&reqs_out[need - 1u], RTN_SYS_OP_NAMEOWN2,
                    c.delegator_fp, 64u);
    *n_out = need;
    return 0;
}

/* UNSTAKE / VALIDATOR_UPDATE (gen 4): ONE read — [VAL2(vid)]. */
static int rtn_val2_only_read_plan(const dna_env_view_t *env,
                                   uint16_t leg_index,
                                   nodus_rt_read_req_t *reqs_out,
                                   uint16_t max_reqs, uint16_t *n_out) {
    const uint8_t *vid = NULL;
    const uint8_t *p = env->buf + env->call_off[leg_index];
    const uint32_t len = env->leg[leg_index].call_len;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (env->leg[leg_index].runtime_op == DNA_SYSRULE_UNSTAKE) {
        rtn_unstake2_call_t c;
        if (rtn_unstake_parse_v2(p, len, &c) != 0) return -1;
        vid = c.validator_id;
    } else {
        rtn_vupd2_call_t c;
        if (rtn_vupd_parse_v2(p, len, &c) != 0) return -1;
        vid = c.validator_id;
    }
    if (max_reqs < 1) return -1;
    rtn_req_set(&reqs_out[0], RTN_SYS_OP_VAL2, vid,
                (uint16_t)RTN_VAL2_KEY_LEN);
    *n_out = 1;
    return 0;
}

/* The one observed generation-4 validator row, checked the way every
 * legacy exec checks its row: present (else the caller's verdict),
 * exactly the record length and bound to the key it was fetched by (else
 * THIS node's adapter broke its contract — a fault). @return 1 present
 * and bound / 0 absent / -2 fault. */
static int rtn_val2_observed(const nodus_rt_read_res_t *vr,
                             const uint8_t validator_id[64]) {
    if (!vr->present) return 0;
    if (vr->value_len != RTN_VAL2_REC_LEN) return -2;
    if (memcmp(vr->value + RTN_VAL2_ID_OFF, validator_id, 64) != 0)
        return -2;
    return 1;
}

/** DELEGATE (gen 4) — rtn_delegate_exec's rules on the generation-4 rows;
 *  authority = the call's delegator_fp (rtn_sys_owner_auth).
 *  @return 0 / -1 verdict / -2 node fault. */
static int rtn_delegate2_exec(const dna_env_view_t *env, uint16_t leg_index,
                              const nodus_rt_exec_ctx_t *ctx,
                              const nodus_rt_read_res_t *reads,
                              uint16_t n_reads,
                              uint8_t *res_out, size_t res_cap,
                              size_t *res_len_out) {
    rtn_deleg2_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_deleg_parse_v2(env->buf + env->call_off[leg_index],
                           env->leg[leg_index].call_len, &c) != 0)
        return -1;
    {
        int arc = rtn_sys_owner_auth(env, leg_index, ctx, c.delegator_fp);
        if (arc != 0) return arc;        /* not the delegator (-1 / -3)  */
    }

    if (c.amount < 1 || c.amount > DNAC_DEFAULT_TOTAL_SUPPLY)
        return -1;

    /* HF-6 3e (D3): the same predicate the read plan used decides how
     * many reads the plan made — 3, + the delegator's NAMEOWN2 row under
     * the HF-8 gate. A count that disagrees is this node's engine/plan
     * invariant broken: a FAULT, never a verdict. */
    const int name_gate = rtn_deleg2_name_gate(ctx);
    if (!reads || n_reads != (uint16_t)(name_gate ? 4u : 3u)) return -2;
    const nodus_rt_read_res_t *vr = &reads[0], *dr = &reads[1],
                              *cr = &reads[2];
    {
        int o = rtn_val2_observed(vr, c.validator_id);
        if (o < 0) return o;
        if (o == 0) return -1;           /* unknown validator            */
    }
    {
        uint8_t st = vr->value[RTN_VAL2_STATUS_OFF];
        if (st != (uint8_t)DNAC_VALIDATOR_ACTIVE &&
            st != (uint8_t)DNAC_VALIDATOR_ELIGIBLE)
            return -1;                   /* not BONDED                   */
    }
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }

    uint8_t dkey[RTN_DEL2_KEY_LEN];
    memcpy(dkey, c.delegator_fp, 64);
    memcpy(dkey + 64, c.validator_id, 64);
    if (!rtn_val2_rec_ok(vr->value, c.validator_id)) return -1;

    /* HF-8 under generation 4 (decision D3): a delegator that is NOT the
     * validator's owner must own a v2_names row; the OWNER's
     * self-delegation (delegator_fp == the OBSERVED row's owner_fp — kind
     * 1 or kind 3 alike, rtn_sys_owner_auth already bound delegator_fp to
     * the verdict) is exempt. Judged here, after the row is known to be
     * this validator's and writable, from committed state only: ABSENT
     * is the deterministic verdict (the CORE rule, rtn_sysfund_exec);
     * a PRESENT answer outside the adapter's contract (3..36 name bytes,
     * rtn_core_nameown_fetch) is this node's adapter broken — a FAULT. */
    if (name_gate &&
        memcmp(c.delegator_fp, vr->value + RTN_VAL2_OWNER_OFF, 64) != 0) {
        const nodus_rt_read_res_t *nr = &reads[3];
        if (!nr->present) return -1;     /* nameless non-owner delegator */
        if (nr->value_len < (uint32_t)DNAC_NAME_MIN_LEN ||
            nr->value_len > (uint32_t)DNAC_NAME_MAX_LEN)
            return -2;
    }
    if (dr->present) {
        if (dr->value_len != RTN_DEL2_REC_LEN) return -2;
        if (memcmp(dr->value, dkey, RTN_DEL2_KEY_LEN) != 0) return -2;
        if (!rtn_del2_rec_ok(dr->value, dkey)) return -1;
    }
    if (!dr->present && c.amount < (uint64_t)DNAC_MIN_DELEGATION)
        return -1;                       /* P3-5: a new row's minimum    */
    if (!cr->present || cr->value_len != 8) return -2;
    if (!dr->present &&
        rtn_get64(cr->value) >= (uint64_t)NODUS_MAX_DELEGATORS_PER_VALIDATOR)
        return -1;                       /* validator is full            */

    uint8_t vnew[RTN_VAL2_REC_LEN];
    memcpy(vnew, vr->value, RTN_VAL2_REC_LEN);
    {
        uint64_t tot, ext;
        if (rtn_add_bounded(rtn_get64(vnew + RTN_VAL2_TOTDEL_OFF),
                            c.amount, &tot) != 0)
            return -1;
        if (rtn_add_bounded(rtn_get64(vnew + RTN_VAL2_EXTDEL_OFF),
                            c.amount, &ext) != 0)
            return -1;
        rtn_put64(vnew + RTN_VAL2_TOTDEL_OFF, tot);
        rtn_put64(vnew + RTN_VAL2_EXTDEL_OFF, ext);
    }

    uint8_t dnew[RTN_DEL2_REC_LEN];
    const int topup = dr->present ? 1 : 0;
    if (topup) {
        memcpy(dnew, dr->value, RTN_DEL2_REC_LEN);
        uint64_t amt;
        if (rtn_add_bounded(rtn_get64(dnew + RTN_DEL2_AMT_OFF), c.amount,
                            &amt) != 0)
            return -1;
        rtn_put64(dnew + RTN_DEL2_AMT_OFF, amt);
    } else {
        memset(dnew, 0, sizeof(dnew));
        memcpy(dnew + RTN_DEL2_DFP_OFF, c.delegator_fp, 64);
        memcpy(dnew + RTN_DEL2_VID_OFF, c.validator_id, 64);
        rtn_put64(dnew + RTN_DEL2_AMT_OFF, c.amount);
    }
    /* delegated_at_block := the executing height on both paths (the
     * legacy top-up refresh — rtn_delegate_exec) */
    rtn_put64(dnew + RTN_DEL2_AT_OFF, ctx->global_height);

    dna_effect_in_t effs[2];
    memset(effs, 0, sizeof(effs));
    if (topup) {
        /* both SET (kind 2) ⇒ ordered by op id: VAL2 (13), DELEG2 (14) */
        if (rtn_row_set_eff(&effs[0], RTN_SYS_OP_VAL2, vr, RTN_VAL2_REC_LEN,
                            c.validator_id, (uint16_t)RTN_VAL2_KEY_LEN,
                            vnew) != 0)
            return -2;
        if (rtn_row_set_eff(&effs[1], RTN_SYS_OP_DELEG2, dr,
                            RTN_DEL2_REC_LEN, dkey,
                            (uint16_t)RTN_DEL2_KEY_LEN, dnew) != 0)
            return -2;
    } else {
        /* CREATE (kind 1) sorts before SET (kind 2) regardless of op */
        effs[0].hdr.op_id = RTN_SYS_OP_DELEG2;
        effs[0].hdr.effect_kind = DNA_EFFECT_CREATE;
        effs[0].hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;
        effs[0].hdr.key_len = (uint16_t)RTN_DEL2_KEY_LEN;
        effs[0].hdr.value_len = RTN_DEL2_REC_LEN;
        effs[0].key = dkey;
        effs[0].value = dnew;
        if (rtn_row_set_eff(&effs[1], RTN_SYS_OP_VAL2, vr, RTN_VAL2_REC_LEN,
                            c.validator_id, (uint16_t)RTN_VAL2_KEY_LEN,
                            vnew) != 0)
            return -2;
    }
    if (dna_effect_result_encode(effs, 2, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/** UNDELEGATE (gen 4) — rtn_undelegate_exec's rules on the generation-4
 *  rows (NO status gate: a delegator can always pull its principal);
 *  authority = the call's delegator_fp. The CORE sibling pays the release
 *  to that same delegator_fp (rtn_sysfund_release_coin, generation 4).
 *  @return 0 / -1 verdict / -2 node fault. */
static int rtn_undelegate2_exec(const dna_env_view_t *env,
                                uint16_t leg_index,
                                const nodus_rt_exec_ctx_t *ctx,
                                const nodus_rt_read_res_t *reads,
                                uint16_t n_reads,
                                uint8_t *res_out, size_t res_cap,
                                size_t *res_len_out) {
    rtn_deleg2_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_deleg_parse_v2(env->buf + env->call_off[leg_index],
                           env->leg[leg_index].call_len, &c) != 0)
        return -1;
    {
        int arc = rtn_sys_owner_auth(env, leg_index, ctx, c.delegator_fp);
        if (arc != 0) return arc;        /* not the delegator (-1 / -3)  */
    }

    if (n_reads != 2 || !reads) return -2;
    const nodus_rt_read_res_t *vr = &reads[0], *dr = &reads[1];
    uint8_t dkey[RTN_DEL2_KEY_LEN];
    memcpy(dkey, c.delegator_fp, 64);
    memcpy(dkey + 64, c.validator_id, 64);
    if (!dr->present) return -1;         /* unknown delegation           */
    if (dr->value_len != RTN_DEL2_REC_LEN) return -2;
    if (memcmp(dr->value, dkey, RTN_DEL2_KEY_LEN) != 0) return -2;
    uint64_t have = rtn_get64(dr->value + RTN_DEL2_AMT_OFF);
    if (c.amount < 1 || c.amount > have) return -1;
    if (have - c.amount != 0 &&
        have - c.amount < (uint64_t)DNAC_MIN_DELEGATION)
        return -1;                       /* P3-5: no dust remainder      */
    {
        int o = rtn_val2_observed(vr, c.validator_id);
        if (o < 0) return o;
        if (o == 0) return -1;           /* the totals have no owner     */
    }
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }
    uint64_t tot = rtn_get64(vr->value + RTN_VAL2_TOTDEL_OFF);
    uint64_t ext = rtn_get64(vr->value + RTN_VAL2_EXTDEL_OFF);
    if (tot < c.amount || ext < c.amount) return -1;   /* underflow     */
    if (!rtn_val2_rec_ok(vr->value, c.validator_id)) return -1;
    if (!rtn_del2_rec_ok(dr->value, dkey)) return -1;

    uint8_t vnew[RTN_VAL2_REC_LEN];
    memcpy(vnew, vr->value, RTN_VAL2_REC_LEN);
    rtn_put64(vnew + RTN_VAL2_TOTDEL_OFF, tot - c.amount);
    rtn_put64(vnew + RTN_VAL2_EXTDEL_OFF, ext - c.amount);

    dna_effect_in_t effs[2];
    uint8_t dnew[RTN_DEL2_REC_LEN];
    memset(effs, 0, sizeof(effs));
    /* SET (kind 2) precedes DELETE (kind 3); the partial path's two SETs
     * order by op id (13 before 14) */
    if (rtn_row_set_eff(&effs[0], RTN_SYS_OP_VAL2, vr, RTN_VAL2_REC_LEN,
                        c.validator_id, (uint16_t)RTN_VAL2_KEY_LEN,
                        vnew) != 0)
        return -2;
    if (c.amount == have) {
        if (dna_effect_value_hash(dr->value, RTN_DEL2_REC_LEN,
                                  effs[1].hdr.expected_vhash) != 0)
            return -2;
        effs[1].hdr.op_id = RTN_SYS_OP_DELEG2;
        effs[1].hdr.effect_kind = DNA_EFFECT_DELETE;
        effs[1].hdr.precond_tag = DNA_EFFECT_PRE_EXISTS_VHASH;
        effs[1].hdr.key_len = (uint16_t)RTN_DEL2_KEY_LEN;
        effs[1].hdr.value_len = 0;
        effs[1].key = dkey;
        effs[1].value = NULL;
    } else {
        memcpy(dnew, dr->value, RTN_DEL2_REC_LEN);
        rtn_put64(dnew + RTN_DEL2_AMT_OFF, have - c.amount);
        /* delegated_at_block NOT touched (the legacy partial path) */
        if (rtn_row_set_eff(&effs[1], RTN_SYS_OP_DELEG2, dr,
                            RTN_DEL2_REC_LEN, dkey,
                            (uint16_t)RTN_DEL2_KEY_LEN, dnew) != 0)
            return -2;
    }
    if (dna_effect_result_encode(effs, 2, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/** UNSTAKE (gen 4) — rtn_unstake_exec's rule (BONDED → RETIRING,
 *  unstake_commit_block := h) on the generation-4 row; the call's owner_fp
 *  must equal the row's owner_fp (C2) and authorizes, decided after the
 *  read. @return 0 / -1 / -2. */
static int rtn_unstake2_exec(const dna_env_view_t *env, uint16_t leg_index,
                             const nodus_rt_exec_ctx_t *ctx,
                             const nodus_rt_read_res_t *reads,
                             uint16_t n_reads,
                             uint8_t *res_out, size_t res_cap,
                             size_t *res_len_out) {
    rtn_unstake2_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_unstake_parse_v2(env->buf + env->call_off[leg_index],
                             env->leg[leg_index].call_len, &c) != 0)
        return -1;
    const uint8_t *vid = c.validator_id;
    if (n_reads != 1 || !reads) return -2;
    const nodus_rt_read_res_t *vr = &reads[0];
    {
        int o = rtn_val2_observed(vr, vid);
        if (o < 0) return o;
        if (o == 0) return -1;           /* unknown validator            */
    }
    if (memcmp(c.owner_fp, vr->value + RTN_VAL2_OWNER_OFF, 64) != 0)
        return -1;                       /* the call names another owner
                                          * than the committed row (C2)  */
    {
        int arc = rtn_sys_owner_auth(env, leg_index, ctx, c.owner_fp);
        if (arc != 0) return arc;        /* not the owner (-1 / -3)      */
    }
    {
        uint8_t st = vr->value[RTN_VAL2_STATUS_OFF];
        if (st != (uint8_t)DNAC_VALIDATOR_ACTIVE &&
            st != (uint8_t)DNAC_VALIDATOR_ELIGIBLE)
            return -1;                   /* not BONDED (repeat rejects)  */
    }
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }
    if (!rtn_val2_rec_ok(vr->value, vid)) return -1;
    uint8_t vnew[RTN_VAL2_REC_LEN];
    memcpy(vnew, vr->value, RTN_VAL2_REC_LEN);
    vnew[RTN_VAL2_STATUS_OFF] = (uint8_t)DNAC_VALIDATOR_RETIRING;
    rtn_put64(vnew + RTN_VAL2_UCOMMIT_OFF, ctx->global_height);

    dna_effect_in_t eff;
    memset(&eff, 0, sizeof(eff));
    if (rtn_row_set_eff(&eff, RTN_SYS_OP_VAL2, vr, RTN_VAL2_REC_LEN, vid,
                        (uint16_t)RTN_VAL2_KEY_LEN, vnew) != 0)
        return -2;
    if (dna_effect_result_encode(&eff, 1, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/** VALIDATOR_UPDATE (gen 4) — rtn_vupd_exec's rule (an increase deferred
 *  to max(next boundary, h + 2E), a decrease immediate and clearing the
 *  pending entry, Rule K stamp) on the generation-4 row; the call's
 *  owner_fp must equal the row's owner_fp (C2) and authorizes, decided
 *  after the read. @return 0 / -1 / -2. */
static int rtn_vupd2_exec(const dna_env_view_t *env, uint16_t leg_index,
                          const nodus_rt_exec_ctx_t *ctx,
                          const nodus_rt_read_res_t *reads,
                          uint16_t n_reads,
                          uint8_t *res_out, size_t res_cap,
                          size_t *res_len_out) {
    rtn_vupd2_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_vupd_parse_v2(env->buf + env->call_off[leg_index],
                          env->leg[leg_index].call_len, &c) != 0)
        return -1;
    const uint64_t H = ctx->global_height;
    if (H > (uint64_t)INT64_MAX) return -1;   /* the storage bound, as a
                                          * VERDICT (rtn_vupd_exec)      */
    if (n_reads != 1 || !reads) return -2;
    const nodus_rt_read_res_t *vr = &reads[0];
    {
        int o = rtn_val2_observed(vr, c.validator_id);
        if (o < 0) return o;
        if (o == 0) return -1;           /* unknown validator            */
    }
    if (memcmp(c.owner_fp, vr->value + RTN_VAL2_OWNER_OFF, 64) != 0)
        return -1;                       /* the call names another owner
                                          * than the committed row (C2)  */
    {
        int arc = rtn_sys_owner_auth(env, leg_index, ctx, c.owner_fp);
        if (arc != 0) return arc;        /* not the owner (-1 / -3)      */
    }
    {
        uint8_t st = vr->value[RTN_VAL2_STATUS_OFF];
        if (st != (uint8_t)DNAC_VALIDATOR_ACTIVE &&
            st != (uint8_t)DNAC_VALIDATOR_ELIGIBLE &&
            st != (uint8_t)DNAC_VALIDATOR_RETIRING)
            return -1;                   /* frozen stake                 */
    }
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }
    if (!rtn_val2_rec_ok(vr->value, c.validator_id)) return -1;

    uint8_t vnew[RTN_VAL2_REC_LEN];
    memcpy(vnew, vr->value, RTN_VAL2_REC_LEN);
    const uint32_t cur = rtn_get16(vnew + RTN_VAL2_COMM_OFF);
    if ((uint32_t)c.new_commission_bps > cur) {
        /* the legacy deferral, verbatim (rtn_vupd_exec: why two epochs,
         * and why the boundary arm is unreachable but kept) */
        uint64_t plus_notice = 0, boundary = 0;
        if (rtn_add_bounded(H, 2u * (uint64_t)DNAC_EPOCH_LENGTH,
                            &plus_notice) != 0)
            return -1;
        boundary = (H / (uint64_t)DNAC_EPOCH_LENGTH) *
                   (uint64_t)DNAC_EPOCH_LENGTH;
        if (rtn_add_bounded(boundary, (uint64_t)DNAC_EPOCH_LENGTH,
                            &boundary) != 0)
            return -1;
        const uint64_t peff = boundary > plus_notice ? boundary
                                                     : plus_notice;
        vnew[RTN_VAL2_PCOMM_OFF]     = (uint8_t)(c.new_commission_bps >> 8);
        vnew[RTN_VAL2_PCOMM_OFF + 1] = (uint8_t)c.new_commission_bps;
        rtn_put64(vnew + RTN_VAL2_PEFF_OFF, peff);
    } else {
        vnew[RTN_VAL2_COMM_OFF]      = (uint8_t)(c.new_commission_bps >> 8);
        vnew[RTN_VAL2_COMM_OFF + 1]  = (uint8_t)c.new_commission_bps;
        vnew[RTN_VAL2_PCOMM_OFF]     = 0;
        vnew[RTN_VAL2_PCOMM_OFF + 1] = 0;
        rtn_put64(vnew + RTN_VAL2_PEFF_OFF, 0);
    }
    rtn_put64(vnew + RTN_VAL2_LASTUPD_OFF, H);     /* Rule K             */

    dna_effect_in_t eff;
    memset(&eff, 0, sizeof(eff));
    if (rtn_row_set_eff(&eff, RTN_SYS_OP_VAL2, vr, RTN_VAL2_REC_LEN,
                        c.validator_id, (uint16_t)RTN_VAL2_KEY_LEN,
                        vnew) != 0)
        return -2;
    if (dna_effect_result_encode(&eff, 1, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * SYSTEM — HF-6 slice 4: STAKE (op 1) under the HF-6 generation
 *
 * Design docs/plans/2026-10-03-hf5-validator-owner-stake-design.md rev 6
 * §1 (model: §1.3 owner rule, §1.5 bond), §2 (call + the consent
 * re-construction contract), §4 (key uniqueness), §6.1 (consent bytes,
 * ctx, expiry rule), §6.2 (validator_id), §6.3 (row); decisions
 * 2026-10-08-kurultay-14-hf6-summary.md (K7 call sizes, K9 STAKE_MIN
 * domain) and 2026-10-09-kurultay-16-hf6-storage-summary.md.
 *
 * Differences from the legacy rtn_stake_exec, each by design:
 *   - the row is keyed by validator_id = SHA3-512("NDS.VALID.v1"+4×0x00 ‖
 *     v2_chain32 ‖ intent_id) (§6.2) — FRESH per intent, so the legacy
 *     P3-9 "revive an UNSTAKED row" path has no analogue: a re-stake after
 *     graduation opens a NEW validator_id (§4, last sentence);
 *   - Rule I ("one row per identity") becomes TWO absent reads: the new
 *     validator_id (VAL2, op 13) and the consensus key's reservation
 *     (KEYRES, op 17) — a key reserved by ANY validator, active or (slice
 *     6) pending, refuses the STAKE (§4);
 *   - authority = the call's owner_fp (rtn_sys_owner_auth, §1.3; kind 1
 *     or kind 3), decided BEFORE the reads; the consensus key consents
 *     with its own ML-DSA-87 signature over the §6.1 message rebuilt here
 *     from the call (§2) — version 1, chain = ctx->chain_id (the engine's
 *     nodus_witness_v2_chain_id value, never w->chain_id), op 1 (STAKE),
 *     subject 64 × 0x00, owner_fp / consensus_pk / expiry from the call;
 *     commission, bond and the signature itself are NOT in the message;
 *   - the bond is a WINDOW, STAKE_MIN <= bond <= INT64_MAX (§1.5), not
 *     the legacy exact DNAC_SELF_STAKE_AMOUNT; both ends are VERDICTs (an
 *     unbounded bond would surface as a mutate-side STORAGE_FAULT, -2, on
 *     every node — §1.5's reason for the upper end);
 *   - no unstake destination: the bond resolves to owner_fp (§1.5);
 *   - HF-8 (decision 2026-10-21-hf8-activation.md amendment, design
 *     2026-10-07-delegate-name-required-design.md rev 3 item 2): under
 *     the param-17 gate (rtn_deleg2_name_gate) the owner_fp must own a
 *     v2_names row (SYSTEM op 16 NAMEOWN2) — read plan and index map at
 *     rtn_stake2_read_plan. The funding leg is not gated (15 inputs, the
 *     kind-3 payer binding rtn_sysfund_payer_bound unchanged): a
 *     single-key third party may still pay the bond.
 * Unchanged: active_count + 1 and Rule M (count <= DNAC_MAX_VALIDATORS),
 * the commission bound, ACTIVE with active_since = h, the sibling SYSFUND
 * call parsed before anything is written; the CORE leg locks `bond`
 * (rtn_sys_call_flow).
 * ════════════════════════════════════════════════════════════════════ */

/* The K9 domain of STAKE_MIN, [DNAC_HF6_STAKE_MIN_MIN, INT64_MAX] raw, and
 * its default's place in it are pinned in dnac.h (HF-6 slice 8a). */
_Static_assert(DNA_VALBIND_CHAIN_LEN == DNA_CHAIN_ID_LEN &&
                   DNA_VALBIND_INTENT_ID_LEN == 64u &&
                   DNA_VALBIND_ID_LEN == RTN_VAL2_KEY_LEN &&
                   DNA_VALBIND_OWNER_FP_LEN == 64u,
               "the consent / validator_id widths are the engine's");

/**
 * STAKE_MIN — THE ONE READ of the generation-4 bond floor (design rev 6
 * §1.5; K9 domain [100,000 NODUS, INT64_MAX]): the engine fact
 * ctx->stake_min, i.e. the committed chain_config param 19 (STAKE_MIN)
 * active at ctx->global_height, or the compiled
 * DNAC_HF6_STAKE_MIN_DEFAULT with no row (HF-6 slice 8a). The ENGINE reads
 * it (nodus_witness_v2_apply.c env_stake_min — the token_create_fee
 * discipline: a read fault, or a stored value outside the K9 domain, is a
 * node FAULT, never a default) and fills it on every ctx, so this hook
 * stays pure. 0 is never a value the engine fills (the domain starts at
 * 100k NODUS): a ctx carrying it was not built by the engine, and is
 * refused as a node fault (-2) rather than read as "no floor".
 * @return 0 (*out written) / -2.
 */
static int rtn_stake_min_at(const nodus_rt_exec_ctx_t *ctx, uint64_t *out) {
    if (ctx->stake_min == 0) return -2;
    *out = ctx->stake_min;
    return 0;
}

/* The new validator's id (§6.2) from the ENGINE-derived chain id and
 * intent id — the same two inputs in the read plan and the exec, so both
 * name the same row. @return 0 / -2 (missing engine input or a hash
 * backend failure: a NODE fault). */
static int rtn_stake2_vid(const nodus_rt_exec_ctx_t *ctx, uint8_t out[64]) {
    if (!ctx->chain_id || !ctx->intent_id) return -2;
    return dna_validator_id_new(out, ctx->chain_id, ctx->intent_id) == 0
               ? 0 : -2;
}

/* STAKE (gen 4) read plan: [STATS(7, active_count)] [VAL2(13,
 * validator_id)] [KEYRES(17, SHA3-512(consensus_pk))] — ascending
 * (op_id, key) by construction (7 < 13 < 17); the engine enforces strict
 * ascent.
 * HF-8 (decision docs/plans/decisions/2026-10-21-hf8-activation.md,
 * amendment "Hem delegasyon da hem stake edenler için de aynı şey geçerli
 * olması lazım."; design 2026-10-07-delegate-name-required-design.md rev
 * 3 item 2): under the gate (rtn_deleg2_name_gate — the SAME predicate
 * the DELEGATE uses, and the exec below) the plan carries the STAKER's
 * name read [NAMEOWN2(16, call.owner_fp)] between VAL2 and KEYRES (13 <
 * 16 < 17 keeps the strict ascent):
 *   gate 0  [0] STATS  [1] VAL2  [2] KEYRES                 n = 3
 *   gate 1  [0] STATS  [1] VAL2  [2] NAMEOWN2  [3] KEYRES   n = 4
 * The key is the call's owner_fp — the party that stakes (kind 1: the
 * signer; kind 3: the vault address, both bound by rtn_sys_owner_auth in
 * the exec), never the consensus key and never the funding leg's payer
 * (operator clarification, same decision). */
static int rtn_stake2_read_plan(const dna_env_view_t *env,
                                uint16_t leg_index,
                                const nodus_rt_exec_ctx_t *ctx,
                                nodus_rt_read_req_t *reqs_out,
                                uint16_t max_reqs, uint16_t *n_out) {
    rtn_stake2_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_stake2_parse(env->buf + env->call_off[leg_index],
                         env->leg[leg_index].call_len, &c) != 0)
        return -1;
    const int name_gate = rtn_deleg2_name_gate(ctx);
    const uint16_t need = (uint16_t)(name_gate ? 4u : 3u);
    if (max_reqs < need) return -1;
    uint8_t vid[64], kh[RTN_KEYRES_KEY_LEN];
    int rc = rtn_stake2_vid(ctx, vid);
    if (rc != 0) return rc;
    if (qgp_sha3_512(c.consensus_pk, DNAC_PUBKEY_SIZE, kh) != 0)
        return -2;                       /* hash backend: NODE fault     */
    const uint8_t sel = (uint8_t)RTN_STATS_SEL_ACTIVE;
    rtn_req_set(&reqs_out[0], RTN_SYS_OP_STATS, &sel, 1);
    rtn_req_set(&reqs_out[1], RTN_SYS_OP_VAL2, vid,
                (uint16_t)RTN_VAL2_KEY_LEN);
    if (name_gate)
        rtn_req_set(&reqs_out[2], RTN_SYS_OP_NAMEOWN2, c.owner_fp, 64u);
    rtn_req_set(&reqs_out[need - 1u], RTN_SYS_OP_KEYRES, kh,
                (uint16_t)RTN_KEYRES_KEY_LEN);
    *n_out = need;
    return 0;
}

/** STAKE (gen 4) — contract in the section header above.
 *  @return 0 / -1 verdict / -2 node fault. */
static int rtn_stake2_exec(const dna_env_view_t *env, uint16_t leg_index,
                           const nodus_rt_exec_ctx_t *ctx,
                           const nodus_rt_read_res_t *reads,
                           uint16_t n_reads,
                           uint8_t *res_out, size_t res_cap,
                           size_t *res_len_out) {
    static const uint8_t zero_subject[DNA_VALBIND_SUBJECT_LEN] = { 0 };
    rtn_stake2_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_stake2_parse(env->buf + env->call_off[leg_index],
                         env->leg[leg_index].call_len, &c) != 0)
        return -1;

    /* ── authority: the call's owner_fp (§1.3), before any read ─────── */
    {
        int arc = rtn_sys_owner_auth(env, leg_index, ctx, c.owner_fp);
        if (arc != 0) return arc;        /* not the owner (-1 / -3)      */
    }

    /* ── scalar rules ───────────────────────────────────────────────── */
    if (c.commission_bps > DNAC_COMMISSION_BPS_MAX)
        return -1;                       /* rtn_stake_exec's bound       */
    {
        uint64_t floor_raw = 0;
        if (rtn_stake_min_at(ctx, &floor_raw) != 0)
            return -2;                   /* engine fact absent: NODE fault */
        if (c.bond < floor_raw)
            return -1;                   /* §1.5: below STAKE_MIN        */
    }
    if (c.bond > (uint64_t)INT64_MAX)
        return -1;                       /* §1.5: the INTEGER bound, a
                                          * VERDICT (never the mutate
                                          * side's node fault)            */

    /* ── node consent (§2 re-construction, §6.1) ─────────────────────── */
    if (!dna_valbind_expiry_ok(ctx->global_height, c.consent_expiry))
        return -1;                       /* expired, or > 720 ahead      */
    if (!ctx->chain_id) return -2;
    {
        uint8_t msg[DNA_VALBIND_MSG_LEN];
        if (dna_valbind_consent_msg(msg, ctx->chain_id, DNA_VALBIND_OP_STAKE,
                                    zero_subject, c.owner_fp,
                                    c.consensus_pk, c.consent_expiry) != 0)
            return -2;                   /* every argument is well formed
                                          * by construction: a refusal is
                                          * this node's codec broken     */
        if (dna_valbind_consent_verify(c.consent_sig, DNA_VALBIND_SIG_LEN,
                                       msg) != 0)
            return -1;                   /* no consent from that key for
                                          * this owner / chain / op /
                                          * expiry                       */
    }

    /* ── mediated reads (the plan's order: STATS, VAL2, [NAMEOWN2],
     *    KEYRES). The same predicate the plan used decides the count; a
     *    count that disagrees is this node's engine/plan invariant broken
     *    — a FAULT, never a verdict — and it is judged BEFORE any read is
     *    dereferenced (the rtn_delegate2_exec discipline). ─────────────── */
    const int name_gate = rtn_deleg2_name_gate(ctx);
    if (!reads || n_reads != (uint16_t)(name_gate ? 4u : 3u)) return -2;
    const nodus_rt_read_res_t *sr = &reads[0], *vr = &reads[1],
                              *kr = &reads[name_gate ? 3 : 2];
    /* HF-8 (decision 2026-10-21-hf8-activation.md amendment; design rev 3
     * item 2): the STAKER (call.owner_fp, already bound to the verdict by
     * rtn_sys_owner_auth above) must own a v2_names row. No exemption —
     * the staker is the actor. ABSENT is the deterministic verdict; a
     * PRESENT answer outside the adapter's contract (3..36 name bytes,
     * rtn_core_nameown_fetch) is this node's adapter broken — a FAULT
     * (the D3 precedent, rtn_delegate2_exec). */
    if (name_gate) {
        const nodus_rt_read_res_t *nr = &reads[2];
        if (!nr->present) return -1;     /* nameless staker              */
        if (nr->value_len < (uint32_t)DNAC_NAME_MIN_LEN ||
            nr->value_len > (uint32_t)DNAC_NAME_MAX_LEN)
            return -2;
    }
    uint8_t vid[64], kh[RTN_KEYRES_KEY_LEN];
    {
        int rc = rtn_stake2_vid(ctx, vid);
        if (rc != 0) return rc;
    }
    if (qgp_sha3_512(c.consensus_pk, DNAC_PUBKEY_SIZE, kh) != 0) return -2;
    if (vr->present) {
        if (vr->value_len != RTN_VAL2_REC_LEN) return -2;   /* own adapter
                                          * out of contract              */
        return -1;                       /* Rule I: the id exists        */
    }
    if (kr->present) {
        if (kr->value_len != RTN_KEYRES_REC_LEN) return -2;
        return -1;                       /* §4: the consensus key is
                                          * reserved by a validator       */
    }
    if (!sr->present) return -1;         /* no active_count row (the
                                          * legacy rule)                  */
    if (sr->value_len != 8) return -2;
    const uint64_t count_old = rtn_get64(sr->value);
    uint64_t count_new = 0;
    if (rtn_add_bounded(count_old, 1, &count_new) != 0) return -1;
    if (count_new > (uint64_t)DNAC_MAX_VALIDATORS)
        return -1;                       /* Rule M (rtn_stake_exec)      */

    /* ── the SIBLING funding leg must be a well-formed SYSFUND call ─── */
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }

    /* ── the §6.3 record (op 13 value) ──────────────────────────────── */
    uint8_t val[RTN_VAL2_REC_LEN];
    memset(val, 0, sizeof(val));
    memcpy(val + RTN_VAL2_ID_OFF, vid, 64);
    memcpy(val + RTN_VAL2_OWNER_OFF, c.owner_fp, 64);
    memcpy(val + RTN_VAL2_CPK_OFF, c.consensus_pk, DNAC_PUBKEY_SIZE);
    /* pending_consensus_pubkey 2592 × 0x00 AND effective epoch 0: the
     * only legal values (§6.3 fields, always zero — no key rotation in
     * HF-6) — memset above */
    rtn_put64(val + RTN_VAL2_SELF_OFF, c.bond);
    /* total / external delegated, the pending commission, the unstake
     * commit, Rule K and the Rule N counter all start at 0 */
    val[RTN_VAL2_COMM_OFF]     = (uint8_t)(c.commission_bps >> 8);
    val[RTN_VAL2_COMM_OFF + 1] = (uint8_t)c.commission_bps;
    val[RTN_VAL2_STATUS_OFF]   = (uint8_t)DNAC_VALIDATOR_ACTIVE;
    rtn_put64(val + RTN_VAL2_SINCE_OFF, ctx->global_height);
    if (!rtn_val2_rec_ok(val, vid))
        return -1;                       /* a height above INT64_MAX     */

    uint8_t kval[RTN_KEYRES_REC_LEN];
    memcpy(kval + RTN_KEYRES_VID_OFF, vid, 64);
    kval[RTN_KEYRES_ROLE_OFF] = (uint8_t)NODUS_V2_KEY_ROLE_ACTIVE;

    /* ── effects, canonical order (kind-major, then op id): CREATE VAL2
     *    (13), CREATE KEYRES (17), SET STATS (7) ──────────────────────── */
    const uint8_t statk[1] = { (uint8_t)RTN_STATS_SEL_ACTIVE };
    uint8_t statv[8];
    rtn_put64(statv, count_new);
    dna_effect_in_t effs[3];
    memset(effs, 0, sizeof(effs));
    effs[0].hdr.op_id = RTN_SYS_OP_VAL2;
    effs[0].hdr.effect_kind = DNA_EFFECT_CREATE;
    effs[0].hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;   /* Rule I backstop */
    effs[0].hdr.key_len = (uint16_t)RTN_VAL2_KEY_LEN;
    effs[0].hdr.value_len = RTN_VAL2_REC_LEN;
    effs[0].key = vid;
    effs[0].value = val;
    effs[1].hdr.op_id = RTN_SYS_OP_KEYRES;
    effs[1].hdr.effect_kind = DNA_EFFECT_CREATE;
    effs[1].hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;   /* §4 backstop     */
    effs[1].hdr.key_len = (uint16_t)RTN_KEYRES_KEY_LEN;
    effs[1].hdr.value_len = RTN_KEYRES_REC_LEN;
    effs[1].key = kh;
    effs[1].value = kval;
    effs[2].hdr.op_id = RTN_SYS_OP_STATS;
    effs[2].hdr.effect_kind = DNA_EFFECT_SET;
    effs[2].hdr.precond_tag = DNA_EFFECT_PRE_EXISTS_VERSION;
    effs[2].hdr.expected_version = count_old;   /* bound to the OBSERVED
                                          * counter (rtn_stake_exec)      */
    effs[2].hdr.key_len = 1;
    effs[2].hdr.value_len = 8;
    effs[2].key = statk;
    effs[2].value = statv;
    if (dna_effect_result_encode(effs, 3, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * SYSTEM — STORAGE_REGISTER (op 7) / STORAGE_EXIT (op 8) — storage
 * reward v1 package B1, under the HF-6 owner/node split (slice 6b-1).
 * Design docs/plans/2026-10-03-hf5-validator-owner-stake-design.md rev 6
 * §11 items 1-5 (call layouts §2, consent §6.1, G11-G13); decisions
 * docs/plans/decisions/2026-10-09-kurultay-16-hf6-storage-summary.md
 * (khan decisions 1 and 3: REGISTER 7299 / EXIT 64 — EXIT 128 since the
 * khan decision of 2026-10-13, Kurultay #18 item 2 —, consent op 3, the
 * re-registration rule, STORAGE_BOND exact in [100k, 1M] NODUS, default
 * 1M; storage identity = the node key, no storage ROTATE) and the
 * storage-reward-v1 records 2026-10-04-storage-reward-approved.md /
 * 2026-10-05-storage-reward-is-for-archive.md for everything §11 keeps.
 * GEN_STORAGE (= the HF-6 generation 4) only: the dispatch gates
 * rtn_gen_storage before any of these runs.
 *
 * Both keep the STAKE envelope: a 2-leg envelope (leg 0 this SYSTEM record
 * leg, leg 1 the CORE SYSFUND funding leg — rtn_sys_stake_shape), the row
 * built FROM the record the mediated read observed and bound to it
 * (CREATE/ABSENT or SET/EXISTS_VHASH), and the sibling SYSFUND call parsed
 * before anything is written. What 6b-1 changed is WHO authorizes:
 *   REGISTER  the call's owner_fp (rtn_sys_owner_auth: kind 1, or kind 3
 *             whose descriptor ADDRESS == owner_fp — a 2-of-3 owner is
 *             legal), decided BEFORE any read (the rtn_stake2_exec
 *             order), PLUS the node's consent: the §6.1 message rebuilt
 *             here with op DNA_VALBIND_OP_STORAGE_REGISTER (3), subject
 *             64 × 0x00, owner = the call's owner_fp, key = the call's
 *             node_pk, chain = ctx->chain_id, expiry from the call —
 *             verified under node_pk with ctx "nodus.valbind.v1" (no raw
 *             fallback; the expiry window is dna_valbind_expiry_ok);
 *   EXIT      the registry ROW's owner_fp (rtn_sys_owner_auth, kind 1 or
 *             3), decided AFTER the read — the UNSTAKE twin: no node
 *             consent (design §11.5: stopping the machine is not an exit).
 * The node key is no longer a signer at all: a stolen node key cannot
 * register, exit or move the bond (G1 / G11), and its funding coins are
 * whoever pays (third-party funding stays legal, design §11.3).
 * ════════════════════════════════════════════════════════════════════ */

/* Defined with the SYSTEM adapter below (the rtn_val_rec_ok shape). */
static int rtn_stor_rec_ok(const uint8_t *v, const uint8_t *key);

/* STORAGE_BOND's vote range is [DNAC_HF6_STORAGE_BOND_MIN, _MAX] (Kurultay
 * #16 khan decision 3), its no-row value DNAC_HF6_STORAGE_BOND_DEFAULT —
 * pinned so a drifted constant cannot leave it, and so the exec's
 * "0 < bond <= INT64_MAX" verdicts can never contradict the exact rule
 * for any value the engine can fill (env_storage_bond range-checks). */
_Static_assert(DNAC_HF6_STORAGE_BOND_DEFAULT >= DNAC_HF6_STORAGE_BOND_MIN &&
                   DNAC_HF6_STORAGE_BOND_DEFAULT <= DNAC_HF6_STORAGE_BOND_MAX &&
                   DNAC_HF6_STORAGE_BOND_MIN > 0 &&
                   DNAC_HF6_STORAGE_BOND_MAX <= (uint64_t)INT64_MAX,
               "the compiled STORAGE_BOND left its vote range");

/**
 * STORAGE_BOND — THE ONE READ of the exact storage registration bond
 * (design rev 6 §11.3 "Bond == STORAGE_BOND(h) tam eşit"): the engine
 * fact ctx->storage_bond, i.e. the committed chain_config param 21
 * (STORAGE_BOND) active at ctx->global_height, or the compiled
 * DNAC_HF6_STORAGE_BOND_DEFAULT with no row (HF-6 slice 8a; the engine's
 * nodus_witness_v2_apply.c env_storage_bond — a read fault, or a stored
 * value outside [MIN, MAX], is a node FAULT, never a default). Pure. 0 is
 * never a value the engine fills: a ctx carrying it is refused as a node
 * fault (-2). @return 0 (*out written) / -2.
 */
static int rtn_storage_bond_at(const nodus_rt_exec_ctx_t *ctx,
                               uint64_t *out) {
    if (ctx->storage_bond == 0) return -2;
    *out = ctx->storage_bond;
    return 0;
}

/* REGISTER: the row (op 8, key node_fp = SHA3-512(call.node_pk),
 * untagged) then the live count (op 9); EXIT: the row only, keyed by the
 * call bytes themselves (the call IS node_fp). Ascending (op_id, key) by
 * construction. */
static int rtn_storage_read_plan(const dna_env_view_t *env,
                                 uint16_t leg_index,
                                 nodus_rt_read_req_t *reqs_out,
                                 uint16_t max_reqs, uint16_t *n_out) {
    const uint32_t op = env->leg[leg_index].runtime_op;
    const uint8_t *p = env->buf + env->call_off[leg_index];
    const uint32_t len = env->leg[leg_index].call_len;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (op == DNA_SYSRULE_STORAGE_REGISTER) {
        rtn_streg2_call_t c;
        if (rtn_streg2_parse(p, len, &c) != 0) return -1;
        if (max_reqs < 2) return -1;
        memset(&reqs_out[0], 0, sizeof(reqs_out[0]));
        reqs_out[0].op_id = RTN_SYS_OP_STOR;
        reqs_out[0].key_len = (uint16_t)RTN_STOR_KEY_LEN;
        if (qgp_sha3_512(c.node_pk, DNAC_PUBKEY_SIZE, reqs_out[0].key) != 0)
            return -2;                   /* hash backend: NODE fault     */
        memset(&reqs_out[1], 0, sizeof(reqs_out[1]));
        reqs_out[1].op_id = RTN_SYS_OP_STORCNT;
        reqs_out[1].key_len = 1;
        reqs_out[1].key[0] = RTN_STORCNT_SEL_LIVE;
        *n_out = 2;
        return 0;
    }
    rtn_stexit2_call_t xc;
    if (rtn_stexit2_parse(p, len, &xc) != 0) return -1;
    if (max_reqs < 1) return -1;
    rtn_req_set(&reqs_out[0], RTN_SYS_OP_STOR, xc.node_fp,
                (uint16_t)RTN_STOR_KEY_LEN);
    *n_out = 1;
    return 0;
}

/**
 * STORAGE_REGISTER (op 7, generation 4) — a storage node enters the
 * registry under an OWNER.
 *
 * Rules (design rev 6 §11.3 / §11.4; storage-reward-v1 rev 2.2 §1 for the
 * cap and the one-row rule), in this order, every refusal a VERDICT (-1)
 * — a pure function of the call bytes, the verified verdict, the engine
 * ctx (height, chain id) and the committed rows:
 *   - the 2-leg shape and the exact 7299-byte call (framing);
 *   - authority: the CALL's owner_fp (rtn_sys_owner_auth, kind 1 or 3;
 *     kind 2 refused), before any read;
 *   - the bond: == STORAGE_BOND(h) (rtn_storage_bond_at — exact, khan
 *     decision 3), AND 0 < bond, AND bond <= INT64_MAX — three explicit
 *     VERDICTs (G13: a zero bond would fault st_release on every node at
 *     the exit's boundary, an unbounded one the mutate side);
 *   - consent: expiry window (dna_valbind_expiry_ok), then the §6.1
 *     message rebuilt with op 3 / zero subject / the call's owner_fp and
 *     node_pk / ctx->chain_id, verified under node_pk (G11);
 *   - one row per node: absent → CREATE; ACTIVE / EXITING → refused;
 *     RELEASED → REVIVED only when x = the observed exit_height satisfies
 *     x > 0, h > x and ⌊(h−1)/E⌋ − ⌊(x−1)/E⌋ >= 2 (design §11.4 — ⇔ h >
 *     B_rel + E, B_rel = E·⌈x/E⌉: the settlement at B_rel + E pays and
 *     counts the row as it then stands, so an earlier revive would hand
 *     the old life's last epoch — reward AND fail_streak — to the new
 *     one). The revive MAY name a different owner than the released row
 *     (khan decision A2, 2026-10-12): the authority is the call's owner,
 *     and the old owner was paid and refunded before the rule lets it in;
 *   - cap admission: refused when the live (ACTIVE + EXITING) row count
 *     already equals NODUS_STORAGE_SET_MAX (256);
 *   - the sibling CORE SYSFUND call well formed.
 * The new row (fresh and revived alike): node_pk, owner_fp (in the
 * payee_fp column), bond, ACTIVE, registered_height = h, exit_height 0,
 * fail_streak 0, grace_until 0. The bond itself is MOVED by the CORE
 * SYSFUND sibling (lock = this call's bond, rtn_sys_call_flow) into the
 * bucket the supply equation counts (claims.c storage_bonds) — from
 * whoever funds it (design §11.3: third-party funding is open; the bond
 * is owner_fp's).
 * @return 0 / -1 verdict / -2 node fault.
 */
static int rtn_storage_register_exec(const dna_env_view_t *env,
                                     uint16_t leg_index, int gen6,
                                     const nodus_rt_exec_ctx_t *ctx,
                                     const nodus_rt_read_res_t *reads,
                                     uint16_t n_reads,
                                     uint8_t *res_out, size_t res_cap,
                                     size_t *res_len_out) {
    static const uint8_t zero_subject[DNA_VALBIND_SUBJECT_LEN] = { 0 };
    rtn_streg2_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_streg2_parse(env->buf + env->call_off[leg_index],
                         env->leg[leg_index].call_len, &c) != 0)
        return -1;

    /* ── authority: the call's owner_fp (§11.3 → §1.3), before any read */
    {
        int arc = rtn_sys_owner_auth(env, leg_index, ctx, c.owner_fp);
        if (arc != 0) return arc;        /* not the owner (-1 / -3)      */
    }

    /* ── the bond: exact, and both INTEGER ends (G13) ───────────────── */
    {
        uint64_t want = 0;
        if (rtn_storage_bond_at(ctx, &want) != 0)
            return -2;                   /* engine fact absent: NODE fault */
        if (c.bond != want)
            return -1;                   /* §11.3: not STORAGE_BOND(h)   */
    }
    if (c.bond == 0)
        return -1;                       /* §11.3: 0 < bond              */
    if (c.bond > (uint64_t)INT64_MAX)
        return -1;                       /* §11.3: the INTEGER bound, a
                                          * VERDICT (never the mutate
                                          * side's node fault)            */

    /* ── node consent (§11.3, §6.1 with op 3) ──────────────────────── */
    const uint64_t H = ctx->global_height;
    if (!dna_valbind_expiry_ok(H, c.consent_expiry))
        return -1;                       /* expired, or > 720 ahead      */
    if (!ctx->chain_id) return -2;
    {
        uint8_t msg[DNA_VALBIND_MSG_LEN];
        if (dna_valbind_consent_msg(msg, ctx->chain_id,
                                    DNA_VALBIND_OP_STORAGE_REGISTER,
                                    zero_subject, c.owner_fp, c.node_pk,
                                    c.consent_expiry) != 0)
            return -2;                   /* every argument is well formed
                                          * by construction (op 3 with a
                                          * zero subject): a refusal is
                                          * this node's codec broken     */
        if (dna_valbind_consent_verify(c.consent_sig, DNA_VALBIND_SIG_LEN,
                                       msg) != 0)
            return -1;                   /* no consent from that node key
                                          * for this owner / chain / op /
                                          * expiry                       */
    }

    /* ── mediated reads (the plan's order: STOR, STORCNT) ───────────── */
    if (n_reads != 2 || !reads) return -2;
    if (!reads[1].present || reads[1].value_len != 8)
        return -2;                       /* a COUNT always answers 8 B:
                                          * own adapter out of contract  */
    uint8_t node_fp[64];
    if (qgp_sha3_512(c.node_pk, DNAC_PUBKEY_SIZE, node_fp) != 0)
        return -2;                       /* hash backend: NODE fault     */
    int revive = 0;
    if (reads[0].present) {
        const nodus_rt_read_res_t *sr = &reads[0];
        if (sr->value_len != RTN_STOR_REC_LEN) return -2;   /* own adapter
                                          * out of contract: node fault  */
        if (memcmp(sr->value + RTN_STOR_PK_OFF, c.node_pk,
                   DNAC_PUBKEY_SIZE) != 0)
            return -2;                   /* row/key disagreement: fault  */
        if (sr->value[RTN_STOR_STATUS_OFF] != DNA_V2_STORAGE_RELEASED)
            return -1;                   /* ACTIVE / EXITING: one row per
                                          * node, re-register only from
                                          * RELEASED                     */
        if (!rtn_stor_rec_ok(sr->value, node_fp)) return -1;   /* write-
                                          * frozen malformed row         */
        /* §11.4 — the re-registration rule. x > 0 and H > x are checked
         * FIRST, so x − 1 and H − 1 cannot wrap and the floor difference
         * is >= 0 */
        const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
        const uint64_t x = rtn_get64(sr->value + RTN_STOR_EXITH_OFF);
        if (x == 0 || H <= x)
            return -1;                   /* a RELEASED row without an
                                          * exit height, or no later     */
        if ((H - 1u) / E - (x - 1u) / E < 2u)
            return -1;                   /* h <= B_rel + E: the old life's
                                          * last settlement has not run  */
        revive = 1;
    }
    /* cap: ACTIVE + EXITING == the generation's member cap - 256 up to
     * generation 5 (the historical NODUS_STORAGE_SET_MAX), 1024 from
     * generation 6 (HF-9 plan §8.7; the cap is passed in, not the compile
     * maximum of the buffers) */
    if (rtn_get64(reads[1].value) >=
        (gen6 ? (uint64_t)DNA_V2_STORAGE_SET_LIMIT_GEN6
              : (uint64_t)NODUS_STORAGE_SET_MAX))
        return -1;

    /* ── the SIBLING funding leg must be a well-formed SYSFUND call ─── */
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }

    /* ── the canonical record (fresh AND revived: the same bytes) ────── */
    uint8_t rec[RTN_STOR_REC_LEN];
    memset(rec, 0, sizeof(rec));
    memcpy(rec + RTN_STOR_PK_OFF, c.node_pk, DNAC_PUBKEY_SIZE);
    memcpy(rec + RTN_STOR_OWNER_OFF, c.owner_fp, 64);
    rtn_put64(rec + RTN_STOR_BOND_OFF, c.bond);
    rec[RTN_STOR_STATUS_OFF] = DNA_V2_STORAGE_ACTIVE;
    rtn_put64(rec + RTN_STOR_REGH_OFF, ctx->global_height);
    /* exit_height stays 0; fail_streak stays 0; grace_until stays 0 — a
     * (re-)registration is a fresh record (a revived node's first
     * segments are all new to it, so the K9 grace of the next storage
     * boundary covers it; K5 returns a skipped member on its own) */
    if (!rtn_stor_rec_ok(rec, node_fp)) return -1;   /* e.g. a height
                                          * past the INTEGER bound: the
                                          * VERDICT class, never first the
                                          * mutate-side fault            */

    dna_effect_in_t eff;
    memset(&eff, 0, sizeof(eff));
    if (revive) {
        if (rtn_row_set_eff(&eff, RTN_SYS_OP_STOR, &reads[0],
                            RTN_STOR_REC_LEN, node_fp,
                            (uint16_t)RTN_STOR_KEY_LEN, rec) != 0)
            return -2;
    } else {
        eff.hdr.op_id = RTN_SYS_OP_STOR;
        eff.hdr.effect_kind = DNA_EFFECT_CREATE;
        eff.hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;   /* one-row backstop */
        eff.hdr.key_len = (uint16_t)RTN_STOR_KEY_LEN;
        eff.hdr.value_len = RTN_STOR_REC_LEN;
        eff.key = node_fp;
        eff.value = rec;
    }
    if (dna_effect_result_encode(&eff, 1, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/**
 * STORAGE_EXIT (op 8, generation 4) — the OWNER takes a storage node out.
 *
 * Rules (design rev 6 §11.5; storage-reward-v1 rev 2.2 §1 / F3), in this
 * order: the 2-leg shape and the exact 128-byte call (node_fp, the
 * registry key, ‖ owner_fp); the row must exist (-1) and be well formed
 * (rtn_stor_rec_ok, -1); the call's owner_fp must EQUAL the ROW's owner_fp
 * (-1 — khan decision 2026-10-13, Kurultay #18 item 2 "C2") and authorizes
 * (rtn_sys_owner_auth, kind 1 or 3 — the node key is NOT a signer, and no
 * node consent is asked: the UNSTAKE twin); the row must be ACTIVE
 * (EXITING or RELEASED refuses — this is also the duplicate-exit
 * refusal); the sibling SYSFUND call well formed. The row becomes EXITING
 * with exit_height = the executing height, every other column unchanged
 * (SET bound to the observed record). The funding leg is fee-only
 * (rtn_sys_call_flow: lock = release = 0) — NO value moves in this block.
 * Stopping the machine is not an exit (§11.5): the bond stays locked.
 *
 * THE RELEASE STEP IS NOT HERE: at the next epoch boundary B the node
 * leaves the frozen storage set (only ACTIVE rows are frozen), and the
 * storage boundary (nodus_witness_v2_storage.c step 3, package B2a)
 * releases the bond as ONE locked UTXO to the row's owner (the payee_fp
 * column) with unlock = B + 12·E (F3), identity
 * dna_v2_storage_exit_id(chain_id, B, node_fp) /
 * dna_v2_storage_exit_nullifier (kind 0x11, out index 201), and sets the
 * row RELEASED — which removes the bond from the supply term (claims.c
 * storage_bonds) exactly as the UTXO adds it back. fail_streak and
 * grace_until are copied unchanged.
 * @return 0 / -1 verdict / -2 node fault.
 */
static int rtn_storage_exit_exec(const dna_env_view_t *env,
                                 uint16_t leg_index,
                                 const nodus_rt_exec_ctx_t *ctx,
                                 const nodus_rt_read_res_t *reads,
                                 uint16_t n_reads,
                                 uint8_t *res_out, size_t res_cap,
                                 size_t *res_len_out) {
    rtn_stexit2_call_t xc;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_stexit2_parse(env->buf + env->call_off[leg_index],
                          env->leg[leg_index].call_len, &xc) != 0)
        return -1;
    const uint8_t *node_fp = xc.node_fp;

    /* ── the mediated read (the plan's only one: STOR by the call) ──── */
    if (n_reads != 1 || !reads) return -2;
    const nodus_rt_read_res_t *sr = &reads[0];
    if (!sr->present) return -1;         /* not a registered node        */
    if (sr->value_len != RTN_STOR_REC_LEN) return -2;
    {
        uint8_t kfp[64];
        if (qgp_sha3_512(sr->value + RTN_STOR_PK_OFF, DNAC_PUBKEY_SIZE,
                         kfp) != 0)
            return -2;                   /* hash backend: NODE fault     */
        if (memcmp(kfp, node_fp, 64) != 0)
            return -2;                   /* row/key disagreement: fault  */
    }
    if (!rtn_stor_rec_ok(sr->value, node_fp)) return -1;   /* write-frozen
                                          * malformed row                */

    /* ── authority: the call's owner, which must be the COMMITTED row's
     *    owner (§11.5; C2) ─────────────────────────────────────────── */
    if (memcmp(xc.owner_fp, sr->value + RTN_STOR_OWNER_OFF, 64) != 0)
        return -1;                       /* the call names another owner
                                          * than the committed row (C2)  */
    {
        int arc = rtn_sys_owner_auth(env, leg_index, ctx, xc.owner_fp);
        if (arc != 0) return arc;        /* not the owner (-1 / -3)      */
    }

    if (sr->value[RTN_STOR_STATUS_OFF] != DNA_V2_STORAGE_ACTIVE)
        return -1;                       /* exit only from ACTIVE: a
                                          * repeated exit refuses here   */
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }

    uint8_t rec[RTN_STOR_REC_LEN];
    memcpy(rec, sr->value, RTN_STOR_REC_LEN);
    rec[RTN_STOR_STATUS_OFF] = DNA_V2_STORAGE_EXITING;
    rtn_put64(rec + RTN_STOR_EXITH_OFF, ctx->global_height);
    if (!rtn_stor_rec_ok(rec, node_fp)) return -1;

    dna_effect_in_t eff;
    memset(&eff, 0, sizeof(eff));
    if (rtn_row_set_eff(&eff, RTN_SYS_OP_STOR, sr, RTN_STOR_REC_LEN,
                        node_fp, (uint16_t)RTN_STOR_KEY_LEN, rec) != 0)
        return -2;
    if (dna_effect_result_encode(&eff, 1, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * SYSTEM — STORAGE_REPORT (op 9) — archive reward, package B2a. Design
 * docs/plans/2026-10-04-storage-reward-v1-design.md rev 2.2 §4 (kept by
 * rev 4 §5); call bytes docs/plans/2026-10-04-storage-reward-bytes.md
 * item 3. GEN_STORAGE only.
 *
 * A seated validator of snapshot(H) attests, after the epoch (H, H+E]
 * ends, which members of storage_set(H) passed its off-chain probe. The
 * envelope: ONE SYSTEM leg, fee_amount 0 (no SYSTEM fee sink exists —
 * the CHAIN_CONFIG precedent; all-SYSTEM envelopes are exempt from the
 * HF-1 gas price), auth_kind 1 with EXACTLY one verified signer whose
 * fingerprint is SHA3-512 of snapshot(H).entries[seat].pubkey (the
 * consensus key of that seat — keyed by (H, seat); HF-6 has no key
 * rotation, so it is also the row's key).
 *
 * Pure parse rules (read plan AND exec): call 78..110 bytes, exact;
 * bitmap_len <= 32; H a boundary (H % E == 0, H >= E); the applying
 * height h inside the WINDOW (H+E, H+E+floor(E/2)] (checked adds) — an
 * exec rule, so CheckTx at tip+1 judges the same.
 * Read rules (exec): storage_set(H) exists and its S(H) equals the
 * call's; bitmap_len == ceil(count/8) and the unused high bits of the
 * last byte are zero; seat < |snapshot(H)| and the signer is that seat;
 * no committed report for (H, seat) yet (first applied wins; the CREATE
 * / ABSENT precondition is the backstop). The reporter's own bit about
 * itself (when its node key is also a storage member) is accepted and
 * IGNORED at settlement (F2, nodus_witness_v2_storage.c).
 * Every refusal is a VERDICT (-1); -2 only for this node's own faults.
 * ════════════════════════════════════════════════════════════════════ */

typedef struct {
    uint64_t       h;
    uint32_t       seat;
    const uint8_t *set_hash;             /* [64]                         */
    uint16_t       bitmap_len;
    const uint8_t *bitmap;
} rtn_strep_call_t;

/* Parse + every rule that needs no read. @return 0 / -1. */
static int rtn_strep_static(const dna_env_view_t *env, uint16_t leg_index,
                            int gen6, const nodus_rt_exec_ctx_t *ctx,
                            rtn_strep_call_t *c) {
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    if (env->leg_count != 1 || leg_index != 0) return -1;
    if (env->leg[leg_index].auth_kind != NODUS_RT_AUTHKIND_DSA87_MULTI_V1)
        return -1;
    if (env->fee_amount != 0) return -1;     /* no SYSTEM fee sink      */
    /* the generation's report limits (HF-9 §8.7): bitmap 0..32, call
     * 78..110 up to generation 5; bitmap 0..128, call 78..206 from 6 */
    const uint32_t bm_lim = gen6 ? DNA_V2_STORAGE_BITMAP_LIMIT_GEN6
                                 : DNA_V2_STORAGE_BITMAP_MAX;
    const uint32_t len = env->leg[leg_index].call_len;
    if (len < RTN_STREP_FIXED_LEN || len > RTN_STREP_FIXED_LEN + bm_lim)
        return -1;
    const uint8_t *p = env->buf + env->call_off[leg_index];
    c->h = rtn_get64(p);
    c->seat = rtn_get32(p + 8);
    c->set_hash = p + 12;
    c->bitmap_len = rtn_get16(p + 76);
    c->bitmap = p + RTN_STREP_FIXED_LEN;
    if (c->bitmap_len > bm_lim) return -1;
    if (len != RTN_STREP_FIXED_LEN + (uint32_t)c->bitmap_len) return -1;
    if (c->h == 0 || (c->h % E) != 0) return -1;   /* a boundary H      */
    uint64_t open = 0, close = 0;
    if (dna_ck_add_u64(c->h, E, &open) != 0 ||
        dna_ck_add_u64(open, E / 2, &close) != 0)
        return -1;
    if (!(ctx->global_height > open && ctx->global_height <= close))
        return -1;                           /* outside the WINDOW       */
    return 0;
}

/* Reads (ascending (op_id, key)): [0] STSET(H) [1] SNAPSEAT(H, seat)
 * [2] STREP(H, seat). */
static int rtn_strep_read_plan(const dna_env_view_t *env,
                               uint16_t leg_index, int gen6,
                               const nodus_rt_exec_ctx_t *ctx,
                               nodus_rt_read_req_t *reqs_out,
                               uint16_t max_reqs, uint16_t *n_out) {
    rtn_strep_call_t c;
    if (rtn_strep_static(env, leg_index, gen6, ctx, &c) != 0) return -1;
    if (max_reqs < 3) return -1;
    memset(reqs_out, 0, 3 * sizeof(reqs_out[0]));
    reqs_out[0].op_id = RTN_SYS_OP_STSET;
    reqs_out[0].key_len = (uint16_t)RTN_STSET_KEY_LEN;
    rtn_put64(reqs_out[0].key, c.h);
    reqs_out[1].op_id = RTN_SYS_OP_SNAPSEAT;
    reqs_out[1].key_len = (uint16_t)RTN_STREP_KEY_LEN;
    rtn_put64(reqs_out[1].key, c.h);
    rtn_put32(reqs_out[1].key + 8, c.seat);
    reqs_out[2].op_id = RTN_SYS_OP_STREP;
    reqs_out[2].key_len = (uint16_t)RTN_STREP_KEY_LEN;
    memcpy(reqs_out[2].key, reqs_out[1].key, RTN_STREP_KEY_LEN);
    *n_out = 3;
    return 0;
}

static int rtn_strep_exec(const dna_env_view_t *env, uint16_t leg_index,
                          int gen6, const nodus_rt_exec_ctx_t *ctx,
                          const nodus_rt_read_res_t *reads,
                          uint16_t n_reads,
                          uint8_t *res_out, size_t res_cap,
                          size_t *res_len_out) {
    rtn_strep_call_t c;
    if (rtn_strep_static(env, leg_index, gen6, ctx, &c) != 0) return -1;
    if (!ctx->auth || ctx->auth->n_signers != 1)
        return NODUS_RT_REFUSE_AUTHBIND;     /* reads the verdict (Z-04)  */
    if (n_reads != 3 || !reads) return -2;

    /* ── storage_set(H): exists, S(H) matches, bitmap shape ───────── */
    const nodus_rt_read_res_t *sr = &reads[0];
    if (!sr->present) return -1;             /* no frozen set at H      */
    if (sr->value_len != RTN_STSET_VAL_LEN) return -2;
    if (memcmp(sr->value, c.set_hash, 64) != 0) return -1;
    const uint32_t count = rtn_get32(sr->value + 64);
    /* the set's member limit is its generation's (256 / 1024) */
    if (count > (gen6 ? DNA_V2_STORAGE_SET_LIMIT_GEN6
                      : DNA_V2_STORAGE_SET_MAX))
        return -2;
    if ((uint32_t)c.bitmap_len != (count + 7u) / 8u) return -1;
    if ((count % 8u) != 0 && c.bitmap_len > 0 &&
        (c.bitmap[c.bitmap_len - 1] >> (count % 8u)) != 0)
        return -1;                           /* unused high bits set     */

    /* ── the seat and its consensus key ───────────────────────────── */
    const nodus_rt_read_res_t *kr = &reads[1];
    if (!kr->present) return -1;             /* seat not in snapshot(H)  */
    if (kr->value_len != (uint32_t)DNAC_PUBKEY_SIZE) return -2;
    {
        uint8_t fp[64];
        if (qgp_sha3_512(kr->value, DNAC_PUBKEY_SIZE, fp) != 0) return -2;
        if (memcmp(fp, ctx->auth->signer_fp[0], 64) != 0)
            return NODUS_RT_REFUSE_AUTHBIND;   /* the signer is not the
                                          * seat's key (reads the
                                          * verdict, Z-04)               */
    }

    /* ── first applied (H, seat) wins ─────────────────────────────── */
    if (reads[2].present) return -1;

    uint8_t key[RTN_STREP_KEY_LEN], val[RTN_STREP_VAL_CAP];
    rtn_put64(key, c.h);
    rtn_put32(key + 8, c.seat);
    memcpy(val, c.set_hash, 64);
    val[64] = (uint8_t)(c.bitmap_len >> 8);
    val[65] = (uint8_t)c.bitmap_len;
    if (c.bitmap_len > 0)
        memcpy(val + RTN_STREP_VAL_MIN, c.bitmap, c.bitmap_len);

    dna_effect_in_t eff;
    memset(&eff, 0, sizeof(eff));
    eff.hdr.op_id = RTN_SYS_OP_STREP;
    eff.hdr.effect_kind = DNA_EFFECT_CREATE;
    eff.hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;   /* first-wins backstop */
    eff.hdr.key_len = (uint16_t)RTN_STREP_KEY_LEN;
    eff.hdr.value_len = RTN_STREP_VAL_MIN + (uint32_t)c.bitmap_len;
    eff.key = key;
    eff.value = val;
    if (dna_effect_result_encode(&eff, 1, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * HF-11 — DNA_SYSRULE_GOV_PROPOSE / DNA_SYSRULE_GOV_VOTE (plan docs/plans/
 * approved/2026-12-09-hf11.md §2.5 steps 1, 1a, 2). Both exist from the
 * GOV generation (8) on: the descriptor owns them only there, and the two
 * hook entries below refuse them under any earlier generation as the
 * second line.
 *
 * Shape (both): a single-leg SYSTEM envelope, fee 0 (no SYSTEM fee sink
 * exists — the CHAIN_CONFIG / STORAGE_REPORT rule), auth kind 1 with
 * EXACTLY ONE signer whose fingerprint is SHA3-512 of the consensus key of
 * seat `seat` in the governing snapshot (the STORAGE_REPORT seat rule:
 * snapshot(epoch of height-1), read through the SNAPSEAT mediated read). A
 * seat that is not in the snapshot, or a signer that is not the seat's key,
 * refuses. Every refusal is a VERDICT (-1 / NODUS_RT_REFUSE_AUTHBIND); -2
 * only for this node's own faults.
 *
 * Calls (layout: the header block at RTN_GOVPROP_CALL_LEN):
 *   GOV_PROPOSE 45 B = the CHAIN_CONFIG call v2 ‖ seat u32 BE
 *   GOV_VOTE    17 B = param_id u32 BE ‖ effective u64 BE ‖ option u8 ‖
 *                      seat u32 BE
 * ════════════════════════════════════════════════════════════════════ */

typedef struct {
    rtn_cc_call_t cc;
    uint32_t      seat;
} rtn_govprop_call_t;

typedef struct {
    uint32_t param_id;
    uint64_t effective;
    uint8_t  option;
    uint32_t seat;
} rtn_govvote_call_t;

/** Is the judging runtime the GOV generation or later? A NULL or synthetic
 *  runtime reads as an earlier generation (the rtn_gen_storage rule). */
static int rtn_gen_gov(const nodus_domain_runtime_t *rt) {
    return rt != NULL && rt->generation >= NODUS_RT_GEN_GOV;
}

static int rtn_govprop_parse(const dna_env_view_t *env, uint16_t leg,
                             rtn_govprop_call_t *c) {
    const uint8_t *p = env->buf + env->call_off[leg];
    if (env->leg[leg].call_len != RTN_GOVPROP_CALL_LEN) return -1;
    c->cc.param_id     = p[0];
    c->cc.new_value    = rtn_get64(p + 1);
    c->cc.effective    = rtn_get64(p + 9);
    c->cc.nonce        = rtn_get64(p + 17);
    c->cc.signed_at    = rtn_get64(p + 25);
    c->cc.valid_before = rtn_get64(p + 33);
    c->seat            = rtn_get32(p + RTN_CC_CALL_LEN);
    return 0;
}

static int rtn_govvote_parse(const dna_env_view_t *env, uint16_t leg,
                             rtn_govvote_call_t *c) {
    const uint8_t *p = env->buf + env->call_off[leg];
    if (env->leg[leg].call_len != RTN_GOVVOTE_CALL_LEN) return -1;
    c->param_id  = rtn_get32(p);
    c->effective = rtn_get64(p + 4);
    c->option    = p[12];
    c->seat      = rtn_get32(p + 13);
    return 0;
}

/* The rules both ops share that need no read: single leg, kind-1 auth, fee
 * 0, a height with a governing snapshot. `*egov` = the epoch key of the
 * governing snapshot of this block (floor((height - 1) / E) * E: the
 * snapshot nodus_committee_get_for_block serves for height - 1). Epoch 0
 * has no stored snapshot (SNAPSEAT answers absent for 0), so a vote cannot
 * be cast in the first epoch — refused here rather than by an empty read.
 * @return 0 / -1. */
static int rtn_gov_shape(const dna_env_view_t *env, uint16_t leg_index,
                         const nodus_rt_exec_ctx_t *ctx, uint64_t *egov) {
    if (env->leg_count != 1 || leg_index != 0) return -1;
    if (env->leg[leg_index].auth_kind != NODUS_RT_AUTHKIND_DSA87_MULTI_V1)
        return -1;
    if (env->fee_amount != 0) return -1;     /* no SYSTEM fee sink        */
    if (ctx->global_height < 2) return -1;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    *egov = ((ctx->global_height - 1u) / E) * E;
    if (*egov == 0) return -1;
    return 0;
}

/* The seat check both execs run on the SNAPSEAT answer: the seat exists and
 * the verified single signer IS that seat's consensus key. The signer's
 * fingerprint is the voter / proposer identity written to the rows.
 * @return 0 / -1 (seat absent) / NODUS_RT_REFUSE_AUTHBIND (signer is not
 * the seat's key) / -2 (this node's fault). */
static int rtn_gov_seat_check(const nodus_rt_exec_ctx_t *ctx,
                              const nodus_rt_read_res_t *seat_read) {
    if (!ctx->auth || ctx->auth->n_signers != 1)
        return NODUS_RT_REFUSE_AUTHBIND;
    if (!seat_read->present) return -1;      /* seat not in the snapshot  */
    if (seat_read->value_len != (uint32_t)DNAC_PUBKEY_SIZE) return -2;
    uint8_t fp[64];
    if (qgp_sha3_512(seat_read->value, DNAC_PUBKEY_SIZE, fp) != 0) return -2;
    if (memcmp(fp, ctx->auth->signer_fp[0], 64) != 0)
        return NODUS_RT_REFUSE_AUTHBIND;
    return 0;
}

/* Reads, ascending (op_id, key): [0] CC(history key probe) [1] SNAPSEAT
 * [2] GOVOPEN(proposer) [3] CCIDCNT(param id). */
static int rtn_govprop_read_plan(const dna_env_view_t *env,
                                 uint16_t leg_index,
                                 const nodus_rt_exec_ctx_t *ctx,
                                 nodus_rt_read_req_t *reqs_out,
                                 uint16_t max_reqs, uint16_t *n_out) {
    rtn_govprop_call_t c;
    uint64_t egov = 0;
    if (rtn_gov_shape(env, leg_index, ctx, &egov) != 0) return -1;
    if (rtn_govprop_parse(env, leg_index, &c) != 0) return -1;
    if (!ctx->auth || ctx->auth->n_signers != 1)
        return NODUS_RT_REFUSE_AUTHBIND;
    if (max_reqs < 4) return -1;
    uint8_t hk[RTN_CC_KEY_LEN], sk[RTN_STREP_KEY_LEN], ik[RTN_CCIDCNT_KEY_LEN];
    rtn_put32(hk, (uint32_t)c.cc.param_id);
    rtn_put64(hk + 4, c.cc.effective);
    rtn_put64(sk, egov);
    rtn_put32(sk + 8, c.seat);
    rtn_put32(ik, (uint32_t)c.cc.param_id);
    rtn_req_set(&reqs_out[0], RTN_SYS_OP_CC, hk, (uint16_t)sizeof(hk));
    rtn_req_set(&reqs_out[1], RTN_SYS_OP_SNAPSEAT, sk, (uint16_t)sizeof(sk));
    rtn_req_set(&reqs_out[2], RTN_SYS_OP_GOVOPEN, ctx->auth->signer_fp[0], 64);
    rtn_req_set(&reqs_out[3], RTN_SYS_OP_CCIDCNT, ik, (uint16_t)sizeof(ik));
    *n_out = 4;
    return 0;
}

static int rtn_govprop_exec(const nodus_domain_runtime_t *rt,
                            const dna_env_view_t *env, uint16_t leg_index,
                            const nodus_rt_exec_ctx_t *ctx,
                            const nodus_rt_read_res_t *reads,
                            uint16_t n_reads,
                            uint8_t *res_out, size_t res_cap,
                            size_t *res_len_out) {
    rtn_govprop_call_t c;
    uint64_t egov = 0;
    if (rtn_gov_shape(env, leg_index, ctx, &egov) != 0) return -1;
    if (rtn_govprop_parse(env, leg_index, &c) != 0) return -1;
    if (n_reads != 4 || !reads) return -2;
    int rc = rtn_gov_seat_check(ctx, &reads[1]);
    if (rc != 0) return rc;
    if (!reads[2].present || reads[2].value_len != 8 ||
        !reads[3].present || reads[3].value_len != 8)
        return -2;

    /* ── step 1a (iii): the admission rules in the plan's order, judged on
     * the BLOCK-START generation (rt->generation: the item loop runs before
     * the edge phases) over the engine's unmetered facts — the CHAIN_CONFIG
     * exec's own fact set, so a defined id is judged exactly as the
     * committee-approved path judges it ── */
    nodus_cc_state_facts_t facts;
    memset(&facts, 0, sizeof(facts));
    facts.hf2_active = ctx->hf2_active;
    facts.hf3_active = ctx->hf3_active;
    facts.gas_price_on = ctx->gas_price_on;
    facts.ruleset_gen2_voted = ctx->ruleset_gen2_voted;
    facts.evm_active_voted = ctx->evm_active_voted;
    facts.ruleset_gen_storage_voted = ctx->ruleset_gen_storage_voted;
    facts.ruleset_gen_roles_voted = ctx->ruleset_gen_roles_voted;
    facts.ruleset_gen_roots_voted = ctx->ruleset_gen_roots_voted;
    facts.mldsa_active_voted = ctx->mldsa_active_voted;
    facts.ruleset_gen_trie_voted = ctx->ruleset_gen_trie_voted;
    facts.ruleset_gen_slash_voted = ctx->ruleset_gen_slash_voted;
    facts.ruleset_gen_gov_voted = ctx->ruleset_gen_gov_voted;
    /* the ONE fact only this path hands over: setting 28 defined at this
     * block's height (the CHAIN_CONFIG exec below does not, so the
     * committee-approved path refuses 28 at every height) */
    facts.storage_limit_defined = ctx->storage_limit_defined;
    facts.chain_initial_height = ctx->chain_initial_height;
    facts.judging_generation = rt ? rt->generation : 0u;
    if (nodus_gov_propose_rules(c.cc.param_id, c.cc.new_value,
                                c.cc.signed_at, c.cc.valid_before,
                                c.cc.effective, c.cc.nonce, &facts,
                                rtn_get64(reads[3].value)) != 0)
        return -1;
    const uint64_t H = ctx->global_height;
    if (H > c.cc.valid_before) return -1;            /* freshness (CC-G)  */
    /* (3) the history key (param_id, effective): an existing row refuses */
    if (reads[0].present) return -1;
    /* Q-16: at most DNAC_GOV_MAX_OPEN_PER_PROPOSER open proposals */
    if (rtn_get64(reads[2].value) >= (uint64_t)DNAC_GOV_MAX_OPEN_PER_PROPOSER)
        return -1;

    /* (4) the proposal row: CREATE + PRE_ABSENT keyed by (param_id,
     * effective) — the first proposal reserves the key; an occupied key is
     * the adapter's PRECOND_EXISTS, a verdict */
    uint8_t key[RTN_GOVPROP_KEY_LEN], val[RTN_GOVPROP_VAL_LEN];
    rtn_put32(key, (uint32_t)c.cc.param_id);
    rtn_put64(key + 4, c.cc.effective);
    rtn_put64(val, c.cc.new_value);
    rtn_put64(val + RTN_GOVPROP_HEIGHT_OFF, H);
    rtn_put64(val + RTN_GOVPROP_NONCE_OFF, c.cc.nonce);
    memcpy(val + RTN_GOVPROP_PROPOSER_OFF, ctx->auth->signer_fp[0], 64);
    memcpy(val + RTN_GOVPROP_INTENT_OFF, ctx->intent_id, 64);
    val[RTN_GOVPROP_STATUS_OFF] = (uint8_t)DNAC_GOV_STATUS_OPEN;

    dna_effect_in_t eff;
    memset(&eff, 0, sizeof(eff));
    eff.hdr.op_id = RTN_SYS_OP_GOVPROP;
    eff.hdr.effect_kind = DNA_EFFECT_CREATE;
    eff.hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;
    eff.hdr.key_len = RTN_GOVPROP_KEY_LEN;
    eff.hdr.value_len = RTN_GOVPROP_VAL_LEN;
    eff.key = key;
    eff.value = val;
    if (dna_effect_result_encode(&eff, 1, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* Reads, ascending (op_id, key): [0] SNAPSEAT [1] GOVPROP(proposal)
 * [2] GOVVOTE(proposal, voter). */
static int rtn_govvote_read_plan(const dna_env_view_t *env,
                                 uint16_t leg_index,
                                 const nodus_rt_exec_ctx_t *ctx,
                                 nodus_rt_read_req_t *reqs_out,
                                 uint16_t max_reqs, uint16_t *n_out) {
    rtn_govvote_call_t c;
    uint64_t egov = 0;
    if (rtn_gov_shape(env, leg_index, ctx, &egov) != 0) return -1;
    if (rtn_govvote_parse(env, leg_index, &c) != 0) return -1;
    if (c.param_id > 255u) return -1;        /* ids are one byte          */
    if (c.option < DNAC_GOV_OPT_YES || c.option > DNAC_GOV_OPT_NO_WITH_VETO)
        return -1;
    if (!ctx->auth || ctx->auth->n_signers != 1)
        return NODUS_RT_REFUSE_AUTHBIND;
    if (max_reqs < 3) return -1;
    uint8_t sk[RTN_STREP_KEY_LEN], pk[RTN_GOVPROP_KEY_LEN];
    uint8_t vk[RTN_GOVVOTE_KEY_LEN];
    rtn_put64(sk, egov);
    rtn_put32(sk + 8, c.seat);
    rtn_put32(pk, c.param_id);
    rtn_put64(pk + 4, c.effective);
    memcpy(vk, pk, RTN_GOVPROP_KEY_LEN);
    memcpy(vk + RTN_GOVPROP_KEY_LEN, ctx->auth->signer_fp[0], 64);
    rtn_req_set(&reqs_out[0], RTN_SYS_OP_SNAPSEAT, sk, (uint16_t)sizeof(sk));
    rtn_req_set(&reqs_out[1], RTN_SYS_OP_GOVPROP, pk, (uint16_t)sizeof(pk));
    rtn_req_set(&reqs_out[2], RTN_SYS_OP_GOVVOTE, vk, (uint16_t)sizeof(vk));
    *n_out = 3;
    return 0;
}

static int rtn_govvote_exec(const dna_env_view_t *env, uint16_t leg_index,
                            const nodus_rt_exec_ctx_t *ctx,
                            const nodus_rt_read_res_t *reads,
                            uint16_t n_reads,
                            uint8_t *res_out, size_t res_cap,
                            size_t *res_len_out) {
    rtn_govvote_call_t c;
    uint64_t egov = 0;
    if (rtn_gov_shape(env, leg_index, ctx, &egov) != 0) return -1;
    if (rtn_govvote_parse(env, leg_index, &c) != 0) return -1;
    if (c.param_id > 255u) return -1;
    if (c.option < DNAC_GOV_OPT_YES || c.option > DNAC_GOV_OPT_NO_WITH_VETO)
        return -1;
    if (n_reads != 3 || !reads) return -2;
    int rc = rtn_gov_seat_check(ctx, &reads[0]);
    if (rc != 0) return rc;

    /* the proposal must exist, be OPEN and still take votes: proposal
     * height < h <= proposal height + window (cosmos x/gov/keeper/vote.go
     * :17-25 "only while in the voting period", in blocks) */
    const nodus_rt_read_res_t *pr = &reads[1];
    if (!pr->present) return -1;
    if (pr->value_len != RTN_GOVPROP_VAL_LEN) return -2;
    if (pr->value[RTN_GOVPROP_STATUS_OFF] != DNAC_GOV_STATUS_OPEN) return -1;
    const uint64_t ph = rtn_get64(pr->value + RTN_GOVPROP_HEIGHT_OFF);
    uint64_t close_h = 0;
    if (dna_ck_add_u64(ph, (uint64_t)DNAC_GOV_WINDOW_BLOCKS, &close_h) != 0)
        return -1;
    const uint64_t H = ctx->global_height;
    if (!(H > ph && H <= close_h)) return -1;
    /* one vote per voter per proposal (operator Q-8): a second is refused */
    if (reads[2].present) return -1;

    uint8_t key[RTN_GOVVOTE_KEY_LEN], val[RTN_GOVVOTE_VAL_LEN];
    rtn_put32(key, c.param_id);
    rtn_put64(key + 4, c.effective);
    memcpy(key + RTN_GOVPROP_KEY_LEN, ctx->auth->signer_fp[0], 64);
    val[0] = c.option;
    rtn_put64(val + 1, H);

    dna_effect_in_t eff;
    memset(&eff, 0, sizeof(eff));
    eff.hdr.op_id = RTN_SYS_OP_GOVVOTE;
    eff.hdr.effect_kind = DNA_EFFECT_CREATE;
    eff.hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;
    eff.hdr.key_len = RTN_GOVVOTE_KEY_LEN;
    eff.hdr.value_len = RTN_GOVVOTE_VAL_LEN;
    eff.key = key;
    eff.value = val;
    if (dna_effect_result_encode(&eff, 1, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

static int rtn_system_read_plan_impl(const nodus_domain_runtime_t *rt,
                                     const dna_env_view_t *env,
                                     uint16_t leg_index,
                                     const nodus_rt_exec_ctx_t *ctx,
                                     nodus_rt_read_req_t *reqs_out,
                                     uint16_t max_reqs, uint16_t *n_out) {
    /* `rt` is read by the storage ops (storage reward v1: their plans
     * exist under GEN_STORAGE only) and — HF-6 3c — by ops 1..5, whose
     * plans depend on the generation; NULL reads as generation 0 */
    if (!env || !ctx || !reqs_out || !n_out) return -2;
    if (leg_index >= env->leg_count) return -2;
    switch (env->leg[leg_index].runtime_op) {
    case DNA_SYSRULE_STORAGE_REGISTER:
    case DNA_SYSRULE_STORAGE_EXIT:
        if (!rtn_gen_storage(rt)) return -1;
        return rtn_storage_read_plan(env, leg_index, reqs_out, max_reqs,
                                     n_out);
    case DNA_SYSRULE_STORAGE_REPORT:
        /* archive reward (package B2a): the report read plan */
        if (!rtn_gen_storage(rt)) return -1;
        return rtn_strep_read_plan(env, leg_index, rtn_gen_trie(rt), ctx,
                                   reqs_out, max_reqs, n_out);
    case DNA_SYSRULE_GOV_PROPOSE:
        /* HF-11: the governance ops exist from generation 8 only */
        if (!rtn_gen_gov(rt)) return -1;
        return rtn_govprop_read_plan(env, leg_index, ctx, reqs_out,
                                     max_reqs, n_out);
    case DNA_SYSRULE_GOV_VOTE:
        if (!rtn_gen_gov(rt)) return -1;
        return rtn_govvote_read_plan(env, leg_index, ctx, reqs_out,
                                     max_reqs, n_out);
    default:
        break;
    }
    /* HF-6 sub-slice 3c: under the HF-6 generation ops 1..5 plan through
     * the generation-4 arms only (ops 13/14/15, + 16 under the HF-8 gate);
     * slice 4: STAKE plans ops 7 / 13 / 17 (+ 16 under the HF-8 gate,
     * rtn_stake2_read_plan). Op 10 plans nothing in any
     * generation (removed from HF-6, decision
     * 2026-10-13-kurultay-18-summary.md item 1). */
    if (rtn_gen_roles(rtn_gen_of(rt))) {
        switch (env->leg[leg_index].runtime_op) {
        case DNA_SYSRULE_STAKE:
            return rtn_stake2_read_plan(env, leg_index, ctx, reqs_out,
                                        max_reqs, n_out);
        case DNA_SYSRULE_DELEGATE:
            return rtn_deleg2_read_plan(env, leg_index, 1,
                                        rtn_deleg2_name_gate(ctx), reqs_out,
                                        max_reqs, n_out);
        case DNA_SYSRULE_UNDELEGATE:
            return rtn_deleg2_read_plan(env, leg_index, 0, 0, reqs_out,
                                        max_reqs, n_out);
        case DNA_SYSRULE_UNSTAKE:
        case DNA_SYSRULE_VALIDATOR_UPDATE:
            return rtn_val2_only_read_plan(env, leg_index, reqs_out,
                                           max_reqs, n_out);
        default:
            break;                       /* CHAIN_CONFIG: below          */
        }
    }
    switch (env->leg[leg_index].runtime_op) {
    case DNA_SYSRULE_STAKE:
        return rtn_stake_read_plan(env, leg_index, reqs_out, max_reqs,
                                   n_out);
    case DNA_SYSRULE_DELEGATE:
        /* O15J Block 2: DELEGATE reads the delegator COUNT too — it is
         * the only one of the pair that can ADD a delegator, so it is
         * the only one the per-validator cap gates. */
        return rtn_delegate_read_plan(env, leg_index, reqs_out,
                                      max_reqs, n_out);
    case DNA_SYSRULE_UNDELEGATE:
        return rtn_deleg_pair_read_plan(env, leg_index, reqs_out,
                                        max_reqs, n_out);
    case DNA_SYSRULE_UNSTAKE:
        return rtn_unstake_read_plan(env, leg_index, rtn_gen_of(rt),
                                     reqs_out, max_reqs, n_out);
    case DNA_SYSRULE_VALIDATOR_UPDATE:
        return rtn_vupd_read_plan(env, leg_index, reqs_out, max_reqs,
                                  n_out);
    case DNA_SYSRULE_CHAIN_CONFIG:
        break;                           /* falls through to the CC plan */
    default:
        return -1;                       /* un-migrated op: fail closed  */
    }
    rtn_cc_call_t c;
    if (rtn_cc_parse(env, leg_index, &c) != 0) return -1;
    if (ctx->global_height == 0) return -1;   /* no governing committee
                                          * below genesis                */
    /* capacity season: the committee is no longer a mediated read —
     * membership and approvals verified at the AUTH boundary against
     * the engine-resolved snapshot. tokenomics-v3 P2 (P2-4): the one
     * read that remained — the INFLATION_START monotonicity input (the
     * retired op 3, RTN_SYS_OP_CCLATEST) — is gone with the parameter
     * (id 3 is RETIRED; nodus_chain_config_scalar_rules refuses it), so
     * a chain-config leg reads nothing. */
    (void)max_reqs;
    *n_out = 0;
    return 0;
}

/* The canonical writable-shape rules, defined with the compiled SYSTEM
 * adapter below; the fault-class rationale is the block above
 * rtn_delegate_exec. */
static int rtn_val_rec_ok(const uint8_t *v, const uint8_t *key);
static int rtn_del_rec_ok(const uint8_t *v, const uint8_t *key);

/**
 * DNA_SYSRULE_STAKE (O11) — validator registration.
 *
 * Source semantics preserved from apply_stake (nodus_witness_bft.c@17a89f929:
 * 1505-1620): the bond is what the transaction actually locked and must
 * EQUAL DNAC_SELF_STAKE_AMOUNT — the legacy source's floor (:1568, `>=`)
 * NARROWED to an exact amount by the final pre-testnet wipe, W-B
 * (decision 2026-09-28-treasury-pools-and-exact-self-stake.md item 5:
 * "Self-stake TAM 10M — ne az ne fazla. Fazlasını isteyen validator
 * delegasyonla ekler"; a validator that wants more weight delegates to
 * itself, rtn_delegate_exec); the new row
 * is created ACTIVE with active_since = the executing height (:1583-84);
 * the unstake destination fingerprint is stored as 128 hex chars
 * (:1595, qgp_fp_raw_to_hex) and the destination PUBKEY is populated
 * ONLY when the fingerprint derives from the staker's own key
 * (:1596-1600), staying all-zero otherwise; every remaining column is
 * zero; validator_stats.active_count is incremented by exactly one
 * (:1610). Rule I — one validator row per pubkey — is the INSERT's
 * primary key in the legacy lane (validator.c returns -2 on
 * SQLITE_CONSTRAINT, bft.c:1602 rejects); here it is the mediated read
 * (row must be ABSENT) AND the CREATE/ABSENT precondition behind it.
 *
 * The bond itself is not moved here: the CORE DNA_CORERULE_SYSFUND leg
 * consumes the inputs and derives its lock from THIS call's bond field,
 * which is why the sibling leg's call must parse before anything is
 * written (a record leg whose funding leg is malformed must not commit).
 *
 * RE-STAKE AFTER GRADUATION (tokenomics-v3 P3-9; decision file docs/plans/
 * decisions/2026-09-22-nodus-tokenomics-v3-operator.md §3 2026-09-23
 * "MEZUNİYETTEN SONRA aynı anahtarla yeniden stake edilebilir"; design §8
 * P3-9). Rule I is NARROWED by exactly one state: a row whose status is
 * UNSTAKED — a validator that has graduated, whose bond already left the
 * record as a locked release UTXO — is REVIVED instead of refused. Every
 * other existing status (ACTIVE, ELIGIBLE, RETIRING, AUTO_RETIRED) is
 * still refused: before graduation the principal is still on the record,
 * and allowing a return then would let a validator undo its own exit
 * (or a Rule N retirement) with no lock ever running (§3, "İZİN
 * MEZUNİYETTEN ÖNCE VERİLMEZ").
 * The revived record is built from scratch EXACTLY as a fresh STAKE
 * builds it — the canonical record offsets RTN_VAL_* (defined with the
 * SYSTEM adapter below; 5381 bytes):
 *   [0..2591]    pubkey                      the staker (== the row's)
 *   [2592..2599] self_stake                  := the new bond
 *   [2600..2607] total_delegated             := 0
 *   [2608..2615] external_delegated          := 0
 *   [2616..2617] commission_bps              := the call's
 *   [2618..2619] pending_commission_bps      := 0
 *   [2620..2627] pending_effective_block     := 0
 *   [2628]       status                      := ACTIVE (a fresh STAKE's)
 *   [2629..2636] active_since_block          := h (tenure restarts)
 *   [2637..2644] unstake_commit_block        := 0 (cleared)
 *   [2645..2772] unstake_destination_fp      := the call's
 *   [2773..5364] unstake_destination_pubkey  := the staker's key iff the
 *                                               destination is its own
 *                                               fingerprint, else zero
 *   [5365..5372] last_validator_update_block := 0
 *   [5373..5380] consecutive_missed_epochs   := 0
 * and written as a SET bound by EXISTS_VHASH to the UNSTAKED record the
 * mediated read observed (rtn_row_set_eff) instead of the fresh path's
 * CREATE/ABSENT. The observed UNSTAKED record must carry self_stake 0
 * and both delegated totals 0 (graduation zeroes all three — P3-4
 * releases every delegation — so a nonzero value is a row this rewrite
 * would silently erase from the supply equation): otherwise VERDICT -1,
 * like the writable-shape gate rtn_val_rec_ok on the same record.
 * validator_stats.active_count rises by one exactly as for a fresh
 * STAKE — the graduation of a RETIRING row, or Rule N for an
 * AUTO_RETIRED one, already took the row out of it.
 *
 * RULE M (P3 fix round): both paths are refused (VERDICT) when the
 * incremented active_count would exceed DNAC_MAX_VALIDATORS (128) — the
 * cap the boundary readers fault on. The reasoning sits at the check.
 *
 * @return 0 / -1 verdict / -2 node fault.
 */
static int rtn_stake_exec(const dna_env_view_t *env, uint16_t leg_index,
                          uint32_t gen,
                          const nodus_rt_exec_ctx_t *ctx,
                          const nodus_rt_read_res_t *reads,
                          uint16_t n_reads,
                          uint8_t *res_out, size_t res_cap,
                          size_t *res_len_out) {
    rtn_stake_call_t c;
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_stake_parse(env->buf + env->call_off[leg_index],
                        env->leg[leg_index].call_len, &c) != 0)
        return -1;

    /* ── authority: exactly one verified signer, and it is the staker ─ */
    uint8_t staker_fp[64];
    {
        int rc = rtn_sys_stake_auth(env, leg_index, ctx, gen, staker_fp);
        if (rc != 0) return rc;
    }

    /* ── scalar rules ───────────────────────────────────────────────── */
    if (c.commission_bps > DNAC_COMMISSION_BPS_MAX)
        return -1;                       /* LABELED NARROWING: the legacy
                                          * apply_stake copied
                                          * commission_bps into the row
                                          * unchecked (bft.c:1541, 1581)
                                          * — the bound (then 0..10000;
                                          * 0..5000 since tokenomics-v3
                                          * P3-8) existed only in the
                                          * CLIENT lane
                                          * (dnac verify.c / transaction.h
                                          * :495). Witness-enforced here,
                                          * fail-closed direction.       */
    if (c.bond != DNAC_SELF_STAKE_AMOUNT)
        return -1;                       /* W-B: EXACTLY the self-bond,
                                          * neither less (the legacy floor,
                                          * :1568) nor more (decision
                                          * 2026-09-28-treasury-pools-and-
                                          * exact-self-stake.md item 5).
                                          * The equality also subsumes the
                                          * former `bond > INT64_MAX`
                                          * VERDICT (self_stake is an
                                          * SQLite INTEGER column): the one
                                          * accepted value is 10^15, far
                                          * inside it, so the storage bound
                                          * is still decided HERE, in the
                                          * verdict class, never first by
                                          * the node-fault mirror in
                                          * rtn_val_rec_ok.                */

    /* ── mediated reads ─────────────────────────────────────────────── */
    if (n_reads != 2 || !reads) return -2;
    uint8_t key[RTN_VAL_KEY_LEN];
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, c.staker_pubkey, key) != 0)
        return -2;
    int revive = 0;
    if (reads[0].present) {
        /* Rule I, narrowed by P3-9 (header block): an existing row is
         * refused UNLESS it is UNSTAKED, which is revived. */
        const nodus_rt_read_res_t *vr = &reads[0];
        if (vr->value_len != RTN_VAL_REC_LEN) return -2;   /* own adapter
                                          * out of contract: node fault  */
        /* the status first: every existing row that is NOT UNSTAKED is
         * the pre-P3 Rule I refusal, whatever else it holds */
        if (vr->value[RTN_VAL_STATUS_OFF] != (uint8_t)DNAC_VALIDATOR_UNSTAKED)
            return -1;                   /* Rule I: bonded / exiting /
                                          * not yet graduated            */
        if (memcmp(vr->value + RTN_VAL_PK_OFF, c.staker_pubkey,
                   DNAC_PUBKEY_SIZE) != 0)
            return -2;                   /* row/key disagreement: fault  */
        if (!rtn_val_rec_ok(vr->value, key)) return -1;   /* write-frozen
                                          * legacy-malformed row         */
        if (rtn_get64(vr->value + RTN_VAL_SELF_OFF) != 0 ||
            rtn_get64(vr->value + RTN_VAL_TOTDEL_OFF) != 0 ||
            rtn_get64(vr->value + RTN_VAL_EXTDEL_OFF) != 0)
            return -1;                   /* an UNSTAKED row still holding
                                          * value: never overwritten     */
        revive = 1;
    }
    if (!reads[1].present) return -1;    /* no active_count row: a chain
                                          * whose validator_stats seed is
                                          * missing cannot be counted     */
    if (reads[1].value_len != 8) return -2;   /* own adapter out of
                                          * contract: node fault         */
    uint64_t count_old = rtn_get64(reads[1].value);
    uint64_t count_new;
    if (dna_ck_add_u64(count_old, 1, &count_new) != 0) return -1;
    if (count_new > (uint64_t)INT64_MAX) return -1;   /* same storage
                                          * bound, same VERDICT class     */
    /* Rule M — the validator-table cap (P3 fix round). active_count
     * counts ACTIVE + ELIGIBLE + RETIRING rows (STAKE +1 here, a RETIRING
     * graduation −1, a Rule N retirement −1 — nodus_witness_v2_epoch.c
     * v2ep_graduate / v2ep_rule_n). Refusing count_new >
     * DNAC_MAX_VALIDATORS keeps it <= 128 after every STAKE, fresh or
     * revived (both paths reach this line). The boundary readers that
     * FAULT on a 129th row read subsets of that count:
     *   nodus_validator_bonded_tenured (committee selection) and
     *   v2ep_rule_n scan ACTIVE + ELIGIBLE  ⊆ active_count <= 128;
     * so neither can reach its `>= cap` fault through transactions.
     * The graduation scan (RETIRING + AUTO_RETIRED) is the one reader
     * this counter does not bound on its own — AUTO_RETIRED left the
     * counter at Rule N — and its bound is derived at v2ep_graduate.
     * The comparison is `>`, not `>=`: exactly 128 rows is legal (every
     * reader holds 128 and faults only on a 129th). VERDICT class: the
     * counter is committed state every node reads identically. */
    if (count_new > (uint64_t)DNAC_MAX_VALIDATORS) return -1;

    /* ── the SIBLING funding leg must be a well-formed SYSFUND call ─── */
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }

    /* ── the canonical validator record (fresh AND revived: the same
     *    bytes — P3-9) ────────────────────────────────────────────────── */
    uint8_t val[RTN_VAL_REC_LEN];
    memset(val, 0, sizeof(val));
    memcpy(val + RTN_VAL_PK_OFF, c.staker_pubkey, DNAC_PUBKEY_SIZE);
    rtn_put64(val + RTN_VAL_SELF_OFF, c.bond);
    /* total_delegated / external_delegated / pending_* / unstake_commit
     * / the Rule N counters all stay 0 — a fresh validator has no
     * delegation, no pending change and no attendance history */
    val[RTN_VAL_COMM_OFF]     = (uint8_t)(c.commission_bps >> 8);
    val[RTN_VAL_COMM_OFF + 1] = (uint8_t)c.commission_bps;
    val[RTN_VAL_STATUS_OFF]   = (uint8_t)DNAC_VALIDATOR_ACTIVE;
    rtn_put64(val + RTN_VAL_SINCE_OFF, ctx->global_height);
    rtn_fp_hex(c.dest_fp, val + RTN_VAL_DFP_OFF);
    if (memcmp(staker_fp, c.dest_fp, 64) == 0)
        memcpy(val + RTN_VAL_DPK_OFF, c.staker_pubkey, DNAC_PUBKEY_SIZE);
    /* else: all-zero destination pubkey, exactly bft.c:1596-1600 — the
     * post-cooldown payout then has no pre-verified key and the
     * graduation season must resolve one. `staker_fp` is SHA3-512 of the
     * staker pubkey, already derived by the authority gate. */

    /* ── effects: the row (fresh: CREATE, kind 1; revived: SET, kind
     *    2), then SET the counter (kind 2). The effect codec's canonical
     *    order is kind-major, then op id: CREATE(4) < SET(7) on the fresh
     *    path and SET(4) < SET(7) on the revive path — the row effect
     *    precedes the counter either way. ─────────────────────────────── */
    uint8_t statk[1] = { (uint8_t)RTN_STATS_SEL_ACTIVE };
    uint8_t statv[8];
    rtn_put64(statv, count_new);
    dna_effect_in_t effs[2];
    memset(effs, 0, sizeof(effs));
    if (revive) {
        /* bound to the UNSTAKED record the read observed (EXISTS_VHASH) */
        if (rtn_row_set_eff(&effs[0], RTN_SYS_OP_VAL, &reads[0],
                            RTN_VAL_REC_LEN, key,
                            (uint16_t)RTN_VAL_KEY_LEN, val) != 0)
            return -2;
    } else {
        effs[0].hdr.op_id = RTN_SYS_OP_VAL;
        effs[0].hdr.effect_kind = DNA_EFFECT_CREATE;
        effs[0].hdr.precond_tag = DNA_EFFECT_PRE_ABSENT; /* Rule I backstop*/
        effs[0].hdr.key_len = (uint16_t)RTN_VAL_KEY_LEN;
        effs[0].hdr.value_len = RTN_VAL_REC_LEN;
        effs[0].key = key;
        effs[0].value = val;
    }
    effs[1].hdr.op_id = RTN_SYS_OP_STATS;
    effs[1].hdr.effect_kind = DNA_EFFECT_SET;
    effs[1].hdr.precond_tag = DNA_EFFECT_PRE_EXISTS_VERSION;
    effs[1].hdr.expected_version = count_old;   /* bound to the OBSERVED
                                          * counter — the supply-counter
                                          * pattern (rtn_supply_add_eff) */
    effs[1].hdr.key_len = 1;
    effs[1].hdr.value_len = 8;
    effs[1].key = statk;
    effs[1].value = statv;
    if (dna_effect_result_encode(effs, 2, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* O11 integration fix (ORCHESTRATOR, fault-class): the canonical
 * writable-shape rules, defined with the compiled adapter below. An exec
 * that REWRITES an observed row must decide the row's writability as a
 * VERDICT (-1): whether a committed row satisfies the V2 canonical shape
 * is a deterministic property of committed state — every honest node
 * sees the same row — so surfacing it only through the mutate side's
 * NODE-FAULT class (rtn_val_rec_ok inside rtn_sys_mutate →
 * ERR_STORAGE_FAULT → -2 "do not vote") would turn a legacy-malformed
 * row into a liveness stop an attacker can trigger by targeting it.
 * The mutate-side check remains as defence in depth; THIS check is the
 * first line, in the verdict class. A row that fails it is READ-legal
 * (roots still commit it) but WRITE-frozen for V2 until the activation
 * season's reconciliation (the migration-obligation block below).
 * (The two prototypes sit above rtn_stake_exec, whose P3-9 revive path
 * is their first user.) */

/**
 * DNA_SYSRULE_DELEGATE (O11) — bond stake to a validator.
 *
 * Source semantics preserved from apply_delegate
 * (nodus_witness_bft.c@17a89f929:
 * 1336-1495) with ONE removal: the legacy Rule S (self-delegation
 * refused by comparing the two pubkeys, :1356) is GONE — final
 * pre-testnet wipe, W-B (decision 2026-09-28-treasury-pools-and-exact-
 * self-stake.md item 6: "Kendine delegasyon serbest … bu miktar
 * sıralamaya ve oy gücüne eklenir"). A validator may delegate to its own
 * row with the SAME key; the delegation is an ordinary delegation row
 * (delegator == validator) and every rule below applies to it
 * unchanged. Rule S never protected anything — a second wallet could
 * always delegate to its owner's validator — so the only consequence of
 * lifting it is that a delegator fp may now equal the validator fp,
 * which the frozen balance copy keeps apart by its `kind` column
 * (nodus_witness_v2_econ.c, nodus_witness_v2_balance_copy_write). The
 * amount is EXPLICIT on the wire and must
 * be non-zero and within total supply (:1374-1383); the target must
 * exist and be BONDED — ACTIVE or ELIGIBLE, so a validator that merely
 * lost its seat stays delegatable while RETIRING / UNSTAKED /
 * AUTO_RETIRED do not (:1424-1434); an existing delegation is TOPPED UP
 * rather than replaced (:1448-1470); and both validator totals rise by
 * the amount (:1476-1486). `external_delegated` keeps its legacy NAME
 * but is now "every delegation row, the validator's own self-delegation
 * included": it is the bucket the ranking and the voting power add to
 * self_stake (nodus_witness_committee.c, nodus_witness_validator.c), and
 * a self-delegation counts there exactly like anyone else's. Every
 * writer still moves total_delegated and external_delegated by the same
 * amount, so the two stay equal (the graduation's release check,
 * nodus_witness_v2_epoch.c, relies on it).
 *
 * delegated_at_block is written with the executing height on BOTH paths
 * — a top-up REFRESHES it, exactly as the legacy source did (:1468).
 * Nothing on the witness reads it: the version-3 reward distribution
 * weighs the governing snapshot and the source balance copy
 * (nodus_witness_v2_econ.c; tokenomics-v3 P2 revision 2, design §7.1
 * "Silinenler" — the rev-1 rule that read it, and the rev-1 "keep it on
 * a top-up" divergence, are both gone), and UNDELEGATE has no hold check
 * because the delegator's hold is the release UTXO's lock (P2-10,
 * rtn_sysfund_exec). The client's Rule O TODO (dnac/src/transaction/
 * verify.c) is superseded by that lock.
 *
 * THE MINIMUM DELEGATION IS WITNESS-ENFORCED (tokenomics-v3 P3-5;
 * decision file docs/plans/decisions/2026-09-22-nodus-tokenomics-v3-
 * operator.md §3 2026-09-24 "P3 soruları" (2) "Zincir asgari delegasyon
 * uygular: 100 NODUS"; design §8 P3-5). This REPLACES the earlier honest
 * label that recorded a deliberate non-adoption ("the client lane's
 * 100-DNAC MIN_DELEGATION is NOT enforced here; the witness minimum is
 * 1") — the operator reversed that call so the 2048 delegator slots
 * (P3-6) cannot be filled with 1-raw dust rows that keep an honest
 * delegator out. The rule, one value with the client lane's Rule J
 * (dnac/src/transaction/verify.c, DNAC_MIN_DELEGATION):
 *   - a DELEGATE that OPENS a delegation row: amount >=
 *     DNAC_MIN_DELEGATION;
 *   - a TOP-UP of an existing row: amount >= 1 (the row already holds at
 *     least the minimum — the UNDELEGATE rule below keeps it so);
 *   - a partial UNDELEGATE must leave 0 or >= DNAC_MIN_DELEGATION
 *     (rtn_undelegate_exec).
 * Every refusal is a VERDICT (-1): a pure function of the call bytes and
 * the committed row.
 *
 * ADDED, and NOT inherited from the legacy source: the per-validator
 * delegator cap (O15J Block 2, NODUS_MAX_DELEGATORS_PER_VALIDATOR). The
 * legacy lane never had it — that absence is the bug, not the baseline,
 * and it is being closed in BOTH lanes in the same change (see
 * apply_delegate). Labelled here so the "semantics preserved from
 * apply_delegate" claim above stays literally true of everything else.
 *
 * @return 0 / -1 verdict / -2 node fault.
 */
static int rtn_delegate_exec(const dna_env_view_t *env, uint16_t leg_index,
                             uint32_t gen,
                             const nodus_rt_exec_ctx_t *ctx,
                             const nodus_rt_read_res_t *reads,
                             uint16_t n_reads,
                             uint8_t *res_out, size_t res_cap,
                             size_t *res_len_out) {
    rtn_deleg_call_t c;
    uint8_t dfp[64];
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_deleg_parse(env->buf + env->call_off[leg_index],
                        env->leg[leg_index].call_len, &c) != 0)
        return -1;
    {
        int rc = rtn_sys_stake_auth(env, leg_index, ctx, gen, dfp);
        if (rc != 0) return rc;          /* identity = the delegator     */
    }

    /* ── scalar rules (no Rule S since W-B — header block) ──────────── */
    if (c.amount < 1 || c.amount > DNAC_DEFAULT_TOTAL_SUPPLY)
        return -1;                       /* :1374-1383                   */

    /* ── mediated reads ─────────────────────────────────────────────── */
    /* THREE since O15J Block 2 (rtn_delegate_read_plan): the third is
     * the delegator COUNT the per-validator cap is decided from. A plan
     * that hands this exec any other number broke its own contract. */
    if (n_reads != 3 || !reads) return -2;
    const nodus_rt_read_res_t *vr = &reads[0], *dr = &reads[1],
                              *cr = &reads[2];
    if (!vr->present) return -1;         /* unknown validator            */
    if (vr->value_len != RTN_VAL_REC_LEN) return -2;
    if (memcmp(vr->value + RTN_VAL_PK_OFF, c.validator_pubkey,
               DNAC_PUBKEY_SIZE) != 0)
        return -2;                       /* the row this node served does
                                          * not match the key it was
                                          * fetched by: broken storage on
                                          * THIS node, never a verdict   */
    {
        uint8_t st = vr->value[RTN_VAL_STATUS_OFF];
        if (st != (uint8_t)DNAC_VALIDATOR_ACTIVE &&
            st != (uint8_t)DNAC_VALIDATOR_ELIGIBLE)
            return -1;                   /* not BONDED (:1429-1434)      */
    }
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }

    uint8_t vkey[RTN_VAL_KEY_LEN], dkey[RTN_DEL_KEY_LEN];
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, c.validator_pubkey,
                    vkey) != 0)
        return -2;
    if (rtn_deleg_key(c.delegator_pubkey, c.validator_pubkey, dkey) != 0)
        return -2;
    /* writable-shape VERDICT on every row this op rewrites (fault-class
     * block above): a legacy-malformed validator row is write-frozen */
    if (!rtn_val_rec_ok(vr->value, vkey)) return -1;
    if (dr->present) {
        if (dr->value_len != RTN_DEL_REC_LEN) return -2;
        if (!rtn_del_rec_ok(dr->value, dkey)) return -1;
    }

    /* ── P3-5: the minimum delegation (header block above) — a NEW row
     *    needs amount >= DNAC_MIN_DELEGATION; a top-up needs only the
     *    amount >= 1 already enforced by the scalar rule. VERDICT. ──── */
    if (!dr->present && c.amount < (uint64_t)DNAC_MIN_DELEGATION)
        return -1;

    /* ── the per-validator delegator cap (O15J Block 2) ──────────────
     *
     * Introduced when the O15J epoch snapshot blob (nodus_witness_epoch.c,
     * DELETED by tokenomics-v3 P2) carried at most
     * NODUS_MAX_DELEGATORS_PER_VALIDATOR delegators per committee member
     * while writing the validator's FULL total_delegated, so a validator
     * with more delegators had every delegator past the cap unpaid
     * forever. That blob is gone — the P2 distribution reads every
     * delegation through v2_balance_copy with no truncation — and the cap
     * stays as the per-validator row bound it is.
     *
     * FAIL-CLOSED, and a FAULT rather than a verdict: the count always
     * ANSWERS — 0 delegations is a VALUE, not an absent row
     * (rtn_sys_delegcnt_fetch / rtn_sys_read set present=1
     * unconditionally, and a failed COUNT becomes ERR_STORAGE_FAULT
     * which the engine turns into -2 before this exec is ever reached).
     * So an absent or mis-sized count here means the adapter broke its
     * own contract on THIS node — never a statement about committed
     * state, therefore never a verdict. (UNSTAKE's Rule A read had the
     * same shape; tokenomics-v3 P3-4 removed both the rule and the read.)
     * The cap is 2048 since P3-6 (NODUS_MAX_DELEGATORS_PER_VALIDATOR,
     * nodus/include/nodus/nodus_types.h).
     *
     * A TOP-UP is exempt: dr->present means this delegator ALREADY has a
     * row, so the count does not move. Only a CREATE — a delegator with no row yet — can push
     * the count past the cap, and only that path is gated. This is the
     * VERDICT class: the count is a deterministic function of committed
     * state, so every honest node reaches the same answer. */
    if (!cr->present || cr->value_len != 8) return -2;
    if (!dr->present &&
        rtn_get64(cr->value) >= (uint64_t)NODUS_MAX_DELEGATORS_PER_VALIDATOR)
        return -1;                       /* validator is full            */

    /* ── validator totals: built FROM the observed record, so every
     *    other column is carried through byte-for-byte ──────────────── */
    uint8_t vnew[RTN_VAL_REC_LEN];
    memcpy(vnew, vr->value, RTN_VAL_REC_LEN);
    {
        uint64_t tot, ext;
        if (rtn_add_bounded(rtn_get64(vnew + RTN_VAL_TOTDEL_OFF),
                            c.amount, &tot) != 0)
            return -1;
        if (rtn_add_bounded(rtn_get64(vnew + RTN_VAL_EXTDEL_OFF),
                            c.amount, &ext) != 0)
            return -1;
        rtn_put64(vnew + RTN_VAL_TOTDEL_OFF, tot);
        rtn_put64(vnew + RTN_VAL_EXTDEL_OFF, ext);
    }

    /* ── the delegation row: top-up or create ───────────────────────── */
    uint8_t dnew[RTN_DEL_REC_LEN];
    int topup = dr->present ? 1 : 0;
    if (topup) {
        if (dr->value_len != RTN_DEL_REC_LEN) return -2;
        if (memcmp(dr->value + RTN_DEL_DPK_OFF, c.delegator_pubkey,
                   DNAC_PUBKEY_SIZE) != 0 ||
            memcmp(dr->value + RTN_DEL_VPK_OFF, c.validator_pubkey,
                   DNAC_PUBKEY_SIZE) != 0)
            return -2;                   /* key/row disagreement: fault  */
        memcpy(dnew, dr->value, RTN_DEL_REC_LEN);
        uint64_t amt;
        if (rtn_add_bounded(rtn_get64(dnew + RTN_DEL_AMT_OFF), c.amount,
                            &amt) != 0)
            return -1;
        rtn_put64(dnew + RTN_DEL_AMT_OFF, amt);
    } else {
        memset(dnew, 0, sizeof(dnew));
        memcpy(dnew + RTN_DEL_DPK_OFF, c.delegator_pubkey,
               DNAC_PUBKEY_SIZE);
        memcpy(dnew + RTN_DEL_VPK_OFF, c.validator_pubkey,
               DNAC_PUBKEY_SIZE);
        rtn_put64(dnew + RTN_DEL_AMT_OFF, c.amount);
    }
    /* delegated_at_block := the executing height on BOTH paths — the
     * top-up REFRESHES it (:1468), which is the legacy behavior. Nothing
     * in the version-3 reward path reads this column any more
     * (tokenomics-v3 P2 revision 2, design §7.1 "Silinenler": the
     * distribution weighs the governing snapshot and the source balance
     * copy, and the delegator's hold is the UNDELEGATE release lock,
     * P2-10), so the rev-1 "keep it on a top-up" divergence is gone. */
    rtn_put64(dnew + RTN_DEL_AT_OFF, ctx->global_height);

    /* ── effects (the codec's kind-major canonical order) ───────────── */
    dna_effect_in_t effs[2];
    memset(effs, 0, sizeof(effs));
    if (topup) {
        /* both SET (kind 2) ⇒ ordered by op id: validator, then row */
        if (rtn_row_set_eff(&effs[0], RTN_SYS_OP_VAL, vr,
                            RTN_VAL_REC_LEN, vkey,
                            (uint16_t)RTN_VAL_KEY_LEN, vnew) != 0)
            return -2;
        if (rtn_row_set_eff(&effs[1], RTN_SYS_OP_DELEG, dr,
                            RTN_DEL_REC_LEN, dkey,
                            (uint16_t)RTN_DEL_KEY_LEN, dnew) != 0)
            return -2;
    } else {
        /* CREATE (kind 1) sorts before SET (kind 2) regardless of op */
        effs[0].hdr.op_id = RTN_SYS_OP_DELEG;
        effs[0].hdr.effect_kind = DNA_EFFECT_CREATE;
        effs[0].hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;
        effs[0].hdr.key_len = (uint16_t)RTN_DEL_KEY_LEN;
        effs[0].hdr.value_len = RTN_DEL_REC_LEN;
        effs[0].key = dkey;
        effs[0].value = dnew;
        if (rtn_row_set_eff(&effs[1], RTN_SYS_OP_VAL, vr,
                            RTN_VAL_REC_LEN, vkey,
                            (uint16_t)RTN_VAL_KEY_LEN, vnew) != 0)
            return -2;
    }
    if (dna_effect_result_encode(effs, 2, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/**
 * DNA_SYSRULE_UNSTAKE (O11) — request retirement.
 *
 * Source semantics preserved from apply_unstake (nodus_witness_bft.c@17a89f929:
 * 1637-1694): the requester IS the validator; the row must exist and be
 * BONDED (ACTIVE or ELIGIBLE — a validator without a seat this epoch
 * must still be able to exit, :1661-1666); and exactly two columns
 * move — status := RETIRING and unstake_commit_block := the executing
 * height (:1683-1684).
 *
 * DIVERGENCE, tokenomics-v3 P3-4 (decision file docs/plans/decisions/
 * 2026-09-22-nodus-tokenomics-v3-operator.md §3 2026-09-24 "P3 soruları"
 * (3) "Delegatoru olan validator çıkabilir"; design §8 P3-4): the legacy
 * Rule A (:1670-1681 — "NO delegation may still reference it") is
 * REMOVED. A validator with delegators may exit; every delegation it
 * still holds is released to its delegator — a locked UTXO, the
 * delegator lock — at the boundary where it graduates
 * (nodus_witness_v2_epoch.c v2ep_release_delegations).
 *
 * DEFERRED, and deliberately NOT reproduced here: the principal itself.
 * self_stake stays untouched and validator_stats.active_count is NOT
 * decremented — the bond is released and the counter dropped at the
 * EPOCH BOUNDARY graduation (nodus_witness_v2_epoch.c v2ep_graduate),
 * which emits the principal UTXO locked DNAC_VALIDATOR_UNBOND_EPOCHS
 * epochs (P3-3) to unstake_destination_fp. Inventing it here would
 * release value the chain has not yet agreed to release.
 *
 * @return 0 / -1 verdict / -2 node fault.
 */
static int rtn_unstake_exec(const dna_env_view_t *env, uint16_t leg_index,
                            uint32_t gen,
                            const nodus_rt_exec_ctx_t *ctx,
                            const nodus_rt_read_res_t *reads,
                            uint16_t n_reads,
                            uint8_t *res_out, size_t res_cap,
                            size_t *res_len_out) {
    const uint8_t *vpk = NULL;
    uint8_t vfp[64];
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_sys_call_identity(DNA_SYSRULE_UNSTAKE,
                              env->buf + env->call_off[leg_index],
                              env->leg[leg_index].call_len, gen,
                              &vpk) != 0)
        return -1;
    {
        int rc = rtn_sys_stake_auth(env, leg_index, ctx, gen, vfp);
        if (rc != 0) return rc;          /* identity = the validator     */
    }

    /* ONE read since P3-4 (rtn_unstake_read_plan) — Rule A and its
     * delegation-count read are gone. */
    if (n_reads != 1 || !reads) return -2;
    const nodus_rt_read_res_t *vr = &reads[0];
    if (!vr->present) return -1;         /* unknown validator            */
    if (vr->value_len != RTN_VAL_REC_LEN) return -2;
    if (memcmp(vr->value + RTN_VAL_PK_OFF, vpk, DNAC_PUBKEY_SIZE) != 0)
        return -2;
    {
        uint8_t st = vr->value[RTN_VAL_STATUS_OFF];
        if (st != (uint8_t)DNAC_VALIDATOR_ACTIVE &&
            st != (uint8_t)DNAC_VALIDATOR_ELIGIBLE)
            return -1;                   /* not BONDED — this also makes
                                          * a repeated UNSTAKE reject    */
    }
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }

    uint8_t vkey[RTN_VAL_KEY_LEN], vnew[RTN_VAL_REC_LEN];
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, vpk, vkey) != 0) return -2;
    /* writable-shape VERDICT (fault-class block above) */
    if (!rtn_val_rec_ok(vr->value, vkey)) return -1;
    memcpy(vnew, vr->value, RTN_VAL_REC_LEN);
    vnew[RTN_VAL_STATUS_OFF] = (uint8_t)DNAC_VALIDATOR_RETIRING;
    rtn_put64(vnew + RTN_VAL_UCOMMIT_OFF, ctx->global_height);

    dna_effect_in_t eff;
    memset(&eff, 0, sizeof(eff));
    if (rtn_row_set_eff(&eff, RTN_SYS_OP_VAL, vr, RTN_VAL_REC_LEN, vkey,
                        (uint16_t)RTN_VAL_KEY_LEN, vnew) != 0)
        return -2;
    if (dna_effect_result_encode(&eff, 1, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/**
 * DNA_SYSRULE_UNDELEGATE (O11) — withdraw delegated principal.
 *
 * Source semantics preserved from apply_undelegate
 * (nodus_witness_bft.c@17a89f929:
 * 1820-1908): the delegation must exist and 0 < amount <= its amount
 * (:1851-1858) — and, tokenomics-v3 P3-5, a partial withdrawal must leave
 * 0 or >= DNAC_MIN_DELEGATION on the row (rtn_delegate_exec's header
 * block); the validator row must exist but its STATUS IS NOT
 * GATED — the legacy comment (:1818-1821) states the rule outright, so
 * delegators of a RETIRING / UNSTAKED / AUTO_RETIRED validator can
 * always pull their principal; a fully drained row is DELETED, a partial
 * one keeps everything except the reduced amount — delegated_at_block is
 * NOT refreshed on this path (:1883-1884 mutates only `d.amount` and
 * writes the record back); and both validator totals fall by the amount
 * with an explicit underflow reject (:1893-1897).
 *
 * The RELEASE is not built here: the CORE DNA_CORERULE_SYSFUND leg
 * creates the principal UTXO from the SAME call bytes
 * (rtn_sys_call_flow), and the value it creates is exactly the amount
 * this leg removes from the delegated bucket — which is why the funding
 * equation does not net a release against its inputs. That UTXO is born
 * LOCKED to L(h) + DNAC_UNDELEGATE_LOCK_EPOCHS · E (tokenomics-v3
 * P2-10, design §7.1; decision file §1 "Stake çözme" and §3 2026-09-24
 * "DELEGATOR = VALIDATOR GİBİ"): the amount leaves the live tables HERE,
 * immediately, but it stays in the governing snapshot and the source
 * copy and keeps earning until L(h), and it cannot be spent — nor fund a
 * new DELEGATE — until 12 epochs after that. There is no hold check on
 * THIS leg: the lock is the hold.
 *
 * STALE-COMMENT NOTE: apply_undelegate's own doc comment describes a
 * reward accumulator and TWO synthetic UTXOs. The CODE emits only the
 * principal (v0.16 push-settlement removed the accumulator); the code is
 * authoritative and the comment is stale.
 *
 * @return 0 / -1 verdict / -2 node fault.
 */
static int rtn_undelegate_exec(const dna_env_view_t *env,
                               uint16_t leg_index, uint32_t gen,
                               const nodus_rt_exec_ctx_t *ctx,
                               const nodus_rt_read_res_t *reads,
                               uint16_t n_reads,
                               uint8_t *res_out, size_t res_cap,
                               size_t *res_len_out) {
    rtn_deleg_call_t c;
    uint8_t dfp[64];
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_deleg_parse(env->buf + env->call_off[leg_index],
                        env->leg[leg_index].call_len, &c) != 0)
        return -1;
    {
        int rc = rtn_sys_stake_auth(env, leg_index, ctx, gen, dfp);
        if (rc != 0) return rc;          /* identity = the delegator     */
    }

    if (n_reads != 2 || !reads) return -2;
    const nodus_rt_read_res_t *vr = &reads[0], *dr = &reads[1];
    if (!dr->present) return -1;         /* unknown delegation           */
    if (dr->value_len != RTN_DEL_REC_LEN) return -2;
    if (memcmp(dr->value + RTN_DEL_DPK_OFF, c.delegator_pubkey,
               DNAC_PUBKEY_SIZE) != 0 ||
        memcmp(dr->value + RTN_DEL_VPK_OFF, c.validator_pubkey,
               DNAC_PUBKEY_SIZE) != 0)
        return -2;                       /* key/row disagreement: fault  */
    uint64_t have = rtn_get64(dr->value + RTN_DEL_AMT_OFF);
    if (c.amount < 1 || c.amount > have) return -1;   /* :1851-1858     */
    /* tokenomics-v3 P3-5 (rtn_delegate_exec's header block): a PARTIAL
     * withdrawal must leave either nothing (the row is deleted below) or
     * at least DNAC_MIN_DELEGATION — never a dust row that holds one of
     * the validator's NODUS_MAX_DELEGATORS_PER_VALIDATOR slots. VERDICT:
     * a pure function of the call and the committed row. */
    if (have - c.amount != 0 &&
        have - c.amount < (uint64_t)DNAC_MIN_DELEGATION)
        return -1;
    if (!vr->present) return -1;         /* the totals have no owner     */
    if (vr->value_len != RTN_VAL_REC_LEN) return -2;
    if (memcmp(vr->value + RTN_VAL_PK_OFF, c.validator_pubkey,
               DNAC_PUBKEY_SIZE) != 0)
        return -2;
    /* NO status gate here — see the header block (:1818-1821). */
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }

    uint64_t tot = rtn_get64(vr->value + RTN_VAL_TOTDEL_OFF);
    uint64_t ext = rtn_get64(vr->value + RTN_VAL_EXTDEL_OFF);
    if (tot < c.amount || ext < c.amount)
        return -1;                       /* underflow (:1893-1897): the
                                          * totals and the row disagree —
                                          * malformed legacy state fails
                                          * closed, it is never repaired */

    uint8_t vkey[RTN_VAL_KEY_LEN], dkey[RTN_DEL_KEY_LEN];
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, c.validator_pubkey,
                    vkey) != 0)
        return -2;
    if (rtn_deleg_key(c.delegator_pubkey, c.validator_pubkey, dkey) != 0)
        return -2;
    /* writable-shape VERDICT on both rewritten rows (fault-class block
     * above) — the delegation row is rewritten on the partial path and
     * deleted on the drain path; the gate applies to both (a DELETE of
     * a malformed row would still leave a rewritten validator row) */
    if (!rtn_val_rec_ok(vr->value, vkey)) return -1;
    if (!rtn_del_rec_ok(dr->value, dkey)) return -1;

    uint8_t vnew[RTN_VAL_REC_LEN];
    memcpy(vnew, vr->value, RTN_VAL_REC_LEN);
    rtn_put64(vnew + RTN_VAL_TOTDEL_OFF, tot - c.amount);
    rtn_put64(vnew + RTN_VAL_EXTDEL_OFF, ext - c.amount);

    dna_effect_in_t effs[2];
    uint8_t dnew[RTN_DEL_REC_LEN];
    memset(effs, 0, sizeof(effs));
    /* SET (kind 2) always precedes DELETE (kind 3); the partial path's
     * two SETs order by op id (4 before 5) */
    if (rtn_row_set_eff(&effs[0], RTN_SYS_OP_VAL, vr, RTN_VAL_REC_LEN,
                        vkey, (uint16_t)RTN_VAL_KEY_LEN, vnew) != 0)
        return -2;
    if (c.amount == have) {
        if (rtn_deleg_del_eff(&effs[1], dr, dkey) != 0) return -2;
    } else {
        memcpy(dnew, dr->value, RTN_DEL_REC_LEN);
        rtn_put64(dnew + RTN_DEL_AMT_OFF, have - c.amount);
        /* delegated_at_block is NOT touched — a partial withdrawal does
         * not restart the position's clock (:1883-1884) */
        if (rtn_row_set_eff(&effs[1], RTN_SYS_OP_DELEG, dr,
                            RTN_DEL_REC_LEN, dkey,
                            (uint16_t)RTN_DEL_KEY_LEN, dnew) != 0)
            return -2;
    }
    if (dna_effect_result_encode(effs, 2, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* The epoch length is a DIVISOR below and a summand above; a zero or
 * negative value would be a division fault, not a verdict. */
_Static_assert((uint64_t)DNAC_EPOCH_LENGTH > 0,
               "DNAC_EPOCH_LENGTH must be positive — the deferral "
               "boundary divides by it");

/**
 * DNA_SYSRULE_VALIDATOR_UPDATE (O12 S1) — a validator changes its own
 * commission.
 *
 * Source semantics preserved from apply_validator_update
 * (nodus_witness_bft.c@17a89f929:1934-2003):
 *   - the row must EXIST (:1959-1965 — a missing validator is a
 *     deterministic reject, never a create);
 *   - and be UPDATABLE: ACTIVE / ELIGIBLE / RETIRING (:1966-1976).
 *     ELIGIBLE is exactly what a seat-less validator tunes while trying
 *     to win a seat back and RETIRING keeps paying delegators through
 *     its cooldown; UNSTAKED / AUTO_RETIRED have frozen stake;
 *   - new > current is an INCREASE and is DEFERRED two full epochs of
 *     delegator notice: pending_commission_bps := new and
 *     pending_effective_block := max(next_epoch_boundary, H + 2·epoch).
 *     The legacy source (:1978-1987) deferred ONE epoch, H + epoch; the
 *     operator widened it to two (decision file §3, 2026-09-24 "komisyon
 *     artışı 2 epoch sonra" — the P3 fix round; worked example at the
 *     computation below). The CURRENT rate does not move;
 *   - new <= current (a decrease, or an equal value) takes effect
 *     IMMEDIATELY and CLEARS any stale pending entry (:1987-1992). Equal
 *     deliberately falls through the decrease branch — that is the legacy
 *     behaviour and its only net effect is dropping a pending change
 *     (:1922-1924);
 *   - last_validator_update_block := H on BOTH paths (Rule K cooldown,
 *     :1993).
 *
 * NOTHING ELSE MOVES. status, self_stake, both delegation totals,
 * active_since / unstake_commit, the unstake destination pair and the
 * Rule N counters are all carried through from the record the mediated
 * read observed, and the SET is bound to that record by EXISTS_VHASH, so
 * the transition CANNOT change a column it does not name. There is no
 * supply movement, no validator_stats.active_count movement and no
 * snapshot / epoch interaction — a commission change is not a set change
 * (nodus_witness_vset.c owns membership, and it reads none of these
 * columns).
 *
 * The bps bound (:1953-1957) lives in rtn_vupd_parse, so the sibling
 * funding leg rejects a malformed record call through the same decoder.
 *
 * @return 0 / -1 verdict / -2 node fault.
 */
static int rtn_vupd_exec(const dna_env_view_t *env, uint16_t leg_index,
                         uint32_t gen,
                         const nodus_rt_exec_ctx_t *ctx,
                         const nodus_rt_read_res_t *reads,
                         uint16_t n_reads,
                         uint8_t *res_out, size_t res_cap,
                         size_t *res_len_out) {
    rtn_vupd_call_t c;
    uint8_t vfp[64];
    if (rtn_sys_stake_shape(env, leg_index) != 0) return -1;
    if (rtn_vupd_parse(env->buf + env->call_off[leg_index],
                       env->leg[leg_index].call_len, &c) != 0)
        return -1;
    {
        int rc = rtn_sys_stake_auth(env, leg_index, ctx, gen, vfp);
        if (rc != 0) return rc;          /* identity = the validator     */
    }

    uint64_t H = ctx->global_height;
    if (H > (uint64_t)INT64_MAX)
        return -1;                       /* last_validator_update_block is
                                          * an SQLite INTEGER column;
                                          * bounded at the SOURCE so the
                                          * rejection is a VERDICT, not
                                          * the mutate side's node-fault
                                          * class (rtn_stake_exec
                                          * precedent)                   */

    /* ── the one mediated read ──────────────────────────────────────── */
    if (n_reads != 1 || !reads) return -2;
    const nodus_rt_read_res_t *vr = &reads[0];
    if (!vr->present) return -1;         /* unknown validator (:1961-65) */
    if (vr->value_len != RTN_VAL_REC_LEN) return -2;
    if (memcmp(vr->value + RTN_VAL_PK_OFF, c.validator_pubkey,
               DNAC_PUBKEY_SIZE) != 0)
        return -2;                       /* the row this node served does
                                          * not match the key it was
                                          * fetched by: broken storage on
                                          * THIS node, never a verdict   */
    {
        uint8_t st = vr->value[RTN_VAL_STATUS_OFF];
        if (st != (uint8_t)DNAC_VALIDATOR_ACTIVE &&
            st != (uint8_t)DNAC_VALIDATOR_ELIGIBLE &&
            st != (uint8_t)DNAC_VALIDATOR_RETIRING)
            return -1;                   /* :1970-1976                   */
    }
    {
        rtn_spend_call_t fc;
        if (rtn_sysfund_parse(env, 1, &fc) != 0) return -1;
    }

    uint8_t vkey[RTN_VAL_KEY_LEN];
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, c.validator_pubkey,
                    vkey) != 0)
        return -2;
    /* writable-shape VERDICT (the fault-class block above
     * rtn_delegate_exec): a legacy-malformed row is write-frozen */
    if (!rtn_val_rec_ok(vr->value, vkey)) return -1;

    /* ── the transition, built FROM the observed record ─────────────── */
    uint8_t vnew[RTN_VAL_REC_LEN];
    memcpy(vnew, vr->value, RTN_VAL_REC_LEN);
    uint32_t cur = ((uint32_t)vnew[RTN_VAL_COMM_OFF] << 8) |
                   vnew[RTN_VAL_COMM_OFF + 1];
    if ((uint32_t)c.new_commission_bps > cur) {
        uint64_t plus_notice = 0, boundary = 0;
        if (rtn_add_bounded(H, 2u * (uint64_t)DNAC_EPOCH_LENGTH,
                            &plus_notice) != 0)
            return -1;                   /* the storage bound again, as a
                                          * VERDICT                      */
        boundary = (H / (uint64_t)DNAC_EPOCH_LENGTH) *
                   (uint64_t)DNAC_EPOCH_LENGTH;   /* <= H: no overflow   */
        if (rtn_add_bounded(boundary, (uint64_t)DNAC_EPOCH_LENGTH,
                            &boundary) != 0)
            return -1;
        /* max(next_epoch_boundary, H + 2·epoch) — the legacy shape
         * (bft.c:1984-1986 wrote max(next_boundary, H + E)) with the
         * notice widened to TWO epochs by the operator (decision file
         * docs/plans/decisions/2026-09-22-nodus-tokenomics-v3-operator.md
         * §3, 2026-09-24 "komisyon artışı 2 epoch sonra"). WHY two, under
         * P3-1 "okuma B": the rate a boundary X activates (step 1) is the
         * rate commit_next(X) (step 5) freezes into snapshot(X+E), which
         * governs (X+E, X+2E] and is PAID at X+2E by the weights of
         * copy(X−E) (src = H−3E, nodus_witness_v2_econ.c). With H+E, an
         * increase sent IN boundary block B (envelopes apply before the
         * boundary, nodus_witness_v2_apply.c phase 6e) activated at B+E and
         * was paid at B+3E from copy(B) — which still holds a delegator
         * who UNDELEGATEd at B+1, so that delegator paid a rate it had
         * already reacted to. With H+2E it activates at B+2E and is first
         * paid at B+4E from copy(B+E), which that delegator is no longer
         * in. The activator (nodus_witness_v2_epoch.c
         * v2ep_activate_commissions) fires at the FIRST boundary >= the
         * stored height, so a mid-epoch H = B+k activates at B+3E.
         * ⚠ ARITHMETIC NOTE (O12 S1, honest label, still true at 2E): the
         * boundary arm is UNREACHABLE. boundary = floor(H/E)*E + E <=
         * H + E < H + 2E, so the ternary always selects H + 2E. The
         * shape is preserved anyway — if E ever becomes per-epoch state
         * the two expressions stop coinciding, and the source is the
         * authority for the shape. A DECREASE stays immediate (below). */
        uint64_t peff = boundary > plus_notice ? boundary : plus_notice;
        vnew[RTN_VAL_PCOMM_OFF]     = (uint8_t)(c.new_commission_bps >> 8);
        vnew[RTN_VAL_PCOMM_OFF + 1] = (uint8_t)c.new_commission_bps;
        rtn_put64(vnew + RTN_VAL_PEFF_OFF, peff);
        /* commission_bps is deliberately NOT touched on this path */
    } else {
        vnew[RTN_VAL_COMM_OFF]      = (uint8_t)(c.new_commission_bps >> 8);
        vnew[RTN_VAL_COMM_OFF + 1]  = (uint8_t)c.new_commission_bps;
        vnew[RTN_VAL_PCOMM_OFF]     = 0;
        vnew[RTN_VAL_PCOMM_OFF + 1] = 0;
        rtn_put64(vnew + RTN_VAL_PEFF_OFF, 0);
    }
    rtn_put64(vnew + RTN_VAL_LASTUPD_OFF, H);      /* Rule K (:1993)     */

    dna_effect_in_t eff;
    memset(&eff, 0, sizeof(eff));
    if (rtn_row_set_eff(&eff, RTN_SYS_OP_VAL, vr, RTN_VAL_REC_LEN, vkey,
                        (uint16_t)RTN_VAL_KEY_LEN, vnew) != 0)
        return -2;
    if (dna_effect_result_encode(&eff, 1, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

static int rtn_system_exec_impl(const nodus_domain_runtime_t *rt,
                                const dna_env_view_t *env, uint16_t leg_index,
                                const nodus_rt_exec_ctx_t *ctx,
                                const nodus_rt_read_res_t *reads,
                                uint16_t n_reads,
                                uint8_t *res_out, size_t res_cap,
                                size_t *res_len_out) {
    /* `rt` is read by the CHAIN_CONFIG branch (HF-4: its generation
     * decides whether params 10-13 and 14 are votable), by the storage
     * ops (storage reward v1: GEN_STORAGE only) and — HF-6 3c — by ops
     * 1..5 (the generation-4 arms); NULL reads as generation 0. */
    if (!env || !ctx || !ctx->intent_id || !ctx->chain_id || !res_out ||
        !res_len_out)
        return -2;
    if (leg_index >= env->leg_count) return -2;
    switch (env->leg[leg_index].runtime_op) {
    case DNA_SYSRULE_STORAGE_REGISTER:
        if (!rtn_gen_storage(rt)) return -1;
        return rtn_storage_register_exec(env, leg_index, rtn_gen_trie(rt),
                                         ctx, reads, n_reads, res_out,
                                         res_cap, res_len_out);
    case DNA_SYSRULE_STORAGE_EXIT:
        if (!rtn_gen_storage(rt)) return -1;
        return rtn_storage_exit_exec(env, leg_index, ctx, reads, n_reads,
                                     res_out, res_cap, res_len_out);
    case DNA_SYSRULE_STORAGE_REPORT:
        /* archive reward (package B2a): the report rule (design rev 2.2
         * §4 — window, seat in snapshot(H), S(H) match, bitmap shape,
         * first-wins). Contract above rtn_strep_static. */
        if (!rtn_gen_storage(rt)) return -1;
        return rtn_strep_exec(env, leg_index, rtn_gen_trie(rt), ctx, reads,
                              n_reads, res_out, res_cap, res_len_out);
    case DNA_SYSRULE_GOV_PROPOSE:
        /* HF-11: the governance ops exist from generation 8 only */
        if (!rtn_gen_gov(rt)) return -1;
        return rtn_govprop_exec(rt, env, leg_index, ctx, reads, n_reads,
                                res_out, res_cap, res_len_out);
    case DNA_SYSRULE_GOV_VOTE:
        if (!rtn_gen_gov(rt)) return -1;
        return rtn_govvote_exec(env, leg_index, ctx, reads, n_reads,
                                res_out, res_cap, res_len_out);
    default:
        break;
    }
    /* HF-6 sub-slice 3c: under the HF-6 generation ops 1..5 execute
     * through the generation-4 arms only (slice 4: STAKE too). Op 10
     * (ROTATE_CONSENSUS_KEY, removed from HF-6 — decision
     * 2026-10-13-kurultay-18-summary.md item 1) has no arm in any
     * generation: it falls to the un-migrated-op default (-1).
     * Generations 1-3 fall through to the legacy execs unchanged. */
    if (rtn_gen_roles(rtn_gen_of(rt))) {
        switch (env->leg[leg_index].runtime_op) {
        case DNA_SYSRULE_STAKE:
            return rtn_stake2_exec(env, leg_index, ctx, reads, n_reads,
                                   res_out, res_cap, res_len_out);
        case DNA_SYSRULE_DELEGATE:
            return rtn_delegate2_exec(env, leg_index, ctx, reads, n_reads,
                                      res_out, res_cap, res_len_out);
        case DNA_SYSRULE_UNSTAKE:
            return rtn_unstake2_exec(env, leg_index, ctx, reads, n_reads,
                                     res_out, res_cap, res_len_out);
        case DNA_SYSRULE_UNDELEGATE:
            return rtn_undelegate2_exec(env, leg_index, ctx, reads, n_reads,
                                        res_out, res_cap, res_len_out);
        case DNA_SYSRULE_VALIDATOR_UPDATE:
            return rtn_vupd2_exec(env, leg_index, ctx, reads, n_reads,
                                  res_out, res_cap, res_len_out);
        default:
            break;                       /* CHAIN_CONFIG: below          */
        }
    }
    const uint32_t gen = rtn_gen_of(rt);
    switch (env->leg[leg_index].runtime_op) {
    case DNA_SYSRULE_STAKE:
        return rtn_stake_exec(env, leg_index, gen, ctx, reads, n_reads,
                              res_out, res_cap, res_len_out);
    case DNA_SYSRULE_DELEGATE:
        return rtn_delegate_exec(env, leg_index, gen, ctx, reads, n_reads,
                                 res_out, res_cap, res_len_out);
    case DNA_SYSRULE_UNSTAKE:
        return rtn_unstake_exec(env, leg_index, gen, ctx, reads, n_reads,
                                res_out, res_cap, res_len_out);
    case DNA_SYSRULE_UNDELEGATE:
        return rtn_undelegate_exec(env, leg_index, gen, ctx, reads, n_reads,
                                   res_out, res_cap, res_len_out);
    case DNA_SYSRULE_VALIDATOR_UPDATE:
        return rtn_vupd_exec(env, leg_index, gen, ctx, reads, n_reads,
                             res_out, res_cap, res_len_out);
    case DNA_SYSRULE_CHAIN_CONFIG:
        break;                           /* falls through to CC exec     */
    default:
        return -1;                       /* un-migrated op: fail closed  */
    }

    rtn_cc_call_t c;
    if (rtn_cc_parse(env, leg_index, &c) != 0) return -1;
    if (!ctx->auth || ctx->auth->n_signers < 1)
        return NODUS_RT_REFUSE_AUTHBIND;     /* verified submitter
                                          * authorization (reads the
                                          * verdict, Z-04)               */
    /* ── committee approval — the SOURCE authority, from the ENGINE
     * verdict (capacity season): the auth boundary verified every
     * approval signature against the engine-resolved governing snapshot
     * (kind 2), counted the DISTINCT seats into n_approvals, recorded the
     * resolved committee size and — HF-2 — summed the approving seats'
     * and the whole committee's voting power. No envelope byte, no
     * runtime and no caller supplies any of these numbers. A kind-1 leg
     * arrives with every one of them 0 and fails under either rule, like
     * an under-quorum approval set.
     *
     * WHICH RULE is the engine's committed fact ctx->hf2_active (chain
     * config param 7 at this height):
     *   - off (below the HF-2 height, and on every chain without the
     *     row): SEATS — n_approvals >= dna_bft_quorum(committee_n)
     *     (shared/dnac/ledger_ids.h). Exact quorum passes, quorum-1
     *     fails. Unchanged from before HF-2.
     *   - on: VOTING POWER, the block-commit unit and integer form
     *     (decision 2026-09-30-governance-stake-weight-and-power-cap.md
     *     item 1): committee_power > 0 AND approved_power >
     *     committee_power * 2 / 3 — cometbft's `tallied > needed` with
     *     needed = total * 2 / 3 (shared/dnac/cmt_validation.c, the
     *     VerifyCommit port's `needed` line; reference
     *     types/validation.go:37). The reference may double its total
     *     unchecked because it caps the total at MaxInt64/8
     *     (shared/dnac/cmt_vote_set.c, the quorum line's comment); this
     *     total has no such cap, so the doubling is a checked multiply
     *     and an overflow refuses. A
     *     committee whose power is 0 (or whose sum was unweighable — the
     *     auth hook's overflow answer) can approve nothing. The seat
     *     count no longer decides; n_approvals stays only the framing
     *     bound the auth hook already enforced. */
    /* HF-10 Z-04 (U-16): every refusal of the quorum block reads the
     * verdict's approval facts — NODUS_RT_REFUSE_AUTHBIND */
    if (ctx->auth->committee_n < 1) return NODUS_RT_REFUSE_AUTHBIND;
    if (ctx->hf2_active) {
        uint64_t twice = 0;
        if (ctx->auth->committee_power == 0)
            return NODUS_RT_REFUSE_AUTHBIND;
        if (dna_ck_mul_u64(ctx->auth->committee_power, 2, &twice) != 0)
            return NODUS_RT_REFUSE_AUTHBIND;
        if (!(ctx->auth->approved_power > twice / 3))
            return NODUS_RT_REFUSE_AUTHBIND;   /* HF-2 GW-1 power quorum   */
    } else if ((uint32_t)ctx->auth->n_approvals <
               dna_bft_quorum((uint32_t)ctx->auth->committee_n)) {
        return NODUS_RT_REFUSE_AUTHBIND;       /* Rule CC-F quorum         */
    }
    if (env->fee_amount != 0) return -1;      /* header block: no SYSTEM
                                          * fee sink exists this season  */

    uint64_t H = ctx->global_height;
    if (H == 0) return -1;

    /* HF-11 (plan docs/plans/approved/2026-12-09-hf11.md §2.5 step 5;
     * operator Q-12 and A5): from generation 8 the committee-approved
     * path is a TRANSITION — kept for DNAC_GOV_TRANSITION_BLOCKS after
     * A(HF-11), accepting only ids the COMMITTED generation defines and
     * applying the upper bound B; refused after it. The gate runs BEFORE
     * the scalar rule, whose `param_id > CC_PARAM_MAX_ID` test depends on
     * the binary, so every binary judges a later fork's id identically
     * (the same -1, the same gas). Below generation 8 it gates nothing:
     * replay below A is byte-identical to today. This hook is also what
     * the CheckTx dry run reaches (the shared exec_one_env). */
    if (nodus_cc_transition_rules(c.param_id, rtn_gen_of(rt), H,
                                  ctx->gov_activation_height,
                                  c.effective) != 0)
        return -1;

    /* the SAME scalar authority the legacy apply and the 0x71 approval
     * answer consume. This is where a CHAIN_CONFIG leg for an id the
     * running consensus does not read dies IN CONSENSUS (block apply),
     * not only at admission: retired ids 1 and 3 and, since 0.20.3, id 2
     * (BLOCK_INTERVAL_SEC) — dnac_cfg_param_read_by_consensus. The item
     * is refused before the one effect below, so no history row. */
    if (nodus_chain_config_scalar_rules(c.param_id, c.new_value,
                                        c.signed_at, c.valid_before,
                                        c.effective, c.nonce) != 0)
        return -1;
    /* O15F D2 — V2-lane TARGET_ACTIVE_COUNT range narrowing [7..32]
     * (tokenomics-v3 P3-7: the ceiling moved 30 -> 32; decision file §3
     * 2026-09-24 "P3 soruları" (4) "yönetişim aralığı [7, 32]").
     * The shared scalar rule above admits [7..128]; a successor's active
     * set can never exceed NODUS_V2_ACTIVE_SET_MAX (32, the set-layer
     * invariant, nodus_witness.h), so a runtime-op-6 CC envelope raising
     * the target above 32 is a deterministic VERDICT reject. This exec
     * hook is PURE (no witness handle), so the bound is V2-lane-GLOBAL —
     * every production V2 chain is a successor, and a 32-bounded fixture
     * chain is strictly safer; the legacy CC apply path never enters this
     * hook and keeps [7..128]. The set-layer guards (D1: target clamp /
     * insert / resolve / seam) are the defense-in-depth backstop. */
    if (c.param_id == DNAC_CFG_TARGET_ACTIVE_COUNT &&
        c.new_value > NODUS_V2_ACTIVE_SET_MAX)
        return -1;
    /* freshness (CC-G) + per-param grace (CC-C), 1:1 from the legacy
     * nodus_chain_config_apply (deleted, HF-4 review L1 F1) */
    if (H > c.valid_before) return -1;
    {
        uint64_t floor_h;
        if (dna_ck_add_u64(H, nodus_chain_config_grace_for_param(
                                  c.param_id), &floor_h) != 0)
            return -1;
        if (c.effective < floor_h) return -1;
    }
    /* HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4
     * §1.2) — the STATEFUL rules, the ONE authority the 0x71 responder
     * applies too: param 9 single use (ctx->ruleset_gen2_voted — an
     * UNMETERED engine fact, NOT a mediated read, so this leg still reads
     * nothing and a refused param-9 leg committed before HF-4 replays
     * with the same code and the same gas_used), HF-2 active, H-1 not an
     * epoch boundary; params 10-13 only while generation 2 judges (this
     * runtime's own generation; 0 for a synthetic runtime). A refusal
     * here is the same verdict class, at the same point (no reads, no
     * effect charged), as the scalar refusal above.
     * HF-6 slice 8c (design docs/plans/2026-10-03-hf5-validator-owner-
     * stake-design.md rev 6 §8): the param-18 vote reads two facts of the
     * same UNMETERED engine class — its single-use fact
     * ctx->ruleset_gen_roles_voted (rule (a)) and "any param-16 row"
     * ctx->ruleset_gen_storage_voted (RETIRED id 16, rule (a')); only the
     * param-18 rule reads either.
     * HF-7 (snapshot design §10.2 item 1): the param-22 vote reads its
     * single-use fact ctx->ruleset_gen_roots_voted (rule (a)) — the same
     * UNMETERED engine class; only the param-22 rule reads it.
     * HF-9 (plan §7.1): the param-24 vote reads its single-use fact
     * ctx->ruleset_gen_trie_voted (rule (a)) — the same UNMETERED engine
     * class; only the param-24 rule reads it. */
    {
        /* Nodus EVM: + the EVM_ACTIVE facts (hf3_active / gas_price_on /
         * evm_active_voted — UNMETERED engine facts like the two above);
         * ids 1..13 read none of them and answer exactly as before. */
        nodus_cc_state_facts_t facts;
        memset(&facts, 0, sizeof(facts));
        facts.hf2_active = ctx->hf2_active;
        facts.hf3_active = ctx->hf3_active;
        facts.gas_price_on = ctx->gas_price_on;
        facts.ruleset_gen2_voted = ctx->ruleset_gen2_voted;
        facts.evm_active_voted = ctx->evm_active_voted;
        facts.ruleset_gen_storage_voted = ctx->ruleset_gen_storage_voted;
        facts.ruleset_gen_roles_voted = ctx->ruleset_gen_roles_voted;
        facts.ruleset_gen_roots_voted = ctx->ruleset_gen_roots_voted;
        facts.mldsa_active_voted = ctx->mldsa_active_voted;
        facts.ruleset_gen_trie_voted = ctx->ruleset_gen_trie_voted;
        facts.ruleset_gen_slash_voted = ctx->ruleset_gen_slash_voted;
        facts.ruleset_gen_gov_voted = ctx->ruleset_gen_gov_voted;
        /* facts.storage_limit_defined stays 0 on purpose: this committee-
         * approved path refuses param 28 at every height */
        facts.chain_initial_height = ctx->chain_initial_height; /* F5 */
        facts.judging_generation = rt ? rt->generation : 0u;
        if (nodus_chain_config_stateful_rules_ex(c.param_id, c.effective,
                                                 &facts) != 0)
            return -1;
    }

    /* tokenomics-v3 P2 (P2-4): the read plan emits nothing for a
     * chain-config leg since the INFLATION_START monotonicity rule left
     * with parameter id 3 (RETIRED — refused by the scalar rules above,
     * so no id-3 leg ever reaches this line). */
    (void)reads;
    if (n_reads != 0) return -2;

    /* ── the ONE effect: CREATE the committed history row ───────────── */
    uint8_t key[RTN_CC_KEY_LEN], val[RTN_CC_VAL_LEN];
    rtn_put32(key, (uint32_t)c.param_id);
    rtn_put64(key + 4, c.effective);
    rtn_put64(val, c.new_value);
    rtn_put64(val + 8, H);
    rtn_put64(val + 16, c.nonce);
    /* PROVENANCE = the canonical INTENT identity (intent season): the
     * cc merkle leaf excludes tx_hash (audit column), but the row is a
     * consensus-owned record — two valid committee subsets approving the
     * same proposal must commit byte-identical rows. */
    memcpy(val + 24, ctx->intent_id, 64);

    dna_effect_in_t eff;
    memset(&eff, 0, sizeof(eff));
    eff.hdr.op_id = RTN_SYS_OP_CC;
    eff.hdr.effect_kind = DNA_EFFECT_CREATE;
    eff.hdr.precond_tag = DNA_EFFECT_PRE_ABSENT;   /* PK replay reject   */
    eff.hdr.key_len = RTN_CC_KEY_LEN;
    eff.hdr.value_len = RTN_CC_VAL_LEN;
    eff.key = key;
    eff.value = val;
    if (dna_effect_result_encode(&eff, 1, res_out, res_cap,
                                 res_len_out) != 0)
        return -2;
    return 0;
}

/* ── HF-10 Z-04: the four hook entry points (contract: the header) ─────
 * Each runs its `_impl` and folds the verdict-reading refusal class
 * (NODUS_RT_REFUSE_AUTHBIND, -3) back to -1 when its runtime judges below
 * generation NODUS_RT_GEN_SLASH, so every earlier generation's hook result
 * is byte-identical to before the class existed. A NULL or synthetic
 * runtime reads as generation 0. */
int nodus_rt_core_read_plan(const nodus_domain_runtime_t *rt,
                            const dna_env_view_t *env, uint16_t leg_index,
                            const nodus_rt_exec_ctx_t *ctx,
                            nodus_rt_read_req_t *reqs_out,
                            uint16_t max_reqs, uint16_t *n_out) {
    return rtn_authbind_fold(
        rtn_core_read_plan_impl(rt, env, leg_index, ctx, reqs_out, max_reqs,
                                n_out), rtn_gen_of(rt));
}

int nodus_rt_core_exec(const nodus_domain_runtime_t *rt,
                       const dna_env_view_t *env, uint16_t leg_index,
                       const nodus_rt_exec_ctx_t *ctx,
                       const nodus_rt_read_res_t *reads, uint16_t n_reads,
                       uint8_t *res_out, size_t res_cap,
                       size_t *res_len_out) {
    return rtn_authbind_fold(
        rtn_core_exec_impl(rt, env, leg_index, ctx, reads, n_reads, res_out,
                           res_cap, res_len_out), rtn_gen_of(rt));
}

int nodus_rt_system_read_plan(const nodus_domain_runtime_t *rt,
                              const dna_env_view_t *env, uint16_t leg_index,
                              const nodus_rt_exec_ctx_t *ctx,
                              nodus_rt_read_req_t *reqs_out,
                              uint16_t max_reqs, uint16_t *n_out) {
    return rtn_authbind_fold(
        rtn_system_read_plan_impl(rt, env, leg_index, ctx, reqs_out,
                                  max_reqs, n_out), rtn_gen_of(rt));
}

int nodus_rt_system_exec(const nodus_domain_runtime_t *rt,
                         const dna_env_view_t *env, uint16_t leg_index,
                         const nodus_rt_exec_ctx_t *ctx,
                         const nodus_rt_read_res_t *reads, uint16_t n_reads,
                         uint8_t *res_out, size_t res_cap,
                         size_t *res_len_out) {
    return rtn_authbind_fold(
        rtn_system_exec_impl(rt, env, leg_index, ctx, reads, n_reads,
                             res_out, res_cap, res_len_out),
        rtn_gen_of(rt));
}

/* ── The compiled SYSTEM storage adapter ────────────────────────────── */

/* 0 = row found (val filled), 1 = absent, -1 = fault. */
static int rtn_sys_cc_fetch(nodus_witness_t *w, const uint8_t *key,
                            uint8_t val[RTN_CC_VAL_LEN]) {
    uint32_t param = ((uint32_t)key[0] << 24) | ((uint32_t)key[1] << 16) |
                     ((uint32_t)key[2] << 8) | key[3];
    uint64_t eff = rtn_get64(key + 4);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT new_value, commit_block, proposal_nonce, tx_hash "
            "FROM chain_config_history "
            "WHERE param_id = ?1 AND effective_block = ?2",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)param);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)eff);
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_ROW) {
        const uint8_t *txh = sqlite3_column_blob(st, 3);
        sqlite3_int64 nv = sqlite3_column_int64(st, 0);
        sqlite3_int64 cb = sqlite3_column_int64(st, 1);
        sqlite3_int64 pn = sqlite3_column_int64(st, 2);
        /* negative stored integers = malformed row, fail closed (the
         * rtn_core_row_record rule) */
        if (txh && sqlite3_column_bytes(st, 3) == 64 &&
            nv >= 0 && cb >= 0 && pn >= 0) {
            rtn_put64(val, (uint64_t)nv);
            rtn_put64(val + 8, (uint64_t)cb);
            rtn_put64(val + 16, (uint64_t)pn);
            memcpy(val + 24, txh, 64);
            out = 0;
        }
    } else if (rc == SQLITE_DONE) {
        out = 1;
    }
    sqlite3_finalize(st);
    return out;
}

/* ── O11 stake-lifecycle row access ──────────────────────────────────
 *
 * The validators / delegations / validator_stats tables are SYSTEM-LOCAL
 * LEGACY STATE with no domain_id column — they are reachable only
 * through THIS adapter, which only the compiled SYSTEM runtime entry
 * binds, so the domain scope IS the binding (the `tokens` precedent).
 *
 * ⚠ MIGRATION OBLIGATION (owned by the V2 ACTIVATION season, not this
 * slice — the tokens-table precedent): these three tables are shared
 * with the LIVE legacy lane, whose writers never faced this slice's
 * write rules. A legacy chain can hold rows the V2 mutate side would
 * refuse (a commission_bps above 10000 — apply_stake never bounded it;
 * an unstake_destination_fp that is not 128 lowercase hex — the former
 * legacy genesis seeder, since deleted, copied a chain_def iv_fp verbatim).
 * Such
 * rows still READ (the fetch side deliberately enforces only the SHAPE
 * bounds the merkle leaf loader enforces, so the mediated read can serve
 * exactly what the state root already commits) but cannot be rewritten
 * by a V2 effect. Single-lane cutover must reconcile them before
 * activation.
 * ⚠ (O11 R2 finding) The freeze notably reaches UNDELEGATE: a
 * delegator to a malformed-row validator cannot exit through V2 until
 * reconciliation, whereas the legacy lane guarantees the exit is never
 * blocked (bft.c:1816-1818). The reconciliation owner must repair such
 * rows BEFORE cutover precisely so that guarantee survives. */

/* Build the canonical RTN_VAL_REC_LEN-byte (5381) validator record from
 * one row statement.
 * Column order = the SELECT below = the merkle leaf order. Fail-closed
 * on every malformed shape, exactly the checks load_validator_leaves
 * makes before hashing (merkle.c:941-1056) — a corrupt row is never
 * surfaced as a value. @return 0 / -1 malformed. */
static int rtn_sys_val_row(sqlite3_stmt *st, uint8_t rec[RTN_VAL_REC_LEN]) {
    const uint8_t *pk  = sqlite3_column_blob(st, 0);
    const uint8_t *dpk = sqlite3_column_blob(st, 11);
    if (!pk || sqlite3_column_bytes(st, 0) != DNAC_PUBKEY_SIZE) return -1;
    if (!dpk || sqlite3_column_bytes(st, 11) != DNAC_PUBKEY_SIZE) return -1;
    /* the fingerprint window: a SQL NULL is refused (never a substituted
     * 128 zeros) and an over-long value is refused (never truncated
     * inside a hashed value) — merkle.c:1017-1034. An EMPTY or short
     * value is legal and zero-pads, exactly as the leaf loader does. */
    if (sqlite3_column_type(st, 10) == SQLITE_NULL) return -1;
    const char *fp = (const char *)sqlite3_column_text(st, 10);
    size_t fp_len = fp ? strlen(fp) : 0;
    if (fp_len > RTN_VAL_DFP_LEN) return -1;
    /* a NEGATIVE stored integer is a malformed row (the
     * rtn_core_row_record rule); the two bps columns and the status byte
     * additionally have to fit their wire widths */
    sqlite3_int64 self = sqlite3_column_int64(st, 1);
    sqlite3_int64 totd = sqlite3_column_int64(st, 2);
    sqlite3_int64 extd = sqlite3_column_int64(st, 3);
    sqlite3_int64 comm = sqlite3_column_int64(st, 4);
    sqlite3_int64 pcom = sqlite3_column_int64(st, 5);
    sqlite3_int64 peff = sqlite3_column_int64(st, 6);
    sqlite3_int64 stat = sqlite3_column_int64(st, 7);
    sqlite3_int64 sinc = sqlite3_column_int64(st, 8);
    sqlite3_int64 ucom = sqlite3_column_int64(st, 9);
    sqlite3_int64 lupd = sqlite3_column_int64(st, 12);
    sqlite3_int64 miss = sqlite3_column_int64(st, 13);
    if (self < 0 || totd < 0 || extd < 0 || peff < 0 || sinc < 0 ||
        ucom < 0 || lupd < 0 || miss < 0)
        return -1;
    if (comm < 0 || comm > UINT16_MAX || pcom < 0 || pcom > UINT16_MAX)
        return -1;
    if (stat < 0 || stat > UINT8_MAX) return -1;
    memset(rec, 0, RTN_VAL_REC_LEN);
    memcpy(rec + RTN_VAL_PK_OFF, pk, DNAC_PUBKEY_SIZE);
    rtn_put64(rec + RTN_VAL_SELF_OFF, (uint64_t)self);
    rtn_put64(rec + RTN_VAL_TOTDEL_OFF, (uint64_t)totd);
    rtn_put64(rec + RTN_VAL_EXTDEL_OFF, (uint64_t)extd);
    rec[RTN_VAL_COMM_OFF]      = (uint8_t)((uint64_t)comm >> 8);
    rec[RTN_VAL_COMM_OFF + 1]  = (uint8_t)comm;
    rec[RTN_VAL_PCOMM_OFF]     = (uint8_t)((uint64_t)pcom >> 8);
    rec[RTN_VAL_PCOMM_OFF + 1] = (uint8_t)pcom;
    rtn_put64(rec + RTN_VAL_PEFF_OFF, (uint64_t)peff);
    rec[RTN_VAL_STATUS_OFF] = (uint8_t)stat;
    rtn_put64(rec + RTN_VAL_SINCE_OFF, (uint64_t)sinc);
    rtn_put64(rec + RTN_VAL_UCOMMIT_OFF, (uint64_t)ucom);
    if (fp_len > 0) memcpy(rec + RTN_VAL_DFP_OFF, fp, fp_len);
    memcpy(rec + RTN_VAL_DPK_OFF, dpk, DNAC_PUBKEY_SIZE);
    rtn_put64(rec + RTN_VAL_LASTUPD_OFF, (uint64_t)lupd);
    rtn_put64(rec + RTN_VAL_MISSED_OFF, (uint64_t)miss);
    return 0;
}

/* 0 = record built, 1 = absent, -1 = fault. */
static int rtn_sys_val_fetch(nodus_witness_t *w, const uint8_t *key,
                             uint16_t key_len,
                             uint8_t rec[RTN_VAL_REC_LEN]) {
    if (key_len != RTN_VAL_KEY_LEN) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT pubkey, self_stake, total_delegated, "
            "external_delegated, commission_bps, pending_commission_bps, "
            "pending_effective_block, status, active_since_block, "
            "unstake_commit_block, unstake_destination_fp, "
            "unstake_destination_pubkey, last_validator_update_block, "
            "consecutive_missed_epochs FROM validators "
            "WHERE pubkey_hash = ?1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, key, RTN_VAL_KEY_LEN, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    int out;
    if (rc == SQLITE_ROW)
        out = rtn_sys_val_row(st, rec) == 0 ? 0 : -1;
    else
        out = rc == SQLITE_DONE ? 1 : -1;
    sqlite3_finalize(st);
    return out;
}

/* 0 = record built, 1 = absent, -1 = fault. */
static int rtn_sys_del_fetch(nodus_witness_t *w, const uint8_t *key,
                             uint16_t key_len,
                             uint8_t rec[RTN_DEL_REC_LEN]) {
    if (key_len != RTN_DEL_KEY_LEN) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT delegator_pubkey, validator_pubkey, amount, "
            "delegated_at_block FROM delegations "
            "WHERE delegator_hash = ?1 AND validator_hash = ?2",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 2, key + 64, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_ROW) {
        const uint8_t *dpk = sqlite3_column_blob(st, 0);
        const uint8_t *vpk = sqlite3_column_blob(st, 1);
        sqlite3_int64 amt = sqlite3_column_int64(st, 2);
        sqlite3_int64 at  = sqlite3_column_int64(st, 3);
        if (dpk && sqlite3_column_bytes(st, 0) == DNAC_PUBKEY_SIZE &&
            vpk && sqlite3_column_bytes(st, 1) == DNAC_PUBKEY_SIZE &&
            amt >= 0 && at >= 0) {
            memset(rec, 0, RTN_DEL_REC_LEN);
            memcpy(rec + RTN_DEL_DPK_OFF, dpk, DNAC_PUBKEY_SIZE);
            memcpy(rec + RTN_DEL_VPK_OFF, vpk, DNAC_PUBKEY_SIZE);
            rtn_put64(rec + RTN_DEL_AMT_OFF, (uint64_t)amt);
            rtn_put64(rec + RTN_DEL_AT_OFF, (uint64_t)at);
            out = 0;
        }
    } else if (rc == SQLITE_DONE) {
        out = 1;
    }
    sqlite3_finalize(st);
    return out;
}

/* Rule-A input: how many delegations reference one validator. Mirrors
 * nodus_delegation_count_by_validator (delegation.c:297-330) but keyed
 * by the row hash directly — the hook has the hash, never the pubkey's
 * table row. A COUNT always yields exactly one row.
 * @return 0 with *out set / -1 fault. */
static int rtn_sys_delegcnt_fetch(nodus_witness_t *w, const uint8_t *key,
                                  uint16_t key_len, uint64_t *out) {
    if (key_len != 64) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT COUNT(*) FROM delegations WHERE validator_hash = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    int ret = -1;
    if (rc == SQLITE_ROW) {
        sqlite3_int64 n = sqlite3_column_int64(st, 0);
        if (n >= 0) { *out = (uint64_t)n; ret = 0; }
    }
    sqlite3_finalize(st);
    return ret;
}

/* 0 = value fetched, 1 = absent, -1 = fault. */
static int rtn_sys_stats_fetch(nodus_witness_t *w, const uint8_t *key,
                               uint16_t key_len, uint64_t *out) {
    if (key_len != 1 || key[0] != RTN_STATS_SEL_ACTIVE) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT value FROM validator_stats WHERE key = 'active_count'",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc = sqlite3_step(st);
    int ret;
    if (rc == SQLITE_ROW) {
        sqlite3_int64 v = sqlite3_column_int64(st, 0);
        ret = v < 0 ? -1 : 0;            /* negative counter = malformed */
        if (ret == 0) *out = (uint64_t)v;
    } else {
        ret = rc == SQLITE_DONE ? 1 : -1;
    }
    sqlite3_finalize(st);
    return ret;
}

/* Validate one canonical validator record on the MUTATE side: exactly
 * ONE encoding per row, and the KEY and the VALUE cannot disagree (the
 * key is SHA3-512(tag ‖ pubkey) of the pubkey the record carries — so a
 * caller cannot file a validator's record under another's identity).
 * Numeric columns must fit the SQLite INTEGER storage bound, or they
 * would round-trip negative and poison every later fetch (the
 * rtn_token_rec_ok discipline). @return 1 ok / 0 reject. */
static int rtn_val_rec_ok(const uint8_t *v, const uint8_t *key) {
    static const uint32_t u64_offs[] = {
        RTN_VAL_SELF_OFF, RTN_VAL_TOTDEL_OFF, RTN_VAL_EXTDEL_OFF,
        RTN_VAL_PEFF_OFF, RTN_VAL_SINCE_OFF, RTN_VAL_UCOMMIT_OFF,
        RTN_VAL_LASTUPD_OFF, RTN_VAL_MISSED_OFF
    };
    uint8_t want[64];
    if (rtn_tag_key(NODUS_TREE_TAG_VALIDATOR, v + RTN_VAL_PK_OFF,
                    want) != 0)
        return 0;
    if (memcmp(want, key, 64) != 0) return 0;
    for (size_t i = 0; i < sizeof(u64_offs) / sizeof(u64_offs[0]); i++)
        if (rtn_get64(v + u64_offs[i]) > (uint64_t)INT64_MAX) return 0;
    if (!rtn_hex_lower_ok(v + RTN_VAL_DFP_OFF, RTN_VAL_DFP_LEN)) return 0;
    {
        uint32_t comm = ((uint32_t)v[RTN_VAL_COMM_OFF] << 8) |
                        v[RTN_VAL_COMM_OFF + 1];
        uint32_t pcom = ((uint32_t)v[RTN_VAL_PCOMM_OFF] << 8) |
                        v[RTN_VAL_PCOMM_OFF + 1];
        if (comm > DNAC_COMMISSION_BPS_MAX ||
            pcom > DNAC_COMMISSION_BPS_MAX)
            return 0;
    }
    if (v[RTN_VAL_STATUS_OFF] > (uint8_t)DNAC_VALIDATOR_ELIGIBLE)
        return 0;                        /* undefined lifecycle value    */
    return 1;
}

/* The delegation mirror of rtn_val_rec_ok: BOTH halves of the composite
 * key must be the tagged hashes of the two pubkeys the record carries.
 * @return 1 ok / 0 reject. */
static int rtn_del_rec_ok(const uint8_t *v, const uint8_t *key) {
    uint8_t want[64];
    if (rtn_tag_key(NODUS_TREE_TAG_DELEGATION, v + RTN_DEL_DPK_OFF,
                    want) != 0)
        return 0;
    if (memcmp(want, key, 64) != 0) return 0;
    if (rtn_tag_key(NODUS_TREE_TAG_DELEGATION, v + RTN_DEL_VPK_OFF,
                    want) != 0)
        return 0;
    if (memcmp(want, key + 64, 64) != 0) return 0;
    if (rtn_get64(v + RTN_DEL_AMT_OFF) > (uint64_t)INT64_MAX) return 0;
    if (rtn_get64(v + RTN_DEL_AT_OFF) > (uint64_t)INT64_MAX) return 0;
    return 1;
}

/* ── HF-6 sub-slice 3c — generation-4 row access (ops 13 / 14 / 15) ────
 * Keyed by the values the generation-4 edge wrote (sub-slice 3b):
 * validators.pubkey_hash = validator_id, joined to v2_validator_roles on
 * it; delegations (delegator_hash, validator_hash) = (delegator_fp,
 * validator_id). Nothing is hashed — the key IS the column value. Every
 * SQL step is checked; a fault is never reported as "absent". */

static int rtn_all_zero(const uint8_t *p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

/* Build the 5389-byte generation-4 validator record for `key`.
 * The SELECT is a LEFT JOIN from validators, so a validators row without
 * its roles row is SEEN (and refused as a fault), never "absent"; an
 * orphan roles row (no validators row) is probed and refused the same
 * way. The shape bounds are rtn_sys_val_row's (no negative integer, the
 * bps / status widths) plus the roles columns' exact lengths.
 * @return 0 = record built, 1 = absent from both tables, -1 = fault. */
static int rtn_sys_val2_fetch(nodus_witness_t *w, const uint8_t *key,
                              uint16_t key_len,
                              uint8_t rec[RTN_VAL2_REC_LEN]) {
    if (key_len != RTN_VAL2_KEY_LEN) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT v.pubkey, v.self_stake, v.total_delegated, "
            "v.external_delegated, v.commission_bps, "
            "v.pending_commission_bps, v.pending_effective_block, v.status, "
            "v.active_since_block, v.unstake_commit_block, "
            "v.last_validator_update_block, v.consecutive_missed_epochs, "
            "r.validator_id, r.owner_fp, r.pending_consensus_pubkey, "
            "r.consensus_key_effective_epoch "
            "FROM validators v LEFT JOIN v2_validator_roles r "
            "ON r.validator_id = v.pubkey_hash WHERE v.pubkey_hash = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_bind_blob(st, 1, key, RTN_VAL2_KEY_LEN,
                          SQLITE_TRANSIENT) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE) {
        sqlite3_finalize(st);
        /* no validators row: a roles row alone is a half-migrated FAULT */
        st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT 1 FROM v2_validator_roles WHERE validator_id = ?1",
                -1, &st, NULL) != SQLITE_OK)
            return -1;
        if (sqlite3_bind_blob(st, 1, key, RTN_VAL2_KEY_LEN,
                              SQLITE_TRANSIENT) != SQLITE_OK) {
            sqlite3_finalize(st);
            return -1;
        }
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc == SQLITE_DONE) return 1;
        return -1;                       /* orphan roles row, or a fault */
    }
    int out = -1;
    if (rc == SQLITE_ROW) {
        const uint8_t *pk  = sqlite3_column_blob(st, 0);
        const uint8_t *vid = sqlite3_column_blob(st, 12);
        const uint8_t *own = sqlite3_column_blob(st, 13);
        const uint8_t *ppk = sqlite3_column_blob(st, 14);
        sqlite3_int64 self = sqlite3_column_int64(st, 1);
        sqlite3_int64 totd = sqlite3_column_int64(st, 2);
        sqlite3_int64 extd = sqlite3_column_int64(st, 3);
        sqlite3_int64 comm = sqlite3_column_int64(st, 4);
        sqlite3_int64 pcom = sqlite3_column_int64(st, 5);
        sqlite3_int64 peff = sqlite3_column_int64(st, 6);
        sqlite3_int64 stat = sqlite3_column_int64(st, 7);
        sqlite3_int64 sinc = sqlite3_column_int64(st, 8);
        sqlite3_int64 ucom = sqlite3_column_int64(st, 9);
        sqlite3_int64 lupd = sqlite3_column_int64(st, 10);
        sqlite3_int64 miss = sqlite3_column_int64(st, 11);
        sqlite3_int64 keff = sqlite3_column_int64(st, 15);
        if (pk && sqlite3_column_bytes(st, 0) == DNAC_PUBKEY_SIZE &&
            sqlite3_column_type(st, 12) != SQLITE_NULL &&
            vid && sqlite3_column_bytes(st, 12) == 64 &&
            own && sqlite3_column_bytes(st, 13) == 64 &&
            ppk && sqlite3_column_bytes(st, 14) == DNAC_PUBKEY_SIZE &&
            sqlite3_column_type(st, 15) == SQLITE_INTEGER &&
            memcmp(vid, key, 64) == 0 &&
            self >= 0 && totd >= 0 && extd >= 0 && peff >= 0 &&
            sinc >= 0 && ucom >= 0 && lupd >= 0 && miss >= 0 &&
            /* both pending fields ZERO (no key rotation in HF-6, khan
             * decision 2026-10-13-kurultay-18-summary.md item 4): any
             * other value is a malformed row — a FAULT, never served */
            keff == 0 && rtn_all_zero(ppk, DNAC_PUBKEY_SIZE) &&
            comm >= 0 && comm <= UINT16_MAX &&
            pcom >= 0 && pcom <= UINT16_MAX &&
            stat >= 0 && stat <= UINT8_MAX) {
            memset(rec, 0, RTN_VAL2_REC_LEN);
            memcpy(rec + RTN_VAL2_ID_OFF, key, 64);
            memcpy(rec + RTN_VAL2_OWNER_OFF, own, 64);
            memcpy(rec + RTN_VAL2_CPK_OFF, pk, DNAC_PUBKEY_SIZE);
            memcpy(rec + RTN_VAL2_PPK_OFF, ppk, DNAC_PUBKEY_SIZE);
            rtn_put64(rec + RTN_VAL2_KEFF_OFF, (uint64_t)keff);
            rtn_put64(rec + RTN_VAL2_SELF_OFF, (uint64_t)self);
            rtn_put64(rec + RTN_VAL2_TOTDEL_OFF, (uint64_t)totd);
            rtn_put64(rec + RTN_VAL2_EXTDEL_OFF, (uint64_t)extd);
            rec[RTN_VAL2_COMM_OFF]      = (uint8_t)((uint64_t)comm >> 8);
            rec[RTN_VAL2_COMM_OFF + 1]  = (uint8_t)comm;
            rec[RTN_VAL2_PCOMM_OFF]     = (uint8_t)((uint64_t)pcom >> 8);
            rec[RTN_VAL2_PCOMM_OFF + 1] = (uint8_t)pcom;
            rtn_put64(rec + RTN_VAL2_PEFF_OFF, (uint64_t)peff);
            rec[RTN_VAL2_STATUS_OFF] = (uint8_t)stat;
            rtn_put64(rec + RTN_VAL2_SINCE_OFF, (uint64_t)sinc);
            rtn_put64(rec + RTN_VAL2_UCOMMIT_OFF, (uint64_t)ucom);
            rtn_put64(rec + RTN_VAL2_LASTUPD_OFF, (uint64_t)lupd);
            rtn_put64(rec + RTN_VAL2_MISSED_OFF, (uint64_t)miss);
            out = 0;
        }
    }
    sqlite3_finalize(st);                /* pubkey_hash is the PK: 1 row */
    return out;
}

/* Build the 144-byte generation-4 delegation record for `key` =
 * delegator_fp ‖ validator_id through the sub-slice-3a accessor (which
 * refuses a malformed row — amount outside [1, INT64_MAX], a negative
 * height — as a fault). @return 0 built / 1 absent / -1 fault. */
static int rtn_sys_del2_fetch(nodus_witness_t *w, const uint8_t *key,
                              uint16_t key_len,
                              uint8_t rec[RTN_DEL2_REC_LEN]) {
    if (key_len != RTN_DEL2_KEY_LEN) return -1;
    nodus_v2_delegation_row_t row;
    int rc = nodus_delegation_v2_get(w, key, key + 64, &row);
    if (rc != 0) return rc == 1 ? 1 : -1;
    if (row.amount > (uint64_t)INT64_MAX ||
        row.delegated_at_block > (uint64_t)INT64_MAX)
        return -1;
    memset(rec, 0, RTN_DEL2_REC_LEN);
    memcpy(rec + RTN_DEL2_DFP_OFF, row.delegator_fp, 64);
    memcpy(rec + RTN_DEL2_VID_OFF, row.validator_id, 64);
    rtn_put64(rec + RTN_DEL2_AMT_OFF, row.amount);
    rtn_put64(rec + RTN_DEL2_AT_OFF, row.delegated_at_block);
    return 0;
}

/* The per-validator cap input under generation 4: how many delegation
 * rows name `key` (= validator_id) — the sub-slice-3a accessor. A COUNT
 * always answers. @return 0 with *out set / -1 fault. */
static int rtn_sys_delegcnt2_fetch(nodus_witness_t *w, const uint8_t *key,
                                   uint16_t key_len, uint64_t *out) {
    if (key_len != RTN_VAL2_KEY_LEN) return -1;
    int n = 0;
    if (nodus_delegation_v2_count_by_validator(w, key, &n) != 0) return -1;
    if (n < 0) return -1;
    *out = (uint64_t)n;
    return 0;
}

/* The writable shape of a generation-4 validator record (the
 * rtn_val_rec_ok discipline): the key IS the record's validator_id;
 * validator_id and owner_fp are not all zero (each is a SHA3-512 output
 * in every legal state — design §6.5 add-on rule); both pending fields
 * ZERO (2592 × 0x00 AND epoch 0 — the §6.3 fields are kept but HF-6 has
 * no key rotation, khan decision 2026-10-13-kurultay-18-summary.md item
 * 4); every u64 within the SQLite INTEGER bound; both bps within
 * DNAC_COMMISSION_BPS_MAX; a defined status.
 * @return 1 ok / 0 reject. */
static int rtn_val2_rec_ok(const uint8_t *v, const uint8_t *key) {
    static const uint32_t u64_offs[] = {
        RTN_VAL2_KEFF_OFF, RTN_VAL2_SELF_OFF, RTN_VAL2_TOTDEL_OFF,
        RTN_VAL2_EXTDEL_OFF, RTN_VAL2_PEFF_OFF, RTN_VAL2_SINCE_OFF,
        RTN_VAL2_UCOMMIT_OFF, RTN_VAL2_LASTUPD_OFF, RTN_VAL2_MISSED_OFF
    };
    if (memcmp(v + RTN_VAL2_ID_OFF, key, RTN_VAL2_KEY_LEN) != 0) return 0;
    if (rtn_all_zero(v + RTN_VAL2_ID_OFF, 64) ||
        rtn_all_zero(v + RTN_VAL2_OWNER_OFF, 64))
        return 0;
    if (!rtn_all_zero(v + RTN_VAL2_PPK_OFF, DNAC_PUBKEY_SIZE) ||
        rtn_get64(v + RTN_VAL2_KEFF_OFF) != 0)
        return 0;                        /* a pending field not zero     */
    for (size_t i = 0; i < sizeof(u64_offs) / sizeof(u64_offs[0]); i++)
        if (rtn_get64(v + u64_offs[i]) > (uint64_t)INT64_MAX) return 0;
    if (rtn_get16(v + RTN_VAL2_COMM_OFF) > DNAC_COMMISSION_BPS_MAX ||
        rtn_get16(v + RTN_VAL2_PCOMM_OFF) > DNAC_COMMISSION_BPS_MAX)
        return 0;
    if (v[RTN_VAL2_STATUS_OFF] > (uint8_t)DNAC_VALIDATOR_ELIGIBLE)
        return 0;                        /* undefined lifecycle value    */
    return 1;
}

/* The generation-4 delegation mirror: the key IS the record's
 * delegator_fp ‖ validator_id; amount and height within the INTEGER bound.
 * @return 1 ok / 0 reject. */
static int rtn_del2_rec_ok(const uint8_t *v, const uint8_t *key) {
    if (memcmp(v, key, RTN_DEL2_KEY_LEN) != 0) return 0;
    if (rtn_get64(v + RTN_DEL2_AMT_OFF) > (uint64_t)INT64_MAX) return 0;
    if (rtn_get64(v + RTN_DEL2_AT_OFF) > (uint64_t)INT64_MAX) return 0;
    return 1;
}

/* The generation-4 validator SET (op 13): exactly the record's columns —
 * the eleven mutable `validators` columns the §6.3 leaf carries, then the
 * roles row's two pending fields (always zero: the caller's
 * rtn_val2_rec_ok refused any other value). IMMUTABLE and checked by the
 * WHERE clauses, never written: validator_id (the key), the consensus
 * pubkey (`validators.pubkey` — no key rotation in HF-6) and owner_fp
 * (K3).
 * `unstake_destination_*` are not in the record and are NOT touched (they
 * left the leaf, §6.3; decision D4). Two statements inside the block
 * transaction the engine holds; each must change exactly one row — a
 * mismatch is a FAULT (the engine rolls the block back).
 * @return NODUS_ADAPTER_OK / NODUS_ADAPTER_ERR_STORAGE_FAULT. */
static nodus_adapter_status_t rtn_sys_val2_set(nodus_witness_t *w,
                                               const uint8_t *key,
                                               const uint8_t *v) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "UPDATE validators SET self_stake = ?1, total_delegated = ?2, "
            "external_delegated = ?3, commission_bps = ?4, "
            "pending_commission_bps = ?5, pending_effective_block = ?6, "
            "status = ?7, active_since_block = ?8, "
            "unstake_commit_block = ?9, last_validator_update_block = ?10, "
            "consecutive_missed_epochs = ?11 "
            "WHERE pubkey_hash = ?12 AND pubkey = ?13",
            -1, &st, NULL) != SQLITE_OK)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    if (sqlite3_bind_int64(st, 1,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_SELF_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_TOTDEL_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 3,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_EXTDEL_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 4,
            (sqlite3_int64)rtn_get16(v + RTN_VAL2_COMM_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 5,
            (sqlite3_int64)rtn_get16(v + RTN_VAL2_PCOMM_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 6,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_PEFF_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 7,
            (sqlite3_int64)v[RTN_VAL2_STATUS_OFF]) != SQLITE_OK ||
        sqlite3_bind_int64(st, 8,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_SINCE_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 9,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_UCOMMIT_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 10,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_LASTUPD_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 11,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_MISSED_OFF)) != SQLITE_OK ||
        sqlite3_bind_blob(st, 12, key, RTN_VAL2_KEY_LEN,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 13, v + RTN_VAL2_CPK_OFF, DNAC_PUBKEY_SIZE,
                          SQLITE_TRANSIENT) != SQLITE_OK) {
        sqlite3_finalize(st);
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    }
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;

    st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "UPDATE v2_validator_roles SET pending_consensus_pubkey = ?1, "
            "consensus_key_effective_epoch = ?2 "
            "WHERE validator_id = ?3 AND owner_fp = ?4",
            -1, &st, NULL) != SQLITE_OK)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    if (sqlite3_bind_blob(st, 1, v + RTN_VAL2_PPK_OFF, DNAC_PUBKEY_SIZE,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_KEFF_OFF)) != SQLITE_OK ||
        sqlite3_bind_blob(st, 3, key, RTN_VAL2_KEY_LEN,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 4, v + RTN_VAL2_OWNER_OFF, 64,
                          SQLITE_TRANSIENT) != SQLITE_OK) {
        sqlite3_finalize(st);
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    }
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    return NODUS_ADAPTER_OK;
}

/* HF-6 slice 4 — the generation-4 validator CREATE (op 13, the
 * generation-4 STAKE's row): TWO strict inserts inside the block
 * transaction, each exactly one row (else FAULT — the engine rolls the
 * block back). `validators`: pubkey_hash = validator_id, pubkey = the
 * consensus key, the eleven record columns, and the two NOT NULL columns
 * the §6.3 record does not carry (D4: never read under generation 4) —
 * unstake_destination_fp = hex(owner_fp) (128 lowercase hex: the bond
 * resolves to owner_fp, §1.5) and unstake_destination_pubkey = 2592 ×
 * 0x00, written FULL-LENGTH because the v1 validator leaf loader
 * (nodus_witness_merkle.c load_validator_leaves) refuses any other length
 * and is still composed by the helpers that take no generation input —
 * nodus_witness_system_root_v2 and nodus_witness_system_payload_root_v2
 * (nodus_witness_roots_v2.c). The production SYSTEM root at generation 4
 * is the v5 composition over the §6.3 leaves (nodus_rt_system_state_root);
 * nodus_witness_global_root_v2 has no production caller in nodus/src (its
 * callers are tests).
 * `v2_validator_roles`: (validator_id, owner_fp, pending key, effective
 * epoch) — the record's own values, zero for both pending fields (the
 * caller's rtn_val2_rec_ok refused any other value).
 * @return NODUS_ADAPTER_OK / NODUS_ADAPTER_ERR_STORAGE_FAULT. */
static nodus_adapter_status_t rtn_sys_val2_create(nodus_witness_t *w,
                                                  const uint8_t *key,
                                                  const uint8_t *v) {
    uint8_t dest_hex[128];
    rtn_fp_hex(v + RTN_VAL2_OWNER_OFF, dest_hex);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO validators (pubkey_hash, pubkey, self_stake, "
            "total_delegated, external_delegated, commission_bps, "
            "pending_commission_bps, pending_effective_block, status, "
            "active_since_block, unstake_commit_block, "
            "unstake_destination_fp, unstake_destination_pubkey, "
            "last_validator_update_block, consecutive_missed_epochs) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, "
            "zeroblob(?13), ?14, ?15)",
            -1, &st, NULL) != SQLITE_OK)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    if (sqlite3_bind_blob(st, 1, key, RTN_VAL2_KEY_LEN,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, v + RTN_VAL2_CPK_OFF, DNAC_PUBKEY_SIZE,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 3,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_SELF_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 4,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_TOTDEL_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 5,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_EXTDEL_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 6,
            (sqlite3_int64)rtn_get16(v + RTN_VAL2_COMM_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 7,
            (sqlite3_int64)rtn_get16(v + RTN_VAL2_PCOMM_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 8,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_PEFF_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 9,
            (sqlite3_int64)v[RTN_VAL2_STATUS_OFF]) != SQLITE_OK ||
        sqlite3_bind_int64(st, 10,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_SINCE_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 11,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_UCOMMIT_OFF)) != SQLITE_OK ||
        sqlite3_bind_text(st, 12, (const char *)dest_hex, 128,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int(st, 13, DNAC_PUBKEY_SIZE) != SQLITE_OK ||
        sqlite3_bind_int64(st, 14,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_LASTUPD_OFF)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 15,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_MISSED_OFF)) != SQLITE_OK) {
        sqlite3_finalize(st);
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    }
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;

    st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO v2_validator_roles (validator_id, owner_fp, "
            "pending_consensus_pubkey, consensus_key_effective_epoch) "
            "VALUES (?1, ?2, ?3, ?4)", -1, &st, NULL) != SQLITE_OK)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    if (sqlite3_bind_blob(st, 1, key, RTN_VAL2_KEY_LEN,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, v + RTN_VAL2_OWNER_OFF, 64,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 3, v + RTN_VAL2_PPK_OFF, DNAC_PUBKEY_SIZE,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 4,
            (sqlite3_int64)rtn_get64(v + RTN_VAL2_KEFF_OFF)) != SQLITE_OK) {
        sqlite3_finalize(st);
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    }
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    return NODUS_ADAPTER_OK;
}

/* HF-6 slice 4 — the consensus-key reservation (op 17) through the
 * validator module's accessor (nodus_validator_v2_key_get — a malformed
 * row is a fault there). 0 = record built (validator_id ‖ role), 1 =
 * absent, -1 = fault. */
static int rtn_sys_keyres_fetch(nodus_witness_t *w, const uint8_t *key,
                                uint16_t key_len,
                                uint8_t rec[RTN_KEYRES_REC_LEN]) {
    if (key_len != RTN_KEYRES_KEY_LEN) return -1;
    uint8_t vid[64], role = 0;
    int rc = nodus_validator_v2_key_get(w, key, vid, &role);
    if (rc != 0) return rc == 1 ? 1 : -1;
    memcpy(rec + RTN_KEYRES_VID_OFF, vid, 64);
    rec[RTN_KEYRES_ROLE_OFF] = role;
    return 0;
}

/* ── Storage reward v1 — v2_storage_nodes row access (package B1) ─────
 * Reachable only through THIS adapter (the validators-table precedent:
 * the binding IS the domain scope). The fetch enforces the SHAPE bounds
 * the roots loader enforces (nodus_witness_roots_v2.c storage_scan), so
 * the mediated read serves exactly what the registry root commits. */

/* 0 = record built, 1 = absent, -1 = fault. */
static int rtn_sys_stor_fetch(nodus_witness_t *w, const uint8_t *key,
                              uint16_t key_len,
                              uint8_t rec[RTN_STOR_REC_LEN]) {
    if (key_len != RTN_STOR_KEY_LEN) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT node_pk, payee_fp, bond, status, registered_height, "
            "exit_height, fail_streak, grace_until FROM v2_storage_nodes "
            "WHERE node_fp = ?1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, key, RTN_STOR_KEY_LEN, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_ROW) {
        const uint8_t *pk = sqlite3_column_blob(st, 0);
        const uint8_t *py = sqlite3_column_blob(st, 1);
        sqlite3_int64 bond = sqlite3_column_int64(st, 2);
        sqlite3_int64 stat = sqlite3_column_int64(st, 3);
        sqlite3_int64 rh   = sqlite3_column_int64(st, 4);
        sqlite3_int64 eh   = sqlite3_column_int64(st, 5);
        sqlite3_int64 fs   = sqlite3_column_int64(st, 6);
        sqlite3_int64 gu   = sqlite3_column_int64(st, 7);
        if (pk && sqlite3_column_bytes(st, 0) == DNAC_PUBKEY_SIZE &&
            py && sqlite3_column_bytes(st, 1) == 64 &&
            bond >= 0 && rh >= 1 && eh >= 0 &&
            fs >= 0 && fs <= (sqlite3_int64)UINT32_MAX && gu >= 0 &&
            stat >= (sqlite3_int64)DNA_V2_STORAGE_ACTIVE &&
            stat <= (sqlite3_int64)DNA_V2_STORAGE_RELEASED) {
            memset(rec, 0, RTN_STOR_REC_LEN);
            memcpy(rec + RTN_STOR_PK_OFF, pk, DNAC_PUBKEY_SIZE);
            memcpy(rec + RTN_STOR_OWNER_OFF, py, 64);
            rtn_put64(rec + RTN_STOR_BOND_OFF, (uint64_t)bond);
            rec[RTN_STOR_STATUS_OFF] = (uint8_t)stat;
            rtn_put64(rec + RTN_STOR_REGH_OFF, (uint64_t)rh);
            rtn_put64(rec + RTN_STOR_EXITH_OFF, (uint64_t)eh);
            rtn_put32(rec + RTN_STOR_FAIL_OFF, (uint32_t)fs);
            rtn_put64(rec + RTN_STOR_GRACE_OFF, (uint64_t)gu);
            out = 0;
        }
    } else if (rc == SQLITE_DONE) {
        out = 1;
    }
    sqlite3_finalize(st);
    return out;
}

/* The cap input: how many rows are ACTIVE or EXITING. A COUNT always
 * yields exactly one row. @return 0 with *out set / -1 fault. */
static int rtn_sys_storcnt_fetch(nodus_witness_t *w, const uint8_t *key,
                                 uint16_t key_len, uint64_t *out) {
    if (key_len != 1 || key[0] != RTN_STORCNT_SEL_LIVE) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT COUNT(*) FROM v2_storage_nodes WHERE status IN (?1, ?2)",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int(st, 1, (int)DNA_V2_STORAGE_ACTIVE);
    sqlite3_bind_int(st, 2, (int)DNA_V2_STORAGE_EXITING);
    int rc = sqlite3_step(st);
    int ret = -1;
    if (rc == SQLITE_ROW) {
        sqlite3_int64 n = sqlite3_column_int64(st, 0);
        if (n >= 0) { *out = (uint64_t)n; ret = 0; }
    }
    sqlite3_finalize(st);
    return ret;
}

/* The canonical storage record on the MUTATE side (and as exec's
 * VERDICT-class first line): the key is SHA3-512 of the record's node_pk,
 * the status a defined value, every u64 within the SQLite INTEGER bound
 * and registered_height >= 1 (the table's CHECKs, stated here so a
 * violation is caught before SQLite). @return 1 ok / 0 reject. */
static int rtn_stor_rec_ok(const uint8_t *v, const uint8_t *key) {
    uint8_t want[64];
    if (qgp_sha3_512(v + RTN_STOR_PK_OFF, DNAC_PUBKEY_SIZE, want) != 0)
        return 0;
    if (memcmp(want, key, 64) != 0) return 0;
    if (v[RTN_STOR_STATUS_OFF] < DNA_V2_STORAGE_ACTIVE ||
        v[RTN_STOR_STATUS_OFF] > DNA_V2_STORAGE_RELEASED)
        return 0;
    if (rtn_get64(v + RTN_STOR_BOND_OFF) > (uint64_t)INT64_MAX) return 0;
    if (rtn_get64(v + RTN_STOR_REGH_OFF) < 1 ||
        rtn_get64(v + RTN_STOR_REGH_OFF) > (uint64_t)INT64_MAX)
        return 0;
    if (rtn_get64(v + RTN_STOR_EXITH_OFF) > (uint64_t)INT64_MAX) return 0;
    if (rtn_get64(v + RTN_STOR_GRACE_OFF) > (uint64_t)INT64_MAX) return 0;
    return 1;
}

/* ── Archive reward — the STORAGE_REPORT reads (package B2a) ──────────
 * Same discipline as the registry fetch: typed columns, every malformed
 * shape a FAULT, an absent row a value. */

/* storage_set(H) header: S(H) ‖ member_count u32 BE (the STORED hash;
 * the sets_root loader re-derives it from the members on every root, so
 * a read and the committed root cannot disagree on an honest node).
 * 0 = found, 1 = absent, -1 = fault. */
static int rtn_sys_stset_fetch(nodus_witness_t *w, const uint8_t *key,
                               uint16_t key_len,
                               uint8_t val[RTN_STSET_VAL_LEN]) {
    if (key_len != RTN_STSET_KEY_LEN) return -1;
    const uint64_t h = rtn_get64(key);
    if (h > (uint64_t)INT64_MAX) return 1;   /* no row can carry it      */
    /* the member limit of the set's own epoch (256 / 1024, HF-9 §8.7) */
    uint32_t set_lim = 0, bm_lim = 0;
    if (nodus_witness_storage_limits_at(w, h, &set_lim, &bm_lim) != 0)
        return -1;
    (void)bm_lim;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT set_hash, member_count FROM v2_storage_sets "
            "WHERE epoch_start = ?1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_ROW) {
        if (sqlite3_column_type(st, 0) == SQLITE_BLOB &&
            sqlite3_column_bytes(st, 0) == 64 &&
            sqlite3_column_blob(st, 0) &&
            sqlite3_column_type(st, 1) == SQLITE_INTEGER &&
            sqlite3_column_int64(st, 1) >= 0 &&
            sqlite3_column_int64(st, 1) <= (sqlite3_int64)set_lim) {
            memcpy(val, sqlite3_column_blob(st, 0), 64);
            rtn_put32(val + 64, (uint32_t)sqlite3_column_int64(st, 1));
            out = 0;
        }
    } else if (rc == SQLITE_DONE) {
        out = 1;
    }
    sqlite3_finalize(st);
    return out;
}

/* snapshot(H).entries[seat].pubkey through the ONE snapshot authority
 * (nodus_witness_v2_epoch_authority_for_epoch). A non-canonical H (0 or
 * not a multiple of E), an absent snapshot or a seat past its count is
 * ABSENT — a value, so a report naming them is a VERDICT, never a fault.
 * 0 = found, 1 = absent, -1 = fault. */
static int rtn_sys_snapseat_fetch(nodus_witness_t *w, const uint8_t *key,
                                  uint16_t key_len,
                                  uint8_t pk[DNAC_PUBKEY_SIZE]) {
    if (key_len != RTN_STREP_KEY_LEN) return -1;
    const uint64_t h = rtn_get64(key);
    const uint32_t seat = rtn_get32(key + 8);
    if (h == 0 || (h % (uint64_t)DNAC_EPOCH_LENGTH) != 0) return 1;
    dna_vset_snapshot_t *snap = NULL;
    int rc = nodus_witness_v2_epoch_authority_for_epoch(w, h, &snap, NULL,
                                                        NULL);
    if (rc == 1) return 1;
    if (rc != 0 || !snap) return -1;
    int out = 1;
    if (seat < (uint32_t)snap->active_count) {
        memcpy(pk, snap->entries[seat].pubkey, DNAC_PUBKEY_SIZE);
        out = 0;
    }
    dna_vset_free(&snap);
    return out;
}

/* Test-only seam for the bind checks of rtn_sys_strep_fetch and the HF-11
 * governance readers below. Under -DQGP_FAULT_INJECT=ON the n-th
 * rtn_gov_bind() call after nodus_rt_native_test_gov_bind_fault(n) reports
 * SQLITE_NOMEM instead of the real return code (one shot, thread-local; 0
 * disarms). It exists because an integer bind cannot be made to fail from
 * outside SQLite (a blob bind can: SQLITE_LIMIT_LENGTH). Without the macro
 * rtn_gov_bind is the identity and the seam does not exist. */
#ifdef QGP_FAULT_INJECT
static _Thread_local int tl_gov_bind_countdown = 0;

/* declared here and again by the one test that uses them (no header: the
 * seam is not part of any contract) */
int nodus_rt_native_test_gov_bind_fault(int nth);
int nodus_rt_native_test_gov_bind_pending(void);

int nodus_rt_native_test_gov_bind_fault(int nth) {
    tl_gov_bind_countdown = nth > 0 ? nth : 0;
    return 0;
}

/** @return 0 once the armed bind fired (or nothing was armed). */
int nodus_rt_native_test_gov_bind_pending(void) {
    return tl_gov_bind_countdown;
}

static int rtn_gov_bind(int rc) {
    if (tl_gov_bind_countdown > 0 && --tl_gov_bind_countdown == 0)
        return SQLITE_NOMEM;
    return rc;
}
#else
#define rtn_gov_bind(rc) (rc)
#endif

/* v2_storage_reports row as S(H) ‖ bitmap_len u16 BE ‖ bitmap.
 * 0 = found (*len set), 1 = absent, -1 = fault. */
static int rtn_sys_strep_fetch(nodus_witness_t *w, const uint8_t *key,
                               uint16_t key_len,
                               uint8_t val[RTN_STREP_VAL_CAP],
                               uint32_t *len) {
    if (key_len != RTN_STREP_KEY_LEN) return -1;
    const uint64_t h = rtn_get64(key);
    if (h > (uint64_t)INT64_MAX) return 1;
    /* the bitmap limit of the report's own epoch (32 / 128, HF-9 §8.7) */
    uint32_t set_lim = 0, bm_lim = 0;
    if (nodus_witness_storage_limits_at(w, h, &set_lim, &bm_lim) != 0)
        return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT set_hash, bitmap FROM v2_storage_reports "
            "WHERE epoch_start = ?1 AND seat = ?2", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    /* a failed bind would read as an ABSENT report - never a value */
    if (rtn_gov_bind(sqlite3_bind_int64(st, 1, (sqlite3_int64)h)) !=
            SQLITE_OK ||
        rtn_gov_bind(sqlite3_bind_int64(
            st, 2, (sqlite3_int64)rtn_get32(key + 8))) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_ROW) {
        const int bl = sqlite3_column_bytes(st, 1);
        if (sqlite3_column_type(st, 0) == SQLITE_BLOB &&
            sqlite3_column_bytes(st, 0) == 64 &&
            sqlite3_column_blob(st, 0) &&
            sqlite3_column_type(st, 1) == SQLITE_BLOB && bl >= 0 &&
            bl <= (int)bm_lim &&
            (bl == 0 || sqlite3_column_blob(st, 1))) {
            memcpy(val, sqlite3_column_blob(st, 0), 64);
            val[64] = (uint8_t)(bl >> 8);
            val[65] = (uint8_t)bl;
            if (bl > 0)
                memcpy(val + RTN_STREP_VAL_MIN, sqlite3_column_blob(st, 1),
                       (size_t)bl);
            *len = RTN_STREP_VAL_MIN + (uint32_t)bl;
            out = 0;
        }
    } else if (rc == SQLITE_DONE) {
        out = 1;
    }
    sqlite3_finalize(st);
    return out;
}

/* HF-11: the governance rows. 0 = found, 1 = absent, -1 = fault (a
 * malformed or out-of-set column is a node fault, the rtn_sys_cc_fetch
 * rule: a negative stored integer or a wrong blob length is never
 * guessed around). */
static int rtn_sys_govprop_fetch(nodus_witness_t *w, const uint8_t *key,
                                 uint16_t key_len,
                                 uint8_t val[RTN_GOVPROP_VAL_LEN]) {
    if (key_len != RTN_GOVPROP_KEY_LEN) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT new_value, proposal_height, nonce, proposer, tx_hash, "
            "status FROM v2_gov_proposals WHERE pkey = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    /* a failed bind leaves the parameter NULL, the step finds no row and
     * the fault would read as "absent" - never a value (90ad78eec) */
    if (rtn_gov_bind(sqlite3_bind_blob(st, 1, key, (int)key_len,
                                       SQLITE_TRANSIENT)) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_ROW) {
        const sqlite3_int64 nv = sqlite3_column_int64(st, 0);
        const sqlite3_int64 ph = sqlite3_column_int64(st, 1);
        const sqlite3_int64 pn = sqlite3_column_int64(st, 2);
        const sqlite3_int64 stt = sqlite3_column_int64(st, 5);
        const uint8_t *pr = sqlite3_column_blob(st, 3);
        const uint8_t *tx = sqlite3_column_blob(st, 4);
        if (pr && sqlite3_column_bytes(st, 3) == 64 && tx &&
            sqlite3_column_bytes(st, 4) == 64 && nv >= 0 && ph >= 0 &&
            pn >= 0 && stt >= (sqlite3_int64)DNAC_GOV_STATUS_OPEN &&
            stt <= (sqlite3_int64)DNAC_GOV_STATUS_FAILED) {
            rtn_put64(val, (uint64_t)nv);
            rtn_put64(val + RTN_GOVPROP_HEIGHT_OFF, (uint64_t)ph);
            rtn_put64(val + RTN_GOVPROP_NONCE_OFF, (uint64_t)pn);
            memcpy(val + RTN_GOVPROP_PROPOSER_OFF, pr, 64);
            memcpy(val + RTN_GOVPROP_INTENT_OFF, tx, 64);
            val[RTN_GOVPROP_STATUS_OFF] = (uint8_t)stt;
            out = 0;
        }
    } else if (rc == SQLITE_DONE) {
        out = 1;
    }
    sqlite3_finalize(st);
    return out;
}

static int rtn_sys_govvote_fetch(nodus_witness_t *w, const uint8_t *key,
                                 uint16_t key_len,
                                 uint8_t val[RTN_GOVVOTE_VAL_LEN]) {
    if (key_len != RTN_GOVVOTE_KEY_LEN) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT opt, vote_height FROM v2_gov_votes WHERE pkey = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    if (rtn_gov_bind(sqlite3_bind_blob(st, 1, key, (int)key_len,
                                       SQLITE_TRANSIENT)) != SQLITE_OK) {
                                         /* as rtn_sys_govprop_fetch      */
        sqlite3_finalize(st);
        return -1;
    }
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_ROW) {
        const sqlite3_int64 op = sqlite3_column_int64(st, 0);
        const sqlite3_int64 vh = sqlite3_column_int64(st, 1);
        if (op >= (sqlite3_int64)DNAC_GOV_OPT_YES &&
            op <= (sqlite3_int64)DNAC_GOV_OPT_NO_WITH_VETO && vh >= 0) {
            val[0] = (uint8_t)op;
            rtn_put64(val + 1, (uint64_t)vh);
            out = 0;
        }
    } else if (rc == SQLITE_DONE) {
        out = 1;
    }
    sqlite3_finalize(st);
    return out;
}

/* A COUNT read: *n_out = the row count (0 is a value, never "absent").
 * @return 0 / -1. */
static int rtn_sys_govopen_fetch(nodus_witness_t *w, const uint8_t *key,
                                 uint16_t key_len, uint64_t *n_out) {
    if (key_len != RTN_GOVOPEN_KEY_LEN) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT COUNT(*) FROM v2_gov_proposals "
            "WHERE status = ?1 AND proposer = ?2",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    /* a failed bind would count the rows of a NULL proposer: 0, a VALUE */
    if (rtn_gov_bind(sqlite3_bind_int64(
            st, 1, (sqlite3_int64)DNAC_GOV_STATUS_OPEN)) != SQLITE_OK ||
        rtn_gov_bind(sqlite3_bind_blob(st, 2, key, (int)key_len,
                                       SQLITE_TRANSIENT)) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int out = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const sqlite3_int64 n = sqlite3_column_int64(st, 0);
        if (n >= 0) { *n_out = (uint64_t)n; out = 0; }
    }
    sqlite3_finalize(st);
    return out;
}

static int rtn_sys_ccidcnt_fetch(nodus_witness_t *w, const uint8_t *key,
                                 uint16_t key_len, uint64_t *n_out) {
    if (key_len != RTN_CCIDCNT_KEY_LEN) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT COUNT(*) FROM chain_config_history WHERE param_id = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    /* a failed bind would count the rows of a NULL param id: 0, a VALUE */
    if (rtn_gov_bind(sqlite3_bind_int64(
            st, 1, (sqlite3_int64)rtn_get32(key))) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int out = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const sqlite3_int64 n = sqlite3_column_int64(st, 0);
        if (n >= 0) { *n_out = (uint64_t)n; out = 0; }
    }
    sqlite3_finalize(st);
    return out;
}

static nodus_adapter_status_t rtn_sys_probe(
        const nodus_domain_adapter_t *ad, struct nodus_witness *wns,
        uint32_t dom, const nodus_adapter_op_t *op,
        const uint8_t *key, uint16_t key_len,
        nodus_adapter_row_facts_t *f) {
    (void)ad; (void)dom;
    nodus_witness_t *w = (nodus_witness_t *)wns;
    if (op->op_id == RTN_SYS_OP_STOR) {
        uint8_t rec[RTN_STOR_REC_LEN];
        int rc = rtn_sys_stor_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = rtn_get64(rec + RTN_STOR_REGH_OFF);
            if (dna_effect_value_hash(rec, RTN_STOR_REC_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_STREP) {
        /* archive reward: the ABSENT backstop of a report CREATE */
        uint8_t val[RTN_STREP_VAL_CAP];
        uint32_t vl = 0;
        int rc = rtn_sys_strep_fetch(w, key, key_len, val, &vl);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = 0;
            if (dna_effect_value_hash(val, vl, f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_CC) {
        if (key_len != RTN_CC_KEY_LEN)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        uint8_t val[RTN_CC_VAL_LEN];
        int rc = rtn_sys_cc_fetch(w, key, val);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = rtn_get64(val);
            if (dna_effect_value_hash(val, RTN_CC_VAL_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_VAL) {
        uint8_t rec[RTN_VAL_REC_LEN];
        int rc = rtn_sys_val_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = rtn_get64(rec + RTN_VAL_SELF_OFF);
            if (dna_effect_value_hash(rec, RTN_VAL_REC_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_DELEG) {
        uint8_t rec[RTN_DEL_REC_LEN];
        int rc = rtn_sys_del_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = rtn_get64(rec + RTN_DEL_AMT_OFF);
            if (dna_effect_value_hash(rec, RTN_DEL_REC_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_STATS) {
        uint64_t v = 0;
        int rc = rtn_sys_stats_fetch(w, key, key_len, &v);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            uint8_t vb[8];
            rtn_put64(vb, v);
            f->version = v;
            if (dna_effect_value_hash(vb, 8, f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    /* HF-6 3c: the generation-4 rows — the effect-precondition facts of a
     * VAL2 SET and a DELEG2 CREATE / SET / DELETE (version = the op-4/5
     * convention: self_stake / amount) */
    if (op->op_id == RTN_SYS_OP_VAL2) {
        uint8_t rec[RTN_VAL2_REC_LEN];
        int rc = rtn_sys_val2_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = rtn_get64(rec + RTN_VAL2_SELF_OFF);
            if (dna_effect_value_hash(rec, RTN_VAL2_REC_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_DELEG2) {
        uint8_t rec[RTN_DEL2_REC_LEN];
        int rc = rtn_sys_del2_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = rtn_get64(rec + RTN_DEL2_AMT_OFF);
            if (dna_effect_value_hash(rec, RTN_DEL2_REC_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    /* HF-6 slice 4: the ABSENT backstop of the STAKE's reservation CREATE
     * (version = the role, unread by an ABSENT precondition) */
    if (op->op_id == RTN_SYS_OP_KEYRES) {
        uint8_t rec[RTN_KEYRES_REC_LEN];
        int rc = rtn_sys_keyres_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = rec[RTN_KEYRES_ROLE_OFF];
            if (dna_effect_value_hash(rec, RTN_KEYRES_REC_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    /* HF-11: the ABSENT backstop of a proposal / vote CREATE (version 0,
     * unread by an ABSENT precondition) */
    if (op->op_id == RTN_SYS_OP_GOVPROP) {
        uint8_t rec[RTN_GOVPROP_VAL_LEN];
        int rc = rtn_sys_govprop_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = 0;
            if (dna_effect_value_hash(rec, RTN_GOVPROP_VAL_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_GOVVOTE) {
        uint8_t rec[RTN_GOVVOTE_VAL_LEN];
        int rc = rtn_sys_govvote_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        f->exists = (rc == 0);
        if (f->exists) {
            f->version = 0;
            if (dna_effect_value_hash(rec, RTN_GOVVOTE_VAL_LEN,
                                      f->value_hash) != 0)
                return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        return NODUS_ADAPTER_OK;
    }
    return NODUS_ADAPTER_ERR_STORAGE_FAULT;   /* read-only ops (6, 9, 10,
                                          * 11, 15, 16, 20, 21) have no
                                          * probe surface */
}

static nodus_adapter_status_t rtn_sys_read(
        const nodus_domain_adapter_t *ad, struct nodus_witness *wns,
        uint32_t dom, const nodus_adapter_op_t *op,
        const uint8_t *key, uint16_t key_len,
        int *present, uint8_t *value, uint32_t cap, uint32_t *vlen) {
    (void)ad; (void)dom;
    nodus_witness_t *w = (nodus_witness_t *)wns;
    *present = 0;
    *vlen = 0;
    if (op->op_id == RTN_SYS_OP_CC) {
        if (key_len != RTN_CC_KEY_LEN)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        uint8_t val[RTN_CC_VAL_LEN];
        int rc = rtn_sys_cc_fetch(w, key, val);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;
        if (cap < RTN_CC_VAL_LEN) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, val, RTN_CC_VAL_LEN);
        *present = 1;
        *vlen = RTN_CC_VAL_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_VAL) {
        uint8_t rec[RTN_VAL_REC_LEN];
        int rc = rtn_sys_val_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_VAL_REC_LEN)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_VAL_REC_LEN);
        *present = 1;
        *vlen = RTN_VAL_REC_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_DELEG) {
        uint8_t rec[RTN_DEL_REC_LEN];
        int rc = rtn_sys_del_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_DEL_REC_LEN)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_DEL_REC_LEN);
        *present = 1;
        *vlen = RTN_DEL_REC_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_DELEGCNT) {
        uint64_t n = 0;
        if (rtn_sys_delegcnt_fetch(w, key, key_len, &n) != 0)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (cap < 8) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        rtn_put64(value, n);
        *present = 1;                    /* a COUNT always answers — 0
                                          * delegations is a VALUE, not
                                          * an absent row                */
        *vlen = 8;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_STATS) {
        uint64_t v = 0;
        int rc = rtn_sys_stats_fetch(w, key, key_len, &v);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < 8) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        rtn_put64(value, v);
        *present = 1;
        *vlen = 8;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_STOR) {
        uint8_t rec[RTN_STOR_REC_LEN];
        int rc = rtn_sys_stor_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_STOR_REC_LEN)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_STOR_REC_LEN);
        *present = 1;
        *vlen = RTN_STOR_REC_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_STORCNT) {
        uint64_t n = 0;
        if (rtn_sys_storcnt_fetch(w, key, key_len, &n) != 0)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (cap < 8) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        rtn_put64(value, n);
        *present = 1;                    /* a COUNT always answers — 0
                                          * rows is a VALUE              */
        *vlen = 8;
        return NODUS_ADAPTER_OK;
    }
    /* archive reward (package B2a): the three STORAGE_REPORT reads */
    if (op->op_id == RTN_SYS_OP_STSET) {
        uint8_t val[RTN_STSET_VAL_LEN];
        int rc = rtn_sys_stset_fetch(w, key, key_len, val);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_STSET_VAL_LEN) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, val, RTN_STSET_VAL_LEN);
        *present = 1;
        *vlen = RTN_STSET_VAL_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_SNAPSEAT) {
        uint8_t pk[DNAC_PUBKEY_SIZE];
        int rc = rtn_sys_snapseat_fetch(w, key, key_len, pk);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < DNAC_PUBKEY_SIZE) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, pk, DNAC_PUBKEY_SIZE);
        *present = 1;
        *vlen = DNAC_PUBKEY_SIZE;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_STREP) {
        uint8_t val[RTN_STREP_VAL_CAP];
        uint32_t vl = 0;
        int rc = rtn_sys_strep_fetch(w, key, key_len, val, &vl);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < vl) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, val, vl);
        *present = 1;
        *vlen = vl;
        return NODUS_ADAPTER_OK;
    }
    /* HF-6 3c: the generation-4 reads */
    if (op->op_id == RTN_SYS_OP_VAL2) {
        uint8_t rec[RTN_VAL2_REC_LEN];
        int rc = rtn_sys_val2_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_VAL2_REC_LEN) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_VAL2_REC_LEN);
        *present = 1;
        *vlen = RTN_VAL2_REC_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_DELEG2) {
        uint8_t rec[RTN_DEL2_REC_LEN];
        int rc = rtn_sys_del2_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_DEL2_REC_LEN) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_DEL2_REC_LEN);
        *present = 1;
        *vlen = RTN_DEL2_REC_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_DELEGCNT2) {
        uint64_t n = 0;
        if (rtn_sys_delegcnt2_fetch(w, key, key_len, &n) != 0)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (cap < 8) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        rtn_put64(value, n);
        *present = 1;                    /* a COUNT always answers       */
        *vlen = 8;
        return NODUS_ADAPTER_OK;
    }
    /* HF-6 3e (D3): the READ-ONLY name-by-owner view — the CORE NAMEOWN
     * arm (rtn_core_read) byte for byte, through the SAME fetch */
    /* HF-6 slice 4: the consensus-key reservation by SHA3-512(key) */
    if (op->op_id == RTN_SYS_OP_KEYRES) {
        uint8_t rec[RTN_KEYRES_REC_LEN];
        int rc = rtn_sys_keyres_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* not reserved     */
        if (cap < RTN_KEYRES_REC_LEN) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_KEYRES_REC_LEN);
        *present = 1;
        *vlen = RTN_KEYRES_REC_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_NAMEOWN2) {
        uint8_t nm[DNAC_NAME_MAX_LEN];
        uint32_t nl = 0;
        int rc = rtn_core_nameown_fetch(w, key, key_len, nm, &nl);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* no name held     */
        if (cap < nl) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, nm, nl);
        *present = 1;
        *vlen = nl;
        return NODUS_ADAPTER_OK;
    }
    /* HF-11: the governance reads. The history-row read (op 1) is the
     * GOV_PROPOSE key probe — the same row the CC probe observes. */
    if (op->op_id == RTN_SYS_OP_CC) {
        uint8_t val[RTN_CC_VAL_LEN];
        if (key_len != RTN_CC_KEY_LEN)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        int rc = rtn_sys_cc_fetch(w, key, val);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_CC_VAL_LEN) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, val, RTN_CC_VAL_LEN);
        *present = 1;
        *vlen = RTN_CC_VAL_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_GOVPROP) {
        uint8_t rec[RTN_GOVPROP_VAL_LEN];
        int rc = rtn_sys_govprop_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_GOVPROP_VAL_LEN) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_GOVPROP_VAL_LEN);
        *present = 1;
        *vlen = RTN_GOVPROP_VAL_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_GOVVOTE) {
        uint8_t rec[RTN_GOVVOTE_VAL_LEN];
        int rc = rtn_sys_govvote_fetch(w, key, key_len, rec);
        if (rc < 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rc == 1) return NODUS_ADAPTER_OK;        /* absent           */
        if (cap < RTN_GOVVOTE_VAL_LEN) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        memcpy(value, rec, RTN_GOVVOTE_VAL_LEN);
        *present = 1;
        *vlen = RTN_GOVVOTE_VAL_LEN;
        return NODUS_ADAPTER_OK;
    }
    if (op->op_id == RTN_SYS_OP_GOVOPEN || op->op_id == RTN_SYS_OP_CCIDCNT) {
        uint64_t n = 0;
        int rc = op->op_id == RTN_SYS_OP_GOVOPEN
            ? rtn_sys_govopen_fetch(w, key, key_len, &n)
            : rtn_sys_ccidcnt_fetch(w, key, key_len, &n);
        if (rc != 0) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (cap < 8) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        rtn_put64(value, n);
        *present = 1;                    /* a COUNT always answers — 0
                                          * rows is a VALUE              */
        *vlen = 8;
        return NODUS_ADAPTER_OK;
    }
    return NODUS_ADAPTER_ERR_STORAGE_FAULT;
}

/* Bind the thirteen mutable validator columns of an INSERT/UPDATE
 * statement starting at parameter `start`, in the order
 * nodus_witness_validator.c bind_validator_mutable_fields uses (the
 * schema's column order) — the record's own field order is the MERKLE
 * order, which differs only in that the key is not a value field. */
static void rtn_sys_val_bind(sqlite3_stmt *st, int start,
                             const uint8_t *v) {
    sqlite3_bind_int64(st, start + 0,
        (sqlite3_int64)rtn_get64(v + RTN_VAL_SELF_OFF));
    sqlite3_bind_int64(st, start + 1,
        (sqlite3_int64)rtn_get64(v + RTN_VAL_TOTDEL_OFF));
    sqlite3_bind_int64(st, start + 2,
        (sqlite3_int64)rtn_get64(v + RTN_VAL_EXTDEL_OFF));
    sqlite3_bind_int64(st, start + 3, (sqlite3_int64)(
        ((uint32_t)v[RTN_VAL_COMM_OFF] << 8) | v[RTN_VAL_COMM_OFF + 1]));
    sqlite3_bind_int64(st, start + 4, (sqlite3_int64)(
        ((uint32_t)v[RTN_VAL_PCOMM_OFF] << 8) | v[RTN_VAL_PCOMM_OFF + 1]));
    sqlite3_bind_int64(st, start + 5,
        (sqlite3_int64)rtn_get64(v + RTN_VAL_PEFF_OFF));
    sqlite3_bind_int64(st, start + 6,
        (sqlite3_int64)v[RTN_VAL_STATUS_OFF]);
    sqlite3_bind_int64(st, start + 7,
        (sqlite3_int64)rtn_get64(v + RTN_VAL_SINCE_OFF));
    sqlite3_bind_int64(st, start + 8,
        (sqlite3_int64)rtn_get64(v + RTN_VAL_UCOMMIT_OFF));
    /* the fingerprint column is TEXT: the V2 write side always produces
     * a full 128-char lowercase-hex window (rtn_val_rec_ok enforces it),
     * so the fixed length is bound explicitly — never strlen, which
     * would stop at a NUL a corrupt value could carry */
    sqlite3_bind_text(st, start + 9,
        (const char *)(v + RTN_VAL_DFP_OFF), (int)RTN_VAL_DFP_LEN,
        SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, start + 10, v + RTN_VAL_DPK_OFF,
                      DNAC_PUBKEY_SIZE, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, start + 11,
        (sqlite3_int64)rtn_get64(v + RTN_VAL_LASTUPD_OFF));
    sqlite3_bind_int64(st, start + 12,
        (sqlite3_int64)rtn_get64(v + RTN_VAL_MISSED_OFF));
}

static nodus_adapter_status_t rtn_sys_mutate(
        const nodus_domain_adapter_t *ad, struct nodus_witness *wns,
        uint32_t dom, const nodus_adapter_op_t *op, uint8_t kind,
        const uint8_t *key, uint16_t key_len,
        const uint8_t *value, uint32_t value_len) {
    (void)ad; (void)dom;
    nodus_witness_t *w = (nodus_witness_t *)wns;
    sqlite3_stmt *st = NULL;
    int cc_row = 0;                      /* invalidate the warm cc cache */
    if (op->op_id == RTN_SYS_OP_CC && kind == DNA_EFFECT_CREATE) {
        if (key_len != RTN_CC_KEY_LEN || value_len != RTN_CC_VAL_LEN ||
            !value)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO chain_config_history (param_id, new_value, "
                "effective_block, commit_block, tx_hash, proposal_nonce, "
                "created_at_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_int64(st, 1, (sqlite3_int64)(
            ((uint32_t)key[0] << 24) | ((uint32_t)key[1] << 16) |
            ((uint32_t)key[2] << 8) | (uint32_t)key[3]));
        sqlite3_bind_int64(st, 2, (sqlite3_int64)rtn_get64(value));
        sqlite3_bind_int64(st, 3, (sqlite3_int64)rtn_get64(key + 4));
        sqlite3_bind_int64(st, 4, (sqlite3_int64)rtn_get64(value + 8));
        sqlite3_bind_blob(st, 5, value + 24, 64, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)rtn_get64(value + 16));
        cc_row = 1;
    } else if (op->op_id == RTN_SYS_OP_VAL && kind == DNA_EFFECT_CREATE) {
        if (key_len != RTN_VAL_KEY_LEN || value_len != RTN_VAL_REC_LEN ||
            !value || !rtn_val_rec_ok(value, key))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        /* STRICT insert — the ABSENT precondition already ruled inside
         * this transaction, so a conflicting row here is a broken
         * invariant on THIS node, never a silent drop (the legacy lane
         * mapped the constraint to a -2 return, validator.c:183). */
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO validators (pubkey_hash, pubkey, "
                "self_stake, total_delegated, external_delegated, "
                "commission_bps, pending_commission_bps, "
                "pending_effective_block, status, active_since_block, "
                "unstake_commit_block, unstake_destination_fp, "
                "unstake_destination_pubkey, "
                "last_validator_update_block, consecutive_missed_epochs) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, "
                "?12, ?13, ?14, ?15)",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_blob(st, 1, key, RTN_VAL_KEY_LEN, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, value + RTN_VAL_PK_OFF, DNAC_PUBKEY_SIZE,
                          SQLITE_TRANSIENT);
        rtn_sys_val_bind(st, 3, value);
    } else if (op->op_id == RTN_SYS_OP_VAL && kind == DNA_EFFECT_SET) {
        if (key_len != RTN_VAL_KEY_LEN || value_len != RTN_VAL_REC_LEN ||
            !value || !rtn_val_rec_ok(value, key))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        /* the pubkey is NOT updatable: it is what the key hashes, and
         * rtn_val_rec_ok already proved the two agree */
        if (sqlite3_prepare_v2(w->db,
                "UPDATE validators SET self_stake = ?1, "
                "total_delegated = ?2, external_delegated = ?3, "
                "commission_bps = ?4, pending_commission_bps = ?5, "
                "pending_effective_block = ?6, status = ?7, "
                "active_since_block = ?8, unstake_commit_block = ?9, "
                "unstake_destination_fp = ?10, "
                "unstake_destination_pubkey = ?11, "
                "last_validator_update_block = ?12, "
                "consecutive_missed_epochs = ?13 WHERE pubkey_hash = ?14",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        rtn_sys_val_bind(st, 1, value);
        sqlite3_bind_blob(st, 14, key, RTN_VAL_KEY_LEN, SQLITE_TRANSIENT);
    } else if (op->op_id == RTN_SYS_OP_DELEG &&
               kind == DNA_EFFECT_CREATE) {
        if (key_len != RTN_DEL_KEY_LEN || value_len != RTN_DEL_REC_LEN ||
            !value || !rtn_del_rec_ok(value, key))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO delegations (delegator_hash, "
                "validator_hash, delegator_pubkey, validator_pubkey, "
                "amount, delegated_at_block) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, key + 64, 64, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 3, value + RTN_DEL_DPK_OFF, DNAC_PUBKEY_SIZE,
                          SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 4, value + RTN_DEL_VPK_OFF, DNAC_PUBKEY_SIZE,
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 5,
            (sqlite3_int64)rtn_get64(value + RTN_DEL_AMT_OFF));
        sqlite3_bind_int64(st, 6,
            (sqlite3_int64)rtn_get64(value + RTN_DEL_AT_OFF));
    } else if (op->op_id == RTN_SYS_OP_DELEG && kind == DNA_EFFECT_SET) {
        if (key_len != RTN_DEL_KEY_LEN || value_len != RTN_DEL_REC_LEN ||
            !value || !rtn_del_rec_ok(value, key))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "UPDATE delegations SET amount = ?1, "
                "delegated_at_block = ?2 "
                "WHERE delegator_hash = ?3 AND validator_hash = ?4",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_int64(st, 1,
            (sqlite3_int64)rtn_get64(value + RTN_DEL_AMT_OFF));
        sqlite3_bind_int64(st, 2,
            (sqlite3_int64)rtn_get64(value + RTN_DEL_AT_OFF));
        sqlite3_bind_blob(st, 3, key, 64, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 4, key + 64, 64, SQLITE_TRANSIENT);
    } else if (op->op_id == RTN_SYS_OP_DELEG &&
               kind == DNA_EFFECT_DELETE) {
        if (key_len != RTN_DEL_KEY_LEN)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "DELETE FROM delegations WHERE delegator_hash = ?1 AND "
                "validator_hash = ?2", -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, key + 64, 64, SQLITE_TRANSIENT);
    } else if (op->op_id == RTN_SYS_OP_STATS && kind == DNA_EFFECT_SET) {
        if (key_len != 1 || key[0] != RTN_STATS_SEL_ACTIVE ||
            value_len != 8 || !value)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (rtn_get64(value) > (uint64_t)INT64_MAX)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;   /* would round-trip
                                          * negative through the INTEGER
                                          * column and poison the fetch  */
        /* ABSOLUTE new counter, bound by the effect's EXISTS_VERSION
         * precondition to the value the mediated read observed — never
         * the legacy read-modify-write "value = value + 1"
         * (bft.c:1611), which is not expressible as a typed effect and
         * cannot be replay-checked. */
        if (sqlite3_prepare_v2(w->db,
                "UPDATE validator_stats SET value = ?1 "
                "WHERE key = 'active_count'", -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_int64(st, 1, (sqlite3_int64)rtn_get64(value));
    } else if (op->op_id == RTN_SYS_OP_STOR && kind == DNA_EFFECT_CREATE) {
        /* storage reward v1: STRICT insert (the ABSENT precondition
         * already ruled inside this transaction) */
        if (key_len != RTN_STOR_KEY_LEN || value_len != RTN_STOR_REC_LEN ||
            !value || !rtn_stor_rec_ok(value, key))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_storage_nodes (node_fp, node_pk, payee_fp, "
                "bond, status, registered_height, exit_height, fail_streak, "
                "grace_until) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_blob(st, 1, key, RTN_STOR_KEY_LEN, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, value + RTN_STOR_PK_OFF, DNAC_PUBKEY_SIZE,
                          SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 3, value + RTN_STOR_OWNER_OFF, 64,
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 4,
            (sqlite3_int64)rtn_get64(value + RTN_STOR_BOND_OFF));
        sqlite3_bind_int64(st, 5, (sqlite3_int64)value[RTN_STOR_STATUS_OFF]);
        sqlite3_bind_int64(st, 6,
            (sqlite3_int64)rtn_get64(value + RTN_STOR_REGH_OFF));
        sqlite3_bind_int64(st, 7,
            (sqlite3_int64)rtn_get64(value + RTN_STOR_EXITH_OFF));
        sqlite3_bind_int64(st, 8,
            (sqlite3_int64)rtn_get32(value + RTN_STOR_FAIL_OFF));
        sqlite3_bind_int64(st, 9,
            (sqlite3_int64)rtn_get64(value + RTN_STOR_GRACE_OFF));
    } else if (op->op_id == RTN_SYS_OP_STOR && kind == DNA_EFFECT_SET) {
        /* node_pk is NOT updatable: it is what the key hashes, and
         * rtn_stor_rec_ok already proved the two agree */
        if (key_len != RTN_STOR_KEY_LEN || value_len != RTN_STOR_REC_LEN ||
            !value || !rtn_stor_rec_ok(value, key))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "UPDATE v2_storage_nodes SET payee_fp = ?1, bond = ?2, "
                "status = ?3, registered_height = ?4, exit_height = ?5, "
                "fail_streak = ?7, grace_until = ?8 WHERE node_fp = ?6",
                -1, &st, NULL)
            != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_blob(st, 1, value + RTN_STOR_OWNER_OFF, 64,
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 2,
            (sqlite3_int64)rtn_get64(value + RTN_STOR_BOND_OFF));
        sqlite3_bind_int64(st, 3, (sqlite3_int64)value[RTN_STOR_STATUS_OFF]);
        sqlite3_bind_int64(st, 4,
            (sqlite3_int64)rtn_get64(value + RTN_STOR_REGH_OFF));
        sqlite3_bind_int64(st, 5,
            (sqlite3_int64)rtn_get64(value + RTN_STOR_EXITH_OFF));
        sqlite3_bind_blob(st, 6, key, RTN_STOR_KEY_LEN, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 7,
            (sqlite3_int64)rtn_get32(value + RTN_STOR_FAIL_OFF));
        sqlite3_bind_int64(st, 8,
            (sqlite3_int64)rtn_get64(value + RTN_STOR_GRACE_OFF));
    } else if (op->op_id == RTN_SYS_OP_STREP && kind == DNA_EFFECT_CREATE) {
        /* archive reward: the committed STORAGE_REPORT row — STRICT
         * insert (the ABSENT precondition already ruled). The value is
         * S(H) ‖ bitmap_len u16 BE ‖ bitmap, its length exact. */
        if (key_len != RTN_STREP_KEY_LEN || !value ||
            value_len < RTN_STREP_VAL_MIN || value_len > RTN_STREP_VAL_CAP)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        const uint64_t h = rtn_get64(key);
        const uint16_t bl = rtn_get16(value + 64);
        if (h < 1 || h > (uint64_t)INT64_MAX ||
            value_len != RTN_STREP_VAL_MIN + (uint32_t)bl)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        static const uint8_t empty_blob[1] = { 0 };
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_storage_reports (epoch_start, seat, "
                "set_hash, bitmap) VALUES (?1, ?2, ?3, ?4)",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)rtn_get32(key + 8));
        sqlite3_bind_blob(st, 3, value, 64, SQLITE_TRANSIENT);
        /* a zero-length bitmap is bound with a NON-NULL pointer so it
         * stores as an empty BLOB (a NULL pointer would store SQL NULL
         * and fail the NOT NULL / typeof CHECK) */
        sqlite3_bind_blob(st, 4, bl ? value + RTN_STREP_VAL_MIN : empty_blob,
                          (int)bl, SQLITE_TRANSIENT);
    } else if (op->op_id == RTN_SYS_OP_VAL2 && kind == DNA_EFFECT_SET) {
        /* HF-6 3c: two statements (validators + roles) — its own helper */
        if (key_len != RTN_VAL2_KEY_LEN || value_len != RTN_VAL2_REC_LEN ||
            !value || !rtn_val2_rec_ok(value, key))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        return rtn_sys_val2_set(w, key, value);
    } else if (op->op_id == RTN_SYS_OP_VAL2 && kind == DNA_EFFECT_CREATE) {
        /* HF-6 slice 4: the generation-4 STAKE's row — two inserts
         * (validators + roles), its own helper */
        if (key_len != RTN_VAL2_KEY_LEN || value_len != RTN_VAL2_REC_LEN ||
            !value || !rtn_val2_rec_ok(value, key))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        return rtn_sys_val2_create(w, key, value);
    } else if (op->op_id == RTN_SYS_OP_KEYRES &&
               kind == DNA_EFFECT_CREATE) {
        /* HF-6 slice 4: STRICT insert of one reservation (the ABSENT
         * precondition already ruled inside this transaction) */
        if (key_len != RTN_KEYRES_KEY_LEN ||
            value_len != RTN_KEYRES_REC_LEN || !value ||
            value[RTN_KEYRES_ROLE_OFF] != NODUS_V2_KEY_ROLE_ACTIVE)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;   /* role 1 only: the
                                          * pending role went with ROTATE */
        if (nodus_validator_v2_key_insert(w, key, value + RTN_KEYRES_VID_OFF,
                                          value[RTN_KEYRES_ROLE_OFF]) != 0)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        return NODUS_ADAPTER_OK;
    } else if (op->op_id == RTN_SYS_OP_DELEG2 &&
               kind == DNA_EFFECT_CREATE) {
        /* HF-6 3c: a generation-4 delegation row keyed (delegator_fp,
         * validator_id). The *_pubkey columns are NEVER read under
         * generation 4, but they are written FULL-LENGTH — the sub-slice
         * 3b precedent (nodus_witness_v2_migrate.c): until the
         * generation-4 leaf loaders land (sub-slice 3d) the SYSTEM root
         * is composed by the v1 delegation loader, which refuses any
         * other length (nodus_witness_merkle.c load_delegation_leaves).
         * validator_pubkey = that validator's consensus key, read from
         * its row in the same statement (no row → 0 rows inserted → a
         * FAULT below; the exec already proved the row exists);
         * delegator_pubkey = 2592 × 0x00 (no key is recoverable from an
         * address — it may be a multisig). ⚠ v1-loader TIE: two such rows
         * under one validator order only by SQLite's tie handling in
         * `ORDER BY validator_pubkey, delegator_pubkey` until 3d replaces
         * that loader (reported to the ORCHESTRATOR). */
        if (key_len != RTN_DEL2_KEY_LEN || value_len != RTN_DEL2_REC_LEN ||
            !value || !rtn_del2_rec_ok(value, key))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO delegations (delegator_hash, validator_hash, "
                "delegator_pubkey, validator_pubkey, amount, "
                "delegated_at_block) "
                "SELECT ?1, ?2, zeroblob(?5), v.pubkey, ?3, ?4 "
                "FROM validators v WHERE v.pubkey_hash = ?2",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT) !=
                SQLITE_OK ||
            sqlite3_bind_blob(st, 2, key + 64, 64, SQLITE_TRANSIENT) !=
                SQLITE_OK ||
            sqlite3_bind_int64(st, 3, (sqlite3_int64)rtn_get64(
                value + RTN_DEL2_AMT_OFF)) != SQLITE_OK ||
            sqlite3_bind_int64(st, 4, (sqlite3_int64)rtn_get64(
                value + RTN_DEL2_AT_OFF)) != SQLITE_OK ||
            sqlite3_bind_int(st, 5, DNAC_PUBKEY_SIZE) != SQLITE_OK) {
            sqlite3_finalize(st);
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
    } else if (op->op_id == RTN_SYS_OP_DELEG2 && kind == DNA_EFFECT_SET) {
        if (key_len != RTN_DEL2_KEY_LEN || value_len != RTN_DEL2_REC_LEN ||
            !value || !rtn_del2_rec_ok(value, key))
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "UPDATE delegations SET amount = ?1, "
                "delegated_at_block = ?2 "
                "WHERE delegator_hash = ?3 AND validator_hash = ?4",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_bind_int64(st, 1, (sqlite3_int64)rtn_get64(
                value + RTN_DEL2_AMT_OFF)) != SQLITE_OK ||
            sqlite3_bind_int64(st, 2, (sqlite3_int64)rtn_get64(
                value + RTN_DEL2_AT_OFF)) != SQLITE_OK ||
            sqlite3_bind_blob(st, 3, key, 64, SQLITE_TRANSIENT) !=
                SQLITE_OK ||
            sqlite3_bind_blob(st, 4, key + 64, 64, SQLITE_TRANSIENT) !=
                SQLITE_OK) {
            sqlite3_finalize(st);
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
    } else if (op->op_id == RTN_SYS_OP_DELEG2 &&
               kind == DNA_EFFECT_DELETE) {
        if (key_len != RTN_DEL2_KEY_LEN)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "DELETE FROM delegations WHERE delegator_hash = ?1 AND "
                "validator_hash = ?2", -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_bind_blob(st, 1, key, 64, SQLITE_TRANSIENT) !=
                SQLITE_OK ||
            sqlite3_bind_blob(st, 2, key + 64, 64, SQLITE_TRANSIENT) !=
                SQLITE_OK) {
            sqlite3_finalize(st);
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
    } else if (op->op_id == RTN_SYS_OP_GOVPROP &&
               kind == DNA_EFFECT_CREATE) {
        /* HF-11: STRICT insert of one proposal (the ABSENT precondition
         * already ruled inside this transaction). The value's own shape is
         * checked: a status other than OPEN, or a field above the SQLite
         * INTEGER range, is a broken invariant of THIS node's exec. */
        if (key_len != RTN_GOVPROP_KEY_LEN ||
            value_len != RTN_GOVPROP_VAL_LEN || !value ||
            value[RTN_GOVPROP_STATUS_OFF] != DNAC_GOV_STATUS_OPEN ||
            rtn_get64(value) > (uint64_t)INT64_MAX ||
            rtn_get64(value + RTN_GOVPROP_HEIGHT_OFF) > (uint64_t)INT64_MAX ||
            rtn_get64(value + RTN_GOVPROP_NONCE_OFF) > (uint64_t)INT64_MAX)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_gov_proposals (pkey, new_value, "
                "proposal_height, nonce, proposer, tx_hash, status) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_bind_blob(st, 1, key, (int)key_len, SQLITE_TRANSIENT) !=
                SQLITE_OK ||
            sqlite3_bind_int64(st, 2, (sqlite3_int64)rtn_get64(value)) !=
                SQLITE_OK ||
            sqlite3_bind_int64(st, 3, (sqlite3_int64)rtn_get64(
                value + RTN_GOVPROP_HEIGHT_OFF)) != SQLITE_OK ||
            sqlite3_bind_int64(st, 4, (sqlite3_int64)rtn_get64(
                value + RTN_GOVPROP_NONCE_OFF)) != SQLITE_OK ||
            sqlite3_bind_blob(st, 5, value + RTN_GOVPROP_PROPOSER_OFF, 64,
                              SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_blob(st, 6, value + RTN_GOVPROP_INTENT_OFF, 64,
                              SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_int64(st, 7, (sqlite3_int64)
                value[RTN_GOVPROP_STATUS_OFF]) != SQLITE_OK) {
            sqlite3_finalize(st);
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
    } else if (op->op_id == RTN_SYS_OP_GOVVOTE &&
               kind == DNA_EFFECT_CREATE) {
        /* HF-11: STRICT insert of one vote (one per voter per proposal) */
        if (key_len != RTN_GOVVOTE_KEY_LEN ||
            value_len != RTN_GOVVOTE_VAL_LEN || !value ||
            value[0] < DNAC_GOV_OPT_YES ||
            value[0] > DNAC_GOV_OPT_NO_WITH_VETO ||
            rtn_get64(value + 1) > (uint64_t)INT64_MAX)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_gov_votes (pkey, opt, vote_height) "
                "VALUES (?1, ?2, ?3)", -1, &st, NULL) != SQLITE_OK)
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        if (sqlite3_bind_blob(st, 1, key, (int)key_len, SQLITE_TRANSIENT) !=
                SQLITE_OK ||
            sqlite3_bind_int64(st, 2, (sqlite3_int64)value[0]) !=
                SQLITE_OK ||
            sqlite3_bind_int64(st, 3, (sqlite3_int64)rtn_get64(value + 1)) !=
                SQLITE_OK) {
            sqlite3_finalize(st);
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
    } else {
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    }
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    if (sqlite3_changes(w->db) != 1)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    /* the legacy apply's cache-coherence rule (CC-OPS-004 / Q16): a
     * committed row must invalidate the warm lookup cache BEFORE the
     * outer transaction commits; on rollback a cold cache merely
     * re-warms from the database, which will not hold the row */
    if (cc_row) w->chain_config_cache_warm = false;
    return NODUS_ADAPTER_OK;
}

static const nodus_adapter_op_t RTN_SYS_OPS[19] = {
    { RTN_SYS_OP_CC,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE),
      NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT),
      RTN_CC_KEY_LEN, RTN_CC_KEY_LEN, RTN_CC_VAL_LEN, RTN_CC_VAL_LEN },
    /* op 2 (committee read) RETIRED — capacity season; id not reused */
    /* op 3 (latest nonzero chain-config value — the INFLATION_START
     * monotonicity input) RETIRED — tokenomics-v3 P2 (P2-4), with
     * parameter id 3 itself; id not reused */
    /* O11 — the stake-lifecycle rows */
    { RTN_SYS_OP_VAL,
      (uint8_t)(NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE) |
                NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_SET)),
      (uint8_t)(NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT) |
                NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS_VHASH)),
      (uint16_t)RTN_VAL_KEY_LEN, (uint16_t)RTN_VAL_KEY_LEN,
      RTN_VAL_REC_LEN, RTN_VAL_REC_LEN },
    /* DELETE is allowed here and nowhere else in this table: a fully
     * drained delegation is REMOVED (bft.c:1880), so value_len_min must
     * be 0 for that kind to be shapeable at all (adapter selfcheck). */
    { RTN_SYS_OP_DELEG,
      (uint8_t)(NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE) |
                NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_SET) |
                NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_DELETE)),
      (uint8_t)(NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT) |
                NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS_VHASH)),
      (uint16_t)RTN_DEL_KEY_LEN, (uint16_t)RTN_DEL_KEY_LEN,
      0, RTN_DEL_REC_LEN },
    { RTN_SYS_OP_DELEGCNT,  0, 0, 64, 64, 0, 8 },
    { RTN_SYS_OP_STATS,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_SET),
      NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS_VERSION),
      1, 1, 8, 8 },
    /* storage reward v1 (package B1) — the storage registry row and its
     * read-only live count (the DELEGCNT shape). Only the GEN_STORAGE
     * storage execs ever name op 8 in an effect; the adapter is shared by
     * every generation, which is safe because an effect's op is chosen by
     * a compiled hook, never by envelope bytes. */
    { RTN_SYS_OP_STOR,
      (uint8_t)(NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE) |
                NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_SET)),
      (uint8_t)(NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT) |
                NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS_VHASH)),
      (uint16_t)RTN_STOR_KEY_LEN, (uint16_t)RTN_STOR_KEY_LEN,
      RTN_STOR_REC_LEN, RTN_STOR_REC_LEN },
    { RTN_SYS_OP_STORCNT,   0, 0, 1, 1, 0, 8 },
    /* archive reward (package B2a) — the STORAGE_REPORT reads (both
     * read-only) and its row (CREATE / ABSENT only: first wins, a report
     * is never rewritten; the storage boundary prunes it by direct SQL
     * after settlement, the attendance / balance-copy precedent). */
    { RTN_SYS_OP_STSET,     0, 0, (uint16_t)RTN_STSET_KEY_LEN,
      (uint16_t)RTN_STSET_KEY_LEN, 0, RTN_STSET_VAL_LEN },
    { RTN_SYS_OP_SNAPSEAT,  0, 0, (uint16_t)RTN_STREP_KEY_LEN,
      (uint16_t)RTN_STREP_KEY_LEN, 0, (uint32_t)DNAC_PUBKEY_SIZE },
    { RTN_SYS_OP_STREP,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE),
      NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT),
      (uint16_t)RTN_STREP_KEY_LEN, (uint16_t)RTN_STREP_KEY_LEN,
      RTN_STREP_VAL_MIN, RTN_STREP_VAL_CAP },
    /* HF-6 sub-slice 3c — the generation-4 validator-record rows (named
     * only by generation-4 hooks; ops 4/5/6 stay the generations 1-3
     * encodings). VAL2 allowed SET / EXISTS_VHASH only until slice 4;
     * the generation-4 STAKE now CREATEs its row behind ABSENT (the
     * adapter selfcheck's dead-op rule is why CREATE waited for its
     * writer). */
    { RTN_SYS_OP_VAL2,
      (uint8_t)(NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE) |
                NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_SET)),
      (uint8_t)(NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT) |
                NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS_VHASH)),
      (uint16_t)RTN_VAL2_KEY_LEN, (uint16_t)RTN_VAL2_KEY_LEN,
      RTN_VAL2_REC_LEN, RTN_VAL2_REC_LEN },
    { RTN_SYS_OP_DELEG2,
      (uint8_t)(NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE) |
                NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_SET) |
                NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_DELETE)),
      (uint8_t)(NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT) |
                NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_EXISTS_VHASH)),
      (uint16_t)RTN_DEL2_KEY_LEN, (uint16_t)RTN_DEL2_KEY_LEN,
      0, RTN_DEL2_REC_LEN },
    { RTN_SYS_OP_DELEGCNT2, 0, 0, (uint16_t)RTN_VAL2_KEY_LEN,
      (uint16_t)RTN_VAL2_KEY_LEN, 0, 8 },
    /* HF-6 sub-slice 3e (D3) — READ-ONLY: the CORE NAMEOWN row shape
     * (key = the 64-byte owner fp, value = the 0..DNAC_NAME_MAX_LEN name
     * bytes; the absent row answers value_len 0) */
    { RTN_SYS_OP_NAMEOWN2,  0, 0, 64, 64, 0, DNAC_NAME_MAX_LEN },
    /* HF-6 slice 4 (design §4) — the consensus-key reservation: read by
     * STAKE, CREATEd behind ABSENT; released at graduation by direct SQL
     * (no DELETE kind: no effect removes it) */
    { RTN_SYS_OP_KEYRES,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE),
      NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT),
      (uint16_t)RTN_KEYRES_KEY_LEN, (uint16_t)RTN_KEYRES_KEY_LEN,
      RTN_KEYRES_REC_LEN, RTN_KEYRES_REC_LEN },
    /* HF-11 — the governance rows (named only by the generation-8
     * GOV_PROPOSE / GOV_VOTE hooks): a proposal and a vote are CREATEd
     * behind ABSENT and never rewritten by an effect (the tally phase
     * moves a proposal's status by direct SQL), and the two counts are
     * READ-ONLY (the DELEGCNT shape). */
    { RTN_SYS_OP_GOVPROP,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE),
      NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT),
      (uint16_t)RTN_GOVPROP_KEY_LEN, (uint16_t)RTN_GOVPROP_KEY_LEN,
      RTN_GOVPROP_VAL_LEN, RTN_GOVPROP_VAL_LEN },
    { RTN_SYS_OP_GOVVOTE,
      NODUS_ADAPTER_KIND_BIT(DNA_EFFECT_CREATE),
      NODUS_ADAPTER_PRECOND_BIT(DNA_EFFECT_PRE_ABSENT),
      (uint16_t)RTN_GOVVOTE_KEY_LEN, (uint16_t)RTN_GOVVOTE_KEY_LEN,
      RTN_GOVVOTE_VAL_LEN, RTN_GOVVOTE_VAL_LEN },
    { RTN_SYS_OP_GOVOPEN,   0, 0, (uint16_t)RTN_GOVOPEN_KEY_LEN,
      (uint16_t)RTN_GOVOPEN_KEY_LEN, 0, 8 },
    { RTN_SYS_OP_CCIDCNT,   0, 0, (uint16_t)RTN_CCIDCNT_KEY_LEN,
      (uint16_t)RTN_CCIDCNT_KEY_LEN, 0, 8 }
};

/* CheckTx only (nodus_v2_dry_run_row_claim): the generation-4 DELEGATE
 * CREATEs its op-14 row behind ABSENT only when its own read finds the row
 * absent, and writes a top-up SET when present (rtn_delegate2_exec) — so
 * its CREATE is no mempool conflict (BUGS.md Z-15). No other op CREATEs an
 * op-14 row. The generations 1-3 delegation op (5) is not listed: its
 * CheckTx behaviour under those generations stays as it was. */
static const uint32_t RTN_SYS_RESHAPING_CREATE_OPS[1] = {
    RTN_SYS_OP_DELEG2
};

const nodus_domain_adapter_t NODUS_RT_SYSTEM_ADAPTER = {
    .adapter_version = NODUS_DOMAIN_ADAPTER_V1,
    .ops = RTN_SYS_OPS,
    .n_ops = sizeof(RTN_SYS_OPS) / sizeof(RTN_SYS_OPS[0]),
    .probe = rtn_sys_probe,
    .mutate = rtn_sys_mutate,
    .read = rtn_sys_read,
    .reshaping_create_ops = RTN_SYS_RESHAPING_CREATE_OPS,
    .n_reshaping_create_ops = 1
};

/* ── HF-11 tally-phase access (contract: nodus_witness_rt_native.h) ─────
 * The engine's tally phase (nodus_witness_v2_apply.c) reads the proposals
 * that end at its block and their votes, moves a proposal's status and
 * writes the chain_config_history row of a passed one. Every byte layout
 * stays in THIS file: the row readers are the fetches above, and the
 * history row goes through the SAME adapter path an effect takes (probe,
 * the ONE precondition decision, mutate), so an occupied key is the
 * adapter's PRECOND_EXISTS — never the bare INSERT, whose failure would be
 * a storage fault (plan §2.5 step 4). */

int nodus_rt_gov_proposals_ending_at(struct nodus_witness *wns,
                                     uint64_t proposal_height,
                                     nodus_rt_gov_prop_t **out, size_t *n) {
    nodus_witness_t *w = (nodus_witness_t *)wns;
    if (!w || !w->db || !out || !n) return -1;
    *out = NULL;
    *n = 0;
    if (proposal_height > (uint64_t)INT64_MAX) return 0;
    sqlite3_stmt *st = NULL;
    /* ascending proposal-key bytes (param_id u32 BE, then effective u64
     * BE): a stable total key (DETERMINISM) */
    if (sqlite3_prepare_v2(w->db,
            "SELECT pkey, new_value, proposal_height, nonce, proposer, "
            "tx_hash FROM v2_gov_proposals "
            "WHERE status = ?1 AND proposal_height = ?2 ORDER BY pkey ASC",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    /* a failed bind would end the tally with an EMPTY list: proposals that
     * ended here would never be tallied - a fault, never a value */
    if (rtn_gov_bind(sqlite3_bind_int64(
            st, 1, (sqlite3_int64)DNAC_GOV_STATUS_OPEN)) != SQLITE_OK ||
        rtn_gov_bind(sqlite3_bind_int64(
            st, 2, (sqlite3_int64)proposal_height)) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    nodus_rt_gov_prop_t *rows = NULL;
    size_t cnt = 0, cap = 0;
    int rc, ok = 1;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const uint8_t *pk = sqlite3_column_blob(st, 0);
        const uint8_t *pr = sqlite3_column_blob(st, 4);
        const uint8_t *tx = sqlite3_column_blob(st, 5);
        const sqlite3_int64 nv = sqlite3_column_int64(st, 1);
        const sqlite3_int64 ph = sqlite3_column_int64(st, 2);
        const sqlite3_int64 pn = sqlite3_column_int64(st, 3);
        if (!pk || sqlite3_column_bytes(st, 0) != RTN_GOVPROP_KEY_LEN ||
            !pr || sqlite3_column_bytes(st, 4) != 64 || !tx ||
            sqlite3_column_bytes(st, 5) != 64 || nv < 0 || ph < 0 ||
            pn < 0) { ok = 0; break; }
        if (cnt == cap) {
            size_t ncap = cap ? cap * 2 : 4;
            nodus_rt_gov_prop_t *nr = realloc(rows, ncap * sizeof(*rows));
            if (!nr) { ok = 0; break; }
            rows = nr;
            cap = ncap;
        }
        nodus_rt_gov_prop_t *r = &rows[cnt++];
        memcpy(r->pkey, pk, RTN_GOVPROP_KEY_LEN);
        r->new_value = (uint64_t)nv;
        r->proposal_height = (uint64_t)ph;
        r->nonce = (uint64_t)pn;
        memcpy(r->proposer, pr, 64);
        memcpy(r->tx_hash, tx, 64);
    }
    sqlite3_finalize(st);
    if (!ok || rc != SQLITE_DONE) {
        free(rows);
        return -1;
    }
    *out = rows;
    *n = cnt;
    return 0;
}

int nodus_rt_gov_votes_of(struct nodus_witness *wns,
                          const uint8_t pkey[12],
                          nodus_rt_gov_vote_t **out, size_t *n) {
    nodus_witness_t *w = (nodus_witness_t *)wns;
    if (!w || !w->db || !pkey || !out || !n) return -1;
    *out = NULL;
    *n = 0;
    uint8_t lo[RTN_GOVVOTE_KEY_LEN], hi[RTN_GOVVOTE_KEY_LEN];
    memcpy(lo, pkey, RTN_GOVPROP_KEY_LEN);
    memset(lo + RTN_GOVPROP_KEY_LEN, 0x00, 64);
    memcpy(hi, pkey, RTN_GOVPROP_KEY_LEN);
    memset(hi + RTN_GOVPROP_KEY_LEN, 0xff, 64);
    sqlite3_stmt *st = NULL;
    /* the PRIMARY KEY range of one proposal, ascending voter fingerprint */
    if (sqlite3_prepare_v2(w->db,
            "SELECT pkey, opt FROM v2_gov_votes "
            "WHERE pkey >= ?1 AND pkey <= ?2 ORDER BY pkey ASC",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    /* a failed bind would return an EMPTY vote list: a tally with no votes
     * - a fault, never a value */
    if (rtn_gov_bind(sqlite3_bind_blob(st, 1, lo, (int)sizeof(lo),
                                       SQLITE_TRANSIENT)) != SQLITE_OK ||
        rtn_gov_bind(sqlite3_bind_blob(st, 2, hi, (int)sizeof(hi),
                                       SQLITE_TRANSIENT)) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    nodus_rt_gov_vote_t *rows = NULL;
    size_t cnt = 0, cap = 0;
    int rc, ok = 1;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const uint8_t *pk = sqlite3_column_blob(st, 0);
        const sqlite3_int64 op = sqlite3_column_int64(st, 1);
        if (!pk || sqlite3_column_bytes(st, 0) != RTN_GOVVOTE_KEY_LEN ||
            op < (sqlite3_int64)DNAC_GOV_OPT_YES ||
            op > (sqlite3_int64)DNAC_GOV_OPT_NO_WITH_VETO) { ok = 0; break; }
        if (cnt == cap) {
            size_t ncap = cap ? cap * 2 : 8;
            nodus_rt_gov_vote_t *nr = realloc(rows, ncap * sizeof(*rows));
            if (!nr) { ok = 0; break; }
            rows = nr;
            cap = ncap;
        }
        memcpy(rows[cnt].voter, pk + RTN_GOVPROP_KEY_LEN, 64);
        rows[cnt].option = (uint8_t)op;
        cnt++;
    }
    sqlite3_finalize(st);
    if (!ok || rc != SQLITE_DONE) {
        free(rows);
        return -1;
    }
    *out = rows;
    *n = cnt;
    return 0;
}

int nodus_rt_gov_set_status(struct nodus_witness *wns,
                            const uint8_t pkey[12], uint8_t status) {
    nodus_witness_t *w = (nodus_witness_t *)wns;
    if (!w || !w->db || !pkey) return -1;
    if (status < DNAC_GOV_STATUS_PASSED || status > DNAC_GOV_STATUS_FAILED)
        return -1;                       /* only a final status is written */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "UPDATE v2_gov_proposals SET status = ?1 "
            "WHERE pkey = ?2 AND status = ?3",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)status);
    sqlite3_bind_blob(st, 2, pkey, RTN_GOVPROP_KEY_LEN, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)DNAC_GOV_STATUS_OPEN);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1) return -1;
    return 0;
}

int nodus_rt_gov_history_create(struct nodus_witness *wns, uint8_t param_id,
                                uint64_t effective, uint64_t new_value,
                                uint64_t commit_block, uint64_t nonce,
                                const uint8_t tx_hash[64]) {
    nodus_witness_t *w = (nodus_witness_t *)wns;
    if (!w || !w->db || !tx_hash) return -2;
    const nodus_adapter_op_t *op =
        nodus_adapter_op_lookup(&NODUS_RT_SYSTEM_ADAPTER, RTN_SYS_OP_CC);
    if (!op) return -2;
    /* the row exactly as the CHAIN_CONFIG exec writes it (rtn_system_exec_
     * impl): new_value ‖ commit_block ‖ nonce ‖ provenance */
    uint8_t key[RTN_CC_KEY_LEN], val[RTN_CC_VAL_LEN];
    rtn_put32(key, (uint32_t)param_id);
    rtn_put64(key + 4, effective);
    rtn_put64(val, new_value);
    rtn_put64(val + 8, commit_block);
    rtn_put64(val + 16, nonce);
    memcpy(val + 24, tx_hash, 64);
    nodus_adapter_row_facts_t facts;
    memset(&facts, 0, sizeof(facts));
    if (rtn_sys_probe(&NODUS_RT_SYSTEM_ADAPTER, wns, DNA_DOMAIN_SYSTEM, op,
                      key, RTN_CC_KEY_LEN, &facts) != NODUS_ADAPTER_OK)
        return -2;
    nodus_adapter_status_t st = nodus_adapter_precond_eval(
        DNA_EFFECT_CREATE, DNA_EFFECT_PRE_ABSENT, 0, NULL, &facts);
    if (st == NODUS_ADAPTER_ERR_PRECOND_EXISTS) return 1;   /* occupied  */
    if (st != NODUS_ADAPTER_OK) return -2;
    if (rtn_sys_mutate(&NODUS_RT_SYSTEM_ADAPTER, wns, DNA_DOMAIN_SYSTEM, op,
                       DNA_EFFECT_CREATE, key, RTN_CC_KEY_LEN, val,
                       RTN_CC_VAL_LEN) != NODUS_ADAPTER_OK)
        return -2;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * scan-v3 — the READ-ONLY leg describer (nodus_witness_rt_native.h)
 *
 * Reports what an APPLIED leg did, recomputed from its call bytes by the
 * SAME static decoders and identity derivations the exec hooks above
 * run: no byte offset and no preimage is restated here. It executes
 * nothing, reads no state, allocates nothing and re-judges nothing (no
 * ownership / balance / lock / quorum check) — the caller establishes
 * from the stored FinalizeBlock response that the leg was applied.
 * ════════════════════════════════════════════════════════════════════ */

/* The transfer section's inputs (in CALL order) and its wire outputs,
 * each output carrying the identity rtn_out_ids derives — the one the
 * exec hook wrote as the utxo_set key. @return 0 / -1 / -2 (rtn_out_ids'
 * own classes: a duplicate identity, which an applied leg cannot carry,
 * or a hash-backend fault). */
static int rtn_desc_xfer(const rtn_spend_call_t *c, const uint8_t *oid_chain,
                         nodus_rt_leg_desc_t *out) {
    uint8_t nul[RTN_SPEND_MAX_OUT][64];
    uint8_t sorted[RTN_SPEND_MAX_OUT];

    if (c->in_count > NODUS_RT_DESC_MAX_IN ||
        c->out_count > RTN_SPEND_MAX_OUT)
        return -1;                       /* the parsers' own bounds       */
    for (uint8_t i = 0; i < c->in_count; i++)
        memcpy(out->consumed[i], c->ins + (size_t)i * 64, 64);
    out->n_consumed = c->in_count;
    if (c->out_count > 0) {
        int rc = rtn_out_ids(c, oid_chain, nul, sorted);
        if (rc != 0) return rc;
    }
    for (uint8_t o = 0; o < c->out_count; o++) {
        const uint8_t *rec = c->outs + (size_t)o * RTN_SPEND_OUT_LEN;
        nodus_rt_desc_coin_t *k = &out->created[o];
        memcpy(k->id, nul[o], 64);
        memcpy(k->owner_hex, rec, 128);
        k->amount = rtn_get64(rec + 128);
        memcpy(k->token_id, rec + 136, 64);
        k->unlock_block = 0;             /* every wire output is unlocked
                                          * (rtn_xfer_exec / rtn_tc_exec /
                                          * rtn_sysfund_exec pass 0)      */
    }
    out->n_created = c->out_count;
    return 0;
}

static int rtn_desc_core(const dna_env_view_t *env, uint16_t leg,
                         uint64_t global_height, const uint8_t *intent_id,
                         const uint8_t *oid_chain,
                         nodus_rt_leg_desc_t *out) {
    switch (env->leg[leg].runtime_op) {
    case DNA_CORERULE_SPEND: {
        rtn_spend_call_t c;
        if (rtn_spend_parse(env, leg, &c) != 0) return -1;
        return rtn_desc_xfer(&c, oid_chain, out);
    }
    case DNA_CORERULE_BURN: {
        rtn_spend_call_t c;
        uint64_t burn = 0;
        if (rtn_burn_parse(env, leg, &c, &burn) != 0) return -1;
        out->burned = burn;
        return rtn_desc_xfer(&c, oid_chain, out);
    }
    case DNA_CORERULE_TOKEN_CREATE: {
        rtn_tc_call_t t;
        if (rtn_tc_parse(env, leg, &t) != 0) return -1;
        return rtn_desc_xfer(&t.xfer, oid_chain, out);
    }
    case DNA_CORERULE_NAME_REGISTER: {
        /* HF-4 (design §1.7): inputs and change, plus the name and the
         * price paid into the reward pool — never `burned` */
        rtn_name_call_t nc;
        if (rtn_name_parse(env, leg, &nc) != 0) return -1;
        out->name_len = nc.name_len;
        memcpy(out->name, nc.name, nc.name_len);
        out->name_price = nc.price;
        return rtn_desc_xfer(&nc.xfer, oid_chain, out);
    }
    case DNA_CORERULE_SYSFUND: {
        rtn_spend_call_t c;
        uint64_t lock = 0, release = 0;
        /* HF-6 3c: no runtime here — the generation the applied sibling's
         * call bytes prove (rtn_sys_call_gen_of; leg 0 always exists) */
        const uint32_t dgen = rtn_sys_call_gen_of(env->leg[0].runtime_op,
                                                  env->leg[0].call_len);
        if (rtn_sysfund_shape(env, leg, dgen) != 0) return -1;
        if (rtn_sysfund_parse(env, leg, &c) != 0) return -1;
        /* the SIBLING SYSTEM leg decides the flow, from CALL BYTES —
         * rtn_sysfund_exec's own first step */
        const uint8_t *spc = env->buf + env->call_off[0];
        uint32_t       spl = env->leg[0].call_len;
        if (rtn_sys_call_flow(env->leg[0].runtime_op, spc, spl, dgen, &lock,
                              &release) != 0)
            return -1;
        int rc = rtn_desc_xfer(&c, oid_chain, out);
        if (rc != 0) return rc;
        if (release > 0) {
            uint8_t  rel_id[64];
            uint8_t  rel_rec[RTN_SPEND_OUT_LEN];
            uint64_t rel_unlock = 0;
            if (!intent_id) return -2;   /* the caller must supply it    */
            memset(rel_id, 0, sizeof(rel_id));
            memset(rel_rec, 0, sizeof(rel_rec));
            rc = rtn_sysfund_release_coin(spc, spl, dgen, global_height,
                                          intent_id, release, rel_id,
                                          rel_rec, &rel_unlock);
            if (rc != 0) return rc;
            /* rtn_sysfund_exec refuses a release id equal to a change id;
             * an applied leg therefore never carries one */
            for (uint8_t k = 0; k < out->n_created; k++)
                if (memcmp(out->created[k].id, rel_id, 64) == 0)
                    return -1;
            if (out->n_created >= NODUS_RT_DESC_MAX_OUT) return -1;
            nodus_rt_desc_coin_t *k = &out->created[out->n_created++];
            memcpy(k->id, rel_id, 64);
            memcpy(k->owner_hex, rel_rec, 128);
            k->amount = rtn_get64(rel_rec + 128);
            memset(k->token_id, 0, 64);  /* native — the release record's
                                          * token window stays zero       */
            k->unlock_block = rel_unlock;
        }
        return 0;
    }
    case DNA_CORERULE_EVMFUND: {
        /* Nodus EVM: the CORE half of [CORE EVMFUND] + [EVM op] — the
         * pairing rule, the parse and the sibling head rtn_evmfund_exec
         * runs (rtn_evmfund_shape's generation gate needs a runtime this
         * read-only path does not hold: an APPLIED op-9 leg was executed
         * by an EVM-generation runtime, which is the caller's premise) */
        rtn_evmfund_call_t f;
        nodus_rt_evm_head_t hd;
        if (leg != 0 || nodus_rt_evm_pair_check(env) != 0) return -1;
        if (rtn_evmfund_parse(env, leg, &f) != 0) return -1;
        if (nodus_rt_evm_call_head(env->leg[1].runtime_op,
                                   env->buf + env->call_off[1],
                                   env->leg[1].call_len, &hd) != 0)
            return -1;
        int rc = rtn_desc_xfer(&f.xfer, oid_chain, out);
        if (rc != 0) return rc;
        out->evm_role = f.role;
        if (f.role == NODUS_RT_EVMFUND_ROLE_DEPOSIT) {
            if (hd.amount_raw == 0) return -1;
            out->reserve_in = hd.amount_raw;
        } else if (f.role == NODUS_RT_EVMFUND_ROLE_RELEASE) {
            uint8_t rel_id[64];
            uint8_t rel_rec[RTN_SPEND_OUT_LEN];
            if (hd.amount_raw == 0 || !hd.dest_fp) return -1;
            if (!intent_id) return -2;   /* the caller must supply it    */
            memset(rel_id, 0, sizeof(rel_id));
            memset(rel_rec, 0, sizeof(rel_rec));
            rc = rtn_evmfund_release_coin(intent_id, hd.dest_fp,
                                          hd.amount_raw, rel_id, rel_rec);
            if (rc != 0) return rc;
            /* rtn_evmfund_exec refuses a release id equal to a change id
             * (one key-sorted CREATE run); an applied leg never has one */
            for (uint8_t k = 0; k < out->n_created; k++)
                if (memcmp(out->created[k].id, rel_id, 64) == 0)
                    return -1;
            if (out->n_created >= NODUS_RT_DESC_MAX_OUT) return -1;
            nodus_rt_desc_coin_t *k = &out->created[out->n_created++];
            memcpy(k->id, rel_id, 64);
            memcpy(k->owner_hex, rel_rec, 128);
            k->amount = rtn_get64(rel_rec + 128);
            memset(k->token_id, 0, 64);  /* native                        */
            k->unlock_block = 0;         /* born unlocked (exec passes 0) */
            out->reserve_out = hd.amount_raw;
        }
        return 0;
    }
    default:
        return -1;                       /* not an op this file executes */
    }
}

static int rtn_desc_system(const dna_env_view_t *env, uint16_t leg,
                           nodus_rt_leg_desc_t *out) {
    const uint8_t *p = env->buf + env->call_off[leg];
    uint32_t len = env->leg[leg].call_len;

    /* HF-6 sub-slice 3c: an APPLIED generation-4 call of ops 2..5 is
     * recognised by its length (rtn_sys_call_gen_of) and described from
     * what it carries: rec_delegator_fp = the call's delegator_fp (an
     * address — the same meaning the legacy SHA3-512(pubkey) had), and
     * rec_validator_fp = the call's validator_id. ⚠ The latter is a
     * SEMANTIC SHIFT for the consumers (the address index and the scan-v3
     * describer answer): under generation 4 the field names the
     * validator's id, not an address; exposing validator_id / owner_fp
     * properly is the RPC slice's (design §9, slice 7). */
    if (rtn_gen_roles(rtn_sys_call_gen_of(env->leg[leg].runtime_op, len))) {
        switch (env->leg[leg].runtime_op) {
        case DNA_SYSRULE_STAKE: {
            /* HF-6 slice 4 — ⚠ LABELED: the new validator_id is
             * SHA3-512(tag ‖ v2_chain32 ‖ intent_id) (§6.2) and this
             * describer receives no chain id (its signature is outside
             * this slice's whitelist), so it CANNOT name the id. It
             * describes the STAKE by ADDRESS instead, the legacy meaning:
             * rec_v2 = 0, rec_validator_fp = rec_dest_fp = the call's
             * owner_fp (the bond resolves to it, §1.5). The address index
             * then files the STAKE row under the owner, and the scan-v3
             * record's "v"/"ds" carry hex(owner_fp); "vid" for a STAKE
             * waits for the RPC slice (design §9). */
            rtn_stake2_call_t c;
            if (rtn_sys_stake_shape(env, leg) != 0) return -1;
            if (rtn_stake2_parse(p, len, &c) != 0) return -1;
            memcpy(out->rec_validator_fp, c.owner_fp, 64);
            memcpy(out->rec_dest_fp, c.owner_fp, 64);
            out->rec_amount = c.bond;
            out->rec_commission_bps = c.commission_bps;
            out->rec = NODUS_RT_DESC_REC_STAKE;
            return 0;
        }
        case DNA_SYSRULE_DELEGATE:
        case DNA_SYSRULE_UNDELEGATE: {
            rtn_deleg2_call_t c;
            if (rtn_sys_stake_shape(env, leg) != 0) return -1;
            if (rtn_deleg_parse_v2(p, len, &c) != 0) return -1;
            memcpy(out->rec_delegator_fp, c.delegator_fp, 64);
            memcpy(out->rec_validator_fp, c.validator_id, 64);
            out->rec_v2 = 1;             /* 3e: rec_validator_fp = vid    */
            out->rec_amount = c.amount;
            out->rec = env->leg[leg].runtime_op == DNA_SYSRULE_DELEGATE
                           ? NODUS_RT_DESC_REC_DELEGATE
                           : NODUS_RT_DESC_REC_UNDELEGATE;
            return 0;
        }
        case DNA_SYSRULE_UNSTAKE: {
            rtn_unstake2_call_t c;
            if (rtn_sys_stake_shape(env, leg) != 0) return -1;
            if (rtn_unstake_parse_v2(p, len, &c) != 0) return -1;
            memcpy(out->rec_validator_fp, c.validator_id, 64);
            out->rec_v2 = 1;
            out->rec = NODUS_RT_DESC_REC_UNSTAKE;
            return 0;
        }
        case DNA_SYSRULE_VALIDATOR_UPDATE: {
            rtn_vupd2_call_t c;
            if (rtn_sys_stake_shape(env, leg) != 0) return -1;
            if (rtn_vupd_parse_v2(p, len, &c) != 0) return -1;
            memcpy(out->rec_validator_fp, c.validator_id, 64);
            out->rec_v2 = 1;
            out->rec_commission_bps = c.new_commission_bps;
            out->rec = NODUS_RT_DESC_REC_VALIDATOR_UPDATE;
            return 0;
        }
        /* storage reward v1 (package B1), layouts HF-6 slice 6b-1: an
         * applied STORAGE_REGISTER / STORAGE_EXIT leg is DESCRIBED (its
         * calls parse; the CORE sibling's inputs, change and fee are
         * described by the SYSFUND case) but writes no record kind: rec
         * stays NODUS_RT_DESC_REC_NONE. A storage record kind on the
         * scan-v3 wire (NODUS_DNAC_V3_REC_*) and in the address index is
         * a later wire decision; REC_NONE keeps both byte-unchanged (both
         * consumers skip it). Refusing here instead would make every node
         * with the address index ON fault on the first applied
         * registration (nodus_witness_addr_index.c fails the block when an
         * applied leg cannot be described). */
        case DNA_SYSRULE_STORAGE_REGISTER: {
            rtn_streg2_call_t c;
            if (rtn_sys_stake_shape(env, leg) != 0) return -1;
            if (rtn_streg2_parse(p, len, &c) != 0) return -1;
            out->rec = NODUS_RT_DESC_REC_NONE;
            return 0;
        }
        case DNA_SYSRULE_STORAGE_EXIT: {
            rtn_stexit2_call_t c;
            if (rtn_sys_stake_shape(env, leg) != 0) return -1;
            if (rtn_stexit2_parse(p, len, &c) != 0) return -1;
            out->rec = NODUS_RT_DESC_REC_NONE;
            return 0;
        }
        default:
            break;                       /* the legacy switch below       */
        }
    }

    switch (env->leg[leg].runtime_op) {
    case DNA_SYSRULE_STAKE: {
        rtn_stake_call_t c;
        if (rtn_sys_stake_shape(env, leg) != 0) return -1;
        if (rtn_stake_parse(p, len, &c) != 0) return -1;
        if (qgp_sha3_512(c.staker_pubkey, DNAC_PUBKEY_SIZE,
                         out->rec_validator_fp) != 0)
            return -2;
        memcpy(out->rec_dest_fp, c.dest_fp, 64);
        out->rec_amount = c.bond;
        out->rec_commission_bps = c.commission_bps;
        out->rec = NODUS_RT_DESC_REC_STAKE;
        return 0;
    }
    case DNA_SYSRULE_DELEGATE:
    case DNA_SYSRULE_UNDELEGATE: {
        rtn_deleg_call_t c;
        if (rtn_sys_stake_shape(env, leg) != 0) return -1;
        if (rtn_deleg_parse(p, len, &c) != 0) return -1;
        if (qgp_sha3_512(c.delegator_pubkey, DNAC_PUBKEY_SIZE,
                         out->rec_delegator_fp) != 0 ||
            qgp_sha3_512(c.validator_pubkey, DNAC_PUBKEY_SIZE,
                         out->rec_validator_fp) != 0)
            return -2;
        out->rec_amount = c.amount;
        out->rec = env->leg[leg].runtime_op == DNA_SYSRULE_DELEGATE
                       ? NODUS_RT_DESC_REC_DELEGATE
                       : NODUS_RT_DESC_REC_UNDELEGATE;
        return 0;
    }
    case DNA_SYSRULE_UNSTAKE: {
        const uint8_t *vpk = NULL;
        if (rtn_sys_stake_shape(env, leg) != 0) return -1;
        if (rtn_sys_call_identity(DNA_SYSRULE_UNSTAKE, p, len,
                                  NODUS_RT_GEN_EVM, &vpk) != 0)
            return -1;
        if (qgp_sha3_512(vpk, DNAC_PUBKEY_SIZE, out->rec_validator_fp) != 0)
            return -2;
        out->rec = NODUS_RT_DESC_REC_UNSTAKE;
        return 0;
    }
    case DNA_SYSRULE_VALIDATOR_UPDATE: {
        rtn_vupd_call_t c;
        if (rtn_sys_stake_shape(env, leg) != 0) return -1;
        if (rtn_vupd_parse(p, len, &c) != 0) return -1;
        if (qgp_sha3_512(c.validator_pubkey, DNAC_PUBKEY_SIZE,
                         out->rec_validator_fp) != 0)
            return -2;
        out->rec_commission_bps = c.new_commission_bps;
        out->rec = NODUS_RT_DESC_REC_VALIDATOR_UPDATE;
        return 0;
    }
    case DNA_SYSRULE_CHAIN_CONFIG: {
        rtn_cc_call_t c;
        if (rtn_cc_parse(env, leg, &c) != 0) return -1;
        out->cc_param_id  = c.param_id;
        out->cc_new_value = c.new_value;
        out->cc_effective = c.effective;
        out->rec = NODUS_RT_DESC_REC_CHAIN_CONFIG;
        return 0;
    }
    /* archive reward (package B2a): an applied STORAGE_REPORT leg is
     * DESCRIBED (single leg, exact call framing) and writes no record
     * kind — the B1 REC_NONE reason (the storage record ops, generation-4
     * switch above): the address index fails the
     * block when an APPLIED leg cannot be described, and a storage
     * report record kind on the scan-v3 wire is a later wire decision.
     * The window and the reads are not re-judged here (the leg already
     * applied). */
    case DNA_SYSRULE_STORAGE_REPORT: {
        if (env->leg_count != 1 || leg != 0) return -1;
        /* an APPLIED leg was judged by its generation's limit already;
         * the describer frames up to the capacity (HF-9 §8.7) */
        if (len < RTN_STREP_FIXED_LEN || len > RTN_STREP_CALL_CAP)
            return -1;
        if (len != RTN_STREP_FIXED_LEN + (uint32_t)rtn_get16(p + 76))
            return -1;
        out->rec = NODUS_RT_DESC_REC_NONE;
        return 0;
    }
    /* HF-11: an applied GOV_PROPOSE / GOV_VOTE leg is DESCRIBED (single
     * leg, exact call framing) and writes no record kind — the address
     * index fails the block when an APPLIED leg cannot be described, and a
     * governance record kind on the scan-v3 wire is a later wire decision
     * (the STORAGE_REPORT precedent). The rules are not re-judged here. */
    case DNA_SYSRULE_GOV_PROPOSE:
        if (env->leg_count != 1 || leg != 0 || len != RTN_GOVPROP_CALL_LEN)
            return -1;
        out->rec = NODUS_RT_DESC_REC_NONE;
        return 0;
    case DNA_SYSRULE_GOV_VOTE:
        if (env->leg_count != 1 || leg != 0 || len != RTN_GOVVOTE_CALL_LEN)
            return -1;
        out->rec = NODUS_RT_DESC_REC_NONE;
        return 0;
    default:
        return -1;                       /* not an op this file executes */
    }
}

int nodus_rt_native_describe_leg(const dna_env_view_t *env,
                                 uint16_t leg_index,
                                 uint64_t global_height,
                                 const uint8_t *intent_id,
                                 nodus_rt_leg_desc_t *out) {
    return nodus_rt_native_describe_leg_ex(env, leg_index, global_height,
                                           intent_id, NULL, out);
}

int nodus_rt_native_describe_leg_ex(const dna_env_view_t *env,
                                    uint16_t leg_index,
                                    uint64_t global_height,
                                    const uint8_t *intent_id,
                                    const uint8_t *oid_chain,
                                    nodus_rt_leg_desc_t *out) {
    if (!env || !out || !env->buf) return -2;
    if (leg_index >= env->leg_count) return -2;
    memset(out, 0, sizeof(*out));
    out->domain_id  = env->leg[leg_index].domain_id;
    out->runtime_op = env->leg[leg_index].runtime_op;
    if (out->domain_id == DNA_DOMAIN_CORE)
        return rtn_desc_core(env, leg_index, global_height, intent_id,
                             oid_chain, out);
    if (out->domain_id == DNA_DOMAIN_SYSTEM)
        return rtn_desc_system(env, leg_index, out);
    if (out->domain_id == DNA_DOMAIN_EVM) {
        /* Nodus EVM: an EVM leg moves no native coin (its value movement is
         * the CORE EVMFUND sibling's) — a descriptor with no effects, for
         * any op whose head this build decodes */
        nodus_rt_evm_head_t hd;
        if (nodus_rt_evm_call_head(out->runtime_op,
                                   env->buf + env->call_off[leg_index],
                                   env->leg[leg_index].call_len, &hd) != 0)
            return -1;
        return 0;
    }
    return -1;                           /* no compiled native runtime   */
}

int nodus_rt_native_block_oid_chain(nodus_witness_t *w, uint64_t height,
                                    uint8_t chain_out[DNA_CHAIN_ID_LEN],
                                    const uint8_t **oid_chain_out) {
    uint64_t v = 0;
    int rc;

    if (!w || !chain_out || !oid_chain_out) return -1;
    *oid_chain_out = NULL;
    /* The ONE source of "which generation judged block `height`": the
     * committed param-26 (RULESET_GEN_SLASH) row. The generation-7 edge
     * fires at the end of block A-1 for the row effective at A and FAULTs
     * the chain on every other outcome, so block `height` was judged under
     * generation >= 7 exactly when a row is in force at `height` (a block
     * below A, A-1 included, was judged by generation 6). */
    rc = nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_RULESET_GEN_SLASH,
                                    height, 0ULL, &v);
    if (rc < 0) return -1;
    if (rc == 1) return 0;               /* generation <= 6: NULL        */
    if (nodus_witness_v2_chain_id(w, chain_out) != 0) return -1;
    *oid_chain_out = chain_out;
    return 0;
}

int nodus_rt_native_committed_signer_fp(const dna_env_view_t *env,
                                        uint16_t leg_index,
                                        uint8_t fp_out[64],
                                        uint16_t *n_signers_out) {
    nodus_rt_auth_verdict_t v;
    uint64_t consumed = 0;
    int rc;

    if (!env || !env->buf || !fp_out || leg_index >= env->leg_count)
        return -2;
    if (env->leg[leg_index].auth_kind != NODUS_RT_AUTHKIND_DSA87_MULTI_V1)
        return -1;
    memset(&v, 0, sizeof(v));
    rc = rtn_auth_submitters(env->buf + env->auth_off[leg_index],
                             env->leg[leg_index].auth_len, NULL,
                             /*exact=*/1, /*verify=*/0, &v, &consumed);
    if (rc != 0) return rc;
    memcpy(fp_out, v.signer_fp[0], 64);
    if (n_signers_out) *n_signers_out = v.n_signers;
    return 0;
}

/* HF-6 sub-slice 3e — the owner_fp of a generation-4 validator, for the
 * node-local displays only (contract: nodus_witness_rt_native.h). The
 * SAME column rtn_sys_val2_fetch joins (v2_validator_roles.owner_fp,
 * keyed by validator_id), read alone: no consensus path calls this. */
int nodus_rt_native_validator_owner(struct nodus_witness *wns,
                                    const uint8_t validator_id[64],
                                    uint8_t owner_out[64]) {
    nodus_witness_t *w = (nodus_witness_t *)wns;
    sqlite3_stmt *st = NULL;
    if (!w || !w->db || !validator_id || !owner_out) return -1;
    if (sqlite3_prepare_v2(w->db,
            "SELECT owner_fp FROM v2_validator_roles WHERE validator_id = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_bind_blob(st, 1, validator_id, 64,
                          SQLITE_TRANSIENT) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_DONE) {
        out = 1;
    } else if (rc == SQLITE_ROW) {
        const uint8_t *own = sqlite3_column_blob(st, 0);
        if (own && sqlite3_column_bytes(st, 0) == 64) {
            memcpy(owner_out, own, 64);
            out = 0;
        }
    }
    sqlite3_finalize(st);                /* validator_id is the PK: 1 row */
    return out;
}
