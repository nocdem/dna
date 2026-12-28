/**
 * @file dnac.h
 * @brief DNAC - DNA Chain: post-quantum UTXO ledger
 *
 * Main public API for DNAC wallet operations.
 *
 * DNAC (DNA Chain) is a post-quantum UTXO chain using:
 * - UTXO model for transactions
 * - Dilithium5 (PQ) signatures for authorization
 * - DHT for payment message transport
 * - Nodus 2-of-3 witnessing for double-spend prevention
 *
 * Protocol v1: Transparent amounts (current implementation).
 * v2 will add PQ ZK (STARKs) for hidden amounts when available.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef DNAC_H
#define DNAC_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "dnac/version.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Error Codes
 * ========================================================================== */

#define DNAC_SUCCESS                    0
#define DNAC_ERROR_INVALID_PARAM       -1
#define DNAC_ERROR_OUT_OF_MEMORY       -2
#define DNAC_ERROR_NOT_INITIALIZED     -3
#define DNAC_ERROR_ALREADY_INITIALIZED -4
#define DNAC_ERROR_DATABASE            -5
#define DNAC_ERROR_CRYPTO              -6
#define DNAC_ERROR_NETWORK             -7
#define DNAC_ERROR_INSUFFICIENT_FUNDS  -8
#define DNAC_ERROR_DOUBLE_SPEND        -9
#define DNAC_ERROR_INVALID_PROOF       -10
#define DNAC_ERROR_WITNESS_FAILED      -11
#define DNAC_ERROR_TIMEOUT             -12
#define DNAC_ERROR_NOT_FOUND           -13
#define DNAC_ERROR_SIGN_FAILED         -14
#define DNAC_ERROR_INVALID_SIGNATURE   -15
#define DNAC_ERROR_RANDOM_FAILED       -16
#define DNAC_ERROR_UNAUTHORIZED_MINT   -17
#define DNAC_ERROR_SUPPLY_EXCEEDED     -18
#define DNAC_ERROR_GENESIS_EXISTS      -19  /* Genesis already occurred */
#define DNAC_ERROR_NO_GENESIS          -20  /* System not initialized - no genesis */
#define DNAC_ERROR_INVALID_TX_TYPE     -21  /* Invalid transaction type for current state */
#define DNAC_ERROR_NOT_IMPLEMENTED     -22  /* Feature not yet implemented */
#define DNAC_ERROR_OVERFLOW            -23  /* Integer overflow in amount arithmetic */

/* Genesis configuration — unanimous (N/N) enforced server-side.
 *
 * S1 (Ledger V2, Addendum #2 B1): this is the OFFICIAL DNA-MAINNET manifest
 * value and the DNA fixture DEFAULT — not a universal protocol law. The
 * per-chain authority is the committed chain_def.initial_supply_raw
 * (validated by genesis Rule P.2 on both client and witness; seeds
 * supply_tracking.genesis_supply). Remaining macro consumers are the DNA
 * fixture default (genesis_prepare.c), the legacy no-chain_def archive
 * path (genesis.c), and one witness sanity cap (bft.c delegation bound) —
 * full migration to manifest-sourced state completes in Season 6. */
#define DNAC_DEFAULT_TOTAL_SUPPLY      100000000000000000ULL  /* 1B DNAC (10^17 raw, 8 decimals) */

/* ============================================================================
 * Protocol Versions
 * ========================================================================== */

/** Protocol version 1: transparent amounts (retired at v0.17.1 wipe) */
#define DNAC_PROTOCOL_V1            1

/** Protocol version 2: explicit committed_fee + delegation_amount wire fields (v0.17.1+).
 *  Bumped from V1 in the committed_fee design (2026-04-22) after the live chain
 *  halt from the native_fee guard bug. The earlier "PQ ZK amounts / STARKs"
 *  reservation moves to a future V3+ when that feature ships. */
#define DNAC_PROTOCOL_V2            2

/** Current protocol version — used as the TX wire version byte. */
#define DNAC_PROTOCOL_VERSION       DNAC_PROTOCOL_V2

/* ============================================================================
 * Constants
 * ========================================================================== */

/** Nullifier size (SHA3-512 hash) */
#define DNAC_NULLIFIER_SIZE         64

/** Transaction hash size (SHA3-512) */
#define DNAC_TX_HASH_SIZE           64

/** Token ID size (SHA3-512 hash) */
#define DNAC_TOKEN_ID_SIZE          64

/** Dilithium5 signature size */
#define DNAC_SIGNATURE_SIZE         4627

/** Dilithium5 public key size */
#define DNAC_PUBKEY_SIZE            2592

/** AES-256 key size for encrypted UTXO data */
#define DNAC_ENCRYPTED_DATA_SIZE    128

/** Maximum memo length */
#define DNAC_MEMO_MAX_SIZE          256

/** Fingerprint size (128 hex chars + null) */
#define DNAC_FINGERPRINT_SIZE       129

/** Burn address: all-zero fingerprint (128 hex zero = 64 bytes zero)
 *  Fee UTXOs are recorded here. Unspendable — no private key exists. */
#define DNAC_BURN_ADDRESS \
    "0000000000000000000000000000000000000000000000000000000000000000" \
    "0000000000000000000000000000000000000000000000000000000000000000"

/* ============================================================================
 * Stake & Delegation (v1)
 * ========================================================================== */

/** Fixed self-stake amount per validator: exactly 10,000,000 DNAC.
 *
 * S1 (Ledger V2, Addendum #2 B1): OFFICIAL DNA-MAINNET manifest value
 * (= 1% of the DNA genesis supply), not a universal protocol law. The
 * chain_def carries NO min_self_bond field yet, so every consumer of this
 * macro (stake builder/verify, genesis Rule P.2 bond term on both client
 * and witness, witness stake apply/unstake return/genesis seeding, CLI
 * display) stays macro-sourced until the Season-6 manifest adds the field
 * — explicitly deferred, no unverified runtime fallback introduced. */
#define DNAC_SELF_STAKE_AMOUNT       (10000000ULL * 100000000ULL)   /* 10M × 10^8 raw */

/** Storage reward v1 — the exit lock: a STORAGE_EXIT's bond is released
 *  at the next epoch boundary B as ONE locked UTXO with unlock_block =
 *  B + DNAC_STORAGE_EXIT_LOCK_EPOCHS × DNAC_EPOCH_LENGTH (design
 *  docs/plans/2026-10-04-storage-reward-v1-design.md rev 2.2 §1 / F3
 *  "exit lock 12 epochs"; the witness boundary writes it,
 *  nodus/src/witness/nodus_witness_v2_storage.c). Not a chain_config
 *  parameter. */
#define DNAC_STORAGE_EXIT_LOCK_EPOCHS        12

/** Archive reward — the publication delay: segment k (heights
 *  ((k−1)·17280, k·17280]) is published in the storage leg at the first
 *  storage epoch boundary B >= k·17280 + DNAC_STORAGE_SEGMENT_DELAY_EPOCHS
 *  × DNAC_EPOCH_LENGTH (design docs/plans/2026-10-05-archive-reward-
 *  design.md rev 4 §1 "published … at boundary k·P + 2E"; bytes doc
 *  2026-10-05 item 1). Not a chain_config parameter. */
#define DNAC_STORAGE_SEGMENT_DELAY_EPOCHS    2

/** Minimum TX fee enforced at verify time (v0.17.1+).
 *  All non-GENESIS TXs must have `committed_fee >= DNAC_MIN_FEE_RAW`.
 *  Value is 0.01 DNAC = 10^6 raw units. Raise/lower via future release
 *  (compile-time constant, not a chain_config_tx parameter in v0.17.x). */
#define DNAC_MIN_FEE_RAW             1000000ULL   /* 0.01 DNAC = 10^6 raw */

/** Minimum delegation amount: 100 DNAC (raised from 1 per F-DOS-02 audit finding).
 *
 *  tokenomics-v3 P3-5 (decision file docs/plans/decisions/2026-09-22-
 *  nodus-tokenomics-v3-operator.md §3 2026-09-24 "P3 soruları" (2)): the
 *  version-3 WITNESS enforces this value too, not only the client lane —
 *  a DELEGATE that opens a new delegation row needs amount >= this, a
 *  top-up of an existing row needs amount >= 1, and a partial UNDELEGATE
 *  must leave either 0 or >= this on the row
 *  (nodus/src/witness/nodus_witness_rt_native.c rtn_delegate_exec /
 *  rtn_undelegate_exec). */
#define DNAC_MIN_DELEGATION          (100ULL * 100000000ULL)         /* 100 × 10^8 raw */

/** Maximum number of delegations a single delegator can hold */
#define DNAC_MAX_DELEGATIONS_PER_DELEGATOR   64

/** Maximum number of validator records in the tree (Rule M, F-DOS-01) */
#define DNAC_MAX_VALIDATORS          128

/** Validator unbonding lock, in EPOCHS (tokenomics-v3 P3-3).
 *
 *  docs/plans/decisions/2026-09-22-nodus-tokenomics-v3-operator.md §1
 *  "Stake çözme": "Validator bekleme süresi 84 epoch" (2026-09-23,
 *  halved from 168), the wait starting when the stake leaves the active
 *  voting power. The version-3 witness graduates a RETIRING /
 *  AUTO_RETIRED validator only at the boundary H_grad where it is no
 *  longer an entry of the snapshot taking effect (the graduation
 *  deferral, nodus_witness_v2_epoch.c v2ep_graduate), and releases its
 *  bond as a UTXO LOCKED to
 *    unlock_block = H_grad + DNAC_VALIDATOR_UNBOND_EPOCHS × DNAC_EPOCH_LENGTH.
 *  Counted in epochs, never in blocks, so the lock scales with the epoch
 *  length a build compiled (the short-epoch harness stays proportional).
 *  REPLACES DNAC_UNSTAKE_COOLDOWN_BLOCKS (17280 blocks = 24 epochs at
 *  E = 720), which is deleted. A compile-time constant for the whole
 *  devnet (decision §3, 2026-09-23 "DEVNET BOYUNCA SABİT"). */
#define DNAC_VALIDATOR_UNBOND_EPOCHS  84

/** UNDELEGATE lock, in EPOCHS (tokenomics-v3 P2-10).
 *
 *  docs/plans/decisions/2026-09-22-nodus-tokenomics-v3-operator.md §1
 *  "Stake çözme": "Delegator bekleme süresi 12 epoch" (2026-09-23, halved
 *  from 24), and the wait starts when the stake leaves ACTIVE voting
 *  power (§3 S-3; §3 2026-09-24 "DELEGATOR = VALIDATOR GİBİ" (d)).
 *
 *  The version-3 witness creates an UNDELEGATE's release UTXO LOCKED to
 *  unlock_block = L(h) + DNAC_UNDELEGATE_LOCK_EPOCHS × DNAC_EPOCH_LENGTH,
 *  where L(h) is the boundary at which the withdrawn stake leaves the
 *  voting power (nodus_v2_power_exit_boundary, nodus/src/witness/
 *  nodus_witness_v2_epoch.h — nb(h) + 2E since tokenomics-v3 P3's
 *  "okuma B"). The same epoch count locks every delegation a graduating
 *  validator still holds, released automatically at its graduation
 *  boundary H_grad to H_grad + DNAC_UNDELEGATE_LOCK_EPOCHS ×
 *  DNAC_EPOCH_LENGTH (P3-4, decision §3 2026-09-24 "P3 soruları" (3);
 *  nodus_witness_v2_epoch.c). Counted in epochs, never in blocks, so the
 *  lock scales with the epoch length a build compiled. A compile-time
 *  constant for the whole devnet (decision §3, 2026-09-23 "DEVNET
 *  BOYUNCA SABİT"). */
#define DNAC_UNDELEGATE_LOCK_EPOCHS   12

/** Epoch length in blocks (~1 hour at 5s).
 *
 * Drives: committee rotation cadence, validator-set snapshot cadence,
 * reward settlement cadence, Rule O delegation hold (Phase 8), Rule K
 * VALIDATOR_UPDATE cooldown (Phase 8), AUTO_RETIRE counter.
 *
 * chain_config_tx grace periods and settlement attendance window are
 * decoupled into their own constants below so they can be tuned
 * independently.
 *
 * The #ifndef is a test-harness compile-time override (e.g.
 * -DDNAC_EPOCH_LENGTH=15 for the Genesis Protocol short-epoch scenarios);
 * production builds never define these — the stagef harness docs are the
 * only consumer. The default value is unchanged. */
#ifndef DNAC_EPOCH_LENGTH
#define DNAC_EPOCH_LENGTH            720
#endif

/** Minimum tenure in pending pool before committee eligibility (Rule R) —
 *  derived from EPOCH_LENGTH so the "pending-then-eligible" two-epoch
 *  discipline scales with the committee rotation cadence. */
#define DNAC_MIN_TENURE_BLOCKS       (2 * DNAC_EPOCH_LENGTH)

/** DNA's official INITIAL seat count, and the minimum-seats policy value.
 *
 * S3 (Ledger V2): this is NO LONGER "the" committee size. It is (a) the
 * number of validator seats the DNA genesis manifest bootstraps and
 * (b) the smallest active set this release's governance will accept
 * (see DNAC_CFG_MIN_TARGET_ACTIVE). The size of the set that actually
 * governs a given height comes from chain state, never from this macro.
 *
 * tokenomics-v3 P3-7: it is NO LONGER the default target either — that is
 * DNAC_TARGET_ACTIVE_DEFAULT below. It stays the MINIMUM (the lower bound
 * of the governed TARGET_ACTIVE_COUNT range, DNAC_CFG_MIN_TARGET_ACTIVE)
 * and the exact genesis validator count (Rule P.1).
 *
 * The #ifndef is a test-harness compile-time override, as for
 * DNAC_EPOCH_LENGTH above (stagef_net.sh builds a 20-seat localhost network
 * with it); production builds never define it. */
#ifndef DNAC_COMMITTEE_SIZE
#define DNAC_COMMITTEE_SIZE          7
#endif

/** The DEFAULT target size of the active validator set — the value the
 *  committee selector and the validator-set snapshot builder use when no
 *  governed DNAC_CFG_TARGET_ACTIVE_COUNT row applies to the epoch
 *  (nodus/src/witness/nodus_witness_committee.c committee_target_for_epoch,
 *  nodus_witness_vset.c vset_target_for_epoch).
 *
 *  tokenomics-v3 P3-7 (docs/plans/decisions/2026-09-22-nodus-tokenomics-
 *  v3-operator.md §1 "Aktif validator seçim hedefi N = 32"; §3 2026-09-24
 *  "P3 soruları" (4) "Varsayılan set hedefi N = 32 … yönetişim aralığı
 *  [7, 32]; tavan 32 kodda sabit"). Replaces DNAC_COMMITTEE_SIZE (7) as
 *  the default. Equal to the version-3 active-set ceiling
 *  NODUS_V2_ACTIVE_SET_MAX (nodus/src/witness/nodus_witness.h), which
 *  pins the equality with a _Static_assert. */
#define DNAC_TARGET_ACTIVE_DEFAULT   32

/** Upper bound on the ACTIVE validator set for this software release.
 *
 * Mirrors DNA_MAX_ACTIVE_VALIDATORS in shared/dnac/ledger_ids.h — pinned by
 * a _Static_assert in dnac/src/transaction/serialize.c (the one translation
 * unit that includes both headers). Duplicated rather than included so
 * dnac.h stays free of shared/ dependencies, exactly like the nodus-side
 * CC_* mirror macros.
 *
 * This is a SAFETY/RESOURCE ceiling for this release (memory, wire sizing,
 * DoS bounds), NOT a permanent protocol maximum. Raising it is a coordinated
 * software upgrade, never a wire-format change: every encoded count is
 * already wide enough. */
#define DNAC_MAX_ACTIVE_VALIDATORS   128

/** Liveness threshold: fraction of epoch blocks a committee member must
 *  SIGN — never propose — to stay ACTIVE and to earn rewards that epoch.
 *  In basis points; 5000 = 50%.
 *
 *  tokenomics-v3 P1 round 3 (operator 2026-09-23, decision file §3 last
 *  entry): 8000 -> 5000, and this ONE constant is now read by BOTH
 *  consumers through ONE predicate
 *  (`nodus_witness_v2_attendance_meets_bar`, nodus_witness_v2_epoch.{c,h}):
 *  Rule N's AUTO_RETIRE test (`v2ep_rule_n`) and the settlement reward
 *  bar (`nodus_witness_v2_econ.c`) — "tek kural, iki tüketici" (decision
 *  §1 line 79's parenthetical). Previously the reward bar carried an
 *  extra `× committee_count` factor left over from the retired
 *  PROPOSER-credit era, which made its EFFECTIVE bar ~11% while Rule N's
 *  was 80% — two different answers to one question; the shared predicate
 *  ends that divergence.
 *
 *  Quorum is MORE than two-thirds of VOTING POWER, not validator head
 *  count (cometbft v0.38.26 types/vote_set.go:304-312 and its C port,
 *  shared/dnac/cmt_vote_set.c). Equal-power sets need floor(2*n/3)+1
 *  votes: 5 of 7, but 3 of 3. No universal ~70% per-validator attendance
 *  bound follows across set sizes or unequal weights.
 *
 *  Historical evidence: the September 23 P1 record reported
 *  `test_v2_econ.c` / `t_settlement_offline` logging "Rule N: auto-retired
 *  3 validator(s)", then "epoch 2160: committee is empty (count=0)",
 *  then a -2 FAULT with the old 8000 value. That dated fixture report
 *  is not a current-run result or a proof about every committee.
 *  The same record's worked example combined attendance and recency
 *  failures; the adopted round-6 floor is a VOTING-POWER rule:
 *  retire nobody unless the NEXT epoch's seatable set can commit with
 *  its largest member gone, (P - max) > P * 2 / 3. The power helper is
 *  nodus_witness_vset_powers: raw whole-coin power for ruleset 1,
 *  counted (capped) power for ruleset 2 under HF-6 design §5. See
 *  v2ep_rule_n and nodus_witness_v2_epoch.{c,h}. */
#define DNAC_LIVENESS_THRESHOLD_BPS  5000

/** Number of consecutive missed epochs before AUTO_RETIRED status (Rule N).
 *  tokenomics-v3 §1 "iki ardışık epoch katılım koşullarını sağlayamayan
 *  validator çıkarılacak" (decisions/2026-09-22-nodus-tokenomics-v3-
 *  operator.md) — 3 -> 2 (P1). */
#define DNAC_AUTO_RETIRE_EPOCHS      2

/** VALIDATOR_UPDATE freshness window: TX rejected if signed_at_block is older than this */
#define DNAC_SIGN_FRESHNESS_WINDOW   32   /* blocks; no fixed elapsed time */

/** Reward settlement attendance window — committee validator must have
 *  signed at least one block within the last N blocks before settlement
 *  runs, or its epoch reward share remains in the pool. Decoupled from
 *  EPOCH_LENGTH to avoid the "1 sig in 1 hour" loophole that would
 *  otherwise trivialize the offline penalty. This is a block-height
 *  window; its elapsed time depends on block production.
 *  tokenomics-v3 P1: read by the shared participation predicate
 *  (`nodus_witness_v2_attendance_meets_bar`, nodus_witness_v2_epoch.c) as
 *  the P2 term `last_signed_height >= (H > W ? H - W : 0)` against
 *  `v2_attendance` — ONE reader, called by BOTH Rule N (`v2ep_rule_n`)
 *  and the settlement liveness bar (`nodus_witness_v2_econ.c`). Before
 *  round 3 nothing in this tree read this constant at all: the
 *  settlement bar had its own `× committee_count` formula and Rule N had
 *  no recency term — the "already read it" claim once written here was
 *  false at base (round 5 correction). */
#define DNAC_SETTLEMENT_ATTENDANCE_WINDOW_BLOCKS  120

/** chain_config_tx grace — ergonomic params.
 *  R3 W4-C delta 2 (operator "kaldır", 2026-09-18; atlas-dec-5b7568512b
 *  95e6d2e671c4eaad2c1879 rev 1): MAX_TXS was this class's one member
 *  and is RETIRED (DNAC_CFG_MAX_TXS_PER_BLOCK below) — no ergonomic
 *  parameter is currently governed, so this constant has no live
 *  consumer in `nodus_chain_config_grace_for_param` any more; kept
 *  (not deleted) because a FUTURE ergonomic parameter needs a grace
 *  value to fall back to, and the id space (1..4) is unchanged.
 *  Propose → effective gap must be >= this many blocks.
 *
 *  The #ifndef is a test-harness compile-time override (e.g.
 *  -DDNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS=15 alongside a short
 *  DNAC_EPOCH_LENGTH for the Genesis Protocol short-epoch scenarios);
 *  production builds never define these — the stagef harness docs are the
 *  only consumer. The default value is unchanged. */
#ifndef DNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS
#define DNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS  720      /* 1 hour */
#endif

/** chain_config_tx grace — safety-critical params (TARGET_ACTIVE_COUNT;
 *  INFLATION_START until tokenomics-v3 P2 retired id 3; BLOCK_INTERVAL
 *  while a consensus reads it — the running Comet lane does not, so id 2
 *  is refused since 0.20.3, dnac_cfg_param_read_by_consensus). Decoupled
 *  from EPOCH_LENGTH so it
 *  can be tuned independently; 24 hours gives operators + auditors time to
 *  react.
 *
 *  Same test-harness compile-time override contract as
 *  DNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS above; production builds never
 *  define it and the default value is unchanged. */
#ifndef DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS
#define DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS     17280    /* 24 hours */
#endif

/* ============================================================================
 * Block-Reward Inflation — RETIRED, and there is NO MINT ANY MORE.
 *
 * The v1 inline curve that lived here (16-DNAC base, 4 halvings,
 * dnac_block_reward / dnac_total_minted_at / DNAC_INFLATION_*_REWARD /
 * DNAC_HALVING_INTERVAL_BLOCKS) was superseded by the v0.16 per-block
 * emission redesign, and that redesign (the 32-DNAC / 5-halving curve,
 * nodus_emission_per_block / nodus_emission_total_minted) is itself
 * DELETED by tokenomics-v3 P2 (decision file
 * docs/plans/decisions/2026-09-22-nodus-tokenomics-v3-operator.md §1:
 * "Toplam arz 1.000.000.000 NODUS, sabit. Yeni token basılmayacak").
 * Validator rewards are paid from a fixed reward reserve carved out of
 * the genesis supply (the version-3 genesis document's
 * reward_pool_initial, committed as supply_tracking.reward_pool): each
 * epoch boundary pays out reward_pool >> 16, pro rata to voting power,
 * accrued per recipient and paid every payout_interval_epochs; every
 * transaction fee is credited back to the pool. Implementation:
 * nodus/src/witness/nodus_witness_v2_econ.c.
 * ========================================================================== */

/** Maximum commission in basis points: 5000 = 50%.
 *
 *  tokenomics-v3 P3-8 (docs/plans/decisions/2026-09-22-nodus-tokenomics-
 *  v3-operator.md §1 "Ödüller ve ücretler": "Komisyonu validator
 *  belirleyecek; üst sınır %50"). Was 10000 (100%). Every checker reads
 *  this one macro: the witness STAKE / VALIDATOR_UPDATE rules and the
 *  canonical validator-record reader (nodus_witness_rt_native.c), the
 *  boundary's writable-shape predicate (nodus_witness_v2_epoch.c), the
 *  reward distribution's snapshot-entry check (nodus_witness_v2_econ.c),
 *  the version-3 genesis builder (nodus_witness_v2_gen.c) and the client
 *  lane (dnac/src/transaction/stake.c, validator_update.c, verify.c).
 *  Lowering the cap requires a chain wipe: a committed row or snapshot
 *  entry above 5000 would fault the boundary that reads it. */
#define DNAC_COMMISSION_BPS_MAX      5000

/* ============================================================================
 * Forward Declarations
 * ========================================================================== */

typedef struct dnac_context dnac_context_t;
typedef struct dnac_wallet dnac_wallet_t;
typedef struct dnac_utxo dnac_utxo_t;
typedef struct dnac_transaction dnac_transaction_t;
typedef struct dnac_tx_builder dnac_tx_builder_t;

/* ============================================================================
 * Data Types
 * ========================================================================== */

/**
 * @brief UTXO status
 */
typedef enum {
    DNAC_UTXO_UNSPENT = 0,      /**< Available for spending */
    DNAC_UTXO_PENDING = 1,      /**< Spend in progress (awaiting attestations) */
    DNAC_UTXO_SPENT   = 2       /**< Already spent */
} dnac_utxo_status_t;

/**
 * @brief Transaction type
 *
 * v0.5.0: DNAC_TX_MINT removed. All tokens created via one-time genesis.
 */
typedef enum {
    DNAC_TX_GENESIS          = 0,   /**< One-time token creation (replaces MINT) */
    DNAC_TX_SPEND            = 1,   /**< Standard spend transaction */
    DNAC_TX_BURN             = 2,   /**< Destroy coins (optional) */
    DNAC_TX_TOKEN_CREATE     = 3,   /**< Create a new custom token */
    DNAC_TX_STAKE            = 4,   /**< Witness self-stake (validator bond) */
    DNAC_TX_DELEGATE         = 5,   /**< Delegator stakes onto a validator */
    DNAC_TX_UNSTAKE          = 6,   /**< Validator withdraws self-stake (unbonding) */
    DNAC_TX_UNDELEGATE       = 7,   /**< Delegator withdraws delegation (unbonding) */
    DNAC_TX_VALIDATOR_UPDATE = 9,   /**< Update validator metadata (commission, moniker, etc.) */
    DNAC_TX_CHAIN_CONFIG     = 10,  /**< Committee-voted consensus parameter change (hard-fork mechanism v1) */
    DNAC_TX_SHIELDED         = 11,  /**< Dual-mode shielded (confidential) TX — carries a STARK proof
                                     *   over a hidden note set (dual-mode S5). ADDITIVE: not valid on
                                     *   the live chain until S6 (fail-closed rejected today). */
    DNAC_TX_SHIELD           = 12,  /**< V3-ONLY: transparent → shielded pool boundary crossing
                                     *   (Ledger V2 S9). Carried ONLY by the V3 wire — inadmissible on
                                     *   the legacy V2 wire, whose acceptance set is FROZEN at 0..11.
                                     *   REJECT-unconditional until activation. */
    DNAC_TX_UNSHIELD         = 13   /**< V3-ONLY: shielded pool → transparent boundary crossing
                                     *   (Ledger V2 S9). Same freeze as DNAC_TX_SHIELD: never valid on
                                     *   the legacy V2 wire, REJECT-unconditional until activation. */
    /* Types 14, 15 and 16 are UNASSIGNED and must stay that way.
     * 14 was never assigned (the S9 pin). 15 and 16 were the O15J-removed
     * Ledger V2 activation-authority types (SCHEDULE/CANCEL and READY):
     * the chain is now born directly from a config, so there is no
     * activation ceremony and no wire codec behind them. They are BURNED,
     * not free — a future type MUST NOT recycle 14, 15 or 16, because
     * historical activation-build wire bytes carrying 15/16 still exist
     * and would silently reinterpret under a recycled meaning. */
} dnac_tx_type_t;

/* ============================================================================
 * Hard-Fork Mechanism v1 — Chain Config
 *
 * See dnac/docs/plans/2026-04-19-hard-fork-mechanism-design.md
 * ========================================================================== */

/** Parameter IDs allowed by DNAC_TX_CHAIN_CONFIG (v1 allowlist, design §5.2). */
typedef enum {
    DNAC_CFG_MAX_TXS_PER_BLOCK     = 1,  /**< RETIRED (R3 W4-C delta 2, operator
                                          *   "kaldır" 2026-09-18; atlas-dec-
                                          *   5b7568512b95e6d2e671c4eaad2c1879
                                          *   rev 1) — refused unconditionally
                                          *   by both the witness-side scalar
                                          *   rules and this client-side
                                          *   mirror (verify.c); the id NEVER
                                          *   activates again and is never
                                          *   reassigned. */
    DNAC_CFG_BLOCK_INTERVAL_SEC    = 2,  /**< NOT READ by the running consensus
                                          *   (0.20.3; decision file
                                          *   2026-09-23-height-activated-
                                          *   upgrades-before-testnet.md
                                          *   item 1): the Comet lane's
                                          *   block pace is a compile-time
                                          *   node setting
                                          *   (nodus_witness_cmt_node.c,
                                          *   "has NO effect on this lane
                                          *   and is not read"), so a vote
                                          *   is refused — see
                                          *   dnac_cfg_param_read_by_
                                          *   consensus below. NOT retired:
                                          *   the number stays, and a
                                          *   consensus that reads the
                                          *   block interval makes it
                                          *   votable again. */
    DNAC_CFG_INFLATION_START_BLOCK = 3,  /**< RETIRED (tokenomics-v3 P2,
                                          *   P2-4; decision file
                                          *   2026-09-22-nodus-tokenomics-
                                          *   v3-operator.md §3 S-4: the
                                          *   per-block mint is DELETED,
                                          *   "INFLATION_START parametresi
                                          *   (id 3) emekli") — refused
                                          *   unconditionally by the
                                          *   witness-side scalar rules
                                          *   and this client-side mirror
                                          *   (verify.c); the id NEVER
                                          *   activates again and is never
                                          *   reassigned. */
    DNAC_CFG_TARGET_ACTIVE_COUNT   = 4,  /**< S3: target size of the active validator set */
    DNAC_CFG_GAS_PRICE_RAW_PER_UNIT = 5, /**< HF-1 (decision file
                                          *   docs/plans/decisions/2026-09-25-
                                          *   gas-price.md): the minimum
                                          *   price, in raw units, of ONE
                                          *   declared gas unit
                                          *   (res_max_total_units). An
                                          *   envelope with a non-SYSTEM leg
                                          *   must pay fee_amount >=
                                          *   max(units x price, the flat
                                          *   0.01 floor). No row / value 0
                                          *   = the rule is OFF (byte-
                                          *   identical to 0.19.79). Range
                                          *   [0, DNAC_CFG_MAX_GAS_PRICE];
                                          *   grace class ERGONOMIC. */
    DNAC_CFG_TOKEN_CREATE_FEE_RAW  = 6,  /**< Final pre-testnet wipe, W-C
                                          *   (decision file docs/plans/
                                          *   decisions/2026-09-28-token-
                                          *   create-fee-governance.md):
                                          *   the minimum fee, in raw
                                          *   units, of a CORE
                                          *   TOKEN_CREATE. Genesis value
                                          *   10^11 (1 000 NODUS), a
                                          *   height-0 chain_config row
                                          *   written from the genesis
                                          *   document. Range
                                          *   [DNAC_CFG_MIN_TOKEN_CREATE_
                                          *   FEE, DNAC_CFG_MAX_TOKEN_
                                          *   CREATE_FEE]; grace class
                                          *   ERGONOMIC. */
    DNAC_CFG_HF2_ACTIVE            = 7,  /**< HF-2 (design docs/plans/
                                          *   2026-09-30-gov-weight-
                                          *   netzero-design.md rev 2;
                                          *   decision docs/plans/
                                          *   decisions/2026-09-30-
                                          *   governance-stake-weight-
                                          *   and-power-cap.md item 1):
                                          *   the one-way switch of the
                                          *   second height-activated
                                          *   hard fork. From the row's
                                          *   effective_block on, (GW-1)
                                          *   a CHAIN_CONFIG approval is
                                          *   weighed by VOTING POWER
                                          *   (> 2/3 of the governing
                                          *   committee's power, the
                                          *   block-commit unit and
                                          *   integer form) instead of
                                          *   by seat count, and (GW-2)
                                          *   a touched domain whose
                                          *   root a block leaves
                                          *   unchanged writes a
                                          *   DomainUpdate with
                                          *   pre_root == post_root
                                          *   instead of failing the
                                          *   block. No row = the rule
                                          *   is OFF (byte-identical to
                                          *   0.23.1). Value domain
                                          *   EXACTLY
                                          *   DNAC_CFG_HF2_ACTIVE_ON (1)
                                          *   — there is no "off" vote;
                                          *   grace class ERGONOMIC. */
    DNAC_CFG_HF3_ACTIVE            = 8,  /**< HF-3 (design docs/plans/
                                          *   2026-10-01-hf3-comet-
                                          *   block-bounds-design.md
                                          *   rev 3; decision docs/
                                          *   plans/decisions/2026-10-
                                          *   01-hf3-comet-only-block-
                                          *   bounds.md): the one-way
                                          *   switch of the third
                                          *   height-activated hard
                                          *   fork. From the row's
                                          *   effective_block on, a
                                          *   block is bounded by the
                                          *   cometbft consensus
                                          *   params only: the 2 MiB
                                          *   envelope-byte bound is
                                          *   not checked, the global
                                          *   unit budget and every
                                          *   quota-0 domain's unit
                                          *   budget are unbounded, a
                                          *   declared
                                          *   res_max_total_units
                                          *   above INT64_MAX is
                                          *   refused, and
                                          *   ProcessProposal runs the
                                          *   HF-1 gas-price rule on
                                          *   every envelope. No row =
                                          *   every rule as before
                                          *   (byte-identical). Value
                                          *   domain EXACTLY
                                          *   DNAC_CFG_HF3_ACTIVE_ON (1)
                                          *   — there is no "off" vote;
                                          *   grace class ERGONOMIC. */
    DNAC_CFG_RULESET_GEN2          = 9,  /**< HF-4 (design docs/plans/
                                          *   2026-10-02-onchain-names-
                                          *   design.md rev 4 §1.2;
                                          *   decision docs/plans/
                                          *   decisions/2026-10-02-
                                          *   onchain-names.md): the
                                          *   rule-set upgrade vote. Its
                                          *   effective_block H is the
                                          *   first block judged under
                                          *   the compiled generation 2;
                                          *   the engine rewrites the
                                          *   SYSTEM and CORE registry
                                          *   records at the end of
                                          *   block H-1 (phase 6b').
                                          *   Value domain EXACTLY
                                          *   DNAC_CFG_RULESET_GEN2_D2 —
                                          *   the vote names its target.
                                          *   Single use; HF-2 must be
                                          *   active; H-1 must not be an
                                          *   epoch boundary (witness-
                                          *   side stateful rules — the
                                          *   client mirror cannot apply
                                          *   them). Grace class
                                          *   ERGONOMIC (decision item
                                          *   17). */
    DNAC_CFG_NAME_PRICE_3P         = 10, /**< HF-4 (design §2 Price,
                                          *   decision items 6, 10, 16):
                                          *   the NAME_REGISTER price, in
                                          *   raw units, of a 3-character
                                          *   name. No row = the compiled
                                          *   DNAC_NAME_PRICE_3P_DEFAULT.
                                          *   Range [DNAC_CFG_MIN_NAME_
                                          *   PRICE, DNAC_CFG_MAX_NAME_
                                          *   PRICE]; votable only once
                                          *   generation 2 judges the
                                          *   vote; grace ERGONOMIC. */
    DNAC_CFG_NAME_PRICE_4P         = 11, /**< HF-4: 4-character names —
                                          *   the NAME_PRICE_3P contract,
                                          *   default DNAC_NAME_PRICE_4P_
                                          *   DEFAULT. */
    DNAC_CFG_NAME_PRICE_5P         = 12, /**< HF-4: 5-character names —
                                          *   the NAME_PRICE_3P contract,
                                          *   default DNAC_NAME_PRICE_5P_
                                          *   DEFAULT. */
    DNAC_CFG_NAME_PRICE_6P         = 13, /**< HF-4: names of 6 or more
                                          *   characters — the NAME_
                                          *   PRICE_3P contract, default
                                          *   DNAC_NAME_PRICE_6P_DEFAULT
                                          *   (decision item 10: 1
                                          *   NODUS). */
    DNAC_CFG_EVM_ACTIVE            = 14, /**< Nodus EVM (design docs/plans/
                                          *   2026-10-04-nodus-evm-chain-
                                          *   integration-design.md rev
                                          *   3 §9): the EVM activation
                                          *   vote. Its effective_block
                                          *   H is the first block
                                          *   judged under the compiled
                                          *   EVM generation; at the
                                          *   end of block H-1 the
                                          *   engine (phase 6b'')
                                          *   registers the EVM domain
                                          *   ACTIVE and switches SYSTEM
                                          *   / CORE to that generation.
                                          *   Value domain EXACTLY
                                          *   DNAC_CFG_EVM_ACTIVE_D.
                                          *   Single use; HF-2 and HF-3
                                          *   active, a non-zero param-5
                                          *   row active, the registry
                                          *   at the EVM base generation,
                                          *   H-1 not an epoch boundary
                                          *   (witness-side stateful
                                          *   rules). Grace class SAFETY
                                          *   (design §9: a new domain).
                                          *   NEXT FREE id in this tree —
                                          *   renumber at merge if
                                          *   another hard fork took it. */
    DNAC_CFG_EVM_BLOCK_GAS_LIMIT   = 15, /**< Nodus EVM (design §8, §10): the
                                          *   EVM BLOCK GAS LIMIT — the
                                          *   bound on the summed
                                          *   DECLARED gas of a block's
                                          *   EVM legs (bridge ops count
                                          *   NODUS_RT_EVM_BRIDGE_GAS),
                                          *   and the block environment's
                                          *   GASLIMIT. Read at the
                                          *   block's height while the
                                          *   EVM domain is ACTIVE; no
                                          *   row = DNAC_EVM_BLOCK_GAS_
                                          *   LIMIT_DEFAULT. Range
                                          *   [DNAC_CFG_MIN_EVM_BLOCK_
                                          *   GAS, DNAC_CFG_MAX_EVM_
                                          *   BLOCK_GAS]; grace SAFETY.
                                          *   NEXT FREE id in this
                                          *   tree. */
    DNAC_CFG_RULESET_GEN_STORAGE   = 16, /**< RETIRED (HF-6 slice 8c;
                                          *   design docs/plans/2026-10-
                                          *   03-hf5-validator-owner-
                                          *   stake-design.md rev 6 §8
                                          *   "Param 16 EMEKLİ"; decision
                                          *   docs/plans/decisions/2026-
                                          *   10-09-kurultay-16-hf6-
                                          *   storage-summary.md item 1).
                                          *   Was storage reward v1's
                                          *   generation-4 vote (the
                                          *   development trigger on the
                                          *   hf6 branch); generation 4
                                          *   is now voted by param 18
                                          *   RULESET_GEN_ROLES. Refused
                                          *   unconditionally by the
                                          *   witness-side scalar rules
                                          *   and this client-side mirror
                                          *   (verify.c) — the id-1
                                          *   treatment; the id NEVER
                                          *   activates again and is
                                          *   never reassigned. Its vote
                                          *   literal is deleted (never
                                          *   active on any chain). A
                                          *   committed param-16 row is
                                          *   still READ: any one, at any
                                          *   height, refuses every
                                          *   param-18 vote (the param-18
                                          *   stateful rule (a')). */
    DNAC_CFG_DELEGATE_NAME_REQUIRED = 17, /**< HF-8 (design docs/plans/
                                          *   2026-10-07-delegate-name-
                                          *   required-design.md rev 2 §1;
                                          *   Kurultay #11; number:
                                          *   decision 2026-10-05-hf-
                                          *   numbering-evm-hf5.md "Ek
                                          *   2026-10-07"): the one-way
                                          *   switch of THREE rules from
                                          *   the row's effective_block
                                          *   (decision docs/plans/
                                          *   decisions/2026-10-21-hf8-
                                          *   activation.md + its
                                          *   amendment; design rev 3):
                                          *   (1) a DELEGATE needs the
                                          *   delegator's v2_names row —
                                          *   generations 1-3 on the
                                          *   CORE SYSFUND leg (CORE
                                          *   NAMEOWN; exempt: delegator
                                          *   == validator key; funding
                                          *   <= 14 inputs), generation
                                          *   >= 4 on the SYSTEM DELEGATE
                                          *   leg (SYSTEM NAMEOWN2;
                                          *   exempt: delegator == the
                                          *   validator row's owner,
                                          *   decision D3; funding 15) —
                                          *   new delegations AND
                                          *   top-ups; (2) generation
                                          *   >= 4: a STAKE needs the
                                          *   STAKER's (the call's
                                          *   owner_fp, never the node
                                          *   key) name, no exemption;
                                          *   (3) generation >= 2: a
                                          *   NAME_REGISTER may be
                                          *   authorised by a satisfied
                                          *   multisig — owner = the
                                          *   vault address, every input
                                          *   the vault's.
                                          *   UNDELEGATE, existing rows
                                          *   and payouts untouched. No
                                          *   row = OFF (byte-identical:
                                          *   no read, no unit). Value
                                          *   domain EXACTLY
                                          *   DNAC_CFG_DELEGATE_NAME_
                                          *   REQUIRED_ON (1) — no "off"
                                          *   vote, no single-use rule
                                          *   (the HF-2/HF-3 shape);
                                          *   votable only while the
                                          *   judging rule-set generation
                                          *   is >= 2 (names exist) — a
                                          *   witness-side stateful rule
                                          *   the client mirror cannot
                                          *   apply. Grace class
                                          *   ERGONOMIC (our choice, the
                                          *   HF-2/HF-3 class). Id
                                          *   assigned in main merge
                                          *   order (16 = storage). */
    DNAC_CFG_RULESET_GEN_ROLES     = 18, /**< HF-6 (design docs/plans/
                                          *   2026-10-03-hf5-validator-
                                          *   owner-stake-design.md rev 6
                                          *   §8, §8.1; name khan decision
                                          *   2026-10-13; decision docs/
                                          *   plans/decisions/2026-10-09-
                                          *   kurultay-16-hf6-storage-
                                          *   summary.md): the vote for
                                          *   rule-set generation 4 —
                                          *   storage + the validator
                                          *   owner/node roles. Its
                                          *   effective block H is the
                                          *   first block judged under
                                          *   it; the engine switches the
                                          *   SYSTEM and CORE registry
                                          *   records 3 -> 4 and runs the
                                          *   §7 validator migration at
                                          *   the end of block H-1
                                          *   (phase 6b'''). Value domain
                                          *   EXACTLY DNAC_CFG_RULESET_
                                          *   GEN_ROLES_D (D4). Single
                                          *   use; HF-2 active; judged
                                          *   under generation EXACTLY 3
                                          *   (GEN_EVM); neither H-1 nor
                                          *   H an epoch boundary; no
                                          *   param-16 row committed at
                                          *   any height — witness-side
                                          *   stateful rules the client
                                          *   mirror cannot apply. Grace
                                          *   class ERGONOMIC (Kurultay
                                          *   #16 "4 ok"). */
    DNAC_CFG_STAKE_MIN            = 19, /**< HF-6 (design rev 6 §1.5, §8;
                                          *   decision docs/plans/
                                          *   decisions/2026-10-08-
                                          *   kurultay-14-hf6-summary.md
                                          *   K9; 2026-10-03-role-stake-
                                          *   amounts.md): the generation-4
                                          *   validator BOND FLOOR — a
                                          *   generation-4 STAKE whose
                                          *   bond is below the value in
                                          *   force at its block is
                                          *   refused. Read at the item's
                                          *   block height; no row =
                                          *   DNAC_HF6_STAKE_MIN_DEFAULT
                                          *   (2M NODUS). Range
                                          *   [DNAC_HF6_STAKE_MIN_MIN
                                          *   (100 000 NODUS), INT64_MAX
                                          *   raw] — the upper end is
                                          *   the SQLite int64 ceiling of
                                          *   the stored value, bounded by
                                          *   this param's own scalar
                                          *   rule. Grace class ERGONOMIC
                                          *   (Kurultay #16 "4 ok").
                                          *   Votable only while rule-set
                                          *   generation >= 4 judges the
                                          *   vote — a witness-side
                                          *   stateful rule the client
                                          *   mirror cannot apply. */
    DNAC_CFG_POWER_CAP_BPS         = 20, /**< HF-6 (design rev 6 §5 "Oran",
                                          *   §8; Kurultay #14 K5): the
                                          *   water-fill cap ratio, in
                                          *   basis points, applied to a
                                          *   ruleset-2 validator-set
                                          *   snapshot. Read at the
                                          *   snapshot's EPOCH START
                                          *   (nodus_witness_power_cap_
                                          *   bps_for_epoch), so every
                                          *   consumer of one snapshot
                                          *   reads one ratio; no row =
                                          *   DNAC_HF6_POWER_CAP_BPS_
                                          *   DEFAULT (3000). Range
                                          *   [DNA_POWER_CAP_BPS_MIN 500,
                                          *   DNA_POWER_CAP_BPS_MAX 3000]
                                          *   (shared/dnac/power_cap.h,
                                          *   restated here as
                                          *   DNAC_CFG_MIN/MAX_POWER_CAP_
                                          *   BPS). Grace ERGONOMIC.
                                          *   Votable only while
                                          *   generation >= 4 judges the
                                          *   vote (witness-side). */
    DNAC_CFG_STORAGE_BOND          = 21, /**< HF-6 (design rev 6 §11.3, §8;
                                          *   Kurultay #16 khan decision
                                          *   3): the EXACT storage-node
                                          *   registration bond — a
                                          *   STORAGE_REGISTER v2 whose
                                          *   bond is not exactly the
                                          *   value in force at its block
                                          *   is refused. Read at the
                                          *   item's block height; no row
                                          *   = DNAC_HF6_STORAGE_BOND_
                                          *   DEFAULT (1M NODUS). Range
                                          *   [DNAC_HF6_STORAGE_BOND_MIN
                                          *   (100 000 NODUS),
                                          *   DNAC_HF6_STORAGE_BOND_MAX
                                          *   (1 000 000 NODUS)]. Grace
                                          *   ERGONOMIC. Votable only
                                          *   while generation >= 4
                                          *   judges the vote
                                          *   (witness-side). A
                                          *   registration keeps the bond
                                          *   it paid: a later vote never
                                          *   touches an existing row. */
    DNAC_CFG_RULESET_GEN_ROOTS     = 22, /**< HF-7 (design docs/plans/
                                          *   2026-09-11-nodus-ledger-
                                          *   snapshot-design.md §10.2
                                          *   item 1, §10.9, §10.11; the
                                          *   name is ours): the vote for
                                          *   rule-set generation 5 — the
                                          *   ROOTS generation (SYSTEM
                                          *   root v6, segment leaf v2,
                                          *   DomainHead v2, GLOBAL v2
                                          *   with the replay leg, the
                                          *   v2_replay relation, the
                                          *   whole-block expiry rule).
                                          *   Its effective block A is
                                          *   the first block judged
                                          *   under it; the engine
                                          *   switches the SYSTEM and
                                          *   CORE registry records 4 ->
                                          *   5 and seeds every head's
                                          *   last_upd_hash at the end of
                                          *   block A-1 (phase 6b'''').
                                          *   Value domain EXACTLY
                                          *   DNAC_CFG_RULESET_GEN_
                                          *   ROOTS_D (D5). Single use;
                                          *   HF-2 active; judged under
                                          *   generation EXACTLY 4
                                          *   (NODUS_RT_GEN_ROOTS_BASE);
                                          *   neither A-1 nor A an epoch
                                          *   boundary — witness-side
                                          *   stateful rules the client
                                          *   mirror cannot apply. Grace
                                          *   class ERGONOMIC (khan
                                          *   decision B, 2026-10-20,
                                          *   docs/plans/decisions/2026-
                                          *   10-20-kurultay-27-hf7-p1-
                                          *   summary.md: "720 blok
                                          *   (≈ 100 dk)"). */
    DNAC_CFG_MLDSA_ACTIVE          = 23, /**< The ML-DSA-87 verification
                                          *   precompile's activation
                                          *   vote (decision docs/plans/
                                          *   decisions/2026-10-21-
                                          *   mldsa87-evm-precompile.md
                                          *   items 6 and "Activation
                                          *   route and grace": Route B;
                                          *   fork number given at
                                          *   landing). From the row's
                                          *   effective_block H on, the
                                          *   engine turns the EVM
                                          *   engine's mldsa_precompile
                                          *   switch on (exec,
                                          *   prevalidation and the RPC
                                          *   simulation); below H the
                                          *   tag address is an ordinary
                                          *   account. No edge procedure;
                                          *   the EVM rule-set tuple is
                                          *   unchanged. Value domain
                                          *   EXACTLY DNAC_CFG_MLDSA_
                                          *   ACTIVE_D. Single use
                                          *   (future-effective rows
                                          *   included); judged under a
                                          *   generation that has the EVM
                                          *   (>= NODUS_RT_GEN_EVM); H-1
                                          *   not an epoch boundary —
                                          *   witness-side stateful
                                          *   rules. Grace class
                                          *   ERGONOMIC (operator "720
                                          *   blokta geçelim").
                                          *   (Was the NEXT FREE id when
                                          *   it landed.) */
    DNAC_CFG_RULESET_GEN_TRIE      = 24, /**< HF-9 (plan docs/plans/
                                          *   approved/2026-11-04-hf9.md
                                          *   §7.1, §15 AD-12; the name is
                                          *   ours): the vote for rule-set
                                          *   generation 6 — the TRIE
                                          *   generation (the eight legs
                                          *   committed by SHA3-512
                                          *   Patricia tries, compositions
                                          *   "NDS.CORE.v4" / "NDS.SYS.v7"
                                          *   / "NDS.STOR.v3"). Its
                                          *   effective block A is the
                                          *   first block judged under it;
                                          *   the engine builds the eight
                                          *   tries, switches the SYSTEM
                                          *   and CORE registry records
                                          *   5 -> 6 and turns the dirty
                                          *   capture on at the end of
                                          *   block A-1 (phase 6b'''''). Value
                                          *   domain EXACTLY DNAC_CFG_
                                          *   RULESET_GEN_TRIE_D (D6).
                                          *   Single use; HF-2 active;
                                          *   judged under generation
                                          *   EXACTLY 5 (NODUS_RT_GEN_
                                          *   TRIE_BASE); neither A-1 nor
                                          *   A an epoch boundary —
                                          *   witness-side stateful rules
                                          *   the client mirror cannot
                                          *   apply. Grace class SAFETY,
                                          *   17280 blocks (operator
                                          *   "4.24.", decision docs/plans/
                                          *   decisions/2026-11-04-hf9-
                                          *   scope.md: NOT param 22's
                                          *   ERGONOMIC). */
    DNAC_CFG_STORAGE_COPIES        = 25, /**< HF-9 (plan §7.1, §15 AD-12;
                                          *   the name is ours): R, the
                                          *   number of holders per
                                          *   storage segment under the
                                          *   rendezvous assignment.
                                          *   Range [DNAC_CFG_MIN_STORAGE_
                                          *   COPIES (4), DNAC_CFG_MAX_
                                          *   STORAGE_COPIES (16)]; no row
                                          *   = DNAC_STORAGE_COPIES_
                                          *   DEFAULT (4). Votable only
                                          *   while generation >= 6
                                          *   judges the vote
                                          *   (witness-side). Grace: ONE
                                          *   EPOCH exactly (operator
                                          *   2026-11-04: "Oylamalarda bir
                                          *   epoxa bir epok olsun o
                                          *   zaman." and "diğer ayarları
                                          *   değiştirme.", decision
                                          *   docs/plans/decisions/2026-
                                          *   11-04-hf9-scope.md);
                                          *   every other parameter keeps
                                          *   its wait class. The value is
                                          *   read at the storage freeze
                                          *   boundary (HF-9 WP4, plan
                                          *   §8.5). */
    DNAC_CFG_RULESET_GEN_SLASH     = 26, /**< HF-10 (plan docs/plans/
                                          *   approved/2026-12-04-hf10.md
                                          *   §4.1, P-1 approved
                                          *   2026-12-04; the name is
                                          *   ours): the vote for rule-set
                                          *   generation 7 — the SLASH
                                          *   generation (evidence-driven
                                          *   penalty, the validator /
                                          *   delegation / slash-record /
                                          *   committed-evidence /
                                          *   chain-config legs in the
                                          *   keyed tree, Z-32, Z-22,
                                          *   Z-04). Its effective block A
                                          *   is the first block judged
                                          *   under it; the engine builds
                                          *   legs 9-13, switches the
                                          *   SYSTEM and CORE registry
                                          *   records 6 -> 7 and turns the
                                          *   second dirty capture on at
                                          *   the end of block A-1 (phase
                                          *   6b''''''). Value domain
                                          *   EXACTLY DNAC_CFG_RULESET_
                                          *   GEN_SLASH_D (D7). Single
                                          *   use; HF-2 active; judged
                                          *   under generation EXACTLY 6
                                          *   (NODUS_RT_GEN_SLASH_BASE);
                                          *   neither A-1 nor A an epoch
                                          *   boundary — witness-side
                                          *   stateful rules the client
                                          *   mirror cannot apply. Grace
                                          *   class SAFETY, 17280 blocks
                                          *   (P-1 approved as listed:
                                          *   the param-24 class). */
    DNAC_CFG_RULESET_GEN_GOV       = 27, /**< HF-11 (plan docs/plans/
                                          *   approved/2026-12-09-hf11.md
                                          *   §2.4; the name is ours): the
                                          *   vote for rule-set generation
                                          *   8 — the GOV generation (the
                                          *   on-chain stake-weighted
                                          *   governance vote: SYSTEM ops
                                          *   GOV_PROPOSE / GOV_VOTE, the
                                          *   proposal and vote legs L14 /
                                          *   L15 of the keyed tree, the
                                          *   third capture gate, the
                                          *   tally phase and the stop of
                                          *   an old binary at an unknown
                                          *   parameter). Its effective
                                          *   block A is the first block
                                          *   judged under it; the engine
                                          *   builds legs 14-15 (empty),
                                          *   switches the SYSTEM and CORE
                                          *   registry records 7 -> 8 and
                                          *   turns the third dirty
                                          *   capture on at the end of
                                          *   block A-1 (phase 6b'''''''').
                                          *   Value domain EXACTLY
                                          *   DNAC_CFG_RULESET_GEN_GOV_D
                                          *   (D8). Single use; HF-2
                                          *   active; judged under
                                          *   generation EXACTLY 7
                                          *   (NODUS_RT_GEN_GOV_BASE);
                                          *   neither A-1 nor A an epoch
                                          *   boundary — witness-side
                                          *   stateful rules the client
                                          *   mirror cannot apply. Grace
                                          *   class SAFETY, 17280 blocks
                                          *   (the param-26 class). Its
                                          *   own activation goes through
                                          *   the committee-approved
                                          *   CHAIN_CONFIG path: the vote
                                          *   mechanism does not exist
                                          *   before its own height. */
    DNAC_CFG_STORAGE_FAIL_LIMIT    = 28, /**< Storage-offline rule (plan
                                          *   docs/plans/approved/2026-12-25-
                                          *   storage-offline.md §1.5, §5.1;
                                          *   decision docs/plans/decisions/
                                          *   2026-12-25-storage-offline-
                                          *   rule.md): L, the number of
                                          *   failed storage epochs in a row
                                          *   after which a member is
                                          *   skipped for placement. A row
                                          *   with a value in
                                          *   [DNAC_CFG_MIN_STORAGE_FAIL_
                                          *   LIMIT, DNAC_CFG_MAX_STORAGE_
                                          *   FAIL_LIMIT] and an effective
                                          *   block <= X puts the new
                                          *   storage rule in force at X;
                                          *   no row, or a value outside
                                          *   that range, leaves the old
                                          *   rule (limit 3, return 15, no
                                          *   pay in grace). The value is
                                          *   never compiled in. THIS
                                          *   PROGRAM KNOWS id 28 (so it
                                          *   does not stop at a committed
                                          *   row of it), but generation 8
                                          *   still does NOT DEFINE it
                                          *   (dnac_cfg_gen_highest_id
                                          *   stays 27): the first vote
                                          *   goes through GOV_PROPOSE as an
                                          *   undefined id (chain-rule
                                          *   class, single use, wait
                                          *   17280, the value not judged
                                          *   at the proposal). */
    DNAC_CFG_PARAM_MAX_ID          = DNAC_CFG_STORAGE_FAIL_LIMIT
} dnac_chain_config_param_id_t;

/** STORAGE_FAIL_LIMIT (28) range: the value of a row outside
 *  [MIN, MAX] has NO effect (the old rule stays; plan §1.5 "A voted value
 *  outside 3..72 has no effect"). 3 is today's limit (DNA_V2_STORAGE_FAIL_
 *  LIMIT, shared/dnac/ledger_roots_v2.h); 72 = 3 x 24 epochs. */
#define DNAC_CFG_MIN_STORAGE_FAIL_LIMIT  3u
#define DNAC_CFG_MAX_STORAGE_FAIL_LIMIT  72u

/** The chain-config parameters the RUNNING consensus reads — the one list
 *  (0.20.3, decision file 2026-09-23-height-activated-upgrades-before-
 *  testnet.md item 1: "CHAIN_CONFIG, o an çalışan konsensüsün okumadığı
 *  bir parametreyi reddeder ... liste konsensüsle birlikte binary'de
 *  gelir").
 *
 *  The running consensus is the Comet lane (cometbft @709fd12b port).
 *  Its readers of chain_config_history, by grep:
 *    - TARGET_ACTIVE_COUNT (4): nodus_witness_committee.c
 *      committee_target_for_epoch, nodus_witness_vset.c
 *      vset_target_for_epoch;
 *    - GAS_PRICE_RAW_PER_UNIT (5): nodus_witness_v2_apply.c
 *      env_gas_price_check, nodus_witness_handlers.c (the fee quote);
 *    - TOKEN_CREATE_FEE_RAW (6, final pre-testnet wipe W-C):
 *      nodus_witness_v2_apply.c env_token_create_fee (the engine reads
 *      it into nodus_rt_exec_ctx_t.token_create_fee; the CORE
 *      TOKEN_CREATE exec rtn_tc_exec enforces fee >= it),
 *      nodus_witness_handlers.c (the fee quote);
 *    - HF2_ACTIVE (7, HF-2): nodus_witness_v2_apply.c env_hf2_active
 *      (the engine reads it into nodus_rt_exec_ctx_t.hf2_active — the
 *      SYSTEM CHAIN_CONFIG exec's approval rule — and itself for
 *      phase 9's unchanged-root rule);
 *    - HF3_ACTIVE (8, HF-3): nodus_witness_v2_apply.c env_hf3_active,
 *      read once per block-start context by block_ctx_from_doms into
 *      nodus_witness_v2_block_ctx_t.hf3_active (the seam's byte step,
 *      the budget's unbounded flags, the res_max_total_units ceiling
 *      rule and the ProcessProposal fee check);
 *    - RULESET_GEN2 (9, HF-4): nodus_witness_v2_apply.c phase 6b' (the
 *      edge trigger that switches the registry to generation 2 at the
 *      end of block H-1) and env_ruleset_gen2_voted (the engine reads
 *      "any param-9 row" into nodus_rt_exec_ctx_t.ruleset_gen2_voted —
 *      the single-use vote rule);
 *    - NAME_PRICE_3P..6P (10-13, HF-4): the generation-2 CORE
 *      NAME_REGISTER price (the op-8 package). They are on this list so
 *      the scalar rules accept them, but every vote for them is refused
 *      by nodus_chain_config_stateful_rules until generation 2 judges
 *      the vote (design §1.2: "refused unless the judging runtime is
 *      gen >= 2").
 *    - EVM_ACTIVE (14, Nodus EVM): nodus_witness_v2_apply.c phase 6b'' (the
 *      edge trigger that registers the EVM domain and switches SYSTEM /
 *      CORE to the EVM generation at the end of block H-1) and the
 *      engine's "any param-14 row" read (the single-use rule);
 *    - EVM_BLOCK_GAS_LIMIT (15, Nodus EVM): nodus_witness_v2_apply.c
 *      block_ctx_from_doms (the block gas sum of Prepare / Process /
 *      FinalizeBlock and the EVM block environment's GASLIMIT), read only
 *      while the EVM domain is ACTIVE;
 *    - RULESET_GEN_ROLES (18, HF-6): nodus_witness_v2_apply.c phase
 *      6b''' (the edge trigger — the EVM generation -> generation 4 and
 *      the validator migration at the end of block H-1),
 *      nodus_witness_v2_storage.c nodus_witness_storage_boundary_apply
 *      (the storage boundary gate) and env_ruleset_gen_roles_voted
 *      (nodus_rt_exec_ctx_t.ruleset_gen_roles_voted — the single-use
 *      vote rule);
 *    - DELEGATE_NAME_REQUIRED (17, HF-8): nodus_witness_v2_apply.c
 *      env_delegate_name_required (the engine reads it into
 *      nodus_rt_exec_ctx_t.delegate_name_required — the CORE SYSFUND
 *      leg's name gate, nodus_witness_rt_native.c rtn_sysfund_name_gate,
 *      under generations 1-3; under generation 4 the SYSTEM DELEGATE's
 *      own gate, rtn_deleg2_name_gate — HF-6 sub-slice 3e, decision D3);
 *    - STAKE_MIN (19, HF-6): nodus_witness_v2_apply.c env_stake_min (the
 *      engine reads it into nodus_rt_exec_ctx_t.stake_min — the
 *      generation-4 STAKE bond floor, nodus_witness_rt_native.c
 *      rtn_stake_min_at);
 *    - POWER_CAP_BPS (20, HF-6): nodus_witness_vset.c
 *      nodus_witness_power_cap_bps_for_epoch (the ratio of a ruleset-2
 *      snapshot, read at its epoch start), nodus_witness_handlers.c
 *      (dnac_fee_info);
 *    - STORAGE_BOND (21, HF-6): nodus_witness_v2_apply.c env_storage_bond
 *      (into nodus_rt_exec_ctx_t.storage_bond — the exact STORAGE_REGISTER
 *      bond, nodus_witness_rt_native.c rtn_storage_bond_at),
 *      nodus_witness_handlers.c (dnac_fee_info);
 *    - RULESET_GEN_ROOTS (22, HF-7): nodus_witness_v2_apply.c phase
 *      6b'''' (phase_6b_gen5_edge — the edge trigger that switches the
 *      registry generation 4 -> 5 and seeds the heads' last_upd_hash at
 *      the end of block A-1) and the 0x71 approval responder's "any
 *      param-22 row" read (nodus_witness_chain_config.c, the single-use
 *      vote rule);
 *    - MLDSA_ACTIVE (23, the ML-DSA-87 precompile): nodus_witness_v2_apply.c
 *      env_evm_facts (nodus_rt_evm_mldsa_active_at -> ctx.mldsa_active,
 *      the EVM VM switch; "any param-23 row" -> ctx.mldsa_active_voted,
 *      the single use);
 *    - RULESET_GEN_TRIE (24, HF-9): nodus_witness_v2_apply.c phase
 *      6b''''' (phase_6b_gen6_edge — the edge trigger that builds the
 *      eight tries, switches the registry 5 -> 6 and turns the dirty
 *      capture on at the end of block A-1) and env_ruleset_gen_trie_voted
 *      (nodus_rt_exec_ctx_t.ruleset_gen_trie_voted — the single-use vote
 *      rule), the 0x71 approval responder's "any param-24 row" read
 *      (nodus_witness_chain_config.c);
 *    - STORAGE_COPIES (25, HF-9): the storage freeze boundary reads it
 *      (nodus_chain_config_get_u64(25, B, 4)) — that reader arrives with
 *      HF-9 package WP4 (plan §8.5); until then a committed row is
 *      accepted (the scalar and stateful rules below) and read by no
 *      consensus path;
 *    - RULESET_GEN_SLASH (26, HF-10): nodus_witness_v2_apply.c phase
 *      6b'''''' (phase_6b_gen7_edge — the edge trigger that builds legs
 *      9-13, switches the registry 6 -> 7 and turns the second dirty
 *      capture on at the end of block A-1), the FinalizeBlock
 *      evidence-parameter update of block A-1 (nodus_witness_cmt_app.c)
 *      and the block-judging generation readers of the describers
 *      (nodus_chain_config_slash_active_at);
 *    - STORAGE_FAIL_LIMIT (28, storage-offline rule): the storage
 *      boundary (nodus_witness_v2_storage.c nodus_witness_storage_rule_at:
 *      settlement at H, placement at B), the state-sync rebuild
 *      (nodus_witness_ss_storage_rebuild.c) and the light program's
 *      assignment check (nodus_storage_assign.c) read it through
 *      nodus_chain_config_get_u64(28, X) — a row with a value in
 *      [DNAC_CFG_MIN_STORAGE_FAIL_LIMIT, DNAC_CFG_MAX_STORAGE_FAIL_LIMIT]
 *      and effective <= X puts the new rule in force at X. Under
 *      generation 8 the id is NOT defined (dnac_cfg_gen_highest_id), so
 *      its first vote is judged without its value; the range here is
 *      the reader's own and is the scalar rule of the defined-id path.
 *  No other governed id is votable: 1, 3 and 16 are RETIRED (above), 2
 *  (BLOCK_INTERVAL_SEC) is not read on this lane. RETIRED 16
 *  (RULESET_GEN_STORAGE) is off this list, so no new param-16 row can be
 *  committed; the engine still reads "any committed param-16 row"
 *  (env_ruleset_gen_storage_voted) as a refusal condition of the
 *  param-18 vote — a read of history, not of a votable parameter.
 *
 *  Both sides of the rule consume THIS predicate — the witness-side
 *  nodus_chain_config_scalar_rules (the one authority for the 0x71
 *  approval answer and the SYSTEM CHAIN_CONFIG exec in block apply) and
 *  the client-side mirror dnac_tx_verify_chain_config_rules (verify.c) —
 *  so the two lists cannot drift. Only NEW proposals are judged by it;
 *  reading committed chain_config_history rows (nodus_chain_config_get_u64,
 *  the chain_config merkle root) never consults it.
 *
 *  A consensus change that reads another id adds it HERE, with its reader
 *  cited, in the same change that adds the reader. */
static inline bool dnac_cfg_param_read_by_consensus(uint8_t param_id) {
    return param_id == (uint8_t)DNAC_CFG_TARGET_ACTIVE_COUNT ||
           param_id == (uint8_t)DNAC_CFG_GAS_PRICE_RAW_PER_UNIT ||
           param_id == (uint8_t)DNAC_CFG_TOKEN_CREATE_FEE_RAW ||
           param_id == (uint8_t)DNAC_CFG_HF2_ACTIVE ||
           param_id == (uint8_t)DNAC_CFG_HF3_ACTIVE ||
           param_id == (uint8_t)DNAC_CFG_RULESET_GEN2 ||
           param_id == (uint8_t)DNAC_CFG_NAME_PRICE_3P ||
           param_id == (uint8_t)DNAC_CFG_NAME_PRICE_4P ||
           param_id == (uint8_t)DNAC_CFG_NAME_PRICE_5P ||
           param_id == (uint8_t)DNAC_CFG_NAME_PRICE_6P ||
           param_id == (uint8_t)DNAC_CFG_EVM_ACTIVE ||
           param_id == (uint8_t)DNAC_CFG_EVM_BLOCK_GAS_LIMIT ||
           param_id == (uint8_t)DNAC_CFG_DELEGATE_NAME_REQUIRED ||
           param_id == (uint8_t)DNAC_CFG_RULESET_GEN_ROLES ||
           param_id == (uint8_t)DNAC_CFG_STAKE_MIN ||
           param_id == (uint8_t)DNAC_CFG_POWER_CAP_BPS ||
           param_id == (uint8_t)DNAC_CFG_STORAGE_BOND ||
           param_id == (uint8_t)DNAC_CFG_RULESET_GEN_ROOTS ||
           param_id == (uint8_t)DNAC_CFG_MLDSA_ACTIVE ||
           param_id == (uint8_t)DNAC_CFG_RULESET_GEN_TRIE ||
           param_id == (uint8_t)DNAC_CFG_STORAGE_COPIES ||
           param_id == (uint8_t)DNAC_CFG_RULESET_GEN_SLASH ||
           param_id == (uint8_t)DNAC_CFG_RULESET_GEN_GOV ||
           param_id == (uint8_t)DNAC_CFG_STORAGE_FAIL_LIMIT;
}

/** Value range bounds — consensus-critical (client + witness reject out-of-range).
 *
 * R3 W4-C delta 2 (operator "kaldır" 2026-09-18;
 * atlas-dec-5b7568512b95e6d2e671c4eaad2c1879 rev 1): the parameter this
 * bound governed (`DNAC_CFG_MAX_TXS_PER_BLOCK`, id 1) is RETIRED —
 * `nodus_witness_chain_config.c`'s scalar rules and grace lookup both
 * refuse id 1 unconditionally now, and the engine's own count VERDICT
 * (`nodus_witness_v2_apply.c`'s former "global tx-count cap" block) is
 * deleted. `DNAC_CFG_MAX_TXS_HARD_CAP` (the bound this parameter used to
 * be checked against) is DELETED here in delta 3, once its last two
 * consumers — `dnac/src/transaction/verify.c` (the CLIENT-side mirror,
 * `dnac_tx_verify_chain_config_rules`, now refuses id 1 unconditionally
 * instead of range-checking it) and
 * `dnac/tests/test_chain_config_verify.c` — stopped referencing it
 * (grep-verified across the whole tree; Atlas `atlas_code_impact` on the
 * symbol returned zero remaining candidates). It had NO live consumer
 * left on the witness side; `NODUS_W_MAX_BLOCK_TXS` (nodus_types.h) it
 * used to mirror is itself only read by the legacy merkle helpers
 * (`nodus_witness_merkle.c`), not the version-3 path.
 *
 * BLOCK_INTERVAL_SEC's [1, 15] below is the parameter's definition, kept
 * with its number (decision file 2026-09-23-height-activated-upgrades-
 * before-testnet.md item 1: "numara SİLİNMEZ"). Since 0.20.3 no range
 * check consumes it: the running consensus does not read id 2
 * (dnac_cfg_param_read_by_consensus refuses it first). A consensus that
 * reads the block interval puts id 2 back on that list and range-checks
 * against these bounds again. */
#define DNAC_CFG_MIN_BLOCK_INTERVAL_SEC     1ULL
#define DNAC_CFG_MAX_BLOCK_INTERVAL_SEC     15ULL   /* Q6 default — tightened from 60 */
/* tokenomics-v3 P2: DNAC_CFG_MAX_INFLATION_START_BLOCK (the 2^48 bound of
 * RETIRED param id 3) is DELETED, exactly as delta 3 deleted
 * DNAC_CFG_MAX_TXS_HARD_CAP for id 1: verify.c refuses id 3
 * unconditionally, the genesis builder refuses any nonzero
 * inflation_start_block, and its last reference
 * (dnac/tests/test_chain_config_verify.c) now asserts the refusal
 * instead of probing the bound. */

/** TARGET_ACTIVE_COUNT range (S3, param_id 4): [7, 128].
 *
 *  MIN = DNAC_COMMITTEE_SIZE — the OFFICIAL DNA minimum initial-seat policy,
 *  not a universal protocol law. A generic per-manifest minimum arrives with
 *  the Season-6 manifest; until then governance may not shrink the DNA chain
 *  below its bootstrap seat count.
 *  MAX = DNAC_MAX_ACTIVE_VALIDATORS — this release's resource ceiling.
 *
 *  EFFECTIVITY: the value is SAMPLED ONLY at epoch-start heights by the
 *  committee-selection path (wired in a later S3 wave), so it is
 *  epoch-boundary-effective by construction — a mid-epoch effective_block
 *  cannot resize a live committee.
 *  GRACE CLASS: SAFETY-CRITICAL (DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS;
 *  INFLATION_START_BLOCK was in it until tokenomics-v3 P2 retired id 3,
 *  and BLOCK_INTERVAL_SEC is refused since 0.20.3 — not read by the
 *  running consensus). */
#define DNAC_CFG_MIN_TARGET_ACTIVE          ((uint64_t)DNAC_COMMITTEE_SIZE)
#define DNAC_CFG_MAX_TARGET_ACTIVE          ((uint64_t)DNAC_MAX_ACTIVE_VALIDATORS)

/** GAS_PRICE_RAW_PER_UNIT ceiling (HF-1, param_id 5): 1 000 000 raw/unit.
 *
 *  Operator-approved at the HF-1 O4 (docs/plans/decisions/2026-09-25-
 *  gas-price.md, section "HF-1 O4"): a mistaken vote must not be able to
 *  make every transaction permanently unpayable — at this price a simple
 *  1-in/1-out transfer (8 221 declared units) costs <= ~82 NODUS. The
 *  floor is 0 and 0 is LEGAL: it switches the rule off again. */
#define DNAC_CFG_MAX_GAS_PRICE              1000000ULL

/** TOKEN_CREATE_FEE_RAW range (final pre-testnet wipe W-C, param_id 6):
 *  [10^8, 10^15] raw = [1 NODUS, 10 000 000 NODUS].
 *
 *  Decision docs/plans/decisions/2026-09-28-token-create-fee-governance.md
 *  (operator "Gov ile değişsin", start value 1 000 NODUS, ERGONOMIC grace)
 *  and the range PROPOSED in docs/plans/2026-09-28-final-wipe-package-
 *  design.md §1 W-C: the floor is one whole NODUS (a vote cannot make
 *  token creation free — the floor also keeps the fee above the generic
 *  DNAC_MIN_FEE_RAW floor, pinned in nodus_witness_rt_native.c); the
 *  ceiling is the pre-governance compiled NODUS_W_TOKEN_CREATE_FEE
 *  (10 000 000 NODUS), so a mistaken vote can never price creation above
 *  what the chain charged before the parameter existed.
 *  The genesis value (10^11) is the genesis document's
 *  token_create_fee_raw field; the builder refuses a value outside this
 *  range. */
#define DNAC_CFG_MIN_TOKEN_CREATE_FEE       100000000ULL
#define DNAC_CFG_MAX_TOKEN_CREATE_FEE       1000000000000000ULL

/** HF2_ACTIVE value domain (HF-2, param_id 7): EXACTLY 1.
 *
 *  A one-way switch (design docs/plans/2026-09-30-gov-weight-netzero-
 *  design.md "rev 2 kararı"): the committee votes it 1 at a future height
 *  H under the rule of the day, and from H on the new rules hold. 0 and
 *  every other value are refused by the scalar rules on both sides
 *  (nodus_witness_chain_config.c, dnac/src/transaction/verify.c), so no
 *  vote can switch HF-2 off again; a later vote for 1 at a higher height
 *  changes nothing. */
#define DNAC_CFG_HF2_ACTIVE_ON              1ULL

/** HF3_ACTIVE value domain (HF-3, param_id 8): EXACTLY 1.
 *
 *  The same one-way switch as HF2_ACTIVE (design docs/plans/2026-10-01-
 *  hf3-comet-block-bounds-design.md §0): voted 1 at a future height H,
 *  the HF-3 block rules hold from H on. 0 and every other value are
 *  refused by the scalar rules on both sides (nodus_witness_chain_
 *  config.c, dnac/src/transaction/verify.c); a later vote for 1 at a
 *  higher height changes nothing. */
#define DNAC_CFG_HF3_ACTIVE_ON              1ULL

/** DELEGATE_NAME_REQUIRED value domain (HF-8, param_id 17): EXACTLY 1.
 *
 *  The HF-2/HF-3 one-way switch (design docs/plans/2026-10-07-delegate-
 *  name-required-design.md rev 2 §1): voted 1 at a future height H, the
 *  name rule holds from H on. 0 and every other value are refused by the
 *  scalar rules on both sides (nodus_witness_chain_config.c,
 *  dnac/src/transaction/verify.c); a later vote for 1 at a higher height
 *  changes nothing (the earlier row stays in force). */
#define DNAC_CFG_DELEGATE_NAME_REQUIRED_ON  1ULL

/** HF-4 — the switch procedure version (design docs/plans/2026-10-02-
 *  onchain-names-design.md rev 4 §1.2-§1.4). It names the procedure the
 *  engine's phase 6b' runs at the end of block H-1 (which registry fields
 *  are copied, which are replaced from the compiled generation, which
 *  domains are touched). It is hashed into DNAC_CFG_RULESET_GEN2_D2, so
 *  two binaries that carry the same generation-2 tuples but a different
 *  switch cannot share a vote value; any change to the switch bumps it,
 *  and with it D2 and the switch KAT (nodus/tests/test_hf4_switch.c). */
#define DNAC_RULESET_SWITCH_SPEC_VERSION    1u

/** RULESET_GEN2 value domain (HF-4, param_id 9): EXACTLY this literal.
 *
 *  D2 = the first 8 bytes, big-endian, of
 *    SHA3-512( TAG16("NDS.RSGEN.v1") ‖ u32 BE 2
 *              ‖ generation-2 SYSTEM ruleset_hash[64]
 *              ‖ generation-2 CORE ruleset_hash[64]
 *              ‖ u32 BE DNAC_RULESET_SWITCH_SPEC_VERSION )
 *  with the top bit cleared (so D2 <= INT64_MAX — chain_config_history
 *  stores new_value as SQLite int64). Tag approved: decision 2026-10-02-
 *  onchain-names.md item 18. The vote names its TARGET: a binary whose
 *  generation 2 differs refuses the vote at the vote block (recoverable,
 *  decision 2026-09-26-hard-fork-lagging-node.md).
 *
 *  The value is a literal from the INDEPENDENT oracle
 *  (shared/dnac/tests/hf4_oracle.py, G4) — never
 *  the C encoder's own output. nodus_witness_runtime_selfcheck re-derives
 *  it through dna_ruleset_gen_digest (shared/dnac/domain_wire.c) on every
 *  start; nothing in the vote path hashes. The same literal is the client
 *  mirror's (dnac/src/transaction/verify.c). */
#define DNAC_CFG_RULESET_GEN2_D2            0x44dfbe7ad3c75adfULL /* G4 of shared/dnac/tests/hf4_oracle.py (4962894749133920991) */

/* The param-16 (RULESET_GEN_STORAGE) development vote literal that stood
 * here is DELETED with the param (HF-6 slice 8c; design rev 6 §8: never
 * active on any chain, "tarih olarak tutulmaz"). Generation 4 is voted
 * with DNAC_CFG_RULESET_GEN_ROLES_D (D4, below). */

/** HF-6 — the Foundation owner address (design docs/plans/2026-10-03-
 *  hf5-validator-owner-stake-design.md rev 6 §7.1; decision
 *  docs/plans/decisions/2026-10-08-kurultay-14-hf6-summary.md K8, verified
 *  there as the dna_msig_address of the 2-of-3 descriptor nocdem / bios /
 *  one): 64 RAW bytes, hex
 *    8eff7f418ab7a4432118ff99e21f2c3d1baf186200c148a3bba7d274499386ac
 *    970e267a9c9b3bbc05bfff1c62a72d63f72a555db780feeaaad4fb49ba9f7b89
 *  The generation-4 migration (nodus_witness_v2_migrate.c) makes it the
 *  owner_fp of exactly the validator rows with active_since_block <= 1
 *  (decision docs/plans/decisions/2026-10-09-kurultay-16-hf6-storage-
 *  summary.md D2 (a)); every other row's owner is SHA3-512(its old
 *  pubkey). It is bound into the generation-4 vote value D4 (design §8.1,
 *  slice 8), so two binaries with different owners cannot carry one D4.
 *
 *  A brace initializer, so consumers declare `static const uint8_t
 *  x[] = DNAC_HF6_FOUNDATION_OWNER;` and _Static_assert sizeof(x) == 64
 *  (a short list would otherwise be zero-padded silently).
 *
 *  TEST-BUILD OVERRIDE ONLY (the DNAC_EPOCH_LENGTH pattern above): the
 *  harness's genesis validators also have active_since_block <= 1, so a
 *  harness that must sign owner operations for them compiles its own
 *  address in, e.g.
 *    cmake -DCMAKE_C_FLAGS='-DDNAC_HF6_FOUNDATION_OWNER="{0x01,0x02,...}"'
 *  (exactly 64 bytes). Production builds never define it. Since slice 8b
 *  such a build must ALSO define DNAC_CFG_RULESET_GEN_ROLES_D (below) to
 *  that owner's D4, and since HF-7 P1d DNAC_CFG_RULESET_GEN_ROOTS_D to
 *  that owner's D5 (D5 binds the same owner), or it refuses to start (the
 *  runtime selfcheck); nodus/tests/integration/stagef/stagef_hf6_owner.sh
 *  prints all three flags.
 *  DNAC_HF6_FOUNDATION_OWNER_IS_DEFAULT is defined only when the compiled
 *  value is this K8 address (tests pin the bytes only then). */
#ifndef DNAC_HF6_FOUNDATION_OWNER
#define DNAC_HF6_FOUNDATION_OWNER_IS_DEFAULT 1
#define DNAC_HF6_FOUNDATION_OWNER {                         \
    0x8e, 0xff, 0x7f, 0x41, 0x8a, 0xb7, 0xa4, 0x43,         \
    0x21, 0x18, 0xff, 0x99, 0xe2, 0x1f, 0x2c, 0x3d,         \
    0x1b, 0xaf, 0x18, 0x62, 0x00, 0xc1, 0x48, 0xa3,         \
    0xbb, 0xa7, 0xd2, 0x74, 0x49, 0x93, 0x86, 0xac,         \
    0x97, 0x0e, 0x26, 0x7a, 0x9c, 0x9b, 0x3b, 0xbc,         \
    0x05, 0xbf, 0xff, 0x1c, 0x62, 0xa7, 0x2d, 0x63,         \
    0xf7, 0x2a, 0x55, 0x5d, 0xb7, 0x80, 0xfe, 0xea,         \
    0xaa, 0xd4, 0xfb, 0x49, 0xba, 0x9f, 0x7b, 0x89 }
#endif

/** HF-6 — the STAKE_MIN default, 2M NODUS in raw units (design rev 6
 *  §1.5, §7.2; decision 2026-10-03-role-stake-amounts.md item 5): the
 *  bond every bonded (ACTIVE / ELIGIBLE) row is reduced to by the
 *  generation-4 migration, the rest of its 10M (DNAC_SELF_STAKE_AMOUNT,
 *  unchanged) becoming a self-delegation. It is the no-row value of
 *  chain_config param 19 (DNAC_CFG_STAKE_MIN — the generation-4 STAKE
 *  bond floor the engine reads at each item's height, nodus_witness_
 *  v2_apply.c env_stake_min) and is bound into D4 (§8.1 consts[0]) in
 *  slice 8b. The migration keeps this compiled value (it runs once, at
 *  the generation-4 edge, before any param-19 vote can be judged). */
#define DNAC_HF6_STAKE_MIN_DEFAULT   (2000000ULL * 100000000ULL)    /* 2M × 10^8 raw */

/** HF-6 — the lower end of param 19's vote range, 100 000 NODUS in raw
 *  units (decision docs/plans/decisions/2026-10-08-kurultay-14-hf6-
 *  summary.md K9, operator "yok 100k olsun"; 2026-10-03-role-stake-
 *  amounts.md "alt sınır 100k NODUS, üst sınır yok"). The upper end is
 *  INT64_MAX raw (the SQLite int64 ceiling of a stored value — design
 *  rev 6 §1.5). Bound into D4 (§8.1 consts[1]) in slice 8b. */
#define DNAC_HF6_STAKE_MIN_MIN       (100000ULL * 100000000ULL)     /* 100k × 10^8 raw */

/** HF-6 — STORAGE_BOND, the storage-node registration bond (design rev 6
 *  §11.3; Kurultay #16 khan decision 3, decision docs/plans/decisions/
 *  2026-10-09-kurultay-16-hf6-storage-summary.md: "her storage düğümü TAM
 *  olarak parametre değeri kadar bond yatırır", vote range [100,000 NODUS,
 *  1,000,000 NODUS], default 1M — the top of the range; role ladder
 *  2026-10-03-role-stake-amounts.md "storage 1M"). A STORAGE_REGISTER v2
 *  whose bond is not EXACTLY the value in force is refused, and so is a
 *  bond of 0 or above INT64_MAX (rtn_storage_register_exec, nodus/src/
 *  witness/nodus_witness_rt_native.c — all three VERDICTs, G13). The value
 *  in force is chain_config param 21 (DNAC_CFG_STORAGE_BOND) at the item's
 *  height, read by the engine (nodus_witness_v2_apply.c env_storage_bond)
 *  into the exec ctx (rtn_storage_bond_at); DEFAULT is its no-row value
 *  and [MIN, MAX] its scalar rule — the SAME pair the reader range-checks
 *  a stored value against. Slice 8b binds all three numbers into D4
 *  (design §8.1 consts[5..7]). Replaces the storage-reward-v1
 *  DNAC_STORAGE_STAKE_MIN (the same 10^14 raw, exact, not votable). */
#define DNAC_HF6_STORAGE_BOND_DEFAULT (1000000ULL * 100000000ULL)   /* 1M × 10^8 raw */
#define DNAC_HF6_STORAGE_BOND_MIN     (100000ULL * 100000000ULL)    /* 100k × 10^8 raw */
#define DNAC_HF6_STORAGE_BOND_MAX     (1000000ULL * 100000000ULL)   /* 1M × 10^8 raw */

/** HF-6 — the POWER_CAP_BPS default, 3000 bps = 30 % (design rev 6 §5
 *  "Oran", §8 param 20; Kurultay #14 K5: legal range [500, 3000]). The
 *  ratio the water-fill cap (shared/dnac/power_cap.h) applies to a
 *  ruleset-2 validator-set snapshot. The ONE read
 *  (nodus_witness_power_cap_bps_for_epoch, nodus_witness_vset.c) is
 *  chain_config param 20 (DNAC_CFG_POWER_CAP_BPS) at the snapshot's epoch
 *  start, with this value as its no-row answer; slice 8b binds it into D4
 *  (§8.1 consts[2]). */
#define DNAC_HF6_POWER_CAP_BPS_DEFAULT   3000u

/** HF-6 — param 20's vote range, both inclusive (Kurultay #14 K5,
 *  operator "%5 - %30"): a restatement of shared/dnac/power_cap.h's
 *  DNA_POWER_CAP_BPS_MIN / _MAX for the client mirror (verify.c), which
 *  does not include that header. Pinned equal to them by _Static_asserts
 *  where both headers are visible (nodus_witness_vset.c,
 *  nodus_witness_chain_config.c), so the scalar rule, the reader's range
 *  check and the water-fill's own refusal are one pair. */
#define DNAC_CFG_MIN_POWER_CAP_BPS       500u
#define DNAC_CFG_MAX_POWER_CAP_BPS       3000u

/** HF-6 — the generation-4 switch procedure version (design docs/plans/
 *  2026-10-03-hf5-validator-owner-stake-design.md rev 6 §8.1 "spec_version
 *  u32 BE = 1 (3→4 faz kodu: kayıt anahtarı + §7 göçü; değişirse artar)";
 *  the DNAC_EVM_ACTIVATION_SPEC_VERSION precedent). It names the phase
 *  code the engine runs at the end of block H-1 of the generation-4 vote
 *  (nodus_witness_v2_apply.c phase_6b_gen4_edge: the registry switch 3 → 4
 *  and the §7 validator-row migration). It is hashed into
 *  DNAC_CFG_RULESET_GEN_ROLES_D, so two binaries that run a different
 *  3 → 4 procedure cannot share a vote value; any change to that phase
 *  bumps it, and with it D4. The global DNAC_RULESET_SWITCH_SPEC_VERSION
 *  (D2's) does NOT change. */
#define DNAC_HF6_SWITCH_SPEC_VERSION     1u

/** RULESET_GEN_ROLES value domain (HF-6, the generation-4 vote, param_id
 *  18; name khan decision 2026-10-13): EXACTLY this literal, D4 =
 *  the first 8 bytes, big-endian, top bit cleared, of
 *    SHA3-512( TAG16("NDS.ROLEGEN.v1")
 *              ‖ u32 BE NODUS_RT_GEN_STORAGE (4)
 *              ‖ u32 BE NODUS_RT_GEN_STORAGE_BASE (3, GEN_EVM)
 *              ‖ generation-4 SYSTEM ruleset_hash[64]
 *              ‖ generation-4 CORE ruleset_hash[64]
 *              ‖ u32 BE DNAC_HF6_SWITCH_SPEC_VERSION (1)
 *              ‖ DNAC_HF6_FOUNDATION_OWNER[64]
 *              ‖ u32 BE 9
 *              ‖ 9 × u64 BE: DNAC_HF6_STAKE_MIN_DEFAULT,
 *                DNAC_HF6_STAKE_MIN_MIN, DNAC_HF6_POWER_CAP_BPS_DEFAULT,
 *                DNA_POWER_CAP_BPS_MIN, DNA_POWER_CAP_BPS_MAX,
 *                DNAC_HF6_STORAGE_BOND_DEFAULT, DNAC_HF6_STORAGE_BOND_MIN,
 *                DNAC_HF6_STORAGE_BOND_MAX, DNA_VALBIND_MAX_EXPIRY_BLOCKS )
 *  — a 296-byte preimage (design §8.1, crypto gate APPROVED by the
 *  operator 2026-10-09; decision docs/plans/decisions/2026-10-09-kurultay-
 *  16-hf6-storage-summary.md). The top bit is cleared so D4 <= INT64_MAX
 *  (chain_config_history stores new_value as SQLite int64). Two binaries
 *  that differ in a generation-4 pin, the 3 → 4 procedure, the Foundation
 *  owner or one of the nine constants cannot carry one D4.
 *
 *  The value is a literal from the INDEPENDENT oracle
 *  shared/dnac/tests/hf6_vote_oracle.py (owner K8; S2/S3 from
 *  storage_oracle.py) — never this build's encoder.
 *  nodus_witness_runtime_selfcheck re-derives it through
 *  dna_rolegen_vote_digest (shared/dnac/domain_wire.c) from the COMPILED
 *  pins, owner and constants on every start of an EVM-enabled build;
 *  nothing in the vote path hashes. Its three comparers (HF-6 slice 8c):
 *  the witness scalar rule (nodus_witness_chain_config.c), the client
 *  mirror (dnac/src/transaction/verify.c) and the generation-4 edge
 *  (nodus_witness_v2_apply.c phase_6b_gen4_edge).
 *
 *  TEST-BUILD OVERRIDE ONLY, and only TOGETHER with
 *  DNAC_HF6_FOUNDATION_OWNER: D4 binds the compiled owner, so a build that
 *  overrides the owner must pass the D4 of that owner too, e.g.
 *    -DDNAC_CFG_RULESET_GEN_ROLES_D=0x…ULL
 *  printed by nodus/tests/integration/stagef/stagef_hf6_owner.sh from
 *  hf6_vote_oracle.py --owner <fp>. A build that overrides one and not the
 *  other refuses to start (the selfcheck row). Production builds never
 *  define it.
 *
 *  HF-6 D2 (khan decision docs/plans/decisions/2026-10-13-kurultay-18-
 *  summary.md items 1 and 3): the generation-4 pins moved (SYSTEM v10
 *  rules {1..9}, CORE v8), so D4 moved with them; the preimage layout
 *  above is unchanged. The previous value 0x4dc61072d5982acd (SYSTEM v9
 *  {1..10} / CORE v7) never activated and is dead.
 *
 *  Payer binding (design docs/plans/2026-10-03-hf5-validator-owner-stake-
 *  design.md §2 "ÖDEYİCİ BAĞLAMA — han kararı 2026-10-13"): the
 *  generation-4 CORE moved to v9 (a kind-3 SYSFUND leg must carry the
 *  vault the SYSTEM leg's signed owner field names), so its pin and D4
 *  moved again; SYSTEM v10 and the preimage layout are unchanged. The D2
 *  value 0x5922111a3501f58b (CORE v8) never activated and is dead. */
#ifndef DNAC_CFG_RULESET_GEN_ROLES_D
#define DNAC_CFG_RULESET_GEN_ROLES_D     0x642af9b4bf735409ULL /* D4 of shared/dnac/tests/hf6_vote_oracle.py, owner K8 (7217855907516077065) */
#endif

/** HF-7 — the generation-5 switch procedure version (design docs/plans/
 *  2026-09-11-nodus-ledger-snapshot-design.md §10.2 item 1: the vote's
 *  spec_version field; value 1 = shared/dnac/tests/hf7_vote_oracle.py
 *  HF7_SWITCH_SPEC_VERSION). It names the phase code the engine runs at
 *  the end of block A-1 of the generation-5 vote (nodus_witness_v2_apply.c
 *  phase_6b_gen5_edge: the registry switch 4 -> 5, then the one-time seed
 *  of every head's last_upd_hash). It is hashed into
 *  DNAC_CFG_RULESET_GEN_ROOTS_D, so two binaries that run a different
 *  4 -> 5 procedure cannot share a vote value; any change to that phase
 *  bumps it, and with it D5. DNAC_RULESET_SWITCH_SPEC_VERSION (D2's) and
 *  DNAC_HF6_SWITCH_SPEC_VERSION (D4's) do NOT change. */
#define DNAC_HF7_SWITCH_SPEC_VERSION     1u

/** RULESET_GEN_ROOTS value domain (HF-7, the generation-5 vote, param_id
 *  22): EXACTLY this literal, D5 = the first 8 bytes, big-endian, top bit
 *  cleared, of the ROLEGEN constructor (shared/dnac/domain_wire.h
 *  dna_rolegen_vote_digest — the HF-6 constructor reused, no new hash
 *  construction; design §10.2 item 1):
 *    SHA3-512( TAG16("NDS.ROLEGEN.v1")
 *              ‖ u32 BE NODUS_RT_GEN_ROOTS (5)
 *              ‖ u32 BE NODUS_RT_GEN_ROOTS_BASE (4, GEN_STORAGE)
 *              ‖ generation-5 SYSTEM ruleset_hash[64] (v11)
 *              ‖ generation-5 CORE ruleset_hash[64] (v10)
 *              ‖ u32 BE DNAC_HF7_SWITCH_SPEC_VERSION (1)
 *              ‖ DNAC_HF6_FOUNDATION_OWNER[64]
 *              ‖ u32 BE 1
 *              ‖ 1 × u64 BE: NODUS_V2_EXPIRY_WINDOW_BLOCKS (720) )
 *  — a 232-byte preimage. The constants bind the expiry window ONLY: the
 *  node-local mempool window (100) is NOT in the vote (khan decision C,
 *  docs/plans/decisions/2026-10-20-kurultay-27-hf7-p1-summary.md). Two
 *  binaries that differ in a generation-5 pin, the 4 -> 5 procedure, the
 *  Foundation owner or the window cannot carry one D5.
 *
 *  The value is the literal of the INDEPENDENT oracle
 *  shared/dnac/tests/hf7_vote_oracle.py (hf7_vote_oracle_out.txt, owner
 *  K8: "D5 = 0x6f4c60640dd57094ULL", decimal 8019891019285098644) — never
 *  this build's encoder. nodus_witness_runtime_selfcheck re-derives it
 *  through dna_rolegen_vote_digest from the COMPILED generation-5 pins,
 *  owner and window on every start of an EVM-enabled build; nothing in the
 *  vote path hashes. Its three comparers: the witness scalar rule
 *  (nodus_witness_chain_config.c), the client mirror (dnac/src/
 *  transaction/verify.c) and the generation-5 edge (nodus_witness_v2_
 *  apply.c phase_6b_gen5_edge).
 *
 *  TEST-BUILD OVERRIDE ONLY, and only TOGETHER with
 *  DNAC_HF6_FOUNDATION_OWNER (and DNAC_CFG_RULESET_GEN_ROLES_D): D5 binds
 *  the compiled owner, so a build that overrides the owner must pass that
 *  owner's D5 too, e.g. -DDNAC_CFG_RULESET_GEN_ROOTS_D=0x…ULL, printed by
 *  nodus/tests/integration/stagef/stagef_hf6_owner.sh from
 *  hf7_vote_oracle.py --owner <fp>. A build that overrides one and not the
 *  other refuses to start (the selfcheck row). Production builds never
 *  define it. */
#ifndef DNAC_CFG_RULESET_GEN_ROOTS_D
#define DNAC_CFG_RULESET_GEN_ROOTS_D     0x6f4c60640dd57094ULL /* D5 of shared/dnac/tests/hf7_vote_oracle.py, owner K8 (8019891019285098644) */
#endif

/** HF-9 — the generation-6 switch procedure version (plan docs/plans/
 *  approved/2026-11-04-hf9.md §7.1; value 1 = the spec_version argument
 *  of rolegen_preimage(6, 5, ..., 1, ...) in shared/dnac/tests/
 *  hf9_vote_oracle.py). It names the phase code
 *  the engine runs at the end of block A-1 of the generation-6 vote
 *  (nodus_witness_v2_apply.c phase_6b_gen6_edge: the one-time build of
 *  the eight tries, the registry switch 5 -> 6, the capture switch). It is
 *  hashed into DNAC_CFG_RULESET_GEN_TRIE_D, so two binaries that run a
 *  different 5 -> 6 procedure cannot share a vote value; any change to
 *  that phase bumps it, and with it D6. DNAC_RULESET_SWITCH_SPEC_VERSION,
 *  DNAC_HF6_SWITCH_SPEC_VERSION and DNAC_HF7_SWITCH_SPEC_VERSION do NOT
 *  change. */
#define DNAC_HF9_SWITCH_SPEC_VERSION     1u

/** HF-9 vote constants (plan §7.1 HF9_VOTE_CONSTS, in this order inside
 *  D6): the storage member cap, the copies-per-segment default, minimum
 *  and maximum (param 25's range is [MIN, MAX]; no row = DEFAULT). They
 *  are RESTATEMENTS of values later packages consume (HF-9 WP4); D6 binds
 *  them now so a binary with another cap or range cannot share the vote. */
#define DNAC_HF9_MEMBER_CAP              1024u
#define DNAC_STORAGE_COPIES_DEFAULT      4u
#define DNAC_CFG_MIN_STORAGE_COPIES      4u
#define DNAC_CFG_MAX_STORAGE_COPIES      16u

/** RULESET_GEN_TRIE value domain (HF-9, the generation-6 vote, param_id
 *  24): EXACTLY this literal, D6 = the first 8 bytes, big-endian, top bit
 *  cleared, of the ROLEGEN constructor (shared/dnac/domain_wire.h
 *  dna_rolegen_vote_digest — the HF-6 / HF-7 constructor reused, no new
 *  hash construction; layout approved by the operator, plan §1 D24, "3,
 *  evet.", docs/plans/decisions/2026-11-04-hf9-scope.md):
 *    SHA3-512( TAG16("NDS.ROLEGEN.v1")
 *              ‖ u32 BE NODUS_RT_GEN_TRIE (6)
 *              ‖ u32 BE NODUS_RT_GEN_TRIE_BASE (5, GEN_ROOTS)
 *              ‖ generation-6 SYSTEM ruleset_hash[64] (v12)
 *              ‖ generation-6 CORE ruleset_hash[64] (v11)
 *              ‖ u32 BE DNAC_HF9_SWITCH_SPEC_VERSION (1)
 *              ‖ DNAC_HF6_FOUNDATION_OWNER[64]
 *              ‖ u32 BE 4
 *              ‖ 4 × u64 BE: DNAC_HF9_MEMBER_CAP (1024),
 *                DNAC_STORAGE_COPIES_DEFAULT (4),
 *                DNAC_CFG_MIN_STORAGE_COPIES (4),
 *                DNAC_CFG_MAX_STORAGE_COPIES (16) )
 *  — a 256-byte preimage. D6 is a fixed activation identifier and drift
 *  check, not a security commitment to arbitrary code or specifications
 *  (plan AD-7, Kurultay 55 A8 / F-15). The value is the literal of the
 *  INDEPENDENT oracle shared/dnac/tests/hf9_vote_oracle.py (author != the
 *  C author; it re-derives D4 and D5 as controls before printing D6;
 *  "D6 = 0x1f12a7f0b824ae45ULL", decimal 2239036617079959109) — never this
 *  build's encoder. nodus_witness_runtime_selfcheck re-derives it through
 *  dna_rolegen_vote_digest from the COMPILED generation-6 pins, owner and
 *  constants on every start of an EVM-enabled build; nothing in the vote
 *  path hashes. Its three comparers: the witness scalar rule
 *  (nodus_witness_chain_config.c), the client mirror (dnac/src/
 *  transaction/verify.c) and the generation-6 edge (nodus_witness_v2_
 *  apply.c phase_6b_gen6_edge).
 *
 *  TEST-BUILD OVERRIDE ONLY, and only TOGETHER with
 *  DNAC_HF6_FOUNDATION_OWNER (and the D4 / D5 literals): D6 binds the
 *  compiled owner, so a build that overrides the owner must pass that
 *  owner's D6 too (hf9_vote_oracle.py prints the compiled owner's only).
 *  A build that overrides one and not the other refuses to start (the
 *  selfcheck row). Production builds never define it. */
#ifndef DNAC_CFG_RULESET_GEN_TRIE_D
#define DNAC_CFG_RULESET_GEN_TRIE_D      0x1f12a7f0b824ae45ULL /* D6 of shared/dnac/tests/hf9_vote_oracle.py, owner K8 (2239036617079959109) */
#endif

/** HF-10 — the generation-7 switch procedure version (plan docs/plans/
 *  approved/2026-12-04-hf10.md §4.1; value 1 = the spec_version argument
 *  of dna_rolegen_vote_digest(7, 6, ..., 1, ...)). It names the phase code
 *  the engine runs at the end of block A-1 of the generation-7 vote
 *  (nodus_witness_v2_apply.c phase_6b_gen7_edge: the registry switch 6 ->
 *  7, the one-time build of legs 9-13, the second capture gate, the
 *  FinalizeBlock evidence-parameter update). It is hashed into
 *  DNAC_CFG_RULESET_GEN_SLASH_D; any change to that phase bumps it, and
 *  with it D7. The earlier switch spec versions do NOT change. */
#define DNAC_HF10_SWITCH_SPEC_VERSION    1u

/** HF-10 vote constants (plan §4.1 HF10_VOTE_CONSTS, §6.4, §6.5, P-9, P-12,
 *  in this order inside D7): the base cut numerator and denominator, the
 *  correlation multiplier, the correlation window W in epochs, the
 *  evidence max age N in blocks and its duration D in nanoseconds. ONE
 *  source: nodus_witness_v2_slash.h (the penalty arithmetic) and the host's
 *  evidence parameters (nodus_witness_cmt_host.c) read these names, so the
 *  vote binds exactly what the engine computes. N = 83 E - 1 follows the
 *  COMPILED epoch length (59 759 at E = 720): a build with another
 *  DNAC_EPOCH_LENGTH has another N and therefore another D7 (below). */
#define DNAC_HF10_BASE_CUT_NUM           1u
#define DNAC_HF10_BASE_CUT_DEN           100u
#define DNAC_HF10_CORR_MULT              3u
#define DNAC_HF10_WINDOW_EPOCHS          84u
#define DNAC_HF10_MAX_AGE_BLOCKS_OF(E)   (83 * (int64_t)(E) - 1)
#define DNAC_HF10_MAX_AGE_BLOCKS         DNAC_HF10_MAX_AGE_BLOCKS_OF(DNAC_EPOCH_LENGTH)
#define DNAC_HF10_MAX_AGE_DURATION_NS    1

/** RULESET_GEN_SLASH value domain (HF-10, the generation-7 vote, param_id
 *  26): EXACTLY this literal, D7 = the first 8 bytes, big-endian, top bit
 *  cleared, of the ROLEGEN constructor (shared/dnac/domain_wire.h
 *  dna_rolegen_vote_digest — the HF-6 / HF-7 / HF-9 constructor reused, no
 *  new hash construction; layout approved by the operator, plan §14 P-1,
 *  docs/plans/decisions/2026-12-04-hf10-blueteam-answers.md item 6):
 *    SHA3-512( TAG16("NDS.ROLEGEN.v1")
 *              ‖ u32 BE NODUS_RT_GEN_SLASH (7)
 *              ‖ u32 BE NODUS_RT_GEN_SLASH_BASE (6, GEN_TRIE)
 *              ‖ generation-7 SYSTEM ruleset_hash[64] (v13)
 *              ‖ generation-7 CORE ruleset_hash[64] (v12)
 *              ‖ u32 BE DNAC_HF10_SWITCH_SPEC_VERSION (1)
 *              ‖ DNAC_HF6_FOUNDATION_OWNER[64]
 *              ‖ u32 BE 6
 *              ‖ 6 × u64 BE: DNAC_HF10_BASE_CUT_NUM (1),
 *                DNAC_HF10_BASE_CUT_DEN (100), DNAC_HF10_CORR_MULT (3),
 *                DNAC_HF10_WINDOW_EPOCHS (84), DNAC_HF10_MAX_AGE_BLOCKS
 *                (83 E - 1), DNAC_HF10_MAX_AGE_DURATION_NS (1) )
 *  — a 272-byte preimage. D7 is a fixed activation identifier and drift
 *  check, not a security commitment (the D6 statement).
 *
 *  The literal depends on the compiled epoch length E because N = 83 E - 1
 *  is one of the six bound constants. The three literals below are for the
 *  builds that exist — production E = 720, the harness short-epoch E = 15
 *  and E = 30 (nodus/tests, stagef) — and a build with any other E has D7
 *  0 here, which the runtime selfcheck refuses at start unless it defines
 *  DNAC_CFG_RULESET_GEN_SLASH_D itself (the owner-override rule of D4 /
 *  D5 / D6). The values are computed with shared/dnac/tests/
 *  hf9_vote_oracle.py's own layout helpers over the six constants above;
 *  the independent HF-10 oracle (shared/dnac/tests/hf10_vote_oracle.py,
 *  written by another author after this change) cross-checks them.
 *  nodus_witness_runtime_selfcheck re-derives D7 through
 *  dna_rolegen_vote_digest from the COMPILED generation-7 pins, owner and
 *  constants on every start of an EVM-enabled build. Its comparers: the
 *  witness scalar rule (nodus_witness_chain_config.c) and the generation-7
 *  edge (nodus_witness_v2_apply.c phase_6b_gen7_edge); the client mirror
 *  dnac/src/transaction/verify.c must compare the same literal.
 *
 *  TEST-BUILD OVERRIDE ONLY, and only TOGETHER with
 *  DNAC_HF6_FOUNDATION_OWNER (D7 binds the same owner): a build that
 *  overrides one and not the other refuses to start (the selfcheck row). */
#ifndef DNAC_CFG_RULESET_GEN_SLASH_D
#if DNAC_EPOCH_LENGTH == 720
#define DNAC_CFG_RULESET_GEN_SLASH_D     0x71dfb510f0efea1eULL /* D7, owner K8, E = 720 (8205476130458692126) */
#elif DNAC_EPOCH_LENGTH == 15
#define DNAC_CFG_RULESET_GEN_SLASH_D     0x103c03900c6d770bULL /* D7, owner K8, E = 15 (1169813920428160779) */
#elif DNAC_EPOCH_LENGTH == 30
#define DNAC_CFG_RULESET_GEN_SLASH_D     0x625ef29093bf70d9ULL /* D7, owner K8, E = 30 (7088369566295748825) */
#else
#define DNAC_CFG_RULESET_GEN_SLASH_D     0ULL /* no literal for this E: the selfcheck refuses to start */
#endif
#endif

/** HF-11 — the generation-8 switch procedure version (plan docs/plans/
 *  approved/2026-12-09-hf11.md §2.4; the spec_version argument of
 *  dna_rolegen_vote_digest(8, 7, ..., spec, ...)). It names what changes
 *  at the generation-8 activation height A: the phase code the engine runs
 *  at the end of block A-1 (nodus_witness_v2_apply.c phase_6b_gen8_edge:
 *  the registry switch 7 -> 8, the one-time build of the empty legs 14-15
 *  and the third capture gate) and, from version 2, the block-time median
 *  rule of blocks at heights >= A (cometbft@v0.38.27 MedianTime, CometBFT
 *  GHSA-xhmq-g59g-c4cv; decision docs/plans/decisions/2026-12-10-cometbft-
 *  v0.38.27-median-hf11.md; nodus_witness_cmt_node.c node_median_rule).
 *  It is hashed into DNAC_CFG_RULESET_GEN_GOV_D; any change to what A
 *  switches bumps it, and with it D8, so a build without the change and a
 *  build with it print different D8 lines before the vote. 1 -> 2 on
 *  2026-12-10 for the median rule. The earlier switch spec versions do NOT
 *  change. */
#define DNAC_HF11_SWITCH_SPEC_VERSION    2u

/** HF-11 governance constants — the operator's answers of 2026-12-08
 *  (docs/plans/approved/2026-12-09-hf11.md "Operator answers", Q-1, Q-2,
 *  Q-5, Q-9, Q-12, Q-16, and the class rule of G3). They are chain values
 *  fixed by the operator, NOT governed parameters: they are bound by the
 *  vote literal D8 (below), in exactly this order, so two binaries that
 *  differ in any of them do not share a vote.
 *    window       Q-1:  votes are accepted for proposal_height < h <=
 *                 proposal_height + window and the tally runs at the end
 *                 of T = proposal_height + window (17 280 blocks);
 *    quorum       Q-2:  at least 1/3 of the governing committee's voting
 *                 power must have voted (yes, no, abstain or no-with-veto)
 *                 or the proposal fails;
 *    veto         Q-5:  the proposal fails when MORE than 1/3 of the
 *                 voting power that voted chose no-with-veto;
 *    pass         G3:   chain-rule class passes at yes >= 2/3 of (yes +
 *                 no) — integer form 3*yes >= 2*(yes+no), checked; the
 *                 settings class passes at yes > no (no ratio constant);
 *    max_ahead    Q-9:  a passed change's effective height is at most
 *                 T + 241 920 (the upper bound B, counted from the tally
 *                 block);
 *    transition   Q-12: the committee-approved CHAIN_CONFIG path stays
 *                 open for 241 920 blocks after A(HF-11) with B applied,
 *                 then it is refused and the 0x71 responder stops signing;
 *    open         Q-16: at most ONE open proposal per proposing validator.
 *  There is no deposit (Q-6), voters are the validators of the governing
 *  committee only (Q-4) and a validator votes once per proposal (Q-8).
 *
 *  TEST-BUILD OVERRIDE of the window (orchestrator decision within the
 *  approved plan, 2026-12-09): the short-epoch harness build may define
 *  -DDNAC_GOV_WINDOW_BLOCKS=45 so a full propose -> tally -> effect cycle
 *  fits a harness run (17 280 blocks would take 19 h or more). The window
 *  is one of the ten constants D8 binds, so such a build carries its own D8
 *  literal (below) and can never share a vote with a production build. A
 *  build with DNAC_EPOCH_LENGTH == 720 (the production epoch length) MUST
 *  carry the production window: any other value is a compile error, so a
 *  production build cannot carry another window. */
#ifndef DNAC_GOV_WINDOW_BLOCKS
#define DNAC_GOV_WINDOW_BLOCKS           17280u
#endif
#if DNAC_EPOCH_LENGTH == 720 && DNAC_GOV_WINDOW_BLOCKS != 17280
#error "DNAC_GOV_WINDOW_BLOCKS may differ from 17280 only in a short-epoch test build (DNAC_EPOCH_LENGTH != 720)"
#endif
#define DNAC_GOV_QUORUM_NUM              1u
#define DNAC_GOV_QUORUM_DEN              3u
#define DNAC_GOV_VETO_NUM                1u
#define DNAC_GOV_VETO_DEN                3u
#define DNAC_GOV_PASS_NUM                2u
#define DNAC_GOV_PASS_DEN                3u
#define DNAC_GOV_MAX_AHEAD_BLOCKS        241920u
#define DNAC_GOV_TRANSITION_BLOCKS       241920u
#define DNAC_GOV_MAX_OPEN_PER_PROPOSER   1u

/** Vote options. The numbers are cosmos-sdk v0.53.4's VoteOption (commit
 *  908df9d4e2e07c2cd923d7b35f18b1e008c5106c, api/cosmos/gov/v1/gov.pulsar.go
 *  :6996-7003: YES 1, ABSTAIN 2, NO 3, NO_WITH_VETO 4; the valid set is
 *  x/gov/types/v1/vote.go:134-142). */
#define DNAC_GOV_OPT_YES                 1u
#define DNAC_GOV_OPT_ABSTAIN             2u
#define DNAC_GOV_OPT_NO                  3u
#define DNAC_GOV_OPT_NO_WITH_VETO        4u

/** Proposal status, written by the engine (never by a call). The numbers
 *  are cosmos-sdk v0.53.4's ProposalStatus (gov.pulsar.go:7061-7070:
 *  VOTING_PERIOD 2, PASSED 3, REJECTED 4, FAILED 5). A row is created
 *  OPEN (2); the tally at T writes PASSED (a history row was written),
 *  REJECTED (the thresholds failed) or FAILED (the pass was judged
 *  unexecutable: a re-judge refusal, a single-use hit or an occupied
 *  history key — the reference's "proposal failed, nothing written",
 *  x/gov/abci.go:163-215). */
#define DNAC_GOV_STATUS_OPEN             2u
#define DNAC_GOV_STATUS_PASSED           3u
#define DNAC_GOV_STATUS_REJECTED         4u
#define DNAC_GOV_STATUS_FAILED           5u

/** The pass rule of a chain setting (operator G3 + Group C answers,
 *  docs/plans/approved/2026-12-09-hf11.md "Operator answers"):
 *    REFUSED     1, 2, 3, 16 — retired settings, refused at GOV_PROPOSE;
 *    SETTINGS    4 TARGET_ACTIVE_COUNT, 5 GAS_PRICE, 6 TOKEN_CREATE_FEE,
 *                10-13 NAME_PRICE_*, 15 EVM_BLOCK_GAS_LIMIT, 19 STAKE_MIN,
 *                20 POWER_CAP_BPS, 21 STORAGE_BOND, 25 STORAGE_COPIES —
 *                values every running program already reads: yes > no;
 *    CHAIN_RULE  every other id (7, 8, 9, 14, 17, 18, 22, 23, 24, 26, 27
 *                and any id not listed, e.g. a later fork's 29; 28
 *                STORAGE_FAIL_LIMIT is chain rule here, and stays so at
 *                the count while generation 8 does not define it): yes >=
 *                2/3 of (yes + no).
 *  Id 0 and the genesis-only band 200-202 fall to CHAIN_RULE here and are
 *  refused by the id rules of the proposal (step 1a), not by this table. */
typedef enum {
    DNAC_GOV_CLASS_REFUSED    = 0,
    DNAC_GOV_CLASS_CHAIN_RULE = 1,
    DNAC_GOV_CLASS_SETTINGS   = 2
} dnac_gov_class_t;

static inline dnac_gov_class_t dnac_cfg_gov_class(uint8_t param_id) {
    switch (param_id) {
        case 1: case 2: case 3: case 16:
            return DNAC_GOV_CLASS_REFUSED;
        case DNAC_CFG_TARGET_ACTIVE_COUNT:
        case DNAC_CFG_GAS_PRICE_RAW_PER_UNIT:
        case DNAC_CFG_TOKEN_CREATE_FEE_RAW:
        case DNAC_CFG_NAME_PRICE_3P:
        case DNAC_CFG_NAME_PRICE_4P:
        case DNAC_CFG_NAME_PRICE_5P:
        case DNAC_CFG_NAME_PRICE_6P:
        case DNAC_CFG_EVM_BLOCK_GAS_LIMIT:
        case DNAC_CFG_STAKE_MIN:
        case DNAC_CFG_POWER_CAP_BPS:
        case DNAC_CFG_STORAGE_BOND:
        case DNAC_CFG_STORAGE_COPIES:
            return DNAC_GOV_CLASS_SETTINGS;
        default:
            return DNAC_GOV_CLASS_CHAIN_RULE;
    }
}

/** The highest parameter id a rule-set generation DEFINES (operator answer
 *  A5, docs/plans/approved/2026-12-09-hf11.md step 5): during the
 *  transition the committee-approved CHAIN_CONFIG path accepts only ids
 *  defined by the COMMITTED generation, so a later fork's activation id
 *  can come only through GOV_PROPOSE. A compiled table, one row per
 *  generation that defines new ids; generation 8 -> 27 (NOT 28: this
 *  program KNOWS id 28, DNAC_CFG_PARAM_MAX_ID, but generation 8 does not
 *  define it, so every binary judges a proposal of 28 as an undefined id
 *  — chain-rule class, single use, wait 17280 — until a later step
 *  defines it). A generation above
 *  the table's last row keeps that row's value (the table is extended by
 *  the fork that defines new ids, in the same change). Generations below 8
 *  are not gated (the gate runs from generation 8 only). */
static inline uint8_t dnac_cfg_gen_highest_id(uint32_t generation) {
    (void)generation;                    /* generation >= 8: one row today */
    return (uint8_t)DNAC_CFG_RULESET_GEN_GOV;
}

/** RULESET_GEN_GOV value domain (HF-11, the generation-8 vote, param_id
 *  27): EXACTLY this literal, D8 = the first 8 bytes, big-endian, top bit
 *  cleared, of the ROLEGEN constructor (shared/dnac/domain_wire.h
 *  dna_rolegen_vote_digest — the HF-6 / HF-7 / HF-9 / HF-10 constructor
 *  reused, no new hash construction and no new tag; the layout is D7's with
 *  the generation-8 arguments):
 *    SHA3-512( TAG16("NDS.ROLEGEN.v1")
 *              ‖ u32 BE NODUS_RT_GEN_GOV (8)
 *              ‖ u32 BE NODUS_RT_GEN_GOV_BASE (7, GEN_SLASH)
 *              ‖ generation-8 SYSTEM ruleset_hash[64] (v14)
 *              ‖ generation-8 CORE ruleset_hash[64] (v13)
 *              ‖ u32 BE DNAC_HF11_SWITCH_SPEC_VERSION (2)
 *              ‖ DNAC_HF6_FOUNDATION_OWNER[64]
 *              ‖ u32 BE 10
 *              ‖ 10 × u64 BE: DNAC_GOV_WINDOW_BLOCKS (17280),
 *                (17280 in a production build; 45 in the window-45 test build)
 *                DNAC_GOV_QUORUM_NUM (1), DNAC_GOV_QUORUM_DEN (3),
 *                DNAC_GOV_VETO_NUM (1), DNAC_GOV_VETO_DEN (3),
 *                DNAC_GOV_PASS_NUM (2), DNAC_GOV_PASS_DEN (3),
 *                DNAC_GOV_MAX_AHEAD_BLOCKS (241920),
 *                DNAC_GOV_TRANSITION_BLOCKS (241920),
 *                DNAC_GOV_MAX_OPEN_PER_PROPOSER (1) )
 *  — a 304-byte preimage (16 + 4 + 4 + 128 + 4 + 64 + 4 + 10 x 8). D8 is
 *  a fixed activation identifier and drift check, not a security
 *  commitment (the D6 / D7 statement). None of the ten constants depends
 *  on the epoch length, but the first one is the voting window, which a
 *  short-epoch TEST build may override (see DNAC_GOV_WINDOW_BLOCKS), so D8
 *  is selected by the window like D7 is selected by the epoch length:
 *    window 17 280 (every production build)  0x1c67d5b82b9debcc
 *    window 45     (TEST BUILD ONLY, E = 15) 0x31586f6ee7a6dd14
 *    any other window                        0ULL — the runtime selfcheck
 *                                            refuses to start
 *  "One literal for every build" therefore holds for production builds
 *  only. The window-45 literal was derived by the independent oracle
 *  shared/dnac/tests/hf11_vote_oracle.py (hf11_vote_oracle_out.txt, "TEST
 *  BUILD ONLY"), never recomputed in C to fill it.
 *
 *  The literal was computed with the descriptor and preimage helpers of
 *  shared/dnac/tests/hf9_vote_oracle.py (whose controls reproduce the
 *  pinned generation-7 SYSTEM v13 / CORE v12 hashes 9610e9f4... /
 *  9ae3677a...); the generation-8 descriptors rest on the plan's rules
 *  "SYSTEM and CORE descriptors bumped once each" (§2.4: SYSTEM 13 -> 14,
 *  CORE 12 -> 13) and the two new SYSTEM rule ids GOV_PROPOSE (12) and
 *  GOV_VOTE (13). The independent HF-11 oracle (shared/dnac/tests/
 *  hf11_vote_oracle.py, written by another author) cross-checks it.
 *  nodus_witness_runtime_selfcheck re-derives D8 through
 *  dna_rolegen_vote_digest from the COMPILED generation-8 pins, owner and
 *  constants on every start of an EVM-enabled build and REFUSES TO START on
 *  a mismatch. 0ULL (an override that left it undefined) fails the same
 *  check.
 *
 *  TEST-BUILD OVERRIDE ONLY, and only TOGETHER with
 *  DNAC_HF6_FOUNDATION_OWNER (D8 binds the same owner). */
#ifndef DNAC_CFG_RULESET_GEN_GOV_D
#if DNAC_GOV_WINDOW_BLOCKS == 17280
#define DNAC_CFG_RULESET_GEN_GOV_D       0x1c67d5b82b9debccULL /* D8, owner K8, window 17280, spec 2 (2046839542645648332) */
#elif DNAC_GOV_WINDOW_BLOCKS == 45
#define DNAC_CFG_RULESET_GEN_GOV_D       0x31586f6ee7a6dd14ULL /* D8, owner K8, window 45, spec 2 — TEST BUILD ONLY (oracle) */
#else
#define DNAC_CFG_RULESET_GEN_GOV_D       0ULL /* no literal for this window: the selfcheck refuses to start */
#endif
#endif

/** HF-4 NAME_REGISTER price range (params 10-13), both inclusive:
 *  [10^8, 10^15] raw = [1 NODUS, 10 000 000 NODUS] (design §2 Price). */
#define DNAC_CFG_MIN_NAME_PRICE             100000000ULL
#define DNAC_CFG_MAX_NAME_PRICE             1000000000000000ULL

/** HF-4 compiled no-row NAME_REGISTER prices (design §2 Price; decision
 *  2026-10-02-onchain-names.md items 6 and 10): 3 chars 1 000 NODUS,
 *  4 chars 500, 5 chars 100, 6+ chars 1. The ONE definition — the engine
 *  and every client read these names. A committed params-10..13 row at
 *  the judged height replaces the matching default (testnet: no genesis
 *  row, the deviation the design states). */
#define DNAC_NAME_PRICE_3P_DEFAULT          100000000000ULL
#define DNAC_NAME_PRICE_4P_DEFAULT          50000000000ULL
#define DNAC_NAME_PRICE_5P_DEFAULT          10000000000ULL
#define DNAC_NAME_PRICE_6P_DEFAULT          100000000ULL

/** HF-4 NAME_REGISTER name bytes (design §2 "Name bytes"; decision items
 *  5 and 11): 3..36 bytes, each in the byte table a-z / 0-9 (uppercase
 *  is REFUSED — clients lower-case with an ASCII-only mapping, never a
 *  locale tolower); a name made only of 0-9a-f whose length is >= 8 is
 *  refused (it would read as an ID prefix). */
#define DNAC_NAME_MIN_LEN                   3u
#define DNAC_NAME_MAX_LEN                   36u
#define DNAC_NAME_HEXLIKE_MIN_LEN           8u

/** The ONE name-byte rule — the CORE op-8 parse (consensus), the queries
 *  and every client consume it. @return 1 legal / 0 refused. */
static inline int dnac_name_bytes_ok(const uint8_t *name, size_t len) {
    if (!name || len < DNAC_NAME_MIN_LEN || len > DNAC_NAME_MAX_LEN)
        return 0;
    int all_hex = 1;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = name[i];
        int digit = (c >= '0' && c <= '9');
        int lower = (c >= 'a' && c <= 'z');
        if (!digit && !lower) return 0;
        if (!digit && !(c >= 'a' && c <= 'f')) all_hex = 0;
    }
    if (all_hex && len >= DNAC_NAME_HEXLIKE_MIN_LEN) return 0;
    return 1;
}

/** HF-4 NAME_REGISTER price of a `len`-byte name (design §2 Price): the
 *  MONOTONIC read of the four committed tiers p[0..3] = params 10..13
 *  (NAME_PRICE_3P..6P, compiled defaults where no row is active):
 *    3 = max(P3, P4, P5, P6), 4 = max(P4, P5, P6), 5 = max(P5, P6),
 *    6+ = P6 — a shorter name never costs less than a longer one,
 *  whatever the votes. The ONE derivation the engine, dnac_fee_info and
 *  the clients share. @return the price, or 0 for a length outside
 *  DNAC_NAME_MIN_LEN..DNAC_NAME_MAX_LEN. */
static inline uint64_t dnac_name_price_for_len(const uint64_t p[4],
                                               size_t len) {
    if (!p || len < DNAC_NAME_MIN_LEN || len > DNAC_NAME_MAX_LEN) return 0;
    size_t first = len >= 6u ? 3u : len - 3u;   /* tier index 0..3 */
    uint64_t m = p[first];
    for (size_t k = first + 1u; k < 4u; k++)
        if (p[k] > m) m = p[k];
    return m;
}

/** Nodus EVM — the EVM activation procedure version (design §9): names WHAT
 *  phase 6b'' does at the end of block H-1 (register the EVM domain
 *  ACTIVE with no head, manifest genesis root = the empty EVM root; switch
 *  SYSTEM and CORE from the base generation to the EVM generation; 6c
 *  then activates the EVM domain through head_activate). Hashed into
 *  DNAC_CFG_EVM_ACTIVE_D; any change to the procedure bumps it. */
#define DNAC_EVM_ACTIVATION_SPEC_VERSION    1u

/** EVM_ACTIVE value domain (Nodus EVM, param_id 14): EXACTLY this literal.
 *
 *  D = the first 8 bytes, big-endian, of dna_evm_activation_digest
 *  (shared/dnac/domain_wire.h) over the EVM generation (number and base),
 *  its SYSTEM / CORE / EVM ruleset hashes, the EVM manifest hash, this
 *  spec version and the compiled EVM constants
 *  (nodus_witness_runtime.c EVM_ACT_CONSTS — since Kurultay #9 its last
 *  entry is the EVM address width, NODUS_RT_EVM_ADDR_BYTES = 32), top bit
 *  cleared. Derived for EVM ruleset v2 (2026-10-06).
 *
 *  ⚠ SELF-DERIVED BY THE IMPLEMENTING AGENT (shared/dnac/tests/
 *  nodus_evm_activation_oracle.py, built on ruleset_desc_oracle.py's helpers
 *  whose control legs reproduce the shipped pins first) — NOT an
 *  independent pin. An agent that has not read this C must re-derive it
 *  before any vote. nodus_witness_runtime_selfcheck re-derives it
 *  through the C encoder on every start of an EVM-enabled build (a node
 *  whose tables disagree refuses to start). The same literal is the client
 *  mirror's (dnac/src/transaction/verify.c). */
#define DNAC_CFG_EVM_ACTIVE_D               0x029f47596864d407ULL /* E7 of shared/dnac/tests/nodus_evm_activation_oracle.py (188948158701949959) — SELF-DERIVED */

/** EVM_BLOCK_GAS_LIMIT (Nodus EVM, param_id 15): the no-row value and the
 *  votable range, both inclusive. VALUES PENDING THE MEASUREMENT GATE
 *  (design §8 "Faz 3 kapısı", §15 item 3): placeholders chosen so the
 *  largest single leg (NODUS_RT_EVM_TX_GAS_CAP = 30 000 000) fits the
 *  default; the operator picks the voted value from the measurement. */
#define DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT    30000000ULL
#define DNAC_CFG_MIN_EVM_BLOCK_GAS          1000000ULL
#define DNAC_CFG_MAX_EVM_BLOCK_GAS          1000000000ULL

/** MLDSA_ACTIVE value domain (the ML-DSA-87 precompile, param_id 23):
 *  EXACTLY this literal — the vote literal that binds the precompile's
 *  constants (Kurultay #31 round 3: "The vote literal D is the sole
 *  committed binding of the precompile's constants").
 *
 *  D = the first 8 bytes, big-endian, top bit cleared, of SHA3-512 over a
 *  115-byte preimage:
 *    TAG16("NDS.MLDSAACT.v1")
 *    ‖ the precompile address[32] = SHA3-512("NDS.EVMMLDSA87.v1")[0..32]
 *    ‖ u32 BE 19 ‖ the 19 context bytes "nodus.evm.attest.v1"
 *    ‖ u32 BE 5 ‖ 5 × u64 BE: 25000 (gas base), 12 (gas per 32-byte word),
 *      65536 (message bound), 2592 (public key), 4627 (signature)
 *  — the values of shared/evm/evm.h EVM_MLDSA87_* and evm_gas.h
 *  EVM_G_PRECOMPILE_MLDSA87_*. A binary whose precompile constants differ
 *  re-derives another D at start-up and refuses to start
 *  (nodus_witness.c), so it can never carry this vote.
 *
 *  ⚠ SELF-DERIVED BY THE IMPLEMENTING AGENT (shared/dnac/tests/
 *  nodus_mldsa_activation_oracle.py, whose control stage reproduces the
 *  shipped EVM_ACTIVE literal and the decision's pinned address first) —
 *  NOT an independent pin. The tag "NDS.MLDSAACT.v1" and the preimage
 *  layout are DECIDED (operator, 2026-10-22). An agent that has not read
 *  this C must re-derive it before any vote. */
#define DNAC_CFG_MLDSA_ACTIVE_D             0x6994c9b548381d5cULL /* M2 of shared/dnac/tests/nodus_mldsa_activation_oracle.py (7607927450973511004) — SELF-DERIVED */

#ifndef __cplusplus
_Static_assert(DNAC_CFG_RULESET_GEN2_D2 <= 0x7FFFFFFFFFFFFFFFULL,
               "D2 must fit SQLite int64 (top bit cleared by construction)");
_Static_assert(DNAC_CFG_EVM_ACTIVE_D <= 0x7FFFFFFFFFFFFFFFULL,
               "the EVM_ACTIVE literal must fit SQLite int64");
_Static_assert(DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT >= DNAC_CFG_MIN_EVM_BLOCK_GAS &&
               DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT <= DNAC_CFG_MAX_EVM_BLOCK_GAS,
               "the EVM block gas default must be a votable value");
_Static_assert(DNAC_CFG_RULESET_GEN_ROLES_D <= 0x7FFFFFFFFFFFFFFFULL,
               "D4 must fit SQLite int64 (top bit cleared by construction)");
_Static_assert(DNAC_CFG_RULESET_GEN_ROOTS_D <= 0x7FFFFFFFFFFFFFFFULL,
               "D5 must fit SQLite int64 (top bit cleared by construction)");
_Static_assert(DNAC_CFG_RULESET_GEN_ROOTS_D != DNAC_CFG_RULESET_GEN2_D2 &&
               DNAC_CFG_RULESET_GEN_ROOTS_D != DNAC_CFG_EVM_ACTIVE_D &&
               DNAC_CFG_RULESET_GEN_ROOTS_D != DNAC_CFG_RULESET_GEN_ROLES_D,
               "D5 differs from every earlier vote literal (D2, EVM_ACTIVE, "
               "D4) — one value can never trigger two edges");
_Static_assert(DNAC_HF6_STORAGE_BOND_DEFAULT == 100000000000000ULL &&
               DNAC_HF6_STORAGE_BOND_MIN == 10000000000000ULL &&
               DNAC_HF6_STORAGE_BOND_MAX == 100000000000000ULL,
               "STORAGE_BOND default 1M, range [100k, 1M] NODUS "
               "(Kurultay #16 khan decision 3)");
_Static_assert(0 < DNAC_HF6_STORAGE_BOND_MIN &&
               DNAC_HF6_STORAGE_BOND_MIN <= DNAC_HF6_STORAGE_BOND_DEFAULT &&
               DNAC_HF6_STORAGE_BOND_DEFAULT <= DNAC_HF6_STORAGE_BOND_MAX &&
               DNAC_HF6_STORAGE_BOND_MAX <= 0x7FFFFFFFFFFFFFFFULL,
               "the STORAGE_BOND default lies in its vote range, and the "
               "range fits the SQLite INTEGER bond column");
_Static_assert(DNAC_HF6_STAKE_MIN_DEFAULT == 200000000000000ULL,
               "HF-6 STAKE_MIN default = 2M NODUS = 2*10^14 raw (design §1.5)");
_Static_assert(DNAC_HF6_STAKE_MIN_DEFAULT < DNAC_SELF_STAKE_AMOUNT,
               "the HF-6 migration splits a 10M bond into a smaller bond "
               "plus a non-zero self-delegation (design §7.2)");
_Static_assert(DNAC_HF6_STAKE_MIN_MIN == 10000000000000ULL,
               "HF-6 STAKE_MIN lower bound = 100k NODUS = 10^13 raw (K9)");
_Static_assert(0 < DNAC_HF6_STAKE_MIN_MIN &&
               DNAC_HF6_STAKE_MIN_MIN <= DNAC_HF6_STAKE_MIN_DEFAULT &&
               DNAC_HF6_STAKE_MIN_DEFAULT <= 0x7FFFFFFFFFFFFFFFULL,
               "the STAKE_MIN default lies in its vote range "
               "[DNAC_HF6_STAKE_MIN_MIN, INT64_MAX]");
_Static_assert(DNAC_CFG_MIN_POWER_CAP_BPS == 500u &&
               DNAC_CFG_MAX_POWER_CAP_BPS == 3000u &&
               DNAC_CFG_MIN_POWER_CAP_BPS <= DNAC_HF6_POWER_CAP_BPS_DEFAULT &&
               DNAC_HF6_POWER_CAP_BPS_DEFAULT <= DNAC_CFG_MAX_POWER_CAP_BPS,
               "POWER_CAP_BPS range [500, 3000] (K5), default inside it");
_Static_assert(DNAC_CFG_RULESET_GEN_ROLES == 18 &&
               DNAC_CFG_STAKE_MIN == 19 && DNAC_CFG_POWER_CAP_BPS == 20 &&
               DNAC_CFG_STORAGE_BOND == 21,
               "HF-6 param ids (design rev 6 §8)");
_Static_assert(DNAC_CFG_RULESET_GEN_ROOTS == 22,
               "HF-7 param id (snapshot design §10.1: next free id 22)");
_Static_assert(DNAC_CFG_MLDSA_ACTIVE == 23,
               "ML-DSA-87 precompile param id (23)");
_Static_assert(DNAC_CFG_RULESET_GEN_TRIE == 24 &&
               DNAC_CFG_STORAGE_COPIES == 25,
               "HF-9 param ids (plan §7.1: next free id 23 -> 24, 25)");
_Static_assert(DNAC_CFG_RULESET_GEN_SLASH == 26,
               "HF-10 param id (plan §4.1: next free id 25 -> 26)");
_Static_assert(DNAC_CFG_RULESET_GEN_GOV == 27,
               "HF-11 param id (plan §2.4: next free id 26 -> 27)");
_Static_assert(DNAC_CFG_STORAGE_FAIL_LIMIT == 28 &&
               DNAC_CFG_PARAM_MAX_ID == DNAC_CFG_STORAGE_FAIL_LIMIT &&
               DNAC_CFG_MIN_STORAGE_FAIL_LIMIT == 3u &&
               DNAC_CFG_MAX_STORAGE_FAIL_LIMIT == 72u,
               "storage-offline param id (plan §5.1: next free id 27 -> 28) "
               "and its range [3, 72]");
_Static_assert(DNAC_CFG_RULESET_GEN_GOV_D <= 0x7FFFFFFFFFFFFFFFULL,
               "D8 must fit SQLite int64 (top bit cleared by construction)");
_Static_assert(DNAC_CFG_RULESET_GEN_GOV_D != DNAC_CFG_RULESET_GEN2_D2 &&
               DNAC_CFG_RULESET_GEN_GOV_D != DNAC_CFG_EVM_ACTIVE_D &&
               DNAC_CFG_RULESET_GEN_GOV_D != DNAC_CFG_RULESET_GEN_ROLES_D &&
               DNAC_CFG_RULESET_GEN_GOV_D != DNAC_CFG_RULESET_GEN_ROOTS_D &&
               DNAC_CFG_RULESET_GEN_GOV_D != DNAC_CFG_MLDSA_ACTIVE_D &&
               DNAC_CFG_RULESET_GEN_GOV_D != DNAC_CFG_RULESET_GEN_TRIE_D,
               "D8 differs from every earlier vote literal that is the same "
               "in every build — one value can never trigger two edges "
               "(D7 depends on the epoch length and is compared in the "
               "runtime selfcheck)");
_Static_assert((DNAC_EPOCH_LENGTH != 720 || DNAC_GOV_WINDOW_BLOCKS == 17280u) &&
               DNAC_GOV_WINDOW_BLOCKS > 1u &&
               DNAC_GOV_QUORUM_NUM == 1u && DNAC_GOV_QUORUM_DEN == 3u &&
               DNAC_GOV_VETO_NUM == 1u && DNAC_GOV_VETO_DEN == 3u &&
               DNAC_GOV_PASS_NUM == 2u && DNAC_GOV_PASS_DEN == 3u &&
               DNAC_GOV_MAX_AHEAD_BLOCKS == 241920u &&
               DNAC_GOV_TRANSITION_BLOCKS == 241920u &&
               DNAC_GOV_MAX_OPEN_PER_PROPOSER == 1u,
               "HF-11 governance constants (operator answers 2026-12-08: "
               "Q-1, Q-2, Q-5, Q-9, Q-12, Q-16, G3)");
_Static_assert(DNAC_CFG_RULESET_GEN_SLASH_D <= 0x7FFFFFFFFFFFFFFFULL,
               "D7 must fit SQLite int64 (top bit cleared by construction)");
_Static_assert(DNAC_CFG_RULESET_GEN_SLASH_D != DNAC_CFG_RULESET_GEN2_D2 &&
               DNAC_CFG_RULESET_GEN_SLASH_D != DNAC_CFG_EVM_ACTIVE_D &&
               DNAC_CFG_RULESET_GEN_SLASH_D != DNAC_CFG_RULESET_GEN_ROLES_D &&
               DNAC_CFG_RULESET_GEN_SLASH_D != DNAC_CFG_RULESET_GEN_ROOTS_D &&
               DNAC_CFG_RULESET_GEN_SLASH_D != DNAC_CFG_MLDSA_ACTIVE_D &&
               DNAC_CFG_RULESET_GEN_SLASH_D != DNAC_CFG_RULESET_GEN_TRIE_D,
               "D7 differs from every earlier vote literal — one value can "
               "never trigger two edges");
_Static_assert(DNAC_HF10_BASE_CUT_NUM == 1u && DNAC_HF10_BASE_CUT_DEN == 100u &&
               DNAC_HF10_CORR_MULT == 3u && DNAC_HF10_WINDOW_EPOCHS == 84u &&
               DNAC_HF10_MAX_AGE_DURATION_NS == 1,
               "HF-10 vote constants [1, 100, 3, 84, 83 E - 1, 1] (plan "
               "§4.1, §6.4, §6.5, P-9, P-12)");
_Static_assert(DNAC_CFG_RULESET_GEN_TRIE_D <= 0x7FFFFFFFFFFFFFFFULL,
               "D6 must fit SQLite int64 (top bit cleared by construction)");
_Static_assert(DNAC_CFG_RULESET_GEN_TRIE_D != DNAC_CFG_RULESET_GEN2_D2 &&
               DNAC_CFG_RULESET_GEN_TRIE_D != DNAC_CFG_EVM_ACTIVE_D &&
               DNAC_CFG_RULESET_GEN_TRIE_D != DNAC_CFG_RULESET_GEN_ROLES_D &&
               DNAC_CFG_RULESET_GEN_TRIE_D != DNAC_CFG_RULESET_GEN_ROOTS_D &&
               DNAC_CFG_RULESET_GEN_TRIE_D != DNAC_CFG_MLDSA_ACTIVE_D,
               "D6 differs from every earlier vote literal (D2, EVM_ACTIVE, "
               "D4, D5, MLDSA_ACTIVE) — one value can never trigger two "
               "edges");
_Static_assert(DNAC_HF9_MEMBER_CAP == 1024u &&
               DNAC_STORAGE_COPIES_DEFAULT == 4u &&
               DNAC_CFG_MIN_STORAGE_COPIES == 4u &&
               DNAC_CFG_MAX_STORAGE_COPIES == 16u &&
               DNAC_CFG_MIN_STORAGE_COPIES <= DNAC_STORAGE_COPIES_DEFAULT &&
               DNAC_STORAGE_COPIES_DEFAULT <= DNAC_CFG_MAX_STORAGE_COPIES,
               "HF-9 vote constants [1024, 4, 4, 16] (plan §7.1, D4 "
               "\"range 4..16\", default 4); the default lies in the range");
_Static_assert(DNAC_CFG_MLDSA_ACTIVE_D <= 0x7FFFFFFFFFFFFFFFULL,
               "the MLDSA_ACTIVE literal must fit SQLite int64 (top bit "
               "cleared by construction)");
_Static_assert(DNAC_CFG_MLDSA_ACTIVE_D != DNAC_CFG_RULESET_GEN2_D2 &&
               DNAC_CFG_MLDSA_ACTIVE_D != DNAC_CFG_EVM_ACTIVE_D &&
               DNAC_CFG_MLDSA_ACTIVE_D != DNAC_CFG_RULESET_GEN_ROLES_D &&
               DNAC_CFG_MLDSA_ACTIVE_D != DNAC_CFG_RULESET_GEN_ROOTS_D,
               "the MLDSA_ACTIVE literal differs from every earlier vote "
               "literal (D2, EVM_ACTIVE, D4, D5)");
_Static_assert(DNAC_NAME_PRICE_3P_DEFAULT >= DNAC_CFG_MIN_NAME_PRICE &&
               DNAC_NAME_PRICE_3P_DEFAULT <= DNAC_CFG_MAX_NAME_PRICE &&
               DNAC_NAME_PRICE_4P_DEFAULT >= DNAC_CFG_MIN_NAME_PRICE &&
               DNAC_NAME_PRICE_4P_DEFAULT <= DNAC_CFG_MAX_NAME_PRICE &&
               DNAC_NAME_PRICE_5P_DEFAULT >= DNAC_CFG_MIN_NAME_PRICE &&
               DNAC_NAME_PRICE_5P_DEFAULT <= DNAC_CFG_MAX_NAME_PRICE &&
               DNAC_NAME_PRICE_6P_DEFAULT >= DNAC_CFG_MIN_NAME_PRICE &&
               DNAC_NAME_PRICE_6P_DEFAULT <= DNAC_CFG_MAX_NAME_PRICE,
               "every compiled name price lies inside the votable range");
_Static_assert(DNAC_NAME_PRICE_3P_DEFAULT >= DNAC_NAME_PRICE_4P_DEFAULT &&
               DNAC_NAME_PRICE_4P_DEFAULT >= DNAC_NAME_PRICE_5P_DEFAULT &&
               DNAC_NAME_PRICE_5P_DEFAULT >= DNAC_NAME_PRICE_6P_DEFAULT,
               "compiled name prices are non-increasing with length");
_Static_assert(DNAC_NAME_PRICE_6P_DEFAULT == DNAC_CFG_MIN_NAME_PRICE,
               "6+ characters cost exactly the 1 NODUS floor (item 10)");
#endif

/** chain_config_tx vote-count SHAPE bounds — NOT the quorum rule.
 *
 *  MAX is the wire/struct slot cap: no proposal can carry more votes than
 *  the release supports active validators. MIN stays 5 as a cheap floor
 *  because the committee can never be smaller than DNAC_COMMITTEE_SIZE = 7
 *  in this release and dna_bft_quorum(7) == 5, so a sub-5 proposal can never
 *  reach quorum at any legal set size.
 *
 *  The BINDING threshold is witness-side, in the version-3 SYSTEM
 *  CHAIN_CONFIG exec (nodus_witness_rt_native.c nodus_rt_system_exec) over
 *  the committee governing the executing height: dna_bft_quorum(
 *  committee_count) seats while HF-2 is off, and — from the HF-2 height
 *  (DNAC_CFG_HF2_ACTIVE) — approving voting power > 2/3 of the committee's
 *  power. These two macros bound only this legacy type-10 wire shape; the
 *  version-3 approval carrier (auth_kind 2) has no minimum count. */
#define DNAC_CHAIN_CONFIG_MIN_SIGS          5
#define DNAC_CHAIN_CONFIG_MAX_SIGS          DNAC_MAX_ACTIVE_VALIDATORS

/**
 * @brief Unspent Transaction Output
 *
 * Protocol v1: Transparent amounts (current implementation).
 * v2 will use PQ ZK (STARKs) when available.
 */
struct dnac_utxo {
    uint8_t version;                             /**< Protocol version */
    uint8_t tx_hash[DNAC_TX_HASH_SIZE];         /**< Transaction that created this UTXO */
    uint32_t output_index;                       /**< Index within transaction */
    uint64_t amount;                             /**< Amount in smallest units */
    uint8_t nullifier[DNAC_NULLIFIER_SIZE];      /**< Nullifier for spending */
    char owner_fingerprint[DNAC_FINGERPRINT_SIZE]; /**< Owner's identity fingerprint */
    uint8_t token_id[DNAC_TOKEN_ID_SIZE];        /**< Token ID (zeros = native DNAC) */
    dnac_utxo_status_t status;                   /**< Current status */
    uint64_t received_at;                        /**< Unix timestamp when received */
    uint64_t spent_at;                           /**< Unix timestamp when spent (0 if unspent) */

    /**
     * O15B §7 — chain height at or after which consensus will accept this
     * coin as a spend input. 0 = spendable now (every ordinary output).
     *
     * Non-zero only for a stake release: the graduated validator's
     * principal (locked DNAC_VALIDATOR_UNBOND_EPOCHS epochs past its
     * graduation boundary) and a delegation's principal — an UNDELEGATE,
     * or the automatic release when its validator graduates (locked
     * DNAC_UNDELEGATE_LOCK_EPOCHS epochs). Spending a coin whose
     * unlock_block exceeds the current chain height is rejected by EVERY
     * honest validator (Rule D, nodus_witness_verify.c:730), so a wallet
     * that selects one produces a transaction that can never commit — the
     * submitter sees only a timeout, on every retry, forever.
     *
     * Sourced from the witness `dnac_utxo` response key "ub". A pre-O15B
     * witness omits it and this stays 0, which reproduces the old behaviour
     * against an old server without pretending to be correct there.
     */
    uint64_t unlock_block;

    /* Phase 12 — Anchored verification state (runtime-only, NOT persisted).
     * true  = this UTXO has a valid Merkle proof against a BFT-anchored
     *         state_root (dnac_utxo_verify_anchored succeeded).
     * false = UTXO is present but unverified (witness didn't ship a proof,
     *         trust state isn't bootstrapped, or verification failed).
     * Display code should distinguish verified balance from total balance. */
    bool verified;
};

/** Token registry entry */
typedef struct {
    uint8_t  token_id[DNAC_TOKEN_ID_SIZE];  /**< SHA3-512(creator_fp + name + nonce) */
    char     name[33];                       /**< Token name, max 32 chars */
    char     symbol[9];                      /**< Token symbol, max 8 chars */
    uint8_t  decimals;                       /**< Decimal places, 0-18 */
    uint64_t initial_supply;                 /**< Total supply at creation */
    char     creator_fp[DNAC_FINGERPRINT_SIZE]; /**< Creator's fingerprint */
    uint8_t  flags;                          /**< bit 0: mintable (future) */
    uint64_t block_height;                   /**< Block where created */
    uint64_t timestamp;                      /**< Creation timestamp */
} dnac_token_t;

/**
 * @brief Transaction output (for building transactions)
 */
typedef struct {
    char recipient_fingerprint[DNAC_FINGERPRINT_SIZE]; /**< Recipient's fingerprint */
    uint64_t amount;                                    /**< Amount to send */
    uint8_t token_id[DNAC_TOKEN_ID_SIZE];              /**< Token ID (zeros = native DNAC) */
    char memo[DNAC_MEMO_MAX_SIZE];                     /**< Optional memo */
} dnac_tx_output_t;

/**
 * @brief Wallet balance information
 */
typedef struct {
    uint64_t confirmed;         /**< Confirmed balance (spendable) */
    uint64_t pending;           /**< Pending incoming */
    uint64_t locked;            /**< Locked in pending spends */
    int utxo_count;             /**< Number of UTXOs */
} dnac_balance_t;

/**
 * @brief Witness server information
 */
typedef struct {
    char id[65];                /**< Server ID (32 bytes hex) */
    char address[256];          /**< IP:port or hostname */
    uint8_t pubkey[DNAC_PUBKEY_SIZE]; /**< Dilithium5 public key */
    char fingerprint[DNAC_FINGERPRINT_SIZE]; /**< Fingerprint derived from pubkey */
    bool is_available;          /**< Currently reachable */
    uint64_t last_seen;         /**< Last successful contact */
} dnac_witness_info_t;

/**
 * @brief Transaction history entry
 */
typedef struct {
    uint8_t tx_hash[DNAC_TX_HASH_SIZE]; /**< Transaction hash */
    dnac_tx_type_t type;                 /**< Transaction type */
    char counterparty[DNAC_FINGERPRINT_SIZE]; /**< Other party (if known) */
    int64_t amount_delta;                /**< Change in balance (+/-) */
    uint64_t fee;                        /**< Fee paid (if sender) */
    uint64_t timestamp;                  /**< Unix timestamp */
    char memo[DNAC_MEMO_MAX_SIZE];       /**< Memo (if any) */
    uint8_t token_id[DNAC_TOKEN_ID_SIZE]; /**< Token ID (zeros = native DNAC) */
} dnac_tx_history_t;

/* ============================================================================
 * Callbacks
 * ========================================================================== */

/**
 * @brief Callback for async operations
 */
typedef void (*dnac_callback_t)(int result, void *data, void *user_data);

/* ============================================================================
 * Lifecycle Functions
 * ========================================================================== */

/**
 * @brief Initialize DNAC context
 *
 * Must be called before any other DNAC functions.
 * Uses the DNA Connect engine for identity and DHT access.
 *
 * @param dna_engine Pointer to initialized dna_engine_t from libdna
 * @return Context pointer on success, NULL on failure
 */
dnac_context_t* dnac_init(void *dna_engine);

/**
 * @brief Shutdown DNAC context
 *
 * Releases all resources. Pending operations will be cancelled.
 *
 * @param ctx DNAC context
 */
void dnac_shutdown(dnac_context_t *ctx);

/* ============================================================================
 * Wallet Functions
 * ========================================================================== */

/**
 * @brief Get wallet balance
 *
 * @param ctx DNAC context
 * @param balance Output balance structure
 * @return DNAC_SUCCESS or error code
 */
int dnac_get_balance(dnac_context_t *ctx, dnac_balance_t *balance);

/**
 * @brief Get wallet balance for a specific token
 *
 * If token_id is NULL or all-zeros, returns native DNAC balance.
 * Otherwise returns balance for the specified token only.
 *
 * @param ctx DNAC context
 * @param token_id Token ID (DNAC_TOKEN_ID_SIZE bytes), or NULL for native
 * @param balance Output balance structure
 * @return DNAC_SUCCESS or error code
 */
int dnac_wallet_get_balance_token(dnac_context_t *ctx,
                                   const uint8_t *token_id,
                                   dnac_balance_t *balance);

/**
 * @brief Get list of UTXOs
 *
 * @param ctx DNAC context
 * @param utxos Output array (caller must free with dnac_free_utxos)
 * @param count Output count
 * @return DNAC_SUCCESS or error code
 */
int dnac_get_utxos(dnac_context_t *ctx, dnac_utxo_t **utxos, int *count);

/**
 * @brief Free UTXO array
 *
 * @param utxos Array to free
 * @param count Number of elements
 */
void dnac_free_utxos(dnac_utxo_t *utxos, int count);

/**
 * @brief Sync wallet from network
 *
 * Checks for new incoming payments via DHT.
 *
 * @param ctx DNAC context
 * @return DNAC_SUCCESS or error code
 */
int dnac_sync_wallet(dnac_context_t *ctx);

/**
 * @brief Sync token registry from witnesses
 *
 * Refreshes the local token registry by querying known tokens
 * from Nodus witnesses. Can be called from wallet sync flow
 * or independently.
 *
 * @param ctx DNAC context
 * @return DNAC_SUCCESS or error code
 */
int dnac_sync_tokens(dnac_context_t *ctx);

/* ============================================================================
 * Send Functions
 * ========================================================================== */

/**
 * @brief Send payment to recipient
 *
 * Creates transaction, collects witness attestations, broadcasts via DHT.
 *
 * @param ctx DNAC context
 * @param recipient_fingerprint Recipient's identity fingerprint
 * @param amount Amount to send
 * @param memo Optional memo (can be NULL)
 * @param callback Completion callback (can be NULL for sync)
 * @param user_data User data for callback
 * @return DNAC_SUCCESS or error code
 */
int dnac_send(dnac_context_t *ctx,
              const char *recipient_fingerprint,
              uint64_t amount,
              const char *memo,
              dnac_callback_t callback,
              void *user_data);

/**
 * @brief Get the receipt of the most recently completed dnac_send().
 *
 * Phase 13 / Task 13.4 — surfaces block_height + tx_index + tx_hash
 * from the witness response so callers (CLI, Flutter) can display
 * exactly where the TX landed. Returns DNAC_ERROR_NOT_FOUND if no
 * send has completed yet on this context.
 */
int dnac_last_send_receipt(dnac_context_t *ctx,
                            uint64_t *block_height_out,
                            uint32_t *tx_index_out,
                            uint8_t *tx_hash_out);

/**
 * @brief Send a DNAC payment in a specific token
 *
 * Same as dnac_send(), but allows selecting a custom token. Fee is
 * a flat dynamic DNAC fee (queried from witness), paid in native DNAC regardless of token.
 * UTXO selection is token-aware: only UTXOs of the specified token
 * are used as inputs, and change is also emitted in the same token.
 *
 * @param ctx DNAC context
 * @param recipient_fingerprint Recipient's identity fingerprint
 * @param amount Amount to send (in token's raw units)
 * @param memo Optional memo (can be NULL)
 * @param token_id Token ID (DNAC_TOKEN_ID_SIZE bytes), or NULL for native DNAC
 * @param callback Completion callback (can be NULL for sync)
 * @param user_data User data for callback
 * @return DNAC_SUCCESS or error code
 */
int dnac_send_token(dnac_context_t *ctx,
                    const char *recipient_fingerprint,
                    uint64_t amount,
                    const char *memo,
                    const uint8_t *token_id,
                    dnac_callback_t callback,
                    void *user_data);

/**
 * @brief Estimate fee for transaction
 *
 * @param ctx DNAC context
 * @param amount Amount to send
 * @param fee_out Output estimated fee
 * @return DNAC_SUCCESS or error code
 */
int dnac_estimate_fee(dnac_context_t *ctx, uint64_t amount, uint64_t *fee_out);

/**
 * @brief Query current dynamic fee from witness
 *
 * Returns the exact fee required right now, based on mempool load.
 *
 * @param ctx DNAC context
 * @param fee_out Output minimum fee in raw units
 * @return DNAC_SUCCESS or error code
 */
int dnac_get_current_fee(dnac_context_t *ctx, uint64_t *fee_out);

/* ============================================================================
 * Stake & Delegation Builders (Phase 7)
 * ========================================================================== */

/**
 * @brief Submit a STAKE TX — become a validator.
 *
 * Consumes DNAC_SELF_STAKE_AMOUNT (10M × 10^8 raw) + current dynamic fee
 * from caller's native DNAC UTXOs. Change returned to caller. The witness
 * creates a validator record keyed by the caller's signing pubkey on commit.
 *
 * @param ctx                    DNAC context (must have identity + chain_id loaded)
 * @param commission_bps         Commission rate in basis points
 *                               (0..DNAC_COMMISSION_BPS_MAX == 5000)
 * @param unstake_destination_fp 128-char lowercase hex fingerprint that will
 *                               receive the post-cooldown UTXO when UNSTAKE
 *                               matures. By convention the caller's own
 *                               fingerprint, but any recipient is allowed.
 *                               Immutable once committed (Rule T).
 * @param callback               Completion callback (can be NULL)
 * @param user_data              Callback user data
 * @return DNAC_SUCCESS or error code
 */
int dnac_stake(dnac_context_t *ctx,
               uint16_t commission_bps,
               const char *unstake_destination_fp,
               dnac_callback_t callback,
               void *user_data);

/**
 * @brief Submit an UNSTAKE TX — trigger validator RETIRING -> UNSTAKED.
 *
 * Fee-only TX with no appended fields. Actual self-stake return happens at
 * the graduation boundary H_grad (the first boundary at which the validator
 * is no longer in the set taking effect) via a locked UTXO whose
 * unlock_block = H_grad + DNAC_VALIDATOR_UNBOND_EPOCHS × DNAC_EPOCH_LENGTH.
 * Delegations the validator still holds are released to their delegators
 * at the same boundary, locked DNAC_UNDELEGATE_LOCK_EPOCHS epochs.
 *
 * @param ctx        DNAC context
 * @param callback   Completion callback (can be NULL)
 * @param user_data  Callback user data
 * @return DNAC_SUCCESS or error code
 */
int dnac_unstake(dnac_context_t *ctx,
                 dnac_callback_t callback,
                 void *user_data);

/**
 * @brief Submit a DELEGATE TX — stake native DNAC with a validator.
 *
 * Consumes (amount + fee) from caller's native DNAC UTXOs. The witness
 * creates / updates a delegation record on commit.
 *
 * @param ctx               DNAC context
 * @param validator_pubkey  Dilithium5 pubkey of the target validator
 *                          (DNAC_PUBKEY_SIZE bytes; MAY equal the caller's
 *                          signing pubkey — self-delegation is allowed,
 *                          decision 2026-09-28-treasury-pools-and-exact-
 *                          self-stake.md item 6)
 * @param amount            Amount to delegate in raw units
 *                          (must be >= DNAC_MIN_DELEGATION)
 * @param callback          Completion callback (can be NULL)
 * @param user_data         Callback user data
 * @return DNAC_SUCCESS or error code
 */
int dnac_delegate(dnac_context_t *ctx,
                  const uint8_t *validator_pubkey,
                  uint64_t amount,
                  dnac_callback_t callback,
                  void *user_data);

/**
 * @brief Submit an UNDELEGATE TX — withdraw (part of) a delegation.
 *
 * Fee-only payment; the delegation principal + pending reward split is
 * emitted by the witness at state-apply time (Rule Q — two UTXOs are
 * always produced, even when pending < dust, to preserve supply).
 *
 * @param ctx               DNAC context
 * @param validator_pubkey  Validator to unbond from (DNAC_PUBKEY_SIZE bytes)
 * @param amount            Principal to withdraw in raw units (> 0)
 * @param callback          Completion callback (can be NULL)
 * @param user_data         Callback user data
 * @return DNAC_SUCCESS or error code
 */
int dnac_undelegate(dnac_context_t *ctx,
                    const uint8_t *validator_pubkey,
                    uint64_t amount,
                    dnac_callback_t callback,
                    void *user_data);

/**
 * @brief Submit a VALIDATOR_UPDATE TX — change validator commission rate.
 *
 * Fee-only TX. Must be called by the validator operator (signer pubkey
 * must match an existing active validator record). An increase takes
 * effect at the next epoch boundary (>= 1 full epoch notice per Rule K);
 * a decrease is immediate and clears any pending increase. Rule K also
 * enforces freshness: the witness requires
 *   current_block - signed_at_block <= DNAC_SIGN_FRESHNESS_WINDOW
 * so the caller must populate `signed_at_block` with a recent block
 * height.
 *
 * Builder-level API takes `signed_at_block` as an explicit parameter
 * because no client-side RPC exists yet for querying the witness's
 * current block height — that ships in Phase 14. A future wrapper
 * `dnac_validator_update_auto(ctx, new_commission_bps)` will query the
 * witness internally and call this builder; the signature of this
 * function is stable for the life of the protocol.
 *
 * @param ctx                 DNAC context
 * @param new_commission_bps  New commission rate in basis points
 *                            (0..DNAC_COMMISSION_BPS_MAX == 5000)
 * @param signed_at_block     Block-height anchor for Rule K freshness
 *                            (witness rejects if the value is stale).
 *                            Must be > 0.
 * @param callback            Completion callback (can be NULL)
 * @param user_data           Callback user data
 * @return DNAC_SUCCESS or error code
 */
int dnac_validator_update(dnac_context_t *ctx,
                          uint16_t new_commission_bps,
                          uint64_t signed_at_block,
                          dnac_callback_t callback,
                          void *user_data);

/* ============================================================================
 * Stake & Delegation — Client-side Query API (Phase 7 Tasks 38, 39)
 *
 * The stubs below expose the API shape for reward + validator queries.
 * The witness-side RPC handlers land in Phase 14 (Tasks 61-63). Until
 * then these functions log a WARN and return DNAC_ERROR_NOT_IMPLEMENTED;
 * CLI + Flutter should guard on that return code when rendering UI.
 * ========================================================================== */

/* v0.16: dnac_get_pending_rewards removed with the accumulator reward
 * system. Push-settlement emits UTXOs directly at epoch boundaries, so
 * there is no "pending" balance for a client to query. */

/**
 * @brief One validator's summary, as returned by dnac_validator_list()
 *        and dnac_get_committee().
 *
 * Matches the witness-side validator record projection (see
 * dnac/include/dnac/validator.h for the authoritative struct); only
 * the fields that external callers actually need are exposed here.
 */
typedef struct {
    uint8_t  pubkey[DNAC_PUBKEY_SIZE];  /**< Dilithium5 pubkey (2592B) */
    uint64_t self_stake;                 /**< Operator's own stake (raw units) */
    uint64_t total_delegated;            /**< Sum of all delegations (raw units) */
    uint16_t commission_bps;             /**< Commission 0..DNAC_COMMISSION_BPS_MAX (5000) */
    uint8_t  status;                     /**< dnac_validator_status_t */
    uint64_t active_since_block;         /**< Block height when ACTIVE */
} dnac_validator_list_entry_t;

/**
 * @brief One active delegation made by the wallet owner, as returned by
 *        dnac_get_my_delegations().
 *
 * validator_fp is the 128-char hex SHA3-512(pubkey) fingerprint —
 * matches validator identities surfaced by dnac_validator_list() so UI
 * can correlate the two views without extra derivation.
 */
typedef struct {
    char     validator_fp[DNAC_FINGERPRINT_SIZE]; /**< 128 hex + NUL */
    uint64_t amount_raw;                           /**< Raw units (8 decimals) */
    uint64_t delegated_at_block;                   /**< Block height of DELEGATE */
} dnac_delegation_t;

/**
 * @brief Query the wallet owner's active delegations.
 *
 * Asks the witness for all rows in the `delegations` table where the
 * delegator pubkey matches this wallet's signing key. Enforced
 * server-side via C11 auth (session fingerprint == SHA3-512(pubkey)),
 * so callers cannot query other users' delegations.
 *
 * @param ctx         DNAC context
 * @param list_out    Heap-allocated array of entries (caller frees via
 *                    dnac_free_delegations())
 * @param count_out   Number of entries written (always set; 0 if empty)
 * @return DNAC_SUCCESS on success, DNAC_ERROR_NOT_INITIALIZED if the
 *         engine/singleton/identity is unavailable,
 *         DNAC_ERROR_NETWORK on witness transport failure,
 *         DNAC_ERROR_OUT_OF_MEMORY on allocation failure,
 *         DNAC_ERROR_INVALID_PARAM on null args.
 */
int dnac_get_my_delegations(dnac_context_t *ctx,
                             dnac_delegation_t **list_out,
                             int *count_out);

/** Free a heap-allocated delegations list. Safe with list == NULL. */
void dnac_free_delegations(dnac_delegation_t *list, int count);

/**
 * @brief List validators known to the witness, optionally filtered by
 *        status.
 *
 * STUB — the witness-side RPC handler lands in Phase 14 Task 63. Until
 * then this function logs a WARN, writes *count_out = 0, and returns
 * DNAC_ERROR_NOT_IMPLEMENTED. Callers should gate validator-list UI on
 * that return code.
 *
 * @param ctx            DNAC context
 * @param filter_status  Filter by dnac_validator_status_t value, or -1
 *                       to include all statuses.
 * @param out            Caller-allocated array of validator entries
 * @param max_entries    Capacity of out[] (must be > 0 when out != NULL)
 * @param count_out      Number of entries filled (always written)
 * @return DNAC_SUCCESS once wired, DNAC_ERROR_NOT_IMPLEMENTED until
 *         Phase 14, DNAC_ERROR_INVALID_PARAM on bad args
 */
int dnac_validator_list(dnac_context_t *ctx,
                        int filter_status,
                        dnac_validator_list_entry_t *out,
                        int max_entries,
                        int *count_out);

/**
 * @brief Fetch the current epoch's committee (top-N validators up to
 *        DNAC_COMMITTEE_SIZE).
 *
 * STUB — the witness-side RPC handler lands in Phase 14 Task 62. Until
 * then this function logs a WARN, writes *count_out = 0, and returns
 * DNAC_ERROR_NOT_IMPLEMENTED.
 *
 * During bootstrap the committee may be smaller than
 * DNAC_COMMITTEE_SIZE; callers must trust *count_out rather than
 * assuming a full committee.
 *
 * S3 (Ledger V2): the active set is dynamic, so the caller contract is
 * now the release ceiling. out[] holds up to DNAC_MAX_ACTIVE_VALIDATORS
 * entries (~336 KB) — HEAP-allocate it, never a stack array.
 *
 * @param ctx        DNAC context
 * @param out        Caller-allocated array of >=
 *                   DNAC_MAX_ACTIVE_VALIDATORS entries (heap)
 * @param count_out  Number of committee members returned (always
 *                   written)
 * @return DNAC_SUCCESS once wired, DNAC_ERROR_NOT_IMPLEMENTED until
 *         Phase 14, DNAC_ERROR_INVALID_PARAM on bad args
 */
int dnac_get_committee(dnac_context_t *ctx,
                       dnac_validator_list_entry_t *out,
                       int *count_out);

/* ============================================================================
 * Transaction Builder (Advanced)
 * ========================================================================== */

/**
 * @brief Create transaction builder
 *
 * For advanced use cases with multiple outputs.
 *
 * @param ctx DNAC context
 * @return Builder pointer on success, NULL on failure
 */
dnac_tx_builder_t* dnac_tx_builder_create(dnac_context_t *ctx);

/**
 * @brief Add output to transaction
 *
 * @param builder Transaction builder
 * @param output Output specification
 * @return DNAC_SUCCESS or error code
 */
int dnac_tx_builder_add_output(dnac_tx_builder_t *builder, const dnac_tx_output_t *output);

/**
 * @brief Set token for the transaction
 *
 * When set, the builder will select only UTXOs matching this token_id
 * and stamp all inputs/outputs with it. If not called (or all-zeros),
 * builds a native DNAC transaction.
 *
 * @param builder Transaction builder
 * @param token_id Token ID (DNAC_TOKEN_ID_SIZE bytes)
 * @return DNAC_SUCCESS or error code
 */
int dnac_tx_builder_set_token(dnac_tx_builder_t *builder, const uint8_t *token_id);

/**
 * @brief Build and sign transaction
 *
 * @param builder Transaction builder
 * @param tx_out Output transaction (caller must free with dnac_free_transaction)
 * @return DNAC_SUCCESS or error code
 */
int dnac_tx_builder_build(dnac_tx_builder_t *builder, dnac_transaction_t **tx_out);

/**
 * @brief Broadcast transaction
 *
 * Collects witness attestations and sends to recipient(s) via DHT.
 *
 * @param ctx DNAC context
 * @param tx Transaction to broadcast
 * @param callback Completion callback
 * @param user_data User data for callback
 * @return DNAC_SUCCESS or error code
 */
int dnac_tx_broadcast(dnac_context_t *ctx,
                      dnac_transaction_t *tx,
                      dnac_callback_t callback,
                      void *user_data);

/**
 * @brief Free transaction builder
 */
void dnac_tx_builder_free(dnac_tx_builder_t *builder);

/**
 * @brief Free transaction
 */
void dnac_free_transaction(dnac_transaction_t *tx);

/* ============================================================================
 * History Functions
 * ========================================================================== */

/**
 * @brief Get transaction history
 *
 * @param ctx DNAC context
 * @param history Output array (caller must free with dnac_free_history)
 * @param count Output count
 * @return DNAC_SUCCESS or error code
 */
int dnac_get_history(dnac_context_t *ctx, dnac_tx_history_t **history, int *count);

/**
 * @brief Free history array
 */
void dnac_free_history(dnac_tx_history_t *history, int count);

/* ============================================================================
 * Witness Functions
 * ========================================================================== */

/**
 * @brief Get list of known witness servers
 *
 * @param ctx DNAC context
 * @param servers Output array (caller must free with dnac_free_witness_list)
 * @param count Output count
 * @return DNAC_SUCCESS or error code
 */
int dnac_get_witness_list(dnac_context_t *ctx, dnac_witness_info_t **servers, int *count);

/**
 * @brief Free witness list
 */
void dnac_free_witness_list(dnac_witness_info_t *servers, int count);

/* ============================================================================
 * Token Functions
 * ========================================================================== */

/**
 * @brief Create a new token
 *
 * Legacy tx lane: pays this builder's compiled TOKEN_CREATE_FEE (10^15 raw
 * = 10M, token_create.c) and creates a new custom token. On the version-3
 * chain the creation fee is the governed chain_config parameter
 * DNAC_CFG_TOKEN_CREATE_FEE_RAW (param 6) and it is credited to the reward
 * pool, never burned (nodus_witness_rt_native.c rtn_tc_exec).
 * On success, the full supply is assigned to the creator as a genesis UTXO.
 *
 * @param ctx DNAC context
 * @param name Token name (max 32 chars)
 * @param symbol Token symbol (max 8 chars)
 * @param decimals Decimal places (0-18)
 * @param supply Total supply in smallest units
 * @return DNAC_SUCCESS or error code
 */
int dnac_token_create(dnac_context_t *ctx,
                      const char *name, const char *symbol,
                      uint8_t decimals, uint64_t supply);

/**
 * @brief Query all tokens from witness
 *
 * @param ctx DNAC context
 * @param out Output array (caller-allocated)
 * @param max Maximum entries to return
 * @param count Output count of entries written
 * @return DNAC_SUCCESS or error code
 */
int dnac_token_list(dnac_context_t *ctx, dnac_token_t *out, int max, int *count);

/**
 * @brief Query single token by ID from witness
 *
 * @param ctx DNAC context
 * @param token_id Token ID (DNAC_TOKEN_ID_SIZE bytes)
 * @param out Output token struct
 * @return DNAC_SUCCESS or error code
 */
int dnac_token_info(dnac_context_t *ctx, const uint8_t *token_id, dnac_token_t *out);

/* ============================================================================
 * Utility Functions
 * ========================================================================== */

/**
 * @brief Get error string for error code
 *
 * @param error Error code
 * @return Human-readable error string
 */
const char* dnac_error_string(int error);

#ifdef __cplusplus
}
#endif

#endif /* DNAC_H */
