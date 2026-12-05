/**
 * @file nodus/include/nodus/nodus_v2_spend.h
 * @brief The shared version-3 CORE SPEND builder — plan + build, no I/O.
 *
 * Governing records: docs/plans/2026-09-25-web-wallet-nodus-send-design.md
 * package (c2) (§0a.3, §1.3) and docs/plans/decisions/2026-09-25-web-wallet-
 * nodus-send-transport.md ("İşlem kurucu": the browser builds its SPEND with
 * the SAME C code `nodus-cli v2-envelope spend` uses, compiled to WASM — no
 * JS rewrite). This module is that code, moved out of nodus/tools/nodus-cli.c
 * unchanged in behaviour; nodus-cli now calls it.
 *
 * WHAT IT IS: pure functions over caller-supplied inputs — a coin list, the
 * recipient, the amount, the gas price, the chain id, the committed tip, the
 * ruleset identity, the signing key and a randomness source. It opens no
 * socket, reads no clock, touches no database and calls no global RNG: every
 * random byte (output seeds) comes from the caller's `rand` callback. The ONE
 * exception is outside this module's reach: qgp_dsa87_sign is HEDGED
 * (shared/crypto/sign/dsa/config.h DILITHIUM_RANDOMIZED_SIGNING,
 * dsa/sign.c randombytes) — so two builds from identical inputs carry
 * different signature bytes and therefore different wire_ids, while their
 * intent_id (authorization-independent, env_preflight.h) and every byte
 * outside the auth blob are identical.
 *
 * THE CHAIN IS THE SPECIFICATION (nodus/src/witness/nodus_witness_rt_native.c):
 * SPEND call v1 = in_count u8 (1..15) ‖ nullifiers strictly ascending ‖
 * out_count u8 ‖ out_count × 232-byte output records (rtn_xfer_section_parse,
 * rtn_spend_parse); exec rtn_xfer_exec. Widths are restated here with that
 * citation (the codec is file-local there).
 *
 * RULESET IDENTITY: the caller supplies it (nodus_v2_ruleset_id_t). A node-
 * linked caller (nodus-cli) fills it from the compiled table
 * (nodus_runtime_builtin_table); a caller that cannot link the witness (the
 * browser module) fills it with nodus_v2_ruleset_from_pins — the GENERATED
 * nodus_ruleset_pins.h (decision above, addendum 2026-09-29 "Yol 2"), whose
 * SYSTEM meter policy is rebuilt and checked against its pinned digest.
 *
 * EXTENSION: the staking builder (nodus/src/client/nodus_v2_stake.{c,h},
 * 2026-09-30) reuses nodus_v2_xfer_out_put (the SYSFUND funding leg IS a
 * transfer section), nodus_v2_env_sign_one_key (the two-pass signature,
 * any number of legs signed by one key), nodus_v2_spend_ceiling (the units
 * ceiling, with its own read count) and the pins header, which now also
 * carries the SYSTEM ruleset tuple. Genesis claims are built in the web
 * wallet module (web-wallet/crypto/nodus-send-wasm.c) and nodus-cli.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_V2_SPEND_H
#define NODUS_V2_SPEND_H

#include <stdint.h>
#include <stddef.h>

#include "dnac/env_wire.h"
#include "dnac/env_preflight.h"
#include "dnac/res_meter.h"
#include "dnac/ledger_ids.h"

#ifdef __cplusplus
extern "C" {
#endif

/* SPEND transfer-section wire widths (nodus_witness_rt_native.c:
 * RTN_SPEND_MAX_IN = 15, RTN_SPEND_OUT_LEN = 232 = fp128 + amount8 +
 * token64 + seed32). */
#define NODUS_V2_SPEND_MAX_IN    15u
#define NODUS_V2_SPEND_OUT_LEN   232u
/* The outputs THIS builder emits, at most: recipient NODUS + recipient token +
 * token change + native change (the two-asset shape; the single-asset shapes
 * emit up to 3). */
#define NODUS_V2_SPEND_MAX_OUTS  4u

/** Return codes. 0 = OK; NODUS_V2_SPEND_NONE_ELIGIBLE is a non-error
 *  answer of nodus_v2_spend_plan; every other value is a refusal. */
typedef enum {
    NODUS_V2_SPEND_OK               = 0,
    NODUS_V2_SPEND_NONE_ELIGIBLE    = 1,   /* count_all: no coin qualifies  */
    NODUS_V2_SPEND_ERR_ARG          = -1,  /* NULL / out-of-range argument  */
    NODUS_V2_SPEND_ERR_ALLOC        = -2,
    NODUS_V2_SPEND_ERR_OVERFLOW     = -3,  /* amount + fee overflows u64    */
    NODUS_V2_SPEND_ERR_NO_COIN_ALL  = -4,  /* amount_all: no coin above fee */
    NODUS_V2_SPEND_ERR_MAX_INPUTS   = -5,  /* > NODUS_V2_SPEND_MAX_IN needed */
    NODUS_V2_SPEND_ERR_INPUT_SUM    = -6,  /* selected input sum overflows  */
    NODUS_V2_SPEND_ERR_INSUFFICIENT = -7,
    NODUS_V2_SPEND_ERR_METER        = -8,  /* the metering plan refused     */
    NODUS_V2_SPEND_ERR_GAS_OVERFLOW = -9,  /* units × gas_price overflows   */
    NODUS_V2_SPEND_ERR_FEE_BELOW_GAS= -10, /* a fixed fee under the gas fee */
    NODUS_V2_SPEND_ERR_FEE_UNSETTLED= -11, /* fixed point did not converge  */
    NODUS_V2_SPEND_ERR_RANDOM       = -12, /* the rand callback failed      */
    NODUS_V2_SPEND_ERR_SHARD_DRAWS  = -13, /* no seed landed in the shard   */
    NODUS_V2_SPEND_ERR_HASH         = -14, /* SHA3 backend failure          */
    NODUS_V2_SPEND_ERR_UNITS_OVER_FEE = -15, /* built units × price > fee   */
    NODUS_V2_SPEND_ERR_ENCODE       = -16,
    NODUS_V2_SPEND_ERR_PREFLIGHT1   = -17, /* pass-1 preflight refused      */
    NODUS_V2_SPEND_ERR_SIGN         = -18,
    NODUS_V2_SPEND_ERR_PREFLIGHT2   = -19, /* pass-2 self-check refused     */
    NODUS_V2_SPEND_ERR_EXPIRY       = -20, /* expiry outside the window     */
    NODUS_V2_SPEND_ERR_DECODE       = -21, /* read-back refused the bytes   */
    NODUS_V2_SPEND_ERR_PINS         = -22, /* pins policy != pinned digest  */
    NODUS_V2_SPEND_ERR_DUP_OUTPUT   = -23, /* two outputs derived one id    */
    NODUS_V2_SPEND_ERR_PRESIGN_CHECK = -24, /* the pre-sign check refused the
                                            * unsigned bytes — NOTHING was
                                            * signed                        */
    /* HF-10 §12 (R32), generation 7 and later only: the first-native-input
     * rule (P_fee) — the first native input in ascending nullifier order must
     * cover the fee alone. Both refusals are NOT "insufficient balance": the
     * balance may well cover the amount. */
    NODUS_V2_SPEND_ERR_ONLY_SUB_FEE  = -25, /* every native coin is worth less
                                            * than the fee: nothing can pay
                                            * it, send nor consolidate      */
    NODUS_V2_SPEND_ERR_SUB_FEE_FIRST = -26, /* the balance covers the need, but
                                            * only with a coin worth less than
                                            * the fee that would sort before
                                            * every coin that can pay it     */
    NODUS_V2_SPEND_ERR_FEE_COIN      = -27  /* the envelope's first native input
                                            * does not cover its fee (P_fee).
                                            * Returned as such by the vault
                                            * builders (nodus_v2_msig_build,
                                            * nodus_v2_name_msig_build), whose
                                            * coins the caller chose. In the
                                            * spend / name / stake / evm
                                            * builders the planner makes it
                                            * unreachable; their read-back
                                            * (the same predicate on the bytes
                                            * built) would refuse BEFORE any
                                            * signature and surface as
                                            * _ERR_PRESIGN_CHECK (spend, name,
                                            * stake) or the EVM builder's
                                            * mismatch code                   */
} nodus_v2_spend_rc_t;

/** Coin-selection direction for the COVERING pick. Only today's nodus-cli
 *  rule exists: largest amount first, equal amounts by nullifier ascending.
 *  Smallest-first as the covering order is a PROPOSAL (docs/plans/
 *  decisions/2026-09-25-spend-inputs-64-smallest-first.md item 1; design §5
 *  item 13 — the operator's decision) and is refused until that decision
 *  is taken. The consolidation (nodus_v2_spend_plan, operator 2026-10-07,
 *  nodus/BUGS.md) walks coins smallest first AFTER the covering pick; it
 *  is not a selectable order. */
typedef enum {
    NODUS_V2_SPEND_ORDER_LARGEST_FIRST = 0
} nodus_v2_spend_order_t;

/** One listed coin. `nul` MUST stay the first member: nodus_v2_nul_cmp
 *  orders both a bare 64-byte nullifier array and a coin array by it. */
typedef struct {
    uint8_t  nul[64];
    uint64_t amount;
    uint8_t  kind;      /* 0 native · 1 the requested token · 2 any other */
    uint8_t  used;
} nodus_v2_coin_t;

/** One planned spend: indices into the SORTED coin array. `n_coins` is the
 *  length of the coin array the idx refer to (set by nodus_v2_spend_plan
 *  and by nodus_v2_spend_pick); nodus_v2_spend_build refuses a plan whose
 *  idx is outside [0, n_coins) before it reads any coin. A hand-built plan
 *  that never went through either has n_coins 0 and is refused by the
 *  builder. */
typedef struct {
    int      idx[NODUS_V2_SPEND_MAX_IN];
    int      n_in;
    int      n_coins;
    uint64_t native_in, token_in;
    uint64_t native_change, token_change;
} nodus_v2_spend_plan_t;

/** The ruleset identity a CORE SPEND leg is built against, and the BLOCK
 *  metering policy (the SYSTEM runtime's) its units are priced under. */
typedef struct {
    uint32_t                  core_ruleset_version;
    uint8_t                   core_ruleset_hash[DNA_ENV_RULESET_HASH_LEN];
    const dna_meter_policy_t *meter_policy;
} nodus_v2_ruleset_id_t;

/** Caller-supplied randomness: fill `len` bytes, return 0 / nonzero. */
typedef int (*nodus_v2_rand_fn)(void *ctx, uint8_t *buf, size_t len);

/** Which numbers a refusal carries (for the caller's message). */
typedef struct {
    long          k;         /* 0-based spend index (plan / build)          */
    uint64_t      fee;       /* the fee in force when it stopped            */
    uint64_t      units;     /* the largest planned / the built units       */
    uint64_t      required;  /* units × gas_price                           */
    int           pass;      /* fixed-point pass                            */
    int           n_in, n_out;
    int           leg;       /* nodus_v2_env_sign_one_key: failing leg      */
    unsigned long draws;     /* shard seed draws                            */
} nodus_v2_spend_err_t;

/* ── building blocks (also used by nodus-cli stake / token-create / msig) */

/** Ascending by the first 64 bytes (a nullifier). qsort comparator. */
int nodus_v2_nul_cmp(const void *a, const void *b);

/** Sort `coins` in place in the selection order. 0 / NODUS_V2_SPEND_ERR_ARG. */
int nodus_v2_spend_sort_coins(nodus_v2_coin_t *coins, int n_coins,
                              nodus_v2_spend_order_t order);

/** Append unused coins of `kind`, in array order, to plan->idx until their
 *  sum reaches `need`. @return 0 covered · -1 not enough coins of this kind
 *  · -2 would need more than NODUS_V2_SPEND_MAX_IN inputs in total · -3 the
 *  input sum overflows u64 · -4 `n_coins` < 0, or the plan already carries
 *  a different non-zero n_coins (its idx refer to another array; nothing
 *  is changed). On success or -1/-2/-3 the plan's n_coins is `n_coins`, so
 *  a plan made here can be passed to nodus_v2_spend_build. */
int nodus_v2_spend_pick(const nodus_v2_coin_t *coins, int n_coins,
                        uint8_t kind, uint64_t need,
                        nodus_v2_spend_plan_t *plan, uint64_t *sum_out);

/** nodus_v2_spend_pick's extra return codes of nodus_v2_spend_pick_native_fee
 *  (generation 7, the first-native-input rule): -5 every native coin is below
 *  the fee · -6 the coins cover the need but only with a sub-fee coin that
 *  would sort before every coin that can pay the fee. */
#define NODUS_V2_PICK_ONLY_SUB_FEE   (-5)
#define NODUS_V2_PICK_SUB_FEE_FIRST  (-6)

/** nodus_v2_spend_pick for the NATIVE kind under the generation-7 rule
 *  (plan §12, R32): the first native input in ascending nullifier order of
 *  the picked set must cover `fee` alone. With `gen7` 0 it IS
 *  nodus_v2_spend_pick(coins, n_coins, 0, need, plan, sum_out). With `gen7`
 *  1 the pick is that same pick unless its first native input is a sub-fee
 *  coin; then the fee-capable coin of the smallest nullifier is forced in
 *  and exactly the coins that cannot be in any valid set (worth less than
 *  the fee, sorting before it) are left out of THIS pick. `coins` are
 *  restored (only `used` is touched temporarily). @return as
 *  nodus_v2_spend_pick, plus NODUS_V2_PICK_ONLY_SUB_FEE /
 *  NODUS_V2_PICK_SUB_FEE_FIRST. */
int nodus_v2_spend_pick_native_fee(nodus_v2_coin_t *coins, int n_coins,
                                   uint64_t need, uint64_t fee, int gen7,
                                   nodus_v2_spend_plan_t *plan,
                                   uint64_t *sum_out);

/** Write ONE 232-byte transfer-section output record: owner (128 lowercase
 *  hex chars), amount u64 BE, token id (NULL = native, all-zero), seed. */
void nodus_v2_xfer_out_put(uint8_t *rec, const char *owner_hex128,
                           uint64_t amount, const uint8_t *token64,
                           const uint8_t seed32[32]);

/** The EXACT (res_max_effects, res_max_effect_bytes) of one CORE SPEND leg
 *  with n_in inputs and n_out outputs: effects = n_in + n_out + 1,
 *  bytes = 116 + 148·n_in + 432·n_out. */
void nodus_v2_spend_effect_decl(uint32_t n_in, uint32_t n_out,
                                uint32_t *effects_out, uint32_t *bytes_out);

/** The smallest res_max_total_units the chain accepts for THIS envelope and
 *  never exhausts executing it: static_units (dna_meter_plan_build under
 *  `pol`) + n_reads × w_read. Overwrites env_in->res_max_total_units
 *  (provisionally). @return 0 / -1. */
int nodus_v2_spend_ceiling(dna_env_in_t *env_in, const dna_meter_policy_t *pol,
                           uint32_t n_reads, uint64_t *ceiling_out);

/** The units a single-signer CORE SPEND of this SHAPE declares, before its
 *  coins are fixed (a zero-filled call of the same lengths). @return 0 / -1. */
int nodus_v2_spend_units_for_shape(uint32_t core_ruleset_version,
                                   const dna_meter_policy_t *pol,
                                   uint32_t alen, int n_in, int n_out,
                                   uint64_t *units_out);

/** The two-pass build of an envelope every leg of which is authorised by
 *  ONE kind-1 signer (count 1 ‖ pk ‖ sig over that leg's auth_digest):
 *  encode with zero-filled auth blobs, preflight at tip + 1, sign, re-encode,
 *  re-preflight (self-check). `auths[L]` is leg L's buffer (the SAME pointer
 *  as legs[L].auth_data), 1 + NODUS_RT_AUTH_SIGNER_LEN bytes. `pk` 2592 B,
 *  `sk` 4896 B. On OK *env_out is heap (caller frees) and `pf` holds the
 *  pass-2 commitments. `err` (may be NULL) receives the failing leg.
 *  @return NODUS_V2_SPEND_OK / _ERR_ALLOC / _ERR_ENCODE / _ERR_PREFLIGHT1 /
 *  _ERR_SIGN / _ERR_PREFLIGHT2. Compatibility: on success the bytes and the
 *  signing order are exactly as before; on a FAILED signing (_ERR_SIGN /
 *  _ERR_PREFLIGHT2 / _ERR_ENCODE after signing began) every `auths[L]` is
 *  now zeroed, where it used to be left holding whatever was written. */
int nodus_v2_env_sign_one_key(const dna_env_in_t *env_in,
                              uint8_t *const *auths,
                              const dna_env_leg_ctx_t *lctx,
                              const uint8_t chain32[DNA_CHAIN_ID_LEN],
                              uint64_t tip, const uint8_t *pk,
                              const uint8_t *sk, uint8_t **env_out,
                              size_t *env_len_out, dna_env_preflight_t *pf,
                              nodus_v2_spend_err_t *err);

/** The pre-sign check ("nothing is signed on a mismatch", operator 2026-10-22
 *  "Hiç imzalanmasın"). Called by nodus_v2_env_sign_one_key_checked with the
 *  UNSIGNED envelope — the pass-1 bytes, after the first preflight succeeded
 *  and BEFORE any signature — in which every leg's auth blob is
 *  `count 1 ‖ pk ‖ 4627 zero signature bytes`: the signer's identity is
 *  present (the builders' decoders read it from the blob), the signature is
 *  not. The bytes are a scratch copy owned by the signer; the callback must
 *  not keep them. Return 0 to proceed, non-zero to refuse. */
typedef int (*nodus_v2_presign_check_fn)(const uint8_t *unsigned_env,
                                         size_t len, void *ctx);

/** nodus_v2_env_sign_one_key with a pre-sign check. `check` NULL = exactly
 *  nodus_v2_env_sign_one_key (which is this function with a NULL check).
 *  A non-zero return of `check` returns NODUS_V2_SPEND_ERR_PRESIGN_CHECK,
 *  signs nothing, leaves every `auths[L]` buffer untouched (all zero as the
 *  caller supplied it) and leaves *env_out NULL. The signed bytes of a pass-2
 *  failure are wiped before they are freed; so are the caller's `auths[L]`
 *  once signing has begun and a later step fails (a refusal by `check`
 *  happens before any write to them and leaves them untouched). The pass-2
 *  preflight re-derives the commitments and framing; it does NOT verify
 *  the signatures (shared/dnac/env_preflight.c has no signature check).
 *  @return as nodus_v2_env_sign_one_key, plus _ERR_PRESIGN_CHECK. */
int nodus_v2_env_sign_one_key_checked(const dna_env_in_t *env_in,
                                      uint8_t *const *auths,
                                      const dna_env_leg_ctx_t *lctx,
                                      const uint8_t chain32[DNA_CHAIN_ID_LEN],
                                      uint64_t tip, const uint8_t *pk,
                                      const uint8_t *sk, uint8_t **env_out,
                                      size_t *env_len_out,
                                      dna_env_preflight_t *pf,
                                      nodus_v2_spend_err_t *err,
                                      nodus_v2_presign_check_fn check,
                                      void *check_ctx);

/* ── the ruleset identity from the generated pins header ───────────── */

/** Fill `out` from nodus_ruleset_pins.h: the CORE tuple, and the SYSTEM
 *  meter policy rebuilt into `policy_storage` (dna_meter_op_set + seal) and
 *  REFUSED unless its dna_meter_policy_digest equals the pinned digest.
 *  out->meter_policy points into policy_storage.
 *  @return NODUS_V2_SPEND_OK / _ERR_ARG / _ERR_PINS. */
int nodus_v2_ruleset_from_pins(nodus_v2_ruleset_id_t *out,
                               dna_meter_policy_t *policy_storage);

/* HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4 §1.6
 * — pins header v2 with every generation). A client asks the node
 * (dnac_ruleset_info), finds the pinned generation whose (SYSTEM, CORE)
 * tuple EQUALS the answer — never by height — and builds with it; no
 * match means the client is out of date (fail closed).
 * nodus_v2_ruleset_from_pins above is generation 1 (the offline builders
 * use it; the web wallet's networked WASM builds use the _gen form since
 * web wallet 0.1.43). */

/** Number of generations nodus_ruleset_pins.h carries (1..count). */
uint32_t nodus_v2_pins_generation_count(void);

/** One pinned generation's (SYSTEM, CORE) tuples; any out may be NULL.
 *  @return NODUS_V2_SPEND_OK / _ERR_ARG (unknown generation). */
int nodus_v2_pins_tuples(uint32_t generation, uint32_t *sys_version,
                         uint8_t sys_hash[64], uint32_t *core_version,
                         uint8_t core_hash[64]);

/** nodus_v2_ruleset_from_pins for generation `generation`.
 *  @return NODUS_V2_SPEND_OK / _ERR_ARG / _ERR_PINS. */
int nodus_v2_ruleset_from_pins_gen(uint32_t generation,
                                   nodus_v2_ruleset_id_t *out,
                                   dna_meter_policy_t *policy_storage);

/* ── HF-10 generation 7 client semantics (plan docs/plans/approved/
 *    2026-12-04-hf10.md §8.1 Z-32, §8.2 Z-22, §8.3 P_fee, §12) ──────────
 * The generation a builder works at is the one its ruleset tuple names: the
 * CORE ruleset versions of the pinned generations rise strictly with the
 * generation (nodus_ruleset_pins.h), so "generation >= 7" is "CORE version
 * >= the generation-7 CORE version". Below generation 7 every function here
 * reproduces today's bytes and today's selection. */

/** 1 when `core_ruleset_version` is the generation-7 CORE version or later. */
int nodus_v2_core_version_is_gen7(uint32_t core_ruleset_version);

/** 1 when a leg of `domain_id` (DNA_DOMAIN_SYSTEM / DNA_DOMAIN_CORE) at
 *  `ruleset_version` is judged by a generation-7 runtime. Any other domain
 *  is 0. */
int nodus_v2_leg_is_gen7(uint32_t domain_id, uint32_t ruleset_version);

/** The wire output id of a transfer-section output (Z-22, P-2).
 *  `chain32` NULL: the pre-generation-7 id SHA3-512(fp_hex ‖ seed), byte for
 *  byte. `chain32` set: SHA3-512(TAG16 "NDS.OUTID.v1" ‖ chain_id[32] ‖
 *  fp_hex[128] ‖ seed[32]), the node's nodus_rt_core_wire_out_id.
 *  @return NODUS_V2_SPEND_OK / _ERR_ARG / _ERR_HASH. */
int nodus_v2_out_id(const uint8_t fp_hex[128], const uint8_t seed[32],
                    const uint8_t *chain32, uint8_t out[64]);

/** Z-32 (P-3): SHA3-512(TAG16 "NDS.MSIGAUTH.v1" ‖ leg_auth_digest[64] ‖
 *  dcount u8 ‖ addr[64] × dcount) — the node's nodus_rt_msig_auth_digest.
 *  `dcount` 1..7. @return NODUS_V2_SPEND_OK / _ERR_ARG / _ERR_HASH. */
int nodus_v2_msig_auth_digest(const uint8_t leg_auth_digest[64],
                              uint8_t dcount, const uint8_t addr[][64],
                              uint8_t out[64]);

/** What each leg's signers sign, for the envelope `env` whose pass-1
 *  preflight is `pf`: `out[L]` (room for leg_count entries) is
 *  pf->auth_digest[L] for every kind-1 / kind-2 leg and for any leg below
 *  generation 7, and from generation 7 the descriptor-bound digest of
 *  nodus_v2_msig_auth_digest for a kind-3 leg (descriptors read from the
 *  leg's own auth blob, generation from the leg's own header). `pf` itself is
 *  not changed: the node's auth hook wants the RAW leg digest and applies the
 *  binding itself. @return NODUS_V2_SPEND_OK / _ERR_ARG / _ERR_ALLOC /
 *  _ERR_DECODE / _ERR_HASH. */
int nodus_v2_msig_sign_digests(const uint8_t *env, size_t env_len,
                               const dna_env_preflight_t *pf,
                               uint8_t (*out)[64]);

/** The id a DECODER derives for an output of a CORE leg at `core_version`:
 *  nodus_v2_out_id with `chain32` from generation 7, without it below. A
 *  generation-7 leg with `chain32` NULL is NODUS_V2_SPEND_ERR_ARG — an
 *  envelope carries no chain id, and a legacy id for a generation-7 coin
 *  would name a coin that does not exist. */
int nodus_v2_core_leg_out_id(uint32_t core_version, const uint8_t *chain32,
                             const uint8_t fp_hex[128], const uint8_t seed[32],
                             uint8_t out[64]);

/** The chain id a builder at `core_ruleset_version` mixes into output ids:
 *  `chain32` from generation 7, NULL below. */
const uint8_t *nodus_v2_out_id_chain(uint32_t core_ruleset_version,
                                     const uint8_t *chain32);

/** P_fee (Z-04, the node's nodus_rt_core_fee_coin) over a wallet's final
 *  input set: the FIRST native input in ascending nullifier order, alone,
 *  covers `fee` (amount >= fee; amount == fee holds). `coins` are the
 *  chosen inputs in any order; only kind-0 coins are native, a token input
 *  is skipped exactly as the node skips it. 1 holds / 0 does not (also when
 *  the set has no native input and fee > 0). fee 0 holds. */
int nodus_v2_fee_coin_holds(const nodus_v2_coin_t *coins,
                            const int *idx, int n, uint64_t fee);

/* ── plan ───────────────────────────────────────────────────────────── */

typedef struct {
    const nodus_v2_ruleset_id_t *rs;
    nodus_v2_spend_order_t       order;
    int      is_native;      /* 1 native · 0 the coins' kind-1 token        */
    uint64_t amount;         /* ignored under amount_all; with is_native 0
                              * the TOKEN amount                            */
    uint64_t native_amount;  /* is_native 0 only: a NODUS amount sent to the
                              * SAME recipient in the SAME spend (the two-
                              * asset shape, 0 = token only, the zero-init
                              * default). Refused with is_native 1 and with
                              * amount_all. Must equal the build request's
                              * native_amount.                              */
    int      amount_all;     /* each spend: ONE native coin minus the fee   */
    uint64_t fee;            /* the starting fee (the floor, or a fixed fee)*/
    int      fee_fixed;      /* 1 = never raised; refused when too low      */
    uint64_t gas_price;      /* 0 = the rule is off                         */
    long     count;          /* spends to plan (ignored under count_all)    */
    int      count_all;      /* one spend per eligible coin (amount_all)    */
    int      no_consolidation;  /* 0 (the zero-initialised default) = the dust
                              * sweep AND the change absorption below are
                              * ON; 1 = off, the exact pre-2026-10-07 shape */
} nodus_v2_spend_plan_req_t;

/**
 * Plan `count` INDEPENDENT spends with DISJOINT input sets from `coins`
 * (sorted in place by req->order first; the plans index the sorted array),
 * under the bounded gas-price fixed point: plan at the current fee, price
 * the largest shape, raise the fee and re-plan from scratch if needed (at
 * most 8 passes). gas_price 0: one pass. `coins[].kind` must be set by the
 * caller; `used` is overwritten.
 *
 * CONSOLIDATION (operator 2026-10-07, nodus/BUGS.md "dnac_utxo 100'den fazla…";
 * renamed and the amount threshold removed 2026-11-26).
 * Only when exactly ONE spend is planned (!count_all && count == 1) and
 * req->no_consolidation == 0, inside every fixed-point pass, before pricing:
 *  - CONSOLIDATE: after the covering pick, every unused native coin (kind 0)
 *    is visited SMALLEST amount first, equal amounts by nullifier ascending
 *    (a total order — independent of the listing order), and added while
 *    the plan has fewer than NODUS_V2_SPEND_MAX_IN inputs, whatever its
 *    amount (operator 2026-11-26, "atlamak yok": no coin is skipped for
 *    being worth less than the fee it adds; before 2026-11-26 a coin at or
 *    below the marginal fee of one more input was skipped). The fee is then
 *    priced on the consolidated shape by the fixed point; the coin's value
 *    joins the change and the fee may rise, so the change grows by the
 *    coin's amount minus any fee increase (it can shrink when the coin is
 *    worth less than the increase). The consolidated value goes to the
 *    native change (normal spend) or to the single output (amount_all).
 *    Only a coin whose addition would overflow the input sum is passed over.
 *    FALLBACK: if this plan ends in ERR_INSUFFICIENT, ERR_MAX_INPUTS,
 *    ERR_FEE_BELOW_GAS or ERR_FEE_UNSETTLED, the plan is made once more with
 *    every coin worth no more than its marginal fee left out (the pre-2026-
 *    11-26 rule), so consolidation never refuses a spend that rule could
 *    pay; any other result of the first plan is returned as it is.
 *  - ABSORB (not under fee_fixed, not under amount_all): a native change
 *    above 0 but NOT above the cost of spending it later — the marginal
 *    per-input fee of the plan's shape, or max(DNAC_MIN_FEE_RAW,
 *    NODUS_W_BASE_TX_FEE) at gas_price 0 — is dropped: no change output,
 *    its value joins the fee (*fee_out = native_in − amount for a native
 *    spend, native_in for a token spend). The fee only rises; the reduced
 *    shape is the one priced.
 * TWO-ASSET shape (is_native 0, native_amount > 0): the native pick covers
 * native_amount + fee, the token pick covers `amount`; outputs are
 * [recipient NODUS][recipient token][token change?][native change?] (2 + up
 * to 2), so the sweep and the absorption run on the SAME rules with the base
 * output count 2 instead of 1 (the marginal fee is priced on that shape; the
 * native change is the only thing swept into / absorbed; the token side is
 * never swept). Inputs stay <= NODUS_V2_SPEND_MAX_IN in total.
 * GENERATION 7 (req->rs->core_ruleset_version >= the generation-7 CORE
 * version; HF-10 plan §12, R32, operator "a" 2026-12-04): every plan's FINAL
 * input set — after the covering pick, the consolidation, the absorption
 * and the fee fixed point — has its first native input in ascending
 * nullifier order cover the final fee (the returned *fee_out) ALONE, the
 * node's P_fee. The plan is made exactly as before; only when its first
 * native input is a coin worth less than the fee is it made again with the
 * fee-capable coin of the smallest nullifier forced in and exactly the coins
 * that cannot be in any valid set (worth less than the fee and sorting
 * before it) left out of THIS plan — never a coin for its low value, and a
 * left-out coin stays in the wallet. The change absorption is skipped when
 * it would raise the fee past the first input. Refusals that are NOT
 * "insufficient": NODUS_V2_SPEND_ERR_ONLY_SUB_FEE (no coin can pay the fee)
 * and NODUS_V2_SPEND_ERR_SUB_FEE_FIRST (the balance covers the need only
 * with a coin that would sort before every fee-capable coin). Below
 * generation 7 nothing here changes.
 * With count > 1 neither runs: the input sets must stay disjoint, later
 * spends must not be starved, and the batch shares ONE fee. Under fee_fixed
 * consolidation still runs; a consolidated shape the fixed fee cannot pay
 * goes to the FALLBACK above, and only if that shape too exceeds the fixed
 * fee is the spend refused (NODUS_V2_SPEND_ERR_FEE_BELOW_GAS) — the fee is
 * never lowered.
 * @param plans_out  heap array (caller frees) of *count_out plans
 * @param fee_out    the ONE fee every planned spend pays
 * @return NODUS_V2_SPEND_OK, NODUS_V2_SPEND_NONE_ELIGIBLE (count_all and no
 *         coin qualifies; nothing allocated), or a refusal with `err` set.
 */
int nodus_v2_spend_plan(const nodus_v2_spend_plan_req_t *req,
                        nodus_v2_coin_t *coins, int n_coins,
                        nodus_v2_spend_plan_t **plans_out, long *count_out,
                        uint64_t *fee_out, nodus_v2_spend_err_t *err);

/* ── build + read-back ──────────────────────────────────────────────── */

/** A CORE SPEND envelope read back from its bytes (self-consistent decode:
 *  this module's layout, not the chain's rtn_xfer_section_parse). */
typedef struct {
    uint64_t expiry_height;
    uint64_t fee;
    uint64_t units;                    /* res_max_total_units              */
    uint32_t ruleset_version;
    uint32_t effects, effect_bytes;    /* the leg's declaration            */
    int      n_in;
    uint8_t  in_nul[NODUS_V2_SPEND_MAX_IN][64];
    int      n_out;                    /* out[0] = recipient, then change  */
    char     out_owner[NODUS_V2_SPEND_MAX_OUTS][129];
    uint64_t out_amount[NODUS_V2_SPEND_MAX_OUTS];
    uint8_t  out_token[NODUS_V2_SPEND_MAX_OUTS][64];
    uint8_t  out_id[NODUS_V2_SPEND_MAX_OUTS][64]; /* SHA3-512(owner‖seed)  */
    /* Derived from the outputs above (no extra wire data). The recipient
     * outputs come first: ONE (native send, or token send) or TWO — out[0] a
     * native output followed by out[1] a non-native one (the two-asset
     * shape). Every later output is change: a native one (token id all
     * zero) or a token one. */
    int      n_recipient_out;          /* 1 or 2                           */
    uint64_t native_change;            /* the native change output, 0 = none */
    uint64_t token_change;             /* the token change output, 0 = none  */
} nodus_v2_spend_decoded_t;

/** Decode a one-leg CORE SPEND envelope built by this module. Refuses any
 *  other shape (leg count, domain, op, access mode, lengths, input order,
 *  owner hex, zero amount, more than NODUS_V2_SPEND_MAX_OUTS outputs).
 *  @return NODUS_V2_SPEND_OK / _ERR_ARG / _ERR_DECODE / _ERR_HASH. */
int nodus_v2_spend_decode(const uint8_t *env, size_t env_len,
                          nodus_v2_spend_decoded_t *out);

/** nodus_v2_spend_decode with the chain id: from generation 7 (the leg's own
 *  ruleset version) the derived out_id[] are the Z-22 ids that mix `chain32`
 *  in (nodus_v2_out_id); below it they are the pre-generation-7 ids and
 *  `chain32` is ignored. A generation-7 envelope with `chain32` NULL is
 *  NODUS_V2_SPEND_ERR_ARG (nodus_v2_core_leg_out_id): an envelope does not
 *  carry its chain id. nodus_v2_spend_decode (no chain id) is this with
 *  NULL, so it refuses a generation-7 envelope. */
int nodus_v2_spend_decode_ex(const uint8_t *env, size_t env_len,
                             const uint8_t *chain32,
                             nodus_v2_spend_decoded_t *out);

typedef struct {
    const nodus_v2_ruleset_id_t *rs;
    const uint8_t *chain32;          /* DNA_CHAIN_ID_LEN bytes              */
    uint64_t       tip;              /* committed tip (>= 1); preflight at
                                      * tip + 1                             */
    uint64_t       expiry_height;    /* (tip, tip + NODUS_CMT_APP_MAX_EXPIRY_
                                      * AHEAD]; signed, fixed before signing*/
    const uint8_t *pk;               /* sender ML-DSA-87 pk, 2592 B: signer
                                      * and owner of every input            */
    const uint8_t *sk;               /* 4896 B                              */
    const uint8_t *to_fp;            /* recipient fingerprint, 64 raw bytes */
    const uint8_t *token;            /* NULL = native; else 64-byte id      */
    uint64_t       amount;           /* ignored under amount_all; with a
                                      * token, the TOKEN amount             */
    uint64_t       native_amount;    /* token != NULL only: the NODUS amount
                                      * paid to the same recipient in the
                                      * same spend (0 = token-only, the
                                      * zero-init default). The envelope's
                                      * outputs are then [recipient NODUS]
                                      * [recipient token][token change?]
                                      * [native change?]. Refused with
                                      * token NULL and with amount_all.     */
    int            amount_all;       /* send = the plan's native_in − fee   */
    uint64_t       fee;              /* the plan's fee                      */
    uint64_t       gas_price;        /* 0 = rule off                        */
    const nodus_v2_coin_t       *coins;  /* the array the plan indexes      */
    const nodus_v2_spend_plan_t *plan;
    nodus_v2_rand_fn rand;           /* output seeds — never a global RNG   */
    void            *rand_ctx;
    uint64_t       shard_m, shard_i; /* shard_m <= 1: no constraint; else
                                      * every output id's first 8 bytes (BE)
                                      * mod shard_m == shard_i, by re-drawing
                                      * its seed (at most 64·m + 64 draws)  */
} nodus_v2_spend_build_req_t;

typedef struct {
    uint8_t                 *env;    /* heap; nodus_v2_spend_built_free     */
    size_t                   env_len;
    uint8_t                  wire_id[64];
    uint8_t                  intent_id[64];
    nodus_v2_spend_decoded_t dec;    /* read back from `env`                */
} nodus_v2_spend_built_t;

/**
 * Build, sign and self-check ONE CORE SPEND envelope from one plan. The
 * request's exact read-back predicate (shape, recipient outputs, change
 * owned by the sender, per-kind input sums, input set, fee / expiry /
 * ruleset / units) runs on the UNSIGNED bytes BEFORE any signature
 * (nodus_v2_env_sign_one_key_checked: a mismatch returns
 * NODUS_V2_SPEND_ERR_PRESIGN_CHECK and signs nothing) and AGAIN on the signed
 * bytes (a mismatch returns NODUS_V2_SPEND_ERR_DECODE and the signed buffer
 * is wiped). A plan whose n_in is out of range or whose idx[j] is outside
 * [0, plan->n_coins) is refused with NODUS_V2_SPEND_ERR_ARG before any coin
 * is read. Neither check judges the signature itself: preflight pass 2 does
 * not verify signatures.
 * @return NODUS_V2_SPEND_OK or a refusal (`err` may be NULL).
 */
int nodus_v2_spend_build(const nodus_v2_spend_build_req_t *req,
                         nodus_v2_spend_built_t *out,
                         nodus_v2_spend_err_t *err);

/** Free what nodus_v2_spend_build allocated inside `b`. NULL-safe. */
void nodus_v2_spend_built_free(nodus_v2_spend_built_t *b);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_V2_SPEND_H */
