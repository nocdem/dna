/**
 * @file nodus/src/client/nodus_v2_spend.c
 * @brief The shared version-3 CORE SPEND builder (package (c2)) — see
 *        nodus/include/nodus/nodus_v2_spend.h for the contract.
 *
 * Moved out of nodus/tools/nodus-cli.c (`v2-envelope spend`: the
 * T6_SPEND_* widths, t6_coin_t, t6_nul_cmp, t6_xfer_out_put,
 * t6_env_sign_one_key, t6_spend_plan_t, t6_coin_cmp, t6_spend_pick,
 * t6_spend_effect_decl, t6_spend_ceiling, t6_spend_units_for_shape, and the
 * plan / build loops of cmd_v2_spend). The arithmetic, the selection order,
 * the call layout, the leg header and the order of random draws are the
 * CLI's, unchanged; what changed is the surface: no printing (every refusal
 * is a code plus the numbers in nodus_v2_spend_err_t, the CLI prints), no
 * network, and the randomness source and the ruleset identity are inputs.
 * Since 2026-10-07 (operator, nodus/BUGS.md) a single-spend plan also
 * sweeps dust coins smallest first and folds a change not worth a later
 * input into the fee (nodus_v2_spend.h, nodus_v2_spend_plan;
 * req->no_consolidation restores the CLI's original shape).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus/nodus_v2_spend.h"
#include "nodus/nodus_ruleset_pins.h"
#include "nodus/nodus_types.h"             /* NODUS_CMT_APP_MAX_EXPIRY_AHEAD */
#include "witness/nodus_witness_runtime.h" /* NODUS_RT_* auth / record widths,
                                            * DNA_CORERULE_SPEND — header
                                            * constants only, no witness link */
#include "dnac/effect_wire.h"
#include "dnac/dnac.h"                     /* DNAC_MIN_FEE_RAW              */
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"
#include "crypto/utils/qgp_fingerprint.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */

/* shared/crypto/utils/qgp_platform.h:152 — a wipe the optimizer may not drop
 * (declared here as nodus_client.c does; the web-wallet wasm build defines it
 * in nodus-send-wasm.c) */
extern void qgp_secure_memzero(void *ptr, size_t len);

/* ML-DSA-87 sizes the kind-1 auth blob carries (pk ‖ sig, the
 * NODUS_RT_AUTH_SIGNER_LEN split). */
#define V2S_PK_LEN   2592u
#define V2S_SIG_LEN  4627u
_Static_assert(V2S_PK_LEN + V2S_SIG_LEN == NODUS_RT_AUTH_SIGNER_LEN,
               "the kind-1 signer record is pk ‖ sig");

/* One single-signer kind-1 auth blob: count u8 = 1 ‖ pk ‖ sig. */
#define V2S_AUTH_LEN (1u + NODUS_RT_AUTH_SIGNER_LEN)

/* The largest shape this builder can emit (15 inputs, 3 outputs) stays
 * inside the metering plan's declaration caps (res_meter.h:
 * res_max_effects <= DNA_EFFECT_MAX_COUNT, res_max_effect_bytes <=
 * DNA_EFFECT_MAX_TOTAL_LEN). */
_Static_assert(NODUS_V2_SPEND_MAX_IN + NODUS_V2_SPEND_MAX_OUTS + 1u <=
                   (unsigned)DNA_EFFECT_MAX_COUNT,
               "SPEND effect count exceeds the effect codec cap");
_Static_assert((unsigned)DNA_EFFECT_FIXED_HEAD +
                   (unsigned)DNA_EFFECT_RECORD_LEN *
                       (NODUS_V2_SPEND_MAX_IN + NODUS_V2_SPEND_MAX_OUTS + 1u) +
                   NODUS_V2_SPEND_MAX_OUTS * (64u + NODUS_RT_CORE_UTXO_REC_LEN) +
                   (1u + 8u) + NODUS_V2_SPEND_MAX_IN * 64u <=
                   DNA_EFFECT_MAX_TOTAL_LEN,
               "SPEND result length exceeds the effect codec cap");

static void err_reset(nodus_v2_spend_err_t *err) {
    if (err) memset(err, 0, sizeof(*err));
}

/* ── building blocks ────────────────────────────────────────────────── */

int nodus_v2_nul_cmp(const void *a, const void *b) {
    return memcmp(a, b, 64);
}

/* Largest amount first; equal amounts by nullifier ascending — a TOTAL
 * order (nullifiers are distinct rows), so the selection is a pure
 * function of the listing whatever order the server returned it in. */
static int coin_cmp_largest_first(const void *a, const void *b) {
    const nodus_v2_coin_t *x = (const nodus_v2_coin_t *)a;
    const nodus_v2_coin_t *y = (const nodus_v2_coin_t *)b;
    if (x->amount != y->amount) return x->amount > y->amount ? -1 : 1;
    return memcmp(x->nul, y->nul, 64);
}

int nodus_v2_spend_sort_coins(nodus_v2_coin_t *coins, int n_coins,
                              nodus_v2_spend_order_t order) {
    if (n_coins < 0 || (n_coins > 0 && !coins))
        return NODUS_V2_SPEND_ERR_ARG;
    if (order != NODUS_V2_SPEND_ORDER_LARGEST_FIRST)
        return NODUS_V2_SPEND_ERR_ARG;          /* see the enum's comment */
    if (n_coins > 1)
        qsort(coins, (size_t)n_coins, sizeof(*coins), coin_cmp_largest_first);
    return NODUS_V2_SPEND_OK;
}

int nodus_v2_spend_pick(const nodus_v2_coin_t *coins, int n_coins,
                        uint8_t kind, uint64_t need,
                        nodus_v2_spend_plan_t *plan, uint64_t *sum_out) {
    uint64_t sum = 0;
    /* The plan's idx index THIS array: record its length so the builder
     * can range-check them. A plan already bound to a different array is
     * refused, never re-bound. */
    if (n_coins < 0 || (plan->n_coins != 0 && plan->n_coins != n_coins))
        return -4;
    plan->n_coins = n_coins;
    for (int i = 0; i < n_coins && sum < need; i++) {
        if (coins[i].used || coins[i].kind != kind) continue;
        if (plan->n_in >= (int)NODUS_V2_SPEND_MAX_IN) return -2;
        if (sum > UINT64_MAX - coins[i].amount) return -3;
        plan->idx[plan->n_in++] = i;
        sum += coins[i].amount;
    }
    *sum_out = sum;
    return sum >= need ? 0 : -1;
}

/* Output record layout (NODUS_V2_SPEND_OUT_LEN = 232 bytes):
 *   [0..127]   owner fingerprint, 128 lowercase-hex chars (NOT raw — the
 *              chain checks rtn_hex_lower_ok)
 *   [128..135] amount u64 BE (>= 1)
 *   [136..199] token id, 64 bytes (NULL = all-zero = native)
 *   [200..231] seed, 32 bytes — output id = SHA3-512(owner_hex ‖ seed)
 *              (rtn_out_ids) */
void nodus_v2_xfer_out_put(uint8_t *rec, const char *owner_hex128,
                           uint64_t amount, const uint8_t *token64,
                           const uint8_t seed32[32]) {
    memcpy(rec, owner_hex128, 128);
    for (int i = 0; i < 8; i++)
        rec[128 + i] = (uint8_t)(amount >> (56 - 8 * i));
    if (token64) memcpy(rec + 136, token64, 64);
    else         memset(rec + 136, 0, 64);
    memcpy(rec + 200, seed32, 32);
}

/* The EXACT per-leg effect declaration (res_max_effects,
 * res_max_effect_bytes) of ONE CORE SPEND leg with n_in inputs and
 * n_out outputs — what the chain's SPEND executor emits and what the
 * meter charges, not a ceiling guess:
 *
 * EFFECTS (rtn_xfer_exec, nodus_witness_rt_native.c:1639-1771; the
 * result is built at :1727-1767; SPEND = burn_amount 0, is_burn false):
 *   - n_out CREATEs, one per output (:1734-1741): key 64 (the output
 *     nullifier), value RTN_UTXO_REC_LEN = 284 (:1010; set by
 *     rtn_utxo_create_eff :1563-1564; exported as
 *     NODUS_RT_CORE_UTXO_REC_LEN, nodus_witness_runtime.h);
 *   - exactly ONE reward-pool SET (:1752-1757, rtn_supply_add_eff
 *     :1598-1599): key 1 (the selector), value 8 (the counter). It is
 *     emitted UNCONDITIONALLY for a SPEND — there is no fee == 0 branch,
 *     and a fee below DNAC_MIN_FEE_RAW / NODUS_W_BASE_TX_FEE is refused
 *     before it (:1698-1700), so fee > 0 is not a term here;
 *   - n_in DELETEs, one per input (:1758-1764, rtn_utxo_delete_eff
 *     :1617-1618): key 64 (the input nullifier), value 0.
 *   The burned-counter SET (:1746-1751) is BURN-only.
 * (Line numbers as cited when this lived in nodus-cli.c; they are not
 * re-verified by the move.)
 *
 * BYTES = the canonical encoded result length — res_meter.h "effect
 * bytes" is the full effect_wire encoding, and dna_meter_charge_effects
 * recomputes it as head + count × record + Σ key_len + Σ value_len
 * (res_meter.c). effect_wire.h layout: DNA_EFFECT_FIXED_HEAD 23,
 * DNA_EFFECT_RECORD_LEN 84 per effect, then every key and value blob with
 * no padding. So:
 *   effects = n_in + n_out + 1
 *   bytes   = 23 + 84·effects + n_out·(64 + 284) + (1 + 8) + n_in·64
 *           = 116 + 148·n_in + 432·n_out
 * e.g. 1-in/1-out: 3 effects, 696 bytes. Every term is a fixed-size
 * field, so the bound is EXACT, never short. The charge gate rejects
 * only actual > declared (res_meter.c): exact equality passes, an
 * under-declaration fails the transaction at charge time (after CheckTx
 * admitted it). test_v2_native.c test_spend_effect_decl restates this
 * formula independently and pins it against the real runtime (hook-level
 * equality, block-level: the exact declaration commits, one effect or one
 * byte short rejects). */
void nodus_v2_spend_effect_decl(uint32_t n_in, uint32_t n_out,
                                uint32_t *effects_out, uint32_t *bytes_out) {
    const uint32_t effects = n_in + n_out + 1u;
    *effects_out = effects;
    *bytes_out = (uint32_t)DNA_EFFECT_FIXED_HEAD +
                 (uint32_t)DNA_EFFECT_RECORD_LEN * effects +
                 n_out * (64u + NODUS_RT_CORE_UTXO_REC_LEN) +
                 (1u + 8u) +
                 n_in * 64u;
}

/* The smallest res_max_total_units the chain will accept for THIS
 * envelope AND never exhaust while executing it:
 *   ceiling = static_units(envelope) + n_reads × w_read
 * static_units is computed by the metering module itself
 * (dna_meter_plan_build, shared/dnac/res_meter.c — w_base + Σ w_op +
 * w_callbyte·call_len + w_authbyte·auth_len + w_effect·res_max_effects +
 * w_effectbyte·res_max_effect_bytes) under the BLOCK policy, which is the
 * SYSTEM runtime's compiled meter_policy (nodus_witness_v2_apply.c
 * `ctx->policy = sys->rt->meter_policy`), so no weight is restated here.
 * Execution charges the fixed part (≤ static), the actual effect count
 * and bytes (≤ the declared per-leg ceilings — res_meter.h "Declared
 * per-leg ceilings gate it"), and ONE w_read per mediated read (charged
 * against the SAME global ceiling — res_meter.c meter_charge "consumed
 * never crosses the reserved ceiling"); a SPEND makes in_count + 1 reads
 * (nodus_witness_rt_native.c). The read term is added explicitly rather
 * than trusting the effect-byte slack to absorb it. */
int nodus_v2_spend_ceiling(dna_env_in_t *env_in, const dna_meter_policy_t *pol,
                           uint32_t n_reads, uint64_t *ceiling_out) {
    size_t len = 0, used = 0;
    if (!env_in || !pol || !ceiling_out ||
        dna_env_encoded_size(env_in->legs, env_in->leg_count, &len) != 0)
        return -1;
    uint8_t *buf = malloc(len);
    dna_meter_plan_t *plan = calloc(1, sizeof(*plan));
    dna_env_view_t *view = calloc(1, sizeof(*view));
    int rc = -1;
    /* provisional: plan_build only checks static_total <= this value */
    env_in->res_max_total_units = UINT64_MAX;
    if (buf && plan && view &&
        dna_env_encode(env_in, buf, len, &used) == 0 && used == len &&
        dna_env_decode(buf, len, view) == 0 &&
        dna_meter_plan_build(pol, view, plan) == DNA_METER_OK &&
        (plan->w_read == 0 || n_reads <= UINT64_MAX / plan->w_read) &&
        plan->static_total <= UINT64_MAX - (uint64_t)n_reads * plan->w_read) {
        *ceiling_out = plan->static_total + (uint64_t)n_reads * plan->w_read;
        rc = 0;
    }
    free(view);
    free(plan);
    free(buf);
    return rc;
}

/* HF-1 — the res_max_total_units a CORE SPEND envelope of THIS SHAPE
 * (n_in inputs, n_out outputs) will declare, computed BEFORE its coins
 * are fixed, so the gas-price fee can be known while planning.
 *
 * The ceiling nodus_v2_spend_ceiling derives is a function of the
 * envelope's LENGTHS and DECLARATIONS only — call_len = 2 + 64·n_in +
 * 232·n_out, auth_len, the leg's exact effect declaration and the
 * fixed-width header fields (expiry, fee and units are u64s whatever
 * their value) — never of the nullifier, owner, amount or seed bytes. So
 * a zero-filled call of the same shape prices exactly what the real build
 * prices; the build re-derives its own units and checks them against the
 * planned fee anyway. */
int nodus_v2_spend_units_for_shape(uint32_t core_ruleset_version,
                                   const dna_meter_policy_t *pol,
                                   uint32_t alen, int n_in, int n_out,
                                   uint64_t *units_out) {
    if (n_in < 1 || n_in > (int)NODUS_V2_SPEND_MAX_IN ||
        n_out < 1 || n_out > (int)NODUS_V2_SPEND_MAX_OUTS)
        return -1;
    size_t call_len = 2 + (size_t)n_in * 64 +
                      (size_t)n_out * NODUS_V2_SPEND_OUT_LEN;
    uint8_t *call = calloc(1, call_len);
    uint8_t *auth = calloc(1, alen);
    int rc = -1;
    if (call && auth) {
        call[0] = (uint8_t)n_in;
        call[1 + (size_t)n_in * 64] = (uint8_t)n_out;
        dna_env_leg_in_t leg;
        memset(&leg, 0, sizeof(leg));
        leg.hdr.domain_id       = DNA_DOMAIN_CORE;
        leg.hdr.runtime_op      = DNA_CORERULE_SPEND;
        leg.hdr.ruleset_version = core_ruleset_version;
        leg.hdr.access_mode     = DNA_ENV_ACCESS_INVOKE;
        leg.hdr.auth_kind       = NODUS_RT_AUTHKIND_DSA87_MULTI_V1;
        leg.hdr.call_len        = (uint32_t)call_len;
        leg.hdr.auth_len        = alen;
        nodus_v2_spend_effect_decl((uint32_t)n_in, (uint32_t)n_out,
                                   &leg.hdr.res_max_effects,
                                   &leg.hdr.res_max_effect_bytes);
        leg.call_data = call;
        leg.auth_data = auth;
        dna_env_in_t env_in;
        memset(&env_in, 0, sizeof(env_in));
        env_in.leg_count = 1;
        env_in.legs      = &leg;
        rc = nodus_v2_spend_ceiling(&env_in, pol, (uint32_t)n_in + 1u,
                                    units_out);
    }
    free(auth);
    free(call);
    return rc;
}

/* Encode with each leg's auth blob zero-filled at its FINAL length
 * (auth_len is committed, so the digest cannot depend on the signature
 * bytes), preflight at tip + 1 to derive every auth_digest, sign,
 * re-encode (same lengths ⇒ same digests), re-preflight as a self-check. */
/* The scratch copy the pre-sign check sees: the pass-1 bytes with every
 * leg's auth blob set to `count 1 ‖ pk` (the signature bytes stay zero), the
 * same identity the signed envelope will carry. The builders' decoders read
 * the signer from the blob (name / stake), so without it the unsigned bytes
 * would not decode. The auth digest does not depend on the blob's content
 * (only its committed length), so nothing the preflight derived changes.
 * The caller's own auth buffers are NOT touched. 0 / NODUS_V2_SPEND_ERR_*. */
static int presign_view_check(const uint8_t *env_bytes, size_t env_len,
                              uint16_t leg_count, const uint8_t *pk,
                              nodus_v2_presign_check_fn check, void *ctx) {
    dna_env_view_t *v = calloc(1, sizeof(*v));
    uint8_t *scratch = malloc(env_len);
    int rc = NODUS_V2_SPEND_ERR_ALLOC;
    if (!v || !scratch) goto done;
    rc = NODUS_V2_SPEND_ERR_ENCODE;
    if (dna_env_decode(env_bytes, env_len, v) != 0 || v->leg_count != leg_count)
        goto done;
    memcpy(scratch, env_bytes, env_len);
    for (uint16_t L = 0; L < leg_count; L++) {
        if (v->leg[L].auth_len != V2S_AUTH_LEN) goto done;
        uint8_t *a = scratch + v->auth_off[L];
        a[0] = 1;
        memcpy(a + 1, pk, V2S_PK_LEN);
    }
    rc = check(scratch, env_len, ctx) == 0 ? NODUS_V2_SPEND_OK
                                           : NODUS_V2_SPEND_ERR_PRESIGN_CHECK;
done:
    if (scratch) qgp_secure_memzero(scratch, env_len);
    free(scratch);
    free(v);
    return rc;
}

int nodus_v2_env_sign_one_key(const dna_env_in_t *env_in,
                              uint8_t *const *auths,
                              const dna_env_leg_ctx_t *lctx,
                              const uint8_t chain32[DNA_CHAIN_ID_LEN],
                              uint64_t tip, const uint8_t *pk,
                              const uint8_t *sk, uint8_t **env_out,
                              size_t *env_len_out, dna_env_preflight_t *pf,
                              nodus_v2_spend_err_t *err) {
    return nodus_v2_env_sign_one_key_checked(env_in, auths, lctx, chain32, tip,
                                             pk, sk, env_out, env_len_out, pf,
                                             err, NULL, NULL);
}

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
                                      void *check_ctx) {
    if (!env_in || !auths || !lctx || !chain32 || !pk || !sk || !env_out ||
        !env_len_out || !pf)
        return NODUS_V2_SPEND_ERR_ARG;
    *env_out = NULL;
    *env_len_out = 0;
    size_t env_len = 0;
    if (dna_env_encoded_size(env_in->legs, env_in->leg_count, &env_len) != 0)
        return NODUS_V2_SPEND_ERR_ENCODE;
    uint8_t *env_bytes = malloc(env_len);
    if (!env_bytes) return NODUS_V2_SPEND_ERR_ALLOC;

    int rc = NODUS_V2_SPEND_ERR_ENCODE;
    int signing = 0;     /* set once any auth buffer may hold a signature */
    size_t used = 0;
    if (dna_env_encode(env_in, env_bytes, env_len, &used) != 0 ||
        used != env_len) goto fail;
    if (dna_env_preflight(env_bytes, env_len, chain32, tip + 1, lctx,
                          env_in->leg_count, pf) != DNA_ENV_PF_OK) {
        rc = NODUS_V2_SPEND_ERR_PREFLIGHT1;
        goto fail;
    }

    /* "nothing is signed on a mismatch": the caller's predicate runs on the
     * unsigned bytes before the first qgp_dsa87_sign */
    if (check) {
        rc = presign_view_check(env_bytes, env_len, env_in->leg_count, pk,
                                check, check_ctx);
        if (rc != NODUS_V2_SPEND_OK) goto fail;
        rc = NODUS_V2_SPEND_ERR_ENCODE;
    }

    signing = 1;
    for (uint16_t L = 0; L < env_in->leg_count; L++) {
        uint8_t *ab = auths[L];
        ab[0] = 1;
        memcpy(ab + 1, pk, V2S_PK_LEN);
        size_t sl = 0;
        if (qgp_dsa87_sign(ab + 1 + V2S_PK_LEN, &sl, pf->auth_digest[L],
                           64, sk) != 0 ||
            sl != V2S_SIG_LEN) {
            if (err) err->leg = (int)L;
            rc = NODUS_V2_SPEND_ERR_SIGN;
            goto fail;
        }
    }

    rc = NODUS_V2_SPEND_ERR_ENCODE;
    if (dna_env_encode(env_in, env_bytes, env_len, &used) != 0 ||
        used != env_len) goto fail;
    if (dna_env_preflight(env_bytes, env_len, chain32, tip + 1, lctx,
                          env_in->leg_count, pf) != DNA_ENV_PF_OK) {
        rc = NODUS_V2_SPEND_ERR_PREFLIGHT2;
        goto fail;
    }
    *env_out = env_bytes;
    *env_len_out = env_len;
    return NODUS_V2_SPEND_OK;

fail:
    /* a refused buffer may carry signatures: wipe before free, and the
     * caller's auth blobs that the signing loop wrote into */
    qgp_secure_memzero(env_bytes, env_len);
    free(env_bytes);
    if (signing)
        for (uint16_t L = 0; L < env_in->leg_count; L++)
            qgp_secure_memzero(auths[L], V2S_AUTH_LEN);
    return rc;
}

/* ── the ruleset identity from the generated pins header ───────────── */

/* HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4 §1.6
 * — pins header v2): one generation's pinned values. Generation 1 is the
 * unprefixed NODUS_PIN_* set, generation g > 1 the NODUS_PIN_G<g>_* set;
 * the policy SHAPE (seven scalar weights + the byte bound) is the same
 * layout in every generation. */
typedef struct {
    uint32_t       core_version;
    const uint8_t *core_hash;
    uint32_t       sys_version;
    const uint8_t *sys_hash;
    uint32_t       pol_version;
    uint64_t       w[7];                /* base callbyte authbyte effect
                                         * effectbyte read write          */
    uint64_t       max_env_bytes;
    uint32_t       n_ops;
    const uint32_t *ops;
    const uint64_t *wts;
    const uint8_t  *digest;
} pins_gen_t;

static const uint8_t PG1_CORE[64] = NODUS_PIN_CORE_RULESET_HASH_INIT;
static const uint8_t PG1_SYS[64]  = NODUS_PIN_SYS_RULESET_HASH_INIT;
static const uint32_t PG1_OPS[NODUS_PIN_SYS_METER_OP_COUNT] =
    NODUS_PIN_SYS_METER_OPS_INIT;
static const uint64_t PG1_WTS[NODUS_PIN_SYS_METER_OP_COUNT] =
    NODUS_PIN_SYS_METER_OP_WEIGHTS_INIT;
static const uint8_t PG1_DIG[64] = NODUS_PIN_SYS_METER_POLICY_DIGEST_INIT;
static const uint8_t PG2_CORE[64] = NODUS_PIN_G2_CORE_RULESET_HASH_INIT;
static const uint8_t PG2_SYS[64]  = NODUS_PIN_G2_SYS_RULESET_HASH_INIT;
static const uint32_t PG2_OPS[NODUS_PIN_G2_SYS_METER_OP_COUNT] =
    NODUS_PIN_G2_SYS_METER_OPS_INIT;
static const uint64_t PG2_WTS[NODUS_PIN_G2_SYS_METER_OP_COUNT] =
    NODUS_PIN_G2_SYS_METER_OP_WEIGHTS_INIT;
static const uint8_t PG2_DIG[64] = NODUS_PIN_G2_SYS_METER_POLICY_DIGEST_INIT;
/* Nodus EVM — the EVM generation (SYSTEM v8 / CORE v6): after its edge every
 * SYSTEM / CORE envelope names these tuples, so a pins client (the web
 * wallet) carries them to keep building there. */
static const uint8_t PG3_CORE[64] = NODUS_PIN_G3_CORE_RULESET_HASH_INIT;
static const uint8_t PG3_SYS[64]  = NODUS_PIN_G3_SYS_RULESET_HASH_INIT;
static const uint32_t PG3_OPS[NODUS_PIN_G3_SYS_METER_OP_COUNT] =
    NODUS_PIN_G3_SYS_METER_OPS_INIT;
static const uint64_t PG3_WTS[NODUS_PIN_G3_SYS_METER_OP_COUNT] =
    NODUS_PIN_G3_SYS_METER_OP_WEIGHTS_INIT;
static const uint8_t PG3_DIG[64] = NODUS_PIN_G3_SYS_METER_POLICY_DIGEST_INIT;
/* Storage reward v1 — GEN_STORAGE (SYSTEM v9 / CORE v7), the same reason.
 * nodus_ruleset_pins.h carries the generator's output over the
 * STORAGE-ORACLE pins (shared/dnac/tests/storage_oracle.py). */
static const uint8_t PG4_CORE[64] = NODUS_PIN_G4_CORE_RULESET_HASH_INIT;
static const uint8_t PG4_SYS[64]  = NODUS_PIN_G4_SYS_RULESET_HASH_INIT;
static const uint32_t PG4_OPS[NODUS_PIN_G4_SYS_METER_OP_COUNT] =
    NODUS_PIN_G4_SYS_METER_OPS_INIT;
static const uint64_t PG4_WTS[NODUS_PIN_G4_SYS_METER_OP_COUNT] =
    NODUS_PIN_G4_SYS_METER_OP_WEIGHTS_INIT;
static const uint8_t PG4_DIG[64] = NODUS_PIN_G4_SYS_METER_POLICY_DIGEST_INIT;
/* HF-7 — GEN_ROOTS (SYSTEM v11 / CORE v10, the generation-4 descriptors
 * with only the ruleset version bumped), the same reason. The generator's
 * output equals the independent oracle's R1 / R2 / C1
 * (shared/dnac/tests/hf7_vote_oracle.py). */
static const uint8_t PG5_CORE[64] = NODUS_PIN_G5_CORE_RULESET_HASH_INIT;
static const uint8_t PG5_SYS[64]  = NODUS_PIN_G5_SYS_RULESET_HASH_INIT;
static const uint32_t PG5_OPS[NODUS_PIN_G5_SYS_METER_OP_COUNT] =
    NODUS_PIN_G5_SYS_METER_OPS_INIT;
static const uint64_t PG5_WTS[NODUS_PIN_G5_SYS_METER_OP_COUNT] =
    NODUS_PIN_G5_SYS_METER_OP_WEIGHTS_INIT;
static const uint8_t PG5_DIG[64] = NODUS_PIN_G5_SYS_METER_POLICY_DIGEST_INIT;
/* HF-9 WP3 — GEN_TRIE (SYSTEM v12 / CORE v11), the same reason; the values
 * are the build generator's output in nodus_ruleset_pins.h. */
static const uint8_t PG6_CORE[64] = NODUS_PIN_G6_CORE_RULESET_HASH_INIT;
static const uint8_t PG6_SYS[64]  = NODUS_PIN_G6_SYS_RULESET_HASH_INIT;
static const uint32_t PG6_OPS[NODUS_PIN_G6_SYS_METER_OP_COUNT] =
    NODUS_PIN_G6_SYS_METER_OPS_INIT;
static const uint64_t PG6_WTS[NODUS_PIN_G6_SYS_METER_OP_COUNT] =
    NODUS_PIN_G6_SYS_METER_OP_WEIGHTS_INIT;
static const uint8_t PG6_DIG[64] = NODUS_PIN_G6_SYS_METER_POLICY_DIGEST_INIT;
/* HF-10 WP7 — GEN_SLASH (SYSTEM v13 / CORE v12), pins only: the same
 * reason; the values are the build generator's output in
 * nodus_ruleset_pins.h. The generation-7 client semantics (Z-22 ids, Z-32
 * digest, first-native-input selection) are HF-10 WP8's. */
static const uint8_t PG7_CORE[64] = NODUS_PIN_G7_CORE_RULESET_HASH_INIT;
static const uint8_t PG7_SYS[64]  = NODUS_PIN_G7_SYS_RULESET_HASH_INIT;
static const uint32_t PG7_OPS[NODUS_PIN_G7_SYS_METER_OP_COUNT] =
    NODUS_PIN_G7_SYS_METER_OPS_INIT;
static const uint64_t PG7_WTS[NODUS_PIN_G7_SYS_METER_OP_COUNT] =
    NODUS_PIN_G7_SYS_METER_OP_WEIGHTS_INIT;
static const uint8_t PG7_DIG[64] = NODUS_PIN_G7_SYS_METER_POLICY_DIGEST_INIT;

/* HF-11 — GEN_GOV (SYSTEM v14 / CORE v13), pins only: the values are the
 * build generator's output in nodus_ruleset_pins.h. The SYSTEM policy
 * prices ops {1..9, 12, 13}. */
static const uint8_t PG8_CORE[64] = NODUS_PIN_G8_CORE_RULESET_HASH_INIT;
static const uint8_t PG8_SYS[64]  = NODUS_PIN_G8_SYS_RULESET_HASH_INIT;
static const uint32_t PG8_OPS[NODUS_PIN_G8_SYS_METER_OP_COUNT] =
    NODUS_PIN_G8_SYS_METER_OPS_INIT;
static const uint64_t PG8_WTS[NODUS_PIN_G8_SYS_METER_OP_COUNT] =
    NODUS_PIN_G8_SYS_METER_OP_WEIGHTS_INIT;
static const uint8_t PG8_DIG[64] = NODUS_PIN_G8_SYS_METER_POLICY_DIGEST_INIT;

static const pins_gen_t PINS_GEN[] = {
    { NODUS_PIN_CORE_RULESET_VERSION, PG1_CORE,
      NODUS_PIN_SYS_RULESET_VERSION, PG1_SYS,
      NODUS_PIN_SYS_METER_POLICY_VERSION,
      { NODUS_PIN_SYS_METER_W_BASE, NODUS_PIN_SYS_METER_W_CALLBYTE,
        NODUS_PIN_SYS_METER_W_AUTHBYTE, NODUS_PIN_SYS_METER_W_EFFECT,
        NODUS_PIN_SYS_METER_W_EFFECTBYTE, NODUS_PIN_SYS_METER_W_READ,
        NODUS_PIN_SYS_METER_W_WRITE },
      NODUS_PIN_SYS_METER_MAX_BLOCK_ENV_BYTES,
      NODUS_PIN_SYS_METER_OP_COUNT, PG1_OPS, PG1_WTS, PG1_DIG },
    { NODUS_PIN_G2_CORE_RULESET_VERSION, PG2_CORE,
      NODUS_PIN_G2_SYS_RULESET_VERSION, PG2_SYS,
      NODUS_PIN_G2_SYS_METER_POLICY_VERSION,
      { NODUS_PIN_G2_SYS_METER_W_BASE, NODUS_PIN_G2_SYS_METER_W_CALLBYTE,
        NODUS_PIN_G2_SYS_METER_W_AUTHBYTE, NODUS_PIN_G2_SYS_METER_W_EFFECT,
        NODUS_PIN_G2_SYS_METER_W_EFFECTBYTE, NODUS_PIN_G2_SYS_METER_W_READ,
        NODUS_PIN_G2_SYS_METER_W_WRITE },
      NODUS_PIN_G2_SYS_METER_MAX_BLOCK_ENV_BYTES,
      NODUS_PIN_G2_SYS_METER_OP_COUNT, PG2_OPS, PG2_WTS, PG2_DIG },
    { NODUS_PIN_G3_CORE_RULESET_VERSION, PG3_CORE,
      NODUS_PIN_G3_SYS_RULESET_VERSION, PG3_SYS,
      NODUS_PIN_G3_SYS_METER_POLICY_VERSION,
      { NODUS_PIN_G3_SYS_METER_W_BASE, NODUS_PIN_G3_SYS_METER_W_CALLBYTE,
        NODUS_PIN_G3_SYS_METER_W_AUTHBYTE, NODUS_PIN_G3_SYS_METER_W_EFFECT,
        NODUS_PIN_G3_SYS_METER_W_EFFECTBYTE, NODUS_PIN_G3_SYS_METER_W_READ,
        NODUS_PIN_G3_SYS_METER_W_WRITE },
      NODUS_PIN_G3_SYS_METER_MAX_BLOCK_ENV_BYTES,
      NODUS_PIN_G3_SYS_METER_OP_COUNT, PG3_OPS, PG3_WTS, PG3_DIG },
    { NODUS_PIN_G4_CORE_RULESET_VERSION, PG4_CORE,
      NODUS_PIN_G4_SYS_RULESET_VERSION, PG4_SYS,
      NODUS_PIN_G4_SYS_METER_POLICY_VERSION,
      { NODUS_PIN_G4_SYS_METER_W_BASE, NODUS_PIN_G4_SYS_METER_W_CALLBYTE,
        NODUS_PIN_G4_SYS_METER_W_AUTHBYTE, NODUS_PIN_G4_SYS_METER_W_EFFECT,
        NODUS_PIN_G4_SYS_METER_W_EFFECTBYTE, NODUS_PIN_G4_SYS_METER_W_READ,
        NODUS_PIN_G4_SYS_METER_W_WRITE },
      NODUS_PIN_G4_SYS_METER_MAX_BLOCK_ENV_BYTES,
      NODUS_PIN_G4_SYS_METER_OP_COUNT, PG4_OPS, PG4_WTS, PG4_DIG },
    { NODUS_PIN_G5_CORE_RULESET_VERSION, PG5_CORE,
      NODUS_PIN_G5_SYS_RULESET_VERSION, PG5_SYS,
      NODUS_PIN_G5_SYS_METER_POLICY_VERSION,
      { NODUS_PIN_G5_SYS_METER_W_BASE, NODUS_PIN_G5_SYS_METER_W_CALLBYTE,
        NODUS_PIN_G5_SYS_METER_W_AUTHBYTE, NODUS_PIN_G5_SYS_METER_W_EFFECT,
        NODUS_PIN_G5_SYS_METER_W_EFFECTBYTE, NODUS_PIN_G5_SYS_METER_W_READ,
        NODUS_PIN_G5_SYS_METER_W_WRITE },
      NODUS_PIN_G5_SYS_METER_MAX_BLOCK_ENV_BYTES,
      NODUS_PIN_G5_SYS_METER_OP_COUNT, PG5_OPS, PG5_WTS, PG5_DIG },
    { NODUS_PIN_G6_CORE_RULESET_VERSION, PG6_CORE,
      NODUS_PIN_G6_SYS_RULESET_VERSION, PG6_SYS,
      NODUS_PIN_G6_SYS_METER_POLICY_VERSION,
      { NODUS_PIN_G6_SYS_METER_W_BASE, NODUS_PIN_G6_SYS_METER_W_CALLBYTE,
        NODUS_PIN_G6_SYS_METER_W_AUTHBYTE, NODUS_PIN_G6_SYS_METER_W_EFFECT,
        NODUS_PIN_G6_SYS_METER_W_EFFECTBYTE, NODUS_PIN_G6_SYS_METER_W_READ,
        NODUS_PIN_G6_SYS_METER_W_WRITE },
      NODUS_PIN_G6_SYS_METER_MAX_BLOCK_ENV_BYTES,
      NODUS_PIN_G6_SYS_METER_OP_COUNT, PG6_OPS, PG6_WTS, PG6_DIG },
    { NODUS_PIN_G7_CORE_RULESET_VERSION, PG7_CORE,
      NODUS_PIN_G7_SYS_RULESET_VERSION, PG7_SYS,
      NODUS_PIN_G7_SYS_METER_POLICY_VERSION,
      { NODUS_PIN_G7_SYS_METER_W_BASE, NODUS_PIN_G7_SYS_METER_W_CALLBYTE,
        NODUS_PIN_G7_SYS_METER_W_AUTHBYTE, NODUS_PIN_G7_SYS_METER_W_EFFECT,
        NODUS_PIN_G7_SYS_METER_W_EFFECTBYTE, NODUS_PIN_G7_SYS_METER_W_READ,
        NODUS_PIN_G7_SYS_METER_W_WRITE },
      NODUS_PIN_G7_SYS_METER_MAX_BLOCK_ENV_BYTES,
      NODUS_PIN_G7_SYS_METER_OP_COUNT, PG7_OPS, PG7_WTS, PG7_DIG },
    { NODUS_PIN_G8_CORE_RULESET_VERSION, PG8_CORE,
      NODUS_PIN_G8_SYS_RULESET_VERSION, PG8_SYS,
      NODUS_PIN_G8_SYS_METER_POLICY_VERSION,
      { NODUS_PIN_G8_SYS_METER_W_BASE, NODUS_PIN_G8_SYS_METER_W_CALLBYTE,
        NODUS_PIN_G8_SYS_METER_W_AUTHBYTE, NODUS_PIN_G8_SYS_METER_W_EFFECT,
        NODUS_PIN_G8_SYS_METER_W_EFFECTBYTE, NODUS_PIN_G8_SYS_METER_W_READ,
        NODUS_PIN_G8_SYS_METER_W_WRITE },
      NODUS_PIN_G8_SYS_METER_MAX_BLOCK_ENV_BYTES,
      NODUS_PIN_G8_SYS_METER_OP_COUNT, PG8_OPS, PG8_WTS, PG8_DIG },
};
_Static_assert(sizeof(PINS_GEN) / sizeof(PINS_GEN[0]) == NODUS_PIN_GEN_COUNT,
               "one pins entry per generation in nodus_ruleset_pins.h");
_Static_assert(NODUS_PIN_CORE_DOMAIN_ID == DNA_DOMAIN_CORE,
               "the pinned CORE tuple is domain 1");

uint32_t nodus_v2_pins_generation_count(void) {
    return (uint32_t)NODUS_PIN_GEN_COUNT;
}

int nodus_v2_pins_tuples(uint32_t generation, uint32_t *sys_version,
                         uint8_t sys_hash[64], uint32_t *core_version,
                         uint8_t core_hash[64]) {
    if (generation < 1 || generation > NODUS_PIN_GEN_COUNT)
        return NODUS_V2_SPEND_ERR_ARG;
    const pins_gen_t *g = &PINS_GEN[generation - 1u];
    if (sys_version) *sys_version = g->sys_version;
    if (sys_hash) memcpy(sys_hash, g->sys_hash, 64);
    if (core_version) *core_version = g->core_version;
    if (core_hash) memcpy(core_hash, g->core_hash, 64);
    return NODUS_V2_SPEND_OK;
}

int nodus_v2_ruleset_from_pins_gen(uint32_t generation,
                                   nodus_v2_ruleset_id_t *out,
                                   dna_meter_policy_t *policy_storage) {
    if (!out || !policy_storage || generation < 1 ||
        generation > NODUS_PIN_GEN_COUNT)
        return NODUS_V2_SPEND_ERR_ARG;
    const pins_gen_t *g = &PINS_GEN[generation - 1u];
    memset(out, 0, sizeof(*out));
    memset(policy_storage, 0, sizeof(*policy_storage));

    dna_meter_policy_t *p = policy_storage;
    p->policy_version      = g->pol_version;
    p->w_base              = g->w[0];
    p->w_callbyte          = g->w[1];
    p->w_authbyte          = g->w[2];
    p->w_effect            = g->w[3];
    p->w_effectbyte        = g->w[4];
    p->w_read              = g->w[5];
    p->w_write             = g->w[6];
    p->max_block_env_bytes = g->max_env_bytes;
    for (uint32_t i = 0; i < g->n_ops; i++)
        if (dna_meter_op_set(p, g->ops[i], g->wts[i]) != 0)
            return NODUS_V2_SPEND_ERR_PINS;
    uint8_t got[64];
    if (dna_meter_policy_seal(p) != 0 ||
        dna_meter_policy_digest(p, got) != 0 ||
        memcmp(got, g->digest, 64) != 0) {
        memset(policy_storage, 0, sizeof(*policy_storage));
        return NODUS_V2_SPEND_ERR_PINS;
    }
    out->core_ruleset_version = g->core_version;
    memcpy(out->core_ruleset_hash, g->core_hash, 64);
    out->meter_policy = p;
    return NODUS_V2_SPEND_OK;
}

int nodus_v2_ruleset_from_pins(nodus_v2_ruleset_id_t *out,
                               dna_meter_policy_t *policy_storage) {
    return nodus_v2_ruleset_from_pins_gen(1, out, policy_storage);
}

/* ── HF-10 generation 7 client semantics ───────────────────────────── */

/* The CORE / SYSTEM ruleset versions rise with the generation (4, 5, 6, 9,
 * 10, 11, 12 / 6, 7, 8, 10, 11, 12, 13 in nodus_ruleset_pins.h), so a
 * version comparison is a generation comparison. */
int nodus_v2_core_version_is_gen7(uint32_t core_ruleset_version) {
    return core_ruleset_version >= NODUS_PIN_G7_CORE_RULESET_VERSION;
}

int nodus_v2_leg_is_gen7(uint32_t domain_id, uint32_t ruleset_version) {
    if (domain_id == DNA_DOMAIN_CORE)
        return ruleset_version >= NODUS_PIN_G7_CORE_RULESET_VERSION;
    if (domain_id == DNA_DOMAIN_SYSTEM)
        return ruleset_version >= NODUS_PIN_G7_SYS_RULESET_VERSION;
    return 0;
}

/* The node's nodus_rt_core_wire_out_id (nodus_witness_rt_native.c, plan §8.2
 * P-2): TAG16 = the 12 ASCII tag bytes then four zero bytes. */
int nodus_v2_out_id(const uint8_t fp_hex[128], const uint8_t seed[32],
                    const uint8_t *chain32, uint8_t out[64]) {
    if (!fp_hex || !seed || !out) return NODUS_V2_SPEND_ERR_ARG;
    if (!chain32) {
        uint8_t pre[128 + 32];
        memcpy(pre, fp_hex, 128);
        memcpy(pre + 128, seed, 32);
        return qgp_sha3_512(pre, sizeof(pre), out) == 0
                   ? NODUS_V2_SPEND_OK : NODUS_V2_SPEND_ERR_HASH;
    }
    uint8_t pre[16 + DNA_CHAIN_ID_LEN + 128 + 32];
    memset(pre, 0, 16);
    memcpy(pre, "NDS.OUTID.v1", 12);
    memcpy(pre + 16, chain32, DNA_CHAIN_ID_LEN);
    memcpy(pre + 16 + DNA_CHAIN_ID_LEN, fp_hex, 128);
    memcpy(pre + 16 + DNA_CHAIN_ID_LEN + 128, seed, 32);
    return qgp_sha3_512(pre, sizeof(pre), out) == 0
               ? NODUS_V2_SPEND_OK : NODUS_V2_SPEND_ERR_HASH;
}

/* The id a DECODER derives for an output of a CORE leg at `core_version`:
 * the chain-bound id from generation 7, the earlier one below it. An
 * envelope does not carry its chain id, so a generation-7 leg decoded
 * without one has no derivable id — refused (never a legacy id for a
 * generation-7 coin). */
int nodus_v2_core_leg_out_id(uint32_t core_version, const uint8_t *chain32,
                             const uint8_t fp_hex[128], const uint8_t seed[32],
                             uint8_t out[64]) {
    if (nodus_v2_core_version_is_gen7(core_version)) {
        if (!chain32) return NODUS_V2_SPEND_ERR_ARG;
        return nodus_v2_out_id(fp_hex, seed, chain32, out);
    }
    return nodus_v2_out_id(fp_hex, seed, NULL, out);
}

const uint8_t *nodus_v2_out_id_chain(uint32_t core_ruleset_version,
                                     const uint8_t *chain32) {
    return nodus_v2_core_version_is_gen7(core_ruleset_version) ? chain32 : NULL;
}

/* HF-10 Z-32 (plan §8.1, P-3): the digest a kind-3 signer signs from
 * generation 7,
 *   SHA3-512(TAG16 "NDS.MSIGAUTH.v1" ‖ leg_auth_digest[64] ‖ dcount u8 ‖
 *            addr[64] × dcount)
 * TAG16 = the 15 ASCII tag bytes then one zero byte; addr = SHA3-512 of each
 * carried descriptor, in the carried (strictly ascending) order. The node's
 * nodus_rt_msig_auth_digest (nodus_witness_rt_native.c) is the reference
 * implementation; this is its client mirror (the witness cannot be linked
 * into the wallet module) and the tests pin both to the same vectors. */
int nodus_v2_msig_auth_digest(const uint8_t leg_auth_digest[64],
                              uint8_t dcount, const uint8_t addr[][64],
                              uint8_t out[64]) {
    if (!leg_auth_digest || !addr || !out || dcount < 1 ||
        dcount > NODUS_RT_MSIG_MAX_DESC)
        return NODUS_V2_SPEND_ERR_ARG;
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
    return qgp_sha3_512(pre, off, out) == 0 ? NODUS_V2_SPEND_OK
                                            : NODUS_V2_SPEND_ERR_HASH;
}

/* The digest to sign for leg `leg` of the decoded envelope: the leg's auth
 * digest itself below generation 7 and for every non-kind-3 leg; from
 * generation 7 a kind-3 leg's descriptor-bound digest. The descriptors are
 * read from the leg's own auth blob (count K ‖ K × (pk ‖ sig-slot) ‖ dcount
 * ‖ dcount × (dlen u16 BE ‖ descriptor)), exactly as the node's
 * rtn_auth_msig walks it; the generation comes from the leg's own header. */
static int msig_leg_digest(const dna_env_view_t *v, uint16_t leg,
                           const uint8_t leg_digest[64], uint8_t out[64]) {
    const dna_env_leg_hdr_t *h = &v->leg[leg];
    if (h->auth_kind != NODUS_RT_AUTHKIND_DSA87_MSIG_V1 ||
        !nodus_v2_leg_is_gen7(h->domain_id, h->ruleset_version)) {
        memcpy(out, leg_digest, 64);
        return NODUS_V2_SPEND_OK;
    }
    const uint8_t *a = v->buf + v->auth_off[leg];
    const uint32_t alen = h->auth_len;
    if (alen < 1u) return NODUS_V2_SPEND_ERR_DECODE;
    const uint64_t k = a[0];
    uint64_t off = 1u + k * (uint64_t)NODUS_RT_AUTH_SIGNER_LEN;
    if (off >= (uint64_t)alen) return NODUS_V2_SPEND_ERR_DECODE;
    const uint8_t dc = a[off++];
    if (dc < 1 || dc > NODUS_RT_MSIG_MAX_DESC) return NODUS_V2_SPEND_ERR_DECODE;
    uint8_t addr[NODUS_RT_MSIG_MAX_DESC][64];
    for (uint8_t i = 0; i < dc; i++) {
        if ((uint64_t)alen - off < 2u) return NODUS_V2_SPEND_ERR_DECODE;
        const uint32_t dlen = ((uint32_t)a[off] << 8) | a[off + 1];
        off += 2;
        if ((uint64_t)alen - off < dlen) return NODUS_V2_SPEND_ERR_DECODE;
        if (qgp_sha3_512(a + off, dlen, addr[i]) != 0)
            return NODUS_V2_SPEND_ERR_HASH;
        off += dlen;
    }
    if (off != (uint64_t)alen) return NODUS_V2_SPEND_ERR_DECODE;
    return nodus_v2_msig_auth_digest(leg_digest, dc,
                                     (const uint8_t (*)[64])addr, out);
}

int nodus_v2_msig_sign_digests(const uint8_t *env, size_t env_len,
                               const dna_env_preflight_t *pf,
                               uint8_t (*out)[64]) {
    if (!env || !pf || !out) return NODUS_V2_SPEND_ERR_ARG;
    dna_env_view_t *v = calloc(1, sizeof(*v));
    if (!v) return NODUS_V2_SPEND_ERR_ALLOC;
    int rc = NODUS_V2_SPEND_ERR_DECODE;
    if (dna_env_decode(env, env_len, v) == 0) {
        rc = NODUS_V2_SPEND_OK;
        for (uint16_t L = 0; L < v->leg_count && rc == NODUS_V2_SPEND_OK; L++)
            rc = msig_leg_digest(v, L, pf->auth_digest[L], out[L]);
    }
    free(v);
    return rc;
}

/* P_fee over a chosen input set (nodus_rt_core_fee_coin, the first-native
 * walk): ascending nullifier order, a token input skipped, the first native
 * input alone must cover `fee`. The coins are located by index so the
 * caller's array is not reordered. */
int nodus_v2_fee_coin_holds(const nodus_v2_coin_t *coins, const int *idx,
                            int n, uint64_t fee) {
    if (fee == 0) return 1;
    if (!coins || !idx || n < 0) return 0;
    const nodus_v2_coin_t *first = NULL;
    for (int j = 0; j < n; j++) {
        const nodus_v2_coin_t *c = &coins[idx[j]];
        if (c->kind != 0) continue;
        if (!first || memcmp(c->nul, first->nul, 64) < 0) first = c;
    }
    return first != NULL && first->amount >= fee;
}

/* ── plan ───────────────────────────────────────────────────────────── */

/* The chain's fee floor (the same expression nodus-cli cmd_v2_spend's
 * fee_floor and the web wallet's NSW_FEE_FLOOR use): the change-absorption
 * threshold at gas price 0, where no shape is priced. */
#define V2S_FEE_FLOOR (DNAC_MIN_FEE_RAW > NODUS_W_BASE_TX_FEE \
                       ? DNAC_MIN_FEE_RAW : NODUS_W_BASE_TX_FEE)

/* Units of a single-signer CORE SPEND shape, priced on first use and kept
 * for the rest of one nodus_v2_spend_plan call (the ruleset, the policy and
 * the auth length are fixed there; nodus_v2_spend_units_for_shape encodes
 * a whole envelope per call). */
typedef struct {
    const nodus_v2_ruleset_id_t *rs;
    uint64_t u[NODUS_V2_SPEND_MAX_IN + 1][NODUS_V2_SPEND_MAX_OUTS + 1];
    uint8_t  have[NODUS_V2_SPEND_MAX_IN + 1][NODUS_V2_SPEND_MAX_OUTS + 1];
} v2s_shape_units_t;

static int shape_units(v2s_shape_units_t *su, int n_in, int n_out,
                       uint64_t *units_out) {
    if (n_in < 1 || n_in > (int)NODUS_V2_SPEND_MAX_IN ||
        n_out < 1 || n_out > (int)NODUS_V2_SPEND_MAX_OUTS)
        return -1;
    if (!su->have[n_in][n_out]) {
        if (nodus_v2_spend_units_for_shape(su->rs->core_ruleset_version,
                                           su->rs->meter_policy, V2S_AUTH_LEN,
                                           n_in, n_out,
                                           &su->u[n_in][n_out]) != 0)
            return -1;
        su->have[n_in][n_out] = 1;
    }
    *units_out = su->u[n_in][n_out];
    return 0;
}

/* The marginal fee of growing a shape from (n_in, n_out) to
 * (n_in + 1, n_out_after): (units(after) − units(before)) × gas_price.
 * gas_price 0 → 0 (nothing is priced). A product past u64 saturates to
 * UINT64_MAX (no coin is strictly above it). 0 / -1 (the meter refused). */
static int marginal_fee(v2s_shape_units_t *su, uint64_t gas_price, int n_in,
                        int n_out, int n_out_after, uint64_t *fee_out) {
    *fee_out = 0;
    if (gas_price == 0) return 0;
    uint64_t before = 0, after = 0;
    if (shape_units(su, n_in, n_out, &before) != 0 ||
        shape_units(su, n_in + 1, n_out_after, &after) != 0)
        return -1;
    const uint64_t d = after > before ? after - before : 0;
    *fee_out = d > UINT64_MAX / gas_price ? UINT64_MAX : d * gas_price;
    return 0;
}

/* The consolidation (contract: nodus_v2_spend.h, nodus_v2_spend_plan). The
 * array is sorted largest first, equal amounts by nullifier ascending, so
 * it is walked from the END one equal-amount run at a time, each run
 * FORWARD: amount ascending, equal amounts by nullifier ascending — a
 * total order. `n_out` is the plan's current output count. The swept value
 * goes to native_change, or under amount_all only to native_in (the single
 * output is native_in − fee). A coin whose addition would overflow
 * native_in is skipped. 0 / -1 (the meter refused; *bad_* set). */
static int consolidate(nodus_v2_coin_t *coins, int n_coins,
                      nodus_v2_spend_plan_t *p, int amount_all, int n_out,
                      uint64_t gas_price, v2s_shape_units_t *su,
                      int skip_sub_fee, int *bad_n_in, int *bad_n_out) {
    for (int hi = n_coins - 1; hi >= 0; ) {
        int lo = hi;
        while (lo > 0 && coins[lo - 1].amount == coins[hi].amount) lo--;
        for (int i = lo; i <= hi; i++) {
            if (p->n_in >= (int)NODUS_V2_SPEND_MAX_IN) return 0;
            if (coins[i].used || coins[i].kind != 0) continue;
            /* the first swept coin of a change-less plan creates the native
             * change output; amount_all never has one */
            const int n_out_after =
                n_out + ((!amount_all && p->native_change == 0) ? 1 : 0);
            if (n_out_after > (int)NODUS_V2_SPEND_MAX_OUTS) return 0;
            /* Every unused native coin is taken, whatever its amount, even
             * one worth less than the fee it adds (operator 2026-11-26:
             * "atlamak yok"). The meter is still asked about the larger
             * shape so a shape it refuses is reported here, as before. */
            uint64_t m = 0;
            if (marginal_fee(su, gas_price, p->n_in, n_out, n_out_after,
                             &m) != 0) {
                *bad_n_in = p->n_in + 1;
                *bad_n_out = n_out_after;
                return -1;
            }
            /* the fallback pass only (nodus_v2_spend_plan): a coin worth no
             * more than the fee it adds is left out */
            if (skip_sub_fee && coins[i].amount <= m) continue;
            if (p->native_in > UINT64_MAX - coins[i].amount) continue;
            p->idx[p->n_in++] = i;
            coins[i].used = 1;
            p->native_in += coins[i].amount;
            if (!amount_all) p->native_change += coins[i].amount;
            n_out = n_out_after;
        }
        hi = lo - 1;
    }
    return 0;
}

/* ── one plan (the former body of plan_core's per-spend loop) ───────────
 * Generation 7 adds the first-native-input rule (plan §8.3 P_fee, §12, R32;
 * operator "a" 2026-12-04): the FINAL input set of a plan must have its
 * first native input in ascending nullifier order cover the fee alone.
 *
 * Why this is exact: a sub-fee native coin (amount < fee) that sorts before
 * every fee-capable coin (amount >= fee) can be in no valid set, because it
 * would be the first native input. Every other coin can. So a plan is made
 * as before (attempt 0, byte for byte the earlier selection) and judged;
 * only when its first native input is a sub-fee coin is it made again
 * (attempt 1) with the fee-capable coin of the smallest nullifier forced in
 * and exactly the coins that cannot be in any valid set left out. A left-out
 * coin stays in the wallet; none is left out for its low value. */

#define V2S_RETRY_ANCHOR 1000        /* internal: make this plan again       */
#define V2S_COIN_EXCLUDED 2          /* coins[].used: left out of THIS plan  */

typedef struct {
    const nodus_v2_spend_plan_req_t *req;
    int            n_coins;
    v2s_shape_units_t *su;
    int            is_native, amount_all, dust, skip_sub_fee, gen7;
    uint64_t       amount, native_need, fee, gas_price;
    int            base_out;
} v2s_pc_t;

/* The native coin of the smallest nullifier among those that cover `fee`
 * (and are unused); -1 none. */
static int anchor_find(const nodus_v2_coin_t *coins, int n, uint64_t fee) {
    int best = -1;
    for (int i = 0; i < n; i++) {
        if (coins[i].used || coins[i].kind != 0 || coins[i].amount < fee)
            continue;
        if (best < 0 || memcmp(coins[i].nul, coins[best].nul, 64) < 0)
            best = i;
    }
    return best;
}

/* The first native input (smallest nullifier) of a plan; NULL none. */
static const nodus_v2_coin_t *plan_first_native(const nodus_v2_coin_t *coins,
                                                const nodus_v2_spend_plan_t *p) {
    const nodus_v2_coin_t *first = NULL;
    for (int j = 0; j < p->n_in; j++) {
        const nodus_v2_coin_t *c = &coins[p->idx[j]];
        if (c->kind != 0) continue;
        if (!first || memcmp(c->nul, first->nul, 64) < 0) first = c;
    }
    return first;
}

static void exclusions_restore(nodus_v2_coin_t *coins, int n) {
    for (int i = 0; i < n; i++)
        if (coins[i].used == V2S_COIN_EXCLUDED) coins[i].used = 0;
}

static int plan_one(const v2s_pc_t *pc, nodus_v2_coin_t *coins,
                    nodus_v2_spend_plan_t *p, long k, int anchor,
                    uint64_t *absorbed_out, nodus_v2_spend_err_t *err) {
    const int n_coins = pc->n_coins;
    const uint64_t fee = pc->fee;
    const int amount_all = pc->amount_all, is_native = pc->is_native;
    int rc = NODUS_V2_SPEND_OK;
    uint64_t absorbed = 0;

    memset(p, 0, sizeof(*p));
    p->n_coins = n_coins;       /* the array this plan's idx refer to */
    *absorbed_out = 0;

    uint64_t all_native = 0;    /* every unused native coin (error class)   */
    if (anchor) {
        const int a = anchor_find(coins, n_coins, fee);
        for (int i = 0; i < n_coins; i++)
            if (!coins[i].used && coins[i].kind == 0 &&
                all_native <= UINT64_MAX - coins[i].amount)
                all_native += coins[i].amount;
        if (a < 0) {
            if (err) { err->k = k; err->fee = fee; }
            return NODUS_V2_SPEND_ERR_ONLY_SUB_FEE;
        }
        /* leave out what can be in no valid set */
        for (int i = 0; i < n_coins; i++)
            if (!coins[i].used && coins[i].kind == 0 &&
                coins[i].amount < fee &&
                memcmp(coins[i].nul, coins[a].nul, 64) < 0)
                coins[i].used = V2S_COIN_EXCLUDED;
        p->idx[p->n_in++] = a;
        p->native_in = coins[a].amount;
        coins[a].used = 1;
    }

    int prc = 0;
    if (amount_all) {
        /* largest unused eligible coin first (the sort order); a forced
         * fee coin that itself leaves a positive output is the one */
        int pick = -1;
        if (anchor && p->native_in > fee) pick = p->idx[0];
        else
            for (int i = 0; i < n_coins; i++)
                if (!coins[i].used && coins[i].kind == 0 &&
                    coins[i].amount > fee) { pick = i; break; }
        if (pick < 0) {
            if (err) { err->k = k; err->fee = fee; }
            rc = NODUS_V2_SPEND_ERR_NO_COIN_ALL;
            goto out;
        }
        if (!anchor || pick != p->idx[0]) {
            p->idx[p->n_in++] = pick;
            p->native_in += coins[pick].amount;
            coins[pick].used = 1;
        }
        p->native_change = 0;
    } else {
        if (!is_native) {
            prc = nodus_v2_spend_pick(coins, n_coins, 1, pc->amount, p,
                                      &p->token_in);
            if (prc == 0) p->token_change = p->token_in - pc->amount;
        }
        if (prc == 0) {
            /* the forced fee coin counts towards the need */
            const uint64_t seeded = anchor ? p->native_in : 0;
            uint64_t more = 0;
            prc = nodus_v2_spend_pick(coins, n_coins, 0,
                                      pc->native_need > seeded
                                          ? pc->native_need - seeded : 0,
                                      p, &more);
            if (prc == 0) {
                if (p->native_in > UINT64_MAX - more) prc = -3;
                else {
                    p->native_in += more;
                    p->native_change = p->native_in - pc->native_need;
                }
            }
        }
        if (prc != 0) {
            if (err) { err->k = k; err->fee = fee; }
            rc = prc == -2 ? NODUS_V2_SPEND_ERR_MAX_INPUTS
               : prc == -3 ? NODUS_V2_SPEND_ERR_INPUT_SUM
               : (anchor && all_native >= pc->native_need)
                     ? NODUS_V2_SPEND_ERR_SUB_FEE_FIRST
                     : NODUS_V2_SPEND_ERR_INSUFFICIENT;
            goto out;
        }
        for (int j = 0; j < p->n_in; j++) coins[p->idx[j]].used = 1;
    }

    if (pc->dust) {
        /* the plan covers its need; sweep the dust into it */
        const int tok_out = (!is_native && p->token_change > 0) ? 1 : 0;
        int n_out = amount_all ? 1
                  : pc->base_out + tok_out + (p->native_change > 0 ? 1 : 0);
        int bad_in = 0, bad_out = 0;
        if (consolidate(coins, n_coins, p, amount_all, n_out, pc->gas_price,
                        pc->su, pc->skip_sub_fee, &bad_in, &bad_out) != 0) {
            if (err) { err->k = k; err->n_in = bad_in; err->n_out = bad_out; }
            rc = NODUS_V2_SPEND_ERR_METER;
            goto out;
        }

        /* a native change not worth a later input becomes fee: drop the
         * change output, the fee rises by exactly its value (native_in
         * = outputs + fee stays exact) */
        if (!pc->req->fee_fixed && !amount_all && p->native_change != 0) {
            n_out = pc->base_out + tok_out + 1;
            uint64_t thr = V2S_FEE_FLOOR;
            if (pc->gas_price != 0) {
                const int a = p->n_in < (int)NODUS_V2_SPEND_MAX_IN
                            ? p->n_in : p->n_in - 1;
                if (marginal_fee(pc->su, pc->gas_price, a, n_out, n_out,
                                 &thr) != 0) {
                    if (err) { err->k = k; err->n_in = a + 1; err->n_out = n_out; }
                    rc = NODUS_V2_SPEND_ERR_METER;
                    goto out;
                }
            }
            /* generation 7: the absorbed change raises the fee, and the
             * first native input must still cover it alone — otherwise the
             * change stays a change output */
            const nodus_v2_coin_t *fc = pc->gen7 ? plan_first_native(coins, p)
                                                 : NULL;
            if (p->native_change <= thr &&
                (!pc->gen7 ||
                 (fc && fc->amount >= fee &&
                  fc->amount - fee >= p->native_change))) {
                absorbed = p->native_change;
                p->native_change = 0;
            }
        }
    }

    /* generation 7: P_fee on the FINAL set at the fee it will pay */
    if (pc->gen7 &&
        !nodus_v2_fee_coin_holds(coins, p->idx, p->n_in, fee + absorbed)) {
        rc = anchor ? NODUS_V2_SPEND_ERR_FEE_COIN : V2S_RETRY_ANCHOR;
        goto out;
    }
    *absorbed_out = absorbed;
out:
    exclusions_restore(coins, n_coins);
    return rc;
}

/* The covering pick of a builder that takes native coins in `coins` order
 * (nodus_v2_name.c, largest first), under the same rule as plan_one:
 * attempt 0 is nodus_v2_spend_pick; only a covered set whose first native
 * input is a sub-fee coin is made again with the fee-capable coin of the
 * smallest nullifier forced in and the coins that cannot be in any valid set
 * left out. */
int nodus_v2_spend_pick_native_fee(nodus_v2_coin_t *coins, int n_coins,
                                   uint64_t need, uint64_t fee, int gen7,
                                   nodus_v2_spend_plan_t *plan,
                                   uint64_t *sum_out) {
    const int base_n = plan->n_in;
    int rc = nodus_v2_spend_pick(coins, n_coins, 0, need, plan, sum_out);
    if (!gen7 || rc != 0 ||
        nodus_v2_fee_coin_holds(coins, plan->idx, plan->n_in, fee))
        return rc;

    plan->n_in = base_n;
    uint64_t all_native = 0;
    for (int i = 0; i < n_coins; i++)
        if (!coins[i].used && coins[i].kind == 0 &&
            all_native <= UINT64_MAX - coins[i].amount)
            all_native += coins[i].amount;
    const int a = anchor_find(coins, n_coins, fee);
    if (a < 0) return NODUS_V2_PICK_ONLY_SUB_FEE;
    for (int i = 0; i < n_coins; i++)
        if (!coins[i].used && coins[i].kind == 0 && coins[i].amount < fee &&
            memcmp(coins[i].nul, coins[a].nul, 64) < 0)
            coins[i].used = V2S_COIN_EXCLUDED;
    plan->idx[plan->n_in++] = a;
    coins[a].used = 1;
    uint64_t more = 0;
    rc = nodus_v2_spend_pick(coins, n_coins, 0,
                             need > coins[a].amount ? need - coins[a].amount : 0,
                             plan, &more);
    exclusions_restore(coins, n_coins);
    coins[a].used = 0;
    if (rc == 0) {
        if (coins[a].amount > UINT64_MAX - more) return -3;
        *sum_out = coins[a].amount + more;
        return 0;
    }
    if (rc == -1 && all_native >= need) return NODUS_V2_PICK_SUB_FEE_FIRST;
    return rc;
}

static int plan_core(const nodus_v2_spend_plan_req_t *req,
                     nodus_v2_coin_t *coins, int n_coins,
                     nodus_v2_spend_plan_t **plans_out, long *count_out,
                     uint64_t *fee_out, nodus_v2_spend_err_t *err,
                     int skip_sub_fee) {
    err_reset(err);
    if (!req || !req->rs || !req->rs->meter_policy || !plans_out ||
        !count_out || !fee_out || n_coins < 0 || (n_coins > 0 && !coins) ||
        (req->count_all && !req->amount_all) ||
        (req->amount_all && !req->is_native) ||
        (req->native_amount != 0 && (req->is_native || req->amount_all)) ||
        (!req->count_all && req->count < 1) ||
        (!req->amount_all && req->amount == 0))
        return NODUS_V2_SPEND_ERR_ARG;
    *plans_out = NULL;
    *count_out = 0;
    *fee_out = 0;
    if (nodus_v2_spend_sort_coins(coins, n_coins, req->order) != 0)
        return NODUS_V2_SPEND_ERR_ARG;

    const int is_native = req->is_native;
    const int amount_all = req->amount_all;
    const uint64_t amount = req->amount;
    const uint64_t native_amount = req->native_amount;  /* two-asset only */
    /* recipient outputs of the planned shape: 2 for the two-asset spend
     * ([recipient NODUS][recipient token]), else 1. The change outputs that
     * follow are counted on top of it everywhere below (consolidation,
     * absorption, pricing). */
    const int base_out = (!is_native && native_amount > 0) ? 2 : 1;
    const uint64_t gas_price = req->gas_price;
    uint64_t fee = req->fee;
    long count = req->count;
    nodus_v2_spend_plan_t *plans = NULL;
    int rc;
    /* the consolidation + change absorption (nodus_v2_spend.h): ONE planned
     * spend only — with count > 1 the input sets must stay disjoint, later
     * spends must not be starved, and the batch shares one fee */
    const int dust = !req->no_consolidation && !req->count_all && count == 1;
    v2s_shape_units_t *su = NULL;
    if (dust) {
        su = calloc(1, sizeof(*su));
        if (!su) return NODUS_V2_SPEND_ERR_ALLOC;
        su->rs = req->rs;
    }
    /* the change folded into the fee by the absorption, this pass */
    uint64_t absorbed = 0;

    /* The chain requires fee >= max(floor, units × gas_price) for a
     * non-SYSTEM envelope (nodus_witness_v2_apply.c env_gas_price_check).
     * `units` depends on the envelope's SHAPE, the shape on the coin
     * selection, and the selection on the fee — so the fee is found by a
     * bounded fixed point: plan at the current fee, price the largest
     * shape the batch uses, and if that needs more, raise the fee to it
     * and plan again from scratch. One fee for the whole batch.
     * gas_price 0 (the rule is off): ONE pass, nothing is priced. A fixed
     * fee is never raised: below what the plan needs, it is refused.
     * The consolidation and the change absorption run INSIDE each pass,
     * before pricing, so the priced shape is the one that will be built. */
    for (int pass = 0; ; pass++) {
        absorbed = 0;
        uint64_t native_need = fee;
        if (is_native) {
            if (amount > UINT64_MAX - fee) {
                rc = NODUS_V2_SPEND_ERR_OVERFLOW;
                goto fail;
            }
            native_need = amount + fee;
        } else if (native_amount > 0) {
            /* two-asset: the native inputs pay the NODUS amount + the fee,
             * the token inputs pay `amount` (the token pick below) */
            if (native_amount > UINT64_MAX - fee) {
                rc = NODUS_V2_SPEND_ERR_OVERFLOW;
                goto fail;
            }
            native_need = native_amount + fee;
        }
        for (int i = 0; i < n_coins; i++) coins[i].used = 0;
        free(plans);
        plans = NULL;

        /* amount_all: an eligible coin is native and can pay the fee with
         * at least 1 raw left for the output (a zero-value output is a
         * deterministic reject). count_all = every eligible coin. */
        if (req->count_all) {
            long n_elig = 0;
            for (int i = 0; i < n_coins; i++)
                if (coins[i].kind == 0 && coins[i].amount > fee) n_elig++;
            if (n_elig == 0) {
                *fee_out = fee;
                return NODUS_V2_SPEND_NONE_ELIGIBLE;
            }
            count = n_elig;
        }
        *count_out = count;

        plans = calloc((size_t)count, sizeof(*plans));
        if (!plans) { rc = NODUS_V2_SPEND_ERR_ALLOC; goto fail; }
        for (long k = 0; k < count; k++) {
            nodus_v2_spend_plan_t *p = &plans[k];
            v2s_pc_t pc;
            memset(&pc, 0, sizeof(pc));
            pc.req = req; pc.n_coins = n_coins; pc.su = su;
            pc.is_native = is_native; pc.amount_all = amount_all;
            pc.dust = dust; pc.skip_sub_fee = skip_sub_fee;
            pc.gen7 = nodus_v2_core_version_is_gen7(
                          req->rs->core_ruleset_version);
            pc.amount = amount; pc.native_need = native_need;
            pc.fee = fee; pc.gas_price = gas_price; pc.base_out = base_out;
            uint64_t abs_k = 0;
            /* attempt 0 is the selection of every earlier generation; only
             * when the FINAL set of a generation-7 plan breaks P_fee is the
             * plan made again with a fee-capable coin forced in and the
             * sub-fee coins that would sort before it left out (§12) */
            rc = plan_one(&pc, coins, p, k, 0, &abs_k, err);
            if (rc == V2S_RETRY_ANCHOR) {
                for (int j = 0; j < p->n_in; j++) coins[p->idx[j]].used = 0;
                rc = plan_one(&pc, coins, p, k, 1, &abs_k, err);
            }
            if (rc != NODUS_V2_SPEND_OK) goto fail;
            if (abs_k) absorbed = abs_k;
        }

        if (gas_price == 0) break;          /* rule off: one pass */

        /* price the LARGEST shape this batch uses */
        uint64_t max_units = 0;
        for (long k = 0; k < count; k++) {
            const nodus_v2_spend_plan_t *p = &plans[k];
            int n_out = base_out +
                        ((!is_native && p->token_change > 0) ? 1 : 0) +
                        (p->native_change > 0 ? 1 : 0);
            uint64_t u = 0;
            if (nodus_v2_spend_units_for_shape(req->rs->core_ruleset_version,
                                               req->rs->meter_policy,
                                               V2S_AUTH_LEN, p->n_in, n_out,
                                               &u) != 0) {
                if (err) { err->k = k; err->n_in = p->n_in; err->n_out = n_out; }
                rc = NODUS_V2_SPEND_ERR_METER;
                goto fail;
            }
            if (u > max_units) max_units = u;
        }
        if (max_units > UINT64_MAX / gas_price) {
            if (err) { err->units = max_units; err->fee = fee; }
            rc = NODUS_V2_SPEND_ERR_GAS_OVERFLOW;
            goto fail;
        }
        const uint64_t required = max_units * gas_price;
        /* absorbed > 0 only for the one plan of a count-1 request, whose
         * fee is fee + absorbed (<= native_in, no overflow) */
        if (required <= fee + absorbed) break;  /* the plan's fee covers it */
        if (err) {
            err->units = max_units;
            err->required = required;
            err->fee = fee;
            err->pass = pass;
        }
        if (req->fee_fixed) { rc = NODUS_V2_SPEND_ERR_FEE_BELOW_GAS; goto fail; }
        if (pass >= 7)     { rc = NODUS_V2_SPEND_ERR_FEE_UNSETTLED; goto fail; }
        fee = required;                     /* re-plan at the higher fee */
    }

    err_reset(err);
    free(su);
    *plans_out = plans;
    *fee_out = fee + absorbed;
    return NODUS_V2_SPEND_OK;

fail:
    free(su);
    free(plans);
    return rc;
}

/* Consolidation takes every unused native coin, whatever its amount
 * (operator 2026-11-26, "atlamak yok"). A coin worth less than the fee it
 * adds raises the fee by more than it brings, so it can turn a spend the
 * wallet could make into a refusal: the re-planned covering pick no longer
 * fits the balance or the 15 inputs, or a fixed fee no longer covers the
 * shape. Only then is the plan made once more with such coins left out,
 * which is the plan the spend had before 2026-11-26. Any other outcome of
 * the first plan is returned as it is. */
int nodus_v2_spend_plan(const nodus_v2_spend_plan_req_t *req,
                        nodus_v2_coin_t *coins, int n_coins,
                        nodus_v2_spend_plan_t **plans_out, long *count_out,
                        uint64_t *fee_out, nodus_v2_spend_err_t *err) {
    int rc = plan_core(req, coins, n_coins, plans_out, count_out, fee_out,
                       err, 0);
    const int consolidating = req && !req->no_consolidation &&
                              !req->count_all && req->count == 1;
    if (consolidating &&
        (rc == NODUS_V2_SPEND_ERR_INSUFFICIENT ||
         rc == NODUS_V2_SPEND_ERR_MAX_INPUTS ||
         rc == NODUS_V2_SPEND_ERR_FEE_BELOW_GAS ||
         rc == NODUS_V2_SPEND_ERR_FEE_UNSETTLED))
        rc = plan_core(req, coins, n_coins, plans_out, count_out, fee_out,
                       err, 1);
    return rc;
}

/* ── read-back ──────────────────────────────────────────────────────── */

static int hex_lower_ok(const uint8_t *s, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
            return 0;
    return 1;
}

int nodus_v2_spend_decode(const uint8_t *env, size_t env_len,
                          nodus_v2_spend_decoded_t *out) {
    return nodus_v2_spend_decode_ex(env, env_len, NULL, out);
}

int nodus_v2_spend_decode_ex(const uint8_t *env, size_t env_len,
                             const uint8_t *chain32,
                             nodus_v2_spend_decoded_t *out) {
    if (!env || !out) return NODUS_V2_SPEND_ERR_ARG;
    memset(out, 0, sizeof(*out));
    dna_env_view_t *v = calloc(1, sizeof(*v));
    if (!v) return NODUS_V2_SPEND_ERR_ALLOC;
    int rc = NODUS_V2_SPEND_ERR_DECODE;
    if (dna_env_decode(env, env_len, v) != 0 || v->leg_count != 1 ||
        v->leg[0].domain_id != DNA_DOMAIN_CORE ||
        v->leg[0].runtime_op != DNA_CORERULE_SPEND ||
        v->leg[0].access_mode != DNA_ENV_ACCESS_INVOKE)
        goto done;

    /* call = in_count ‖ in_count × nullifier ‖ out_count ‖ records; no
     * byte is read before its length is proved against call_len */
    const uint8_t *c = v->buf + v->call_off[0];
    const size_t clen = v->leg[0].call_len;
    if (clen < 2 || c[0] < 1 || c[0] > NODUS_V2_SPEND_MAX_IN ||
        clen < 2 + (size_t)c[0] * 64)
        goto done;
    const int nin = c[0];
    const int nout = c[1 + (size_t)nin * 64];
    if (nout < 1 || nout > (int)NODUS_V2_SPEND_MAX_OUTS ||
        clen != 2 + (size_t)nin * 64 + (size_t)nout * NODUS_V2_SPEND_OUT_LEN)
        goto done;
    for (int i = 0; i < nin; i++) {
        memcpy(out->in_nul[i], c + 1 + (size_t)i * 64, 64);
        if (i > 0 && memcmp(out->in_nul[i - 1], out->in_nul[i], 64) >= 0)
            goto done;                       /* strictly ascending */
    }
    const uint8_t *recs = c + 2 + (size_t)nin * 64;
    for (int o = 0; o < nout; o++) {
        const uint8_t *r = recs + (size_t)o * NODUS_V2_SPEND_OUT_LEN;
        if (!hex_lower_ok(r, 128)) goto done;
        memcpy(out->out_owner[o], r, 128);
        out->out_owner[o][128] = '\0';
        uint64_t amt = 0;
        for (int b = 0; b < 8; b++) amt = (amt << 8) | r[128 + b];
        if (amt == 0) goto done;
        out->out_amount[o] = amt;
        memcpy(out->out_token[o], r + 136, 64);
        /* Z-22: from generation 7 the id mixes the chain id in (the leg's
         * own ruleset version decides, an envelope carries no chain id) */
        {
            const int irc = nodus_v2_core_leg_out_id(
                v->leg[0].ruleset_version, chain32, r, r + 200,
                out->out_id[o]);
            if (irc != NODUS_V2_SPEND_OK) {
                rc = irc == NODUS_V2_SPEND_ERR_ARG ? NODUS_V2_SPEND_ERR_ARG
                                                   : NODUS_V2_SPEND_ERR_HASH;
                goto done;
            }
        }
    }
    /* the derived view: out[0] native followed by a non-native out[1] is the
     * two-asset shape (a native send's out[1] is native change, a token
     * send's out[0] is itself non-native); what follows is change, native or
     * token by its token id. The builder's read-back pins the exact shape;
     * this only exposes the amounts. */
    {
        static const uint8_t zero64[64] = {0};
        out->n_recipient_out =
            (nout >= 2 && memcmp(out->out_token[0], zero64, 64) == 0 &&
             memcmp(out->out_token[1], zero64, 64) != 0) ? 2 : 1;
        for (int o = out->n_recipient_out; o < nout; o++) {
            if (memcmp(out->out_token[o], zero64, 64) == 0) {
                if (out->native_change == 0) out->native_change = out->out_amount[o];
            } else if (out->token_change == 0) {
                out->token_change = out->out_amount[o];
            }
        }
    }
    out->n_in            = nin;
    out->n_out           = nout;
    out->expiry_height   = v->expiry_height;
    out->fee             = v->fee_amount;
    out->units           = v->res_max_total_units;
    out->ruleset_version = v->leg[0].ruleset_version;
    out->effects         = v->leg[0].res_max_effects;
    out->effect_bytes    = v->leg[0].res_max_effect_bytes;
    rc = NODUS_V2_SPEND_OK;
done:
    if (rc != NODUS_V2_SPEND_OK) memset(out, 0, sizeof(*out));
    free(v);
    return rc;
}

/* ── build ──────────────────────────────────────────────────────────── */

void nodus_v2_spend_built_free(nodus_v2_spend_built_t *b) {
    if (!b) return;
    free(b->env);
    b->env = NULL;
    b->env_len = 0;
}

/* What the builder asked for — the whole read-back predicate's input. */
typedef struct {
    int            n_in;
    const uint8_t (*nulls)[64];          /* ascending, as on the wire       */
    int            n_out;
    const char    *o_owner[NODUS_V2_SPEND_MAX_OUTS];
    uint64_t       o_amt[NODUS_V2_SPEND_MAX_OUTS];
    const uint8_t *o_tok[NODUS_V2_SPEND_MAX_OUTS];
    uint8_t        out_id[NODUS_V2_SPEND_MAX_OUTS][64];
    uint64_t       fee, units, expiry_height;
    uint32_t       ruleset_version;
    uint64_t       sum_native_in, sum_token_in;   /* from the request's coins */
    uint64_t       native_change, token_change;   /* 0 = no such output       */
    int            n_recipient_out;               /* 1, or 2 (two-asset)      */
    const uint8_t *chain32;                       /* Z-22: the decoder's ids  */
    int            check_fee_coin;                /* generation >= 7: P_fee   */
    const nodus_v2_coin_t *coins;                 /* the request's coin array */
    int            n_coins;
} v2s_rb_t;

/* P_fee over the DECODED inputs: the wire lists them ascending, so the first
 * input whose coin is native (kind 0) is the fee coin; it must cover the
 * fee alone. An input that is no coin of the request fails (the equality
 * check below refuses it as well). */
static int v2s_fee_coin_ok(const v2s_rb_t *rb,
                           const nodus_v2_spend_decoded_t *dec) {
    if (dec->fee == 0) return 1;
    for (int i = 0; i < dec->n_in; i++) {
        const nodus_v2_coin_t *c = NULL;
        for (int k = 0; k < rb->n_coins && !c; k++)
            if (memcmp(rb->coins[k].nul, dec->in_nul[i], 64) == 0)
                c = &rb->coins[k];
        if (!c) return 0;
        if (c->kind != 0) continue;                  /* a token input: skipped */
        return c->amount >= dec->fee;
    }
    return 0;
}

/* THE read-back predicate: decode `env` and refuse unless it is exactly what
 * the request asked for. It runs on the UNSIGNED bytes before any signature
 * (v2s_presign_check) and again on the signed bytes — the same code, so a
 * pre-sign pass cannot be looser than the post-sign one. Compared:
 *  - header: input / output counts, fee, units, expiry, ruleset version;
 *  - inputs: the exact nullifier list (every input is a request coin);
 *  - outputs, position by position — owner (recipient for the recipient
 *    outputs, the sender for change), amount, token id, derived id; so
 *    [recipient NODUS][recipient token][token change?][native change?] is
 *    pinned order and all, one change per kind, all change to the sender;
 *  - sums: Σ native inputs == Σ native outputs + fee, and Σ token inputs ==
 *    Σ token outputs (i.e. native amount + native change + fee, and token
 *    amount + token change);
 *  - the decoded derived view (recipient-output count, native and token
 *    change) equals the plan's.
 * Every call and header field the builder wrote is compared in both runs;
 * the only thing not judged here is the signature itself (zero pre-sign;
 * post-sign the signer's pass-2 preflight re-derives commitments and
 * framing only — shared/dnac/env_preflight.c does not verify signatures).
 * @return NODUS_V2_SPEND_OK / _ERR_DECODE (mismatch) / the decoder's code. */
static int v2s_readback(const v2s_rb_t *rb, const uint8_t *env, size_t len,
                        nodus_v2_spend_decoded_t *dec) {
    int rc = nodus_v2_spend_decode_ex(env, len, rb->chain32, dec);
    if (rc != NODUS_V2_SPEND_OK) return rc;
    /* HF-10 §12 (R32): from generation 7 the first native input of the
     * built envelope must cover its own fee alone (P_fee) — the same
     * predicate the node's CheckTx and charge apply. Checked on the bytes
     * that are signed, not on the plan that produced them. */
    if (rb->check_fee_coin && !v2s_fee_coin_ok(rb, dec))
        return NODUS_V2_SPEND_ERR_FEE_COIN;
    if (dec->n_in != rb->n_in || dec->n_out != rb->n_out ||
        dec->fee != rb->fee || dec->units != rb->units ||
        dec->expiry_height != rb->expiry_height ||
        dec->ruleset_version != rb->ruleset_version ||
        memcmp(dec->in_nul, rb->nulls, (size_t)rb->n_in * 64) != 0 ||
        dec->n_recipient_out != rb->n_recipient_out ||
        dec->native_change != rb->native_change ||
        dec->token_change != rb->token_change)
        return NODUS_V2_SPEND_ERR_DECODE;
    static const uint8_t zero64[64] = {0};
    uint64_t nat_out = rb->fee, tok_out = 0;       /* nat_out starts at the fee */
    for (int o = 0; o < rb->n_out; o++) {
        const uint8_t *tok = rb->o_tok[o] ? rb->o_tok[o] : zero64;
        if (memcmp(dec->out_owner[o], rb->o_owner[o], 128) != 0 ||
            dec->out_amount[o] != rb->o_amt[o] ||
            memcmp(dec->out_token[o], tok, 64) != 0 ||
            memcmp(dec->out_id[o], rb->out_id[o], 64) != 0)
            return NODUS_V2_SPEND_ERR_DECODE;
        uint64_t *acc = memcmp(dec->out_token[o], zero64, 64) == 0 ? &nat_out
                                                                    : &tok_out;
        if (*acc > UINT64_MAX - dec->out_amount[o])
            return NODUS_V2_SPEND_ERR_DECODE;
        *acc += dec->out_amount[o];
    }
    if (nat_out != rb->sum_native_in || tok_out != rb->sum_token_in)
        return NODUS_V2_SPEND_ERR_DECODE;
    return NODUS_V2_SPEND_OK;
}

static int v2s_presign_check(const uint8_t *env, size_t len, void *ctx) {
    nodus_v2_spend_decoded_t dec;
    return v2s_readback((const v2s_rb_t *)ctx, env, len, &dec) == NODUS_V2_SPEND_OK
               ? 0 : -1;
}

int nodus_v2_spend_build(const nodus_v2_spend_build_req_t *req,
                         nodus_v2_spend_built_t *out,
                         nodus_v2_spend_err_t *err) {
    err_reset(err);
    if (!out) return NODUS_V2_SPEND_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (!req || !req->rs || !req->rs->meter_policy || !req->chain32 ||
        !req->pk || !req->sk || !req->to_fp || !req->coins || !req->plan ||
        !req->rand || req->plan->n_in < 1 ||
        req->plan->n_in > (int)NODUS_V2_SPEND_MAX_IN ||
        (req->amount_all && req->token))
        return NODUS_V2_SPEND_ERR_ARG;
    /* every plan index must point inside the coin array the planner planned
     * over — checked before the first coin is dereferenced */
    for (int j = 0; j < req->plan->n_in; j++)
        if (req->plan->idx[j] < 0 || req->plan->idx[j] >= req->plan->n_coins)
            return NODUS_V2_SPEND_ERR_ARG;
    /* The mempool lifetime rule (decision 2026-09-25-mempool-policy.md 1,
     * nodus_types.h NODUS_CMT_APP_MAX_EXPIRY_AHEAD): CheckTx refuses expiry
     * 0 and anything past its tip + 100; the preflight refuses expiry below
     * the candidate tip + 1. A tip of 0 is refused too: the node-reported
     * height is FAIL-OPEN (0 on a read fault — note 2026-09-26 item 2), and
     * an expiry anchored on it would be dead on arrival. */
    if (req->tip == 0 || req->expiry_height <= req->tip ||
        req->expiry_height - req->tip > (uint64_t)NODUS_CMT_APP_MAX_EXPIRY_AHEAD)
        return NODUS_V2_SPEND_ERR_EXPIRY;

    const nodus_v2_spend_plan_t *p = req->plan;
    const int is_native = req->token == NULL;
    int rc = NODUS_V2_SPEND_ERR_ALLOC;
    uint8_t *call = malloc(2 + (size_t)NODUS_V2_SPEND_MAX_IN * 64 +
                           (size_t)NODUS_V2_SPEND_MAX_OUTS *
                               NODUS_V2_SPEND_OUT_LEN);
    uint8_t *auth = calloc(1, V2S_AUTH_LEN);
    dna_env_preflight_t *pf = calloc(1, sizeof(*pf));
    uint8_t *env_bytes = NULL;
    size_t env_len = 0;
    if (!call || !auth || !pf) goto done;

    /* sender fingerprint (the utxo owner form: 128 lowercase hex of
     * SHA3-512(pk)) — every change output's owner; recipient likewise */
    uint8_t sender_raw[64];
    char sender_fp[QGP_FP_HEX_BUFFER], to_fp[QGP_FP_HEX_BUFFER];
    if (qgp_sha3_512(req->pk, V2S_PK_LEN, sender_raw) != 0) {
        rc = NODUS_V2_SPEND_ERR_HASH;
        goto done;
    }
    qgp_fp_raw_to_hex(sender_raw, sender_fp);
    qgp_fp_raw_to_hex(req->to_fp, to_fp);

    /* inputs: strictly ascending nullifiers on the wire */
    uint8_t nulls[NODUS_V2_SPEND_MAX_IN][64];
    for (int j = 0; j < p->n_in; j++)
        memcpy(nulls[j], req->coins[p->idx[j]].nul, 64);
    qsort(nulls, (size_t)p->n_in, 64, nodus_v2_nul_cmp);

    size_t off = 0;
    call[off++] = (uint8_t)p->n_in;
    for (int j = 0; j < p->n_in; j++) { memcpy(call + off, nulls[j], 64); off += 64; }

    /* per-kind input sums, from the request's own coins (never from the
     * plan's derived fields): the read-back proves outputs + fee against
     * them. A coin that is neither native (0) nor the requested token (1) is
     * not a coin this spend can use. */
    uint64_t sum_native_in = 0, sum_token_in = 0;
    for (int j = 0; j < p->n_in; j++) {
        const nodus_v2_coin_t *cn = &req->coins[p->idx[j]];
        uint64_t *acc = cn->kind == 0 ? &sum_native_in
                      : cn->kind == 1 ? &sum_token_in : NULL;
        if (!acc || *acc > UINT64_MAX - cn->amount) {
            rc = NODUS_V2_SPEND_ERR_ARG;
            goto done;
        }
        *acc += cn->amount;
    }

    /* outputs, in this exact order: recipient NODUS (two-asset only),
     * recipient (the asset sent), token change, native change */
    const char    *o_owner[NODUS_V2_SPEND_MAX_OUTS];
    uint64_t       o_amt[NODUS_V2_SPEND_MAX_OUTS];
    const uint8_t *o_tok[NODUS_V2_SPEND_MAX_OUTS];
    int n_out = 0;
    const int two_asset = !is_native && req->native_amount > 0;
    if (req->native_amount != 0 && (is_native || req->amount_all)) {
        rc = NODUS_V2_SPEND_ERR_ARG;
        goto done;
    }
    /* amount_all: this plan's ONE coin minus the fee (> 0 — the planner
     * only picks coins above the fee) */
    if (req->amount_all && p->native_in <= req->fee) {
        rc = NODUS_V2_SPEND_ERR_ARG;
        goto done;
    }
    const uint64_t send_amt = req->amount_all ? p->native_in - req->fee
                                              : req->amount;
    if (send_amt == 0) { rc = NODUS_V2_SPEND_ERR_ARG; goto done; }
    if (two_asset) {
        o_owner[n_out] = to_fp; o_amt[n_out] = req->native_amount;
        o_tok[n_out] = NULL; n_out++;
    }
    o_owner[n_out] = to_fp; o_amt[n_out] = send_amt;
    o_tok[n_out] = is_native ? NULL : req->token; n_out++;
    if (!is_native && p->token_change > 0) {
        o_owner[n_out] = sender_fp; o_amt[n_out] = p->token_change;
        o_tok[n_out] = req->token; n_out++;
    }
    if (p->native_change > 0) {
        o_owner[n_out] = sender_fp; o_amt[n_out] = p->native_change;
        o_tok[n_out] = NULL; n_out++;
    }
    call[off++] = (uint8_t)n_out;
    uint8_t out_id[NODUS_V2_SPEND_MAX_OUTS][64];
    const uint8_t *oid_chain =
        nodus_v2_out_id_chain(req->rs->core_ruleset_version, req->chain32);
    const uint64_t shard_m = req->shard_m;
    for (int o = 0; o < n_out; o++) {
        /* shard: re-draw the seed until the output id (= the new coin's
         * nullifier) lands in THIS shard — expected shard_m draws; the
         * bound only turns a broken random source into an error */
        const unsigned long max_draws = 64ul * (unsigned long)shard_m + 64ul;
        unsigned long draws = 0;
        for (;;) {
            uint8_t seed[32];
            if (req->rand(req->rand_ctx, seed, sizeof(seed)) != 0) {
                rc = NODUS_V2_SPEND_ERR_RANDOM;
                goto done;
            }
            nodus_v2_xfer_out_put(call + off, o_owner[o], o_amt[o], o_tok[o],
                                  seed);
            /* the output id the chain will derive (rtn_out_ids): from
             * generation 7 it mixes the chain id in (Z-22) */
            if (nodus_v2_out_id(call + off, seed, oid_chain, out_id[o]) !=
                NODUS_V2_SPEND_OK) {
                rc = NODUS_V2_SPEND_ERR_HASH;
                goto done;
            }
            if (shard_m <= 1) break;
            uint64_t key = 0;
            for (int b = 0; b < 8; b++) key = (key << 8) | out_id[o][b];
            if (key % shard_m == req->shard_i) break;
            if (++draws >= max_draws) {
                if (err) err->draws = draws;
                rc = NODUS_V2_SPEND_ERR_SHARD_DRAWS;
                goto done;
            }
        }
        off += NODUS_V2_SPEND_OUT_LEN;
    }
    /* two outputs deriving one id is a deterministic chain reject
     * (rtn_out_ids) — only a broken random source gets here */
    for (int a = 0; a < n_out; a++)
        for (int b = a + 1; b < n_out; b++)
            if (memcmp(out_id[a], out_id[b], 64) == 0) {
                rc = NODUS_V2_SPEND_ERR_DUP_OUTPUT;
                goto done;
            }
    const uint32_t call_len = (uint32_t)off;

    dna_env_leg_in_t leg;
    memset(&leg, 0, sizeof(leg));
    leg.hdr.domain_id            = DNA_DOMAIN_CORE;
    leg.hdr.runtime_op           = DNA_CORERULE_SPEND;
    leg.hdr.ruleset_version      = req->rs->core_ruleset_version;
    leg.hdr.access_mode          = DNA_ENV_ACCESS_INVOKE;
    leg.hdr.auth_kind            = NODUS_RT_AUTHKIND_DSA87_MULTI_V1;
    leg.hdr.call_len             = call_len;
    leg.hdr.auth_len             = V2S_AUTH_LEN;
    /* the EXACT effects this leg emits — the units right-sized below price
     * exactly this declaration */
    nodus_v2_spend_effect_decl((uint32_t)p->n_in, (uint32_t)n_out,
                               &leg.hdr.res_max_effects,
                               &leg.hdr.res_max_effect_bytes);
    leg.call_data = call;
    leg.auth_data = auth;                    /* pass 1 needs a zero blob */

    dna_env_in_t env_in;
    memset(&env_in, 0, sizeof(env_in));
    env_in.expiry_height       = req->expiry_height;
    env_in.fee_amount          = req->fee;
    env_in.leg_count           = 1;
    env_in.legs                = &leg;

    uint64_t units = 0;                      /* reads: in_count + 1 */
    if (nodus_v2_spend_ceiling(&env_in, req->rs->meter_policy,
                               (uint32_t)p->n_in + 1u, &units) != 0) {
        rc = NODUS_V2_SPEND_ERR_METER;
        goto done;
    }
    env_in.res_max_total_units = units;
    /* the planner priced this shape already; an envelope whose own units
     * need more than the fee would be refused by every node (code 9).
     * Never true while gas_price 0. */
    if (req->gas_price != 0 &&
        (units > UINT64_MAX / req->gas_price ||
         units * req->gas_price > req->fee)) {
        if (err) { err->units = units; err->fee = req->fee; }
        rc = NODUS_V2_SPEND_ERR_UNITS_OVER_FEE;
        goto done;
    }

    dna_env_leg_ctx_t lctx;
    memset(&lctx, 0, sizeof(lctx));
    lctx.domain_id       = DNA_DOMAIN_CORE;
    lctx.ruleset_version = req->rs->core_ruleset_version;
    memcpy(lctx.ruleset_hash, req->rs->core_ruleset_hash, 64);

    /* what the envelope must read back as — checked BEFORE the signature
     * (the pre-sign hook) and again on the signed bytes */
    v2s_rb_t rb;
    memset(&rb, 0, sizeof(rb));
    rb.n_in            = p->n_in;
    rb.nulls           = (const uint8_t (*)[64])nulls;
    rb.n_out           = n_out;
    for (int o = 0; o < n_out; o++) {
        rb.o_owner[o] = o_owner[o];
        rb.o_amt[o]   = o_amt[o];
        rb.o_tok[o]   = o_tok[o];
        memcpy(rb.out_id[o], out_id[o], 64);
    }
    rb.fee             = req->fee;
    rb.units           = units;
    rb.expiry_height   = req->expiry_height;
    rb.ruleset_version = req->rs->core_ruleset_version;
    rb.sum_native_in   = sum_native_in;
    rb.sum_token_in    = sum_token_in;
    rb.native_change   = p->native_change;
    rb.token_change    = is_native ? 0 : p->token_change;
    rb.n_recipient_out = two_asset ? 2 : 1;
    rb.chain32         = req->chain32;      /* the decoder gates on the leg */
    rb.check_fee_coin  = nodus_v2_core_version_is_gen7(
                             req->rs->core_ruleset_version);
    rb.coins           = req->coins;
    rb.n_coins         = p->n_coins;

    uint8_t *auths[1] = { auth };
    rc = nodus_v2_env_sign_one_key_checked(&env_in, auths, &lctx, req->chain32,
                                           req->tip, req->pk, req->sk,
                                           &env_bytes, &env_len, pf, err,
                                           v2s_presign_check, &rb);
    if (rc != NODUS_V2_SPEND_OK) goto done;

    /* read back what was BUILT, and refuse if it is not what was asked */
    rc = v2s_readback(&rb, env_bytes, env_len, &out->dec);
    if (rc != NODUS_V2_SPEND_OK) goto done;

    memcpy(out->wire_id, pf->wire_id, 64);
    memcpy(out->intent_id, pf->intent_id, 64);
    out->env = env_bytes;
    out->env_len = env_len;
    env_bytes = NULL;
    rc = NODUS_V2_SPEND_OK;

done:
    if (rc != NODUS_V2_SPEND_OK) memset(&out->dec, 0, sizeof(out->dec));
    /* a refused signed buffer and the auth blob that held its signature are
     * wiped before they are freed */
    if (env_bytes) qgp_secure_memzero(env_bytes, env_len);
    free(env_bytes);
    free(pf);
    if (auth) qgp_secure_memzero(auth, V2S_AUTH_LEN);
    free(auth);
    free(call);
    return rc;
}
