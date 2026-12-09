/**
 * @file nodus_witness_rt_native.h
 * @brief READ-ONLY description of one committed native envelope leg —
 *        the effects the compiled SYSTEM / DNA_CORE runtime
 *        (nodus_witness_rt_native.c) derived for it, recomputed from the
 *        leg's own call bytes by the SAME static decoders and output-id
 *        derivations the exec hooks run.
 *
 * WHY THIS EXISTS (scan-v3, decision docs/plans/decisions/
 * 2026-09-28-scan-v3-query.md; design docs/plans/2026-09-28-scan-v3-
 * design.md, item 1): the `dnac_v3_block` client query reports what an
 * APPLIED item did — coins consumed, coins created, value burned, the
 * SYSTEM record written. Those layouts are consensus encodings that live
 * in exactly one file; a second decoder elsewhere would be a second
 * implementation able to drift. This entry point keeps every byte offset
 * and every preimage inside nodus_witness_rt_native.c.
 *
 * PURITY: no database, no clock, no RNG, no allocation, no global state.
 * It executes nothing and changes nothing — it only parses the call bytes
 * the exec hook parsed and recomputes the identities the exec hook
 * derived. It does NOT re-judge the leg (no ownership, balance, lock or
 * quorum check): it is meaningful ONLY for a leg of an envelope the chain
 * APPLIED (result code 0), which the caller must establish from the
 * stored FinalizeBlock response. (One labeled exception in this header:
 * nodus_rt_native_validator_owner reads the database — it is not part of
 * the describer.)
 *
 * @file nodus_witness_rt_native.h
 */

#ifndef NODUS_WITNESS_RT_NATIVE_H
#define NODUS_WITNESS_RT_NATIVE_H

#include <stdint.h>
#include <stddef.h>

#include "dnac/env_wire.h"
#include "witness/nodus_witness_runtime.h"   /* nodus_rt_auth_verdict_t */

#ifdef __cplusplus
extern "C" {
#endif

/** Inputs one CORE leg can consume: the SPEND/BURN/SYSFUND transfer
 *  section's in_count ceiling (RTN_SPEND_MAX_IN, the largest of the
 *  three parsers' bounds; TOKEN_CREATE's is 14). */
#define NODUS_RT_DESC_MAX_IN   15u
/** Coins one CORE leg can create: RTN_SPEND_MAX_OUT (16) wire outputs
 *  plus ONE release coin — the SYSFUND UNDELEGATE release or (Nodus EVM) the
 *  EVMFUND WITHDRAW / REDEEM release; a leg carries at most one. */
#define NODUS_RT_DESC_MAX_OUT  17u

/** The SYSTEM record a leg writes (none for a CORE leg). */
typedef enum {
    NODUS_RT_DESC_REC_NONE             = 0,
    NODUS_RT_DESC_REC_STAKE            = 1,
    NODUS_RT_DESC_REC_DELEGATE         = 2,
    NODUS_RT_DESC_REC_UNSTAKE          = 3,
    NODUS_RT_DESC_REC_UNDELEGATE       = 4,
    NODUS_RT_DESC_REC_VALIDATOR_UPDATE = 5,
    NODUS_RT_DESC_REC_CHAIN_CONFIG     = 6
} nodus_rt_desc_rec_t;

/** One coin the leg created — exactly the utxo_set row fields the exec
 *  hook's CREATE effect carries (owner / amount / token / unlock) plus
 *  its identity (the utxo_set primary key). */
typedef struct {
    uint8_t  id[64];
    uint8_t  owner_hex[128];      /* 128 lowercase hex, NOT NUL-terminated */
    uint64_t amount;
    uint8_t  token_id[64];        /* all-zero = native                     */
    uint64_t unlock_block;        /* 0 unless the UNDELEGATE release       */
} nodus_rt_desc_coin_t;

typedef struct {
    uint32_t domain_id;
    uint32_t runtime_op;

    /* CORE effects, in CALL order (never re-sorted) */
    uint8_t  n_consumed;
    uint8_t  consumed[NODUS_RT_DESC_MAX_IN][64];
    uint8_t  n_created;
    nodus_rt_desc_coin_t created[NODUS_RT_DESC_MAX_OUT];
    uint64_t burned;              /* BURN's burn_amount; 0 otherwise       */
    /* HF-4 NAME_REGISTER (design §1.7): the registered name and the
     * price paid into the reward pool. The price is NEVER folded into
     * `burned` — nothing is destroyed (a consumer would show it as
     * "Burned"). name_len 0 = not a registration. */
    uint8_t  name_len;
    uint8_t  name[36];            /* name_len bytes, NOT NUL-terminated    */
    uint64_t name_price;
    /* Nodus EVM CORE EVMFUND (design 2026-10-04-nodus-evm-chain-integration §2,
     * §5): the funding role (NODUS_RT_EVMFUND_ROLE_*, 0 = not an EVMFUND
     * leg) and the CORE EVM reserve move in raw units — DEPOSIT locks
     * `reserve_in`, RELEASE (WITHDRAW / REDEEM) pays `reserve_out` out
     * as the release coin in `created`; FEE moves neither. */
    uint8_t  evm_role;
    uint64_t reserve_in;
    uint64_t reserve_out;

    /* SYSTEM record — only the fields its kind names are meaningful.
     * Fingerprints are the RAW SHA3-512 of the call-carried pubkey (the
     * identity the exec hook binds the row to). HF-6 sub-slice 3c: for a
     * generation-4 call of ops 2..5 (design rev 6 §2 — recognised by its
     * length) they are the 64-byte values the call CARRIES instead:
     * rec_delegator_fp = delegator_fp (still an address) and
     * rec_validator_fp = validator_id (NOT an address — a semantic shift
     * for the consumers until the RPC slice exposes owner_fp, §9).
     * HF-6 sub-slice 3e: `rec_v2` = 1 marks exactly that case (the record
     * leg is the generation-4 layout, so rec_validator_fp holds the
     * validator_id), 0 otherwise — a consumer that needs the validator's
     * ADDRESS resolves owner_fp through nodus_rt_native_validator_owner
     * (state, so not here). */
    uint8_t  rec_v2;
    nodus_rt_desc_rec_t rec;
    uint8_t  rec_validator_fp[64];   /* STAKE, DELEGATE, UNSTAKE,
                                      * UNDELEGATE, VALIDATOR_UPDATE     */
    uint8_t  rec_delegator_fp[64];   /* DELEGATE, UNDELEGATE             */
    uint8_t  rec_dest_fp[64];        /* STAKE: the unstake destination   */
    uint64_t rec_amount;             /* STAKE bond; DELEGATE/UNDELEGATE  */
    uint16_t rec_commission_bps;     /* STAKE, VALIDATOR_UPDATE          */
    uint8_t  cc_param_id;            /* CHAIN_CONFIG                     */
    uint64_t cc_new_value;
    uint64_t cc_effective;
} nodus_rt_leg_desc_t;

/**
 * Describe leg `leg_index` of the decoded envelope `env`.
 *
 * Per op, the decoder and derivation it reuses (all static in
 * nodus_witness_rt_native.c, the SAME calls the exec hooks make):
 *   CORE SPEND        rtn_spend_parse + rtn_out_ids
 *   CORE BURN         rtn_burn_parse  + rtn_out_ids (+ burn_amount)
 *   CORE TOKEN_CREATE rtn_tc_parse    + rtn_out_ids
 *   CORE SYSFUND      rtn_sysfund_shape + rtn_sysfund_parse + rtn_out_ids,
 *                     the sibling SYSTEM leg's rtn_sys_call_flow, and —
 *                     for an UNDELEGATE release — rtn_sysfund_release_coin
 *                     (the helper rtn_sysfund_exec itself calls)
 *   SYSTEM STAKE / DELEGATE / UNSTAKE / UNDELEGATE / VALIDATOR_UPDATE
 *                     rtn_sys_stake_shape + rtn_stake_parse /
 *                     rtn_deleg_parse / rtn_vupd_parse
 *   SYSTEM CHAIN_CONFIG rtn_cc_parse
 *   CORE EVMFUND      nodus_rt_evm_pair_check (leg 0 of exactly [CORE
 *                     EVMFUND] + [EVM op]) + rtn_evmfund_parse +
 *                     rtn_out_ids, the sibling EVM leg's head through
 *                     nodus_rt_evm_call_head (amount, recipient) and —
 *                     for RELEASE — rtn_evmfund_release_coin (the helper
 *                     rtn_evmfund_exec itself calls); fills evm_role and
 *                     reserve_in / reserve_out
 *   EVM (domain 2)    any op whose call head decodes
 *                     (nodus_rt_evm_call_head): a descriptor with NO
 *                     native-coin effects (n_consumed = n_created = 0,
 *                     rec NONE) — the EVM leg moves no UTXO; its value
 *                     movement is the CORE sibling's. What the EVM leg
 *                     did is the stored receipt (evm_receipts), not
 *                     something this describer derives.
 *
 * @param global_height the height the envelope was APPLIED at (the
 *        release coin's lock is derived from it, as in exec).
 * @param intent_id the envelope's committed intent identity (the release
 *        coin's identity preimage, as in exec); may be NULL only when no
 *        UNDELEGATE release can arise (it is checked where it is needed).
 * @return 0 described; -1 the leg names an op this file does not execute
 *         or its call bytes do not parse (for an APPLIED leg that means
 *         this build cannot describe what the chain did — the caller must
 *         fail, never answer partially); -2 a hash-backend fault.
 */
int nodus_rt_native_describe_leg(const dna_env_view_t *env,
                                 uint16_t leg_index,
                                 uint64_t global_height,
                                 const uint8_t *intent_id,
                                 nodus_rt_leg_desc_t *out);

/**
 * HF-10 Z-22: nodus_rt_native_describe_leg with the wire-output identity of
 * the generation the leg was APPLIED under. `oid_chain` NULL = generation
 * <= 6 (the source derivation, exactly what the function above reports);
 * non-NULL = the 32-byte chain id of an item applied at generation >=
 * NODUS_RT_GEN_SLASH, whose wire outputs are stored under
 * nodus_rt_core_wire_out_id's chain-bound id. The caller picks it from the
 * generation of the block that applied the item (the describer reads no
 * state): a caller that reports ids of a generation-7 item through the
 * function above names coins that do not exist.
 */
int nodus_rt_native_describe_leg_ex(const dna_env_view_t *env,
                                    uint16_t leg_index,
                                    uint64_t global_height,
                                    const uint8_t *intent_id,
                                    const uint8_t *oid_chain,
                                    nodus_rt_leg_desc_t *out);

struct nodus_witness;

/**
 * HF-10 Z-22 (WP7): the `oid_chain` argument of
 * nodus_rt_native_describe_leg_ex for an item applied in block `height` —
 * the ONE source every scan / address-index describer caller uses. NULL
 * (generation <= 6: the source derivation) when no chain_config param-26
 * (RULESET_GEN_SLASH) row is in force at `height`; otherwise the chain's
 * 32-byte id, written to `chain_out` (generation >= 7). Block A-1 reads
 * "no row in force" (the row is effective at A) and is judged by
 * generation 6; block A reads the row and is judged by generation 7.
 * Reads committed chain_config and the genesis row; node-local fault ->
 * -1, never a made-up generation.
 * @return 0 (*oid_chain_out NULL or &chain_out[0]); -1 fault / bad args.
 */
int nodus_rt_native_block_oid_chain(struct nodus_witness *w, uint64_t height,
                                    uint8_t chain_out[DNA_CHAIN_ID_LEN],
                                    const uint8_t **oid_chain_out);

/**
 * Nodus EVM P4-C (scan): the signer fingerprint of leg `leg_index` of a
 * COMMITTED item — SHA3-512 of the first submitter pubkey of a kind-1
 * (NODUS_RT_AUTHKIND_DSA87_MULTI_V1) auth blob, through the auth hook's
 * OWN framing parser (rtn_auth_submitters) with signature verification
 * OFF. The apply verified the signatures when it applied the item; this
 * reads no clock, no state and verifies nothing, so it is meaningful
 * ONLY for an item whose stored result code is 0 (the caller's duty —
 * the same contract as nodus_rt_native_describe_leg). The EVM sender of
 * an EVM leg is bytes [0..32] of this fingerprint (design §2; the
 * runtime's `signer_fp[0][0..32]`, nodus_witness_rt_evm.c).
 * @param n_signers_out the submitter count (may be NULL).
 * @return 0; -1 not a kind-1 leg or its framing does not parse; -2 a
 *         hash-backend fault or bad arguments.
 */
int nodus_rt_native_committed_signer_fp(const dna_env_view_t *env,
                                        uint16_t leg_index,
                                        uint8_t fp_out[64],
                                        uint16_t *n_signers_out);

/**
 * HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4 §2
 * "Same owner, two names pending") — the CheckTx-only synthetic OWNER
 * conflict key of a CORE NAME_REGISTER leg: the CORE adapter's read-only
 * OWNER op id and the leg's owner — the verified verdict's signer_fp[0]
 * (auth_kind 1) or, HF-8 (decision docs/plans/decisions/2026-10-21-hf8-
 * activation.md, "ekle."), the satisfied vault's msig_addr[0] (auth_kind
 * 3: one descriptor, satisfied, no foreign signer). The derivation is the
 * read plan's and the exec's own (rt_native.c rtn_name_owner_of). Kind 3
 * is accepted here without the HF-8 flag: the dry run calls this only
 * after the exec accepted the leg, and the exec refuses kind 3 while the
 * flag is off. The CheckTx dry run appends it to its conflict rows so one
 * node's mempool admits one registration per owner. Mempool only — it
 * never reaches consensus state or a result.
 * @return 0 key filled; 1 the leg is not a CORE NAME_REGISTER leg (no
 *         key); -1 bad arguments or an owner shape the exec refuses.
 */
int nodus_rt_core_name_owner_key(const dna_env_view_t *env,
                                 uint16_t leg_index,
                                 const nodus_rt_auth_verdict_t *verdict,
                                 uint32_t *op_id_out,
                                 uint8_t key_out[64]);

struct nodus_witness;

/**
 * HF-6 sub-slice 3e (design docs/plans/2026-10-03-hf5-validator-owner-
 * stake-design.md rev 6 §9 — minimal RPC arm): the owner_fp of the
 * generation-4 validator `validator_id`, read from its
 * v2_validator_roles row (owner_fp is immutable, K3 — the current row
 * answers for every height the row has existed).
 *
 * NOT part of the describer and NOT a consensus read: it touches the
 * database (unlike everything else in this header) and serves only
 * node-local displays — the RPC handlers (validator list, delegations,
 * scan-v3 record) and the address-history index. No root, vote or
 * validity path calls it. A row whose owner_fp is not exactly 64 bytes
 * is a fault, never a value.
 * @return 0 found (*owner_out set); 1 no row; -1 fault / bad arguments.
 */
int nodus_rt_native_validator_owner(struct nodus_witness *w,
                                    const uint8_t validator_id[64],
                                    uint8_t owner_out[64]);

/* ── HF-11 (plan docs/plans/approved/2026-12-09-hf11.md §2.5 steps 4, 6) —
 * the tally phase's access to the governance rows. The row byte layouts
 * (the GOVPROP / GOVVOTE values, the proposal key = param_id u32 BE ‖
 * effective u64 BE) live in nodus_witness_rt_native.c only. ──────────────*/

/** One OPEN proposal as the tally phase needs it. */
typedef struct {
    uint8_t  pkey[12];            /* param_id u32 BE ‖ effective u64 BE    */
    uint64_t new_value;
    uint64_t proposal_height;
    uint64_t nonce;
    uint8_t  proposer[64];        /* the proposing seat's fingerprint      */
    uint8_t  tx_hash[64];         /* the proposal item's intent identity   */
} nodus_rt_gov_prop_t;

/** One vote of one proposal. */
typedef struct {
    uint8_t voter[64];            /* SHA3-512(the voter's consensus key)   */
    uint8_t option;               /* DNAC_GOV_OPT_*                        */
} nodus_rt_gov_vote_t;

/**
 * The OPEN proposals whose `proposal_height` is `proposal_height`, in
 * ASCENDING proposal-key bytes (a stable total key). `*out` is malloc'd
 * (the caller frees; NULL for none). @return 0 / -1 (read failure or a
 * malformed row — a node fault).
 */
int nodus_rt_gov_proposals_ending_at(struct nodus_witness *w,
                                     uint64_t proposal_height,
                                     nodus_rt_gov_prop_t **out, size_t *n);

/**
 * The votes of the proposal `pkey`, ascending voter fingerprint (one
 * PRIMARY KEY range read). `*out` malloc'd. @return 0 / -1.
 */
int nodus_rt_gov_votes_of(struct nodus_witness *w, const uint8_t pkey[12],
                          nodus_rt_gov_vote_t **out, size_t *n);

/**
 * Move an OPEN proposal to a final status (DNAC_GOV_STATUS_PASSED /
 * REJECTED / FAILED). @return 0 / -1 (no such OPEN row, bad status, SQL).
 */
int nodus_rt_gov_set_status(struct nodus_witness *w, const uint8_t pkey[12],
                            uint8_t status);

/**
 * Write the chain_config_history row of a PASSED proposal exactly as the
 * CHAIN_CONFIG exec writes it (`commit_block` = the tally block,
 * `tx_hash` = the proposal's intent identity), through the SYSTEM
 * adapter's probe, the ONE precondition decision (CREATE / ABSENT) and
 * mutate — never a bare INSERT.
 * @return 0 written; 1 the key is occupied (the adapter's PRECOND_EXISTS:
 *         the proposal FAILS, nothing is written); -2 any other adapter
 *         status (a node fault).
 */
int nodus_rt_gov_history_create(struct nodus_witness *w, uint8_t param_id,
                                uint64_t effective, uint64_t new_value,
                                uint64_t commit_block, uint64_t nonce,
                                const uint8_t tx_hash[64]);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_RT_NATIVE_H */
