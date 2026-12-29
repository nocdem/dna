/**
 * Nodus — DNAC Client Handlers
 *
 * Post-auth Tier 2 handlers for DNAC client methods.
 * Each handler decodes CBOR args from the raw payload, queries
 * witness DB, and sends a CBOR response via TCP.
 *
 * R3 W4 — dnac_spend is now SYNCHRONOUS on a version-3 chain: the Comet
 * mempool's CheckTx verdict IS the answer (see handle_dnac_spend below).
 * The closed lane's async COMMIT-triggered receipt (send_spend_result,
 * the leader/forward machinery) is deleted with it.
 *
 * Ported from dnac/src/witness/bft_main.c handler functions.
 */

#include "witness/nodus_witness_handlers.h"
#include "witness/nodus_witness_read_svc.h"  /* HF-11 P4: the read sink + service */
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_p2p.h"    /* bonded set + signed ADDR (F5) */
#include "witness/nodus_witness_merkle.h"
#include "witness/nodus_witness_validator.h"
#include "witness/nodus_witness_delegation.h"
#include "witness/nodus_witness_committee.h"
/* FLEET-TM-R3 W3 (package C2a, item 6) — the cometbft startup table's
 * mempool, for the CheckTx-immediate client-submit lane. */
#include "witness/nodus_witness_cmt_node.h"
#include "dnac/cmt_mem.h"
/* dnac_light_block — the LightBlock proto codec (light client package 1)
 * and the block / state store accessors it is built from. */
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_evr.h"          /* CMT_EVR_MAX_MSG_BYTES (dnac_light_evidence) */
#include "witness/nodus_witness_cmt_store.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"
#include "protocol/nodus_tier3.h"   /* nodus_t3_tx_size_limit (was via peer.h) */
#include "transport/nodus_tcp.h"
#include "witness/nodus_witness_host.h"
#include "crypto/nodus_sign.h"
#include "crypto/nodus_identity.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_u128.h"
#include "crypto/utils/qgp_log.h"
#include "nodus/nodus_chain_config.h"       /* HF-1: dnac_fee_info gas_price */
#include "dnac/dnac.h"                      /* DNAC_CFG_GAS_PRICE_RAW_PER_UNIT */
/* scan-v3 — dnac_v3_block: the wire's bounds (nodus.h, shared with the
 * client decoder), the version-3 tip and item classifier, the claim
 * nullifier derivation, the read-only leg describer and the envelope /
 * claim codecs. */
#include "nodus/nodus.h"
#include "witness/nodus_witness_v2_produce.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_rt_native.h"
#include "witness/nodus_witness_addr_index.h"   /* dnac_addr_history     */
#include "witness/nodus_witness_v2_claims.h"    /* HF-4: runtime_for     */
#include "witness/nodus_witness_runtime.h"      /* HF-4: generation      */
#include "witness/nodus_witness_v2_storage.h"   /* dnac_storage_status   */
/* dnac_node_duties — the archive overlap, the last storage report, the
 * consensus reactor's peer table */
#include "witness/nodus_witness_storage_holder.h"
#include "witness/nodus_witness_storage_reporter.h"
#include "dnac/cmt_conr.h"
#include "dnac/cmt_ps.h"
#include "witness/nodus_witness_v2_epoch.h"     /* HF-6 3e: key generation */
#include "witness/nodus_witness_vset.h"         /* Z-30a: the seat's id   */
#include "dnac/valbind_wire.h"                  /* Z-30a: migrated id     */
#include "dnac/env_wire.h"
#include "dnac/manifest_wire.h"
#include "dnac/msig_wire.h"                 /* dnac_msig_* member gate */
#include "nodus/nodus_v2_spend.h"           /* dnac_msig_utxo "nul" cap */
#include "dnac/ledger_ids.h"
/* Nodus EVM P4-C — dnac_v3_block's "ev": the shared call / receipt codec
 * (always compiled, nodus/CMakeLists.txt — no EVM engine needed) */
#include "dnac/evm_call_wire.h"
#ifdef NODUS_EVM_ENABLED
/* Nodus EVM §18 — the EVM read RPC (the "Nodus EVM §18" section below) */
#include "witness/nodus_witness_rt_evm.h"
#include "client/nodus_v2_evm.h"
#include "dnac/evm_call_wire.h"
#include "evm/evm.h"
#include "evm/evm_gas.h"                     /* the rows/bytes → gas pins */
#include "crypto/hash/keccak256.h"
#include "witness/nodus_witness_v2_schema.h" /* the evm_logs cursor scan  */
#include "witness/nodus_witness_v2_shadow.h" /* HF-9 WP5: dnac_hf9_shadow */
#include "witness/nodus_witness_state_proof.h" /* HF-9 WP6: dnac_state_proof */
#endif

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */

#define LOG_TAG "WITNESS-DNAC"

#ifdef QGP_FAULT_INJECT
/* ══════════════════════════════════════════════════════════════════════
 * TEST ONLY (-DQGP_FAULT_INJECT=ON, never a Release build): NODUS_FAULT_LIE
 * - "a node that lies to a wallet" (wallet node list plan 12.1, rows W2 and
 * H1; stagef test_wallet_node_list.sh part g). The variable holds the names
 * of the lies that are on, separated by commas; a name may carry one number
 * after a colon (falseheight:100). The process reads it at every answer, so
 * the stagef scenario sets it for the whole run of ONE node, the eighth,
 * which is registered under a key of its own. Every false answer writes one
 * WARN line "QGP_FAULT_INJECT lie=<name>: ..." - the scenario counts these
 * lines, which is the proof that the liar WAS ASKED. Nothing else in this
 * file changes when the flag is off: every line below sits inside this
 * conditional or inside a conditional of its own.
 *
 *   swallow      dnac_spend: the transaction is answered "approved" without
 *                CheckTx and without a mempool; its wire id and intent id are
 *                kept for falseblock
 *   falseblock   dnac_v3_block: the block that follows the swallowed payment
 *                shows it as an applied envelope (the lie of plan 9.1)
 *   falsename    dnac_name_lookup: a false owner (a free name is "found")
 *   falseprice   dnac_fee_info: gas_price * 1000 + 1
 *   falseheight  dnac_supply "tip" and dnac_utxo "block_height" are
 *                <n> blocks ahead (default 100)
 *   fakecoin     dnac_utxo: one coin that does not exist, owned by the
 *                asking session, is added to the list
 * A false and an old state proof (falseproof, oldproof): the same variable,
 * read in nodus_witness_state_proof.c. A record that is there is "not there"
 * (norecord): read in kad/kad_node_client.c.
 * ══════════════════════════════════════════════════════════════════════ */
static bool lie_on_arg(const char *name, long *arg)
{
    const char *e = getenv("NODUS_FAULT_LIE");
    const size_t n = strlen(name);

    while (e && *e) {
        const char *end = strchr(e, ',');
        const size_t tl = end ? (size_t)(end - e) : strlen(e);

        if (tl >= n && memcmp(e, name, n) == 0 && (tl == n || e[n] == ':')) {
            if (arg && tl > n + 1)
                *arg = strtol(e + n + 1, NULL, 10);
            return true;
        }
        e = end ? end + 1 : NULL;
    }
    return false;
}
static bool lie_on(const char *name) { return lie_on_arg(name, NULL); }

#define LIE_SAY(name, ...) do { \
        char lie_msg_[160]; \
        snprintf(lie_msg_, sizeof(lie_msg_), __VA_ARGS__); \
        QGP_LOG_WARN(LOG_TAG, "QGP_FAULT_INJECT lie=%s: %s", name, lie_msg_); \
    } while (0)

/* the payments this node swallowed (witness loop only: dnac_spend and
 * dnac_v3_block both run on it) */
#define LIE_SWALLOWED_MAX 16
static struct {
    uint8_t  wire[64];
    uint8_t  intent[64];
    uint64_t fake_height;       /* the block that "carries" it: tip + 1 at the swallow */
} g_lie_swallowed[LIE_SWALLOWED_MAX];
static unsigned g_lie_swallowed_n;

/* The wire id and the intent id the chain gives these envelope bytes: the
 * derivation the application's own CheckTx entry uses
 * (nodus_cmt_app_entry_identity). */
static bool lie_envelope_ids(nodus_witness_t *w, const uint8_t *bytes,
                             size_t len, uint8_t wire[64], uint8_t intent[64],
                             uint64_t *tip_out)
{
    nodus_witness_v2_block_ctx_t *bctx = calloc(1, sizeof(*bctx));
    dna_env_preflight_t          *pf   = calloc(1, sizeof(*pf));
    nodus_v2_envelope_t           env;
    uint64_t                      tip = 0;
    bool                          ok = false;

    if (!bctx || !pf) goto done;
    if (nodus_witness_v2_tip_height(w, &tip) != 0) goto done;
    if (nodus_witness_v2_block_ctx_build(w, tip + 1u, bctx) != 0) goto done;
    env.env_bytes = bytes;
    env.env_len   = len;
    if (nodus_witness_v2_env_preflight_batch(w, tip + 1u, bctx->rulesets,
                                             bctx->n_rulesets, &env, 1, pf,
                                             NULL, NULL) != NODUS_V2_ENV_OK)
        goto done;
    memcpy(wire, pf->wire_id, 64);
    memcpy(intent, pf->intent_id, 64);
    *tip_out = tip;
    ok = true;
done:
    free(pf);
    free(bctx);
    return ok;
}
#endif /* QGP_FAULT_INJECT */

/* Max UTXOs per query response (dnac_utxo and dnac_msig_utxo). 100 until
 * 2026-11-26; raised to 1000 by the operator ("3 icin her ikisi de"). An
 * answer of 1000 coins is about 460 KB on the wire (dnac_utxo_answer_send
 * reserves 2560 B per coin = 2.5 MB), below the 1 MiB output pause and the
 * 5 MiB frame (nodus_types.h). Must equal NODUS_DNAC_MAX_UTXO_RESULTS. */
#define DNAC_MAX_UTXO_RESULTS   1000
_Static_assert(DNAC_MAX_UTXO_RESULTS == NODUS_DNAC_MAX_UTXO_RESULTS,
               "server and client coin-list caps differ");

/* Spend result status codes */
#define DNAC_STATUS_APPROVED   0
#define DNAC_STATUS_REJECTED   1
#define DNAC_STATUS_ERROR      2

/* Max validator entries returned per validator_list_query. Page size cap. */
#define DNAC_VALIDATOR_LIST_MAX_RESULTS   256

/* Max delegation rows returned per dnac_delegations query. Expected real-world
 * cardinality per delegator is small; 256 covers v1 scale with headroom. */
#define DNAC_MAX_DELEGATIONS_RESULTS      256

/* ── CBOR response helpers ───────────────────────────────────────── */

/**
 * Encode DNAC T2 response header:
 *   {"t": txn_id, "y": "r", "q": method, "r": { ... }}
 * Caller provides map_count for the "r" map.
 */
static void enc_dnac_response(cbor_encoder_t *enc, uint32_t txn_id,
                                const char *method, size_t r_map_count) {
    cbor_encode_map(enc, 4);
    cbor_encode_cstr(enc, "t");  cbor_encode_uint(enc, txn_id);
    cbor_encode_cstr(enc, "y");  cbor_encode_cstr(enc, "r");
    cbor_encode_cstr(enc, "q");  cbor_encode_cstr(enc, method);
    cbor_encode_cstr(enc, "r");
    cbor_encode_map(enc, r_map_count);
}

/** Send CBOR error response using standard T2 format. */
static void send_error(struct nodus_tcp_conn *conn, uint32_t txn_id,
                         int code, const char *msg) {
    uint8_t buf[512];
    size_t len = 0;
    if (nodus_t2_error(txn_id, code, msg, buf, sizeof(buf), &len) == 0)
        nodus_read_reply_send(conn, buf, len);
}

/* ── CBOR arg decoding helpers ───────────────────────────────────── */

/**
 * Decode a CBOR "a" (args) map from raw T2 payload.
 * Positions the decoder at the start of the args map entries.
 *
 * @param payload   Raw CBOR T2 message
 * @param len       Payload length
 * @param dec       [out] Decoder positioned at args map entries
 * @param args_count [out] Number of entries in args map
 * @return 0 on success, -1 if "a" key not found
 */
static int decode_args(const uint8_t *payload, size_t len,
                        cbor_decoder_t *dec, size_t *args_count) {
    cbor_decoder_init(dec, payload, len);

    cbor_item_t top = cbor_decode_next(dec);
    if (top.type != CBOR_ITEM_MAP) return -1;

    for (size_t i = 0; i < top.count; i++) {
        cbor_item_t key = cbor_decode_next(dec);
        if (key.type != CBOR_ITEM_TSTR) {
            cbor_decode_skip(dec);
            continue;
        }

        if (key.tstr.len == 1 && key.tstr.ptr[0] == 'a') {
            cbor_item_t args = cbor_decode_next(dec);
            if (args.type != CBOR_ITEM_MAP) return -1;
            *args_count = args.count;
            return 0;
        }

        cbor_decode_skip(dec);
    }

    return -1;  /* "a" key not found */
}

/** Match a CBOR text key against a C string. */
static bool key_match(const cbor_item_t *key, const char *name) {
    size_t nlen = strlen(name);
    return key->type == CBOR_ITEM_TSTR &&
           key->tstr.len == nlen &&
           memcmp(key->tstr.ptr, name, nlen) == 0;
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_supply — Query supply state
 *
 * Request:  "a": {}
 * Response: "r": {"genesis":N, "burned":N, "current":N, "last_seq":N,
 *                 "chain_id":bstr[32] (legacy, 16 real bytes + 16 zeros),
 *                 "chain_id32":bstr[32] (D-16 rev 7, W4-CC — ADDITIVE,
 *                 present only when w->v2_successor: the full 32-byte
 *                 derived chain id, the SAME value the T3 wire's
 *                 verbs 35-41 bind as their frame's chain_id. This is a
 *                 client-server RPC field only — no consensus wire
 *                 carries it. nodus-cli's `chain-config propose` reads
 *                 it so the operator never has to paste a chain id by
 *                 hand.),
 *                 "tip":N (scan-v3, ADDITIVE, successor only: the
 *                 committed version-3 height MAX(v2_blocks.global_height)
 *                 — the explorer's sync bound),
 *                 "reward_pool":N, "treasury":[N × 9], "unclaimed":N
 *                 (decision 2026-09-30-scan-supply-buckets.md, ADDITIVE,
 *                 successor only and only when the supply row exists:
 *                 the validator reward reserve left, v2_treasury.balance
 *                 of pool 1..9 in order, and the native coin's unclaimed
 *                 distribution total — wire and meaning in nodus.h
 *                 beside nodus_client_dnac_supply_buckets)}
 *
 * Reply size, successor arm, worst case (every uint 9 bytes, txn_id 5):
 * envelope 29 + genesis 17 + burned 16 + current 17 + last_seq 18 +
 * chain_id 43 + chain_id32 45 + tip 13 + reward_pool 21 + treasury 91 +
 * unclaimed 19 = 329 bytes of the 512-byte buffer.
 * ════════════════════════════════════════════════════════════════════ */

_Static_assert(NODUS_WITNESS_SUPPLY_TREASURY_POOLS == NODUS_DNAC_TREASURY_POOLS,
               "the dnac_supply treasury array is the public pool count");

static void handle_dnac_supply(nodus_witness_t *w,
                                 struct nodus_tcp_conn *conn,
                                 uint32_t txn_id) {
    nodus_witness_supply_t supply;
    nodus_witness_supply_view_t view;
    int rc;

    memset(&view, 0, sizeof(view));
    if (w->v2_successor) {
        /* scan-v3 "tip" (decision 2026-09-28-scan-v3-query.md (2)) and
         * the supply buckets (decision 2026-09-30-scan-supply-buckets.md)
         * are read with the supply row at ONE reading moment
         * (nodus_witness_supply_view_get), so `current` and the buckets
         * can be subtracted from each other. A fault answers an error,
         * never zeros: a 0 tip would tell the explorer the chain has no
         * blocks, a 0 bucket would inflate the circulating figure. */
        if (nodus_witness_supply_view_get(w, &view) != 0) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "supply state unreadable");
            return;
        }
        supply = view.supply;
        rc = view.has_supply ? 0 : 1;
    } else {
        rc = nodus_witness_supply_get(w, &supply);
    }
    /* No supply row (pre-genesis): there is no reward_pool to report, so
     * the bucket keys are left out rather than sent as zeros. */
    bool buckets = w->v2_successor && rc == 0;
    size_t rcount = w->v2_successor ? (buckets ? 10 : 7) : 5;

    uint8_t buf[512];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));

    if (rc != 0) {
        enc_dnac_response(&enc, txn_id, "dnac_supply", rcount);
        cbor_encode_cstr(&enc, "genesis");
        cbor_encode_uint(&enc, 0);
        cbor_encode_cstr(&enc, "burned");
        cbor_encode_uint(&enc, 0);
        cbor_encode_cstr(&enc, "current");
        cbor_encode_uint(&enc, 0);
        cbor_encode_cstr(&enc, "last_seq");
        cbor_encode_uint(&enc, 0);
        cbor_encode_cstr(&enc, "chain_id");
        cbor_encode_bstr(&enc, w->chain_id, 32);
    } else {
        enc_dnac_response(&enc, txn_id, "dnac_supply", rcount);
        cbor_encode_cstr(&enc, "genesis");
        cbor_encode_uint(&enc, supply.genesis_supply);
        cbor_encode_cstr(&enc, "burned");
        cbor_encode_uint(&enc, supply.total_burned);
        cbor_encode_cstr(&enc, "current");
        cbor_encode_uint(&enc, supply.current_supply);
        cbor_encode_cstr(&enc, "last_seq");
        cbor_encode_uint(&enc, supply.last_sequence);
        cbor_encode_cstr(&enc, "chain_id");
        cbor_encode_bstr(&enc, w->chain_id, 32);
    }
    if (w->v2_successor) {
#ifdef QGP_FAULT_INJECT
        {
            long ahead = 100;
            if (lie_on_arg("falseheight", &ahead) && ahead > 0) {
                LIE_SAY("falseheight", "dnac_supply tip %llu named as %llu",
                        (unsigned long long)view.tip,
                        (unsigned long long)view.tip + (unsigned long)ahead);
                view.tip += (uint64_t)ahead;
            }
        }
#endif
        cbor_encode_cstr(&enc, "chain_id32");
        cbor_encode_bstr(&enc, w->v2_chain32, 32);
        cbor_encode_cstr(&enc, "tip");
        cbor_encode_uint(&enc, view.tip);
    }
    if (buckets) {
        cbor_encode_cstr(&enc, "reward_pool");
        cbor_encode_uint(&enc, view.supply.reward_pool);
        cbor_encode_cstr(&enc, "treasury");
        cbor_encode_array(&enc, NODUS_WITNESS_SUPPLY_TREASURY_POOLS);
        for (size_t i = 0; i < NODUS_WITNESS_SUPPLY_TREASURY_POOLS; i++)
            cbor_encode_uint(&enc, view.treasury[i]);
        cbor_encode_cstr(&enc, "unclaimed");
        cbor_encode_uint(&enc, view.unclaimed);
    }

    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) {
        nodus_read_reply_send(conn, buf, rlen);
    } else {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    }
}

/* ══════════════════════���═════════════════════════════════════════════
 * dnac_fee_info — Return current dynamic fee parameters
 *
 * Response: { base_fee, mempool, min_fee, gas_price, token_create_fee,
 *             stake_min, storage_bond, power_cap_bps,
 *             delegate_name_required, np, ns }
 * Client uses min_fee directly when building TX.
 *
 * stake_min / storage_bond / power_cap_bps (HF-6 slice 8a): chain_config
 * params 19 / 21 / 20 active at tip + 1, compiled defaults with no row
 * (see the read below).
 *
 * delegate_name_required (HF-8 pre-vote package, decision 2026-10-21-
 * hf8-activation.md): chain_config param 17 active at tip + 1 — 0 = a
 * DELEGATE needs no name, 1 = a non-exempt delegator must own an
 * on-chain name (see the read below).
 *
 * token_create_fee (final pre-testnet wipe W-C, decision 2026-09-28-
 * token-create-fee-governance.md) = the committed TOKEN_CREATE_FEE_RAW
 * (chain_config param 6) active at tip + 1; with no row active, the
 * compiled NODUS_W_TOKEN_CREATE_FEE (a version-4 genesis always writes
 * the height-0 row, so that arm is a pre-genesis node or an older
 * chain). Same fault rule as gas_price: a read fault is an error, never
 * a fabricated value. An older client decoder skips the unknown key.
 *
 * gas_price (HF-1, decision 2026-09-25-gas-price.md "HF-1 O4": the CLI
 * price source) = the committed GAS_PRICE_RAW_PER_UNIT active at tip + 1
 * — the height the next envelope is judged at by CheckTx — 0 when no row
 * is active (the rule is off). A client builds fee = max(min_fee,
 * res_max_total_units × gas_price). An older server sends no such key;
 * the client decoder then leaves it 0, which again means "rule off".
 * A height or price READ FAULT answers an error, never a gas_price of 0:
 * a fabricated 0 would tell the client the rule is off and it would
 * build an envelope every node refuses.
 * ════════════════════════════════════════════════════════════════════ */

static void handle_dnac_fee_info(nodus_witness_t *w,
                                  struct nodus_tcp_conn *conn,
                                  uint32_t txn_id) {
    /* R3 W4 — there is no local mempool on the version-3 lane (the Comet
     * mempool replaces it, and its depth is not a fee input — CheckTx
     * admission does not read it either). The surge term is therefore
     * always 0 and min_fee always equals base_fee; kept as a formula
     * rather than folded to a constant so the wire shape (the "mempool"
     * key) and the surge-step constant stay meaningful if a future engine
     * re-derives this from the Comet mempool's own size. */
    int mp_count = 0;
    uint64_t base_fee = NODUS_W_BASE_TX_FEE;
    uint64_t min_fee = base_fee * (1 + (uint64_t)mp_count / NODUS_W_FEE_SURGE_STEP);

    /* HF-1: the price at tip + 1, read on the CHECKED height accessor
     * (the fail-open nodus_witness_block_height answers 0 on a fault,
     * which would ask for the price at height 1). A node with no chain
     * open yet (pre-genesis: chain_id all zero, db NULL — the checked
     * accessor's first arm) holds no chain_config rows at all: 0 is the
     * true answer there, and get_u64 would refuse a NULL db. */
    uint64_t gas_price = 0;
    uint64_t tip = 0;
    if (nodus_witness_block_height_checked(w, &tip) != 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "chain height unreadable");
        return;
    }
    if (w->db &&
        nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_GAS_PRICE_RAW_PER_UNIT,
                                   tip + 1, 0ULL, &gas_price) < 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "gas price unreadable");
        return;
    }
    /* W-C: the token-creation fee at tip + 1, the same accessor and the
     * same fault rule. The default is the compiled floor, never 0. */
    uint64_t token_create_fee = NODUS_W_TOKEN_CREATE_FEE;
    if (w->db &&
        nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_TOKEN_CREATE_FEE_RAW,
                                   tip + 1, NODUS_W_TOKEN_CREATE_FEE,
                                   &token_create_fee) < 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "token-create fee unreadable");
        return;
    }

    /* HF-4 (design §2 Price: "dnac_fee_info returns the computed tier
     * prices and any scheduled price row"): "np" = the four COMPUTED
     * prices at tip + 1 for names of 3 / 4 / 5 / 6+ characters (the
     * engine's own fold, dnac_name_price_for_len over params 10-13 with
     * the compiled defaults); "ns" = the committed params-10..13 rows
     * whose effective height is above tip + 1, ascending (effective,
     * param), at most NODUS_DNAC_NAME_SCHED_MAX — each {"p" u8, "v" u64,
     * "e" u64}. Same fault rule: unreadable = an error reply. Older
     * clients skip the two unknown keys. */
    uint64_t tiers[4] = { DNAC_NAME_PRICE_3P_DEFAULT,
                          DNAC_NAME_PRICE_4P_DEFAULT,
                          DNAC_NAME_PRICE_5P_DEFAULT,
                          DNAC_NAME_PRICE_6P_DEFAULT };
    struct { uint8_t p; uint64_t v, e; } sched[NODUS_DNAC_NAME_SCHED_MAX];
    size_t n_sched = 0;
    if (w->db) {
        for (int k = 0; k < 4; k++) {
            if (nodus_chain_config_get_u64(
                    w, (uint8_t)(DNAC_CFG_NAME_PRICE_3P + k), tip + 1,
                    tiers[k], &tiers[k]) < 0) {
                send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                           "name price unreadable");
                return;
            }
        }
        sqlite3_stmt *st = NULL;
        int ok = 0;
        if (sqlite3_prepare_v2(w->db,
                "SELECT param_id, new_value, effective_block FROM "
                "chain_config_history WHERE param_id BETWEEN ?1 AND ?2 "
                "AND effective_block > ?3 "
                "ORDER BY effective_block ASC, param_id ASC LIMIT ?4",
                -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_int(st, 1, (int)DNAC_CFG_NAME_PRICE_3P);
            sqlite3_bind_int(st, 2, (int)DNAC_CFG_NAME_PRICE_6P);
            sqlite3_bind_int64(st, 3, (sqlite3_int64)(tip + 1));
            sqlite3_bind_int(st, 4, (int)NODUS_DNAC_NAME_SCHED_MAX);
            int rc;
            ok = 1;
            while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
                sqlite3_int64 v = sqlite3_column_int64(st, 1);
                sqlite3_int64 e = sqlite3_column_int64(st, 2);
                if (v < 0 || e < 0) { ok = 0; break; }
                sched[n_sched].p = (uint8_t)sqlite3_column_int(st, 0);
                sched[n_sched].v = (uint64_t)v;
                sched[n_sched].e = (uint64_t)e;
                n_sched++;
            }
            if (ok && rc != SQLITE_DONE) ok = 0;
        }
        sqlite3_finalize(st);
        if (!ok) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "scheduled name prices unreadable");
            return;
        }
    }

    /* HF-6 slice 8a: the three generation-4 role parameters at tip + 1 —
     * stake_min (param 19, the STAKE bond floor), storage_bond (param 21,
     * the EXACT STORAGE_REGISTER bond) and power_cap_bps (param 20) — each
     * the committed row active at tip + 1 or its compiled default, so a
     * client builds a bond the chain accepts after a vote instead of a
     * compiled constant. Same fault rule as gas_price; in addition a
     * stored value outside the param's vote range answers an error (the
     * engine FAULTs on it — env_stake_min / env_storage_bond,
     * nodus_witness_power_cap_bps_for_epoch), never a value. NOTE
     * power_cap_bps: consensus keys the ratio on each SNAPSHOT's epoch
     * start (nodus_witness_power_cap_bps_for_epoch); this key is the value
     * in force at tip + 1, which governs from the first snapshot whose
     * epoch start is at or above that row's effective height. Older
     * clients skip the three unknown keys; an older server sends none
     * (the client then reads 0 = "not reported"). */
    uint64_t stake_min    = (uint64_t)DNAC_HF6_STAKE_MIN_DEFAULT;
    uint64_t storage_bond = (uint64_t)DNAC_HF6_STORAGE_BOND_DEFAULT;
    uint64_t power_cap    = (uint64_t)DNAC_HF6_POWER_CAP_BPS_DEFAULT;
    if (w->db) {
        if (nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_STAKE_MIN,
                                       tip + 1, stake_min, &stake_min) < 0 ||
            stake_min < (uint64_t)DNAC_HF6_STAKE_MIN_MIN ||
            stake_min > (uint64_t)INT64_MAX) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "stake minimum unreadable");
            return;
        }
        if (nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_STORAGE_BOND,
                                       tip + 1, storage_bond,
                                       &storage_bond) < 0 ||
            storage_bond < (uint64_t)DNAC_HF6_STORAGE_BOND_MIN ||
            storage_bond > (uint64_t)DNAC_HF6_STORAGE_BOND_MAX) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "storage bond unreadable");
            return;
        }
        if (nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_POWER_CAP_BPS,
                                       tip + 1, power_cap, &power_cap) < 0 ||
            power_cap < (uint64_t)DNAC_CFG_MIN_POWER_CAP_BPS ||
            power_cap > (uint64_t)DNAC_CFG_MAX_POWER_CAP_BPS) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "power cap unreadable");
            return;
        }
    }

    /* HF-8 pre-vote package (decision 2026-10-21-hf8-activation.md): is
     * "delegation requires an on-chain name" (chain_config param 17,
     * DELEGATE_NAME_REQUIRED) in force at tip + 1 — the height CheckTx
     * judges the next envelope at? The engine's own read
     * (nodus_witness_v2_apply.c env_delegate_name_required) statement for
     * statement, as stake_min above mirrors env_stake_min: the same
     * three-valued accessor, the same height, the same default 0 (no
     * active row = OFF), and a stored value other than 0 / ON answers an
     * error (the engine FAULTs on it), never a value. tip is this
     * function's checked read, which on a version-3 chain runs the
     * statement the CheckTx candidate height is derived from (MAX
     * global_height over v2_blocks). A node with no chain open (w->db
     * NULL, pre-genesis) holds no rows: 0, as for gas_price. Who is
     * EXEMPT is not this key's — the chain decides that per DELEGATE
     * (generation 4: delegator_fp == the validator row's owner_fp,
     * decision D3). An older server sends no such key; the client
     * decoder reports that as "unknown", never as "off". */
    uint64_t dlg_name = 0;
    if (w->db &&
        (nodus_chain_config_get_u64(w,
                                    (uint8_t)DNAC_CFG_DELEGATE_NAME_REQUIRED,
                                    tip + 1, 0ULL, &dlg_name) < 0 ||
         (dlg_name != 0ULL &&
          dlg_name != DNAC_CFG_DELEGATE_NAME_REQUIRED_ON))) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "delegation name rule unreadable");
        return;
    }

    /* 11 keys. Worst case: the response envelope 31 bytes + the 5 scalar
     * keys (<= 97) + the 3 HF-6 keys (stake_min 19, storage_bond 22,
     * power_cap_bps 17) + delegate_name_required (23 + 1 = 24) = 210,
     * inside the 256; "np" 3 + 1 + 4 × 9 = 40,
     * inside the 64; "ns" 4 + NODUS_DNAC_NAME_SCHED_MAX × 26, inside
     * the × 32. The rlen check below still refuses an overflow rather
     * than sending a truncated map. */
    uint8_t buf[256 + 64 + NODUS_DNAC_NAME_SCHED_MAX * 32];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));

    enc_dnac_response(&enc, txn_id, "dnac_fee_info", 11);
    cbor_encode_cstr(&enc, "base_fee");
    cbor_encode_uint(&enc, base_fee);
    cbor_encode_cstr(&enc, "mempool");
    cbor_encode_uint(&enc, (uint64_t)mp_count);
#ifdef QGP_FAULT_INJECT
    if (lie_on("falseprice")) {
        LIE_SAY("falseprice", "dnac_fee_info gas_price %llu named as %llu",
                (unsigned long long)gas_price,
                (unsigned long long)(gas_price * 1000u + 1u));
        gas_price = gas_price * 1000u + 1u;
    }
#endif
    cbor_encode_cstr(&enc, "min_fee");
    cbor_encode_uint(&enc, min_fee);
    cbor_encode_cstr(&enc, "gas_price");
    cbor_encode_uint(&enc, gas_price);
    cbor_encode_cstr(&enc, "token_create_fee");
    cbor_encode_uint(&enc, token_create_fee);
    cbor_encode_cstr(&enc, "stake_min");
    cbor_encode_uint(&enc, stake_min);
    cbor_encode_cstr(&enc, "storage_bond");
    cbor_encode_uint(&enc, storage_bond);
    cbor_encode_cstr(&enc, "power_cap_bps");
    cbor_encode_uint(&enc, power_cap);
    cbor_encode_cstr(&enc, "delegate_name_required");
    cbor_encode_uint(&enc, dlg_name);
    cbor_encode_cstr(&enc, "np");
    cbor_encode_array(&enc, 4);
    for (size_t len_i = 3; len_i <= 6; len_i++)
        cbor_encode_uint(&enc, dnac_name_price_for_len(tiers, len_i));
    cbor_encode_cstr(&enc, "ns");
    cbor_encode_array(&enc, n_sched);
    for (size_t k = 0; k < n_sched; k++) {
        cbor_encode_map(&enc, 3);
        cbor_encode_cstr(&enc, "p"); cbor_encode_uint(&enc, sched[k].p);
        cbor_encode_cstr(&enc, "v"); cbor_encode_uint(&enc, sched[k].v);
        cbor_encode_cstr(&enc, "e"); cbor_encode_uint(&enc, sched[k].e);
    }

    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) {
        nodus_tcp_send(conn, buf, rlen);
    } else {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    }
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_utxo — Query UTXOs by owner fingerprint
 *
 * Request:  "a": {"owner": cstr, "max": uint [, "tok": bstr(64)]}
 * Response: "r": {"count":N, "utxos":[{...},...]}
 *
 * tok (optional, operator 2026-10-22, decision
 * 2026-10-22-testnet-test-tokens-faucet-dex.md answer 3): exactly 64
 * bytes = a token id (all-zero = native); only coins of that token are
 * listed, in the same order, under the same cap. Any other type or
 * length, or a repeated "tok", is PROTOCOL_ERROR — never ignored. Absent
 * = the unchanged all-tokens answer. Node-local read, not consensus.
 *
 * owner: exactly 128 lowercase hex, == the session fingerprint (C11,
 * d40b89d1), else PROTOCOL_ERROR / NOT_AUTHENTICATED. A coin-store or
 * chain-height read fault is INTERNAL_ERROR, never an empty success
 * (BUGS.md Z-11).
 * ════════════════════════════════════════════════════════════════════ */

static void dnac_utxo_answer_send(nodus_witness_t *w,
                                  struct nodus_tcp_conn *conn,
                                  uint32_t txn_id, const char *method,
                                  const nodus_witness_utxo_entry_t *utxos,
                                  int count, bool with_trunc, bool trunc,
                                  int nul_marker);

static void handle_dnac_utxo(nodus_witness_t *w,
                               struct nodus_tcp_conn *conn,
                               const uint8_t *payload, size_t len,
                               uint32_t txn_id) {
    cbor_decoder_t dec;
    size_t args_count;
    if (decode_args(payload, len, &dec, &args_count) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                    "missing args map");
        return;
    }

    char owner[NODUS_KEY_HEX_LEN] = {0};
    int max_results = DNAC_MAX_UTXO_RESULTS;
    uint8_t tok[64];
    bool have_tok = false;
    bool have_sp = false, spendable_only = false;

    for (size_t i = 0; i < args_count; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key_match(&key, "sp")) {
            /* "sp" true = list only coins a spend in the next block may
             * use (unlock_block <= the tip), and add "trunc" to the answer
             * (operator 2026-11-26). An older node skips the key and
             * answers the plain listing; the client still filters. */
            cbor_item_t val = cbor_decode_next(&dec);
            if (have_sp || val.type != CBOR_ITEM_BOOL) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                            "sp must be one bool");
                return;
            }
            have_sp = true;
            spendable_only = val.bool_val;
        } else if (key_match(&key, "tok")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (have_tok || val.type != CBOR_ITEM_BSTR || val.bstr.len != 64) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                            "tok must be one 64-byte token id");
                return;
            }
            memcpy(tok, val.bstr.ptr, 64);
            have_tok = true;
        } else if (key_match(&key, "owner")) {
            cbor_item_t val = cbor_decode_next(&dec);
            /* BUGS.md Z-11: the owner is the canonical utxo_set owner text
             * or it is refused — exactly 128 lowercase hex, the shape
             * dnac_msig_utxo and dnac_addr_history already demand. It used
             * to be copied unchecked and cut at 255 bytes. */
            uint8_t owner_raw[NODUS_KEY_BYTES];
            if (val.type != CBOR_ITEM_TSTR ||
                val.tstr.len != NODUS_KEY_HEX_LEN - 1 ||
                nodus_witness_owner_hex_to_raw(val.tstr.ptr, val.tstr.len,
                                               owner_raw) != 0) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                            "owner must be one 128-character lowercase "
                            "hex string");
                return;
            }
            memcpy(owner, val.tstr.ptr, NODUS_KEY_HEX_LEN - 1);
            owner[NODUS_KEY_HEX_LEN - 1] = '\0';
        } else if (key_match(&key, "max")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_UINT) {
                max_results = (int)val.uint_val;
                if (max_results <= 0 || max_results > DNAC_MAX_UTXO_RESULTS)
                    max_results = DNAC_MAX_UTXO_RESULTS;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }

    if (owner[0] == '\0') {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                    "missing owner field");
        return;
    }

    /* C11 fix: require owner == authenticated session fingerprint */
    if (!conn->peer_id_set) {
        send_error(conn, txn_id, NODUS_ERR_NOT_AUTHENTICATED,
                    "session not authenticated");
        return;
    }
    {
        char session_hex[NODUS_KEY_HEX_LEN];
        for (int i = 0; i < NODUS_KEY_BYTES; i++)
            snprintf(session_hex + i * 2, NODUS_KEY_HEX_LEN - i * 2, "%02x",
                     conn->peer_id.bytes[i]);
        session_hex[128] = '\0';
        if (strcmp(owner, session_hex) != 0) {
            send_error(conn, txn_id, NODUS_ERR_NOT_AUTHENTICATED,
                        "owner must match authenticated session fingerprint");
            return;
        }
    }

    /* "sp": the coins a spend in block tip + 1 may use. The tip is read
     * here, before the listing; the answer's block_height is read again
     * by dnac_utxo_answer_send and is never lower, so every listed coin is
     * also unlocked at the height the answer reports. One row more than
     * the page decides "trunc" (as dnac_msig_utxo does). */
    uint64_t spend_height = 0;
    if (spendable_only) {
        uint64_t tip = 0;
        if (nodus_witness_block_height_checked(w, &tip) != 0 ||
            tip >= (uint64_t)INT64_MAX) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "chain height unreadable");
            return;
        }
        spend_height = tip + 1;
    }
    const int fetch = spendable_only ? max_results + 1 : max_results;

    nodus_witness_utxo_entry_t *utxos = calloc((size_t)fetch,
                                                  sizeof(nodus_witness_utxo_entry_t));
    if (!utxos) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return;
    }

    int count = 0;
    if ((spendable_only
            ? nodus_witness_utxo_spendable_by_owner(w, owner,
                                                    have_tok ? tok : NULL,
                                                    spend_height, utxos,
                                                    fetch, &count)
            : have_tok
            ? nodus_witness_utxo_by_owner_token(w, owner, tok, utxos,
                                                max_results, &count)
            : nodus_witness_utxo_by_owner(w, owner, utxos, max_results,
                                          &count)) != 0) {
        /* BUGS.md Z-11: a store fault is never an empty list (it used to
         * be logged and answered as success, count 0) — the same answer
         * dnac_msig_utxo gives. */
        QGP_LOG_ERROR(LOG_TAG, "dnac_utxo: owner=%.16s... coin list "
                      "unreadable", owner);
        free(utxos);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "coin list unreadable");
        return;
    }

    bool trunc = spendable_only && count > max_results;
    if (trunc) count = max_results;
    dnac_utxo_answer_send(w, conn, txn_id, "dnac_utxo", utxos, count,
                          spendable_only, trunc, -1);
    free(utxos);
}

/* The dnac_utxo answer body, shared by dnac_utxo and dnac_msig_utxo so
 * the two answer the same keys with the same per-entry encoding. Encodes
 * the T2 response for `count` entries of `utxos` under method name
 * `method` and sends it (or an INTERNAL_ERROR). `with_trunc` false =
 * exactly the three top-level keys dnac_utxo has always sent; true = the
 * same three, then a fourth, "trunc" (bool) = `trunc`, LAST, so the first
 * three are positionally identical. `nul_marker` >= 0 (dnac_msig_utxo with
 * "nul" only, requires with_trunc) adds a fifth key AFTER "trunc": "nul"
 * (uint) = nul_marker, the count of nullifiers the request named; < 0
 * adds nothing (every earlier answer, byte for byte). Does not free
 * `utxos`. */
static void dnac_utxo_answer_send(nodus_witness_t *w,
                                  struct nodus_tcp_conn *conn,
                                  uint32_t txn_id, const char *method,
                                  const nodus_witness_utxo_entry_t *utxos,
                                  int count, bool with_trunc, bool trunc,
                                  int nul_marker) {
    if (nul_marker >= 0 && !with_trunc) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "nul marker without trunc");
        return;
    }
    /* Phase 2 / Task 38 defined a per-UTXO proof block. Its wire keys
     * STAY (short CBOR keys to match existing conventions "n", "tid",
     * "bh"):
     *   pr_s : bstr — flat sibling buffer (depth * 64 bytes)
     *   pr_p : uint — position bitfield
     *   pr_d : uint — proof depth
     *   sr   : bstr — 64-byte root
     * but since the root-layout round (K3) they always carry depth 0, an
     * empty pr_s and an all-zero sr — see the loop below. The top-level
     * response still carries the latest committed block_height.
     *
     * BUGS.md Z-11: read on the CHECKED accessor. The fail-open
     * nodus_witness_block_height answers 0 on a fault, and a wallet takes
     * this block_height as the tip it compares each coin's "ub" against
     * and derives a spend's expiry from — a fault answers INTERNAL_ERROR
     * instead, for both callers (dnac_utxo and dnac_msig_utxo). */
    uint64_t latest_height = 0;
    if (nodus_witness_block_height_checked(w, &latest_height) != 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "chain height unreadable");
        return;
    }

    /* Per UTXO we encode at worst:
     *   8 base fields  ≈ 256 B (O15B §7 added "ub", a u64 ⇒ ≤ 12 B more;
     *                   the 256 B line item already had ample slack and the
     *                   2560 B per-entry round-up is unchanged)
     *   pr_s siblings  ≤ 32 * 64  = 2048 B (always 0 B since the
     *                   root-layout round; the budget is left as it was)
     *   pr_p / pr_d    ≈ 16 B
     *   sr             ≈ 70 B
     *   CBOR overhead  ≈ 64 B
     * ⇒ round to 2560 B per entry, plus 512 B top-level overhead. */
#ifdef QGP_FAULT_INJECT
    /* falseheight / fakecoin (the list of dnac_utxo only) */
    nodus_witness_utxo_entry_t *lie_list = NULL;
    if (strcmp(method, "dnac_utxo") == 0) {
        long ahead = 100;
        if (lie_on_arg("falseheight", &ahead) && ahead > 0) {
            LIE_SAY("falseheight", "dnac_utxo block_height %llu named as %llu",
                    (unsigned long long)latest_height,
                    (unsigned long long)latest_height + (unsigned long)ahead);
            latest_height += (uint64_t)ahead;
        }
        if (lie_on("fakecoin") && conn->peer_id_set) {
            lie_list = calloc((size_t)count + 1, sizeof(*lie_list));
            if (lie_list) {
                nodus_witness_utxo_entry_t *c = &lie_list[count];
                if (count > 0) memcpy(lie_list, utxos, (size_t)count * sizeof(*utxos));
                memset(c->nullifier, 0xFA, sizeof(c->nullifier));
                for (int i = 0; i < NODUS_KEY_BYTES; i++)
                    snprintf(c->owner + i * 2, sizeof(c->owner) - (size_t)i * 2,
                             "%02x", conn->peer_id.bytes[i]);
                c->amount = 5000000000ULL;          /* a coin that is not in the state */
                memset(c->tx_hash, 0xFB, sizeof(c->tx_hash));
                c->block_height = latest_height;
                utxos = lie_list;
                count++;
                LIE_SAY("fakecoin", "dnac_utxo lists a coin of %llu raw that does not exist",
                        (unsigned long long)c->amount);
            }
        }
    }
#endif
    size_t buf_size = 512 + ((size_t)count * 2560);
    uint8_t *buf = malloc(buf_size);
    if (!buf) {
#ifdef QGP_FAULT_INJECT
        free(lie_list);
#endif
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return;
    }

    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, buf_size);
    enc_dnac_response(&enc, txn_id, method,
                      (size_t)(with_trunc ? 4 : 3) + (nul_marker >= 0 ? 1u : 0u));

    cbor_encode_cstr(&enc, "count");
    cbor_encode_uint(&enc, (uint64_t)count);

    cbor_encode_cstr(&enc, "block_height");
    cbor_encode_uint(&enc, latest_height);

    cbor_encode_cstr(&enc, "utxos");
    cbor_encode_array(&enc, (size_t)count);

    for (int i = 0; i < count; i++) {
        /* Root-layout round (K3, 2026-09-25): the proof fields STAY on the
         * wire but always carry the degraded entry this handler already
         * emitted when no proof could be built — depth 0, no siblings,
         * zero positions, all-zero root. The proof it used to build
         * (nodus_witness_merkle_build_proof) anchored to the legacy
         * five-input state_root, which no block header carries, and the
         * client verifies only when depth > 0 AND a verified anchor is
         * installed (dnac/src/nodus/tcp_client.c) — no code installs
         * one. A client therefore stores the coin unverified, exactly as
         * before. A real UTXO proof needs a new design bound to the V2
         * global root (design doc, Threat Model "out of scope"). */
        uint8_t state_root[NODUS_MERKLE_HASH_LEN];
        memset(state_root, 0, sizeof(state_root));

        /* O15B §7 — 12 entries: the 11 shipped fields plus "ub".
         *
         * "ub" is the coin's unlock_block. Adding it is a client-server RPC
         * change only: no consensus wire, no transaction format, no block
         * header, no root. It is a pure ADDITION to a CBOR map, so an older
         * client that iterates keys and skips unknown ones is unaffected.
         *
         * It is required because the response already carries the chain's
         * "block_height" but gave the client nothing to compare it against,
         * so a wallet could not implement the very rule consensus enforces
         * (Rule D, nodus_witness_verify.c:730). */
        cbor_encode_map(&enc, 12);
        cbor_encode_cstr(&enc, "n");
        cbor_encode_bstr(&enc, utxos[i].nullifier, NODUS_T3_NULLIFIER_LEN);
        cbor_encode_cstr(&enc, "owner");
        cbor_encode_cstr(&enc, utxos[i].owner);
        cbor_encode_cstr(&enc, "amount");
        cbor_encode_uint(&enc, utxos[i].amount);
        cbor_encode_cstr(&enc, "tid");
        cbor_encode_bstr(&enc, utxos[i].token_id, 64);
        cbor_encode_cstr(&enc, "hash");
        cbor_encode_bstr(&enc, utxos[i].tx_hash, NODUS_T3_TX_HASH_LEN);
        cbor_encode_cstr(&enc, "idx");
        cbor_encode_uint(&enc, utxos[i].output_index);
        cbor_encode_cstr(&enc, "bh");
        cbor_encode_uint(&enc, utxos[i].block_height);
        cbor_encode_cstr(&enc, "ub");
        cbor_encode_uint(&enc, utxos[i].unlock_block);
        /* pr_s: a zero-length bstr (depth 0 ⇒ no siblings). A non-NULL
         * pointer is passed so the zero-byte copy never sees NULL. */
        cbor_encode_cstr(&enc, "pr_s");
        cbor_encode_bstr(&enc, state_root, 0);
        cbor_encode_cstr(&enc, "pr_p");
        cbor_encode_uint(&enc, 0);
        cbor_encode_cstr(&enc, "pr_d");
        cbor_encode_uint(&enc, 0);
        cbor_encode_cstr(&enc, "sr");
        cbor_encode_bstr(&enc, state_root, NODUS_MERKLE_HASH_LEN);
    }

    if (with_trunc) {
        cbor_encode_cstr(&enc, "trunc");
        cbor_encode_bool(&enc, trunc);
    }
    if (nul_marker >= 0) {
        cbor_encode_cstr(&enc, "nul");
        cbor_encode_uint(&enc, (uint64_t)nul_marker);
    }

    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) {
        nodus_read_reply_send(conn, buf, rlen);
    } else {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    }

    free(buf);
#ifdef QGP_FAULT_INJECT
    free(lie_list);
#endif
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_msig_utxo / dnac_msig_addr_history — a multisig VAULT MEMBER
 * reads the vault address's coins and history.
 *
 * Design docs/plans/2026-09-29-general-multisig-design.md §8 + §8.6 rev 2
 * (Kurultay #15, approved by the operator 2026-10-08:
 * docs/plans/decisions/2026-10-08-kurultay-15-vault-member-query-
 * summary.md). The wire is specified ONCE, in include/nodus/nodus.h
 * beside nodus_client_dnac_msig_utxo / nodus_client_dnac_msig_addr_
 * history. dnac_utxo and dnac_addr_history are NOT changed (C11,
 * d40b89d1): separate methods, so a node without them answers
 * PROTOCOL_ERROR "unknown DNAC method" — distinguishable from "not a
 * member" (NOT_AUTHENTICATED).
 *
 * THE GATE (msig_query_open, shared by both), in this order:
 *  a. the session is authenticated (conn->peer_id_set) — before any
 *     argument is decoded or anything is hashed;
 *  b. every argument decoded STRICTLY: each known key at most once, the
 *     right type, in bounds; unknown keys skipped; `owner` exactly 128
 *     lowercase hex; `msig` a bstr of 1..DNA_MSIG_MAX_DESC_LEN bytes —
 *     a bad `msig` is refused, never treated as absent; dnac_msig_utxo's
 *     optional `nul` (2026-10-13, nodus-cli `msig sign`'s input check) an
 *     array of 1..NODUS_DNAC_MSIG_MAX_NULS strictly ascending 64-byte
 *     bstr, exclusive with `max` → PROTOCOL_ERROR; dnac_msig_utxo's
 *     optional `tok` (BUGS.md W-17, dnac_utxo's key) one 64-byte bstr,
 *     exclusive with `nul` → PROTOCOL_ERROR;
 *  c. ONCE, after the loop: dna_msig_desc_parse(msig) == 0,
 *     dna_msig_address(msig) == owner (64 raw bytes), and the session's
 *     authenticated public key (conn->peer_pk: nodus_auth.c on the
 *     client port, nodus_witness_ipc.c's ipc_hello in a split node) is
 *     byte-equal to one of the descriptor's N keys → else
 *     NOT_AUTHENTICATED with ONE message whichever step failed. Step c
 *     is nodus_witness_msig_member_ok (nodus_witness_addr_index.c), the
 *     same function nodus_witness_msig_addr_history_build runs itself,
 *     so the history store cannot be reached without it;
 *  d. only then the store is read, for the canonical owner text.
 * Bounded work: ≤ 18162 B parsed, one SHA3-512, ≤ 7 memcmp of 2592 B.
 * Read-only, committed state only; no consensus path calls this (D8.1).
 * ════════════════════════════════════════════════════════════════════ */

_Static_assert(NODUS_DNAC_MSIG_MAX_DESC_LEN == DNA_MSIG_MAX_DESC_LEN,
               "nodus.h restates the longest multisig descriptor");

_Static_assert(NODUS_DNAC_MSIG_MAX_NULS == NODUS_V2_SPEND_MAX_IN,
               "nodus.h restates the chain's per-leg input ceiling");

typedef struct {
    char           owner[NODUS_KEY_HEX_LEN];   /* 128 lowercase hex + NUL */
    uint8_t        owner_raw[64];
    const uint8_t *msig;                       /* points into the payload */
    size_t         msig_len;
    bool           have_max, have_limit, have_before, have_bi, have_bq;
    uint64_t       max, limit, before, bi, bq;
    /* dnac_msig_utxo "nul" (2026-10-13): pointers into the payload,
     * strictly ascending, 1..NODUS_DNAC_MSIG_MAX_NULS of them */
    bool           have_nul;
    uint32_t       n_nul;
    const uint8_t *nul[NODUS_DNAC_MSIG_MAX_NULS];
    /* dnac_msig_utxo "tok" (BUGS.md W-17): points into the payload */
    bool           have_tok;
    const uint8_t *tok;
} msig_query_args_t;

/* THE GATE (a → b → c above). `history` selects the method's own keys:
 * false = dnac_msig_utxo ("max"), true = dnac_msig_addr_history
 * ("limit", "before", "bi", "bq"); a key of the other method is an
 * unknown key (skipped). @return 0 = `a` filled and the session is a
 * member; -1 = the error was SENT. */
static int msig_query_open(struct nodus_tcp_conn *conn,
                           const uint8_t *payload, size_t len,
                           uint32_t txn_id, bool history,
                           msig_query_args_t *a) {
    cbor_decoder_t dec;
    size_t         args_count;
    bool           have_owner = false, have_msig = false;

    memset(a, 0, sizeof(*a));
    if (!conn->peer_id_set) {
        send_error(conn, txn_id, NODUS_ERR_NOT_AUTHENTICATED,
                   "session not authenticated");
        return -1;
    }
    if (decode_args(payload, len, &dec, &args_count) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing args map");
        return -1;
    }
    for (size_t k = 0; k < args_count; k++) {
        cbor_item_t key = cbor_decode_next(&dec);
        cbor_item_t val;
        bool       *seen = NULL;
        uint64_t   *slot = NULL;

        if (key.type != CBOR_ITEM_TSTR) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "truncated or malformed args map");
            return -1;
        }
        if (key_match(&key, "owner")) {
            val = cbor_decode_next(&dec);
            if (have_owner || val.type != CBOR_ITEM_TSTR ||
                val.tstr.len != 128 ||
                nodus_witness_owner_hex_to_raw(val.tstr.ptr, val.tstr.len,
                                               a->owner_raw) != 0) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                           "owner must be one 128-character lowercase "
                           "hex string");
                return -1;
            }
            memcpy(a->owner, val.tstr.ptr, 128);
            a->owner[128] = '\0';
            have_owner = true;
            continue;
        }
        if (key_match(&key, "msig")) {
            val = cbor_decode_next(&dec);
            if (have_msig || val.type != CBOR_ITEM_BSTR ||
                val.bstr.len < 1 || val.bstr.len > DNA_MSIG_MAX_DESC_LEN) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                           "msig must be one byte string of 1..18162 "
                           "bytes");   /* DNA_MSIG_MAX_DESC_LEN */
                return -1;
            }
            a->msig     = val.bstr.ptr;
            a->msig_len = val.bstr.len;
            have_msig = true;
            continue;
        }
        if (!history && key_match(&key, "nul")) {
            /* 1..NODUS_DNAC_MSIG_MAX_NULS bstr of exactly 64 bytes,
             * strictly ascending (one canonical request, no duplicate) —
             * the bound is checked BEFORE any element is read */
            cbor_item_t arr = cbor_decode_next(&dec);
            bool ok = !a->have_nul && arr.type == CBOR_ITEM_ARRAY &&
                      arr.count >= 1 &&
                      arr.count <= NODUS_DNAC_MSIG_MAX_NULS;
            for (size_t j = 0; ok && j < arr.count; j++) {
                cbor_item_t n = cbor_decode_next(&dec);
                if (n.type != CBOR_ITEM_BSTR || n.bstr.len != 64 ||
                    (j > 0 && memcmp(a->nul[j - 1], n.bstr.ptr, 64) >= 0))
                    ok = false;
                else
                    a->nul[j] = n.bstr.ptr;
            }
            if (!ok || dec.error) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                           "nul must be one array of 1..15 strictly "
                           "ascending 64-byte strings");
                return -1;
            }
            a->n_nul = (uint32_t)arr.count;
            a->have_nul = true;
            continue;
        }
        if (!history && key_match(&key, "tok")) {
            val = cbor_decode_next(&dec);
            if (a->have_tok || val.type != CBOR_ITEM_BSTR ||
                val.bstr.len != 64) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                           "tok must be one 64-byte token id");
                return -1;
            }
            a->tok = val.bstr.ptr;
            a->have_tok = true;
            continue;
        }
        if (!history && key_match(&key, "max")) {
            seen = &a->have_max;    slot = &a->max;
        } else if (history && key_match(&key, "limit")) {
            seen = &a->have_limit;  slot = &a->limit;
        } else if (history && key_match(&key, "before")) {
            seen = &a->have_before; slot = &a->before;
        } else if (history && key_match(&key, "bi")) {
            seen = &a->have_bi;     slot = &a->bi;
        } else if (history && key_match(&key, "bq")) {
            seen = &a->have_bq;     slot = &a->bq;
        }
        if (!seen) {
            cbor_decode_skip(&dec);
            continue;
        }
        val = cbor_decode_next(&dec);
        if (*seen || val.type != CBOR_ITEM_UINT) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       history ? "limit / before / bi / bq must each be "
                                 "one uint"
                               : "max must be one uint");
            return -1;
        }
        *seen = true;
        *slot = val.uint_val;
    }
    if (dec.error || !have_owner || !have_msig) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid owner / msig");
        return -1;
    }
    if (history) {
        if (!a->have_limit || a->limit < 1 ||
            a->limit > NODUS_DNAC_ADDR_HISTORY_MAX_LIMIT ||
            ((a->have_bi || a->have_bq) && !a->have_before) ||
            a->bi > UINT32_MAX || a->bq > UINT32_MAX) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "invalid cursor or limit");
            return -1;
        }
    } else if (a->have_max &&
               (a->max < 1 || a->max > DNAC_MAX_UTXO_RESULTS)) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "max must be 1..100");
        return -1;
    } else if (a->have_max && a->have_nul) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "max and nul are exclusive");
        return -1;
    } else if (a->have_tok && a->have_nul) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "tok and nul are exclusive");
        return -1;
    }

    /* step c — the same test the history builder runs itself */
    if (!nodus_witness_msig_member_ok(conn->peer_pk.bytes, a->owner_raw,
                                      a->msig, a->msig_len)) {
        send_error(conn, txn_id, NODUS_ERR_NOT_AUTHENTICATED,
                   NODUS_WITNESS_MSIG_NOT_MEMBER);
        return -1;
    }
    return 0;
}

/* dnac_msig_utxo "nul" (nodus.h; the input check of nodus-cli `msig sign`,
 * design 2026-10-03-hf5-validator-owner-stake §2 "ÖDEYİCİ BAĞLAMA"
 * 2026-10-13): of the request's named coins, the unspent CORE ones owned
 * by `a->owner`, any token, written in request order (strictly ascending
 * nullifier). A named coin that is absent, spent or another owner's is
 * simply not written. One primary-key lookup per name (utxo_set.nullifier
 * is the PRIMARY KEY, nodus_witness.c), at most NODUS_DNAC_MSIG_MAX_NULS.
 * The row discipline is nodus_witness_utxo_by_owner's (nodus_witness_db.c,
 * not on this change's file list — restated here, not shared): CORE
 * domain only where the column exists, a NEGATIVE stored unlock_block
 * reads as locked forever; stricter here: a wrong-size nullifier / token /
 * tx_hash blob, a non-integer or negative amount, or any step error is a
 * FAULT (-1) — never a partial answer (nodus/CLAUDE.md "A DB failure is
 * never a value"). Read-only, committed state, node-local; no consensus
 * path calls it. @return 0 (*count_out written) / -1 fault. */
static int msig_utxo_by_nuls(nodus_witness_t *w, const msig_query_args_t *a,
                             nodus_witness_utxo_entry_t *out,
                             int *count_out) {
    *count_out = 0;
    if (!w || !w->db) return -1;
    int has_dom = 0;
    {
        sqlite3_stmt *pt = NULL;
        if (sqlite3_prepare_v2(w->db, "PRAGMA table_info(utxo_set)", -1,
                               &pt, NULL) != SQLITE_OK)
            return -1;
        int prc;
        while ((prc = sqlite3_step(pt)) == SQLITE_ROW) {
            const unsigned char *nm = sqlite3_column_text(pt, 1);
            if (nm && strcmp((const char *)nm, "domain_id") == 0)
                has_dom = 1;
        }
        sqlite3_finalize(pt);
        if (prc != SQLITE_DONE) return -1;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            has_dom
            ? "SELECT nullifier, owner, amount, token_id, tx_hash, "
              "output_index, block_height, unlock_block FROM utxo_set "
              "WHERE nullifier = ?1 AND owner = ?2 AND domain_id = ?3"
            : "SELECT nullifier, owner, amount, token_id, tx_hash, "
              "output_index, block_height, unlock_block FROM utxo_set "
              "WHERE nullifier = ?1 AND owner = ?2", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    int count = 0, rc = -1;
    for (uint32_t i = 0; i < a->n_nul; i++) {
        sqlite3_reset(st);
        sqlite3_clear_bindings(st);
        sqlite3_bind_blob(st, 1, a->nul[i], 64, SQLITE_STATIC);
        sqlite3_bind_text(st, 2, a->owner, 128, SQLITE_STATIC);
        if (has_dom)
            sqlite3_bind_int64(st, 3, (sqlite3_int64)DNA_DOMAIN_CORE);
        int s = sqlite3_step(st);
        if (s == SQLITE_DONE) continue;              /* not the vault's  */
        if (s != SQLITE_ROW) goto done;
        nodus_witness_utxo_entry_t *e = &out[count];
        memset(e, 0, sizeof(*e));
        if (sqlite3_column_type(st, 0) != SQLITE_BLOB ||
            sqlite3_column_bytes(st, 0) != NODUS_T3_NULLIFIER_LEN ||
            sqlite3_column_type(st, 2) != SQLITE_INTEGER ||
            sqlite3_column_int64(st, 2) < 0 ||
            sqlite3_column_type(st, 3) != SQLITE_BLOB ||
            sqlite3_column_bytes(st, 3) != 64 ||
            sqlite3_column_type(st, 4) != SQLITE_BLOB ||
            sqlite3_column_bytes(st, 4) != NODUS_T3_TX_HASH_LEN)
            goto done;
        memcpy(e->nullifier, sqlite3_column_blob(st, 0),
               NODUS_T3_NULLIFIER_LEN);
        memcpy(e->owner, a->owner, 128);             /* == the WHERE      */
        e->owner[128] = '\0';
        e->amount = (uint64_t)sqlite3_column_int64(st, 2);
        memcpy(e->token_id, sqlite3_column_blob(st, 3), 64);
        memcpy(e->tx_hash, sqlite3_column_blob(st, 4), NODUS_T3_TX_HASH_LEN);
        e->output_index = (uint32_t)sqlite3_column_int(st, 5);
        e->block_height = (uint64_t)sqlite3_column_int64(st, 6);
        sqlite3_int64 ub = sqlite3_column_int64(st, 7);
        e->unlock_block = (ub < 0) ? UINT64_MAX : (uint64_t)ub;
        if (sqlite3_step(st) != SQLITE_DONE) goto done;  /* PK: one row  */
        count++;
    }
    rc = 0;
done:
    sqlite3_finalize(st);
    if (rc == 0) *count_out = count;
    return rc;
}

static void handle_dnac_msig_utxo(nodus_witness_t *w,
                                  struct nodus_tcp_conn *conn,
                                  const uint8_t *payload, size_t len,
                                  uint32_t txn_id) {
    msig_query_args_t a;
    if (msig_query_open(conn, payload, len, txn_id, false, &a) != 0)
        return;

    if (a.have_nul) {
        /* the named coins only (nodus.h "nul"); "trunc" false, the
         * "nul" marker = the count named */
        nodus_witness_utxo_entry_t *nu =
            calloc(NODUS_DNAC_MSIG_MAX_NULS, sizeof(*nu));
        if (!nu) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "allocation failed");
            return;
        }
        int nc = 0;
        if (msig_utxo_by_nuls(w, &a, nu, &nc) != 0) {
            free(nu);
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "coin list unreadable");
            return;
        }
        dnac_utxo_answer_send(w, conn, txn_id, "dnac_msig_utxo", nu, nc,
                              true, false, (int)a.n_nul);
        free(nu);
        return;
    }

    int max_results = a.have_max ? (int)a.max : DNAC_MAX_UTXO_RESULTS;

    /* One more than the page: a (max + 1)-th row is what "trunc" means.
     * nodus_witness_utxo_by_owner (and its "tok" form _token, BUGS.md
     * W-17: the filter is applied before the page, so another token's
     * coins cannot push this token's out of it) orders by (amount DESC,
     * nullifier ASC), a total order, so the first `max` rows are the ones
     * dnac_utxo would have answered with the same max and tok. */
    nodus_witness_utxo_entry_t *utxos =
        calloc((size_t)max_results + 1u, sizeof(nodus_witness_utxo_entry_t));
    if (!utxos) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "allocation failed");
        return;
    }

    int count = 0;
    if ((a.have_tok
            ? nodus_witness_utxo_by_owner_token(w, a.owner, a.tok, utxos,
                                                max_results + 1, &count)
            : nodus_witness_utxo_by_owner(w, a.owner, utxos,
                                          max_results + 1, &count)) != 0) {
        /* §8.6 item 7: a store fault is never an empty list here */
        free(utxos);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "coin list unreadable");
        return;
    }
    bool trunc = count > max_results;
    if (trunc) count = max_results;

    dnac_utxo_answer_send(w, conn, txn_id, "dnac_msig_utxo", utxos, count,
                          true, trunc, -1);
    free(utxos);
}

static void handle_dnac_msig_addr_history(nodus_witness_t *w,
                                          struct nodus_tcp_conn *conn,
                                          const uint8_t *payload,
                                          size_t len, uint32_t txn_id) {
    msig_query_args_t a;
    if (msig_query_open(conn, payload, len, txn_id, true, &a) != 0)
        return;

    nodus_witness_addr_cursor_t cur;
    cur.h = a.before;
    cur.i = (uint32_t)a.bi;
    cur.q = (uint32_t)a.bq;

    uint8_t *frame = NULL;
    size_t   frame_len = 0;
    int      ecode = 0;
    char     emsg[128];
    if (nodus_witness_msig_addr_history_build(
            w, txn_id, conn->peer_pk.bytes, a.msig, a.msig_len, a.owner,
            a.have_before ? &cur : NULL,
            (uint32_t)a.limit, &frame, &frame_len, &ecode, emsg,
            sizeof(emsg)) != 0) {
        send_error(conn, txn_id, ecode ? ecode : NODUS_ERR_INTERNAL_ERROR,
                   emsg);
        return;
    }
    nodus_read_reply_send(conn, frame, frame_len);
    free(frame);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_balance — one owner's TRANSPARENT balance, per token (scan-v3)
 *
 * Decision docs/plans/decisions/2026-09-28-scan-v3-query.md item 3a
 * (operator, 2026-09-28). The wire (request arg, response keys, bounds,
 * error codes) is specified ONCE, in include/nodus/nodus.h beside
 * nodus_client_dnac_balance.
 *
 * TRANSPARENT COINS ONLY. The answer is summed from `utxo_set`, CORE
 * domain (DNA_DOMAIN_CORE) — coins whose owner and amount every block
 * already publishes, which is why this query is PUBLIC (no session-owner
 * gate) by decision 3a while dnac_utxo keeps its own (C11,
 * d40b89d1): it answers totals only — no coin ids, no history. It must
 * NEVER be extended to a shielded pool: a pool's notes live in v2_pools,
 * are not in utxo_set, and a per-owner total of them is unknowable to
 * the node — and must stay so.
 *
 * Sources:
 *   tip        nodus_witness_v2_tip_height (MAX(v2_blocks.global_height))
 *   per token  nodus_witness_utxo_balance_by_owner (nodus_witness_db.c):
 *              total / coins over the owner's CORE rows; spendable = the
 *              rows with unlock_block < tip + 1. That is the native exec's
 *              lock gate judged for the NEXT block: rtn_xfer_exec refuses
 *              an input with `unlock >= ctx->global_height`
 *              (nodus_witness_rt_native.c, the "inputs: exist, unlocked"
 *              loop), ctx->global_height = blk->global_height
 *              (nodus_witness_v2_apply.c) = the FinalizeBlock request's
 *              height (nodus_witness_cmt_app.c), and the next block's
 *              height is tip + 1. A coin already consumed by an envelope
 *              still waiting in the mempool counts until that block
 *              commits — this is the committed state, nothing else.
 *
 * PURE READ: no write, no clock, no cache. FAIL-CLOSED: a tip or row
 * fault, an overflow, or a malformed stored row answers an error — never
 * a zero, never a partial list. BOUNDED: at most
 * NODUS_DNAC_BALANCE_MAX_TOKENS tokens; an owner holding more answers
 * NODUS_ERR_TOO_LARGE (never a truncated list that would read as
 * complete).
 * ════════════════════════════════════════════════════════════════════ */

/* One token entry encodes in at most 1 (map) + 2+66 ("t") + 3×(2+9)
 * ("a"/"s"/"c") = 102 B; the T2 envelope + "r" framing + "tip" < 128 B. */
#define NODUS_BALANCE_ENTRY_MAX_BYTES  112u
#define NODUS_BALANCE_HDR_MAX_BYTES    256u

_Static_assert((size_t)NODUS_BALANCE_HDR_MAX_BYTES +
                   (size_t)NODUS_DNAC_BALANCE_MAX_TOKENS *
                       NODUS_BALANCE_ENTRY_MAX_BYTES <
               (size_t)NODUS_MAX_FRAME_TCP,
               "a dnac_balance answer must fit the tier-2 frame");

static void balance_err(int *err_code, char *err_msg, size_t err_cap,
                        int code, const char *msg)
{
    if (err_code) *err_code = code;
    if (err_msg && err_cap) snprintf(err_msg, err_cap, "%s", msg);
}

int nodus_witness_dnac_balance_build(nodus_witness_t *w, uint32_t txn_id,
                                     const char *owner,
                                     uint8_t **out, size_t *out_len,
                                     int *err_code, char *err_msg,
                                     size_t err_cap)
{
    if (err_code) *err_code = 0;
    if (err_msg && err_cap) err_msg[0] = '\0';
    if (!w || !owner || !out || !out_len) {
        balance_err(err_code, err_msg, err_cap, NODUS_ERR_INTERNAL_ERROR,
                    "invalid arguments");
        return -1;
    }
    *out = NULL;
    *out_len = 0;

    /* the owner: exactly 128 lowercase hex characters (the utxo_set owner
     * format, dnac_utxo's "owner") — anything else is refused, never
     * normalised */
    size_t olen = strnlen(owner, NODUS_KEY_HEX_LEN);
    bool   ok = (olen == 128);
    for (size_t i = 0; ok && i < 128; i++) {
        char ch = owner[i];
        ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    }
    if (!ok) {
        balance_err(err_code, err_msg, err_cap, NODUS_ERR_PROTOCOL_ERROR,
                    "owner must be 128 lowercase hex characters");
        return -1;
    }

    if (!w->v2_successor || !w->db) {
        balance_err(err_code, err_msg, err_cap, NODUS_ERR_NOT_FOUND,
                    "this node serves no version-3 chain");
        return -1;
    }

    uint64_t tip = 0;
    if (nodus_witness_v2_tip_height(w, &tip) != 0) {
        balance_err(err_code, err_msg, err_cap, NODUS_ERR_INTERNAL_ERROR,
                    "chain height unreadable");
        return -1;
    }
    /* stored unlock_block values are non-negative int64: tip + 1 is
     * formed only where it cannot wrap */
    if (tip >= (uint64_t)INT64_MAX) {
        balance_err(err_code, err_msg, err_cap, NODUS_ERR_INTERNAL_ERROR,
                    "chain height out of range");
        return -1;
    }

    nodus_witness_balance_entry_t *ent =
        calloc(NODUS_DNAC_BALANCE_MAX_TOKENS, sizeof(*ent));
    if (!ent) {
        balance_err(err_code, err_msg, err_cap, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return -1;
    }
    int count = 0;
    int rc = nodus_witness_utxo_balance_by_owner(
                 w, owner, tip + 1, ent, (int)NODUS_DNAC_BALANCE_MAX_TOKENS,
                 &count);
    if (rc == NODUS_WITNESS_BALANCE_TOO_MANY) {
        free(ent);
        balance_err(err_code, err_msg, err_cap, NODUS_ERR_TOO_LARGE,
                    "owner holds more tokens than one answer carries");
        return -1;
    }
    if (rc != 0 || count < 0 ||
        count > (int)NODUS_DNAC_BALANCE_MAX_TOKENS) {
        free(ent);
        QGP_LOG_WARN(LOG_TAG, "dnac_balance owner=%.16s...: coin set "
                     "unreadable (rc=%d)", owner, rc);
        balance_err(err_code, err_msg, err_cap, NODUS_ERR_INTERNAL_ERROR,
                    "coin set unreadable");
        return -1;
    }

    size_t cap = NODUS_BALANCE_HDR_MAX_BYTES +
                 (size_t)count * NODUS_BALANCE_ENTRY_MAX_BYTES;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        free(ent);
        balance_err(err_code, err_msg, err_cap, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return -1;
    }

    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    enc_dnac_response(&enc, txn_id, "dnac_balance", 2);
    cbor_encode_cstr(&enc, "tip");
    cbor_encode_uint(&enc, tip);
    cbor_encode_cstr(&enc, "tk");
    cbor_encode_array(&enc, (size_t)count);
    for (int i = 0; i < count; i++) {
        cbor_encode_map(&enc, 4);
        cbor_encode_cstr(&enc, "t");
        cbor_encode_bstr(&enc, ent[i].token_id, 64);
        cbor_encode_cstr(&enc, "a");
        cbor_encode_uint(&enc, ent[i].total);
        cbor_encode_cstr(&enc, "s");
        cbor_encode_uint(&enc, ent[i].spendable);
        cbor_encode_cstr(&enc, "c");
        cbor_encode_uint(&enc, ent[i].coins);
    }
    free(ent);

    size_t rlen = cbor_encoder_len(&enc);
    if (rlen == 0) {                     /* the size bound above is broken */
        free(buf);
        balance_err(err_code, err_msg, err_cap, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
        return -1;
    }
    *out = buf;
    *out_len = rlen;
    return 0;
}

/* Request:  "a": {"owner": tstr} — exactly one "owner" key; a duplicate,
 *           a non-text value or a truncated args map is refused.
 * Response: the frame nodus_witness_dnac_balance_build encodes; an error
 *           reply when it refuses. NO session-owner gate (decision 3a —
 *           see the block comment above). */
static void handle_dnac_balance(nodus_witness_t *w,
                                struct nodus_tcp_conn *conn,
                                const uint8_t *payload, size_t len,
                                uint32_t txn_id)
{
    cbor_decoder_t dec;
    size_t args_count;
    char   owner[NODUS_KEY_HEX_LEN];
    bool   have_owner = false;

    if (decode_args(payload, len, &dec, &args_count) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing args map");
        return;
    }
    memset(owner, 0, sizeof(owner));
    for (size_t k = 0; k < args_count; k++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type == CBOR_ITEM_END || key.type == CBOR_ITEM_ERROR) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "truncated args map");
            return;
        }
        if (key_match(&key, "owner")) {
            cbor_item_t val = cbor_decode_next(&dec);
            /* 128 characters exactly; the content is checked by the
             * builder */
            if (have_owner || val.type != CBOR_ITEM_TSTR ||
                val.tstr.len != 128) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                           "owner must be one 128-character string");
                return;
            }
            memcpy(owner, val.tstr.ptr, 128);
            owner[128] = '\0';
            have_owner = true;
        } else {
            cbor_decode_skip(&dec);
        }
    }
    if (dec.error || !have_owner) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid owner");
        return;
    }

    uint8_t *frame = NULL;
    size_t   frame_len = 0;
    int      ecode = 0;
    char     emsg[128];
    if (nodus_witness_dnac_balance_build(w, txn_id, owner, &frame,
                                         &frame_len, &ecode, emsg,
                                         sizeof(emsg)) != 0) {
        send_error(conn, txn_id, ecode ? ecode : NODUS_ERR_INTERNAL_ERROR,
                   emsg);
        return;
    }
    nodus_read_reply_send(conn, frame, frame_len);
    free(frame);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_roster — Return witness roster
 *
 * Request:  "a": {}
 * Response: "r": {"version":N, "count":N, "witnesses":[{...},...]}
 * ════════════════════════════════════════════════════════════════════ */

/* P2P-PORT F5 — the reply's source. The transport roster this used to
 * serve (built from the DHT `nodus:pk` registry, IDENT and ROST_R —
 * HEAD nodus_witness_peer.c nodus_witness_rebuild_roster_from_peers) is
 * deleted. Its CONTENT rules are kept (fix round 1):
 *   · THIS node is always listed, at its configured address —
 *     external_ip, else bind_ip, with the witness port (HEAD
 *     nodus_witness_peer.c:300-313, the same expression);
 *   · every VALIDATOR-bonded identity (validators ACTIVE / ELIGIBLE ∪ the
 *     tip ± 1 committees, nodus_witness_p2p.h
 *     nodus_witness_p2p_is_validator_bonded) is listed, with the address its
 *     validator-signed ADDR record names (R-P2P-4) — or an EMPTY address
 *     when this node holds no record for it, as HEAD listed a registry
 *     entry without ip/port (HEAD :396-398);
 *   · the list is sorted by witness id (HEAD roster_cmp, :473-476 — the
 *     self-first insertion there is re-sorted too, so "first" was the
 *     build order, never the reply order).
 * A STORAGE node (an ACTIVE `v2_storage_nodes` row) is in the p2p host's
 * bonded set only for connection admission (khan decision
 * docs/plans/decisions/2026-10-14-kurultay-22-summary.md item 3(a):
 * "node-local admission") and is NOT listed: every row here is answered
 * `active=true` as a witness, and a client reads this list as witnesses.
 * A key that is both a storage row and a validator / committee member is
 * listed (the p2p host ORs the flag). This node itself is always listed.
 * Same reply shape (wid, pk, addr "ip:port", active=true), at most
 * NODUS_T3_MAX_WITNESSES entries (the client's array bound,
 * nodus_types.h nodus_dnac_roster_result_t). `version` is the chain height
 * the reply was built at (HEAD: a roster rebuild counter). */
typedef struct {
    uint8_t wid[NODUS_T3_WITNESS_ID_LEN];
    uint8_t pk[NODUS_PK_BYTES];
    char    addr[CMT_P2P_NETADDR_STR_MAX];
} roster_row_t;

static int roster_row_cmp(const void *a, const void *b) {
    return memcmp(((const roster_row_t *)a)->wid, ((const roster_row_t *)b)->wid,
                  NODUS_T3_WITNESS_ID_LEN);
}

/* The address a roster / committee reply names for `pk`: this node's own
 * configured witness address (HEAD nodus_witness_peer.c:300-313), else
 * the member's signed ADDR record, else "" (no record held). */
static void witness_reply_addr(nodus_witness_t *w, const uint8_t *pk,
                               char *out, size_t cap) {
    out[0] = '\0';
    if (w->host &&
        memcmp(pk, w->host->identity->pk.bytes, NODUS_PK_BYTES) == 0) {
        const char *my_ip = w->host->config.external_ip[0]
                          ? w->host->config.external_ip
                          : w->host->config.bind_ip;
        uint16_t my_wport = w->host->config.witness_port
                          ? w->host->config.witness_port
                          : NODUS_DEFAULT_WITNESS_PORT;
        snprintf(out, cap, "%s:%u", my_ip, (unsigned)my_wport);
        return;
    }
    if (!w->p2p || !nodus_witness_p2p_signed_addr(w->p2p, pk, out, cap))
        out[0] = '\0';
}

static void handle_dnac_roster(nodus_witness_t *w,
                                 struct nodus_tcp_conn *conn,
                                 uint32_t txn_id) {
    roster_row_t *rows = calloc(NODUS_T3_MAX_WITNESSES, sizeof(*rows));
    uint32_t n_rows = 0;
    uint64_t version = 0;

    if (!rows) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return;
    }
    /* This node, always. */
    if (w->host) {
        uint8_t fp[64];
        roster_row_t *r = &rows[n_rows];
        memcpy(r->pk, w->host->identity->pk.bytes, NODUS_PK_BYTES);
        if (qgp_sha3_512(r->pk, NODUS_PK_BYTES, fp) == 0) {
            memcpy(r->wid, fp, NODUS_T3_WITNESS_ID_LEN);
            witness_reply_addr(w, r->pk, r->addr, sizeof(r->addr));
            n_rows++;
        }
    }
    /* Every validator-bonded identity (self already listed; storage-only
     * entries skipped, header above). */
    if (w->p2p) {
        int nb = nodus_witness_p2p_bonded_count(w->p2p);
        for (int i = 0; i < nb && n_rows < NODUS_T3_MAX_WITNESSES; i++) {
            roster_row_t *r = &rows[n_rows];
            char bid[CMT_P2P_ID_CAP];
            uint8_t fp[64];
            if (!nodus_witness_p2p_bonded_at(w->p2p, i, bid, r->pk) ||
                !nodus_witness_p2p_is_validator_bonded(w->p2p, bid) ||
                (w->host && memcmp(r->pk, w->host->identity->pk.bytes,
                                     NODUS_PK_BYTES) == 0) ||
                qgp_sha3_512(r->pk, NODUS_PK_BYTES, fp) != 0)
                continue;
            memcpy(r->wid, fp, NODUS_T3_WITNESS_ID_LEN);
            witness_reply_addr(w, r->pk, r->addr, sizeof(r->addr));
            n_rows++;
        }
    }
    if (n_rows > 1)
        qsort(rows, n_rows, sizeof(*rows), roster_row_cmp);
    if (w->db)
        (void)nodus_witness_block_height_checked(w, &version);

    /* Encode response */
    size_t buf_size = 512 + ((size_t)n_rows * (64 + NODUS_PK_BYTES + 256));
    uint8_t *buf = malloc(buf_size);
    if (!buf) {
        free(rows);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return;
    }

    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, buf_size);
    enc_dnac_response(&enc, txn_id, "dnac_roster", 3);

    cbor_encode_cstr(&enc, "version");
    cbor_encode_uint(&enc, version);

    cbor_encode_cstr(&enc, "count");
    cbor_encode_uint(&enc, n_rows);

    cbor_encode_cstr(&enc, "witnesses");
    cbor_encode_array(&enc, n_rows);

    for (uint32_t i = 0; i < n_rows; i++) {
        cbor_encode_map(&enc, 4);
        cbor_encode_cstr(&enc, "wid");
        cbor_encode_bstr(&enc, rows[i].wid, NODUS_T3_WITNESS_ID_LEN);
        cbor_encode_cstr(&enc, "pk");
        cbor_encode_bstr(&enc, rows[i].pk, NODUS_PK_BYTES);
        cbor_encode_cstr(&enc, "addr");
        cbor_encode_cstr(&enc, rows[i].addr);
        cbor_encode_cstr(&enc, "active");
        cbor_encode_bool(&enc, true);
    }
    free(rows);

    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) {
        nodus_tcp_send(conn, buf, rlen);
    } else {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    }

    free(buf);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_addr_history — the session owner's history from the node-local
 * address index (decision docs/plans/decisions/2026-10-01-node-address-
 * history-index.md rev 2). The wire is specified once, in
 * include/nodus/nodus.h beside nodus_client_dnac_addr_history; the
 * answer is nodus_witness_addr_history_build's
 * (nodus_witness_addr_index.c). This handler only decodes the args
 * STRICTLY (a duplicate key, a wrong type or a truncated map is refused)
 * and hands over the session fingerprint for the C11 check: the owner
 * must equal the authenticated conn->peer_id.
 * ════════════════════════════════════════════════════════════════════ */

static void handle_dnac_addr_history(nodus_witness_t *w,
                                     struct nodus_tcp_conn *conn,
                                     const uint8_t *payload, size_t len,
                                     uint32_t txn_id)
{
    cbor_decoder_t dec;
    size_t   args_count;
    char     owner[NODUS_KEY_HEX_LEN];
    bool     have_owner = false, have_limit = false, have_before = false,
             have_bi = false, have_bq = false;
    uint64_t limit = 0, bi = 0, bq = 0;
    nodus_witness_addr_cursor_t cur;

    if (decode_args(payload, len, &dec, &args_count) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing args map");
        return;
    }
    memset(owner, 0, sizeof(owner));
    memset(&cur, 0, sizeof(cur));
    for (size_t k = 0; k < args_count; k++) {
        cbor_item_t key = cbor_decode_next(&dec);
        cbor_item_t val;
        bool       *seen = NULL;

        if (key.type != CBOR_ITEM_TSTR) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "truncated or malformed args map");
            return;
        }
        if (key_match(&key, "owner")) {
            val = cbor_decode_next(&dec);
            if (have_owner || val.type != CBOR_ITEM_TSTR ||
                val.tstr.len != 128) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                           "owner must be one 128-character string");
                return;
            }
            memcpy(owner, val.tstr.ptr, 128);
            owner[128] = '\0';
            have_owner = true;
            continue;
        }
        if (key_match(&key, "limit"))       seen = &have_limit;
        else if (key_match(&key, "before")) seen = &have_before;
        else if (key_match(&key, "bi"))     seen = &have_bi;
        else if (key_match(&key, "bq"))     seen = &have_bq;
        if (!seen) {
            cbor_decode_skip(&dec);
            continue;
        }
        val = cbor_decode_next(&dec);
        if (*seen || val.type != CBOR_ITEM_UINT) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "limit / before / bi / bq must each be one uint");
            return;
        }
        *seen = true;
        if (seen == &have_limit)       limit = val.uint_val;
        else if (seen == &have_before) cur.h = val.uint_val;
        else if (seen == &have_bi)     bi    = val.uint_val;
        else                           bq    = val.uint_val;
    }
    if (dec.error || !have_owner || !have_limit) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid owner / limit");
        return;
    }
    if (((have_bi || have_bq) && !have_before) ||
        bi > UINT32_MAX || bq > UINT32_MAX ||
        limit > NODUS_DNAC_ADDR_HISTORY_MAX_LIMIT) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "invalid cursor or limit");
        return;
    }
    cur.i = (uint32_t)bi;
    cur.q = (uint32_t)bq;

    uint8_t *frame = NULL;
    size_t   frame_len = 0;
    int      ecode = 0;
    char     emsg[128];
    if (nodus_witness_addr_history_build(
            w, txn_id, conn->peer_id_set ? conn->peer_id.bytes : NULL,
            owner, have_before ? &cur : NULL, (uint32_t)limit, &frame,
            &frame_len, &ecode, emsg, sizeof(emsg)) != 0) {
        send_error(conn, txn_id, ecode ? ecode : NODUS_ERR_INTERNAL_ERROR,
                   emsg);
        return;
    }
    nodus_read_reply_send(conn, frame, frame_len);
    free(frame);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_delegations — Query active delegations for the caller
 *
 * Request:  "a": {"pubkey": bstr(2592), "limit": uint}
 * Response: "r": {"count": N, "entries": [{"validator": tstr(128),
 *                  "amount": uint, "block": uint}, ...]}
 *
 * Auth (C11): SHA3-512(pubkey) must match the authenticated session
 * fingerprint (conn->peer_id). A user can only query their own
 * delegations — privacy by design.
 *
 * Lookup uses the existing nodus_delegation_list_by_delegator() helper
 * which computes delegator_hash = SHA3-512(0x03 || pubkey) and hits
 * the idx_delegator index. No schema change.
 *
 * validator_fp in the response is derived server-side from the stored
 * validator_pubkey BLOB via SHA3-512(validator_pubkey), rendered as
 * 128 lowercase hex — the same fingerprint formula the validator_list /
 * committee query handlers use, so downstream UI can correlate against
 * validator list entries.
 *
 * HF-6 sub-slice 3e (design docs/plans/2026-10-03-hf5-validator-owner-
 * stake-design.md rev 6 §9 — minimal arm; the full client work is slice
 * 7): under the HF-6 generation (hf6_registry_roles) the rows are keyed
 * by (delegator_fp = SHA3-512(pubkey) UNTAGGED, validator_id) — sub-slice
 * 3a's contract, nodus_witness_delegation.h — and a gen-4-written row has
 * no validator pubkey, so the legacy lookup cannot see them. The arm
 * (dlg_v2_reply) lists by delegator_fp = the authenticated session
 * fingerprint, ordered by validator_id (the PK's second column: a total,
 * byte order — every node answers the same prefix), and every entry
 * carries
 *   "validator" = hex(validator_id) — the key kept one version for older
 *                 decoders; its value is now the validator's id, the
 *                 identifier a generation-4 DELEGATE / UNDELEGATE names
 *   "vid"       = hex(validator_id)
 *   "owner"     = hex(owner_fp), the validator's address (its
 *                 v2_validator_roles row; a delegation whose validator has
 *                 no row is an error reply — never an entry without it)
 *   "amount", "block" unchanged.
 * Older decoders skip "vid" / "owner" (nodus_client.c entry loop
 * `else cbor_decode_skip`). Node-local display read; nothing in consensus
 * reads this reply.
 * ════════════════════════════════════════════════════════════════════ */

/* HF-6 sub-slice 3e: do the committed rows carry the HF-6 generation's
 * keys? The ONE key-generation reader the boundary uses
 * (nodus_witness_v2_key_generation, sub-slice 3d: the SYSTEM registry
 * runtime's generation; NO registry row — a chain that never crossed an
 * edge — is generation 1, not an error). No version-3 chain on this node
 * = the legacy layout (*out 0).
 * @return 0 with *out set / -1 the registry row is unreadable or does not
 *         resolve a compiled generation (an error reply, never a guess). */
static int hf6_registry_roles(nodus_witness_t *w, int *out) {
    uint64_t tip = 0;
    uint32_t gen = 0;
    *out = 0;
    if (!w->db || nodus_witness_v2_tip_height(w, &tip) != 0) return 0;
    if (nodus_witness_v2_key_generation(w, &gen) != 0) return -1;
    *out = gen >= NODUS_RT_GEN_STORAGE ? 1 : 0;
    return 0;
}

static void hf6_hex64(const uint8_t raw[64], char out[129]) {
    static const char hx[] = "0123456789abcdef";
    for (int b = 0; b < 64; b++) {
        out[2 * b]     = hx[raw[b] >> 4];
        out[2 * b + 1] = hx[raw[b] & 0x0f];
    }
    out[128] = '\0';
}

/* The generation-4 dnac_delegations reply (block comment above). */
static void dlg_v2_reply(nodus_witness_t *w, struct nodus_tcp_conn *conn,
                         uint32_t txn_id, const uint8_t delegator_fp[64],
                         int max_results) {
    typedef struct {
        uint8_t  vid[64];
        uint8_t  owner[64];
        uint64_t amount;
        uint64_t block;
    } dlg_v2_ent_t;
    dlg_v2_ent_t *ents = calloc((size_t)max_results, sizeof(*ents));
    sqlite3_stmt *st = NULL;
    int count = 0, fault = 0;

    if (!ents) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return;
    }
    if (sqlite3_prepare_v2(w->db,
            "SELECT validator_hash, amount, delegated_at_block "
            "FROM delegations WHERE delegator_hash = ?1 "
            "ORDER BY validator_hash ASC LIMIT ?2",
            -1, &st, NULL) != SQLITE_OK ||
        sqlite3_bind_blob(st, 1, delegator_fp, 64,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int(st, 2, max_results) != SQLITE_OK) {
        fault = 1;
    }
    while (!fault) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW || count >= max_results) { fault = 1; break; }
        const uint8_t *vid = sqlite3_column_blob(st, 0);
        sqlite3_int64 amt = sqlite3_column_int64(st, 1);
        sqlite3_int64 at = sqlite3_column_int64(st, 2);
        /* the sub-slice-3a row shape: a malformed row is a fault, never
         * a zero-filled value */
        if (!vid || sqlite3_column_bytes(st, 0) != 64 ||
            sqlite3_column_type(st, 1) != SQLITE_INTEGER || amt <= 0 ||
            sqlite3_column_type(st, 2) != SQLITE_INTEGER || at < 0) {
            fault = 1;
            break;
        }
        memcpy(ents[count].vid, vid, 64);
        ents[count].amount = (uint64_t)amt;
        ents[count].block = (uint64_t)at;
        count++;
    }
    if (st) sqlite3_finalize(st);
    /* every owner read BEFORE a byte is encoded */
    for (int i = 0; !fault && i < count; i++)
        if (nodus_rt_native_validator_owner(w, ents[i].vid,
                                            ents[i].owner) != 0)
            fault = 1;
    if (fault) {
        QGP_LOG_ERROR(LOG_TAG, "dnac_delegations (generation 4): "
                      "delegation / owner read failed");
        free(ents);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "delegations query failed");
        return;
    }

    /* per entry: three 128-char hex strings + two u64 + keys ≈ 430 B */
    size_t buf_size = 1024 + ((size_t)count * 512);
    uint8_t *buf = malloc(buf_size);
    if (!buf) {
        free(ents);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return;
    }
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, buf_size);
    enc_dnac_response(&enc, txn_id, "dnac_delegations", 2);
    cbor_encode_cstr(&enc, "count");
    cbor_encode_uint(&enc, (uint64_t)count);
    cbor_encode_cstr(&enc, "entries");
    cbor_encode_array(&enc, (size_t)count);
    for (int i = 0; i < count; i++) {
        char hx[129];
        hf6_hex64(ents[i].vid, hx);
        cbor_encode_map(&enc, 5);
        cbor_encode_cstr(&enc, "validator");
        cbor_encode_cstr(&enc, hx);
        cbor_encode_cstr(&enc, "amount");
        cbor_encode_uint(&enc, ents[i].amount);
        cbor_encode_cstr(&enc, "block");
        cbor_encode_uint(&enc, ents[i].block);
        cbor_encode_cstr(&enc, "vid");
        cbor_encode_cstr(&enc, hx);
        hf6_hex64(ents[i].owner, hx);
        cbor_encode_cstr(&enc, "owner");
        cbor_encode_cstr(&enc, hx);
    }
    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) {
        nodus_read_reply_send(conn, buf, rlen);
    } else {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    }
    free(buf);
    free(ents);
}

static void handle_dnac_delegations(nodus_witness_t *w,
                                      struct nodus_tcp_conn *conn,
                                      const uint8_t *payload, size_t len,
                                      uint32_t txn_id) {
    cbor_decoder_t dec;
    size_t args_count;
    if (decode_args(payload, len, &dec, &args_count) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                    "missing args map");
        return;
    }

    const uint8_t *req_pubkey = NULL;
    size_t req_pubkey_len = 0;
    int max_results = DNAC_MAX_DELEGATIONS_RESULTS;

    for (size_t i = 0; i < args_count; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key_match(&key, "pubkey")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_BSTR) {
                req_pubkey = val.bstr.ptr;
                req_pubkey_len = val.bstr.len;
            }
        } else if (key_match(&key, "limit")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_UINT) {
                max_results = (int)val.uint_val;
                if (max_results <= 0 ||
                    max_results > DNAC_MAX_DELEGATIONS_RESULTS)
                    max_results = DNAC_MAX_DELEGATIONS_RESULTS;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }

    if (!req_pubkey || req_pubkey_len != DNAC_PUBKEY_SIZE) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                    "missing or malformed pubkey field");
        return;
    }

    /* C11: require SHA3-512(pubkey) == authenticated session fingerprint */
    if (!conn->peer_id_set) {
        send_error(conn, txn_id, NODUS_ERR_NOT_AUTHENTICATED,
                    "session not authenticated");
        return;
    }
    {
        uint8_t fp_from_pubkey[QGP_SHA3_512_DIGEST_LENGTH];
        if (qgp_sha3_512(req_pubkey, DNAC_PUBKEY_SIZE,
                          fp_from_pubkey) != 0) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "fp hash failed");
            return;
        }
        if (memcmp(fp_from_pubkey, conn->peer_id.bytes,
                    NODUS_KEY_BYTES) != 0) {
            send_error(conn, txn_id, NODUS_ERR_NOT_AUTHENTICATED,
                        "pubkey does not match authenticated session fingerprint");
            return;
        }
        /* HF-6 3e: under generation 4 the rows are keyed by this
         * untagged fingerprint — the generation-4 arm (dlg_v2_reply) */
        int gen4 = 0;
        if (hf6_registry_roles(w, &gen4) != 0) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "the registry does not resolve one compiled "
                        "generation");
            return;
        }
        if (gen4) {
            dlg_v2_reply(w, conn, txn_id, fp_from_pubkey, max_results);
            return;
        }
    }

    dnac_delegation_record_t *entries =
        calloc((size_t)max_results, sizeof(dnac_delegation_record_t));
    if (!entries) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return;
    }

    int count = 0;
    int list_rc = nodus_delegation_list_by_delegator(w, req_pubkey,
                                                       entries,
                                                       max_results,
                                                       &count);
    if (list_rc != 0) {
        free(entries);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "delegations query failed");
        return;
    }

    /* Response buffer: per-entry budget = 128-char fp + amount + block +
     * CBOR keys/overhead ≈ 200B. 1 KB header + 256B per entry is ample. */
    size_t buf_size = 1024 + ((size_t)count * 256);
    uint8_t *buf = malloc(buf_size);
    if (!buf) {
        free(entries);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return;
    }

    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, buf_size);
    enc_dnac_response(&enc, txn_id, "dnac_delegations", 2);

    cbor_encode_cstr(&enc, "count");
    cbor_encode_uint(&enc, (uint64_t)count);

    cbor_encode_cstr(&enc, "entries");
    cbor_encode_array(&enc, (size_t)count);

    for (int i = 0; i < count; i++) {
        /* Derive validator_fp server-side from stored validator_pubkey.
         * Same helper used in BFT roster / chain_def paths. */
        uint8_t v_fp_raw[QGP_SHA3_512_DIGEST_LENGTH];
        char    v_fp_hex[NODUS_KEY_HEX_LEN];

        if (qgp_sha3_512(entries[i].validator_pubkey, DNAC_PUBKEY_SIZE,
                          v_fp_raw) != 0) {
            /* Should not happen — defensive fallback: empty fp so the
             * row is recognizably malformed client-side. */
            memset(v_fp_hex, '0', 128);
            v_fp_hex[128] = '\0';
        } else {
            for (int b = 0; b < NODUS_KEY_BYTES; b++)
                snprintf(v_fp_hex + b * 2, NODUS_KEY_HEX_LEN - b * 2,
                         "%02x", v_fp_raw[b]);
            v_fp_hex[128] = '\0';
        }

        cbor_encode_map(&enc, 3);
        cbor_encode_cstr(&enc, "validator");
        cbor_encode_cstr(&enc, v_fp_hex);
        cbor_encode_cstr(&enc, "amount");
        cbor_encode_uint(&enc, entries[i].amount);
        cbor_encode_cstr(&enc, "block");
        cbor_encode_uint(&enc, entries[i].delegated_at_block);
    }

    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) {
        nodus_read_reply_send(conn, buf, rlen);
    } else {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    }

    free(buf);
    free(entries);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_spend — Submit TX for BFT consensus
 *
 * Request:  "a": {"tx":bstr, "hash":bstr(64), "pk":bstr(2592),
 *                  "sig":bstr(4627), "fee":uint}
 * Response: on a version-3 chain, SYNCHRONOUS — the Comet mempool's
 * CheckTx verdict is the whole answer (see the early return below).
 * On any other chain: refused — this node runs no consensus lane for it
 * (R3 W4 — the closed lane's pool-then-forward / leader-forward /
 * COMMIT-triggered async receipt are deleted).
 * ════════════════════════════════════════════════════════════════════ */

static void handle_dnac_spend(nodus_witness_t *w,
                                struct nodus_tcp_conn *conn,
                                const uint8_t *payload, size_t len,
                                uint32_t txn_id) {
    cbor_decoder_t dec;
    size_t args_count;
    if (decode_args(payload, len, &dec, &args_count) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                    "missing args map");
        return;
    }

    const uint8_t *tx_data = NULL;
    size_t tx_len = 0;
    const uint8_t *tx_hash = NULL;
    size_t hash_len = 0;
    const uint8_t *client_pk = NULL;
    const uint8_t *client_sig = NULL;
    uint64_t fee = 0;

    for (size_t i = 0; i < args_count; i++) {
        cbor_item_t key = cbor_decode_next(&dec);

        if (key_match(&key, "tx")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_BSTR) {
                tx_data = val.bstr.ptr;
                tx_len = val.bstr.len;
            }
        } else if (key_match(&key, "hash")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_BSTR) {
                tx_hash = val.bstr.ptr;
                hash_len = val.bstr.len;
            }
        } else if (key_match(&key, "pk")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_BSTR &&
                val.bstr.len == NODUS_PK_BYTES) {
                client_pk = val.bstr.ptr;
            }
        } else if (key_match(&key, "sig")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_BSTR &&
                val.bstr.len == NODUS_SIG_BYTES) {
                client_sig = val.bstr.ptr;
            }
        } else if (key_match(&key, "fee")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_UINT)
                fee = val.uint_val;
        } else {
            cbor_decode_skip(&dec);
        }
    }

    /* Validate required fields */
    if (!tx_data || tx_len == 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                    "missing tx data");
        return;
    }
    if (!tx_hash || hash_len != NODUS_T3_TX_HASH_LEN) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                    "missing or invalid tx_hash");
        return;
    }
    /* O15H D8 — family-aware. This gate is the one the 2026-08-25
     * rehearsal died on: a 72,142-byte CHAIN_CONFIG envelope carrying
     * the N=20 quorum's 14 approvals, refused with NODUS_ERR_TOO_LARGE
     * against the LEGACY 65,536 ceiling, which made governance
     * impossible above N=17. Legacy transactions keep that ceiling
     * exactly. */
    if (tx_len > nodus_t3_tx_size_limit(tx_data, tx_len)) {
        send_error(conn, txn_id, NODUS_ERR_TOO_LARGE,
                    "transaction too large");
        return;
    }

    /* ── FLEET-TM-R3 W3 (D-23 rev 7 item 22, package C2a) — ON A
     * VERSION-3 CHAIN, THE COMET MEMPOOL'S CheckTx IS THE WHOLE ANSWER.
     * The reference's `broadcast_tx_sync` shape: the client learns the
     * CheckTx code AT ONCE — APPROVED means accepted into the mempool,
     * REJECTED carries the reason — and NOTHING BELOW THIS BLOCK RUNS:
     * no leader/follower branch, no forward-to-leader (there is no
     * leader; the mempool reactor floods), no pending-forward slot, no
     * committed-block receipt. The client learns the commit by a later
     * query (block height) — this response carries no `bnr`/`ti`/
     * `wsig`: there is no committed block yet to certify, and signing a
     * receipt for one would be inventing a fact. `witness->cmt_node`
     * NULL here would mean `v2_successor` is true but the startup
     * table failed to build at init (already refused init in that
     * case) or has not finished constructing (unreachable on a running
     * server) — refuse defensively rather than fall through to what
     * follows this block, which R3 W4 reduced to a single unreachable
     * defensive error once the legacy lane it used to run was deleted. */
    if (w->v2_successor) {
        nodus_cmt_node_t *node = (nodus_cmt_node_t *)w->cmt_node;
        if (!node || !node->mem_ready) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "the cometbft mempool is not available");
            return;
        }

#ifdef QGP_FAULT_INJECT
        /* swallow: "approved" at once, nothing reaches the mempool */
        if (lie_on("swallow")) {
            uint8_t wire[64], intent[64];
            uint64_t tip = 0;

            if (lie_envelope_ids(w, tx_data, tx_len, wire, intent, &tip)) {
                /* a ring of the last LIE_SWALLOWED_MAX: older payments are
                 * still swallowed, only their false block is no longer shown */
                const unsigned k = g_lie_swallowed_n++ % LIE_SWALLOWED_MAX;
                memcpy(g_lie_swallowed[k].wire, wire, 64);
                memcpy(g_lie_swallowed[k].intent, intent, 64);
                g_lie_swallowed[k].fake_height = tip + 1u;
                LIE_SAY("swallow", "dnac_spend %02x%02x%02x%02x... answered approved, "
                        "not admitted (shown later at block %llu)",
                        wire[0], wire[1], wire[2], wire[3],
                        (unsigned long long)(tip + 1u));
                uint8_t sbuf[128];
                cbor_encoder_t senc;
                cbor_encoder_init(&senc, sbuf, sizeof(sbuf));
                enc_dnac_response(&senc, txn_id, "dnac_spend", 1);
                cbor_encode_cstr(&senc, "status");
                cbor_encode_uint(&senc, (uint64_t)DNAC_STATUS_APPROVED);
                const size_t slen = cbor_encoder_len(&senc);
                if (slen > 0) {
                    nodus_tcp_send(conn, sbuf, slen);
                    return;
                }
            }
        }
#endif
        cmt_mem_tx_info_t          info;
        cmt_mem_response_check_tx_t res;
        cmt_mem_error_t             err;
        memset(&info, 0, sizeof(info));   /* sender_id 0 = unknown (RPC) */

        int rc = cmt_mem_check_tx(node->mem, tx_data, tx_len, &info,
                                  &res, &err);
        if (rc == CMT_FAULT) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "CheckTx faulted");
            return;
        }
        if (rc == CMT_REJECT) {
            /* Same wording the legacy leader branch used to send for the
             * equivalent admission outcomes (that branch is deleted with
             * the closed consensus lane, R3 W4) — kept here so an
             * existing client still sees familiar text. */
            switch (err.kind) {
            case CMT_MEM_ERR_TX_TOO_LARGE:
                send_error(conn, txn_id, NODUS_ERR_TOO_LARGE,
                            "transaction too large");
                break;
            case CMT_MEM_ERR_TX_IN_CACHE:
                send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                            "duplicate transaction");
                break;
            case CMT_MEM_ERR_MEMPOOL_IS_FULL:
                send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                            "mempool full");
                break;
            default:
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                            "CheckTx admission refused");
                break;
            }
            return;
        }
        /* rc == CMT_OK: the application WAS called. res.code == 0 is
         * acceptance; any other code is the application's own refusal
         * (nodus_witness_cmt_app.c's check_tx row), never a mempool
         * error — both are answered here, at once. */
        if (res.code != CMT_MEM_CODE_TYPE_OK) {
            /* "CheckTx code N" stays the prefix (a client that reads
             * "CheckTx code %u" still parses); ": <log>" follows when the
             * application wrote a reason — abci types.proto:265
             * ResponseCheckTx.log, which the reference returns to the
             * submitter (rpc/core/mempool.go:52). Node-local text, never
             * a verdict. 25 + (CMT_MEM_CHECK_TX_LOG_MAX - 1) bytes at
             * most: the receiver keeps 127 (nodus_tier2.h error_msg). */
            char msg[25 + CMT_MEM_CHECK_TX_LOG_MAX];
            _Static_assert(sizeof(msg) <= 128,
                           "the CheckTx answer must fit error_msg[128]");
            res.log[sizeof(res.log) - 1] = '\0';
            if (res.log[0] != '\0') {
                snprintf(msg, sizeof(msg), "CheckTx code %u: %s",
                         (unsigned)res.code, res.log);
            } else {
                snprintf(msg, sizeof(msg), "CheckTx code %u",
                         (unsigned)res.code);
            }
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR, msg);
            return;
        }

        uint8_t buf[128];
        cbor_encoder_t enc;
        cbor_encoder_init(&enc, buf, sizeof(buf));
        enc_dnac_response(&enc, txn_id, "dnac_spend", 1);
        cbor_encode_cstr(&enc, "status");
        cbor_encode_uint(&enc, (uint64_t)DNAC_STATUS_APPROVED);
        size_t rlen = cbor_encoder_len(&enc);
        if (rlen > 0) {
            nodus_tcp_send(conn, buf, rlen);
        } else {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "response buffer overflow");
        }
        return;
    }

    /* R3 W4 — on a non-version-3 chain this node runs no consensus lane
     * for it: the gate at open (witness_post_open_gate) already refused
     * every chain that is not version-3, so this is unreachable defence,
     * not a live path. Everything the legacy genesis precheck, nullifier
     * extraction, leader/follower branch, forward-to-leader and the
     * legacy mempool add used to do below this point is deleted with
     * the closed consensus lane. */
    send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                "this node runs no consensus lane for this chain");
    (void)client_pk;
    (void)client_sig;
    (void)fee;
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_token_list — List all registered tokens
 *
 * Request:  "a": {}
 * Response: "r": {"count":N, "tokens":[{tid,name,sym,dec,supply,creator},...]}
 * ════════════════════════════════════════════════════════════════════ */

#define DNAC_MAX_TOKEN_RESULTS 100

static void handle_dnac_token_list(nodus_witness_t *w,
                                     struct nodus_tcp_conn *conn,
                                     uint32_t txn_id) {
    nodus_witness_token_entry_t *tokens = calloc(DNAC_MAX_TOKEN_RESULTS,
                                                   sizeof(nodus_witness_token_entry_t));
    if (!tokens) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return;
    }

    int count = 0;
    nodus_witness_token_list(w, tokens, DNAC_MAX_TOKEN_RESULTS, &count);

    size_t buf_size = 512 + ((size_t)count * 512);
    uint8_t *buf = malloc(buf_size);
    if (!buf) {
        free(tokens);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "allocation failed");
        return;
    }

    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, buf_size);
    enc_dnac_response(&enc, txn_id, "dnac_token_list", 2);

    cbor_encode_cstr(&enc, "count");
    cbor_encode_uint(&enc, (uint64_t)count);

    cbor_encode_cstr(&enc, "tokens");
    cbor_encode_array(&enc, (size_t)count);

    for (int i = 0; i < count; i++) {
        cbor_encode_map(&enc, 6);
        cbor_encode_cstr(&enc, "tid");
        cbor_encode_bstr(&enc, tokens[i].token_id, 64);
        cbor_encode_cstr(&enc, "name");
        cbor_encode_cstr(&enc, tokens[i].name);
        cbor_encode_cstr(&enc, "sym");
        cbor_encode_cstr(&enc, tokens[i].symbol);
        cbor_encode_cstr(&enc, "dec");
        cbor_encode_uint(&enc, tokens[i].decimals);
        cbor_encode_cstr(&enc, "supply");
        cbor_encode_uint(&enc, tokens[i].supply);
        cbor_encode_cstr(&enc, "creator");
        cbor_encode_cstr(&enc, tokens[i].creator_fp);
    }

    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) {
        nodus_read_reply_send(conn, buf, rlen);
    } else {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    }

    free(buf);
    free(tokens);
}

/* ════════════════════════════════════════════════════════════════════
 * HF-4 queries (design docs/plans/2026-10-02-onchain-names-design.md
 * rev 4 §1.6, §2 "Queries"; wire: include/nodus/nodus.h beside the
 * client functions). Every statement is finalized before the reply is
 * sent; a store fault is an error reply, never a fabricated value.
 * ════════════════════════════════════════════════════════════════════ */

/* The committed tip of the version-3 chain, and "a v3 chain is open". */
static int hf4_tip(nodus_witness_t *w, uint64_t *tip) {
    if (!w->db) return -1;
    return nodus_witness_v2_tip_height(w, tip) == 0 ? 0 : -1;
}

/* dnac_ruleset_info — the rule-set GENERATION governing tip + 1, read
 * from the REGISTRY (the committed SYSTEM and CORE manifests, never the
 * heads — the switch rewrites the registry at the end of H-1).
 * Response "r": {"tip" u64, "gen" u32, "sv" u32 SYSTEM ruleset_version,
 *   "sh" bstr64 SYSTEM ruleset_hash, "cv" u32, "ch" bstr64 (CORE),
 *   "pd" bstr64 the SYSTEM meter-policy digest of that generation,
 *   "H" u64 the earliest committed param-9 effective height (0 = none),
 *   "d2" u64 this build's DNAC_CFG_RULESET_GEN2_D2,
 *   "ng" u32 the generation a committed generation-switch row NOT yet
 *        effective (effective_block > tip) moves the chain to, "nh" u64
 *        that row's effective height — both 0 when there is none}.
 * "ng"/"nh" (update-required warning, design docs/plans/2026-10-20-
 * update-required-warning-design.md §1 A) are node-local reads of
 * committed rows through RULESET_SWITCH_PARAMS; no root, verdict or block
 * reads them. */

/* The build's generation-switch votes: chain_config param -> the
 * generation its edge moves the registry TO (nodus_witness_v2_apply.c:
 * RULESET_EDGES param 9 -> NODUS_RT_GEN_2; phase_6b_evm_activation param
 * 14 -> NODUS_RT_GEN_EVM; phase_6b_gen4_edge param 18 ->
 * NODUS_RT_GEN_STORAGE; phase_6b_gen5_edge param 22 -> NODUS_RT_GEN_ROOTS;
 * the generation-6 edge param 24 -> NODUS_RT_GEN_TRIE; the generation-7
 * edge param 26 -> NODUS_RT_GEN_SLASH; the generation-8 edge param 27 ->
 * NODUS_RT_GEN_GOV, HF-11).
 * Every id and generation number is defined in every build; a build
 * without NODUS_EVM_ENABLED reports a 14/18/22/24/26/27 row it could not itself
 * execute (it stops at that edge) — the report is still the chain's. */
static const struct {
    uint8_t  param_id;
    uint32_t to_gen;
} RULESET_SWITCH_PARAMS[] = {
    { (uint8_t)DNAC_CFG_RULESET_GEN2,      NODUS_RT_GEN_2       },
    { (uint8_t)DNAC_CFG_EVM_ACTIVE,        NODUS_RT_GEN_EVM     },
    { (uint8_t)DNAC_CFG_RULESET_GEN_ROLES, NODUS_RT_GEN_STORAGE },
    { (uint8_t)DNAC_CFG_RULESET_GEN_ROOTS, NODUS_RT_GEN_ROOTS   },
    { (uint8_t)DNAC_CFG_RULESET_GEN_TRIE,  NODUS_RT_GEN_TRIE    },
    { (uint8_t)DNAC_CFG_RULESET_GEN_SLASH, NODUS_RT_GEN_SLASH   },
    { (uint8_t)DNAC_CFG_RULESET_GEN_GOV,   NODUS_RT_GEN_GOV     },
};
#define RULESET_SWITCH_N \
    (sizeof(RULESET_SWITCH_PARAMS) / sizeof(RULESET_SWITCH_PARAMS[0]))
_Static_assert(RULESET_SWITCH_N == 7,
               "ruleset_next_switch binds exactly seven switch params");

/* The committed generation-switch row with the smallest effective_block
 * above `tip` (ties: the smaller param_id). 0 with *ng = *nh = 0 when
 * there is none; -1 on any read fault or a row the table does not map —
 * never a made-up 0. */
static int ruleset_next_switch(nodus_witness_t *w, uint64_t tip,
                               uint32_t *ng, uint64_t *nh) {
    sqlite3_stmt *st = NULL;
    int rc = -1;
    *ng = 0;
    *nh = 0;
    if (tip > (uint64_t)INT64_MAX) return -1;
    if (sqlite3_prepare_v2(w->db,
            "SELECT param_id, effective_block FROM chain_config_history "
            "WHERE param_id IN (?1, ?2, ?3, ?4, ?5, ?6, ?7) "
            "AND effective_block > ?8 "
            "ORDER BY effective_block, param_id LIMIT 1",
            -1, &st, NULL) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    for (size_t i = 0; i < RULESET_SWITCH_N; i++)
        sqlite3_bind_int(st, (int)i + 1,
                         (int)RULESET_SWITCH_PARAMS[i].param_id);
    sqlite3_bind_int64(st, (int)RULESET_SWITCH_N + 1, (sqlite3_int64)tip);
    int s = sqlite3_step(st);
    if (s == SQLITE_DONE) {
        rc = 0;
    } else if (s == SQLITE_ROW &&
               sqlite3_column_type(st, 0) == SQLITE_INTEGER &&
               sqlite3_column_type(st, 1) == SQLITE_INTEGER) {
        sqlite3_int64 p = sqlite3_column_int64(st, 0);
        sqlite3_int64 e = sqlite3_column_int64(st, 1);
        for (size_t i = 0; i < RULESET_SWITCH_N; i++) {
            if (p == (sqlite3_int64)RULESET_SWITCH_PARAMS[i].param_id &&
                e > 0 && (uint64_t)e > tip) {
                *ng = RULESET_SWITCH_PARAMS[i].to_gen;
                *nh = (uint64_t)e;
                rc = 0;
                break;
            }
        }
    }
    sqlite3_finalize(st);
    if (rc != 0) { *ng = 0; *nh = 0; }
    return rc;
}

static void handle_dnac_ruleset_info(nodus_witness_t *w,
                                     struct nodus_tcp_conn *conn,
                                     uint32_t txn_id) {
    uint64_t tip = 0, H = 0, nh = 0;
    uint32_t ng = 0;
    const nodus_domain_runtime_t *rs = NULL, *rc = NULL;
    if (hf4_tip(w, &tip) != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "no version-3 chain on this node");
        return;
    }
    if (nodus_witness_v2_runtime_for(w, DNA_DOMAIN_SYSTEM, 1, &rs) != 0 ||
        nodus_witness_v2_runtime_for(w, DNA_DOMAIN_CORE, 1, &rc) != 0 ||
        !rs || !rc || rs->generation != rc->generation ||
        rs->generation == 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "the registry does not resolve one compiled generation");
        return;
    }
    {
        sqlite3_stmt *st = NULL;
        int ok = 0;
        if (sqlite3_prepare_v2(w->db,
                "SELECT MIN(effective_block) FROM chain_config_history "
                "WHERE param_id = ?1", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_int(st, 1, (int)DNAC_CFG_RULESET_GEN2);
            if (sqlite3_step(st) == SQLITE_ROW) {
                if (sqlite3_column_type(st, 0) == SQLITE_NULL) {
                    H = 0;
                    ok = 1;
                } else {
                    /* v == 0: a chain BORN at generation >= 2 (a
                     * version-7 document) commits every switch row at
                     * effective height 0 — in force from block 1, so no
                     * generation-1 block exists and H = 0 (mainnet
                     * genesis plan D3). A live-voted row is > 0. */
                    sqlite3_int64 v = sqlite3_column_int64(st, 0);
                    if (v >= 0) { H = (uint64_t)v; ok = 1; }
                }
            }
        }
        sqlite3_finalize(st);
        if (!ok) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "RULESET_GEN2 history unreadable");
            return;
        }
    }
    if (ruleset_next_switch(w, tip, &ng, &nh) != 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "generation-switch history unreadable");
        return;
    }

    /* Worst case ≈ 330 bytes: the header with the 17-byte method name
     * (~37), four 64-byte bstrs with their keys (4 × 67), five u64/u32
     * values with keys (≤ 13 each) and the two ng/nh pairs (≤ 20). An
     * overflow still fails closed below (rlen == 0). */
    uint8_t buf[512];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    enc_dnac_response(&enc, txn_id, "dnac_ruleset_info", 11);
    cbor_encode_cstr(&enc, "tip"); cbor_encode_uint(&enc, tip);
    cbor_encode_cstr(&enc, "gen"); cbor_encode_uint(&enc, rs->generation);
    cbor_encode_cstr(&enc, "sv");  cbor_encode_uint(&enc, rs->ruleset_version);
    cbor_encode_cstr(&enc, "sh");  cbor_encode_bstr(&enc, rs->ruleset_hash, 64);
    cbor_encode_cstr(&enc, "cv");  cbor_encode_uint(&enc, rc->ruleset_version);
    cbor_encode_cstr(&enc, "ch");  cbor_encode_bstr(&enc, rc->ruleset_hash, 64);
    cbor_encode_cstr(&enc, "pd");
    cbor_encode_bstr(&enc, rs->descriptor.meter_policy_digest, 64);
    cbor_encode_cstr(&enc, "H");   cbor_encode_uint(&enc, H);
    cbor_encode_cstr(&enc, "d2");
    cbor_encode_uint(&enc, (uint64_t)DNAC_CFG_RULESET_GEN2_D2);
    cbor_encode_cstr(&enc, "ng");  cbor_encode_uint(&enc, ng);
    cbor_encode_cstr(&enc, "nh");  cbor_encode_uint(&enc, nh);
    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) nodus_read_reply_send(conn, buf, rlen);
    else send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
}

/* Decode the single text argument `name_key` of a request. 0 / -1. */
static int hf4_tstr_arg(const uint8_t *payload, size_t len,
                        const char *name_key, const char **out,
                        size_t *out_len) {
    cbor_decoder_t dec;
    size_t args_count;
    int found = 0;
    if (decode_args(payload, len, &dec, &args_count) != 0) return -1;
    for (size_t i = 0; i < args_count; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key_match(&key, name_key)) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (found || val.type != CBOR_ITEM_TSTR) return -1;
            *out = val.tstr.ptr;
            *out_len = val.tstr.len;
            found = 1;
        } else {
            cbor_decode_skip(&dec);
        }
    }
    return found ? 0 : -1;
}

static void hf4_hex128(const uint8_t raw[64], char out[129]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 64; i++) {
        out[2 * i]     = hx[raw[i] >> 4];
        out[2 * i + 1] = hx[raw[i] & 0x0F];
    }
    out[128] = '\0';
}

/* dnac_name_lookup — Request "a": {"name": tstr} (LOWERCASE only — the
 * consensus byte rule dnac_name_bytes_ok; a client lower-cases with an
 * ASCII-only mapping). Response "r": {"found" bool, "owner" tstr128 hex
 * (found), "rh" u64 registered_height (found), "ch" u64 the committed
 * height the answer is from}. */
static void handle_dnac_name_lookup(nodus_witness_t *w,
                                    struct nodus_tcp_conn *conn,
                                    const uint8_t *payload, size_t len,
                                    uint32_t txn_id) {
    const char *name = NULL;
    size_t nl = 0;
    uint64_t tip = 0;
    if (hf4_tstr_arg(payload, len, "name", &name, &nl) != 0 ||
        !dnac_name_bytes_ok((const uint8_t *)name, nl)) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid name (3-36 of a-z0-9, lowercase)");
        return;
    }
    if (hf4_tip(w, &tip) != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "no version-3 chain on this node");
        return;
    }
    sqlite3_stmt *st = NULL;
    int found = 0, ok = 0;
    uint8_t owner[64];
    uint64_t rh = 0;
    if (sqlite3_prepare_v2(w->db,
            "SELECT owner, registered_height FROM v2_names WHERE name = ?1",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(st, 1, name, (int)nl, SQLITE_TRANSIENT);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) {
            ok = 1;
        } else if (rc == SQLITE_ROW &&
                   sqlite3_column_bytes(st, 0) == 64 &&
                   sqlite3_column_int64(st, 1) >= 1) {
            memcpy(owner, sqlite3_column_blob(st, 0), 64);
            rh = (uint64_t)sqlite3_column_int64(st, 1);
            found = ok = 1;
        }
    }
    sqlite3_finalize(st);
    if (!ok) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "names store unreadable");
        return;
    }
#ifdef QGP_FAULT_INJECT
    if (lie_on("falsename")) {
        LIE_SAY("falsename", "dnac_name_lookup %.*s: %s", (int)nl, name,
                found ? "owner changed" : "a free name is named taken");
        if (found) {
            owner[0] ^= 0x01u;
        } else {
            found = 1;
            memset(owner, 0xEE, sizeof(owner));
            rh = 1;
        }
    }
#endif
    uint8_t buf[512];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    enc_dnac_response(&enc, txn_id, "dnac_name_lookup", found ? 4 : 2);
    cbor_encode_cstr(&enc, "found"); cbor_encode_bool(&enc, found != 0);
    if (found) {
        char hex[129];
        hf4_hex128(owner, hex);
        cbor_encode_cstr(&enc, "owner"); cbor_encode_cstr(&enc, hex);
        cbor_encode_cstr(&enc, "rh");    cbor_encode_uint(&enc, rh);
    }
    cbor_encode_cstr(&enc, "ch"); cbor_encode_uint(&enc, tip);
    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) nodus_read_reply_send(conn, buf, rlen);
    else send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
}

/* dnac_name_of — Request "a": {"owner": tstr, exactly 128 lowercase
 * hex}. Response "r": {"found" bool, "name" tstr (found), "rh" u64
 * (found), "ch" u64 committed height}. */
static void handle_dnac_name_of(nodus_witness_t *w,
                                struct nodus_tcp_conn *conn,
                                const uint8_t *payload, size_t len,
                                uint32_t txn_id) {
    const char *hex = NULL;
    size_t hl = 0;
    uint8_t owner[64];
    uint64_t tip = 0;
    int bad = hf4_tstr_arg(payload, len, "owner", &hex, &hl) != 0 ||
              hl != 128;
    for (size_t i = 0; !bad && i < 64; i++) {
        int v = 0;
        for (int j = 0; j < 2; j++) {
            char c = hex[2 * i + (size_t)j];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else { bad = 1; break; }
            v = (v << 4) | d;
        }
        owner[i] = (uint8_t)v;
    }
    if (bad) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid owner (128 lowercase hex)");
        return;
    }
    if (hf4_tip(w, &tip) != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "no version-3 chain on this node");
        return;
    }
    sqlite3_stmt *st = NULL;
    int found = 0, ok = 0;
    char name[37];
    uint64_t rh = 0;
    if (sqlite3_prepare_v2(w->db,
            "SELECT name, registered_height FROM v2_names WHERE owner = ?1",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(st, 1, owner, 64, SQLITE_TRANSIENT);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) {
            ok = 1;
        } else if (rc == SQLITE_ROW) {
            int nl = sqlite3_column_bytes(st, 0);
            const uint8_t *nm = sqlite3_column_blob(st, 0);
            if (nm && dnac_name_bytes_ok(nm, (size_t)nl) &&
                sqlite3_column_int64(st, 1) >= 1) {
                memcpy(name, nm, (size_t)nl);
                name[nl] = '\0';
                rh = (uint64_t)sqlite3_column_int64(st, 1);
                found = ok = 1;
            }
        }
    }
    sqlite3_finalize(st);
    if (!ok) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "names store unreadable");
        return;
    }
    uint8_t buf[256];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    enc_dnac_response(&enc, txn_id, "dnac_name_of", found ? 4 : 2);
    cbor_encode_cstr(&enc, "found"); cbor_encode_bool(&enc, found != 0);
    if (found) {
        cbor_encode_cstr(&enc, "name"); cbor_encode_cstr(&enc, name);
        cbor_encode_cstr(&enc, "rh");   cbor_encode_uint(&enc, rh);
    }
    cbor_encode_cstr(&enc, "ch"); cbor_encode_uint(&enc, tip);
    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) nodus_read_reply_send(conn, buf, rlen);
    else send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_storage_status — storage reward v1, package B2b-CLI (decision
 * docs/plans/decisions/2026-10-05-storage-reward-is-for-archive.md; wire:
 * include/nodus/nodus.h beside nodus_client_dnac_storage_status).
 *
 * Request "a": {"fp": tstr, exactly 128 lowercase hex = SHA3-512(node_pk)}.
 * Response "r" (READ-ONLY, committed tables only: v2_storage_nodes,
 * v2_storage_sets / _set_members, v2_storage_segments):
 *   "ch" u64 committed tip; "es" u64 H = ch − ch mod E, the boundary whose
 *   frozen storage_set(H) governs epoch (H, H+E] (0: none yet);
 *   "found" bool — the registry row exists; when found: "st" u8 status
 *   (1 ACTIVE / 2 EXITING / 3 RELEASED), "bond" u64, "fs" u32 fail_streak,
 *   "gu" u64 grace_until (K9: epoch (H, H+E] is in grace while H < gu),
 *   "rh" u64 registered_height, "xh" u64 exit_height, "payee" tstr128;
 *   "set" bool storage_set(H) exists; "sc" u32 its member count; "mem"
 *   bool the node is a member; "ns" u64 how many segments are ELIGIBLE for
 *   it in (H, H+E] (nodus_witness_storage_eligible_segments); "segs" the
 *   first min(ns, NODUS_DNAC_STORAGE_SEG_MAX) of them, k ascending;
 *   "fl" u8 (only when the storage-offline rule, chain setting 28, is in
 *   effect at H and H != 0): its limit L. Without the key the old rule
 *   governs; an old client skips the unknown key.
 * The last SETTLED outcome is not in the reply: the settlement records no
 * per-member verdict (nodus_witness_v2_storage.c st_settle writes only
 * fail_streak and the payee accrual, and st_prune deletes the epoch's
 * reports at the same boundary) — fail_streak is its only committed trace.
 * A store fault is an error reply, never a partial answer.
 * ════════════════════════════════════════════════════════════════════ */

_Static_assert(NODUS_DNAC_STORAGE_SET_MAX == DNA_V2_STORAGE_SET_CAP,
               "the status wire's set bound is the chain's capacity "
               "(HF-9 plan §8.7: 1024 from generation 6)");

/* The registry row of `fp`. @return 1 found / 0 absent / -1 fault. */
static int st_status_row(nodus_witness_t *w, const uint8_t fp[64],
                         nodus_dnac_storage_status_t *o) {
    sqlite3_stmt *st = NULL;
    int ret = -1;
    if (sqlite3_prepare_v2(w->db,
            "SELECT payee_fp, bond, status, registered_height, exit_height, "
            "fail_streak, grace_until FROM v2_storage_nodes "
            "WHERE node_fp = ?1",
            -1, &st, NULL) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    if (sqlite3_bind_blob(st, 1, fp, 64, SQLITE_TRANSIENT) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;                       /* a failed bind is a fault */
    }
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE) {
        ret = 0;
    } else if (rc == SQLITE_ROW &&
               sqlite3_column_type(st, 0) == SQLITE_BLOB &&
               sqlite3_column_bytes(st, 0) == 64 &&
               sqlite3_column_blob(st, 0) != NULL) {
        int ok = 1;
        for (int c = 1; c <= 6; c++)
            if (sqlite3_column_type(st, c) != SQLITE_INTEGER) ok = 0;
        sqlite3_int64 bond = 0, stv = 0, rh = 0, xh = 0, fs = 0, gu = 0;
        if (ok) {
            bond = sqlite3_column_int64(st, 1);
            stv  = sqlite3_column_int64(st, 2);
            rh   = sqlite3_column_int64(st, 3);
            xh   = sqlite3_column_int64(st, 4);
            fs   = sqlite3_column_int64(st, 5);
            gu   = sqlite3_column_int64(st, 6);
        }
        if (ok && bond >= 0 && stv >= DNA_V2_STORAGE_ACTIVE &&
            stv <= DNA_V2_STORAGE_RELEASED && rh >= 1 && xh >= 0 &&
            fs >= 0 && fs <= (sqlite3_int64)UINT32_MAX && gu >= 0) {
            hf4_hex128(sqlite3_column_blob(st, 0), o->payee);
            o->bond = (uint64_t)bond;
            o->status = (uint8_t)stv;
            o->registered_height = (uint64_t)rh;
            o->exit_height = (uint64_t)xh;
            o->fail_streak = (uint32_t)fs;
            o->grace_until = (uint64_t)gu;
            ret = 1;
        }
    }
    sqlite3_finalize(st);
    return ret;
}

/* The one text argument `key` of a storage query: exactly 128 lowercase
 * hex = a 64-byte fingerprint. 0 / -1. */
static int st_fp_arg(const uint8_t *payload, size_t len, const char *key,
                     uint8_t out[64]) {
    const char *hex = NULL;
    size_t hl = 0;
    if (hf4_tstr_arg(payload, len, key, &hex, &hl) != 0 || hl != 128)
        return -1;
    for (size_t i = 0; i < 64; i++) {
        int v = 0;
        for (int j = 0; j < 2; j++) {
            char c = hex[2 * i + (size_t)j];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else return -1;
            v = (v << 4) | d;
        }
        out[i] = (uint8_t)v;
    }
    return 0;
}

/* storage_set(H) for the epoch (H, H+E] the tip lies in, H = tip − tip
 * mod E (0 = no boundary yet, no set). *exists = the set row is there.
 * Read ONCE per request; every node's answer is made against it.
 * @return 0 / -1 fault. */
static int st_epoch_set(nodus_witness_t *w, uint64_t tip,
                        nodus_storage_set_t *set, uint64_t *H_out,
                        bool *exists) {
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    *H_out = tip - tip % E;
    *exists = false;
    if (*H_out == 0) return 0;
    int sr = nodus_witness_storage_set_get(w, *H_out, set);
    if (sr < 0) return -1;
    *exists = (sr == 0);
    return 0;
}

/* One node's dnac_storage_status answer `o` for `fp` at `tip`, against
 * the storage_set(H) already read (`set` NULL = no set(H)).
 * @return NULL / the fault text (o is then not an answer). */
static const char *st_status_fill(nodus_witness_t *w, const uint8_t fp[64],
                                  uint64_t tip, uint64_t H,
                                  const nodus_storage_set_t *set,
                                  nodus_dnac_storage_status_t *o) {
    memset(o, 0, sizeof(*o));
    o->committed_height = tip;
    o->epoch_start = H;

    /* ── the storage rule at H ("fl") ──────────────────────────────────
     * The limit of chain setting 28 in effect at the boundary whose set
     * governs this epoch, only when the new rule is in effect there (from
     * generation 6 on, as eligible_segments reads it); the old rule sends
     * no key. A read fault is a fault of this node, never a default. */
    if (H != 0) {
        const int g6 = nodus_witness_storage_gen6_at(w, H);
        nodus_storage_rule_t rule;
        if (g6 < 0) return "storage rule unreadable";
        if (g6 > 0) {
            if (nodus_witness_storage_rule_at(w, H, &rule) != 0)
                return "storage rule unreadable";
            if (rule.paid_in_grace) o->fail_limit = rule.fail_limit;
        }
    }

    /* ── the registry row ─────────────────────────────────────────── */
    int rr = st_status_row(w, fp, o);
    if (rr < 0) return "storage registry unreadable";
    o->found = (rr == 1);

    /* ── membership of storage_set(H) for the epoch (H, H+E] ─────── */
    if (set) {
        o->set_exists = true;
        o->set_count = set->count;
        for (uint32_t i = 0; i < set->count; i++)
            if (memcmp(set->fps[i], fp, 64) == 0) o->member = true;
    }
    if (o->member && !o->found)          /* registry rows never vanish   */
        return "a storage set member has no registry row";

    /* ── its eligible segments in (H, H+E] — every published segment k
     *    has k·P <= tip, so tip / P + 1 bounds the list ─────────────── */
    if (o->member) {
        const size_t cap = (size_t)(tip / (uint64_t)DNA_V2_SEGMENT_BLOCKS) + 1u;
        size_t n = 0;
        uint64_t *ks = calloc(cap, sizeof(*ks));
        if (!ks) return "out of memory";
        if (nodus_witness_storage_eligible_segments(w, H, fp, ks, cap,
                                                    &n) != 0) {
            free(ks);
            return "eligible segments unreadable";
        }
        o->n_segments = n;
        o->n_listed = n < NODUS_DNAC_STORAGE_SEG_MAX
                    ? n : (size_t)NODUS_DNAC_STORAGE_SEG_MAX;
        memcpy(o->segments, ks, o->n_listed * sizeof(*ks));
        free(ks);
    }
    return NULL;
}

/* The keys of one status answer: 8, or 15 when the row was found; one more
 * ("fl") when the storage-offline rule is in effect at its boundary. */
static size_t st_status_nkeys(const nodus_dnac_storage_status_t *o) {
    return (o->found ? 15u : 8u) + (o->fail_limit != 0 ? 1u : 0u);
}

/* Encode the st_status_nkeys(o) keys of one status answer — no map
 * header: dnac_storage_status writes them as its "r" map, and
 * dnac_storage_by_owner as each "nodes" entry after that entry's "fp". */
static void st_status_encode(cbor_encoder_t *enc,
                             const nodus_dnac_storage_status_t *o) {
    cbor_encode_cstr(enc, "ch");    cbor_encode_uint(enc, o->committed_height);
    cbor_encode_cstr(enc, "es");    cbor_encode_uint(enc, o->epoch_start);
    cbor_encode_cstr(enc, "found"); cbor_encode_bool(enc, o->found);
    if (o->found) {
        cbor_encode_cstr(enc, "st");    cbor_encode_uint(enc, o->status);
        cbor_encode_cstr(enc, "bond");  cbor_encode_uint(enc, o->bond);
        cbor_encode_cstr(enc, "fs");
        cbor_encode_uint(enc, o->fail_streak);
        cbor_encode_cstr(enc, "gu");
        cbor_encode_uint(enc, o->grace_until);
        cbor_encode_cstr(enc, "rh");
        cbor_encode_uint(enc, o->registered_height);
        cbor_encode_cstr(enc, "xh");
        cbor_encode_uint(enc, o->exit_height);
        cbor_encode_cstr(enc, "payee");
        cbor_encode_cstr(enc, o->payee);
    }
    cbor_encode_cstr(enc, "set");   cbor_encode_bool(enc, o->set_exists);
    cbor_encode_cstr(enc, "sc");    cbor_encode_uint(enc, o->set_count);
    cbor_encode_cstr(enc, "mem");   cbor_encode_bool(enc, o->member);
    cbor_encode_cstr(enc, "ns");    cbor_encode_uint(enc, o->n_segments);
    cbor_encode_cstr(enc, "segs");
    cbor_encode_array(enc, o->n_listed);
    for (size_t i = 0; i < o->n_listed; i++)
        cbor_encode_uint(enc, o->segments[i]);
    if (o->fail_limit != 0) {          /* the new rule's limit; else no key */
        cbor_encode_cstr(enc, "fl");
        cbor_encode_uint(enc, o->fail_limit);
    }
}

static void handle_dnac_storage_status(nodus_witness_t *w,
                                       struct nodus_tcp_conn *conn,
                                       const uint8_t *payload, size_t len,
                                       uint32_t txn_id) {
    uint8_t fp[64];
    uint64_t tip = 0;
    if (st_fp_arg(payload, len, "fp", fp) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid fp (128 lowercase hex)");
        return;
    }
    if (hf4_tip(w, &tip) != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "no version-3 chain on this node");
        return;
    }

    nodus_dnac_storage_status_t *o = calloc(1, sizeof(*o));
    nodus_storage_set_t *set = calloc(1, sizeof(*set));
    uint8_t *buf = NULL;
    const char *fault = NULL;
    uint64_t H = 0;
    bool set_exists = false;
    if (!o || !set) { fault = "out of memory"; goto done; }
    if (st_epoch_set(w, tip, set, &H, &set_exists) != 0) {
        fault = "storage set unreadable";
        goto done;
    }
    fault = st_status_fill(w, fp, tip, H, set_exists ? set : NULL, o);
    if (fault) goto done;

    /* ── the reply ────────────────────────────────────────────────── */
    {
        const size_t cap = 4096;
        buf = malloc(cap);
        if (!buf) { fault = "out of memory"; goto done; }
        cbor_encoder_t enc;
        cbor_encoder_init(&enc, buf, cap);
        enc_dnac_response(&enc, txn_id, "dnac_storage_status",
                          st_status_nkeys(o));
        st_status_encode(&enc, o);
        size_t rlen = cbor_encoder_len(&enc);
        if (rlen > 0) nodus_tcp_send(conn, buf, rlen);
        else fault = "response buffer overflow";
    }

done:
    if (fault) {
        QGP_LOG_WARN(LOG_TAG, "dnac_storage_status: %s", fault);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, fault);
    }
    free(buf);
    free(set);
    free(o);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_storage_by_owner — HF-6 slice 7a (design docs/plans/2026-10-03-
 * hf5-validator-owner-stake-design.md rev 6 §9 / §11: the Connect
 * "Nodus" screens list an owner's storage nodes; wire: include/nodus/
 * nodus.h beside nodus_client_dnac_storage_by_owner).
 *
 * Request "a": {"owner": tstr, exactly 128 lowercase hex = owner_fp}.
 * Response "r" (READ-ONLY, committed tables only — the same reads as
 * dnac_storage_status):
 *   "ch"    u64   the committed tip
 *   "total" u64   rows of v2_storage_nodes whose payee_fp (= owner_fp
 *                 since HF-6 6b) is `owner`, every status
 *   "nodes" array of the first min(total, NODUS_DNAC_STORAGE_SET_MAX)
 *                 of them, node_fp ASC (the table's primary key — a
 *                 total byte order), each a map: "fp" tstr128 node_fp,
 *                 then exactly the keys dnac_storage_status answers for
 *                 that node (st_status_fill / st_status_encode, against
 *                 ONE storage_set(H) read for the whole reply).
 * Bound: the live (ACTIVE + EXITING) rows are capped at
 * NODUS_STORAGE_SET_MAX by STORAGE_REGISTER (nodus_witness_rt_native.c
 * rtn_storage_register_exec), but RELEASED rows never vanish, so one
 * owner can hold more rows over time; the list stops at the cap and
 * "total" says so (total > |nodes|). An owner without rows answers
 * total 0 and an empty list, not an error. A store fault is an error
 * reply, never a partial answer.
 * ════════════════════════════════════════════════════════════════════ */

/* Worst-case bytes of one "nodes" entry: "fp" + tstr128 (133), the 15
 * status keys with full-width values incl. "payee" (≈ 260), "segs"
 * with NODUS_DNAC_STORAGE_SEG_MAX nine-byte uints (≈ 590) and the optional
 * "fl" (4 bytes) — rounded up. */
#define ST_BY_OWNER_ENTRY_MAX  1280u

static void handle_dnac_storage_by_owner(nodus_witness_t *w,
                                         struct nodus_tcp_conn *conn,
                                         const uint8_t *payload, size_t len,
                                         uint32_t txn_id) {
    uint8_t owner[64];
    uint64_t tip = 0;
    if (st_fp_arg(payload, len, "owner", owner) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid owner (128 lowercase hex)");
        return;
    }
    if (hf4_tip(w, &tip) != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "no version-3 chain on this node");
        return;
    }

    nodus_dnac_storage_status_t *o = calloc(1, sizeof(*o));
    nodus_storage_set_t *set = calloc(1, sizeof(*set));
    uint8_t (*fps)[64] = calloc(NODUS_DNAC_STORAGE_SET_MAX, 64);
    uint8_t *buf = NULL;
    sqlite3_stmt *st = NULL;
    const char *fault = NULL;
    uint64_t total = 0, H = 0;
    size_t n = 0;
    bool set_exists = false;
    if (!o || !set || !fps) { fault = "out of memory"; goto done; }

    /* ── the owner's rows: ONE statement, stepped to its end — every row
     *    counted into "total", the first SET_MAX node_fps kept (the list
     *    and the count come from the same read; memory stays fixed) ── */
    if (sqlite3_prepare_v2(w->db,
            "SELECT node_fp FROM v2_storage_nodes WHERE payee_fp = ?1 "
            "ORDER BY node_fp ASC",
            -1, &st, NULL) != SQLITE_OK) {
        fault = "storage registry unreadable";
        goto done;
    }
    sqlite3_bind_blob(st, 1, owner, 64, SQLITE_TRANSIENT);
    for (;;) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW ||
            sqlite3_column_type(st, 0) != SQLITE_BLOB ||
            sqlite3_column_bytes(st, 0) != 64 ||
            sqlite3_column_blob(st, 0) == NULL) {
            fault = "storage registry unreadable";
            goto done;
        }
        if (n < NODUS_DNAC_STORAGE_SET_MAX) {
            memcpy(fps[n], sqlite3_column_blob(st, 0), 64);
            n++;
        }
        total++;
    }
    sqlite3_finalize(st);
    st = NULL;

    if (st_epoch_set(w, tip, set, &H, &set_exists) != 0) {
        fault = "storage set unreadable";
        goto done;
    }

    /* ── the reply ────────────────────────────────────────────────── */
    {
        const size_t cap = 256u + n * (size_t)ST_BY_OWNER_ENTRY_MAX;
        buf = malloc(cap);
        if (!buf) { fault = "out of memory"; goto done; }
        cbor_encoder_t enc;
        cbor_encoder_init(&enc, buf, cap);
        enc_dnac_response(&enc, txn_id, "dnac_storage_by_owner", 3);
        cbor_encode_cstr(&enc, "ch");    cbor_encode_uint(&enc, tip);
        cbor_encode_cstr(&enc, "total"); cbor_encode_uint(&enc, total);
        cbor_encode_cstr(&enc, "nodes");
        cbor_encode_array(&enc, n);
        for (size_t i = 0; i < n; i++) {
            char hex[129];
            fault = st_status_fill(w, fps[i], tip, H,
                                   set_exists ? set : NULL, o);
            if (fault) goto done;
            if (!o->found) {             /* the SELECT above listed it   */
                fault = "a listed storage row has no registry row";
                goto done;
            }
            hf4_hex128(fps[i], hex);
            cbor_encode_map(&enc, st_status_nkeys(o) + 1u);
            cbor_encode_cstr(&enc, "fp");
            cbor_encode_cstr(&enc, hex);
            st_status_encode(&enc, o);
        }
        size_t rlen = cbor_encoder_len(&enc);
        if (rlen > 0) nodus_tcp_send(conn, buf, rlen);
        else fault = "response buffer overflow";
    }

done:
    sqlite3_finalize(st);
    if (fault) {
        QGP_LOG_WARN(LOG_TAG, "dnac_storage_by_owner: %s", fault);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, fault);
    }
    free(buf);
    free(fps);
    free(set);
    free(o);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_node_duties — "may this node switch its witness package off?"
 * (design docs/plans/2026-10-22-nodus-packages-design.md §3; wire and
 * every key: include/nodus/nodus.h beside nodus_client_dnac_node_duties.)
 *
 * Request "a": {} — no argument; it always answers for THIS node.
 * AUTH: only a session whose authenticated public key IS this node's own
 * identity key (w->host->identity->pk) — the combined server and the split
 * witness both fill conn->peer_pk from the session (nodus_auth.c; the IPC
 * preface, nodus_witness_ipc.c). Any other session, or none:
 * NODUS_ERR_NOT_AUTHENTICATED.
 *
 * READ-ONLY and node-local: it opens no transaction and writes nothing
 * (the witness thread is the DB connection's only user, so the reads below
 * see one committed state; the tip is read first and last and a difference
 * makes the answer UNKNOWN). No clock is read. Bounded work: the validators
 * rows of one key (DUTY_ROWS_MAX), at most five snapshot reads (B+E twice
 * — once for a leaving row, once for the next seat — then B, B-E for the
 * transition and P = B-E for the report), the node's
 * storage row, up to three storage sets (H for the overlap's membership,
 * H - E for the previous epoch's presence, P for the report), one
 * must-hold computation (sized by the data) and one report-row read.
 *
 * Unlike its neighbours, a fault AFTER the tip was read is not an error
 * reply but a successful reply with state UNKNOWN and a "why" — the caller
 * must refuse on it, and a dropped connection or an error code could be
 * mistaken for "no information" and retried into an allow. Without a
 * version-3 chain at all there is no tip to report: NODUS_ERR_NOT_FOUND, as
 * the other chain queries answer.
 *
 * Choices made where the design leaves one open (design §3.3 names B, the
 * epoch start of block T + 1, for every item; the sub-systems do not all
 * use it):
 *  - items 1-3, 6 use B = ((T+1)/E)*E, the committee convention (block h
 *    belongs to the epoch starting at (h/E)*E); snapshots are read through
 *    nodus_witness_v2_epoch_authority_for_epoch (0 found / 1 absent / -1
 *    fault; no cache, no recompute) — the snapshot is the committee
 *    authority for every epoch that has one (nodus_committee_get_for_block).
 *    snapshot(B+E) is frozen one epoch ahead, inside block B
 *    (nodus_witness_vset_commit_next, run by the epoch transition of block
 *    B): while T + 1 = B that block is not committed and its absence is
 *    "not an entry"; once T + 1 > B it must exist — absent is a fault
 *    (duty_next_snapshot). The snapshots (B) and (B-E) and (P) must exist
 *    — absent is a fault.
 *  - STORAGE SETS: st_freeze (nodus_witness_v2_storage.c) INSERTs
 *    storage_set(B') at EVERY boundary B' at which chain_config param 18
 *    (RULESET_GEN_ROLES) is in effect — an empty set included — and
 *    nodus_witness_storage_boundary_apply returns early (writes nothing)
 *    only when nodus_chain_config_get_u64(param 18, B') != 0; the sets are
 *    pruned only below B' - 2E, and every set read here is at or above
 *    the last committed boundary - E. So an absent storage_set(X) at a
 *    boundary X where param 18 is in effect is a fault (UNKNOWN); an
 *    absent one before that activation is "no storage duty"
 *    (duty_storage_sets_expected).
 *  - item 4 EXITING: the release runs at EVERY storage boundary
 *    (st_release), so the end is the first multiple of E that is >= T + 1
 *    (= B when T + 1 = B, else B + E), not B.
 *  - item 5 uses the HOLDER's own convention, H = (T/E)*E ("must hold at
 *    the epoch the tip lies in", nodus_witness_storage_holder.h), the
 *    epoch whose storage_set governs (H, H+E]. H = 0 has no storage set:
 *    no duty. The end is H + 2E for a member of storage_set(H) (it still
 *    holds in the overlap epoch after being displaced), else H + E.
 *    For H > E, storage_set(H - E) is also read: absent where param 18 was
 *    in effect at H - E, or unreadable, is UNKNOWN (a member of it still
 *    holds in (H, H + E]); nodus_witness_sthold_must_hold is not changed.
 *  - item 6 is owed only when storage_set(P) exists with >= 1 member
 *    (epoch_open, nodus_witness_storage_reporter.c) and P >= E
 *    (nodus_stprobe_epoch_for_tip); nodus_stprobe_report_window's -1
 *    ("closed or overflow") is read as "not owed" — P and E are chain
 *    constants and T < UINT64_MAX is checked, so overflow cannot occur.
 *  - FRESHNESS is separate from "state" (design §3.2/§3.4: the CLI refuses
 *    on !fresh). It reads the consensus reactor's public peer table on the
 *    witness thread that owns it; shared/dnac/ is untouched.
 * ════════════════════════════════════════════════════════════════════ */

/** validators rows of ONE consensus key we will read; more is a fault.
 *  The reservation index is permanent and unique per key (Z-29 is the
 *  pre-HF-6 duplicate case), so a handful is generous. */
#define DUTY_ROWS_MAX  8u

_Static_assert(NODUS_PK_BYTES == DNAC_PUBKEY_SIZE,
               "the node key and a validator's consensus key are one size");

typedef struct {
    bool     has[NODUS_DNAC_DUTY_MAX + 1u];
    uint64_t end[NODUS_DNAC_DUTY_MAX + 1u];
    char     owners[NODUS_DNAC_DUTIES_OWNERS_MAX][129];
    size_t   n_owners;
} duty_acc_t;

/* Record blocker `code` ending at `end` (0 = until the owner leaves). */
static void duty_add(duty_acc_t *a, unsigned code, uint64_t end) {
    a->has[code] = true;
    if (end > a->end[code]) a->end[code] = end;
}

/* Record an owner (128 lowercase hex), sorted and unique. @return 0 / -1
 * the list is full. */
static int duty_add_owner(duty_acc_t *a, const char hex[129]) {
    size_t i = 0;
    while (i < a->n_owners) {
        int c = strcmp(a->owners[i], hex);
        if (c == 0) return 0;
        if (c > 0) break;
        i++;
    }
    if (a->n_owners >= NODUS_DNAC_DUTIES_OWNERS_MAX) return -1;
    memmove(&a->owners[i + 1u], &a->owners[i],
            (a->n_owners - i) * sizeof(a->owners[0]));
    memcpy(a->owners[i], hex, 129);
    a->n_owners++;
    return 0;
}

/* Is `pk` an entry of snapshot(epoch)? *present = the snapshot row exists
 * (absent is NOT a fault here — the caller decides), *in / *seat = the
 * entry (seat optional). @return 0 / -1 fault. */
static int duty_snapshot_seat(nodus_witness_t *w, uint64_t epoch,
                              const uint8_t pk[NODUS_PK_BYTES],
                              bool *present, bool *in, uint32_t *seat) {
    dna_vset_snapshot_t *snap = NULL;
    *present = false;
    *in = false;
    int rc = nodus_witness_v2_epoch_authority_for_epoch(w, epoch, &snap,
                                                        NULL, NULL);
    if (rc == 1) return 0;
    if (rc != 0 || !snap) {
        dna_vset_free(&snap);
        return -1;
    }
    *present = true;
    for (uint32_t s = 0; s < snap->active_count; s++) {
        if (memcmp(snap->entries[s].pubkey, pk, NODUS_PK_BYTES) == 0) {
            *in = true;
            if (seat) *seat = s;
            break;                       /* a snapshot's pubkeys are unique */
        }
    }
    dna_vset_free(&snap);
    return 0;
}

/* Is `pk` an entry of snapshot(B + E)? That snapshot is frozen inside block
 * B, so while block B is not committed (`frozen` false, T + 1 = B) its
 * absence is "not an entry"; once it is (T + 1 > B) the row must exist and
 * its absence is a fault. @return NULL / the fault text. */
static const char *duty_next_snapshot(nodus_witness_t *w, uint64_t B,
                                      bool frozen,
                                      const uint8_t pk[NODUS_PK_BYTES],
                                      bool *in) {
    bool present = false;
    if (duty_snapshot_seat(w, B + (uint64_t)DNAC_EPOCH_LENGTH, pk, &present,
                           in, NULL) != 0)
        return "snapshot of the next epoch unreadable";
    if (!present && frozen) return "snapshot of the next epoch is absent";
    return NULL;
}

/* Must storage_set(epoch) exist? The chain writes one at every boundary at
 * which chain_config param 18 is in effect (see the STORAGE SETS note
 * above). @return 1 yes — its absence is a fault; 0 no — before the
 * storage activation, there is no storage duty; -1 the history is
 * unreadable. */
static int duty_storage_sets_expected(nodus_witness_t *w, uint64_t epoch) {
    uint64_t v = 0;
    int rc = nodus_chain_config_get_u64(
                 w, (uint8_t)DNAC_CFG_RULESET_GEN_ROLES, epoch, 0ULL, &v);
    if (rc < 0) return -1;
    return rc == 0 ? 1 : 0;
}

/* Items 1 and 2's first half: every validators row whose consensus key is
 * `pk`, ordered by validator_id. `frozen`: T + 1 > B (block B is
 * committed). @return NULL / the fault text. */
static const char *duty_witness_rows(nodus_witness_t *w,
                                     const uint8_t pk[NODUS_PK_BYTES],
                                     uint64_t B, bool frozen,
                                     duty_acc_t *a) {
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    uint8_t ids[DUTY_ROWS_MAX][NODUS_V2_VALIDATOR_ID_LEN];
    size_t n = 0;
    sqlite3_stmt *st = NULL;
    nodus_v2_validator_row_t *row = NULL;
    const char *fault = NULL;
    bool next_known = false, in_next = false;

    if (sqlite3_prepare_v2(w->db,
            "SELECT pubkey_hash FROM validators WHERE pubkey = ?1 "
            "ORDER BY pubkey_hash ASC LIMIT ?2",
            -1, &st, NULL) != SQLITE_OK)
        return "validators table unreadable";
    if (sqlite3_bind_blob(st, 1, pk, NODUS_PK_BYTES, SQLITE_TRANSIENT)
            != SQLITE_OK ||
        sqlite3_bind_int(st, 2, (int)DUTY_ROWS_MAX + 1) != SQLITE_OK) {
        fault = "validators table unreadable";
        goto done;
    }
    for (;;) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW ||
            sqlite3_column_type(st, 0) != SQLITE_BLOB ||
            sqlite3_column_bytes(st, 0) != (int)NODUS_V2_VALIDATOR_ID_LEN ||
            sqlite3_column_blob(st, 0) == NULL) {
            fault = "validators table unreadable";
            goto done;
        }
        if (n >= DUTY_ROWS_MAX) {
            fault = "more validators rows of this key than expected";
            goto done;
        }
        memcpy(ids[n], sqlite3_column_blob(st, 0),
               NODUS_V2_VALIDATOR_ID_LEN);
        n++;
    }
    sqlite3_finalize(st);
    st = NULL;

    row = malloc(sizeof(*row));                      /* ~5.4 KB */
    if (!row) return "out of memory";
    for (size_t i = 0; i < n; i++) {
        /* 0 found; a row just listed that is absent (1) or half-migrated
         * (-1) is a fault, never "no row" */
        if (nodus_validator_v2_get(w, ids[i], row) != 0 ||
            memcmp(row->rec.pubkey, pk, NODUS_PK_BYTES) != 0) {
            fault = "a validators row of this key is unreadable";
            goto done;
        }
        char hex[129];
        switch (row->rec.status) {
        case DNAC_VALIDATOR_ACTIVE:
        case DNAC_VALIDATOR_ELIGIBLE:
            duty_add(a, NODUS_DNAC_DUTY_WITNESS_REGISTERED, 0);
            break;
        case DNAC_VALIDATOR_RETIRING:
        case DNAC_VALIDATOR_AUTO_RETIRED:
            /* graduates at the first boundary where the key is not an
             * entry of the snapshot taking effect (v2ep_graduate): B + E,
             * or one epoch later when it still sits in snapshot(B + E) */
            if (!next_known) {
                fault = duty_next_snapshot(w, B, frozen, pk, &in_next);
                if (fault) goto done;
                next_known = true;
            }
            duty_add(a, NODUS_DNAC_DUTY_WITNESS_LEAVING,
                     in_next ? B + 2u * E : B + E);
            break;
        case DNAC_VALIDATOR_UNSTAKED:
            continue;                    /* gone: no duty, no owner shown */
        default:
            fault = "a validators row of this key has an unknown status";
            goto done;
        }
        hf4_hex128(row->owner_fp, hex);
        if (duty_add_owner(a, hex) != 0) {
            fault = "too many owner fingerprints";
            goto done;
        }
    }
done:
    sqlite3_finalize(st);
    free(row);
    return fault;
}

/* Every duty of the node (key `pk`) at committed tip T. @return NULL (acc
 * filled) / the fault text (acc is then not an answer). */
static const char *duty_compute(nodus_witness_t *w,
                                const uint8_t pk[NODUS_PK_BYTES],
                                uint64_t T, duty_acc_t *a) {
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    const uint64_t B = ((T + 1u) / E) * E;
    uint8_t my_fp[64];
    bool present, in;
    const char *fault;

    if (qgp_sha3_512(pk, NODUS_PK_BYTES, my_fp) != 0)
        return "node fingerprint did not derive";

    /* 1. witness rows (and the first half of 2's owners) */
    const bool frozen = (T + 1u) > B;    /* block B is committed */
    fault = duty_witness_rows(w, pk, B, frozen, a);
    if (fault) return fault;

    /* 2. seated now / next */
    if (duty_snapshot_seat(w, B, pk, &present, &in, NULL) != 0)
        return "snapshot of the current epoch unreadable";
    if (!present) return "snapshot of the current epoch is absent";
    if (in) duty_add(a, NODUS_DNAC_DUTY_SEATED_NOW, B + E);
    fault = duty_next_snapshot(w, B, frozen, pk, &in);
    if (fault) return fault;
    if (in) duty_add(a, NODUS_DNAC_DUTY_SEATED_NEXT, B + 2u * E);

    /* 3. cometbft's two-block transition: validator updates emitted in
     *    block B take effect at B + 2 (design §3.3 item 3) */
    if (B >= E && (T + 1u) - B <= 1u) {
        if (duty_snapshot_seat(w, B - E, pk, &present, &in, NULL) != 0)
            return "snapshot of the previous epoch unreadable";
        if (!present) return "snapshot of the previous epoch is absent";
        if (in) duty_add(a, NODUS_DNAC_DUTY_CMT_TRANSITION, B + 1u);
    }

    /* 4. the storage row of this node */
    {
        nodus_dnac_storage_status_t *o = calloc(1, sizeof(*o));
        if (!o) return "out of memory";
        int rr = st_status_row(w, my_fp, o);
        if (rr < 0) {
            free(o);
            return "storage registry unreadable";
        }
        if (rr == 1) {
            if (o->status == DNA_V2_STORAGE_ACTIVE) {
                duty_add(a, NODUS_DNAC_DUTY_STORAGE_REGISTERED, 0);
            } else if (o->status == DNA_V2_STORAGE_EXITING) {
                duty_add(a, NODUS_DNAC_DUTY_STORAGE_LEAVING,
                         ((T + E) / E) * E);   /* first multiple >= T + 1 */
            } else if (o->status != DNA_V2_STORAGE_RELEASED) {
                free(o);
                return "the storage row has an unknown status";
            }
            if (o->status != DNA_V2_STORAGE_RELEASED &&
                duty_add_owner(a, o->payee) != 0) {
                free(o);
                return "too many owner fingerprints";
            }
        }
        free(o);
    }

    /* 5. archive overlap — the holder's own epoch, H = (T/E)*E */
    {
        const uint64_t H = (T / E) * E;
        if (H > 0) {
            uint64_t *ks = NULL;      /* sized by the data, no cap (D-4) */
            size_t n = 0;
            int mh = nodus_witness_sthold_must_hold_alloc(w, H, my_fp, &ks, &n);
            free(ks);
            if (mh < 0) return "archive duty could not be computed";
            if (mh == 1) {
                /* storage_set(H) absent: no duty only before the storage
                 * activation; at/after it the chain always wrote one */
                int ex = duty_storage_sets_expected(w, H);
                if (ex < 0) return "storage activation unreadable";
                if (ex == 1) return "storage set of the current epoch is "
                                    "absent";
            }
            /* The overlap epoch's own set: a member of storage_set(H - E)
             * still holds in (H, H + E], so a set that the chain wrote and
             * the node cannot read is UNKNOWN, never "no duty". H - E = 0
             * has no set. */
            if (H > E) {
                nodus_storage_set_t *prev = calloc(1, sizeof(*prev));
                if (!prev) return "out of memory";
                int pg = nodus_witness_storage_set_get(w, H - E, prev);
                free(prev);
                if (pg < 0) return "storage set of the previous epoch "
                                   "unreadable";
                if (pg == 1) {
                    int ex = duty_storage_sets_expected(w, H - E);
                    if (ex < 0) return "storage activation unreadable";
                    if (ex == 1) return "storage set of the previous epoch "
                                        "is absent";
                }
            }
            if (mh == 0 && n > 0) {
                nodus_storage_set_t *set = calloc(1, sizeof(*set));
                bool member = false;
                if (!set) return "out of memory";
                if (nodus_witness_storage_set_get(w, H, set) != 0) {
                    free(set);
                    return "storage set unreadable";
                }
                for (uint32_t i = 0; i < set->count; i++)
                    if (memcmp(set->fps[i], my_fp, 64) == 0) member = true;
                free(set);
                duty_add(a, NODUS_DNAC_DUTY_ARCHIVE_OVERLAP,
                         member ? H + 2u * E : H + E);
            }
        }
    }

    /* 6. the last storage report: seat of the probing epoch P = B - E,
     *    window (P+E, P+E+E/2] open at T, no report (P, seat) committed */
    if (B >= 2u * E) {
        const uint64_t P = B - E;
        uint64_t expiry = 0;
        if (nodus_stprobe_report_window(P, E, T, &expiry) == 0) {
            uint32_t seat = 0;
            if (duty_snapshot_seat(w, P, pk, &present, &in, &seat) != 0)
                return "snapshot of the probing epoch unreadable";
            if (!present) return "snapshot of the probing epoch is absent";
            if (in) {
                nodus_storage_set_t *set = calloc(1, sizeof(*set));
                if (!set) return "out of memory";
                int sg = nodus_witness_storage_set_get(w, P, set);
                uint32_t cnt = set->count;
                free(set);
                if (sg < 0) return "storage set unreadable";
                if (sg == 1) {
                    /* storage_set(P) absent: see item 5 */
                    int ex = duty_storage_sets_expected(w, P);
                    if (ex < 0) return "storage activation unreadable";
                    if (ex == 1) return "storage set of the probing epoch "
                                        "is absent";
                }
                if (sg == 0 && cnt > 0) {
                    int c = nodus_witness_stprobe_report_committed(w, P,
                                                                   seat);
                    if (c < 0) return "storage report row unreadable";
                    if (c == 0)
                        duty_add(a, NODUS_DNAC_DUTY_STORAGE_REPORT,
                                 P + E + E / 2u);
                }
            }
        }
    }
    return NULL;
}

/* The node-local sync facts of design §3.2, read from the consensus
 * reactor on the witness thread that owns it. */
typedef struct {
    bool     wait_sync;
    bool     cs_started;
    uint32_t n_peers;
    uint64_t max_peer_height;
} duty_sync_t;

static void duty_sync_read(nodus_witness_t *w, duty_sync_t *s) {
    memset(s, 0, sizeof(*s));
    if (!w->cmt_live || !w->cmt_node || !w->cmt_conr) return;
    const nodus_cmt_node_t *node = (const nodus_cmt_node_t *)w->cmt_node;
    const cmt_conr_t *conr = (const cmt_conr_t *)w->cmt_conr;
    s->cs_started = node->cs_started;
    s->wait_sync = cmt_conr_wait_sync(conr);
    if (!conr->peers) return;
    for (size_t i = 0; i < CMT_CONR_MAX_PEERS; i++) {
        const cmt_conr_peer_slot_t *p = &conr->peers[i];
        if (!p->in_set || !p->started) continue;
        cmt_prs_t prs;
        cmt_ps_get_round_state(&p->ps, &prs);
        if (prs.height <= 0) continue;           /* height not known yet */
        s->n_peers++;
        if ((uint64_t)prs.height > s->max_peer_height)
            s->max_peer_height = (uint64_t)prs.height;
    }
}

/* The block id at height T. @return 0 / -1. */
static int duty_block_hash(nodus_witness_t *w, uint64_t T, uint8_t out[64]) {
    sqlite3_stmt *st = NULL;
    int ret = -1;
    if (T > (uint64_t)INT64_MAX ||
        sqlite3_prepare_v2(w->db,
            "SELECT block_id FROM v2_blocks WHERE global_height = ?1",
            -1, &st, NULL) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)T) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    if (sqlite3_step(st) == SQLITE_ROW &&
        sqlite3_column_bytes(st, 0) == 64 &&
        sqlite3_column_blob(st, 0) != NULL) {
        memcpy(out, sqlite3_column_blob(st, 0), 64);
        ret = 0;
    }
    sqlite3_finalize(st);
    return ret;
}

static void handle_dnac_node_duties(nodus_witness_t *w,
                                    struct nodus_tcp_conn *conn,
                                    uint32_t txn_id) {
    uint64_t T = 0, T_end = 0;

    /* ── auth: this node's own identity key, nobody else ─────────── */
    if (!conn->peer_id_set || !w->host || !w->host->identity ||
        memcmp(conn->peer_pk.bytes, w->host->identity->pk.bytes,
               NODUS_PK_BYTES) != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_AUTHENTICATED,
                   "dnac_node_duties is served to this node's own "
                   "identity only");
        return;
    }
    if (hf4_tip(w, &T) != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "no version-3 chain on this node");
        return;
    }

    duty_acc_t *acc = calloc(1, sizeof(*acc));
    uint8_t chain_id[DNA_CHAIN_ID_LEN] = {0};
    uint8_t bh[64] = {0};
    duty_sync_t sync;
    const char *fault = NULL;
    char why[NODUS_DNAC_DUTIES_WHY_MAX + 1] = {0};
    uint8_t buf[4096];

    duty_sync_read(w, &sync);
    if (!acc) {
        fault = "out of memory";
    } else if (T >= (UINT64_MAX >> 3)) {
        fault = "committed tip out of range";
    } else if (nodus_witness_v2_chain_id(w, chain_id) != 0) {
        memset(chain_id, 0, sizeof(chain_id));
        fault = "chain id unreadable";
    } else if (duty_block_hash(w, T, bh) != 0) {
        memset(bh, 0, sizeof(bh));
        fault = "block id at the tip unreadable";
    } else {
        fault = duty_compute(w, w->host->identity->pk.bytes, T, acc);
    }
    /* the second tip read: a block committed in between (it cannot, on the
     * one thread, but the check is the contract) makes the answer UNKNOWN */
    if (!fault && (hf4_tip(w, &T_end) != 0 || T_end != T))
        fault = "the committed tip moved while reading";

    const bool fresh = !sync.wait_sync && sync.cs_started &&
                       sync.n_peers >= 1 && T + 1u >= sync.max_peer_height;
    size_t n_bl = 0;
    if (!fault)
        for (unsigned c = 1; c <= NODUS_DNAC_DUTY_MAX; c++)
            if (acc->has[c]) n_bl++;
    const unsigned state = fault ? NODUS_DNAC_DUTIES_UNKNOWN
                         : n_bl ? NODUS_DNAC_DUTIES_BLOCKED
                                : NODUS_DNAC_DUTIES_CLEAR;
    if (fault) {
        snprintf(why, sizeof(why), "%s", fault);
        QGP_LOG_WARN(LOG_TAG, "dnac_node_duties: %s", fault);
    }

    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    enc_dnac_response(&enc, txn_id, "dnac_node_duties", fault ? 12u : 11u);
    cbor_encode_cstr(&enc, "ch");    cbor_encode_uint(&enc, T);
    cbor_encode_cstr(&enc, "cid");   cbor_encode_bstr(&enc, chain_id,
                                                      sizeof(chain_id));
    cbor_encode_cstr(&enc, "bh");    cbor_encode_bstr(&enc, bh, sizeof(bh));
    cbor_encode_cstr(&enc, "fresh"); cbor_encode_bool(&enc, fresh);
    cbor_encode_cstr(&enc, "ws");    cbor_encode_bool(&enc, sync.wait_sync);
    cbor_encode_cstr(&enc, "cs");    cbor_encode_bool(&enc, sync.cs_started);
    cbor_encode_cstr(&enc, "np");    cbor_encode_uint(&enc, sync.n_peers);
    cbor_encode_cstr(&enc, "mph");
    cbor_encode_uint(&enc, sync.max_peer_height);
    cbor_encode_cstr(&enc, "state"); cbor_encode_uint(&enc, state);
    cbor_encode_cstr(&enc, "bl");
    cbor_encode_array(&enc, n_bl);
    if (!fault) {
        for (unsigned c = 1; c <= NODUS_DNAC_DUTY_MAX; c++) {
            if (!acc->has[c]) continue;
            cbor_encode_map(&enc, 2);
            cbor_encode_cstr(&enc, "c");  cbor_encode_uint(&enc, c);
            cbor_encode_cstr(&enc, "eh"); cbor_encode_uint(&enc, acc->end[c]);
        }
    }
    cbor_encode_cstr(&enc, "own");
    cbor_encode_array(&enc, fault ? 0u : acc->n_owners);
    if (!fault)
        for (size_t i = 0; i < acc->n_owners; i++)
            cbor_encode_cstr(&enc, acc->owners[i]);
    if (fault) {
        cbor_encode_cstr(&enc, "why");
        cbor_encode_cstr(&enc, why);
    }
    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) nodus_tcp_send(conn, buf, rlen);
    else send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    free(acc);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_token_info — Query single token by token_id
 *
 * Request:  "a": {"tid": bstr(64)}
 * Response: "r": {"tid":bstr, "name":str, "sym":str, "dec":N, "supply":N, "creator":str}
 * ════════════════════════════════════════════════════════════════════ */

static void handle_dnac_token_info(nodus_witness_t *w,
                                     struct nodus_tcp_conn *conn,
                                     const uint8_t *payload, size_t len,
                                     uint32_t txn_id) {
    cbor_decoder_t dec;
    size_t args_count;
    if (decode_args(payload, len, &dec, &args_count) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                    "missing args map");
        return;
    }

    uint8_t token_id[64] = {0};
    bool has_tid = false;

    for (size_t i = 0; i < args_count; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key_match(&key, "tid")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_BSTR && val.bstr.len == 64) {
                memcpy(token_id, val.bstr.ptr, 64);
                has_tid = true;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }

    if (!has_tid) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                    "missing tid field");
        return;
    }

    char name[64] = {0}, symbol[16] = {0}, creator[129] = {0};
    uint8_t decimals = 0;
    uint64_t supply = 0;

    int rc = nodus_witness_token_get(w, token_id, name, symbol,
                                       &decimals, &supply, creator);
    if (rc != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                    "token not found");
        return;
    }

    uint8_t buf[512];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    enc_dnac_response(&enc, txn_id, "dnac_token_info", 6);

    cbor_encode_cstr(&enc, "tid");
    cbor_encode_bstr(&enc, token_id, 64);
    cbor_encode_cstr(&enc, "name");
    cbor_encode_cstr(&enc, name);
    cbor_encode_cstr(&enc, "sym");
    cbor_encode_cstr(&enc, symbol);
    cbor_encode_cstr(&enc, "dec");
    cbor_encode_uint(&enc, decimals);
    cbor_encode_cstr(&enc, "supply");
    cbor_encode_uint(&enc, supply);
    cbor_encode_cstr(&enc, "creator");
    cbor_encode_cstr(&enc, creator);

    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) {
        nodus_read_reply_send(conn, buf, rlen);
    } else {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    }
}

/* v0.16: dnac_pending_rewards_query RPC + nodus_witness_compute_pending_rewards
 * removed — push-settlement distributes rewards as UTXOs at each epoch
 * boundary so the client has no pending-balance to query. Rate-limit
 * state (g_pr_rate_table, pr_rate_check) retired with this handler. */

/* ════════════════════════════════════════════════════════════════════
 * dnac_committee_query — Phase 14 / Task 62.
 *
 * Returns the committee that governs the NEXT block (height+1), which
 * matches what the BFT layer actually uses for PROPOSE/PREVOTE/PRECOMMIT.
 * Each entry reports pubkey + stake + commission; status is resolved from
 * the validator table (so CLI/UI can surface RETIRING vs ACTIVE). The
 * endpoint field is best-effort: when the committee pubkey matches a
 * witness in the server's roster we populate the address, otherwise
 * leave it empty so the client falls back to the DHT/roster path.
 *
 * Request:  "a": {}                — the committee of the NEXT block,
 *                                     tip + 1 (unchanged)
 *           "a": {"h": u64}        — BUGS.md Z-13: the committee of
 *                                     block h, h = tip or tip + 1 only.
 *                                     h = tip is the set every 0x71
 *                                     responder and the node-side
 *                                     approval collection resolve
 *                                     (nodus_witness_chain_config.c
 *                                     cc_appr_resolve; decision
 *                                     2026-09-26-cc-approval-via-own-
 *                                     node.md (3) "the node resolves the
 *                                     committee at its tip"), which the
 *                                     chain-config proposer must hash.
 *                                     Any other h, a repeated "h", a
 *                                     non-uint "h" or an unreadable tip
 *                                     is refused (PROTOCOL_ERROR /
 *                                     INTERNAL_ERROR) — never the wrong
 *                                     set. An older node ignores "h" and
 *                                     answers tip + 1: the reply's
 *                                     block_height says which set it is.
 * Response: "r": {"block_height": u64  (the block whose committee this
 *                                       is: tip + 1, or the requested h),
 *                 "epoch_start":  u64,
 *                 "committee": [
 *                   {"pk": bstr(2592), "stake": u64,
 *                    "comm": u16, "status": u8, "addr": tstr,
 *                    "power": u64},
 *                   ... one entry per seat of the epoch's active set
 *                 ]}
 * "power" (added with the HF-6 red-team round 1 close-out) is the seat's
 * voting power as the engine counts it (nodus_committee_member_t.power;
 * capped under ruleset 2). An older node sends the five other keys only;
 * the client decoder reports that as has_power = 0.
 *
 * S3: the array is COUNT-DRIVEN on the wire, so a governance-widened
 * committee needs no wire change here — the encoder emits `count`
 * entries and the client decoder stops at its own struct capacity
 * (nodus_client.c nodus_client_dnac_committee). The client-side result
 * struct nodus_dnac_committee_result_t holds NODUS_T3_MAX_WITNESSES
 * entries (~370 KB — heap-only; its consumers in libdna, the CLI and
 * nodus-cli were all heapified in the same change), so every seat of a
 * governance-widened set is visible end-to-end.
 * ════════════════════════════════════════════════════════════════════ */

/* Red-team round 1 (Z-30a): each seat's status at key generation >= 4.
 * nodus_validator_get keys its read by the pre-HF-6 tagged hash of the
 * pubkey, which no generation-4 row carries (the edge re-keyed every row
 * to its validator_id), so the legacy read missed and every seat showed
 * ACTIVE. Here the seat's validator_id comes from the epoch's snapshot —
 * the set nodus_committee_get_for_block served `m` from, in the same
 * order (it never carries the ids itself: committee.h, "NOT CACHED") —
 * and the status from that row (nodus_validator_v2_get, the PRIMARY KEY
 * read):
 *   ruleset 2  the entry's validator_id (a re-STAKE after graduation
 *              opens a NEW id, design rev 6 §4 — the migrated bridge
 *              would name the old row);
 *   ruleset 1  dna_validator_id_migrated(chain32, entry pubkey), the
 *              bridge v2ep_member_in_snapshot uses for a pre-edge set.
 * No snapshot, a snapshot that is not the served set, another ruleset, a
 * seat whose row is absent (no path deletes a validators row) or a read
 * fault is -1: the caller sends an error reply — a status that cannot be
 * read is never shown as ACTIVE. Node-local display read. */
static int cq_v2_statuses(nodus_witness_t *w, uint64_t epoch_start,
                          const nodus_committee_member_t *m, int count,
                          uint8_t *status_out) {
    dna_vset_snapshot_t *snap = NULL;
    nodus_v2_validator_row_t *row = NULL;
    uint8_t chain32[DNA_VALBIND_CHAIN_LEN];
    int ret = -1;

    if (nodus_witness_vset_get(w, epoch_start, &snap, NULL) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "committee_query: the snapshot of epoch %llu "
                      "is absent or unreadable",
                      (unsigned long long)epoch_start);
        return -1;
    }
    if ((int)snap->active_count != count) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "committee_query: the snapshot is not "
                      "the served set");
        goto done;
    }
    if (snap->selection_ruleset == DNA_VSET_RULESET_TOPN_V1) {
        if (nodus_witness_v2_chain_id(w, chain32) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "committee_query: the chain id of "
                          "the ruleset-1 bridge is unreadable");
            goto done;
        }
    } else if (snap->selection_ruleset != DNA_VSET_RULESET_TOPN_V2) {
        QGP_LOG_ERROR(LOG_TAG, "committee_query: ruleset %u",
                      (unsigned)snap->selection_ruleset);
        goto done;
    }
    row = malloc(sizeof(*row));                     /* ~5.4 KB */
    if (!row) goto done;
    for (int i = 0; i < count; i++) {
        if (memcmp(snap->entries[i].pubkey, m[i].pubkey,
                   DNAC_PUBKEY_SIZE) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "committee_query: the snapshot is "
                          "not the served set");
            goto done;
        }
        uint8_t vid[NODUS_V2_VALIDATOR_ID_LEN];
        if (snap->selection_ruleset == DNA_VSET_RULESET_TOPN_V2) {
            memcpy(vid, snap->entries[i].validator_id, sizeof(vid));
        } else if (dna_validator_id_migrated(vid, chain32,
                                             snap->entries[i].pubkey) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "committee_query: a v1 entry's "
                          "migrated validator_id did not derive");
            goto done;
        }
        if (nodus_validator_v2_get(w, vid, row) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "committee_query: a seat's validator "
                          "row is absent or unreadable");
            goto done;
        }
        status_out[i] = row->rec.status;
    }
    ret = 0;
done:
    free(row);
    dna_vset_free(&snap);
    return ret;
}

/* The optional "h" of a dnac_committee_query request (Z-13). 0 = absent
 * (*have_h false) or present and well formed (*have_h true, *h_out);
 * -1 = refused, the error already sent. No "a", or an "a" that is not a
 * map, is the old request: no "h" (this handler read no argument before).
 * An "a" map whose contents are truncated or malformed is refused, as
 * every other argument-reading query here refuses it (Sol verifier,
 * 2026-11-24). */
static int committee_query_h_arg(struct nodus_tcp_conn *conn,
                                 uint32_t txn_id,
                                 const uint8_t *payload, size_t len,
                                 bool *have_h, uint64_t *h_out) {
    cbor_decoder_t dec;
    size_t args_count = 0;

    *have_h = false;
    *h_out = 0;
    if (!payload || decode_args(payload, len, &dec, &args_count) != 0)
        return 0;
    for (size_t k = 0; k < args_count; k++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type == CBOR_ITEM_END || key.type == CBOR_ITEM_ERROR) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "truncated args map");
            return -1;
        }
        if (!key_match(&key, "h")) {
            cbor_decode_skip(&dec);
            continue;
        }
        cbor_item_t val = cbor_decode_next(&dec);
        if (*have_h || val.type != CBOR_ITEM_UINT) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "h must be one uint");
            return -1;
        }
        *have_h = true;
        *h_out = val.uint_val;
    }
    if (dec.error) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "malformed args map");
        return -1;
    }
    return 0;
}

static void handle_dnac_committee_query(nodus_witness_t *w,
                                          struct nodus_tcp_conn *conn,
                                          const uint8_t *payload, size_t len,
                                          uint32_t txn_id) {
    bool     have_h = false;
    uint64_t req_h = 0;
    if (committee_query_h_arg(conn, txn_id, payload, len, &have_h,
                              &req_h) != 0)
        return;

    uint64_t height, target_h;
    if (!have_h) {
        height   = nodus_witness_block_height(w);
        target_h = height + 1;            /* committee that signs next block */
    } else {
        /* an explicit height is answered only from a READ tip (the
         * fail-open 0 would accept h = 0 / 1 as "tip" of a node that
         * cannot read its chain) and only for tip or tip + 1 — the two
         * sets a client of this node can act on; an older epoch's set is
         * not served here (no new lookup cost on a public query) */
        if (nodus_witness_block_height_checked(w, &height) != 0) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "chain height unreadable");
            return;
        }
        if (req_h != height && req_h != height + 1) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "h must be the tip or the tip + 1");
            return;
        }
        target_h = req_h;
    }
    uint64_t epoch_start = (target_h / (uint64_t)DNAC_EPOCH_LENGTH) *
                             (uint64_t)DNAC_EPOCH_LENGTH;

    /* S3: heap — a DNAC_MAX_ACTIVE_VALIDATORS committee is ~334 KB. */
    nodus_committee_member_t *committee = NULL;
    int count = 0;
    int rc = nodus_committee_get_for_block_alloc(w, target_h, &committee,
                                                   &count);
    if (rc != 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "committee lookup failed");
        return;
    }

    /* Z-30a: at key generation >= 4 every seat's status is read by its
     * validator_id before a byte is encoded (cq_v2_statuses); a read that
     * fails is an error reply. Below it the legacy per-pubkey read is done
     * here too, before encoding: a row that is absent keeps the ACTIVE
     * default, a read that FAILS is an error reply, never "ACTIVE"
     * (BUGS.md Z-17 follow-up, Sol verifier 2026-12-03 C7). */
    int gen4 = 0;
    if (hf6_registry_roles(w, &gen4) != 0) {
        free(committee);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "the registry does not resolve one compiled generation");
        return;
    }
    uint8_t *v2_status = NULL;
    if (gen4 && count > 0) {
        v2_status = calloc((size_t)count, sizeof(*v2_status));
        if (!v2_status ||
            cq_v2_statuses(w, epoch_start, committee, count,
                           v2_status) != 0) {
            free(v2_status);
            free(committee);
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "committee status read failed");
            return;
        }
    } else if (count > 0) {
        v2_status = calloc((size_t)count, sizeof(*v2_status));
        if (!v2_status) {
            free(committee);
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "committee status read failed");
            return;
        }
        for (int i = 0; i < count; i++) {
            dnac_validator_record_t v_rec;
            const int vrc = nodus_validator_get(w, committee[i].pubkey, &v_rec);
            if (vrc == 0) {
                v2_status[i] = v_rec.status;
            } else if (vrc == 1) {
                v2_status[i] = (uint8_t)DNAC_VALIDATOR_ACTIVE;
            } else {
                free(v2_status);
                free(committee);
                send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                            "committee status read failed");
                return;
            }
        }
    }

    /* Response: 3 top-level keys; each committee entry packs ~2700 bytes
     * (2592 pubkey + address 256 + overhead).
     *
     * S3: budgeted from DNAC_MAX_ACTIVE_VALIDATORS, the largest set this
     * release can elect, so a governance-widened committee cannot overrun
     * the encoder. The encoder is bounds-checked anyway
     * (cbor_encoder_len returns 0 on overflow and the caller reports the
     * error), but sizing to the real ceiling means the answer is a
     * response rather than an error. ~410 KB, malloc'd and freed on every
     * path — never the stack. */
    size_t buf_size = 512 + (size_t)DNAC_MAX_ACTIVE_VALIDATORS * 3200;
    uint8_t *buf = malloc(buf_size);
    if (!buf) {
        free(v2_status);
        free(committee);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "alloc failed");
        return;
    }

    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, buf_size);
    enc_dnac_response(&enc, txn_id, "dnac_committee_query", 3);

    cbor_encode_cstr(&enc, "block_height");
    cbor_encode_uint(&enc, target_h);

    cbor_encode_cstr(&enc, "epoch_start");
    cbor_encode_uint(&enc, epoch_start);

    cbor_encode_cstr(&enc, "committee");
    cbor_encode_array(&enc, (size_t)count);

    for (int i = 0; i < count; i++) {
        /* Every seat's status was read before encoding (above). */
        const uint8_t status = v2_status[i];

        /* Endpoint lookup (P2P-PORT F5): the roster's own rule
         * (witness_reply_addr) — this node's configured witness address
         * for itself, else the address the member's signed ADDR record
         * names (R-P2P-4), else an empty addr, as a roster miss was. */
        char addr[CMT_P2P_NETADDR_STR_MAX];
        witness_reply_addr(w, committee[i].pubkey, addr, sizeof(addr));

        cbor_encode_map(&enc, 6);
        cbor_encode_cstr(&enc, "pk");
        cbor_encode_bstr(&enc, committee[i].pubkey, DNAC_PUBKEY_SIZE);
        cbor_encode_cstr(&enc, "stake");
        cbor_encode_uint(&enc, committee[i].total_stake);
        cbor_encode_cstr(&enc, "comm");
        cbor_encode_uint(&enc, committee[i].commission_bps);
        cbor_encode_cstr(&enc, "status");
        cbor_encode_uint(&enc, status);
        cbor_encode_cstr(&enc, "addr");
        cbor_encode_cstr(&enc, addr);
        /* HF-6 red-team round 1 close-out: the seat's VOTING power as the
         * engine counts it — member.power from the same
         * nodus_committee_get_for_block lookup (nodus_witness_vset_powers
         * over the served snapshot: ruleset 1 total / DNAC_DECIMAL_UNIT,
         * ruleset 2 the counted, capped power; the recompute arm total /
         * DNAC_DECIMAL_UNIT), the value the CLI's approval selection
         * reads. */
        cbor_encode_cstr(&enc, "power");
        cbor_encode_uint(&enc, committee[i].power);
    }

    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) {
        nodus_tcp_send(conn, buf, rlen);
    } else {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    }

    free(buf);
    free(v2_status);
    free(committee);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_validator_list_query — Phase 14 / Task 63.
 *
 * Paged, status-filtered view of the validators table for CLI/UI.
 *
 * Request:  "a": {"status": i8 (-1 = all, 0..3 = specific),
 *                  "limit":  u16 (1..DNAC_VALIDATOR_LIST_MAX_RESULTS),
 *                  "offset": u16}
 * Response: "r": {"count": u16, "total": u16,
 *                 "validators": [
 *                   {"pk":bstr(2592), "self":u64, "total":u64,
 *                    "ext":u64, "comm":u16, "status":u8,
 *                    "since":u64, "dlg":u32}, ... ]}
 *
 * Ordering: (self_stake + external_delegated) DESC, pubkey ASC. Same
 * ordering as top_n so rankings remain stable regardless of filter.
 *
 * `total` reports the total matching-filter row count (pre-pagination)
 * so clients can drive "next page" UIs.
 *
 * `dlg` (added after nodus 0.23.12) is how many of the validator's
 * NODUS_MAX_DELEGATORS_PER_VALIDATOR slots are filled: the number of
 * `delegations` rows whose validator_hash is this validator, read by
 * nodus_delegation_count_by_validator — the same
 * `SELECT COUNT(*) FROM delegations WHERE validator_hash = ?` the chain
 * decides the cap from (nodus_witness_rt_native.c rtn_sys_delegcnt_fetch,
 * gated in rtn_delegate_exec). Every count is read BEFORE encoding starts;
 * a count that cannot be read fails the whole reply (a DB failure is
 * never a value — never a 0). The counts are separate statements after
 * the page read, the same discipline nodus_validator_list_paged already
 * uses for its own COUNT and page (no wrapping transaction). This is a
 * node-local read for display; nothing in consensus reads this reply.
 * Older clients skip the unknown entry key
 * (nodus_client.c entry loop `else cbor_decode_skip`).
 *
 * HF-6 sub-slice 3e (design docs/plans/2026-10-03-hf5-validator-owner-
 * stake-design.md rev 6 §9 "validator_id, owner_fp, consensus key (bir
 * sürüm boyunca pk da)" — minimal arm; the full client work is slice 7):
 * under the HF-6 generation (hf6_registry_roles) every entry carries two
 * more keys, "vid" bstr(64) = validator_id and "owner" bstr(64) = owner_fp
 * (the validator's address), read from the row's v2 row (vl_v2_ids);
 * "pk" stays (it is the consensus key — validators.pubkey —
 * kept one version), and "dlg" counts the rows keyed by validator_id
 * (nodus_delegation_v2_count_by_validator — the legacy count hashes the
 * pubkey, which no generation-4 row is keyed by). A row without its roles
 * row is an error reply (vl_v2_ids). Older clients skip both new keys.
 *
 * Red-team round 1 (Z-29): the generation-4 arm is keyed by each listed
 * row's OWN key (validators.pubkey_hash, returned by
 * nodus_validator_list_paged_keys), never by its consensus pubkey. It was
 * written when a graduated UNSTAKED row and a later re-STAKE of the same
 * key could carry one pubkey (validators.pubkey is not UNIQUE) and a
 * pubkey-keyed read answered "two rows". Since the khan made a used key
 * permanently unusable (decision 2026-10-13-kurultay-18-summary.md items
 * 1 and 4) no two generation-4 rows share a pubkey; the read by the row's
 * own key is kept — it is the primary-key read.
 * ════════════════════════════════════════════════════════════════════ */

/* HF-6 3e: the validator_id and owner_fp of the generation-4 validators
 * row whose key (validators.pubkey_hash = v2_validator_roles.validator_id)
 * is `key` — nodus_validator_v2_get, the PRIMARY KEY read. The row must
 * still hold consensus pubkey `pk` (the list and this read are separate
 * statements); no row, a malformed row, a row without its roles row or a
 * different pubkey is -1 (the caller's error reply). Node-local display
 * read. */
static int vl_v2_ids(nodus_witness_t *w, const uint8_t key[64],
                     const uint8_t *pk,
                     uint8_t vid_out[64], uint8_t owner_out[64]) {
    nodus_v2_validator_row_t *row = malloc(sizeof(*row));   /* ~5.4 KB */
    if (!row) return -1;
    int out = -1;
    if (nodus_validator_v2_get(w, key, row) == 0 &&
        memcmp(row->rec.pubkey, pk, DNAC_PUBKEY_SIZE) == 0) {
        memcpy(vid_out, row->validator_id, 64);
        memcpy(owner_out, row->owner_fp, 64);
        out = 0;
    }
    free(row);
    return out;
}

static void handle_dnac_validator_list_query(nodus_witness_t *w,
                                                struct nodus_tcp_conn *conn,
                                                const uint8_t *payload, size_t len,
                                                uint32_t txn_id) {
    cbor_decoder_t dec;
    size_t args_count = 0;

    int filter_status = -1;
    int limit         = DNAC_VALIDATOR_LIST_MAX_RESULTS;
    int offset        = 0;

    /* Args map is optional — treat missing "a" as "defaults". */
    if (decode_args(payload, len, &dec, &args_count) == 0) {
        for (size_t i = 0; i < args_count; i++) {
            cbor_item_t key = cbor_decode_next(&dec);
            if (key_match(&key, "status")) {
                cbor_item_t val = cbor_decode_next(&dec);
                /* Encoded as UINT (0..3 for specific filter) or absent /
                 * non-UINT meaning "all statuses". This decoder does not
                 * surface CBOR NINT separately — clients that want "all"
                 * should either omit the key entirely or pass a NULL /
                 * boolean tombstone; a non-UINT value is treated as
                 * "all". */
                if (val.type == CBOR_ITEM_UINT) filter_status = (int)val.uint_val;
                else                            filter_status = -1;
            } else if (key_match(&key, "limit")) {
                cbor_item_t val = cbor_decode_next(&dec);
                if (val.type == CBOR_ITEM_UINT) {
                    limit = (int)val.uint_val;
                }
            } else if (key_match(&key, "offset")) {
                cbor_item_t val = cbor_decode_next(&dec);
                if (val.type == CBOR_ITEM_UINT) {
                    offset = (int)val.uint_val;
                }
            } else {
                cbor_decode_skip(&dec);
            }
        }
    }

    /* Cap + sanitize. */
    if (limit <= 0 || limit > DNAC_VALIDATOR_LIST_MAX_RESULTS) {
        limit = DNAC_VALIDATOR_LIST_MAX_RESULTS;
    }
    if (offset < 0) offset = 0;

    dnac_validator_record_t *vals =
        calloc((size_t)limit, sizeof(*vals));
    if (!vals) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "alloc failed");
        return;
    }

    /* each listed row's key (validators.pubkey_hash): the generation-4
     * arm below reads the row's ids by it (Z-29) */
    uint8_t (*keys)[64] = calloc((size_t)limit, sizeof(*keys));
    if (!keys) {
        free(vals);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "alloc failed");
        return;
    }

    int count = 0, total = 0;
    if (nodus_validator_list_paged_keys(w, filter_status, offset, limit,
                                         vals, keys, &count, &total) != 0) {
        free(keys);
        free(vals);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "validator list query failed");
        return;
    }

    /* HF-6 3e: the generation-4 arm (block comment) */
    int gen4 = 0;
    if (hf6_registry_roles(w, &gen4) != 0) {
        free(keys);
        free(vals);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "the registry does not resolve one compiled generation");
        return;
    }

    /* Delegator counts (and, under generation 4, each row's validator_id
     * and owner_fp), all read before a byte is encoded (see the block
     * comment: a failed read is an error reply, never a 0). */
    int *dlg = NULL;
    uint8_t (*ids)[2][64] = NULL;        /* [i][0] validator_id, [1] owner */
    if (count > 0) {
        dlg = calloc((size_t)count, sizeof(*dlg));
        if (gen4) ids = calloc((size_t)count, sizeof(*ids));
        if (!dlg || (gen4 && !ids)) {
            free(ids);
            free(dlg);
            free(keys);
            free(vals);
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "alloc failed");
            return;
        }
    }
    for (int i = 0; i < count; i++) {
        int rc;
        if (gen4) {
            rc = vl_v2_ids(w, keys[i], vals[i].pubkey, ids[i][0], ids[i][1]);
            if (rc == 0)
                rc = nodus_delegation_v2_count_by_validator(w, ids[i][0],
                                                            &dlg[i]);
        } else {
            rc = nodus_delegation_count_by_validator(w, vals[i].pubkey,
                                                     &dlg[i]);
        }
        if (rc != 0 || dlg[i] < 0) {
            QGP_LOG_ERROR(LOG_TAG,
                          "validator_list: delegator count read failed");
            free(ids);
            free(dlg);
            free(keys);
            free(vals);
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "delegator count query failed");
            return;
        }
    }
    free(keys);   /* every key-keyed read is done */
    keys = NULL;

    /* Each entry ships pubkey (2592B) + 8 small ints. Budget 2800B;
     * + "vid"/"owner" (2 × (5 + 2 + 64) B) under generation 4. */
    size_t buf_size = 256 + (size_t)count * (gen4 ? 2960u : 2800u);
    uint8_t *buf = malloc(buf_size);
    if (!buf) {
        free(ids);
        free(dlg);
        free(vals);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "alloc failed");
        return;
    }

    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, buf_size);
    enc_dnac_response(&enc, txn_id, "dnac_validator_list_query", 3);

    cbor_encode_cstr(&enc, "count");
    cbor_encode_uint(&enc, (uint64_t)count);
    cbor_encode_cstr(&enc, "total");
    cbor_encode_uint(&enc, (uint64_t)total);

    cbor_encode_cstr(&enc, "validators");
    cbor_encode_array(&enc, (size_t)count);
    for (int i = 0; i < count; i++) {
        cbor_encode_map(&enc, gen4 ? 10 : 8);
        if (gen4) {
            cbor_encode_cstr(&enc, "vid");
            cbor_encode_bstr(&enc, ids[i][0], 64);
            cbor_encode_cstr(&enc, "owner");
            cbor_encode_bstr(&enc, ids[i][1], 64);
        }
        cbor_encode_cstr(&enc, "pk");
        cbor_encode_bstr(&enc, vals[i].pubkey, DNAC_PUBKEY_SIZE);
        cbor_encode_cstr(&enc, "self");
        cbor_encode_uint(&enc, vals[i].self_stake);
        cbor_encode_cstr(&enc, "total");
        cbor_encode_uint(&enc, vals[i].total_delegated);
        cbor_encode_cstr(&enc, "ext");
        cbor_encode_uint(&enc, vals[i].external_delegated);
        cbor_encode_cstr(&enc, "comm");
        cbor_encode_uint(&enc, vals[i].commission_bps);
        cbor_encode_cstr(&enc, "status");
        cbor_encode_uint(&enc, vals[i].status);
        cbor_encode_cstr(&enc, "since");
        cbor_encode_uint(&enc, vals[i].active_since_block);
        cbor_encode_cstr(&enc, "dlg");
        cbor_encode_uint(&enc, (uint64_t)dlg[i]);
    }

    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) {
        nodus_read_reply_send(conn, buf, rlen);
    } else {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    }

    free(buf);
    free(ids);
    free(dlg);
    free(vals);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_v3_block — one committed version-3 block, paged (scan-v3)
 *
 * Decision docs/plans/decisions/2026-09-28-scan-v3-query.md; design
 * docs/plans/2026-09-28-scan-v3-design.md item 1. The wire (request
 * args, every response key, the budget and page bounds) is specified
 * ONCE, in include/nodus/nodus.h beside the client call
 * (nodus_client_dnac_v3_block); this comment names only where each
 * answered value COMES FROM:
 *
 *   h / tip          the request / nodus_witness_v2_tip_height
 *                    (MAX(v2_blocks.global_height))
 *   bid / pb / gr    v2_blocks.block_id / prev_block_id / global_root
 *                    (bid is cross-checked against the block store's
 *                    BlockMeta.block_id.hash — the cometbft header hash)
 *   ac               v2_blocks.tx_count (applied ENVELOPES — apply.c
 *                    phase 13 counts the applied wire ids only)
 *   tm / pa          BlockMeta.header.time / .proposer_address
 *                    (nodus_cmt_bs_load_block_meta)
 *   n                the block's Data.Txs count (nodus_cmt_bs_load_block)
 *   item "k"         nodus_witness_v2_classify_entry (200 → 1, 201 → 2,
 *                    an empty item → 0)
 *   item "c"         the STORED FinalizeBlock response,
 *                    tx_results[index].code
 *                    (nodus_cmt_ss_load_finalize_block_response); absent
 *                    → the request fails
 *   item "w"/"in"    applied envelope: v2_tx_index.tx_id and
 *                    v2_intent_index.intent_id at (h, global_index), with
 *                    global_index = the count of APPLIED envelopes before
 *                    it (apply.c cmt_item_index's `gidx`); a claim that
 *                    decodes: SHA3-512 of its bytes — the claim_hash
 *                    v2_claim_bytes stores (checked for an applied claim)
 *   item "f"/"op"    dna_env_decode (pure) — fee_amount and the legs'
 *                    (domain, runtime_op)
 *   effects          applied items only: an envelope's legs through
 *                    nodus_rt_native_describe_leg (the apply engine's own
 *                    decoders, nodus_witness_rt_native.c); a claim's coin
 *                    from its v2_claims_spent row (output_id, amount),
 *                    the id re-derived by dna_claim_utxo_id and the owner
 *                    = the claim's dest_binding (nodus_rt_core_claim_apply)
 *   Nodus EVM ri / ro     the CORE EVMFUND leg's describer (reserve_in /
 *                    reserve_out, from the sibling EVM call head)
 *   Nodus EVM ev          applied EVM items: evm_receipts (intent_id) at this
 *                    height, its SHA3-512 equal to the row's digest AND
 *                    the stored response's tx_results[i].data; decoded by
 *                    dna_evm_rcpt_decode; to / v / dst from
 *                    dna_evm_call_decode; fr = the EVM leg's committed
 *                    signer fp [0..32] (nodus_rt_native_committed_signer_fp)
 *
 * PURE READ (G1): no write, no transaction, no clock — the answer is a
 * function of the committed stores at `h`. The one thing kept between
 * requests (Z-35) is the last block's DECODED BYTES (w->v3b_cache, keyed
 * by store, h and the v2_blocks block id). Every request still reads the
 * tip, the ledger row, the block store's held range, the BlockMeta (with
 * the executor-limit and block-id checks) and the stored FinalizeBlock
 * response; the entry stands in for LoadBlock only while that meta sizes
 * the same block and the block's BH: row (deleted with its parts) exists
 * (v3b_cache_usable). Residual: while the entry stands its parts are not
 * re-read, so parts altered, corrupted, deleted outside the structured
 * prune / DeleteLatestBlock path, or failing a transient read after the
 * load still answer from the entry, and allocation failures can differ.
 * FAIL-CLOSED: any
 * store/decode fault, a stored row that contradicts another, or an
 * applied item this build cannot describe answers an ERROR, never a
 * partial or zeroed page (nodus/CLAUDE.md "A DB failure is never a
 * value"). BOUNDED (G2): one block per request; the page's item bytes
 * stay within the clamped budget (a page always carries at least one
 * item, which alone is at most NODUS_V3_BLOCK_ITEM_MAX_BYTES), at most
 * NODUS_DNAC_V3_BLOCK_PAGE_MAX_ITEMS items; the decode storage is sized
 * from the block's own BlockMeta (block_size / num_txs), refused above
 * this node's executor limits.
 * ════════════════════════════════════════════════════════════════════ */

/* The largest one encoded item can be: 15 consumed ids (15 × 67 B),
 * 17 created coins (17 × ~300 B), the record map (~560 B) and the fixed
 * keys (~250 B) come to ~6.9 KB; a Nodus EVM item adds "ri"/"ro" (~20 B) and
 * "ev" (~420 B + NODUS_DNAC_V3_EVM_MAX_TICKETS × 67 B ≈ 2.6 KB) and
 * carries no record map, so ~9.5 KB at most; 16 KiB leaves headroom and
 * an item that does not fit is a node-local invariant broken → INTERNAL. */
#define NODUS_V3_BLOCK_ITEM_MAX_BYTES  16384u
/* The header keys, the "r" framing and the T2 envelope (~420 B). */
#define NODUS_V3_BLOCK_HDR_MAX_BYTES   1024u

_Static_assert((size_t)NODUS_DNAC_V3_BLOCK_BUDGET_MAX +
                   NODUS_V3_BLOCK_ITEM_MAX_BYTES +
                   NODUS_V3_BLOCK_HDR_MAX_BYTES <
               (size_t)NODUS_MAX_FRAME_TCP,
               "a dnac_v3_block page must fit the tier-2 frame");
_Static_assert(NODUS_RT_DESC_MAX_IN == NODUS_DNAC_V3_ITEM_MAX_IN &&
               NODUS_RT_DESC_MAX_OUT == NODUS_DNAC_V3_ITEM_MAX_OUT,
               "the wire's per-item bounds are the describer's");
_Static_assert((int)NODUS_RT_DESC_REC_STAKE ==
                   NODUS_DNAC_V3_REC_STAKE &&
               (int)NODUS_RT_DESC_REC_DELEGATE ==
                   NODUS_DNAC_V3_REC_DELEGATE &&
               (int)NODUS_RT_DESC_REC_UNSTAKE ==
                   NODUS_DNAC_V3_REC_UNSTAKE &&
               (int)NODUS_RT_DESC_REC_UNDELEGATE ==
                   NODUS_DNAC_V3_REC_UNDELEGATE &&
               (int)NODUS_RT_DESC_REC_VALIDATOR_UPDATE ==
                   NODUS_DNAC_V3_REC_VALIDATOR_UPDATE &&
               (int)NODUS_RT_DESC_REC_CHAIN_CONFIG ==
                   NODUS_DNAC_V3_REC_CHAIN_CONFIG,
               "the wire's record kinds are the describer's");

/** One decoded block (LoadBlock's output) with every buffer it points
 *  into, and the BlockMeta it was sized from. Built by v3b_load_block,
 *  then owned by w->v3b_cache (Z-35); released by v3b_cache_entry_free.
 *  Read only once built. Keyed by the store it was read from, the height,
 *  the v2_blocks block id and the evidence limit it was decoded under. */
struct nodus_v3b_cache {
    const nodus_cmt_store_t       *store;
    uint64_t                       height;
    uint8_t                        bid[64];   /* v2_blocks.block_id */
    size_t                         max_evidence; /* the limit it was
                                                  * decoded under */
    nodus_cmt_block_meta_t        *meta;
    uint8_t                       *dec_buf;
    cmt_pb_arena_t                 dec_arena;
    nodus_cmt_block_decode_t       dec;
    cmt_block_t                   *blk;
};

static void v3b_cache_entry_free(struct nodus_v3b_cache *b)
{
    if (!b) return;
    free(b->meta);
    free(b->dec_buf);
    free(b->dec_arena.buf);
    free(b->dec.txs);
    free(b->dec.pb_evidence);
    free(b->dec.evidence);
    free(b->dec.pb_sigs);
    free(b->dec.sigs);
    free(b->blk);
    free(b);
}

void nodus_witness_v3_block_cache_free(nodus_witness_t *w)
{
    if (!w) return;
    v3b_cache_entry_free(w->v3b_cache);
    w->v3b_cache = NULL;
}

uint64_t nodus_witness_v3_block_cache_height(const nodus_witness_t *w)
{
    return (w && w->v3b_cache) ? w->v3b_cache->height : 0;
}

/** Everything one request allocates; released by v3b_free. */
typedef struct {
    nodus_witness_t               *w;
    nodus_cmt_store_t             *store;
    uint64_t                       height;
    /* the BlockMeta, read on EVERY request (owned here until a fresh
     * block load hands it to its cache entry) */
    nodus_cmt_block_meta_t        *meta;
    bool                           meta_owned;
    /* the decoded block — the entry `b`: this request's own load until it
     * is handed to w->v3b_cache, or the cache's entry (b_owned false,
     * never freed here) */
    struct nodus_v3b_cache        *b;
    bool                           b_owned;
    cmt_block_t                   *blk;
    /* the stored FinalizeBlock response, read on EVERY request */
    cmt_pb_response_finalize_block_t *resp;
    cmt_pb_rfb_storage_t           rst;
    cmt_pb_arena_t                 rst_arena;
    /* per-item scratch */
    dna_env_view_t                *view;
    dna_claim_t                   *claim;
    nodus_rt_leg_desc_t           *desc_core;
    nodus_rt_leg_desc_t           *desc_sys;
    nodus_rt_leg_desc_t           *desc_evm;    /* Nodus EVM: the EVM leg */
    /* prepared reads, finalized by v3b_free */
    sqlite3_stmt                  *st_ids;
    sqlite3_stmt                  *st_claim;
    sqlite3_stmt                  *st_cbytes;
    sqlite3_stmt                  *st_rcpt;     /* Nodus EVM: prepared on the
                                                 * first EVM item       */
    /* the outcome of a refusal */
    int                            err_code;
    char                           err_msg[128];
} v3b_ctx_t;

static void v3b_free(v3b_ctx_t *c)
{
    if (c->st_ids)    sqlite3_finalize(c->st_ids);
    if (c->st_claim)  sqlite3_finalize(c->st_claim);
    if (c->st_cbytes) sqlite3_finalize(c->st_cbytes);
    if (c->st_rcpt)   sqlite3_finalize(c->st_rcpt);
    if (c->b_owned) v3b_cache_entry_free(c->b);
    if (c->meta_owned) free(c->meta);
    free(c->resp);
    free(c->rst.events);
    free(c->rst.attributes);
    free(c->rst.tx_results);
    free(c->rst.validator_updates);
    free(c->rst_arena.buf);
    free(c->view);
    free(c->claim);
    free(c->desc_core);
    free(c->desc_sys);
    free(c->desc_evm);
    memset(c, 0, sizeof(*c));
}

/* Record the refusal (first one wins) and return -1. A node-side fault
 * is logged at WARN; a refusal the CLIENT caused (bad height, bad index,
 * not held) only at DEBUG, so a client cannot make the node log at will. */
static int v3b_fail(v3b_ctx_t *c, int code, const char *msg)
{
    if (c->err_code == 0) {
        c->err_code = code;
        snprintf(c->err_msg, sizeof(c->err_msg), "%s", msg);
        if (code == NODUS_ERR_INTERNAL_ERROR)
            QGP_LOG_WARN(LOG_TAG, "dnac_v3_block h=%llu: %s",
                         (unsigned long long)c->height, msg);
        else
            QGP_LOG_DEBUG(LOG_TAG, "dnac_v3_block h=%llu: %s",
                          (unsigned long long)c->height, msg);
    }
    return -1;
}

static void v3b_hex64(const uint8_t raw[64], char out[129])
{
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 64; i++) {
        out[2 * i]     = hexd[raw[i] >> 4];
        out[2 * i + 1] = hexd[raw[i] & 0x0F];
    }
    out[128] = '\0';
}

/* The op name an envelope's legs name — a mapping of the (domain,
 * runtime_op) constants of nodus_witness_runtime.h, no call byte read.
 * A SYSTEM or EVM leg names the envelope (its CORE sibling is the funding
 * leg); otherwise the CORE leg does. NULL = no name this build knows. */
static const char *v3b_op_name(const dna_env_view_t *v)
{
    const char *core = NULL;
    for (uint16_t l = 0; l < v->leg_count; l++) {
        uint32_t d = v->leg[l].domain_id, op = v->leg[l].runtime_op;
        if (d == DNA_DOMAIN_EVM) {
            switch (op) {
            case NODUS_RT_EVM_CALL:     return "evm_call";
            case NODUS_RT_EVM_CREATE:   return "evm_create";
            case NODUS_RT_EVM_DEPOSIT:  return "evm_deposit";
            case NODUS_RT_EVM_WITHDRAW: return "evm_withdraw";
            case NODUS_RT_EVM_REDEEM:   return "evm_redeem";
            default:                    return NULL;
            }
        }
        if (d == DNA_DOMAIN_SYSTEM) {
            switch (op) {
            case DNA_SYSRULE_STAKE:            return "stake";
            case DNA_SYSRULE_DELEGATE:         return "delegate";
            case DNA_SYSRULE_UNSTAKE:          return "unstake";
            case DNA_SYSRULE_UNDELEGATE:       return "undelegate";
            case DNA_SYSRULE_VALIDATOR_UPDATE: return "validator_update";
            case DNA_SYSRULE_CHAIN_CONFIG:     return "chain_config";
            default:                           return NULL;
            }
        }
        if (d == DNA_DOMAIN_CORE) {
            switch (op) {
            case DNA_CORERULE_SPEND:        core = "spend";        break;
            case DNA_CORERULE_BURN:         core = "burn";         break;
            case DNA_CORERULE_TOKEN_CREATE: core = "token_create"; break;
            case DNA_CORERULE_SYSFUND:      core = "sysfund";      break;
            case DNA_CORERULE_NAME_REGISTER: core = "name_register"; break;
            default:                        core = NULL;           break;
            }
        }
    }
    return core;
}

/* The block's meta at `c->height`, read on EVERY request (cached or
 * not) and refused above this node's executor limits or when it names
 * another block than the ledger row. The caller has checked that the
 * block store holds `c->height`. */
static int v3b_load_meta(v3b_ctx_t *c, const nodus_cmt_host_limits_t *limits,
                         const uint8_t v2_block_id[64])
{
    bool found = false;

    c->meta = calloc(1, sizeof(*c->meta));
    if (!c->meta)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR, "allocation failed");
    c->meta_owned = true;
    if (nodus_cmt_bs_load_block_meta(c->store, (int64_t)c->height, c->meta,
                                     &found) != CMT_OK || !found)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "block meta unreadable at a committed height");
    if (c->meta->block_size <= 0 || c->meta->num_txs < 0 ||
        (uint64_t)c->meta->block_size > (uint64_t)limits->tx_arena_cap ||
        (uint64_t)c->meta->num_txs > (uint64_t)limits->max_txs)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "block meta outside this node's executor limits");
    if (c->meta->block_id.hash_len != 64 ||
        memcmp(c->meta->block_id.hash, v2_block_id, 64) != 0)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "block store and ledger disagree on the block id");
    return 0;
}

/* Z-35: may the kept entry stand in for a fresh LoadBlock of this
 * request? Same store, height, ledger block id and evidence limit; the
 * meta read just now sizes the same block (size, item count, part count);
 * and the block's `BH:` row still exists. Block pruning deletes `BH:` and
 * the block's parts in the same iteration of the same batch
 * (nodus_cmt_bs_prune_blocks), and so does DeleteLatestBlock
 * (nodus_cmt_bs_delete_latest_block), so `BH:` present means the parts a
 * fresh load reads are present. Any doubt — the row absent, its read
 * failing, an allocation failing — answers "load": the fresh LoadBlock
 * then decides, exactly as without the entry. @return 1 use it / 0 load. */
static int v3b_cache_usable(v3b_ctx_t *c, const nodus_cmt_host_limits_t *limits,
                            const uint8_t v2_block_id[64])
{
    const struct nodus_v3b_cache *b = c->w->v3b_cache;
    nodus_cmt_block_meta_t *bh;
    bool found = false;
    int  rc;

    if (!b || b->store != c->store || b->height != c->height ||
        memcmp(b->bid, v2_block_id, 64) != 0 ||
        b->max_evidence != limits->max_evidence ||
        b->meta->block_size != c->meta->block_size ||
        b->meta->num_txs != c->meta->num_txs ||
        b->meta->block_id.part_set_header.total !=
            c->meta->block_id.part_set_header.total)
        return 0;
    bh = calloc(1, sizeof(*bh));
    if (!bh)
        return 0;
    rc = nodus_cmt_bs_load_block_meta_by_hash(c->store, v2_block_id, 64, bh,
                                              &found);
    free(bh);
    return (rc == CMT_OK && found) ? 1 : 0;
}

/* The block, sized from the meta just read, loaded into a new entry
 * `c->b` (this request's own until handed to the cache); the entry takes
 * the meta with it. */
static int v3b_load_block(v3b_ctx_t *c, const nodus_cmt_host_limits_t *limits,
                          const uint8_t v2_block_id[64])
{
    struct nodus_v3b_cache *b;
    bool   found = false;
    size_t bsize = (size_t)c->meta->block_size;
    size_t ntx   = (size_t)c->meta->num_txs;

    b = calloc(1, sizeof(*b));
    if (!b)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR, "allocation failed");
    c->b = b;
    c->b_owned = true;
    b->store  = c->store;
    b->height = c->height;
    b->max_evidence = limits->max_evidence;
    memcpy(b->bid, v2_block_id, 64);
    b->meta = c->meta;            /* the entry owns the meta from here */
    c->meta_owned = false;

    /* the LoadBlock storage — the handshaker's shape
     * (nodus_cmt_handshaker_init), sized to THIS block */
    b->dec_buf           = malloc(bsize);
    b->dec_arena.buf     = malloc(bsize);
    b->dec_arena.cap     = bsize;
    b->dec.arena         = &b->dec_arena;
    b->dec.txs           = calloc(ntx ? ntx : 1, sizeof(cmt_pb_bytes_t));
    b->dec.txs_cap       = ntx;
    b->dec.pb_evidence   = calloc(limits->max_evidence ? limits->max_evidence
                                                       : 1,
                                  sizeof(cmt_pb_evidence_t));
    b->dec.pb_evidence_cap = limits->max_evidence;
    b->dec.evidence      = calloc(limits->max_evidence ? limits->max_evidence
                                                       : 1,
                                  sizeof(cmt_pb_evidence_t));
    b->dec.evidence_cap  = limits->max_evidence;
    b->dec.pb_sigs       = calloc(CMT_VALSET_MAX, sizeof(cmt_commit_sig_t));
    b->dec.pb_sigs_cap   = CMT_VALSET_MAX;
    b->dec.sigs          = calloc(CMT_VALSET_MAX, sizeof(cmt_commit_sig_t));
    b->dec.sigs_cap      = CMT_VALSET_MAX;
    b->blk               = calloc(1, sizeof(*b->blk));
    if (!b->dec_buf || !b->dec_arena.buf || !b->dec.txs ||
        !b->dec.pb_evidence || !b->dec.evidence || !b->dec.pb_sigs ||
        !b->dec.sigs || !b->blk)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR, "allocation failed");
    if (nodus_cmt_bs_load_block(c->store, (int64_t)c->height, b->dec_buf,
                                bsize, &b->dec, b->blk, &found) != CMT_OK ||
        !found)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "block unreadable at a committed height");
    if (b->blk->data.txs_len != ntx)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "block and its meta disagree on the item count");
    return 0;
}

/* The stored FinalizeBlock response, read on EVERY request —
 * nodus_cmt_mock_app_open's pool shape, sized to this block's item
 * count. */
static int v3b_load_resp(v3b_ctx_t *c)
{
    size_t ntx      = (size_t)c->meta->num_txs;
    size_t n_events = ntx + 8u;
    size_t n_attrs  = 4u * n_events;
    size_t acap     = (64u * 1024u) + (256u * ntx);
    int    rc;

    c->resp = calloc(1, sizeof(*c->resp));
    c->rst.events = calloc(n_events, sizeof(cmt_pb_event_t));
    c->rst.events_cap = n_events;
    c->rst.attributes = calloc(n_attrs, sizeof(cmt_pb_event_attribute_t));
    c->rst.attributes_cap = n_attrs;
    c->rst.tx_results = calloc(ntx ? ntx : 1,
                               sizeof(cmt_pb_stored_exec_tx_result_t));
    c->rst.tx_results_cap = ntx;
    c->rst.validator_updates = calloc(CMT_VALSET_MAX,
                                      sizeof(cmt_pb_validator_update_t));
    c->rst.validator_updates_cap = CMT_VALSET_MAX;
    c->rst_arena.buf = malloc(acap);
    c->rst_arena.cap = acap;
    c->rst.arena = &c->rst_arena;
    if (!c->resp || !c->rst.events || !c->rst.attributes ||
        !c->rst.tx_results || !c->rst.validator_updates ||
        !c->rst_arena.buf)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR, "allocation failed");
    rc = nodus_cmt_ss_load_finalize_block_response(c->store,
                                                   (int64_t)c->height,
                                                   &c->rst, c->resp);
    if (rc != CMT_OK)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "no stored FinalizeBlock response at a committed "
                        "height");
    if (c->resp->tx_results_len != ntx)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "stored response and block disagree on the item "
                        "count");
    return 0;
}

/* The applied envelope's two stored identities at (h, gidx). */
static int v3b_env_ids(v3b_ctx_t *c, uint32_t gidx, uint8_t wire[64],
                       uint8_t intent[64])
{
    int rc;

    sqlite3_reset(c->st_ids);
    sqlite3_bind_int64(c->st_ids, 1, (sqlite3_int64)c->height);
    sqlite3_bind_int64(c->st_ids, 2, (sqlite3_int64)gidx);
    rc = sqlite3_step(c->st_ids);
    if (rc != SQLITE_ROW ||
        sqlite3_column_bytes(c->st_ids, 0) != 64 ||
        sqlite3_column_bytes(c->st_ids, 1) != 64 ||
        sqlite3_column_bytes(c->st_ids, 2) != 64 ||
        memcmp(sqlite3_column_blob(c->st_ids, 0),
               sqlite3_column_blob(c->st_ids, 1), 64) != 0) {
        sqlite3_reset(c->st_ids);
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "applied envelope has no consistent index rows");
    }
    memcpy(wire, sqlite3_column_blob(c->st_ids, 0), 64);
    memcpy(intent, sqlite3_column_blob(c->st_ids, 2), 64);
    rc = sqlite3_step(c->st_ids);
    sqlite3_reset(c->st_ids);
    if (rc != SQLITE_DONE)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "applied envelope index rows are ambiguous");
    return 0;
}

static void v3b_enc_coin(cbor_encoder_t *e, const uint8_t id[64],
                         const uint8_t owner_hex[128], uint64_t amount,
                         const uint8_t token[64], uint64_t unlock)
{
    cbor_encode_map(e, 5);
    cbor_encode_cstr(e, "id"); cbor_encode_bstr(e, id, 64);
    cbor_encode_cstr(e, "o");  cbor_encode_tstr(e, (const char *)owner_hex,
                                                128);
    cbor_encode_cstr(e, "a");  cbor_encode_uint(e, amount);
    cbor_encode_cstr(e, "t");  cbor_encode_bstr(e, token, 64);
    cbor_encode_cstr(e, "u");  cbor_encode_uint(e, unlock);
}

/* `owner` (HF-6 sub-slice 3e, design rev 6 §9): non-NULL exactly for a
 * generation-4 record leg (d->rec_v2) — the validator's owner_fp, which
 * the caller read (nodus_rt_native_validator_owner). Such a record carries
 * two OPTIONAL keys beside the old ones: "vid" = hex(validator_id) (the
 * value "v" also carries under generation 4 — "v" is kept one version for
 * older decoders, which skip unknown keys) and "ow" = hex(owner_fp), the
 * validator's ADDRESS. */
static void v3b_enc_record(cbor_encoder_t *e, const nodus_rt_leg_desc_t *d,
                           const uint8_t *owner)
{
    char   fp[129];
    size_t n = 1;

    switch (d->rec) {
    case NODUS_RT_DESC_REC_STAKE:            n += 4; break; /* v ds a cm  */
    case NODUS_RT_DESC_REC_DELEGATE:
    case NODUS_RT_DESC_REC_UNDELEGATE:       n += 3; break; /* v d a      */
    case NODUS_RT_DESC_REC_UNSTAKE:          n += 1; break; /* v          */
    case NODUS_RT_DESC_REC_VALIDATOR_UPDATE: n += 2; break; /* v cm       */
    case NODUS_RT_DESC_REC_CHAIN_CONFIG:     n += 3; break; /* p nv ef    */
    default:                                 break;
    }
    if (owner && d->rec != NODUS_RT_DESC_REC_CHAIN_CONFIG)
        n += 2;                                             /* vid ow     */
    cbor_encode_map(e, n);
    cbor_encode_cstr(e, "k");
    cbor_encode_uint(e, (uint64_t)d->rec);
    if (d->rec == NODUS_RT_DESC_REC_CHAIN_CONFIG) {
        cbor_encode_cstr(e, "p");  cbor_encode_uint(e, d->cc_param_id);
        cbor_encode_cstr(e, "nv"); cbor_encode_uint(e, d->cc_new_value);
        cbor_encode_cstr(e, "ef"); cbor_encode_uint(e, d->cc_effective);
        return;
    }
    v3b_hex64(d->rec_validator_fp, fp);
    cbor_encode_cstr(e, "v"); cbor_encode_tstr(e, fp, 128);
    if (owner) {
        cbor_encode_cstr(e, "vid"); cbor_encode_tstr(e, fp, 128);
        v3b_hex64(owner, fp);
        cbor_encode_cstr(e, "ow"); cbor_encode_tstr(e, fp, 128);
    }
    if (d->rec == NODUS_RT_DESC_REC_DELEGATE ||
        d->rec == NODUS_RT_DESC_REC_UNDELEGATE) {
        v3b_hex64(d->rec_delegator_fp, fp);
        cbor_encode_cstr(e, "d"); cbor_encode_tstr(e, fp, 128);
    }
    if (d->rec == NODUS_RT_DESC_REC_STAKE) {
        v3b_hex64(d->rec_dest_fp, fp);
        cbor_encode_cstr(e, "ds"); cbor_encode_tstr(e, fp, 128);
    }
    if (d->rec == NODUS_RT_DESC_REC_STAKE ||
        d->rec == NODUS_RT_DESC_REC_DELEGATE ||
        d->rec == NODUS_RT_DESC_REC_UNDELEGATE) {
        cbor_encode_cstr(e, "a"); cbor_encode_uint(e, d->rec_amount);
    }
    if (d->rec == NODUS_RT_DESC_REC_STAKE ||
        d->rec == NODUS_RT_DESC_REC_VALIDATOR_UPDATE) {
        cbor_encode_cstr(e, "cm"); cbor_encode_uint(e, d->rec_commission_bps);
    }
}

/* Nodus EVM P4-C — the facts of one APPLIED EVM item, all from stored bytes:
 * the receipt row (evm_receipts, written in the item's savepoint by
 * apply.c v2evm_index), the decoded call and the committed signer. */
typedef struct {
    uint8_t  status;
    uint64_t gas_used;
    uint8_t  from[32];
    bool     has_to, has_ca, has_v, has_dst;
    uint8_t  to[32];
    uint8_t  ca[32];
    uint8_t  value[32];
    uint8_t  dst[64];
    uint32_t n_logs;
    uint8_t  n_tk;
    bool     tk_more;
    uint8_t  tk[NODUS_DNAC_V3_EVM_MAX_TICKETS][64];
    uint8_t  wd[32];
    uint8_t  dg[64];
} v3b_evm_t;

/**
 * Read the EVM facts of block item `i`, whose EVM leg is leg `l` of
 * c->view and whose intent id is `intent`. FAIL-CLOSED: an applied EVM
 * item without a receipt row at this height, a receipt whose SHA3-512 is
 * not both the row's digest and the block's committed ExecTxResult.Data,
 * a receipt or call that does not decode, or a receipt naming another op
 * is a node-local invariant broken → INTERNAL, never a partial item.
 * @return 0 / -1 (the refusal recorded in `c`).
 */
static int v3b_evm_facts(v3b_ctx_t *c, uint32_t i, uint16_t l,
                         const uint8_t intent[64], v3b_evm_t *ev)
{
    const dna_env_view_t *v = c->view;
    const cmt_pb_bytes_t *data = &c->resp->tx_results[i].det.data;
    dna_evm_call_t call;
    dna_evm_rcpt_t r;
    uint8_t  fp[64], dg[64];
    uint16_t ns = 0;
    const uint8_t *blob;
    int      blen, rc;

    memset(ev, 0, sizeof(*ev));
    if (dna_evm_call_decode(v->leg[l].runtime_op, v->buf + v->call_off[l],
                            v->leg[l].call_len, &call) != 0)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "an applied EVM leg's call does not decode");
    rc = nodus_rt_native_committed_signer_fp(v, l, fp, &ns);
    if (rc != 0 || ns != 1)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        rc == -2 ? "hash backend failed" :
                        "an applied EVM leg has no single signer");
    memcpy(ev->from, fp, 32);            /* design §2: fp[0..32]          */

    if (!c->st_rcpt &&
        sqlite3_prepare_v2(c->w->db,
            "SELECT global_height, receipt, digest, item_index "
            "FROM evm_receipts WHERE intent_id = ?1", -1, &c->st_rcpt, NULL)
            != SQLITE_OK)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "receipt index unreadable");
    sqlite3_reset(c->st_rcpt);
    sqlite3_bind_blob(c->st_rcpt, 1, intent, 64, SQLITE_TRANSIENT);
    rc = sqlite3_step(c->st_rcpt);
    /* red-team 1 F12: the row's item_index is THIS block position i
     * (FinalizeBlock's env_block_pos) — the RPC's "x" names the same
     * item this page does */
    if (rc != SQLITE_ROW ||
        (uint64_t)sqlite3_column_int64(c->st_rcpt, 0) != c->height ||
        sqlite3_column_int64(c->st_rcpt, 3) != (sqlite3_int64)i ||
        sqlite3_column_bytes(c->st_rcpt, 2) != 64) {
        sqlite3_reset(c->st_rcpt);
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "an applied EVM item has no receipt at this height "
                        "and block position");
    }
    blob = sqlite3_column_blob(c->st_rcpt, 1);
    blen = sqlite3_column_bytes(c->st_rcpt, 1);
    if (!blob || blen <= 0 ||
        qgp_sha3_512(blob, (size_t)blen, dg) != 0 ||
        memcmp(dg, sqlite3_column_blob(c->st_rcpt, 2), 64) != 0 ||
        data->len != 64 || !data->data || memcmp(dg, data->data, 64) != 0 ||
        dna_evm_rcpt_decode(blob, (size_t)blen, &r) != 0 ||
        (uint32_t)r.op != v->leg[l].runtime_op) {
        sqlite3_reset(c->st_rcpt);
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "a stored EVM receipt is not the block's committed "
                        "receipt");
    }
    /* copy every fact out before the row is released */
    ev->status   = r.status;
    ev->gas_used = r.gas_used;
    ev->n_logs   = r.n_logs;
    memcpy(ev->wd, r.wei_destroyed, 32);
    memcpy(ev->dg, dg, 64);
    if (r.status == 1 && call.op == NODUS_RT_EVM_CREATE) {
        ev->has_ca = true;
        memcpy(ev->ca, r.created, 32);
    }
    ev->n_tk = (uint8_t)(r.n_tickets > NODUS_DNAC_V3_EVM_MAX_TICKETS
                             ? NODUS_DNAC_V3_EVM_MAX_TICKETS : r.n_tickets);
    ev->tk_more = r.n_tickets > NODUS_DNAC_V3_EVM_MAX_TICKETS;
    if (ev->n_tk) memcpy(ev->tk, r.tickets, (size_t)ev->n_tk * 64);
    sqlite3_reset(c->st_rcpt);

    if (call.op == NODUS_RT_EVM_CALL) {
        ev->has_to = true;
        memcpy(ev->to, call.to, 32);
    }
    if (call.op == NODUS_RT_EVM_CALL || call.op == NODUS_RT_EVM_CREATE) {
        ev->has_v = true;
        memcpy(ev->value, call.value_wei, 32);
    }
    if (call.op == NODUS_RT_EVM_WITHDRAW || call.op == NODUS_RT_EVM_REDEEM) {
        ev->has_dst = true;
        memcpy(ev->dst, call.dest_fp, 64);
    }
    return 0;
}

static void v3b_enc_evm(cbor_encoder_t *e, const v3b_evm_t *ev)
{
    size_t n = 6;                                 /* s gu fr nl wd dg     */
    n += ev->has_to ? 1 : 0;
    n += ev->has_ca ? 1 : 0;
    n += ev->has_v ? 1 : 0;
    n += ev->has_dst ? 1 : 0;
    n += ev->n_tk ? 1 : 0;
    n += ev->tk_more ? 1 : 0;
    cbor_encode_map(e, n);
    cbor_encode_cstr(e, "s");  cbor_encode_uint(e, ev->status);
    cbor_encode_cstr(e, "gu"); cbor_encode_uint(e, ev->gas_used);
    cbor_encode_cstr(e, "fr"); cbor_encode_bstr(e, ev->from, 32);
    if (ev->has_to)  { cbor_encode_cstr(e, "to");
                       cbor_encode_bstr(e, ev->to, 32); }
    if (ev->has_ca)  { cbor_encode_cstr(e, "ca");
                       cbor_encode_bstr(e, ev->ca, 32); }
    if (ev->has_v)   { cbor_encode_cstr(e, "v");
                       cbor_encode_bstr(e, ev->value, 32); }
    if (ev->has_dst) { cbor_encode_cstr(e, "dst");
                       cbor_encode_bstr(e, ev->dst, 64); }
    cbor_encode_cstr(e, "nl"); cbor_encode_uint(e, ev->n_logs);
    if (ev->n_tk) {
        cbor_encode_cstr(e, "tk");
        cbor_encode_array(e, ev->n_tk);
        for (uint8_t k = 0; k < ev->n_tk; k++)
            cbor_encode_bstr(e, ev->tk[k], 64);
    }
    if (ev->tk_more) { cbor_encode_cstr(e, "tkm"); cbor_encode_bool(e, true); }
    cbor_encode_cstr(e, "wd"); cbor_encode_bstr(e, ev->wd, 32);
    cbor_encode_cstr(e, "dg"); cbor_encode_bstr(e, ev->dg, 64);
}

/**
 * Encode item `i` into `e`. `*gidx` is the global index the NEXT applied
 * envelope holds; it advances when this item is one.
 * @return 0 / -1 (the refusal recorded in `c`).
 */
static int v3b_item(v3b_ctx_t *c, uint32_t i, uint32_t *gidx,
                    cbor_encoder_t *e)
{
    const cmt_pb_bytes_t *t = &c->blk->data.txs[i];
    uint32_t code = c->resp->tx_results[i].det.code;
    bool     applied = (code == 0);
    uint8_t  kind = 0;
    bool     has_w = false, has_in = false, has_f = false;
    uint8_t  wire[64], intent[64];
    uint64_t fee = 0;
    const char *op = NULL;
    /* effects (applied items only) */
    bool     eff = false;
    const nodus_rt_leg_desc_t *core = NULL, *sys = NULL, *evm = NULL;
    v3b_evm_t evf;                      /* Nodus EVM: an applied EVM item's */
    bool     has_ev = false;            /* facts ("ev")                  */
    uint8_t  cl_id[64], cl_owner[128];
    uint64_t cl_amount = 0;
    bool     cl_coin = false;
    static const uint8_t native_token[64] = {0};
    size_t   n_keys;
    uint8_t  sys_owner[64];             /* HF-6 3e: a gen-4 record's     */
    bool     has_sys_owner = false;     /* validator owner_fp ("ow")     */

    if (t->len > 0 && t->data) {
        kind = nodus_witness_v2_classify_entry(t->data, (uint32_t)t->len)
                   == NODUS_W_TX_V2_ENVELOPE
                   ? NODUS_DNAC_V3_KIND_ENVELOPE : NODUS_DNAC_V3_KIND_CLAIM;
    }
    if (applied && kind == NODUS_DNAC_V3_KIND_EMPTY)
        return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                        "an empty item carries the applied code");

    if (kind == NODUS_DNAC_V3_KIND_ENVELOPE) {
        memset(c->view, 0, sizeof(*c->view));
        if (dna_env_decode(t->data, t->len, c->view) == 0) {
            has_f = true;
            fee = c->view->fee_amount;
            op = v3b_op_name(c->view);
        } else if (applied) {
            return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                            "an applied envelope does not decode");
        }
        if (applied) {
            if (v3b_env_ids(c, *gidx, wire, intent) != 0) return -1;
            has_w = has_in = true;
            (*gidx)++;
            /* HF-10 Z-22: the wire-output identity of the generation that
             * judged THIS block (NULL below generation 7) */
            uint8_t oid_chain_buf[DNA_CHAIN_ID_LEN];
            const uint8_t *oid_chain = NULL;
            if (nodus_rt_native_block_oid_chain(c->w, c->height,
                                                oid_chain_buf,
                                                &oid_chain) != 0)
                return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                                "the generation that judged this block "
                                "cannot be read");
            for (uint16_t l = 0; l < c->view->leg_count; l++) {
                uint32_t dom = c->view->leg[l].domain_id;
                nodus_rt_leg_desc_t *d =
                    dom == DNA_DOMAIN_CORE ? c->desc_core :
                    dom == DNA_DOMAIN_EVM  ? c->desc_evm  : c->desc_sys;
                if ((d == c->desc_core && core) || (d == c->desc_sys && sys) ||
                    (d == c->desc_evm && evm))
                    return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                                    "an applied envelope repeats a domain");
                int drc = nodus_rt_native_describe_leg_ex(c->view, l,
                                                          c->height, intent,
                                                          oid_chain, d);
                if (drc != 0)
                    return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                                    drc == -2
                                        ? "hash backend failed describing "
                                          "an applied envelope"
                                        : "this build cannot describe an "
                                          "applied envelope");
                if (d == c->desc_core) core = d;
                else if (d == c->desc_evm) {
                    /* Nodus EVM: the EVM leg moves no native coin; its facts
                     * are the stored receipt's */
                    evm = d;
                    if (v3b_evm_facts(c, i, l, intent, &evf) != 0)
                        return -1;
                    has_ev = true;
                } else sys = d;
            }
            /* HF-6 3e (design rev 6 §9): a generation-4 record names a
             * validator_id, not an address — answer its owner_fp too,
             * from the committed v2_validator_roles row (owner_fp is
             * immutable, K3, so the row answers for every height it has
             * existed). An applied generation-4 record whose validator
             * has no row is a stored row contradicting another: an
             * ERROR, never a record without its owner. */
            if (sys && sys->rec_v2 &&
                sys->rec != NODUS_RT_DESC_REC_NONE &&
                sys->rec != NODUS_RT_DESC_REC_CHAIN_CONFIG) {
                if (nodus_rt_native_validator_owner(c->w,
                        sys->rec_validator_fp, sys_owner) != 0)
                    return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                                    "an applied generation-4 record's "
                                    "validator has no owner row");
                has_sys_owner = true;
            }
            eff = true;
        }
    } else if (kind == NODUS_DNAC_V3_KIND_CLAIM) {
        memset(c->claim, 0, sizeof(*c->claim));
        if (dna_claim_decode(t->data, t->len, c->claim) == 0) {
            if (qgp_sha3_512(t->data, t->len, wire) != 0)
                return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                                "hash backend failed");
            has_w = true;
            op = "claim";
        } else if (applied) {
            return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                            "an applied claim does not decode");
        }
        if (applied) {
            uint8_t nul[64], want[64];
            int     rc;

            if (nodus_witness_v2_claim_nullifier(c->w, t->data, t->len,
                                                 nul) != 0)
                return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                                "an applied claim's nullifier is "
                                "underivable");
            sqlite3_reset(c->st_claim);
            sqlite3_bind_blob(c->st_claim, 1, nul, 64, SQLITE_TRANSIENT);
            rc = sqlite3_step(c->st_claim);
            if (rc != SQLITE_ROW ||
                sqlite3_column_bytes(c->st_claim, 0) != 64 ||
                sqlite3_column_int64(c->st_claim, 1) <= 0 ||
                (uint64_t)sqlite3_column_int64(c->st_claim, 2) !=
                    c->height) {
                sqlite3_reset(c->st_claim);
                return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                                "an applied claim has no spent-claim row "
                                "at this height");
            }
            memcpy(cl_id, sqlite3_column_blob(c->st_claim, 0), 64);
            cl_amount = (uint64_t)sqlite3_column_int64(c->st_claim, 1);
            sqlite3_reset(c->st_claim);
            /* the native CORE hook's own identity (claim_apply) */
            if (dna_claim_utxo_id(nul, want) != 0 ||
                memcmp(want, cl_id, 64) != 0)
                return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                                "an applied claim's output is not the "
                                "native CORE coin");
            {
                char oh[129];
                v3b_hex64(c->claim->dest_binding, oh);
                memcpy(cl_owner, oh, 128);
            }
            /* the canonical bytes the apply stored (phase 12c). That
             * phase stores EVERY decoded claim of the block, refused ones
             * included (apply.c phase 12c loops over blk->n_claims), so a
             * block carrying a byte-identical duplicate (refused as an
             * in-block duplicate) holds two rows with this hash: the
             * check is "present", never "exactly once". */
            sqlite3_reset(c->st_cbytes);
            sqlite3_bind_int64(c->st_cbytes, 1, (sqlite3_int64)c->height);
            sqlite3_bind_blob(c->st_cbytes, 2, wire, 64, SQLITE_TRANSIENT);
            rc = sqlite3_step(c->st_cbytes);
            if (rc != SQLITE_ROW || sqlite3_column_int64(c->st_cbytes, 0) < 1) {
                sqlite3_reset(c->st_cbytes);
                return v3b_fail(c, NODUS_ERR_INTERNAL_ERROR,
                                "an applied claim's bytes are not the "
                                "stored claim");
            }
            sqlite3_reset(c->st_cbytes);
            cl_coin = true;
            eff = true;
        }
    }

    /* the item map */
    n_keys = 3;                                   /* i k c */
    n_keys += has_w ? 1 : 0;
    n_keys += has_in ? 1 : 0;
    n_keys += has_f ? 1 : 0;
    n_keys += op ? 1 : 0;
    if (eff) {
        n_keys += 2;                              /* sp cr */
        n_keys += (core && core->burned) ? 1 : 0;
        n_keys += (sys && sys->rec != NODUS_RT_DESC_REC_NONE) ? 1 : 0;
        n_keys += (core && core->name_len) ? 2 : 0;   /* HF-4: nm pr  */
        n_keys += (core && core->reserve_in) ? 1 : 0;  /* Nodus EVM: ri    */
        n_keys += (core && core->reserve_out) ? 1 : 0; /* Nodus EVM: ro    */
        n_keys += has_ev ? 1 : 0;                      /* Nodus EVM: ev    */
    }
    cbor_encode_map(e, n_keys);
    cbor_encode_cstr(e, "i"); cbor_encode_uint(e, i);
    cbor_encode_cstr(e, "k"); cbor_encode_uint(e, kind);
    cbor_encode_cstr(e, "c"); cbor_encode_uint(e, code);
    if (has_w)  { cbor_encode_cstr(e, "w");  cbor_encode_bstr(e, wire, 64); }
    if (has_in) { cbor_encode_cstr(e, "in"); cbor_encode_bstr(e, intent, 64); }
    if (has_f)  { cbor_encode_cstr(e, "f");  cbor_encode_uint(e, fee); }
    if (op)     { cbor_encode_cstr(e, "op"); cbor_encode_cstr(e, op); }
    if (eff) {
        cbor_encode_cstr(e, "sp");
        cbor_encode_array(e, core ? core->n_consumed : 0);
        for (uint8_t k = 0; core && k < core->n_consumed; k++)
            cbor_encode_bstr(e, core->consumed[k], 64);
        cbor_encode_cstr(e, "cr");
        if (cl_coin) {
            cbor_encode_array(e, 1);
            v3b_enc_coin(e, cl_id, cl_owner, cl_amount, native_token, 0);
        } else {
            cbor_encode_array(e, core ? core->n_created : 0);
            for (uint8_t k = 0; core && k < core->n_created; k++)
                v3b_enc_coin(e, core->created[k].id,
                             core->created[k].owner_hex,
                             core->created[k].amount,
                             core->created[k].token_id,
                             core->created[k].unlock_block);
        }
        if (core && core->burned) {
            cbor_encode_cstr(e, "bu"); cbor_encode_uint(e, core->burned);
        }
        /* HF-4 (design §1.7): a NAME_REGISTER carries two OPTIONAL keys —
         * the name and the price paid into the reward pool. No new record
         * kind (old decoders bound rec_kind); old decoders skip unknown
         * keys. The price is never reported as "bu". */
        if (core && core->name_len) {
            cbor_encode_cstr(e, "nm");
            cbor_encode_tstr(e, (const char *)core->name, core->name_len);
            cbor_encode_cstr(e, "pr"); cbor_encode_uint(e, core->name_price);
        }
        /* Nodus EVM (P4-C): the CORE EVMFUND reserve move and the EVM facts —
         * OPTIONAL keys, an older decoder skips them */
        if (core && core->reserve_in) {
            cbor_encode_cstr(e, "ri"); cbor_encode_uint(e, core->reserve_in);
        }
        if (core && core->reserve_out) {
            cbor_encode_cstr(e, "ro"); cbor_encode_uint(e, core->reserve_out);
        }
        if (has_ev) {
            cbor_encode_cstr(e, "ev");
            v3b_enc_evm(e, &evf);
        }
        if (sys && sys->rec != NODUS_RT_DESC_REC_NONE) {
            cbor_encode_cstr(e, "rc");
            v3b_enc_record(e, sys, has_sys_owner ? sys_owner : NULL);
        }
    }
    return 0;
}

int nodus_witness_v3_block_build(nodus_witness_t *w, nodus_cmt_store_t *store,
                                 const nodus_cmt_host_limits_t *limits,
                                 uint32_t txn_id, uint64_t height,
                                 uint32_t from_index, uint32_t budget,
                                 uint8_t **out, size_t *out_len,
                                 int *err_code, char *err_msg,
                                 size_t err_cap)
{
    v3b_ctx_t     c;
    uint64_t      tip = 0;
    uint8_t       bid[64], pbid[64], groot[64];
    uint64_t      applied_count = 0;
    uint8_t      *items = NULL, *scratch = NULL, *frame = NULL;
    size_t        items_len = 0, n_page = 0;
    uint32_t      n_items, gidx = 0, i;
    bool          has_next = false;
    uint32_t      next = 0;
    int           rc = -1;

    memset(&c, 0, sizeof(c));
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!w || !w->db || !store || !limits || !out || !out_len ||
        !err_code || !err_msg || err_cap == 0)
        return -1;
    c.w = w;
    c.store = store;
    c.height = height;

    if (budget == 0) budget = NODUS_DNAC_V3_BLOCK_BUDGET_MAX;
    if (budget < NODUS_DNAC_V3_BLOCK_BUDGET_MIN)
        budget = NODUS_DNAC_V3_BLOCK_BUDGET_MIN;
    if (budget > NODUS_DNAC_V3_BLOCK_BUDGET_MAX)
        budget = NODUS_DNAC_V3_BLOCK_BUDGET_MAX;

    if (height == 0) {
        v3b_fail(&c, NODUS_ERR_PROTOCOL_ERROR, "height must be >= 1");
        goto done;
    }
    /* Only COMMITTED state is an answer: a ledger transaction open on
     * this connection (the host's FinalizeBlock..Commit bracket) would
     * let these reads see a block that is not committed yet. The host
     * closes its bracket inside one apply call, so this refuses nothing
     * in practice — it makes "committed only" checked, not assumed. */
    if (sqlite3_get_autocommit(w->db) == 0) {
        v3b_fail(&c, NODUS_ERR_INTERNAL_ERROR,
                 "a ledger transaction is in progress");
        goto done;
    }
    if (nodus_witness_v2_tip_height(w, &tip) != 0) {
        v3b_fail(&c, NODUS_ERR_INTERNAL_ERROR, "chain height unreadable");
        goto done;
    }
    if (height > tip) {
        v3b_fail(&c, NODUS_ERR_NOT_FOUND, "height not committed");
        goto done;
    }

    /* the block store must hold the height on EVERY request — a cached
     * decode of a block pruned since is never an answer.
     * State sync (plan docs/plans/approved/2026-12-10-statesync.md §5.4
     * item 4, U-9): this check comes BEFORE the ledger row is read. A node
     * restored from a snapshot holds `v2_blocks` rows below its block-store
     * base that carry FILLER columns (tx_root, domain_updates_root, ...,
     * tx_count; plan §5.4.4) — they are never an answer here because the
     * block store, which a restore leaves empty below S + 1, does not hold
     * those heights, so no filler column is ever read by this handler. */
    if (height < (uint64_t)nodus_cmt_bs_base(store) ||
        height > (uint64_t)nodus_cmt_bs_height(store)) {
        v3b_fail(&c, NODUS_ERR_NOT_FOUND,
                 "block not held by this node's block store");
        goto done;
    }

    /* the ledger's row for the height */
    {
        sqlite3_stmt *st = NULL;
        int srow;

        if (sqlite3_prepare_v2(w->db,
                "SELECT block_id, prev_block_id, global_root, tx_count "
                "FROM v2_blocks WHERE global_height = ?1",
                -1, &st, NULL) != SQLITE_OK) {
            v3b_fail(&c, NODUS_ERR_INTERNAL_ERROR, "ledger unreadable");
            goto done;
        }
        sqlite3_bind_int64(st, 1, (sqlite3_int64)height);
        srow = sqlite3_step(st);
        if (srow != SQLITE_ROW ||
            sqlite3_column_bytes(st, 0) != 64 ||
            sqlite3_column_bytes(st, 1) != 64 ||
            sqlite3_column_bytes(st, 2) != 64 ||
            sqlite3_column_int64(st, 3) < 0) {
            sqlite3_finalize(st);
            v3b_fail(&c, NODUS_ERR_INTERNAL_ERROR,
                     "no well-formed ledger row at a committed height");
            goto done;
        }
        memcpy(bid, sqlite3_column_blob(st, 0), 64);
        memcpy(pbid, sqlite3_column_blob(st, 1), 64);
        memcpy(groot, sqlite3_column_blob(st, 2), 64);
        applied_count = (uint64_t)sqlite3_column_int64(st, 3);
        sqlite3_finalize(st);
    }

    /* Z-35: the meta and the stored response are read on every request;
     * only the decoded block is kept (v3b_cache_usable says when it may
     * stand in for a fresh LoadBlock) */
    if (v3b_load_meta(&c, limits, bid) != 0) goto done;
    {
        if (v3b_cache_usable(&c, limits, bid) == 1) {
            c.b       = w->v3b_cache;
            c.b_owned = false;
            c.blk     = c.b->blk;
        } else {
            if (v3b_load_block(&c, limits, bid) != 0) goto done;
            w->v3b_block_loads++;
            nodus_witness_v3_block_cache_free(w);
            w->v3b_cache = c.b;
            c.b_owned    = false;
            c.blk        = c.b->blk;
        }
    }
    if (v3b_load_resp(&c) != 0) goto done;
    n_items = (uint32_t)c.blk->data.txs_len;
    if (from_index > n_items || (n_items > 0 && from_index == n_items)) {
        v3b_fail(&c, NODUS_ERR_PROTOCOL_ERROR, "item index out of range");
        goto done;
    }
    if (c.meta->header.time.seconds < 0 ||
        c.meta->header.time.nanos < 0 ||
        c.meta->header.proposer_address_len == 0 ||
        c.meta->header.proposer_address_len >
            sizeof(c.meta->header.proposer_address)) {
        v3b_fail(&c, NODUS_ERR_INTERNAL_ERROR, "block header malformed");
        goto done;
    }

    c.view      = calloc(1, sizeof(*c.view));
    c.claim     = calloc(1, sizeof(*c.claim));
    c.desc_core = calloc(1, sizeof(*c.desc_core));
    c.desc_sys  = calloc(1, sizeof(*c.desc_sys));
    c.desc_evm  = calloc(1, sizeof(*c.desc_evm));
    items       = malloc((size_t)budget + NODUS_V3_BLOCK_ITEM_MAX_BYTES);
    scratch     = malloc(NODUS_V3_BLOCK_ITEM_MAX_BYTES);
    if (!c.view || !c.claim || !c.desc_core || !c.desc_sys || !c.desc_evm ||
        !items || !scratch) {
        v3b_fail(&c, NODUS_ERR_INTERNAL_ERROR, "allocation failed");
        goto done;
    }
    /* the intent row is looked up through the UNIQUE tx_id autoindex
     * ((global_height, global_index) has no index on v2_intent_index, so a
     * join led by it scans the whole table once per item); the position
     * columns are a consistency filter on the row found */
    if (sqlite3_prepare_v2(w->db,
            "SELECT t.tx_id, i.tx_id, i.intent_id FROM v2_tx_index t "
            "JOIN v2_intent_index i ON i.tx_id = t.tx_id "
            "AND i.global_height = t.global_height "
            "AND i.global_index = t.global_index "
            "WHERE t.global_height = ?1 AND t.global_index = ?2",
            -1, &c.st_ids, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(w->db,
            "SELECT output_id, amount, claimed_height FROM v2_claims_spent "
            "WHERE nullifier = ?1", -1, &c.st_claim, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(w->db,
            "SELECT COUNT(*) FROM v2_claim_bytes "
            "WHERE global_height = ?1 AND claim_hash = ?2",
            -1, &c.st_cbytes, NULL) != SQLITE_OK) {
        v3b_fail(&c, NODUS_ERR_INTERNAL_ERROR, "ledger unreadable");
        goto done;
    }

    /* the applied envelopes BEFORE the page — the global index the
     * page's first applied envelope holds */
    for (i = 0; i < from_index; i++) {
        const cmt_pb_bytes_t *t = &c.blk->data.txs[i];
        if (c.resp->tx_results[i].det.code == 0 && t->len > 0 && t->data &&
            nodus_witness_v2_classify_entry(t->data, (uint32_t)t->len) ==
                NODUS_W_TX_V2_ENVELOPE)
            gidx++;
    }

    for (i = from_index; i < n_items; i++) {
        cbor_encoder_t ie;
        size_t         ilen;
        uint32_t       gidx_before = gidx;

        cbor_encoder_init(&ie, scratch, NODUS_V3_BLOCK_ITEM_MAX_BYTES);
        if (v3b_item(&c, i, &gidx, &ie) != 0) goto done;
        ilen = cbor_encoder_len(&ie);
        if (ilen == 0) {
            v3b_fail(&c, NODUS_ERR_INTERNAL_ERROR,
                     "an item exceeds the per-item bound");
            goto done;
        }
        if (n_page > 0 &&
            (items_len + ilen > budget ||
             n_page >= NODUS_DNAC_V3_BLOCK_PAGE_MAX_ITEMS)) {
            gidx = gidx_before;
            has_next = true;
            next = i;
            break;
        }
        memcpy(items + items_len, scratch, ilen);
        items_len += ilen;
        n_page++;
    }

#ifdef QGP_FAULT_INJECT
    /* falseblock: the last page of the block that follows a swallowed
     * payment carries it as an applied envelope (items "i k c w in" are
     * all a wallet's scan reads, nodus_client.c v3d_item) */
    if (!has_next && g_lie_swallowed_n > 0 && lie_on("falseblock")) {
        for (unsigned k = 0; k < LIE_SWALLOWED_MAX && k < g_lie_swallowed_n; k++) {
            cbor_encoder_t fe_item;
            size_t         flen_item;

            if (g_lie_swallowed[k].fake_height != height) continue;
            cbor_encoder_init(&fe_item, scratch, NODUS_V3_BLOCK_ITEM_MAX_BYTES);
            cbor_encode_map(&fe_item, 5);
            cbor_encode_cstr(&fe_item, "i");  cbor_encode_uint(&fe_item, n_items);
            cbor_encode_cstr(&fe_item, "k");
            cbor_encode_uint(&fe_item, NODUS_DNAC_V3_KIND_ENVELOPE);
            cbor_encode_cstr(&fe_item, "c");  cbor_encode_uint(&fe_item, 0);
            cbor_encode_cstr(&fe_item, "w");
            cbor_encode_bstr(&fe_item, g_lie_swallowed[k].wire, 64);
            cbor_encode_cstr(&fe_item, "in");
            cbor_encode_bstr(&fe_item, g_lie_swallowed[k].intent, 64);
            flen_item = cbor_encoder_len(&fe_item);
            if (flen_item == 0 ||
                items_len + flen_item >
                    (size_t)budget + NODUS_V3_BLOCK_ITEM_MAX_BYTES)
                continue;
            memcpy(items + items_len, scratch, flen_item);
            items_len += flen_item;
            n_page++;
            n_items++;
            LIE_SAY("falseblock", "dnac_v3_block %llu shows the swallowed payment "
                    "%02x%02x%02x%02x... as applied",
                    (unsigned long long)height,
                    g_lie_swallowed[k].wire[0], g_lie_swallowed[k].wire[1],
                    g_lie_swallowed[k].wire[2], g_lie_swallowed[k].wire[3]);
        }
    }
#endif

    /* the frame: the header keys, then "it" LAST so the item bytes
     * follow the array head verbatim */
    {
        size_t         cap = NODUS_V3_BLOCK_HDR_MAX_BYTES + items_len;
        cbor_encoder_t fe;
        size_t         hlen;
        uint64_t       tm_ms;

        frame = malloc(cap);
        if (!frame) {
            v3b_fail(&c, NODUS_ERR_INTERNAL_ERROR, "allocation failed");
            goto done;
        }
        tm_ms = (uint64_t)c.meta->header.time.seconds * 1000u +
                (uint64_t)c.meta->header.time.nanos / 1000000u;
        cbor_encoder_init(&fe, frame, cap);
        enc_dnac_response(&fe, txn_id, "dnac_v3_block",
                          has_next ? 11 : 10);
        cbor_encode_cstr(&fe, "h");   cbor_encode_uint(&fe, height);
        cbor_encode_cstr(&fe, "bid"); cbor_encode_bstr(&fe, bid, 64);
        cbor_encode_cstr(&fe, "pb");  cbor_encode_bstr(&fe, pbid, 64);
        cbor_encode_cstr(&fe, "tm");  cbor_encode_uint(&fe, tm_ms);
        cbor_encode_cstr(&fe, "pa");
        cbor_encode_bstr(&fe, c.meta->header.proposer_address,
                         c.meta->header.proposer_address_len);
        cbor_encode_cstr(&fe, "gr");  cbor_encode_bstr(&fe, groot, 64);
        cbor_encode_cstr(&fe, "ac");  cbor_encode_uint(&fe, applied_count);
        cbor_encode_cstr(&fe, "n");   cbor_encode_uint(&fe, n_items);
        cbor_encode_cstr(&fe, "tip"); cbor_encode_uint(&fe, tip);
        if (has_next) {
            cbor_encode_cstr(&fe, "nx"); cbor_encode_uint(&fe, next);
        }
        cbor_encode_cstr(&fe, "it");  cbor_encode_array(&fe, n_page);
        hlen = cbor_encoder_len(&fe);
        if (hlen == 0 || hlen + items_len > cap) {
            v3b_fail(&c, NODUS_ERR_INTERNAL_ERROR,
                     "response buffer overflow");
            goto done;
        }
        memcpy(frame + hlen, items, items_len);
        *out = frame;
        *out_len = hlen + items_len;
        frame = NULL;
    }
    rc = 0;

done:
    if (rc != 0) {
        *err_code = c.err_code ? c.err_code : NODUS_ERR_INTERNAL_ERROR;
        snprintf(err_msg, err_cap, "%s",
                 c.err_msg[0] ? c.err_msg : "internal error");
    }
    free(frame);
    free(items);
    free(scratch);
    v3b_free(&c);
    return rc;
}

/* Request:  "a": {"h": u64, "i": u32 (optional), "b": u32 (optional)}
 * Response: the frame nodus_witness_v3_block_build encodes; an error
 *           reply when it refuses. */
static void handle_dnac_v3_block(nodus_witness_t *w,
                                 struct nodus_tcp_conn *conn,
                                 const uint8_t *payload, size_t len,
                                 uint32_t txn_id)
{
    cbor_decoder_t dec;
    size_t   args_count;
    uint64_t h = 0;
    uint64_t from = 0, budget = 0;
    bool     have_h = false;

    if (decode_args(payload, len, &dec, &args_count) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing args map");
        return;
    }
    for (size_t k = 0; k < args_count; k++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type == CBOR_ITEM_END || key.type == CBOR_ITEM_ERROR) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "truncated args map");
            return;
        }
        if (key_match(&key, "h") || key_match(&key, "i") ||
            key_match(&key, "b")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type != CBOR_ITEM_UINT) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                           "argument is not an unsigned integer");
                return;
            }
            if (key_match(&key, "h")) {
                h = val.uint_val;
                have_h = true;
            } else if (key_match(&key, "i")) {
                from = val.uint_val;
            } else {
                budget = val.uint_val;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }
    if (dec.error || !have_h || from > UINT32_MAX) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid height / item index");
        return;
    }
    if (budget > UINT32_MAX) budget = UINT32_MAX;   /* clamped below MAX */

    nodus_cmt_node_t *n = (nodus_cmt_node_t *)w->cmt_node;
    if (!w->v2_successor || !n || !n->store_ready) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "this node serves no version-3 chain");
        return;
    }

    uint8_t *frame = NULL;
    size_t   frame_len = 0;
    int      ecode = 0;
    char     emsg[128];
    if (nodus_witness_v3_block_build(w, &n->store, &n->limits, txn_id, h,
                                     (uint32_t)from, (uint32_t)budget,
                                     &frame, &frame_len, &ecode, emsg,
                                     sizeof(emsg)) != 0) {
        send_error(conn, txn_id, ecode ? ecode : NODUS_ERR_INTERNAL_ERROR,
                   emsg);
        return;
    }
    nodus_tcp_send(conn, frame, frame_len);
    free(frame);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_light_block — one LightBlock for the light client (pinned 4001)
 *
 * Decision docs/plans/decisions/2026-10-16-dnac-light-block-rpc.md
 * (APPROVED; B1-B4); Kurultay #25 item 8 (transport = pinned 4001). The
 * wire is specified ONCE in include/nodus/nodus.h beside the client call
 * (nodus_client_dnac_light_block); this comment names where each part
 * comes from, against cometbft @v0.38.26:
 *
 *   height   "h" = 0 → BlockStore.Height(); otherwise h, refused above
 *            the store height (NODUS_ERR_HEIGHT_TOO_HIGH) and below its
 *            base (NODUS_ERR_NOT_FOUND) — rpc/core/env.go:173-191
 *            getHeight, in that order; the reference provider maps the
 *            two refusals to ErrHeightTooHigh / ErrLightBlockNotFound
 *            (light/provider/http/http.go:194-198).
 *   header   BlockMeta.Header (nodus_cmt_bs_load_block_meta) —
 *            rpc/core/blocks.go:159-163.
 *   commit   at the store height the SEEN commit
 *            (nodus_cmt_bs_load_seen_commit), below it the canonical one
 *            from block h+1 (nodus_cmt_bs_load_block_commit) —
 *            blocks.go:166-174.
 *   set      StateStore.LoadValidators(h) (nodus_cmt_ss_load_validators)
 *            — rpc/core/consensus.go:31, at the signed header's own height
 *            as the reference provider asks for it (http.go:84). Sent
 *            whole, not paged (decision item 3; at most CMT_VALSET_MAX).
 *   "lb"     cmt_light_block_encode — tendermint.types.LightBlock
 *            (types.proto:161-164), package 1's codec.
 *
 * Absent (pruned / not held) → NODUS_ERR_NOT_FOUND: a missing BlockMeta,
 * a missing commit, and LoadValidators' ErrNoValSetForHeight (CMT_REJECT,
 * nodus_witness_cmt_store.h:477). A read fault (CMT_FAULT) or an encode
 * failure → NODUS_ERR_INTERNAL_ERROR, never a partial answer.
 *
 * THE BUILD IS A PURE READ: no write, no clock, no cache of its own; the
 * answer is a function of the committed block and state stores. (The finished
 * heights the node keeps ready - "Finished light blocks kept ready" in the
 * header, wallet node list plan 7.3 N-a, departure D5 from decision item B4 -
 * are made by the very same code, lbk_encode_at, by the NODE, once each, when
 * the block above is saved; no request can cause their build.) BOUNDED: the encoder
 * sizes its buffer from cmt_pb_light_block_upper_bound (cmt_light_block.c,
 * encode) and the frame adds only the envelope; a frame above
 * NODUS_MAX_FRAME_TCP is refused INTERNAL. Every large struct is heap.
 *
 * ADMISSION (decision item B4, the step after the measurement; operator
 * decision 2026-10-19, BUGS.md Z-44): one build can replay
 * cmt_validator_set_increment_proposer_priority up to 99,999 times inside
 * nodus_cmt_ss_load_validators, on the witness loop — the loop consensus
 * runs on. The front door still charges this method one unit per session
 * (nodus_server.c, every chain method but dnac_spend), which does not
 * bound the loop: free identities open more sessions. So, in front of the
 * build, ONE node-wide limiter (nodus_witness_light_block_admit) admits at
 * most NODUS_LIGHT_BLOCK_RATE_PER_SEC builds per second, whoever asks;
 * above it the answer is NODUS_ERR_RATE_LIMITED at once, without a store
 * read, and the client goes to another provider. No queue, no cache.
 * The handler reads the node's MONOTONIC wait clock (n->mono, decision
 * 2026-09-30-monotonic-waits.md) for that admission only — the build
 * stays clockless. Node-local: the limiter decides only whether THIS node
 * answers a client now; nothing it reads or keeps reaches a block, the
 * state, a vote or replication, so two nodes disagreeing about it cannot
 * split the chain.
 * ════════════════════════════════════════════════════════════════════ */

_Static_assert(NODUS_LIGHT_BLOCK_RATE_PER_SEC > 0 &&
                   1000000000LL % NODUS_LIGHT_BLOCK_RATE_PER_SEC == 0,
               "the light block interval must be a whole number of ns");

/* The T2 envelope ("t", "y", "q" = "dnac_light_block", "r") plus "h" and
 * the bstr head of "lb": under 100 bytes; 256 leaves headroom. */
#define NODUS_LIGHT_BLOCK_ENVELOPE_MAX 256u

_Static_assert((size_t)NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES +
                   NODUS_LIGHT_BLOCK_ENVELOPE_MAX <
               (size_t)NODUS_MAX_FRAME_TCP,
               "a dnac_light_block reply must fit the tier-2 frame");

/* Record the refusal and return -1 — v3b_fail's logging rule: a node-side
 * fault at WARN, a refusal the client caused only at DEBUG. */
static int lbk_fail(int *err_code, char *err_msg, size_t err_cap,
                    uint64_t h, int code, const char *msg)
{
    *err_code = code;
    snprintf(err_msg, err_cap, "%s", msg);
    if (code == NODUS_ERR_INTERNAL_ERROR)
        QGP_LOG_WARN(LOG_TAG, "dnac_light_block h=%llu: %s",
                     (unsigned long long)h, msg);
    else
        QGP_LOG_DEBUG(LOG_TAG, "dnac_light_block h=%llu: %s",
                      (unsigned long long)h, msg);
    return -1;
}

/* The request: "a": {"h": u64}, "h" exactly once. The refusals are the
 * build's own (PROTOCOL_ERROR). */
static int lbk_decode_height(const uint8_t *payload, size_t len,
                             uint64_t *h_out, int *err_code, char *err_msg,
                             size_t err_cap)
{
    cbor_decoder_t dec;
    size_t         args_count = 0;
    uint64_t       h = 0;
    bool           have_h = false;

    if (decode_args(payload, len, &dec, &args_count) != 0)
        return lbk_fail(err_code, err_msg, err_cap, 0,
                        NODUS_ERR_PROTOCOL_ERROR, "missing args map");
    for (size_t k = 0; k < args_count; k++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type == CBOR_ITEM_END || key.type == CBOR_ITEM_ERROR)
            return lbk_fail(err_code, err_msg, err_cap, 0,
                            NODUS_ERR_PROTOCOL_ERROR, "truncated args map");
        if (key_match(&key, "h")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type != CBOR_ITEM_UINT || have_h)
                return lbk_fail(err_code, err_msg, err_cap, 0,
                                NODUS_ERR_PROTOCOL_ERROR,
                                "height is not one unsigned integer");
            h = val.uint_val;
            have_h = true;
        } else {
            cbor_decode_skip(&dec);
        }
    }
    if (dec.error || !have_h)
        return lbk_fail(err_code, err_msg, err_cap, 0,
                        NODUS_ERR_PROTOCOL_ERROR, "missing or invalid height");
    *h_out = h;
    return 0;
}

/* The identity of a height's header, for the continuity check of the kept
 * blocks: its own block id hash and the hash it names as its predecessor. */
typedef struct {
    uint8_t id[CMT_PB_HASH_MAX];
    size_t  id_len;
    uint8_t last[CMT_PB_HASH_MAX];
    size_t  last_len;
} lbk_ids_t;

/* The LightBlock proto bytes of the resolved height `h` (1 .. bs_height): the
 * three loads and the encode of the build, WITHOUT the request, the frame or
 * the transaction check. Shared by the build and by the kept blocks so that a
 * kept answer is made by the very code the present answer is made by.
 * `ids` may be NULL. On success `*lb_out` is malloc'd (the caller frees). */
static int lbk_encode_at(nodus_cmt_store_t *store, uint64_t h, int64_t bs_height,
                         uint8_t **lb_out, size_t *lb_len_out, lbk_ids_t *ids,
                         int *err_code, char *err_msg, size_t err_cap)
{
    nodus_cmt_block_meta_t *meta = NULL;
    cmt_commit_sig_t       *sigs = NULL;
    cmt_validator_t        *vals_storage = NULL;
    cmt_commit_t            commit;
    cmt_validator_set_t     vals;
    cmt_signed_header_t     sh;
    cmt_light_block_t       lb;
    uint8_t                *lb_bytes = NULL;
    size_t                  lb_len = 0;
    bool                    found = false;
    int                     crc;
    int                     rc = -1;

    *lb_out = NULL;
    *lb_len_out = 0;

    meta         = calloc(1, sizeof(*meta));
    sigs         = calloc(CMT_VALSET_MAX, sizeof(*sigs));
    vals_storage = calloc(CMT_VALSET_MAX, sizeof(*vals_storage));
    if (!meta || !sigs || !vals_storage) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_INTERNAL_ERROR,
                 "allocation failed");
        goto done;
    }

    /* blocks.go:159-163 — the header */
    crc = nodus_cmt_bs_load_block_meta(store, (int64_t)h, meta, &found);
    if (crc != CMT_OK) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_INTERNAL_ERROR,
                 "block meta unreadable");
        goto done;
    }
    if (!found) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_NOT_FOUND,
                 "block not held");
        goto done;
    }

    /* blocks.go:166-174 — the seen commit at the store height, the
     * canonical commit (from block h+1) below it */
    memset(&commit, 0, sizeof(commit));
    if (h == (uint64_t)bs_height)
        crc = nodus_cmt_bs_load_seen_commit(store, (int64_t)h, sigs,
                                            CMT_VALSET_MAX, &commit, &found);
    else
        crc = nodus_cmt_bs_load_block_commit(store, (int64_t)h, sigs,
                                             CMT_VALSET_MAX, &commit, &found);
    if (crc != CMT_OK) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_INTERNAL_ERROR,
                 "commit unreadable");
        goto done;
    }
    if (!found) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_NOT_FOUND,
                 "commit not held");
        goto done;
    }

    /* consensus.go:31 — LoadValidators(h) */
    if (cmt_validator_set_init(&vals, vals_storage, CMT_VALSET_MAX)
        != CMT_OK) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_INTERNAL_ERROR,
                 "validator set init failed");
        goto done;
    }
    crc = nodus_cmt_ss_load_validators(store, (int64_t)h, &vals);
    if (crc == CMT_REJECT) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_NOT_FOUND,
                 "validator set not held");
        goto done;
    }
    if (crc != CMT_OK) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_INTERNAL_ERROR,
                 "validator set unreadable");
        goto done;
    }

    /* the LightBlock proto (types/light.go:65-84 ToProto + Marshal) */
    sh.header        = &meta->header;
    sh.commit        = &commit;
    lb.signed_header = &sh;
    lb.validator_set = &vals;
    /* the wire ceiling (nodus.h) must hold the codec's own bound for a
     * full set — a constant check, so a later change of either is caught
     * here and not by a client refusing a valid block */
    if (cmt_pb_light_block_upper_bound(CMT_VALSET_MAX, CMT_VALSET_MAX) >
        NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_INTERNAL_ERROR,
                 "wire ceiling below the light block bound");
        goto done;
    }
    if (cmt_light_block_encode(&lb, &lb_bytes, &lb_len) != CMT_OK) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_INTERNAL_ERROR,
                 "light block encode failed");
        goto done;
    }
    if (lb_len > NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES) {
        lbk_fail(err_code, err_msg, err_cap, h, NODUS_ERR_INTERNAL_ERROR,
                 "light block exceeds the wire ceiling");
        goto done;
    }

    if (ids) {
        memcpy(ids->id, meta->block_id.hash, sizeof(ids->id));
        ids->id_len = meta->block_id.hash_len;
        memcpy(ids->last, meta->header.last_block_id.hash, sizeof(ids->last));
        ids->last_len = meta->header.last_block_id.hash_len;
    }
    *lb_out = lb_bytes;
    *lb_len_out = lb_len;
    lb_bytes = NULL;
    rc = 0;

done:
    free(lb_bytes);
    free(vals_storage);
    free(sigs);
    free(meta);
    return rc;
}

/* The frame: {"t","y":"r","q","r": {"h": u64, "lb": bstr}}, malloc'd. The
 * ONE encoder of this answer: the build and the kept blocks both use it. */
static int lbk_frame(uint32_t txn_id, uint64_t h, const uint8_t *lb_bytes,
                     size_t lb_len, uint8_t **out, size_t *out_len,
                     int *err_code, char *err_msg, size_t err_cap)
{
    size_t         cap = lb_len + NODUS_LIGHT_BLOCK_ENVELOPE_MAX;
    cbor_encoder_t fe;
    size_t         flen;
    uint8_t       *frame = malloc(cap);

    if (!frame)
        return lbk_fail(err_code, err_msg, err_cap, h,
                        NODUS_ERR_INTERNAL_ERROR, "allocation failed");
    cbor_encoder_init(&fe, frame, cap);
    enc_dnac_response(&fe, txn_id, "dnac_light_block", 2);
    cbor_encode_cstr(&fe, "h");  cbor_encode_uint(&fe, h);
    cbor_encode_cstr(&fe, "lb"); cbor_encode_bstr(&fe, lb_bytes, lb_len);
    flen = cbor_encoder_len(&fe);
    if (flen == 0) {
        free(frame);
        return lbk_fail(err_code, err_msg, err_cap, h,
                        NODUS_ERR_INTERNAL_ERROR, "response buffer overflow");
    }
    *out = frame;
    *out_len = flen;
    return 0;
}

int nodus_witness_light_block_build(nodus_cmt_store_t *store,
                                    const uint8_t *payload, size_t len,
                                    uint32_t txn_id,
                                    uint8_t **out, size_t *out_len,
                                    int *err_code, char *err_msg,
                                    size_t err_cap)
{
    uint64_t h = 0;
    int64_t  bs_height, bs_base;
    uint8_t *lb_bytes = NULL;
    size_t   lb_len = 0;

    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!store || !store->db || !payload || !out || !out_len ||
        !err_code || !err_msg || err_cap == 0)
        return -1;
    *err_code = 0;
    err_msg[0] = '\0';

    if (lbk_decode_height(payload, len, &h, err_code, err_msg, err_cap) != 0)
        return -1;

    /* Only COMMITTED state is an answer (nodus_witness_v3_block_build's
     * rule): an open transaction on the borrowed connection would let the
     * reads below see a block that is not committed yet. */
    if (sqlite3_get_autocommit(store->db) == 0)
        return lbk_fail(err_code, err_msg, err_cap, h,
                        NODUS_ERR_INTERNAL_ERROR,
                        "a ledger transaction is in progress");

    /* rpc/core/env.go:173-191 getHeight, with h = 0 as the nil pointer */
    bs_height = nodus_cmt_bs_height(store);
    bs_base   = nodus_cmt_bs_base(store);
    if (h == 0) {
        if (bs_height <= 0)
            return lbk_fail(err_code, err_msg, err_cap, h,
                            NODUS_ERR_NOT_FOUND, "no block stored");
        h = (uint64_t)bs_height;                       /* env.go:190      */
    } else {
        if (bs_height < 0 || h > (uint64_t)bs_height)  /* env.go:179-182  */
            return lbk_fail(err_code, err_msg, err_cap, h,
                            NODUS_ERR_HEIGHT_TOO_HIGH,
                            "height above the latest stored block");
        if (h < (uint64_t)(bs_base > 0 ? bs_base : 0)) /* env.go:183-187  */
            return lbk_fail(err_code, err_msg, err_cap, h,
                            NODUS_ERR_NOT_FOUND,
                            "height below the lowest stored block");
    }

    if (lbk_encode_at(store, h, bs_height, &lb_bytes, &lb_len, NULL, err_code,
                      err_msg, err_cap) != 0)
        return -1;
    if (lbk_frame(txn_id, h, lb_bytes, lb_len, out, out_len, err_code, err_msg,
                  err_cap) != 0) {
        free(lb_bytes);
        return -1;
    }
    free(lb_bytes);
    return 0;
}

/* ── the kept finished blocks (header: "Finished light blocks kept ready") ── */

/* One kept answer. `frame0` is the complete frame for transaction number 0
 * (one CBOR byte): the frame of another number differs ONLY in the encoding
 * of that number, whose length depends on its value, so a frame is made by
 * splicing the encoded number in (nodus_witness_lb_kept_frame). The first
 * four bytes are checked when the entry is made: map(4), "t", the number. */
struct nodus_lb_kept_entry {
    int64_t   h;
    lbk_ids_t ids;
    uint8_t  *frame0;
    size_t    frame0_len;
};

#define LBK_FRAME_PREFIX 3u      /* map(4), the text "t"                      */
#define LBK_TXN0_LEN     1u      /* the number 0 as one CBOR byte             */

struct nodus_lb_kept {
    const void                *db;      /* the database handle they were built on */
    struct nodus_lb_kept_entry e[NODUS_LB_KEPT_MAX];
};

static void lbk_entry_free(struct nodus_lb_kept_entry *e)
{
    free(e->frame0);
    memset(e, 0, sizeof(*e));
}

static void lbk_clear(struct nodus_lb_kept *k)
{
    for (size_t i = 0; i < NODUS_LB_KEPT_MAX; i++) lbk_entry_free(&k->e[i]);
}

/* The size of the CBOR encoding of the unsigned number `v`. */
static size_t lbk_uint_len(uint32_t v)
{
    return v < 24u ? 1u : v < 256u ? 2u : v < 65536u ? 3u : 5u;
}

int nodus_witness_lb_keep(nodus_witness_t *w, nodus_cmt_store_t *store,
                          bool catching_up)
{
    struct nodus_lb_kept *k;
    int64_t   bs_height, h;
    uint8_t  *lb = NULL, *frame0 = NULL;
    size_t    lb_len = 0, frame0_len = 0;
    lbk_ids_t ids;
    int       ec = 0;
    char      em[96];

    if (!w || !store || !store->db) return 0;
    k = w->lb_kept;
    if (catching_up) {
        /* nothing is kept while the node catches up, and what was kept is
         * dropped: after the catch-up the first block saved starts it anew */
        if (k) lbk_clear(k);
        return 0;
    }
    bs_height = nodus_cmt_bs_height(store);
    /* a replaced database handle: the chain may be another one. Checked FIRST,
     * before the store is found too low to keep anything: what was kept of
     * the old handle must not outlive it. */
    if (k && k->db != (const void *)store->db) {
        lbk_clear(k);
        k->db = store->db;
    }
    if (bs_height < 2) return 0;        /* a finished height needs a block above */
    h = bs_height - 1;

    if (!k) {
        k = calloc(1, sizeof(*k));
        if (!k) return -1;
        k->db = store->db;
        w->lb_kept = k;
    }
    /* keep exactly the newest NODUS_LB_KEPT_MAX finished heights:
     * bs_height - NODUS_LB_KEPT_MAX .. bs_height - 1. An entry above that
     * (the store went back) or below it goes. */
    for (size_t i = 0; i < NODUS_LB_KEPT_MAX; i++) {
        struct nodus_lb_kept_entry *e = &k->e[i];
        if (e->frame0 && (e->h >= bs_height ||
                          e->h < bs_height - (int64_t)NODUS_LB_KEPT_MAX))
            lbk_entry_free(e);
    }
    /* the slot of this height is emptied FIRST: a build that fails leaves it
     * empty, never holding a block of an older chain */
    lbk_entry_free(&k->e[(size_t)(h % (int64_t)NODUS_LB_KEPT_MAX)]);

    if (sqlite3_get_autocommit(store->db) == 0) return -1;   /* not between blocks */
    memset(&ids, 0, sizeof(ids));
    if (lbk_encode_at(store, (uint64_t)h, bs_height, &lb, &lb_len, &ids, &ec, em,
                      sizeof(em)) != 0)
        return -1;
    if (lbk_frame(0, (uint64_t)h, lb, lb_len, &frame0, &frame0_len, &ec, em,
                  sizeof(em)) != 0) {
        free(lb);
        return -1;
    }
    free(lb);
    /* the splice of the transaction number relies on the encoding of the
     * first four bytes; if the encoder ever changes them, nothing is kept */
    if (frame0_len < LBK_FRAME_PREFIX + LBK_TXN0_LEN || frame0[0] != 0xA4 ||
        frame0[1] != 0x61 || frame0[2] != 't' || frame0[3] != 0x00) {
        free(frame0);
        QGP_LOG_WARN(LOG_TAG, "%s", "dnac_light_block: the frame does not "
                     "begin as the kept blocks expect, nothing is kept");
        return -1;
    }
    /* continuity: the store holds one unbroken run of blocks ending at the new
     * height, so what is kept must be an unbroken run ending at it too. The
     * block below must be kept AND be the one this block names as its
     * predecessor; if it is not (a build that failed, a restart, a changed
     * chain), everything that is kept goes: a changed chain cannot leave old
     * blocks behind. Only block 1 has no block below. */
    if (h > 1) {
        const struct nodus_lb_kept_entry *prev =
            &k->e[(size_t)((h - 1) % (int64_t)NODUS_LB_KEPT_MAX)];
        const bool have_prev = prev->frame0 && prev->h == h - 1;
        const bool linked = have_prev && prev->ids.id_len == ids.last_len &&
                            memcmp(prev->ids.id, ids.last, ids.last_len) == 0;
        if (!linked) {
            if (have_prev)
                QGP_LOG_WARN(LOG_TAG, "dnac_light_block: kept block %lld is not "
                             "the predecessor of block %lld, kept blocks dropped",
                             (long long)(h - 1), (long long)h);
            lbk_clear(k);
        }
    }
    {
        struct nodus_lb_kept_entry *e =
            &k->e[(size_t)(h % (int64_t)NODUS_LB_KEPT_MAX)];
        e->h = h;
        e->ids = ids;
        e->frame0 = frame0;
        e->frame0_len = frame0_len;
    }
    return 0;
}

void nodus_witness_lb_keep_after_save(nodus_witness_t *w)
{
    nodus_cmt_node_t *n;
    bool catching_up;

    if (!w || !w->v2_successor) return;
    n = (nodus_cmt_node_t *)w->cmt_node;
    if (!n || !n->store_ready) return;
    /* the check the state-sync-aware jobs use: the reactor still waits for
     * block sync (nodus_witness_v2_shadow.c step, the storage reporter) */
    catching_up = w->cmt_conr && cmt_conr_wait_sync((const cmt_conr_t *)w->cmt_conr);
    if (nodus_witness_lb_keep(w, &n->store, catching_up) != 0)
        QGP_LOG_DEBUG(LOG_TAG, "%s", "dnac_light_block: the newest finished "
                      "height was not kept");
}

/* A request longer than this is not looked at for a kept height: the present
 * way (admission first) answers it. A valid request is under 100 bytes. */
#define LBK_PEEK_MAX_LEN 1024u

const nodus_lb_kept_entry_t *
nodus_witness_lb_kept_find(nodus_witness_t *w, nodus_cmt_store_t *store,
                           const uint8_t *payload, size_t len,
                           uint32_t txn_id, size_t *frame_len)
{
    struct nodus_lb_kept *k;
    uint64_t h = 0;
    int      ec = 0;
    char     em[64];
    int64_t  bs_height, bs_base;
    const struct nodus_lb_kept_entry *e;

    if (!w || !store || !store->db || !payload || len > LBK_PEEK_MAX_LEN)
        return NULL;
    k = w->lb_kept;
    if (!k || k->db != (const void *)store->db) return NULL;
    if (w->cmt_conr && cmt_conr_wait_sync((const cmt_conr_t *)w->cmt_conr))
        return NULL;
    /* a malformed request is not a kept request: the present way refuses it
     * with its own message (lbk_decode_height logs at DEBUG only) */
    if (lbk_decode_height(payload, len, &h, &ec, em, sizeof(em)) != 0 || h == 0)
        return NULL;
    bs_height = nodus_cmt_bs_height(store);
    bs_base   = nodus_cmt_bs_base(store);
    /* only a FINISHED height inside the store: the newest height (its seen
     * commit differs) and a pruned one are answered by the present way */
    if (bs_height < 2 || h >= (uint64_t)bs_height ||
        h < (uint64_t)(bs_base > 0 ? bs_base : 0))
        return NULL;
    e = &k->e[h % NODUS_LB_KEPT_MAX];
    if (!e->frame0 || e->h != (int64_t)h) return NULL;
    if (frame_len)
        *frame_len = e->frame0_len - LBK_TXN0_LEN + lbk_uint_len(txn_id);
    return e;
}

int nodus_witness_lb_kept_frame(const nodus_lb_kept_entry_t *e,
                                uint32_t txn_id, uint8_t **out, size_t *out_len)
{
    cbor_encoder_t enc;
    uint8_t        num[8];
    size_t         nlen, flen;
    uint8_t       *frame;

    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!e || !e->frame0 || !out || !out_len) return -1;
    cbor_encoder_init(&enc, num, sizeof(num));
    cbor_encode_uint(&enc, txn_id);
    nlen = cbor_encoder_len(&enc);
    if (nlen == 0 || nlen != lbk_uint_len(txn_id)) return -1;
    flen = e->frame0_len - LBK_TXN0_LEN + nlen;
    frame = malloc(flen);
    if (!frame) return -1;
    memcpy(frame, e->frame0, LBK_FRAME_PREFIX);
    memcpy(frame + LBK_FRAME_PREFIX, num, nlen);
    memcpy(frame + LBK_FRAME_PREFIX + nlen,
           e->frame0 + LBK_FRAME_PREFIX + LBK_TXN0_LEN,
           e->frame0_len - LBK_FRAME_PREFIX - LBK_TXN0_LEN);
    *out = frame;
    *out_len = flen;
    return 0;
}

uint64_t nodus_witness_lb_kept_height(const nodus_lb_kept_entry_t *e)
{
    return e ? (uint64_t)e->h : 0;
}

size_t nodus_witness_lb_kept_count(const nodus_witness_t *w)
{
    size_t n = 0;
    if (!w || !w->lb_kept) return 0;
    for (size_t i = 0; i < NODUS_LB_KEPT_MAX; i++)
        if (w->lb_kept->e[i].frame0) n++;
    return n;
}

void nodus_witness_lb_kept_free(nodus_witness_t *w)
{
    if (!w || !w->lb_kept) return;
    lbk_clear(w->lb_kept);
    free(w->lb_kept);
    w->lb_kept = NULL;
}

/* The bucket in its GCRA form (theoretical arrival time): `tat_ns` is the
 * instant at which the bucket would be full again. A request at `now` is
 * admitted while that instant lies at most RATE - 1 intervals ahead —
 * i.e. while at least one of the RATE tokens is left — and moves it one
 * interval on; a refusal changes nothing. A zeroed limiter is a full
 * bucket. Integer nanoseconds only: no rounding, and progress shorter
 * than one interval is kept, not lost. */
bool nodus_witness_light_block_admit(nodus_light_block_limiter_t *lim,
                                     int64_t now_ns)
{
    /* tat never runs more than RATE intervals past `now`; one more keeps
     * `tat + interval` representable */
    const int64_t horizon = (int64_t)(NODUS_LIGHT_BLOCK_RATE_PER_SEC + 1) *
                            NODUS_LIGHT_BLOCK_INTERVAL_NS;
    int64_t       tat;

    if (!lim || now_ns < 0 || now_ns > INT64_MAX - horizon)
        return false;
    tat = lim->tat_ns > now_ns ? lim->tat_ns : now_ns;
    if (tat - now_ns > (int64_t)(NODUS_LIGHT_BLOCK_RATE_PER_SEC - 1) *
                           NODUS_LIGHT_BLOCK_INTERVAL_NS)
        return false;
    lim->tat_ns = tat + NODUS_LIGHT_BLOCK_INTERVAL_NS;
    return true;
}

int nodus_witness_light_block_serve(nodus_light_block_limiter_t *lim,
                                    int64_t now_ns,
                                    nodus_cmt_store_t *store,
                                    const uint8_t *payload, size_t len,
                                    uint32_t txn_id,
                                    uint8_t **out, size_t *out_len,
                                    int *err_code, char *err_msg,
                                    size_t err_cap)
{
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!lim || !out || !out_len || !err_code || !err_msg || err_cap == 0)
        return -1;
    /* admission FIRST: a refused request reaches no store and no decode */
    if (!nodus_witness_light_block_admit(lim, now_ns))
        return lbk_fail(err_code, err_msg, err_cap, 0,
                        NODUS_ERR_RATE_LIMITED,
                        "light block rate limit reached, ask another node");
    return nodus_witness_light_block_build(store, payload, len, txn_id, out,
                                           out_len, err_code, err_msg,
                                           err_cap);
}

/* The node's ONE limiter: node-wide, whoever asks (file comment above).
 * Read and written only by handle_dnac_light_block, which runs on the
 * witness loop (nodus_witness.c, the sole nodus_witness_handle_dnac call
 * site) — one thread, one witness per process in split and combined mode
 * alike. Zero = a full bucket. */
static nodus_light_block_limiter_t g_light_block_limiter;

/* Request:  "a": {"h": u64}
 * Response: the frame nodus_witness_light_block_build encodes; an error
 *           reply when it refuses, NODUS_ERR_RATE_LIMITED when the node's
 *           limiter refuses first. */
static void handle_dnac_light_block(nodus_witness_t *w,
                                    struct nodus_tcp_conn *conn,
                                    const uint8_t *payload, size_t len,
                                    uint32_t txn_id)
{
    nodus_cmt_node_t *n = (nodus_cmt_node_t *)w->cmt_node;
    uint8_t *frame = NULL;
    size_t   frame_len = 0;
    int      ecode = 0;
    char     emsg[128];
    int64_t  now_ns = 0;

    if (!w->v2_successor || !n || !n->store_ready) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "this node serves no version-3 chain");
        return;
    }
    /* The wait clock, never the wall clock: admission is node-local
     * scheduling. A clock fault refuses without touching the limiter or
     * the store (never the silent 0 that would read as "long ago"). */
    if (!n->mono || n->mono(n->mono_ctx, &now_ns) != CMT_OK) {
        QGP_LOG_WARN(LOG_TAG, "%s", "dnac_light_block: monotonic clock "
                     "unreadable, request refused");
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "internal error");
        return;
    }
    /* A finished height that is KEPT (N-a, wallet node list plan 7.3): the
     * answer is in memory and costs no build, so it is outside the node-wide
     * 4 builds. A member is admitted by its own limits as for any request
     * (3 a second, 1 for each key); a stranger only by bytes (N-b, N-e): the
     * frame's exact size is charged before it is sent. What is not kept (the
     * newest height, a height below the newest 32, a malformed request) takes
     * the present way below, unchanged. */
    {
        size_t kept_len = 0;
        const nodus_lb_kept_entry_t *kept =
            nodus_witness_lb_kept_find(w, &n->store, payload, len, txn_id,
                                       &kept_len);
        if (kept) {
            if (!nodus_witness_admit_kept(w, conn, txn_id, kept_len, NULL))
                return;
            if (nodus_witness_lb_kept_frame(kept, txn_id, &frame, &frame_len)
                != 0) {
                send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                           "internal error");
                return;
            }
            nodus_read_reply_send(conn, frame, frame_len);
            free(frame);
            return;
        }
    }
    /* Package 3 (plan §5.11): the members' part, the strangers' part and the
     * member's own limit, counted by its key. For a stranger also the byte
     * limit and the share of its address (wallet node list plan 7.3 N-b, N-e):
     * a request they refuse starts no build. Inside the node-wide total
     * below, which is unchanged (decision B4): a refusal comes before any
     * read of the store. */
    nodus_adm_charge_t charge;
    if (!nodus_witness_admit_request_ex(w, conn, NODUS_ADM_LIGHT_BLOCK, txn_id,
                                        NULL, &charge))
        return;
    if (nodus_witness_light_block_serve(&g_light_block_limiter, now_ns,
                                        &n->store, payload, len, txn_id,
                                        &frame, &frame_len, &ecode, emsg,
                                        sizeof(emsg)) != 0) {
        send_error(conn, txn_id, ecode ? ecode : NODUS_ERR_INTERNAL_ERROR,
                   ecode ? emsg : "internal error");
        return;
    }
    {
        /* The answer's size is known only now: a stranger is charged after
         * the build, for the bytes that were SENT (a send that failed is
         * charged nothing). The admission let it in while the byte bucket
         * held anything, so a stranger gets at most the limit plus this one
         * answer. The address is charged only if the admission served the
         * request within its share (`charge`, handed back by the admission:
         * the address is not asked for a second time). */
        const int sent = nodus_read_reply_send(conn, frame, frame_len);
        free(frame);
        if (sent == 0 && charge.stranger)
            nodus_witness_adm_charge(w, charge.addr_set ? &charge.addr : NULL,
                                     frame_len);
    }
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_light_evidence — the evidence submission method (HF-10 WP2, plan
 * §5.4, P-17; contract in nodus_witness_handlers.h). Runs on the witness
 * loop like dnac_light_block. A submission costs up to two full commit
 * verifications, so the node-wide limiter sits in front of EVERY decode
 * and read. Intake never returns the FAULT class and never blames the
 * sender for "cannot judge" (revision 2, A-1): the pool maps a local read
 * failure to DEFER.
 * ════════════════════════════════════════════════════════════════════ */

#define NODUS_EVIDENCE_ENVELOPE_MAX 128

_Static_assert(NODUS_EVIDENCE_SUBMIT_RATE_PER_SEC > 0 &&
                   1000000000LL % NODUS_EVIDENCE_SUBMIT_RATE_PER_SEC == 0,
               "the evidence interval must be a whole number of nanoseconds");

_Static_assert(NODUS_EVIDENCE_CONN_RATE_PER_SEC > 0 &&
                   1000000000LL % NODUS_EVIDENCE_CONN_RATE_PER_SEC == 0,
               "the connection interval must be a whole number of nanoseconds");

/* The same GCRA bucket as nodus_witness_light_block_admit, for a rate. */
static bool evidence_gcra(nodus_evidence_limiter_t *lim, int64_t now_ns,
                          int64_t rate, int64_t interval)
{
    const int64_t horizon = (rate + 1) * interval;
    int64_t       tat;

    if (!lim || now_ns < 0 || now_ns > INT64_MAX - horizon)
        return false;
    tat = lim->tat_ns > now_ns ? lim->tat_ns : now_ns;
    if (tat - now_ns > (rate - 1) * interval)
        return false;
    lim->tat_ns = tat + interval;
    return true;
}

bool nodus_witness_evidence_admit(nodus_evidence_limiter_t *lim, int64_t now_ns)
{
    return evidence_gcra(lim, now_ns, NODUS_EVIDENCE_SUBMIT_RATE_PER_SEC,
                         NODUS_EVIDENCE_SUBMIT_INTERVAL_NS);
}

bool nodus_witness_evidence_conn_admit(nodus_evidence_limiter_t *lim,
                                       int64_t now_ns)
{
    return evidence_gcra(lim, now_ns, NODUS_EVIDENCE_CONN_RATE_PER_SEC,
                         NODUS_EVIDENCE_CONN_INTERVAL_NS);
}

static int evs_fail(int *err_code, char *err_msg, size_t err_cap, int code,
                    const char *msg)
{
    *err_code = code;
    snprintf(err_msg, err_cap, "%s", msg);
    if (code == NODUS_ERR_INTERNAL_ERROR)
        QGP_LOG_WARN(LOG_TAG, "dnac_light_evidence: %s", msg);
    else
        QGP_LOG_DEBUG(LOG_TAG, "dnac_light_evidence: %s", msg);
    return -1;
}

int nodus_witness_evidence_submit(nodus_evidence_limiter_t *conn_lim,
                                  nodus_evidence_limiter_t *lim,
                                  int64_t now_ns, cmt_evpool_t *pool,
                                  const uint8_t *payload, size_t len,
                                  uint32_t txn_id,
                                  uint8_t **out, size_t *out_len,
                                  int *err_code, char *err_msg,
                                  size_t err_cap)
{
    cbor_decoder_t    dec;
    size_t            args_count = 0;
    const uint8_t    *ev_bytes = NULL;
    size_t            ev_len = 0;
    bool              have_ev = false;
    cmt_pb_evidence_t item;
    uint8_t          *frame;
    cbor_encoder_t    fe;
    size_t            flen;
    int               result = CMT_EVPOOL_ADD_DEFER, rc;

    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!conn_lim || !lim || !out || !out_len || !err_code ||
        !err_msg || err_cap == 0)
        return -1;
    *err_code = 0;
    err_msg[0] = '\0';
    /* the PER-CONNECTION bucket FIRST: a refused request reaches no decode
     * and no store. The node-wide token is NOT taken here: it is taken
     * below, only for a valid, new item (the commit verification it
     * guards), so malformed or duplicate submissions cannot spend it. */
    if (!nodus_witness_evidence_conn_admit(conn_lim, now_ns))
        return evs_fail(err_code, err_msg, err_cap, NODUS_ERR_RATE_LIMITED,
                        "evidence submission rate limit reached, ask another node");
    if (!pool)
        return evs_fail(err_code, err_msg, err_cap, NODUS_ERR_NOT_FOUND,
                        "this node serves no evidence submission");
    if (decode_args(payload, len, &dec, &args_count) != 0)
        return evs_fail(err_code, err_msg, err_cap, NODUS_ERR_PROTOCOL_ERROR,
                        "missing args map");
    for (size_t k = 0; k < args_count; k++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type == CBOR_ITEM_END || key.type == CBOR_ITEM_ERROR)
            return evs_fail(err_code, err_msg, err_cap,
                            NODUS_ERR_PROTOCOL_ERROR, "truncated args map");
        if (key_match(&key, "ev")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type != CBOR_ITEM_BSTR || have_ev || val.bstr.len == 0 ||
                val.bstr.len > CMT_EVR_MAX_MSG_BYTES)
                return evs_fail(err_code, err_msg, err_cap,
                                NODUS_ERR_PROTOCOL_ERROR,
                                "ev is not one evidence body");
            ev_bytes = val.bstr.ptr;
            ev_len = val.bstr.len;
            have_ev = true;
        } else {
            cbor_decode_skip(&dec);
        }
    }
    if (dec.error || !have_ev)
        return evs_fail(err_code, err_msg, err_cap, NODUS_ERR_PROTOCOL_ERROR,
                        "missing or invalid evidence");

    /* ValidateBasic (cheap) before the pool: a body that does not decode
     * or is not valid in itself is the sender's fault, not "cannot judge" */
    cmt_pb_evidence_init(&item);
    item.has_light_client_attack_evidence = true;
    item.light_client_attack_evidence.data = ev_bytes;
    item.light_client_attack_evidence.len  = ev_len;
    rc = cmt_evidence_item_validate(&item);
    if (rc != CMT_OK && rc != CMT_FAULT)
        return evs_fail(err_code, err_msg, err_cap, NODUS_ERR_PROTOCOL_ERROR,
                        "the evidence is not valid");

    /* Intake never returns the FAULT class (plan rev 2 A-1): a LOCAL fault
     * (allocation, store) answers "deferred" (st 2), never an error frame
     * that blames the node or the sender. */
    if (rc == CMT_FAULT) {
        result = CMT_EVPOOL_ADD_DEFER;
    } else {
        /* the cheap pool checks: an inert node, an item already pending /
         * committed, and every refusal or "not yet" that needs no signature
         * (expiry, heights, the stored header's time) are answered without
         * spending the node-wide token */
        int pre = CMT_EVPOOL_PRE_FRESH;

        if (cmt_evpool_precheck(pool, &item, &pre) != CMT_OK) {
            result = CMT_EVPOOL_ADD_DEFER;
        } else if (pre == CMT_EVPOOL_PRE_INVALID) {
            result = CMT_EVPOOL_ADD_INVALID;
        } else if (pre == CMT_EVPOOL_PRE_DEFER) {
            result = CMT_EVPOOL_ADD_DEFER;
        } else if (pre == CMT_EVPOOL_PRE_FRESH) {
            if (!nodus_witness_evidence_admit(lim, now_ns))
                return evs_fail(err_code, err_msg, err_cap,
                                NODUS_ERR_RATE_LIMITED,
                                "evidence verification budget reached, "
                                "ask another node");
            if (cmt_evpool_add_evidence(pool, &item, &result) != CMT_OK)
                result = CMT_EVPOOL_ADD_DEFER;
        } else {
            result = CMT_EVPOOL_ADD_OK;       /* inert or already known */
        }
    }
    /* the pool answers ADD_OK / INVALID / DEFER; nothing else reaches the caller */
    frame = (uint8_t *)malloc(NODUS_EVIDENCE_ENVELOPE_MAX);
    if (!frame)
        return evs_fail(err_code, err_msg, err_cap, NODUS_ERR_INTERNAL_ERROR,
                        "allocation failed");
    cbor_encoder_init(&fe, frame, NODUS_EVIDENCE_ENVELOPE_MAX);
    enc_dnac_response(&fe, txn_id, "dnac_light_evidence", 1);
    cbor_encode_cstr(&fe, "st");
    cbor_encode_uint(&fe, (uint64_t)result);
    flen = cbor_encoder_len(&fe);
    if (flen == 0) {
        free(frame);
        return evs_fail(err_code, err_msg, err_cap, NODUS_ERR_INTERNAL_ERROR,
                        "response buffer overflow");
    }
    *out = frame;
    *out_len = flen;
    return 0;
}

static nodus_evidence_limiter_t g_evidence_limiter;

/* The per-connection bucket lives in the connection object itself
 * (nodus_tcp_conn_t.evidence_tat_ns): it is created zeroed (a full bucket)
 * with the connection and freed with it. The transport's per-IP connection
 * cap (NODUS_MAX_CONNS_PER_IP) bounds how many buckets one IP holds. */

int nodus_witness_evidence_submit_conn(struct nodus_tcp_conn *conn,
                                       int64_t now_ns, cmt_evpool_t *pool,
                                       const uint8_t *payload, size_t len,
                                       uint32_t txn_id,
                                       uint8_t **out, size_t *out_len,
                                       int *err_code, char *err_msg,
                                       size_t err_cap)
{
    nodus_evidence_limiter_t conn_lim;
    int                      rc;

    if (!conn)
        return -1;
    conn_lim.tat_ns = conn->evidence_tat_ns;
    rc = nodus_witness_evidence_submit(&conn_lim, &g_evidence_limiter, now_ns, pool,
                                       payload, len, txn_id, out, out_len,
                                       err_code, err_msg, err_cap);
    conn->evidence_tat_ns = conn_lim.tat_ns;   /* the bucket lives in conn */
    return rc;
}

static void handle_dnac_light_evidence(nodus_witness_t *w,
                                       struct nodus_tcp_conn *conn,
                                       const uint8_t *payload, size_t len,
                                       uint32_t txn_id)
{
    nodus_cmt_node_t *n = (nodus_cmt_node_t *)w->cmt_node;
    uint8_t *frame = NULL;
    size_t   frame_len = 0;
    int      ecode = 0;
    char     emsg[128];
    int64_t  now_ns = 0;
    int      rc_sub;

    if (!w->v2_successor || !n || !n->store_ready) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "this node serves no version-3 chain");
        return;
    }
    /* the wait clock, never the wall clock (the light block's rule) */
    if (!n->mono || n->mono(n->mono_ctx, &now_ns) != CMT_OK) {
        QGP_LOG_WARN(LOG_TAG, "%s", "dnac_light_evidence: monotonic clock "
                     "unreadable, request refused");
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "internal error");
        return;
    }
    rc_sub = nodus_witness_evidence_submit_conn(
        conn, now_ns, n->evbind ? &n->evbind->pool : NULL, payload, len,
        txn_id, &frame, &frame_len, &ecode, emsg, sizeof(emsg));
    if (rc_sub != 0) {
        send_error(conn, txn_id, ecode ? ecode : NODUS_ERR_INTERNAL_ERROR,
                   ecode ? emsg : "internal error");
        return;
    }
    nodus_tcp_send(conn, frame, frame_len);
    free(frame);
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_state_proof - the batch proof and the composition proof to the
 * AppHash (HF-9 WP6, plan docs/plans/approved/2026-11-04-hf9.md §10)
 *
 * Wire: include/nodus/nodus.h (nodus_dnac_state_proof_*). The build runs on a
 * READER THREAD with a private read-only connection (the operator's decision
 * 1b, docs/plans/decisions/2026-10-14-kurultay-20-summary.md:92-108), never
 * on this loop; the loop only decodes, admits (one node-wide limiter) and
 * hands over, and the finished answer is sent from nodus_witness_tick
 * (nodus_witness_state_proof.h). The production build starts the service with
 * compiled limits (light storage plan §5.11,
 * NODUS_STATE_PROOF_PRODUCTION_ENABLED); while it does not run, every request
 * here is answered NODUS_ERR_RATE_LIMITED at once, before any read.
 * While it runs, a request is admitted by class first (members' part, the
 * member's own limit, the reader a stranger may not take). Without the EVM
 * build there are no tries: NODUS_ERR_NOT_FOUND.
 * ════════════════════════════════════════════════════════════════════ */

static void handle_dnac_state_proof(nodus_witness_t *w,
                                    struct nodus_tcp_conn *conn,
                                    const uint8_t *payload, size_t len,
                                    uint32_t txn_id)
{
#ifdef NODUS_EVM_ENABLED
    int64_t  now_ns = 0;
    unsigned keep_idle = 0;
    bool     member = false;
    nodus_adm_charge_t charge;
    memset(&charge, 0, sizeof(charge));
    if (nodus_witness_state_proof_enabled(w)) {
        /* the node's MONOTONIC wait clock, for the admission only (the light
         * block's rule); a clock fault refuses without touching the limiter */
        nodus_cmt_node_t *n = (nodus_cmt_node_t *)w->cmt_node;
        if (!n || !n->mono || n->mono(n->mono_ctx, &now_ns) != CMT_OK) {
            QGP_LOG_WARN(LOG_TAG, "%s", "dnac_state_proof: monotonic clock "
                         "unreadable, request refused");
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "internal error");
            return;
        }
        /* Package 3 (plan §5.11): the members' part, the member's own
         * limit, and the reader a stranger may not take - before the
         * request is even decoded. For a stranger also the byte limit and
         * the share of its address (wallet node list plan 7.3 N-b, N-e). The
         * service's own node-wide limiter below stays the total. The size of
         * the answer is known only when a reader has built it: the service
         * charges a stranger's answer to the byte limit when it delivers it
         * on this loop (nodus_witness_state_proof_poll). */
        if (!nodus_witness_admit_request_ex(w, conn, NODUS_ADM_PROOF, txn_id,
                                            &member, &charge))
            return;
        if (!member)
            keep_idle = nodus_witness_stranger_reader_reserve(w);
    }
    nodus_witness_state_proof_handle_charge(w, conn, payload, len, txn_id,
                                            now_ns, keep_idle, &charge);
#else
    (void)w; (void)payload; (void)len;
    send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
               "this build has no state proofs");
#endif
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_hf9_shadow - the shadow run's log row (HF-9 WP5, plan
 * docs/plans/approved/2026-11-04-hf9.md §11; hf9_shadow_diff.sh compares
 * it across the nodes)
 *
 * Request:  "a": {"h": u64}   the height; 0 = the newest logged row
 * Response: "r": {"st": u64   the shadow status (nodus_witness_v2_shadow.h:
 *                              0 stopped, 1 running, 2 faulted, 255 never
 *                              seeded),
 *                 "found": bool,
 *                 and, only when found: "h": u64 the row's height,
 *                 "l1".."l8": bstr 64 the eight shadow leg roots,
 *                 "core","stor","sys","glob": bstr 64 CORE v4', STOR v3',
 *                 SYS v7', GLOBAL v2'}
 * A node-local read of node-local rows: no root, verdict, vote or block
 * reads them. One primary-key read, so no limiter (the light block's
 * limiter guards a multi-megabyte read). Without the EVM build the node has
 * no shadow run: NODUS_ERR_NOT_FOUND.
 * ════════════════════════════════════════════════════════════════════ */

static void handle_dnac_hf9_shadow(nodus_witness_t *w,
                                   struct nodus_tcp_conn *conn,
                                   const uint8_t *payload, size_t len,
                                   uint32_t txn_id)
{
#ifdef NODUS_EVM_ENABLED
    cbor_decoder_t dec;
    size_t         args_count = 0;
    uint64_t       h = 0;
    bool           have_h = false;
    if (decode_args(payload, len, &dec, &args_count) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR, "missing args map");
        return;
    }
    for (size_t k = 0; k < args_count; k++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type == CBOR_ITEM_END || key.type == CBOR_ITEM_ERROR) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "truncated args map");
            return;
        }
        if (key_match(&key, "h")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type != CBOR_ITEM_UINT || have_h) {
                send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                           "height is not one unsigned integer");
                return;
            }
            h = val.uint_val;
            have_h = true;
        } else {
            cbor_decode_skip(&dec);
        }
    }
    if (dec.error || !have_h) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid height");
        return;
    }
    if (!w->db || sqlite3_get_autocommit(w->db) == 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "a ledger transaction is in progress");
        return;
    }
    int st = NODUS_V2_SHADOW_NONE;
    if (nodus_witness_v2_shadow_status(w, &st) != 0) {
        /* the table is created by the schema; a fault is the node's */
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "the shadow status is unreadable");
        return;
    }
    nodus_v2_shadow_log_t row;
    int found = nodus_witness_v2_shadow_log_read(w, h, &row);
    if (found < 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "the shadow log is unreadable");
        return;
    }
    /* header ~40 + st/found ~14 + h ~12 + 12 x (key <= 6 + 66) = ~930; the
     * buffer leaves headroom and an overflow still fails closed (rlen 0) */
    uint8_t buf[1536];
    cbor_encoder_t enc;
    static const char *const LEG_KEYS[8] = {
        "l1", "l2", "l3", "l4", "l5", "l6", "l7", "l8"
    };
    cbor_encoder_init(&enc, buf, sizeof(buf));
    enc_dnac_response(&enc, txn_id, "dnac_hf9_shadow", found ? 15 : 2);
    cbor_encode_cstr(&enc, "st");
    cbor_encode_uint(&enc, st == NODUS_V2_SHADOW_NONE
                               ? NODUS_DNAC_HF9_SHADOW_NONE : (uint64_t)st);
    cbor_encode_cstr(&enc, "found");
    cbor_encode_bool(&enc, found == 1);
    if (found == 1) {
        cbor_encode_cstr(&enc, "h");
        cbor_encode_uint(&enc, row.height);
        for (int i = 0; i < 8; i++) {
            cbor_encode_cstr(&enc, LEG_KEYS[i]);
            cbor_encode_bstr(&enc, row.leg[i], 64);
        }
        cbor_encode_cstr(&enc, "core"); cbor_encode_bstr(&enc, row.core, 64);
        cbor_encode_cstr(&enc, "stor"); cbor_encode_bstr(&enc, row.stor, 64);
        cbor_encode_cstr(&enc, "sys");  cbor_encode_bstr(&enc, row.sys, 64);
        cbor_encode_cstr(&enc, "glob"); cbor_encode_bstr(&enc, row.glob, 64);
    }
    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) nodus_tcp_send(conn, buf, rlen);
    else send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
#else
    (void)w; (void)payload; (void)len;
    send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
               "this build has no shadow run");
#endif
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_cc_collect — the node-side governance approval collection
 * (decision docs/plans/decisions/2026-09-26-cc-approval-via-own-node.md)
 *
 * Request:  "a": {"e": bstr — the pre-auth SYSTEM-governance envelope,
 *                  <= NODUS_T3_CC_APPR_E_MAX}
 * Response: "r": {"res": [ one entry per seat but this node's own ]}
 *           (nodus_witness_chain_config.c cc_collect_encode_reply) — sent
 *           when every asked seat answered or NODUS_CC_COLLECT_DEADLINE_MS
 *           passed; an error reply at once when the request is refused.
 *
 * Reached from nodus_server.c with the requesting session's identity —
 * the only dnac_* method that receives it (it is served to this node's
 * own identity only, decision (2)).
 * ════════════════════════════════════════════════════════════════════ */

void nodus_witness_handle_cc_collect(nodus_witness_t *w,
                                     struct nodus_tcp_conn *conn,
                                     const uint8_t client_pk[NODUS_PK_BYTES],
                                     const uint8_t token[NODUS_SESSION_TOKEN_LEN],
                                     const uint8_t *payload, size_t len,
                                     uint32_t txn_id) {
    if (!w || !conn || !client_pk || !token || !payload) return;

    cbor_decoder_t dec;
    size_t args_count;
    if (decode_args(payload, len, &dec, &args_count) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR, "missing args map");
        return;
    }
    const uint8_t *e = NULL;
    size_t e_len = 0;
    for (size_t i = 0; i < args_count; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key_match(&key, "e")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_BSTR) {
                e = val.bstr.ptr;
                e_len = val.bstr.len;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }
    if (!e || e_len == 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR, "missing e");
        return;
    }
    if (e_len > NODUS_T3_CC_APPR_E_MAX) {
        send_error(conn, txn_id, NODUS_ERR_TOO_LARGE, "envelope too large");
        return;
    }

    char err[160] = "";
    if (nodus_witness_cc_collect_start(w, client_pk, token, txn_id, e, e_len,
                                       nodus_p2p_mono_ns(NULL) / 1000000,
                                       err, sizeof(err)) != 0) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   err[0] ? err : "approval collection refused");
    }
}

/* ════════════════════════════════════════════════════════════════════
 * Nodus EVM §18 — the EVM read RPC (design docs/plans/2026-10-04-nodus-evm-chain-
 * integration-design.md rev 3 §18; §8 rev 4 for the simulation bound).
 *
 * Every method answers from THIS node's COMMITTED tip state, read-only;
 * every reply's "h" is the committed tip EXCEPT evm_receipt's and each
 * evm_logs entry's, which are the INCLUSION height (the receipt's item
 * index "x" — the item's position in the decided block's tx list, claims
 * and undecodable items counted (red-team 1 F12) — and its digest "dg"
 * are meaningful only against the block
 * that holds them, and "dg" is bound by the NEXT block's
 * LastResultsHash — §7). Node-local; nothing here enters block validity.
 * The EVM domain must be ACTIVE in the registry (nodus_witness_v2_
 * runtime_for, require_active) — otherwise NOT_FOUND "the EVM domain is
 * not active". A build without the EVM runtime (the messenger tree,
 * Windows) answers every evm_* "not compiled into this build".
 *
 *   evm_account {a:addr32} → {n, b:bstr32, ch:bstr32, cs, h}
 *       (no account: n 0, b 0, ch keccak256(""), cs 0)
 *   evm_code    {a}        → {c:bstr, h}
 *   evm_storage {a, k:bstr32} → {v:bstr32, h}
 *   evm_call    {f:addr32, t?:addr32 (absent = CREATE), v?:bstr32,
 *                d:bstr, g?:u64 (absent = NODUS_RT_EVM_TX_GAS_CAP)}
 *                          → {s:0/1, o:bstr, gu, h}
 *       o = return data, or the REVERT data when s = 0 (a stored
 *       receipt of a failed transaction carries no output — §4 — so this
 *       is where a revert reason is read); gu = what a receipt would say
 *       (the engine's gas on success, the gas limit on failure — §4).
 *       A call refused BEFORE execution (nonce / value > balance /
 *       intrinsic gas / EIP-3607) is a PROTOCOL_ERROR reply, not s = 0.
 *   evm_estimate = evm_call + {ge, ue, fe}:
 *       ge — the smallest gas_limit that succeeds, by BINARY SEARCH over
 *            [engine gas used, g]: the engine's own figure is tried first;
 *            otherwise at most EVM_EST_MAX_PROBES further simulations,
 *            stopping when the interval is within 1/64 of its upper end
 *            (the EIP-150 63/64 retention is the usual reason the engine
 *            figure alone fails) — ge is the smallest SUCCESSFUL limit
 *            seen. On a failure at g, ge = g (nothing succeeds to search).
 *       ue — res_max_total_units for the REFERENCE SHAPE
 *            (client/nodus_v2_evm.h nodus_v2_evm_ref_units: one funding
 *            input, one change output, the default effect declaration, no
 *            access list) at ge, + the logical reads the run at ge made ×
 *            w_read of the generation's SYSTEM policy. A client building
 *            another shape takes the read units as ue − ref_units(same op,
 *            data length, ge) and adds them to its own minimum.
 *       fe — max(floor, ue × GAS_PRICE_RAW_PER_UNIT at tip + 1), floor =
 *            max(DNAC_MIN_FEE_RAW, NODUS_W_BASE_TX_FEE) (rtn_evmfund_exec).
 *       NOT modelled: a success stream over the envelope's effect
 *       declaration (the paid failure path, §4) — a call has none.
 *   evm_receipt {i:bstr64 intent_id} → {h (inclusion), x, s, op, gu,
 *       cr? (a successful CREATE), o, logs:[{a, t:[bstr32], d}],
 *       wd:bstr32, tk:[bstr64], dg:bstr64} — or {} when this node has no
 *       receipt for it. The stored bytes are re-hashed and must equal the
 *       stored digest (a mismatch is an INTERNAL_ERROR, never an answer).
 *   evm_logs {fh, th, a?, t0..t3?, lim, c?:[h, x, li]} →
 *       {logs:[{h, x, li, a, t, d, i}], more:bool, c?:[h, x, li]};
 *       th >= fh, th − fh < 10 000 (at most 10 000 blocks),
 *       1 <= lim <= 1000; ordered (height, item index, log index). The
 *       request's "c" resumes a scan (fh <= c.h <= th; the cursor a
 *       previous reply returned); without it the scan starts at (fh, 0,
 *       0). A CURSOR SCAN (nodus_witness_evm_logs_scan, v2_schema.h):
 *       index-ordered, at most EVM_LOGS_MAX_EXAMINED rows EXAMINED per
 *       request (matches or not), the reply estimate stops at
 *       EVM_LOGS_REPLY_BUDGET bytes past the first log, every examined
 *       row and returned byte charged to the work budget below. A reply
 *       that stops before th (lim reached, a bound, the budget) carries
 *       more = true AND "c" — the first position not yet examined; a
 *       reply with more = true may hold no log (the bound was spent on
 *       non-matching rows) — ask again from "c". Resuming from "c" skips
 *       no match and repeats none.
 *   evm_ticket {id:bstr64} → {p:bool, amt, dst:bstr64} (p false: no such
 *       pending ticket — never existed or already redeemed; amt 0, dst 0).
 *
 * WORK BOUND (§8 rev 4 / §18 rev 5, red-team 1 F4: no clock is read): the
 * handlers run INLINE on the witness's one event loop (dnac_spend's
 * CheckTx is inline too) — a request runs to completion before the loop
 * serves anything else, consensus messages included. ONE per-HEIGHT gas
 * budget (NODUS_RT_EVM_SIM_GAS_PER_HEIGHT) covers EVERY evm_* read: it
 * belongs to the committed tip height and resets when the tip moves. Inside
 * it every client ADDRESS has its own share (EVM_SESSION_GAS_PER_HEIGHT; the
 * core names the address in the ipc_hello of each session socket): a request
 * is charged to both and refused when either has too little, so one client
 * that really consumes work cannot use the whole budget by opening sessions
 * and RATE_LIMIT everyone else (BUGS.md Z-37).
 *   - every request that passes the gate pays EVM_RPC_BASE_GAS (one
 *     examined row) — a miss, an absent account, a refusal included;
 *   - evm_code pays its chunk rows and code bytes, evm_receipt its row
 *     and the stored receipt's bytes — BEFORE either is copied or hashed;
 *   - evm_logs pays every examined row and returned byte (gas(e, b) of
 *     the scan), within what the budget has left;
 *   - a simulation (the ONE funnel, evm_sim_once) charges its gas_limit
 *     up front (a run cannot be pre-empted) and keeps the engine's
 *     PRE-refund work (engine_work_gas — a refund lowers what a sender
 *     pays, not what this node ran); a refusal before execution keeps its
 *     reads × NODUS_EVM_RPC_GAS_PER_ROW, a fault one row — never zero.
 * Rows → gas is NODUS_EVM_RPC_GAS_PER_ROW, bytes → gas
 * NODUS_EVM_RPC_GAS_PER_BYTE (both nodus_witness_v2_schema.h, with their
 * reference). What does not fit is not run: RATE_LIMITED until the next
 * block (evm_logs: a shorter page with its cursor). So between two blocks
 * this node spends at most that much work, whatever the number of
 * sessions or requests. evm_estimate runs at most 2 + EVM_EST_MAX_PROBES
 * simulations, each through the funnel; a probe refused for budget
 * refuses the whole request (no partial estimate). The budget is
 * node-local — no block, vote or root reads it. Committed state only:
 * refused while the witness's database holds an open transaction.
 *
 * REPLY SIZE: a reply over EVM_REPLY_MAX (the transport's frame bound
 * less the channel overhead) is answered TOO_LARGE, never dropped; a send
 * that fails for any other reason (a closed connection) is logged.
 * ════════════════════════════════════════════════════════════════════ */

#ifdef NODUS_EVM_ENABLED

#define EVM_EST_MAX_PROBES       16
#define EVM_LOGS_MAX_SPAN        10000u
#define EVM_LOGS_MAX_LIM         NODUS_EVM_LOGS_SCAN_MAX_LIM
#define EVM_LOGS_REPLY_BUDGET    ((size_t)1024 * 1024)
/* examined rows per evm_logs request (red-team 1 F4): at
 * NODUS_EVM_RPC_GAS_PER_ROW each, 21 M of the 60 M per-height budget */
#define EVM_LOGS_MAX_EXAMINED    10000u
/* a request pays at least one examined row (red-team 1 F4: misses and
 * refusals are never free) */
#define EVM_RPC_BASE_GAS         ((uint64_t)NODUS_EVM_RPC_GAS_PER_ROW)
/* the largest reply sent: the transport refuses a payload over
 * NODUS_MAX_FRAME_TCP (nodus_tcp.c send_progress_locked) and an
 * established channel adds NODUS_CHANNEL_OVERHEAD (28 bytes,
 * nodus_channel_crypto.h:28) — 64 bytes of margin cover it */
#define EVM_REPLY_MAX            ((size_t)NODUS_MAX_FRAME_TCP - 64u)
#define EVM_SIM_BUDGET_MSG \
    "the node's EVM read budget for this block is used; ask again " \
    "after the next block"

_Static_assert(NODUS_EVM_RPC_GAS_PER_ROW == EVM_G_COLD_STORAGE_ACCESS,
               "rows -> gas is the cold storage read (v2_schema.h)");
_Static_assert(NODUS_EVM_RPC_GAS_PER_BYTE == EVM_G_OPCODE_LOG_DATA_PER_BYTE,
               "bytes -> gas is the log data byte (v2_schema.h)");
_Static_assert((uint64_t)EVM_LOGS_MAX_EXAMINED * NODUS_EVM_RPC_GAS_PER_ROW +
               (uint64_t)EVM_LOGS_REPLY_BUDGET * NODUS_EVM_RPC_GAS_PER_BYTE <
               NODUS_RT_EVM_SIM_GAS_PER_HEIGHT,
               "one full evm_logs page fits the per-height budget");

/* The per-client share of the per-height budget (BUGS.md Z-37, decision
 * 2026-10-14-kurultay-20-summary.md item 4 "per node / IP / session"). The
 * core opens one witness socket per client session
 * (nodus_chain_backend_ipc.c) and sends the client's ADDRESS in the
 * ipc_hello; the witness keys the share on that address
 * (conn->client_bucket: IPv4 whole, IPv6 by its /64, nodus_ws_ip_bucket), not
 * on the socket: a session costs a client one fresh key, an address is what
 * it cannot multiply, and core already caps one address at
 * NODUS_MAX_CONNS_PER_IP connections. A socket whose hello carried no
 * address falls back to its own accept serial (conn->user_data).
 * Basis of the value: a fresh client must be able to pay one default
 * evm_call (g = NODUS_RT_EVM_TX_GAS_CAP, charged up front) and the gate's
 * EVM_RPC_BASE_GAS; 1 000 000 more allows about 476 further base-gas reads
 * in the same height. One address therefore cannot spend the whole total and
 * leaves the others about 29 M — below one default call, so a call asking
 * for a smaller g is still served; the total bound is unchanged.
 * Residual: two addresses can still spend the whole total, and so can any
 * number of addresses; a share small enough to stop that would be below one
 * default call (30 M) and refuse it for everyone. */
#define EVM_SESSION_GAS_PER_HEIGHT \
    ((uint64_t)NODUS_RT_EVM_TX_GAS_CAP + 1000000u)

_Static_assert(EVM_SESSION_GAS_PER_HEIGHT >=
               (uint64_t)NODUS_RT_EVM_TX_GAS_CAP + EVM_RPC_BASE_GAS,
               "a fresh session's share pays a default evm_call and the gate");
_Static_assert(EVM_SESSION_GAS_PER_HEIGHT >=
               (uint64_t)EVM_LOGS_MAX_EXAMINED * NODUS_EVM_RPC_GAS_PER_ROW +
               (uint64_t)EVM_LOGS_REPLY_BUDGET * NODUS_EVM_RPC_GAS_PER_BYTE,
               "a session's share holds one full evm_logs page");
_Static_assert(EVM_SESSION_GAS_PER_HEIGHT < NODUS_RT_EVM_SIM_GAS_PER_HEIGHT,
               "a share below the total, or one session could still take it all");

/* The per-height work budget (WORK BOUND above): the committed tip height
 * it belongs to and the gas charged against it so far, and one share per
 * session. File-static and unlocked because the witness is single-threaded —
 * every evm_* handler runs on its one event loop. Node-local: no block, vote
 * or root reads any of it. */
static uint64_t g_evm_work_tip = 0;
static uint64_t g_evm_work_charged = 0;

/* One client's charge at one tip. kind: 0 unused, 1 an address (key =
 * family byte + the 8 key bytes of nodus_ws_ip_bucket_t), 2 a socket serial
 * (key = the 8 serial bytes, the fallback). An entry is valid for its `tip`
 * only; one of an older tip is free to reuse. The table holds more entries
 * than the pool has connections, so a connection's address always finds a
 * place unless more than EVM_SESSION_TABLE distinct addresses asked in one
 * height — then the newcomer is refused (fail closed), see evm_session. */
#define EVM_SESSION_TABLE 4096
typedef struct {
    uint8_t  kind;
    uint8_t  key[9];
    uint64_t tip;
    uint64_t charged;
} evm_session_work_t;
static evm_session_work_t g_evm_sess[EVM_SESSION_TABLE];
/* handed out when the table is full: a share already spent */
static evm_session_work_t g_evm_sess_full;

/* The client's entry at `tip`. NULL when the connection carries no identity
 * (no connection, no address and no serial): then only the total applies. */
static evm_session_work_t *evm_session(uint64_t tip,
                                       const struct nodus_tcp_conn *conn) {
    if (!conn) return NULL;
    uint8_t kind, key[9];
    memset(key, 0, sizeof(key));
    if (conn->client_bucket_set) {
        kind = 1;
        key[0] = conn->client_bucket.family;
        memcpy(key + 1, conn->client_bucket.key, 8);
    } else {
        const uint64_t serial = (uint64_t)(uintptr_t)conn->user_data;
        if (serial == 0) return NULL;
        kind = 2;
        memcpy(key + 1, &serial, 8);
    }
    evm_session_work_t *spare = NULL;
    for (size_t i = 0; i < EVM_SESSION_TABLE; i++) {
        evm_session_work_t *s = &g_evm_sess[i];
        if (s->kind == kind && memcmp(s->key, key, sizeof(key)) == 0) {
            if (s->tip != tip) { s->tip = tip; s->charged = 0; }
            return s;
        }
        if (!spare && (s->kind == 0 || s->tip != tip)) spare = &g_evm_sess[i];
    }
    if (!spare) {
        g_evm_sess_full.charged = EVM_SESSION_GAS_PER_HEIGHT;
        return &g_evm_sess_full;
    }
    spare->kind = kind;
    memcpy(spare->key, key, sizeof(key));
    spare->tip = tip;
    spare->charged = 0;
    return spare;
}

/* The budget left at `tip` (a new tip: a new budget) for this session: the
 * smaller of the node's total left and the session's own share left. */
static uint64_t evm_work_left(uint64_t tip, const struct nodus_tcp_conn *conn) {
    if (tip != g_evm_work_tip) {
        g_evm_work_tip = tip;
        g_evm_work_charged = 0;
    }
    uint64_t left = NODUS_RT_EVM_SIM_GAS_PER_HEIGHT - g_evm_work_charged;
    const evm_session_work_t *s = evm_session(tip, conn);
    if (s) {
        uint64_t mine = EVM_SESSION_GAS_PER_HEIGHT - s->charged;
        if (mine < left) left = mine;
    }
    return left;
}

/* Charge `gas` at `tip` to the total and to the session. @return 0 charged /
 * 1 it does not fit (nothing charged). */
static int evm_work_charge(uint64_t tip, const struct nodus_tcp_conn *conn,
                           uint64_t gas) {
    if (gas > evm_work_left(tip, conn)) return 1;
    g_evm_work_charged += gas;
    evm_session_work_t *s = evm_session(tip, conn);
    if (s) s->charged += gas;
    return 0;
}

/* Give back `gas` charged earlier in the same request (same tip). */
static void evm_work_refund(uint64_t tip, const struct nodus_tcp_conn *conn,
                            uint64_t gas) {
    g_evm_work_charged -= gas;
    evm_session_work_t *s = evm_session(tip, conn);
    if (s) s->charged -= gas;
}

/* The arguments every evm_* method may carry (§18 keys). Unknown keys are
 * skipped; a repeated key or a wrong type refuses the request. */
typedef struct {
    const uint8_t *a, *k, *f, *t, *v, *d, *i, *id;
    size_t         d_len;
    int            has_d, has_g, has_fh, has_th, has_lim, has_c;
    uint64_t       g, fh, th, lim;
    uint64_t       c[3];               /* evm_logs cursor (h, x, li)      */
    const uint8_t *tp[4];
} evm_args_t;

static int evm_bstr_arg(cbor_decoder_t *dec, const uint8_t **slot,
                        size_t want) {
    cbor_item_t val = cbor_decode_next(dec);
    if (*slot || val.type != CBOR_ITEM_BSTR || val.bstr.len != want)
        return -1;
    *slot = val.bstr.ptr;
    return 0;
}

static int evm_uint_arg(cbor_decoder_t *dec, int *has, uint64_t *slot) {
    cbor_item_t val = cbor_decode_next(dec);
    if (*has || val.type != CBOR_ITEM_UINT) return -1;
    *slot = val.uint_val;
    *has = 1;
    return 0;
}

/** @return 0 / -1 (malformed). */
static int evm_args_parse(const uint8_t *payload, size_t len,
                          evm_args_t *x) {
    cbor_decoder_t dec;
    size_t n = 0;
    memset(x, 0, sizeof(*x));
    if (decode_args(payload, len, &dec, &n) != 0) return -1;
    for (size_t i = 0; i < n; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        int rc = 0;
        if (key_match(&key, "a"))        rc = evm_bstr_arg(&dec, &x->a, 32);
        else if (key_match(&key, "k"))   rc = evm_bstr_arg(&dec, &x->k, 32);
        else if (key_match(&key, "f"))   rc = evm_bstr_arg(&dec, &x->f, 32);
        else if (key_match(&key, "t"))   rc = evm_bstr_arg(&dec, &x->t, 32);
        else if (key_match(&key, "v"))   rc = evm_bstr_arg(&dec, &x->v, 32);
        else if (key_match(&key, "i"))   rc = evm_bstr_arg(&dec, &x->i, 64);
        else if (key_match(&key, "id"))  rc = evm_bstr_arg(&dec, &x->id, 64);
        else if (key_match(&key, "t0"))  rc = evm_bstr_arg(&dec, &x->tp[0], 32);
        else if (key_match(&key, "t1"))  rc = evm_bstr_arg(&dec, &x->tp[1], 32);
        else if (key_match(&key, "t2"))  rc = evm_bstr_arg(&dec, &x->tp[2], 32);
        else if (key_match(&key, "t3"))  rc = evm_bstr_arg(&dec, &x->tp[3], 32);
        else if (key_match(&key, "g"))   rc = evm_uint_arg(&dec, &x->has_g, &x->g);
        else if (key_match(&key, "fh"))  rc = evm_uint_arg(&dec, &x->has_fh, &x->fh);
        else if (key_match(&key, "th"))  rc = evm_uint_arg(&dec, &x->has_th, &x->th);
        else if (key_match(&key, "lim")) rc = evm_uint_arg(&dec, &x->has_lim, &x->lim);
        else if (key_match(&key, "c")) {
            /* the evm_logs cursor: exactly [h, x, li], three uints */
            cbor_item_t arr = cbor_decode_next(&dec);
            if (x->has_c || arr.type != CBOR_ITEM_ARRAY || arr.count != 3) {
                rc = -1;
            } else {
                for (int k = 0; k < 3 && rc == 0; k++) {
                    cbor_item_t u = cbor_decode_next(&dec);
                    if (u.type != CBOR_ITEM_UINT) rc = -1;
                    else x->c[k] = u.uint_val;
                }
                x->has_c = 1;
            }
        } else if (key_match(&key, "d")) {
            cbor_item_t val = cbor_decode_next(&dec);
            if (x->has_d || val.type != CBOR_ITEM_BSTR ||
                val.bstr.len > (size_t)DNA_ENV_MAX_TOTAL_LEN)
                rc = -1;
            else {
                x->d = val.bstr.ptr;
                x->d_len = val.bstr.len;
                x->has_d = 1;
            }
        } else {
            cbor_decode_skip(&dec);
        }
        if (rc != 0 || dec.error) return -1;
    }
    return 0;
}

/* The gate of every evm_* method: a version-3 chain, its committed tip,
 * committed state only, the EVM domain ACTIVE — then EVM_RPC_BASE_GAS
 * from the work budget (WORK BOUND above: a miss is never free).
 * @return 0 / -1 (an error reply was sent). */
static int evm_gate(nodus_witness_t *w, struct nodus_tcp_conn *conn,
                    uint32_t txn_id, uint64_t *tip,
                    const nodus_domain_runtime_t **evm_rt) {
    if (hf4_tip(w, tip) != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "no version-3 chain on this node");
        return -1;
    }
    if (!sqlite3_get_autocommit(w->db)) {
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                   "a block is being applied; ask again");
        return -1;
    }
    if (nodus_witness_v2_runtime_for(w, DNA_DOMAIN_EVM, 1, evm_rt) != 0 ||
        !*evm_rt) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "the EVM domain is not active on this chain");
        return -1;
    }
    if (evm_work_charge(*tip, conn, EVM_RPC_BASE_GAS) != 0) {
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED, EVM_SIM_BUDGET_MSG);
        return -1;
    }
    return 0;
}

/* Send one encoded reply. An encoder overflow is INTERNAL_ERROR; a reply
 * over EVM_REPLY_MAX is TOO_LARGE (an answer the client can act on —
 * narrow the request — never a silently missing reply); any other send
 * failure is a connection that cannot take a frame (closed, upgrading)
 * and is logged: there is nobody to answer. */
static void evm_send(struct nodus_tcp_conn *conn, uint32_t txn_id,
                     const cbor_encoder_t *enc, const uint8_t *buf) {
    size_t rlen = cbor_encoder_len(enc);
    if (rlen == 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "response buffer overflow");
        return;
    }
    if (rlen > EVM_REPLY_MAX) {
        send_error(conn, txn_id, NODUS_ERR_TOO_LARGE,
                   "the reply is over the frame bound; narrow the request");
        return;
    }
    /* nodus_tcp_send answers 0 for a written, buffered or queued frame
     * (nodus_tcp.c send_progress_locked) and -1 only when the frame was
     * not taken: a closed or failed connection, or a full pending queue */
    if (nodus_tcp_send(conn, buf, rlen) != 0)
        QGP_LOG_WARN(LOG_TAG, "evm reply (txn %u, %zu bytes) not sent: the "
                     "connection is closed / failed or its queue is full",
                     (unsigned)txn_id, rlen);
}

/* ── evm_account / evm_code / evm_storage / evm_ticket ────────────── */

/* The evm_accounts row of `addr`. @return 1 found / 0 absent / -1 fault. */
static int evm_acct_row(nodus_witness_t *w, const uint8_t addr[32],
                        uint64_t *nonce, uint8_t bal[32], uint8_t ch[32],
                        uint32_t *cs, uint8_t digest[64]) {
    sqlite3_stmt *st = NULL;
    int ret = -1;
    if (sqlite3_prepare_v2(w->db,
            "SELECT nonce, balance, code_hash, code_size, code_digest "
            "FROM evm_accounts WHERE addr = ?1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, addr, 32, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE) {
        ret = 0;
    } else if (rc == SQLITE_ROW && sqlite3_column_bytes(st, 1) == 32 &&
               sqlite3_column_bytes(st, 2) == 32 &&
               sqlite3_column_bytes(st, 4) == 64 &&
               sqlite3_column_int64(st, 3) >= 0 &&
               sqlite3_column_int64(st, 3) <= (sqlite3_int64)EVM_MAX_CODE_SIZE) {
        *nonce = (uint64_t)sqlite3_column_int64(st, 0);
        memcpy(bal, sqlite3_column_blob(st, 1), 32);
        memcpy(ch, sqlite3_column_blob(st, 2), 32);
        *cs = (uint32_t)sqlite3_column_int64(st, 3);
        memcpy(digest, sqlite3_column_blob(st, 4), 64);
        ret = 1;
    }
    sqlite3_finalize(st);
    return ret;
}

static void handle_evm_account(nodus_witness_t *w, struct nodus_tcp_conn *conn,
                               const uint8_t *payload, size_t len,
                               uint32_t txn_id) {
    evm_args_t x;
    uint64_t tip = 0;
    const nodus_domain_runtime_t *ert = NULL;
    if (evm_args_parse(payload, len, &x) != 0 || !x.a) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid a (32-byte address)");
        return;
    }
    if (evm_gate(w, conn, txn_id, &tip, &ert) != 0) return;
    uint64_t nonce = 0;
    uint8_t bal[32] = { 0 }, ch[32], digest[64];
    uint32_t cs = 0;
    int f = evm_acct_row(w, x.a, &nonce, bal, ch, &cs, digest);
    if (f < 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "EVM account store unreadable");
        return;
    }
    if (f == 0) {
        static const uint8_t none[1] = { 0 };
        if (keccak256(none, 0, ch) != 0) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "hash");
            return;
        }
    }
    uint8_t buf[256];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    enc_dnac_response(&enc, txn_id, "evm_account", 5);
    cbor_encode_cstr(&enc, "n");  cbor_encode_uint(&enc, nonce);
    cbor_encode_cstr(&enc, "b");  cbor_encode_bstr(&enc, bal, 32);
    cbor_encode_cstr(&enc, "ch"); cbor_encode_bstr(&enc, ch, 32);
    cbor_encode_cstr(&enc, "cs"); cbor_encode_uint(&enc, cs);
    cbor_encode_cstr(&enc, "h");  cbor_encode_uint(&enc, tip);
    evm_send(conn, txn_id, &enc, buf);
}

static void handle_evm_code(nodus_witness_t *w, struct nodus_tcp_conn *conn,
                            const uint8_t *payload, size_t len,
                            uint32_t txn_id) {
    evm_args_t x;
    uint64_t tip = 0;
    const nodus_domain_runtime_t *ert = NULL;
    if (evm_args_parse(payload, len, &x) != 0 || !x.a) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid a (32-byte address)");
        return;
    }
    if (evm_gate(w, conn, txn_id, &tip, &ert) != 0) return;
    uint64_t nonce = 0;
    uint8_t bal[32], ch[32], digest[64];
    uint32_t cs = 0;
    int f = evm_acct_row(w, x.a, &nonce, bal, ch, &cs, digest);
    if (f < 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "EVM account store unreadable");
        return;
    }
    uint8_t *code = NULL;
    size_t off = 0;
    if (f == 1 && cs > 0) {
        /* the work before it is done: its chunk rows and code bytes
         * (cs <= EVM_MAX_CODE_SIZE, evm_acct_row) */
        uint64_t rows = ((uint64_t)cs + NODUS_RT_EVM_CODE_CHUNK - 1) /
                        NODUS_RT_EVM_CODE_CHUNK;
        if (evm_work_charge(tip, conn,
                            rows * NODUS_EVM_RPC_GAS_PER_ROW +
                            (uint64_t)cs * NODUS_EVM_RPC_GAS_PER_BYTE)
            != 0) {
            send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                       EVM_SIM_BUDGET_MSG);
            return;
        }
        code = malloc(cs);
        if (!code) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "allocation");
            return;
        }
        /* the chunks of the digest, in order, exactly code_size bytes,
         * checked against both digests (the runtime's be_get_code rule) */
        sqlite3_stmt *st = NULL;
        int ok = 0;
        if (sqlite3_prepare_v2(w->db,
                "SELECT chunk, bytes FROM evm_code WHERE digest = ?1 "
                "ORDER BY chunk", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_blob(st, 1, digest, 64, SQLITE_TRANSIENT);
            uint32_t want_chunk = 0;
            ok = 1;
            int rc = SQLITE_ERROR;
            while (ok && (rc = sqlite3_step(st)) == SQLITE_ROW) {
                int n = sqlite3_column_bytes(st, 1);
                if (sqlite3_column_int64(st, 0) != (sqlite3_int64)want_chunk ||
                    n <= 0 || (size_t)n > cs - off)
                    ok = 0;
                else {
                    memcpy(code + off, sqlite3_column_blob(st, 1), (size_t)n);
                    off += (size_t)n;
                    want_chunk++;
                }
            }
            if (ok && rc != SQLITE_DONE) ok = 0;
        }
        sqlite3_finalize(st);
        uint8_t d[64], k[32];
        if (!ok || off != cs || qgp_sha3_512(code, off, d) != 0 ||
            keccak256(code, off, k) != 0 || memcmp(d, digest, 64) != 0 ||
            memcmp(k, ch, 32) != 0) {
            free(code);
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "stored contract code does not match its digests");
            return;
        }
    }
    size_t cap = off + 128;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        free(code);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "allocation");
        return;
    }
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    enc_dnac_response(&enc, txn_id, "evm_code", 2);
    cbor_encode_cstr(&enc, "c"); cbor_encode_bstr(&enc, code, off);
    cbor_encode_cstr(&enc, "h"); cbor_encode_uint(&enc, tip);
    evm_send(conn, txn_id, &enc, buf);
    free(buf);
    free(code);
}

static void handle_evm_storage(nodus_witness_t *w,
                               struct nodus_tcp_conn *conn,
                               const uint8_t *payload, size_t len,
                               uint32_t txn_id) {
    evm_args_t x;
    uint64_t tip = 0;
    const nodus_domain_runtime_t *ert = NULL;
    if (evm_args_parse(payload, len, &x) != 0 || !x.a || !x.k) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid a / k (32 bytes each)");
        return;
    }
    if (evm_gate(w, conn, txn_id, &tip, &ert) != 0) return;
    uint8_t v[32] = { 0 };
    sqlite3_stmt *st = NULL;
    int ok = 0;
    if (sqlite3_prepare_v2(w->db,
            "SELECT value FROM evm_slots WHERE addr = ?1 AND slot = ?2",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(st, 1, x.a, 32, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, x.k, 32, SQLITE_TRANSIENT);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) {
            ok = 1;                         /* zero = no row (design §6) */
        } else if (rc == SQLITE_ROW && sqlite3_column_bytes(st, 0) == 32) {
            memcpy(v, sqlite3_column_blob(st, 0), 32);
            ok = 1;
        }
    }
    sqlite3_finalize(st);
    if (!ok) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "EVM storage unreadable");
        return;
    }
    uint8_t buf[128];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    enc_dnac_response(&enc, txn_id, "evm_storage", 2);
    cbor_encode_cstr(&enc, "v"); cbor_encode_bstr(&enc, v, 32);
    cbor_encode_cstr(&enc, "h"); cbor_encode_uint(&enc, tip);
    evm_send(conn, txn_id, &enc, buf);
}

static void handle_evm_ticket(nodus_witness_t *w,
                              struct nodus_tcp_conn *conn,
                              const uint8_t *payload, size_t len,
                              uint32_t txn_id) {
    evm_args_t x;
    uint64_t tip = 0;
    const nodus_domain_runtime_t *ert = NULL;
    if (evm_args_parse(payload, len, &x) != 0 || !x.id) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid id (64-byte ticket id)");
        return;
    }
    if (evm_gate(w, conn, txn_id, &tip, &ert) != 0) return;
    uint8_t dst[64] = { 0 };
    uint64_t amt = 0;
    int present = 0, ok = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT amount_raw, dest_fp FROM evm_tickets WHERE ticket_id = ?1",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(st, 1, x.id, 64, SQLITE_TRANSIENT);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) {
            ok = 1;
        } else if (rc == SQLITE_ROW && sqlite3_column_int64(st, 0) > 0 &&
                   sqlite3_column_bytes(st, 1) == 64) {
            amt = (uint64_t)sqlite3_column_int64(st, 0);
            memcpy(dst, sqlite3_column_blob(st, 1), 64);
            present = ok = 1;
        }
    }
    sqlite3_finalize(st);
    if (!ok) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "EVM ticket store unreadable");
        return;
    }
    uint8_t buf[192];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    enc_dnac_response(&enc, txn_id, "evm_ticket", 3);
    cbor_encode_cstr(&enc, "p");   cbor_encode_bool(&enc, present != 0);
    cbor_encode_cstr(&enc, "amt"); cbor_encode_uint(&enc, amt);
    cbor_encode_cstr(&enc, "dst"); cbor_encode_bstr(&enc, dst, 64);
    evm_send(conn, txn_id, &enc, buf);
}

/* ── evm_call / evm_estimate ─────────────────────────────────────────── */

/* One simulation through the per-height budget — THE funnel every
 * evm_call / evm_estimate simulation goes through (WORK BOUND above).
 * `tip` is the committed tip the request was gated at.
 * @return as nodus_rt_evm_simulate, or 1 when the budget refused it (it
 * did not run; *res untouched). */
static int evm_sim_once(nodus_witness_t *w, const struct nodus_tcp_conn *conn,
                        const nodus_domain_runtime_t *ert,
                        uint64_t tip, nodus_rt_evm_sim_req_t *rq,
                        uint64_t gas, nodus_rt_evm_sim_res_t *res) {
    /* gas <= NODUS_RT_EVM_TX_GAS_CAP (the caller's bound), charged <=
     * the budget: no overflow */
    if (evm_work_charge(tip, conn, gas) != 0) return 1;   /* up front: no pre-
                                                           * emption         */
    rq->gas_limit = gas;
    int rc = nodus_rt_evm_simulate(ert, (struct nodus_witness *)w, rq, res);
    /* keep the work it did, refund the rest:
     *   ran        — the engine's PRE-refund work (engine_work_gas; the
     *                calldata floor when that is higher): an EIP-3529
     *                refund lowers the sender's bill, not this node's run;
     *   refused before execution — its reads, one row each (the sender's
     *                account at least);
     *   out of bounds (-1, it did not run) — one row;
     *   a node fault (-2) — ALL of it: a fault may come after the
     *                engine ran (the output copy's malloc,
     *                nodus_witness_rt_evm.c simulate) and the result,
     *                work counters included, is cleared on that exit, so
     *                nothing tells how much ran (red-team 2, Astra #3).
     * Never zero (red-team 1 F4 / F12); never above what was charged. */
    uint64_t used;
    if (rc == 0 && res->executed)
        used = res->engine_work_gas > res->engine_gas_used
                   ? res->engine_work_gas : res->engine_gas_used;
    else if (rc == 0)
        used = res->reads > gas / NODUS_EVM_RPC_GAS_PER_ROW
                   ? gas : res->reads * NODUS_EVM_RPC_GAS_PER_ROW;
    else if (rc == -1)
        used = NODUS_EVM_RPC_GAS_PER_ROW;
    else
        used = gas;
    if (used == 0) used = NODUS_EVM_RPC_GAS_PER_ROW;
    if (used > gas) used = gas;
    evm_work_refund(tip, conn, gas - used);
    return rc;
}

static void handle_evm_call(nodus_witness_t *w, struct nodus_tcp_conn *conn,
                            const uint8_t *payload, size_t len,
                            uint32_t txn_id, int estimate) {
    const char *method = estimate ? "evm_estimate" : "evm_call";
    evm_args_t x;
    uint64_t tip = 0;
    const nodus_domain_runtime_t *ert = NULL;
    if (evm_args_parse(payload, len, &x) != 0 || !x.f || !x.has_d) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid f (32-byte sender) / d (data)");
        return;
    }
    const uint64_t gas = x.has_g ? x.g : NODUS_RT_EVM_TX_GAS_CAP;
    if (gas == 0 || gas > NODUS_RT_EVM_TX_GAS_CAP) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "g must be between 1 and the per-transaction gas cap");
        return;
    }
    if (!x.t && x.d_len > EVM_MAX_INITCODE_SIZE) {
        send_error(conn, txn_id, NODUS_ERR_TOO_LARGE,
                   "initcode over 49152 bytes (EIP-3860)");
        return;
    }
    if (evm_gate(w, conn, txn_id, &tip, &ert) != 0) return;
    /* red-team 1 D1 (decision 2026-10-05-nodus-evm-redteam1-operator.md):
     * while the price at tip + 1 is 0 the chain refuses every CALL /
     * CREATE (nodus_witness_v2_gas_price_judge), so no fee is estimated
     * for one — refused before any simulation budget is spent */
    if (estimate) {
        uint64_t p0 = 0;
        char why[160];
        why[0] = '\0';
        if (nodus_witness_v2_gas_price_at(w, tip + 1, &p0, why,
                                          sizeof(why)) != 0) {
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "the gas price is unreadable on this node");
            return;
        }
        if (p0 == 0) {
            send_error(conn, txn_id, NODUS_ERR_UNAVAILABLE,
                       "the gas price is 0: EVM CALL / CREATE are stopped "
                       "on this chain until a non-zero price is voted");
            return;
        }
    }

    uint8_t chain32[DNA_CHAIN_ID_LEN];
    uint64_t btime = 0, gas_lim = 0;
    char reason[160];
    reason[0] = '\0';
    if (nodus_witness_v2_chain_id(w, chain32) != 0 ||
        nodus_witness_v2_tip_block_time(w, tip, &btime) != 0 ||
        nodus_witness_v2_evm_block_gas_limit(w, tip + 1, &gas_lim, reason,
                                             sizeof(reason)) != 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "the block environment is unreadable on this node");
        return;
    }
    nodus_rt_evm_sim_req_t rq;
    memset(&rq, 0, sizeof(rq));
    rq.from = x.f;
    rq.to = x.t;
    rq.value = x.v;
    rq.data = x.d;
    rq.data_len = (uint32_t)x.d_len;
    rq.chain_id = chain32;
    rq.global_height = tip + 1;
    rq.block_time_s = btime;
    rq.evm_block_gas_limit = gas_lim;

    nodus_rt_evm_sim_res_t at_g, best;
    memset(&best, 0, sizeof(best));
    int rc = evm_sim_once(w, conn, ert, tip, &rq, gas, &at_g);
    if (rc == 1) {
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED, EVM_SIM_BUDGET_MSG);
        return;
    }
    if (rc == -1 || (rc == 0 && !at_g.executed)) {
        nodus_rt_evm_sim_res_free(&at_g);
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "refused before execution (value above the balance, "
                   "intrinsic gas above the limit, a sender with code, or "
                   "a read budget)");
        return;
    }
    if (rc != 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "the simulation faulted on this node");
        return;
    }

    /* evm_estimate: the binary search for the smallest successful limit */
    uint64_t ge = gas, ue = 0, fe = 0;
    const nodus_rt_evm_sim_res_t *rep = &at_g;
    if (estimate && at_g.success) {
        uint64_t lo = 0, hi = gas;          /* lo fails (or untried), hi ok */
        uint64_t first = at_g.engine_gas_used;
        /* fault: 1 the simulation faulted; 2 the per-height budget refused
         * a probe — the whole request is refused (no partial estimate) */
        int probes = 0, fault = 0;
        if (first > 0 && first < gas) {
            nodus_rt_evm_sim_res_t r;
            int prc = evm_sim_once(w, conn, ert, tip, &rq, first, &r);
            probes++;
            if (prc == 1) {
                fault = 2;                  /* did not run: r untouched  */
            } else if (prc == 0 && r.executed && r.success) {
                hi = first;
                best = r;
            } else {
                if (prc == 0) nodus_rt_evm_sim_res_free(&r);
                else if (prc != -1) fault = 1;
                lo = first;
            }
        }
        while (!fault && hi != first && probes < EVM_EST_MAX_PROBES &&
               hi - lo > (hi / 64 > 1 ? hi / 64 : 1)) {
            uint64_t mid = lo + (hi - lo) / 2;
            nodus_rt_evm_sim_res_t r;
            int prc = evm_sim_once(w, conn, ert, tip, &rq, mid, &r);
            probes++;
            if (prc == 1) { fault = 2; break; }
            if (prc == 0 && r.executed && r.success) {
                hi = mid;
                nodus_rt_evm_sim_res_free(&best);
                best = r;
            } else {
                if (prc == 0) nodus_rt_evm_sim_res_free(&r);
                else if (prc != -1) { fault = 1; break; }
                lo = mid;
            }
        }
        if (fault) {
            nodus_rt_evm_sim_res_free(&best);
            nodus_rt_evm_sim_res_free(&at_g);
            if (fault == 2)
                send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                           EVM_SIM_BUDGET_MSG);
            else
                send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                           "the simulation faulted on this node");
            return;
        }
        ge = hi;
        if (hi != gas) rep = &best;
    }
    if (estimate) {
        const nodus_domain_runtime_t *srt = NULL, *crt = NULL;
        uint64_t price = 0, ref = 0, ru = 0;
        uint64_t floor_fee = DNAC_MIN_FEE_RAW > NODUS_W_BASE_TX_FEE
                                 ? DNAC_MIN_FEE_RAW : NODUS_W_BASE_TX_FEE;
        int ok =
            nodus_witness_v2_runtime_for(w, DNA_DOMAIN_SYSTEM, 1, &srt) == 0 &&
            nodus_witness_v2_runtime_for(w, DNA_DOMAIN_CORE, 1, &crt) == 0 &&
            srt && crt && srt->meter_policy &&
            nodus_witness_v2_gas_price_at(w, tip + 1, &price, reason,
                                          sizeof(reason)) == 0 &&
            nodus_v2_evm_ref_units(srt->meter_policy, crt->ruleset_version,
                                   x.t ? DNA_EVM_OP_CALL : DNA_EVM_OP_CREATE,
                                   (uint32_t)x.d_len, ge, &ref) ==
                NODUS_V2_SPEND_OK &&
            dna_ck_mul_u64(rep->reads, srt->meter_policy->w_read, &ru) == 0 &&
            dna_ck_add_u64(ref, ru, &ue) == 0;
        if (ok) {
            fe = floor_fee;
            uint64_t g = 0;
            if (price != 0) {
                if (dna_ck_mul_u64(ue, price, &g) != 0) ok = 0;
                else if (g > fe) fe = g;
            }
        }
        if (!ok) {
            nodus_rt_evm_sim_res_free(&best);
            nodus_rt_evm_sim_res_free(&at_g);
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "the units / fee could not be priced on this node");
            return;
        }
    }

    size_t cap = rep->output_len + 256;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        nodus_rt_evm_sim_res_free(&best);
        nodus_rt_evm_sim_res_free(&at_g);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "allocation");
        return;
    }
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    enc_dnac_response(&enc, txn_id, method, estimate ? 7 : 4);
    cbor_encode_cstr(&enc, "s");  cbor_encode_uint(&enc, rep->success ? 1 : 0);
    cbor_encode_cstr(&enc, "o");
    cbor_encode_bstr(&enc, rep->output, rep->output_len);
    cbor_encode_cstr(&enc, "gu"); cbor_encode_uint(&enc, rep->gas_used);
    cbor_encode_cstr(&enc, "h");  cbor_encode_uint(&enc, tip);
    if (estimate) {
        cbor_encode_cstr(&enc, "ge"); cbor_encode_uint(&enc, ge);
        cbor_encode_cstr(&enc, "ue"); cbor_encode_uint(&enc, ue);
        cbor_encode_cstr(&enc, "fe"); cbor_encode_uint(&enc, fe);
    }
    evm_send(conn, txn_id, &enc, buf);
    free(buf);
    nodus_rt_evm_sim_res_free(&best);
    nodus_rt_evm_sim_res_free(&at_g);
}

/* ── evm_receipt ─────────────────────────────────────────────────────── */

static void handle_evm_receipt(nodus_witness_t *w,
                               struct nodus_tcp_conn *conn,
                               const uint8_t *payload, size_t len,
                               uint32_t txn_id) {
    evm_args_t x;
    uint64_t tip = 0;
    const nodus_domain_runtime_t *ert = NULL;
    if (evm_args_parse(payload, len, &x) != 0 || !x.i) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "missing or invalid i (64-byte intent id)");
        return;
    }
    if (evm_gate(w, conn, txn_id, &tip, &ert) != 0) return;
    sqlite3_stmt *st = NULL;
    int found = 0, ok = 0, over = 0;
    uint64_t gh = 0, item = 0;
    uint8_t *rc_bytes = NULL, dg[64];
    size_t rc_len = 0;
    /* length(receipt) first — SQLite does not load a blob's content for
     * length() (v2_schema.h, the evm_logs scan) — so the receipt's bytes
     * are charged to the work budget BEFORE a second statement reads,
     * copies or hashes them */
    if (sqlite3_prepare_v2(w->db,
            "SELECT global_height, item_index, length(receipt), digest "
            "FROM evm_receipts WHERE intent_id = ?1",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(st, 1, x.i, 64, SQLITE_TRANSIENT);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) {
            ok = 1;
        } else if (rc == SQLITE_ROW && sqlite3_column_int64(st, 0) >= 0 &&
                   sqlite3_column_int64(st, 1) >= 0 &&
                   sqlite3_column_int64(st, 1) <= (sqlite3_int64)UINT32_MAX &&
                   sqlite3_column_type(st, 2) == SQLITE_INTEGER &&
                   sqlite3_column_int64(st, 2) > 0 &&
                   sqlite3_column_int64(st, 2) <= (sqlite3_int64)INT32_MAX &&
                   sqlite3_column_bytes(st, 3) == 64) {
            gh = (uint64_t)sqlite3_column_int64(st, 0);
            item = (uint64_t)sqlite3_column_int64(st, 1);
            rc_len = (size_t)sqlite3_column_int64(st, 2);
            memcpy(dg, sqlite3_column_blob(st, 3), 64);
            if (evm_work_charge(tip, conn, (uint64_t)rc_len *
                                           NODUS_EVM_RPC_GAS_PER_BYTE) != 0)
                over = 1;
            else
                found = 1;
        }
    }
    sqlite3_finalize(st);
    st = NULL;
    if (found) {
        /* the charged bytes: exactly rc_len of them */
        if (sqlite3_prepare_v2(w->db,
                "SELECT receipt FROM evm_receipts WHERE intent_id = ?1",
                -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_blob(st, 1, x.i, 64, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_ROW &&
                sqlite3_column_bytes(st, 0) == (int)rc_len &&
                (rc_bytes = malloc(rc_len)) != NULL) {
                memcpy(rc_bytes, sqlite3_column_blob(st, 0), rc_len);
                ok = 1;
            }
        }
        sqlite3_finalize(st);
    }
    if (over) {
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED, EVM_SIM_BUDGET_MSG);
        return;
    }
    if (!ok) {
        free(rc_bytes);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "EVM receipt store unreadable");
        return;
    }
    if (!found) {
        uint8_t buf[96];
        cbor_encoder_t enc;
        cbor_encoder_init(&enc, buf, sizeof(buf));
        enc_dnac_response(&enc, txn_id, "evm_receipt", 0);
        evm_send(conn, txn_id, &enc, buf);
        return;
    }
    dna_evm_rcpt_t r;
    uint8_t d2[64];
    if (dna_evm_rcpt_decode(rc_bytes, rc_len, &r) != 0 ||
        qgp_sha3_512(rc_bytes, rc_len, d2) != 0 || memcmp(d2, dg, 64) != 0) {
        free(rc_bytes);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "a stored receipt does not match its digest");
        return;
    }
    const int has_cr = (r.status == 1 && r.op == DNA_EVM_OP_CREATE);
    size_t cap = 2 * rc_len + 1024;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        free(rc_bytes);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "allocation");
        return;
    }
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    /* h x s op gu [cr] o logs wd tk dg — 10 entries, 11 with "cr" (the
     * count was one high until harness run 4: every client refused the
     * reply, nodus_client.c evm_reply_map) */
    enc_dnac_response(&enc, txn_id, "evm_receipt", has_cr ? 11 : 10);
    cbor_encode_cstr(&enc, "h");  cbor_encode_uint(&enc, gh);
    cbor_encode_cstr(&enc, "x");  cbor_encode_uint(&enc, item);
    cbor_encode_cstr(&enc, "s");  cbor_encode_uint(&enc, r.status);
    cbor_encode_cstr(&enc, "op"); cbor_encode_uint(&enc, r.op);
    cbor_encode_cstr(&enc, "gu"); cbor_encode_uint(&enc, r.gas_used);
    if (has_cr) {
        cbor_encode_cstr(&enc, "cr"); cbor_encode_bstr(&enc, r.created, 32);
    }
    cbor_encode_cstr(&enc, "o");
    cbor_encode_bstr(&enc, r.output, r.output_len);
    cbor_encode_cstr(&enc, "logs");
    cbor_encode_array(&enc, r.n_logs);
    size_t cur = 0;
    int bad = 0;
    for (uint32_t i = 0; i < r.n_logs && !bad; i++) {
        const uint8_t *addr = NULL, *tp = NULL, *data = NULL;
        uint8_t nt = 0;
        uint32_t dl = 0;
        if (dna_evm_rcpt_log_next(&r, &cur, &addr, &nt, &tp, &data,
                                  &dl) != 0) {
            bad = 1;
            break;
        }
        cbor_encode_map(&enc, 3);
        cbor_encode_cstr(&enc, "a"); cbor_encode_bstr(&enc, addr, 32);
        cbor_encode_cstr(&enc, "t"); cbor_encode_array(&enc, nt);
        for (uint8_t k = 0; k < nt; k++)
            cbor_encode_bstr(&enc, tp + (size_t)k * 32, 32);
        cbor_encode_cstr(&enc, "d"); cbor_encode_bstr(&enc, data, dl);
    }
    cbor_encode_cstr(&enc, "wd"); cbor_encode_bstr(&enc, r.wei_destroyed, 32);
    cbor_encode_cstr(&enc, "tk"); cbor_encode_array(&enc, r.n_tickets);
    for (uint16_t k = 0; k < r.n_tickets; k++)
        cbor_encode_bstr(&enc, r.tickets + (size_t)k * 64, 64);
    cbor_encode_cstr(&enc, "dg"); cbor_encode_bstr(&enc, dg, 64);
    if (bad)
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "a stored receipt's log section is malformed");
    else
        evm_send(conn, txn_id, &enc, buf);
    free(buf);
    free(rc_bytes);
}

/* ── evm_logs ────────────────────────────────────────────────────────── */

static void handle_evm_logs(nodus_witness_t *w, struct nodus_tcp_conn *conn,
                            const uint8_t *payload, size_t len,
                            uint32_t txn_id) {
    evm_args_t x;
    uint64_t tip = 0;
    const nodus_domain_runtime_t *ert = NULL;
    if (evm_args_parse(payload, len, &x) != 0 || !x.has_fh || !x.has_th ||
        !x.has_lim || x.th < x.fh || x.th - x.fh >= EVM_LOGS_MAX_SPAN ||
        x.lim < 1 || x.lim > EVM_LOGS_MAX_LIM ||
        x.fh > (uint64_t)INT64_MAX || x.th > (uint64_t)INT64_MAX ||
        (x.has_c && (x.c[0] < x.fh || x.c[0] > x.th ||
                     x.c[1] > NODUS_EVM_LOG_POS_MAX ||
                     x.c[2] > NODUS_EVM_LOG_POS_MAX))) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "fh <= th, th - fh < 10000, 1 <= lim <= 1000, "
                   "fh <= c.h <= th required");
        return;
    }
    if (evm_gate(w, conn, txn_id, &tip, &ert) != 0) return;

    /* the scan may spend what the budget has left, at most one full page
     * (EVM_LOGS_MAX_EXAMINED rows + EVM_LOGS_REPLY_BUDGET bytes); below
     * a minimal page (one height seek, one receipt, one log, its data
     * read) nothing is scanned */
    const uint64_t left = evm_work_left(tip, conn);
    if (left < 4u * (uint64_t)NODUS_EVM_RPC_GAS_PER_ROW) {
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED, EVM_SIM_BUDGET_MSG);
        return;
    }
    nodus_evm_logs_scan_t q;
    memset(&q, 0, sizeof(q));
    q.from.h = x.has_c ? x.c[0] : x.fh;
    q.from.x = x.has_c ? x.c[1] : 0;
    q.from.li = x.has_c ? x.c[2] : 0;
    q.th = x.th;
    q.addr = x.a;
    for (int k = 0; k < 4; k++) q.topic[k] = x.tp[k];
    q.lim = (uint32_t)x.lim;
    q.max_examined = EVM_LOGS_MAX_EXAMINED;
    q.max_bytes = EVM_LOGS_REPLY_BUDGET;
    q.gas_cap = left;
    nodus_evm_logs_page_t pg;
    int src = nodus_witness_evm_logs_scan(w, &q, &pg);
    /* the work is charged whatever the outcome (gas <= left by the scan's
     * own bound) */
    (void)evm_work_charge(tip, conn, pg.gas <= left ? pg.gas : left);
    if (src != 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "EVM log index unreadable");
        return;
    }
    size_t cap = pg.bytes + 384;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        nodus_witness_evm_logs_page_free(&pg);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "allocation");
        return;
    }
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    /* logs more [c] — "c" exactly when the scan stopped before th */
    enc_dnac_response(&enc, txn_id, "evm_logs", pg.truncated ? 3 : 2);
    cbor_encode_cstr(&enc, "logs");
    cbor_encode_array(&enc, pg.n);
    for (size_t k = 0; k < pg.n; k++) {
        const nodus_evm_log_row_t *e = &pg.rows[k];
        cbor_encode_map(&enc, 7);
        cbor_encode_cstr(&enc, "h");  cbor_encode_uint(&enc, e->h);
        cbor_encode_cstr(&enc, "x");  cbor_encode_uint(&enc, e->x);
        cbor_encode_cstr(&enc, "li"); cbor_encode_uint(&enc, e->li);
        cbor_encode_cstr(&enc, "a");  cbor_encode_bstr(&enc, e->addr, 32);
        cbor_encode_cstr(&enc, "t");  cbor_encode_array(&enc, e->n_topics);
        for (uint8_t t = 0; t < e->n_topics; t++)
            cbor_encode_bstr(&enc, e->topics[t], 32);
        cbor_encode_cstr(&enc, "d");
        cbor_encode_bstr(&enc, e->data, e->data_len);
        cbor_encode_cstr(&enc, "i");  cbor_encode_bstr(&enc, e->intent_id, 64);
    }
    cbor_encode_cstr(&enc, "more"); cbor_encode_bool(&enc, pg.truncated != 0);
    if (pg.truncated) {
        cbor_encode_cstr(&enc, "c");
        cbor_encode_array(&enc, 3);
        cbor_encode_uint(&enc, pg.next.h);
        cbor_encode_uint(&enc, pg.next.x);
        cbor_encode_uint(&enc, pg.next.li);
    }
    evm_send(conn, txn_id, &enc, buf);
    free(buf);
    nodus_witness_evm_logs_page_free(&pg);
}

/** Route one evm_* method. @return 1 handled / 0 not an evm_* method. */
static int evm_dispatch(nodus_witness_t *w, struct nodus_tcp_conn *conn,
                        const uint8_t *payload, size_t len,
                        const char *method, uint32_t txn_id) {
    if (strcmp(method, "evm_account") == 0)
        handle_evm_account(w, conn, payload, len, txn_id);
    else if (strcmp(method, "evm_code") == 0)
        handle_evm_code(w, conn, payload, len, txn_id);
    else if (strcmp(method, "evm_storage") == 0)
        handle_evm_storage(w, conn, payload, len, txn_id);
    else if (strcmp(method, "evm_call") == 0)
        handle_evm_call(w, conn, payload, len, txn_id, 0);
    else if (strcmp(method, "evm_estimate") == 0)
        handle_evm_call(w, conn, payload, len, txn_id, 1);
    else if (strcmp(method, "evm_receipt") == 0)
        handle_evm_receipt(w, conn, payload, len, txn_id);
    else if (strcmp(method, "evm_logs") == 0)
        handle_evm_logs(w, conn, payload, len, txn_id);
    else if (strcmp(method, "evm_ticket") == 0)
        handle_evm_ticket(w, conn, payload, len, txn_id);
    else
        return 0;
    return 1;
}

#endif /* NODUS_EVM_ENABLED */

/* ════════════════════════════════════════════════════════════════════
 * HF-11 governance reads (plan docs/plans/approved/2026-12-09-hf11.md
 * §2.5 steps 9, 10; operator answers 2026-12-08: Q-1 window 17 280, Q-11
 * (a) the gauge is display only). Both methods answer from THIS node's
 * committed tip, read-only (no statement here writes; the S22 tables and
 * the validator-set snapshots are read through SELECTs and
 * nodus_witness_vset_get). No root, vote, verdict or block reads them.
 *
 * The voting power of a seat is the governing snapshot's counted power
 * (nodus_witness_vset_powers — the unit nodus_committee_get_for_block
 * serves and the tally phase weighs). The snapshot of block B is the one
 * of epoch floor(B / E) * E; the tally of a proposal ending at T weighs
 * block T - 1's set (nodus_witness_v2_apply.c phase_6d_gov_tally), and the
 * set that governs the votes of block tip + 1 is block tip's. The
 * snapshot is read directly, never through nodus_committee_get_for_block,
 * so this display read neither touches the consensus committee cache nor
 * costs more for an old epoch.
 * ════════════════════════════════════════════════════════════════════ */

/* One governing snapshot with each seat's counted power and fingerprint
 * (SHA3-512 of the consensus key — the voter / proposer identity the rows
 * carry), in snapshot order. */
typedef struct {
    dna_vset_snapshot_t *snap;
    uint64_t            *power;
    uint8_t            (*fp)[64];
    uint64_t             total;       /* checked sum; 0 when `overflow`   */
    int                  overflow;
} gov_set_t;

static void gov_set_free(gov_set_t *s) {
    if (!s) return;
    dna_vset_free(&s->snap);
    free(s->power);
    free(s->fp);
    memset(s, 0, sizeof(*s));
}

/* The snapshot governing block `block`. 0 loaded; 1 no snapshot stored
 * for its epoch (epoch 0 has none); -1 a fault. */
static int gov_set_load(nodus_witness_t *w, uint64_t block, gov_set_t *s) {
    memset(s, 0, sizeof(*s));
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    int rc = nodus_witness_vset_get(w, (block / E) * E, &s->snap, NULL);
    if (rc == 1) return 1;
    if (rc != 0 || !s->snap) { gov_set_free(s); return -1; }
    const size_t n = s->snap->active_count;
    s->power = calloc(n ? n : 1u, sizeof(*s->power));
    s->fp = calloc(n ? n : 1u, sizeof(*s->fp));
    if (!s->power || !s->fp ||
        nodus_witness_vset_powers(w, s->snap, s->power) != 0) {
        gov_set_free(s);
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        if (qgp_sha3_512(s->snap->entries[i].pubkey, DNA_VSET_PUBKEY_LEN,
                         s->fp[i]) != 0) {
            gov_set_free(s);
            return -1;
        }
        if (s->total + s->power[i] < s->total) s->overflow = 1;
        else s->total += s->power[i];
    }
    if (s->overflow) s->total = 0;
    return 0;
}

/* ── dnac_gov_proposals ───────────────────────────────────────────────
 *
 * Request  "a": {"st": u8 (optional; one of DNAC_GOV_STATUS_*, 2..5),
 *                "p": u8 (optional; the parameter id)}
 * Response "r": {"tip" u64, "tb" u8 (1 = the S22 tables exist on this
 *                node; 0 = none: an empty list, not a fault), "tp" u64
 *                (the counted power of the set governing tip + 1; 0 when
 *                unreadable), "more" bool (a further proposal exists past
 *                the cap), "props": [ at most GOV_RPC_MAX_PROPOSALS maps,
 *                newest proposal height first, ties by ascending proposal
 *                key ]}
 *   one proposal: "pid" u32, "eff" u64, "nv" u64 (new value), "ph" u64
 *   (the proposal height), "t" u64 (T = ph + window, the tally block),
 *   "nc" u64 (nonce), "pr" bstr64 (the proposing seat's fingerprint),
 *   "st" u8 (DNAC_GOV_STATUS_*), "nvt" u32 (vote rows), "src" u8 (what
 *   the counts below are weighed in: 1 = the set governing tip + 1 — the
 *   "so far" of an OPEN proposal; 2 = the set the tally weighed at T, a
 *   decided proposal; 0 = that snapshot is not stored, counts 0),
 *   "y" / "n" / "a" / "v" u64 (counted power of yes / no / abstain /
 *   no-with-veto: only voters that are seats of that set count), "tot"
 *   u64 (that set's total counted power).
 * The cap is the cost bound: decided rows stay for ever (S22), so an
 * unbounded list would grow with chain age. A caller pages by filter. */
#define GOV_RPC_MAX_PROPOSALS 32u

static int gov_args(struct nodus_tcp_conn *conn, uint32_t txn_id,
                    const uint8_t *payload, size_t len,
                    int *st_out, int *p_out) {
    cbor_decoder_t dec;
    size_t args_count = 0;
    *st_out = -1;
    *p_out = -1;
    if (!payload || decode_args(payload, len, &dec, &args_count) != 0)
        return 0;                           /* no "a": no filter          */
    for (size_t k = 0; k < args_count; k++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type == CBOR_ITEM_END || key.type == CBOR_ITEM_ERROR) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "truncated args map");
            return -1;
        }
        const int is_st = key_match(&key, "st");
        const int is_p  = key_match(&key, "p");
        if (!is_st && !is_p) { cbor_decode_skip(&dec); continue; }
        cbor_item_t val = cbor_decode_next(&dec);
        if (val.type != CBOR_ITEM_UINT || (is_st && *st_out >= 0) ||
            (is_p && *p_out >= 0) ||
            (is_st && (val.uint_val < DNAC_GOV_STATUS_OPEN ||
                       val.uint_val > DNAC_GOV_STATUS_FAILED)) ||
            (is_p && val.uint_val > 255u)) {
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "st must be one status 2..5 and p one parameter id");
            return -1;
        }
        if (is_st) *st_out = (int)val.uint_val;
        else       *p_out = (int)val.uint_val;
    }
    if (dec.error) {
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                   "malformed args map");
        return -1;
    }
    return 0;
}

typedef struct {
    uint8_t  pkey[12];
    uint64_t nv, ph, nonce;
    uint8_t  proposer[64];
    uint8_t  status;
} gov_row_t;

typedef struct {
    uint64_t y, n, a, v;
    uint32_t nvt;
} gov_tally_t;

/* The vote rows of proposal `pkey`: one PRIMARY KEY range (the 76-byte
 * keys all start with the 12-byte proposal key; the proposal id is <= 255,
 * so the key's increment cannot carry out of the 12 bytes). Voters that
 * are seats of `set` add their counted power; `nvt` counts every row.
 * 0 / -1. */
static int gov_count_votes(nodus_witness_t *w, const uint8_t pkey[12],
                           const gov_set_t *set, gov_tally_t *c) {
    uint8_t hi[12];
    memcpy(hi, pkey, 12);
    for (int i = 11; i >= 0; i--) {
        if (++hi[i] != 0) break;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT substr(pkey, 13, 64), opt FROM v2_gov_votes "
            "WHERE pkey >= ?1 AND pkey < ?2", -1, &st, NULL) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    sqlite3_bind_blob(st, 1, pkey, 12, SQLITE_STATIC);
    sqlite3_bind_blob(st, 2, hi, 12, SQLITE_STATIC);
    int rc = 0, s;
    while ((s = sqlite3_step(st)) == SQLITE_ROW) {
        if (sqlite3_column_type(st, 0) != SQLITE_BLOB ||
            sqlite3_column_bytes(st, 0) != 64 ||
            sqlite3_column_type(st, 1) != SQLITE_INTEGER) { rc = -1; break; }
        const uint8_t *voter = sqlite3_column_blob(st, 0);
        const int opt = sqlite3_column_int(st, 1);
        c->nvt++;
        if (!set || !set->snap) continue;
        for (size_t i = 0; i < set->snap->active_count; i++) {
            if (memcmp(set->fp[i], voter, 64) != 0) continue;
            uint64_t *slot = opt == (int)DNAC_GOV_OPT_YES     ? &c->y :
                             opt == (int)DNAC_GOV_OPT_NO      ? &c->n :
                             opt == (int)DNAC_GOV_OPT_ABSTAIN ? &c->a :
                             opt == (int)DNAC_GOV_OPT_NO_WITH_VETO ? &c->v
                                                                   : NULL;
            if (!slot) { rc = -1; break; }
            if (*slot + set->power[i] < *slot) { rc = -1; break; }
            *slot += set->power[i];
            break;
        }
        if (rc != 0) break;
    }
    if (rc == 0 && s != SQLITE_DONE) rc = -1;
    sqlite3_finalize(st);
    return rc;
}

static void handle_dnac_gov_proposals(nodus_witness_t *w,
                                      struct nodus_tcp_conn *conn,
                                      const uint8_t *payload, size_t len,
                                      uint32_t txn_id) {
    int f_st, f_p;
    if (gov_args(conn, txn_id, payload, len, &f_st, &f_p) != 0) return;
    uint64_t tip = 0;
    if (hf4_tip(w, &tip) != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "no version-3 chain on this node");
        return;
    }

    /* tables present? (a node below generation 8's schema has none) */
    int tb = 0;
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' "
                "AND name IN ('v2_gov_proposals', 'v2_gov_votes')",
                -1, &st, NULL) != SQLITE_OK ||
            sqlite3_step(st) != SQLITE_ROW) {
            sqlite3_finalize(st);
            send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "schema unreadable");
            return;
        }
        tb = sqlite3_column_int(st, 0) == 2 ? 1 : 0;
        sqlite3_finalize(st);
    }

    gov_row_t *rows = calloc(GOV_RPC_MAX_PROPOSALS + 1u, sizeof(*rows));
    size_t nrows = 0;
    gov_set_t tipset;
    memset(&tipset, 0, sizeof(tipset));
    int tip_have = 0;
    uint8_t *buf = NULL;
    if (!rows) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "alloc failed");
        return;
    }
    if (tb) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT pkey, new_value, proposal_height, nonce, proposer, "
                "status FROM v2_gov_proposals "
                "WHERE (?1 < 0 OR status = ?1) AND "
                "(?2 < 0 OR substr(pkey, 1, 4) = ?3) "
                "ORDER BY proposal_height DESC, pkey ASC LIMIT ?4",
                -1, &st, NULL) != SQLITE_OK) {
            sqlite3_finalize(st);
            goto fault;
        }
        uint8_t pid4[4] = { 0, 0, 0, (uint8_t)(f_p < 0 ? 0 : f_p) };
        sqlite3_bind_int(st, 1, f_st);
        sqlite3_bind_int(st, 2, f_p);
        sqlite3_bind_blob(st, 3, pid4, 4, SQLITE_STATIC);
        sqlite3_bind_int(st, 4, (int)GOV_RPC_MAX_PROPOSALS + 1);
        int s;
        while ((s = sqlite3_step(st)) == SQLITE_ROW) {
            gov_row_t *r = &rows[nrows];
            if (sqlite3_column_type(st, 0) != SQLITE_BLOB ||
                sqlite3_column_bytes(st, 0) != 12 ||
                sqlite3_column_type(st, 1) != SQLITE_INTEGER ||
                sqlite3_column_type(st, 2) != SQLITE_INTEGER ||
                sqlite3_column_type(st, 3) != SQLITE_INTEGER ||
                sqlite3_column_type(st, 4) != SQLITE_BLOB ||
                sqlite3_column_bytes(st, 4) != 64 ||
                sqlite3_column_type(st, 5) != SQLITE_INTEGER) {
                sqlite3_finalize(st);
                goto fault;
            }
            memcpy(r->pkey, sqlite3_column_blob(st, 0), 12);
            r->nv = (uint64_t)sqlite3_column_int64(st, 1);
            r->ph = (uint64_t)sqlite3_column_int64(st, 2);
            r->nonce = (uint64_t)sqlite3_column_int64(st, 3);
            memcpy(r->proposer, sqlite3_column_blob(st, 4), 64);
            r->status = (uint8_t)sqlite3_column_int(st, 5);
            nrows++;
        }
        sqlite3_finalize(st);
        if (s != SQLITE_DONE) goto fault;
        /* the set governing tip + 1's votes: block tip's snapshot */
        const int lr = gov_set_load(w, tip, &tipset);
        if (lr < 0) goto fault;
        tip_have = lr == 0;
    }
    {
        const size_t shown = nrows > GOV_RPC_MAX_PROPOSALS
                                 ? GOV_RPC_MAX_PROPOSALS : nrows;
        /* per proposal: 15 keys, a 64-byte bstr, 14 numbers: < 400 B */
        const size_t buf_size = 1024 + (shown ? shown : 1u) * 512u;
        buf = malloc(buf_size);
        if (!buf) goto fault;
        cbor_encoder_t enc;
        cbor_encoder_init(&enc, buf, buf_size);
        enc_dnac_response(&enc, txn_id, "dnac_gov_proposals", 5);
        cbor_encode_cstr(&enc, "tip");  cbor_encode_uint(&enc, tip);
        cbor_encode_cstr(&enc, "tb");   cbor_encode_uint(&enc, (uint64_t)tb);
        cbor_encode_cstr(&enc, "tp");
        cbor_encode_uint(&enc, tip_have ? tipset.total : 0u);
        cbor_encode_cstr(&enc, "more");
        /* a CBOR bool: the tier-2 envelope decoder (nodus_tier2.c, "more")
         * refuses any other type under this key */
        cbor_encode_bool(&enc, nrows > GOV_RPC_MAX_PROPOSALS);
        cbor_encode_cstr(&enc, "props");
        cbor_encode_array(&enc, shown);
        for (size_t i = 0; i < shown; i++) {
            const gov_row_t *r = &rows[i];
            const uint32_t pid = ((uint32_t)r->pkey[0] << 24) |
                                 ((uint32_t)r->pkey[1] << 16) |
                                 ((uint32_t)r->pkey[2] << 8) | r->pkey[3];
            uint64_t eff = 0;
            for (int b = 0; b < 8; b++) eff = (eff << 8) | r->pkey[4 + b];
            const uint64_t T = r->ph + (uint64_t)DNAC_GOV_WINDOW_BLOCKS;
            uint8_t src = 0;
            gov_set_t tset;
            const gov_set_t *use = NULL;
            memset(&tset, 0, sizeof(tset));
            if (r->status == DNAC_GOV_STATUS_OPEN) {
                if (tip_have) { use = &tipset; src = 1; }
            } else {
                /* 1 = no snapshot stored for T - 1's epoch: counts 0, src 0;
                 * -1 = a read fault: an error reply, never a made-up 0 */
                const int sr = gov_set_load(w, T - 1u, &tset);
                if (sr < 0) goto fault;
                if (sr == 0) { use = &tset; src = 2; }
            }
            gov_tally_t c;
            memset(&c, 0, sizeof(c));
            if (gov_count_votes(w, r->pkey, use, &c) != 0) {
                gov_set_free(&tset);
                goto fault;
            }
            cbor_encode_map(&enc, 15);
            cbor_encode_cstr(&enc, "pid");  cbor_encode_uint(&enc, pid);
            cbor_encode_cstr(&enc, "eff");  cbor_encode_uint(&enc, eff);
            cbor_encode_cstr(&enc, "nv");   cbor_encode_uint(&enc, r->nv);
            cbor_encode_cstr(&enc, "ph");   cbor_encode_uint(&enc, r->ph);
            cbor_encode_cstr(&enc, "t");    cbor_encode_uint(&enc, T);
            cbor_encode_cstr(&enc, "nc");   cbor_encode_uint(&enc, r->nonce);
            cbor_encode_cstr(&enc, "pr");
            cbor_encode_bstr(&enc, r->proposer, 64);
            cbor_encode_cstr(&enc, "st");   cbor_encode_uint(&enc, r->status);
            cbor_encode_cstr(&enc, "nvt");  cbor_encode_uint(&enc, c.nvt);
            cbor_encode_cstr(&enc, "src");  cbor_encode_uint(&enc, src);
            cbor_encode_cstr(&enc, "y");    cbor_encode_uint(&enc, c.y);
            cbor_encode_cstr(&enc, "n");    cbor_encode_uint(&enc, c.n);
            cbor_encode_cstr(&enc, "a");    cbor_encode_uint(&enc, c.a);
            cbor_encode_cstr(&enc, "v");    cbor_encode_uint(&enc, c.v);
            cbor_encode_cstr(&enc, "tot");
            cbor_encode_uint(&enc, use ? use->total : 0u);
            gov_set_free(&tset);
        }
        size_t rlen = cbor_encoder_len(&enc);
        if (rlen > 0) nodus_tcp_send(conn, buf, rlen);
        else send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                        "response buffer overflow");
    }
    free(buf);
    gov_set_free(&tipset);
    free(rows);
    return;
fault:
    free(buf);
    gov_set_free(&tipset);
    free(rows);
    send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
               "governance rows unreadable");
}

/* ── dnac_upgrade_gauge ───────────────────────────────────────────────
 *
 * The upgrade gauge (plan step 9; operator Q-11 (a): DISPLAY ONLY — it
 * gates nothing, no vote, proposal or block reads it). For each seat of
 * the committee that governs the votes of block tip + 1 (block tip's
 * snapshot) it shows the `version` and `protocol_version.app` the seat's
 * 4004 peer announced in its NodeInfo (shared/dnac/cmt_p2p_nodeinfo.h;
 * the reference's p2p/node_info.go DefaultNodeInfo), the seat's counted
 * power, and the power summed per announced build. A NodeInfo is the
 * peer's own word — self-reported, never a proof; a seat with no
 * connected peer is "unknown", this node's own seat shows its own values.
 *
 * Request  "a": {} (none)
 * Response "r": {"tip" u64, "tp" u64 (total counted power of the set),
 *                "seats": [ per seat, snapshot order: {"fp" bstr64 (the
 *                seat's fingerprint), "pw" u64, "st" u8 (0 a connected
 *                peer, 1 this node, 2 unknown), "ver" tstr (<=
 *                NODUS_W_P2P_BUILD_VER_CAP - 1; "" when unknown), "app"
 *                u64} ],
 *                "vers": [ per announced build, ascending (ver, app):
 *                {"ver" tstr, "app" u64, "pw" u64 (power summed), "n"
 *                u32 (seats)} ],
 *                "unk": {"pw" u64, "n" u32} the unknown seats}
 * No snapshot for the tip's epoch (epoch 0) is NOT_FOUND. */
static int gauge_lookup_real(nodus_witness_t *w,
                             const uint8_t pk[NODUS_PK_BYTES],
                             nodus_witness_p2p_build_t *out) {
    memset(out, 0, sizeof(*out));
    if (!w->p2p) return 2;
    return nodus_witness_p2p_build_by_pk(w->p2p, pk, out);
}

static nodus_gauge_lookup_fn g_gauge_lookup = gauge_lookup_real;

void nodus_witness_gauge_lookup_set(nodus_gauge_lookup_fn fn) {
    g_gauge_lookup = fn ? fn : gauge_lookup_real;
}

typedef struct {
    char     ver[NODUS_W_P2P_BUILD_VER_CAP];
    uint64_t app;
    uint64_t pw;
    uint32_t n;
} gauge_ver_t;

static int gauge_ver_cmp(const void *a, const void *b) {
    const gauge_ver_t *x = a, *y = b;
    int c = strcmp(x->ver, y->ver);
    if (c != 0) return c;
    return x->app < y->app ? -1 : x->app > y->app ? 1 : 0;
}

static void handle_dnac_upgrade_gauge(nodus_witness_t *w,
                                      struct nodus_tcp_conn *conn,
                                      uint32_t txn_id) {
    uint64_t tip = 0;
    if (hf4_tip(w, &tip) != 0) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "no version-3 chain on this node");
        return;
    }
    gov_set_t set;
    const int lr = gov_set_load(w, tip, &set);
    if (lr == 1) {
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "no governing snapshot stored for this epoch");
        return;
    }
    if (lr != 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "governing committee unreadable");
        return;
    }
    const size_t n = set.snap->active_count;
    nodus_witness_p2p_build_t *bd = calloc(n ? n : 1u, sizeof(*bd));
    uint8_t *stt = calloc(n ? n : 1u, 1);
    gauge_ver_t *vs = calloc(n ? n : 1u, sizeof(*vs));
    const size_t buf_size = 2048 + (n ? n : 1u) * 384u;
    uint8_t *buf = malloc(buf_size);
    if (!bd || !stt || !vs || !buf) {
        free(bd); free(stt); free(vs); free(buf);
        gov_set_free(&set);
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "alloc failed");
        return;
    }
    size_t nv = 0;
    uint64_t unk_pw = 0;
    uint32_t unk_n = 0;
    for (size_t i = 0; i < n; i++) {
        int r = g_gauge_lookup(w, set.snap->entries[i].pubkey, &bd[i]);
        if (r != 0 && r != 1) { r = 2; memset(&bd[i], 0, sizeof(bd[i])); }
        stt[i] = (uint8_t)r;
        if (r == 2) {
            unk_pw += set.power[i];
            unk_n++;
            continue;
        }
        size_t j;
        for (j = 0; j < nv; j++)
            if (vs[j].app == bd[i].app && strcmp(vs[j].ver, bd[i].version) == 0)
                break;
        if (j == nv) {
            snprintf(vs[nv].ver, sizeof(vs[nv].ver), "%s", bd[i].version);
            vs[nv].app = bd[i].app;
            nv++;
        }
        vs[j].pw += set.power[i];
        vs[j].n++;
    }
    if (nv > 1) qsort(vs, nv, sizeof(*vs), gauge_ver_cmp);

    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, buf_size);
    enc_dnac_response(&enc, txn_id, "dnac_upgrade_gauge", 5);
    cbor_encode_cstr(&enc, "tip");  cbor_encode_uint(&enc, tip);
    cbor_encode_cstr(&enc, "tp");   cbor_encode_uint(&enc, set.total);
    cbor_encode_cstr(&enc, "seats");
    cbor_encode_array(&enc, n);
    for (size_t i = 0; i < n; i++) {
        cbor_encode_map(&enc, 5);
        cbor_encode_cstr(&enc, "fp");  cbor_encode_bstr(&enc, set.fp[i], 64);
        cbor_encode_cstr(&enc, "pw");  cbor_encode_uint(&enc, set.power[i]);
        cbor_encode_cstr(&enc, "st");  cbor_encode_uint(&enc, stt[i]);
        cbor_encode_cstr(&enc, "ver"); cbor_encode_cstr(&enc, bd[i].version);
        cbor_encode_cstr(&enc, "app"); cbor_encode_uint(&enc, bd[i].app);
    }
    cbor_encode_cstr(&enc, "vers");
    cbor_encode_array(&enc, nv);
    for (size_t j = 0; j < nv; j++) {
        cbor_encode_map(&enc, 4);
        cbor_encode_cstr(&enc, "ver"); cbor_encode_cstr(&enc, vs[j].ver);
        cbor_encode_cstr(&enc, "app"); cbor_encode_uint(&enc, vs[j].app);
        cbor_encode_cstr(&enc, "pw");  cbor_encode_uint(&enc, vs[j].pw);
        cbor_encode_cstr(&enc, "n");   cbor_encode_uint(&enc, vs[j].n);
    }
    cbor_encode_cstr(&enc, "unk");
    cbor_encode_map(&enc, 2);
    cbor_encode_cstr(&enc, "pw");  cbor_encode_uint(&enc, unk_pw);
    cbor_encode_cstr(&enc, "n");   cbor_encode_uint(&enc, unk_n);
    size_t rlen = cbor_encoder_len(&enc);
    if (rlen > 0) nodus_tcp_send(conn, buf, rlen);
    else send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                    "response buffer overflow");
    free(bd); free(stt); free(vs); free(buf);
    gov_set_free(&set);
}

/* ════════════════════════════════════════════════════════════════════
 * Light storage node, package 3 - fair admission (plan
 * docs/plans/approved/2026-12-23-light-storage-node.md §5.11) and
 * dnac_storage_rows (§6.1). Contract: nodus_witness_handlers.h.
 * ════════════════════════════════════════════════════════════════════ */

#include <time.h>

_Static_assert(NODUS_LIGHT_BLOCK_RATE_PER_SEC >=
               NODUS_ADM_LB_MEMBER_BURST + NODUS_ADM_LB_STRANGER_BURST,
               "the light block bucket holds the members' and the strangers' "
               "bursts together");
#ifdef NODUS_EVM_ENABLED
_Static_assert(NODUS_STATE_PROOF_PRODUCTION_BURST >=
               NODUS_ADM_PROOF_MEMBER_BURST + NODUS_ADM_PROOF_STRANGER_BURST,
               "the proof service's bucket holds the members' and the "
               "strangers' bursts together");
/* wallet node list plan 7.3 N-d: the members' and the strangers' rates
 * together are the proof service's rate (5 a second: 1.5 + 3.5) */
_Static_assert((int64_t)NODUS_STATE_PROOF_PRODUCTION_RATE * 1000 >=
               (int64_t)NODUS_ADM_PROOF_MEMBER_MILLI +
               (int64_t)NODUS_ADM_PROOF_STRANGER_MILLI,
               "the proof service's rate carries the members' and the "
               "strangers' rates together");
#endif
/* wallet node list plan 7.3 N-b / N-e: the burst of an address admits one
 * block of the largest size (its light block bytes and its frame), and the
 * strangers' burst holds the address's */
_Static_assert((int64_t)NODUS_ADM_ADDR_BYTES_BURST >=
               (int64_t)NODUS_ADM_LIGHT_BLOCK_LARGEST +
               (int64_t)NODUS_LIGHT_BLOCK_ENVELOPE_MAX,
               "an address's byte burst admits one block of the largest size");
_Static_assert((int64_t)NODUS_ADM_STRANGER_BYTES_BURST >=
               (int64_t)NODUS_ADM_ADDR_BYTES_BURST,
               "the strangers' byte burst holds an address's");
_Static_assert(NODUS_ADM_STRANGER_BYTES_PER_SEC > 0 &&
               NODUS_ADM_ADDR_BYTES_PER_SEC > 0 &&
               NODUS_ADM_ADDR_PROOF_MILLI > 0 && NODUS_ADM_ADDR_ROWS_MILLI > 0 &&
               NODUS_ADM_ADDR_PROOF_BURST >= 1 && NODUS_ADM_ADDR_ROWS_BURST >= 1 &&
               NODUS_ADM_ADDR_LB_MILLI > 0 && NODUS_ADM_ADDR_LB_BURST >= 1 &&
               NODUS_ADM_ADDR_TABLE >= NODUS_ADM_ADDR_PROBE,
               "the strangers' limits are positive and the address table "
               "holds a probe");

/* one member cannot take the members' bucket (header) */
#define ADM_KEY_BELOW(KEY_MILLI, KEY_BURST, MILLI, BURST) \
    _Static_assert((KEY_MILLI) > 0 && (KEY_MILLI) < (MILLI) && \
                   (KEY_BURST) >= 1 && (KEY_BURST) < (BURST), \
                   "a member's own limit is below the members' bucket")
ADM_KEY_BELOW(NODUS_ADM_KEY_LB_MILLI, NODUS_ADM_KEY_LB_BURST,
              NODUS_ADM_LB_MEMBER_MILLI, NODUS_ADM_LB_MEMBER_BURST);
ADM_KEY_BELOW(NODUS_ADM_KEY_PROOF_MILLI, NODUS_ADM_KEY_PROOF_BURST,
              NODUS_ADM_PROOF_MEMBER_MILLI, NODUS_ADM_PROOF_MEMBER_BURST);
ADM_KEY_BELOW(NODUS_ADM_KEY_ROWS_MILLI, NODUS_ADM_KEY_ROWS_BURST,
              NODUS_ADM_ROWS_MEMBER_MILLI, NODUS_ADM_ROWS_MEMBER_BURST);
ADM_KEY_BELOW(NODUS_ADM_KEY_HASHLIST_MILLI, NODUS_ADM_KEY_HASHLIST_BURST,
              NODUS_ADM_HASHLIST_MILLI, NODUS_ADM_HASHLIST_BURST);

/* ── the buckets ─────────────────────────────────────────────────────── */

typedef struct {
    uint8_t fp[64];                         /* first: the sort key           */
    int64_t key_tat[NODUS_ADM_KINDS];       /* this member's own limits      */
} adm_member_t;

/* One address of the share table (N-e): its four buckets in the GCRA form.
 * A slot is FREE when it was never used or when all four buckets are full
 * again (every tat at or before now): such an entry is the same as no entry. */
typedef struct {
    bool    used;
    uint8_t family;
    uint8_t key[8];
    int64_t bytes_tat, proof_tat, rows_tat, lb_tat;
} adm_addr_t;

struct nodus_fair_adm {
    nodus_adm_limits_t        lim;
    adm_member_t             *m;            /* sorted by fp, unique          */
    size_t                    n;
    int64_t                   m_tat[NODUS_ADM_KINDS];   /* members' buckets  */
    int64_t                   s_tat[NODUS_ADM_KINDS];   /* strangers'        */
    int64_t                   str_bytes_tat; /* N-b: the strangers' bytes    */
    adm_addr_t               *addr;         /* N-e: lim.addr.table slots, or NULL */
    bool                      hl_busy;      /* one hash list read at a time  */
    nodus_fair_adm_counters_t c;
    /* nodus_witness_fair_adm_refresh */
    bool                      tried;
    int64_t                   last_try_ns;
    bool                      loaded;
    bool                      complete;     /* set(H) was there              */
    uint64_t                  loaded_H;
};

static int64_t adm_interval(int64_t per_1000_s)
{
    return per_1000_s > 0 ? NODUS_ADM_MILLI_NS(per_1000_s) : 0;
}

static void adm_kind_set(nodus_adm_kind_limits_t *k, int64_t member_milli,
                         uint32_t member_burst, int64_t stranger_milli,
                         uint32_t stranger_burst, int64_t key_milli,
                         uint32_t key_burst)
{
    k->member_interval_ns = adm_interval(member_milli);
    k->member_burst = member_burst;
    k->stranger_interval_ns = adm_interval(stranger_milli);
    k->stranger_burst = stranger_burst;
    k->key_interval_ns = adm_interval(key_milli);
    k->key_burst = key_burst;
}

void nodus_adm_limits_default(nodus_adm_limits_t *lim)
{
    if (!lim) return;
    memset(lim, 0, sizeof(*lim));
    adm_kind_set(&lim->kind[NODUS_ADM_LIGHT_BLOCK],
                 NODUS_ADM_LB_MEMBER_MILLI, NODUS_ADM_LB_MEMBER_BURST,
                 NODUS_ADM_LB_STRANGER_MILLI, NODUS_ADM_LB_STRANGER_BURST,
                 NODUS_ADM_KEY_LB_MILLI, NODUS_ADM_KEY_LB_BURST);
    adm_kind_set(&lim->kind[NODUS_ADM_PROOF],
                 NODUS_ADM_PROOF_MEMBER_MILLI, NODUS_ADM_PROOF_MEMBER_BURST,
                 NODUS_ADM_PROOF_STRANGER_MILLI, NODUS_ADM_PROOF_STRANGER_BURST,
                 NODUS_ADM_KEY_PROOF_MILLI, NODUS_ADM_KEY_PROOF_BURST);
    adm_kind_set(&lim->kind[NODUS_ADM_ROWS],
                 NODUS_ADM_ROWS_MEMBER_MILLI, NODUS_ADM_ROWS_MEMBER_BURST,
                 NODUS_ADM_ROWS_STRANGER_MILLI, NODUS_ADM_ROWS_STRANGER_BURST,
                 NODUS_ADM_KEY_ROWS_MILLI, NODUS_ADM_KEY_ROWS_BURST);
    /* hash lists: members only (no stranger bucket) */
    adm_kind_set(&lim->kind[NODUS_ADM_HASHLIST],
                 NODUS_ADM_HASHLIST_MILLI, NODUS_ADM_HASHLIST_BURST, 0, 0,
                 NODUS_ADM_KEY_HASHLIST_MILLI, NODUS_ADM_KEY_HASHLIST_BURST);
    lim->stranger_reader_reserve = NODUS_ADM_STRANGER_READER_RESERVE;
    /* wallet node list plan 7.3: N-b and N-e */
    lim->stranger_bytes_per_sec = NODUS_ADM_STRANGER_BYTES_PER_SEC;
    lim->stranger_bytes_burst   = NODUS_ADM_STRANGER_BYTES_BURST;
    lim->addr.bytes_per_sec     = NODUS_ADM_ADDR_BYTES_PER_SEC;
    lim->addr.bytes_burst       = NODUS_ADM_ADDR_BYTES_BURST;
    lim->addr.proof_interval_ns = adm_interval(NODUS_ADM_ADDR_PROOF_MILLI);
    lim->addr.proof_burst       = NODUS_ADM_ADDR_PROOF_BURST;
    lim->addr.rows_interval_ns  = adm_interval(NODUS_ADM_ADDR_ROWS_MILLI);
    lim->addr.rows_burst        = NODUS_ADM_ADDR_ROWS_BURST;
    lim->addr.lb_interval_ns    = adm_interval(NODUS_ADM_ADDR_LB_MILLI);
    lim->addr.lb_burst          = NODUS_ADM_ADDR_LB_BURST;
    lim->addr.table             = NODUS_ADM_ADDR_TABLE;
}

/* The bucket in its GCRA form (theoretical arrival time), as the light block
 * limiter above: a token is there while the instant `tat` lies at most
 * burst - 1 intervals ahead of now. A refusal changes nothing. */
static bool adm_gcra_take(int64_t tat, int64_t interval, uint32_t burst,
                          int64_t now, int64_t *new_tat)
{
    if (interval <= 0 || burst == 0 || now < 0) return false;
    if ((int64_t)burst > (INT64_MAX / 4) / interval) return false;
    const int64_t horizon = (int64_t)(burst + 1) * interval;
    if (now > INT64_MAX - horizon) return false;
    const int64_t t = tat > now ? tat : now;
    if (t - now > (int64_t)(burst - 1) * interval) return false;
    *new_tat = t + interval;
    return true;
}

static int64_t adm_bytes_ns(int64_t bytes, int64_t per_sec);

nodus_fair_adm_t *nodus_fair_adm_new(const nodus_adm_limits_t *lim)
{
    nodus_adm_limits_t d;
    if (!lim) {
        nodus_adm_limits_default(&d);
        lim = &d;
    }
    /* the members' bucket always holds at least 2 answers: a stranger may
     * take from it only while it is full and must leave one behind */
    for (int k = 0; k < NODUS_ADM_KINDS; k++)
        if (lim->kind[k].member_interval_ns <= 0 ||
            lim->kind[k].member_burst < 2)
            return NULL;
    /* the strangers' limits (wallet node list plan 7.3): a negative value or
     * a table above 64 K slots is a setting that cannot be meant */
    if (lim->stranger_bytes_per_sec < 0 || lim->stranger_bytes_burst < 0 ||
        (lim->stranger_bytes_per_sec > 0 && lim->stranger_bytes_burst <= 0) ||
        lim->addr.bytes_per_sec < 0 || lim->addr.bytes_burst < 0 ||
        (lim->addr.bytes_per_sec > 0 && lim->addr.bytes_burst <= 0) ||
        lim->addr.proof_interval_ns < 0 || lim->addr.rows_interval_ns < 0 ||
        lim->addr.lb_interval_ns < 0 ||
        (lim->addr.proof_interval_ns > 0 && lim->addr.proof_burst == 0) ||
        (lim->addr.rows_interval_ns > 0 && lim->addr.rows_burst == 0) ||
        (lim->addr.lb_interval_ns > 0 && lim->addr.lb_burst == 0) ||
        lim->addr.table > 65536u)
        return NULL;
    /* a charge never puts a byte bucket more than NODUS_ADM_DEBT_MAX_NS ahead
     * (adm_bytes_take), so a burst that takes longer than that to refill could
     * never be used up: the limit would silently not hold */
    if (adm_bytes_ns(lim->stranger_bytes_burst, lim->stranger_bytes_per_sec) >
            NODUS_ADM_DEBT_MAX_NS ||
        adm_bytes_ns(lim->addr.bytes_burst, lim->addr.bytes_per_sec) >
            NODUS_ADM_DEBT_MAX_NS)
        return NULL;
    struct nodus_fair_adm *a = calloc(1, sizeof(*a));
    if (!a) return NULL;
    a->lim = *lim;
    if (lim->addr.table) {
        a->addr = calloc(lim->addr.table, sizeof(*a->addr));
        if (!a->addr) { free(a); return NULL; }
    }
    return a;
}

void nodus_fair_adm_free(nodus_fair_adm_t *a)
{
    if (!a) return;
    free(a->m);
    free(a->addr);
    free(a);
}

static int adm_member_cmp(const void *x, const void *y)
{
    return memcmp(x, y, 64);
}

static adm_member_t *adm_find(const struct nodus_fair_adm *a,
                              const uint8_t fp[64])
{
    size_t lo = 0, hi = a->n;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const int c = memcmp(a->m[mid].fp, fp, 64);
        if (c == 0) return &a->m[mid];
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

int nodus_fair_adm_set_members(nodus_fair_adm_t *a, const uint8_t (*fps)[64],
                               size_t n)
{
    if (!a || (n && !fps) || n > NODUS_ADM_MEMBERS_MAX) return -1;
    adm_member_t *nm = n ? calloc(n, sizeof(*nm)) : NULL;
    if (n && !nm) return -1;
    for (size_t i = 0; i < n; i++) memcpy(nm[i].fp, fps[i], 64);
    if (n > 1) qsort(nm, n, sizeof(*nm), adm_member_cmp);
    size_t u = 0;
    for (size_t i = 0; i < n; i++) {
        if (u > 0 && memcmp(nm[u - 1].fp, nm[i].fp, 64) == 0) continue;
        if (u != i) memcpy(nm[u].fp, nm[i].fp, 64);
        u++;
    }
    /* a member that stays keeps its own counters */
    for (size_t i = 0; i < u; i++) {
        const adm_member_t *old = adm_find(a, nm[i].fp);
        if (old) memcpy(nm[i].key_tat, old->key_tat, sizeof(nm[i].key_tat));
    }
    free(a->m);
    a->m = nm;
    a->n = u;
    return 0;
}

bool nodus_fair_adm_is_member(const nodus_fair_adm_t *a, const uint8_t fp[64])
{
    return a && fp && adm_find(a, fp) != NULL;
}

size_t nodus_fair_adm_member_count(const nodus_fair_adm_t *a)
{
    return a ? a->n : 0;
}

nodus_adm_result_t nodus_fair_adm_admit(nodus_fair_adm_t *a,
                                        nodus_adm_kind_t kind,
                                        const uint8_t *fp, int64_t now_ns)
{
    if (!a || (int)kind < 0 || kind >= NODUS_ADM_KINDS) return NODUS_ADM_REFUSED_RATE;
    const nodus_adm_kind_limits_t *L = &a->lim.kind[kind];
    adm_member_t *m = fp ? adm_find(a, fp) : NULL;
    int64_t nt = 0;

    if (kind == NODUS_ADM_HASHLIST) {
        /* members only, one read at a time: the other readers stay free */
        if (!m) {
            a->c.refused_not_member[kind]++;
            return NODUS_ADM_REFUSED_NOT_MEMBER;
        }
        if (a->hl_busy) {
            a->c.refused_busy++;
            return NODUS_ADM_REFUSED_BUSY;
        }
    }
    if (m) {
        int64_t nkt = 0;
        const bool keyed = L->key_interval_ns > 0;
        if (keyed && !adm_gcra_take(m->key_tat[kind], L->key_interval_ns,
                                    L->key_burst, now_ns, &nkt)) {
            a->c.refused_key[kind]++;
            return NODUS_ADM_REFUSED_KEY;
        }
        if (!adm_gcra_take(a->m_tat[kind], L->member_interval_ns,
                           L->member_burst, now_ns, &nt)) {
            a->c.refused_rate[NODUS_ADM_MEMBER][kind]++;
            return NODUS_ADM_REFUSED_RATE;
        }
        if (keyed) m->key_tat[kind] = nkt;
        a->m_tat[kind] = nt;
        if (kind == NODUS_ADM_HASHLIST) a->hl_busy = true;
        a->c.admitted[NODUS_ADM_MEMBER][kind]++;
        return NODUS_ADM_OK;
    }
    /* a stranger: its own bucket, then the members' bucket while it is FULL
     * (idle): the token taken leaves at least one of the >= 2 behind */
    if (adm_gcra_take(a->s_tat[kind], L->stranger_interval_ns,
                      L->stranger_burst, now_ns, &nt)) {
        a->s_tat[kind] = nt;
        a->c.admitted[NODUS_ADM_STRANGER][kind]++;
        return NODUS_ADM_OK;
    }
    if (now_ns >= 0 && a->m_tat[kind] <= now_ns &&
        adm_gcra_take(a->m_tat[kind], L->member_interval_ns, L->member_burst,
                      now_ns, &nt)) {
        a->m_tat[kind] = nt;
        a->c.borrowed[kind]++;
        a->c.admitted[NODUS_ADM_STRANGER][kind]++;
        return NODUS_ADM_OK;
    }
    a->c.refused_rate[NODUS_ADM_STRANGER][kind]++;
    return NODUS_ADM_REFUSED_RATE;
}

void nodus_fair_adm_hashlist_done(nodus_fair_adm_t *a)
{
    if (a) a->hl_busy = false;
}

/* ── the strangers' byte bucket (N-b) and the share of an address (N-e) ────
 * Wallet node list plan 7.3. A byte bucket is the same GCRA as the others
 * with the unit "the time `bytes` take at the rate": `tat` is the instant at
 * which it is full again, a bucket holds `burst` bytes at most, and a charge
 * moves `tat` on by the time of the bytes. Unlike a count it may go into DEBT
 * (tat further ahead than the burst): that is how an answer whose size is
 * known only after it was built (a built block, a proof, rows) is charged.
 *
 * THE CHARGING RULE (the bound the plan asks for: no sequence of requests
 * gets more than the limit plus one answer for each request in work):
 *   - a kept block: its exact frame size is known, so it is checked to FIT
 *     and charged at once, before it is sent (nodus_fair_adm_admit_kept);
 *   - a built block, a proof, rows: the request is let in while the bucket
 *     holds ANYTHING (tokens > 0, nodus_fair_adm_admit_from) and charged with
 *     the real size after the answer exists. The charge is made on THIS LOOP,
 *     to the strangers' bytes and to the asker's address, for the bytes sent:
 *     a built block right after its send (handle_dnac_light_block); a proof
 *     and a rows answer when the service delivers it (deliver() in
 *     nodus_witness_state_proof.c and nodus_witness_read_svc.c, the address
 *     and the class travel in the completion tag). Nothing is charged for a
 *     dropped job, a connection that has gone, an error answer, or a member.
 *     Between admission and charge only requests that are in work are
 *     uncharged: a built block runs on this loop, so one; a proof, one for
 *     each proof reader; rows, one for each job of the read service. Each of
 *     them can overdraw the bucket by its own answer, never more. The debt
 *     then delays the next request by its own time, and is capped at
 *     NODUS_ADM_DEBT_MAX_NS. */

/* the time `bytes` take at `per_sec` */
static int64_t adm_bytes_ns(int64_t bytes, int64_t per_sec)
{
    const int64_t cap = INT64_MAX / 1000000000LL;      /* no overflow */
    if (bytes <= 0 || per_sec <= 0) return 0;
    if (bytes > cap) bytes = cap;
    return bytes * 1000000000LL / per_sec;
}

/* Does the bucket hold room for `bytes` at `now`? bytes <= 0: anything at all. */
static bool adm_bytes_room(int64_t tat, int64_t per_sec, int64_t burst,
                           int64_t now, int64_t bytes)
{
    if (now < 0 || per_sec <= 0 || burst <= 0) return false;
    const int64_t used  = tat > now ? tat - now : 0;
    const int64_t avail = adm_bytes_ns(burst, per_sec) - used;
    if (avail <= 0) return false;
    return bytes <= 0 || adm_bytes_ns(bytes, per_sec) <= avail;
}

static int64_t adm_bytes_take(int64_t tat, int64_t per_sec, int64_t now,
                              int64_t bytes)
{
    /* saturating: whatever the clock says, no sum here overflows */
    const int64_t base = tat > now ? tat : now;
    const int64_t inc  = adm_bytes_ns(bytes, per_sec);
    const int64_t cap  = now > INT64_MAX - NODUS_ADM_DEBT_MAX_NS
                             ? INT64_MAX : now + NODUS_ADM_DEBT_MAX_NS;
    int64_t t = base > INT64_MAX - inc ? INT64_MAX : base + inc;
    if (t > cap) t = cap;
    return t;
}

static bool adm_addr_idle(const adm_addr_t *e, int64_t now)
{
    return e->bytes_tat <= now && e->proof_tat <= now && e->rows_tat <= now &&
           e->lb_tat <= now;
}

/* The slot of `k`, or a free one claimed for it, or NULL when the table is
 * full of addresses that are active. The table is a fixed array searched over
 * NODUS_ADM_ADDR_PROBE slots from the address's hash: bounded memory (the
 * constant NODUS_ADM_ADDR_TABLE), bounded work. An address that gets no slot
 * is treated as one that is not known (it has no share of its own). */
static adm_addr_t *adm_addr_get(struct nodus_fair_adm *a,
                                const nodus_adm_addr_t *k, int64_t now)
{
    if (!a->addr || !k || now < 0) return NULL;
    const uint32_t n = a->lim.addr.table;
    uint32_t h = 2166136261u;                          /* FNV-1a, node-local */
    h = (h ^ k->family) * 16777619u;
    for (size_t i = 0; i < sizeof(k->key); i++) h = (h ^ k->key[i]) * 16777619u;
    adm_addr_t *spare = NULL;
    for (uint32_t p = 0; p < NODUS_ADM_ADDR_PROBE && p < n; p++) {
        adm_addr_t *e = &a->addr[(h + p) % n];
        if (e->used && e->family == k->family &&
            memcmp(e->key, k->key, sizeof(e->key)) == 0)
            return e;
        if (!spare && (!e->used || adm_addr_idle(e, now))) spare = e;
    }
    if (!spare) {
        a->c.addr_no_slot++;
        return NULL;
    }
    memset(spare, 0, sizeof(*spare));
    spare->used = true;
    spare->family = k->family;
    memcpy(spare->key, k->key, sizeof(spare->key));
    return spare;
}

/* Has the address a share left for a request of `kind`: a token of its own in
 * the bucket of the kind (proofs, rows) and something in its byte bucket? */
static bool adm_addr_within(const struct nodus_fair_adm *a, const adm_addr_t *e,
                            nodus_adm_kind_t kind, int64_t now)
{
    const nodus_adm_share_t *s = &a->lim.addr;
    int64_t nt;
    if (s->bytes_per_sec > 0 &&
        !adm_bytes_room(e->bytes_tat, s->bytes_per_sec, s->bytes_burst, now, 0))
        return false;
    if (kind == NODUS_ADM_PROOF && s->proof_interval_ns > 0 &&
        !adm_gcra_take(e->proof_tat, s->proof_interval_ns, s->proof_burst, now, &nt))
        return false;
    if (kind == NODUS_ADM_ROWS && s->rows_interval_ns > 0 &&
        !adm_gcra_take(e->rows_tat, s->rows_interval_ns, s->rows_burst, now, &nt))
        return false;
    if (kind == NODUS_ADM_LIGHT_BLOCK && s->lb_interval_ns > 0 &&
        !adm_gcra_take(e->lb_tat, s->lb_interval_ns, s->lb_burst, now, &nt))
        return false;
    return true;
}

static void adm_addr_take(const struct nodus_fair_adm *a, adm_addr_t *e,
                          nodus_adm_kind_t kind, int64_t now)
{
    const nodus_adm_share_t *s = &a->lim.addr;
    int64_t nt;
    if (kind == NODUS_ADM_PROOF && s->proof_interval_ns > 0 &&
        adm_gcra_take(e->proof_tat, s->proof_interval_ns, s->proof_burst, now, &nt))
        e->proof_tat = nt;
    if (kind == NODUS_ADM_ROWS && s->rows_interval_ns > 0 &&
        adm_gcra_take(e->rows_tat, s->rows_interval_ns, s->rows_burst, now, &nt))
        e->rows_tat = nt;
    if (kind == NODUS_ADM_LIGHT_BLOCK && s->lb_interval_ns > 0 &&
        adm_gcra_take(e->lb_tat, s->lb_interval_ns, s->lb_burst, now, &nt))
        e->lb_tat = nt;
}

/* "The strangers' bucket is full": nobody of the strangers has used this kind
 * or the bytes lately, i.e. the node has capacity to spare for them. */
static bool adm_strangers_full(const struct nodus_fair_adm *a,
                               nodus_adm_kind_t kind, int64_t now)
{
    if (a->s_tat[kind] > now) return false;
    return a->lim.stranger_bytes_per_sec <= 0 || a->str_bytes_tat <= now;
}

/* The strangers' OWN token of `kind` and nothing borrowed (nodus_fair_adm_admit
 * without its borrow): for a request served above its address's share. */
static nodus_adm_result_t adm_stranger_own(struct nodus_fair_adm *a,
                                           nodus_adm_kind_t kind, int64_t now_ns)
{
    const nodus_adm_kind_limits_t *L = &a->lim.kind[kind];
    int64_t nt = 0;
    if (adm_gcra_take(a->s_tat[kind], L->stranger_interval_ns,
                      L->stranger_burst, now_ns, &nt)) {
        a->s_tat[kind] = nt;
        a->c.admitted[NODUS_ADM_STRANGER][kind]++;
        return NODUS_ADM_OK;
    }
    a->c.refused_rate[NODUS_ADM_STRANGER][kind]++;
    return NODUS_ADM_REFUSED_RATE;
}

nodus_adm_result_t nodus_fair_adm_admit_from(nodus_fair_adm_t *a,
                                             nodus_adm_kind_t kind,
                                             const uint8_t *fp,
                                             const nodus_adm_addr_t *addr,
                                             int64_t now_ns)
{
    return nodus_fair_adm_admit_from_ex(a, kind, fp, addr, now_ns, NULL);
}

nodus_adm_result_t nodus_fair_adm_admit_from_ex(nodus_fair_adm_t *a,
                                                nodus_adm_kind_t kind,
                                                const uint8_t *fp,
                                                const nodus_adm_addr_t *addr,
                                                int64_t now_ns,
                                                nodus_adm_charge_t *charge)
{
    if (charge) memset(charge, 0, sizeof(*charge));
    if (!a || (int)kind < 0 || kind >= NODUS_ADM_KINDS) return NODUS_ADM_REFUSED_RATE;
    /* members, and the hash list (members only), as before */
    if ((fp && adm_find(a, fp)) || kind == NODUS_ADM_HASHLIST)
        return nodus_fair_adm_admit(a, kind, fp, now_ns);

    const bool bytes_on = a->lim.stranger_bytes_per_sec > 0;
    /* N-b: the size is not known yet; the bucket must hold anything */
    if (bytes_on &&
        !adm_bytes_room(a->str_bytes_tat, a->lim.stranger_bytes_per_sec,
                        a->lim.stranger_bytes_burst, now_ns, 0)) {
        a->c.refused_bytes[kind]++;
        return NODUS_ADM_REFUSED_BYTES;
    }
    /* N-e: the address's own share, else only while the node is idle for
     * strangers (their bucket of this kind and their bytes are full) */
    adm_addr_t *e = NULL;
    bool within = false;
    if (a->addr) {
        e = addr ? adm_addr_get(a, addr, now_ns) : NULL;
        within = e && adm_addr_within(a, e, kind, now_ns);
        if (!within && !adm_strangers_full(a, kind, now_ns)) {
            a->c.refused_share[kind]++;
            return NODUS_ADM_REFUSED_SHARE;
        }
    }
    /* within the share: the strangers' own token, else the one they may
     * borrow from the members' full bucket. Above the share (or an address
     * that is not known): the own token only - the spare token of the members
     * is for addresses within their share. With the share off, as before. */
    const nodus_adm_result_t r = (a->addr && !within)
        ? adm_stranger_own(a, kind, now_ns)
        : nodus_fair_adm_admit(a, kind, NULL, now_ns);
    if (r != NODUS_ADM_OK) return r;
    if (a->addr) {
        if (within) adm_addr_take(a, e, kind, now_ns);
        else a->c.over_share_served[kind]++;
    }
    if (charge) {
        charge->stranger = true;
        /* bytes served above the share are charged to the strangers only */
        if (within && e) {
            charge->addr_set = true;
            charge->addr = *addr;
        }
    }
    return r;
}

nodus_adm_result_t nodus_fair_adm_admit_kept(nodus_fair_adm_t *a,
                                             const uint8_t *fp,
                                             const nodus_adm_addr_t *addr,
                                             uint64_t bytes, int64_t now_ns)
{
    if (!a) return NODUS_ADM_REFUSED_RATE;
    if (fp && adm_find(a, fp)) {
        /* a member: its own limits, exactly as for a block that is built; no
         * build is taken (the caller does not reach the 4-builds limiter) */
        const nodus_adm_result_t r =
            nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, fp, now_ns);
        if (r == NODUS_ADM_OK) a->c.kept_admitted[NODUS_ADM_MEMBER]++;
        return r;
    }
    const bool bytes_on = a->lim.stranger_bytes_per_sec > 0;
    const int64_t cost = bytes > (uint64_t)INT32_MAX ? INT32_MAX : (int64_t)bytes;
    /* N-b: the whole frame must fit the strangers' bucket */
    if (bytes_on &&
        !adm_bytes_room(a->str_bytes_tat, a->lim.stranger_bytes_per_sec,
                        a->lim.stranger_bytes_burst, now_ns, cost)) {
        a->c.refused_bytes[NODUS_ADM_LIGHT_BLOCK]++;
        return NODUS_ADM_REFUSED_BYTES;
    }
    /* N-e: it must fit the address's byte bucket, else the strangers' bytes
     * must be full (idle) */
    adm_addr_t *e = NULL;
    bool within = false;
    const bool share_bytes = a->addr && a->lim.addr.bytes_per_sec > 0;
    if (a->addr) {
        e = addr ? adm_addr_get(a, addr, now_ns) : NULL;
        within = e && (!share_bytes ||
                       adm_bytes_room(e->bytes_tat, a->lim.addr.bytes_per_sec,
                                      a->lim.addr.bytes_burst, now_ns, cost));
        if (!within && bytes_on && a->str_bytes_tat > now_ns) {
            a->c.refused_share[NODUS_ADM_LIGHT_BLOCK]++;
            return NODUS_ADM_REFUSED_SHARE;
        }
    }
    if (bytes_on)
        a->str_bytes_tat = adm_bytes_take(a->str_bytes_tat,
                                          a->lim.stranger_bytes_per_sec,
                                          now_ns, cost);
    if (a->addr) {
        if (within && share_bytes)
            e->bytes_tat = adm_bytes_take(e->bytes_tat, a->lim.addr.bytes_per_sec,
                                          now_ns, cost);
        else if (!within)
            a->c.over_share_served[NODUS_ADM_LIGHT_BLOCK]++;
    }
    a->c.admitted[NODUS_ADM_STRANGER][NODUS_ADM_LIGHT_BLOCK]++;
    a->c.kept_admitted[NODUS_ADM_STRANGER]++;
    a->c.bytes_charged += (uint64_t)cost;
    return NODUS_ADM_OK;
}

void nodus_fair_adm_charge_bytes(nodus_fair_adm_t *a,
                                 const nodus_adm_addr_t *addr,
                                 uint64_t bytes, int64_t now_ns)
{
    if (!a || bytes == 0 || now_ns < 0) return;
    const int64_t cost = bytes > (uint64_t)INT32_MAX ? INT32_MAX : (int64_t)bytes;
    if (a->lim.stranger_bytes_per_sec > 0)
        a->str_bytes_tat = adm_bytes_take(a->str_bytes_tat,
                                          a->lim.stranger_bytes_per_sec,
                                          now_ns, cost);
    if (a->addr && addr && a->lim.addr.bytes_per_sec > 0) {
        adm_addr_t *e = adm_addr_get(a, addr, now_ns);
        if (e)
            e->bytes_tat = adm_bytes_take(e->bytes_tat, a->lim.addr.bytes_per_sec,
                                          now_ns, cost);
    }
    a->c.bytes_charged += (uint64_t)cost;
}

size_t nodus_fair_adm_addr_active(const nodus_fair_adm_t *a, int64_t now_ns)
{
    size_t n = 0;
    if (!a || !a->addr) return 0;
    for (uint32_t i = 0; i < a->lim.addr.table; i++)
        if (a->addr[i].used && !adm_addr_idle(&a->addr[i], now_ns)) n++;
    return n;
}

nodus_fair_adm_counters_t nodus_fair_adm_counters(const nodus_fair_adm_t *a)
{
    nodus_fair_adm_counters_t c;
    memset(&c, 0, sizeof(c));
    if (a) c = a->c;
    return c;
}

/* ── the witness binding ─────────────────────────────────────────────── */

nodus_fair_adm_t *nodus_witness_fair_adm(nodus_witness_t *w)
{
    if (!w) return NULL;
    if (!w->fair_adm) w->fair_adm = nodus_fair_adm_new(NULL);
    return w->fair_adm;
}

int nodus_witness_fair_adm_configure(nodus_witness_t *w,
                                     const nodus_adm_limits_t *lim)
{
    if (!w) return -1;
    nodus_fair_adm_t *fresh = nodus_fair_adm_new(lim);
    if (!fresh) return -1;
    if (w->fair_adm) {
        /* the members stay: they are the chain's, not a setting */
        const struct nodus_fair_adm *old = w->fair_adm;
        uint8_t (*fps)[64] = old->n ? malloc(old->n * 64) : NULL;
        if (old->n && !fps) { nodus_fair_adm_free(fresh); return -1; }
        for (size_t i = 0; i < old->n; i++) memcpy(fps[i], old->m[i].fp, 64);
        const int rc = nodus_fair_adm_set_members(fresh, (const uint8_t (*)[64])fps,
                                                  old->n);
        free(fps);
        if (rc != 0) { nodus_fair_adm_free(fresh); return -1; }
        fresh->tried = old->tried;
        fresh->last_try_ns = old->last_try_ns;
        fresh->loaded = old->loaded;
        fresh->complete = old->complete;
        fresh->loaded_H = old->loaded_H;
        nodus_fair_adm_free(w->fair_adm);
    }
    w->fair_adm = fresh;
    return 0;
}

unsigned nodus_witness_stranger_reader_reserve(nodus_witness_t *w)
{
    nodus_fair_adm_t *a = nodus_witness_fair_adm(w);
    return a ? a->lim.stranger_reader_reserve : NODUS_ADM_STRANGER_READER_RESERVE;
}

/* The node's monotonic wait clock (the light block handler's), CLOCK_MONOTONIC
 * on a witness without a consensus node (tests, the measurement). Node-local
 * scheduling only. */
static bool adm_now(nodus_witness_t *w, int64_t *now_ns)
{
    nodus_cmt_node_t *n = (nodus_cmt_node_t *)w->cmt_node;
    if (n && n->mono) return n->mono(n->mono_ctx, now_ns) == CMT_OK;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return false;
    *now_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    return true;
}

int nodus_witness_fair_adm_refresh(nodus_witness_t *w, int64_t now_ns)
{
    nodus_fair_adm_t *a = nodus_witness_fair_adm(w);
    if (!a || !w->db) return -1;
    /* at most one read a second */
    if (a->tried && now_ns >= a->last_try_ns &&
        now_ns - a->last_try_ns < 1000000000LL)
        return 0;
    a->tried = true;
    a->last_try_ns = now_ns;

    uint64_t tip = 0;
    if (nodus_witness_v2_tip_height(w, &tip) != 0) return -1;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    const uint64_t H = (tip / E) * E;
    if (a->loaded && a->loaded_H == H && a->complete) return 0;

    nodus_storage_set_t *cur = calloc(1, sizeof(*cur));
    nodus_storage_set_t *prev = calloc(1, sizeof(*prev));
    uint8_t (*all)[64] = calloc(NODUS_ADM_MEMBERS_MAX, 64);
    int ret = -1;
    if (!cur || !prev || !all) goto done;
    /* set(H) and set(H-E); a set that does not exist (H = 0, the epochs
     * before the first freeze) is no members; an unreadable one keeps the
     * members of the last load */
    const int rc_c = H >= E ? nodus_witness_storage_set_get(w, H, cur) : 1;
    const int rc_p = H >= 2 * E ? nodus_witness_storage_set_get(w, H - E, prev) : 1;
    if (rc_c < 0 || rc_p < 0) goto done;
    size_t n = 0;
    if (rc_c == 0)
        for (uint32_t i = 0; i < cur->count && n < NODUS_ADM_MEMBERS_MAX; i++)
            memcpy(all[n++], cur->fps[i], 64);
    if (rc_p == 0)
        for (uint32_t i = 0; i < prev->count && n < NODUS_ADM_MEMBERS_MAX; i++)
            memcpy(all[n++], prev->fps[i], 64);
    if (nodus_fair_adm_set_members(a, (const uint8_t (*)[64])all, n) != 0)
        goto done;
    a->loaded = true;
    a->loaded_H = H;
    a->complete = rc_c == 0;
    ret = 1;
done:
    free(all);
    free(prev);
    free(cur);
    return ret;
}

bool nodus_witness_requester_fp(const nodus_witness_t *w,
                                const struct nodus_tcp_conn *conn,
                                uint8_t fp_out[64])
{
    _Static_assert(NODUS_KEY_BYTES == 64, "a key fingerprint is 64 bytes");
    if (!w || !fp_out) return false;
    if (w->req_sess_pk) {
        /* the combined node: the session's authenticated key, handed over
         * by nodus_witness_dispatch_dnac_session */
        nodus_pubkey_t pk;
        nodus_key_t fp;
        memcpy(pk.bytes, w->req_sess_pk, NODUS_PK_BYTES);
        if (nodus_fingerprint(&pk, &fp) != 0) return false;
        memcpy(fp_out, fp.bytes, 64);
        return true;
    }
    /* the split node: the witness IPC preface put the session's key on the
     * connection (nodus_witness_ipc.c, ipc_on_first_frame) */
    if (conn && conn->peer_id_set) {
        memcpy(fp_out, conn->peer_id.bytes, 64);
        return true;
    }
    return false;
}

bool nodus_witness_key_is_member(nodus_witness_t *w, const uint8_t fp[64],
                                 int64_t now_ns)
{
    nodus_fair_adm_t *a = nodus_witness_fair_adm(w);
    if (!a || !fp) return false;
    (void)nodus_witness_fair_adm_refresh(w, now_ns);
    return nodus_fair_adm_is_member(a, fp);
}

void nodus_witness_fair_adm_hashlist_done(nodus_witness_t *w)
{
    if (w) nodus_fair_adm_hashlist_done(w->fair_adm);
}

bool nodus_witness_requester_addr(const struct nodus_tcp_conn *conn,
                                  nodus_adm_addr_t *out)
{
    nodus_ws_ip_bucket_t b;
    if (!conn || !out) return false;
    if (conn->client_bucket_set) {
        /* the split node: the address the core's transport saw, sent in the
         * witness IPC preface (nodus_witness_ipc.c) */
        b = conn->client_bucket;
    } else if (conn->ip[0] && nodus_ws_ip_bucket(conn->ip, &b) == 0) {
        /* the one-program node: the connection's own address text (the socket
         * peer, or the real client of a WebSocket Upgrade, nodus_tcp.c) */
    } else {
        return false;                    /* "unix", empty, or not an address */
    }
    memset(out, 0, sizeof(*out));
    out->family = b.family;
    if (b.family == 6)
        return true;                     /* every IPv6 client is ONE address */
    memcpy(out->key, b.key, sizeof(out->key));
    return b.family == 4;
}

void nodus_witness_adm_charge(nodus_witness_t *w, const nodus_adm_addr_t *addr,
                              uint64_t bytes)
{
    int64_t now_ns = 0;
    if (!w || !w->fair_adm || bytes == 0 || !adm_now(w, &now_ns)) return;
    nodus_fair_adm_charge_bytes(w->fair_adm, addr, bytes, now_ns);
}

static void adm_refuse(struct nodus_tcp_conn *conn, uint32_t txn_id,
                       nodus_adm_result_t r)
{
    switch (r) {
    case NODUS_ADM_REFUSED_KEY:
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                   "per-key rate limit reached, retry later");
        break;
    case NODUS_ADM_REFUSED_NOT_MEMBER:
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                   "hash lists are served to members of the storage set only");
        break;
    case NODUS_ADM_REFUSED_BUSY:
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                   "a hash list is being read, retry later");
        break;
    case NODUS_ADM_REFUSED_BYTES:
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                   "byte limit for strangers reached, ask another node");
        break;
    case NODUS_ADM_REFUSED_SHARE:
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                   "the share of this address is used, ask another node");
        break;
    default:
        send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                   "rate limit reached, ask another node");
        break;
    }
}

bool nodus_witness_admit_request(nodus_witness_t *w,
                                 struct nodus_tcp_conn *conn,
                                 nodus_adm_kind_t kind, uint32_t txn_id,
                                 bool *member_out)
{
    return nodus_witness_admit_request_ex(w, conn, kind, txn_id, member_out,
                                          NULL);
}

bool nodus_witness_admit_request_ex(nodus_witness_t *w,
                                    struct nodus_tcp_conn *conn,
                                    nodus_adm_kind_t kind, uint32_t txn_id,
                                    bool *member_out,
                                    nodus_adm_charge_t *charge)
{
    int64_t now_ns = 0;
    uint8_t fp[64];
    nodus_adm_addr_t addr;
    nodus_fair_adm_t *a = nodus_witness_fair_adm(w);
    if (member_out) *member_out = false;
    if (charge) memset(charge, 0, sizeof(*charge));
    if (!a || !adm_now(w, &now_ns)) {
        QGP_LOG_WARN(LOG_TAG, "%s", "fair admission: no state or the "
                     "monotonic clock is unreadable, request refused");
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "internal error");
        return false;
    }
    const bool have = nodus_witness_requester_fp(w, conn, fp);
    const bool known = nodus_witness_requester_addr(conn, &addr);
    (void)nodus_witness_fair_adm_refresh(w, now_ns);
    const nodus_adm_result_t r = nodus_fair_adm_admit_from_ex(
        a, kind, have ? fp : NULL, known ? &addr : NULL, now_ns, charge);
    if (member_out) *member_out = have && nodus_fair_adm_is_member(a, fp);
    if (r == NODUS_ADM_OK) return true;
    adm_refuse(conn, txn_id, r);
    return false;
}

bool nodus_witness_admit_kept(nodus_witness_t *w, struct nodus_tcp_conn *conn,
                              uint32_t txn_id, uint64_t bytes,
                              bool *member_out)
{
    int64_t now_ns = 0;
    uint8_t fp[64];
    nodus_adm_addr_t addr;
    nodus_fair_adm_t *a = nodus_witness_fair_adm(w);
    if (member_out) *member_out = false;
    if (!a || !adm_now(w, &now_ns)) {
        QGP_LOG_WARN(LOG_TAG, "%s", "fair admission: no state or the "
                     "monotonic clock is unreadable, request refused");
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR, "internal error");
        return false;
    }
    const bool have = nodus_witness_requester_fp(w, conn, fp);
    const bool known = nodus_witness_requester_addr(conn, &addr);
    (void)nodus_witness_fair_adm_refresh(w, now_ns);
    const nodus_adm_result_t r = nodus_fair_adm_admit_kept(
        a, have ? fp : NULL, known ? &addr : NULL, bytes, now_ns);
    if (member_out) *member_out = have && nodus_fair_adm_is_member(a, fp);
    if (r == NODUS_ADM_OK) return true;
    adm_refuse(conn, txn_id, r);
    return false;
}

/* ── dnac_storage_rows ───────────────────────────────────────────────── */

static size_t g_rows_page_rows;   /* TEST SEAM: 0 = the byte ceiling */

void nodus_storage_rows_set_page_rows(size_t rows)
{
    g_rows_page_rows = rows;
}

#define SR_BAD(msg) do { if (ec) *ec = NODUS_ERR_PROTOCOL_ERROR;           \
                         if (em && cap) snprintf(em, cap, "%s", (msg));    \
                         return -1; } while (0)

static size_t sr_row_len(unsigned t)
{
    switch (t) {
    case 1: return 84;   case 2: return 72;  case 3: return 80;
    case 4: return 33;   case 5: return 165;  case 7: return 2656;
    default: return 0;
    }
}

static size_t sr_key_len(unsigned t)
{
    switch (t) {
    case 1: return 72;   case 2: case 3: return 8;   case 4: return 9;
    default: return 0;
    }
}

static uint64_t sr_get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void sr_put64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

static void sr_put32(uint8_t *p, uint32_t v)
{
    for (int i = 3; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

int nodus_storage_rows_request_decode(const uint8_t *payload, size_t len,
                                      nodus_storage_rows_req_t *out,
                                      int *ec, char *em, size_t cap)
{
    cbor_decoder_t d;
    size_t         n = 0;
    unsigned       seen = 0;        /* 1 t, 2 after, 4 fps, 8 k */

    if (!out) SR_BAD("no request");
    memset(out, 0, sizeof(*out));
    if (!payload || decode_args(payload, len, &d, &n) != 0)
        SR_BAD("missing args map");
    /* A RAISED decoder reports reaching the end of the input as an error
     * (nodus_cbor.h), so a value that is owed and missing - the value of an
     * unknown key, or anything inside an unknown container, cut off at the end
     * of the frame - is a PROTOCOL_ERROR below (d.error) and not a quiet END.
     * The frame is at most NODUS_MAX_FRAME_TCP bytes, so no array can hold
     * more items than that. */
    cbor_decoder_set_max_items(&d, NODUS_MAX_FRAME_TCP);
    for (size_t i = 0; i < n; i++) {
        cbor_item_t key = cbor_decode_next(&d);
        if (key.type != CBOR_ITEM_TSTR)
            SR_BAD("an argument key is not text");
        if (key.tstr.len == 1 && key.tstr.ptr[0] == 't') {
            cbor_item_t v = cbor_decode_next(&d);
            if ((seen & 1u) || v.type != CBOR_ITEM_UINT || v.uint_val < 1 ||
                v.uint_val > 7)
                SR_BAD("t is not one integer 1..7");
            out->t = (unsigned)v.uint_val;
            seen |= 1u;
        } else if (key.tstr.len == 5 && memcmp(key.tstr.ptr, "after", 5) == 0) {
            cbor_item_t v = cbor_decode_next(&d);
            if ((seen & 2u) || v.type != CBOR_ITEM_BSTR || v.bstr.len == 0 ||
                v.bstr.len > sizeof(out->after))
                SR_BAD("after is not one byte string of 1..72 bytes");
            memcpy(out->after, v.bstr.ptr, v.bstr.len);
            out->after_len = v.bstr.len;
            seen |= 2u;
        } else if (key.tstr.len == 3 && memcmp(key.tstr.ptr, "fps", 3) == 0) {
            cbor_item_t a = cbor_decode_next(&d);
            /* the count is checked at the header, before any element */
            if ((seen & 4u) || a.type != CBOR_ITEM_ARRAY || a.count < 1 ||
                a.count > NODUS_STORAGE_ROWS_MAX_FPS)
                SR_BAD("fps is not one array of 1..128");
            for (size_t j = 0; j < a.count; j++) {
                cbor_item_t b = cbor_decode_next(&d);
                if (b.type != CBOR_ITEM_BSTR || b.bstr.len != 64)
                    SR_BAD("a fingerprint is not a byte string of 64 bytes");
                memcpy(out->fps[j], b.bstr.ptr, 64);
            }
            out->n_fps = a.count;
            seen |= 4u;
        } else if (key.tstr.len == 1 && key.tstr.ptr[0] == 'k') {
            cbor_item_t v = cbor_decode_next(&d);
            if ((seen & 8u) || v.type != CBOR_ITEM_UINT)
                SR_BAD("k is not one integer");
            out->k = v.uint_val;
            seen |= 8u;
        } else {
            cbor_decode_skip(&d);
        }
    }
    if (d.error || !(seen & 1u)) SR_BAD("missing or invalid t");

    const unsigned t = out->t;
    if (t >= 1 && t <= 4) {
        if (seen & (4u | 8u)) SR_BAD("tables 1..4 take only after");
        if (out->after_len != 0 && out->after_len != sr_key_len(t))
            SR_BAD("after has not the length of the table's key");
        if (out->after_len) {
            /* every number in a key is a committed int64 */
            const uint64_t first = t == 4 ? sr_get64(out->after + 1)
                                          : sr_get64(out->after);
            if (first > (uint64_t)INT64_MAX) SR_BAD("after is out of range");
        }
    } else if (t == 5 || t == 7) {
        if ((seen & (2u | 8u)) || !(seen & 4u))
            SR_BAD("tables 5 and 7 take only fps");
        for (size_t j = 1; j < out->n_fps; j++)
            if (memcmp(out->fps[j - 1], out->fps[j], 64) >= 0)
                SR_BAD("fps are not strictly ascending");
    } else {                                                   /* t = 6 */
        if ((seen & (2u | 4u)) || !(seen & 8u) || out->k == 0)
            SR_BAD("table 6 takes only k >= 1");
    }
    return 0;
}

/* ── the rows of one snapshot ───────────────────────────────────────── */

static bool sr_int(sqlite3_stmt *st, int c, int64_t lo, int64_t hi, int64_t *o)
{
    if (sqlite3_column_type(st, c) != SQLITE_INTEGER) return false;
    const int64_t v = sqlite3_column_int64(st, c);
    if (v < lo || v > hi) return false;
    *o = v;
    return true;
}

static const uint8_t *sr_blob(sqlite3_stmt *st, int c, int len)
{
    if (sqlite3_column_type(st, c) != SQLITE_BLOB ||
        sqlite3_column_bytes(st, c) != len)
        return NULL;
    return sqlite3_column_blob(st, c);
}

/* Tables 1..4: rows after the key, ascending, one page. `buf` holds
 * max_rows rows; *more is set when a further row exists. @return 0 / -1 (a
 * read fault or a row that is not what its writer guarantees). */
static int sr_page(sqlite3 *db, const nodus_storage_rows_req_t *req,
                   size_t max_rows, uint8_t *buf, size_t *len, bool *more)
{
    static const char *const SQL[5] = {
        NULL,
        "SELECT epoch_start, node_fp, fail_streak, grace_until "
        "FROM v2_storage_set_members "
        "WHERE epoch_start > ?1 OR (epoch_start = ?1 AND node_fp > ?2) "
        "ORDER BY epoch_start ASC, node_fp ASC LIMIT ?3",
        "SELECT epoch_start, set_hash FROM v2_storage_sets "
        "WHERE epoch_start > ?1 ORDER BY epoch_start ASC LIMIT ?3",
        "SELECT k, root, published_height FROM v2_storage_segments "
        "WHERE k > ?1 ORDER BY k ASC LIMIT ?3",
        "SELECT param_id, new_value, effective_block, commit_block, "
        "proposal_nonce FROM chain_config_history "
        "WHERE param_id > ?1 OR (param_id = ?1 AND effective_block > ?2) "
        "ORDER BY param_id ASC, effective_block ASC LIMIT ?3"
    };
    const size_t rl = sr_row_len(req->t);
    sqlite3_stmt *st = NULL;
    int rc, ret = -1;
    size_t n = 0;

    *len = 0;
    *more = false;
    if (sqlite3_prepare_v2(db, SQL[req->t], -1, &st, NULL) != SQLITE_OK)
        return -1;
    /* the cursor: "nothing yet" is below every row */
    switch (req->t) {
    case 1:
        sqlite3_bind_int64(st, 1, req->after_len ? (int64_t)sr_get64(req->after) : -1);
        if (req->after_len)
            sqlite3_bind_blob(st, 2, req->after + 8, 64, SQLITE_STATIC);
        else
            sqlite3_bind_blob(st, 2, "", 0, SQLITE_STATIC);
        break;
    case 2: case 3:
        sqlite3_bind_int64(st, 1, req->after_len ? (int64_t)sr_get64(req->after) : -1);
        break;
    default:
        sqlite3_bind_int64(st, 1, req->after_len ? (int64_t)req->after[0] : -1);
        sqlite3_bind_int64(st, 2, req->after_len ? (int64_t)sr_get64(req->after + 1) : -1);
        break;
    }
    sqlite3_bind_int64(st, 3, (sqlite3_int64)max_rows + 1);

    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int64_t a = 0, b = 0, c = 0, d = 0, e = 0;
        const uint8_t *p = NULL;
        uint8_t *r;
        if (n == max_rows) { *more = true; break; }
        r = buf + n * rl;
        switch (req->t) {
        case 1:
            if (!sr_int(st, 0, 1, INT64_MAX, &a) || !(p = sr_blob(st, 1, 64)) ||
                !sr_int(st, 2, 0, UINT32_MAX, &b) ||
                !sr_int(st, 3, 0, INT64_MAX, &c))
                goto done;
            sr_put64(r, (uint64_t)a);
            memcpy(r + 8, p, 64);
            sr_put32(r + 72, (uint32_t)b);
            sr_put64(r + 76, (uint64_t)c);
            break;
        case 2:
            if (!sr_int(st, 0, 1, INT64_MAX, &a) || !(p = sr_blob(st, 1, 64)))
                goto done;
            sr_put64(r, (uint64_t)a);
            memcpy(r + 8, p, 64);
            break;
        case 3:
            if (!sr_int(st, 0, 1, INT64_MAX, &a) || !(p = sr_blob(st, 1, 64)) ||
                !sr_int(st, 2, 1, INT64_MAX, &b))
                goto done;
            sr_put64(r, (uint64_t)a);
            memcpy(r + 8, p, 64);
            sr_put64(r + 72, (uint64_t)b);
            break;
        default:
            /* the bounds nodus_witness_v2_trie.c rd_chaincfg holds the rows to */
            if (!sr_int(st, 0, 0, 255, &a) ||
                !sr_int(st, 1, INT64_MIN, INT64_MAX, &b) ||
                !sr_int(st, 2, 0, INT64_MAX, &c) ||
                !sr_int(st, 3, 0, INT64_MAX, &d) ||
                !sr_int(st, 4, 0, INT64_MAX, &e))
                goto done;
            r[0] = (uint8_t)a;
            sr_put64(r + 1, (uint64_t)b);
            sr_put64(r + 9, (uint64_t)c);
            sr_put64(r + 17, (uint64_t)d);
            sr_put64(r + 25, (uint64_t)e);
            break;
        }
        n++;
    }
    if (*more || rc == SQLITE_DONE) {
        *len = n * rl;
        ret = 0;
    }
done:
    sqlite3_finalize(st);
    return ret;
}

/* Tables 5 and 7: one row per fingerprint asked, ascending, those not
 * present left out. */
static int sr_by_fp(sqlite3 *db, const nodus_storage_rows_req_t *req,
                    uint8_t *buf, size_t *len)
{
    sqlite3_stmt *st = NULL;
    size_t n = 0;
    const size_t rl = sr_row_len(req->t);
    int ret = -1;

    *len = 0;
    if (sqlite3_prepare_v2(db, req->t == 5
            ? "SELECT node_fp, payee_fp, bond, status, registered_height, "
              "exit_height, fail_streak, grace_until FROM v2_storage_nodes "
              "WHERE node_fp = ?1"
            : "SELECT node_fp, node_pk FROM v2_storage_nodes WHERE node_fp = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    for (size_t i = 0; i < req->n_fps; i++) {
        int rc;
        sqlite3_reset(st);
        sqlite3_bind_blob(st, 1, req->fps[i], 64, SQLITE_STATIC);
        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) continue;          /* left out: "unknown" */
        if (rc != SQLITE_ROW) goto done;
        uint8_t *r = buf + n * rl;
        const uint8_t *fp = sr_blob(st, 0, 64);
        if (!fp || memcmp(fp, req->fps[i], 64) != 0) goto done;
        if (req->t == 5) {
            int64_t bond, status, reg, ex, fs, gr;
            const uint8_t *py = sr_blob(st, 1, 64);
            /* the registry scan's bounds (nodus_witness_roots_v2.c) */
            if (!py || !sr_int(st, 2, 0, INT64_MAX, &bond) ||
                !sr_int(st, 3, DNA_V2_STORAGE_ACTIVE, DNA_V2_STORAGE_RELEASED,
                        &status) ||
                !sr_int(st, 4, 1, INT64_MAX, &reg) ||
                !sr_int(st, 5, 0, INT64_MAX, &ex) ||
                !sr_int(st, 6, 0, UINT32_MAX, &fs) ||
                !sr_int(st, 7, 0, INT64_MAX, &gr))
                goto done;
            memcpy(r, fp, 64);
            memcpy(r + 64, py, 64);
            sr_put64(r + 128, (uint64_t)bond);
            r[136] = (uint8_t)status;
            sr_put64(r + 137, (uint64_t)reg);
            sr_put64(r + 145, (uint64_t)ex);
            sr_put32(r + 153, (uint32_t)fs);
            sr_put64(r + 157, (uint64_t)gr);
        } else {
            const uint8_t *pk = sr_blob(st, 1, DNAC_PUBKEY_SIZE);
            if (!pk) goto done;
            memcpy(r, fp, 64);
            memcpy(r + 64, pk, DNAC_PUBKEY_SIZE);
        }
        n++;
    }
    *len = n * rl;
    ret = 0;
done:
    sqlite3_finalize(st);
    return ret;
}

/* Table 6: the P block hashes of segment k in height order. 1 = the segment
 * is not published, 2 = a block of it is missing, -1 = a read fault. */
static int sr_hashes(sqlite3 *db, uint64_t k, uint8_t *buf, size_t *len)
{
    const uint64_t P = (uint64_t)DNA_V2_SEGMENT_BLOCKS;
    sqlite3_stmt *st = NULL;
    int rc, ret = -1;

    *len = 0;
    if (k > (uint64_t)INT64_MAX / P) return 1;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM v2_storage_segments WHERE k = ?1",
                           -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)k);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    st = NULL;
    if (rc == SQLITE_DONE) return 1;
    if (rc != SQLITE_ROW) return -1;

    const uint64_t first = (k - 1) * P + 1, last = k * P;
    if (sqlite3_prepare_v2(db, "SELECT global_height, block_id FROM v2_blocks "
                           "WHERE global_height BETWEEN ?1 AND ?2 "
                           "ORDER BY global_height ASC", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)first);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)last);
    uint64_t expect = first;
    ret = 2;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int64_t h = 0;
        const uint8_t *id;
        /* a row that is there but is not what its writer guarantees (a
         * height or a block id of the wrong type or length) is a READ FAULT
         * (-1); a height that jumps past the one expected is a block that is
         * not held (2). Neither is ever a part of the list. */
        if (!sr_int(st, 0, 0, INT64_MAX, &h) || !(id = sr_blob(st, 1, 64))) {
            ret = -1;
            goto done;
        }
        if ((uint64_t)h != expect) goto done;               /* ret is 2 */
        memcpy(buf + (expect - first) * 64, id, 64);
        expect++;
    }
    if (rc != SQLITE_DONE) { ret = -1; goto done; }
    if (expect == last + 1) {
        *len = (size_t)(P * 64u);
        ret = 0;
    }
done:
    sqlite3_finalize(st);
    return ret;
}

int nodus_storage_rows_build(nodus_witness_t *w,
                             const nodus_storage_rows_req_t *req,
                             bool member, uint32_t txn_id,
                             uint8_t **frame, size_t *frame_len,
                             int *ec, char *em, size_t cap)
{
    uint8_t *rows = NULL, *out = NULL;
    size_t   rows_cap = 0, rows_len = 0, flen;
    bool     more = false;
    uint64_t h = 0;
    int      rc = -1, code = NODUS_ERR_INTERNAL_ERROR;
    const char *msg = "internal error";

    if (frame) *frame = NULL;
    if (frame_len) *frame_len = 0;
    if (!w || !w->db || !req || !frame || !frame_len || req->t < 1 || req->t > 7)
        goto fail;
    if (req->t == 6 && !member) {
        code = NODUS_ERR_RATE_LIMITED;
        msg = "hash lists are served to members of the storage set only";
        goto fail;
    }
    if (nodus_witness_v2_tip_height(w, &h) != 0) {
        msg = "the committed height is unreadable";
        goto fail;
    }

    if (req->t == 6)
        rows_cap = (size_t)DNA_V2_SEGMENT_BLOCKS * 64u;
    else if (req->t == 5 || req->t == 7)
        rows_cap = req->n_fps * sr_row_len(req->t);
    else
        rows_cap = NODUS_STORAGE_ROWS_MAX_BYTES;
    if (rows_cap > NODUS_STORAGE_ROWS_MAX_BYTES) {
        msg = "the page would exceed the answer ceiling";
        goto fail;
    }
    rows = malloc(rows_cap ? rows_cap : 1);
    if (!rows) { msg = "allocation failed"; goto fail; }

    if (req->t <= 4) {
        size_t max_rows = NODUS_STORAGE_ROWS_MAX_BYTES / sr_row_len(req->t);
        if (g_rows_page_rows && g_rows_page_rows < max_rows)
            max_rows = g_rows_page_rows;
        if (sr_page(w->db, req, max_rows, rows, &rows_len, &more) != 0) {
            msg = "a committed row is unreadable or malformed";
            goto fail;
        }
    } else if (req->t == 5 || req->t == 7) {
        if (sr_by_fp(w->db, req, rows, &rows_len) != 0) {
            msg = "a committed row is unreadable or malformed";
            goto fail;
        }
    } else {
        const int hr = sr_hashes(w->db, req->k, rows, &rows_len);
        if (hr == 1 || hr == 2) {
            code = NODUS_ERR_NOT_FOUND;
            msg = hr == 1 ? "the segment is not published"
                          : "a block of the segment is not held";
            goto fail;
        }
        if (hr != 0) {
            msg = "the block hashes are unreadable";
            goto fail;
        }
    }

#ifdef QGP_FAULT_INJECT
    /* TEST ONLY (-DQGP_FAULT_INJECT=ON, Debug builds): NODUS_FAULT_STORAGE_
     * ROWS_FLIP=<t> flips one bit of the last byte of every answer for table
     * t (1..7) - "a node that sends false rows" (stagef test_light_storage.sh
     * step 10, ONE node's restart). The answer is otherwise honest; the
     * client must refuse it by its own roots. Never compiled into a
     * production build. */
    {
        const char *fl = getenv("NODUS_FAULT_STORAGE_ROWS_FLIP");
        if (fl != NULL && rows_len > 0 &&
            strtoul(fl, NULL, 10) == (unsigned long)req->t) {
            rows[rows_len - 1] ^= 0x01u;
            QGP_LOG_WARN(LOG_TAG, "QGP_FAULT_INJECT: serving altered "
                         "dnac_storage_rows (t=%u)", (unsigned)req->t);
        }
    }
#endif

    {
        cbor_encoder_t enc;
        const size_t ocap = rows_len + 192;
        out = malloc(ocap);
        if (!out) { msg = "allocation failed"; goto fail; }
        cbor_encoder_init(&enc, out, ocap);
        enc_dnac_response(&enc, txn_id, "dnac_storage_rows", 4);
        cbor_encode_cstr(&enc, "h");    cbor_encode_uint(&enc, h);
        cbor_encode_cstr(&enc, "t");    cbor_encode_uint(&enc, req->t);
        cbor_encode_cstr(&enc, "rows"); cbor_encode_bstr(&enc, rows, rows_len);
        cbor_encode_cstr(&enc, "more"); cbor_encode_bool(&enc, more);
        flen = cbor_encoder_len(&enc);
        if (flen == 0) { msg = "response buffer overflow"; goto fail; }
    }
    *frame = out;
    *frame_len = flen;
    out = NULL;
    rc = 0;
    goto done;
fail:
    if (ec) *ec = code;
    if (em && cap) snprintf(em, cap, "%s", msg);
    if (code == NODUS_ERR_INTERNAL_ERROR)
        QGP_LOG_WARN(LOG_TAG, "dnac_storage_rows: %s", msg);
done:
    free(out);
    free(rows);
    return rc;
}

/* The reader's side (nodus_witness_read_method_run): decode, build, send. */
static void handle_dnac_storage_rows(nodus_witness_t *w,
                                     struct nodus_tcp_conn *conn,
                                     const uint8_t *payload, size_t len,
                                     uint32_t txn_id)
{
    nodus_storage_rows_req_t req;
    uint8_t *frame = NULL;
    size_t   flen = 0;
    int      ec = 0;
    char     em[96];

    if (nodus_storage_rows_request_decode(payload, len, &req, &ec, em,
                                          sizeof(em)) != 0 ||
        nodus_storage_rows_build(w, &req, nodus_read_job_member(), txn_id,
                                 &frame, &flen, &ec, em, sizeof(em)) != 0) {
        send_error(conn, txn_id, ec ? ec : NODUS_ERR_INTERNAL_ERROR,
                   ec ? em : "internal error");
        return;
    }
    /* The byte charge of a stranger's rows is made by the read service when
     * it delivers this answer on the loop (deliver() in
     * nodus_witness_read_svc.c), to the strangers' bytes and to the asker's
     * address: the size is known only after this build and the reader's
     * context has no admission state. Nothing is charged here. */
    nodus_read_reply_send(conn, frame, flen);
    free(frame);
}

/* The loop's side: refuse what is malformed, admit by class, then hand the
 * request to a reader thread. What the loop reads of the database here is
 * only the membership of the asker: the committed tip (one indexed MAX read)
 * and, when the epoch of the tip changed or set(H) was missing, the two
 * frozen sets (nodus_witness_fair_adm_refresh) - at most once a second, at
 * most about 2 x 1024 member rows. No table of the answer is read on the loop
 * and no reader is started for a refused request. */
static void handle_dnac_storage_rows_loop(nodus_witness_t *w,
                                          struct nodus_tcp_conn *conn,
                                          const uint8_t *payload, size_t len,
                                          uint32_t txn_id)
{
    nodus_storage_rows_req_t req;
    int  ec = 0;
    char em[96];
    bool member = false;

    if (nodus_storage_rows_request_decode(payload, len, &req, &ec, em,
                                          sizeof(em)) != 0) {
        send_error(conn, txn_id, ec, em);
        return;
    }
    const bool hashlist = req.t == 6;
    nodus_adm_charge_t charge;
    if (!nodus_witness_admit_request_ex(w, conn,
                                        hashlist ? NODUS_ADM_HASHLIST
                                                 : NODUS_ADM_ROWS,
                                        txn_id, &member, &charge))
        return;
    const int rc = nodus_witness_read_svc_route_rows(
        w, conn, payload, len, txn_id, member, hashlist,
        nodus_witness_stranger_reader_reserve(w), &charge);
    if (rc == 1) return;                    /* queued; the answer comes later */
    if (hashlist) nodus_witness_fair_adm_hashlist_done(w);
    if (rc == 2) return;                    /* refused, the error is sent    */
    /* no read service, or a connection that cannot be told from a
     * replacement: rows are never read on the consensus loop */
    send_error(conn, txn_id, NODUS_ERR_RATE_LIMITED,
               "storage rows are not served by this node");
}

/* ════════════════════════════════════════════════════════════════════
 * dnac_node_addrs — the addresses nodes announce, by key hash (wire:
 * nodus.h; plan docs/plans/approved/2026-12-29-wallet-node-list.md 7.1)
 *
 * Runs on the witness loop, where dnac_roster reads the same address book.
 * Its whole work is at most NODUS_DNAC_NODE_ADDRS_MAX_FPS look-ups in
 * memory (nodus_witness_p2p_node_addr: one binary search of the bonded set
 * and one look-up of a signed record, both by the ID in the hash) and one
 * indexed read of the committed height. No signature is checked, no key is
 * hashed, no bonded key is walked, and nothing is allocated: the request
 * and the answer are fixed-size structures of at most 64 entries.
 * ════════════════════════════════════════════════════════════════════ */

static int na_request_decode(const uint8_t *payload, size_t len,
                             nodus_node_addrs_req_t *out,
                             int *ec, char *em, size_t cap)
{
    cbor_decoder_t d;
    size_t         n = 0;
    bool           have_fps = false;

    if (!out) SR_BAD("no request");
    memset(out, 0, sizeof(*out));
    if (!payload || decode_args(payload, len, &d, &n) != 0)
        SR_BAD("missing args map");
    /* A raised decoder reports the end of the input as an error, so a value
     * that is owed and missing is refused below through d.error (see
     * nodus_storage_rows_request_decode). */
    cbor_decoder_set_max_items(&d, NODUS_MAX_FRAME_TCP);
    for (size_t i = 0; i < n; i++) {
        cbor_item_t key = cbor_decode_next(&d);
        if (key.type != CBOR_ITEM_TSTR)
            SR_BAD("an argument key is not text");
        if (key.tstr.len == 3 && memcmp(key.tstr.ptr, "fps", 3) == 0) {
            cbor_item_t a = cbor_decode_next(&d);
            /* the count is checked at the header, before any element */
            if (have_fps || a.type != CBOR_ITEM_ARRAY || a.count < 1 ||
                a.count > NODUS_DNAC_NODE_ADDRS_MAX_FPS)
                SR_BAD("fps is not one array of 1..64");
            for (size_t j = 0; j < a.count; j++) {
                cbor_item_t b = cbor_decode_next(&d);
                if (b.type != CBOR_ITEM_BSTR || b.bstr.len != 64)
                    SR_BAD("a hash is not a byte string of 64 bytes");
                memcpy(out->fps[j], b.bstr.ptr, 64);
            }
            out->n_fps = a.count;
            have_fps = true;
        } else {
            cbor_decode_skip(&d);
        }
    }
    if (d.error || !have_fps) SR_BAD("missing or invalid fps");
    for (size_t j = 1; j < out->n_fps; j++)
        if (memcmp(out->fps[j - 1], out->fps[j], 64) >= 0)
            SR_BAD("fps are not strictly ascending");
    return 0;
}

int nodus_node_addrs_request_decode(const uint8_t *payload, size_t len,
                                    nodus_node_addrs_req_t *out,
                                    int *ec, char *em, size_t cap)
{
    int rc = na_request_decode(payload, len, out, ec, em, cap);

    if (rc != 0 && out)
        memset(out, 0, sizeof(*out));      /* a refused request leaves nothing */
    return rc;
}

int nodus_node_addrs_reply_encode(uint32_t txn_id, uint64_t height,
                                  const nodus_dnac_node_addr_t *rows,
                                  size_t n_rows, uint8_t *buf, size_t cap,
                                  size_t *len_out)
{
    cbor_encoder_t enc;
    size_t         len;

    if (len_out) *len_out = 0;
    if (!buf || !len_out || (n_rows > 0 && !rows) ||
        n_rows > NODUS_DNAC_NODE_ADDRS_MAX_FPS)
        return -1;
    cbor_encoder_init(&enc, buf, cap);
    enc_dnac_response(&enc, txn_id, "dnac_node_addrs", 2);
    cbor_encode_cstr(&enc, "h");    cbor_encode_uint(&enc, height);
    cbor_encode_cstr(&enc, "rows"); cbor_encode_array(&enc, n_rows);
    for (size_t i = 0; i < n_rows; i++) {
        cbor_encode_map(&enc, 3);
        cbor_encode_cstr(&enc, "fp");   cbor_encode_bstr(&enc, rows[i].fp, 64);
        cbor_encode_cstr(&enc, "addr"); cbor_encode_cstr(&enc, rows[i].addr);
        cbor_encode_cstr(&enc, "web");  cbor_encode_uint(&enc, rows[i].web);
    }
    len = cbor_encoder_len(&enc);
    if (len == 0) return -1;
    *len_out = len;
    return 0;
}

static void handle_dnac_node_addrs(nodus_witness_t *w,
                                   struct nodus_tcp_conn *conn,
                                   const uint8_t *payload, size_t len,
                                   uint32_t txn_id)
{
    nodus_node_addrs_req_t req;
    nodus_dnac_node_addr_t rows[NODUS_DNAC_NODE_ADDRS_MAX_FPS];
    uint8_t buf[NODUS_NODE_ADDRS_FRAME_MAX];
    size_t  n_rows = 0, flen = 0;
    uint64_t h = 0;
    int     ec = 0;
    char    em[96];

    if (nodus_node_addrs_request_decode(payload, len, &req, &ec, em,
                                        sizeof(em)) != 0) {
        send_error(conn, txn_id, ec, em);
        return;
    }
    if (nodus_witness_v2_tip_height(w, &h) != 0) {
        QGP_LOG_WARN(LOG_TAG, "dnac_node_addrs: the committed height is "
                     "unreadable");
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "the committed height is unreadable");
        return;
    }
    /* A node with no 4004 host knows no address: every hash is "unknown". */
    for (size_t i = 0; w->p2p && i < req.n_fps; i++) {
        nodus_dnac_node_addr_t *r = &rows[n_rows];
        char    addr[NODUS_P2P_NODE_ADDR_CAP];
        uint8_t web = 0;

        if (!nodus_witness_p2p_node_addr(w->p2p, req.fps[i], addr, &web))
            continue;                        /* left out: "unknown" */
        memcpy(r->fp, req.fps[i], 64);
        snprintf(r->addr, sizeof(r->addr), "%s", addr);
        r->web = web ? 1 : 0;
        n_rows++;
    }
    if (nodus_node_addrs_reply_encode(txn_id, h, rows, n_rows, buf,
                                      sizeof(buf), &flen) != 0) {
        send_error(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                   "response buffer overflow");
        return;
    }
    nodus_read_reply_send(conn, buf, flen);
}

/* ════════════════════════════════════════════════════════════════════
 * Dispatch router
 * ════════════════════════════════════════════════════════════════════ */

/* HF-11 P4 (Z-34): run the handler of one read method. Called by a read
 * service reader (nodus_witness_read_svc.c) on its private context, inside
 * its ONE read transaction, with `conn` a shell that carries only the
 * requester's identity; the frames the handler sends are kept by the sink
 * (nodus_read_reply_send). The very functions the loop's router runs below,
 * so the bytes are the same for the same database state. */
int nodus_witness_read_method_run(nodus_witness_t *w,
                                  struct nodus_tcp_conn *conn,
                                  const uint8_t *payload, size_t len,
                                  nodus_read_method_t m, uint32_t txn_id) {
    switch (m) {
    case NODUS_READ_M_SUPPLY:
        handle_dnac_supply(w, conn, txn_id); break;
    case NODUS_READ_M_UTXO:
        handle_dnac_utxo(w, conn, payload, len, txn_id); break;
    case NODUS_READ_M_MSIG_UTXO:
        handle_dnac_msig_utxo(w, conn, payload, len, txn_id); break;
    case NODUS_READ_M_MSIG_ADDR_HISTORY:
        handle_dnac_msig_addr_history(w, conn, payload, len, txn_id); break;
    case NODUS_READ_M_ADDR_HISTORY:
        handle_dnac_addr_history(w, conn, payload, len, txn_id); break;
    case NODUS_READ_M_BALANCE:
        handle_dnac_balance(w, conn, payload, len, txn_id); break;
    case NODUS_READ_M_DELEGATIONS:
        handle_dnac_delegations(w, conn, payload, len, txn_id); break;
    case NODUS_READ_M_TOKEN_LIST:
        handle_dnac_token_list(w, conn, txn_id); break;
    case NODUS_READ_M_TOKEN_INFO:
        handle_dnac_token_info(w, conn, payload, len, txn_id); break;
    case NODUS_READ_M_RULESET_INFO:
        handle_dnac_ruleset_info(w, conn, txn_id); break;
    case NODUS_READ_M_NAME_LOOKUP:
        handle_dnac_name_lookup(w, conn, payload, len, txn_id); break;
    case NODUS_READ_M_NAME_OF:
        handle_dnac_name_of(w, conn, payload, len, txn_id); break;
    case NODUS_READ_M_VALIDATOR_LIST:
        handle_dnac_validator_list_query(w, conn, payload, len, txn_id);
        break;
    case NODUS_READ_M_STORAGE_ROWS:
        handle_dnac_storage_rows(w, conn, payload, len, txn_id); break;
    default:
        return -1;
    }
    return 0;
}

void nodus_witness_handle_dnac(nodus_witness_t *w,
                                struct nodus_tcp_conn *conn,
                                const uint8_t *payload, size_t len,
                                const char *method, uint32_t txn_id) {
    if (!w || !conn || !payload || !method) return;

    /* Light storage node, package 3: the rows method is admitted by class
     * first (nodus_witness_handlers.h "fair admission") and only then handed
     * to a reader; it is not in the read service's by-name table. */
    if (strcmp(method, "dnac_storage_rows") == 0) {
        handle_dnac_storage_rows_loop(w, conn, payload, len, txn_id);
        return;
    }

    /* HF-11 P4 (Z-34): a read method goes to the read service's reader
     * threads when the service runs and can answer this connection later;
     * otherwise (no service, no way to identify the connection) it is
     * answered here, below, as before. */
    {
        nodus_read_method_t rm = nodus_read_method_of(method);
        if (rm != NODUS_READ_M_NONE &&
            nodus_witness_read_svc_route(w, conn, payload, len, rm, txn_id))
            return;
    }

    if (strcmp(method, "dnac_spend") == 0) {
        handle_dnac_spend(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_supply") == 0) {
        handle_dnac_supply(w, conn, txn_id);
    } else if (strcmp(method, "dnac_utxo") == 0) {
        handle_dnac_utxo(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_msig_utxo") == 0) {
        handle_dnac_msig_utxo(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_balance") == 0) {
        handle_dnac_balance(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_roster") == 0) {
        handle_dnac_roster(w, conn, txn_id);
    } else if (strcmp(method, "dnac_node_addrs") == 0) {
        handle_dnac_node_addrs(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_v3_block") == 0) {
        handle_dnac_v3_block(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_light_block") == 0) {
        handle_dnac_light_block(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_light_evidence") == 0) {
        handle_dnac_light_evidence(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_state_proof") == 0) {
        handle_dnac_state_proof(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_hf9_shadow") == 0) {
        handle_dnac_hf9_shadow(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_addr_history") == 0) {
        handle_dnac_addr_history(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_msig_addr_history") == 0) {
        handle_dnac_msig_addr_history(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_delegations") == 0) {
        handle_dnac_delegations(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_token_list") == 0) {
        handle_dnac_token_list(w, conn, txn_id);
    } else if (strcmp(method, "dnac_token_info") == 0) {
        handle_dnac_token_info(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_fee_info") == 0) {
        handle_dnac_fee_info(w, conn, txn_id);
    } else if (strcmp(method, "dnac_ruleset_info") == 0) {
        handle_dnac_ruleset_info(w, conn, txn_id);
    } else if (strcmp(method, "dnac_gov_proposals") == 0) {
        handle_dnac_gov_proposals(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_upgrade_gauge") == 0) {
        handle_dnac_upgrade_gauge(w, conn, txn_id);
    } else if (strcmp(method, "dnac_name_lookup") == 0) {
        handle_dnac_name_lookup(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_name_of") == 0) {
        handle_dnac_name_of(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_storage_status") == 0) {
        handle_dnac_storage_status(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_storage_by_owner") == 0) {
        handle_dnac_storage_by_owner(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_node_duties") == 0) {
        handle_dnac_node_duties(w, conn, txn_id);
    } else if (strcmp(method, "dnac_committee_query") == 0) {
        handle_dnac_committee_query(w, conn, payload, len, txn_id);
    } else if (strcmp(method, "dnac_validator_list_query") == 0) {
        handle_dnac_validator_list_query(w, conn, payload, len, txn_id);
    } else if (strncmp(method, "evm_", 4) == 0) {
        /* Nodus EVM §18 — routed here by nodus_chain_method_routed */
#ifdef NODUS_EVM_ENABLED
        if (!evm_dispatch(w, conn, payload, len, method, txn_id))
            send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "unknown EVM method");
#else
        send_error(conn, txn_id, NODUS_ERR_NOT_FOUND,
                   "the EVM is not compiled into this build");
#endif
    } else {
        /* the text is a client contract (nodus.h): it is how a newer
         * client tells "this node lacks the method" from a refusal */
        send_error(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                    NODUS_DNAC_UNKNOWN_METHOD_MSG);
    }
}
