/**
 * @file nodus_witness_ss_catalog.c
 * @brief State sync SS-1 (catalog part): the frozen table / column catalog.
 *        Contract and vocabulary: nodus_witness_ss_catalog.h. Governing
 *        plan: docs/plans/approved/2026-12-10-statesync.md §3.2, §3.4, §5.1.1.
 *
 * HOW THE CATALOG WAS WRITTEN (so a reader can check it)
 *   Table classes and their reasons follow plan §3.2, row by row. The column
 *   lists are the columns of a version-3 witness database at schema S22 (a
 *   fresh chain through the production derivation + open path); the test
 *   checks them against a database it creates itself, so a column added by a
 *   later schema step fails T-CAT until it is catalogued.
 *   For a streamed column the storage class and length come from the code
 *   that reads or writes it, not from the DDL (the DDL has no lengths, and
 *   several columns are declared `BLOB PRIMARY KEY` without NOT NULL while
 *   every reader rejects NULL):
 *     trie legs 1-8, 11-15  nodus_witness_v2_trie.c  LEG_SQL (:196-266) and
 *                           the readers rd_* (:289-555, :750-820)
 *     validators / roles    nodus_witness_validator.h:290-328 (5389-byte
 *                           leaf body)
 *     delegations           nodus_witness_delegation.h:200-217 (144-byte body)
 *     v2_attendance         nodus_witness_v2_epoch.c:1808-1847 (voter_id 32)
 *     v2_domain_heads       ledger_roots_v2.h:1002 (89-byte head)
 *   A length that no reader fixes and no writer bounds would be
 *   NSS_LEN_PENDING and is never invented. Every column now has a bound
 *   taken from the code that WRITES it (the validator that rejects a longer
 *   value when the row is written), cited at the column's table; an
 *   observed maximum of SS-0 item 8 is not a bound, only a floor the bound
 *   must clear (docs/plans/2026-12-11-statesync-ss0-results.md item 8).
 *   Where a legacy writer might have stored a SHORTER value than today's
 *   exact width, the bound is MAX, so no historical row is refused by
 *   length alone.
 *
 * DETERMINISM. Constant data, no state.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_ss_catalog.h"

#include "dnac/dnac.h"             /* DNAC_PUBKEY_SIZE                     */
#include "dnac/ledger_roots_v2.h"  /* DNA_V2_NAME_MAX_LEN, DNA_V2_DOMHEAD_ENC_LEN,
                                    * DNA_V2_STORAGE_BITMAP_CAP            */
#include "dnac/vset_wire.h"        /* DNA_VSET_MAX_ENC_LEN_V2              */
#include "dnac/domain_wire.h"      /* DNA_DOMREG_REC_ENC_LEN,
                                    * DNA_DOMMAN_MAX_ENC_LEN               */
#include "dnac/manifest_wire.h"    /* DNA_GMAN_MAX_DOMAINS, _ASSETREF_MAX,
                                    * _SRCTAG_MAX, _SRCCOMMIT_MAX          */
#include "dnac/pool_wire.h"        /* DNA_POOL_ASSETREF_MAX, _NOTE_LEN,
                                    * _ROOT_LEN, _TREE_DEPTH_V1            */

#include <string.h>

/* ── column constructors ──────────────────────────────────────────────── */

#define LI(n)        { n, NSS_ROLE_LEAF,  NSS_ST_INTEGER, false, NSS_LEN_NONE,    0,    NULL }
#define LBX(n, L)    { n, NSS_ROLE_LEAF,  NSS_ST_BLOB,    false, NSS_LEN_EXACT,   L,    NULL }
#define LBM(n, L)    { n, NSS_ROLE_LEAF,  NSS_ST_BLOB,    false, NSS_LEN_MAX,     L,    NULL }
#define LBXN(n, L)   { n, NSS_ROLE_LEAF,  NSS_ST_BLOB,    true,  NSS_LEN_EXACT,   L,    NULL }
#define LBMN(n, L)   { n, NSS_ROLE_LEAF,  NSS_ST_BLOB,    true,  NSS_LEN_MAX,     L,    NULL }
#define LTM(n, L)    { n, NSS_ROLE_LEAF,  NSS_ST_TEXT,    false, NSS_LEN_MAX,     L,    NULL }
#define BBX(n, L, s) { n, NSS_ROLE_BOUND, NSS_ST_BLOB,    false, NSS_LEN_EXACT,   L,    s }
#define BBM(n, L, s) { n, NSS_ROLE_BOUND, NSS_ST_BLOB,    false, NSS_LEN_MAX,     L,    s }
#define CONST_COL(n, s) { n, NSS_ROLE_CONST,   NSS_ST_NONE, false, NSS_LEN_NONE, 0, s }
#define DCOL(n, s)      { n, NSS_ROLE_DCOL,    NSS_ST_NONE, false, NSS_LEN_NONE, 0, s }
#define DERIVED(n, s)   { n, NSS_ROLE_DERIVED, NSS_ST_NONE, false, NSS_LEN_NONE, 0, s }
#define OPEN(n, s)      { n, NSS_ROLE_OPEN,    NSS_ST_NONE, false, NSS_LEN_NONE, 0, s }
#define U(n)            { n, NSS_ROLE_UNSTREAMED, NSS_ST_NONE, false, NSS_LEN_NONE, 0, NULL }

#define NSS_PKLEN  ((uint32_t)DNAC_PUBKEY_SIZE)

/* ══════════════════════════════════════════════════════════════════════
 * CLASS A — CORE trie legs
 * ══════════════════════════════════════════════════════════════════════ */

/* leg 1; leaf = nodus_witness_v2_trie.c:202-204 + rd_utxo :289-312
 * (nullifier / token_id / tx_hash 64 B, unlock_block >= 0); owner is the
 * merkle leaf's 128-byte field (nodus_witness_merkle.c:157-165, "an owner
 * longer than 128 is refused"). */
static const nodus_ss_col_t C_utxo_set[] = {
    LBX("nullifier", 64), LTM("owner", 128), LI("amount"),
    LBX("token_id", 64), LBX("tx_hash", 64), LI("output_index"),
    LI("unlock_block"),
    OPEN("block_height", "K24 lists it D (kurultay-24 :88-91) but it IS "
         "READ BY EXECUTION: rtn_core_utxo_fetch selects it "
         "(nodus_witness_rt_native.c:4632-4633) into the record the engine "
         "reads (RTN_UTXO_BH_OFF :1926, built :4620); also RPC "
         "nodus_witness_handlers.c:1176. Not in the leaf (trie.c:202-204). "
         "Class-B candidate: T-RES decides (plan §5.1.2)"),
    DCOL("created_at", "K24 D-column (kurultay-24 :88-91); no SELECT of "
         "utxo_set.created_at found over nodus/src/witness (grep)"),
    CONST_COL("domain_id", "constant 1: the CORE invariant fails on any "
              "row with domain_id != 1 (nodus_witness_v2_claims.c:1150-1170 "
              "per plan §3.2)"),
};

/* Token string bounds (nodus_witness_rt_native.c): the one writer of
 * `tokens` is the strict INSERT at :5095, behind rtn_token_rec_ok (:4740-
 * 4764) which rejects name length 0 or > RTN_TC_NAME_MAX (:466 = 32),
 * symbol length 0 or > RTN_TC_SYM_MAX (:467 = 8) and any creator_fp that
 * is not 128 lowercase hex characters (the INSERT binds 128 bytes from
 * RTN_TOKEN_CFP_OFF, :5112-5114). The call parse rtn_tc_parse (:2138-2160)
 * applies the same name / symbol limits. MAX, not EXACT, for the three: the
 * file notes the legacy witness checked nothing (:459-463), so a row from
 * before the gate is not refused by length alone. SS-0 item 8 observed
 * 9 / 5 / 128, all inside. */
#define NSS_TOKEN_NAME_MAX   32u
#define NSS_TOKEN_SYMBOL_MAX 8u
#define NSS_TOKEN_CFP_MAX    128u

/* leg 2; leaf = LEG_SQL :205-207, rd_tokens :317-348 (timestamp not read,
 * D7). The leaf codec's own cap DNA_V2_TOKEN_STR_MAX = 1024 (ledger_roots_
 * v2.c:249-251) is a sanity cap, not a writer bound, and is NOT used. */
static const nodus_ss_col_t C_tokens[] = {
    LBX("token_id", 64), LTM("name", NSS_TOKEN_NAME_MAX),
    LTM("symbol", NSS_TOKEN_SYMBOL_MAX), LI("decimals"),
    LI("supply"), LTM("creator_fp", NSS_TOKEN_CFP_MAX), LI("flags"),
    LI("block_height"),
    DCOL("timestamp", "K24 D-column; not read: rd_tokens (nodus_witness_"
         "v2_trie.c:314-316 \"timestamp is not read (D7)\") and "
         "rtn_core_token_fetch selects no timestamp (nodus_witness_rt_"
         "native.c:4667-4668)"),
};

/* leg 3, CORE rows only: LEG_SQL :208-213, rd_claims :365-398. A row with
 * target_domain_id != 1 is not in the leg (selected = 0). */
static const nodus_ss_col_t C_v2_claims_spent[] = {
    LBX("nullifier", 64), LBX("manifest_hash", 64), LI("leaf_index"),
    LI("amount"), LI("claimed_height"),
    CONST_COL("target_domain_id", "constant 1: the leg selects "
              "target_domain_id = 1 only (rd_claims :369-374); rows of "
              "another target are outside the root - see report"),
    DCOL("target_asset_ref", "K24 D-column; no SELECT of it from "
         "v2_claims_spent (the dist-state query nodus_witness_v2_claims.c:"
         "472 reads v2_dist_state.target_asset_ref, a class C table)"),
    DCOL("output_id", "K24 D-column; read only by the RPC answer "
         "(nodus_witness_handlers.c:5605)"),
};

/* leg 4: rd_names :400-432 (name 3..DNA_V2_NAME_MAX_LEN, owner 64) */
static const nodus_ss_col_t C_v2_names[] = {
    LBM("name", DNA_V2_NAME_MAX_LEN), LBX("owner", 64),
    LI("registered_height"),
};

/* ══════════════════════════════════════════════════════════════════════
 * CLASS A — storage and validator-set legs
 * ══════════════════════════════════════════════════════════════════════ */

/* leg 5: rd_registry :441-488; node_pk is bound by node_fp = SHA3-512(pk) */
static const nodus_ss_col_t C_v2_storage_nodes[] = {
    LBX("node_fp", 64),
    BBX("node_pk", NSS_PKLEN,"bound by node_fp = SHA3-512(node_pk) "
        "(rd_registry :463-467)"),
    LBX("payee_fp", 64), LI("bond"), LI("status"), LI("registered_height"),
    LI("exit_height"), LI("fail_streak"), LI("grace_until"),
};

/* leg 6: rd_segments :493-513 */
static const nodus_ss_col_t C_v2_storage_segments[] = {
    LI("k"), LBX("root", 64), LI("published_height"),
};

/* leg 7: rd_vset :522-535 reads epoch_start + snapshot_hash. The blob is
 * the snapshot the hash names; its encoder ceiling is
 * DNA_VSET_MAX_ENC_LEN_V2 (vset_wire.h:151). */
static const nodus_ss_col_t C_validator_set_snapshots[] = {
    LI("epoch_start"), LBX("snapshot_hash", 64),
    BBM("snapshot_blob", DNA_VSET_MAX_ENC_LEN_V2,
        "bound by snapshot_hash; length = the v2 encoder's ceiling "
        "(vset_wire.h:151), measure in SS-0 (8)"),
    DERIVED("active_count", "the entry count of snapshot_blob (header, "
            "vset_wire.h:140) - not verified here; SS-4 re-derives"),
    DCOL("created_at_height", "K24 D-column; \"provenance column only - "
         "never hashed, never read back by consensus\" "
         "(nodus_witness_vset.c:634-635)"),
};

/* leg 8: rd_attendance :541-553 */
static const nodus_ss_col_t C_v2_attendance_epoch[] = {
    LI("epoch_start"), LBX("digest", 64),
};

/* A*: the boundary digest hashes all three columns
 * (nodus_witness_v2_epoch.c:1808-1847; voter_id exactly 32 bytes :1841) */
static const nodus_ss_col_t C_v2_attendance[] = {
    LBX("voter_id", DNA_VSET_VOTER_ID_LEN), LI("signed_count"),
    LI("last_signed_height"),
};

/* ══════════════════════════════════════════════════════════════════════
 * CLASS A — generation-7 legs (validators, delegations, slash, evidence,
 * chain config) and generation-8 legs (governance)
 * ══════════════════════════════════════════════════════════════════════ */

/* leg 9 body (nodus_witness_validator.h:290-310): validator_id = pubkey_hash,
 * consensus_pubkey = pubkey. unstake_destination_fp / _pubkey are NOT in the
 * body ("v1'den cikan", :312-314) and the plan names no reader proof for
 * them: OPEN. */
static const nodus_ss_col_t C_validators[] = {
    LBX("pubkey_hash", 64), LBX("pubkey", NSS_PKLEN), LI("self_stake"),
    LI("total_delegated"), LI("external_delegated"), LI("commission_bps"),
    LI("pending_commission_bps"), LI("pending_effective_block"),
    LI("status"), LI("active_since_block"), LI("unstake_commit_block"),
    OPEN("unstake_destination_fp", "not in the leaf body (nodus_witness_"
         "validator.h:312-314); read at generations 1-3 only: the "
         "graduation's gen-4 branch is \"never read\" (nodus_witness_v2_"
         "epoch.c:890-899; generations 1-3 :914-925 and val_rec_ok :143). "
         "Other readers not traced: T-RES mutates it"),
    OPEN("unstake_destination_pubkey", "not in the leaf body (nodus_witness_"
         "validator.h:312-314); loaded into the record struct by "
         "nodus_witness_validator.c:97-139; no consumer on the generation "
         ">= 4 path traced here: T-RES mutates it"),
    LI("last_validator_update_block"), LI("consecutive_missed_epochs"),
};

static const nodus_ss_col_t C_v2_validator_roles[] = {
    LBX("validator_id", 64), LBX("owner_fp", 64),
    LBX("pending_consensus_pubkey", NSS_PKLEN),
    LI("consensus_key_effective_epoch"),
};

/* leg 10 body (nodus_witness_delegation.h:200-217): the *_pubkey columns
 * are not in it; K24 lists them as D-columns ("delegations legacy pubkey
 * columns, gen-4 zero-filled"). */
static const nodus_ss_col_t C_delegations[] = {
    LBX("delegator_hash", 64), LBX("validator_hash", 64), LI("amount"),
    LI("delegated_at_block"),
    DCOL("delegator_pubkey", "K24 D-column; not in the 144-byte leaf body "
         "(nodus_witness_delegation.h:200-217); the generation >= 4 "
         "readers never order or select by it (\"empty under gen 4\", "
         "nodus_witness_delegation.h list_by_validator comment)"),
    DCOL("validator_pubkey", "K24 D-column; not in the 144-byte leaf body "
         "(nodus_witness_delegation.h:200-217); as delegator_pubkey"),
};

/* leg 11: rd_slash / slashrec_value (nodus_witness_v2_trie.c:640-745) */
static const nodus_ss_col_t C_v2_slash_record[] = {
    LBX("validator_id", 64), LI("kind"), LI("infraction_height"),
    LI("evidence_block"), LI("cut_boundary"), LI("q"), LI("status"),
    LI("cut_source"), LI("cut_amount"),
};

/* leg 12 */
static const nodus_ss_col_t C_v2_evidence_committed[] = {
    LBX("hash", 64), LI("height"),
};

/* leg 13: LEG_SQL :238-257 (param_id, new_value, effective_block,
 * commit_block, proposal_nonce) */
static const nodus_ss_col_t C_chain_config_history[] = {
    LI("param_id"), LI("new_value"), LI("effective_block"),
    LI("commit_block"),
    DCOL("tx_hash", "K24 D-column; provenance (genesis rows carry the "
         "document's source commit, nodus_witness_v2_gen.c:97); the "
         "SELECTs of chain_config_history in the engine read param_id / "
         "new_value / effective_block only (nodus_witness_v2_econ.c:195, "
         "nodus_witness_handlers.c:2519, :2577); the genesis bundle "
         "serialises the whole table (nodus_witness_v2_bundle.c:56)"),
    LI("proposal_nonce"),
    DCOL("created_at_unix", "K24 D-column; no execution SELECT (same "
         "readers as tx_hash); the genesis bundle serialises it "
         "(nodus_witness_v2_bundle.c:633)"),
};

/* legs 14 / 15: rd_govprop :750-791 (pkey exactly 12, proposer 64,
 * tx_hash 64), rd_govvote :797-820 (pkey exactly 76) */
static const nodus_ss_col_t C_v2_gov_proposals[] = {
    LBX("pkey", 12), LI("new_value"), LI("proposal_height"), LI("nonce"),
    LBX("proposer", 64), LBX("tx_hash", 64), LI("status"),
};
static const nodus_ss_col_t C_v2_gov_votes[] = {
    LBX("pkey", 76), LI("opt"), LI("vote_height"),
};

/* ══════════════════════════════════════════════════════════════════════
 * CLASS A — SYSTEM legs composed by their own root functions
 * ══════════════════════════════════════════════════════════════════════ */

/* domain registry root: dna_domreg_root over row_load'ed records
 * (nodus_witness_domreg.c:251-290); record = DNA_DOMREG_REC_ENC_LEN. */
static const nodus_ss_col_t C_domain_registry[] = {
    LI("domain_id"), LBX("record", DNA_DOMREG_REC_ENC_LEN),
    LBM("current_manifest", DNA_DOMMAN_MAX_ENC_LEN),
    LBMN("pending_manifest", DNA_DOMMAN_MAX_ENC_LEN),
};

/* manifest root reads manifest_hash only (nodus_witness_v2_claims.c:76-125);
 * the only writer is the genesis commit (nodus_witness_v2_apply.c:9532),
 * so the locator columns are the genesis row's: seq 0, height 0 (K24
 * "the single genesis row", kurultay-24 :73-75). */
/* The writer is nodus_witness_v2_manifest_commit (nodus_witness_v2_claims.c:
 * 283 .. INSERT :377), which runs dna_gman_decode over the bytes first:
 * strict canonical layout, trailing bytes rejected (manifest_wire.c:214-273),
 * every field's own range checked (dna_gman_validate :96-143). The longest
 * encoding is therefore GMAN_HEAD_LEN 14 + 64 domains x GMAN_DOMREF_LEN 68
 * + the dist_present byte + GMAN_DIST_FIXED_LEN 138 + target_asset_ref 64 +
 * source_tag 64 + source_commit 256 = 4 889 (the widths are private to
 * manifest_wire.c:89-94; test_ss_catalog builds a maximal manifest and
 * checks dna_gman_encoded_len against this number). SS-0 observed 431. */
#define NSS_GMAN_MAX_LEN \
    (14u + (uint32_t)DNA_GMAN_MAX_DOMAINS * 68u + 1u + 138u + \
     (uint32_t)DNA_GMAN_ASSETREF_MAX + (uint32_t)DNA_GMAN_SRCTAG_MAX + \
     (uint32_t)DNA_GMAN_SRCCOMMIT_MAX)
static const nodus_ss_col_t C_v2_manifests[] = {
    DERIVED("manifest_seq", "genesis row: 0 (K24 d4; sole writer "
            "nodus_witness_v2_apply.c:9532)"),
    LBX("manifest_hash", 64),
    BBM("manifest", NSS_GMAN_MAX_LEN, "bound by manifest_hash = "
        "dna_gman_hash(manifest)"),
    DERIVED("committed_height", "genesis row: 0 (K24 d4; sole writer "
            "nodus_witness_v2_apply.c:9532)"),
};

static const nodus_ss_col_t C_v2_treasury[] = {
    LI("pool_id"), LI("balance"),
};

/* storage_root_v3 = registry (L5), sets, reports, segments (L6)
 * (nodus_witness_roots_v2.c:700-708) */
static const nodus_ss_col_t C_v2_storage_sets[] = {
    LI("epoch_start"), LBX("set_hash", 64), LI("member_count"),
};
static const nodus_ss_col_t C_v2_storage_reports[] = {
    LI("epoch_start"), LI("seat"), LBX("set_hash", 64),
    LBM("bitmap", DNA_V2_STORAGE_BITMAP_CAP),
};
static const nodus_ss_col_t C_v2_storage_set_members[] = {
    LI("epoch_start"), LBX("node_fp", 64), LI("fail_streak"),
    LI("grace_until"),
};

/* bcopy_root: nodus_witness_roots_v2.c:1051-1060 */
static const nodus_ss_col_t C_v2_balance_copy[] = {
    LI("epoch_start"), LBX("validator_fp", 64), LBX("owner_fp", 64),
    LI("kind"), LI("amount"),
};

/* vstat_hash reads value only (:1118-1130), key active_count */
static const nodus_ss_col_t C_validator_stats[] = {
    CONST_COL("key", "constant 'active_count' (plan §3.2: validator_stats, "
              "key active_count)"),
    LI("value"),
};

/* ══════════════════════════════════════════════════════════════════════
 * CLASS A — CORE legs 3, 6, 7, pools, EVM meta, domain heads, replay
 * ══════════════════════════════════════════════════════════════════════ */

/* pools leaf = nodus_witness_pools_root_v2 over nodus_witness_v2_pool_load
 * (nodus_witness_v2_pools.c:1035-1085): every column of v2_pools is in the
 * loaded state; the blob widths are pool_wire.h's (DNA_POOL_NOTE_LEN 32,
 * DNA_POOL_ROOT_LEN 64, DNA_POOL_ASSETREF_MAX). */
static const nodus_ss_col_t C_v2_pools[] = {
    LI("domain_id"), LI("pool_id"), LI("config_version"), LI("tree_depth"),
    LI("history_limit"), LBM("asset_ref", DNA_POOL_ASSETREF_MAX),
    LI("note_count"), LBX("note_root", DNA_POOL_NOTE_LEN),
    LBX("frontier", DNA_POOL_TREE_DEPTH_V1 * DNA_POOL_NOTE_LEN),
    LI("nul_count"), LBX("nul_root", DNA_POOL_ROOT_LEN), LI("balance"),
    LI("hist_count"), LI("hist_next_seq"),
};
/* history rows feed pool_hist_commit (nodus_witness_v2_pools.c:1075) */
static const nodus_ss_col_t C_v2_pool_roots[] = {
    LI("domain_id"), LI("pool_id"), LI("seq"), LBX("note_root", 32),
    LI("global_height"),
};
/* "A via v2_pools.note_root / nul_root (rebuilt and compared)" (plan §3.2);
 * the root is a function of the commitments / nullifiers; the position
 * metadata is not in the pool leaf. The only writers bind the fixed widths:
 * nodus_witness_v2_pools.c:548-560 binds `commitment` with
 * DNA_POOL_NOTE_LEN (32) and :607-617 binds `nullifier` with
 * DNA_POOL_NULLIFIER_LEN (32) (pool_wire.h:104-105). SS-0 saw no row. */
static const nodus_ss_col_t C_v2_pool_notes[] = {
    LI("domain_id"), LI("pool_id"), LI("position"),
    LBX("commitment", DNA_POOL_NOTE_LEN),
    OPEN("global_height", "position metadata, not in the pool leaf; no "
         "reader proof in the plan"),
    OPEN("tx_index", "position metadata, not in the pool leaf; no reader "
         "proof in the plan"),
    OPEN("output_slot", "position metadata, not in the pool leaf; no reader "
         "proof in the plan"),
};
static const nodus_ss_col_t C_v2_pool_nullifiers[] = {
    LI("domain_id"), LI("pool_id"), LBX("nullifier", DNA_POOL_NULLIFIER_LEN),
    LI("position"),
    OPEN("global_height", "position metadata, not in the pool leaf; no "
         "reader proof in the plan"),
    OPEN("tx_index", "position metadata, not in the pool leaf; no reader "
         "proof in the plan"),
    OPEN("input_slot", "position metadata, not in the pool leaf; no reader "
         "proof in the plan"),
};

/* the supply leaf: genesis_supply, total_minted, total_burned, reward_pool
 * (+ the EVM reserve) — nodus_witness_roots_v2.c:1498-1508 */
static const nodus_ss_col_t C_supply_tracking[] = {
    CONST_COL("id", "constant 1 (single-row table)"),
    LI("genesis_supply"), LI("total_burned"), LI("total_minted"),
    DCOL("current_supply", "K24 D-column; loaded by nodus_witness_supply_get "
         "(nodus_witness_db.c:870) but the supply leaf takes genesis / "
         "minted / burned / pool only (roots_v2.c:1515-1523); the only "
         "consumer found is the RPC (nodus_witness_handlers.c:277); the "
         "writer recomputes it from the others (nodus_witness_rt_native.c:"
         "5045)"),
    DCOL("last_tx_hash", "K24 D-column; \"provenance-only (it reaches no "
         "consensus value)\" (nodus_witness_v2_gen.c:1189); \"audit "
         "column\" (nodus_witness_rt_native.c:348)"),
    DCOL("last_sequence", "K24 D-column; loaded by nodus_witness_supply_get "
         "(nodus_witness_db.c:870), incremented by its own value "
         "(nodus_witness_rt_native.c:5046, :5052); no consumer in a root "
         "found"),
    LI("reward_pool"),
};
static const nodus_ss_col_t C_v2_evm_reserve[] = {
    CONST_COL("id", "constant 1 (WHERE id = 1, nodus_witness_v2_claims.c:"
              "961-985)"),
    LI("reserve_raw"),
};
static const nodus_ss_col_t C_v2_reward_accrual[] = {
    LBX("owner_fp", 64), LI("amount"),
};

/* EVM meta + flat tables: "A via evm_meta roots" (plan §3.2); the account /
 * ticket roots are rebuilt and compared. Every column is conservatively
 * LEAF. The widths are the WRITERS' (nodus_witness_rt_evm.c), none observed
 * and none a DDL length:
 *   evm_meta       meta_store :1834-1864 binds wei_live / wei_tickets /
 *                  wei_lost as 32 bytes and both roots as 64; its reader
 *                  :1815-1825 refuses any other width.
 *   evm_accounts   acct_row_store :2038-2058 binds addr 32, balance 32,
 *                  code_hash 32, code_digest 64, storage_root 64; the ACCT
 *                  op's key is exactly 32 bytes (EVM_OPS :2369-2371, key
 *                  min = max = 32, enforced for every effect before any
 *                  mutate by nodus_witness_v2_adapter.c:263-270).
 *   evm_slots      mut_slot :2603-2630: addr 32 and slot 32 are the two
 *                  halves of the 64-byte SLOT key (EVM_OPS :2372-2373); the
 *                  value is exactly 32 bytes (`vlen != 32` refuses, :2620).
 *   evm_code       the CODE op: key 65 = digest 64 + one chunk byte, value
 *                  1 .. NODUS_RT_EVM_CODE_CHUNK = 8 192 (EVM_OPS :2374, the
 *                  op bounds enforced by nodus_witness_v2_adapter.c:263-270;
 *                  the INSERT :2724-2735 binds the digest as 64 bytes).
 *                  `bytes` is MAX: the last chunk of a code is shorter.
 *                  SS-0 observed 5 942.
 *   evm_tickets    mut_ticket :2648-2677: ticket_id is the 64-byte key
 *                  (EVM_OPS :2375), dest_fp the 64 bytes at v + 8 of the
 *                  72-byte value (NODUS_RT_EVM_TICKET_LEN). */
#define NSS_EVM_CODE_CHUNK_MAX 8192u
static const nodus_ss_col_t C_evm_meta[] = {
    CONST_COL("id", "constant 1 (single-row table)"),
    LBX("wei_live", 32), LBX("wei_tickets", 32), LBX("wei_lost", 32),
    LBX("account_trie_root", 64), LBX("tickets_root", 64),
};
static const nodus_ss_col_t C_evm_accounts[] = {
    LBX("addr", 32), LI("nonce"), LBX("balance", 32), LBX("code_hash", 32),
    LI("code_size"), LBX("code_digest", 64), LI("storage_count"),
    LBX("storage_root", 64),
};
static const nodus_ss_col_t C_evm_slots[] = {
    LBX("addr", 32), LBX("slot", 32), LBX("value", 32),
};
static const nodus_ss_col_t C_evm_code[] = {
    LBX("digest", 64), LI("chunk"), LBM("bytes", NSS_EVM_CODE_CHUNK_MAX),
};
static const nodus_ss_col_t C_evm_tickets[] = {
    LBX("ticket_id", 64), LI("amount_raw"), LBX("dest_fp", 64),
};

/* DomainHead v2 (ledger_roots_v2.h:1002: id 4 + root 64 + height 8 +
 * last_updated 8 + ruleset 4 + status 1 = 89): domain_height and
 * last_updated_global are fields of the head; last_upd_hash is read by the
 * GLOBAL root (nodus_witness_roots_v2.c:1684) and is NULL before HF-7. */
static const nodus_ss_col_t C_v2_domain_heads[] = {
    LI("domain_id"), LBX("head", DNA_V2_DOMHEAD_ENC_LEN),
    DERIVED("domain_height", "field of the 89-byte head "
            "(ledger_roots_v2.h:1002)"),
    DERIVED("last_updated_global", "field of the 89-byte head "
            "(ledger_roots_v2.h:1002)"),
    LBXN("last_upd_hash", 64),
};

/* GLOBAL v2 replay leg: nodus_witness_roots_v2.c:1226-1245 */
static const nodus_ss_col_t C_v2_replay[] = {
    LBX("tx_id", 64), LBX("intent_id", 64), LI("expiry_height"),
};

/* ══════════════════════════════════════════════════════════════════════
 * CLASS C — rebuilt at restore
 * ══════════════════════════════════════════════════════════════════════ */

static const nodus_ss_col_t C_evm_code_refs[] = {
    U("digest"), U("refs"), U("code_size"),
};
static const nodus_ss_col_t C_evm_trie_nodes[] = {
    U("digest"), U("rlp"),
};
static const nodus_ss_col_t C_v2_trie_nodes[] = {
    U("digest"), U("rlp"),
};
static const nodus_ss_col_t C_v2_trie_roots[] = {
    U("leg"), U("root"),
};
static const nodus_ss_col_t C_v2_trie_state[] = {
    U("id"), U("capture"),
};
static const nodus_ss_col_t C_v2_trie_state_g7[] = {
    U("id"), U("capture"),
};
static const nodus_ss_col_t C_v2_trie_state_g8[] = {
    U("id"), U("capture"),
};
static const nodus_ss_col_t C_v2_supply_totals[] = {
    U("token_id"), U("utxo_total"),
};
static const nodus_ss_col_t C_v2_bond_total[] = {
    U("id"), U("total"),
};
static const nodus_ss_col_t C_v2_validator_totals[] = {
    U("id"), U("self_stake_total"), U("delegated_total"),
};
static const nodus_ss_col_t C_v2_consensus_keys[] = {
    U("consensus_pk_hash"), U("validator_id"), U("role"),
};
static const nodus_ss_col_t C_v2_dist_state[] = {
    U("manifest_hash"), U("target_domain_id"), U("target_asset_ref"),
    U("remaining"),
};
static const nodus_ss_col_t C_v2_storage_assign[] = {
    U("k"), U("node_fp"), U("score"), U("from_h"), U("to_h"),
};
static const nodus_ss_col_t C_v2_storage_assign_basis[] = {
    U("node_fp"),
};
static const nodus_ss_col_t C_v2_storage_assign_state[] = {
    U("id"), U("copies"), U("boundary"), U("xfer"),
};
static const nodus_ss_col_t C_v2_storage_held[] = {
    U("node_fp"), U("held"),
};
static const nodus_ss_col_t C_v2_storage_member_epoch[] = {
    U("epoch_start"), U("node_fp"), U("held_union"), U("n_new"),
};
static const nodus_ss_col_t C_v2_storage_xfer_diff[] = {
    U("node_fp"), U("ended_x"), U("new_x"),
};
static const nodus_ss_col_t C_v2_blocks[] = {
    U("global_height"), U("block_id"), U("prev_block_id"), U("epoch"),
    U("tx_root"), U("domain_updates_root"), U("domains_root"),
    U("global_root"), U("vset_hash"), U("tx_count"),
};
static const nodus_ss_col_t C_v2_evidence_dupkey[] = {
    U("height"), U("semkey"),
};

/* ══════════════════════════════════════════════════════════════════════
 * CLASS D — node-local, indexes, legacy, stores
 * ══════════════════════════════════════════════════════════════════════ */

static const nodus_ss_col_t C_v2_evidence_pending[] = {
    U("height"), U("hash"), U("bytes"),
};
static const nodus_ss_col_t C_v2_attendance_prereset[] = {
    U("voter_id"), U("signed_count"), U("last_signed_height"),
    U("boundary_height"),
};
static const nodus_ss_col_t C_v2_evidence_body_cache[] = {
    U("hash"), U("height"), U("bytes"),
};
static const nodus_ss_col_t C_cmt_ss_r1[] = {
    U("height"), U("lb"),
};
static const nodus_ss_col_t C_v2_trie_dirty[] = {
    U("leg"), U("key"),
};
static const nodus_ss_col_t C_v2_trie_dirty2[] = {
    U("leg"), U("k1"), U("k2"),
};
static const nodus_ss_col_t C_v2_trie_shadow_state[] = {
    U("id"), U("status"),
};
static const nodus_ss_col_t C_v2_trie_shadow_nodes[] = {
    U("digest"), U("rlp"),
};
static const nodus_ss_col_t C_v2_trie_shadow_roots[] = {
    U("leg"), U("root"),
};
static const nodus_ss_col_t C_v2_trie_shadow_rows[] = {
    U("leg"), U("key"), U("value"),
};
static const nodus_ss_col_t C_v2_trie_shadow_log[] = {
    U("height"), U("leg1"), U("leg2"), U("leg3"), U("leg4"), U("leg5"),
    U("leg6"), U("leg7"), U("leg8"), U("core"), U("stor"), U("sys"),
    U("glob"),
};
static const nodus_ss_col_t C_v2_intent_index[] = {
    U("intent_id"), U("tx_id"), U("global_height"), U("global_index"),
};
static const nodus_ss_col_t C_v2_tx_index[] = {
    U("global_height"), U("global_index"), U("tx_id"), U("owner_domain"),
    U("touched"), U("wire_version"),
};
static const nodus_ss_col_t C_v2_domain_updates[] = {
    U("global_height"), U("domain_id"), U("upd"), U("upd_hash"),
};
static const nodus_ss_col_t C_v2_root_history[] = {
    U("domain_id"), U("domain_height"), U("global_height"), U("state_root"),
    U("upd_hash"), U("ruleset_version"), U("ruleset_hash"),
};
static const nodus_ss_col_t C_v2_claim_counts[] = {
    U("global_height"), U("n_claims"),
};
static const nodus_ss_col_t C_v2_claim_bytes[] = {
    U("global_height"), U("claim_index"), U("claim_hash"), U("claim"),
};
static const nodus_ss_col_t C_v2_tx_local_index[] = {
    U("tx_id"), U("domain_id"), U("domain_height"), U("local_index"),
};
static const nodus_ss_col_t C_evm_receipts[] = {
    U("intent_id"), U("global_height"), U("item_index"), U("receipt"),
    U("digest"),
};
static const nodus_ss_col_t C_evm_logs[] = {
    U("intent_id"), U("log_index"), U("global_height"), U("addr"),
    U("topics"), U("data"),
};
static const nodus_ss_col_t C_domain_readiness[] = {
    U("proposal_digest"), U("voter_id"), U("signal"),
};
static const nodus_ss_col_t C_v2_genesis_bundle[] = {
    U("id"), U("bundle"),
};
static const nodus_ss_col_t C_blocks[] = {
    U("height"), U("tx_root"), U("tx_count"), U("timestamp"),
    U("proposer_id"), U("prev_hash"), U("state_root"), U("created_at"),
    U("chain_def_blob"),
};
static const nodus_ss_col_t C_nullifiers[] = {
    U("nullifier"), U("tx_hash"), U("added_at"),
};
static const nodus_ss_col_t C_commit_certificates[] = {
    U("block_height"), U("voter_id"), U("vote"), U("signature"),
};
static const nodus_ss_col_t C_genesis_state[] = {
    U("id"), U("tx_hash"), U("total_supply"), U("commitment"),
    U("created_at"),
};
static const nodus_ss_col_t C_ledger_entries[] = {
    U("sequence"), U("tx_hash"), U("tx_type"), U("epoch"), U("timestamp"),
    U("nullifier_count"),
};
static const nodus_ss_col_t C_tx_outputs[] = {
    U("tx_hash"), U("output_index"), U("owner_fp"), U("amount"),
    U("token_id"),
};
static const nodus_ss_col_t C_committed_transactions[] = {
    U("tx_hash"), U("tx_type"), U("tx_data"), U("tx_len"),
    U("block_height"), U("tx_index"), U("timestamp"), U("sender_fp"),
    U("fee"), U("client_pubkey"), U("client_sig"), U("receiver_fp"),
    U("amount"),
};
static const nodus_ss_col_t C_addr_history[] = {
    U("h"), U("i"), U("seq"), U("owner"), U("kind"), U("amount"),
    U("token"), U("fee"), U("peer"), U("wire"), U("ts"),
};
static const nodus_ss_col_t C_addr_history_mark[] = {
    U("id"), U("from_height"), U("last_height"),
};
static const nodus_ss_col_t C_cmt_blockstore[] = {
    U("key"), U("value"),
};
static const nodus_ss_col_t C_cmt_state[] = {
    U("key"), U("value"),
};
static const nodus_ss_col_t C_cmt_light[] = {
    U("key"), U("value"),
};
static const nodus_ss_col_t C_cmt_wal[] = {
    U("protocol_id"), U("height"), U("seq"), U("kind"), U("bytes"),
};
static const nodus_ss_col_t C_cmt_wal_sync[] = {
    U("protocol_id"), U("n"),
};

/* ══════════════════════════════════════════════════════════════════════
 * the catalog
 * ══════════════════════════════════════════════════════════════════════ */

#define TBL(nm, cls, pres, why) \
    { #nm, cls, pres, why, C_##nm, sizeof(C_##nm) / sizeof(C_##nm[0]) }
#define TBL_OTHER(nm, why) \
    { nm, NSS_CLASS_D, NSS_PRESENT_OTHER_DB, why, NULL, 0 }

#define A_    NSS_CLASS_A
#define AS_   NSS_CLASS_ASTAR
#define C_CL  NSS_CLASS_C
#define D_    NSS_CLASS_D
#define FRESH NSS_PRESENT_FRESH
#define LAZY  NSS_PRESENT_LAZY

static const nodus_ss_table_t g_catalog[] = {
    /* ── A: trie legs 1-15 (plan §3.2) ── */
    TBL(utxo_set, A_, FRESH, "leg 1; leaf nodus_witness_v2_trie.c:202-204; "
        "one constant column and two D-columns"),
    TBL(tokens, A_, FRESH, "leg 2; nodus_witness_v2_trie.c:205-207"),
    TBL(v2_claims_spent, A_, FRESH, "leg 3, CORE rows; "
        "nodus_witness_v2_trie.c:208-213"),
    TBL(v2_names, A_, FRESH, "leg 4; nodus_witness_v2_trie.c:214-217"),
    TBL(v2_storage_nodes, A_, FRESH, "leg 5; nodus_witness_v2_trie.c:218-223"),
    TBL(v2_storage_segments, A_, FRESH, "leg 6 (segment leaf v2 carries "
        "published_height, K24 item 6)"),
    TBL(validator_set_snapshots, A_, FRESH, "leg 7; "
        "nodus_witness_v2_trie.c:227-229"),
    TBL(v2_attendance_epoch, A_, FRESH, "leg 8; "
        "nodus_witness_v2_trie.c:230-232"),
    TBL(validators, A_, FRESH, "leg 9 (joined with v2_validator_roles); "
        "v2 reader bodies, 5389 bytes"),
    TBL(v2_validator_roles, A_, FRESH, "leg 9 (the roles half of the "
        "validator body)"),
    TBL(delegations, A_, FRESH, "leg 10; 144-byte body, legacy pubkey "
        "columns outside it"),
    TBL(v2_slash_record, A_, FRESH, "leg 11; nodus_witness_v2_trie.c:238-248"),
    TBL(v2_evidence_committed, A_, FRESH, "leg 12; "
        "nodus_witness_v2_trie.c:249-251"),
    TBL(chain_config_history, A_, FRESH, "leg 13; tx_hash / created_at_unix "
        "are D-columns"),
    TBL(v2_gov_proposals, A_, FRESH, "leg 14 (generation 8)"),
    TBL(v2_gov_votes, A_, FRESH, "leg 15 (generation 8)"),
    /* ── A: SYSTEM legs composed by their own root functions ── */
    TBL(domain_registry, A_, FRESH, "SYSTEM leg 5 (domain registry root)"),
    TBL(v2_manifests, A_, FRESH, "SYSTEM leg 6 (manifest root); locator "
        "columns rebuilt (K24 r3)"),
    TBL(v2_treasury, A_, FRESH, "SYSTEM leg 8 (treasury root)"),
    TBL(v2_storage_sets, A_, FRESH, "storage root v3 (sets)"),
    TBL(v2_storage_reports, A_, FRESH, "storage root v3 (reports)"),
    TBL(v2_balance_copy, A_, FRESH, "SYSTEM leg 10 (balance copy root)"),
    TBL(validator_stats, A_, FRESH, "SYSTEM leg 11 (key active_count)"),
    TBL(v2_storage_set_members, A_, FRESH, "SYSTEM leg 12 (set members "
        "root)"),
    /* ── A: CORE legs 3, 6, 7; EVM meta; domain heads; replay ── */
    TBL(v2_pools, A_, FRESH, "CORE pools leg"),
    TBL(v2_pool_roots, A_, FRESH, "CORE pools leg (history commit)"),
    TBL(v2_pool_notes, A_, FRESH, "A via v2_pools.note_root (rebuilt and "
        "compared), design §7 C"),
    TBL(v2_pool_nullifiers, A_, FRESH, "A via v2_pools.nul_root (rebuilt "
        "and compared), design §7 C"),
    TBL(supply_tracking, A_, FRESH, "CORE supply leaf; current_supply and "
        "last_* are D-columns"),
    TBL(v2_evm_reserve, A_, FRESH, "CORE supply leaf (EVM reserve)"),
    TBL(v2_reward_accrual, A_, FRESH, "CORE accrual leg"),
    TBL(evm_meta, A_, FRESH, "EVM meta (K24 item 2)"),
    TBL(evm_accounts, A_, FRESH, "A via evm_meta roots (K24 item 2)"),
    TBL(evm_slots, A_, FRESH, "A via evm_meta roots (K24 item 2)"),
    TBL(evm_code, A_, FRESH, "A via evm_meta roots (K24 item 2)"),
    TBL(evm_tickets, A_, FRESH, "A via evm_meta roots (K24 item 2)"),
    TBL(v2_domain_heads, A_, FRESH, "domain heads; last_upd_hash "
        "head-authoritative (K24 item 7)"),
    TBL(v2_replay, A_, FRESH, "GLOBAL v2 replay leg"),
    /* ── A*: out of every root, bound by the boundary digest ── */
    TBL(v2_attendance, AS_, FRESH, "live counters; the boundary digest at "
        "S covers all rows (K24 item 3)"),
    /* ── C: rebuilt at restore ── */
    TBL(evm_code_refs, C_CL, FRESH, "rebuilt from evm_code / evm_accounts "
        "(K24 item 2)"),
    TBL(evm_trie_nodes, C_CL, FRESH, "rebuilt by the EVM trie build "
        "(K24 item 2)"),
    TBL(v2_trie_nodes, C_CL, FRESH, "rebuilt by the trie build functions; "
        "nodes are never garbage-collected, so shipping them would break "
        "byte identity (HF-9 DF-6)"),
    TBL(v2_trie_roots, C_CL, FRESH, "rebuilt by the trie build functions"),
    TBL(v2_trie_state, C_CL, FRESH, "gate set from the rooted generation"),
    TBL(v2_trie_state_g7, C_CL, FRESH, "gate set from the rooted "
        "generation"),
    TBL(v2_trie_state_g8, C_CL, FRESH, "gate set from the rooted "
        "generation"),
    TBL(v2_supply_totals, C_CL, FRESH, "sums of rooted rows kept by "
        "triggers; re-seed statement exists"),
    TBL(v2_bond_total, C_CL, FRESH, "sum of rooted rows kept by triggers"),
    TBL(v2_validator_totals, C_CL, FRESH, "sums of rooted rows kept by "
        "triggers"),
    TBL(v2_consensus_keys, C_CL, FRESH, "one role-1 row per validators row "
        "(plan §3.2, PO-3)"),
    TBL(v2_dist_state, C_CL, FRESH, "K24 r3 rebuild rule; pairing proof "
        "carried, not re-proven (plan U-3)"),
    TBL(v2_storage_assign, C_CL, FRESH, "PO-1: fresh rendezvous (plan "
        "§3.3)"),
    TBL(v2_storage_assign_basis, C_CL, FRESH, "PO-1"),
    TBL(v2_storage_assign_state, C_CL, FRESH, "PO-1"),
    TBL(v2_storage_held, C_CL, FRESH, "PO-1"),
    TBL(v2_storage_member_epoch, C_CL, FRESH, "PO-1"),
    TBL(v2_storage_xfer_diff, C_CL, FRESH, "one-use table dropped at the "
        "first generation-6 boundary (v2_storage.c:2337-2352); absent at "
        "any restorable S"),
    TBL(v2_blocks, C_CL, FRESH, "block ids from light-verified headers and "
        "AD-9 segment ids (plan §3.2)"),
    TBL(v2_evidence_dupkey, C_CL, FRESH, "rebuilt from the AD-7 evidence "
        "bodies (plan §3.2)"),
    /* ── D: node-local state, indexes, legacy tables, stores ── */
    TBL(v2_evidence_pending, D_, FRESH, "node-local, out of every root "
        "(v2_schema.c:3250-3257)"),
    TBL(v2_attendance_prereset, D_, LAZY, "node-local K24 item 3 capture "
        "of the pre-reset attendance rows, written in the boundary "
        "transaction; read only by the producer (plan §5.1.5)"),
    TBL(v2_evidence_body_cache, D_, LAZY, "node-local: the verified AD-7 "
        "bodies of a restored node, read only by its own producer (plan "
        "§5.4.5)"),
    TBL(cmt_ss_r1, D_, LAZY, "node-local SS-R retention: the light blocks "
        "of the initial height and of both blocks of every validator-set "
        "change pair, plus a scan watermark, the fill marker and the gap row; "
        "created by the retention tick on every node, never streamed "
        "(plan §4.3.3)"),
    TBL(v2_trie_dirty, D_, FRESH, "empty at a block end"),
    TBL(v2_trie_dirty2, D_, FRESH, "empty at a block end"),
    TBL(v2_trie_shadow_state, D_, FRESH, "shadow run, never touches "
        "consensus tables"),
    TBL(v2_trie_shadow_nodes, D_, LAZY, "shadow run, created lazily"),
    TBL(v2_trie_shadow_roots, D_, LAZY, "shadow run, created lazily"),
    TBL(v2_trie_shadow_rows, D_, LAZY, "shadow run, created lazily"),
    TBL(v2_trie_shadow_log, D_, LAZY, "shadow run, created lazily"),
    TBL(v2_intent_index, D_, FRESH, "node-local index read by RPC / "
        "CheckTx"),
    TBL(v2_tx_index, D_, FRESH, "node-local index read by RPC"),
    TBL(v2_domain_updates, D_, FRESH, "read only by the one-time seed "
        "(v2_apply.c:325-345)"),
    TBL(v2_root_history, D_, FRESH, "absent row means the head stands"),
    TBL(v2_claim_counts, D_, FRESH, "node-local index"),
    TBL(v2_claim_bytes, D_, FRESH, "node-local index"),
    TBL(v2_tx_local_index, D_, FRESH, "node-local index"),
    TBL(evm_receipts, D_, FRESH, "node-local, read by RPC"),
    TBL(evm_logs, D_, FRESH, "node-local, read by RPC"),
    TBL(domain_readiness, D_, FRESH, "D today: read only by "
        "nodus_witness_domreg_readiness_count; the ops have no caller. "
        "Becomes B the day those ops are wired (plan §3.2, T-CAT)"),
    TBL(v2_genesis_bundle, D_, LAZY, "node-local copy served on 0x70; "
        "created lazily (nodus_witness_v2_bundle.c:302)"),
    TBL(blocks, D_, FRESH, "legacy"),
    TBL(nullifiers, D_, FRESH, "legacy; CheckTx only (plan U-5)"),
    TBL(commit_certificates, D_, FRESH, "legacy"),
    TBL(genesis_state, D_, FRESH, "legacy"),
    TBL(ledger_entries, D_, FRESH, "legacy"),
    TBL(tx_outputs, D_, FRESH, "legacy"),
    TBL(committed_transactions, D_, FRESH, "legacy"),
    TBL(addr_history, D_, FRESH, "node-local address history index"),
    TBL(addr_history_mark, D_, FRESH, "node-local address history index"),
    TBL(cmt_blockstore, D_, FRESH, "not shipped; written by the restore's "
        "durable unit (plan §3.2, §5.4.5)"),
    TBL(cmt_state, D_, FRESH, "not shipped; written by the restore's "
        "durable unit (plan §3.2, §5.4.5)"),
    TBL(cmt_light, D_, FRESH, "light store key-value table "
        "(v2_schema.c:1554); plan §3.2 names cmt_light_block / _size / "
        "_attack, which this database does not hold"),
    TBL(cmt_wal, D_, FRESH, "consensus WAL"),
    TBL(cmt_wal_sync, D_, FRESH, "consensus WAL"),
    /* ── other databases / transient ── */
    TBL_OTHER("cmt_light_block", "light store database "
              "(shared/dnac/cmt_light_store.c:41)"),
    TBL_OTHER("cmt_light_size", "light store database "
              "(shared/dnac/cmt_light_store.c:48)"),
    TBL_OTHER("cmt_light_attack", "light store database "
              "(shared/dnac/cmt_light_store.c:54)"),
    TBL_OTHER("tm_wal", "legacy consensus table, not on an S22 chain "
              "(v2_schema.c:1371)"),
    TBL_OTHER("tm_state", "legacy consensus table, not on an S22 chain "
              "(v2_schema.c:1381)"),
    TBL_OTHER("nodus_values", "DHT store, other module"),
    TBL_OTHER("hinted_handoff", "DHT store, other module"),
    TBL_OTHER("dht_hint_totals", "DHT store, other module"),
    TBL_OTHER("dht_hinted_handoff", "DHT store, other module"),
    TBL_OTHER("channel_meta", "channel store, other module"),
    TBL_OTHER("channel_pending_push", "channel store, other module"),
    TBL_OTHER("channel_push_targets", "channel store, other module"),
    TBL_OTHER("media_chunks", "media store, other module"),
    TBL_OTHER("media_meta", "media store, other module"),
    { "utxo_set_v2mig", NSS_CLASS_D, NSS_PRESENT_TRANSIENT,
      "scratch table of the S5 utxo migration (v2_schema.c:320-342), "
      "renamed away", NULL, 0 },
    { "v2_s20_rebuild_tmp", NSS_CLASS_D, NSS_PRESENT_TRANSIENT,
      "scratch table of the S20 rebuild (v2_schema.c:2985), dropped",
      NULL, 0 },
};

#define CATALOG_N (sizeof(g_catalog) / sizeof(g_catalog[0]))

size_t nodus_ss_catalog_table_count(void) { return CATALOG_N; }

const nodus_ss_table_t *nodus_ss_catalog_table_at(size_t i) {
    return i < CATALOG_N ? &g_catalog[i] : NULL;
}

const nodus_ss_table_t *nodus_ss_catalog_find(const char *name) {
    if (!name) return NULL;
    for (size_t i = 0; i < CATALOG_N; i++)
        if (strcmp(g_catalog[i].name, name) == 0) return &g_catalog[i];
    return NULL;
}

const nodus_ss_col_t *nodus_ss_catalog_find_col(const nodus_ss_table_t *t,
                                                const char *name) {
    if (!t || !t->cols || !name) return NULL;
    for (size_t i = 0; i < t->ncols; i++)
        if (strcmp(t->cols[i].name, name) == 0) return &t->cols[i];
    return NULL;
}

bool nodus_ss_role_is_streamed(nodus_ss_role_t role) {
    return role == NSS_ROLE_LEAF || role == NSS_ROLE_BOUND;
}
