#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_cmt_born_gen8.sh — a chain BORN at rule-set generation 8 (mainnet
# genesis tool, plan docs/plans/approved/2026-12-11-mainnet-genesis.md WP-5,
# §7 row T-9, §13 C-2): every hard fork active from the first block, seven
# nodes agreeing, the new engine paths exercised on it (standalone — NOT in
# the sweep)
# ════════════════════════════════════════════════════════════════════
#
# WHAT IT PROVES — each item would be false if it failed
#   On a cluster brought up with STAGEF_BIRTH_GENERATION=8 (a version-7
#   genesis document; stagef_up_v2.sh), identically on 7/7:
#   1. REGISTRY AT 8 FROM BLOCK 1. The three-domain registry (domain_registry
#      rows 0, 1, 2: SYSTEM, CORE, EVM) exists; the SYSTEM and CORE ruleset
#      tuples in the stored root history's first rows equal what
#      `nodus-cli ruleset-info` names for the generation-8 runtime ("generation=8",
#      "this CLI carries it as compiled generation 8"); NO node log carries a
#      rule-set edge line ("rule-set generation A -> B", the shape of the
#      Nodus EVM / HF-6 / HF-7 / HF-9 / HF-10 / HF-11 edge lines,
#      nodus_witness_v2_apply.c:5385-6424) — nothing was climbed.
#   2. THE THREE TRIE GATES ARE ON: v2_trie_state, v2_trie_state_g7 and
#      v2_trie_state_g8 each read capture 1 (gates 1/1/1), and a row exists
#      at effective height 0 for every switch id 7, 8, 9, 14, 17, 18, 22, 23,
#      24, 26, 27 (plan D3: "every fork is in force from block 1").
#   3. VESTING (plan section 13 C-2). The bring-up's one genesis output with
#      `unlock_block` (10 DNAC owned by the v2probe identity) is a stored
#      coin with that lock on 7/7; while the tip is below the lock the CLI,
#      which asks the node for the SPENDABLE coins, finds nothing to spend and
#      submits nothing — the coin is still unspent; after the lock a spend
#      LANDS (the coin is gone, the new coin exists) on 7/7.
#   4. AN EVM CALL: node 1 claims its leaf, deposits into the EVM domain,
#      deploys the Counter fixture and calls increment(); the three receipts
#      are status 1 with the expected op on 7/7 and `evm call get()` reads 1
#      on every node.
#   5. A GOVERNANCE PROPOSAL AND VOTES: `governance propose` of
#      TARGET_ACTIVE_COUNT = 32 (the on-chain stake-weighted vote, HF-11) lands
#      as ONE proposal row and six `governance vote ... yes` as six vote rows,
#      identical on 7/7; no committee-approved row exists (that path is closed
#      on such a chain, test_cmt_chain_config.sh header). The TALLY is NOT run
#      here (a voting window later) — see HOW IT CAN LIE.
#   6. A DUPLICATE-VOTE EVIDENCE PATH — fault-inject builds only: one node
#      restarted with NODUS_FAULT_DOUBLE_SIGN_HEIGHT signs two prevotes at one
#      height; the evidence is committed (v2_evidence_committed) and exactly
#      one v2_slash_record row (kind 1, the offender's validator_id — the id
#      derived from the chain id, plan D5, read from validators.pubkey_hash,
#      infraction height = that height) is identical on 7/7 (test_cmt_hf10.sh's
#      mechanism and first assertions).
#   7. state_root, and the full block, agree 7/7 at the floor throughout
#      (stagef_cmt_diff_at_floor) and no node log holds CMT_FAULT.
#   The property that would be false if it failed: *a chain whose first block
#   already carries generation 8 runs the generation-8 engine — contracts,
#   governance, vesting locks, evidence — exactly as the testnet's does after
#   its edges, with no edge ever firing.*
#
# WHAT IT REQUIRES
#   Compile flags: an EVM-enabled build (NODUS_EVM_ENABLED, the default) whose
#     epoch length and governance window have a compiled D7 / D8 literal: the
#     production constants, or the short-epoch four flags
#     (-DDNAC_EPOCH_LENGTH=15 -DDNAC_BLOCKS_PER_YEAR=20
#      -DDNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS=15
#      -DDNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS=15) plus
#      -DDNAC_GOV_WINDOW_BLOCKS=45 (plan section 7: D8 exists only for the
#      windows 17280 and 45); a build without them refuses the bring-up's
#      document at the derivation. For item 6 ALSO -DQGP_FAULT_INJECT=ON
#      (README "Fault injection"; a Debug build), on every node.
#   Environment, exported BEFORE stagef_up_v2.sh (they are genesis-document
#     fields): STAGEF_BIRTH_GENERATION=8; with the short-epoch build
#     STAGEF_EPOCH_LENGTH=15 STAGEF_BLOCKS_PER_YEAR=20 STAGEF_CC_GRACE_SAFETY=15
#     STAGEF_CC_GRACE_ERGONOMIC=15; optionally STAGEF_BIRTH_VEST_UNLOCK_BLOCK
#     (default 40: the lock must lie above the tip when item 3 first looks).
#     STAGEF_PAYOUT_INTERVAL_EPOCHS is the bring-up's (default 24).
#   A fresh cluster: the scenario spends node 1's genesis leaf, the vesting
#   coin, and drives the chain with the CLI-SPEND pump (node 3's leaf).
#   Standalone: not listed in genesis_protocol_v2.sh's V2_TESTS (it needs a
#   born-at-8 bring-up, and its evidence step leaves a slashed validator);
#   run it as   STAGEF_BIRTH_GENERATION=8 bash stagef_up_v2.sh &&
#   bash tests/test_cmt_born_gen8.sh.
#   SKIP (rc 99, never a pass): not a Comet cluster; not born at generation 8
#   (the genesis document names no birth_generation = 8); a split mode; the
#   pump is not usable. After every other item passed it ALSO exits 99 when
#   item 6 did not run (no fault-inject build), printing MISSING COVERAGE.
#
# WHAT IT LEAVES BEHIND
#   $BASE_DIR/born8/ (the logs of every step). Node 1's leaf claimed, 1 000
#   NODUS deposited into node 1's EVM account, a Counter contract (count 1), the
#   vesting coin spent into one coin of the probe identity (less the fee),
#   one open governance proposal with six yes votes, node 3's leaf claimed by
#   the pump and a fee per pump step moved into the reward pool, and — only in
#   a fault-inject build — one slashed validator (the offender, node 4) whose
#   cut waits for the next boundary. The cluster is not reusable for another
#   scenario.
#
# HOW IT CAN LIE (false-pass modes)
#   - "Registry 8 at block 1" is the stored root-history tuples of the first
#     rows plus the ABSENCE of every edge log line plus the node's own answer
#     (ruleset-info governs tip + 1, not block 1): the three together say no
#     edge fired and the tuple has been generation 8's since the first row.
#     Log lines are node-local text; the chain facts are the stored rows.
#   - VESTING: the refusal observed is the CLIENT's and the NODE's listing:
#     the node lists only coins unlocked at its tip (nodus-cli.c:6952-6956),
#     the CLI selects from that list and submits nothing; nodus-cli can not
#     be made to submit a locked coin, so the CHAIN's own refusal of a
#     hand-built early spend is NOT exercised here (unit coverage). The
#     positive control after the lock (the same coin spends) shows the early
#     result was the lock, not a missing key or fee.
#   - The proposal and votes land; whether the proposal would PASS is the
#     tally at proposal height + the voting window (17 280 blocks on a
#     production-window build, 45 with -DDNAC_GOV_WINDOW_BLOCKS=45): not run
#     here (test_cmt_hf11.sh's CYCLE runs it, test_cmt_chain_config.sh runs it
#     on a born-at-8 chain with the short window). A pass is NOT a claim
#     about the tally.
#   - The EVM call proves ONE contract path on a born chain, not the EVM
#     suite (test_cmt_evm.sh climbs from generation 1 and cannot run here).
#   - The evidence step injects the second vote through a hook
#     (cs_fault_double_sign), not a second validator process; it proves the
#     evidence-to-slash path on this chain, not that an adversary can produce
#     the votes. Only the evidence rows and the first slash row are asserted;
#     the cut boundaries are test_cmt_hf10.sh's.
#   - Epoch length E, not 720, with the short-epoch build: LOGIC, not
#     production magnitudes. A 7/7 pass at E = 15 is stated as that.
#   - A production-window build proves the same items; only the tally differs.
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
. "$(dirname "$0")/../stagef_env.sh"
stagef_split_skip_if --reason "the born-at-generation-8 scenario is not checked through a split core" \
    $(seq 1 "$STAGEF_COMMITTEE_SIZE")

die() { echo "[FAIL] $*" >&2; exit 1; }

S_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CLI="$STAGEF_NODUSCLI_BIN"
N="$STAGEF_COMMITTEE_SIZE"
REF=1
E="$STAGEF_EPOCH_LENGTH"
GRACE_SAF="$STAGEF_CC_GRACE_SAFETY"
CONF="$BASE_DIR/v2_genesis.conf"
LOGD="$BASE_DIR/born8"
FIX_DIR="$S_DIR/fixtures/evm"
D_RAW=100000000000         # 1 000 NODUS deposited into node 1's EVM account
GAS_DEPLOY=1000000; GAS_SEND=200000; GAS_CALL=100000
OP_CALL=01; OP_CREATE=02; OP_DEPOSIT=03
SWITCH_IDS="7,8,9,14,17,18,22,23,24,26,27"     # plan D3 / D1 V7-8, birth generation 8
GOV_PARAM=4; GOV_VALUE=32                      # TARGET_ACTIVE_COUNT = its no-row default

# ── SKIP gates (rc 99 — a skip is not a pass) ───────────────────────
for t in sqlite3 xxd openssl awk; do
    command -v "$t" >/dev/null 2>&1 || { echo "[SKIP] '$t' is not installed — this scenario needs it"; exit 99; }
done
[ -n "${BASE_DIR:-}" ] && [ -d "$BASE_DIR" ] || die "no active Stage F run (bring one up with stagef_up_v2.sh)"
[ -x "$CLI" ] || { echo "[SKIP] STAGEF_NODUSCLI_BIN is not executable ('$CLI')"; exit 99; }
ref_db0=$(stagef_node_chain_db "$REF")
[ -n "$ref_db0" ] && [ -s "$ref_db0" ] || die "no chain DB for node$REF"
has_v2=$(sqlite3 "$ref_db0" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='v2_blocks';" 2>/dev/null || echo 0)
[ "${has_v2:-0}" != "0" ] && [ -f "$CONF" ] || { echo "[SKIP] not a Comet cluster with a genesis config — bring it up with stagef_up_v2.sh"; exit 99; }
BORN=$(stagef_birth_generation)
if [ "$BORN" != 8 ]; then
    echo "[SKIP] this chain was born at generation $BORN (its genesis document names no birth_generation = 8) — bring it up with STAGEF_BIRTH_GENERATION=8; a skip is not a pass"
    exit 99
fi
mkdir -p "$LOGD"

# ── helpers ─────────────────────────────────────────────────────────
db_of()  { stagef_node_chain_db "$1"; }
node_keys() { echo "$(stagef_node_dir "$1")/identity"; }
fp_of()  { cat "$1/nodus.fp"; }
node_log() { stagef_node_log "$1"; }
tip_of() { stagef_cmt_tip "$(db_of "$1")"; }

wait_all() {               # every node reaches height $1 (progress-bounded)
    local n
    for n in $(seq 1 "$N"); do
        stagef_cmt_wait_height "$(db_of "$n")" "$1" 3 >/dev/null || die "node$n never reached height $1 (mesh replication stalled)"
    done
}
SAME_VAL=""
same_sql() {               # LABEL SQL — the same single answer on every node; sets SAME_VAL
    local label="$1" sql="$2" n v first="" have=0
    for n in $(seq 1 "$N"); do
        v=$(sqlite3 "$(db_of "$n")" "$sql" 2>/dev/null) || die "$label: node$n could not read: $sql"
        if [ "$have" = 0 ]; then first="$v"; have=1
        elif [ "$v" != "$first" ]; then die "$label: node$n reads '$v', node1 reads '$first'"; fi
    done
    SAME_VAL="$first"
}
advance() {                # TARGET — pump (CLI-SPEND) or idle production, the pump's rc distinguished
    local out rc=0
    out=$(stagef_cmt_advance_to "$(db_of "$REF")" "$1" 4) || rc=$?
    case "$rc" in
      0) ;;
      2) die "a pump spend was approved but not included within 20 heights (tip $out) — dropped, not delayed" ;;
      3) die "the pump faulted at tip $out (see its stderr above)" ;;
      *) die "height stalled at $out short of $1" ;;
    esac
}
wait_row() {               # WHAT SQL — wait for a ledger effect on node 1 (stall / dropped distinguished); sets ROW_TIP
    local what="$1" sql="$2" wrc=0
    ROW_TIP=$(stagef_cmt_wait_row "$(db_of "$REF")" "$sql" 4) || wrc=$?
    [ "$wrc" != 1 ] || die "$what: the row never appeared and the chain STALLED at $ROW_TIP"
    [ "$wrc" != 2 ] || die "$what: not included within 20 heights (tip $ROW_TIP) — dropped, not delayed"
    [ "$wrc" = 0 ] || die "$what: the wait failed (rc $wrc, tip $ROW_TIP)"
}

# ── 0. preconditions ────────────────────────────────────────────────
for p in 7 8 9 14 17 18 22 23 24 26 27; do
    # the document's own rows are at height 0 with commit 0; any COMMITTED row is a vote this chain took
    [ "$(sqlite3 "$ref_db0" "SELECT COUNT(*) FROM chain_config_history WHERE param_id = $p AND commit_block > 0;" 2>/dev/null || echo ERR)" = 0 ] \
        || die "node1 already holds a committed param-$p row — this scenario needs a fresh bring-up"
done
[ "$(sqlite3 "$ref_db0" "SELECT COUNT(*) FROM v2_slash_record;" 2>/dev/null || echo ERR)" = 0 ] \
    || die "node1's v2_slash_record is not empty — this scenario needs a fresh bring-up"
VEST_U=$(cat "$BASE_DIR/vest_unlock_block" 2>/dev/null || true)
[[ "$VEST_U" =~ ^[0-9]+$ ]] || die "no $BASE_DIR/vest_unlock_block — the bring-up wrote no vesting output (a bring-up of this tree's stagef_up_v2.sh with STAGEF_BIRTH_GENERATION=8 does)"
PROBE="$BASE_DIR/v2probe/identity"
PROBE_FP=$(fp_of "$PROBE")
[ "${#PROBE_FP}" = 128 ] || die "the probe identity has no 128-hex fingerprint"
stagef_cmt_pump_ready "$(db_of "$REF")" || { echo "[SKIP] the CLI-SPEND pump is not usable on this bring-up (reason above) — the vesting lock and the governance blocks cannot be reached; a skip is not a pass"; exit 99; }
stagef_sentinel SETUP_OK
echo "[info] born at generation $BORN; epoch length $E; vesting lock at block $VEST_U"
stagef_cmt_diff_at_floor "pre-born8" || exit 2

# ── 1. registry 8 from block 1 ──────────────────────────────────────
wait_all 1
same_sql "block 1" "SELECT COUNT(*) FROM v2_blocks WHERE global_height = 1;"
[ "$SAME_VAL" = 1 ] || die "block 1 is not stored exactly once on every node ('$SAME_VAL')"
same_sql "registry domains" "SELECT group_concat(domain_id) FROM (SELECT domain_id FROM domain_registry ORDER BY domain_id);"
[ "$SAME_VAL" = "0,1,2" ] || die "the domain registry holds '$SAME_VAL', expected the three domains 0,1,2 (SYSTEM, CORE, EVM)"
ri="$LOGD/ruleset_info.log"
"$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 2)" ruleset-info > "$ri" 2>&1 || { cat "$ri" >&2; die "ruleset-info failed (see $ri)"; }
RI_GEN=$(sed -n 's/^tip=[0-9]* generation=\([0-9]*\) .*/\1/p' "$ri")
RI_SYS=$(sed -n 's/^  SYSTEM v\([0-9]*\) hash=\([0-9a-f]*\)$/\1:\2/p' "$ri")
RI_CORE=$(sed -n 's/^  CORE   v\([0-9]*\) hash=\([0-9a-f]*\)$/\1:\2/p' "$ri")
[ "$RI_GEN" = 8 ] || { cat "$ri" >&2; die "ruleset-info names generation '$RI_GEN', expected 8"; }
grep -q 'this CLI carries it as compiled generation 8' "$ri" || { cat "$ri" >&2; die "the CLI does not carry the node's tuple as compiled generation 8"; }
[ -n "$RI_SYS" ] && [ -n "$RI_CORE" ] || { cat "$ri" >&2; die "could not read the SYSTEM / CORE tuple from ruleset-info"; }
same_sql "activation tuples" \
    "SELECT group_concat(domain_id || ':' || ruleset_version || ':' || lower(hex(ruleset_hash)), ',')
       FROM (SELECT r.domain_id, r.ruleset_version, r.ruleset_hash FROM v2_root_history r
              WHERE r.domain_height = (SELECT MIN(domain_height) FROM v2_root_history WHERE domain_id = r.domain_id)
              ORDER BY r.domain_id);"
[[ "$SAME_VAL" == "0:$RI_SYS,1:$RI_CORE"* ]] \
    || die "the first stored root-history rows read '$SAME_VAL', expected the generation-8 SYSTEM '0:$RI_SYS' and CORE '1:$RI_CORE' tuples ruleset-info names"
for n in $(seq 1 "$N"); do
    if grep -Eq 'rule-set generation [0-9]+ -> [0-9]+' "$(node_log "$n")" "$(stagef_node_dir "$n")/nodus.log"; then
        grep -hE 'rule-set generation [0-9]+ -> [0-9]+' "$(node_log "$n")" "$(stagef_node_dir "$n")/nodus.log" | head -3 >&2
        die "node$n logged a rule-set EDGE line — on a born-at-8 chain no edge may fire"
    fi
done
echo "[ok] registry: domains 0,1,2 on 7/7; the first stored SYSTEM / CORE tuples are generation 8's (ruleset-info: generation 8, carried as compiled generation 8); no edge line in any node log"

same_sql "trie gates" \
    "SELECT COALESCE((SELECT capture FROM v2_trie_state WHERE id = 1), -1) || '/'
         || COALESCE((SELECT capture FROM v2_trie_state_g7 WHERE id = 1), -1) || '/'
         || COALESCE((SELECT capture FROM v2_trie_state_g8 WHERE id = 1), -1);"
[ "$SAME_VAL" = "1/1/1" ] || die "the three trie gates read '$SAME_VAL', expected 1/1/1"
same_sql "switch rows" \
    "SELECT group_concat(param_id) FROM (SELECT param_id FROM chain_config_history
       WHERE effective_block = 0 AND param_id IN ($SWITCH_IDS) ORDER BY param_id);"
[ "$SAME_VAL" = "$SWITCH_IDS" ] || die "the effective-height-0 switch rows read '$SAME_VAL', expected $SWITCH_IDS"
echo "[ok] gates 1/1/1 and the eleven switch rows (ids $SWITCH_IDS) at effective height 0 on 7/7"

# ── 3a. vesting: the lock, before the tip reaches it ────────────────
VEST_AMOUNT=1000000000; FEE="$STAGEF_PUMP_FEE_RAW"
vest_nul=$(sqlite3 "$(db_of "$REF")" "SELECT lower(hex(nullifier)) FROM utxo_set
             WHERE owner = '$PROBE_FP' AND amount = $VEST_AMOUNT AND unlock_block = $VEST_U AND block_height = 0 LIMIT 1;" 2>/dev/null || true)
[ "${#vest_nul}" = 128 ] || die "no genesis coin of $VEST_AMOUNT raw owned by the probe identity with unlock_block $VEST_U — the vesting output did not land"
same_sql "vesting coin" "SELECT COUNT(*) || ':' || MIN(unlock_block) || ':' || MIN(amount) FROM utxo_set WHERE lower(hex(nullifier)) = '$vest_nul';"
[ "$SAME_VAL" = "1:$VEST_U:$VEST_AMOUNT" ] || die "the vesting coin reads '$SAME_VAL' across the nodes, expected 1:$VEST_U:$VEST_AMOUNT"
t_early=$(tip_of "$REF")
[ "$t_early" -lt "$VEST_U" ] || die "the tip $t_early is already at the lock $VEST_U — raise STAGEF_BIRTH_VEST_UNLOCK_BLOCK (the bring-up's own blocks come first) — layout, not a defect"
early="$LOGD/vest_early.log"
early_rc=0
"$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 2)" v2-envelope spend --keys "$PROBE" --to "$PROBE_FP" \
    --amount "$(( VEST_AMOUNT - FEE ))" --fee "$FEE" --no-consolidation \
    --submit "127.0.0.1:$(stagef_tcp_port 2)" > "$early" 2>&1 || early_rc=$?
cat "$early"
! grep -q '^accepted: mempool CheckTx approved' "$early" || die "an early spend of the locked vesting coin was ADMITTED at tip $t_early < lock $VEST_U"
[ "$(sqlite3 "$(db_of "$REF")" "SELECT COUNT(*) FROM utxo_set WHERE lower(hex(nullifier)) = '$vest_nul';")" = 1 ] \
    || die "the vesting coin is gone at tip $t_early < lock $VEST_U"
echo "[ok] vesting: before the lock (tip $t_early < $VEST_U) the CLI found nothing it could spend (exit $early_rc), submitted nothing, and the locked coin is still unspent on node 1 (the refusing layer: the node's spendable listing / CLI selection — HOW IT CAN LIE)"

# ── 4. an EVM call ──────────────────────────────────────────────────
evm_tx() {                 # KEYS_NODE LOG ARGS... — as KEYS_NODE, submitted to the NEXT node (a node refuses its own key), no wait
    local kn="$1" log="$2" port; shift 2
    port=$(stagef_tcp_port $(( kn % N + 1 )))
    EV_RC=0
    "$CLI" -s 127.0.0.1 -p "$port" evm "$@" --keys "$(node_keys "$kn")" --submit "127.0.0.1:$port" --no-wait > "$log" 2>&1 || EV_RC=$?
    cat "$log"
    EV_INTENT=$(awk -F= '/^  intent_id=/{print $2; exit}' "$log")
    [ "$EV_RC" = 0 ] || die "$log: the CLI exited $EV_RC"
    [ "${#EV_INTENT}" = 128 ] || die "$log: no intent_id printed"
    grep -q '^accepted: mempool CheckTx approved' "$log" || die "$log: no CheckTx approval line"
}
evm_receipt() {            # INTENT STATUS OP WHAT — receipt on 7/7: status / op as given; sets RCPT_CREATED
    local i="$1" st="$2" op="$3" what="$4"
    wait_row "$what" "SELECT COUNT(*) FROM evm_receipts WHERE lower(hex(intent_id)) = '$i';"
    wait_all "$ROW_TIP"
    same_sql "$what receipt" "SELECT hex(substr(receipt,17,1)) || '|' || hex(substr(receipt,18,1)) || '|' || lower(hex(substr(receipt,27,32)))
                                FROM evm_receipts WHERE lower(hex(intent_id)) = '$i';"
    [ "${SAME_VAL%%|*}" = "$st" ] || die "$what: receipt status ${SAME_VAL%%|*}, expected $st (${SAME_VAL})"
    r="${SAME_VAL#*|}"
    [ "${r%%|*}" = "$op" ] || die "$what: receipt op ${r%%|*}, expected $op"
    RCPT_CREATED="${r#*|}"
}
claim_leaf() {             # NODE — claim node NODE's own genesis leaf and wait for the coin
    local n="$1" port dry nul
    port=$(stagef_tcp_port $(( n % N + 1 )))
    dry="$LOGD/claim_dry_node$n.log"
    "$CLI" -s 127.0.0.1 -p "$port" v2-claim --config "$CONF" --db "$(db_of "$REF")" --keys "$(node_keys "$n")" --dry-run > "$dry" 2>&1 \
        || { cat "$dry" >&2; die "node$n's funding claim could not be BUILT (see $dry)"; }
    nul=$(awk '/^ *nullifier=/{sub(/^ *nullifier=/,""); print}' "$dry")
    [ "${#nul}" = 128 ] || die "could not read a 64-byte nullifier from node$n's claim dry run"
    "$CLI" -s 127.0.0.1 -p "$port" v2-claim --config "$CONF" --db "$(db_of "$REF")" --keys "$(node_keys "$n")" \
        --submit "127.0.0.1:$port" > "$LOGD/claim_node$n.log" 2>&1 \
        || { cat "$LOGD/claim_node$n.log" >&2; die "node$n's claim was REJECTED"; }
    wait_row "node$n's claim" "SELECT COUNT(*) FROM utxo_set WHERE lower(hex(tx_hash)) = '$nul';"
}
evm_get() {                # NODE ADDR -> get()'s value
    local out
    out=$("$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$1")" evm call "$2" "get()(uint256)" --gas "$GAS_CALL" 2>&1) \
        || { printf '%s\n' "$out" >&2; die "evm call get() on node$1 failed"; }
    grep -q '^ok at height' <<< "$out" || { printf '%s\n' "$out" >&2; die "evm call get() on node$1 did not succeed"; }
    awk '$1 == "[0]" && !f { print $2; f = 1 }' <<< "$out"
}
COUNTER_HEX=$(tr -d '\n' < "$FIX_DIR/Counter.hex")
[ -n "$COUNTER_HEX" ] || die "no Counter creation bytecode at $FIX_DIR/Counter.hex"
claim_leaf 1
evm_tx 1 "$LOGD/evm_deposit.log" deposit "$D_RAW"
evm_receipt "$EV_INTENT" 01 "$OP_DEPOSIT" "evm deposit"
evm_tx 1 "$LOGD/evm_deploy.log" deploy "$COUNTER_HEX" --gas "$GAS_DEPLOY"
evm_receipt "$EV_INTENT" 01 "$OP_CREATE" "evm deploy Counter"
COUNTER="$RCPT_CREATED"
[ "${#COUNTER}" = 64 ] && [ "$COUNTER" != "$(printf '%064d' 0)" ] || die "the Counter receipt names no created address ('$COUNTER')"
evm_tx 1 "$LOGD/evm_increment.log" send "$COUNTER" "increment()" --gas "$GAS_SEND"
evm_receipt "$EV_INTENT" 01 "$OP_CALL" "increment()"
for n in $(seq 1 "$N"); do
    v=$(evm_get "$n" "$COUNTER")
    [ "$v" = 1 ] || die "evm call get() on node$n returned '$v', expected 1"
done
stagef_cmt_diff_at_floor "post-born8-evm" || exit 2
echo "[ok] EVM: deposit, deploy (Counter at 0x${COUNTER:0:16}…) and increment() applied with status-1 receipts identical on 7/7; get() = 1 on every node"

# ── 5. a governance proposal and the votes ──────────────────────────
tool_cfg() {               # NODE -> the two-key tool config (identity_path, data_path) — the wrapper adds --config for `chain-config propose` only
    local nd f; nd="$(stagef_node_dir "$1")"; f="$nd/cli-tool-born8.json"
    printf '{"identity_path": "%s", "data_path": "%s"}\n' "$nd/identity" "$nd/data" > "$f"
    echo "$f"
}
gov_cli() {                # NODE LOG ARGS... — nodus-cli governance ..., own node, own key (test_cmt_hf11.sh)
    local n="$1" log="$2" grc=0; shift 2
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$n")" -i "$(node_keys "$n")" governance "$@" \
        --config "$(tool_cfg "$n")" > "$log" 2>&1 || grc=$?
    cat "$log"
    [ "$grc" = 0 ] || die "nodus-cli governance $1 on node$n exited $grc (see $log)"
}
usage_out=$(timeout 60 "$CLI" -s 127.0.0.1 -p 14999 governance propose 2>&1 || true)
WINDOW=$(sed -n 's/.*The vote lasts \([0-9][0-9]*\) blocks.*/\1/p' <<< "$usage_out" | head -1)
[[ "$WINDOW" =~ ^[0-9]+$ ]] || { printf '%s\n' "$usage_out" >&2; die "the CLI's 'governance propose' usage names no voting window — not an HF-11 build"; }
# A governance item is judged against the committee snapshot of its epoch
# and epoch 0 stores none (nodus-cli.c gov session: "cannot land before
# block E + 1"; the same rule on every chain, not a born-chain property):
# reach epoch 1 first.
[ "$(tip_of "$REF")" -gt "$E" ] || { advance $(( E + 1 )); wait_all $(( E + 1 )); }
t_gov=$(tip_of "$REF")
# SAFETY-class: the effective height clears the tally block (proposal height + WINDOW) by the SAFETY grace
EFF=$(( t_gov + 1 + WINDOW + 1 + GRACE_SAF + 100 ))
while [ $(( EFF % E )) = 0 ] || [ $(( (EFF - 1) % E )) = 0 ]; do EFF=$(( EFF + 1 )); done
KEY=$(printf '%08x%016x' "$GOV_PARAM" "$EFF" | tr 'a-f' 'A-F')
gov_cli "$REF" "$LOGD/gov_propose.log" propose --param-id "$GOV_PARAM" --value "$GOV_VALUE" --effective "$EFF"
wait_row "the proposal" "SELECT COUNT(*) FROM v2_gov_proposals WHERE hex(pkey) = '$KEY';"
wait_all "$ROW_TIP"
same_sql "proposal rows" "SELECT group_concat(hex(pkey) || ':' || status || ':' || new_value, ',') FROM (SELECT * FROM v2_gov_proposals ORDER BY pkey);"
[ "${SAME_VAL%%:*}" = "$KEY" ] && [[ "$SAME_VAL" != *,* ]] || die "expected exactly the one proposal $KEY, got: $SAME_VAL"
st="${SAME_VAL#*:}"; st="${st%%:*}"
[ "$st" = 2 ] || die "the proposal's status is $st, expected 2 (open)"
for n in $(seq 1 $(( N - 1 ))); do
    gov_cli "$n" "$LOGD/gov_vote_node$n.log" vote --param-id "$GOV_PARAM" --effective "$EFF" --option yes
done
wait_row "the six votes" "SELECT CASE WHEN COUNT(*) = $(( N - 1 )) THEN 1 ELSE 0 END FROM v2_gov_votes;"
wait_all "$ROW_TIP"
same_sql "vote rows" "SELECT group_concat(hex(pkey) || ':' || opt || ':' || vote_height, ',') FROM (SELECT * FROM v2_gov_votes ORDER BY pkey);"
[ "$(tr ',' '\n' <<< "$SAME_VAL" | grep -c .)" = $(( N - 1 )) ] || die "expected $(( N - 1 )) vote rows, got: $SAME_VAL"
same_sql "committee rows" "SELECT COUNT(*) FROM chain_config_history WHERE param_id = $GOV_PARAM AND effective_block = $EFF;"
[ "$SAME_VAL" = 0 ] || die "a chain_config_history row (param $GOV_PARAM, effective $EFF) exists before any tally"
stagef_cmt_diff_at_floor "post-born8-gov" || exit 2
echo "[ok] governance: ONE open proposal (param $GOV_PARAM = $GOV_VALUE, effective $EFF, voting window $WINDOW blocks) and $(( N - 1 )) yes votes identical on 7/7; no committed row before the tally (the tally is not run here)"

# ── 3b. vesting: the same coin spends after the lock ────────────────
advance $(( VEST_U + 2 ))
wait_all $(( VEST_U + 2 ))
late="$LOGD/vest_late.log"
"$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 2)" v2-envelope spend --keys "$PROBE" --to "$PROBE_FP" \
    --amount "$(( VEST_AMOUNT - FEE ))" --fee "$FEE" --no-consolidation \
    --submit "127.0.0.1:$(stagef_tcp_port 2)" > "$late" 2>&1 \
    || { cat "$late" >&2; die "the vesting coin's spend was refused AFTER the lock (tip $(tip_of "$REF") > $VEST_U) — the early result was not the lock alone"; }
cat "$late"
late_intent=$(awk -F= '/^  intent_id=/{print $2; exit}' "$late")
[ "${#late_intent}" = 128 ] || die "the late spend printed no intent_id"
wait_row "the vesting spend" "SELECT COUNT(*) FROM utxo_set WHERE lower(hex(tx_hash)) = '$late_intent';"
wait_all "$ROW_TIP"
same_sql "vesting spent" "SELECT (SELECT COUNT(*) FROM utxo_set WHERE lower(hex(nullifier)) = '$vest_nul') || ':' ||
                                 (SELECT COUNT(*) FROM utxo_set WHERE lower(hex(tx_hash)) = '$late_intent' AND owner = '$PROBE_FP' AND amount = $(( VEST_AMOUNT - FEE )));"
[ "$SAME_VAL" = "0:1" ] || die "after the late spend the vesting coin / new coin read '$SAME_VAL', expected 0:1 (spent, one new coin of $(( VEST_AMOUNT - FEE )))"
stagef_cmt_diff_at_floor "post-born8-vest" || exit 2
echo "[ok] vesting: after the lock (tip > $VEST_U) the same coin spent — gone on 7/7, one new coin of $(( VEST_AMOUNT - FEE )) raw (fee $FEE) for the probe identity"

# ── 6. the duplicate-vote evidence path (fault-inject builds only) ───
FI_ON=0; FI_OFF=0
for n in $(seq 1 "$N"); do
    fl=$(grep -F 'consensus build constants:' "$(node_log "$n")" | tail -1 || true)
    case "$fl" in *"fault_inject ON"*) FI_ON=$(( FI_ON + 1 )) ;; *) FI_OFF=$(( FI_OFF + 1 )) ;; esac
done
[ "$FI_ON" = 0 ] || [ "$FI_ON" = "$N" ] || die "$FI_ON of $N nodes run a fault-inject build and $FI_OFF do not — the fleet must be one build"
EVIDENCE_RAN=0
if [ "$FI_ON" = "$N" ]; then
    OFFENDER=4
    case "$OFFENDER" in "$STAGEF_PUMP_SUBMIT_NODE"|"$STAGEF_PUMP_FUNDER_NODE") die "the offender (node $OFFENDER) is a pump node — change STAGEF_PUMP_SUBMIT_NODE / FUNDER_NODE" ;; esac
    OFF_PK=$(xxd -p "$(node_keys "$OFFENDER")/nodus.pk" | tr -d '\n')
    OFF_VID=$(sqlite3 "$(db_of 1)" "SELECT lower(hex(pubkey_hash)) FROM validators WHERE hex(pubkey) = upper('$OFF_PK');" 2>/dev/null || true)
    [[ "$OFF_VID" =~ ^[0-9a-f]{128}$ ]] || die "node$OFFENDER's identity matches no validators row ('$OFF_VID')"
    # H_DS: 30 blocks ahead of the tip, with H_DS % E in [2, E-8] (the injection must not sit on a boundary)
    t=$(tip_of "$REF"); H_DS=$(( t + 30 ))
    r=$(( H_DS % E ))
    if [ "$r" -lt 2 ] || [ "$r" -gt $(( E - 8 )) ]; then H_DS=$(( H_DS - r + E + 2 )); fi
    echo "[ok] double sign: node$OFFENDER (validator ${OFF_VID:0:16}…) restarts with NODUS_FAULT_DOUBLE_SIGN_HEIGHT=$H_DS (tip $t)"
    src=0; stagef_stop_node "$OFFENDER" TERM || src=$?
    [ "$src" = 0 ] || die "stopping node$OFFENDER failed (stagef_stop_node rc=$src)"
    NODUS_FAULT_DOUBLE_SIGN_HEIGHT="$H_DS" stagef_spawn_node "$OFFENDER" \
        || die "node$OFFENDER did not come back with the fault environment (the [FAIL] line above names the process)"
    off_pid="${STAGEF_NODE_PIDS%% *}"
    grep -qzxF "NODUS_FAULT_DOUBLE_SIGN_HEIGHT=$H_DS" "/proc/$off_pid/environ" \
        || die "node$OFFENDER's process $off_pid does not carry NODUS_FAULT_DOUBLE_SIGN_HEIGHT=$H_DS in its environment"
    for lg in "$(stagef_node_dir "$OFFENDER")/nodus.log" "$(node_log "$OFFENDER")"; do
        if grep -q 'REFUSING START' "$lg"; then tail -20 "$lg" >&2; die "node$OFFENDER logged REFUSING START ($lg)"; fi
    done
    t=$(tip_of "$REF")
    [ "$t" -lt $(( H_DS - 3 )) ] || die "the fleet tip $t is already within 3 of H_DS=$H_DS after the restart — the lead was too short (layout, not a defect)"
    stagef_cmt_wait_height "$(db_of "$OFFENDER")" "$t" 3 >/dev/null || die "node$OFFENDER did not catch up to tip $t after its restart"
    advance $(( H_DS + 3 ))
    # the evidence must reach a block (bounded by block distance): a double sign that did not is a FAIL
    ev_budget=$(( H_DS - t + 30 ))
    wrc=0
    ROW_TIP=$(stagef_cmt_wait_row "$(db_of "$REF")" "SELECT COUNT(*) FROM v2_evidence_committed;" 4 "$ev_budget") || wrc=$?
    if grep -qF "FAULT INJECT: double-signing prevote at height $H_DS " "$(node_log "$OFFENDER")"; then hook="the hook logged its line at height $H_DS"
    else hook="the hook logged NO line at height $H_DS (wrong build, or the offender did not sign a prevote there)"; fi
    [ "$wrc" = 0 ] || die "no v2_evidence_committed row (wait rc $wrc, tip $ROW_TIP, H_DS=$H_DS): $hook"
    grep -qF "FAULT INJECT: double-signing prevote at height $H_DS " "$(node_log "$OFFENDER")" \
        || die "evidence is committed but node$OFFENDER's log has no 'FAULT INJECT: double-signing prevote at height $H_DS' line — the evidence did not come from this injection"
    wait_all "$ROW_TIP"
    same_sql "evidence rows" "SELECT group_concat(lower(hex(hash)) || ':' || height, ',') FROM (SELECT * FROM v2_evidence_committed ORDER BY hash);"
    [[ "$SAME_VAL" =~ ^[0-9a-f]{128}:$H_DS(,[0-9a-f]{128}:$H_DS)*$ ]] || die "the committed evidence rows are '$SAME_VAL', expected 128-hex hashes each at height H_DS=$H_DS"
    same_sql "slash rows" "SELECT group_concat(lower(hex(validator_id)) || ':' || kind || ':' || infraction_height, ',') FROM (SELECT * FROM v2_slash_record ORDER BY validator_id);"
    [ "$SAME_VAL" = "$OFF_VID:1:$H_DS" ] || die "the slash rows read '$SAME_VAL', expected exactly ONE row: the offender ${OFF_VID:0:16}…, kind 1 (duplicate vote), infraction height $H_DS"
    stagef_cmt_diff_at_floor "post-born8-evidence" || exit 2
    EVIDENCE_RAN=1
    echo "[ok] double sign: the evidence is committed and ONE v2_slash_record row (kind 1, the offender's validator_id ${OFF_VID:0:16}…, height $H_DS) is identical on 7/7; the slashed validator's id is the one derived from the chain id"
else
    echo "[info] no fault-inject build (the startup line says off or is absent on $FI_OFF/$N nodes): the duplicate-vote evidence path is MISSING COVERAGE (a -DQGP_FAULT_INJECT=ON Debug build runs it)"
fi

# ── 7. the end ──────────────────────────────────────────────────────
for n in $(seq 1 "$N"); do
    if grep -q 'CMT_FAULT' "$(node_log "$n")"; then die "node$n's log holds CMT_FAULT"; fi
done
stagef_sentinel ASSERT_RUN
stagef_cmt_diff_at_floor "post-born8" || exit 2
if [ "$EVIDENCE_RAN" != 1 ]; then
    echo ""
    echo "[MISSING COVERAGE] the duplicate-vote evidence path was NOT RUN: it needs every node built with -DQGP_FAULT_INJECT=ON (README \"Fault injection\"). Everything else passed:"
    echo "       registry 8 from block 1 on 7/7, gates 1/1/1, the eleven switch rows, the vesting lock and its spend, an EVM call, a governance proposal with six votes. Exiting 99 (skip): the plan's T-9 bullet has NOT fully passed."
    exit 99
fi
stagef_sentinel PASS
echo ""
echo "[PASS] born at generation 8: registry 8 from block 1 with no edge line, gates 1/1/1 and the eleven switch rows on 7/7; the vesting coin"
echo "       refused an early spend and spent after its lock; an EVM deploy and call; a governance proposal with six votes (no tally here);"
echo "       a duplicate-vote evidence path to one slash row — E=$E, voting window $WINDOW blocks — the logic of generation 8 from block 1, not production magnitudes."
