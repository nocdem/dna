#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_cmt_chain_config.sh — a validator proposes a chain_config change
# over the network, on the Comet lane (D-16 rev 7, W4-CC)
# ════════════════════════════════════════════════════════════════════
#
# WHAT IT PROVES
#   That `nodus-cli chain-config propose`, run from a validator's OWN
#   identity against ITS OWN node, collects committee approvals over
#   the network and lands a `chain_config_history` row that is
#   BYTE-IDENTICAL on all 7 nodes. Since decision
#   docs/plans/decisions/2026-09-26-cc-approval-via-own-node.md the CLI
#   never dials 4004: it hands the envelope to its own node on 4001
#   (`dnac_cc_collect`), and that node asks every other seat on channel
#   0x71 (the former verbs 40-41) over its EXISTING 4004 connections,
#   then answers the CLI with one result per seat. The property that
#   would be false if it failed: *a governance proposal collected over
#   the network reaches the same committed row everywhere* — the same
#   determinism guarantee every other Comet-lane scenario checks for a
#   transfer or a stake, now for a governance change.
#
#   This is the only networked exercise of the whole path — CLI →
#   own node (4001) → seats (0x71 on 4004) → responders → back — against
#   REAL validator processes. test_cc_appr.c drives the responder's
#   verdict directly (no network), test_cc_collect.c the node-side
#   collection with injected answers, test_witness_p2p.c (2d) one 0x71
#   round trip between two in-process hosts, test_tier3.c the codec.
#
#   HF-11 ADDITION (plan docs/plans/approved/2026-12-09-hf11.md §2.5 steps
#   5, 10): the CLI reads `ruleset-info` before and after the proposal; when
#   both reads agree it asserts that from rule-set generation 8 the output
#   says the vote path is `governance propose` (the proposal is still built
#   and sent — the CLI is not the authority; the chain's transition gate
#   judges it, test_gov_vote.c) and that below generation 8 the output does
#   not mention it. With the two reads apart nothing is asserted (printed).
#   It does not prove the transition gate itself (that is the unit test and
#   test_cmt_hf11.sh).
#
#   THE PARAMETER (0.20.3): TARGET_ACTIVE_COUNT (param id 4) = 32.
#   Until 0.20.3 this scenario voted BLOCK_INTERVAL_SEC (id 2), which the
#   Comet lane never reads — and since 0.20.3 CHAIN_CONFIG refuses every
#   parameter the running consensus does not read (dnac.h
#   dnac_cfg_param_read_by_consensus = {4, 5}; decision file
#   docs/plans/decisions/2026-09-23-height-activated-upgrades-before-
#   testnet.md item 1, which also names this move). Why 32: it is the
#   value the chain already uses when NO row exists
#   (DNAC_TARGET_ACTIVE_DEFAULT = NODUS_V2_ACTIVE_SET_MAX = 32, read by
#   nodus_witness_committee.c committee_target_for_epoch and
#   nodus_witness_vset.c vset_target_for_epoch), and the version-3 lane's
#   governed range is [7, 32]. So when the chain later passes the
#   effective height, every seat count a later scenario in the same sweep
#   sees is byte-identical to a sweep without this row — including the
#   8th validator test_v2_stake.sh bonds, which any target below 8 would
#   rotate out. The cost is honesty about what the value proves: see HOW
#   IT CAN LIE.
#
# BORN AT GENERATION 8 (WP-5, STAGEF_BIRTH_GENERATION=8 at bring-up)
#   The committee-approved path this scenario drives does not exist on a
#   chain born at generation 8: the param-27 row sits at height 0, the
#   transition gate answers "activation height unknown" and fails closed
#   (nodus_witness_chain_config.c:1765-1768, called from :2121), so every
#   seat refuses the proposal (":2124 the committee-approved path is closed
#   for this change"). The scenario then runs the vote path the chain has —
#   `nodus-cli governance propose` then six `governance vote yes` — with
#   the same parameter (TARGET_ACTIVE_COUNT) and value (32): the proposal
#   row and the vote rows are asserted identical 7/7, and no committee row
#   exists before the tally. The row a PASSED proposal commits (status 3,
#   commit_block = the tally block) is asserted only when the build's voting
#   window — read from the CLI's usage text — is <= 100 blocks (a
#   -DDNAC_GOV_WINDOW_BLOCKS=45 short-epoch build); on the production
#   window (17 280 blocks) the scenario prints MISSING COVERAGE and exits 99
#   (never a pass). Unset STAGEF_BIRTH_GENERATION reads 1: everything below
#   is today's scenario, untouched.
#
# WHAT IT REQUIRES
#   ⚠ **A SHORT-GRACE BINARY. Both halves, or it skips.**
#     compile: -DDNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS=15
#              -DDNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS=15
#              (README.md's own short-grace build line)
#     env:     STAGEF_CC_GRACE_SAFETY=15 STAGEF_CC_GRACE_ERGONOMIC=15,
#              exported BEFORE stagef_up_v2.sh — the bring-up writes
#              these into the genesis config, and a build compiled with
#              a DIFFERENT grace than the config declares fails the
#              config/binary agreement check at bring-up, not here.
#   At the shipped grace (17280 blocks — about 19 h at the 4 s commit
#   timeout under constant load, far longer on an idle chain that makes
#   an empty block every 60 s) TARGET_ACTIVE_COUNT's own effective height
#   (a SAFETY-class parameter) would need to be that far past the
#   proposal — this scenario SKIPS (rc=99) rather than wait for that.
#   A cluster from stagef_up_v2.sh. No pump / funded user needed — this
#   scenario never spends a UTXO, it only proposes a governance change.
#
# WHAT IT LEAVES BEHIND
#   One committed `chain_config_history` row (TARGET_ACTIVE_COUNT ->
#   32, param_id 4, effective at the height this run picked, ~21 blocks
#   ahead at grace 15) on every node. Nothing waits for it here, but the
#   chain WILL pass that height if later scenarios run on the same
#   cluster: from the first epoch boundary at or after it, the committee
#   and snapshot builders read the row's 32 where they read the no-row
#   default 32 before — the same number, so no seat count changes. A scenario that asserts
#   "no TARGET_ACTIVE_COUNT row exists" (test_v2_grow_7_32.sh) must not
#   share this cluster; the README already runs it standalone on its
#   own fresh bring-up. Nothing is killed or restarted.
#
# HOW IT CAN LIE
#   - **The CLI's exit code is the RPC round's own verdict, not
#     inclusion.** `chain-config propose` prints "proposal accepted:
#     mempool CheckTx approved" on success — that is CheckTx admission,
#     the SAME "admitted, not committed" distinction every other
#     Comet-lane scenario's header already makes for `dnac_spend`. The
#     row is asserted from the CHAIN, via `stagef_cmt_wait_row`, never
#     from the CLI's own stdout.
#   - **A CheckTx-approved proposal is not guaranteed in the very next
#     block** (`stagef_cmt_wait_row`'s own doc comment, DELTA 2) — the
#     wait is for the row itself, bounded by both a stall detector and
#     a height budget, never a bare "tip+1" read.
#   - **Round 2 is rarely exercised here.** This scenario asks all 7
#     seats in round 1, so it only reaches round 2 if a seat refuses,
#     is not connected to the proposer's node, or misses the node's
#     5000 ms collection deadline. The CLI then waits out the seats'
#     per-proposer cooldown (`NODUS_CC_RATE_LIMIT_WINDOW_MS` = 5000 ms)
#     before re-asking (decision (6)), so a round-2 "rate-limited"
#     refusal would be a defect, not the old design tension. A green
#     run with "Round 1: 7/7 approved" says nothing about round 2.
#   - **A seat not connected to the proposer's node is reported
#     "SKIP (this node has no connection to the seat)"** — on a healthy
#     7-node cluster every seat is connected; a SKIP line means the 4004
#     mesh was incomplete when the proposal ran, not a governance defect.
#   - **rc=99 means the short-grace build is absent** — the coverage
#     did not happen, never a pass.
#   - **This scenario does NOT prove the effective-height CUTOVER** —
#     nothing here waits for the chain to reach the proposal's
#     effective height and read back the new target; it proves only
#     that the proposal round-trips and commits identically everywhere.
#     And because the value (32) equals the no-row default, even a run
#     that DID wait could not tell "the row was applied" from "the row
#     was ignored" by counting seats — deliberately, so this row stays
#     harmless to the rest of a sweep. Observing the cutover needs a
#     value that differs from the default (the decision's item 2, a
#     separate scenario).
#   - **It does NOT prove the refusal of an unread parameter** (id 2)
#     over the network — that is pinned in the unit tests
#     (test_chain_config_verify.c, test_v2_econ_params.c, test_cc_appr.c
#     block_interval_unread_refused, test_v2_native.c), not here.
#
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
. "$(dirname "$0")/../stagef_env.sh"

REF=1
CLI="${STAGEF_NODUSCLI_BIN:-$STAGEF_REPO_ROOT/nodus/build/nodus-cli}"

die() { echo "[FAIL] $*" >&2; exit 1; }

ref_db=$(stagef_node_chain_db "$REF")
[ -n "$ref_db" ] && [ -s "$ref_db" ] || die "no chain DB for node$REF"
has_v2=$(sqlite3 "$ref_db" \
    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='v2_blocks';" 2>/dev/null || echo 0)
if [ "${has_v2:-0}" = "0" ]; then
    echo "[SKIP] not a Ledger V2 cluster — use stagef_up_v2.sh"
    exit 99
fi
stagef_sentinel SETUP_OK   # W4-H: the runner turns PASS-without-ASSERT_RUN into FAIL

# ⚠ SHORT-GRACE GATE — see the header. Both halves must agree: the
# BINARY was compiled with a short grace (checked indirectly — a
# proposal at a near effective height only lands if the running node's
# OWN compiled grace floor admits it, which the responder itself
# enforces) and the ENVIRONMENT told bring-up to write a matching
# config. STAGEF_CC_GRACE_SAFETY defaults to 17280 (stagef_env.sh) —
# this scenario needs the operator to have exported the short value
# BEFORE stagef_up_v2.sh ran; there is no way to ask a running cluster
# what grace its binary was compiled with, so this checks the
# ENVIRONMENT variable as the best available signal and lets the
# proposal's own outcome be the final proof.
if [ "${STAGEF_CC_GRACE_SAFETY:-17280}" -gt 100 ]; then
    echo "[SKIP] STAGEF_CC_GRACE_SAFETY=${STAGEF_CC_GRACE_SAFETY:-17280} —"
    echo "       needs a short-grace build: -DDNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS=15"
    echo "       -DDNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS=15, with"
    echo "       STAGEF_CC_GRACE_SAFETY=15 STAGEF_CC_GRACE_ERGONOMIC=15 exported"
    echo "       BEFORE stagef_up_v2.sh (README.md's short-grace build line)"
    exit 99
fi

tip0=$(stagef_cmt_tip "$ref_db")
[ "$tip0" -ge 0 ] || die "no Comet block on node$REF yet"

# ── BORN AT GENERATION 8 (WP-5; see the header) ─────────────────────
# The committee-approved path below does not exist on such a chain: the
# param-27 row is at height 0, nodus_chain_config_gov_activation answers 0
# and nodus_cc_transition_rules fails closed on a generation >= 8 chain
# with no known activation height (nodus_witness_chain_config.c:1765-1768),
# so every seat refuses "the committee-approved path is closed for this
# change (HF-11 transition)" (:2121-2127). The vote path IS the stake-
# weighted `governance propose | vote` (HF-11), which this branch runs with
# the same parameter and value: the proposal and the votes land identically
# on 7/7; the TALLY — the row a passed proposal commits — happens a voting
# window later (the CLI's own usage text names it; 17 280 blocks on a
# production-window build) and is asserted only when that window is short
# enough to pump through (<= 100 blocks); otherwise the scenario says so
# and exits 99. Below generation 8 nothing here runs.
BORN=$(stagef_birth_generation)
if [ "$BORN" -ge 8 ]; then
    GOV_LOG="$BASE_DIR/cc_born"
    mkdir -p "$GOV_LOG"
    E_LEN="${STAGEF_EPOCH_LENGTH:-720}"
    usage_out=$(timeout 60 "$CLI" -s 127.0.0.1 -p 14999 governance propose 2>&1 || true)
    WINDOW=$(sed -n 's/.*The vote lasts \([0-9][0-9]*\) blocks.*/\1/p' <<< "$usage_out" | head -1)
    [[ "$WINDOW" =~ ^[0-9]+$ ]] || { printf '%s\n' "$usage_out" >&2; die "the CLI's 'governance propose' usage names no voting window — not an HF-11 build"; }
    tool_cfg() {   # NODE -> the two-key tool config naming that node's identity and data dir (the wrapper adds --config for `chain-config propose` only)
        local nd f; nd="$(stagef_node_dir "$1")"; f="$nd/cli-tool-ccborn.json"
        printf '{"identity_path": "%s", "data_path": "%s"}\n' "$nd/identity" "$nd/data" > "$f"
        echo "$f"
    }
    gov_cli() {    # NODE LOG ARGS... — nodus-cli governance ..., own node, own key (test_cmt_hf11.sh)
        local n="$1" log="$2" grc=0; shift 2
        "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$n")" -i "$(stagef_node_dir "$n")/identity" governance "$@" \
            --config "$(tool_cfg "$n")" > "$log" 2>&1 || grc=$?
        cat "$log"
        [ "$grc" = 0 ] || die "nodus-cli governance $1 on node$n exited $grc (see $log)"
    }
    gov_dump() {   # NODE -> proposals (key:status:height:value) and votes (key:option:height), ascending
        sqlite3 "$(stagef_node_chain_db "$1")" \
            "SELECT 'p|' || hex(pkey) || ':' || status || ':' || proposal_height || ':' || new_value FROM v2_gov_proposals ORDER BY pkey;
             SELECT 'v|' || hex(pkey) || ':' || opt || ':' || vote_height FROM v2_gov_votes ORDER BY pkey;" 2>/dev/null || echo ERR
    }
    same_gov() {   # LABEL — the governance rows identical on every node; sets GOV_REF
        local label="$1" n first="" d
        for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
            d=$(gov_dump "$n"); [ "$d" != ERR ] || die "$label: node$n's governance tables are unreadable"
            if [ -z "$first" ]; then first="$d"; GOV_REF="$d"
            elif [ "$d" != "$first" ]; then die "$label: node$n's governance rows DIFFER from node1's"; fi
        done
    }
    # SAFETY-class parameter: the effective height must clear the tally block
    # (proposal height + WINDOW) by the SAFETY grace; the proposal lands within
    # a few blocks of the tip read here, 100 blocks of margin cover it
    # (test_cmt_hf11.sh does the same arithmetic, ":797-801").
    EFF=$(( tip0 + 1 + WINDOW + 1 + STAGEF_CC_GRACE_SAFETY + 100 ))
    while [ $(( EFF % E_LEN )) = 0 ] || [ $(( (EFF - 1) % E_LEN )) = 0 ]; do EFF=$(( EFF + 1 )); done
    KEY=$(printf '%08x%016x' 4 "$EFF" | tr 'a-f' 'A-F')
    echo "[ok] born at generation $BORN: node$REF at tip $tip0 proposes TARGET_ACTIVE_COUNT=32 effective $EFF through \`governance propose\` (voting window $WINDOW blocks)"
    stagef_cmt_diff_at_floor "pre-cc-propose" || exit 2
    gov_cli "$REF" "$GOV_LOG/propose.log" propose --param-id 4 --value 32 --effective "$EFF"
    row_h=$(stagef_cmt_wait_row "$ref_db" \
        "SELECT COUNT(*) FROM v2_gov_proposals WHERE hex(pkey) = '$KEY';") \
        || { rc=$?; [ "$rc" -eq 1 ] && die "stalled waiting for the proposal row"; \
             die "the proposal row did not land within the height budget (dropped, not delayed)"; }
    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        stagef_cmt_wait_height "$(stagef_node_chain_db "$n")" "$row_h" 3 >/dev/null \
            || die "node$n never reached height $row_h (mesh replication stalled)"
    done
    same_gov "proposal landed"
    [ "$(grep -c '^p|' <<< "$GOV_REF")" = 1 ] || die "expected exactly one proposal row, got: $GOV_REF"
    PROP_H=$(sed -n "s/^p|$KEY:[0-9]*:\\([0-9]*\\):.*/\\1/p" <<< "$GOV_REF")
    [[ "$PROP_H" =~ ^[0-9]+$ ]] || die "could not read the proposal height from: $GOV_REF"
    T_TALLY=$(( PROP_H + WINDOW ))
    [ "$EFF" -ge $(( T_TALLY + 1 + STAGEF_CC_GRACE_SAFETY )) ] \
        || die "internal: effective $EFF is below the tally block $T_TALLY + 1 + grace $STAGEF_CC_GRACE_SAFETY (the proposal landed later than the margin allowed)"
    echo "[ok] the proposal row (height $PROP_H, tally block $T_TALLY) is identical on $STAGEF_COMMITTEE_SIZE/$STAGEF_COMMITTEE_SIZE"
    for n in $(seq 1 $(( STAGEF_COMMITTEE_SIZE - 1 ))); do
        gov_cli "$n" "$GOV_LOG/vote_node$n.log" vote --param-id 4 --effective "$EFF" --option yes
    done
    vote_h=$(stagef_cmt_wait_row "$ref_db" \
        "SELECT CASE WHEN COUNT(*) = $(( STAGEF_COMMITTEE_SIZE - 1 )) THEN 1 ELSE 0 END FROM v2_gov_votes;") \
        || { rc=$?; [ "$rc" -eq 1 ] && die "stalled waiting for the vote rows"; die "the vote rows did not all land within the height budget"; }
    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        stagef_cmt_wait_height "$(stagef_node_chain_db "$n")" "$vote_h" 3 >/dev/null \
            || die "node$n never reached height $vote_h (mesh replication stalled)"
    done
    same_gov "votes landed"
    [ "$(grep -c '^v|' <<< "$GOV_REF")" = $(( STAGEF_COMMITTEE_SIZE - 1 )) ] \
        || die "expected $(( STAGEF_COMMITTEE_SIZE - 1 )) vote rows (nodes 1-$(( STAGEF_COMMITTEE_SIZE - 1 )) yes), got: $GOV_REF"
    echo "[ok] $(( STAGEF_COMMITTEE_SIZE - 1 )) vote rows identical on $STAGEF_COMMITTEE_SIZE/$STAGEF_COMMITTEE_SIZE"
    # the committee-approved path is closed: no committee row for param 4 at EFF was committed
    [ "$(sqlite3 "$ref_db" "SELECT COUNT(*) FROM chain_config_history WHERE param_id = 4 AND effective_block = $EFF;")" = 0 ] \
        || die "a chain_config_history row (4, $EFF) exists before the tally block $T_TALLY — it did not come from the vote"
    if [ "$WINDOW" -gt 100 ]; then
        stagef_sentinel ASSERT_RUN
        stagef_cmt_diff_at_floor "post-cc-propose" || exit 2
        echo "[MISSING COVERAGE] the tally and the row it commits: the voting window is $WINDOW blocks (> 100) — the proposal and the votes landed 7/7, the"
        echo "       passed proposal's chain_config_history row appears only at block $T_TALLY. A build with -DDNAC_GOV_WINDOW_BLOCKS=45 on a short-epoch chain reaches it."
        echo "[SKIP] born at generation $BORN, voting window $WINDOW: the committed-row clause did not run — exiting 99 (a skip is not a pass)"
        exit 99
    fi
    stagef_cmt_advance_to "$ref_db" $(( T_TALLY + 1 )) 4 >/dev/null || die "the chain did not reach the tally block $T_TALLY + 1"
    first=""; rows=""
    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        stagef_cmt_wait_height "$(stagef_node_chain_db "$n")" $(( T_TALLY + 1 )) 3 >/dev/null || die "node$n never reached height $(( T_TALLY + 1 ))"
        st=$(sqlite3 "$(stagef_node_chain_db "$n")" "SELECT status FROM v2_gov_proposals WHERE hex(pkey) = '$KEY';" 2>/dev/null || echo ERR)
        [ "$st" = 3 ] || die "node$n: the proposal has status '$st' after its tally block, expected 3 (passed: 6/7 of the power voted yes)"
        r=$(sqlite3 "$(stagef_node_chain_db "$n")" \
            "SELECT new_value || ':' || commit_block || ':' || hex(tx_hash) FROM chain_config_history WHERE param_id = 4 AND effective_block = $EFF;" 2>/dev/null || echo ERR)
        rows="$rows node$n=$r"
        if [ -z "$first" ]; then first="$r"
        elif [ "$r" != "$first" ]; then die "the chain_config_history row DIFFERS across nodes:$rows"; fi
    done
    case "$first" in ""|ERR) die "no chain_config_history row (4, $EFF) after the tally";; esac
    [ "${first%%:*}" = 32 ] || die "the committed row carries value ${first%%:*}, expected 32"
    cb="${first#*:}"; cb="${cb%%:*}"
    [ "$cb" = "$T_TALLY" ] || die "the row's commit_block is $cb, expected the tally block $T_TALLY"
    echo "[ok] the proposal PASSED on 7/7 (status 3) and its row (4, $EFF, value 32, commit_block $cb) is byte-identical on 7/7"
    stagef_sentinel ASSERT_RUN
    stagef_cmt_diff_at_floor "post-cc-propose" || exit 2
    stagef_sentinel PASS
    echo ""
    echo "[PASS] born at generation $BORN: \`governance propose\` + six yes votes passed their window and committed a"
    echo "       byte-identical chain_config_history row on all $STAGEF_COMMITTEE_SIZE nodes (the committee-approved path being closed on such a chain)."
    exit 0
fi
# TARGET_ACTIVE_COUNT is a SAFETY-CRITICAL param
# (nodus_chain_config_grace_for_param) — the grace floor is
# STAGEF_CC_GRACE_SAFETY blocks past the candidate height. Generous
# margin (+5) over the exact floor so a few blocks of collection-round
# latency cannot itself invalidate the proposal.
effective=$(( tip0 + 1 + STAGEF_CC_GRACE_SAFETY + 5 ))
# 32 = the no-row default and the version-3 ceiling — see the header
# ("THE PARAMETER") for why this value and what it cannot prove.
CC_PARAM_NAME=TARGET_ACTIVE_COUNT
CC_PARAM_ID=4
CC_VALUE=32

echo "[ok] node$REF at tip $tip0, proposing $CC_PARAM_NAME=$CC_VALUE effective=$effective"

stagef_cmt_diff_at_floor "pre-cc-propose" || exit 2

# HF-11 (plan docs/plans/approved/2026-12-09-hf11.md §2.5 steps 5, 10): from
# rule-set generation 8 `chain-config propose` says the vote path is
# `governance propose` (the CLI is not the authority — it still builds and
# sends the proposal; the transition gate of the chain judges it); below
# generation 8 it says nothing of the kind. The generation is the one the node
# names (ruleset-info) before AND after the proposal; it is asserted only
# when both reads agree (an edge crossed in between asserts nothing).
gen_read() {
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$REF")" ruleset-info 2>/dev/null \
        | sed -n 's/^tip=[0-9]* generation=\([0-9]*\) .*/\1/p'
}
gen_before=$(gen_read || true)

log="$BASE_DIR/cc_propose_node${REF}.log"
# ORCHESTRATOR correction (W4-CC ORC-9): under `set -e` a non-zero CLI
# exit aborted the script on the line above the `cat`, so a failed
# proposal left NO diagnostics in the runner's output. `|| rc=$?` keeps
# the verdict AND prints the log.
propose_rc=0
"$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$REF")" \
    -i "$(stagef_node_dir "$REF")/identity" \
    chain-config propose --param "$CC_PARAM_NAME" --value "$CC_VALUE" \
    --effective "$effective" > "$log" 2>&1 || propose_rc=$?
cat "$log"
[ "$propose_rc" -eq 0 ] || die "chain-config propose exited $propose_rc (see $log)"
grep -q "proposal accepted" "$log" || die "propose did not report acceptance (see $log)"

gen_after=$(gen_read || true)
if [[ "$gen_before" =~ ^[0-9]+$ ]] && [ "$gen_before" = "$gen_after" ]; then
    if [ "$gen_before" -ge 8 ]; then
        grep -qF 'the vote path is `governance propose`' "$log" \
            || die "the node judges rule-set generation $gen_before but chain-config propose did not say the vote path is \`governance propose\` (see $log)"
        echo "[ok] generation $gen_before: chain-config propose names \`governance propose\` as the vote path (and still sent the proposal)"
    else
        ! grep -qF 'governance propose' "$log" \
            || die "the node judges rule-set generation $gen_before (< 8) but chain-config propose mentions \`governance propose\` (see $log)"
        echo "[ok] generation $gen_before (< 8): chain-config propose does not mention the generation-8 vote path"
    fi
else
    echo "[info] the node's generation read '$gen_before' before and '$gen_after' after the proposal — the generation-8 note is not asserted"
fi

echo "[ok] proposal round-trip accepted — waiting for the committed row"

# The row's PRIMARY KEY is (param_id, effective_block) — param_id 4 is
# TARGET_ACTIVE_COUNT (dnac.h dnac_chain_config_param_id_t). Wait for the
# row itself, never a bare tip+1 (stagef_cmt_wait_row's own DELTA 2
# rationale).
row_h=$(stagef_cmt_wait_row "$ref_db" \
    "SELECT COUNT(*) FROM chain_config_history WHERE param_id=$CC_PARAM_ID AND effective_block=$effective AND new_value=$CC_VALUE;") \
    || { rc=$?; [ "$rc" -eq 1 ] && die "stalled waiting for the chain_config_history row"; \
         die "chain advanced past its height budget without the row appearing (dropped, not delayed)"; }
echo "[ok] chain_config_history row committed by height $row_h"

# Every node must show the SAME row. Wait for each to reach row_h first
# (a follower behind row_h has "no row yet" = lag, never divergence).
first=""; rows=""
for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
    stagef_cmt_wait_height "$(stagef_node_chain_db "$n")" "$row_h" 3 >/dev/null \
        || die "node$n never reached height $row_h (mesh replication stalled)"
    r=$(sqlite3 "$(stagef_node_chain_db "$n")" \
        "SELECT new_value || ':' || hex(tx_hash) FROM chain_config_history \
         WHERE param_id=$CC_PARAM_ID AND effective_block=$effective;" 2>/dev/null || echo ERR)
    rows="$rows node$n=$r"
    if [ -z "$first" ]; then first="$r"
    elif [ "$r" != "$first" ]; then
        echo "[FAIL] the chain_config_history row DIFFERS across nodes:$rows" >&2
        exit 1
    fi
done
case "$first" in ""|ERR) die "no chain_config_history row on any node";; esac
echo "[ok] the committed row ($first) is byte-identical on all $STAGEF_COMMITTEE_SIZE nodes"

stagef_sentinel ASSERT_RUN   # the terminal assertion is next
stagef_cmt_diff_at_floor "post-cc-propose" || exit 2

stagef_sentinel PASS
echo ""
echo "[PASS] chain-config propose collected committee approvals over the"
echo "       network (verbs 40-41, D-16 rev 7) and committed a"
echo "       byte-identical chain_config_history row on all"
echo "       $STAGEF_COMMITTEE_SIZE nodes. Grace floor STAGEF_CC_GRACE_SAFETY=$STAGEF_CC_GRACE_SAFETY —"
echo "       NOT the shipped 17280, so this proves the LOGIC and nothing"
echo "       about the production grace's magnitude."
