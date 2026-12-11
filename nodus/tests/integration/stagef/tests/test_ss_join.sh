#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_ss_join.sh — a node with an EMPTY disk joins by STATE SYNC, block-
# syncs to the tip and votes (plan docs/plans/approved/2026-12-10-statesync.md
# section 6, rows T-HX15 and T-HX720)
# ════════════════════════════════════════════════════════════════════
#
# WHAT IT PROVES
#   RUN A (always). A genesis validator (node 6, identity kept, every database
#   and snapshot wiped) restarted with only the genesis pin and
#   `state_sync_join` does NOT replay the chain from block 1: it adopts a
#   snapshot S taken by the fleet, and
#     1. its log says "the restored database is adopted" and never "falling
#        back to block sync from genesis";
#     2. its database carries the snapshot-origin record (`ssOrigin` in
#        cmt_state, AD-8) with an S that is a multiple of the epoch length and
#        that peers hold as data/snapshots/<S>;
#     3. FALSE-PASS GUARD (the table's own): the node's block store BASE is
#        S + 1 - no block part ("P:<h>:<i>") of height <= S exists, so no block
#        <= S was fetched - and it then reaches the fleet's tip;
#     4. the evidence-window backfill is exactly the plan's: `ssBackfillLow` =
#        max(initial height, S - N) with N = 83 E - 1 (DNAC_HF10_MAX_AGE_BLOCKS);
#        at E = 15 and S = 1440 that is 196 (the FULL window); at E = 720 the
#        window is longer than the chain and the CLAMP at the initial height
#        is what is asserted (both are printed as measured);
#     5. it VOTES: node 1's v2_attendance row for its voter id signs a height
#        above S after the restore;
#     6. 7/7 state_root at a common floor (stagef_cmt_diff_at_floor over nodes
#        1..7, the state-synced node being node 6).
#   RUN B (only when EVERY node runs a -DQGP_FAULT_INJECT=ON build, see FLAGS).
#   The same join while nodes 2 and 3 flip one bit of every snapshot chunk they
#   serve (NODUS_FAULT_SS_CORRUPT_CHUNK) and node 5 advertises one snapshot it
#   does not hold, 100 epochs above the chain, with a wrong hash
#   (NODUS_FAULT_SS_FORGED_SNAPSHOT=100): it STILL ends restored from the real
#   snapshot (the same assertions 1-6), and its log shows the forged snapshot
#   was discovered and rejected and a corrupt sender was rejected - when a
#   guard line is absent the negative is printed as MISSING COVERAGE (the
#   peers asked are not controlled by the script), never as a pass.
#   RUN C (always). A WRONG manual root (state_sync_trust_height of a real
#   height with a header hash whose first nibble is changed): the joiner's
#   log says "the manual root was refused by the light client" (nodus_witness_
#   ss_jrun.c build_lc) and the attempt ends in today's adoption ("falling
#   back to block sync from genesis", ARCHITECTURE 20.6 outcomes): no
#   `ssOrigin` record, block parts from height 1, the node reaches the tip and
#   7/7 agree. It is NOT locked (no state_sync_attack.lock): a wrong root is a
#   refused root, not an attack.
#
# NOT COVERED HERE (printed as MISSING COVERAGE, never a pass)
#   - "disagreeing providers": two validly signed conflicting chains cannot be
#     produced by the harness (a signing tool for forged blocks does not
#     exist); the attack / unresolved outcomes are the unit tests test_ss_r1,
#     test_ss_root (t_r1_attack_latches, t_r1_unresolved_latches) and test_ss_wire.
#   - the plan's "9th node beyond the committee": the joiner is committee node
#     6 so that it can vote and be compared by stagef_diff.sh (nodes 1..7); an
#     unbonded extra node is not run.
#   - a kill and restart between the adoption and block S + 1 (test_ss_crash
#     covers the store level; node-level restart: not run).
#
# WHAT IT REQUIRES
#   * A cluster brought up by stagef_up_v2.sh with STAGEF_STATE_SYNC=1 (every
#     node: state_sync_serve, snapshot_interval_epochs, snapshot_keep; the
#     file stagef_env.sh stagef_write_nodus_json writes) in COMBINED mode, and
#     driven past the generation-7 edge and the first boundary S >= B1 + 2E so
#     that producers HOLD a snapshot (run test_cmt_hf10.sh / test_cmt_hf11.sh
#     first, or pump to it). No snapshot on the peers = SKIP 99 with the
#     reason (a skip is missing coverage; the fallback to block sync when no
#     snapshot exists is not asserted here).
#   * T-HX15: STAGEF_EPOCH_LENGTH=15 and the short-epoch build of README
#     "Quick start" (S = 1440 needs the chain at height >= 1442; a smaller S
#     runs and prints that the FULL backfill window was NOT reached).
#     T-HX720: production constants, SAFETY grace 15 (test_cmt_hf10.sh:66-77);
#     it reaches a snapshot only if the chain got to a boundary S >= B1 + 2E
#     on its own (that run's own header); otherwise this scenario SKIPs 99.
#   * sqlite3, openssl.
# FLAGS vs ENVIRONMENT
#   compile flags : none for runs A and C. RUN B needs -DQGP_FAULT_INJECT=ON
#                   with -DCMAKE_BUILD_TYPE=Debug on nodus-server AND nodus-cli
#                   of ONE build (CMake refuses the flag in Release); the hooks
#                   are nodus_witness_ss_app.c (serve rows). Detected from the
#                   startup line "consensus build constants: ... fault_inject
#                   ON" on all nodes (test_cmt_hf10.sh's way); none ON = RUN B
#                   is MISSING COVERAGE; a mixed fleet FAILS.
#   environment   : STAGEF_STATE_SYNC=1 (bring-up), STAGEF_SNAPSHOT_INTERVAL_
#                   EPOCHS (default 1), STAGEF_SNAPSHOT_KEEP (default 3),
#                   STAGEF_EPOCH_LENGTH, BASE_DIR from the active run; and,
#                   set by THIS script on one node's restart only,
#                   NODUS_FAULT_SS_CORRUPT_CHUNK=1 / NODUS_FAULT_SS_FORGED_
#                   SNAPSHOT=100 (never exported by the caller).
# WHAT IT LEAVES BEHIND
#   Node 6 is wiped and rejoined THREE times (A, B, C): its identity is kept,
#   its nodus.log and (split) witness.log are truncated at each wipe, every
#   restart appends pids to pids.txt, $BASE_DIR/node6/nodus.json (the
#   state_sync_join config) is removed at the end, and nodes 2, 3 and 5 are
#   restarted WITHOUT the fault variables after RUN B. The chain advances
#   throughout; nothing is voted.
# HOW IT CAN LIE
#   - "It restarted" is not "it state-synced": the assertions are the origin
#     record, the block-store base, the backfill low and the log lines, not the
#     port or the chain DB's existence.
#   - A node that fell back to block sync from genesis would still reach the
#     tip and agree 7/7: the block-store-base check (no block part <= S) and
#     the absence of the fallback line are what exclude it.
#   - Waits are ATTEMPT-bounded (a count of 1 s polls on a log line) and
#     progress-bounded (stagef_cmt_wait_height / wait_row on the chain's tip);
#     the attempt counts are JUDGMENT, not measured: a slow machine FAILS with
#     the log tail, it is never retried or raised to turn green.
#   - RUN B's corrupt and forged peers are not forced to be asked; the guard
#     lines decide covered or MISSING COVERAGE. The corrupt chunk's rejection
#     is read from "Snapshot sender rejected" (cmt_ss_syncer.c) - a restore
#     that completed without ever asking nodes 2 or 3 proves nothing about
#     them.
#   - Not run by the author: the harness is the orchestrator's (CLAUDE.md
#     SESSIONS); expected cost (JUDGMENT, not measured): the join itself
#     minutes at E = 15 (the R1 walk is one request per epoch; the restore and
#     backfill are local), plus the bring-up to a snapshot (hours, README
#     timings of test_cmt_hf10.sh), three joins.
#   - rc=99 means a prerequisite was absent: coverage that did not happen.
#
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
. "$(dirname "$0")/../stagef_env.sh"

VICTIM=6
REF=1
N_NODES="$STAGEF_COMMITTEE_SIZE"
E="$STAGEF_EPOCH_LENGTH"
PINFILE="$BASE_DIR/v2_genesis_pin"
CONF="$BASE_DIR/v2_genesis.conf"
ATTEMPTS=900                 # JUDGMENT: 1 s polls on a log line (header)
MISSING=""

die() { echo "[FAIL] $*" >&2; exit 1; }
skip() { echo "[SKIP] $*"; exit 99; }
missing() { MISSING="$MISSING"$'\n'"[MISSING COVERAGE] $*"; echo "[MISSING COVERAGE] $*"; }

# ── requirements, checked not assumed ──────────────────────────────────
ref_db=$(stagef_node_chain_db "$REF")
[ -n "$ref_db" ] && [ -s "$ref_db" ] || die "no chain DB for node$REF"
has_v2=$(sqlite3 "$ref_db" \
    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='v2_blocks';" 2>/dev/null || echo 0)
if [ "${has_v2:-0}" = "0" ] || [ ! -s "$PINFILE" ]; then
    skip "not a Ledger V2 cluster with a recorded genesis pin - use stagef_up_v2.sh"
fi
stagef_split_skip_if --reason "state sync scenario is laid out for the combined mode (MISSING COVERAGE elsewhere)" \
    $(seq 1 "$N_NODES")
grep -q '"state_sync_serve": true' "$BASE_DIR/nodus.json" 2>/dev/null \
    || skip "the cluster was not brought up with STAGEF_STATE_SYNC=1 (no state_sync_serve in $BASE_DIR/nodus.json)"
case "$E" in ''|*[!0-9]*) skip "STAGEF_EPOCH_LENGTH='$E' is not an integer" ;; esac
[ "$E" -ge 8 ] || skip "epoch length $E < 8"
PIN=$(cat "$PINFILE")
[ "${#PIN}" = 64 ] || die "recorded pin is not 64 hex chars"
INIT_H=$(sed -n 's/^initial_height *= *\([0-9][0-9]*\) *$/\1/p' "$CONF" 2>/dev/null | head -1)
[ -n "$INIT_H" ] || INIT_H=1
NWIN=$(( 83 * E - 1 ))       # DNAC_HF10_MAX_AGE_BLOCKS (dnac.h:1711)
case "$E" in
    15)  ROW="T-HX15" ;;
    720) ROW="T-HX720" ;;
    *)   ROW="T-HX (E=$E)" ;;
esac

node_dir_of()  { stagef_node_dir "$1"; }
snap_dir_of()  { echo "$(dirname "$(stagef_node_chain_db "$1")")/snapshots"; }
# snapshots_of N — the heights node N holds a finished snapshot of, ascending
snapshots_of() {
    local d s
    d=$(snap_dir_of "$1")
    [ -d "$d" ] || return 0
    for s in $(ls "$d" 2>/dev/null | grep -E '^[0-9]+$' | sort -n); do
        [ -s "$d/$s/meta" ] && echo "$s"
    done
    return 0
}
# the newest snapshot height held by at least HALF of the nodes
newest_common_snapshot() {
    local n s best=0 cnt all="" held
    # (no pipe into `grep -q`: under pipefail its early exit SIGPIPEs the
    # writer and turns a match into a failure - README, stagef_server_has_
    # network_file)
    for n in $(seq 1 "$N_NODES"); do
        all="$all"$'\n'"$(snapshots_of "$n")"
    done
    for s in $(printf '%s\n' "$all" | sort -un); do
        [ -n "$s" ] || continue
        cnt=0
        for n in $(seq 1 "$N_NODES"); do
            held=$(snapshots_of "$n")
            if grep -qx "$s" <<<"$held"; then cnt=$(( cnt + 1 )); fi
        done
        if [ "$cnt" -gt $(( N_NODES / 2 )) ] && [ "$s" -gt "$best" ]; then best="$s"; fi
    done
    echo "$best"
}

BEST=$(newest_common_snapshot)
[ "$BEST" -gt 0 ] || skip "no node holds a snapshot yet (data/snapshots/<S>/meta on more than half of the nodes): drive the chain past the generation-7 edge and a boundary S >= B1 + 2E first (test_cmt_hf10.sh / test_cmt_hf11.sh); the fallback with no snapshot is not asserted here"
[ $(( BEST % E )) = 0 ] || die "snapshot height $BEST is not a multiple of the epoch length $E"
echo "[ok] $ROW: epoch length $E, newest snapshot held by more than half of the nodes: S=$BEST"
if [ "$E" = 15 ] && [ "$BEST" -lt 1440 ]; then
    missing "$ROW: the newest snapshot is S=$BEST < 1440 - the FULL backfill window (S - N >= initial height) is not reached at this run; the clamp at the initial height is what is asserted"
fi
stagef_sentinel SETUP_OK

nd=$(node_dir_of "$VICTIM")
vlog=$(stagef_node_log "$VICTIM")
VID=$(stagef_voter_id "$nd/identity/nodus.pk")
[ "${#VID}" = 64 ] || die "cannot derive node$VICTIM's voter id from $nd/identity/nodus.pk"

stagef_cmt_diff_at_floor "pre-ss-join" || exit 2

# ── helpers ────────────────────────────────────────────────────────────
fleet_tip() { stagef_cmt_tip "$ref_db"; }

# wipe_victim — stop node VICTIM and delete everything but the identity
# (test_v2_join.sh's wipe, plus the snapshot directory and the state sync
# records: an empty disk)
wipe_victim() {
    local src=0
    stagef_stop_node "$VICTIM" KILL || src=$?
    [ "$src" != 1 ] || die "node$VICTIM is not running"
    [ "$src" = 0 ] || die "stopping node$VICTIM failed (stagef_stop_node rc=$src)"
    sleep 3                   # the peers see the disconnect; decides no verdict
    rm -f "$nd/data/"*.db "$nd/data/"*.db-wal "$nd/data/"*.db-shm \
          "$nd/data/.witness_db_seen" "$nd/data/.bootstrap_in_progress" \
          "$nd/data/.recovery_in_progress" \
          "$nd/data/state_sync_attack.lock" "$nd/data/state_sync_unresolved.record"
    rm -rf "$nd/data/archive" "$nd/data/snapshots" "$nd/data/.v2join.restore" "$nd/data/.v2join.tmp"
    : > "$nd/nodus.log"
    [ "$vlog" = "$nd/nodus.log" ] || : > "$vlog"
    ls "$nd/data/"witness_*.db >/dev/null 2>&1 && die "the wipe did not remove the chain DB"
    echo "[ok] node$VICTIM wiped (identity kept; databases, snapshots and state sync records gone)"
}

# start_victim — spawn with only the pin; the per-node config (state_sync_join)
# is already written
start_victim() {
    stagef_spawn_node "$VICTIM" --v2-genesis-pin "$PIN" \
        || die "node$VICTIM did not come up (the [FAIL] line above names the process)"
    echo "[ok] node$VICTIM restarted with the genesis pin and state_sync_join (pids $STAGEF_NODE_PIDS)"
}

# wait_outcome — poll the victim's log: 0 restored, 1 fell back, 2 attack,
# 3 unresolved, 9 neither within ATTEMPTS
wait_outcome() {
    local i
    for i in $(seq 1 "$ATTEMPTS"); do
        grep -q 'the restored database is adopted' "$vlog" && return 0
        grep -q 'falling back to block sync from genesis' "$vlog" && return 1
        grep -q 'STATE SYNC ATTACK' "$vlog" && return 2
        grep -q 'STATE SYNC UNRESOLVED CONFLICT' "$vlog" && return 3
        sleep 1
    done
    return 9
}

vdb() { stagef_node_chain_db "$VICTIM"; }

# origin_s — S of the victim's snapshot-origin record ("" when none)
origin_s() {
    local hx
    hx=$(sqlite3 "$(vdb)" "SELECT hex(substr(value,1,8)) FROM cmt_state WHERE key=CAST('ssOrigin' AS BLOB);" 2>/dev/null || true)
    [ "${#hx}" = 16 ] && echo $(( 16#$hx )) || echo ""
}
min_part_height() {   # all 'P:<h>:<i>' keys; "" when none
    local v
    v=$(sqlite3 "$(vdb)" "SELECT MIN(CAST(substr(k,3,instr(substr(k,3),':')-1) AS INTEGER)) FROM (SELECT CAST(key AS TEXT) AS k FROM cmt_blockstore WHERE hex(substr(key,1,2))='503A');" 2>/dev/null || true)
    echo "$v"
}
parts_at_or_below() {   # count of 'P:<h>:<i>' keys with h <= $1
    sqlite3 "$(vdb)" "SELECT COUNT(*) FROM (SELECT CAST(substr(k,3,instr(substr(k,3),':')-1) AS INTEGER) AS h FROM (SELECT CAST(key AS TEXT) AS k FROM cmt_blockstore WHERE hex(substr(key,1,2))='503A')) WHERE h <= $1;" 2>/dev/null || echo ERR
}
min_meta_height() {   # all 'H:<h>' keys
    sqlite3 "$(vdb)" "SELECT MIN(CAST(substr(CAST(key AS TEXT),3) AS INTEGER)) FROM cmt_blockstore WHERE hex(substr(key,1,2))='483A';" 2>/dev/null || true
}
backfill_low() {
    local hx
    hx=$(sqlite3 "$(vdb)" "SELECT hex(value) FROM cmt_state WHERE key=CAST('ssBackfillLow' AS BLOB);" 2>/dev/null || true)
    [ "${#hx}" = 16 ] && echo $(( 16#$hx )) || echo ""
}

catch_up_and_agree() {   # LABEL — the victim reaches the fleet's tip, then 7/7
    local label="$1" t vt n
    t=$(fleet_tip)
    [[ "$t" =~ ^[0-9]+$ ]] || die "$label: node$REF's tip is unreadable ('$t')"
    vt=$(stagef_cmt_wait_height "$(vdb)" "$t" 3) \
        || die "$label: node$VICTIM did not reach the tip $t (stuck at $vt)"
    for n in $(seq 1 "$N_NODES"); do
        stagef_cmt_wait_height "$(stagef_node_chain_db "$n")" "$vt" 2 >/dev/null \
            || die "$label: node$n never reached height $vt"
    done
    echo "[ok] $label: node$VICTIM at tip $vt"
    stagef_cmt_diff_at_floor "$label" || exit 2
}

# check_restored LABEL — assertions 1-6 of RUN A / RUN B
check_restored() {
    local label="$1" so low want hmin hp lo_below first t row n held
    if grep -q 'falling back to block sync from genesis' "$vlog"; then
        die "$label: node$VICTIM fell back to block sync from genesis"
    fi
    so=$(origin_s)
    [[ "$so" =~ ^[0-9]+$ ]] || die "$label: node$VICTIM carries no snapshot-origin record (ssOrigin)"
    [ $(( so % E )) = 0 ] || die "$label: origin S=$so is not a multiple of the epoch length $E"
    row=0
    for n in $(seq 1 "$N_NODES"); do
        [ "$n" = "$VICTIM" ] && continue
        held=$(snapshots_of "$n")
        if grep -qx "$so" <<<"$held"; then row=$(( row + 1 )); fi
    done
    [ "$row" -ge 1 ] || die "$label: no other node holds a snapshot of S=$so (data/snapshots/$so/meta)"
    echo "[ok] $label: the origin record names S=$so, held by $row other node(s)"

    # FALSE-PASS GUARD: no block part of height <= S, base = S + 1
    hmin=$(min_part_height)
    hp=$(parts_at_or_below "$so")
    [ "$hp" = 0 ] || die "$label: $hp block part(s) of height <= $so exist - the node fetched blocks the snapshot covers (or fell back)"
    [ -n "$hmin" ] && [ "$hmin" = $(( so + 1 )) ] \
        || die "$label: the block store base is '$hmin', expected S+1=$(( so + 1 ))"
    echo "[ok] $label: block store base = S+1 = $hmin, no block part at or below S"

    # the backfill window: max(initial height, S - N)
    first="$INIT_H"
    if [ "$NWIN" -ge $(( so - first )) ]; then want="$first"; else want=$(( so - NWIN )); fi
    low=$(backfill_low)
    [ "$low" = "$want" ] || die "$label: ssBackfillLow is '$low', expected $want (max(initial $first, S-N=$(( so - NWIN ))))"
    lo_below=$(min_meta_height)
    [ "$lo_below" = "$want" ] || die "$label: the lowest backfilled header is '$lo_below', expected $want"
    if [ "$want" = "$first" ]; then
        echo "[ok] $label: backfill CLAMPED at the initial height $first (N=$NWIN >= S-initial=$(( so - first )))"
    else
        echo "[ok] $label: backfill FULL window: [$want, $so] (N=$NWIN)"
    fi

    # it VOTES: its attendance row on a peer signs above S
    stagef_cmt_wait_row "$ref_db" \
        "SELECT COUNT(*) FROM v2_attendance WHERE lower(hex(voter_id))='$VID' AND COALESCE(last_signed_height,-1) > $so;" 3 60 >/dev/null \
        || die "$label: node$VICTIM's attendance row on node$REF never shows a signed height above S=$so (it does not vote)"
    echo "[ok] $label: node$VICTIM signs above S=$so (v2_attendance on node$REF)"
    catch_up_and_agree "$label"
    t=$(fleet_tip)
    echo "[ok] $label: PASSED at epoch length $E, S=$so, N=$NWIN, fleet tip $t"
}

# restart_node_with N [VAR=VALUE] — TERM then spawn; with a variable it is in
# the environment of that one start only
restart_node() {
    local n="$1" var="${2:-}" src=0
    stagef_stop_node "$n" TERM || src=$?
    [ "$src" = 0 ] || die "stopping node$n failed (rc=$src)"
    if [ -n "$var" ]; then
        # the variable is exported in a subshell: this one start only
        ( export "$var"; stagef_spawn_node "$n" ) || die "node$n did not come back with $var"
    else
        stagef_spawn_node "$n" || die "node$n did not come back"
    fi
    local nd_n
    nd_n=$(stagef_node_chain_db "$n")
    stagef_cmt_wait_height "$nd_n" "$(fleet_tip)" 3 >/dev/null \
        || die "node$n did not catch up after its restart"
}

# ════════════════════════════════════════════════════════════════════
# RUN A - plain state sync join
# ════════════════════════════════════════════════════════════════════
echo "[info] RUN A ($ROW): node$VICTIM joins by state sync, no faults"
stagef_write_node_ss_join_config "$VICTIM" || die "cannot write node$VICTIM's state_sync_join config"
wipe_victim
start_victim
wait_outcome && oc=0 || oc=$?
case "$oc" in
    0) ;;
    1) tail -40 "$vlog" >&2; die "RUN A: the join fell back to block sync from genesis (a snapshot exists on the peers: S=$BEST) - the state sync path did not complete" ;;
    2) die "RUN A: STATE SYNC ATTACK on an honest cluster" ;;
    3) die "RUN A: STATE SYNC UNRESOLVED CONFLICT on an honest cluster" ;;
    *) tail -40 "$vlog" >&2; die "RUN A: neither a restore nor a fallback within $ATTEMPTS attempts" ;;
esac
check_restored "RUN A"

# ════════════════════════════════════════════════════════════════════
# RUN B - corrupt serving peers + a forged snapshot (fault-inject build only)
# ════════════════════════════════════════════════════════════════════
fi_on=0; fi_other=0
for n in $(seq 1 "$N_NODES"); do
    fl=$(grep -F 'consensus build constants:' "$(stagef_node_log "$n")" | tail -1 || true)
    case "$fl" in
        *"fault_inject ON"*) fi_on=$(( fi_on + 1 )) ;;
        *)                   fi_other=$(( fi_other + 1 )) ;;
    esac
done
if [ "$fi_on" != 0 ] && [ "$fi_on" != "$N_NODES" ]; then
    die "$fi_on of $N_NODES nodes run a fault-inject build and $fi_other do not - the fleet must be one build"
fi
if [ "$fi_on" = "$N_NODES" ]; then
    echo "[info] RUN B ($ROW): nodes 2 and 3 serve corrupt chunks, node 5 advertises a forged snapshot"
    restart_node 2 "NODUS_FAULT_SS_CORRUPT_CHUNK=1"
    restart_node 3 "NODUS_FAULT_SS_CORRUPT_CHUNK=1"
    restart_node 5 "NODUS_FAULT_SS_FORGED_SNAPSHOT=100"
    for n in 2 3 5; do
        pid=$(stagef_node_core_pid "$n")
        [ -n "$pid" ] || die "node$n has no core pid"
        case "$n" in
            2|3) v="NODUS_FAULT_SS_CORRUPT_CHUNK=1" ;;
            5)   v="NODUS_FAULT_SS_FORGED_SNAPSHOT=100" ;;
        esac
        grep -qzxF "$v" "/proc/$pid/environ" || die "node$n's process $pid does not carry $v"
    done
    BEST_B=$(newest_common_snapshot)
    FORGED_S=$(( BEST_B + 100 * E ))
    wipe_victim
    start_victim
    wait_outcome && oc=0 || oc=$?
    [ "$oc" = 0 ] || { tail -40 "$vlog" >&2; die "RUN B: the join did not end restored (outcome $oc: 1 fallback, 2 attack, 3 unresolved, 9 timeout) - a corrupt peer and a forged snapshot must not stop an honest restore"; }
    check_restored "RUN B"
    if grep -qE "Discovered new snapshot height=$FORGED_S\\b" "$vlog" \
       && grep -qE "(Snapshot rejected|Snapshot content invalid|Timed out waiting for snapshot chunks, rejected snapshot).*height=$FORGED_S\\b|failed to fetch and verify" "$vlog"; then
        echo "[ok] RUN B: the forged snapshot (height $FORGED_S, advertised by node 5) was discovered and rejected"
    else
        missing "RUN B: the log has no discovered-and-rejected line for the forged snapshot (height $FORGED_S): node 5's advertisement was not seen by this join, the negative is not shown"
    fi
    if grep -q 'Snapshot sender rejected' "$vlog"; then
        echo "[ok] RUN B: a corrupt serving peer was rejected as a sender"
    else
        missing "RUN B: no 'Snapshot sender rejected' line: the corrupt peers (nodes 2, 3) were not asked for a chunk by this join, the negative is not shown"
    fi
    # the fault variables are gone from the next start of those nodes
    restart_node 2
    restart_node 3
    restart_node 5
    echo "[ok] RUN B: nodes 2, 3 and 5 restarted without the fault variables"
else
    missing "RUN B ($ROW: a corrupt serving peer, a peer advertising a wrong root): needs -DQGP_FAULT_INJECT=ON -DCMAKE_BUILD_TYPE=Debug on nodus-server and nodus-cli (the startup line reports fault_inject off or absent on $fi_other/$N_NODES nodes)"
fi

# ════════════════════════════════════════════════════════════════════
# RUN C - a wrong manual root is refused, the join falls back to block sync
# ════════════════════════════════════════════════════════════════════
echo "[info] RUN C ($ROW): a manual root with a wrong header hash"
TH="$BEST"
real=$(sqlite3 "$ref_db" "SELECT lower(hex(block_id)) FROM v2_blocks WHERE global_height=$TH;")
[ "${#real}" = 128 ] || die "RUN C: node$REF has no 64-byte block id at height $TH"
case "${real:0:1}" in
    0) wrong="1${real:1}" ;;
    *) wrong="0${real:1}" ;;
esac
[ "$wrong" != "$real" ] || die "RUN C: the wrong hash equals the real one"
stagef_write_node_ss_join_config "$VICTIM" "$TH" "$wrong" || die "cannot write node$VICTIM's manual-root config"
wipe_victim
start_victim
wait_outcome && oc=0 || oc=$?
case "$oc" in
    1) ;;
    0) die "RUN C: the join RESTORED with a wrong manual root" ;;
    2) die "RUN C: a wrong manual root ended as an ATTACK lock (it is a refused root, not an attack)" ;;
    3) die "RUN C: a wrong manual root ended UNRESOLVED" ;;
    *) tail -40 "$vlog" >&2; die "RUN C: neither a refusal nor a fallback within $ATTEMPTS attempts" ;;
esac
grep -q 'the manual root was refused by the light client' "$vlog" \
    || die "RUN C: the fallback came without the light client's refusal line (it fell back for another reason)"
[ ! -e "$nd/data/state_sync_attack.lock" ] || die "RUN C: a wrong root wrote the attack lock"
echo "[ok] RUN C: the wrong manual root was refused and the join fell back to block sync from genesis"
adopted=0
for _ in $(seq 1 "$ATTEMPTS"); do
    if ls "$nd/data/"witness_*.db >/dev/null 2>&1; then adopted=1; break; fi
    sleep 1
done
[ "$adopted" = 1 ] || die "RUN C: the fallback adoption never produced a chain DB"
catch_up_and_agree "RUN C"
[ -z "$(origin_s)" ] || die "RUN C: the node carries a snapshot-origin record after a fallback"
hmin=$(min_part_height)
[ "$hmin" = "$INIT_H" ] || die "RUN C: the block store base is '$hmin', expected the initial height $INIT_H (a full replay)"
echo "[ok] RUN C: no origin record, block parts from height $hmin (a full replay), 7/7 agree"

# ── the node is back on the shared config ──────────────────────────────
stagef_remove_node_config "$VICTIM"

missing "disagreeing providers (two validly signed conflicting chains): the harness cannot sign a forged chain - unit tests test_ss_r1 / test_ss_root / test_ss_wire cover the attack and unresolved outcomes"
missing "the plan's unbonded extra node beyond the committee: the joiner is committee node $VICTIM (it must vote and be compared by stagef_diff.sh)"
stagef_sentinel ASSERT_RUN
stagef_cmt_diff_at_floor "post-ss-join" || exit 2
stagef_sentinel PASS
echo ""
echo "[PASS] $ROW at epoch length $E: node$VICTIM, wiped, joined by state sync at S=$(origin_s || true), block-synced"
echo "       to the tip, voted and agreed 7/7; a wrong manual root was refused and fell back to a full block sync."
[ -z "$MISSING" ] || echo "$MISSING"
exit 0
