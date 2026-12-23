#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_kad_store_fetch.sh — T11 "word by word": store and fetch on real
# processes, nodes stopped, a node that lost dht.db
# ════════════════════════════════════════════════════════════════════
#
# WHAT IT PROVES (docs/plans/approved/2026-12-22-new-dht-kademlia.md, 8
# "Tests", row T11; 4.4 lookup outcomes, 4.8 join and transfer, 4.9 first
# contacts, 7.4 L3 / L4 / L12 / L28, 9.2 start-up check)
#   On the cluster stagef_up_v2.sh brought up (seven nodes, k = 8, so every
#   node is among the eight closest to every key), with `nodus-cli put` and
#   `get` as the client (one identity, $BASE_DIR/v2user/identity, the
#   non-validator user) and the nodes' own dht.db files as the witness of
#   who holds a record (`sqlite3 -readonly`, table `records`, kind 1 = OWNED,
#   column `rkey` = the key; kad_store.c:38-70):
#   1. Store through node 1, fetch through node 4: put exits 0 with
#      "STORED: X of Y"; X equals the number of dht.db files that hold the
#      record (not the read path's word for it) and equals 7; get on node 4
#      exits 0 with "FOUND: 1 record" and the value.
#   2. Stop 2 nodes (6 and 7, SIGKILL through stagef_stop_node): a NEW put
#      is still STORED and X = 5 = the nodes alive, the two dead nodes'
#      files do not hold it; the old and the new record are FOUND.
#   3. Stop 2 more (2 and 3; 3 nodes left, the chain halts — 5 of 7 are
#      needed): a new put is still STORED and X = 3 = the nodes alive,
#      the dead nodes' files do not hold it; the first record is still
#      FOUND (from a remaining holder); a key that was NEVER stored ends
#      with exit 3 and "UNAVAILABLE", never "EMPTY" (4.4: fewer than Q
#      usable answers is not "nobody has it").
#   4. Restore the chain (restart 6, 3, 2 — every process of each node;
#      the chain resumes: its tip passes the halt height). Then delete node
#      7's dht.db (and -wal / -shm / -journal) while it is down and start
#      it: it has no contacts but the network file's `persistent_peers`
#      (nodus/src/kad/kad_host.c first_add; nodus_server.c:1929-1944 and
#      nodus-storage.c:223 pass them as the first contacts), so (a) its DHT
#      log gains a "role list of height N: X of Y first contacts are on it"
#      line with X >= 1, and (b) its new dht.db holds all three records again
#      within the bound of plan 4.8 (RECORDS_ROUNDS), which can only have come
#      over the network. Normally the transfer to a new contact brings them at
#      a holder's next refresh (rule 2); a record whose closest node was itself
#      down when it was stored waits for the hourly republish (rule 1). When
#      each arrived is printed; by which of the two rules, and whether the
#      session was dialled by node 7 or by a holder, is NOT told apart.
#   5. Every node's data directory holds the genesis marker
#      `.witness_db_seen` and none holds `nodus.db` or `channels.db`: a node
#      born by this bring-up wrote the marker although those two files do
#      not exist (T11, 9.2). (No program creates them at this base: the
#      literal names appear in nodus/src, nodus/tools and nodus/include only
#      on comment lines — a grep, not a proof; the observation here is the
#      files' absence on these seven directories.)
#   6. All seven nodes are back and their chain tips converge (the cluster
#      is left whole for the next scenario).
#   The property that would be false if it failed: *a record stored through
#   any node is held by the nodes the design says hold it, readable through
#   another node, still readable with four of seven nodes down, and a node
#   that lost its database is re-filled by the network; "nobody has it" is
#   never answered when the node could not look.*
#
# NOT RUN (printed as "[NOT RUN]", never a pass)
#   - "A node with the genesis marker and no chain database refuses to start;
#     its log names the reason and the two ways out (R23)": NOT repeated in
#     this scenario. It could be done here, but it needs a node's CHAIN
#     database removed and the node resynced afterwards, which is
#     test_v2_partial_wipe.sh's whole subject and is run by that scenario
#     (marker check test_v2_partial_wipe.sh:119-126, refusal text :325-353,
#     the same state without the marker boots :382-396; the refusal text
#     itself is nodus/src/server/nodus_partial_wipe.c:91-93). This row of T11
#     therefore has its proof there, not here.
#   - The 24-hour maintenance (L14a) and the expiry sweep (L15): unit tests
#     (nodus/tests/test_kad_*.c).
#   - A network with more nodes than a record has places (T12): stagef_net.sh.
#
# WHAT IT REQUIRES
#   Compile flags: NONE (a default nodus/build: nodus-server, nodus-storage
#   and nodus-cli — plus nodus-core / nodus-witness in split modes — from
#   one build). Environment: a cluster brought up by stagef_up_v2.sh, in any
#   of its modes: in `combined` (and `splitw` / `mixedw`) the DHT lives in
#   the core process (log: nodus.log), in `splits` / `mixeds` / `split` /
#   `mixed` it is the nodus-storage process of the node (log: storage.log);
#   stagef_stop_node and stagef_spawn_node stop and start every process of a
#   node, so the same steps run in both. All seven nodes must be running: it
#   exits 99 otherwise. It does NOT read validator statuses: it stands BEFORE
#   test_cmt_rule_n_retire.sh in the sweep, which retires node 7 for good, and
#   a retired validator is off the DHT's role list (nodus_witness_roles_build
#   keeps statuses 0, 4 and 1 only, nodus/src/witness/nodus_witness_ipc.c:
#   100-102), so after it X could not be 7. `sqlite3` and STAGEF_NODUSCLI_BIN.
#   No short-epoch build is needed. On a short-epoch build nodes 6 and 7 are
#   down from step 2 until their restart in step 4, and the chain is moving
#   only in step 2 (when the quorum holds with two nodes down: 5 of 7; with the
#   test_v2_stake.sh staker seated the set is 8, the quorum 6, and the chain
#   halts already at step 2 and resumes with zero margin) and between the
#   restart of nodes 6, 3, 2 and that of node 7. The number of blocks they
#   miss is printed (step 2) but not bounded here; Rule N retires a validator
#   that signed nothing for TWO consecutive epochs, far more than that.
#   Waits (polled every 5 s): "until the condition, or WAIT_ROUNDS = 2 rounds
#   of the 600 s refresh (L12)"; step 4b "or RECORDS_ROUNDS = 8 rounds", the
#   republish interval with its offset plus one refresh (plan 4.8). Nothing
#   here is a raised time-out, and the nodus-cli calls use the client's own
#   waits (L28).
#   Wall time: about 15 minutes when the transfers bring all three records;
#   up to 80 minutes when one waits for the hourly republish.
#
# WHAT IT LEAVES BEHIND
#   Nodes 2, 3, 6 and 7 killed and restarted under NEW pids (appended to
#   pids.txt); node 7's dht.db replaced by a fresh one; three records of the
#   v2user identity (key texts "kad-t11-<run>-…", life 86400 s through
#   --ttl) in the dht.db of the nodes that took them. The chain halted for
#   the time between the stop of node 3 and the restart of 2 / 3 / 6 and
#   resumed. After a failure the stopped nodes are started again, so that
#   the scenarios behind it find seven nodes; the verdict stays FAIL.
#
# HOW IT CAN LIE
#   - **The asserted puts are single-shot; only a READINESS PROBE repeats.**
#     The role list line of kad_host.c look_at_roles is logged BEFORE the
#     first contacts are dialled, so the log alone does not say the routing
#     tables are filled. Before step 1 a probe puts keys of its own
#     ("kad-t11-<run>-probe-<i>", a new key each time, never one of the three
#     asserted records) through node 1 every POLL_S seconds until one reports
#     "STORED: 7 of 7", for at most WAIT_ROUNDS refresh rounds; it asserts
#     nothing but readiness, and if no probe reaches 7 within the bound the
#     scenario FAILS with the last answer (a cluster whose tables never fill
#     is a failure of the join, not something the probe hides). Step 1 itself,
#     like steps 2 and 3, puts once and asserts.
#   - **STORED counts the entry node itself.** put_begin
#     (nodus/src/kad/kad_node_client.c:311-327) admits the record to the
#     entry node's own store as one of the slots, so "X of Y" includes node 1
#     and X equals the files (node 1's own among them).
#   - **The holder count is the files', at one moment.** The put answers
#     after each taker committed (kad_store.c:703-705: COMMIT before the
#     result is returned), so the count read right after the put is what
#     the nodes took; a record a node deletes later (expiry, 24-hour
#     maintenance) is not seen. All nodes run on 127.0.0.1, which L29
#     exempts, so the address limit (one holder per address) is NOT
#     exercised here.
#   - **A read through node 4 can be satisfied by node 4's own database**
#     (it is one of the holders); steps 2 and 3 therefore also read the
#     records after nodes stopped, and the files, not the read, say who
#     holds them.
#   - **Step 4b does not say which rule brought a record.** Its bound is the
#     republish bound; the printed times tell a transfer (one refresh) from a
#     republish (an hour) only by their size.
#   - **"Joins by pinned dials" is shown by the file and the log together,
#     not by a dial log line** (there is none): kad_store.c keeps no table of
#     contacts (tables records, totals, owners, meta), so a node with a new
#     database knows only the network file; a role-list line with X >= 1
#     says its first contacts are on the chain's role list, the holder data
#     arriving says a session was made, by node 7's dial or by a holder's
#     (not told apart).
#   - **The dead nodes' files are read after SIGKILL**: a write-ahead-log
#     file left by the kill is read by `sqlite3 -readonly`; a read error
#     FAILS the scenario (it is never counted as zero).
#   - **rc=99 is a SKIP** (a node is not running, or a tool is missing),
#     never a pass.
#
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
. "$(dirname "$0")/../stagef_env.sh"

die() { echo "[FAIL] $*" >&2; exit 1; }

# A failure between a stop and its restart must not leave the next scenario a
# cluster with nodes down: start what is down again. The verdict stays FAIL.
restore_nodes() {
    local rc=$? n
    [ "$rc" != 0 ] && [ "$rc" != 99 ] || exit "$rc"
    for n in 2 3 6 7; do
        [ -n "$(stagef_node_pids "$n")" ] && continue
        stagef_spawn_node "$n" >/dev/null 2>&1 && echo "[info] after the failure: node$n started again" \
            || echo "[info] after the failure: node$n could not be started again"
    done
    exit "$rc"
}

# Plan 7.4 L12: the refresh interval of a node's routing table, 10 minutes.
REFRESH_S=600
WAIT_ROUNDS=2
# Plan 4.8: a node with an empty store has its records again within the
# republish interval (3600 s) plus its offset (up to 599 s); one refresh round
# on top, because the timers of the nodes run from their own starts.
RECORDS_ROUNDS=8
POLL_S=5

N="$STAGEF_COMMITTEE_SIZE"
[ "$N" = 7 ] || { echo "[SKIP] STAGEF_COMMITTEE_SIZE=$N: this scenario's counts are those of seven nodes"; exit 99; }
command -v sqlite3 >/dev/null 2>&1 || { echo "[SKIP] sqlite3 is not installed (the holders are read from dht.db)"; exit 99; }
[ -x "$STAGEF_NODUSCLI_BIN" ] || { echo "[SKIP] no nodus-cli at $STAGEF_NODUSCLI_BIN"; exit 99; }
for n in $(seq 1 7); do
    [ -n "$(stagef_node_pids "$n")" ] || { echo "[SKIP] node$n is not running (a retired or stopped node changes every count here)"; exit 99; }
done
ident="$BASE_DIR/v2user/identity"
[ -s "$ident/nodus.pk" ] || die "no non-validator identity at $ident (stagef_up_v2.sh writes it)"

RUN="$$-$(date +%s)"

CLI_OUT=""; CLI_RC=0
# cli_at NODE ARGS... — one nodus-cli call against node NODE's client port;
# stdout and stderr merged into CLI_OUT, the exit code into CLI_RC.
cli_at() {
    local n="$1"; shift
    CLI_RC=0
    CLI_OUT=$("$STAGEF_NODUSCLI_BIN" -s 127.0.0.1 -p "$(stagef_tcp_port "$n")" -i "$ident" "$@" 2>&1) || CLI_RC=$?
}

# dht_db N / dht_log N — node N's DHT database and the log the DHT writes to.
dht_db() { echo "$(stagef_node_dir "$1")/data/dht.db"; }
dht_log() {
    if stagef_node_is_storage_split "$1"; then stagef_node_storage_log "$1"
    else echo "$(stagef_node_dir "$1")/nodus.log"; fi
}

# holds N KEYHEX — how many OWNED rows node N's dht.db holds under the key.
# A failed open or query is an error, never a 0.
holds() {
    local f c
    f=$(dht_db "$1")
    [ -f "$f" ] || { echo "[FAIL] node$1 has no $f" >&2; return 1; }
    c=$(sqlite3 -readonly -cmd '.timeout 5000' "$f" \
        "SELECT count(*) FROM records WHERE kind = 1 AND rkey = x'$2';") || {
        echo "[FAIL] sqlite3 could not read $f" >&2; return 1; }
    case "$c" in ''|*[!0-9]*) echo "[FAIL] sqlite3 read '$c' from $f" >&2; return 1 ;; esac
    echo "$c"
}

# total_holders KEYHEX — reads the file of every node 1..7 (a stopped node's
# file is still there); fills HELD[n] and SUM. Called directly, never in a
# command substitution, so that a failed read ends the scenario.
declare -a HELD
SUM=0
total_holders() {
    local n c
    SUM=0
    for n in $(seq 1 7); do
        c=$(holds "$n" "$1") || exit 1
        HELD[$n]="$c"
        SUM=$(( SUM + c ))
    done
}

# wait_until DESCRIPTION CMD... — poll CMD every POLL_S seconds until it
# succeeds, for at most WAIT_ROUNDS refresh rounds.
wait_until() {
    local what="$1" rounds="${ROUNDS:-$WAIT_ROUNDS}" i max; shift
    max=$(( rounds * REFRESH_S / POLL_S ))
    for i in $(seq 1 "$max"); do
        if "$@"; then return 0; fi
        sleep "$POLL_S"
    done
    echo "[FAIL] $what: not within $rounds refresh rounds of ${REFRESH_S}s" >&2
    return 1
}

# put_key LABEL VALUE — one single-shot put through $PUT_NODE; sets KEYHEX,
# PUT_TAKEN (X), PUT_ASKED (Y). Fails unless the put answered STORED.
put_key() {
    local label="$1" value="$2" line
    cli_at "$PUT_NODE" put --ttl 86400 "kad-t11-$RUN-$label" "$value"
    [ "$CLI_RC" = 0 ] || die "put '$label' through node$PUT_NODE: exit $CLI_RC, not STORED: $CLI_OUT"
    line=$(echo "$CLI_OUT" | grep -m1 '^STORED: ') || die "put '$label': no STORED line: $CLI_OUT"
    [[ "$line" =~ ^STORED:\ ([0-9]+)\ of\ ([0-9]+)\ nodes ]] || die "put '$label': cannot read the counts of '$line'"
    PUT_TAKEN="${BASH_REMATCH[1]}"; PUT_ASKED="${BASH_REMATCH[2]}"
    [[ "$CLI_OUT" =~ key=([0-9a-f]{128}) ]] || die "put '$label': no key in the output: $CLI_OUT"
    KEYHEX="${BASH_REMATCH[1]}"
}

# found_via NODE LABEL VALUE — get through NODE: exit 0, FOUND: 1 record, value.
found_via() {
    cli_at "$1" get "kad-t11-$RUN-$2"
    [ "$CLI_RC" = 0 ] || die "get '$2' through node$1: exit $CLI_RC: $CLI_OUT"
    echo "$CLI_OUT" | grep -q '^FOUND: 1 record' || die "get '$2' through node$1: not FOUND: $CLI_OUT"
    echo "$CLI_OUT" | grep -q "body([0-9]*)=$3\$" || die "get '$2' through node$1: wrong value: $CLI_OUT"
}

# stored_expect LABEL EXPECTED_X — the put's X equals the nodes' files and
# EXPECTED_X; the nodes that are down hold nothing of it. $@ after: the
# nodes that are down.
stored_expect() {
    local label="$1" want="$2" n; shift 2
    total_holders "$KEYHEX"
    echo "[info] '$label': STORED $PUT_TAKEN of $PUT_ASKED asked; files: n1=${HELD[1]} n2=${HELD[2]} n3=${HELD[3]} n4=${HELD[4]} n5=${HELD[5]} n6=${HELD[6]} n7=${HELD[7]} (sum $SUM)"
    [ "$PUT_TAKEN" = "$SUM" ] || die "'$label': the put said $PUT_TAKEN nodes took it, the dht.db files hold it on $SUM"
    [ "$PUT_TAKEN" = "$want" ] || die "'$label': $PUT_TAKEN nodes took it, expected $want (the nodes alive)"
    for n in "$@"; do
        [ "${HELD[$n]}" = 0 ] || die "'$label': node$n was down and still holds it"
    done
    for n in $(seq 1 7); do
        [ "${HELD[$n]}" -le 1 ] || die "'$label': node$n holds ${HELD[$n]} rows of one OWNED record"
    done
}

stagef_sentinel SETUP_OK
trap restore_nodes EXIT

# ── Gate: every node's DHT has seen the chain's role list, then a probe ──
# (the first contacts of kad_host.c look_at_roles are logged BEFORE they are
# dialled, so the log is only the first half of readiness). The probe below
# uses keys of its own; the three records that are asserted are put once.
roles_seen() {
    local n
    for n in $(seq 1 7); do
        grep -q 'role list of height [0-9]*: [0-9]* of [0-9]* first contacts are on it' "$(dht_log "$n")" || return 1
    done
}
wait_until "every node's DHT log shows a role list" roles_seen || exit 1
echo "[ok] every node's DHT has seen the chain's role list ($(stagef_mode))"

PROBE_I=0
PROBE_LAST=""
probe_reaches_seven() {
    PROBE_I=$(( PROBE_I + 1 ))
    cli_at 1 put --ttl 3600 "kad-t11-$RUN-probe-$PROBE_I" "probe"
    PROBE_LAST="exit $CLI_RC: $CLI_OUT"
    [ "$CLI_RC" = 0 ] && echo "$CLI_OUT" | grep -q '^STORED: 7 of '
}
wait_until "a probe put reaches 7 nodes" probe_reaches_seven || die "the probe never reached 7 nodes in $PROBE_I attempts; last answer: $PROBE_LAST"
echo "[ok] readiness: probe $PROBE_I through node1 was taken by 7 nodes"

# ── 5 (observed first, it needs the cluster whole). Marker, no old files ──
for n in $(seq 1 7); do
    d="$(stagef_node_dir "$n")/data"
    [ -f "$d/.witness_db_seen" ] || die "node$n has no .witness_db_seen (the genesis marker)"
    [ ! -e "$d/nodus.db" ] || die "node$n has $d/nodus.db — the new DHT does not open it"
    [ ! -e "$d/channels.db" ] || die "node$n has $d/channels.db — the new DHT does not open it"
done
echo "[ok] all seven nodes: the marker .witness_db_seen is there, nodus.db and channels.db are not"

# ── 1. store through node 1, fetch through node 4 ───────────────────
PUT_NODE=1
put_key first "value-one"
K1="$KEYHEX"
stored_expect first 7
found_via 4 first value-one
echo "[ok] 1: stored through node1 by 7 nodes (the files agree), found through node4"

# ── 2. stop 2 nodes ─────────────────────────────────────────────────
tip_a=$(stagef_cmt_tip "$(stagef_node_chain_db 1)")
for n in 6 7; do
    rc=0; stagef_stop_node "$n" KILL || rc=$?
    [ "$rc" = 0 ] || die "stopping node$n failed (stagef_stop_node rc=$rc)"
done
echo "[ok] nodes 6 and 7 stopped"
put_key second "value-two"
K2="$KEYHEX"
stored_expect second 5 6 7
found_via 4 first value-one
found_via 4 second value-two
tip_b=$(stagef_cmt_tip "$(stagef_node_chain_db 1)")
echo "[ok] 2: with 2 nodes down a new put is STORED by the 5 alive, both records FOUND (chain tip $tip_a -> $tip_b while they were down)"

# ── 3. stop 2 more: 3 nodes left ────────────────────────────────────
for n in 2 3; do
    rc=0; stagef_stop_node "$n" KILL || rc=$?
    [ "$rc" = 0 ] || die "stopping node$n failed (stagef_stop_node rc=$rc)"
done
echo "[ok] nodes 2 and 3 stopped (nodes 1, 4, 5 remain; the chain needs 5 of 7 and halts)"
tip_halt=$(stagef_cmt_tip "$(stagef_node_chain_db 1)")
put_key third "value-three"
K3="$KEYHEX"
stored_expect third 3 2 3 6 7
found_via 4 first value-one
cli_at 4 get "kad-t11-$RUN-never-stored"
[ "$CLI_RC" = 3 ] || die "a key that was never stored: expected exit 3 (UNAVAILABLE), got $CLI_RC: $CLI_OUT"
echo "$CLI_OUT" | grep -q '^UNAVAILABLE:' || die "a key that was never stored did not answer UNAVAILABLE: $CLI_OUT"
echo "$CLI_OUT" | grep -q 'EMPTY' && die "a key that was never stored answered EMPTY with 4 of 7 nodes down: $CLI_OUT"
echo "[ok] 3: with 4 nodes down a new put is STORED by the 3 alive, the first record is FOUND, a never-stored key is UNAVAILABLE (not EMPTY): $(echo "$CLI_OUT" | grep '^UNAVAILABLE:')"
stagef_sentinel ASSERT_RUN

# ── 4. restore the chain, then node 7 with a new database ───────────
for n in 6 3 2; do
    stagef_spawn_node "$n" || die "node$n did not come back (the [FAIL] line above names the process)"
    echo "[ok] node$n restarted (pids $STAGEF_NODE_PIDS)"
done
h=$(stagef_cmt_wait_height "$(stagef_node_chain_db 1)" $(( tip_halt + 1 )) 3) || \
    die "the chain did not resume after the restart of nodes 2, 3, 6 (stuck at $h, halted at $tip_halt)"
echo "[ok] the chain resumed (tip $tip_halt -> $h)"

nd7=$(stagef_node_dir 7)
log7=$(dht_log 7)
roles0=$(grep -c 'role list of height' "$log7" || true)
# literal-rooted removal of node 7's DHT database and its sidecars (it is down)
rm -f "${nd7:?}/data/dht.db" "${nd7:?}/data/dht.db-wal" "${nd7:?}/data/dht.db-shm" "${nd7:?}/data/dht.db-journal"
[ ! -e "$nd7/data/dht.db" ] || die "node7's dht.db is still there"
echo "[ok] node7's dht.db removed (the node is down; its contacts were only ever in the network file)"
stagef_spawn_node 7 || die "node7 did not come back with a new database (the [FAIL] line above names the process)"
echo "[ok] node7 restarted (pids $STAGEF_NODE_PIDS)"

roles_new() {
    local c
    c=$(grep -c 'role list of height' "$log7" || true)
    [ "$c" -gt "$roles0" ]
}
wait_until "node7's DHT log shows a new role list" roles_new || exit 1
line=$(grep 'role list of height' "$log7" | tail -1)
[[ "$line" =~ :\ ([0-9]+)\ of\ ([0-9]+)\ first\ contacts ]] || die "cannot read the first-contact counts of '$line'"
[ "${BASH_REMATCH[1]}" -ge 1 ] || die "node7 sees no first contact on the role list: $line"
echo "[ok] 4a: node7 with no contacts of its own: ${BASH_REMATCH[1]} of ${BASH_REMATCH[2]} first contacts of its network file are on the role list"

T7=$(date +%s)
declare -A ARRIVED
node7_has_all() {
    local lab c all=0
    for lab in first:"$K1" second:"$K2" third:"$K3"; do
        [ -n "${ARRIVED[${lab%%:*}]:-}" ] && continue
        c=$(holds 7 "${lab#*:}") || exit 1
        if [ "$c" -ge 1 ]; then
            ARRIVED[${lab%%:*}]=$(( $(date +%s) - T7 ))
            echo "[info] node7 holds the ${lab%%:*} record again after ${ARRIVED[${lab%%:*}]} s"
        else all=1; fi
    done
    return "$all"
}
ROUNDS="$RECORDS_ROUNDS" wait_until "node7's new dht.db holds the three records again" node7_has_all || exit 1
echo "[ok] 4b: node7's new dht.db holds all three records again (first ${ARRIVED[first]} s, second ${ARRIVED[second]} s, third ${ARRIVED[third]} s after its start)"

# ── 6. the cluster whole again ──────────────────────────────────────
tip1=$(stagef_cmt_tip "$(stagef_node_chain_db 1)")
for n in 2 3 6 7; do
    h=$(stagef_cmt_wait_height "$(stagef_node_chain_db "$n")" "$tip1" 3) || \
        die "node$n's chain tip stopped at $h, node1 was at $tip1"
done
echo "[ok] 6: nodes 2, 3, 6, 7 are at or past node1's tip $tip1"

# ── what was not run ────────────────────────────────────────────────
echo "[NOT RUN] a node with the genesis marker and no chain database refuses to start (R23, plan 9.2 and 8 T11): not repeated in this scenario; tests/test_v2_partial_wipe.sh runs it (:119-126, :325-353, :382-396)"
echo "[NOT RUN] the 24-hour maintenance (L14a), the expiry sweep (L15): not waited for; nodus/tests/test_kad_*.c"
echo "[NOT RUN] T12 (more nodes than a record has places): stagef_net.sh, not this cluster"

stagef_sentinel PASS
echo "[PASS] store and fetch with nodes stopped, node7 re-filled after losing dht.db ($(stagef_mode))"
