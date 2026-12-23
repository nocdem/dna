#!/usr/bin/env bash
#
# stagef_net.sh — a localhost network LARGER than the production seven nodes
# (default 20), kept up for as long as one wants to experiment on it: DHT
# copies and their repair, storage in its own process, nodes killed, emptied
# and brought back. Not a scenario and not in the genesis_protocol_v2.sh
# sweep.
#
# Usage: bash stagef_net.sh COMMAND [ARGS]
#   build           build the binaries of this size (nodus/build-net<size>)
#   up              bring the network up (stagef_up_v2.sh) and leave it up
#   status          which nodes run, chain tip of each, who holds how much
#   put N           store N records through the running nodes, in turn
#   copies          who holds each stored record, against the 8 closest nodes
#   readall         read every stored record through a random running node;
#                   exit 1 when one read does not return the right value
#   kill N...       SIGKILL every process of these nodes
#   start N...      start these nodes again with the files they have
#   empty N...      stop these nodes, remove their dht.db, start them again
#   repair          the long run, about 2 h 45 min: see below
#   down            stop everything and remove the run directory
#
# Environment
#   STAGEF_NET_SIZE   number of nodes, 8..21 (default 20). Written into the
#                     run directory by `up`; later commands read it there.
#   STAGEF_MODE       as for stagef_up_v2.sh: combined (default) runs a node
#                     as one process, split runs nodus-core, nodus-storage and
#                     nodus-witness separately.
#   Compile flags of `build`: -DDNAC_COMMITTEE_SIZE=<size>
#   -DCC_COMMITTEE_SIZE=<size> -DNODUS_MAX_CONNS_PER_IP=<4 x size>. The last
#   one: a node counts the connections of its 4002 pool per address, up to
#   three with each other node (one its storage opened, one for presence in
#   each direction). In production every node has its own address and the limit
#   of 20 is far away; here all of them share 127.0.0.1, and with 20 a node
#   that returns is let in by almost nobody. Everything else has production
#   values; these binaries are for this network only.
#
# `repair` (needs a network with records on it: `up`, then `put 200`)
#   kills nodes 8, 12, 17 and 20 at once, reads everything, stores 50 more
#   records, brings node 12 back with an empty store, watches the copies for
#   80 minutes (the hourly republish of every node falls into it), brings 8,
#   17 and 20 back with their old files and watches another 80 minutes.
#   Exit 0 only when every read was right, before and after, and at the end
#   every record is on all of its 8 closest running nodes and stagef_diff.sh
#   finds one chain at the lowest tip of all nodes. Surplus copies are printed, not judged.
#
# What it leaves behind: a running network on ports 14000 and up and
#   /tmp/stagef-<time>/ until `down`. The harness has one owner at a time
#   (README): genesis_protocol_v2.sh refuses to start while it is up.
#
# How it can lie
#   - All nodes are 127.0.0.1: the address limits of the routing table and the
#     limit of connections per address are not exercised, and there is no real
#     network delay or partition.
#   - `copies` computes "the 8 closest" from the node ids by itself (XOR of
#     the id and the key), from the nodes that run at that moment; it reads
#     the dht.db files, so a node that holds a live record but would not
#     serve it counts as a holder, and a node that runs but does not answer
#     counts among the closest, where a lookup would pass it over. `readall` is the other half.
#   - A read repairs: a lookup that finds a copy missing stores it there.
#     `copies` BEFORE `readall` shows what the nodes did by themselves.
#   - The 24-hour maintenance is longer than `repair`.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../../.." && pwd)"
POINTER="${STAGEF_POINTER:-/tmp/stagef_current}"

die() { echo "[FAIL] $*" >&2; exit 1; }

run_dir=""
[ -f "$POINTER" ] && run_dir="$(cat "$POINTER")"
SIZE="${STAGEF_NET_SIZE:-20}"
if [ -n "$run_dir" ] && [ -f "$run_dir/net_size" ]; then SIZE="$(cat "$run_dir/net_size")"; fi
case "$SIZE" in ''|0*|*[!0-9]*) die "STAGEF_NET_SIZE='$SIZE' is not a number" ;; esac
[ "$SIZE" -ge 8 ] && [ "$SIZE" -le 21 ] || die "STAGEF_NET_SIZE=$SIZE: 8 to 21 nodes"

BUILD="$REPO/nodus/build-net$SIZE"
export STAGEF_COMMITTEE_SIZE="$SIZE"
export STAGEF_NODUS_BIN="$BUILD/nodus-server"
export STAGEF_NODUSCLI_BIN="$BUILD/nodus-cli"
export STAGEF_NODUSCORE_BIN="$BUILD/nodus-core"
export STAGEF_NODUSSTORAGE_BIN="$BUILD/nodus-storage"
export STAGEF_NODUSWITNESS_BIN="$BUILD/nodus-witness"

cmd="${1:-}"; [ $# -gt 0 ] && shift
case "$cmd" in
    build)
        flags="-DDNAC_COMMITTEE_SIZE=$SIZE -DCC_COMMITTEE_SIZE=$SIZE -DNODUS_MAX_CONNS_PER_IP=$(( 4 * SIZE ))"
        cmake -S "$REPO/nodus" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="$flags"
        make -C "$BUILD" -j"$(nproc)" nodus-server nodus-core nodus-storage nodus-witness nodus-cli
        echo "[ok] binaries for $SIZE nodes: $BUILD"
        exit 0 ;;
    up)
        [ -z "$run_dir" ] || [ ! -d "$run_dir" ] || die "a harness network is up already: $run_dir (its owner takes it down)"
        [ -x "$STAGEF_NODUS_BIN" ] || die "no $STAGEF_NODUS_BIN — run: bash stagef_net.sh build"
        bash "$HERE/stagef_up_v2.sh"
        run_dir="$(cat "$POINTER")"
        echo "$SIZE" > "$run_dir/net_size"
        echo "[ok] $SIZE nodes are up: $run_dir"
        exit 0 ;;
    status|put|copies|readall|kill|start|empty|repair|down) ;;
    *)  sed -n '/^# Usage/,/^#   down/p' "${BASH_SOURCE[0]}" | cut -c3-; exit 2 ;;
esac

[ -n "$run_dir" ] && [ -f "$run_dir/net_size" ] || die "no network of stagef_net.sh is up"
export BASE_DIR="$run_dir"      # never a directory inherited from the shell
. "$HERE/stagef_env.sh"

# The nodes whose processes all run, as "1 2 5 ...".
running() {
    local n p c out=""
    for n in $(seq 1 "$SIZE"); do
        c=0; for p in $(stagef_node_pids "$n"); do c=$(( c + 1 )); done
        [ "$c" -eq "$(stagef_node_proc_count "$n")" ] && out="$out $n"
    done
    echo "${out# }"
}
observe() { python3 "$HERE/tools/dht_observe.py" "$BASE_DIR" "$SIZE" "$(running)" "$STAGEF_NODUSCLI_BIN" "$@"; }
check_nodes() {
    local n
    [ $# -gt 0 ] || die "$cmd: name at least one node"
    for n in "$@"; do
        case "$n" in ''|*[!0-9]*) die "'$n' is not a node number" ;; esac
        [ "$n" -ge 1 ] && [ "$n" -le "$SIZE" ] || die "node $n: this network has nodes 1 to $SIZE"
    done
}
stop_nodes()  { local n; for n in "$@"; do stagef_stop_node "$n" KILL || die "node$n could not be stopped whole"; echo "[ok] node$n killed"; done; }
start_nodes() { local n; for n in "$@"; do stagef_spawn_node "$n" >/dev/null || die "node$n did not start"; echo "[ok] node$n started"; done; }
empty_store() {
    local d; d="$(stagef_node_dir "$1")/data"
    rm -f "${d:?}/dht.db" "${d:?}/dht.db-wal" "${d:?}/dht.db-shm" "${d:?}/dht.db-journal"
    echo "[ok] node$1: dht.db removed"
}
say()   { echo; echo "### $(date +%T) $*"; }
watch_copies() { local i; for i in 1 2 3 4 5 6 7 8; do sleep 600; echo "-- $(date +%T)"; observe copies; done; }

case "$cmd" in
    status)
        up="$(running)"; echo "running: $up"
        for n in $up; do echo "node$n: chain tip $(stagef_cmt_tip "$(stagef_node_chain_db "$n")")"; done
        observe copies ;;
    put|copies|readall) observe "$cmd" "$@" ;;
    kill)  check_nodes "$@"; stop_nodes "$@" ;;
    start) check_nodes "$@"; start_nodes "$@" ;;
    empty)
        check_nodes "$@"
        for n in "$@"; do
            [ -z "$(stagef_node_pids "$n")" ] || stop_nodes "$n"
            empty_store "$n"; start_nodes "$n"
        done ;;
    repair)
        [ "$SIZE" -ge 20 ] || die "repair names nodes up to 20; this network has $SIZE"
        [ "$(running)" = "$(seq -s ' ' 1 "$SIZE")" ] || die "repair starts from a whole network"
        bad=0
        say "nodes 8, 12, 17 and 20 killed at once"; stop_nodes 8 12 17 20
        observe copies; observe readall || bad=1; observe copies
        say "50 records stored while they are down"; observe put 50 || bad=1; observe copies
        say "node 12 comes back with an empty store"; empty_store 12; start_nodes 12
        for _ in 1 2 3 4 5 6; do sleep 20; observe copies; done
        say "80 minutes, the hourly republish of every node falls into it"; watch_copies
        observe readall || bad=1
        say "nodes 8, 17 and 20 come back with their old files"; start_nodes 8 17 20; watch_copies
        say "result"; observe complete || bad=1; observe readall || bad=1
        low=""
        for n in $(seq 1 "$SIZE"); do
            t="$(stagef_cmt_tip "$(stagef_node_chain_db "$n")")"
            { [ -z "$low" ] || [ "$t" -lt "$low" ]; } && low="$t"
        done
        bash "$HERE/stagef_diff.sh" --at-height "$low" || bad=1
        [ "$bad" = 0 ] || die "repair: see the lines above"
        echo "[PASS] repair on $SIZE nodes ($(stagef_mode))" ;;
    down) bash "$HERE/stagef_down.sh" ;;
esac
