# shellcheck shell=bash
#
# Shared env for Stage F harness scripts. Source from other scripts.
#
# Reads /tmp/stagef_current to find the active BASE_DIR. stagef_up_v2.sh
# (R3 W4-D deleted the legacy stagef_up.sh, which used to be the other
# writer) writes that file when it spawns the cluster; stagef_down.sh
# removes it.

# Script repo root (resolve regardless of where we're called from).
STAGEF_REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
export STAGEF_REPO_ROOT

# Overridable so special-build campaigns (e.g. a run against binaries
# built with non-default tokenomic constants, such as the halving test's
# -DDNAC_BLOCKS_PER_YEAR build) can point the harness at their binaries
# without touching the default build tree.
STAGEF_NODUS_BIN="${STAGEF_NODUS_BIN:-$STAGEF_REPO_ROOT/nodus/build/nodus-server}"
STAGEF_DNACLI_BIN="${STAGEF_DNACLI_BIN:-$STAGEF_REPO_ROOT/messenger/build/cli/dna-connect-cli}"
# 4001 plan 4.4: nodus-cli goes through tools/stagef_nodus_cli.sh, which adds
# the harness node's `--pin <nodus.fp>` and `--chain-id <v2_chain_id>` (the 4001
# session needs both). STAGEF_NODUSCLI_BIN keeps its meaning for the caller —
# the nodus-cli binary to run (default: the build tree's) — and is captured as
# STAGEF_NODUSCLI_REAL; afterwards STAGEF_NODUSCLI_BIN names the wrapper, which
# every scenario already uses. Sourcing again (a child scenario) keeps the
# captured binary.
_stagef_cli_wrap="$STAGEF_REPO_ROOT/nodus/tests/integration/stagef/tools/stagef_nodus_cli.sh"
if [ "${STAGEF_NODUSCLI_BIN:-}" != "$_stagef_cli_wrap" ]; then
    STAGEF_NODUSCLI_REAL="${STAGEF_NODUSCLI_BIN:-$STAGEF_REPO_ROOT/nodus/build/nodus-cli}"
fi
STAGEF_NODUSCLI_REAL="${STAGEF_NODUSCLI_REAL:-$STAGEF_REPO_ROOT/nodus/build/nodus-cli}"
STAGEF_NODUSCLI_BIN="$_stagef_cli_wrap"
export STAGEF_NODUSCLI_REAL
# Split S3 — the external witness binary (read only in a split mode,
# STAGEF_MODE below). Default: the same build directory as the default
# STAGEF_NODUS_BIN. Decision 2026-10-01-nodus-component-split.md item 23:
# a split / mixed run uses nodus-server and nodus-witness from the SAME
# build — point both at one tree.
STAGEF_NODUSWITNESS_BIN="${STAGEF_NODUSWITNESS_BIN:-$STAGEF_REPO_ROOT/nodus/build/nodus-witness}"
# Split S5b — the external storage binary (read only in a storage-split
# mode, splits / mixeds below). Same rule: the SAME build as
# STAGEF_NODUS_BIN (decision item 23).
STAGEF_NODUSSTORAGE_BIN="${STAGEF_NODUSSTORAGE_BIN:-$STAGEF_REPO_ROOT/nodus/build/nodus-storage}"
# Split S6 — the core binary of a three-process node (read only in the
# `split` / `mixed` modes below). Same rule: the SAME build as
# STAGEF_NODUS_BIN (decision item 23). nodus-core has no
# --derive-v2-genesis (it links no witness object), so the derivation
# one-shot keeps using STAGEF_NODUS_BIN in every mode.
STAGEF_NODUSCORE_BIN="${STAGEF_NODUSCORE_BIN:-$STAGEF_REPO_ROOT/nodus/build/nodus-core}"
export STAGEF_NODUS_BIN STAGEF_DNACLI_BIN STAGEF_NODUSCLI_BIN STAGEF_NODUSWITNESS_BIN
export STAGEF_NODUSSTORAGE_BIN STAGEF_NODUSCORE_BIN

# Harness mode (decision 2026-10-01-nodus-component-split.md item 15:
# combined / split / mixed before any split deploy; item 22: witness
# first; item 23: mixed = the SAME build's combined binary):
#   combined  (default) every node is one nodus-server — today's harness,
#             unchanged.
#   splitw    every node is nodus-server --witness-external (core + DHT)
#             PLUS a nodus-witness process (consensus, the witness port).
#             This is item 15's "split" at the witness-only stage (split
#             S3), not the later three-process split.
#   mixedw    nodes 1..STAGEF_MIXEDW_SPLIT_NODES (3) as in splitw, the rest
#             combined — both from the same build (item 23), NOT the
#             previous release.
#   splits    (split S5b) every node is nodus-server --storage-external
#             (core + the witness in-process) PLUS a nodus-storage process
#             (the DHT: dht.db, routing table, replication).
#             The storage-only split, by the same naming as splitw.
#   mixeds    nodes 1..STAGEF_MIXEDS_SPLIT_NODES (3) as in splits, the rest
#             combined — same build (item 23).
#   split     (split S6 — item 15's "split") every node is THREE processes:
#             nodus-core --storage-external --witness-external (UDP 4000,
#             client sessions, 4002, cluster, presence, circuits, the
#             partial-wipe gate, identity creation) PLUS nodus-storage PLUS
#             nodus-witness.
#   mixed     (split S6 — item 15's "mixed") nodes 1..STAGEF_MIXED_SPLIT_NODES
#             (3) as in split, the rest combined nodus-server — same build
#             (item 23), NOT the previous release.
# In split / mixed BOTH predicates below (stagef_node_is_split for the
# witness, stagef_node_is_storage_split for the storage) are true for a
# split node, and stagef_node_core_bin names nodus-core for it.
# Read by stagef_up_v2.sh at bring-up, which records it in
# $BASE_DIR/stagef_mode; every later script asks stagef_mode, which
# prefers that recorded value, so a scenario run from a shell without
# STAGEF_MODE exported still sees the mode the cluster was born in.
STAGEF_MODE="${STAGEF_MODE:-combined}"
STAGEF_MIXEDW_SPLIT_NODES=3
STAGEF_MIXEDS_SPLIT_NODES=3
STAGEF_MIXED_SPLIT_NODES=3
export STAGEF_MODE STAGEF_MIXEDW_SPLIT_NODES STAGEF_MIXEDS_SPLIT_NODES
export STAGEF_MIXED_SPLIT_NODES

# Pointer file — stagef_up_v2.sh writes, stagef_down.sh reads+removes.
# Overridable ONLY so the hermetic bring-up test (tests/test_up_v2_birth.sh,
# which runs stagef_up_v2.sh against a stub server) cannot touch a real
# run's pointer; every harness run leaves it unset, which is the old line.
STAGEF_POINTER="${STAGEF_POINTER:-/tmp/stagef_current}"
export STAGEF_POINTER

# BASE_DIR is either passed in as env (when stagef_up_v2.sh creates it)
# or read from the pointer file (when a later script is invoked).
if [ -z "${BASE_DIR:-}" ]; then
    if [ -f "$STAGEF_POINTER" ]; then
        BASE_DIR="$(cat "$STAGEF_POINTER")"
    fi
fi
export BASE_DIR

# Per-node port layout. 10-stride starting at 14000, caps under
# 65535 even with committee_size=21 (worst case port 14204).
# node 1: 14000-14004, node 2: 14010-14014, ..., node 7: 14060-14064.
stagef_udp_port()      { echo "$(( 14000 + ( $1 - 1 ) * 10 + 0 ))"; }
stagef_tcp_port()      { echo "$(( 14000 + ( $1 - 1 ) * 10 + 1 ))"; }
stagef_peer_port()     { echo "$(( 14000 + ( $1 - 1 ) * 10 + 2 ))"; }
stagef_chan_port()     { echo "$(( 14000 + ( $1 - 1 ) * 10 + 3 ))"; }
stagef_witness_port()  { echo "$(( 14000 + ( $1 - 1 ) * 10 + 4 ))"; }

# STAGEF_DISTINCT_IPS=1 — every node has an address of its own,
# 127.0.0.(10+N), instead of 127.0.0.1 for all, and "allow_duplicate_ip" is
# false: the address rules of port 4004 run as in production (only
# addr_book_strict stays off, loopback is not routable). Needed by
# test_light_storage.sh: the reachability check opens one window per address,
# so seven checkers on one address cannot answer. How: the node listens on
# 0.0.0.0 (127.0.0.1:<port> still reaches it, every script goes on unchanged),
# announces its address ("external_ip", written into a per-node copy of the
# config by stagef_node_config), and its outgoing TCP connections leave from it
# (tools/stagef_src_ip.c, preloaded). A line "<ip>:<port>" in
# $BASE_DIR/node<N>/blocked_addr makes that port a closed one for node N (no
# root, no firewall rule; read at every connect). Combined mode only. Read at every start;
# a cluster can be restarted from one to the other (rewrite nodus.json and
# network.json with every node down).
#
# STAGEF_PUBLIC_IPS=1 — the same with addresses that count as public,
# 203.0.113.(10+N) (a documentation network, RFC 5737), and "addr_book_strict"
# TRUE: no address rule of port 4004 is off any more. The addresses exist only
# on the loopback of a network namespace of the run's own
# (tools/light_storage_netns.sh adds them); without it nothing starts. What
# STAGEF_DISTINCT_IPS cannot show: with addr_book_strict off the reachability
# check of nodus 0.27.2 worked here and was refused by every live node.
stagef_public_ips() { [ "${STAGEF_PUBLIC_IPS:-0}" = 1 ]; }
stagef_distinct_ips() { [ "${STAGEF_DISTINCT_IPS:-0}" = 1 ] || stagef_public_ips; }
stagef_ip_prefix() { if stagef_public_ips; then echo 203.0.113.; else echo 127.0.0.; fi; }
stagef_node_ip() {
    if stagef_distinct_ips; then echo "$(stagef_ip_prefix)$(( 10 + $1 ))"; else echo 127.0.0.1; fi
}
# the address of the node that has this 4004 port
stagef_ip_of_witness_port() { stagef_node_ip "$(( ( $1 - 14004 ) / 10 + 1 ))"; }
# the preload library, built once per BASE_DIR and again when its source is
# newer (a BASE_DIR copied from a saved chain brings the library of that day)
stagef_src_ip_lib() {
    local so="$BASE_DIR/stagef_src_ip.so" src
    src="$STAGEF_REPO_ROOT/nodus/tests/integration/stagef/tools/stagef_src_ip.c"
    if [ ! -s "$so" ] || [ "$src" -nt "$so" ]; then
        cc -shared -fPIC -O1 -o "$so.tmp.$$" "$src" -ldl && mv -f "$so.tmp.$$" "$so" \
            || { echo "[FAIL] stagef_src_ip_lib: cannot build $src" >&2; return 1; }
    fi
    echo "$so"
}

# Committee size. The genesis derivation accepts exactly DNAC_COMMITTEE_SIZE
# validators (7 in production). Keeping parity with production makes the
# harness catch bugs that only show up at 7-node quorum geometry (5-of-7).
# Another value works only with binaries built with that same size:
# stagef_net.sh builds them and sets this (README "A larger network").
STAGEF_COMMITTEE_SIZE="${STAGEF_COMMITTEE_SIZE:-7}"
export STAGEF_COMMITTEE_SIZE

# Timing constants — mirror dnac.h so tests can compute expected
# boundaries parametrically instead of hardcoding literals. When tuning
# the production constants these defaults MUST be updated in lockstep.
#   EPOCH_LENGTH             — committee rotation + settlement cadence
#   CC_GRACE_SAFETY          — chain_config_tx grace for safety params
#   CC_GRACE_ERGONOMIC       — chain_config_tx grace for ergonomic params
# STAGEF_EPOCH_LENGTH can be overridden at bring-up for local smoke
# runs that need faster epoch boundaries (e.g. 10–20 blocks).
STAGEF_EPOCH_LENGTH="${STAGEF_EPOCH_LENGTH:-720}"
STAGEF_CC_GRACE_SAFETY="${STAGEF_CC_GRACE_SAFETY:-17280}"
STAGEF_CC_GRACE_ERGONOMIC="${STAGEF_CC_GRACE_ERGONOMIC:-720}"
export STAGEF_EPOCH_LENGTH STAGEF_CC_GRACE_SAFETY STAGEF_CC_GRACE_ERGONOMIC

stagef_node_dir() {
    # $1 = node index 1..STAGEF_COMMITTEE_SIZE
    echo "$BASE_DIR/node$1"
}

stagef_node_chain_db() {
    # Returns path to the active witness_*.db (largest non-empty file).
    #
    # Stub files of size 0 may appear alongside the real chain DB —
    # observed 2026-05-03 when a chain_id never seen in nodus.log was
    # touched on all 7 nodes within 36 ms (likely halt-recovery / orphan
    # chain_id sqlite3_open path). When sorted alphabetically those
    # stubs can shadow the real chain and surface as "no such table"
    # SQL errors in tests. Filter them out and pick the live DB.
    local node_data="$BASE_DIR/node$1/data"
    local found
    found=$(ls -S "$node_data"/witness_*.db 2>/dev/null | head -1 || true)
    if [ -n "$found" ] && [ ! -s "$found" ]; then
        found=""
    fi
    echo "$found"
}

stagef_user_home() { echo "$BASE_DIR/user"; }

# ──────────────────────────────────────────────────────────────────────
# SPLIT S3 — HARNESS MODES (STAGEF_MODE, above)
#
# In a split node the witness lines (`chain role: COMETBFT`, `cometbft
# startup table built`, `cometbft lane LIVE`, `p2p on … persistent
# peer(s)`, `completed ABCI handshake`, `ABCI replay blocks`, every
# CMT_FAULT) are printed by nodus-witness into node<N>/witness.log, not by
# nodus-server into node<N>/nodus.log. Every read of a witness line goes
# through stagef_node_log, which picks the right file; in combined mode it
# returns node<N>/nodus.log, exactly the path every caller used before.
# ──────────────────────────────────────────────────────────────────────

# stagef_mode — the active cluster's mode: the value stagef_up_v2.sh
# recorded in $BASE_DIR/stagef_mode when that file exists, else
# $STAGEF_MODE (default combined).
stagef_mode() {
    local m=""
    if [ -n "${BASE_DIR:-}" ] && [ -f "$BASE_DIR/stagef_mode" ]; then
        m="$(cat "$BASE_DIR/stagef_mode" 2>/dev/null || true)"
    fi
    echo "${m:-${STAGEF_MODE:-combined}}"
}

# stagef_node_is_split N — 0 if node N's WITNESS runs as its own
# nodus-witness process in the active mode (splitw / mixedw: beside
# nodus-server --witness-external; split / mixed: beside nodus-core),
# 1 otherwise.
stagef_node_is_split() {
    case "$(stagef_mode)" in
        splitw|split) return 0 ;;
        mixedw) [ "$1" -le "$STAGEF_MIXEDW_SPLIT_NODES" ] ;;
        mixed)  [ "$1" -le "$STAGEF_MIXED_SPLIT_NODES" ] ;;
        *)      return 1 ;;
    esac
}

# stagef_node_is_full_split N — 0 if node N is THREE processes in the
# active mode (split S6: split / mixed — nodus-core + nodus-storage +
# nodus-witness), 1 otherwise.
stagef_node_is_full_split() {
    case "$(stagef_mode)" in
        split) return 0 ;;
        mixed) [ "$1" -le "$STAGEF_MIXED_SPLIT_NODES" ] ;;
        *)     return 1 ;;
    esac
}

# stagef_node_witness_log N — where node N's nodus-witness writes (split
# node only; the file does not exist for a combined node).
stagef_node_witness_log() { echo "$BASE_DIR/node$1/witness.log"; }

# stagef_node_log N — the log that carries node N's WITNESS lines:
# witness.log for a split node, nodus.log otherwise.
stagef_node_log() {
    if stagef_node_is_split "$1"; then
        stagef_node_witness_log "$1"
    else
        echo "$BASE_DIR/node$1/nodus.log"
    fi
}

# stagef_node_witness_pid N — the pid of node N's nodus-witness process
# (split node only): a process whose command line names node N's data
# directory AND whose executable is STAGEF_NODUSWITNESS_BIN (the
# /proc/<pid>/exe check test_cmt_hf1_gas_upgrade.sh's node_pid uses), so
# node N's nodus-server — same data directory — is never picked. The
# scenario must therefore see the SAME STAGEF_NODUSWITNESS_BIN the
# bring-up used. Prints nothing and returns 1 when there is none.
stagef_node_witness_pid() {
    local want pid
    want="$(readlink -f "$STAGEF_NODUSWITNESS_BIN" 2>/dev/null || echo "$STAGEF_NODUSWITNESS_BIN")"
    for pid in $(pgrep -f -- "$BASE_DIR/node$1/data( |\$)" || true); do
        if [ "$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)" = "$want" ]; then
            echo "$pid"
            return 0
        fi
    done
    return 1
}

# stagef_node_is_storage_split N — 0 if node N's DHT / STORAGE runs as its
# own nodus-storage process in the active mode (split S5b splits / mixeds:
# beside nodus-server --storage-external; split S6 split / mixed: beside
# nodus-core), 1 otherwise. Independent of stagef_node_is_split (witness):
# in split / mixed BOTH are true for a split node — a caller that needs
# "exactly one external half" asks both.
stagef_node_is_storage_split() {
    case "$(stagef_mode)" in
        splits|split) return 0 ;;
        mixeds) [ "$1" -le "$STAGEF_MIXEDS_SPLIT_NODES" ] ;;
        mixed)  [ "$1" -le "$STAGEF_MIXED_SPLIT_NODES" ] ;;
        *)      return 1 ;;
    esac
}

# stagef_node_storage_log N — where node N's nodus-storage writes
# (storage-split node only).
stagef_node_storage_log() { echo "$BASE_DIR/node$1/storage.log"; }

# stagef_node_storage_pid N — the pid of node N's nodus-storage process
# (storage-split node only): a process whose command line names node N's
# data directory AND whose executable is STAGEF_NODUSSTORAGE_BIN, so node
# N's nodus-server — same data directory — is never picked. Prints
# nothing and returns 1 when there is none.
stagef_node_storage_pid() {
    local want pid
    want="$(readlink -f "$STAGEF_NODUSSTORAGE_BIN" 2>/dev/null || echo "$STAGEF_NODUSSTORAGE_BIN")"
    for pid in $(pgrep -f -- "$BASE_DIR/node$1/data( |\$)" || true); do
        if [ "$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)" = "$want" ]; then
            echo "$pid"
            return 0
        fi
    done
    return 1
}

# stagef_node_core_bin N — the binary that is node N's CORE in the active
# mode: STAGEF_NODUSCORE_BIN for a three-process node (split, mixed 1-3),
# STAGEF_NODUS_BIN otherwise (combined, splitw, mixedw, splits, mixeds,
# mixed 4-7).
stagef_node_core_bin() {
    if stagef_node_is_full_split "$1"; then
        echo "$STAGEF_NODUSCORE_BIN"
    else
        echo "$STAGEF_NODUS_BIN"
    fi
}

# stagef_node_core_pid N — the pid of node N's core process (nodus-core in
# a three-process node, nodus-server otherwise — stagef_node_core_bin): the
# ONE process whose command line names node N's data directory AND whose
# executable is that binary — never node N's nodus-witness or
# nodus-storage, which share that data directory. Deterministic in every
# mode (no `head -1` over pgrep order). Prints nothing and returns 1 when
# there is none, or more than one (ambiguous — the caller must not guess).
# A zombie never matches (its command line is empty and /proc/<pid>/exe no
# longer resolves).
stagef_node_core_pid() {
    local want pid found="" bin
    bin="$(stagef_node_core_bin "$1")"
    want="$(readlink -f "$bin" 2>/dev/null || echo "$bin")"
    for pid in $(pgrep -f -- "$BASE_DIR/node$1/data( |\$)" || true); do
        if [ "$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)" = "$want" ]; then
            [ -z "$found" ] || return 1
            found="$pid"
        fi
    done
    [ -n "$found" ] || return 1
    echo "$found"
}

# stagef_spawn_storage N [>> append] — start node N's nodus-storage with
# the bring-up's arguments (stagef_up_v2.sh section 4c), appending to its
# storage.log, and print its pid. The caller records the pid in pids.txt.
# `--storage-external` on the command line, as for the core (the
# misconfiguration guard: nodus-storage refuses without it). Config:
# stagef_node_config (node N's own nodus.json when it has one, else the
# shared file).
stagef_spawn_storage() {
    local n="$1" nd seeds m
    nd="$(stagef_node_dir "$n")"
    seeds=""
    for m in $(seq 1 "${STAGEF_COMMITTEE_SIZE:-7}"); do
        seeds="$seeds -s 127.0.0.1:$(stagef_udp_port "$m")"
    done
    # shellcheck disable=SC2086
    "$STAGEF_NODUSSTORAGE_BIN" -c "$(stagef_node_config "$n")" --storage-external -b 127.0.0.1 \
        -u "$(stagef_udp_port "$n")" -t "$(stagef_tcp_port "$n")" \
        -p "$(stagef_peer_port "$n")" -C "$(stagef_chan_port "$n")" \
        -W "$(stagef_witness_port "$n")" \
        -i "$nd/identity" -d "$nd/data" $seeds \
        >> "$(stagef_node_storage_log "$n")" 2>&1 &
    echo $!
}

# ──────────────────────────────────────────────────────────────────────
# SPLIT S6 — SPAWN / STOP PRIMITIVES (every mode)
#
# A scenario that starts or stops a node itself uses these, never a bare
# "$STAGEF_NODUS_BIN" line or `pgrep … | head -1`: in a split mode one node
# is two or three processes sharing one data directory, and a bare
# nodus-server on a split node's data directory is a COMBINED server — a
# second DHT and a second witness on that node's databases.
# ──────────────────────────────────────────────────────────────────────

# stagef_node_core_flags N — the `--*-external` flags node N's core takes in
# the active mode (none for a combined node). Command line only, never a
# nodus.json key: that one file is also read by the derive ceremony, by
# every combined node and by every restart, none of which may run external.
stagef_node_core_flags() {
    local f=""
    stagef_node_is_storage_split "$1" && f="$f --storage-external"
    stagef_node_is_split "$1" && f="$f --witness-external"
    echo "${f# }"
}

# stagef_core_cmd N [CONFIG] — sets the array STAGEF_CMD to node N's core
# command: its binary (stagef_node_core_bin), `-c CONFIG` when CONFIG is
# given, the mode's flags, the node's ports, identity and data directory.
# No seeds, no log redirection: the caller adds what it needs (seeds and
# extra options after "${STAGEF_CMD[@]}", its own log). The ONE place the
# core's argv is built — identity generation (stagef_up_v2.sh, before
# nodus.json exists, so no CONFIG), stagef_spawn_core, and
# test_v2_partial_wipe.sh's core-only try_boot.
# A CONFIG equal to the shared $BASE_DIR/nodus.json is resolved through
# stagef_node_config (node N's own $BASE_DIR/node<N>/nodus.json when one
# exists — block pruning harness, test_cmt_prune.sh); with no per-node
# file it is the same string, so the argv is exactly what it was before.
stagef_core_cmd() {
    local n="$1" cfg="${2:-}" nd fl
    nd="$(stagef_node_dir "$n")"
    [ "$cfg" = "$BASE_DIR/nodus.json" ] && { cfg="$(stagef_node_config "$n")" || return 1; }
    STAGEF_CMD=("$(stagef_node_core_bin "$n")")
    [ -n "$cfg" ] && STAGEF_CMD+=(-c "$cfg")
    fl="$(stagef_node_core_flags "$n")"
    # shellcheck disable=SC2206
    [ -n "$fl" ] && STAGEF_CMD+=($fl)
    STAGEF_CMD+=(-b 127.0.0.1
        -u "$(stagef_udp_port "$n")" -t "$(stagef_tcp_port "$n")"
        -p "$(stagef_peer_port "$n")" -C "$(stagef_chan_port "$n")"
        -W "$(stagef_witness_port "$n")"
        -i "$nd/identity" -d "$nd/data")
    if stagef_distinct_ips; then
        local i so
        so="$(stagef_src_ip_lib)" || return 1
        for i in "${!STAGEF_CMD[@]}"; do
            [ "${STAGEF_CMD[$i]}" = -b ] && STAGEF_CMD[$(( i + 1 ))]=0.0.0.0
        done
        STAGEF_CMD=(env "LD_PRELOAD=$so" "STAGEF_SRC_IP=$(stagef_node_ip "$n")"
            "STAGEF_BLOCK_FILE=$nd/blocked_addr"
            "NODUS_FAULT_STFETCH_NOT_HELD=$nd/fetch_not_held" "${STAGEF_CMD[@]}")
    fi
}

# stagef_seed_args — the -s list of all STAGEF_COMMITTEE_SIZE nodes' UDP
# ports (the DHT seeds every spawn passes).
stagef_seed_args() {
    local m s=""
    for m in $(seq 1 "${STAGEF_COMMITTEE_SIZE:-7}"); do
        s="$s -s 127.0.0.1:$(stagef_udp_port "$m")"
    done
    echo "${s# }"
}

# stagef_spawn_core N [EXTRA…] — start node N's core (stagef_core_cmd with
# $BASE_DIR/nodus.json — node N's own config instead when it has one,
# stagef_node_config — the seeds, then EXTRA), APPENDING to its nodus.log,
# and print its pid. The caller records the pid in pids.txt.
stagef_spawn_core() {
    local n="$1"; shift
    stagef_core_cmd "$n" "$BASE_DIR/nodus.json"
    # shellcheck disable=SC2046
    "${STAGEF_CMD[@]}" $(stagef_seed_args) "$@" \
        >> "$(stagef_node_dir "$n")/nodus.log" 2>&1 &
    echo $!
}

# stagef_spawn_witness N [EXTRA…] — start node N's nodus-witness (split
# node only) with the bring-up's arguments, `--witness-external` included
# (nodus-witness refuses to start without it), then EXTRA, APPENDING to its
# witness.log, and print its pid. The identity must already exist:
# nodus-witness only reads it (decision item 10). Config: stagef_node_config
# (node N's own nodus.json when it has one, else the shared file).
# With an address per node (stagef_distinct_ips) it gets the same surroundings
# as the core (stagef_core_cmd): port 4004 is this program's.
stagef_spawn_witness() {
    local n="$1" nd so bind=127.0.0.1; local -a pre=(); shift
    nd="$(stagef_node_dir "$n")"
    if stagef_distinct_ips; then
        so="$(stagef_src_ip_lib)" || return 1
        bind=0.0.0.0
        pre=(env "LD_PRELOAD=$so" "STAGEF_SRC_IP=$(stagef_node_ip "$n")"
            "STAGEF_BLOCK_FILE=$nd/blocked_addr"
            "NODUS_FAULT_STFETCH_NOT_HELD=$nd/fetch_not_held")
    fi
    # shellcheck disable=SC2046
    "${pre[@]}" "$STAGEF_NODUSWITNESS_BIN" -c "$(stagef_node_config "$n")" --witness-external -b "$bind" \
        -u "$(stagef_udp_port "$n")" -t "$(stagef_tcp_port "$n")" \
        -p "$(stagef_peer_port "$n")" -C "$(stagef_chan_port "$n")" \
        -W "$(stagef_witness_port "$n")" \
        -i "$nd/identity" -d "$nd/data" $(stagef_seed_args) "$@" \
        >> "$(stagef_node_witness_log "$n")" 2>&1 &
    echo $!
}

# stagef_spawn_node N [EXTRA…] — FOR SCENARIOS: start every process of node
# N in the active mode — the core, then (split node) its nodus-witness,
# then (storage-split node) its nodus-storage — append EVERY pid to
# pids.txt, and wait (attempt-bounded, 60 x 0.5 s, the bring-up's bound)
# for the core's client port to listen. EXTRA goes to the process that
# runs the witness: nodus-witness on a split node, the core otherwise —
# `--v2-genesis-pin` is a witness option (nodus_witness_v2_join.c reads it;
# nodus-core parses and ignores it). The identity must already exist (a
# scenario restarts a node that ran before). Sets STAGEF_NODE_PIDS to the
# started pids ("core witness storage" order, the ones that apply).
#
# After the client port, the node's OTHER processes must be up too, each
# attempt-bounded with the bring-up's own bounds (stagef_up_v2.sh), never
# a bare sleep, and each wait broken early when its process has exited:
#   - witness-split node: nodus-witness printed a NEW `Nodus witness v…
#     running` line (90 x 1 s, the bring-up's witness-line bound), then
#     <data>/witness.sock exists (40 x 0.25 s);
#   - storage-split node: nodus-storage printed a NEW `Nodus storage v…
#     running` line (60 x 1 s, the bring-up's storage bound), then
#     <data>/storage.sock exists (40 x 0.25 s).
# NEW = in the bytes the log gained after this spawn (its size is taken
# before the process starts): witness.log / storage.log are appended to,
# and the previous run's running line is still in them. The socket is
# checked only AFTER the new running line — both binaries print it after
# their listen (nodus-witness.c, nodus-storage.c), and nodus_tcp unlinks
# and re-creates a stale socket file, so `-S` alone could be the dead
# process's file. Finally every started pid must still be alive.
#
# Returns 1 (after starting what it could, with a [FAIL] line and the
# tail of the right log on stderr) if any of that fails; 0 otherwise.
stagef_spawn_node() {
    local n="$1" cp wp="" sp="" tcp ok=0 nd wlog slog woff=0 soff=0 p plog; shift
    nd="$(stagef_node_dir "$n")"
    wlog="$(stagef_node_witness_log "$n")"
    slog="$(stagef_node_storage_log "$n")"
    if stagef_node_is_split "$n"; then
        woff=$(stat -c %s "$wlog" 2>/dev/null || echo 0)
    fi
    if stagef_node_is_storage_split "$n"; then
        soff=$(stat -c %s "$slog" 2>/dev/null || echo 0)
    fi
    STAGEF_NODE_PIDS=""
    if stagef_node_is_split "$n"; then
        cp=$(stagef_spawn_core "$n")
    else
        cp=$(stagef_spawn_core "$n" "$@")
    fi
    echo "$cp" >> "$BASE_DIR/pids.txt"
    STAGEF_NODE_PIDS="$cp"
    if stagef_node_is_split "$n"; then
        wp=$(stagef_spawn_witness "$n" "$@")
        echo "$wp" >> "$BASE_DIR/pids.txt"
        STAGEF_NODE_PIDS="$STAGEF_NODE_PIDS $wp"
    fi
    if stagef_node_is_storage_split "$n"; then
        sp=$(stagef_spawn_storage "$n")
        echo "$sp" >> "$BASE_DIR/pids.txt"
        STAGEF_NODE_PIDS="$STAGEF_NODE_PIDS $sp"
    fi
    tcp=$(stagef_tcp_port "$n")
    for _ in $(seq 1 60); do
        if ss -lt 2>/dev/null | grep -Eq "[:.]${tcp}\\b"; then ok=1; break; fi
        sleep 0.5
    done
    if [ "$ok" != 1 ]; then
        echo "[FAIL] node$n: the core (pid $cp) never listened on its client port $tcp" >&2
        tail -10 "$nd/nodus.log" >&2
        return 1
    fi
    if [ -n "$wp" ]; then
        _stagef_wait_up "$n" nodus-witness "$wp" "$wlog" "$woff" \
            'Nodus witness v.* running' 90 "$nd/data/witness.sock" || return 1
    fi
    if [ -n "$sp" ]; then
        _stagef_wait_up "$n" nodus-storage "$sp" "$slog" "$soff" \
            'Nodus storage v.* running' 60 "$nd/data/storage.sock" || return 1
    fi
    for p in $STAGEF_NODE_PIDS; do
        _stagef_pid_gone "$p" || continue
        case "$p" in
            "$wp") plog="$wlog" ;;
            "$sp") plog="$slog" ;;
            *)     plog="$nd/nodus.log" ;;
        esac
        echo "[FAIL] node$n: pid $p (started by this spawn) is no longer running" >&2
        tail -10 "$plog" >&2
        return 1
    done
    return 0
}

# _stagef_wait_up N NAME PID LOG OFFSET PATTERN ATTEMPTS SOCK — for
# stagef_spawn_node: wait (ATTEMPTS x 1 s, broken early when PID exits) for
# PATTERN in the bytes LOG gained after OFFSET, then (40 x 0.25 s) for the
# Unix socket SOCK. Returns 1 with a [FAIL] line and LOG's tail on stderr.
_stagef_wait_up() {
    local n="$1" name="$2" pid="$3" log="$4" off="$5" pat="$6" att="$7" sock="$8"
    local up=0 sock_ok=0
    for _ in $(seq 1 "$att"); do
        # No pipe into `grep -q`: under a scenario's `set -o pipefail` the
        # SIGPIPE tail takes when grep stops early would fail the test on a
        # MATCH once the new bytes outgrow the pipe buffer.
        if grep -q -- "$pat" < <(tail -c +"$(( off + 1 ))" "$log" 2>/dev/null); then
            up=1; break
        fi
        _stagef_pid_gone "$pid" && break
        sleep 1
    done
    if [ "$up" != 1 ]; then
        # (A process that printed the line and exited right after is
        # caught by stagef_spawn_node's final liveness check.)
        if _stagef_pid_gone "$pid"; then
            echo "[FAIL] node$n: its $name (pid $pid) exited before printing a new running line" >&2
        else
            echo "[FAIL] node$n: its $name (pid $pid) printed no new running line within $att attempts (1 s each)" >&2
        fi
        tail -10 "$log" >&2
        return 1
    fi
    for _ in $(seq 1 40); do
        if [ -S "$sock" ]; then sock_ok=1; break; fi
        sleep 0.25
    done
    if [ "$sock_ok" != 1 ]; then
        echo "[FAIL] node$n: its $name (pid $pid) printed its running line but there is no Unix socket at $sock" >&2
        tail -10 "$log" >&2
        return 1
    fi
    return 0
}

# stagef_node_proc_count N — how many processes node N runs in the active
# mode: 1 (its core), +1 when its witness is split, +1 when its storage is
# split — combined 1, splitw / splits 2, split 3 (mixed* per node).
stagef_node_proc_count() {
    local c=1
    stagef_node_is_split "$1" && c=$(( c + 1 ))
    stagef_node_is_storage_split "$1" && c=$(( c + 1 ))
    echo "$c"
}

# stagef_node_pids N — every running process of node N in the active mode,
# each found by its executable (stagef_node_core_pid /
# stagef_node_witness_pid / stagef_node_storage_pid — never pgrep order).
stagef_node_pids() {
    local p out=""
    p=$(stagef_node_core_pid "$1" || true); [ -n "$p" ] && out="$out $p"
    if stagef_node_is_split "$1"; then
        p=$(stagef_node_witness_pid "$1" || true); [ -n "$p" ] && out="$out $p"
    fi
    if stagef_node_is_storage_split "$1"; then
        p=$(stagef_node_storage_pid "$1" || true); [ -n "$p" ] && out="$out $p"
    fi
    echo "${out# }"
}

# _stagef_pid_gone PID — 0 when PID no longer runs (absent, or a zombie
# waiting for a parent that is not this shell).
_stagef_pid_gone() {
    kill -0 "$1" 2>/dev/null || return 0
    case "$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null || echo X)" in
        Z|X) return 0 ;;
    esac
    return 1
}

# stagef_stop_node N [SIG] — FOR SCENARIOS: send SIG (default KILL; a name
# kill(1) accepts, e.g. TERM) to every process of node N (stagef_node_pids)
# and wait until all of them have exited — attempt-bounded (30 x 0.5 s);
# a process still alive after a non-KILL signal is then SIGKILLed (said
# out loud) and waited for again (30 x 0.5 s). Only an exited process frees
# its listening sockets (a live listener's Unix socket is refused,
# nodus_tcp.c nodus_tcp_unix_listen), so a respawn must come after this.
# Never `wait`s (the pids are not this shell's children in general).
# Sets STAGEF_STOPPED_PIDS. Returns 1 when node N had no process running,
# 2 when one survived SIGKILL, 3 when every process found has exited but
# the NUMBER found differs from what node N's mode runs
# (stagef_node_proc_count: combined 1, splitw / splits 2, split 3) — a
# half-dead node (e.g. its nodus-storage had already died) is a failure
# the scenario must see, not a clean stop. 2 takes precedence over 3; what
# was found is always stopped first, so a caller that tolerates 3 never
# moves files under a live process. A core that is ambiguous (more than
# one match — stagef_node_core_pid prints nothing) counts as not found
# and is NOT signalled; the count mismatch reports it.
stagef_stop_node() {
    local n="$1" sig="${2:-KILL}" pids p alive="" still want cnt=0 gone=0
    pids=$(stagef_node_pids "$n")
    STAGEF_STOPPED_PIDS="$pids"
    [ -n "$pids" ] || return 1
    want=$(stagef_node_proc_count "$n")
    for p in $pids; do cnt=$(( cnt + 1 )); done
    for p in $pids; do kill -s "$sig" "$p" 2>/dev/null || true; done
    for _ in $(seq 1 30); do
        alive=""
        for p in $pids; do _stagef_pid_gone "$p" || alive="$alive $p"; done
        if [ -z "$alive" ]; then gone=1; break; fi
        sleep 0.5
    done
    if [ "$gone" != 1 ] && [ "$sig" != KILL ] && [ "$sig" != 9 ]; then
        echo "[info] node$n:${alive} did not exit on SIG$sig within 15 s — SIGKILLed"
        for p in $alive; do kill -9 "$p" 2>/dev/null || true; done
        for _ in $(seq 1 30); do
            still=""
            for p in $alive; do _stagef_pid_gone "$p" || still="$still $p"; done
            if [ -z "$still" ]; then gone=1; break; fi
            sleep 0.5
        done
        [ "$gone" = 1 ] || alive="$still"
    fi
    if [ "$gone" != 1 ]; then
        echo "[FAIL] node$n:${alive} still running after SIGKILL" >&2
        return 2
    fi
    if [ "$cnt" -ne "$want" ]; then
        echo "[FAIL] node$n: found $cnt process(es) (pids $pids) but its mode ($(stagef_mode)) runs $want — stopped what was found; the node was not whole" >&2
        return 3
    fi
    return 0
}

# stagef_split_skip_if [--reason TEXT] NODE... — for a scenario outside the
# sweep that still runs each node as ONE nodus-server process: if ANY of
# the named nodes is split in the active mode — its witness (splitw /
# mixedw / split / mixed) or its storage (splits / mixeds / split / mixed)
# in a process of its own — print the SKIP reason and exit 99 (SKIP —
# coverage that did not happen, never a pass). The default reason is the
# upgrade scenarios' (OLD/NEW binary pairs — test_p2p_stopall_nowipe.sh,
# test_cmt_hf1..hf4_*.sh): a split node would need an OLD/NEW binary
# TRIPLE, and decision 2026-10-01-nodus-component-split.md item 23 defers
# runs against an earlier build. A scenario whose reason is a different
# one passes it with --reason. Call it at the scenario's start, before any
# EXIT trap and before stagef_sentinel SETUP_OK. Does nothing in combined
# mode. (The in-sweep scenarios that start and stop nodes use
# stagef_spawn_node / stagef_stop_node instead, split S6.)
stagef_split_skip_if() {
    local n reason="split upgrade pairs deferred (decision 23)"
    if [ "${1:-}" = "--reason" ]; then
        reason="$2"; shift 2
    fi
    for n in "$@"; do
        if stagef_node_is_split "$n"; then
            echo "[SKIP] $(stagef_mode): $reason (node$n's witness is split)"
            exit 99
        fi
        if stagef_node_is_storage_split "$n"; then
            echo "[SKIP] $(stagef_mode): $reason (node$n's storage is split)"
            exit 99
        fi
    done
    return 0
}

# Wrapper: run dna-connect-cli as the test user, fully isolated.
# HOME → test-only .dna directory (no pollution of the real ~/.dna).
# DNA_NO_FALLBACK=1 → CLI skips its hardcoded production bootstrap
# list and uses ONLY the test config (stagef/README.md explains why
# this is required for consensus testing).
#
# BELT & SUSPENDERS: scrub known_nodes + preferred_node BEFORE every
# call. Some CLI code paths still add production IPs even with
# DNA_NO_FALLBACK set (auto-reconnect, RTT probe, etc.). Forcing
# Source 1 (known_nodes cache) to be empty at each call entry makes
# the CLI rebuild it from the config file alone.
stagef_dna() {
    local udna
    udna="$(stagef_user_home)/.dna"
    if [ -d "$udna" ]; then
        rm -f "${udna:?}/known_nodes" "${udna:?}/preferred_node"
    fi
    HOME="$(stagef_user_home)" DNA_NO_FALLBACK=1 "$STAGEF_DNACLI_BIN" "$@"
}

# ──────────────────────────────────────────────────────────────────────
# O15B §7 — REACHABILITY SENTINELS
#
# A scenario that dies in setup and a scenario that ran its real consensus
# assertion both exit non-zero, and before this they were indistinguishable
# in the summary. That is how five scenarios could fail for one shared
# setup reason while the suite reported five independent consensus test
# failures — and, worse, how a scenario whose setup silently degraded could
# report PASS without ever reaching the thing it exists to check.
#
# Every scenario now records how far it got. Four ordered marks:
#
#   SETUP_OK        fixtures exist: funded users, validators, whatever the
#                   scenario needs before it can do its real work.
#   TARGET_REACHED  the operation under test was actually performed.
#   ASSERT_RUN      the terminal assertion executed (it may still fail).
#   PASS            the scenario succeeded.
#
# The marks are files, so they survive the subshell each scenario runs in
# and can be read by the runner after the fact. The now-deleted legacy
# runner, `genesis_protocol.sh`, reported them per scenario and treated a
# PASS with no ASSERT_RUN as a FAILURE — a green scenario that never
# reached its assertion is not coverage, and saying so was the whole
# point. R3 W4-D FINDING, NOT FIXED HERE (out of this delta's scope,
# comments-only): `genesis_protocol_v2.sh`, the surviving Comet runner,
# reads no sentinel mark at all — the PASS-without-ASSERT_RUN conversion
# this mechanism exists for has no replacement on the Comet lane.
# ──────────────────────────────────────────────────────────────────────

# Directory holding this run's sentinel marks.
#
# RESOLVED FRESH ON EVERY CALL, from the pointer file first.
#
# The first version read `${BASE_DIR:-/tmp}`, captured when the caller
# sourced this file — and that made the whole gate INERT in a full run.
# The now-deleted legacy runner, genesis_protocol.sh, sourced this at
# script top, BEFORE Phase 2 brought the cluster up, and at that moment
# /tmp/stagef_current did not exist (the defensive stagef_down.sh removed
# it). So the runner's BASE_DIR stayed unset, the (also now-deleted)
# stagef_up.sh set its own in a CHILD process, and the runner went on
# looking in /tmp/sentinels while every scenario wrote to
# $NEW_BASE/sentinels. Every scenario read back NONE, was classified
# UNINSTRUMENTED, and the "PASS without ASSERT_RUN is a FAILURE" conversion
# could never fire. It worked only in --scenarios mode, where the pointer
# already existed at source time — which is exactly how it was tested.
# Review R3 found this.
stagef_sentinel_dir() {
    local base="${BASE_DIR:-}"
    if [ -f "$STAGEF_POINTER" ]; then
        base="$(cat "$STAGEF_POINTER" 2>/dev/null || true)"
    fi
    echo "${base:-/tmp}/sentinels"
}

# stagef_sentinel MARK  — record that this scenario reached MARK.
# The scenario name is derived from $0 so no scenario has to repeat it.
#
# The FIRST mark of a scenario TRUNCATES its file. Appending unconditionally
# meant marks accumulated across repeated `--scenarios` runs against one live
# harness: a scenario that recorded ASSERT_RUN on run 1 and skipped it on
# run 2 still showed the mark, masking precisely the regression the gate
# exists to catch (review R3). SETUP_OK is every instrumented scenario's
# first mark, so truncating on it starts each run clean.
stagef_sentinel() {
    local mark="$1"
    local name
    name="$(basename "${0:-unknown}" .sh)"
    local dir
    dir="$(stagef_sentinel_dir)"
    mkdir -p "$dir" 2>/dev/null || return 0
    if [ "$mark" = "SETUP_OK" ]; then
        printf '%s\n' "$mark" > "$dir/$name"
    else
        printf '%s\n' "$mark" >> "$dir/$name"
    fi
    return 0
}

# stagef_sentinel_has NAME MARK — 0 if scenario NAME recorded MARK.
stagef_sentinel_has() {
    local dir
    dir="$(stagef_sentinel_dir)"
    [ -f "$dir/$1" ] || return 1
    grep -qx "$2" "$dir/$1"
}

# stagef_sentinel_summary NAME — the marks NAME recorded, space separated.
stagef_sentinel_summary() {
    local dir
    dir="$(stagef_sentinel_dir)"
    if [ -f "$dir/$1" ]; then
        tr '\n' ' ' < "$dir/$1"
    else
        printf 'NONE'
    fi
}

# ──────────────────────────────────────────────────────────────────────
# Test-user helpers — for tests that need their own validator state
# without contaminating or depending on stagef_user.
# ──────────────────────────────────────────────────────────────────────

# stagef_mk_funded_user LABEL [FUND_RAW]
#   Creates a fresh identity in an isolated HOME under $BASE_DIR/tusers/,
#   funds it FUND_RAW raw DNAC from stagef_user, waits 8s for block commit.
#   Prints HOME path to stdout on success. Caller reads fp from $HOME/fp.txt.
#   Default FUND_RAW = 12M DNAC (enough for 10M STAKE + fee + buffer).
stagef_mk_funded_user() {
    local label="$1"
    local fund_raw="${2:-1200000000000000}"
    local test_home="$BASE_DIR/tusers/${label}_$$"
    mkdir -p "$test_home/.dna"
    cp "$(stagef_user_home)/.dna/config" "$test_home/.dna/config"
    # Retry identity create — back-to-back test runs sometimes hit
    # contention on keyserver publish or local KV init.
    local fp=""
    for _ in 1 2 3; do
        HOME="$test_home" DNA_NO_FALLBACK=1 "$STAGEF_DNACLI_BIN" \
            -q identity create "$label" "stagefpw" > "$test_home/create.log" 2>&1 || true
        fp=$(HOME="$test_home" DNA_NO_FALLBACK=1 "$STAGEF_DNACLI_BIN" \
            -q identity whoami 2>&1 | awk '/^Current identity:/ {print $3; exit}')
        if [ -n "$fp" ] && [ ${#fp} -ge 64 ]; then
            break
        fi
        sleep 2
    done
    if [ -z "$fp" ] || [ ${#fp} -lt 64 ]; then
        echo "[FAIL] stagef_mk_funded_user: could not create $label after retries" >&2
        tail -10 "$test_home/create.log" >&2
        return 1
    fi
    echo "$fp" > "$test_home/fp.txt"
    # Fund TX retry — CLI's commit-wait can race with cluster timing
    # in the moments after stagef_up_v2.sh returns (peer mesh still
    # settling, the round-robin proposer's round timeouts under load).
    #
    # ⚠ The CLI exit code is NOT the source of truth for commit: the
    # cluster can commit the spend AFTER the CLI's ~30 s wait expires
    # (known pattern, memory project_genesis_client_false_error — seen
    # live 2026-07-22 on the legacy lane's test_view_change_fork,
    # deleted in R3 W4: leader paused → view-change latency → CLI
    # timeout, yet the TX committed at the next height with 7/7
    # state_root identity). So after ANY failed CLI
    # attempt, poll the CHAIN (node1 witness DB, read-only) for the
    # funded UTXO before declaring failure or re-sending — this both
    # kills the false negative and avoids duplicate fund spends.
    stagef_fund_on_chain() {
        # Poll EVERY node's witness DB and succeed on the first hit —
        # a witness DB only advances via consensus commit, so any copy
        # showing the UTXO proves the chain committed it. Polling a
        # single fixed node is wrong whenever a test has PAUSED that
        # node (test_cmt_dead_proposer.sh SIGSTOPs node 2; the deleted
        # legacy test_view_change_fork paused the DERIVED epoch leader,
        # a different node on every run): the frozen replica can
        # never show a late commit, and the old node1-only check
        # reported "chain verified empty" against a stale file
        # (BUGS.md 2026-08-04, H1).
        #
        # O15B §7 — the UTXO must be SPENDABLE, not merely present.
        # Counting rows was not enough: consensus rejects a spend whose
        # input is still inside its post-UNSTAKE cooldown (Rule D,
        # nodus_witness_verify.c:730), so a funded user holding only
        # locked coins would pass this check and then fail every
        # subsequent operation with an unexplained timeout. That is
        # exactly the failure this season root-caused. The predicate is
        # now the same one consensus applies: unlock_block <= the
        # chain's current height.
        # The chain head column is `blocks.height` (see the witness schema:
        # `CREATE TABLE blocks (height INTEGER PRIMARY KEY AUTOINCREMENT, ...)`).
        # An empty result from either query is treated as "not yet", never as
        # success — a query that cannot run must not read as a confirmation.
        local owner_fp="$1" node db cnt height
        for node in 1 2 3 4 5 6 7; do
            db=$(ls "$BASE_DIR/node$node/data"/witness_*.db 2>/dev/null | head -1)
            [ -n "$db" ] || continue
            height=$(sqlite3 -readonly "$db" \
                "SELECT COALESCE(MAX(height),0) FROM blocks;" \
                2>/dev/null) || continue
            [ -n "$height" ] || continue
            cnt=$(sqlite3 -readonly "$db" \
                "SELECT COUNT(*) FROM utxo_set
                  WHERE owner = '$owner_fp'
                    AND COALESCE(unlock_block,0) <= $height;" \
                2>/dev/null) || continue
            [ -n "$cnt" ] || continue
            [ "${cnt:-0}" -ge 1 ] && return 0
        done
        return 1
    }
    fund_ok=0
    for attempt in 1 2 3; do
        if stagef_dna -q dna send "$fp" "$fund_raw" "stagef_fund_$label" \
                > "$test_home/fund.log" 2>&1; then
            # O15B §7 — A CLI SUCCESS IS NOT A COMMIT.
            #
            # This branch used to set fund_ok=1 on the exit code alone, so
            # the helper's guarantee depended on the CLI's opinion. The
            # chain is the authority in BOTH directions: a CLI failure may
            # still have committed (the pre-existing false negative this
            # code already handled), and a CLI success must still be
            # confirmed before anything is built on top of it. Confirming
            # only failures left the success path unproven.
            chain_deadline=$(( SECONDS + 45 ))
            while [ $SECONDS -lt $chain_deadline ]; do
                if stagef_fund_on_chain "$fp"; then
                    fund_ok=1
                    break
                fi
                sleep 2
            done
            [ "$fund_ok" -eq 1 ] && break
            echo "[warn] stagef_mk_funded_user: CLI reported success but no SPENDABLE UTXO appeared on chain for $label (attempt $attempt)" >&2
        fi
        # CLI said failure — ask the chain before believing it. Poll up
        # to 45 s (covers round timeout + view change + commit lag).
        chain_deadline=$(( SECONDS + 45 ))
        while [ $SECONDS -lt $chain_deadline ]; do
            if stagef_fund_on_chain "$fp"; then
                echo "[info] stagef_mk_funded_user: CLI timed out but fund TX COMMITTED on chain for $label (attempt $attempt)" >&2
                fund_ok=1
                break
            fi
            sleep 2
        done
        [ "$fund_ok" -eq 1 ] && break
        if [ "$attempt" -lt 3 ]; then
            echo "[info] stagef_mk_funded_user: fund attempt $attempt failed for $label (chain checked), retrying in 5s..." >&2
            tail -3 "$test_home/fund.log" >&2
            sleep 5
        fi
    done
    if [ "$fund_ok" -eq 0 ]; then
        echo "[FAIL] stagef_mk_funded_user: fund failed for $label after 3 attempts (chain verified empty)" >&2
        tail -10 "$test_home/fund.log" >&2
        return 1
    fi
    # O15B §7 — EXPLICIT CONFIRMATION, NOT A GUESS.
    #
    # This was `sleep 8`. A fixed sleep is a bet that the cluster is done
    # in eight seconds; it is too long when things are healthy and silently
    # wrong when they are not, and §7 forbids replacing a readiness
    # condition with a timing guess. The condition is the one that
    # actually matters — the funded UTXO is committed AND spendable — and
    # it has already been established above by stagef_fund_on_chain, so
    # this is a short bounded re-confirmation that the state is still
    # there rather than a wait for it to appear.
    fund_stable=0
    stable_deadline=$(( SECONDS + 20 ))
    while [ $SECONDS -lt $stable_deadline ]; do
        if stagef_fund_on_chain "$fp"; then fund_stable=1; break; fi
        sleep 1
    done
    if [ "$fund_stable" -eq 0 ]; then
        echo "[FAIL] stagef_mk_funded_user: funded UTXO for $label did not remain spendable on chain" >&2
        return 1
    fi

    # Sync the new user's wallet so subsequent CLI calls see the incoming
    # UTXO. Without this, the next `dna stake` fails with "Insufficient
    # funds" even though the chain has the fund TX committed.
    HOME="$test_home" DNA_NO_FALLBACK=1 "$STAGEF_DNACLI_BIN" \
        -q dna sync > "$test_home/sync.log" 2>&1 || {
        echo "[FAIL] stagef_mk_funded_user: sync failed for $label" >&2
        tail -10 "$test_home/sync.log" >&2
        return 1
    }
    echo "$test_home"
}

# stagef_dna_as TEST_HOME <CLI args>
#   Runs dna-connect-cli with HOME pointing at a test user's isolated home,
#   scrubbing the known_nodes/preferred_node cache first (same belt & braces
#   as stagef_dna).
stagef_dna_as() {
    local test_home="$1"
    shift
    rm -f "${test_home:?}/.dna/known_nodes" "${test_home:?}/.dna/preferred_node"
    HOME="$test_home" DNA_NO_FALLBACK=1 "$STAGEF_DNACLI_BIN" "$@"
}

# ──────────────────────────────────────────────────────────────────────
# R3 W4-D — the LEGACY / pre-Comet PBFT lane's committee/epoch-leader
# derivation (running_nodes, ref_db, node_view, cluster_view_max,
# log_count, node_pubkey_hex, the VSET_* wire-geometry constants,
# stagef_leader_entry) is DELETED with the closed consensus lane: its
# only readers were the legacy runner (genesis_protocol.sh, deleted) and
# test_vset_grow_shrink.sh / test_view_change_fork.sh (both deleted).
# Grepped every surviving scenario (the 11 test_cmt_*/test_v2_* scripts)
# and the other harness scripts for every one of these names — zero
# calls anywhere, only one historical comment reference
# (tests/test_cmt_dead_proposer.sh:8, outside this package's whitelist,
# not fixed — its citation of "stagef_env.sh:512" is now a stale line
# number, reported not corrected).
# ──────────────────────────────────────────────────────────────────────
# R3 W3 package C2d — COMET LANE HELPERS
#
# R3 W4-D deleted the LEGACY / pre-Comet PBFT lane's derivation that used
# to stand above this line ($pbft_state, current_view, `blocks`,
# `stagef_leader_entry`'s committee-snapshot derivation, running_nodes,
# ref_db — see the deletion note above). NONE of it applied on a
# version-3 (cometbft) chain: `pbft_state` and `current_view` are never
# written there (nodus_witness.c's `witness_post_open_gate` routes a
# version-3 chain straight into `witness_cmt_tick`, which never touches
# the legacy BFT state), and there is no per-node view or leader RANK to
# derive — cometbft's proposer is a weighted round-robin over
# accumulated priority, carried in the `cmt_state` KV blob, not a SQL
# column this harness can read.
#
# Every SURVIVING scenario must still never call stagef_fund_on_chain /
# stagef_mk_funded_user: both read the legacy `blocks.height` column to
# find the chain head (stagef_fund_on_chain, above), and a version-3
# chain never writes `blocks` — the read returns empty and the height
# gate silently never opens. Comet scenarios fund themselves from their
# OWN genesis allocation (stagef_up_v2.sh's per-node / v2user / v2pump
# leaves) instead, exactly as the existing V2 scenarios already do.
#
# ⚠ THIS FILE IS SOURCED BY EVERY SURVIVING SCENARIO.
# Nothing below runs at source time except constant assignments (the two
# Comet timing constants just below and CLI-SPEND's pump constants).
# ──────────────────────────────────────────────────────────────────────

# The two Comet timing constants this build overrides away from the
# library defaults, read directly from the node's own construction so a
# scenario's wait budget is derived from the SAME numbers the node runs
# on, never a second, hand-copied guess:
#   create_empty_blocks_interval — nodus_witness_cmt_node.c:1761
#     (`n->config.create_empty_blocks_interval = 60000 * CMT_MILLISECOND`)
#   timeout_commit                — nodus_witness_cmt_node.c:1760
#     (`n->config.timeout_commit = 4000 * CMT_MILLISECOND` — tokenomics-v3
#     P1 round 5, operator decision S-7: 5000 -> 4000, decision file §1
#     line 57's 2026-09-23 note)
# `create_empty_blocks` itself stays the library default `true`
# (shared/dnac/cmt_config.h:121) — this build does not turn it off.
#
# DELTA 1 (HISTORICAL — SUPERSEDED BY tokenomics-v3 P1, see below).
# Before P1: MEASURED FACT — STAGEF_CMT_EMPTY_INTERVAL_MS was NOT the
# observed pace, only an upper bound. Rule N attendance wrote the
# proposer's `last_signed_block` on every single block, so the global
# root changed at every height and cometbft's `needProofBlock`
# (state.go:1106-1129, ported at cmt_cs.c:1872) was TRUE at every height
# in that build — every block was a proof block, produced at the
# `timeout_commit` pace (5 000 ms at the time this was measured, now
# 4 000 ms — round 5, S-7), not the `create_empty_blocks_interval` pace:
# measured live, seven nodes committed at roughly one block per 6 s, not
# one per 60 s.
#
# tokenomics-v3 P1 (D-4): attendance is now out-of-root — a
# decided_last_commit vote credits `v2_attendance`, which is not a leg of
# any root, so an EMPTY block no longer moves `system_state_root` and
# `needProofBlock` is FALSE on an idle chain. STAGEF_CMT_EMPTY_INTERVAL_MS
# is therefore now the OBSERVED pace again, as D-4 rev 3 always specified
# — this is exactly the property `test_cmt_empty_blocks.sh` measures
# directly (>= 45 s between consecutive idle commits) rather than assumes
# from this comment. Still used below as the stall detector's budget; on
# THIS build that budget and the expected pace are the same number, which
# they were not before P1.
STAGEF_CMT_EMPTY_INTERVAL_MS=60000
STAGEF_CMT_TIMEOUT_COMMIT_MS=4000
export STAGEF_CMT_EMPTY_INTERVAL_MS STAGEF_CMT_TIMEOUT_COMMIT_MS

# stagef_cmt_tip DB — the Comet lane's tip, read from v2_blocks (the
# SAME table the pre-Comet V2 lane wrote; the Comet apply lane's block
# metadata insert is a 10-column variant of the same statement —
# nodus_witness_v2_apply.c:4805-4816). -1 on an empty or unreadable
# table, never a silent 0 that a caller could mistake for genesis.
stagef_cmt_tip() {
    local db="$1"
    sqlite3 "$db" "SELECT COALESCE(MAX(global_height),-1) FROM v2_blocks;" \
        2>/dev/null || echo -1
}

# stagef_cmt_wait_height DB TARGET [STALL_INTERVALS]
#
# Poll DB's Comet tip until it reaches TARGET. THE WAIT IS PROGRESS-
# BOUNDED, never a bare wall-clock cap on the whole call: a stall is
# declared only after STALL_INTERVALS consecutive
# create_empty_blocks_interval-lengths (60 000 ms each, by default) have
# elapsed with the height NOT increasing at all. On an idle chain a
# healthy Comet lane commits at least once per interval by construction
# (CreateEmptyBlocks=true), so "no increase for STALL_INTERVALS
# intervals" is a real stall, not an unlucky poll — the same discipline
# `pump_to_height`'s PUMP_STALL_ROUNDS applies on the legacy lane
# (README.md "never tune a timeout to make a scenario pass").
#
# Prints the final height read and returns 0 on reaching TARGET, 1 on a
# declared stall (still prints the height it stalled at, for the
# caller's diagnosis).
stagef_cmt_wait_height() {
    local db="$1" target="$2" stall_intervals="${3:-3}"
    local poll_s=5
    local stall_budget_s=$(( stall_intervals * (STAGEF_CMT_EMPTY_INTERVAL_MS / 1000) ))
    local stall_polls=$(( (stall_budget_s + poll_s - 1) / poll_s ))
    local last=-1 since=0 h
    while :; do
        h=$(stagef_cmt_tip "$db")
        [ -n "$h" ] || h=-1
        if [ "$h" -ge "$target" ]; then printf '%s\n' "$h"; return 0; fi
        if [ "$h" -gt "$last" ]; then last="$h"; since=0
        else since=$(( since + 1 )); fi
        if [ "$since" -ge "$stall_polls" ]; then printf '%s\n' "$h"; return 1; fi
        sleep "$poll_s"
    done
}

# stagef_cmt_wait_row DB SQL [STALL_INTERVALS] [MAX_HEIGHTS]
#
# DELTA 2 — WHY THIS EXISTS, MEASURED. "Wait for tip+1, then assert a
# ledger-effect row exists" is UNSOUND: a CheckTx-APPROVED transaction is
# NOT guaranteed to land in the very next block. Measured live
# (`/tmp/stagef-20260917T021735Z`, `test_v2_stake.sh` on the fixed
# server): a stake envelope was APPROVED at tip 2; its `v2_tx_index` row
# did not exist at tip 3 and was absent until tip 4 (`tx_count` per
# height: 0,0,0,1,0,0). The reference makes no promise that an admitted
# transaction is in the very next proposal — one that arrives while a
# round is already in flight (PrepareProposal for the next height
# already building, or the eventual proposer's own mempool receiving the
# gossip a tick late) lands in a LATER one. Every wait for a ledger
# effect must therefore wait for the EFFECT ITSELF, never for "one height
# past submission" — that shape (`stagef_cmt_wait_height DB $((t+1))`
# followed by a bare row read) is exactly the defect this helper
# replaces at every call site that used it.
#
# SQL is an expression whose result is a COUNT (`SELECT COUNT(*) FROM
# ...`); this polls it every 5 s until it reads > 0. The STALL bound
# reuses `stagef_cmt_tip`, the SAME stall detection
# `stagef_cmt_wait_height` uses (STALL_INTERVALS consecutive
# create_empty_blocks_interval-lengths with the CHAIN'S TIP not
# increasing at all — not the row's own count, which by definition
# cannot "increase" usefully past 1 for a single-row check). This is
# deliberate: the chain can keep committing perfectly healthy EMPTY
# blocks while the one transaction a caller is waiting on is still
# somewhere between CheckTx and inclusion, and that must not be read as
# a stall.
#
# DELTA 3 — A SECOND, INDEPENDENT BOUND WAS MISSING, MEASURED. The stall
# bound alone lets this loop wait FOREVER on a chain that keeps
# committing perfectly healthily while the specific row it is waiting
# for never appears (a dropped or mis-keyed query) — measured: the stake
# scenario sat 34 minutes at tip 347, still polling, until killed by
# hand (rc 143). MAX_HEIGHTS (default 20 — a judgment: three full
# proposer cycles at this build's 7-validator committee, not a measured
# constant) is a SECOND, independent exit: if the chain's tip has
# advanced more than MAX_HEIGHTS past the height this call STARTED at
# while the row is still absent, this returns 2 — a chain that keeps
# producing dozens of blocks without ever including the awaited
# transaction is not "still delayed", it is DROPPED, and no stall bound
# tuned for a healthy chain's own cadence can ever catch that on its
# own.
#
# Prints the CURRENT TIP on every exit (0, 1 or 2) — never the row's own
# count — so the caller can read the row's actual height on success, or
# diagnose on failure. Returns 0 on success, 1 on a declared STALL (the
# chain's tip stopped advancing), 2 on a declared HEIGHT BUDGET EXCEEDED
# (the chain kept advancing, but not with this row in it). Callers
# should give these two distinct die() messages — "chain stalled" is a
# different diagnosis from "chain healthy, transaction dropped".
#
# ⚠ NEITHER EXIT DISTINGUISHES A GENUINE DROP FROM A QUERY THAT WILL
# NEVER MATCH (e.g. a mis-keyed column — see DEFECT 1, R3 W3 delta 3,
# which is exactly how this was found: `test_v2_stake.sh` waited on a
# value that could never appear, and this budget is what turns "wait
# forever" into a bounded, diagnosable failure rather than a fix for the
# underlying mis-keying). A STALL (return 1) and a budget exceeded
# (return 2) ARE distinguished from each other; neither is distinguished
# from "the reference genuinely, silently dropped this transaction" —
# that residual is disclosed in each caller's own "how it can lie"
# section.
stagef_cmt_wait_row() {
    local db="$1" sql="$2" stall_intervals="${3:-3}" max_heights="${4:-20}"
    local poll_s=5
    local stall_budget_s=$(( stall_intervals * (STAGEF_CMT_EMPTY_INTERVAL_MS / 1000) ))
    local stall_polls=$(( (stall_budget_s + poll_s - 1) / poll_s ))
    local start_h last=-1 since=0 h cnt
    start_h=$(stagef_cmt_tip "$db")
    [ -n "$start_h" ] || start_h=-1
    while :; do
        cnt=$(sqlite3 "$db" "$sql" 2>/dev/null || echo 0)
        case "$cnt" in ''|*[!0-9]*) cnt=0 ;; esac
        if [ "$cnt" -gt 0 ]; then
            h=$(stagef_cmt_tip "$db")
            printf '%s\n' "$h"
            return 0
        fi
        h=$(stagef_cmt_tip "$db")
        [ -n "$h" ] || h=-1
        if [ "$h" -gt "$last" ]; then last="$h"; since=0
        else since=$(( since + 1 )); fi
        if [ "$since" -ge "$stall_polls" ]; then printf '%s\n' "$h"; return 1; fi
        if [ "$(( h - start_h ))" -gt "$max_heights" ]; then printf '%s\n' "$h"; return 2; fi
        sleep "$poll_s"
    done
}

# ──────────────────────────────────────────────────────────────────────
# CLI-SPEND — TRANSACTION-DRIVEN HEIGHT (the "pump")
#
# WHY. After tokenomics-v3 P1 an idle chain commits one block per
# create_empty_blocks_interval (60 s, above), so a scenario that must
# cross several epoch boundaries waited on idle production alone — the
# nodus/BUGS.md top entry records the cost (test_cmt_rule_n_retire.sh
# ≈ 40-45 min of a ≈ 64 min short-epoch sweep). `nodus-cli v2-envelope
# spend` now exists, so a scenario can drive height with REAL CORE SPEND
# transactions instead.
#
# THE FUNDER. Node STAGEF_PUMP_FUNDER_NODE's own genesis leaf (default
# node 3). stagef_up_v2.sh gives every node one leaf (100M DNAC) and no
# scenario in genesis_protocol_v2.sh's list claims node 3's (node 1's is
# claimed by test_cmt_token_create.sh as its creator's funding — never
# export FUNDER = 1) (grep of every `v2-claim` call: test_v2_claim.sh = node 2,
# test_cmt_mempool_flood.sh = nodes 4-7, test_v2_stake.sh = v2user,
# test_cmt_claim_flood.sh / test_v2_epoch_boundary.sh = the PUMP batch,
# test_cmt_empty_blocks.sh = v2probe). The PUMP identity's batch is
# deliberately NOT the funder: test_cmt_claim_flood.sh must be the one to
# claim it, in one call, or its assertion breaks.
#
# THE SPEND. Each step sends the funder's LARGEST spendable native coin
# back to itself minus the fee: exactly one input, exactly one output, no
# change, no dust. The funder's coin count therefore never grows, which
# matters because dnac_utxo lists at most 100 coins with no ORDER BY
# before its LIMIT (nodus_witness_db.c nodus_witness_utxo_by_owner) — a
# pump that minted a dust output per step would, after ~100 steps, hide
# its own change coin from the CLI's selection.
#
# ONE SPEND IN FLIGHT, EACH CONFIRMED BY ITS LEDGER EFFECT. The next spend
# is built only after the previous one's created UTXO row (utxo_set
# tx_hash = the envelope's intent_id, nodus_witness_rt_native.c
# rtn_utxo_create_eff :1463) is visible on the reference node, via
# stagef_cmt_wait_row. Chosen over "one spend per observed height"
# because (a) dnac_utxo lists COMMITTED coins only, so a second spend
# built before the first commits would select the same coin and be a
# double spend; (b) every step is proven applied, not merely admitted —
# a CheckTx-approved spend that never lands is reported (rc 2), never
# papered over by the next one.
#
# PROGRESS-BOUNDED, NEVER A BIGGER TIMEOUT. Every wait inside is
# stagef_cmt_wait_row's own two bounds (STALL_INTERVALS × 60 s with the
# tip not moving → rc 1; the awaited row absent 20 heights past its
# submission → rc 2). There is no wall-clock cap on the whole call.
# ──────────────────────────────────────────────────────────────────────

# The funder / submission nodes, and STAGEF_PUMP_FEE_RAW: the chain's fee
# FLOOR, max(DNAC_MIN_FEE_RAW, NODUS_W_BASE_TX_FEE) — both 1 000 000 raw
# (dnac/include/dnac/dnac.h:143, nodus/include/nodus/nodus_types.h:266).
# The helpers use it only as the "a coin above the fee exists" pre-check.
# A pump step does NOT pass it as --fee and does NOT compute an amount: it
# runs `--amount all`, so the CLI picks the coin AND the amount from ONE
# coin listing (nodus_v2_spend_plan: the largest eligible coin, 1 input,
# 1 output, amount = coin − fee) and pays the chain's own fee,
# max(floor, units × gas price) (nodus-cli.c v2-envelope spend usage).
# The earlier form — amount = (largest coin read from a node DATABASE) −
# fee, --fee 1000000 — read the coin and built the spend at two moments:
# when a block between them gave the funder a LARGER coin (a reward
# payout at a payout boundary), the CLI took that coin, the spend gained
# a change output (1 in / 2 out = 8886 units, × gas price 121 = 1 075 206
# raw > the fixed fee) and the CLI refused it (dev run 2026-12-12, born at
# generation 8, E=15: tip 119, payout coins at block 120).
STAGEF_PUMP_FUNDER_NODE="${STAGEF_PUMP_FUNDER_NODE:-3}"
STAGEF_PUMP_SUBMIT_NODE="${STAGEF_PUMP_SUBMIT_NODE:-1}"
STAGEF_PUMP_FEE_RAW=1000000
# PUMPED PACE, for a scenario's SKIP feasibility budget only (never a
# wait bound). JUDGMENT, NOT MEASURED on this build: one pump step costs
# at most one block interval to inclusion — measured ≈ 6 s per proof
# block at timeout_commit 5 s before P1 (the DELTA 1 note above; 4 s
# now) — plus stagef_cmt_wait_row's 5 s poll plus one CLI session
# (≈ 1 s per Kyber1024 handshake + T2 auth, test_cmt_claim_flood.sh's
# measured per-leaf reconnect pace). ≈ 12 s, rounded up to 15. At the
# harness conventions it changes no verdict: E=15 proceeds, E=720 still
# skips.
STAGEF_CMT_PUMP_BLOCK_S=15
export STAGEF_PUMP_FUNDER_NODE STAGEF_PUMP_SUBMIT_NODE STAGEF_PUMP_FEE_RAW \
       STAGEF_CMT_PUMP_BLOCK_S

stagef_pump_keys() { echo "$(stagef_node_dir "$STAGEF_PUMP_FUNDER_NODE")/identity"; }

# stagef_pump_largest DB — the funder's largest SPENDABLE native coin on
# DB (unlock_block <= DB's tip, the stake builder's and the CLI's own
# lock predicate), 0 when it holds none or the read fails.
stagef_pump_largest() {
    local db="$1" fp amt
    fp=$(cat "$(stagef_pump_keys)/nodus.fp" 2>/dev/null || true)
    [ "${#fp}" = 128 ] || { echo 0; return 0; }
    amt=$(sqlite3 "$db" \
        "SELECT COALESCE(MAX(amount),0) FROM utxo_set
          WHERE owner = '$fp' AND token_id = zeroblob(64)
            AND unlock_block <= (SELECT COALESCE(MAX(global_height),0) FROM v2_blocks);" \
        2>/dev/null || echo 0)
    case "$amt" in ''|*[!0-9]*) amt=0 ;; esac
    echo "$amt"
}

# stagef_cmt_pump_ready DB
#
# A PURE FEASIBILITY CHECK — submits nothing, changes no chain state, so
# a scenario that decides its pace with it and then SKIPs leaves nothing
# behind. Records the answer in STAGEF_PUMP_READY (1 / 0) for
# stagef_cmt_advance_to. CALL IT DIRECTLY, never inside $(...): the
# variable must land in the calling shell.
#   rc 0 / READY=1 — nodus-cli, the genesis config and the funder
#                    identity exist, AND the funder either already holds
#                    a spendable native coin above the fee on DB, or the
#                    config binds a genesis leaf to it (claimed by
#                    stagef_cmt_pump_to's first step, not here);
#   rc 1 / READY=0 — otherwise (reason on stderr).
# It cannot see whether that leaf was already claimed AND spent down by
# someone else — nothing in the sweep does that; if it ever happens the
# first pump step's claim is refused and the pump FAULTS (rc 3) loudly.
stagef_cmt_pump_ready() {
    local db="$1" keys conf fp
    STAGEF_PUMP_READY=0
    keys=$(stagef_pump_keys)
    conf="$BASE_DIR/v2_genesis.conf"
    if [ ! -x "$STAGEF_NODUSCLI_BIN" ] || [ ! -f "$conf" ] || \
       [ ! -s "$keys/nodus.pk" ] || [ ! -s "$keys/nodus.fp" ]; then
        echo "[pump] unavailable: needs $STAGEF_NODUSCLI_BIN, $conf and $keys" >&2
        return 1
    fi
    fp=$(cat "$keys/nodus.fp")
    if [ "$(stagef_pump_largest "$db")" -le "$STAGEF_PUMP_FEE_RAW" ] && \
       ! grep -q "^dest_binding = ${fp}\$" "$conf"; then
        echo "[pump] unavailable: node$STAGEF_PUMP_FUNDER_NODE holds no coin above the fee and $conf binds no leaf to it" >&2
        return 1
    fi
    STAGEF_PUMP_READY=1
    return 0
}

# stagef_consolidation_flag CLI — prints `--no-consolidation` when CLI's `v2-envelope
# spend` accepts it, nothing otherwise. Since 0.25.2 the spend planner sweeps
# the sender's small coins into an `--amount all --count 1` spend, so the
# "one input, one output" shape a scenario measures or pumps with needs the
# flag; a CLI built before the flag existed (the OLD side of an upgrade
# scenario) neither sweeps nor knows it, and an unknown option is a usage
# error — so the flag is passed only to a binary that names it in its own
# usage text (printed by a spend call with no arguments: no node is
# contacted). Used as `$(stagef_consolidation_flag "$cli")`, unquoted: empty or one word.
stagef_consolidation_flag() {
    local out
    out=$("$1" v2-envelope spend 2>&1 < /dev/null) || true
    case "$out" in
        *--no-consolidation*) printf '%s' --no-consolidation ;;
        *--no-dust-sweep*) printf '%s' --no-dust-sweep ;;  # its name before 2026-11-26
    esac
}

# stagef_pump_claim DB — claim the funder's genesis leaf (`v2-claim`,
# submitted to the submit node) and wait for the claimed coin as a
# LEDGER EFFECT: an unlocked native coin above the fee owned by the
# funder — ordinarily the 100M DNAC leaf itself. The predicate is only
# "above the fee": a tokenomics-v3 P2 PAYDAY coin (a validator's payout,
# output_index >= 400) landing in the same wait would satisfy it too;
# harmless for the pump, which spends whichever coin is largest
# (stagef_pump_largest). Prints the tip; rc 0 /
# 1 stall / 2 not included within 20 heights / 3 the claim was refused.
stagef_pump_claim() {
    local db="$1" keys conf fp port log h wrc
    keys=$(stagef_pump_keys)
    conf="$BASE_DIR/v2_genesis.conf"
    fp=$(cat "$keys/nodus.fp")
    port=$(stagef_tcp_port "$STAGEF_PUMP_SUBMIT_NODE")
    log="$BASE_DIR/pump_claim_node${STAGEF_PUMP_FUNDER_NODE}.log"
    if ! "$STAGEF_NODUSCLI_BIN" -s 127.0.0.1 -p "$port" v2-claim \
           --config "$conf" --db "$db" --keys "$keys" \
           --submit "127.0.0.1:$port" > "$log" 2>&1; then
        echo "[pump] node$STAGEF_PUMP_FUNDER_NODE's genesis-leaf claim was refused:" >&2
        cat "$log" >&2
        stagef_cmt_tip "$db"
        return 3
    fi
    h=$(stagef_cmt_wait_row "$db" \
        "SELECT COUNT(*) FROM utxo_set WHERE owner = '$fp'
           AND token_id = zeroblob(64) AND amount > $STAGEF_PUMP_FEE_RAW;") \
        && wrc=0 || wrc=$?
    if [ "$wrc" != 0 ]; then
        echo "[pump] node$STAGEF_PUMP_FUNDER_NODE's claimed coin never appeared (wait rc=$wrc, tip $h)" >&2
    else
        echo "[pump] node$STAGEF_PUMP_FUNDER_NODE's genesis leaf claimed (tip $h)" >&2
    fi
    printf '%s\n' "$h"
    return "$wrc"
}

# stagef_cmt_pump_to DB TARGET [STALL_INTERVALS]
#
# Drive DB's Comet tip to TARGET with pump spends (see the section note).
# Requires a successful stagef_cmt_pump_ready. Prints the final tip read.
#   rc 0  reached TARGET
#   rc 1  STALL — a spend's inclusion wait saw the tip stop advancing
#   rc 2  DROPPED — a CheckTx-approved spend was not included within 20
#         heights while the chain kept advancing
#   rc 3  PUMP FAULT — the funder's leaf claim was refused, no spendable
#         funder coin above the fee even after claiming, the CLI
#         refused/failed, or its output carried no intent_id (the CLI's
#         own output is echoed to stderr)
# FIRST STEP, when the funder holds no coin above the fee: claim its
# genesis leaf (stagef_pump_claim) — ONCE per call; a second shortfall
# is a fault, not another claim.
# A fault is RETURNED, never retried: the caller decides; nothing here
# falls back to idle production silently.
stagef_cmt_pump_to() {
    local db="$1" target="$2" stall="${3:-3}"
    local keys fp port h amt out intent wrc steps=0 claimed=0
    keys=$(stagef_pump_keys)
    fp=$(cat "$keys/nodus.fp" 2>/dev/null || true)
    port=$(stagef_tcp_port "$STAGEF_PUMP_SUBMIT_NODE")
    while :; do
        h=$(stagef_cmt_tip "$db")
        [ -n "$h" ] || h=-1
        if [ "$h" -ge "$target" ]; then
            echo "[pump] tip $h >= $target after $steps spend(s)" >&2
            printf '%s\n' "$h"
            return 0
        fi
        amt=$(stagef_pump_largest "$db")
        if [ "$amt" -le "$STAGEF_PUMP_FEE_RAW" ]; then
            if [ "$claimed" = 1 ]; then
                echo "[pump] node$STAGEF_PUMP_FUNDER_NODE holds no spendable native coin above the fee even after claiming its leaf" >&2
                printf '%s\n' "$h"
                return 3
            fi
            claimed=1
            h=$(stagef_pump_claim "$db") && wrc=0 || wrc=$?
            if [ "$wrc" != 0 ]; then
                printf '%s\n' "$h"
                return "$wrc"
            fi
            continue                # the claim itself may have reached TARGET
        fi
        # --amount all: 1-in/1-out, coin and amount chosen by the CLI from
        # one listing, the chain's own fee (see STAGEF_PUMP_FEE_RAW above).
        # --no-consolidation: since 0.25.2 the planner would otherwise sweep
        # the funder's small coins in.
        if ! out=$("$STAGEF_NODUSCLI_BIN" -s 127.0.0.1 -p "$port" \
                   v2-envelope spend --keys "$keys" --to "$fp" \
                   --amount all --no-consolidation \
                   --submit "127.0.0.1:$port" 2>&1); then
            echo "[pump] v2-envelope spend failed at tip $h:" >&2
            printf '%s\n' "$out" >&2
            printf '%s\n' "$h"
            return 3
        fi
        intent=$(printf '%s\n' "$out" | awk -F= '/^  intent_id=/{print $2; exit}')
        if [ "${#intent}" != 128 ]; then
            echo "[pump] the spend's output carried no intent_id:" >&2
            printf '%s\n' "$out" >&2
            printf '%s\n' "$h"
            return 3
        fi
        h=$(stagef_cmt_wait_row "$db" \
            "SELECT COUNT(*) FROM utxo_set WHERE lower(hex(tx_hash)) = '$intent';" \
            "$stall") && wrc=0 || wrc=$?
        if [ "$wrc" != 0 ]; then
            echo "[pump] spend ${intent:0:16}... not applied (wait rc=$wrc, tip $h)" >&2
            printf '%s\n' "$h"
            return "$wrc"
        fi
        steps=$(( steps + 1 ))
    done
}

# stagef_cmt_advance_to DB TARGET [STALL_INTERVALS]
#
# The one call a scenario uses for a multi-block wait: stagef_cmt_pump_to
# when STAGEF_PUMP_READY=1, stagef_cmt_wait_height (idle production)
# otherwise. Same stdout (the final tip) and rc 0 = reached; any other rc
# is the underlying helper's own (pump: 1/2/3, idle: 1).
stagef_cmt_advance_to() {
    if [ "${STAGEF_PUMP_READY:-0}" = 1 ]; then
        stagef_cmt_pump_to "$@"
    else
        stagef_cmt_wait_height "$@"
    fi
}

# stagef_voter_id PUBKEY_FILE
#
# tokenomics-v3 P1 (D-2, §C) — `v2_attendance.voter_id` is
# SHA3-512(pubkey)[0..31] (vset_wire.h:121, `nodus_chain_config_derive_
# witness_id`, nodus_witness_chain_config.c:637-652), the SAME 32-byte
# value cometbft's own address is. Hashes the RAW pubkey file bytes
# directly (never the hex text of it) with the openssl CLI, matching the
# C's one EVP SHA3-512 call over the 2592-byte key, and prints the first
# 64 hex characters (32 bytes) lowercase. No caller of this function may
# read `validators.last_signed_block` / `signed_blocks_this_epoch` —
# those columns are RETIRED (tokenomics-v3 P1, Q2 clean path); attendance
# is read from `v2_attendance` keyed by this value.
stagef_voter_id() {
    local pkfile="$1"
    openssl dgst -sha3-512 "$pkfile" 2>/dev/null | awk '{print substr($NF,1,64)}'
}

# stagef_sha3_512_hex FILE
#
# HF-6 6f-2 — the FULL SHA3-512 of FILE's raw bytes, 128 lowercase hex
# (empty on a read or openssl failure — the caller checks the length).
# Two HF-6 values are exactly this over a 2592-byte nodus.pk: a kind-1
# owner_fp (design 2026-10-03-hf5-validator-owner-stake rev 6 §1.2/§1.3:
# owner_fp = SHA3-512 of the single key — what test_hf6_edge.sh /
# test_storage_archive.sh compare; it was first written for the rotation
# scenario, deleted with ROTATE by HF-6 D1/D2, khan decision 2026-10-13-
# kurultay-18-summary.md item 1) and a key reservation's
# consensus_pk_hash (v2_consensus_keys, untagged SHA3-512(consensus
# pubkey) — nodus_witness_v2_schema.h S18 note). Same openssl call as
# stagef_voter_id, whose 32-byte prefix is the voter_id.
stagef_sha3_512_hex() {
    openssl dgst -sha3-512 "$1" 2>/dev/null | awk '{print tolower($NF)}'
}

# stagef_cmt_diff_at_floor [LABEL]
#
# R3 W3 (C2d) — THE RACE-FREE WAY TO CALL stagef_diff.sh ON THIS LANE.
#
# CreateEmptyBlocks means a Comet-lane chain keeps committing on its own
# (README.md's flipped rule #1), so comparing "each node's CURRENT
# latest block" (stagef_diff.sh's plain mode) races that ongoing
# production: seven sequential SQLite reads spanning even a fraction of
# a second can catch one node one idle block ahead of another through
# nothing but scheduling, and misreport that as divergence. This reads
# every node's tip FIRST (a value each of them has, by construction,
# ALREADY reached at read time), takes the MINIMUM as a floor, and asks
# stagef_diff.sh to compare the row AT that exact height — a target
# fixed in the past the instant it is read, immune to anything the
# chain commits afterward. Use this for EVERY Comet-lane stagef_diff.sh
# call, pre- and post-action alike; a bare call races exactly as
# described above regardless of where in a scenario it sits.
stagef_cmt_diff_at_floor() {
    local label="${1:-}"
    # DELTA 1 (verifier CLAIM 7 NOTE, CONFIRMED as a narrow false-RED-only
    # flaw) — the FIRST cut used `if [ "$floor" -lt 0 ]` to seed floor,
    # which does not distinguish "not yet seeded" from "genuinely -1": a
    # node with NO block set floor=-1, and the NEXT node's real tip then
    # OVERWROTE it unconditionally (the `elif` never fires once floor is
    # negative, since nothing there re-enters the -1 branch). Tips
    # `10, -1, 20, 30` yielded floor=20, silently forgetting the true
    # minimum of 10. An explicit `first` flag removes the ambiguity: the
    # very first tip read seeds floor unconditionally, every later one
    # only lowers it.
    local floor=-1 first=1 n h
    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        h=$(stagef_cmt_tip "$(stagef_node_chain_db "$n")")
        [ -z "$h" ] && h=-1
        if [ "$first" = 1 ]; then
            floor="$h"; first=0
        elif [ "$h" -lt "$floor" ]; then
            floor="$h"
        fi
    done
    if [ "$floor" -lt 0 ]; then
        echo "[FAIL] stagef_cmt_diff_at_floor: no node has a Comet block yet" >&2
        return 1
    fi
    bash "$(dirname "${BASH_SOURCE[0]}")/stagef_diff.sh" --at-height "$floor" "$label"
}

# ──────────────────────────────────────────────────────────────────────
# P2P-PORT F6 — THE 4004 MESH ON THE NEW STACK: network file + nodus.json
#
# The witness port (4004) is a literal port of cometbft's p2p layer
# (docs/plans/2026-09-26-p2p-port-design.md). A node dials only its
# PERSISTENT PEERS ("id@ip:port", the ID pinned — R-P2P-33); the DHT
# "nodus:pk" roster the old stack discovered peers through is deleted.
# The harness gives every node the SAME published network file
# ($BASE_DIR/network.json: "v2_genesis_pin" + "persistent_peers" — decision
# 2026-09-26-witness-port-session.md "Ağ config dosyası") through the
# "network_file" key of $BASE_DIR/nodus.json, which EVERY start and
# restart in this harness already passes with -c. A node's own entry in
# the shared list is harmless: the dial is refused as self and never
# retried (cmt_p2p_switch.c dial_outcome, ErrRejected isSelf).
#
# HARNESS-ONLY p2p settings, also in nodus.json: all nodes share
# 127.0.0.1, so "allow_duplicate_ip": true (reference config.go:601,
# "test only") and "addr_book_strict": false (loopback addresses are not
# routable under the strict rule, addrbook.go:670). A production node
# never sets either.
#
# The file is passed as a nodus.json KEY, never as `--network-file` on
# the command line: an older nodus-server (the stop-all no-wipe and HF-1
# scenarios' OLD binary) ignores an unknown JSON key but REFUSES an
# unknown option (getopt → usage → exit 1).
# ──────────────────────────────────────────────────────────────────────

stagef_network_file() { echo "$BASE_DIR/network.json"; }

# stagef_server_has_network_file BIN — 0 if nodus-server BIN understands
# the network file (its -h banner lists --network-file), 1 if it is an
# older build. Decides whether bring-up must produce the file and see
# the ceremony write its pin.
stagef_server_has_network_file() {
    # No pipe into `grep -q`: the server writes its usage to stderr in 36
    # separate write(2) calls and `--network-file` is line 27, so an early
    # `grep -q` exit SIGPIPEs the server and, under the callers' `set -o
    # pipefail`, the answer turns false at random (GROW-7-32 run 2026-09-27
    # 17:47 refused its own bring-up; reproduced 118/200 with both ends
    # pinned to one CPU). Read the whole output, then match.
    local h
    h=$("$1" -h 2>&1) || true
    case "$h" in *--network-file*) return 0 ;; *) return 1 ;; esac
}

# stagef_p2p_id IDENTITY_DIR — the identity's 4004 p2p ID (64 hex), from
# `nodus-cli -i DIR whoami`'s "P2P ID:" line (cmt_p2p_pubkey_to_id). Uses
# STAGEF_P2PID_CLI when set, else STAGEF_NODUSCLI_BIN — a CLI older than
# P2P-PORT F6 prints no such line, and this FAILS rather than guess.
stagef_p2p_id() {
    local cli="${STAGEF_P2PID_CLI:-$STAGEF_NODUSCLI_BIN}" id
    id=$("$cli" -i "$1" whoami 2>/dev/null | awk '/^P2P ID:/{print $3; exit}')
    case "$id" in
        *[!0-9a-f]*|'') echo "[FAIL] stagef_p2p_id: $cli printed no P2P ID for $1 (a pre-F6 nodus-cli? set STAGEF_P2PID_CLI)" >&2; return 1 ;;
    esac
    [ "${#id}" = 64 ] || { echo "[FAIL] stagef_p2p_id: '$id' is not 64 hex" >&2; return 1; }
    echo "$id"
}

# stagef_write_network_file PIN [DIR_1 PORT_1 DIR_2 PORT_2 ...]
#   Writes $(stagef_network_file) with "v2_genesis_pin" = PIN ("" = the
#   ceremony has not run yet) and one persistent peer
#   "<p2p id>@<node ip>:<witness port>" per (identity dir, witness port)
#   pair; with no pairs, nodes 1..STAGEF_COMMITTEE_SIZE. Written to a temp
#   file and renamed, so a starting node never reads half a file.
stagef_write_network_file() {
    local pin="$1"; shift
    local out tmp id n peers="" sep=""
    out="$(stagef_network_file)"
    tmp="$out.tmp.$$"
    if [ $# -eq 0 ]; then
        for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
            set -- "$@" "$(stagef_node_dir "$n")/identity" "$(stagef_witness_port "$n")"
        done
    fi
    # every ID first — a failure leaves no half-written file behind
    while [ $# -ge 2 ]; do
        id=$(stagef_p2p_id "$1") || return 1
        peers="$peers$sep
    \"$id@$(stagef_ip_of_witness_port "$2"):$2\""
        sep=","
        shift 2
    done
    printf '{\n  "v2_genesis_pin": "%s",\n  "persistent_peers": [%s\n  ]\n}\n' \
        "$pin" "$peers" > "$tmp" || { rm -f "$tmp"; return 1; }
    mv -f "$tmp" "$out"
}

# stagef_write_nodus_json — $BASE_DIR/nodus.json: the 4002 auth rule the
# harness always ran with, the network file, and the two harness-only
# p2p settings above.
stagef_write_nodus_json() {
    # STAGEF_ADDR_HISTORY_INDEX=1 turns the node-local address history
    # index on for every node (decision 2026-10-01-node-address-history-
    # index.md; default off, as in production). Read at bring-up only.
    local addr_index="" dup=true strict=false
    stagef_distinct_ips && dup=false
    if stagef_public_ips; then
        strict=true
        # (read whole, then compared: under `pipefail` a `grep -q` that leaves
        # early makes the pipe fail at random, see stagef_server_has_network_file)
        local lo; lo=$("${LS_IP:-ip}" -o addr show dev lo 2>/dev/null) || lo=""
        [[ "$lo" == *" $(stagef_node_ip 1)/"* ]] \
            || { echo "[FAIL] STAGEF_PUBLIC_IPS=1 needs the run's own network namespace (tools/light_storage_netns.sh)" >&2; return 1; }
    fi
    if [ "${STAGEF_ADDR_HISTORY_INDEX:-0}" = "1" ]; then
        addr_index=$',\n  "addr_history_index": true'
    fi
    # STAGEF_STATE_SYNC=1 (state sync plan docs/plans/approved/2026-12-10-
    # statesync.md, scenario test_ss_join.sh): every node SERVES state sync
    # (state_sync_serve: channels 0x60 / 0x61 / 0x62, the retained change
    # pairs) and PRODUCES a snapshot at every boundary S with (S / E) %
    # STAGEF_SNAPSHOT_INTERVAL_EPOCHS == 0 (default 1: every boundary), keeping
    # STAGEF_SNAPSHOT_KEEP (default 3). Read at bring-up only; unset (the
    # default) writes the file exactly as before, so every other scenario
    # runs on unchanged nodes.
    local state_sync=""
    if [ "${STAGEF_STATE_SYNC:-0}" = "1" ]; then
        state_sync=$',\n  "state_sync_serve": true'
        state_sync+=$',\n  "snapshot_interval_epochs": '"${STAGEF_SNAPSHOT_INTERVAL_EPOCHS:-1}"
        state_sync+=$',\n  "snapshot_keep": '"${STAGEF_SNAPSHOT_KEEP:-3}"
    fi
    cat > "$BASE_DIR/nodus.json" <<NJ
{
  "require_peer_auth": true,
  "network_file": "$(stagef_network_file)",
  "allow_duplicate_ip": $dup,
  "addr_book_strict": $strict${addr_index}${state_sync}
}
NJ
}

# ──────────────────────────────────────────────────────────────────────
# PER-NODE CONFIG (block pruning — decision 2026-10-03-block-pruning-7-
# paydays.md; test_cmt_prune.sh)
#
# `retain_blocks` is a NODE-LOCAL nodus.json key (nodus_node_config.c;
# since decision 2026-10-14-role-based-pruning: absent = AUTO by role — a
# validator or storage node keeps 7 × 24 × E blocks, and only when that
# exceeds the chain's evidence window, otherwise everything; explicit 0 =
# archive), so a mixed-retention cluster needs one config per
# node. When $BASE_DIR/node<N>/nodus.json exists, EVERY spawn of node N
# passes it with -c instead of the shared $BASE_DIR/nodus.json: the core
# (stagef_core_cmd — so stagef_spawn_core and test_v2_partial_wipe.sh's
# try_boot), nodus-witness (stagef_spawn_witness) and nodus-storage
# (stagef_spawn_storage). Absent (the default — nothing but
# stagef_write_node_config creates one) → the shared path, the exact
# string every spawn passed before. The derivation ceremony
# (stagef_up_v2.sh) keeps the shared file; a fresh BASE_DIR has no
# per-node file anyway. Every binary reads the file through the same
# loader (nodus_node_config.c load_config_json — nodus-server,
# nodus-witness, nodus-core and nodus-storage alike): a valid
# retain_blocks only matters where the witness runs, a malformed one
# refuses the start of whichever process reads it.
# ──────────────────────────────────────────────────────────────────────

# stagef_node_config N — the config file node N's processes are started
# with: $BASE_DIR/node<N>/nodus.json when it exists, else the shared
# $BASE_DIR/nodus.json. With STAGEF_DISTINCT_IPS=1 it is a copy of that file
# with the node's own "external_ip" added, $BASE_DIR/node<N>/nodus.ip.json,
# written anew at every call (= at every start).
stagef_node_config() {
    local own="$BASE_DIR/node$1/nodus.json" out body
    [ -f "$own" ] || own="$BASE_DIR/nodus.json"
    if ! stagef_distinct_ips || [ ! -f "$own" ]; then echo "$own"; return 0; fi
    out="$BASE_DIR/node$1/nodus.ip.json"
    body="$(cat "$own")"
    case "$body" in
        *'"external_ip"'*) echo "[FAIL] stagef_node_config: $own already names external_ip" >&2; return 1 ;;
        *'}') ;;
        *) echo "[FAIL] stagef_node_config: $own does not end in '}'" >&2; return 1 ;;
    esac
    body="${body%\}}"
    while [ "${body%$'\n'}" != "$body" ]; do body="${body%$'\n'}"; done
    printf '%s,\n  "external_ip": "%s"\n}\n' "$body" "$(stagef_node_ip "$1")" > "$out.tmp.$$" \
        && mv -f "$out.tmp.$$" "$out" || return 1
    echo "$out"
}

# stagef_write_node_config N RETAIN — writes $BASE_DIR/node<N>/nodus.json
# = the shared $BASE_DIR/nodus.json plus `"retain_blocks": RETAIN` (a bare
# JSON integer — nodus_node_config.c refuses any other type). Temp file +
# rename, so a starting process never reads half a file. Refuses (rc 1)
# a non-integer RETAIN, a shared file that does not end in `}` or already
# names retain_blocks (a second key would leave the winner to the JSON
# parser). Takes effect at node N's NEXT start. RETAIN 0 writes an
# explicit archive file; stagef_remove_node_config returns the node to
# the shared file — which has no retain_blocks, so that node is then AUTO
# (by role), no longer an archive.
stagef_write_node_config() {
    local n="$1" rb="$2" shared out tmp body
    shared="$BASE_DIR/nodus.json"
    out="$BASE_DIR/node$n/nodus.json"
    tmp="$out.tmp.$$"
    case "$rb" in
        ''|*[!0-9]*) echo "[FAIL] stagef_write_node_config: retain_blocks '$rb' is not a non-negative integer" >&2; return 1 ;;
    esac
    [ -f "$shared" ] || { echo "[FAIL] stagef_write_node_config: no $shared" >&2; return 1; }
    body="$(cat "$shared")"
    case "$body" in
        *'"retain_blocks"'*) echo "[FAIL] stagef_write_node_config: $shared already names retain_blocks" >&2; return 1 ;;
        *'}') ;;
        *) echo "[FAIL] stagef_write_node_config: $shared does not end in '}'" >&2; return 1 ;;
    esac
    # Drop the closing brace and the newline(s) before it; the last key
    # line stays as it was and gets the comma.
    body="${body%\}}"
    while [ "${body%$'\n'}" != "$body" ]; do body="${body%$'\n'}"; done
    printf '%s,\n  "retain_blocks": %s\n}\n' "$body" "$rb" > "$tmp" \
        || { rm -f "$tmp"; return 1; }
    mv -f "$tmp" "$out"
}

# stagef_remove_node_config N — node N goes back to the shared config at
# its next start.
stagef_remove_node_config() { rm -f "$BASE_DIR/node$1/nodus.json"; }

# stagef_write_node_ss_join_config N [TRUST_HEIGHT TRUST_HASH] — state sync
# (scenario test_ss_join.sh): $BASE_DIR/node<N>/nodus.json = the shared
# $BASE_DIR/nodus.json plus `"state_sync_join": true` and, when given, the
# operator's own root `"state_sync_trust_height": TRUST_HEIGHT` (integer
# >= 1) with `"state_sync_trust_hash": "TRUST_HASH"` (128 hex characters;
# nodus_node_config.c refuses one without the other). Same write discipline
# as stagef_write_node_config (temp file + rename; refuses a shared file that
# does not end in `}` or already names a key written here; takes effect at
# node N's NEXT start; stagef_remove_node_config undoes it).
stagef_write_node_ss_join_config() {
    stagef_write_ss_join_config "$BASE_DIR/node$1/nodus.json" "${@:2}"
}

# stagef_write_ss_join_config OUT [TRUST_HEIGHT TRUST_HASH] — the same file
# written to the path OUT (a node that is not one of the numbered nodes, e.g.
# the extra node of test_ss_join.sh).
stagef_write_ss_join_config() {
    local out="$1" th="${2:-}" tx="${3:-}" shared tmp body extra
    shared="$BASE_DIR/nodus.json"
    tmp="$out.tmp.$$"
    [ -f "$shared" ] || { echo "[FAIL] stagef_write_ss_join_config: no $shared" >&2; return 1; }
    if [ -n "$th$tx" ]; then
        case "$th" in ''|*[!0-9]*|0) echo "[FAIL] stagef_write_ss_join_config: trust height '$th' is not an integer >= 1" >&2; return 1 ;; esac
        [ "${#tx}" = 128 ] && [ -z "${tx//[0-9a-fA-F]/}" ] \
            || { echo "[FAIL] stagef_write_ss_join_config: trust hash is not 128 hex characters" >&2; return 1; }
    fi
    body="$(cat "$shared")"
    case "$body" in
        *'"state_sync_join"'*|*'"state_sync_trust_height"'*)
            echo "[FAIL] stagef_write_ss_join_config: $shared already names a state sync join key" >&2; return 1 ;;
        *'}') ;;
        *) echo "[FAIL] stagef_write_ss_join_config: $shared does not end in '}'" >&2; return 1 ;;
    esac
    body="${body%\}}"
    while [ "${body%$'\n'}" != "$body" ]; do body="${body%$'\n'}"; done
    extra=$',\n  "state_sync_join": true'
    if [ -n "$th" ]; then
        extra+=$',\n  "state_sync_trust_height": '"$th"
        extra+=$',\n  "state_sync_trust_hash": "'"$tx"'"'
    fi
    printf '%s%s\n}\n' "$body" "$extra" > "$tmp" \
        || { rm -f "$tmp"; return 1; }
    mv -f "$tmp" "$out"
}

# stagef_network_file_pin — the pin currently in the network file ("" if
# empty or the file is absent).
stagef_network_file_pin() {
    local f
    f="$(stagef_network_file)"
    [ -f "$f" ] || { echo ""; return 0; }
    sed -n 's/^[[:space:]]*"v2_genesis_pin":[[:space:]]*"\([0-9a-fA-F]*\)".*/\1/p' "$f" | head -1
}

# ──────────────────────────────────────────────────────────────────────
# MAINNET GENESIS TOOL, WP-5 (plan docs/plans/approved/2026-12-11-mainnet-
# genesis.md) — a chain BORN at a rule-set generation
# ──────────────────────────────────────────────────────────────────────

# stagef_birth_generation — the rule-set generation the running chain was
# born at: the `birth_generation` key of $BASE_DIR/v2_genesis.conf (a
# version-7 document, written by stagef_up_v2.sh when STAGEF_BIRTH_
# GENERATION=8), 1 when the file has none (the version-5 document of every
# bring-up before and without the knob). Read from the file the fleet was
# derived from, never from the environment: a scenario run with --scenarios
# from another shell must see what the cluster was born with. No RPC, no
# output beyond the number.
stagef_birth_generation() {
    local conf="${BASE_DIR:-}/v2_genesis.conf" g=""
    if [ -f "$conf" ]; then
        g=$(sed -n 's/^birth_generation[[:space:]]*=[[:space:]]*\([0-9][0-9]*\)[[:space:]]*$/\1/p' "$conf" | head -1)
    fi
    echo "${g:-1}"
}

# stagef_vset_geometry DB EPOCH_START — "ENTRY_LEN TOTAL_STAKE_OFFSET" of the
# stored validator-set snapshot, chosen by the snapshot's own
# selection_ruleset (header bytes 11-14, u32 BE; shared/dnac/vset_wire.h):
#   ruleset 1  2642 2624   voter_id 32 | pubkey 2592 | total_stake 8 | self_bond 8 |
#                          commission 2
#   ruleset 2  2770 2752   voter_id 32 | validator_id 64 | owner_fp 64 |
#                          consensus_pk 2592 | total_stake 8 | self_bond 8 |
#                          commission 2
# Source: dna_vset_encode_ex, shared/dnac/vset_wire.c:231-248 (the order the
# ruleset-2 bytes are written in) and vset_wire.h:60-90. voter_id is the first
# 32 bytes of an entry in both. Prints nothing and returns 1 when the snapshot
# is absent or its ruleset is neither 1 nor 2 (a caller must not guess a
# layout).
stagef_vset_geometry() {
    local db="$1" e0="$2" rs
    rs=$(sqlite3 "$db" "SELECT hex(substr(snapshot_blob, 11, 4)) FROM validator_set_snapshots
                         WHERE epoch_start = $e0;" 2>/dev/null || true)
    case "$rs" in
        00000001) echo "2642 2624" ;;
        00000002) echo "2770 2752" ;;
        *) return 1 ;;
    esac
}

# stagef_check_fleet_app_hash LOG... — plan section 13 C-1, version 7 only.
# Each LOG is one node's derivation output (stagef_up_v2.sh's
# $BASE_DIR/node<N>/derive.log). A version-7 chain id does NOT contain the
# genesis app_hash, so two nodes can print the same chain id and still hold
# different genesis state; the ceremony prints the persisted document's
# `app-hash <128 lowercase hex>` (64 bytes, NODUS_V2_GEN_APP_HASH_LEN,
# nodus_witness_v2_gen.h:387; nodus_node_config_witness.c prints it on a
# rerun too). Returns 0 only when EVERY log carries exactly one such line,
# with exactly one field after the tag, 128 lowercase hex, and all are equal.
# Otherwise prints the first reason on stderr (naming the log) and returns 1.
# Called by stagef_up_v2.sh BEFORE any node is spawned; never called for
# versions 5 and 6 (their ceremony prints no app-hash line).
stagef_check_fleet_app_hash() {
    local log tag h extra first="" first_log="" n
    if [ $# -lt 1 ]; then
        echo "[FAIL] app-hash check: no derivation log was given" >&2
        return 1
    fi
    for log in "$@"; do
        if [ ! -f "$log" ]; then
            echo "[FAIL] app-hash check: $log does not exist" >&2
            return 1
        fi
        n=$(grep -c '^app-hash' "$log" || true)
        if [ "$n" != 1 ]; then
            echo "[FAIL] app-hash check: $log carries $n 'app-hash' line(s), want exactly 1 — a version-7 chain id does not contain the app-hash, so a node that printed none (or two) cannot be compared with the fleet" >&2
            return 1
        fi
        tag=""; h=""; extra=""
        read -r tag h extra < <(grep '^app-hash' "$log")
        if [ "$tag" != "app-hash" ] || [ -n "$extra" ] || [[ ! "$h" =~ ^[0-9a-f]{128}$ ]]; then
            echo "[FAIL] app-hash check: the app-hash line of $log is malformed (want 'app-hash <128 lowercase hex>'): '${h:0:40}…' (${#h} chars${extra:+, trailing field})" >&2
            return 1
        fi
        if [ -z "$first" ]; then
            first="$h"; first_log="$log"
        elif [ "$h" != "$first" ]; then
            echo "[FAIL] app-hash check: the app-hash in $log differs from the one in $first_log although the chain id may be equal — the nodes hold DIFFERENT genesis states; none may be started" >&2
            echo "       $first_log: $first" >&2
            echo "       $log: $h" >&2
            return 1
        fi
    done
    STAGEF_FLEET_APP_HASH="$first"
    return 0
}
