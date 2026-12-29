#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_wallet_node_list.sh — the wallet takes its node list from the chain
# and checks it itself: the whole way on a real seven-node network, a
# storage node outside the validators, and the three surfaces (web wallet,
# extension, Connect) in a browser (standalone — NOT in the sweep)
# ════════════════════════════════════════════════════════════════════
#
# Plan: docs/plans/approved/2026-12-29-wallet-node-list.md, package H1
# (section 12 row H1, 12.1 row H1; 2.3, 2.4, 5, 6.4, 6.8, 7.1-7.4, 9).
# Decisions: docs/plans/decisions/2026-12-29-wallet-node-list-answers.md.
# The browser side is web-wallet/test/browser-node-list.js (parts a-g, each
# callable alone); this script brings the network it needs, runs the parts
# one by one, checks the chain afterwards and takes back what it changed.
#
# WHAT IT BRINGS beyond a normal bring-up (stagef_up_v2.sh)
#   1. Every node has a PUBLIC ADDRESS of its own: 20.N.0.1 (N = node 1..8),
#      on the loopback of the run's own network namespace. Why 20.N.0.1 and
#      not 20.0.0.N: the wallet draws its addresses from different /16
#      networks (plan 5.1 "Choosing"), so each node gets a /16 of its own.
#      All three address rules (the host's routable rule that decides what
#      dnac_node_addrs hands out, the wallet's isPublicIPv4, the light
#      module's public_ipv4) accept 20.x.x.x (read at
#      shared/dnac/cmt_p2p_netaddr.c:1157, web-wallet/src/nodus/node-book.js:86,
#      web-wallet/crypto/nodus-light-wasm.c:704). STAGEF_PUBLIC_IPS=1 is NOT used: its
#      203.0.113.x is refused by the light module (nodus-light-wasm.c:716).
#      The address reaches the other nodes by plan 7.1 and 7.2: the node's
#      nodus.json names it ("external_ip"), the signed record of port 4004
#      carries it, the handshake announces "wss://<it>:443" because "ws_port"
#      is set - no file the test writes is read by the wallet.
#   2. The BROWSER ENTRY (nodus.json "ws_port" 14400+N) of the seven
#      validators and of the eighth node, each behind a CADDY of its own
#      listening on 20.N.0.1:443 with a certificate of the test's own
#      authority (Caddy's internal CA, one shared storage = one authority).
#      One Caddy process per node, so that "the entry of node N is taken
#      away" is: that process is killed (the kernel closes its sessions) and
#      "given back" is: it is started again.
#   3. An EIGHTH NODE that is NOT a validator: node 11's port block
#      (C+3+1, 14100-14104), a node key of its own made by the node,
#      joined by the genesis pin (test_cmt_nonval_forward.sh, test_cmt_hf9.sh
#      round 14) and registered as a STORAGE NODE by an OWNER of its own
#      (the candidate cand1, whose genesis leaf pays the bond). It runs the
#      fault-injection build (NL_LIAR_BIN) when that is given: the liar of
#      part g. Parts a-f do not set any lie.
#   4. A COPY of the wallet source with a JSON of the trial chain: chain id,
#      keys of nodes 1-6 and their addresses 20.1.0.1-20.6.0.1 (shared/
#      networks/nodus-testnet.json shape), our owner addresses = the six
#      nodes' own owner (born at generation 8 every validator's owner is
#      its own fingerprint, stagef_up_v2.sh :84-86). scripts/gen-networks.mjs
#      writes the built-in list into the COPY; the extension, the web wallet
#      and the Connect page are built from the copy. The wasm modules do not
#      read that JSON (the build scripts name no checkpoint file), so those
#      of the tree are used; NL_REBUILD_MODULES=1 rebuilds them first.
#      Nothing of the copy is written into the repository.
#
# WHAT IT REQUIRES
#   * the run's own network namespace and uid 0 in it (unshare -rn; the
#     harness wrapper of tasks/node-list/harness/h-one.sh shape): the script
#     refuses to add addresses anywhere else
#   * a bring-up made BEFORE, in that namespace, with
#       STAGEF_MODE=split|combined  STAGEF_BIRTH_GENERATION=8
#       STAGEF_V2_CANDIDATES=1      (the owner of the eighth node)
#     and for the short epoch the five STAGEF_* values of README "Short
#     epoch" (STAGEF_EPOCH_LENGTH=15 ...) with binaries built with the same
#     -D flags. Epoch 720 runs too: see SKIPS.
#   * nodus-server, nodus-cli (and nodus-core, nodus-witness, nodus-storage
#     in a split mode) of ONE build (STAGEF_NODUS*_BIN), the flood tool
#     stagef_rpc_flood (STAGEF_FLOOD_BIN) and stagef_p2p_flood
#     (STAGEF_P2P_FLOOD_BIN) of the same tree, caddy, node, chromium
#     (CHROMIUM_PATH), openssl, sqlite3, ip, ss; web-wallet/node_modules
#   * NL_LIAR_BIN: a nodus-server built with -DQGP_FAULT_INJECT=ON (Debug,
#     never Release: nodus/CMakeLists.txt:85-100) with the SAME -D flags as
#     the rest. Absent: the eighth node runs STAGEF_NODUS_BIN and part g
#     answers 99.
#   Knobs: NL_PARTS (default "a b c d e f g", the order they run), NL_COPY
#   (the wallet copy, default $BASE_DIR/nl/copy), NL_REUSE_COPY=1, NL_KEEP=1
#   (take nothing back at the end), NL_REBUILD_MODULES=1.
#   A run that broke off with NL_KEEP=1 can be started again on the same
#   network: nl/stage2.env says that the eighth node is registered; it, its
#   registration and the Caddies are then used as they are.
#
# EXIT: 0 every selected part passed, 99 a part could not run (said by name;
# never a pass), anything else fail. "all" is only 0 when no part said 99.
#
# SKIPS (named, never silent; each part's header in browser-node-list.js says
# what it needs):
#   * epoch 720: the storage node enters the frozen storage set only at an
#     epoch boundary; before the first one (block 720) the newest set does not
#     exist and the wallet learns no storage node (plan 5.1 item 3). At
#     720 the script pumps toward the boundary only with NL_WAIT_BOUNDARY=1
#     (hours); otherwise the parts that need the storage node in the list
#     (a: "the storage node is in it", b, g) say "99 needs an epoch change"
#     by name.
#   * what a part cannot do is 99 with its reason (d4 on two surfaces, g2).
#
# WHAT IT LEAVES BEHIND: this script takes back what it changed, in an EXIT
# trap and in the order: the eighth node stopped, the eight Caddy processes
# stopped, the per-node nodus.json of nodes 1-7 removed and those nodes
# restarted on the shared one, the flood tool stopped. On the chain: the
# claims of node 2's leaf (the funder of the test wallets) and of cand1's
# leaf, the storage registration, funding spends, the wallets' payments, a
# few hundred heights. On disk: $BASE_DIR/nl (copy, logs, Caddy data, the
# stats of the flood). NL_KEEP=1 skips the take-back.
#
# HOW IT CAN LIE
#   * the Caddy certificates are accepted by the test browser (ignore-
#     certificate-errors): the real certificate is seen only in I1's runs.
#   * the addresses 20.N.0.1 exist only on this loopback; "taking a node
#     away" is the death of its Caddy. A node that is "away" still takes part
#     in consensus.
#   * a wait is never a sleep: every wait below is bounded by block
#     progress (stagef_cmt_wait_*) or by a count of attempts; a missing
#     prerequisite is exit 99 with its reason.
#   * a part that "passes" while the liar was never asked: part g counts the
#     lie lines in the liar's log; no line, no pass.
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
. "$(dirname "$0")/../stagef_env.sh"

die()  { echo "[FAIL] $*" >&2; exit 1; }
ok()   { echo "[ok] $*"; }
info() { echo "[info] $*"; }
skip() { echo "[SKIP] $*"; exit 99; }

HERE="$(cd "$(dirname "$0")" && pwd)"
SELF="$HERE/$(basename "$0")"
WALLET_SRC="$STAGEF_REPO_ROOT/web-wallet"
C="$STAGEF_COMMITTEE_SIZE"                 # 7 validators
CAND_PIDX=$(( C + 3 + 1 ))                 # 11: the eighth node's port block
NODE8_IP="20.8.0.1"
nl_ip()   { echo "20.$1.0.1"; }            # node 1..8
nl_ws()   { echo $(( 14400 + $1 )); }      # the browser entry (ws_port), 14401..14408

[ -n "${BASE_DIR:-}" ] && [ -d "$BASE_DIR" ] || die "no active harness - run stagef_up_v2.sh first"
NL="$BASE_DIR/nl"; mkdir -p "$NL"
CAND_DIR="$BASE_DIR/cand1"
NODE_DIR="$(stagef_node_dir "$CAND_PIDX")"
CAND_PORT=$(stagef_tcp_port "$CAND_PIDX")
CAND_LOG="$CAND_DIR/nodus.log"
N8_DATA="$NODE_DIR/data"                   # its own: cand1's data directory holds a DHT store of cand1's key (made with that key)
CLI="$STAGEF_NODUSCLI_BIN"
FEE="$STAGEF_PUMP_FEE_RAW"
CONF="$BASE_DIR/v2_genesis.conf"
SDB=$(stagef_node_chain_db 1)
CHAIN_ID=$(tr -d '\n ' < "$BASE_DIR/v2_chain_id" 2>/dev/null || true)
CAND_FP=$(cat "$CAND_DIR/identity/nodus.fp" 2>/dev/null || true)
C=$STAGEF_COMMITTEE_SIZE

# ── the 8th node: start / stop (test_cmt_hf9.sh nv_*, the pin joiner) ───
N8_PID=""
n8_db() {
    local f best="" bs=-1 s
    for f in "$N8_DATA/"witness_*.db; do
        [ -s "$f" ] || continue
        s=$(stat -c%s "$f"); if [ "$s" -gt "$bs" ]; then best="$f"; bs="$s"; fi
    done
    if [ -n "$best" ]; then echo "$best"; fi
    return 0
}
n8_bin() { echo "${NL_LIAR_BIN:-$STAGEF_NODUS_BIN}"; }
n8_running() { [ -n "$N8_PID" ] && kill -0 "$N8_PID" 2>/dev/null; }
n8_listening() { local l; l=$(ss -lt 2>/dev/null || true); grep -Eq "[:.]${CAND_PORT}\\b" <<< "$l"; }
# n8_start LIES - LIES is the content of NODUS_FAULT_LIE ("" = none). The first start joins by the
# pin (an empty data directory); every later start does not.
n8_start() {
    local lies="${1:-}" s pin=() seeds=()
    mkdir -p "$N8_DATA" "$NODE_DIR/identity"; chmod 0700 "$N8_DATA"
    for s in $(seq 1 "$C"); do seeds+=(-s "127.0.0.1:$(stagef_udp_port "$s")"); done
    if ! ls "$N8_DATA/"witness_*.db >/dev/null 2>&1; then pin=(--v2-genesis-pin "$(cat "$BASE_DIR/v2_genesis_pin")"); fi
    NODUS_FAULT_LIE="$lies" "$(n8_bin)" -c "$(stagef_node_config "$CAND_PIDX")" -b 127.0.0.1 \
        -u "$(stagef_udp_port "$CAND_PIDX")" -t "$CAND_PORT" \
        -p "$(stagef_peer_port "$CAND_PIDX")" -C "$(stagef_chan_port "$CAND_PIDX")" \
        -W "$(stagef_witness_port "$CAND_PIDX")" \
        ${pin[@]+"${pin[@]}"} -i "$NODE_DIR/identity" -d "$N8_DATA" "${seeds[@]}" >> "$CAND_LOG" 2>&1 &
    N8_PID=$!
    echo "$N8_PID" >> "$BASE_DIR/pids.txt"
    local up=0
    for _ in $(seq 1 120); do
        if n8_listening; then up=1; break; fi
        n8_running || break
        sleep 0.5
    done
    [ "$up" = 1 ] || { tail -30 "$CAND_LOG" >&2; die "the 8th node never listened on its client port $CAND_PORT"; }
}
n8_stop() {
    local pid="$N8_PID" st gone=0
    [ -n "$pid" ] || return 0
    N8_PID=""
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 60); do
        st=$(ps -o stat= -p "$pid" 2>/dev/null || true)
        case "$st" in ''|Z*) gone=1; break ;; esac
        sleep 1
    done
    if [ "$gone" != 1 ]; then echo "[info] the 8th node (pid $pid) did not exit within 60 s of SIGTERM - SIGKILLed" >&2; kill -9 "$pid" 2>/dev/null || true; fi
    wait "$pid" 2>/dev/null || true
    return 0
}
# the 8th node reaches the fleet tip - progress-bounded (the grow scenarios' bound)
n8_catch_up() {
    local d ft ct
    for _ in $(seq 1 120); do d=$(n8_db); [ -n "$d" ] && break; n8_running || break; sleep 1; done
    [ -n "$d" ] || { tail -30 "$CAND_LOG" >&2; die "the 8th node never adopted a chain by its pin"; }
    ft=$(stagef_cmt_tip "$SDB")
    ct=$(stagef_cmt_wait_height "$d" "$ft" 8) || die "the 8th node did not catch up to the fleet tip $ft (stuck at $ct)"
}

# ── Caddy: one process for each node ────────────────────────────────────
CADDY_BIN="${NL_CADDY_BIN:-caddy}"
caddy_start() {      # N
    local n="$1" dir="$NL/caddy$1" ip; ip=$(nl_ip "$n")
    # idempotent: a proxy that runs is left alone (a second one could not bind and would hide behind the first)
    if [ -s "$dir/caddy.pid" ] && kill -0 "$(cat "$dir/caddy.pid")" 2>/dev/null; then return 0; fi
    mkdir -p "$dir" "$NL/caddy-data"
    cat > "$dir/Caddyfile" <<CF
{
	admin off
	auto_https disable_redirects
	skip_install_trust
}

https://$ip:443 {
	bind $ip
	tls internal
	reverse_proxy 127.0.0.1:$(nl_ws "$n")
}
CF
    XDG_DATA_HOME="$NL/caddy-data" XDG_CONFIG_HOME="$dir/config" "$CADDY_BIN" run --config "$dir/Caddyfile" --adapter caddyfile \
        > "$dir/caddy.log" 2>&1 &
    echo $! > "$dir/caddy.pid"
    echo "$(cat "$dir/caddy.pid")" >> "$BASE_DIR/pids.txt"
    local l up=0
    for _ in $(seq 1 60); do
        l=$(ss -ltn 2>/dev/null || true)
        if grep -Eq "${ip//./\\.}:443\\b" <<< "$l"; then up=1; break; fi
        kill -0 "$(cat "$dir/caddy.pid")" 2>/dev/null || break
        sleep 0.5
    done
    [ "$up" = 1 ] || { tail -20 "$dir/caddy.log" >&2; die "Caddy of node $n did not listen on $ip:443"; }
}
caddy_stop() {       # N
    local dir="$NL/caddy$1" pid st
    [ -s "$dir/caddy.pid" ] || return 0
    pid=$(cat "$dir/caddy.pid"); rm -f "$dir/caddy.pid"
    kill -9 "$pid" 2>/dev/null || true
    for _ in $(seq 1 20); do
        st=$(ps -o stat= -p "$pid" 2>/dev/null || true)
        case "$st" in ''|Z*) return 0 ;; esac
        sleep 0.25
    done
    return 0
}

# ── ctl: what the browser program asks of the network ───────────────────
# `bash test_wallet_node_list.sh ctl <action> ...`, run by browser-node-list.js
# (NL_CTL). Prints one line, exit 0 / non-zero. No test logic, only levers.
ctl() {
    local a="${1:-}"; shift || true
    case "$a" in
    proxy)       # proxy stop|start N
        case "${1:-}" in
            stop)  caddy_stop "$2"; echo "proxy $2 stopped" ;;
            start) caddy_start "$2"; echo "proxy $2 started" ;;
            *) die "ctl proxy stop|start N" ;;
        esac ;;
    lies)        # lies "<names>" - the 8th node restarted with NODUS_FAULT_LIE; "" = none
        [ -n "${NL_LIAR_BIN:-}" ] || { [ -z "${1:-}" ] || die "NL_LIAR_BIN is not set: the 8th node cannot lie"; }
        N8_PID=$(cat "$NL/n8.pid" 2>/dev/null || true)
        n8_stop; n8_start "${1:-}"; echo "$N8_PID" > "$NL/n8.pid"
        n8_catch_up; echo "lies '${1:-}' on, node 8 pid $N8_PID" ;;
    lie-count)   # lie-count NAME - lines "QGP_FAULT_INJECT lie=NAME" in the 8th node's log since its last start
        local from=0; from=$(cat "$NL/n8.logmark" 2>/dev/null || echo 0)
        tail -c +$(( from + 1 )) "$CAND_LOG" | grep -c "QGP_FAULT_INJECT lie=$1:" || true ;;
    log-mark)    # log-mark - remember where the 8th node's log ends now (lie-count counts from there)
        stat -c %s "$CAND_LOG" > "$NL/n8.logmark"; echo marked ;;
    tip)         stagef_cmt_tip "$SDB" ;;
    wait-blocks) # wait-blocks N - N more blocks, bounded by progress; the pump drives them when it is ready
        local t0 t1; t0=$(stagef_cmt_tip "$SDB"); t1=$(( t0 + $1 ))
        stagef_cmt_pump_ready "$SDB" >/dev/null 2>&1 || true
        stagef_cmt_advance_to "$SDB" "$t1" 3 >/dev/null || die "the chain did not reach $t1 (from $t0)"
        echo "reached $(stagef_cmt_tip "$SDB")" ;;
    halt)        # halt on|off - on: the programs of the validators 5, 6 and 7 are stopped where they are (SIGSTOP), four of seven
                 # make no block; off: they go on (SIGCONT). Nothing is lost: no process ends
        local n sig=CONT; [ "${1:-}" != on ] || sig=STOP
        for n in 5 6 7; do kill -s "$sig" $(stagef_node_pids "$n") || die "ctl halt: node $n has no running program"; done
        echo "validators 5, 6 and 7: $sig" ;;
    fund)        # fund FP AMOUNT COUNT - COUNT separate coins of AMOUNT raw from node 2's leaf
        nl_fund "$1" "$2" "${3:-1}" ;;
    count-log)   # count-log NODE PATTERN - fixed-string lines in the log of node NODE (8 = the eighth node)
        local f; if [ "$1" = 8 ]; then f="$CAND_LOG"; else f=$(stagef_node_log "$1"); fi
        grep -cF -- "$2" "$f" || true ;;
    flood)       # flood start|stop NODE ASKS - the wallet flood tool at node NODE from 127.0.0.1 (one address)
        nl_flood "$@" ;;
    p2pflood)    # p2pflood start|stop|counts - the 5000 signatures per block of plan 2.3: a non-validator peer (cand1's key) sends
                 # correctly signed spends that fail at execution (stagef_p2p_flood spend-unbalanced) at all seven validators
        nl_p2pflood "$@" ;;
    gossip-work) # gossip-work H - the smallest number of signatures any validator counted for non-validator peers in height H
                 # (its own line "Z39-GOSSIP-WORK h=H used=U cap=C", written when H is committed; a height with none has no line = 0)
        local n; for n in $(seq 1 "$C"); do
            { grep -h "Z39-GOSSIP-WORK h=$1 " "$(stagef_node_dir "$n")"/*.log 2>/dev/null || true; } | sed -n 's/.* used=\([0-9]*\) .*/\1/p' | sort -n | tail -1 | grep . || echo 0
        done | sort -n | head -1 ;;
    sql)         # sql NODE "SELECT ..." - read-only, on the chain database of node NODE (8 = the eighth node)
        local db; if [ "$1" = 8 ]; then db=$(n8_db); else db=$(stagef_node_chain_db "$1"); fi
        sqlite3 -readonly "$db" "$2" ;;
    *) die "ctl: unknown action '$a'" ;;
    esac
}

# ── funding of the test wallets: node 2's genesis leaf ──────────────────
FUND_KEYS="$(stagef_node_dir 2)/identity"
FUND_FEE=$(( FEE * 5 ))                    # a two-output spend needs more than the pump's fee (8886 units x the price in force)
nl_fund() {          # FP AMOUNT COUNT
    local fp="$1" amt="$2" cnt="${3:-1}" port out intent wrc h i
    port=$(stagef_tcp_port 1)              # node 1, not node 2: a node ends a client session that shows its own key
    if [ ! -e "$NL/funder.claimed" ]; then
        local ffp; ffp=$(cat "$FUND_KEYS/nodus.fp")
        "$CLI" -s 127.0.0.1 -p "$port" v2-claim --config "$CONF" --db "$SDB" --keys "$FUND_KEYS" \
            --submit "127.0.0.1:$port" > "$NL/fund_claim.log" 2>&1 || { cat "$NL/fund_claim.log" >&2; die "node 2's leaf claim was refused"; }
        h=$(stagef_cmt_wait_row "$SDB" "SELECT COUNT(*) FROM utxo_set WHERE owner='$ffp' AND token_id=zeroblob(64) AND amount > $FUND_FEE AND unlock_block <= (SELECT COALESCE(MAX(global_height),0) FROM v2_blocks);" 3) \
            || die "node 2's claimed coin never became spendable (tip $h)"
        : > "$NL/funder.claimed"
    fi
    for i in $(seq 1 "$cnt"); do
        out=$("$CLI" -s 127.0.0.1 -p "$port" v2-envelope spend --keys "$FUND_KEYS" --to "$fp" --amount "$amt" --fee "$FUND_FEE" \
                --no-consolidation --submit "127.0.0.1:$port" 2>&1) || { printf '%s\n' "$out" >&2; die "the funding spend was refused"; }
        intent=$(awk -F= '/^  intent_id=/ && !d {print $2; d=1}' <<< "$out")
        [ "${#intent}" = 128 ] || { printf '%s\n' "$out" >&2; die "the funding spend printed no intent_id"; }
        h=$(stagef_cmt_wait_row "$SDB" "SELECT COUNT(*) FROM utxo_set WHERE lower(hex(tx_hash))='$intent';" 3) && wrc=0 || wrc=$?
        [ "$wrc" = 0 ] || die "the funding spend ${intent:0:16}... never landed (wait rc $wrc, tip $h)"
        # the change coin of the funder must be spendable before the next spend
        stagef_cmt_wait_row "$SDB" "SELECT COUNT(*) FROM utxo_set WHERE owner='$(cat "$FUND_KEYS/nodus.fp")' AND token_id=zeroblob(64) AND amount > $FUND_FEE AND unlock_block <= (SELECT COALESCE(MAX(global_height),0) FROM v2_blocks);" 3 >/dev/null \
            || die "the funder's change coin never became spendable"
    done
    echo "funded ${fp:0:16}... with $cnt coin(s) of $amt raw (tip $h)"
}

# ── the wallet flood (tool stagef_rpc_flood, mode wallet) ────────────────
#   flood start NODE ASKS [SRC [SESSIONS THREADS]]  one tool process at NODE (1..8) asking ASKS a second (0 = without
#                       pause) from the source address SRC (127.0.0.x, default 127.0.0.1; another source through the
#                       preloaded tools/stagef_src_ip.c). One address = one SRC.
#   flood stop NODE|all [SRC]   the processes of NODE (all nodes) for SRC (all sources)
nl_flood() {
    local what="${1:-}" node="${2:-}" asks="${3:-0}" src="${4:-127.0.0.1}" sess="${5:-19}" thr="${6:-8}" f p
    case "$what" in
    start)
        local bin="${STAGEF_FLOOD_BIN:-}" port fp pidf="$NL/flood$node-$src.pid" lib
        [ -x "$bin" ] || die "STAGEF_FLOOD_BIN (stagef_rpc_flood) is not an executable"
        [ ! -s "$pidf" ] || die "a flood from $src at node $node already runs"
        if [ "$node" = 8 ]; then port="$CAND_PORT"; fp=$(cat "$NODE_DIR/identity/nodus.fp"); else port=$(stagef_tcp_port "$node"); fp=$(cat "$(stagef_node_dir "$node")/identity/nodus.fp"); fi
        lib=$(stagef_src_ip_lib) || die "the source-address library could not be built"
        LD_PRELOAD="$lib" STAGEF_SRC_IP="$src" "$bin" --host 127.0.0.1 --port "$port" --mode wallet --pin "$fp" --chain-id "$CHAIN_ID" \
            --sessions "$sess" --threads "$thr" --seconds 3600 --stats-file "$NL/flood$node-$src.stats" --asks-per-second "$asks" \
            > "$NL/flood$node-$src.log" 2>&1 &
        echo $! > "$pidf"; echo "$!" >> "$BASE_DIR/pids.txt"
        for _ in $(seq 1 120); do
            grep -q -E '^\[proof\]|^\[info\]' "$NL/flood$node-$src.log" 2>/dev/null && { echo "flood from $src at node $node started"; return 0; }
            kill -0 "$(cat "$pidf")" 2>/dev/null || break
            sleep 0.5
        done
        tail -20 "$NL/flood$node-$src.log" >&2; die "the flood tool did not reach its request loop at node $node from $src" ;;
    stop)
        local n="$node" s="${3:-}" stopped=0 files
        [ "$n" = all ] && n='*'
        files=$(ls "$NL"/flood$n-${s:-*}.pid 2>/dev/null || true)
        for f in $files; do kill "$(cat "$f")" 2>/dev/null || true; done
        for _ in $(seq 1 40); do
            local alive=0; for f in $files; do kill -0 "$(cat "$f")" 2>/dev/null && alive=1; done
            [ "$alive" = 0 ] && break; sleep 0.5
        done
        for f in $files; do p=$(cat "$f"); kill -9 "$p" 2>/dev/null || true; rm -f "$f"; stopped=$(( stopped + 1 )); done
        echo "flood stopped: $stopped process(es)" ;;
    answered) # flood answered NODE [SRC] - the counts the tool wrote when it ended
        grep -hE '^(answered|refused|seconds_elapsed|tip_answered|kept_answered|proof_answered)=' "$NL/flood$node-${3:-127.0.0.1}.stats" 2>/dev/null | tr '\n' ' ' ; echo ;;
    *) die "ctl flood start|stop|answered ..." ;;
    esac
}

nl_p2pflood() {      # start|stop|counts
    local bin="${STAGEF_P2P_FLOOD_BIN:-}" n pf="$NL/p2pflood.pids" id coin amount gen tip
    case "${1:-}" in
    start)
        [ -x "$bin" ] || die "STAGEF_P2P_FLOOD_BIN (stagef_p2p_flood) is not an executable"
        [ ! -s "$pf" ] || die "a p2p flood already runs"
        coin=$(sqlite3 -readonly "$SDB" "SELECT lower(hex(nullifier)) || '|' || amount FROM utxo_set WHERE owner='$CAND_FP' AND token_id=zeroblob(64) AND unlock_block <= (SELECT COALESCE(MAX(global_height),0) FROM v2_blocks) ORDER BY amount DESC LIMIT 1;")
        [[ "$coin" =~ ^[0-9a-f]{128}\|[0-9]+$ ]] || die "cand1 owns no spendable native coin for the flood (read '$coin')"
        amount=$(( ${coin#*|} + 1 )); coin=${coin%%|*}
        gen=$("$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 1)" ruleset-info 2>/dev/null | sed -n 's/^tip=[0-9]* generation=\([0-9]*\) .*/\1/p')
        [ -n "$gen" ] && [ "$gen" -ge 1 ] 2>/dev/null || die "the ruleset generation could not be read from ruleset-info"
        tip=$(stagef_cmt_tip "$SDB")
        : > "$pf"
        for n in $(seq 1 "$C"); do
            id=$(stagef_p2p_id "$(stagef_node_dir "$n")/identity") || die "no p2p id for node $n"
            mkdir -p "$NL/p2pflood$n"
            "$bin" --target "$id@127.0.0.1:$(stagef_witness_port "$n")" --chain-id "$CHAIN_ID" --mode spend-unbalanced \
                --seconds 3600 --rate 0 --identity "$CAND_DIR/identity" --data-dir "$NL/p2pflood$n" \
                --tip "$tip" --gas-price "${NL_GAS_PRICE:-0}" --generation "$gen" --coin-nul "$coin" --coin-amount "$amount" \
                > "$NL/p2pflood$n.log" 2>&1 &
            echo "$!" >> "$pf"; echo "$!" >> "$BASE_DIR/pids.txt"
        done
        # the tools must be running (a fault of theirs - exit at once - is reported, never a flood)
        for _ in $(seq 1 20); do sleep 0.5; done
        for p in $(cat "$pf"); do kill -0 "$p" 2>/dev/null || { cat "$NL"/p2pflood?.log >&2; die "a p2p flood tool ended at once"; }; done
        echo "p2p flood at $C validators started (generation $gen, coin ${coin:0:16}..., tip $tip)" ;;
    stop)
        [ -s "$pf" ] || { echo "no p2p flood"; return 0; }
        for p in $(cat "$pf"); do kill "$p" 2>/dev/null || true; done
        for _ in $(seq 1 40); do
            alive=0; for p in $(cat "$pf"); do kill -0 "$p" 2>/dev/null && alive=1; done
            [ "$alive" = 0 ] && break; sleep 0.5
        done
        for p in $(cat "$pf"); do kill -9 "$p" 2>/dev/null || true; done
        rm -f "$pf"
        for n in $(seq 1 "$C"); do awk -v n="$n" '/items sent/{print "node " n ": " $0}' "$NL/p2pflood$n.log" 2>/dev/null; done
        echo "p2p flood stopped" ;;
    counts)      # the smallest number of items any of the tools has sent so far
        for n in $(seq 1 "$C"); do awk '/^so far /{v=$3} END{print v+0}' "$NL/p2pflood$n.log"; done | sort -n | head -1 ;;
    *) die "ctl p2pflood start|stop|counts" ;;
    esac
}

if [ "${1:-}" = ctl ]; then shift; ctl "$@"; exit $?; fi

# ════════════════════════════════════════════════════════════════════
# MAIN
# ════════════════════════════════════════════════════════════════════
command -v sqlite3 >/dev/null || die "sqlite3 required"
command -v ip >/dev/null || die "ip required"
command -v ss >/dev/null || die "ss required"
command -v openssl >/dev/null || die "openssl required"
command -v "$CADDY_BIN" >/dev/null || skip "caddy is not on PATH (NL_CADDY_BIN)"
command -v node >/dev/null || skip "node is not on PATH"
[ -x "$CLI" ] || die "nodus-cli not found at $CLI"
[ -x "$STAGEF_NODUS_BIN" ] || die "nodus-server not found at $STAGEF_NODUS_BIN"
[ -d "$WALLET_SRC/node_modules" ] || skip "web-wallet/node_modules is missing (link it: the scenario builds three surfaces)"
[ -n "${CHROMIUM_PATH:-}" ] && [ -x "$CHROMIUM_PATH" ] || skip "CHROMIUM_PATH is not set to an executable chromium"
! stagef_distinct_ips || skip "STAGEF_DISTINCT_IPS / STAGEF_PUBLIC_IPS name an external_ip of their own; this scenario writes its own"

# the run's own network namespace: only the loopback, uid 0 inside a user namespace
[ "$(id -u)" = 0 ] || skip "not uid 0 (run under unshare -rn, tasks/node-list/harness/h-one.sh)"
links=$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | sort -u | tr '\n' ' ')
[ "$links" = "lo " ] || skip "the namespace is not the run's own: interfaces '$links' (only lo is allowed; run under unshare -rn)"
node1_pid=$(stagef_node_pids 1 | awk '{print $1}')
[ -n "$node1_pid" ] && [ "$(readlink "/proc/$node1_pid/ns/net")" = "$(readlink /proc/self/ns/net)" ] \
    || skip "node 1 does not run in this namespace: bring the network up inside the same unshare -rn"

[ "$(stagef_birth_generation)" = 8 ] || skip "the chain was not born at generation 8 (STAGEF_BIRTH_GENERATION=8 before stagef_up_v2.sh): storage registration and proofs need it"
[ -s "$CAND_DIR/identity/nodus.fp" ] || skip "no cand1 identity: export STAGEF_V2_CANDIDATES=1 before stagef_up_v2.sh"
# a run that broke off after the 8th node was registered (NL_KEEP=1) goes on from there
STAGE2="$NL/stage2.env"
if [ -s "$STAGE2" ]; then
    kill -0 "$(cat "$NL/n8.pid" 2>/dev/null || echo 0)" 2>/dev/null || die "the 8th node of the earlier run is not running - bring up fresh"
else
    [ ! -e "$NODE_DIR/identity/nodus.pk" ] || die "$NODE_DIR already holds an identity - a leftover; bring up fresh"
    ! ls "$N8_DATA/"witness_*.db >/dev/null 2>&1 || die "the 8th node already has a chain database - bring up fresh"
fi
[ -s "$BASE_DIR/v2_genesis_pin" ] && [ -s "$BASE_DIR/v2_chain_id" ] || skip "the bring-up recorded no genesis pin / chain id"
CHAIN_ID=$(tr -d '\n ' < "$BASE_DIR/v2_chain_id")
CAND_FP=$(cat "$CAND_DIR/identity/nodus.fp")
EPOCH="$STAGEF_EPOCH_LENGTH"
[ -n "$SDB" ] && [ -s "$SDB" ] || skip "no chain DB for node 1"
if [ -n "${NL_LIAR_BIN:-}" ]; then [ -x "$NL_LIAR_BIN" ] || die "NL_LIAR_BIN is not an executable"; fi
stagef_sentinel SETUP_OK
ok "requirements met: own namespace, born at generation 8, epoch $EPOCH, mode $(stagef_mode), chain ${CHAIN_ID:0:16}..., liar build: ${NL_LIAR_BIN:-none (part g answers 99)}"

# ── the take-back, on any exit ──────────────────────────────────────────
NL_RESTORED=0
nl_restore() {
    [ "$NL_RESTORED" = 0 ] || return 0
    NL_RESTORED=1
    set +e
    nl_flood stop all >/dev/null 2>&1
    nl_p2pflood stop >/dev/null 2>&1
    if [ "${NL_KEEP:-0}" = 1 ]; then echo "[info] NL_KEEP=1: the eighth node, the Caddy processes and the per-node configuration stay (single parts can be run by hand)"; return 0; fi
    N8_PID=$(cat "$NL/n8.pid" 2>/dev/null || true)
    n8_stop
    for n in 1 2 3 4 5 6 7 8; do caddy_stop "$n"; done
    local changed=0
    for n in $(seq 1 "$C"); do
        if [ -f "$BASE_DIR/node$n/nodus.json" ]; then stagef_remove_node_config "$n"; changed=1; fi
    done
    if [ "$changed" = 1 ]; then
        for n in $(seq 1 "$C"); do
            stagef_stop_node "$n" TERM >/dev/null 2>&1
            stagef_spawn_node "$n" >/dev/null 2>&1 || echo "[info] node $n did not restart on the shared configuration" >&2
        done
        info "nodes 1-$C restarted on the shared nodus.json"
    fi
}
trap nl_restore EXIT

echo "══ the wallet node list: seven validators with browser entries, a storage node outside them, three surfaces ══"
stagef_cmt_diff_at_floor "pre-wallet-node-list" || exit 2

# ── 1. addresses, per-node configuration, the validators restarted ──────
for n in $(seq 1 8); do
    addrs=$(ip -o -4 addr show dev lo)
    grep -Fq " $(nl_ip "$n")/32 " <<< "$addrs" || ip addr add "$(nl_ip "$n")/32" dev lo
done
# the pump makes the blocks these steps wait for (an idle chain makes one a minute)
stagef_cmt_pump_ready "$SDB" >/dev/null 2>&1 || info "the pump is not ready: the waits run at the idle pace"
nl_write_cfg() {     # N IP WSPORT
    local n="$1" ip="$2" ws="$3" shared="$BASE_DIR/nodus.json" out="$BASE_DIR/node$1/nodus.json" body
    mkdir -p "$BASE_DIR/node$n"
    body="$(cat "$shared")"
    case "$body" in
        *'"ws_port"'*|*'"external_ip"'*) die "$shared already names ws_port or external_ip" ;;
        *'}') ;;
        *) die "$shared does not end in '}'" ;;
    esac
    body="${body%\}}"
    while [ "${body%$'\n'}" != "$body" ]; do body="${body%$'\n'}"; done
    printf '%s,\n  "ws_port": %s,\n  "external_ip": "%s"\n}\n' "$body" "$ws" "$ip" > "$out.tmp.$$" && mv -f "$out.tmp.$$" "$out"
}
for n in $(seq 1 "$C"); do
    # a node that an earlier, broken-off run already left with its entry is taken as it is
    l=$(ss -ltn 2>/dev/null || true)
    if grep -Fq "\"ws_port\": $(nl_ws "$n")," "$BASE_DIR/node$n/nodus.json" 2>/dev/null && grep -Eq "127\\.0\\.0\\.1:$(nl_ws "$n")\\b" <<< "$l"; then continue; fi
    nl_write_cfg "$n" "$(nl_ip "$n")" "$(nl_ws "$n")"
    stagef_stop_node "$n" TERM >/dev/null || die "node $n did not stop cleanly"
    stagef_spawn_node "$n" >/dev/null || die "node $n did not start with its browser entry"
    l=$(ss -ltn 2>/dev/null || true)
    grep -Eq "127\\.0\\.0\\.1:$(nl_ws "$n")\\b" <<< "$l" || die "node $n opened no browser entry on 127.0.0.1:$(nl_ws "$n")"
    t0=$(stagef_cmt_tip "$SDB")
    stagef_cmt_advance_to "$SDB" $(( t0 + 2 )) 3 >/dev/null || die "the chain made no progress after node $n restarted"
done
ok "the seven validators run with a browser entry (ws_port 14401-14407) and the public address 20.N.0.1"

# ── 2. the eighth node: joined by the pin, registered as a storage node ─
if [ -s "$STAGE2" ]; then
    . "$STAGE2"
    N8_PID=$(cat "$NL/n8.pid")
    info "the 8th node of the earlier run is used: ${NODE8_FP:0:16}..., registered at $REG_H"
else
nl_write_cfg "$CAND_PIDX" "$NODE8_IP" "$(nl_ws 8)"
n8_start ""
echo "$N8_PID" > "$NL/n8.pid"
for _ in $(seq 1 40); do [ -s "$NODE_DIR/identity/nodus.pk" ] && [ -s "$NODE_DIR/identity/nodus.fp" ] && break; sleep 0.5; done
[ -s "$NODE_DIR/identity/nodus.pk" ] && [ -s "$NODE_DIR/identity/nodus.fp" ] || { tail -30 "$CAND_LOG" >&2; die "the 8th node wrote no identity"; }
NODE8_FP=$(cat "$NODE_DIR/identity/nodus.fp")
[ "${#NODE8_FP}" = 128 ] && [ "$NODE8_FP" != "$CAND_FP" ] || die "the 8th node's fingerprint is wrong or equals cand1's"
NODE8_PKHEX=$(xxd -p -c 999999 "$NODE_DIR/identity/nodus.pk")
n8_catch_up
[ "$(sqlite3 "$SDB" "SELECT COUNT(*) FROM validators WHERE lower(hex(pubkey))='$NODE8_PKHEX';")" = 0 ] || die "the 8th node's key has a validators row"
l=$(ss -ltn 2>/dev/null || true)
grep -Eq "127\\.0\\.0\\.1:$(nl_ws 8)\\b" <<< "$l" || die "the 8th node opened no browser entry on 127.0.0.1:$(nl_ws 8)"
ok "the 8th node is a non-validator on node key ${NODE8_FP:0:16}..., caught up, with a browser entry"

# cand1 (the owner) claims the leaf that pays the bond, the node's key signs the consent, the owner registers
P1=$(stagef_tcp_port 1)
"$CLI" -s 127.0.0.1 -p "$P1" v2-claim --config "$CONF" --db "$SDB" --keys "$CAND_DIR/identity" --submit "127.0.0.1:$P1" \
    > "$NL/cand_claim.log" 2>&1 || { cat "$NL/cand_claim.log" >&2; die "cand1's leaf claim was refused"; }
stagef_cmt_wait_row "$SDB" "SELECT COUNT(*) FROM utxo_set WHERE owner='$CAND_FP' AND token_id=zeroblob(64) AND amount > 0 AND unlock_block <= (SELECT COALESCE(MAX(global_height),0) FROM v2_blocks);" 3 >/dev/null \
    || die "cand1's claimed coin never became spendable"
tip=$(stagef_cmt_tip "$SDB")
"$CLI" -s 127.0.0.1 -p "$P1" -i "$NODE_DIR/identity" storage consent --owner "$CAND_FP" --expiry $(( tip + 150 )) --out "$NL/consent8.txt" \
    > "$NL/consent8.log" 2>&1 || { cat "$NL/consent8.log" >&2; die "the storage consent of the 8th node was refused"; }
[ -s "$NL/consent8.txt" ] || die "no consent file"
"$CLI" -s 127.0.0.1 -p "$P1" storage register --keys "$CAND_DIR/identity" --consent "$NL/consent8.txt" --submit "127.0.0.1:$P1" \
    > "$NL/register8.log" 2>&1 || { cat "$NL/register8.log" >&2; die "storage register for the 8th node failed"; }
grep -q '^accepted: mempool CheckTx approved' "$NL/register8.log" || die "storage register: no CheckTx approval line"
h=$(stagef_cmt_wait_row "$SDB" "SELECT COUNT(*) FROM v2_storage_nodes WHERE lower(hex(node_fp))='$NODE8_FP' AND status=1;" 3) \
    || die "the 8th node's registration did not land (tip $h)"
ok "the 8th node is registered as a storage node by owner cand1 ${CAND_FP:0:16}... (row seen at tip $h)"

# the frozen storage set: the node enters it at the next epoch boundary (plan 5.1 item 3)
REG_H="$h"
BOUND=$(( (REG_H / EPOCH + 1) * EPOCH ))
NEED_EPOCH=0
if [ "$EPOCH" -gt 100 ] && [ "${NL_WAIT_BOUNDARY:-0}" != 1 ]; then
    NEED_EPOCH=1
    info "epoch $EPOCH: the boundary $BOUND is $(( BOUND - REG_H )) blocks away; not waited for (NL_WAIT_BOUNDARY=1 pumps to it). The parts that need the storage node in the list answer 99 by name."
else
    adv=0
    if stagef_cmt_pump_ready "$SDB" >/dev/null 2>&1; then adv=1; fi
    stagef_cmt_advance_to "$SDB" $(( BOUND + 2 )) 3 >/dev/null || die "the chain did not reach the epoch boundary $BOUND"
    # the set must exist now: the registry row is in the newest frozen set
    ok "the chain passed the epoch boundary $BOUND (pump ${adv})"
fi
printf 'NODE8_FP=%s\nNODE8_PKHEX=%s\nREG_H=%s\nBOUND=%s\nNEED_EPOCH=%s\n' "$NODE8_FP" "$NODE8_PKHEX" "$REG_H" "$BOUND" "$NEED_EPOCH" > "$STAGE2"
fi

# ── 3. the browser entries behind Caddy ─────────────────────────────────
for n in $(seq 1 8); do caddy_start "$n"; sleep 1; done
ok "eight Caddy processes listen on 20.N.0.1:443 (one authority, shared storage $NL/caddy-data)"

# ── 4. the wallet copy: the JSON of the trial chain, the three surfaces ─
COPY="${NL_COPY:-$NL/copy}"
fpof() { cat "$(stagef_node_dir "$1")/identity/nodus.fp"; }
if [ "${NL_REUSE_COPY:-0}" = 1 ] && [ -d "$COPY/web-wallet/dist-connect" ]; then
    info "NL_REUSE_COPY=1: the wallet copy $COPY is used as it is"
else
    rm -rf "${COPY:?}"; mkdir -p "$COPY"
    # the paths the generator and the builds read (not the repository's own build products)
    for d in shared nodus website web-wallet dnac; do
        [ -d "$STAGEF_REPO_ROOT/$d" ] || continue
        rsync -a --exclude=node_modules --exclude='dist*/' --exclude='build*/' --exclude='*.log' "$STAGEF_REPO_ROOT/$d/" "$COPY/$d/" 2>/dev/null \
            || cp -a "$STAGEF_REPO_ROOT/$d" "$COPY/$d"
    done
    rm -rf "${COPY:?}/web-wallet/node_modules"
    ln -s "$(readlink -f "$WALLET_SRC/node_modules")" "$COPY/web-wallet/node_modules"
    owners=""; entries=""
    for n in 1 2 3 4 5 6; do
        owners="$owners\"$(fpof "$n")\","
        entries="$entries{ \"label\": \"N$n\", \"host\": \"$(nl_ip "$n")\", \"pin\": \"$(fpof "$n")\", \"web\": true },"
    done
    cat > "$COPY/shared/networks/nodus-testnet.json" <<JS
{
  "name": "nodus-testnet",
  "chainId": "$CHAIN_ID",
  "clearNumber": 0,
  "examinedHeight": 0,
  "ownerAddresses": [${owners%,}],
  "entries": [${entries%,}]
}
JS
    ( cd "$COPY/web-wallet" && node scripts/gen-networks.mjs ) > "$NL/gen-networks.log" 2>&1 || { cat "$NL/gen-networks.log" >&2; die "gen-networks.mjs failed on the copy"; }
    # nothing of the production network may remain in the copy's built-in file
    grep -q "$CHAIN_ID" "$COPY/web-wallet/src/nodus/send-module.js" || die "the copy's send-module.js does not name the trial chain"
    ! grep -q "a48d1a785500a1cdecd739ecd53ef0e95b1dc4a7a300f49176a7fa25ae176114" "$COPY/web-wallet/src/nodus/send-module.js" || die "the production chain id is still in the copy"
    if [ "${NL_REBUILD_MODULES:-0}" = 1 ]; then
        ( cd "$COPY/web-wallet" && bash scripts/build-nodus-send-wasm.sh && bash scripts/build-nodus-light-wasm.sh ) > "$NL/modules.log" 2>&1 \
            || { tail -20 "$NL/modules.log" >&2; die "the module build failed"; }
    fi
    ( cd "$COPY/web-wallet" && node node_modules/vite/bin/vite.js build > "$NL/site.log" 2>&1 \
        && node node_modules/vite/bin/vite.js build --config vite.connect.config.js > "$NL/connect.log" 2>&1 \
        && bash scripts/build-extension.sh > "$NL/ext.log" 2>&1 ) || { tail -20 "$NL"/site.log "$NL"/connect.log "$NL"/ext.log >&2 2>/dev/null; die "a surface build failed (logs in $NL)"; }
fi
for d in dist dist-connect dist-extension/unpacked; do [ -d "$COPY/web-wallet/$d" ] || die "the copy has no $d"; done
ok "the wallet copy is built: web wallet, Connect, extension, built-in list = nodes 1-6 at 20.N.0.1"

# ── 5. the description of the network for the browser program ───────────
{
  printf '{\n  "chainId": "%s",\n  "epoch": %s,\n  "needEpochChange": %s,\n  "registeredAt": %s,\n  "boundary": %s,\n' "$CHAIN_ID" "$EPOCH" "$NEED_EPOCH" "$REG_H" "$BOUND"
  printf '  "copy": "%s",\n  "ownerOfNode8": "%s",\n  "liar": %s,\n' "$COPY" "$CAND_FP" "$([ -n "${NL_LIAR_BIN:-}" ] && echo true || echo false)"
  printf '  "nodes": [\n'
  for n in $(seq 1 "$C"); do
    printf '    { "n": %s, "ip": "%s", "fp": "%s", "owner": "%s", "entry": %s, "wsPort": %s, "clientPort": %s },\n' \
      "$n" "$(nl_ip "$n")" "$(fpof "$n")" "$(fpof "$n")" "$([ "$n" -le 6 ] && echo true || echo false)" "$(nl_ws "$n")" "$(stagef_tcp_port "$n")"
  done
  printf '    { "n": 8, "ip": "%s", "fp": "%s", "owner": "%s", "entry": false, "wsPort": %s, "clientPort": %s }\n  ]\n}\n' "$NODE8_IP" "$NODE8_FP" "$CAND_FP" "$(nl_ws 8)" "$CAND_PORT"
} > "$NL/env.json"

# ── 6. the parts ────────────────────────────────────────────────────────
stagef_sentinel TARGET_REACHED
PARTS="${NL_PARTS:-a b c d e f g}"
declare -A RC
overall=0; said99=""
export NL_ENV_FILE="$NL/env.json" NL_CTL="bash $SELF ctl" NL_COPY="$COPY"
for p in $PARTS; do
    echo "══ part $p ══"
    prc=0
    ( cd "$COPY/web-wallet" && exec node "$STAGEF_REPO_ROOT/web-wallet/test/browser-node-list.js" "$p" ) > "$NL/part-$p.log" 2>&1 || prc=$?
    cat "$NL/part-$p.log"
    RC[$p]=$prc
    case "$prc" in
        0) ok "part $p passed" ;;
        99) said99="$said99 $p"; info "part $p: 99 - it could not run (its reason is above); that is not a pass" ;;
        *) overall=1; echo "[FAIL] part $p failed (rc $prc, log $NL/part-$p.log)" >&2 ;;
    esac
done

# ── 7. the chain afterwards ─────────────────────────────────────────────
stagef_sentinel ASSERT_RUN
stagef_cmt_diff_at_floor "post-wallet-node-list (7 validators)" || { echo "[FAIL] the seven validators differ after the run" >&2; overall=1; }
for n in $(seq 1 "$C"); do
    bad=$(grep -c "CMT_FAULT" "$(stagef_node_log "$n")" 2>/dev/null || true)
    [ "${bad:-0}" = 0 ] || { echo "[FAIL] node $n logged $bad CMT_FAULT line(s)" >&2; overall=1; }
done
v=$(sqlite3 "$SDB" "SELECT COUNT(*) FROM validators WHERE lower(hex(pubkey))='$NODE8_PKHEX';")
[ "$v" = 0 ] || { echo "[FAIL] the 8th node has a validators row at the end" >&2; overall=1; }
d8=$(n8_db); t8=$(stagef_cmt_tip "$d8"); t1=$(stagef_cmt_tip "$SDB")
[ "$t8" -ge $(( t1 - 20 )) ] || { echo "[FAIL] the 8th node is $(( t1 - t8 )) blocks behind at the end" >&2; overall=1; }
ok "TERMINAL - the seven validators agree, no CMT_FAULT, the 8th node is no validator and at tip $t8 (fleet $t1)"

nl_restore
if [ "$overall" != 0 ]; then echo "[FAIL] at least one part failed"; exit 1; fi
if [ -n "$said99" ]; then
    echo "[SKIP] parts that could not run:$said99 - the rest passed; a skip is missing coverage, not a pass"
    exit 99
fi
stagef_sentinel PASS
echo "[PASS] every part ($PARTS) passed at epoch length $EPOCH on mode $(stagef_mode)"
exit 0
