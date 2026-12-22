#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_v2_partial_wipe.sh — the start-up check on a lost chain database
# ════════════════════════════════════════════════════════════════════
#
# WHAT IT PROVES
#   That a node which has had a chain and has LOST ITS CHAIN DATABASE
#   refuses to start, and says what is missing, that it will not start and
#   the two ways out (server/nodus_partial_wipe.h; docs/plans/approved/
#   2026-12-22-new-dht-kademlia.md 9.2, R23). The property that would be
#   false if it failed: *an operator who deletes the chain database by
#   accident is stopped, not silently turned into a new joiner.*
#
#   That the marker which ARMS the check is present on a node with a chain,
#   whether or not the old DHT's files nodus.db and channels.db exist: they
#   were part of the rule before the new DHT, no program opens them now.
#
#   That nothing else refuses: with the marker present and the chain
#   database in place, a node whose dht.db (and nodus.db, channels.db, where
#   an update left them) is gone BOOTS. The DHT's records come back from
#   the other holders.
#
# WHAT IT REQUIRES
#   Compile flags: NONE. A default nodus/build binary.
#   Environment: none. Needs $BASE_DIR/v2_genesis_pin for the restore,
#   which stagef_up_v2.sh writes. On a witness-split victim the
#   nodus-witness binary is STAGEF_NODUSWITNESS_BIN, the one the bring-up
#   used, of the same build.
#
# RUNS IN EVERY MODE
#   The check runs in the CORE (nodus_server_init_ex, in nodus-server and
#   nodus-core alike; decision 2026-10-01-nodus-component-split.md item 9),
#   so `try_boot` starts the victim's core ONLY — its core binary with the
#   mode's `--*-external` flags (stagef_core_cmd), never a bare
#   nodus-server, which on a split node's data directory would be a
#   combined server. Every other start / stop of the victim — the first
#   stop, the EXIT trap's restore, the final pin rejoin — uses
#   stagef_stop_node / stagef_spawn_node, i.e. ALL of the node's
#   processes: a nodus-witness or nodus-storage left running would hold
#   the very database files this scenario moves.
#
# THE WITNESS (operator ruling 2026-10-08, decision 2026-10-01-
# nodus-component-split.md "Canlıya alma öncesi iki OPEN maddenin kararı")
#   nodus-witness runs the SAME check itself (tools/nodus-witness.c main,
#   right after its data-directory lock) and exits 1. On a WITNESS-SPLIT
#   victim (stagef_node_is_split: splitw, split) `try_boot_witness` starts
#   the victim's nodus-witness ALONE (stagef_spawn_witness — the bring-up's
#   argv; no core, no storage) in the same states: it refuses, and in the
#   negative control it demonstrably boots (a NEW `Nodus witness v… running`
#   line, printed only after witness init and its IPC listen).
#   nodus-storage runs the check too (nodus_dht_ipc_open); that is
#   test_partial_wipe's (ctest), no process of it is started alone here.
#
# WHAT IT LEAVES BEHIND
#   Node 5 with a rebuilt data directory (wiped and re-adopted) under a
#   NEW pid (every process of it, in a split mode), and a truncated
#   nodus.log (and witness.log where its witness is split). On a
#   witness-split victim the try_boot_witness attempts append to its
#   witness.log, which the restore then truncates like the rest; their
#   SIGKILL leaves `nodus-witness.lock` and possibly a stale
#   `witness.sock` in the data directory (the restart re-locks the one and
#   re-creates the other). Node 5's boot.log (core attempts). Nothing else.
#
# HOW IT CAN LIE
#   - **"It did not come up" is not "the check refused it".** A node can
#     fail to start for a dozen reasons. The assertion is the check's own
#     line, `PARTIAL WIPE DETECTED`, in that boot's log — and the log is
#     truncated before each attempt so a line from an earlier attempt
#     cannot be counted.
#   - **The marker's absence must be tried too, or the refusal could come
#     from something else.** With the marker removed the SAME directory,
#     without a chain database, must demonstrably BOOT (the TCP port
#     accepts a connection, not merely "the process did not exit").
#   - **A node without its chain database and without the marker is a new
#     joiner**: the harness's network file has the pin and the peers, so it
#     may begin to download the chain the moment it runs. What such an
#     attempt created is removed before the next one (fresh_joiner_files),
#     and the saved chain database comes back only after that.
#   - **"dht.db is missing" needs a DHT in the core to say much.** Where the
#     victim's storage is external (splits, split) the core alone never opens
#     dht.db, and the attempt shows only that the check does not look at it.
#   - **The bounds are polls for a real outcome** (30 s in try_boot, 90 x 1 s
#     in try_boot_witness): the refusal line, or a listening port / a running
#     line. The controls require the POSITIVE result "booted", not merely
#     "anything but refused".
#   - **rc=99 means the cluster was not V2.** Coverage that did not
#     happen.
#   - **The witness's check is exercised ONLY on a witness-split victim
#     (splitw, split).** combined, splits, mixedw, mixeds and mixed (node 5
#     is combined or storage-only there) print `[info] … no nodus-witness
#     attempt` and PASS on the core path alone.
#   - **A witness attempt after a core attempt is meaningful only if the
#     core created nothing.** The scenario asserts that the chain database
#     is still absent before the witness's refusal attempt.
#
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
. "$(dirname "$0")/../stagef_env.sh"

VICTIM=5
REF=1
PINFILE="$BASE_DIR/v2_genesis_pin"

die() { echo "[FAIL] $*" >&2; exit 1; }

ref_db=$(stagef_node_chain_db "$REF")
[ -n "$ref_db" ] && [ -s "$ref_db" ] || die "no chain DB for node$REF"
has_v2=$(sqlite3 "$ref_db" \
    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='v2_blocks';" 2>/dev/null || echo 0)
if [ "${has_v2:-0}" = "0" ] || [ ! -s "$PINFILE" ]; then
    echo "[SKIP] not a Ledger V2 cluster with a recorded genesis pin — use stagef_up_v2.sh"
    exit 99
fi
stagef_sentinel SETUP_OK   # W4-H: the runner turns PASS-without-ASSERT_RUN into FAIL

nd=$(stagef_node_dir "$VICTIM")
data="$nd/data"

# The marker is the precondition for everything below. Core or the witness
# wrote it when the chain was open; nothing else could have put it there.
[ -f "$data/.witness_db_seen" ] || die \
  "node$VICTIM has a chain and no .witness_db_seen, so the check is DISARMED on it"
if [ -e "$data/nodus.db" ] || [ -e "$data/channels.db" ]; then
    echo "[ok] the marker is present (the check is armed); files of the old DHT are there too"
else
    echo "[ok] the marker is present (the check is armed) on a node without nodus.db and channels.db"
fi

vlog=$(stagef_node_log "$VICTIM")   # the WITNESS lines: witness.log when split

# Every process of the victim (core, and nodus-witness / nodus-storage
# where the mode splits them), each found by its executable, waited for
# until all have exited. "Not running" (rc 1) is fine here: try_boot kills
# its own core-only process, and the trap may run after the victim is
# already down. A process that survives SIGKILL (rc 2) is not, and neither
# is a node that was not whole (rc 3: fewer or more processes than its
# mode runs — stagef_stop_node has still stopped every one it found, so
# the trap's restore never moves files under a live process).
# The 2 s pause after the exit is the pre-S6 script's post-kill sleep,
# kept so the timing relative to the peers is unchanged; it decides no
# verdict.
stop_victim() {
    local rc=0
    stagef_stop_node "$VICTIM" KILL || rc=$?
    [ "$rc" = 2 ] && return 1
    [ "$rc" = 3 ] && return 1
    [ "$rc" = 0 ] && sleep 2
    return 0
}

# ── R3 W4 package H: the victim is restored on EVERY exit ────────────
# Sweep 5 (2026-09-17) aborted this scenario mid-way with node5 stopped
# and one of its database files moved into a backup directory; the five
# scenarios after it then ran on SIX nodes and reported that as their
# own failure. Under `set -e` a `die` (or any failing command) leaves the
# victim exactly like that. This trap runs on a NON-ZERO exit only: it
# puts back whatever this scenario moved out of the victim's data
# directory (the backups and the marker) and
# restarts the victim from its now-intact directory — the ordinary
# restart `test_v2_restart_convergence.sh` performs, not the pin
# rejoin (nothing was wiped). It does NOT wait for the victim to catch
# up: the next scenario's own height waits do that. On a clean exit the
# scenario has already restored the victim itself (below) and this trap
# does nothing. `PW_DOWN` is raised at the first stop and cleared once
# the pin rejoin has been asserted.
PW_DOWN=0

# Remove what a node that started without a chain database and without the
# marker may have made: the beginning of a download and a new marker. Called
# only while the node's own chain database is in pw_backup_chain.
fresh_joiner_files() {
    rm -f "${data:?}"/witness_*.db "${data:?}"/witness_*.db-wal "${data:?}"/witness_*.db-shm \
          "${data:?}/.witness_db_seen" "${data:?}/.bootstrap_in_progress"
}

pw_cleanup() {
    local rc=$?
    [ "$rc" -ne 0 ] || return 0
    [ "$PW_DOWN" -eq 1 ] || return 0
    echo "[cleanup] rc=$rc with node$VICTIM down — restoring its files and restarting it" >&2
    # Never move database files under a process that is still alive: rc 2 is
    # "survived SIGKILL". (rc 1 nothing ran, rc 3 fewer ran than the mode has:
    # everything is stopped.)
    local down=0
    stagef_stop_node "$VICTIM" KILL || down=$?
    if [ "$down" = 2 ]; then
        echo "[cleanup] a process of node$VICTIM is still alive — its files are NOT restored; they are in $BASE_DIR/pw_backup_*" >&2
        return 0
    fi
    if compgen -G "$BASE_DIR/pw_backup_chain/witness_*.db" >/dev/null; then
        fresh_joiner_files      # what a control attempt may have begun
    fi
    for b in "$BASE_DIR"/pw_backup_*; do
        [ -d "$b" ] || continue
        mv "$b"/* "$data"/ 2>/dev/null || true
        rmdir "$b" 2>/dev/null || true
    done
    [ -f "$BASE_DIR/pw_probe_marker" ] && mv "$BASE_DIR/pw_probe_marker" "$data/.witness_db_seen"
    # The pin is passed on EVERY restart here: with a chain database
    # present it is inert (nodus_witness_v2_join_arm returns before
    # arming when `w->db` is open), and if the failure happened AFTER the
    # wipe below (the rejoin never completed) the directory is empty and
    # the pin is exactly what lets the victim adopt again. Every process
    # of the node (stagef_spawn_node; the pin goes to the witness's
    # process); every pid appended to pids.txt.
    if stagef_spawn_node "$VICTIM" --v2-genesis-pin "$(cat "$PINFILE")"; then
        echo "[cleanup] node$VICTIM restarted (pids $STAGEF_NODE_PIDS); the next scenario's height wait covers its catch-up" >&2
    else
        echo "[cleanup] node$VICTIM restarted (pids $STAGEF_NODE_PIDS) but did not come up (the [FAIL] line above)" >&2
    fi
}
trap pw_cleanup EXIT

# Start the victim and report whether the gate refused it. The log is
# TRUNCATED first: a `PARTIAL WIPE DETECTED` line from a previous attempt
# would otherwise make every later attempt look like a refusal.
#
# DELTA 1 (verifier UNCOVERED FINDING 5, CONFIRMED) — a bare `sleep 8`
# used to decide the ENTIRE verdict: a gate that refuses correctly but
# takes longer than 8 s to print its line would read as "booted", and
# the negative control's `[ "$r" != "refused" ]` check would then read
# that late refusal as proof the gate was disarmed — a false GREEN in
# BOTH directions. Replaced with a bounded POLL (up to 30 s) for either
# real outcome: the refusal line appearing, or the TCP port actually
# accepting connections (not merely "the process is still alive", which
# a hung boot could satisfy without ever becoming a witness).
#
# Split S6: the CORE only — the gate's owner (header). stagef_core_cmd
# gives the victim's core binary with the mode's flags; no nodus-witness or
# nodus-storage is started, so "booted" means the core passed the gate and
# listens.
try_boot() {
    : > "$nd/boot.log"
    stagef_core_cmd "$VICTIM" "$BASE_DIR/nodus.json"
    # shellcheck disable=SC2046
    "${STAGEF_CMD[@]}" $(stagef_seed_args) > "$nd/boot.log" 2>&1 &
    local bp=$! tcp result=""
    tcp=$(stagef_tcp_port "$VICTIM")
    for _ in $(seq 1 60); do
        if grep -q 'PARTIAL WIPE DETECTED' "$nd/boot.log"; then
            result="refused"; break
        fi
        if ss -lt 2>/dev/null | grep -Eq "[:.]${tcp}\\b"; then
            result="booted"; break
        fi
        if ! kill -0 "$bp" 2>/dev/null; then
            # ORCHESTRATOR (sweep 5): the refusal prints its line and exits
            # within the same half-second, so a poll that grepped BEFORE
            # the write and tested liveness AFTER the exit misclassified a
            # correct refusal as "died-other" (measured: boot.log held
            # "PARTIAL WIPE DETECTED … REFUSING START", verdict died-other).
            # Once the process is gone its log is final — read it once more
            # before deciding.
            if grep -q 'PARTIAL WIPE DETECTED' "$nd/boot.log"; then
                result="refused"; break
            fi
            result="died-other"; break
        fi
        sleep 0.5
    done
    kill -9 "$bp" 2>/dev/null || true
    wait "$bp" 2>/dev/null || true
    echo "${result:-timeout}"
    return 0
}

# try_boot_witness — witness-split victim only (header, THE WITNESS GATE):
# start the victim's nodus-witness ALONE (stagef_spawn_witness: the
# bring-up's argv, appending to witness.log) and report whether the gate
# refused it. Only the bytes witness.log gains after this spawn are read
# (the _stagef_wait_up pattern: the file is appended to, and an earlier
# attempt's lines are still in it; process substitution, not a pipe into
# `grep -q`, because of pipefail). Outcomes, polled up to 90 x 1 s — the
# bring-up's own bound for the witness's running line (stagef_spawn_node):
#   refused    — `PARTIAL WIPE DETECTED` in the new bytes;
#   booted     — a new `Nodus witness v… running` line (printed after
#                witness init and the IPC listen, nodus-witness.c);
#   died-other — the process exited with neither line (its final log is
#                read once more first, as in try_boot);
#   timeout    — neither within the bound.
# The witness is then SIGKILLed and the function waits (30 x 0.5 s,
# stagef_stop_node's bound) until it has exited: its exclusive lock on
# nodus-witness.lock lives as long as the process, and a next attempt
# started under it would die as "held by another nodus-witness".
# "survived-kill" when it does not exit.
try_boot_witness() {
    local wlog off wp result="" gone=0
    wlog="$(stagef_node_witness_log "$VICTIM")"
    off=$(stat -c %s "$wlog" 2>/dev/null || echo 0)
    wp=$(stagef_spawn_witness "$VICTIM")
    for _ in $(seq 1 90); do
        if grep -q -- 'PARTIAL WIPE DETECTED' < <(tail -c +"$(( off + 1 ))" "$wlog" 2>/dev/null); then
            result="refused"; break
        fi
        if grep -q -- 'Nodus witness v.* running' < <(tail -c +"$(( off + 1 ))" "$wlog" 2>/dev/null); then
            result="booted"; break
        fi
        if _stagef_pid_gone "$wp"; then
            if grep -q -- 'PARTIAL WIPE DETECTED' < <(tail -c +"$(( off + 1 ))" "$wlog" 2>/dev/null); then
                result="refused"; break
            fi
            result="died-other"; break
        fi
        sleep 1
    done
    kill -9 "$wp" 2>/dev/null || true
    for _ in $(seq 1 30); do
        if _stagef_pid_gone "$wp"; then gone=1; break; fi
        sleep 0.5
    done
    [ "$gone" = 1 ] || result="survived-kill"
    echo "${result:-timeout}"
    return 0
}

chain_db_absent() { ! compgen -G "$data/witness_*.db" >/dev/null; }

# The refusal says what is missing, that the node will not start and both ways
# out, in one line. $1: the log, $2: where this attempt's bytes begin (1-based).
refusal_line_complete() {
    local line
    line=$(tail -c +"$2" "$1" | grep 'PARTIAL WIPE DETECTED' || true)
    [ "$(printf '%s\n' "$line" | wc -l)" = 1 ] || return 1
    case "$line" in
        *"chain database"*"will not start"*"restore the chain database from a backup"*".witness_db_seen"*) return 0 ;;
        *) return 1 ;;
    esac
}

if stagef_node_is_split "$VICTIM"; then
    echo "[info] $(stagef_mode): node$VICTIM's witness is split — the check is also asserted on its nodus-witness started alone"
else
    echo "[info] $(stagef_mode): node$VICTIM has no nodus-witness — no nodus-witness attempt; the witness's own check is NOT covered by this run"
fi

stagef_cmt_diff_at_floor "pre-v2-partial-wipe" || exit 2
PW_DOWN=1   # from here on, an abnormal exit must put node$VICTIM back
stop_victim || die "stopping node$VICTIM failed (a process survived SIGKILL, or the node was not whole — the [FAIL] line above)"

# ── Files whose loss is no reason to refuse ─────────────────────────
bak="$BASE_DIR/pw_backup_dht"
rm -rf "${bak:?}"; mkdir -p "$bak"
moved=""
for f in dht.db nodus.db channels.db; do
    if [ -e "$data/$f" ]; then
        mv "$data/$f"* "$bak"/ || die "moving $f failed"
        moved="$moved $f"
    fi
done
[ -e "$bak/dht.db" ] || die "node$VICTIM has no dht.db: its DHT never opened its store"
r=$(try_boot)
[ "$r" = "booted" ] || die \
  "with the marker and the chain database present and$moved missing the node reported '$r' instead of booting"
echo "[ok]$moved missing -> boots: only the chain database is asked for"
rm -f "${data:?}"/dht.db "${data:?}"/dht.db-wal "${data:?}"/dht.db-shm
mv "$bak"/* "$data"/ || die "putting$moved back failed"
rmdir "$bak"

# ── The chain database ──────────────────────────────────────────────
bak="$BASE_DIR/pw_backup_chain"
rm -rf "${bak:?}"; mkdir -p "$bak"
mv "$data"/witness_*.db* "$bak"/ || die "no chain database to move"
r=$(try_boot)
[ "$r" = "refused" ] || die \
  "with the chain database missing the node reported '$r', not a refusal — a node that lost its chain would have started as a new joiner"
refusal_line_complete "$nd/boot.log" 1 || die \
  "the refusal is not the one line that names the chain database, says that the node will not start and gives both ways out"
echo "[ok] chain database missing -> the core will not start"

if stagef_node_is_split "$VICTIM"; then
    chain_db_absent || die \
      "a chain database appeared after the core's refused boot — a witness attempt now would prove nothing"
    wfrom=$(( $(stat -c %s "$(stagef_node_witness_log "$VICTIM")" 2>/dev/null || echo 0) + 1 ))
    r=$(try_boot_witness)
    [ "$r" = "refused" ] || die \
      "with the chain database missing node$VICTIM's nodus-witness (started alone) reported '$r', not a refusal"
    refusal_line_complete "$(stagef_node_witness_log "$VICTIM")" "$wfrom" || die \
      "the witness's refusal is not the one complete line"
    echo "[ok] chain database missing -> nodus-witness will not start"
fi

# ── The other half: without the marker the SAME state must boot ─────
# This is what proves the refusals came from the ARMED check and not from the
# missing file on its own. It is also the second way out the line names.
mv "$data/.witness_db_seen" "$BASE_DIR/pw_probe_marker"
if stagef_node_is_split "$VICTIM"; then
    r=$(try_boot_witness)
    [ "$r" = "booted" ] || die \
      "node$VICTIM's nodus-witness did not demonstrably BOOT with no marker (result: '$r')"
    echo "[ok] the same directory with NO marker -> nodus-witness boots: its refusal above was the ARMED check"
    fresh_joiner_files
fi
r=$(try_boot)
[ "$r" = "booted" ] || die \
  "the node did not demonstrably BOOT with no marker (result: '$r') — either it refused (then the refusals above prove nothing about the marker) or it neither refused nor came up listening within the bound"
echo "[ok] the same directory with NO marker -> boots: the refusal above was the ARMED check"
fresh_joiner_files
mv "$bak"/* "$data"/ || die "putting the chain database back failed"
rmdir "$bak"
mv "$BASE_DIR/pw_probe_marker" "$data/.witness_db_seen"

# ── Restore, the V2 way ─────────────────────────────────────────────
# Not by re-bootstrapping from peers — that is the legacy path and does
# not exist here. Wipe and rejoin on the pin.
stop_victim || die "stopping node$VICTIM failed (a process survived SIGKILL, or the node was not whole — the [FAIL] line above)"
rm -f "$data"/*.db "$data"/*.db-wal "$data"/*.db-shm \
      "$data/.witness_db_seen" "$data/.bootstrap_in_progress"
rm -rf "$data/archive"
: > "$nd/nodus.log"
[ "$vlog" = "$nd/nodus.log" ] || : > "$vlog"
PIN=$(cat "$PINFILE")
# Every process of the node; the pin goes to the witness's process.
stagef_spawn_node "$VICTIM" --v2-genesis-pin "$PIN" \
    || die "node$VICTIM did not come up after the restore (the [FAIL] line above names the process: core client port, nodus-witness or nodus-storage)"
echo "[ok] node$VICTIM restarted for the pin rejoin (pids $STAGEF_NODE_PIDS)"

fleet_tip=$(sqlite3 "$ref_db" "SELECT MAX(global_height) FROM v2_blocks;")
# stagef_cmt_wait_height takes a fixed DB PATH; the victim has none until
# it adopts (stagef_node_chain_db globs for whatever witness_*.db exists
# right now, which is nothing before adoption), so this loop re-resolves
# the path on every poll instead of calling the helper once.
vt=-1
for _ in $(seq 1 180); do
    vdb=$(stagef_node_chain_db "$VICTIM")
    if [ -n "$vdb" ]; then
        vt=$(sqlite3 "$vdb" "SELECT COALESCE(MAX(global_height),-1) FROM v2_blocks;" 2>/dev/null || echo -1)
        [ "$vt" -ge "$fleet_tip" ] && break
    fi
    sleep 1
done
[ "$vt" -ge "$fleet_tip" ] || die "node$VICTIM did not rejoin after the restore (tip $vt < fleet $fleet_tip)"
echo "[ok] node$VICTIM restored by rejoining on its pin (tip $vt)"
PW_DOWN=0   # the victim is back on its own; the EXIT trap has nothing to do

# ANTI-VACUITY: it must have come back as a COMETBFT witness, not merely
# a DHT-only process with a chain file on disk (nodus keeps serving DHT
# when the witness module never armed — stagef_up_v2.sh's own bring-up
# gate exists for exactly that reason; this restore path deserves no less).
role_ok=0 live_ok=0
for _ in $(seq 1 30); do
    if grep -q 'chain role: COMETBFT' "$vlog"; then role_ok=1; fi
    if grep -q 'cometbft lane LIVE' "$vlog"; then live_ok=1; fi
    if [ "$role_ok" = 1 ] && [ "$live_ok" = 1 ]; then break; fi
    sleep 1
done
[ "$role_ok" = 1 ] && [ "$live_ok" = 1 ] || die \
  "node$VICTIM adopted a chain but never reported COMETBFT role + lane LIVE (role=$role_ok live=$live_ok) — it may be up as a DHT-only process"
echo "[ok] node$VICTIM re-established the COMETBFT role and went LIVE"

for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
    stagef_cmt_wait_height "$(stagef_node_chain_db "$n")" "$vt" 2 >/dev/null \
        || die "node$n never reached height $vt (mesh replication stalled)"
done
stagef_sentinel ASSERT_RUN   # the terminal assertion is next
stagef_cmt_diff_at_floor "post-v2-partial-wipe" || exit 2

stagef_sentinel PASS
echo ""
echo "[PASS] a node that lost its chain database will not start and says why; the"
echo "       loss of dht.db stops nothing; with the marker removed the same"
echo "       directory booted, which is what makes the refusal mean something."
