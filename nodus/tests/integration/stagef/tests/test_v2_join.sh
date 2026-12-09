#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_v2_join.sh — a node loses its chain and rejoins by its pin
# ════════════════════════════════════════════════════════════════════
#
# WHAT IT PROVES
#   That a node whose data directory has been wiped can rejoin a live
#   Ledger V2 fleet using ONLY an operator-supplied genesis BlockID, and
#   converge to the same state_root as the six that never stopped. The
#   property that would be false if it failed: *a V2 fleet has a recovery
#   path for a node that lost everything, and that path needs no
#   database copied between machines.*
#
#   This is the V2 answer to a question the legacy lane answers
#   differently, and the difference is the reason this scenario had to be
#   written instead of pointing test_bootstrap_partial_wipe.sh (deleted
#   with the legacy lane in R3 W4) at a V2 cluster. A legacy node with no
#   chain asked its peers for the genesis
#   and adopts whatever a quorum agrees on. A V2 node does not: it adopts
#   a peer's genesis bundle ONLY if the bundle re-derives to the pin it
#   was given locally. The pin is a local trust anchor, so recovery is
#   deliberately impossible without it — and that is a property worth
#   pinning down, not a gap.
#
#   MIXED PAIR (optional, HF-11 plan docs/plans/approved/2026-12-09-hf11.md
#   §3.4 Tests, "mixed pair (new joiner <- old server, old joiner <- new
#   server)"): the same wipe-and-rejoin, twice, across the two builds —
#   (a) a joiner on the NEW build adopts from a fleet in which EVERY other
#   node runs the OLD build; (b) after the other six nodes are moved to the
#   NEW build, a joiner on the OLD build adopts from a fleet in which every
#   other node runs the NEW build. The bundle format is unchanged
#   (NDS.GBUNDLE.v5, plan §3.4 "Format"), so both directions must adopt.
#   The source of a download is chosen round-robin among the connected
#   peers (nodus_witness_v2_join.c join_pick_source), so a pair is
#   deterministic only if EVERY peer is of the build under test — which is
#   why (a) needs the whole fleet on the OLD build and (b) the whole fleet
#   on the NEW one. Each direction ends with the all-node state_root
#   comparison at a common floor.
#
# WHAT IT REQUIRES
#   Compile flags: NONE. A default nodus/build binary.
#   Environment: none of its own for the default part.
#   ⚠ A cluster from **stagef_up_v2.sh**, which writes $BASE_DIR/v2_genesis_pin.
#   The pin is READ from that file rather than re-derived: re-deriving it
#   here would be a second opinion about the chain's identity, and a
#   scenario is supposed to check the fleet's, not form its own.
#   MIXED PAIR (a SEPARATE bring-up, test_cmt_hf11.sh MIXED's convention):
#     STAGEF_NODUS_BIN_OLD   a nodus-server built from the generation-7
#                            parent of the HF-11 package, 3ee8dadff95bd6af8d41fe3aeac6c31c1c461fc8
#                            (schema S21), with the same short / production
#                            flags as the NEW build — see test_cmt_hf11.sh
#                            "BINARIES" for the worktree + cmake recipe
#     bring the cluster up with  STAGEF_NODUS_BIN=$STAGEF_NODUS_BIN_OLD
#     (all seven nodes start as the OLD build, S21 databases), then run this
#     scenario with STAGEF_NODUS_BIN = the NEW build (this tree). The part
#     engages only if every node's executable IS STAGEF_NODUS_BIN_OLD, the
#     two binaries differ and every node is a single process (combined
#     mode). In any other case — the variable unset, or a fleet on the
#     ordinary build — the pair is printed as MISSING COVERAGE (not a pass)
#     and the default part runs exactly as before.
#
# R3 W3 (C2d) — THE PIN IS 32 BYTES, NOT 64 (D-24 rev 4 item 1,
#   atlas-dec-8a88ea40d4ac8cd6d8c361dca9b7b2c7, APPROVED)
#   "the pin is 32 BYTES everywhere: --v2-genesis-pin takes 64 hex
#   characters = the chain id." nodus-server.c's parse_v2_pin refuses
#   anything but exactly 64 hex characters (:93-104); this scenario's own
#   length check is rewritten to match. And a version-3 chain never
#   writes a global_height=0 row to v2_blocks (genesis is a stored
#   DOCUMENT, not a block — nodus_v2_gen_config.c's required-key
#   message: "0 and 1 both start the chain at height 1 but are DIFFERENT
#   chain ids"), so "adopted" is read from the witness DB's FILENAME
#   instead — it embeds the derived chain id's first 16 bytes in the
#   SAME hex `join_adopt` itself writes (nodus_witness_v2_join.c
#   `witness_%s.db` over `chain32[0..15]`), so comparing filenames IS
#   comparing the derived identity, without a second read of the row
#   that no longer exists.
#
# WHAT IT LEAVES BEHIND
#   Node 6 has a brand-new data directory: its identity is preserved (the
#   validator set is genesis-fixed and a new key would not be in it), but
#   its databases are gone and rebuilt by adoption. It runs under a NEW
#   pid appended to pids.txt. Its nodus.log is TRUNCATED, not appended —
#   the scenario needs to distinguish this boot's lines from the original
#   one's, and a delta over a wiped-and-readopted node is not meaningful.
#   In a mode where node 6's witness is split (splitw, split) its
#   witness.log — where the role / LIVE lines are read — is truncated too;
#   every process of the node (core, and nodus-witness / nodus-storage
#   where the mode splits them) gets a NEW pid in pids.txt.
#   MIXED PAIR: node 6 is wiped and rejoined TWICE (its log truncated each
#   time) and nodes 1-5 and 7 are restarted once each, without a wipe, on
#   the NEW build (their S21 databases migrate to S22 on open). The run
#   ends with ALL SEVEN nodes on the NEW build: node 6 is restarted on it,
#   without a wipe, after the old-joiner direction (a NEW build opens the
#   S21 database the OLD joiner built). Every restart appends pids to
#   pids.txt. The chain advances throughout; nothing is voted.
#
# SPLIT S6 — RUNS IN EVERY MODE
#   The victim is stopped with stagef_stop_node (every process of node 6,
#   each found by its executable, attempt-bounded until all have exited)
#   and restarted with stagef_spawn_node (core with the mode's flags, then
#   nodus-witness / nodus-storage where split; the pin goes to the
#   process that runs the witness). It used to SKIP (99) on a split
#   victim. The MIXED PAIR is combined mode only (a split node would need
#   an OLD/NEW binary triple — decision 2026-10-01-nodus-component-split.md
#   item 23, see stagef_split_skip_if): in a split mode it is printed as
#   MISSING COVERAGE.
#
# HOW IT CAN LIE
#   - **"It came back up" is not "it rejoined".** A node that failed to
#     adopt would still listen and still serve DHT traffic, because nodus
#     keeps the DHT role when the witness module has no chain. So the
#     assertions are: a V2 chain database EXISTS again, its genesis block
#     id equals the fleet's, and the state_root matches. Not the port.
#   - **A stale database would pass a weaker check.** The wipe is
#     verified before the restart — if the old witness_*.db were still
#     there, "it has a chain" would be true without anything having been
#     adopted. That check is what makes the rest mean something.
#   - **The identity is deliberately NOT regenerated.** A fresh key would
#     not be in the genesis validator set, so the node would come back as
#     a non-validator and the scenario would be measuring something else
#     entirely while still going green.
#   - **A pin mismatch cannot produce a false pass**, only a hang: the
#     joiner refuses every bundle that does not re-derive to its pin, so
#     a wrong pin leaves the node chainless until the timeout fails it.
#   - **DELTA 1 (verifier CLAIM 20 note) — the adoption wait (120 x 1 s)
#     and the role+LIVE wait (30 x 1 s) are ATTEMPT-bounded, not a single
#     fixed timer deciding the verdict.** Each polls for a LOG LINE or a
#     DB row to appear and dies if it never does within the bound — the
#     same shape bring-up's own anti-vacuity loop uses, not the
#     `test_v2_partial_wipe.sh` `sleep 8` shape (fixed in that script,
#     DELTA 1 item 5) where one fixed sleep decided the whole outcome.
#   - **rc=99 means the cluster was not V2.** Coverage that did not
#     happen.
#   - **MIXED PAIR — which binary a node runs is read from /proc/<pid>/exe,
#     not from an environment variable.** The part engages only when all
#     seven nodes' executables are STAGEF_NODUS_BIN_OLD; (b) is entered only
#     after each restarted node's executable is read back as the NEW build
#     and the victim's as the OLD build (node_runs_srv). A wrong bring-up
#     therefore prints MISSING COVERAGE or FAILs; it cannot be mistaken for
#     a pass of the pair.
#   - **MIXED PAIR — catch-up is real only because the fleet is pumped.**
#     Before each wipe pump_fleet drives the chain MIXED_PUMP_BLOCKS (20)
#     heights forward with CLI pump spends on the build under test as the
#     producer, and every node must hold the target; the joiner then has to
#     replay those blocks. Without the pump a fresh bring-up stays at height 1
#     and "caught up to tip 1" proves no block replay (the run of 2026-12-09
#     15:50Z did exactly that). The pump needs the funder's genesis leaf
#     (stagef_cmt_pump_ready); an unusable pump FAILs, it never skips.
#   - **MIXED PAIR — the pair proves the bundle download, adoption and
#     catch-up across two builds, not their consensus rules.** Nothing is
#     voted: both builds run generation 7, so the all-node state_root
#     comparison is the ordinary one. The HF-11 edge is not crossed.
#   - **MIXED PAIR — "the OLD joiner's source is NEW" holds because every
#     peer was moved to the NEW build first**; if a restart did not take,
#     node_runs_srv FAILs the run rather than leaving a peer on the OLD
#     build to serve by chance.
#
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
. "$(dirname "$0")/../stagef_env.sh"

VICTIM=6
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

PIN=$(cat "$PINFILE")
[ "${#PIN}" = 64 ] || die "recorded pin is not 64 hex chars (32-byte chain id, D-24 rev 4)"

# ── MIXED PAIR gate: engaged only when the fleet really runs the OLD build ──
NEW_SRV="$STAGEF_NODUS_BIN"
OLD_SRV="${STAGEF_NODUS_BIN_OLD:-}"
node_runs_srv() {          # NODE BIN — a process of node NODE has the executable BIN
    local pat pid
    pat="-d $(stagef_node_dir "$1")/data"
    for pid in $(pgrep -f -- "$pat" || true); do
        [ "$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)" = "$(readlink -f "$2")" ] && return 0
    done
    return 1
}
MIXED=0
mixed_missing=""
if [ -z "$OLD_SRV" ]; then
    mixed_missing="STAGEF_NODUS_BIN_OLD is unset"
elif [ ! -x "$OLD_SRV" ]; then
    mixed_missing="STAGEF_NODUS_BIN_OLD ('$OLD_SRV') is not executable"
elif [ "$(readlink -f "$OLD_SRV")" = "$(readlink -f "$NEW_SRV")" ]; then
    mixed_missing="STAGEF_NODUS_BIN_OLD and STAGEF_NODUS_BIN are one binary — a pair of one build proves nothing"
else
    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        if stagef_node_is_split "$n" || stagef_node_is_storage_split "$n"; then
            mixed_missing="node$n is split in mode $(stagef_mode) — the pair needs single-process nodes (decision 2026-10-01-nodus-component-split.md item 23)"
            break
        fi
        if ! node_runs_srv "$n" "$OLD_SRV"; then
            mixed_missing="node$n is not running STAGEF_NODUS_BIN_OLD ($(readlink -f "$OLD_SRV")) — bring the cluster up with STAGEF_NODUS_BIN=\$STAGEF_NODUS_BIN_OLD (header)"
            break
        fi
    done
    [ -n "$mixed_missing" ] || MIXED=1
fi
if [ "$MIXED" = 1 ]; then
    echo "[info] MIXED PAIR engaged: all $STAGEF_COMMITTEE_SIZE nodes run the OLD build $(readlink -f "$OLD_SRV"); the NEW build is $(readlink -f "$NEW_SRV")"
else
    echo "[MISSING COVERAGE] mixed pair (new joiner <- old server, old joiner <- new server) not run: $mixed_missing — HF-11 plan §3.4 Tests names it; a missing part is not a pass"
fi

fleet_gid=$(basename "$ref_db")
fleet_tip=$(sqlite3 "$ref_db" "SELECT MAX(global_height) FROM v2_blocks;")
echo "[ok] fleet chain_db=$fleet_gid tip=$fleet_tip"

stagef_cmt_diff_at_floor "pre-v2-join" || exit 2

nd=$(stagef_node_dir "$VICTIM")
vlog=$(stagef_node_log "$VICTIM")   # the WITNESS lines: witness.log when split

# restart_on NODE NEWBIN OLDBIN — stop (TERM) the node running OLDBIN and start it on NEWBIN, no wipe
# (test_cmt_hf11.sh's helper). stagef_stop_node finds a node's process by the executable
# STAGEF_NODUS_BIN names, so the variable names the binary the node runs now for the stop and
# the new one for the start.
restart_on() {
    local n="$1" bin="$2" old="$3" src=0 save="$STAGEF_NODUS_BIN"
    STAGEF_NODUS_BIN="$old"
    stagef_stop_node "$n" TERM || src=$?
    STAGEF_NODUS_BIN="$save"
    [ "$src" = 0 ] || die "stopping node$n failed (stagef_stop_node rc=$src)"
    STAGEF_NODUS_BIN="$bin"
    stagef_spawn_node "$n" || { STAGEF_NODUS_BIN="$save"; die "node$n did not come back on $bin"; }
    STAGEF_NODUS_BIN="$save"
    node_runs_srv "$n" "$bin" || die "node$n is not running $(readlink -f "$bin") after the restart"
    echo "[ok] node$n restarted on $(readlink -f "$bin") (pids $STAGEF_NODE_PIDS)"
}

# join_victim STOPBIN STARTBIN — wipe node VICTIM (running STOPBIN) and rejoin it by the pin on
# STARTBIN; it must adopt the fleet's chain, report role + LIVE and catch up to the fleet's tip
# read just before (the global fleet_tip). Sets vt. The default call passes STAGEF_NODUS_BIN for
# both, i.e. exactly the pre-pair behaviour.
join_victim() {
    local stop_bin="$1" start_bin="$2" save="$STAGEF_NODUS_BIN" src=0 gid adopted role_ok live_ok

    # ── Wipe ────────────────────────────────────────────────────────
    # Every process of the node, each by its executable, waited for until all
    # have exited — the exit is waited for, not assumed (no `pgrep | head -1`).
    STAGEF_NODUS_BIN="$stop_bin"
    stagef_stop_node "$VICTIM" KILL || src=$?
    STAGEF_NODUS_BIN="$save"
    [ "$src" != 1 ] || die "node$VICTIM is not running"
    [ "$src" = 0 ] || die "stopping node$VICTIM failed (stagef_stop_node rc=$src: 2 = a process survived SIGKILL, 3 = the node was not whole — the [FAIL] line above)"
    echo "[ok] node$VICTIM stopped (pids $STAGEF_STOPPED_PIDS)"
    # The pre-S6 script slept 3 s after its kill; kept so the restart's timing
    # relative to the peers' view of the disconnect is unchanged. It decides
    # no verdict (the exit itself was waited for above).
    sleep 3

    # Everything except the identity. A fresh key would not be in the
    # genesis validator set and the node would rejoin as a non-validator —
    # green, and measuring something else.
    rm -f "$nd/data/"*.db "$nd/data/"*.db-wal "$nd/data/"*.db-shm \
          "$nd/data/.witness_db_seen" "$nd/data/.bootstrap_in_progress" \
          "$nd/data/.recovery_in_progress"
    rm -rf "$nd/data/archive"
    : > "$nd/nodus.log"
    [ "$vlog" = "$nd/nodus.log" ] || : > "$vlog"

    # Verified, not assumed: without this, "it has a chain" afterwards could
    # just be the old file nobody removed.
    ls "$nd/data/"witness_*.db >/dev/null 2>&1 && die "wipe did not remove the chain DB"
    echo "[ok] node$VICTIM wiped (identity kept, databases gone)"

    # ── Rejoin, with nothing but the pin ────────────────────────────
    # stagef_spawn_node: every process of the node in this mode, every pid
    # appended to pids.txt, the pin handed to the process that runs the
    # witness; it returns once the core's client port listens.
    STAGEF_NODUS_BIN="$start_bin"
    stagef_spawn_node "$VICTIM" --v2-genesis-pin "$PIN" \
        || { STAGEF_NODUS_BIN="$save"; die "node$VICTIM did not come up after the restart (the [FAIL] line above names the process: core client port, nodus-witness or nodus-storage)"; }
    STAGEF_NODUS_BIN="$save"
    echo "[ok] node$VICTIM restarted with ONLY the genesis pin (pids $STAGEF_NODE_PIDS)"

    # ── It must ADOPT, not merely start ─────────────────────────────
    adopted=0
    for _ in $(seq 1 120); do
        if ls "$nd/data/"witness_*.db >/dev/null 2>&1; then
            gid=$(basename "$(stagef_node_chain_db "$VICTIM")" 2>/dev/null || true)
            [ -n "$gid" ] && { adopted=1; break; }
        fi
        sleep 1
    done
    [ "$adopted" = 1 ] || {
        echo "--- node$VICTIM log tail ---" >&2
        tail -30 "$vlog" >&2
        die "node$VICTIM never adopted a chain — it is up and serving DHT with no witness role, which is exactly what 'it started' would have hidden"
    }
    [ "$gid" = "$fleet_gid" ] || die \
      "node$VICTIM adopted a DIFFERENT chain: $gid vs the fleet's $fleet_gid"
    echo "[ok] node$VICTIM adopted the fleet's chain ($gid)"

    # ANTI-VACUITY: the role line AND lane-live, not just an open handle —
    # a chain DB existing again is not the same as this node actually
    # resuming consensus on it (nodus_witness.c's own bring-up gate applies
    # with no less force to a joiner than to a fleet node).
    role_ok=0 live_ok=0
    for _ in $(seq 1 30); do
        if grep -q 'chain role: COMETBFT' "$vlog"; then role_ok=1; fi
        if grep -q 'cometbft lane LIVE' "$vlog"; then live_ok=1; fi
        if [ "$role_ok" = 1 ] && [ "$live_ok" = 1 ]; then break; fi
        sleep 1
    done
    [ "$role_ok" = 1 ] && [ "$live_ok" = 1 ] || die \
      "node$VICTIM has the chain but never reported COMETBFT role + lane LIVE (role=$role_ok live=$live_ok)"
    echo "[ok] node$VICTIM reports the COMETBFT role and is LIVE"

    # ── And catches up through the reactor's stored-part gossip ─────
    # R3 W3 (C2d) — there is no separate blocksync reactor on this lane:
    # wait_sync is ALWAYS false (D-23 rev 7 item 18,
    # nodus_witness.c:1564-1572), so a node behind its peers catches up
    # through the CONSENSUS reactor's own stored-part gossip
    # (reactor.go:575-590, ported) — the same channel that carries live
    # votes and proposals, not a bulk block-fetch protocol. Bounded by
    # progress (stall detection), never a bare sleep.
    vt=$(stagef_cmt_wait_height "$(stagef_node_chain_db "$VICTIM")" "$fleet_tip" 3) \
        || die "node$VICTIM adopted but did not catch up (stuck at $vt, fleet was $fleet_tip)"
    echo "[ok] node$VICTIM caught up to tip $vt"

    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        stagef_cmt_wait_height "$(stagef_node_chain_db "$n")" "$vt" 2 >/dev/null \
            || die "node$n never reached height $vt (mesh replication stalled)"
    done
}

# wait_caught_up NODE — the node's chain reaches the reference node's current tip (progress-bounded)
wait_caught_up() {
    local t h
    t=$(stagef_cmt_tip "$(stagef_node_chain_db "$REF")")
    [[ "$t" =~ ^[0-9]+$ ]] || die "node$REF's tip is unreadable ('$t')"
    h=$(stagef_cmt_wait_height "$(stagef_node_chain_db "$1")" "$t" 3) \
        || die "node$1 did not catch up after its restart (stuck at $h, node$REF at $t)"
}

# pump_fleet LABEL — drive the fleet MIXED_PUMP_BLOCKS heights past node REF's tip with pump
# spends (stagef_cmt_pump_to) and wait until every node holds the target, then re-read fleet_tip.
# Without it a fresh bring-up sits at height 1 (empty blocks only every 60 s), the joiner has no
# block to replay and "caught up" is vacuous; with it the joiner must replay blocks with
# transactions that were produced by the OTHER build.
MIXED_PUMP_BLOCKS=20
pump_fleet() {
    local label="$1" start target h prc n
    stagef_cmt_pump_ready "$ref_db" || die "$label: the CLI-SPEND pump is not usable on this bring-up (reason above)"
    start=$(stagef_cmt_tip "$ref_db")
    [[ "$start" =~ ^[0-9]+$ ]] || die "$label: node$REF's tip is unreadable ('$start')"
    target=$(( start + MIXED_PUMP_BLOCKS ))
    h=$(stagef_cmt_pump_to "$ref_db" "$target") && prc=0 || prc=$?
    case "$prc" in
        0) ;;
        1) die "$label: chain STALLED while pumping to $target (tip $h)" ;;
        2) die "$label: a pump spend was not included within 20 heights while pumping to $target (tip $h)" ;;
        *) die "$label: the pump faulted (rc $prc) while pumping to $target (tip $h) — its output is above" ;;
    esac
    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        h=$(stagef_cmt_wait_height "$(stagef_node_chain_db "$n")" "$target" 3) \
            || die "$label: node$n never reached height $target (stuck at $h)"
    done
    fleet_tip=$(sqlite3 "$ref_db" "SELECT MAX(global_height) FROM v2_blocks;")
    [ "$fleet_tip" -ge "$target" ] || die "$label: node$REF's tip $fleet_tip is below the pump target $target"
    echo "[ok] $label: fleet pumped from $start to $fleet_tip (>= $target) with transactions; every node holds $target"
}

if [ "$MIXED" = 1 ]; then
    # ── (a) new joiner <- old server: node VICTIM on NEW, the six peers all OLD ──
    echo "[info] MIXED PAIR (a): a NEW-build joiner adopts from six OLD-build peers"
    pump_fleet "MIXED PAIR (a) OLD-built chain"
    join_victim "$OLD_SRV" "$NEW_SRV"
    node_runs_srv "$VICTIM" "$NEW_SRV" || die "node$VICTIM is not running the NEW build after (a)"
    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        [ "$n" = "$VICTIM" ] || node_runs_srv "$n" "$OLD_SRV" || die "node$n is not on the OLD build during (a) — the source was not OLD by construction"
    done
    stagef_cmt_diff_at_floor "post-v2-join-mixed-new-joiner" || exit 2
    echo "[ok] MIXED PAIR (a): the NEW joiner adopted from OLD peers and all $STAGEF_COMMITTEE_SIZE nodes agree"

    # ── move the other six nodes to NEW, one at a time (quorum 5 of 7 holds) ──
    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        [ "$n" != "$VICTIM" ] || continue
        restart_on "$n" "$NEW_SRV" "$OLD_SRV"
        wait_caught_up "$n"
    done

    # ── (b) old joiner <- new server: node VICTIM on OLD, the six peers all NEW ──
    echo "[info] MIXED PAIR (b): an OLD-build joiner adopts from six NEW-build peers"
    pump_fleet "MIXED PAIR (b) NEW-built chain"
    join_victim "$NEW_SRV" "$OLD_SRV"
    node_runs_srv "$VICTIM" "$OLD_SRV" || die "node$VICTIM is not running the OLD build after (b)"
    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        [ "$n" = "$VICTIM" ] || node_runs_srv "$n" "$NEW_SRV" || die "node$n is not on the NEW build during (b) — the source was not NEW by construction"
    done
    stagef_cmt_diff_at_floor "post-v2-join-mixed-old-joiner" || exit 2
    echo "[ok] MIXED PAIR (b): the OLD joiner adopted from NEW peers and all $STAGEF_COMMITTEE_SIZE nodes agree"

    # ── leave the fleet on NEW: the victim's S21 database opens (migrates) under it ──
    restart_on "$VICTIM" "$NEW_SRV" "$OLD_SRV"
    wait_caught_up "$VICTIM"
    fleet_tip=$(sqlite3 "$ref_db" "SELECT MAX(global_height) FROM v2_blocks;")
    vt=$(stagef_cmt_wait_height "$(stagef_node_chain_db "$VICTIM")" "$fleet_tip" 3) \
        || die "node$VICTIM did not catch up on the NEW build (stuck at $vt, fleet was $fleet_tip)"
    for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
        node_runs_srv "$n" "$NEW_SRV" || die "node$n is not on the NEW build at the end of the pair"
    done
    stagef_sentinel ASSERT_RUN   # the terminal assertion is next
    stagef_cmt_diff_at_floor "post-v2-join" || exit 2

    stagef_sentinel PASS
    echo ""
    echo "[PASS] mixed pair: a NEW-build node rejoined by its pin from six OLD-build peers and an"
    echo "       OLD-build node rejoined by its pin from six NEW-build peers; each adopted the"
    echo "       fleet's chain, took its witness role, caught up, and all $STAGEF_COMMITTEE_SIZE nodes agreed at a"
    echo "       common floor; the fleet ends on the NEW build (tip $vt)."
    exit 0
fi

join_victim "$STAGEF_NODUS_BIN" "$STAGEF_NODUS_BIN"
stagef_sentinel ASSERT_RUN   # the terminal assertion is next
stagef_cmt_diff_at_floor "post-v2-join" || exit 2

stagef_sentinel PASS
echo ""
echo "[PASS] a wiped node rejoined a live Ledger V2 fleet with nothing but its"
echo "       identity and the genesis pin, adopted the fleet's chain, took its"
echo "       witness role, caught up to tip $vt, and all $STAGEF_COMMITTEE_SIZE nodes agree."
echo "[MISSING COVERAGE] mixed pair (new joiner <- old server, old joiner <- new server) was not run: $mixed_missing"
