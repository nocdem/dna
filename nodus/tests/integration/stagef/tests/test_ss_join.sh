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
#     3. FALSE-PASS GUARD (the table's own), read once the node has saved block
#        S + 1: the node's block store BASE is S + 1 - no block part
#        ("P:<h>:<i>") of height <= S exists, so no block <= S was fetched;
#     4. the evidence-window backfill is the plan's: the worker logs "backfill
#        of <span> heights [low, S]" with low = max(initial height, S - N),
#        N = 83 E - 1 (DNAC_HF10_MAX_AGE_BLOCKS); at E = 15 and S = 1440 that
#        is 196 (the FULL window); at E = 720 the window is longer than the
#        chain and the CLAMP at the initial height is what is asserted (both
#        printed as measured). The rows are in the database: `ssBackfillLow`
#        and the lowest header are >= low (a later prune of expired evidence
#        may move them up, never down);
#     5. it reaches the fleet's tip and then VOTES: node 1's v2_attendance row
#        for its voter id signs a height ABOVE the tip it had caught up to (it
#        signed before the wipe, so "above S" alone would prove nothing);
#     6. 7/7 state_root at a common floor (stagef_cmt_diff_at_floor over nodes
#        1..7, the state-synced node being node 6).
#   EXTRA NODE (the plan's "9th node"): a node that was never there - a fresh
#   identity, no seat, an empty disk - joins by state sync the same way
#   (assertions 1-4) and reaches the tip; its block row at a common height
#   equals node 1's (the "+1" of "7/7 + 1 state_root"). It does not vote (it is
#   not bonded).
#   RUN B (only when EVERY node runs a -DQGP_FAULT_INJECT=ON build, see FLAGS).
#   The same join of node 6 while EVERY other node (1-5 and 7, six serving
#   peers) carries NODUS_FAULT_SS_CORRUPT_BUDGET=<one shared counter file>
#   holding N - 2 = 5: each chunk answer any of them serves takes one off the
#   counter and flips one bit of the chunk, until it reads 0 (flock; the file
#   is the only state shared between the nodes). The first chunk the joiner is
#   given is therefore CERTAINLY corrupt, the number of corrupt answers is
#   exactly 5 and so at most 5 of the 6 peers can be rejected: an honest
#   answer certainly follows. Node 5 also advertises one snapshot it does not
#   hold, 100 epochs above the chain, with a wrong hash
#   (NODUS_FAULT_SS_FORGED_SNAPSHOT=100). The join STILL ends restored from the
#   real snapshot (assertions 1-6), and this is asserted, not hoped for:
#     - the counter file reads 0 afterwards and the nodes' logs carry exactly
#       5 "QGP_FAULT_INJECT: serving a corrupt chunk" lines;
#     - the joiner's log carries "chunk <i> does not match the snapshot
#       metadata" (nodus_witness_ss_app.c nodus_ss_app_row_apply: RETRY +
#       refetch + the sender rejected; at most 5 retry events of the 32 the
#       syncer allows per snapshot, cmt_ss_syncer.h
#       CMT_SS_DEFAULT_MAX_SNAPSHOT_RETRIES) and no more such lines than
#       corrupt answers were served;
#     - the forged snapshot's "Discovered new snapshot height=<S>" is
#       followed by a rejection / failure line (this one is not forced by the
#       counter: node 5's advertisement may not be seen, and is then printed
#       as MISSING COVERAGE).
#   RUN B2 (fault-inject build, as RUN B; plan section 6 row T-HX "disagreeing
#   providers"). Node 2 carries NODUS_FAULT_SS_DISAGREE=<the newest common
#   snapshot height S>: nodus_ss_bf_serve_range (nodus_witness_read_svc.c)
#   serves EVERY light block of height >= S, in every request shape and for
#   every asker, with an AppHash that differs and a commit block id that is
#   recomputed (no first-request latch: which peer happened to walk or fetch
#   first decides nothing): it passes LightBlock.ValidateBasic and
#   conflicts with the honest block, but its signatures do not verify. The
#   joiner (wiped, honest peers otherwise) must END RESTORED with node 2
#   examined and removed: its log carries "witness <i> serves a block at
#   height <h> that differs from ours: examining it from the pinned genesis"
#   and "witness <i> examined: its conflicting block does not verify from the
#   pinned genesis, the witness is removed" (nodus_witness_ss_r1.c examine /
#   nss_r1_detect, EX_BAD) and node 2's log carries "serving a disagreeing
#   light block"; no attack lock, assertions 1-6 and 7/7 + the joiner's
#   state_root. (Two validly SIGNED conflicting chains still cannot be
#   produced by the harness: the attack outcome stays with test_ss_r1 /
#   test_ss_root / test_ss_wire.)
#   RUN D (fault-inject build, as RUN B; plan section 6 row T-CR "between
#   adoption and S+1 (twice, DV-10)" at node level). Node 6, wiped, joins with
#   NODUS_FAULT_SS_POINT=adopt.after_rename: the process ends right after the
#   rename that adopts the restored database (nodus_ss_unit_adopt), before
#   block S+1. Its second start, with NODUS_FAULT_SS_POINT=start.offline_kept,
#   ends inside nodus_cmt_node_init right after the DV-10 branch kept the
#   offline state sync height (empty block store). After each crash the live
#   database holds the origin record S, the offline height S and no block part.
#   The third start (no variable) resumes block sync at S+1 without a second
#   restore (assertions 1-6, same S, no adoption line), and the fourth start
#   (blocks saved) resets the offline height to 0. Each crash is identified by
#   its line "QGP_FAULT_INJECT: state sync crash point <name> hit 1, exit 77"
#   (nss_fault_point, stderr = the node's log) and the process being gone.
#   RUN C (always). A WRONG manual root (state_sync_trust_height of a real
#   height with a header hash whose first nibble is changed): phase_a of
#   nodus_witness_ss_jrun.c takes the manual branch ONLY (no fall-through to
#   the automatic root), the light client refuses it ("the manual root was
#   refused by the light client") and the attempt ends in today's adoption
#   ("falling back to block sync from genesis", ARCHITECTURE 20.6 outcomes): no
#   `ssOrigin` record, block parts at or below the snapshot height (a full
#   replay), the node reaches the tip and 7/7 agree. It is NOT locked (no
#   state_sync_attack.lock): a wrong root is a refused root, not an attack.
#
#   RUN E (always). A CORRECT manual root ABOVE the snapshot height: the
#   operator's root (state_sync_trust_height = TE, a recent committed height,
#   state_sync_trust_hash = its real block id from node 1) is accepted by the
#   light client, the backwards walk from TE down to S + 3 runs (log line "the
#   backwards walk from height <TE> down to <S+3> is prefetched from <n>
#   peers" - the bounded parallel prefetch of plan 4.3 item 6), and the join
#   ENDS RESTORED (assertions 1-6, 7/7 state_root). The wall-clock seconds from
#   the node's start to the adoption line are PRINTED ("[measured] RUN E: ...")
#   and asserted nothing: they are a measurement, not a bound.
#   WHEN THE PREFETCH LINE IS DUE (nodus_witness_ss_jrun.c back_prefetch_start):
#   the heights S + 3 .. TE - 1 are prefetched, so the line exists exactly when
#   TE - 1 - (S + 3) + 1 = TE - S - 3 >= 2, i.e. S <= TE - 5, for the snapshot
#   S the joiner actually restores (the syncer takes the newest snapshot the
#   peers advertise, cmt_ss_pool_best; one above TE is verified forward and has
#   no backwards walk; snapshot heights are multiples of E x
#   STAGEF_SNAPSHOT_INTERVAL_EPOCHS). The script therefore (1) waits, tip-
#   progress-bounded, until the tip T sits at least 8 blocks after the last
#   snapshot boundary B (TE = T - 3 >= B + 5, so every snapshot up to B has
#   TE - S - 3 >= 2) and at least 3 blocks before the next boundary (so the
#   next snapshot is unlikely to appear while the joiner discovers), and (2)
#   after the restore reads the S the node really restored (the ssOrigin
#   record) and asserts the line EXACTLY by that S: present with "down to
#   <S+3>" when TE - S - 3 >= 2, ABSENT when it is not. When a boundary
#   snapshot still appeared during the join (S > TE - 5: honest, possible), the
#   walk legitimately does not run (the light client verifies a height at or
#   above the root forwards, cmt_light_client.c verify_light_block: no error,
#   only no backwards walk): that is printed as MISSING COVERAGE, never a pass
#   and never a failure. The 3-block margin is about 3 x
#   STAGEF_CMT_EMPTY_INTERVAL_MS (60 s default) on an idle chain, plus the
#   snapshot production after the boundary; on a busy chain blocks are faster
#   and the margin shorter in time. Not measured here.
#
# NOT COVERED HERE (printed as MISSING COVERAGE, never a pass)
#   - "disagreeing providers" with two validly SIGNED conflicting chains: the
#     harness cannot produce one (a signing tool for forged blocks does not
#     exist); RUN B2 covers the bad-witness half (examine -> EX_BAD -> removal);
#     the attack / unresolved outcomes are the unit tests test_ss_r1,
#     test_ss_root (t_r1_attack_latches, t_r1_unresolved_latches) and test_ss_wire.
#   - T-HX720's refusal-path-only variant (no snapshot reachable at production
#     constants: OfferSnapshot REJECT for S < B1 + 2E, no join to a snapshot):
#     not implemented; without a snapshot this scenario SKIPs 99.
#
# WHAT IT REQUIRES
#   * A cluster brought up by stagef_up_v2.sh with STAGEF_STATE_SYNC=1 (every
#     node: state_sync_serve, snapshot_interval_epochs, snapshot_keep; the
#     file stagef_env.sh stagef_write_nodus_json writes) in COMBINED mode, and
#     driven past the generation-7 edge and the first boundary S >= B1 + 2E so
#     that producers HOLD a snapshot (run test_cmt_hf10.sh / test_cmt_hf11.sh
#     first, or pump to it). No snapshot on the peers = SKIP 99 with the
#     reason (a skip is missing coverage).
#   * T-HX15: STAGEF_EPOCH_LENGTH=15 and the short-epoch build of README
#     "Quick start" (S = 1440 needs the chain at height >= 1442; a smaller S
#     runs and prints that the FULL backfill window was NOT reached).
#     T-HX720: production constants, SAFETY grace 15 (test_cmt_hf10.sh:66-77);
#     it reaches a snapshot only if the chain got to a boundary S >= B1 + 2E
#     on its own (that run's own header); otherwise this scenario SKIPs 99.
#   * sqlite3, openssl.
# FLAGS vs ENVIRONMENT
#   compile flags : none for RUN A, the extra node, RUN C and RUN E. RUN B,
#                   RUN B2 and RUN D need -DQGP_FAULT_INJECT=ON with
#                   -DCMAKE_BUILD_TYPE=Debug on nodus-server AND nodus-cli of
#                   ONE build (CMake refuses the flag in Release); the hooks
#                   are nodus_witness_ss_app.c (serve rows: corrupt chunk,
#                   forged snapshot), nodus_witness_read_svc.c
#                   nodus_ss_bf_serve_range (the disagreeing provider) and
#                   nodus_witness_ss_fault.h (crash points). Detected from the
#                   startup line "consensus build constants: ... fault_inject
#                   ON" on all nodes (test_cmt_hf10.sh's way); none ON = those
#                   runs are MISSING COVERAGE; a mixed fleet FAILS.
#   environment   : STAGEF_STATE_SYNC=1 (bring-up), STAGEF_SNAPSHOT_INTERVAL_
#                   EPOCHS (default 1), STAGEF_SNAPSHOT_KEEP (default 3),
#                   STAGEF_EPOCH_LENGTH, BASE_DIR from the active run; and,
#                   set by THIS script on a node's restart only (never
#                   exported by the caller): NODUS_FAULT_SS_CORRUPT_BUDGET=
#                   $BASE_DIR/ss_corrupt_budget on nodes 1-5 and 7 and
#                   NODUS_FAULT_SS_FORGED_SNAPSHOT=100 on node 5 (RUN B),
#                   NODUS_FAULT_SS_DISAGREE=<S> on node 2 (RUN B2); and on two
#                   starts of node 6 in RUN D, NODUS_FAULT_SS_POINT=
#                   adopt.after_rename / start.offline_kept.
# WHAT IT LEAVES BEHIND
#   Node 6 is wiped and rejoined up to SEVEN times (A, B, B2, D, C, E; RUN D
#   starts it four times, two of them end at a crash point): its identity is
#   kept, its nodus.log is truncated at each wipe, every restart appends pids to
#   pids.txt, $BASE_DIR/node6/nodus.json (the state_sync_join config) is removed
#   at the end, and the nodes given fault variables (1-5, 7 in RUN B; 2 in RUN
#   B2) are restarted WITHOUT them afterwards. $BASE_DIR/ss_corrupt_budget (the
#   counter file, left at 0) stays. The extra node lives in $BASE_DIR/ss_extra
#   (identity, data, nodus.json, nodus.log; its pid in pids.txt) and runs until
#   the harness is torn down. The chain advances throughout; nothing is voted by
#   the script.
# HOW IT CAN LIE
#   - "It restarted" is not "it state-synced": the assertions are the origin
#     record, the block-store base, the backfill line and the log lines, not
#     the port or the chain DB's existence.
#   - A node that fell back to block sync from genesis would still reach the
#     tip and agree 7/7: the block-store-base check (no block part <= S) and
#     the absence of the fallback line are what exclude it. The base is
#     asserted equal to S + 1; block pruning (AUTO by role: 7 x 24 x E blocks
#     at a validator) could move it up after that many blocks past S.
#   - Waits are ATTEMPT-bounded (a count of 1 s polls on a log line) and
#     progress-bounded (stagef_cmt_wait_height / wait_row on the chain's tip);
#     the attempt counts are JUDGMENT, not measured: a slow machine FAILS with
#     the log tail, it is never retried or raised to turn green.
#   - RUN B's corrupt answers are forced (the counter makes the first answer
#     corrupt whichever peer is asked), but the forged snapshot's advertisement
#     is not: its guard line decides covered or MISSING COVERAGE. A fleet with
#     fewer than 3 nodes, or a snapshot with so many chunks that corrupt answers
#     would reject every peer, is outside the counter's arithmetic (N - 2
#     corrupt answers, N - 1 peers).
#   - RUN B2 relies on the detector asking node 2 at S + 2 (nss_r1_detect asks
#     every peer except the one that answered the walk's last verified step,
#     ok_peer; a peer the walk found dead is still asked). Node 2 serves a
#     wrong block at EVERY height >= S, so it never verifies a step at or
#     above S, never becomes that peer, and its S + 2 answer
#     always differs from ours: the examine lines are REQUIRED and their
#     absence FAILS (it does not skip). Node 2's answers below S are honest. A
#     block of height >= S it is asked for fails its check and that peer is
#     dropped, the heights asked of the next one: the backfill [low, S]
#     (nodus_witness_ss_backfill.c: a block whose header chain check fails
#     rejects that peer and the loop goes on with another), the R1 walk's last
#     pair or final step (at most two gap restarts for node 2 in one walk: one
#     without blame when several peers answered the positions since the
#     trusted block, which max_reask does not count, and one with it; the
#     joiner's max_reask is 3), the fill after
#     the restore. The join's restore and 7/7 checks would show a failure.
#   - RUN E's elapsed seconds run from the node's spawn to the adoption line,
#     polled once a second (whole seconds, +/- 1): they include the root walk,
#     the snapshot download, the restore and the backfill, not only the
#     backwards walk; the walk's own line is asserted separately.
#   - THE SEAT GUARD (seat_ready, at the start of RUN A, B, B2, D, C and E,
#     before each run fixes its snapshot, root or fault values): every wipe of
#     the victim costs attendance, and Rule N retires a validator that misses
#     the bar (signed_count * 10000 >= E * 5000) in two duty epochs in a row.
#     The T-HX15 run of 2026-12-14 on f87e210c8 lost node 6's seat at boundary
#     1500 (B2's and D's joins fell in the epochs ending 1485 and 1500) and
#     RUN E's vote check then failed as "it does not vote". The guard waits,
#     block-distance bounded (2E + bar + 2 heights), until node REF reads node
#     6's row as status 0, consecutive_missed_epochs 0 and signed_count >= bar
#     in the epoch in progress. A join then loses the seat only if node 6
#     misses two epochs in a row (nodus_witness_v2_attendance_meets_bar:
#     fewer than bar signatures in the epoch, or no signature in the last
#     DNAC_SETTLEMENT_ATTENDANCE_WINDOW_BLOCKS = 120 heights before its
#     boundary). The shortest absence that does that is 2(E - bar) + 2 = 16
#     heights at E = 15, and at E = 720 about 121 + (E - bar + 1) = 482 heights
#     (the recency window before one boundary, then the bar in the next
#     epoch). A lost seat FAILS with its own precondition message. It adds a wait of up to
#     2E + bar heights per run (at E = 720 the first run waits up to about one
#     half epoch for 360 signatures). It cannot pass a join that does not
#     vote: the vote check after the join is unchanged.
#   - RUN C's "a full replay" check reads block parts at or below the snapshot
#     height; a node whose pruning had removed them by then would fail it (not
#     reachable within 7 x 24 x E blocks).
#   - Not run by the author: the harness is the orchestrator's (CLAUDE.md
#     SESSIONS); expected cost (JUDGMENT, not measured): the join itself
#     minutes at E = 15 (the R1 walk is one request per epoch; the restore and
#     backfill are local), plus the bring-up to a snapshot (hours, README
#     timings of test_cmt_hf10.sh), up to four joins.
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
SO_A=""                      # S of RUN A, for the final banner
CATCH_TIP=""                 # set by catch_up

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
# shellcheck disable=SC2046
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
# the newest snapshot height held by more than half of the nodes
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

nd=$(stagef_node_dir "$VICTIM")
vlog=$(stagef_node_log "$VICTIM")
VID=$(stagef_voter_id "$nd/identity/nodus.pk")
[ "${#VID}" = 64 ] || die "cannot derive node$VICTIM's voter id from $nd/identity/nodus.pk"
# the victim's consensus key as node REF's validators row stores it (the raw
# 2592-byte nodus.pk), for the seat guard below
VPK=$(od -An -tx1 -v "$nd/identity/nodus.pk" | tr -d ' \n')
[ "${#VPK}" = 5184 ] || die "node$VICTIM's nodus.pk is not 2592 bytes (${#VPK} hex digits)"
[ "$(sqlite3 "$ref_db" "SELECT COUNT(*) FROM validators WHERE lower(hex(pubkey))='$VPK';")" = 1 ] \
    || die "node$REF has no single validators row for node$VICTIM's key"

stagef_cmt_diff_at_floor "pre-ss-join" || exit 2

# ── helpers (every one takes the database / log it reads) ──────────────
fleet_tip() { stagef_cmt_tip "$ref_db"; }
vdb() { stagef_node_chain_db "$VICTIM"; }
xdb() { ls -S "$1/data/"witness_*.db 2>/dev/null | head -1 || true; }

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

# wait_outcome LOG — poll LOG: 0 restored, 1 fell back, 2 attack, 3 unresolved,
# 9 neither within ATTEMPTS
wait_outcome() {
    local log="$1" i
    for i in $(seq 1 "$ATTEMPTS"); do
        grep -q 'the restored database is adopted' "$log" && return 0
        grep -q 'falling back to block sync from genesis' "$log" && return 1
        grep -q 'STATE SYNC ATTACK' "$log" && return 2
        grep -q 'STATE SYNC UNRESOLVED CONFLICT' "$log" && return 3
        sleep 1
    done
    return 9
}

# the facts of a node's database DB
origin_s() {   # S of the snapshot-origin record ("" when none)
    local hx
    hx=$(sqlite3 "$1" "SELECT hex(substr(value,1,8)) FROM cmt_state WHERE key=CAST('ssOrigin' AS BLOB);" 2>/dev/null || true)
    if [ "${#hx}" = 16 ]; then echo $(( 16#$hx )); else echo ""; fi
}
min_part_height() {   # all 'P:<h>:<i>' keys; "" when none
    sqlite3 "$1" "SELECT MIN(CAST(substr(k,3,instr(substr(k,3),':')-1) AS INTEGER)) FROM (SELECT CAST(key AS TEXT) AS k FROM cmt_blockstore WHERE hex(substr(key,1,2))='503A');" 2>/dev/null || true
}
parts_at_or_below() {   # count of 'P:<h>:<i>' keys with h <= $2
    sqlite3 "$1" "SELECT COUNT(*) FROM (SELECT CAST(substr(k,3,instr(substr(k,3),':')-1) AS INTEGER) AS h FROM (SELECT CAST(key AS TEXT) AS k FROM cmt_blockstore WHERE hex(substr(key,1,2))='503A')) WHERE h <= $2;" 2>/dev/null || echo ERR
}
min_meta_height() {   # all 'H:<h>' keys
    sqlite3 "$1" "SELECT MIN(CAST(substr(CAST(key AS TEXT),3) AS INTEGER)) FROM cmt_blockstore WHERE hex(substr(key,1,2))='483A';" 2>/dev/null || true
}
backfill_low() { state_int "$1" ssBackfillLow; }   # "" when absent or malformed
offline_h() { state_int "$1" offlineStateSyncHeightKey; }   # DV-10 key
# state_int DB KEY — a cmt_state integer; "" when absent or malformed
state_int() {
    # the value is the store's signed varint (nodus_cmt_int64_to_bytes,
    # nodus_witness_cmt_store.c:321-335: zigzag, 7 bits per byte, low group
    # first, high bit = more), NOT a fixed 8-byte integer
    local hx i b ux=0 shift=0
    hx=$(sqlite3 "$1" "SELECT hex(value) FROM cmt_state WHERE key=CAST('$2' AS BLOB);" 2>/dev/null || true)
    [ -n "$hx" ] && [ $(( ${#hx} % 2 )) = 0 ] && [ "${#hx}" -le 20 ] || { echo ""; return; }
    for (( i = 0; i < ${#hx}; i += 2 )); do
        b=$(( 16#${hx:i:2} ))
        ux=$(( ux | ((b & 0x7f) << shift) ))
        if [ "$b" -lt 128 ]; then
            [ $(( i + 2 )) = "${#hx}" ] || { echo ""; return; }   # bytes after the last group
            if (( ux & 1 )); then echo $(( ~(ux >> 1) )); else echo $(( ux >> 1 )); fi
            return
        fi
        shift=$(( shift + 7 ))
    done
    echo ""   # no terminating byte
}

# catch_up LABEL DB — DB's chain reaches the fleet's tip (progress-bounded);
# sets CATCH_TIP to the height it reached
catch_up() {
    local label="$1" db="$2" t vt n
    t=$(fleet_tip)
    [[ "$t" =~ ^[0-9]+$ ]] || die "$label: node$REF's tip is unreadable ('$t')"
    vt=$(stagef_cmt_wait_height "$db" "$t" 3) \
        || die "$label: the node did not reach the tip $t (stuck at $vt)"
    for n in $(seq 1 "$N_NODES"); do
        stagef_cmt_wait_height "$(stagef_node_chain_db "$n")" "$vt" 2 >/dev/null \
            || die "$label: node$n never reached height $vt"
    done
    CATCH_TIP="$vt"
    echo "[ok] $label: the node is at tip $vt"
}

# seat_ready LABEL - the Rule N guard, run at the start of every run that
# wipes the victim (before the run fixes its snapshot, root or fault values,
# so the wait cannot move them). Rule N (nodus_witness_v2_epoch.c v2ep_rule_n)
# retires a validator whose duty epochs miss the attendance bar
# DNAC_AUTO_RETIRE_EPOCHS = 2 times in a row; the bar
# (nodus_witness_v2_attendance_meets_bar) is signed_count * 10000 >=
# E * DNAC_LIVENESS_THRESHOLD_BPS (5000, dnac.h), and signed_count is reset
# at every boundary (v2ep_attendance_reset). A wipe while the epoch in
# progress has not yet met the bar lets two joins in a row, or one join
# across a boundary, cost the victim its seat: the T-HX15 run of 2026-12-14
# (f87e210c8) lost node 6's seat at boundary 1500 that way (B2 and D both
# fell in the epochs ending 1485 and 1500), and RUN E's vote check could
# never pass. The guard waits - block distance, no clock - until node REF's
# row for the victim reads status ACTIVE (0), consecutive_missed_epochs 0
# and v2_attendance signed_count >= the bar: the epoch in progress is then
# attended, and a join costs the seat only if it misses the bar in the
# next two epochs, an absence of more than 2E - bar blocks (22 at E = 15,
# 1080 at E = 720). A seat already lost is a precondition failure with its
# own message, never "it does not vote".
BAR=$(( (E * 5000 + 9999) / 10000 ))
seat_state() {   # "status|consecutive missed|signed_count" on node REF
    sqlite3 "$ref_db" "SELECT v.status || '|' || v.consecutive_missed_epochs || '|' || COALESCE((SELECT a.signed_count FROM v2_attendance a WHERE lower(hex(a.voter_id))='$VID'),0) FROM validators v WHERE lower(hex(v.pubkey))='$VPK';"
}
seat_ready() {
    local label="$1" st wrc=0 h
    st=$(seat_state)
    [ "${st%%|*}" = 0 ] \
        || die "$label: precondition: node$VICTIM holds no seat (status|missed epochs|signed this epoch = $st on node$REF) - Rule N retired it, a voting join cannot be asserted"
    h=$(stagef_cmt_wait_row "$ref_db" \
        "SELECT COUNT(*) FROM validators v JOIN v2_attendance a ON lower(hex(a.voter_id))='$VID' WHERE lower(hex(v.pubkey))='$VPK' AND v.status=0 AND v.consecutive_missed_epochs=0 AND a.signed_count >= $BAR;" \
        3 $(( 2 * E + BAR + 2 ))) || wrc=$?
    st=$(seat_state)
    case "$wrc" in
        0) ;;
        1) die "$label: precondition: the chain stalled at $h while waiting for node$VICTIM's attended epoch ($st)" ;;
        *) die "$label: precondition: node$VICTIM did not reach status 0, no missed epoch and $BAR signatures this epoch within $(( 2 * E + BAR + 2 )) heights (at $h: $st)" ;;
    esac
    [ "${st%%|*}" = 0 ] || die "$label: precondition: node$VICTIM lost its seat while the guard waited ($st)"
    echo "[ok] $label: node$VICTIM holds its seat, no missed epoch, $(echo "$st" | cut -d'|' -f3) of $BAR signatures this epoch at height $h (the Rule N guard)"
}

# check_restored LABEL DB LOG VOTER — assertions 1-5 of RUN A / RUN B / the
# extra node (VOTER = the voter id to check the vote of, "" = no vote check).
# Sets ORIGIN_S.
ORIGIN_S=""
check_restored() {
    local label="$1" db="$2" log="$3" voter="$4"
    local so want hmin hp first n held row lowdb lowmeta bf vt
    if grep -q 'falling back to block sync from genesis' "$log"; then
        die "$label: the node fell back to block sync from genesis"
    fi
    so=$(origin_s "$db")
    [[ "$so" =~ ^[0-9]+$ ]] || die "$label: the node carries no snapshot-origin record (ssOrigin)"
    [ $(( so % E )) = 0 ] || die "$label: origin S=$so is not a multiple of the epoch length $E"
    ORIGIN_S="$so"
    row=0
    for n in $(seq 1 "$N_NODES"); do
        [ "$n" = "$VICTIM" ] && continue
        held=$(snapshots_of "$n")
        if grep -qx "$so" <<<"$held"; then row=$(( row + 1 )); fi
    done
    [ "$row" -ge 1 ] || die "$label: no other node holds a snapshot of S=$so (data/snapshots/$so/meta)"
    echo "[ok] $label: the origin record names S=$so, held by $row other node(s)"

    # FALSE-PASS GUARD: the node has saved block S + 1; no block part of
    # height <= S, base = S + 1
    vt=$(stagef_cmt_wait_height "$db" $(( so + 1 )) 3) \
        || die "$label: the node never saved block S+1=$(( so + 1 )) (stuck at $vt)"
    hmin=$(min_part_height "$db")
    hp=$(parts_at_or_below "$db" "$so")
    [ "$hp" = 0 ] || die "$label: $hp block part(s) of height <= $so exist - the node fetched blocks the snapshot covers (or fell back)"
    [ -n "$hmin" ] && [ "$hmin" = $(( so + 1 )) ] \
        || die "$label: the block store base is '$hmin', expected S+1=$(( so + 1 ))"
    echo "[ok] $label: block store base = S+1 = $hmin, no block part at or below S"

    # the backfill window: max(initial height, S - N), from the worker's log
    # line (the rows below the window's lower edge may be pruned later as the
    # evidence there expires: the database check is >=)
    first="$INIT_H"
    if [ "$NWIN" -ge $(( so - first )) ]; then want="$first"; else want=$(( so - NWIN )); fi
    bf=$(grep -E "backfill of [0-9]+ heights \[$want, $so\]" "$log" || true)
    [ -n "$bf" ] || die "$label: no 'backfill of ... heights [$want, $so]' line in the log (max(initial $first, S-N=$(( so - NWIN ))) = $want)"
    lowdb=$(backfill_low "$db")
    lowmeta=$(min_meta_height "$db")
    [[ "$lowdb" =~ ^[0-9]+$ ]] && [ "$lowdb" -ge "$want" ] && [ "$lowdb" -le "$so" ] \
        || die "$label: ssBackfillLow is '$lowdb', expected a height in [$want, $so]"
    [[ "$lowmeta" =~ ^[0-9]+$ ]] && [ "$lowmeta" -ge "$want" ] \
        || die "$label: the lowest backfilled header is '$lowmeta', expected >= $want"
    if [ "$want" = "$first" ]; then
        echo "[ok] $label: backfill CLAMPED at the initial height $first (N=$NWIN >= S-initial=$(( so - first ))); rows kept from $lowdb"
    else
        echo "[ok] $label: backfill FULL window [$want, $so] (N=$NWIN); rows kept from $lowdb"
    fi

    catch_up "$label" "$db"
    if [ -n "$voter" ]; then
        # it VOTES: its attendance row on a peer signs ABOVE the tip it caught
        # up to (it signed before the wipe: a height above S proves nothing)
        stagef_cmt_wait_row "$ref_db" \
            "SELECT COUNT(*) FROM v2_attendance WHERE lower(hex(voter_id))='$voter' AND COALESCE(last_signed_height,-1) > $CATCH_TIP;" 3 60 >/dev/null \
            || die "$label: the node's attendance row on node$REF never shows a signed height above its catch-up tip $CATCH_TIP (it does not vote; seat status|missed epochs|signed this epoch = $(seat_state))"
        echo "[ok] $label: the node signs above its catch-up tip $CATCH_TIP (v2_attendance on node$REF)"
    fi
}

# restart_node N [VAR=VALUE ...] — TERM then spawn; the variables are in the
# environment of that one start only
restart_node() {
    local n="$1" src=0 ndb v
    shift
    local vars=("$@")
    stagef_stop_node "$n" TERM || src=$?
    [ "$src" = 0 ] || die "stopping node$n failed (rc=$src)"
    if [ "${#vars[@]}" -gt 0 ]; then
        # the variables are exported in a subshell: this one start only
        ( for v in "${vars[@]}"; do export "$v"; done; stagef_spawn_node "$n" ) \
            || die "node$n did not come back with ${vars[*]}"
    else
        stagef_spawn_node "$n" || die "node$n did not come back"
    fi
    ndb=$(stagef_node_chain_db "$n")
    stagef_cmt_wait_height "$ndb" "$(fleet_tip)" 3 >/dev/null \
        || die "node$n did not catch up after its restart"
}

# ════════════════════════════════════════════════════════════════════
# RUN A - plain state sync join of node 6
# ════════════════════════════════════════════════════════════════════
echo "[info] RUN A ($ROW): node$VICTIM joins by state sync, no faults"
seat_ready "RUN A"
stagef_write_node_ss_join_config "$VICTIM" || die "cannot write node$VICTIM's state_sync_join config"
wipe_victim
start_victim
wait_outcome "$vlog" && oc=0 || oc=$?
case "$oc" in
    0) ;;
    1) tail -40 "$vlog" >&2; die "RUN A: the join fell back to block sync from genesis (a snapshot exists on the peers: S=$BEST) - the state sync path did not complete" ;;
    2) die "RUN A: STATE SYNC ATTACK on an honest cluster" ;;
    3) die "RUN A: STATE SYNC UNRESOLVED CONFLICT on an honest cluster" ;;
    *) tail -40 "$vlog" >&2; die "RUN A: neither a restore nor a fallback within $ATTEMPTS attempts" ;;
esac
check_restored "RUN A" "$(vdb)" "$vlog" "$VID"
SO_A="$ORIGIN_S"
stagef_cmt_diff_at_floor "RUN A" || exit 2

# ════════════════════════════════════════════════════════════════════
# EXTRA NODE - a node that was never there (fresh identity, no seat)
# ════════════════════════════════════════════════════════════════════
X="$BASE_DIR/ss_extra"
[ ! -e "$X" ] || die "$X exists - this bring-up already ran this scenario; bring up fresh"
XIDX=$(( N_NODES + 3 + ${STAGEF_V2_CANDIDATES:-0} + ${STAGEF_V2_PUMP_IDENTITIES:-1} + 2 ))
mkdir -p "$X/identity" "$X/data"
stagef_write_ss_join_config "$X/nodus.json" || die "cannot write the extra node's config"
# shellcheck disable=SC2046
"$STAGEF_NODUS_BIN" -c "$X/nodus.json" -b 127.0.0.1 \
    -u "$(stagef_udp_port "$XIDX")" -t "$(stagef_tcp_port "$XIDX")" \
    -p "$(stagef_peer_port "$XIDX")" -C "$(stagef_chan_port "$XIDX")" \
    -W "$(stagef_witness_port "$XIDX")" \
    --v2-genesis-pin "$PIN" -i "$X/identity" -d "$X/data" $(stagef_seed_args) \
    >> "$X/nodus.log" 2>&1 &
echo "$!" >> "$BASE_DIR/pids.txt"
echo "[ok] the extra node started (port block $XIDX, pid $!, fresh identity, state_sync_join)"
wait_outcome "$X/nodus.log" && oc=0 || oc=$?
case "$oc" in
    0) ;;
    1) tail -40 "$X/nodus.log" >&2; die "EXTRA: the join fell back to block sync from genesis" ;;
    2|3) tail -40 "$X/nodus.log" >&2; die "EXTRA: attack / unresolved on an honest cluster" ;;
    *) tail -40 "$X/nodus.log" >&2; die "EXTRA: neither a restore nor a fallback within $ATTEMPTS attempts" ;;
esac
XDB=""
for _ in $(seq 1 60); do XDB=$(xdb "$X"); [ -n "$XDB" ] && break; sleep 1; done
[ -n "$XDB" ] || die "EXTRA: no chain database in $X/data"
check_restored "EXTRA" "$XDB" "$X/nodus.log" ""
h=$(stagef_cmt_tip "$XDB")
a=$(sqlite3 "$ref_db" "SELECT hex(global_root)||'|'||hex(block_id) FROM v2_blocks WHERE global_height=$h;")
b=$(sqlite3 "$XDB" "SELECT hex(global_root)||'|'||hex(block_id) FROM v2_blocks WHERE global_height=$h;")
[ -n "$a" ] && [ "$a" = "$b" ] || die "EXTRA: the extra node's block $h differs from node$REF's (or is missing on one side)"
echo "[ok] EXTRA: 7/7 + 1 - the extra node's state_root and block id at height $h equal node$REF's"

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
    echo "[info] RUN B ($ROW): every serving peer corrupts the first chunk answers (shared counter), node 5 advertises a forged snapshot"
    seat_ready "RUN B"
    BUDGET_FILE="$BASE_DIR/ss_corrupt_budget"
    NPEERS=$(( N_NODES - 1 ))                # every node but the joiner serves
    BUDGET=$(( N_NODES - 2 ))                # one fewer corrupt answer than peers
    [ "$BUDGET" -ge 1 ] || die "RUN B: $N_NODES nodes leave no corrupt-answer budget"
    echo "$BUDGET" > "$BUDGET_FILE"
    for n in $(seq 1 "$N_NODES"); do
        [ "$n" = "$VICTIM" ] && continue
        if [ "$n" = 5 ]; then
            restart_node "$n" "NODUS_FAULT_SS_CORRUPT_BUDGET=$BUDGET_FILE" "NODUS_FAULT_SS_FORGED_SNAPSHOT=100"
        else
            restart_node "$n" "NODUS_FAULT_SS_CORRUPT_BUDGET=$BUDGET_FILE"
        fi
        pid=$(stagef_node_core_pid "$n") || die "node$n has no unique core pid"
        grep -qzxF "NODUS_FAULT_SS_CORRUPT_BUDGET=$BUDGET_FILE" "/proc/$pid/environ" \
            || die "node$n's process $pid does not carry NODUS_FAULT_SS_CORRUPT_BUDGET"
        if [ "$n" = 5 ]; then
            grep -qzxF "NODUS_FAULT_SS_FORGED_SNAPSHOT=100" "/proc/$pid/environ" \
                || die "node5's process $pid does not carry NODUS_FAULT_SS_FORGED_SNAPSHOT"
        fi
    done
    BEST_B=$(newest_common_snapshot)
    FORGED_S=$(( BEST_B + 100 * E ))
    # the restarts above served nothing to a joiner: the budget is untouched
    [ "$(tr -d '[:space:]' < "$BUDGET_FILE")" = "$BUDGET" ] \
        || die "RUN B: the corrupt-answer counter moved before the join ($(cat "$BUDGET_FILE"), expected $BUDGET)"
    wipe_victim
    start_victim
    wait_outcome "$vlog" && oc=0 || oc=$?
    [ "$oc" = 0 ] || { tail -40 "$vlog" >&2; die "RUN B: the join did not end restored (outcome $oc: 1 fallback, 2 attack, 3 unresolved, 9 timeout) - corrupt peers (fewer corrupt answers than peers) and a forged snapshot must not stop an honest restore"; }
    check_restored "RUN B" "$(vdb)" "$vlog" "$VID"
    stagef_cmt_diff_at_floor "RUN B" || exit 2
    left=$(tr -d '[:space:]' < "$BUDGET_FILE")
    [ "$left" = 0 ] || die "RUN B: the corrupt-answer counter reads '$left' after the join (expected 0: all $BUDGET corrupt answers were served)"
    served=0
    for n in $(seq 1 "$N_NODES"); do
        [ "$n" = "$VICTIM" ] && continue
        c=$(grep -c 'QGP_FAULT_INJECT: serving a corrupt chunk' "$(stagef_node_log "$n")" || true)
        served=$(( served + c ))
    done
    [ "$served" = "$BUDGET" ] || die "RUN B: the nodes' logs show $served corrupt chunk answers, expected exactly $BUDGET"
    rej=$(grep -c 'does not match the snapshot metadata' "$vlog" || true)
    [ "$rej" -ge 1 ] && [ "$rej" -le "$BUDGET" ] \
        || die "RUN B: the joiner's log has $rej 'does not match the snapshot metadata' line(s), expected 1..$BUDGET (the first chunk answer is corrupt)"
    echo "[ok] RUN B: $served corrupt chunk answers served by $NPEERS peers, $rej failed the metadata hash check and their senders were rejected; an honest peer's answer followed and the join restored"
    after=$(sed -n "/Discovered new snapshot height=$FORGED_S\\b/,\$p" "$vlog")
    if [ -n "$after" ] \
       && grep -qE "Snapshot rejected|Snapshot content invalid|Snapshot senders rejected|failed to fetch and verify|Timed out waiting for snapshot chunks" <<<"$after"; then
        echo "[ok] RUN B: the forged snapshot (height $FORGED_S, advertised by node 5) was discovered and a rejection / failure line follows"
    else
        missing "RUN B: the log has no discovered-then-rejected sequence for the forged snapshot (height $FORGED_S): node 5's advertisement was not seen by this join, the negative is not shown"
    fi
    # the fault variables are gone from the next start of those nodes
    for n in $(seq 1 "$N_NODES"); do
        [ "$n" = "$VICTIM" ] && continue
        restart_node "$n"
    done
    echo "[ok] RUN B: every serving node restarted without the fault variables"

    # ── RUN B2: a disagreeing provider (node 2) is examined and removed ──
    echo "[info] RUN B2 ($ROW): node 2 serves a disagreeing light block at the snapshot height"
    seat_ready "RUN B2"
    BEST_D=$(newest_common_snapshot)
    restart_node 2 "NODUS_FAULT_SS_DISAGREE=$BEST_D"
    pid=$(stagef_node_core_pid 2) || die "node2 has no unique core pid"
    grep -qzxF "NODUS_FAULT_SS_DISAGREE=$BEST_D" "/proc/$pid/environ" \
        || die "node2's process $pid does not carry NODUS_FAULT_SS_DISAGREE"
    wipe_victim
    start_victim
    wait_outcome "$vlog" && oc=0 || oc=$?
    case "$oc" in
        0) ;;
        2) die "RUN B2: STATE SYNC ATTACK - a witness whose block does not verify must be removed, not taken for an attack" ;;
        3) die "RUN B2: STATE SYNC UNRESOLVED CONFLICT - the conflicting witness was not resolved (examined) in the bound" ;;
        *) tail -40 "$vlog" >&2; die "RUN B2: the join did not end restored (outcome $oc: 1 fallback, 9 timeout)" ;;
    esac
    check_restored "RUN B2" "$(vdb)" "$vlog" "$VID"
    stagef_cmt_diff_at_floor "RUN B2" || exit 2
    grep -qE 'witness [0-9]+ serves a block at height [0-9]+ that differs from ours: examining it from the pinned genesis' "$vlog" \
        || die "RUN B2: no 'examining it from the pinned genesis' line in the joiner's log - the detector did not examine the disagreeing witness"
    grep -qE 'witness [0-9]+ examined: its conflicting block does not verify from the pinned genesis, the witness is removed' "$vlog" \
        || die "RUN B2: the examined witness was not removed (no 'the witness is removed' line)"
    grep -q 'serving a disagreeing light block' "$(stagef_node_log 2)" \
        || die "RUN B2: node 2's log shows no disagreeing light block served"
    [ ! -e "$nd/data/state_sync_attack.lock" ] || die "RUN B2: a bad witness wrote the attack lock"
    echo "[ok] RUN B2: the detector examined the disagreeing witness, found its block unverifiable from the pinned genesis and removed it; the join restored, 7/7 + the joiner's state_root agree"
    restart_node 2
    echo "[ok] RUN B2: node 2 restarted without the fault variable"
else
    missing "RUN B / RUN B2 ($ROW: corrupt serving peers, a peer advertising a wrong root, a disagreeing provider): need -DQGP_FAULT_INJECT=ON -DCMAKE_BUILD_TYPE=Debug on nodus-server and nodus-cli (the startup line reports fault_inject off or absent on $fi_other/$N_NODES nodes)"
fi

# ════════════════════════════════════════════════════════════════════
# RUN D - two crashes between the adoption and block S + 1 (DV-10, plan
# section 6 row T-CR at node level; fault-inject build only)
# ════════════════════════════════════════════════════════════════════
# wait_crash LABEL PID POINT — PID ends on POINT's diagnostic line
# (nss_fault_point writes it to stderr = this node's log just before
# _exit(77)); any other end of the attempt fails
wait_crash() {
    local label="$1" pid="$2" point="$3" i
    for i in $(seq 1 "$ATTEMPTS"); do
        if ! kill -0 "$pid" 2>/dev/null; then
            grep -qF "QGP_FAULT_INJECT: state sync crash point $point hit 1, exit 77" "$vlog" \
                || { tail -30 "$vlog" >&2; die "$label: node$VICTIM (pid $pid) ended without the crash line of $point"; }
            echo "[ok] $label: node$VICTIM ended at the crash point $point (pid $pid gone)"
            return 0
        fi
        grep -q 'falling back to block sync from genesis' "$vlog" && die "$label: the join fell back to block sync from genesis"
        grep -q 'the restored database is adopted' "$vlog" && die "$label: the adoption completed - the crash point $point was not reached"
        sleep 1
    done
    die "$label: node$VICTIM (pid $pid) still runs after $ATTEMPTS s - the crash point $point was not reached"
}
# check_crashed LABEL — the live database right after a crash between the
# adoption and S + 1: origin S, offline height S, no block saved; sets CR_S
check_crashed() {
    local label="$1" db so oh mp
    db=$(vdb)
    [ -n "$db" ] && [ -f "$db" ] || die "$label: no live chain database after the crash (the rename had completed)"
    so=$(origin_s "$db")
    [[ "$so" =~ ^[0-9]+$ ]] && [ $(( so % E )) = 0 ] || die "$label: the live database has no snapshot-origin record at an epoch boundary ('$so')"
    oh=$(offline_h "$db")
    [ "$oh" = "$so" ] || die "$label: the offline state sync height is '$oh', expected S=$so (DV-10 keeps it until block S+1 is saved)"
    mp=$(min_part_height "$db")
    [ -z "$mp" ] || die "$label: a block part (lowest height $mp) exists - the crash was not before block S+1"
    [ -z "$CR_S" ] || [ "$CR_S" = "$so" ] || die "$label: origin S=$so differs from the first crash's S=$CR_S"
    CR_S="$so"
    echo "[ok] $label: live database = origin S=$so, offline height S, empty block store"
}
if [ "$fi_on" = "$N_NODES" ]; then
    echo "[info] RUN D ($ROW): node$VICTIM crashes after the adopting rename, then again at the start that keeps the offline height"
    seat_ready "RUN D"
    CR_S=""
    wipe_victim
    ( export NODUS_FAULT_SS_POINT=adopt.after_rename; start_victim ) \
        || die "RUN D: node$VICTIM did not come up with NODUS_FAULT_SS_POINT=adopt.after_rename"
    pid=$(stagef_node_core_pid "$VICTIM") || die "RUN D: node$VICTIM has no unique core pid"
    grep -qzxF "NODUS_FAULT_SS_POINT=adopt.after_rename" "/proc/$pid/environ" \
        || die "RUN D: node$VICTIM's process $pid does not carry NODUS_FAULT_SS_POINT"
    wait_crash "RUN D crash 1" "$pid" adopt.after_rename
    check_crashed "RUN D crash 1"
    # the second start reads the kept key and ends before any block (it may
    # end before its client port opens: spawned directly, not via start_victim)
    pid=$( export NODUS_FAULT_SS_POINT=start.offline_kept
           stagef_spawn_core "$VICTIM" --v2-genesis-pin "$PIN" )
    echo "$pid" >> "$BASE_DIR/pids.txt"
    wait_crash "RUN D crash 2" "$pid" start.offline_kept
    check_crashed "RUN D crash 2"
    # the third start is clean: block sync resumes at S + 1
    start_victim
    check_restored "RUN D" "$(vdb)" "$vlog" "$VID"
    [ "$ORIGIN_S" = "$CR_S" ] || die "RUN D: origin S=$ORIGIN_S after the restart differs from S=$CR_S at the crashes"
    grep -q 'the restored database is adopted' "$vlog" \
        && die "RUN D: an adoption line appeared after the crash - the node restored a second time instead of resuming"
    # the next start after block S + 1 resets the key (DV-10)
    stagef_stop_node "$VICTIM" TERM || die "RUN D: stopping node$VICTIM failed"
    # The client port listens before the witness is built (nodus_server.c
    # nodus_tcp_listen, then chain_open), and the stored height is already
    # near the fleet's tip, so neither start_victim nor the catch-up wait
    # proves the reset ran. The reset is inside nodus_cmt_node_init, which
    # returns before nodus_witness.c prints "cometbft startup table built":
    # wait (attempt-bounded) for that line in the bytes this start appended.
    voff=$(stat -c %s "$vlog")
    start_victim
    built=0
    for _ in $(seq 1 "$ATTEMPTS"); do
        tail -c +"$(( voff + 1 ))" "$vlog" | grep -q 'cometbft startup table built' && { built=1; break; }
        sleep 1
    done
    [ "$built" = 1 ] || die "RUN D: node$VICTIM's fourth start printed no 'cometbft startup table built' line within $ATTEMPTS attempts"
    stagef_cmt_wait_height "$(vdb)" "$(fleet_tip)" 3 >/dev/null || die "RUN D: node$VICTIM did not catch up after its fourth start"
    oh=$(offline_h "$(vdb)")
    [ -z "$oh" ] || [ "$oh" = 0 ] || die "RUN D: the offline state sync height is '$oh' after a start with blocks saved (DV-10 resets it to 0)"
    echo "[ok] RUN D: two crashes between the adoption and S+1 ended restored at S=$CR_S without a second restore; the next start reset the offline height"
    stagef_cmt_diff_at_floor "RUN D" || exit 2
else
    missing "RUN D ($ROW: crashes between the adoption and S+1, DV-10 at node level): needs the fault-inject build of RUN B"
fi

# ════════════════════════════════════════════════════════════════════
# RUN C - a wrong manual root is refused, the join falls back to block sync
# ════════════════════════════════════════════════════════════════════
echo "[info] RUN C ($ROW): a manual root with a wrong header hash"
seat_ready "RUN C"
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
wait_outcome "$vlog" && oc=0 || oc=$?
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
catch_up "RUN C" "$(vdb)"
stagef_cmt_diff_at_floor "RUN C" || exit 2
[ -z "$(origin_s "$(vdb)")" ] || die "RUN C: the node carries a snapshot-origin record after a fallback"
hp=$(parts_at_or_below "$(vdb)" "$BEST")
[[ "$hp" =~ ^[0-9]+$ ]] && [ "$hp" -gt 0 ] \
    || die "RUN C: no block part at or below height $BEST ('$hp') - a fallback replays the chain from block 1"
echo "[ok] RUN C: no origin record, $hp block part(s) at or below $BEST (a full replay), 7/7 agree"

# ════════════════════════════════════════════════════════════════════
# RUN E - a CORRECT manual root above the snapshot height
# ════════════════════════════════════════════════════════════════════
echo "[info] RUN E ($ROW): a manual root with the real block id of a recent committed height above S"
seat_ready "RUN E"
RE_TIP=$(fleet_tip)
[[ "$RE_TIP" =~ ^[0-9]+$ ]] || die "RUN E: node$REF's tip is unreadable ('$RE_TIP')"
# the tip must sit 8..SI-3 blocks after the last snapshot boundary B (header:
# WHEN THE PREFETCH LINE IS DUE); progress-bounded waits, at most three
RE_SI=$(( E * ${STAGEF_SNAPSHOT_INTERVAL_EPOCHS:-1} ))
for _ in 1 2 3; do
    RE_B=$(( RE_TIP / RE_SI * RE_SI ))
    if [ $(( RE_TIP - RE_B )) -lt 8 ]; then
        RE_WANT=$(( RE_B + 8 ))
    elif [ $(( RE_B + RE_SI - RE_TIP )) -lt 3 ]; then
        RE_WANT=$(( RE_B + RE_SI + 8 ))
    else
        break
    fi
    RE_TIP=$(stagef_cmt_wait_height "$ref_db" "$RE_WANT" 3) \
        || die "RUN E: the chain did not reach height $RE_WANT (stuck at $RE_TIP) for the manual root"
done
RE_S=$(newest_common_snapshot)
TE=$(( RE_TIP - 3 ))
[ "$RE_S" -ge 1 ] && [ "$TE" -ge $(( RE_S + 5 )) ] \
    || echo "[info] RUN E: tip $RE_TIP, snapshot boundary step $RE_SI: the newest snapshot S=$RE_S is not 5 below the root $TE (the line is then asserted by the restored S only)"
real_e=$(sqlite3 "$ref_db" "SELECT lower(hex(block_id)) FROM v2_blocks WHERE global_height=$TE;")
[ "${#real_e}" = 128 ] || die "RUN E: node$REF has no 64-byte block id at height $TE"
stagef_write_node_ss_join_config "$VICTIM" "$TE" "$real_e" || die "cannot write node$VICTIM's manual-root config"
wipe_victim
RE_T0=$(date +%s)
start_victim
wait_outcome "$vlog" && oc=0 || oc=$?
RE_T1=$(date +%s)
case "$oc" in
    0) ;;
    1) tail -40 "$vlog" >&2; die "RUN E: the join fell back to block sync from genesis with a CORRECT manual root above S" ;;
    2) die "RUN E: STATE SYNC ATTACK with a correct manual root" ;;
    3) die "RUN E: STATE SYNC UNRESOLVED CONFLICT with a correct manual root" ;;
    *) tail -40 "$vlog" >&2; die "RUN E: neither a restore nor a fallback within $ATTEMPTS attempts" ;;
esac
echo "[measured] RUN E: node$VICTIM spawned to the adoption line in $(( RE_T1 - RE_T0 )) s (manual root at height $TE, tip $RE_TIP, snapshot S>=$RE_S; whole seconds, +/- 1)"
check_restored "RUN E" "$(vdb)" "$vlog" "$VID"
stagef_cmt_diff_at_floor "RUN E" || exit 2
# the line is asserted by the snapshot the joiner ACTUALLY restored (the
# header: WHEN THE PREFETCH LINE IS DUE): the heights S+3 .. TE-1 are
# prefetched, needing at least two of them
RE_SU=$(origin_s "$(vdb)")
[[ "$RE_SU" =~ ^[0-9]+$ ]] || die "RUN E: the restored node has no snapshot-origin record ('$RE_SU')"
RE_CNT=$(( TE - RE_SU - 3 ))
RE_LINE="the backwards walk from height [0-9]+ down to $(( RE_SU + 3 )) is prefetched from [0-9]+ peers"
if [ "$RE_CNT" -ge 2 ]; then
    grep -qE "$RE_LINE" "$vlog" \
        || die "RUN E: restored snapshot S=$RE_SU with the manual root at $TE ($RE_CNT heights S+3..TE-1 to prefetch): no '$RE_LINE' line - the manual root above S did not walk backwards to the snapshot"
    echo "[ok] RUN E: a correct manual root above S restored the node (snapshot S=$RE_SU, root $TE: $RE_CNT heights prefetched), 7/7 state_root agree"
else
    ! grep -qE "$RE_LINE" "$vlog" \
        || die "RUN E: restored snapshot S=$RE_SU with the manual root at $TE ($RE_CNT heights to prefetch, fewer than 2): a prefetch line for S+3=$(( RE_SU + 3 )) was logged"
    missing "RUN E: the joiner restored snapshot S=$RE_SU, newer than the manual root $TE allows a backwards prefetch for ($RE_CNT heights between S+3 and the root, at least 2 needed; a boundary snapshot appeared during the join): the join restored, 7/7 state_root agree, the prefetched backwards walk did not run"
fi

# ── the node is back on the shared config ──────────────────────────────
stagef_remove_node_config "$VICTIM"

missing "disagreeing providers with two validly SIGNED conflicting chains: the harness cannot sign a forged chain - RUN B2 covers the bad-witness half; unit tests test_ss_r1 / test_ss_root / test_ss_wire cover the attack and unresolved outcomes"
stagef_sentinel ASSERT_RUN
stagef_cmt_diff_at_floor "post-ss-join" || exit 2
stagef_sentinel PASS
echo ""
echo "[PASS] $ROW at epoch length $E: node$VICTIM, wiped, joined by state sync at S=$SO_A, block-synced"
echo "       to the tip, voted and agreed 7/7; an extra unbonded node did the same (7/7 + 1); a wrong"
echo "       manual root was refused and fell back to a full block sync; a correct manual root above S"
echo "       restored through the backwards walk; with a fault-inject build corrupt chunk answers and a"
echo "       disagreeing provider did not stop the restore."
[ -z "$MISSING" ] || echo "$MISSING"
exit 0
