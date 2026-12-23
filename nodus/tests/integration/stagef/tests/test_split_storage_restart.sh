#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_split_storage_restart.sh — nodus-storage dies and comes back
# ════════════════════════════════════════════════════════════════════
#
# WHAT IT PROVES (split S5b; decision docs/plans/decisions/2026-10-01-
# nodus-component-split.md items 5, 17, 27, 31, 32, 34; the put/get words
# are those of docs/plans/approved/2026-12-22-new-dht-kademlia.md 4.4, 7.4
# L28)
#   On a storage-split node (core = nodus-server --storage-external with
#   its witness in-process in splits / mixeds; split S6: core = nodus-core
#   with the witness in its own nodus-witness process in split / mixed;
#   DHT = nodus-storage in all four):
#   1. Through the core, a DHT put + get works (the storage IPC carries a
#      client request and its reply): `nodus-cli put` prints "STORED: <n>
#      of <m> nodes asked answered STORED" and exits 0; `get` prints
#      "FOUND: ..." with the value and exits 0.
#   2. kill -9 of nodus-storage leaves the core — and the witness, in the
#      core (splits / mixeds) or in nodus-witness (split / mixed) — running:
#      the core process stays alive and the node's chain keeps committing
#      (its own Comet tip passes the height it had).
#   3. While storage is down a client DHT request is answered AT ONCE with
#      the decision-31 error: nodus-cli exits 5 and prints "COULD NOT: the
#      node answered with error 21" (error 21 = "storage module not
#      available", nodus_dht_backend_ipc.c:229). A time-out prints "COULD
#      NOT: no answer (time-out or lost session)" and exit code 5 as well,
#      so the TEXT is what is asserted, never the exit code alone; the
#      time-out text FAILS this scenario.
#   4. Restarted, nodus-storage is found again by the core: the control
#      connection comes back (a new "control connection to nodus-storage
#      up" line) and the routing snapshot is re-pushed on it (a new
#      "routing snapshot from nodus-storage" line — logged on the first
#      snapshot of every control connection), and a new put + get through
#      the core work again — after the restarted storage has logged a NEW
#      "role list of height N" line in storage.log (its first contacts come
#      from the chain's role list, kad_host.c look_at_roles; before that a
#      store has nobody to ask) — and the value stored before the kill is
#      read again (`get` of an OWNED record reads the record of the SAME
#      identity: both calls use one identity, $BASE_DIR/v2user/identity).
#   The property that would be false if it failed: *storage is a separate
#   failure domain — its death costs DHT service only, is reported to
#   clients at once, and its return needs no core restart.*
#
# WHAT IT REQUIRES
#   Compile flags: NONE (a default nodus/build: nodus-server, nodus-storage,
#   nodus-cli — plus nodus-core and nodus-witness for split / mixed — from
#   ONE build).
#   Environment: a cluster brought up by stagef_up_v2.sh in STAGEF_MODE
#   `splits`, `mixeds`, `split` or `mixed` (README "Harness modes"); in
#   any other mode no node is storage-split and it exits 99 (SKIP —
#   coverage that did not happen). STAGEF_NODUSCLI_BIN executable (put /
#   get) and the non-validator identity the bring-up wrote
#   ($BASE_DIR/v2user/identity). The scenario must see the bring-up's
#   STAGEF_NODUS_BIN / STAGEF_NODUSCORE_BIN / STAGEF_NODUSSTORAGE_BIN: both
#   processes are found by their executable (stagef_node_core_pid —
#   nodus-core on a split / mixed 1-3 node — and stagef_node_storage_pid).
#
# WHAT IT LEAVES BEHIND
#   The victim node's nodus-storage killed and restarted under a NEW pid,
#   appended to pids.txt so stagef_down.sh reaps it; its storage.log is
#   appended to (two runs), so every log assertion here is a BEFORE/AFTER
#   count delta. Two DHT records of the v2user identity (random key texts,
#   life 3600 s through `--ttl`) in the victim's dht.db and in those of the
#   nodes that took them. Client sessions of the victim node that had done
#   a DHT request were closed when storage died (decision 32) — clients
#   reconnect; nodus-cli is per-call anyway.
#
# HOW IT CAN LIE
#   - **"At once" is read from the CLI's text, not a clock.** nodus-cli
#     prints "COULD NOT: no answer (time-out or lost session)" after its
#     wait when nothing answers; "the node answered with error 21" can only
#     come from the core's immediate answer. It does NOT prove the answer
#     took no network round trip — only that the core answered instead of
#     storage.
#   - **The error is checked only once the core has SEEN storage go**
#     (a new "control connection to nodus-storage lost" line,
#     attempt-bounded). A request racing the kill could reach a storage
#     that is still half-alive; this scenario does not test that window.
#   - **"Chain keeps committing" is the victim's OWN tip passing its
#     pre-kill height** (stagef_cmt_wait_height, progress-bounded). In
#     `splits` / `mixeds` the witness runs inside the core process, so a
#     live core is the witness. In `split` / `mixed` (three processes,
#     S6) the witness is nodus-witness, which never talks to storage —
#     committing there shows storage's death did not reach the witness,
#     and the core's liveness is checked separately; the witness process
#     itself is not pid-checked here.
#   - **The put after the restart proves storage serves again, not that
#     its pre-kill state survived** — the first value is read back too (it
#     is in dht.db, which nodus-storage opens at every start), but a value
#     the dead process had only in memory would not be.
#   - **STORED means at least one node took the record, not that the
#     victim's own database holds it:** the counts printed are the nodes
#     asked, and the get of the old value can be answered by the other
#     nodes. Where the victim itself holds a record is shown by
#     test_kad_store_fetch.sh, which reads the databases.
#   - **rc=99 is a SKIP** (no storage-split node in this mode), never a
#     pass.
#
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
. "$(dirname "$0")/../stagef_env.sh"

die() { echo "[FAIL] $*" >&2; exit 1; }

VICTIM=""
for n in $(seq 1 "$STAGEF_COMMITTEE_SIZE"); do
    if stagef_node_is_storage_split "$n"; then VICTIM="$n"; break; fi
done
if [ -z "$VICTIM" ]; then
    echo "[SKIP] $(stagef_mode): no storage-split node — this scenario needs STAGEF_MODE=splits, mixeds, split or mixed"
    exit 99
fi
[ -x "$STAGEF_NODUSCLI_BIN" ] || { echo "[SKIP] no nodus-cli at $STAGEF_NODUSCLI_BIN"; exit 99; }

nd=$(stagef_node_dir "$VICTIM")
clog="$nd/nodus.log"
port=$(stagef_tcp_port "$VICTIM")
db=$(stagef_node_chain_db "$VICTIM")
[ -n "$db" ] || die "node$VICTIM has no chain database"
ident="$BASE_DIR/v2user/identity"
[ -s "$ident/nodus.pk" ] || die "no non-validator identity at $ident (stagef_up_v2.sh writes it)"

# One nodus-cli call: stdout and stderr merged into CLI_OUT, the exit code
# into CLI_RC (a failing call must not end the script before it is read).
CLI_OUT=""; CLI_RC=0
cli() {
    CLI_RC=0
    CLI_OUT=$("$STAGEF_NODUSCLI_BIN" -s 127.0.0.1 -p "$port" -i "$ident" "$@" 2>&1) || CLI_RC=$?
}

stagef_sentinel SETUP_OK

# The core: picked by its executable (stagef_node_core_pid), never the
# storage process that shares node$VICTIM's data directory.
cpid=$(stagef_node_core_pid "$VICTIM") || die "node$VICTIM's nodus-server is not running (or is ambiguous)"
spid=$(stagef_node_storage_pid "$VICTIM") || die "node$VICTIM's nodus-storage is not running"
echo "[ok] node$VICTIM: core pid=$cpid storage pid=$spid"

# ── 1. DHT through the core ─────────────────────────────────────────
k1="s5b-before-$$-$RANDOM"
cli put --ttl 3600 "$k1" "v-before"
[ "$CLI_RC" = 0 ] && echo "$CLI_OUT" | grep -q '^STORED: [0-9]* of [0-9]* nodes asked answered STORED' || \
    die "put before the kill did not report STORED (rc=$CLI_RC): $CLI_OUT"
cli get "$k1"
[ "$CLI_RC" = 0 ] && echo "$CLI_OUT" | grep -q '^FOUND: 1 record' && \
    echo "$CLI_OUT" | grep -q 'body([0-9]*)=v-before' || \
    die "get before the kill did not find the value (rc=$CLI_RC): $CLI_OUT"
echo "[ok] put + get through the core before the kill: $(echo "$CLI_OUT" | grep '^FOUND:')"

lost0=$(grep -c 'control connection to nodus-storage lost' "$clog" || true)
up0=$(grep -c 'control connection to nodus-storage up' "$clog" || true)
rt0=$(grep -c 'routing snapshot from nodus-storage' "$clog" || true)
tip0=$(stagef_cmt_tip "$db")
roles0=$(grep -c 'role list of height' "$(stagef_node_storage_log "$VICTIM")" || true)

# ── 2. kill storage ─────────────────────────────────────────────────
kill -9 "$spid"
echo "[ok] node$VICTIM's nodus-storage killed (pid $spid)"
seen=0
for _ in $(seq 1 40); do
    lost=$(grep -c 'control connection to nodus-storage lost' "$clog" || true)
    [ "$lost" -gt "$lost0" ] && { seen=1; break; }
    sleep 0.25
done
[ "$seen" = 1 ] || die "the core never noticed nodus-storage was gone"
kill -0 "$cpid" 2>/dev/null || die "the core died with its storage"

# ── 3. decision 31: the error, at once ──────────────────────────────
# put and get are both refused by the core before any lookup starts.
cli put --ttl 3600 "s5b-down-$$" "v-down"
[ "$CLI_RC" = 5 ] && echo "$CLI_OUT" | grep -q '^COULD NOT: the node answered with error 21$' || \
    die "a put with storage down did not get the decision-31 answer (error 21, exit 5; rc=$CLI_RC): $CLI_OUT"
cli get "$k1"
[ "$CLI_RC" = 5 ] && echo "$CLI_OUT" | grep -q '^COULD NOT: the node answered with error 21$' || \
    die "a get with storage down did not get the decision-31 answer (error 21, exit 5; rc=$CLI_RC): $CLI_OUT"
echo "[ok] put and get with storage down: decision-31 error 21 from the core, not a time-out"

# The witness (in the core) keeps committing.
h=$(stagef_cmt_wait_height "$db" $(( tip0 + 1 )) 3) || \
    die "node$VICTIM's chain stopped with storage down (stuck at $h, was $tip0)"
echo "[ok] node$VICTIM kept committing with storage down (tip $tip0 -> $h)"
kill -0 "$cpid" 2>/dev/null || die "the core died while storage was down"

# ── 4. restart storage ──────────────────────────────────────────────
nspid=$(stagef_spawn_storage "$VICTIM")
echo "$nspid" >> "$BASE_DIR/pids.txt"
echo "[ok] node$VICTIM's nodus-storage restarted (pid $nspid)"

back=0
for _ in $(seq 1 60); do
    up=$(grep -c 'control connection to nodus-storage up' "$clog" || true)
    rt=$(grep -c 'routing snapshot from nodus-storage' "$clog" || true)
    if [ "$up" -gt "$up0" ] && [ "$rt" -gt "$rt0" ]; then back=1; break; fi
    sleep 0.5
done
[ "$back" = 1 ] || die "the core did not reconnect / get a re-pushed routing snapshot (up $up0 -> ${up:-?}, routing $rt0 -> ${rt:-?})"
echo "[ok] control connection back and routing snapshot re-pushed"

# A restarted nodus-storage looks for first contacts only once it has been
# given the chain's role list (kad_host.c look_at_roles, logged as "role list
# of height N" in storage.log); a store before that has nobody to ask. Wait
# for a NEW such line (attempt-bounded, a condition, not a pause).
slog="$(stagef_node_storage_log "$VICTIM")"
roles_ok=0
for _ in $(seq 1 120); do
    roles=$(grep -c 'role list of height' "$slog" || true)
    [ "$roles" -gt "$roles0" ] && { roles_ok=1; break; }
    sleep 0.5
done
[ "$roles_ok" = 1 ] || die "the restarted nodus-storage never logged a role list (before $roles0, after ${roles:-?}) — no first contacts to store through"
echo "[ok] the restarted nodus-storage has the chain's role list ($roles0 -> $roles)"

stagef_sentinel ASSERT_RUN
k2="s5b-after-$$-$RANDOM"
cli put --ttl 3600 "$k2" "v-after"
[ "$CLI_RC" = 0 ] && echo "$CLI_OUT" | grep -q '^STORED: [0-9]* of [0-9]* nodes asked answered STORED' || \
    die "put after the restart did not report STORED (rc=$CLI_RC): $CLI_OUT"
cli get "$k2"
[ "$CLI_RC" = 0 ] && echo "$CLI_OUT" | grep -q '^FOUND: 1 record' && \
    echo "$CLI_OUT" | grep -q 'body([0-9]*)=v-after' || \
    die "get after the restart did not find the new value (rc=$CLI_RC): $CLI_OUT"
cli get "$k1"
[ "$CLI_RC" = 0 ] && echo "$CLI_OUT" | grep -q '^FOUND: 1 record' && \
    echo "$CLI_OUT" | grep -q 'body([0-9]*)=v-before' || \
    die "the value stored before the kill is gone (rc=$CLI_RC): $CLI_OUT"
kill -0 "$cpid" 2>/dev/null || die "the core is not the one that was running before"
echo "[ok] put + get through the core after the restart; the earlier value survived"

stagef_sentinel PASS
echo "[PASS] storage stop/start on node$VICTIM"
