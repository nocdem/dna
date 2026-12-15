#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_up_v2_birth.sh — stagef_up_v2.sh's STAGEF_BIRTH_GENERATION knob and
# the fleet app-hash check (plan docs/plans/approved/2026-12-11-mainnet-
# genesis.md WP-5, D9, section 13 C-1) — hermetic, no node, no chain
# (standalone — NOT in the sweep)
# ════════════════════════════════════════════════════════════════════
#
# WHAT IT PROVES — each item would be false if it failed
#   It runs the real stagef_up_v2.sh against a STUB nodus-server (and a stub
#   nodus-cli) that only makes identity files, prints the ceremony's lines
#   (`chain-id`, `v2-genesis-pin`, and — version 7 — `app-hash`) and logs
#   every invocation. Nothing listens, nothing derives a chain.
#   1. C-1 NEGATIVE: STAGEF_BIRTH_GENERATION=8 and one node printing a
#      DIFFERENT app-hash under the SAME chain id: the bring-up exits 6, names
#      the node, and the stub's call log shows NO invocation after the first
#      derivation except further derivations — no node was spawned.
#      The same for a node that prints no `app-hash` line and a node that
#      prints a 127-hex one.
#   2. C-1 POSITIVE: the same seven equal app-hashes pass, the bring-up goes
#      on to spawn all seven nodes (the stub's call log), prints the shared
#      app-hash and leaves it in $BASE_DIR/v2_genesis_app_hash.
#   3. C-1 RERUN: stagef_check_fleet_app_hash on the log of a node's second
#      ceremony run (the one-shot prints the persisted document's value, also
#      on an idempotent rerun) passes when it equals the first run's and
#      fails when it does not.
#   4. The version-7 document the bring-up writes: config_version = 7,
#      birth_generation = 8, one `owner` per validator equal to that node's
#      own fingerprint, one extra [genesis_output] with unlock_block = the
#      STAGEF_BIRTH_VEST_UNLOCK_BLOCK default, no [param] block (the config
#      tool fills the pins, switch rows and governed defaults from the
#      build), and Rule P.2 closing: Σ allocations + Σ self_stake +
#      reward_pool_initial + Σ treasury + Σ genesis outputs == total_supply_raw.
#   5. UNSET and `1` write today's document: config_version = 5, none of
#      birth_generation / owner / unlock_block, the same key set both ways,
#      no app-hash line read, no new output line, no v2_genesis_app_hash file.
#   6. Refusals before anything runs: STAGEF_BIRTH_GENERATION=2, 8 together
#      with STAGEF_EVIDENCE_MAX_AGE_BLOCKS (the derivation would refuse a
#      non-HF-10 evidence window), and a non-integer vest unlock — exit 2,
#      the stub never called.
#
# WHAT IT REQUIRES
#   Compile flags: NONE. Environment: none of its own (it sets STAGEF_NODUS_BIN,
#   STAGEF_NODUSCLI_BIN — the harness wrapper then runs the stub as its real
#   nodus-cli — and STAGEF_POINTER for the child it runs, nothing else).
#   Tools: openssl, xxd, awk, sed.
#   Ports: none, no process but the stub. It touches no /tmp/stagef_current
#   (it passes its own STAGEF_POINTER; stagef_env.sh honours an override only
#   for this test), so it can run beside a harness owner's cluster.
#
# WHAT IT LEAVES BEHIND
#   Nothing: its scratch directory and the /tmp/stagef-<timestamp> directories
#   its runs created are removed on exit.
#
# HOW IT CAN LIE
#   - The stub proves the SCRIPT's logic (order of the check against the
#     spawn, the lines it greps, the document it writes), not the ceremony
#     tool's output: that `nodus-server --derive-v2-genesis` prints
#     `app-hash <128 hex>` for a version-7 document is nodus_node_config_
#     witness.c:343-384 (read, not run here). A real tool printing another
#     shape would fail the real bring-up at the check, loudly, not pass it.
#   - "No node was spawned" is read from the stub's call log: a spawn is an
#     invocation with `-c` and no `--derive-v2-genesis`. A spawn route that
#     bypassed the stub binary would not be seen.
#   - The document is written by the script, never parsed by the config tool
#     here; that the real tool ACCEPTS it is the bring-up on a build.
#   - It sleeps one second before each bring-up: stagef_up_v2.sh names its
#     directory by the second.
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
for t in openssl xxd awk sed; do
    command -v "$t" >/dev/null 2>&1 || { echo "[SKIP] '$t' is not installed — this test needs it"; exit 99; }
done

die() { echo "[FAIL] $*" >&2; exit 1; }

WORK="$(mktemp -d)"
BASES=()
cleanup() {
    local b
    for b in "${BASES[@]:-}"; do
        case "$b" in /tmp/stagef-*) rm -rf "$b" ;; esac
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

STUB="$WORK/stub-nodus-server"
STUB_CLI="$WORK/stub-nodus-cli"
CALLS="$WORK/calls.log"
POINTER="$WORK/pointer"
export STAGEF_POINTER="$POINTER"        # never the real /tmp/stagef_current

# ── the stub server ─────────────────────────────────────────────────
cat > "$STUB" <<'STUB_EOF'
#!/usr/bin/env bash
# stub nodus-server for test_up_v2_birth.sh — see that file's header
printf '%s\n' "$*" >> "${STUB_CALL_LOG:?}"
case " $* " in
    *" -h "*) echo "stub usage (no network file support)" >&2; exit 0 ;;
esac
args=("$@"); i=0; derive=0; conf=""; data=""; ident=""; cfg=0
while [ "$i" -lt "$#" ]; do
    case "${args[$i]}" in
        --derive-v2-genesis) derive=1; conf="${args[$((i + 1))]:-}"; i=$((i + 2)) ;;
        -d) data="${args[$((i + 1))]:-}"; i=$((i + 2)) ;;
        -i) ident="${args[$((i + 1))]:-}"; i=$((i + 2)) ;;
        -c) cfg=1; i=$((i + 2)) ;;
        *) i=$((i + 1)) ;;
    esac
done
if [ "$derive" = 1 ]; then
    n=$(printf '%s\n' "$data" | sed -n 's#.*/node\([0-9][0-9]*\)/data$#\1#p')
    cid=$(printf 'c%.0s' $(seq 64))
    ah0=$(printf 'a%.0s' $(seq 128))
    ah1=$(printf 'b%.0s' $(seq 128))
    printf 'chain-id       %s\nv2-genesis-pin %s\n' "$cid" "$cid"
    case "${STUB_CASE:-none}" in
        none)      ;;                                              # versions 5 / 6: no app-hash line
        equal)     printf 'app-hash       %s\n' "$ah0" ;;
        differ)    if [ "$n" = "${STUB_BAD_NODE:-3}" ]; then printf 'app-hash       %s\n' "$ah1"
                   else printf 'app-hash       %s\n' "$ah0"; fi ;;
        missing)   [ "$n" = "${STUB_BAD_NODE:-3}" ] || printf 'app-hash       %s\n' "$ah0" ;;
        malformed) if [ "$n" = "${STUB_BAD_NODE:-3}" ]; then printf 'app-hash       %s\n' "${ah0:1}"
                   else printf 'app-hash       %s\n' "$ah0"; fi ;;
    esac
    exit 0
fi
if [ -n "$ident" ] && [ "$cfg" = 0 ]; then
    mkdir -p "$ident"
    head -c 2592 /dev/urandom > "$ident/nodus.pk"
    head -c 4864 /dev/urandom > "$ident/nodus.sk"
    openssl dgst -sha3-512 -r "$ident/nodus.pk" | cut -d' ' -f1 > "$ident/nodus.fp"
    head -c 3168 /dev/urandom > "$ident/nodus.mlkem_sk"
    exec sleep 60
fi
# a node spawn (-c <config>, no derivation): the test only needs the log line
exit 0
STUB_EOF
chmod +x "$STUB"

cat > "$STUB_CLI" <<'CLI_EOF'
#!/usr/bin/env bash
# stub nodus-cli: `msig address` only (stagef_up_v2.sh section 2)
if [ "${1:-}" = msig ] && [ "${2:-}" = address ]; then
    desc=""
    while [ $# -gt 0 ]; do
        [ "$1" = "--descriptor-out" ] && desc="$2"
        shift
    done
    [ -z "$desc" ] || printf 'stub-descriptor\n' > "$desc"
    printf '  address %s\n' "$(printf 'd%.0s' $(seq 128))"
    exit 0
fi
exit 1
CLI_EOF
chmod +x "$STUB_CLI"

UP_RC=0; UP_OUT=""; UP_BASE=""
# run_up CASE [ENV=VALUE ...] — runs stagef_up_v2.sh on the stub. In the positive
# cases the script would wait for ports no stub opens: it is killed as soon as
# seven spawn lines are in the call log (bounded by attempts).
run_up() {
    local case_="$1" spawns=0 up=0 k; shift
    : > "$CALLS"
    sleep 1                                  # stagef_up_v2.sh names BASE_DIR by the second
    UP_OUT="$WORK/up_${case_}_$RANDOM.out"
    env STUB_CALL_LOG="$CALLS" STUB_CASE="$case_" STAGEF_POINTER="$POINTER" \
        STAGEF_NODUS_BIN="$STUB" STAGEF_NODUSCLI_BIN="$STUB_CLI" "$@" \
        bash "$HERE/stagef_up_v2.sh" > "$UP_OUT" 2>&1 &
    up=$!
    for k in $(seq 1 120); do
        spawns=$(spawn_count)
        kill -0 "$up" 2>/dev/null || break
        [ "$spawns" -ge 7 ] && break
        sleep 0.5
    done
    if kill -0 "$up" 2>/dev/null; then
        kill "$up" 2>/dev/null || true
    fi
    wait "$up" && UP_RC=0 || UP_RC=$?
    UP_BASE=$(cat "$POINTER" 2>/dev/null || true)
    [ -z "$UP_BASE" ] || BASES+=("$UP_BASE")
}
# invocations with -c and no --derive-v2-genesis: node spawns
spawn_count() {
    awk '/(^| )-c /{ if ($0 !~ /--derive-v2-genesis/) n++ } END{print n+0}' "$CALLS"
}
# 0 when no node was spawned: after the first derivation only derivations follow
no_spawn_after_derive() {
    awk '/--derive-v2-genesis/{seen=1; next} seen{bad=1} END{exit bad?1:0}' "$CALLS"
}

CID=$(printf 'c%.0s' $(seq 64))

# ════ 1. C-1 negative: the same chain id, one node with another app-hash ═══
for kind in differ missing malformed; do
    run_up "$kind" STAGEF_BIRTH_GENERATION=8
    [ "$UP_RC" = 6 ] || { cat "$UP_OUT"; die "$kind: expected exit 6, got $UP_RC"; }
    grep -q "app-hash" "$UP_OUT" || { cat "$UP_OUT"; die "$kind: the refusal names no app-hash"; }
    grep -q "node3/derive.log" "$UP_OUT" || { cat "$UP_OUT"; die "$kind: the refusal does not name node 3's derive log"; }
    [ "$(grep -c -- '--derive-v2-genesis' "$CALLS")" = 7 ] || die "$kind: the seven derivations did not all run first"
    no_spawn_after_derive || { cat "$CALLS"; die "$kind: a node was spawned after the refused app-hash check"; }
    ! grep -q 'spawned pid' "$UP_OUT" || die "$kind: the bring-up printed a spawn line"
    [ ! -e "$UP_BASE/v2_genesis_app_hash" ] || die "$kind: the refused run left v2_genesis_app_hash behind"
    echo "[ok] C-1 negative ($kind): exit 6, node 3's log named, no node spawned after the derivations"
done

# ════ 2. C-1 positive + 4. the version-7 document ════════════════════
run_up equal STAGEF_BIRTH_GENERATION=8
spawns=$(spawn_count)
[ "$spawns" -ge 7 ] || { cat "$UP_OUT"; die "equal: only $spawns spawn(s) in the call log — the check did not let the bring-up go on"; }
AH0=$(printf 'a%.0s' $(seq 128))
[ "$(cat "$UP_BASE/v2_genesis_app_hash")" = "$AH0" ] || die "equal: v2_genesis_app_hash is not the shared value"
grep -q "app-hash       $AH0" "$UP_OUT" || die "equal: the bring-up did not print the shared app-hash"
echo "[ok] C-1 positive: seven equal app-hashes pass and the bring-up spawns $spawns node(s)"

CONF="$UP_BASE/v2_genesis.conf"
[ -s "$CONF" ] || die "no v2_genesis.conf"
grep -q '^config_version *= 7$' "$CONF" || die "gen 8: config_version is not 7"
grep -q '^birth_generation *= 8$' "$CONF" || die "gen 8: no birth_generation = 8"
[ "$(grep -c '^\[validator\]' "$CONF")" = 7 ] || die "gen 8: not seven validators"
[ "$(awk '/^\[validator\]/{v=1; next} /^\[/{v=0} v && $1=="owner"{n++} END{print n+0}' "$CONF")" = 7 ] || die "gen 8: not seven validator owners"
for n in 1 2 3 4 5 6 7; do
    fp=$(cat "$UP_BASE/node$n/identity/nodus.fp")
    pk=$(xxd -p -c 99999 "$UP_BASE/node$n/identity/nodus.pk")
    # the validator block of this pubkey names this node's own fingerprint as owner
    got=$(awk -v pk="$pk" '/^\[validator\]/{inb=1; match_=0; next} /^\[/{inb=0} inb && $1=="pubkey" && $3==pk{match_=1} inb && match_ && $1=="owner"{print $3; exit}' "$CONF")
    [ "$got" = "$fp" ] || die "gen 8: node $n's validator owner is '${got:0:16}…', not its own fingerprint"
done
grep -q '^\[param\]' "$CONF" && die "gen 8: the bring-up wrote a [param] block (the config tool fills the defaults)"
UNLOCK=$(awk '/^unlock_block *=/{print $3}' "$CONF")
[ "$UNLOCK" = 40 ] || die "gen 8: unlock_block is '$UNLOCK', expected the default 40"
PROBE_FP=$(cat "$UP_BASE/v2probe/identity/nodus.fp")
grep -q "^owner  = $PROBE_FP\$" "$CONF" || die "gen 8: the vesting output is not owned by the probe identity"
total=0
while read -r _ _ v; do total=$(( total + v )); done < <(grep -E '^(amount|self_stake|balance|reward_pool_initial) *= ' "$CONF")
want=$(sed -n 's/^total_supply_raw *= *\([0-9][0-9]*\)$/\1/p' "$CONF")
[ "$total" = "$want" ] || die "gen 8: Rule P.2 does not close — the parts sum to $total, total_supply_raw is $want"
echo "[ok] gen 8 document: version 7, birth_generation 8, 7 owners = the nodes' own fingerprints, vesting output unlock_block $UNLOCK owned by the probe identity, no [param], Rule P.2 closes at $want"

# ════ 3. C-1 rerun: the check over a node's second ceremony run ═══════
. "$HERE/stagef_env.sh"
mk_log() {   # FILE APPHASH
    printf 'chain-id       %s\nv2-genesis-pin %s\napp-hash       %s\n' "$CID" "$CID" "$2" > "$1"
}
for n in 1 2 3; do mk_log "$WORK/run1_$n.log" "$AH0"; done
mk_log "$WORK/run2_1.log" "$AH0"              # node 1's ceremony run a second time: same value
stagef_check_fleet_app_hash "$WORK/run2_1.log" "$WORK/run1_2.log" "$WORK/run1_3.log" 2>/dev/null \
    || die "rerun: a second ceremony run with the same app-hash was refused"
mk_log "$WORK/run2_1_bad.log" "$(printf 'b%.0s' $(seq 128))"
if stagef_check_fleet_app_hash "$WORK/run2_1_bad.log" "$WORK/run1_2.log" "$WORK/run1_3.log" 2>/dev/null; then
    die "rerun: a second ceremony run that printed ANOTHER app-hash was accepted"
fi
if stagef_check_fleet_app_hash "$WORK/does-not-exist.log" 2>/dev/null; then die "an absent log was accepted"; fi
if stagef_check_fleet_app_hash 2>/dev/null; then die "no log at all was accepted"; fi
printf 'chain-id       %s\n' "$CID" > "$WORK/noline.log"
if stagef_check_fleet_app_hash "$WORK/noline.log" 2>/dev/null; then die "a log with no app-hash line was accepted"; fi
printf 'app-hash       %s\napp-hash       %s\n' "$AH0" "$AH0" > "$WORK/twolines.log"
if stagef_check_fleet_app_hash "$WORK/twolines.log" 2>/dev/null; then die "a log with two app-hash lines was accepted"; fi
printf 'app-hash       %s extra\n' "$AH0" > "$WORK/extra.log"
if stagef_check_fleet_app_hash "$WORK/extra.log" 2>/dev/null; then die "an app-hash line with a trailing field was accepted"; fi
printf 'app-hash       %s\n' "$(printf 'A%.0s' $(seq 128))" > "$WORK/upper.log"
if stagef_check_fleet_app_hash "$WORK/upper.log" 2>/dev/null; then die "an upper-case app-hash was accepted"; fi
echo "[ok] C-1 rerun and shape: equal rerun passes; a different rerun, an absent / missing / doubled / extended / upper-case line and an empty list are refused"

# ════ 5. unset and 1: today's document ═══════════════════════════════
key_set() { sed -n 's/^\([a-z_]*\) *=.*/\1/p;s/^\(\[[a-z_]*\]\)$/\1/p' "$1" | sort | uniq -c; }
run_up none
[ "$(spawn_count)" -ge 7 ] || { cat "$UP_OUT"; die "unset: the bring-up did not go on to spawn"; }
CONF_UNSET="$UP_BASE/v2_genesis.conf"
key_set "$CONF_UNSET" > "$WORK/keys_unset"
grep -q '^config_version *= 5$' "$CONF_UNSET" || die "unset: config_version is not 5"
for k in birth_generation unlock_block; do
    grep -q "^$k" "$CONF_UNSET" && die "unset: the document carries '$k'"
done
# `owner` is a version-7 key only inside [validator]; the version-5 document
# already carries `owner` in the multisig [genesis_output] (stagef_up_v2.sh, the
# MSIG_ADDR output), so only a validator-block owner is a new key here
[ "$(awk '/^\[validator\]/{v=1; next} /^\[/{v=0} v && $1=="owner"{n++} END{print n+0}' "$CONF_UNSET")" = 0 ] \
    || die "unset: a [validator] block carries 'owner'"
! grep -q 'app-hash' "$UP_OUT" || die "unset: the bring-up output names an app-hash"
[ ! -e "$UP_BASE/v2_genesis_app_hash" ] || die "unset: v2_genesis_app_hash exists"
! grep -q 'birth generation' "$UP_OUT" || die "unset: the bring-up printed a birth-generation line"
run_up none STAGEF_BIRTH_GENERATION=1
key_set "$UP_BASE/v2_genesis.conf" > "$WORK/keys_one"
cmp -s "$WORK/keys_unset" "$WORK/keys_one" || { diff "$WORK/keys_unset" "$WORK/keys_one" || true; die "STAGEF_BIRTH_GENERATION=1 wrote another key set than unset"; }
echo "[ok] unset and 1: config_version 5, no birth_generation / owner / unlock_block, no app-hash read or printed, identical key sets"

# ════ 6. refusals ═════════════════════════════════════════════════════
for refusal in "STAGEF_BIRTH_GENERATION=2" "STAGEF_BIRTH_GENERATION=x" \
               "STAGEF_BIRTH_GENERATION=8 STAGEF_EVIDENCE_MAX_AGE_BLOCKS=100" \
               "STAGEF_BIRTH_GENERATION=8 STAGEF_BIRTH_VEST_UNLOCK_BLOCK=abc" \
               "STAGEF_BIRTH_GENERATION=8 STAGEF_BIRTH_VEST_UNLOCK_BLOCK=0"; do
    # shellcheck disable=SC2086
    run_up equal $refusal
    [ "$UP_RC" = 2 ] || { cat "$UP_OUT"; die "'$refusal': expected exit 2, got $UP_RC"; }
    [ ! -s "$CALLS" ] || { cat "$CALLS"; die "'$refusal': the stub was called — the refusal must come before anything runs"; }
    echo "[ok] refused with exit 2: $refusal"
done

echo ""
echo "[PASS] stagef_up_v2.sh: STAGEF_BIRTH_GENERATION=8 writes the version-7 document and refuses an unequal, missing or malformed app-hash"
echo "       before any node is spawned; unset and 1 are today's bring-up; wrong values are refused with exit 2 (stub-driven, no chain)."
