#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_cmt_hf10.sh — HF-10 (plan docs/plans/approved/2026-12-04-hf10.md §15
# T-11, §16 WP9): the generation-7 edge on the 7-node harness — the param-26
# vote with D7, the edge at the end of block A-1, legs 9-13 and the evidence
# parameters on 7/7, the boundaries after A, one node restarted across A, a
# fresh node replaying from genesis (standalone — NOT in the sweep)
# ════════════════════════════════════════════════════════════════════
#
# THE DOUBLE-SIGN HALF (plan T-11) — READ THIS FIRST
#   It runs ONLY when every node binary is a -DQGP_FAULT_INJECT=ON build (read
#   from each node's startup line "consensus build constants: ... fault_inject
#   ON"). Otherwise (line says "off" or is absent) every double-sign clause is
#   printed as MISSING COVERAGE and the rest of the scenario runs unchanged;
#   a MIXED fleet is a FAIL (the consensus build constants must agree).
#   Mechanism (a fault-inject hook, shared/dnac/cmt_cs.c cs_fault_double_sign):
#   the one node started with NODUS_FAULT_DOUBLE_SIGN_HEIGHT=<H_DS> signs, on
#   its first prevote at height H_DS, a SECOND prevote of the same height,
#   round and type for a different BlockID (nil if the honest vote names a
#   block) with its own consensus key; the host signs it on a scratch copy of
#   the file signer (nodus_witness_cmt_host.c host_sign_vote_unprotected), so
#   the persisted last-sign state holds only the honest vote. The cs listener
#   row on_fault_double_sign (cmt_cs.h) must send BOTH votes to every peer on
#   the vote channel (the reactor's, cmt_conr.c). If the reactor installs no
#   such listener the hook only logs its line, no peer sees the conflict, no
#   evidence exists, and this scenario FAILS at the evidence wait (the
#   false-pass guard), never passes.
#   A second process with the same key is NOT used: the p2p peer id IS the
#   identity key (nodus/src/net/nodus_p2p_host.c:1697), and a second
#   connection of one peer id is rejected or replaces the first depending on
#   who dials whom (shared/dnac/cmt_p2p_switch.c:1070-1090; cmt_p2p_peer.c:
#   757-764), and two processes voting the same proposal sign the same
#   BlockID, which is no evidence. The evidence submission method
#   (nodus_witness_handlers.c:6237) takes a light-client-attack body only.
#   MISSING COVERAGE, printed in the [PASS] text and never a pass: the
#   nodus-light attack clause — NOT ATTEMPTED in this package. It needs a new
#   test tool: a conflicting header and commit built from the node databases
#   (the common-height header, commit and validator set the pool loads,
#   cmt_evpool.c load_parts) and signed with the harness keys, submitted
#   through dnac_light_evidence. Its verified body names every commit signer
#   as byzantine (cmt_evpool.c byzantine_list, :177-200) and a lunatic-form
#   commit must verify against the common-height set at the light trust
#   level (cmt_evpool.c:312-317; CMT_LIGHT_DEFAULT_TRUST_LEVEL = 1/3,
#   cmt_light_verifier.h:220-221), i.e. at least 3 of the 7 validators would
#   be slashed: it would have to be the last step or its own scenario.
#
# Governing records: the approved plan (§4.1-§4.4 the vote, the edge and the
# boundary table, §5.5 the evidence parameters N = 83 E - 1 and D = 1 ns,
# §6.5, §15 T-11 / T-14, §16 WP9). The helpers are COPIES of
# test_cmt_hf9.sh's (nothing is shared); the report-window queues, the storage
# part and the 8th node are left out. Every part new for HF-10 is marked
# "hf10:".
#
# TWO RUNS — how each is started
#   SHORT EPOCH — "7/7 state_root at epoch length 15" (CLAUDE.md TESTS): the
#     whole scenario. Build with the four flags (README "Quick start"):
#       -DDNAC_EPOCH_LENGTH=15 -DDNAC_BLOCKS_PER_YEAR=20
#       -DDNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS=15
#       -DDNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS=15
#     environment (before stagef_up_v2.sh): STAGEF_EPOCH_LENGTH=15
#     STAGEF_BLOCKS_PER_YEAR=20 STAGEF_CC_GRACE_SAFETY=15
#     STAGEF_CC_GRACE_ERGONOMIC=15 STAGEF_NODUS_BIN STAGEF_NODUSCLI_BIN.
#     Length (JUDGMENT from the layout, not measured): the six votes to
#     generation 5 and the two last votes ~ 450 blocks, then the boundaries
#     B1, B1 + E, B1 + 2E ~ 60 more.
#   PRODUCTION-CONSTANT EDGE RUN — E = 720, BPY = 6 307 200 (no
#     -DDNAC_EPOCH_LENGTH / -DDNAC_BLOCKS_PER_YEAR), SAFETY grace 15
#     (-DDNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS=15, STAGEF_CC_GRACE_SAFETY=15)
#     and ERGONOMIC grace 720 (no -DDNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS,
#     STAGEF_CC_GRACE_ERGONOMIC=720: nodus_witness_vset.c:59
#     _Static_assert(ERGONOMIC >= E) forbids 15 at E 720). The production
#     17 280 SAFETY grace is NOT exercised. Reaches: the votes, A, the edge,
#     the restart across A, the fresh replay. It does NOT reach a boundary
#     above A unless the chain gets there on its own (the final tip is
#     MEASURED and printed against the first boundary above A); the
#     boundary steps run only when the tip already is at B1 + 2E, otherwise
#     they are printed as not reached. SKIP (99) at any other E.
#
# FLAGS vs ENVIRONMENT
#   compile flags : the four above (short run); none beyond the shipped
#                   constants and SAFETY 15 (production-constant run);
#                   PLUS, for the double-sign half only, -DQGP_FAULT_INJECT=ON
#                   with -DCMAKE_BUILD_TYPE=Debug (CMake refuses the flag in a
#                   Release build, nodus/CMakeLists.txt:94) on nodus-server
#                   AND nodus-cli of ONE build. Without it the half is
#                   MISSING COVERAGE (printed), not skipped silently.
#   environment   : STAGEF_* as listed (bring-up), BASE_DIR from the active
#                   run; and, set by THIS script on the one offender's
#                   restart only, NODUS_FAULT_DOUBLE_SIGN_HEIGHT=<H_DS>
#                   (never exported by the caller; the script reads the
#                   offender process's environment back to prove it landed).
#
# WHAT IT PROVES — each item would be false if it failed
#   0. Capability gate (FAIL): one version banner for the server and the CLI;
#      the CLI's chain-config usage names RULESET_GEN_SLASH "exactly <D7>"
#      and its "vote wait N blocks" equals STAGEF_CC_GRACE_SAFETY, "epoch
#      length N" equals STAGEF_EPOCH_LENGTH; every node's newest start logged
#      the CLI's D4, D5, D6 and D7 (the D7 line carries the epoch length: the
#      value depends on N = 83 E - 1); schema S21 on node 1 (the seven new
#      tables, the 18 + 3 triggers, v2_trie_state_g7.capture = 0); an HF-11
#      build's fresh S22 database also passes (48 trie triggers, the three S22
#      tables, v2_trie_state_g8.capture = 0, no proposal or vote row).
#   1. Fresh chain: no row of params 7, 8, 9, 14, 16, 18, 22, 24, 26; no
#      v2_trie_roots row; v2_slash_record and v2_evidence_committed empty.
#   2. The votes of test_cmt_hf9.sh to generation 6 (HF2, HF3, GEN2, EVM,
#      ROLES, ROOTS, TRIE), each row 7/7 and committed below its effective
#      height; the blocks AT H-1 / H / H+1 compared 7/7 in the FULL 64-byte
#      mode at the generation edges GEN2, EVM, ROLES, ROOTS and TRIE.
#   3. hf10: param 26 = D7 voted at A with A-1 and A not epoch boundaries
#      (the rule) and A % E in [2, E - 8] (layout), the SAFETY wait; the
#      edge line "HF-10: rule-set generation 6 -> 7, legs 9-13 built ... at
#      the end of height A-1 (param 26 RULESET_GEN_SLASH, D7 0x...)" on every
#      live node; ruleset-info generation 7 with "this CLI carries it as
#      compiled generation 7"; tip A-2 is still generation 6.
#   4. hf10: the cells — ONE read snapshot per node, compared byte for byte
#      across the live nodes at one tip: BEFORE the edge (tip <= A-2)
#      v2_trie_state.capture = 1, v2_trie_state_g7.capture = 0, eight leg
#      roots, no v2_trie_dirty2 row, no slash / committed-evidence row; AFTER
#      it (tip >= A-1... the cells read at tip >= A) capture 1 / 1, THIRTEEN
#      leg roots, both dirty tables empty, each root the empty-leg root
#      SHA3-512(0x80) EXACTLY when its source table has no row (L11 and L12
#      here, because nothing is slashed), L9 / L10 / L13 over their source
#      counts (validators, delegations, chain_config_history).
#   5. hf10: the evidence parameters of plan §4.2 step 6 / §5.5: the line
#      "FinalizeBlock: HF-10 generation-7 edge at height A-1 — evidence
#      params N=<83 E - 1> blocks, D=1 ns, max_bytes=... for height A" is
#      read from EVERY node's log (the six live ones, and node VICTIM's
#      replay). HOW THEY ARE READ: from that log line — node-local text of
#      cmt_app.c:3175, not a chain query (no RPC or CLI answers the
#      consensus parameters of a height); the values are compared with
#      N = 83 E - 1 and D = 1 computed here from E.
#   6. Full 64-byte global_root and block_id AT A-1, A, A+1 7/7 (diff
#      --full) after the restart, and at B1 / B1 + E / B1 + 2E when reached.
#   7. Restart across A (as HF-9): node VICTIM is stopped at A-3, its own
#      last applied height read (< A-1), restarted at A+2, catches up
#      THROUGH the edge and agrees 7/7.
#   8. A fresh node replaying from genesis: node VICTIM is wiped (identity
#      kept) and rejoins with --v2-genesis-pin; it replays the generation-5,
#      6 and 7 edges (their lines in its truncated log), reaches the fleet
#      tip, and the full roots at A-1, A, A+1 and its tip are identical 7/7;
#      the cell at that tip equals on 7/7.
#   9. No node log holds CMT_FAULT (the pre-wipe copy of node VICTIM's log
#      included).
#  10. (fault-inject build only) The double sign: after generation 7 is in
#      force and the boundaries above A are read, node OFFENDER (the first
#      node that is neither node 1, VICTIM nor the pump's nodes) is restarted
#      with NODUS_FAULT_DOUBLE_SIGN_HEIGHT=H_DS (H_DS > A, off the boundaries
#      with room before the next one). FAIL unless: the hook's line "FAULT
#      INJECT: double-signing prevote at height H_DS" is in its log AND
#      v2_evidence_committed holds more than 0 rows within a block-distance
#      budget (a double sign that never reached a block is a FAIL, the
#      false-pass guard); on all seven nodes, byte for byte at one tip: one
#      v2_slash_record row (kind 1 duplicate vote, infraction height H_DS,
#      status 1, the offender's validator_id found from its identity public
#      key in the validators table) and the committed evidence's height H_DS.
#  11. (fault-inject build only) The cut: X = the row's cut boundary equals the
#      first boundary above the carrying block; at X, X+E, X+2E (short epoch;
#      the production-constant run only when the tip is already there) the
#      full 64-byte global_root and block_id at b-1, b, b+1 and the whole
#      snapshot (thirteen legs, legs 11 and 12 non-empty) identical on 7/7;
#      from X the row is status 2 (cut, source 1 self-stake, amount > 0); at X
#      the offender's validators row is status 3 (auto-retired) with the
#      self-stake reduced by the cut and the delegations unchanged; from X+E
#      it has graduated (plan §6.3: still in snapshot(X), so it graduates at
#      X+E): status 2 (unstaked), self_stake and total_delegated 0, the
#      remaining self-stake as coins created at X+E locked to X+E+84E and the
#      uncut delegations locked to X+E+12E (amount sums, 7/7); the
#      validator-set snapshot stored for epoch b+E does not hold the
#      offender's voter id while the snapshot of epoch X does (the control:
#      the search can find it).
#  12. Node VICTIM's fresh replay from genesis then replays the evidence block
#      and the cut; its snapshot equals the others' (item 8 with the slash
#      rows non-empty).
#
# WHAT IT LEAVES BEHIND: $BASE_DIR/hf10/ (propose logs, ruleset-info logs,
#   the pre-wipe copies of node VICTIM's logs); the cluster itself stays up
#   for stagef_down.sh. The sentinel marks of stagef_sentinel. After the
#   double-sign half: one slashed (cut at X, graduated at X+E) validator and its
#   committed evidence on the cluster — it is not reusable for another
#   scenario; node OFFENDER keeps running with the fault environment in its
#   process (the hook fires once per height, only at H_DS).
#
# HOW IT CAN LIE
#   - The legs' roots are the nodes' own stored values compared for
#     equality (and for the empty-root rule); they are not recomputed here
#     (the recomputation is test_hf10_activation / test_hf10_trie_legs).
#   - The N / D check reads node-local log text (item 5).
#   - A restart that was not across A cannot pass: the victim's own last
#     applied height after the stop is asserted below A-1.
#   - The production-constant run does not reach a generation-7 boundary
#     by itself (item 6, "when reached" is MEASURED and printed).
#   - The double-sign half runs only on a fault-inject build; on any other
#     build every other step still runs and asserts, but the scenario ends
#     rc 99 (SKIP, printed MISSING COVERAGE), never rc 0: plan T-11 names
#     the fault-inject build, so without it T-11 has not passed.
#   - The double-sign half injects the conflict through a hook, not a second
#     process with the same key: it proves the chain's handling of a
#     duplicate vote that honest peers saw, not how a real equivocator
#     arises. The injected pair is signed by the offender's real key.
#   - The offender's identity, snapshots and rows are found by the offender's
#     identity public key and its voter id (SHA3-512 of that key, first 32
#     bytes = nodus.fp prefix); a snapshot search is a byte search (instr),
#     whose control is the snapshot of epoch X that must contain the voter.
#   - Node-local text again: the hook line and the build-constants line are
#     log text, not chain state.
#   - The nodus-light attack clause is not run (top of this file).
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
. "$(dirname "$0")/../stagef_env.sh"
# hf10: ruleset-info, the vote path and the replay were not checked through a
# split core — SKIP (99) in every split mode (the HF-6 / HF-9 rule).
stagef_split_skip_if --reason "HF-10 generation-7 scenario not checked through a split core" \
    $(seq 1 "$STAGEF_COMMITTEE_SIZE")

die() { echo "[FAIL] $*" >&2; exit 1; }

S_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SRV="$STAGEF_NODUS_BIN"
CLI="$STAGEF_NODUSCLI_BIN"
PARAM_HF2=7                # DNAC_CFG_HF2_ACTIVE, value exactly 1
PARAM_HF3=8                # DNAC_CFG_HF3_ACTIVE, value exactly 1
PARAM_GEN2=9               # DNAC_CFG_RULESET_GEN2, value exactly D2
PARAM_EVM=14               # DNAC_CFG_EVM_ACTIVE, value exactly D
PARAM_RET16=16             # DNAC_CFG_RULESET_GEN_STORAGE — RETIRED
PARAM_HF6=18               # DNAC_CFG_RULESET_GEN_ROLES, value exactly D4
PARAM_HF7=22               # DNAC_CFG_RULESET_GEN_ROOTS, value exactly D5
PARAM_TRIE=24              # DNAC_CFG_RULESET_GEN_TRIE, value exactly D6
PARAM_SLASH=26             # hf10: DNAC_CFG_RULESET_GEN_SLASH, value exactly D7
GEN_2=2                    # NODUS_RT_GEN_2
GEN_EVM=3                  # NODUS_RT_GEN_EVM
GEN_4=4                    # NODUS_RT_GEN_STORAGE
GEN_5=5                    # NODUS_RT_GEN_ROOTS
GEN_6=6                    # NODUS_RT_GEN_TRIE
GEN_7=7                    # hf10: NODUS_RT_GEN_SLASH (nodus_witness_runtime.h)
GRACE_MARGIN=5             # the HF-2/HF-3/HF-4 template's +5
WINDOW_MARGIN=5            # the EVM template's F5 window margin
CC_GUARD_GAP=4             # the EVM template's epoch-boundary guard
PUMP_STOP_GAP=7            # the HF-4 template's idle window before an edge
A_MARGIN=20                # room between a vote and its A (layout, not a timeout)
A_ROOM=8                   # layout: blocks the next boundary must leave after A (see the A rule)
E_SHORT=15
E_PROD=720
BPY_PROD=6307200
CONF="$BASE_DIR/v2_genesis.conf"
LOGD="$BASE_DIR/hf10"
N="$STAGEF_COMMITTEE_SIZE"
E="$STAGEF_EPOCH_LENGTH"
GRACE_ERG="$STAGEF_CC_GRACE_ERGONOMIC"
GRACE_SAF="$STAGEF_CC_GRACE_SAFETY"
VICTIM=3                   # restart across A and fresh replay
MSG_LAYOUT="the layout broke (a false RED, never a false PASS)"

# ── SKIP gates (rc 99 — a skip is not a pass) ───────────────────────
for pair in "STAGEF_NODUS_BIN=$SRV" "STAGEF_NODUSCLI_BIN=$CLI"; do
    name="${pair%%=*}"; bin="${pair#*=}"
    if [ -z "$bin" ] || [ ! -x "$bin" ]; then
        echo "[SKIP] $name is unset or not executable ('$bin') — this scenario needs a build of"
        echo "       this tree; see the header"
        exit 99
    fi
done
case "$E" in ''|*[!0-9]*) echo "[SKIP] STAGEF_EPOCH_LENGTH='$E' is not an integer"; exit 99 ;; esac
if [ "$E" != "$E_SHORT" ] && [ "$E" != "$E_PROD" ]; then
    echo "[SKIP] STAGEF_EPOCH_LENGTH=$E — this scenario is laid out for E=$E_SHORT (short run) or E=$E_PROD (production-constant edge run)"
    exit 99
fi
if [ "$E" = "$E_SHORT" ]; then WANT_ERG=15; WANT_BPY=20; else WANT_ERG=720; WANT_BPY="$BPY_PROD"; fi
if [ "$GRACE_ERG" != "$WANT_ERG" ] || [ "$GRACE_SAF" != 15 ]; then
    echo "[SKIP] STAGEF_CC_GRACE_ERGONOMIC=$GRACE_ERG STAGEF_CC_GRACE_SAFETY=$GRACE_SAF — the E=$E run needs SAFETY 15 and"
    echo "       ERGONOMIC $WANT_ERG (build -DDNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS=15$([ "$E" = "$E_SHORT" ] && echo ' -DDNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS=15'), both variables exported)"
    exit 99
fi
if [ "${STAGEF_BLOCKS_PER_YEAR:-$BPY_PROD}" != "$WANT_BPY" ]; then
    echo "[SKIP] STAGEF_BLOCKS_PER_YEAR=${STAGEF_BLOCKS_PER_YEAR:-unset} — the E=$E run uses BPY $WANT_BPY"
    exit 99
fi
for t in sqlite3 xxd ss openssl; do
    if ! command -v "$t" >/dev/null 2>&1; then
        echo "[SKIP] '$t' is not installed — the HF-10 checks need it"
        exit 99
    fi
done
[ -n "${BASE_DIR:-}" ] && [ -d "$BASE_DIR" ] || die "no active Stage F run (bring one up with stagef_up_v2.sh)"
ref_db0=$(stagef_node_chain_db 1)
[ -n "$ref_db0" ] && [ -s "$ref_db0" ] || die "no chain DB for node1"
if ! has_v2=$(sqlite3 "$ref_db0" \
    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='v2_blocks';" 2>&1); then
    die "node1's database $ref_db0 could not be read: $has_v2"
fi
[[ "$has_v2" =~ ^[0-9]+$ ]] || die "node1's database $ref_db0: unexpected answer '$has_v2'"
if [ "$has_v2" = "0" ]; then
    echo "[SKIP] not a Comet cluster — bring it up with stagef_up_v2.sh"
    exit 99
fi
if [ ! -f "$CONF" ]; then
    echo "[SKIP] no $CONF — this scenario needs a stagef_up_v2.sh bring-up"
    exit 99
fi
CONF_E=$(sed -n 's/^epoch_length *= *\([0-9][0-9]*\) *$/\1/p' "$CONF")
if [ "$CONF_E" != "$E" ]; then
    echo "[SKIP] the genesis document says epoch_length=${CONF_E:-?}, STAGEF_EPOCH_LENGTH is $E"
    exit 99
fi
CONF_BPY=$(sed -n 's/^blocks_per_year *= *\([0-9][0-9]*\) *$/\1/p' "$CONF")
if [ "$CONF_BPY" != "$WANT_BPY" ]; then
    echo "[SKIP] the genesis document says blocks_per_year=${CONF_BPY:-?}, the E=$E run needs $WANT_BPY"
    exit 99
fi
mkdir -p "$LOGD"

# ── CAPABILITY GATE (FAIL, not skip) ────────────────────────────────
bin_version() {            # BIN KIND ("Server" | "CLI") -> X.Y.Z, "" if no banner
    local out re="Nodus $2 v([0-9]+\.[0-9]+\.[0-9]+)"
    out=$("$1" -h 2>&1 || true)
    if [[ "$out" =~ $re ]]; then echo "${BASH_REMATCH[1]}"; fi
}
SRV_VER=$(bin_version "$SRV" Server); CLI_VER=$(bin_version "$CLI" CLI)
[ -n "$SRV_VER" ] && [ -n "$CLI_VER" ] || die "a binary printed no version banner on -h (server '$SRV_VER', cli '$CLI_VER')"
[ "$SRV_VER" = "$CLI_VER" ] || die "the server ($SRV_VER) and the CLI ($CLI_VER) are not one build"
listening() {
    local out
    out=$(ss -ltnH "sport = :$1" 2>/dev/null || true)
    [ -n "$out" ]
}
PROBE_PORT=""
for p in 14991 14992 14993 14994 14995 14996 14997 14998 14999; do
    if ! listening "$p"; then PROBE_PORT="$p"; break; fi
done
[ -n "$PROBE_PORT" ] || die "no free port in 14991..14999 for the usage probe"
usage_out=$(timeout 60 "$CLI" -s 127.0.0.1 -p "$PROBE_PORT" chain-config propose 2>&1 || true)
usage_dec() {              # NAME -> the decimal after "NAME  exactly"
    local v
    v=$(sed -n "s/^  $1  *exactly \\([0-9][0-9]*\\) .*/\\1/p" <<< "$usage_out")
    printf '%s' "${v%%$'\n'*}"
}
D_DEC=$(usage_dec EVM_ACTIVE); D4_DEC=$(usage_dec RULESET_GEN_ROLES)
D5_DEC=$(usage_dec RULESET_GEN_ROOTS); D6_DEC=$(usage_dec RULESET_GEN_TRIE)
D7_DEC=$(usage_dec RULESET_GEN_SLASH)
[ -n "$D_DEC" ] && [ -n "$D4_DEC" ] && [ -n "$D5_DEC" ] && [ -n "$D6_DEC" ] && [ -n "$D7_DEC" ] || {
    printf '%s\n' "$usage_out" >&2
    die "the CLI's chain-config usage does not name 'EVM_ACTIVE', 'RULESET_GEN_ROLES', 'RULESET_GEN_ROOTS', 'RULESET_GEN_TRIE' and 'RULESET_GEN_SLASH' with 'exactly <D>' — not an HF-10 build"; }
for v in "$D_DEC" "$D4_DEC" "$D5_DEC" "$D6_DEC" "$D7_DEC"; do
    [ "$v" -gt 0 ] 2>/dev/null || die "a vote literal is not a positive int64 (D '$D_DEC', D4 '$D4_DEC', D5 '$D5_DEC', D6 '$D6_DEC', D7 '$D7_DEC')"
done
D_HEX=$(printf '%016x' "$D_DEC"); D4_HEX=$(printf '%016x' "$D4_DEC")
D5_HEX=$(printf '%016x' "$D5_DEC"); D6_HEX=$(printf '%016x' "$D6_DEC")
D7_HEX=$(printf '%016x' "$D7_DEC")
slash_line=$(grep '^  RULESET_GEN_SLASH ' <<< "$usage_out" || true)
BIN_SAF=$(sed -n 's/.*vote wait \([0-9][0-9]*\) blocks.*/\1/p' <<< "$slash_line")
BIN_E=$(sed -n "s/.*build's epoch length \\([0-9][0-9]*\\)).*/\\1/p" <<< "$slash_line")
[ -n "$BIN_SAF" ] && [ -n "$BIN_E" ] || {
    printf '%s\n' "$usage_out" >&2
    die "the CLI's usage names no 'vote wait N blocks' and no 'epoch length N' for RULESET_GEN_SLASH — not an HF-10 build"; }
[ "$BIN_SAF" = "$GRACE_SAF" ] || die "the CLI's RULESET_GEN_SLASH vote wait is $BIN_SAF blocks, STAGEF_CC_GRACE_SAFETY is $GRACE_SAF — the build and the environment disagree"
[ "$BIN_E" = "$E" ] || die "the CLI's RULESET_GEN_SLASH epoch length is $BIN_E, STAGEF_EPOCH_LENGTH is $E — the build and the environment disagree"
# the name-table probe (test_cmt_hf9.sh's reasoning): the name passed the table iff the output holds the
# witness-socket lookup (or the connect step after it) and NOT "Unknown param name"
for nmv in "RULESET_GEN_TRIE:$D6_DEC" "RULESET_GEN_SLASH:$D7_DEC"; do
    nm="${nmv%%:*}"
    probe=$(timeout 60 "$CLI" -s 127.0.0.1 -p "$PROBE_PORT" chain-config propose \
                --param "$nm" --value "${nmv##*:}" --effective 1 \
                --config "$BASE_DIR/no-such-node-config.json" 2>&1 || true)
    [[ "$probe" != *"Unknown param name"* && \
       ( "$probe" == *"cannot find this node's witness socket"* || "$probe" == *"client_connect failed"* ) ]] || {
        printf '%s\n' "$probe" >&2
        die "the CLI did not pass $nm through its name table (expected the witness-socket lookup or the connect step after it) — not an HF-10 build"; }
done
# hf10: schema S21 on node 1 — the seven new tables, the 18 + 3 triggers, both capture gates 0.
# An HF-11 build (schema S22, nodus_witness_v2_schema.c V2_S22_*: v2_gov_proposals, v2_gov_votes,
# v2_trie_state_g8 and the six triggers v2_trie_l14_* / v2_trie_l15_*, 48 trie triggers in all, the third
# capture gate 0 until the generation-8 edge this scenario never votes) also passes: it carries every S21
# fact checked here unchanged, and the S22 extras are asserted below.
s21=$(sqlite3 -separator '|' "$ref_db0" \
    "SELECT (SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN
               ('v2_slash_record','v2_evidence_committed','v2_evidence_pending','v2_trie_state_g7','v2_trie_dirty2','v2_validator_totals','v2_evidence_dupkey')),
            (SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'v2_trie_l%'),
            COALESCE((SELECT capture FROM v2_trie_state WHERE id = 1), -1),
            COALESCE((SELECT capture FROM v2_trie_state_g7 WHERE id = 1), -1),
            (SELECT COUNT(*) FROM v2_trie_roots);" 2>/dev/null || echo ERR)
case "$s21" in
    "7|42|0|0|0") SCHEMA_SEEN="S21 with the 42 trie triggers" ;;
    "7|48|0|0|0")
        s22x=$(sqlite3 -separator '|' "$ref_db0" \
            "SELECT (SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('v2_gov_proposals','v2_gov_votes','v2_trie_state_g8')),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND (name LIKE 'v2_trie_l14_%' OR name LIKE 'v2_trie_l15_%'));" 2>/dev/null || echo ERR)
        [ "$s22x" = "3|6" ] || die "node1's database has 48 trie triggers but not the S22 shape (S22 tables|l14/l15 triggers = '$s22x', expected 3|6)"
        s22g=$(sqlite3 -separator '|' "$ref_db0" \
            "SELECT COALESCE((SELECT capture FROM v2_trie_state_g8 WHERE id = 1), -1),
                    (SELECT COUNT(*) FROM v2_gov_proposals), (SELECT COUNT(*) FROM v2_gov_votes);" 2>/dev/null || echo ERR)
        [ "$s22g" = "0|0|0" ] || die "node1's database is schema S22 but not fresh (third capture gate|proposal rows|vote rows = '$s22g', expected 0|0|0)"
        SCHEMA_SEEN="S22 (HF-11 build) with the 48 trie triggers, third capture gate 0" ;;
    *) die "node1's database is not a fresh schema S21 or S22 (tables|trie triggers|capture|capture g7|leg roots = '$s21', expected 7|42|0|0|0 or 7|48|0|0|0) — not an HF-10 / HF-11 build, or a chain past the HF-9 edge" ;;
esac
echo "[ok] capability gate: one build v$SRV_VER; D = 0x$D_HEX, D4 = 0x$D4_HEX, D5 = 0x$D5_HEX, D6 = 0x$D6_HEX, D7 = 0x$D7_HEX; SAFETY wait $BIN_SAF, epoch length $BIN_E; schema $SCHEMA_SEEN"

# ── script-local helpers (test_cmt_hf9.sh's copies, unless "hf10:") ──
db_of()  { stagef_node_chain_db "$1"; }
tip_of() { stagef_cmt_tip "$(db_of "$1")"; }
TIPV=-1
tip_now() {
    TIPV=$(tip_of "${1:-1}") || true
    [[ "$TIPV" =~ ^[0-9]+$ ]] || die "node${1:-1}'s tip is unreadable ('$TIPV') — an unreadable height establishes no observation window, guard or deadline"
}
node_keys() { echo "$(stagef_node_dir "$1")/identity"; }
node_log()  { stagef_node_log "$1"; }
fp_of()  { tr 'A-F' 'a-f' < "$1/nodus.fp" | tr -d '[:space:]'; }
dial_for() {
    if [ "$2" = "$(node_keys "$1")" ]; then echo $(( $1 % N + 1 )); else echo "$1"; fi
}
declare -A FP
for n in $(seq 1 "$N"); do FP[$n]=$(fp_of "$(node_keys "$n")"); done
ALIVE=()
for n in $(seq 1 "$N"); do ALIVE+=("$n"); done
EMPTY_ROOT=$(printf '\x80' | openssl dgst -sha3-512 -binary | xxd -p -c 256 | tr 'a-f' 'A-F' | tr -d '\n')
[[ "$EMPTY_ROOT" =~ ^[0-9A-F]{128}$ ]] || die "could not compute SHA3-512(0x80) with openssl ('$EMPTY_ROOT')"

node_runs_srv() {
    local pat pid
    pat="-d $(stagef_node_dir "$1")/data"
    for pid in $(pgrep -f -- "$pat" || true); do
        [ "$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)" = "$(readlink -f "$SRV")" ] && return 0
    done
    return 1
}

# hf10: there is no report-window queue in this scenario — the serving hook of the copied waits is a no-op
SERVING=0
SERVE_LIMIT=0
serve_queues() { :; }
WH_TIP=-1; WR_TIP=-1
wait_height_s() {          # DB TARGET [STALL_INTERVALS] — rc 0 reached, 1 stalled; WH_TIP = the DB's tip on exit
    local db="$1" target="$2" stall_intervals="${3:-3}" poll_s=5 stall_polls last=-1 since=0 h
    [[ "$target" =~ ^[0-9]+$ ]] || die "wait_height_s: the target height is invalid ('$target') for $db — a catch-up target must be a valid fleet tip"
    stall_polls=$(( (stall_intervals * (STAGEF_CMT_EMPTY_INTERVAL_MS / 1000) + poll_s - 1) / poll_s ))
    while :; do
        h=$(stagef_cmt_tip "$db"); [ -n "$h" ] || h=-1
        WH_TIP="$h"
        if [ "$h" -ge "$target" ]; then return 0; fi
        serve_queues
        if [ "$h" -gt "$last" ]; then last="$h"; since=0; else since=$(( since + 1 )); fi
        if [ "$since" -ge "$stall_polls" ]; then return 1; fi
        sleep "$poll_s"
    done
}
wait_row_s() {             # DB SQL [STALL_INTERVALS] [MAX_HEIGHTS] — rc 0 row seen, 1 stalled, 2 height budget exceeded, 3 tip unreadable; WR_TIP = the tip on exit
    local db="$1" sql="$2" stall_intervals="${3:-3}" max_heights="${4:-20}" poll_s=5 stall_polls start_h last=-1 since=0 h cnt
    stall_polls=$(( (stall_intervals * (STAGEF_CMT_EMPTY_INTERVAL_MS / 1000) + poll_s - 1) / poll_s ))
    start_h=$(stagef_cmt_tip "$db")
    if ! [[ "$start_h" =~ ^[0-9]+$ ]]; then WR_TIP=-1; echo "[FAIL] wait_row_s: the tip of $db is unreadable ('$start_h')" >&2; return 3; fi
    while :; do
        cnt=$(sqlite3 "$db" "$sql" 2>/dev/null || echo 0)
        case "$cnt" in ''|*[!0-9]*) cnt=0 ;; esac
        h=$(stagef_cmt_tip "$db")
        if ! [[ "$h" =~ ^[0-9]+$ ]]; then WR_TIP=-1; echo "[FAIL] wait_row_s: the tip of $db is unreadable ('$h')" >&2; return 3; fi
        WR_TIP="$h"
        if [ "$cnt" -gt 0 ]; then
            if [ "$(( h - start_h ))" -gt "$max_heights" ]; then return 2; fi
            return 0
        fi
        serve_queues
        if [ "$h" -gt "$last" ]; then last="$h"; since=0; else since=$(( since + 1 )); fi
        if [ "$since" -ge "$stall_polls" ]; then return 1; fi
        if [ "$(( h - start_h ))" -gt "$max_heights" ]; then return 2; fi
        sleep "$poll_s"
    done
}

PUMP_TIP=-1
# pump_s DB TARGET — rc 0 reached, 1 stall, 2 spend dropped, 3 pump fault (stagef_cmt_pump_to's loop, with wait_row_s)
pump_s() {
    local db="$1" target="$2" keys fp port h amt out intent wrc steps=0 claimed=0
    keys=$(stagef_pump_keys)
    fp=$(cat "$keys/nodus.fp" 2>/dev/null || true)
    port=$(stagef_tcp_port "$STAGEF_PUMP_SUBMIT_NODE")
    while :; do
        h=$(stagef_cmt_tip "$db"); [ -n "$h" ] || h=-1
        PUMP_TIP="$h"
        if [ "$h" -ge "$target" ]; then echo "[pump] tip $h >= $target after $steps spend(s)" >&2; return 0; fi
        amt=$(stagef_pump_largest "$db")
        if [ "$amt" -le "$STAGEF_PUMP_FEE_RAW" ]; then
            if [ "$claimed" = 1 ]; then
                echo "[pump] node$STAGEF_PUMP_FUNDER_NODE holds no spendable native coin above the fee even after claiming its leaf" >&2
                return 3
            fi
            claimed=1
            h=$(stagef_pump_claim "$db") && wrc=0 || wrc=$?
            PUMP_TIP="$h"
            if [ "$wrc" != 0 ]; then return "$wrc"; fi
            continue
        fi
        if ! out=$("$STAGEF_NODUSCLI_BIN" -s 127.0.0.1 -p "$port" \
                   v2-envelope spend --keys "$keys" --to "$fp" \
                   --amount "$(( amt - STAGEF_PUMP_FEE_RAW ))" \
                   --fee "$STAGEF_PUMP_FEE_RAW" --no-consolidation \
                   --submit "127.0.0.1:$port" 2>&1); then
            echo "[pump] v2-envelope spend failed at tip $h:" >&2
            printf '%s\n' "$out" >&2
            return 3
        fi
        intent=$(printf '%s\n' "$out" | awk -F= '/^  intent_id=/{print $2; exit}')
        if [ "${#intent}" != 128 ]; then
            echo "[pump] the spend's output carried no intent_id:" >&2
            printf '%s\n' "$out" >&2
            return 3
        fi
        wait_row_s "$db" "SELECT COUNT(*) FROM utxo_set WHERE lower(hex(tx_hash)) = '$intent';" 3 && wrc=0 || wrc=$?
        PUMP_TIP="$WR_TIP"
        if [ "$wrc" != 0 ]; then
            echo "[pump] spend ${intent:0:16}... not applied (wait rc=$wrc, tip $WR_TIP)" >&2
            return "$wrc"
        fi
        steps=$(( steps + 1 ))
    done
}
pump_to() {
    local target="$1" h prc
    pump_s "$(db_of 1)" "$target" && prc=0 || prc=$?
    h="$PUMP_TIP"
    case "$prc" in
        0) echo "[ok] node1 tip $h >= $target (pumped)" ;;
        1) die "chain STALLED while pumping to $target (tip $h)" ;;
        2) die "a pump spend was not included within 20 heights while pumping to $target (tip $h) — dropped, not delayed" ;;
        *) die "the pump faulted (rc $prc) while pumping to $target (tip $h) — its output is above" ;;
    esac
}

wait_all() {               # every ALIVE node reaches height $1 (progress-bounded)
    local n
    for n in "${ALIVE[@]}"; do
        wait_height_s "$(db_of "$n")" "$1" 3 || die "node$n never reached height $1"
    done
}
diff_full_at() {
    [ "${#ALIVE[@]}" = "$N" ] || die "internal: diff_full_at called while a node is down"
    bash "$S_DIR/stagef_diff.sh" --full --at-height "$1" "$2" || exit 2
}
floor_diff() {             # the race-free floor read, 64-byte mode
    local floor="" h n
    for n in "${ALIVE[@]}"; do
        h=$(tip_of "$n"); [ -n "$h" ] || h=-1
        if [ -z "$floor" ] || [ "$h" -lt "$floor" ]; then floor="$h"; fi
    done
    [ "$floor" -ge 0 ] || die "floor_diff: no node has a block yet"
    diff_full_at "$floor" "$1"
}
cc_row() {
    sqlite3 "$(db_of "$1")" \
        "SELECT new_value || '|' || commit_block || '|' || hex(tx_hash) FROM chain_config_history
          WHERE param_id = $2 AND effective_block = $3;" 2>/dev/null || echo ERR
}
wait_cc_row() {
    local param="$1" eff="$2" val="$3" maxh="$4"
    local h wrc first="" r n rows=""
    wait_row_s "$(db_of 1)" \
        "SELECT COUNT(*) FROM chain_config_history WHERE param_id = $param
           AND effective_block = $eff AND new_value = $val;" 3 "$maxh" && wrc=0 || wrc=$?
    h="$WR_TIP"
    case "$wrc" in
        0) ;;
        1) die "chain STALLED waiting for the param-$param row (effective $eff) on node1 (tip $h)" ;;
        *) die "the param-$param row (effective $eff) did not land on node1 within $maxh heights (tip $h)" ;;
    esac
    for n in "${ALIVE[@]}"; do
        wait_height_s "$(db_of "$n")" "$h" 3 \
            || die "node$n never reached height $h (the param-$param row's detection height)"
        r=$(cc_row "$n" "$param" "$eff")
        rows="$rows node$n=$r"
        if [ -z "$first" ]; then first="$r"
        elif [ "$r" != "$first" ]; then die "the param-$param row (effective $eff) DIFFERS across nodes:$rows"; fi
    done
    case "$first" in ""|ERR) die "no param-$param row (effective $eff) readable";; esac
    [ "${first%%|*}" = "$val" ] || die "the param-$param row carries value ${first%%|*}, expected $val"
    CC_CB="${first#*|}"; CC_CB="${CC_CB%%|*}"
    echo "[ok] param-$param row (value $val, effective $eff, commit_block $CC_CB) identical on ${#ALIVE[@]}/$N"
}
cc_guard() {
    local n="$1" t nb try
    for try in 1 2; do
        tip_now "$n"; t="$TIPV"
        nb=$(( (t / E + 1) * E ))
        if [ $(( t % E )) != 0 ] && [ $(( nb - t )) -ge "$CC_GUARD_GAP" ]; then
            CCG_TIP="$t"; CCG_NB="$nb"
            return 0
        fi
        echo "[info] node$n's tip $t is on or within $CC_GUARD_GAP heights of the epoch boundary $nb — pumping to $(( nb + 1 )) before the proposal (attempt $try)"
        pump_to $(( nb + 1 ))
        wait_all $(( nb + 1 ))
    done
    die "node$n's tip $(tip_of "$n") is still next to an epoch boundary after two guard pumps"
}
cc_guard_after() {
    local t
    tip_now "$1"; t="$TIPV"
    [ $(( t + 1 )) -lt "$CCG_NB" ] || die \
        "the proposal from node$1 crossed into the epoch boundary $CCG_NB (tip $CCG_TIP -> $t): its approvals may straddle two epochs (the CLI committee/epoch edge, BUGS.md) — the layout broke, not the chain"
}
propose() {
    local name="$1" val="$2" eff="$3" log="$4" prc=0
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 1)" -i "$(node_keys 1)" \
        chain-config propose --param "$name" --value "$val" --effective "$eff" > "$log" 2>&1 || prc=$?
    cat "$log"
    cc_guard_after 1
    [ "$prc" = 0 ] || die "chain-config propose $name exited $prc (see $log)"
    grep -q "Round 1: $N/$N approved" "$log" || die "propose $name: round 1 was not $N/$N (see $log)"
    grep -q "proposal accepted" "$log" || die "propose $name did not report acceptance (see $log)"
}
ruleset_info() {
    local n="$1" log rrc=0
    log="$LOGD/ruleset_info_node${n}_$(tip_of "$n").log"
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$n")" ruleset-info > "$log" 2>&1 || rrc=$?
    RI_RC="$rrc"
    RI_OUT=$(cat "$log")
    RI_TIP=$(sed -n 's/^tip=\([0-9]*\) generation=.*/\1/p' "$log")
    RI_GEN=$(sed -n 's/^tip=[0-9]* generation=\([0-9]*\) .*/\1/p' "$log")
    RI_H=$(sed -n 's/^  RULESET_GEN2 height H=\([0-9]*\).*/\1/p' "$log")
    RI_D2=$(sed -n 's/^  node D2=0x\([0-9a-f]*\) .*/\1/p' "$log")
    RI_CLI_D2=$(sed -n 's/^  node D2=0x[0-9a-f]*  this CLI D2=0x\([0-9a-f]*\).*/\1/p' "$log")
}
require_gen() {
    local n="$1" g="$2" hh="$3"
    ruleset_info "$n"
    [ "$RI_RC" = 0 ] || { printf '%s\n' "$RI_OUT" >&2; die "ruleset-info on node$n exited $RI_RC"; }
    [ "$RI_GEN" = "$g" ] || { printf '%s\n' "$RI_OUT" >&2; die "node$n reports generation '$RI_GEN' at tip $RI_TIP, expected $g"; }
    [ "$RI_H" = "$hh" ] || { printf '%s\n' "$RI_OUT" >&2; die "node$n reports RULESET_GEN2 H=$RI_H, expected $hh"; }
    [[ "$RI_OUT" != *MISMATCH* ]] || { printf '%s\n' "$RI_OUT" >&2; die "node$n's D2 differs from the CLI's"; }
    [[ "$RI_OUT" == *"this CLI carries it as compiled generation $g"* ]] || {
        printf '%s\n' "$RI_OUT" >&2; die "the CLI does not carry node$n's tuple as compiled generation $g"; }
}
# an edge crossed on IDLE production (nothing in flight), the full-mode diff AT H-1 / H / H+1
cross_edge() {
    local label="$1" hh="$2" x
    pump_to $(( hh - PUMP_STOP_GAP ))
    wait_all $(( hh + 1 ))
    for x in $(( hh - 1 )) "$hh" $(( hh + 1 )); do diff_full_at "$x" "$label-at-height-$x"; done
}
# the next height >= $1 that is neither an epoch boundary nor the block after one
clear_of_boundary() {
    local x="$1"
    while [ $(( x % E )) = 0 ] || [ $(( (x - 1) % E )) = 0 ]; do x=$(( x + 1 )); done
    echo "$x"
}
# hf10: the vote's A with the room after it (A % E in [2, E - A_ROOM])
vote_height() {            # FLOOR -> prints the A
    local a
    a=$(clear_of_boundary "$1")
    if [ $(( a - a / E * E )) -gt $(( E - A_ROOM )) ]; then a=$(( a / E * E + E + 2 )); fi
    echo "$a"
}

# ── hf10: the cell — ONE read snapshot per node, compared across the live nodes ─
# Tags: tip|T  gr|H|global_root|block_id|tx  capture|c  capg7|c  dirty|n  dirty2|n  leg|i|root  src|i|COUNT
#   src 1-8 as HF-9's cell_dump; src 9 = validators, 10 = delegations, 11 = v2_slash_record,
#   12 = v2_evidence_committed, 13 = chain_config_history
cell_dump() {
    local n="$1" hl="$2" sql h
    sql="BEGIN; SELECT 'tip|' || COALESCE(MAX(global_height), -1) FROM v2_blocks;"
    for h in $hl; do
        sql="$sql SELECT 'gr|$h|' || COALESCE((SELECT hex(global_root) || '|' || hex(block_id) || '|' || tx_count FROM v2_blocks WHERE global_height = $h), '-');"
    done
    sql="$sql SELECT 'capture|' || COALESCE((SELECT capture FROM v2_trie_state WHERE id = 1), '-');"
    sql="$sql SELECT 'capg7|' || COALESCE((SELECT capture FROM v2_trie_state_g7 WHERE id = 1), '-');"
    sql="$sql SELECT 'dirty|' || COUNT(*) FROM v2_trie_dirty;"
    sql="$sql SELECT 'dirty2|' || COUNT(*) FROM v2_trie_dirty2;"
    sql="$sql SELECT 'leg|' || leg || '|' || hex(root) FROM v2_trie_roots ORDER BY leg;"
    sql="$sql SELECT 'src|1|' || COUNT(*) FROM utxo_set;"
    sql="$sql SELECT 'src|2|' || COUNT(*) FROM tokens;"
    sql="$sql SELECT 'src|3|' || COUNT(*) FROM v2_claims_spent WHERE target_domain_id = 1;"
    sql="$sql SELECT 'src|4|' || COUNT(*) FROM v2_names;"
    sql="$sql SELECT 'src|5|' || COUNT(*) FROM v2_storage_nodes;"
    sql="$sql SELECT 'src|6|' || COUNT(*) FROM v2_storage_segments;"
    sql="$sql SELECT 'src|7|' || COUNT(*) FROM validator_set_snapshots;"
    sql="$sql SELECT 'src|8|' || COUNT(*) FROM v2_attendance_epoch;"
    sql="$sql SELECT 'src|9|' || COUNT(*) FROM validators;"
    sql="$sql SELECT 'src|10|' || COUNT(*) FROM delegations;"
    sql="$sql SELECT 'src|11|' || COUNT(*) FROM v2_slash_record;"
    sql="$sql SELECT 'src|12|' || COUNT(*) FROM v2_evidence_committed;"
    sql="$sql SELECT 'src|13|' || COUNT(*) FROM chain_config_history;"
    sql="$sql SELECT 'evc|' || COALESCE(group_concat(lower(hex(hash)) || ':' || height, ','), '-') FROM (SELECT * FROM v2_evidence_committed ORDER BY hash);"
    sql="$sql SELECT 'slashrows|' || COALESCE(group_concat(lower(hex(validator_id)) || ':' || kind || ':' || infraction_height || ':' || evidence_block || ':' || cut_boundary || ':' || q || ':' || status || ':' || cut_source || ':' || cut_amount, ','), '-') FROM (SELECT * FROM v2_slash_record ORDER BY validator_id);"
    sql="$sql COMMIT;"
    sqlite3 -cmd '.timeout 5000' "$(db_of "$n")" "$sql" 2>&1
}
CELL=""; CELL_TIP=-1
cell_lines() { sed -n "s/^$1|//p" <<< "$CELL"; }
cell_one()   { cell_lines "$1" | sed -n '1p'; }
# cell_read LABEL "H…" MIN_TIP — wait until every live node is at MIN_TIP, then read every live node's snapshot;
# the live nodes must agree on the tip (bounded re-read of an expected asynchronous condition) and, at one tip,
# on EVERY byte of the dump.
cell_read() {
    local label="$1" hl="$2" min="$3" n d ref="" tips agree
    local lo last_lo=-1 hi since=0 stall=30 t_n
    local -A tip_dump=() tip_node=()
    wait_all "$min"
    while :; do
        ref=""; agree=1; tips=""; lo=-1; hi=-1
        tip_dump=(); tip_node=()
        for n in "${ALIVE[@]}"; do
            if ! d=$(cell_dump "$n" "$hl"); then die "$label: node$n's snapshot read failed: $d"; fi
            case "$d" in tip\|*) ;; *) die "$label: node$n's snapshot read failed: $d" ;; esac
            t_n=$(sed -n '1p' <<< "$d" | sed 's/^tip|//')
            tips="$tips node$n=$t_n"
            if [ "$lo" -lt 0 ] || [ "$t_n" -lt "$lo" ]; then lo="$t_n"; fi
            if [ "$t_n" -gt "$hi" ]; then hi="$t_n"; fi
            if [ -z "${tip_dump[$t_n]+x}" ]; then tip_dump[$t_n]="$d"; tip_node[$t_n]="$n"
            elif [ "$d" != "${tip_dump[$t_n]}" ]; then
                diff <(printf '%s\n' "${tip_dump[$t_n]}") <(printf '%s\n' "$d") >&2 || true
                die "$label: node$n's snapshot DIFFERS from node${tip_node[$t_n]}'s at the SAME tip $t_n (diff above) — consensus state diverged"
            fi
            if [ -z "$ref" ]; then ref="$d"; fi
        done
        [ "${#tip_dump[@]}" = 1 ] || agree=0
        if [ "$agree" = 1 ]; then
            CELL="$ref"
            CELL_TIP=$(sed -n '1p' <<< "$ref" | sed 's/^tip|//')
            echo "[ok] $label: ${#ALIVE[@]} live nodes agree on every byte of the snapshot at tip $CELL_TIP"
            return 0
        fi
        [ "$hi" -le $(( min + E )) ] || die "$label: the live nodes still disagree on the tip although the highest is $hi, a boundary past $min (last:$tips)"
        if [ "$lo" -gt "$last_lo" ]; then last_lo="$lo"; since=0; else since=$(( since + 1 )); fi
        [ "$since" -lt "$stall" ] || die "$label: the live nodes' lowest tip made no progress in $stall rounds and they never agreed on one tip (last:$tips)"
        sleep 1
    done
}
# hf10: the leg facts of a snapshot. $1 = pre (before the generation-7 edge) | post
check_legs() {
    local when="$1" label="$2" i root cnt nleg last
    local cap dirty cg7 dirty2
    cap=$(cell_one capture); dirty=$(cell_one dirty); cg7=$(cell_one capg7); dirty2=$(cell_one dirty2)
    nleg=$(cell_lines leg | wc -l)
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
        cnt=$(cell_one "src|$i")
        [[ "$cnt" =~ ^[0-9]+$ ]] || die "$label: the source count of leg $i is '$cnt'"
    done
    if [ "$when" = pre ]; then
        [ "$cap" = 1 ] || die "$label: v2_trie_state.capture reads '$cap' before the generation-7 edge, expected 1 (the HF-9 gate)"
        [ "$cg7" = 0 ] || die "$label: v2_trie_state_g7.capture reads '$cg7' before the edge, expected 0 (plan §4.3: written only by the edge)"
        [ "$dirty" = 0 ] || die "$label: v2_trie_dirty holds $dirty row(s) at a block's end, expected 0"
        [ "$dirty2" = 0 ] || die "$label: v2_trie_dirty2 holds $dirty2 row(s) before the edge, expected 0 (second gate 0: the 18 triggers write nothing)"
        [ "$nleg" = 8 ] || die "$label: v2_trie_roots holds $nleg row(s) before the edge, expected 8"
        [ "$(cell_one 'src|11')" = 0 ] && [ "$(cell_one 'src|12')" = 0 ] || die "$label: a slash / committed-evidence row exists before the edge"
        return 0
    fi
    [ "$cap" = 1 ] || die "$label: v2_trie_state.capture reads '$cap' after the edge, expected 1"
    [ "$cg7" = 1 ] || die "$label: v2_trie_state_g7.capture reads '$cg7' after the edge, expected 1"
    [ "$dirty" = 0 ] || die "$label: v2_trie_dirty holds $dirty row(s) at a block's end, expected 0"
    [ "$dirty2" = 0 ] || die "$label: v2_trie_dirty2 holds $dirty2 row(s) at a block's end, expected 0"
    [ "$nleg" = 13 ] || die "$label: v2_trie_roots holds $nleg row(s), expected 13"
    last=$(cell_lines leg | sed -n 's/^\([0-9]*\)|.*/\1/p' | tr '\n' ' ')
    [ "$last" = "1 2 3 4 5 6 7 8 9 10 11 12 13 " ] || die "$label: the leg numbers are '$last', expected 1 .. 13"
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
        root=$(cell_one "leg|$i"); cnt=$(cell_one "src|$i")
        [[ "$root" =~ ^[0-9A-F]{128}$ ]] || die "$label: leg $i has no full 64-byte root (128 hex characters expected; got '${root:0:140}')"
        if [ "$cnt" = 0 ]; then
            [ "$root" = "$EMPTY_ROOT" ] || die "$label: leg $i has no source row but its root is ${root:0:16}…, expected the empty-leg root SHA3-512(0x80) = ${EMPTY_ROOT:0:16}…"
        else
            [ "$root" != "$EMPTY_ROOT" ] || die "$label: leg $i has $cnt source row(s) but its root is the empty-leg root (the trie holds nothing)"
        fi
    done
    # hf10: with no evidence on this chain (before the double-sign half) the slash and committed-evidence legs
    # stay EMPTY — a node that wrote one of those rows without evidence is a defect. After the double sign
    # (DS_DONE=1) they are NON-empty, and the generic rule above (root = empty-leg root exactly when the source
    # table has no row) already holds legs 11 and 12 to it.
    if [ "$DS_DONE" = 0 ]; then
        [ "$(cell_one 'src|11')" = 0 ] && [ "$(cell_one 'src|12')" = 0 ] || die "$label: v2_slash_record / v2_evidence_committed hold rows ($(cell_one 'src|11') / $(cell_one 'src|12')) on a chain that carried no evidence"
        [ "$(cell_one "leg|11")" = "$EMPTY_ROOT" ] && [ "$(cell_one "leg|12")" = "$EMPTY_ROOT" ] || die "$label: leg 11 or 12 is not the empty-leg root although their tables are empty"
    else
        [ "$(cell_one 'src|11')" -ge 1 ] && [ "$(cell_one 'src|12')" -ge 1 ] || die "$label: v2_slash_record / v2_evidence_committed are empty ($(cell_one 'src|11') / $(cell_one 'src|12')) after the double sign was committed"
    fi
    echo "[ok] $label: captures 1 / 1, both dirty tables 0, thirteen leg roots; the empty-leg root exactly for the empty source tables ($(for i in 1 2 3 4 5 6 7 8 9 10 11 12 13; do printf '%s ' "$(cell_one "src|$i")"; done)rows)"
}

# ── 0/1. preconditions: a fresh cluster on this build ───────────────
for n in $(seq 1 "$N"); do
    node_runs_srv "$n" || die "node$n is not running STAGEF_NODUS_BIN ($(readlink -f "$SRV")) — bring the cluster up with it"
done
for n in $(seq 1 "$N"); do
    for spec in "HF-6 rule-set generation 4 vote D4 0x$D4_HEX (param 18 RULESET_GEN_ROLES, switch spec v1)" \
                "HF-7 rule-set generation 5 vote D5 0x$D5_HEX (param 22 RULESET_GEN_ROOTS, switch spec v1)" \
                "HF-9 rule-set generation 6 vote D6 0x$D6_HEX (param 24 RULESET_GEN_TRIE, switch spec v1)" \
                "HF-10 rule-set generation 7 vote D7 0x$D7_HEX (param 26 RULESET_GEN_SLASH, switch spec v1, epoch length $E)"; do
        grep -qF -- "$spec" "$(node_log "$n")" || die "node$n's startup banner has no '$spec' line — the node and the CLI are not one build"
    done
done
for p in "$PARAM_HF2" "$PARAM_HF3" "$PARAM_GEN2" "$PARAM_EVM" "$PARAM_RET16" "$PARAM_HF6" "$PARAM_HF7" "$PARAM_TRIE" "$PARAM_SLASH"; do
    [ "$(sqlite3 "$ref_db0" "SELECT COUNT(*) FROM chain_config_history WHERE param_id = $p;" 2>/dev/null || echo ERR)" = 0 ] \
        || die "node1 already holds a param-$p row — this scenario needs a fresh bring-up"
done
for tb in v2_slash_record v2_evidence_committed; do
    [ "$(sqlite3 "$ref_db0" "SELECT COUNT(*) FROM $tb;" 2>/dev/null || echo ERR)" = 0 ] \
        || die "node1's $tb is not empty — this scenario needs a fresh bring-up"
done
# hf10: is this a fault-inject build? Every node logs "consensus build constants: ... fault_inject ON|off"
# at its start (nodus_witness.c). All ON = the double-sign half runs; none ON = it is MISSING COVERAGE;
# a mixed fleet is a defect of the bring-up (the build constants must agree across the nodes).
FI_BUILD=0; fi_on=0; fi_other=0
for n in $(seq 1 "$N"); do
    fl=$(grep -F 'consensus build constants:' "$(node_log "$n")" | tail -1 || true)
    case "$fl" in
        *"fault_inject ON"*) fi_on=$(( fi_on + 1 )) ;;
        *)                   fi_other=$(( fi_other + 1 )) ;;
    esac
done
if [ "$fi_on" = "$N" ]; then FI_BUILD=1
elif [ "$fi_on" != 0 ]; then die "$fi_on of $N nodes run a fault-inject build and $fi_other do not — the fleet must be one build"; fi
if [ "$FI_BUILD" = 1 ]; then
    echo "[ok] fault-inject build on $N/$N nodes (startup line 'fault_inject ON'): the double-sign half runs"
else
    echo "[info] no fault-inject build (the startup line says off or is absent on $fi_other/$N nodes): the double-sign half is MISSING COVERAGE (built with -DQGP_FAULT_INJECT=ON -DCMAKE_BUILD_TYPE=Debug it would run)"
fi
DS_DONE=0                  # 1 once the double sign's evidence is committed: the slash legs are then non-empty
INIT_H=$(sed -n 's/^initial_height *= *\([0-9][0-9]*\) *$/\1/p' "$CONF")
[ -n "$INIT_H" ] || die "no initial_height in $CONF"
[ "$INIT_H" = 0 ] && INIT_H=1
PIN_FILE="$BASE_DIR/v2_genesis_pin"
[ -s "$PIN_FILE" ] || die "no $PIN_FILE — needed by the fresh-replay step (stagef_up_v2.sh writes it)"
PIN=$(cat "$PIN_FILE")
[ "${#PIN}" = 64 ] || die "the recorded pin is not 64 hex characters"
stagef_cmt_pump_ready "$(db_of 1)" || die "the CLI-SPEND pump is not usable on this bring-up (reason above)"
[ "$VICTIM" != "$STAGEF_PUMP_SUBMIT_NODE" ] || die "the restart victim (node $VICTIM) is the pump's submit node — change STAGEF_PUMP_SUBMIT_NODE"
stagef_sentinel SETUP_OK
floor_diff "pre-hf10"
echo "[info] mode: $([ "$E" = "$E_SHORT" ] && echo "SHORT EPOCH (E=$E)" || echo "PRODUCTION-CONSTANT edge run (E=$E): votes, A, the edge, the restart across A, the fresh replay; the boundaries above A only if the chain is already there (measured, printed)")"

# ── 2. the votes to generation 6 (test_cmt_hf9.sh's, without the populated legs) ─
cc_guard 1
H2=$(clear_of_boundary $(( CCG_TIP + 1 + GRACE_ERG + GRACE_MARGIN )))
echo "[ok] tip $CCG_TIP — node1 proposes HF2_ACTIVE=1 effective H2=$H2"
propose HF2_ACTIVE 1 "$H2" "$LOGD/propose_hf2.log"
wait_cc_row "$PARAM_HF2" "$H2" 1 20
[ "$CC_CB" -lt "$H2" ] || die "the HF2 row committed at $CC_CB, not before its effective height $H2"
pump_to $(( H2 + 1 ))
wait_all $(( H2 + 1 ))

cc_guard 1
H3=$(clear_of_boundary $(( CCG_TIP + 1 + GRACE_ERG + GRACE_MARGIN )))
echo "[ok] tip $CCG_TIP — node1 proposes HF3_ACTIVE=1 effective H3=$H3"
propose HF3_ACTIVE 1 "$H3" "$LOGD/propose_hf3.log"
wait_cc_row "$PARAM_HF3" "$H3" 1 20
[ "$CC_CB" -lt "$H3" ] || die "the HF3 row committed at $CC_CB, not before its effective height $H3"
pump_to $(( H3 + 1 ))
wait_all $(( H3 + 1 ))

require_gen 1 1 0
D2_HEX="$RI_D2"
[ "${#D2_HEX}" = 16 ] && [ "$D2_HEX" = "$RI_CLI_D2" ] || die "the node's D2 '$D2_HEX' and the CLI's '$RI_CLI_D2' are not one 16-hex literal"
D2_DEC=$(( 16#$D2_HEX ))
cc_guard 1
H4=$(clear_of_boundary $(( CCG_TIP + 1 + GRACE_ERG + GRACE_MARGIN )))
echo "[ok] tip $CCG_TIP — node1 proposes RULESET_GEN2=$D2_DEC effective H4=$H4"
propose RULESET_GEN2 "$D2_DEC" "$H4" "$LOGD/propose_gen2.log"
wait_cc_row "$PARAM_GEN2" "$H4" "$D2_DEC" 20
[ "$CC_CB" -lt "$H4" ] || die "the RULESET_GEN2 row committed at $CC_CB, not before its effective height $H4"
cross_edge gen2 "$H4"
for n in $(seq 1 "$N"); do require_gen "$n" "$GEN_2" "$H4"; done
echo "[ok] rule-set generation 2 on 7/7 from H4=$H4"

cc_guard 1
HE=$(( CCG_TIP + 1 + GRACE_SAF + GRACE_MARGIN ))                 # param 14: SAFETY grace
H_WIN=$(( INIT_H + 256 + WINDOW_MARGIN ))                        # EVM rule (g)
[ "$HE" -ge "$H_WIN" ] || HE="$H_WIN"
HE=$(clear_of_boundary "$HE")
echo "[ok] tip $CCG_TIP — node1 proposes EVM_ACTIVE=$D_DEC effective HE=$HE (window floor $H_WIN)"
propose EVM_ACTIVE "$D_DEC" "$HE" "$LOGD/propose_evm.log"
wait_cc_row "$PARAM_EVM" "$HE" "$D_DEC" 20
[ "$CC_CB" -lt "$HE" ] || die "the EVM_ACTIVE row committed at $CC_CB, not before its effective height $HE"
cross_edge evm "$HE"
for n in $(seq 1 "$N"); do require_gen "$n" "$GEN_EVM" "$H4"; done
echo "[ok] the EVM generation $GEN_EVM on 7/7 from HE=$HE"

cc_guard 1
H6=$(clear_of_boundary $(( CCG_TIP + 1 + GRACE_ERG + GRACE_MARGIN )))
echo "[ok] tip $CCG_TIP — node1 proposes RULESET_GEN_ROLES=$D4_DEC effective H6=$H6"
propose RULESET_GEN_ROLES "$D4_DEC" "$H6" "$LOGD/propose_hf6.log"
wait_cc_row "$PARAM_HF6" "$H6" "$D4_DEC" 20
[ "$CC_CB" -lt "$H6" ] || die "the RULESET_GEN_ROLES row committed at $CC_CB, not before its effective height $H6"
cross_edge hf6 "$H6"
HF6_LINE="HF-6: rule-set generation $GEN_EVM -> $GEN_4 and the validator migration at the end of height $(( H6 - 1 )) (param $PARAM_HF6 RULESET_GEN_ROLES, D4 0x$D4_HEX); height $H6 is judged under generation $GEN_4"
for n in $(seq 1 "$N"); do
    grep -qF "$HF6_LINE" "$(node_log "$n")" || die "node$n logged no '$HF6_LINE' line"
    require_gen "$n" "$GEN_4" "$H4"
done
echo "[ok] generation $GEN_4 on 7/7 from H6=$H6 (HF-6)"

cc_guard 1
A5=$(clear_of_boundary $(( CCG_TIP + 1 + GRACE_ERG + GRACE_MARGIN )))
echo "[ok] tip $CCG_TIP — node1 proposes RULESET_GEN_ROOTS=$D5_DEC effective A5=$A5"
propose RULESET_GEN_ROOTS "$D5_DEC" "$A5" "$LOGD/propose_hf7.log"
wait_cc_row "$PARAM_HF7" "$A5" "$D5_DEC" 20
[ "$CC_CB" -lt "$A5" ] || die "the RULESET_GEN_ROOTS row committed at $CC_CB, not before its effective height $A5"
cross_edge hf7 "$A5"
HF7_LINE="HF-7: rule-set generation $GEN_4 -> $GEN_5 and the head last_upd_hash seed at the end of height $(( A5 - 1 )) (param $PARAM_HF7 RULESET_GEN_ROOTS, D5 0x$D5_HEX); height $A5 is judged under generation $GEN_5"
for n in $(seq 1 "$N"); do
    grep -qF "$HF7_LINE" "$(node_log "$n")" || die "node$n logged no '$HF7_LINE' line"
    require_gen "$n" "$GEN_5" "$H4"
done
echo "[ok] generation $GEN_5 on 7/7 from A5=$A5 (HF-7)"

cc_guard 1
A6=$(clear_of_boundary $(( CCG_TIP + 1 + GRACE_SAF + A_MARGIN )))
echo "[ok] tip $CCG_TIP — node1 proposes RULESET_GEN_TRIE=$D6_DEC effective A6=$A6"
propose RULESET_GEN_TRIE "$D6_DEC" "$A6" "$LOGD/propose_trie.log"
wait_cc_row "$PARAM_TRIE" "$A6" "$D6_DEC" 20
[ "$CC_CB" -lt "$A6" ] || die "the RULESET_GEN_TRIE row committed at $CC_CB, not before its effective height $A6"
cross_edge hf9 "$A6"
HF9_LINE="HF-9: rule-set generation $GEN_5 -> $GEN_6, the eight keyed tries built and the dirty capture on at the end of height $(( A6 - 1 )) (param $PARAM_TRIE RULESET_GEN_TRIE, D6 0x$D6_HEX); height $A6 is judged under generation $GEN_6"
for n in $(seq 1 "$N"); do
    grep -qF "$HF9_LINE" "$(node_log "$n")" || die "node$n logged no '$HF9_LINE' line"
    require_gen "$n" "$GEN_6" "$H4"
done
floor_diff "gen6"
echo "[ok] generation $GEN_6 on 7/7 from A6=$A6 (HF-9)"

# ── 3. hf10: the param-26 vote ──────────────────────────────────────
cc_guard 1
T_V26="$CCG_TIP"
A=$(vote_height $(( T_V26 + 1 + GRACE_SAF + A_MARGIN )))
H2_LAST=$(( A / E * E ))               # the last boundary < A (A % E >= 2)
B1=$(( H2_LAST + E ))                  # the first boundary above A
[ $(( A - H2_LAST )) -ge 2 ] || die "internal: A=$A is within 1 of the boundary $H2_LAST"
[ $(( B1 - A )) -ge "$A_ROOM" ] || die "internal: A=$A leaves $(( B1 - A )) blocks to the boundary $B1, expected at least $A_ROOM"
echo "[ok] tip $T_V26 — node1 proposes RULESET_GEN_SLASH=$D7_DEC (D7 0x$D7_HEX) effective A=$A (A-1 and A not boundaries; first boundary above A: B1=$B1)"
propose RULESET_GEN_SLASH "$D7_DEC" "$A" "$LOGD/propose_slash.log"
wait_cc_row "$PARAM_SLASH" "$A" "$D7_DEC" 20
[ "$CC_CB" -lt "$A" ] || die "the RULESET_GEN_SLASH row committed at $CC_CB, not before its effective height $A"
floor_diff "post-d7-vote"
for n in $(seq 1 "$N"); do require_gen "$n" "$GEN_6" "$H4"; done
echo "[ok] the param-26 row is on 7/7, still generation $GEN_6 before A"

# ── 4. cross the edge idle; node VICTIM is down across A (restart) ──
pump_to $(( A - PUMP_STOP_GAP ))
wait_all $(( A - PUMP_STOP_GAP ))
echo "[info] idle production from tip $(tip_of 1) — nothing in flight across the edge"
cell_read "pre-edge" "" "$(tip_of 1)"
[ "$CELL_TIP" -le $(( A - 2 )) ] || die "the pre-edge cell was read at tip $CELL_TIP, past A-2 = $(( A - 2 )) — $MSG_LAYOUT"
check_legs pre "pre-edge (tip $CELL_TIP <= A-2)"
ruleset_info 1
[ "$RI_GEN" = "$GEN_6" ] || { printf '%s\n' "$RI_OUT" >&2; die "node1 reports generation '$RI_GEN' at tip $RI_TIP before the edge, expected $GEN_6"; }
[ "$RI_TIP" -le $(( A - 2 )) ] || die "ruleset-info answered at tip $RI_TIP, past A-2 = $(( A - 2 )) — $MSG_LAYOUT"
echo "[ok] before the edge (tip $CELL_TIP, ruleset-info at $RI_TIP): generation $GEN_6, second gate 0, eight leg roots, 7 live nodes"
wait_all $(( A - 3 ))
src=0; stagef_stop_node "$VICTIM" TERM || src=$?
[ "$src" != 1 ] || die "node$VICTIM is not running"
[ "$src" = 0 ] || die "stopping node$VICTIM failed (stagef_stop_node rc=$src)"
VICT_STOP_H=$(tip_of "$VICTIM")
[[ "$VICT_STOP_H" =~ ^[0-9]+$ ]] || die "node$VICTIM's last applied height is unreadable ('$VICT_STOP_H')"
[ "$VICT_STOP_H" -lt $(( A - 1 )) ] || die "node$VICTIM's last applied height after the stop is $VICT_STOP_H, not below A-1 = $(( A - 1 )) — it would not restart across the edge — $MSG_LAYOUT"
echo "[ok] node$VICTIM stopped (fleet tip $(tip_of 1), A-3 = $(( A - 3 ))); its own last applied height is $VICT_STOP_H (< A-1 = $(( A - 1 )))"
ALIVE=()
for n in $(seq 1 "$N"); do [ "$n" = "$VICTIM" ] || ALIVE+=("$n"); done

wait_all "$A"
cell_read "edge-A" "$(( A - 1 )) $A" "$A"
[ "$CELL_TIP" -ge "$A" ] || die "internal: the edge cell tip $CELL_TIP < A"
check_legs post "edge-A (tip $CELL_TIP)"
CELL_EDGE="$CELL"
N_EXP=$(( 83 * E - 1 ))
HF10_LINE="HF-10: rule-set generation $GEN_6 -> $GEN_7, legs 9-13 built and the second dirty capture on at the end of height $(( A - 1 )) (param $PARAM_SLASH RULESET_GEN_SLASH, D7 0x$D7_HEX); height $A is judged under generation $GEN_7"
EVP_LINE="FinalizeBlock: HF-10 generation-7 edge at height $(( A - 1 )) — evidence params N=$N_EXP blocks, D=1 ns, max_bytes="
for n in "${ALIVE[@]}"; do
    grep -qF "$HF10_LINE" "$(node_log "$n")" || die "node$n logged no '$HF10_LINE' line"
    grep -qF "$EVP_LINE" "$(node_log "$n")" || die "node$n logged no '$EVP_LINE…' line (evidence params N = 83 E - 1 = $N_EXP, D = 1 ns for height $A)"
    # FinalizeBlock(A-1) hands the update to the host once; "for height A" ends the line
    evl=$(grep -F "$EVP_LINE" "$(node_log "$n")" | tail -1)
    [[ "$evl" == *" for height $A" ]] || die "node$n's evidence-params line does not end 'for height $A': $evl"
done
require_gen 1 "$GEN_7" "$H4"
echo "[ok] the generation-7 edge ran at the end of A-1=$(( A - 1 )) on every live node; evidence params N=$N_EXP blocks, D=1 ns in force for height $A (read from each node's log line, node-local text); ruleset-info generation $GEN_7"
stagef_sentinel TARGET_REACHED

wait_all $(( A + 1 ))
cell_read "edge-A+1" "$A $(( A + 1 ))" $(( A + 1 ))
check_legs post "edge-A+1 (tip $CELL_TIP)"
[ "$(cell_lines leg)" = "$(sed -n 's/^leg|//p' <<< "$CELL_EDGE")" ] \
    || die "edge-A+1: the thirteen leg roots changed between the edge cell and tip $CELL_TIP although no stake, delegation, vote or evidence was applied (the pump moves only utxo_set) — a leg root moved without a source row change"

wait_all $(( A + 2 ))
stagef_spawn_node "$VICTIM" \
    || die "node$VICTIM did not come back after the restart (the [FAIL] line above names the process)"
tip_now 1; VICT_RESTART_TIP="$TIPV"
echo "[ok] node$VICTIM restarted at fleet tip $VICT_RESTART_TIP (pids $STAGEF_NODE_PIDS) — measured outage: its last applied height $VICT_STOP_H, fleet tip at the restart $VICT_RESTART_TIP, $(( VICT_RESTART_TIP - VICT_STOP_H )) block(s) behind"
for lg in "$(stagef_node_dir "$VICTIM")/nodus.log" "$(node_log "$VICTIM")"; do
    if grep -q 'REFUSING START' "$lg"; then tail -20 "$lg" >&2; die "node$VICTIM logged REFUSING START ($lg)"; fi
done
tip_now 1
wait_height_s "$(db_of "$VICTIM")" "$TIPV" 3 && vt="$WH_TIP" \
    || die "node$VICTIM did not catch up (stuck at $WH_TIP)"
echo "[ok] node$VICTIM caught up THROUGH the edge to tip $vt"
ALIVE=()
for n in $(seq 1 "$N"); do ALIVE+=("$n"); done
wait_all "$(( A + 2 ))"
for x in $(( A - 1 )) "$A" $(( A + 1 )); do diff_full_at "$x" "edge-after-restart-at-height-$x"; done
cell_read "post-restart" "$(( A - 1 )) $A $(( A + 1 ))" $(( A + 2 ))
check_legs post "post-restart (tip $CELL_TIP, 7/7)"
[ "$(cell_lines leg)" = "$(sed -n 's/^leg|//p' <<< "$CELL_EDGE")" ] \
    || die "post-restart: the thirteen leg roots read on seven nodes differ from the six-node edge cell's"
for n in $(seq 1 "$N"); do require_gen "$n" "$GEN_7" "$H4"; done
echo "[ok] ruleset-info: generation $GEN_7 on all $N nodes after the restart"
grep -qF "$EVP_LINE" "$(node_log "$VICTIM")" || die "node$VICTIM, restarted across A, logged no evidence-params line for height $A — it did not apply the edge block after its restart"
echo "[ok] 7/7 after the restart across A: the full 64-byte global_root and block_id at A-1, A, A+1; the thirteen leg roots on ALL SEVEN nodes equal the six-node cell's; node$VICTIM applied the edge block after its restart (evidence params line)"

# ── 5. the boundaries above A (the first generation-7 boundaries) ───
tip_now 1
B_LAST=0
if [ "$E" = "$E_SHORT" ] || [ "$TIPV" -ge $(( B1 + 2 * E )) ]; then
    for k in 0 1 2; do
        b=$(( B1 + k * E ))
        pump_to $(( b + 1 ))
        cell_read "boundary-$b" "$(( b - 1 )) $b $(( b + 1 ))" $(( b + 1 ))
        check_legs post "boundary $b (tip $CELL_TIP, 7/7)"
        for x in $(( b - 1 )) "$b" $(( b + 1 )); do diff_full_at "$x" "boundary-$b-at-height-$x"; done
        B_LAST="$b"
    done
    echo "[ok] the first three generation-7 boundaries B1=$B1, B1+E, B1+2E=$B_LAST: the full 64-byte roots at b-1, b, b+1 and the whole snapshot (thirteen legs) identical on 7/7 at each"
else
    echo "[info] E=$E: the chain is at tip $TIPV, below B1 + 2E = $(( B1 + 2 * E )) — the generation-7 boundaries are NOT reached by this run (printed, not asserted)"
fi

# ── 5b. hf10: the double sign (plan T-11) — fault-inject builds only ─
DS_X_LAST=0; DS_X=0; DS_N_EVID=0; H_DS=0; OFFENDER=0
ds_hook_fired() {          # did the offender's log carry the hook's line?
    grep -qF "FAULT INJECT: double-signing prevote at height $H_DS " "$(node_log "$OFFENDER")"
}
ds_snap_has() {            # NODE EPOCH_START -> 1 | 0 | "" (no such snapshot): is the offender's voter id in it
    sqlite3 "$(db_of "$1")" "SELECT instr(snapshot_blob, X'$OFF_VOTER') > 0 FROM validator_set_snapshots WHERE epoch_start = $2;" 2>/dev/null || echo ERR
}
ds_val_status() {          # NODE -> the offender's validators.status
    sqlite3 "$(db_of "$1")" "SELECT status FROM validators WHERE lower(hex(pubkey_hash)) = '$OFF_VID';" 2>/dev/null || echo ERR
}
ds_val_stakes() {          # NODE -> "self_stake|total_delegated" of the offender's validators row
    sqlite3 "$(db_of "$1")" "SELECT self_stake || '|' || total_delegated FROM validators WHERE lower(hex(pubkey_hash)) = '$OFF_VID';" 2>/dev/null || echo ERR
}
ds_coin_sum() {            # NODE CREATED_AT_BLOCK UNLOCK_BLOCK -> sum of utxo_set amounts created at that block with that unlock height
    sqlite3 "$(db_of "$1")" "SELECT COALESCE(SUM(amount), 0) FROM utxo_set WHERE block_height = $2 AND unlock_block = $3;" 2>/dev/null || echo ERR
}
DS_BOND_LOCK_EPOCHS=84     # DNAC_VALIDATOR_UNBOND_EPOCHS, dnac/include/dnac/dnac.h:196
DS_DELEG_LOCK_EPOCHS=12    # DNAC_UNDELEGATE_LOCK_EPOCHS, dnac/include/dnac/dnac.h:218
if [ "$FI_BUILD" = 1 ]; then
    for n in $(seq 2 "$N"); do
        case "$n" in "$VICTIM"|"$STAGEF_PUMP_SUBMIT_NODE"|"$STAGEF_PUMP_FUNDER_NODE") continue ;; esac
        OFFENDER="$n"; break
    done
    [ "$OFFENDER" != 0 ] || die "no node is left to be the offender (not node 1, not the victim, not a pump node)"
    OFF_PK=$(xxd -p "$(node_keys "$OFFENDER")/nodus.pk" | tr -d '\n')
    [ "${#OFF_PK}" = 5184 ] || die "node$OFFENDER's nodus.pk is not 2592 bytes (${#OFF_PK} hex)"
    OFF_VID=$(sqlite3 "$(db_of 1)" "SELECT lower(hex(pubkey_hash)) FROM validators WHERE hex(pubkey) = upper('$OFF_PK');" 2>/dev/null || true)
    [[ "$OFF_VID" =~ ^[0-9a-f]{128}$ ]] || die "node$OFFENDER's identity public key matches no validators row ('$OFF_VID') — the offender is not a validator"
    OFF_VOTER=$(fp_of "$(node_keys "$OFFENDER")"); OFF_VOTER="${OFF_VOTER:0:64}"
    [[ "$OFF_VOTER" =~ ^[0-9a-f]{64}$ ]] || die "node$OFFENDER's voter id is not 64 hex characters ('$OFF_VOTER')"
    [ "$(ds_val_status 1)" = 0 ] || die "the offender's validators row is not ACTIVE (0) before the double sign (status '$(ds_val_status 1)')"
    IFS='|' read -r OFF_SELF_PRE OFF_DELEG_PRE <<< "$(ds_val_stakes 1)"
    [[ "$OFF_SELF_PRE" =~ ^[0-9]+$ ]] && [ "$OFF_SELF_PRE" -gt 0 ] && [[ "$OFF_DELEG_PRE" =~ ^[0-9]+$ ]] || die "the offender's self_stake / total_delegated before the double sign are not readable ('$(ds_val_stakes 1)')"
    DS_LEAD=30             # layout: block distance between the restart decision and H_DS (not a timeout)
    tip_now 1
    H_DS=$(vote_height $(( TIPV + DS_LEAD )))
    echo "[ok] double sign: node$OFFENDER (validator ${OFF_VID:0:16}…) restarts with NODUS_FAULT_DOUBLE_SIGN_HEIGHT=$H_DS (tip $TIPV, A=$A, H_DS % E = $(( H_DS % E )))"
    src=0; stagef_stop_node "$OFFENDER" TERM || src=$?
    [ "$src" = 0 ] || die "stopping node$OFFENDER failed (stagef_stop_node rc=$src)"
    ALIVE=()
    for n in $(seq 1 "$N"); do [ "$n" = "$OFFENDER" ] || ALIVE+=("$n"); done
    NODUS_FAULT_DOUBLE_SIGN_HEIGHT="$H_DS" stagef_spawn_node "$OFFENDER" \
        || die "node$OFFENDER did not come back with the fault environment (the [FAIL] line above names the process)"
    off_pid="${STAGEF_NODE_PIDS%% *}"
    grep -qzxF "NODUS_FAULT_DOUBLE_SIGN_HEIGHT=$H_DS" "/proc/$off_pid/environ" \
        || die "node$OFFENDER's process $off_pid does not carry NODUS_FAULT_DOUBLE_SIGN_HEIGHT=$H_DS in its environment"
    for lg in "$(stagef_node_dir "$OFFENDER")/nodus.log" "$(node_log "$OFFENDER")"; do
        if grep -q 'REFUSING START' "$lg"; then tail -20 "$lg" >&2; die "node$OFFENDER logged REFUSING START ($lg)"; fi
    done
    tip_now 1
    [ "$TIPV" -lt $(( H_DS - 3 )) ] || die "the fleet tip $TIPV is already within 3 of H_DS=$H_DS after the offender's restart — the lead of $DS_LEAD blocks was too short — $MSG_LAYOUT"
    wait_height_s "$(db_of "$OFFENDER")" "$TIPV" 3 \
        || die "node$OFFENDER did not catch up to tip $TIPV after its restart (stuck at $WH_TIP)"
    ALIVE=()
    for n in $(seq 1 "$N"); do ALIVE+=("$n"); done
    echo "[ok] node$OFFENDER restarted (pid $off_pid, fault environment verified) and caught up to tip $TIPV, $(( H_DS - TIPV )) block(s) before H_DS=$H_DS"

    # the evidence must reach a block: a double sign that did not is a FAIL (the false-pass guard)
    ds_budget=$(( H_DS - TIPV + 30 ))
    wait_row_s "$(db_of 1)" "SELECT COUNT(*) FROM v2_evidence_committed;" 3 "$ds_budget" && wrc=0 || wrc=$?
    EVH="$WR_TIP"
    if ds_hook_fired; then hook_state="the hook logged its line at height $H_DS"
    else hook_state="the hook logged NO line at height $H_DS (wrong build, or the offender did not sign a prevote at H_DS)"; fi
    case "$wrc" in
        0) ;;
        1) die "chain STALLED waiting for the double sign's evidence (tip $EVH); $hook_state" ;;
        2) die "the double sign did not reach a block: no v2_evidence_committed row within $ds_budget heights of the wait (tip $EVH, H_DS=$H_DS); $hook_state — the votes were not sent to the peers, or the evidence was not verified, proposed or applied" ;;
        *) die "the evidence wait failed (rc $wrc, tip $EVH); $hook_state" ;;
    esac
    ds_hook_fired || die "evidence is committed but node$OFFENDER's log has no 'FAULT INJECT: double-signing prevote at height $H_DS' line — the evidence did not come from this injection"
    wait_all "$EVH"
    cell_read "ds-evidence" "" "$EVH"
    DS_DONE=1
    DS_N_EVID=$(cell_one 'src|12')
    [ "$DS_N_EVID" -gt 0 ] || die "ds-evidence: v2_evidence_committed holds $DS_N_EVID rows on 7/7 (expected > 0)"
    srows=$(cell_one slashrows)
    [[ "$srows" != *,* ]] && [ "$srows" != "-" ] || die "ds-evidence: v2_slash_record is not exactly one row: '$srows'"
    IFS=: read -r s_vid s_kind s_inf s_evb s_x s_q s_st s_src s_amt <<< "$srows"
    [ "$s_vid" = "$OFF_VID" ] || die "ds-evidence: the slash row names validator ${s_vid:0:16}…, expected the offender ${OFF_VID:0:16}…"
    [ "$s_kind" = 1 ] || die "ds-evidence: the slash row's kind is $s_kind, expected 1 (duplicate vote)"
    [ "$s_inf" = "$H_DS" ] || die "ds-evidence: the slash row's infraction height is $s_inf, expected H_DS=$H_DS"
    [ "$s_q" -gt 0 ] || die "ds-evidence: the slash row's q is $s_q, expected > 0"
    [ "$s_st" = 1 ] && [ "$s_src" = 0 ] && [ "$s_amt" = 0 ] || die "ds-evidence: the slash row is not 'recorded, not cut yet' at tip $CELL_TIP (status $s_st, cut_source $s_src, cut_amount $s_amt) — the cut boundary $s_x was already passed — $MSG_LAYOUT"
    [ "$s_evb" -gt "$H_DS" ] || die "ds-evidence: the carrying block $s_evb is not above the infraction height $H_DS"
    DS_X=$(( (s_evb / E + 1) * E ))
    [ "$s_x" = "$DS_X" ] || die "ds-evidence: the row's cut boundary is $s_x, expected the first boundary above the carrying block $s_evb = $DS_X"
    evc=$(cell_one evc)
    [[ "$evc" =~ ^[0-9a-f]{128}:$H_DS(,[0-9a-f]{128}:$H_DS)*$ ]] || die "ds-evidence: the committed evidence rows are '$evc', expected 128-hex hashes each at height H_DS=$H_DS"
    echo "[ok] double sign committed: $DS_N_EVID evidence row(s) at height $H_DS and ONE v2_slash_record row (kind 1, offender ${OFF_VID:0:16}…, carrying block $s_evb, cut boundary X=$DS_X, q=$s_q, status 1) identical on $N/$N at tip $CELL_TIP"
    check_legs post "ds-evidence (tip $CELL_TIP, 7/7)"
    [ "$(cell_one 'leg|11')" != "$EMPTY_ROOT" ] && [ "$(cell_one 'leg|12')" != "$EMPTY_ROOT" ] \
        || die "ds-evidence: leg 11 or 12 still reads the empty-leg root with a slash row and a committed evidence row"

    tip_now 1
    if [ "$E" = "$E_SHORT" ] || [ "$TIPV" -ge $(( DS_X + 2 * E )) ]; then
        for k in 0 1 2; do
            b=$(( DS_X + k * E ))
            pump_to $(( b + 1 ))
            cell_read "ds-boundary-$b" "$(( b - 1 )) $b $(( b + 1 ))" $(( b + 1 ))
            check_legs post "ds-boundary $b (tip $CELL_TIP, 7/7)"
            for x in $(( b - 1 )) "$b" $(( b + 1 )); do diff_full_at "$x" "ds-boundary-$b-at-height-$x"; done
            srows=$(cell_one slashrows)
            [[ "$srows" != *,* ]] && [ "$srows" != "-" ] || die "ds-boundary $b: v2_slash_record is not exactly one row: '$srows'"
            IFS=: read -r s_vid s_kind s_inf s_evb s_x s_q s_st s_src s_amt <<< "$srows"
            [ "$s_vid" = "$OFF_VID" ] && [ "$s_x" = "$DS_X" ] || die "ds-boundary $b: the slash row changed (validator ${s_vid:0:16}…, cut boundary $s_x)"
            [ "$s_st" = 2 ] || die "ds-boundary $b: the slash row's status is $s_st, expected 2 (cut) once X=$DS_X has passed"
            # The offender was ACTIVE when it double-signed, so the cut is on its self-stake (cut_source 1).
            [ "$s_src" = 1 ] && [ "$s_amt" -gt 0 ] && [ "$s_amt" -le "$OFF_SELF_PRE" ] || die "ds-boundary $b: the cut has source $s_src and amount $s_amt, expected a self-stake cut (source 1) above 0 and at most the self-stake $OFF_SELF_PRE"
            OFF_SELF_LEFT=$(( OFF_SELF_PRE - s_amt ))
            for n in $(seq 1 "$N"); do
                if [ "$b" = "$DS_X" ]; then
                    # At X: step 1d sets the row AUTO_RETIRED; graduation is deferred because the offender
                    # is still an entry of snapshot(X) (frozen at X-E); delegations are not cut.
                    [ "$(ds_val_status "$n")" = 3 ] || die "ds-boundary $b: node$n reads the offender's validators.status '$(ds_val_status "$n")', expected 3 (auto-retired by the cut at X)"
                    [ "$(ds_val_stakes "$n")" = "$OFF_SELF_LEFT|$OFF_DELEG_PRE" ] || die "ds-boundary $b: node$n reads the offender's self_stake|total_delegated '$(ds_val_stakes "$n")', expected '$OFF_SELF_LEFT|$OFF_DELEG_PRE' (self-stake cut by $s_amt, delegations uncut)"
                else
                    # From X+E: the unchanged graduation step releases it — row UNSTAKED (2) with both totals
                    # zeroed, the remaining self-stake as one coin locked to X+E+84E, the delegations uncut
                    # as coins locked to X+E+12E.
                    [ "$(ds_val_status "$n")" = 2 ] || die "ds-boundary $b: node$n reads the offender's validators.status '$(ds_val_status "$n")', expected 2 (graduated at X+E=$(( DS_X + E )))"
                    [ "$(ds_val_stakes "$n")" = "0|0" ] || die "ds-boundary $b: node$n reads the offender's self_stake|total_delegated '$(ds_val_stakes "$n")', expected '0|0' after graduation"
                    g=$(( DS_X + E ))
                    [ "$(ds_coin_sum "$n" "$g" $(( g + DS_BOND_LOCK_EPOCHS * E )))" = "$OFF_SELF_LEFT" ] || die "ds-boundary $b: node$n holds '$(ds_coin_sum "$n" "$g" $(( g + DS_BOND_LOCK_EPOCHS * E )))' in coins created at $g locked to $(( g + DS_BOND_LOCK_EPOCHS * E )), expected the remaining self-stake $OFF_SELF_LEFT"
                    [ "$(ds_coin_sum "$n" "$g" $(( g + DS_DELEG_LOCK_EPOCHS * E )))" = "$OFF_DELEG_PRE" ] || die "ds-boundary $b: node$n holds '$(ds_coin_sum "$n" "$g" $(( g + DS_DELEG_LOCK_EPOCHS * E )))' in coins created at $g locked to $(( g + DS_DELEG_LOCK_EPOCHS * E )), expected the uncut delegations $OFF_DELEG_PRE"
                fi
                [ "$(ds_snap_has "$n" $(( b + E )))" = 0 ] || die "ds-boundary $b: node$n's snapshot of epoch $(( b + E )) is absent or holds the offender's voter id ('$(ds_snap_has "$n" $(( b + E )))') after the cut at X=$DS_X"
                [ "$(ds_snap_has "$n" "$DS_X")" = 1 ] || die "ds-boundary $b: node$n's snapshot of epoch X=$DS_X does not hold the offender's voter id ('$(ds_snap_has "$n" "$DS_X")') — the control of the byte search failed"
            done
            DS_X_LAST="$b"
        done
        echo "[ok] the cut: X=$DS_X, X+E, X+2E=$DS_X_LAST — the full 64-byte roots at b-1, b, b+1 and the snapshot (legs 11 and 12 non-empty) identical on $N/$N; the row is cut (status 2, source 1, amount $s_amt of self-stake $OFF_SELF_PRE); the offender's validators row is status 3 at X and graduated (status 2, totals 0, $OFF_SELF_LEFT locked to $(( DS_X + E + DS_BOND_LOCK_EPOCHS * E )), delegations $OFF_DELEG_PRE uncut locked to $(( DS_X + E + DS_DELEG_LOCK_EPOCHS * E ))) from X+E on 7/7; absent from the snapshot of every epoch b+E (control: present in epoch X's)"
    else
        echo "[info] E=$E: the chain is at tip $TIPV, below X + 2E = $(( DS_X + 2 * E )) — the cut and the boundaries X, X+E, X+2E are NOT reached by this run (printed, not asserted); the evidence and the slash row above ARE"
    fi
fi

# ── 6. a fresh node replaying from genesis ──────────────────────────
vnd=$(stagef_node_dir "$VICTIM")
vlog=$(stagef_node_log "$VICTIM")
src=0; stagef_stop_node "$VICTIM" KILL || src=$?
[ "$src" = 0 ] || die "stopping node$VICTIM for the wipe failed (stagef_stop_node rc=$src)"
ALIVE=()
for n in $(seq 1 "$N"); do [ "$n" = "$VICTIM" ] || ALIVE+=("$n"); done
[ -z "$(stagef_node_pids "$VICTIM")" ] || die "node$VICTIM still has a process after stagef_stop_node returned 0 — the wipe would run under a live process"
rm -f "$vnd/data/"*.db "$vnd/data/"*.db-wal "$vnd/data/"*.db-shm \
      "$vnd/data/.witness_db_seen" "$vnd/data/.bootstrap_in_progress" \
      "$vnd/data/.recovery_in_progress"
rm -rf "$vnd/data/archive" "$vnd/data/segments"
PREWIPE_LOGS="$LOGD/node${VICTIM}_prewipe_nodus.log"
cp "$vnd/nodus.log" "$PREWIPE_LOGS"
if [ "$vlog" != "$vnd/nodus.log" ]; then
    cp "$vlog" "$LOGD/node${VICTIM}_prewipe_witness.log"
    PREWIPE_LOGS="$PREWIPE_LOGS $LOGD/node${VICTIM}_prewipe_witness.log"
fi
: > "$vnd/nodus.log"
[ "$vlog" = "$vnd/nodus.log" ] || : > "$vlog"
ls "$vnd/data/"witness_*.db >/dev/null 2>&1 && die "the wipe did not remove node$VICTIM's chain DB"
echo "[ok] node$VICTIM wiped (identity kept, databases and logs gone)"
fleet_chain=$(basename "$(db_of 1)")
# The adoption bound in fleet BLOCKS, derived from the joiner's own cadence. The joiner asks its one source for ONE
# chunk of the genesis bundle per V2JOIN_REQ_INTERVAL_MS = 4000 ms (nodus/src/witness/nodus_witness_v2_join.c:45),
# NODUS_T3_V2_GBUNDLE_CHUNK_MAX = 49152 bytes per chunk (nodus/src/protocol/nodus_tier3.h:95). The fleet is NOT idle
# after the wipe: an empty block that moves the root makes the next block a proof block, committed after
# timeout_commit (STAGEF_CMT_TIMEOUT_COMMIT_MS) — up to one fleet block per request interval. So the bound is the
# 3 blocks of slack for the p2p connect and the first answer PLUS the blocks the chunk requests span.
# Measured 2026-12-08 (test_cmt_hf10.sh, a7e5d4f82, E15, fault build): bundle 102934 B = 3 chunks; node3 adopted
# 9.6 s after its spawn while the fleet moved 496 -> 499 (497 and 498 were empty blocks that moved the root) —
# a FAIL under the old bound adopt_t0 + 3 (written for "3 idle intervals"), inside this one (adopt_t0 + 6).
gb_len=$(sqlite3 "$(db_of 1)" "SELECT length(bundle) FROM v2_genesis_bundle WHERE id = 1;" 2>/dev/null) || gb_len=""
[[ "$gb_len" =~ ^[1-9][0-9]*$ ]] || die "node1 holds no genesis bundle length ('$gb_len') — the adoption bound needs it"
gb_chunks=$(( (gb_len + 49151) / 49152 ))
adopt_span=$(( 3 + (gb_chunks * 4000 + STAGEF_CMT_TIMEOUT_COMMIT_MS - 1) / STAGEF_CMT_TIMEOUT_COMMIT_MS ))
echo "[info] genesis bundle $gb_len B = $gb_chunks chunk(s): node$VICTIM must adopt before the fleet moves $adopt_span blocks"
stagef_spawn_node "$VICTIM" --v2-genesis-pin "$PIN" \
    || die "node$VICTIM did not come up after the wipe (the [FAIL] line above names the process)"
tip_now 1; adopt_t0="$TIPV"; adopt_last="$adopt_t0"; adopt_since=0; adopt_stall=$(( 3 * STAGEF_CMT_EMPTY_INTERVAL_MS / 1000 ))
while :; do
    adopt_seen=0
    if ls "$vnd/data/"witness_*.db >/dev/null 2>&1 && [ -n "$(db_of "$VICTIM")" ]; then adopt_seen=1; fi
    tip_now 1; adopt_t="$TIPV"
    if [ "$adopt_seen" = 1 ]; then
        [ "$adopt_t" -lt $(( adopt_t0 + adopt_span )) ] || { tail -30 "$vlog" >&2; die "node$VICTIM adopted a chain only at fleet tip $adopt_t, at or past the bound $(( adopt_t0 + adopt_span )) (the fleet was at $adopt_t0 when the wait began)"; }
        break
    fi
    if [ "$adopt_t" -ge $(( adopt_t0 + adopt_span )) ]; then
        tail -30 "$vlog" >&2; die "node$VICTIM never adopted a chain while the fleet moved from $adopt_t0 to $adopt_t"
    fi
    if [ "$adopt_t" -gt "$adopt_last" ]; then adopt_last="$adopt_t"; adopt_since=0; else adopt_since=$(( adopt_since + 1 )); fi
    if [ "$adopt_since" -ge "$adopt_stall" ]; then
        tail -30 "$vlog" >&2; die "node$VICTIM adopted no chain and the fleet's tip made no progress for $adopt_stall s (3 idle intervals) at $adopt_t — a stalled chain"
    fi
    sleep 1
done
[ "$(basename "$(db_of "$VICTIM")")" = "$fleet_chain" ] || die "node$VICTIM adopted a DIFFERENT chain than the fleet's"
tip_now 1; fleet_tip="$TIPV"
wait_height_s "$(db_of "$VICTIM")" "$fleet_tip" 3 && vt="$WH_TIP" \
    || die "node$VICTIM adopted the chain but did not replay to the fleet tip $fleet_tip (stuck at $WH_TIP)"
echo "[ok] node$VICTIM replayed from genesis to tip $vt (fleet tip was $fleet_tip)"
ALIVE=()
for n in $(seq 1 "$N"); do ALIVE+=("$n"); done
for ln in "$HF7_LINE" "$HF9_LINE" "$HF10_LINE" "$EVP_LINE"; do
    grep -qF "$ln" "$vlog" || die "the replaying node$VICTIM logged no '${ln:0:90}…' line — it did not replay that edge"
done
echo "[ok] node$VICTIM's replay logged the generation-5, 6 and 7 edge lines and the evidence-params line for height $A"
wait_all "$vt"
for x in $(( A - 1 )) "$A" $(( A + 1 )) "$vt"; do diff_full_at "$x" "replay-at-height-$x"; done
cell_read "post-replay" "$(( A - 1 )) $A $(( A + 1 ))" "$vt"
check_legs post "post-replay (tip $CELL_TIP, 7/7)"
for n in $(seq 1 "$N"); do require_gen "$n" "$GEN_7" "$H4"; done
echo "[ok] ruleset-info: generation $GEN_7 on all $N nodes after the replay (the replayed node included)"
stagef_sentinel ASSERT_RUN
floor_diff "post-hf10"

# ── 7. no fault line anywhere ───────────────────────────────────────
for lg in $(for n in $(seq 1 "$N"); do node_log "$n"; done) $PREWIPE_LOGS; do
    [ -f "$lg" ] && [ -r "$lg" ] || die "the log $lg cannot be read — the no-fault scan would prove nothing"
    grc=0; grep -q -- 'CMT_FAULT' "$lg" || grc=$?
    case "$grc" in
        0) grep -- 'CMT_FAULT' "$lg" | tail -3 >&2; die "$lg holds a 'CMT_FAULT' line" ;;
        1) ;;
        *) die "grep of 'CMT_FAULT' in $lg failed (rc $grc) — an unreadable log is not a clean log" ;;
    esac
done
echo "[ok] no node log — node $VICTIM's pre-wipe copies included — holds a CMT_FAULT"

[ "$FI_BUILD" = 1 ] && stagef_sentinel PASS
echo ""
echo "[info] HEIGHTS: HF2 $H2 | HF3 $H3 | GEN2 $H4 | EVM $HE | ROLES $H6 | ROOTS $A5 | TRIE $A6 | SLASH (A) $A | B1 $B1 | last boundary read $B_LAST"
RES_TAG="[PASS]"; [ "$FI_BUILD" = 1 ] || RES_TAG="[STEPS PASSED, T-11 INCOMPLETE]"
echo "$RES_TAG HF-10 generation 7 at E=$E, BPY $CONF_BPY, SAFETY grace $GRACE_SAF, ERGONOMIC grace $GRACE_ERG (7/7 at epoch length $E):"
echo "       D7 voted at A=$A, the edge at the end of A-1: the full 64-byte global_root and block_id AT A-1, A, A+1 identical on 7/7;"
echo "       the thirteen leg roots (legs 9-13 new) and the whole snapshot identical on the live nodes at the edge cells and on all seven after the restart;"
echo "       evidence params N=$N_EXP blocks, D=1 ns read from every node's log (node-local text); node $VICTIM (last applied height $VICT_STOP_H,"
echo "       fleet tip $VICT_RESTART_TIP at its restart) restarted across A, then replayed from genesis (the generation-5/6/7 edge lines in its log)."
if [ "$B_LAST" != 0 ]; then
    echo "       Generation-7 boundaries B1=$B1, B1+E, B1+2E=$B_LAST: full roots at b-1, b, b+1 and the snapshot identical on 7/7."
else
    echo "       NOT REACHED in this run: any generation-7 boundary (production-constant run; MEASURED final tip printed above)."
fi
if [ "$FI_BUILD" = 1 ]; then
    echo "       DOUBLE SIGN (fault-inject build): node $OFFENDER double-signed its prevote at H_DS=$H_DS; $DS_N_EVID evidence row(s) committed and ONE slash row"
    echo "       (kind 1, X=$DS_X) identical on 7/7; node $VICTIM replayed the evidence and the slash from genesis and agrees."
    if [ "$DS_X_LAST" != 0 ]; then
        echo "       The cut at X=$DS_X and the boundaries X, X+E, X+2E=$DS_X_LAST: full roots at b-1, b, b+1 and the snapshot identical on 7/7;"
        echo "       the offender auto-retired (status 3) at X, graduated at X+E (status 2, remaining self-stake locked 84 epochs, delegations uncut),"
        echo "       and absent from the snapshots stored at those boundaries."
    else
        echo "       NOT REACHED in this run: the cut boundary X=$DS_X and X+E, X+2E (production-constant run; the evidence and the slash row ARE asserted)."
    fi
else
    echo "       MISSING COVERAGE (plan T-11 clauses NOT run here — this is not a fault-inject build): a validator double signing; evidence committed"
    echo "       (v2_evidence_committed count > 0); a v2_slash_record row; the cut at X = the first boundary above the carrying block and 7/7 roots at"
    echo "       X, X+E, X+2E; the offender absent from the next set. Build with -DQGP_FAULT_INJECT=ON -DCMAKE_BUILD_TYPE=Debug to run them."
fi
echo "       MISSING COVERAGE (plan T-11, every build): the nodus-light attack scenario — NOT ATTEMPTED: it needs a new tool building the conflicting"
echo "       header and commit from the node databases and the harness keys, and would slash at least 3 of 7 validators (header of this file)."
if [ "$FI_BUILD" != 1 ]; then
    echo "[SKIP] plan T-11 not passed: the steps above passed, but the double-sign half needs the fault-inject build (rc 99 = coverage that did not happen)"
    exit 99
fi
