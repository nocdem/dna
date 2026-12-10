#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_cmt_hf11.sh — HF-11 (plan docs/plans/approved/2026-12-09-hf11.md §2.5
# steps 1-11, §2.6 "Harness"): the generation-8 edge on the 7-node harness,
# the on-chain stake-weighted vote (propose -> vote -> tally -> effect), a
# seat that stops voting, a window that crosses epoch boundaries, a mixed
# fleet (one generation-7-only binary) and the lagging-binary stop at A-1 of
# a test id with the restart recovery (standalone — NOT in the sweep)
# ════════════════════════════════════════════════════════════════════
#
# READ THIS FIRST — WHAT RUNS, WHAT IS GATED, WHAT IS NOT MEASURED
#   RUN RECORD (the orchestrator, 2026-12-10, worktree main-hf11-int 5ad60ddae,
#   combined mode; the author only compiled and ran `bash -n`):
#     CYCLE  [PASS] at E = 15 / BPY 20 / grace 15/15 with the window-45 build
#            (D8 0x31586f6ee7a6dd14), 01:49Z-03:31Z (1 h 42 min measured):
#            proposals landed at 455, tally 500, effective 557 / 609; node 7
#            (no id 28) stopped at 607 with UPDATE REQUIRED, the six agreed
#            6/6, node 7 restarted on the id-28 build without a wipe and the
#            full roots at 607-610 were identical on 7/7.
#     MIXED  [PASS] at the same settings, 03:31Z-04:56Z: A7 = 367, the
#            param-27 vote landed at 369 (node 7 frozen there), the six
#            passed A = 407 with full roots at 406-408 identical 6/6.
#     EDGE   production constants (E = 720, BPY 6307200, SAFETY grace 15,
#            ERGONOMIC grace 720, window 17 280, D8 0x1c67d5b82b9debcc),
#            Release build with only -DDNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS=15,
#            04:59Z-11:09Z: rc 99 — the CYCLE clauses are MISSING COVERAGE at
#            E = 720, as designed; the EDGE lines [ok] with full roots at
#            3752-3754 identical on 7/7 (A = 3753); 0 [FAIL].
#   These runs show agreement under the generation-8 rules; the committee's
#   vote stamps were close together, so no block in them had different times
#   under the old and the new median rule (the unit tests cover that case).
#
#   THE VOTING WINDOW. DNAC_GOV_WINDOW_BLOCKS is 17 280 in a production build
#   (dnac/include/dnac/dnac.h; hashed into D8, the generation-8 vote literal)
#   and a production-epoch build (E = 720) cannot carry another value (#error).
#   A short-epoch TEST build may override it: the harness build line is the
#   four short-epoch flags below PLUS -DDNAC_GOV_WINDOW_BLOCKS=45, whose own D8
#   literal (0x31586f6ee7a6dd14) the independent oracle derived. The window is
#   then 45 blocks and crosses three epoch boundaries at E = 15. This script
#   reads the window from the CLI's own usage text and refuses a pairing the
#   header of dnac.h forbids.
#   Run time of CYCLE at window 45, E = 15 — an ESTIMATE from block counts, not
#   measured when written (CYCLE then measured 1 h 42 min, RUN RECORD
#   above): about 450 blocks to reach the generation-8
#   edge (test_cmt_hf10.sh's ~500 for generation 7, plus one vote), then
#   ~50 (proposals + votes landing) + 45 (the window) + ~40 (the effective-
#   height margin) + ~50 (the id-28 stop, restart and catch-up) = ~185 more:
#   about 650 blocks. At 4 s per pumped block (timeout_commit 4 000 ms,
#   stagef_env.sh) that is ~0.7 h; at the ~6.1 s per pumped block the README row
#   of test_cmt_hf10.sh records (3 780 blocks in 6 h 24 min) about 1.1 h. The
#   idle production of an unpumped chain is one block per 60 s
#   (STAGEF_CMT_EMPTY_INTERVAL_MS) — the script pumps.
#   With the production window (17 280) at E = 15 one window alone is at LEAST
#   17 280 x 4 s = 19.2 h (about 29 h at 6.1 s): that run exists only behind
#   STAGEF_HF11_FULL_WINDOW=1.
#   The scenario has three parts:
#     CYCLE  the DEFAULT at E = 15 with the window-45 build: the edge and the
#            whole cycle (steps 0-5 below). Needs the id-28 binary and a
#            bring-up on it (BINARIES).
#     EDGE   at E = 720 (production constants) or STAGEF_HF11_EDGE_ONLY=1: the
#            generation-8 edge only, on the ordinary build.
#     MIXED  STAGEF_HF11_MIXED=1, a SEPARATE bring-up.
#   Without the CYCLE part its clauses are printed as MISSING COVERAGE and the
#   scenario ends rc 99 (SKIP) even when every other step passed: plan section
#   2.6 names them, so without them the plan's harness bullet has not passed.
#   A skip is reported, never a pass.
#
# BINARIES — exactly how the harness gets each
#   NEW  = STAGEF_NODUS_BIN / STAGEF_NODUSCLI_BIN: the HF-11 build (this tree).
#   ID28 = STAGEF_NODUS_BIN_ID28 (CYCLE only): `nodus-server-id28`, built by
#          the same tree:  make nodus-server-id28   (nodus/CMakeLists.txt,
#          the EVM-only block, beside test_gov_vote_id28). It is the ordinary
#          nodus-server with the TEST-ONLY compile flag DNAC_TEST_KNOWS_ID_28
#          on its chain-config object: its parameter-id space ends at 28
#          instead of 27 and NOTHING ELSE differs (no rule, value or case for
#          id 28; D8 and the ruleset hashes are the ordinary build's). The
#          fleet that "knows id 28" is built from it; the ordinary NEW build is
#          the node that lacks it. Never deployed.
#   G7   = STAGEF_NODUS_BIN_G7 (MIXED only): a nodus-server built from the
#          commit the HF-11 work branched from, 3ee8dadff95bd6af8d41fe3aeac6c31c1c461fc8
#          (`git merge-base <hf11 branch> main`; "release(web): 0.1.181", the
#          last generation-7 tree: schema S21, id space ends at 26), with the
#          same short flags as the NEW build (the test_cmt_hf1_gas_upgrade.sh
#          OLD arrangement):
#            SG='-DDNAC_EPOCH_LENGTH=15 -DDNAC_BLOCKS_PER_YEAR=20 -DDNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS=15 -DDNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS=15'
#            git -C /opt/dna worktree add <G7_TREE> 3ee8dadff95bd6af8d41fe3aeac6c31c1c461fc8
#            cmake -S <G7_TREE>/nodus -B <G7_TREE>/nodus/build-sg -DCMAKE_C_FLAGS="$SG"
#            make -C <G7_TREE>/nodus/build-sg -j"$(nproc)" nodus-server
#            export STAGEF_NODUS_BIN_G7=<G7_TREE>/nodus/build-sg/nodus-server
#   CYCLE: bring the cluster up with  STAGEF_NODUS_BIN=$STAGEF_NODUS_BIN_ID28
#          (all seven nodes start as the id-28 build); this script restarts
#          node LAGGER (7) on STAGEF_NODUS_BIN (the ordinary build) before the
#          proposals — an S22 database opens under both.
#   MIXED: bring the cluster up with  STAGEF_NODUS_BIN=$STAGEF_NODUS_BIN_G7
#          (S21 databases, as test_cmt_hf1_gas_upgrade.sh's OLD bring-up);
#          this script upgrades nodes 1-6 to STAGEF_NODUS_BIN (the new build
#          migrates them to S22 on open) and leaves node 7 on G7.
#   The nodus-cli of the NEW tree is used in every part.
#
# FLAGS vs ENVIRONMENT
#   compile flags : CYCLE / EDGE / MIXED, short run: -DDNAC_EPOCH_LENGTH=15
#                   -DDNAC_BLOCKS_PER_YEAR=20 -DDNAC_GOV_WINDOW_BLOCKS=45 (the
#                   TEST window, with its own D8 literal in dnac.h — CYCLE's
#                   default; without it the production window 17 280 applies)
#                   -DDNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS=15
#                   -DDNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS=15 (README
#                   "Quick start"), on nodus-server AND nodus-cli of ONE build.
#                   EDGE production-constant run: no EPOCH / BPY flag, SAFETY
#                   15, ERGONOMIC 720 (as test_cmt_hf10.sh). CYCLE: the short
#                   run only (SKIP at E = 720: its id-28 arithmetic and pump
#                   length are laid out for E = 15). NODUS_EVM_ENABLED (the
#                   generation-8 runtime table and nodus-server-id28 are
#                   EVM-only).
#   environment   : STAGEF_EPOCH_LENGTH STAGEF_BLOCKS_PER_YEAR
#                   STAGEF_CC_GRACE_SAFETY STAGEF_CC_GRACE_ERGONOMIC
#                   STAGEF_NODUS_BIN STAGEF_NODUSCLI_BIN (bring-up and here),
#                   STAGEF_NODUS_BIN_ID28 / STAGEF_NODUS_BIN_G7 (above),
#                   STAGEF_HF11_MIXED (a separate bring-up), STAGEF_HF11_EDGE_ONLY
#                   (the EDGE part alone at E = 15), STAGEF_HF11_FULL_WINDOW
#                   (CYCLE at the production window 17 280, E = 15 only).
#
# WHAT IT PROVES — each item would be false if it failed
#   0. Capability gate (FAIL): one version banner for the server and the CLI;
#      the CLI's chain-config usage names RULESET_GEN_GOV "exactly <D8>" with
#      "vote wait N blocks" equal to STAGEF_CC_GRACE_SAFETY, accepts the name
#      through its table, and the CLI knows `governance propose|vote|status`.
#   1. EDGE: the votes of test_cmt_hf10.sh to generation 7, each row 7/7 and
#      committed below its effective height; param 27 = D8 voted under
#      generation 7 through the committee-approved path (the plan's bootstrap)
#      at A with A-1 and A not epoch boundaries and A % E in [2, E-8]; the
#      edge line "HF-11: rule-set generation 7 -> 8, legs 14-15 built empty
#      and the third dirty capture on at the end of height A-1 (param 27
#      RULESET_GEN_GOV, D8 0x...); height A is judged under generation 8" on
#      EVERY node; ruleset-info generation 8 ("this CLI carries it as compiled
#      generation 8") on 7/7; the full 64-byte global_root and block_id at
#      A-1, A, A+1 identical on 7/7; v2_trie_state_g8.capture 1 and legs 14 /
#      15 with the empty-leg root SHA3-512(0x80) on every node (no proposal
#      exists yet); no proposal row; `governance status` answers on every node
#      with no proposal and one seat line per committee seat, exactly one of
#      them "self".
#   2. MIXED: with node 7 on the generation-7 binary, the param-27 vote lands
#      (row on nodes 1-6); node 7 holds no row and its tip is FROZEN across a
#      window in which the six advance >= 5 blocks (it diverged at the vote's
#      landing block, as recorded for today's path:
#      docs/plans/decisions/2026-09-26-hard-fork-lagging-node.md); the six
#      pass the generation-8 edge, identical full roots at A-1, A, A+1 on 6/6.
#   3. CYCLE (the default at E=15, window 45): after A, node LAGGER restarted on the
#      ordinary build; node 1 proposes param 5 (GAS_PRICE_RAW_PER_UNIT, settings
#      class) and node 2 proposes param 28 (the test id, chain-rule class, the
#      id-agnostic rule: effective not 0 / boundary / boundary + 1) in
#      the SAME window (one open proposal per proposer, so they overlap); the
#      two proposals are 2 rows in v2_gov_proposals, status OPEN, identical on
#      7/7; nodes 1-6 vote yes on both, node 7 NEVER votes (a seat that
#      stops voting: participation 6/7 >= 1/3, 3 yes >= 2 (yes+no) holds) —
#      each vote row identical on 7/7; the window crosses at least one epoch
#      boundary (asserted from the heights, E = 15); at T = P + 17 280 both
#      proposals are PASSED on 7/7 (status 3) and chain_config_history rows
#      (5, eff5) and (28, eff28) with commit_block = T exist and are
#      byte-identical on 7/7 (the ordinary node lacking id 28 judged the
#      tally identically: the id-agnostic rule); v2_gov_* legs equal on 7/7.
#   4. CYCLE, the lagging-binary stop: node LAGGER (ordinary build, does not
#      know id 28) stops with a node fault while applying A28-1 (A28 = eff28)
#      and does NOT commit it: its log has "UPDATE REQUIRED - a committed
#      chain_config row for parameter id 28 (effective <A28>)", its stored tip
#      stays <= A28-2 across >= 5 fleet blocks; the six id-28 nodes pass A28
#      and agree 6/6 (full roots at A28-2 .. A28+1). RECOVERY: node LAGGER is
#      stopped and restarted on the id-28 build, NO WIPE; it catches up through
#      A28 to the fleet tip and the full roots at A28-2 .. A28+1 and its tip
#      are identical 7/7 (CMT_REPLAY_LAST_BLOCK_REAL_APP re-executed A28-1).
#   5. No node log holds CMT_FAULT outside node LAGGER's expected stop.
#
# WHAT IT LEAVES BEHIND: $BASE_DIR/hf11/ (propose / vote / status logs); the
#   cluster stays up for stagef_down.sh. After EDGE: generation 8 in force, no
#   proposal. After CYCLE: param 5 = 7 effective at eff5 (gas price), a
#   param-28 row, generation 8 — not reusable for another scenario; node 7
#   keeps the id-28 binary. After MIXED: node 7 forked (frozen); the cluster is
#   not reusable.
#
# HOW IT CAN LIE (false-pass modes)
#   - The roots and rows are the nodes' OWN stored values compared for
#     equality, not recomputed here (the recomputation is test_gov_vote.c and
#     the independent oracle shared/dnac/tests/hf11_vote_oracle.py).
#   - Log lines (the edge line, UPDATE REQUIRED, the replay) are node-local
#     text, not chain state; the chain facts are asserted from the databases.
#   - "frozen" is a bounded observation: the stored tip of node 7 sampled
#     twice with >= 5 fleet blocks between; a node that merely stalled for
#     another reason would pass it, which is why the log line and the missing
#     row are required as well.
#   - The id-28 build differs from the ordinary build only in CC_PARAM_MAX_ID
#     (nodus_witness_chain_config.c); a defect in a path that id does not touch
#     is invisible to the comparison.
#   - When the CYCLE part did not run (E = 720, STAGEF_HF11_EDGE_ONLY, or the production window without STAGEF_HF11_FULL_WINDOW) its clauses did not run: rc 99.
#   - MIXED waits, before its first vote, until node 1's upgrade gauge shows a
#     connected peer for every other seat (the approvals travel only over those
#     connections). The gauge is node-local display data, used here as a
#     readiness signal only — it proves nothing about the chain.
#   - nodus-cli's pre-checks refuse a doomed proposal before it is sent; this
#     scenario therefore cannot show the chain's OWN verdict on those (the
#     unit tests test_gov_vote.c do).
#   - Gauge: unknown seats are printed, not asserted — a mesh that is not yet
#     complete shows as unknown; the gauge's seat -> peer lookup is driven only
#     here (test_gov_rpc.c uses a fixture lookup).
#   - The EFFECT of the passed param-5 proposal (the gas price in force from
#     eff5) is asserted from its chain_config_history row, never from a
#     priced spend or a fee read.
# ════════════════════════════════════════════════════════════════════
set -euo pipefail
. "$(dirname "$0")/../stagef_env.sh"
stagef_split_skip_if --reason "HF-11 generation-8 scenario not checked through a split core" \
    $(seq 1 "$STAGEF_COMMITTEE_SIZE")

die() { echo "[FAIL] $*" >&2; exit 1; }

S_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SRV="$STAGEF_NODUS_BIN"
CLI="$STAGEF_NODUSCLI_BIN"
SRV_ID28="${STAGEF_NODUS_BIN_ID28:-}"
SRV_G7="${STAGEF_NODUS_BIN_G7:-}"
MIXED="${STAGEF_HF11_MIXED:-0}"
EDGE_ONLY="${STAGEF_HF11_EDGE_ONLY:-0}"
FULL_WINDOW="${STAGEF_HF11_FULL_WINDOW:-0}"
CYCLE=0                    # decided below, once the build's voting window is known
PARAM_HF2=7; PARAM_HF3=8; PARAM_GEN2=9; PARAM_EVM=14; PARAM_HF6=18
PARAM_HF7=22; PARAM_TRIE=24; PARAM_SLASH=26; PARAM_GOV=27
PARAM_GAS=5                # settings class
PARAM_TEST28=28            # the test-only id (chain-rule class by default)
GEN_2=2; GEN_EVM=3; GEN_4=4; GEN_5=5; GEN_6=6; GEN_7=7; GEN_8=8
GRACE_MARGIN=5; WINDOW_MARGIN=5; CC_GUARD_GAP=4; PUMP_STOP_GAP=7
A_MARGIN=20; A_ROOM=8
WINDOW=0                   # DNAC_GOV_WINDOW_BLOCKS of the build: read from the CLI usage below
E_SHORT=15; E_PROD=720; BPY_PROD=6307200
CONF="$BASE_DIR/v2_genesis.conf"
LOGD="$BASE_DIR/hf11"
N="$STAGEF_COMMITTEE_SIZE"
E="$STAGEF_EPOCH_LENGTH"
GRACE_ERG="$STAGEF_CC_GRACE_ERGONOMIC"
GRACE_SAF="$STAGEF_CC_GRACE_SAFETY"
LAGGER=7                   # CYCLE: the ordinary build; MIXED: the G7 build
MSG_LAYOUT="the layout broke (a false RED, never a false PASS)"

# ── SKIP gates (rc 99 — a skip is not a pass) ───────────────────────
for pair in "STAGEF_NODUS_BIN=$SRV" "STAGEF_NODUSCLI_BIN=$CLI"; do
    name="${pair%%=*}"; bin="${pair#*=}"
    if [ -z "$bin" ] || [ ! -x "$bin" ]; then
        echo "[SKIP] $name is unset or not executable ('$bin') — this scenario needs a build of this tree; see the header"
        exit 99
    fi
done
# the build's voting window (DNAC_GOV_WINDOW_BLOCKS, dnac.h), as the CLI's own usage text prints it
WINDOW=$(timeout 60 "$CLI" -s 127.0.0.1 -p 14999 governance propose 2>&1 | sed -n 's/.*The vote lasts \([0-9][0-9]*\) blocks.*/\1/p' | head -1 || true)
[[ "$WINDOW" =~ ^[0-9]+$ ]] || { echo "[SKIP] the CLI's 'governance propose' usage names no voting window — not an HF-11 build (header)"; exit 99; }
if [ "$MIXED" = 1 ] && [ "$FULL_WINDOW" = 1 ]; then
    die "STAGEF_HF11_MIXED and STAGEF_HF11_FULL_WINDOW are two SEPARATE bring-ups — set one"
fi
if [ "$MIXED" = 1 ]; then
    if [ -z "$SRV_G7" ] || [ ! -x "$SRV_G7" ]; then
        echo "[SKIP] STAGEF_NODUS_BIN_G7 is unset or not executable ('$SRV_G7') — the mixed-fleet part needs a generation-7 nodus-server (the parent of the HF-11 package); see the header"
        exit 99
    fi
    if [ "$(readlink -f "$SRV_G7")" = "$(readlink -f "$SRV")" ]; then
        echo "[SKIP] STAGEF_NODUS_BIN_G7 and STAGEF_NODUS_BIN are one binary — a mixed fleet of one binary proves nothing"
        exit 99
    fi
fi
case "$E" in ''|*[!0-9]*) echo "[SKIP] STAGEF_EPOCH_LENGTH='$E' is not an integer"; exit 99 ;; esac
if [ "$E" != "$E_SHORT" ] && [ "$E" != "$E_PROD" ]; then
    echo "[SKIP] STAGEF_EPOCH_LENGTH=$E — laid out for E=$E_SHORT (short run) or E=$E_PROD (production-constant edge run)"
    exit 99
fi
if [ "$E" = "$E_PROD" ] && [ "$MIXED" = 1 ]; then
    echo "[SKIP] E=$E_PROD — the mixed-fleet part needs the short-epoch build (grace 15/15, E=15); a skip is not a pass"
    exit 99
fi
# the window / epoch pairing the build must carry (dnac.h: a production-epoch build cannot carry another window;
# the short-epoch test build carries 45, whose own D8 literal the independent oracle derived)
if [ "$E" = "$E_PROD" ] && [ "$WINDOW" != 17280 ]; then
    die "the CLI reports voting window $WINDOW at E=$E — a production-epoch build must carry 17280"
fi
if [ "$E" = "$E_SHORT" ] && [ "$WINDOW" != 45 ] && [ "$WINDOW" != 17280 ]; then
    die "the CLI reports voting window $WINDOW — the short-epoch build carries 45 (-DDNAC_GOV_WINDOW_BLOCKS=45) or the production 17280"
fi
# WHICH PART RUNS. CYCLE (the whole proposal -> tally -> effect cycle, the silent seat, the epoch-crossing window, the
# lagging-binary stop) is the DEFAULT at E=15 with the window-45 build: its length is bounded (header estimate). With the
# production window at E=15 it runs only on STAGEF_HF11_FULL_WINDOW=1 (>= 19.2 h). At E=720 and with
# STAGEF_HF11_EDGE_ONLY=1 or STAGEF_HF11_MIXED=1 only the EDGE / MIXED part runs.
if [ "$MIXED" = 0 ] && [ "$EDGE_ONLY" = 0 ] && [ "$E" = "$E_SHORT" ]; then
    if [ "$WINDOW" -le 100 ] || [ "$FULL_WINDOW" = 1 ]; then CYCLE=1; fi
fi
if [ "$CYCLE" = 1 ]; then
    if [ -z "$SRV_ID28" ] || [ ! -x "$SRV_ID28" ]; then
        echo "[SKIP] STAGEF_NODUS_BIN_ID28 is unset or not executable ('$SRV_ID28') — the cycle part (the default at E=15, window $WINDOW) needs nodus-server-id28:"
        echo "       make -C <tree>/nodus/build nodus-server-id28   (built in the EVM-only block of nodus/CMakeLists.txt);"
        echo "       or run the EDGE part alone with STAGEF_HF11_EDGE_ONLY=1 on an ordinary bring-up"
        exit 99
    fi
    if [ "$(readlink -f "$SRV_ID28")" = "$(readlink -f "$SRV")" ]; then
        echo "[SKIP] STAGEF_NODUS_BIN_ID28 and STAGEF_NODUS_BIN are one binary — the lagging-binary stop needs two"
        exit 99
    fi
fi
if [ "$E" = "$E_SHORT" ]; then WANT_ERG=15; WANT_BPY=20; else WANT_ERG=720; WANT_BPY="$BPY_PROD"; fi
if [ "$GRACE_ERG" != "$WANT_ERG" ] || [ "$GRACE_SAF" != 15 ]; then
    echo "[SKIP] STAGEF_CC_GRACE_ERGONOMIC=$GRACE_ERG STAGEF_CC_GRACE_SAFETY=$GRACE_SAF — the E=$E run needs SAFETY 15 and ERGONOMIC $WANT_ERG"
    exit 99
fi
if [ "${STAGEF_BLOCKS_PER_YEAR:-$BPY_PROD}" != "$WANT_BPY" ]; then
    echo "[SKIP] STAGEF_BLOCKS_PER_YEAR=${STAGEF_BLOCKS_PER_YEAR:-unset} — the E=$E run uses BPY $WANT_BPY"
    exit 99
fi
for t in sqlite3 xxd ss openssl; do
    command -v "$t" >/dev/null 2>&1 || { echo "[SKIP] '$t' is not installed — the HF-11 checks need it"; exit 99; }
done
[ -n "${BASE_DIR:-}" ] && [ -d "$BASE_DIR" ] || die "no active Stage F run (bring one up with stagef_up_v2.sh)"
ref_db0=$(stagef_node_chain_db 1)
[ -n "$ref_db0" ] && [ -s "$ref_db0" ] || die "no chain DB for node1"
if ! has_v2=$(sqlite3 "$ref_db0" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='v2_blocks';" 2>&1); then
    die "node1's database $ref_db0 could not be read: $has_v2"
fi
[[ "$has_v2" =~ ^[0-9]+$ ]] || die "node1's database $ref_db0: unexpected answer '$has_v2'"
if [ "$has_v2" = "0" ]; then echo "[SKIP] not a Comet cluster — bring it up with stagef_up_v2.sh"; exit 99; fi
[ -f "$CONF" ] || { echo "[SKIP] no $CONF — this scenario needs a stagef_up_v2.sh bring-up"; exit 99; }
CONF_E=$(sed -n 's/^epoch_length *= *\([0-9][0-9]*\) *$/\1/p' "$CONF")
[ "$CONF_E" = "$E" ] || { echo "[SKIP] the genesis document says epoch_length=${CONF_E:-?}, STAGEF_EPOCH_LENGTH is $E"; exit 99; }
CONF_BPY=$(sed -n 's/^blocks_per_year *= *\([0-9][0-9]*\) *$/\1/p' "$CONF")
[ "$CONF_BPY" = "$WANT_BPY" ] || { echo "[SKIP] the genesis document says blocks_per_year=${CONF_BPY:-?}, the E=$E run needs $WANT_BPY"; exit 99; }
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
listening() { local out; out=$(ss -ltnH "sport = :$1" 2>/dev/null || true); [ -n "$out" ]; }
PROBE_PORT=""
for p in 14991 14992 14993 14994 14995 14996 14997 14998 14999; do
    if ! listening "$p"; then PROBE_PORT="$p"; break; fi
done
[ -n "$PROBE_PORT" ] || die "no free port in 14991..14999 for the usage probe"
usage_out=$(timeout 60 "$CLI" -s 127.0.0.1 -p "$PROBE_PORT" chain-config propose 2>&1 || true)
usage_dec() { local v; v=$(sed -n "s/^  $1  *exactly \\([0-9][0-9]*\\) .*/\\1/p" <<< "$usage_out"); printf '%s' "${v%%$'\n'*}"; }
D_DEC=$(usage_dec EVM_ACTIVE); D4_DEC=$(usage_dec RULESET_GEN_ROLES); D5_DEC=$(usage_dec RULESET_GEN_ROOTS)
D6_DEC=$(usage_dec RULESET_GEN_TRIE); D7_DEC=$(usage_dec RULESET_GEN_SLASH); D8_DEC=$(usage_dec RULESET_GEN_GOV)
for v in "$D_DEC" "$D4_DEC" "$D5_DEC" "$D6_DEC" "$D7_DEC" "$D8_DEC"; do
    [ -n "$v" ] && [ "$v" -gt 0 ] 2>/dev/null || {
        printf '%s\n' "$usage_out" >&2
        die "the CLI's chain-config usage does not name every vote literal with 'exactly <D>' (D '$D_DEC', D4 '$D4_DEC', D5 '$D5_DEC', D6 '$D6_DEC', D7 '$D7_DEC', D8 '$D8_DEC') — not an HF-11 build"; }
done
D8_HEX=$(printf '%016x' "$D8_DEC")
gov_line=$(grep '^  RULESET_GEN_GOV ' <<< "$usage_out" || true)
BIN_SAF=$(sed -n 's/.*vote wait \([0-9][0-9]*\) blocks.*/\1/p' <<< "$gov_line")
[ -n "$BIN_SAF" ] || die "the CLI's usage names no 'vote wait N blocks' for RULESET_GEN_GOV — not an HF-11 build"
[ "$BIN_SAF" = "$GRACE_SAF" ] || die "the CLI's RULESET_GEN_GOV vote wait is $BIN_SAF blocks, STAGEF_CC_GRACE_SAFETY is $GRACE_SAF — the build and the environment disagree"
for nmv in "RULESET_GEN_SLASH:$D7_DEC" "RULESET_GEN_GOV:$D8_DEC"; do
    nm="${nmv%%:*}"
    probe=$(timeout 60 "$CLI" -s 127.0.0.1 -p "$PROBE_PORT" chain-config propose --param "$nm" --value "${nmv##*:}" \
                --effective 1 --config "$BASE_DIR/no-such-node-config.json" 2>&1 || true)
    [[ "$probe" != *"Unknown param name"* && \
       ( "$probe" == *"cannot find this node's witness socket"* || "$probe" == *"client_connect failed"* ) ]] || {
        printf '%s\n' "$probe" >&2
        die "the CLI did not pass $nm through its name table (expected the witness-socket lookup or the connect step after it) — not an HF-11 build"; }
done
gusage=$(timeout 60 "$CLI" -s 127.0.0.1 -p "$PROBE_PORT" governance 2>&1 || true)
[[ "$gusage" == *"governance propose|vote|status"* ]] || { printf '%s\n' "$gusage" >&2; die "the CLI has no 'governance propose|vote|status' command — not an HF-11 build"; }
echo "[ok] capability gate: one build v$SRV_VER; D8 = 0x$D8_HEX (decimal $D8_DEC), SAFETY wait $BIN_SAF; governance command present"

# ── script-local helpers (test_cmt_hf10.sh's copies, unless "hf11:") ──
db_of()  { stagef_node_chain_db "$1"; }
tip_of() { stagef_cmt_tip "$(db_of "$1")"; }
TIPV=-1
tip_now() {
    TIPV=$(tip_of "${1:-1}") || true
    [[ "$TIPV" =~ ^[0-9]+$ ]] || die "node${1:-1}'s tip is unreadable ('$TIPV') — an unreadable height establishes no observation window, guard or deadline"
}
node_keys() { echo "$(stagef_node_dir "$1")/identity"; }
node_log()  { stagef_node_log "$1"; }
declare -A BIN_OF
ALIVE=(); for n in $(seq 1 "$N"); do ALIVE+=("$n"); done
SERVING=0; SERVE_LIMIT=0
serve_queues() { :; }
WH_TIP=-1; WR_TIP=-1
wait_height_s() {          # DB TARGET [STALL_INTERVALS] — rc 0 reached, 1 stalled
    local db="$1" target="$2" stall_intervals="${3:-3}" poll_s=5 stall_polls last=-1 since=0 h
    [[ "$target" =~ ^[0-9]+$ ]] || die "wait_height_s: the target height is invalid ('$target') for $db"
    stall_polls=$(( (stall_intervals * (STAGEF_CMT_EMPTY_INTERVAL_MS / 1000) + poll_s - 1) / poll_s ))
    while :; do
        h=$(stagef_cmt_tip "$db"); [ -n "$h" ] || h=-1
        WH_TIP="$h"
        if [ "$h" -ge "$target" ]; then return 0; fi
        if [ "$h" -gt "$last" ]; then last="$h"; since=0; else since=$(( since + 1 )); fi
        if [ "$since" -ge "$stall_polls" ]; then return 1; fi
        sleep "$poll_s"
    done
}
wait_row_s() {             # DB SQL [STALL_INTERVALS] [MAX_HEIGHTS] — rc 0 row seen, 1 stalled, 2 budget, 3 tip unreadable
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
        if [ "$h" -gt "$last" ]; then last="$h"; since=0; else since=$(( since + 1 )); fi
        if [ "$since" -ge "$stall_polls" ]; then return 1; fi
        if [ "$(( h - start_h ))" -gt "$max_heights" ]; then return 2; fi
        sleep "$poll_s"
    done
}
PUMP_TIP=-1
pump_s() {                 # DB TARGET — rc 0 reached, 1 stall, 2 spend dropped, 3 pump fault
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
        if ! out=$("$STAGEF_NODUSCLI_BIN" -s 127.0.0.1 -p "$port" v2-envelope spend --keys "$keys" --to "$fp" \
                   --amount "$(( amt - STAGEF_PUMP_FEE_RAW ))" --fee "$STAGEF_PUMP_FEE_RAW" --no-consolidation \
                   --submit "127.0.0.1:$port" 2>&1); then
            echo "[pump] v2-envelope spend failed at tip $h:" >&2; printf '%s\n' "$out" >&2; return 3
        fi
        intent=$(printf '%s\n' "$out" | awk -F= '/^  intent_id=/{print $2; exit}')
        if [ "${#intent}" != 128 ]; then echo "[pump] the spend's output carried no intent_id:" >&2; printf '%s\n' "$out" >&2; return 3; fi
        wait_row_s "$db" "SELECT COUNT(*) FROM utxo_set WHERE lower(hex(tx_hash)) = '$intent';" 3 && wrc=0 || wrc=$?
        PUMP_TIP="$WR_TIP"
        if [ "$wrc" != 0 ]; then echo "[pump] spend ${intent:0:16}... not applied (wait rc=$wrc, tip $WR_TIP)" >&2; return "$wrc"; fi
        steps=$(( steps + 1 ))
    done
}
pump_to() {                # TARGET — on node 1's database; a dead node 1 never happens in this scenario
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
    for n in "${ALIVE[@]}"; do wait_height_s "$(db_of "$n")" "$1" 3 || die "node$n never reached height $1"; done
}
# the full 64-byte global_root + block_id at height $1 on every ALIVE node, compared for equality
same_at() {                # HEIGHT LABEL
    local x="$1" label="$2" n first="" v vals=""
    for n in "${ALIVE[@]}"; do
        v=$(sqlite3 "$(db_of "$n")" "SELECT hex(global_root) || '/' || hex(block_id) FROM v2_blocks WHERE global_height = $x;" 2>/dev/null || echo ERR)
        [[ "$v" =~ ^[0-9A-F]{128}/[0-9A-F]{128}$ ]] || die "$label: node$n has no full 64-byte root and block id at height $x ('${v:0:60}')"
        vals="$vals node$n=${v:0:16}"
        if [ -z "$first" ]; then first="$v"; elif [ "$v" != "$first" ]; then die "$label: node$n DIFFERS at height $x (consensus state diverged):$vals"; fi
    done
    echo "[ok] $label: the full 64-byte global_root and block_id at height $x identical on ${#ALIVE[@]} node(s)"
}
cc_row() { sqlite3 "$(db_of "$1")" "SELECT new_value || '|' || commit_block || '|' || hex(tx_hash) FROM chain_config_history WHERE param_id = $2 AND effective_block = $3;" 2>/dev/null || echo ERR; }
wait_cc_row() {            # PARAM EFF VALUE MAXH — the row on every ALIVE node, identical; sets CC_CB
    local param="$1" eff="$2" val="$3" maxh="$4" h wrc first="" r n rows=""
    wait_row_s "$(db_of "${ALIVE[0]}")" "SELECT COUNT(*) FROM chain_config_history WHERE param_id = $param AND effective_block = $eff AND new_value = $val;" 3 "$maxh" && wrc=0 || wrc=$?
    h="$WR_TIP"
    case "$wrc" in 0) ;; 1) die "chain STALLED waiting for the param-$param row (effective $eff) (tip $h)" ;;
                   *) die "the param-$param row (effective $eff) did not land within $maxh heights (tip $h)" ;; esac
    for n in "${ALIVE[@]}"; do
        wait_height_s "$(db_of "$n")" "$h" 3 || die "node$n never reached height $h (the param-$param row's detection height)"
        r=$(cc_row "$n" "$param" "$eff"); rows="$rows node$n=$r"
        if [ -z "$first" ]; then first="$r"; elif [ "$r" != "$first" ]; then die "the param-$param row (effective $eff) DIFFERS across nodes:$rows"; fi
    done
    case "$first" in ""|ERR) die "no param-$param row (effective $eff) readable";; esac
    [ "${first%%|*}" = "$val" ] || die "the param-$param row carries value ${first%%|*}, expected $val"
    CC_CB="${first#*|}"; CC_CB="${CC_CB%%|*}"
    echo "[ok] param-$param row (value $val, effective $eff, commit_block $CC_CB) identical on ${#ALIVE[@]}/${#ALIVE[@]}"
}
cc_guard() {
    local n="$1" t nb try
    for try in 1 2; do
        tip_now "$n"; t="$TIPV"; nb=$(( (t / E + 1) * E ))
        if [ $(( t % E )) != 0 ] && [ $(( nb - t )) -ge "$CC_GUARD_GAP" ]; then CCG_TIP="$t"; CCG_NB="$nb"; return 0; fi
        echo "[info] node$n's tip $t is on or within $CC_GUARD_GAP heights of the epoch boundary $nb — pumping to $(( nb + 1 )) (attempt $try)"
        pump_to $(( nb + 1 )); wait_all $(( nb + 1 ))
    done
    die "node$n's tip $(tip_of "$n") is still next to an epoch boundary after two guard pumps"
}
cc_guard_after() {
    local t; tip_now "$1"; t="$TIPV"
    [ $(( t + 1 )) -lt "$CCG_NB" ] || die "the proposal from node$1 crossed into the epoch boundary $CCG_NB (tip $CCG_TIP -> $t): its approvals may straddle two epochs — $MSG_LAYOUT"
}
propose() {                # NAME VALUE EFF LOG — chain-config propose (the committee-approved path) from node 1
    local name="$1" val="$2" eff="$3" log="$4" prc=0
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 1)" -i "$(node_keys 1)" chain-config propose --param "$name" --value "$val" --effective "$eff" > "$log" 2>&1 || prc=$?
    cat "$log"
    cc_guard_after 1
    [ "$prc" = 0 ] || die "chain-config propose $name exited $prc (see $log)"
    grep -q "proposal accepted" "$log" || die "propose $name did not report acceptance (see $log)"
}
ruleset_info() {
    local n="$1" log rrc=0
    log="$LOGD/ruleset_info_node${n}_$(tip_of "$n").log"
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$n")" ruleset-info > "$log" 2>&1 || rrc=$?
    RI_RC="$rrc"; RI_OUT=$(cat "$log")
    RI_TIP=$(sed -n 's/^tip=\([0-9]*\) generation=.*/\1/p' "$log")
    RI_GEN=$(sed -n 's/^tip=[0-9]* generation=\([0-9]*\) .*/\1/p' "$log")
    RI_H=$(sed -n 's/^  RULESET_GEN2 height H=\([0-9]*\).*/\1/p' "$log")
    RI_D2=$(sed -n 's/^  node D2=0x\([0-9a-f]*\) .*/\1/p' "$log")
    RI_CLI_D2=$(sed -n 's/^  node D2=0x[0-9a-f]*  this CLI D2=0x\([0-9a-f]*\).*/\1/p' "$log")
}
require_gen() {            # NODE GEN H4
    local n="$1" g="$2" hh="$3"
    ruleset_info "$n"
    [ "$RI_RC" = 0 ] || { printf '%s\n' "$RI_OUT" >&2; die "ruleset-info on node$n exited $RI_RC"; }
    [ "$RI_GEN" = "$g" ] || { printf '%s\n' "$RI_OUT" >&2; die "node$n reports generation '$RI_GEN' at tip $RI_TIP, expected $g"; }
    [ "$RI_H" = "$hh" ] || { printf '%s\n' "$RI_OUT" >&2; die "node$n reports RULESET_GEN2 H=$RI_H, expected $hh"; }
    [[ "$RI_OUT" != *MISMATCH* ]] || { printf '%s\n' "$RI_OUT" >&2; die "node$n's D2 differs from the CLI's"; }
    [[ "$RI_OUT" == *"this CLI carries it as compiled generation $g"* ]] || { printf '%s\n' "$RI_OUT" >&2; die "the CLI does not carry node$n's tuple as compiled generation $g"; }
}
cross_edge() {             # LABEL H — an edge crossed on IDLE production, the full roots AT H-1 / H / H+1
    local label="$1" hh="$2" x
    pump_to $(( hh - PUMP_STOP_GAP )); wait_all $(( hh + 1 ))
    for x in $(( hh - 1 )) "$hh" $(( hh + 1 )); do same_at "$x" "$label-at-height-$x"; done
}
clear_of_boundary() { local x="$1"; while [ $(( x % E )) = 0 ] || [ $(( (x - 1) % E )) = 0 ]; do x=$(( x + 1 )); done; echo "$x"; }
vote_height() {            # FLOOR -> the A with A % E in [2, E - A_ROOM]
    local a; a=$(clear_of_boundary "$1")
    if [ $(( a - a / E * E )) -gt $(( E - A_ROOM )) ]; then a=$(( a / E * E + E + 2 )); fi
    echo "$a"
}
vote_step() {              # NAME PARAM VALUE GRACE [FLOOR] — one committee-approved vote, its edge crossed idle; sets VS_EFF
    local name="$1" param="$2" val="$3" grace="$4" floor="${5:-0}" eff
    cc_guard 1
    eff=$(clear_of_boundary $(( CCG_TIP + 1 + grace + GRACE_MARGIN )))
    [ "$eff" -ge "$floor" ] || eff=$(clear_of_boundary "$floor")
    echo "[ok] tip $CCG_TIP — node1 proposes $name=$val effective $eff"
    propose "$name" "$val" "$eff" "$LOGD/propose_${name}.log"
    wait_cc_row "$param" "$eff" "$val" 20
    [ "$CC_CB" -lt "$eff" ] || die "the $name row committed at $CC_CB, not before its effective height $eff"
    cross_edge "$name" "$eff"
    VS_EFF="$eff"
}
node_runs_srv() {          # NODE BIN
    local pat pid
    pat="-d $(stagef_node_dir "$1")/data"
    for pid in $(pgrep -f -- "$pat" || true); do
        [ "$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)" = "$(readlink -f "$2")" ] && return 0
    done
    return 1
}
restart_on() {             # NODE NEWBIN OLDBIN [ALLOW_DEAD] — stop (TERM) the node running OLDBIN, start it on NEWBIN, no wipe
    # stagef_stop_node finds the node's process by the executable STAGEF_NODUS_BIN names, so the
    # variable names the binary the node is running now for the stop and the new one for the start.
    # ALLOW_DEAD=1: the process may already have exited (a node that stopped itself with a node fault,
    # as test_cmt_hf1_gas_upgrade.sh's stop_node accepts for its frozen node) — rc 1 "no process" is
    # then not a failure; any other rc still is.
    local n="$1" bin="$2" old="$3" dead_ok="${4:-0}" src=0 save="$STAGEF_NODUS_BIN"
    STAGEF_NODUS_BIN="$old"
    stagef_stop_node "$n" TERM || src=$?
    STAGEF_NODUS_BIN="$save"
    if [ "$src" = 1 ] && [ "$dead_ok" = 1 ]; then
        echo "[info] node$n had no running process (it stopped itself) — starting it on $(readlink -f "$bin")"
        src=0
    fi
    [ "$src" = 0 ] || die "stopping node$n failed (stagef_stop_node rc=$src)"
    STAGEF_NODUS_BIN="$bin"
    stagef_spawn_node "$n" || { STAGEF_NODUS_BIN="$save"; die "node$n did not come back on $bin"; }
    STAGEF_NODUS_BIN="$save"
    echo "[ok] node$n restarted on $(readlink -f "$bin") (pids $STAGEF_NODE_PIDS)"
}
# hf11: governance rows, one read per node
gov_dump() {               # NODE -> proposals (key:status:ph:proposer) and votes (key:voter:opt), ascending
    sqlite3 "$(db_of "$1")" "SELECT 'p|' || hex(pkey) || ':' || status || ':' || proposal_height || ':' || new_value FROM v2_gov_proposals ORDER BY pkey; SELECT 'v|' || hex(pkey) || ':' || opt || ':' || vote_height FROM v2_gov_votes ORDER BY pkey;" 2>/dev/null || echo ERR
}
same_gov() {               # LABEL — the governance rows identical on every ALIVE node
    local label="$1" n first="" d
    for n in "${ALIVE[@]}"; do
        d=$(gov_dump "$n"); [ "$d" != ERR ] || die "$label: node$n's governance tables are unreadable"
        if [ -z "$first" ]; then first="$d"; GOV_REF="$d"; elif [ "$d" != "$first" ]; then
            diff <(printf '%s\n' "$first") <(printf '%s\n' "$d") >&2 || true
            die "$label: node$n's governance rows DIFFER"
        fi
    done
    echo "[ok] $label: v2_gov_proposals / v2_gov_votes identical on ${#ALIVE[@]} node(s)"
}
tool_cfg() {               # NODE -> the tool config naming that node's identity and data dir
    # `governance propose|vote` are own-node tools like `chain-config propose`: they reach the node through
    # <data>/witness.sock, found from a node config (default /etc/nodus.conf, absent here). The harness CLI
    # wrapper (tools/stagef_nodus_cli.sh tool_config_of) appends --config for `chain-config propose` ONLY, so
    # this scenario writes the same two-key file per node (identity_path, data_path) and passes it itself.
    local nd f; nd="$(stagef_node_dir "$1")"; f="$nd/cli-tool-hf11.json"
    printf '{"identity_path": "%s", "data_path": "%s"}\n' "$nd/identity" "$nd/data" > "$f"
    echo "$f"
}
gov_cli() {                # NODE LOG ARGS... — nodus-cli governance ..., own node, own key
    local n="$1" log="$2" grc=0; shift 2
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$n")" -i "$(node_keys "$n")" governance "$@" \
        --config "$(tool_cfg "$n")" > "$log" 2>&1 || grc=$?
    cat "$log"
    [ "$grc" = 0 ] || die "nodus-cli governance $1 on node$n exited $grc (see $log)"
}
EMPTY_ROOT=$(printf '\x80' | openssl dgst -sha3-512 -binary | xxd -p -c 256 | tr 'a-f' 'A-F' | tr -d '\n')
[[ "$EMPTY_ROOT" =~ ^[0-9A-F]{128}$ ]] || die "could not compute SHA3-512(0x80) with openssl ('$EMPTY_ROOT')"

# ── 0/1. preconditions: a fresh cluster on the right binaries ───────
INIT_H=$(sed -n 's/^initial_height *= *\([0-9][0-9]*\) *$/\1/p' "$CONF")
[ -n "$INIT_H" ] || die "no initial_height in $CONF"
[ "$INIT_H" = 0 ] && INIT_H=1
stagef_cmt_pump_ready "$(db_of 1)" || die "the CLI-SPEND pump is not usable on this bring-up (reason above)"
[ "$LAGGER" != "$STAGEF_PUMP_SUBMIT_NODE" ] || die "node $LAGGER is the pump's submit node — change STAGEF_PUMP_SUBMIT_NODE"
# A fresh bring-up already holds the genesis document's height-0 rows (W-C: params 5 and 6 at
# effective 0, commit 0 — README "Final pre-testnet wipe W-C"); "fresh" means no row COMMITTED on
# this chain (commit_block > 0) for a parameter this scenario votes or proposes.
for p in "$PARAM_HF2" "$PARAM_HF3" "$PARAM_GEN2" "$PARAM_EVM" "$PARAM_HF6" "$PARAM_HF7" "$PARAM_TRIE" "$PARAM_SLASH" "$PARAM_GOV" "$PARAM_GAS" "$PARAM_TEST28"; do
    [ "$(sqlite3 "$ref_db0" "SELECT COUNT(*) FROM chain_config_history WHERE param_id = $p AND commit_block > 0;" 2>/dev/null || echo ERR)" = 0 ] \
        || die "node1 already holds a committed param-$p row — this scenario needs a fresh bring-up"
done
if [ "$MIXED" = 1 ]; then
    for n in $(seq 1 "$N"); do node_runs_srv "$n" "$SRV_G7" || die "node$n is not running STAGEF_NODUS_BIN_G7 ($(readlink -f "$SRV_G7")) — bring the cluster up with it (header)"; done
elif [ "$CYCLE" = 1 ]; then
    for n in $(seq 1 "$N"); do node_runs_srv "$n" "$SRV_ID28" || die "node$n is not running STAGEF_NODUS_BIN_ID28 ($(readlink -f "$SRV_ID28")) — bring the cluster up with it (header)"; done
else
    for n in $(seq 1 "$N"); do node_runs_srv "$n" "$SRV" || die "node$n is not running STAGEF_NODUS_BIN ($(readlink -f "$SRV")) — bring the cluster up with it"; done
fi
stagef_sentinel SETUP_OK
echo "[info] mode: $([ "$MIXED" = 1 ] && echo MIXED || { [ "$CYCLE" = 1 ] && echo "CYCLE (voting window $WINDOW blocks; run-time estimate in the header — computed, not measured)" || echo EDGE; }); E=$E"

if [ "$MIXED" = 1 ]; then
    # nodes 1-6 move to the HF-11 binary (their S21 databases migrate to S22 on open); node 7 stays on G7
    for n in $(seq 1 $(( N - 1 ))); do
        restart_on "$n" "$SRV" "$SRV_G7"
        tip_now 1; wait_height_s "$(db_of "$n")" "$TIPV" 3 || die "node$n did not catch up after the upgrade (stuck at $WH_TIP)"
    done
    # Every vote below is collected by node 1 over its EXISTING witness-port (4004) connections only
    # (nodus_witness_chain_config.c: a seat without one is "not connected", no dial). Catching up
    # needs only 5 of 7 seats, so after six back-to-back restarts node 1 can be caught up while
    # still redialling the last ones (cmt_p2p_switch.c reconnect: 5 s + up to 3 s per attempt,
    # CMT_P2P_RECONNECT_INTERVAL_NS / CMT_P2P_DIAL_RANDOMIZER_INTERVAL_MS) — observed 2026-12-09:
    # "Round 1: 4/7 approved", seats of nodes 4-6 "SKIP (this node has no connection to the seat)".
    # Wait until node 1's upgrade gauge (the same peer set, nodus_witness_p2p_build_by_pk) counts
    # no seat as "unknown (no connected peer)": bounded by 40 one-second reads (five reconnect
    # intervals); a mesh that never forms FAILs. The gauge answers NOT_FOUND while the tip is in
    # epoch 0 (no snapshot; nodus_witness_handlers.c dnac_upgrade_gauge), so the chain is first
    # pumped into epoch 1 (the votes below place their heights from the tip they read).
    pump_to $(( E + 1 )); wait_all $(( E + 1 ))
    mesh_ok=0
    for _ in $(seq 1 40); do
        "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 1)" governance status > "$LOGD/status_node1_mesh.log" 2>&1 || true
        if grep -Eq '^  unknown \(no connected peer\) +power [0-9]+ +seats 0$' "$LOGD/status_node1_mesh.log" &&
           [ "$(grep -c '^  seat [0-9].* peer ' "$LOGD/status_node1_mesh.log")" = $(( N - 1 )) ]; then
            mesh_ok=1; break
        fi
        sleep 1
    done
    [ "$mesh_ok" = 1 ] || { cat "$LOGD/status_node1_mesh.log" >&2; die "node1 is not connected to every other seat 40 s after the rolling upgrade (see $LOGD/status_node1_mesh.log)"; }
    echo "[ok] MIXED: node1 holds a witness-port connection to all $(( N - 1 )) other seats (upgrade gauge: no unknown seat)"
fi

# ── 2. the votes to generation 7 (test_cmt_hf10.sh's, compacted) ────
vote_step HF2_ACTIVE "$PARAM_HF2" 1 "$GRACE_ERG"
vote_step HF3_ACTIVE "$PARAM_HF3" 1 "$GRACE_ERG"
pump_to $(( VS_EFF + 1 )); wait_all $(( VS_EFF + 1 ))
require_gen 1 1 0
D2_HEX="$RI_D2"
[ "${#D2_HEX}" = 16 ] && [ "$D2_HEX" = "$RI_CLI_D2" ] || die "the node's D2 '$D2_HEX' and the CLI's '$RI_CLI_D2' are not one 16-hex literal"
D2_DEC=$(( 16#$D2_HEX ))
vote_step RULESET_GEN2 "$PARAM_GEN2" "$D2_DEC" "$GRACE_ERG"
H4="$VS_EFF"; for n in "${ALIVE[@]}"; do require_gen "$n" "$GEN_2" "$H4"; done
vote_step EVM_ACTIVE "$PARAM_EVM" "$D_DEC" "$GRACE_SAF" $(( INIT_H + 256 + WINDOW_MARGIN ))
for n in "${ALIVE[@]}"; do require_gen "$n" "$GEN_EVM" "$H4"; done
vote_step RULESET_GEN_ROLES "$PARAM_HF6" "$D4_DEC" "$GRACE_ERG"
for n in "${ALIVE[@]}"; do require_gen "$n" "$GEN_4" "$H4"; done
vote_step RULESET_GEN_ROOTS "$PARAM_HF7" "$D5_DEC" "$GRACE_ERG"
for n in "${ALIVE[@]}"; do require_gen "$n" "$GEN_5" "$H4"; done
vote_step RULESET_GEN_TRIE "$PARAM_TRIE" "$D6_DEC" "$GRACE_SAF" $(( CCG_TIP + 1 + GRACE_SAF + A_MARGIN ))
for n in "${ALIVE[@]}"; do require_gen "$n" "$GEN_6" "$H4"; done
cc_guard 1
A7=$(vote_height $(( CCG_TIP + 1 + GRACE_SAF + A_MARGIN )))
echo "[ok] tip $CCG_TIP — node1 proposes RULESET_GEN_SLASH=$D7_DEC effective $A7"
propose RULESET_GEN_SLASH "$D7_DEC" "$A7" "$LOGD/propose_slash.log"
wait_cc_row "$PARAM_SLASH" "$A7" "$D7_DEC" 20
[ "$CC_CB" -lt "$A7" ] || die "the RULESET_GEN_SLASH row committed at $CC_CB, not before $A7"
cross_edge hf10 "$A7"
for n in "${ALIVE[@]}"; do require_gen "$n" "$GEN_7" "$H4"; done
echo "[ok] generation $GEN_7 on ${#ALIVE[@]}/$N from A7=$A7 (HF-10): the committee-approved path judges the HF-11 vote under it"

# ── 3. the param-27 vote (the bootstrap) and the generation-8 edge ──
cc_guard 1
T_V27="$CCG_TIP"
A=$(vote_height $(( T_V27 + 1 + GRACE_SAF + A_MARGIN )))
H2_LAST=$(( A / E * E )); B1=$(( H2_LAST + E ))
[ $(( A - H2_LAST )) -ge 2 ] && [ $(( B1 - A )) -ge "$A_ROOM" ] || die "internal: A=$A is badly placed against the boundaries $H2_LAST / $B1 — $MSG_LAYOUT"
echo "[ok] tip $T_V27 — node1 proposes RULESET_GEN_GOV=$D8_DEC (D8 0x$D8_HEX) effective A=$A (A-1 and A not boundaries; first boundary above A: $B1)"
if [ "$MIXED" = 1 ]; then
    # nodes 1-6 hold the new binary: the committee-approved vote is collected from the seats that can sign (all of them judge id 27)
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 1)" -i "$(node_keys 1)" chain-config propose --param RULESET_GEN_GOV --value "$D8_DEC" --effective "$A" > "$LOGD/propose_gov.log" 2>&1 || true
    cat "$LOGD/propose_gov.log"
    grep -q "proposal accepted" "$LOGD/propose_gov.log" || die "the param-27 proposal was not accepted in the mixed fleet (see $LOGD/propose_gov.log) — node 7 on the generation-7 binary refuses the approval request; the six must still reach the quorum (>= 5 of 7 seats' power > 2/3)"
else
    propose RULESET_GEN_GOV "$D8_DEC" "$A" "$LOGD/propose_gov.log"
fi

if [ "$MIXED" = 1 ]; then
    ALIVE6=(); for n in $(seq 1 $(( N - 1 ))); do ALIVE6+=("$n"); done
    ALIVE=("${ALIVE6[@]}")
    wait_cc_row "$PARAM_GOV" "$A" "$D8_DEC" 20
    R="$CC_CB"
    # node 7: no row, frozen at the landing block of the vote while the six advance
    [ "$(cc_row "$LAGGER" "$PARAM_GOV" "$A")" = "" ] || die "node$LAGGER (generation-7 binary) holds a param-27 row — it did not diverge at the vote"
    t1=$(tip_of "$LAGGER"); tip_now 1; f1="$TIPV"
    pump_to $(( f1 + 5 )); wait_all $(( f1 + 5 ))
    t2=$(tip_of "$LAGGER")
    [ "$t1" = "$t2" ] || die "node$LAGGER's tip moved ($t1 -> $t2) while the six advanced — it is not frozen"
    [ "$t2" -le "$R" ] || die "node$LAGGER's tip $t2 is past the vote's landing block $R — it did not stop there"
    echo "[ok] MIXED: node$LAGGER (generation-7 binary) holds no param-27 row and is frozen at $t2 (the vote landed at $R) while the six advanced from $f1 to $(tip_of 1)"
    cross_edge hf11-mixed "$A"
    for n in "${ALIVE6[@]}"; do require_gen "$n" "$GEN_8" "$H4"; done
    echo "[ok] MIXED: the six pass the generation-8 edge at A=$A and agree 6/6 (full roots at A-1, A, A+1)"
    stagef_sentinel ASSERT_RUN; stagef_sentinel PASS
    echo ""; echo "[PASS] HF-11 mixed fleet: a generation-7-only binary halts at the param-27 vote's landing block; the six upgraded nodes pass the generation-8 edge identically (nothing run before this report)."
    exit 0
fi

wait_cc_row "$PARAM_GOV" "$A" "$D8_DEC" 20
[ "$CC_CB" -lt "$A" ] || die "the RULESET_GEN_GOV row committed at $CC_CB, not before $A"
for n in "${ALIVE[@]}"; do require_gen "$n" "$GEN_7" "$H4"; done
pump_to $(( A - PUMP_STOP_GAP )); wait_all $(( A + 1 ))
HF11_LINE="HF-11: rule-set generation $GEN_7 -> $GEN_8, legs 14-15 built empty and the third dirty capture on at the end of height $(( A - 1 )) (param $PARAM_GOV RULESET_GEN_GOV, D8 0x$D8_HEX); height $A is judged under generation $GEN_8"
for n in "${ALIVE[@]}"; do
    grep -qF "$HF11_LINE" "$(node_log "$n")" || die "node$n logged no '$HF11_LINE' line"
    require_gen "$n" "$GEN_8" "$H4"
done
for x in $(( A - 1 )) "$A" $(( A + 1 )); do same_at "$x" "edge-at-height-$x"; done
for n in "${ALIVE[@]}"; do
    g8=$(sqlite3 "$(db_of "$n")" "SELECT capture FROM v2_trie_state_g8 WHERE id = 1;" 2>/dev/null || echo ERR)
    [ "$g8" = 1 ] || die "node$n: v2_trie_state_g8.capture reads '$g8' after the edge, expected 1"
    legs=$(sqlite3 "$(db_of "$n")" "SELECT group_concat(leg || ':' || hex(root), ',') FROM (SELECT leg, root FROM v2_trie_roots WHERE leg IN (14, 15) ORDER BY leg);" 2>/dev/null || echo ERR)
    [ "$legs" = "14:$EMPTY_ROOT,15:$EMPTY_ROOT" ] || die "node$n: legs 14 / 15 are '$legs' with no proposal on the chain, expected the empty-leg root $EMPTY_ROOT for both"
    [ "$(sqlite3 "$(db_of "$n")" "SELECT COUNT(*) FROM v2_gov_proposals;" 2>/dev/null || echo ERR)" = 0 ] || die "node$n holds a proposal row right after the edge"
done
echo "[ok] EDGE: generation 8 on 7/7 from A=$A — the edge line on every node, third gate 1, legs 14 and 15 the empty-leg root, no proposal, full roots at A-1, A, A+1 identical on 7/7"
for n in "${ALIVE[@]}"; do
    slog="$LOGD/status_node${n}_after_edge.log"
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$n")" governance status > "$slog" 2>&1 || die "governance status on node$n failed (see $slog)"
    grep -q '^no proposals$' "$slog" || die "node$n's governance status lists a proposal right after the edge (see $slog)"
    [ "$(grep -c '^  seat [0-9]' "$slog")" -ge 1 ] || die "node$n's governance status lists no seat (see $slog)"
    [ "$(grep -c '^  seat [0-9].* self ' "$slog")" = 1 ] || die "node$n's governance status does not show exactly one self seat (see $slog)"
done
echo "[ok] EDGE: nodus-cli governance status answers on 7/7: no proposal, the upgrade gauge lists the committee's seats with exactly one self seat (unknown seats, if any, are printed in $LOGD/status_node*_after_edge.log — not asserted)"
stagef_sentinel TARGET_REACHED

if [ "$CYCLE" != 1 ]; then
    for n in "${ALIVE[@]}"; do
        if grep -q 'CMT_FAULT' "$(node_log "$n")"; then die "node$n's log holds CMT_FAULT"; fi
    done
    stagef_sentinel ASSERT_RUN
    echo ""
    echo "[MISSING COVERAGE] the propose -> vote -> tally -> effect cycle, a seat that stops voting, a window crossing epoch boundaries and the lagging-binary stop at A-1 of the test id were NOT RUN:"
    echo "       they run by default at E=15 with the window-45 build on a bring-up with the id-28 binary (header); here E=$E, voting window $WINDOW blocks, STAGEF_HF11_EDGE_ONLY=$EDGE_ONLY. With the production window one window alone is >= $(( 17280 * 4 / 3600 )) h of pumping (computed; STAGEF_HF11_FULL_WINDOW=1). The EDGE part passed (7/7 at A=$A)."
    echo "       The mixed-fleet part needs STAGEF_HF11_MIXED=1 and its own bring-up. Exiting 99 (skip): the plan's harness bullet has NOT passed."
    exit 99
fi

# ── 4. CYCLE: the lagging binary is the ordinary build; two proposals overlap one window ──
restart_on "$LAGGER" "$SRV" "$SRV_ID28"
tip_now 1; wait_height_s "$(db_of "$LAGGER")" "$TIPV" 3 || die "node$LAGGER did not catch up on the ordinary build (stuck at $WH_TIP)"
pump_to $(( A + 3 * E )); wait_all $(( A + 3 * E ))
cc_guard 1
P_TIP="$CCG_TIP"
# effective heights: >= T + 1 + grace for a proposal that lands at most ~100 blocks after P_TIP
EFF5=$(clear_of_boundary $(( P_TIP + 1 + WINDOW + 1 + GRACE_ERG + 40 )))
EFF28=$(clear_of_boundary $(( EFF5 + 3 * E + 7 )))
[ "$EFF28" -gt "$EFF5" ] || die "internal: EFF28 $EFF28 not above EFF5 $EFF5"
gov_cli 1 "$LOGD/gov_propose_5.log" propose --param-id "$PARAM_GAS" --value 7 --effective "$EFF5"
gov_cli 2 "$LOGD/gov_propose_28.log" propose --param-id "$PARAM_TEST28" --value 1 --effective "$EFF28"
KEY5=$(printf '%08x%016x' "$PARAM_GAS" "$EFF5" | tr 'a-f' 'A-F')
KEY28=$(printf '%08x%016x' "$PARAM_TEST28" "$EFF28" | tr 'a-f' 'A-F')
wait_row_s "$(db_of 1)" "SELECT CASE WHEN COUNT(*) = 2 THEN 1 ELSE 0 END FROM v2_gov_proposals WHERE hex(pkey) IN ('$KEY5', '$KEY28');" 3 20 >/dev/null || die "the two proposals did not both land within 20 heights"
wait_all "$WR_TIP"
same_gov "proposals landed"
[ "$(grep -c '^p|' <<< "$GOV_REF")" = 2 ] || die "expected exactly two proposal rows, got: $GOV_REF"
PH5=$(sed -n "s/^p|$KEY5:[0-9]*:\\([0-9]*\\):.*/\\1/p" <<< "$GOV_REF")
PH28=$(sed -n "s/^p|$KEY28:[0-9]*:\\([0-9]*\\):.*/\\1/p" <<< "$GOV_REF")
[[ "$PH5" =~ ^[0-9]+$ && "$PH28" =~ ^[0-9]+$ ]] || die "could not read the proposal heights from: $GOV_REF"
T5=$(( PH5 + WINDOW )); T28=$(( PH28 + WINDOW ))
[ "$EFF5" -ge $(( T5 + 1 + GRACE_ERG )) ] && [ "$EFF28" -ge $(( T28 + 1 + GRACE_SAF )) ] || die "internal: an effective height is below its tally block's grace floor (T5 $T5, T28 $T28) — $MSG_LAYOUT"
echo "[ok] CYCLE: proposals landed (param 5 at $PH5, param 28 at $PH28), tally blocks T5=$T5 T28=$T28, effective $EFF5 / $EFF28; the window crosses $(( (T28 - PH28) / E )) epoch boundaries"
# votes: nodes 1-6 yes on both; node LAGGER never votes
for n in $(seq 1 $(( N - 1 ))); do
    gov_cli "$n" "$LOGD/gov_vote_5_node$n.log" vote --param-id "$PARAM_GAS" --effective "$EFF5" --option yes
    gov_cli "$n" "$LOGD/gov_vote_28_node$n.log" vote --param-id "$PARAM_TEST28" --effective "$EFF28" --option yes
done
wait_row_s "$(db_of 1)" "SELECT CASE WHEN COUNT(*) = 12 THEN 1 ELSE 0 END FROM v2_gov_votes;" 3 20 >/dev/null || die "the twelve vote rows did not all land within 20 heights"
wait_all "$WR_TIP"
same_gov "votes landed"
[ "$(grep -c '^v|' <<< "$GOV_REF")" = 12 ] || die "expected twelve vote rows (six seats x two proposals; node $LAGGER never votes), got: $GOV_REF"
sl="$LOGD/status_before_tally.log"
"$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 1)" governance status --status open > "$sl" 2>&1 || die "governance status failed (see $sl)"
cat "$sl"
[ "$(grep -c '^proposal parameter=' "$sl")" = 2 ] || die "governance status does not list the two open proposals (see $sl)"
# the long wait: by block distance only (progress-bounded), never a timeout
T_LAST=$(( T5 > T28 ? T5 : T28 ))                  # the later of the two tally blocks
echo "[info] pumping to max(T5, T28) + 1 = $(( T_LAST + 1 )): $(( T_LAST + 1 - $(tip_of 1) )) blocks (>= $(( (T_LAST + 1 - $(tip_of 1)) * 4 / 3600 )) h at 4 s/block — computed; the hf10 run's measured pace was about 6 s/block)"
pump_to $(( T_LAST + 1 )); wait_all $(( T_LAST + 1 ))
# the tally
for k in "$KEY5" "$KEY28"; do
    for n in "${ALIVE[@]}"; do
        st=$(sqlite3 "$(db_of "$n")" "SELECT status FROM v2_gov_proposals WHERE hex(pkey) = '$k';" 2>/dev/null || echo ERR)
        [ "$st" = 3 ] || die "node$n: the proposal $k has status '$st' after its tally block, expected 3 (passed: participation 6/7, yes 6/7 of the power)"
    done
done
same_gov "after the tally"
wait_cc_row "$PARAM_GAS" "$EFF5" 7 5
[ "$CC_CB" = "$T5" ] || die "the param-5 row's commit_block is $CC_CB, expected the tally block $T5"
wait_cc_row "$PARAM_TEST28" "$EFF28" 1 5
[ "$CC_CB" = "$T28" ] || die "the param-28 row's commit_block is $CC_CB, expected the tally block $T28"
for x in $(( T5 - 1 )) "$T5" $(( T5 + 1 )) $(( T28 - 1 )) "$T28" $(( T28 + 1 )); do same_at "$x" "tally-at-height-$x"; done
echo "[ok] CYCLE: both proposals PASSED on 7/7 at their tally blocks with a silent seat; the history rows (5, $EFF5) and (28, $EFF28) are byte-identical on 7/7 — the ordinary build that lacks id 28 judged the tally identically"
for n in "${ALIVE[@]}"; do
    gl="$LOGD/status_node${n}_after_tally.log"
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$n")" governance status --status passed > "$gl" 2>&1 || die "governance status --status passed on node$n failed (see $gl)"
    [ "$(grep -c '^proposal parameter=.*status=passed' "$gl")" = 2 ] || die "node$n's governance status does not list the two PASSED proposals (see $gl)"
done

# ── 5. CYCLE: the lagging-binary stop at A28-1 and the restart recovery ──
pump_to $(( EFF5 + 2 )); wait_all $(( EFF5 + 2 ))
# node LAGGER lacks id 28: it must stop at A28-1 without committing it, the six continue
ALIVE_ALL=("${ALIVE[@]}")
ALIVE=(); for n in $(seq 1 $(( N - 1 ))); do ALIVE+=("$n"); done
pump_to $(( EFF28 + 3 )); wait_all $(( EFF28 + 3 ))
lt1=$(tip_of "$LAGGER"); tip_now 1; ft1="$TIPV"
pump_to $(( ft1 + 5 )); wait_all $(( ft1 + 5 ))
lt2=$(tip_of "$LAGGER")
[ "$lt1" = "$lt2" ] || die "node$LAGGER's tip moved ($lt1 -> $lt2) while the six advanced — it is not stopped"
[ "$lt2" -le $(( EFF28 - 2 )) ] || die "node$LAGGER's stored tip is $lt2, past A28-2 = $(( EFF28 - 2 )) — it committed A28-1 (the stop must come BEFORE the commit)"
grep -qF "UPDATE REQUIRED - a committed chain_config row for parameter id $PARAM_TEST28 (effective $EFF28)" "$(node_log "$LAGGER")" \
    || grep -qF "UPDATE REQUIRED - a committed chain_config row for parameter id $PARAM_TEST28 (effective $EFF28)" "$(stagef_node_dir "$LAGGER")/nodus.log" \
    || die "node$LAGGER's log carries no 'UPDATE REQUIRED - a committed chain_config row for parameter id $PARAM_TEST28 (effective $EFF28)' line"
for x in $(( EFF28 - 2 )) $(( EFF28 - 1 )) "$EFF28" $(( EFF28 + 1 )); do same_at "$x" "six-nodes-at-height-$x"; done
echo "[ok] LAGGING BINARY: node$LAGGER (does not know id $PARAM_TEST28) stopped with its stored tip at $lt2 <= A28-2 = $(( EFF28 - 2 )), the UPDATE REQUIRED line logged, while the six passed A28=$EFF28 and agree 6/6"
# recovery: restart on the id-28 build, no wipe
restart_on "$LAGGER" "$SRV_ID28" "$SRV" 1
ALIVE=("${ALIVE_ALL[@]}")
tip_now 1
wait_height_s "$(db_of "$LAGGER")" "$TIPV" 3 || die "node$LAGGER did not catch up after the restart on the id-28 build (stuck at $WH_TIP)"
wait_all $(( TIPV + 1 ))
for x in $(( EFF28 - 2 )) $(( EFF28 - 1 )) "$EFF28" $(( EFF28 + 1 )); do same_at "$x" "recovered-at-height-$x"; done
echo "[ok] RECOVERY: node$LAGGER, restarted on the id-28 build with NO wipe, re-executed A28-1 and agrees 7/7 (full roots at A28-2 .. A28+1)"
for n in "${ALIVE[@]}"; do
    if [ "$n" != "$LAGGER" ] && grep -q 'CMT_FAULT' "$(node_log "$n")"; then die "node$n's log holds CMT_FAULT"; fi
done
stagef_sentinel ASSERT_RUN
stagef_sentinel PASS
echo ""
echo "[PASS] HF-11: the generation-8 edge on 7/7; two overlapping proposals passed their window with one seat silent; the ordinary build stopped at A28-1 of an id it does not know and rejoined by restart. E=$E, SAFETY grace $GRACE_SAF — the logic, not the production grace; the voting window was $WINDOW blocks$([ "$WINDOW" = 17280 ] && echo ' (the production window)' || echo ' (the TEST window, its own D8)')."
