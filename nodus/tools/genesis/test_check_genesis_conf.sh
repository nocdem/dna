#!/usr/bin/env bash
# ═════════════════════════════════════════════════════════════════════
# test_check_genesis_conf.sh — tests for check_genesis_conf.sh and the
# version-7 template (plan 2026-12-11-mainnet-genesis, D9 / WP-3).
#
#   bash nodus/tools/genesis/test_check_genesis_conf.sh
#
# Exit 0 = every check passed, exit 1 = at least one failed (each failure
# is printed). Needs bash 4+, git (for part A) and nothing else: it builds
# its fixtures itself in a mktemp directory, which is removed on the way
# out. It runs no chain binary, writes nothing outside that directory and
# reads no real key.
#
# WHAT IT PROVES
#  A. NO BEHAVIOUR CHANGE FOR VERSIONS 5 AND 6. The checker as committed at
#     5d7c92557 (before version 7 existed, read with `git show`; override
#     with OLD_CHECKER=<path>) and the current checker are run on the SAME
#     fixtures, passing and failing, and their exit code, stdout and
#     stderr must be byte-identical. With `--values testnet_v3.values` a
#     passing version-5/6 file gives the same exit code and the same
#     stdout except its final "[ok]" line, which names the values file's
#     amounts instead of "decision amounts" (the shipped values file says
#     what the built-in constants say).
#  B. `--values` IS AN INPUT: an alternative table (a different Founder
#     amount and total) passes a document written for it and is refused
#     by the built-in table of the old checker; each way a values file can
#     be wrong (unknown / repeated / missing key, non-numeric value, a gap
#     in the indexed keys, eight or ten treasury pools, CR, no file) is
#     refused.
#  C. VERSION 7: a complete document passes; without --values it is
#     refused (never a skipped check); missing / unaccepted
#     birth_generation, a missing / all-zero / short / upper-case owner, a
#     [param] naming a switch id, a fixed-field id, an economic-band id, a
#     repeated id or a non-numeric value are each refused as a MINIMAL
#     PAIR against the passing document (one line added, changed or
#     removed); a legal [param] block and a locked genesis output pass.
#  D. THE TEMPLATE AND THE CHECKER AGREE: mainnet_v7.conf.template, every
#     marker filled with a fixture value, passes with the fixture values
#     file; the unfilled template is refused (markers); the template
#     carries no tokenomics number.
#
# WHAT IT DOES NOT PROVE: that the parser or the builder accept the
# document (nodus's test_v2_gen_config does the parser; test_genesis_born
# and the harness do the version-7 derivation), or that a Foundation address is right: the
# nodus-cli here is a MOCK that prints a fixed address for any keys — it
# stands in only for the one line the checker reads (`... address <hex>`).
# The fixture numbers are the TESTNET tables (and one alternative table);
# they are test data, not mainnet values.
# HOW IT CAN LIE: a case that expects a refusal greps for the word the
# message must contain; a refusal for another reason would only pass if
# that word also appeared there, which is why every refusal case is paired
# with the passing document it was derived from, and why `subst` marks the
# run as failed when a mutation's needle is not in the text (a mutation
# that changed nothing would otherwise leave a passing document). Part A
# compares against the OLD script by output, so a bug present in both is
# invisible to it.
# LEAVES BEHIND: nothing.
# ═════════════════════════════════════════════════════════════════════
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NEW="$HERE/check_genesis_conf.sh"
TEMPLATE_V7="$HERE/mainnet_v7.conf.template"
VALUES_TESTNET="$HERE/testnet_v3.values"
OLD_COMMIT=5d7c92557

T="$(mktemp -d "${TMPDIR:-/tmp}/test_check_genesis_conf.XXXXXX")" || exit 1
trap 'rm -rf -- "$T"' EXIT

FAILS=0
CHECKS=0
ok()   { CHECKS=$((CHECKS + 1)); }
bad()  { CHECKS=$((CHECKS + 1)); FAILS=$((FAILS + 1)); echo "[TEST FAIL] $*"; }

# ── the OLD checker ────────────────────────────────────────────────────
OLD="${OLD_CHECKER:-$T/old_check_genesis_conf.sh}"
if [ -z "${OLD_CHECKER:-}" ]; then
    if ! git -C "$HERE" show "$OLD_COMMIT:nodus/tools/genesis/check_genesis_conf.sh" \
            > "$OLD" 2>/dev/null || [ ! -s "$OLD" ]; then
        echo "[TEST FAIL] cannot read the pre-version-7 checker with" \
             "'git show $OLD_COMMIT:...' — part A cannot run (set" \
             "OLD_CHECKER=<path> to supply it)"
        exit 1
    fi
fi
bash -n "$OLD" || { echo "[TEST FAIL] the old checker does not parse"; exit 1; }
bash -n "$NEW" || { echo "[TEST FAIL] the new checker does not parse"; exit 1; }

# ── fixtures ───────────────────────────────────────────────────────────
rep() { printf "%${2}s" | tr ' ' "$1"; }          # rep <char> <count>

FOUND="$(rep f 128)"                              # the (mock) Foundation address
ALLOC_SID="$(rep 0 124)0001"
ALLOC_BIND="$(rep 7 128)"
ZEROS5184="$(rep 0 5184)"

# MOCK nodus-cli: prints the one line the checker reads. It proves nothing
# about addresses (see the header).
MOCK_CLI="$T/mock-nodus-cli"
{
    echo '#!/bin/sh'
    echo "echo 'msig 2-of-3 address $FOUND'"
} > "$MOCK_CLI"
chmod +x "$MOCK_CLI"
: > "$T/keyA"; : > "$T/keyB"
CHECK_ARGS=(--cli "$MOCK_CLI" --foundation-m 2 --foundation-pubkey "$T/keyA"
            --foundation-pubkey "$T/keyB")

# gen_text <version> [total] [alloc_amount] — a document that passes every
# check at the testnet tables (total 10^17 raw, Founder 5*10^15) or at the
# amounts given.
gen_text() {
    local ver="$1" total="${2:-100000000000000000}"
    local alloc="${3:-5000000000000000}" i
    local -a bal=(10000000000000000 10000000000000000 5000000000000000
                  5000000000000000 0 0 0 0 0)
    local -a go=(5000000000000000 15000000000000000 10000000000000000
                 3000000000000000 5000000000000000)
    printf 'config_version = %s\n' "$ver"
    [ "$ver" = 7 ] && printf 'birth_generation = 8\n'
    printf 'genesis_time_ms = 1700000000000\ninitial_height = 1\n'
    printf 'total_supply_raw = %s\n' "$total"
    printf 'epoch_length = 720\nblocks_per_year = 6307200\n'
    printf 'decimal_unit = 100000000\ninflation_start_block = 0\n'
    printf 'reward_pool_initial = 20000000000000000\n'
    printf 'payout_interval_epochs = 24\ngas_price_raw_per_unit = 121\n'
    printf 'token_create_fee_raw = 100000000000\n'
    for i in 1 2 3 4 5 6 7; do
        printf '\n[validator]\npubkey = %s\n' "$(rep $((i % 10)) 5184)"
        [ "$ver" = 7 ] && printf 'owner = %s\n' "$(rep $((i + 1)) 128)"
        printf 'unstake_destination_pubkey = %s\n' "$ZEROS5184"
        printf 'unstake_destination_fp = %s\n' "$FOUND"
        printf 'self_stake = 1000000000000000\ncommission_bps = 500\n'
    done
    printf '\n[allocation]\nsource_id = %s\ndest_binding = %s\namount = %s\n' \
        "$ALLOC_SID" "$ALLOC_BIND" "$alloc"
    for i in 1 2 3 4 5 6 7 8 9; do
        printf '\n[treasury]\npool_id = %s\nbalance = %s\n' "$i" "${bal[$((i - 1))]}"
    done
    for i in 0 1 2 3 4; do
        printf '\n[genesis_output]\nowner = %s\namount = %s\n' "$FOUND" "${go[$i]}"
    done
}

TXT5="$(gen_text 5)"
TXT6="$(gen_text 6)"
TXT7="$(gen_text 7)"
OWNER1="$(rep 2 128)"                       # validator 1's owner in TXT7
GO_FIRST="owner = $FOUND
amount = 5000000000000000"                  # the first [genesis_output]
NL=$'\n'

# subst <text> <needle> <replacement> — replace the FIRST occurrence. A
# needle that is not in the text is a bug in this test: it is reported and
# fails the run (a mutation that changed nothing proves nothing).
subst() {
    local text="$1" needle="$2" repl="$3"
    case "$text" in
        *"$needle"*) ;;
        *) echo "[TEST BUG] mutation needle not in the text: $needle" >&2
           : > "$T/test_bug"; printf '%s' "$text"; return ;;
    esac
    printf '%s%s%s' "${text%%"$needle"*}" "$repl" "${text#*"$needle"}"
}
put() { printf '%s\n' "$2" > "$T/$1"; echo "$T/$1"; }   # put <name> <text>
mutate() { put "$1" "$(subst "$2" "$3" "$4")"; }        # mutate <name> <text> <needle> <repl>

# run_one <script> <conf> [args…] → sets R (rc, stdout, stderr in one string)
run_one() {
    local script="$1" conf="$2" out rc
    shift 2
    out="$(bash "$script" "$conf" "$@" 2>"$T/stderr")"
    rc=$?
    R="rc=$rc
--stdout--
$out
--stderr--
$(cat "$T/stderr")"
    RC=$rc
}
rc_is() {   # rc_is <desc> <script> <conf> <expected rc> [args…]
    local desc="$1" script="$2" conf="$3" want="$4"
    shift 4
    run_one "$script" "$conf" "$@"
    if [ "$RC" = "$want" ]; then ok; else
        bad "$desc: exit code $RC, expected $want"; printf '%s\n' "$R" | head -12
    fi
}

# ── A. versions 5 and 6: old and new checker agree byte for byte ──────
echo "A. versions 5 / 6 — the pre-version-7 checker and the current one"
same_both() {   # same_both <desc> <conf>
    local desc="$1" conf="$2" old new
    run_one "$OLD" "$conf" "${CHECK_ARGS[@]}"; old="$R"
    run_one "$NEW" "$conf" "${CHECK_ARGS[@]}"; new="$R"
    if [ "$old" = "$new" ]; then ok; else
        bad "A: '$desc' differs between the old and the new checker"
        diff <(printf '%s\n' "$old") <(printf '%s\n' "$new") | head -20
    fi
}
# the controls: the base documents really pass, so "same output" is not
# two identical refusals
rc_is "A control: the version-5 fixture passes" "$NEW" "$(put v5ok.conf "$TXT5")" 0 "${CHECK_ARGS[@]}"
rc_is "A control: the version-6 fixture passes" "$NEW" "$(put v6ok.conf "$TXT6")" 0 "${CHECK_ARGS[@]}"
same_both "v5 passing"  "$T/v5ok.conf"
same_both "v6 passing"  "$T/v6ok.conf"
LOCK="${GO_FIRST}${NL}unlock_block = 3153600"
same_both "v6 with unlock_block" "$(mutate v6lock.conf "$TXT6" "$GO_FIRST" "$LOCK")"
rc_is "A control: the version-6 locked fixture passes" "$NEW" "$T/v6lock.conf" 0 "${CHECK_ARGS[@]}"
same_both "v5 with unlock_block (refused)" "$(mutate v5lock.conf "$TXT5" "$GO_FIRST" "$LOCK")"
same_both "v6 with a non-numeric unlock_block" \
    "$(mutate v6lockbad.conf "$TXT6" "$GO_FIRST" "${GO_FIRST}${NL}unlock_block = abc")"
for v in 5 6; do
    txt="$(gen_text "$v")"
    same_both "v$v wrong total_supply_raw" \
        "$(mutate m1.conf "$txt" "total_supply_raw = 100000000000000000" "total_supply_raw = 100000000000000001")"
    same_both "v$v marker left in a pubkey" \
        "$(mutate m2.conf "$txt" "pubkey = 1111" "pubkey = REPLACE_ME_X")"
    same_both "v$v wrong self_stake" \
        "$(mutate m3.conf "$txt" "self_stake = 1000000000000000" "self_stake = 999999999999999")"
    same_both "v$v wrong gas price" \
        "$(mutate m4.conf "$txt" "gas_price_raw_per_unit = 121" "gas_price_raw_per_unit = 122")"
    same_both "v$v validator pays another address" \
        "$(mutate m5.conf "$txt" "unstake_destination_fp = $FOUND" "unstake_destination_fp = $(rep e 128)")"
    same_both "v$v commission above the cap" \
        "$(mutate m6.conf "$txt" "commission_bps = 500" "commission_bps = 5001")"
    same_both "v$v unknown block header" "$(put m7.conf "$txt${NL}${NL}[nonsense]${NL}a = b")"
    same_both "v$v a [param] block (not a block of this version)" \
        "$(put m8.conf "$txt${NL}${NL}[param]${NL}param_id = 25${NL}value = 16")"
    same_both "v$v carries the version-7 top-level key" \
        "$(mutate m9.conf "$txt" "config_version = $v" "config_version = $v${NL}birth_generation = 8")"
    same_both "v$v a validator block carries owner" \
        "$(mutate m12.conf "$txt" "commission_bps = 500" "commission_bps = 500${NL}owner = $OWNER1")"
    same_both "v$v genesis output with the wrong amount" \
        "$(mutate m10.conf "$txt" "amount = 3000000000000000" "amount = 3000000000000001")"
    same_both "v$v one treasury block short" \
        "$(mutate m11.conf "$txt" "${NL}[treasury]${NL}pool_id = 9${NL}balance = 0" "")"
done
same_both "carriage return" "$(mutate crlf.conf "$TXT5" "config_version = 5" "config_version = 5"$'\r')"
rc_is "A: no such file is a usage error" "$NEW" "$T/nonexistent.conf" 2 "${CHECK_ARGS[@]}"
rc_is "A: no Foundation arguments is a failure, never a skip" "$NEW" "$T/v5ok.conf" 1

# --values with the shipped testnet file: the same outcome as the built-in
# tables on a passing version-5 / version-6 file
for v in 5 6; do
    conf="$T/v${v}ok.conf"
    # the final "[ok] <conf>: ..." line is the one line that names where the
    # amounts came from, so it is the one line left out of the comparison
    run_one "$NEW" "$conf" "${CHECK_ARGS[@]}"; base="$R"; base_rc="$RC"
    run_one "$NEW" "$conf" "${CHECK_ARGS[@]}" --values "$VALUES_TESTNET"
    if [ "$RC" = 0 ] && [ "$base_rc" = 0 ] &&
       [ "$(printf '%s\n' "$base" | grep -vF "[ok] $conf:")" = \
         "$(printf '%s\n' "$R" | grep -vF "[ok] $conf:")" ]; then ok; else
        bad "A: v$v with --values testnet_v3.values differs from the built-in tables"
        diff <(printf '%s\n' "$base") <(printf '%s\n' "$R") | head -12
    fi
    case "$R" in
        *"[ok] $conf: version, markers, Rule P.2, values-file amounts"*) ok ;;
        *) bad "A: the --values success line does not name the values file's amounts" ;;
    esac
done

# ── B. --values is an input ───────────────────────────────────────────
echo "B. --values — the tables are an input file"
# vset <key> [<new line>] — the shipped values file with `key` replaced by
# <new line> (or removed when none is given)
vset() {
    local key="$1" l k
    while IFS= read -r l || [ -n "$l" ]; do
        k="${l%%=*}"; k="${k%"${k##*[![:space:]]}"}"
        if [ "$k" = "$key" ]; then
            [ $# -ge 2 ] && printf '%s\n' "$2"
        else
            printf '%s\n' "$l"
        fi
    done < "$VALUES_TESTNET"
}
# an alternative table: the Founder gets 60M, so the total is 1.01 billion
ALT_VALUES="$T/alt.values"
vset total_supply_raw "total_supply_raw = 101000000000000000" |
    {
        while IFS= read -r l; do
            case "$l" in
                "allocation_1 "*) echo "allocation_1 = 6000000000000000" ;;
                *) printf '%s\n' "$l" ;;
            esac
        done
    } > "$ALT_VALUES"
ALT5="$(put alt5.conf "$(gen_text 5 101000000000000000 6000000000000000)")"
rc_is "B: a document written for the alternative table passes with it" \
    "$NEW" "$ALT5" 0 "${CHECK_ARGS[@]}" --values "$ALT_VALUES"
rc_is "B: ... and is refused by the testnet tables of the OLD checker" \
    "$OLD" "$ALT5" 1 "${CHECK_ARGS[@]}"
rc_is "B: ... and by the shipped testnet values file" \
    "$NEW" "$ALT5" 1 "${CHECK_ARGS[@]}" --values "$VALUES_TESTNET"
rc_is "B: the testnet document is refused under the alternative table" \
    "$NEW" "$T/v5ok.conf" 1 "${CHECK_ARGS[@]}" --values "$ALT_VALUES"
run_one "$NEW" "$T/v5ok.conf" "${CHECK_ARGS[@]}" --values "$ALT_VALUES"
case "$R" in
    *"values-file value"*) ok ;;
    *) bad "B: the refusal does not name the values file as its source"; printf '%s\n' "$R" | head ;;
esac

vf_bad() {   # vf_bad <desc> <values text> <word the refusal must contain>
    local f="$T/bad.values" want="$3"
    printf '%s\n' "$2" > "$f"
    run_one "$NEW" "$T/v5ok.conf" "${CHECK_ARGS[@]}" --values "$f"
    if [ "$RC" = 1 ] && [[ "$R" == *"$want"* ]]; then ok; else
        bad "B: values file '$1' — exit $RC, expected 1 naming '$want'"
        printf '%s\n' "$R" | head -8
    fi
}
VT="$(cat "$VALUES_TESTNET")"
vf_bad "no key at all"            "# nothing"                                  "missing"
vf_bad "an unknown key"           "$VT${NL}mystery = 1"                        "unknown key"
vf_bad "a repeated key"           "$VT${NL}total_supply_raw = 1"               "repeated"
vf_bad "a missing key"            "$(vset gas_price_raw_per_unit)"             "gas_price_raw_per_unit"
vf_bad "a non-numeric value"      "$(vset validator_count "validator_count = seven")" "validator_count"
vf_bad "a gap in the allocations" "$(vset allocation_1 "allocation_2 = 5000000000000000")" "allocation"
vf_bad "eight treasury pools"     "$(vset treasury_9)"                         "treasury"
vf_bad "a tenth treasury pool"    "$VT${NL}treasury_10 = 0"                    "treasury"
vf_bad "a gap in the genesis outputs" "$(vset genesis_output_3)"               "genesis_output"
vf_bad "a CR"                     "$VT"$'\r'                                   "carriage"
rc_is "B: a values file that does not exist is a usage error" \
    "$NEW" "$T/v5ok.conf" 2 "${CHECK_ARGS[@]}" --values "$T/no-such.values"

# ── C. version 7 ──────────────────────────────────────────────────────
echo "C. version 7"
V7="$(put v7ok.conf "$TXT7")"
V7ARGS=("${CHECK_ARGS[@]}" --values "$VALUES_TESTNET")
rc_is "C control: the complete version-7 document passes" "$NEW" "$V7" 0 "${V7ARGS[@]}"
v7_bad() {   # v7_bad <desc> <text> <word the refusal must contain>
    local conf; conf="$(put v7case.conf "$2")"
    run_one "$NEW" "$conf" "${V7ARGS[@]}"
    if [ "$RC" = 1 ] && [[ "$R" == *"$3"* ]]; then ok; else
        bad "C: '$1' — exit $RC, expected 1 naming '$3'"
        printf '%s\n' "$R" | head -8
    fi
}
v7_ok() {    # v7_ok <desc> <text>
    local conf; conf="$(put v7case.conf "$2")"
    run_one "$NEW" "$conf" "${V7ARGS[@]}"
    if [ "$RC" = 0 ]; then ok; else
        bad "C: '$1' — exit $RC, expected 0"; printf '%s\n' "$R" | head -8
    fi
}
rc_is "C: version 7 without --values is a failure, never a skipped check" \
    "$NEW" "$V7" 1 "${CHECK_ARGS[@]}"
case "$R" in
    *"--values"*) ok ;;
    *) bad "C: the refusal does not say a values file is required" ;;
esac
v7_bad "no birth_generation" "$(subst "$TXT7" "birth_generation = 8" "")" "birth_generation"
v7_bad "birth_generation 7"  "$(subst "$TXT7" "birth_generation = 8" "birth_generation = 7")" "birth_generation"
v7_bad "birth_generation 9"  "$(subst "$TXT7" "birth_generation = 8" "birth_generation = 9")" "birth_generation"
v7_bad "birth_generation not a number" "$(subst "$TXT7" "birth_generation = 8" "birth_generation = eight")" "birth_generation"
v7_bad "a validator without owner" "$(subst "$TXT7" "owner = $OWNER1" "")" "owner"
v7_bad "an all-zero owner" "$(subst "$TXT7" "owner = $OWNER1" "owner = $(rep 0 128)")" "owner"
v7_bad "a 127-character owner" "$(subst "$TXT7" "owner = $OWNER1" "owner = $(rep 2 127)")" "owner"
v7_bad "an upper-case owner" "$(subst "$TXT7" "owner = $OWNER1" "owner = $(rep A 128)")" "owner"
param_block() { printf '%s\n\n[param]\nparam_id = %s\nvalue = %s' "$TXT7" "$1" "$2"; }
v7_ok  "a legal [param] block" "$(param_block 25 16)"
v7_ok  "two legal [param] blocks" "$(param_block 25 16)${NL}${NL}[param]${NL}param_id = 4${NL}value = 40"
v7_bad "[param] naming a switch id" "$(param_block 9 16)" "param"
v7_bad "[param] naming the gas price (a fixed field)" "$(param_block 5 121)" "param"
v7_bad "[param] naming a retired id" "$(param_block 16 1)" "param"
v7_bad "[param] naming the economic band" "$(param_block 200 1)" "param"
v7_bad "[param] naming a governed id twice" \
    "$(param_block 25 16)${NL}${NL}[param]${NL}param_id = 25${NL}value = 16" "param"
v7_bad "[param] with a non-numeric value" "$(param_block 25 abc)" "param"
v7_bad "[param] without a value" "$TXT7${NL}${NL}[param]${NL}param_id = 25" "param"
v7_bad "[param] with a non-numeric id" "$(param_block x 16)" "param"
v7_ok  "a locked genesis output (unlock_block is allowed under version 7)" \
    "$(subst "$TXT7" "$GO_FIRST" "$LOCK")"
v7_bad "an unfilled marker" \
    "$(subst "$TXT7" "genesis_time_ms = 1700000000000" "genesis_time_ms = REPLACE_ME_GENESIS_TIME_MS")" \
    "REPLACE_ME_GENESIS_TIME_MS"
v7_bad "the Rule P.2 sum" \
    "$(subst "$TXT7" "total_supply_raw = 100000000000000000" "total_supply_raw = 100000000000000001")" \
    "total_supply_raw"
v7_bad "a validator paying another address under version 7" \
    "$(subst "$TXT7" "unstake_destination_fp = $FOUND" "unstake_destination_fp = $(rep e 128)")" "multisig"

# ── D. the template and the checker agree ─────────────────────────────
echo "D. mainnet_v7.conf.template"
[ -f "$TEMPLATE_V7" ] || bad "D: $TEMPLATE_V7 is missing"
run_one "$NEW" "$TEMPLATE_V7" "${V7ARGS[@]}"
if [ "$RC" = 1 ] && [[ "$R" == *"unfilled marker"* ]]; then ok; else
    bad "D: the unfilled template is not refused for its markers"; printf '%s\n' "$R" | head -6
fi
FILLED="$(cat "$TEMPLATE_V7")"
fill() { FILLED="${FILLED//$1/$2}"; }
fill REPLACE_ME_BIRTH_GENERATION 8
fill REPLACE_ME_GENESIS_TIME_MS 1700000000000
fill REPLACE_ME_TOTAL_SUPPLY_RAW 100000000000000000
fill REPLACE_ME_REWARD_POOL_INITIAL 20000000000000000
fill REPLACE_ME_PAYOUT_INTERVAL_EPOCHS 24
fill REPLACE_ME_GAS_PRICE_RAW_PER_UNIT 121
fill REPLACE_ME_TOKEN_CREATE_FEE_RAW 100000000000
for i in 1 2 3 4 5 6 7; do
    fill "REPLACE_ME_VALIDATOR_${i}_PUBKEY" "$(rep $((i % 10)) 5184)"
    fill "REPLACE_ME_VALIDATOR_${i}_OWNER" "$(rep $((i + 1)) 128)"
done
fill REPLACE_ME_5184_ZEROS "$ZEROS5184"
fill REPLACE_ME_FOUNDATION_MULTISIG_ADDRESS "$FOUND"
fill REPLACE_ME_ALLOCATION_1_DEST_BINDING "$ALLOC_BIND"
fill REPLACE_ME_ALLOCATION_1_AMOUNT 5000000000000000
TB=(10000000000000000 10000000000000000 5000000000000000 5000000000000000 0 0 0 0 0)
for i in 1 2 3 4 5 6 7 8 9; do
    fill "REPLACE_ME_TREASURY_${i}_BALANCE" "${TB[$((i - 1))]}"
done
GA=(5000000000000000 15000000000000000 10000000000000000 3000000000000000 5000000000000000)
for i in 1 2 3 4 5; do
    fill "REPLACE_ME_GENESIS_OUTPUT_${i}_AMOUNT" "${GA[$((i - 1))]}"
done
fill REPLACE_ME_PARAM_4_TARGET_ACTIVE_COUNT 40
fill REPLACE_ME_PARAM_10_NAME_PRICE_3P 100000000
fill REPLACE_ME_PARAM_11_NAME_PRICE_4P 100000000
fill REPLACE_ME_PARAM_12_NAME_PRICE_5P 100000000
fill REPLACE_ME_PARAM_13_NAME_PRICE_6P 100000000
fill REPLACE_ME_PARAM_15_EVM_BLOCK_GAS_LIMIT 30000000
fill REPLACE_ME_PARAM_19_STAKE_MIN 200000000000000
fill REPLACE_ME_PARAM_20_POWER_CAP_BPS 3000
fill REPLACE_ME_PARAM_21_STORAGE_BOND 100000000000000
fill REPLACE_ME_PARAM_25_STORAGE_COPIES 4
# a marker the fixture map does not know is a template / test drift
LEFT="$(printf '%s\n' "$FILLED" | grep -v '^[[:space:]]*#' | grep -o 'REPLACE_ME_[A-Za-z0-9_]*' | sort -u | tr '\n' ' ')"
if [ -n "$LEFT" ]; then
    bad "D: the test's marker map does not cover the template: $LEFT"
else
    ok
fi
rc_is "D: the filled template passes with a values file" "$NEW" "$(put filled.conf "$FILLED")" 0 "${V7ARGS[@]}"
# deleting the [param] blocks (take the compiled defaults) still passes
NOPARAM="${FILLED%%"${NL}"\[param\]*}"
rc_is "D: the filled template without its [param] blocks passes" "$NEW" "$(put noparam.conf "$NOPARAM")" 0 "${V7ARGS[@]}"
# the allocation source_id of the template is the 128-character ordinal-1 id
SID="$(grep -m1 '^source_id' "$TEMPLATE_V7")"; SID="${SID##*= }"
if [ "${#SID}" = 128 ] && [[ "$SID" =~ ^0{124}0001$ ]]; then ok; else
    bad "D: the template's source_id is not 124 zeros + 0001"
fi
# no tokenomics amount is carried over from the testnet into the template
if grep -v '^[[:space:]]*#' "$TEMPLATE_V7" | grep -Eq '(amount|balance|total_supply_raw|reward_pool_initial|gas_price_raw_per_unit|token_create_fee_raw)[[:space:]]*=[[:space:]]*[0-9]'; then
    bad "D: the version-7 template carries a number where a tokenomics amount belongs"
else
    ok
fi

echo
if [ -e "$T/test_bug" ]; then
    echo "[TEST BUG] at least one mutation needle was not in its text — see above"
    FAILS=$((FAILS + 1))
fi
if [ "$FAILS" -gt 0 ]; then
    echo "=== FAIL ($FAILS of $CHECKS checks) ==="
    exit 1
fi
echo "=== PASS ($CHECKS checks) ==="
exit 0
