#!/usr/bin/env bash
# The NODUS light module: C -> WebAssembly (package L2 of docs/plans/approved/
# 2026-12-29-wallet-node-list.md 6.1, 12). The light client of the C tree
# (shared/dnac/cmt_light_*, unchanged), the pinned session provider, the wallet's
# own checks of a state proof (nodus/src/client/nodus_state_check.c,
# nodus_light_root.c: package L1) and crypto/nodus-light-wasm.c, the entry
# points src/nodus/light.js calls.
#
# Usage:
#   build-nodus-light-wasm.sh                 the SHIPPED module (-DNODUS_LIGHT_RELEASE)
#                                             -> src/nodus/light-module.js (the
#                                                Emscripten glue) + src/nodus/light.wasm
#   build-nodus-light-wasm.sh test <folder>   the TEST module (-DNODUS_LIGHT_TEST: the
#                                             scripted provider of the tests of
#                                             plan 12.1), two builds,
#                                             <folder>/web/nodus-light.js + .wasm and
#                                             <folder>/node/nodus-light-node.mjs + .wasm.
#                                             The folder must be OUTSIDE web-wallet/,
#                                             so that a test module cannot be bundled.
# The TEST define cannot reach the shipped module: this script passes it only
# in `test` mode and only into that folder, crypto/nodus-light-wasm.c refuses to
# compile it together with NODUS_LIGHT_RELEASE (#error), and the shipped
# objects are checked below for every test symbol (as build-nodus-send-wasm.sh
# does for its test entries).
#
# Both modes print the raw, gzip -9 and brotli (quality 11) size of every .wasm
# and .js they write.
#
# Toolchain: Emscripten 6.0.10 exactly (the version the linked OpenSSL archive is
# built with), the send module's warning flags and -Werror. Environment:
#   EMSDK (default ~/emsdk) or EMCC_BIN; OPENSSL_WASM_PREFIX (default
#   ~/wasm-deps/openssl-3.0.15-wasm); SQLITE3_H (default /usr/include/sqlite3.h,
#   a declarations-only header nodus/nodus.h pulls in; no sqlite code is
#   compiled or linked).
#
# Link settings, and why (each from plan section 20, the measurements M0):
#   ASYNCIFY=1, ASYNCIFY_STACK_SIZE 16384
#                      the deepest use of the suspension buffer was 520 bytes
#                      (M2); the shipped send module's value is the same
#   STACK_SIZE 1 MiB   the C stack (ML-DSA-87 keygen ~97 KB, the light client's
#                      frames); the send module's value
#   INITIAL_MEMORY 16 MiB, MAXIMUM_MEMORY 256 MiB
#                      at most 8.2 MB were used (M3); several instances run side
#                      by side at the first start (plan 20, M5), so the module
#                      does not reserve the 64 MiB of the trial. The maximum
#                      (the send module's) leaves room for the list refresh:
#                      three lists of up to NODUS_SC_LIST_MAX_BYTES = 16 MiB
#                      each held at once, growing by doubling, and 128 validators.
#   WEBSOCKET_URL wss://   SOCKFS connect() opens wss://<ip>:<port>/
#   ENVIRONMENT web (shipped), node (test)
# What it compiles: the sources the module needs and no more. NOT in it: the
# SQLite light store (the module's store rows go to the page: IndexedDB), the
# SPEND builders, the Messages core, json-c.
# Run nothing here that is built: this script only builds.
set -euo pipefail
cd "$(dirname "$0")/.."            # web-wallet/
root=..
wallet_dir="$(pwd -P)"

mode="${1:-release}"
case "$mode" in
  release) [ "$#" -le 1 ] || { echo "usage: build-nodus-light-wasm.sh [release | test <folder outside web-wallet/>]" >&2; exit 2; } ;;
  test)
    if [ "$#" -ne 2 ] || [ -z "${2:-}" ]; then
      echo "usage: build-nodus-light-wasm.sh test <folder outside web-wallet/>" >&2; exit 2
    fi
    mkdir -p "$2"
    out="$(cd "$2" && pwd -P)"
    case "$out" in
      "$wallet_dir"|"$wallet_dir"/*)
        echo "build-nodus-light-wasm: the test folder must be outside web-wallet/ ($out)" >&2
        exit 2 ;;
    esac ;;
  *) echo "usage: build-nodus-light-wasm.sh [release | test <folder outside web-wallet/>]" >&2; exit 2 ;;
esac

EMCC_REQUIRED_VERSION="6.0.10"
EMSDK="${EMSDK:-$HOME/emsdk}"
EMCC_BIN="${EMCC_BIN:-$EMSDK/upstream/emscripten/emcc}"
OPENSSL_WASM_PREFIX="${OPENSSL_WASM_PREFIX:-$HOME/wasm-deps/openssl-3.0.15-wasm}"
SQLITE3_H="${SQLITE3_H:-/usr/include/sqlite3.h}"
ASYNCIFY_STACK=16384
INITIAL_MEMORY=16777216
MAXIMUM_MEMORY=268435456

if [ ! -x "$EMCC_BIN" ]; then
  echo "build-nodus-light-wasm: $EMCC_BIN not found (set EMSDK or EMCC_BIN)" >&2
  exit 2
fi
emcc_line="$("$EMCC_BIN" --version | head -1)"
echo "$emcc_line"
case "$emcc_line" in
  *" ${EMCC_REQUIRED_VERSION} "*) ;;
  *) echo "build-nodus-light-wasm: emcc ${EMCC_REQUIRED_VERSION} required (pinned toolchain), found: $emcc_line" >&2
     exit 2 ;;
esac
if [ ! -f "$OPENSSL_WASM_PREFIX/lib/libcrypto.a" ] || [ ! -f "$OPENSSL_WASM_PREFIX/include/openssl/evp.h" ]; then
  echo "build-nodus-light-wasm: OpenSSL wasm build missing under $OPENSSL_WASM_PREFIX (run scripts/build-openssl-wasm.sh)" >&2
  exit 2
fi
if [ ! -f "$SQLITE3_H" ]; then
  echo "build-nodus-light-wasm: $SQLITE3_H not found (set SQLITE3_H)" >&2
  exit 2
fi
command -v node >/dev/null || { echo "build-nodus-light-wasm: node is needed for the size report" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/inc"
cp "$SQLITE3_H" "$work/inc/sqlite3.h"

sources=(
  crypto/nodus-light-wasm.c
  # the light client (cometbft light/), its detector, verifier and block codec
  $root/shared/dnac/cmt_light_client.c
  $root/shared/dnac/cmt_light_detector.c
  $root/shared/dnac/cmt_light_verifier.c
  $root/shared/dnac/cmt_light_block.c
  # what they call: validator sets, commit verification, votes, blocks, the
  # proto codec, Merkle, time (shared/dnac/cmt_*; the same files the node and
  # nodus-light compile)
  $root/shared/dnac/cmt_validator_set.c
  $root/shared/dnac/cmt_validation.c
  $root/shared/dnac/cmt_vote.c
  $root/shared/dnac/cmt_block.c
  $root/shared/dnac/cmt_canonical.c
  $root/shared/dnac/cmt_part_set.c
  $root/shared/dnac/cmt_pb.c
  $root/shared/dnac/cmt_merkle.c
  $root/shared/dnac/cmt_time.c
  $root/shared/dnac/cmt_evidence.c
  # the nodus client library and its pinned light provider (the package (c1)
  # compile set of build-nodus-send-wasm.sh, browser branches)
  $root/nodus/src/client/nodus_light_provider.c
  $root/nodus/src/client/nodus_client.c
  $root/nodus/src/transport/nodus_tcp.c
  $root/nodus/src/server/nodus_inter_session.c
  $root/shared/dnac/cmt_p2p_secret.c
  $root/nodus/src/protocol/nodus_tier2.c
  $root/nodus/src/protocol/nodus_cbor.c
  $root/nodus/src/protocol/nodus_wire.c
  $root/nodus/src/kad/kad_client_wire.c
  $root/nodus/src/crypto/nodus_sign.c
  $root/nodus/src/crypto/nodus_identity.c
  $root/nodus/src/crypto/nodus_channel_crypto.c
  $root/nodus/src/nodus_log_shim.c
  # package L1: the wallet's own checks of a state proof and the pure decisions
  # of the trust root (nodus/CMakeLists.txt, target test_state_check), and what
  # nodus_state_check.c calls: the leaf and Merkle functions, the trie walk,
  # the ledger roots and the storage-set rule
  $root/nodus/src/client/nodus_light_root.c
  $root/nodus/src/client/nodus_state_check.c
  $root/dnac/src/ledger/merkle_verify.c
  $root/shared/evm/trie/evm_trie_proof.c
  $root/shared/evm/trie/evm_trie_full.c
  $root/shared/evm/trie/evm_trie.c
  $root/shared/evm/trie/evm_trie_rlp.c
  $root/shared/crypto/hash/keccak256.c
  $root/shared/dnac/ledger_roots_v2.c
  $root/nodus/src/storage/nodus_storage_assign.c
  $root/nodus/src/storage/nodus_storage_pure.c
  # shared crypto (qgp_platform_<os>.c is NOT linked: nodus-light-wasm.c
  # defines qgp_platform_random and qgp_secure_memzero)
  $root/shared/crypto/hash/qgp_sha3.c
  $root/shared/crypto/hash/hkdf_sha3.c
  $root/shared/crypto/utils/qgp_random.c
  $root/shared/crypto/utils/qgp_fingerprint.c
  $root/shared/crypto/sign/qgp_dilithium.c
  $root/shared/crypto/sign/dsa/sign.c
  $root/shared/crypto/sign/dsa/packing.c
  $root/shared/crypto/sign/dsa/polyvec.c
  $root/shared/crypto/sign/dsa/poly.c
  $root/shared/crypto/sign/dsa/ntt.c
  $root/shared/crypto/sign/dsa/rounding.c
  $root/shared/crypto/sign/dsa/reduce.c
  $root/shared/crypto/sign/dsa/fips202.c
  $root/shared/crypto/sign/dsa/symmetric-shake.c
  # no qgp_kyber.c / kyber_r3_legacy.c: no round-3 Kyber code in a wallet
  # module (decision 2026-12-31-connect-mlkem-only.md); nodus_client.c and
  # nodus_identity.c are compiled with -DQGP_NO_KYBER_R3 and no_round3_symbols
  # checks the objects.
  $root/shared/crypto/enc/qgp_mlkem.c
  $root/shared/crypto/enc/kem/cbd.c
  $root/shared/crypto/enc/kem/fips202.c
  $root/shared/crypto/enc/kem/indcpa.c
  $root/shared/crypto/enc/kem/kem.c
  $root/shared/crypto/enc/kem/ntt.c
  $root/shared/crypto/enc/kem/poly.c
  $root/shared/crypto/enc/kem/polyvec.c
  $root/shared/crypto/enc/kem/reduce.c
  $root/shared/crypto/enc/kem/symmetric-shake.c
  $root/shared/crypto/enc/kem/verify.c
)

# The exports: every EMSCRIPTEN_KEEPALIVE function of the module, and the
# glue's own malloc and free for the page's buffers. exports_test are inside
# #ifdef NODUS_LIGHT_TEST in crypto/nodus-light-wasm.c.
exports_common=(
  nl_res nl_io nl_set_chain nl_set_option
  nl_store_begin nl_store_block nl_store_record nl_store_info
  nl_add_session nl_sess_open nl_sess_close nl_sess_close_all nl_sess_info
  nl_sess_count nl_sess_fp nl_test_node
  nl_root_mode nl_probe_tip nl_probe_block nl_tally_reset nl_tally_add
  nl_tally_take
  nl_client_open nl_client_free nl_set_readonly nl_trusted nl_stored_block_time nl_valset_pins
  nl_try_clear nl_step
  nl_proof_read nl_proof_free nl_proof_verify nl_proof_coins nl_proof_name
  nl_refresh_list nl_refresh_drop nl_list_count nl_list_ptr nl_list_info nl_settings_count
  nl_settings_ptr nl_settings_at nl_node_addrs nl_addrs_ptr
  nl_stat nl_reset
  malloc free
)
exports_test=(nl_test_allow_local nl_add_scripted nl_script)

join_exports() {
  local o="" name
  for name in "$@"; do o="${o:+$o,}\"_$name\""; done
  printf '[%s]' "$o"
}

# The two lists above must name exactly what the C file exports: a function
# left out of them would be dead in the module, one the file does not have
# would fail the link far from its cause.
check_exports() {
  local declared listed
  declared="$(grep -oE 'EMSCRIPTEN_KEEPALIVE[[:space:]]+[A-Za-z_0-9 \*]*[[:space:]\*]nl_[a-z_0-9]+\(' crypto/nodus-light-wasm.c \
                | grep -oE 'nl_[a-z_0-9]+' | sort)"
  listed="$(printf '%s\n' "${exports_common[@]}" "${exports_test[@]}" | grep '^nl_' | sort)"
  if [ "$declared" != "$listed" ]; then
    echo "build-nodus-light-wasm: the export lists differ from crypto/nodus-light-wasm.c:" >&2
    diff <(printf '%s\n' "$declared") <(printf '%s\n' "$listed") >&2 || true
    exit 1
  fi
}
check_exports

# The shipped objects carry no test entry. The symbol table goes to a file
# first (piping emnm into grep -q under pipefail would fail on SIGPIPE, not on
# absence); nl_step must be in it or the table was not read.
no_test_entries() {
  local syms="$work/symbols" names found
  "$(dirname "$EMCC_BIN")/emnm" "$@" > "$syms"
  grep -qE ' T nl_step$' "$syms" || {
    echo "build-nodus-light-wasm: the symbols of the shipped objects could not be read" >&2; exit 1; }
  names="$(IFS='|'; echo "${exports_test[*]}|test_light_block|nl_file_len_js|nl_file_copy_js")"
  if found="$(grep -E " ($names)\$" "$syms")"; then
    echo "build-nodus-light-wasm: a test entry is in the shipped objects:" >&2
    echo "$found" >&2; exit 1
  fi
}

# The shipped objects define or reference no round-3 Kyber symbol
# (qgp_kem1024_* or kyber_r3_*). Reads the table no_test_entries wrote
# ($work/symbols; nl_step must be in it, or the table was not read).
no_round3_symbols() {
  local syms="$work/symbols" found
  grep -qE ' T nl_step$' "$syms" || {
    echo "build-nodus-light-wasm: the symbols of the shipped objects could not be read" >&2; exit 1; }
  if found="$(grep -E ' (qgp_kem1024_|kyber_r3_)[A-Za-z0-9_]*$' "$syms")"; then
    echo "build-nodus-light-wasm: a round-3 Kyber symbol is in the shipped objects:" >&2
    echo "$found" >&2; exit 1
  fi
}

echo "sources compiled (${#sources[@]}):"
for src in "${sources[@]}"; do echo "  $src"; done

# compile <define> -> objects in $work/obj-<define>
compile_all() {
  local define="$1" objdir="$work/obj-$1" src obj
  mkdir -p "$objdir"
  objects=()
  for src in "${sources[@]}"; do
    obj="$objdir/$(echo "$src" | tr '/.' '__').o"
    local extra=()
    # shared/crypto/utils/qgp_fingerprint.c sizes a digit table without its
    # NUL on purpose; silenced for that one file only (as the send build).
    case "$src" in */qgp_fingerprint.c) extra=(-Wno-unterminated-string-initialization) ;; esac
    # CMT_SOFTWARE_VERSION: shared/dnac/cmt_state.h (reached through
    # nodus_storage_assign.h -> nodus_storage_pure.h -> the witness store
    # headers) requires the build to name the software; this module writes no
    # state file, the name is the module's.
    "$EMCC_BIN" -c -O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Werror \
      "${extra[@]}" -D"$define" -DQGP_NO_KYBER_R3 -DCMT_SOFTWARE_VERSION='"nodus-light-wasm"' \
      -I$root/nodus/include -I$root/nodus/src -I$root/shared -I$root/dnac/include \
      -I"$work/inc" -I"$OPENSSL_WASM_PREFIX/include" \
      "$src" -o "$obj"
    objects+=("$obj")
  done
}

# link <environment> <output .js|.mjs> <exports...>   (uses $objects)
link() {
  local env="$1" output="$2"; shift 2
  "$EMCC_BIN" -O2 -Werror "${objects[@]}" \
    "$OPENSSL_WASM_PREFIX/lib/libcrypto.a" \
    --no-entry \
    -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=createNodusLightWasm \
    -sENVIRONMENT="$env" \
    -sASYNCIFY=1 -sASYNCIFY_STACK_SIZE=$ASYNCIFY_STACK \
    -sSTACK_SIZE=1048576 -sINITIAL_MEMORY=$INITIAL_MEMORY \
    -sALLOW_MEMORY_GROWTH=1 -sMAXIMUM_MEMORY=$MAXIMUM_MEMORY \
    -sWEBSOCKET_URL=wss:// -sWEBSOCKET_SUBPROTOCOL=binary \
    -sEXPORTED_FUNCTIONS="$(join_exports "$@")" \
    -sEXPORTED_RUNTIME_METHODS='["ccall","cwrap","UTF8ToString","HEAPU8","HEAPU32","HEAPF64","abort"]' \
    -o "$output"
}

sizes() {
  node --input-type=module -e '
import { readFileSync } from "node:fs";
import { gzipSync, brotliCompressSync, constants } from "node:zlib";
for (const f of process.argv.slice(1)) {
  const b = readFileSync(f);
  const gz = gzipSync(b, { level: 9 }).length;
  const br = brotliCompressSync(b, { params: { [constants.BROTLI_PARAM_QUALITY]: 11,
    [constants.BROTLI_PARAM_SIZE_HINT]: b.length } }).length;
  console.log(`${f}  raw ${b.length}  gzip-9 ${gz}  brotli-11 ${br}`);
}' "$@"
}

if [ "$mode" = release ]; then
  compile_all NODUS_LIGHT_RELEASE
  no_test_entries "${objects[@]}"
  no_round3_symbols
  # emcc names the .wasm after the output's base name and the glue loads it by
  # that name: link as light.js (glue + light.wasm) in the work folder, then
  # install the glue as light-module.js, which src/nodus/light.js imports.
  link web "$work/light.js" "${exports_common[@]}"
  mkdir -p src/nodus
  cp "$work/light.js" src/nodus/light-module.js
  cp "$work/light.wasm" src/nodus/light.wasm
  chmod 644 src/nodus/light-module.js src/nodus/light.wasm
  echo "asyncify buffer $ASYNCIFY_STACK bytes; memory initial $INITIAL_MEMORY, maximum $MAXIMUM_MEMORY, C stack 1048576"
  sha256sum src/nodus/light.wasm src/nodus/light-module.js
  sizes src/nodus/light.wasm src/nodus/light-module.js
else
  compile_all NODUS_LIGHT_TEST
  mkdir -p "$out/web" "$out/node"
  link web  "$out/web/nodus-light.js" "${exports_common[@]}" "${exports_test[@]}"
  link node "$out/node/nodus-light-node.mjs" "${exports_common[@]}" "${exports_test[@]}"
  chmod 644 "$out"/web/nodus-light.* "$out"/node/nodus-light-node.*
  printf '{"emcc":"%s","build":"NODUS_LIGHT_TEST","asyncify_stack_bytes":%s,"initial_memory_bytes":%s,"maximum_memory_bytes":%s,"sources":%s}\n' \
    "$emcc_line" "$ASYNCIFY_STACK" "$INITIAL_MEMORY" "$MAXIMUM_MEMORY" "${#sources[@]}" > "$out/build-info.json"
  sizes "$out"/web/nodus-light.wasm "$out"/web/nodus-light.js \
        "$out"/node/nodus-light-node.wasm "$out"/node/nodus-light-node.mjs
  ls -l "$out/web" "$out/node"
fi
