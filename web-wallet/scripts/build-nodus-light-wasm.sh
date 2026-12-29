#!/usr/bin/env bash
# The NODUS light module, TRIAL build (package M0 of docs/plans/2026-12-29-
# wallet-node-list-plan.md 12): the light client of the C tree
# (shared/dnac/cmt_light_*, unchanged) and the pinned session provider as a
# WebAssembly module of its own, crypto/nodus-light-wasm.c. Nothing loads it;
# test/measure-light.mjs measures it (plan 6.6 M1 to M5).
#
# Usage:
#   build-nodus-light-wasm.sh <output folder>
#     writes, into <output folder>:
#       web/nodus-light.js + web/nodus-light.wasm        for a page (ES module
#                                                        factory createNodusLightWasm)
#       node/nodus-light-node.mjs + node/nodus-light-node.wasm   for node
#     It NEVER writes under web-wallet/ (a folder inside it is refused, so a
#     trial module cannot land in src/ and be bundled by accident), and it
#     never writes into src/. It prints the raw, gzip -9 and brotli (quality
#     11) sizes of every .wasm and .js, and the list of compiled sources.
#   Environment (as build-nodus-send-wasm.sh):
#     EMSDK (default ~/emsdk) or EMCC_BIN; OPENSSL_WASM_PREFIX (default
#     ~/wasm-deps/openssl-3.0.15-wasm); SQLITE3_H (default
#     /usr/include/sqlite3.h, a declarations-only header nodus/nodus.h pulls
#     in; no sqlite code is compiled or linked).
#     NODUS_LIGHT_ASYNCIFY_STACK (default 262144): the Asyncify buffer of the
#       TRIAL build, in bytes. The shipped send module uses 16384
#       (build-nodus-send-wasm.sh, ASYNCIFY_STACK). A buffer overflow traps
#       and gives no number, so the trial buffer is far above it and M2
#       READS how much of it the deepest waits use.
#     NODUS_LIGHT_MAXIMUM_MEMORY (default 536870912): the memory ceiling of
#       the trial. The shipped send module's is 268435456 (256 MB); the
#       trial's is higher so that a peak above 256 MB is MEASURED and not an
#       allocation failure. INITIAL_MEMORY (64 MiB) and the C stack (1 MiB)
#       are the send module's values.
#
# Toolchain: Emscripten 6.0.10 exactly (the version the linked OpenSSL
# archive is built with), compiled with the send module's warning flags and
# -Werror. Warnings are errors; qgp_fingerprint.c gets the one exception
# build-nodus-send-wasm.sh gives it.
#
# What it compiles: the sources the module needs and no more — the light
# client and detector, the verifier, the block codec, the validator set and
# the vote code they call, the nodus client library (the pinned session and
# the light block call) with its crypto (ML-DSA-87, ML-KEM-1024, SHA3,
# AES-GCM through the OpenSSL archive). NOT in it: the SQLite light store
# (the module has its own table of store functions), the SPEND builders, the
# Messages core, json-c.
# Run nothing here that is built: this script only builds.
set -euo pipefail
cd "$(dirname "$0")/.."            # web-wallet/
root=..
wallet_dir="$(pwd -P)"

if [ "$#" -ne 1 ] || [ -z "${1:-}" ]; then
  echo "usage: build-nodus-light-wasm.sh <output folder (outside web-wallet/)>" >&2
  exit 2
fi
out_arg="$1"
mkdir -p "$out_arg"
out="$(cd "$out_arg" && pwd -P)"
case "$out" in
  "$wallet_dir"|"$wallet_dir"/*)
    echo "build-nodus-light-wasm: the output folder must be outside web-wallet/ ($out)" >&2
    exit 2 ;;
esac

EMCC_REQUIRED_VERSION="6.0.10"
EMSDK="${EMSDK:-$HOME/emsdk}"
EMCC_BIN="${EMCC_BIN:-$EMSDK/upstream/emscripten/emcc}"
OPENSSL_WASM_PREFIX="${OPENSSL_WASM_PREFIX:-$HOME/wasm-deps/openssl-3.0.15-wasm}"
SQLITE3_H="${SQLITE3_H:-/usr/include/sqlite3.h}"
ASYNCIFY_STACK="${NODUS_LIGHT_ASYNCIFY_STACK:-262144}"
MAXIMUM_MEMORY="${NODUS_LIGHT_MAXIMUM_MEMORY:-536870912}"
case "$ASYNCIFY_STACK$MAXIMUM_MEMORY" in
  *[!0-9]*|"") echo "build-nodus-light-wasm: NODUS_LIGHT_ASYNCIFY_STACK and NODUS_LIGHT_MAXIMUM_MEMORY are whole numbers of bytes" >&2; exit 2 ;;
esac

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
mkdir -p "$work/inc" "$work/obj"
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
  $root/shared/crypto/enc/qgp_kyber.c
  $root/shared/crypto/enc/kyber_r3_legacy.c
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

exports=(
  nl_init nl_io nl_set_chain nl_set_option nl_set_waits nl_add_session
  nl_add_memory nl_mem_set_tip nl_connect nl_root_auto nl_root_height
  nl_start nl_update nl_trusted_height nl_trusted_hash nl_error_name
  nl_error_field nl_verify_prepare nl_verify_run nl_counter
  nl_reset_counters nl_probe_read nl_probe_reset nl_stack_paint nl_reset
  nl_idb_drop
  # the glue's own malloc and free, for the page's buffers
  malloc free
)

join_exports() {
  local o="" name
  for name in "$@"; do o="${o:+$o,}\"_$name\""; done
  printf '[%s]' "$o"
}

echo "sources compiled (${#sources[@]}):"
objects=()
for src in "${sources[@]}"; do
  echo "  $src"
  obj="$work/obj/$(echo "$src" | tr '/.' '__').o"
  extra=()
  # shared/crypto/utils/qgp_fingerprint.c sizes a digit table without its
  # NUL on purpose; silenced for that one file only (as the send build).
  case "$src" in */qgp_fingerprint.c) extra=(-Wno-unterminated-string-initialization) ;; esac
  "$EMCC_BIN" -c -O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Werror \
    "${extra[@]}" \
    -I$root/nodus/include -I$root/nodus/src -I$root/shared -I$root/dnac/include \
    -I"$work/inc" -I"$OPENSSL_WASM_PREFIX/include" \
    "$src" -o "$obj"
  objects+=("$obj")
done

# build <environment> <output .js|.mjs>
link() {
  local env="$1" output="$2"
  "$EMCC_BIN" -O2 -Werror "${objects[@]}" \
    "$OPENSSL_WASM_PREFIX/lib/libcrypto.a" \
    --no-entry \
    -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=createNodusLightWasm \
    -sENVIRONMENT="$env" \
    -sASYNCIFY=1 -sASYNCIFY_STACK_SIZE="$ASYNCIFY_STACK" \
    -sSTACK_SIZE=1048576 -sINITIAL_MEMORY=67108864 \
    -sALLOW_MEMORY_GROWTH=1 -sMAXIMUM_MEMORY="$MAXIMUM_MEMORY" \
    -sWEBSOCKET_URL=wss:// -sWEBSOCKET_SUBPROTOCOL=binary \
    -sEXPORTED_FUNCTIONS="$(join_exports "${exports[@]}")" \
    -sEXPORTED_RUNTIME_METHODS='["ccall","cwrap","UTF8ToString","HEAPU8","HEAPU32","abort"]' \
    -o "$output"
}

mkdir -p "$out/web" "$out/node"
link web "$out/web/nodus-light.js"
link node "$out/node/nodus-light-node.mjs"
chmod 644 "$out"/web/nodus-light.* "$out"/node/nodus-light-node.*

echo "asyncify buffer of this trial build: $ASYNCIFY_STACK bytes (send module: 16384)"
echo "memory: initial 67108864, maximum $MAXIMUM_MEMORY, C stack 1048576"
# what measure-light.mjs reads about the build it measures
printf '{"emcc":"%s","asyncify_stack_bytes":%s,"initial_memory_bytes":67108864,"maximum_memory_bytes":%s,"c_stack_bytes":1048576,"sources":%s}\n' \
  "$emcc_line" "$ASYNCIFY_STACK" "$MAXIMUM_MEMORY" "${#sources[@]}" > "$out/build-info.json"
# raw / gzip -9 / brotli (quality 11), one line per file, by node's zlib
node --input-type=module -e '
import { readFileSync } from "node:fs";
import { gzipSync, brotliCompressSync, constants } from "node:zlib";
for (const f of process.argv.slice(1)) {
  const b = readFileSync(f);
  const gz = gzipSync(b, { level: 9 }).length;
  const br = brotliCompressSync(b, { params: { [constants.BROTLI_PARAM_QUALITY]: 11,
    [constants.BROTLI_PARAM_SIZE_HINT]: b.length } }).length;
  console.log(`${f}  raw ${b.length}  gzip-9 ${gz}  brotli-11 ${br}`);
}' "$out"/web/nodus-light.wasm "$out"/web/nodus-light.js \
  "$out"/node/nodus-light-node.wasm "$out"/node/nodus-light-node.mjs
ls -l "$out/web" "$out/node"
