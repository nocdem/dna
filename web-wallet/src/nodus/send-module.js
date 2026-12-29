// The NODUS send module — package (c3) of
// docs/plans/2026-09-25-web-wallet-nodus-send-design.md (§0a.3 "(c3)", §1.3):
// the nodus tier-2 client + the shared SPEND builder, compiled from C
// (crypto/nodus-send-wasm.c, scripts/build-nodus-send-wasm.sh) into
// ./send.wasm with its Emscripten glue ./send.js. This file adapts that
// module to the contract written at the top of ./client.js.
//
// NETWORK SETTINGS — `NODUS_SEND_NETWORK` below. The module accepts a server
// only if its ML-DSA-87 key is in `pins` (nodus_client_config_t
// pinned_server_fps, fail-closed, ML-KEM-1024 only), and a session only if
// the node reports `chainId` (dnac_supply chain_id32). These values belong to
// the wallet build (design §3 A3 / §5 items 6 and 17: "zincir kimliği ve
// checkpoint listesi derlemeye gömülür"; the site is the code's root of
// trust, §5 item 6). The testnet values are below (operator, 2026-09-30:
// open the wallet so it can be tested). With `null` instead,
// `nodusSendModuleFactory` is `null` and NODUS stays receive-only — no
// placeholder network is ever shipped.
//
//   {
//     chainId:   64 lowercase hex — the v3 chain id (32 bytes)
//     scheme:    'wss' (production: Caddy TLS on each node, design §1.1) or
//                'ws' (ONLY with every host 127.0.0.1: the localhost harness)
//     endpoints: [{ host: IPv4 dotted quad, port: 1..65535 }], 1..8
//                (nodus.h NODUS_CLIENT_MAX_SERVERS); tried round-robin from
//                a random start (rotateNodusEndpoints below)
//     pins:      [128 lowercase hex] — SHA3-512 of each accepted server's
//                ML-DSA-87 public key; 1..64 (nodus-send-wasm.c NSW_MAX_PINS)
//   }
//
// Amounts and heights cross into C as decimal strings and come back as
// decimal strings (RT1 L4 F10); nothing here converts them to Number.
import { debugLog, errorFields, logWebSocketsFor, stopwatch } from '../debug-log.js';
const HEX64 = /^[0-9a-f]{64}$/, HEX128 = /^[0-9a-f]{128}$/, RAW = /^(0|[1-9]\d{0,19})$/;
// NODUS itself in a send's asset identity: the all-zero token id.
const NATIVE_TOKEN_ID = '0'.repeat(128);
const OCTET = '(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4 = new RegExp(`^${OCTET}(\\.${OCTET}){3}$`);
export const NODUS_SEND_MAX_ENDPOINTS = 8;   // nodus/include/nodus/nodus.h NODUS_CLIENT_MAX_SERVERS
export const NODUS_SEND_MAX_PINS = 64;       // crypto/nodus-send-wasm.c NSW_MAX_PINS
// nodus/include/nodus/nodus_types.h NODUS_DNAC_MAX_UTXO_RESULTS: the coins of one listing, all of which may be candidates of one
// payment (the module picks at most 15 of them). test/nodus-coin-limit.test.js compares the two.
export const NODUS_SEND_MAX_COINS = 1000;
const MAX_COINS = NODUS_SEND_MAX_COINS;
const ADDR_HISTORY_MAX_LIMIT = 100;          // nodus/include/nodus/nodus.h NODUS_DNAC_ADDR_HISTORY_MAX_LIMIT
// The staking ops and their SYSTEM runtime_op (nodus_witness_runtime.h
// DNA_SYSRULE_STAKE / _DELEGATE / _UNDELEGATE).
const STAKE_OPS = Object.freeze({ stake: 1, delegate: 2, undelegate: 4 });
// HF-6 (design docs/plans/2026-10-12-connect-hf6-screens-design.md): the
// generation-4 envelope ops and their SYSTEM runtime_op (nodus_v2_stake.h
// NODUS_V2_STAKE_OP_STAKE / _STORAGE_REGISTER / _STORAGE_EXIT / _UNSTAKE),
// and the node-consent op each screen expects (valbind_wire.h
// DNA_VALBIND_OP_*; STORAGE_EXIT and UNSTAKE carry no consent). No ROTATE
// (op 10, consent op 2): removed from HF-6 by the khan (decision
// 2026-10-13-kurultay-18-summary.md item 1) — a witness moves to a new key
// by UNSTAKE and a new STAKE.
const HF6_OPS = Object.freeze({ stake: 1, storageRegister: 7, storageExit: 8, unstake: 3 });
const HF6_CONSENT_OPS = Object.freeze({ stake: 1, storageRegister: 3 });
// The pasted consent: line ends made '\n', surrounding blank space dropped,
// one final '\n' (nodus_v2_stake.h's container ends every line with '\n';
// a pasted text often lacks the last one). Nothing else is changed: the
// module parses the result strictly and verifies the node's signature.
// The module refuses more than NSW_CONSENT_TEXT_MAX (16384) bytes, but a
// ccall string is copied onto the module's 1 MiB C stack BEFORE the C code
// runs, so a longer paste is refused here, before any call (HF-6 Connect
// red-team round 1, Astra F2; the class of BUGS W-15).
const CONSENT_TEXT_MAX = 16384;
const consentText = text => {
  if (typeof text !== 'string') throw new Error('Paste the consent the node printed.');
  const out = `${text.replace(/\r\n?/g, '\n').trim()}\n`;
  if (new TextEncoder().encode(out).length > CONSENT_TEXT_MAX) throw new Error('This is not a consent from a Nodus node: it is too long.');
  return out;
};
// Shared vaults (nodus-send-wasm.c "VAULTS"): at most 7 members
// (shared/dnac/msig_wire.h DNA_MSIG_MAX_N), a vault code is 18 + N × 2592
// bytes, 64 coins of the node's member query (NSW_MS_MAX_COINS), 15 approvals
// (NODUS_RT_AUTH_MAX_SIGNERS), a request's envelope part at most 64 KiB
// (NSW_MS_PREFIX_MAX).
// VAULT_MAX_APPROVAL_ATTEMPTS: approval texts handed in for one check (src/
// vaults/core.js: at most 8 per member, newest first, 7 members + own).
const VAULT_MAX_MEMBERS = 7, VAULT_MAX_COINS = 64, VAULT_MAX_APPROVAL_ATTEMPTS = 64, VAULT_ENV_MAX = 65536;
// nsw_msig_coins / nsw_msig_history: the node does not have the member query
// (nodus-send-wasm.c NSW_MS_UNSUPPORTED) — thrown as an Error with
// code 'unsupported' (src/vaults/core.js VAULT_UNSUPPORTED reads it).
const VAULT_RC_UNSUPPORTED = 2;
const VAULT_CODE = /^4e44532e4d5349472e7631(00){5}[0-9a-f]{4}([0-9a-f]{5184}){2,7}$/;

// Nodus testnet (chain born 2026-09-30, the final pre-testnet genesis). The
// chain id was read from the live genesis document; each pin is the node's
// identity/nodus.fp, re-derived as SHA3-512(nodus.pk) on every node. Six
// nodes run the WebSocket entry (Caddy TLS on 443 with an IP certificate ->
// ws_port 4005, nodus/docs/DEPLOY_RUNBOOK.md §2.4); all seven validator keys
// are pinned.
// >>> generated from shared/networks/nodus-testnet.json by scripts/gen-networks.mjs; do not edit by hand
export const NODUS_SEND_NETWORK = {
  chainId: 'a48d1a785500a1cdecd739ecd53ef0e95b1dc4a7a300f49176a7fa25ae176114',
  scheme: 'wss',
  // The entries that run the WebSocket entry (Caddy TLS on 443). Each attempt
  // takes three addresses with their own keys out of these and out of the
  // learned nodes (src/nodus/node-book.js); this list is the built-in part.
  endpoints: [
    { host: '164.68.116.180', port: 443 },   // EU-5
    { host: '154.38.182.161', port: 443 },   // US-1
    { host: '161.97.85.25', port: 443 },   // EU-1
    { host: '156.67.24.125', port: 443 },   // EU-2
    { host: '156.67.25.251', port: 443 },   // EU-3
    { host: '164.68.105.227', port: 443 },   // EU-4
  ],
  pins: [
    'a7b23e52f02af2d2f526d58c741bb405825af8e31d753dc670b9c94cc01d2401fc7ecb8ddbdc1f33fe0bda0a365580e905d5f23c1be51d38c3d6055f5faa5ae6', // EU-5
    '03499d1fae35f9e9aaf60a1c3f18d8c7d1ffa49f2c65bd4b6a531bdf8ef92c21c90bf5e64f29fb0b9f689ac20e7dc9df418784c788ffc43c735c9b38253038e0', // US-1
    'fd429639366cbc41d98db7603d51166ed5542d2d161cf69ff1ab6dbe80176197dca892177f95cdb4757073531588bf63c7d3b91f6f016e0035272068de74b35c', // EU-1
    '16af3eaa620ab5d239ca63abd01943c7b1a8580a3c0204ec8a093bf7992c79df073b8ac0cacb4f01d6155fff97ef85a908dae4a044f70c1d523da1f43ce09dd7', // EU-2
    '04cdf00b3c37782b7df02fc0f71ba3b74893a60cbb800369d9ee6e97c46dd3edaf31ddf6cb29798c6e8e603d4c0dbb18e24f9d8f30c7adaeefad078f2225a659', // EU-3
    '681c12a60cae6956d1c7a1b8c75b08594961888e0d8319882fee4c94ce77b55fd7c1daee065caaacee6c28fb4f69226d1bca716a7be34e831604c88c4cbc6298', // EU-4
    '6573f74c177c9d97ba784e9607b487125f973f71026931e522051d9ba6fe713a3dcadce98d4ad2e6eb854c56f6717918fbc1691b39b7adb15cc577b138213466', // EU-6
  ],
};

// The built-in nodes as the node book reads them: every entry with its label,
// address, port, key and whether it runs a browser entry (port 443 for those that
// do; 4001, the client port, for the one that does not and is never dialled by a
// browser); the chain id; the clear number and examined height of the lock (plan
// 4.4); our owner addresses.
export const NODUS_BUILT_IN = Object.freeze({
  chainId: 'a48d1a785500a1cdecd739ecd53ef0e95b1dc4a7a300f49176a7fa25ae176114',
  clearNumber: 0,
  examinedHeight: 0,
  ownerAddresses: Object.freeze(['8eff7f418ab7a4432118ff99e21f2c3d1baf186200c148a3bba7d274499386ac970e267a9c9b3bbc05bfff1c62a72d63f72a555db780feeaaad4fb49ba9f7b89', '7a145ade5e99b16fbf04f23e590928a6cd21d1d38c39a8719924ec381b9d1b2123d999b4a7c6f459fe631f1595ae50a49c67918a870829b972eb2d95287ed2fd']),
  entries: Object.freeze([
    Object.freeze({ label: 'EU-5', host: '164.68.116.180', port: 443, pin: 'a7b23e52f02af2d2f526d58c741bb405825af8e31d753dc670b9c94cc01d2401fc7ecb8ddbdc1f33fe0bda0a365580e905d5f23c1be51d38c3d6055f5faa5ae6', web: true }),
    Object.freeze({ label: 'US-1', host: '154.38.182.161', port: 443, pin: '03499d1fae35f9e9aaf60a1c3f18d8c7d1ffa49f2c65bd4b6a531bdf8ef92c21c90bf5e64f29fb0b9f689ac20e7dc9df418784c788ffc43c735c9b38253038e0', web: true }),
    Object.freeze({ label: 'EU-1', host: '161.97.85.25', port: 443, pin: 'fd429639366cbc41d98db7603d51166ed5542d2d161cf69ff1ab6dbe80176197dca892177f95cdb4757073531588bf63c7d3b91f6f016e0035272068de74b35c', web: true }),
    Object.freeze({ label: 'EU-2', host: '156.67.24.125', port: 443, pin: '16af3eaa620ab5d239ca63abd01943c7b1a8580a3c0204ec8a093bf7992c79df073b8ac0cacb4f01d6155fff97ef85a908dae4a044f70c1d523da1f43ce09dd7', web: true }),
    Object.freeze({ label: 'EU-3', host: '156.67.25.251', port: 443, pin: '04cdf00b3c37782b7df02fc0f71ba3b74893a60cbb800369d9ee6e97c46dd3edaf31ddf6cb29798c6e8e603d4c0dbb18e24f9d8f30c7adaeefad078f2225a659', web: true }),
    Object.freeze({ label: 'EU-4', host: '164.68.105.227', port: 443, pin: '681c12a60cae6956d1c7a1b8c75b08594961888e0d8319882fee4c94ce77b55fd7c1daee065caaacee6c28fb4f69226d1bca716a7be34e831604c88c4cbc6298', web: true }),
    Object.freeze({ label: 'EU-6', host: '75.119.141.51', port: 4001, pin: '6573f74c177c9d97ba784e9607b487125f973f71026931e522051d9ba6fe713a3dcadce98d4ad2e6eb854c56f6717918fbc1691b39b7adb15cc577b138213466', web: false }),
  ]),
});
// <<< end of generated block

// GENESIS CLAIM DATA (0.1.26) — the allocation list the chain was born
// with, so the wallet can claim this wallet's allocation (nodus-cli
// `v2-claim` in the browser, crypto/nodus-send-wasm.c "GENESIS CLAIM"). No
// node RPC serves a manifest, a leaf list or a proof, so they belong to the
// wallet build next to the pinned chain id. The module trusts none of it:
// the manifest must decode strictly and re-hash to `manifestHash`, and the
// leaves must rebuild the snapshot root the manifest commits; otherwise
// claiming is refused (sending is unaffected).
//
//   {
//     manifest:     lowercase hex — the genesis manifest's canonical bytes
//                   (shared/dnac/manifest_wire.h "GenesisManifest v1")
//     manifestHash: 128 lowercase hex — dna_gman_hash of those bytes
//     leaves:       [{ sourceId: 2..256 lowercase hex (1..128 bytes),
//                      destBinding: 128 lowercase hex (SHA3-512 of the
//                      owner's ML-DSA-87 public key = its Nodus address),
//                      amount: raw decimal >= 1 }], 1..256
//                   (nodus-send-wasm.c NSW_CLAIM_MAX_LEAVES)
//   }
//
// Testnet values: the manifest bytes as stored in v2_manifests (read on two
// nodes, identical), its hash as the node stores it, and the single leaf of
// the genesis config the chain was born from — the Founder allocation,
// 50,000,000 NODUS (5,000,000,000,000,000 raw).
export const NODUS_CLAIM_MAX_LEAVES = 256;   // crypto/nodus-send-wasm.c NSW_CLAIM_MAX_LEAVES
const NODUS_CLAIM_MANIFEST_MAX = 8192;       // crypto/nodus-send-wasm.c NSW_CLAIM_MANIFEST_MAX
export const NODUS_CLAIM_DATA = {
  manifest: '00000001016345785d8a0000000200000000464bc4ea942d2a4de370068ad2759ecc8d9942345b6c21dc630bf986984c24a331055cdb8ca592acabcccad7ceff8b20cda772a0422c9240028e585f64a570d300000001382404d80cc70a0c8087e999e33f4640b218a2b3d4120b4bc6828d55dd7aafcb31826de220bd2ece2dfdca81d4e61891d1bd8469423db0f058d1c8ce4b2e4b6c010000000100000001004000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e4e44532e47454e455349532e76310040de43bdfad6600bf5304afe6d6da4b55d20008704ecff4e32ccca43da78b8e7ca14164ad9f8a1a34d5f52ad193de0a49960e27148a53a5e0dd45a6363840c5a915e46f68b7108271d2f6b4d432ba4c9ab1098028068c1350e65480cd3453eb415fac7f92305d3af9a561e540421c6b6b3d99bad293f4c87a51f6e0c8fe9147a7d0000000000000001000000000000000100000000000000010100000000000000000011c37937e080000000000000000000ffffffffffffffff010101',
  manifestHash: '1807f972ba232b6822a0a2a622376a208b5730f10ad5099eb079d469713a17c2589b52fc069b6a67003de06ed78d027f17200377bb6136944594fe1ca431b4b8',
  leaves: [
    { // Founder
      sourceId: '0'.repeat(127) + '1',
      destBinding: '7a145ade5e99b16fbf04f23e590928a6cd21d1d38c39a8719924ec381b9d1b2123d999b4a7c6f459fe631f1595ae50a49c67918a870829b972eb2d95287ed2fd',
      amount: '5000000000000000',
    },
  ],
};

// SMART CONTRACTS (the EVM domain, design docs/plans/2026-10-04-nodus-evm-chain-
// integration-design.md rev 3 §2) — the EVM leg's ruleset identity, which
// every envelope's call commitment binds (shared/dnac/env_wire.h
// "ruleset_hash is CONTEXTUAL"): the EVM generation's EVM runtime, version 2
// (Kurultay #9: the bridge refuses a sender with code; the address width is
// committed in the EVM_ACTIVE digest) and the digest the node's compiled
// table pins
// (nodus/src/witness/nodus_witness_runtime.h NODUS_RT_EVM_RULESET_VERSION_GEVM
// / NODUS_RT_EVM_RULESET_HASH_GEVM_INIT). The module refuses any other value
// (nsw_evm_net_set compares it with the bytes it was compiled with), so a
// stale copy here turns smart contracts off rather than signing for the wrong
// rules; `null` = smart contracts are not offered.
//
//   {
//     evmRulesetVersion: 1..2^32-1
//     evmRulesetHash:    128 lowercase hex — the EVM runtime's ruleset digest
//   }
//
// Building also needs the node to run the EVM generation (its pinned SYSTEM
// policy weighs CORE op 9 — nodus_ruleset_pins.h G3); ./client.js asks the
// node at unlock and offers nothing on a node that has not voted it in.
export const NODUS_EVM_NETWORK = Object.freeze({
  evmRulesetVersion: 2,
  evmRulesetHash: '6af8346d10c9ce5ced25b68e1ddd201be205e0d7d465e90412f78962206e775bf85f6c1d71d4cf3833148893977dc8126dfa01fcae2c83ca6a06d74c1bf4465f'
});

export function validateNodusEvmNetwork(evm) {
  const bad = what => new Error(`Smart-contract settings: ${what}.`);
  if (!evm || typeof evm !== 'object') throw bad('missing');
  const { evmRulesetVersion, evmRulesetHash } = evm;
  if (!Number.isInteger(evmRulesetVersion) || evmRulesetVersion < 1 || evmRulesetVersion > 0xffffffff) throw bad('evmRulesetVersion must be 1 to 4294967295');
  if (typeof evmRulesetHash !== 'string' || !HEX128.test(evmRulesetHash)) throw bad('evmRulesetHash must be 128 lowercase hex characters');
  return Object.freeze({ evmRulesetVersion, evmRulesetHash });
}

// The five EVM operations and their runtime_op (design §2;
// shared/dnac/evm_call_wire.h DNA_EVM_OP_*).
const EVM_OPS = Object.freeze({ call: 1, create: 2, deposit: 3, withdraw: 4, redeem: 5 });
// The §18 read methods (design rev 3 §18; ./client.js EVM_QUERY_METHODS).
const EVM_QUERY_NAMES = new Set(['evm_account', 'evm_code', 'evm_storage', 'evm_call', 'evm_estimate', 'evm_receipt', 'evm_logs', 'evm_ticket']);
const EVM_DATA_MAX = 1048576;          // nodus-send-wasm.c NSW_EVM_DATA_MAX
const EVM_INITCODE_MAX = 49152;        // evm_call_wire.h DNA_EVM_MAX_INITCODE (EIP-3860)

// A checked, frozen copy of claim data; throws on anything outside the
// shape documented above (the cryptographic checks are the module's).
export function validateNodusClaimData(data) {
  const bad = what => new Error(`Nodus claim data: ${what}.`);
  if (!data || typeof data !== 'object') throw bad('missing');
  const { manifest, manifestHash, leaves } = data;
  if (typeof manifest !== 'string' || !/^([0-9a-f]{2})+$/.test(manifest) || manifest.length > 2 * NODUS_CLAIM_MANIFEST_MAX) throw bad('manifest must be lowercase hex');
  if (typeof manifestHash !== 'string' || !HEX128.test(manifestHash)) throw bad('manifestHash must be 128 lowercase hex characters');
  if (!Array.isArray(leaves) || leaves.length < 1 || leaves.length > NODUS_CLAIM_MAX_LEAVES) throw bad(`1 to ${NODUS_CLAIM_MAX_LEAVES} leaves are required`);
  const list = leaves.map(leaf => {
    if (!leaf || typeof leaf.sourceId !== 'string' || !/^([0-9a-f]{2}){1,128}$/.test(leaf.sourceId) ||
        typeof leaf.destBinding !== 'string' || !HEX128.test(leaf.destBinding) ||
        typeof leaf.amount !== 'string' || !RAW.test(leaf.amount) || leaf.amount === '0' || BigInt(leaf.amount) >= 2n ** 64n) throw bad('a leaf is not { sourceId, destBinding, amount }');
    return Object.freeze({ sourceId: leaf.sourceId, destBinding: leaf.destBinding, amount: leaf.amount });
  });
  return Object.freeze({ manifest, manifestHash, leaves: Object.freeze(list) });
}

// A checked, frozen copy of a network settings object; throws on anything
// outside the shape documented above.
export function validateNodusSendNetwork(network) {
  const bad = what => new Error(`Nodus network settings: ${what}.`);
  if (!network || typeof network !== 'object') throw bad('missing');
  const { chainId, scheme, endpoints, pins } = network;
  if (typeof chainId !== 'string' || !HEX64.test(chainId)) throw bad('chainId must be 64 lowercase hex characters');
  if (scheme !== 'wss' && scheme !== 'ws') throw bad("scheme must be 'wss' or 'ws'");
  if (!Array.isArray(endpoints) || endpoints.length < 1 || endpoints.length > NODUS_SEND_MAX_ENDPOINTS) throw bad(`1 to ${NODUS_SEND_MAX_ENDPOINTS} endpoints are required`);
  const list = endpoints.map(endpoint => {
    if (!endpoint || typeof endpoint.host !== 'string' || !IPV4.test(endpoint.host) || !Number.isInteger(endpoint.port) || endpoint.port < 1 || endpoint.port > 65535) throw bad('an endpoint is not { host: IPv4, port }');
    return Object.freeze({ host: endpoint.host, port: endpoint.port });
  });
  // Plain ws:// carries the tier-2 session without TLS; the pinned PQ
  // handshake still protects it, but it is kept to the local harness.
  if (scheme === 'ws' && !list.every(endpoint => endpoint.host === '127.0.0.1')) throw bad("scheme 'ws' is allowed only for 127.0.0.1");
  if (!Array.isArray(pins) || pins.length < 1 || pins.length > NODUS_SEND_MAX_PINS || !pins.every(pin => typeof pin === 'string' && HEX128.test(pin)) || new Set(pins).size !== pins.length) throw bad(`1 to ${NODUS_SEND_MAX_PINS} distinct pins of 128 lowercase hex characters are required`);
  return Object.freeze({ chainId, scheme, endpoints: Object.freeze(list), pins: Object.freeze([...pins]) });
}

// The endpoint list starting at `start` and wrapping around: [e[s], e[s+1],
// …, e[n-1], e[0], …, e[s-1]]. The C client (nodus_client.c) always starts
// at its list's index 0, so the page rotates the list it hands over instead.
// Why: with a fixed order every page landed on the first node, and two
// devices of one account then shared a node (through node 0.25.4 the node
// kept one session per identity and the two evicted each other). A random
// start spreads page loads over the nodes; it is load spreading only —
// Math.random is enough, nothing here needs unpredictability.
export function rotateNodusEndpoints(endpoints, start) {
  const n = endpoints.length;
  if (!Number.isInteger(start) || start < 0 || start >= n) throw new Error('Invalid Nodus endpoint start index.');
  return [...endpoints.slice(start), ...endpoints.slice(0, start)];
}

export function randomNodusEndpointStart(count, random = Math.random) {
  if (!Number.isInteger(count) || count < 1) throw new Error('Invalid Nodus endpoint count.');
  return Math.min(count - 1, Math.floor(random() * count));
}

function raw(value, what) {
  if (typeof value !== 'string' || !RAW.test(value)) throw new Error(`Invalid ${what}.`);
  return value;
}

// The text of the keepalive that refuses to redial a learned node while the stored lock forbids it.
export const NODUS_LEARNED_LOCKED_TEXT = 'Nodes learned from the chain may not be used right now.';

// The addresses of one attempt, checked: 1..NODUS_SEND_MAX_ENDPOINTS of them, each an IPv4 address, a port and the
// ONE key accepted there, none twice. Returns frozen copies.
export function checkDialAddresses(addresses) {
  const bad = what => new Error(`Nodus addresses: ${what}.`);
  if (!Array.isArray(addresses) || addresses.length < 1 || addresses.length > NODUS_SEND_MAX_ENDPOINTS) throw bad(`1 to ${NODUS_SEND_MAX_ENDPOINTS} addresses are required`);
  const seen = new Set();
  return addresses.map(a => {
    if (!a || typeof a.host !== 'string' || !IPV4.test(a.host) || !Number.isInteger(a.port) || a.port < 1 || a.port > 65535) throw bad('an address is not { host: IPv4, port }');
    if (typeof a.pin !== 'string' || !HEX128.test(a.pin)) throw bad('a key is 128 lowercase hex characters');
    const key = `${a.host}:${a.port}`;
    if (seen.has(key)) throw bad('an address is listed twice');
    seen.add(key);
    return Object.freeze({ host: a.host, port: a.port, pin: a.pin, entry: a.entry === true });
  });
}

// WHERE THE ADDRESSES OF AN ATTEMPT COME FROM. The node book (src/nodus/node-book.js) registers itself here once a
// wallet is open; without it the attempt is made of the built-in browser entries alone, each with its own key (never
// every key at every address), in a random order, as the wallet always opened.
let dialSource = null;
export function setNodusDialSource(source) { dialSource = source ?? null; }
export function nodusDialSource() { return dialSource; }
// Three of the built-in browser entries at random: the load is spread, and three silent addresses cost 24 s of the
// 30 s of one attempt (4 s each for the connection and the handshake).
export function builtInAddresses(random = Math.random, count = 3) {
  const list = NODUS_BUILT_IN.entries.filter(e => e.web).map(e => ({ host: e.host, port: e.port, pin: e.pin, entry: true }));
  for (let i = list.length - 1; i > 0; i--) { const j = Math.min(i, Math.floor(random() * (i + 1))); [list[i], list[j]] = [list[j], list[i]]; }
  // each next one from another /16 network where one is left (the node book's rule), else the next in the draw
  const group = a => a.host.split('.').slice(0, 2).join('.');
  const chosen = [];
  while (chosen.length < count && list.length > 0) {
    const used = chosen.map(group);
    const at = list.findIndex(a => !used.includes(group(a)));
    chosen.push(list.splice(at >= 0 ? at : 0, 1)[0]);
  }
  return chosen;
}
const builtInSource = Object.freeze({ attempt: async () => builtInAddresses() });

// Instantiates the module and returns the object ./client.js expects.
// `loadGlue` exists for tests (a node build of the same C, see
// test/nodus-send-wasm.test.js); the wallet always uses ./send.js.
// `startIndex` too: the endpoint the rotated list starts at (default: a
// random one, randomNodusEndpointStart).
//
// `dial` (the wallet's way, src/nodus/node-book.js): the addresses of ONE
// connection attempt, each with the only key accepted there —
//   { addresses: [{ host, port, pin, entry }], source }
// `source` (optional) is what the node book gives: attempt() the addresses of
// the next attempt, noted({ addresses, connected }) what came of one, gate()
// whether learned nodes may be dialled now (the stored lock). Without `dial`
// the module is made as before: the endpoints of `network` in a rotation, and
// every key of `network.pins` accepted at every address (the SDK, the local
// harness).
export async function createNodusSendModule(network, { claim = null, evm = null, loadGlue = () => import('./send.js'), startIndex = null, dial = null } = {}) {
  const net = validateNodusSendNetwork(network);
  const endpoints = dial ? [] : rotateNodusEndpoints(net.endpoints, startIndex === null ? randomNodusEndpointStart(net.endpoints.length) : startIndex);
  let dialled = dial ? checkDialAddresses(dial.addresses) : [];
  // Smart-contract settings refused by the shape check leave smart
  // contracts off (evmError) and change nothing else.
  let evmNet = null, evmError = evm ? null : 'Smart contracts are not available on this network yet.';
  if (evm) { try { evmNet = validateNodusEvmNetwork(evm); } catch (error) { evmError = error.message; } }
  // Claim data refused by the shape check or by the module leaves claiming
  // off (claimError) and changes nothing else.
  let claimData = null, claimError = claim ? null : 'Claiming is not available in this wallet build.';
  if (claim) { try { claimData = validateNodusClaimData(claim); } catch (error) { claimError = error.message; } }
  const { default: createNodusSendWasm } = await loadGlue();
  // SOCKFS opens `${scheme}://<ip>:<port>/` with subprotocol "binary" (the
  // nodus WS entry echoes it, nodus_ws.c). Emscripten reads Module.websocket
  // (settings.js INCOMING_MODULE_JS_API 'websocket'; libsockfs.js url /
  // subprotocol).
  // printErr: the C client's stderr diagnostics go to the normal log, not console.error (operator 2026-10-29:
  // "Extension bu satırları normal günlüğe yönlendirsin."); the glue reads Module["printErr"].
  // Debug log: the module's sockets are opened through the global WebSocket (its glue takes only a url and a
  // subprotocol), so the connection and frame sizes of the configured endpoints are logged through a thin subclass
  // (debug-log.js logWebSocketsFor), never the frames' content.
  const logSockets = list => logWebSocketsFor(list.map(endpoint => `${net.scheme}://${endpoint.host}:${endpoint.port}/`));
  logSockets(dial ? dialled : endpoints);
  const M = await createNodusSendWasm({ websocket: { url: `${net.scheme}://`, subprotocol: 'binary' }, printErr: text => console.log(text) });
  // Every module call is one debug line: its nsw_* name, its kind and duration, and the failure (the module's own
  // error text is not logged: only whether it was the busy refusal). Arguments and results never are.
  const logged = (kind, name, run) => {
    const elapsed = stopwatch();
    try {
      const value = run();
      if (value && typeof value.then === 'function') {
        return value.then(result => { debugLog('nodus-module', kind, { name, ms: elapsed(), outcome: 'ok', rc: typeof result === 'number' ? result : undefined }); return result; },
          error => { debugLog('nodus-module', kind, { name, ms: elapsed(), ...errorFields(error) }); throw error; });
      }
      debugLog('nodus-module', kind, { name, ms: elapsed(), outcome: 'ok' });
      return value;
    } catch (error) { debugLog('nodus-module', kind, { name, ms: elapsed(), ...errorFields(error) }); throw error; }
  };
  const num = (name, types = [], args = []) => logged('call', name, () => M.ccall(name, 'number', types, args));
  const str = (name, types = [], args = []) => logged('call', name, () => M.ccall(name, 'string', types, args));
  const call = (name, types = [], args = []) => logged('async-call', name, () => M.ccall(name, 'number', types, args, { async: true }));
  // `busy` (web 0.1.119): the node answered RATE_LIMITED (nodus 0.26.1
  // client front door) — nothing was forwarded and the same request may be
  // made again; the text is the module's "network is busy" one. Read from
  // nsw_error_busy, never from the English text (isNodusBusy, ./client.js).
  const failure = () => {
    const error = new Error(str('nsw_error') || 'The Nodus send module failed.');
    if (num('nsw_error_busy') === 1) error.busy = true;
    // the node reports another price of a gas unit than the one the page proved (nsw_gas_refused): the page proves the
    // settings again once (src/adapters/nodus.js senderBasis)
    if (num('nsw_error_gas') === 1) error.gasMismatch = true;
    return error;
  };
  const check = rc => { if (rc !== 0) throw failure(); };

  check(num('nsw_net_reset'));
  check(num('nsw_net_set_chain', ['string'], [net.chainId]));
  // Hands the module the addresses of one attempt, each with ITS key only
  // (nsw_net_add_server): an address that a stranger names cannot be answered
  // by a node whose key was given for another address. Only while no client
  // exists (the module refuses otherwise).
  const setAddresses = list => {
    check(num('nsw_net_replace'));
    for (const a of list) check(num('nsw_net_add_server', ['string', 'number', 'string'], [a.host, a.port, a.pin]));
    dialled = list;
  };
  if (dial) {
    for (const a of dialled) check(num('nsw_net_add_server', ['string', 'number', 'string'], [a.host, a.port, a.pin]));
  } else {
    for (const endpoint of endpoints) check(num('nsw_net_add_endpoint', ['string', 'number'], [endpoint.host, endpoint.port]));
    for (const pin of net.pins) check(num('nsw_net_add_pin', ['string'], [pin]));
  }
  let attemptNumber = 0;
  // What came of one attempt, told to the node book: the addresses tried and the
  // key hash of the node that answered ('' when none did).
  const noteAttempt = connected => { try { dial?.source?.noted?.({ addresses: dialled, connected }); } catch { /* the book only records */ } };
  if (claimData) {
    try {
      check(num('nsw_claim_reset'));
      check(num('nsw_claim_set_manifest', ['string', 'string'], [claimData.manifest, claimData.manifestHash]));
      for (const leaf of claimData.leaves) check(num('nsw_claim_add_leaf', ['string', 'string', 'string'], [leaf.sourceId, leaf.destBinding, leaf.amount]));
      check(num('nsw_claim_seal'));
    } catch (error) { claimError = error.message; }
  }
  const claimReady = () => { if (claimError) throw new Error(claimError); };
  if (evmNet) {
    try { check(num('nsw_evm_net_set', ['string', 'string'], [String(evmNet.evmRulesetVersion), evmNet.evmRulesetHash])); }
    catch (error) { evmError = error.message; }
  }
  const evmReady = () => { if (evmError) throw new Error(evmError); };
  // The request of one EVM build (evmBuild / evmBuildOffline): checked, then
  // the coins, estimate, data, access list and effect ceilings written into
  // module memory (a bridge op gets no data and no access list: the module
  // refuses them). Returns the op's runtime_op.
  const evmRequest = ({ op, to, valueWei, gasLimit, nonce, data, accessList, amount, dest, ticketId, units, estimateUnits, estimateGas, effects, effectBytes, expiryHeight, coins }) => {
    const code = typeof op === 'string' && Object.hasOwn(EVM_OPS, op) ? EVM_OPS[op] : 0;
    if (!code) throw new Error('Unknown smart-contract action.');
    if (op === 'call' && (typeof to !== 'string' || !HEX64.test(to))) throw new Error('Enter a contract address: 64 characters, 0-9 and a-f.');
    if ((op === 'call' || op === 'create') && (typeof valueWei !== 'string' || !HEX64.test(valueWei))) throw new Error('Invalid value.');
    if ((op === 'withdraw' || op === 'redeem') && (typeof dest !== 'string' || !HEX128.test(dest))) throw new Error('Enter a Nodus address: 128 characters, 0-9 and a-f.');
    if (op === 'redeem' && (typeof ticketId !== 'string' || !HEX128.test(ticketId))) throw new Error('Invalid withdrawal ticket.');
    if (!(data instanceof Uint8Array) || data.length > (op === 'create' ? EVM_INITCODE_MAX : EVM_DATA_MAX)) throw new Error('The contract data is too large.');
    if (!Array.isArray(accessList)) throw new Error('Invalid access list.');
    if (!Number.isInteger(effects) || !Number.isInteger(effectBytes)) throw new Error('Invalid effect ceiling.');
    raw(gasLimit, 'gas limit'); raw(nonce, 'nonce'); raw(amount, 'amount'); raw(units, 'resource ceiling'); raw(expiryHeight, 'validity height');
    raw(estimateUnits, 'estimate'); raw(estimateGas, 'estimate');
    loadCoins(coins);
    check(num('nsw_evm_set_estimate', ['string', 'string'], [estimateUnits, estimateGas]));
    num('nsw_evm_access_reset');
    if (data.length) {
      const at = num('nsw_evm_data_alloc', ['number'], [data.length]);
      if (!at) throw new Error('Out of memory.');
      M.HEAPU8.set(data, at);
    } else {
      num('nsw_evm_data_alloc', ['number'], [0]);
    }
    for (const entry of accessList) {
      if (!entry || typeof entry.address !== 'string' || !HEX64.test(entry.address) || !Array.isArray(entry.storageKeys) || !entry.storageKeys.every(k => typeof k === 'string' && HEX64.test(k))) throw new Error('Invalid access list.');
      check(num('nsw_evm_access_add', ['string', 'string'], [entry.address, entry.storageKeys.join('')]));
    }
    check(num('nsw_evm_set_decl', ['number', 'number'], [effects, effectBytes]));
    return code;
  };
  // The coins the last build of any kind creates and the refund coin of a failed one, as the C side read them back from
  // the signed bytes (plan 6.4 point 7): for each output its coin id, amount, token, whether it is this wallet's own
  // change and the output NUMBER the chain writes for it (`index`), and the id of the refund coin that follows from the
  // intent id (nsw_built_refund_id). A spend lists every output; a staking, HF-6, name or smart-contract envelope lists
  // its change coin, when it has one.
  const builtCoinsRead = () => {
    const outputs = [];
    for (let i = 0, n = num('nsw_built_n_out'); i < n; i++) {
      outputs.push({
        id: str('nsw_built_out_id', ['number'], [i]), amount: str('nsw_built_out_amount', ['number'], [i]), tokenId: str('nsw_built_out_token', ['number'], [i]),
        self: num('nsw_built_out_self', ['number'], [i]) === 1, index: num('nsw_built_out_index', ['number'], [i])
      });
    }
    return { refundId: str('nsw_built_refund_id'), outputs };
  };
  // What the last EVM build signed, read back from its bytes by the C side.
  const evmBuilt = op => {
    const at = num('nsw_built_env'), length = num('nsw_built_env_len');
    const inputs = [];
    for (let i = 0, n = num('nsw_built_n_in'); i < n; i++) inputs.push(str('nsw_built_in', ['number'], [i]));
    const opName = Object.keys(EVM_OPS).find(name => EVM_OPS[name] === num('nsw_evm_built_op'));
    if (opName !== op) throw new Error('The built transaction does not match the request.');
    return {
      envelope: M.HEAPU8.slice(at, at + length),
      intentId: str('nsw_built_intent'),
      ...builtCoinsRead(),
      decoded: {
        op: opName, to: str('nsw_evm_built_to'), valueWei: str('nsw_evm_built_value'), gasLimit: str('nsw_evm_built_gas'),
        nonce: str('nsw_evm_built_nonce'), units: str('nsw_evm_built_units'), amount: str('nsw_evm_built_amount'),
        dest: str('nsw_evm_built_dest'), ticketId: str('nsw_evm_built_ticket'), dataLength: num('nsw_evm_built_data_len'),
        // CREATE only: the new contract's address from the signed sender
        // and nonce (red-team 1 F11; '' for every other op)
        created: str('nsw_evm_built_created'),
        recipient: str('nsw_built_recipient'), fee: str('nsw_built_fee'), change: str('nsw_built_change'),
        expiryHeight: str('nsw_built_expiry'), chainId: str('nsw_built_chain'), inputs
      }
    };
  };
  const loadCoins = (coins, max = MAX_COINS) => {
    if (!Array.isArray(coins) || coins.length > max) throw new Error('Invalid coin list.');
    num('nsw_req_reset');
    for (const coin of coins) {
      if (!coin || typeof coin.nullifier !== 'string' || !HEX128.test(coin.nullifier)) throw new Error('Invalid coin list.');
      check(num('nsw_req_add_coin', ['string', 'string'], [coin.nullifier, raw(coin.amount, 'coin amount')]));
    }
  };
  // What the last SPEND build (NODUS or a pinned token) signed, read back from
  // its bytes by the C side (nsw_build_core): `amount` in the decoded token's
  // units (`tokenId` all zeros = NODUS), `change` the NATIVE change,
  // `tokenChange` the token's (0 for a NODUS send) — never echoed from the
  // request.
  const spendBuilt = () => {
    const at = num('nsw_built_env'), length = num('nsw_built_env_len');
    const inputs = [];
    for (let i = 0, n = num('nsw_built_n_in'); i < n; i++) inputs.push(str('nsw_built_in', ['number'], [i]));
    return {
      envelope: M.HEAPU8.slice(at, at + length),
      intentId: str('nsw_built_intent'),
      // the full-wire id (preflight wire_id) — what the node's address
      // history lists the transaction by (src/adapters/nodus.js builtWire)
      wireId: str('nsw_built_wire'),
      // the coins the chain will create for this transaction and the refund coin of a failed one (plan 6.4 point 7)
      ...builtCoinsRead(),
      decoded: {
        recipient: str('nsw_built_recipient'), amount: str('nsw_built_amount'), fee: str('nsw_built_fee'),
        change: str('nsw_built_change'), expiryHeight: str('nsw_built_expiry'), chainId: str('nsw_built_chain'), inputs,
        tokenId: str('nsw_built_token'), tokenChange: str('nsw_built_token_change')
      }
    };
  };
  // The height the expiry of the next build counts from, when the page has a verified one (plan 6.4 point 9): set
  // before the build and cleared after it, so the module never keeps a height of the page's choosing.
  // `gasPrice` (decimal text, optional): the price of a gas unit the page proved; the build refuses a node that reports another
  // (plan section 9, row "Gas price"). Set before the build and cleared after it, as the height is.
  const withExpiryBase = async (expiryBase, build, gasPrice) => {
    if (expiryBase === undefined && gasPrice === undefined) return build();
    if (expiryBase !== undefined) check(num('nsw_set_expiry_base', ['string'], [raw(expiryBase, 'block height')]));
    try {
      if (gasPrice !== undefined) check(num('nsw_set_gas_price_expected', ['string'], [raw(gasPrice, 'gas price')]));
      return await build();
    } finally {
      if (expiryBase !== undefined) num('nsw_set_expiry_base', ['string'], ['0']);
      if (gasPrice !== undefined) num('nsw_set_gas_price_expected', ['string'], ['']);
    }
  };
  // Messages bridge (NC-4b): only nc_* entry points; the async form only
  // inside the queue (connect()), never from connectSync().
  const ncName = name => { if (typeof name !== 'string' || !name.startsWith('nc_')) throw new Error('Not a Messages entry point.'); return name; };
  const connectApi = async => Object.freeze({
    num: (name, types = [], args = []) => num(ncName(name), types, args),
    str: (name, types = [], args = []) => str(ncName(name), types, args),
    ...(async ? { call: (name, types = [], args = []) => call(ncName(name), types, args) } : {}),
    heap: () => M.HEAPU8
  });
  const WINDOW = ['open', 'not-open', 'closed'], CLAIMED = ['no-evidence', 'yes', 'unknown'];
  // SHARED VAULTS: the vault in use, its coins, a payment request's
  // parts, the read-back (shapes in src/vaults/core.js).
  const vaultLoad = descriptor => {
    if (typeof descriptor !== 'string' || !VAULT_CODE.test(descriptor)) throw new Error('This is not a valid vault.');
    check(num('nsw_msig_load', ['string'], [descriptor]));
  };
  const vaultInfo = () => {
    const members = [];
    for (let i = 0, n = num('nsw_msig_n'); i < n; i++) members.push(str('nsw_msig_member', ['number'], [i]));
    return { descriptor: str('nsw_msig_desc_hex'), address: str('nsw_msig_addr'), m: num('nsw_msig_m'), n: num('nsw_msig_n'), members, isMember: num('nsw_msig_is_member') === 1 };
  };
  const vaultCoinsLoad = coins => {
    if (!Array.isArray(coins) || coins.length > VAULT_MAX_COINS) throw new Error('Invalid vault coins.');
    num('nsw_msig_coins_reset');
    for (const c of coins) {
      if (!c || typeof c.id !== 'string' || !HEX128.test(c.id)) throw new Error('Invalid vault coins.');
      check(num('nsw_msig_coin_add', ['string', 'string', 'string', 'string'], [c.id, raw(c.amount, 'coin amount'), raw(c.unlock, 'coin lock height'), raw(c.height, 'block height')]));
    }
  };
  // The rc of nsw_msig_coins / nsw_msig_history: 0 passes; the node without
  // the member query -> an Error with code 'unsupported' (its text the
  // module's fixed one); anything else -> the module's reason.
  const vaultQueryCheck = rc => {
    if (rc === VAULT_RC_UNSUPPORTED) throw Object.assign(new Error(str('nsw_error') || 'This Nodus node is not updated yet for shared vaults. Try again later.'), { code: 'unsupported' });
    check(rc);
  };
  const vaultRequest = () => ({ chain: str('nsw_msig_prop_chain'), tip: str('nsw_msig_prop_tip'), signers: str('nsw_msig_prop_signers'), digest: str('nsw_msig_prop_digest'), env: str('nsw_msig_prop_env') });
  const vaultRequestLoad = request => {
    const r = request || {};
    if (typeof r.chain !== 'string' || !HEX64.test(r.chain) || typeof r.digest !== 'string' || !HEX128.test(r.digest) ||
        typeof r.env !== 'string' || !/^([0-9a-f]{2})+$/.test(r.env) || r.env.length > 2 * VAULT_ENV_MAX) throw new Error('This payment request is damaged.');
    check(num('nsw_msig_prop_in', ['string', 'string', 'string', 'string', 'string'], [r.chain, raw(r.tip, 'block height'), raw(r.signers, 'approval count'), r.digest, r.env]));
  };
  // F2: each approval verified by the module against the request in use;
  // only verified ones are kept (one per key). Bounded by attempts, never by
  // a count of unverified approvals shadowing a verified one.
  const vaultApprovalsLoad = approvals => {
    if (!Array.isArray(approvals) || approvals.length > VAULT_MAX_APPROVAL_ATTEMPTS ||
        !approvals.every(a => a && typeof a.text === 'string' && typeof a.sender === 'string' && HEX128.test(a.sender))) throw new Error('Invalid approvals.');
    num('nsw_msig_sig_reset');
    let refused = 0;
    for (const a of approvals) if (num('nsw_msig_sig_add', ['string', 'string'], [a.text, a.sender]) < 0) refused++;
    const verifiedSigners = [];
    for (let i = 0, n = num('nsw_msig_sig_count'); i < n; i++) verifiedSigners.push(str('nsw_msig_sig_signer', ['number'], [i]));
    return { verifiedSigners, refused };
  };
  const vaultReviewRead = () => {
    const inputs = [], outputs = [];
    for (let i = 0, n = num('nsw_msig_rv_n_in'); i < n; i++) inputs.push(str('nsw_msig_rv_in', ['number'], [i]));
    for (let i = 0, n = num('nsw_msig_rv_n_out'); i < n; i++) {
      outputs.push({ owner: str('nsw_msig_rv_out_owner', ['number'], [i]), amount: str('nsw_msig_rv_out_amount', ['number'], [i]), change: num('nsw_msig_rv_out_change', ['number'], [i]) === 1 });
    }
    return {
      vault: str('nsw_msig_rv_vault'), m: num('nsw_msig_rv_m'), n: num('nsw_msig_rv_n'), approvals: num('nsw_msig_rv_k'),
      fee: str('nsw_msig_rv_fee'), expiryHeight: str('nsw_msig_rv_expiry'), tip: str('nsw_msig_rv_now'),
      expired: num('nsw_msig_rv_expired') === 1, member: num('nsw_msig_rv_member') === 1,
      intentId: str('nsw_msig_rv_intent'), digest: str('nsw_msig_prop_digest'), inputs, outputs
    };
  };

  const api = {
    // One queue slot in client.js. The identity/sk stay inside the module;
    // the export signs SHA3-512(origin_len_be || origin || message) with strict NDS1 purpose 0x0C
    // (a 73-byte preimage); approvals still show the caller's message.
    async siteSignMessage({ origin, message } = {}) {
      if (typeof origin !== 'string' || !origin || !(message instanceof Uint8Array)) throw new Error('Invalid site origin or message bytes.');
      const originBytes = new TextEncoder().encode(origin);
      const length = originBytes.length + message.length;
      if (length > 0x7fffffff) throw new Error('Invalid site message length.');
      const at = num('nsw_site_message_alloc', ['number'], [length]);
      if (!at) throw new Error('Could not allocate the site message.');
      try {
        M.HEAPU8.set(originBytes, at);
        M.HEAPU8.set(message, at + originBytes.length);
        check(await call('nsw_site_sign_message', ['number', 'number'], [originBytes.length, message.length]));
        const sig = num('nsw_site_signature');
        return M.HEAPU8.slice(sig, sig + 4627);
      } finally {
        // Once called, C wipes/frees the input even if nsw_begin refuses
        // the operation. Wipe its public signature buffer after copying.
        const sig = num('nsw_site_signature');
        M.HEAPU8.fill(0, sig, sig + 4627);
      }
    },
    async unlock({ seed } = {}) {
      if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('Nodus signing seed must be 32 bytes.');
      // The C side wipes this copy on every path (nsw_unlock); the caller
      // wipes its own (./client.js unlock).
      M.HEAPU8.set(seed, num('nsw_seed_buf'));
      try { check(await call('nsw_unlock')); } catch (error) { noteAttempt(''); throw error; }
      noteAttempt(str('nsw_server_fp'));
      const pk = num('nsw_site_public_key');
      if (!pk) throw new Error('The Nodus identity is not available.');
      return { fingerprint: str('nsw_fingerprint'), chainId: str('nsw_chain_hex'),
        publicKey: Array.from(M.HEAPU8.subarray(pk, pk + 2592), b => b.toString(16).padStart(2, '0')).join('') };
    },
    // The same unlock in two steps (./client.js identify / connectNetwork).
    // identify({ seed }): the identity from the seed — no client, nothing
    // sent (nodus-send-wasm.c nsw_identify); resolves as unlock() does.
    async identify({ seed } = {}) {
      if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('Nodus signing seed must be 32 bytes.');
      // The C side wipes this copy on every path (nsw_identify).
      M.HEAPU8.set(seed, num('nsw_seed_buf'));
      check(await call('nsw_identify'));
      const pk = num('nsw_site_public_key');
      if (!pk) throw new Error('The Nodus identity is not available.');
      return { fingerprint: str('nsw_fingerprint'), chainId: str('nsw_chain_hex'),
        publicKey: Array.from(M.HEAPU8.subarray(pk, pk + 2592), b => b.toString(16).padStart(2, '0')).join('') };
    },
    // connectNetwork(): the pinned session + the chain check (nsw_connect).
    // A failure may be tried again, except one marked `final` (the node
    // serves another chain: the module refuses to connect from then on).
    //
    // Every attempt after the first takes the next addresses the node book gives
    // (plan 5.1 "Choosing"): the old client is gone by then (a failed attempt
    // closes its client), so the module accepts the new list.
    async connectNetwork() {
      // The addresses of the first attempt were chosen before this module was loaded: the lock is read again when a learned node is
      // among them (tick() does the same before every redial).
      const again = attemptNumber++ > 0 || (dial?.source?.gate !== undefined && dialled.some(a => !a.entry) && !(await dial.source.gate()));
      if (again && dial?.source?.attempt) setAddresses(checkDialAddresses(await dial.source.attempt()));
      logSockets(dialled);
      const rc = await call('nsw_connect');
      noteAttempt(rc === 0 ? str('nsw_server_fp') : '');
      if (rc === 0) return;
      const error = failure();
      if (rc === -2) error.final = true;
      throw error;
    },
    // Closes the session and keeps the identity: connectNetwork() connects again (src/nodus/client.js disconnect).
    async disconnect() { check(await call('nsw_disconnect')); },
    // The native row (total / spendable, as ever) and one row per PINNED
    // token (nodus-send-wasm.c nsw_bal_pin_*; design 2026-10-22-connect-
    // native-tokens-design.md §6 items 2 and 9): [{ tokenId, total,
    // spendable }], raw decimal strings in the token's units. A node that
    // refuses the answer (more than 256 token kinds on the address) makes
    // the call reject — never a zero.
    async balance() {
      check(await call('nsw_balance'));
      const tokens = [];
      for (let i = 0, n = num('nsw_pin_count'); i < n; i++) {
        tokens.push({ tokenId: str('nsw_pin_token', ['number'], [i]), total: str('nsw_bal_pin_total', ['number'], [i]), spendable: str('nsw_bal_pin_spendable', ['number'], [i]) });
      }
      return { total: str('nsw_bal_total'), spendable: str('nsw_bal_spendable'), tokens };
    },
    // `coins`: the NATIVE coins, exactly as before (every NODUS consumer —
    // staking, names, HF-6, EVM — reads only these). `tokenCoins`: the
    // pinned tokens' coins, each with its token id; `tokens`: per pinned
    // token whether its coins were listed at all (a node that ignores the
    // token filter, or a failed read, leaves `listed` false — never a mixed
    // list) and whether the node's 100-coin cap cut it.
    async list() {
      check(await call('nsw_list'));
      const coins = [], tokenCoins = [], tokens = [];
      // every field of a coin's leaf (plan 6.4 point 8): the transaction id, the output number and the unlock height
      // come with the id and the amount, so that a proof can be compared with what the node listed
      for (let i = 0, n = num('nsw_list_count'); i < n; i++) {
        coins.push({
          nullifier: str('nsw_list_nul', ['number'], [i]), amount: str('nsw_list_amount', ['number'], [i]),
          txHash: str('nsw_list_tx', ['number'], [i]), outputIndex: num('nsw_list_out_index', ['number'], [i]), unlockBlock: str('nsw_list_unlock', ['number'], [i])
        });
      }
      for (let i = 0, n = num('nsw_list_tok_count'); i < n; i++) {
        tokenCoins.push({
          nullifier: str('nsw_list_tok_nul', ['number'], [i]), amount: str('nsw_list_tok_amount', ['number'], [i]), tokenId: str('nsw_list_tok_token', ['number'], [i]),
          txHash: str('nsw_list_tok_tx', ['number'], [i]), outputIndex: num('nsw_list_tok_out_index', ['number'], [i]), unlockBlock: str('nsw_list_tok_unlock', ['number'], [i])
        });
      }
      for (let i = 0, n = num('nsw_pin_count'); i < n; i++) {
        tokens.push({ tokenId: str('nsw_pin_token', ['number'], [i]), listed: num('nsw_list_pin_listed', ['number'], [i]) === 1, truncated: num('nsw_list_pin_truncated', ['number'], [i]) === 1 });
      }
      return { tip: str('nsw_list_tip'), coins, tokenCoins, tokens, truncated: num('nsw_list_truncated') === 1 };
    },
    // The pinned tokens (nodus-send-wasm.c NSW_PINS — the ONE place they
    // live) and whether each is usable in this session (its metadata read
    // from the node equals the pin). Synchronous; reads statics only.
    tokenPins() {
      const pins = [];
      for (let i = 0, n = num('nsw_pin_count'); i < n; i++) {
        pins.push({ tokenId: str('nsw_pin_token', ['number'], [i]), name: str('nsw_pin_name', ['number'], [i]), symbol: str('nsw_pin_symbol', ['number'], [i]), decimals: num('nsw_pin_decimals', ['number'], [i]), available: num('nsw_pin_available', ['number'], [i]) === 1 });
      }
      return pins;
    },
    // The NODUS send. `tokenId` is REQUIRED and must be the explicit all-zero
    // id: no hop defaults to native (design 2026-10-22-connect-native-tokens-
    // design.md §6 item 1). The id travels to the module's one token entry
    // point, which reads all zeros as NODUS and builds the unchanged native
    // envelope (nsw_token_build_and_sign).
    // `expiryBase` (optional, decimal text): the verified block height the expiry counts from instead of the
    // listing's tip (plan 6.4 point 9); `expiryHeight` must then equal expiryBase + 90 (or the cap of a rule change).
    // `gasPrice` (optional, decimal text): the price of a gas unit that was proven; a node reporting another is refused.
    async buildAndSign({ to, tokenId, amount, expiryHeight, coins, expiryBase, gasPrice } = {}) {
      if (typeof to !== 'string' || !HEX128.test(to)) throw new Error('Enter a Nodus address: 128 characters, 0-9 and a-f.');
      if (tokenId !== NATIVE_TOKEN_ID) throw new Error('Invalid token.');
      raw(amount, 'amount'); raw(expiryHeight, 'validity height');
      loadCoins(coins);
      return withExpiryBase(expiryBase, async () => {
        check(await call('nsw_token_build_and_sign', ['string', 'string', 'string', 'string'], [to, tokenId, amount, expiryHeight]));
        return spendBuilt();
      }, gasPrice);
    },
    // A pinned token's send: `tokenId` (128 hex) must be a pinned id, `amount`
    // is in the token's raw units; `coins` are the candidates (native for
    // the fee + the token's) — each takes its kind from the module's last
    // listing, never from here. Resolves as buildAndSign does, with the
    // decoded token id and token change.
    async tokenBuildAndSign({ to, tokenId, amount, expiryHeight, coins, expiryBase, gasPrice } = {}) {
      if (typeof to !== 'string' || !HEX128.test(to)) throw new Error('Enter a Nodus address: 128 characters, 0-9 and a-f.');
      if (typeof tokenId !== 'string' || !HEX128.test(tokenId) || tokenId === NATIVE_TOKEN_ID) throw new Error('Invalid token.');
      raw(amount, 'amount'); raw(expiryHeight, 'validity height');
      loadCoins(coins, 2 * MAX_COINS);       // up to one answer of NODUS coins (the fee) + one of the token's
      return withExpiryBase(expiryBase, async () => {
        check(await call('nsw_token_build_and_sign', ['string', 'string', 'string', 'string'], [to, tokenId, amount, expiryHeight]));
        return spendBuilt();
      }, gasPrice);
    },
    async submit({ envelope } = {}) {
      if (!(envelope instanceof Uint8Array) || envelope.length === 0) throw new Error('Invalid transfer.');
      const at = num('nsw_req_env_alloc', ['number'], [envelope.length]);
      if (!at) throw new Error('Out of memory.');
      M.HEAPU8.set(envelope, at);
      const rc = await call('nsw_submit');
      if (rc === 0) return { accepted: true };
      if (rc === 1) return { accepted: false, message: str('nsw_error') };
      throw failure();
    },
    async scanConfirm({ intentId, fromHeight, toHeight } = {}) {
      if (typeof intentId !== 'string' || !HEX128.test(intentId)) throw new Error('Invalid transfer id.');
      check(await call('nsw_scan', ['string', 'string', 'string'], [intentId, raw(fromHeight, 'block height'), raw(toHeight, 'block height')]));
      const tip = str('nsw_scan_tip');
      return num('nsw_scan_found') === 1 ? { tip, found: true, height: str('nsw_scan_height') } : { tip, found: false };
    },
    // ── package W2 (plan 6.4 points 5 and 6, 6.8, 9.1, 9.3) ───────────────
    // A proof carried, not read: dnac_state_proof over the main session (session 0) or the second one (1), the
    // answer handed out exactly as received. `keys`: Uint8Array each (64 bytes for a coin id, the name's bytes for a
    // name; at most 128 of them). -> { raw: Uint8Array, serverError }. The page gives it to the light module, which
    // holds no key of the wallet, to be read and checked.
    async stateProof({ session = 0, leg, keys } = {}) {
      if (![0, 1].includes(session) || !Number.isInteger(leg) || leg < 1 || leg > 15 || !Array.isArray(keys) || keys.length < 1 || keys.length > 128 ||
          !keys.every(k => k instanceof Uint8Array && k.length >= 1 && k.length <= 128)) throw new Error('Invalid proof request.');
      const total = keys.reduce((sum, k) => sum + k.length, 0);
      const at = num('nsw_proof_keys_alloc', ['number'], [total]);
      if (!at) throw new Error('Out of memory.');
      const lens = num('nsw_proof_lens');
      let off = 0;
      keys.forEach((k, i) => {
        M.HEAPU8.set(k, at + off); off += k.length;
        new DataView(M.HEAPU8.buffer).setUint32(lens + 4 * i, k.length, true);
      });
      try {
        const rc = await call('nsw_state_proof', ['number', 'number', 'number'], [session, leg, keys.length]);
        if (rc !== 0) { const error = failure(); error.serverError = num('nsw_proof_server_err'); throw error; }
        const p = num('nsw_proof_raw'), n = num('nsw_proof_raw_len');
        return { raw: M.HEAPU8.slice(p, p + n), serverError: 0 };
      } finally { num('nsw_proof_release'); }
    },
    // The kept signed bytes of `intentId` sent again (plan 6.4 point 5): over the main session or the second one.
    // Only the intent id crosses; the bytes never come back to the page. { accepted, message? }; a node that did not
    // answer, or answered busy, throws (busy as isNodusBusy).
    async resend({ intentId, session = 0 } = {}) {
      if (typeof intentId !== 'string' || !HEX128.test(intentId) || ![0, 1].includes(session)) throw new Error('Invalid transfer id.');
      const rc = await call('nsw_resend', ['string', 'number'], [intentId, session]);
      if (rc === 0) return { accepted: true };
      if (rc === 1) return { accepted: false, message: str('nsw_error') };
      throw failure();
    },
    // 1 when the module still holds the signed bytes of this payment (they are in memory only: a restart loses them).
    async keptHas({ intentId } = {}) {
      if (typeof intentId !== 'string' || !HEX128.test(intentId)) throw new Error('Invalid transfer id.');
      return num('nsw_kept_has', ['string'], [intentId]) === 1;
    },
    // The copy of a payment whose record is final is wiped.
    async keptDrop({ intentId } = {}) {
      if (typeof intentId !== 'string' || !HEX128.test(intentId)) throw new Error('Invalid transfer id.');
      return num('nsw_kept_drop', ['string'], [intentId]) === 0;
    },
    // The second session (plan 6.8): one node, the one key given for its address. -> { fingerprint } (the key hash
    // the module saw). A new open closes the one before. `throwaway`: with a random identity instead of the wallet's.
    async secondOpen({ host, port, pin, throwaway = false } = {}) {
      if (typeof host !== 'string' || !IPV4.test(host) || !Number.isInteger(port) || port < 1 || port > 65535 || typeof pin !== 'string' || !HEX128.test(pin)) throw new Error('Invalid node address.');
      check(await call('nsw_second_open', ['string', 'number', 'string', 'number'], [host, port, pin, throwaway === true ? 1 : 0]));
      return { fingerprint: str('nsw_second_fp') };
    },
    async secondClose() { check(await call('nsw_second_close')); },
    // Synchronous: true = the next call asks the second session, false = the main one again (src/nodus/client.js switches
    // around one queued call).
    secondUse(on) { num('nsw_second_use', ['number'], [on ? 1 : 0]); },
    // The keepalive. It is also what redials after a drop (nodus_client_tick), and
    // that redial may pick any address of this module's list. A learned address
    // is dialled only while the stored lock allows it (plan 6.3, O4): when the
    // list holds one and the lock forbids it, the keepalive fails and the page
    // makes a new client, whose list holds entry nodes only.
    async tick() {
      if (dial?.source?.gate && dialled.some(a => !a.entry) && !(await dial.source.gate())) {
        throw new Error(NODUS_LEARNED_LOCKED_TEXT);
      }
      check(await call('nsw_tick'));
    },
    // The key hash (128 hex) of the node this session is connected to now, ''
    // when no session is open: the page tells an entry node from a learned one.
    serverFingerprint() { return str('nsw_server_fp'); },
    // HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4
    // §1.6). rulesetInfo() -> { tip, generation, gen2Height }: the pinned
    // rule-set generation whose tuple equals the node's dnac_ruleset_info
    // answer (the module refuses an older node and an unknown generation),
    // that answer's tip and "H" (0 = no switch committed) — decimal
    // strings. Only for the expiry the wallet requests; every build asks
    // the node again (nodus-send-wasm.c nsw_select_generation).
    async rulesetInfo() {
      check(await call('nsw_ruleset_info'));
      return { tip: str('nsw_ri_tip'), generation: String(num('nsw_ri_gen')), gen2Height: str('nsw_ri_h') };
    },
    // UPDATE NOTICE (design docs/plans/2026-10-20-update-required-warning-
    // design.md §1 B). rulesetCompat() -> { outcome, generation,
    // nextGeneration, nextHeight, tip, maxGeneration }: the module's own
    // nodus_ruleset_compat on the node's dnac_ruleset_info answer
    // (nodus-send-wasm.c nsw_ri_compat_json) — outcome 0 OK, 1 a switch to
    // a generation this module does not carry is committed, 2 the network
    // already runs one. Readable also when nsw_ruleset_info refuses because
    // no pinned generation matches (that refusal is outcome 2's case).
    // Rejects only when the node gave no readable answer. For the notice
    // only: never an input to a build.
    async rulesetCompat() {
      const rc = await call('nsw_ruleset_info');
      const text = str('nsw_ri_compat_json');
      if (!text) { check(rc); throw new Error('The Nodus module returned invalid network rules.'); }
      const r = JSON.parse(text);
      return { outcome: r.outcome, generation: String(r.gen), nextGeneration: String(r.ng), nextHeight: r.nh, tip: r.tip, maxGeneration: String(r.max) };
    },
    // ACCOUNT HISTORY (0.1.78; nodus-send-wasm.c "ACCOUNT HISTORY", decision
    // 2026-10-01-node-address-history-index.md item 6): one dnac_addr_history
    // page of THIS wallet's own address (the module always asks for its
    // session's fingerprint — the node answers nobody else's, C11).
    // addrHistory({ before?: { h, i, q }, limit }) -> the page as plain JS
    // ({ enabled, from_height, entries: [{ h, i, q, kind, amount, token, fee,
    // peer, wire, ts }] }, every u64 a decimal string, bytes lowercase hex);
    // ./client.js checks it (src/nodus/history.js parseAddrHistory).
    async addrHistory({ before, limit } = {}) {
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > ADDR_HISTORY_MAX_LIMIT) throw new Error('Invalid account history request.');
      let at = ['', '0', '0'];
      if (before !== undefined) {
        if (!before || typeof before !== 'object') throw new Error('Invalid account history request.');
        at = [raw(before.h, 'block height'), raw(before.i, 'history position'), raw(before.q, 'history position')];
        if (BigInt(at[1]) > 0xffffffffn || BigInt(at[2]) > 0xffffffffn) throw new Error('Invalid account history request.');
      }
      check(await call('nsw_addr_history', ['string', 'string', 'string', 'number'], [...at, limit]));
      return JSON.parse(str('nsw_addr_history_json'));
    },
    // Chain names: ONE node's committed state (decision
    // 2026-10-02-onchain-names.md item 9). nameLookup({ name }) -> { found,
    // committedHeight, owner?, registeredHeight? }; nameOf({ owner }) ->
    // { found, committedHeight, name?, registeredHeight? }. `name` must
    // already be lowercase (src/nodus/names.js).
    async nameLookup({ name } = {}) {
      if (typeof name !== 'string' || num('nsw_name_ok', ['string'], [name]) !== 1) throw new Error('Not a chain name: 3 to 36 letters a-z and digits.');
      check(await call('nsw_name_lookup', ['string'], [name]));
      return num('nsw_name_found') === 1
        ? { found: true, committedHeight: str('nsw_name_committed'), owner: str('nsw_name_owner'), registeredHeight: str('nsw_name_registered') }
        : { found: false, committedHeight: str('nsw_name_committed') };
    },
    async nameOf({ owner } = {}) {
      if (typeof owner !== 'string' || !HEX128.test(owner)) throw new Error('Invalid Nodus address.');
      check(await call('nsw_name_of', ['string'], [owner]));
      return num('nsw_name_found') === 1
        ? { found: true, committedHeight: str('nsw_name_committed'), name: str('nsw_name_name'), registeredHeight: str('nsw_name_registered') }
        : { found: false, committedHeight: str('nsw_name_committed') };
    },
    // profileAddress({ owner, field: 'eth' | 'bsc' | 'sol' | 'trx' }) ->
    // { address }: the address the owner published in its profile, read and
    // signature-checked by the module (connect/nc_profile.c); an unreadable,
    // unsigned or field-less profile rejects.
    async profileAddress({ owner, field } = {}) {
      if (typeof owner !== 'string' || !HEX128.test(owner)) throw new Error('Invalid Nodus address.');
      if (!['eth', 'bsc', 'sol', 'trx'].includes(field)) throw new Error('This network has no profile address field.');
      check(await call('nsw_profile_address', ['string', 'string'], [owner, field]));
      return { address: str('nsw_profile_addr') };
    },
    // CHAIN-NAME REGISTRATION — nodus-cli `name register` over the shared
    // builder (nodus-send-wasm.c "CHAIN NAME REGISTRATION"; decision
    // 2026-10-02-onchain-names.md). namePrices() -> { prices: [3, 4, 5, 6+
    // characters] (raw decimal strings: dnac_fee_info "np" at tip + 1),
    // scheduled: [{ param (10..13), value, effective }] } — for display;
    // the build reads the price again on its own call.
    async namePrices() {
      check(await call('nsw_name_prices'));
      const scheduled = [];
      for (let i = 0, n = num('nsw_np_sched_count'); i < n; i++) {
        scheduled.push({ param: num('nsw_np_sched_param', ['number'], [i]), value: str('nsw_np_sched_value', ['number'], [i]), effective: str('nsw_np_sched_effective', ['number'], [i]) });
      }
      return { prices: [0, 1, 2, 3].map(i => str('nsw_np_price', ['number'], [i])), scheduled };
    },
    // nameBuild({ name (lower-case), expiryHeight, coins, expiryBase?, gasPrice? }) -> { envelope,
    // intentId, decoded: { name, price, owner, fee, change, expiryHeight,
    // chainId, inputs } }, `decoded` read back from the signed bytes by the
    // C side. NO price is passed in: the module reads it from the node on
    // this call (never a compiled or JS value), after checking that the
    // name is free and this ID holds none. Submitted with submit().
    // `expiryBase` and `gasPrice` (optional, decimal text) as for buildAndSign.
    async nameBuild({ name, expiryHeight, coins, expiryBase, gasPrice } = {}) {
      if (typeof name !== 'string' || num('nsw_name_ok', ['string'], [name]) !== 1) throw new Error('Not a chain name: 3 to 36 letters a-z and digits.');
      raw(expiryHeight, 'validity height');
      if (!Array.isArray(coins) || coins.length > MAX_COINS) throw new Error('Invalid coin list.');
      num('nsw_req_reset');
      for (const coin of coins) {
        if (!coin || typeof coin.nullifier !== 'string' || !HEX128.test(coin.nullifier)) throw new Error('Invalid coin list.');
        check(num('nsw_req_add_coin', ['string', 'string'], [coin.nullifier, raw(coin.amount, 'coin amount')]));
      }
      return withExpiryBase(expiryBase, async () => {
        check(await call('nsw_name_build', ['string', 'string'], [name, expiryHeight]));
        const at = num('nsw_built_env'), length = num('nsw_built_env_len');
        const inputs = [];
        for (let i = 0, n = num('nsw_built_n_in'); i < n; i++) inputs.push(str('nsw_built_in', ['number'], [i]));
        return {
          envelope: M.HEAPU8.slice(at, at + length),
          intentId: str('nsw_built_intent'),
          wireId: str('nsw_built_wire'),
          ...builtCoinsRead(),
          decoded: {
            name: str('nsw_built_name'), price: str('nsw_built_price'), owner: str('nsw_built_recipient'), fee: str('nsw_built_fee'),
            change: str('nsw_built_change'), expiryHeight: str('nsw_built_expiry'), chainId: str('nsw_built_chain'), inputs
          }
        };
      }, gasPrice);
    },
    // GENESIS CLAIM. claimStatus() -> { found: false } or { found: true,
    // amount (raw), tip, startHeight, endHeight, window: 'open' | 'not-open'
    // | 'closed' (for the next block), claimed: 'yes' (proven: the node's
    // unclaimed total is below this allocation) | 'no-evidence' | 'unknown'
    // (older node), outputId: the coin id a claim of it creates — its
    // tracking id }. See nodus-send-wasm.c nsw_claim_status.
    async claimStatus() {
      claimReady();
      check(await call('nsw_claim_status'));
      if (num('nsw_claim_found') !== 1) return { found: false };
      return {
        found: true, amount: str('nsw_claim_amount'), tip: str('nsw_claim_tip'), startHeight: str('nsw_claim_start'),
        endHeight: str('nsw_claim_end'), window: WINDOW[num('nsw_claim_window')], claimed: CLAIMED[num('nsw_claim_claimed')],
        outputId: str('nsw_claim_output')
      };
    },
    // claimBuild() -> { bytes: Uint8Array, claimId: SHA3-512 of the bytes,
    // decoded: { recipient, amount, chainId, nullifier, outputId, leafIndex } }
    // — `decoded` is read back FROM THE SIGNED BYTES by the C side.
    async claimBuild() {
      claimReady();
      check(await call('nsw_claim_build'));
      const at = num('nsw_claim_built_bytes'), length = num('nsw_claim_built_len');
      return {
        bytes: M.HEAPU8.slice(at, at + length), claimId: str('nsw_claim_built_id'),
        decoded: {
          recipient: str('nsw_claim_built_recipient'), amount: str('nsw_claim_built_amount'), chainId: str('nsw_claim_built_chain'),
          nullifier: str('nsw_claim_built_nullifier'), outputId: str('nsw_claim_built_output'), leafIndex: str('nsw_claim_built_leaf')
        }
      };
    },
    // claimSubmit({ bytes }) -> { accepted: boolean, message?: string }; only
    // the bytes of the last claimBuild() are sent (compared in C).
    async claimSubmit({ bytes } = {}) {
      claimReady();
      if (!(bytes instanceof Uint8Array) || bytes.length === 0) throw new Error('Invalid claim.');
      const at = num('nsw_req_env_alloc', ['number'], [bytes.length]);
      if (!at) throw new Error('Out of memory.');
      M.HEAPU8.set(bytes, at);
      const rc = await call('nsw_claim_submit');
      if (rc === 0) return { accepted: true };
      if (rc === 1) return { accepted: false, message: str('nsw_error') };
      throw failure();
    },
    // STAKING (0.1.29) — nodus-cli `v2-envelope stake | delegate |
    // undelegate` over the shared builder (nodus-send-wasm.c "STAKING").
    // The chain constants, read from the module (dnac.h), never restated.
    stakingRules: Object.freeze({
      minDelegation: str('nsw_const_min_delegation'), selfStake: str('nsw_const_self_stake'),
      commissionMaxBps: str('nsw_const_commission_max'), undelegateLockEpochs: str('nsw_const_undelegate_lock_epochs'),
      epochLength: str('nsw_const_epoch_length'),
      // the per-validator delegator cap (nodus_types.h
      // NODUS_MAX_DELEGATORS_PER_VALIDATOR), the "/2048" of a row's slots
      maxDelegators: str('nsw_const_max_delegators')
    }),
    // validators() -> { truncated, validators: [{ fingerprint (derived by
    // the module from the key), selfStake, delegated (raw), commissionBps,
    // status (0 active, 1 retiring, 2 unstaked, 3 auto-retired, 4 eligible),
    // delegators (filled delegator slots; -1 = the node's answer carries no
    // count — an older node — unknown, never 0), hasV2, validatorId,
    // ownerFp (HF-6: a generation-4 node's "vid" / "owner" for the row, 128
    // lowercase hex; '' for both and hasV2 false when the node's entry
    // carries neither) }] }
    async validators() {
      check(await call('nsw_validators'));
      const validators = [];
      for (let i = 0, n = num('nsw_val_count'); i < n; i++) {
        const hasV2 = num('nsw_val_has_v2', ['number'], [i]) === 1;
        validators.push({
          fingerprint: str('nsw_val_fp', ['number'], [i]), selfStake: str('nsw_val_self', ['number'], [i]),
          delegated: str('nsw_val_delegated', ['number'], [i]), commissionBps: num('nsw_val_commission', ['number'], [i]),
          status: num('nsw_val_status', ['number'], [i]), delegators: num('nsw_val_delegators', ['number'], [i]),
          hasV2, validatorId: hasV2 ? str('nsw_val_vid', ['number'], [i]) : '', ownerFp: hasV2 ? str('nsw_val_owner', ['number'], [i]) : ''
        });
      }
      return { truncated: num('nsw_val_truncated') === 1, validators };
    },
    // delegations() -> [{ validator: 128 hex, amount, block }] — `validator`
    // is the node's value: the validator's key fingerprint below the HF-6
    // generation, its validator_id under it (nodus-send-wasm.c
    // nsw_delegations; src/adapters/nodus.js stakingOverview joins both).
    // stakeBuild below takes the FINGERPRINT in both generations; the
    // module takes the generation-4 validator_id from the same list row.
    async delegations() {
      check(await call('nsw_delegations'));
      const rows = [];
      for (let i = 0, n = num('nsw_del_count'); i < n; i++) {
        rows.push({ validator: str('nsw_del_fp', ['number'], [i]), amount: str('nsw_del_amount', ['number'], [i]), block: str('nsw_del_block', ['number'], [i]) });
      }
      return rows;
    },
    // stakeBuild({ op: 'stake' | 'delegate' | 'undelegate', validator (128
    // hex, '' for stake), amount, commissionBps (stake), expiryHeight, coins })
    // -> { envelope, intentId, decoded: { op, validator, validatorId, amount,
    // commissionBps, fee, change, expiryHeight, chainId, inputs } }, `decoded`
    // read back from the signed bytes by the C side. validatorId: the
    // validator_id a generation-4 DELEGATE / UNDELEGATE call names — the
    // witness the chain credits (nodus-send-wasm.c nsw_stake_core, BUGS
    // W-19); '' below generation 4 and for stake. Submitted with submit().
    // `expiryBase` and `gasPrice` (optional, decimal text) as for buildAndSign.
    async stakeBuild({ op, validator = '', amount, commissionBps = '0', expiryHeight, coins, expiryBase, gasPrice } = {}) {
      const code = typeof op === 'string' && Object.hasOwn(STAKE_OPS, op) ? STAKE_OPS[op] : 0;
      if (!code) throw new Error('Unknown staking action.');
      if (op === 'stake' ? validator !== '' : typeof validator !== 'string' || !HEX128.test(validator)) throw new Error('Invalid witness.');
      raw(amount, 'amount'); raw(commissionBps, 'commission'); raw(expiryHeight, 'validity height');
      if (!Array.isArray(coins) || coins.length > MAX_COINS) throw new Error('Invalid coin list.');
      num('nsw_req_reset');
      for (const coin of coins) {
        if (!coin || typeof coin.nullifier !== 'string' || !HEX128.test(coin.nullifier)) throw new Error('Invalid coin list.');
        check(num('nsw_req_add_coin', ['string', 'string'], [coin.nullifier, raw(coin.amount, 'coin amount')]));
      }
      return withExpiryBase(expiryBase, async () => {
        check(await call('nsw_stake_build', ['number', 'string', 'string', 'string', 'string'], [code, validator, amount, commissionBps, expiryHeight]));
        const at = num('nsw_built_env'), length = num('nsw_built_env_len');
        const inputs = [];
        for (let i = 0, n = num('nsw_built_n_in'); i < n; i++) inputs.push(str('nsw_built_in', ['number'], [i]));
        const opName = Object.keys(STAKE_OPS).find(name => STAKE_OPS[name] === num('nsw_built_op'));
        return {
          envelope: M.HEAPU8.slice(at, at + length),
          intentId: str('nsw_built_intent'),
          wireId: str('nsw_built_wire'),
          ...builtCoinsRead(),
          decoded: {
            op: opName, validator: str('nsw_built_recipient'),
            validatorId: num('nsw_built_gen4') === 1 ? str('nsw_built_validator_id') : '', amount: str('nsw_built_amount'),
            commissionBps: op === 'stake' ? str('nsw_built_commission') : '0', fee: str('nsw_built_fee'),
            change: str('nsw_built_change'), expiryHeight: str('nsw_built_expiry'), chainId: str('nsw_built_chain'), inputs
          }
        };
      }, gasPrice);
    },
    // HF-6 — become a witness, become a storage node, change a witness's
    // node key, leave storage (nodus-send-wasm.c "HF-6: NODE CONSENT";
    // design docs/plans/2026-10-12-connect-hf6-screens-design.md). The
    // values the screens use, read from the module, never restated:
    // consentWindow — the most blocks ahead a consent may expire (720,
    // fixed by the chain); generation — the rule-set generation that
    // carries these calls: compare it with rulesetInfo().generation; below
    // it the module builds nothing. The two bonds are chain parameters
    // (params 19 / 21): hf6Bonds() reads them from the node.
    hf6Rules: Object.freeze({
      consentWindow: str('nsw_const_consent_window'), generation: num('nsw_hf6_generation')
    }),
    // hf6Bonds() -> { stakeMin, storageBond } (raw decimal): the witness
    // bond floor and the exact storage bond in force at the node's tip + 1
    // (dnac_fee_info "stake_min" / "storage_bond"; nodus-send-wasm.c
    // nsw_hf6_bonds — 0 from an older node is the compiled default, a value
    // outside the network's range rejects). The same rule hf6Build applies
    // to its own read, so what the page shows is what the build checks
    // (BUGS W-20). ONE node's answer.
    async hf6Bonds() {
      check(await call('nsw_hf6_bonds'));
      return { stakeMin: str('nsw_hb_stake_min'), storageBond: str('nsw_hb_storage_bond') };
    },
    // hf6Timing: the timing multipliers of the screens' Review lines (design
    // "Timing facts"), raw decimal from dnac.h — minTenureBlocks
    // (DNAC_MIN_TENURE_BLOCKS: a new witness is a candidate for an epoch
    // start only this many blocks after its stake), storageExitLockEpochs
    // (DNAC_STORAGE_EXIT_LOCK_EPOCHS: a left storage bond's lock, in epochs)
    // and validatorUnbondEpochs (DNAC_VALIDATOR_UNBOND_EPOCHS: a witness
    // bond left by UNSTAKE is locked this many epochs after the witness
    // leaves the set). ./client.js adds them to its hf6Rules.
    hf6Timing: Object.freeze({
      minTenureBlocks: str('nsw_const_min_tenure_blocks'), storageExitLockEpochs: str('nsw_const_storage_exit_lock_epochs'),
      validatorUnbondEpochs: str('nsw_const_validator_unbond_epochs')
    }),
    // storageByOwner() -> { tip, total, epochStart, set, setCount, nodes:
    // [{ fp, status (1 active, 2 leaving, 3 released), bond, failStreak,
    // graceUntil, registered, exit, member, segments }] } — the storage
    // nodes THIS wallet registered (dnac_storage_by_owner; the module asks
    // for its own session's fingerprint, never a caller's), every u64 a
    // decimal string, at most 1024 nodes (total > nodes.length: the node's
    // list stops there). ONE node's committed tables (design G4).
    // ./client.js checks the answer.
    async storageByOwner() {
      check(await call('nsw_storage_by_owner'));
      const r = JSON.parse(str('nsw_storage_by_owner_json'));
      return {
        tip: r.tip, total: r.total, epochStart: r.epoch_start, set: r.set, setCount: r.set_count,
        nodes: Array.isArray(r.nodes) ? r.nodes.map(n => ({
          fp: n?.fp, status: n?.status, bond: n?.bond, failStreak: n?.fail_streak, graceUntil: n?.grace_until,
          registered: n?.registered, exit: n?.exit, member: n?.member, segments: n?.segments
        })) : null
      };
    },
    // consentCheck({ op: 'stake' | 'storageRegister', text, tip, window? })
    // -> { ok, checks: [{ id: 'format' | 'op' | 'chain' | 'owner' |
    // 'subject' | 'expiry' | 'signature', ok, detail }], nodeFp (SHA3-512
    // of the node key, '' if the text did not parse), expiry ('' likewise) }.
    // Synchronous and pure in the module (no network, no secret; safe while
    // another operation waits): the chain is this build's pinned chain, the
    // owner this wallet's own fingerprint (identify/unlock first), the
    // subject 64 zero bytes (a new registration — the only subject of both
    // ops), `tip` the block height the caller last read (decimal) and
    // `window` (decimal, default consentWindow) can only narrow the chain's
    // 720-block rule. `ok` is true only when every check passed. Does NOT
    // check that a stake's key is not already a witness's (design §2 item
    // 7) — the page does that from the witness list; the chain refuses it.
    consentCheck({ op, text, tip, window } = {}) {
      const code = typeof op === 'string' && Object.hasOwn(HF6_CONSENT_OPS, op) ? HF6_CONSENT_OPS[op] : 0;
      if (!code) throw new Error('Unknown consent action.');
      const owner = str('nsw_fingerprint');
      if (!HEX128.test(owner)) throw new Error('The wallet is not unlocked.');
      raw(tip, 'block height');
      const w = window === undefined ? str('nsw_const_consent_window') : raw(window, 'validity window');
      const result = JSON.parse(str('nsw_hf6_consent_check', ['number', 'string', 'string', 'string', 'string', 'string'],
        [code, consentText(text), net.chainId, owner, tip, w]));
      if (result.error) throw new Error(result.error);
      return { ok: result.ok === true, checks: result.checks, nodeFp: result.node_fp, expiry: result.expiry };
    },
    // hf6Build({ op: 'stake' | 'storageRegister' | 'storageExit' |
    // 'unstake', consent (the pasted text; not for storageExit / unstake),
    // validatorId (128 hex, not all zero: unstake — the witness),
    // nodeFp (128 hex, storageExit), amount (raw: stake >= the node's
    // stakeMin, storageRegister == its storageBond — hf6Bonds(), checked
    // again against the build's own dnac_fee_info read — else '0'), commissionBps
    // (stake), expiryHeight, coins }) -> { envelope, intentId, wireId,
    // decoded: { op, owner, nodeFp, validatorId, bond, commissionBps,
    // consentExpiry, fee, change, expiryHeight, chainId, inputs } }.
    // The module re-checks the consent (every consentCheck line, with this
    // wallet's own fingerprint, the pinned chain and the coin listing's
    // tip) and builds only for a generation >= hf6Rules.generation the node
    // runs; `decoded` is read back from the signed bytes by the C side —
    // show THAT to the user (bond, fee, node key fingerprint). Every call
    // names its owner: STAKE / STORAGE_REGISTER first, STORAGE_EXIT /
    // UNSTAKE after their 64-byte target (128-byte calls, Kurultay #18
    // "C2"); the module checks it is this wallet's fingerprint (`owner`).
    // Submitted with submit(). `expiryBase` and `gasPrice` (optional, decimal text) as for
    // buildAndSign; the consent is still checked against the listing's tip.
    async hf6Build({ op, consent = '', validatorId = '', nodeFp = '', amount = '0', commissionBps = '0', expiryHeight, coins, expiryBase, gasPrice } = {}) {
      const code = typeof op === 'string' && Object.hasOwn(HF6_OPS, op) ? HF6_OPS[op] : 0;
      if (!code) throw new Error('Unknown witness or storage action.');
      const byWitness = op === 'unstake', noConsent = op === 'storageExit' || op === 'unstake';
      if (byWitness ? typeof validatorId !== 'string' || !HEX128.test(validatorId) || validatorId === '0'.repeat(128) : validatorId !== '') throw new Error('Invalid witness.');
      if (op === 'storageExit' ? typeof nodeFp !== 'string' || !HEX128.test(nodeFp) : nodeFp !== '') throw new Error('Invalid storage node.');
      if (noConsent && consent !== '') throw new Error(op === 'unstake' ? 'Stopping a witness takes no consent.' : 'Leaving storage takes no consent.');
      const text = noConsent ? '' : consentText(consent);
      raw(amount, 'amount'); raw(commissionBps, 'commission'); raw(expiryHeight, 'validity height');
      loadCoins(coins);
      return withExpiryBase(expiryBase, async () => {
        check(await call('nsw_hf6_build', ['number', 'string', 'string', 'string', 'string', 'string'],
          [code, text, byWitness ? validatorId : nodeFp, amount, commissionBps, expiryHeight]));
        if (num('nsw_built_gen4') !== 1 || num('nsw_built_op') !== code) throw new Error('The built transaction does not match the request.');
        const at = num('nsw_built_env'), length = num('nsw_built_env_len');
        const inputs = [];
        for (let i = 0, n = num('nsw_built_n_in'); i < n; i++) inputs.push(str('nsw_built_in', ['number'], [i]));
        return {
          envelope: M.HEAPU8.slice(at, at + length),
          intentId: str('nsw_built_intent'),
          wireId: str('nsw_built_wire'),
          ...builtCoinsRead(),
          decoded: {
            op, owner: str('nsw_built_recipient'), nodeFp: str('nsw_built_node_fp'), validatorId: str('nsw_built_validator_id'),
            bond: str('nsw_built_amount'), commissionBps: op === 'stake' ? str('nsw_built_commission') : '0',
            consentExpiry: str('nsw_built_consent_expiry'), fee: str('nsw_built_fee'), change: str('nsw_built_change'),
            expiryHeight: str('nsw_built_expiry'), chainId: str('nsw_built_chain'), inputs
          }
        };
      }, gasPrice);
    },
    // SHARED VAULTS — general multisig (nodus-send-wasm.c "VAULTS"; decision
    // 2026-09-29-general-multisig.md). Every operation names its vault by
    // its code (the descriptor, lowercase hex) and loads it first: the
    // module holds ONE vault in use. Member IDs, the address and every
    // field of a payment are computed or read back by the C side.
    // vaultCreate({ members: [128 hex ID], includeSelf, m }) -> vaultInfo
    async vaultCreate({ members, includeSelf = true, m } = {}) {
      if (!Array.isArray(members) || members.length > VAULT_MAX_MEMBERS || !members.every(fp => typeof fp === 'string' && HEX128.test(fp))) throw new Error('Invalid vault members.');
      if (!Number.isInteger(m) || m < 1 || m > VAULT_MAX_MEMBERS) throw new Error('Invalid number of approvals.');
      num('nsw_msig_member_reset');
      if (includeSelf) check(num('nsw_msig_member_add_self'));
      for (const fp of members) check(await call('nsw_msig_member_add', ['string'], [fp]));
      check(num('nsw_msig_create', ['number'], [m]));
      return vaultInfo();
    },
    // vaultOpen({ descriptor }) -> { descriptor, address, m, n, members, isMember }
    async vaultOpen({ descriptor } = {}) {
      vaultLoad(descriptor);
      return vaultInfo();
    },
    // vaultBalance({ descriptor }) -> { total, spendable } (raw decimal)
    async vaultBalance({ descriptor } = {}) {
      vaultLoad(descriptor);
      check(await call('nsw_msig_balance'));
      return { total: str('nsw_msig_bal_total'), spendable: str('nsw_msig_bal_spendable') };
    },
    // vaultCoins({ descriptor }) -> { coins: [{ id, amount, unlock, height }],
    // truncated }: ONE member query (dnac_msig_utxo, design 2026-09-29-
    // general-multisig §8.6 rev 2): the vault's native coins, largest first,
    // at most 64; `truncated` = the node has more, or more than 64 came.
    // Only a member's session gets an answer. A node without the query
    // throws an Error with code 'unsupported' (no block reading is done
    // instead — the decision of Kurultay #15).
    async vaultCoins({ descriptor } = {}) {
      vaultLoad(descriptor);
      vaultQueryCheck(await call('nsw_msig_coins'));
      const coins = [];
      for (let i = 0, n = num('nsw_msig_coin_count'); i < n; i++) {
        coins.push({ id: str('nsw_msig_coin_id', ['number'], [i]), amount: str('nsw_msig_coin_amount', ['number'], [i]), unlock: str('nsw_msig_coin_unlock', ['number'], [i]), height: str('nsw_msig_coin_height', ['number'], [i]) });
      }
      return { coins, truncated: num('nsw_msig_coins_full') === 1 };
    },
    // vaultHistory({ descriptor, before?: { h, i, q }, limit }) -> one
    // dnac_msig_addr_history page of the VAULT's address, the same shape as
    // addrHistory ({ enabled, from_height, entries }); ./client.js checks it
    // (src/nodus/history.js parseAddrHistory). Member gate and 'unsupported'
    // as vaultCoins.
    async vaultHistory({ descriptor, before, limit } = {}) {
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > ADDR_HISTORY_MAX_LIMIT) throw new Error('Invalid vault history request.');
      let at = ['', '0', '0'];
      if (before !== undefined) {
        if (!before || typeof before !== 'object') throw new Error('Invalid vault history request.');
        at = [raw(before.h, 'block height'), raw(before.i, 'history position'), raw(before.q, 'history position')];
        if (BigInt(at[1]) > 0xffffffffn || BigInt(at[2]) > 0xffffffffn) throw new Error('Invalid vault history request.');
      }
      vaultLoad(descriptor);
      vaultQueryCheck(await call('nsw_msig_history', ['string', 'string', 'string', 'number'], [...at, limit]));
      return JSON.parse(str('nsw_msig_history_json'));
    },
    // vaultPropose({ descriptor, coins, to, amount }) -> { request, exportText,
    // review }: request = the parts a message carries ({ chain, tip, signers,
    // digest, env }); exportText = nodus-cli's export file; review read back.
    async vaultPropose({ descriptor, coins = [], to, amount } = {}) {
      if (typeof to !== 'string' || !HEX128.test(to)) throw new Error('Enter a Nodus address: 128 characters, 0-9 and a-f.');
      raw(amount, 'amount');
      vaultLoad(descriptor);
      vaultCoinsLoad(coins);
      check(await call('nsw_msig_build', ['string', 'string'], [to, amount]));
      return { request: vaultRequest(), exportText: str('nsw_msig_text'), review: vaultReviewRead() };
    },
    // vaultReview({ descriptor, coins, request }) -> review (at the node's
    // tip). coins: the vault's own coins (its record) — the review REFUSES a
    // request that spends any other coin (F1).
    // approvals: [{ text (nodus-cli's signature text), sender (the ID it
    // came from) }] — each VERIFIED in the module (F2: nsw_msig_sig_add);
    // the answer's `verifiedSigners` lists the IDs whose approval verified
    // (one per key) and `refused` how many did not.
    async vaultReview({ descriptor, coins = [], request, approvals = [] } = {}) {
      vaultLoad(descriptor);
      vaultCoinsLoad(coins);
      vaultRequestLoad(request);
      check(await call('nsw_msig_review'));
      return { ...vaultReviewRead(), ...vaultApprovalsLoad(approvals) };
    },
    // vaultApprove({ descriptor, request, digest }) -> { signature (nodus-cli's
    // signature text), review }. Reviews again at the node's tip and signs
    // only if the request is still the one shown (`digest`).
    async vaultApprove({ descriptor, coins = [], request, digest } = {}) {
      if (typeof digest !== 'string' || !HEX128.test(digest)) throw new Error('Invalid payment request.');
      vaultLoad(descriptor);
      vaultCoinsLoad(coins);
      vaultRequestLoad(request);
      check(await call('nsw_msig_review'));
      if (str('nsw_msig_prop_digest') !== digest) throw new Error('This payment request changed after it was shown. Nothing was signed.');
      const review = vaultReviewRead();
      check(num('nsw_msig_sign'));
      return { signature: str('nsw_msig_text'), review };
    },
    // vaultSubmit({ descriptor, coins, request, digest, approvals: [{ text,
    // sender }] }) -> { accepted, message?, intentId, wireId, review (with
    // verifiedSigners / refused) }: only verified approvals are combined.
    // wireId: the combined envelope's full-wire id — what the vault's
    // history rows carry ("wire"), so the page can tell this payment landed.
    async vaultSubmit({ descriptor, coins = [], request, digest, approvals = [] } = {}) {
      if (typeof digest !== 'string' || !HEX128.test(digest)) throw new Error('Invalid payment request.');
      vaultLoad(descriptor);
      vaultCoinsLoad(coins);
      vaultRequestLoad(request);
      check(await call('nsw_msig_review'));
      if (str('nsw_msig_prop_digest') !== digest) throw new Error('This payment request changed after it was shown. Nothing was sent.');
      const review = { ...vaultReviewRead(), ...vaultApprovalsLoad(approvals) };
      const rc = await call('nsw_msig_submit');
      const intentId = str('nsw_msig_intent'), wireId = str('nsw_msig_wire');
      if (rc === 0) return { accepted: true, intentId, wireId, review };
      if (rc === 1) return { accepted: false, message: str('nsw_error'), intentId, wireId, review };
      throw failure();
    },
    // SMART CONTRACTS — the EVM domain (nodus-send-wasm.c "SMART
    // CONTRACTS"; design docs/plans/2026-10-04-nodus-evm-chain-integration-
    // design.md rev 3 §2). evmBuild({ op: 'call' | 'create' | 'deposit' |
    // 'withdraw' | 'redeem', to (64 hex, call), valueWei (64 hex u256,
    // call / create), gasLimit, nonce (not redeem), data (Uint8Array: call
    // data / initcode), accessList ([{ address: 64 hex, storageKeys: [64
    // hex] }]), amount (raw, bridge ops), dest (128 hex, withdraw / redeem),
    // ticketId (128 hex, redeem), units (the declared resource ceiling; '0'
    // = the smallest the node accepts — give evm_estimate's for a call),
    // effects / effectBytes (call / create; 0 = default), expiryHeight,
    // coins }) -> { envelope, intentId, decoded: { op, to, valueWei,
    // gasLimit, nonce, units, amount, dest, ticketId, dataLength, recipient,
    // fee, change, expiryHeight, chainId, inputs } }, `decoded` read back
    // from the signed bytes by the C side. Submitted with submit().
    // Offered only when the smart-contract settings were accepted (removed
    // below otherwise; ./client.js then reports evmBuildable false).
    // estimateUnits / estimateGas: the node's evm_estimate `ue` / `ge` for a
    // call / create built with units '0' — the module adds the read units
    // they imply to its own shape's minimum (client/nodus_v2_evm.h "UNITS").
    // `expiryBase` and `gasPrice` (optional, decimal text) as for buildAndSign.
    async evmBuild({ op, to = '', valueWei = '0'.repeat(64), gasLimit = '0', nonce = '0', data = new Uint8Array(0), accessList = [], amount = '0', dest = '', ticketId = '', units = '0', estimateUnits = '0', estimateGas = '0', effects = 0, effectBytes = 0, expiryHeight, coins, expiryBase, gasPrice } = {}) {
      evmReady();
      evmRequest({ op, to, valueWei, gasLimit, nonce, data, accessList, amount, dest, ticketId, units, estimateUnits, estimateGas, effects, effectBytes, expiryHeight, coins });
      return withExpiryBase(expiryBase, async () => {
        let rc;
        if (op === 'call') rc = await call('nsw_evm_call', ['string', 'string', 'string', 'string', 'string', 'string'], [to, valueWei, gasLimit, nonce, units, expiryHeight]);
        else if (op === 'create') rc = await call('nsw_evm_create', ['string', 'string', 'string', 'string', 'string'], [valueWei, gasLimit, nonce, units, expiryHeight]);
        else if (op === 'deposit') rc = await call('nsw_evm_deposit', ['string', 'string', 'string', 'string'], [amount, nonce, units, expiryHeight]);
        else if (op === 'withdraw') rc = await call('nsw_evm_withdraw', ['string', 'string', 'string', 'string', 'string'], [amount, nonce, dest, units, expiryHeight]);
        else rc = await call('nsw_evm_redeem', ['string', 'string', 'string', 'string', 'string'], [ticketId, amount, dest, units, expiryHeight]);
        check(rc);
        return evmBuilt(op);
      }, gasPrice);
    },
    // evmBuildOffline({ seed, generation, chainId, tip, gasPrice, ...the
    // evmBuild fields }) -> the evmBuild result. The OFFLINE build (0.1.64,
    // nodus-send-wasm.c nsw_evm_offline_build): no session, no node — the
    // identity from `seed` (Uint8Array(32), the ML-DSA-87 signing seed; the
    // C side wipes its copy on every path, the caller wipes its own), and
    // every network fact given: `generation` (a pinned rule-set generation
    // that carries the EVM — evmGeneration or above), `chainId` (64 hex),
    // `tip` and `gasPrice` (decimal, as the node would report them); the EVM
    // leg's ruleset identity is this module's accepted smart-contract
    // setting. `expiryHeight` must be tip + 90. The SAME shared builder as
    // evmBuild, so `decoded` is read back from the signed bytes the same
    // way. Fields the op does not carry are not passed on (as evmBuild).
    // Submitting the result is the caller's (submit() needs a session).
    async evmBuildOffline({ seed, generation, chainId, tip, gasPrice, op, to = '', valueWei = '0'.repeat(64), gasLimit = '0', nonce = '0', data = new Uint8Array(0), accessList = [], amount = '0', dest = '', ticketId = '', units = '0', estimateUnits = '0', estimateGas = '0', effects = 0, effectBytes = 0, expiryHeight, coins } = {}) {
      evmReady();
      if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('Nodus signing seed must be 32 bytes.');
      if (!Number.isInteger(generation) || generation < 1 || generation > 0xffff) throw new Error('Invalid rule-set generation.');
      if (typeof chainId !== 'string' || !HEX64.test(chainId)) throw new Error('Invalid chain id.');
      raw(tip, 'block height'); raw(gasPrice, 'gas price');
      const code = evmRequest({ op, to, valueWei, gasLimit, nonce, data, accessList, amount, dest, ticketId, units, estimateUnits, estimateGas, effects, effectBytes, expiryHeight, coins });
      const vm = op === 'call' || op === 'create';
      // The C side wipes this copy on every path (nsw_evm_offline_build).
      M.HEAPU8.set(seed, num('nsw_seed_buf'));
      check(num('nsw_evm_offline_build',
        ['number', 'number', 'string', 'string', 'string', 'string', 'string', 'string', 'string', 'string', 'string', 'string', 'string', 'string', 'string', 'string'],
        [generation, code, chainId, tip, gasPrice, String(evmNet.evmRulesetVersion), evmNet.evmRulesetHash,
          op === 'call' ? to : '', vm ? valueWei : '', vm ? gasLimit : '0', op === 'redeem' ? '0' : nonce, vm ? '0' : amount,
          op === 'withdraw' || op === 'redeem' ? dest : '', op === 'redeem' ? ticketId : '', units, expiryHeight]));
      return evmBuilt(op);
    },
    // SMART CONTRACTS — the §18 reads (nodus-send-wasm.c nsw_evm_query):
    // evmQuery({ method, args }) where `method` is one of the eight evm_*
    // names and `args` maps each CBOR key to ['b', lowercase hex], ['u',
    // decimal] or ['U', [1..3 decimals]] (a CBOR array of u64 — the
    // evm_logs cursor "c" = [h, x, li], red-team 1 F4; written as
    // `key=U:a,b,c`, nodus-send-wasm.c nsw_evm_args_cbor) (./client.js
    // evmArgs builds it). The argument text goes into
    // module memory (call data can exceed a ccall string's stack copy); the
    // reply map comes back as JSON (uint and bstr as strings) and is checked
    // by src/evm/rpc.js before anyone sees it.
    async evmQuery({ method, args = {} } = {}) {
      if (typeof method !== 'string' || !EVM_QUERY_NAMES.has(method)) throw new Error('Unknown smart-contract request.');
      if (!args || typeof args !== 'object') throw new Error('Invalid smart-contract request.');
      const parts = [];
      const u64 = v => typeof v === 'string' && /^(0|[1-9]\d{0,19})$/.test(v) && BigInt(v) < 2n ** 64n;
      for (const [key, tagged] of Object.entries(args)) {
        if (!/^[a-z0-9]{1,4}$/.test(key) || !Array.isArray(tagged) || tagged.length !== 2) throw new Error('Invalid smart-contract request.');
        const [tag, value] = tagged;
        if (tag === 'b' && typeof value === 'string' && /^([0-9a-f]{2})*$/.test(value)) parts.push(`${key}=b:${value}`);
        else if (tag === 'u' && u64(value)) parts.push(`${key}=u:${value}`);
        else if (tag === 'U' && Array.isArray(value) && value.length >= 1 && value.length <= 3 && [...value].every(u64)) parts.push(`${key}=U:${value.join(',')}`);
        else throw new Error('Invalid smart-contract request.');
      }
      const text = new TextEncoder().encode(parts.join(';'));
      const at = num('nsw_evm_query_buf', ['number'], [text.length]);
      if (!at) throw new Error('The smart-contract request is too large.');
      M.HEAPU8.set(text, at);
      check(await call('nsw_evm_query', ['string', 'number'], [method, text.length]));
      return JSON.parse(str('nsw_evm_query_json'));
    },
    // The rule-set generation that carries the EVM (./client.js offers
    // smart contracts only where the node runs it).
    evmGeneration: num('nsw_evm_generation'),
    // MESSAGES (NC-4b): the Nodus Connect exports (nc_*, connect/nc_wasm.c)
    // linked into THIS module and running on its one session. `connect(run)`
    // is an asynchronous operation like the others (./client.js runs it in
    // its one queue): `run` receives { num, str, call, heap } limited to nc_*
    // names and may await `call` (ccall async) once per step.
    // `connectSync(run)` is for the exports that never reach
    // emscripten_sleep (nc_salt_pick, nc_day_today, nc_lock, nc_error,
    // nc_result): safe while another export waits; `call` is not offered.
    async connect(run) { return run(connectApi(true)); },
    connectSync(run) { return run(connectApi(false)); },
    // Synchronous: none of these reaches emscripten_sleep (nodus-send-wasm.c
    // nsw_cancel / nsw_lock), so they are safe while another export waits.
    cancel() { M.ccall('nsw_cancel', null, [], []); },
    lock() { M.ccall('nsw_lock', null, [], []); },
    // Sets Emscripten's ABORT: a pending wake-up of a suspended export then
    // returns without resuming compiled code (libasync.js handleSleep,
    // `if (ABORT) return`). abort() throws by design; that throw is the
    // expected outcome here.
    release() { try { M.abort('Nodus send module released'); } catch { /* aborted */ } },
    memory: { get buffer() { return M.HEAPU8.buffer; } }
  };
  if (evmError) { delete api.evmBuild; delete api.evmBuildOffline; }
  return api;
}

// Registration point read by src/app.js: null while the network settings
// above are null (NODUS stays receive-only, src/nodus/network.js).
// Each call is one connection attempt of a new client: it takes the addresses of the node book when one is
// registered (and answers at once with the built-in nodes when the book has nothing learned yet), else the
// built-in browser entries.
export const nodusSendModuleFactory = NODUS_SEND_NETWORK ? async () => {
  const source = dialSource ?? builtInSource;
  const addresses = await source.attempt();
  return createNodusSendModule(NODUS_SEND_NETWORK, { claim: NODUS_CLAIM_DATA, evm: NODUS_EVM_NETWORK, dial: { addresses, source } });
} : null;
