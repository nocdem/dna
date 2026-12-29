#!/usr/bin/env node
// Writes the built-in network of the wallet from ONE file, shared/networks/
// nodus-testnet.json (plan 6.7): the chain id, the clear number and the
// examined height (4.4), our owner addresses, and the entries (label, IPv4,
// key hash, browser entry yes or no). It rewrites
//   - the block between the two "generated" lines of src/nodus/send-module.js
//     (NODUS_SEND_NETWORK, which the SDK keeps reading, and NODUS_BUILT_IN),
//   - the chain id and the node table of nodus/tools/nodus_light_checkpoint.h,
//   - GENESIS_PIN and PERSISTENT_PEERS of website/install-node.sh, with no
//     marker line, so that a file that already holds the values stays byte for
//     byte as it is.
//
//   node scripts/gen-networks.mjs            write the three files
//   node scripts/gen-networks.mjs --check    change nothing; exit 1 and name each
//                                            file that differs from the JSON
//
// test/networks-generated.test.js runs the same functions in check mode, so a
// hand edit of one copy, or an edit of the JSON that was not generated, fails.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HEX64 = /^[0-9a-f]{64}$/, HEX128 = /^[0-9a-f]{128}$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

export const FILES = Object.freeze({
  json: 'shared/networks/nodus-testnet.json',
  sendModule: 'web-wallet/src/nodus/send-module.js',
  checkpoint: 'nodus/tools/nodus_light_checkpoint.h',
  installer: 'website/install-node.sh',
});

export function checkNetwork(net) {
  const bad = what => new Error(`shared/networks/nodus-testnet.json: ${what}.`);
  if (!net || typeof net !== 'object') throw bad('missing');
  if (typeof net.chainId !== 'string' || !HEX64.test(net.chainId)) throw bad('chainId must be 64 lowercase hex characters');
  if (!Number.isSafeInteger(net.clearNumber) || net.clearNumber < 0) throw bad('clearNumber must be a whole number, 0 or more');
  if (!Number.isSafeInteger(net.examinedHeight) || net.examinedHeight < 0) throw bad('examinedHeight must be a whole number, 0 or more');
  if (!Array.isArray(net.ownerAddresses) || !net.ownerAddresses.every(a => typeof a === 'string' && HEX128.test(a))) throw bad('ownerAddresses is a list of 128 lowercase hex characters');
  if (!Array.isArray(net.entries) || net.entries.length < 2) throw bad('at least two entries are needed');
  const labels = new Set(), pins = new Set(), hosts = new Set();
  for (const e of net.entries) {
    if (!e || typeof e.label !== 'string' || !/^[A-Z0-9-]{1,12}$/.test(e.label)) throw bad('an entry label is 1 to 12 characters of A-Z, 0-9 and -');
    if (typeof e.host !== 'string' || !IPV4.test(e.host)) throw bad(`${e.label}: host must be an IPv4 address`);
    if (typeof e.pin !== 'string' || !HEX128.test(e.pin)) throw bad(`${e.label}: pin must be 128 lowercase hex characters`);
    if (typeof e.web !== 'boolean') throw bad(`${e.label}: web must be true or false`);
    if (labels.has(e.label) || pins.has(e.pin) || hosts.has(e.host)) throw bad(`${e.label}: label, host and pin must each appear once`);
    labels.add(e.label); pins.add(e.pin); hosts.add(e.host);
  }
  if (net.entries.filter(e => e.web).length < 2) throw bad('at least two entries with a browser entry are needed (the light client asks two nodes to agree)');
  return net;
}

const BEGIN = '// >>> generated from shared/networks/nodus-testnet.json by scripts/gen-networks.mjs; do not edit by hand';
const END = '// <<< end of generated block';

// ── web-wallet/src/nodus/send-module.js ────────────────────────────────────
export function renderSendModule(text, net) {
  const web = net.entries.filter(e => e.web);
  const lines = [
    BEGIN,
    'export const NODUS_SEND_NETWORK = {',
    `  chainId: '${net.chainId}',`,
    "  scheme: 'wss',",
    '  // The entries that run the WebSocket entry (Caddy TLS on 443). Each attempt',
    '  // takes three addresses with their own keys out of these and out of the',
    '  // learned nodes (src/nodus/node-book.js); this list is the built-in part.',
    '  endpoints: [',
    ...web.map(e => `    { host: '${e.host}', port: 443 },   // ${e.label}`),
    '  ],',
    '  pins: [',
    ...net.entries.map(e => `    '${e.pin}', // ${e.label}`),
    '  ],',
    '};',
    '',
    '// The built-in nodes as the node book reads them: every entry with its label,',
    '// address, port, key and whether it runs a browser entry (port 443 for those that',
    '// do; 4001, the client port, for the one that does not and is never dialled by a',
    '// browser); the chain id; the clear number and examined height of the lock (plan',
    '// 4.4); our owner addresses.',
    'export const NODUS_BUILT_IN = Object.freeze({',
    `  chainId: '${net.chainId}',`,
    `  clearNumber: ${net.clearNumber},`,
    `  examinedHeight: ${net.examinedHeight},`,
    `  ownerAddresses: Object.freeze([${net.ownerAddresses.map(a => `'${a}'`).join(', ')}]),`,
    '  entries: Object.freeze([',
    ...net.entries.map(e => `    Object.freeze({ label: '${e.label}', host: '${e.host}', port: ${e.web ? 443 : 4001}, pin: '${e.pin}', web: ${e.web} }),`),
    '  ]),',
    '});',
    END,
  ];
  const a = text.indexOf(BEGIN), b = text.indexOf(END);
  if (a < 0 || b < a) throw new Error(`${FILES.sendModule}: the generated block lines are missing.`);
  return text.slice(0, a) + lines.join('\n') + text.slice(b + END.length);
}

// ── nodus/tools/nodus_light_checkpoint.h ───────────────────────────────────
export function renderCheckpoint(text, net) {
  const chain = `#define NODUS_LIGHT_CHAIN_ID_HEX \\\n    "${net.chainId}"`;
  const nodes = ['static const nodus_light_default_node_t NODUS_LIGHT_DEFAULT_NODES[] = {',
    ...net.entries.map(e => `    { "${e.label}", "${e.host}", NODUS_LIGHT_DEFAULT_PORT,\n      "${e.pin.slice(0, 64)}"\n      "${e.pin.slice(64)}" },`),
    '};'].join('\n');
  const c1 = /#define NODUS_LIGHT_CHAIN_ID_HEX \\\n    "[0-9a-f]*"/;
  const c2 = /static const nodus_light_default_node_t NODUS_LIGHT_DEFAULT_NODES\[\] = \{[\s\S]*?\n\};/;
  if (!c1.test(text) || !c2.test(text)) throw new Error(`${FILES.checkpoint}: the chain id or the node table was not found.`);
  return text.replace(c1, () => chain).replace(c2, () => nodes);
}

// ── website/install-node.sh ────────────────────────────────────────────────
// The peers are written in the order of their labels, as the installer always had them.
export function renderInstaller(text, net) {
  const peers = [...net.entries].sort((x, y) => (x.label < y.label ? -1 : x.label > y.label ? 1 : 0))
    .map(e => `    "${e.pin.slice(0, 64)}@${e.host}:4004"`);
  const pin = `GENESIS_PIN="${net.chainId}"`;
  const list = `PERSISTENT_PEERS=(\n${peers.join('\n')}\n)`;
  const p1 = /^GENESIS_PIN="[0-9a-f]*"$/m, p2 = /^PERSISTENT_PEERS=\(\n[\s\S]*?\n\)$/m;
  if (!p1.test(text) || !p2.test(text)) throw new Error(`${FILES.installer}: GENESIS_PIN or PERSISTENT_PEERS was not found.`);
  return text.replace(p1, () => pin).replace(p2, () => list);
}

const RENDER = { sendModule: renderSendModule, checkpoint: renderCheckpoint, installer: renderInstaller };

// -> [{ key, file, current, wanted }] for the three generated files
export function plan(root = ROOT) {
  const net = checkNetwork(JSON.parse(readFileSync(path.join(root, FILES.json), 'utf8')));
  return Object.entries(RENDER).map(([key, render]) => {
    const file = path.join(root, FILES[key]);
    const current = readFileSync(file, 'utf8');
    return { key, file: FILES[key], path: file, current, wanted: render(current, net) };
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const check = process.argv.includes('--check');
  const differing = plan().filter(p => p.current !== p.wanted);
  if (check) {
    for (const p of differing) console.error(`${p.file} differs from ${FILES.json}`);
    process.exit(differing.length ? 1 : 0);
  }
  for (const p of differing) { writeFileSync(p.path, p.wanted); console.log(`written ${p.file}`); }
  if (!differing.length) console.log('nothing to write: the three files already hold the values of the JSON file');
}
