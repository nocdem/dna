// The built-in network is written from ONE file (shared/networks/nodus-testnet.json,
// plan 6.7) into three places by scripts/gen-networks.mjs.
// What this proves:
//   - the three files hold exactly what the generator writes from the JSON file
//     (send-module.js, nodus/tools/nodus_light_checkpoint.h, website/install-node.sh):
//     a hand edit of one copy, or an edit of the JSON that was not generated, fails;
//   - NODUS_SEND_NETWORK keeps the shape the SDK checks (validateNodusSendNetwork) and
//     lists the browser entries only; NODUS_BUILT_IN lists all seven;
//   - the generator refuses a JSON file that is malformed.
// How it can pass falsely: the three files and the JSON could all be wrong the same way
// (a wrong pin copied everywhere); the pins were read from the nodes' identity/nodus.fp
// and are not re-derived here. The negative controls below show that a changed JSON value
// makes each file differ, so a pass is not a generator that writes nothing.
// Runs in node, no build, no network. Leaves behind: nothing (it writes no file).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { plan, checkNetwork, renderSendModule, renderCheckpoint, renderInstaller, FILES } from '../scripts/gen-networks.mjs';
import { NODUS_SEND_NETWORK, NODUS_BUILT_IN, validateNodusSendNetwork } from '../src/nodus/send-module.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const net = JSON.parse(readFileSync(path.join(root, FILES.json), 'utf8'));
const read = file => readFileSync(path.join(root, file), 'utf8');

test('the three generated files equal what the generator writes from the JSON file', () => {
  const differing = plan(root).filter(p => p.current !== p.wanted).map(p => p.file);
  assert.deepEqual(differing, [], 'run: node web-wallet/scripts/gen-networks.mjs');
});

test('the JSON file passes the generator\'s own check', () => {
  assert.equal(checkNetwork(net), net);
});

test('NODUS_SEND_NETWORK lists the browser entries and every key, in a shape the SDK accepts', () => {
  const checked = validateNodusSendNetwork(NODUS_SEND_NETWORK);
  assert.equal(checked.chainId, net.chainId);
  assert.deepEqual(checked.endpoints.map(e => e.host), net.entries.filter(e => e.web).map(e => e.host));
  assert.ok(checked.endpoints.every(e => e.port === 443));
  assert.deepEqual([...checked.pins].sort(), net.entries.map(e => e.pin).sort());
});

test('NODUS_BUILT_IN is the JSON file as the node book reads it', () => {
  assert.equal(NODUS_BUILT_IN.chainId, net.chainId);
  assert.equal(NODUS_BUILT_IN.clearNumber, net.clearNumber);
  assert.equal(NODUS_BUILT_IN.examinedHeight, net.examinedHeight);
  assert.deepEqual([...NODUS_BUILT_IN.ownerAddresses], net.ownerAddresses);
  assert.deepEqual(NODUS_BUILT_IN.entries.map(e => ({ ...e })), net.entries.map(e => ({ label: e.label, host: e.host, port: e.web ? 443 : 4001, pin: e.pin, web: e.web })));
  assert.equal(NODUS_BUILT_IN.entries.filter(e => !e.web).map(e => e.label).join(), 'EU-6', 'EU-6 has no browser entry');
});

test('our two owner addresses are those read from the chain, with where and at which height', () => {
  assert.deepEqual(net.ownerAddresses, [
    '8eff7f418ab7a4432118ff99e21f2c3d1baf186200c148a3bba7d274499386ac970e267a9c9b3bbc05bfff1c62a72d63f72a555db780feeaaad4fb49ba9f7b89',
    '7a145ade5e99b16fbf04f23e590928a6cd21d1d38c39a8719924ec381b9d1b2123d999b4a7c6f459fe631f1595ae50a49c67918a870829b972eb2d95287ed2fd',
  ]);
  assert.match(net.ownerAddressesNote, /1513187/);
  assert.match(net.ownerAddressesNote, /75\.119\.141\.51/);
  assert.deepEqual([...NODUS_BUILT_IN.ownerAddresses], net.ownerAddresses);
});

test('the light checkpoint and the installer carry the same chain id and every key', () => {
  const header = read(FILES.checkpoint), installer = read(FILES.installer);
  assert.ok(header.includes(`"${net.chainId}"`));
  assert.ok(installer.includes(`GENESIS_PIN="${net.chainId}"`));
  for (const e of net.entries) {
    assert.ok(header.includes(`"${e.pin.slice(0, 64)}"\n      "${e.pin.slice(64)}"`), `${e.label} in the header`);
    assert.ok(installer.includes(`"${e.pin.slice(0, 64)}@${e.host}:4004"`), `${e.label} in the installer`);
  }
});

test('the client port of the light checkpoint is a constant of its own: 4001', () => {
  assert.match(read(FILES.checkpoint), /^#define NODUS_LIGHT_DEFAULT_PORT 4001u$/m);
});

test('negative control: one changed key makes each of the three files differ', () => {
  const changed = structuredClone(net);
  changed.entries[2].pin = `${'0'.repeat(128)}`;
  assert.notEqual(renderSendModule(read(FILES.sendModule), changed), read(FILES.sendModule));
  assert.notEqual(renderCheckpoint(read(FILES.checkpoint), changed), read(FILES.checkpoint));
  assert.notEqual(renderInstaller(read(FILES.installer), changed), read(FILES.installer));
});

test('the generator refuses a malformed JSON file', () => {
  const bad = patch => () => checkNetwork({ ...structuredClone(net), ...patch });
  assert.throws(bad({ chainId: 'AB' }), /chainId/);
  assert.throws(bad({ clearNumber: -1 }), /clearNumber/);
  assert.throws(bad({ examinedHeight: 1.5 }), /examinedHeight/);
  assert.throws(bad({ ownerAddresses: ['x'] }), /ownerAddresses/);
  assert.throws(bad({ entries: [net.entries[0]] }), /at least two/);
  assert.throws(bad({ entries: [net.entries[0], { ...net.entries[0] }, ...net.entries.slice(2)] }), /once/);
  assert.throws(bad({ entries: net.entries.map(e => ({ ...e, web: false })) }), /browser entry/);
  assert.throws(bad({ entries: net.entries.map((e, i) => (i === 0 ? { ...e, host: 'example.org' } : e)) }), /IPv4/);
});
