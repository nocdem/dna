// Helpers of the light module's tests (package L2, docs/plans/approved/2026-12-29-
// wallet-node-list.md 12.1). Not a test.
//
// THE TEST BUILD. The tests that run the module use the NODUS_LIGHT_TEST build
// (scripts/build-nodus-light-wasm.sh test <folder>): the module with its
// scripted provider, which serves the blocks of a chain FILE from memory and
// takes its tip, "busy", "behind" and "other proposer priorities" from the test.
// A test that ran the module says so in its header; the shipped module has no
// scripted provider (the script refuses to link one in).
//
//   NODUS_LIGHT_TEST_BUILD  the folder given to `build-nodus-light-wasm.sh test`
//   NODUS_LIGHT_CHAIN_FILE  a file of nodus/tests/gen_light_chain, made with
//                             gen_light_chain --validators 7 --count 60 --distance 10 --out FILE
//   NODUS_LIGHT_CHAIN_FILE_B  OPTIONAL: the same with --validators 8 (another
//                             history, for "the entry nodes disagree")
//   NODUS_LIGHT_FORK_FILE   OPTIONAL: the SECOND HISTORY of the same chain, from
//                             gen_light_chain --validators 7 --count 60 --distance 10
//                             --out FILE --fork-at 30 --fork-out FORK (FORK_AT in
//                             this file): the attack tests (test/nodus-light-attack.test.js)
// Without them the module tests are SKIPPED with this text — a skip is missing
// coverage, never a pass.

import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { Light } from '../src/nodus/light.js';

export const TEST_BUILD = process.env.NODUS_LIGHT_TEST_BUILD || '';
export const CHAIN_FILE = process.env.NODUS_LIGHT_CHAIN_FILE || '';
export const CHAIN_FILE_B = process.env.NODUS_LIGHT_CHAIN_FILE_B || '';
export const FORK_FILE = process.env.NODUS_LIGHT_FORK_FILE || '';
export const SKIP_FORK = FORK_FILE ? false : 'NODUS_LIGHT_FORK_FILE is not set (see test/nodus-light-harness.js): the attack tests did not run';
export const SKIP = TEST_BUILD && CHAIN_FILE ? false
  : 'NODUS_LIGHT_TEST_BUILD and NODUS_LIGHT_CHAIN_FILE are not set (see test/nodus-light-harness.js): the module tests did not run';

export async function testFactory() {
  const mod = await import(pathToFileURL(join(TEST_BUILD, 'node', 'nodus-light-node.mjs')).href);
  return mod.default;
}

// The header of a chain file (nodus/tests/gen_light_chain.c "THE FILE").
export function readChain(path) {
  const bytes = new Uint8Array(readFileSync(path));
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const idLen = dv.getUint32(28, true);
  return {
    bytes,
    validators: dv.getUint32(12, true),
    count: dv.getUint32(16, true),
    chainId: bytes.slice(136, 136 + idLen),
    nowSeconds: Number(dv.getBigInt64(48, true)),
  };
}

const hex = n => (c => c.repeat(64))(n.toString(16).padStart(2, '0'));
// three entry nodes (their key hashes are made-up, the scripted provider
// answers for any pin) and two "learned" nodes
export const ENTRIES = [1, 2, 3].map(n => ({ label: `entry-${n}`, host: `203.0.${n}.10`, port: 443, pin: hex(n) }));
export const LEARNED = [11, 12].map(n => ({ label: `learned-${n}`, host: `198.51.${n}.10`, port: 443, pin: hex(n) }));

// Web Locks as the browser has them, enough for one name: a request that is not
// granted at once either waits (a queue) or, with ifAvailable, is told null.
export function fakeLocks() {
  const held = new Set();
  const queues = new Map();
  const locks = {
    request(name, options, cb) {
      if (typeof options === 'function') { cb = options; options = {}; }
      return new Promise((resolve, reject) => {
        const grant = async () => {
          held.add(name);
          try { resolve(await cb({ name })); } catch (e) { reject(e); } finally {
            held.delete(name);
            const next = queues.get(name)?.shift();
            if (next) next();
          }
        };
        if (!held.has(name)) { grant(); return; }
        if (options.ifAvailable) { resolve(cb(null)); return; }
        const q = queues.get(name) ?? queues.set(name, []).get(name);
        q.push(grant);
        options.signal?.addEventListener('abort', () => {
          const at = q.indexOf(grant);
          if (at >= 0) { q.splice(at, 1); reject(Object.assign(new Error('aborted'), { name: 'AbortError' })); }
        });
      });
    },
  };
  return locks;
}

// BroadcastChannel between "tabs" of one process: every channel of a name hears
// every other one.
export function fakeBroadcast() {
  const channels = new Map();
  return class FakeBroadcastChannel {
    constructor(name) { this.name = name; (channels.get(name) ?? channels.set(name, new Set()).get(name)).add(this); this.onmessage = null; }
    postMessage(data) { for (const c of channels.get(this.name)) if (c !== this) queueMicrotask(() => c.onmessage?.({ data })); }
    close() { channels.get(this.name)?.delete(this); }
  };
}

// A Light over scripted sessions. `world.tip[label]` is the tip of each node,
// `world.refuse` a set of labels that cannot be opened, the chain file every
// session serves is the one of NODUS_LIGHT_CHAIN_FILE unless world.fileOf({ label,
// role }) returns another one (the test build serves a file PER SESSION: a node
// can hold the second history, gen_light_chain --fork-out). The device clock is
// world.clockMs; sleeping advances it. Two tabs share `tabs()`.
export function tabs() { return { locks: fakeLocks(), BroadcastChannel: fakeBroadcast() }; }
export const FORK_AT = 30;   // the fork height the tests give to gen_light_chain --fork-at
export async function makeLight(extra = {}, world = {}) {
  const chain = world.chain ?? readChain(CHAIN_FILE);
  world.chain = chain;
  world.tip ??= {};
  world.refuse ??= new Set();
  world.nodes ??= {};                  // label -> session index in the main instance
  world.clockMs ??= (chain.nowSeconds) * 1000;
  const factory = await testFactory();
  const light = new Light({
    chainId: 'ab'.repeat(32),
    moduleChain: chain.chainId,
    entries: ENTRIES,
    learned: [],
    build: { clearNumber: 1, examinedHeight: 0 },
    saved: false,
    scripted: true,
    moduleFactory: factory,
    onInstance: inst => inst.setBridge('nlFile', chain.bytes),
    script: async (inst, rec, role) => {
      const files = (inst.files ??= {});
      files[rec.index] = world.fileOf?.({ label: rec.label, role }) ?? chain.bytes;
      inst.setBridge('nlFiles', files);
      if (role === 'main') world.nodes[rec.label] = rec.index;
      await inst.script(rec.index, 0, world.tip[rec.label] ?? world.tip['*'] ?? chain.count);
      if (role === 'main' && world.refuse.has(rec.label)) await inst.script(rec.index, 2, 1);
    },
    clock: () => world.clockMs,
    sleep: async ms => { world.clockMs += ms; },
    randomInt: () => 0,
    ...tabs(),
    ...extra,
  });
  return { light, world, chain };
}
