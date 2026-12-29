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
      await world.onScript?.(inst, rec, role);     // a test's own hook, last
    },
    clock: () => world.clockMs,
    sleep: async ms => { world.clockMs += ms; },
    randomInt: () => 0,
    ...tabs(),
    ...extra,
  });
  return { light, world, chain };
}

// ── a state-proof answer the module can READ (not one it can verify) ─────────
// The reply frame of dnac_state_proof as nodus_dnac_state_proof_decode reads it
// (nodus/src/client/nodus_client.c: find_response_map, spd_step): a map with "r":
// { h, lr (64 bytes), nodes [], res [{f:false} x nKeys], cp [one COMPOSE step] }.
// It decodes, so nl_proof_read accepts it and gives the height h; its content is
// not a proof of anything, so every check that comes after the header fetch fails.
// That is what the tests of the age rule and of the header fetch need: the module
// is asked about a proof at a height, and what it does BEFORE it judges the proof
// (nothing at all for an old one; the same fetch a step makes for h + 1).
const cat = parts => { const n = parts.reduce((a, p) => a + p.length, 0); const out = new Uint8Array(n); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const head = (major, n) => (n < 24 ? Uint8Array.of((major << 5) | n)
  : n < 256 ? Uint8Array.of((major << 5) | 24, n)
    : n < 65536 ? Uint8Array.of((major << 5) | 25, n >> 8, n & 255)
      : Uint8Array.of((major << 5) | 26, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255));
const cbor = {
  uint: n => head(0, n),
  bstr: b => cat([head(2, b.length), b]),
  tstr: s => { const t = new TextEncoder().encode(s); return cat([head(3, t.length), t]); },
  arr: items => cat([head(4, items.length), ...items]),
  map: pairs => cat([head(5, pairs.length), ...pairs.flatMap(([k, v]) => [cbor.tstr(k), v])]),
  bool: v => Uint8Array.of(v ? 0xf5 : 0xf4),
};
export function rawProof({ h, nKeys = 1 }) {
  const step = cbor.map([['t', cbor.uint(1)], ['tag', cbor.bstr(new Uint8Array(16))], ['legs', cbor.arr([cbor.bstr(new Uint8Array(64))])], ['i', cbor.uint(0)]]);
  const res = Array.from({ length: nKeys }, () => cbor.map([['f', cbor.bool(false)]]));
  return cbor.map([
    ['t', cbor.uint(1)], ['y', cbor.tstr('r')],
    ['r', cbor.map([['h', cbor.uint(h)], ['lr', cbor.bstr(new Uint8Array(64))], ['nodes', cbor.arr([])], ['res', cbor.arr(res)], ['cp', cbor.arr([step])]])],
  ]);
}
// one coin the check can be asked about (every field the leaf hashes)
export const aCoin = (n = 1) => ({
  id: new Uint8Array(64).fill(n), owner: 'aa'.repeat(64), amount: 1n, tokenId: new Uint8Array(64),
  txHash: new Uint8Array(64).fill(7), outputIndex: 0, unlockBlock: 0, provenPresentHeight: 0,
});

// ── an IndexedDB stand-in (enough for src/nodus/light-store.js) ──────────────
// In memory, asynchronous like the real one: a request answers in a later turn, a
// transaction completes after its last request. It counts the connections opened
// and closed (log.opened / log.closed) so that a test can show that none is left
// open, and it can be told to fail (failNext). It is NOT IndexedDB: nothing about
// durability or a kill is proved with it (test/browser-nodus-light.js does that).
export function fakeIndexedDB() {
  const dbs = new Map();
  const log = { opened: 0, closed: 0, created: 0, failNext: null };
  const later = fn => setTimeout(fn, 0);
  function storeApi(tx, data) {
    const op = fn => { tx.pending += 1; const r = { result: undefined, error: null, onsuccess: null, onerror: null };
      later(() => { try { r.result = fn(r); r.onsuccess?.({ target: r }); } catch (error) { r.error = error; tx.error = error; r.onerror?.({ target: r }); tx.onerror?.({ target: tx }); tx.failed = true; } tx.pending -= 1; tx.check(); });
      return r; };
    return {
      put: (v, k) => op(() => { if (log.failNext === 'put') { log.failNext = null; throw new Error('put failed'); } data.set(k, structuredClone(v)); return k; }),
      get: k => op(() => (data.has(k) ? structuredClone(data.get(k)) : undefined)),
      getAll: () => op(() => [...data.keys()].sort((a, b) => (a < b ? -1 : 1)).map(k => structuredClone(data.get(k)))),
      getAllKeys: () => op(() => [...data.keys()].sort((a, b) => (a < b ? -1 : 1))),
      delete: k => op(() => { data.delete(k); }),
      openCursor: () => {
        // one request that answers once per row (cursor.continue() asks for the
        // next); the transaction stays open while a step is pending
        const r = { result: null, error: null, onsuccess: null, onerror: null };
        const keys = [...data.keys()].sort((a, b) => (a < b ? -1 : 1));
        let at = 0;
        const step = () => {
          tx.pending += 1;
          later(() => {
            if (at < keys.length) {
              const key = keys[at];
              r.result = { value: structuredClone(data.get(key)), update: v => { data.set(key, structuredClone(v)); }, continue: () => { at += 1; step(); } };
            } else r.result = null;
            r.onsuccess?.({ target: r });
            tx.pending -= 1;
            tx.check();
          });
        };
        step();
        return r;
      },
    };
  }
  function makeDb(name, entry) {
    const db = {
      name,
      objectStoreNames: { contains: n => entry.stores.has(n) },
      createObjectStore: n => { entry.stores.set(n, new Map()); },
      transaction(names) {
        if (log.failTransaction) throw new Error('no transaction');   // a database that cannot be read
        const tx = { pending: 0, done: false, failed: false, error: null, oncomplete: null, onerror: null, onabort: null };
        tx.check = () => later(() => { if (tx.pending === 0 && !tx.done && !tx.failed) { tx.done = true; tx.oncomplete?.({ target: tx }); } });
        tx.objectStore = n => { if (!names.includes(n)) throw new Error(`store ${n} is not in this transaction`); return storeApi(tx, entry.stores.get(n)); };
        later(() => tx.check());
        return tx;
      },
      close() { log.closed += 1; },
    };
    return db;
  }
  return {
    log,
    dbs,
    open(name) {
      const r = { result: null, error: null, transaction: null, onsuccess: null, onerror: null, onupgradeneeded: null, onblocked: null };
      later(() => {
        let entry = dbs.get(name);
        if (log.failNext === 'open') { log.failNext = null; r.error = new Error('open failed'); r.onerror?.({ target: r }); return; }
        if (!entry) {
          entry = { stores: new Map() };
          let aborted = false;
          r.transaction = { abort() { aborted = true; } };
          r.result = makeDb(name, entry);
          r.onupgradeneeded?.({ target: r });
          if (aborted) { r.error = Object.assign(new Error('aborted'), { name: 'AbortError' }); r.onerror?.({ target: r }); return; }
          dbs.set(name, entry);
          log.created += 1;
        }
        r.result = makeDb(name, entry);
        log.opened += 1;
        r.onsuccess?.({ target: r });
      });
      return r;
    },
    deleteDatabase(name) { const r = { onsuccess: null, onerror: null }; later(() => { dbs.delete(name); r.onsuccess?.({}); }); return r; },
  };
}
