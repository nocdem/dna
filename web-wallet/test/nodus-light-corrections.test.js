// The corrections of the check of package L2 that are about HOW the client opens,
// closes, starts and counts — each with the way it fails on the code before the
// correction.
//
// RAN THE TEST BUILD (-DNODUS_LIGHT_TEST) over scripted sessions, and an
// IndexedDB STAND-IN (test/nodus-light-harness.js fakeIndexedDB: in memory,
// counts the connections it opens and closes; it proves nothing about
// durability). Needs NODUS_LIGHT_TEST_BUILD and NODUS_LIGHT_CHAIN_FILE (the
// disagreement tests also NODUS_LIGHT_CHAIN_FILE_B); without them SKIPPED.
//
//   disagree, exactly         the starting blocks of two entry nodes differ:
//       'starting-blocks-disagree'; and when BOTH are ahead of the clock too.
//       BEFORE: 'clock-wrong' (the time was looked at first)
//   the number of the build is used up on the first-start path (store number 1,
//       build 2, an empty store: 2 afterwards). BEFORE: 1
//   a reader tab applies the 48 h rule: a stored block 49 h old gives no client
//       (nl_stat 5 = 0), 47 h gives one. BEFORE: both
//   the tip is the present primary's: after the library replaced the primary the
//       block asked is two below ITS tip. BEFORE: two below the first session's
//   a lower generation is "older", never "newer", and not a reason to update
//   at most 3 untested nodes per OPENING: the second call finds 0 room
//   a test that ends under a lock says 'locked', never 'good'
//   a failed open() gives everything back and can be called again; close()
//       during open() with the IndexedDB stand-in leaves no connection open
//   release() during a wait: not freed (reason wait-open); force frees it
//   a reader promoted to holder keeps the lock it knew and takes no new block
//   a reader hears 'cleared' and calls onCleared once
//   after a release() the rows are loaded again: the module's copy holds the
//       newest stored block. BEFORE: the copy of the opening
// How they could pass falsely: scripted sessions stand for nodes. Leaves behind:
// nothing (memory).
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeLight, SKIP, CHAIN_FILE_B, readChain, CHAIN_FILE, LEARNED, tabs, fakeIndexedDB } from './nodus-light-harness.js';
import { openLightStore } from '../src/nodus/light-store.js';
import { RES } from '../src/nodus/light.js';

const opts = { skip: SKIP };
const CHAIN = 'ab'.repeat(32);
const hex = n => n.toString(16).padStart(2, '0').repeat(64);
const newStore = n => openLightStore({ chainId: CHAIN, saved: false, buildClearNumber: n });
const quiet = () => new Promise(r => setTimeout(r, 200));
// wait for something another tab does through a message and the module (a bounded
// wait for a condition, not a delay: it fails with the condition's name)
async function until(condition, ms = 5000) {
  const start = Date.now();
  while (!(await condition())) {
    if (Date.now() - start > ms) throw new Error(`the condition did not come true within ${ms} ms: ${condition}`);
    await new Promise(r => setTimeout(r, 20));
  }
}
const raise = async (light, world, value) => {
  for (const label of Object.keys(world.nodes)) await light.module.script(world.nodes[label], 0, value);
};
const blockTime = chain => chain.nowSeconds - 5 * chain.count - 30 + 5 * 18;   // the starting block (tip 20, two below)
const noB = { skip: SKIP || (CHAIN_FILE_B ? false : 'NODUS_LIGHT_CHAIN_FILE_B is not set: this test did not run') };

test('starting blocks that differ: disagree, also when both are ahead of the clock', noB, async () => {
  const other = readChain(CHAIN_FILE_B);
  const fileOf = ({ label, role }) => (role === 'helper' && label === 'entry-2' ? other.bytes : undefined);
  {
    const { light } = await makeLight({}, { tip: { '*': 20 }, fileOf });
    assert.equal((await light.open()).state, 'starting-blocks-disagree');
    await light.close();
  }
  {
    const world = { tip: { '*': 20 }, fileOf };
    const { light, chain } = await makeLight({}, world);
    world.clockMs = (blockTime(chain) - 10) * 1000;      // both blocks are 10 s ahead
    assert.equal((await light.open()).state, 'starting-blocks-disagree', 'the blocks are compared before the time');
    await light.close();
  }
});

test('the number of the build is used up on the path of a new starting block', opts, async () => {
  const store = await newStore(1);
  const { light } = await makeLight({ store, build: { clearNumber: 2, examinedHeight: 0 } }, { tip: { '*': 20 } });
  await light.open();
  assert.equal((await store.load()).clearNumber, 2);
  await light.close();
});

test('a reader tab applies the 48 hour rule before it builds a client', opts, async () => {
  const store = await newStore(1);
  const t = tabs();
  const holder = await makeLight({ store, saved: true, ...t }, { tip: { '*': 20 } });
  await holder.light.open();
  const time = holder.light.status().trusted.time;
  for (const [hours, client] of [[47, 1], [49, 0]]) {
    const reader = await makeLight({ store, saved: true, ...t }, { tip: { '*': 20 } });
    reader.world.clockMs = time * 1000 + hours * 3600 * 1000;
    const status = await reader.light.open();
    assert.equal(status.role, 'reader');
    assert.equal(await reader.light.module.stat(5), client, `${hours} h: ${client ? 'a client' : 'no client'}`);
    if (!client) assert.equal(status.state, 'being-checked');
    await reader.light.close();
  }
  await holder.light.close();
});

test('the tip is asked of the primary the library has NOW', opts, async () => {
  const world = { tip: { '*': 20 } };
  const { light } = await makeLight({}, world);
  await light.open();
  const providers = light.status().providers;
  const first = providers[0].index;
  for (const p of providers) await light.module.script(p.index, 0, 40);
  await light.module.script(first, 1, 1);                              // busy: the library replaces it
  const one = await light.update();
  assert.equal(one.trustedHeight, 38);
  assert.notEqual(await light.module.res(RES.PRIMARY), first, 'the primary was replaced');
  await light.module.script(first, 1, 0);
  await light.module.script(first, 0, 60);                             // the old first session says 60
  await light.module.script(providers[1].index, 0, 50);                // the present primary says 50
  const two = await light.update();
  assert.equal(two.asked, 48, 'two below the tip of the present primary, not of the first session');
  await light.close();
});

test('a lower generation is older, a higher one newer; at most 3 untested nodes per opening', opts, async () => {
  const world = { tip: { '*': 20 }, onScript: async (inst, rec, role) => {
    if (role !== 'scout') return;
    if (rec.pinHex === hex(0x21)) await inst.script(rec.index, 5, 7);
    if (rec.pinHex === hex(0x22)) await inst.script(rec.index, 5, 9);
  } };
  const { light } = await makeLight({}, world);
  await light.open();
  const node = n => ({ label: `x${n}`, host: `198.51.${n}.10`, port: 443, pin: hex(n), web: true });
  const first = await light.testNodes([node(0x21), node(0x22), node(0x23)]);
  const by = Object.fromEntries(first.map(r => [r.pin, r.status]));
  assert.equal(by[hex(0x21)], 'older-generation', 'a lower generation: no mark, no "update"');
  assert.equal(by[hex(0x22)], 'newer-generation');
  assert.equal(by[hex(0x23)], 'good');
  const second = await light.testNodes([node(0x24), node(0x25)]);
  assert.deepEqual(second, [], 'the opening has had its 3');
  await light.close();
});

test('a test that ends under a lock says locked, never good', opts, async () => {
  const inner = await newStore(1);
  let lockNow = false;
  const store = new Proxy(inner, {
    get(target, prop) {
      if (prop === 'readLock') return async () => (lockNow ? { total: 1, uncleared: 1 } : target.readLock());
      const v = target[prop];
      return typeof v === 'function' ? v.bind(target) : v;
    },
  });
  const world = { tip: { '*': 20 }, onScript: async (inst, rec, role) => { if (role === 'scout') lockNow = true; } };
  const { light } = await makeLight({ store }, world);
  await light.open();
  const r = await light.testNodes([{ ...LEARNED[0], web: true }]);
  assert.deepEqual(r.map(x => x.status), ['locked']);
  await light.close();
});

test('a failed open() gives everything back and can be called again', opts, async () => {
  const inner = await newStore(1);
  let failLoad = true;
  const store = new Proxy(inner, {
    get(target, prop) {
      if (prop === 'load' && failLoad) { failLoad = false; return async () => { throw new Error('the rows cannot be read'); }; }
      const v = target[prop];
      return typeof v === 'function' ? v.bind(target) : v;
    },
  });
  const { light } = await makeLight({ store }, { tip: { '*': 20 } });
  await assert.rejects(light.open(), /cannot be read/);
  assert.equal(light.status().role, 'closed');
  assert.equal(light.status().liveInstances, 0);
  assert.equal((await light.open()).trusted.height, 18, 'and it opens now');
  await light.close();
});

test('close() during open() with an IndexedDB stand-in leaves no connection open and no lock', opts, async () => {
  const idb = fakeIndexedDB();
  const t = tabs();
  const { light } = await makeLight({ saved: true, indexedDB: idb, ...t }, { tip: { '*': 20 } });
  const opening = light.open();
  for (let i = 0; i < 200 && idb.log.opened === 0; i++) await new Promise(r => setTimeout(r, 0));
  assert.ok(idb.log.opened >= 1, 'the store was being opened when close() came');
  const closing = light.close();
  await assert.rejects(opening, { code: 'closed' });
  await closing;
  assert.equal(idb.log.closed, idb.log.opened, 'every connection that was opened is closed');
  assert.equal(light.status().liveInstances, 0);
  const next = await makeLight({ saved: true, indexedDB: fakeIndexedDB(), ...t }, { tip: { '*': 20 } });
  assert.equal((await next.light.open()).role, 'holder', 'the Web Lock was not leaked');
  await next.light.close();
});

test('release() during a wait: not freed, force frees it', opts, async () => {
  const { light, world } = await makeLight({}, { tip: { '*': 20 } });
  await light.open();
  await raise(light, world, 40);
  for (const p of light.status().providers.slice(1)) await light.module.script(p.index, 3, 18);
  assert.equal((await light.update({ maxMs: 1000 })).waiting, true);
  assert.deepEqual(await light.release(), { released: false, reason: 'wait-open' });
  assert.equal(await light.module.stat(3), 1, 'the object and its wait are still there');
  assert.equal((await light.release({ force: true })).released, true);
  await light.close();
});

test('a reader promoted to holder keeps the lock it knew and takes no new block', opts, async () => {
  const store = await newStore(1);
  const t = tabs();
  const holder = await makeLight({ store, saved: true, ...t }, { tip: { '*': 20 } });
  await holder.light.open();
  const reader = await makeLight({ store, saved: true, ...t }, { tip: { '*': 20 } });
  await reader.light.open();
  const peer = new t.BroadcastChannel(`nodus.light.${CHAIN}`);
  peer.postMessage({ type: 'locked' });                 // known to the reader, no record in the rows
  await until(() => reader.light.status().locked);
  await holder.light.close();                           // the lock goes to the reader
  await until(() => reader.light.status().role === 'holder');
  await quiet();                                        // its opening as holder is done
  assert.equal(reader.light.status().role, 'holder');
  assert.equal(reader.light.status().locked, true, 'the lock it knew stays');
  await raise(reader.light, reader.world, 40);
  const before = await reader.light.module.stat(4);
  const r = await reader.light.update();
  assert.equal(r.state, 'locked');
  assert.equal(await reader.light.module.stat(4), before, 'no new block was asked');
  peer.close();
  await reader.light.close();
});

test('a reader hears cleared: the lock is what the store says, onCleared once', opts, async () => {
  const store = await newStore(1);
  const t = tabs();
  const holder = await makeLight({ store, saved: true, ...t }, { tip: { '*': 20 } });
  await holder.light.open();
  const cleared = [];
  const reader = await makeLight({ store, saved: true, onCleared: i => cleared.push(i.number), ...t }, { tip: { '*': 20 } });
  await reader.light.open();
  const peer = new t.BroadcastChannel(`nodus.light.${CHAIN}`);
  peer.postMessage({ type: 'locked' });
  await until(() => reader.light.status().locked);
  peer.postMessage({ type: 'cleared' });
  await until(() => cleared.length > 0);
  assert.equal(reader.light.status().locked, false);
  assert.equal(cleared.length, 1);
  peer.close();
  await reader.light.close();
  await holder.light.close();
});

test('after a release() the rows are loaded again: the copy holds the newest stored block', opts, async () => {
  const { light, world } = await makeLight({}, { tip: { '*': 20 } });
  await light.open();
  await raise(light, world, 40);
  assert.equal((await light.update()).trustedHeight, 38);
  assert.equal((await light.release()).released, true);
  world.tip['*'] = 40;
  await light.update();
  assert.equal(await light.module.storeInfo(1), 38, 'the module\'s copy has block 38 (before: the copy of the opening, 18)');
  await light.close();
});
