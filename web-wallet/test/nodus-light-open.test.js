// How the light client opens, closes, loses providers and fails to write — the
// rows of plan 12.1 and the corrections of the first test run (package L2).
//
// RAN THE TEST BUILD (-DNODUS_LIGHT_TEST) over scripted sessions, except the
// constructor test, which needs no module. Needs NODUS_LIGHT_TEST_BUILD and
// NODUS_LIGHT_CHAIN_FILE (test/nodus-light-harness.js); without them the module
// tests are SKIPPED (missing coverage, not a pass).
//
// What each proves:
//   the same node under two addresses counts ONCE at the first start (two
//     entries with one key hash: no starting block; with a second node: one)
//   a starting block 10 s ahead of the clock is refused as "clock wrong", 9 s
//     ahead is taken
//   dead providers: 4 entry nodes, the two the client drew first are dead from
//     the start (the object is built from the store, so nothing dialled them);
//     and: they die after a good step. One update() builds ONE new order without
//     them and the check ends "ok"; the object is rebuilt once (nl_stat 0)
//   a store write that fails: nothing is reported as saved, the module's copy is
//     as it was, the result says reason 'store', the next update() works when
//     the write works again
//   a witness that answers "behind" once and then goes silent: the wait is given
//     up within NL_WAIT_FAILS_MAX (3) failed asks
//   close() during open(): open() rejects with code 'closed', and no store, lock
//     or module instance stays
//   a reader tab: the lock it knows is sticky after 'locked' and 'advanced', and
//     is what the store says after 'cleared'
//   a wallet that is not saved takes no Web Lock (two such objects are both
//     holders) and still hears the 'locked' message
//   the constructor refuses more entry nodes than fit with two learned ones
// How they could pass falsely: scripted sessions stand for nodes; "dead" is a
// session that cannot be opened. Leaves behind: nothing (memory).
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeLight, SKIP, ENTRIES, readChain, CHAIN_FILE, tabs } from './nodus-light-harness.js';
import { Light } from '../src/nodus/light.js';
import { openLightStore } from '../src/nodus/light-store.js';

const opts = { skip: SKIP };
const CHAIN = 'ab'.repeat(32);
const hex = n => n.toString(16).padStart(2, '0').repeat(64);
const E4 = [...ENTRIES, { label: 'entry-4', host: '203.0.4.10', port: 443, pin: hex(4) }];
const newStore = () => openLightStore({ chainId: CHAIN, saved: false, buildClearNumber: 1 });
const setAllTips = async (light, world, value) => {
  for (const label of Object.keys(world.nodes)) await light.module.script(world.nodes[label], 0, value);
};
// a message of the channel is heard in a microtask; what the tab then does in its
// module (reload, close sessions) takes a few calls: wait for it to be quiet
const sleep0 = () => new Promise(r => setTimeout(r, 150));

test('the same node under two addresses counts once at the first start', opts, async () => {
  const same = { ...ENTRIES[0], label: 'entry-1b', host: '203.0.9.10' };
  {
    const { light } = await makeLight({ entries: [ENTRIES[0], same] }, { tip: { '*': 20 } });
    // one node answered (under two addresses) and two that agree could not be had: not case 5, the wallet works as today
    assert.equal((await light.open()).state, 'could-not-check');
    await light.close();
  }
  {
    const { light } = await makeLight({ entries: [ENTRIES[0], same, ENTRIES[1]] }, { tip: { '*': 20 } });
    assert.equal((await light.open()).trusted.height, 18);
    await light.close();
  }
});

test('a starting block 10 s ahead of the clock is refused, 9 s ahead is taken', opts, async () => {
  const chain = readChain(CHAIN_FILE);
  const t0 = chain.nowSeconds - 5 * chain.count - 30;     // gen_light_chain: block h at T0 + 5 h
  const blockTime = t0 + 5 * 18;                           // the starting block: tip 20, two below
  for (const [ahead, state] of [[10, 'clock-wrong'], [9, null]]) {
    const { light, world } = await makeLight({}, { tip: { '*': 20 } });
    world.clockMs = (blockTime - ahead) * 1000;
    const status = await light.open();
    if (state) assert.equal(status.state, state, `${ahead} s ahead`);
    else assert.equal(status.trusted.height, 18, `${ahead} s ahead`);
    await light.close();
  }
});

test('dead providers: dead from the start, and dying after a good step: one rebuilt order, then ok', opts, async () => {
  const store = await newStore();
  const probe = await makeLight({ store, entries: E4 }, { tip: { '*': 20 } });
  await probe.light.open();
  const drawn = probe.light.status().providers.map(p => p.label);
  await probe.light.close();
  assert.ok(drawn.length >= 2);

  // 1. the two drawn first are dead from the start (built from the store: nothing dialled them)
  {
    const world = { tip: { '*': 20 }, refuse: new Set(drawn.slice(0, 2)) };
    const { light } = await makeLight({ store, entries: E4 }, world);
    await light.open();
    assert.deepEqual(light.status().providers.map(p => p.label).slice(0, 2), drawn.slice(0, 2), 'the same two were drawn');
    await setAllTips(light, world, 40);
    const r = await light.update();
    assert.equal(r.state, 'ok');
    assert.equal(r.trustedHeight, 38);
    assert.equal(await light.module.stat(0), 2, 'one rebuilt order');
    // the next update() may use them again: nothing is held against them
    await setAllTips(light, world, 60);
    world.refuse.clear();
    for (const l of drawn.slice(0, 2)) await light.module.script(world.nodes[l], 2, 0);
    assert.equal((await light.update()).trustedHeight, 58);
    await light.close();
  }

  // 2. they die after a good step
  {
    const world = { tip: { '*': 20 } };
    const { light } = await makeLight({ entries: E4 }, world);
    await light.open();
    await setAllTips(light, world, 40);
    assert.equal((await light.update()).trustedHeight, 38);
    const order = light.status().providers;
    for (const p of order.slice(0, 2)) { await light.module.sessClose(p.index); await light.module.script(p.index, 2, 1); }
    await setAllTips(light, world, 60);
    const r = await light.update();
    assert.equal(r.state, 'ok', 'the other entry nodes answer');
    assert.equal(r.trustedHeight, 58);
    assert.equal(await light.module.stat(0), 2, 'one rebuilt order, no more');
    await light.close();
  }
});

test('a store write fails: nothing saved, the copy unchanged, reason store, the next update works', opts, async () => {
  let failing = false;
  const store = await newStore();
  const storeWrapper = s => new Proxy(s, {
    get(target, prop) {
      if (prop === 'putBlock' && failing) return async () => { throw new Error('no space left'); };
      const v = target[prop];
      return typeof v === 'function' ? v.bind(target) : v;
    },
  });
  const world = { tip: { '*': 20 } };
  const { light } = await makeLight({ store, storeWrapper }, world);
  await light.open();
  const rowsBefore = await light.module.storeInfo(0);
  await setAllTips(light, world, 40);
  failing = true;
  const r = await light.update();
  assert.equal(r.state, 'could-not-check');
  assert.equal(r.reason, 'store');
  assert.deepEqual((await store.load()).blocks.map(b => b.height), [18], 'nothing was reported saved');
  assert.equal(await light.module.storeInfo(0), rowsBefore, "the module's copy is as it was");
  assert.equal(light.status().trusted.height, 18);
  failing = false;
  const ok = await light.update();
  assert.equal(ok.state, 'ok');
  assert.equal(ok.trustedHeight, 38);
  assert.ok((await store.load()).blocks.some(b => b.height === 38));
  await light.close();
});

test('a witness that was behind once and then goes silent: the wait is given up within 3 failed asks', opts, async () => {
  const world = { tip: { '*': 20 } };
  const { light } = await makeLight({}, world);
  await light.open();
  const providers = light.status().providers;
  await setAllTips(light, world, 40);
  for (const p of providers.slice(1)) await light.module.script(p.index, 3, 18);   // behind
  const first = await light.update({ maxMs: 1000 });
  assert.equal(first.waiting, true);
  assert.equal(await light.module.stat(3), 1, 'the wait is open');
  for (const p of providers.slice(1)) await light.module.script(p.index, 1, 1);    // then silent
  let ended = -1;
  for (let i = 1; i <= 5; i++) {
    world.clockMs += 31_000;
    await light.update({ maxMs: 1000 });
    if ((await light.module.stat(3)) === 0) { ended = i; break; }
  }
  assert.ok(ended >= 1 && ended <= 3, `the wait ended after ${ended} failed asks (bound 3)`);
  await light.close();
});

test('close() during open(): open rejects with closed, nothing stays open', opts, async () => {
  const store = await newStore();
  const t = tabs();
  const { light } = await makeLight({ store, saved: true, ...t }, { tip: { '*': 20 } });
  const opening = light.open();
  const closing = light.close();
  await assert.rejects(opening, { code: 'closed' });
  await closing;
  assert.equal(light.status().liveInstances, 0, 'no module instance');
  assert.equal(light.store, null, 'no store');
  assert.equal(light.status().role, 'closed');
  // the Web Lock is free again: a new object of the same chain is the holder
  const next = await makeLight({ store, saved: true, ...t }, { tip: { '*': 20 } });
  assert.equal((await next.light.open()).role, 'holder', 'the lock was not leaked');
  await next.light.close();
});

test('a reader tab: the lock is sticky after locked and advanced, the store decides after cleared', opts, async () => {
  const store = await newStore();
  const t = tabs();
  const holder = await makeLight({ store, saved: true, ...t }, { tip: { '*': 20 } });
  await holder.light.open();
  const reader = await makeLight({ store, saved: true, ...t }, { tip: { '*': 20 } });
  await reader.light.open();
  assert.equal(reader.light.status().role, 'reader');
  const peer = new t.BroadcastChannel(`nodus.light.${CHAIN}`);
  peer.postMessage({ type: 'locked' });
  await sleep0();
  assert.equal(reader.light.status().locked, true);
  peer.postMessage({ type: 'advanced', height: 18 });
  await sleep0();
  assert.equal(reader.light.status().locked, true, 'sticky: a record that is not durable yet must not unlock');
  peer.postMessage({ type: 'cleared' });
  await sleep0();
  assert.equal(reader.light.status().locked, false, 'after cleared the lock is what the store says');
  assert.notEqual(reader.light.status().state, 'locked');
  peer.close();
  await reader.light.close();
  await holder.light.close();
});

// The page frees the module after each round (node-book.js); a reader that has none must go on following the lock.
// BEFORE: the message handler called the freed module and failed, so 'cleared' never lifted the lock.
test('a reader tab whose module was released follows advanced and cleared from the store alone', opts, async () => {
  const store = await newStore();
  const t = tabs();
  const holder = await makeLight({ store, saved: true, ...t }, { tip: { '*': 20 } });
  await holder.light.open();
  const cleared = [];
  const reader = await makeLight({ store, saved: true, onCleared: i => cleared.push(i.number), ...t }, { tip: { '*': 20 } });
  await reader.light.open();
  assert.equal((await reader.light.release()).released, true);
  const peer = new t.BroadcastChannel(`nodus.light.${CHAIN}`);
  peer.postMessage({ type: 'locked' });
  await sleep0();
  peer.postMessage({ type: 'advanced', height: 18 });
  await sleep0();
  assert.equal(reader.light.status().locked, true, 'still sticky');
  assert.equal(reader.light.status().liveInstances, 0, 'no module was made for it');
  peer.postMessage({ type: 'cleared' });
  await sleep0();
  assert.equal(reader.light.status().locked, false);
  assert.equal(cleared.length, 1);
  peer.close();
  await reader.light.close();
  await holder.light.close();
});

test('a wallet that is not saved takes no Web Lock and still hears the locked message', opts, async () => {
  const t = tabs();
  const a = await makeLight({ saved: false, ...t }, { tip: { '*': 20 } });
  const b = await makeLight({ saved: false, ...t }, { tip: { '*': 20 } });
  assert.equal((await a.light.open()).role, 'holder');
  assert.equal((await b.light.open()).role, 'holder', 'no reader with an empty store');
  let heard = 0;
  const c = await makeLight({ saved: false, onLocked: () => { heard += 1; }, ...t }, { tip: { '*': 20 } });
  await c.light.open();
  const peer = new t.BroadcastChannel(`nodus.light.${CHAIN}`);
  peer.postMessage({ type: 'locked' });
  await sleep0();
  assert.equal(c.light.status().locked, true);
  assert.equal(heard, 1);
  peer.close();
  for (const x of [a, b, c]) await x.light.close();
});

test('the constructor refuses more entry nodes than fit with two learned ones', () => {
  const many = n => Array.from({ length: n }, (_, i) => ({ label: `e${i}`, host: `203.0.${i + 1}.10`, port: 443, pin: hex(i + 1) }));
  const base = { chainId: CHAIN, build: { clearNumber: 1, examinedHeight: 0 }, saved: false };
  assert.doesNotThrow(() => new Light({ ...base, entries: many(10) }));
  assert.throws(() => new Light({ ...base, entries: many(11) }), { code: 'bad-options' });
});
