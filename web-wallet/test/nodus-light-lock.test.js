// The lock after two signed histories — the corrections of the check of package
// L2 that need a REAL second history (see test/nodus-light-attack.test.js for how
// it is made and what the base tests prove).
//
// RAN THE TEST BUILD (-DNODUS_LIGHT_TEST). Needs NODUS_LIGHT_TEST_BUILD,
// NODUS_LIGHT_CHAIN_FILE and NODUS_LIGHT_FORK_FILE; without them every test here
// is SKIPPED (missing coverage, not a pass).
//
// What each proves, and how it FAILS on the code before the correction:
//   attack before a store fault   the record's write fails in the very step that
//       finds the attack: the result is still S.ATTACK, locked, recordSaved false;
//       release() answers lock-not-saved (force does not lift it); the next
//       update() — the library's own retry — saves the record and then the object
//       may go. BEFORE: the step answered "store" (could-not-check): no lock at all.
//   a proof's header fetch finds the attack   checkCoinsProof gets NO_HEADER with
//       reason 'locked', the lock is entered, one record is in the store, onLocked
//       is called once, the other tabs are told. BEFORE: NO_HEADER and nothing else.
//   update() while locked, no module instance   after a release() the update builds
//       the client from the store and answers "locked". BEFORE: a call on null.
//   a reconnect after the attack   the holder releases and updates: no learned
//       session is opened again (the stored lock is read before the dial).
//   onCleared   called once with the number after a successful clear, not on a
//       reopening that clears nothing.
// How they could pass falsely: scripted sessions stand for nodes (the detector
// itself is tested natively). Leaves behind: nothing (memory).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { makeLight, SKIP, SKIP_FORK, FORK_FILE, LEARNED, tabs, rawProof, aCoin } from './nodus-light-harness.js';
import { openLightStore } from '../src/nodus/light-store.js';
import { R, S } from '../src/nodus/light.js';

const opts = { skip: SKIP || SKIP_FORK };
const CHAIN = 'ab'.repeat(32);
const sleep0 = () => new Promise(r => setTimeout(r, 150));
const newStore = n => openLightStore({ chainId: CHAIN, saved: false, buildClearNumber: n });

async function session(extra = {}) {
  const world = { tip: { '*': 20 } };
  const made = await makeLight({ learned: LEARNED, ...extra }, world);
  return { ...made, forkBytes: new Uint8Array(readFileSync(FORK_FILE)) };
}
async function raiseTips(h, value) {
  for (const label of Object.keys(h.world.nodes)) await h.light.module.script(h.world.nodes[label], 0, value);
}
// the tip moves on to 40 and the first witness holds the second history
async function holdFork(h) {
  await raiseTips(h, 40);
  h.light.module.files[h.light.status().providers[1].index] = h.forkBytes;
}

test('an attack comes before a store fault: locked, recordSaved false, not freed until the record is saved', opts, async () => {
  let failRecord = true;
  const inner = await newStore(1);
  const storeWrapper = s => new Proxy(s, {
    get(target, prop) {
      if (prop === 'putRecord' && failRecord) return async () => { throw new Error('no space left'); };
      const v = target[prop];
      return typeof v === 'function' ? v.bind(target) : v;
    },
  });
  const h = await session({ store: inner, storeWrapper });
  await h.light.open();
  await holdFork(h);
  const r = await h.light.update();
  assert.equal(r.code, S.ATTACK, 'the attack, not "store"');
  assert.equal(r.state, 'locked');
  assert.equal(r.recordSaved, false);
  assert.equal(h.light.status().locked, true);
  assert.equal((await inner.load()).records.length, 0, 'the record did not reach the store');
  assert.deepEqual(await h.light.release(), { released: false, reason: 'lock-not-saved' });
  assert.deepEqual(await h.light.release({ force: true }), { released: false, reason: 'lock-not-saved' }, 'force does not lift it');
  const order = h.light.status().providers.map(x => x.index);
  assert.equal(await h.light.module.clientOpen(0, 0, order, { seconds: Math.floor(h.world.clockMs / 1000), nanos: 0 }), R.LOCK_UNSAVED, 'and it is not rebuilt in place');
  failRecord = false;
  const again = await h.light.update();              // the library writes the record again
  assert.equal(again.state, 'locked');
  assert.equal(again.recordSaved, true);
  const rows = await inner.load();
  assert.equal(rows.records.length, 1);
  assert.equal(rows.records[0].cleared, false);
  assert.equal((await h.light.release()).released, true, 'now the object may go');
  await h.light.close();
});

test('a proof whose header fetch finds two histories: NO_HEADER, and the lock is entered', opts, async () => {
  const store = await newStore(1);
  const t = tabs();
  let locked = 0;
  const heard = [];
  const peer = new t.BroadcastChannel(`nodus.light.${CHAIN}`);
  peer.onmessage = ev => heard.push(ev.data.type);
  const h = await session({ store, onLocked: () => { locked += 1; }, ...t });
  await h.light.open();
  const learned = h.light.status().providers.find(p => !p.entry);
  assert.ok(learned && (await h.light.module.sessInfo(learned.index, 0)) === 2, 'a learned session is open');
  await holdFork(h);
  const r = await h.light.checkCoinsProof({
    raw: rawProof({ h: 37, nKeys: 1 }), keys: [new Uint8Array(64).fill(1)], nodeGeneration: 8,
    newestVerified: h.light.newestVerified(), coins: [aCoin(1)],
  });
  assert.equal(r.class, 'NO_HEADER');
  assert.equal(r.reason, 'locked');
  const rows = await store.load();                    // read back first
  assert.equal(rows.records.length, 1);
  assert.equal(rows.records[0].cleared, false);
  assert.equal(h.light.status().locked, true);
  assert.equal(locked, 1, 'onLocked once');
  assert.equal(await h.light.module.sessInfo(learned.index, 0), 0, 'the learned session is closed');
  await sleep0();
  assert.ok(heard.includes('locked'), 'the other tabs are told');
  peer.close();
  await h.light.close();
});

test('update() while locked and without a module instance builds from the store and says locked', opts, async () => {
  const store = await newStore(1);
  const h = await session({ store });
  await h.light.open();
  await holdFork(h);
  assert.equal((await h.light.update()).code, S.ATTACK);
  assert.equal((await store.load()).records.length, 1);
  assert.equal((await h.light.release()).released, true);
  const r = await h.light.update();                   // before: a call on null
  assert.equal(r.state, 'locked');
  assert.equal(r.recordSaved, true);
  assert.equal(h.light.status().locked, true);
  await h.light.close();
});

test('after the attack the holder reconnects: no learned session is dialled again', opts, async () => {
  const store = await newStore(1);
  const t = tabs();
  const holder = await session({ store, saved: true, ...t });
  await holder.light.open();
  assert.ok(holder.light.status().providers.some(p => !p.entry), 'before the attack a learned node is a provider');
  await holdFork(holder);
  assert.equal((await holder.light.update()).code, S.ATTACK);
  assert.equal((await holder.light.release()).released, true);
  const first = holder.light.module;
  const dialled = [];                                 // every node the new instance is given a session for
  const script = holder.world.onScript;
  holder.world.onScript = async (inst, rec, role) => { dialled.push(rec); await script?.(inst, rec, role); };
  const r = await holder.light.update();
  assert.equal(r.state, 'locked');
  assert.notEqual(holder.light.module, first, 'the reconnect is a new instance');
  assert.ok(dialled.length >= 2, 'the entry nodes were dialled');
  assert.deepEqual(dialled.filter(d => !d.entry), [], 'no learned node was');
  assert.equal(await holder.light.mayDialLearned(), false);
  await holder.light.close();
});

test('onCleared is called once, after a successful clear', opts, async () => {
  const inner = await newStore(1);
  {
    const h = await session({ store: inner });
    await h.light.open();
    await holdFork(h);
    assert.equal((await h.light.update()).code, S.ATTACK);
    await h.light.close();
  }
  const cleared = [];
  const reopen = async b => {
    const h = await session({ store: inner, build: b, onCleared: info => cleared.push(info.number) });
    const status = await h.light.open();
    await h.light.close();
    return status;
  };
  assert.equal((await reopen({ clearNumber: 1, examinedHeight: 100 })).locked, true);
  assert.deepEqual(cleared, [], 'nothing cleared, nothing called');
  assert.equal((await reopen({ clearNumber: 2, examinedHeight: 38 })).locked, false);
  assert.deepEqual(cleared, [2]);
  assert.equal((await reopen({ clearNumber: 2, examinedHeight: 38 })).locked, false);
  assert.deepEqual(cleared, [2], 'a reopening that clears nothing does not call it again');
});
