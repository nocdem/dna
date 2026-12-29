// Two signed histories (plan 4.1 case 7, 4.4, K25-10, 12.1 rows "L2"): the lock
// the wallet's money rule rests on, with a REAL second history of the chain.
//
// RAN THE TEST BUILD (-DNODUS_LIGHT_TEST), not the shipped module: it serves a
// chain FILE per session. The second history is nodus/tests/gen_light_chain
// --fork-at 30 --fork-out FORK: the same validators and keys, the blocks of the
// first file up to 30, other blocks (another app hash, validly signed) above.
// A node that holds it is made the first witness AFTER the client is built on
// the common block 18; the step to block 38 (tip 40, two below) then finds two
// valid histories. Needs NODUS_LIGHT_TEST_BUILD, NODUS_LIGHT_CHAIN_FILE and
// NODUS_LIGHT_FORK_FILE (test/nodus-light-harness.js); otherwise every test here
// is SKIPPED: missing coverage, not a pass.
//
// Every test reads the record back from the store before it says anything about
// it ("the attack record was never stored: read it back first"); the conflicting
// block lies at height 38 (the height asked), which test c pins by the examined
// heights 37 (stays locked) and 38 (clears).
// What each proves:
//   a  an attack: S.ATTACK, one uncleared record in the store, locked, onLocked
//      once, learned sessions closed (one was OPEN before), and the next
//      update() asks no node for a block
//   b  two tabs over one store and one Web Lock: found in the holder, the
//      reader closes its learned session at once; mayDialLearned() is false in
//      both, again after a "reconnect" (it reads the store each time)
//   c  the clear of 4.4: the same build stays locked; a higher number with an
//      examined height below the conflict stays locked and the number is NOT
//      used up; at or above it the clear is ONE store write (records marked,
//      number written); an older build that locks after the clear locks again
//      and stays locked with the number already used; e: a second attack after
//      the clear locks again
//   d  the clear write fails: still locked, number not used up, the next
//      opening clears
// How they could pass falsely: the scripted sessions and the real light client
// agree on files one generator wrote; the detector itself is tested natively
// (test_nodus_light, test_cmt_light_detector). Leaves behind: nothing (memory).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { makeLight, SKIP, SKIP_FORK, FORK_FILE, LEARNED, tabs } from './nodus-light-harness.js';
import { openLightStore } from '../src/nodus/light-store.js';
import { S } from '../src/nodus/light.js';

const opts = { skip: SKIP || SKIP_FORK };
const CHAIN = 'ab'.repeat(32);
const sleep0 = () => new Promise(r => setTimeout(r, 150));   // the message is heard, the sessions closed
const newStore = n => openLightStore({ chainId: CHAIN, saved: false, buildClearNumber: n });

async function session(extra = {}) {
  const world = { tip: { '*': 20 } };
  const made = await makeLight({ learned: LEARNED, ...extra }, world);
  return { ...made, forkBytes: new Uint8Array(readFileSync(FORK_FILE)) };
}

// the tip moves on to 40 and the first witness holds the second history
async function findAttack(h) {
  for (const label of Object.keys(h.world.nodes)) await h.light.module.script(h.world.nodes[label], 0, 40);
  h.light.module.files[h.light.status().providers[1].index] = h.forkBytes;
  return h.light.update();
}

// a store that counts the writes of the clear
function counting(inner) {
  const calls = [];
  const store = new Proxy(inner, {
    get(target, prop) {
      const v = target[prop];
      if (typeof v !== 'function') return v;
      return (...args) => { if (prop === 'clearRecords' || prop === 'setClearNumber') calls.push([prop, ...args]); return v.apply(target, args); };
    },
  });
  return { store, calls };
}

test('a: an attack is found and everything of it is in place', opts, async () => {
  const store = await newStore(1);
  let locked = 0;
  const h = await session({ store, onLocked: () => { locked += 1; } });
  await h.light.open();
  const learned = h.light.status().providers.find(p => !p.entry);
  assert.ok(learned, 'a learned node is a provider (else "its session was closed" proves nothing)');
  assert.equal(await h.light.module.sessInfo(learned.index, 0), 2);
  const r = await findAttack(h);
  assert.equal(r.code, S.ATTACK);
  assert.equal(r.state, 'locked');
  const rows = await store.load();                       // read back FIRST
  assert.equal(rows.records.length, 1);
  assert.equal(rows.records[0].cleared, false);
  assert.equal(h.light.status().locked, true);
  assert.equal(locked, 1, 'onLocked once');
  assert.equal(await h.light.module.sessInfo(learned.index, 0), 0, 'the learned session is closed');
  const before = await h.light.module.stat(4);
  const again = await h.light.update();
  assert.equal(again.state, 'locked');
  assert.equal(await h.light.module.stat(4), before, 'the next update verifies nothing: no block was asked');
  await h.light.close();
});

test('b: two tabs: found in the holder, the reader closes its learned session at once', opts, async () => {
  const store = await newStore(1);
  const t = tabs();
  const holder = await session({ store, saved: true, ...t });
  await holder.light.open();
  const reader = await session({ store, saved: true, ...t });
  await reader.light.open();
  assert.equal(holder.light.status().role, 'holder');
  assert.equal(reader.light.status().role, 'reader');
  const index = reader.world.nodes[LEARNED[0].label];
  assert.equal(await reader.light.module.sessOpen(index), 0);
  assert.equal(await reader.light.module.sessInfo(index, 0), 2, 'the reader HAS a learned session open');
  const r = await findAttack(holder);
  assert.equal(r.code, S.ATTACK);
  assert.equal((await store.load()).records.length, 1);
  await sleep0();
  assert.equal(await reader.light.module.sessInfo(index, 0), 0, 'closed at once, by the message');
  assert.equal(reader.light.status().locked, true);
  assert.equal(await holder.light.mayDialLearned(), false);
  assert.equal(await reader.light.mayDialLearned(), false);
  assert.equal(await reader.light.mayDialLearned(), false, 'again after a reconnect: the store is read again');
  assert.deepEqual(await reader.light.testNodes(LEARNED.map(l => ({ ...l, web: true }))), [], 'no learned node is tested');
  await reader.light.close();
  await holder.light.close();
});

test('c: the clear of 4.4 over restarts and builds, and a second attack (e)', opts, async () => {
  const inner = await newStore(1);
  const build = (clearNumber, examinedHeight) => ({ clearNumber, examinedHeight });
  const attack = async b => {
    const h = await session({ store: inner, build: b });
    await h.light.open();
    const r = await findAttack(h);
    await h.light.close();
    return r;
  };
  const reopen = async (b, store = inner) => {
    const h = await session({ store, build: b });
    const status = await h.light.open();
    await h.light.close();
    return status;
  };
  assert.equal((await attack(build(1, 0))).code, S.ATTACK);
  assert.equal((await inner.load()).records.length, 1);

  assert.equal((await reopen(build(1, 100))).locked, true, 'the same number: still locked, whatever the examined height');
  assert.equal((await reopen(build(2, 37))).locked, true, 'a conflict above the examined height stays locked');
  assert.equal((await inner.load()).clearNumber, 1, 'and the number is not used up');
  assert.equal((await inner.load()).records[0].cleared, false);

  const c = counting(inner);
  assert.equal((await reopen(build(2, 38), c.store)).locked, false, 'at the examined height: cleared');
  assert.deepEqual(c.calls, [['clearRecords', 2]], 'ONE write: the marks and the number');
  const after = await inner.load();
  assert.equal(after.clearNumber, 2);
  assert.ok(after.records.every(r => r.cleared));

  // an older build (number 1) finds an attack after the clear: locked again
  assert.equal((await attack(build(1, 0))).code, S.ATTACK);
  assert.equal((await inner.load()).records.filter(r => !r.cleared).length, 1);
  const stays = await reopen(build(2, 38));
  assert.equal(stays.locked, true, 'build 2 has used its number: it does not clear what an older build found');
  assert.equal((await inner.load()).clearNumber, 2);

  // e: a newer release clears both, and a second attack with it locks again
  assert.equal((await reopen(build(3, 38))).locked, false);
  assert.equal((await inner.load()).clearNumber, 3);
  assert.equal((await attack(build(3, 38))).code, S.ATTACK, 'a second attack after the clear');
  assert.equal((await reopen(build(3, 38))).locked, true, 'locked again, number already used');
  assert.equal((await inner.load()).records.filter(r => !r.cleared).length, 1);
});

test('d: the clear write fails: still locked, the number is not used up, the next opening clears', opts, async () => {
  const inner = await newStore(1);
  {
    const h = await session({ store: inner });
    await h.light.open();
    assert.equal((await findAttack(h)).code, S.ATTACK);
    await h.light.close();
  }
  const failing = new Proxy(inner, {
    get(target, prop) {
      if (prop === 'clearRecords') return async () => { throw new Error('no space left'); };
      const v = target[prop];
      return typeof v === 'function' ? v.bind(target) : v;
    },
  });
  const h = await session({ store: failing, build: { clearNumber: 2, examinedHeight: 38 } });
  await assert.rejects(h.light.open(), { code: 'store' });
  assert.equal(h.light.status().locked, true);
  await h.light.close();
  const rows = await inner.load();
  assert.equal(rows.records.filter(r => !r.cleared).length, 1, 'nothing was marked');
  assert.equal(rows.clearNumber, 1, 'the number is not used up');
  const next = await session({ store: inner, build: { clearNumber: 2, examinedHeight: 38 } });
  assert.equal((await next.light.open()).locked, false, 'the next opening clears');
  assert.equal((await inner.load()).clearNumber, 2);
  await next.light.close();
});
