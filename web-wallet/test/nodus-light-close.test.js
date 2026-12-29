// What the light client does when it is closed, and what it keeps of a lock it heard (package W1, points 1 to 4 of the
// round after the independent check; docs/plans/approved/2026-12-29-wallet-node-list.md 4.1, 6.3).
//
// Always run (no module): LightInstance.abandon(), the lock heard between the opening of the channel and the read of
// the store, the source of the S.FAULT branch. Run only with the test build (test/nodus-light-harness.js; without it
// SKIPPED, missing coverage, never a pass): close() over the real Light and the scripted module while a witness's
// wait is open, and the state when one entry node answers.
//
// What each proves:
//   abandon():  a caller that waits for a slot gets the error 'closed' at once, new slots are refused, a slot that was
//     queued behind a suspended call never calls the module when it starts, the module's store bridge is cut so that a
//     write the old module makes AFTER close() does not reach the store, nothing is freed into the module any more.
//     BEFORE: close() waited behind the running call (the module slot) and the writes of the module went on.
//   a lock heard on the channel before the read of the store stays, also when open() is called again after a failure.
//     BEFORE: open() set the lock from the store alone.
//   close() over the real Light: the waiting update() ends with 'closed', the Web Lock is free at once, the store bridge
//     refuses a write; the sleep of the witness's wait is called off.
//   one entry node answering and no two that agree: could-not-check, not "no starting block"; no node answering: case 5.
// How it could pass falsely: the first three use a stand-in module (a plain object with ccall), so they show the page's
// side, not the module's. The real-module tests depend on the scripted provider.
// Leaves behind: nothing (memory).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import { LightInstance, Light, LightError } from '../src/nodus/light.js';
import { openLightStore } from '../src/nodus/light-store.js';
import { makeLight, SKIP, fakeBroadcast, tabs } from './nodus-light-harness.js';

const CHAIN = 'ab'.repeat(32);
const hex = n => n.toString(16).padStart(2, '0').repeat(64);

// a module of plain functions: ccall records its calls, `hold` makes the call "nl_step" wait until released
function standIn() {
  const calls = [];
  let release;
  const M = {
    HEAPU8: new Uint8Array(1 << 12),
    nlStore: { putBlock: async () => { calls.push('putBlock'); }, deleteBlocks: async () => {}, putRecord: async () => {}, clearRecords: async () => {} },
    ccall(name, ret, types, args, o) {
      calls.push(name);
      if (name === 'malloc') return 16;
      if (name === 'nl_step') return new Promise(resolve => { release = () => resolve(1); });
      return 0;
    },
  };
  return { M, calls, release: () => release?.() };
}

test('abandon(): a waiting caller is let go with "closed", new slots are refused, the module is not called again, its store bridge is cut', async () => {
  const { M, calls, release } = standIn();
  const written = [];
  M.nlStore = { putBlock: async (h, b) => { written.push(h); }, deleteBlocks: async () => {}, putRecord: async () => {}, clearRecords: async () => {} };
  const inst = new LightInstance(M);
  const running = inst.step({ seconds: 1, nanos: 0 });           // suspended inside the module
  const queued = inst.stat(5);                                    // waits behind it
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(calls.includes('nl_step'));
  const before = calls.length;
  await M.nlStore.putBlock(1, new Uint8Array(1));
  assert.deepEqual(written, [1], 'before: the module writes to the store');
  inst.abandon();
  await assert.rejects(running, error => error instanceof LightError && error.code === 'closed');
  await assert.rejects(queued, error => error.code === 'closed');
  await assert.rejects(inst.stat(3), error => error.code === 'closed', 'a new slot is refused');
  await assert.rejects(M.nlStore.putBlock(2, new Uint8Array(1)), error => error.code === 'closed', 'a write the old module makes now is refused');
  assert.deepEqual(written, [1], 'and does not reach the store');
  release();                                                      // the module's own call ends later
  await delay(20);
  assert.equal(calls.length, before, 'the queued slot never called the module, and nothing was freed into it');
  assert.equal(inst.closed, true);
  await inst.drop();                                              // returns at once
});

test('a lock heard on the channel before the read of the store stays, also when open() runs again after a failure', async () => {
  const BC = fakeBroadcast();
  const store = await openLightStore({ chainId: CHAIN, saved: false, buildClearNumber: 0 });
  const other = new BC(`nodus.light.${CHAIN}`);
  let reads = 0;
  const slow = { ...store, async readLock() { if (reads++ === 0) { other.postMessage({ type: 'locked' }); await new Promise(resolve => setImmediate(resolve)); } return { total: 0, uncleared: 0 }; } };
  const light = new Light({
    chainId: CHAIN, entries: [1, 2].map(n => ({ label: `e${n}`, host: `203.0.${n}.10`, port: 443, pin: hex(n) })), build: { clearNumber: 0, examinedHeight: 0 },
    saved: false, store: slow, BroadcastChannel: BC, moduleFactory: async () => { throw new Error('no module here'); },
  });
  await assert.rejects(light.open(), /no module here/);
  assert.equal(light.status().locked, true, 'the lock heard before the read is not overwritten by the store, which had none yet');
  await assert.rejects(light.open(), /no module here/);
  assert.equal(light.status().locked, true, 'nor when open() runs again: only a clear lifts it');
});

test('S.FAULT: the newest trusted block is taken over from the module before the error is thrown', () => {
  const source = readFileSync(new URL('../src/nodus/light.js', import.meta.url), 'utf8');
  assert.match(source, /case S\.FAULT:\n[^\n]*\n[^\n]*\n\s+await this\.#takeTrusted\(\)\.catch\(\(\) => \{\}\);\n\s+throw new LightError\(`The light module failed/);
});

test('close() over the real Light: the waiting update() ends with "closed" at once, the Web Lock is free, the store bridge is cut', { skip: SKIP }, async () => {
  const locks = tabs().locks;
  const store = await openLightStore({ chainId: 'ab'.repeat(32), saved: false, buildClearNumber: 1 });
  let asleep;
  const sleeping = new Promise(resolve => { asleep = resolve; });
  const { light } = await makeLight({ saved: true, store, locks, sleep: () => { asleep(); return new Promise(() => {}); } }, { tip: { '*': 20 } });
  await light.open();
  const providers = light.status().providers;
  for (const p of providers) await light.module.script(p.index, 0, 40);            // the chain moved on
  for (const p of providers.slice(1)) await light.module.script(p.index, 3, 18);   // every witness is behind: a wait opens
  const pending = light.update({ maxMs: 3_600_000 });
  pending.catch(() => {});
  assert.equal(await Promise.race([sleeping.then(() => 'asleep'), pending.then(r => `ended: ${r.state}`, e => `failed: ${e.message}`)]), 'asleep', 'the wait of the witness is open');
  const closed = await Promise.race([light.close().then(() => 'closed'), delay(2000).then(() => 'hung')]);
  assert.equal(closed, 'closed', 'close() does not wait for the sleep of the wait');
  await assert.rejects(pending, error => error.code === 'closed');
  assert.equal(light.status().state, 'closed');
  assert.equal(await locks.request(`nodus.light.${'ab'.repeat(32)}`, { ifAvailable: true }, held => held !== null), true, 'the Web Lock is free');
});

test('one entry node answers and two that agree cannot be had: could-not-check, the wallet works as today; no entry node answers: case 5', { skip: SKIP }, async () => {
  {
    const { light } = await makeLight({ entries: [{ label: 'entry-1', host: '203.0.1.10', port: 443, pin: hex(1) }, { label: 'entry-1b', host: '203.0.9.10', port: 443, pin: hex(1) }] }, { tip: { '*': 20 } });
    assert.equal((await light.open()).state, 'could-not-check');
    await light.close();
  }
  {
    const { light } = await makeLight({}, { tip: { '*': 0 } });
    assert.equal((await light.open()).state, 'no-starting-block');
    await light.close();
  }
});
