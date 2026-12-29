// The light module and src/nodus/light.js over SCRIPTED sessions — the rows of
// plan 12.1 (package L2) that can be produced without a network.
//
// RAN THE TEST BUILD (-DNODUS_LIGHT_TEST), not the shipped module: only it has
// the scripted provider. Needs NODUS_LIGHT_TEST_BUILD and NODUS_LIGHT_CHAIN_FILE
// (test/nodus-light-harness.js); without them every test here is SKIPPED, which
// is missing coverage, not a pass.
//
// What each test proves:
//   first start     the starting block is two below the tip, the first step
//                   verifies the block two below the new tip (D9)
//   busy primary    a primary that answers "busy" is replaced and the step ends
//   held back       a primary that stands still while another node is ahead:
//                   the object is rebuilt with another primary (5.1)
//   witness behind  the wait: the SAME height is asked again after the tip moved
//                   on, and the object is not rebuilt (stat 0 counts objects)
//   diverge         other proposer priorities: the pair is not used together
//                   again and the second try saves the block, whether the first
//                   witness diverges or the second one after the first matched;
//                   with both witnesses diverging: "could not be checked",
//                   nothing saved
//   48 hours        a stored block 47 h old is used, exactly 48 h and 49 h old
//                   are not (a new starting block is asked, none can be taken)
//   lock before dial the stored lock written between two dials of one order: no
//                   learned node is dialled after it and none stays in the order
// How they could pass falsely: the scripted provider and the real client agree
// on a file the same generator wrote (the check of signatures is the library's,
// tested natively by test_nodus_light); a step that ended "ok" because the tip
// never moved — each test asserts the height it reached. Leaves behind: nothing
// (memory stores, no files).
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeLight, SKIP, LEARNED, readChain } from './nodus-light-harness.js';
import { openLightStore } from '../src/nodus/light-store.js';
import { RES } from '../src/nodus/light.js';

const opts = { skip: SKIP };
const setTip = (light, world, label, value) => light.module.script(world.nodes[label], 0, value);

async function opened(extra = {}, world = {}) {
  const made = await makeLight(extra, world);
  world.tip['*'] = 20;
  await made.light.open();
  return made;
}

test('first start: root two below the tip, then the block two below the new tip', opts, async () => {
  const { light, world } = await opened();
  assert.equal(light.status().trusted.height, 18);
  for (const label of Object.keys(world.nodes)) await setTip(light, world, label, 40);
  const r = await light.update();
  assert.equal(r.state, 'ok');
  assert.equal(r.asked, 38);
  assert.equal(r.trustedHeight, 38);
  assert.equal(await light.module.stat(0), 1);          // one client object
  await light.close();
});

test('the primary answers busy: another one takes its place and the step ends', opts, async () => {
  const { light, world } = await opened();
  for (const label of Object.keys(world.nodes)) await setTip(light, world, label, 40);
  const first = light.status().providers[0];
  await light.module.script(first.index, 1, 1);          // busy
  const r = await light.update();
  assert.equal(r.state, 'ok');
  assert.equal(r.trustedHeight, 38);
  assert.notEqual(await light.module.res(RES.PRIMARY), first.index, 'the library replaced the primary');
  await light.close();
});

test('the primary stands still while another node is ahead: the object is rebuilt with another primary', opts, async () => {
  const { light, world } = await opened();
  const primary = light.status().providers[0];
  for (const label of Object.keys(world.nodes)) await setTip(light, world, label, 40);
  await light.module.script(primary.index, 0, 20);       // holds back
  const r = await light.update();
  assert.equal(r.state, 'ok');
  assert.equal(r.trustedHeight, 38);
  assert.equal(await light.module.stat(0), 2, 'one rebuild, no more');
  await light.close();
});

test('a witness is behind: the same height is asked again after the tip moved on, the object stays', opts, async () => {
  const { light, world } = await opened();
  const providers = light.status().providers;
  for (const label of Object.keys(world.nodes)) await setTip(light, world, label, 40);
  for (const p of providers.slice(1)) await light.module.script(p.index, 3, 18);   // serves nothing above 18
  const first = await light.update({ maxMs: 1000 });
  assert.equal(first.waiting, true, 'the wait is open');
  assert.equal(first.asked, 38);
  assert.equal(light.status().trusted.height, 18, 'nothing was saved');
  // the tip moves on, the witnesses catch up, 30 s pass
  for (const label of Object.keys(world.nodes)) await setTip(light, world, label, 50);
  for (const p of providers.slice(1)) await light.module.script(p.index, 3, 0);
  world.clockMs += 31_000;
  const second = await light.update();
  assert.equal(second.state, 'ok');
  assert.equal(second.asked, 38, 'the SAME height, not the new tip - 2 (48)');
  assert.equal(second.trustedHeight, 38);
  assert.equal(await light.module.stat(0), 1, 'the object was never rebuilt');
  await light.close();
});

test('a witness reports other proposer priorities: another pair, once; both: could not be checked', opts, async () => {
  {
    const { light, world } = await opened();
    const providers = light.status().providers;
    for (const label of Object.keys(world.nodes)) await setTip(light, world, label, 40);
    await light.module.script(providers[1].index, 4, 1);
    const r = await light.update();
    assert.equal(r.state, 'ok');
    assert.equal(r.trustedHeight, 38);
    assert.equal(await light.module.stat(0), 2);
    await light.close();
  }
  {
    // the SECOND witness reports them, after the first one has matched
    const { light, world } = await opened();
    const providers = light.status().providers;
    assert.equal(providers.length, 3, 'two witnesses, else "after another one matched" is not produced');
    for (const label of Object.keys(world.nodes)) await setTip(light, world, label, 40);
    await light.module.script(providers[2].index, 4, 1);
    const r = await light.update();
    assert.equal(r.state, 'ok');
    assert.equal(r.trustedHeight, 38);
    assert.equal(await light.module.stat(0), 2, 'the first try saved nothing: the object was rebuilt once');
    const now = light.status().providers.map(p => p.index);
    assert.ok(!(now[0] === providers[0].index && now.includes(providers[2].index)), 'the pair is not used together again');
    await light.close();
  }
  {
    const { light, world } = await opened();
    const providers = light.status().providers;
    for (const label of Object.keys(world.nodes)) await setTip(light, world, label, 40);
    for (const p of providers.slice(1)) await light.module.script(p.index, 4, 1);
    const r = await light.update();
    assert.equal(r.state, 'could-not-check');
    assert.equal(light.status().trusted.height, 18, 'nothing was saved');
    await light.close();
  }
});

test('a stored block 47 h old is used; exactly 48 h and 49 h old are not', opts, async () => {
  const store = await openLightStore({ chainId: 'ab'.repeat(32), saved: false, buildClearNumber: 1 });
  const a = await opened({ store });
  const time = a.light.status().trusted.time;
  await a.light.close();
  const H = 3600 * 1000;
  for (const [hours, usable] of [[47, true], [48, false], [49, false]]) {
    const { light, world } = await makeLight({ store }, { tip: { '*': 20 } });
    world.clockMs = time * 1000 + hours * H;
    const status = await light.open();
    if (usable) assert.equal(status.trusted.height, 18, `${hours} h: the stored block is used`);
    else assert.equal(status.state, 'no-starting-block', `${hours} h: a new starting block is asked, and the old block of the nodes is too old`);
    await light.close();
  }
});

test('the starting blocks of the entry nodes disagree: no starting block, no majority', { skip: SKIP || (process.env.NODUS_LIGHT_CHAIN_FILE_B ? false : 'NODUS_LIGHT_CHAIN_FILE_B is not set: this test did not run') }, async () => {
  const other = readChain(process.env.NODUS_LIGHT_CHAIN_FILE_B);
  let helpers = 0;
  // the second entry node's instance holds another history
  const { light } = await makeLight({}, { tip: { '*': 20 }, fileOf: info => (info.role === 'helper' && ++helpers === 2 ? other.bytes : undefined) });
  const status = await light.open();
  assert.ok(['starting-blocks-disagree', 'no-starting-block'].includes(status.state));
  await light.close();
});

test('the stored lock is read before every dial of a learned node: written between two dials, none is dialled after it', opts, async () => {
  const inner = await openLightStore({ chainId: 'ab'.repeat(32), saved: false, buildClearNumber: 1 });
  let armed = false; let reads = 0;
  const store = new Proxy(inner, {
    get(target, prop) {
      if (prop === 'readLock') {
        return async () => {
          if (!armed) return target.readLock();
          reads += 1;
          return reads === 1 ? { total: 0, uncleared: 0 } : { total: 1, uncleared: 1 };   // another tab wrote it now
        };
      }
      const v = target[prop];
      return typeof v === 'function' ? v.bind(target) : v;
    },
  });
  const world = { tip: { '*': 20 } };
  const { light } = await makeLight({ store, learned: LEARNED }, world);
  await light.open();
  assert.equal(light.status().locked, false);
  await light.release({ force: true });
  // no entry node can be opened, so the order is made of learned nodes: both are
  // asked for a dial, and the lock appears between the two
  for (const label of ['entry-1', 'entry-2', 'entry-3']) world.refuse.add(label);
  armed = true;
  await light.update().catch(() => {});
  assert.equal(light.status().locked, true);
  assert.deepEqual(light.status().providers.filter(p => !p.entry), [], 'no learned node stays in the order');
  for (const l of LEARNED) {
    const index = world.nodes[l.label];
    if (index !== undefined) assert.equal(await light.module.sessInfo(index, 0), 0, `${l.label} is not open`);
  }
  await light.close();
});
