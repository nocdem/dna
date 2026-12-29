// The list refresh waits for the block after its proof (light.js refreshList, nextBlockMade; nodus-light-wasm.c g_pend).
//
// A node proves its newest height h, and that state stands in the header of h + 1, which is not made yet. Before the
// correction the refresh gave up after about 17 s (each of three nodes asked once, every answer at an unfinished height) and the
// wallet tried again after 1, 2, 5 and 10 minutes: on a real network of seven nodes a new wallet had no learned node for
// 3.5 minutes, in one run for more than 5 (stagef test_wallet_node_list.sh part a, 2026-12-29).
//
// What this proves: nextBlockMade alone (pure); and refreshList over the TEST BUILD with scripted sessions, whose module
// calls nl_refresh_list and nl_probe_tip are replaced per instance:
//   - the SAME node is asked again when another node names a higher block, and no other node is asked in between
//   - the wait ends after waitMs, the kept answer is dropped, no other node is asked (the block is missing for all)
//   - a height that no other node knows is not waited for: the next node is asked at once
//   - another node that names a higher block which the light client does not get: no loop without a pause, the wait still ends
// How it could pass falsely: that the module really goes on with the kept answer is not seen here; the network run shows it.
// Without NODUS_LIGHT_TEST_BUILD and NODUS_LIGHT_CHAIN_FILE the refreshList tests are SKIPPED. Leaves behind: nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeLight, SKIP } from './nodus-light-harness.js';
import { nextBlockMade, R } from '../src/nodus/light.js';

const clock = () => { const slept = []; return { slept, sleep: async ms => { slept.push(ms); } }; };

test('the block after the proof: made, not yet, ahead of everybody, nobody answers', async () => {
  let c = clock(), at = 0;
  assert.deepEqual(await nextBlockMade({ height: 10, tips: async () => [++at > 2 ? 11 : 10], sleep: c.sleep, waitMs: 75000 }), { state: 'made', waited: 10000 });
  assert.deepEqual(c.slept, [5000, 5000]);
  c = clock();
  assert.deepEqual(await nextBlockMade({ height: 10, tips: async () => [10, 9], sleep: c.sleep, waitMs: 12000 }), { state: 'not-yet', waited: 10000 });
  c = clock();
  assert.deepEqual(await nextBlockMade({ height: 12, tips: async () => [10, 9], sleep: c.sleep, waitMs: 75000 }), { state: 'ahead', waited: 0 });
  assert.equal((await nextBlockMade({ height: 11, tips: async () => [10], sleep: c.sleep, waitMs: 0 })).state, 'not-yet', 'one block above the others is a node that is a moment quicker');
  assert.equal((await nextBlockMade({ height: 11, tips: async () => [], sleep: c.sleep, waitMs: 5000 })).state, 'not-yet', 'nobody answers: it waits, and ends');
});

// refreshList with scripted module answers. `answer(call)` gives the result of the n-th nl_refresh_list, `tipOf(index, ms)` the
// height a node names after ms of waiting.
async function refreshWith({ answer, tipOf, waitMs }) {
  const calls = [], drops = { n: 0 }, started = {};
  const world = { tip: { '*': 20 } };
  const { light } = await makeLight({
    onInstance: (inst, { role }) => {
      inst.setBridge('nlFile', world.chain.bytes);
      if (role !== 'main') return;
      const probe = inst.probeTip.bind(inst);
      inst.probeTip = async i => (started.on ? { code: R.OK, tip: tipOf(i, world.clockMs - started.ms) } : probe(i));
      inst.refreshList = async i => { calls.push(i); return answer({ n: calls.length, index: i, ms: world.clockMs - started.ms }); };
      inst.refreshDrop = async () => { drops.n++; };
      inst.nodeAddrs = async () => ({ code: 0, rows: [] });
    }
  }, world);
  await light.open();
  assert.equal((await light.update()).state, 'ok');
  started.on = true; started.ms = world.clockMs;
  const out = await light.refreshList({ waitMs });
  const waited = world.clockMs - started.ms;
  await light.close();
  return { out, calls, drops: drops.n, waited };
}
const missing = height => ({ code: R.NO_HEADER, height });
const right = { code: R.OK, members: [], settings: [], height: 20, epoch: 0 };
const opts = { skip: SKIP };

test('the same node goes on with its answer when the next block is there', opts, async () => {
  const r = await refreshWith({ waitMs: 75000, answer: ({ n }) => (n === 1 ? missing(20) : right), tipOf: (i, ms) => (ms >= 40000 ? 21 : 20) });
  assert.equal(r.out.ok, true);
  assert.equal(r.calls.length, 2); assert.equal(r.calls[0], r.calls[1], 'no other node was asked');
  assert.equal(r.waited, 40000);
  assert.equal(r.drops, 0);
});

test('no next block within the wait: it ends, the answer is dropped, no other node is asked', opts, async () => {
  const r = await refreshWith({ waitMs: 75000, answer: () => missing(20), tipOf: () => 20 });
  assert.equal(r.out.ok, false); assert.equal(r.out.last, R.NO_HEADER);
  assert.equal(r.calls.length, 1); assert.equal(r.drops, 1);
  assert.ok(r.waited <= 75000, `${r.waited}`);
});

test('a height nobody else knows is not waited for: the next node is asked', opts, async () => {
  const r = await refreshWith({ waitMs: 75000, answer: ({ n }) => (n === 1 ? missing(5000) : right), tipOf: () => 20 });
  assert.equal(r.out.ok, true); assert.equal(r.calls.length, 2); assert.notEqual(r.calls[0], r.calls[1]);
  assert.equal(r.waited, 0); assert.equal(r.drops, 1);
});

test('a node that names a block the light client does not get: every round pauses and the wait ends', opts, async () => {
  const r = await refreshWith({ waitMs: 20000, answer: () => missing(20), tipOf: () => 900 });
  assert.equal(r.out.ok, false); assert.equal(r.calls.length, 6, 'the first question, one at once and one after each of the four pauses');
  assert.equal(r.waited, 20000); assert.equal(r.drops, 1);
});
