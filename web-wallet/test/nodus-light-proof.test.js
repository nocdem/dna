// What the module does BEFORE it judges a proof: the age rule and the fetch of
// the header h + 1 (plan 9.3), with a state-proof answer the module can READ but
// not verify (test/nodus-light-harness.js rawProof: the reply frame decodes, its
// content proves nothing, so every check after the header fetch fails).
//
// RAN THE TEST BUILD (-DNODUS_LIGHT_TEST) over scripted sessions; needs
// NODUS_LIGHT_TEST_BUILD and NODUS_LIGHT_CHAIN_FILE; without them SKIPPED.
//
// What each proves, and how it FAILS on the code before the correction:
//   an old proof is refused before any block is asked   h = 5 while the newest
//       verified height the caller gives is 100: TOO_OLD, and the number of
//       light-block requests (nl_stat 4) does not move; a proof 37 under a tip of
//       40 DOES make requests (the control: the counter counts). BEFORE: the
//       header h + 1 was fetched first (up to 1024 single fetches backwards), the
//       age was judged after.
//   a witness behind during a header fetch opens THE wait   stat 3 = 1 for height
//       38; a proof for another height does not call the library (requests do
//       not move) and gets NO_HEADER; the next update() asks for 38. BEFORE: the
//       wait was not recorded (stat 3 = 0), a second proof pushed it out.
//   other priorities during a header fetch   NO_HEADER with reason 'diverge'; the
//       pair is noted, the next update() rebuilds FIRST and takes ONE step (BEFORE:
//       it stepped, diverged and rebuilt: two steps).
//   the page takes over the newest trusted block after a check   the header 38 was
//       verified and kept; newestVerified() is 38 afterwards (BEFORE: 18).
// How they could pass falsely: the answer is not a proof, so nothing here says a
// proof is accepted; the request counter counts the scripted sessions' light-block
// requests only. Leaves behind: nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeLight, SKIP, rawProof, aCoin } from './nodus-light-harness.js';
import { RES } from '../src/nodus/light.js';

const opts = { skip: SKIP };
const keyOf = n => new Uint8Array(64).fill(n);
const ask = (light, h, newestVerified) => light.checkCoinsProof({
  raw: rawProof({ h, nKeys: 1 }), keys: [keyOf(1)], nodeGeneration: 8,
  newestVerified: newestVerified ?? light.newestVerified(), coins: [aCoin(1)],
});
async function opened() {
  const made = await makeLight({}, { tip: { '*': 20 } });
  await made.light.open();
  for (const label of Object.keys(made.world.nodes)) await made.light.module.script(made.world.nodes[label], 0, 40);
  return made;
}

test('an old proof is refused before any block is asked', opts, async () => {
  const { light } = await opened();
  const before = await light.module.stat(4);
  const old = await ask(light, 5, 100);
  assert.equal(old.class, 'TOO_OLD');
  assert.equal(await light.module.stat(4), before, 'no light block was asked');
  const control = await ask(light, 37, 37);
  assert.notEqual(control.class, 'TOO_OLD');
  assert.ok((await light.module.stat(4)) > before, 'the counter counts: a proof within the rule fetches its header');
  await light.close();
});

test('a witness behind during a header fetch opens the one wait; another proof does not touch it', opts, async () => {
  const { light } = await opened();
  for (const p of light.status().providers.slice(1)) await light.module.script(p.index, 3, 18);   // behind
  const first = await ask(light, 37);
  assert.equal(first.class, 'NO_HEADER');
  assert.equal(await light.module.stat(3), 1, 'the wait is open');
  assert.equal(await light.module.stat(7), 38, 'for the height of the header');
  const requests = await light.module.stat(4);
  const other = await ask(light, 39);
  assert.equal(other.class, 'NO_HEADER');
  assert.equal(await light.module.stat(4), requests, 'the library is not called while the wait is for another height');
  assert.equal(await light.module.stat(7), 38, 'and the wait is still for 38');
  const step = await light.update({ maxMs: 1000 });
  assert.equal(step.asked, 38, 'a step asks for the open wait\'s height');
  assert.equal(step.waiting, true);
  await light.close();
});

test('other priorities during a header fetch: noted, and the next update() rebuilds first', opts, async () => {
  const { light } = await opened();
  const providers = light.status().providers;
  await light.module.script(providers[1].index, 4, 1);
  const r = await ask(light, 37);
  assert.equal(r.class, 'NO_HEADER');
  assert.equal(r.reason, 'diverge');
  const stepsBefore = await light.module.stat(1);
  const built = await light.module.stat(0);
  const u = await light.update();
  assert.equal(u.state, 'ok');
  assert.equal(u.trustedHeight, 38);
  assert.equal(await light.module.stat(0), built + 1, 'the object was rebuilt once');
  assert.equal((await light.module.stat(1)) - stepsBefore, 1, 'and ONE step was taken: it did not diverge again');
  await light.close();
});

test('after a check the page takes over the newest trusted block of the module', opts, async () => {
  const { light } = await opened();
  assert.equal(light.newestVerified(), 18);
  const r = await ask(light, 37);                      // the header 38 is fetched, verified and kept
  assert.notEqual(r.class, 'NO_HEADER');
  assert.equal(light.newestVerified(), 38);
  assert.equal(light.status().trusted.height, 38);
  assert.equal(await light.module.res(RES.TRUSTED), 38);
  await light.close();
});
