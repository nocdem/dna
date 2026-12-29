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
//   a payment's answer waits for its header in the REAL module (plan 6.5)   src/nodus/
//       coin-proofs.js over this light client: the node answers at 37, the header 38
//       is not there; the round decides nothing and the node is asked ONCE; when the
//       header is there the SAME bytes are judged (here: false, nothing is freed) and
//       dropped, and the next question is a new one. BEFORE (the first delivery): the
//       answer was thrown away at NO_HEADER, the node was asked again every round.
// How they could pass falsely: the answer is not a proof, so nothing here says a
// proof is accepted; the request counter counts the scripted sessions' light-block
// requests only. Leaves behind: nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeLight, SKIP, rawProof, aCoin } from './nodus-light-harness.js';
import { RES } from '../src/nodus/light.js';
import { createPaymentProofs, createCoinBook } from '../src/nodus/coin-proofs.js';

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

test('a payment\'s answer waits for its header: one question, the same bytes judged when the header is there', opts, async () => {
  const { light, world } = await opened();
  const others = light.status().providers.slice(1);
  for (const p of others) await light.module.script(p.index, 3, 18);                  // behind: no header 38 yet
  const id = '01'.repeat(64), own = 'aa'.repeat(64);
  let asked = 0, t = 0;
  const judged = [];
  const client = { proofable: true, list: async () => ({ tip: '37', coins: [], truncated: false }), stateProof: async () => { asked++; return { raw: rawProof({ h: 37 }), serverError: 0 }; } };
  const facade = { newestVerified: () => light.newestVerified(), checkCoinsProof: async args => { const out = await light.checkCoinsProof(args); judged.push(out.class); return out; } };
  const proofs = createPaymentProofs({ client, address: own, book: createCoinBook(), now: () => t, nodeList: { withLight: async use => ({ ok: true, value: await use(facade) }) } });
  const payment = { hash: '11'.repeat(64), to: 'bb'.repeat(64), inputs: [id], created: [], base: '20', expiryHeight: '110', leaves: { [id]: { amount: '1', tokenId: '00'.repeat(64), txHash: '07'.repeat(64), outputIndex: 0, unlockBlock: '0' } } };
  for (let round = 1; round <= 2; round++) {
    assert.deepEqual(await proofs.checkPayment(payment), { unavailable: 'no-header' }, `round ${round}`);
    t += 5000; world.clockMs += 5000;
  }
  assert.equal(asked, 1, 'the kept answer is read again, the node is not asked again');
  assert.deepEqual(judged, ['NO_HEADER', 'NO_HEADER']);
  for (const p of others) await light.module.script(p.index, 3, 0);                   // they have caught up: the header is there
  // the library asks a witness that was behind again only after 2 x drift + lag = 30 s (cmt_light_detector.c, DD2)
  assert.deepEqual(await proofs.checkPayment(payment), { unavailable: 'no-header' }, 'not before the 30 s are over');
  t += 25_000; world.clockMs += 25_000;
  const third = await proofs.checkPayment(payment);
  assert.equal(light.newestVerified(), 38, 'the header h + 1 was verified');
  assert.equal(judged.length, 4); assert.notEqual(judged[3], 'NO_HEADER', 'the same bytes were judged');
  assert.equal(third.free, undefined, 'bytes that prove nothing free nothing'); assert.equal(third.final, undefined);
  assert.equal(asked, 1);
  assert.deepEqual(await proofs.checkPayment(payment), { unavailable: 'paced' }, 'nothing was left behind');
  await light.close();
});

// Several names in ONE answer (checkNamesProof, plan 9 row "Address to name"): the keys are the names of the items, each name once.
// With rawProof's answer (it decodes but proves nothing) the module reads the keys, fetches its header and refuses: the class is
// handed out as the class of the whole answer and no state at all; a call that is wrong is refused before the module is touched.
// BEFORE: only checkNameProof, one name to an answer.
const owner = 'aa'.repeat(64);
test('several names in one answer: one class for the whole answer and no state when it is not RIGHT', opts, async () => {
  const { light } = await opened();
  const items = [{ name: 'alice', ownerHex: owner, registeredHeight: 5 }, { name: 'bob', ownerHex: owner, registeredHeight: 6 }];
  const many = await light.checkNamesProof({ raw: rawProof({ h: 37, nKeys: 2 }), items, nodeGeneration: 8, newestVerified: 37 });
  assert.notEqual(many.class, 'RIGHT'); assert.equal(many.states ?? null, null, 'no state is handed out');
  // two owners asked for the same name share ONE key: the answer carries one key and is read as such
  const shared = await light.checkNamesProof({ raw: rawProof({ h: 37, nKeys: 1 }), items: [items[0], { ...items[0], ownerHex: 'bb'.repeat(64) }], nodeGeneration: 8, newestVerified: 37 });
  assert.notEqual(shared.class, 'CALLER'); assert.equal(shared.states ?? null, null);
  // the answer has two keys but one name was asked: the module refuses the count
  const wrongCount = await light.checkNamesProof({ raw: rawProof({ h: 37, nKeys: 2 }), items: [items[0]], nodeGeneration: 8, newestVerified: 37 });
  assert.notEqual(wrongCount.class, 'RIGHT');
  // a call that is wrong: no items, a bad owner, more than 128 names
  assert.equal((await light.checkNamesProof({ raw: rawProof({ h: 37 }), items: [], newestVerified: 37 })).class, 'CALLER');
  assert.equal((await light.checkNamesProof({ raw: rawProof({ h: 37 }), items: [{ name: 'alice', ownerHex: 'xx', registeredHeight: 5 }], newestVerified: 37 })).class, 'CALLER');
  const tooMany = Array.from({ length: 129 }, (_, i) => ({ name: `name${i}`, ownerHex: owner, registeredHeight: 5 }));
  assert.equal((await light.checkNamesProof({ raw: rawProof({ h: 37, nKeys: 129 }), items: tooMany, newestVerified: 37 })).class, 'CALLER');
  // checkNameProof is the call with one item
  const one = await light.checkNameProof({ raw: rawProof({ h: 37 }), name: 'alice', ownerHex: owner, registeredHeight: 5, nodeGeneration: 8, newestVerified: 37 });
  assert.notEqual(one.class, 'RIGHT'); assert.equal(one.state, null);
  await light.close();
});
