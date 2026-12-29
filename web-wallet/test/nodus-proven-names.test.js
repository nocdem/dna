// The name of an address is shown only when it is proven — package W2 of docs/plans/approved/2026-12-29-wallet-node-list.md,
// section 9, row "Address to name"; src/nodus/proven-names.js, src/adapters/nodus.js ownChainName.
//
// WHAT EACH PROVES
//   a proven name      the node's answer is proven for exactly this owner; the name is shown as a name and kept for the session
//                      (a second question asks nobody).
//   a false name       a proof that says the name belongs to someone else, or to nobody, or a node that is provably wrong: never a
//                      name, also at an entry node (a false proof is not "no proof").
//   no proof           a name from an ENTRY node counts as before ('reported', and the answer says `reportedByOne`); the same answer
//                      from a node the wallet did not come with is 'unknown'. "No name" cannot be proven: an entry node's "none",
//                      otherwise 'unknown'.
//   the entry node     it is read before and after: a session that moved between them counts as not an entry node.
//   several names      asked together they make few rounds, never two at the same time, and each round is ONE request with all its
//                      names (17 names: one or two requests, never 17); two owners asked for the same name share the key.
//   the own name       adapters ownChainName gives the name only when it is proven or an entry node's; otherwise it throws.
// HOW THEY COULD PASS FALSELY: the client, the light client and the proofs' answers are stand-ins the test writes; they prove the
// wallet's decisions on the answers it is given, not that the real light module reads a real proof right
// (test/nodus-light-proof.test.js checks the real module's refusals) nor that a real node lies in this way. `rounds` records every
// call of proveNames and `stateProof` every request, so a pass cannot come from names that were never proven. They leave nothing behind.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPaymentProofs, createCoinBook } from '../src/nodus/coin-proofs.js';
import { provenNameOf, provenNameAnswer, NAME_UNPROVEN_TEXT } from '../src/nodus/proven-names.js';
import { ownChainName } from '../src/adapters/nodus.js';

const hex = (n, len = 128) => n.toString(16).padStart(2, '0').repeat(len / 2);
const OWN = hex(0xaa), ENTRY_FP = hex(0xe1), OTHER_FP = hex(0xe2);

// A client at `fp` that knows `names` (owner -> name), a light client whose proof answers `proof(item)` for each name (a state, or
// 'BAD' for a provably wrong answer), and the verifier the surfaces give it. `entry`: the fingerprints that are entry nodes.
// `light: false`: the light client cannot be used now. `verifier: false`: a surface with no light client.
function world({ names = {}, fps = [ENTRY_FP], entry = [ENTRY_FP], proof = () => 'OWNED', light = true, verifier = true } = {}) {
  const seen = { nameOf: [], stateProof: [], rounds: [], parallel: 0, maxParallel: 0 };
  let at = 0;
  const client = {
    state: 'ready', nameable: true, proofable: true, fingerprint: OWN,
    serverFingerprint: () => fps[Math.min(at, fps.length - 1)],
    nameOf: async ({ owner }) => {
      seen.nameOf.push(owner);
      const name = names[owner];
      return name ? { found: true, committedHeight: '1000', name, registeredHeight: '900' } : { found: false, committedHeight: '1000' };
    },
    stateProof: async request => { seen.stateProof.push(request); return { raw: Uint8Array.of(1), serverError: 0 }; }
  };
  const nodeList = {
    withLight: async use => (light
      ? { ok: true, value: await use({ newestVerified: () => 100, checkNamesProof: async ({ items }) => {
        const states = items.map(item => proof(item));
        return states.includes('BAD') ? { class: 'BAD_NODE', height: 98 } : { class: 'RIGHT', height: 98, states };
      } }) }
      : { ok: false, reason: 'being-checked' })
  };
  const proofs = createPaymentProofs({ client, address: OWN, nodeList, book: createCoinBook(), sleep: async () => {}, now: () => 0 });
  const real = proofs.proveNames;
  proofs.proveNames = async (items, options) => {
    seen.rounds.push(items.length); seen.parallel++; seen.maxParallel = Math.max(seen.maxParallel, seen.parallel);
    try { await new Promise(resolve => setTimeout(resolve, 5)); return await real(items, options); } finally { seen.parallel--; }
  };
  if (verifier) client.verifier = { proofs, isEntry: fp => entry.includes(fp), entryNode: () => entry.includes(client.serverFingerprint()) };
  return { client, seen, advance: () => { at++; } };
}

test('a proven name is shown as a name, and is not proven again in the same session', async () => {
  const { client, seen } = world({ names: { [hex(0x01)]: 'alice' } });
  assert.deepEqual(await provenNameOf(client, hex(0x01)), { kind: 'proven', name: 'alice', committedHeight: '1000' });
  assert.equal(seen.stateProof.length, 1, 'the name was proven: leg 4 was asked');
  assert.equal(seen.stateProof[0].leg, 4);
  assert.deepEqual((await provenNameOf(client, hex(0x01))).kind, 'proven');
  assert.equal(seen.nameOf.length, 1, 'the second question asks no node');
  assert.equal(seen.stateProof.length, 1, 'and proves nothing again');
});

test('a false name is never a name: a proof that says another owner or a free name, or a provably wrong node', async () => {
  for (const verdict of ['OTHER', 'FREE', 'BAD']) {
    // at an entry node too: a false proof is not "no proof"
    const { client, seen } = world({ names: { [hex(0x02)]: 'mallory' }, proof: () => verdict });
    assert.deepEqual(await provenNameOf(client, hex(0x02)), { kind: 'unknown', disproven: true }, verdict);
    assert.equal(seen.rounds.length, 1, `the node's answer was proven (${verdict}), not taken`);
  }
});

test('a name without a proof: an entry node\'s word counts and is marked, another node\'s word does not', async () => {
  const atEntry = world({ names: { [hex(0x03)]: 'alice' }, light: false });
  assert.deepEqual(await provenNameOf(atEntry.client, hex(0x03)), { kind: 'reported', name: 'alice', committedHeight: '1000' });
  assert.deepEqual(await provenNameAnswer(atEntry.client, hex(0x03)), { found: true, name: 'alice', committedHeight: '1000', reportedByOne: true });
  const atOther = world({ names: { [hex(0x03)]: 'alice' }, light: false, fps: [OTHER_FP], entry: [ENTRY_FP] });
  assert.deepEqual(await provenNameOf(atOther.client, hex(0x03)), { kind: 'unknown' });
  assert.equal(atOther.seen.rounds.length, 1, 'a proof was tried first');
});

test('a proven name carries no mark', async () => {
  const { client } = world({ names: { [hex(0x0b)]: 'alice' } });
  assert.deepEqual(await provenNameAnswer(client, hex(0x0b)), { found: true, name: 'alice', committedHeight: '1000' });
});

test('"no name" cannot be proven: an entry node\'s answer is "none", any other node\'s is unknown', async () => {
  const atEntry = world({});
  assert.deepEqual(await provenNameOf(atEntry.client, hex(0x04)), { kind: 'none', committedHeight: '1000' });
  assert.equal(atEntry.seen.rounds.length, 0, 'nothing to prove');
  const atOther = world({ fps: [OTHER_FP] });
  assert.deepEqual(await provenNameOf(atOther.client, hex(0x04)), { kind: 'unknown' });
});

test('the entry node is read before and after: a session that moved to another node in between is not an entry node', async () => {
  // the fingerprint is the entry node's before the question and another's after it (the module redials by itself)
  const moving = world({ names: { [hex(0x05)]: 'alice' }, light: false, fps: [ENTRY_FP, OTHER_FP], entry: [ENTRY_FP] });
  const original = moving.client.nameOf;
  moving.client.nameOf = async args => { const answer = await original(args); moving.advance(); return answer; };
  assert.deepEqual(await provenNameOf(moving.client, hex(0x05)), { kind: 'unknown' });
});

test('a surface with no light client counts as before: the node\'s answer is used', async () => {
  const bare = world({ names: { [hex(0x06)]: 'alice' }, verifier: false });
  assert.equal((await provenNameOf(bare.client, hex(0x06))).kind, 'reported');
  assert.equal((await provenNameOf(bare.client, hex(0x07))).kind, 'none');
});

test('a failed question is an error, not a name and not "no name"', async () => {
  const { client } = world({ names: {} });
  client.nameOf = async () => { throw new Error('the node did not answer'); };
  await assert.rejects(provenNameOf(client, hex(0x08)), /did not answer/);
  client.nameOf = async () => ({ found: true, committedHeight: '1', name: 'NOT A NAME', registeredHeight: '5' });
  await assert.rejects(provenNameOf(client, hex(0x08)), /invalid name/);
});

test('several names asked together are proven in few rounds, never two rounds at once, each name once', async () => {
  const owners = [1, 2, 3, 4, 5, 6].map(n => hex(0x10 + n));
  const names = Object.fromEntries(owners.map((owner, i) => [owner, `person${i}`]));
  const { client, seen } = world({ names });
  const results = await Promise.all(owners.map(owner => provenNameOf(client, owner)));
  assert.deepEqual(results.map(r => r.kind), owners.map(() => 'proven'));
  assert.deepEqual(results.map(r => r.name), owners.map((_, i) => `person${i}`));
  assert.equal(seen.rounds.reduce((a, b) => a + b, 0), 6, 'every name was proven once');
  assert.ok(seen.rounds.length <= 2, `rounds: ${seen.rounds}`);
  assert.equal(seen.maxParallel, 1, 'one proof round at a time');
  // the same names again: nothing is asked
  await Promise.all(owners.map(owner => provenNameOf(client, owner)));
  assert.equal(seen.nameOf.length, 6);
});

// A node gives all strangers together a few proofs a second (nodus_witness_state_proof.h NODUS_ADM_PROOF_STRANGER_MILLI): one request
// for each name would be refused for a longer list. Each round is ONE request whose keys are its names.
test('17 names make one or two requests, never 17', async () => {
  const owners = Array.from({ length: 17 }, (_, n) => hex(0x40 + n));
  const names = Object.fromEntries(owners.map((owner, i) => [owner, `member${i}`]));
  const { client, seen } = world({ names });
  const results = await Promise.all(owners.map(owner => provenNameOf(client, owner)));
  assert.deepEqual(results.map(r => r.kind), owners.map(() => 'proven'));
  assert.ok(seen.stateProof.length >= 1 && seen.stateProof.length <= 2, `requests: ${seen.stateProof.length}`);
  assert.deepEqual(seen.stateProof.map(request => request.leg), seen.stateProof.map(() => 4));
  assert.equal(seen.stateProof.reduce((sum, request) => sum + request.keys.length, 0), 17, 'every name is a key of some request');
});

test('two owners asked for one name share the key and are judged each for its own owner', async () => {
  const [a, b] = [hex(0x71), hex(0x72)];
  const { client, seen } = world({ names: { [a]: 'sameone', [b]: 'sameone' }, proof: item => (item.ownerHex === a ? 'OWNED' : 'OTHER') });
  const [first, second] = await Promise.all([provenNameOf(client, a), provenNameOf(client, b)]);
  assert.equal(first.kind, 'proven'); assert.equal(second.kind, 'unknown', 'the name belongs to the first owner only');
  assert.equal(seen.stateProof.length, 1);
  assert.deepEqual(seen.stateProof[0].keys.map(key => new TextDecoder().decode(key)), ['sameone'], 'one key for the two owners');
});

test('the same name asked twice at once is proven once', async () => {
  const { client, seen } = world({ names: { [hex(0x30)]: 'alice' } });
  const [a, b] = await Promise.all([provenNameOf(client, hex(0x30)), provenNameOf(client, hex(0x30))]);
  assert.deepEqual([a.kind, b.kind], ['proven', 'proven']);
  assert.equal(seen.rounds.reduce((x, y) => x + y, 0), 1);
});

test('provenNameAnswer and the wallet\'s own name: a proven name is an answer, an unproven one is an error', async () => {
  const good = world({ names: { [OWN]: 'myname' } });
  assert.deepEqual(await ownChainName({ client: good.client, from: OWN }), { found: true, name: 'myname' });
  assert.deepEqual(await provenNameAnswer(world({}).client, hex(0x40)), { found: false, committedHeight: '1000' });
  const lie = world({ names: { [OWN]: 'myname' }, proof: () => 'OTHER' });
  await assert.rejects(ownChainName({ client: lie.client, from: OWN }), error => error.message === NAME_UNPROVEN_TEXT && error.disproven === true, 'shown to be false');
  const away = world({ names: { [OWN]: 'myname' }, light: false, fps: [OTHER_FP] });
  await assert.rejects(ownChainName({ client: away.client, from: OWN }), error => error.message === NAME_UNPROVEN_TEXT && error.disproven === undefined, 'no proof could be had');
  // an entry node's word with no proof: the name, marked
  const reported = world({ names: { [OWN]: 'myname' }, light: false });
  assert.equal((await ownChainName({ client: reported.client, from: OWN })).reportedByOne, true);
});
