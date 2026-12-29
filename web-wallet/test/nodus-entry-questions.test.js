import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodusClient, ENTRY_UNREACHABLE_TEXT, SECOND_IDLE_MS } from '../src/nodus/client.js';
import { nameQuote, resolveChainName, senderBasis } from '../src/adapters/nodus.js';
import { provenNameOf } from '../src/nodus/proven-names.js';
import { createNodeList } from '../src/nodus/node-book.js';
import { createMockNodusModule, ENTRY_FP, FINGERPRINT, RECIPIENT } from './nodus-mock-module.js';

// Which node answers what (docs/plans/approved/2026-12-29-wallet-node-list.md section 9, the rows "not changed" and "When no proof can
// be had", and 6.8 use 2): an answer nothing can prove is asked at a node the wallet came with, over the second session, while the
// main session is at a learned node. The REAL client (src/nodus/client.js) runs over a scripted module that says which session each
// call asked. Node >= 22.14; no network, no flags, nothing left on disk. The tests falsely pass if the module's own switch
// (nsw_second_use, crypto/nodus-send-wasm.c) sent a question elsewhere: that is proven against real nodes in the trial network.
const hex = (n, len = 128) => n.toString(16).padStart(2, '0').repeat(len / 2);
const LEARNED = hex(0xe1), ENTRY_2 = hex(0xe2), ENTRY_3 = hex(0xe3), SEED = () => new Uint8Array(32).fill(7);
const node = (pin, n) => ({ host: `203.0.113.${n}`, port: 443, pin });
const ENTRIES = [node(ENTRY_FP, 1), node(ENTRY_2, 2), node(ENTRY_3, 3)];

// a ready client whose main session is at `at()`; `asked` lists [call, 'main' | the key of the node the second session is at]
async function world(t, { at = LEARNED, dead = [], entries = ENTRIES, verifier = {}, timers } = {}) {
  const mock = createMockNodusModule({ proofs: true });
  const asked = [], w = { at, asked, dead: new Set(dead), opens: [], closes: 0, second: '', mock };
  const module = mock.module;
  module.serverFingerprint = () => w.at;
  // the groups the shared scripted module does not have (src/nodus/client.js STAKE_OPS, HF6_OPS, CLAIM_OPS, VAULT_OPS, EVM_QUERY_OPS, CONNECT_OPS)
  const nothing = async () => ({});
  Object.assign(module, { stakingRules: { minDelegation: '1', selfStake: '1', commissionMaxBps: '1', undelegateLockEpochs: '1', epochLength: '1', maxDelegators: '1' }, hf6Rules: { consentWindow: '720', generation: 6 }, evmGeneration: 1,
    ...Object.fromEntries(['validators', 'delegations', 'stakeBuild', 'consentCheck', 'hf6Build', 'storageByOwner', 'hf6Bonds', 'claimStatus', 'claimBuild', 'claimSubmit',
      'vaultCreate', 'vaultOpen', 'vaultBalance', 'vaultCoins', 'vaultHistory', 'vaultPropose', 'vaultReview', 'vaultApprove', 'vaultSubmit', 'evmBuild', 'evmQuery'].map(name => [name, nothing])),
    connect: run => run(), connectSync: run => run() });
  module.secondOpen = async args => { w.opens.push(args); if (w.dead.has(args.pin)) throw new Error('Could not open a verified second connection to that node.'); w.second = args.pin; return { fingerprint: args.pin }; };
  module.secondClose = async () => { w.closes++; w.second = ''; };
  for (const name of ['validators', 'delegations', 'stakeBuild', 'hf6Build', 'storageByOwner', 'hf6Bonds', 'namePrices', 'nameBuild', 'claimStatus', 'claimBuild', 'claimSubmit', 'vaultCreate', 'vaultBalance', 'vaultCoins', 'vaultHistory', 'vaultPropose',
    'vaultReview', 'vaultApprove', 'vaultSubmit', 'evmQuery', 'nameOf', 'nameLookup', 'rulesetInfo', 'balance', 'list', 'buildAndSign', 'connect']) {
    const plain = module[name];
    module[name] = async args => { asked.push([name, mock.state.atSecond ? w.second : 'main']); await w.before?.(name); return (w.answers?.[name] ?? plain)(args, mock.state.atSecond === true); };
  }
  const client = createNodusClient({ factory: async () => module, ...timers });
  await client.unlock({ seed: SEED(), fingerprint: FINGERPRINT });
  client.setVerifier({ isEntry: fp => entries.some(e => e.pin === fp), entryNode: () => entries.some(e => e.pin === w.at), entryNodes: () => entries, ...verifier });
  asked.length = 0;
  t.after(() => client.lock());
  return Object.assign(w, { client });
}

// Fails if one of these calls asked the learned node: its answer would be shown or built on.
test('while the session is at a learned node, what nothing can prove is asked at a node the wallet came with', async t => {
  const w = await world(t);
  const calls = { evmQuery: c => c.evmAccount({ address: '0'.repeat(64) }) };
  for (const name of ['validators', 'delegations', 'stakeBuild', 'hf6Build', 'storageByOwner', 'hf6Bonds', 'namePrices', 'nameBuild', 'claimStatus', 'claimBuild', 'claimSubmit', 'vaultBalance', 'vaultCoins', 'vaultHistory', 'vaultPropose', 'vaultReview', 'vaultApprove', 'vaultSubmit']) calls[name] = c => c[name]({});
  for (const [name, call] of Object.entries(calls)) {
    w.asked.length = 0;
    // an answer the client refuses as malformed was asked all the same
    const refused = await call(w.client).then(() => '', error => error.message);
    assert.equal(w.asked.length, 1, `${name}: ${refused}`); assert.equal(w.asked[0][0], name); assert.ok(ENTRIES.some(e => e.pin === w.asked[0][1]), `${name}: ${w.asked[0][1].slice(0, 8)}`);
  }
  const before = w.opens.length; await w.client.validators(); await w.client.hf6Bonds(); await w.client.claimStatus();
  assert.ok(w.opens.length <= before + 1, 'one connection for all of them: it stays open for the next question');
  assert.equal(w.opens[0].throwaway, false, "with the wallet's own key");
  // everything else stays with the main session
  w.asked.length = 0; await w.client.balance(); await w.client.list(); await w.client.nameOf({ owner: RECIPIENT });
  assert.deepEqual(w.asked.map(([, where]) => where), ['main', 'main', 'main']);
});

test('at a node the wallet came with nothing goes to a second connection; without a node list neither', async t => {
  const w = await world(t, { at: ENTRY_FP });
  await w.client.namePrices(); assert.deepEqual(w.asked, [['namePrices', 'main']]); assert.equal(w.opens.length, 0);
  const bare = await world(t); bare.client.setVerifier({ isEntry: () => false }); bare.asked.length = 0;
  await bare.client.namePrices(); assert.deepEqual(bare.asked, [['namePrices', 'main']]); assert.equal(bare.opens.length, 0);
});

// The module redials by itself. Fails if the first answer, which may be the learned node's, were used.
test('the session moved to a learned node during the question: it is asked again at an entry node; what sends is not repeated', async t => {
  const w = await world(t, { at: ENTRY_FP });
  w.before = name => { if (name === 'namePrices') w.at = LEARNED; };
  await w.client.namePrices();
  assert.deepEqual(w.asked.map(([name]) => name), ['namePrices', 'namePrices']); assert.equal(w.asked[0][1], 'main'); assert.notEqual(w.asked[1][1], 'main');
  w.at = ENTRY_FP; w.asked.length = 0; w.before = () => { w.at = LEARNED; };
  await w.client.claimSubmit({ bytes: Uint8Array.of(1) }); assert.deepEqual(w.asked, [['claimSubmit', 'main']]);
});

// The same move while the question still WAITS in the queue. Fails on the code before the change: the check was made before the wait, so a
// claim could be sent through the learned node the module had gone to meanwhile.
test('the session moved to a learned node before the question was made: it is made at an entry node, also what is sent once', async t => {
  const w = await world(t, { at: ENTRY_FP });
  let free; w.answers = { balance: () => new Promise(resolve => { free = () => resolve({ total: '1', spendable: '1', tokens: [] }); }) };
  const slow = w.client.balance(), claim = w.client.claimSubmit({ bytes: Uint8Array.of(1) });
  await new Promise(resolve => setImmediate(resolve)); w.at = LEARNED; free(); await slow; await claim;
  const claims = w.asked.filter(([name]) => name === 'claimSubmit'); assert.equal(claims.length, 1, 'once'); assert.notEqual(claims[0][1], 'main', 'not at the learned node');
});

test('an entry node that cannot be reached is replaced by another; when none can, the text says so and nothing of the learned node is used', async t => {
  const w = await world(t, { dead: [ENTRY_FP, ENTRY_2] });
  await w.client.namePrices(); assert.equal(w.asked[0][1], ENTRY_3);
  const none = await world(t, { dead: [ENTRY_FP, ENTRY_2, ENTRY_3] });
  await assert.rejects(none.client.namePrices(), error => error.message === ENTRY_UNREACHABLE_TEXT);
  assert.deepEqual(none.asked, []); assert.equal(none.opens.length, 3);
  // the refusal of a node that was reached is the answer, not a reason to ask the next one
  const refuses = await world(t); refuses.answers = { namePrices: async () => { throw new Error('no prices here'); } };
  await assert.rejects(refuses.client.namePrices(), /no prices here/); assert.equal(refuses.opens.length, 1); assert.equal(refuses.closes, 1, 'closed after a failure');
});

test('the second connection closes by itself when nobody asks for a while, and at the lock', async t => {
  let due; const timers = { setTimeout: (fn, ms) => { if (ms === SECOND_IDLE_MS) { due = fn; return { unref() {} }; } return globalThis.setTimeout(fn, ms); }, clearTimeout: handle => { if (typeof handle?.unref === 'function' && handle.hasRef === undefined) due = undefined; else globalThis.clearTimeout(handle); } };
  const w = await world(t, { timers });
  await w.client.namePrices(); assert.equal(w.closes, 0); assert.equal(typeof due, 'function');
  due(); await w.client.balance(); await new Promise(resolve => setImmediate(resolve)); assert.equal(w.closes, 1);
  await w.client.namePrices(); assert.equal(w.opens.length, 2, 'opened again for the next question');
  w.client.lock(); assert.equal(due, undefined, 'no timer is left after the lock');
});

// One second connection in the module. Fails (hangs until the limit) if a user flow waited for its turn behind a call that itself waits
// for the flow to end, or if two users of the connection met in it.
test('users of the second connection take turns, and a user flow never waits for ever behind one of them', { timeout: 5000 }, async t => {
  const w = await world(t), order = [];
  let release; const gate = new Promise(resolve => { release = resolve; });
  const first = w.client.withSecond({ ...ENTRIES[1], throwaway: true }, async session => { order.push('first in'); await gate; await session.stateProof({ leg: 1, keys: [Uint8Array.of(1)] }); order.push('first out'); });
  const flow = w.client.userFlow(async view => { release(); await view.namePrices(); order.push('flow'); });
  await Promise.all([first, flow]);
  assert.deepEqual(order, ['first in', 'first out', 'flow']);
  assert.equal(w.opens[0].throwaway, true); assert.equal(w.mock.state.asked[0].session, 1); assert.equal(w.closes >= 1, true);
  assert.equal(w.mock.state.atSecond, false, 'the switch is back at the main session');
});

test('a run on the second connection (Messages reads a record elsewhere) asks there, the next one the main session again', async t => {
  const w = await world(t);
  await w.client.withSecond(ENTRIES[2], session => session.connect(async () => 1)); await w.client.connect(async () => 2);
  assert.deepEqual(w.asked, [['connect', ENTRY_3], ['connect', 'main']]);
});

// ── names, height and price when no proof can be had (9.2) ──
const named = (owner, name) => ({ found: true, committedHeight: '1000', ...(name ? { name } : { owner }), registeredHeight: '900' });
test('a typed name with no proof: the owner an entry node names counts, not the learned node\'s', async t => {
  const w = await world(t);
  w.answers = { nameLookup: async (args, second) => named(second ? RECIPIENT : hex(0x66)) };
  const found = await resolveChainName(w.client, 'alice');
  assert.equal(found.owner, RECIPIENT); assert.equal(found.reportedByOne, true);
  const none = await world(t, { dead: ENTRIES.map(e => e.pin) }); none.answers = w.answers;
  await assert.rejects(resolveChainName(none.client, 'alice'), /could not be checked yet/);
});
test('the name of an address with no proof, and "no name", come from an entry node; a caller that waits for the first answer gets it at once', async t => {
  const w = await world(t);
  w.answers = { nameOf: async (args, second) => (second ? named('', 'alice') : { found: false, committedHeight: '1000' }) };
  const heard = [];
  assert.deepEqual(await provenNameOf(w.client, FINGERPRINT, { onAnswer: answer => heard.push(answer) }), { kind: 'reported', name: 'alice', committedHeight: '1000' });
  assert.deepEqual(heard, [{ found: true, name: 'alice', entry: true }]);
  w.answers = { nameOf: async (args, second) => (second ? { found: false, committedHeight: '1000' } : named('', 'mallory')) };
  assert.deepEqual(await provenNameOf(w.client, RECIPIENT), { kind: 'none', committedHeight: '1000' });
  w.dead = new Set(ENTRIES.map(e => e.pin)); await w.client.withSecond(ENTRIES[0], async () => {}).catch(() => {});
  assert.deepEqual(await provenNameOf(w.client, hex(0x77)), { kind: 'unknown' });
});
test('height and price with no proof at a learned node: an entry node\'s, marked, and the build reads the price there', async t => {
  const w = await world(t, { verifier: { heights: async () => null, gasPrice: async () => null } });
  w.answers = { rulesetInfo: async (args, second) => ({ generation: '2', tip: second ? '1003' : '5000', gen2Height: '0' }) };
  const basis = senderBasis(w.client);
  await basis.seen(() => w.client.list());
  assert.equal(await basis.height(1000n), 1003n); assert.equal(await basis.price(), null);
  let options; await basis.build(async (extra, given) => { options = given; assert.equal(extra.expiryBase, '1003'); assert.equal('gasPrice' in extra, false); });
  assert.deepEqual(options, { entry: true }); basis.finish();
  assert.deepEqual(basis.rows(), [['Block height', 'Reported by one node'], ['Fee price', 'Reported by one node']]);
  const none = await world(t, { dead: ENTRIES.map(e => e.pin), verifier: { heights: async () => null, gasPrice: async () => null } });
  const alone = senderBasis(none.client); await alone.seen(() => none.client.list());
  await assert.rejects(alone.height(1000n), /could not be checked yet/);
});
test('a node whose height does not fit the verified one is left, without a mark, and not taken again in this opening', async t => {
  const left = [], w = await world(t, { verifier: { heights: async () => 1000n, leave: fp => left.push(fp) } });
  await assert.rejects(senderBasis(w.client).height(1031n), /does not fit the chain\. Nothing was sent\. The wallet is taking another node; try again/); assert.deepEqual(left, [LEARNED]);
  await senderBasis(w.client).height(1030n); assert.equal(left.length, 1, '30 blocks are allowed');
  const leaves = [], list = createNodeList({ saved: false, serverFingerprint: () => LEARNED, onLeave: at => leaves.push(at.pin), deps: { openLightStore: async () => { throw new Error('no store'); } } });
  assert.equal(list.leaveNode(ENTRY_2), false, 'only the node the session is at'); assert.equal(list.leaveNode(LEARNED), true);
  assert.deepEqual(leaves, [], 'the refusal is shown first, then the connection closes'); await new Promise(resolve => setTimeout(resolve, 2));
  assert.deepEqual(leaves, [LEARNED]); await list.stop();
  // a false proof: the node is left in a turn of its own (the proof's result is still handed on), an entry node too, but once
  let here = LEARNED; const gone = [], second = createNodeList({ saved: false, serverFingerprint: () => here, onLeave: at => gone.push(at.pin), deps: { openLightStore: async () => { throw new Error('no store'); } } });
  const turn = () => new Promise(resolve => setTimeout(resolve, 2));
  assert.equal(second.markBadNode(LEARNED), true); assert.deepEqual(gone, [], 'not inside the call'); await turn(); assert.deepEqual(gone, [LEARNED]);
  here = ENTRY_FP; assert.equal(second.markBadNode(ENTRY_FP), false, 'never marked'); await turn(); second.markBadNode(ENTRY_FP); await turn();
  assert.deepEqual(gone, [LEARNED, ENTRY_FP], 'an entry node is left once in an opening'); await second.stop();
});
test('nameQuote asks prices and the own name where an answer counts', async t => {
  const w = await world(t);
  w.answers = { nameOf: async (args, second) => (second ? named('', 'mine') : { found: false, committedHeight: '1000' }) };
  assert.deepEqual(await nameQuote({ client: w.client, from: FINGERPRINT, name: 'other' }), { status: 'has-name', ownName: 'mine' });
});
