import test from 'node:test';
import assert from 'node:assert/strict';
import { createPaymentProofs, createCoinBook } from '../src/nodus/coin-proofs.js';
import { balances } from '../src/adapters/nodus.js';
import { EvmAccount } from '../src/evm/contract.js';
import { makeLight, SKIP, rawProof } from './nodus-light-harness.js';

// What a node's proof is worth (docs/plans/approved/2026-12-29-wallet-node-list.md 5.2 "Not every proof that fails is a lie", 9, 9.2 "The
// wallet asks other nodes", 9.3), as corrected after the independent check of 968325bd9. Real src/nodus/coin-proofs.js over scripted
// nodes; the light client is a script, except in the last test, which runs the real module (needs NODUS_LIGHT_TEST_BUILD and
// NODUS_LIGHT_CHAIN_FILE, else SKIPPED). Node >= 22.14; no network, no flags, nothing left behind. The scripted tests falsely pass if the
// real light client judged the generation in another way: the last test holds the two together.
const hex = (n, len = 128) => n.toString(16).padStart(2, '0').repeat(len / 2);
const OWN = hex(0xaa), MAIN = hex(0xe1), OTHER = hex(0xe2), IN = hex(0x21), ZERO = hex(0);
const coin = (id, extra = {}) => ({ nullifier: id, amount: '500', txHash: hex(0x61), outputIndex: 0, unlockBlock: '0', ...extra });

// `main` / `other`: what the node at the session, and another one, answers: { raw, generation } or an Error; `read(raw, generation)`: the light
// client's judgement; `newest()` its newest verified height
function world({ main, other = null, read, newest = () => 100, tokenCoins = [] } = {}) {
  const w = { marks: [], asked: [], generations: 0, at: MAIN, seen: [] };
  const answer = (from, who) => { w.asked.push(who); if (from instanceof Error) throw from; return { raw: Uint8Array.of(from.raw), serverError: 0 }; };
  const client = {
    state: 'ready', fingerprint: OWN, proofable: true, serverFingerprint: () => w.at,
    list: async () => w.listing ?? { tip: '100', coins: [], truncated: false, tokenCoins },
    stateProof: async () => answer(main, 'main'),
    rulesetCompat: async () => { w.generations++; return { generation: String(main.generation ?? 0) }; },
    withSecond: async (target, use) => use({ pin: target.pin, stateProof: async () => answer(other, target.pin), call: async op => { assert.equal(op, 'rulesetCompat'); return { generation: String(other.generation ?? 0) }; } })
  };
  const facade = {
    newestVerified: newest,
    checkCoinsProof: async ({ raw, nodeGeneration, coins }) => { w.seen.push([raw[0], nodeGeneration]); return read(raw[0], nodeGeneration, coins.length); },
    checkNamesProof: async ({ raw, nodeGeneration, items }) => { w.seen.push([raw[0], nodeGeneration]); return read(raw[0], nodeGeneration, items.length); }
  };
  w.client = client; w.book = createCoinBook();
  w.proofs = createPaymentProofs({ client, address: OWN, book: w.book, now: () => w.t ?? 0, sleep: async ms => { w.t = (w.t ?? 0) + ms; w.slept?.(); },
    nodeList: { withLight: async use => ({ ok: true, value: await use(facade) }) }, markBad: pin => { w.marks.push(pin); w.markedAfter = w.asked.length; },
    webNodes: () => (other ? [{ host: '203.0.113.2', port: 443, pin: OTHER }] : []) });
  return w;
}
// bytes 1 are a false proof, bytes 2 a right one, bytes 3 one of newer rules; known generation: 8
const judge = (raw, generation, n) => (raw === 2 ? { class: 'RIGHT', height: 98, states: Array(n).fill('PRESENT') }
  : raw === 3 && generation > 8 ? { class: 'UNKNOWN_GENERATION' } : generation === 8 ? { class: 'BAD_NODE' } : { class: 'NOT_READABLE' });

// Fails on the code before the change: the generation was never asked, every false proof was "not readable" and nobody was marked.
test('a false proof is known as one: the node is asked for its rules, marked, and another node gives the proof', async () => {
  const w = world({ main: { raw: 1, generation: 8 }, other: { raw: 2, generation: 8 }, read: judge });
  const out = await w.proofs.proveCoins([coin(IN)]);
  assert.deepEqual(out.checking, []); assert.equal(w.book.has(IN), true);
  assert.deepEqual(w.asked, ['main', OTHER]); assert.deepEqual(w.marks, [MAIN]); assert.equal(w.generations, 1);
  assert.deepEqual(w.seen, [[1, 0], [1, 8], [2, 8]]);
  assert.equal(w.markedAfter, 2, 'marked when the other node had been asked: marking makes the surface close the connection both run over');
});
test('a proof this wallet cannot read because the node runs newer rules: no mark, another node is asked', async () => {
  const w = world({ main: { raw: 3, generation: 9 }, other: { raw: 2, generation: 8 }, read: judge });
  assert.deepEqual((await w.proofs.proveCoins([coin(IN)])).checking, []); assert.deepEqual(w.marks, []);
  const silent = world({ main: { raw: 1, generation: 0 }, other: { raw: 2, generation: 8 }, read: judge });
  await silent.proofs.proveCoins([coin(IN)]); assert.deepEqual(silent.marks, [], 'a node that does not say its rules is not marked');
});
test('the session moved after the proof: the node there now is neither asked for the other one\'s rules nor marked', async () => {
  const w = world({ main: { raw: 1, generation: 8 }, other: { raw: 2, generation: 8 }, read: judge });
  const plain = w.client.stateProof; w.client.stateProof = async args => { const out = await plain(args); w.at = hex(0xe9); return out; };
  await w.proofs.proveCoins([coin(IN)]);
  assert.equal(w.generations, 0); assert.deepEqual(w.marks, []); assert.equal(w.book.has(IN), true);
});
// Plan 9.2. Fails on the code before the change: a node that never answers proofs kept every payment and coin "being checked".
test('a node that gives no proof (silent, busy, or an old one) does not stop the check: another node is asked in the same round', async () => {
  for (const main of [new Error('no answer'), Object.assign(new Error('busy'), { busy: true })]) {
    const w = world({ main, other: { raw: 2, generation: 8 }, read: judge });
    assert.deepEqual((await w.proofs.proveCoins([coin(IN)])).checking, []); assert.deepEqual(w.asked, ['main', OTHER]);
  }
  const old = world({ main: { raw: 4, generation: 8 }, other: { raw: 2, generation: 8 }, read: (raw, g, n) => (raw === 4 ? { class: 'TOO_OLD' } : judge(raw, g, n)) });
  assert.deepEqual((await old.proofs.proveCoins([coin(IN)])).checking, []); assert.deepEqual(old.marks, []);
  const both = world({ main: new Error('no answer'), other: new Error('no answer'), read: judge });
  assert.equal((await both.proofs.proveCoins([coin(IN)])).unavailable, 'no-answer');
  // a header that is not there yet is nobody's fault: the answer is kept and nobody else is asked
  const early = world({ main: { raw: 2, generation: 8 }, other: { raw: 2, generation: 8 }, read: () => ({ class: 'NO_HEADER' }) });
  assert.equal((await early.proofs.proveCoins([coin(IN)])).unavailable, 'no-header'); assert.deepEqual(early.asked, ['main']);
});
test('a name: a false proof is "bad" only when no other node proves it; a lock ends the wait and nothing is asked after it', async () => {
  const item = { name: 'alice', owner: OWN, registeredHeight: 5n };
  const names = (raw, g, n) => { const out = judge(raw, g, n); return out.class === 'RIGHT' ? { ...out, states: Array(n).fill('OWNED') } : out; };
  const saved = world({ main: { raw: 1, generation: 8 }, other: { raw: 2, generation: 8 }, read: names });
  assert.deepEqual(await saved.proofs.proveName(item), { state: 'OWNED', height: 98 }); assert.deepEqual(saved.marks, [MAIN]);
  const lies = world({ main: { raw: 1, generation: 8 }, other: { raw: 1, generation: 8 }, read: names });
  assert.equal((await lies.proofs.proveName(item)).bad, true); assert.deepEqual(lies.marks, [MAIN, OTHER]);
  // the second node gives no proof, or its header is never there: the first one's lie is not forgotten (an entry node's word must not count)
  for (const [other, late] of [[new Error('no answer'), false], [{ raw: 2, generation: 8 }, true]]) {
    const w = world({ main: { raw: 1, generation: 8 }, other, read: (raw, g, n) => (late && raw === 2 ? { class: 'NO_HEADER' } : names(raw, g, n)) });
    assert.equal((await w.proofs.proveName(item)).bad, true);
  }
  const locked = world({ main: { raw: 2, generation: 8 }, read: () => ({ class: 'NO_HEADER' }) });
  locked.slept = () => { locked.client.state = 'locked'; };
  assert.deepEqual(await locked.proofs.proveName(item), { unavailable: 'closed' }); assert.equal(locked.seen.length, 1, 'the light client is not used again');
});
// Fails on the code before the change: the age of a kept answer was measured with the device's clock.
test('a kept answer lives for 30 verified blocks', async () => {
  let newest = 100, header = false;
  const w = world({ main: { raw: 2, generation: 8 }, newest: () => newest, read: (raw, g, n) => (header ? judge(raw, g, n) : { class: 'NO_HEADER' }) });
  await w.proofs.proveCoins([coin(IN)]); newest = 130; await w.proofs.proveCoins([coin(IN)]); assert.equal(w.asked.length, 1);
  newest = 131; header = true; await w.proofs.proveCoins([coin(IN)]);
  assert.equal(w.asked.length, 1); assert.equal(w.book.has(IN), false, 'too old: nothing of it is used');
  await w.proofs.proveCoins([coin(IN)]); assert.equal(w.asked.length, 2); assert.equal(w.book.has(IN), true);
});

// ── the coin book ──
test('a listed coin counts only with exactly the proven fields, the token included, and with all of them', () => {
  const book = createCoinBook(); book.prove(IN, coin(IN), 90);
  assert.equal(book.matches(IN, coin(IN)), true);
  for (const other of [{ tokenId: hex(7) }, { amount: '501' }, { txHash: hex(0x62) }, { outputIndex: 1 }, { unlockBlock: '9' }]) assert.equal(book.matches(IN, coin(IN, other)), false, JSON.stringify(other).slice(0, 40));
  assert.equal(book.matches(IN, { nullifier: IN, amount: '500' }), false, 'a listing without the fields says nothing');
  assert.throws(() => createCoinBook([[IN, '500', '', hex(0x61), 0, (2n ** 64n).toString(), 90, 90, 0]]), /Invalid saved coins/);
});
// Fails on the code before the change: the coin of a token is not in the NODUS list, was looked for elsewhere, found, and the honest node marked.
test('a proven token coin is not "left out" of the NODUS coin list', () => {
  const w = world({ main: { raw: 2, generation: 8 }, read: judge }); w.book.prove(IN, coin(IN, { tokenId: hex(7) }), 90);
  assert.equal(w.proofs.missesKnown([]), false);
  w.book.prove(hex(0x22), coin(hex(0x22)), 90); assert.equal(w.proofs.missesKnown([]), true, 'a NODUS coin is');
});

// ── the balance ──
test('a balance never hides what is not proven: an unreadable coin list, and a token\'s coins', async () => {
  const TOKEN = hex(7), w = world({ main: { raw: 2, generation: 8 }, read: () => ({ class: 'NO_HEADER' }) });
  Object.assign(w.client, { tokenable: true, tokenPins: () => [{ tokenId: TOKEN, name: 'T', symbol: 'TT', decimals: 2, available: true }],
    balance: async () => ({ total: '100000000', spendable: '100000000', tokens: [{ tokenId: TOKEN, total: '500', spendable: '500' }] }) });
  const read = async () => (await balances('nodus', OWN, undefined, { client: w.client, proofs: w.proofs })).map(row => [row.symbol, row.balance, row.checking]);
  w.listing = { tip: '100', truncated: false, coins: [coin(IN, { amount: '100000000' })], tokenCoins: [coin(hex(0x31), { tokenId: TOKEN })], tokens: [{ tokenId: TOKEN, listed: true, truncated: false }] };
  assert.deepEqual(await read(), [['NODUS', '1.0', '1.0'], ['TT', '5.0', '5.0']]);
  w.book.prove(IN, coin(IN, { amount: '100000000' }), 90); w.book.prove(hex(0x31), coin(hex(0x31), { tokenId: TOKEN }), 90);
  assert.deepEqual(await read(), [['NODUS', '1.0', undefined], ['TT', '5.0', undefined]], 'both proven');
  // a node that names a larger sum than its list holds, or cuts the list
  w.client.balance = async () => ({ total: '900000000', spendable: '900000000', tokens: [{ tokenId: TOKEN, total: '700', spendable: '700' }] });
  assert.deepEqual(await read(), [['NODUS', '9.0', '8.0'], ['TT', '7.0', '2.0']], 'what no proven coin covers is being checked');
  w.client.balance = async () => ({ total: '100000000', spendable: '100000000', tokens: [{ tokenId: TOKEN, total: '500', spendable: '500' }] });
  w.client.list = async () => { throw new Error('no list'); };
  assert.deepEqual(await read(), [['NODUS', '1.0', '1.0'], ['TT', '5.0', '5.0']], 'without the list nothing is known to be proven');
});

// ── a contract transaction ──
test('a contract transaction is "refused" only after a height that was checked, not on the connected node\'s word', async () => {
  const run = async (heights, entryTip) => {
    const asked = [];
    let polls = 0;
    const client = { state: 'ready', evmReceipt: async () => { if (++polls > 3) throw new Error('polling goes on'); return null; }, verifier: heights ? { heights } : undefined,
      rulesetInfo: async options => { asked.push(options?.entry === true); return { generation: '5', gen2Height: '0', tip: options?.entry ? entryTip : '900' }; } };
    const account = Object.assign(Object.create(EvmAccount.prototype), { client });
    const out = await account.waitForReceipt(hex(1), 200n).catch(error => error.message);
    return [typeof out === 'string' ? out : out.status, asked.includes(true)];
  };
  assert.deepEqual(await run(async () => 201n), ['refused', false]);
  assert.deepEqual(await run(async () => 150n), ['polling goes on', false]);
  assert.deepEqual(await run(async () => null, '201'), ['polling goes on', false], 'no verified height: it is not over, and nobody else is asked');
  assert.deepEqual(await run(async () => { throw new Error('locked'); }, '201'), ['polling goes on', false]);
});

// The real module: the same bytes that prove nothing are "not readable" from a node that does not say its rules, and a false proof from one
// that names the rules this wallet knows. Holds the scripts above to the module's own judgement.
test('REAL MODULE: a proof that proves nothing marks the node once it says which rules it runs', { skip: SKIP }, async () => {
  const { light, world: nodes } = await makeLight({}, { tip: { '*': 20 } });
  await light.open();
  for (const label of Object.keys(nodes.nodes)) await light.module.script(nodes.nodes[label], 0, 40);
  const marks = [], classes = [];
  let generation = '0';
  const client = { proofable: true, state: 'ready', serverFingerprint: () => MAIN, list: async () => ({ tip: '37', coins: [], truncated: false }), stateProof: async () => ({ raw: rawProof({ h: 37 }), serverError: 0 }), rulesetCompat: async () => ({ generation }) };
  const facade = { newestVerified: () => light.newestVerified(), checkCoinsProof: async args => { const out = await light.checkCoinsProof(args); classes.push(out.class); return out; } };
  const proofs = createPaymentProofs({ client, address: OWN, book: createCoinBook(), markBad: pin => marks.push(pin), nodeList: { withLight: async use => ({ ok: true, value: await use(facade) }) } });
  await proofs.proveCoins([coin(IN)]); assert.deepEqual([classes, marks], [['NOT_READABLE'], []]);
  generation = '8'; classes.length = 0;
  const out = await proofs.proveCoins([coin(IN)]); assert.equal(out.unavailable, 'bad_node'); assert.deepEqual([classes, marks], [['NOT_READABLE', 'BAD_NODE'], [MAIN]]);
  await light.close();
});
