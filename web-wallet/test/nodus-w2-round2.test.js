// Package W2, second round (docs/plans/approved/2026-12-29-wallet-node-list.md 6.5, 9, 9.1, 9.3, 12.1; tasks/node-list/prompts/w2-round2.md).
//
// WHAT EACH PROVES (the point of the list in brackets), each of them fails on the first delivery
//   a fresh proof is kept and checked again (1)   a light client that says NO_HEADER twice and then RIGHT: ONE question is asked of
//       the node, the same answer is read three times, the record ends by the third round; before: the answer was thrown away and
//       no proof ever succeeded
//   the steps' checks (2)      the first step asks for a check forward only when the newest block is stale ('if-stale'), the second
//       asks for none ('never')
//   a paced round (3)          the record is returned as it is, its note too
//   a name waits by blocks (1) NO_HEADER twice then RIGHT; no header for 60 s gives "no proof"; a false proof is `bad`
//   a false name (7)           refused with NAME_NOT_CONFIRMED_TEXT, also when the node is an entry node; "no proof" falls back
//   an entry node's word (8)   only when the session stayed at the same entry node around each call; a node the wallet did not come
//       with, and a session that moved during the listing, are refused
//   no timer of minutes (6)    a coin that cannot be proven is asked again after 6 blocks, five times, then every 10 minutes
//   the book (18-21, 23)       a gone coin after a restart is GONE (leaf height); a listed coin with other fields is proven again; 1000
//       is for the saved list only; the record is written only when the book changed; a line needs a foreign coin first proven at or
//       after its block
//   proven coins first (22)    the build is tried with them alone
// HOW THEY COULD PASS FALSELY: stand-in light client, stub client and the mock module (see test/nodus-coin-proofs.test.js); the real
// module over the scripted provider is test/nodus-light-proof.test.js (needs the test build). They leave nothing behind.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPaymentProofs, createCoinBook, markProvenIncoming, BOOK_MAX_COINS } from '../src/nodus/coin-proofs.js';
import { checkNodusActivity, resolveChainName, NAME_NOT_CONFIRMED_TEXT, prepare } from '../src/adapters/nodus.js';
import { createNodusClient } from '../src/nodus/client.js';
import { createMockNodusModule, FINGERPRINT, RECIPIENT, ZERO_TOKEN, ENTRY_FP, coin } from './nodus-mock-module.js';

const hex = (n, len = 128) => n.toString(16).padStart(2, '0').repeat(len / 2);
const OWN = hex(0xaa), TO = hex(0xbb), INTENT = hex(0x11), IN1 = hex(0x21);
const row = (extra = {}) => ({ chain: 'nodus', address: OWN, to: TO, symbol: 'NODUS', amount: '1', hash: INTENT, status: 'pending', inputs: [IN1], expiryHeight: '1090', fromHeight: '1001', created: [], base: '1000', leaves: { [IN1]: { amount: '60', txHash: hex(0x41), outputIndex: 0, unlockBlock: '0' } }, ...extra });

function client(extra = {}) {
  const calls = { asked: [], scans: 0, opens: [] };
  const made = Object.assign({
    state: 'ready', fingerprint: OWN, proofable: true, calls, serverFingerprint: () => hex(0xe1),
    scanConfirm: async () => { calls.scans++; return { tip: '1005', found: false }; },
    list: async () => ({ tip: '1005', coins: [], truncated: false }),
    stateProof: async request => { calls.asked.push(request); return { raw: Uint8Array.of(7), serverError: 0 }; },
    keptDrop: async () => true,
    withSecond: async (target, use) => { calls.opens.push(target); return use({ stateProof: args => made.stateProof({ ...args, session: 1 }), resend: args => made.resend({ ...args, session: 1 }) }); }
  }, extra);
  return made;
}
// a light client whose answers the test scripts; `options` records how withLight was called
function light({ script, newest = 100 }) {
  const log = [];
  const nodeList = {
    log,
    withLight: async (use, options = {}) => {
      log.push(['forward', options.check ?? 'always']);
      return { ok: true, value: await use({ newestVerified: () => { log.push('newest'); return newest; }, checkCoinsProof: async args => { log.push('read'); return script(args); }, checkNamesProof: async args => { log.push('name'); const out = await script(args); return out?.class === 'RIGHT' && out.state ? { class: 'RIGHT', height: out.height, states: args.items.map(() => out.state) } : out; } }) };
    }
  };
  return nodeList;
}
const make = (c, nodeList, extra = {}) => createPaymentProofs({ client: c, address: OWN, nodeList, book: createCoinBook(), alternates: () => [{ host: '203.0.113.2', port: 443, pin: hex(0xe2) }], randomInt: () => 0, now: () => 0, sleep: async () => {}, ...extra });
const noHeader = { class: 'NO_HEADER', height: 98 };
const right = states => ({ class: 'RIGHT', height: 98, states });

test('a fresh proof is kept and checked again: one question, the same answer read three times (1)', async () => {
  const c = client();
  let reads = 0;
  const nodeList = light({ script: async () => (++reads < 3 ? noHeader : right(['PRESENT'])) });
  let now = 0;
  const proofs = make(c, nodeList, { now: () => now });
  const r = row();
  for (let round = 1; round <= 2; round++) {
    const update = await checkNodusActivity(r, { client: c, proofs });
    assert.equal(update.freed, undefined, `round ${round}: nothing decided yet`);
    Object.assign(r, update); now += 12_000;
  }
  assert.equal(c.calls.asked.length, 1, 'the answer was KEPT, not asked again');
  const third = await checkNodusActivity(r, { client: c, proofs });
  assert.equal(third.status, 'pending'); assert.equal(third.proofHeight, '98', 'the third round judged it');
  assert.equal(c.calls.asked.length, 1); assert.equal(reads, 3);
});

test('the first step checks forward only when stale, the second never (2)', async () => {
  const c = client();
  const nodeList = light({ script: async () => right(['PRESENT']) });
  await checkNodusActivity(row(), { client: c, proofs: make(c, nodeList) });
  assert.deepEqual(nodeList.log.filter(e => Array.isArray(e)), [['forward', 'if-stale'], ['forward', 'never']]);
});

test('a paced round returns the record as it is, its note too (3)', async () => {
  const c = client();
  const proofs = make(c, light({ script: async () => right(['PRESENT']) }));
  const r = row({ note: 'what the record said' });
  Object.assign(r, await checkNodusActivity(r, { client: c, proofs }));
  const again = await checkNodusActivity(r, { client: c, proofs });
  assert.deepEqual(again, {});
});

test('a name waits by blocks for its header, at most 60 s; a false proof is "bad", not "no proof" (1, 7)', async () => {
  let reads = 0;
  const slept = [];
  let now = 0;
  const waiting = make(client(), light({ script: async () => (++reads < 3 ? noHeader : { class: 'RIGHT', height: 98, state: 'OWNED' }) }), { now: () => now, sleep: async ms => { slept.push(ms); now += ms; } });
  const out = await waiting.proveName({ name: 'alice', owner: hex(0xcc), registeredHeight: 900n });
  assert.deepEqual([out.state, reads, slept], ['OWNED', 3, [5000, 5000]]);
  now = 0;
  const never = make(client(), light({ script: async () => noHeader }), { now: () => now, sleep: async ms => { now += ms; } });
  assert.equal((await never.proveName({ name: 'alice', owner: hex(0xcc), registeredHeight: 900n })).unavailable, 'no-header');
  assert.ok(now >= 60_000 && now <= 70_000, `waited ${now} ms`);
  const bad = make(client(), light({ script: async () => ({ class: 'BAD_NODE' }) }));
  assert.equal((await bad.proveName({ name: 'alice', owner: hex(0xcc), registeredHeight: 900n })).bad, true);
});

test('a name whose proof is false is refused also at an entry node; no proof falls back to the entry node (7)', async () => {
  const named = proofs => ({ state: 'ready', nameable: true, serverFingerprint: () => hex(0xe1), nameLookup: async () => ({ found: true, owner: hex(0xcc), registeredHeight: '900', committedHeight: '1000' }), verifier: { proofs, isEntry: () => true } });
  await assert.rejects(resolveChainName(named({ proveName: async () => ({ unavailable: 'bad_node', bad: true }) }), 'alice'), error => error.message === NAME_NOT_CONFIRMED_TEXT);
  assert.equal((await resolveChainName(named({ proveName: async () => ({ unavailable: 'locked' }) }), 'alice')).reportedByOne, true);
  // the session moved to another node during the lookup: not an entry node's word
  let calls = 0;
  const flap = { ...named({ proveName: async () => ({ unavailable: 'locked' }) }), serverFingerprint: () => (calls++ % 2 === 0 ? hex(0xe1) : hex(0xe2)) };
  await assert.rejects(resolveChainName(flap, 'alice'), /could not be checked yet/);
});

async function readyClient({ fp = ENTRY_FP, flap = false } = {}) {
  const mock = createMockNodusModule({ proofs: true });
  mock.state.serverFp = fp;
  if (flap) { const list = mock.module.list; mock.module.list = async () => { const r = await list(); mock.state.serverFp = hex(0xe9); return r; }; }
  const c = createNodusClient({ factory: mock.factory, setInterval: () => 7, clearInterval: () => {} });
  await c.unlock({ seed: new Uint8Array(32).fill(5), fingerprint: FINGERPRINT });
  c.setVerifier({ unresolved: () => 0, heights: async () => null, isEntry: pin => pin === ENTRY_FP, entryNode: () => true });
  return { mock, c };
}
const send = c => prepare({ client: c, from: FINGERPRINT, to: RECIPIENT, amount: '1', tokenId: ZERO_TOKEN });

test('the node\'s height and price count as an entry node\'s only while the session stays at one entry node (8)', async () => {
  const steady = await readyClient();
  assert.ok((await send(steady.c)).review.some(([name]) => name === 'Block height'), 'an entry node: marked "reported by one node"');
  steady.c.lock();
  const unknown = await readyClient({ fp: hex(0xe9) });
  await assert.rejects(send(unknown.c), /block height could not be checked yet/, 'a node the wallet did not come with');
  unknown.c.lock();
  const moving = await readyClient({ flap: true });
  await assert.rejects(send(moving.c), /could not be checked yet|changed while/, 'the session moved during the listing');
  moving.c.lock();
});

test('proven coins are taken first (22)', async () => {
  const { mock, c } = await readyClient();
  const small = coin(3, '50000000').nullifier;
  c.setVerifier({ unresolved: () => 0, heights: async () => null, isEntry: pin => pin === ENTRY_FP, entryNode: () => true, isProven: coinRow => coinRow.nullifier === small });
  await prepare({ client: c, from: FINGERPRINT, to: RECIPIENT, amount: '0.1', tokenId: ZERO_TOKEN });
  assert.deepEqual(mock.state.lastBuild.coins.map(x => x.nullifier), [small], 'the build was tried with the proven coin alone');
  c.lock();
});

test('a coin that cannot be proven is asked again after 6 blocks, five times, then every 10 minutes (6)', async () => {
  const c = client();
  let now = 0, reads = 0, rounds = 0;
  // a proof that is too old: nothing to wait for, the round ends at once
  const proofs = make(c, light({ script: async () => { reads++; return { class: 'TOO_OLD', height: 98 }; } }), { now: () => now });
  const coins = [{ nullifier: hex(0x71), amount: '5', txHash: hex(0x61), outputIndex: 0, unlockBlock: '0' }];
  const round = async () => { const before = reads; await proofs.proveInBackground(coins); if (reads > before) rounds++; };
  await round();
  assert.equal(rounds, 1);
  now += 12_000; await round();
  assert.equal(rounds, 1, 'nothing within 6 blocks');
  for (let step = 0; step < 8; step++) { now += 31_000; await round(); }
  assert.equal(rounds, 6, 'the first round and five more, each after 6 blocks or more');
  now += 31_000; await round();
  assert.equal(rounds, 6, 'then the next one is 10 minutes away');
  now += 600_000; await round();
  assert.equal(rounds, 7);
});

// Seen on a network of seven nodes (2026-12-29): the proof of a new coin is of the newest block, the next one is not made yet; the
// round ended there, and the coin stayed "being checked" until the balance was read again, minutes later.
test('a new coin: the round waits for the next block with the answer it has, and the surface is told when it ends (6)', async () => {
  const coins = [{ nullifier: hex(0x72), amount: '5', txHash: hex(0x62), outputIndex: 0, unlockBlock: '0' }];
  const run = async ({ script, stop = () => {} }) => {
    const c = client(), slept = [], told = [];
    let now = 0;
    const proofs = make(c, light({ script }), { now: () => now, sleep: async ms => { slept.push(ms); now += ms; stop(c, slept.length); }, onProven: () => told.push(now) });
    const out = await proofs.proveInBackground(coins);
    return { out, slept, told, asked: c.calls.asked.length };
  };
  let reads = 0;
  const good = await run({ script: async () => (++reads < 4 ? noHeader : right(['PRESENT'])) });
  assert.deepEqual(good.out.checking, [], 'proven in the same round');
  assert.deepEqual(good.slept, [5000, 5000, 5000]); assert.equal(good.asked, 1, 'one question, the same answer read again');
  assert.equal(good.told.length, 1, 'the surface is told once');
  const never = await run({ script: async () => noHeader });
  assert.equal(never.out.unavailable, 'no-header'); assert.equal(never.slept.length, 15, '75 s, longer than the 60 s between two blocks of a quiet chain');
  assert.equal(never.told.length, 0, 'nothing was proven, nothing is told');
  const closed = await run({ script: async () => noHeader, stop: (c, n) => { if (n === 2) c.state = 'locked'; } });
  assert.equal(closed.slept.length, 2, 'the wait ends with the wallet');
});

// ── the book ────────────────────────────────────────────────────────────────────────────────────────────────────────
test('the book: every coin counts in memory, the saved list is the newest 1000, the record is written only when it changed (20, 21)', () => {
  const book = createCoinBook();
  for (let i = 0; i < BOOK_MAX_COINS + 5; i++) assert.equal(book.prove(hex(0x80 + (i % 100), 128).slice(0, 120) + String(i).padStart(8, '0'), { amount: '1', txHash: hex(0x61), outputIndex: 0 }, 10 + i), true);
  assert.equal(book.size, BOOK_MAX_COINS + 5);
  assert.equal(book.toSaved().length, BOOK_MAX_COINS);
  assert.equal(book.toSaved()[0][6], 10 + BOOK_MAX_COINS + 4, 'newest first');
  assert.equal(book.dirty, true); book.markSaved(); assert.equal(book.dirty, false);
  const id = book.toSaved()[0][0];
  book.prove(id, { amount: '1', txHash: hex(0x61), outputIndex: 0 }, 10 + BOOK_MAX_COINS + 4);
  assert.equal(book.dirty, false, 'the same proof again changes nothing');
  book.prove(id, { amount: '1', txHash: hex(0x61), outputIndex: 0 }, 2000);
  assert.equal(book.dirty, true);
});

test('a listed coin with other fields than the proven ones is proven again; the first height and "own" stay (19, 23)', async () => {
  const c = client();
  const proofs = make(c, light({ script: async () => right(['PRESENT']) }));
  const listed = { nullifier: hex(0x71), amount: '500', txHash: hex(0x61), outputIndex: 0, unlockBlock: '0' };
  proofs.book.prove(listed.nullifier, { amount: '500', txHash: hex(0x61), outputIndex: 0 }, 90, { own: true });
  assert.equal(proofs.checkingOf([listed]).length, 0);
  assert.equal(proofs.checkingOf([{ ...listed, amount: '501' }]).length, 1, 'another amount');
  assert.equal(proofs.checkingOf([{ ...listed, txHash: hex(0x62) }]).length, 1, 'another transaction');
  assert.equal(proofs.checkingOf([{ ...listed, unlockBlock: '7' }]).length, 1, 'another unlock height');
  proofs.book.prove(listed.nullifier, { amount: '500', txHash: hex(0x61), outputIndex: 0 }, 120);
  assert.deepEqual([proofs.book.get(listed.nullifier).first, proofs.book.get(listed.nullifier).own], [90, true]);
  const rows = markProvenIncoming([{ key: 'k', dir: 'in', units: '500', token: ZERO_TOKEN, height: '100' }], proofs.book);
  assert.equal(rows[0].proven, false, 'the coin is the wallet\'s own and was proven before block 100');
});

test('a coin the wallet had proven and that is gone after a restart is GONE, not "never seen" (18)', async () => {
  const c = client();
  let expected;
  const nodeList = light({ script: async args => { expected = args.coins; return right(['GONE']); } });
  const proofs = make(c, nodeList);
  const r = row({ leaves: undefined, proven: [1006] });
  const update = await checkNodusActivity(r, { client: c, proofs });
  assert.equal(expected[0].provenPresentHeight, 1006);
  assert.ok(update.status);
});
