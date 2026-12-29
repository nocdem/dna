// What is remembered about a payment and about the coins the wallet proved, in the encrypted records that exist today (package
// W2 of docs/plans/approved/2026-12-29-wallet-node-list.md, 9.3), and what a restart does to a record (9.1, "After a restart").
//
// WHAT EACH PROVES
//   the activity record keeps `created`, `refund`, `base`, `proven`, `freed` and `pf` of a NODUS payment, never `leaves` or
//   `ready` (memory only); a malformed field is left out and the record stays readable; the bytes of an Activity record stay
//   within the plan's size (about 600 bytes more for a payment that is not final).
//   after a restart a record a PROOF ended (`pf`) stays final with the coins it listed free; a 'confirmed' record of an older
//   version stays final (nothing is checked again for it, its inputs stay held); an 'expired' or 'failed' record without a
//   proof is checked again from the start (it frees nothing until a proof says so); an 'included' record is not final.
//   the history record keeps the proven coins under a key of its own; a list that is too large is left out and the history
//   stays; an unreadable list is left out and the history stays.
//   the payment is refused BEFORE it is sent when 100 records are not final.
// HOW THEY COULD PASS FALSELY: the round trip goes through the real serializers with a real key; what is not saved cannot be
// seen from the saved text alone, so each test also parses what it saved. They leave nothing behind.
import test from 'node:test';
import assert from 'node:assert/strict';
import { serializeActivity, parseActivity, activityKeyFor, serializeHistory, parseHistory, historyKeyFor, NODUS_COINS_KEY } from '../src/activity-storage.js';
import { lockedInputs, prepare } from '../src/adapters/nodus.js';
import { recordActivity, terminal, submissionStatus } from '../src/activity.js';
import { createCoinBook, PROOF_TEXTS } from '../src/nodus/coin-proofs.js';
import { createNodusClient } from '../src/nodus/client.js';
import { createMockNodusModule, FINGERPRINT, RECIPIENT, NODUS_NATIVE, ZERO_TOKEN } from './nodus-mock-module.js';

const phrase = 'abandon '.repeat(23) + 'art';
const id = Buffer.alloc(16, 5).toString('base64');
const OWN = 'ab'.repeat(64);
const hex128 = n => n.toString(16).padStart(128, '0');
const created = [{ id: hex128(0x31), amount: '100000000', self: false }, { id: hex128(0x32), amount: '7', self: true }];
function row(n, status, extra = {}) {
  return {
    chain: 'nodus', address: OWN, to: OWN, symbol: 'NODUS', amount: '1.5', hash: hex128(n + 1),
    createdAt: new Date(Date.UTC(2026, 9, 5) + n * 1000).toISOString(), status,
    expiryHeight: '1090', fromHeight: '1001', inputs: [hex128(100000 + n), hex128(200000 + n)], ...extra
  };
}
const proofFields = { created, refund: hex128(0x12), base: '1000', proven: [1006, 0], origins: ['4a'.repeat(16), ''] };
async function roundTrip(rows) {
  const key = await activityKeyFor(phrase, id);
  const text = await serializeActivity(id, rows, key);
  return { back: await parseActivity(text, id, { nodus: OWN }, key), text, key };
}

test('the record keeps what a proof needs, and not what stays in memory', async () => {
  const { back } = await roundTrip([row(1, 'pending', { ...proofFields, leaves: { [hex128(100001)]: { amount: '5' } }, ready: true, envelope: Uint8Array.of(1, 2, 3) })]);
  assert.deepEqual(back[0].created, created); assert.equal(back[0].refund, hex128(0x12)); assert.equal(back[0].base, '1000'); assert.deepEqual(back[0].proven, [1006, 0]);
  assert.deepEqual(back[0].origins, ['4a'.repeat(16), ''], 'which coin each proven input was: after a restart nothing else tells it from one that came back under its id');
  assert.equal(back[0].leaves, undefined); assert.equal(back[0].ready, undefined); assert.equal(back[0].envelope, undefined);
  assert.equal(back[0].status, 'pending');
});

test('a malformed proof field is left out; the record and its coins are still read', async () => {
  const key = await activityKeyFor(phrase, id);
  // write the record by hand, with fields the serializer would never write
  const good = await serializeActivity(id, [row(1, 'pending')], key);
  assert.equal((await parseActivity(good, id, { nodus: OWN }, key))[0].created, undefined);
  const rows = [row(2, 'pending', { created: [{ id: 'zz', amount: '1', self: true }], refund: 5, base: '0x10', proven: [1, 2, 3], origins: ['4a'.repeat(16)], freed: ['nope'] })];
  const { back } = await roundTrip(rows);
  assert.deepEqual([back[0].created, back[0].refund, back[0].base, back[0].proven, back[0].origins, back[0].freed], [undefined, undefined, undefined, undefined, undefined, undefined]);
  assert.deepEqual(back[0].inputs, rows[0].inputs);
  // the same fields really in the file: a held row (`quarantined`) is written back as it is
  const file = await serializeActivity(id, [], key, [{ raw: rows[0] }, { raw: row(3, 'pending', { proven: [1006, 0], origins: ['4A'.repeat(16), ''] }) }]);
  const read = await parseActivity(file, id, { nodus: OWN }, key);
  assert.equal(read.length, 2);
  for (const field of ['created', 'refund', 'base', 'proven', 'origins', 'freed']) assert.equal(read[0][field], undefined, field);
  assert.deepEqual([read[1].proven, read[1].origins, read[1].inputs], [[1006, 0], undefined, row(3, '').inputs]);
});

test('after a restart: a record a proof ended stays final and frees exactly the coins it listed', async () => {
  const inputs = row(1, 'confirmed').inputs;
  const rows = [
    row(1, 'confirmed', { ...proofFields, pf: true }), row(2, 'failed', { pf: true, freed: [row(2, '').inputs[1]] }), row(3, 'expired', { pf: true, freed: row(3, '').inputs }),
    row(4, 'unverified', { pf: true })
  ];
  const { back } = await roundTrip(rows);
  assert.deepEqual(back.map(r => r.status), ['confirmed', 'failed', 'expired', 'unverified']);
  assert.ok(back.every(r => r.pf === true && terminal(r.status)));
  assert.equal(back[0].note, 'Payment made: checked.'); assert.equal(back[3].note, 'It could not be checked whether this payment was made.');
  assert.deepEqual([...lockedInputs(back)].sort(), [inputs[0], inputs[1], rows[1].inputs[0], rows[3].inputs[0], rows[3].inputs[1]].sort(), 'only what the proofs listed is free');
});

test('after a restart: a "confirmed" record of an older version stays final; its inputs stay held', async () => {
  const { back } = await roundTrip([row(1, 'confirmed')]);
  assert.equal(back[0].status, 'confirmed'); assert.equal(back[0].pf, undefined);
  assert.match(back[0].note, /reported by one Nodus node/);
  assert.deepEqual([...lockedInputs(back)], back[0].inputs);
});

test('after a restart: an "expired", "failed" or "included" record without a proof is checked again; nothing is freed on its word', async () => {
  const { back } = await roundTrip([row(1, 'expired'), row(2, 'failed'), row(3, 'included'), row(4, 'unknown'), row(5, 'expired', { freed: [row(5, '').inputs[0]] })]);
  assert.ok(back.every(r => r.status === 'pending'), 'all begin again');
  assert.deepEqual(back.map(r => r.savedStatus), ['expired', 'failed', 'included', 'unknown', 'expired']);
  // a saved `freed` list without `pf` is kept as the proof wrote it: the coin was proven there when it was saved
  assert.equal([...lockedInputs(back)].includes(row(5, '').inputs[0]), false);
  assert.equal([...lockedInputs(back)].includes(row(1, '').inputs[0]), true, 'a restart frees nothing the saved status says');
});

test('a final record by proof is not kept as "unresolved" and the size stays within the plan\'s limit', async () => {
  const pending = Array.from({ length: 100 }, (_, i) => row(i, 'pending', proofFields));
  const { text } = await roundTrip(pending);
  assert.ok(text.length < 202000, `100 payments that are not final, with their proof fields: ${text.length} bytes of text`);
  const one = (await roundTrip([row(1, 'pending')])).text.length, withProof = (await roundTrip([row(1, 'pending', proofFields)])).text.length;
  assert.ok((withProof - one) * 0.75 < 1000, `a payment that is not final carries ${Math.round((withProof - one) * 0.75)} bytes more`);
});

test('the status line of a payment a proof made says so', () => {
  assert.equal(submissionStatus({ chain: 'nodus', status: 'confirmed', pf: true, hash: 'h', block: '5' }, { what: 'Transfer' }), 'Transfer made: checked.');
  assert.match(submissionStatus({ chain: 'nodus', status: 'confirmed', hash: 'h', block: '5' }, { what: 'Transfer' }), /confirmed at block 5 \(reported by one Nodus node\)/);
  assert.match(submissionStatus({ chain: 'nodus', status: 'unverified', note: PROOF_TEXTS.unknown, hash: 'h' }, { what: 'Transfer' }), /could not be checked/);
  assert.match(submissionStatus({ chain: 'nodus', status: 'included', hash: 'h' }, { what: 'Transfer' }), /not final yet/);
});

// ── the history record carries the proven coins ──────────────────────────────────────────────────────────────────
test('the proven coins ride in the history record under a key of their own', async () => {
  const key = await historyKeyFor(phrase, id);
  const book = createCoinBook();
  for (let i = 1; i <= 3; i++) book.prove(hex128(i), { amount: String(i * 100), txHash: hex128(900 + i), outputIndex: i }, 50 + i);
  const record = { address: OWN, readAt: Date.now(), coins: book.toSaved() };
  const back = await parseHistory(await serializeHistory(id, { [NODUS_COINS_KEY]: record }, key), id, key);
  assert.deepEqual(back[NODUS_COINS_KEY].coins, book.toSaved());
  assert.equal(createCoinBook(back[NODUS_COINS_KEY].coins).size, 3);
});

test('a coin list that would make the history too large is left out and the history stays; an unreadable list is left out too', async () => {
  const key = await historyKeyFor(phrase, id);
  const page = { address: OWN, readAt: Date.now(), page: { enabled: true, fromHeight: 5n, entries: [] } };
  // 1000 coins of about 200 bytes are 200 000 bytes of text: they fit the record's 400 000 and are read back whole
  const fits = Array.from({ length: 1000 }, (_, i) => [hex128(i + 1), '1', '', hex128(5000 + i), 0, '0', 1, 1, 0]);
  const kept = await parseHistory(await serializeHistory(id, { nodus: page, [NODUS_COINS_KEY]: { address: OWN, readAt: Date.now(), coins: fits } }, key), id, key);
  assert.ok(kept.nodus, 'the history stays'); assert.equal(kept[NODUS_COINS_KEY].coins.length, 1000);
  // far more than the record can hold: the list is left out, not the history
  const tooMany = Array.from({ length: 3000 }, (_, i) => [hex128(i + 1), '1', '', hex128(5000 + i), 0, '0', 1, 1, 0]);
  const left = await parseHistory(await serializeHistory(id, { nodus: page, [NODUS_COINS_KEY]: { address: OWN, readAt: Date.now(), coins: tooMany } }, key), id, key);
  assert.ok(left.nodus, 'the history stays');
  assert.equal(left[NODUS_COINS_KEY], undefined, 'the list that did not fit is left out: the coins are proven again');
  // unreadable: a bad entry
  const bad = { address: OWN, readAt: Date.now(), coins: [['zz']] };
  const sealedBad = await serializeHistory(id, { nodus: page, [NODUS_COINS_KEY]: bad }, key);
  const readBad = await parseHistory(sealedBad, id, key);
  assert.ok(readBad.nodus, 'the history stays');
  assert.equal(readBad[NODUS_COINS_KEY], undefined, 'the unreadable list is left out: the coins are proven again');
});

// ── 100 payments that are not final: refused before it is sent ──────────────────────────────────────────────────────
test('with 100 records that are not final the next payment is refused before anything is sent', async () => {
  const mock = createMockNodusModule({ proofs: true });
  const client = createNodusClient({ factory: mock.factory, setInterval: () => 7, clearInterval: () => {} });
  await client.unlock({ seed: new Uint8Array(32).fill(5), fingerprint: FINGERPRINT });
  let waiting = 99;
  client.setVerifier({ unresolved: () => waiting, entryNode: () => true, heights: async () => null });
  const make = () => prepare({ client, from: FINGERPRINT, to: RECIPIENT, amount: '1', tokenId: ZERO_TOKEN });
  const ok = await make();
  ok.cancel?.();
  waiting = 100;
  await assert.rejects(make(), error => error.message === PROOF_TEXTS.tooMany && error.message === 'Too many payments are waiting for their check. Nothing was sent.');
  assert.equal(mock.state.submissions.length, 0, 'nothing was sent');
  assert.equal(mock.state.builds, 1, 'nothing was built or signed for the refused one');
  client.lock();
});

test('the expiry counts from a verified height when there is one; the node\'s own tip is marked; a node far from the verified height is not believed', async () => {
  const mock = createMockNodusModule({ proofs: true });
  const client = createNodusClient({ factory: mock.factory, setInterval: () => 7, clearInterval: () => {} });
  await client.unlock({ seed: new Uint8Array(32).fill(5), fingerprint: FINGERPRINT });
  let verified = 990n, entry = true;
  client.setVerifier({ unresolved: () => 0, entryNode: () => entry, heights: async () => verified });
  const make = () => prepare({ client, from: FINGERPRINT, to: RECIPIENT, amount: '1', tokenId: ZERO_TOKEN });
  // the mock's tip is 1000; the verified height 990 is within 30 blocks: 990 + 90
  const near = await make();
  assert.equal(near.expiryHeight, '1080'); assert.equal(mock.state.lastBuild.expiryBase, '990');
  assert.ok(!near.review.some(([name]) => name === 'Block height'), 'a verified height is not marked');
  // a node 11, 100 or 600 blocks ahead of what was verified is not used: nothing is signed with its tip
  for (const tip of ['1021', '1090', '1590']) {
    mock.state.tip = tip; mock.state.ruleset = { ...mock.state.ruleset, tip };
    await assert.rejects(make(), /does not fit the chain/, tip);
  }
  assert.equal(mock.state.builds, 1, 'nothing was signed for them');
  mock.state.tip = '1000'; mock.state.ruleset = { ...mock.state.ruleset, tip: '1000' };
  // no verified height: an entry node's tip, marked; a learned node's never
  verified = null;
  const marked = await make();
  assert.equal(marked.expiryHeight, '1090'); assert.equal(mock.state.lastBuild.expiryBase, undefined);
  assert.deepEqual(marked.review.find(([name]) => name === 'Block height'), ['Block height', 'Reported by one node']);
  entry = false;
  await assert.rejects(make(), /could not be checked yet/);
  client.lock();
});

test('the record of a payment keeps the coins its build said it creates', async () => {
  const mock = createMockNodusModule({ proofs: true });
  const client = createNodusClient({ factory: mock.factory, setInterval: () => 7, clearInterval: () => {} });
  await client.unlock({ seed: new Uint8Array(32).fill(5), fingerprint: FINGERPRINT });
  const transfer = await prepare({ client, from: FINGERPRINT, to: RECIPIENT, amount: '1', tokenId: ZERO_TOKEN });
  // the mock module hands no created coins: such a record can end only by the steps that need none
  let details;
  await transfer.send(async d => { details = d; });
  assert.equal(details.created, undefined);
  assert.equal(details.base, '0');
  const record = recordActivity({ chain: 'nodus', from: FINGERPRINT, to: RECIPIENT, symbol: 'NODUS', amount: '1' }, { ...details, created, refund: hex128(0x12), base: '990' });
  assert.deepEqual(record.created, created); assert.equal(record.refund, hex128(0x12)); assert.equal(record.base, '990');
  assert.equal(NODUS_NATIVE.chain, 'nodus');
  client.lock();
});

test('the fee price: the proven one goes to the build; an entry node\'s is marked; a node the wallet did not come with is never used alone', async () => {
  const mock = createMockNodusModule({ proofs: true });
  const client = createNodusClient({ factory: mock.factory, setInterval: () => 7, clearInterval: () => {} });
  await client.unlock({ seed: new Uint8Array(32).fill(5), fingerprint: FINGERPRINT });
  let price = 7n, entry = true;
  client.setVerifier({ unresolved: () => 0, entryNode: () => entry, heights: async () => 1000n, gasPrice: async () => price });
  const make = () => prepare({ client, from: FINGERPRINT, to: RECIPIENT, amount: '1', tokenId: ZERO_TOKEN });
  const proven = await make();
  assert.equal(mock.state.lastBuild.gasPrice, '7');
  assert.ok(!proven.review.some(([name]) => name === 'Fee price'));
  price = 0n;
  await make();
  assert.equal(mock.state.lastBuild.gasPrice, '0', 'a price of 0 is a price');
  price = null;
  const marked = await make();
  assert.equal(mock.state.lastBuild.gasPrice, undefined);
  assert.deepEqual(marked.review.find(([name]) => name === 'Fee price'), ['Fee price', 'Reported by one node']);
  entry = false;
  await assert.rejects(make(), /network fee could not be checked yet/);
  client.lock();
});
