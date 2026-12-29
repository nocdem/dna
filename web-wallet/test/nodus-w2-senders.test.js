// Package W2, part "senders" (docs/plans/approved/2026-12-29-wallet-node-list.md 6.4 points 7 to 9, section 9 rows "Gas price" and
// "Height used for a new transaction's expiry", 9.1, 9.3; tasks/node-list/prompts/w2a.md): every builder that spends coins signs an
// expiry that counts from a verified height and builds with the proven price, and hands out the coins its transaction creates.
//
// WHAT EACH PROVES (for each of the five senders: a payment, a delegation [prepareStake], a witness or storage action [prepareHf6],
// a name registration [prepareName] and a smart-contract deposit [src/evm/contract.js EvmAccount])
//   verified height     the request carries expiryBase = the verified height and the expiry is that height + 90
//   entry node          no verified height, the session at an entry node before and after: the node's tip counts and the review says
//                       "Reported by one node" (height and price); the request carries neither expiryBase nor gasPrice
//   another node       no verified height and a node the wallet did not come with: refused, nothing built
//   a tip 31 off        a node whose tip is 31 blocks from the verified height: refused, nothing built (30 off is accepted)
//   another price       the node reports another price than the proven one and the settings prove the same again: refused after ONE retry,
//                       and the session leaves the node
//   a vote              the settings now prove the node's new price: the build is repeated once with it
//   no proof of price   an entry node's price is used and marked; another node: nothing is built
//   no verifier         the request and the review are what they were before this package (no expiryBase, no gasPrice, no marks)
//   100 not final       refused before anything is built
//   created coins       the details of the record carry `created` with the module's output number (`index`, 3 in the stand-in: the
//                       real value of a change coin is 0, and 3 shows the number is carried and not replaced by the position),
//                       `refund` (also with no change coin), `proven` from the coin book, and the kind of the record
//   the record          recordActivity keeps them, the encrypted record saves and reads them again, and the words of a restarted
//                       record are those of its kind ("Delegation made: checked.")
//   the book's price    a proven price is kept with its height, stored, read back checked, dropped at a clear, joined by height
//   the module's file   the output number the module writes for a change coin is the one the witness writes (text of both files)
// HOW THEY COULD PASS FALSELY: the five senders run against stand-in clients (no module, no node, no light client: the verifier is a
// stub that answers what the test says); the output number of a real module is not read here (the parity run of
// test/nodus-send-wasm.test.js needs the test build), and the C source is compared as text, so a rename of a constant is a failure
// of the test, not a pass. The witness lines are read as text: a reformatted file fails these tests and the lines must be read again.
// They leave nothing behind (no timer is left open: every review is cancelled or confirmed).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { prepare, prepareStake, prepareHf6, prepareName } from '../src/adapters/nodus.js';
import { EvmAccount } from '../src/evm/contract.js';
import { createCoinBook, createPaymentProofs, validCreated, describeCreated, PROOF_TEXTS } from '../src/nodus/coin-proofs.js';
import { recordActivity, PROOF_KIND_WORDS, PROOF_KINDS, proofKindNote } from '../src/activity.js';
import { serializeActivity, parseActivity, activityKeyFor } from '../src/activity-storage.js';
import { createNodeBook } from '../src/nodus/node-book.js';

const hex = (n, len = 128) => n.toString(16).padStart(2, '0').repeat(len / 2);
const ZERO = '0'.repeat(128);
const OWN = hex(0xab), TO = hex(0xbb), CHAIN = hex(0xcd, 64), ENTRY = hex(0xe1), OTHER = hex(0xe9), VAL = hex(0xc1), NODE = hex(0xc2);
const INTENT = hex(0x11), REFUND = hex(0x88), CHANGE_ID = hex(0x77);
const FEE = 1000n, NAME_PRICE = 10000000000n, TIP = 1000;
const coin = (n, amount) => ({ nullifier: hex(n), amount, txHash: hex(0x40 + n), outputIndex: 0, unlockBlock: '0' });

// What each sender needs and what its build locks: `lock` is what the transaction takes besides the fee (the change is the rest).
const KINDS = [
  { id: 'payment', buildKey: 'buildAndSign', lock: 100000000n, proofKind: undefined, make: client => prepare({ client, from: OWN, to: TO, amount: '1', tokenId: ZERO }), confirm: (p, on) => p.send(on) },
  { id: 'delegation', buildKey: 'stakeBuild', lock: 200000000n, proofKind: 'delegate', make: client => prepareStake({ client, from: OWN, kind: 'delegate', validator: VAL, amount: '2' }), confirm: (p, on) => p.confirm(on) },
  { id: 'storage exit', buildKey: 'hf6Build', lock: 0n, proofKind: 'role', make: client => prepareHf6({ client, from: OWN, kind: 'storageExit', nodeFp: NODE }), confirm: (p, on) => p.confirm(on) },
  { id: 'name', buildKey: 'nameBuild', lock: NAME_PRICE, proofKind: 'name', make: client => prepareName({ client, from: OWN, name: 'alice' }), confirm: (p, on) => p.confirm(on) },
  { id: 'contract deposit', buildKey: 'evmBuild', lock: 100000000n, proofKind: 'evm', make: client => new EvmAccount({ client, fingerprint: OWN }).prepare({ op: 'deposit', amountRaw: 100000000n }),
    confirm: async (p, on) => { const sent = await p.confirm(on); await sent.receipt; } }
];
const sum = list => list.reduce((s, c) => s + BigInt(c.amount), 0n);

// One stand-in network and client. `o`: verified (BigInt | null; the height the light client verified), price (BigInt | null |
// function of the call's options: what the settings prove), nodePrice (what the node reports), fp (the node the session is at), tip,
// coins, unresolved, noVerifier, book, noChange.
function world(kind, o = {}) {
  const opts = { verified: 1000n, price: 100n, nodePrice: 100n, fp: ENTRY, tip: TIP, coins: [coin(1, '900000000000'), coin(2, '300000000')], unresolved: 0, ...o };
  const state = { requests: [], priceCalls: [], reads: 0, left: [] };
  const total = String(sum(opts.coins));
  const build = decodedFor => async request => {
    state.requests.push(request);
    if (request.gasPrice !== undefined && BigInt(request.gasPrice) !== opts.nodePrice) {
      throw Object.assign(new Error('The network fee price this node reports is not the one the chain has set. Nothing was built.'), { gasMismatch: true });
    }
    const need = kind.lock + FEE, inputs = [];
    let picked = 0n;
    for (const c of [...request.coins].sort((a, b) => (BigInt(b.amount) > BigInt(a.amount) ? 1 : -1))) { if (picked >= need) break; inputs.push(c.nullifier); picked += BigInt(c.amount); }
    const change = picked - need;
    const decoded = decodedFor(request, String(change), inputs);
    const kept = change > 0n ? [{ id: CHANGE_ID, amount: String(change), tokenId: ZERO, self: true, index: 3 }] : [];
    // a payment lists the recipient's coin first (output 0) and its change second (output 1), as the module reads its outputs back
    const outputs = kind.id === 'payment' ? [{ id: hex(0x71), amount: request.amount, tokenId: ZERO, self: false, index: 0 }, ...kept.map(k => ({ ...k, index: 1 }))] : kept;
    return { envelope: Uint8Array.of(1, 2, 3), intentId: INTENT, refundId: REFUND, outputs, decoded };
  };
  const base = request => ({ fee: String(FEE), expiryHeight: request.expiryHeight, chainId: CHAIN });
  const client = {
    state: 'ready', fingerprint: OWN, chainId: CHAIN, serverFingerprint: () => opts.fp,
    balance: async () => ({ total, spendable: total }),
    list: async () => { state.reads++; return { tip: String(opts.tip), coins: opts.coins, truncated: false }; },
    rulesetInfo: async () => ({ tip: String(opts.tip), generation: '9', gen2Height: '0' }),
    submit: async () => ({ accepted: true }),
    buildAndSign: build((r, change, inputs) => ({ ...base(r), recipient: r.to, amount: r.amount, change, tokenId: ZERO, tokenChange: '0', inputs })),
    // staking
    stakeable: true, stakingRules: { minDelegation: '100000000', selfStake: '1000000000', commissionMaxBps: '5000', undelegateLockEpochs: '24', epochLength: '720', maxDelegators: '2048' },
    validators: async () => ({ truncated: false, validators: [{ fingerprint: VAL, commissionBps: 500, status: 0, selfStake: '100', delegated: '0', delegators: 1 }] }),
    delegations: async () => [],
    stakeBuild: build((r, change, inputs) => ({ ...base(r), op: r.op, validator: r.validator, validatorId: '', amount: r.amount, commissionBps: '0', change, inputs })),
    // HF-6
    hf6able: true, hf6Rules: { generation: 6, consentWindow: '720' },
    storageByOwner: async () => ({ tip: String(opts.tip), total: '1', nodes: [{ fp: NODE, status: 1, member: false, failStreak: 0, bond: '1', graceUntil: '0', registered: '1', exit: '0', segments: '0' }] }),
    hf6Build: build((r, change, inputs) => ({ ...base(r), op: r.op, owner: OWN, nodeFp: r.nodeFp, validatorId: '', consentExpiry: '', bond: '0', commissionBps: '0', change, inputs })),
    // names
    nameable: true, registrable: true,
    nameOf: async () => ({ found: false, committedHeight: String(opts.tip) }), nameLookup: async () => ({ found: false, committedHeight: String(opts.tip) }),
    namePrices: async () => ({ prices: ['100000000000', '50000000000', String(NAME_PRICE), '100000000'], scheduled: [] }),
    nameBuild: build((r, change, inputs) => ({ ...base(r), name: r.name, price: String(NAME_PRICE), owner: OWN, change, inputs })),
    // smart contracts
    evmReadable: true, evmBuildable: true, evmAccount: async () => ({ nonce: 0n }),
    evmReceipt: async () => ({ status: 'applied-success', op: 3, success: true }),
    evmBuild: build((r, change, inputs) => ({ ...base(r), op: r.op, to: '', valueWei: '', gasLimit: '0', nonce: r.nonce, units: '1000000', amount: r.amount, dest: '', ticketId: '', dataLength: 0, created: '', change, inputs })),
    verifier: opts.noVerifier ? undefined : {
      heights: async () => opts.verified,
      gasPrice: async options => { state.priceCalls.push(options ?? {}); return typeof opts.price === 'function' ? opts.price(options ?? {}) : opts.price; },
      isEntry: pin => pin === ENTRY, unresolved: () => opts.unresolved, leave: pin => { state.left.push(pin); },
      ...(opts.book ? { proofs: { book: opts.book } } : {})
    }
  };
  // the HF-6 generation is the module's for the witness and storage actions only: a delegation built below it carries no
  // validator id (src/adapters/nodus.js prepareStake judges the id against it)
  if (kind.id !== 'storage exit') { delete client.hf6able; delete client.hf6Rules; }
  return { client, state, opts };
}
// the details a sender hands to onBroadcast when the user confirms
async function confirmed(kind, w) {
  const p = await kind.make(w.client);
  let details;
  await kind.confirm(p, async d => { details = d; });
  return { p, details };
}
const rowNames = p => p.review.map(row => row[0]);
const cleanup = p => { try { p.cancel?.(); } catch { /* the payment has no review timer */ } };

for (const kind of KINDS) {
  test(`${kind.id}: the expiry counts from the verified height and the build takes the proven price`, async () => {
    const w = world(kind, { verified: 1005n });
    const p = await kind.make(w.client);
    const [request] = w.state.requests;
    assert.equal(request.expiryBase, '1005'); assert.equal(request.expiryHeight, '1095'); assert.equal(request.gasPrice, '100');
    assert.ok(!rowNames(p).includes('Block height') && !rowNames(p).includes('Fee price'), 'nothing rests on one node\'s word');
    assert.ok(p.review.some(row => row[0] === 'Valid until block' && row[1] === '1095'));
    cleanup(p);
  });

  test(`${kind.id}: no verified height at an entry node: its tip counts, marked; no price proof: its price counts, marked`, async () => {
    const w = world(kind, { verified: null, price: null });
    const p = await kind.make(w.client);
    const [request] = w.state.requests;
    assert.equal(request.expiryBase, undefined); assert.equal(request.gasPrice, undefined); assert.equal(request.expiryHeight, '1090');
    assert.deepEqual(p.review.filter(row => row[1] === 'Reported by one node').map(row => row[0]), ['Block height', 'Fee price']);
    cleanup(p);
  });

  // Fails on the code before the change: the price was remembered from an earlier day, and its age cannot be measured without a
  // verified block.
  test(`${kind.id}: no verified height, but a remembered price: it does not count as proven, the entry node's counts, marked`, async () => {
    const w = world(kind, { verified: null, price: 100n });
    const p = await kind.make(w.client);
    assert.equal(w.state.priceCalls.length, 0, 'the remembered price is not asked for');
    assert.equal(w.state.requests[0].gasPrice, undefined);
    assert.deepEqual(p.review.filter(row => row[1] === 'Reported by one node').map(row => row[0]), ['Block height', 'Fee price']);
    cleanup(p);
  });

  test(`${kind.id}: no verified height at a node the wallet did not come with: refused, nothing built`, async () => {
    const w = world(kind, { verified: null, fp: OTHER });
    await assert.rejects(kind.make(w.client), /block height could not be checked yet/);
    assert.equal(w.state.requests.length, 0);
  });

  test(`${kind.id}: a node whose tip is 31 blocks from the verified height is refused, nothing built`, async () => {
    const above = world(kind, { verified: 1000n, tip: 1031 });
    await assert.rejects(kind.make(above.client), /does not fit the chain/);
    const below = world(kind, { verified: 1031n, tip: 1000 });
    await assert.rejects(kind.make(below.client), /does not fit the chain/);
    assert.equal(above.state.requests.length + below.state.requests.length, 0);
  });

  test(`${kind.id}: another price than the proven one: the settings are proven again once, then it is refused`, async () => {
    const w = world(kind, { price: 100n, nodePrice: 120n });
    await assert.rejects(kind.make(w.client), /not the one the chain has set\. Nothing was built\. The wallet is taking another node; try again/);
    assert.deepEqual(w.state.priceCalls, [{}, { force: true }]);
    assert.equal(w.state.requests.length, 1, 'the build is not repeated with the same price');
    assert.deepEqual(w.state.left, [ENTRY], 'the session goes to another node: there the next try can be made');
    // the settings prove a new price, but the node names a third one: refused and left as well
    const third = world(kind, { price: options => (options.force ? 110n : 100n), nodePrice: 120n });
    await assert.rejects(kind.make(third.client), /not the one the chain has set/);
    assert.deepEqual(third.state.left, [ENTRY]);
  });

  test(`${kind.id}: a vote changed the price: the build is repeated once with the proven new price`, async () => {
    const w = world(kind, { price: options => (options.force ? 120n : 100n), nodePrice: 120n });
    const p = await kind.make(w.client);
    assert.deepEqual(w.state.requests.map(r => r.gasPrice), ['100', '120']); assert.deepEqual(w.state.left, [], 'an honest node is not left');
    assert.ok(!rowNames(p).includes('Fee price'));
    cleanup(p);
  });

  test(`${kind.id}: the new price cannot be proven: an entry node's price counts, marked; another node: nothing is built`, async () => {
    const entry = world(kind, { price: options => (options.force ? null : 100n), nodePrice: 120n });
    const p = await kind.make(entry.client);
    assert.deepEqual(entry.state.requests.map(r => r.gasPrice), ['100', undefined]);
    assert.ok(rowNames(p).includes('Fee price'));
    cleanup(p);
    const other = world(kind, { price: options => (options.force ? null : 100n), nodePrice: 120n, fp: OTHER });
    await assert.rejects(kind.make(other.client), /network fee could not be checked yet/);
    assert.equal(other.state.requests.length, 1);
  });

  test(`${kind.id}: a surface without a verifier builds as before: no expiryBase, no gasPrice, no mark`, async () => {
    const w = world(kind, { noVerifier: true });
    const p = await kind.make(w.client);
    const [request] = w.state.requests;
    assert.ok(!('expiryBase' in request) && !('gasPrice' in request));
    assert.equal(request.expiryHeight, '1090');
    assert.ok(!rowNames(p).includes('Block height') && !rowNames(p).includes('Fee price'));
    cleanup(p);
  });

  test(`${kind.id}: 100 records that are not final: refused before anything is built`, async () => {
    const w = world(kind, { unresolved: 100 });
    await assert.rejects(kind.make(w.client), error => error.message === PROOF_TEXTS.tooMany);
    assert.equal(w.state.requests.length, 0);
  });

  test(`${kind.id}: the record is made with the coins it creates (output number), its refund coin, its kind and the proven heights`, async () => {
    const book = createCoinBook();
    const w = world(kind, { book });
    // coin 1 was proven at height 990 with exactly the leaf the listing has; coin 2 never
    book.prove(hex(1), { amount: '900000000000', txHash: hex(0x41), outputIndex: 0, unlockBlock: '0' }, 990);
    const { details } = await confirmed(kind, w);
    const change = String(900000000000n - kind.lock - FEE);
    assert.deepEqual(details.created, kind.id === 'payment'
      ? [{ id: hex(0x71), amount: '100000000', self: false, index: 0 }, { id: CHANGE_ID, amount: change, self: true, index: 1 }]
      : [{ id: CHANGE_ID, amount: change, self: true, index: 3 }]);
    assert.equal(details.refund, REFUND); assert.equal(details.proofKind, kind.proofKind);
    assert.deepEqual(details.inputs, [hex(1)]); assert.deepEqual(details.proven, [990]);
    assert.deepEqual(details.origins, [hex(0x41).slice(0, 32)], 'and which coin it was: the transaction that made it');
    assert.equal(details.base, '1000', 'the verified height the expiry counts from');
  });

  test(`${kind.id}: no proven coin: the record has no proven heights`, async () => {
    const { details } = await confirmed(kind, world(kind, { book: createCoinBook() }));
    assert.equal(details.proven, undefined); assert.equal(details.origins, undefined, 'a listing alone does not say which coin it is');
  });
}

// a transaction with no change coin: its list of created coins is empty and its refund coin is still known (a failed one ends by it)
for (const kind of KINDS.filter(k => k.id !== 'payment')) {
  test(`${kind.id}: no change coin: created is empty, the refund coin is still handed out`, async () => {
    const { details } = await confirmed(kind, world(kind, { coins: [coin(1, String(kind.lock + FEE))] }));
    assert.deepEqual(details.created, []); assert.equal(details.refund, REFUND);
    assert.deepEqual(details.inputs, [hex(1)]);
  });
}

test('a tip exactly 30 blocks from the verified height is accepted', async () => {
  const kind = KINDS[0], w = world(kind, { verified: 1000n, tip: 1030 });
  const p = await kind.make(w.client);
  assert.equal(w.state.requests[0].expiryHeight, '1090');
  cleanup(p);
});

// ── what the record keeps, and the words of its end ─────────────────────────────────────────────────────────────────────────
const phrase = 'abandon '.repeat(23) + 'art';
const sessionId = Buffer.alloc(16, 5).toString('base64');
for (const kind of KINDS) {
  test(`${kind.id}: recordActivity keeps the details; the saved record reads them back, with the words of its kind after a restart`, async () => {
    const book = createCoinBook();
    book.prove(hex(1), { amount: '900000000000', txHash: hex(0x41), outputIndex: 0, unlockBlock: '0' }, 990);
    const { details } = await confirmed(kind, world(kind, { book }));
    const record = recordActivity({ chain: 'nodus', from: OWN, to: OWN, symbol: 'NODUS', amount: '1' }, details);
    const expectedIndexes = kind.id === 'payment' ? [0, 1] : [3];
    assert.deepEqual(record.created.map(c => c.index), expectedIndexes); assert.equal(record.refund, REFUND);
    assert.equal(record.proofKind, kind.proofKind); assert.deepEqual(record.proven, [990]);
    const key = await activityKeyFor(phrase, sessionId);
    const saved = await parseActivity(await serializeActivity(sessionId, [{ ...record, status: 'confirmed', pf: true, freed: [] }], key), sessionId, { nodus: OWN }, key);
    assert.deepEqual(saved[0].created.map(c => c.index), expectedIndexes, 'the output number is saved and read back');
    assert.equal(saved[0].proofKind, kind.proofKind); assert.deepEqual(saved[0].proven, [990]); assert.equal(saved[0].refund, REFUND);
    assert.equal(saved[0].note, proofKindNote(kind.proofKind, 'confirmed', PROOF_TEXTS.made));
    const failed = await parseActivity(await serializeActivity(sessionId, [{ ...record, status: 'failed', pf: true }], key), sessionId, { nodus: OWN }, key);
    assert.equal(failed[0].note, proofKindNote(kind.proofKind, 'failed', PROOF_TEXTS.failed));
  });
}

test('the words: a payment keeps the plan\'s words, every other kind has its own for "made" and "failed"', () => {
  assert.deepEqual(PROOF_KINDS, ['delegate', 'undelegate', 'stake', 'name', 'role', 'evm']);
  assert.equal(proofKindNote(undefined, 'confirmed', PROOF_TEXTS.made), 'Payment made: checked.');
  assert.equal(proofKindNote('delegate', 'confirmed', PROOF_TEXTS.made), 'Delegation made: checked.');
  assert.equal(proofKindNote('delegate', 'failed', PROOF_TEXTS.failed), 'This delegation failed. The fee was taken, the rest came back.');
  assert.equal(proofKindNote('delegate', 'unverified', 'x'), 'x', 'only the two endings that name the thing are worded by kind');
  assert.equal(proofKindNote('toString', 'confirmed', 'y'), 'y', 'an unknown kind is not looked up on the object');
  for (const kind of PROOF_KINDS) assert.ok(PROOF_KIND_WORDS[kind].made.includes('checked') && PROOF_KIND_WORDS[kind].failed.includes('fee was taken'));
  // a call the contract rejects is still applied: the words do not say the contract accepted it
  assert.ok(!/made/.test(PROOF_KIND_WORDS.evm.made) && /applied/.test(PROOF_KIND_WORDS.evm.made));
});

test('recordActivity refuses an unknown kind and a malformed list of proven heights (the record is made without them)', () => {
  const details = { hash: INTENT, expiryHeight: '1090', fromHeight: '1001', inputs: [hex(1), hex(2)], proofKind: 'weird', proven: [1, 2, 3] };
  const record = recordActivity({ chain: 'nodus', from: OWN, to: OWN, symbol: 'NODUS', amount: '1' }, details);
  assert.equal(record.proofKind, undefined); assert.equal(record.proven, undefined);
  assert.equal(recordActivity({ chain: 'nodus', from: OWN, to: OWN, symbol: 'NODUS', amount: '1' }, { ...details, proven: [0, 0], proofKind: undefined }).proven, undefined, 'nothing proven: nothing kept');
});

// ── the output number in a created coin ────────────────────────────────────────────────────────────────────────────────────
test('validCreated accepts an output number within uint32 and a record without one; describeCreated takes the module\'s', () => {
  const one = extra => [{ id: hex(5), amount: '1', self: true, ...extra }];
  assert.ok(validCreated(one({})) && validCreated(one({ index: 0 })) && validCreated(one({ index: 0xffffffff })));
  for (const bad of [-1, 1.5, 0x100000000, '3', NaN]) assert.ok(!validCreated(one({ index: bad })), String(bad));
  const out = describeCreated({ outputs: [{ id: hex(5), amount: '1', self: true, index: 3 }, { id: hex(6), amount: '2', self: false }], refundId: REFUND }, true);
  assert.deepEqual(out.created.map(c => c.index), [3, 1], 'a module that gives none: the position');
});

function proofClient() {
  return { state: 'ready', fingerprint: OWN, proofable: true, serverFingerprint: () => ENTRY, scanConfirm: async () => ({ tip: '1005', found: false }),
    list: async () => ({ tip: '1005', coins: [], truncated: false }), stateProof: async () => ({ raw: Uint8Array.of(7), serverError: 0 }), keptDrop: async () => true };
}
test('the proof asks for the coin at the output number the chain writes, not at its position in the list', async () => {
  let expected;
  const nodeList = { withLight: async use => ({ ok: true, value: await use({ newestVerified: () => 100, checkCoinsProof: async args => { expected = args.coins; return { class: 'RIGHT', height: 98, states: args.coins.map(() => 'PRESENT') }; } }) }) };
  const proofs = createPaymentProofs({ client: proofClient(), address: OWN, nodeList, book: createCoinBook(), alternates: () => [], randomInt: () => 0, now: () => 0, sleep: async () => {} });
  const row = i => ({ chain: 'nodus', address: OWN, to: TO, hash: INTENT, status: 'pending', inputs: [hex(21)], expiryHeight: '1090', fromHeight: '1001', base: '1000', created: [{ id: CHANGE_ID, amount: '5', self: true, ...(i === undefined ? {} : { index: i }) }] });
  await proofs.checkPayment(row(3), { force: true });
  assert.equal(expected[1].outputIndex, 3, 'the carried output number');
  await proofs.checkPayment(row(undefined), { force: true });
  assert.equal(expected[1].outputIndex, 0, 'a record without one: the position');
});

// ── the price the node book remembers ────────────────────────────────────────────────────────────────────────────────────────
test('the book keeps the proven price with its height, forward only; it is stored, read back checked, joined by height and dropped at a clear', () => {
  const book = createNodeBook();
  assert.equal(book.price, null);
  assert.equal(book.notePrice(121n, 100), true); assert.equal(book.price, 121n); assert.equal(book.priceHeight, 100);
  assert.equal(book.notePrice(5n, 99), false, 'a lower height is not taken'); assert.equal(book.price, 121n);
  assert.equal(book.notePrice('130', 120), true); assert.equal(book.price, 130n);
  for (const bad of [['x', 5], ['-1', 5], ['1', 0], ['1', 1.5], [String(2n ** 64n), 5], [null, 5]]) assert.equal(book.notePrice(...bad), false, String(bad));
  const stored = JSON.parse(JSON.stringify(book.serialize()));
  assert.deepEqual(stored.price, { value: '130', height: 120 });
  const reader = createNodeBook();
  assert.equal(reader.restore(stored), true); assert.equal(reader.price, 130n);
  // a stored value that was changed is no price
  for (const price of [{ value: 'abc', height: 5 }, { value: '5', height: -1 }, 'x', 7, { value: '5' }]) { const next = createNodeBook(); next.restore({ ...stored, price }); assert.equal(next.price, null, JSON.stringify(price)); }
  // a list of a lower clear number is not read at all, its price either
  const old = createNodeBook(); assert.equal(old.restore({ ...stored, clearNumber: stored.clearNumber - 1 }), false); assert.equal(old.price, null);
  // joined: the higher height
  const joined = createNodeBook(); joined.notePrice(7n, 50);
  assert.equal(joined.merge(stored), true); assert.equal(joined.price, 130n);
  const keeps = createNodeBook(); keeps.notePrice(9n, 500); keeps.merge(stored); assert.equal(keeps.price, 9n);
  book.clearLearned(); assert.equal(book.price, null);
});

test('provenGasPrice answers with the remembered price, proves the settings again only when forced or when none is known, and keeps what it proved', async () => {
  const noted = [];
  const lights = [];
  const nodeList = {
    remembered: 7n,
    rememberedPrice() { return this.remembered; },
    notePrice: (value, height) => noted.push([value, height]),
    withLight: async use => { lights.push('light'); return { ok: true, value: await use({ newestVerified: () => 100, refreshList: async () => ({ ok: true }), settingsAt: async () => '3' }) }; }
  };
  const proofs = createPaymentProofs({ client: proofClient(), address: OWN, nodeList, book: createCoinBook() });
  assert.equal(await proofs.provenGasPrice(), 7n); assert.equal(lights.length, 0, 'no light client was asked');
  assert.equal(await proofs.provenGasPrice({ force: true }), 3n); assert.deepEqual(noted, [[3n, 101]]);
  nodeList.remembered = null;
  assert.equal(await proofs.provenGasPrice(), 3n); assert.equal(lights.length, 2, 'none known: proven');
  // settings that were not proven: no price, nothing kept
  const unproven = createPaymentProofs({ client: proofClient(), address: OWN, nodeList: { ...nodeList, remembered: null, withLight: async use => ({ ok: true, value: await use({ newestVerified: () => 100, refreshList: async () => ({ ok: false }) }) }) }, book: createCoinBook() });
  noted.length = 0;
  assert.equal(await unproven.provenGasPrice(), null); assert.deepEqual(noted, []);
});

// ── the module's file and the witness's ──────────────────────────────────────────────────────────────────────────────────────
const read = relative => readFileSync(fileURLToPath(new URL(relative, import.meta.url)), 'utf8').replace(/\s+/g, ' ');
test('the output number the module writes is the one the witness writes (text of both files), and the module hands out what the page reads', () => {
  const module = read('../crypto/nodus-send-wasm.c'), chain = read('../../nodus/src/witness/nodus_witness_rt_native.c'), script = read('../scripts/build-nodus-send-wasm.sh');
  // the module: a change coin of a staking, HF-6, name or contract envelope is output 0; a spend's outputs are numbered by position
  assert.match(module, /#define NSW_CHANGE_OUT_INDEX \(\(uint32_t\)0\)/);
  assert.match(module, /g_built\.out_index\[o\] = \(uint32_t\)o;/);
  assert.equal(module.match(/nsw_built_set_change\(/g).length, 5, 'the definition and one call in each of the four builders');
  // the witness: every wire output is written with its position `o`: the shared writer, the name executor, the staking and the contract executors
  assert.match(chain, /rtn_put32\(v \+ RTN_UTXO_OIDX_OFF, \(uint32_t\)o\);/);
  assert.match(chain, /rtn_utxo_create_eff\(&effs\[ne\], crv\[a\], c->outs \+ \(size_t\)o \* RTN_SPEND_OUT_LEN, o, nul\[o\], ctx, 0\);/);
  assert.equal(chain.match(/crec\[nc\] = rec; cidx\[nc\] = o;/g).length, 2, 'the staking executor and the contract executor');
  // the release coins the module does not hand out have numbers of their own
  assert.match(chain, /#define RTN_EVMFUND_REL_INDEX \(\(uint32_t\)101\)/);
  // the exports the page reads
  for (const name of ['nsw_built_out_index', 'nsw_error_gas', 'nsw_built_refund_id']) { assert.ok(script.includes(name), `${name} is exported`); assert.ok(module.includes(`${name}(`), `${name} is defined`); }
  assert.match(module, /g_error_gas = 1;/);
});
