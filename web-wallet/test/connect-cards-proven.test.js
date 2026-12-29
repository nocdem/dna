// Package W3 (docs/plans/approved/2026-12-29-wallet-node-list.md section 9 row "Payment cards in Connect", 6.8; rows W3 of 12.1):
//   - src/connect/ui/actions.js matchProvenCoins: a received card counts only for a PROVEN coin of its amount and token; one coin for
//     one card; a coin the wallet made itself, a coin first proven before the block the history names, another token and a coin that a
//     decided card already stands for do not count;
//   - src/connect/core.js reader: the three reads of the second opinion run through the second session's connect, never the main
//     one; it offers no store; groupPut tells the module where the group stands (first: 'later' | 'ask' | 'allowed').
// What this proves: the rules above, in node, with the real coin book (src/nodus/coin-proofs.js createCoinBook) and the real JS core
// over a fake native module. A card whose coin does not exist (an empty book) gets none: "not confirmed".
// How it can pass falsely: the coin book is filled by the test, not by a proof (proofs are tested in test/nodus-coin-proofs.test.js);
// the messages page's own use of the answer (the verdict states "checking" / "reported" / "confirmed" and the kept verdict with its
// coin) is NOT run here. The native module is a fake: the C `first` modes are exercised in the browser test of the Messages module.
// Leaves behind: nothing (memory only).
import test from 'node:test';
import assert from 'node:assert/strict';
import { matchProvenCoins } from '../src/connect/ui/actions.js';
import { createCoinBook } from '../src/nodus/coin-proofs.js';
import { createNodusConnectCore } from '../src/connect/core.js';

const ZERO = '0'.repeat(128), TOKEN = 'ab'.repeat(64);
const id = n => n.toString(16).padStart(128, '0');
const leaf = (amount, extra = {}) => ({ amount, tokenId: ZERO, txHash: id(900), outputIndex: 0, unlockBlock: '0', ...extra });
const card = (key, units, height = '100') => ({ key, units, height });

test('a card for a coin that does not exist gets none; a proven coin of its amount gets it', () => {
  assert.equal(matchProvenCoins([card('a', '150000000')], createCoinBook()).size, 0, 'an empty book: nothing is proven');
  const book = createCoinBook();
  book.prove(id(1), leaf('150000000'), 100);
  assert.equal(matchProvenCoins([card('a', '150000000')], book).get('a'), id(1));
  assert.equal(matchProvenCoins([card('a', '150000001')], book).size, 0, 'another amount');
});

test('one coin counts for one card: the earlier card has it, the other has none', () => {
  const book = createCoinBook();
  book.prove(id(1), leaf('150000000'), 100);
  const out = matchProvenCoins([card('first', '150000000'), card('second', '150000000')], book);
  assert.equal(out.get('first'), id(1));
  assert.equal(out.has('second'), false);
  book.prove(id(2), leaf('150000000', { txHash: id(901) }), 100);
  const two = matchProvenCoins([card('first', '150000000'), card('second', '150000000')], book);
  assert.deepEqual([...two.values()].sort(), [id(1), id(2)].sort(), 'two coins, two cards');
});

test('a coin of the wallet itself, an older coin, another token or a coin that a decided card stands for does not count', () => {
  const book = createCoinBook();
  book.prove(id(1), leaf('100'), 100, { own: true });                     // its own change
  book.prove(id(2), leaf('100', { txHash: id(901) }), 50);                // first proven before block 100
  book.prove(id(3), leaf('100', { txHash: id(902), tokenId: TOKEN }), 100); // a token, not NODUS
  assert.equal(matchProvenCoins([card('a', '100', '100')], book).size, 0);
  book.prove(id(4), leaf('100', { txHash: id(903) }), 100);
  assert.equal(matchProvenCoins([card('a', '100', '100')], book).get('a'), id(4));
  assert.equal(matchProvenCoins([card('a', '100', '100')], book, new Set([id(4)])).size, 0, 'a kept verdict already stands for it');
  assert.equal(matchProvenCoins([card('a', '0', '100')], book).size, 0, 'a zero amount is no payment');
  assert.equal(matchProvenCoins([card('a', '100', 'not a block')], book).size, 0, 'a block that is not a number: no coin is first proven after it');
});

// ── the reads over the second session ────────────────────────────────────
const OWN = '1a'.repeat(64);
function fakeCore() {
  const seen = [], heap = new Uint8Array(4096);
  let last, args = [];
  const answers = { nc_unlock: () => ({ fingerprint: OWN, fresh: false }), nc_profile_get: () => ({ outcome: 'empty', why: 'none' }), nc_contacts_get: () => ({ outcome: 'empty', why: 'none', contacts: [] }),
    nc_group_get: () => ({ outcome: 'empty', why: 'none' }), nc_group_put: () => ({ status: 'empty' }) };
  const api = {
    num(name, _types, values) { return name === 'nc_words_alloc' || name === 'nc_group_in_alloc' ? 64 : 0; },
    async call(name, _types, values) { last = name; args = values || []; seen.push({ name, args }); return 0; },
    str(name) { return name === 'nc_result' ? JSON.stringify(answers[last]?.(args) ?? {}) : ''; },
    heap: () => heap
  };
  const through = [];
  const nodus = { localConnectable: true, fingerprint: OWN, connect: run => { through.push('main'); return run(api); }, connectLocal: run => run(api), connectSync: run => run(api) };
  const session = { connect: run => { through.push('second'); return run(api); } };
  return { nodus, session, seen, through };
}
async function ready() {
  const f = fakeCore(), core = createNodusConnectCore({ nodus: f.nodus });
  await core.unlock({ words: new TextEncoder().encode('public fixture words only'), fresh: true });
  return { ...f, core };
}
const GID = 'a4'.repeat(32), SECRET = 'f3'.repeat(32);

test('the reader asks through the second session and offers reads only', async () => {
  const { core, session, through, seen } = await ready();
  const reader = core.reader(session);
  assert.deepEqual(Object.keys(reader).sort(), ['contactsGet', 'groupGet', 'profileGet'], 'nothing that stores');
  assert.throws(() => { reader.profileUpdate = 1; }, TypeError, 'the reader cannot be extended');
  assert.equal((await reader.profileGet(OWN)).outcome, 'empty');
  assert.equal((await reader.contactsGet()).outcome, 'empty');
  assert.equal((await reader.groupGet({ purpose: 'record', gid: GID, secret: SECRET, x: '1', owner: OWN })).outcome, 'empty');
  assert.deepEqual(through, ['second', 'second', 'second'], 'every question went through the second session');
  assert.deepEqual(seen.filter(c => c.name !== 'nc_unlock').map(c => c.name), ['nc_profile_get', 'nc_contacts_get', 'nc_group_get']);
  // the main session's own call still goes the main way
  await core.profileGet(OWN);
  assert.equal(through.at(-1), 'main');
  assert.throws(() => core.reader({}), /second connection/);
});

test('a group write tells the module where the group stands, and refuses anything else', async () => {
  const { core, seen } = await ready();
  const write = first => core.groupPut({ purpose: 'record', gid: GID, secret: SECRET, x: '1', value: new Uint8Array([1, 2, 3]), ...(first === undefined ? {} : { first }) });
  await write();
  await write('ask');
  await write('allowed');
  const puts = seen.filter(c => c.name === 'nc_group_put').map(c => c.args.at(-1));
  assert.deepEqual(puts, [0, 1, 2], 'later, ask, allowed');
  await assert.rejects(write('yes'), /Invalid group write/);
  assert.equal(seen.filter(c => c.name === 'nc_group_put').length, 3, 'nothing was sent for a word the core does not know');
});
