// Package W3 (docs/plans/approved/2026-12-29-wallet-node-list.md 6.8, row W3 of 12.1): the two nodes Connect asks, drawn from the
// node book (src/nodus/node-book.js drawNode, drawOurs, and the controller's draw and listed).
// What this proves, all in node, with a seeded random and no network:
//   - the first node comes from all nodes with a known owner and a browser entry, the second from all of ANOTHER owner, another /16
//     network preferred; never both of one owner; a node of one of our own owner addresses counts as ours, so it is never "another
//     owner" for an entry node; a learned validator (owner not proven) is never drawn; the node of the main session, a marked node,
//     a node whose address failed and a node named in `skip` are never drawn; an untested learned node may be drawn;
//   - every node comes up (1000 pairs, counted for each node): the draw is not ordered by anything a node sent;
//   - with no node of another owner there is none to draw (the caller then takes two of ours), and drawOurs gives two DIFFERENT
//     browser entries, never the main one;
//   - the controller: while the stored lock forbids learned nodes, or the book was not read from the device, the draw gives nodes of
//     ours at once; with the list read, it draws from all; `listed` says whether any node of the chain is known.
// How it can pass falsely: the random is a seeded generator (the same sequence every run): the counts show that the code reaches each
// node, not that the browser's random is uniform. The controller runs over a FAKE light client (it shows what the list asks of the
// light client, not what the real one answers). A test that counts draws uses many pairs, not one lucky one.
// Leaves behind: nothing (no file, no timer, no network; the send module's dial source is reset in each test).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeBook, createNodeList } from '../src/nodus/node-book.js';
import { setNodusDialSource } from '../src/nodus/send-module.js';

const pin = i => i.toString(16).padStart(128, '0');
const OURS_A = 'aa'.repeat(64), OURS_B = 'bb'.repeat(64), OWNER_X = 'c1'.repeat(64), OWNER_Y = 'c2'.repeat(64);
const T0 = 1_800_000_000;
const built = Object.freeze({
  chainId: 'cd'.repeat(32), clearNumber: 0, examinedHeight: 0, ownerAddresses: Object.freeze([OURS_A, OURS_B]),
  entries: Object.freeze([
    { label: 'E1', host: '164.68.1.1', pin: pin(1), web: true },
    { label: 'E2', host: '164.68.2.2', pin: pin(2), web: true },
    { label: 'E3', host: '156.67.3.3', pin: pin(3), web: true },
    { label: 'E7', host: '14.4.4.7', pin: pin(7), web: false },     // no browser entry: never drawn
  ]),
});
// a seeded random (mulberry32): the same sequence every run
function seeded(seed) { let a = seed >>> 0; return n => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return Math.floor(((t ^ (t >>> 14)) >>> 0) / 4294967296 * n); }; }
// the learned nodes: [pin number, owner, host]
const NODES = [[11, OWNER_X, '31.1.1.1'], [12, OWNER_X, '31.2.2.2'], [21, OWNER_Y, '32.1.1.1'], [22, OWNER_Y, '33.1.1.1'], [31, OURS_A, '62.171.1.1']];
function bookWith({ nodes = NODES, validators = [], seed = 7 } = {}) {
  const book = createNodeBook({ built, randomInt: seeded(seed) });
  book.ingest({
    validators: validators.map(pin),
    members: nodes.map(([n, owner]) => ({ fp: pin(n), owner, failStreak: 0, registry: 2 })),
    addresses: [...nodes.map(([n, , host]) => ({ fp: pin(n), addr: `${host}:4004`, web: true, from: pin(1) })), ...validators.map((n, i) => ({ fp: pin(n), addr: `34.${i}.0.1:4004`, web: true, from: pin(1) }))],
    proofTime: T0
  });
  return book;
}
const pairOf = (book, options = {}) => { const first = book.drawNode(options); const second = first ? book.drawNode({ ...options, chosen: [first] }) : null; return [first, second]; };

test('the two nodes are of different owners, 1000 times, and every node comes up', () => {
  const book = bookWith();
  const seen = new Map();
  for (let i = 0; i < 1000; i++) {
    const [first, second] = pairOf(book);
    assert.ok(first && second);
    assert.notEqual(first.pin, second.pin, 'never the same node twice');
    assert.notEqual(first.owner, second.owner, 'never both of one owner');
    seen.set(first.pin, (seen.get(first.pin) ?? 0) + 1);
  }
  // the first is drawn from all of 3 entries (ours) and 5 learned nodes, one of them ours: 8 nodes, 125 each on average
  assert.equal(seen.size, 8);
  for (const [node, count] of seen) assert.ok(count > 60 && count < 250, `${node.slice(-4)} came ${count} times`);
});

test('a learned node of our own owner address counts as ours: never paired with an entry node', () => {
  const book = bookWith();
  const ourLearned = pin(31);
  for (let i = 0; i < 400; i++) {
    const [first, second] = pairOf(book);
    const ours = n => n.ours === true;
    assert.equal(ours(first) && ours(second), false, `${first.pin.slice(-4)} and ${second.pin.slice(-4)} are both ours`);
    if (first.pin === ourLearned) assert.equal(first.owner, 'ours');
  }
  // another of our owner addresses (OURS_B) is the same class
  const two = bookWith({ nodes: [[41, OURS_B, '62.2.2.2']] });
  assert.equal(two.drawNode({ chosen: [{ pin: pin(1), owner: 'ours', host: '164.68.1.1' }] }), null, 'no node of another owner: none');
});

test('with no node of another owner nothing is drawn for the second place', () => {
  const book = bookWith({ nodes: [] });
  const first = book.drawNode();
  assert.ok(first.entry && first.ours);
  assert.equal(book.drawNode({ chosen: [first] }), null, 'the caller takes two of ours then (drawOurs)');
});

test('the main node, a marked node, a failed address, a skipped node and a validator are never drawn; an untested learned node is', () => {
  const book = bookWith({ validators: [90] });
  // never tested: drawable all the same
  assert.ok(book.drawable().some(n => n.pin === pin(11)), 'an untested learned node may be drawn');
  assert.equal(book.drawable().some(n => n.pin === pin(90)), false, 'a validator has no proven owner');
  assert.equal(book.drawable().some(n => n.pin === pin(7)), false, 'an entry without a browser entry');
  assert.equal(book.drawable({ main: pin(1) }).some(n => n.pin === pin(1)), false);
  assert.equal(book.drawable({ skip: [pin(2), pin(11)] }).some(n => n.pin === pin(2) || n.pin === pin(11)), false);
  book.markBad([pin(12)]);
  assert.equal(book.drawable().some(n => n.pin === pin(12)), false, 'a node proven wrong is out for 7 days');
  book.applyTests([{ pin: pin(21), status: 'no-answer' }], [{ pin: pin(21), host: '32.1.1.1' }]);
  assert.equal(book.drawable().some(n => n.pin === pin(21)), false, 'an address that did not answer');
  assert.ok(book.drawable().some(n => n.pin === pin(22)));
});

test('another /16 network is preferred for the second node, and not required', () => {
  // two nodes of another owner: one in the network of the first (31.x), one elsewhere
  const book = bookWith({ nodes: [[11, OWNER_X, '31.1.1.1'], [21, OWNER_Y, '31.1.9.9'], [22, OWNER_Y, '99.1.1.1']] });
  const first = { pin: pin(11), owner: OWNER_X, host: '31.1.1.1' };
  for (let i = 0; i < 200; i++) assert.equal(book.drawNode({ chosen: [first], skip: [pin(1), pin(2), pin(3)] }).pin, pin(22), 'the node in another network');
  const only = bookWith({ nodes: [[11, OWNER_X, '31.1.1.1'], [21, OWNER_Y, '31.1.9.9']] });
  assert.equal(only.drawNode({ chosen: [first], skip: [pin(1), pin(2), pin(3)] }).pin, pin(21), 'the same network when there is no other');
});

test('the way out: two different entry nodes of ours, never the main one', () => {
  const book = bookWith();
  for (let i = 0; i < 100; i++) {
    const two = book.drawOurs({ main: pin(1), count: 2 });
    assert.equal(two.length, 2);
    assert.notEqual(two[0].pin, two[1].pin);
    assert.ok(two.every(n => n.ours && n.entry && n.pin !== pin(1) && n.pin !== pin(7)));
  }
  assert.equal(book.drawOurs({ main: pin(1), skip: [pin(2)], count: 2 }).length, 1, 'fewer when fewer are left');
});

// ── the controller ────────────────────────────────────────────────────────
class FakeLight {
  constructor() { this.trusted = { height: 100, time: T0 }; }
  async open() { return { role: 'holder', state: 'being-checked', locked: false }; }
  trustedAgeSeconds() { return 7200; }
  async update() { return { state: 'ok', recordSaved: false }; }
  status() { return { role: 'holder', state: 'ok', locked: false, trusted: this.trusted }; }
  async refreshList() {
    return { ok: true, bad: [], newerGeneration: [], validators: [pin(61)], members: NODES.map(([n, owner]) => ({ fp: pin(n), owner, failStreak: 0, registry: 2 })),
      addresses: NODES.map(([n, , host]) => ({ fp: pin(n), addr: `${host}:4004`, web: true, from: pin(1) })) };
  }
  async testNodes() { return []; }
  async release() { return { released: true }; }
  async close() {}
  async mayDialLearned() { return true; }
}
function controller({ lock = { total: 0, uncleared: 0 }, light = FakeLight } = {}) {
  const store = { lists: new Map(), async getList(name) { return this.lists.has(name) ? structuredClone(this.lists.get(name)) : null; }, async putList(name, value) { this.lists.set(name, structuredClone(value)); }, close() {} };
  const list = createNodeList({
    built, saved: true, randomInt: seeded(9), setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {}, onlineTarget: { addEventListener() {}, removeEventListener() {} },
    deps: { Light: light, openLightStore: async () => store, readStoredLock: async () => lock, deleteLightStore: async () => {} }
  });
  return list;
}

test('the controller: nothing learned yet and the lock: nodes of ours at once; the list read: all nodes', async t => {
  const locked = controller({ lock: { total: 1, uncleared: 1 } });
  t.after(async () => { await locked.stop(); setNodusDialSource(null); });
  await locked.start();
  assert.equal(await locked.gate(), false, 'the stored lock of two signed histories is found');
  const none = await locked.listed({ maxMs: 50 });
  for (let i = 0; i < 50; i++) { const node = await locked.draw({ main: pin(1) }); assert.ok(node.ours && node.entry && node.pin !== pin(1)); }
  assert.deepEqual(none, { learned: false, locked: true }, 'locked: no round is waited for, ours at once');

  const open = controller();
  t.after(async () => { await open.stop(); setNodusDialSource(null); });
  await open.start();
  // before the list is read only entry nodes exist
  assert.ok((await open.draw({ chosen: [{ pin: pin(1), owner: 'ours', host: '164.68.1.1' }] })) === null, 'no other owner is known yet');
  const state = await open.listed({ maxMs: 5000 });
  assert.equal(state.learned, true, 'the round read the list');
  const owners = new Set();
  for (let i = 0; i < 200; i++) {
    const first = await open.draw({});
    const second = await open.draw({ chosen: [first] });
    assert.notEqual(first.owner, second.owner);
    owners.add(first.owner).add(second.owner);
  }
  assert.deepEqual([...owners].sort(), ['ours', OWNER_X, OWNER_Y].sort());
});
