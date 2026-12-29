// The node book and the node list (package W1, docs/plans/approved/2026-12-29-wallet-node-list.md 4.1, 5.1,
// 5.2, 6.3, 6.5; rows of 12.1 "W1").
// What this proves, all in node, with a seeded random and a FAKE light client (the real one is L2's and is
// tested there):
//   - the book: an attempt is three addresses, two at random from different /16 networks where one exists and
//     then an entry node; with nothing learned they are entry nodes only; the next attempt takes others; a learned
//     node enters an attempt only when it is tested good, not marked, and the lock allows; what enters the book
//     (validators, storage members, owners only when proven, public IPv4 only, never an entry node twice, the
//     cap of 64 with one for each /16 first); deletion 14 days after the BLOCK that last proved an entry, with a
//     device clock that is wrong (kept at 13 days, deleted at 15); the 7-day marks; the failure of an attempt
//     is held against an address only after a later attempt connected; keeping and restoring the book;
//   - the controller: an attempt is answered at once with no light client constructed (that is how opening is
//     kept as fast as today when a built-in node answers); the light client opens only after the wallet is
//     connected; the stored lock is read before a learned node is dialled and a lock found closes it; a wallet
//     that is not saved keeps the book in memory (a store opened with saved=false); nothing a learned node says
//     can raise the update notice alone; the end of the wallet closes everything;
//   - the texts of the cases of 4.1 and the box of 5.2.
// How it can pass falsely: the light client is a fake. It shows what this file asks of the light client and what
// it does with the answers, not that the real client gives those answers (test/nodus-light-*.test.js and the
// Chromium test of package H1 do). The seeded random makes the draws reproducible; a test that counts draws
// uses many attempts, not one lucky one.
// Leaves behind: nothing (no file, no timer, no network; the send module's dial source is reset in each test).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  createNodeBook, createNodeList, isPublicIPv4, ATTEMPT_ADDRESSES, KEEP_SECONDS, BAD_SECONDS, MAX_LEARNED, GOOD_TARGET, SESSIONS_AT_LEARNED_NODES,
  NODE_TEXTS, networkNotice, sendingWaits, nodesBoxRows, mountNodesBox,
  PRICE_KEEP_BLOCKS,
} from '../src/nodus/node-book.js';
import { NODE_STATE_STRINGS, updateNoticeOfNodeList, createNetworkNotice, UPDATE_WALLET_TEXT } from '../src/nodus/update-notice.js';
import { NETWORK_STATE } from '../src/nodus/light.js';
import { setNodusDialSource, nodusDialSource } from '../src/nodus/send-module.js';
import { nodusNetworkFor, NODUS_NO_START_TEXT } from '../src/nodus/network.js';

const pin = i => i.toString(16).padStart(128, '0');
const OWN = 'ab'.repeat(64);
const built = Object.freeze({
  chainId: 'cd'.repeat(32), clearNumber: 0, examinedHeight: 0, ownerAddresses: Object.freeze([OWN]),
  entries: Object.freeze([
    { label: 'E1', host: '164.68.1.1', pin: pin(1), web: true },
    { label: 'E2', host: '164.68.2.2', pin: pin(2), web: true },
    { label: 'E3', host: '156.67.3.3', pin: pin(3), web: true },
    { label: 'E4', host: '11.1.1.4', pin: pin(4), web: true },
    { label: 'E5', host: '12.2.2.5', pin: pin(5), web: true },
    { label: 'E6', host: '13.3.3.6', pin: pin(6), web: true },
    { label: 'E7', host: '14.4.4.7', pin: pin(7), web: false },
  ]),
});
function seeded(seed = 1) { let x = seed; return n => { x = (x * 1103515245 + 12345) & 0x7fffffff; return Math.floor(x / 7) % n; }; }
const group16 = host => host.split('.').slice(0, 2).join('.');
const T0 = 1_800_000_000;                 // a block time, seconds
const DAY = 86400;

// a list as light.refreshList() gives it: validators, storage members, addresses
function listOf({ validators = [], members = [], hosts = {} } = {}) {
  const addresses = Object.entries(hosts).map(([fp, host]) => ({ fp, addr: `${host}:4004`, web: true, from: pin(1) }));
  return { validators, members, addresses, proofTime: T0 };
}
function learnedBook(n, { good = [], seed = 5 } = {}) {
  const book = createNodeBook({ built, randomInt: seeded(seed) });
  const validators = [], hosts = {};
  for (let i = 0; i < n; i++) { validators.push(pin(100 + i)); hosts[pin(100 + i)] = `${20 + i}.${i}.0.1`; }
  book.ingest(listOf({ validators, hosts }));
  book.applyTests(good.map(i => ({ pin: pin(i), status: 'good' })));
  return book;
}

// ── choosing ────────────────────────────────────────────────────────────────

test('with nothing learned an attempt is three entry nodes that have a browser entry, and the next takes others', () => {
  const book = createNodeBook({ built, randomInt: seeded(3) });
  const a1 = book.attempt(), a2 = book.attempt();
  for (const a of [a1, a2]) {
    assert.equal(a.length, ATTEMPT_ADDRESSES);
    assert.ok(a.every(x => x.entry && x.port === 443), 'entry nodes at port 443');
    assert.equal(new Set(a.map(x => x.pin)).size, 3, 'three different nodes');
    assert.ok(!a.some(x => x.pin === pin(7)), 'E7 runs no browser entry and is never dialled');
  }
  assert.equal(new Set([...a1, ...a2].map(x => x.pin)).size, 6, 'the second attempt takes the other three');
  const a3 = book.attempt();
  assert.equal(a3.length, 3, 'when every node was used the round begins again');
});

test('the two random addresses are from different /16 networks where the pool allows', () => {
  for (let seed = 1; seed <= 40; seed++) {
    const a = createNodeBook({ built, randomInt: seeded(seed) }).attempt();
    assert.notEqual(group16(a[0].host), group16(a[1].host), `seed ${seed}`);
  }
});

test('the third address is an entry node, also when two learned nodes were drawn first', () => {
  const book = learnedBook(6, { good: [100, 101, 102, 103, 104, 105], seed: 9 });
  for (let i = 0; i < 60; i++) {
    const a = book.attempt({ allowLearned: true });
    assert.equal(a.length, 3);
    assert.equal(a[2].entry, true, `attempt ${i}`);
  }
});

test('a learned node is dialled only when tested good, and never while the lock holds', () => {
  const book = learnedBook(3, { good: [101], seed: 4 });
  const seen = new Set();
  for (let i = 0; i < 80; i++) for (const a of book.attempt({ allowLearned: true })) seen.add(a.pin);
  assert.ok(seen.has(pin(101)), 'the tested node is drawn');
  assert.ok(!seen.has(pin(100)) && !seen.has(pin(102)), 'an untested node never enters an attempt');
  const locked = new Set();
  for (let i = 0; i < 80; i++) for (const a of book.attempt({ allowLearned: false })) locked.add(a.pin);
  assert.ok(![...locked].some(p => !book.isEntry(p)), 'under the lock only entry nodes');
});

test('how many learned nodes an attempt holds: none, one, two or more; never all three, and always one entry node', () => {
  const none = createNodeBook({ built, randomInt: seeded(31) });
  for (let i = 0; i < 20; i++) assert.equal(none.attempt().filter(a => !a.entry).length, 0);
  const one = learnedBook(1, { good: [100], seed: 31 });
  const many = learnedBook(6, { good: [100, 101, 102, 103, 104, 105], seed: 31 });
  let oneSeen = 0, manySeen = 0, twoSeen = 0;
  for (let i = 0; i < 200; i++) {
    const a = one.attempt(), b = many.attempt();
    assert.ok(a.filter(x => !x.entry).length <= 1);
    assert.ok(b.filter(x => !x.entry).length <= 2, 'two at random, then an entry node');
    assert.ok(a.some(x => x.entry) && b.some(x => x.entry));
    oneSeen += a.filter(x => !x.entry).length; manySeen += b.filter(x => !x.entry).length;
    if (b.filter(x => !x.entry).length === 2) twoSeen++;
  }
  assert.ok(oneSeen > 0 && manySeen > 0 && twoSeen > 0, 'learned nodes are drawn, two of them in one attempt');
});

test('the built-in nodes are switched off: the attempts reach a learned node within one round and it is noted as good', () => {
  const book = learnedBook(6, { good: [100, 101, 102, 103, 104, 105], seed: 17 });
  // only a learned node answers; an entry node never does
  const connect = addresses => addresses.find(a => !a.entry)?.pin ?? '';
  let reached = '', attempts = 0;
  while (!reached && attempts < 12) {
    attempts++;
    const addresses = book.attempt();
    reached = connect(addresses);
    book.noteAttempt({ addresses, connected: reached });
  }
  assert.ok(reached, `a learned node answered after ${attempts} attempt(s)`);
  // twelve nodes, three in an attempt, every node used once in a round, and each attempt spends at least one
  // entry node: at the latest the third attempt finds only learned nodes fresh
  assert.ok(attempts <= 3, `${attempts} attempts`);
  assert.ok(book.get(reached).goodAt > 0);
});

test('a node marked bad is not dialled until 7 days of BLOCK time have passed', () => {
  const book = learnedBook(2, { good: [100, 101], seed: 7 });
  book.markBad([pin(100)]);
  const seen = new Set();
  for (let i = 0; i < 80; i++) for (const a of book.attempt()) seen.add(a.pin);
  assert.ok(!seen.has(pin(100)), 'marked bad');
  assert.ok(seen.has(pin(101)));
  assert.equal(book.get(pin(100)).goodAt, null, 'a marked node has to be tested again');
  assert.equal(book.untested().some(n => n.pin === pin(100)), false, 'marked: not even tested');
  book.noteBlockTime(T0 + BAD_SECONDS - 1);
  assert.equal(book.untested().some(n => n.pin === pin(100)), false);
  book.noteBlockTime(T0 + BAD_SECONDS);
  assert.equal(book.untested().some(n => n.pin === pin(100)), true, '7 days of block time later the node may be tested again');
});

test('an attempt that failed is held against its learned addresses only after a later attempt connected', () => {
  const book = learnedBook(2, { good: [100, 101], seed: 2 });
  const learnedAddr = { host: book.get(pin(100)).hosts[0], port: 443, pin: pin(100), entry: false };
  book.noteAttempt({ addresses: [learnedAddr], connected: '' });
  assert.equal(Object.keys(book.get(pin(100)).addrFail).length, 0, 'a device without a network fails every address: nothing is held yet');
  book.noteAttempt({ addresses: [], connected: pin(1) });
  assert.equal(Object.keys(book.get(pin(100)).addrFail).length, 1, 'the network works: the failed address is left for 7 days');
  const seen = new Set();
  for (let i = 0; i < 80; i++) for (const a of book.attempt()) seen.add(a.pin);
  assert.ok(!seen.has(pin(100)), 'whatever key it is named for, the address is not dialled');
  assert.ok(seen.has(pin(101)));
});

// ── what enters ─────────────────────────────────────────────────────────────

test('what enters: validators and storage members, owners only when proven, public addresses only, no entry node twice', () => {
  const book = createNodeBook({ built, randomInt: seeded(1) });
  book.ingest({
    validators: [pin(200), pin(1)],                                   // pin(1) is an entry node: it stays an entry
    members: [
      { fp: pin(201), owner: pin(900), failStreak: 0, registry: 2 },  // proven owner
      { fp: pin(202), owner: pin(901), failStreak: 3, registry: 1 },  // not registered: the owner is not taken
      { fp: pin(203), owner: pin(902), failStreak: 0, registry: 2 },  // a private address
      { fp: pin(204), owner: null, failStreak: 0, registry: 3 },      // no address at all
    ],
    addresses: [
      { fp: pin(200), addr: '30.0.0.1:4004', web: true, from: pin(1) },
      { fp: pin(200), addr: '30.0.0.2:4004', web: false, from: pin(2) },   // a second answer: both are kept
      { fp: pin(201), addr: '31.0.0.1:4004', web: false, from: pin(1) },
      { fp: pin(202), addr: '32.0.0.1:4004', web: false, from: pin(1) },
      { fp: pin(203), addr: '192.168.1.5:4004', web: true, from: pin(1) },
      { fp: pin(1), addr: '33.0.0.1:4004', web: true, from: pin(1) },
    ],
    proofTime: T0,
  });
  const list = Object.fromEntries(book.list().map(n => [n.pin, n]));
  assert.deepEqual(Object.keys(list).sort(), [pin(200), pin(201), pin(202)].sort());
  assert.equal(list[pin(200)].kind, 'validator');
  assert.deepEqual(list[pin(200)].hosts, ['30.0.0.1', '30.0.0.2']);
  assert.equal(list[pin(200)].web, true);
  assert.equal(list[pin(201)].owner, pin(900));
  assert.equal(list[pin(202)].owner, null, 'an owner that was not proven is not kept');
  assert.equal(list[pin(202)].failStreak, 3);
  assert.equal(list[pin(1)], undefined, 'an entry node is never a learned one');
  assert.throws(() => book.ingest({ validators: [], members: [], addresses: [], proofTime: 0 }), /time of the block/);
});

test('a node that is in no list any more is dropped at the next refresh', () => {
  const book = learnedBook(3);
  assert.equal(book.list().length, 3);
  book.ingest({ validators: [pin(100)], members: [], addresses: [{ fp: pin(100), addr: '20.0.0.1:4004', web: true, from: pin(1) }], proofTime: T0 + 100 });
  assert.deepEqual(book.list().map(n => n.pin), [pin(100)]);
});

test('private, loopback, link-local and reserved addresses are not public', () => {
  for (const host of ['10.0.0.1', '127.0.0.1', '169.254.1.1', '172.16.0.1', '172.31.255.255', '192.168.0.1', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', 'node.example', '1.2.3']) {
    assert.equal(isPublicIPv4(host), false, host);
  }
  for (const host of ['164.68.116.180', '172.32.0.1', '100.63.0.1', '8.8.8.8', '192.0.78.12']) assert.equal(isPublicIPv4(host), true, host);
  for (const host of ['192.0.0.1', '192.0.2.1', '198.51.100.1', '203.0.113.1', '198.18.0.1']) assert.equal(isPublicIPv4(host), false, host);
});

// The light module drops an address by a list of its own (crypto/nodus-light-wasm.c public_ipv4). An address only one of the two
// refuses would be a node the wallet lists and can never dial, or one it never lists. The C function's body is plain enough to run
// as JavaScript: both rules are asked for every /16 and for the /24s either of them names. Fails when one list is changed alone.
test('the wallet and its light module refuse the same addresses', () => {
  const source = readFileSync(new URL('../crypto/nodus-light-wasm.c', import.meta.url), 'utf8');
  const body = /static bool public_ipv4\(const uint8_t a\[4\]\)\n\{\n([\s\S]*?)\n\}/.exec(source)?.[1];
  assert.ok(body && /^[\s\w\[\]()&|=<>;*\/,.-]+$/.test(body), 'the C rule was found and holds comparisons only');
  const inModule = new Function('a', body);
  assert.equal(inModule([8, 8, 8, 8]), true); assert.equal(inModule([10, 0, 0, 1]), false);
  for (let a = 0; a < 256; a++) for (let b = 0; b < 256; b++) for (const c of [0, 1, 2, 3, 99, 100, 101, 112, 113, 114, 255]) {
    if (isPublicIPv4(`${a}.${b}.${c}.7`) !== inModule([a, b, c, 7])) assert.fail(`${a}.${b}.${c}.7: the wallet says ${isPublicIPv4(`${a}.${b}.${c}.7`)}, the module ${inModule([a, b, c, 7])}`);
  }
});

test('at most 64 are kept: one for each /16 network first, then the rest at random', () => {
  const book = createNodeBook({ built, randomInt: seeded(11) });
  const validators = [], hosts = {};
  // 80 nodes: 70 in one /16 network and 10 more, each in a network of its own
  for (let i = 0; i < 70; i++) { validators.push(pin(300 + i)); hosts[pin(300 + i)] = `40.1.${i}.1`; }
  for (let i = 0; i < 10; i++) { validators.push(pin(400 + i)); hosts[pin(400 + i)] = `50.${i}.0.1`; }
  book.ingest(listOf({ validators, hosts }));
  assert.equal(book.list().length, MAX_LEARNED);
  const kept = new Set(book.list().map(n => n.pin));
  for (let i = 0; i < 10; i++) assert.ok(kept.has(pin(400 + i)), `the node alone in its network is kept (${i})`);
  assert.ok([...kept].some(p => p >= pin(300) && p < pin(370)), 'and one of the crowded network');
});

// ── remembering and deleting ────────────────────────────────────────────────

test('an entry is deleted 14 days after the block that last proved it, not before, whatever the device clock says', () => {
  const realNow = Date.now;
  try {
    for (const clock of [0, 4_102_444_800_000, realNow()]) {          // a clock at 1970, at 2100 and the real one
      Date.now = () => clock;
      const book = learnedBook(2);
      book.noteBlockTime(T0 + 13 * DAY);
      assert.equal(book.list().length, 2, `13 days after the proof, clock ${clock}: kept`);
      book.noteBlockTime(T0 + KEEP_SECONDS - 1);
      assert.equal(book.list().length, 2, 'one second short of 14 days: kept');
      book.noteBlockTime(T0 + 15 * DAY);
      assert.equal(book.list().length, 0, `15 days after the proof, clock ${clock}: deleted`);
    }
  } finally { Date.now = realNow; }
});

test('exactly 14 days is too old, and a book that is read back is judged by its own newest block', () => {
  const book = learnedBook(1);
  book.noteBlockTime(T0 + KEEP_SECONDS);
  assert.equal(book.list().length, 0);
  const fresh = learnedBook(2, { good: [100] });
  const copy = createNodeBook({ built, randomInt: seeded(1) });
  assert.equal(copy.restore(JSON.parse(JSON.stringify(fresh.serialize()))), true);
  assert.deepEqual(copy.list(), fresh.list());
  assert.equal(copy.blockTime, fresh.blockTime);
});

test('a book read back keeps what is well-formed and drops the rest', () => {
  const book = createNodeBook({ built, randomInt: seeded(1) });
  assert.equal(book.restore(null), false);
  assert.equal(book.restore({ v: 2, learned: [] }), false);
  const good = learnedBook(1).serialize();
  good.learned.push({ pin: 'zz', hosts: ['30.0.0.1'], proofTime: T0 });
  good.learned.push({ pin: pin(500), hosts: ['10.0.0.1'], proofTime: T0 });           // private only
  good.learned.push({ pin: pin(501), hosts: ['30.0.0.9'], proofTime: -5 });
  good.learned.push({ pin: pin(1), hosts: ['30.0.0.8'], proofTime: T0 });             // an entry node
  assert.equal(book.restore(good), true);
  assert.deepEqual(book.list().map(n => n.pin), [pin(100)]);
});

test('the list is refreshed when it was never read, when fewer than 4 good learned nodes are left, and after 24 hours of block time', () => {
  const book = createNodeBook({ built, randomInt: seeded(1) });
  assert.equal(book.needsRefresh(), true, 'never read');
  const many = learnedBook(6, { good: [100, 101, 102, 103, 104, 105] });
  assert.equal(many.needsRefresh(), false, 'six good nodes, just read');
  many.noteBlockTime(T0 + 24 * 3600 - 1);
  assert.equal(many.needsRefresh(), false);
  many.noteBlockTime(T0 + 24 * 3600);
  assert.equal(many.needsRefresh(), true, '24 hours after the last refresh');
  const few = learnedBook(6, { good: [100, 101, 102] });
  assert.equal(few.needsRefresh(), true, 'three good nodes are fewer than four');
});

// ── trying ──────────────────────────────────────────────────────────────────

test('the results of a test: good is kept, a node with a newer generation is not asked again, a silent address is left for 7 days, busy changes nothing', () => {
  const book = learnedBook(5);
  const tested = book.untested();
  assert.equal(tested.length, 5);
  assert.ok(tested.every(n => n.port === 443));
  book.applyTests([
    { pin: pin(100), status: 'good' }, { pin: pin(101), status: 'newer-generation' }, { pin: pin(102), status: 'no-answer' },
    { pin: pin(103), status: 'busy' }, { pin: pin(104), status: 'wrong-key' },
  ], tested);
  assert.equal(book.get(pin(100)).goodAt > 0, true);
  const left = book.untested().map(n => n.pin);
  assert.ok(!left.includes(pin(100)), 'tested');
  assert.ok(!left.includes(pin(101)), 'newer generation: not asked again in this opening');
  assert.ok(!left.includes(pin(102)) && !left.includes(pin(104)), 'a silent address and a wrong key: the address is left alone');
  assert.ok(left.includes(pin(103)), 'busy: no mark, asked again');
  assert.equal(book.get(pin(101)).badUntil, 0, 'a newer generation is no mark against a node');
  assert.equal(book.counts().good, 1);
});

test('an older-generation node, a locked test and an unknown status: not good, no mark', () => {
  const book = learnedBook(3);
  book.applyTests([{ pin: pin(100), status: 'older-generation' }, { pin: pin(101), status: 'locked' }, { pin: pin(102), status: 'something-new' }], book.untested());
  for (const i of [100, 101, 102]) {
    const n = book.get(pin(i));
    assert.equal(n.goodAt, null);
    assert.equal(n.badUntil, 0);
    assert.deepEqual(n.addrFail, {});
  }
  assert.equal(book.untested().length, 3, 'asked again later');
});

test('untested nodes are tried members with no failed epochs first, those with failed epochs last', () => {
  const book = createNodeBook({ built, randomInt: seeded(8) });
  const hosts = {}, members = [];
  for (let i = 0; i < 6; i++) { hosts[pin(600 + i)] = `60.${i}.0.1`; members.push({ fp: pin(600 + i), owner: null, failStreak: i < 3 ? 0 : 2, registry: 1 }); }
  book.ingest({ validators: [], members, addresses: Object.entries(hosts).map(([fp, h]) => ({ fp, addr: `${h}:4004`, web: false, from: pin(1) })), proofTime: T0 });
  const order = book.untested().map(n => n.pin);
  assert.ok(order.slice(0, 3).every(p => [pin(600), pin(601), pin(602)].includes(p)));
  assert.ok(order.slice(3).every(p => [pin(603), pin(604), pin(605)].includes(p)));
});

test('testing goes on until 12 learned nodes are good', () => {
  assert.equal(GOOD_TARGET, 12);
  const book = learnedBook(14);
  assert.equal(book.needsTests(), true);
  book.applyTests(Array.from({ length: 12 }, (_, i) => ({ pin: pin(100 + i), status: 'good' })));
  assert.equal(book.needsTests(), false);
});

test('a proven owner of ours makes a learned node ours; an entry node is ours', () => {
  const book = createNodeBook({ built: { ...built, ownerAddresses: [pin(900)] }, randomInt: seeded(1) });
  book.ingest({ validators: [], members: [{ fp: pin(201), owner: pin(900), failStreak: 0, registry: 2 }, { fp: pin(202), owner: pin(901), failStreak: 0, registry: 2 }],
    addresses: [{ fp: pin(201), addr: '31.0.0.1:4004', web: true, from: pin(1) }, { fp: pin(202), addr: '32.0.0.1:4004', web: true, from: pin(1) }], proofTime: T0 });
  assert.equal(book.isOurs(pin(201)), true);
  assert.equal(book.isOurs(pin(202)), false);
  assert.equal(book.isOurs(pin(7)), true, 'EU-6 style entry: ours, though it runs no browser entry');
});

// ── no device clock ─────────────────────────────────────────────────────────

test('the node book never reads the device clock', () => {
  const source = readFileSync(new URL('../src/nodus/node-book.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /Date\.now|new Date|performance\.now/);
});

// ── the texts ───────────────────────────────────────────────────────────────

test('the states the notices use are the states of the light client', () => {
  assert.equal(NODE_STATE_STRINGS.LOCKED, NETWORK_STATE.LOCKED);
  assert.equal(NODE_STATE_STRINGS.NO_STARTING_BLOCK, NETWORK_STATE.NO_STARTING_BLOCK);
  assert.equal(NODE_STATE_STRINGS.STARTING_BLOCKS_DISAGREE, NETWORK_STATE.STARTING_BLOCKS_DISAGREE);
  assert.equal(NODE_STATE_STRINGS.CLOCK_WRONG, NETWORK_STATE.CLOCK_WRONG);
  assert.equal(NODE_STATE_STRINGS.COULD_NOT_CHECK, NETWORK_STATE.COULD_NOT_CHECK);
});

test('the notice of each case of 4.1: its words, and only its own condition', () => {
  assert.deepEqual(networkNotice({ network: NETWORK_STATE.NO_STARTING_BLOCK }), { level: 'no-start', text: 'This wallet cannot check the network: none of the nodes it came with answers. Sending waits until one does. If this lasts, update the wallet.' });
  assert.deepEqual(networkNotice({ network: NETWORK_STATE.STARTING_BLOCKS_DISAGREE }), { level: 'disagree', text: 'The nodes this wallet came with disagree about the chain. The wallet does not learn new nodes until this is solved.' });
  assert.deepEqual(networkNotice({ network: NETWORK_STATE.LOCKED }), { level: 'locked', text: 'The wallet found two different signed histories of the chain. Until this is solved it uses only the nodes it came with, and held coins stay held.' });
  assert.deepEqual(networkNotice({ network: NETWORK_STATE.OK, locked: true }), { level: 'locked', text: NODE_TEXTS.locked }, 'the lock outranks every other state');
  assert.deepEqual(networkNotice({ network: NETWORK_STATE.CLOCK_WRONG }), { level: 'clock', text: 'This device\u2019s clock is wrong. Turn on automatic time.' });
  assert.deepEqual(networkNotice({ network: NETWORK_STATE.COULD_NOT_CHECK }), { level: 'could-not-check', text: 'The network could not be checked right now.' });
  assert.deepEqual(networkNotice({ network: NETWORK_STATE.OK, noNodeAnswers: true }), { level: 'no-node', text: 'No Nodus node answers right now. The wallet tries others by itself.' });
  assert.equal(networkNotice({ network: NETWORK_STATE.OK }), null);
  assert.equal(networkNotice({ network: NETWORK_STATE.BEING_CHECKED }), null);
  assert.equal(networkNotice(null), null);
  assert.equal(NODE_TEXTS.noStartingBlock, NODUS_NO_START_TEXT);
});

test('"Update your wallet" needs an entry node: the status carries it only then, and the banner says it', () => {
  assert.equal(networkNotice({ network: NETWORK_STATE.OK, updateRequired: true }).level, 'update');
  assert.equal(updateNoticeOfNodeList({ updateRequired: false }), null);
  const notice = updateNoticeOfNodeList({ updateRequired: true });
  assert.equal(notice.text, UPDATE_WALLET_TEXT);
  assert.match(notice.text, /^Update your wallet\./);
  assert.equal(notice.dismissible, false);
});

test('sending waits only in case 5, and the send fields close with its text', () => {
  assert.equal(sendingWaits({ network: NETWORK_STATE.NO_STARTING_BLOCK }), true);
  for (const network of [NETWORK_STATE.OK, NETWORK_STATE.LOCKED, NETWORK_STATE.STARTING_BLOCKS_DISAGREE, NETWORK_STATE.CLOCK_WRONG, null]) assert.equal(sendingWaits({ network }), false, String(network));
  const held = nodusNetworkFor(true, { module: true, holdSending: true });
  assert.equal(held.receiveOnly, true);
  assert.equal(held.sendNote, NODE_TEXTS.noStartingBlock);
  assert.equal(held.balanceUnavailable, false, 'the balance a stored node reports is still shown');
  assert.equal(nodusNetworkFor(true, { module: true }).receiveOnly, false);
});

// a document just big enough for the views
function fakeDocument() {
  const make = tag => {
    const node = { tag, children: [], dataset: {}, attrs: {}, textContent: '', className: '', id: '', parent: null,
      get firstChild() { return this.children[0]; },
      append(...c) { for (const x of c) { x.parent = this; this.children.push(x); } },
      replaceChildren(...c) { this.children = c; },
      setAttribute(k, v) { this.attrs[k] = v; },
      remove() { this.removed = true; if (this.parent) this.parent.children = this.parent.children.filter(x => x !== this); },
      prepend(c) { c.parent = this; this.children.unshift(c); } };
    return node;
  };
  return { createElement: make, body: make('body') };
}

test('the box "Nodus nodes" shows the node in use, how many are known and the last checked block, as text', () => {
  const rows = nodesBoxRows({ inUse: { host: '164.68.116.180', origin: 'built-in' }, known: 9, trusted: { height: 1512792, time: 1_798_000_000 } });
  assert.deepEqual(rows, [['Node in use', '164.68.116.180 (came with the wallet)'], ['Nodes known', '9'], ['Last checked block', '1512792, 2026-12-23 04:26 UTC']]);
  assert.deepEqual(nodesBoxRows({ inUse: { host: '30.0.0.1', origin: 'learned' }, known: 2, trusted: null }),
    [['Node in use', '30.0.0.1 (learned from the chain)'], ['Nodes known', '2'], ['Last checked block', 'not checked yet']]);
  assert.deepEqual(nodesBoxRows(null), [['Node in use', 'none right now'], ['Nodes known', '0'], ['Last checked block', 'not checked yet']]);
  const doc = fakeDocument(), root = doc.createElement('div');
  const box = mountNodesBox({ doc, root });
  box.update({ inUse: null, known: 6, trusted: null, locked: true, network: NETWORK_STATE.LOCKED });
  assert.equal(root.children.length, 1);
  const [title, list, notice] = box.element.children;
  assert.equal(title.textContent, 'Nodus nodes');
  assert.equal(list.children.length, 6, 'a label and a value for each of three rows');
  assert.equal(notice.textContent, NODE_TEXTS.locked);
  box.update({ inUse: null, known: 6, trusted: null, network: NETWORK_STATE.OK });
  assert.equal(notice.textContent, '');
  assert.throws(() => mountNodesBox({ doc }), /panel/);
});

test('the banner of a state shows its text once and goes away', () => {
  const doc = fakeDocument();
  const banner = createNetworkNotice({ doc });
  banner.show({ level: 'locked', text: NODE_TEXTS.locked });
  assert.equal(doc.body.children.length, 1);
  const first = doc.body.children[0];
  assert.equal(first.attrs.role, 'alert');
  banner.show({ level: 'locked', text: NODE_TEXTS.locked });
  assert.equal(doc.body.children.length, 1, 'the same notice is not shown twice');
  banner.show({ level: 'clock', text: NODE_TEXTS.clockWrong });
  assert.equal(first.removed, true);
  assert.equal(doc.body.children[0].attrs.role, 'status');
  const second = doc.body.children[0];
  banner.clear();
  assert.equal(second.removed, true);
  assert.equal(doc.body.children.length, 0, 'nothing is left on the page');
});

// ── the node list of one open wallet (the controller) ───────────────────────

class FakeLight {
  static instances = [];
  static script = { list: null, update: 'ok', open: { role: 'holder', state: 'being-checked', locked: false }, tests: 'good' };
  constructor(opts) {
    this.opts = opts; this.calls = []; this.trusted = { height: 100, time: T0 }; this.stateName = 'being-checked'; this.lockedFlag = false;
    this.role = 'holder'; this.waiter = null;
    FakeLight.instances.push(this);
  }
  async open() {
    this.calls.push('open'); this.stateName = FakeLight.script.open.state; this.lockedFlag = FakeLight.script.open.locked;
    this.role = FakeLight.script.open.role; return { ...FakeLight.script.open };
  }
  // age of the newest trusted block in seconds, as the light client's own clock says (script.age)
  trustedAgeSeconds() { return FakeLight.script.age; }
  async update() {
    this.calls.push('update');
    if (FakeLight.script.updateThrows) throw new Error('the check failed');
    if (FakeLight.script.updateWaits) await new Promise((resolve, reject) => { this.waiter = reject; });   // ends only when the client is closed
    this.stateName = FakeLight.script.update === 'ok' ? 'ok' : FakeLight.script.update; this.lockedFlag ||= FakeLight.script.update === 'locked';
    return { state: FakeLight.script.update, recordSaved: FakeLight.script.recordSaved === true };
  }
  status() { return { role: this.role, state: this.stateName, locked: this.lockedFlag, trusted: this.trusted }; }
  async refreshList() { this.calls.push('refreshList'); return FakeLight.script.list; }
  async testNodes(nodes) { this.calls.push('testNodes'); this.testedWith = nodes; return nodes.slice(0, 3).map(n => ({ pin: n.pin, status: FakeLight.script.tests })); }
  async release() { this.calls.push('release'); return { released: true }; }
  async close() { this.calls.push('close'); this.waiter?.(new Error('closed')); }
  async mayDialLearned() { return !this.lockedFlag; }
}
function fakeStore() {
  const lists = new Map();
  return { lists, puts: 0, closed: false, async getList(n) { return lists.has(n) ? structuredClone(lists.get(n)) : null; }, async putList(n, v) { this.puts++; lists.set(n, structuredClone(v)); }, close() { this.closed = true; } };
}
// a fake timer: nothing runs by itself; fire(i) runs timer i
function fakeTimers() {
  const list = [];
  return { list, after: (fn, ms) => { list.push({ fn, ms, cancelled: false }); return list.length - 1; }, stop: id => { if (list[id]) list[id].cancelled = true; },
    live: () => list.filter(t => !t.cancelled && !t.fired), fire(t) { t.fired = true; return t.fn(); } };
}
function fakeOnline() {
  const handlers = new Set();
  return { handlers, addEventListener: (type, fn) => { if (type === 'online') handlers.add(fn); }, removeEventListener: (type, fn) => handlers.delete(fn), emit: () => { for (const fn of [...handlers]) fn(); } };
}
function setup({ saved = true, store = fakeStore(), lock = { total: 0, uncleared: 0 }, onLocked, onChange, sessionsAtLearned = true, timers = fakeTimers(), online = fakeOnline(), serverFingerprint, openLightStore } = {}) {
  const events = [], opened = [], deleted = [];
  FakeLight.instances = [];
  FakeLight.script = { age: 7200, list: { ok: true, bad: [], newerGeneration: [], members: [], validators: [pin(100), pin(101), pin(102)], addresses: [
    { fp: pin(100), addr: '20.0.0.1:4004', web: true, from: pin(1) }, { fp: pin(101), addr: '21.0.0.1:4004', web: true, from: pin(1) }, { fp: pin(102), addr: '22.0.0.1:4004', web: true, from: pin(1) }] },
  update: 'ok', open: { role: 'holder', state: 'being-checked', locked: false }, tests: 'good' };
  const state = { lock };
  const list = createNodeList({
    built, saved, randomInt: seeded(21), onLocked, onChange, log: line => events.push(line), sessionsAtLearned, serverFingerprint,
    setTimeout: timers.after, clearTimeout: timers.stop, onlineTarget: online, setInterval: () => 1, clearInterval: () => {},
    deps: {
      Light: FakeLight,
      openLightStore: openLightStore ?? (async args => { opened.push(args); return store; }),
      readStoredLock: async () => state.lock,
      deleteLightStore: async args => { deleted.push(args); },
    },
  });
  return { list, events, opened, deleted, store, state, timers, online };
}

test('opening: an attempt is answered at once with entry nodes and no light client exists; it opens only after the wallet is connected', async () => {
  const { list, store } = setup();
  const before = await list.attempt();                      // the book is not even read yet
  assert.equal(before.length, 3);
  assert.ok(before.every(a => a.entry));
  assert.equal(FakeLight.instances.length, 0, 'no light client is made to answer an attempt');
  await list.start();
  const second = await list.attempt();
  assert.ok(second.every(a => a.entry), 'nothing learned yet');
  assert.equal(FakeLight.instances.length, 0, 'still none: the connection is not waiting for it');
  await list.afterReady({ fingerprint: pin(2) });
  assert.equal(FakeLight.instances.length, 1);
  const light = FakeLight.instances[0];
  assert.deepEqual(light.calls.slice(0, 4), ['open', 'update', 'refreshList', 'testNodes']);
  assert.equal(light.calls.at(-1), 'release', 'the module is freed when the round is done');
  assert.equal(light.opts.saved, true);
  assert.equal(light.opts.store, store, 'the light client uses the store the list opened');
  assert.deepEqual(light.opts.entries.map(e => e.host), built.entries.filter(e => e.web).map(e => e.host));
  assert.ok(light.opts.entries.every(e => e.port === 443));
  assert.equal(list.status().inUse.host, '164.68.2.2');
  assert.equal(list.status().inUse.origin, 'built-in');
  await list.stop();
});

test('what the round learned: the book keeps the nodes, the tested ones are handed to the light client, and the book is written to the store', async () => {
  const { list, store } = setup();
  await list.start();
  await list.afterReady({ fingerprint: pin(1) });
  const status = list.status();
  assert.equal(status.learned, 3);
  assert.equal(status.known, 6 + 3, 'six browser entries and three good learned nodes');
  assert.deepEqual(status.trusted, { height: 100, time: T0 });
  const light = FakeLight.instances[0];
  assert.deepEqual(light.opts.learned.map(n => n.pin).sort(), [pin(100), pin(101), pin(102)]);
  assert.ok(light.opts.learned.every(n => n.port === 443 && /^\d+\.\d+\.\d+\.\d+$/.test(n.host)));
  assert.equal(store.lists.get('node-book').learned.length, 3, 'the book is kept on the device');
  const seen = new Set();
  for (let i = 0; i < 40; i++) for (const a of await list.attempt()) seen.add(a.pin);
  assert.ok([pin(100), pin(101), pin(102)].some(p => seen.has(p)), 'a tested learned node is now drawn');
  await list.stop();
});

test('a wallet that is not saved keeps the book in memory: its store is opened with saved=false', async () => {
  const { list, opened } = setup({ saved: false });
  await list.start();
  await list.afterReady({ fingerprint: pin(1) });
  assert.deepEqual(opened.map(o => o.saved), [false]);
  assert.equal(FakeLight.instances[0].opts.saved, false);
  await list.stop();
  const savedOne = setup({ saved: true });
  await savedOne.list.start();
  assert.deepEqual(savedOne.opened.map(o => o.saved), [true]);
  await savedOne.list.stop();
});

test('the stored lock is read before a learned node is dialled, and a lock found ends it', async () => {
  const store = fakeStore();
  const seeded_ = learnedBook(3, { good: [100, 101, 102] });
  await store.putList('node-book', seeded_.serialize());
  const locks = [];
  const { list, state } = setup({ store, onLocked: ev => locks.push(ev) });
  await list.start();
  const seen = new Set();
  for (let i = 0; i < 40; i++) for (const a of await list.attempt()) seen.add(a.pin);
  assert.ok([pin(100), pin(101), pin(102)].some(p => seen.has(p)), 'no lock: a learned node is used');
  // a connection that is at a learned node is noted, then another tab stores the lock
  const learned = (await list.attempt()).find(a => !a.entry) ?? { host: '20.0.0.1', port: 443, pin: pin(100), entry: false };
  list.noted({ addresses: [learned], connected: learned.pin });
  state.lock = { total: 1, uncleared: 1 };
  const afterLock = new Set();
  for (let i = 0; i < 40; i++) for (const a of await list.attempt()) afterLock.add(a.pin);
  assert.ok(![...afterLock].some(p => !list.isEntry(p)), 'under the lock only entry nodes are dialled');
  assert.equal(locks.length, 1);
  assert.equal(locks[0].from, 'store');
  assert.equal(locks[0].recycle, true, 'the client held a learned address: it is made again');
  assert.equal(list.status().locked, true);
  assert.equal(networkNotice(list.status()).level, 'locked');
  assert.equal(await list.gate(), false, 'the keepalive gate says no as well');
  await list.stop();
});

test('a lock found while the client holds entry nodes only does not end the client', async () => {
  const store = fakeStore();
  await store.putList('node-book', learnedBook(2, { good: [100, 101] }).serialize());
  const locks = [];
  const { list, state } = setup({ store, onLocked: ev => locks.push(ev) });
  await list.start();
  list.noted({ addresses: [{ host: '164.68.1.1', port: 443, pin: pin(1), entry: true }], connected: pin(1) });
  state.lock = { total: 1, uncleared: 1 };
  await list.attempt();
  assert.equal(locks.length, 1);
  assert.equal(locks[0].recycle, false);
  await list.stop();
});

test('the states of the light client reach the status: two signed histories, no starting block, a wrong clock', async () => {
  for (const [update, expected] of [['locked', 'locked'], ['no-starting-block', 'no-start'], ['clock-wrong', 'clock'], ['could-not-check', 'could-not-check'], ['starting-blocks-disagree', 'disagree']]) {
    const locks = [];
    const { list } = setup({ onLocked: ev => locks.push(ev) });
    FakeLight.script.update = update;
    await list.start();
    await list.afterReady({ fingerprint: pin(1) });
    assert.equal(networkNotice(list.status()).level, expected, update);
    assert.equal(sendingWaits(list.status()), update === 'no-starting-block');
    await list.stop();
  }
});

test('a learned node that names newer rules cannot raise the update notice alone; an entry node can', async () => {
  const a = setup();
  await a.list.start();
  FakeLight.script.list = { ...FakeLight.script.list, newerGeneration: [{ pin: pin(100), entry: false }] };
  await a.list.afterReady({ fingerprint: pin(1) });
  assert.equal(a.list.status().updateRequired, false);
  assert.equal(updateNoticeOfNodeList(a.list.status()), null);
  await a.list.stop();
  const b = setup();
  await b.list.start();
  FakeLight.script.list = { ...FakeLight.script.list, newerGeneration: [{ pin: pin(1), entry: true }] };
  await b.list.afterReady({ fingerprint: pin(1) });
  assert.equal(b.list.status().updateRequired, true);
  assert.equal(updateNoticeOfNodeList(b.list.status()).text, UPDATE_WALLET_TEXT);
  await b.list.stop();
});

test('a node proven wrong by the check is left out for 7 days', async () => {
  const { list } = setup();
  await list.start();
  FakeLight.script.list = { ...FakeLight.script.list, bad: [pin(100)] };
  await list.afterReady({ fingerprint: pin(1) });
  const seen = new Set();
  for (let i = 0; i < 60; i++) for (const a of await list.attempt()) seen.add(a.pin);
  assert.ok(!seen.has(pin(100)));
  await list.stop();
});

test('the cleared lock empties the list of learned nodes, which is learned again', async () => {
  const { list } = setup();
  await list.start();
  await list.afterReady({ fingerprint: pin(1) });
  assert.equal(list.status().learned, 3);
  FakeLight.instances[0].opts.onCleared({ number: 1 });
  assert.equal(list.status().learned, 0);
  assert.equal(list.status().locked, false);
  await list.stop();
});

// The clear runs inside light.open() (or while a reader tab becomes the holder), when this tab does not write the list
// yet. BEFORE: the stored list of the time before the clear was read back right after it, nodes of the false history
// included.
test('a list written before the clear is never read back: not at the opening, not when a tab becomes the holder', async () => {
  const cleared = { ...built, clearNumber: 1 };
  const old = learnedBook(3, { good: [100, 101, 102] }).serialize();      // written by a build with clear number 0
  assert.equal(old.clearNumber, 0);
  for (const role of ['holder', 'reader']) {
    FakeLight.instances = [];
    FakeLight.script = { ...FakeLight.script, open: { role, state: 'being-checked', locked: false }, list: { ok: false }, update: 'ok', tests: 'good', age: null };
    const store = fakeStore();
    await store.putList('node-book', old);
    class ClearingLight extends FakeLight {
      async open() { if (role === 'holder') this.opts.onCleared({ number: 1 }); return super.open(); }
    }
    const list = createNodeList({ built: cleared, saved: true, randomInt: seeded(4), sessionsAtLearned: true, setTimeout: () => 1, clearTimeout: () => {}, deps: { Light: ClearingLight, openLightStore: async () => store, readStoredLock: async () => ({ total: 0, uncleared: 0 }) } });
    await list.start();
    assert.equal(list.status().learned, 0, `${role}: nothing is taken from the old list at the start`);
    await list.check({ force: true });
    if (role === 'reader') {
      const light = FakeLight.instances[0];
      light.opts.onCleared({ number: 1 });
      light.role = 'holder';
      light.opts.log({ event: 'promoted' });
      await settle();
    }
    assert.equal(list.status().learned, 0, `${role}: nor after the clear`);
    assert.deepEqual(FakeLight.instances[0].opts.learned, [], 'the light client gets none of them');
    const stored = await store.getList('node-book');
    assert.equal(stored.clearNumber, 1, `${role}: the list is written with the new number`);
    assert.deepEqual(stored.learned, []);
    await list.stop();
  }
});

test('the end of the wallet: the light client, the store and the dial source go; the saved wallet\u2019s deletion also deletes the store', async () => {
  const { list, store, deleted } = setup();
  await list.start();
  assert.ok(nodusDialSource() === list, 'the book is the source of the attempts');
  await list.afterReady({ fingerprint: pin(1) });
  await list.stop();
  assert.equal(FakeLight.instances[0].calls.at(-1), 'close');
  assert.equal(store.closed, true);
  assert.equal(nodusDialSource(), null, 'the send module goes back to the built-in nodes');
  await list.check();
  assert.equal(FakeLight.instances.length, 1, 'a stopped list opens nothing again');
  const saved = setup({ saved: true }), temporary = setup({ saved: false });
  await saved.list.start(); await temporary.list.start();
  await saved.list.leaveDevice(); await temporary.list.leaveDevice();
  assert.deepEqual(saved.deleted, [{ chainId: built.chainId }]);
  assert.deepEqual(temporary.deleted, [{ chainId: built.chainId }], 'the store of the site goes with the saved wallet, from whichever session it is deleted');
  assert.deepEqual(deleted, []);
  setNodusDialSource(null);
});

test('a store that cannot be opened leaves the built-in nodes: nothing learned is dialled, nothing throws', async () => {
  FakeLight.instances = [];
  const list = createNodeList({ built, saved: true, randomInt: seeded(2), deps: { Light: FakeLight, openLightStore: async () => { throw new Error('no space'); }, readStoredLock: async () => ({ uncleared: 0 }) } });
  await list.start();
  const a = await list.attempt();
  assert.ok(a.every(x => x.entry));
  const status = await list.check();
  assert.equal(FakeLight.instances.length, 0, 'no light client without a store');
  assert.equal(status.learned, 0);
  await list.stop();
});

// BEFORE: the first failure was kept for the whole opening, every later round found no store.
test('a store that could not be opened is opened by the next round', async () => {
  FakeLight.instances = [];
  let opened = 0;
  const list = createNodeList({ built, saved: true, randomInt: seeded(2), setTimeout: () => 1, clearTimeout: () => {}, deps: { Light: FakeLight, openLightStore: async () => { opened++; if (opened === 1) throw new Error('busy'); return fakeStore(); }, readStoredLock: async () => ({ uncleared: 0 }) } });
  await list.start();
  assert.equal(opened, 1);
  await list.check({ force: true });
  assert.equal(opened, 2);
  assert.equal(FakeLight.instances.length, 1, 'the light client opens now');
  await list.stop();
});

// ── trying again, two tabs, ending ──────────────────────────────────────────

const settle = async (n = 30) => { for (let i = 0; i < n; i++) await new Promise(resolve => setImmediate(resolve)); };
const goodStore = async (n = 3) => { const store = fakeStore(); await store.putList('node-book', learnedBook(n, { good: Array.from({ length: n }, (_, i) => 100 + i) }).serialize()); return store; };

// 1. Fails on the code before the change: attempt() then holds learned nodes, the constant does not exist.
test('1: the wallet\u2019s own session may go to a learned node (SESSIONS_AT_LEARNED_NODES); with the option off it stays at the nodes it came with, and the light client still gets the learned ones', async () => {
  assert.equal(SESSIONS_AT_LEARNED_NODES, true);
  const learnedSeen = async list => {
    const seen = new Set();
    for (let i = 0; i < 60; i++) for (const a of await list.attempt()) seen.add(a.pin);
    return [...seen].filter(p => !list.isEntry(p));
  };
  const off = setup({ store: await goodStore(), sessionsAtLearned: false });
  await off.list.start();
  assert.deepEqual(await learnedSeen(off.list), []);
  await off.list.afterReady({ fingerprint: pin(1) });
  assert.equal(FakeLight.instances[0].opts.learned.length, 3, 'the light client uses learned nodes either way');
  assert.deepEqual(await learnedSeen(off.list), []);
  await off.list.stop();
  // the default of the option is the constant: no option given, learned nodes are among the attempts
  const dflt = createNodeList({ built, saved: true, randomInt: seeded(3), deps: { Light: FakeLight, openLightStore: async () => goodStore(), readStoredLock: async () => ({ total: 0, uncleared: 0 }) } });
  await dflt.start();
  assert.ok((await learnedSeen(dflt)).length > 0);
  await dflt.stop();
  const on = setup({ store: await goodStore(), sessionsAtLearned: true });
  await on.list.start();
  assert.ok((await learnedSeen(on.list)).length > 0);
  await on.list.stop();
});

// 4. Fails on the code before the change: the next check is 24 hours later.
test('4: after a round that did not end in ok the controller tries again after 1, 2, 5 and then every 10 minutes; ok stops it, leaving ok starts it again', async () => {
  const t = setup();
  await t.list.start();
  FakeLight.script.update = 'no-starting-block';
  await t.list.afterReady({ fingerprint: pin(1) });
  const seen = [t.timers.live()[0].ms];
  for (let i = 0; i < 5; i++) { t.timers.fire(t.timers.live()[0]); await t.list.check(); seen.push(t.timers.live()[0].ms); }
  assert.deepEqual(seen.map(ms => ms / 60000), [1, 2, 5, 10, 10, 10]);
  assert.equal(t.timers.live().length, 1, 'one timer at a time');
  FakeLight.script.update = 'ok';
  t.timers.fire(t.timers.live()[0]); await t.list.check();
  assert.equal(t.timers.live().length, 0, 'ok: nothing is retried');
  FakeLight.script.update = 'could-not-check';
  await t.list.check({ force: true });                         // the 24 hours: the state left ok
  assert.equal(t.timers.live()[0].ms, 60000, 'starts again from the first step');
  await t.list.stop();
  assert.equal(t.timers.live().length, 0, 'the end of the wallet cancels it');
});

test('4: starting blocks that disagree are asked again every 30 minutes; locked every 10 minutes only while the record is not saved', async () => {
  const a = setup();
  await a.list.start();
  FakeLight.script.update = 'starting-blocks-disagree';
  await a.list.afterReady({ fingerprint: pin(1) });
  assert.equal(a.timers.live()[0].ms, 30 * 60000);
  a.timers.fire(a.timers.live()[0]); await a.list.check();
  assert.equal(a.timers.live()[0].ms, 30 * 60000);
  await a.list.stop();
  const b = setup();
  await b.list.start();
  FakeLight.script.update = 'locked'; FakeLight.script.recordSaved = false;
  await b.list.afterReady({ fingerprint: pin(1) });
  assert.equal(b.timers.live()[0].ms, 10 * 60000);
  b.timers.fire(b.timers.live()[0]); await b.list.check();
  assert.equal(b.timers.live()[0].ms, 10 * 60000);
  FakeLight.script.recordSaved = true;
  b.timers.fire(b.timers.live()[0]); await b.list.check();
  assert.equal(b.timers.live().length, 0, 'the record is saved: nothing more to wait for');
  await b.list.stop();
});

test('4: the browser\u2019s "online" starts a round at once when the last did not end in ok, and does nothing when it did', async () => {
  const t = setup();
  await t.list.start();
  FakeLight.script.update = 'could-not-check';
  await t.list.afterReady({ fingerprint: pin(1) });
  t.list.watch();
  assert.equal(t.online.handlers.size, 1);
  const light = FakeLight.instances[0];
  const updates = () => light.calls.filter(c => c === 'update').length;
  assert.equal(updates(), 1);
  t.online.emit(); await t.list.check();
  assert.equal(updates(), 2, 'a round started by "online"');
  assert.equal(t.timers.live().length, 1, 'and the retry timer was replaced, not doubled');
  FakeLight.script.update = 'ok';
  t.online.emit(); await t.list.check();
  assert.equal(updates(), 3);
  t.online.emit(); await settle();
  assert.equal(updates(), 3, 'ok: "online" asks nothing');
  await t.list.stop();
  assert.equal(t.online.handlers.size, 0, 'the listener is removed at the end');
});

// 5. Fails on the code before the change: a round always updates.
test('5: on opening a check runs only when the newest trusted block is an hour old or more (and the list was read before); a younger one is no failure and nothing is retried', async () => {
  const t = setup({ store: await goodStore() });
  await t.list.start();
  FakeLight.script.age = 3599;
  await t.list.afterReady({ fingerprint: pin(1) });
  const light = FakeLight.instances[0];
  assert.deepEqual(light.calls, ['open', 'release'], 'no update, no list refresh, no test');
  assert.equal(t.list.status().network, NETWORK_STATE.BEING_CHECKED, 'the state shown is the light client\u2019s own');
  assert.equal(networkNotice(t.list.status()), null);
  assert.equal(t.timers.live().length, 0);
  await t.list.check({ force: true });
  assert.ok(light.calls.includes('update'), 'force always checks (24 hours, retries, later callers)');
  await t.list.stop();
  for (const [age, runs] of [[3600, true], [null, true], [-5, false]]) {
    const u = setup({ store: await goodStore() });
    await u.list.start();
    FakeLight.script.age = age;
    await u.list.afterReady({ fingerprint: pin(1) });
    assert.equal(FakeLight.instances[0].calls.includes('update'), runs, `age ${age}`);
    await u.list.stop();
  }
});

// 8. Fails on the code before the change: a first start ends with a block seconds old and skipped the first learning.
test('8: a first start (the list was never read) checks and learns the list at once, whatever the age of the block', async () => {
  const t = setup();
  await t.list.start();
  FakeLight.script.age = 4;
  await t.list.afterReady({ fingerprint: pin(1) });
  const light = FakeLight.instances[0];
  assert.ok(light.calls.includes('update') && light.calls.includes('refreshList'));
  assert.equal(t.list.status().learned, 3);
  assert.ok(t.list.book.refreshedAt > 0);
  await t.list.stop();
});

test('5: light.js answers the age of its newest trusted block with its own clock, and null without a block', async () => {
  const { Light } = await import('../src/nodus/light.js');
  const light = new Light({ chainId: built.chainId, entries: built.entries.filter(e => e.web).slice(0, 3).map(e => ({ label: e.label, host: e.host, port: 443, pin: e.pin })), build: { clearNumber: 0, examinedHeight: 0 }, saved: false, clock: () => 1_000_000 });
  assert.equal(light.trustedAgeSeconds(), null);
  const source = readFileSync(new URL('../src/nodus/light.js', import.meta.url), 'utf8');
  assert.match(source, /trustedAgeSeconds\(\) \{ return this\.#trusted \? this\.#now\(\)\.seconds - this\.#trusted\.time : null; \}/);
});

// 6. Fails on the code before the change: a dead learned node stays good.
test('6: an attempt that connected tells that the learned addresses BEFORE the connected one failed; the connected one and the ones after it are not touched', () => {
  const book = learnedBook(4, { good: [100, 101, 102, 103], seed: 6 });
  const addr = i => ({ host: book.get(pin(i)).hosts[0], port: 443, pin: pin(i), entry: false });
  const entry = { host: '164.68.2.2', port: 443, pin: pin(2), entry: true };
  book.noteAttempt({ addresses: [addr(100), addr(101), entry, addr(102)], connected: pin(2) });
  assert.equal(Object.keys(book.get(pin(100)).addrFail).length, 1);
  assert.equal(Object.keys(book.get(pin(101)).addrFail).length, 1);
  assert.equal(Object.keys(book.get(pin(102)).addrFail).length, 0, 'after the connected one: not tried');
  assert.equal(book.counts().good, 2, 'the dead ones no longer cost 8 s at each opening');
  book.noteAttempt({ addresses: [addr(103)], connected: pin(103) });
  assert.equal(Object.keys(book.get(pin(103)).addrFail).length, 0, 'the first address answered: nothing failed');
});

// 7. Fails on the code before the change: no release when the round throws.
test('7: a round that throws releases the light client too, and is tried again', async () => {
  const t = setup();
  await t.list.start();
  FakeLight.script.updateThrows = true;
  await t.list.afterReady({ fingerprint: pin(1) });
  assert.ok(FakeLight.instances[0].calls.includes('release'));
  assert.equal(t.timers.live().length, 1);
  assert.ok(t.events.some(line => /the check failed/.test(line)));
  await t.list.stop();
});

// 8. Fails on the code before the change: the second check calls update() on a reader and logs a failure.
test('8: a reader tab does no round and logs nothing; when it becomes the holder a round starts; status() is live', async () => {
  const t = setup();
  await t.list.start();
  FakeLight.script.open = { role: 'reader', state: 'being-checked', locked: false };
  await t.list.afterReady({ fingerprint: pin(1) });
  const light = FakeLight.instances[0];
  await t.list.check({ force: true });
  assert.ok(!light.calls.includes('update'), 'a reader never updates');
  assert.ok(!t.events.some(line => /check failed/.test(line)));
  assert.equal(t.timers.live().length, 0, 'a reader retries nothing');
  light.role = 'holder';
  light.opts.log({ event: 'promoted' });
  await settle();
  assert.ok(light.calls.includes('update'), 'the round of the new holder');
  light.stateName = NETWORK_STATE.LOCKED; light.lockedFlag = true; light.trusted = { height: 555, time: T0 + 5 };
  const live = t.list.status();
  assert.equal(live.network, NETWORK_STATE.LOCKED);
  assert.equal(live.locked, true);
  assert.deepEqual(live.trusted, { height: 555, time: T0 + 5 });
  await t.list.stop();
});

// 9. Fails on the code before the change: a reader's noted() overwrites the stored book.
test('9: only the holder writes the book; a tab that becomes the holder reads the stored book first and joins the marks', async () => {
  const store = fakeStore();
  const a = setup({ store });
  await a.list.start();
  await a.list.afterReady({ fingerprint: pin(1) });
  assert.equal(store.lists.get('node-book').learned.length, 3, 'the holder wrote it');
  const b = setup({ store });
  await b.list.start();
  FakeLight.script.open = { role: 'reader', state: 'being-checked', locked: false };
  await b.list.afterReady({ fingerprint: pin(1) });
  const before = JSON.stringify(store.lists.get('node-book')), puts = store.puts;
  b.list.noted({ addresses: [{ host: '164.68.1.1', port: 443, pin: pin(1), entry: true }], connected: pin(1) });
  b.list.book.applyTests([{ pin: pin(100), status: 'no-answer' }], [{ pin: pin(100), host: '20.0.0.1' }]);
  await settle();
  assert.equal(store.puts, puts, 'a reader writes nothing');
  assert.equal(JSON.stringify(store.lists.get('node-book')), before);
  // the holder learns a fourth node meanwhile
  const bigger = learnedBook(4, { good: [100, 101, 102, 103] });
  bigger.ingest({ validators: [pin(100), pin(101), pin(102), pin(103)], members: [], addresses: [100, 101, 102, 103].map(i => ({ fp: pin(i), addr: `${20 + (i - 100)}.${i - 100}.0.1:4004`, web: true, from: pin(1) })), proofTime: T0 + 100 });
  await store.putList('node-book', bigger.serialize());
  FakeLight.script.list = { ...FakeLight.script.list, validators: [pin(100), pin(101), pin(102), pin(103)], addresses: [...FakeLight.script.list.addresses, { fp: pin(103), addr: '23.3.0.1:4004', web: true, from: pin(1) }] };
  const light = FakeLight.instances[0];
  light.role = 'holder';
  light.opts.log({ event: 'promoted' });
  await settle();
  const kept = store.lists.get('node-book').learned;
  assert.deepEqual(kept.map(n => n.pin).sort(), [pin(100), pin(101), pin(102), pin(103)]);
  assert.ok(store.lists.get('node-book').failedAddresses.some(f => f.host === '20.0.0.1'), 'the failure the reader noted is joined, not lost');
  await a.list.stop(); await b.list.stop();
});

test('9: a wallet that is not saved always writes its own memory', async () => {
  const store = fakeStore();
  const t = setup({ saved: false, store });
  await t.list.start();
  t.list.noted({ addresses: [{ host: '164.68.1.1', port: 443, pin: pin(1), entry: true }], connected: pin(1) });
  await settle();
  assert.ok(store.puts >= 1);
  await t.list.stop();
});

// 10. Fails on the code before the change: stop() waits for the round (up to 90 s) before it closes the light client.
test('10: stop() closes the light client first, so a round that waits ends at once and nothing is logged; a store that opens after the end is closed', async () => {
  const t = setup();
  await t.list.start();
  FakeLight.script.updateWaits = true;
  const round = t.list.afterReady({ fingerprint: pin(1) });
  await settle();
  const light = FakeLight.instances[0];
  assert.ok(light.calls.includes('update'));
  const outcome = await Promise.race([t.list.stop().then(() => 'stopped'), new Promise(resolve => setTimeout(() => resolve('hung'), 1000))]);
  assert.equal(outcome, 'stopped');
  await round;
  assert.ok(light.calls.indexOf('close') >= 0);
  assert.ok(!t.events.some(line => /the check failed/.test(line)), 'an end is no failure');
  assert.equal(t.store.closed, true);
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const late = fakeStore();
  const u = setup({ openLightStore: async () => { await gate; return late; } });
  const starting = u.list.start();
  const stopping = u.list.stop();
  release();
  await starting; await stopping;
  assert.equal(late.closed, true, 'the store that opened after the end is closed at once');
});

// 12: the extension's screen. It reads the source: the screen needs a browser to run.
test('12: the extension\u2019s wallet screen passes the node list\u2019s hold to the network definition', () => {
  const source = readFileSync(new URL('../extension/src/ui/wallet-screen.js', import.meta.url), 'utf8');
  assert.match(source, /nodusNetworkFor\(ui\.state\.nodus\?\.state === 'ready', \{ module: true, tokens: ui\.state\.nodus\?\.tokens, holdSending: sendingWaits\(ui\.state\.nodus\?\.nodes\) \}\)/);
});

// 13: Connect's own page with two signed histories: test/connect-connection.test.js.

// 14. Fails on the code before the change: members were ordered by failed epochs only and handed over 12 at a time.
test('14: untested nodes come web-announcing first, then fewer failed epochs, then random; exactly the nodes to be tested (at most 3) are handed over', async () => {
  const book = createNodeBook({ built, randomInt: seeded(14) });
  const rows = [[600, false, 0], [601, true, 5], [602, true, 0], [603, false, 2], [604, true, 1], [605, false, 0]];
  book.ingest({ validators: [], members: rows.map(([i, , f]) => ({ fp: pin(i), owner: null, failStreak: f, registry: 1 })),
    addresses: rows.map(([i, web]) => ({ fp: pin(i), addr: `60.${i - 600}.0.1:4004`, web, from: pin(1) })), proofTime: T0 });
  const order = book.untested().map(n => n.pin);
  assert.deepEqual(order.slice(0, 3), [pin(602), pin(604), pin(601)]);
  assert.deepEqual(new Set(order.slice(3, 5)), new Set([pin(600), pin(605)]));
  assert.equal(order[5], pin(603));
  const t = setup();
  await t.list.start();
  await t.list.afterReady({ fingerprint: pin(1) });
  assert.ok(FakeLight.instances[0].testedWith.length <= 3);
  await t.list.stop();
});

// 15. Fails on the code before the change: an empty validator list drops every learned validator.
test('15: a refresh whose validator list is empty is not read in', async () => {
  const kept = createNodeBook({ built, randomInt: seeded(2) });
  kept.ingest(listOf({ validators: [pin(100)], hosts: { [pin(100)]: '20.0.0.1' } }));
  const store = fakeStore(); await store.putList('node-book', kept.serialize());
  const u = setup({ store });
  await u.list.start();
  FakeLight.script.list = { ...FakeLight.script.list, validators: [], addresses: [] };
  FakeLight.script.age = 7200;
  await u.list.check({ force: true });
  assert.equal(u.list.status().learned, 1, 'the learned validator is still there');
  assert.ok(u.events.some(line => /holds no validator/.test(line)));
  await u.list.stop();
});

// 16. Fails on the code before the change: inUse is only set by noted() and sessionAt().
test('16: "Node in use" follows the node the session is at now, also after the module\u2019s own redial', async () => {
  let fp = pin(3);
  const t = setup({ serverFingerprint: () => fp });
  await t.list.start();
  assert.equal(t.list.status().inUse.host, '156.67.3.3');
  fp = pin(4);
  assert.equal(t.list.status().inUse.host, '11.1.1.4', 'redialled by the module: nobody called noted()');
  fp = '';
  assert.equal(t.list.status().inUse.host, '11.1.1.4', 'no session at this moment: the last node stays shown');
  await t.list.stop();
});

// ── the round after the independent check (points 5 to 12 and 14) ───────────

const two = (a, b, host = '30.0.0.1') => ({ validators: [pin(a), pin(b)], members: [], addresses: [pin(a), pin(b)].map(fp => ({ fp, addr: `${host}:4004`, web: true, from: pin(1) })), proofTime: T0 });

// 5. Fails on the code before the change: a failure was remembered for the one key it was named for only.
test('5: a failed address is held whatever key it is named for, for 7 days of block time; a node tested good at its own address is not switched off by another key', () => {
  const book = createNodeBook({ built, randomInt: seeded(5) });
  book.ingest(two(200, 201));
  book.applyTests([{ pin: pin(200), status: 'no-answer' }], [{ pin: pin(200), host: '30.0.0.1' }]);
  assert.deepEqual(book.untested().map(n => n.pin), [], 'the other key at the same address is not tried either');
  assert.deepEqual(Object.keys(book.failedAddresses()), ['30.0.0.1']);
  book.noteBlockTime(T0 + BAD_SECONDS - 1);
  assert.equal(book.untested().length, 0);
  book.noteBlockTime(T0 + BAD_SECONDS);
  assert.equal(book.untested().length, 2, '7 days of block time later both may be tried');
  // the exception
  const b = createNodeBook({ built, randomInt: seeded(5) });
  b.ingest(two(202, 203, '31.0.0.1'));
  b.applyTests([{ pin: pin(202), status: 'good' }], [{ pin: pin(202), host: '31.0.0.1' }]);
  b.applyTests([{ pin: pin(203), status: 'no-answer' }], [{ pin: pin(203), host: '31.0.0.1' }]);
  assert.equal(b.counts().good, 1, 'a stranger naming the address of a good node cannot switch it off');
  assert.deepEqual(b.untested().map(n => n.pin), [], 'but the stranger\u2019s own key is left alone there');
  b.applyTests([{ pin: pin(202), status: 'no-answer' }], [{ pin: pin(202), host: '31.0.0.1' }]);
  assert.equal(b.counts().good, 0, 'a failure under its own key does switch it off');
});

// Fails on the code before the change: "wrong key" blocked the address for every key for 7 days, so a lying node could
// name the addresses of honest untested nodes for its own keys and keep the wallet from ever trying them.
test('5: another key answered at the address: only the false claim is left alone, the node that is there is tried', () => {
  for (const status of ['wrong-key', 'refused']) {
    const book = createNodeBook({ built, randomInt: seeded(5) });
    book.ingest(two(210, 211, '32.0.0.1'));                         // 210 claims the address at which 211 really is
    book.applyTests([{ pin: pin(210), status }], [{ pin: pin(210), host: '32.0.0.1' }]);
    assert.deepEqual(book.untested().map(n => n.pin), [pin(211)], `${status}: the honest node is still tried`);
    assert.deepEqual(book.failedAddresses(), {});
    const copy = createNodeBook({ built, randomInt: seeded(5) });
    copy.restore(JSON.parse(JSON.stringify(book.serialize())));
    assert.deepEqual(copy.untested().map(n => n.pin), [pin(211)], 'also after a restart');
    book.applyTests([{ pin: pin(211), status: 'good' }], [{ pin: pin(211), host: '32.0.0.1' }]);
    assert.equal(book.counts().good, 1);
    book.noteBlockTime(T0 + BAD_SECONDS);
    assert.deepEqual(book.untested().map(n => n.pin), [pin(210)], 'the claim may be tried again 7 days later');
  }
  // two failures at one address do not overwrite each other: the node\u2019s own failure stays
  const both = createNodeBook({ built, randomInt: seeded(5) });
  both.ingest(two(212, 213, '33.0.0.1'));
  both.applyTests([{ pin: pin(213), status: 'good' }], [{ pin: pin(213), host: '33.0.0.1' }]);
  both.applyTests([{ pin: pin(213), status: 'no-answer' }], [{ pin: pin(213), host: '33.0.0.1' }]);
  both.applyTests([{ pin: pin(212), status: 'no-answer' }], [{ pin: pin(212), host: '33.0.0.1' }]);
  assert.equal(both.counts().good, 0);
});

test('5: the failed addresses are bounded, kept with the book, and joined at merge', () => {
  const book = createNodeBook({ built, randomInt: seeded(6) });
  // the light client's test says that an address did not answer; the wallet's own attempt cannot tell and holds only the key there
  book.ingest(two(900, 901));
  for (let i = 0; i < 300; i++) book.applyTests([{ pin: pin(900), status: 'no-answer' }], [{ pin: pin(900), host: `70.${i >> 8}.${i & 255}.1` }]);
  const kept = Object.keys(book.failedAddresses()).length;
  assert.ok(kept > 0 && kept <= 256, `${kept} addresses`);
  assert.ok(book.serialize().failedAddresses.length <= 256);
  const copy = createNodeBook({ built, randomInt: seeded(6) });
  assert.equal(copy.restore(JSON.parse(JSON.stringify(book.serialize()))), true);
  assert.deepEqual(copy.failedAddresses(), book.failedAddresses());
  const a = createNodeBook({ built, randomInt: seeded(7) }), c = createNodeBook({ built, randomInt: seeded(7) });
  a.ingest(two(200, 201)); c.ingest(two(200, 201));
  a.applyTests([{ pin: pin(200), status: 'no-answer' }], [{ pin: pin(200), host: '30.0.0.1' }]);
  assert.equal(c.merge(a.serialize()), true);
  assert.ok('30.0.0.1' in c.failedAddresses(), 'a failure of another tab is joined');
});

// 6. Fails on the code before the change: any address of a good node was handed out, and "good" survived a new address.
test('6: "good" belongs to the address that was tested: only it is handed out, and a node whose tested address left the list is untested again', () => {
  const book = createNodeBook({ built, randomInt: seeded(8) });
  const rows = hosts => hosts.map(h => ({ fp: pin(300), addr: `${h}:4004`, web: true, from: pin(1) }));
  book.ingest({ validators: [pin(300)], members: [], addresses: rows(['40.0.0.1', '41.0.0.1']), proofTime: T0 });
  book.applyTests([{ pin: pin(300), status: 'good' }], [{ pin: pin(300), host: '41.0.0.1' }]);
  assert.equal(book.get(pin(300)).goodHost, '41.0.0.1');
  for (let i = 0; i < 60; i++) for (const a of book.attempt()) if (a.pin === pin(300)) assert.equal(a.host, '41.0.0.1');
  assert.deepEqual(book.lightLearned().map(n => n.host), ['41.0.0.1']);
  book.noteAttempt({ addresses: [{ host: '40.0.0.1', port: 443, pin: pin(300), entry: false }], connected: pin(300) });
  assert.equal(book.get(pin(300)).goodHost, '40.0.0.1', 'a node that answered at an address is good at that address');
  book.ingest({ validators: [pin(300)], members: [], addresses: rows(['42.0.0.1']), proofTime: T0 + 10 });
  assert.equal(book.get(pin(300)).goodAt, null, 'the tested address is no longer in the list');
  assert.equal(book.counts().good, 0);
  assert.deepEqual(book.untested().map(n => n.host), ['42.0.0.1']);
  const copy = createNodeBook({ built, randomInt: seeded(8) });
  copy.restore(JSON.parse(JSON.stringify(book.serialize())));
  assert.equal(copy.get(pin(300)).goodAt, null);
  // the good address of a node fails later: the node is tried again at another address of its own
  book.ingest({ validators: [pin(300)], members: [], addresses: rows(['42.0.0.1', '43.0.0.1']), proofTime: T0 + 20 });
  book.applyTests([{ pin: pin(300), status: 'good' }], [{ pin: pin(300), host: '42.0.0.1' }]);
  assert.deepEqual(book.untested(), []);
  book.applyTests([{ pin: pin(300), status: 'no-answer' }], [{ pin: pin(300), host: '42.0.0.1' }]);
  assert.equal(book.counts().good, 0);
  assert.deepEqual(book.untested().map(n => n.host), ['43.0.0.1']);
});

// 7. Fails on the code before the change: the unused rest of a round went before another /16.
test('7: another /16 goes before "not used in this round", over whole rounds of one book', () => {
  const wide = { ...built, entries: [
    { label: 'A1', host: '50.1.1.1', pin: pin(11), web: true }, { label: 'A2', host: '50.1.2.2', pin: pin(12), web: true },
    { label: 'B1', host: '60.2.1.1', pin: pin(13), web: true }, { label: 'B2', host: '60.2.2.2', pin: pin(14), web: true },
    { label: 'C1', host: '70.3.1.1', pin: pin(15), web: true }, { label: 'D1', host: '80.4.1.1', pin: pin(16), web: true },
  ] };
  for (let seed = 1; seed <= 60; seed++) {
    const book = createNodeBook({ built: wide, randomInt: seeded(seed) });
    for (let round = 0; round < 4; round++) {
      const a = book.attempt();
      assert.equal(a.length, 3);
      assert.notEqual(group16(a[0].host), group16(a[1].host), `seed ${seed} attempt ${round}: the two random ones`);
    }
  }
});

test('7: the built-in fallback takes three addresses from different /16 networks where it can', async () => {
  const { builtInAddresses } = await import('../src/nodus/send-module.js');
  for (let i = 0; i < 200; i++) {
    const a = builtInAddresses();
    assert.equal(a.length, 3);
    assert.equal(new Set(a.map(x => group16(x.host))).size, 3, a.map(x => x.host).join());
  }
});

// 9. Fails on the code before the change: an early return inside try skipped the planning of the next try.
test('9: a store that cannot be opened is tried again on the same schedule; a reader and a young block plan none', async () => {
  let opens = 0;
  const good = fakeStore();
  const t = setup({ openLightStore: async () => { if (++opens <= 2) throw new Error('no space'); return good; } });
  await t.list.start();                                          // the first opening fails
  await t.list.afterReady({ fingerprint: pin(1) });              // the second fails too: no light client, a retry is planned
  assert.equal(FakeLight.instances.length, 0);
  assert.equal(t.timers.live().length, 1);
  assert.equal(t.timers.live()[0].ms, 60000);
  t.timers.fire(t.timers.live()[0]); await t.list.check();
  assert.equal(opens, 3, 'the store was opened again');
  assert.ok(FakeLight.instances[0].calls.includes('update'), 'and the round ran');
  assert.equal(t.timers.live().length, 0, 'ok: no retry');
  await t.list.stop();
  const reader = setup();
  await reader.list.start();
  FakeLight.script.open = { role: 'reader', state: 'being-checked', locked: false };
  await reader.list.afterReady({ fingerprint: pin(1) });
  assert.equal(reader.timers.live().length, 0);
  await reader.list.stop();
});

// 11. Fails on the code before the change: a temporary session left the light store of the site.
test('11: deleting the saved wallet deletes the light store of the site, also from a temporary session', async () => {
  const temporary = setup({ saved: false });
  await temporary.list.start();
  await temporary.list.leaveDevice();
  assert.deepEqual(temporary.deleted, [{ chainId: built.chainId }]);
  const source = readFileSync(new URL('../src/app.js', import.meta.url), 'utf8');
  assert.match(source, /nodeList \? nodeList\.leaveDevice\(\) : deleteNodeStore\(\)\)\.catch\(error => sessionLog\.log\('net'/, 'a blocked deletion goes to the session log');
});

// 12. Fails on the code before the change: becomeSaved did not exist.
test('12: a wallet saved during the session: the attack records go to the device before the memory store is dropped, and the list lives on the device', async () => {
  const { openLightStore, carryAttackRecords } = await import('../src/nodus/light-store.js');
  const memory = await openLightStore({ chainId: built.chainId, saved: false, buildClearNumber: 0 });
  const device = await openLightStore({ chainId: built.chainId, saved: false, buildClearNumber: 0 });     // stands in for the device store
  await memory.putRecord(1, new Uint8Array([1, 2, 3]));
  await memory.putRecord(2, new Uint8Array([4, 5, 6]));
  await device.putRecord(1, new Uint8Array([9]));
  const events = [];
  const closeMemory = memory.close.bind(memory);
  memory.close = () => { events.push('memory closed'); closeMemory(); };
  FakeLight.instances = [];
  FakeLight.script = { age: 7200, list: { ok: true, bad: [], newerGeneration: [], members: [], validators: [pin(100)], addresses: [{ fp: pin(100), addr: '20.0.0.1:4004', web: true, from: pin(1) }] }, update: 'ok', open: { role: 'holder', state: 'being-checked', locked: false }, tests: 'good' };
  const list = createNodeList({ built, saved: false, randomInt: seeded(3), setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
    deps: { Light: FakeLight, openLightStore: async args => (args.saved ? device : memory), readStoredLock: async () => ({ total: 0, uncleared: 0 }),
      carryAttackRecords: async (from, to) => { events.push('carried'); return carryAttackRecords(from, to); } } });
  await list.start();
  await list.afterReady({ fingerprint: pin(1) });
  assert.equal(FakeLight.instances[0].opts.saved, false);
  await list.becomeSaved();
  assert.deepEqual(events, ['carried', 'memory closed'], 'carried first');
  const rows = (await device.load()).records;
  assert.deepEqual(rows.map(r => [...r.bytes]), [[9], [1, 2, 3], [4, 5, 6]], 'the records of the memory store follow the ones of the device; nothing is overwritten');
  assert.ok(FakeLight.instances[0].calls.includes('close'), 'the old light client is closed');
  const second = FakeLight.instances[1];
  assert.equal(second.opts.saved, true);
  assert.equal(second.opts.store, device);
  assert.equal((await device.getList('node-book')).learned.length, 1, 'the list is written to the device');
  await list.stop();
});

// The light client is closed BEFORE its records are carried (a record it would write in between would be lost), a failure
// leaves the memory store in use, and a wallet that ends meanwhile leaves no open device store behind.
test('12: saving during the session: the light client is closed before the records are carried; a failure keeps the memory store; the end of the wallet leaves nothing open', async () => {
  const { carryAttackRecords } = await import('../src/nodus/light-store.js');
  const make = ({ carry, onDevice } = {}) => {
    const events = [];
    FakeLight.instances = [];
    FakeLight.script = { age: 7200, list: { ok: false }, update: 'ok', open: { role: 'holder', state: 'being-checked', locked: false }, tests: 'good' };
    const named = name => { const s = fakeStore(); const end = s.close?.bind(s); s.close = () => { events.push(`${name} closed`); end?.(); }; s.load ??= async () => ({ records: [] }); return s; };
    const memory = named('memory'), device = named('device');
    class Watched extends FakeLight { async close() { events.push('light closed'); return super.close(); } }
    const timers = [];
    const list = createNodeList({ built, saved: false, randomInt: seeded(3), setTimeout: (fn, ms) => { timers.push(ms); return timers.length; }, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
      deps: { Light: Watched, openLightStore: async args => { if (args.saved) { await onDevice?.(list); return device; } return memory; }, readStoredLock: async () => ({ total: 0, uncleared: 0 }),
        carryAttackRecords: async (from, to) => { events.push('carried'); if (carry) throw new Error(carry); return carryAttackRecords(from, to); } } });
    return { list, events, timers };
  };
  const ok = make();
  await ok.list.start(); await ok.list.afterReady({ fingerprint: pin(1) });
  await ok.list.becomeSaved();
  assert.deepEqual(ok.events.slice(0, 3), ['light closed', 'carried', 'memory closed']);
  await ok.list.stop();
  const failing = make({ carry: 'disk full' });
  await failing.list.start(); await failing.list.afterReady({ fingerprint: pin(1) });
  await failing.list.becomeSaved();
  assert.deepEqual(failing.events, ['light closed', 'carried', 'device closed'], 'the memory store stays open');
  assert.equal(failing.timers.length, 2, 'the list could not be read (planned once), and the move is planned again');
  await failing.list.check({ force: true });
  assert.equal(FakeLight.instances.at(-1).opts.saved, false, 'on the memory store again');
  await failing.list.stop();
  const ended = make({ onDevice: list => list.stop() });
  await ended.list.start(); await ended.list.afterReady({ fingerprint: pin(1) });
  await ended.list.becomeSaved();
  assert.ok(ended.events.includes('device closed'), 'the wallet ended while the device store was opening');
  assert.equal(FakeLight.instances.length, 1, 'no new light client');
});

test('12: carryAttackRecords carries only the records that are not cleared, each after the last one of the device store', async () => {
  const { openLightStore, carryAttackRecords } = await import('../src/nodus/light-store.js');
  const make = () => openLightStore({ chainId: built.chainId, saved: false, buildClearNumber: 0 });
  const from = await make(), to = await make();
  await from.putRecord(1, new Uint8Array([7]));
  await from.clearRecords(1);                                   // cleared: not carried
  await from.putRecord(2, new Uint8Array([8]));
  await to.putRecord(5, new Uint8Array([6]));
  assert.equal(await carryAttackRecords(from, to), 1);
  assert.deepEqual((await to.load()).records.map(r => [r.seq, [...r.bytes], r.cleared]), [[5, [6], false], [6, [8], false]]);
  assert.equal(await carryAttackRecords(await make(), to), 0);
});

// The remembered price of a gas unit (plan section 9, row "Gas price"): it counts for 24 epochs of blocks after the block it was
// proven for, measured with the newest verified block. Fails on the code before the change: a price from any time ago counted as
// proven, so a node that went on naming a price from before a vote was believed as long as the list was not refreshed.
// Can falsely pass if the fake light's trusted block were not the one the controller reads (the first assertion would then fail).
test('a remembered price is proven again when it is older than 24 epochs of blocks, and is not used without a verified block', async () => {
  const { list } = setup();
  await list.start();
  list.notePrice(121n, 100);
  assert.equal(list.rememberedPrice(), null, 'no verified block yet: its age cannot be measured');
  await list.afterReady({ fingerprint: pin(2) });
  const seen = async height => { FakeLight.instances.at(-1).trusted = { height, time: T0 }; const out = await list.withLight(async () => list.rememberedPrice()); return out.value; };
  assert.equal(await seen(100 + PRICE_KEEP_BLOCKS), 121n);
  assert.equal(PRICE_KEEP_BLOCKS, 17280);
  assert.equal(await seen(101 + PRICE_KEEP_BLOCKS), null);
});

// ── corrections after the independent check of 968325bd9 ──
// Fails on the code before the change: the round counted as finished, and the list was asked again only after 24 hours.
test('a list that was due and could not be read is tried again; one that was read is not', async () => {
  const t = setup();
  await t.list.start();
  FakeLight.script.list = { ok: false };
  await t.list.afterReady({ fingerprint: pin(1) });
  assert.equal(t.list.status().network, 'ok'); assert.equal(t.timers.live()[0]?.ms, 60000);
  FakeLight.script.list = { ok: true, validators: [pin(300)], members: [], addresses: [] };
  t.timers.fire(t.timers.live()[0]); await t.list.check();
  assert.equal(t.timers.live().length, 0);
  await t.list.stop();
});
// Fails on the code before the change: after one failure the open wallet kept its list and its lock record in memory until it was closed.
test('a wallet that was saved: a failed move of its list to the device is tried again until it succeeds', async () => {
  let opens = 0; const timers = [];
  const memory = fakeStore(), device = fakeStore();
  FakeLight.script.list = { ok: true, validators: [pin(300)], members: [], addresses: [] };
  const list = createNodeList({ built, saved: false, randomInt: seeded(3), setTimeout: fn => { timers.push(fn); return timers.length; }, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
    deps: { Light: FakeLight, readStoredLock: async () => ({ total: 0, uncleared: 0 }), carryAttackRecords: async () => {},
      openLightStore: async args => { if (!args.saved) return memory; if (++opens === 1) throw new Error('busy'); return device; } } });
  await list.start(); await list.afterReady({ fingerprint: pin(1) });
  const before = timers.length;
  await list.becomeSaved(); assert.equal(opens, 1); assert.equal(timers.length, before + 1, 'planned again');
  timers.at(-1)(); await list.becomeSaved(); await list.check();
  assert.equal(opens, 2); assert.equal(FakeLight.instances.at(-1).opts.saved, true, 'on the device now');
  await list.stop();
});
// A learned address that failed in the wallet's own attempt: the module does not say whether nothing or another key answered.
test('an address that failed for one key in the wallet\u2019s own attempt is still tried for another node', () => {
  const book = createNodeBook({ built, randomInt: seeded(9) });
  book.ingest({ validators: [pin(300), pin(301)], members: [], addresses: [pin(300), pin(301)].map(fp => ({ fp, addr: '40.0.0.1:4004', web: true, from: pin(1) })), proofTime: T0 });
  book.applyTests([{ pin: pin(300), status: 'good' }], [{ pin: pin(300), host: '40.0.0.1' }]);
  book.noteAttempt({ addresses: [{ host: '40.0.0.1', port: 443, pin: pin(300), entry: false }, { host: '1.1.1.1', port: 443, pin: pin(1), entry: true }], connected: pin(1) });
  assert.equal(book.attempt().some(a => a.pin === pin(300)), false, 'not for the key that failed');
  assert.deepEqual(book.untested().map(n => [n.pin, n.host]), [[pin(301), '40.0.0.1']]);
});
// The saved copy of an open wallet is deleted. Fails on the code before the change: the list was stopped (the open wallet then had no
// light client), and a new one would have started without the lock of two signed histories.
test('deleting the saved wallet while it is open: the attack records and the lock go on in memory, and the device store is deleted', async () => {
  const make = async ({ carry, records = [[1, [4, 5]]] } = {}) => {
    const { openLightStore, carryAttackRecords } = await import('../src/nodus/light-store.js');
    const device = await openLightStore({ chainId: built.chainId, saved: false, buildClearNumber: 0 }), memory = await openLightStore({ chainId: built.chainId, saved: false, buildClearNumber: 0 });
    for (const [seq, bytes] of records) await device.putRecord(seq, new Uint8Array(bytes));
    const events = [], endDevice = device.close.bind(device); device.close = () => { events.push('device closed'); endDevice(); };
    const t = setup({ store: device, openLightStore: async args => (args.saved ? device : memory) });
    return { t, memory, events };
  };
  const real = await make();
  await real.t.list.start(); await real.t.list.afterReady({ fingerprint: pin(1) });
  await real.t.list.leaveDevice(); await real.t.list.check();
  assert.equal(FakeLight.instances.at(-1).opts.saved, false, 'a light client on the memory store');
  assert.equal(FakeLight.instances.at(-1).opts.store, real.memory);
  assert.deepEqual((await real.memory.load()).records.map(r => [...r.bytes]), [[4, 5]], 'the record of the attack is there');
  assert.deepEqual(real.events, ['device closed']); assert.deepEqual(real.t.deleted, [{ chainId: built.chainId }]);
  await real.t.list.stop();
});
test('deleting the saved wallet while it is open: a lock without a record to carry, and a store that never opened, leave no light client', async () => {
  const { openLightStore, carryAttackRecords } = await import('../src/nodus/light-store.js');
  const run = async ({ lockHeard = false, neverOpened = false }) => {
    FakeLight.instances = [];
    FakeLight.script = { age: 7200, list: { ok: false }, update: 'ok', open: { role: 'holder', state: lockHeard ? 'locked' : 'being-checked', locked: lockHeard }, tests: 'good' };
    const list = createNodeList({ built, saved: true, randomInt: seeded(3), setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
      deps: { Light: FakeLight, readStoredLock: async () => ({ total: 0, uncleared: 0 }), carryAttackRecords, deleteLightStore: async () => {},
        openLightStore: async args => { if (args.saved && neverOpened) throw new Error('blocked'); return openLightStore({ chainId: built.chainId, saved: false, buildClearNumber: 0 }); } } });
    await list.start(); await list.afterReady({ fingerprint: pin(1) });
    const before = FakeLight.instances.length;
    FakeLight.script.open = { role: 'holder', state: 'being-checked', locked: false };   // a new light client would know of no lock
    await list.leaveDevice(); await list.check({ force: true });
    const used = await list.withLight(async () => 1);
    if (!used.ok) await list.becomeSaved();                       // saving again in the same session opens none either
    const made = FakeLight.instances.length - before;
    await list.stop();
    return { used: used.ok ? 'yes' : used.reason, made };
  };
  assert.deepEqual(await run({ lockHeard: true }), { used: 'no-store', made: 0 });
  assert.deepEqual(await run({ neverOpened: true }), { used: 'no-store', made: 0 });
  assert.deepEqual(await run({}), { used: 'yes', made: 1 }, 'without a lock the wallet goes on in memory');
});
test('deleting the saved wallet while it is open: a record that cannot be carried leaves no light client that would not know the lock', async () => {
  FakeLight.instances = [];
  FakeLight.script = { age: 7200, list: { ok: false }, update: 'ok', open: { role: 'holder', state: 'being-checked', locked: false }, tests: 'good' };
  const deleted = [], list = createNodeList({ built, saved: true, randomInt: seeded(3), setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
    deps: { Light: FakeLight, openLightStore: async () => fakeStore(), readStoredLock: async () => ({ total: 0, uncleared: 0 }), carryAttackRecords: async () => { throw new Error('unreadable'); }, deleteLightStore: async args => { deleted.push(args); } } });
  await list.start(); await list.afterReady({ fingerprint: pin(1) });
  const before = FakeLight.instances.length;
  await list.leaveDevice(); assert.equal(deleted.length, 1);
  assert.deepEqual(await list.withLight(async light => light.newestVerified()), { ok: false, reason: (await list.withLight(async () => 1)).reason });
  assert.equal(FakeLight.instances.length, before, 'nothing is verified'); assert.ok((await list.attempt()).every(a => a.entry), 'nothing learned is dialled');
  await list.stop();
});

