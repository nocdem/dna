// Package W3 (docs/plans/approved/2026-12-29-wallet-node-list.md 6.8, rows W3 of 12.1): Connect's second opinion,
// src/connect/second-nodes.js, over a fake client (withSecond) and the real node book's draw.
// What this proves, all in node, with a fake clock and a seeded random:
//   - before a first record is created: both nodes say "empty" -> create; one has the record -> create nothing; a node that is busy,
//     silent past 8 s, cannot be reached or sends what cannot be read is REPLACED by another draw and never counted as "does not
//     exist"; without two valid answers nothing is created;
//   - the two nodes asked are different nodes of different owners (the fake client records the key of each dial and whether it asked
//     with a throw-away key; the book's owner of each key is compared), and the node of the main session is never one of them;
//   - the way out: after 6 drawn nodes that gave no answer, or 30 s in all, or when none is left, the missing places are taken by two
//     different nodes of ours; at once ours when the node list says so (locked, or not learned);
//   - reading back: "saved" only when both nodes return the record; a node that says "not found" three times within 60 s is not
//     drawn again; after two such rounds two of ours read it back; if they do not find it either: not saved.
// How it can pass falsely: the fake client does what the real one is told to (answers per key); the real client's second session is
// tested in test/nodus-entry-questions.test.js and against real nodes in the trial network. A test that only looked at the answer
// would pass if both places were read at one node, so every test compares the keys that were dialled, and the owners of those keys.
// Leaves behind: nothing (a fake clock, no timer, no network).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeBook } from '../src/nodus/node-book.js';
import { createSecondMemory, createSecondNodes, NODE_MS, OTHERS_MAX, TOTAL_MS, READ_GAP_MS } from '../src/connect/second-nodes.js';

const pin = i => i.toString(16).padStart(128, '0');
const OURS = 'aa'.repeat(64);
const T0 = 1_800_000_000;
const MAIN = pin(1);                                  // the node of the main session: one of ours
const built = Object.freeze({
  chainId: 'cd'.repeat(32), clearNumber: 0, examinedHeight: 0, ownerAddresses: Object.freeze([OURS]),
  entries: Object.freeze([1, 2, 3, 4].map(n => ({ label: `E${n}`, host: `164.68.${n}.${n}`, pin: pin(n), web: true }))),
});
function seeded(seed) { let a = seed >>> 0; return n => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return Math.floor(((t ^ (t >>> 14)) >>> 0) / 4294967296 * n); }; }
// nodes of other owners: pin number n has the owner of its tens digit
const others = count => Array.from({ length: count }, (_, i) => [10 + i, `c${i}`.padEnd(2, '0').repeat(64).slice(0, 128), `${40 + i}.1.1.1`]);

function fakeClock() {
  let t = 1000; const timers = [];
  return {
    now: () => t,
    after: (fn, ms) => { const timer = { fn, at: t + ms, live: true }; timers.push(timer); return timer; },
    stop: timer => { if (timer) timer.live = false; },
    advance(ms) { t += ms; for (const timer of timers.filter(x => x.live && x.at <= t)) { timer.live = false; timer.fn(); } }
  };
}
// runs `promise` to its end, moving the fake clock on 500 ms whenever nothing else can move
async function drive(clock, promise) {
  let done = false, value, error, failed = false;
  promise.then(v => { done = true; value = v; }, e => { done = true; failed = true; error = e; });
  for (let i = 0; !done && i < 20000; i++) { await new Promise(resolve => setImmediate(resolve)); if (!done) clock.advance(500); }
  assert.ok(done, 'the call did not end');
  if (failed) throw error;
  return value;
}
const EMPTY = { outcome: 'empty' }, FOUND = { outcome: 'found' }, BAD = { outcome: 'unreadable' };
const NOT_OPENED = Symbol('not opened'), HANG = Symbol('hang');

// `answer(pin, times)` -> an answer, BAD, NOT_OPENED or HANG; `learned`: [pin number, owner, host] of the nodes of other owners
function world({ learned = others(4), answer, seed = 3, listed = true, locked = false } = {}) {
  const clock = fakeClock(), dials = [], left = [];
  const book = createNodeBook({ built, randomInt: seeded(seed) });
  book.ingest({
    validators: [],
    members: learned.map(([n, owner]) => ({ fp: pin(n), owner, failStreak: 0, registry: 2 })),
    addresses: learned.map(([n, , host]) => ({ fp: pin(n), addr: `${host}:4004`, web: true, from: pin(1) })),
    proofTime: T0
  });
  const ownerOf = new Map([...built.entries.map(e => [e.pin, 'ours']), ...learned.map(([n, owner]) => [pin(n), owner])]);
  const times = new Map();
  const client = {
    verifier: {
      // the controller's rule: while locked (or no list) only nodes of ours
      draw: async ({ main, skip, chosen }) => (locked || !listed ? book.drawOurs({ main, skip: [...skip, ...chosen.map(c => c.pin)], count: 1 })[0] ?? null : book.drawNode({ main, skip, chosen })),
      ourNodes: options => book.drawOurs(options),
      listed: async () => ({ learned: listed && !locked, locked }),
      leave: p => { left.push(p); },
      entryNodes: () => built.entries.map(e => ({ host: e.host, port: 443, pin: e.pin }))
    },
    serverFingerprint: () => MAIN,
    async withSecond(target, use, options) {
      const n = (times.get(target.pin) ?? 0) + 1; times.set(target.pin, n);
      dials.push({ pin: target.pin, throwaway: target.throwaway, owner: ownerOf.get(target.pin), at: clock.now(), keep: options?.keep === true });
      const result = answer(target.pin, n);
      if (result === NOT_OPENED) throw Object.assign(new Error('Could not open a verified second connection to that node.'), { notOpened: true });
      return use({ pin: target.pin, read: async () => { if (result === HANG) return new Promise(() => {}); return result; } });
    }
  };
  const memory = createSecondMemory();
  const logs = [];
  const nodes = createSecondNodes({ client, now: clock.now, after: clock.after, stopAfter: clock.stop, memory, log: line => logs.push(line), randomInt: seeded(seed + 1) });
  return { nodes, clock, dials, left, memory, logs, client, ownerOf };
}
const ask = session => session.read();
const bothOwners = (w, dialed) => dialed.map(d => w.ownerOf.get(d.pin));

test('both say "empty": create; the two were different nodes of different owners, asked with a throw-away key, never the main node', async () => {
  for (let seed = 1; seed <= 40; seed++) {
    const w = world({ seed, answer: () => EMPTY });
    const out = await drive(w.clock, w.nodes.beforeCreating(ask));
    assert.equal(out.create, true);
    assert.equal(w.dials.length, 2);
    assert.notEqual(w.dials[0].pin, w.dials[1].pin, 'two nodes, not one node twice');
    assert.notEqual(bothOwners(w, w.dials)[0], bothOwners(w, w.dials)[1], 'of different owners');
    assert.ok(w.dials.every(d => d.throwaway === true && d.pin !== MAIN));
  }
});

test('one of the two has the record: the connected node was wrong, nothing is created', async () => {
  let found = 0;
  for (let seed = 1; seed <= 30; seed++) {
    const run = world({ seed, answer: p => (p === pin(10) || p === pin(11) ? FOUND : EMPTY) });
    const out = await drive(run.clock, run.nodes.beforeCreating(ask));
    if (run.dials.some(d => d.pin === pin(10) || d.pin === pin(11))) { assert.equal(out.create, false); assert.ok(out.found); found++; }
    else assert.equal(out.create, true);
    assert.equal(run.nodes.leave(), true);
    assert.deepEqual(run.left, [MAIN], 'the main session leaves its node');
  }
  assert.ok(found > 0, 'the draw reached a node that has it in some runs');
});

test('a node that is busy, cannot be reached, is silent for 8 s or sends rubbish is replaced, never counted as "does not exist"', async () => {
  // every learned node but one fails in a different way; the draw goes on until two valid answers exist
  const behaviour = new Map([[pin(10), BAD], [pin(11), NOT_OPENED], [pin(12), HANG]]);
  const w = world({ learned: others(4), answer: p => behaviour.get(p) ?? EMPTY });
  const out = await drive(w.clock, w.nodes.beforeCreating(ask));
  assert.equal(out.create, true, 'two valid answers were found');
  const bad = [pin(10), pin(11), pin(12)];
  assert.ok(out.via.every(v => !bad.includes(v.pin)), 'a failed node is not one of the two that decided');
  assert.equal(new Set(out.via.map(v => v.pin)).size, 2);
  // a silent node is given up on after NODE_MS and not asked again
  assert.ok(w.dials.filter(d => d.pin === pin(12)).length <= 1);
  // the silent node cost NODE_MS of the fake clock, not more
  assert.ok(w.clock.now() - 1000 < TOTAL_MS);
});

test('without two valid answers nothing is created', async () => {
  const w = world({ learned: others(4), answer: () => BAD });
  const out = await drive(w.clock, w.nodes.beforeCreating(ask));
  assert.deepEqual(out, { create: false, unchecked: true });
  // one valid answer only
  const one = world({ learned: [], answer: p => (p === pin(2) ? EMPTY : BAD) });
  const second = await drive(one.clock, one.nodes.beforeCreating(ask));
  assert.equal(second.create, false);
  assert.equal(second.unchecked, true);
});

test('the way out: after 6 nodes that gave no answer two different nodes of ours take the places', async () => {
  const learned = others(8);
  const w = world({ learned, answer: p => (w.ownerOf.get(p) === 'ours' ? EMPTY : NOT_OPENED) });
  const out = await drive(w.clock, w.nodes.beforeCreating(ask));
  assert.equal(out.create, true);
  assert.ok(out.via.every(v => v.ours === true) && new Set(out.via.map(v => v.pin)).size === 2, 'two different nodes of ours');
  const others6 = w.dials.filter(d => d.owner !== 'ours');
  assert.ok(others6.length <= OTHERS_MAX, `at most ${OTHERS_MAX} nodes of others were tried: ${others6.length}`);
  assert.ok(w.dials.filter(d => d.owner === 'ours').every(d => d.pin !== MAIN));
});

test('the way out after 30 s: nodes that are silent for 8 s each; then two of ours', async () => {
  const w = world({ learned: others(8), answer: p => (w.ownerOf.get(p) === 'ours' ? EMPTY : HANG) });
  const out = await drive(w.clock, w.nodes.beforeCreating(ask));
  assert.equal(out.create, true);
  assert.ok(out.via.every(v => v.ours));
  const silent = w.dials.filter(d => d.owner !== 'ours').length;
  assert.ok(silent * NODE_MS >= TOTAL_MS - NODE_MS && silent < OTHERS_MAX + 1, `${silent} silent nodes, then the way out`);
});

test('no node of another owner (or the list locked, or not learned): two of ours at once, different ones', async () => {
  for (const options of [{ learned: [] }, { learned: others(3), locked: true }, { learned: others(3), listed: false }]) {
    const w = world({ ...options, answer: () => EMPTY });
    const out = await drive(w.clock, w.nodes.beforeCreating(ask));
    assert.equal(out.create, true);
    assert.equal(w.dials.length, 2);
    assert.ok(w.dials.every(d => d.owner === 'ours' && d.pin !== MAIN && d.throwaway));
    assert.notEqual(w.dials[0].pin, w.dials[1].pin);
  }
  const unlearned = world({ learned: others(3), listed: false, answer: () => EMPTY });
  assert.equal(await unlearned.nodes.prepare(), false, 'the list could not be learned');
  const learnedWorld = world({ answer: () => EMPTY });
  assert.equal(await learnedWorld.nodes.prepare(), true);
});

test('one node has the record and no second answer comes: that is enough to know that the connected node was wrong', async () => {
  // every node but one is silent; the one is asked in every world, because the draw goes on until nobody is left
  const w = world({ learned: others(1), answer: p => (p === pin(10) ? FOUND : BAD) });
  const out = await drive(w.clock, w.nodes.beforeCreating(ask));
  assert.equal(out.create, false); assert.equal(out.found?.outcome, 'found', 'not only "could not be checked"');
});

// ── reading back ──────────────────────────────────────────────────────────
const has = answer => answer.outcome === 'found' && answer.version >= 5;
const STORED = { outcome: 'found', version: 5 }, NEWER = { outcome: 'found', version: 6 }, OLDER = { outcome: 'found', version: 4 };

test('"saved" only when both nodes return this version or a newer valid one', async () => {
  const w = world({ answer: p => (p === pin(10) ? NEWER : STORED) });
  const out = await drive(w.clock, w.nodes.readBack({ read: ask, has }));
  assert.deepEqual(out, { saved: true });
  assert.equal(new Set(w.dials.map(d => d.pin)).size, 2, 'two different nodes');
  assert.notEqual(bothOwners(w, w.dials)[0], bothOwners(w, w.dials)[1]);
  assert.ok(w.dials.every(d => d.keep === true), 'the session stays open for the next read of the same node');
});

// The page stores again between two rounds (another main session), so each round is a call of its own; `rounds` runs them to the end.
async function rounds(w) {
  const outs = [];
  for (;;) {
    const from = w.dials.length, out = await drive(w.clock, w.nodes.readBack({ kind: 'profile', read: ask, has }));
    outs.push({ ...out, dials: w.dials.slice(from) });
    if (out.saved || out.last || outs.length > 9) return outs;
  }
}
test('an older version is not "saved": the node is read again, three times, and then not drawn again in this opening', async () => {
  let drawn = 0;
  for (let seed = 1; seed <= 12; seed++) {
    const w = world({ seed, answer: p => (p === pin(10) ? OLDER : STORED) });
    const outs = await rounds(w), sicks = w.dials.filter(d => d.pin === pin(10));
    assert.equal(outs.at(-1).saved, true);
    if (sicks.length === 0) { assert.equal(outs.length, 1, 'a pair without it has the record at once'); continue; }
    drawn++;
    assert.equal(sicks.length, 3, 'asked exactly three times, in one round'); assert.equal(outs[0].saved, false, 'its round failed: the page stores again');
    assert.ok(w.memory.barred.has(pin(10)), 'not drawn again in this opening');
    assert.ok(sicks[2].at - sicks[0].at >= 2 * READ_GAP_MS && sicks[2].at - sicks[0].at < 60_000, 'three reads within 60 s');
  }
  assert.ok(drawn >= 3, `the node with the older version was drawn in ${drawn} of 12 worlds`);
});

test('nodes that always say "not found" are not drawn again; after two failed rounds two of ours read it back', async () => {
  const w = world({ learned: others(4), answer: p => (w.ownerOf.get(p) === 'ours' ? STORED : EMPTY) });
  // both rounds must meet a node of another owner: every pair holds one
  const outs = await rounds(w);
  assert.deepEqual(outs.map(o => [o.saved, o.last ?? null]), [[false, false], [false, false], [true, null]], 'two rounds failed, the third was the way out');
  const dialsOthers = w.dials.filter(d => d.owner !== 'ours');
  for (const d of new Set(dialsOthers.map(x => x.pin))) assert.equal(dialsOthers.filter(x => x.pin === d).length, 3, 'three times, and never again');
  assert.equal(outs[2].dials.length, 2); assert.ok(outs[2].dials.every(d => d.owner === 'ours'), 'two of ours'); assert.equal(new Set(outs[2].dials.map(d => d.pin)).size, 2);
  assert.equal(w.memory.rounds.size, 0, 'a record that is confirmed starts from the beginning the next time');
});

test('if ours do not find it either: not saved, and the page is told that this was the last way; the next round asks ours again', async () => {
  const w = world({ learned: others(4), answer: () => EMPTY });
  const outs = await rounds(w);
  assert.deepEqual(outs.map(o => [o.saved, o.last]), [[false, false], [false, false], [false, true]]);
  for (let i = 0; i < 6; i++) {
    const from = w.dials.length, out = await drive(w.clock, w.nodes.readBack({ kind: 'profile', read: ask, has }));
    assert.deepEqual(out, { saved: false, last: true }); assert.ok(w.dials.length > from, 'somebody is still asked, also when each of ours had said "not found" before');
  }
});

test('a node that cannot be read while reading back is replaced, not counted as "not found"', async () => {
  const w = world({ answer: p => (p === pin(10) ? BAD : STORED) });
  const out = await drive(w.clock, w.nodes.readBack({ read: ask, has }));
  assert.equal(out.saved, true);
  assert.equal(w.memory.barred.size, 0, 'an unreadable answer bars nobody');
});

test('nothing is asked once the page that asked has ended', async () => {
  const w = world({ answer: () => EMPTY });
  let live = true;
  const nodes = createSecondNodes({ client: w.client, now: w.clock.now, after: w.clock.after, stopAfter: w.clock.stop, live: () => live, memory: w.memory });
  live = false;
  const out = await drive(w.clock, nodes.beforeCreating(ask));
  assert.equal(out.create, false);
  assert.equal(w.dials.length, 0);
});
