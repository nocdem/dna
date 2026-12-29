// Package W3 (docs/plans/approved/2026-12-29-wallet-node-list.md 6.8, rows W3 of 12.1): Connect creates a FIRST profile only when two
// nodes of different owners say it does not exist, and calls it saved only when both return it.
// The real Messages session (src/connect/ui/messages.js) and the real JS core run over a fake native module and a fake client whose
// second session (client.withSecond) answers per node key. Node 22, no flags, no network, no files. Each test closes the session.
// What this proves at the place that writes the first profile after an EMPTY read (messages.js checkOwnAccount -> core.profileUpdate):
//   - the connected node says "empty" and both second nodes say "empty": one profileUpdate, with the permission (firstOk 1), and the
//     two nodes asked BEFORE it were two different nodes of different owners, dialled with a throw-away key, never the main node;
//   - one of the two has the profile: no profileUpdate at all, and the main session leaves its node;
//   - a node that cannot be reached or read is replaced; with fewer than two valid answers nothing is created, although the
//     session was opened with words generated here (unlock answers fresh: the module alone creates nothing without the permission);
//   - stored, then not found at the nodes that read it back: the plain words are shown and the main session leaves its node.
//   - the first contact list: the first call never carries the permission; only after both nodes said "empty" a second one does, and
//     the contacts count as listed only when both nodes returned the list with every one of them.
//   - a first profile that no second node returned stays "not saved" when the connected node says "found" on a later round: it is
//     read back again first, and it is not stored a second time.
//   - the first record of a new group: this page's own question and read back (the engine's order: test/connect-groups-first.test.js).
// How it can pass falsely: the native module and the second session are fakes (the C code and the real client are tested in their own
// files and in the trial network). Every test compares which node KEYS were dialled, so a read at one node twice would fail.
// Leaves behind: nothing (the session is closed; the read-back gap is set to 0 and restored).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMessagesSession } from '../src/connect/ui/messages.js';
import { SECOND_TEXTS, timing, READ_GAP_MS } from '../src/connect/second-nodes.js';

const OWN = '1a'.repeat(64);
const MAIN = '01'.repeat(64);
const N1 = '11'.repeat(64), N2 = '12'.repeat(64), N3 = '13'.repeat(64), O1 = 'e1'.repeat(64), O2 = 'e2'.repeat(64);
const NODES = [{ pin: N1, owner: O1 }, { pin: N2, owner: O2 }, { pin: N3, owner: O1 }];
const FOUND_PROFILE = fp => ({ outcome: 'found', why: 'none', record: '{}', profile: { fingerprint: fp, name: '', claimed_name: '', avatar_base64: '', bio: '', location: '', website: '', has_mlkem: true, seq: '1793000100', end: '0' } });
const EMPTY = { outcome: 'empty', why: 'none' };
const PUT = { outcome: 'stored', stored_by: 8, asked: 8, reason: 'none', seq: '1793000100', end: '0', retried: false };
const CREATED = { status: 'published', read: EMPTY, created: true, put_rc: 0, put: PUT, read_seq: '0', version: '1' };

// `main`: other answers of the main session's native calls; `second(pin, name, args)`: the answer of the second session at node `pin`
// ('open' asks whether the node can be reached: 'dead' says no)
// `named`: the own ID has a chain name (an entry node says so; a group needs one)
function world({ main = {}, second, ours = [], named = false }) {
  const log = [], dials = [], left = [];
  let last, args = [], serial = Promise.resolve(), at = '';
  const answers = {
    nc_unlock: () => ({ fingerprint: OWN, fresh: true }),
    nc_own_set: () => ({}),
    nc_profile_get: () => EMPTY,
    nc_profile_update: () => CREATED,
    nc_contacts_get: () => ({ outcome: 'found', contacts: [], timestamp: '1', seq: '1793000000', end: '0' }),
    nc_contacts_add: () => ({ status: 'unchanged', outcome: 'found', created: false, count_before: '0', count_after: '0', salt_kept: '0', put_rc: 0 }),
    nc_requests_get: () => ({ outcome: 'empty', requests: [], next: null }),
    ...main
  };
  const heap = new Uint8Array(4096);
  const api = {
    num(name, _types, values) {
      log.push({ name, args: values || [], at });
      if (name === 'nc_words_alloc' || name === 'nc_group_in_alloc') return 64;
      if (name !== 'nc_own_set' && answers[name]) { last = name; args = values || []; }     // a local call with a result (the group's)
      return 0;
    },
    async call(name, _types, values) { log.push({ name, args: values || [], at }); last = name; args = values || []; return 0; },
    str(name) {
      if (name === 'nc_day_today') return String(Math.floor(Date.now() / 86400000));
      if (name !== 'nc_result') return '';
      return JSON.stringify((at ? second(at, last, args) : answers[last]?.(args)) ?? {});
    },
    heap: () => heap
  };
  const queued = run => { const job = serial.then(() => run(api)); serial = job.catch(() => {}); return job; };
  const client = {
    state: 'identified', fingerprint: OWN, localConnectable: true, nameable: named, proofable: false,
    connect: queued, connectLocal: queued, connectSync: run => run(api),
    serverFingerprint: () => MAIN,
    async nameOf() { return named ? { found: true, name: 'fixtureowner', registeredHeight: '9', committedHeight: '10' } : { found: false, name: '', committedHeight: '10' }; },
    async withSecond(target, use) {
      dials.push({ pin: target.pin, throwaway: target.throwaway });
      if (second(target.pin, 'open', []) === 'dead') throw Object.assign(new Error('Could not open a verified second connection to that node.'), { notOpened: true });
      return use({ pin: target.pin, connect: run => queued(async a => { at = target.pin; try { return await run(a); } finally { at = ''; } }) });
    },
    verifier: {
      ...(named ? { proofs: { proveNames: async items => items.map(() => ({ unavailable: 'no-header' })) }, isEntry: () => true, entryNode: () => true } : {}),
      draw: async ({ main: current, skip, chosen }) => NODES.find(n => n.pin !== current && !skip.includes(n.pin) && !chosen.some(c => c.pin === n.pin || c.owner === n.owner)) ?? null,
      ourNodes: ({ main: current, skip, count }) => ours.filter(n => n.pin !== current && !skip.includes(n.pin)).slice(0, count), listed: async () => ({ learned: true, locked: false }), entryNodes: () => [],
      leave: pin => { left.push(pin); }
    }
  };
  return { client, log, dials, left, mainCalls: name => log.filter(c => c.name === name && !c.at), secondCalls: name => log.filter(c => c.name === name && c.at) };
}
async function open(t, options) {
  const gap = timing.readGapMs;
  timing.readGapMs = 0;
  const w = world(options), session = createMessagesSession();
  t.after(() => { timing.readGapMs = gap; session.close(); });
  await session.open({ client: w.client, phrase: 'public fixture words only' });
  w.client.state = 'ready'; session.ready({ client: w.client });
  return { ...w, session };
}
async function until(predicate, diagnostic) {
  // the page's own waits are timers (the read gap, set to 0 above): the turns counted here are timers too
  for (let turn = 0; turn < 600; turn++) { if (predicate()) return; await new Promise(resolve => setTimeout(resolve, 1)); }
  assert.fail(diagnostic());
}
const shown = w => w.session.snapshot().feedback.sync;

test('first profile: both second nodes say "empty" -> created once with the permission; both return it -> the round goes on', async t => {
  let stored = false;
  const w = await open(t, {
    main: { nc_profile_update: () => { stored = true; return CREATED; } },
    second: (pin, name) => (name === 'nc_profile_get' ? (stored ? FOUND_PROFILE(OWN) : EMPTY) : {})
  });
  await until(() => w.session.snapshot().online === true, () => JSON.stringify(w.session.snapshot().feedback));
  const updates = w.mainCalls('nc_profile_update');
  assert.equal(updates.length, 1);
  assert.equal(updates[0].args[1], 1, 'with the permission');
  const before = w.dials.slice(0, 2);
  assert.equal(new Set(before.map(d => d.pin)).size, 2, 'two different nodes asked before the profile was created');
  assert.notEqual(NODES.find(n => n.pin === before[0].pin).owner, NODES.find(n => n.pin === before[1].pin).owner, 'of different owners');
  assert.ok(w.dials.every(d => d.throwaway === true && d.pin !== MAIN), 'a throw-away key, never the main node');
  const created = w.log.findIndex(c => c.name === 'nc_profile_update');
  assert.ok(w.log.slice(0, created).filter(c => c.name === 'nc_profile_get' && c.at).length === 2, 'both reads came before the store');
  assert.ok(w.log.slice(created).filter(c => c.name === 'nc_profile_get' && c.at).length >= 2, 'and both returned it afterwards');
  assert.deepEqual(w.left, []);
});

test('first profile: one of the two nodes has it -> no profileUpdate at all, and the main session leaves its node', async t => {
  const w = await open(t, { second: (pin, name) => (name === 'nc_profile_get' ? (pin === N2 ? FOUND_PROFILE(OWN) : EMPTY) : {}) });
  await until(() => shown(w) === SECOND_TEXTS.elsewhere, () => `${shown(w)} ${JSON.stringify(w.dials)}`);
  assert.deepEqual(w.left, [MAIN]);
  assert.equal(w.mainCalls('nc_profile_update').length, 0, 'the connected node was wrong: nothing is created');
});

test('first profile: a node that cannot be reached or read is replaced; fewer than two valid answers create nothing, whatever "fresh" says', async t => {
  const w = await open(t, { second: (pin, name) => (name === 'open' ? (pin === N1 ? 'dead' : '') : name === 'nc_profile_get' ? (pin === N2 ? { outcome: 'unreadable', why: 'timeout' } : EMPTY) : {}) });
  await until(() => shown(w) === SECOND_TEXTS.unchecked, () => `${shown(w)} ${JSON.stringify(w.dials)}`);
  assert.deepEqual(w.dials.map(d => d.pin).sort(), [N1, N2, N3].sort(), 'each of the three was tried: the two that failed were replaced');
  assert.equal(w.mainCalls('nc_profile_update').length, 0, 'one valid answer is not two');
});

test('first profile: stored, but the nodes do not find it -> the plain words, the node is left, nothing is called saved', async t => {
  const w = await open(t, { second: (pin, name) => (name === 'nc_profile_get' ? EMPTY : {}) });
  await until(() => shown(w) === SECOND_TEXTS.notConfirmed, () => `${shown(w)} ${JSON.stringify(w.dials.length)}`);
  assert.equal(w.mainCalls('nc_profile_update').length, 1);
  assert.deepEqual(w.left, [MAIN]);
  assert.equal(READ_GAP_MS, 4000, 'the setting this test lowers is the production one');
});

test('first profile not confirmed: a later "found" of the connected node alone does not make it saved', async t => {
  let stored = false, honest = false;
  const OURS = Array.from({ length: 12 }, (_, i) => ({ pin: (0xa0 + i).toString(16).repeat(64), owner: 'ours', entry: true, ours: true }));
  const w = await open(t, {
    ours: OURS, main: { nc_profile_get: ([fp]) => (stored ? FOUND_PROFILE(fp) : EMPTY), nc_profile_update: () => { stored = true; return CREATED; } },
    second: (pin, name) => (name === 'nc_profile_get' ? (honest ? FOUND_PROFILE(OWN) : EMPTY) : {})
  });
  await until(() => shown(w) === SECOND_TEXTS.notConfirmed, () => `${shown(w)} ${w.dials.length}`);
  const again = async () => { const asked = w.secondCalls('nc_profile_get').length; await w.session.action('sync', {}); return w.secondCalls('nc_profile_get').length - asked; };
  assert.ok(await again() > 0, 'the next round reads it back at other nodes');
  assert.equal(w.session.snapshot().online, false, 'and it is still not saved'); assert.equal(shown(w), SECOND_TEXTS.notConfirmed);
  honest = true;
  assert.equal(await again(), 2, 'two nodes return it');
  assert.equal(w.session.snapshot().online, true); assert.equal(w.mainCalls('nc_profile_update').length, 1, 'it was there: not stored again');
  assert.equal(await again(), 0, 'once confirmed it is not read back again');
});

// ── the first contact list ──
const PEER = '2b'.repeat(64), SALT = '3c'.repeat(32);
const listWorld = second => {
  let stored = false;
  return {
    main: {
      nc_unlock: () => ({ fingerprint: OWN, fresh: false }),
      nc_profile_get: ([fp]) => FOUND_PROFILE(fp), nc_contacts_get: () => EMPTY,
      nc_requests_get: () => ({ outcome: 'found', requests: [{ sender: PEER, salt: SALT, timestamp: '1793400001', message: 'Hello' }], next: null }),
      nc_request_approve: () => ({ status: 'sent' }), nc_request_own: () => ({ outcome: 'found', why: 'none', format: 'new' }),
      nc_salt_reconcile: () => ({ status: 'nothing_to_write', outcome: 'found', choice: 'keep_local', salt: SALT }), nc_salt_get: () => ({ outcome: 'found', salt: SALT }),
      nc_contact_reads: ([list]) => ({ contacts: JSON.parse(list).map(c => ({ ack: { outcome: 'empty' }, days: c.days.map(d => ({ outcome: 'empty', why: 'none', day: d.day, messages: [] })) })) }),
      nc_contacts_add: ([, firstOk]) => {
        if (firstOk !== 1) return { status: 'wait', outcome: 'empty', why: 'none', created: false, count_before: '0', count_after: '0', salt_kept: '0', put_rc: 0 };
        stored = true;
        return { status: 'published', outcome: 'empty', why: 'none', created: true, count_before: '0', count_after: '1', salt_kept: '0', put_rc: 0, put: PUT, read_seq: '0' };
      }
    },
    second: (pin, name) => (name === 'nc_contacts_get' ? second(pin, stored) : {})
  };
};
const LIST = (contacts = [{ fp: PEER, salt: SALT }], seq = PUT.seq) => ({ outcome: 'found', why: 'none', contacts, timestamp: '1', seq, end: '0' });
async function withContact(t, second) {
  const w = await open(t, listWorld(second));
  await until(() => w.session.snapshot().requests.length === 1, () => JSON.stringify(w.session.snapshot()).slice(0, 900));
  // the contact is on the device either way; what became of the LIST is told in plain words
  const plain = error => { if (!Object.values(SECOND_TEXTS).includes(error?.message)) throw error; };
  await w.session.action('contactAccept', { fp: PEER, timestamp: '1793400001' }).catch(plain);
  await w.session.action('sync', {}).catch(plain);
  return { ...w, adds: () => w.mainCalls('nc_contacts_add').map(c => c.args[1]) };
}
test('first contact list: created only by a second call, after two nodes of two owners said "empty", and read back with every contact', async t => {
  const w = await withContact(t, (pin, stored) => (stored ? LIST() : EMPTY));
  await until(() => w.adds().includes(1) && w.secondCalls('nc_contacts_get').length >= 4, () => JSON.stringify([w.adds(), w.dials.length, w.session.snapshot().feedback]));
  assert.deepEqual(w.adds().slice(0, 2), [0, 1], 'the permission only after the first answer and the two nodes');
  const created = w.log.findIndex(c => c.name === 'nc_contacts_add' && c.args[1] === 1), asked = w.log.slice(0, created).filter(c => c.name === 'nc_contacts_get' && c.at).map(c => c.at);
  assert.equal(new Set(asked).size, 2); assert.equal(new Set(asked.map(pin => NODES.find(n => n.pin === pin).owner)).size, 2);
  assert.deepEqual(w.left, []);
});
test('first contact list: one node has a list -> nothing is created and the node is left', async t => {
  const w = await withContact(t, pin => (pin === N2 ? LIST([{ fp: 'ff'.repeat(64), salt: SALT }]) : EMPTY));
  await until(() => w.left.length > 0, () => JSON.stringify([w.adds(), w.dials.length, w.session.snapshot().feedback]));
  assert.equal(w.adds().includes(1), false); assert.ok(w.left.every(pin => pin === MAIN));
  assert.ok(w.mainCalls('nc_contact_reads').length > 0, 'the messages are still checked');
});
test('first contact list: a list that comes back without the contact is not "saved"', async t => {
  const w = await withContact(t, (pin, stored) => (stored ? LIST([]) : EMPTY));
  await until(() => w.left.length > 0, () => JSON.stringify([w.adds(), w.dials.length, w.session.snapshot().feedback]));
  assert.ok(w.adds().includes(1)); assert.equal(w.session.snapshot().contacts.some(c => c.fp === PEER), true, 'the contact stays on the device');
});

// ── the first record of a new group ──
// The page's own `first` and `confirm` (messages.js) run here with the real engine; test/connect-groups-first.test.js replaces them.
const GID = 'a4'.repeat(32), PARTS = { record: '11', packet: '22', head: '33' };
async function newGroup(t, read) {
  let stored = 0;
  const known = { nc_unlock: () => ({ fingerprint: OWN, fresh: false }), nc_profile_get: ([fp]) => FOUND_PROFILE(fp),
    nc_group_random: () => ({ group_id: GID, group_key: 'e2'.repeat(32), addr_secret: 'f3'.repeat(32) }), nc_group_salt: () => ({ salt: SALT }),
    nc_group_record_new: () => ({ record: PARTS.record, digest: 'b5'.repeat(64) }), nc_group_kp_new: () => ({ packet: PARTS.packet, digest: 'b5'.repeat(64) }), nc_group_head_new: () => ({ head: PARTS.head }),
    nc_group_get: () => EMPTY, nc_group_put: args => (args.at(-1) === 1 ? { status: 'empty' } : (stored++, { status: 'published' })) };
  const asked = [];
  const w = await open(t, { named: true, main: known, second: (pin, name, args) => { if (name !== 'nc_group_get') return {}; asked.push(args); return stored ? read(asked.length) : EMPTY; } });
  await until(() => w.session.snapshot().online === true, () => JSON.stringify(w.session.snapshot().feedback));
  await w.session.action('groupCreate', { name: 'Team', fps: [] });
  return { ...w, asked, puts: () => w.mainCalls('nc_group_put').map(c => c.args.at(-1)), group: () => w.session.snapshot().groups.find(g => g.gid === GID) };
}
test('first group record: created after two nodes said "empty", and saved only when both return the three stored steps', async t => {
  const w = await newGroup(t, n => ({ outcome: 'found', why: 'none', data: Object.values(PARTS)[(n - 3) % 3] }));
  assert.deepEqual(w.puts(), [1, 2, 2, 2], 'asked first; then record, packet and head with the permission');
  assert.equal(w.asked.length, 2 + 6, 'two nodes before, two nodes three steps each afterwards'); assert.equal(new Set(w.dials.slice(-2).map(d => d.pin)).size, 2);
  assert.deepEqual(w.left, []); assert.equal(Object.values(SECOND_TEXTS).some(text => JSON.stringify(w.group()).includes(text)), false, 'nothing is left to tell');
  assert.notEqual(shown(w), SECOND_TEXTS.saved, 'the account text is not for a group');
});
test('first group record: other bytes at the nodes that read it back -> not saved, the plain words, the node is left', async t => {
  const w = await newGroup(t, () => ({ outcome: 'found', why: 'none', data: '99' }));
  assert.deepEqual(w.left, [MAIN]); assert.ok(JSON.stringify(w.group()).includes(SECOND_TEXTS.notConfirmed), JSON.stringify(w.group()));
});
