// Shared Connect session in a DOM-free host, as used by the MV3 worker.
// Real JS core adapter/state machine/action codecs; fake native exports and
// memory history. This proves host separation and public projection, NOT
// native crypto, live delivery, or IndexedDB durability. Node 22, no flags,
// network, credentials or files. Each test closes the session/timers.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMessagesSession } from '../src/connect/ui/messages.js';
import { buildReaction, messageHash } from '../src/connect/ui/actions.js';
import { requestsNote } from '../src/connect/ui/text.js';

const OWN = '1a'.repeat(64), PEER = '2b'.repeat(64), REQUEST = '3c'.repeat(64);
const SALT = 'd1'.repeat(32), GROUP_KEY = 'e2'.repeat(32), GROUP_ADDR = 'f3'.repeat(32), GROUP_ID = 'a4'.repeat(32);
const DIGEST = 'b5'.repeat(64), SECRET_FIELD = 'fixture-private-material-must-not-cross';
const PHRASE = 'public fixture words only';
const hex = text => Buffer.from(text).toString('hex');

// `over`: other answers for some of the native calls; `nameOf`: another chain
// name lookup. `log`: every native call with its arguments, in order.
function fakeClient({ over = {}, nameOf } = {}) {
  const log = [], calls = [], published = [], unknown = [], heap = new Uint8Array(4096);
  const today = String(Math.floor(Date.now() / 86400000));
  const profile = fp => ({ outcome: 'found', why: 'none', record: '{}', profile: {
    fingerprint: fp, name: '', claimed_name: '', avatar_base64: '', bio: 'Public fixture profile',
    location: '', website: '', has_mlkem: true, secret: SECRET_FIELD, seq: '1793000000', end: '0',
  } });
  let last, args = [], serial = Promise.resolve();
  const day = d => ({ outcome: d === today ? 'found' : 'empty', why: 'none', day: d,
    blob: d === today ? 'a1'.repeat(32) : undefined, unchanged: false, dropped: '0', other: '0',
    messages: d === today ? [
      { seq: '7', sender_ts: '1793400000', text_hex: hex('Hello from the fixture peer'), kind: 'chat' },
      { seq: '8', sender_ts: '1793400001', text_hex: hex(JSON.stringify({ type: 'nodus_group_welcome', group_key: GROUP_KEY })), kind: 'chat' }
    ] : [] });
  const answers = {
    nc_unlock: () => ({ fingerprint: OWN, fresh: false }),
    nc_profile_get: a => profile(a[0]),
    nc_own_set: () => ({}),
    nc_profile_update: () => ({ status: 'published', read: 'found', created: false, put_rc: 0, put: { outcome: 'stored', stored_by: 8, asked: 8, reason: 'none', seq: '1793000001', end: '0', retried: false }, read_seq: '1793000000' }),
    nc_contacts_get: () => ({ outcome: 'found', contacts: [{ fp: PEER, salt: SALT }], timestamp: '1', seq: '1793000000', end: '0' }),
    nc_contacts_add: () => ({ status: 'unchanged', outcome: 'found', created: false, count_before: '1', count_after: '1', salt_kept: '0', put_rc: 0 }),
    nc_requests_get: () => ({ requests: [{ sender: REQUEST, salt: SALT, timestamp: '1793400001', message: 'Hello', private_key: SECRET_FIELD }] }),
    nc_salt_reconcile: () => ({ status: 'nothing_to_write', outcome: 'found', choice: 'keep_local', salt: SALT }),
    nc_contact_reads: a => ({ contacts: JSON.parse(a[0]).map(c => ({ ack: { outcome: 'empty' }, days: c.days.map(d => day(d.day)) })) }),
    nc_outbox_send: a => ({ day: today, alg: 1, count: String(JSON.parse(a[2]).length) }),
    nc_request_approve: () => ({}), nc_request_withdraw: () => ({}), nc_ack_send: () => ({}),
    nc_group_random: () => ({ group_id: GROUP_ID, group_key: GROUP_KEY, addr_secret: GROUP_ADDR }),
    nc_group_json_read: () => ({ status: 'refused' }),
    nc_group_record_new: () => ({ record: '11', digest: DIGEST }),
    nc_group_kp_new: () => ({ packet: '22', digest: DIGEST }),
    nc_group_head_new: () => ({ head: '33' }),
    nc_group_salt: () => ({ salt: SALT }),
    nc_group_put: () => ({ status: 'published' }),
    ...over,
  };
  const api = {
    num(name, _types, values) {
      log.push({ name, args: values || [] });
      calls.push(name); last = name; args = values || [];
      if (name === 'nc_words_alloc' || name === 'nc_group_in_alloc') return 64;
      if (name === 'nc_lock' || name === 'nc_error_busy') return 0;
      if (!answers[name]) unknown.push(name);
      return 0;
    },
    async call(name, _types, values) {
      log.push({ name, args: values || [] });
      calls.push(name); last = name; args = values || [];
      if (!answers[name]) unknown.push(name);
      if (name === 'nc_outbox_send') published.push(JSON.parse(args[2]));
      return 0;
    },
    str(name) { return name === 'nc_day_today' ? today : name === 'nc_result' ? JSON.stringify(answers[last]?.(args) || {}) : ''; },
    heap: () => heap,
  };
  const queued = run => { const job = serial.then(() => run(api)); serial = job.catch(() => {}); return job; };
  const client = { state: 'identified', fingerprint: OWN, localConnectable: true, nameable: true,
    connect: queued, connectLocal: queued, connectSync: run => run(api),
    async nameOf({ owner } = {}) { if (nameOf) return nameOf(owner); return { found: true, name: owner === OWN ? 'fixtureowner' : 'fixturepeer', committedHeight: '10' }; },
  };
  return { client, calls, log, published, unknown };
}

async function until(predicate, diagnostic) {
  for (let turn = 0; turn < 100; turn++) {
    if (predicate()) return;
    await new Promise(resolve => setImmediate(resolve));
  }
  assert.fail(diagnostic());
}

async function opened(t, options) {
  const f = fakeClient(options), session = createMessagesSession();
  t.after(() => session.close());
  await session.open({ client: f.client, phrase: PHRASE });
  assert.equal(session.snapshot().phase, 'open', session.snapshot().text);
  assert.equal(session.snapshot().online, false);
  f.client.state = 'ready'; session.ready({ client: f.client });
  await until(() => session.snapshot().caughtUp, () => JSON.stringify(session.snapshot()));
  assert.deepEqual(f.unknown, [], 'Every simulated native call has a declared fixture answer');
  return { ...f, session };
}

function noSecrets(value) {
  const text = JSON.stringify(value);
  for (const secret of [PHRASE, SALT, GROUP_KEY, GROUP_ADDR, SECRET_FIELD]) assert.equal(text.includes(secret), false, 'Public state leaked a sentinel');
  const walk = x => {
    if (!x || typeof x !== 'object') return;
    for (const [key, val] of Object.entries(x)) {
      assert.ok(!['phrase', 'words', 'seed', 'salt', 'group_key', 'addr_secret', 'private_key', 'item'].includes(key), key);
      walk(val);
    }
  };
  walk(value);
}

test('headless session opens locally, syncs contacts/messages/requests, and exposes no key material', async t => {
  assert.equal(typeof document, 'undefined');
  const { session } = await opened(t);
  const state = session.snapshot();
  assert.equal(state.ownFp, OWN);
  assert.equal(state.online, true);
  assert.equal(state.contacts[0].fp, PEER);
  assert.equal(state.contacts[0].ready, true);
  assert.equal(state.requests[0].sender, REQUEST);
  assert.ok(state.messages.some(m => m.text === 'Hello from the fixture peer'));
  assert.ok(state.messages.every(m => !m.text.includes('nodus_group_welcome')), 'Even malformed control packets stay out of the public view');
  noSecrets(state);
});

// Proves the worker's unread total (the toolbar badge input) from the real session: exactly 1 after the first check,
// because the fixture day holds one chat message and one group-control message and control messages must not
// count; a read mark on the peer takes it to 0; a closed session reports { count: 0, caughtUp: false }. The count is
// asserted as exactly 1 (not "at least"), so a total that counted the control message would fail.
test('headless session reports its unread total, drops it on read and reports closed after lock', async t => {
  const { session } = await opened(t);
  assert.deepEqual(session.unread(), { count: 1, caughtUp: true });
  await session.action('markRead', { fp: PEER });
  assert.deepEqual(session.unread(), { count: 0, caughtUp: true });
  session.close();
  assert.deepEqual(session.unread(), { count: 0, caughtUp: false });
});

test('headless actions reuse message/reaction/profile and contact operations without DOM', async t => {
  const { session, published, calls, unknown } = await opened(t);
  await session.action('messageSend', { fp: PEER, text: 'A new message' });
  assert.ok(published.flat().some(m => m.text === 'A new message'));
  const incoming = session.snapshot().messages.find(m => m.dir === 'in');
  await session.action('messageReact', { fp: PEER, seq: incoming.seq, emoji: '👍' });
  assert.ok(published.flat().some(m => m.text === buildReaction(messageHash(incoming, OWN), '👍', 'add')),
    'Existing reaction codec is used');
  await session.action('profileSave', { bio: 'Updated in background', location: 'Istanbul', website: 'https://example.test' });
  assert.equal(session.snapshot().ownProfile.bio, 'Updated in background');
  await session.action('contactAccept', { fp: REQUEST });
  assert.ok(calls.includes('nc_request_approve'));
  assert.ok(session.snapshot().contacts.some(c => c.fp === REQUEST));
  assert.equal(session.snapshot().requests.some(c => c.sender === REQUEST), false);
  noSecrets(session.snapshot());
  assert.deepEqual(unknown, []);
});

test('group keys and address secret remain behind the public session projection', async t => {
  const { session, calls, unknown } = await opened(t);
  const created = await session.action('groupCreate', { name: 'Fixture group', fps: [] });
  assert.equal(created.gid, GROUP_ID);
  assert.ok(calls.includes('nc_group_kp_new'));
  const group = session.snapshot().groups.find(g => g.gid === GROUP_ID);
  assert.equal(group.name, 'Fixture group');
  assert.equal(group.ready, true);
  noSecrets(session.snapshot());
  noSecrets(created);
  assert.deepEqual(unknown, []);
});

test('headless lock clears contacts/messages/profile and rejects all actions', async t => {
  const { session, calls } = await opened(t);
  session.close();
  const after = session.snapshot();
  assert.equal(after.ownFp, null);
  assert.deepEqual(after.contacts, []);
  assert.deepEqual(after.messages, []);
  assert.deepEqual(after.groups, []);
  assert.equal(after.ownProfile, null);
  assert.ok(calls.includes('nc_lock'));
  await assert.rejects(session.action('messageSend', { fp: PEER, text: 'after lock' }), /not open|locked/u);
  for (const name of ['constructor', '__proto__', 'unlock', 'historyKey', 'connectSync', 'groupRandom']) {
    await assert.rejects(session.action(name, {}));
  }
  noSecrets(after);
});

test('contact removal requires explicit confirmation from the requesting view', async t => {
  const { session } = await opened(t);
  for (const fields of [{ fp: PEER }, { fp: PEER, confirmed: false }, { fp: PEER, confirmed: 'true' }]) {
    await assert.rejects(session.action('contactRemove', fields), /confirm/i);
    assert.ok(session.snapshot().contacts.some(c => c.fp === PEER));
  }
  await session.action('contactRemove', { fp: PEER, confirmed: true });
  assert.equal(session.snapshot().contacts.some(c => c.fp === PEER), false);
  assert.ok(session.snapshot().messages.some(m => m.fp === PEER), 'Existing history is retained after local contact removal');
});

// ── the own records on the new network (docs/plans/approved/
// 2026-12-22-new-dht-kademlia.md 4.10, 7.3, 9.3) ─────────────────────────
// Proves the ORDER and the arguments of the native calls the page makes; what
// those calls do on the network is connect/tests/test_nc_fault_matrix.c.
test('own account: the chain name is read before the own profile, and only a name that was read allows "no end"', async t => {
  const named = await opened(t);
  const first = named.log.findIndex(c => c.name === 'nc_own_set'), read = named.log.findIndex(c => c.name === 'nc_profile_get');
  assert.ok(first >= 0 && first < read, 'core.ownSet comes before the first read of the own profile');
  assert.equal(named.log[first].args[0], 1, 'the name was read: a record may have no end');

  const unread = await opened(t, { nameOf: () => { throw new Error('fixture: the chain cannot be read'); } });
  for (const c of unread.log.filter(c => c.name === 'nc_own_set')) assert.equal(c.args[0], 0, 'an unread name counts as none');
  const none = await opened(t, { nameOf: () => ({ found: false, name: '', committedHeight: '10' }) });
  for (const c of none.log.filter(c => c.name === 'nc_own_set')) assert.equal(c.args[0], 0);
});

test('contact list: a contact of this device that a fetched list lacks is stored again, once per such list; a removed one is not', async t => {
  let list = [{ fp: PEER, salt: SALT }];
  const { session, log } = await opened(t, { over: { nc_contacts_get: () => ({ outcome: 'found', contacts: list, timestamp: '1', seq: '1793000000', end: '0' }) } });
  const added = () => log.filter(c => c.name === 'nc_contacts_add').map(c => JSON.parse(c.args[0]).map(e => e.fp));
  assert.deepEqual(added(), [], 'both sides have the same contacts: nothing is stored');

  list = [];                                      // an older version, without the contact
  await session.action('sync');
  assert.deepEqual(added(), [[PEER]], 'the contact is offered to the list again');
  assert.ok(session.snapshot().contacts.some(c => c.fp === PEER), 'and never leaves this device');

  list = [{ fp: PEER }];                          // there, but without the salt this device holds
  await session.action('sync');
  assert.equal(added().length, 2);
  list = [{ fp: PEER, salt: SALT }];
  await session.action('sync');
  assert.equal(added().length, 2, 'nothing more once the list has it');

  await session.action('contactRemove', { fp: PEER, confirmed: true });
  await session.action('sync');
  assert.equal(added().length, 2, 'a removed contact is neither brought back nor stored');
  assert.equal(session.snapshot().contacts.some(c => c.fp === PEER), false);
});

test('contact list: an unreadable list causes no store', async t => {
  let answer = { outcome: 'found', contacts: [{ fp: PEER, salt: SALT }], timestamp: '1', seq: '1', end: '0' };
  const { session, log } = await opened(t, { over: { nc_contacts_get: () => answer } });
  answer = { outcome: 'unreadable', why: 'unavailable', contacts: [] };
  await session.action('sync');
  assert.equal(log.filter(c => c.name === 'nc_contacts_add').length, 0);
});

// A second contact, known to this device only, is made by letting the first
// list read name two and the next one name none of them.
test('contact list: every contact of this device is given to the store, not only the missing one', async t => {
  const OTHER = '4d'.repeat(64);
  let list = [{ fp: PEER, salt: SALT }, { fp: OTHER, salt: SALT }];
  const { session, log } = await opened(t, { over: { nc_contacts_get: () => ({ outcome: 'found', contacts: list, timestamp: '1', seq: '1793000000', end: '0' }) } });
  list = [{ fp: PEER, salt: SALT }];              // OTHER is missing; PEER is there in this read
  await session.action('sync');
  const add = log.filter(c => c.name === 'nc_contacts_add');
  assert.equal(add.length, 1);
  assert.deepEqual(JSON.parse(add[0].args[0]).map(e => e.fp).sort(), [PEER, OTHER].sort(),
    'the module reads the list again: a version without PEER must not become the new list without PEER');
});

test('contact list: a list about to end is renewed by a device that has no contact', async t => {
  const soon = String(Math.floor(Date.now() / 1000) + 5 * 86400);
  const { log } = await opened(t, { over: { nc_contacts_get: () => ({ outcome: 'found', contacts: [], timestamp: '1', seq: '1793000000', end: soon }) } });
  const add = log.findIndex(c => c.name === 'nc_contacts_add');
  assert.ok(add >= 0, 'the list is stored again');
  assert.equal(log[add].args[0], '[]');
  assert.equal(log.slice(0, add).findLast(c => c.name === 'nc_own_set').args[2], 1, 'with the renewal flag');
});

test('own profile: the number just read is given to the module before a renewal, and the number just stored before the read back', async t => {
  const now = Math.floor(Date.now() / 1000), end = String(now + 5 * 86400), later = String(now + 29 * 86400);
  let stored = false;
  const { log } = await opened(t, { nameOf: () => ({ found: false, name: '', committedHeight: '10' }), over: {
    nc_profile_get: a => ({ outcome: 'found', why: 'none', record: '{}', profile: { fingerprint: a[0], name: '', bio: '', location: '', website: '', avatar_base64: '',
      has_mlkem: true, seq: stored ? '1793000050' : '1793000040', end: stored ? later : end } }),
    nc_profile_update: () => { stored = true; return { status: 'published', read: 'found', created: false, put_rc: 0, read_seq: '1793000040',
      put: { outcome: 'stored', stored_by: 8, asked: 8, reason: 'none', seq: '1793000050', end: later, retried: false } }; },
  } });
  const update = log.findIndex(c => c.name === 'nc_profile_update');
  assert.ok(update > 0, 'less than 10 days remain: the profile is renewed');
  const floorAt = i => log.slice(0, i).findLast(c => c.name === 'nc_own_set').args[1];
  assert.equal(floorAt(update), '1793000040', 'an older copy read inside the update is not a base');
  const back = log.findIndex((c, i) => i > update && c.name === 'nc_profile_get' && c.args[0] === OWN);
  assert.ok(back > update);
  assert.equal(floorAt(back), '1793000050', 'a copy older than the one just stored is not shown');
});

test('requests: a box that could not be read to its end keeps the known requests and is never "no new requests"', async t => {
  const SECOND = '5e'.repeat(64), later = String(Math.floor(Date.now() / 1000) + 86400);
  const one = { sender: REQUEST, salt: SALT, timestamp: '1793400001', expiry: later, message: 'Hello' };
  let answer = { outcome: 'unreadable', why: 'busy', requests: [] };
  const { session } = await opened(t, { over: { nc_requests_get: () => answer } });
  assert.equal(session.snapshot().requestsRead, 'unread');
  answer = { outcome: 'found', requests: [one] };
  await session.action('sync');
  assert.deepEqual([session.snapshot().requestsRead, session.snapshot().requests.map(r => r.sender)], ['read', [REQUEST]]);
  answer = { outcome: 'unreadable', why: 'timeout', requests: [] };
  await session.action('sync');
  assert.deepEqual([session.snapshot().requestsRead, session.snapshot().requests.map(r => r.sender)], ['unread', [REQUEST]], 'nothing disappears');
  answer = { outcome: 'unreadable', why: 'too_large', requests: [{ ...one, sender: SECOND }] };
  await session.action('sync');
  assert.deepEqual(session.snapshot().requests.map(r => r.sender), [REQUEST, SECOND], 'what the pages read held is added');
  await session.action('contactDecline', { fp: REQUEST });
  answer = { outcome: 'unreadable', why: 'timeout', requests: [] };
  await session.action('sync');
  assert.deepEqual(session.snapshot().requests.map(r => r.sender), [SECOND], 'a declined one is not brought back');
  answer = { outcome: 'empty', requests: [] };
  await session.action('sync');
  assert.deepEqual([session.snapshot().requestsRead, session.snapshot().requests], ['read', []]);
  assert.equal(requestsNote('read', 0), 'No new requests.');
  for (const [read, shown] of [['', 0], ['unread', 0], ['unread', 1]]) assert.doesNotMatch(requestsNote(read, shown), /No new requests|\d/);
});
