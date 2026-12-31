// Shared Connect session in a DOM-free host, as used by the MV3 worker.
// Real JS core adapter/state machine/action codecs; fake native exports and
// memory history. This proves host separation and public projection, NOT
// native crypto, live delivery, or IndexedDB durability. Node 22, no flags,
// network, credentials or files. Each test closes the session/timers.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMessagesSession } from '../src/connect/ui/messages.js';
import { buildReaction, buildTransfer, messageHash } from '../src/connect/ui/actions.js';
import { createCoinBook } from '../src/nodus/coin-proofs.js';
import { requestsNote } from '../src/connect/ui/text.js';
import { REQUEST_STATUS_TEXT } from '../src/connect/core.js';
import { sessionLog } from '../src/session-log.js';
import { NO_KEY_SEND_TEXT } from '../src/connect/ui/text.js';

const OWN = '1a'.repeat(64), PEER = '2b'.repeat(64), REQUEST = '3c'.repeat(64);
const SALT = 'd1'.repeat(32), GROUP_KEY = 'e2'.repeat(32), GROUP_ADDR = 'f3'.repeat(32), GROUP_ID = 'a4'.repeat(32);
const DIGEST = 'b5'.repeat(64), SECRET_FIELD = 'fixture-private-material-must-not-cross';
const PHRASE = 'public fixture words only';
const hex = text => Buffer.from(text).toString('hex');

// `over`: other answers for some of the native calls; `nameOf`: another chain
// name lookup. `fail`: per native call, a function (the arguments) returning
// the error text that call ends with (nc_error, return -1), or '' for none.
// `log`: every native call with its arguments, in order.
function fakeClient({ over = {}, nameOf, fail = {} } = {}) {
  const log = [], calls = [], published = [], unknown = [], heap = new Uint8Array(4096);
  let errorText = '';
  const today = String(Math.floor(Date.now() / 86400000));
  const profile = fp => ({ outcome: 'found', why: 'none', record: '{}', profile: {
    fingerprint: fp, name: '', claimed_name: '', avatar_base64: '', bio: 'Public fixture profile',
    location: '', website: '', has_mlkem: true, secret: SECRET_FIELD, seq: '1793000000', end: '0',
  } });
  let last, args = [], serial = Promise.resolve(), requestSalts = 10;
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
    nc_outbox_send: a => ({ day: today, alg: 3, count: String(JSON.parse(a[2]).length) }),
    // The three request writes answer with a status (core.js requestResult); an
    // answer without one is an error. Each request gets its own salt.
    nc_request_new: () => ({ status: 'sent', salt: String(++requestSalts).padStart(2, '0').repeat(32) }),
    nc_request_approve: () => ({ status: 'sent' }), nc_request_withdraw: () => ({ status: 'sent' }),
    nc_request_own: () => ({ outcome: 'found', why: 'none', format: 'new' }),
    nc_ack_send: () => ({}),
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
      calls.push(name);
      // synchronous, sets three fields and leaves the result of an operation that is still running alone (connect/nc_wasm.c nc_own_set)
      if (name === 'nc_own_set') return 0;
      last = name; args = values || [];
      if (name === 'nc_words_alloc' || name === 'nc_group_in_alloc') return 64;
      if (name === 'nc_lock' || name === 'nc_error_busy') return 0;
      if (!answers[name]) unknown.push(name);
      return 0;
    },
    async call(name, _types, values) {
      log.push({ name, args: values || [] });
      calls.push(name); last = name; args = values || [];
      if (!answers[name]) unknown.push(name);
      errorText = fail[name]?.(args) || '';
      if (errorText) return -1;
      if (name === 'nc_outbox_send') published.push(JSON.parse(args[2]));
      return 0;
    },
    str(name) { return name === 'nc_day_today' ? today : name === 'nc_result' ? JSON.stringify(answers[last]?.(args) || {}) : name === 'nc_error' ? errorText : ''; },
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

// The same client loses its connection and connects again (src/app.js connectAgain, extension background/nodus.js): Messages stays
// open, starts no round while there is no connection, and starts one when the client is ready again. Fails on the code before the
// change: the second `ready` of a client did nothing, the next round came with the 30-second timer.
test('the same client connected again: Messages stays open and checks at once', async t => {
  const f = await opened(t), rounds = () => f.calls.filter(name => name === 'nc_contacts_get').length;
  const before = rounds(), { ownFp } = f.session.snapshot();
  f.client.state = 'error'; f.session.walletExtension.nodusLeaving({ reason: 'The connection was lost.' });
  await f.session.action('sync', {});
  assert.equal(rounds(), before, 'no round without a connection'); assert.equal(f.session.snapshot().phase, 'open');
  f.client.state = 'ready'; f.session.ready({ client: f.client });
  await until(() => rounds() > before, () => JSON.stringify(f.session.snapshot()));
  assert.equal(f.session.snapshot().phase, 'open'); assert.equal(f.session.snapshot().ownFp, ownFp);
  assert.equal(f.calls.filter(name => name === 'nc_unlock').length, 1, 'not opened again');
});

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

// A name is proven against a block, which can take up to a minute. Proves on the real session: the PROOF of the own name, which never
// comes here, and a contact's lookup that never answers keep neither the opening nor the message check from finishing; and a wallet
// opened after a lock asks its names at once, although the names round of the closed one is still waiting. Fails on the code before
// the change (the opening waited for the own proof, the check stood behind the names, a lock did not end the round). Can falsely pass
// if no name were asked at all: the lists say who was asked.
test('a chain name that never comes keeps neither the messages nor the next wallet waiting', async t => {
  let asked = [], proofs = 0, answers = false;
  const nameOf = owner => { asked.push(owner); return answers || owner === OWN ? { found: true, name: owner === OWN ? 'fixtureowner' : 'fixturepeer', registeredHeight: '9', committedHeight: '10' } : new Promise(() => {}); };
  const f = fakeClient({ nameOf }), session = createMessagesSession();
  t.after(() => session.close());
  const start = async () => {
    f.client.state = 'identified'; f.client.serverFingerprint = () => 'e1'.repeat(64);
    f.client.verifier = { proofs: { proveNames: items => { proofs++; return answers ? Promise.resolve(items.map(() => ({ state: 'OWNED', height: 10 }))) : new Promise(() => {}); } }, isEntry: () => true, entryNode: () => true };
    await session.open({ client: f.client, phrase: PHRASE });
    f.client.state = 'ready'; session.ready({ client: f.client });
    await until(() => session.snapshot().caughtUp, () => JSON.stringify(session.snapshot()));
  };
  await start();
  assert.ok(session.snapshot().messages.some(m => m.text === 'Hello from the fixture peer'), 'the messages are here');
  assert.ok(asked.includes(OWN) && asked.includes(PEER) && proofs > 0, 'the names were asked and the own proof was started');
  assert.equal(session.snapshot().ownNameConfirmed, false, 'the own name is not confirmed without its proof');
  session.close(); answers = true; asked = [];
  await start();
  await until(() => session.snapshot().profiles.find(p => p.fp === PEER)?.chain === 'fixturepeer', () => JSON.stringify(session.snapshot().profiles));
  assert.ok(asked.includes(PEER));
  assert.equal(session.snapshot().ownNameConfirmed, true);
});

// A name only an entry node reports (no proof can be had) reaches the extension's window with its mark, so that it is not drawn with the
// verified look there; a proven one has no mark; a lock forgets the marks. Fails on the code before the change: the public state
// had no mark, and a lock kept the old ones. Stand-in proofs (test/nodus-proven-names.test.js holds the rules themselves).
test('the mark "reported by one node" goes with the name into the public state, and a lock forgets it', async t => {
  let proof = { unavailable: 'no-header' };
  const nameOf = owner => ({ found: true, name: owner === OWN ? 'fixtureowner' : 'fixturepeer', registeredHeight: '9', committedHeight: '10' });
  const f = fakeClient({ nameOf }), session = createMessagesSession();
  t.after(() => session.close());
  const verifier = () => ({ proofs: { proveNames: async items => items.map(() => proof) }, isEntry: () => true, entryNode: () => true });
  const start = async () => {
    f.client.state = 'identified'; f.client.verifier = verifier(); f.client.serverFingerprint = () => 'e1'.repeat(64);
    await session.open({ client: f.client, phrase: PHRASE });
    f.client.state = 'ready'; session.ready({ client: f.client });
    await until(() => session.snapshot().profiles.find(p => p.fp === PEER)?.chain === 'fixturepeer', () => JSON.stringify(session.snapshot().profiles));
    return session.snapshot().profiles.find(p => p.fp === PEER);
  };
  assert.equal((await start()).reported, true);
  session.close();
  proof = { state: 'OWNED', height: 10 };
  assert.equal((await start()).reported, false);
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
  await session.action('contactAccept', { fp: REQUEST, timestamp: '1793400001' });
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

// A list the module recognises as written with the old method (round-3 Kyber)
// comes back valid with no contacts and old_format true (connect/nc_core.h
// nc_contactlist_t); the module never opens it. The contacts of this device
// must be stored again, with their salts, and stop being offered once the
// answer is the new format.
// What it proves: the page offers every contact of this device when the
// answer carries old_format, and logs why. How it could pass falsely: the
// offer also follows from an empty list without the flag (the test before this
// one), so the flag's own effect is the log line; the stored arguments are what
// the module needs.
test('contact list: a list in the old format is not opened; the contacts of this device are stored again, with their salts', async t => {
  let answer = { outcome: 'found', contacts: [{ fp: PEER, salt: SALT }], old_format: false, timestamp: '1', seq: '1793000000', end: '0' };
  const { session, log } = await opened(t, { over: { nc_contacts_get: () => answer } });
  const added = () => log.filter(c => c.name === 'nc_contacts_add').map(c => JSON.parse(c.args[0]));
  assert.deepEqual(added(), [], 'a new-format list with the same contact: nothing is stored');

  answer = { outcome: 'found', contacts: [], old_format: true, timestamp: '0', seq: '1793000001', end: '1795000000' };
  await session.action('sync');
  assert.deepEqual(added(), [[{ fp: PEER, salt: SALT }]], 'the contact and its salt are offered to the store, which writes the new format');
  assert.ok(session.snapshot().contacts.some(c => c.fp === PEER), 'and the contact never leaves this device');
  assert.ok(sessionLog.entries('all').some(line => /list on the network is in the old format/u.test(line.text)), 'the log says why');

  answer = { outcome: 'found', contacts: [{ fp: PEER, salt: SALT }], old_format: false, timestamp: '2', seq: '1793000002', end: '1795000000' };
  await session.action('sync');
  assert.equal(added().length, 1, 'the new-format list has it: nothing more is stored');
});

// A person whose account has no ML-KEM-1024 key: there is no round-3 path, so
// the module sends nothing (connect/nc_outbox.c NC_ERR_NO_KEY, the words of
// connect/nc_wasm.c), the message stays on this device, unpublished, and the
// composer says why in plain words.
// What it proves: the page shows the module's words, keeps the message
// unpublished and does not treat it as sent. How it could pass falsely: the
// failure is the fake's (the module's own refusal is test_nc_wire O2 and
// test_nc_fault_matrix O4); a failure with other words is shown as the usual
// "Not sent yet" line, which the second half pins.
test('message to a person without an ML-KEM key: the page says why, the message stays unsent on this device', async t => {
  const { session, log } = await opened(t, { fail: { nc_outbox_send: () => NO_KEY_SEND_TEXT } });
  const before = log.filter(c => c.name === 'nc_outbox_send').length;
  await session.action('messageSend', { fp: PEER, text: 'Is anyone there?' });
  assert.ok(log.filter(c => c.name === 'nc_outbox_send').length > before, 'the module was asked');
  assert.equal(session.snapshot().feedback.sendStatus, NO_KEY_SEND_TEXT, 'the composer says why');
  assert.match(NO_KEY_SEND_TEXT, /open Nodus Connect once with a current version/u);
  const kept = session.snapshot().messages.find(m => m.dir === 'out' && m.text === 'Is anyone there?');
  assert.ok(kept, 'the message stays on this device');
  assert.notEqual(kept.published, true, 'and is not marked as sent');
});

test('message that failed for another reason: the usual "Not sent yet" line, not the no-key words', async t => {
  const { session } = await opened(t, { fail: { nc_outbox_send: () => 'Could not store this on the network right now.' } });
  await session.action('messageSend', { fp: PEER, text: 'Another failure' });
  assert.equal(session.snapshot().feedback.sendStatus, 'Not sent yet. It is tried again automatically.');
});

// The same person, on the other paths that send (an independent check of this
// change found them, 2026-12-31).
// What it proves: a refusal does not stop what this person wrote from being
// taken in in the same round (the acknowledgement is not covered: an unsaved
// wallet, as here, never sends one); a vault item answers why (and
// answers '' for any other failure, which the check repeats); a reaction says
// it in the composer line. How it could pass falsely: the incoming message must
// be NEW in the round that is refused, so it is added only after the refusal
// was seen once.
test('a person without an ML-KEM key: their own messages still arrive, a vault item and a reaction say why', async t => {
  let extra = [], refuse = NO_KEY_SEND_TEXT;
  const today = String(Math.floor(Date.now() / 86400000));
  const reads = a => ({ contacts: JSON.parse(a[0]).map(c => ({ ack: { outcome: 'empty' }, days: c.days.map(d => ({
    outcome: d.day === today && extra.length ? 'found' : 'empty', why: 'none', day: d.day, blob: d.day === today && extra.length ? 'b2'.repeat(32) : undefined,
    unchanged: false, dropped: '0', other: '0', messages: d.day === today ? extra : [] })) })) });
  const { session, calls } = await opened(t, { over: { nc_contact_reads: reads }, fail: { nc_outbox_send: () => refuse } });
  await session.action('messageSend', { fp: PEER, text: 'You cannot get this' });
  assert.equal(session.snapshot().feedback.sendStatus, NO_KEY_SEND_TEXT);

  extra = [{ seq: '21', sender_ts: '1793400021', text_hex: hex('But I can write to you'), kind: 'chat' }];
  const sends = calls.filter(name => name === 'nc_outbox_send').length;
  await session.action('sync');
  assert.ok(calls.filter(name => name === 'nc_outbox_send').length > sends, 'the round tried to send and was refused');
  assert.ok(session.snapshot().messages.some(m => m.dir === 'in' && m.text === 'But I can write to you'), 'what they wrote is there');

  assert.equal(await session.action('vaultSend', { fp: PEER, text: 'an item for a vault' }), NO_KEY_SEND_TEXT, 'the vault screen gets the reason');
  await session.action('messageSend', { fp: PEER, text: 'x' });
  const theirs = session.snapshot().messages.find(m => m.dir === 'in' && m.text === 'But I can write to you');
  refuse = 'Could not store this on the network right now.';
  assert.equal(await session.action('vaultSend', { fp: PEER, text: 'another item' }), '', 'any other failure is repeated by the check');
  await session.action('messageSend', { fp: PEER, text: 'y' });
  assert.notEqual(session.snapshot().feedback.sendStatus, NO_KEY_SEND_TEXT);
  refuse = NO_KEY_SEND_TEXT;
  await session.action('messageReact', { fp: PEER, seq: theirs.seq, dir: 'in', emoji: '👍' });
  assert.equal(session.snapshot().feedback.sendStatus, NO_KEY_SEND_TEXT, 'a reaction says it too');
  refuse = 'Could not store this on the network right now.';
  await session.action('messageSend', { fp: PEER, text: 'z' });
  assert.notEqual(session.snapshot().feedback.sendStatus, NO_KEY_SEND_TEXT);
  refuse = NO_KEY_SEND_TEXT;
  const mine = session.snapshot().messages.find(m => m.dir === 'out' && m.text === 'z');
  await session.action('messageDelete', { fp: PEER, seq: mine.seq, everyone: true });
  assert.equal(session.snapshot().feedback.sendStatus, NO_KEY_SEND_TEXT, 'a deletion for everyone does not claim that their app hides it');
});

// What it proves: the profile held here is read again when it has no ML-KEM
// key, so a person who publishes one gets the waiting messages from the next
// round on, with nothing to press. How it could pass falsely: the module's
// refusal is the fake's, tied to whether the profile was read again since the
// key was published, as the module's own cache is.
test('a person who publishes an ML-KEM key later gets the waiting message on the next round', async t => {
  let published = false, loaded = false;
  const { session, published: sent } = await opened(t, { over: {
    nc_profile_get: a => { if (a[0] === PEER && published) loaded = true; return { outcome: 'found', why: 'none', record: '{}', profile: { fingerprint: a[0], name: '', claimed_name: '', avatar_base64: '', bio: '', location: '', website: '', has_mlkem: a[0] !== PEER || published, seq: '1793000000', end: '0' } }; },
  }, fail: { nc_outbox_send: () => loaded ? '' : NO_KEY_SEND_TEXT } });
  await session.action('messageSend', { fp: PEER, text: 'Waiting for you' });
  assert.equal(sent.length, 0, 'nothing went out');
  await session.action('sync');
  assert.equal(sent.length, 0, 'and nothing goes out while there is no key');
  published = true;
  await session.action('sync');
  assert.equal(sent.length, 1, 'the next round sends it');
  assert.ok(session.snapshot().messages.some(m => m.dir === 'out' && m.text === 'Waiting for you'));
});

// What it proves: a store that failed over an old-format list is tried again on
// the next round, and only until it worked. How it could pass falsely: every
// round reads the list again, so the repeat follows from the list that still
// lacks the contact, whatever this device noted about it.
test('contact list: over a list in the old format a store that fails is tried again', async t => {
  let answer = { outcome: 'found', contacts: [{ fp: PEER, salt: SALT }], old_format: false, timestamp: '1', seq: '1793000000', end: '0' }, failures = 1;
  const { session, calls } = await opened(t, { over: { nc_contacts_get: () => answer },
    fail: { nc_contacts_add: () => failures-- > 0 ? 'The network did not answer.' : '' } });
  const adds = () => calls.filter(name => name === 'nc_contacts_add').length;
  answer = { outcome: 'found', contacts: [], old_format: true, timestamp: '0', seq: '1793000001', end: '1795000000' };
  await session.action('sync');
  assert.equal(adds(), 1);
  await session.action('sync');
  assert.equal(adds(), 2, 'tried again after the failure');
  answer = { outcome: 'found', contacts: [{ fp: PEER, salt: SALT }], old_format: false, timestamp: '2', seq: '1793000002', end: '1795000000' };
  await session.action('sync');
  assert.equal(adds(), 2, 'and not once more when the list has it');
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

// ── contact request privacy (plan 2026-12-23-contact-request-privacy.md, T-9, T-16) ──
// Real page logic (messages.js, core.js) over a fake module that answers each
// request write with the status the test names. This proves what the page does with
// each status and with the new fields; NOT what the real module answers
// (connect/tests, browser-connect-node.js), nor the packaged window.
const NEWBIE = '6f'.repeat(64), OFFERED = '9a'.repeat(32);
const requestFrom = (sender, extra = {}) => ({ sender, salt: SALT, timestamp: '1793400001', expiry: String(Math.floor(Date.now() / 1000) + 86400), message: 'Hello', answers: null, acceptance: false, ...extra });

test('requests: a send that did not end "sent" shows its own text and keeps nothing pending (D-3)', async t => {
  let status = 'sent';
  const { session } = await opened(t, { over: { nc_request_new: () => status === 'sent' ? { status, salt: '12'.repeat(32) } : { status } } });
  for (const bad of ['no_key', 'unreadable', 'busy', 'clock', 'not_sent', 'not_confirmed']) {
    status = bad;
    await assert.rejects(session.action('contactAdd', { input: NEWBIE, note: 'typed' }), error => error.message === REQUEST_STATUS_TEXT[bad], bad);
    assert.equal(session.snapshot().feedback.addStatus, REQUEST_STATUS_TEXT[bad], `${bad}: the screen says it`);
    assert.deepEqual(session.snapshot().outgoing, [], `${bad}: nothing is pending`);
  }
  status = 'sent';
  assert.deepEqual(await session.action('contactAdd', { input: NEWBIE, note: 'typed' }), { sent: true });
  assert.deepEqual(session.snapshot().outgoing.map(o => [o.fp, o.ready, o.oldFormat]), [[NEWBIE, true, false]]);
});

test('requests: an acceptance names the request it answers, and each status takes the "accepting" mark back or leaves it (4.4)', async t => {
  let answer = { status: 'sent' };
  const { session, log } = await opened(t, { over: { nc_request_approve: () => answer } });
  const row = () => session.snapshot().requests.find(r => r.sender === REQUEST);
  // [answer, the mark stays (the row offers Retry)]; one request, pressed again after each answer
  // (so the cases are a sequence: a mark made by "busy from the store" is still there for the next)
  for (const [bad, retry] of [[{ status: 'no_key', stage: 'key' }, false], [{ status: 'unreadable', stage: 'key' }, false], [{ status: 'busy', stage: 'key' }, false],
    [{ status: 'clock', stage: 'store' }, false], [{ status: 'not_sent', stage: 'store' }, false],
    [{ status: 'busy', stage: 'store' }, true], [{ status: 'not_confirmed', stage: 'store' }, true],
    // The mark of the earlier, uncertain attempt is not this attempt's to take back
    [{ status: 'no_key', stage: 'key' }, true]]) {
    answer = bad;
    await assert.rejects(session.action('contactAccept', { fp: REQUEST, timestamp: '1793400001' }), error => error.message === REQUEST_STATUS_TEXT[bad.status], `${bad.status}/${bad.stage}`);
    assert.ok(row(), `${bad.status}/${bad.stage}: the request stays in the list`);
    assert.equal(row().retry, retry, `${bad.status}/${bad.stage}: the mark is ${retry ? 'kept' : 'taken back'}`);
    assert.equal(session.snapshot().contacts.some(c => c.fp === REQUEST), false);
  }
  answer = { status: 'sent' };
  await session.action('contactAccept', { fp: REQUEST, timestamp: '1793400001' });
  assert.equal(row(), undefined, 'answered');
  assert.ok(session.snapshot().contacts.some(c => c.fp === REQUEST));
  for (const call of log.filter(c => c.name === 'nc_request_approve')) assert.deepEqual(call.args, [REQUEST, SALT, SALT], 'the salt of the pair, then the salt of the request it answers');
});

test('requests: a reconnect carries the contact\'s own salt and names the offered salt (D-4)', async t => {
  const { session, log } = await opened(t, { over: { nc_requests_get: () => ({ outcome: 'found', requests: [requestFrom(PEER, { salt: OFFERED, message: 'Hi again' })] }) } });
  await session.action('contactAccept', { fp: PEER, timestamp: '1793400001' });
  assert.deepEqual(log.find(c => c.name === 'nc_request_approve').args, [PEER, SALT, OFFERED], 'the stored salt of the contact, the salt this request offered');
});

test('requests: the window sends the time of the request it shows; another one held now is refused and nothing is sent (4.4 rule 5)', async t => {
  const { session, calls } = await opened(t);
  await assert.rejects(session.action('contactAccept', { fp: REQUEST, timestamp: '1793400000' }), /no longer waiting/);
  await assert.rejects(session.action('contactAccept', { fp: REQUEST, timestamp: 1793400002 }), /no longer waiting/);
  // A missing time is refused the same way (4.4 rule 5): no field, null, empty, a non-scalar.
  for (const fields of [{ fp: REQUEST }, { fp: REQUEST, timestamp: null }, { fp: REQUEST, timestamp: undefined }, { fp: REQUEST, timestamp: {} }, { fp: REQUEST, timestamp: [] }]) {
    await assert.rejects(session.action('contactAccept', fields), /no longer waiting/, JSON.stringify(fields));
  }
  await assert.rejects(session.action('contactAccept', { fp: REQUEST, timestamp: '' }), /no longer waiting/);
  assert.equal(calls.includes('nc_request_approve'), false, 'refused before anything is sent');
  await session.action('contactAccept', { fp: REQUEST, timestamp: '1793400001' });
  assert.ok(calls.includes('nc_request_approve'), 'the request that is held is answered');
});

test('requests: the public snapshot carries no salt and no answered salt, only a yes or no for old-format entries', async t => {
  const answered = 'c4'.repeat(32);
  const { session } = await opened(t, { over: { nc_requests_get: () => ({ outcome: 'found', requests: [requestFrom(REQUEST, { salt: OFFERED }),
    requestFrom('4e'.repeat(64), { acceptance: true, message: 'Contact request accepted', salt: answered, answers: answered })], old_format: ['7a'.repeat(64)] }) } });
  const snap = session.snapshot();
  assert.equal(snap.requests.length, 2);
  for (const request of snap.requests) for (const key of ['salt', 'answers']) assert.equal(key in request, false, `no ${key} in a request`);
  const text = JSON.stringify(snap);
  for (const secret of [OFFERED, answered, '7a'.repeat(64)]) assert.equal(text.includes(secret), false, 'neither a salt nor an old-format writer crosses');
  assert.equal(snap.oldFormatRequests, true);
  assert.equal(typeof snap.oldFormatRequests, 'boolean');
  noSecrets(snap);
});

test('requests: the sentence about older-version requests: once, only for unknown writers, kept while the box is read in steps (4.7)', async t => {
  const W = '7a'.repeat(64), W2 = '7b'.repeat(64), CURSOR = '8b'.repeat(64);
  let answer = { outcome: 'found', requests: [], old_format: [], next: null };
  const { session } = await opened(t, { over: { nc_requests_get: () => answer } });
  const shown = () => session.snapshot().oldFormatRequests;
  assert.equal(shown(), false, 'nothing in the box');
  answer = { outcome: 'found', requests: [], old_format: [W, W2], next: null };
  await session.action('sync'); assert.equal(shown(), true, 'two unknown writers: yes (one sentence)');
  answer = { outcome: 'found', requests: [], old_format: [PEER], next: null };
  await session.action('sync'); assert.equal(shown(), false, 'a contact\'s entry (an acceptance of a finished pair) raises nothing');
  // A box cut short: the sentence is not withdrawn before the end of the box is read.
  answer = { outcome: 'unreadable', why: 'timeout', requests: [], old_format: [W], next: CURSOR };
  await session.action('sync'); assert.equal(shown(), true, 'a step that found one');
  answer = { outcome: 'unreadable', why: 'timeout', requests: [], old_format: [], next: CURSOR };
  await session.action('sync'); assert.equal(shown(), true, 'a later step that found none keeps it while the scan is open');
  answer = { outcome: 'found', requests: [], old_format: [], next: null };
  await session.action('sync'); assert.equal(shown(), true, 'the end of the box: the entry was in the scan, so it is still there');
  await session.action('sync'); assert.equal(shown(), false, 'a whole new scan without it: gone');
  // A writer that becomes a person with a pending request of ours is known.
  answer = { outcome: 'found', requests: [], old_format: [NEWBIE], next: null };
  await session.action('sync'); assert.equal(shown(), true);
  await session.action('contactAdd', { input: NEWBIE });
  assert.equal(shown(), false, 'a pending request of ours to that person: known');
  // A declined sender is known too: it is not "an unknown writer" any more.
  answer = { outcome: 'found', requests: [requestFrom(REQUEST)], old_format: [], next: null };
  await session.action('sync');
  await session.action('contactDecline', { fp: REQUEST });
  answer = { outcome: 'found', requests: [], old_format: [REQUEST], next: null };
  await session.action('sync'); assert.equal(shown(), false, 'a declined person\'s old-format entry raises nothing');
  answer = { outcome: 'found', requests: [], old_format: [REQUEST, W], next: null };
  await session.action('sync'); assert.equal(shown(), true, 'while an unknown writer is still enough');
});

test('requests: an old-format entry is never listed as a request', async t => {
  const { session } = await opened(t, { over: { nc_requests_get: () => ({ outcome: 'found', requests: [], old_format: ['7a'.repeat(64)], next: null }) } });
  assert.deepEqual(session.snapshot().requests, [], 'an old-format entry is not shown as a request');
  assert.equal(session.snapshot().oldFormatRequests, true);
});

// Proves what the page does with the two answers of the salt step that carry no salt (plan 4.8), from the real session
// with a fake module: "wait" (the record could not be read) keeps the salt this device holds, the contact's messages
// are read with it in the same round, and the step is asked again in the next one; "none" (no salt on either side) is
// not asked again and is no failure; and a request accepted from a contact without a salt says so in its own words
// while the step waits, with nothing sent. Breaks: messages.js startContactCheck: `return false` when the status is
// "wait"; leave out `saltChecked.add(fp)`; in accept leave out `result.status === 'wait' || !result.salt`;
// after the step throw an Error when `result.choice` is "none" (both of the first two). Falsely: a
// module that fails instead of answering "wait" (that is test/connect-memory-wasm.test.js, third test).
const WAIT = { status: 'wait', outcome: 'unreadable', why: 'busy', wrong_pair: '0', old_packets: '0', choice: 'none', salt: null };
const count = (calls, name) => calls.filter(x => x === name).length;

test('salt step: "wait" keeps the held salt, the contact is read with it and asked again in the next round', async t => {
  const { session, calls, log } = await opened(t, { over: { nc_salt_reconcile: () => WAIT } });
  assert.ok(session.snapshot().messages.some(m => m.text === 'Hello from the fixture peer'), 'the messages are read');
  const read = log.filter(x => x.name === 'nc_contact_reads').flatMap(x => JSON.parse(x.args[0]));
  assert.ok(read.length > 0 && read.every(c => c.fp === PEER && c.salt === SALT), 'with the salt this device holds');
  const before = count(calls, 'nc_salt_reconcile');
  await session.action('sync');
  assert.equal(count(calls, 'nc_salt_reconcile'), before + 1, 'asked again');
  assert.doesNotMatch(session.snapshot().feedback.sync, /could not be checked/, 'waiting is no failure of the contact');
});

test('salt step: "none" is an answer: not asked again, no read without a salt', async t => {
  const { session, calls } = await opened(t, { over: {
    nc_contacts_get: () => ({ outcome: 'found', contacts: [{ fp: PEER, salt: null }], timestamp: '1', seq: '1793000000', end: '0' }),
    nc_salt_reconcile: () => ({ ...WAIT, status: 'nothing_to_write', outcome: 'empty', why: 'none' }),
  } });
  assert.equal(count(calls, 'nc_salt_reconcile'), 1);
  assert.match(session.snapshot().feedback.sync, /^Last checked /, 'the round in which it was asked has ended');
  assert.doesNotMatch(session.snapshot().feedback.sync, /could not be checked/, 'and "none" is no failure of the contact');
  await session.action('sync');
  assert.equal(count(calls, 'nc_salt_reconcile'), 1, 'not asked again in this session');
  assert.equal(count(calls, 'nc_contact_reads'), 0, 'nothing is read without a salt');
});

test('salt step: accepting a request of a contact without a salt says that the salt could not be read, and sends nothing', async t => {
  const { session, calls } = await opened(t, { over: {
    nc_contacts_get: () => ({ outcome: 'found', contacts: [{ fp: PEER, salt: null }], timestamp: '1', seq: '1793000000', end: '0' }),
    nc_requests_get: () => ({ requests: [{ sender: PEER, salt: SALT, timestamp: '1793400001', message: 'Hello again' }] }),
    nc_salt_reconcile: () => WAIT,
  } });
  await session.action('contactAccept', { fp: PEER, timestamp: '1793400001' });
  assert.match(session.snapshot().feedback.requestsStatus, /established messaging salt could not be read/);
  assert.equal(count(calls, 'nc_request_approve'), 0);
});

// A received payment card and the node that says it was paid (plan 2026-12-29-wallet-node-list section 9, 6.8 use 2). The wallet holds
// an OLD coin of the card's amount. Proves on the real session: a learned node that names a payment with an early block does not get the
// card "Received"; an entry node that does not know it leaves it "checking"; one that names it makes it "Received" with ITS block; one
// that cannot be reached decides nothing; at an entry node nothing is asked twice. Fails on the code before the change (the learned
// node's row was enough). Stand-ins: the coin book is filled by the test, the client's `entry` option is the fixture's (the real one:
// test/nodus-entry-questions.test.js). Can falsely pass if no card were read: the first assertion of each case names its state.
test('a received card needs the entry node\'s history besides a proven coin', async t => {
  const WIRE = '5e'.repeat(64), COIN = '6f'.repeat(64), ZERO = '0'.repeat(128), MAIN = 'e1'.repeat(64);
  const row = h => ({ kind: 'spend_in', wire: WIRE, peer: PEER, token: ZERO, amount: '150000000', h: String(h), i: '0', q: '0' });
  const card = buildTransfer({ amount: '1.5', wire: WIRE, to: OWN });
  const run = async ({ atEntry = false, entry }) => {
    const book = createCoinBook(), asked = [];
    book.prove(COIN, { amount: '150000000', tokenId: ZERO, txHash: '70'.repeat(64), outputIndex: 0, unlockBlock: '0' }, 50);
    const today = String(Math.floor(Date.now() / 86400000));
    const f = fakeClient({ over: { nc_contact_reads: a => ({ contacts: JSON.parse(a[0]).map(c => ({ ack: { outcome: 'empty' }, days: c.days.map(d => ({ outcome: d.day === today ? 'found' : 'empty', why: 'none', day: d.day,
      blob: d.day === today ? 'a1'.repeat(32) : undefined, unchanged: false, dropped: '0', other: '0', messages: d.day === today ? [{ seq: '7', sender_ts: '1793400000', text_hex: hex(card), kind: 'transfer' }] : [] })) })) }) } });
    Object.assign(f.client, { historyReadable: true, proofable: true, serverFingerprint: () => MAIN,
      list: async () => ({ coins: [], truncated: false, tip: '100' }),
      addrHistory: async (page, options) => { asked.push(options?.entry === true ? 'entry' : 'main'); return { enabled: true, entries: options?.entry === true ? entry() : [row(atEntry ? 40 : 10)] }; },
      verifier: { proofs: { book, proveNames: async items => items.map(() => ({ unavailable: 'no-header' })), proveCoins: async () => ({ checking: [] }) }, isEntry: () => atEntry, entryNode: () => atEntry } });
    const session = createMessagesSession(); t.after(() => session.close());
    await session.open({ client: f.client, phrase: PHRASE }); f.client.state = 'ready'; session.ready({ client: f.client });
    const verdict = () => { const s = session.snapshot(); return s.messages.find(m => m.kind === 'transfer')?.verdict ?? s.transferVerdicts?.[0]?.[1]; };
    await until(() => verdict() !== undefined, () => JSON.stringify([asked, session.snapshot().messages, session.snapshot().transferVerdicts]));
    const out = { verdict: verdict(), asked }; session.close(); return out;
  };
  const refused = await run({ entry: () => [] });
  assert.equal(refused.verdict.state, 'checking', 'the learned node\'s word alone'); assert.deepEqual(refused.asked, ['main', 'entry']);
  assert.equal((await run({ entry: () => [row(51)] })).verdict.state, 'checking', 'the payment is real but later than this coin: another coin must be proven');
  assert.equal((await run({ entry: () => { throw new Error('no entry node'); } })).verdict.state, 'checking', 'nobody could be asked');
  const named = await run({ entry: () => [row(45)] });
  assert.equal(named.verdict.state, 'confirmed'); assert.equal(named.verdict.height, '45', 'the entry node\'s block');
  const direct = await run({ atEntry: true, entry: () => assert.fail('asked twice') });
  assert.equal(direct.verdict.state, 'confirmed'); assert.deepEqual(direct.asked, ['main']);
});
