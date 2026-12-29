// LOCAL FIRST — src/connect/core.js's split between the calls that need only
// the identity (run on the wallet's IDENTIFIED client: nodus.connectLocal)
// and the calls that reach the network (nodus.connect, 'ready' only).
// Against a fake wallet client that records which slot each export used:
// proves the JS routing and the constructor gate, nothing about the module
// (connect/nc_wasm.c refuses a network call before the connect on its own,
// session_ok).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodusConnectCore, REQUEST_STATUS_TEXT } from '../src/connect/core.js';

const FP = 'ab'.repeat(64), OTHER = 'cd'.repeat(64);

function fakeNodus() {
  const calls = [], heap = new Uint8Array(4096);
  let last;
  const results = {
    nc_unlock: { fingerprint: FP, fresh: false },
    nc_profile_load: { profile: { fingerprint: OTHER } },
    nc_hist_key: {},
    nc_profile_get: { outcome: 'empty', why: 'none' }
  };
  const api = route => ({
    num: name => { calls.push(`${route}:${name}`); last = name; return name === 'nc_words_alloc' ? 64 : 0; },
    call: async name => { calls.push(`${route}:${name}`); last = name; return 0; },
    str: name => (name === 'nc_result' ? JSON.stringify(results[last] ?? {}) : ''),
    heap: () => heap
  });
  const nodus = {
    state: 'identified',
    fingerprint: FP,
    localConnectable: true,
    connect: async run => { if (nodus.state !== 'ready') throw new Error('Nodus connection is not ready.'); return run(api('net')); },
    connectLocal: async run => run(api('local')),
    connectSync: run => run(api('sync'))
  };
  return { nodus, calls, heap };
}

test('core: unlock, kept profiles and the history key run on the identified client; network reads wait for ready', async () => {
  const { nodus, calls, heap } = fakeNodus();
  const core = createNodusConnectCore({ nodus });
  const words = new TextEncoder().encode('alpha beta gamma');
  assert.deepEqual(await core.unlock({ words }), { fingerprint: FP, fresh: false });
  assert.ok(words.every(b => b === 0), 'the JS copy of the words is zeroed');
  assert.equal(new TextDecoder().decode(heap.subarray(64, 64 + 16)), 'alpha beta gamma', 'the words reached the module buffer');
  assert.equal(core.state, 'ready');
  assert.deepEqual((await core.profileLoad(OTHER, '{"kept":1}', '')).profile, { fingerprint: OTHER });
  await core.historyKey('00'.repeat(16));
  // The network is not there yet: refused by the wallet client, nothing ran.
  await assert.rejects(core.profileGet(OTHER), /not ready/);
  assert.deepEqual(calls, ['local:nc_words_alloc', 'local:nc_unlock', 'local:nc_profile_load', 'local:nc_hist_key']);
  nodus.state = 'ready';
  assert.equal((await core.profileGet(OTHER)).outcome, 'empty');
  assert.equal(calls.at(-1), 'net:nc_profile_get');
  core.lock();
  assert.equal(calls.at(-1), 'sync:nc_lock');
  await assert.rejects(core.historyKey('00'.repeat(16)), /not connected|locked/);
});

test('core: refuses a wallet client that is not identified, or one without the local slot', () => {
  const base = { connect() {}, connectLocal() {}, connectSync() {} };
  assert.throws(() => createNodusConnectCore({ nodus: { ...base, localConnectable: false } }), /not open/);
  const { connectLocal, ...noLocal } = base;
  assert.equal(typeof connectLocal, 'function');
  assert.throws(() => createNodusConnectCore({ nodus: { ...noLocal, localConnectable: true } }), /not available/);
});

// outboxFetchDays (web 0.1.73): ONE network export (nc_outbox_get_days) for
// all of a contact's day buckets, handed the days and skip hashes in order;
// each day of its answer is mapped exactly as outboxFetchDay maps
// nc_outbox_get's. Against a fake module that echoes a fixed answer —
// proves the JS argument shape, the mapping and the refusals, nothing
// about the module's reads (connect/nc_read.c nc_read_owner_many).
function fakeDaysNodus(answers) {
  const calls = [];
  let last;
  const api = {
    num: name => { calls.push({ name }); last = name; return name === 'nc_words_alloc' ? 64 : 0; },
    call: async (name, types, args) => { calls.push({ name, types, args }); last = name; return 0; },
    str: name => (name === 'nc_result' ? JSON.stringify(answers[last] ?? {}) : ''),
    heap: () => new Uint8Array(4096)
  };
  const nodus = {
    state: 'ready',
    fingerprint: FP,
    localConnectable: true,
    connect: async run => run(api),
    connectLocal: async run => run(api),
    connectSync: run => run(api)
  };
  return { nodus, calls };
}

const SALT = '11'.repeat(32), BLOB = '22'.repeat(32);
const dayAnswer = (day, extra = {}) => ({ outcome: 'empty', why: 'none', day, unchanged: false, dropped: '0', other: '0', messages: [], ...extra });

test('core: outboxFetchDays sends every day in one call and maps each answer as outboxFetchDay does', async () => {
  const hello = Buffer.from('hello').toString('hex');
  const one = dayAnswer('20368', { outcome: 'found', blob: BLOB, messages: [{ seq: '7', sender_ts: '1700000000', text_hex: hello }] });
  const { nodus, calls } = fakeDaysNodus({
    nc_unlock: { fingerprint: FP, fresh: false },
    nc_outbox_get_days: { days: [dayAnswer('20367'), one, dayAnswer('20369', { outcome: 'unreadable', why: 'timeout' })] },
    nc_outbox_get: one
  });
  const core = createNodusConnectCore({ nodus });
  await core.unlock({ words: new TextEncoder().encode('alpha beta gamma') });
  const r = await core.outboxFetchDays(OTHER, SALT, [{ day: '20367' }, { day: '20368', skipBlob: BLOB }, { day: 20369, skipBlob: '' }]);
  const sent = calls.filter(c => c.name === 'nc_outbox_get_days');
  assert.equal(sent.length, 1, 'one export for every day');
  assert.deepEqual(sent[0].args.slice(0, 2), [OTHER, SALT]);
  assert.deepEqual(JSON.parse(sent[0].args[2]), [{ day: '20367', skip: '' }, { day: '20368', skip: BLOB }, { day: '20369', skip: '' }]);
  assert.ok(Array.isArray(r.days) && r.days.length === 3);
  assert.deepEqual(r.days.map(d => d.day), ['20367', '20368', '20369'], 'the order asked');
  // kind (web 0.1.89): an answer without one is chat text
  assert.deepEqual(r.days[1].messages, [{ seq: '7', senderTs: '1700000000', text: 'hello', kind: 'chat' }]);
  assert.equal(r.days[2].outcome, 'unreadable');
  assert.equal(r.days[2].why, 'timeout');
  // The same answer through the single call maps to the same object.
  const single = await core.outboxFetchDay(OTHER, SALT, '20368', BLOB);
  const { generation, requestId, ...singleDay } = single;
  assert.equal(typeof generation, 'number');
  assert.equal(typeof requestId, 'number');
  assert.deepEqual(r.days[1], singleDay);
});

// contactReads (web 0.1.74): ONE network export (nc_contact_reads) for the
// ACK and the day buckets of up to 4 contacts; per contact the ack answer
// passes through as ackGet returns it and each day is mapped exactly as
// outboxFetchDays maps it; a per-contact { error } stays that contact's.
// Against the same fake module — proves the JS argument shape, the mapping
// and the refusals, nothing about the module's reads.
test('core: contactReads sends every contact in one call; ack as ackGet, days as outboxFetchDays, an error stays its contact\'s', async () => {
  const hello = Buffer.from('hello').toString('hex');
  const THIRD = 'ef'.repeat(64), SALT2 = '33'.repeat(32);
  const one = dayAnswer('20368', { outcome: 'found', blob: BLOB, messages: [{ seq: '7', sender_ts: '1700000000', text_hex: hello }] });
  const ackFound = { outcome: 'found', why: 'none', ack_ts: '1700000001' };
  const ackEmpty = { outcome: 'empty', why: 'none', ack_ts: null };
  const { nodus, calls } = fakeDaysNodus({
    nc_unlock: { fingerprint: FP, fresh: false },
    nc_contact_reads: { contacts: [
      { ack: ackFound, days: [dayAnswer('20367'), one] },
      { error: 'Load this contact\'s profile first.' },
      { ack: ackEmpty, days: [dayAnswer('20369', { outcome: 'unreadable', why: 'timeout' })] }
    ] },
    nc_outbox_get_days: { days: [dayAnswer('20367'), one] },
    nc_ack_get: ackFound
  });
  const core = createNodusConnectCore({ nodus });
  await core.unlock({ words: new TextEncoder().encode('alpha beta gamma') });
  const r = await core.contactReads([
    { fp: OTHER, salt: SALT, days: [{ day: '20367' }, { day: '20368', skipBlob: BLOB }] },
    { fp: THIRD, salt: SALT2, days: [{ day: 20368 }] },
    { fp: FP, salt: SALT, days: [{ day: '20369', skipBlob: '' }] }
  ]);
  const sent = calls.filter(c => c.name === 'nc_contact_reads');
  assert.equal(sent.length, 1, 'one export for every contact');
  assert.deepEqual(sent[0].types, ['string']);
  assert.deepEqual(JSON.parse(sent[0].args[0]), [
    { fp: OTHER, salt: SALT, days: [{ day: '20367', skip: '' }, { day: '20368', skip: BLOB }] },
    { fp: THIRD, salt: SALT2, days: [{ day: '20368', skip: '' }] },
    { fp: FP, salt: SALT, days: [{ day: '20369', skip: '' }] }
  ]);
  assert.equal(r.contacts.length, 3);
  assert.deepEqual(r.contacts[1], { error: 'Load this contact\'s profile first.' });
  assert.deepEqual(r.contacts[2].ack, ackEmpty);
  assert.equal(r.contacts[2].days[0].why, 'timeout');
  // The same answers through the single calls map to the same objects.
  const { generation: g1, requestId: q1, ...ack } = await core.ackGet(OTHER, SALT);
  assert.deepEqual(r.contacts[0].ack, ack);
  const { generation: g2, requestId: q2, ...days } = await core.outboxFetchDays(OTHER, SALT, [{ day: '20367' }, { day: '20368', skipBlob: BLOB }]);
  assert.deepEqual({ days: r.contacts[0].days }, days);
  assert.deepEqual(r.contacts[0].days[1].messages, [{ seq: '7', senderTs: '1700000000', text: 'hello', kind: 'chat' }]);
  for (const v of [g1, q1, g2, q2]) assert.equal(typeof v, 'number');
});

test('core: contactReads refuses a bad contact list before the module, and an answer of the wrong shape', async () => {
  const answers = { nc_unlock: { fingerprint: FP, fresh: false }, nc_contact_reads: { contacts: [{ ack: { outcome: 'empty', why: 'none', ack_ts: null }, days: [dayAnswer('1')] }] } };
  const { nodus, calls } = fakeDaysNodus(answers);
  const core = createNodusConnectCore({ nodus });
  await core.unlock({ words: new TextEncoder().encode('alpha beta gamma') });
  const ok = { fp: OTHER, salt: SALT, days: [{ day: '1' }] };
  const nine = Array.from({ length: 9 }, (_, i) => ({ day: String(i) }));
  await assert.rejects(core.contactReads([]), /contact list/);
  await assert.rejects(core.contactReads([ok, ok, ok, ok, ok]), /contact list/, 'at most 4 contacts');
  await assert.rejects(core.contactReads('x'), /contact list/);
  await assert.rejects(core.contactReads([{ ...ok, fp: 'nope' }]), /Invalid Nodus address/);
  await assert.rejects(core.contactReads([{ ...ok, salt: '' }]), /Invalid salt/, 'a contact without a salt is never read');
  await assert.rejects(core.contactReads([{ ...ok, days: [] }]), /day list/);
  await assert.rejects(core.contactReads([{ ...ok, days: nine }]), /day list/);
  await assert.rejects(core.contactReads([{ ...ok, days: [{ day: 'x' }] }]), /Invalid day/);
  await assert.rejects(core.contactReads([{ ...ok, days: [{ day: '1', skipBlob: 'zz' }] }]), /Invalid blob/);
  await assert.rejects(core.contactReads([null]), /Invalid Nodus address/);
  assert.equal(calls.filter(c => c.name === 'nc_contact_reads').length, 0, 'nothing reached the module');
  // the answer must match the request: as many contacts, as many days each
  await assert.rejects(core.contactReads([ok, ok]), /invalid answer/);
  await assert.rejects(core.contactReads([{ ...ok, days: [{ day: '1' }, { day: '2' }] }]), /invalid answer/);
  answers.nc_contact_reads = { contacts: [{ days: [dayAnswer('1')] }] };
  await assert.rejects(core.contactReads([ok]), /invalid answer/, 'no ack and no error');
  answers.nc_contact_reads = { nope: true };
  await assert.rejects(core.contactReads([ok]), /invalid answer/);
});

test('core: outboxFetchDays refuses a bad day list before the module, and an answer of the wrong length', async () => {
  const { nodus, calls } = fakeDaysNodus({ nc_unlock: { fingerprint: FP, fresh: false }, nc_outbox_get_days: { days: [dayAnswer('1')] } });
  const core = createNodusConnectCore({ nodus });
  await core.unlock({ words: new TextEncoder().encode('alpha beta gamma') });
  const nine = Array.from({ length: 9 }, (_, i) => ({ day: String(i) }));
  await assert.rejects(core.outboxFetchDays(OTHER, SALT, []), /day list/);
  await assert.rejects(core.outboxFetchDays(OTHER, SALT, nine), /day list/);
  await assert.rejects(core.outboxFetchDays(OTHER, SALT, [{ day: 'x' }]), /Invalid day/);
  await assert.rejects(core.outboxFetchDays(OTHER, SALT, [{}]), /Invalid day/);
  await assert.rejects(core.outboxFetchDays(OTHER, SALT, [{ day: '1', skipBlob: 'zz' }]), /Invalid blob/);
  await assert.rejects(core.outboxFetchDays(OTHER, 'nope', [{ day: '1' }]), /Invalid salt/);
  assert.equal(calls.filter(c => c.name === 'nc_outbox_get_days').length, 0, 'nothing reached the module');
  await assert.rejects(core.outboxFetchDays(OTHER, SALT, [{ day: '1' }, { day: '2' }]), /invalid answer/);
});

// W-04 (web 0.1.88): the first-time record permission crosses into the
// module as one number per gated write — 1 only when the page passes
// firstOk: true (nc_wasm.c first_begin). The default is 0: a caller that
// does not ask never lets an EMPTY read create the own profile or list.
test('core: profileUpdate and contactsAdd pass firstOk to the module as 0 / 1', async () => {
  const { nodus, calls } = fakeDaysNodus({
    nc_unlock: { fingerprint: FP, fresh: false },
    nc_profile_update: { status: 'published', read: { outcome: 'empty', why: 'none' }, created: true, put_rc: 0, version: '1' },
    nc_contacts_add: { status: 'published', outcome: 'empty', why: 'none', created: true, count_before: '0', count_after: '1', salt_kept: '0', put_rc: 0 }
  });
  const core = createNodusConnectCore({ nodus });
  await core.unlock({ words: new TextEncoder().encode('alpha beta gamma') });
  await core.profileUpdate({});
  await core.profileUpdate({}, { firstOk: true });
  await core.profileUpdate({ bio: 'x' }, { firstOk: 'yes' });
  await core.contactsAdd([{ fp: OTHER }]);
  await core.contactsAdd([{ fp: OTHER, salt: SALT }], { firstOk: true });
  const prof = calls.filter(c => c.name === 'nc_profile_update');
  assert.deepEqual(prof.map(c => c.types), [['string', 'number'], ['string', 'number'], ['string', 'number']]);
  assert.deepEqual(prof.map(c => c.args[1]), [0, 1, 0], 'only a literal true allows the first record');
  const list = calls.filter(c => c.name === 'nc_contacts_add');
  assert.deepEqual(list.map(c => c.types), [['string', 'number'], ['string', 'number']]);
  assert.deepEqual(list.map(c => c.args[1]), [0, 1]);
  assert.equal(JSON.parse(list[1].args[0])[0].salt, SALT);
});

// New DHT (plan 4.7, 4.10, 7.3, 7.5; package P6b). What it proves: ownSet
// hands the module exactly three values (named as 0/1, the profile floor as a
// decimal text, the renewal flag as 0/1) and refuses anything that is not a
// decimal number before the module is reached; a profile update and a contact
// list add carry the store result (`put`) and the number of the record they
// were applied to (`readSeq`) up to the screen code. How it can lie: the
// module is the fake's; the C side of ownSet is checked by the native tests.
test('core: ownSet passes named, floor and renewList to the module; update and add carry put and readSeq', async () => {
  const sent = [];
  const answers = {
    nc_unlock: { fingerprint: FP, fresh: false },
    nc_profile_update: { status: 'failed', read: { outcome: 'found', why: 'none' }, created: false, put_rc: 0, version: '4', read_seq: '1794000000',
      put: { outcome: 'refused', stored_by: 0, asked: 3, reason: 'life_too_long', seq: '1794000001', end: '1796591999', retried: false } },
    nc_contacts_add: { status: 'published', outcome: 'found', why: 'none', created: false, count_before: '1', count_after: '2', salt_kept: '0', put_rc: 0, read_seq: '1794000005',
      put: { outcome: 'stored', stored_by: 3, asked: 3, reason: 'none', seq: '1794000006', end: '0', retried: true } }
  };
  let last;
  const api = {
    num: (name, types, args) => { sent.push({ name, types, args }); last = name; return name === 'nc_words_alloc' ? 64 : 0; },
    call: async name => { last = name; return 0; },
    str: name => (name === 'nc_result' ? JSON.stringify(answers[last] ?? {}) : ''),
    heap: () => new Uint8Array(4096)
  };
  const nodus = { state: 'ready', fingerprint: FP, localConnectable: true,
    connect: async run => run(api), connectLocal: async run => run(api), connectSync: run => run(api) };
  const core = createNodusConnectCore({ nodus });
  await core.unlock({ words: new TextEncoder().encode('alpha beta gamma') });
  core.ownSet({ named: true, floor: '1794000000', renewList: true });
  core.ownSet({});
  core.ownSet({ named: 'yes', floor: '', renewList: 1 });
  core.ownSet({ storeAgain: true });
  const own = sent.filter(c => c.name === 'nc_own_set');
  assert.deepEqual(own.map(c => c.types), Array.from({ length: 4 }, () => ['number', 'string', 'number']));
  assert.deepEqual(own.map(c => c.args), [[1, '1794000000', 1], [0, '', 0], [0, '', 0], [0, '', 2]], 'only a literal true counts');
  assert.throws(() => core.ownSet({ floor: '-1' }), /Invalid sequence number/);
  assert.throws(() => core.ownSet({ floor: 'later' }), /Invalid sequence number/);
  assert.equal(sent.filter(c => c.name === 'nc_own_set').length, 4, 'a refused value never reached the module');
  const p = await core.profileUpdate({ bio: 'x' });
  assert.equal(p.status, 'failed');
  assert.equal(p.readSeq, '1794000000');
  assert.deepEqual(p.put, { outcome: 'refused', stored_by: 0, asked: 3, reason: 'life_too_long', seq: '1794000001', end: '1796591999', retried: false });
  const l = await core.contactsAdd([{ fp: OTHER }]);
  assert.equal(l.status, 'published');
  assert.equal(l.readSeq, '1794000005');
  assert.equal(l.put.outcome, 'stored'); assert.equal(l.put.retried, true);
});

// Web 0.1.89: the module names a reaction / delete notice by `kind`; any
// other value (or none) maps to 'chat', never passed through.
test('core: a day answer carries each message\'s kind; unknown kinds map to chat', async () => {
  const hex = s => Buffer.from(s).toString('hex');
  const day = dayAnswer('20368', { outcome: 'found', blob: BLOB, messages: [
    { seq: '1', sender_ts: '1700000000', text_hex: hex('{"target":"x"}'), kind: 'reaction' },
    { seq: '2', sender_ts: '1700000001', text_hex: hex('{"type":"delete"}'), kind: 'delete' },
    { seq: '3', sender_ts: '1700000002', text_hex: hex('hi'), kind: 'evil' },
    { seq: '4', sender_ts: '1700000003', text_hex: hex('ho') }
  ] });
  const { nodus } = fakeDaysNodus({ nc_unlock: { fingerprint: FP, fresh: false }, nc_outbox_get: day });
  const core = createNodusConnectCore({ nodus });
  await core.unlock({ words: new TextEncoder().encode('alpha beta gamma') });
  const r = await core.outboxFetchDay(OTHER, SALT, '20368');
  assert.deepEqual(r.messages.map(m => m.kind), ['reaction', 'delete', 'chat', 'chat']);
});

// ── contact request privacy (plan 2026-12-23-contact-request-privacy.md, T-9, D-3) ──
// The three request writes (send, accept, withdraw) answer with a status; the core
// turns every status but 'sent' into an Error with its own screen text, the status,
// `nothingSent` and, for 'busy', the busy mark. Against a fake module that gives
// the status the test names: this proves the JS mapping and its refusals, nothing
// about what the real module answers (connect/tests, browser-connect-node.js).
// How it could pass falsely: most checks compare with REQUEST_STATUS_TEXT's own
// export, so a wrong sentence would pass them; the literal sentences of the plan
// (4.2) are pinned once, in the first test below. `nothingSent` without a stage
// is the uncertain reading for 'busy' by design (core.js nothingSent).
const REQUEST_A = 'ab'.repeat(64), ANSWERED = '33'.repeat(32), OWN_SALT = '44'.repeat(32), ZERO_SALT = '00'.repeat(32);
async function requestCore(answer) {
  const { nodus, calls } = fakeDaysNodus({ nc_unlock: { fingerprint: FP, fresh: false },
    nc_request_new: answer, nc_request_approve: answer, nc_request_withdraw: answer, nc_requests_get: answer, nc_request_own: answer });
  const core = createNodusConnectCore({ nodus });
  await core.unlock({ words: new TextEncoder().encode('alpha beta gamma') });
  return { core, calls };
}
const SEND_STATUSES = ['no_key', 'unreadable', 'busy', 'clock', 'not_sent', 'not_confirmed'];
// Nothing left the device for these, whatever the stage; 'busy' depends on the stage, and
// 'not_confirmed' never does.
const NOTHING_SENT = ['no_key', 'unreadable', 'clock', 'not_sent'];

test('core: the status texts are the plan\'s sentences', () => {
  assert.deepEqual({ ...REQUEST_STATUS_TEXT }, {
    no_key: "Nodus Connect could not find this person's encryption key on the network, so nothing was sent. Ask them to open Messages once, then try again.",
    unreadable: "This person's account could not be read right now. Nothing was sent. Try again in a minute.",
    busy: 'The network is busy right now. Try again in a few seconds.',
    clock: 'Check the clock of this device. It is set too far ahead, so the network refused this. Nothing was lost.',
    not_sent: 'Nothing was sent. Try again in a minute.',
    not_confirmed: 'The network did not confirm this. It may or may not have arrived. Try again in a minute; sending again replaces it.'
  });
});

// core.js repeats the busy text rather than import the wallet client (it stays
// free of it); this pins the two to each other.
test('core: the busy text of a request status is the wallet client\'s NODUS_BUSY_TEXT', async () => {
  const { NODUS_BUSY_TEXT } = await import('../src/nodus/client.js');
  assert.equal(REQUEST_STATUS_TEXT.busy, NODUS_BUSY_TEXT);
});

test('core: requestSend returns the salt on "sent" and throws every other status with its own text', async () => {
  const sent = await requestCore({ status: 'sent', salt: OWN_SALT });
  const ok = await sent.core.requestSend(REQUEST_A, 'hello');
  assert.equal(ok.status, 'sent'); assert.equal(ok.salt, OWN_SALT);
  assert.deepEqual(sent.calls.find(c => c.name === 'nc_request_new').args, [REQUEST_A, 'hello']);
  for (const status of SEND_STATUSES) {
    const { core } = await requestCore({ status });
    const error = await core.requestSend(REQUEST_A, 'x').then(() => null, e => e);
    assert.ok(error, status);
    assert.equal(error.message, REQUEST_STATUS_TEXT[status], status);
    assert.equal(error.requestStatus, status);
    assert.equal(error.busy === true, status === 'busy', 'only busy carries the busy mark');
    assert.equal(error.nothingSent, NOTHING_SENT.includes(status), `${status}: nothing left this device`);
  }
});

test('core: an unknown, missing or non-text status is an error, never a success', async () => {
  for (const answer of [{ status: 'stored' }, { status: '' }, { status: 5 }, { status: null }, { salt: OWN_SALT }, {}]) {
    const { core } = await requestCore(answer);
    for (const call of [() => core.requestSend(REQUEST_A, 'x'), () => core.requestAccept(REQUEST_A, OWN_SALT, ANSWERED), () => core.requestCancel(REQUEST_A)]) {
      const error = await call().then(() => null, e => e);
      assert.ok(error, JSON.stringify(answer));
      assert.match(error.message, /unknown answer/);
      assert.equal(error.requestStatus, undefined, 'it is not one of the screen statuses');
    }
  }
});

test('core: requestSend refuses a note with a zero character or over 255 bytes before the module is called', async () => {
  const { core, calls } = await requestCore({ status: 'sent', salt: OWN_SALT });
  await assert.rejects(core.requestSend(REQUEST_A, 'a\u0000b'), /zero character/);
  await assert.rejects(core.requestSend(REQUEST_A, 'é'.repeat(128)), /too long/);          // 256 bytes
  assert.equal((await core.requestSend(REQUEST_A, 'é'.repeat(127) + 'a')).status, 'sent'); // 255 bytes
  assert.equal(calls.filter(c => c.name === 'nc_request_new').length, 1, 'only the valid note reached the module');
});

test('core: requestAccept passes the salt and the answered salt, refuses a missing or zero one, and says whether anything was sent', async () => {
  const { core, calls } = await requestCore({ status: 'sent' });
  assert.equal((await core.requestAccept(REQUEST_A, OWN_SALT, ANSWERED)).status, 'sent');
  const call = calls.find(c => c.name === 'nc_request_approve');
  assert.deepEqual(call.args, [REQUEST_A, OWN_SALT, ANSWERED]);
  assert.deepEqual(call.types, ['string', 'string', 'string']);
  const before = calls.length;
  for (const [salt, answers] of [[null, ANSWERED], ['', ANSWERED], [undefined, ANSWERED], [OWN_SALT, null], [OWN_SALT, undefined], [OWN_SALT, ''], [ZERO_SALT, ANSWERED], [OWN_SALT, ZERO_SALT], ['AB'.repeat(32), ANSWERED], [OWN_SALT, 'ab']]) {
    await assert.rejects(core.requestAccept(REQUEST_A, salt, answers), /Invalid salt/, `${salt} / ${answers}`);
  }
  assert.equal(calls.length, before, 'a refused value never reached the module');
  // The stage tells "busy" from the key lookup (nothing sent) from "busy" from the store (uncertain).
  const key = await requestCore({ status: 'busy', stage: 'key' });
  assert.equal((await key.core.requestAccept(REQUEST_A, OWN_SALT, ANSWERED).catch(e => e)).nothingSent, true);
  const store = await requestCore({ status: 'busy', stage: 'store' });
  const busy = await store.core.requestAccept(REQUEST_A, OWN_SALT, ANSWERED).catch(e => e);
  assert.equal(busy.nothingSent, false); assert.equal(busy.busy, true);
  const noStage = await requestCore({ status: 'busy' });
  assert.equal((await noStage.core.requestAccept(REQUEST_A, OWN_SALT, ANSWERED).catch(e => e)).nothingSent, false, 'without a stage the attempt counts as uncertain');
  for (const status of SEND_STATUSES) {
    const { core: c } = await requestCore({ status, stage: status === 'no_key' || status === 'unreadable' ? 'key' : 'store' });
    const error = await c.requestAccept(REQUEST_A, OWN_SALT, ANSWERED).catch(e => e);
    assert.equal(error.requestStatus, status);
    assert.equal(error.nothingSent, NOTHING_SENT.includes(status), `${status} (a store stage for busy: uncertain)`);
  }
});

test('core: requestCancel knows only the statuses a withdrawal can end with', async () => {
  const { core, calls } = await requestCore({ status: 'sent', nothing: true });
  assert.equal((await core.requestCancel(REQUEST_A)).status, 'sent');
  assert.deepEqual(calls.find(c => c.name === 'nc_request_withdraw').args, [REQUEST_A]);
  for (const status of ['busy', 'clock', 'not_sent', 'not_confirmed']) {
    const c = await requestCore({ status });
    const error = await c.core.requestCancel(REQUEST_A).catch(e => e);
    assert.equal(error.message, REQUEST_STATUS_TEXT[status], status);
    assert.equal(error.requestStatus, status);
  }
  // A withdrawal looks no key up: these two are not its answers.
  for (const status of ['no_key', 'unreadable']) {
    const c = await requestCore({ status });
    assert.match((await c.core.requestCancel(REQUEST_A).catch(e => e)).message, /unknown answer/, status);
  }
});

test('core: requestsFetch keeps `answers` and lists the old-format writers; requestOwn gives the format', async () => {
  const old = 'cd'.repeat(64);
  const answer = { outcome: 'found', why: 'none', next: null, old_format: [old, 'not a fingerprint', 5, old.toUpperCase()],
    requests: [{ sender: REQUEST_A, message: 'Contact request accepted', timestamp: '1', expiry: '2', salt: OWN_SALT, answers: ANSWERED, acceptance: true }] };
  const { core } = await requestCore(answer);
  const box = await core.requestsFetch();
  assert.equal(box.requests[0].answers, ANSWERED);
  assert.deepEqual(box.oldFormat, [old], 'only well-formed lowercase fingerprints');
  const plain = await (await requestCore({ outcome: 'found', next: null, requests: [] })).core.requestsFetch();
  assert.deepEqual(plain.oldFormat, [], 'a box without old-format entries lists none');
  const own = await requestCore({ outcome: 'found', why: 'none', format: 'old', secret: 'x' });
  assert.deepEqual(await own.core.requestOwn(REQUEST_A).then(({ generation, requestId, ...r }) => r), { outcome: 'found', why: 'none', format: 'old' });
  assert.deepEqual(own.calls.find(c => c.name === 'nc_request_own').args, [REQUEST_A]);
});
