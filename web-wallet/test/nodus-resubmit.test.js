// A NODUS transaction the node answered "busy" at Confirm (web 0.1.119, src/nodus/resubmit.js) and the signed bytes that
// the module keeps under their intent id (package W2, plan 6.4 point 5 and 9.1). The node forwarded nothing; the envelope
// is already signed and its record holds the coins. These tests pin the re-submit decision and that "Try again" names only
// the intent id — the page never holds the bytes and never hands them back:
//   - busy at the first submit   -> the record is marked ready, pending (the module kept the bytes);
//   - busy again                 -> still ready, same state;
//   - accepted                   -> the mark is dropped, "submitted" note;
//   - final (expired / included) -> the mark is dropped, nothing is sent, and no status frees a coin by itself
//                                   (src/adapters/nodus.js lockedInputs: only `freed`, set by a proof);
//   - any other refusal          -> the mark is dropped, today's handling ('unknown', coins held).
// With the TEST-ONLY mock module (test/nodus-mock-module.js, `proofs: true`) the busy-then-accepted run proves that the
// second submission is the module's kept copy of the first (the mock keeps it under the intent id, as nsw_kept_put does)
// and that nothing was built or signed again.
// HOW THEY COULD PASS FALSELY: the mock stands for the module; nothing here says the real module keeps the right bytes
// (that is test/nodus-send-wasm.test.js's parity run and the proof tests). It leaves nothing behind.
// NOT covered here (DOM wiring, no unit seam): the Activity row's "Try again" button and the status-line text in src/app.js.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodusClient } from '../src/nodus/client.js';
import { keepBusyEnvelope, canResubmit, dropSettledEnvelope, resubmitKept, busyReadyText, NODUS_READY_PAYMENT_TEXT, NODUS_READY_TRANSACTION_TEXT, NODUS_UNCERTAIN_NOTE, NODUS_SUBMITTED_NOTE } from '../src/nodus/resubmit.js';
import { prepareTransfer } from '../src/wallet.js';
import { recordActivity } from '../src/activity.js';
import { serializeActivity, parseActivity, activityKeyFor } from '../src/activity-storage.js';
import { lockedInputs } from '../src/adapters/nodus.js';
import { createMockNodusModule, FINGERPRINT, RECIPIENT, INTENT_ID, busyError, coin, NODUS_NATIVE } from './nodus-mock-module.js';

const INPUT = coin(2, '1').nullifier;
const pendingRow = (extra = {}) => ({ chain: 'nodus', address: FINGERPRINT, to: RECIPIENT, symbol: 'NODUS', amount: '1.5', hash: INTENT_ID, createdAt: '2026-10-05T00:00:00.000Z', status: 'pending', note: 'Broadcast outcome pending.', expiryHeight: '1090', fromHeight: '1001', inputs: [INPUT], ...extra });
const busyFor = (intentId = INTENT_ID) => Object.assign(busyError(), { intentId });

async function readyClient() {
  const mock = createMockNodusModule({ proofs: true });
  const client = createNodusClient({ factory: mock.factory, setInterval: () => 7, clearInterval: () => {} });
  await client.unlock({ seed: new Uint8Array(32).fill(5), fingerprint: FINGERPRINT });
  return { mock, client };
}
const walletFor = client => ({ addresses: { nodus: FINGERPRINT }, nodusClient: client });

test('resubmit: the plain texts', () => {
  assert.equal(NODUS_READY_PAYMENT_TEXT, 'The network is busy. Your payment is ready — press Try again to send it.');
  assert.equal(busyReadyText(undefined), NODUS_READY_PAYMENT_TEXT);
  for (const kind of ['delegate', 'undelegate', 'stake', 'name']) assert.equal(busyReadyText(kind), NODUS_READY_TRANSACTION_TEXT);
});

test('resubmit: a busy answer at the first submit marks the record ready, pending; no bytes are on it', () => {
  const row = pendingRow();
  assert.equal(keepBusyEnvelope(row, busyFor()), true);
  assert.equal(row.ready, true); assert.equal(row.envelope, undefined, 'the page holds no signed bytes');
  assert.equal(row.status, 'pending'); assert.equal(row.note, NODUS_READY_PAYMENT_TEXT);
  assert.equal(canResubmit(row), true);
  // its coins stay held
  assert.ok(lockedInputs([row]).has(INPUT));
});

test('resubmit: nothing is marked for anything but a busy answer about THIS record', () => {
  const cases = [
    ['another intent id', busyFor('8'.repeat(128))],
    ['no intent id', busyError()],
    ['not busy', Object.assign(new Error('Nodus connection is not ready.'), { intentId: INTENT_ID })],
    ['busy text without the mark', Object.assign(new Error('The network is busy right now. Try again in a few seconds.'), { intentId: INTENT_ID })]
  ];
  for (const [what, error] of cases) {
    const row = pendingRow();
    assert.equal(keepBusyEnvelope(row, error), false, what);
    assert.equal(row.ready, undefined, what); assert.equal(row.note, 'Broadcast outcome pending.', what);
  }
  const final = pendingRow({ status: 'expired' });
  assert.equal(keepBusyEnvelope(final, busyFor()), false);
  assert.equal(keepBusyEnvelope(undefined, busyFor()), false);
});

test('resubmit: busy again keeps the record ready and the same state; only the intent id crosses', async () => {
  const row = pendingRow(); keepBusyEnvelope(row, busyFor());
  const sent = [];
  const result = await resubmitKept(row, async intentId => { sent.push(intentId); throw busyError(); });
  assert.equal(result.outcome, 'busy');
  assert.deepEqual(sent, [INTENT_ID]);
  assert.equal(row.ready, true); assert.equal(row.status, 'pending'); assert.equal(row.note, NODUS_READY_PAYMENT_TEXT);
  assert.equal(canResubmit(row), true);
  assert.equal((await resubmitKept(row, async () => { throw busyError(); })).outcome, 'busy');
  assert.equal(row.ready, true);
});

test('resubmit: accepted clears the mark; the record is tracked as any submitted send', async () => {
  const row = pendingRow({ kind: 'delegate' }); keepBusyEnvelope(row, busyFor());
  assert.equal(row.note, NODUS_READY_TRANSACTION_TEXT);
  const sent = [];
  const result = await resubmitKept(row, async intentId => { sent.push(intentId); return { accepted: true }; });
  assert.equal(result.outcome, 'sent'); assert.deepEqual(sent, [INTENT_ID]);
  assert.equal(row.ready, undefined); assert.equal(row.status, 'pending'); assert.equal(row.note, NODUS_SUBMITTED_NOTE);
  assert.equal(canResubmit(row), false);
  assert.ok(lockedInputs([row]).has(INPUT), 'still held until a proof frees it');
  assert.equal((await resubmitKept(row, async () => assert.fail('nothing kept, nothing sent'))).outcome, 'none');
});

test('resubmit: when the record is final the mark is dropped and nothing is sent; no status frees a coin by itself', async () => {
  const row = pendingRow(); keepBusyEnvelope(row, busyFor());
  // a status 'expired' that no proof set (no `freed`) frees nothing
  Object.assign(row, { status: 'expired', note: 'Not included before block 1090.' });
  assert.equal(canResubmit(row), false);
  assert.equal(lockedInputs([row]).has(INPUT), true, 'the status alone frees no coin (plan 9: only a proof does)');
  const result = await resubmitKept(row, async () => assert.fail('a final record is never sent'));
  assert.equal(result.outcome, 'settled'); assert.equal(row.ready, undefined);
  // a proof lists the coin it found there
  assert.equal(lockedInputs([{ ...row, freed: [INPUT] }]).has(INPUT), false);
  // the render path drops the mark too
  const included = pendingRow(); keepBusyEnvelope(included, busyFor());
  included.status = 'confirmed'; dropSettledEnvelope(included);
  assert.equal(included.ready, undefined);
  const open = pendingRow(); keepBusyEnvelope(open, busyFor()); dropSettledEnvelope(open);
  assert.equal(open.ready, true, 'a pending record keeps it');
  // final while the node was being asked (busy answer): released, not kept
  const racing = pendingRow(); keepBusyEnvelope(racing, busyFor());
  assert.equal((await resubmitKept(racing, async () => { racing.status = 'expired'; throw busyError(); })).outcome, 'settled');
  assert.equal(racing.ready, undefined);
});

test('resubmit: any non-busy answer drops the mark and applies today\'s handling', async () => {
  for (const [what, submit, expected] of [
    ['refused (CheckTx)', async () => ({ accepted: false, message: 'mempool refused' }), { message: 'mempool refused' }],
    ['refused without a message', async () => ({ accepted: false }), { message: '' }],
    ['no answer object', async () => undefined, { message: '' }],
    ['failed otherwise', async () => { throw new Error('Nodus connection is not ready.'); }, { error: 'Nodus connection is not ready.' }]
  ]) {
    const row = pendingRow(); keepBusyEnvelope(row, busyFor());
    const result = await resubmitKept(row, submit);
    assert.equal(result.outcome, 'refused', what);
    if ('message' in expected) assert.equal(result.message, expected.message, what);
    else assert.equal(result.error.message, expected.error, what);
    assert.equal(row.ready, undefined, what);
    assert.equal(row.status, 'unknown', what); assert.equal(row.note, NODUS_UNCERTAIN_NOTE, what);
    assert.equal(canResubmit(row), false, what);
    assert.ok(lockedInputs([row]).has(INPUT), `${what}: coins held until a proof frees them`);
  }
});

test('resubmit: the ready mark and no bytes reach the saved Activity', async () => {
  const row = pendingRow(); keepBusyEnvelope(row, busyFor());
  const id = btoa(String.fromCharCode(...new Uint8Array(16).fill(3)));
  const key = await activityKeyFor('abandon '.repeat(23) + 'art', id);
  const [back] = await parseActivity(await serializeActivity(id, [row], key), id, { nodus: FINGERPRINT }, key);
  assert.equal(back.envelope, undefined); assert.equal(back.ready, undefined, 'a restart empties the module: nothing is ready any more');
  assert.deepEqual({ hash: back.hash, inputs: back.inputs, expiryHeight: back.expiryHeight }, { hash: INTENT_ID, inputs: [INPUT], expiryHeight: '1090' });
});

test('resubmit, send path: busy at Confirm, busy again, then accepted — three submissions of the SAME bytes, one signing, the page gives bytes once', async () => {
  const { mock, client } = await readyClient();
  mock.state.hedged = true;            // each build signs different bytes
  const transfer = await prepareTransfer({ wallet: walletFor(client), chain: 'nodus', symbol: 'NODUS', asset: NODUS_NATIVE, to: RECIPIENT, amount: '1.5' });
  assert.equal(mock.state.builds, 1);
  mock.state.busy.add('submit');
  let record;
  const error = await transfer.confirm(async details => { record = recordActivity(transfer, details); }).then(() => assert.fail('busy must reject'), e => e);
  assert.equal(error.busy, true);
  assert.equal(mock.state.submissions.length, 1, 'the page handed the bytes to the module once');
  assert.equal(error.envelope, undefined, 'the error carries no bytes'); assert.equal(error.intentId, INTENT_ID);
  assert.equal(keepBusyEnvelope(record, error), true);
  assert.equal(record.hash, INTENT_ID); assert.equal(record.status, 'pending');
  // "Try again" while still busy: the module's own copy, named by its intent id
  const resend = intentId => client.resend({ intentId, session: 0 });
  mock.state.busy.add('resend');
  assert.equal((await resubmitKept(record, resend)).outcome, 'busy');
  assert.equal(canResubmit(record), true);
  // the node answers again
  mock.state.busy.delete('resend');
  assert.equal((await resubmitKept(record, resend)).outcome, 'sent');
  assert.equal(mock.state.submissions.length, 1, 'the page never handed the bytes again');
  // the busy answer is the mock's gate before the module runs: only the answered one is recorded, by intent id and session
  assert.deepEqual(mock.state.resends, [{ intentId: INTENT_ID, session: 0 }]);
  assert.equal(mock.state.builds, 1, 'nothing was built or signed again');
  assert.equal(record.ready, undefined); assert.equal(record.note, NODUS_SUBMITTED_NOTE);
  assert.equal(client.state, 'ready');
  client.lock();
});

test('resubmit, send path: a refusal at Confirm marks nothing (today\'s handling)', async () => {
  const { mock, client } = await readyClient();
  mock.state.accepted = false;
  const transfer = await prepareTransfer({ wallet: walletFor(client), chain: 'nodus', symbol: 'NODUS', asset: NODUS_NATIVE, to: RECIPIENT, amount: '1.5' });
  let record;
  const error = await transfer.confirm(async details => { record = recordActivity(transfer, details); }).then(() => assert.fail('a refusal must reject'), e => e);
  assert.match(error.message, /did not accept/);
  assert.equal(error.envelope, undefined);
  assert.equal(keepBusyEnvelope(record, error), false);
  assert.equal(canResubmit(record), false);
  client.lock();
});
