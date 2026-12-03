import test from 'node:test';
import assert from 'node:assert/strict';
import { txNoticeView, createTxNotice, followInBackground, CONFIRMED_VISIBLE_MS } from '../src/tx-notice.js';

// Pins src/tx-notice.js (BUGS.md W-36): the status -> text mapping, the
// update-by-hash behaviour, the dismiss / auto-hide rules and the extension's
// background following. Fixtures: a minimal fake document and a manual timer;
// no network, no browser. It cannot prove how the notice looks or where it
// sits (src/style.css, src/connect/ui/messenger.css) or that src/app.js and
// extension/src/ui/wallet-screen.js open it: those are checked in a browser.
function fakeDocument() {
  const make = tag => {
    const node = { tag, children: [], attrs: {}, dataset: {}, className: '', hidden: false, textContent: '', onclick: null,
      setAttribute(name, value) { this.attrs[name] = value; }, append(...nodes) { this.children.push(...nodes); } };
    return node;
  };
  const body = make('body');
  return { createElement: make, body };
}
function timers() {
  let next = 1; const pending = new Map();
  return { schedule: (fn, ms) => { const id = next++; pending.set(id, { fn, ms }); return id; },
    unschedule: id => { pending.delete(id); },
    pending, fire() { for (const [id, { fn }] of [...pending]) { pending.delete(id); fn(); } } };
}
const HASH = 'ab'.repeat(32);
// lets every pending promise step of the follower run (setImmediate runs after the microtask queue is empty)
const flush = () => new Promise(resolve => setImmediate(resolve));
const textOf = document => document.body.children[0].children[0].textContent;
const boxOf = document => document.body.children[0];

test('every Activity status reads in plain words and only confirmed reads as confirmed', () => {
  assert.deepEqual(txNoticeView({ status: 'pending' }, 'Delegation'), { state: 'pending', text: 'Delegation: waiting for confirmation…', final: false });
  assert.deepEqual(txNoticeView({ status: 'included' }, 'Delegation'), { state: 'included', text: 'Delegation: seen on the network, not final yet.', final: false });
  assert.deepEqual(txNoticeView({ status: 'confirmed' }, 'Delegation'), { state: 'confirmed', text: 'Delegation confirmed.', final: true });
  assert.deepEqual(txNoticeView({ status: 'failed', note: 'Rejected by the network.' }, 'Claim'), { state: 'failed', text: 'Claim failed. Rejected by the network.', final: true });
  assert.equal(txNoticeView({ status: 'expired' }, 'Claim').text, 'Claim expired.');
  assert.equal(txNoticeView({ status: 'replaced' }, 'Claim').text, 'Claim was replaced.');
  assert.equal(txNoticeView({ status: 'abandoned' }, 'Claim').text, 'Claim was marked abandoned.');
  // unknown is not final: the tracker keeps checking it
  assert.deepEqual(txNoticeView({ status: 'unknown' }, 'Witness bond'), { state: 'unknown', text: 'Witness bond: the outcome is not known yet. Check Activity.', final: false });
  // a status this module does not know is pending, never confirmed
  for (const status of [undefined, 'something-new', 'listed']) assert.equal(txNoticeView({ status }, 'X').state, 'pending');
  assert.equal(txNoticeView(null, 'X').state, 'pending');
});

test('a confirmed row never takes a failure note and a failed row without a note has no trailing text', () => {
  assert.equal(txNoticeView({ status: 'confirmed', note: 'Broadcast submitted; awaiting confirmation.' }, 'Delegation').text, 'Delegation confirmed.');
  assert.equal(txNoticeView({ status: 'failed' }, 'Delegation').text, 'Delegation failed.');
});

test('the notice is built hidden, opens on show and updates only for its own hash', () => {
  const document = fakeDocument(), clock = timers(), notice = createTxNotice({ document, ...clock });
  assert.equal(document.body.children.length, 0, 'nothing is built before the first show');
  const row = { hash: HASH, status: 'pending' };
  notice.show('Delegation', row);
  const box = boxOf(document);
  assert.equal(box.hidden, false);
  assert.equal(box.attrs.role, 'status'); assert.equal(box.attrs['aria-live'], 'polite');
  assert.equal(textOf(document), 'Delegation: waiting for confirmation…'); assert.equal(box.dataset.state, 'pending');
  assert.equal(notice.followedHash(), HASH);
  // another transaction's row does not change it
  notice.sync([{ hash: 'cd'.repeat(32), status: 'confirmed' }]);
  assert.equal(textOf(document), 'Delegation: waiting for confirmation…');
  // the tracker stores an answer on the same row object: the next sync shows it
  row.status = 'included'; notice.sync([row]);
  assert.equal(textOf(document), 'Delegation: seen on the network, not final yet.');
  // a replacement object with the same hash (a reloaded list) is read too
  notice.sync([{ hash: 'cd'.repeat(32), status: 'failed' }, { hash: HASH, status: 'confirmed' }]);
  assert.equal(textOf(document), 'Delegation confirmed.'); assert.equal(box.dataset.state, 'confirmed');
  assert.equal(notice.followedHash(), null, 'a final row is no longer followed');
});

test('a confirmed notice hides itself after the delay; a failed one stays until dismissed', () => {
  const document = fakeDocument(), clock = timers(), notice = createTxNotice({ document, ...clock });
  const row = { hash: HASH, status: 'pending' };
  notice.show('Delegation', row); row.status = 'confirmed'; notice.sync([row]);
  assert.equal([...clock.pending.values()].length, 1);
  assert.equal([...clock.pending.values()][0].ms, CONFIRMED_VISIBLE_MS);
  notice.sync([row]); assert.equal(clock.pending.size, 1, 'a second sync of the same state sets no second timer');
  clock.fire(); assert.equal(boxOf(document).hidden, true); assert.equal(notice.text(), null);

  const failing = { hash: HASH, status: 'pending' };
  notice.show('Claim', failing); failing.status = 'failed'; failing.note = 'No.'; notice.sync([failing]);
  assert.equal(clock.pending.size, 0); assert.equal(boxOf(document).hidden, false);
  assert.equal(textOf(document), 'Claim failed. No.'); assert.equal(boxOf(document).dataset.state, 'failed');
});

test('dismiss closes it and later updates do not reopen it; a new submission replaces the old one', () => {
  const document = fakeDocument(), clock = timers(), notice = createTxNotice({ document, ...clock });
  const row = { hash: HASH, status: 'pending' };
  notice.show('Delegation', row);
  boxOf(document).children[1].onclick();
  assert.equal(boxOf(document).hidden, true);
  row.status = 'confirmed'; notice.sync([row]);
  assert.equal(boxOf(document).hidden, true); assert.equal(notice.text(), null); assert.equal(clock.pending.size, 0);

  const first = { hash: HASH, status: 'pending' }, second = { hash: 'ef'.repeat(32), status: 'pending' };
  notice.show('Delegation', first); notice.show('Undelegation', second);
  assert.equal(document.body.children.length, 1, 'one box, reused');
  assert.equal(textOf(document), 'Undelegation: waiting for confirmation…');
  first.status = 'confirmed'; notice.sync([first, second]);
  assert.equal(textOf(document), 'Undelegation: waiting for confirmation…', 'the replaced submission no longer drives the notice');
});

test('the close button is a named button and show ignores a row without a hash', () => {
  const document = fakeDocument(), notice = createTxNotice({ document, ...timers() });
  notice.show('Delegation', { status: 'pending' }); notice.show('Delegation', null);
  assert.equal(document.body.children.length, 0);
  notice.show('Delegation', { hash: HASH, status: 'pending' });
  const close = boxOf(document).children[1];
  assert.equal(close.type, 'button'); assert.equal(close.attrs['aria-label'], 'Dismiss'); assert.equal(close.textContent, '×');
});

test('the background follower copies each answer until final, then stops polling', async () => {
  const document = fakeDocument(), clock = timers(), notice = createTxNotice({ document, ...clock });
  const answers = [{ hash: HASH, status: 'pending' }, { hash: HASH, status: 'included' }, { hash: HASH, status: 'confirmed' }], asked = [];
  const follow = followInBackground({ notice, read: async hash => { asked.push(hash); return answers.shift(); }, ...clock });
  notice.show('Witness bond', { hash: HASH, status: 'pending' });
  follow.start(); await flush();
  assert.deepEqual(asked, [HASH]); assert.equal(textOf(document), 'Witness bond: waiting for confirmation…');
  clock.fire(); await flush();
  assert.equal(textOf(document), 'Witness bond: seen on the network, not final yet.');
  clock.fire(); await flush();
  assert.equal(textOf(document), 'Witness bond confirmed.');
  assert.deepEqual(asked, [HASH, HASH, HASH]);
  // only the notice's own auto-hide timer is left; no poll is scheduled
  assert.deepEqual([...clock.pending.values()].map(entry => entry.ms), [CONFIRMED_VISIBLE_MS]);
});

test('the background follower says "not known yet" when the row is missing or the read fails, and stops', async () => {
  for (const read of [async () => null, async () => { throw new Error('background asleep'); }]) {
    const document = fakeDocument(), clock = timers(), notice = createTxNotice({ document, ...clock });
    const follow = followInBackground({ notice, read, ...clock });
    notice.show('Claim', { hash: HASH, status: 'pending' });
    follow.start(); await flush();
    assert.equal(textOf(document), 'Claim: the outcome is not known yet. Check Activity.');
    assert.equal(clock.pending.size, 0, 'no further polling');
  }
});

test('stop cancels the poll and an answer that arrives after it is ignored', async () => {
  const document = fakeDocument(), clock = timers(), notice = createTxNotice({ document, ...clock });
  let release; const follow = followInBackground({ notice, read: () => new Promise(resolve => { release = resolve; }), ...clock });
  notice.show('Claim', { hash: HASH, status: 'pending' });
  follow.start(); follow.stop(); release({ hash: HASH, status: 'confirmed' });
  await flush();
  assert.equal(textOf(document), 'Claim: waiting for confirmation…');
});
