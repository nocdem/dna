// Nodus Connect — src/connect/open-scan.js: the continuation of a read of a
// shared key (the contact request box, a group's day bucket) across checks.
//
// What it proves (each test names its rule):
//   - a key with no scan under way continues after '' (the beginning); a step
//     that is cut short moves the place to the writer it names, and the next
//     step of the same key starts there;
//   - the end of the key (next null) completes the scan: its items are what
//     the WHOLE scan found (every step's, each once), the scan is gone, and
//     the next step starts a new one from the beginning;
//   - what an earlier step found stays in the result when the last step finds
//     nothing; what no step found is not in it (a request withdrawn before its
//     step was read, a request known from an earlier scan);
//   - an interruption (a step that did not run, a step cut short with no place
//     to name, an unreadable step that names no place) keeps the scan where it
//     is; a step that is repeated adds nothing twice;
//   - drop / clear forget a scan; keys are independent of each other;
//   - a continuation that is not null, '' or 128 lowercase hex is refused.
//
// How it can lie: the module is plain data with no network. It proves the
// bookkeeping of places and collected items, not that the native module names
// the right writer (connect/tests/test_nc_fault_matrix.c, R2g-R2p) nor how a
// page uses the result (test/connect-groups.test.js, and messages.js, which
// is browser-tested). A test that built its expectations from the module's
// own output would pass falsely; here every expectation is written out.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createOpenScans } from '../src/connect/open-scan.js';

const W1 = '1a'.repeat(64), W2 = '2b'.repeat(64);
const item = sender => ({ sender, message: `from ${sender.slice(0, 2)}` });
const senders = items => items.map(i => i.sender).sort();

test('no scan under way: from the beginning; a cut-short step moves the place, the next step starts there', () => {
  const scans = createOpenScans(i => i.sender);
  assert.equal(scans.after('k'), '', 'a new key starts at the beginning');
  const a = scans.step('k', { next: W1, items: [item('aa')], readable: false });
  assert.equal(a.complete, false);
  assert.equal(scans.after('k'), W1, 'the next step continues after the writer the step named');
  const b = scans.step('k', { next: W2, items: [item('bb')], readable: false });
  assert.equal(b.complete, false);
  assert.equal(scans.after('k'), W2);
  assert.deepEqual(senders(b.items), ['aa', 'bb'], 'what the scan holds so far');
});

test('the end of the key completes the scan: the WHOLE scan is the result, then a new scan starts at the beginning', () => {
  const scans = createOpenScans(i => i.sender);
  scans.step('k', { next: W1, items: [item('aa'), item('bb')], readable: false });
  const done = scans.step('k', { next: null, items: [item('cc')] });
  assert.equal(done.complete, true);
  assert.deepEqual(senders(done.items), ['aa', 'bb', 'cc'], 'earlier steps stay, each once');
  assert.equal(scans.after('k'), '', 'the scan is gone: the next step starts from the beginning');
  assert.deepEqual(scans.keys(), []);
  const again = scans.step('k', { next: null, items: [item('dd')] });
  assert.deepEqual(senders(again.items), ['dd'], 'a new scan holds nothing of the old one');
});

test('a step that finds nothing keeps what earlier steps found; an entry withdrawn before its step was read is not found at all', () => {
  const scans = createOpenScans(i => i.sender);
  // known from an earlier scan: 'dd' (the page's list). It is not held here.
  scans.step('k', { next: W1, items: [item('aa')], readable: false });
  // 'dd' sorts behind the place and was withdrawn: the last step reads an empty
  // body (the module counts it, it is not an item) and finds nothing.
  const done = scans.step('k', { next: null, items: [] });
  assert.equal(done.complete, true);
  assert.deepEqual(senders(done.items), ['aa'], 'the earlier step\'s find stays, the withdrawn one is not in the result');
  // an entry that was found in an earlier step and withdrawn AFTER it stays until the next scan
  scans.step('k', { next: W1, items: [item('ee')], readable: false });
  const next = scans.step('k', { next: null, items: [] });
  assert.deepEqual(senders(next.items), ['ee']);
});

test('an interruption keeps the scan where it is', () => {
  const scans = createOpenScans(i => i.sender);
  scans.step('k', { next: W1, items: [item('aa')], readable: false });
  // a call that threw is never reported: nothing to do, the place stays
  assert.equal(scans.after('k'), W1);
  // cut short before any page, nothing to continue after
  const none = scans.step('k', { next: '', items: [], readable: false });
  assert.equal(none.complete, false);
  assert.equal(scans.after('k'), W1, 'an empty place does not move the scan back to the beginning');
  // unreadable with no place to name (every row expired by this clock): the end is NOT taken as reached
  const expired = scans.step('k', { next: null, items: [], readable: false });
  assert.equal(expired.complete, false, 'unreadable is not the end of the key');
  assert.equal(scans.after('k'), W1);
  assert.deepEqual(senders(expired.items), ['aa']);
  // the same scan then completes normally
  const done = scans.step('k', { next: null, items: [item('bb')] });
  assert.equal(done.complete, true);
  assert.deepEqual(senders(done.items), ['aa', 'bb']);
});

test('a step that is repeated adds nothing twice (the same items, the same place)', () => {
  const scans = createOpenScans(i => i.sender);
  scans.step('k', { next: W1, items: [item('aa')], readable: false });
  const again = scans.step('k', { next: W1, items: [item('aa')], readable: false });
  assert.deepEqual(senders(again.items), ['aa']);
  assert.equal(scans.after('k'), W1);
  const done = scans.step('k', { next: null, items: [{ sender: 'aa', message: 'newer' }] });
  assert.deepEqual(done.items, [{ sender: 'aa', message: 'newer' }], 'the later find of the same writer replaces the earlier');
});

test('a dropped scan starts again; keys are independent; clear forgets everything', () => {
  const scans = createOpenScans(i => i.sender);
  scans.step('a', { next: W1, items: [item('aa')], readable: false });
  scans.step('b', { next: W2, items: [item('bb')], readable: false });
  assert.deepEqual(scans.keys().sort(), ['a', 'b']);
  assert.equal(scans.after('a'), W1);
  assert.equal(scans.after('b'), W2);
  scans.drop('a');
  assert.equal(scans.after('a'), '', 'a dropped scan continues at the beginning');
  assert.equal(scans.after('b'), W2, 'the other key is untouched');
  const fresh = scans.step('a', { next: null, items: [] });
  assert.deepEqual(fresh.items, [], 'nothing of the dropped scan comes back');
  scans.clear();
  assert.deepEqual(scans.keys(), []);
  assert.equal(scans.after('b'), '');
});

test('a continuation that is not null, \'\' or 128 lowercase hex characters is refused, and changes nothing', () => {
  const scans = createOpenScans(i => i.sender);
  scans.step('k', { next: W1, items: [item('aa')], readable: false });
  for (const bad of [undefined, 'abc', W1.toUpperCase(), W1 + '0', 5, {}]) {
    assert.throws(() => scans.step('k', { next: bad, items: [item('zz')] }), /Invalid scan continuation/);
  }
  assert.throws(() => scans.step('k', { next: null, items: 'x' }), /Invalid scan items/);
  assert.equal(scans.after('k'), W1);
  const done = scans.step('k', { next: null, items: [] });
  assert.deepEqual(senders(done.items), ['aa'], 'a refused step left nothing behind');
});

test('a step that starts from the beginning reads the key anew: what the scan held before it goes', () => {
  const scans = createOpenScans(i => i.sender);
  // cut short with items and no place to name: the next step starts from the beginning again
  const cut = scans.step('k', { next: '', items: [item('aa')], readable: false });
  assert.equal(cut.complete, false);
  assert.equal(scans.after('k'), '');
  const done = scans.step('k', { next: null, items: [] });
  assert.equal(done.complete, true);
  assert.deepEqual(done.items, [], 'the earlier find is not part of a read that started over');
  // a step that continues AFTER a place keeps what the scan held
  scans.step('k', { next: W1, items: [item('bb')], readable: false });
  const kept = scans.step('k', { next: null, items: [] });
  assert.deepEqual(senders(kept.items), ['bb']);
});
