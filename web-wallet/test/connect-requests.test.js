// Contact request privacy, the pure page rules (plan 2026-12-23-contact-request-
// privacy.md 4.4, 4.7, D-4; T-9, T-15): the salt rule of an accepted request,
// the rule that tells which request an acceptance answers, and the rule that
// decides whether the sentence about older-version requests is shown.
// Pure functions of src/connect/ui/text.js: no DOM, no module, no network.
// The same rules run against the shared vectors (connect-rules-vectors.test.js,
// rules.json) and in C (connect/tests/test_nc_rules.c).
// How it could pass falsely: it checks the functions, not the page's calls to
// them; the calls (messages.js syncRequests, completeOutgoing, accept) are
// covered by connect-session.test.js and browser-contact-recovery.js.
import test from 'node:test';
import assert from 'node:assert/strict';
import { acceptedSalt, responseAnswers, oldFormatShown, OLD_FORMAT_REQUESTS_TEXT, OLD_FORMAT_OWN_TEXT } from '../src/connect/ui/text.js';

const OTHER = 'cd'.repeat(64), S1 = '11'.repeat(32), S2 = '22'.repeat(32), ZERO = '00'.repeat(32);
const mineOf = salt => ({ fp: OTHER, salt });

test('acceptedSalt: the acceptance\'s salt first, else ours, else none (D-4)', () => {
  assert.equal(acceptedSalt({ fp: OTHER, salt: S1 }, { sender: OTHER, salt: S2 }), S2, 'a known contact answers with the salt it holds: theirs wins');
  assert.equal(acceptedSalt({ fp: OTHER, salt: S1 }, { sender: OTHER }), S1, 'theirs missing: ours');
  assert.equal(acceptedSalt({ fp: OTHER, salt: S1 }, { sender: OTHER, salt: null }), S1);
  assert.equal(acceptedSalt({ fp: OTHER, salt: S1 }, { sender: OTHER, salt: '' }), S1);
  assert.equal(acceptedSalt(undefined, { sender: OTHER, salt: S2 }), S2, 'no pending entry: theirs');
  assert.equal(acceptedSalt(undefined, { sender: OTHER }), null);
  assert.equal(acceptedSalt({ fp: OTHER }, { sender: OTHER }), null);
  assert.throws(() => acceptedSalt({ salt: S1 }, null), TypeError, 'an acceptance that was not read is not a salt');
  // The rule filters nothing: the module never delivers an all-zero salt (it refuses it both ways).
  assert.equal(acceptedSalt({ fp: OTHER, salt: ZERO }, { sender: OTHER, salt: S2 }), S2);
  assert.equal(acceptedSalt({ fp: OTHER, salt: S1 }, { sender: OTHER, salt: ZERO }), ZERO, 'a zero salt of theirs is returned as it is');
  assert.equal(acceptedSalt({ fp: OTHER, salt: ZERO }, { sender: OTHER }), ZERO);
});

test('responseAnswers: only the salt the acceptance names decides, and time decides nothing (4.4 rule 1)', () => {
  const mine = { fp: OTHER, salt: S1, at: '1791500000' };
  assert.equal(responseAnswers(mine, { sender: OTHER, answers: S1, timestamp: '1' }), true, 'equal: true, even with an earlier clock');
  assert.equal(responseAnswers(mine, { sender: OTHER, answers: S1, timestamp: '9999999999' }), true, 'and with a later one');
  assert.equal(responseAnswers(mine, { sender: OTHER, answers: S2, timestamp: '1791500000' }), false, 'another request\'s salt: false, even in the same second');
  assert.equal(responseAnswers(mine, { sender: OTHER, salt: S1 }), false, '`salt` is the pair\'s salt, not the answered one');
  for (const answers of [undefined, null, '', ZERO, S1.slice(2), 5, true]) {
    assert.equal(responseAnswers(mine, { sender: OTHER, answers }), false, `answers ${JSON.stringify(answers)}`);
  }
  // Upper case must be tested with a salt that HAS letters (S1 is all digits: upper case changes nothing).
  const HEXL = 'ab'.repeat(32);
  assert.notEqual(HEXL.toUpperCase(), HEXL);
  assert.equal(responseAnswers(mineOf(HEXL), { sender: OTHER, answers: HEXL }), true);
  assert.equal(responseAnswers(mineOf(HEXL), { sender: OTHER, answers: HEXL.toUpperCase() }), false, 'differs only in case');
  assert.equal(responseAnswers(mineOf(HEXL.toUpperCase()), { sender: OTHER, answers: HEXL.toUpperCase() }), false, 'equal but not lowercase hex');
});

test('responseAnswers: a pending entry without a usable salt is never answered, and null never equals null', () => {
  for (const salt of [undefined, null, '', ZERO, 5, true, 'zz'.repeat(32)]) {
    assert.equal(responseAnswers({ fp: OTHER, salt }, { sender: OTHER, answers: salt }), false, `salt ${JSON.stringify(salt)} on both sides`);
    assert.equal(responseAnswers({ fp: OTHER, salt }, { sender: OTHER, answers: S1 }), false);
  }
  assert.equal(responseAnswers({ fp: OTHER, salt: ZERO }, { sender: OTHER, answers: ZERO }), false, 'all zero on both sides: an unset salt, never an offer');
  assert.equal(responseAnswers(undefined, { sender: OTHER, answers: S1 }), false);
  assert.equal(responseAnswers(null, { sender: OTHER, answers: S1 }), false);
  assert.equal(responseAnswers(mineOf(S1), null), false, 'an acceptance that was not read');
  assert.equal(responseAnswers(mineOf(S1), undefined), false);
});
test('oldFormatShown: once, only for writers this device does not know, ignoring anything but fingerprints (4.7)', () => {
  const W1 = 'a1'.repeat(64), W2 = 'b2'.repeat(64), contact = 'c3'.repeat(64);
  const known = new Set([contact]);
  const isKnown = fp => known.has(fp);
  assert.equal(oldFormatShown([W1], isKnown), true);
  assert.equal(oldFormatShown([W1, W2], isKnown), true, 'a boolean: one sentence however many entries there are');
  assert.equal(oldFormatShown([], isKnown), false);
  assert.equal(oldFormatShown([contact], isKnown), false, 'a contact, a pending request or a declined sender: an acceptance of a finished pair raises nothing');
  assert.equal(oldFormatShown([contact, W1], isKnown), true, 'one unknown writer is enough');
  for (const bad of [undefined, null, 'x', {}, [5], [null], ['short'], [W1.toUpperCase()]]) assert.equal(oldFormatShown(bad, isKnown), false, JSON.stringify(bad));
});

test('the two sentences of 4.7 are the plan\'s, and name nobody', () => {
  assert.equal(OLD_FORMAT_REQUESTS_TEXT, 'A request from an older version of Nodus Connect came and cannot be opened; ask the person you expect to update Nodus Connect and send it again.');
  assert.equal(OLD_FORMAT_OWN_TEXT, 'Sent with an older version of Nodus Connect. They can no longer open it.');
});
