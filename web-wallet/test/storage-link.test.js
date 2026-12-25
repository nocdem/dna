// "Connect to this computer" — src/storage-link.js, the parts of the Connect site
// (contract /opt/dna/tasks/ls/gui/connect-contract.md sections 1, 4, 5).
//
// What it proves: the link of section 1 has exactly the parameters and form
// the program accepts (scheme, v=1, from, t = 32 hex, the request code
// percent-encoded, at most 1024 characters) and is refused for a bad source,
// token or code (the witness code too); base64url is canonical and strict (no
// padding, no foreign character, no leftover bits) and round-trips a real-size
// consent with non-ASCII text; the fragment reader accepts one well-formed
// answer and returns "damaged" / "too-long" for everything else (no dot, short
// or upper-case token, bad base64url, invalid UTF-8, empty, over 64 KB of data
// or 32 KB of text); the open request lives 30 minutes, is used once, a wrong
// token neither takes nor uses it up, and a new request replaces the old one;
// the page offers the program on Windows desktops only; the wallet is shown as
// 4…4; the listener answers only well-formed answer messages and tells the
// sender whether the answer was taken; the answer tab takes the address clean,
// ends in "handed", "no request" or "copy" as the acks say, and puts every text
// in with textContent.
// Run: node --test test/storage-link.test.js. Nothing is written anywhere.
// What would make it fail: a changed parameter name or order in the link, a
// lenient base64url decoder, a request that survives its first use or its 30
// minutes, a listener that answers a message of another shape, or markup built
// from the answer.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ANSWER_CHANNEL, ANSWER_TAB_TEXTS, ANSWER_WAIT_MS, MAX_ANSWER_DATA, MAX_CONSENT_BYTES, MAX_LINK_LENGTH, REQUEST_TTL_MS,
  base64urlDecode, base64urlEncode, buildStorageLink, createOpenRequest, isWindowsDesktop, listenForAnswers, makeToken,
  parseAnswerFragment, shortWallet, showAnswerTab, takeAnswerFromAddress
} from '../src/storage-link.js';

const OWNER = '2f0d' + 'ab'.repeat(60) + 'a91c', CHAIN = '77'.repeat(32), TOKEN = '0123456789abcdef0123456789abcdef';
const CODE = `nodus-consent-v1:storage:${OWNER}:1710:${CHAIN}`;
const enc = text => base64urlEncode(new TextEncoder().encode(text));

test('link: the parameters of contract section 1, the code percent-encoded', () => {
  const link = buildStorageLink({ from: 'connect', token: TOKEN, code: CODE });
  assert.equal(link, `nodus-storage:connect?v=1&from=connect&t=${TOKEN}&code=nodus-consent-v1%3Astorage%3A${OWNER}%3A1710%3A${CHAIN}`);
  assert.ok(link.length <= MAX_LINK_LENGTH);
  const url = new URL(link.replace('nodus-storage:connect', 'http://x/connect'));
  assert.equal(url.searchParams.get('code'), CODE, 'the program reads the code back unchanged');
});

test('link: a bad source, token or code is never made (the witness code included)', () => {
  const ok = { from: 'connect', token: TOKEN, code: CODE };
  for (const from of ['ext', 'web', 'phone', '', undefined]) assert.throws(() => buildStorageLink({ ...ok, from }), /source/, String(from));
  for (const token of ['', TOKEN.toUpperCase(), TOKEN.slice(1), TOKEN + '0', 'g'.repeat(32), 5, undefined]) assert.throws(() => buildStorageLink({ ...ok, token }), /token/);
  for (const code of [
    CODE.replace(':storage:', ':witness:'), CODE.replace(OWNER, OWNER.slice(2)), CODE.replace(':1710:', ':0:'), CODE.replace(':1710:', ':01710:'),
    CODE.replace(':1710:', ':x:'), CODE.replace(CHAIN, CHAIN.slice(2)), `${CODE}:extra`, ` ${CODE}`, CODE.replace('nodus-consent-v1', 'nodus-consent-v2'),
    CODE.toUpperCase(), '', undefined
  ]) assert.throws(() => buildStorageLink({ ...ok, code }), /code/, String(code));
});

test('token: 32 lowercase hex from the random source, never the same twice, no source = an error', () => {
  const a = makeToken(), b = makeToken();
  assert.match(a, /^[0-9a-f]{32}$/);
  assert.notEqual(a, b);
  assert.throws(() => makeToken({}), /random/);
  assert.throws(() => makeToken(null), /random/);
});

test('base64url: canonical, no padding, strict; round-trips a consent-size text with non-ASCII', () => {
  const vectors = [['', ''], ['f', 'Zg'], ['fo', 'Zm8'], ['foo', 'Zm9v'], ['foob', 'Zm9vYg'], ['fooba', 'Zm9vYmE'], ['foobar', 'Zm9vYmFy']];
  for (const [text, encoded] of vectors) {
    assert.equal(enc(text), encoded);
    assert.equal(new TextDecoder().decode(base64urlDecode(encoded)), text);
  }
  assert.equal(base64urlEncode(new Uint8Array([0xfb, 0xff, 0xfe])), '-__-', 'the URL alphabet, not + and /');
  assert.deepEqual([...base64urlDecode('-__-')], [0xfb, 0xff, 0xfe]);
  const big = `nodus-valbind-consent v1\n${'é€𝄞'.repeat(2000)}\n${'ab'.repeat(7000)}`;
  assert.equal(new TextDecoder().decode(base64urlDecode(enc(big))), big);
  for (const bad of ['Z', 'Zg=', 'Zg==', 'Zm9v+', 'Zm9v/', 'Zm 9v', 'Zh', 'Zm9', 'Zm9vY', 'é', 'Zm9v\n']) assert.equal(base64urlDecode(bad), null, JSON.stringify(bad));
  assert.equal(base64urlDecode(undefined), null);
  assert.equal(base64urlDecode(5), null);
});

test('fragment: one well-formed answer is read; no answer at all is null; every damaged form is refused', () => {
  const text = 'nodus-valbind-consent v1\nexpiry 1700\n';
  assert.deepEqual(parseAnswerFragment(`#storage-answer=${TOKEN}.${enc(text)}`), { ok: true, t: TOKEN, consent: text });
  for (const other of ['', '#', '#nodus-roles', '#send-form', '#storage-answer', '#Storage-Answer=x', 'storage-answer=x', undefined, null, 5]) assert.equal(parseAnswerFragment(other), null, String(other));
  const damaged = hash => assert.deepEqual(parseAnswerFragment(hash), { ok: false, reason: 'damaged' }, hash.slice(0, 80));
  damaged('#storage-answer=');
  damaged(`#storage-answer=${TOKEN}`);
  damaged(`#storage-answer=${TOKEN}.`);
  damaged(`#storage-answer=${TOKEN.slice(1)}.${enc(text)}`);
  damaged(`#storage-answer=${TOKEN}0.${enc(text)}`);
  damaged(`#storage-answer=${TOKEN.toUpperCase()}.${enc(text)}`);
  damaged(`#storage-answer=${TOKEN}x.${enc(text)}`);
  damaged(`#storage-answer=${TOKEN}.${enc(text)}.${enc(text)}`);
  damaged(`#storage-answer=${TOKEN}.${enc(text)}=`);
  damaged(`#storage-answer=${TOKEN}.Zm9v+`);
  damaged(`#storage-answer=${TOKEN}.${base64urlEncode(new Uint8Array([0xff, 0xfe, 0xfd]))}`);
  damaged(`#storage-answer=${TOKEN}.${enc('   \n ')}`);
  const tooLongData = '#storage-answer=' + TOKEN + '.' + 'A'.repeat(MAX_ANSWER_DATA + 1);
  assert.deepEqual(parseAnswerFragment(tooLongData), { ok: false, reason: 'too-long' });
  const tooLongText = `#storage-answer=${TOKEN}.${base64urlEncode(new Uint8Array(MAX_CONSENT_BYTES + 1).fill(97))}`;
  assert.deepEqual(parseAnswerFragment(tooLongText), { ok: false, reason: 'too-long' });
  const atLimit = parseAnswerFragment(`#storage-answer=${TOKEN}.${base64urlEncode(new Uint8Array(MAX_CONSENT_BYTES).fill(97))}`);
  assert.equal(atLimit.ok, true, 'exactly 32 KB of text is taken');
});

test('open request: longer than the program may take to answer (15 minutes for the link, 200 s and 90 s for its check)', () => {
  assert.ok(REQUEST_TTL_MS > (15 * 60 + 200 + 90) * 1000);
});

test('open request: one at a time, 30 minutes, used once; a wrong token does not use it up', () => {
  let clock = 1000, n = 0;
  const request = createOpenRequest({ now: () => clock, random: () => `t${++n}` });
  assert.deepEqual(request.take('t1'), { ok: false, reason: 'none' });
  assert.equal(request.isOpen(), false);
  const first = request.open();
  assert.equal(first, 't1');
  assert.equal(request.isOpen(), true);
  assert.deepEqual(request.take('nope'), { ok: false, reason: 'wrong' });
  assert.deepEqual(request.take(undefined), { ok: false, reason: 'wrong' });
  assert.equal(request.isOpen(), true, 'a wrong token left the request open');
  assert.deepEqual(request.take('t1'), { ok: true });
  assert.deepEqual(request.take('t1'), { ok: false, reason: 'none' }, 'used once');
  const second = request.open(), third = request.open();
  assert.deepEqual(request.take(second), { ok: false, reason: 'wrong' }, 'a new request replaced the old one');
  clock += REQUEST_TTL_MS;
  assert.deepEqual(request.take(third), { ok: true }, 'exactly 30 minutes is still inside');
  request.open();
  clock += REQUEST_TTL_MS + 1;
  assert.equal(request.isOpen(), false);
  assert.deepEqual(request.take('t4'), { ok: false, reason: 'expired' });
  assert.deepEqual(request.take('t4'), { ok: false, reason: 'none' }, 'an old request is dropped');
  const kept = request.open();
  request.cancel();
  assert.deepEqual(request.take(kept), { ok: false, reason: 'none' });
});

test('the program is offered on Windows desktops only', () => {
  const chromeWin = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36';
  assert.equal(isWindowsDesktop({ userAgentData: { platform: 'Windows', mobile: false }, userAgent: chromeWin }), true);
  assert.equal(isWindowsDesktop({ userAgent: chromeWin }), true, 'Firefox: the user-agent text');
  assert.equal(isWindowsDesktop({ userAgentData: { platform: 'Linux', mobile: false }, userAgent: chromeWin }), false, 'the browser\'s own platform decides first');
  assert.equal(isWindowsDesktop({ userAgentData: { platform: 'macOS', mobile: false }, userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)' }), false);
  assert.equal(isWindowsDesktop({ userAgentData: { platform: 'Android', mobile: true }, userAgent: 'Mozilla/5.0 (Linux; Android 14) Mobile' }), false);
  assert.equal(isWindowsDesktop({ userAgentData: { platform: 'Windows', mobile: true } }), false);
  assert.equal(isWindowsDesktop({ userAgent: 'Mozilla/5.0 (Windows Phone 10.0; Android 6.0.1) Mobile Safari/537.36 Edge/14' }), false);
  assert.equal(isWindowsDesktop({ userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0' }), false);
  assert.equal(isWindowsDesktop({ userAgentData: { platform: '' }, userAgent: chromeWin }), true, 'an empty platform falls back to the text');
  assert.equal(isWindowsDesktop({}), false);
  assert.equal(isWindowsDesktop(), false);
});

test('wallet short form: four characters, an ellipsis, four (the drawing of the program)', () => {
  assert.equal(shortWallet(OWNER), '2f0d…a91c');
  assert.throws(() => shortWallet(OWNER.slice(1)), /fingerprint/);
  assert.throws(() => shortWallet(OWNER.toUpperCase()), /fingerprint/);
  assert.throws(() => shortWallet(undefined), /fingerprint/);
});

// A channel pair on one bus: what one end posts, the other ends receive (not its own).
function bus() {
  const ends = [];
  return () => {
    const target = new EventTarget(), end = {
      addEventListener: (type, fn) => target.addEventListener(type, fn),
      removeEventListener: (type, fn) => target.removeEventListener(type, fn),
      postMessage(data) { for (const other of ends) if (other !== end) other.deliver(data); },
      deliver(data) { target.dispatchEvent(Object.assign(new Event('message'), { data })); },
      close() { end.closed = true; ends.splice(ends.indexOf(end), 1); }, closed: false
    };
    ends.push(end);
    return end;
  };
}

test('listener: answers only well-formed answers, and says whether the answer was taken', () => {
  const make = bus(), mine = make(), theirs = make(), acks = [];
  theirs.addEventListener('message', event => acks.push(event.data));
  const taken = [];
  const stop = listenForAnswers({ channel: mine, accept: (t, consent) => { taken.push([t, consent]); return consent === 'good'; } });
  const id = 'ab'.repeat(16);
  theirs.postMessage({ type: 'answer', id, t: TOKEN, consent: 'good' });
  theirs.postMessage({ type: 'answer', id, t: TOKEN, consent: 'bad' });
  assert.deepEqual(acks, [{ type: 'ack', id, accepted: true }, { type: 'ack', id, accepted: false }]);
  const before = acks.length, seen = taken.length;
  for (const junk of [
    null, 'x', 5, [], {}, { type: 'ack', id, accepted: true }, { type: 'answer', id: 'short', t: TOKEN, consent: 'good' }, { type: 'answer', id, t: 'T', consent: 'good' },
    { type: 'answer', id, t: TOKEN, consent: '' }, { type: 'answer', id, t: TOKEN, consent: 7 }, { type: 'answer', id, t: TOKEN, consent: 'a'.repeat(MAX_CONSENT_BYTES + 1) },
    { type: 'answer', id: id.toUpperCase(), t: TOKEN, consent: 'good' }
  ]) theirs.postMessage(junk);
  assert.equal(acks.length, before, 'no reply to a message of another shape');
  assert.equal(taken.length, seen, 'and nothing was offered to accept');
  stop();
  theirs.postMessage({ type: 'answer', id, t: TOKEN, consent: 'good' });
  assert.equal(acks.length, before, 'stopped: the listener no longer answers');
});

test('listener: an accept that throws answers "not taken", never silence', () => {
  const make = bus(), mine = make(), theirs = make(), acks = [];
  theirs.addEventListener('message', event => acks.push(event.data));
  listenForAnswers({ channel: mine, accept: () => { throw new Error('boom'); } });
  const id = 'cd'.repeat(16);
  theirs.postMessage({ type: 'answer', id, t: TOKEN, consent: 'good' });
  assert.deepEqual(acks, [{ type: 'ack', id, accepted: false }]);
});

test('the address is taken clean; an address with no answer is left alone', () => {
  const calls = [];
  const history = { replaceState: (...args) => calls.push(args) };
  const text = 'nodus-valbind-consent v1\n';
  const got = takeAnswerFromAddress({ hash: `#storage-answer=${TOKEN}.${enc(text)}`, pathname: '/', search: '?x=1' }, history);
  assert.deepEqual(got, { ok: true, t: TOKEN, consent: text });
  assert.deepEqual(calls, [[null, '', '/?x=1']], 'the fragment is gone from the address at once');
  const damaged = takeAnswerFromAddress({ hash: `#storage-answer=${TOKEN}.%%%`, pathname: '/', search: '' }, history);
  assert.equal(damaged.ok, false);
  assert.equal(calls.length, 2, 'a damaged answer is taken out of the address too');
  assert.equal(takeAnswerFromAddress({ hash: '#nodus-roles', pathname: '/', search: '' }, history), null);
  assert.equal(takeAnswerFromAddress({ hash: '', pathname: '/', search: '' }, history), null);
  assert.equal(calls.length, 2, 'an address with no answer is not touched');
});

// A document of just enough shape to see what the answer tab writes.
function fakeDocument() {
  const node = tag => ({
    tag, children: [], className: '', textContent: '', value: '', attrs: {}, removed: false,
    append(...kids) { this.children.push(...kids); }, setAttribute(k, v) { this.attrs[k] = v; }, remove() { this.removed = true; }, select() { this.selected = true; }
  });
  const body = node('body');
  return { body, createElement: node };
}
const walk = (n, out = []) => { out.push(n); for (const c of n.children) walk(c, out); return out; };
const texts = box => walk(box).filter(n => n.tag === 'p').map(n => n.textContent);
function timers() {
  const list = [];
  return { setTimer: (fn, ms) => { list.push({ fn, ms }); return list.length - 1; }, clearTimer: i => { if (list[i]) list[i].cleared = true; }, list };
}

test('answer tab: a taken answer says "handed"; the markup of the answer is never read as markup', () => {
  const make = bus(), tab = make(), holder = make(), doc = fakeDocument(), clock = timers();
  const evil = '<img src=x onerror=alert(1)>';
  listenForAnswers({ channel: holder, accept: (t, consent) => consent === evil && t === TOKEN });
  const shown = showAnswerTab({ ok: true, t: TOKEN, consent: evil }, { document: doc, Channel: function Channel() { return tab; }, ...clock });
  assert.equal(clock.list[0].ms, ANSWER_WAIT_MS);
  const box = doc.body.children[0];
  assert.equal(box.className, 'storage-answer-tab');
  assert.deepEqual(texts(box), [ANSWER_TAB_TEXTS.handed]);
  assert.equal(clock.list[0].cleared, true, 'the wait is over once taken');
  assert.equal(tab.closed, true);
  assert.equal(walk(box).some(n => n.tag === 'textarea'), false, 'a taken answer is not shown again');
  shown.dispose();
  assert.equal(box.removed, true);
});

test('answer tab: refused by every tab says no request is open; the text is not shown', () => {
  const make = bus(), tab = make(), a = make(), b = make(), doc = fakeDocument(), clock = timers();
  listenForAnswers({ channel: a, accept: () => false });
  listenForAnswers({ channel: b, accept: () => false });
  showAnswerTab({ ok: true, t: TOKEN, consent: 'secret-consent' }, { document: doc, Channel: function Channel() { return tab; }, ...clock });
  const box = doc.body.children[0];
  assert.deepEqual(texts(box), [], 'nothing is said before the wait is over: another tab may still take it');
  clock.list[0].fn();
  assert.deepEqual(texts(box), [ANSWER_TAB_TEXTS.noRequest]);
  assert.equal(walk(box).some(n => n.value === 'secret-consent'), false);
});

test('answer tab: no tab answers -> the text with Copy; Copy writes it to the clipboard, or says it cannot', async () => {
  const make = bus(), tab = make(), doc = fakeDocument(), clock = timers(), written = [];
  showAnswerTab({ ok: true, t: TOKEN, consent: 'the consent' }, { document: doc, Channel: function Channel() { return tab; }, ...clock, clipboard: { writeText: async text => { written.push(text); } } });
  const box = doc.body.children[0];
  clock.list[0].fn();
  assert.deepEqual(texts(box)[0], ANSWER_TAB_TEXTS.noTab);
  const area = walk(box).find(n => n.tag === 'textarea'), copy = walk(box).find(n => n.tag === 'button');
  assert.equal(area.value, 'the consent');
  assert.equal(area.readOnly, true);
  assert.equal(copy.textContent, 'Copy');
  await copy.onclick();
  assert.deepEqual(written, ['the consent']);
  assert.equal(texts(box).at(-1), 'Copied.');
  const doc2 = fakeDocument(), clock2 = timers(), make2 = bus();
  showAnswerTab({ ok: true, t: TOKEN, consent: 'x' }, { document: doc2, Channel: function Channel() { return make2(); }, ...clock2, clipboard: { writeText: async () => { throw new Error('denied'); } } });
  clock2.list[0].fn();
  const copy2 = walk(doc2.body.children[0]).find(n => n.tag === 'button');
  await copy2.onclick();
  assert.equal(texts(doc2.body.children[0]).at(-1), ANSWER_TAB_TEXTS.copyUnavailable);
});

test('answer tab: a damaged answer says so, posts nothing and shows no text; no channel in the browser -> the copy text at once', () => {
  const make = bus(), tab = make(), watcher = make(), seen = [], doc = fakeDocument(), clock = timers();
  watcher.addEventListener('message', event => seen.push(event.data));
  showAnswerTab({ ok: false, reason: 'damaged' }, { document: doc, Channel: function Channel() { return tab; }, ...clock });
  assert.deepEqual(texts(doc.body.children[0]), [ANSWER_TAB_TEXTS.damaged]);
  assert.deepEqual(seen, []);
  assert.equal(clock.list.length, 0, 'no wait for an answer that was never offered');
  const doc2 = fakeDocument(), clock2 = timers();
  showAnswerTab({ ok: true, t: TOKEN, consent: 'kept' }, { document: doc2, Channel: undefined, ...clock2 });
  const box2 = doc2.body.children[0];
  assert.equal(texts(box2)[0], ANSWER_TAB_TEXTS.noTab, 'a browser with no channel shows the text to copy at once');
  assert.equal(walk(box2).find(n => n.tag === 'textarea').value, 'kept');
  assert.equal(clock2.list.length, 0);
});

test('the channel name is the one the contract tests use', () => {
  assert.equal(ANSWER_CHANNEL, 'nodus-storage-answer-v1');
});
