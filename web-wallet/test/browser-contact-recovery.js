// Bounded recovery regression: real shipped WASM/state codec/history encryption
// and Chromium IndexedDB, with explicit synthetic network exports. Public test
// mnemonic vectors only; no real identity, node, account or message send.
// Requires npm dependencies, built send.wasm, Chromium. No compile flags.
// CONTACT_RECOVERY_REMOTE=1 exercises the extension's public snapshot renderer;
// otherwise the receiver is the web renderer. CHROMIUM_PATH selects Chromium.
// All non-local requests/WebSockets are refused; temporary browser/server close.
// This cannot prove real node availability, actual Mina's missing-list cause,
// or exactly-once network delivery through a crash after an acknowledged write.
// Contact request privacy (plan 2026-12-23-contact-request-privacy.md, T-15,
// T-16, T-9): an acceptance completes a pending request only when its
// `answers` is the salt that request offered (never by time); the status of
// each request write gives its own text and takes the "accepting" mark back
// or leaves it; the sentence about older-version requests and the row "Sent
// with an older version" with "Send again"; and, with CONTACT_RECOVERY_REMOTE=1,
// the extension window sends the time of the request it shows and the worker
// holds every salt. The fake module gives every request its own salt
// (contact-recovery-fixture.js freshSalt): a fixture with one salt for all
// could not tell the requests apart, and every case here would pass falsely.
// A fake module cannot show that the real one writes `answers`; that is
// browser-connect-node.js. The packaged extension is browser-extension-connect.js.
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { startPreview } from './preview-server.js';

const port = 4194, errors = [], outside = [];
const server = await startPreview(['node_modules/vite/bin/vite.js', '--host', '127.0.0.1', '--port', String(port), '--strictPort'], port);
const url = server.url, harness = `${url}/__recovery.html`;
let browser;
try {
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || '/usr/bin/chromium', headless: true });
  const page = await browser.newPage(); page.setDefaultTimeout(20000);
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', route => {
    const r = route.request();
    if (r.url() === harness) return route.fulfill({ contentType: 'text/html', body: '<!doctype html><link rel="stylesheet" href="/src/style.css"><link rel="stylesheet" href="/src/connect/ui/messenger.css"><main id="recovery"></main>' });
    if (r.url().startsWith(`${url}/`) && r.method() === 'GET') return route.continue();
    outside.push(r.url()); return route.abort();
  });
  await page.routeWebSocket(() => true, socket => { outside.push(socket.url()); socket.close(); });
  await page.goto(harness);
  await page.clock.install({ time: new Date('2026-10-31T12:00:00Z') });
  await page.evaluate(async remote => {
    const { recoveryFixture } = await import('/test/contact-recovery-fixture.js');
    window.r = await recoveryFixture(document.querySelector('#recovery'), remote);
  }, process.env.CONTACT_RECOVERY_REMOTE === '1');
  const state = label => page.evaluate(label => r.state(label), label);
  const sync = label => page.evaluate(label => r.action(label, 'sync'), label);
  const open = async label => {
    const first = await page.evaluate(label => r.open(label), label);
    if (first.phase !== 'open') console.error('Synthetic session log', await page.evaluate(async () => (await import('/src/session-log.js')).sessionLog.text()));
    assert.equal(first.phase, 'open', JSON.stringify(first));
    await page.waitForFunction(label => r.state(label).caughtUp, label);
  };
  const a = await page.evaluate(() => r.actors.a.fp), b = await page.evaluate(() => r.actors.b.fp);
  const approvals = () => page.evaluate(() => r.net.writes.filter(w => w.name === 'nc_request_approve'));
  const accept = () => page.evaluate(() => r.press('b', r.actors.a.fp).catch(e => ({ error: e.message })));
  // Each injected request has its own salt, like every request the module writes.
  const injectOrdinary = timestamp => page.evaluate(timestamp => { r.put(r.actors.b.fp, r.record(r.actors.a.fp, false, r.freshSalt(), timestamp)); }, timestamp);
  const REQUEST_STATUS_TEXT = await page.evaluate(async () => (await import('/src/connect/core.js')).REQUEST_STATUS_TEXT);
  const OLD_FORMAT_REQUESTS_TEXT = await page.evaluate(async () => (await import('/src/connect/ui/text.js')).OLD_FORMAT_REQUESTS_TEXT);
  const OLD_FORMAT_OWN_TEXT = await page.evaluate(async () => (await import('/src/connect/ui/text.js')).OLD_FORMAT_OWN_TEXT);
  const remoteMode = process.env.CONTACT_RECOVERY_REMOTE === '1';
  await open('b');
  const history = await page.evaluate(() => r.messageBytes('b'));
  assert.equal((await state('b')).messages[0].text, 'KEPT SYNTHETIC HISTORY');
  await page.evaluate(() => { r.net.outcomes[r.actors.a.fp] = 'empty'; });
  await open('a');
  assert.equal((await state('a')).contacts.length, 0);
  await page.evaluate(() => r.action('a', 'contactAdd', { input: r.actors.b.fp }));
  const ordinary = await page.evaluate(() => structuredClone(r.net.inbox[r.actors.b.fp][0]));
  await sync('b'); await page.evaluate(() => r.requests());
  assert.equal((await state('b')).requests.length, 1, 'known receiver must expose an ordinary restored-sender request');
  assert.equal((await state('b')).contacts.filter(c => c.fp === a).length, 1);
  const row = page.locator('.request-row').filter({ has: page.getByRole('button', { name: 'Reconnect', exact: true }) });
  assert.equal(await row.count(), 1, 'existing contact has an explicit Reconnect prompt');
  assert.doesNotMatch(await row.innerText(), /Not a contact/);
  const publicRequest = (await state('b')).requests[0];
  assert.equal('salt' in publicRequest, false, 'extension projection never exposes request salts');
  assert.equal('answers' in publicRequest, false, 'extension projection never exposes the answered salt');
  assert.equal(JSON.stringify(await state('b')).includes(ordinary.salt), false, 'the offered salt of a request is nowhere in the public snapshot');
  assert.equal('requestRecovery' in (await state('b')), false, 'durable receipts stay private');
  if (process.env.RECOVERY_SCREENSHOT) await page.screenshot({ path: process.env.RECOVERY_SCREENSHOT, fullPage: true });
  for (let n = 0; n < 3; n++) await sync('b');
  assert.equal((await approvals()).length, 0, 'polling never sends an acceptance');
  // An acceptance response from an existing peer is not a reconnect request.
  await page.evaluate(() => r.put(r.actors.b.fp, r.record(r.actors.a.fp, true, r.OFFER)));
  await sync('b'); assert.equal((await state('b')).requests.length, 0);
  assert.equal((await approvals()).length, 0);
  await page.evaluate(value => r.put(r.actors.b.fp, value), ordinary); await sync('b');
  // Concurrent explicit accepts may only enter the transport once.
  await page.evaluate(() => {
    r.net.heldAck = new Promise(resolve => { r.releaseAck = resolve; });
    r.presses = [r.press('b', r.actors.a.fp), r.press('b', r.actors.a.fp)].map(p => p.catch(e => ({ error: e.message })));
  });
  await page.waitForFunction(() => r.net.writes.some(w => w.name === 'nc_request_approve'));
  assert.equal((await approvals()).length, 1);
  await page.evaluate(async () => { r.releaseAck(); r.net.heldAck = null; await Promise.all(r.presses); });
  assert.equal((await approvals())[0].args[1], '5a'.repeat(32), 'receiver replies with its established salt');
  assert.equal((await approvals())[0].args[2], ordinary.salt, 'and names the salt of the request it answers');
  await sync('a');
  assert.equal((await state('a')).contacts.filter(c => c.fp === b).length, 1);
  assert.equal((await state('a')).outgoing.length, 0);
  // A saved/reopened wallet is fresh=false even when it has never had a
  // network list. Keep the existing firstRecordAllowed policy: unknown
  // absence cannot prove that it is a restored list or a never-created list.
  const firstList = await page.evaluate(() => r.net.writes.filter(w => w.owner === r.actors.a.fp && w.name === 'nc_contacts_add'));
  assert.equal(firstList.length, 1, 'reopened wallet can create its first list under the existing never-seen gate');
  assert.equal(firstList[0].args[1], 1, 'first publication retains the existing first_ok contract');
  assert.ok(await page.evaluate(() => r.net.secondReads.filter(x => x.owner === r.actors.a.fp).length) >= 4, 'two nodes were asked before it was created and read it back afterwards');
  assert.equal((await approvals()).length, 1, 'acceptance completion never echoes another acceptance');
  await page.evaluate(value => r.put(r.actors.b.fp, value), ordinary);
  for (let n = 0; n < 3; n++) await sync('b');
  assert.equal((await state('b')).requests.length, 0, 'same request replay suppressed');
  await open('b'); await sync('b');
  assert.equal((await state('b')).requests.length, 0, 'receipt survives actual encrypted history reopen');
  await injectOrdinary(String(BigInt(ordinary.timestamp) - 1n)); await sync('b');
  assert.equal((await state('b')).requests.length, 0, 'older request replay suppressed');
  assert.deepEqual(await page.evaluate(() => r.messageBytes('b')), history, 'history ciphertext is unchanged');

  // An acceptance completes a pending request only when it names the salt
  // that request offered (`answers`); time decides nothing (plan 4.4, T-15).
  // The case that read "same salt, one second early, stays pending" contradicted
  // this and is two cases: an acceptance that answers ANOTHER request stays
  // pending even with a later clock, and one that answers THIS request
  // completes even with an earlier clock.
  await page.evaluate(() => r.action('a', 'contactAdd', { input: r.OTHER }));
  const pendingAt = await page.evaluate(() => r.state('a').outgoing.find(x => x.fp === r.OTHER).at);
  const offeredOther = await page.evaluate(() => r.net.offered[`${r.actors.a.fp}>${r.OTHER}`]);
  assert.match(offeredOther, /^[0-9a-f]{64}$/);
  assert.notEqual(offeredOther, '6b'.repeat(32), 'the request has a salt of its own, not the fixture\'s shared one');
  await page.evaluate(at => r.put(r.actors.a.fp, r.record(r.OTHER, true, r.OFFER, String(BigInt(at) + 5n), r.freshSalt())), pendingAt);
  await sync('a');
  assert.ok((await state('a')).outgoing.some(x => x.fp === '7c'.repeat(64)), 'answers another request, later clock: stays pending');
  assert.equal((await state('a')).contacts.some(x => x.fp === '7c'.repeat(64)), false);
  assert.equal((await state('a')).requests.some(x => x.sender === '7c'.repeat(64)), false, 'and is not shown while a request of ours is pending');
  await page.evaluate(at => r.put(r.actors.a.fp, r.record(r.OTHER, true, r.OFFER, at, null)), pendingAt);
  await sync('a');
  assert.ok((await state('a')).outgoing.some(x => x.fp === '7c'.repeat(64)), 'an acceptance that answers nothing completes nothing');
  await page.evaluate(([at, offered]) => r.put(r.actors.a.fp, r.record(r.OTHER, false, offered, at)), [pendingAt, offeredOther]);
  await sync('a');
  assert.ok((await state('a')).outgoing.some(x => x.fp === '7c'.repeat(64)), 'ordinary request does not act as an acceptance');
  await page.evaluate(([at, offered]) => r.put(r.actors.a.fp, r.record(r.OTHER, true, r.OFFER, String(BigInt(at) - 1n), offered)), [pendingAt, offeredOther]);
  await sync('a');
  assert.equal((await state('a')).outgoing.some(x => x.fp === '7c'.repeat(64)), false, 'answers this request, earlier clock: completes');
  assert.ok((await state('a')).contacts.some(x => x.fp === '7c'.repeat(64)));

  // A sends R1, withdraws it while B still sees it, sends R2 (plan 4.4, trace
  // of Kurultay 60 objection 60-01). B accepts R1: the acceptance answers S1,
  // A has R2 pending, nothing completes. R1 and R2 and the acceptance carry
  // the SAME second: time could not tell them apart. The acceptance of R2
  // completes.
  const P = '41'.repeat(64);
  await page.evaluate(P => r.action('a', 'contactAdd', { input: P }), P);
  const s1 = await page.evaluate(P => r.net.offered[`${r.actors.a.fp}>${P}`], P);
  await page.evaluate(P => r.action('a', 'contactWithdraw', { fp: P }), P);
  assert.equal((await state('a')).outgoing.some(x => x.fp === P), false, 'R1 withdrawn');
  await page.evaluate(P => r.action('a', 'contactAdd', { input: P }), P);
  const s2 = await page.evaluate(P => r.net.offered[`${r.actors.a.fp}>${P}`], P);
  assert.notEqual(s1, s2, 'R2 has its own salt');
  const pendingP = await page.evaluate(P => r.state('a').outgoing.find(x => x.fp === P).at, P);
  await page.evaluate(([P, at, s1]) => r.put(r.actors.a.fp, r.record(P, true, r.freshSalt(), at, s1)), [P, pendingP, s1]);
  await sync('a');
  assert.ok((await state('a')).outgoing.some(x => x.fp === P), 'the acceptance of R1 completes nothing');
  assert.equal((await state('a')).contacts.some(x => x.fp === P), false);
  await page.evaluate(([P, at, s2]) => r.put(r.actors.a.fp, r.record(P, true, r.freshSalt(), at, s2)), [P, pendingP, s2]);
  await sync('a');
  assert.equal((await state('a')).outgoing.some(x => x.fp === P), false, 'the acceptance of R2, in the same second, completes it');
  assert.ok((await state('a')).contacts.some(x => x.fp === P));
  await page.evaluate(() => r.put(r.actors.a.fp, r.record(r.REMOVED, true, r.OFFER)));
  await sync('a');
  assert.equal((await state('a')).contacts.some(x => x.fp === '8d'.repeat(64)), false, 'unsolicited acceptance is never automatic');
  assert.ok((await state('a')).requests.some(x => x.sender === '8d'.repeat(64)));
  await page.evaluate(() => r.press('a', r.REMOVED));
  assert.ok((await state('a')).contacts.some(x => x.fp === '8d'.repeat(64)));
  assert.equal((await approvals()).length, 1, 'explicit acceptance of a response sends no reciprocal ACK');

  // A failed local write must occur before any acceptance is sent.
  const newer = String(BigInt(ordinary.timestamp) + 1n);
  await injectOrdinary(newer); await sync('b');
  await page.evaluate(() => { r.net.failSeal = 1; }); await accept();
  assert.equal((await approvals()).length, 1, 'failed intent persistence sends nothing');
  assert.equal((await state('b')).requests.length, 1);
  // An uncertain transport result stays explicit; reopening never auto-sends.
  await page.evaluate(() => { r.net.failAck = true; }); await accept();
  assert.equal((await approvals()).length, 2);
  for (let n = 0; n < 3; n++) await sync('b');
  await open('b'); await sync('b');
  assert.equal((await approvals()).length, 2, 'pending intent is not an automatic retry');
  assert.equal((await state('b')).requests.length, 1, 'failed acceptance can be retried explicitly');
  await page.evaluate(() => { r.net.failAck = false; }); await accept();
  assert.equal((await approvals()).length, 3);
  assert.equal((await state('b')).requests.length, 0);
  // Successful network write + failed completion save: only save is retried.
  await injectOrdinary(String(BigInt(newer) + 1n)); await sync('b');
  await page.evaluate(() => { r.net.failAfterAck = true; }); await accept();
  assert.equal((await approvals()).length, 4);
  assert.equal((await state('b')).requests[0].saveOnly, true, 'successful reply with failed save offers save-only retry');
  await sync('b'); await accept();
  assert.equal((await approvals()).length, 4, 'same-session completion retry never repeats a successful ACK');
  await open('b'); await sync('b');
  assert.equal((await state('b')).requests.length, 0);

  // Each status of an acceptance (plan 4.2, 4.4, D-3): its own text, and the
  // saved "accepting" mark is taken back when nothing left this device (the
  // request is answered later as a fresh one, not offered as a Retry) and
  // stays after an uncertain attempt. Each case is checked again after the
  // history was reopened: the mark on disk says the same as the screen. It
  // could pass falsely only if the fake's `stage` were wrong; the table below
  // is the plan's, not the page's.
  const statusCases = [
    { status: 'no_key', stage: 'key', retry: false, tried: false },
    { status: 'unreadable', stage: 'key', retry: false, tried: false },
    { status: 'busy', stage: 'key', retry: false, tried: false },
    { status: 'clock', stage: 'store', retry: false, tried: false },
    { status: 'not_sent', stage: 'store', retry: false, tried: false },
    { status: 'busy', stage: 'store', retry: true, tried: true },
    { status: 'not_confirmed', stage: 'store', retry: true, tried: true, arrived: true }
  ];
  let stamp = BigInt(newer) + 3n;
  for (const c of statusCases) {
    const label = `${c.status} (${c.stage})`;
    stamp += 1n;
    await injectOrdinary(String(stamp)); await sync('b');
    const before = (await approvals()).length;
    await page.evaluate(c => { r.net.statuses.nc_request_approve = c; }, c);
    await accept();
    assert.equal((await state('b')).feedback.requestsStatus, REQUEST_STATUS_TEXT[c.status], `${label}: its own text`);
    assert.equal((await approvals()).length, before + (c.tried ? 1 : 0), `${label}: a write was ${c.tried ? '' : 'not '}tried`);
    let waiting = (await state('b')).requests.find(x => x.sender === a);
    assert.ok(waiting, `${label}: the request stays in the list`);
    assert.equal(waiting.retry === true, c.retry, `${label}: the accepting mark is ${c.retry ? 'kept' : 'taken back'}`);
    await open('b'); await sync('b');
    waiting = (await state('b')).requests.find(x => x.sender === a);
    assert.ok(waiting, `${label}: still in the list after a reopen`);
    assert.equal(waiting.retry === true, c.retry, `${label}: the saved mark says the same after a reopen`);
    await accept();
    assert.equal((await state('b')).requests.some(x => x.sender === a), false, `${label}: answered at the next press`);
    assert.equal((await approvals()).length, before + (c.tried ? 2 : 1), `${label}: one more acceptance`);
  }

  // The request that was shown is not necessarily the request that is held
  // when the button is pressed (plan 4.4 rule 5): the window sends the time
  // of the request it shows, and the worker refuses another one. The worker
  // is the one that holds the salts; no salt crosses.
  stamp += 1n; await injectOrdinary(String(stamp)); await sync('b');
  const shown = (await state('b')).requests.find(x => x.sender === a);
  stamp += 1n; await injectOrdinary(String(stamp)); await sync('b');
  const heldAfter = (await approvals()).length;
  assert.equal(await page.evaluate(([fp, timestamp]) => r.action('b', 'contactAccept', { fp, timestamp }).then(() => 'accepted', e => e.message), [a, shown.timestamp]),
    'This request is no longer waiting.', 'a request replaced between display and press is refused');
  assert.equal((await approvals()).length, heldAfter, 'and nothing was sent');
  const held = (await state('b')).requests.find(x => x.sender === a);
  assert.notEqual(held.timestamp, shown.timestamp);
  if (remoteMode) {
    // The press in the extension window's code (the remote renderer over the worker's session, as
    // this file builds it; NOT the packaged extension): it sends the time of the request on its screen.
    await page.evaluate(() => { r.net.actions.length = 0; r.requests(); });
    const reconnect = page.locator('.request-row').filter({ has: page.getByRole('button', { name: 'Reconnect', exact: true }) });
    assert.equal(await reconnect.count(), 1);
    await reconnect.getByRole('button', { name: 'Reconnect', exact: true }).click();
    await page.waitForFunction(() => r.net.actions.some(x => x.name === 'contactAccept'));
    const pressed = await page.evaluate(() => r.net.actions.find(x => x.name === 'contactAccept'));
    assert.deepEqual(Object.keys(pressed.fields).sort(), ['fp', 'timestamp'], 'the window sends the fingerprint and the time, nothing else');
    assert.equal(pressed.fields.timestamp, held.timestamp);
    await page.waitForFunction(() => !r.state('b').requests.some(x => x.sender === r.actors.a.fp));
  } else {
    await page.evaluate(([fp, timestamp]) => r.action('b', 'contactAccept', { fp, timestamp }), [a, held.timestamp]);
  }
  assert.equal((await approvals()).length, heldAfter + 1, 'the request that is held is answered');

  // R1 is on the screen; R2 replaces it IN THE SAME SECOND (another salt). The
  // button the user presses answers R2: the acceptance names R2's salt, not R1's
  // (receiver side of the same-second case; time cannot tell them apart).
  stamp += 1n;
  const second = String(stamp);
  const [saltR1, saltR2] = await page.evaluate(ts => {
    const one = r.freshSalt(), two = r.freshSalt();
    r.put(r.actors.b.fp, r.record(r.actors.a.fp, false, one, ts));
    return [one, two];
  }, second);
  await sync('b'); await page.evaluate(() => r.requests());
  await page.evaluate(([ts, two]) => r.put(r.actors.b.fp, r.record(r.actors.a.fp, false, two, ts)), [second, saltR2]);
  await sync('b');
  const beforeSecond = (await approvals()).length;
  const sameSecond = page.locator('.request-row').filter({ has: page.getByRole('button', { name: 'Reconnect', exact: true }) });
  assert.equal(await sameSecond.count(), 1, 'one row for the one request that is held');
  await sameSecond.getByRole('button', { name: 'Reconnect', exact: true }).click();
  await page.waitForFunction(n => r.net.writes.filter(w => w.name === 'nc_request_approve').length > n, beforeSecond);
  const answeredSecond = (await approvals()).at(-1).args;
  assert.equal(answeredSecond[2], saltR2, 'the acceptance names R2, the request that is held and shown');
  assert.notEqual(answeredSecond[2], saltR1);
  await page.waitForFunction(() => !r.state('b').requests.some(x => x.sender === r.actors.a.fp));

  // The same replacement, seen by a check that reads only a part of the box
  // (the rest follows with the next check): what is known stays then, and the
  // request read NOW still takes the place of the one it replaced.
  stamp += 1n;
  const third = String(stamp);
  const saltP2 = await page.evaluate(ts => {
    const two = r.freshSalt();
    r.put(r.actors.b.fp, r.record(r.actors.a.fp, false, r.freshSalt(), ts));
    return two;
  }, third);
  await sync('b');
  await page.evaluate(([ts, two]) => {
    r.put(r.actors.b.fp, r.record(r.actors.a.fp, false, two, ts));
    r.net.nextOf[r.actors.b.fp] = 'f0'.repeat(64);
  }, [third, saltP2]);
  await sync('b');
  const beforeThird = (await approvals()).length;
  await sameSecond.getByRole('button', { name: 'Reconnect', exact: true }).click();
  await page.waitForFunction(n => r.net.writes.filter(w => w.name === 'nc_request_approve').length > n, beforeThird);
  assert.equal((await approvals()).at(-1).args[2], saltP2, 'a partly read box: the acceptance names the request that was read last');
  await page.waitForFunction(() => !r.state('b').requests.some(x => x.sender === r.actors.a.fp));
  await page.evaluate(() => { delete r.net.nextOf[r.actors.b.fp]; });
  await sync('b');

  // One request, an uncertain attempt, then an attempt that sends nothing: the
  // mark of the first stays (the acceptance may have arrived), so the row still
  // offers Retry (plan 4.4: only a mark this attempt made is taken back).
  stamp += 1n;
  await injectOrdinary(String(stamp)); await sync('b');
  await page.evaluate(() => { r.net.statuses.nc_request_approve = { status: 'not_confirmed', stage: 'store', arrived: true }; });
  await accept();
  await page.evaluate(() => { r.net.statuses.nc_request_approve = { status: 'no_key', stage: 'key' }; });
  await accept();
  assert.equal((await state('b')).feedback.requestsStatus, REQUEST_STATUS_TEXT.no_key);
  assert.equal((await state('b')).requests.find(x => x.sender === a).retry, true, 'the mark of the uncertain attempt is not cleared by a later one that sent nothing');
  await accept();
  assert.equal((await state('b')).requests.some(x => x.sender === a), false);

  // The sentence about requests an older version wrote (plan 4.7): once, with
  // no name, only for writers this device does not know.
  const writersOld = ['42'.repeat(64), '43'.repeat(64)];
  await page.evaluate(([b, a]) => { r.net.oldFormat[b] = [a]; }, [b, a]);
  await sync('b'); await page.evaluate(() => r.requests());
  assert.equal(await page.locator('.request-old-format').count(), 0, 'a contact\'s old-format entry raises nothing');
  assert.equal((await state('b')).oldFormatRequests, false);
  await page.evaluate(([b, list]) => { r.net.oldFormat[b] = list; }, [b, writersOld]);
  await sync('b');
  assert.equal(await page.locator('.request-old-format').count(), 1, 'one sentence for two entries');
  assert.equal(await page.locator('.request-old-format').innerText(), OLD_FORMAT_REQUESTS_TEXT);
  assert.equal((await page.locator('.request-old-format').innerText()).includes('4242'), false, 'no name or ID in the sentence');
  assert.equal((await state('b')).oldFormatRequests, true, 'the extension window gets a yes/no field');
  assert.equal(JSON.stringify(await state('b')).includes(writersOld[0]), false, 'and not the writers');
  await page.evaluate(b => { r.net.oldFormat[b] = []; }, b);
  await sync('b');
  assert.equal(await page.locator('.request-old-format').count(), 0, 'gone when the box has none');

  // Our own pending request that was written with an older version: the row
  // says so and offers "Send again" (4.7). Asked once per session; sending
  // again is not refused as "already sent".
  const Q = '44'.repeat(64);
  await page.evaluate(Q => { r.net.ownFormat[Q] = 'old'; }, Q);
  await page.evaluate(Q => r.action('b', 'contactAdd', { input: Q }), Q);
  // A request sent in THIS session is in the new format and is not asked about;
  // the pending request of an older session is. The saved wallet keeps it, so
  // reopening is the older session (the fake answers 'old' for it).
  await sync('b');
  assert.equal(await page.evaluate(Q => r.net.ownReads.filter(x => x.to === Q).length, Q), 0, 'a request sent in this session is not asked about');
  await open('b'); await sync('b'); await sync('b'); await sync('b'); await page.evaluate(() => r.requests());
  assert.equal((await state('b')).outgoing.find(x => x.fp === Q).oldFormat, true);
  assert.equal(await page.evaluate(Q => r.net.ownReads.filter(x => x.to === Q).length, Q), 1, 'asked once for this pending request');
  const oldRow = page.locator('.request-row').filter({ hasText: OLD_FORMAT_OWN_TEXT });
  assert.equal(await oldRow.count(), 1);
  const sentBefore = await page.evaluate(() => r.net.writes.filter(w => w.name === 'nc_request_new').length);
  await oldRow.getByRole('button', { name: 'Send again', exact: true }).click();
  assert.equal(await page.locator('#nc-add-id').inputValue(), Q, 'the ID is in the form');
  await page.evaluate(() => document.querySelector('#nc-add-form').requestSubmit());
  await page.waitForFunction(count => r.net.writes.filter(w => w.name === 'nc_request_new').length > count, sentBefore);
  await page.waitForFunction(Q => r.state('b').outgoing.find(x => x.fp === Q)?.oldFormat === false, Q);
  assert.equal(await page.evaluate(Q => r.net.ownReads.filter(x => x.to === Q).length, Q), 1, 'not asked again after sending again');
  await page.evaluate(() => document.querySelector('#nc-add-form').closest('dialog')?.close());
  await page.evaluate(Q => r.action('b', 'contactWithdraw', { fp: Q }), Q);

  // Declining reconnect leaves the established contact/history untouched.
  const approvalsBeforeDecline = (await approvals()).length;
  await injectOrdinary(String(stamp + 10n)); await sync('b');
  await page.evaluate(() => r.action('b', 'contactDecline', { fp: r.actors.a.fp }));
  await sync('b');
  assert.equal((await state('b')).requests.length, 0);
  assert.equal((await state('b')).contacts.filter(c => c.fp === a).length, 1);
  assert.equal((await approvals()).length, approvalsBeforeDecline, 'declining sends no acceptance');
  assert.deepEqual(await page.evaluate(() => r.messageBytes('b')), history);

  // Missing/unreadable own list is visible and retried by normal polling;
  // a later list is merged without replacing local salts/removals/history.
  await page.evaluate(() => { r.net.outcomes[r.actors.b.fp] = 'empty'; });
  await open('b');
  assert.match(JSON.stringify((await state('b')).feedback), /contact.*(list|recover)|list.*(read|recover)/i);
  const reads = await page.evaluate(() => r.net.reads.filter(x => x.owner === r.actors.b.fp && x.name === 'nc_contacts_get').length);
  await page.evaluate(() => { r.net.outcomes[r.actors.b.fp] = 'unreadable'; });
  await page.clock.fastForward(30000);
  await page.waitForFunction(previous => r.net.reads.filter(x => x.owner === r.actors.b.fp && x.name === 'nc_contacts_get').length > previous, reads);
  await sync('b');
  assert.equal((await state('b')).contacts.length, 1, 'transient miss keeps existing contact');
  const listWrites = await page.evaluate(() => r.net.writes.filter(w => w.owner === r.actors.b.fp && w.name === 'nc_contacts_add').length);
  await page.evaluate(() => { r.net.outcomes[r.actors.b.fp] = 'throw'; });
  await sync('b');
  assert.match(JSON.stringify((await state('b')).feedback), /network contact list could not be read.*checking again automatically/);
  assert.equal((await state('b')).contacts.length, 1);
  assert.equal(await page.evaluate(() => r.net.writes.filter(w => w.owner === r.actors.b.fp && w.name === 'nc_contacts_add').length), listWrites,
    'read exceptions never trigger a replacement-list publication');
  await page.evaluate(() => {
    r.net.outcomes[r.actors.b.fp] = 'found';
    r.net.lists[r.actors.b.fp] = [{ fp: r.actors.a.fp, salt: r.OFFER }, { fp: r.OTHER, salt: r.OFFER }, { fp: r.REMOVED, salt: r.OFFER }];
  });
  await sync('b');
  assert.deepEqual((await state('b')).contacts.map(c => c.fp).sort(), [a, '7c'.repeat(64)].sort());
  assert.deepEqual(await page.evaluate(() => r.messageBytes('b')), history);
  const storedA = await page.evaluate(() => r.stored('a'));
  const storedB = await page.evaluate(() => r.stored('b'));
  assert.equal(storedA.contacts.find(c => c.fp === b).salt, '5a'.repeat(32), 'restored sender adopts authenticated acceptance salt');
  assert.equal(storedB.contacts.find(c => c.fp === a).salt, '5a'.repeat(32), 'list merge never replaces established salt');
  assert.ok(storedB.removed.includes('8d'.repeat(64)));
  // The own-list read can recover a contact while explicit approval is
  // awaiting its profile. A subsequent local removal during the acceptance
  // transport must remain a removal, including when it was unknown at entry.
  await open('b');
  // A prior removal is different from removal DURING this action: explicit
  // consent may add an old removed peer back without resetting its history.
  await page.evaluate(() => r.put(r.actors.b.fp, r.record(r.REMOVED)));
  await sync('b');
  await page.evaluate(() => r.press('b', r.REMOVED));
  assert.ok((await state('b')).contacts.some(c => c.fp === '8d'.repeat(64)));
  // A save-only retry must preserve a removal made AFTER its successful
  // transport and failed completion save, without acknowledging again.
  await page.evaluate(() => {
    const at = String(BigInt(r.net.inbox[r.actors.b.fp].find(x => x.sender === r.REMOVED).timestamp) + 1n);
    r.put(r.actors.b.fp, r.record(r.REMOVED, false, r.OFFER, at));
  });
  await sync('b');
  await page.evaluate(async () => { r.net.failAfterAck = true; await r.press('b', r.REMOVED).catch(() => {}); });
  assert.ok((await state('b')).requests.find(x => x.sender === '8d'.repeat(64)).saveOnly);
  const repliedBeforeRetryRemoval = (await approvals()).length;
  await page.evaluate(() => r.action('b', 'contactRemove', { fp: r.REMOVED, confirmed: true }));
  await page.evaluate(() => r.press('b', r.REMOVED));
  assert.equal((await state('b')).contacts.some(c => c.fp === '8d'.repeat(64)), false);
  assert.equal((await approvals()).length, repliedBeforeRetryRemoval);
  assert.match((await state('b')).feedback.requestsStatus, /removed/i);
  await page.evaluate(() => { r.RACE = '9e'.repeat(64); r.net.unavailableProfile = r.RACE; r.put(r.actors.b.fp, r.record(r.RACE)); });
  await sync('b');
  await page.evaluate(() => {
    r.net.holdProfileFp = r.RACE;
    r.net.unavailableProfile = null;
    r.net.heldProfile = new Promise(resolve => { r.releaseProfile = resolve; });
    r.net.heldAck = new Promise(resolve => { r.releaseAck = resolve; });
    r.approvalRace = r.press('b', r.RACE).catch(e => ({ error: e.message }));
  });
  await page.waitForFunction(() => r.net.profileHeld);
  await page.evaluate(() => {
    r.net.lists[r.actors.b.fp].push({ fp: r.RACE, salt: r.OLD });
    r.syncRace = r.action('b', 'sync'); r.net.heldProfile = null; r.releaseProfile();
  });
  await page.waitForFunction(() => r.state('b').contacts.some(c => c.fp === r.RACE) &&
    r.net.writes.some(w => w.name === 'nc_request_approve' && w.args[0] === r.RACE));
  await page.evaluate(() => { r.removeRace = r.action('b', 'contactRemove', { fp: r.RACE, confirmed: true }); });
  await page.waitForFunction(() => !r.state('b').contacts.some(c => c.fp === r.RACE));
  await page.evaluate(async () => { r.net.heldAck = null; r.releaseAck(); await Promise.all([r.approvalRace, r.syncRace, r.removeRace]); });
  assert.equal((await state('b')).contacts.some(c => c.fp === '9e'.repeat(64)), false,
    'removal during approval must not be undone by a recovered contact that was unknown at action entry');
  assert.match((await state('b')).feedback.requestsStatus, /removed/i);
  const repliedBeforeRemoval = (await approvals()).length;
  await sync('b'); await open('b'); await sync('b');
  assert.equal((await state('b')).contacts.some(c => c.fp === '9e'.repeat(64)), false);
  assert.equal((await approvals()).length, repliedBeforeRemoval, 'successful reply receipt survives removal and reopen');
  assert.deepEqual(await page.evaluate(() => r.messageBytes('b')), history);
  const afterRemoval = await page.evaluate(() => r.stored('b'));
  assert.ok(afterRemoval.removed.includes('9e'.repeat(64)));
  assert.equal(await page.evaluate(() => r.net.writes.filter(w => w.name === 'nc_outbox_send').length), 0);
  // A corrupt durable receipt is a closed-history error, never a fresh empty
  // replay fence. The unchanged message ciphertext remains on disk.
  await page.evaluate(async () => {
    const { databaseNameForVault, STORE_STATE } = await import('/src/connect/store.js');
    const db = await new Promise((resolve, reject) => { const q = indexedDB.open(databaseNameForVault(r.actors.b.vaultId)); q.onsuccess = () => resolve(q.result); q.onerror = () => reject(q.error); });
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_STATE, 'readwrite'), store = tx.objectStore(STORE_STATE), get = store.get('request-recovery-v1');
        get.onsuccess = () => { const record = get.result; if (!record) { tx.abort(); return; } const bytes = new Uint8Array(record.ct); bytes[0] ^= 1; record.ct = bytes; store.put(record); };
        tx.oncomplete = resolve; tx.onabort = () => reject(new Error('Missing recovery record')); tx.onerror = () => reject(tx.error);
      });
    } finally { db.close(); }
  });
  const beforeCorruptOpen = (await approvals()).length;
  const closed = await page.evaluate(() => r.open('b'));
  assert.equal(closed.phase, 'closed', 'tampered replay metadata fails closed');
  assert.equal((await approvals()).length, beforeCorruptOpen);
  assert.deepEqual(await page.evaluate(() => r.messageBytes('b')), history);
  await page.evaluate(() => r.close());
  assert.deepEqual(errors, []); assert.deepEqual(outside, []);
  console.log(`PASS contact recovery (${process.env.CONTACT_RECOVERY_REMOTE === '1' ? 'remote' : 'web'}): explicit reconnect, ordinary/acceptance distinction, salts, durable replay fence, failure/retry, contact-list recovery, unchanged encrypted history; synthetic transport only`);
} catch (error) {
  console.error('Recovery failure:', error);
  throw error;
} finally { await browser?.close(); server.stop(); }
