// Real Messages UI + core.js, with an in-memory substitute for the WASM
// network exports. Reproduces losing an unsaved outgoing request between
// sessions, then receiving its acceptance. No live account or node is used.
// Run: npm run test:requests (node test/browser-connect-requests.js;
// CHROMIUM_PATH = a Chromium binary if Playwright's own is not installed).
//
// What it proves (web 0.1.95): A sends B a request from a memory-only
// session; A's next session has lost its pending outgoing record; B accepts
// — A is NOT made B's contact automatically (HIGH-7: auto-approval only with
// our own pending request), but sees the acceptance as a request to accept or
// decline; accepting makes both contacts with no duplicate on B; an
// unsolicited acceptance needs the same explicit decision and a decline is
// kept without any network write; a real pending request still auto-approves.
// Without the 0.1.95 change in messages.js syncRequests it fails at "the
// acceptance must remain visible" (A never got B — the operator's report:
// "A, B'ye istek gönderiyor … kabul ediyor … ekranında yok").
// 0.1.99: the person a request was sent to is in Chats marked "Request
// sent" (not a contact); a message written there is published to our
// outbox under the salt offered in the request; after acceptance the same
// conversation goes on unmarked. Fails on 0.1.98 at the "Request sent" row.
// Contact request privacy (plan 2026-12-23-contact-request-privacy.md, T-15):
// the fake module gives every request its own salt and an acceptance names the
// salt of the request it answers; the pending request of D is completed by the
// acceptance that names its salt and not by one that names another. A fake
// module cannot show that the real one writes `answers` (browser-connect-node.js).
// A box that cannot be read after an empty one was: the list stops saying "No
// new requests." and says it could not be read; the next good read puts it
// back. Without the catch in messages.js syncRequests it fails there.
// Requires: nothing beyond `npm ci` and a Chromium. Leaves nothing behind.
// How it can lie: every answer is the in-memory fake's — nothing proves a
// real node stores or returns these records. The page loads src/style.css
// with messenger.css as the sites do: without it `[hidden]` screens are not
// hidden (style.css `[hidden] { display: none !important }`) and the hidden
// profile screen covers the request buttons (the commit's first version of
// this file timed out there).
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { startPreview } from './preview-server.js';
import { REQUEST_STATUS_TEXT } from '../src/connect/core.js';

const port = 4199;
const server = await startPreview(['node_modules/vite/bin/vite.js', '--host', '127.0.0.1', '--port', String(port), '--strictPort'], port);
const url = server.url;
const harness = `${url}/__connect-requests.html`;
const errors = [], unexpected = [];
let browser;
try {
  browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH || undefined });
  const page = await browser.newPage();
  page.setDefaultTimeout(10000);
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', route => {
    const request = route.request();
    if (request.url() === harness) return route.fulfill({ contentType: 'text/html', body: '<!doctype html><link rel="stylesheet" href="/src/style.css"><link rel="stylesheet" href="/src/connect/ui/messenger.css"><div id="messages"></div>' });
    if (request.url().startsWith(`${url}/`) && request.method() === 'GET') return route.continue();
    unexpected.push(request.url());
    return route.abort();
  });
  await page.routeWebSocket(() => true, socket => socket.close());
  await page.goto(harness);
  await page.clock.install();
  await page.evaluate(async () => {
    const ui = await import('/src/connect/ui/messages.js');
    const { CONTACT_ACCEPTED_MSG } = await import('/src/connect/core.js');
    const ids = { a: '11'.repeat(64), b: '22'.repeat(64), c: '33'.repeat(64), d: '44'.repeat(64) };
    // Every request the fake module writes has its OWN salt (never zero, never
    // equal to another), and an acceptance names the salt of the request it
    // answers (`answers`): with one salt for all, an acceptance of one request
    // could not be told from an acceptance of another.
    const salt = '55'.repeat(32);   // the salt of the contact list / agreement answers below
    let saltCounter = 0;
    const freshSalt = () => { saltCounter += 1; return saltCounter.toString(16).padStart(2, '0').repeat(32); };
    // `statuses`: the status the NEXT nc_request_new answers with instead of
    // 'sent' (nothing written); `boxReads`: how often each owner's request box was read.
    const network = { inbox: {}, contacts: {}, writes: [], offered: {}, statuses: {}, boxReads: {} };
    const request = (sender, acceptance = false, message = '', own = freshSalt(), answers = null) => ({
      sender, acceptance, message: acceptance ? CONTACT_ACCEPTED_MSG : message, salt: own, answers: acceptance ? answers : null,
      timestamp: String(Math.floor(Date.now() / 1000)) });
    const putRequest = (to, value) => {
      network.inbox[to] = [...(network.inbox[to] || []).filter(r => r.sender !== value.sender), value];
    };
    function client(owner) {
      function api() {
        let result = {};
        return {
          heap: () => new Uint8Array(4096),
          num: name => {
            if (name === 'nc_words_alloc') return 64;
            if (name === 'nc_lock') return 0;
            if (name === 'nc_own_set') { result = {}; return 0; }
            throw new Error(`Unexpected local export: ${name}`);
          },
          str: name => name === 'nc_day_today' ? '20735' : JSON.stringify(result),
          call: async (name, types, args = []) => {
            switch (name) {
              case 'nc_unlock': result = { fingerprint: owner, fresh: false }; break;
              case 'nc_profile_get': result = { outcome: 'found', profile: { fingerprint: args[0], has_mlkem: true, seq: '1791500000', end: '0' } }; break;
              case 'nc_contacts_get': result = { outcome: 'found', contacts: structuredClone(network.contacts[owner] || []), seq: '1791500000', end: '0' }; break;
              case 'nc_requests_get':
                network.boxReads[owner] = (network.boxReads[owner] || 0) + 1;
                if (network.failBox) throw new Error('Contact requests could not be read (-3).');
                result = { outcome: 'found', requests: structuredClone(network.inbox[owner] || []) };
                break;
              case 'nc_request_new': {
                if (network.statuses.nc_request_new) { result = { status: network.statuses.nc_request_new, stage: 'key' }; delete network.statuses.nc_request_new; break; }
                network.writes.push({ owner, name, args });
                const offeredSalt = freshSalt();
                network.offered[`${owner}>${args[0]}`] = offeredSalt;
                putRequest(args[0], request(owner, false, args[1], offeredSalt));
                result = { status: 'sent', salt: offeredSalt };
                break;
              }
              case 'nc_request_approve':
                network.writes.push({ owner, name, args });
                putRequest(args[0], request(owner, true, '', args[1], args[2]));
                result = { status: 'sent' };
                break;
              case 'nc_request_withdraw':
                network.writes.push({ owner, name, args });
                network.inbox[args[0]] = (network.inbox[args[0]] || []).filter(r => r.sender !== owner);
                result = { status: 'sent' };
                break;
              case 'nc_request_own': result = { outcome: 'found', why: 'none', format: 'new' }; break;
              case 'nc_contacts_add': {
                network.writes.push({ owner, name, args });
                const contacts = network.contacts[owner] ||= [];
                for (const entry of JSON.parse(args[0])) if (!contacts.some(c => c.fp === entry.fp)) contacts.push(entry);
                result = { status: 'published', outcome: 'found' };
                break;
              }
              case 'nc_outbox_send':
                network.writes.push({ owner, name, args });
                result = { day: '20735', alg: 0, count: JSON.parse(args[2]).length };
                break;
              case 'nc_salt_reconcile': result = { status: 'unchanged', salt }; break;
              case 'nc_contact_reads':
                result = { contacts: JSON.parse(args[0]).map(c => ({ ack: { outcome: 'empty' }, days: c.days.map(d => ({ day: d.day, outcome: 'empty', messages: [] })) })) };
                break;
              default: throw new Error(`Unexpected network export: ${name}`);
            }
            return 0;
          }
        };
      }
      return { state: 'ready', fingerprint: owner, localConnectable: true, nameable: false,
        connect: async run => run(api()), connectLocal: async run => run(api()), connectSync: run => run(api()) };
    }
    ui.mountMessages(document.querySelector('#messages'));
    window.requestsTest = { ui, ids, network, request, putRequest,
      open: actor => ui.openMessages({ client: client(ids[actor]), phrase: 'test fixture only' }) };
  });
  const settled = () => page.waitForFunction(() => document.querySelector('.messenger-sync').textContent.startsWith('Last checked'));
  const open = async actor => { await page.evaluate(actor => window.requestsTest.open(actor), actor); await settled(); };
  const contacts = () => page.evaluate(() => window.requestsTest.ui.vaultHost.contacts().map(c => c.fp));
  const requestRows = page.locator('.messenger-contacts .request-list').first().locator('.request-row');
  const requests = () => page.evaluate(() => window.requestsTest.ui.messagesNavigate('requests'));

  // A sends; B accepts; A's next unlock has lost the memory-only pending
  // request. The verified acceptance must still be available for consent.
  await open('a');
  await page.evaluate(() => window.requestsTest.ui.messagesNavigate('add'));
  await page.locator('#nc-add-id').fill('22'.repeat(64));
  // A send that ends with a status (here "no key found") shows that status's own
  // text and keeps what was typed: the ID and the note stay in the form, nothing
  // is pending, nothing was written (plan 4.2, D-3). Without the status text the
  // page would show its general sentence, and without keeping the form the user
  // would have to type both again.
  await page.locator('#nc-add-note').fill('a typed note');
  await page.evaluate(() => { window.requestsTest.network.statuses.nc_request_new = 'no_key'; });
  await page.evaluate(() => document.querySelector('#nc-add-form').requestSubmit());
  await page.waitForFunction(() => document.querySelector('#nc-add-form .add-status[data-state="error"]'));
  assert.equal(await page.locator('#nc-add-form .add-status').innerText(), REQUEST_STATUS_TEXT.no_key);
  assert.equal(await page.locator('#nc-add-id').inputValue(), '22'.repeat(64), 'the typed ID stays');
  assert.equal(await page.locator('#nc-add-note').inputValue(), 'a typed note', 'the typed note stays');
  assert.equal(await page.evaluate(() => window.requestsTest.network.writes.length), 0, 'nothing was written');
  assert.equal(await page.evaluate(() => window.requestsTest.ui.vaultHost.contacts().length), 0);
  assert.equal(await page.locator('#nc-add-form button[type="submit"]').innerText(), 'Send request', 'the button is back');
  // 0.1.98 (operator: two presses sent two): the second press while the
  // first runs does nothing — one write, one pending entry, a clear result.
  await page.evaluate(() => { const f = document.querySelector('#nc-add-form'); f.requestSubmit(); f.requestSubmit(); });
  await page.waitForFunction(() => window.requestsTest.network.inbox[window.requestsTest.ids.b]?.length === 1);
  await page.waitForFunction(() => document.querySelector('#nc-add-form .add-status[data-state="done"]')?.textContent.includes('Request sent to'));
  assert.equal(await page.evaluate(() => window.requestsTest.network.writes.filter(w => w.owner === window.requestsTest.ids.a && w.name === 'nc_request_new').length), 1, 'one request for two presses');
  assert.equal(await page.locator('#nc-add-form button[type="submit"]').innerText(), 'Send request', 'the button is back once sent');
  await open('b');
  await requests();
  await requestRows.getByRole('button', { name: 'Accept', exact: true }).click();
  await page.waitForFunction(() => window.requestsTest.network.contacts[window.requestsTest.ids.b]?.length === 1);
  await open('a');
  await requests();
  assert.deepEqual(await contacts(), [], 'a lost pending request must never allow automatic approval');
  assert.equal(await requestRows.count(), 1, 'the acceptance must remain visible after losing the pending request');
  // 0.1.97 (BUGS W-09): said in our words, not as their system-looking note
  assert.match(await requestRows.first().locator('.request-orphan').innerText(), /no record of sending one/);
  assert.equal(await requestRows.first().locator('.request-note').count(), 0);
  await requestRows.getByRole('button', { name: 'Accept', exact: true }).click();
  await page.waitForFunction(() => window.requestsTest.network.contacts[window.requestsTest.ids.a]?.length === 1);
  assert.deepEqual(await contacts(), ['22'.repeat(64)]);
  assert.equal(await requestRows.count(), 0);
  // Already accepted on B: A's reciprocal acceptance does not duplicate it.
  await open('b');
  await requests();
  assert.deepEqual(await contacts(), ['11'.repeat(64)]);
  assert.equal(await requestRows.count(), 0);

  // An unsolicited acceptance also needs an explicit decision; declining
  // it suppresses the same record on subsequent polling without any write.
  await page.evaluate(() => {
    const t = window.requestsTest;
    t.putRequest(t.ids.c, t.request(t.ids.b, true));
    t.network.writes.length = 0;
  });
  await open('c');
  await requests();
  assert.deepEqual(await contacts(), []);
  assert.equal(await requestRows.count(), 1);
  assert.deepEqual(await page.evaluate(() => window.requestsTest.network.writes), []);
  await requestRows.getByRole('button', { name: 'Decline', exact: true }).click();
  await page.clock.fastForward(30000);
  await settled();
  assert.equal(await requestRows.count(), 0);
  assert.deepEqual(await contacts(), []);
  assert.deepEqual(await page.evaluate(() => window.requestsTest.network.writes), []);
  const requestsText = text => page.waitForFunction(t => document.querySelector('.messenger-contacts .request-list').textContent.includes(t), text);
  await requestsText('No new requests.');
  await page.evaluate(() => { window.requestsTest.network.failBox = true; });
  await page.clock.fastForward(30000);
  await requestsText('Contact requests could not be read from the network right now.');
  assert.doesNotMatch(await page.locator('.messenger-contacts .request-list').first().innerText(), /No new requests/);
  await page.evaluate(() => { window.requestsTest.network.failBox = false; });
  await page.clock.fastForward(30000);
  await requestsText('No new requests.');
  await settled();

  // Retaining the outgoing request still permits the normal automatic
  // completion, including withdrawing the original request from B's inbox.
  await open('d');
  await page.evaluate(() => window.requestsTest.ui.messagesNavigate('add'));
  await page.locator('#nc-add-id').fill('22'.repeat(64));
  await page.locator('#nc-add-form button[type="submit"]').click();
  await page.waitForFunction(() => document.querySelector('#nc-add-form').textContent.includes('Request sent to'));
  // 0.1.99 (operator: "kontak listemize eklese, pending olarak kalsa … chat
  // şeyine bassak"): the person asked is in Chats marked "Request sent",
  // not a contact, and the chat is open for writing; the message is
  // published to our outbox under the salt offered in the request.
  await page.evaluate(() => { document.querySelector('#nc-add-form').closest('dialog')?.close(); window.requestsTest.ui.messagesNavigate('list'); });
  const pendingRow = page.locator(`.contact-list .contact-row[data-fp="${'22'.repeat(64)}"]`);
  assert.equal(await pendingRow.locator('.request-label').innerText(), 'Request sent');
  assert.deepEqual(await contacts(), [], 'a pending request is not a contact');
  await pendingRow.click();
  assert.match(await page.locator('.messenger').innerText(), /Waiting for .* to accept your contact request/);
  await page.locator('#nc-send-text').fill('hello before acceptance');
  await page.locator('#nc-send-text').press('Enter');
  await page.waitForFunction(() => window.requestsTest.network.writes.some(w => w.name === 'nc_outbox_send'));
  const sent = await page.evaluate(() => window.requestsTest.network.writes.filter(w => w.name === 'nc_outbox_send'));
  assert.equal(sent.length, 1);
  assert.equal(sent[0].owner, '44'.repeat(64));
  assert.equal(sent[0].args[0], '22'.repeat(64));
  const offeredToB = await page.evaluate(() => window.requestsTest.network.offered[`${window.requestsTest.ids.d}>${window.requestsTest.ids.b}`]);
  assert.match(offeredToB, /^[0-9a-f]{64}$/);
  assert.equal(sent[0].args[1], offeredToB, 'published under the salt offered in the request');
  assert.deepEqual(JSON.parse(sent[0].args[2]).map(m => m.text), ['hello before acceptance']);
  // An acceptance that answers another request completes nothing, whatever its
  // time (plan 4.4); only the one that names this request's salt does.
  await page.evaluate(() => {
    const t = window.requestsTest;
    t.putRequest(t.ids.d, t.request(t.ids.b, true, '', undefined, '99'.repeat(32)));
  });
  // Wait until D's request box was read AFTER the acceptance was put there: the
  // assertion below would otherwise pass before the round had looked at it.
  const readsBefore = await page.evaluate(() => window.requestsTest.network.boxReads[window.requestsTest.ids.d] || 0);
  await page.clock.fastForward(30000);
  await page.waitForFunction(n => (window.requestsTest.network.boxReads[window.requestsTest.ids.d] || 0) > n, readsBefore);
  await settled();
  assert.deepEqual(await contacts(), [], 'an acceptance that answers another request is not an acceptance of this one');
  assert.equal(await pendingRow.locator('.request-label').innerText(), 'Request sent', 'still pending');
  await page.evaluate(offered => {
    const t = window.requestsTest;
    t.putRequest(t.ids.d, t.request(t.ids.b, true, '', undefined, offered));
  }, offeredToB);
  await page.clock.fastForward(30000);
  await page.waitForFunction(() => window.requestsTest.network.contacts[window.requestsTest.ids.d]?.length === 1);
  await settled();
  assert.deepEqual(await contacts(), ['22'.repeat(64)]);
  assert.equal(await page.evaluate(() => window.requestsTest.network.inbox[window.requestsTest.ids.b].some(r => r.sender === window.requestsTest.ids.d)), false);
  // Accepted: the same conversation goes on as a contact's, no mark left.
  await page.waitForFunction(() => !document.querySelector('.contact-list .request-label'));
  assert.match(await page.locator('.messenger').innerText(), /hello before acceptance/);
  assert.doesNotMatch(await page.locator('.messenger').innerText(), /Waiting for .* to accept/);
  assert.deepEqual(errors, []);
  assert.deepEqual(unexpected, []);
  console.log('Connect requests passed: session-loss recovery, explicit consent, decline, no duplicate, writing to a pending request, and pending auto-approval.');
} finally {
  await browser?.close();
  server.stop();
}
