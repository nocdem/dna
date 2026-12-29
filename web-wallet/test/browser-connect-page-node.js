// T-10 (plan 2026-12-23-contact-request-privacy.md 8.2), the part that needs the
// real Messages page: a contact pair is completed THROUGH THE REAL MESSAGES PAGE
// of the Connect site, against a RUNNING LOCAL CLUSTER, and one message goes each
// way. browser-connect-node.js drives the module through core.js; this file drives
// the page the user sees, built as shipped (dist-connect/, `npm run build:connect`).
//
// Why a file of its own and not one with test/browser-extension-requests-node.js:
// the steps differ. The extension test drives a service worker through its
// controller protocol and a stale button; this one drives the site's own shell
// (Home, Chats, Wallet, More), one browser, two contexts, no worker and no
// controller. They share only test/connect-node-harness.js. The Connect site was
// chosen over the web wallet because the web wallet build carries no Messages code
// at all (test/connect-smoke.js checks that).
//
// Method. dist-connect/ is copied to a temporary directory; in the copy only, the
// network profile of the shipped module is replaced by the local node's values
// (patchNetwork: exactly once per file, else it throws). The page reaches the node
// as on the real nodes, by wss through Caddy, so the shipped page policy
// (connect-src 'self' https: wss:) stays as it is; the browser is told to accept
// Caddy's own certificate. The copy is served from 127.0.0.1 on a free port. No
// production source, switch or policy is changed.
//
// What it asserts on the real page, in order:
//   1. both pages restore a generated phrase, open Chats and finish a first check
//      (own profile published);
//   2. A sends a request to B's ID (the Add contact dialog): "Request sent to …",
//      B shows in A's chat list marked "Request sent";
//   3. B's Requests list shows the request of A with Accept (found by B's own
//      polling, one period of 30 s);
//   4. B accepts: B's chat list has A, the row is gone from the requests;
//   5. A's pending request completes by the acceptance (A's next check): A's list
//      has B and no "Request sent" mark;
//   6. A writes one message to B and B reads it; B answers and A reads it.
//
// Not shown: that B never read A's profile before pressing Accept (the page reads
// the requester's profile for its name; the module-level case is step 3b of
// browser-connect-node.js); the bytes on the cluster (that file's steps 3, 3c and 4).
//
// Run (from web-wallet/, on deus-linux; a whole seven-node local cluster):
//   npm run build:connect                            # dist-connect/, with send.js / send.wasm of this tree
//   NODUS_TEST_WS_PORT=<ws_port> NODUS_TEST_NODE_FP_FILE=<nodus.fp> NODUS_TEST_CHAIN_ID_FILE=<chain id file> \
//   NODUS_TEST_MORE=<ws_port of node 2>=<its nodus.fp>,<ws_port of node 3>=<its nodus.fp> \
//   [CHROMIUM_PATH=/usr/bin/chromium] node test/browser-connect-page-node.js
// No nodus-cli is needed. Expected duration: 4 to 7 minutes (each side waits for
// the other's 30-second check at three points; every wait below is bounded at 75
// seconds, 2.5 periods of the page's own timer, and fails at its limit).
// Exit 0 = passed, 1 = failed, 2 = NOT RUN (missing prerequisite).
// Leaves behind: records of two generated identities on the cluster (profiles,
// request-box entries, contact lists, salt agreement records, one day of messages
// each way; 7 to 30 days), nothing on disk (the copy, the browser and the server
// are removed in finally).
// How it can lie: three nodes of one cluster, all of one owner, answer both pages; "a message was read" is text on the
// page; the page's own timer is real time, nothing is faked or fast-forwarded.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { cp, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Mnemonic } from 'ethers';
import { chromium } from 'playwright';
import { normalizePhrase } from '../src/recovery.js';
import { moreNodesOrExit, nodeEnvOrExit, patchNetwork, serveDirectory, startCaddy } from './connect-node-harness.js';
import { pastePhrase } from './browser-phrase.js';

const env = nodeEnvOrExit();
moreNodesOrExit(env);
const root = fileURLToPath(new URL('..', import.meta.url));
const built = join(root, 'dist-connect');
if (!existsSync(join(built, 'index.html'))) {
  console.log('NOT RUN: dist-connect/ is missing (npm run build:connect).');
  process.exit(2);
}
const POLL_WAIT = 75000;                          // 2.5 periods of the page's own 30-second check
const errors = [], pages = [];
const temporary = await mkdtemp(join(tmpdir(), 'connect-page-'));
const copy = join(temporary, 'site');
let server = null, browser = null, caddy = null, failed = false;
const step = text => console.log(`[ok] ${text}`);

try {
  await cp(built, copy, { recursive: true });
  const patched = patchNetwork(copy, env);
  caddy = await startCaddy(env);
  step(`the network of the shipped module replaced in the copy (${patched.length} file${patched.length === 1 ? '' : 's'}): wss://127.0.0.1:${env.caddyPort}`);
  server = await serveDirectory(copy);
  browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH || undefined });

  async function party(label) {
    const context = await browser.newContext({ viewport: { width: 1100, height: 800 }, ignoreHTTPSErrors: true });
    context.setDefaultTimeout(30000);
    await context.route('**/*', route => (route.request().url().startsWith(`${server.url}/`) ? route.continue() : route.abort('blockedbyclient')));
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(`${label}: ${error.message}`));
    const said = []; pages.push({ label, page, said });
    page.on('console', message => { said.push(message.text()); if (said.length > 40) said.shift(); });
    await page.goto(server.url);
    await page.waitForFunction(() => !document.querySelector('#restore').disabled);
    const phrase = normalizePhrase(Mnemonic.entropyToPhrase(randomBytes(32)));
    await page.locator('#restore').click(); await pastePhrase(page, phrase);
    await page.locator('#backup-confirm').check(); await page.locator('#phrase-submit').click();
    await page.locator('#wallet-open').waitFor({ state: 'visible' });
    await page.locator('.app-nav-item[data-tab="chats"]').click();
    // The first check of this page finished (the own profile is read or published before anything is sent).
    await page.waitForFunction(() => document.querySelector('.messenger-sync')?.textContent.startsWith('Last checked'), null, { timeout: 120000 });
    const id = (await page.locator('#nc-own-id').innerText()).trim();
    assert.match(id, /^[0-9a-f]{128}$/, `${label}: the own ID`);
    return { label, page, id };
  }
  const A = await party('A'), B = await party('B');
  assert.notEqual(A.id, B.id);
  step(`1 both pages open and checked: ${A.id.slice(0, 12)}… and ${B.id.slice(0, 12)}…`);

  // 2. A sends a request through the Add contact dialog
  await A.page.locator('.nc-fab').first().click();
  await A.page.locator('#nc-add-id').fill(B.id);
  await A.page.locator('#nc-add-note').fill('hello from the page');
  await A.page.locator('#nc-add-form button[type="submit"]').click();
  await A.page.waitForFunction(() => document.querySelector('#nc-add-form .add-status[data-state="done"]')?.textContent.includes('Request sent to'), null, { timeout: 90000 });
  await A.page.evaluate(() => document.querySelector('#nc-add-form').closest('dialog')?.close());
  const pendingRow = A.page.locator(`.contact-list .contact-row[data-fp="${B.id}"]`);
  assert.equal(await pendingRow.locator('.request-label').innerText(), 'Request sent');
  step('2 A sent the request; B is in A\'s chats marked "Request sent"');

  // 3. B finds it in its own check
  await B.page.locator('button[aria-label="Contact requests"]').first().click();
  const rows = B.page.locator('.messenger-contacts .request-list').first().locator('.request-row');
  await rows.first().waitFor({ state: 'visible', timeout: POLL_WAIT });
  assert.equal(await rows.count(), 1);
  assert.match(await rows.first().innerText(), /hello from the page/);
  step('3 B\'s Requests list shows the request of A with its note');

  // 4. B accepts
  await rows.first().getByRole('button', { name: 'Accept', exact: true }).click();
  await B.page.waitForFunction(() => document.querySelectorAll('.messenger-contacts .request-list .request-row').length === 0, null, { timeout: 60000 });
  await B.page.locator('.nc-back:visible').first().click();
  await B.page.locator(`.contact-list .contact-row[data-fp="${A.id}"]`).waitFor({ state: 'visible', timeout: 30000 });
  assert.equal(await B.page.locator(`.contact-list .contact-row[data-fp="${A.id}"] .request-label`).count(), 0, 'A is a contact of B, not a pending person');
  step('4 B accepted: A is in B\'s chats, the request is gone');

  // 5. A's pending request completes
  await A.page.waitForFunction(id => !!document.querySelector(`.contact-list .contact-row[data-fp="${id}"]`) && !document.querySelector(`.contact-list .contact-row[data-fp="${id}"] .request-label`), B.id, { timeout: POLL_WAIT });
  step('5 A\'s next check completed the pending request: B is a contact of A');

  // 6. one message each way
  await A.page.locator(`.contact-list .contact-row[data-fp="${B.id}"]`).click();
  await A.page.locator('#nc-send-text').fill('hello B, from A');
  await A.page.locator('#nc-send-text').press('Enter');
  await A.page.waitForFunction(() => document.querySelector('.message-list')?.textContent.includes('hello B, from A'), null, { timeout: 60000 });
  await B.page.locator(`.contact-list .contact-row[data-fp="${A.id}"]`).click();
  await B.page.waitForFunction(() => document.querySelector('.message-list')?.textContent.includes('hello B, from A'), null, { timeout: POLL_WAIT });
  await B.page.locator('#nc-send-text').fill('hello A, from B');
  await B.page.locator('#nc-send-text').press('Enter');
  await A.page.waitForFunction(() => document.querySelector('.message-list')?.textContent.includes('hello A, from B'), null, { timeout: POLL_WAIT });
  step('6 A\'s message read by B, B\'s answer read by A');

  assert.deepEqual(errors, []);
  console.log('PASS browser-connect-page-node (the real Messages page of the Connect site against a local cluster: request, acceptance, pair complete on both sides, one message each way)');
} catch (error) {
  failed = true;
  console.error('FAIL browser-connect-page-node:', error && error.stack || error);
  console.error('Page errors', errors);
  for (const { label, page, said } of pages) {   // what each page showed when it stopped
    console.error(`Page ${label}:`, await page.locator('.messenger-sync').first().textContent({ timeout: 1000 }).catch(() => '(no check line)'));
    console.error(said.map(line => `  ${line}`).join('\n'));
  }
} finally {
  await browser?.close().catch(() => {});
  await server?.close();
  caddy?.stop();
  await rm(temporary, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
