// T-16 (plan 2026-12-23-contact-request-privacy.md 8.2): the PACKAGED extension
// window sends and accepts a contact request against a RUNNING LOCAL CLUSTER,
// refuses a request that was replaced between display and pressing, and shows
// the yes/no field for old-format requests.
//
// Method. A temporary COPY of dist-extension/unpacked is made; in the copy only,
// the network profile of the shipped module (chain id, scheme, endpoints, pins:
// src/nodus/send-module.js NODUS_SEND_NETWORK) is replaced by the local node's
// values (test/connect-node-harness.js patchNetwork; it throws unless the object is
// found exactly once per file). The shipped module (send.wasm) and the shipped
// page code run unchanged, so the real service worker reaches the cluster as it
// reaches the real nodes: by wss through Caddy (startCaddy; the browser is told
// to accept Caddy's own certificate). No production source, hook, switch or
// manifest is changed. The other party is a SECOND
// browser context (its own profile) loading the same copy.
//
// What it proves, in order (every step reads the other side or the worker's
// state, not only the screen):
//   1. both windows reach "online, caught up" and publish their profiles;
//   2. A sends a request THROUGH THE WINDOW (the Add contact dialog): the screen
//      says "Request sent", A has a pending request;
//   3. B's worker finds it; B's window shows it with an Accept button; that button
//      is kept in the page;
//   4. A withdraws and sends a second request (another note, a LATER SECOND: the
//      time is the only thing the window sends to tell requests apart);
//   5. B's window shows the second request; the kept (stale) Accept button of the
//      first is pressed: the worker refuses ("This request is no longer waiting."),
//      B has no contact, the second request is still waiting;
//   6. B presses the visible Accept: B has A as a contact; A's pending request is
//      completed by the acceptance that names its salt: A has B, nothing pending;
//   7. neither worker snapshot holds a key named salt or answers;
//   8. (needs nodus-cli) an entry in the old format (7,691 bytes, "DNAR") is written
//      into B's request box by a stranger: B's snapshot says oldFormatRequests true
//      and the window shows the one sentence.
//
// What it does NOT show: two requests of the same second are not tried (the time
// is what the window sends, plan 4.4 rule 5). That step 5 made no contact is read
// after two full sync rounds, not after a fixed time. Whether the module wrote `answers` is the module test's
// and browser-connect-node.js's. The window's own timestamp field is asserted by
// browser-contact-recovery.js (CONTACT_RECOVERY_REMOTE=1) at the action level.
//
// Run (from web-wallet/, on deus-linux, a built extension and a whole seven-node
// local cluster; one owner of the cluster at a time):
//   scripts/build-extension.sh                       # dist-extension/unpacked, with send.js / send.wasm of this tree
//   NODUS_TEST_WS_PORT=<ws_port> NODUS_TEST_NODE_FP_FILE=<nodus.fp> NODUS_TEST_CHAIN_ID_FILE=<chain id file> \
//   NODUS_TEST_MORE=<ws_port of node 2>=<its nodus.fp>,<ws_port of node 3>=<its nodus.fp> \
//   [NODUS_TEST_CLI=<nodus-cli> NODUS_TEST_CLI_SERVER=<ip> NODUS_TEST_CLI_PORT=<port> NODUS_TEST_CLI_IDENTITY=<dir>] \
//   [CHROMIUM_PATH=/usr/bin/chromium] node test/browser-extension-requests-node.js
// Expected duration: 4 to 8 minutes (two wallets restored, two connections, about
// ten module calls each; waits are bounded in rounds of one second below).
// Exit 0 = passed, 1 = failed, 2 = NOT RUN (a missing prerequisite or the old-format
// step without nodus-cli; a skip is missing coverage, never a pass).
// Leaves behind: the records of two generated identities on the cluster (profiles,
// request-box entries, one withdrawn request, contact lists, salt agreement
// records; each ends within 7 to 30 days), the old-format entry of step 8 (one
// hour), and nothing on disk: the temporary copy and both profiles are removed.
// How it can lie: three nodes of one cluster, all of one owner, answer both windows; random phrases are not funded or
// named identities; the waits end at their round limit with a failure, never with
// a pass.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { cp, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { Mnemonic } from 'ethers';
import { chromium } from 'playwright';
import { normalizePhrase } from '../src/recovery.js';
import { OLD_FORMAT_REQUESTS_TEXT } from '../src/connect/ui/text.js';
import { cliConfig, cliPutOpen, moreNodesOrExit, nodeEnvOrExit, patchNetwork, startCaddy } from './connect-node-harness.js';
import { pastePhrase } from './browser-phrase.js';

const env = nodeEnvOrExit();
moreNodesOrExit(env);
const cli = cliConfig();
const root = fileURLToPath(new URL('..', import.meta.url));
const packageRoot = join(root, 'dist-extension/unpacked');
if (!existsSync(join(packageRoot, 'manifest.json'))) {
  console.log('NOT RUN: dist-extension/unpacked is missing (scripts/build-extension.sh).');
  process.exit(2);
}
const password = 'Pq9!Velvet-Cedar-Moon$47', errors = [];
const SECOND = 1000, ROUND = 1000;
const temporary = await mkdtemp(join(tmpdir(), 'extension-requests-'));
const extension = join(temporary, 'extension');
const contexts = [];
let caddy = null, failed = false, notRun = false;
const step = text => console.log(`[ok] ${text}`);

// Waits for a condition in whole rounds of one second; at the limit it FAILS with what was last seen.
async function until(read, what, rounds) {
  let last;
  for (let round = 0; round < rounds; round++) {
    last = await read();
    if (last) return last;
    await delay(ROUND);
  }
  throw new Error(`${what}: not reached in ${rounds} rounds; last: ${JSON.stringify(last)}`);
}
const keysOf = value => (value && typeof value === 'object' ? Object.entries(value).flatMap(([key, inner]) => [key, ...keysOf(inner)]) : []);

// The same authenticated controller protocol as the UI (browser-extension-connect.js).
async function rpcSetup(page) {
  await page.evaluate(async () => {
    const port = chrome.runtime.connect({ name: 'popup' }), pending = new Map();
    let serial = 0, ready;
    const synced = new Promise(resolve => { ready = resolve; });
    port.onMessage.addListener(message => {
      if (typeof message === 'string') throw new Error('Unexpected chunked test frame');
      if (message.name !== 'controller') return;
      const value = message.data;
      if (value.method === 'START_UI_SYNC') { ready(); return; }
      const entry = pending.get(value.id); if (!entry) return;
      pending.delete(value.id);
      if (value.error) entry.reject(new Error(value.error.message)); else entry.resolve(value.result);
    });
    port.onDisconnect.addListener(() => { for (const entry of pending.values()) entry.reject(new Error('Disconnected')); pending.clear(); });
    window.connectTestRpc = (method, params = []) => new Promise((resolve, reject) => {
      const id = ++serial; pending.set(id, { resolve, reject });
      port.postMessage({ name: 'controller', data: { jsonrpc: '2.0', id, method, params } });
    });
    await synced;
  });
}

async function startParty(label, manifest) {
  const context = await chromium.launchPersistentContext(join(temporary, `profile-${label}`), {
    executablePath: process.env.CHROMIUM_PATH || '/usr/bin/chromium', channel: 'chromium', headless: true,
    viewport: { width: 440, height: 800 }, ignoreDefaultArgs: ['--disable-extensions'],
    ignoreHTTPSErrors: true,
    args: ['--ignore-certificate-errors', `--load-extension=${extension}`, `--disable-extensions-except=${extension}`, '--disable-background-networking'] });
  contexts.push(context);
  context.setDefaultTimeout(30000);
  // Only the extension's own pages load; every other http(s) request is refused. A WebSocket to the
  // local node is not an HTTP request and is not touched by this route.
  await context.route('**/*', route => (new URL(route.request().url()).protocol === 'chrome-extension:' ? route.continue() : route.abort('blockedbyclient')));
  const worker = context.serviceWorkers().find(w => w.url().startsWith('chrome-extension:')) || await context.waitForEvent('serviceworker');
  const base = `chrome-extension://${new URL(worker.url()).hostname}`;
  const page = await context.newPage(); page.on('pageerror', error => errors.push(`${label}: ${error.message}`));
  await page.goto(`${base}/${manifest.action.default_popup}`);
  const phrase = normalizePhrase(Mnemonic.entropyToPhrase(randomBytes(32)));
  await page.locator('#privacy-agree:visible').click();
  await page.locator('#restore:visible').click(); await pastePhrase(page, phrase);
  await page.locator('#backup-confirm').check();
  await page.locator('#new-password').fill(password); await page.locator('#confirm-password').fill(password);
  await page.locator('#phrase-submit').click(); await page.locator('#wallet-open:visible').waitFor();
  await rpcSetup(page);
  const rpc = (method, params = []) => page.evaluate(({ method, params }) => window.connectTestRpc(method, params), { method, params });
  await page.locator('#extension-bottom-bar button[aria-label^="Connect"]').click();
  await page.locator('#extension-connect:visible').waitFor();
  const state = () => rpc('getConnectState');
  const act = async (name, fields = {}) => { const { epoch } = await state(); return rpc('connectAction', [epoch, name, fields]); };
  return { label, context, page, state, act };
}

try {
  await cp(packageRoot, extension, { recursive: true });
  await cp(join(packageRoot, 'wasm/send.wasm'), join(extension, 'send.wasm'));
  const manifest = JSON.parse(await readFile(join(extension, 'manifest.json'), 'utf8'));
  const patched = patchNetwork(extension, env);
  caddy = await startCaddy(env);
  step(`the network of the shipped module replaced in the copy (${patched.length} file${patched.length === 1 ? '' : 's'}): wss://127.0.0.1:${env.caddyPort}`);

  const A = await startParty('A', manifest), B = await startParty('B', manifest);
  const ROUNDS_ONLINE = 120, ROUNDS_WAIT = 60;
  // Messages reaches the node, publishes the own profile on the first round, and is "caught up" after one check.
  const online = async party => (await until(async () => { const s = await party.state(); return s.phase === 'open' && s.online && s.caughtUp ? s : null; }, `${party.label} online`, ROUNDS_ONLINE));
  const stateA = await online(A), stateB = await online(B);
  const fpA = stateA.ownFp, fpB = stateB.ownFp;
  assert.match(fpA, /^[0-9a-f]{128}$/); assert.match(fpB, /^[0-9a-f]{128}$/); assert.notEqual(fpA, fpB);
  step(`1 both windows online: ${fpA.slice(0, 12)}… and ${fpB.slice(0, 12)}…`);

  // 2. A sends through the window
  await A.page.locator('#extension-connect .nc-fab').first().click();
  await A.page.locator('#nc-add-id').fill(fpB);
  await A.page.locator('#nc-add-note').fill('first note');
  await A.page.locator('#nc-add-form button[type="submit"]').click();
  await A.page.waitForFunction(() => document.querySelector('#nc-add-form .add-status[data-state="done"]')?.textContent.includes('Request sent to'), null, { timeout: 90000 });
  assert.ok((await A.state()).outgoing.some(o => o.fp === fpB && o.ready), 'A has the request pending');
  await A.page.evaluate(() => document.querySelector('#nc-add-form').closest('dialog')?.close());
  step('2 A sent a request through the window; it is pending');

  // 3. B finds it; the window shows Accept; the button is kept
  const first = await until(async () => { await B.act('sync'); return (await B.state()).requests.find(r => r.sender === fpA) || null; }, 'B finds the first request', 12);
  await B.page.locator('#extension-connect .nc-banner:visible', { hasText: '1 contact request is waiting for you' }).click();
  await B.page.waitForFunction(() => [...document.querySelectorAll('#extension-connect .request-row button')].some(b => b.textContent.trim() === 'Accept'), null, { timeout: 30000 });
  await B.page.evaluate(() => { window.__stale = [...document.querySelectorAll('#extension-connect .request-row button')].find(b => b.textContent.trim() === 'Accept'); });
  assert.ok(await B.page.evaluate(() => !!window.__stale), 'the Accept button is kept');
  step(`3 B shows the request of A (time ${first.timestamp}) with Accept`);

  // 4. A withdraws and sends the second request, in a later second
  await A.act('contactWithdraw', { fp: fpB });
  assert.equal((await A.state()).outgoing.some(o => o.fp === fpB), false, 'A withdrew the first request');
  await until(async () => Math.floor(Date.now() / SECOND) > Number(first.timestamp), 'the second has changed', 5);
  assert.deepEqual(await A.act('contactAdd', { input: fpB, note: 'second note' }), { sent: true });
  const second = await until(async () => { await B.act('sync'); const r = (await B.state()).requests.find(x => x.sender === fpA); return r && r.timestamp !== first.timestamp ? r : null; }, 'B holds the second request', 12);
  assert.notEqual(second.timestamp, first.timestamp);
  await B.page.waitForFunction(() => [...document.querySelectorAll('#extension-connect .request-note')].some(n => n.textContent.includes('second note')), null, { timeout: 30000 });
  step(`4 A withdrew and sent again (time ${second.timestamp}); B's window shows the second request`);

  // 5. the stale button: the first request is no longer the one held
  assert.equal(await B.page.evaluate(() => !document.contains(window.__stale)), true, 'the kept button is no longer on the screen: it belongs to the first request');
  await B.page.evaluate(() => window.__stale.click());
  // the worker answers the press: it holds another request by now
  await B.page.waitForFunction(() => document.querySelector('#extension-connect').textContent.includes('This request is no longer waiting.'), null, { timeout: 30000 });
  await B.act('sync'); await B.act('sync');
  const afterStale = await B.state();
  assert.equal(afterStale.contacts.some(c => c.fp === fpA), false, 'the stale press made no contact');
  assert.equal(afterStale.requests.find(r => r.sender === fpA)?.timestamp, second.timestamp, 'the second request is still waiting');
  step('5 the press of the replaced request was answered "This request is no longer waiting.": no contact, the second request still waits');

  // 6. the visible Accept answers the second request; A completes it
  await B.page.locator('#extension-connect .request-row').getByRole('button', { name: 'Accept', exact: true }).click();
  await until(async () => (await B.state()).contacts.some(c => c.fp === fpA), 'B has A as a contact', ROUNDS_WAIT);
  await until(async () => { await A.act('sync'); const s = await A.state(); return s.contacts.some(c => c.fp === fpB) && !s.outgoing.some(o => o.fp === fpB); }, 'A completed the pending request', 20);
  step('6 B accepted the second request; A has B as a contact and nothing pending');

  // 7. nothing secret in the snapshots
  for (const party of [A, B]) assert.deepEqual(keysOf(await party.state()).filter(key => key === 'salt' || key === 'answers'), [], `${party.label}: no salt and no answered salt in the snapshot`);
  step('7 neither worker snapshot has a salt or an answered salt');

  // 8. the old-format entry (needs nodus-cli)
  if (!cli) { notRun = true; console.log('NOT RUN: step 8 (the old-format entry) needs NODUS_TEST_CLI, NODUS_TEST_CLI_SERVER and NODUS_TEST_CLI_IDENTITY.'); }
  else {
    assert.equal((await B.state()).oldFormatRequests, false, 'before: no old-format entry');
    cliPutOpen(cli, `${fpB}:requests`, `DNAR${'x'.repeat(7687)}`);        // 7,691 bytes, the old format without a salt
    await until(async () => { await B.act('sync'); return (await B.state()).oldFormatRequests === true; }, 'B reports an old-format request', 12);
    await B.page.waitForFunction(text => [...document.querySelectorAll('#extension-connect .request-old-format')].filter(n => n.textContent === text).length === 1, OLD_FORMAT_REQUESTS_TEXT, { timeout: 30000 });
    step('8 an old-format entry from a stranger: the snapshot says yes and the window shows the one sentence');
  }

  assert.deepEqual(errors, []);
  if (notRun) process.exitCode = 2; else console.log('PASS browser-extension-requests-node (packaged extension against a local cluster: send, accept, replaced request refused, old-format field)');
} catch (error) {
  failed = true;
  console.error('FAIL browser-extension-requests-node:', error && error.stack || error);
  for (const context of contexts) for (const page of context.pages()) console.error('Page', await page.evaluate(() => ({ url: location.href, text: document.body.innerText.slice(0, 600) })).catch(() => ({})));
  console.error('Page errors', errors);
} finally {
  for (const context of contexts) await context.close().catch(() => {});
  caddy?.stop();
  await rm(temporary, { recursive: true, force: true });
}
if (failed) process.exit(1);
