// Helpers of test/browser-node-list.js (package H1 of docs/plans/approved/2026-12-29-wallet-node-list.md). Not a test.
//
// What it is: the levers and the readers the parts of the browser program share. The network is brought up and held by
// nodus/tests/integration/stagef/tests/test_wallet_node_list.sh; this file talks to it in two ways only:
//   * NL_ENV_FILE  the description of the network that script wrote ($BASE_DIR/nl/env.json)
//   * NL_CTL       `bash test_wallet_node_list.sh ctl`: the script's levers (a proxy stopped or started, the eighth node's
//                  lies, a wallet funded, a flood, a read of the chain) - one line back, a non-zero exit is an error
// The three surfaces are the BUILT pages of the wallet copy that script made (NL_COPY: web wallet dist/, Connect
// dist-connect/, extension dist-extension/unpacked), their built-in list written by scripts/gen-networks.mjs from the JSON of
// the trial chain. The surfaces are served from 127.0.0.1 (a secure context); every address they dial is 20.N.0.1:443.
//
// Every wait is bounded by BLOCK progress: untilBlocks drives the chain one block at a time (the script's pump) and gives up
// after a number of blocks, never after a number of seconds. A missing prerequisite is exit 99 (notRun), never a pass.
import { spawn, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { Mnemonic } from 'ethers';
import { chromium } from 'playwright';
import { randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { normalizePhrase } from '../src/recovery.js';
import { serveDirectory } from './connect-node-harness.js';
import { pastePhrase } from './browser-phrase.js';

export const PASSWORD = 'Pq9!Velvet-Cedar-Moon$47';
export const NOT_RUN = 99;

export function notRun(reason) { console.log(`NOT RUN: ${reason}`); process.exit(NOT_RUN); }

// ── the network ─────────────────────────────────────────────────────────────
export function readEnv() {
  const file = process.env.NL_ENV_FILE, ctlCommand = process.env.NL_CTL, copy = process.env.NL_COPY;
  if (!file || !ctlCommand || !copy) notRun('NL_ENV_FILE, NL_CTL and NL_COPY are not set: run this program through nodus/tests/integration/stagef/tests/test_wallet_node_list.sh');
  const env = JSON.parse(readFileSync(file, 'utf8'));
  env.copy = copy; env.ctlCommand = ctlCommand;
  env.byN = Object.fromEntries(env.nodes.map(n => [n.n, n]));
  CTL = ctlCommand; CHAIN = env.chainId;
  return env;
}

let CTL = null, CHAIN = null;
// the whole answer of a lever; ctl() is its last line
export function ctlText(...args) {
  const [shell, script] = CTL.split(' ');
  const run = spawnSync(shell, [script, 'ctl', ...args.map(String)], { encoding: 'utf8', timeout: 20 * 60 * 1000 });
  if (run.status !== 0) throw new Error(`ctl ${args.join(' ')} exited ${run.status}: ${(run.stdout + run.stderr).trim().slice(-600)}`);
  return run.stdout.trim();
}
export function ctl(...args) { return ctlText(...args).split('\n').pop(); }
// a lever that works while this program goes on with the page (blocks made during a click)
export function ctlBeside(...args) {
  const [shell, script] = CTL.split(' ');
  return new Promise((resolve, reject) => {
    const run = spawn(shell, [script, 'ctl', ...args.map(String)], { stdio: ['ignore', 'pipe', 'pipe'] }); let out = '';
    run.stdout.on('data', d => { out += d; }); run.stderr.on('data', d => { out += d; });
    run.on('close', code => (code === 0 ? resolve(out.trim()) : reject(new Error(`ctl ${args.join(' ')} exited ${code}: ${out.trim().slice(-600)}`))));
  });
}
export const tip = () => Number(ctl('tip'));
export const logCount = (node, pattern) => Number(ctl('count-log', node, pattern));

// A wait bounded by blocks: `read` is tried, then one more block is driven, until it answers or `maxBlocks` blocks passed.
// A chain that does not move is a failure of its own (ctl wait-blocks ends by its progress bound).
export async function untilBlocks(read, what, maxBlocks) {
  const start = tip();
  for (;;) {
    const value = await read();
    if (value) return value;
    const now = tip();
    if (now - start >= maxBlocks) await dumpOpen();
    if (now - start >= maxBlocks) throw new Error(`${what}: not reached within ${maxBlocks} blocks (tip ${start} -> ${now})`);
    ctl('wait-blocks', 1);
    await delay(300);
  }
}
// The same on a QUIET chain: nothing is driven, the chain makes its empty block a minute. A chain that makes none for 200 s is a failure.
export async function untilQuietBlocks(read, what, maxBlocks) {
  const start = tip();
  let last = start, since = Date.now();
  for (;;) {
    const value = await read();
    if (value) return value;
    const now = tip();
    if (now !== last) { last = now; since = Date.now(); }
    const stalled = Date.now() - since > 200000;
    if (stalled || now - start >= maxBlocks) { await dumpOpen(); throw new Error(`${what}: ${stalled ? 'the chain made no block for 200 s' : `not reached within ${maxBlocks} blocks`} (tip ${start} -> ${now})`); }
    await delay(2000);
  }
}
// The same for a condition that must NOT happen: it is looked at for `blocks` blocks.
export async function holdsForBlocks(read, what, blocks) {
  const start = tip();
  for (;;) {
    const bad = await read();
    if (bad) { await dumpOpen(); throw new Error(`${what}: ${JSON.stringify(bad)}`); }
    if (tip() - start >= blocks) return;
    ctl('wait-blocks', 1);
    await delay(300);
  }
}

// What a part could not cover: collected, printed, and the part ends 99 (a skip is missing coverage, never a pass).
export class Skips {
  list = [];
  add(what, why) { this.list.push(`${what}: ${why}`); console.log(`[skip] ${what}: ${why}`); }
}

// The nodes that hold an open connection to a browser entry now (client side of the sockets of this namespace).
export function connectedNodes() {
  const run = spawnSync('ss', ['-tnH', 'state', 'established', '( dport = :443 )'], { encoding: 'utf8' });
  const set = new Set();
  for (const line of run.stdout.split('\n')) {
    const m = /\b20\.(\d)\.0\.1:443\b/.exec(line);
    if (m) set.add(Number(m[1]));
  }
  return set;
}

// ── the wallets ─────────────────────────────────────────────────────────────
export const newPhrase = () => normalizePhrase(Mnemonic.entropyToPhrase(randomBytes(32)));
export async function addressOf(env, phrase) {
  const { deriveNodusAddress } = await import(pathToFileURL(join(env.copy, 'web-wallet/src/nodus/derive.js')).href);
  return deriveNodusAddress(phrase, { wasmBytes: readFileSync(join(env.copy, 'web-wallet/src/nodus/mldsa87.wasm')) });
}

// ── the surfaces ────────────────────────────────────────────────────────────
// view(): what the surface shows of the node list, read from the page (text only):
//   box      { inUse, known, trusted } rows of "Nodus nodes" (web wallet, extension; null on Connect, which has no box)
//   notice   the sentence in the box
//   banner   the banner at the top of the page ("#nodus-network-notice")
//   activity the activity list of the wallet (web wallet), whose rows carry the texts of plan 9.1
const READ_VIEW = () => {
  const rows = [...document.querySelectorAll('#nodus-nodes-box dl > *')].map(n => n.textContent);
  const box = rows.length ? Object.fromEntries(rows.reduce((acc, text, i) => (i % 2 === 0 ? [...acc, [text, rows[i + 1]]] : acc), [])) : null;
  return {
    box,
    notice: document.querySelector('.nodus-nodes-notice')?.textContent ?? '',
    banner: document.querySelector('#nodus-network-notice')?.textContent ?? '',
    activity: document.querySelector('#activity')?.innerText ?? '',
    nodus: [...document.querySelectorAll('#balances .chain-holding[data-chain="nodus"] .holding-value')].map(n => n.textContent).join(' | '),
    updated: document.querySelector('#portfolio-updated')?.textContent ?? ''
  };
};

const BROWSER_ARGS = ['--ignore-certificate-errors', '--disable-background-networking'];   // Caddy's own authority: accepted (header, "how it can lie")

// `port` with `profile`: the page of an earlier surface once more. What a browser keeps belongs to the page's origin, port included.
export async function openSurface(kind, env, { profile = null, port = 0, label = kind } = {}) {
  const errors = [];
  const temp = mkdtempSync(join(tmpdir(), `nl-${kind}-`));
  const userData = profile ?? join(temp, 'profile');
  let server = null, extensionDir = null;
  const launchOptions = { executablePath: process.env.CHROMIUM_PATH || undefined, headless: true, ignoreHTTPSErrors: true, viewport: { width: kind === 'extension' ? 440 : 1100, height: 800 }, args: [...BROWSER_ARGS] };
  if (kind === 'extension') {
    const unpacked = join(env.copy, 'web-wallet/dist-extension/unpacked');
    extensionDir = join(temp, 'extension');
    cpSync(unpacked, extensionDir, { recursive: true });
    if (existsSync(join(unpacked, 'wasm/send.wasm'))) cpSync(join(unpacked, 'wasm/send.wasm'), join(extensionDir, 'send.wasm'));
    Object.assign(launchOptions, { channel: 'chromium', ignoreDefaultArgs: ['--disable-extensions'] });
    launchOptions.args.push(`--load-extension=${extensionDir}`, `--disable-extensions-except=${extensionDir}`);
  } else {
    server = await serveDirectory(join(env.copy, 'web-wallet', kind === 'connect' ? 'dist-connect' : 'dist'), port);
  }
  const context = await chromium.launchPersistentContext(userData, launchOptions);
  context.setDefaultTimeout(30000);
  let base = server?.url;
  if (kind === 'extension') {
    const worker = context.serviceWorkers().find(w => w.url().startsWith('chrome-extension:')) || await context.waitForEvent('serviceworker');
    base = `chrome-extension://${new URL(worker.url()).hostname}`;
  } else {
    // only the page's own files load; every other http(s) request is refused (a WebSocket is not touched)
    await context.route('**/*', route => (route.request().url().startsWith(`${server.url}/`) ? route.continue() : route.abort('blockedbyclient')));
  }
  const page = await context.newPage();
  page.on('pageerror', error => errors.push(`${label}: ${error.message}`));
  const surface = {
    kind, label, context, page, errors, base, userData, temp, port: server ? Number(new URL(server.url).port) : 0,
    async load() {
      if (kind === 'extension') {
        const manifest = JSON.parse(readFileSync(join(extensionDir, 'manifest.json'), 'utf8'));
        await page.goto(`${base}/${manifest.action.default_popup}`);
      } else {
        await page.goto(base);
        await page.waitForFunction(() => !document.querySelector('#restore')?.disabled);
      }
    },
    // a new wallet from the words; the web wallet stays "temporary" until saveOnDevice
    async restore(phrase) {
      if (kind === 'extension') {
        await page.locator('#privacy-agree:visible').click();
        await page.locator('#restore:visible').click(); await pastePhrase(page, phrase);
        await page.locator('#backup-confirm').check();
        await page.locator('#new-password').fill(PASSWORD); await page.locator('#confirm-password').fill(PASSWORD);
        await page.locator('#phrase-submit').click(); await page.locator('#wallet-open:visible').waitFor();
      } else {
        await page.locator('#restore').click(); await pastePhrase(page, phrase);
        await page.locator('#backup-confirm').check(); await page.locator('#phrase-submit').click();
        await page.locator('#wallet-open').waitFor({ state: 'visible' });
      }
    },
    // web wallet: "Save wallet on this device (optional)" in Device & settings (test/browser-security.js)
    async saveOnDevice() {
      await page.locator('.wallet-navigation a[href="#settings"]').click();
      await page.locator('#page-settings').waitFor({ state: 'visible' });
      await page.getByText('Save wallet on this device (optional)', { exact: true }).click();
      await page.locator('#vault-password').fill(PASSWORD); await page.locator('#vault-confirm-password').fill(PASSWORD);
      await page.locator('#vault-risk-confirm').check(); await page.locator('#vault-save').click();
      await page.waitForFunction(() => document.querySelector('#vault-status').textContent.includes('Encrypted wallet saved'));
    },
    async unlock() {
      await page.locator('#unlock-password').fill(PASSWORD); await page.locator('#unlock-wallet').click();
      await page.locator('#wallet-open').waitFor({ state: 'visible' });
    },
    // the page of a SAVED wallet once more: it asks for the password again
    async reloadAndUnlock() {
      await page.reload();
      await page.locator('#unlock-password').waitFor({ state: 'visible' });
      await surface.unlock();
    },
    view: () => page.evaluate(READ_VIEW),
    // The extension's Activity lists only what the chain reports, not the payments sent from here (operator, 2026-10-29); their state is in
    // the background's record, which the popup's notice and the system notification show. This asks for it as the popup does
    // (getNodusActivityStatus over the 'popup' port). -> { hash, status, note, kind } | null
    async sentStatus(hash) {
      return page.evaluate(async id => {
        if (!window.nlAsk) {
          const port = chrome.runtime.connect({ name: 'popup' }), pending = new Map();
          let serial = 0, ready;
          const synced = new Promise(resolve => { ready = resolve; });
          port.onMessage.addListener(message => {
            if (message?.name !== 'controller') return;
            if (message.data.method === 'START_UI_SYNC') { ready(); return; }
            const entry = pending.get(message.data.id); if (!entry) return;
            pending.delete(message.data.id);
            if (message.data.error) entry.reject(new Error(message.data.error.message)); else entry.resolve(message.data.result);
          });
          // the background may stop between two questions: the open ones fail and the next one connects again
          port.onDisconnect.addListener(() => { window.nlAsk = undefined; for (const entry of pending.values()) entry.reject(new Error('the background closed the connection')); pending.clear(); });
          window.nlAsk = async (method, params) => { await synced; return new Promise((resolve, reject) => { const n = ++serial; pending.set(n, { resolve, reject }); port.postMessage({ name: 'controller', data: { jsonrpc: '2.0', id: n, method, params } }); }); };
        }
        return window.nlAsk('getNodusActivityStatus', [id]);
      }, hash);
    },
    // the session log as the Logs page shows it: it is drawn only while its panel is open (src/session-log.js). An empty log is an
    // error here: "a line is not in the log" must not be true because nothing was read.
    async logText() {
      const text = await page.evaluate(async () => {
        const panel = document.querySelector('#session-logs'); if (!panel) return '';
        panel.open = true; await new Promise(resolve => setTimeout(resolve, 300));
        return [...document.querySelectorAll('#session-log-text .log-entries > *')].map(n => n.innerText || n.textContent).join('\n');
      });
      if (!text) throw new Error(`${label}: the session log could not be read`);
      return text;
    },
    async close() { await keepLog(surface); await context.close().catch(() => {}); await server?.close(); rmSync(temp, { recursive: true, force: true }); },
    // closes the browser but keeps the profile: the stored list, the saved wallet
    async closeKeepingProfile() { await keepLog(surface); await context.close().catch(() => {}); await server?.close(); }
  };
  await surface.load();
  OPEN.add(surface); context.on('close', () => OPEN.delete(surface));
  return surface;
}

// What the open surfaces showed at the moment a part failed: the view, the stored list, the nodes that hold a session, the log.
// The surface is closed by the part's own `finally`, so untilBlocks and holdsForBlocks call this before they throw.
const OPEN = new Set();
// The session log of every surface is kept beside the network's description ($BASE_DIR/nl/logs), a passed part's too.
let kept = 0;
async function keepLog(s) {
  try {
    const dir = join(dirname(process.env.NL_ENV_FILE), 'logs'); mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, `${process.pid}-${++kept}-${s.label}.log`), `${JSON.stringify(await s.view())}\n${await s.logText()}\n`);
  } catch { /* a page that is gone keeps no log */ }
}
export async function dumpOpen() {
  console.log(`  [at the failure] tip ${tip()}, nodes that hold a session: ${[...connectedNodes()].join(' ') || 'none'}`);
  for (const s of OPEN) {
    try {
      console.log(`  [${s.label}] view ${JSON.stringify(await s.view())}`);
      console.log(`  [${s.label}] page errors ${JSON.stringify(s.errors)}`);
      const book = await storedBook(s, CHAIN);
      for (const n of book?.learned ?? []) console.log(`  [${s.label}] learned ${n.pin.slice(0, 8)} ${JSON.stringify({ ...n, pin: undefined, owner: n.owner?.slice(0, 8) })}`);
      console.log(`  [${s.label}] entry marks ${JSON.stringify(book?.entry ?? null)?.slice(0, 900)}`);
      console.log(`  [${s.label}] log:\n${(await s.logText()).split('\n').slice(-60).join('\n')}`);
    } catch (error) { console.log(`  [${s.label}] could not be read: ${error.message}`); }
  }
}

// The node list as the light store keeps it (IndexedDB "nodus-light-v1-<chain>", list "node-book"): the learned nodes with
// their kind, proven owner, addresses and whether they announce a browser entry. A page of the web wallet or Connect (one
// origin each) and the extension's popup (the origin of its service worker) read the same database their code writes.
export async function storedBook(surface, chainId) {
  return surface.page.evaluate(async chain => {
    const db = await new Promise((ok, no) => { const r = indexedDB.open(`nodus-light-v1-${chain}`); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
    try {
      if (!db.objectStoreNames.contains('lists')) return null;
      const tx = db.transaction(['lists'], 'readonly');
      const value = await new Promise((ok, no) => { const r = tx.objectStore('lists').get('node-book'); r.onsuccess = () => ok(r.result ?? null); r.onerror = () => no(r.error); });
      return value;
    } finally { db.close(); }
  }, chainId);
}
export async function storedSummary(surface, chainId) {
  return surface.page.evaluate(async chain => {
    const db = await new Promise((ok, no) => { const r = indexedDB.open(`nodus-light-v1-${chain}`); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
    try {
      if (!db.objectStoreNames.contains('meta')) return null;
      const tx = db.transaction(['meta'], 'readonly');
      return await new Promise((ok, no) => { const r = tx.objectStore('meta').get('summary'); r.onsuccess = () => ok(r.result ?? null); r.onerror = () => no(r.error); });
    } finally { db.close(); }
  }, chainId);
}
