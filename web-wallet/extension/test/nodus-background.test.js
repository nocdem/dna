import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { deriveNodusAddress, nodusSigningSeed } from '../../src/nodus/derive.js';
import { activityKeyFor, parseActivity, serializeActivity, historyKeyFor, parseHistory, serializeHistory } from '../../src/activity-storage.js';
import { NODUS_SUBMITTED_NOTE } from '../../src/nodus/resubmit.js';
import { serializeError } from '@metamask/rpc-errors';
import { ACTIVITY_KEY, HISTORY_KEY, VAULT_KEY, parseVault } from '../../src/vault.js';
import { NODUS_TOKEN_ID } from '../../src/nodus/network.js';
import { AUTO_LOCK_TIMEOUT_ALARM } from '../src/background/auto-lock-alarm.js';
import { chainNetwork } from '../src/constants/networks.js';
import { connectTrusted } from '../src/ui/trusted-port.js';
import { createWalletUi } from '../src/ui/wallet-ui.js';
import { rpcFetch } from '../../src/rpc-transport.js';
import { setDebugLogSink } from '../../src/debug-log.js';
import { ENTRY_FP, CREATED_COIN, lightStandIn } from '../../test/nodus-mock-module.js';

// Public web-wallet vector and fake module replies; no live transport is used.
const { phrase, address } = JSON.parse(readFileSync(new URL('../../test/fixtures/nodus-addresses.json', import.meta.url))).vectors[0];
const password = 'public-test-password-123', recipient = 'ab'.repeat(64), input = 'cd'.repeat(64), intent = 'ef'.repeat(64);
const nodusWasmBytes = readFileSync(new URL('../../src/nodus/mldsa87.wasm', import.meta.url));
const cpunkWasmBytes = readFileSync(new URL('../../src/cpunk/legacy-dilithium.wasm', import.meta.url));
const options = { nodusWasmBytes, cpunkWasmBytes };
function event() {
  const listeners = new Set();
  return { addListener(fn) { listeners.add(fn); }, removeListener(fn) { listeners.delete(fn); }, emit: (...args) => Promise.all([...listeners].map(fn => fn(...args))) };
}
function deferred() { let resolve; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; }
let backgroundModule;
// The light client's stand-in and the module's proof group are test/nodus-mock-module.js lightStandIn (shared with the other tests
// that build a session through createNodus).
const CREATED = CREATED_COIN;
// `nodusExtra.light: true` gives the session the light stand-in above (and `outputs`, the coins a built payment creates, which
// the record needs for its proof); the rest of `nodusExtra` goes to createNodus as before.
async function setup(t, moduleAdditions = {}, makeModule = module => module, nodusExtra = {}) {
  const values = {}, notificationValues = {}, notifications = [], calls = [], state = { busy: false, mismatch: false, historyBad: false, failSave: false }, memory = new Uint8Array(256).fill(7);
  const { light: wantsLight, ...nodusRest } = nodusExtra;
  const light = wantsLight ? lightStandIn(state, calls) : null;
  if (light) nodusRest.createList = light.createList;
  const fixture = {
    runtime: { id: 'nodus-test', onConnect: event(), getManifest: () => ({ version: '0.1.132' }), getURL: path => `chrome-extension://nodus-test/${path}` },
    storage: { async get(key) { return Object.fromEntries((Array.isArray(key) ? key : [key]).map(name => [name, structuredClone(values[name])])); }, async set(items) {
      if (state.failSave && Object.keys(items).some(key => key.startsWith(ACTIVITY_KEY))) throw new Error('fixture storage failure');
      Object.assign(values, structuredClone(items));
    } },
    alarms: { onAlarm: event(), async clear() {}, async create() {} },
    notificationStorage: { async get(key) { return { [key]: structuredClone(notificationValues[key]) }; },
      async set(items) { Object.assign(notificationValues, structuredClone(items)); } },
    notifications: { async create(id, value) { notifications.push({ id, ...value }); state.onNotification?.(value); return id; } },
    windows: { onRemoved: event(), async getAll() { return []; } },
  };
  const module = {
    memory: { buffer: memory.buffer },
    // the session is at a built-in ENTRY node, as the real module reports (nsw_server_fp)
    serverFingerprint() { return ENTRY_FP; },
    async unlock({ seed }) {
      calls.push(['unlock', seed]);
      const expected = nodusSigningSeed(phrase);
      try { assert.deepEqual(seed, expected); } finally { expected.fill(0); }
      if (state.unlockWait) { state.entered.resolve(); await state.unlockWait.promise; }
      return { fingerprint: state.mismatch ? recipient : address, chainId: '12'.repeat(32) };
    },
    async identify(args) { return this.unlock(args); },
    async connectNetwork() {},
    async balance() { calls.push(['balance']); if (state.balanceWait) { state.entered.resolve(); return state.balanceWait.promise; } return { total: '500000000', spendable: '500000000' }; },
    async list() {
      calls.push(['list']);
      if (state.listWait) { state.entered.resolve(); return state.listWait.promise; }
      if (state.listBad) throw new Error('fixture coin view unavailable');
      return { tip: state.tip ?? '10', coins: [{ nullifier: input, amount: '500000000' }], truncated: false };
    },
    async rulesetInfo() { return { generation: state.evm ? '5' : '1', tip: '10', gen2Height: '0' }; },
    evmGeneration: 5,
    async evmQuery({ method }) {
      calls.push([method]);
      if (method === 'evm_account') return { n: '0', b: '0'.repeat(64), ch: '0'.repeat(64), cs: '0', h: '10' };
      if (method === 'evm_call') return { s: '1', o: '0'.repeat(63) + '7', gu: '1', h: '10' };
      if (method === 'evm_estimate') return { s: '1', o: '', gu: '1', h: '10', ge: '2', ue: '1', fe: '1' };
      if (method === 'evm_ticket') return { p: true, amt: '7', dst: address };
      if (method === 'evm_receipt') return {};
      assert.fail(`Unexpected fixture smart-contract read: ${method}`);
    },
    async evmBuild(request) {
      calls.push(['evmBuild', request]);
      return { envelope: new Uint8Array([4, 5, 6]), intentId: intent, decoded: {
        op: request.op, chainId: '12'.repeat(32), inputs: [input], to: '', valueWei: '', gasLimit: '0', nonce: request.nonce,
        units: '1', amount: request.amount, dest: request.dest, ticketId: request.ticketId, dataLength: 0,
        fee: '1', change: (500000000n - BigInt(request.amount) - 1n).toString(), expiryHeight: request.expiryHeight,
      } };
    },
    async buildAndSign(request) {
      calls.push(['build', request]);
      return { envelope: new Uint8Array([1, 2, 3]), intentId: intent, decoded: {
        recipient: state.badDecode ? address : request.to, amount: request.amount, fee: '1', change: '399999999', tokenChange: '0',
        tokenId: request.tokenId, expiryHeight: request.expiryHeight, chainId: '12'.repeat(32), inputs: [input],
      } };
    },
    async submit({ envelope }) {
      calls.push(['submit', [...envelope]]);
      assert.ok(values[ACTIVITY_KEY], 'the pending record must be durable before submit');
      state.onSubmit?.();
      if (state.submitWait) { state.entered.resolve(); await state.submitWait.promise; }
      if (state.busy) throw Object.assign(new Error('fixture busy'), { busy: true });
      return { accepted: true };
    },
    async scanConfirm() { calls.push(['scanConfirm']); return state.scanWait ? state.scanWait.promise : { found: false, tip: '10' }; },
    async tick() { calls.push(['tick']); },
    async addrHistory() {
      calls.push(['history']);
      return { enabled: true, from_height: '1', entries: [{ h: '9', i: '0', q: '0', kind: state.historyBad ? 'invented' : 'spend_in',
        amount: '100000000', token: NODUS_TOKEN_ID, fee: '0', peer: recipient, wire: intent, ts: '1' }] };
    },
    cancel() { calls.push(['cancel']); }, lock() { calls.push(['lock']); }, release() { calls.push(['release']); },
    ...(light?.module ?? {}),
    ...moduleAdditions,
  };
  if (light) {
    // the coin a built payment creates (its id is known before it is sent): the record proves the payment by it (plan 9.1 step 3)
    const build = module.buildAndSign;
    module.buildAndSign = async request => ({ ...await build.call(module, request), outputs: [{ id: CREATED, amount: request.amount, self: false }] });
  }
  t.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected network request.'); });
  if (!backgroundModule) {
    const saved = Object.getOwnPropertyDescriptor(globalThis, 'chrome'); globalThis.chrome = { ...fixture, storage: { local: fixture.storage } };
    try { backgroundModule = await import('../src/background/index.js'); await (await backgroundModule.background).destroy(); }
    finally { if (saved) Object.defineProperty(globalThis, 'chrome', saved); else delete globalThis.chrome; }
  }
  const background = await backgroundModule.createBackground({ ...fixture, nodusOptions: { factory: async () => makeModule(module), ...nodusRest } });
  t.after(() => background.destroy());
  await background.vaultStore.create(password, phrase);
  return { background, fixture, values, calls, state, memory, notifications, light };
}

// Unlock is local; online-behavior tests must explicitly observe the network
// becoming ready before exercising sends, EVM or reconnect-from-ready paths.
async function unlockConnected(background) {
  const result=await background.unlock(password,options);
  const deadline=performance.now()+2000;
  while(background.nodus.getState().state!=='ready') {
    assert.ok(performance.now()<deadline,'fixture Nodus connection never became ready');
    await new Promise(resolve=>setImmediate(resolve));
  }
  return result;
}

// Real submit and Activity scanner through background composition; no popup,
// flags, network or disk artifacts. A notifier-only test would miss the wiring.
// Incoming history starts the empty tracker at unlock. Advance its existing
// 12-second timer explicitly; waiting on wall time exceeds this test's bound.
// BEFORE package W2 the node's block page ("found in block 11") made the record "confirmed". Now a payment is "confirmed" only by
// a PROOF: the coin it created is there with the leaf it expected (`light.present`), read against a verified block. The node's
// report alone makes it "included" and never final, so the confirmation notice waits for the proof.
test('a Nodus submit and its Activity confirmation notify without an open popup', { timeout: 10000 }, async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const { background, state, notifications, calls, light } = await setup(t, {}, undefined, { light: true });
  state.scanWait = deferred(); const finalShown = deferred();
  state.onNotification = value => { if (value.title.includes('confirmed')) finalShown.resolve(); };
  await unlockConnected(background);
  await background.nodus.getHistory();
  assert.ok(calls.some(([op]) => op === 'history'), 'online Nodus queue barrier reached; do not await unrelated paced readers under frozen timers');
  const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID });
  await background.nodus.confirmSend(review.id);
  await background.transactionNotifications.flush();
  assert.equal(notifications.length, 1); assert.match(notifications[0].title, /pending/u);
  assert.equal(calls.filter(([op]) => op === 'scanConfirm').length, 0, 'the existing tracker waits for its next tick');
  // the node says "included in block 11"; the proof finds the coin the payment created
  light.present.add(CREATED);
  state.scanWait.resolve({ found: true, tip: '11', height: '11' });
  t.mock.timers.tick(12000);
  await finalShown.promise; await background.transactionNotifications.flush();
  assert.equal(calls.filter(([op]) => op === 'scanConfirm').length, 1);
  assert.ok(calls.some(([op, leg]) => op === 'stateProof' && leg === 1), 'the confirmation came from a proof that was asked');
  assert.equal(background.nodus.getLocalHistory()[0].status, 'confirmed');
  assert.equal(notifications.length, 2); assert.match(notifications[1].title, /confirmed/u);
  await background.nodus.getHistory(); await background.transactionNotifications.flush();
  assert.equal(notifications.length, 2);
});

// Real encrypted Activity restore: a record that was final stays final (src/activity-storage.js nodusStaysFinal: one a proof ended, and
// one an older version saved as confirmed). BEFORE package W2 the restore set it to pending and the scanner confirmed it again, and the
// notifier had to swallow the repeat. Proves: after a restart (an empty notification store) the three records are final at once,
// no block page is asked for them, and nothing is announced again. Can falsely pass if the tracker had not run: the account history
// read at the end is awaited first. In-memory module/storage replies; no flags, network or generated artifacts.
test('restored final Nodus transfers stay final, are not checked again and make no notification', { timeout: 10000 }, async t => {
  const { background, values, notifications, calls } = await setup(t, {}, undefined, { light: true });
  const byProof = savedRow({ hash: '01'.repeat(64), status: 'confirmed', pf: true, created: [{ id: '01'.repeat(64), amount: '100000000', self: false }] });
  await saveActivity(values, [byProof, ...['02', '03'].map(prefix => savedRow({ hash: prefix.repeat(64), status: 'confirmed' }))]);
  await unlockConnected(background);
  assert.deepEqual(background.nodus.getLocalHistory().map(row => row.status), ['confirmed', 'confirmed', 'confirmed']);
  await background.nodus.getHistory();
  await background.transactionNotifications.flush();
  assert.deepEqual(background.nodus.getLocalHistory().map(row => row.status), ['confirmed', 'confirmed', 'confirmed']);
  assert.equal(calls.filter(([op]) => op === 'scanConfirm').length, 0, 'a final record is not checked again');
  assert.deepEqual(notifications, []);
});

// The mainnet and testnet Activity writers must both feed the same notifier.
// Rows are public fixtures, not broadcasts; this pins persistence wiring and
// that a known final result still notifies when the Activity save fails.
test('all external-chain Activity buckets notify their saved status changes', async t => {
  const { background, notifications, state } = await setup(t); await unlockConnected(background);
  const addresses = background.walletKeys.getAddresses();
  for (const [chain, network, symbol, hash] of [
    ['ethereum', 'mainnet', 'ETH', '0x' + '11'.repeat(32)], ['bsc', 'mainnet', 'BNB', '0x' + '22'.repeat(32)],
    ['solana', 'mainnet', 'SOL', '1'.repeat(88)], ['tron', 'mainnet', 'TRX', '33'.repeat(32)],
    ['solana', 'devnet', 'SOL', '2'.repeat(88)], ['tron', 'nile', 'TRX', '44'.repeat(32)],
  ]) {
    const activity = background.nodus.chainActivity(chain, network); await activity.ready;
    const endpoint = chainNetwork(chain, network).endpoint;
    const record = activity.append({ chain, from: addresses[chain], to: addresses[chain], symbol, amount: '1', endpoint }, { hash, nonce: 7 });
    await activity.persist(); await background.transactionNotifications.flush();
    assert.match(notifications.at(-1).title, /pending/u);
    record.status = 'failed'; state.failSave = true;
    await assert.rejects(activity.persist(), /fixture storage failure/u);
    state.failSave = false; await background.transactionNotifications.flush();
    assert.match(notifications.at(-1).title, /failed/u);
  }
  assert.equal(notifications.length, 12);
});

// Node >=22.14, public phrase/in-memory transport, no flags/network/artifacts.
// Pins optional-module detection through getState, the real trusted mux and
// the page state holder. The optional methods are presence fixtures only;
// this does not prove live WASM/chain support or page visibility.
test('Nodus capabilities survive the background-to-page trusted state handoff', async t => {
  const optional = Object.fromEntries(['validators', 'delegations', 'stakeBuild', 'nameLookup', 'nameOf', 'profileAddress', 'namePrices', 'nameBuild',
    'vaultCreate', 'vaultOpen', 'vaultBalance', 'vaultCoins', 'vaultHistory', 'vaultPropose', 'vaultReview', 'vaultApprove', 'vaultSubmit']
    .map(method => [method, async () => { throw new Error(`Unexpected capability fixture call: ${method}`); }]));
  const { background, fixture } = await setup(t, { ...optional,
    stakingRules: { minDelegation: '10000000000', selfStake: '1000000000000000', commissionMaxBps: '5000', undelegateLockEpochs: '12', epochLength: '720', maxDelegators: '2048' } });
  const { runtime } = fixture;
  const pagePort = { name: 'popup', onMessage: event(), onDisconnect: event() };
  const workerPort = { name: 'popup', onMessage: event(), onDisconnect: event(), sender: { id: runtime.id, url: runtime.getURL('popup.html') } };
  let closed = false;
  pagePort.postMessage = message => { const copy = structuredClone(message); queueMicrotask(() => { if (!closed) workerPort.onMessage.emit(copy); }); };
  workerPort.postMessage = message => { const copy = structuredClone(message); queueMicrotask(() => { if (!closed) pagePort.onMessage.emit(copy); }); };
  pagePort.disconnect = workerPort.disconnect = () => { if (!closed) { closed = true; pagePort.onDisconnect.emit(pagePort); workerPort.onDisconnect.emit(workerPort); } };
  runtime.connect = () => { runtime.onConnect.emit(workerPort); return pagePort; };
  const client = connectTrusted({ runtime, page: 'popup.html' }), ui = createWalletUi(client);
  const flags = ['stakeable', 'nameable', 'registrable', 'vaultable'];
  try {
    await ui.refresh();
    for (const flag of flags) assert.equal(ui.state.nodus[flag], false, `locked ${flag}`);
    await unlockConnected(background);
    await ui.refresh();
    assert.equal(ui.state.nodus.state, 'ready');
    for (const flag of flags) {
      assert.equal(background.nodus.getState()[flag], true, `module ${flag}`);
      assert.equal(ui.state.nodus[flag], true, `trusted ${flag}`);
    }
    await background.lock();
    await ui.refresh();
    for (const flag of flags) assert.equal(ui.state.nodus[flag], false, `relocked ${flag}`);
  } finally { client.close(); pagePort.disconnect(); }
});

// Package B2: the failed READY client is replaced without rebuilding session
// caches, and the sole phrase holder is disposed. No flags/network/artifacts.
// A fixture that never leaves ready would miss the retry and stale-client path.
test('lost ready connection replaces the client while preserving rows and wipes words on lock', async t => {
  const modules = [];
  const { background, calls, values, state } = await setup(t, {}, module => {
    const number = modules.length + 1;
    const instance = { ...module, async evmQuery(args) {
      const value = await module.evmQuery(args);
      return args.method === 'evm_account' ? { ...value, n: String(number) } : value;
    } };
    modules.push(instance); return instance;
  });
  state.evm = true;
  await saveActivity(values, [savedRow()]);
  await unlockConnected(background);
  const wallet = background.walletKeys.getEvmWallet(), old = wallet.nodusClient;
  assert.equal((await background.nodus.contractOperation('account')).nonce, 1n);
  assert.equal(background.walletKeys.getRecoveryPhrase(), phrase);
  const before = background.nodus.getLocalHistory();
  t.mock.timers.enable({ apis: ['setTimeout'] });
  old.lock(); t.mock.timers.tick(5000);
  for (let turn = 0; turn < 1000 && (wallet.nodusClient === old || wallet.nodusClient?.state !== 'ready'); turn++) await new Promise(resolve => setImmediate(resolve));
  assert.notEqual(wallet.nodusClient, old); assert.equal(wallet.nodusClient.state, 'ready');
  assert.deepEqual(background.nodus.getLocalHistory(), before);
  assert.match(await background.nodus.readContract({ action: 'account' }), /NODUS/);
  assert.equal(modules.length, 2);
  assert.equal((await background.nodus.contractOperation('account')).nonce, 2n);
  assert.ok(calls.filter(row => row[0] === 'unlock').length >= 2);
  assert.ok(background.nodus.getSessionLog().entries.length > 0);
  await background.lock(); const count = calls.length;
  assert.deepEqual(background.nodus.getSessionLog().entries, []);
  assert.deepEqual(background.nodus.getSessionLog().running, []);
  t.mock.timers.tick(60000);
  assert.equal(wallet.recoveryPhrase, null); assert.equal(wallet.nodusClient, null);
  assert.throws(() => background.walletKeys.getRecoveryPhrase(), /locked/);
  assert.deepEqual(background.nodus.getSessionLog().entries, []);
  assert.deepEqual(background.nodus.getSessionLog().running, []); assert.equal(calls.length, count);
});

// Real background composition. A connection that is lost (the keepalive fails) is made again with the SAME client and module: the
// signed payments kept for sending again live in that module (plan 6.4 point 5, 9.1 step 6), and the identity is not opened again.
// Fails on the code before the change (a second module was made). Fake module: it says nothing about the C side.
// That Messages stays open meanwhile is not seen here (this setup opens none): test/connect-background.test.js, "leaving".
test('a lost connection is made again with the same client and the same module', async t => {
  let lost = false; const modules = [], ops = [];
  const { background, calls } = await setup(t, {
    async tick() { if (lost) throw new Error('fixture connection lost'); },
    async disconnect() { ops.push('disconnect'); lost = false; }, async connectNetwork() { ops.push('connect'); },
  }, module => { modules.push(module); return module; });
  await unlockConnected(background);
  const wallet = background.walletKeys.getEvmWallet(), client = wallet.nodusClient, unlocks = calls.filter(([op]) => op === 'unlock').length;
  t.mock.timers.enable({ apis: ['setTimeout'] });
  lost = true; assert.equal(await client.checkLiveness(), 'failed'); assert.notEqual(background.nodus.getState().state, 'ready');
  t.mock.timers.tick(5000);
  for (let turn = 0; turn < 1000 && background.nodus.getState().state !== 'ready'; turn++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(background.nodus.getState().state, 'ready');
  assert.equal(wallet.nodusClient, client, 'the same client'); assert.equal(modules.length, 1, 'the same module');
  assert.deepEqual(ops, ['connect', 'disconnect', 'connect']);
  assert.equal(calls.filter(([op]) => op === 'unlock').length, unlocks, 'the identity was not opened again');
  assert.equal(calls.filter(([op]) => op === 'lock').length, 0);
});

// B2: pause identification and network connection separately. Publishing on
// construction or after identify would both fail; an instant-ready mock would
// miss either early publication. No flags/network/artifacts.
test('reconnect publishes the name-lookup client only after it is ready', async t => {
  const connecting = deferred(), connected = deferred();let attempts=0;
  const { background, state } = await setup(t, { async connectNetwork() {
    if (++attempts===1) return; // Initial connection succeeds; hold only the reconnection.
    connecting.resolve(); await connected.promise;
  } });
  await unlockConnected(background);
  const wallet = background.walletKeys.getEvmWallet(), old = wallet.nodusClient;
  const replace = background.walletKeys.replaceNodusClient.bind(background.walletKeys), publishedStates = [];
  const published = t.mock.method(background.walletKeys, 'replaceNodusClient', client => { publishedStates.push(client.state); replace(client); });
  state.entered = deferred(); state.unlockWait = deferred();
  t.after(() => { state.unlockWait.resolve(); connected.resolve(); });
  t.mock.timers.enable({ apis: ['setTimeout'] });
  old.lock(); t.mock.timers.tick(5000);
  await state.entered.promise;
  assert.equal(wallet.nodusClient, old); assert.equal(published.mock.callCount(), 0);
  state.unlockWait.resolve(); await connecting.promise;
  assert.equal(wallet.nodusClient, old); assert.equal(published.mock.callCount(), 0);
  connected.resolve();
  for (let turn = 0; turn < 1000 && wallet.nodusClient === old; turn++) await new Promise(resolve => setImmediate(resolve));
  assert.notEqual(wallet.nodusClient, old); assert.equal(wallet.nodusClient.state, 'ready');
  assert.equal(published.mock.callCount(), 1); assert.deepEqual(publishedStates, ['ready']);
});

// B2: retain the exact buffers passed to the module through multiple retries,
// including failed identification. Checking only the unlock seed could miss a
// later retry's buffer; checking only successful retries misses the error path.
test('every reconnect seed is wiped after identification succeeds or fails', async t => {
  const { background, calls, state } = await setup(t);
  await unlockConnected(background);
  const wallet = background.walletKeys.getEvmWallet();
  t.mock.timers.enable({ apis: ['setTimeout'] });
  for (const [fails, delay] of [[false, 5000], [true, 5000], [false, 10000]]) {
    const before = calls.filter(([method]) => method === 'unlock').length;
    if (wallet.nodusClient.state === 'ready') wallet.nodusClient.lock();
    state.mismatch = fails; t.mock.timers.tick(delay);
    for (let turn = 0; turn < 1000; turn++) {
      const seeds = calls.filter(([method]) => method === 'unlock');
      if (seeds.length > before && seeds.at(-1)[1].every(byte => byte === 0) && (fails || wallet.nodusClient.state === 'ready')) break;
      await new Promise(resolve => setImmediate(resolve));
    }
    const seeds = calls.filter(([method]) => method === 'unlock');
    assert.equal(seeds.length, before + 1);
    for (const [, seed] of seeds) assert.ok(seed.every(byte => byte === 0));
    await new Promise(resolve => setImmediate(resolve));
  }
});

// Retain actual tracker callbacks to model a timer already queued when lock
// clears it. Awaiting each callback exposes its rejection without intercepting
// unhandledRejection or changing the reconnect test's timer lifecycle.
test('incoming balance tracker callbacks cannot read a locked or replaced session', async t => {
  const { background } = await setup(t), callbacks = [], schedule = globalThis.setTimeout;
  const activityFor = background.nodus.chainActivity.bind(background.nodus);
  let bscRows = 0;
  t.mock.method(background.nodus, 'chainActivity', (chain, ...args) => {
    const activity = activityFor(chain, ...args), rows = activity.rows;
    if (chain === 'bsc') t.mock.method(activity, 'rows', () => { bscRows++; return rows(); });
    return activity;
  });
  const balances = t.mock.method(background.evm, 'getBalances', background.evm.getBalances.bind(background.evm));
  t.mock.method(globalThis, 'setTimeout', (callback, delay, ...args) => {
    if (delay === 12000) callbacks.push(callback);
    return schedule(callback, delay, ...args);
  });
  await unlockConnected(background);
  assert.equal(balances.mock.callCount(), 1, 'incoming polling starts the real BSC balance reader');
  assert.ok(bscRows > 0, 'the real BSC tracker reads the current session');
  assert.ok(callbacks.length >= 2, 'Nodus and BSC have installed their Activity trackers');
  const previous = [...callbacks], before = bscRows;
  await background.lock();
  for (const tick of previous) await tick();
  assert.equal(bscRows, before);
  await unlockConnected(background);
  const reopened = bscRows;
  for (const tick of previous) await tick();
  assert.equal(bscRows, reopened, 'the old tracker cannot enter the replacement session');
});

// Hold the real BSC transport, not the balance facade. Lock must abort the
// request and settle the poll without any later native/token balance reads.
test('lock aborts the incoming BSC read and settles the pending check', async t => {
  const { background } = await setup(t), entered = deferred(), requests = [];
  let rejectRead, signal;
  t.mock.method(globalThis, 'fetch', async (url, request) => {
    if (String(url) !== new URL(background.evm.getState().endpoints.bsc).href) throw new Error('Unexpected network request.');
    requests.push(JSON.parse(request.body).method); signal = request.signal;
    entered.resolve();
    return new Promise((_, reject) => {
      rejectRead = reject;
      const cancel = () => reject(signal.reason);
      signal.addEventListener('abort', cancel, { once: true });
      if (signal.aborted) cancel();
    });
  });
  t.after(() => rejectRead?.(new Error('Held transport fixture released.')));
  await unlockConnected(background); await entered.promise;
  const checking = background.incomingNotifications.check();
  await background.lock();
  assert.equal(signal.aborted, true, 'the session closes its in-flight BSC transport');
  await checking;
  assert.deepEqual(requests, ['eth_chainId']);
});

// G: background reads use the session account and reject unknown operations.
// No flags/network/artifacts. Facade-only mocks would miss these client calls.
test('contract account, simulation, estimate and ticket reads use the session client', async t => {
  const { background, state, calls } = await setup(t); state.evm = true;
  await unlockConnected(background);
  assert.equal((await background.nodus.contractOperation('account')).balanceWei, 0n);
  const fields = { to: 'ab'.repeat(32), data: [], valueWei: '0' };
  assert.equal((await background.nodus.contractOperation('simulate', fields)).success, true);
  assert.equal((await background.nodus.contractOperation('estimate', fields)).gasLimit, 2n);
  assert.equal((await background.nodus.contractOperation('ticket', { ticketId: intent })).amountRaw, 7n);
  for (const method of ['evm_account', 'evm_call', 'evm_estimate', 'evm_ticket']) assert.ok(calls.some(call => call[0] === method));
  await assert.rejects(background.nodus.contractOperation('invented'), /Unknown/);
});

const savedRow = changes => ({ chain: 'nodus', address, to: recipient, symbol: 'NODUS', amount: '1.0', hash: '01'.repeat(64),
  createdAt: '2026-10-28T00:00:00.000Z', status: 'pending', expiryHeight: '100', fromHeight: '1', inputs: [input], ...changes });
// A saved record that names the coin its payment created (its id is the record's hash here), so that a proof can end it as "made"
// (package W2, plan 9.1 step 3). With the light stand-in, `light.present.add(row.hash)` is what lets the proof find that coin;
// `light.waiting.add(row.hash)` makes the light client answer "the header is not verified yet" for it (no proof yet).
const provableRow = (changes = {}) => { const row = savedRow(changes); return { ...row, created: [{ id: row.hash, amount: '100000000', self: false }] }; };
async function saveActivity(values, rows = [], quarantined = []) {
  const id = parseVault(values[VAULT_KEY]).id, key = await activityKeyFor(phrase, id);
  values[ACTIVITY_KEY] = await serializeActivity(id, rows, key, quarantined.map(raw => ({ raw })));
  return { id, key };
}

// Proves explicit discard clears an unreadable or unverified file and reopens both send paths; no network or test artifacts.
test('discarding unreadable saved activity unblocks native and contract reviews', async t => {
  for (const saved of ['unreadable JSON', JSON.stringify({ version: 1 })]) {
    const { background, values } = await setup(t); values[ACTIVITY_KEY] = saved;
    await unlockConnected(background);
    assert.ok(background.nodus.getState().activityError);
    await assert.rejects(background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }), /discard the unreadable history/);
    await background.nodus.discardActivity();
    assert.equal(background.nodus.getState().activityError, '');
    const id = parseVault(values[VAULT_KEY]).id, key = await activityKeyFor(phrase, id);
    assert.deepEqual(await parseActivity(values[ACTIVITY_KEY], id, background.walletKeys.getAddresses(), key), []);
    const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID });
    background.nodus.cancelSend(review.id);
    await background.lock();
  }
  const { background, values, state } = await setup(t); state.evm = true; values[ACTIVITY_KEY] = 'unreadable JSON';
  await unlockConnected(background);
  await assert.rejects(background.nodus.prepareContract({ action: 'deposit', amount: '1' }), /discard the unreadable history/);
  await background.nodus.discardActivity();
  const review = await background.nodus.prepareContract({ action: 'deposit', amount: '1' }); background.nodus.cancelSend(review.id);
});

// Proves partial discard keeps readable pending rows and their reservations, and does nothing to a readable live send; no artifacts.
test('discarding quarantined activity preserves readable saved and live pending sends', async t => {
  const { background, values } = await setup(t), otherInput = '02'.repeat(64);
  const readable = savedRow({ inputs: [otherInput] });
  const { id, key } = await saveActivity(values, [readable], [savedRow({ amount: 'unreadable' })]);
  await unlockConnected(background);
  assert.equal(background.nodus.getState().quarantinedCount, 1);
  await assert.rejects(background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }), /held by a pending send/);
  await background.nodus.discardActivity();
  const rows = await parseActivity(values[ACTIVITY_KEY], id, background.walletKeys.getAddresses(), key);
  assert.equal(rows.length, 1); assert.equal(rows.quarantined.length, 0); assert.deepEqual(rows[0].inputs, [otherInput]);
  assert.equal(background.nodus.getState().quarantinedCount, 0);
  const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID });
  await background.nodus.confirmSend(review.id);
  await background.nodus.discardActivity();
  await assert.rejects(background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }), /held by a pending send/);
});

// Proves a tracker write failure never enables whole-file discard or destroys readable rows, reservations or kept envelope bytes.
// Incoming polling has already started this tracker before submit. Advance its
// frozen timer to reach the failing write; the promise alone cannot advance it.
// Synchronize only the Nodus baseline: another reader's pacing may need that
// same frozen clock. A held Solana history fixture pins this independence;
// it uses no network, flags or disk artifacts and is released during cleanup.
test('discard after a tracker persist failure keeps readable rows and busy envelopes', { timeout: 10000 }, async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  for (const quarantined of [[], [savedRow({ amount: 'unreadable', inputs: ['03'.repeat(64)] })]]) {
    // the module keeps the signed bytes of a busy send (the light stand-in's proof group), so "try again" names only the intent id
    const { background, values, state, calls, fixture } = await setup(t, {}, undefined, { light: true });
    const readable = savedRow({ inputs: ['02'.repeat(64)] });
    const { id, key } = await saveActivity(values, [readable], quarantined);
    const otherHistory = deferred();
    const solanaHistory = t.mock.method(background.solana, 'getHistory', () => otherHistory.promise);
    t.after(() => otherHistory.resolve({ rows: [] }));
    await unlockConnected(background);
    await background.nodus.getHistory();
    assert.equal(calls.filter(([op]) => op === 'history').length, 1, 'explicit online queue barrier reads history; pre-ready incoming polling refuses');
    assert.equal(solanaHistory.mock.callCount(), 1, 'the unrelated incoming reader remains pending');
    const failed = deferred(), set = fixture.storage.set;
    t.mock.method(fixture.storage, 'set', async items => {
      try { await set(items); }
      catch (error) { failed.resolve(); throw error; }
    });
    const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID });
    const scans = calls.filter(([op]) => op === 'scanConfirm').length;
    state.busy = true; state.onSubmit = () => { state.failSave = true; };
    await assert.rejects(background.nodus.confirmSend(review.id), /fixture busy/);
    assert.equal(calls.filter(([op]) => op === 'scanConfirm').length, scans);
    t.mock.timers.tick(12000);
    await failed.promise; await new Promise(resolve => setImmediate(resolve));
    assert.ok(calls.filter(([op]) => op === 'scanConfirm').length > scans, 'the timer ran the tracker after submit');
    otherHistory.resolve({ rows: [] });
    assert.equal(background.nodus.getState().activityError, '');
    assert.equal(background.nodus.getState().quarantinedCount, quarantined.length);
    assert.equal((await background.nodus.getHistory()).activityError, 'fixture storage failure');
    state.failSave = false;
    await background.nodus.discardActivity();
    const rows = await parseActivity(values[ACTIVITY_KEY], id, background.walletKeys.getAddresses(), key);
    assert.deepEqual(rows.map(row => row.hash).sort(), [readable.hash, intent].sort());
    assert.equal(rows.quarantined.length, 0);
    const local = background.nodus.getLocalHistory();
    assert.equal(local.length, 2); assert.equal(local.find(row => row.hash === intent).canResubmit, true);
    await assert.rejects(background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }), /held by a pending send/);
    state.busy = false; state.onSubmit = undefined;
    assert.equal((await background.nodus.resubmit(intent)).outcome, 'sent');
    // BEFORE package W2 the page's bytes went to the node again; now the module sends the bytes it kept, by intent id only (plan 6.4 point 5)
    assert.deepEqual(calls.filter(([op]) => op === 'submit').map(([, bytes]) => bytes), [[1, 2, 3]]);
    assert.deepEqual(calls.filter(([op]) => op === 'resend'), [['resend', intent, 0]]);
    await background.lock();
  }
});

// Proves failed durability and changed history cannot clear the error or release coins; fixtures remain memory-only.
test('discard refuses storage failures and history changes during sealing', async t => {
  const { background, values, state, fixture } = await setup(t); values[ACTIVITY_KEY] = 'unreadable JSON';
  await unlockConnected(background); state.failSave = true;
  await assert.rejects(background.nodus.discardActivity(), /storage failure/);
  assert.ok(background.nodus.getState().activityError); assert.equal(values[ACTIVITY_KEY], 'unreadable JSON');
  state.failSave = false;
  const get = fixture.storage.get;
  let reads = 0;
  t.mock.method(fixture.storage, 'get', async keys => {
    if (Array.isArray(keys) && keys.includes(ACTIVITY_KEY) && ++reads === 2) values[ACTIVITY_KEY] = 'changed history';
    return get(keys);
  });
  await assert.rejects(background.nodus.discardActivity(), /history changed/i);
  assert.equal(values[ACTIVITY_KEY], 'changed history'); assert.ok(background.nodus.getState().activityError);
});

// Proves the shared expiry judgment releases each record separately, including shared inputs; no absence-based release.
test('quarantine releases only beyond its validated expiry and keeps every other reservation', async t => {
  // BEFORE package W2 the connected node's tip released a held coin; now only the light client's VERIFIED height does (plan 9.4):
  // the stand-in's verified height is the tip the test sets (10), so an expiry of 9 is past and an expiry of 10 is not.
  for (const expiries of [['9'], ['10'], [undefined], ['9', '10']]) {
    const { background, values } = await setup(t, {}, undefined, { light: true });
    await saveActivity(values, [], expiries.map((expiryHeight, index) => savedRow({ amount: 'unreadable', expiryHeight, hash: String(index + 3).repeat(128) })));
    await unlockConnected(background); await background.nodus.reconcileQuarantine();
    const sending = background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID });
    if (expiries.length === 1 && expiries[0] === '9') {
      const review = await sending; background.nodus.cancelSend(review.id);
    } else await assert.rejects(sending, /held by a pending send/);
    await background.lock();
  }
});

// W-29: proves a released quarantine lock stays released after a real send is persisted (confirmSend persists before it
// submits: persist re-reads the saved records as new objects). Observed without coins: once every record is released no
// quarantine chain read is made any more; before the fix the save brought the lock back and the next reconcile reads the
// chain again. Mock time and timers only; no network; lock at the end stops the timer.
test('a released quarantine lock stays released after a send is saved', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let now = 0; t.mock.method(performance, 'now', () => now);
  // BEFORE package W2 the quarantine read was a coin listing; it is now the read of the light client's verified height.
  const { background, values, calls } = await setup(t, {}, undefined, { light: true });
  await saveActivity(values, [], [savedRow({ amount: 'unreadable', expiryHeight: '9', hash: '3'.repeat(128) })]);
  await unlockConnected(background); await background.nodus.reconcileQuarantine();
  const reads = () => calls.filter(([op]) => op === 'verifiedHeight').length;
  const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID });   // released: the tip 10 is past the expiry 9
  await background.nodus.confirmSend(review.id);                                                               // src/background/nodus.js persist
  assert.equal(calls.some(([op]) => op === 'submit'), true);
  const before = reads(); now += 20000;
  await background.nodus.reconcileQuarantine();
  assert.equal(reads(), before, 'nothing is left to re-check: the released lock did not come back with the save');
  await background.lock();
});

// Proves 15-second monotonic pacing, failed reads keeping locks, and both lock paths stopping polls; only mock time advances.
test('quarantine polling follows web-wallet cadence and stops on manual or inactivity lock', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let now = 0; t.mock.method(performance, 'now', () => now);
  for (const alarm of [false, true]) {
    // the quarantine's chain read is the light client's verified height (stand-in: `state.heightBad` = the check did not end)
    const { background, values, state, calls, fixture } = await setup(t, {}, undefined, { light: true });
    const readsOf = () => calls.filter(([op]) => op === 'verifiedHeight').length;
    await saveActivity(values, [], [savedRow({ amount: 'unreadable', expiryHeight: '10' })]);
    state.heightBad = true;
    await unlockConnected(background); await background.nodus.reconcileQuarantine();
    assert.equal(readsOf(), 1);
    state.heightBad = false;
    await assert.rejects(background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }), /held by a pending send/);
    const reads = readsOf();
    now += 14999; t.mock.timers.tick(14999); assert.equal(readsOf(), reads);
    state.tip = '11';
    now++; t.mock.timers.tick(1); await background.nodus.reconcileQuarantine();
    assert.equal(readsOf(), reads + 1);
    const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }); background.nodus.cancelSend(review.id);
    // Keep an unreleased row for the shutdown assertion rather than stopping only because all rows released.
    await background.lock(); state.tip = '10'; await unlockConnected(background); await background.nodus.reconcileQuarantine();
    if (alarm) await fixture.alarms.onAlarm.emit({ name: AUTO_LOCK_TIMEOUT_ALARM }); else await background.lock();
    const before = calls.length; now += 30000; t.mock.timers.tick(30000);
    await background.nodus.reconcileQuarantine(); assert.equal(calls.length, before);
  }
});

// Proves an in-flight quarantine read cannot publish a release or re-arm after lock; no timers or network escape the fixture.
test('locking during quarantine reconciliation cancels the read and its next timer', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  // the held read is the light client's verified height (stand-in `state.heightWait`), the read the quarantine makes since package W2
  const { background, values, state, calls } = await setup(t, {}, undefined, { light: true });
  await saveActivity(values, [], [savedRow({ amount: 'unreadable', expiryHeight: '9' })]);
  state.heightWait = deferred(); state.entered = deferred();
  // the read is started here (nothing at unlock makes the quarantine read the height before it is asked for), held inside the light
  // client's stand-in, and the lock comes while it runs
  await unlockConnected(background);
  const reading = background.nodus.reconcileQuarantine(); await state.entered.promise;
  await background.lock(); await reading;
  state.heightWait.resolve();
  const before = calls.length; t.mock.timers.tick(30000); await background.nodus.reconcileQuarantine(); assert.equal(calls.length, before);
  assert.equal(background.nodus.getState().state, 'locked');
});

// Proves the contract row says signed before submit and submitted only after acceptance; mock timers stop receipt polling.
test('smart-contract activity records the signed then submitted note sequence', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const { background, state } = await setup(t); state.evm = true; state.scanWait = deferred(); await unlockConnected(background);
  const notes = []; state.onSubmit = () => notes.push(background.nodus.getLocalHistory()[0].note);
  state.submitWait = deferred(); state.entered = deferred();
  const review = await background.nodus.prepareContract({ action: 'deposit', amount: '1' });
  const confirming = background.nodus.confirmSend(review.id); await state.entered.promise;
  assert.deepEqual(notes, ['Smart-contract transaction signed; sending.']);
  state.submitWait.resolve(); await confirming;
  assert.equal(background.nodus.getLocalHistory()[0].note, NODUS_SUBMITTED_NOTE);
});

// Proves the real background marks only recorded confirm failures, and the flag survives trusted-port error serialization.
test('confirm failure exposes Activity tracking only after a pending record exists', async t => {
  const { background, state } = await setup(t); await unlockConnected(background);
  await assert.rejects(background.nodus.confirmSend('closed-review'), error => {
    assert.equal(serializeError(error).data.activityTracked, undefined); return true;
  });
  const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }); state.busy = true;
  await assert.rejects(background.nodus.confirmSend(review.id), error => {
    const serialized = serializeError(error);
    assert.equal(serialized.message, 'fixture busy'); assert.equal(serialized.data.activityTracked, true); return true;
  });
});

// Pins the real vault → wallet-keys seed consumer → web-wallet client path, address parity and seed disposal.
test('background attaches the real Nodus consumer and unlocks the web-wallet identity', async t => {
  const { background, calls } = await setup(t);
  const result = await unlockConnected(background);
  assert.equal(result.addresses.nodus, address);
  assert.equal(result.addresses.nodus, await deriveNodusAddress(phrase, { wasmBytes: nodusWasmBytes }));
  assert.equal(background.walletKeys.getAddresses().nodus, address);
  assert.equal(background.walletKeys.getEvmWallet().addresses.nodus, address);
  assert.equal(background.walletKeys.getEvmWallet().nodusClient.fingerprint, address);
  assert.equal(background.nodus.getState().state, 'ready');
  assert.ok(calls.find(([op]) => op === 'unlock')[1].every(byte => byte === 0));
  assert.equal(JSON.stringify(background.nodus.getState()).includes(phrase), false);
});

// Pins adapter balances, module-decoded review fields, durable submission and node-history validation.
test('balances, send and history reach the unchanged web-wallet implementations', async t => {
  const { background, calls, values } = await setup(t);
  await unlockConnected(background);
  // The sum stays; the coin the fixture lists has not been proven (no light client here), so all of it is "being checked"
  // (package W2, plan section 9 row "Balance"). BEFORE: no `checking` field.
  assert.deepEqual(await background.nodus.getBalances(), [{ symbol: 'NODUS', balance: '5.0', checking: '5.0' }]);
  const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID });
  assert.equal(review.to, recipient); assert.equal(review.amount, '1.0');
  assert.ok(review.review.some(([label, value]) => label === 'Valid until block' && value === '100'));
  assert.equal(await background.nodus.confirmSend(review.id), intent);
  const id = parseVault(values[VAULT_KEY]).id, key = await activityKeyFor(phrase, id);
  const saved = await parseActivity(values[ACTIVITY_KEY], id, background.walletKeys.getAddresses(), key);
  assert.equal(saved[0].hash, intent); assert.deepEqual(saved[0].inputs, [input]);
  await assert.rejects(background.nodus.confirmSend(review.id), /closed|review/i);
  const history = await background.nodus.getHistory();
  assert.equal(history.rows[0].title, 'Received'); assert.equal(history.rows[0].amount, '1.0 NODUS');
  assert.match(history.status, /one Nodus node/);
  for (const op of ['balance', 'list', 'build', 'submit', 'history']) assert.ok(calls.some(([name]) => name === op));
});

// Pins refusal of a signed-envelope mismatch, storage failure and malformed history without broadcasting.
test('invalid decoded fields and failed durability never submit a transfer', async t => {
  const { background, state, calls } = await setup(t); await unlockConnected(background);
  state.badDecode = true;
  await assert.rejects(background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }), /does not match/);
  state.badDecode = false;
  const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }); state.failSave = true;
  await assert.rejects(background.nodus.confirmSend(review.id), /storage failure/);
  assert.equal(calls.some(([op]) => op === 'submit'), false);
  state.historyBad = true; await assert.rejects(background.nodus.getHistory(), /invalid account history/);
});

// Pins the shared coin reservation when two wallet windows prepare against the same unspent input.
test('a second prepared review cannot submit inputs reserved by the first send', async t => {
  const { background, calls } = await setup(t); await unlockConnected(background);
  const fields = { to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID };
  const first = await background.nodus.prepareSend(fields), second = await background.nodus.prepareSend(fields);
  await background.nodus.confirmSend(first.id);
  await assert.rejects(background.nodus.confirmSend(second.id), /held by a pending send/);
  assert.equal(calls.filter(([op]) => op === 'submit').length, 1);
});

// Pins src/evm's account derivation, ABI decoding, deposit review and shared pending-coin reservation in the background.
test('Nodus smart contracts reuse the web-wallet account, Contract and ABI code', async t => {
  const { background, state, calls } = await setup(t); state.evm = true; await unlockConnected(background);
  assert.equal(background.nodus.getState().evmBuildable, true);
  const account = await background.nodus.readContract({ action: 'account' }); assert.match(account, /nonce/);
  const value = await background.nodus.readContract({ action: 'read', address: '0x' + '11'.repeat(32),
    abi: [{ type: 'function', name: 'value', stateMutability: 'view', inputs: [], outputs: [{ name: 'count', type: 'uint256' }] }], fn: 'value()', args: [] });
  assert.match(value, /7/);
  const review = await background.nodus.prepareContract({ action: 'deposit', amount: '1' });
  assert.ok(review.review.some(([label, text]) => label === 'Amount' && text === '1 NODUS'));
  assert.equal(await background.nodus.confirmSend(review.id), intent);
  await assert.rejects(background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }), /held by a pending send/);
  for (const name of ['evm_account', 'evm_call', 'evmBuild', 'submit']) assert.ok(calls.some(([op]) => op === name));
});

// Pins explicit busy resubmission of identical bytes and preserves the web-wallet coin reservation.
test('a busy send keeps its envelope for explicit resubmission', async t => {
  // The module keeps the signed bytes of the busy send (the stand-in's proof group); "try again" names only the intent id and the module
  // sends what it kept (plan 6.4 point 5). BEFORE package W2 the page's own copy of the bytes went to the node a second time.
  const { background, state, calls } = await setup(t, {}, undefined, { light: true }); await unlockConnected(background);
  const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }); state.busy = true;
  await assert.rejects(background.nodus.confirmSend(review.id), /fixture busy/);
  assert.equal((await background.nodus.getHistory()).local[0].canResubmit, true);
  await assert.rejects(background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }), /held by a pending send/);
  state.busy = false; assert.equal((await background.nodus.resubmit(intent)).outcome, 'sent');
  assert.deepEqual(calls.filter(([op]) => op === 'submit').map(([, bytes]) => bytes), [[1, 2, 3]]);
  assert.deepEqual(calls.filter(([op]) => op === 'resend'), [['resend', intent, 0]]);
});

// Pins the complete client lock for both manual and inactivity paths, including queued reads and module memory.
test('manual and inactivity lock stop the Nodus queue and wipe its module', async t => {
  for (const alarm of [false, true]) {
    const { background, fixture, state, calls, memory } = await setup(t); await unlockConnected(background);
    const wallet = background.walletKeys.getEvmWallet();
    state.balanceWait = deferred(); state.entered = deferred();
    const reading = background.nodus.getBalances(), rejected = assert.rejects(reading, /locked/i); await state.entered.promise;
    const queued = background.nodus.getBalances(), queuedRejected = assert.rejects(queued, /locked/i);
    if (alarm) await fixture.alarms.onAlarm.emit({ name: AUTO_LOCK_TIMEOUT_ALARM }); else await background.lock();
    await Promise.all([rejected, queuedRejected]); state.balanceWait.resolve({ total: '0', spendable: '0' });
    assert.ok(memory.every(byte => byte === 0));
    assert.deepEqual(calls.filter(([op]) => ['cancel', 'lock', 'release'].includes(op)).map(([op]) => op), ['cancel', 'lock', 'release']);
    assert.equal(background.nodus.getState().state, 'locked');
    assert.equal(wallet.nodusClient, null);
    await assert.rejects(background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID }), /locked/i);
  }
});

// Pins rollback when the module derives another identity and when a lock interrupts the seed hand-over.
test('identity mismatch and a lock during unlock cannot publish an address', async t => {
  const { background, state, calls, memory } = await setup(t); state.mismatch = true;
  await assert.rejects(background.unlock(password, options), /different address/);
  assert.equal(background.lockCoordinator.isLocked, true); assert.ok(memory.every(byte => byte === 0));
  state.mismatch = false; state.unlockWait = deferred(); state.entered = deferred();
  const unlocking = background.unlock(password, options), rejected = assert.rejects(unlocking, /locked/i);
  await state.entered.promise; await background.lock(); state.unlockWait.resolve(); await rejected;
  assert.ok(calls.filter(([op]) => op === 'unlock').every(([, seed]) => seed.every(byte => byte === 0)));
  assert.throws(background.walletKeys.getAddresses, /locked/i);
});

// Pins CPUNK's original POST, address echo, bounded JSON and amount-consistency checks through the background reader.
test('CPUNK reads retain all web-wallet response checks', async t => {
  const { background } = await setup(t); await unlockConnected(background);
  const cpunk = background.walletKeys.getAddresses().cpunk;
  let body = { result: [[{ addr: cpunk, token: 'CPUNK', balance: '2.0' }]] };
  t.mock.method(globalThis, 'fetch', async (_url, request) => {
    assert.equal(request.headers['Content-Type'], 'text/plain;charset=UTF-8'); assert.equal(request.credentials, 'omit');
    assert.ok(request.body.includes(cpunk)); assert.equal(request.body.includes(phrase), false);
    return Response.json(body);
  });
  assert.equal((await background.nodus.getCpunkBalance()).balance, '2.0');
  body = { result: [[{ addr: 'different', token: 'CPUNK', balance: '2.0' }]] };
  await assert.rejects(background.nodus.getCpunkBalance(), /different address/);
  body = { result: [[{ addr: cpunk, network: 'Backbone', tokens: [{ token: { ticker: 'CPUNK' }, coins: '2', datoshi: '1' }] }]] };
  await assert.rejects(background.nodus.getCpunkBalance(), /inconsistent CPUNK amounts/);
  body = { result: [[{ addr: cpunk, network: 'wrong', token: 'CPUNK', balance: '2' }]] };
  await assert.rejects(background.nodus.getCpunkBalance(), /different network/);
  t.mock.method(globalThis, 'fetch', async () => new Response('{}', { headers: { 'Content-Type': 'text/plain' } }));
  await assert.rejects(background.nodus.getCpunkBalance(), /unrecognized response/);
  t.mock.method(globalThis, 'fetch', async () => new Response('x'.repeat(65537), { headers: { 'Content-Type': 'application/json' } }));
  await assert.rejects(background.nodus.getCpunkBalance(), /too large/);
});

// Parent receive regression: a native networking outage must not become a
// dependency for local PQ key derivation. Hold the real client connect queue;
// all keygen modules and vault encryption remain actual production code.
test('PQ receive unlock completes with Nodus connection pending; lock defeats late connect', { timeout: 12000 }, async t => {
  const entered=deferred(),gate=deferred();
  const {background}=await setup(t,{async connectNetwork(){entered.resolve();await gate.promise;}});
  const fixture=JSON.parse(readFileSync(new URL('../../test/fixtures/pq-receive.json',import.meta.url))).vectors[0];
  try {
    await background.unlock(password,{...options,pqWasmBytes:readFileSync(new URL('../../src/pq/receive-keygen.wasm',import.meta.url))});
    await entered.promise;
    assert.equal(background.lockCoordinator.isLocked,false);
    assert.deepEqual(background.walletKeys.getPqAddresses(),fixture.addresses);
    assert.equal(background.nodus.getState().state,'connecting');
    await background.lock();gate.resolve();
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(background.lockCoordinator.isLocked,true);
    assert.throws(background.walletKeys.getPqAddresses,/locked/);
    assert.equal(background.nodus.getState().state,'locked');
  } finally {gate.resolve();}
});

test('Nodus connection rejection preserves locally unlocked PQ receive and records reconnect state', { timeout:12000 }, async t=>{
  const entered=deferred();
  const {background}=await setup(t,{async connectNetwork(){entered.resolve();throw new Error('parent offline fixture');}});
  await background.unlock(password,{...options,pqWasmBytes:readFileSync(new URL('../../src/pq/receive-keygen.wasm',import.meta.url))});
  await entered.promise;await new Promise(resolve=>setImmediate(resolve));
  assert.equal(background.lockCoordinator.isLocked,false);
  assert.ok(background.walletKeys.getPqAddresses().soqucoin.mainnet.startsWith('sq1p'));
  assert.equal(background.nodus.getState().state,'connecting');
});

// ---- Confirmed sends the account history lists are marked listed and not kept (src/activity-storage.js
// chainListsHistory / confirmedOnChainList / sentRowsToShow; web wallet src/app.js:559, 660-663) ----
// Fixtures: in-memory module and storage, nothing is left behind. The tracker's first pass runs at unlock
// (watchActivity starts with tick()), so no timer is advanced except where a test says so.
// A VALID page (src/nodus/history.js parseAddrHistory: a non-boundary entry carries a 128-hex wire); its wire is no row's
// hash or wire, so a row is listed only by its block height.
const pageAt = height => ({ enabled: true, from_height: '1', entries: [{ h: height, i: '0', q: '0', kind: 'spend_in',
  amount: '100000000', token: NODUS_TOKEN_ID, fee: '0', peer: recipient, wire: 'aa'.repeat(64), ts: '1' }] });
const settle = async (rounds = 30) => { for (let i = 0; i < rounds; i++) await new Promise(resolve => setImmediate(resolve)); };
async function until(condition, what) {
  const deadline = performance.now() + 2000;
  while (!(await condition())) { assert.ok(performance.now() < deadline, `never happened: ${what}`); await new Promise(resolve => setImmediate(resolve)); }
}
const savedHashes = async (values, id, key, addresses) => (await parseActivity(values[ACTIVITY_KEY], id, addresses, key)).map(row => row.hash).sort();

// Proves: a send the tracker confirms, whose block the account history lists, causes exactly one account-history read,
// the saved activity then no longer holds it, and after lock and unlock the tracker scans nothing for it.
// Could falsely pass if the saved file were empty for another reason: the row is asserted present before the unlock.
test('a confirmed send the account history lists is read once, dropped from the saved activity and not scanned after unlock', async t => {
  // Since package W2 "confirmed" is a PROOF (the coin the payment created is found), not the node's block page: the stand-in finds it.
  let reads = 0;
  const { background, values, calls, light } = await setup(t, {
    async scanConfirm() { calls.push(['scanConfirm']); return { found: true, tip: '11', height: '11' }; },
    async addrHistory() { reads++; return pageAt('11'); },
  }, undefined, { light: true });
  light.present.add(provableRow().hash);
  const { id, key } = await saveActivity(values, [provableRow()]);
  await unlockConnected(background);
  const addresses = { ...background.walletKeys.getAddresses() };
  await until(async () => (await savedHashes(values, id, key, addresses)).length === 0, 'the listed row leaves the saved activity');
  await settle();
  assert.equal(reads, 1, 'one account-history read follows the confirmation');
  assert.equal(background.nodus.getLocalHistory()[0].status, 'confirmed');
  await background.lock();
  const scans = calls.filter(([op]) => op === 'scanConfirm').length;
  await unlockConnected(background); await settle();
  assert.equal(calls.filter(([op]) => op === 'scanConfirm').length, scans, 'nothing left to scan after unlock');
});

// Proves: viewing the history (getHistory) marks a confirmed row the page lists and rewrites the saved activity without it.
// The tracker's own read is made to fail first, so only getHistory can drop the row; could falsely pass if that first
// read were not the failing one, which the call counter asserts.
test('getHistory drops a confirmed row the page lists from the saved activity', async t => {
  let reads = 0;
  const { background, values, light } = await setup(t, {
    async scanConfirm() { return { found: true, tip: '11', height: '11' }; },
    async addrHistory() { if (++reads === 1) throw new Error('fixture history unavailable'); return pageAt('11'); },
  }, undefined, { light: true });
  light.present.add(provableRow().hash);   // confirmed by proof (package W2), as in the test above
  const { id, key } = await saveActivity(values, [provableRow()]);
  await unlockConnected(background);
  const addresses = { ...background.walletKeys.getAddresses() };
  await until(() => reads === 1, 'the tracker read failed once');
  await settle();
  assert.deepEqual(await savedHashes(values, id, key, addresses), [savedRow().hash], 'a failed read keeps the row');
  const history = await background.nodus.getHistory();
  assert.equal(history.local.length, 0);
  assert.deepEqual(await savedHashes(values, id, key, addresses), []);
});

// Proves: a row a proof ended, which the page does not list, stays saved and stays final after lock and unlock: it is not checked again
// (before package W2 it was scanned again, because only a node's word had confirmed it).
// The page is valid (the read must succeed: `served` counts pages the client accepted) and holds another block (9, the
// row is in 11), so only the block decides.
test('a confirmed row the page does not list stays saved and stays final after unlock', async t => {
  let served = 0;
  const { background, values, calls, light } = await setup(t, {
    async scanConfirm() { calls.push(['scanConfirm']); return { found: true, tip: '11', height: '11' }; },
    async addrHistory() { served++; return pageAt('9'); },
  }, undefined, { light: true });
  light.present.add(provableRow().hash);   // confirmed by proof (package W2)
  const { id, key } = await saveActivity(values, [provableRow()]);
  await unlockConnected(background);
  const addresses = { ...background.walletKeys.getAddresses() };
  await until(() => served === 1, 'the account history was read');
  await settle();
  assert.equal(served, 1);
  assert.equal(background.nodus.getState().activityError, '');
  assert.equal(background.nodus.getLocalHistory()[0].status, 'confirmed');
  // the saved copy is written after the row on the screen: a lock before that would rightly have it checked again
  await until(async () => (await parseActivity(values[ACTIVITY_KEY], id, addresses, key)).some(row => row.status === 'confirmed'), 'the confirmed state was saved');
  assert.deepEqual(await savedHashes(values, id, key, addresses), [savedRow().hash]);
  await background.lock();
  const scans = calls.filter(([op]) => op === 'scanConfirm').length;
  await unlockConnected(background);
  await background.nodus.getHistory(); await settle();
  assert.equal(background.nodus.getLocalHistory()[0].status, 'confirmed');
  assert.equal(calls.filter(([op]) => op === 'scanConfirm').length, scans, 'not checked again');
});

// Proves: three rows confirmed in one tracker pass cause one account-history read, not three, and all three leave the
// saved activity. Could falsely pass if no row were confirmed; the saved file is asserted empty afterwards.
test('several rows confirmed in one tracker pass cause one account-history read', async t => {
  let reads = 0;
  const { background, values, light } = await setup(t, {
    async scanConfirm() { return { found: true, tip: '11', height: '11' }; },
    async addrHistory() { reads++; return pageAt('11'); },
  }, undefined, { light: true });
  const rows = ['01', '02', '03'].map(prefix => provableRow({ hash: prefix.repeat(64) }));
  for (const row of rows) light.present.add(row.hash);   // confirmed by proof (package W2)
  const { id, key } = await saveActivity(values, rows);
  await unlockConnected(background);
  const addresses = { ...background.walletKeys.getAddresses() };
  await until(async () => (await savedHashes(values, id, key, addresses)).length === 0, 'all three rows leave the saved activity');
  await settle();
  assert.equal(reads, 1);
});

// Proves: a rejected history read leaves the rows saved and the tracker running (the second row, still waiting in the
// first pass, is confirmed by the next 12 s tick, which tries the read again). The 12 s timer is the existing mocked
// one. Could falsely pass if the tracker had stopped and the second row never confirmed; that is asserted.
test('a rejected account-history read keeps the rows saved and the tracker running', { timeout: 10000 }, async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let reads = 0, second = false;
  const first = provableRow({ hash: '01'.repeat(64) }), later = provableRow({ hash: '02'.repeat(64) });
  const { background, values, light } = await setup(t, {
    async scanConfirm({ intentId }) { return intentId === later.hash && !second ? { found: false, tip: '10' } : { found: true, tip: '11', height: '11' }; },
    async addrHistory() { reads++; throw new Error('fixture history unavailable'); },
  }, undefined, { light: true });
  // "confirmed" is a proof (package W2): the first row's coin is found at once; the second row's header is not verified yet in the
  // first pass (no proof, and the answer is kept), and is in the next one
  light.present.add(first.hash); light.present.add(later.hash); light.waiting.add(later.hash);
  const { id, key } = await saveActivity(values, [first, later]);
  await unlockConnected(background);
  const addresses = { ...background.walletKeys.getAddresses() };
  await until(() => reads === 1, 'the first read was tried');
  await settle();
  assert.equal(background.nodus.getState().activityError, '', 'no error note for the unrequested read');
  assert.deepEqual(await savedHashes(values, id, key, addresses), [first.hash, later.hash]);
  second = true; light.waiting.delete(later.hash); t.mock.timers.tick(12000);
  await until(() => reads === 2, 'the next confirmation tries again');
  assert.deepEqual(background.nodus.getLocalHistory().map(row => row.status), ['confirmed', 'confirmed']);
  assert.deepEqual(await savedHashes(values, id, key, addresses), [first.hash, later.hash]);
});

// Proves: a confirmation arriving while an account-history listing is still running causes exactly ONE further read
// after it (listAgain), not zero and not one per row; both rows leave the saved activity. The module queue is single
// (src/nodus/client.js enqueue), so a held addrHistory would also hold the second row's scan; the listing is therefore
// held open at its save instead: every saved-activity write waits on `gate`, and the listing awaits its own write.
// Leaves nothing behind (in-memory storage; the gate is released before the end). Could falsely pass if both rows
// were confirmed in the same pass (one read, reads === 1) or the second never confirmed; the first pass leaves the
// second row pending, and its confirmation is awaited before the gate opens.
test('a confirmation during a running listing causes exactly one further read', { timeout: 10000 }, async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let reads = 0, second = false;
  const first = provableRow({ hash: '01'.repeat(64) }), later = provableRow({ hash: '02'.repeat(64) }), gate = deferred();
  t.after(() => gate.resolve());
  const { background, values, fixture, light } = await setup(t, {
    async scanConfirm({ intentId }) { return intentId === later.hash && !second ? { found: false, tip: '10' } : { found: true, tip: '11', height: '11' }; },
    async addrHistory() { reads++; return pageAt('11'); },
  }, undefined, { light: true });
  // "confirmed" is a proof (package W2): the second row's header is not verified yet in the first pass, and is in the next
  light.present.add(first.hash); light.present.add(later.hash); light.waiting.add(later.hash);
  const { id, key } = await saveActivity(values, [first, later]);
  const set = fixture.storage.set;
  t.mock.method(fixture.storage, 'set', async items => { if (items[ACTIVITY_KEY]) await gate.promise; await set(items); });
  await unlockConnected(background);
  const addresses = { ...background.walletKeys.getAddresses() };
  await until(() => reads === 1, 'the first listing read');
  await settle();
  second = true; light.waiting.delete(later.hash); t.mock.timers.tick(12000);
  await until(() => background.nodus.getLocalHistory().every(row => row.status === 'confirmed'), 'the second row confirms during the first listing');
  await settle();
  assert.equal(reads, 1, 'the first listing is still running; no read per confirmation');
  gate.resolve();
  await until(async () => (await savedHashes(values, id, key, addresses)).length === 0, 'both rows leave the saved activity');
  await settle();
  assert.equal(reads, 2, 'exactly one further read');
});

// Proves: a listing read whose answer arrives after the wallet was locked writes nothing and throws nothing out of the
// background (the session-bound guards: current(s) after the read in listConfirmed, current(s) inside persist, and the
// client refusing a result after lock). The stored activity value is compared before and after the late answer.
// Could falsely pass if the read never started or the row was not saved; both are asserted. Note: the client also
// rejects a result that returns after lock, so this pins the combined guarantee, not current(s) alone.
test('a listing answer arriving after lock writes nothing', async t => {
  const answer = deferred(), problems = [];
  let entered = false;
  const { background, values, light } = await setup(t, {
    async scanConfirm() { return { found: true, tip: '11', height: '11' }; },
    async addrHistory() { entered = true; await answer.promise; return pageAt('11'); },
  }, undefined, { light: true });
  light.present.add(provableRow().hash);   // confirmed by proof (package W2)
  const onProblem = error => problems.push(error); process.on('unhandledRejection', onProblem);
  t.after(() => { process.off('unhandledRejection', onProblem); answer.resolve(); });
  const { id, key } = await saveActivity(values, [provableRow()]);
  await unlockConnected(background);
  const addresses = { ...background.walletKeys.getAddresses() };
  await until(() => entered, 'the listing read started');
  const locking = background.lock();
  await settle();
  const stored = JSON.stringify(values[ACTIVITY_KEY]);
  assert.deepEqual(await savedHashes(values, id, key, addresses), [savedRow().hash], 'the row is saved before the late answer');
  answer.resolve(); await locking; await settle();
  assert.equal(JSON.stringify(values[ACTIVITY_KEY]), stored, 'the late answer wrote nothing');
  assert.deepEqual(problems, []);
});

// Proves the background session log (the one getSessionLog hands to the extension's copied log) takes a failed RPC call made by
// the shared transport as one 'net' error line built from the debug line (host, method, duration, error name), takes nothing for a
// successful call, and is emptied by lock like every other line. Could falsely pass if another 'net' line contained the test
// host: only lines naming it are counted. The unit-level and no-secret checks are in test/debug-log.test.js.
test('a failed RPC call appears in the background session log and is cleared on lock', async t => {
  const { background } = await setup(t); await unlockConnected(background);
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] });
  const call = fetcher => rpcFetch('https://rpc.background-test.example/', { method: 'POST', body }, { fetcher });
  const mine = () => background.nodus.getSessionLog().entries.filter(line => line.text.includes('rpc.background-test.example'));
  await call(async () => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x1' })));
  assert.deepEqual(mine(), []);
  await assert.rejects(call(async () => { throw Object.assign(new Error('timed out'), { name: 'TimeoutError' }); }));
  assert.equal(mine().length, 1);
  assert.equal(mine()[0].category, 'net'); assert.equal(mine()[0].error, true);
  assert.match(mine()[0].text, /^rpc call host=rpc\.background-test\.example method=eth_chainId ms=\d+ outcome=error name=TimeoutError$/);
  await background.lock();
  assert.deepEqual(mine(), []);
});

// Proves the background session log stays empty after lock even when an RPC call that was pending at lock fails later: the lock
// aborts the call, the abort rejection arrives after log.clear(), the transport writes its debug line (outcome=error,
// name=AbortError), and noteDebugLine must write nothing while no wallet session is unlocked. The console debug line itself is not
// touched. Could falsely pass if the call finished before the lock (the test asserts it was still pending) or if the abort never
// produced a debug line (the debug sink is read to confirm one arrived).
test('an RPC call aborted by lock writes nothing into the cleared session log', async t => {
  const { background } = await setup(t); await unlockConnected(background);
  const lines = []; const restore = setDebugLogSink(line => lines.push(line)); t.after(restore);
  const controller = new AbortController();
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] });
  let settled = false;
  const pending = rpcFetch('https://rpc.after-lock.example/', { method: 'POST', body, signal: controller.signal }, {
    fetcher: (_url, options) => new Promise((_resolve, reject) => options.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })), { once: true })) })
    .finally(() => { settled = true; });
  await background.lock();
  assert.equal(settled, false, 'the call is still pending at lock');
  controller.abort();
  await assert.rejects(pending);
  assert.ok(lines.some(line => line.includes('rpc call host=rpc.after-lock.example') && line.includes('name=AbortError')), 'the debug line was written');
  assert.deepEqual(background.nodus.getSessionLog().entries, []);
});

// Proves: the NODUS account-history page a node answers is kept for the saved wallet, encrypted inside the saved account-history
// record (HISTORY_KEY, src/activity-storage.js) under `nodus`, and comes back through parseHistory as the same bigint page; after
// lock and unlock a read that fails shows that kept page with the failure named, and a failure with nothing kept still rejects (the
// test above). Environment: none; leaves nothing behind (in-memory storage). Could falsely pass if the record were read back from
// the holder's memory: it is read from the fixture storage after a lock, and the second session never saw a successful read.
test('a NODUS account-history page is kept encrypted and a failed read after unlock shows it', async t => {
  let fail = false;
  const { background, values } = await setup(t, {
    async addrHistory() { if (fail) throw new Error('fixture history unavailable'); return pageAt('9'); },
  });
  await unlockConnected(background);
  const first = await background.nodus.getHistory();
  assert.equal(first.rows.length, 1); assert.equal(first.error, undefined);
  const id = parseVault(values[VAULT_KEY]).id, historyKey = await historyKeyFor(phrase, id);
  const saved = await parseHistory(values[HISTORY_KEY], id, historyKey);
  assert.equal(saved.nodus.address, address);
  assert.deepEqual(saved.nodus.page, { enabled: true, fromHeight: 1n, entries: [{ h: 9n, i: 0n, q: 0n, kind: 'spend_in', amount: 100000000n, token: NODUS_TOKEN_ID, fee: 0n, peer: recipient, wire: 'aa'.repeat(64), ts: 1n }] });
  assert.ok(!JSON.stringify(values[HISTORY_KEY]).includes('spend_in'), 'the record is encrypted');
  await background.lock(); fail = true;
  await unlockConnected(background);
  const kept = await background.nodus.getHistory();
  assert.equal(kept.rows.length, 1); assert.equal(kept.rows[0].amount, '1.0 NODUS');
  assert.match(kept.error, /unavailable/);
});

// Proves: a saved NODUS page with an unknown kind is refused by parseHistory (so the whole saved record is not shown), and a valid
// saved page of another address is not shown after unlock: the read that fails then rejects as it does with nothing kept.
// Could falsely pass if the record were refused for another reason (a wrong key): the same kind of record is accepted in the test above.
test('a NODUS page saved with an unknown kind or for another address is not shown', async t => {
  const { background, values, state } = await setup(t);
  const id = parseVault(values[VAULT_KEY]).id, historyKey = await historyKeyFor(phrase, id);
  const entry = { h: 9n, i: 0n, q: 0n, kind: 'spend_in', amount: 1n, token: NODUS_TOKEN_ID, fee: 0n, peer: recipient, wire: 'aa'.repeat(64), ts: 1n };
  const record = (over, page) => serializeHistory(id, { nodus: { address, readAt: Date.now(), page: { enabled: true, fromHeight: 1n, entries: [{ ...entry, ...page }] }, ...over } }, historyKey);
  await assert.rejects(parseHistory(await record({}, { kind: 'invented' }), id, historyKey), /Invalid saved history/);
  values[HISTORY_KEY] = await record({ address: recipient }, {});
  await unlockConnected(background);
  state.historyBad = true;
  await assert.rejects(background.nodus.getHistory(), /invalid account history/);
});


// Case 5 of the node list (docs/plans/approved/2026-12-29-wallet-node-list.md 4.1: no starting block, sending waits), through
// the real functions of the background. BEFORE: confirmSend, sendHeld and confirmSharedVault did not look at the node list
// and an open review stayed open and could be confirmed.
test('case 5 of the node list: an open review is closed, and every confirm that spends NODUS refuses with the text of the case', async t => {
  let network = 'ok', changed;
  const list = { start() { return Promise.resolve(); }, stop() { return Promise.resolve(); }, afterReady() {}, watch() {}, leaveDevice() { return Promise.resolve(); }, status: () => ({ network }),
    // the session is at an entry node (the wallet asks, before a build, whether the node it is connected to is one)
    isEntry: () => true, markBadNode() {} };
  const { background } = await setup(t, {}, undefined, { createList: options => { changed = options.onChange; return list; } });
  await unlockConnected(background);
  const text = /none of the nodes it came with answers\. Sending waits until one does/;
  const open = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID });
  network = 'no-starting-block'; changed();                       // case 5 begins while the review is open
  await assert.rejects(background.nodus.confirmSend(open.id), text);
  await assert.rejects(background.nodus.sendHeld('https://site.example', '1'), text);
  await assert.rejects(background.nodus.confirmSharedVault('1'), text);
  network = 'ok';
  await assert.rejects(background.nodus.confirmSend(open.id), /already closed/, 'the review that was open was closed when case 5 began');
  // a review made while case 5 holds is refused at the confirm
  network = 'no-starting-block';
  const another = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID });
  await assert.rejects(background.nodus.confirmSend(another.id), text);
  network = 'ok';
  await background.nodus.confirmSend(another.id);                 // case 5 over: it goes through
});

// Package W2 (plan section 9, rows "New incoming coin", "Account history", "Notices of the extension"): a received line of the node's
// account history is only that node's word, and so is a coin that is merely listed. The notice "funds received" needs BOTH, a
// received line AND a newly proven coin that stands for it, and a block above the height the session began to watch at.
// Stand-ins: the module (the history lines and the coin list the test writes; `w`) and the light client (`light.present` is what the
// proof finds, the verified height follows `state.tip`). They prove the wallet's decisions on those answers, not that a real node lies
// this way. Nothing is left behind.
const COIN_A = 'f1'.repeat(64), COIN_B = 'f3'.repeat(64);
const listedCoin = (id, amount, txHash = 'f2'.repeat(64)) => ({ nullifier: id, amount, txHash, outputIndex: 0, unlockBlock: '0' });
const receivedLine = (h, i, amount = '100000000') => ({ h: String(h), i: String(i), q: '0', kind: 'spend_in', amount, token: NODUS_TOKEN_ID, fee: '0', peer: recipient, wire: intent, ts: '1' });
// a session whose node lists `w.coins` (and says `w.truncated`) and whose account history holds `w.lines` (newest first)
async function watching(t) {
  const w = { coins: [], lines: [], truncated: false };
  const made = await setup(t, {
    async list() { return { tip: made.state.tip ?? '10', truncated: w.truncated, coins: [{ nullifier: input, amount: '500000000' }, ...w.coins] }; },
    async addrHistory() { return { enabled: true, from_height: '1', entries: w.lines }; },
  }, undefined, { light: true });
  await unlockConnected(made.background);
  assert.deepEqual(await made.background.nodus.getIncomingCoins(), [], 'the first read is the baseline: it tells nothing');
  return { ...made, w, told: () => made.background.nodus.getIncomingCoins(), proven: async () => { await settle(); await settle(); } };
}
test('the notice needs a received line AND a newly proven coin: an invented line, a coin without a line and a second line tell nothing', async t => {
  const { background, state, light, w, told, proven } = await watching(t);
  state.tip = '13';
  // an invented line with no coin behind it: "being checked", no notice
  w.lines = [receivedLine(12, 0)];
  assert.deepEqual((await background.nodus.getHistory()).rows.map(row => row.proven), [false]);
  assert.deepEqual(await told(), []);
  // a coin with no line (the change of this wallet's own payment made on another device with the same words has none): no notice
  w.lines = []; w.coins = [listedCoin(COIN_A, '300000000', 'ab'.repeat(64))]; light.present.add(COIN_A);
  await told(); await proven();
  assert.deepEqual(await told(), [], 'a coin without a line tells nothing');
  // a line for a real coin, and a second line of the same amount: ONE notice, for the coin
  w.coins = [listedCoin(COIN_A, '300000000', 'ab'.repeat(64)), listedCoin(COIN_B, '100000000')]; light.present.add(COIN_B);
  w.lines = [receivedLine(12, 1), receivedLine(12, 0)];
  await told(); await proven();
  assert.deepEqual(await told(), [{ id: COIN_B, amount: '1.0 NODUS' }]);
  assert.deepEqual((await background.nodus.getHistory()).rows.map(row => [row.proven, 'coin' in row]), [[true, false], [false, false]], 'one line is proven, the other is being checked; no coin id goes to the page');
});
// An old coin is never told as new: a first list that was cut (or from which a node held a coin back) makes the coin look new when it
// shows up later, but its line has its old block, which is not above the height the session began to watch at.
for (const [what, truncated] of [['a first list that was cut', true], ['a coin a node held back at first', false]]) {
  test(`an old coin is never told as new: ${what}`, async t => {
    const { state, light, w, told, proven } = await watching(t);
    w.truncated = truncated;                       // the first list left COIN_A out
    await told();
    state.tip = '13'; w.truncated = false;         // later the list is whole and shows it, with its OLD block (8, the session watches from 10)
    w.coins = [listedCoin(COIN_A, '100000000')]; light.present.add(COIN_A); w.lines = [receivedLine(8, 0)];
    await told(); await proven();
    assert.deepEqual(await told(), [], 'the line is at block 8, not above 10');
    // the same coin with a line above the watch height is told: the check is the block, not the coin
    w.lines = [receivedLine(12, 0)];
    assert.deepEqual(await told(), [{ id: COIN_A, amount: '1.0 NODUS' }]);
  });
}

test('a coin of the wallet\'s own payment is never "funds received", even beside a received line of its amount', async t => {
  const { background, state, light, w, told, proven } = await watching(t);
  state.tip = '13';
  const review = await background.nodus.prepareSend({ to: recipient, amount: '1', tokenId: NODUS_TOKEN_ID });
  await background.nodus.confirmSend(review.id);              // the record's hash is `intent`: the transaction of the coin below
  w.coins = [listedCoin(COIN_B, '100000000', intent)]; light.present.add(COIN_B); w.lines = [receivedLine(12, 0)];
  await told(); await proven();
  assert.deepEqual(await told(), [], 'its own change is not a notice');
});
