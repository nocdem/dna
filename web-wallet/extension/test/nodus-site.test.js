import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Duplex } from 'readable-stream';
import { Caip25EndowmentPermissionName, Caip25CaveatType, setEthAccounts } from '@metamask/chain-agnostic-permission';
import { createNodusClient } from '../../src/nodus/client.js';
import { NODUS_PERMISSION, NODUS_ACCOUNT_CAVEAT } from '../src/background/permissions.js';
import { STATE_KEY } from '../src/background/store.js';
import { SITES_KEY } from '../../src/activity-storage.js';
import { createWalletUi } from '../src/ui/wallet-ui.js';
import { mountWalletPage } from '../src/ui/app.js';
import { renderNodusSiteApproval } from '../src/ui/nodus-site-screens.js';
import log from 'loglevel';
import { ENTRY_FP, lightStandIn } from '../../test/nodus-mock-module.js';
import { identityKeyFor, serializeIdentity } from '../../src/activity-storage.js';
import { IDENTITY_KEY, VAULT_KEY, parseVault } from '../../src/vault.js';

// Node >=22.14, installed pinned packages and committed derivation WASM.
// In-memory storage/module/window fixtures; no network or output artifacts.
// The fake signature proves routing/custody boundaries, not crypto validity
// (native/WASM parity and test_sign_domain_separation cover that separately).
const { phrase, address } = JSON.parse(readFileSync(new URL('../../test/fixtures/nodus-addresses.json', import.meta.url))).vectors[0];
const publicKey = '12'.repeat(2592), signature = '34'.repeat(4627), password = 'public-test-password-123';
const options = { nodusWasmBytes: readFileSync(new URL('../../src/nodus/mldsa87.wasm', import.meta.url)),
  cpunkWasmBytes: readFileSync(new URL('../../src/cpunk/legacy-dilithium.wasm', import.meta.url)) };
const account = { address, publicKey: `0x${publicKey}` };
function event() { const listeners = new Set(); return { addListener(fn) { listeners.add(fn); }, removeListener(fn) { listeners.delete(fn); } }; }
function deferred() { let resolve, reject; const promise = new Promise((done, fail) => { resolve = done; reject = fail; }); return { promise, resolve, reject }; }
let backgroundModule, nextId = 0;
// `names` (optional): the module's nameOf. A session with names is at a built-in ENTRY node (as the real module reports it) and has the
// light client's stand-in (test/nodus-mock-module.js lightStandIn) and the module's proof group, so a name answered by the node is
// proven in the background (package W2, plan section 9 row "Address to name"). `light.waitName`: the light client has no header yet,
// so no name proof ends.
async function setup(t, { names } = {}) {
  const values = {}, calls = [], logs = [], windows = [], state = {};
  const light = names ? lightStandIn({ tip: '10' }, []) : null;
  const fixture = {
    runtime: { id: 'nodus-site-test', onConnect: event(), getManifest: () => ({ version: '0.1.132' }), getURL: path => `chrome-extension://nodus-site-test/${path}` },
    storage: { async get(keys) { return Object.fromEntries((Array.isArray(keys) ? keys : [keys]).map(key => [key, structuredClone(values[key])])); },
      async set(items) { Object.assign(values, structuredClone(items)); } },
    alarms: { onAlarm: event(), async clear() {}, async create() {} },
    windows: { onRemoved: event(), async getAll() { return []; }, async getLastFocused() { return { top: 0, left: 0, width: 1000 }; },
      async create(opts) { windows.push(opts); return { ...opts, id: 2 }; }, async update() {} },
    nodusOptions: { factory: async () => ({
      async unlock() { return { fingerprint: address, chainId: '56'.repeat(32), publicKey }; },
      async identify() { return { fingerprint: address, chainId: '56'.repeat(32), publicKey }; },
      async connectNetwork() {},
      async siteSignMessage({ origin, message }) { calls.push({ origin, message: [...message] }); if (state.wait) { state.entered.resolve(); await state.wait.promise; } return Uint8Array.from(Buffer.from(signature, 'hex')); },
      async balance() { if (state.balanceWait) { state.entered.resolve(); await state.balanceWait.promise; } return { total: '0', spendable: '0' }; },
      async list() { return { tip: '1', coins: [], truncated: false }; },
      async buildAndSign() {}, async submit() {}, async scanConfirm() {}, async tick() {},
      async rulesetInfo() { return { generation: '1', tip: '1', gen2Height: '0' }; },
      cancel() {}, lock() {}, release() {}, memory: { buffer: new ArrayBuffer(64) },
      // Chain-name reads exist only when a test passes `names` (nameOf), so every other test keeps a module without them.
      ...(names ? { nameOf: names.nameOf, nameLookup: async () => ({ found: false, committedHeight: '1' }), profileAddress: async () => ({ found: false, committedHeight: '1' }),
        serverFingerprint() { return ENTRY_FP; }, ...light.module } : {}),
    }), ...(names ? { createList: light.createList } : {}) },
  };
  t.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected network request.'); });
  for (const method of ['info', 'debug', 'error']) t.mock.method(log, method, (...args) => logs.push(args));
  if (!backgroundModule) {
    globalThis.chrome = { ...fixture, storage: { local: fixture.storage } };
    try { backgroundModule = await import('../src/background/index.js'); await (await backgroundModule.background).destroy(); }
    finally { delete globalThis.chrome; }
  }
  const background = await backgroundModule.createBackground(fixture), engines = [];
  // The data notice gate refuses website requests and wallet creation until the agreement (plan section 2.7); every test here starts after it.
  await background.privacyConsent.accept();
  await background.vaultStore.create(password, phrase);
  await background.unlock(password, options);
  // This fixture exercises connected Nodus site/balance behavior. Local
  // unlock now finishes before the separately scheduled network connection.
  const readyDeadline=performance.now()+2000;
  while(background.nodus.getState().state!=='ready') {
    assert.ok(performance.now()<readyDeadline,'fixture connection never became ready');
    await new Promise(resolve=>setImmediate(resolve));
  }
  function site(origin = 'https://site.example') {
    const { engine } = background.engine.setupProviderEngineEip1193({ origin, subjectType: 'website' }); engines.push(engine);
    return { origin, request: (method, params = []) => engine.handle({ id: ++nextId, jsonrpc: '2.0', method, params, origin: 'https://forged.example' }) };
  }
  function senderSite(url, fileOrigin) {
    const stream = new Duplex({ objectMode: true, read() {}, write(_message, _encoding, done) { done(); } });
    // Exercise the browser's file origin and Node's opaque origin while still
    // deriving protocol and origin through the real sender-connection setup.
    const NativeURL = globalThis.URL;
    // t.mock.method does not intercept `new URL(...)`; swap the global for the call.
    if (fileOrigin !== undefined) globalThis.URL = class extends NativeURL { get origin() { return this.protocol === 'file:' ? fileOrigin : super.origin; } };
    let connection;
    try { connection = background.engine.setupProviderConnectionEip1193(stream, { url }, 'website'); }
    finally { globalThis.URL = NativeURL; }
    const { origin, isFile, engine } = connection;
    // Both page-supplied context fields must be overwritten by the connection.
    return { origin, isFile, request: (method, params = []) => engine.handle({ id: ++nextId, jsonrpc: '2.0', method, params, origin: 'https://forged.example', isFile: !isFile }) };
  }
  async function nextApproval(request) {
    const { controller } = background.approvals, ready = deferred();
    const changed = state => { const pending = Object.values(state.pendingApprovals)[0]; if (pending) ready.resolve(pending); };
    controller.messenger.subscribe('ApprovalController:stateChange', changed); changed(controller.state);
    try { return await Promise.race([ready.promise, request.then(result => assert.fail(`Completed before approval: ${JSON.stringify(result)}`))]); }
    finally { controller.messenger.unsubscribe('ApprovalController:stateChange', changed); }
  }
  // `name`: the chain name the first account answer carries (the own-name read started when the connection became
  // ready has answered it), or '' for none.
  async function connect(remote, name = '') {
    const request = remote.request('nodus_requestAccounts'), pending = await nextApproval(request);
    await background.permissions.acceptPermissionsRequest(structuredClone(pending.requestData));
    assert.deepEqual((await request).result, [name ? { ...account, name } : account]);
  }
  t.after(async () => { engines.forEach(engine => engine.destroy()); await background.destroy(); });
  return { background, site, senderSite, nextApproval, connect, calls, logs, windows, values, state, light };
}
const settle = async (rounds = 40) => { for (let i = 0; i < rounds; i++) await new Promise(resolve => setImmediate(resolve)); };
// a name the node answers, with the height it was registered at (the proof needs it)
const named = (name, extra = {}) => ({ found: true, name, committedHeight: '5', registeredHeight: '3', ...extra });

// Decision 2026-10-28-extension-nodus-site-signing.md:20: disk pages cannot
// obtain the Nodus identity or sign, including through generic permissions.
// No compile flags or extra environment; fixtures leave no output artifacts.
// Fail on unexpected permission requests instead of waiting for UI. Both file
// serializations are forced; package-smoke.test.js checks the real browser value.
for (const fileOrigin of ['file://', 'null']) {
  test(`file sender (${fileOrigin}) refuses Nodus methods and permission requests before approval`, async t => {
    const f = await setup(t), remote = f.senderSite('file:///x.html', fileOrigin);
    assert.equal(remote.origin, fileOrigin);
    assert.equal(remote.isFile, true);
    const requestPermissions = t.mock.method(f.background.permissions.controller, 'requestPermissions', () => { throw new Error('Unexpected permission request.'); });
    const signMessage = t.mock.method(f.background.nodus, 'signMessage');
    for (const [method, params] of [
      ['nodus_requestAccounts', []], ['nodus_signMessage', ['hello', address]],
      ['wallet_requestPermissions', [{ [NODUS_PERMISSION]: {} }]],
      ['wallet_requestPermissions', [{ eth_accounts: {}, [NODUS_PERMISSION]: {} }]],
    ]) {
      assert.equal((await remote.request(method, params)).error?.code, 4100);
      assert.equal(requestPermissions.mock.callCount(), 0); assert.equal(signMessage.mock.callCount(), 0);
      assert.deepEqual(f.background.approvals.controller.state.pendingApprovals, {});
      assert.equal(f.background.permissions.controller.getPermissions(fileOrigin)?.[NODUS_PERMISSION], undefined);
      await f.background.approvals.whenUiSettled();
      assert.deepEqual(f.windows, []); assert.deepEqual(f.calls, []);
    }
    const accounts = await remote.request('eth_accounts');
    assert.equal(accounts.error, undefined); assert.deepEqual(accounts.result, []);
  });

  // Deliberately bypass the engine to model an approval already queued by old
  // code. A request-only guard would falsely pass without this acceptance check.
  test(`grant acceptance refuses Nodus for ${fileOrigin} without installing a grant`, async t => {
    const f = await setup(t), { permissions } = f.background;
    const request = permissions.controller.requestPermissions({ origin: fileOrigin }, { [NODUS_PERMISSION]: {} })
      .then(result => ({ result }), error => ({ error }));
    const pending = await f.nextApproval(request);
    await assert.rejects(permissions.acceptPermissionsRequest(structuredClone(pending.requestData)), { code: 4100 });
    assert.equal(permissions.controller.getPermissions(fileOrigin)?.[NODUS_PERMISSION], undefined);
    await permissions.controller.rejectPermissionsRequest(pending.id);
    assert.equal((await request).error?.code, 4001);
    assert.deepEqual(f.background.approvals.controller.state.pendingApprovals, {});
  });

  // A valid persisted Nodus grant is intentional fixture state. Checking only
  // an ungranted origin would miss identity leaks from permission responses.
  test(`file sender (${fileOrigin}) hides stored Nodus grants while Ethereum permissions still work`, async t => {
    const f = await setup(t), remote = f.senderSite('file:///x.html', fileOrigin), { permissions } = f.background;
    permissions.controller.grantPermissions({ subject: { origin: fileOrigin }, approvedPermissions: {
      [NODUS_PERMISSION]: { caveats: [{ type: NODUS_ACCOUNT_CAVEAT, value: account }] },
    } });
    await f.background.store.flush(); await f.background.connectedSites.flush();
    // The grant lives in the controller and, sealed, in nodus.sites.v1 (plan section 2.6); the plain state holds no list.
    const saved = () => permissions.controller.state.subjects[fileOrigin].permissions[NODUS_PERMISSION];
    assert.deepEqual(saved().caveats[0].value, account);
    assert.equal(typeof f.values[SITES_KEY], 'string');
    assert.equal(Object.hasOwn(f.values[STATE_KEY] ?? {}, 'PermissionController'), false);
    assert.deepEqual((await remote.request('wallet_getPermissions')).result, []);
    assert.deepEqual((await remote.request('eth_accounts')).result, []);
    assert.equal((await remote.request('nodus_requestAccounts')).error?.code, 4100);
    assert.equal((await remote.request('nodus_signMessage', ['hello', address])).error?.code, 4100);
    assert.deepEqual(f.background.approvals.controller.state.pendingApprovals, {});

    const ethereumAccount = permissions.getSelectedAccount().address;
    for (const [method, params] of [['eth_requestAccounts', []], ['wallet_requestPermissions', [{ eth_accounts: {} }]]]) {
      const request = remote.request(method, params), pending = await f.nextApproval(request);
      assert.equal(pending.origin, fileOrigin);
      assert.equal(pending.requestData.permissions[NODUS_PERMISSION], undefined);
      const approved = structuredClone(pending.requestData);
      const caveat = approved.permissions[Caip25EndowmentPermissionName].caveats.find(item => item.type === Caip25CaveatType);
      caveat.value = setEthAccounts(caveat.value, [ethereumAccount]);
      await permissions.acceptPermissionsRequest(approved);
      const response = await request;
      assert.equal(response.error, undefined);
      if (method === 'eth_requestAccounts') assert.deepEqual(response.result, [ethereumAccount]);
      else {
        assert.equal(response.result.some(item => item.parentCapability === NODUS_PERMISSION), false);
        assert.deepEqual(response.result.find(item => item.parentCapability === 'eth_accounts').caveats[0].value, [ethereumAccount]);
      }
    }
    assert.deepEqual((await remote.request('eth_accounts')).result, [ethereumAccount]);
    assert.equal((await remote.request('eth_chainId')).result, '0x1');
    const listed = (await remote.request('wallet_getPermissions')).result;
    assert.equal(listed.some(item => item.parentCapability === NODUS_PERMISSION), false);
    assert.deepEqual(listed.find(item => item.parentCapability === 'eth_accounts').caveats[0].value, [ethereumAccount]);
    await f.background.store.flush();
    assert.deepEqual(saved().caveats[0].value, account, 'Response filtering must preserve unrelated stored permissions');
    assert.deepEqual(f.calls, []);
  });
}

test('null origin still refuses Nodus requests without a file flag', async t => {
  const f = await setup(t), remote = f.site('null');
  const requestPermissions = t.mock.method(f.background.permissions.controller, 'requestPermissions', () => { throw new Error('Unexpected permission request.'); });
  for (const [method, params] of [
    ['nodus_requestAccounts', []], ['nodus_signMessage', ['hello', address]],
    ['wallet_requestPermissions', [{ [NODUS_PERMISSION]: {} }]],
  ]) assert.equal((await remote.request(method, params)).error?.code, 4100);
  assert.equal(requestPermissions.mock.callCount(), 0);
  assert.deepEqual(f.background.approvals.controller.state.pendingApprovals, {});
});

// Exercise sender URL -> bound origin for the permitted HTTPS path as well.
test('https sender still connects and signs with its bound origin', async t => {
  const f = await setup(t), remote = f.senderSite('https://site.example/x.html');
  assert.equal(remote.origin, 'https://site.example');
  assert.equal(remote.isFile, false);
  await f.connect(remote);
  const permissionRequest = remote.request('wallet_requestPermissions', [{ [NODUS_PERMISSION]: {} }]);
  const permissionApproval = await f.nextApproval(permissionRequest);
  await f.background.permissions.acceptPermissionsRequest(structuredClone(permissionApproval.requestData));
  const granted = (await permissionRequest).result;
  assert.deepEqual(granted.find(item => item.parentCapability === NODUS_PERMISSION).caveats[0].value, account);
  assert.deepEqual((await remote.request('wallet_getPermissions')).result, granted);
  const request = remote.request('nodus_signMessage', ['hello', address]), pending = await f.nextApproval(request);
  assert.equal(pending.origin, remote.origin); assert.deepEqual(f.calls, []);
  await f.background.approvals.controller.acceptRequest(pending.id, true);
  assert.equal((await request).result, `0x${signature}`);
  assert.deepEqual(f.calls, [{ origin: remote.origin, message: [104, 101, 108, 108, 111] }]);
});

// Plan section 2.6 (connected-sites list sealed, cleared from memory at lock): while locked the grant is not known, so
// a repeated connect waits for the approval window (which asks for the unlock first); after unlock the grant is read
// back from nodus.sites.v1 and answers without a new approval.
test('Nodus connect uses permission approval, returns public identity, restores grants after unlock and supports revocation', async t => {
  const f = await setup(t), remote = f.site();
  const request = remote.request('nodus_requestAccounts'), pending = await f.nextApproval(request);
  assert.equal(pending.origin, remote.origin); assert.ok(pending.requestData.permissions[NODUS_PERMISSION]);
  assert.deepEqual(f.calls, []);
  await f.background.permissions.acceptPermissionsRequest(structuredClone(pending.requestData));
  assert.deepEqual((await request).result, [account]);
  await f.background.approvals.whenUiSettled(); assert.match(f.windows[0].url, /notification\.html$/);
  assert.deepEqual((await remote.request('eth_accounts')).result, [], 'Nodus connection must not grant EVM accounts');
  await f.background.connectedSites.flush(); await f.background.lock();
  assert.equal((await remote.request('nodus_signMessage', ['hello', address])).error.code, 4100);
  const lockedRequest = remote.request('nodus_requestAccounts'), lockedPending = await f.nextApproval(lockedRequest);
  assert.equal(lockedPending.origin, remote.origin);
  // The waiting request answers with the grant the unlock opens, without a second approval.
  await f.background.unlock(password, options);
  assert.deepEqual((await lockedRequest).result, [account]);
  assert.deepEqual(f.background.approvals.controller.state.pendingApprovals, {}, 'the restored grant needs no new approval');
  assert.deepEqual((await remote.request('nodus_requestAccounts')).result, [account]);
  assert.deepEqual(f.calls, []);
  assert.equal((await remote.request('wallet_revokePermissions', [{ [NODUS_PERMISSION]: {} }])).result, null);
  assert.equal((await remote.request('nodus_signMessage', ['hello', address])).error.code, 4100);
});

test('new connection waits while locked, UI acceptance requires unlock, cancellation rejects without signing', async t => {
  const f = await setup(t), remote = f.site(); await f.background.lock();
  const request = remote.request('nodus_requestAccounts'), pending = await f.nextApproval(request);
  await assert.rejects(f.background.permissions.acceptPermissionsRequest(pending.requestData), /locked/i);
  f.background.permissions.controller.rejectPermissionsRequest(pending.id);
  assert.equal((await request).error.code, 4001); assert.deepEqual(f.calls, []);
});

test('signing requires origin/account permission and approval of the displayed message; bytes never enter logs', async t => {
  const f = await setup(t), remote = f.site();
  assert.equal((await remote.request('nodus_signMessage', ['hello', address])).error.code, 4100);
  await f.connect(remote);
  assert.equal((await f.site('https://other.example').request('nodus_signMessage', ['hello', address])).error.code, 4100);
  assert.equal((await remote.request('nodus_signMessage', ['hello', 'ab'.repeat(64)])).error.code, 4100);
  for (const params of [[], ['hello'], [7, address]]) assert.ok((await remote.request('nodus_signMessage', params)).error);
  assert.equal((await remote.request('nodus_signMessage', ['', address])).error.code, -32602);
  assert.deepEqual(f.background.approvals.controller.state.pendingApprovals, {});
  // SignatureController normalization falls back to UTF-8 for "0x";
  // personalSign's legacyToBuffer -> toBuffer left-pads odd hex nibbles.
  for (const [data, text, bytes, reversed] of [
    ['0x', '0x', [48, 120], false],
    ['0X', '0X', [48, 88], false],
    ['abc', '\n\ufffd', [10, 188], false],
    ['0xabc', '\n\ufffd', [10, 188], false],
    ['0Xabc', '\n\ufffd', [10, 188], false],
    ['0xF', '\u000f', [15], false],
    ['0x68656c6c6f', 'hello', [104, 101, 108, 108, 111], false],
    ['Sign in <script>secret</script>', 'Sign in <script>secret</script>', [...new TextEncoder().encode('Sign in <script>secret</script>')], true],
    ['0xff00', '\ufffd\u0000', [255, 0], false],
    ['0x' + '61'.repeat(32), '0x' + '61'.repeat(32), Array(32).fill(97), false],
    ['hello\u202e', 'hello\\u202E', [...new TextEncoder().encode('hello\u202e')], false],
    ['m'.repeat(23), 'm'.repeat(23), Array(23).fill(109), false],
    ['m'.repeat(55), 'm'.repeat(55), Array(55).fill(109), false],
  ]) {
    const before = f.calls.length, request = remote.request('nodus_signMessage', reversed ? [address, data] : [data, address]);
    const pending = await f.nextApproval(request);
    assert.equal(pending.type, 'nodus_signMessage'); assert.equal(pending.origin, remote.origin);
    assert.equal(pending.requestData.text, text); assert.equal(pending.requestData.account, address); assert.equal(f.calls.length, before);
    await f.background.approvals.controller.acceptRequest(pending.id, true);
    assert.equal((await request).result, `0x${signature}`);
    // Every request carries a forged req.origin in site(); only the bound
    // connection origin may reach the identity module.
    assert.deepEqual(f.calls.at(-1), { origin: remote.origin, message: bytes });
  }
  const request = remote.request('nodus_signMessage', ['reject me', address]), pending = await f.nextApproval(request), before = f.calls.length;
  f.background.approvals.reject(pending.id); assert.equal((await request).error.code, 4001); assert.equal(f.calls.length, before);
  assert.ok(!JSON.stringify(f.logs).includes('secret')); assert.ok(!JSON.stringify(f.logs).includes(signature));
});

// Decoded bytes, including UTF-8 multibyte text and hex input; no artifact
// output. An oversized call must finish before any approval can be created.
test('65536 decoded bytes reach approval; 65537 return invalid params without opening a window', async t => {
  const f = await setup(t), remote = f.site(); await f.connect(remote);
  for (const data of ['x'.repeat(65536), '0x' + 'ab'.repeat(65536), '\u00e9'.repeat(32768)]) {
    const request = remote.request('nodus_signMessage', [data, address]);
    const pending = await f.nextApproval(request);
    await f.background.approvals.controller.acceptRequest(pending.id, true);
    assert.equal((await request).result, `0x${signature}`);
    assert.equal(f.calls.at(-1).message.length, 65536);
    assert.equal(f.calls.at(-1).origin, remote.origin);
  }
  await f.background.approvals.whenUiSettled();
  const count = f.windows.length, calls = f.calls.length;
  for (const data of ['x'.repeat(65537), '0x' + 'ab'.repeat(65537), '\u00e9'.repeat(32768) + 'x']) {
    const result = await remote.request('nodus_signMessage', [data, address]);
    assert.equal(result.error.code, -32602);
    assert.deepEqual(f.background.approvals.controller.state.pendingApprovals, {});
    await f.background.approvals.whenUiSettled();
    assert.equal(f.windows.length, count); assert.equal(f.calls.length, calls);
  }
});

test('lock or permission revocation during approval prevents signing; late module completion after lock is rejected', async t => {
  const f = await setup(t), remote = f.site(); await f.connect(remote);
  let request = remote.request('nodus_signMessage', ['hello', address]), pending = await f.nextApproval(request);
  await f.background.lock(); await f.background.approvals.controller.acceptRequest(pending.id, true);
  assert.match((await request).error.message, /locked/i); assert.deepEqual(f.calls, []);
  await f.background.unlock(password, options);
  request = remote.request('nodus_signMessage', ['hello', address]); pending = await f.nextApproval(request);
  f.background.permissions.controller.revokePermissions({ [remote.origin]: [NODUS_PERMISSION] });
  await f.background.approvals.controller.acceptRequest(pending.id, true);
  assert.equal((await request).error.code, 4100); assert.deepEqual(f.calls, []);
  await f.connect(remote);
  f.state.wait = deferred(); f.state.entered = deferred();
  request = remote.request('nodus_signMessage', ['hello', address]); pending = await f.nextApproval(request);
  await f.background.approvals.controller.acceptRequest(pending.id, true); await f.state.entered.promise;
  await f.background.lock(); assert.match((await request).error.message, /locked/i);
  f.state.wait.resolve();
});

test('client site signing shares the queue: aborted waiters and locked queued/running operations reject', async () => {
  const gate = deferred(), entered = deferred(), calls = [];
  const module = { async unlock() { return { fingerprint: address, chainId: '56'.repeat(32), publicKey }; },
    async balance() { entered.resolve(); await gate.promise; return { total: '0', spendable: '0' }; },
    async siteSignMessage() { calls.push('sign'); return new Uint8Array(4627); },
    async list() {}, async buildAndSign() {}, async submit() {}, async scanConfirm() {}, async tick() {},
    async rulesetInfo() { return { generation: '1', tip: '1', gen2Height: '0' }; },
    cancel() {}, lock() {}, release() {}, memory: { buffer: new ArrayBuffer(64) } };
  const client = createNodusClient({ factory: async () => module, setInterval: () => 1, clearInterval() {} });
  await client.unlock({ seed: new Uint8Array(32), fingerprint: address });
  const running = client.balance(); await entered.promise;
  const abort = new AbortController(), cancelled = client.siteSignMessage({ origin: 'https://site.example', message: new Uint8Array([1]) }, { signal: abort.signal });
  abort.abort(); await assert.rejects(cancelled, /cancelled/i);
  const queued = client.siteSignMessage({ origin: 'https://site.example', message: new Uint8Array([2]) }); client.lock();
  await assert.rejects(queued, /locked/i); await assert.rejects(running, /locked/i);
  await assert.rejects(client.siteSignMessage({ origin: 'https://site.example', message: new Uint8Array([3]) }), /locked/i);
  gate.resolve(); assert.deepEqual(calls, []);
});

// Proves a site signature is user class: with a call in flight and a background call (`list`) enqueued before it, the
// signature runs first, and its recheck (`assertCurrent`) still runs immediately before the module call (order:
// balance, assert, sign, list). Environment: inline module, no network, no flags; leaves nothing behind (client locked).
// False pass: the order would also hold if `list` were enqueued after the signature; it is enqueued before it, and the
// gate keeps `balance` in flight until all three are queued.
test('client site signing is user class: it passes a waiting background call and keeps its recheck before the module call', async () => {
  const gate = deferred(), entered = deferred(), calls = [];
  const module = { async unlock() { return { fingerprint: address, chainId: '56'.repeat(32), publicKey }; },
    async balance() { calls.push('balance'); entered.resolve(); await gate.promise; return { total: '0', spendable: '0' }; },
    async siteSignMessage() { calls.push('sign'); return new Uint8Array(4627); },
    async list() { calls.push('list'); }, async buildAndSign() {}, async submit() {}, async scanConfirm() {}, async tick() {},
    async rulesetInfo() { return { generation: '1', tip: '1', gen2Height: '0' }; },
    cancel() {}, lock() {}, release() {}, memory: { buffer: new ArrayBuffer(64) } };
  const client = createNodusClient({ factory: async () => module, setInterval: () => 1, clearInterval() {} });
  try {
    await client.unlock({ seed: new Uint8Array(32), fingerprint: address });
    const running = client.balance(); await entered.promise;
    const waiting = client.list();
    const signing = client.siteSignMessage({ origin: 'https://site.example', message: new Uint8Array([1]) }, { assertCurrent: () => calls.push('assert') });
    gate.resolve();
    await Promise.all([running, waiting, signing]);
    assert.deepEqual(calls, ['balance', 'assert', 'sign', 'list']);
  } finally { client.lock(); }
});

test('permission revoked while signing is queued prevents the module from signing', async t => {
  const f = await setup(t), remote = f.site(); await f.connect(remote);
  f.state.balanceWait = deferred(); f.state.entered = deferred();
  const reading = f.background.nodus.getBalances(); await f.state.entered.promise;
  const client = f.background.walletKeys.getEvmWallet().nodusClient, queued = deferred(), original = client.siteSignMessage;
  t.mock.method(client, 'siteSignMessage', (...args) => { const result = original(...args); queued.resolve(); return result; });
  const signing = remote.request('nodus_signMessage', ['hello', address]), pending = await f.nextApproval(signing);
  await f.background.approvals.controller.acceptRequest(pending.id, true);
  await queued.promise;
  f.background.permissions.controller.revokePermissions({ [remote.origin]: [NODUS_PERMISSION] });
  f.state.balanceWait.resolve(); await reading;
  assert.equal((await signing).error.code, 4100); assert.deepEqual(f.calls, []);
});

test('abort during a running site signature rejects and wipes the late output', async () => {
  const entered = deferred(), finish = deferred(), signature = new Uint8Array(4627).fill(7);
  const module = { async unlock() { return { fingerprint: address, chainId: '56'.repeat(32), publicKey }; },
    async siteSignMessage() { entered.resolve(); await finish.promise; return signature; },
    async balance() {}, async list() {}, async buildAndSign() {}, async submit() {}, async scanConfirm() {}, async tick() {}, async rulesetInfo() {},
    cancel() {}, lock() {}, release() {}, memory: { buffer: new ArrayBuffer(64) } };
  const client = createNodusClient({ factory: async () => module, setInterval: () => 1, clearInterval() {} });
  try {
    await client.unlock({ seed: new Uint8Array(32), fingerprint: address });
    const abort = new AbortController(), signing = client.siteSignMessage({ origin: 'https://site.example', message: new Uint8Array([1]) }, { signal: abort.signal });
    await entered.promise; abort.abort(); finish.resolve();
    await assert.rejects(signing, /cancelled/i); assert.ok(signature.every(byte => byte === 0));
  } finally { client.lock(); }
});

test('connected-sites UI revokes the Nodus permission through the existing background API', async () => {
  const calls = [], ui = createWalletUi({ async request(method, params) { calls.push([method, params]); return { subjects: { 'https://site.example': { permissions: { [NODUS_PERMISSION]: {} } } } }; } });
  await ui.refresh(); await ui.revoke('https://site.example');
  assert.deepEqual(calls[1], ['removePermissionsFor', [{ 'https://site.example': [NODUS_PERMISSION] }]]);
  await assert.rejects(ui.approveNodusConnect({ requestData: { permissions: { [NODUS_PERMISSION]: {}, unexpected: {} } } }), /Unsupported connection permissions/);
});

// Minimal DOM fixture proves notification routing and safe textContent
// rendering. Importing the renderer alone would miss mountWalletPage wiring.
test('notification shows the Nodus origin and full message with working approval controls', async () => {
  class Node extends EventTarget {
    constructor(tag) { super(); this.tagName = tag; this.children = []; this.text = ''; }
    append(...nodes) { this.children.push(...nodes); }
    replaceChildren(...nodes) { this.text = ''; this.children = nodes; }
    set textContent(value) { this.text = String(value); this.children = []; }
    get textContent() { return this.text + this.children.map(node => node.textContent).join(''); }
    querySelectorAll() { return []; }
    querySelector() { return null; }
    setAttribute(name, value) { (this.attributes ??= {})[name] = String(value); }
  }
  const nodes = Object.fromEntries(['screen', 'wallet-navigation', 'wallet-status'].map(id => [id, new Node('div')]));
  const document = Object.assign(new EventTarget(), { createElement: tag => new Node(tag), createElementNS: (_ns, tag) => new Node(tag), getElementById: id => nodes[id] });
  const window = new EventTarget(), calls = [], pending = { id: 'sign', type: 'nodus_signMessage', origin: 'https://site.example',
    requestData: { account: address, text: '<script>full message</script>', data: '0x1234' } };
  const client = { async request(method, params) { calls.push([method, params]); return { isInitialized: true, isUnlocked: true, addresses: {}, preferences: {}, pendingApprovals: { sign: pending } }; },
    onNotification: () => () => {}, onDisconnect: () => () => {}, close() {} };
  const page = await mountWalletPage({ document, window, client });
  try {
    assert.match(nodes.screen.textContent, /https:\/\/site.example/); assert.match(nodes.screen.textContent, /<script>full message<\/script>/);
    const descendants = node => node.children.flatMap(child => [child, ...descendants(child)]);
    await descendants(nodes.screen).find(node => node.tagName === 'button' && node.textContent === 'Approve').onclick();
    assert.ok(calls.some(([method, params]) => method === 'resolvePendingApproval' && params[0] === 'sign'));
  } finally { page.dispose(); }
});

// Proves: a name the reverse lookup (nameOf) confirmed for this account reaches the signature approval as
// requestData.accountName, while the signed bytes (requestData.data) and text are untouched. Can falsely pass if
// accountName were filled from anything but the lookup; the fallback tests below cover the opposite case.
test('Nodus signature approval carries the confirmed own chain name and the unchanged signed data', async t => {
  const f = await setup(t, { names: { nameOf: async () => named('alice') } }), remote = f.site();
  await f.connect(remote, 'alice');
  await settle();   // the proof of the name ran on in the background: now it is the confirmed name
  assert.deepEqual(await f.background.nodus.getOwnName(), { found: true, name: 'alice' });
  const request = remote.request('nodus_signMessage', ['hello', address]), pending = await f.nextApproval(request);
  assert.equal(pending.requestData.accountName, 'alice');
  assert.equal(pending.requestData.account, address);
  assert.equal(pending.requestData.text, 'hello');
  assert.equal(pending.requestData.data, `0x${Buffer.from('hello').toString('hex')}`);
  f.background.approvals.reject(pending.id); assert.equal((await request).error.code, 4001);
});

// Proves: with no confirmed name held, the signature window opens at once (the second nameOf never answers during
// this test's approval) with an empty accountName, so the screen shows the address; the window's read is started, and
// a later window gets the name once the answer arrived. The site's connect read fails first, so the connect answers
// without a name. Can falsely pass if nextApproval resolved only after nameOf answered: the second answer is released
// only after the first approval was seen.
test('Nodus signature approval does not wait for a chain-name read and shows the name in the next window', async t => {
  const answers = [deferred(), deferred()], asked = [];
  answers[0].promise.catch(() => {}); answers[0].reject(new Error('read failed'));
  const f = await setup(t, { names: { nameOf: async args => { asked.push(args); return answers[asked.length - 1].promise; } } }), remote = f.site();
  assert.equal(asked.length, 0, 'no name read before a site asks');
  await f.connect(remote);
  assert.equal(asked.length, 1, 'the connect asked once; that read failed, so no name');
  const first = remote.request('nodus_signMessage', ['one', address]), pendingFirst = await f.nextApproval(first);
  assert.equal(pendingFirst.requestData.accountName, '');
  assert.equal(asked.length, 2); assert.deepEqual(asked[1], { owner: address });
  f.background.approvals.reject(pendingFirst.id); assert.equal((await first).error.code, 4001);
  answers[1].resolve(named('alice'));
  await settle();   // the name is proven in the background and is then the confirmed name
  const second = remote.request('nodus_signMessage', ['two', address]), pendingSecond = await f.nextApproval(second);
  assert.equal(pendingSecond.requestData.accountName, 'alice'); assert.equal(asked.length, 2);
  f.background.approvals.reject(pendingSecond.id); assert.equal((await second).error.code, 4001);
});

// Proves the site's FIRST account answer (nodus_requestAccounts) carries the chain name (operator 2026-11-14: the
// swap site showed the ID on the first connect and the name only after a reload): with the connection ready, the answer
// starts one own-name read, waits for the NODE'S answer (never for the proof of the name) and carries { name: 'alice' } when the
// answer is an entry node's; a later answer uses the name without another lookup. Can falsely pass if the answer were read after the lookup by chance: the lookup answers only after the
// connect request is pending, and the count of lookups is checked.
test('the site\'s first account answer waits for the own-name read and carries the chain name', async t => {
  const answer = deferred(), asked = [];
  const f = await setup(t, { names: { nameOf: async args => { asked.push(args); return answer.promise; } } }), remote = f.site();
  const request = remote.request('nodus_requestAccounts'), pending = await f.nextApproval(request);
  await f.background.permissions.acceptPermissionsRequest(structuredClone(pending.requestData));
  let settled = false; void request.then(() => { settled = true; });
  for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(asked.length, 1, 'the answer started one own-name read');
  assert.equal(settled, false, 'the answer waits for the read in flight');
  answer.resolve(named('alice'));
  const accounts = (await request).result;
  assert.equal(accounts.length, 1); assert.equal(accounts[0].address, address); assert.equal(accounts[0].name, 'alice');
  assert.deepEqual((await remote.request('nodus_requestAccounts')).result, accounts);
  assert.equal(asked.length, 1);
});

// Proves: an answer "no name" or a failed read never produces a name (empty accountName), and a failed read is asked
// again at the next window. Can falsely pass if the test never reached the request; the asked counts check that.
test('Nodus signature approval shows no name when none is confirmed', async t => {
  let mode = 'fail', asked = 0;
  const f = await setup(t, { names: { nameOf: async () => { asked++; if (mode === 'fail') throw new Error('read failed'); return { found: false, committedHeight: '5' }; } } }), remote = f.site();
  await f.connect(remote);
  assert.equal(asked, 1, 'the connect\'s read failed: no name, the address is shown');
  const first = remote.request('nodus_signMessage', ['one', address]), pendingFirst = await f.nextApproval(first);
  assert.equal(pendingFirst.requestData.accountName, ''); f.background.approvals.reject(pendingFirst.id); await first;
  for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve));
  mode = 'none';
  const second = remote.request('nodus_signMessage', ['two', address]), pendingSecond = await f.nextApproval(second);
  assert.equal(pendingSecond.requestData.accountName, ''); assert.equal(asked, 3);
  f.background.approvals.reject(pendingSecond.id); await second;
  for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual((await remote.request('nodus_requestAccounts')).result, [account], 'an answer of no name: no name field, no new read');
  assert.equal(asked, 3);
});

// Package W2 (plan section 9 row "Address to name"; operator 2026-11-14, swap site first connect). A light client with no header yet
// holds no proof back from the first answer: the answer carries the entry node's name at once, the proof stays open, and the
// signature window (confirmed names only) shows the address. Can falsely pass if the answer came after the proof: the light
// client's stand-in answers "no header" for ever (frozen timers), so the proof cannot end in this test.
test('the first account answer does not wait for a proof: a light client with no header yet holds it up not at all', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const asked = [];
  const f = await setup(t, { names: { nameOf: async args => { asked.push(args); return named('alice'); } } }), remote = f.site();
  f.light.noHeader = true;
  await f.connect(remote, 'alice');
  assert.equal(asked.length, 1, 'one lookup');
  const request = remote.request('nodus_signMessage', ['one', address]), pending = await f.nextApproval(request);
  assert.equal(pending.requestData.accountName, '', 'the name is not proven: the signature window shows the address');
  f.background.approvals.reject(pending.id); assert.equal((await request).error.code, 4001);
  assert.equal(asked.length, 1, 'the proof still waits for its header: no second lookup');
});

// The first answer may carry an entry node's word before the proof. Proves: once the proof has shown that name to be false, a site gets no
// name any more in this session, although the node goes on naming it. Fails on the code before the change (every later answer asked
// the node again and carried its word). Can falsely pass if the proof had not run: the first answer carries the name, and the node is
// asked a second time.
test('a name the proof has shown to be false goes to no site any more', async t => {
  const asked = [];
  const f = await setup(t, { names: { nameOf: async args => { asked.push(args); return named('alice'); } } }), remote = f.site();
  f.light.nameState = 'OTHER';
  await f.connect(remote, 'alice');
  await settle();   // the proof has answered: the name belongs to somebody else
  assert.deepEqual((await remote.request('nodus_requestAccounts')).result, [account]);
  assert.ok(asked.length >= 2, 'the node still says it');
  await assert.rejects(f.background.nodus.getOwnName(), /could not be checked/, 'the wallet\'s own page shows it neither');
  const request = remote.request('nodus_signMessage', ['one', address]), pending = await f.nextApproval(request);
  assert.equal(pending.requestData.accountName, '', 'the signature window never showed it');
  f.background.approvals.reject(pending.id); assert.equal((await request).error.code, 4001);
});

// A name that was PROVEN is kept with the saved identity as proven and is the confirmed name at the next unlock at once, with no
// lookup (a chain name is permanent, docs/plans/decisions/2026-10-02-onchain-names.md item 4).
test('a kept proven name is the confirmed name at the next unlock, without a lookup', async t => {
  const asked = [];
  const f = await setup(t, { names: { nameOf: async args => { asked.push(args); return named('alice'); } } }), remote = f.site();
  await f.connect(remote, 'alice');
  // proven and kept: the record is encrypted and saved in real time, so the test waits for it and not for a number of turns
  const saved = performance.now() + 2000;
  while (f.background.nodus.getState().keptOwnName !== 'alice') { assert.ok(performance.now() < saved, 'the proven name was not kept'); await new Promise(resolve => setImmediate(resolve)); }
  await f.background.nodus.keepBalances({});   // joins the end of the chain of saves
  await f.background.lock();
  const before = asked.length;
  await f.background.unlock(password, options);
  const deadline = performance.now() + 2000;
  while (f.background.nodus.getState().state !== 'ready') { assert.ok(performance.now() < deadline); await new Promise(resolve => setImmediate(resolve)); }
  assert.equal(await f.background.nodus.accountName(address), 'alice', 'confirmed at once');
  assert.deepEqual((await remote.request('nodus_requestAccounts')).result, [{ ...account, name: 'alice' }], 'the site (allowed before) gets it at once');
  const request = remote.request('nodus_signMessage', ['again', address]), pending = await f.nextApproval(request);
  assert.equal(pending.requestData.accountName, 'alice', 'the signature window shows it at once');
  f.background.approvals.reject(pending.id); assert.equal((await request).error.code, 4001);
  assert.equal(asked.length, before, 'no lookup was needed');
});

// A kept name without the mark (a record of an earlier version: a node's word, never proven) is shown as last known only and is not
// used in the signature window.
test('a kept name without the proof mark is not used in the signature window', async t => {
  const f = await setup(t, { names: { nameOf: async () => ({ found: false, committedHeight: '5' }) } }), remote = f.site();
  await f.connect(remote);
  const id = parseVault(f.values[VAULT_KEY]).id;
  await f.background.lock();
  f.values[IDENTITY_KEY] = await serializeIdentity(id, { name: 'alice', addresses: { nodus: address } }, await identityKeyFor(phrase, id));
  await f.background.unlock(password, options);
  const deadline = performance.now() + 2000;
  while (f.background.nodus.getState().state !== 'ready') { assert.ok(performance.now() < deadline); await new Promise(resolve => setImmediate(resolve)); }
  assert.equal(f.background.nodus.getState().keptOwnName, 'alice', 'it is shown as last known');
  assert.deepEqual((await remote.request('nodus_requestAccounts')).result, [account], 'the site gets no name');
  const request = remote.request('nodus_signMessage', ['one', address]), pending = await f.nextApproval(request);
  assert.equal(pending.requestData.accountName, '');
  f.background.approvals.reject(pending.id); assert.equal((await request).error.code, 4001);
});

// Proves the signature window: confirmed name -> "Account" shows the name and "Address" the address; no name ->
// "Account" shows the address; the "Message bytes" row is never drawn, even when the bytes differ from the text;
// page-controlled text is set through textContent only. Can falsely pass if the fake document ignored what the
// renderer appended; the exact label/value rows are compared.
test('Nodus signature window shows name or address, the message text, and no bytes row', async () => {
  class Node {
    constructor(tag) { this.tagName = tag; this.children = []; this.text = ''; }
    append(...nodes) { this.children.push(...nodes); }
    replaceChildren(...nodes) { this.children = nodes; }
    set textContent(value) { this.text = String(value); }
    get textContent() { return this.text + this.children.map(node => node.textContent).join(''); }
    setAttribute() {}
  }
  const document = { createElement: tag => new Node(tag), createElementNS: (_ns, tag) => new Node(tag) };
  const rows = pending => {
    const container = new Node('main'); renderNodusSiteApproval(document, container, pending, { approve() {}, reject() {} });
    const out = []; const walk = node => { for (const child of node.children) { if (child.tagName === 'h2') out.push([child.text, undefined]); else if (child.tagName === 'pre') out.at(-1)[1] = child.text; walk(child); } };
    walk(container); return { out, all: container.textContent };
  };
  const base = { origin: 'https://site.example', type: 'nodus_signMessage' };
  const named = rows({ ...base, requestData: { account: address, accountName: 'alice', text: '<b>hi</b>', data: '0x3c623e68693c2f623e' } });
  assert.deepEqual(named.out, [['Account', 'alice'], ['Address', address], ['Message', '<b>hi</b>']]);
  const unnamed = rows({ ...base, requestData: { account: address, accountName: '', text: 'hi', data: '0x6869' } });
  assert.deepEqual(unnamed.out, [['Account', address], ['Message', 'hi']]);
  for (const view of [named, unnamed]) assert.doesNotMatch(view.all, /Message bytes|0x[0-9a-f]{4}/);
});
