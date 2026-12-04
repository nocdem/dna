// Ethereum account history over Blockscout API v2 (src/history.js): proves the
// URLs read (1 native + 1 per listed token, in order), the 429 reset wait and
// countdown, the fixed 2-second retry of a transient 500, the shared 3-retry
// and 2-minute bounds, cancellation, the one-request-in-flight queue and that a
// 600 KB page passes the larger Blockscout response bound.
// Environment: Node >=22.14, no flags/network/artifacts. Mock fetch responses
// and timers exercise the real request/transport/history path. Leaves nothing
// behind: every held read is released, mocks are restored by the runner.
// Can falsely pass: these checks do not prove live CORS/header exposure
// (x-ratelimit-reset must be exposed to the page), the real provider's 500
// behaviour or browser rendering; the fake clock does not model real latency.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readHistory, HistoryUnavailable } from '../src/history.js';
import { request } from '../src/core.js';
import { CHAINS } from '../src/config.js';

const address = '0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb';
const limited = 'The history provider is limiting requests right now. Try again in a few minutes.';
const ok = () => Response.json({ items: [], next_page_params: null });
const apiV2 = 'https://eth.blockscout.com/api/v2/addresses/';
const failure = status => new Response('Internal server error', { status, headers: { 'x-ratelimit-reset': '60000' } });
const nativePage = hash => Response.json({ items: [{
  hash, timestamp: '2026-09-21T10:13:20.000000Z', from: { hash: '0x' + '12'.repeat(20) },
  to: { hash: address }, value: '1000000000000000000', status: 'ok', result: 'success',
}], next_page_params: null });
const refusal = reset => new Response('Too many requests', { status: 429,
  headers: reset === null ? {} : { 'x-ratelimit-reset': reset } });
const deferred = () => { let resolve; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; };

test('request preserves the HTTP status and provider reset without retrying itself', async () => {
  let calls = 0;
  await assert.rejects(request('https://eth.blockscout.com/api/v2/addresses/x/transactions', undefined, { fetcher: async () => { calls++; return refusal('42766'); } }),
    error => error.status === 429 && error.rateLimitReset === '42766' && /HTTP 429/.test(error.message));
  assert.equal(calls, 1);
});

test('429 waits the reset milliseconds, counts down, and resumes only the failed token request', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  const urls = [], statuses = [], waiting = deferred();
  t.mock.method(globalThis, 'fetch', async url => {
    urls.push(url);
    if (urls.length === 2) return refusal('2500');
    if (urls.length === 1) return nativePage('0x' + 'ab'.repeat(32));
    return ok();
  });
  const reading = readHistory('ethereum', address, { onStatus: text => { statuses.push(text); if (text) waiting.resolve(); } });
  await waiting.promise;
  assert.equal(urls.length, 2);
  assert.equal(statuses.at(-1), 'Waiting for the provider, retrying in 3 seconds.');
  t.mock.timers.tick(1000);
  assert.equal(statuses.at(-1), 'Waiting for the provider, retrying in 2 seconds.');
  t.mock.timers.tick(1499);
  assert.equal(urls.length, 2, 'no request before the provider reset');
  assert.equal(statuses.at(-1), 'Waiting for the provider, retrying in 1 second.');
  t.mock.timers.tick(1);
  const rows = await reading;
  assert.equal(rows.length, 1, 'native result survives a later token refusal');
  assert.equal(rows[0].amount, '1.0');
  assert.equal(urls.length, 2 + CHAINS.ethereum.tokens.length);
  assert.equal(urls[1], urls[2], 'retry the same token URL');
  assert.equal(urls.filter(url => new URL(url).pathname.endsWith('/transactions')).length, 1);
  assert.ok(urls.every(url => url.startsWith(apiV2 + address.toLowerCase() + '/')));
  const distinct = [...new Set(urls)];     // the retried token URL appears twice in `urls`
  assert.match(distinct[0], /\/transactions$/);
  CHAINS.ethereum.tokens.forEach((token, i) => assert.ok(distinct[i + 1].endsWith(`/token-transfers?type=ERC-20&token=${token.address}`)));
  assert.ok(distinct.slice(1).every(url => new URL(url).pathname.endsWith('/token-transfers')));
  assert.equal(statuses.at(-1), '');
});

test('persistent refusals stop after three retries with the existing message', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  let calls = 0, waiting = deferred();
  t.mock.method(globalThis, 'fetch', async () => { calls++; return refusal('1000'); });
  const reading = readHistory('ethereum', address, { onStatus: text => { if (text) waiting.resolve(); } });
  const rejected = assert.rejects(reading, error => error instanceof HistoryUnavailable && error.message === limited);
  for (let retry = 0; retry < 3; retry++) {
    await waiting.promise;
    assert.equal(calls, retry + 1);
    waiting = deferred();
    t.mock.timers.tick(1000);
  }
  await rejected;
  assert.equal(calls, 4);
});

test('a reset beyond the two-minute read deadline is refused without an early retry', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; return refusal('120001'); });
  await assert.rejects(readHistory('ethereum', address), { message: limited });
  assert.equal(calls, 1);
});

test('the two-minute deadline ends a stalled read without inventing a rate-limit response', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  const started = deferred();
  t.mock.method(globalThis, 'fetch', async (_url, { signal }) => {
    started.resolve();
    return new Promise((resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
  });
  const rejected = assert.rejects(readHistory('ethereum', address), { message: 'History could not be read right now. Try again later.' });
  await started.promise;
  t.mock.timers.tick(120000);
  await rejected;
});

test('the deadline is shared across reset waits, not restarted for each refusal', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  const waiting = deferred();
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; return refusal('70000'); });
  const rejected = assert.rejects(readHistory('ethereum', address, { onStatus: text => { if (text) waiting.resolve(); } }), { message: limited });
  await waiting.promise;
  t.mock.timers.tick(70000);
  await rejected;
  assert.equal(calls, 2, 'a second 70-second wait would exceed the whole-read bound');
});

test('successful token requests do not reset the whole-read retry count', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  const perUrl = new Map();
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async url => {
    calls++;
    const attempt = (perUrl.get(url) ?? 0) + 1; perUrl.set(url, attempt);
    return attempt === 1 ? refusal('0') : ok();
  });
  await assert.rejects(readHistory('ethereum', address), { message: limited });
  assert.equal(calls, 7);
  assert.deepEqual([...perUrl.values()], [2, 2, 2, 1]);
});

test('missing or invalid resets do not invent a delay or retry; zero resets remain bounded', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  for (const reset of [null, '', '-1', 'later', '1.5', 'Infinity', '9007199254740992', '0']) {
    let calls = 0;
    const fetchMock = t.mock.method(globalThis, 'fetch', async () => { calls++; return refusal(reset); });
    await assert.rejects(readHistory('ethereum', address), { message: limited });
    assert.equal(calls, reset === '0' ? 4 : 1, `reset ${reset}`);
    fetchMock.mock.restore();
  }
});

test('cancelling a countdown clears the wait and releases the provider queue', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  const waiting = deferred(), controller = new AbortController(), statuses = [];
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; return calls === 1 ? refusal('42766') : ok(); });
  const reading = readHistory('ethereum', address, { signal: controller.signal,
    onStatus: text => { statuses.push(text); if (text) waiting.resolve(); } });
  const rejected = assert.rejects(reading, { message: 'History read cancelled.' });
  await waiting.promise;
  controller.abort();
  await rejected;
  const count = statuses.length;
  t.mock.timers.tick(42766);
  assert.equal(calls, 1);
  assert.equal(statuses.length, count, 'cancelled countdown emits nothing later');
  assert.deepEqual(await readHistory('ethereum', address), []);
});

test('concurrent Ethereum reads keep one Blockscout request in flight', async t => {
  const started = deferred(), release = deferred();
  let calls = 0, active = 0, maximum = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    calls++; active++; maximum = Math.max(maximum, active);
    try { if (calls === 1) { started.resolve(); await release.promise; } return ok(); }
    finally { active--; }
  });
  const first = readHistory('ethereum', address);
  await started.promise;
  const second = readHistory('ethereum', address);
  release.resolve();
  await Promise.all([first, second]);
  assert.equal(maximum, 1);
  assert.equal(calls, 2 * (1 + CHAINS.ethereum.tokens.length));
});

test('another Ethereum read cannot bypass an active provider countdown', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  const waiting = deferred(), secondStarted = deferred();
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async url => {
    calls++;
    if (!url.includes(address.toLowerCase())) secondStarted.resolve();
    return calls === 1 ? refusal('1000') : ok();
  });
  const first = readHistory('ethereum', address, { onStatus: text => { if (text) waiting.resolve(); } });
  await waiting.promise;
  const second = readHistory('ethereum', '0x' + '12'.repeat(20));
  // Drain the already queued microtasks without advancing the fake clock.
  await Promise.resolve(); await Promise.resolve();
  assert.equal(calls, 1);
  t.mock.timers.tick(1000);
  await Promise.all([first, second, secondStarted.promise]);
  assert.equal(calls, 3 + 2 * CHAINS.ethereum.tokens.length);
});

test('429 from another history provider is not retried', async t => {
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; return refusal('1000'); });
  await assert.rejects(readHistory('tron', 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7'), { message: limited });
  assert.equal(calls, 1);
});

test('a transient 500 retries the same URL after a fixed 2 seconds and counts one retry', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  const urls = [], statuses = [], waiting = deferred();
  t.mock.method(globalThis, 'fetch', async url => {
    urls.push(url);
    return urls.length === 1 ? failure(500) : ok();
  });
  const reading = readHistory('ethereum', address, { onStatus: text => { statuses.push(text); if (text) waiting.resolve(); } });
  await waiting.promise;
  assert.equal(urls.length, 1);
  assert.equal(statuses.at(-1), 'Waiting for the provider, retrying in 2 seconds.', 'the 60 s rate window of the 500 is not used');
  t.mock.timers.tick(1999);
  assert.equal(urls.length, 1, 'no request before the 2 seconds are over');
  t.mock.timers.tick(1);
  assert.deepEqual(await reading, []);
  assert.equal(urls[0], urls[1], 'the same URL is read again');
  assert.equal(urls.length, 1 + 1 + CHAINS.ethereum.tokens.length);
  assert.equal(statuses.at(-1), '');
});

test('502, 503 and 504 are retried like 500', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  for (const status of [502, 503, 504]) {
    let calls = 0;
    const fetchMock = t.mock.method(globalThis, 'fetch', async () => { calls++; return calls === 1 ? failure(status) : ok(); });
    const waiting = deferred();
    const reading = readHistory('ethereum', address, { onStatus: text => { if (text) waiting.resolve(); } });
    await waiting.promise;
    t.mock.timers.tick(2000);
    assert.deepEqual(await reading, []);
    assert.equal(calls, 2 + CHAINS.ethereum.tokens.length, `status ${status}`);
    fetchMock.mock.restore();
  }
});

test('a persistent 500 stops after three retries with the generic message', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  let calls = 0, waiting = deferred();
  t.mock.method(globalThis, 'fetch', async () => { calls++; return failure(500); });
  const reading = readHistory('ethereum', address, { onStatus: text => { if (text) waiting.resolve(); } });
  const rejected = assert.rejects(reading, error => error instanceof HistoryUnavailable && error.message === 'History could not be read right now. Try again later.');
  for (let retry = 0; retry < 3; retry++) {
    await waiting.promise;
    assert.equal(calls, retry + 1);
    waiting = deferred();
    t.mock.timers.tick(2000);
  }
  await rejected;
  assert.equal(calls, 4);
});

test('a 500 whose fixed wait does not fit the remaining deadline is not retried', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  let calls = 0, waiting = deferred();
  t.mock.method(globalThis, 'fetch', async () => {
    calls++;
    if (calls === 1) return refusal('117000');         // waits 117 s of the 120 s read
    return failure(500);
  });
  const reading = readHistory('ethereum', address, { onStatus: text => { if (text) waiting.resolve(); } });
  const rejected = assert.rejects(reading, { message: 'History could not be read right now. Try again later.' });
  await waiting.promise;
  t.mock.timers.tick(117000);                          // 3 s left: the 2 s wait fits once, then 1 s is not enough
  waiting = deferred();
  await waiting.promise;
  t.mock.timers.tick(2000);
  await rejected;
  assert.equal(calls, 3, 'the second 500 is refused because 2 s no longer fits in the 1 s that remain');
});

test('404 and other statuses are not retried', async t => {
  for (const status of [404, 400, 403, 501]) {
    let calls = 0;
    const fetchMock = t.mock.method(globalThis, 'fetch', async () => { calls++; return new Response('x', { status }); });
    await assert.rejects(readHistory('ethereum', address), { message: 'History could not be read right now. Try again later.' });
    assert.equal(calls, 1, `status ${status}`);
    fetchMock.mock.restore();
  }
});

test('a page without items is refused, a 600 KB page is accepted (Blockscout 1 MiB bound)', async t => {
  t.mock.method(globalThis, 'fetch', async () => Response.json({ status: '1', result: [] }));
  await assert.rejects(readHistory('ethereum', address), { message: 'History could not be read right now. Try again later.' });
  t.mock.restoreAll();
  const spam = Array.from({ length: 50 }, (_, i) => ({ hash: '0x' + String(i).padStart(64, '0'), note: 'a'.repeat(12000) }));
  const big = JSON.stringify({ items: spam, next_page_params: null });
  assert.ok(big.length > 600000 && big.length < 1024 * 1024);
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; return new Response(big); });
  assert.deepEqual(await readHistory('ethereum', address), [], 'rows that are not transfers of this address are dropped');
  assert.equal(calls, 1 + CHAINS.ethereum.tokens.length);
});

// Measured 2026-12-04: a token-filtered Blockscout query takes 9-15 s on an
// active address, so the generic 15 s per-request bound cut off ordinary reads.
// Proves: every Blockscout history request gets 25 s (below Chrome's 30 s
// extension service-worker fetch rule) or the rest of the two-minute read
// deadline when that is nearer, while other providers keep 15 s. It records
// the value handed to AbortSignal.timeout; it does not wait in real time, so
// it cannot show browser network behaviour.
test('Blockscout requests are bounded by 25 s or the nearer read deadline, others keep 15 s', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  const bounds = [];
  const real = AbortSignal.timeout.bind(AbortSignal);
  t.mock.method(AbortSignal, 'timeout', ms => { bounds.push(ms); return real(ms); });
  t.mock.method(globalThis, 'fetch', async url => url.includes('blockscout') ? Response.json({ items: [] }) : Response.json({ data: [] }));
  assert.deepEqual(await readHistory('ethereum', address), []);
  // Two bounds per request (core.js request() and rpc-transport.js fetchBounded).
  assert.deepEqual(bounds, Array(2 * (1 + CHAINS.ethereum.tokens.length)).fill(25000), 'fake clock stands still: 25 s is nearer than the 120 s deadline');
  bounds.length = 0;
  await readHistory('tron', 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7').catch(() => {});
  assert.ok(bounds.length > 0 && bounds.every(ms => ms === 15000), `tron bounds ${bounds}`);
  bounds.length = 0;
  for (const timeoutMs of [0, -1, 1.5, NaN, '20000', Infinity]) await request('https://example.invalid/x', undefined, { timeoutMs, fetcher: async () => Response.json({ ok: 1 }) });
  assert.deepEqual(bounds, Array(12).fill(15000), 'invalid values keep the default in request() and the transport');
});

// Proves: after a provider wait the per-request bound shrinks to the time left
// in the two-minute read (110 s wait -> 10 s), never past the read deadline.
test('the Blockscout request bound shrinks to the time left after a reset wait', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100_000 });
  const bounds = [], waiting = deferred();
  const real = AbortSignal.timeout.bind(AbortSignal);
  t.mock.method(AbortSignal, 'timeout', ms => { bounds.push(ms); return real(ms); });
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; return calls === 1 ? refusal('110000') : Response.json({ items: [] }); });
  const reading = readHistory('ethereum', address, { onStatus: text => { if (text) waiting.resolve(); } });
  await waiting.promise;
  t.mock.timers.tick(110000);
  assert.deepEqual(await reading, []);
  assert.deepEqual(bounds.slice(0, 2), [25000, 25000], 'first request: 25 s');
  assert.ok(bounds.slice(2).length === 2 * (1 + CHAINS.ethereum.tokens.length) && bounds.slice(2).every(ms => ms === 10000), `after the wait: ${bounds.slice(2)}`);
});
