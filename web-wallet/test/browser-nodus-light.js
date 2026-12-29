// The light store and the Web Lock in a REAL browser (Chromium): the rows of
// plan 12.1 (package L2) that an imitation of IndexedDB cannot prove.
//
// What it proves, with src/nodus/light-store.js over the real IndexedDB:
//   1. restart      rows written (block, record, a clear) are all there after the
//                   page is reloaded, and the lock is read WITHOUT the module
//                   (readStoredLock), without creating a database that was not there
//   2. kill         a write the store reported as complete survives a SIGKILL of
//                   the whole browser: the page writes blocks one after the other,
//                   reports each completed one to this program, the browser is
//                   killed in the middle, the same profile is opened again and
//                   EVERY reported block is there whole (plan U14, M5b)
//   3. clear        after clearRecords(n) and a kill, the records are all marked
//                   cleared and the number is n — the two are one transaction
//   4. two tabs     the Web Lock named like light.js's lets exactly one tab hold
//                   it and a second one that waits gets it when the first goes
//   5. kill in the clear  the browser killed at several moments of one large
//                   clearRecords: all records and the number are old, or all are
//                   new, never a mix; one kill at least must hit the open clear;
//                   the first round waits for its clear and reads its state back
//                   after a kill (all marked, the number written)
//   6. two tabs through Light   the SHIPPED module (src/nodus/light.js,
//                   light-module.js, light.wasm) in two tabs over the real Web
//                   Lock, BroadcastChannel and IndexedDB: holder and reader; a
//                   'locked' message reaches both and mayDialLearned() is false in
//                   both; when the holder closes the reader becomes the holder and
//                   still knows the lock. Its entry nodes are addresses the module
//                   refuses to dial, so nothing leaves the machine.
//   (readStoredLock creates no database: step 0, by indexedDB.databases())
// How it could pass falsely: an orderly shutdown instead of a kill (the kill is
// SIGKILL of every process of the profile, found by --user-data-dir); a machine
// that does not lose its page cache cannot show a lost write even if the
// transaction was not durable (the store asks for strict durability, the
// browser may refuse it); a loop that stopped before the kill (the program
// requires 5 reported blocks first).
// Needs Chromium (CHROMIUM_PATH, otherwise Playwright's own) and Playwright
// (devDependency of web-wallet). No compile flag, no network beyond a local
// server on 127.0.0.1:4197 (one page, light-store.js, and for step 6 light.js,
// light-module.js and light.wasm: build them first, scripts/build-nodus-light-wasm.sh).
// Leaves behind: a temporary profile folder, removed at the end.
import assert from 'node:assert/strict';
import http from 'node:http';
import cp from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright';

const PORT = 4197;
const CHAIN = 'ef'.repeat(32);
const store = readFileSync(new URL('../src/nodus/light-store.js', import.meta.url));
// light.js with its module (the SHIPPED build: src/nodus/light-module.js and
// light.wasm) for the test of two tabs through Light itself
const SERVED = { 'light.js': 'text/javascript', 'light-store.js': 'text/javascript', 'light-module.js': 'text/javascript', 'light.wasm': 'application/wasm' };
const server = http.createServer((req, res) => {
  if (req.url === '/light-store.js') { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end(store); return; }
  const served = /^\/src\/nodus\/([a-z.-]+)$/.exec(req.url ?? '');
  if (served && SERVED[served[1]]) {
    res.writeHead(200, { 'content-type': SERVED[served[1]] });
    res.end(readFileSync(new URL(`../src/nodus/${served[1]}`, import.meta.url)));
    return;
  }
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end('<!doctype html><title>light store</title>');
});
await new Promise(ok => server.listen(PORT, '127.0.0.1', ok));
const origin = `http://127.0.0.1:${PORT}`;
const profile = mkdtempSync(join(tmpdir(), 'nodus-light-'));
const launch = () => chromium.launchPersistentContext(profile, { headless: true, executablePath: process.env.CHROMIUM_PATH || undefined });
const killBrowser = () => {
  for (const line of cp.execFileSync('ps', ['-eo', 'pid=,args=']).toString().split('\n')) {
    if (line.includes(`--user-data-dir=${profile}`)) { try { process.kill(Number(line.trim().split(/\s+/)[0]), 'SIGKILL'); } catch { /* gone */ } }
  }
};
const reopen = async () => {
  killBrowser();
  await new Promise(ok => setTimeout(ok, 400));
  for (const f of ['SingletonLock', 'SingletonCookie', 'SingletonSocket']) rmSync(join(profile, f), { force: true });
  return launch();
};
const page = async context => { const p = await context.newPage(); await p.goto(`${origin}/`); return p; };
const inPage = (p, fn, arg) => p.evaluate(fn, arg);

let context;
try {
  context = await launch();
  let p = await page(context);

  // 0. no database is created by reading the lock
  const absent = await inPage(p, async chain => {
    const { readStoredLock } = await import('/light-store.js');
    const before = (await indexedDB.databases()).length;
    const lock = await readStoredLock({ chainId: chain });
    return { lock, created: (await indexedDB.databases()).length - before };
  }, CHAIN);
  assert.deepEqual(absent, { lock: { total: 0, uncleared: 0 }, created: 0 });

  // 1. restart
  await inPage(p, async chain => {
    const { openLightStore } = await import('/light-store.js');
    const s = await openLightStore({ chainId: chain, saved: true, buildClearNumber: 4 });
    await s.putBlock(10, new Uint8Array(1000).fill(1));
    await s.putRecord(1, new Uint8Array(50).fill(2));
    await s.putList('node-book', { a: 1 });
    s.close();
  }, CHAIN);
  p = await page(context);
  const afterReload = await inPage(p, async chain => {
    const { openLightStore, readStoredLock } = await import('/light-store.js');
    const lock = await readStoredLock({ chainId: chain });
    const s = await openLightStore({ chainId: chain, saved: true, buildClearNumber: 4 });
    const rows = await s.load();
    const list = await s.getList('node-book');
    s.close();
    return { lock, blocks: rows.blocks.map(b => [b.height, b.bytes.length]), records: rows.records.length, number: rows.clearNumber, list };
  }, CHAIN);
  assert.deepEqual(afterReload, { lock: { total: 1, uncleared: 1 }, blocks: [[10, 1000]], records: 1, number: 4, list: { a: 1 } });

  // 3. clear, then kill
  await inPage(p, async chain => {
    const { openLightStore } = await import('/light-store.js');
    const s = await openLightStore({ chainId: chain, saved: true, buildClearNumber: 4 });
    await s.putRecord(2, new Uint8Array(10));
    await s.clearRecords(9);
    s.close();
  }, CHAIN);
  context = await reopen();
  p = await page(context);
  const cleared = await inPage(p, async chain => {
    const { openLightStore } = await import('/light-store.js');
    const s = await openLightStore({ chainId: chain, saved: true, buildClearNumber: 4 });
    const lock = await s.readLock();
    const number = (await s.load()).clearNumber;
    s.close();
    return { lock, number };
  }, CHAIN);
  assert.deepEqual(cleared, { lock: { total: 2, uncleared: 0 }, number: 9 });

  // 2. kill in the middle of a run of writes
  let reported = 0;
  await p.exposeFunction('reportDone', h => { reported = h; });
  inPage(p, async chain => {
    const { openLightStore } = await import('/light-store.js');
    const s = await openLightStore({ chainId: chain, saved: true, buildClearNumber: 4 });
    for (let h = 100; h < 100000; h++) { await s.putBlock(h, new Uint8Array(300000).fill(h & 0xff)); await window.reportDone(h); }
  }, CHAIN).catch(() => {});                       // it ends with the kill
  for (let i = 0; i < 200 && reported < 104; i++) await new Promise(ok => setTimeout(ok, 50));
  assert.ok(reported >= 104, 'the writes did not run: nothing to test');
  const lastReported = reported;
  context = await reopen();
  p = await page(context);
  const survived = await inPage(p, async chain => {
    const { openLightStore } = await import('/light-store.js');
    const s = await openLightStore({ chainId: chain, saved: true, buildClearNumber: 4 });
    const rows = (await s.load()).blocks.filter(b => b.height >= 100);
    s.close();
    return rows.map(b => ({ h: b.height, whole: b.bytes.length === 300000 && b.bytes.every(x => x === (b.height & 0xff)) }));
  }, CHAIN);
  const have = new Map(survived.map(r => [r.h, r.whole]));
  for (let h = 100; h <= lastReported; h++) assert.equal(have.get(h), true, `block ${h} was reported complete and must be there whole`);

  // 4. two tabs and the Web Lock
  const first = await page(context);
  const second = await page(context);
  const lockName = `nodus.light.${CHAIN}`;
  const got1 = await inPage(first, name => new Promise(resolve => {
    navigator.locks.request(name, { ifAvailable: true }, lock => { resolve(!!lock); return lock ? new Promise(r => { window.releaseLight = r; }) : undefined; });
  }), lockName);
  const got2 = await inPage(second, name => new Promise(resolve => {
    navigator.locks.request(name, { ifAvailable: true }, lock => { resolve(!!lock); });
  }), lockName);
  assert.equal(got1, true);
  assert.equal(got2, false, 'a second tab does not get the lock while the first holds it');
  const waiting = inPage(second, name => new Promise(resolve => { navigator.locks.request(name, () => { resolve(true); }); }), lockName);
  await inPage(first, () => { window.releaseLight(); });
  assert.equal(await waiting, true, 'it gets it when the first one goes');
  // 5. a kill DURING clearRecords: the old state or the new one, never a mark
  // without the number (plan 4.4 "one write"; the records and the number are one
  // transaction). Each round has its own database of RECORDS rows. The first
  // round measures how long a whole clear takes here; the others kill the
  // browser at a fraction of that time. Every state must be all-old or all-new,
  // and at least one round must have been killed before the clear was complete
  // (otherwise this section proved nothing, and it fails).
  const RECORDS = 6000;
  const outcomes = { old: 0, next: 0 };
  const fill = (w, chain) => inPage(w, async ([chainId, count]) => {
    const { openLightStore, lightDatabaseName } = await import('/light-store.js');
    (await openLightStore({ chainId, saved: true, buildClearNumber: 4 })).close();
    // all rows in one transaction: one putRecord each would take minutes
    const db = await new Promise((ok, no) => { const r = indexedDB.open(lightDatabaseName(chainId)); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
    const tx = db.transaction(['records'], 'readwrite');
    for (let seq = 1; seq <= count; seq++) tx.objectStore('records').put({ seq, cleared: false, bytes: new Uint8Array(2000).fill(seq & 0xff) }, seq);
    await new Promise((ok, no) => { tx.oncomplete = ok; tx.onabort = () => no(tx.error); });
    db.close();
  }, [chain, RECORDS]);
  const chainOf = round => (round + 16).toString(16).repeat(32);
  let whole = 0;
  {
    const w = await page(context);
    await fill(w, chainOf(0));
    whole = await inPage(w, async chainId => {
      const { openLightStore } = await import('/light-store.js');
      const s = await openLightStore({ chainId, saved: true, buildClearNumber: 4 });
      const t = performance.now();
      await s.clearRecords(7);
      const ms = performance.now() - t;
      s.close();
      return ms;
    }, chainOf(0));
    // the first round reads its state back too, after a kill: a clear that never
    // worked (or never survived) would otherwise show as "old" in every round
    context = await reopen();
    const back = await page(context);
    const state = await inPage(back, async chainId => {
      const { openLightStore } = await import('/light-store.js');
      const s = await openLightStore({ chainId, saved: true, buildClearNumber: 4 });
      const lock = await s.readLock();
      const rows = await s.load();
      s.close();
      return { lock, number: rows.clearNumber };
    }, chainOf(0));
    assert.deepEqual(state, { lock: { total: RECORDS, uncleared: 0 }, number: 7 }, 'the clear that was waited for: all marked, the number written, after a kill');
  }
  for (const [at, part] of [0.05, 0.25, 0.5, 0.75, 0.95, 2].entries()) {
    const chain = chainOf(at + 1);
    const w = await page(context);
    await fill(w, chain);
    // start the clear and do NOT wait for it
    await inPage(w, async chainId => {
      const { openLightStore } = await import('/light-store.js');
      const s = await openLightStore({ chainId, saved: true, buildClearNumber: 4 });
      window.clearing = s.clearRecords(7).catch(() => {});
    }, chain);
    await new Promise(ok => setTimeout(ok, part * whole));
    context = await reopen();
    const back = await page(context);
    const state = await inPage(back, async chainId => {
      const { openLightStore } = await import('/light-store.js');
      const s = await openLightStore({ chainId, saved: true, buildClearNumber: 4 });
      const lock = await s.readLock();
      const number = (await s.load()).clearNumber;
      s.close();
      return { lock, number };
    }, chain);
    const isOld = state.lock.uncleared === RECORDS && state.number === 4;
    const isNew = state.lock.total === RECORDS && state.lock.uncleared === 0 && state.number === 7;
    assert.ok(isOld || isNew, `kill at ${part} of ${whole.toFixed(0)} ms: neither all-old nor all-new: ${JSON.stringify(state)}`);
    outcomes[isNew ? 'next' : 'old'] += 1;
  }
  assert.ok(outcomes.old > 0, `every kill came after the clear was complete (${whole.toFixed(0)} ms): nothing was proved`);
  // 6. two tabs through LIGHT itself (the shipped module, the real Web Lock, the
  // real BroadcastChannel, the real IndexedDB). The entry nodes are addresses the
  // module refuses to dial (test-net, not public), so nothing leaves the machine:
  // no starting block, which is all this needs. The first tab is the holder, the
  // second a reader; a 'locked' message reaches both and mayDialLearned() is false
  // in both; when the holder closes, the reader becomes the holder and still
  // knows the lock.
  {
    const chainId = '5a'.repeat(32);
    const open = `async () => {
      const { Light } = await import('/src/nodus/light.js');
      const entries = [1, 2, 3].map(n => ({ label: 'e' + n, host: '203.0.113.' + n, port: 443, pin: n.toString(16).padStart(2, '0').repeat(64) }));
      const light = new Light({ chainId: '${chainId}', entries, build: { clearNumber: 1, examinedHeight: 0 }, saved: true });
      const status = await light.open();
      window.__light = light;
      return { role: status.role, state: status.state };
    }`;
    context = await reopen();
    const one = await page(context);
    const two = await page(context);
    const a = await inPage(one, `(${open})()`);
    const b = await inPage(two, `(${open})()`);
    assert.equal(a.role, 'holder');
    assert.equal(b.role, 'reader');
    const third = await page(context);
    await inPage(third, name => { const c = new BroadcastChannel(name); c.postMessage({ type: 'locked' }); }, `nodus.light.${chainId}`);
    for (const p of [one, two]) {
      let locked = false;
      for (let i = 0; i < 100 && !locked; i++) { locked = await inPage(p, () => window.__light.status().locked); if (!locked) await new Promise(ok => setTimeout(ok, 50)); }
      assert.equal(locked, true, 'the message reached the tab');
      assert.equal(await inPage(p, () => window.__light.mayDialLearned()), false);
    }
    await inPage(one, () => window.__light.close());
    let role = 'reader';
    for (let i = 0; i < 100 && role !== 'holder'; i++) { role = await inPage(two, () => window.__light.status().role); if (role !== 'holder') await new Promise(ok => setTimeout(ok, 50)); }
    assert.equal(role, 'holder', 'the waiting tab gets the lock when the first one goes');
    assert.equal(await inPage(two, () => window.__light.status().locked), true, 'and keeps the lock it knew');
    await inPage(two, () => window.__light.close());
  }
  console.log('browser-nodus-light: ok (restart, clear, kill after', lastReported - 99, 'reported blocks, two tabs, kill during clear:', JSON.stringify(outcomes), `of a clear of ${whole.toFixed(0)} ms, two tabs through Light)`);
} finally {
  try { await context?.close(); } catch { /* killed */ }
  killBrowser();
  server.close();
  rmSync(profile, { recursive: true, force: true });
}
