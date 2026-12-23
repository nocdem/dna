// Nodus Connect's own module against ONE running node, over Caddy and wss:
// the part of plan T10 no other test runs ("browser tests run against a local
// node", docs/plans/approved/2026-12-22-new-dht-kademlia.md 8 "Tests", T10).
//
// What it proves: the SHIPPED module (src/nodus/send.js + send.wasm, the nc_*
// exports of connect/nc_wasm.c) driven through src/connect/core.js in a
// Chromium page, with TWO generated identities (A and B; a random 24-word
// phrase each, per run; no phrase of anyone), stores and reads Connect's
// records on the new DHT of the node over the wss setup
// browser-nodus-caddy.js already uses. Every record is asserted from the
// OTHER identity's side, or by a second read:
//   1. first profile: A creates it (profileUpdate with firstOk; status
//      "published", created), B reads it (profileGet: found, the text);
//      B creates its own, A reads it (the later steps need each other's
//      verified profile);
//   2. a profile change: A edits two fields (version goes up), B reads the
//      new text;
//   3. request, request box, acceptance: A sends a request to B (the salt it
//      returns), B's box (requestsFetch) holds it with that salt, B accepts
//      with the same salt, A's box holds the acceptance of B;
//   4. salt agreement: A reconciles its salt for B (an empty read publishes
//      it), B reads it (saltGet: found, the same salt), B reconciles and has
//      nothing to write;
//   5. contact list: A stores it with B in it, reads it back (own list, a
//      second read), extends it by one more fingerprint, reads it again: both
//      are in it and B's salt is kept;
//   6. messages of a day: A sends one to B, B reads the day (the text and the
//      sender's time); B answers, A reads it; a read with another salt finds
//      nothing;
//   7. acknowledgement: B publishes it for A's message, A reads the same
//      value (ackGet);
//   8. a group day with entries of two writers: a group the test creates, its
//      key given to both identities by the test itself; A and B each send one
//      message into the SAME day bucket (an OPEN key, one entry per writer);
//      both read the bucket: two entries, both messages, each from its writer;
//   9. a withdrawal: A withdraws its request in B's box; B's box then holds no
//      request of A and counts it as cancelled;
//  10. an identity without a chain name writes no group record: the head of
//      the group, a well-formed signed one, is answered "no_name" and nothing
//      is stored (the group head read afterwards, by A and by B, is "empty").
//      The plan leaves open what an owner without a name does (nc_wasm.c
//      group_end_ok): that this answers "no_name" is what the module does
//      today, not a plan word;
//  11. an address nobody wrote is "empty": a profile of a random fingerprint.
//
// What it does NOT show (stated, not assumed):
//   - Head, key packet and record of a group are NOT shown stored and read:
//     they have no end and need a chain name (step 10), and a test identity
//     has none. The day bucket (step 8) is the group part that works without
//     one. Nothing here sets `ownSet({ named: true })`: a name the chain does
//     not hold would be a claim the module's writes would then sign.
//   - It does not show the extension's service worker or the wallet's own
//     page: the page context only (as browser-nodus-caddy.js).
//   - The node answers one client; the replication to other nodes is
//     tests/test_kad_store_fetch.sh's (it reads the nodes' files).
//   - "empty" (step 11 and the wrong-salt read) means "enough nodes looked
//     and none had it" only on a whole cluster of seven: with fewer than five
//     usable answers the module answers "unreadable", and this test FAILS
//     (that is not "empty").
//   - Directions of the records (who writes, who reads) are those of
//     connect/nc_outbox.c (nc_addr_outbox, nc_addr_ack: the sender writes the
//     outbox, the recipient writes the acknowledgement) and nc_requests.c.
//
// Runs about 2 to 5 minutes (about fifty module calls, each one to three
// round trips; the module's own waits apply, a store 20 s and a read 30 s at
// most). Not a raised time-out anywhere: an answer that does not come FAILS.
//
// Requires: a built module (src/nodus/send.js, send.wasm; scripts/
// build-nodus-send-wasm.sh), Chromium (Playwright), `caddy` on PATH, and a
// RUNNING localhost node of a whole seven-node cluster on a version-3 chain
// whose WebSocket entry is on 127.0.0.1:NODUS_TEST_WS_PORT. Environment (all
// required), the same as browser-nodus-caddy.js:
//   NODUS_TEST_WS_PORT   the node's ws_port
//   NODUS_TEST_NODE_FP   the node's identity/nodus.fp (128 hex), or
//   NODUS_TEST_NODE_FP_FILE   the file holding it
//   NODUS_TEST_CHAIN_ID  the chain id (64 hex), or NODUS_TEST_CHAIN_ID_FILE
// Optional: CADDY_TEST_PORT (default 4443), TEST_PAGE_PORT (default 4192),
// CHROMIUM_PATH. Exit 0 = passed, 1 = failed, 2 = NOT RUN (a missing
// prerequisite is missing coverage, never a pass).
// Leaves behind: records of the two generated identities on the cluster
// (profiles, request-box entries, contact list, salt packet, a day of
// messages, an acknowledgement and a group day; each ends within 7 to 30 days
// of the cluster's life, the withdrawn request is an empty entry); the
// identities exist only in this process. Caddy and the page server are
// killed; temp dirs removed. Fixed local ports 4443 / 4192 (a busy port
// fails, never reused).
// How it can lie: one node answers the page, so a read that the node
// satisfies from its own file proves the node's answer, not the replication
// (test_kad_store_fetch.sh); "published" is the module's word for a store the
// node reported STORED and every read is a second, separate call; the group
// day's two writers share a group key the test gave them, as a real group's
// members get it from the owner's key packet (not shown here, see above); a
// 24-word phrase generated per run is not a funded or named identity, so
// nothing here touches the wallet's money or a chain name.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, extname, normalize, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { chromium } from 'playwright';
import { Mnemonic } from 'ethers';

const need = name => process.env[name] || null;
const fromFile = (v, f) => v || (need(f) && readFileSync(need(f), 'utf8').trim());
const wsPort = need('NODUS_TEST_WS_PORT');
const nodeFp = fromFile(need('NODUS_TEST_NODE_FP'), 'NODUS_TEST_NODE_FP_FILE');
const chainId = fromFile(need('NODUS_TEST_CHAIN_ID'), 'NODUS_TEST_CHAIN_ID_FILE');
if (!wsPort || !/^[0-9a-f]{128}$/.test(nodeFp || '') || !/^[0-9a-f]{64}$/.test(chainId || '')) {
  console.log('NOT RUN: set NODUS_TEST_WS_PORT, NODUS_TEST_NODE_FP[_FILE] (128 hex) and NODUS_TEST_CHAIN_ID[_FILE] (64 hex) for a running localhost node on a version-3 chain.');
  process.exit(2);
}
const caddyPort = Number(process.env.CADDY_TEST_PORT || 4443);
const pagePort = Number(process.env.TEST_PAGE_PORT || 4192);
const here = new URL('.', import.meta.url).pathname;
const srcRoot = resolve(here, '../src');
for (const f of ['nodus/send.js', 'nodus/send.wasm', 'nodus/send-module.js', 'connect/core.js']) {
  if (!existsSync(join(srcRoot, f))) { console.log(`NOT RUN: ${f} is missing (build the module: scripts/build-nodus-send-wasm.sh).`); process.exit(2); }
}

const MIME = { '.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm', '.html': 'text/html' };
// One page per identity: its own module (its own wasm instance and session)
// and its own Messages core. The core runs on the module through the minimal
// client object browser-connect-state.js uses (one serial queue for connect /
// connectLocal, connectSync direct — the members core.js reads), the session
// being opened the way browser-nodus-caddy.js opens it (identify, then
// connectNetwork). Arguments of the shape { __hex } cross as Uint8Array.
const page = `<!doctype html><meta charset=utf-8><body><script type=module>
import { createNodusSendModule } from '/nodus/send-module.js';
import { createNodusConnectCore } from '/connect/core.js';
const fromHex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const revive = v => v && typeof v === 'object' && typeof v.__hex === 'string' ? fromHex(v.__hex)
  : v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, revive(x)]))
  : v;
let core = null;
window.up = async (network, seedHex, wordsText) => {
  const mod = await createNodusSendModule(network, { startIndex: 0 });
  const { fingerprint } = await mod.identify({ seed: fromHex(seedHex) });
  await mod.connectNetwork();
  let queue = Promise.resolve();
  const serial = run => { const p = queue.then(() => mod.connect(run)); queue = p.catch(() => {}); return p; };
  core = createNodusConnectCore({ nodus: { localConnectable: true, fingerprint, connect: serial, connectLocal: serial, connectSync: run => mod.connectSync(run) } });
  const unlocked = await core.unlock({ words: new TextEncoder().encode(wordsText), fresh: true });
  if (unlocked.fingerprint !== fingerprint) throw new Error('the core derived another address than the module');
  return fingerprint;
};
window.run = async (method, args) => await core[method](...args.map(revive));
window.ready = true;
</script>`;

const staticServer = createServer((req, res) => {
  const path = new URL(req.url, 'http://x').pathname;
  if (path === '/') { res.writeHead(200, { 'content-type': 'text/html' }); res.end(page); return; }
  const file = normalize(join(srcRoot, path));
  if (!file.startsWith(srcRoot) || !existsSync(file)) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { 'content-type': MIME[extname(file)] || 'application/octet-stream' });
  res.end(readFileSync(file));
});

const work = mkdtempSync(join(tmpdir(), 'nodus-connect-node-'));
let caddy = null, browser = null, failed = false;
const step = text => console.log(`[ok] ${text}`);
try {
  await new Promise((ok, no) => { staticServer.once('error', no); staticServer.listen(pagePort, '127.0.0.1', ok); });
  caddy = spawn('caddy', ['run', '--config', join(here, 'nodus-caddy.Caddyfile'), '--adapter', 'caddyfile'], {
    env: { ...process.env, CADDY_TEST_PORT: String(caddyPort), CADDY_TEST_WS_PORT: String(wsPort),
           XDG_DATA_HOME: join(work, 'data'), XDG_CONFIG_HOME: join(work, 'config') },
    stdio: 'pipe' });
  let caddyOut = '';
  caddy.stderr.on('data', d => { caddyOut += d; });
  caddy.on('exit', code => { if (code) caddyOut += `\n[caddy exited ${code}]`; });
  await delay(2500);   // Caddy readiness: the page load below fails closed if it is not up
  // A port another proxy holds: Caddy exits, and the page would talk to that one.
  assert.equal(caddy.exitCode, null, `caddy did not stay up: ${caddyOut.slice(-400)}`);

  browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH || undefined });
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const open = async () => {
    const tab = await context.newPage();
    tab.setDefaultTimeout(60000);   // page load and the ready flag only; a module call has the module's own waits
    await tab.goto(`http://127.0.0.1:${pagePort}/`);
    await tab.waitForFunction(() => window.ready === true);
    return tab;
  };
  const tabA = await open(), tabB = await open();
  const network = { chainId, scheme: 'wss', endpoints: [{ host: '127.0.0.1', port: caddyPort }], pins: [nodeFp] };

  // Two generated identities, a fresh random phrase each.
  const { nodusSigningSeed } = await import('../src/nodus/derive.js');
  const { normalizePhrase } = await import('../src/recovery.js');
  const phraseA = normalizePhrase(Mnemonic.entropyToPhrase(randomBytes(32)));
  const phraseB = normalizePhrase(Mnemonic.entropyToPhrase(randomBytes(32)));
  assert.notEqual(phraseA, phraseB);
  const seedHex = phrase => Buffer.from(nodusSigningSeed(phrase)).toString('hex');
  const A = (method, ...args) => tabA.evaluate(([m, a]) => window.run(m, a), [method, args]);
  const B = (method, ...args) => tabB.evaluate(([m, a]) => window.run(m, a), [method, args]);
  const fpA = await tabA.evaluate(([n, s, w]) => window.up(n, s, w), [network, seedHex(phraseA), phraseA]);
  const fpB = await tabB.evaluate(([n, s, w]) => window.up(n, s, w), [network, seedHex(phraseB), phraseB]);
  assert.match(fpA, /^[0-9a-f]{128}$/); assert.match(fpB, /^[0-9a-f]{128}$/); assert.notEqual(fpA, fpB);
  step(`two identities unlocked through Caddy: ${fpA.slice(0, 12)}… and ${fpB.slice(0, 12)}…`);

  // 1. first profile, created and read from the other side
  const created = await A('profileUpdate', { bio: 'first bio of A' }, { firstOk: true });
  assert.equal(created.status, 'published', `A's first profile: ${JSON.stringify(created)}`);
  assert.equal(created.created, true);
  const seenFirst = await B('profileGet', fpA);
  assert.equal(seenFirst.outcome, 'found', `B reads A's profile: ${JSON.stringify(seenFirst)}`);
  assert.equal(seenFirst.profile.fingerprint, fpA);
  assert.equal(seenFirst.profile.bio, 'first bio of A');
  const createdB = await B('profileUpdate', { bio: 'first bio of B' }, { firstOk: true });
  assert.equal(createdB.status, 'published', `B's first profile: ${JSON.stringify(createdB)}`);
  const seenB = await A('profileGet', fpB);
  assert.equal(seenB.outcome, 'found');
  assert.equal(seenB.profile.bio, 'first bio of B');
  step('1 first profile: created by A, read by B (and the same for B and A)');

  // 2. a profile change
  const changed = await A('profileUpdate', { bio: 'second bio of A', location: 'a test town' });
  assert.equal(changed.status, 'published', `A's change: ${JSON.stringify(changed)}`);
  assert.equal(changed.created, false);
  assert.ok(Number(changed.version) > Number(created.version), `version ${created.version} -> ${changed.version}`);
  const seenChanged = await B('profileGet', fpA);
  assert.equal(seenChanged.outcome, 'found');
  assert.equal(seenChanged.profile.bio, 'second bio of A');
  assert.equal(seenChanged.profile.location, 'a test town');
  step(`2 profile change: version ${created.version} -> ${changed.version}, read by B`);

  // 3. request, request box, acceptance
  const sent = await A('requestSend', fpB, 'hello from A');
  assert.match(sent.salt, /^[0-9a-f]{64}$/);
  const boxB = await B('requestsFetch');
  assert.equal(boxB.outcome, 'found', `B's box: ${JSON.stringify(boxB)}`);
  const req = boxB.requests.find(r => r.sender === fpA);
  assert.ok(req, 'B finds the request of A in its box');
  assert.equal(req.message, 'hello from A');
  assert.equal(req.salt, sent.salt);
  assert.equal(req.acceptance, false);
  await B('requestAccept', fpA, sent.salt);
  const boxA = await A('requestsFetch');
  assert.equal(boxA.outcome, 'found', `A's box: ${JSON.stringify(boxA)}`);
  const acc = boxA.requests.find(r => r.sender === fpB);
  assert.ok(acc, 'A finds the answer of B in its box');
  assert.equal(acc.acceptance, true);
  assert.equal(acc.salt, sent.salt);
  const S = sent.salt;
  step('3 request: sent by A, in B\'s box with its salt, accepted by B, the acceptance in A\'s box');

  // 4. salt agreement
  const rec = await A('saltReconcile', fpB, S);
  assert.equal(rec.status, 'published', `A reconciles: ${JSON.stringify(rec)}`);
  assert.equal(rec.salt, S);
  const seenSalt = await B('saltGet', fpA);
  assert.equal(seenSalt.found, true, `B reads the salt: ${JSON.stringify(seenSalt)}`);
  assert.equal(seenSalt.salt, S);
  const recB = await B('saltReconcile', fpA, S);
  assert.equal(recB.status, 'nothing_to_write', `B reconciles: ${JSON.stringify(recB)}`);
  assert.equal(recB.salt, S);
  step('4 salt agreement: published by A, read by B, B has nothing to write');

  // 5. contact list: stored, read, extended
  const listed = await A('contactsAdd', [{ fp: fpB, salt: S }], { firstOk: true });
  assert.equal(listed.status, 'published', `A's list: ${JSON.stringify(listed)}`);
  assert.equal(listed.created, true);
  const list1 = await A('contactsGet');
  assert.equal(list1.outcome, 'found', `A reads its list: ${JSON.stringify(list1)}`);
  assert.deepEqual(list1.contacts.map(c => c.fp), [fpB]);
  assert.equal(list1.contacts[0].salt, S);
  const fpMore = randomBytes(64).toString('hex');
  const extended = await A('contactsAdd', [{ fp: fpMore }]);
  assert.equal(extended.status, 'published', `A extends its list: ${JSON.stringify(extended)}`);
  assert.equal(Number(extended.countBefore), 1);
  assert.equal(Number(extended.countAfter), 2);
  const list2 = await A('contactsGet');
  assert.equal(list2.outcome, 'found');
  assert.deepEqual(list2.contacts.map(c => c.fp).sort(), [fpB, fpMore].sort());
  assert.equal(list2.contacts.find(c => c.fp === fpB).salt, S, 'the salt of B is kept by the extension');
  step('5 contact list: stored with B, read, extended by one, read again (2 entries, the salt kept)');

  // 6. messages of a day, both ways; another salt finds nothing
  const tsA = Math.floor(Date.now() / 1000);
  const pub = await A('outboxPublish', fpB, S, [{ seq: '1', ts: String(tsA), text: 'hello B, from A' }]);
  const day = pub.day;               // the day it was published under, also when midnight passes meanwhile
  assert.match(day, /^[0-9]+$/);
  const inbox = await B('outboxFetchDay', fpA, S, day);
  assert.equal(inbox.outcome, 'found', `B reads the day: ${JSON.stringify(inbox)}`);
  assert.equal(inbox.messages.length, 1);
  assert.equal(inbox.messages[0].text, 'hello B, from A');
  assert.equal(String(inbox.messages[0].senderTs), String(tsA));
  const tsB = tsA + 1;
  const pubB = await B('outboxPublish', fpA, S, [{ seq: '1', ts: String(tsB), text: 'hello A, from B' }]);
  const inboxA = await A('outboxFetchDay', fpB, S, pubB.day);
  assert.equal(inboxA.outcome, 'found');
  assert.equal(inboxA.messages[0].text, 'hello A, from B');
  const wrongSalt = randomBytes(32).toString('hex');
  const none = await B('outboxFetchDay', fpA, wrongSalt, day);
  assert.equal(none.outcome, 'empty', `a read with another salt: ${JSON.stringify(none)}`);
  step(`6 messages of day ${day}: A to B and B to A read from the other side; another salt reads "empty"`);

  // 7. acknowledgement
  await B('ackPublish', fpA, S, String(tsA));
  const ack = await A('ackGet', fpB, S);
  assert.equal(ack.outcome, 'found', `A reads the acknowledgement: ${JSON.stringify(ack)}`);
  assert.equal(String(ack.ack_ts), String(tsA));
  step('7 acknowledgement: published by B, read by A with the same time');

  // 8. a group day with entries of two writers
  const g = await A('groupRandom');
  const gsalt = await A('groupSalt', g.group_id, g.group_key, '1');
  assert.equal(await B('groupSalt', g.group_id, g.group_key, '1'), gsalt, 'both derive the same day-bucket salt');
  const tsMs = String(Date.now());
  const mA = await A('groupMsgNew', { key: g.group_key, gid: g.group_id, v: '1', ts: tsMs, text: 'group message of A' });
  const mB = await B('groupMsgNew', { key: g.group_key, gid: g.group_id, v: '1', ts: tsMs, text: 'group message of B' });
  assert.equal(mA.day, mB.day);
  const sendA = await A('groupBucketSend', { gid: g.group_id, salt: gsalt, v: '1', day: mA.day, items: [mA.item] });
  assert.equal(sendA.status, 'published', `A's bucket: ${JSON.stringify(sendA)}`);
  const sendB = await B('groupBucketSend', { gid: g.group_id, salt: gsalt, v: '1', day: mB.day, items: [mB.item] });
  assert.equal(sendB.status, 'published', `B's bucket: ${JSON.stringify(sendB)}`);
  for (const [who, run] of [['A', A], ['B', B]]) {
    const got = await run('groupBucketFetch', { gid: g.group_id, salt: gsalt, v: '1', day: mA.day, key: g.group_key });
    assert.equal(got.outcome, 'found', `${who} reads the group day: ${JSON.stringify(got)}`);
    assert.equal(got.buckets.length, 2, `${who} sees two writers' entries`);
    const byOwner = Object.fromEntries(got.buckets.map(b => [b.owner, b]));
    assert.deepEqual(Object.keys(byOwner).sort(), [fpA, fpB].sort());
    for (const [owner, text] of [[fpA, 'group message of A'], [fpB, 'group message of B']]) {
      const b = byOwner[owner];
      assert.equal(b.status, 'ok', `${who}: the entry of ${owner.slice(0, 8)}…: ${JSON.stringify(b)}`);
      assert.deepEqual(b.messages.map(m => [m.status, m.text]), [['ok', text]]);
    }
  }
  step(`8 group day ${mA.day}: one entry from each of two writers, both read by both`);

  // 9. a withdrawal
  await A('requestCancel', fpB);
  const boxAfter = await B('requestsFetch');
  assert.equal(boxAfter.outcome, 'found', `B's box after the withdrawal: ${JSON.stringify(boxAfter)}`);
  assert.equal(boxAfter.requests.find(r => r.sender === fpA), undefined, 'the withdrawn request is gone');
  assert.ok(Number(boxAfter.dropped.cancelled) >= 1, `cancelled entries counted: ${JSON.stringify(boxAfter.dropped)}`);
  step('9 withdrawal: A withdrew its request, B\'s box has none of A and counts it cancelled');

  // 10. no chain name: no group record
  const headNew = await A('groupHeadNew', { gid: g.group_id, v: '1', digest: 'ab'.repeat(64), issued: tsMs });
  const put = await A('groupPut', { purpose: 'head', gid: g.group_id, secret: g.addr_secret, x: '0', value: { __hex: headNew.head } });
  assert.equal(put.status, 'no_name', `a group head without a chain name: ${JSON.stringify(put)}`);
  for (const [who, run] of [['A', A], ['B', B]]) {
    const head = await run('groupGet', { purpose: 'head', gid: g.group_id, secret: g.addr_secret, x: '0', owner: fpA });
    assert.equal(head.outcome, 'empty', `${who} reads the head after the refused write: ${JSON.stringify(head)}`);
  }
  step('10 no chain name: the group head is answered "no_name", nothing stored (the head reads "empty")');

  // 11. an address nobody wrote
  const nobody = randomBytes(64).toString('hex');
  const nothing = await A('profileGet', nobody);
  assert.equal(nothing.outcome, 'empty', `the profile of a fingerprint nobody wrote: ${JSON.stringify(nothing)}`);
  step('11 an address nobody wrote reads "empty" (a whole cluster answered)');

  console.log('PASS browser-connect-node (page context only; one node; no chain name, so no group head, key packet or record)');
} catch (error) {
  failed = true;
  console.error('FAIL browser-connect-node:', error && error.stack || error);
} finally {
  if (browser) await browser.close().catch(() => {});
  if (caddy) caddy.kill('SIGKILL');
  staticServer.close();
  rmSync(work, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
