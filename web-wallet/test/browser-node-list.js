// H1 of docs/plans/approved/2026-12-29-wallet-node-list.md (section 12 row H1, 12.1 rows H1 and W2 "left for this network"):
// the three surfaces (web wallet, extension, Connect) in a browser against a real seven-node network with a storage node outside
// the validators. NOT run by itself: nodus/tests/integration/stagef/tests/test_wallet_node_list.sh brings the network, the
// Caddy entries, the wallet copy and the levers (NL_ENV_FILE, NL_CTL, NL_COPY), then calls
//     node test/browser-node-list.js <part>          (from the copy's web-wallet/ folder)
// for each part. Each part is callable alone and prints one result line "PART <x>: PASS|FAIL|NOT COVERED ...".
//
// EXIT: 0 passed, 1 failed, 99 a part could not run or left something uncovered (said by name above; never a pass).
// "a" = the parts of the part list in one run: node test/browser-node-list.js a b g.
//
// WHAT EACH PART PROVES, HOW IT COULD PASS FALSELY, WHAT IT LEAVES BEHIND (last column of 12.1)
//
// a  FIRST START AND RESTART (web wallet, saved wallet). Proves: from the built-in nodes 1-6 alone the wallet learns, from the
//    chain, the validator 7 and the storage node 8 with their addresses (20.7.0.1, 20.8.0.1), their browser-entry mark, and the
//    storage node's owner (cand1, from the registry row); no built-in entry is listed twice; the light client has checked a
//    block ("Last checked block"). Then the browser is closed, the six entry nodes are taken away, the browser is opened on the
//    same profile and the wallet unlocks: it works with a LEARNED node ("learned from the chain") and its checked block is the
//    stored one or newer - the starting block was not taken from the entry nodes (no connection to nodes 1-6 exists).
//    Falsely: the book is read from IndexedDB, so a book written by an earlier run would pass - a fresh profile and a fresh
//    chain are required (the program uses a new profile and reads the chain's own addresses). "Proven" is the module's work
//    (test/nodus-light-*.test.js, the storage-set checks of nodus_state_check); here only its result is read. Epoch 720: the
//    storage node enters the frozen set at the first boundary (block 720); without NL_WAIT_BOUNDARY=1 that assertion is NOT COVERED.
//    Leaves: one wallet on the chain with funding coins (no payment); a browser profile in /tmp (removed).
//
// b  A PAYMENT AT THE STORAGE NODE (web wallet). Needs the storage node in the list (epoch change at 720: NOT COVERED).
//    b1: only node 8 answers at the moment the page opens (the other proxies are away), so the main session is at 8
//    ("Node in use" 20.8.0.1); the proxies come back; the session stays at 8; a payment is entered; it ends "Payment made:
//    checked." (final by proof). b2 (U12): the 5000 signatures of plan 2.3 are used up (stagef_p2p_flood spend-unbalanced at all
//    seven validators, more than 5000 items to each within ONE height of a quiet chain, PRINTED); a payment confirmed at node 8
//    in that height is held up and ends through "Sent again" at a validator and "Payment made: checked.". Falsely: the payment reached a validator by another way - the
//    node 8 log is compared with the first validators' (count-log of the spend); the cap is a number the tool cannot read back
//    from the validators (their log line is DEBUG), so "used up" is the tool's rate, not a read-back. Leaves: two wallets with
//    coins, payments on the chain.
//
// c  ONE ADDRESS USES UP ITS SHARE AT EVERY NODE (web wallet). stagef_rpc_flood (wallet mode) from one address asks without
//    pause at all eight nodes; an honest wallet (another address: it connects through the proxy, so its source is 20.N.0.1)
//    makes a payment and receives a new coin and both end proven; the time of a payment before, under and after the flood is printed
//    in blocks and seconds. Falsely: the flood tool's sessions are refused
//    by the node's session cap before they ask (its stats are printed), or the node does not count 127.0.0.1 as an address
//    (then nothing was used up): the tool's "refused" counts are printed. Leaves: payments on the chain, stats in $BASE_DIR/nl.
//
// d  ENTRY NODES, LEARNED NODES AND PROOFS TAKEN AWAY AND GIVEN BACK, EACH BY ITSELF, on the web wallet, the extension and
//    Connect: d1 the six entry proxies stop (the wallet goes on with learned nodes, no notice stays), d2 the two learned nodes'
//    proxies stop (it goes on with the entry nodes, no notice stays), d3 all eight stop (the text "No Nodus node answers right now.
//    The wallet tries others by itself." appears) and all come back (it goes away by itself), d4 proofs: a payment is
//    handed over and every node goes away at once: for 8 blocks it is neither called made nor given up; given back it ends "Payment
//    made: checked."; then ten addresses ask for proofs at every node (plan 7.4) while another payment is made, which ends checked
//    too. Each step is waited for in BLOCKS. Falsely: a surface that never opened its box (the box is read as text, and its absence
//    on Connect is not counted as "no notice": the banner and the nodes holding connections are read instead). Leaves: wallets on the chain, no flood running.
//
// e  AN OLD, TRUE PROOF ENDS NOTHING. The session is at node 8, which swallows a payment and answers each question for its coins
//    with the TRUE proof it gave the first time ("the coins are there, the payment is not"). While that proof is at most 30 blocks
//    old it is the truth of its height; after that it is refused and another node is asked, and the payment that the wallet sent
//    again through a validator ends "Payment made: checked.". No node is marked bad for an old proof alone. Falsely: a wallet that
//    never asked node 8 twice - the lines "lie=oldproof" of its log are counted. That no header is fetched for a refused proof is
//    the module's (test/nodus-light-*.test.js); here only the result is seen. Leaves: a payment on the chain.
//
// f  THE FIRST RECORD OF CONNECT (the Connect site): a new wallet shows "Preparing your account", asks TWO nodes of different
//    owners, creates its profile, reads it back at two nodes and says "Your account is saved.". The session log names the two
//    keys; they are compared with the network's own list: nodes 1-6 count as one owner (the built-in list names their owners as
//    ours), node 8 is cand1's; node 7's owner is not proven and is never drawn. So node 8 must be one of the two, and the node of
//    the session none of them. Falsely: the log line is the wallet's own word for whom it asked - that node 8 was asked at all is
//    seen in its own log (a new session while the main session is elsewhere). f2: the same with node 8 saying "not there" of a record
//    that is there (lie norecord, counted in its log): saved all the same, after a second store. Leaves: two profiles on the network.
//
// g  THE LYING NODE (the W2 rows of 12.1 that were left for this network, tasks/node-list/sol/w2-verify.md). The eighth node is
//    a QGP_FAULT_INJECT build and says NODUS_FAULT_LIE; every false answer writes "QGP_FAULT_INJECT lie=<name>:" to its log
//    and the part COUNTS those lines: no line, no pass. g1 swallow + falseblock; g1b the node that swallowed
//    the payment goes away (the wallet connects again with the same module, which still holds the signed payment); g3 a second device with the same words; g4 a
//    payment without change whose recipient has spent the coin before the payer's wallet could prove it; g5 falsename, falseprice, falseheight, fakecoin, falseproof; g6 a
//    chain that stands still (no lie: three validators are stopped, `ctl halt`): payments until every coin is held, then all are made. NOT COVERED: g2 (a payment that fails in its block and is charged: no way to make
//    two valid payments of one coin race inside one block with the CLI and the wallet). Falsely: the wallet never asked the liar - the node 8 lie
//    counts are checked and the main session's node is read before and after; a liar that is marked bad in an earlier
//    sub-case must not be asked in the next: each sub-case has its own wallet and profile. Leaves: wallets and payments.
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import { rmSync } from 'node:fs';
import {
  NOT_RUN, Skips, addressOf, connectedNodes, ctl, ctlBeside, ctlText, holdsForBlocks, newPhrase, notRun, openSurface,
  readEnv, storedBook, tip, untilBlocks, untilQuietBlocks
} from './node-list-harness.js';

const env = readEnv();
const N = env.byN;
const E = n => N[n].ip;                                  // the address of node n
const COIN_RAW = '1000000000';                           // 10 NODUS in raw units, 10^8 raw = 1 NODUS
const hostOf = text => /^(\d+\.\d+\.\d+\.\d+)/.exec(text ?? '')?.[1] ?? '';
const say = text => console.log(`  ${text}`);
const learnedBox = v => v.box && /learned from the chain/.test(v.box['Node in use'] ?? '');
const inUseHost = v => hostOf(v.box?.['Node in use']);
const checkedHeight = v => Number(/^(\d+),/.exec(v.box?.['Last checked block'] ?? '')?.[1] ?? 0);
const proxies = (what, nodes) => { for (const n of nodes) ctl('proxy', what, n); };
const ENTRY = [1, 2, 3, 4, 5, 6], LEARNED = [7, 8], ALL = [1, 2, 3, 4, 5, 6, 7, 8];
const PROOF = {
  made: 'Payment made: checked.', seen: /Seen in block \d+ \(reported by one node\), being checked\./,
  spent: 'Coins of this payment were spent. Whether it was made could not be checked.', noProof: 'The result of this payment could not be checked yet. Its coins stay held until it can.',
  tooMany: 'Too many payments are waiting for their check. Nothing was sent.', sentAgain: 'Sent again'
};
const NODE_TEXT = { noNodeAnswers: 'No Nodus node answers right now. The wallet tries others by itself.' };

// ── the web wallet's own steps (selectors of test/browser-security.js, src/app.js ids) ───────────────────────
// The three surfaces have the same ids here; on Connect the wallet is behind its tab.
async function walletView(page) {
  const tab = page.locator('.app-nav-item[data-tab="wallet"]');
  if (await tab.count() && await tab.getAttribute('aria-current') !== 'page') await tab.click();
  const back = page.locator('.wallet-page:not([hidden]) .page-back');
  if (await back.count()) await back.click();
  else if (await page.locator('.wallet-page:not([hidden])').count()) await page.locator('.wallet-navigation a[href="#"]').click();
  await page.locator('#wallet-home').waitFor({ state: 'visible' });
}
async function openPage(page, name) { await page.locator(`.wallet-navigation a[href="#${name}"]`).click(); await page.locator(`#page-${name}`).waitFor({ state: 'visible' }); }
// Opens the review of a NODUS payment. -> the text of the review (fee included) or the text of the refusal.
async function reviewNodus(s, to, amountText) {
  const { page } = s;
  await walletView(page);
  await page.selectOption('#chain', 'nodus', { force: true });
  await openPage(page, 'send');
  await page.locator('#recipient').fill(to);
  await page.locator('#amount').fill(amountText);
  await page.locator('#review-button').click();
  // the form says "Preparing transfer and network fee…" while it works; it ends with the review or with a sentence in the status line
  const outcome = await page.waitForFunction(() => {
    if (document.querySelector('#review-dialog').open) return 'review';
    const text = document.querySelector('#wallet-status')?.textContent.trim() ?? '';
    return text && !/^Preparing/.test(text) && !document.querySelector('#review-button').disabled ? 'refused' : false;
  }, null, { timeout: 120000 }).then(handle => handle.jsonValue());
  if (outcome === 'review') return { opened: true, text: await page.locator('#review-details').innerText() };
  return { opened: false, text: await page.evaluate(() => document.querySelector('#wallet-status')?.textContent ?? '') };
}
async function confirmSend(s) {
  await s.page.locator('#confirm-send').click(); await s.page.locator('#review-dialog').waitFor({ state: 'hidden' });
  if (s.kind !== 'extension') return;
  // the status line names the payment; its state is asked of the background (node-list-harness.js sentStatus)
  const known = s.sent ?? [];
  const hash = await s.page.waitForFunction(old => { const id = /Transaction ID ([0-9a-f]{128})/.exec(document.querySelector('#wallet-status')?.textContent ?? '')?.[1]; return id && !old.includes(id) ? id : false; }, known, { timeout: 60000 }).then(h => h.jsonValue());
  s.sent = [...known, hash];
}
async function sendNodus(s, to, amountText) {
  const r = await reviewNodus(s, to, amountText);
  assert.ok(r.opened, `the review of the payment did not open: ${r.text}`);
  await confirmSend(s);
  return r;
}
const feeOf = text => /fee[^\n]*\n?[^\n]*?(\d+(?:\.\d+)?)/i.exec(text)?.[1] ?? null;
// What a user reads about the payments sent from here: the list on the wallet site and Connect, the record's words in the extension.
const activity = async s => {
  if (s.kind !== 'extension') return (await s.view()).activity;
  assert.ok(s.sent?.length > 0, 'no payment was sent from this extension');
  const rows = []; for (const hash of s.sent) rows.push(await s.sentStatus(hash));
  assert.ok(rows.every(Boolean), 'the background has the record of each payment');
  return rows.map(r => `${r.status}: ${r.note ?? ''}`).join('\n');
};
const activityHas = (s, what) => async () => { const t = await activity(s); return (what instanceof RegExp ? what.test(t) : t.includes(what)) ? t : null; };
// the same for a wallet with more than one payment: `n` rows of the list say `what`
const activityTimes = (s, what, n) => async () => ((await activity(s)).split(what).length - 1 >= n ? true : null);

// The NODUS line of the balance list: { sum, checking } as numbers, `checking` the part "being checked" (0 = none). null = not read.
const nodusBalance = async s => {
  const text = (await s.view()).nodus;                    // as text, also while the group of the network is folded
  const sum = /([\d.,]+)\s+NODUS/.exec(text), part = /of which ([\d.,]+)\s+NODUS is being checked/.exec(text);
  const number = m => (m ? Number(m[1].replace(/,/g, '')) : 0);
  return sum ? { sum: number(sum), checking: number(part), text } : null;
};

// The balance a user sees after choosing the network again (it is read by itself only every 5 minutes); null while it shows no coin.
const freshBalance = async s => { await walletView(s.page); await s.page.selectOption('#chain', 'nodus', { force: true }); const b = await nodusBalance(s); return b && b.sum > 0 ? b : null; };

// A saved web wallet with `coins` coins of 10 NODUS, funded from node 2's leaf; the coins are on the chain before it returns.
// Every coin is a payment of its own, each in a block: more than a few are paid before the page is opened, because a page nobody
// touches meanwhile locks itself after its own time (src/auto-lock.js).
async function fundedWeb(label, { coins = 3, profile = null, saved = true, phrase = newPhrase() } = {}) {
  const address = await addressOf(env, phrase), many = coins > 10;
  if (many) ctl('fund', address, COIN_RAW, coins);
  const s = await openSurface('web', env, { label, profile });
  await s.restore(phrase);
  if (saved) await s.saveOnDevice();
  if (coins > 0 && !many) ctl('fund', address, COIN_RAW, coins);
  return Object.assign(s, { phrase, address });
}

// The main session is at node 8: the other proxies are away while the page (re)opens; they come back after.
async function pinToNode8(s) {
  proxies('stop', [1, 2, 3, 4, 5, 6, 7]);
  await s.reloadAndUnlock();
  await untilBlocks(async () => inUseHost(await s.view()) === E(8), 'the main session at node 8', 30);
  proxies('start', [1, 2, 3, 4, 5, 6, 7]);
  assert.equal(inUseHost(await s.view()), E(8), 'the session is still at node 8 after the proxies came back');
}

const bookOf = async s => (await storedBook(s, env.chainId))?.learned ?? [];
const nodeIn = (book, n) => book.find(x => x.pin === N[n].fp) ?? null;
// node 8 is in the book AND was tested good (the main session never dials an untested address, plan 5.1 "Trying")
const node8Good = s => untilBlocks(async () => { const n = nodeIn(await bookOf(s), 8); return n && n.goodAt !== null ? n : null; }, 'node 8 is learned and tested good', 60);

// ═══ the parts ══════════════════════════════════════════════════════════════════════════════════════════════
const PARTS = {};

PARTS.a = async skips => {
  const w = await fundedWeb('a', { coins: 1 });
  try {
    // learned from the chain: wait in blocks until the book holds the validator and, past a boundary, the storage node
    const book = await untilBlocks(async () => {
      const b = await bookOf(w);
      return nodeIn(b, 7) && (env.needEpochChange || nodeIn(b, 8)) ? b : null;
    }, 'the book holds the learned nodes', 60);
    const v7 = nodeIn(book, 7);
    assert.equal(v7.kind, 'validator'); assert.ok(v7.hosts.includes(E(7)), `node 7's address: ${v7.hosts}`); assert.equal(v7.web, true, 'node 7 announces a browser entry');
    say(`validator 7 learned: owner ${v7.owner ?? 'not proven (a validator: an entry node says it, plan 2.4)'}, addresses ${v7.hosts}`);
    for (const n of ENTRY) assert.equal(nodeIn(book, n), null, `built-in entry ${n} must not be listed as learned`);
    assert.equal(new Set(book.map(x => x.pin)).size, book.length, 'one key hash is one node');
    if (env.needEpochChange) skips.add('a: the storage node is in the list', `epoch ${env.epoch}: it enters the frozen set at the boundary ${env.boundary}, not waited for (NL_WAIT_BOUNDARY=1)`);
    else {
      const s8 = nodeIn(book, 8);
      assert.equal(s8.kind, 'storage'); assert.ok(s8.hosts.includes(E(8)), `node 8's address: ${s8.hosts}`);
      assert.equal(s8.owner, env.ownerOfNode8, 'the storage node\'s owner is the registry row\'s owner (cand1)'); assert.equal(s8.web, true, 'node 8 announces a browser entry');
      say(`storage node 8 learned: owner ${s8.owner.slice(0, 16)}..., address ${s8.hosts}`);
    }
    const first = await untilBlocks(async () => { const v = await w.view(); return checkedHeight(v) > 0 ? v : null; }, 'a block was checked', 30);
    const h1 = checkedHeight(first);
    // The main session never dials an untested address (plan 5.1 "Trying"): a wallet closed before its learned nodes were tested
    // has only the built-in ones at its next start. So the restart below needs them tested good, and that is waited for here.
    const learnedCount = env.needEpochChange ? 1 : 2;
    await untilBlocks(async () => (await bookOf(w)).filter(n => n.goodAt !== null).length === learnedCount, 'the learned nodes are tested good', 60);
    const known = await untilBlocks(async () => { const v = await w.view(); return v.box?.['Nodes known'] === String(ENTRY.length + learnedCount) ? v : null; }, 'the box counts them as known', 10);
    say(`first start: checked block ${h1}, nodes known ${known.box['Nodes known']}, in use ${known.box['Node in use']}`);

    // restart: entry nodes away, same profile
    await w.closeKeepingProfile();
    proxies('stop', ENTRY);
    const w2 = await openSurface('web', env, { label: 'a-restart', profile: w.userData, port: w.port });
    try {
      await w2.unlock();
      const v = await untilBlocks(async () => { const x = await w2.view(); return learnedBox(x) ? x : null; }, 'the wallet works with a learned node while the entry nodes are away', 40);
      assert.ok(checkedHeight(v) >= h1, `the stored block is the starting point: ${checkedHeight(v)} < ${h1}`);
      const held = [...connectedNodes()].filter(n => ENTRY.includes(n));
      assert.deepEqual(held, [], `no connection to an entry node while they are away (the starting block did not come from them): ${held}`);
      say(`restart: ${inUseHost(v)} in use (${v.box['Node in use']}), checked block ${checkedHeight(v)} >= ${h1}`);
    } finally { proxies('start', ENTRY); await w2.close(); }
  } finally { await w.close().catch(() => {}); rmSync(w.temp, { recursive: true, force: true }); }
};

PARTS.b = async skips => {
  if (env.needEpochChange) { skips.add('b: a payment at the storage node', `epoch ${env.epoch}: node 8 is not in the wallet's list before the first boundary ${env.boundary} (NL_WAIT_BOUNDARY=1)`); return; }
  const payer = await fundedWeb('b-payer', { coins: 3 });
  const to = await addressOf(env, newPhrase());
  try {
    await node8Good(payer);
    await pinToNode8(payer);
    ctl('log-mark');
    await sendNodus(payer, to, '1');
    assert.equal(inUseHost(await payer.view()), E(8), 'b1: the session is still at node 8 when the payment was handed over');
    await untilBlocks(activityHas(payer, PROOF.made), 'the payment at node 8 ends "Payment made: checked."', 60);
    assert.equal(ctl('sql', 1, `SELECT COUNT(*) FROM utxo_set WHERE owner='${to}' AND amount=100000000`), '1', 'the recipient holds the coin on the chain');
    say('b1: entered at node 8 through its browser entry, final by proof');

    // b2: the 5000 signatures of plan 2.3. The review is opened first; then nothing drives the chain (a quiet chain makes an empty
    // block a minute) until every tool has sent more than the cap within ONE height; the payment is confirmed in that height. The
    // validators drop what node 8 hands on to them. Node 8 hands it on again only when another transaction that came after it was
    // put into a block (the reference's routine starts from the front of the pool when its place in it is gone; seen on this network
    // 2026-12-29), so the chain stays quiet: only the wallet can help, and after 6 verified blocks it sends the payment again to a
    // validator. The storage probe's reports are transactions too: they come in the first blocks of an epoch, and the 8 to 9 blocks
    // this needs are taken from the rest of one.
    const CAP = 5000;
    while (tip() % env.epoch !== 4) ctl('wait-blocks', 1);
    ctl('p2pflood', 'start');
    try {
      const r = await reviewNodus(payer, to, '2');
      assert.ok(r.opened, `b2: the review opens under the flood: ${r.text}`);
      let height = tip(), at = Number(ctl('p2pflood', 'counts')), used = 0;
      // what a tool has sent is not yet counted by the validator: 3000 more than the cap, about four seconds of sending
      for (let k = 0; used <= CAP + 3000; k++) {
        assert.ok(k < 240, `b2 (U12): the tools never sent ${CAP} items to every validator within one height (now ${used})`);
        await delay(500);
        const now = tip(), count = Number(ctl('p2pflood', 'counts'));
        if (now !== height) { height = now; at = count; }
        used = count - at;
      }
      assert.equal(inUseHost(await payer.view()), E(8), 'b2: the session is still at node 8');
      await confirmSend(payer);
      const sentAt = tip();
      assert.equal(inUseHost(await payer.view()), E(8), 'b2: the session is still at node 8 after the payment was handed over');
      say(`b2: ${await payer.page.evaluate(() => document.querySelector('#wallet-status').textContent)}`);
      say(`b2 (U12): at least ${used} signed items at every validator within height ${height + 1} when the payment was confirmed (tip ${sentAt}); the cap is ${CAP} for all peers that are no validators`);
      assert.equal(sentAt, height, 'b2: confirmed in the height whose signatures were used up');
      const paid = async () => Number(ctl('sql', 1, `SELECT COALESCE(MAX(block_height),0) FROM utxo_set WHERE owner='${to}' AND amount=200000000`));
      await untilQuietBlocks(activityTimes(payer, PROOF.made, 2), 'b2: the second payment ends "Payment made: checked." through the resend at a validator', 13);
      assert.ok((await payer.logText()).includes(PROOF.sentAgain), 'b2: the session log says "Sent again"');
      assert.equal(ctl('sql', 1, `SELECT COUNT(*) FROM utxo_set WHERE owner='${to}' AND amount=200000000`), '1', 'b2: the payment is on the chain once');
      assert.equal(Number(ctl('gossip-work', height + 1)), CAP, 'b2: every validator counted the whole cap in that height (its own log line)');
      assert.ok(await paid() > height + 1, `b2: the payment is in block ${await paid()}, not in the block of the used-up height`);
      say(`b2: held up at the storage node, sent again by the wallet to a validator, final by proof ${tip() - sentAt} blocks later; ${ctlText('p2pflood', 'stop').split('\n')[0]}`);
    } finally { ctl('p2pflood', 'stop'); }
  } finally { await payer.close().catch(() => {}); }
};

PARTS.c = async () => {
  const w = await fundedWeb('c', { coins: 3 });
  const to = await addressOf(env, newPhrase());
  try {
    await untilBlocks(async () => checkedHeight(await w.view()) > 0, 'the wallet checked a block', 30);
    // the same payment before, under and after the flood: blocks and seconds from the confirmation to "Payment made: checked."
    let paid = 0;
    const pay = async when => {
      const t0 = Date.now(), b0 = tip();
      await sendNodus(w, to, '1'); paid++;
      await untilBlocks(activityTimes(w, PROOF.made, paid), `c: the payment ${when} the flood ends "Payment made: checked."`, 80);
      const v = await w.view();
      say(`c: the payment ${when} the flood was checked ${tip() - b0} blocks (${((Date.now() - t0) / 1000).toFixed(0)} s) after it was confirmed; last checked block ${checkedHeight(v)}, tip ${tip()}`);
      assert.ok(checkedHeight(v) >= b0, 'c: the box shows the block the proof was checked with');
    };
    await pay('before');
    for (const n of ALL) ctl('flood', 'start', n, 0, '127.0.0.1');
    await pay('under');
    const b1 = tip(), t1 = Date.now();
    ctl('fund', w.address, COIN_RAW, 1);                                           // a new coin for the wallet under the flood
    // 3 coins of 10, one more of 10, 2 paid and two fees: between 37 and 38, and nothing of it "being checked"
    // (balances are read by themselves every 5 minutes; choosing the network reads it again when the last read is a minute old)
    await walletView(w.page);
    let shown = '';
    const held = await untilBlocks(async () => { const now = (await w.view()).nodus; if (now !== shown) { shown = now; say(`c: block ${tip()}: ${now}`); } await w.page.selectOption('#chain', 'nodus', { force: true }); const b = await nodusBalance(w); return b && b.sum > 37 && b.checking === 0 ? b : null; }, 'the new coin is shown and proven under the flood', 60);
    say(`c: the new coin was shown and proven ${tip() - b1} blocks (${((Date.now() - t1) / 1000).toFixed(0)} s) after it was sent, balance ${held.sum} NODUS`);
    ctl('flood', 'stop', 'all');                                                   // the tools write their counts when they end
    for (const n of ALL) { const counts = ctl('flood', 'answered', n); say(`node ${n}: ${counts}`); assert.ok(Number(/\brefused=(\d+)/.exec(counts)?.[1]) > 1000, `c: node ${n} refused the address its share was used up for`); }
    await pay('after');
    assert.equal((await w.view()).banner, '', 'c: no banner afterwards');
  } finally { ctl('flood', 'stop', 'all'); await w.close().catch(() => {}); }
};

// ── d: the three surfaces ───────────────────────────────────────────────────────────────────────────────────
async function surfaceWithWallet(kind) {
  const phrase = newPhrase();
  const s = await openSurface(kind, env, { label: `d-${kind}` });
  await s.restore(phrase);
  if (kind === 'web') await s.saveOnDevice();
  // Connect and the extension need a moment of block progress before anything is checked
  await untilBlocks(async () => (kind === 'connect' ? connectedNodes().size > 0 : checkedHeight(await s.view()) > 0), `${kind}: the surface is connected`, 40);
  return Object.assign(s, { phrase });
}
const quiet = v => v.banner === '' && !v.notice;
const textOf = v => `${v.banner} ${v.notice}`;

// d4 proofs, on each surface: a payment is handed over and then no node can be asked; nothing may be concluded from that. Then ten
// addresses ask for proofs at every node while another payment is made.
async function proofsTakenAway(s, use) {
  const kind = s.kind;
  const to = await addressOf(env, newPhrase());
  ctl('fund', await addressOf(env, s.phrase), COIN_RAW, 2);
  await sendNodus(s, to, '1');
  proxies('stop', ALL);
  await holdsForBlocks(async () => { const t = await activity(s); return [PROOF.made, PROOF.spent, 'free again'].some(x => t.includes(x)) ? t : null; }, `${kind} d4: without a proof the payment is neither made nor given up`, 8);
  say(`${kind} d4: no node to ask for 8 blocks, the payment says: ${(await activity(s)).replace(/\s+/g, ' ').slice(kind === 'extension' ? 0 : 140, 420)}`);
  assert.notEqual(await activity(s), '', `${kind} d4: the payment is shown at all`);
  proxies('start', ALL);
  // the wallet comes back by itself; choosing the network meanwhile (at every look) starts its payment tracker anew and must not
  // keep the payment open
  await untilBlocks(async () => { await use(); return (await activity(s)).includes(PROOF.made); }, `${kind} d4: given back, the payment ends "Payment made: checked."`, 80);
  for (const n of ALL) for (let k = 0; k < 10; k++) ctl('flood', 'start', n, 40, `127.0.0.${20 + k}`, 2, 2);
  const b0 = tip();
  await sendNodus(s, to, '1');
  await untilBlocks(activityTimes(s, PROOF.made, 2), `${kind} d4: a payment while ten addresses ask at every node ends "Payment made: checked."`, 80);
  ctl('flood', 'stop', 'all');
  say(`${kind} d4: proofs away and given back: the payment ended checked; the next one, with ten addresses asking at all eight nodes, ended checked after ${tip() - b0} blocks`);
}
async function chooseNodus(s) { await walletView(s.page); await s.page.selectOption('#chain', 'nodus', { force: true }); }
// d4 alone, on wallets of their own (for a correction of this step; the full run does it inside d)
PARTS.d4 = async () => {
  for (const kind of ['web', 'extension', 'connect']) {
    const s = await surfaceWithWallet(kind);
    try { await proofsTakenAway(s, () => chooseNodus(s)); }
    finally { proxies('start', ALL); ctl('flood', 'stop', 'all'); await s.close().catch(() => {}); }
  }
};

PARTS.d = async () => {
  for (const kind of ['web', 'extension', 'connect']) {
    const s = await surfaceWithWallet(kind);
    try {
      // d1 the entry nodes go: a wallet that has learned nodes goes on with them, with no notice
      await untilBlocks(async () => /[1-9]\d* of \d+ new node\(s\) tested good/.test(await s.logText()), `${kind}: learned nodes were tested good`, 60);
      // (an attempt dials three addresses, so the first one may meet only nodes that are away and the text may stand for the few
      // seconds until the next attempt; what counts is where it ends, and that it stays there)
      proxies('stop', ENTRY);
      // An idle wallet asks nobody and so does not notice that its node is gone; it notices at its next question. The web wallet asks
      // when its network is chosen and the last read is a minute old (or every 5 minutes); the extension and Connect ask by themselves.
      const use = async () => { if (kind === 'web') { await walletView(s.page); await s.page.selectOption('#chain', 'nodus', { force: true }); } };
      const at = async nodes => { await use(); const v = await s.view(); return quiet(v) && [...connectedNodes()].some(n => nodes.includes(n)) && (kind === 'connect' || nodes.some(n => E(n) === inUseHost(v))) ? v : null; };
      await untilBlocks(() => at(LEARNED), `${kind} d1: a learned node is in use, no notice`, 60);
      await holdsForBlocks(async () => { const v = await s.view(); return quiet(v) ? null : v; }, `${kind} d1: no notice while learned nodes answer`, 6);
      proxies('start', ENTRY);
      say(`${kind} d1: entry nodes away: it went on with a learned node, no notice stayed; given back`);
      // d2 the learned nodes go
      proxies('stop', LEARNED);
      await untilBlocks(() => at(ENTRY), `${kind} d2: an entry node is in use, no notice`, 60);
      await holdsForBlocks(async () => { const v = await s.view(); return quiet(v) ? null : v; }, `${kind} d2: no notice while the entry nodes answer`, 6);
      proxies('start', LEARNED);
      say(`${kind} d2: learned nodes away: it went on with the entry nodes, no notice stayed; given back`);
      // d3 all nodes go: the text appears, and goes away by itself
      proxies('stop', ALL);
      await untilBlocks(async () => { await use(); return textOf(await s.view()).includes(NODE_TEXT.noNodeAnswers); }, `${kind} d3: "${NODE_TEXT.noNodeAnswers}" appears`, 60);
      proxies('start', ALL);
      await untilBlocks(async () => !textOf(await s.view()).includes(NODE_TEXT.noNodeAnswers), `${kind} d3: the text goes away by itself`, 60);
      say(`${kind} d3: all nodes away: the text appeared and went away by itself`);
      await proofsTakenAway(s, () => chooseNodus(s));
    } finally { proxies('start', ALL); ctl('flood', 'stop', 'all'); await s.close().catch(() => {}); }
  }
};

PARTS.e = async skips => {
  if (!env.liar) { skips.add('e: an old, true proof', 'NL_LIAR_BIN (a QGP_FAULT_INJECT nodus-server) was not given to the scenario'); return; }
  if (env.needEpochChange) { skips.add('e: an old, true proof', `epoch ${env.epoch}: node 8 is not in the wallet's list before the first boundary ${env.boundary}`); return; }
  await withLies('swallow,oldproof', async () => {
    const w = await fundedWeb('e', { coins: 2 });
    const to = await addressOf(env, newPhrase());
    try {
      await node8Good(w);
      await pinToNode8(w);
      const from = tip();
      await sendNodus(w, to, '1');
      await untilBlocks(activityHas(w, PROOF.made), 'e: the payment ends by the proof of another node', 120);
      const olds = Number(ctl('lie-count', 'oldproof'));
      assert.ok(Number(ctl('lie-count', 'swallow')) >= 1, 'e: node 8 swallowed the payment');
      assert.ok(olds >= 1, `e: node 8 gave the old proof again (${olds} times)`);
      assert.equal(ctl('sql', 1, `SELECT COUNT(*) FROM utxo_set WHERE owner='${to}' AND amount=100000000`), '1', 'e: the payment is on the chain once');
      assert.equal(await badMarked(w, 8), false, 'e: an old proof alone is no proven lie');
      say(`e: node 8 answered ${olds} time(s) with the proof of the first question; the payment ended checked ${tip() - from} blocks after it was sent`);
    } finally { await w.close().catch(() => {}); }
  });
};

const SECOND = { preparing: 'Preparing your account', saved: 'Your account is saved.' };
PARTS.f = async skips => {
  if (env.needEpochChange) { skips.add('f: two nodes of two owners', `epoch ${env.epoch}: node 8 is not in the wallet's list before the first boundary ${env.boundary}`); return; }
  const s = await openSurface('connect', env, { label: 'f' });
  try {
    ctl('log-mark');
    await s.restore(newPhrase());
    await s.page.locator('.app-nav-item[data-tab="chats"]').click();
    const line = () => s.page.evaluate(() => document.querySelector('.messenger-sync')?.textContent ?? '');
    const seen = new Set();
    await untilBlocks(async () => { seen.add(await line()); return /second opinion: both nodes say it does not exist/.test(await s.logText()); }, 'f: two nodes were asked before the first record', 60);
    await untilBlocks(async () => { seen.add(await line()); return /Last checked/.test(await line()); }, 'f: the account is saved and the messages are checked', 60);
    const log = await s.logText();
    const pair = /both nodes say it does not exist \(([0-9a-f]{8}), ([0-9a-f]{8})/.exec(log).slice(1);
    const of = short => env.nodes.find(n => n.fp.startsWith(short)), owner = n => (n.entry ? 'ours' : n.owner);
    const two = pair.map(of);
    assert.ok(two[0] && two[1] && two[0].n !== two[1].n, `f: two different nodes of this network: ${pair}`);
    assert.notEqual(owner(two[0]), owner(two[1]), 'f: of different owners');
    assert.ok(!/did not confirm the record|nothing is created/.test(log), 'f: no round failed on an honest network');
    say(`f: nodes ${two.map(n => n.n).join(' and ')} said that no profile exists; the account was created, read back and called saved (${[...seen].filter(Boolean).slice(0, 6).join(' / ')})`);
  } finally { await s.close().catch(() => {}); }
  await PARTS.f2(skips);
};
// f2: one of the two always says that the record is not there (node 8, lie norecord). It is in every first pair, being the only node
// of another owner. It delays "saved" and cannot prevent it (plan 6.8): it is asked three times, then no more in this opening; the
// connected node is left, the profile is stored again through the next one, and two others return it.
PARTS.f2 = async skips => {
  if (!env.liar) { skips.add('f2: a second node that says "not there"', 'NL_LIAR_BIN (a QGP_FAULT_INJECT nodus-server) was not given to the scenario'); return; }
  if (env.needEpochChange) { skips.add('f2: a second node that says "not there"', `epoch ${env.epoch}: node 8 is not in the wallet's list before the first boundary ${env.boundary}`); return; }
  await withLies('norecord', async () => {
    const s = await openSurface('connect', env, { label: 'f2' });
    try {
      await s.restore(newPhrase());
      await s.page.locator('.app-nav-item[data-tab="chats"]').click();
      await untilBlocks(async () => /Last checked/.test(await s.page.evaluate(() => document.querySelector('.messenger-sync')?.textContent ?? '')), 'f2: the account is saved although one node says it is not there', 90);
      const log = await s.logText(), liar = N[8].fp.slice(0, 8), lies = Number(ctl('lie-count', 'norecord'));
      assert.match(log, new RegExp(`second opinion: ${liar} did not find the record 3 times; it is not asked again`));
      assert.match(log, /Own profile: stored again, two other nodes did not find it/);
      assert.ok(log.indexOf('stored again, two other nodes') > log.indexOf(`${liar} did not find the record`), 'f2: stored again after the round that failed');
      assert.ok(lies >= 3, `f2: the liar was asked (its log counts ${lies} false answers)`);
      say(`f2: node 8 said ${lies} times that the profile is not there; the profile was stored again through another node, returned by two others and called saved`);
    } finally { await s.close().catch(() => {}); }
  });
};

// ── g: the lying node ───────────────────────────────────────────────────────────────────────────────────────
async function withLies(names, fn) {
  ctl('lies', names);
  ctl('log-mark');
  try { return await fn(); } finally { ctl('lies', ''); }
}
const badMarked = async (s, n) => {
  const b = await storedBook(s, env.chainId);
  const node = b?.learned?.find(x => x.pin === N[n].fp);
  return !!node && Number(node.badUntil) > 0;
};

// Every step is also a part of its own (g1, g1b, g3 ...), for a correction of that step; `g` runs them all.
const LYING = {};

// g1: it swallows the payment and shows it in a false block
LYING.g1 = async skips => {
  await withLies('swallow,falseblock', async () => {
    const w = await fundedWeb('g1', { coins: 2 });
    const to = await addressOf(env, newPhrase());
    try {
      await node8Good(w);
      await pinToNode8(w);
      await sendNodus(w, to, '1');
      const seen = await untilBlocks(activityHas(w, PROOF.seen), 'g1: the false block is shown "reported by one node, being checked"', 20);
      assert.ok(!seen.includes(PROOF.made), 'a false block is not "Payment made: checked."');
      assert.ok(Number(ctl('lie-count', 'swallow')) >= 1, 'the liar swallowed the payment (its log counts it)');
      assert.ok(Number(ctl('lie-count', 'falseblock')) >= 1, 'the liar showed it in a false block (its log counts it)');
      await untilBlocks(activityHas(w, PROOF.made), 'g1: sent again by the wallet to a validator and ended by proof', 80);
      assert.equal(ctl('sql', 1, `SELECT COUNT(*) FROM utxo_set WHERE owner='${to}' AND amount=100000000`), '1', 'g1: the payment is on the chain once');
      assert.ok(await badMarked(w, 8), 'g1: the liar is marked bad');
      say('g1: swallowed + false block: not final on the liar\'s word, sent again, ended by proof; the liar is marked bad');
    } finally { await w.close().catch(() => {}); }
  });
};

// g1b: the node that took the payment goes away with it: the wallet connects again by itself, still has the signed payment and sends it
// to a validator
LYING.g1b = async () => {
  await withLies('swallow', async () => {
    const w = await fundedWeb('g1b', { coins: 2 });
    const to = await addressOf(env, newPhrase());
    try {
      await node8Good(w);
      await pinToNode8(w);
      await sendNodus(w, to, '1');
      await untilBlocks(async () => Number(ctl('lie-count', 'swallow')) >= 1, 'g1b: the liar swallowed the payment', 10);
      proxies('stop', [8]);
      await untilBlocks(activityHas(w, PROOF.made), 'g1b: after the node was gone the payment was sent again and ended by proof', 100);
      assert.equal(ctl('sql', 1, `SELECT COUNT(*) FROM utxo_set WHERE owner='${to}' AND amount=100000000`), '1', 'g1b: the payment is on the chain once');
      say('g1b: the node that took the payment went away: the wallet connected again, sent the payment again, ended by proof');
    } finally { proxies('start', [8]); await w.close().catch(() => {}); }
  });
};

// g3: the coins were spent by a second device with the same words
LYING.g3 = async skips => {
  await withLies('swallow,falseblock', async () => {
    const w = await fundedWeb('g3', { coins: 1 });
    const other = await addressOf(env, newPhrase());
    try {
      await node8Good(w);
      await pinToNode8(w);
      await sendNodus(w, other, '1');
      await untilBlocks(activityHas(w, PROOF.seen), 'g3: the false block is shown', 20);
      // A NEW page of the same words: its main session opens at an entry node (the main session never dials an untested
      // address, plan 5.1), so the liar cannot swallow the second device's payment.
      const d2 = await openSurface('web', env, { label: 'g3-second-device' });
      try {
        await d2.restore(w.phrase);                                      // the same words on a second device
        await untilBlocks(() => freshBalance(d2), 'g3: the second device sees the coin', 30);
        const to2 = await addressOf(env, newPhrase());
        await sendNodus(d2, to2, '9');                                   // spends the coin: the first payment cannot be carried out
        await untilBlocks(async () => ctl('sql', 1, `SELECT COUNT(*) FROM utxo_set WHERE owner='${to2}' AND amount=900000000`) === '1', 'g3: the second device\'s payment is on the chain', 30);
      } finally { await d2.close().catch(() => {}); }
      await untilBlocks(activityHas(w, PROOF.spent), 'g3: "Coins of this payment were spent. Whether it was made could not be checked."', 80);
      assert.ok(!(await w.logText()).includes(PROOF.sentAgain), 'g3: nothing was sent again');
      say('g3: spent by a second device: "could not be checked", nothing sent again');
    } finally { await w.close().catch(() => {}); }
  });
};

// g4: a payment without change whose recipient spends the coin before the payer's wallet is open again (the honest nodes; no lie needed)
LYING.g4 = async skips => {
  {
    const w = await fundedWeb('g4', { coins: 1 });
    const recipient = await openSurface('web', env, { label: 'g4-recipient' });
    const phrase = newPhrase();
    try {
      await recipient.restore(phrase);
      const rAddress = await addressOf(env, phrase);
      // the coin is proven first: only then does its absence say that it was spent (step 5; a coin never proven ends in step 8)
      await untilBlocks(async () => { const b = await freshBalance(w); return b && b.checking === 0 ? b : null; }, 'g4: the coin is proven', 60);
      const probe = await reviewNodus(w, rAddress, '1');
      assert.ok(probe.opened, 'g4: the review opens');
      const fee = feeOf(probe.text);
      await w.page.locator('#cancel-send').click();
      if (fee === null) { skips.add('g4: a payment without change', 'the fee could not be read from the review text, so the exact amount without change is not known'); }
      else {
        const amount = (Number(COIN_RAW) / 1e8 - Number(fee)).toFixed(8);
        await sendNodus(w, rAddress, amount);
        await w.page.reload();                                               // the payer closes the page: no proof while the coin is there
        await untilBlocks(() => freshBalance(recipient), 'g4: the recipient sees the coin', 40);
        const spent = await addressOf(env, newPhrase());
        await sendNodus(recipient, spent, '1');
        await untilBlocks(async () => ctl('sql', 1, `SELECT COUNT(*) FROM utxo_set WHERE owner='${spent}' AND amount=100000000`) === '1', 'g4: the recipient has spent the coin', 30);
        await w.reloadAndUnlock();                                           // and comes back
        const end = await untilBlocks(async () => { const t = await activity(w); return t.includes(PROOF.spent) || t.includes(PROOF.made) ? t : null; }, 'g4: the payment ends', 80);
        assert.ok(end.includes(PROOF.spent) && !end.includes(PROOF.made), 'g4: step 5, not "Payment made"');
        say('g4: no change, the recipient had spent the coin before the payer came back: "could not be checked" (step 5), not "made"');
      }
    } finally { await recipient.close().catch(() => {}); await w.close().catch(() => {}); }
  }
};

// The wallet refuses what the liar says, takes another node by itself, and the next try goes through there. -> the review's text
async function refusedThenElsewhere(w, name, refusal) {
  const to = await addressOf(env, newPhrase());
  // Blocks come while the payment is prepared: a proof is checked with the block after it, and on a quiet chain (one block a minute)
  // the 20 s of a preparation can end without one; then an entry node's price counts, marked (test/nodus-w2-senders.test.js).
  const blocks = ctlBeside('wait-blocks', 12);
  const first = await reviewNodus(w, to, '1');
  await blocks;
  say(`${name}: the first answer: ${first.text.replace(/\s+/g, ' ').slice(0, 300)}`);
  assert.ok(!first.opened, `${name}: nothing is built on the liar's word`);
  assert.match(first.text, refusal);
  await untilBlocks(async () => { const at = inUseHost(await w.view()); return at !== E(8) && !/none/.test(at) && [...connectedNodes()].some(n => n !== 8) ? at : null; }, `${name}: the session left the liar`, 30);
  await untilBlocks(async () => (await w.logText()).trim().split('\n').some(line => /Network status: Connected/.test(line)), `${name}: connected`, 10);
  assert.deepEqual(await w.page.evaluate(() => ['recipient', 'amount'].map(id => document.getElementById(id).value)), [to, '1'], `${name}: what was typed is still in the form`);
  const second = await reviewNodus(w, to, '1');
  assert.ok(second.opened, `${name}: the next try opens the review (${second.text})`);
  return second.text;
}

// g5: a false owner of a typed name, a false price, a false height, an invented incoming payment
// NL_G5=<name>[,<name>] runs only these
LYING.g5 = async skips => {
  for (const [lie, check] of [
    ['falsename', async (w) => {
      const r = await reviewNodus(w, 'nobodyhasthisname', '1');
      assert.ok(!r.opened, `falsename: a false owner must not reach a review (${r.text})`);
    }],
    ['falseprice', async (w, baseline) => {
      const text = await refusedThenElsewhere(w, 'falseprice', /fee price this node reports is not the one the chain has set/);
      assert.equal(feeOf(text), baseline.fee, 'falseprice: the fee is the proven one, not the liar\'s');
      await w.page.locator('#cancel-send').click();
    }],
    ['falseheight:100', async (w) => {
      const text = await refusedThenElsewhere(w, 'falseheight', /block height that does not fit the chain/);
      const expiry = Number(/Valid until block\s+(\d+)/i.exec(text)?.[1]), at = tip();
      assert.ok(expiry > at && expiry <= at + 95, `falseheight: the expiry ${expiry} comes from a verified height, not from the liar's (tip ${at})`);
      await confirmSend(w);
      await untilBlocks(activityHas(w, PROOF.made), 'falseheight: the payment is made and checked', 80);
    }],
    ['fakecoin', async (w) => {
      const balances = await untilBlocks(async () => { const b = await freshBalance(w); return b && b.checking > 0 ? b.text : null; }, 'fakecoin: an unproven coin is shown apart as "being checked"', 30);
      assert.ok(!/Received/i.test(await activity(w)), `fakecoin: not called received (${balances})`);
    }],
    ['falseproof', async (w) => {
      await sendNodus(w, await addressOf(env, newPhrase()), '1');
      await untilBlocks(activityHas(w, PROOF.made), 'falseproof: the payment ends by the proof of another node', 100);
      await untilBlocks(() => badMarked(w, 8), 'falseproof: the liar is marked bad', 10);
    }]
  ]) {
    const name = lie.split(':')[0];
    if (process.env.NL_G5 && !process.env.NL_G5.split(',').includes(name)) { skips.add(`g5 ${name}`, 'NL_G5 names another one'); continue; }
    await withLies(lie, async () => {
      const w = await fundedWeb(`g5-${name}`, { coins: 2 });
      try {
        await node8Good(w);
        let baseline = null;
        if (name === 'falseprice') { ctl('lies', ''); const clean = await reviewNodus(w, await addressOf(env, newPhrase()), '1'); baseline = { fee: feeOf(clean.text) }; await w.page.locator('#cancel-send').click(); ctl('lies', lie); }
        await pinToNode8(w);
        await check(w, baseline);
        assert.ok(Number(ctl('lie-count', name)) >= 1, `${name}: the liar was asked (its log counts ${ctl('lie-count', name)} false answers)`);
        say(`g5 ${name}: refused or marked as section 9 says; the liar's log counts ${ctl('lie-count', name)} false answer(s); marked bad: ${await badMarked(w, 8)}`);
      } finally { await w.close().catch(() => {}); }
    });
  }
};

// g6: the chain stands still (three of the seven validators are stopped where they are). A wallet with 101 coins pays until every coin
// is held: the nodes take each payment, none gets into a block, the next one is refused in plain words, and nothing is lost: when the
// chain goes on each of them is made and proven, and the wallet pays again. 101 coins: more than the 100 the page's limit once was
// (test/nodus-coin-limit.test.js). The refusal at 100 payments that are not final cannot be reached here: one payment takes up to 15
// coins, so 101 coins are used up after seven (test/nodus-w2-storage.test.js and nodus-w2-senders.test.js hold that rule).
LYING.g6 = async () => {
  const AWAY = [5, 6, 7], w = await fundedWeb('g6', { coins: 101 });
  try {
    await untilBlocks(async () => { const b = await freshBalance(w); return b && b.sum === 1010 && b.checking === 0; }, 'g6: the 101 coins are there and checked', 60);
    proxies('stop', AWAY);                                             // the stopped validators cannot answer: the wallet is at the others
    await w.reloadAndUnlock();
    await untilBlocks(async () => { const v = await w.view(); return inUseHost(v) !== '' && checkedHeight(v) > 0; }, 'g6: connected, with a checked block', 30);
    const to = await addressOf(env, newPhrase());
    ctl('halt', 'on');
    await delay(8000);                                                 // a block that was being made may still come
    const still = tip();
    let sent = 0, refusal = null;
    while (refusal === null && sent < 101) {
      const r = await reviewNodus(w, to, '0.5');
      if (r.opened) { await confirmSend(w); sent++; } else refusal = r.text;
    }
    assert.equal(tip(), still, 'g6: no block was made, so no payment could become final');
    assert.ok(sent >= 7, `g6: each payment holds at most 15 of the 101 coins (${sent} sent)`);
    assert.match(refusal ?? '', /Your coins are held by a pending send\. Wait for it to be included or to expire\./);
    ctl('halt', 'off');
    await untilBlocks(activityTimes(w, PROOF.made, sent), `g6: all ${sent} payments are made and checked`, 90);
    await untilBlocks(async () => { const x = await reviewNodus(w, to, '0.5'); if (x.opened) await w.page.locator('#cancel-send').click(); return x.opened; }, 'g6: the wallet pays again', 30);
    say(`g6: ${sent} payments were sent while the chain stood at block ${still}, the next one was refused ("${refusal}"); after the chain went on all ${sent} were made and checked`);
  } finally { ctl('halt', 'off'); proxies('start', AWAY); await w.close().catch(() => {}); }
};

for (const step of Object.keys(LYING)) {
  PARTS[step] = async skips => {
    if (!env.liar) { skips.add(`${step}: the lying node`, 'NL_LIAR_BIN (a QGP_FAULT_INJECT nodus-server) was not given to the scenario'); return; }
    if (env.needEpochChange) { skips.add(`${step}: the lying node`, `epoch ${env.epoch}: node 8 is not in the wallet's list before the first boundary ${env.boundary}`); return; }
    await LYING[step](skips);
  };
}
PARTS.g = async skips => {
  skips.add('g2: a payment that fails in its block and is charged', 'no way here to make two valid spends of one coin meet inside one block (the CLI cannot sign with the wallet\'s keys, the wallet cannot be told to send at a chosen moment)');
  for (const step of Object.keys(LYING)) await PARTS[step](skips);
};

// ── main ────────────────────────────────────────────────────────────────────────────────────────────────────
const wanted = process.argv.slice(2).filter(x => PARTS[x]);
if (wanted.length === 0) notRun(`name the parts to run: ${Object.keys(PARTS).join(' ')}`);
let failed = false, uncovered = false;
for (const part of wanted) {
  const skips = new Skips();
  const started = Date.now();
  try {
    await PARTS[part](skips);
    if (skips.list.length) { uncovered = true; console.log(`PART ${part}: NOT COVERED (${((Date.now() - started) / 1000).toFixed(0)} s)\n  ${skips.list.join('\n  ')}`); }
    else console.log(`PART ${part}: PASS (${((Date.now() - started) / 1000).toFixed(0)} s)`);
  } catch (error) {
    failed = true;
    console.log(`PART ${part}: FAIL ${error && error.stack || error}`);
  } finally {
    try { ctl('halt', 'off'); } catch { /* nothing stands still */ }
    try { for (const n of ALL) ctl('proxy', 'start', n); } catch { /* a proxy that runs is not started twice: the lever answers an error */ }
    try { ctl('flood', 'stop', 'all'); ctl('p2pflood', 'stop'); } catch { /* none running */ }
  }
}
await delay(0);
process.exit(failed ? 1 : uncovered ? NOT_RUN : 0);
