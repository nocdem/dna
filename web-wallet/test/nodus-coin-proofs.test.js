// What a sent payment is, and when its coins are free, by PROOF — package W2 of docs/plans/approved/2026-12-29-wallet-node-
// list.md (6.4 points 4 to 9, 9.1 to 9.3), src/nodus/coin-proofs.js and src/adapters/nodus.js checkNodusActivity.
//
// WHAT EACH PROVES
//   judgePayment        every step of the table of 9.1 as the plan words it (1 waiting, 2 included, 3 made, 4 failed with the
//                       refund coin, 5 a coin was spent, 6 send again after 6 and then every 6 blocks, 7 not carried out,
//                       8 no conclusion, 9 no proof); only a coin whose id is in the state is freed, once the payment cannot be
//                       carried out any more; ABSENT_* / GONE never are. "Not carried out" is said only when the very coin the
//                       payment was built with is still there (inputState), not when another one came back under its id.
//   a liar              a node that says "included" (and "expired") while the proof says the coins are gone or present:
//                       the record is not made, and no coin is freed on the node's word. The test counts the node's answers
//                       (`asked`, `scans`) so that a pass cannot come from a node that was never asked.
//   the occasion rule   withLight (the light client moved forward) comes first, then newestVerified() is read, then the node is
//                       asked, then the module reads the answer with THAT newest height (never one read afterwards).
//   no proof            every reason that gives no proof (a lock, a header not verified yet, a busy node, an unreadable or old
//                       answer, a bad node, no module) leaves the record as it was shown and frees nothing (step 9).
//   sending again       a separate function; it names only the intent id, uses the second session at another entry node,
//                       sends nothing for a record the check did not flag, and the checking code never calls it.
//   names and coins     proveName / proveCoins / markProvenIncoming / the saved book.
// HOW THEY COULD PASS FALSELY: the light client, the module and the nodes are stand-ins (a stand-in light object whose answers
// the test writes, a stub client): they prove the wallet's decisions on the answers it is given, not that the real light module
// reads a real proof right (test/nodus-light-proof.test.js, the C tests of nodus_state_check) and not that a real node lies in
// this way (a test program in front of a real node is the H1 package). They leave nothing behind.
import test from 'node:test';
import assert from 'node:assert/strict';
import { judgePayment, inputState, originOf, validOrigins, PROOF_TEXTS, createPaymentProofs, createCoinBook, fromSavedCoins, markProvenIncoming, leafOf, hexToBytes, FRESH_SECONDS, RESEND_EVERY_BLOCKS } from '../src/nodus/coin-proofs.js';
import { checkNodusActivity, lockedInputs, resolveChainName, NAME_NOT_CONFIRMED_TEXT, balances, expiryHeightFor } from '../src/adapters/nodus.js';

const hex = (n, len = 128) => n.toString(16).padStart(2, '0').repeat(len / 2);
const OWN = hex(0xaa), TO = hex(0xbb), INTENT = hex(0x11), REFUND = hex(0x12);
const IN1 = hex(0x21), IN2 = hex(0x22), OUT1 = hex(0x31), OUT2 = hex(0x32);
const E = 1090;

// ── judgePayment: the table of 9.1 ─────────────────────────────────────────────────────────────────────────────────
const judge = (extra = {}) => judgePayment({ inputs: ['PRESENT', 'PRESENT'], created: ['ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN'], refund: 'ABSENT_NEVER_SEEN', h: 1010, expiry: E, sentHeight: 1000, ...extra });

test('judgePayment steps 1 and 2: waiting, and a node\'s "included" is not final', () => {
  const waiting = judge({ h: 1003 });
  assert.deepEqual([waiting.step, waiting.final, waiting.status, waiting.resend], [1, null, 'pending', false]);
  assert.equal(waiting.note, 'Waiting for inclusion; valid until block 1090.');
  const seen = judge({ h: 1003, reportedBlock: '1002' });
  assert.deepEqual([seen.step, seen.final, seen.status], [2, null, 'included']);
  assert.equal(seen.note, 'Seen in block 1002 (reported by one node), being checked.');
  assert.deepEqual(seen.free, []);
});

test('judgePayment step 3: a coin this payment created, with exactly the expected leaf, makes it final', () => {
  const made = judge({ created: ['ABSENT_NEVER_SEEN', 'PRESENT'], inputs: ['GONE', 'GONE'] });
  assert.deepEqual([made.step, made.final, made.status, made.note], [3, 'confirmed', 'confirmed', 'Payment made: checked.']);
  // somebody created a coin with one of these ids first: its leaf differs, so it says nothing about this payment
  const squatted = judge({ created: ['DIFFERENT', 'DIFFERENT'], h: 1003 });
  assert.equal(squatted.final, null); assert.notEqual(squatted.step, 3);
  const squattedAndSpent = judge({ created: ['DIFFERENT', 'DIFFERENT'], inputs: ['GONE', 'GONE'], h: 1003 });
  assert.equal(squattedAndSpent.final, null, 'not "made" before its expiry');
});

test('judgePayment step 4: the refund coin means failed, the fee was taken; the coins proven present are free', () => {
  const failed = judge({ refund: 'PRESENT', inputs: ['GONE', 'PRESENT'] });
  assert.deepEqual([failed.step, failed.final, failed.status, failed.note, failed.free], [4, 'failed', 'failed', 'This payment failed. The fee was taken, the rest came back.', [1]]);
  const whole = judge({ refund: 'PRESENT' });
  assert.deepEqual(whole.free, [0, 1]);
});

test('judgePayment step 5: a coin that had been proven is gone and nothing says made or failed: nothing is sent again', () => {
  const before = judge({ inputs: ['GONE', 'PRESENT'], h: 1010 });
  assert.deepEqual([before.step, before.final, before.resend, before.free], [5, null, false, []]);
  assert.equal(before.note, 'Coins of this payment were spent. Whether it was made could not be checked.');
  assert.equal(judge({ inputs: ['GONE', 'PRESENT'], h: 1010, reportedBlock: '1002' }).note, 'Coins of this payment were spent. Whether it was made could not be checked. One node reported it in block 1002.');
  // at or after E, none still there: final, and not "made"
  const none = judge({ inputs: ['GONE', 'GONE'], h: E });
  assert.deepEqual([none.step, none.final, none.status, none.free], [5, 'unverified', 'unverified', []]);
  // at or after E, another input is still there: step 7
  const other = judge({ inputs: ['GONE', 'PRESENT'], h: E });
  assert.deepEqual([other.step, other.final, other.status, other.free, other.note], [7, 'expired', 'expired', [1], 'Not carried out. One of its coins was spent; a failed payment pays its fee.']);
});

test('judgePayment step 6: send again after 6 verified blocks and then every 6, only while every input is there and before E', () => {
  assert.equal(judge({ h: 1005 }).resend, false);
  const first = judge({ h: 1000 + RESEND_EVERY_BLOCKS });
  assert.deepEqual([first.step, first.resend, first.final], [6, true, null]);
  assert.equal(judge({ h: 1011, lastResend: 1006 }).resend, false);
  assert.equal(judge({ h: 1012, lastResend: 1006 }).resend, true);
  assert.equal(judge({ h: 1020, inputs: ['PRESENT', 'GONE'] }).resend, false, 'a spent coin: never');
  assert.equal(judge({ h: 1020, inputs: ['PRESENT', 'ABSENT_NEVER_SEEN'] }).resend, false, 'an input never proven: never');
  assert.equal(judge({ h: 1020, sentHeight: 0 }).resend, false, 'no verified height at sending: no count of blocks');
  assert.equal(judge({ h: E }).resend, false, 'at E: no more');
});

test('judgePayment step 7: at or after E an input that is still there proves it was not carried out; its coins are free', () => {
  const free = judge({ h: E });
  assert.deepEqual([free.step, free.final, free.status, free.free, free.note], [7, 'expired', 'expired', [0, 1], 'Not carried out before block 1090; its coins are free again.']);
  assert.equal(judge({ h: E - 1 }).final, null, 'one block before E: still waiting');
  // "included" from a node does not stop it: after E, with the input there, the payment cannot be carried out
  assert.equal(judge({ h: E + 5, reportedBlock: '1002' }).final, 'expired');
  // a refund coin or a created coin wins over step 7
  assert.equal(judge({ h: E + 5, refund: 'PRESENT' }).final, 'failed');
  assert.equal(judge({ h: E + 5, created: ['PRESENT', 'ABSENT_NEVER_SEEN'] }).final, 'confirmed');
});

test('judgePayment step 8 and "no conclusion": a coin that was never proven and is absent says nothing', () => {
  const none = judge({ inputs: ['ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN'], h: E });
  assert.deepEqual([none.step, none.final, none.status, none.note, none.free], [8, 'unverified', 'unverified', 'It could not be checked whether this payment was made. Ask the recipient.', []]);
  assert.equal(judge({ inputs: ['ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN'], h: 1010 }).final, null, 'before E: still waiting');
  // an input that is there frees ONLY that one
  const mixed = judge({ inputs: ['PRESENT', 'ABSENT_NEVER_SEEN'], h: E });
  assert.deepEqual([mixed.final, mixed.free], ['expired', [0]]);
});

// Fails on the code before the change: an input whose fields the wallet did not know (after a restart, or listed wrongly by the
// node) was DIFFERENT, the record ended as "could not be checked" and its coins stayed held for ever. The coins come free; what
// became of the payment stays "could not be checked" (the next test says why).
test('judgePayment: a coin whose id is in the state after the expiry is free, whatever fields the wallet expected; an absent one never', () => {
  for (const state of ['GONE', 'ABSENT_NOT_AFTER', 'ABSENT_NEVER_SEEN']) assert.deepEqual(judge({ inputs: [state, state], h: E + 3 }).free, [], state);
  const other = judge({ inputs: ['DIFFERENT', 'DIFFERENT'], h: E });
  assert.deepEqual([other.step, other.final, other.free, other.note], [8, 'unverified', [0, 1], PROOF_TEXTS.unknown]);
  assert.deepEqual(judge({ inputs: ['DIFFERENT', 'GONE'], h: E }).free, [0]);
  assert.deepEqual(judge({ inputs: ['GONE', 'DIFFERENT'], refund: 'PRESENT' }).free, [1]);
  const early = judge({ inputs: ['DIFFERENT', 'DIFFERENT'], h: E - 1 });
  assert.deepEqual([early.final, early.free, early.resend], [null, [], false], 'before the expiry: nothing is freed and nothing sent again');
  // absent in a proof that is not newer than the one that found it: no end, the next proof decides
  const again = judge({ inputs: ['ABSENT_NOT_AFTER', 'ABSENT_NEVER_SEEN'], h: E + 1 });
  assert.deepEqual([again.final, again.status, again.note], [null, 'pending', PROOF_TEXTS.noProof]);
});

// Final review, 2026-12-29 (tasks/node-list/final/redteam-wallet.md, finding 1). The chain lets the id of a spent coin come back: the
// recipient of a payment without change spends at once, then sends the payer a coin with the id of one of the payment's inputs.
// Fails on the code before the change: the wallet said "Not carried out ...; its coins are free again" of a payment that was made.
test('judgePayment: a coin that came back under the id of a spent input never says "not carried out"; it can be spent all the same', () => {
  for (const state of ['REMADE', 'THERE', 'DIFFERENT']) {
    const end = judge({ inputs: [state], h: E, reportedBlock: null });
    assert.deepEqual([end.final, end.status, end.free], ['unverified', 'unverified', [0]], state);
    assert.doesNotMatch(end.note, /Not carried out|free again/, state);
    assert.deepEqual([judge({ inputs: [state], h: E - 1 }).final, judge({ inputs: [state], h: E - 1 }).free], [null, []], `${state} before E`);
    // one of the payment's own coins is still there: that proves it was not carried out, and every coin that is there is free
    assert.deepEqual([judge({ inputs: [state, 'PRESENT'], h: E }).final, judge({ inputs: [state, 'PRESENT'], h: E }).free], ['expired', [0, 1]], state);
  }
  assert.equal(judge({ inputs: ['REMADE'], h: E }).note, PROOF_TEXTS.spent, 'the coin the payment was to spend is spent');
  assert.equal(judge({ inputs: ['GONE', 'REMADE'], h: E }).final, 'unverified');
  assert.equal(judge({ inputs: ['REMADE'], h: E, refund: 'PRESENT' }).final, 'failed', 'the refund coin decides first');
  const made = judge({ inputs: ['REMADE', 'GONE'], h: 1010, created: ['PRESENT'] });
  assert.deepEqual([made.final, made.free], ['confirmed', [0]], 'so does a coin the payment made; the other coin under the id is not held by it');
  // sending again: only while nothing says that a coin was spent; a coin that was not proven when the payment was built may be sent again
  assert.equal(judge({ inputs: ['PRESENT', 'REMADE'], h: 1020 }).resend, false);
  assert.equal(judge({ inputs: ['PRESENT', 'THERE'], h: 1020 }).resend, true);
});
test('inputState: the coin is told by the transaction that made it, as proven before the payment was built', () => {
  const origin = originOf(hex(0x41));
  assert.equal(origin.length, 32);
  assert.equal(inputState('PRESENT', origin, hex(0x41)), 'PRESENT');
  assert.equal(inputState('PRESENT', origin, hex(0x43)), 'REMADE');
  assert.equal(inputState('PRESENT', '', hex(0x41)), 'THERE', 'not proven before: no word about the payment');
  for (const state of ['DIFFERENT', 'GONE', 'ABSENT_NOT_AFTER', 'ABSENT_NEVER_SEEN']) assert.equal(inputState(state, origin, hex(0x41)), state);
  assert.equal(originOf('41'), ''); assert.equal(originOf(undefined), '');
  assert.equal(validOrigins([origin, ''], [IN1, IN2]), true);
  for (const bad of [undefined, [origin], ['', ''], [origin, 'zz'.repeat(16)], [origin, origin.toUpperCase().replace('4', 'A')], [origin, 5]]) assert.equal(validOrigins(bad, [IN1, IN2]), false, JSON.stringify(bad));
});

// ── lockedInputs: no status frees a coin; `freed` does ───────────────────────────────────────────────────────────────
test('lockedInputs: a status never frees a coin, only the list a proof wrote', () => {
  const row = status => ({ chain: 'nodus', status, inputs: [IN1, IN2], hash: INTENT });
  for (const status of ['pending', 'included', 'unknown', 'confirmed', 'failed', 'expired', 'unverified', 'abandoned']) assert.deepEqual([...lockedInputs([row(status)])], [IN1, IN2], status);
  assert.deepEqual([...lockedInputs([{ ...row('expired'), freed: [IN2] }])], [IN1]);
  assert.deepEqual([...lockedInputs([{ ...row('failed'), freed: [IN1, IN2] }])], []);
});

// ── stand-ins ────────────────────────────────────────────────────────────────────────────────────────────────────
// the node the wallet is connected to: what it lists, what it reports, how often it was asked
function stubClient({ list = [], scan = { tip: '1005', found: false }, fp = hex(0xe1), proofable = true } = {}) {
  const calls = { scans: 0, asked: [], lists: 0, resends: [], opens: [], closes: 0, drops: [], keptHas: 0 };
  const client = {
    state: 'ready', fingerprint: OWN, proofable, calls,
    serverFingerprint: () => fp,
    scanConfirm: async () => { calls.scans++; return scan; },
    list: async () => { calls.lists++; return { tip: '1005', coins: list, truncated: false }; },
    stateProof: async request => { calls.asked.push(request); if (client.proofError) throw client.proofError; return { raw: Uint8Array.of(1, 2, 3), serverError: 0 }; },
    keptHas: async () => { calls.keptHas++; return client.kept !== false; },
    keptDrop: async ({ intentId }) => { calls.drops.push(intentId); return true; },
    // the second session as the real client gives it (src/nodus/client.js withSecond; its own tests: nodus-entry-questions.test.js)
    withSecond: async (target, use) => {
      calls.opens.push(target);
      try { return await use({ stateProof: args => client.stateProof({ ...args, session: 1 }), resend: args => client.resend({ ...args, session: 1 }) }); }
      finally { calls.closes++; }
    },
    resend: async args => { calls.resends.push(args); return { accepted: true }; }
  };
  return client;
}
// the wallet's light client: withLight moves it forward (an event), newestVerified is read by the asker (an event), and the
// module's reading of the proof is whatever the test's `read` says
function stubNodeList({ ok = true, reason = 'being-checked', newest = [100], read, validators = [hex(0xe1), hex(0xe2)] } = {}) {
  const events = [];
  const nodeList = {
    events,
    withLight: async use => {
      events.push('forward');
      if (!ok) return { ok: false, reason };
      const light = {
        newestVerified: () => { const v = newest.length > 1 ? newest.shift() : newest[0]; events.push(['newest', v]); return v; },
        checkCoinsProof: async args => { events.push(['read', args.newestVerified]); return read(args); },
        // one answer carries every name of a round: a script that says one `state` gives it to each item
        checkNamesProof: async args => { events.push(['name', args.newestVerified]); const out = await read(args); return out?.class === 'RIGHT' && out.state ? { class: 'RIGHT', height: out.height, states: args.items.map(() => out.state) } : out; },
        validators: async () => validators
      };
      return { ok: true, value: await use(light) };
    }
  };
  return nodeList;
}
const rightStates = (...states) => async () => ({ class: 'RIGHT', height: 98, states });
const row = (extra = {}) => ({
  chain: 'nodus', address: OWN, to: TO, symbol: 'NODUS', amount: '1', hash: INTENT, status: 'pending', inputs: [IN1, IN2], expiryHeight: String(E), fromHeight: '1001',
  created: [{ id: OUT1, amount: '100', self: false }, { id: OUT2, amount: '7', self: true }], refund: REFUND, base: '1000',
  proven: [990, 990], origins: [originOf(hex(0x41)), originOf(hex(0x42))],
  leaves: { [IN1]: { amount: '60', txHash: hex(0x41), outputIndex: 0, unlockBlock: '0' }, [IN2]: { amount: '50', txHash: hex(0x42), outputIndex: 1, unlockBlock: '0' } }, ...extra
});
const makeProofs = (client, nodeList, extra = {}) => createPaymentProofs({ client, address: OWN, nodeList, book: createCoinBook(), alternates: () => [{ host: '203.0.113.1', port: 443, pin: hex(0xe1) }, { host: '203.0.113.2', port: 443, pin: hex(0xe2) }], randomInt: () => 0, now: () => 0, ...extra });

// ── a liar ───────────────────────────────────────────────────────────────────────────────────────────────────────
test('a node that says "included" while the proof finds no coin of the payment: not made, not final, nothing freed', async () => {
  const client = stubClient({ scan: { tip: '1005', found: true, height: '1003' } });
  const nodeList = stubNodeList({ read: rightStates('PRESENT', 'PRESENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN') });
  const r = row();
  const update = await checkNodusActivity(r, { client, proofs: makeProofs(client, nodeList) });
  assert.equal(client.calls.scans, 1, 'the liar was asked');
  assert.equal(client.calls.asked.length, 1, 'and a proof was asked');
  assert.equal(update.status, 'included', 'its word makes the record "included", never final');
  assert.equal(update.note, PROOF_TEXTS.seen('1003'));
  assert.equal(update.freed, undefined); assert.equal(update.pf, undefined);
  assert.equal(client.calls.drops.length, 0);
});

test('a node that says the payment expired while an input is there before E: nothing is freed, nothing is called expired', async () => {
  const client = stubClient({ scan: { tip: '1500', found: false } });          // "the tip is past the expiry"
  const nodeList = stubNodeList({ read: rightStates('PRESENT', 'PRESENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN') });   // the proof: height 98 < E
  const update = await checkNodusActivity(row(), { client, proofs: makeProofs(client, nodeList) });
  assert.equal(client.calls.scans, 1);
  assert.notEqual(update.status, 'expired'); assert.equal(update.freed, undefined);
  assert.deepEqual(lockedInputs([{ ...row(), ...update }]), new Set([IN1, IN2]));
});

test('the liar swallows the payment: every input is there, 6 blocks later the check flags it to be sent again', async () => {
  const client = stubClient({});
  const nodeList = stubNodeList({ read: async () => ({ class: 'RIGHT', height: 1006, states: ['PRESENT', 'PRESENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN'] }) });
  const proofs = makeProofs(client, nodeList);
  const r = row();
  Object.assign(r, await checkNodusActivity(r, { client, proofs }));
  assert.equal(r.resendDue, true);
  assert.equal(client.calls.opens.length + client.calls.resends.length, 0, 'the check itself never sends');
  assert.equal(await proofs.resend(r), 'sent');
  assert.deepEqual(client.calls.resends, [{ intentId: INTENT, session: 1 }], 'only the intent id, over the second session');
  assert.equal(client.calls.opens.length, 1); assert.equal(client.calls.closes, 1);
  assert.equal(r.lastResend, 1006); assert.equal(r.resendDue, false);
});

test('sending again: another node than the one the main session is at; nothing for a record that is not flagged or whose bytes are gone', async () => {
  const client = stubClient({ fp: hex(0xe1) });
  const proofs = makeProofs(client, stubNodeList({ read: rightStates() }));
  const r = row({ resendDue: true, proofHeight: '1006' });
  assert.equal(await proofs.resend(r), 'sent');
  assert.equal(client.calls.opens[0].pin, hex(0xe2), 'not the node the main session is at');
  assert.equal(await proofs.resend(row({ resendDue: false })), 'none');
  const gone = stubClient({}); gone.kept = false;
  const none = createPaymentProofs({ client: gone, address: OWN, nodeList: stubNodeList({ read: rightStates() }), book: createCoinBook(), alternates: () => [{ host: '203.0.113.2', port: 443, pin: hex(0xe2) }] });
  const lost = row({ resendDue: true });
  assert.equal(await none.resend(lost), 'none');
  assert.equal(lost.resendDue, false); assert.equal(gone.calls.opens.length, 0, 'bytes lost with a restart: nothing is sent');
});

// Plan 9.1 step 6: "a key out of the verified validator set ... each time to another one"; 9.2: it rests during the lock.
test('sending again goes only to a validator of the verified set, each time to another one, and rests while two histories are known', async () => {
  const nodes = [0xe1, 0xe2, 0xe3, 0xe4].map((n, i) => ({ host: `203.0.113.${i + 1}`, port: 443, pin: hex(n) }));
  const client = stubClient({ fp: hex(0xe1) });
  const nodeList = stubNodeList({ read: rightStates(), validators: [hex(0xe1), hex(0xe2), hex(0xe3)] });
  let locked = false;
  nodeList.status = () => ({ locked });
  const proofs = makeProofs(client, nodeList, { webNodes: () => nodes, randomInt: () => 0 });
  const r = row({ proofHeight: '1006' });
  for (let i = 0; i < 4; i++) { r.resendDue = true; assert.equal(await proofs.resend(r), 'sent'); }
  assert.deepEqual(client.calls.opens.map(o => o.pin), [hex(0xe2), hex(0xe3), hex(0xe2), hex(0xe3)], 'never the main node (e1), never a node that is no validator (e4)');
  locked = true; r.resendDue = true;
  assert.equal(await proofs.resend(r), 'none');
  assert.equal(r.resendDue, false, 'what was due before the lock does not fire after it: the next check asks anew');
  assert.equal(client.calls.resends.length, 4);
  // the verified set cannot be had: nothing is sent
  const blind = makeProofs(stubClient({}), stubNodeList({ ok: false }), { webNodes: () => nodes });
  assert.equal(await blind.resend(row({ resendDue: true })), 'none');
});

// Plan 9.1 "When a node is marked bad for it".
test('a node that shows a payment as made while its coin is proven there at that height or later is left; any other report marks nobody', async () => {
  const run = async ({ block = '97', states, fp = hex(0xf1), moves = false, ...own }) => {
    const marked = [];
    const client = stubClient({ fp, scan: { tip: '1005', found: true, height: block } });
    if (moves) { let n = 0; client.serverFingerprint = () => (n++ % 2 ? hex(0xf2) : fp); }
    const proofs = makeProofs(client, stubNodeList({ read: rightStates(...states) }), { markBad: pin => marked.push(pin) });
    await checkNodusActivity(row({ fromHeight: '90', expiryHeight: '180', ...own }), { client, proofs });
    assert.equal(client.calls.asked.length, 1, 'the proof was asked');
    return marked;
  };
  const absent = ['ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN'];
  assert.deepEqual(await run({ states: ['PRESENT', 'PRESENT', ...absent] }), [hex(0xf1)]);
  assert.deepEqual(await run({ block: '98', states: ['PRESENT', 'GONE', ...absent] }), [hex(0xf1)], 'at the height of the proof (98)');
  assert.deepEqual(await run({ block: '99', states: ['PRESENT', 'PRESENT', ...absent] }), [], 'a block above the proof: no contradiction');
  assert.deepEqual(await run({ states: ['GONE', 'GONE', ...absent] }), [], 'the coins are used up');
  assert.deepEqual(await run({ states: ['DIFFERENT', 'ABSENT_NEVER_SEEN', ...absent] }), [], 'the wallet does not know the coin: nobody is marked');
  assert.deepEqual(await run({ states: ['PRESENT', 'PRESENT', ...absent], moves: true }), [], 'the session moved during the question: nobody is marked');
  // the payment was made, then coins with its inputs' ids came back: the node told the truth
  assert.deepEqual(await run({ states: ['PRESENT', 'PRESENT', ...absent], origins: [originOf(hex(0x51)), originOf(hex(0x52))] }), [], 'other coins under the same ids: nobody is marked');
  assert.deepEqual(await run({ states: ['PRESENT', 'PRESENT', ...absent], origins: undefined }), [], 'coins that were not proven before the payment: nobody is marked');
});

// The whole way of the finding above, over the record as it is saved: the inputs were spent, a coin with the first one's id is back
// and the node lists it with its new transaction; the tab is a new one (no `leaves`), the book knows the new coin or nothing.
test('a payment that was made is not called "not carried out" when a coin with the id of its input came back, after a restart either', async () => {
  const remade = { nullifier: IN1, amount: '1', txHash: hex(0x77), outputIndex: 0, unlockBlock: '0' };
  for (const known of [false, true]) {
    const client = stubClient({ list: [remade] });
    let compared;
    const nodeList = stubNodeList({ read: async args => { compared = args.coins[0].txHash; return { class: 'RIGHT', height: E + 1, states: ['PRESENT', 'GONE', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN'] }; }, newest: [E + 3] });
    const proofs = makeProofs(client, nodeList);
    if (known) proofs.book.prove(IN1, { amount: '1', txHash: hex(0x77), outputIndex: 0 }, E);
    const update = await checkNodusActivity(row({ leaves: undefined }), { client, proofs });
    assert.deepEqual([...compared], [...Buffer.from(hex(0x77), 'hex')], 'the leaf of the coin that is there now was compared');
    assert.deepEqual([update.status, update.pf, update.freed], ['unverified', true, [IN1]]);
    assert.doesNotMatch(update.note, /Not carried out|free again/);
    assert.equal(proofs.book.get(IN1).txHash, hex(0x77), 'the coin that is there now can be spent and is known');
  }
  // the same record with its own coin still there: not carried out, as before
  const client = stubClient({ list: [{ ...remade, amount: '60', txHash: hex(0x41) }] });
  const own = await checkNodusActivity(row({ leaves: undefined }), { client, proofs: makeProofs(client, stubNodeList({ read: async () => ({ class: 'RIGHT', height: E + 1, states: ['PRESENT', 'DIFFERENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN'] }), newest: [E + 3] })) });
  assert.deepEqual([own.status, own.freed], ['expired', [IN1, IN2]]);
  // no list of coins could be read and the wallet knows no leaf: nothing is ended by that
  const mute = stubClient({}); mute.list = async () => { throw new Error('busy'); };
  const none = await checkNodusActivity(row({ leaves: undefined }), { client: mute, proofs: makeProofs(mute, stubNodeList({ read: rightStates('DIFFERENT', 'DIFFERENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN'), newest: [E + 3] })) });
  assert.equal(none.pf, undefined); assert.equal(none.freed, undefined); assert.equal(mute.calls.asked.length, 0);
});
test('the book: a coin that comes back under its id is another coin', () => {
  const book = createCoinBook();
  book.prove(IN1, { amount: '60', txHash: hex(0x41), outputIndex: 0 }, 90, { own: true });
  book.prove(IN1, { amount: '60', txHash: hex(0x41), outputIndex: 0 }, 95);
  assert.deepEqual([book.get(IN1).first, book.get(IN1).own, book.get(IN1).height], [90, true, 95], 'the same coin keeps its first height');
  book.prove(IN1, { amount: '1', txHash: hex(0x77), outputIndex: 0 }, 120);
  assert.deepEqual([book.get(IN1).first, book.get(IN1).own, book.get(IN1).height], [120, false, 120]);
});

test('step 3 end to end: a created coin proven makes the record final, free coins listed, the module\'s copy wiped', async () => {
  const client = stubClient({ list: [] });
  const nodeList = stubNodeList({ read: rightStates('GONE', 'GONE', 'PRESENT', 'PRESENT') });
  const proofs = makeProofs(client, nodeList);
  const update = await checkNodusActivity(row(), { client, proofs });
  assert.deepEqual([update.status, update.pf, update.note], ['confirmed', true, 'Payment made: checked.']);
  assert.deepEqual(update.freed, []);
  assert.deepEqual(client.calls.drops, [INTENT]);
  assert.equal(proofs.book.has(OUT2), true, 'the change coin is remembered as proven; the recipient\'s is not ours');
  assert.equal(proofs.book.has(OUT1), false);
  assert.equal(proofs.book.has(IN1), false, 'a spent coin is not remembered');
});

test('step 4 end to end: the refund coin is asked only when the node lists it, and its leaf is the node\'s listing', async () => {
  const listed = [{ nullifier: REFUND, amount: '33' }];
  const client = stubClient({ list: listed });
  const seen = [];
  const nodeList = stubNodeList({ read: async args => { seen.push(args.coins.map(c => [c.amount, c.outputIndex])); return { class: 'RIGHT', height: 98, states: ['GONE', 'PRESENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN', 'PRESENT'] }; } });
  const update = await checkNodusActivity(row(), { client, proofs: makeProofs(client, nodeList) });
  assert.deepEqual([update.status, update.pf, update.freed], ['failed', true, [IN2]]);
  assert.deepEqual(seen[0].at(-1), [33n, 300], 'the refund coin: the listed amount, output number 300');
  // not listed: not asked
  const client2 = stubClient({ list: [] });
  let width = 0;
  await checkNodusActivity(row(), { client: client2, proofs: makeProofs(client2, stubNodeList({ read: async args => { width = args.keys.length; return { class: 'RIGHT', height: 98, states: ['PRESENT', 'PRESENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN'] }; } })) });
  assert.equal(width, 4);
});

test('a coin with no remembered leaf is compared with nothing: a coin that is there is DIFFERENT, never PRESENT', async () => {
  const client = stubClient({});
  let expected;
  const nodeList = stubNodeList({ read: async args => { expected = args.coins; return { class: 'RIGHT', height: 98, states: ['DIFFERENT', 'DIFFERENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN'] }; } });
  const restored = row({ leaves: undefined });
  const update = await checkNodusActivity(restored, { client, proofs: makeProofs(client, nodeList) });
  assert.equal(expected[0].amount, 0n, 'the placeholder matches no real coin');
  assert.equal(update.freed, undefined);
});

// ── no proof: the payment stays as it was shown (step 9) ─────────────────────────────────────────────────────────
test('no proof can be had: nothing changes, nothing is freed, every reason', async () => {
  const reasons = [
    ['a lock', { ok: false, reason: 'locked' }], ['being checked', { ok: false, reason: 'being-checked' }], ['could not check', { ok: false, reason: 'could-not-check' }],
    ['no starting block', { ok: false, reason: 'no-starting-block' }]
  ];
  for (const [what, options] of reasons) {
    const client = stubClient({ scan: { tip: '1500', found: false } });
    const update = await checkNodusActivity(row(), { client, proofs: makeProofs(client, stubNodeList(options)) });
    assert.equal(update.status, 'pending', what); assert.equal(update.note, PROOF_TEXTS.noProof, what);
    assert.equal(update.freed, undefined, what); assert.equal(update.pf, undefined, what);
    assert.equal(client.calls.asked.length, 0, `${what}: the node was not asked a question the wallet could not judge`);
  }
  // the proof came but the module did not accept it
  for (const cls of ['BAD_NODE', 'UNKNOWN_GENERATION', 'TOO_OLD', 'NOT_READABLE', 'NO_HEADER', 'CALLER', 'ASK_AGAIN']) {
    const client = stubClient({ scan: { tip: '1500', found: false } });
    const update = await checkNodusActivity(row(), { client, proofs: makeProofs(client, stubNodeList({ read: async () => ({ class: cls, height: 98, states: ['PRESENT', 'PRESENT', 'PRESENT', 'PRESENT'] }) })) });
    // a header that is not there yet is waited for; anything else is asked once more, at another node (plan 9.2)
    assert.deepEqual(client.calls.asked.map(a => a.session), cls === 'NO_HEADER' ? [0] : [0, 1], cls);
    assert.equal(update.freed, undefined, cls); assert.equal(update.pf, undefined, cls); assert.notEqual(update.status, 'expired', cls);
  }
  // the node refused or was busy
  for (const error of [Object.assign(new Error('busy'), { busy: true }), new Error('no answer')]) {
    const client = stubClient({ scan: { tip: '1500', found: false } }); client.proofError = error;
    const update = await checkNodusActivity(row(), { client, proofs: makeProofs(client, stubNodeList({ read: rightStates('PRESENT', 'PRESENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN') })) });
    assert.equal(update.freed, undefined); assert.equal(update.pf, undefined);
  }
  // a module without the proof group, and no proofs object at all
  const bare = stubClient({ scan: { tip: '1500', found: false }, proofable: false });
  assert.equal((await checkNodusActivity(row(), { client: bare, proofs: makeProofs(bare, stubNodeList({ read: rightStates() })) })).freed, undefined);
  assert.equal((await checkNodusActivity(row(), { client: bare })).status, 'pending');
});

test('the occasion rule: the light client moves forward, newestVerified() is read, the node is asked, the module reads with THAT height', async () => {
  const client = stubClient({});
  const nodeList = stubNodeList({ newest: [100, 104], read: rightStates('PRESENT', 'PRESENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN') });
  const order = [];
  const ask = client.stateProof;
  client.stateProof = async request => { order.push('ask'); nodeList.events.push('ask'); return ask(request); };
  await checkNodusActivity(row(), { client, proofs: makeProofs(client, nodeList) });
  // the light client is moved forward and the height read; the node is asked OUTSIDE the light lock (the wallet's queue may be
  // held by a user flow); the light client is moved forward again and the module reads the answer with the first height
  assert.deepEqual(nodeList.events.map(e => (Array.isArray(e) ? e[0] : e)), ['forward', 'newest', 'ask', 'forward', 'newest', 'read'], 'the second reading only says how old the answer is');
  assert.deepEqual(nodeList.events.at(-1), ['read', 100], 'the height read BEFORE the question, not the one read later');
  assert.ok(FRESH_SECONDS > 0 && FRESH_SECONDS <= 30 * 5);
});

test('one proof for a payment in 6 blocks: a second check at once asks nobody again', async () => {
  const client = stubClient({});
  let now = 0;
  const proofs = makeProofs(client, stubNodeList({ read: rightStates('PRESENT', 'PRESENT', 'ABSENT_NEVER_SEEN', 'ABSENT_NEVER_SEEN') }), { now: () => now });
  const r = row();
  await checkNodusActivity(r, { client, proofs });
  await checkNodusActivity(r, { client, proofs });
  assert.equal(client.calls.asked.length, 1);
  now += 6 * 5 * 1000;
  await checkNodusActivity(r, { client, proofs });
  assert.equal(client.calls.asked.length, 2);
});

// ── names ─────────────────────────────────────────────────────────────────────────────────────────────────────────
function nameClient({ found, owner = hex(0xcc), entry = true, proofs }) {
  return {
    state: 'ready', nameable: true, serverFingerprint: () => hex(0xe1),
    nameLookup: async () => (found ? { found: true, owner, registeredHeight: '900', committedHeight: '1000' } : { found: false, committedHeight: '1000' }),
    // the session is at one node before and after the question (sameEntryNode reads it on both sides); `entry` says whether it is an entry node
    serverFingerprint: () => hex(0xe1),
    verifier: { proofs, isEntry: () => entry, entryNode: () => entry }
  };
}
test('a chain name is proven before money goes to it; a liar is refused', async () => {
  const state = s => ({ proveName: async () => ({ state: s, height: 98 }) });
  const ok = await resolveChainName(nameClient({ found: true, proofs: state('OWNED') }), 'alice');
  assert.equal(ok.provenHeight, '98'); assert.equal(ok.owner, hex(0xcc));
  for (const s of ['OTHER', 'FREE']) await assert.rejects(resolveChainName(nameClient({ found: true, proofs: state(s) }), 'alice'), error => error.message === NAME_NOT_CONFIRMED_TEXT, s);
  // the node says "not found": a name the chain gives to somebody is a lie; a free one is true
  await assert.rejects(resolveChainName(nameClient({ found: false, proofs: state('OWNED') }), 'alice'), error => error.message === NAME_NOT_CONFIRMED_TEXT);
  await assert.rejects(resolveChainName(nameClient({ found: false, proofs: state('FREE') }), 'alice'), /No one has registered/);
});

test('a name with no proof: an entry node\'s answer counts and is marked; a node the wallet did not come with is never used alone', async () => {
  const none = { proveName: async () => ({ unavailable: 'locked' }) };
  const entry = await resolveChainName(nameClient({ found: true, proofs: none, entry: true }), 'alice');
  assert.equal(entry.reportedByOne, true); assert.equal(entry.provenHeight, undefined);
  await assert.rejects(resolveChainName(nameClient({ found: true, proofs: none, entry: false }), 'alice'), /could not be checked yet/);
});

test('proveName: the key is the name, the module reads the answer with the height read before the question', async () => {
  const client = stubClient({});
  const nodeList = stubNodeList({ newest: [77], read: async args => ({ class: 'RIGHT', height: 76, state: 'OWNED', args }) });
  const proofs = makeProofs(client, nodeList);
  const out = await proofs.proveName({ name: 'alice', owner: hex(0xcc), registeredHeight: 900n });
  assert.deepEqual([out.state, out.height], ['OWNED', 76]);
  assert.equal(client.calls.asked[0].leg, 4);
  assert.deepEqual([...client.calls.asked[0].keys[0]], [...new TextEncoder().encode('alice')]);
  assert.deepEqual(nodeList.events.at(-1), ['name', 77]);
  const locked = await makeProofs(stubClient({}), stubNodeList({ ok: false, reason: 'locked' })).proveName({ name: 'alice', owner: hex(0xcc), registeredHeight: 900n });
  assert.deepEqual(locked, { unavailable: 'locked' });
});

// ── new coins and the balance ─────────────────────────────────────────────────────────────────────────────────────
const listedCoin = (id, amount) => ({ nullifier: id, amount, txHash: hex(0x61), outputIndex: 0, unlockBlock: '0' });
test('a coin not seen before is "being checked" until its leaf is proven; the proven value is remembered', async () => {
  const client = stubClient({});
  const coins = [listedCoin(hex(0x71), '500'), listedCoin(hex(0x72), '25')];
  const proofs = makeProofs(client, stubNodeList({ read: rightStates('PRESENT', 'DIFFERENT') }));
  const out = await proofs.proveCoins(coins, { complete: true });
  assert.deepEqual(out.checking.map(c => c.nullifier), [hex(0x72)], 'a coin found with another leaf stays "being checked"');
  assert.equal(proofs.book.has(hex(0x71)), true); assert.equal(proofs.book.get(hex(0x71)).height, 98);
  // the next time the proven coin is not asked again
  client.calls.asked.length = 0;
  await proofs.proveCoins(coins, { complete: true });
  assert.equal(client.calls.asked[0].keys.length, 1);
  client.calls.opens.length = 0;
  // a coin missing from a whole listing is NOT deleted on the listing's word: it is asked at another entry node over the second
  // session; "gone" there removes it (round 2, point 14)
  const marks = [];
  const second = makeProofs(client, stubNodeList({ read: rightStates('GONE') }), { markBad: pin => marks.push(pin) });
  second.book.prove(hex(0x71), { amount: '500', txHash: hex(0x61), outputIndex: 0 }, 90);
  await second.proveCoins([coins[1]], { complete: true });
  assert.equal(client.calls.opens.length, 1, 'the second session was opened');
  assert.equal(client.calls.asked.at(-1).session, 1, 'the question went over the second session');
  assert.equal(second.book.has(hex(0x71)), false);
  // no light client: everything is being checked, nothing asked
  assert.equal(marks.length, 0);
  const nobody = makeProofs(stubClient({}), stubNodeList({ ok: false, reason: 'locked' }));
  assert.equal((await nobody.proveCoins(coins)).checking.length, 2);
});

// Plan 9, row "A coin the wallet knew is missing": "at a height at or above the height of that node's list, and that list said it
// was complete". Fails on the code before the change: a coin spent after the listing marked an honest node.
test('a missing coin that is still there: it stays, and the node is marked only for a complete listing that is not newer than the proof', async () => {
  const run = async ({ height, pending = new Set(), first = 90 }) => {
    const marks = [], client = stubClient({ fp: hex(0xf1) });
    const proofs = makeProofs(client, stubNodeList({ read: rightStates('PRESENT') }), { markBad: pin => marks.push(pin), pendingInputs: () => pending });
    proofs.book.prove(hex(0x71), { amount: '500', txHash: hex(0x61), outputIndex: 0 }, first);
    await proofs.proveCoins([], { complete: true, height, lister: hex(0xf1) });
    assert.equal(proofs.book.has(hex(0x71)), true);
    return { marks, asked: client.calls.asked.length };
  };
  assert.deepEqual(await run({ height: '98' }), { marks: [hex(0xf1)], asked: 1 }, 'the proof is of height 98');
  assert.deepEqual(await run({ height: '99' }), { marks: [], asked: 1 }, 'the listing is newer: the coin may have been spent since');
  assert.deepEqual(await run({ height: null }), { marks: [], asked: 1 });
  // Fails on the code before the change (final review, a note of the wallet report): a node one block behind was marked for 7 days.
  assert.deepEqual(await run({ height: '96', first: 97 }), { marks: [], asked: 1 }, 'the coin was first proven above the listing\'s height: the node had not seen its block yet');
  assert.deepEqual(await run({ height: '97', first: 97 }), { marks: [hex(0xf1)], asked: 1 }, 'at that very height it was there');
  assert.deepEqual(await run({ height: '98', pending: new Set([hex(0x71)]) }), { marks: [], asked: 0 }, 'a coin of a payment that is not final is judged with the payment');
});

// Fails on the code before the change: with every listed coin proven, a coin the node left out was never asked about.
test('the balance starts a round for a coin the list leaves out, and paces it while there is no answer', async () => {
  let t = 0, coins = [];
  const client = Object.assign(stubClient({ fp: hex(0xf1) }), { fingerprint: OWN, balance: async () => ({ total: '0', spendable: '0', tokens: [] }), list: async () => ({ tip: '98', coins, truncated: false }), tokenPins: () => [], tokenable: false });
  let answer = { class: 'NO_HEADER', height: 98 };
  const marks = [];
  const proofs = makeProofs(client, stubNodeList({ read: async args => (answer.class === 'RIGHT' ? { ...answer, states: args.keys.map(() => 'PRESENT') } : answer) }), { now: () => t, markBad: pin => marks.push(pin) });
  proofs.book.prove(hex(0x71), { amount: '500', txHash: hex(0x61), outputIndex: 0 }, 90);
  assert.equal(proofs.missesKnown([]), true);
  assert.equal(proofs.missesKnown([listedCoin(hex(0x71), '500')]), false);
  const read = async () => { await balances('nodus', OWN, undefined, { client, proofs }); await proofs.idle(); };
  await read();
  assert.equal(client.calls.asked.length, 1, 'the missing coin is asked about');
  await read();
  assert.equal(client.calls.opens.length, 1, 'not at every balance read');
  t = 31_000; answer = { class: 'RIGHT', height: 98 };
  await read();
  assert.deepEqual([client.calls.asked.length, marks], [1, [hex(0xf1)]], 'the kept answer is judged: the coin is there, the node is marked');
  assert.equal(proofs.book.has(hex(0x71)), true);
});

// Fails on the code before the change: the key was read after the proof, so the node the session had moved to was marked.
test('the node that left out a coin is the one that gave the list, not the one the session is at when the proof comes', async () => {
  const run = async ({ at, during }) => {
    const marks = [];
    let fp = at;
    const client = Object.assign(stubClient({}), { serverFingerprint: () => fp, fingerprint: OWN, balance: async () => ({ total: '0', spendable: '0', tokens: [] }), tokenPins: () => [], tokenable: false,
      list: async () => { if (during === 'list') fp = hex(0xf2); return { tip: '98', coins: [], truncated: false }; } });
    const proofs = makeProofs(client, stubNodeList({ read: rightStates('PRESENT') }), { markBad: pin => marks.push(pin) });
    proofs.book.prove(hex(0x71), { amount: '500', txHash: hex(0x61), outputIndex: 0 }, 90);
    const open = client.withSecond; client.withSecond = async (target, use) => { if (during === 'proof') fp = hex(0xf2); return open(target, use); };
    await balances('nodus', OWN, undefined, { client, proofs }); await proofs.idle();
    assert.equal(client.calls.asked.length, 1); assert.equal(proofs.book.has(hex(0x71)), true);
    return marks;
  };
  assert.deepEqual(await run({ at: hex(0xf1) }), [hex(0xf1)]);
  assert.deepEqual(await run({ at: hex(0xf1), during: 'proof' }), [hex(0xf1)], 'moved while the proof was made: the lister is still the one');
  assert.deepEqual(await run({ at: hex(0xf1), during: 'list' }), [], 'moved during the listing: nobody is marked');
  assert.deepEqual(await run({ at: '' }), [], 'a node whose key is not known is not marked');
});

test('a coin that one of our own payments made is our own in the book: it never confirms a received line', async () => {
  const proofs = makeProofs(stubClient({}), stubNodeList({ read: rightStates('PRESENT') }), { ownIntents: () => new Set([hex(0x61)]) });
  await proofs.proveCoins([listedCoin(hex(0x71), '500')]);
  assert.equal(proofs.book.get(hex(0x71)).own, true);
  assert.equal(markProvenIncoming([{ dir: 'in', units: '500', height: '1' }], proofs.book)[0].proven, false);
});

// The screen's tracker starts anew when a network is chosen and drops the answer of the round that is under way. Fails on the
// code before the change: the next rounds were "paced" and the payment stayed open until a round was not interrupted.
test('a payment that a proof ended is said to be ended again, without another question', async () => {
  let t = 0;
  const client = stubClient({}), lines = [];
  const proofs = makeProofs(client, stubNodeList({ read: async args => ({ class: 'RIGHT', height: 98, states: args.keys.map((_, i) => (i === args.keys.length - 1 ? 'PRESENT' : 'ABSENT_NEVER_SEEN')) }) }), { now: () => t, log: line => lines.push(line) });
  const r = row();
  const first = await proofs.checkPayment(r);
  assert.equal(first.final, 'confirmed');
  t = 1000;
  assert.deepEqual(await proofs.checkPayment(r), first);
  assert.equal(client.calls.asked.length, 1);
  assert.deepEqual(lines.filter(l => /not decided/.test(l)), []);
});

test('a right proof that does not end the payment is said once in the log, and again only when it says something else', async () => {
  let t = 0, input = 'PRESENT';
  const client = stubClient({}), lines = [];
  const proofs = makeProofs(client, stubNodeList({ read: async args => ({ class: 'RIGHT', height: 98, states: args.keys.map((_, i) => (i === 0 ? input : 'ABSENT_NEVER_SEEN')) }) }), { now: () => t, log: line => lines.push(line) });
  const r = row(), said = () => lines.filter(l => /not decided yet/.test(l));
  assert.equal((await proofs.checkPayment(r)).final, null);
  assert.equal(said().length, 1); assert.match(said()[0], /proof of block 98: the payment is not decided yet \(coins used PRESENT/);
  t = 60_000; await proofs.checkPayment(r);
  assert.equal(said().length, 1);
  t = 120_000; input = 'ABSENT_NOT_AFTER'; await proofs.checkPayment(r);
  assert.equal(said().length, 2);
});

// Fails on the code before the change: an answer kept for other keys was never dropped, and the payment was asked at every tick.
test('a kept answer that became too old, or that is for other keys, does not keep a payment from being paced', async () => {
  let t = 0, list = [];
  const client = Object.assign(stubClient({}), { list: async () => ({ tip: '1005', coins: list, truncated: false }) });
  let answer = { class: 'NO_HEADER', height: 98 };
  const proofs = makeProofs(client, stubNodeList({ read: async args => (answer.class === 'RIGHT' ? { ...answer, states: args.keys.map(() => 'PRESENT').map((s, i) => (i < 2 ? s : 'ABSENT_NEVER_SEEN')) } : answer) }), { now: () => t });
  const r = row();
  assert.equal((await proofs.checkPayment(r)).unavailable, 'no-header');
  list = [{ nullifier: REFUND, amount: '5' }];                                       // the refund coin is listed now: other keys
  answer = { class: 'RIGHT', height: 98 };
  t = 1000;
  assert.equal((await proofs.checkPayment(r)).unavailable, undefined);
  assert.equal(client.calls.asked.length, 2);
  t = 2000;
  assert.equal((await proofs.checkPayment(r)).unavailable, 'paced', 'no answer is left behind');
  assert.equal(client.calls.asked.length, 2);
});

test('the balance hands out the part being checked at once and proves the rest in the background', async () => {
  const client = Object.assign(stubClient({}), {
    balance: async () => ({ total: '525', spendable: '525', tokens: [] }), list: async () => ({ tip: '1', coins: [listedCoin(hex(0x71), '500'), listedCoin(hex(0x72), '25')], truncated: false }), tokenPins: () => [], tokenable: false
  });
  const proofs = makeProofs(client, stubNodeList({ read: rightStates('PRESENT', 'ABSENT_NEVER_SEEN') }));
  // a first opening: nothing is proven; the read does not wait for the proof; the sum is the node's, `checking` says all of it
  const first = await balances('nodus', OWN, undefined, { client, proofs });
  assert.equal(first[0].balance, '0.00000525'); assert.equal(first[0].checking, '0.00000525');
  await proofs.idle();
  // the next read: the proven coin is no longer "being checked", the other one still is
  const second = await balances('nodus', OWN, undefined, { client, proofs });
  assert.equal(second[0].balance, '0.00000525'); assert.equal(second[0].checking, '0.00000025');
  await proofs.idle();
  const plain = await balances('nodus', OWN, undefined, { client });
  assert.equal(plain[0].balance, '0.00000525'); assert.equal(plain[0].checking, undefined);
});

// ── a user flow holds the wallet's queue: no proof round may wait for it while it waits for the light lock ─────────────
test('a payment being prepared (a user flow) and a proof round of the tracker do not wait for each other', async () => {
  const { createNodusClient } = await import('../src/nodus/client.js');
  const { createMockNodusModule, FINGERPRINT: FP } = await import('./nodus-mock-module.js');
  const mock = createMockNodusModule({ proofs: true });
  const client = createNodusClient({ factory: mock.factory, setInterval: () => 7, clearInterval: () => {} });
  await client.unlock({ seed: new Uint8Array(32).fill(5), fingerprint: FP });
  // the real light lock (one use at a time, as node-book.js withLight): a stand-in that takes its turns the same way
  let tail = Promise.resolve();
  const exclusive = work => { const run = tail.then(work, work); tail = run.then(() => {}, () => {}); return run; };
  const nodeList = { withLight: use => exclusive(async () => ({ ok: true, value: await use({ newestVerified: () => 100, checkCoinsProof: async () => ({ class: 'RIGHT', height: 98, states: ['PRESENT'] }), checkNamesProof: async ({ items }) => ({ class: 'RIGHT', height: 98, states: items.map(() => 'OWNED') }) }) })) };
  mock.state.proofAnswers.push(Uint8Array.of(1));
  const proofs = createPaymentProofs({ client, address: FP, nodeList, book: createCoinBook() });
  const deadline = ms => new Promise((_, reject) => setTimeout(() => reject(new Error('waited for each other')), ms));
  // the tracker's round (top-level client) starts first and holds the light lock between its two steps; the flow then asks for
  // the verified height and the name through the same lock, while it holds the queue
  const tracker = proofs.checkPayment({ chain: 'nodus', hash: INTENT, to: TO, inputs: [IN1], expiryHeight: String(E), base: '1000', created: [] }, { force: true });
  const flow = client.userFlow(async view => {
    const height = await nodeList.withLight(light => light.newestVerified());
    const named = await proofs.proveName({ name: 'alice', owner: hex(0xcc), registeredHeight: 900n, client: view });
    return { height, named };
  });
  const [t, f] = await Promise.race([Promise.all([tracker, flow]), deadline(2000)]);
  assert.equal(f.height.ok, true); assert.equal(f.named.state, 'OWNED');
  assert.equal(t.unavailable, undefined);
  assert.equal(mock.state.asked.length >= 2, true, 'both asked the node');
  client.lock();
});

test('a received line counts only when a coin of its amount that the wallet proved is there for it; each coin counts once', () => {
  const book = createCoinBook();
  book.prove(hex(0x71), { amount: '500', txHash: hex(0x61), outputIndex: 0 }, 98);
  const line = (key, units, extra = {}) => ({ key, dir: 'in', units, token: '0'.repeat(128), height: '90', ...extra });
  const rows = markProvenIncoming([line('a', '500'), line('b', '500'), line('c', '25'), { key: 'd', dir: 'out', units: '5' }, line('e', '500', { token: hex(0x77) })], book);
  assert.deepEqual(rows.map(r => r.proven), [true, false, false, undefined, false]);
  // round 2, point 23: a line of a block ABOVE the height at which the coin was first proven cannot borrow it, and the wallet's own
  // coin (change, refund) never counts as a received payment
  assert.equal(markProvenIncoming([line('x', '500', { height: '99' })], book)[0].proven, false, 'an invented line of a later block');
  book.prove(hex(0x72), { amount: '7', txHash: hex(0x62), outputIndex: 1 }, 98, { own: true });
  assert.equal(markProvenIncoming([line('y', '7')], book)[0].proven, false, 'the wallet\'s own change');
});

test('the book: saved and read back; one bad entry makes the list unreadable, never half of it', () => {
  const book = createCoinBook();
  book.prove(hex(0x71), { amount: '500', txHash: hex(0x61), outputIndex: 3, unlockBlock: '9' }, 98);
  book.prove(hex(0x72), { amount: '7', tokenId: hex(0x55), txHash: hex(0x62), outputIndex: 0 }, 99);
  const saved = JSON.parse(JSON.stringify(book.toSaved()));
  const back = createCoinBook(saved);
  assert.deepEqual(back.toSaved(), book.toSaved());
  assert.deepEqual(back.leaf(hex(0x71), OWN).amount, 500n);
  assert.equal(back.leaf(hex(0x71), OWN).provenPresentHeight, 98);
  assert.throws(() => fromSavedCoins([...saved, ['zz', '1', '', hex(1), 0, '0', 1]]), /Invalid saved coins/);
  assert.throws(() => fromSavedCoins([saved[0], saved[0]]), /Invalid saved coins/);
  assert.throws(() => fromSavedCoins('x'), /Invalid saved coins/);
  assert.equal(leafOf({ id: hex(1), owner: OWN, amount: '5', txHash: hex(2), outputIndex: 1 }).id.length, 64);
  assert.equal(hexToBytes('0aff')[1], 255);
});

// ── the expiry height ────────────────────────────────────────────────────────────────────────────────────────────
test('expiryHeightFor counts from the verified height and judges a rule change against the node\'s own tip too', () => {
  const rules = { generation: 1n, gen2Height: 0n, tip: 900n };
  assert.equal(expiryHeightFor(1000n, rules, 5000n), 1090n, 'a far-ahead tip of the node never moves the expiry');
  const change = { generation: 1n, gen2Height: 1050n, tip: 900n };
  assert.equal(expiryHeightFor(1000n, change, 1000n), 1049n);
  assert.throws(() => expiryHeightFor(1000n, change, 1049n), /switches to new transaction rules/, 'judged against the larger of the two tips');
});

// ── the price of a gas unit ──────────────────────────────────────────────────────────────────────────────────────
test('the gas price is the chain\'s: proven with the settings, 0 when there is no row; nothing proven gives none', async () => {
  const asked = [];
  const settingsList = (value, ok = true) => ({ withLight: async use => ({ ok: true, value: await use({ newestVerified: () => 100, refreshList: async () => ({ ok }), settingsAt: async (param, height) => { asked.push([param, height]); return value; } }) }) });
  const client = stubClient({});
  assert.equal(await makeProofs(client, settingsList('3')).provenGasPrice(), 3n);
  assert.deepEqual(asked.at(-1), [5, 101], 'parameter 5, the value in force at the next block');
  assert.equal(await makeProofs(client, settingsList(null)).provenGasPrice(), 0n, 'no row: the rule is off');
  assert.equal(await makeProofs(client, settingsList('3', false)).provenGasPrice(), null, 'the settings were not proven');
  assert.equal(await makeProofs(client, stubNodeList({ ok: false, reason: 'locked' })).provenGasPrice(), null);
  assert.equal(await makeProofs(client, { withLight: async () => { throw new Error('x'); } }).provenGasPrice(), null);
});
