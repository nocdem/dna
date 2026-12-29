// What the wallet knows about a sent payment because a PROOF says so — package W2 of docs/plans/approved/2026-12-29-
// wallet-node-list.md (6.4 points 4 to 9, 6.8, 9.1, 9.2, 9.3).
//
// WHAT IT DOES
//   judgePayment()      the table of 9.1 as one pure decision: the states of the input coins, of the coins the payment
//                       creates and of its refund coin, the proof's height and the payment's expiry in; the step, the
//                       record's new status, the coins that are free and whether to send again out.
//   createCoinBook()    what the wallet remembers of each coin it proved (9.3): the leaf the chain holds and the height
//                       of the proof. It is kept inside the encrypted history record (src/activity-storage.js).
//   createPaymentProofs() the part that asks: it makes one light client ready (src/nodus/node-book.js withLight),
//                       reads the newest verified height, asks ONE node for the proof over the wallet's own session,
//                       lets the light module read it (src/nodus/light.js checkCoinsProof) and applies judgePayment.
//                       Sending again is a separate function (resendDue): the code that watches records never sends.
//
// WHAT RESTS ON A NODE'S WORD HERE: nothing that frees a coin or calls a payment expired or made. A node may refuse,
// be late or lie; a lie is read by the light module as DIFFERENT, GONE or ABSENT and never as PRESENT. "No proof" (a
// lock, a header that is not verified yet, a proof too old, a proof that cannot be read, a busy node, a missing module)
// changes nothing: the payment stays as it was shown and its coins stay held (plan 9.2).
//
// THE OCCASION RULE (9.3, "How old it may be"): before a proof decides anything about money, the light client has been
// moved forward in the SAME occasion (update() ended 'ok') or its newest verified block is not older than the time of
// 30 blocks; only then is newestVerified() read, and only then is the question asked. A node that answers with a true
// proof of yesterday is then refused by the light module's own 30-block rule.

export const BLOCK_SECONDS = 5;                      // the longest usual gap of one block; the plan's 4.7 s, rounded up
export const PROOF_WINDOW_BLOCKS = 30;               // 9.3: a proof counts at most 30 blocks below the newest verified
export const FRESH_SECONDS = PROOF_WINDOW_BLOCKS * BLOCK_SECONDS;
export const COIN_WAIT_MS = 75_000;                 // a new coin: the longest gap of two blocks is 60 s on a chain with no payments
export const PRICE_WAIT_MS = 4 * BLOCK_SECONDS * 1000;   // a payment that is being built waits this long for the block after the answer
export const RESEND_EVERY_BLOCKS = 6;                // 9.1 step 6, and the pace of one proof for one payment (6.5)
export const MAX_RECORDS_NOT_FINAL = 100;            // activity-storage.js ACTIVITY_MAX_ROWS: a saved record that is not final
export const BOOK_MAX_COINS = 1000;                  // 9.3: at most 1000 coins in the history record

const HEX128 = /^[0-9a-f]{128}$/, DEC = /^(0|[1-9]\d{0,19})$/;
const ZERO128 = '0'.repeat(128);
const FEEREF_INDEX = 300;                            // nodus_witness_rt_native.c RTN_FEEREF_INDEX: the refund coin's output number
const GAS_PRICE_PARAM = 5;                           // dnac.h DNAC_CFG_GAS_PRICE_RAW_PER_UNIT: the chain setting of the gas unit's price

// ── the words (plan 9.1; English, short, for people who know nothing technical) ─────────────────────────────────────
export const PROOF_TEXTS = Object.freeze({
  waiting: expiry => `Waiting for inclusion; valid until block ${expiry}.`,
  seen: block => `Seen in block ${block} (reported by one node), being checked.`,
  made: 'Payment made: checked.',
  failed: 'This payment failed. The fee was taken, the rest came back.',
  spent: 'Coins of this payment were spent. Whether it was made could not be checked.',
  spentReport: block => `Coins of this payment were spent. Whether it was made could not be checked. One node reported it in block ${block}.`,
  freeAgain: expiry => `Not carried out before block ${expiry}; its coins are free again.`,
  notCarried: 'Not carried out. One of its coins was spent; a failed payment pays its fee.',
  unknown: 'It could not be checked whether this payment was made. Ask the recipient.',
  noProof: 'The result of this payment could not be checked yet. Its coins stay held until it can.',
  sentAgain: 'Sent again',
  tooMany: 'Too many payments are waiting for their check. Nothing was sent.'
});

// ── the decision of 9.1 ─────────────────────────────────────────────────────────────────────────────────────────────
// states: one of PRESENT, DIFFERENT, GONE, ABSENT_NOT_AFTER, ABSENT_NEVER_SEEN (src/nodus/light.js COIN_STATE), each
// counted only when the proof's class was RIGHT (the caller does not pass anything else).
//   inputs   the states of the input coins, in the record's order, as inputState gives them (below): PRESENT is the very coin the
//            payment was to spend; REMADE and THERE are a coin with its id that is not, or not known to be, that coin
//   created  the states of the coins this payment creates ([] = this kind of record has no list of them)
//   refund   the state of the refund coin, or null when it was not asked
//   h        the height of the proof; expiry E (BigInt or number); sentHeight: the verified height the expiry counts
//            from (0 = unknown); lastResend: the height of the last send again (0 = none); reportedBlock: what one node
//            said (null = nothing)
// -> { step, final: null | 'confirmed' | 'failed' | 'expired' | 'unverified', status, note, free: [index of an input],
//      resend: boolean }
// TWO QUESTIONS, answered apart:
//   "Was the payment made?" Only PRESENT says no, at or after E: the coin it was to spend is still there. An id alone says nothing:
//     a coin's id is made of its owner and a seed anybody can read in the transaction that made it, and the chain lets an id come
//     back once its coin was spent. So whoever was paid could spend at once, send the payer a coin with the id of a used-up input,
//     and the payer would read "not carried out" and pay again (plan 9.1: always the whole leaf, never presence alone).
//   "Which coins may be used again?" At or after E every coin whose id is there: the payment can take none of them any more. Without
//     this the coins of a payment whose inputs the wallet cannot tell apart would stay held for ever.
// ABSENT_NEVER_SEEN says nothing (a coin that was never proven may never have existed), GONE says it is spent, and
// ABSENT_NOT_AFTER (absent in a proof that is not newer than the one that found it) asks for another proof.
//
// inputState: what the module says about an input, read against the coin the payment was built with. `origin`: the start of the id of
// the transaction that made that coin, kept in the record when the coin was PROVEN before the payment left the wallet (originOf; '' =
// it was not); a transaction id never comes twice, so another one is another coin. `txHash`: the transaction in the leaf that was compared.
//   PRESENT and the same transaction -> PRESENT; another one -> REMADE (the coin of the payment was spent); no origin -> THERE
export const ORIGIN_CHARS = 32;               // 128 of the 512 bits: nobody finds a transaction whose id begins like a given one
export const originOf = txHash => (typeof txHash === 'string' && HEX128.test(txHash) ? txHash.slice(0, ORIGIN_CHARS) : '');
export const validOrigins = (origins, inputs) => Array.isArray(origins) && Array.isArray(inputs) && origins.length === inputs.length &&
  origins.every(o => o === '' || (typeof o === 'string' && o.length === ORIGIN_CHARS && /^[0-9a-f]+$/.test(o))) && origins.some(o => o !== '');
export function inputState(state, origin, txHash) {
  if (state !== 'PRESENT') return state;
  if (!origin) return 'THERE';
  return originOf(txHash) === origin ? 'PRESENT' : 'REMADE';
}
const IS_THERE = ['PRESENT', 'REMADE', 'THERE', 'DIFFERENT'];
export function judgePayment({ inputs, created = [], refund = null, h, expiry, sentHeight = 0, lastResend = 0, reportedBlock = null }) {
  const E = BigInt(expiry), H = BigInt(h);
  const at = (...states) => inputs.map((s, i) => (states.includes(s) ? i : -1)).filter(i => i >= 0);
  // `present`: the payment's own coins that are still there; `gone`: those that were spent; `there`: every input whose id is there
  const present = at('PRESENT'), gone = at('GONE', 'REMADE'), there = at(...IS_THERE);
  const base = { free: [], resend: false };
  const pendingStatus = reportedBlock !== null ? 'included' : 'pending';
  // step 3: a coin this payment created is there with exactly the expected leaf
  if (created.some(s => s === 'PRESENT')) {
    // its inputs are used up: a coin that is there under one of their ids is another one and free
    return { ...base, step: 3, final: 'confirmed', status: 'confirmed', note: PROOF_TEXTS.made, free: there };
  }
  // step 4: the refund coin of a failed payment is there; the input coins that are still there are free
  if (refund === 'PRESENT') {
    return { ...base, step: 4, final: 'failed', status: 'failed', note: PROOF_TEXTS.failed, free: there };
  }
  // a coin that had been proven is gone and nothing of steps 3 and 4 is there (step 5)
  if (gone.length > 0) {
    if (H >= E) {
      // another input is still there: the payment needs all its inputs and no block after E may contain it (step 7)
      if (present.length > 0) return { ...base, step: 7, final: 'expired', status: 'expired', note: PROOF_TEXTS.notCarried, free: there };
      return { ...base, step: 5, final: 'unverified', status: 'unverified', note: reportedBlock !== null ? PROOF_TEXTS.spentReport(reportedBlock) : PROOF_TEXTS.spent, free: there };
    }
    // before E: nothing is sent again, the payment goes on being checked
    return { ...base, step: 5, final: null, status: pendingStatus, note: reportedBlock !== null ? PROOF_TEXTS.spentReport(reportedBlock) : PROOF_TEXTS.spent };
  }
  // no input is gone
  if (H >= E) {
    // at or after E: an input that is still there proves that the payment cannot be carried out any more (step 7)
    if (present.length > 0) return { ...base, step: 7, final: 'expired', status: 'expired', note: PROOF_TEXTS.freeAgain(E), free: there };
    // a coin that was proven there before is absent in a proof that is not newer: the next proof decides
    if (at('ABSENT_NOT_AFTER').length > 0) return { ...base, step: 9, final: null, status: pendingStatus, note: PROOF_TEXTS.noProof };
    // no input is known to be the payment's own coin and none is gone: nothing can be concluded about the payment (step 8)
    return { ...base, step: 8, final: 'unverified', status: 'unverified', note: PROOF_TEXTS.unknown, free: there };
  }
  // before E and every input is there: send again to another validator, after 6 verified blocks and then every 6 (step 6)
  // (THERE counts here: sending the same bytes again can pay nothing twice)
  const all = at('PRESENT', 'THERE').length === inputs.length && inputs.length > 0;
  const from = Math.max(Number(lastResend) || 0, Number(sentHeight) || 0);
  if (all && sentHeight > 0 && Number(H) >= from + RESEND_EVERY_BLOCKS) {
    return { ...base, step: 6, final: null, status: pendingStatus, note: reportedBlock !== null ? PROOF_TEXTS.seen(reportedBlock) : PROOF_TEXTS.waiting(E), resend: true };
  }
  // steps 1 and 2: waiting
  return { ...base, step: reportedBlock !== null ? 2 : 1, final: null, status: pendingStatus, note: reportedBlock !== null ? PROOF_TEXTS.seen(reportedBlock) : PROOF_TEXTS.waiting(E) };
}

// ── hex and leaves ─────────────────────────────────────────────────────────────────────────────────────────────────
export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
export const bytesToHex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');

// A coin's leaf as the light module compares it (light.js checkCoinsProof): the id, the owner (128 hex), the amount, the
// token, the transaction that made it, its output number and the unlock height. `provenPresentHeight`: the height at
// which this coin was proven there before (0 = never): a coin that is gone counts as GONE only above it.
export function leafOf({ id, owner, amount, tokenId = ZERO128, txHash, outputIndex, unlockBlock = '0', provenPresentHeight = 0 }) {
  return {
    id: hexToBytes(id), owner, amount: BigInt(amount), tokenId: hexToBytes(tokenId), txHash: hexToBytes(txHash),
    outputIndex, unlockBlock: BigInt(unlockBlock), provenPresentHeight
  };
}
// The leaf of a coin whose real leaf is not known to the wallet (a coin never proven, after a restart): it matches
// no real coin, so a coin that is there is DIFFERENT (no conclusion) and one that is not there is ABSENT_NEVER_SEEN.
// `provenPresentHeight`: the height the coin was proven there at (the record keeps it), so that a coin that is gone after a restart
// is GONE and not "never seen".
const unknownLeaf = (id, owner, provenPresentHeight = 0) => leafOf({ id, owner, amount: '0', txHash: ZERO128, outputIndex: 0, provenPresentHeight });

// The refund coin's id is derived by the chain from the intent id (the module hands it out: nsw_built_refund_id).

// ── what is remembered about proven coins (9.3) ─────────────────────────────────────────────────────────────────────
// id -> { amount, tokenId, txHash, outputIndex, unlockBlock, height }. Own coins only: the owner is the wallet.
// Kept in the history record (about 200 bytes a coin, at most BOOK_MAX_COINS); when it would be too large the list is
// left out (activity-storage.js), not the history, and the coins are proven again.
export function createCoinBook(saved) {
  const coins = new Map();
  let version = 0, savedVersion = 0, moves = 0;
  const book = {
    get size() { return coins.size; },
    get: id => coins.get(id),
    has: id => coins.has(id),
    // `leaf` as leafOf's input (strings), `height` the proof's. `first` is the height at which the coin was FIRST proven and
    // `own` says that the wallet made the coin itself (its change, its refund: the transaction is one of its records); a later
    // proof keeps both (a coin does not become foreign, and its first height does not move). In memory every coin counts: the
    // limit of BOOK_MAX_COINS is for the saved list only (toSaved).
    prove(id, leaf, height, { own = false } = {}) {
      const known = coins.get(id);
      // the same id made by another transaction is another coin: nothing of the old one is kept
      const before = known && known.txHash === leaf.txHash && known.outputIndex === leaf.outputIndex ? known : undefined;
      const next = {
        amount: String(leaf.amount), tokenId: leaf.tokenId ?? ZERO128, txHash: leaf.txHash, outputIndex: leaf.outputIndex, unlockBlock: String(leaf.unlockBlock ?? '0'),
        height: Number(height), first: before ? before.first : Number(height), own: own || before?.own === true
      };
      if (!known || JSON.stringify(known) !== JSON.stringify(next)) { coins.set(id, next); version++; if (!before) moves++; }
      return true;
    },
    forget(id) { if (coins.delete(id)) { version++; moves++; } },
    // how often a coin came in or went out (a proof of a known coin at a new height does not count): a screen reads again when it moved
    get moves() { return moves; },
    entries: () => coins.entries(),
    // Whether the listed coin has exactly the leaf that was proven: another amount, token, transaction, output number or unlock
    // height, or a listing without one of them, means the coin must be proven again before it counts (plan 9, row "New incoming
    // coin"). A listing names no token for a NODUS coin.
    matches(id, listed) {
      const c = coins.get(id);
      return !!c && String(listed.amount) === c.amount && (listed.tokenId ?? ZERO128) === c.tokenId && listed.txHash === c.txHash &&
        listed.outputIndex === c.outputIndex && String(listed.unlockBlock) === c.unlockBlock;
    },
    // changed since it was last kept (saved): the history record is written only then
    get dirty() { return version !== savedVersion; },
    markSaved() { savedVersion = version; },
    // The coins the node lists now; a coin that is no longer listed is removed (9.3).
    keepOnly(listedIds) { for (const id of [...coins.keys()]) if (!listedIds.has(id)) { coins.delete(id); version++; moves++; } },
    // The proven coin as the light module's leaf; null when the coin is not in the book.
    leaf(id, owner) {
      const c = coins.get(id);
      return c ? leafOf({ id, owner, amount: c.amount, tokenId: c.tokenId, txHash: c.txHash, outputIndex: c.outputIndex, unlockBlock: c.unlockBlock, provenPresentHeight: c.height }) : null;
    },
    // the newest BOOK_MAX_COINS (by the height of their last proof), as [id, amount, token, tx, output, unlock, height, first, own]
    toSaved: () => [...coins].sort((a, b) => b[1].height - a[1].height).slice(0, BOOK_MAX_COINS)
      .map(([id, c]) => [id, c.amount, c.tokenId === ZERO128 ? '' : c.tokenId, c.txHash, c.outputIndex, c.unlockBlock, c.height, c.first, c.own ? 1 : 0]),
    clear() { if (coins.size) { version++; moves++; } coins.clear(); }
  };
  if (saved !== undefined) { fromSavedCoins(saved, book); book.markSaved(); }
  return book;
}
// The saved form, checked: an invalid entry makes the whole list unreadable (the coins are then proven again).
export function fromSavedCoins(saved, into = createCoinBook()) {
  if (!Array.isArray(saved) || saved.length > BOOK_MAX_COINS) throw new Error('Invalid saved coins.');
  const seen = new Set();
  for (const e of saved) {
    if (!Array.isArray(e) || e.length !== 9) throw new Error('Invalid saved coins.');
    const [id, amount, tokenId, txHash, outputIndex, unlockBlock, height, first, own] = e;
    if (typeof id !== 'string' || !HEX128.test(id) || seen.has(id) || typeof amount !== 'string' || !DEC.test(amount) || BigInt(amount) >= 2n ** 64n ||
        (tokenId !== '' && !HEX128.test(tokenId)) || typeof txHash !== 'string' || !HEX128.test(txHash) || !Number.isSafeInteger(outputIndex) || outputIndex < 0 || outputIndex > 0xffffffff ||
        typeof unlockBlock !== 'string' || !DEC.test(unlockBlock) || BigInt(unlockBlock) >= 2n ** 64n || !Number.isSafeInteger(height) || height < 0 ||
        !Number.isSafeInteger(first) || first < 0 || first > height || (own !== 0 && own !== 1)) throw new Error('Invalid saved coins.');
    seen.add(id);
    into.prove(id, { amount, tokenId: tokenId || ZERO128, txHash, outputIndex, unlockBlock }, first, { own: own === 1 });
    if (height !== first) into.prove(id, { amount, tokenId: tokenId || ZERO128, txHash, outputIndex, unlockBlock }, height, { own: own === 1 });
  }
  return into;
}

// ── a received line of the account history and a coin the wallet proved ─────────────────────────────────────────────
// The node's account history says "received X". It is the node's word. A line counts as received only when a coin of
// this amount and token that the wallet has proved is there for it; each proven coin counts for one line (plan section 9,
// rows "New incoming coin", "Payment cards in Connect", "Notices of the extension"). -> the same rows, each received row
// with `proven: true | false`. Rows that are not received lines are returned as they are.
export function markProvenIncoming(rows, book) {
  const used = new Set();
  return rows.map(row => {
    if (row.dir !== 'in' || typeof row.units !== 'string' || row.units === '0') return row;
    const token = typeof row.token === 'string' && HEX128.test(row.token) ? row.token : ZERO128;
    // A line of block N counts only with a coin that is NOT the wallet's own (change, refund) and was first proven at or after N:
    // an invented line of a NEW block cannot borrow the proof of a coin the wallet knew before. What this cannot tell: N is the
    // node's word, so an invented line of an OLD block can stand in the place of the true line of an old coin of the same amount
    // (each coin counts for one line); and the leaf holds no block number, so for coins first seen when a wallet is opened on a
    // new device it says only that the coin is there, not since when. The block and the payer of a line stay what one node
    // reported (plan 9, "Account history").
    const block = /^(0|[1-9]\d{0,15})$/.test(String(row.height)) ? Number(row.height) : Infinity;
    for (const [id, coin] of book.entries()) {
      if (used.has(id) || coin.own || coin.amount !== row.units || coin.tokenId !== token || coin.first < block) continue;
      used.add(id);
      // `coin`: the coin that stands for this line (the notice of the extension tells the line by it); it does not go to a page
      return { ...row, proven: true, coin: id };
    }
    return { ...row, proven: false };
  });
}

// ── the record's fields (saved in the encrypted activity record, src/activity-storage.js) ───────────────────────────
// `created`: the coins the payment creates, [{ id, amount, self, index, token? }] in output order, `index` being the output
// number the chain writes for the coin (the leaf's output_index; the module hands it out, nsw_built_out_index); `refund`: the
// refund coin's id; `base`: the verified height its expiry counts from; `proven`: the height each input was proven present at
// (0 = never), in the order of `inputs`; `freed`: the inputs that are free (proven there when the payment ended).
export function describeCreated(built, own) {
  const outputs = Array.isArray(built?.outputs) ? built.outputs : [];
  const created = outputs.map((o, position) => ({
    id: o.id, amount: o.amount, self: o.self === true, index: Number.isSafeInteger(o.index) ? o.index : position,
    ...(o.tokenId && o.tokenId !== ZERO128 ? { token: o.tokenId } : {})
  }));
  return { created, refund: typeof built?.refundId === 'string' && HEX128.test(built.refundId) ? built.refundId : undefined, own };
}

// `index` is optional: a record saved before the module handed it out lists a spend's outputs in wire order, where the
// position in the list is the output number.
export function validCreated(created) {
  return Array.isArray(created) && created.length <= 4 && created.every(c => c && typeof c.id === 'string' && HEX128.test(c.id) && typeof c.amount === 'string' && DEC.test(c.amount) &&
    typeof c.self === 'boolean' && (c.index === undefined || (Number.isSafeInteger(c.index) && c.index >= 0 && c.index <= 0xffffffff)) &&
    (c.token === undefined || (typeof c.token === 'string' && HEX128.test(c.token) && c.token !== ZERO128)));
}

// ── asking ──────────────────────────────────────────────────────────────────────────────────────────────────────────
// ctx:
//   client          the wallet's NODUS client (src/nodus/client.js): proofable, stateProof, list, serverFingerprint
//   address         the wallet's own NODUS address (128 hex)
//   nodeList        src/nodus/node-book.js createNodeList's controller (withLight)
//   book            createCoinBook()
//   alternates()    other entry nodes for the second session: [{ host, port, pin }] (never the node the main session is at)
//   webNodes()      every node a browser can reach that the wallet may dial now (entry nodes and learned ones), for sending
//                   again; without it the entry nodes
//   markBad(pin)    leaves a node whose answer a proof showed to be false (entry nodes are never marked)
//   pendingInputs() the coins of this wallet's payments that are not final (a Set of ids): what became of them is judged
//                   with the payment, not by a listing
//   ownIntents()    the intent ids of this wallet's payments (a Set): a coin one of them made is the wallet's own
//   onProven()      a background round of the listed coins ended and the book changed (a coin was proven, or left it): the
//                   surface reads the balance again, so that "being checked" goes when the proof is there
//   randomInt(n)    the draw among them
//   now()           a monotonic clock in ms (pacing only: one proof for one payment in 6 blocks)
//   log(line)       the session log
export function createPaymentProofs(ctx) {
  // `address` and `nodeList` are read when used (they may come after the client): the surface passes getters
  const { client, book, log = () => {}, now = () => Date.now() } = ctx;
  const pace = new Map();                        // intent id -> the time of the last proof round, ms
  const PACE_MS = RESEND_EVERY_BLOCKS * BLOCK_SECONDS * 1000;

  // One step with the light client: moved forward in this occasion, `use(light)`, freed (src/nodus/node-book.js withLight).
  // NOTHING that waits on the wallet's client queue runs inside one: the light lock is held only for work of the light
  // module, so a user flow that holds the queue (a payment being prepared) can never wait for a proof round that waits for the
  // queue. -> { ok: true, value } | { ok: false, reason }. Never throws.
  async function viaLight(use, options) {
    const nodeList = ctx.nodeList;
    if (typeof nodeList?.withLight !== 'function') return { ok: false, reason: 'no-light' };
    try { return await nodeList.withLight(use, options); } catch (error) { return { ok: false, reason: `error: ${error?.message ?? error}` }; }
  }
  const sleep = ctx.sleep ?? (ms => new Promise(resolve => setTimeout(resolve, ms)));

  // A fresh proof is never good at once: a node answers at its OWN height h and the check needs the block h + 1, which the light
  // client has about three blocks later (plan 6.5). The answer is therefore KEPT (raw, the keys, the height read before the
  // question) under the keys it answers, and the SAME answer is checked again at the next round; an answer older than 30 blocks is
  // dropped. Nothing waits for it (a name being prepared does, below, by blocks).
  // THE NODE'S GENERATION. A proof that fails is a lie only when the node runs the rules this wallet knows; under newer rules the
  // same bytes can be right and unreadable here (plan 5.2). The proof does not carry the generation, so the node that gave it is
  // asked: only when its proof failed, at the main session if that is still at the same node, and together with the question at
  // another node. A lie marks the node for 7 days (never one the wallet came with, src/nodus/node-book.js markBadNode).
  async function generationFrom(ask) {
    try { const value = Number((await ask())?.generation); return Number.isSafeInteger(value) && value > 0 ? value : 0; } catch { return 0; }
  }
  const at = over => over.serverFingerprint?.() ?? '';
  // One proof over the main session (`over`: the caller's view of the client) -> { raw, by, generation: null, over }.
  async function askMain(leg, keys, over) {
    const before = at(over), { raw } = await over.stateProof({ session: 0, leg, keys });
    return { raw, by: before === at(over) ? before : '', generation: null, over };
  }
  // The same question at ANOTHER node over the second session, when the main one gives no proof that can be used (plan 9.2: "The
  // wallet asks other nodes, learned ones too: a proof is good from any node"). null = there is none to ask.
  async function askElsewhere(leg, keys, nodes) {
    if (typeof client.withSecond !== 'function' || nodes.length === 0) return null;
    const pick = nodes[(ctx.randomInt ?? (n => Math.floor(Math.random() * n)))(nodes.length)];
    return client.withSecond(pick, async session => {
      const { raw } = await session.stateProof({ leg, keys });
      return { raw, by: pick.pin, generation: await generationFrom(() => session.call('rulesetCompat')), over: null };
    });
  }
  const otherNodes = (...not) => (ctx.webNodes?.() ?? ctx.alternates?.() ?? []).filter(n => !not.includes(n.pin));
  // The light client reads a kept answer: `read(light, nodeGeneration)`. An answer whose question lies more than 30 verified blocks
  // back is too old. -> withLight's { ok, value }.
  // `bad`: the nodes whose answer was a proven lie in this call. They are marked when the call has ended (markAll): the surface leaves
  // a marked node at once, and with it goes the connection the other node is asked over.
  const markAll = bad => { for (const pin of bad) ctx.markBad?.(pin); };
  async function readAnswer(kept, read, bad) {
    const run = nodeGeneration => viaLight(light => (light.newestVerified() - kept.newest > PROOF_WINDOW_BLOCKS ? { class: 'TOO_OLD' } : read(light, nodeGeneration)), { check: 'never' });
    let out = await run(kept.generation ?? 0);
    if (out.ok && out.value?.class === 'NOT_READABLE' && kept.generation === null && kept.by !== '' && at(kept.over) === kept.by) {
      const generation = await generationFrom(() => kept.over.rulesetCompat());
      kept.generation = at(kept.over) === kept.by ? generation : 0;
      if (kept.generation > 0) out = await run(kept.generation);
    }
    if (out.ok && out.value?.class === 'BAD_NODE' && kept.by !== '') { log('a node gave a false proof'); bad.add(kept.by); }
    return out;
  }

  const keptAnswers = new Map();
  const signature = keys => keys.map(bytesToHex).join(',');
  const keptFresh = kept => now() - kept.at <= FRESH_SECONDS * 1000;
  // answers that became too old, and those of this payment for other keys (its refund coin was listed meanwhile), are dropped:
  // a payment with a kept answer is not paced, so none may stay behind
  const dropKept = (owner, sig) => { for (const [key, k] of keptAnswers) if (!keptFresh(k) || (owner !== null && k.owner === owner && key !== sig)) keptAnswers.delete(key); };

  // One proof round for one record: -> { unavailable: reason } or the judged outcome. Never throws. A round that is paced
  // answers `paced` (the caller leaves the record as it is, its note too); a kept answer is checked again at once, paced or not.
  // `reportedBlock` / `reportedBy`: the block in which one node's page showed the payment as carried out, and that node's key.
  async function checkPayment(row, { reportedBlock = null, reportedBy = '', force = false } = {}) {
    // The caller may have stopped listening while the last round ran (the screen's tracker starts anew when a network is chosen):
    // what a proof ended stays ended and is said again, instead of being lost and asked for anew after the pace.
    if (!force && ended.has(row.hash)) return ended.get(row.hash);
    if (!client?.proofable) return { unavailable: 'no-module' };
    dropKept(null);
    const last = pace.get(row.hash);
    if (!force && last !== undefined && now() - last < PACE_MS && ![...keptAnswers.values()].some(k => k.owner === row.hash)) return { unavailable: 'paced' };
    let outcome;
    try { outcome = await proveOnce(row, reportedBlock, reportedBy); } catch (error) { outcome = { unavailable: `error: ${error?.message ?? error}` }; }
    // the pace starts when an answer was JUDGED; an answer waiting for its header is checked again at the next round
    if (outcome.unavailable !== 'no-header') pace.set(row.hash, now());
    if (outcome.unavailable) log(`proof: not available (${outcome.unavailable})`);
    else if (outcome.final) { ended.set(row.hash, outcome); undecided.delete(row.hash); }
    else noteUndecided(row, outcome);
    return outcome;
  }
  const ended = new Map();                       // intent id -> the outcome of the proof that ended the payment (memory only)
  // What a right proof said that did not end the payment, once for each change: without it the log shows nothing between "sent"
  // and the end, and a payment that stays open cannot be explained from a user's log.
  const undecided = new Map();                   // intent id -> the last line's states
  function noteUndecided(row, outcome) {
    const said = `coins used ${outcome.states.slice(0, row.inputs.length).join(', ') || 'none'}; coins made ${outcome.states.slice(row.inputs.length).join(', ') || 'none known'}`;
    if (undecided.get(row.hash) === said) return;
    undecided.set(row.hash, said);
    log(`proof of block ${outcome.height}: the payment is not decided yet (${said})`);
  }

  async function proveOnce(row, reportedBlock, reportedBy) {
    const inputs = row.inputs;
    const refundWanted = typeof row.refund === 'string' && HEX128.test(row.refund);
    const created = validCreated(row.created) ? row.created : [];
    // the refund coin's amount is taken from the coin list (the node's word) and confirmed by the proof (plan 9.1 step 4)
    let listed = new Map(), noListing = false;
    try {
      const listing = await client.list();
      listed = new Map((listing.coins ?? []).map(c => [c.nullifier, c]));
    } catch { noListing = true; /* the refund coin is not asked */ }
    const address = ctx.address;
    if (typeof address !== 'string' || !HEX128.test(address)) return { unavailable: 'no-address' };
    // An input whose leaf only a listing can tell cannot be told apart without one: that must not end a payment.
    if (noListing && inputs.some(id => !book.has(id) && !row.leaves?.[id])) return { unavailable: 'no-listing' };
    const keys = [], expect = [];
    const add = (id, leaf) => { keys.push(hexToBytes(id)); expect.push(leaf); };
    inputs.forEach((id, i) => add(id, book.leaf(id, address) ?? inputLeaf(row, id, listed.get(id), address, Number(row.proven?.[i]) || 0) ?? unknownLeaf(id, address, Number(row.proven?.[i]) || 0)));
    // the output number is the one the chain writes for the coin (`index`); a record without it lists a spend's outputs in wire order
    created.forEach((c, i) => add(c.id, leafOf({ id: c.id, owner: c.self ? address : row.to, amount: c.amount, tokenId: c.token ?? ZERO128, txHash: row.hash, outputIndex: c.index ?? i })));
    let refundAt = -1;
    const refundCoin = refundWanted ? listed.get(row.refund) : undefined;
    if (refundCoin && /^(0|[1-9]\d{0,19})$/.test(refundCoin.amount)) {
      refundAt = keys.length;
      add(row.refund, leafOf({ id: row.refund, owner: address, amount: refundCoin.amount, txHash: row.hash, outputIndex: FEEREF_INDEX }));
    }
    const result = await askCoins(keys, expect, { owner: row.hash });
    if (result.unavailable) return result;
    const states = result.states;
    // an input counts as "still there" only as the very coin the payment was built with
    const own = inputs.map((id, i) => inputState(states[i], row.origins?.[i] ?? '', bytesToHex(expect[i].txHash)));
    const judged = judgePayment({
      inputs: own, created: states.slice(inputs.length, inputs.length + created.length),
      refund: refundAt >= 0 ? states[refundAt] : null, h: result.height, expiry: row.expiryHeight,
      sentHeight: Number(row.base ?? 0), lastResend: Number(row.lastResend ?? 0), reportedBlock
    });
    remember(row, inputs, created, states, expect, result.height, refundAt);
    // A payment that was carried out used all its inputs up. A node that showed it as carried out in a block at or below the
    // proof's height, while an input (that very coin, not one that came back under its id) is proven there, showed a false page
    // (plan 9.1; the scan reports only successful ones).
    if (reportedBlock !== null && reportedBy !== '' && BigInt(reportedBlock) <= BigInt(result.height) && own.includes('PRESENT')) {
      log('a node showed a payment as made that was not');
      ctx.markBad?.(reportedBy);
    }
    // the heights each input was proven present at (0 = not proven there): saved with the record (9.3)
    const proven = inputs.map((id, i) => (states[i] === 'PRESENT' ? Number(result.height) : (Number(row.proven?.[i]) || 0)));
    return { ...judged, height: result.height, states: [...own, ...states.slice(inputs.length)], proven };
  }

  // The leaf of an input coin from what this tab saw when it built the payment (kept in memory on the record, never
  // saved), or from the node's listing right now; null when neither knows it.
  function inputLeaf(row, id, listedCoin, owner, provenPresentHeight) {
    const c = row.leaves?.[id] ?? (listedCoin && typeof listedCoin.txHash === 'string' ? listedCoin : null);
    if (!c || typeof c.txHash !== 'string' || !HEX128.test(c.txHash) || !Number.isSafeInteger(c.outputIndex)) return null;
    return leafOf({ id, owner, amount: c.amount, tokenId: c.tokenId ?? ZERO128, txHash: c.txHash, outputIndex: c.outputIndex, unlockBlock: c.unlockBlock ?? '0', provenPresentHeight });
  }

  // The question, in the order the plan's occasion rule asks for: the light client is moved forward (viaLight), the newest
  // verified height is read; ONE node is asked (outside the light lock, over the caller's client or the wallet's); the light
  // client is moved forward again and the module reads the answer with the height read BEFORE the question.
  // The first step needs a check forward only when the newest verified block is older than 30 s; the second needs none (the module
  // fetches the header h + 1 itself). A first answer is kept when the header is not there yet (NO_HEADER without a reason).
  // When the main session's node gives no proof that can be used, one other node is asked in the same call. `nodes`: the question is
  // asked only at one of these instead (a coin the main session's node may have left out).
  // -> { states, height } | { unavailable, bad? } — `bad`: a node's answer is provably false (BAD_NODE), which is not "no proof".
  async function askCoins(keys, expect, options) {
    const bad = new Set();
    try { return await askCoinsOnce(keys, expect, options, bad); } finally { markAll(bad); }
  }
  async function askCoinsOnce(keys, expect, { owner = null, nodes = null } = {}, bad) {
    const sig = signature(keys);
    dropKept(owner, sig);
    let kept = keptAnswers.get(sig), failed = { unavailable: 'no-answer' };
    keptAnswers.delete(sig);
    for (const turn of nodes ? ['named'] : ['main', 'other']) {
      if (!kept) {
        const first = await viaLight(light => light.newestVerified(), { check: 'if-stale' });
        if (!first.ok) return { unavailable: first.reason };
        try {
          const answer = turn === 'main' ? await askMain(1, keys, client) : await askElsewhere(1, keys, nodes ?? otherNodes(at(client), failed.by ?? ''));
          if (!answer) return failed;
          kept = { ...answer, newest: first.value, at: now(), owner };
        } catch (error) { if (turn !== 'other') failed = { unavailable: error?.busy === true ? 'busy' : 'no-answer' }; continue; }
      }
      const mine = kept; kept = null;
      const second = await readAnswer(mine, (light, nodeGeneration) => light.checkCoinsProof({ raw: mine.raw, keys, nodeGeneration, newestVerified: mine.newest, coins: expect }), bad);
      // the light client could not be used just now: the answer stays for the next round
      if (!second.ok || !second.value) { keptAnswers.set(sig, mine); return { unavailable: second.reason ?? 'unreadable' }; }
      const out = second.value;
      if (out.class === 'NO_HEADER' && !out.reason) { keptAnswers.set(sig, mine); return { unavailable: 'no-header' }; }
      if (out.class === 'RIGHT' && Array.isArray(out.states) && out.states.length === keys.length) return { states: out.states, height: out.height };
      // a header that could not be had (a lock, two nodes that differ) is not the answering node's fault: nobody else is asked
      if (out.class === 'NO_HEADER') return { unavailable: `no_header ${out.reason}` };
      // BAD_NODE, UNKNOWN_GENERATION, TOO_OLD (the answer is dropped), NOT_READABLE, CALLER: nothing of it is used
      failed = { unavailable: String(out.class ?? 'unreadable').toLowerCase(), by: mine.by, ...(out.class === 'BAD_NODE' || failed.bad ? { bad: true } : {}) };
    }
    return failed;
  }

  // Remembers what the proof showed (9.3): each input and each created coin that is PRESENT is in the book with the
  // height of the proof; a coin that is GONE is taken out; the record keeps the heights of its inputs.
  function remember(row, inputs, created, states, expect, height, refundAt) {
    inputs.forEach((id, i) => {
      if (states[i] === 'PRESENT') book.prove(id, bookLeaf(expect[i]), height);
      else if (states[i] === 'GONE') book.forget(id);
    });
    created.forEach((c, j) => {
      if (states[inputs.length + j] === 'PRESENT' && c.self) book.prove(c.id, bookLeaf(expect[inputs.length + j]), height, { own: true });
    });
    if (refundAt >= 0 && states[refundAt] === 'PRESENT') book.prove(row.refund, bookLeaf(expect[refundAt]), height, { own: true });
  }
  const bookLeaf = e => ({ amount: e.amount.toString(), tokenId: bytesToHex(e.tokenId), txHash: bytesToHex(e.txHash), outputIndex: e.outputIndex, unlockBlock: e.unlockBlock.toString() });

  // ── names and new coins: the same way of asking ──────────────────────────────────────────────────────────────────
  // A chain name proven (leg 4, plan section 9 "Name to address"): -> { state: 'OWNED' | 'OTHER' | 'FREE', height } or
  // { unavailable: reason }. `owner` is the owner the node named (zeros when it said "not found"), `registeredHeight` the
  // height it said the name was registered at. Never throws.
  // `client` (optional): the client the caller works through — the view of an open user flow when the name is resolved while a
  // payment is being prepared (a call on the top-level client would wait behind that flow for ever).
  // A name in a payment that is being prepared WAITS for its header, by blocks (a step of about 5 s), for `waitMs` at most (60 s);
  // the same answer is checked again at each step, an answer that became older than 30 blocks is asked anew; after the time
  // there is "no proof". A false answer (BAD_NODE) is `{ bad: true }`, which is not "no proof" (plan 5.2).
  // SEVERAL names (`items`: [{ name, owner, registeredHeight }]) are proven with ONE state proof: its keys are the names of the round,
  // each name once, in the order they first appear (two owners asked for the same name share the key and are judged each for its own
  // owner, src/nodus/light.js checkNamesProof). A node gives all strangers together a few proofs a second, so one request for each
  // name would be refused for a longer list. At most NAME_KEYS_MAX names go into one request; more make the next request, one after
  // the other. A class other than RIGHT for any key is the class of the whole answer: none of its names is proven then.
  // -> one result per item, in the order of `items`.
  const NAME_KEYS_MAX = 128;
  async function proveNames(items, { client: over = client, waitMs = 60_000 } = {}) {
    if (!over?.proofable) return items.map(() => ({ unavailable: 'no-module' }));
    const results = [];
    for (let at = 0; at < items.length;) {
      // the next group: as many items as hold at most NAME_KEYS_MAX different names
      const names = new Set();
      let end = at;
      while (end < items.length && (names.has(items[end].name) || names.size < NAME_KEYS_MAX)) { names.add(items[end].name); end++; }
      results.push(...await proveNameGroup(items.slice(at, end), over, waitMs));
      at = end;
    }
    return results;
  }
  async function proveNameGroup(items, over, waitMs) {
    const bad = new Set();
    try { return await proveNameGroupOnce(items, over, waitMs, bad); } finally { markAll(bad); }
  }
  async function proveNameGroupOnce(items, over, waitMs, bad) {
    const until = now() + waitMs;
    // a false proof stays one: only a right proof of another node clears it, not a node that then gives none
    const all = result => items.map(() => (failed.bad && !result.bad ? { ...result, bad: true } : result));
    // the wallet these names were asked for is still open: a lock ends the wait, and nothing of it reaches the next wallet
    const closed = () => over.state !== undefined && over.state !== 'ready';
    const keys = [...new Set(items.map(item => item.name))].map(name => new TextEncoder().encode(name));
    let kept = null, elsewhere = false, failed = { unavailable: 'no-answer' };
    for (;;) {
      if (closed()) return all({ unavailable: 'closed' });
      if (kept && !keptFresh(kept)) kept = null;
      if (!kept) {
        const first = await viaLight(light => light.newestVerified(), { check: 'if-stale' });
        if (!first.ok) return all({ unavailable: first.reason });
        try {
          const answer = elsewhere ? await askElsewhere(4, keys, otherNodes(at(over), failed.by ?? '')) : await askMain(4, keys, over);
          if (!answer) return all(failed);
          kept = { ...answer, newest: first.value, at: now() };
        } catch (error) {
          if (elsewhere) return all(failed);
          failed = { unavailable: error?.busy === true ? 'busy' : 'no-answer' }; elsewhere = true;
          continue;
        }
      }
      if (closed()) return all({ unavailable: 'closed' });
      const mine = kept;
      const request = items.map(({ name, owner, registeredHeight }) => ({ name, ownerHex: owner, registeredHeight: Number(registeredHeight) }));
      const second = await readAnswer(mine, (light, nodeGeneration) => light.checkNamesProof({ raw: mine.raw, items: request, nodeGeneration, newestVerified: mine.newest }), bad);
      if (!second.ok) return all({ unavailable: second.reason });
      const r = second.value;
      if (r?.class === 'RIGHT' && Array.isArray(r.states) && r.states.length === items.length) {
        return r.states.map(state => (state ? { state, height: r.height } : { unavailable: 'unreadable' }));
      }
      if (r?.class === 'NO_HEADER') {
        if (r.reason || now() >= until) return all({ unavailable: r.reason ? `no_header ${r.reason}` : 'no-header' });
        await sleep(5000); continue;
      }
      // a false proof, one that is too old, cannot be read or belongs to newer rules: one other node is asked (plan 9.2)
      kept = null;
      failed = { unavailable: String(r?.class ?? 'unreadable').toLowerCase(), by: mine.by, ...(r?.class === 'BAD_NODE' || failed.bad ? { bad: true } : {}) };
      if (elsewhere) return all(failed);
      elsewhere = true;
    }
  }
  const proveName = ({ name, owner, registeredHeight, client: over = client, waitMs = 60_000 }) =>
    proveNames([{ name, owner, registeredHeight }], { client: over, waitMs }).then(results => results[0]);

  // The coins the node lists, proven (leg 1, in groups of 128): a coin not seen before is "being checked" until its leaf
  // is proven (plan 9, row "New incoming coin"; the wallet remembers the proven value of each coin). `coins` is the
  // listing in parseCoins' shape (with the leaf fields); `complete` says the listing was not cut, so that a coin that is
  // no longer listed leaves the book. -> { checking: coins not proven (a list of coins), unavailable?: reason }.
  // A listed coin counts only when the wallet proved a coin with exactly these fields (a coin whose amount, transaction, output
  // number or unlock height differs from what was proven is proven again before it counts).
  const isProven = c => book.matches(c.nullifier, c);
  // `height`: the height the listing says it is of (the node's tip); only with it can a node be shown to have left out a coin.
  // `lister`: the key of the node that gave the listing, taken by the caller around the question ('' = not known). It is not read
  // here: a proof takes several blocks, and the session may be at another node by then, which would be marked for this one.
  async function proveCoins(coins, { complete = false, height = null, lister = '' } = {}) {
    const address = ctx.address;
    const unproven = () => coins.filter(c => !isProven(c));
    const todo = coins.filter(c => !isProven(c) && typeof c.txHash === 'string');
    let unavailable;
    if (todo.length > 0 && client?.proofable && typeof address === 'string' && HEX128.test(address)) {
      for (let at = 0; at < todo.length && !unavailable; at += 128) {
        const group = todo.slice(at, at + 128);
        const keys = group.map(c => hexToBytes(c.nullifier));
        const expect = group.map(c => leafOf({ id: c.nullifier, owner: address, amount: c.amount, tokenId: c.tokenId ?? ZERO128, txHash: c.txHash, outputIndex: c.outputIndex, unlockBlock: c.unlockBlock }));
        let result;
        try { result = await askCoins(keys, expect); } catch (error) { result = { unavailable: `error: ${error?.message ?? error}` }; }
        if (result.unavailable) { unavailable = result.unavailable; break; }
        // a coin whose transaction is one of the wallet's own payments (its change, its refund) is `own`: it never makes a notice
        const mine = ctx.ownIntents?.() ?? new Set();
        group.forEach((c, i) => { if (result.states[i] === 'PRESENT') book.prove(c.nullifier, bookLeaf(expect[i]), result.height, { own: mine.has(c.txHash) }); });
      }
    }
    // A coin the wallet had proven is missing from a COMPLETE listing: it is not deleted on the listing's word. It is asked at
    // an entry node over the second session, never at the node that left it out (plan 9, row "A coin the wallet knew is missing").
    const open = complete && await checkMissing(new Set(coins.map(c => c.nullifier)), height, lister);
    return { checking: unproven(), ...(unavailable ? { unavailable } : {}), ...(open ? { missingOpen: true } : {}) };
  }

  // -> whether a missing coin is still open (no answer yet: asked again later). GONE: the coin leaves the book. PRESENT: it stays, and the node that left it out is marked when the coin was
  // proven at or below the listing's height and is there at it or later (a coin spent after the listing, or made after the node's tip, says nothing about the node); no answer: it stays, and is
  // asked again at the next listing. The coins of a payment that is not final are left to that payment's own check.
  function missingFrom(listedIds) {
    const pending = ctx.pendingInputs?.() ?? new Set();
    // the list that is compared is the NODUS coin list: a token's coin is not in it and nobody left it out
    return [...book.entries()].filter(([id, coin]) => coin.tokenId === ZERO128 && !listedIds.has(id) && !pending.has(id)).slice(0, 128);
  }
  // Whether this complete listing leaves out a coin the wallet proved: the caller then starts a round even when nothing in the
  // list waits for a proof (otherwise a node that keeps a coin back is never asked about).
  const missesKnown = coins => missingFrom(new Set(coins.map(c => c.nullifier))).length > 0;
  async function checkMissing(listedIds, listedHeight, lister) {
    const address = ctx.address;
    const missing = missingFrom(listedIds);
    if (missing.length === 0 || !client?.proofable || typeof address !== 'string' || !HEX128.test(address)) return false;
    const mine = client.serverFingerprint?.() ?? '';
    const nodes = (ctx.alternates?.() ?? []).filter(n => n.pin !== mine && n.pin !== lister);
    if (nodes.length === 0) return true;
    const keys = missing.map(([id]) => hexToBytes(id));
    const expect = missing.map(([id]) => book.leaf(id, address));
    try {
      const result = await askCoins(keys, expect, { nodes });
      if (result.unavailable) return true;
      missing.forEach(([id], i) => {
        if (result.states[i] === 'GONE') book.forget(id);
      });
      // The coin was there at the listing's height only when it was proven at or below it and is there at or above it: a node that is a
      // block behind does not list a coin made after its tip, and that is no lie.
      const leftOut = listedHeight !== null && BigInt(result.height) >= BigInt(listedHeight) &&
        missing.some(([, coin], i) => result.states[i] === 'PRESENT' && BigInt(coin.first) <= BigInt(listedHeight));
      if (leftOut) {
        log('a node left out a coin that is there');
        if (lister !== '') ctx.markBad?.(lister);
      }
      return result.states.some(state => state !== 'GONE');
    } catch (error) { log(`missing coin: ${error?.message ?? error}`); return true; }
  }

  // The coins of a listing that are not proven yet, without asking anyone (what the balance shows at once), and the one
  // proof round that is under way for the rest: balances do not wait for a proof (a first opening can take a while). A coin
  // that cannot be proven is asked again after 6 blocks, five times, then every 10 minutes (plan 6.5: no round on a timer of
  // minutes).
  const checkingOf = coins => coins.filter(c => !isProven(c));
  let proving = null, tries = 0, lastTry = -Infinity;
  const RETRY_MS = RESEND_EVERY_BLOCKS * BLOCK_SECONDS * 1000, SLOW_RETRY_MS = 10 * 60 * 1000;
  function proveInBackground(coins, options) {
    if (proving) return proving;
    if (tries > 0 && now() - lastTry < (tries <= 5 ? RETRY_MS : SLOW_RETRY_MS)) return Promise.resolve({ checking: checkingOf(coins) });
    lastTry = now();
    const before = book.moves;
    proving = proveRound(coins, options)
      .then(out => { tries = out.unavailable || out.missingOpen ? tries + 1 : 0; return out; }, () => { tries++; return { checking: checkingOf(coins) }; })
      .finally(() => { proving = null; if (book.moves !== before) { try { ctx.onProven?.(); } catch { /* the surface's reaction changes nothing here */ } } });
    return proving;
  }
  // A proof is of the node's newest block and can be checked once the next one is made: seconds later, up to a minute on a
  // quiet chain. The round waits for it (the kept answer is read again, no node is asked anew) and ends with the wallet.
  // Without the wait every new coin stayed "being checked" until the balance was read the next time, minutes later.
  async function proveRound(coins, options) {
    for (let waited = 0; ; waited += 5000) {
      const out = await proveCoins(coins, options);
      if (out.unavailable !== 'no-header' || waited >= COIN_WAIT_MS || (client?.state !== undefined && client.state !== 'ready')) return out;
      await sleep(5000);
    }
  }
  const idle = () => proving ?? Promise.resolve();

  // The price of a gas unit as the CHAIN has set it (plan section 9, row "Gas price"): the chain's settings are read with a list
  // refresh and proven as a whole against a verified block (light.js refreshList), and the value in force at the next block is
  // taken (no row = 0 = the rule is off, dnac.h DNAC_CFG_GAS_PRICE_RAW_PER_UNIT). -> BigInt, or null when it cannot be proven (a
  // reader tab, a lock, no answer): the caller then uses an entry node's price, marked, or waits. Never throws.
  // The price of the last list refresh is kept in the node book with its height (src/nodus/node-book.js notePrice) and is the
  // answer while there is one: the build compares the node's price with it, and only when the two differ the caller asks
  // again with `force`, which proves the settings anew (plan section 9, row "Gas price": a vote can change the price). A price
  // proven here is kept the same way.
  async function provenGasPrice({ force = false } = {}) {
    const nodeList = ctx.nodeList;
    if (typeof nodeList?.withLight !== 'function') return null;
    if (!force) {
      const kept = nodeList.rememberedPrice?.();
      if (typeof kept === 'bigint') return kept;
    }
    const out = await nodeList.withLight(async light => {
      const newest = light.newestVerified();
      const refreshed = await light.refreshList({ waitMs: PRICE_WAIT_MS });
      if (!refreshed?.ok) return null;
      const value = await light.settingsAt(GAS_PRICE_PARAM, newest + 1);
      return { price: value === null || value === undefined ? 0n : BigInt(value), height: newest + 1 };
    }, { check: 'if-stale' }).catch(() => ({ ok: false }));
    if (!out.ok || typeof out.value?.price !== 'bigint') return null;
    try { nodeList.notePrice?.(out.value.price, out.value.height); } catch { /* the book only remembers */ }
    return out.value.price;
  }

  // ── sending again: a function of its own, never called by the watcher (plan 9.1 "never sends") ────────────────────
  // Sends the kept signed bytes of `row` to another validator over the second session. Only for a record the check
  // marked `resendDue` and whose bytes the module still holds; what the validator answers decides nothing (it may have
  // the payment already): only the next proof does. -> 'sent' | 'none' | 'failed'.
  const sentTo = new Map();                      // intent id -> the validators its bytes were sent to again (memory only)
  async function resend(row) {
    if (!client?.proofable || row.resendDue !== true) return 'none';
    let kept = false;
    try { kept = await client.keptHas({ intentId: row.hash }); } catch { kept = false; }
    if (!kept) { row.resendDue = false; return 'none'; }
    // It rests while two signed histories are known (plan 9.2); after the lock every record is checked again, and a check asks anew.
    const resting = () => ctx.nodeList?.status?.()?.locked === true;
    if (resting()) { row.resendDue = false; return 'none'; }
    // To a validator of the newest verified block that a browser can reach, not the node of the main session, each time to
    // another one while there is one that was not used for this payment.
    const set = await viaLight(light => light.validators?.(), { check: 'if-stale' });
    if (!set.ok || !Array.isArray(set.value)) return 'none';
    const validators = new Set(set.value), mine = client.serverFingerprint?.() ?? '';
    const reachable = (ctx.webNodes?.() ?? ctx.alternates?.() ?? []).filter(n => n.pin !== mine && validators.has(n.pin));
    const used = sentTo.get(row.hash) ?? new Set();
    const unused = reachable.filter(n => !used.has(n.pin));
    const options = unused.length > 0 ? unused : reachable;
    if (options.length === 0 || resting()) return 'none';
    if (unused.length === 0) used.clear();
    const pick = options[(ctx.randomInt ?? (n => Math.floor(Math.random() * n)))(options.length)];
    used.add(pick.pin); sentTo.set(row.hash, used);
    let outcome = 'failed';
    try {
      // the turn at the second session may have come late: the lock is read again right before the bytes go
      outcome = await client.withSecond(pick, async session => { if (resting()) return 'none'; await session.resend({ intentId: row.hash }); return 'sent'; });
    } catch (error) { log(`send again: ${error?.message ?? error}`); }
    row.resendDue = false;
    // the next send again is 6 verified blocks after the proof that asked for this one
    if (outcome === 'sent') { row.lastResend = Number(row.proofHeight) || row.lastResend; log(PROOF_TEXTS.sentAgain); }
    return outcome;
  }
  // One round at a time: the timer that calls it may come again while a node is being asked.
  let resending = false;
  async function resendDue(rows) {
    if (resending) return;
    resending = true;
    try { for (const row of rows) if (row.resendDue === true) await resend(row); } finally { resending = false; }
  }

  return { checkPayment, proveName, proveNames, proveCoins, checkingOf, missesKnown, proveInBackground, idle, provenGasPrice, resend, resendDue, book };
}
