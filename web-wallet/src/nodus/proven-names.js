// The name of an address, as the wallet shows it — package W2 of docs/plans/approved/2026-12-29-wallet-node-list.md, section 9,
// row "Address to name" (the reverse lookup of docs/plans/decisions/2026-10-02-onchain-names.md).
//
// WHAT IT DOES
//   provenNameOf(client, owner)   asks the connected node which name an address holds (client.nameOf), then proves that answer
//                                 for exactly this owner (proofs.proveNames, leg 4 of the state proof; every name of a round goes
//                                 into ONE request). The answer is one of:
//                                   { kind: 'proven', name }    the chain's own block says this owner holds the name
//                                   { kind: 'reported', name }  no proof could be had, and an entry node says it
//                                   { kind: 'none' }            an entry node says the address holds no name
//                                   { kind: 'unknown' }         every other case: a node the wallet did not come with and no
//                                                               proof, a proof that says another owner or a free name (a lie),
//                                                               and "no name" from a node that is not an entry node
//                                 "No name" cannot be proven (a name that is not there leaves nothing in a block to prove),
//                                 so it counts only from an entry node, as the word of one node, as before.
//                                 While the session is at a node the wallet did not come with, an entry node is asked too
//                                 (`{ entry: true }`, src/nodus/client.js atEntry): for "no name", for a name no proof could be
//                                 had for, and at once for a caller that waits for the first answer (`onAnswer`). When none of
//                                 them answers, the answer stays 'unknown'.
//   An entry node is judged as src/adapters/nodus.js sameEntryNode does: the session was at the same entry node before and
//   after the question (the module redials by itself). A surface without a light client counts as before (an entry node).
//
// A name that was proven is kept for this session and is not proven again (a name does not expire). Several names asked at
// once are proven in ONE round: at most one proof round runs at a time, and the names that arrive while it runs make the
// next round, so a list of names does not become a queue of single proofs, each waiting for its own block.
//
// Callers show only 'proven', 'reported' and 'none'; 'unknown' is shown as "no name yet", never as a name.
import { parseNameOf } from './names.js';
import { sameEntryNode } from '../adapters/nodus.js';

const HEX128 = /^[0-9a-f]{128}$/, DEC = /^(0|[1-9]\d{0,19})$/;
export const NAME_UNPROVEN_TEXT = 'The chain name could not be checked yet.';
// the most names one round carries (leg 4 takes up to 128 keys; proveNames asks one request for a round)
const ROUND_MAX = 128;

// per session: what was proven, and the names waiting for a round. A session is the proofs object the surface made for its client
// (src/nodus/coin-proofs.js createPaymentProofs); a new client or a lock makes a new one.
const sessions = new WeakMap();
function sessionOf(proofs) {
  let session = sessions.get(proofs);
  if (!session) { session = { proven: new Map(), waiting: new Map(), running: false }; sessions.set(proofs, session); }
  return session;
}

// One proof for one (owner, name, registered height): -> { state, height } | { unavailable, bad? }. Joins the next round.
function proveInRound(proofs, session, client, item) {
  const key = `${item.owner}|${item.name}|${item.registeredHeight}`;
  let entry = session.waiting.get(key);
  if (!entry) {
    entry = { item, client, waiters: [] };
    session.waiting.set(key, entry);
  }
  const result = new Promise(resolve => entry.waiters.push(resolve));
  if (!session.running) { session.running = true; void runRounds(proofs, session); }
  return result;
}

async function runRounds(proofs, session) {
  try {
    // let the callers whose answers are ready now join this round
    await Promise.resolve();
    while (session.waiting.size > 0) {
      // the names of one client, at most ROUND_MAX; the others wait for the next round
      const first = session.waiting.values().next().value;
      const batch = [...session.waiting.values()].filter(entry => entry.client === first.client).slice(0, ROUND_MAX);
      for (const entry of batch) for (const key of [...session.waiting.keys()]) if (session.waiting.get(key) === entry) session.waiting.delete(key);
      let results;
      try {
        results = typeof proofs.proveNames === 'function'
          ? await proofs.proveNames(batch.map(entry => entry.item), { client: first.client })
          : await Promise.all(batch.map(entry => proofs.proveName({ ...entry.item, client: first.client })));
      } catch (error) { results = batch.map(() => ({ unavailable: `error: ${error?.message ?? error}` })); }
      batch.forEach((entry, i) => { const result = results[i] ?? { unavailable: 'unreadable' }; for (const resolve of entry.waiters) resolve(result); });
    }
  } finally { session.running = false; }
}

// `owner`: the 128-hex address. Throws when the node's answer is not an answer (a failed call, a malformed name), as the plain
// nameOf did, so a caller keeps its "not an answer: asked again" step. -> { kind, name? } (see above)
// `onAnswer({ found, name, entry })` (optional): called as soon as the node has answered, BEFORE the proof starts, with whether the
// answer came from an entry node (sameEntryNode): a caller that must not wait for a block (the site's first account answer) uses the
// node's word when `entry` is true and the proof goes on without it.
export async function provenNameOf(client, owner, { signal, onAnswer } = {}) {
  if (!client?.nameable) throw new Error('Chain names are not available right now.');
  if (typeof owner !== 'string' || !HEX128.test(owner)) throw new Error('Invalid Nodus address.');
  const proofs = client.verifier?.proofs;
  const session = proofs ? sessionOf(proofs) : null;
  const known = session?.proven.get(owner);
  if (known) return { kind: 'proven', ...known };
  const before = client.serverFingerprint?.() ?? '';
  let answer = await client.nameOf({ owner }, { signal });
  let found = parseNameOf(answer), entry = sameEntryNode(client, before);
  // -> whether an entry node answered; its answer then stands in for the first one
  const askEntry = async () => {
    if (entry || typeof client.verifier?.entryNodes !== 'function') return entry;
    try { answer = await client.nameOf({ owner }, { signal, entry: true }); found = parseNameOf(answer); entry = true; } catch { /* none can be reached: the first answer stays */ }
    return entry;
  };
  if (!found.found || onAnswer) await askEntry();
  try { onAnswer?.({ found: found.found, name: found.found ? found.name : '', entry }); } catch { /* the caller's own failure never changes the proof */ }
  if (!found.found) return entry ? { kind: 'none', committedHeight: answer.committedHeight } : { kind: 'unknown' };
  let proof = { unavailable: 'no-proofs' };
  if (proofs && (typeof proofs.proveNames === 'function' || typeof proofs.proveName === 'function') && DEC.test(String(answer.registeredHeight ?? ''))) {
    proof = await proveInRound(proofs, session, client, { name: found.name, owner, registeredHeight: BigInt(answer.registeredHeight) });
  }
  // a false answer (a proof that says another owner or a free name, or one that is provably wrong) is never shown as a name
  // (`disproven`: the answer was shown to be false, which is more than "no proof could be had")
  if (proof.bad) return { kind: 'unknown', disproven: true };
  if (proof.unavailable) {
    if (!await askEntry()) return { kind: 'unknown' };
    return found.found ? { kind: 'reported', name: found.name, committedHeight: answer.committedHeight } : { kind: 'none', committedHeight: answer.committedHeight };
  }
  if (proof.state !== 'OWNED') return { kind: 'unknown', disproven: true };
  session.proven.set(owner, { name: found.name, committedHeight: answer.committedHeight });
  return { kind: 'proven', name: found.name, committedHeight: answer.committedHeight };
}

// The answer in the shape the callers read since the plain nameOf: { found: true, name, committedHeight } | { found: false,
// committedHeight } (the page's parseNameOf wants the height); 'unknown' throws (NAME_UNPROVEN_TEXT), which every caller already
// treats as "not an answer yet". A name only an entry node reports carries `reportedByOne: true`, so the screens say "reported by
// one node" (plan section 1, rule 1).
export async function provenNameAnswer(client, owner, options) {
  const result = await provenNameOf(client, owner, options);
  if (result.kind === 'unknown') throw Object.assign(new Error(NAME_UNPROVEN_TEXT), result.disproven ? { disproven: true } : {});
  if (result.kind === 'none') return { found: false, committedHeight: result.committedHeight };
  return { found: true, name: result.name, committedHeight: result.committedHeight, ...(result.kind === 'reported' ? { reportedByOne: true } : {}) };
}
