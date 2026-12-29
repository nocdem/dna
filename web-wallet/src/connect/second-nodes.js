// Connect's second opinion: two nodes drawn at random, of different owners (plan 6.8, answer 4 as corrected).
//
// WHAT IT DOES. Before Connect creates a first profile, contact list or group record, and after it stored one, it asks TWO
// nodes other than the one the main session is at. Each is dialled over the second session (src/nodus/client.js withSecond)
// with a throw-away key and accepts only that node's own key; what it is asked is a READ, nothing is ever stored through it.
//   beforeCreating(read)   both say "empty": create. One has the record: the connected node was wrong, create nothing.
//                          Fewer than two valid answers: create nothing.
//   readBack({ read, has }) both return the stored record (right signer, this version or a newer valid one, whole content):
//                          saved. A node that says "not found" three times within 60 s is not drawn again in this opening.
//
// WHO IS ASKED. The first node is drawn from all nodes with a known owner and a browser entry, the second from all of another
// owner, another /16 network preferred (src/nodus/node-book.js drawNode). The device draws; nothing a node sends orders it.
// The way out: a drawn node that gives no answer within NODE_MS is replaced by another draw. After OTHERS_MAX nodes that gave
// none, or TOTAL_MS in all, or when none is left to draw, the missing places are taken by two different nodes of ours. At once
// ours: while the list is locked or could not be learned.
//
// WHAT AN ANSWER IS. "empty" and "found" (what the reading code says: nc_read.c, a strict read). Anything else, a node that
// could not be reached, was busy, was silent or sent what cannot be read, is NOT "does not exist": that node is replaced.
//
// WHAT 8 SECONDS BOUND. The time the page waits for one node: a node that has not answered by then counts as not answered and
// the next one is drawn; a call already running inside the module ends by its own bounds (src/nodus/client.js: 4 s to connect,
// 4 s for the handshake, then the read), and the next node waits for that, because the second session takes turns.
//
// `client`  the wallet's client (src/nodus/client.js): withSecond, serverFingerprint, verifier
// `verifier` (client.verifier): optional draw({ main, skip, chosen, ours }), ourNodes({ main, skip, count }), listed(),
//           leave(fp), entryNodes(). Without a node list the nodes of ours come from entryNodes().
// `live()`  false once the page that asked has ended: nothing more is asked
export const NODE_MS = 8000;                // one node gets this long
export const OTHERS_MAX = 6;                // nodes drawn that gave no answer, before the way out
export const TOTAL_MS = 30_000;             // the whole draw, before the way out
export const NOT_FOUND_TIMES = 3;           // "not found" this often ...
export const NOT_FOUND_WINDOW_MS = 60_000;  // ... within this long: the node is not drawn again in this opening
export const READ_GAP_MS = 4000;            // between two reads of the same node for the same record
// The one setting a test of the whole page may change (test/connect-first-record.test.js sets the gap to 0 so that reading back
// does not wait real seconds); the wallet never does.
export const timing = { readGapMs: READ_GAP_MS };
export const BACK_ROUNDS = 2;               // times a record is read back at a random draw (each after a store of its own); then the way out (two of ours)

// What the user reads (plan 6.8). Short, for people who know nothing technical.
export const SECOND_TEXTS = Object.freeze({
  preparing: 'Preparing your account…',
  unchecked: 'Your account could not be checked with a second node. Trying again.',
  groupUnchecked: 'This group could not be checked with a second node. Trying again.',
  notConfirmed: 'Your change could not be confirmed yet. Trying again.',
  saved: 'Your account is saved.',
  elsewhere: 'Your account exists, but the node you are connected to did not show it. Connecting to another node.'
});

// What an opening of the wallet remembers, kept by the page (or, in the extension, by the worker: a new connection is a new Messages
// session there) so that it outlives a reconnect of the main session; it ends with the lock (`clear`).
//   notFound     pin -> times of "not found" (ms), for the stored record being read back
//   barred       pins not drawn again in this opening
//   unconfirmed  the first records a node was asked to store and that two nodes have not returned yet: 'profile' -> { seq, round },
//                'list' -> { seq, contacts, round } (round: the count of `rounds` when it was last stored). While one is in it, the connected node's "found" is not enough, it is read back first
//   groups       the same for the first version of a group: gid -> its three steps (src/connect/groups/engine.js)
//   rounds       how often a record was read back without being confirmed ('profile', 'list', 'group:<gid>')
export function createSecondMemory() {
  const memory = { notFound: new Map(), barred: new Set(), unconfirmed: new Map(), groups: new Map(), rounds: new Map() };
  return Object.freeze({ ...memory, clear() { for (const kept of Object.values(memory)) kept.clear(); } });
}

const answered = value => !!value && typeof value === 'object' && (value.outcome === 'found' || value.outcome === 'empty');

function randomIndex(n) {
  const buf = new Uint32Array(1), limit = Math.floor(0x1_0000_0000 / n) * n;
  do { globalThis.crypto.getRandomValues(buf); } while (buf[0] >= limit);
  return buf[0] % n;
}

export function createSecondNodes({ client, now = () => Date.now(), after = globalThis.setTimeout, stopAfter = globalThis.clearTimeout, log = () => {}, live = () => true, randomInt = randomIndex, memory = createSecondMemory() } = {}) {
  if (!client || typeof client.withSecond !== 'function') throw new Error('A second connection is needed.');
  const note = (line, error = false) => { try { log(line, { error }); } catch { /* the log only records */ } };
  const sleep = ms => new Promise(resolve => { after(resolve, ms); });
  const { notFound, barred, rounds } = memory;
  const verifier = () => client.verifier ?? null;
  const mainPin = () => { try { return client.serverFingerprint?.() ?? ''; } catch { return ''; } };

  // The nodes of ours when the node list cannot say: the entry nodes of the surface, in a random order.
  function entryOurs({ main, skip, count }) {
    const list = (verifier()?.entryNodes?.() ?? []).filter(node => node.pin !== main && !skip.includes(node.pin));
    for (let i = list.length - 1; i > 0; i--) { const j = randomInt(i + 1); [list[i], list[j]] = [list[j], list[i]]; }
    return list.slice(0, count).map(node => ({ ...node, entry: true, ours: true, owner: 'ours' }));
  }
  // `undefined` from the verifier says there is no node list (yet): the entry nodes of the surface stand in for it.
  const oursOf = args => { const got = verifier()?.ourNodes?.(args); return Array.isArray(got) ? got : entryOurs(args); };

  // One read at one node over the second session. -> the answer, or null when none came (not reached, busy, silent,
  // cancelled, or past NODE_MS). A late answer of a node that was given up on is dropped.
  async function askOne(node, read, { keep = false } = {}) {
    if (!live()) return null;
    const stop = new AbortController();
    let timer;
    const late = new Promise(resolve => { timer = after(() => { stop.abort(); resolve(null); }, NODE_MS); });
    const target = { host: node.host, port: node.port, pin: node.pin, throwaway: true };
    const run = client.withSecond(target, session => read(session), { signal: stop.signal, keep }).catch(error => {
      note(`second node ${node.pin.slice(0, 8)}: ${error?.notOpened ? 'could not be reached' : 'no answer'} (${error?.message ?? error})`);
      return null;
    });
    try { return await Promise.race([run, late]); } finally { stopAfter(timer); }
  }

  // Fills `places` places with nodes. `judge(node, answer)`: 'take' | 'replace' | 'stop' ('stop' ends the round: the node
  // answered, and its answer says the round has failed). -> { answers: [{ node, answer }], complete, stopped }.
  async function gather({ read, judge, places = 2, ours = false, ask = askOne }) {
    const begun = now();
    const skip = new Set(barred), asked = new Set();
    const answers = [];
    let failed = 0, out = ours;
    const main = mainPin();
    const take = async node => {
      skip.add(node.pin); asked.add(node.pin);
      const answer = await ask(node, read);
      const verdict = answer === null ? 'replace' : judge(node, answer);
      if (verdict === 'take') answers.push({ node, answer });
      else if (verdict === 'replace') failed++;
      return verdict;
    };
    // At once ours while the list is locked or could not be learned: the node book then draws only ours (draw).
    while (answers.length < places && !out && live()) {
      if (failed >= OTHERS_MAX || now() - begun >= TOTAL_MS) { out = true; break; }
      const chosen = answers.map(a => a.node);
      const drawn = await verifier()?.draw?.({ main, skip: [...skip], chosen });
      const node = drawn === undefined ? entryOurs({ main, skip: [...skip], count: 1 })[0] ?? null : drawn;
      if (!node) { out = true; break; }
      if (await take(node) === 'stop') return { answers, complete: false, stopped: true };
    }
    if (answers.length < places && live()) {
      // the way out: the missing places are taken by different nodes of ours
      // (those that did not find a record before come last: when there is no other of ours, they are asked again)
      const fresh = oursOf({ main, skip: [...skip], count: places + OTHERS_MAX }), before = oursOf({ main, skip: [...asked], count: places + OTHERS_MAX });
      for (const node of [...fresh, ...before]) {
        if (answers.length >= places || !live()) break;
        if (asked.has(node.pin)) continue;
        if (await take(node) === 'stop') return { answers, complete: false, stopped: true };
      }
    }
    return { answers, complete: answers.length >= places, stopped: false };
  }

  return {
    // Whether the list of this opening was read (a new account learns it before its first record). -> true when it
    // could be learned. Never throws.
    async prepare({ maxMs = 90_000 } = {}) {
      try { const state = await verifier()?.listed?.({ maxMs }); return state?.learned === true; } catch { return false; }
    },

    // Before a first record is created. `read(session)` asks one node for the record (src/connect/core.js reader).
    // -> { create: true, via }                both said it does not exist
    //    { create: false, found, via }        one has it: the connected node was wrong
    //    { create: false, unchecked: true }   fewer than two valid answers
    async beforeCreating(read) {
      const out = await gather({ read, judge: (node, answer) => (answered(answer) ? 'take' : 'replace') });
      const via = out.answers.map(a => ({ pin: a.node.pin, ours: a.node.ours === true, outcome: a.answer.outcome }));
      // one node that has it is enough to know that the connected one was wrong, with or without a second answer
      const has = out.answers.find(a => a.answer.outcome === 'found');
      if (has) { note('second opinion: the record exists at another node; nothing is created', true); return { create: false, found: has.answer, via }; }
      if (!out.complete) { note('second opinion: fewer than two valid answers; nothing is created', true); return { create: false, unchecked: true }; }
      note(`second opinion: both nodes say it does not exist (${via.map(v => v.pin.slice(0, 8)).join(', ')}${via.every(v => v.ours) ? '; both are ours' : ''})`);
      return { create: true, via };
    },

    // After a first record was stored. `read(session)` asks for it; `has(answer)` says the answer is this record (right
    // signer, this version or a newer valid one, whole content). ONE round for each store: when it does not confirm the record, the
    // caller leaves the main session's node, stores again through the next one and comes back; `kind` counts the rounds (memory),
    // and after BACK_ROUNDS of them two nodes of ours read it back. A node that does not find it is asked NOT_FOUND_TIMES times; if
    // all say "not found" within NOT_FOUND_WINDOW_MS it is not drawn again in this opening and the round has failed.
    // -> { saved: true } | { saved: false, last } (last: two of ours did not confirm it either)
    async readBack({ kind = '', read, has }) {
      const round = rounds.get(kind) ?? 0, last = round >= BACK_ROUNDS;
      const out = await gather({
        read, places: 2, ours: last,
        // a node that could not be asked is replaced; one that was asked and does not find the record fails the round
        judge: (node, answer) => (answer.has === true ? 'take' : answer.missing === true ? 'stop' : 'replace'),
        ask: async (node, readOnce) => {
          // the same node is read again while it does not find the record; every time the second session stays open
          for (let time = 1; time <= NOT_FOUND_TIMES; time++) {
            const answer = await askOne(node, readOnce, { keep: true });
            if (answer === null || !answered(answer)) return null;
            if (answer.outcome === 'found' && has(answer)) return { outcome: 'found', has: true };
            const times = (notFound.get(node.pin) ?? []).filter(at => now() - at < NOT_FOUND_WINDOW_MS);
            times.push(now());
            notFound.set(node.pin, times);
            if (times.length >= NOT_FOUND_TIMES) { barred.add(node.pin); note(`second opinion: ${node.pin.slice(0, 8)} did not find the record ${times.length} times; it is not asked again`, true); return { outcome: 'empty', missing: true }; }
            if (time < NOT_FOUND_TIMES) await sleep(timing.readGapMs);
          }
          return { outcome: 'empty', missing: true };
        }
      });
      if (out.complete) { rounds.delete(kind); return { saved: true }; }
      if (live()) rounds.set(kind, round + 1);          // a page that closed meanwhile has not finished its round
      note(`second opinion: reading back, round ${round + 1} did not confirm the record`, true);
      return { saved: false, last };
    },

    // The main session is at a node that gave a false or a missing answer: leave it (the surface makes a new connection).
    // -> whether the surface could leave.
    leave() {
      const pin = mainPin();
      if (!pin || typeof verifier()?.leave !== 'function') return false;
      try { verifier().leave(pin); return true; } catch { return false; }
    },
    barred: () => [...barred],
    _gather: gather                          // for the tests of the draw
  };
}
