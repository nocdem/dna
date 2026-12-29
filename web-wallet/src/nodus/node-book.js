// The node book and the node list of the wallet — package W1 of docs/plans/
// approved/2026-12-29-wallet-node-list.md (4.1, 5.1, 5.2, 6.3, 6.5).
//
// WHAT IT IS. The wallet no longer talks only to the six built-in addresses.
// This file holds
//   1. the BOOK: the built-in entry nodes (never removed) and the nodes learned
//      from the chain, each with the block time that last proved it; what enters,
//      how an attempt chooses its three addresses, bad marks, deletion 14 days
//      after the last proof;
//   2. the CONTROLLER (createNodeList): opens the light client (src/nodus/light.js)
//      AFTER the wallet is connected, asks it to check forward, to read the list
//      from the chain and to test untested nodes, and feeds the book. It registers
//      the book with src/nodus/send-module.js, which takes the addresses of every
//      connection attempt from it;
//   3. the TEXTS the three surfaces show (networkNotice, nodesBoxRows).
//
// WHAT IT DOES NOT DO. It checks no proof and decides nothing the light module
// already decided (light.js answers "good", "bad node", "newer generation", the
// lock, the cases of 4.1). It keeps no private key, seed or phrase and gives none
// to the light module.
//
// OPENING IS NOT SLOWER THAN TODAY. attempt() answers from memory: with nothing
// learned (or while the book is still being read from the device) the three
// addresses are built-in entry nodes and nothing is awaited; the light module is
// not even imported before afterReady() (the connection is open by then). A
// learned node is in an attempt only after it was TESTED (connected with the
// right key, right chain, tip near ours) and only when the stored lock allows it.
//
// THE CLOCK. Nothing here reads the device's clock. Every time in the book is
// the time of a BLOCK the light client verified (seconds): the 14 days after the
// last proof, the 7 days of a bad mark and of a failed address, the 24 hours
// between two list refreshes. A wrong device clock changes none of them.
//
// A WALLET THAT IS NOT SAVED keeps the book in memory only (the light store's
// memory form), so every opening begins from the built-in nodes.
import { NODUS_BUILT_IN, setNodusDialSource, nodusDialSource } from './send-module.js';
import { Light, NETWORK_STATE } from './light.js';
import { openLightStore, readStoredLock, deleteLightStore, carryAttackRecords } from './light-store.js';
import { FRESH_SECONDS } from './coin-proofs.js';

export const ATTEMPT_ADDRESSES = 3;          // plan 5.1 "Choosing": 2 at random, then 1 entry node
export const MAX_LEARNED = 64;               // plan 5.1 "Remembering"
export const MAX_FAILED = 256;               // failed addresses, and failed keys at an address, kept with the book
export const GOOD_TARGET = 12;               // untested nodes are tested until 12 learned nodes are known good
export const REFRESH_BELOW_GOOD = 4;         // refresh the list when fewer good learned nodes are left
export const KEEP_SECONDS = 14 * 86400;      // an entry is deleted 14 days after the block that last proved it
export const BAD_SECONDS = 7 * 86400;        // a node proven wrong, and an address that failed
export const REFRESH_SECONDS = 24 * 3600;    // one list refresh in 24 hours of use
export const BOOK_LIST = 'node-book';        // the name of the list in the light store
// Whether the wallet's OWN session (balance, names, fee, sending, messages) may run at a learned node. What such a node says
// is proven, harmless, or asked at an entry node instead (plan section 9; src/nodus/client.js ENTRY_OPS). The light client uses
// learned nodes either way. createNodeList takes it as the default of its option `sessionsAtLearned`, so a test can set
// either value.
export const SESSIONS_AT_LEARNED_NODES = true;
export const RETRY_MINUTES = Object.freeze([1, 2, 5, 10]);   // after a round that did not end in "ok": then every 10 minutes
export const RETRY_DISAGREE_MINUTES = 30;                    // starting blocks that disagree: every 30 minutes
export const RETRY_LOCKED_MINUTES = 10;                      // locked and the record not saved: every 10 minutes
export const OPENING_CHECK_AFTER_SECONDS = 3600;             // plan 6.5: on opening a check runs only if the newest trusted block is older
const WEB_PORT = 443;
// The chain setting that holds the price of one gas unit (dnac.h DNAC_CFG_GAS_PRICE_RAW_PER_UNIT = 5, the same number as
// coin-proofs.js provenGasPrice reads it by).
const GAS_PRICE_PARAM = 5;
const PRICE_VALUE = /^(0|[1-9]\d{0,19})$/;
// How long a remembered price counts as proven: 24 epochs of 720 blocks, about one list refresh (plan section 9: the settings
// are read with the refresh of 24 hours). When refreshes fail for longer, the price is proven again before it is used, so that a
// node that goes on naming a price from before a vote is not believed for days.
export const PRICE_KEEP_BLOCKS = 24 * 720;
// A remembered price, checked: a raw decimal text within uint64 and the height it was proven for. Anything else is no price.
const priceOf = value => (value && typeof value === 'object' && typeof value.value === 'string' && PRICE_VALUE.test(value.value) && BigInt(value.value) < 2n ** 64n &&
  Number.isSafeInteger(value.height) && value.height > 0 ? { value: value.value, height: value.height } : null);
const HEX128 = /^[0-9a-f]{128}$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

// the browser's secure source; the book's draws are load spreading, never secret
function defaultRandomInt(n) {
  const buf = new Uint32Array(1);
  const limit = Math.floor(0x1_0000_0000 / n) * n;
  do { globalThis.crypto.getRandomValues(buf); } while (buf[0] >= limit);
  return buf[0] % n;
}

const group16 = host => host.split('.').slice(0, 2).join('.');

// The addresses a wallet must never dial (plan 5.1): private, loopback, link-local, carrier-grade, documentation, benchmark,
// multicast and reserved ranges. The same list as the light module's public_ipv4 (crypto/nodus-light-wasm.c), which drops them
// too; test/node-book.test.js reads that function's source and compares. The reference's own rule (cmt_p2p_netaddr_routable) lets
// more through; a node hands out what that rule allows, the wallet dials less.
export function isPublicIPv4(host) {
  if (typeof host !== 'string' || !IPV4.test(host)) return false;
  const [a, b, c] = host.split('.').map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

// ── the book ────────────────────────────────────────────────────────────────

// createNodeBook({ built, randomInt })
//   built       the built-in network (send-module.js NODUS_BUILT_IN): entries, owner addresses
//   randomInt   randomInt(n) -> 0..n-1 (tests pass a seeded one)
export function createNodeBook({ built = NODUS_BUILT_IN, randomInt = defaultRandomInt } = {}) {
  const entries = built.entries.filter(e => e.web).map(e => Object.freeze({ label: e.label, host: e.host, port: e.port ?? WEB_PORT, pin: e.pin, entry: true }));
  const entryByPin = new Map(built.entries.map(e => [e.pin, e]));
  const ours = new Set(built.ownerAddresses);
  // pin -> { pin, kind, owner, hosts: [ip], web, proofTime, goodAt, goodHost, failStreak, badUntil }
  let learned = new Map();
  // What failed, for 7 days of block time (plan 5.1), both kept with the book, at most MAX_FAILED of each: the expired go
  // first, then those that end soonest.
  //   failed      host -> until: the ADDRESS did not answer. It is not dialled again whatever key it is named for, except
  //               by the key it was tested good for: a stranger cannot switch a good node off by naming its address.
  //   failedKeys  'host|key' -> until: this key failed at this address, in any way. When another key answered there, the
  //               address is alive and only the claim was false: a stranger that names the address of an untested node for
  //               its own key does not keep the wallet from trying the node that is really there.
  let failed = new Map();
  let failedKeys = new Map();
  let blockTime = 0;            // the newest block time the book has seen, seconds
  let refreshedAt = 0;          // block time of the last list refresh
  // The price of one gas unit the chain had set, proven with a list refresh, and the height it was proven for ({ value, height }
  // or null; plan section 9, row "Gas price"). A build compares the node's price with it and proves the settings again only
  // when the two differ or none is known. It goes with the stored book and is checked when read (priceOf).
  let price = null;
  let cycle = new Set();        // pins used by the attempts of this opening
  const sessionSkip = new Set(); // asked and found newer than we know, or its height did not fit the chain: not used again in this opening
  const failedAttempts = new Map(); // learned addresses of failed attempts, held when a later attempt connects

  const shuffle = list => {
    const a = [...list];
    for (let i = a.length - 1; i > 0; i--) { const j = randomInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; }
    return a;
  };

  // 14 days after the block that last proved an entry it is deleted (plan 5.1). Exactly 14 days counts as too old,
  // as the 48 hours of the light client do.
  function expire() {
    for (const [pin, n] of learned) if (blockTime >= n.proofTime + KEEP_SECONDS) learned.delete(pin);
    for (const map of [failed, failedKeys]) for (const [key, until] of map) if (until <= blockTime) map.delete(key);
  }

  const running = (map, key) => (map.get(key) ?? 0) > blockTime;
  const blockedAt = (n, host) => running(failedKeys, `${host}|${n.pin}`) || (n.goodHost !== host && running(failed, host));
  const keepUntil = (map, key, until) => {
    if ((map.get(key) ?? 0) <= until) map.set(key, until);
    while (map.size > MAX_FAILED) map.delete([...map].sort((x, y) => x[1] - y[1])[0][0]);
  };
  // `silent`: the address did not answer (else: it answered, but not as this key)
  const markFailed = (host, pin, silent = true) => {
    const until = blockTime + BAD_SECONDS;
    keepUntil(failedKeys, `${host}|${pin}`, until);
    if (silent) keepUntil(failed, host, until);
  };
  const usableHosts = n => n.hosts.filter(h => isPublicIPv4(h) && !blockedAt(n, h));
  const marked = n => n.badUntil > blockTime;
  // "good" belongs to the ADDRESS that was tested: a learned node an attempt may use is tested good at an address that
  // is still in its list and did not fail, and is not marked
  const goodNow = n => n.goodAt !== null && n.goodHost !== null && n.hosts.includes(n.goodHost) && isPublicIPv4(n.goodHost) && !blockedAt(n, n.goodHost);
  const dialableNode = n => goodNow(n) && !marked(n);
  // the failures of the addresses of one node as the book keeps them (host -> until), for the views
  const view = n => ({ ...structuredClone(n), addrFail: Object.fromEntries(n.hosts.map(h => [h, Math.max(failed.get(h) ?? 0, failedKeys.get(`${h}|${n.pin}`) ?? 0)]).filter(([, until]) => until > blockTime)) });

  const book = {
    entries,
    // a built-in node, also EU-6, which runs no browser entry
    isEntry: pin => entryByPin.has(pin),
    // our node: a built-in entry, or a learned node whose proven owner is one of our owner addresses
    isOurs(pin) { const n = learned.get(pin); return entryByPin.has(pin) || (!!n && n.owner !== null && ours.has(n.owner)); },
    get blockTime() { return blockTime; },
    get refreshedAt() { return refreshedAt; },

    // The proven price of a gas unit of the last list refresh, with its height (plan section 9, row "Gas price").
    // notePrice(value, height): value a BigInt or raw decimal text, height the block the settings were read for. A price
    // for a lower height than the one kept is not taken (the book only moves forward). -> whether it is the price now.
    notePrice(value, height) {
      const next = priceOf({ value: typeof value === 'bigint' ? value.toString() : value, height });
      if (!next) return false;
      if (price && next.height < price.height) return false;
      price = next;
      return true;
    },
    // -> BigInt, or null when none is known. The kept value is read through priceOf again, so that nothing unchecked is used.
    get price() { const kept = priceOf(price); return kept ? BigInt(kept.value) : null; },
    get priceHeight() { return priceOf(price)?.height ?? 0; },

    // The newest block time the light client verified. Times only move forward.
    noteBlockTime(seconds) {
      if (Number.isSafeInteger(seconds) && seconds > blockTime) { blockTime = seconds; expire(); }
      return blockTime;
    },

    list() { return [...learned.values()].map(view); },
    get(pin) { const n = learned.get(pin); return n ? view(n) : null; },
    // the addresses that did not answer and until when (block time), whatever key they were named for
    failedAddresses() { return Object.fromEntries([...failed].filter(([, until]) => until > blockTime)); },
    counts() {
      const all = [...learned.values()];
      return { entries: entries.length, learned: all.length, good: all.filter(dialableNode).length };
    },
    // The built-in browser entries and the learned nodes that are good now: what the status box counts as known.
    knownCount() { return entries.length + [...learned.values()].filter(dialableNode).length; },

    // The learned nodes the light client may use as providers (it takes two at random at each opening).
    lightLearned() {
      return [...learned.values()].filter(dialableNode).map(n => ({ label: n.pin.slice(0, 8), host: n.goodHost, port: WEB_PORT, pin: n.pin }));
    },

    // ── what enters (plan 5.1) ───────────────────────────────────────────
    // ingest({ validators, members, addresses, proofTime })
    //   validators  key hashes (128 hex) of the validator set of the newest trusted block
    //   members     [{ fp, owner (128 hex | null), failStreak, registry }] the storage set; the owner counts only
    //               when registry is 2 (proven), never for another value
    //   addresses   [{ fp, addr: 'ip:port', web, from }] what two nodes said
    //   proofTime   the time of the newest verified block at the moment the lists were read: at most 30 blocks (2 to 3
    //               minutes) after the block that proved them, of the 14 days an entry is kept (plan 9.3)
    // A node that is in neither list any more is dropped; an entry node is never added to the learned ones.
    ingest({ validators = [], members = [], addresses = [], proofTime }) {
      if (!Number.isSafeInteger(proofTime) || proofTime <= 0) throw new Error('A list is ingested with the time of the block that proved it.');
      book.noteBlockTime(proofTime);
      const hostsOf = new Map(), webOf = new Map();
      for (const row of addresses) {
        if (!row || typeof row.fp !== 'string' || !HEX128.test(row.fp) || typeof row.addr !== 'string') continue;
        const host = row.addr.split(':')[0];
        if (!isPublicIPv4(host)) continue;
        const list = hostsOf.get(row.fp) ?? [];
        if (!list.includes(host) && list.length < 3) list.push(host);
        hostsOf.set(row.fp, list);
        if (row.web === true) webOf.set(row.fp, true);
      }
      const seen = new Map();   // pin -> { kind, owner, failStreak }
      for (const pin of validators) if (HEX128.test(pin)) seen.set(pin, { kind: 'validator', owner: null, failStreak: 0 });
      for (const m of members) {
        if (!m || typeof m.fp !== 'string' || !HEX128.test(m.fp)) continue;
        const owner = m.registry === 2 && typeof m.owner === 'string' && HEX128.test(m.owner) ? m.owner : null;
        const had = seen.get(m.fp);
        seen.set(m.fp, { kind: had ? 'validator' : 'storage', owner: owner ?? had?.owner ?? null, failStreak: Number.isSafeInteger(m.failStreak) ? m.failStreak : 0 });
      }
      const next = new Map();
      for (const [pin, info] of seen) {
        if (entryByPin.has(pin)) continue;
        const hosts = hostsOf.get(pin) ?? learned.get(pin)?.hosts ?? [];
        if (hosts.length === 0) continue;                       // no address, nothing to dial
        const old = learned.get(pin);
        next.set(pin, {
          pin, kind: info.kind, owner: info.owner, hosts: [...hosts], web: webOf.get(pin) === true || old?.web === true,
          proofTime, failStreak: info.failStreak, badUntil: old?.badUntil ?? 0,
          // "good" belongs to the address that was tested: when that address is no longer in the list the node is untested again
          goodAt: old?.goodHost && hosts.includes(old.goodHost) ? old.goodAt : null,
          goodHost: old?.goodHost && hosts.includes(old.goodHost) ? old.goodHost : null,
        });
      }
      learned = capLearned(next);
      refreshedAt = proofTime;
      expire();
    },

    // ── choosing (plan 5.1 "Choosing") ───────────────────────────────────
    // attempt({ allowLearned }) -> up to three addresses [{ host, port, pin, entry, label? }], each to be dialled with
    // its own key: 2 at random out of all good nodes and entry nodes, not from the same /16 network, then 1 entry
    // node. The next call gives three others until every node was used, then begins again. While the lock holds,
    // allowLearned is false and only entry nodes are used.
    attempt({ allowLearned = true } = {}) {
      const pool = entries.map(e => ({ ...e }));
      if (allowLearned) {
        for (const n of learned.values()) {
          // only the address that was tested good
          if (dialableNode(n) && !sessionSkip.has(n.pin)) pool.push({ host: n.goodHost, port: WEB_PORT, pin: n.pin, entry: false });
        }
      }
      // A round: every node is used once before one is used twice. What is left of a round is drawn first, the
      // rest of the attempt is drawn from everybody; when the round is over the next one begins. Another /16 network
      // goes before "not used in this round": first unused with another /16, then used with another /16, then
      // unused, then any.
      const fresh = pool.filter(c => !cycle.has(c.pin));
      const chosen = [];
      const pickOne = (preferred, all, avoid) => {
        const free = list => shuffle(list.filter(c => !chosen.some(x => x.pin === c.pin)));
        const a = free(preferred), b = free(all);
        const other = c => !avoid.includes(group16(c.host));
        return a.find(other) ?? b.find(other) ?? a[0] ?? b[0] ?? null;
      };
      const groups = () => chosen.map(c => group16(c.host));
      const first = pickOne(fresh, pool, []);
      if (first) chosen.push(first);
      const second = pickOne(fresh, pool, groups());
      if (second) chosen.push(second);
      const third = pickOne(fresh.filter(c => c.entry), pool.filter(c => c.entry), groups());
      if (third) chosen.push(third);
      for (const c of chosen) cycle.add(c.pin);
      if (pool.every(c => cycle.has(c.pin))) cycle = new Set();
      return chosen.map(c => ({ host: c.host, port: c.port, pin: c.pin, entry: c.entry, label: c.label }));
    },

    // ── drawing for Connect's second opinion (plan 6.8) ──────────────────
    // The nodes Connect may ask over the second session with a throw-away key: every node with a known owner and a browser
    // entry that is not marked, did not fail and is not the node of the main session; an untested learned node may be drawn
    // (the one key makes the dial safe). An entry node is ours; a learned node of one of our owner addresses counts as ours too
    // (two owner addresses of ours must not make "another owner"). A learned validator has no proven owner and is never drawn.
    // -> [{ host, port, pin, entry, ours, owner, label? }], in no order.
    drawable({ main = '', skip = [] } = {}) {
      const barred = new Set([main, ...skip]);
      const out = entries.filter(e => !barred.has(e.pin)).map(e => ({ host: e.host, port: e.port, pin: e.pin, entry: true, ours: true, owner: 'ours', label: e.label }));
      for (const n of learned.values()) {
        if (barred.has(n.pin) || n.owner === null || n.web !== true || marked(n)) continue;
        const host = goodNow(n) ? n.goodHost : usableHosts(n)[0];
        if (!host) continue;
        const mine = ours.has(n.owner);
        out.push({ host, port: WEB_PORT, pin: n.pin, entry: false, ours: mine, owner: mine ? 'ours' : n.owner });
      }
      return out;
    },
    // One random node out of drawable(). `chosen` holds the nodes already taken for this question (at most one is used): the
    // next one comes from ANOTHER owner, another /16 network preferred and not required. Nothing a node sends orders the draw
    // (the device's randomInt); no clock is read, and the rounds of attempt() are left alone. -> a node or null (none).
    drawNode({ main = '', skip = [], chosen = [] } = {}) {
      const taken = chosen.filter(c => c && typeof c.pin === 'string');
      let pool = book.drawable({ main, skip: [...skip, ...taken.map(c => c.pin)] });
      if (taken.length > 0) {
        const owners = new Set(taken.map(c => c.owner));
        pool = pool.filter(c => !owners.has(c.owner));
        const networks = new Set(taken.map(c => group16(c.host)));
        const apart = pool.filter(c => !networks.has(group16(c.host)));
        if (apart.length > 0) pool = apart;
      }
      return pool.length > 0 ? pool[randomInt(pool.length)] : null;
    },
    // The way out: `count` different nodes of ours (browser entries), never `main`, never a pin of `skip`. Fewer when fewer remain.
    drawOurs({ main = '', skip = [], count = 2 } = {}) {
      return shuffle(entries.filter(e => e.pin !== main && !skip.includes(e.pin))).slice(0, count)
        .map(e => ({ host: e.host, port: e.port, pin: e.pin, entry: true, ours: true, owner: 'ours', label: e.label }));
    },

    // What came of an attempt. `connected` is the key hash that answered ('' when none did). A learned node that
    // answered is good. The learned addresses of an attempt that failed are NOT held against anybody yet: a device
    // without network fails every address. They are held when a later attempt connects (so the network worked):
    // then none of them is dialled again for 7 days for that key; that is no mark against the node (plan 5.2).
    //
    // An attempt that connected also tells which addresses failed: the C client dials the list in order from its
    // first address (nodus_client.c nodus_client_connect), so every address BEFORE the one that answered failed.
    // The learned ones among them are held like the failed addresses of an earlier attempt. This is told for the
    // first connect of a client only (the module's own redial is not reported here).
    noteAttempt({ addresses = [], connected = '' } = {}) {
      if (!connected) {
        for (const a of addresses) if (!a.entry) failedAttempts.set(`${a.host}|${a.pin}`, { host: a.host, pin: a.pin });
        return;
      }
      // The module does not say why an address of the attempt failed: silent, or another key. A learned address is dialled here only
      // after the right key answered there (dialableNode), so the failure is held against this key at this address and not against
      // the address: the light client's next test tells the two apart (applyTests).
      const n = learned.get(connected);
      const at = addresses.findIndex(a => a.pin === connected);
      // good belongs to the address that answered
      if (n && at >= 0) { n.goodAt = Math.max(blockTime, 1); n.goodHost = addresses[at].host; }
      for (const f of failedAttempts.values()) if (f.pin !== connected) markFailed(f.host, f.pin, false);
      failedAttempts.clear();
      for (const a of at > 0 ? addresses.slice(0, at) : []) if (!a.entry) markFailed(a.host, a.pin, false);
    },

    // ── trying (plan 5.1 "Trying") ───────────────────────────────────────
    // The nodes still to be tested: learned, never tested, an address that did not fail, not marked, not newer than
    // we know in this opening. Those that announce a browser entry come first, within them those with fewer failed
    // epochs, then at random. Returns [{ pin, host, port, web }].
    untested() {
      // a node whose good address failed since is tried again at another address of its own, when it has one
      const list = [...learned.values()].filter(n => !goodNow(n) && !marked(n) && !sessionSkip.has(n.pin) && usableHosts(n).length > 0);
      const rank = n => (n.web ? 0 : 1) * 1e9 + n.failStreak;
      list.sort((a, b) => rank(a) - rank(b));
      const out = [];
      for (let i = 0; i < list.length;) {
        let j = i;
        while (j < list.length && rank(list[j]) === rank(list[i])) j++;
        out.push(...shuffle(list.slice(i, j)));
        i = j;
      }
      return out.map(n => ({ pin: n.pin, host: usableHosts(n)[0], port: WEB_PORT, web: n.web }));
    },
    needsTests() { return book.counts().good < GOOD_TARGET && book.untested().length > 0; },

    // The results of light.testNodes: [{ pin, status }]. `tested` is what was handed over ([{ pin, host }]).
    applyTests(results, tested = []) {
      const hostOf = new Map(tested.map(t => [t.pin, t.host]));
      for (const r of results ?? []) {
        const n = learned.get(r.pin);
        if (!n) continue;
        switch (r.status) {
          case 'good': {
            const host = hostOf.get(r.pin) ?? usableHosts(n)[0] ?? n.hosts[0];
            if (host) { n.goodAt = Math.max(blockTime, 1); n.goodHost = host; }   // good at THIS address
            break;
          }
          case 'newer-generation': sessionSkip.add(n.pin); break;          // no mark; asked no more in this opening
          case 'no-answer': case 'wrong-key': case 'refused': case 'not-public': {
            const host = hostOf.get(r.pin) ?? n.hosts[0];
            // left alone for 7 days: the address when nothing answered there (or it may not be dialled at all), only
            // this key at it when another key answered or the dial was not made
            if (host) markFailed(host, n.pin, r.status === 'no-answer' || r.status === 'not-public');
            break;
          }
          // busy, behind, locked, older-generation (an older node: no mark, not good, never a reason for the update
          // notice) and any status not known here: not good, no mark
          default: break;
        }
      }
    },

    // A node proven wrong by the light client's check (class BAD_NODE): 7 days out, silently (plan 5.2).
    markBad(pins) {
      for (const pin of pins ?? []) { const n = learned.get(pin); if (n) { n.badUntil = blockTime + BAD_SECONDS; n.goodAt = null; n.goodHost = null; } }
    },

    // The lock was cleared (plan 4.4): the list of learned nodes is emptied and learned again.
    // The price goes too: it was read from the same history as the list.
    skip(pin) { sessionSkip.add(pin); },
    clearLearned() { learned = new Map(); refreshedAt = 0; cycle = new Set(); price = null; },

    // Refresh: once in 24 hours of use, and when fewer than 4 good learned nodes are left (plan 5.1).
    needsRefresh() {
      return refreshedAt === 0 || book.counts().good < REFRESH_BELOW_GOOD || blockTime - refreshedAt >= REFRESH_SECONDS;
    },

    // ── keeping it ──────────────────────────────────────────────────────
    serialize() {
      return {
        v: 1, clearNumber: built.clearNumber, blockTime, refreshedAt, ...(priceOf(price) ? { price: { ...priceOf(price) } } : {}),
        learned: [...learned.values()].map(n => structuredClone(n)),
        failedAddresses: [...failed].map(([host, until]) => ({ host, until })),
        failedKeys: [...failedKeys].map(([key, until]) => { const [host, pin] = key.split('|'); return { host, pin, until }; }),
      };
    },
    // Merges the book another tab (the holder of the light client) wrote into this one: the newer list of nodes
    // is taken, and for a node known to both the marks are joined by time (the later "good", the later bad
    // mark, the later failure of each address). Used when this tab becomes the holder, so that what it noted
    // while it was only reading does not overwrite what the holder learned. Returns false for an unreadable value.
    merge(value) {
      const other = createNodeBook({ built, randomInt });
      if (!other.restore(value)) return false;
      const theirs = other.serialize();
      const mine = new Map(learned);
      if (Number.isSafeInteger(value.blockTime) && value.blockTime > blockTime) blockTime = value.blockTime;
      const newer = other.refreshedAt > refreshedAt;
      const next = new Map();
      for (const t of theirs.learned) {
        const m = mine.get(t.pin);
        if (!m) { if (newer) next.set(t.pin, t); continue; }
        const base = t.proofTime > m.proofTime ? t : m;
        // the later "good" with its address, as long as that address is in the list that is kept
        const g = (t.goodAt ?? 0) > (m.goodAt ?? 0) ? t : m;
        const good = g.goodAt !== null && g.goodHost !== null && base.hosts.includes(g.goodHost);
        next.set(t.pin, { ...base, goodAt: good ? g.goodAt : null, goodHost: good ? g.goodHost : null, badUntil: Math.max(m.badUntil, t.badUntil) });
      }
      // what only this tab knows stays unless the other list is the newer one (then it was dropped from the chain's lists)
      if (!newer) for (const [pin, m] of mine) if (!next.has(pin)) next.set(pin, m);
      learned = capLearned(next);
      // the later failure of each address
      for (const f of theirs.failedAddresses) keepUntil(failed, f.host, f.until);
      for (const f of theirs.failedKeys) keepUntil(failedKeys, `${f.host}|${f.pin}`, f.until);
      refreshedAt = Math.max(refreshedAt, other.refreshedAt);
      // the price proven for the higher height
      if (theirs.price) book.notePrice(theirs.price.value, theirs.price.height);
      expire();
      return true;
    },
    restore(value) {
      learned = new Map(); failed = new Map(); failedKeys = new Map(); blockTime = 0; refreshedAt = 0; price = null;
      if (!value || value.v !== 1 || !Array.isArray(value.learned)) return false;
      // A list written before the lock was cleared may come from the false history: a build with a higher clear number
      // (plan 4.4) never takes nodes from it, whatever tab wrote it and whenever the clear itself ran. The price is read
      // below that check, so it never comes from such a list either.
      if (!Number.isSafeInteger(value.clearNumber) || value.clearNumber < built.clearNumber) return false;
      price = priceOf(value.price);
      if (Number.isSafeInteger(value.blockTime) && value.blockTime > 0) blockTime = value.blockTime;
      if (Number.isSafeInteger(value.refreshedAt) && value.refreshedAt >= 0) refreshedAt = value.refreshedAt;
      for (const n of value.learned.slice(0, MAX_LEARNED)) {
        if (!n || typeof n.pin !== 'string' || !HEX128.test(n.pin) || entryByPin.has(n.pin) || !Array.isArray(n.hosts)) continue;
        if (!Number.isSafeInteger(n.proofTime) || n.proofTime <= 0) continue;
        const hosts = n.hosts.filter(isPublicIPv4).slice(0, 3);
        if (hosts.length === 0) continue;
        learned.set(n.pin, {
          pin: n.pin, kind: n.kind === 'validator' ? 'validator' : 'storage', owner: typeof n.owner === 'string' && HEX128.test(n.owner) ? n.owner : null,
          hosts, web: n.web === true, proofTime: n.proofTime,
          // "good" with the address it was tested at; a stored node without a valid address is untested
          goodAt: Number.isSafeInteger(n.goodAt) && hosts.includes(n.goodHost) ? n.goodAt : null,
          goodHost: Number.isSafeInteger(n.goodAt) && hosts.includes(n.goodHost) ? n.goodHost : null,
          failStreak: Number.isSafeInteger(n.failStreak) ? n.failStreak : 0, badUntil: Number.isSafeInteger(n.badUntil) ? n.badUntil : 0,
        });
      }
      for (const f of Array.isArray(value.failedAddresses) ? value.failedAddresses.slice(0, MAX_FAILED) : []) {
        if (f && isPublicIPv4(f.host) && Number.isSafeInteger(f.until) && f.until > 0) failed.set(f.host, f.until);
      }
      for (const f of Array.isArray(value.failedKeys) ? value.failedKeys.slice(0, MAX_FAILED) : []) {
        if (f && isPublicIPv4(f.host) && Number.isSafeInteger(f.until) && f.until > 0 && typeof f.pin === 'string' && HEX128.test(f.pin)) failedKeys.set(`${f.host}|${f.pin}`, f.until);
      }
      // the time only the book knows: the newest proof it holds (a stored book never runs ahead of its blocks)
      for (const n of learned.values()) if (n.proofTime > blockTime) blockTime = n.proofTime;
      expire();
      return true;
    },
  };

  // At most 64: one for each /16 network first, in random order, then the rest at random.
  function capLearned(map) {
    if (map.size <= MAX_LEARNED) return map;
    const all = shuffle([...map.values()]);
    const kept = [], rest = [], groups = new Set();
    for (const n of all) {
      const g = group16(n.hosts[0]);
      if (!groups.has(g)) { groups.add(g); kept.push(n); } else rest.push(n);
    }
    return new Map([...kept, ...rest].slice(0, MAX_LEARNED).map(n => [n.pin, n]));
  }

  return book;
}

// The texts and the views of the node list (the notices, the box "Nodus nodes") live in ./update-notice.js, which
// needs no light client: the extension's pages show them without loading this file. They are re-exported here.
export { NODE_TEXTS, networkNotice, sendingWaits, nodesBoxRows, mountNodesBox } from './update-notice.js';

// The light store of this site goes with the saved wallet that is deleted (plan 6.3). Resolves when it is gone;
// rejects when another connection (another tab's light client) still holds it open.
export function deleteNodeStore({ built = NODUS_BUILT_IN } = {}) { return deleteLightStore({ chainId: built.chainId }); }

// ── the node list of one open wallet ────────────────────────────────────────

// createNodeList({ built, saved, log, randomInt, deps, onChange, onLocked, setInterval, clearInterval })
//   saved      true: the book and the light store live on the device; false: in memory only (decision 2026-10-02)
//   log        log(line, { error }) -> the session log
//   onChange   called after every change of status()
//   onLocked   called when the lock of case 7 is found, with { recycle: true } when the connection (or the list of
//              addresses its client may redial) holds a learned node: the surface then makes a new client, whose
//              attempt holds entry nodes only
//   onLeave    called with { pin } when a proof showed that the node the session is at gave a false answer: the surface
//              makes a new connection (never for a node the wallet came with)
//   deps       for tests: { Light, openLightStore, readStoredLock, deleteLightStore }
//   sessionsAtLearned  whether the wallet's own session may run at a learned node (default
//              SESSIONS_AT_LEARNED_NODES, false until package W2)
//   serverFingerprint  () -> the key hash the session is connected to NOW ('' when none): "Node in use" follows the
//              module's own redial through it
//   setTimeout, clearTimeout  the timers of the retries after a round that did not end in "ok"
//   onlineTarget  where the browser says "online" (default globalThis): a round starts at once then, if the last did not end in "ok"
export function createNodeList({ built = NODUS_BUILT_IN, saved, log = () => {}, randomInt = defaultRandomInt, deps = {}, onChange, onLocked, onLeave, sessionsAtLearned = SESSIONS_AT_LEARNED_NODES, serverFingerprint, setInterval: every = globalThis.setInterval, clearInterval: stopEvery = globalThis.clearInterval, setTimeout: after = globalThis.setTimeout, clearTimeout: stopAfter = globalThis.clearTimeout, onlineTarget = globalThis } = {}) {
  if (typeof saved !== 'boolean') throw new Error('Say whether the wallet is saved on this device.');
  const D = { Light, openLightStore, readStoredLock, deleteLightStore, carryAttackRecords, ...deps };
  const book = createNodeBook({ built, randomInt });
  const webEntries = built.entries.filter(e => e.web).map(e => ({ label: e.label, host: e.host, port: e.port ?? WEB_PORT, pin: e.pin }));
  let store = null, storeOk = false, loadedBook = false, starting = null;
  let light = null, lightOpen = false, timer;
  let network = null, locked = false, updateRequired = false, noNodeAnswers = false;
  let trusted = null, inUse = null, lastAddresses = [], stopped = false, installed = false;
  let running = null;
  // 'unknown' until the light client says; only the holder of its lock writes the book (a wallet that is not saved
  // always writes its own memory)
  let role = saved ? 'unknown' : 'holder';
  let dirty = false;                    // changes kept in memory because this tab may not write
  let noLight = false;                  // leaveDevice() could not take the lock along: no store is opened again in this session
  let wantsDevice = false;              // becomeSaved() was called and has not succeeded yet
  let retryTimer, retryStep = 0, settled = false, recordSaved = false, onlineHandler = null;
  const state = { checks: 0 };

  // The surface leaves the node the session is at. In a turn of its own: the caller is in the middle of a proof, whose result it
  // still has to hand on, and leaving ends the client it works with.
  const leftEntries = new Set();
  function leaveSoon(pin) {
    if (serverFingerprint?.() !== pin) return;
    after(() => {
      if (stopped || serverFingerprint?.() !== pin) return;
      try { onLeave?.({ pin }); } catch { /* the surface's reaction never stops the list */ }
    }, 0);
  }

  const emit = () => { try { onChange?.(controller.status()); } catch { /* a surface's view never stops the list */ } };
  const note = (line, error = false) => { try { log(line, { error }); } catch { /* the log only records */ } };

  async function persist() {
    if (!store || stopped) return;
    if (role !== 'holder') { dirty = true; return; }
    try { await store.putList(BOOK_LIST, book.serialize()); dirty = false; } catch (error) { note(`node list: the book could not be kept (${error?.message ?? error})`, true); }
  }

  // This tab is the holder now: read the stored book first and join its marks to ours by time, so that what a
  // reader tab noted does not overwrite what the holder learned.
  async function becameHolder() {
    role = 'holder';
    if (!store) return;
    try { book.merge(await store.getList(BOOK_LIST)); } catch (error) { note(`node list: the stored book could not be read (${error?.message ?? error})`, true); }
  }

  // The stored lock decides, before every dial of a learned node (plan 6.3). A wallet that is not saved has no store
  // to read: its lock is the flag of this page. Anything that cannot be read forbids the dial.
  async function mayDialLearned() {
    if (locked || !storeOk) return false;
    try {
      if (light && lightOpen) return await light.mayDialLearned();
      if (!saved) return !locked;
      const lock = await D.readStoredLock({ chainId: built.chainId });
      if (lock.uncleared > 0) { setLocked('store'); return false; }
      return true;
    } catch (error) {
      note(`node list: the stored lock could not be read (${error?.message ?? error})`, true);
      return false;
    }
  }

  function setLocked(from) {
    if (locked) return;
    locked = true; network = NETWORK_STATE.LOCKED;
    // the client may hold a learned address (its session, or one it could redial): it must be made again
    const recycle = lastAddresses.some(a => !a.entry);
    note(`node list: two signed histories (${from}); only the nodes the wallet came with are used`, true);
    try { onLocked?.({ from, recycle }); } catch { /* the surface's reaction never stops the list */ }
    emit();
  }

  function trustedNow() {
    const s = light?.status?.();
    if (s?.trusted) { trusted = { height: s.trusted.height, time: s.trusted.time }; book.noteBlockTime(s.trusted.time); }
    return trusted;
  }

  // network, locked and trusted come from the live light client while it is open, not from copies
  function liveState() {
    const s = light && lightOpen ? light.status?.() : null;
    if (s) {
      network = s.state;
      locked = s.locked || locked;
      if (s.trusted) trusted = { height: s.trusted.height, time: s.trusted.time };
    }
  }

  function clearRetry() { if (retryTimer !== undefined) { stopAfter(retryTimer); retryTimer = undefined; } }
  // After a round that did not end in "ok" the controller tries again by itself: after 1, 2, 5 and then every 10
  // minutes (starting blocks that disagree: every 30); locked: one round every 10 minutes, only while the attack
  // record is not saved (update() says recordSaved false). It stops when the state is ok and starts again, from
  // the first step, when a later round leaves ok.
  function scheduleRetry() {
    clearRetry();
    if (stopped) return;
    if (settled && !(wantsDevice && !saved)) { retryStep = 0; return; }
    liveState();
    let minutes;
    if (locked || network === NETWORK_STATE.LOCKED) {
      if (recordSaved) return;
      minutes = RETRY_LOCKED_MINUTES;
    } else if (network === NETWORK_STATE.STARTING_BLOCKS_DISAGREE) {
      minutes = RETRY_DISAGREE_MINUTES;
    } else {
      minutes = RETRY_MINUTES[Math.min(retryStep, RETRY_MINUTES.length - 1)];
      retryStep++;
    }
    // a wallet that was saved while its list could not be moved to the device: the move is tried again first (it ends with a check)
    retryTimer = after(() => { retryTimer = undefined; void (wantsDevice && !saved ? controller.becomeSaved() : controller.check({ force: true })); }, minutes * 60_000);
  }

  // One use of the light client at a time: a round of the list (check) and a question of the wallet (withLight) never
  // overlap, so a round's release() never frees the module under a proof that is being read.
  let lightTail = Promise.resolve();
  function exclusive(work) {
    const run = lightTail.then(work, work);
    lightTail = run.then(() => {}, () => {});
    return run;
  }

  function makeLight() {
    return new D.Light({
      chainId: built.chainId, entries: webEntries, build: { clearNumber: built.clearNumber, examinedHeight: built.examinedHeight },
      saved, store,
      // read by the light client when it picks its providers: the nodes that are good now
      get learned() { return book.lightLearned(); },
      onLocked: ev => setLocked(ev?.from ?? 'light'),
      onCleared: () => { book.clearLearned(); locked = false; note('node list: the lock was cleared; the list is learned again'); void persist().then(emit); },
      log: ev => {
        note(`light ${ev.event}${ev.reason ? ` ${ev.reason}` : ''}`);
        // a reader tab became the holder: a round starts (the other tab went away)
        if (ev.event === 'promoted') void becameHolder().then(() => controller.check({ force: true }));
      },
    });
  }

  // The wallet's light client, made and opened once. null when the wallet ended or there is no device store.
  async function openLight() {
    if (noLight) return null;
    await controller.start();
    if (stopped || !storeOk) return null;
    const mine = light ?? (light = makeLight());
    if (!lightOpen) {
      const st = await mine.open();
      if (stopped) return null;
      lightOpen = true;
      if (st.role === 'holder') await becameHolder(); else role = 'reader';
      trustedNow();
    }
    return mine;
  }

  const controller = {
    book,

    // Opens the book from the device. The surface calls it when the wallet is unlocked, before the first connection;
    // the connection does not wait for it.
    start() {
      if (starting) return starting;
      installed = true;
      setNodusDialSource(controller);
      starting = (async () => {
        try {
          const opened = await D.openLightStore({ chainId: built.chainId, saved, buildClearNumber: built.clearNumber });
          // the wallet ended while the store was opening: it is closed at once
          if (stopped) { try { opened.close(); } catch { /* nothing left */ } return; }
          store = opened;
          storeOk = true;
          // an empty or unreadable list is an empty book: read all the same
          book.restore(await store.getList(BOOK_LIST));
          loadedBook = true;
        } catch (error) {
          // no store: nothing learned is dialled (the lock could not be read), the built-in nodes still work
          storeOk = false;
          starting = null;              // the next round tries to open it again
          note(`node list: the device store could not be opened (${error?.message ?? error})`, true);
        }
        emit();
      })();
      return starting;
    },

    // ── what send-module.js asks ─────────────────────────────────────────
    // The addresses of the next connection attempt. Answers at once with entry nodes when nothing learned is good
    // yet, or while the book is still being read.
    async attempt() {
      // without it the wallet's own session stays at the nodes it came with; the light client uses the learned ones regardless
      if (!sessionsAtLearned) return book.attempt({ allowLearned: false });
      const hasLearned = loadedBook && book.counts().good > 0;
      const allowLearned = hasLearned && await mayDialLearned();
      return book.attempt({ allowLearned });
    },
    noted({ addresses = [], connected = '' } = {}) {
      lastAddresses = addresses;
      if (connected) inUse = describeNode(connected, addresses);
      else if (addresses.length) inUse = null;
      noNodeAnswers = !connected && addresses.length > 0;
      book.noteAttempt({ addresses, connected });
      void persist();
      emit();
    },
    gate: () => mayDialLearned(),

    // The surface reports the node an already open session is connected to (a reconnect that the module made itself).
    sessionAt(fp) { if (fp) { inUse = describeNode(fp, lastAddresses); noNodeAnswers = false; emit(); } },

    // ── the check, after the wallet is connected (plan 6.5) ──────────────
    // Opens the light client and does ONE round: a check forward, the list from the chain when it is due, the test
    // of untested nodes. Never throws: what fails is logged and shown as a state.
    afterReady({ fingerprint = '' } = {}) {
      if (fingerprint) controller.sessionAt(fingerprint);
      return controller.check();
    },

    // check({ force }): on opening (afterReady) a check runs only when the newest trusted block is older than 1 hour
    // (plan 6.5); a younger one is not asked again: no update, no list refresh, and the state shown is the light
    // client's own after opening (being checked until it says "ok"; that is no failure, so nothing is retried).
    // `force` (the 24 hours, the retries, "online") always checks.
    check({ maxMs = 90_000, force = false } = {}) {
      if (stopped) return Promise.resolve(controller.status());
      if (running) return running;
      // one use of the light client at a time: a round of the list, or a question of the wallet (withLight)
      running = exclusive(async () => {
        let mine = null;              // the round works on its own reference: a stop() meanwhile never meets a null
        // A store that could not be opened is opened again by openLight() below (controller.start() forgets a failed
        // opening) and the round is planned again on the same schedule as any round that did not end in ok.
        // Every way out of the round (its early returns too) is followed by persist() and scheduleRetry() below.
        const round = async () => {
          mine = await openLight();
          if (stopped) return;
          if (!mine) { settled = false; return; }
          // a reader tab does no round: it shows the stored state, and a round starts when it becomes the holder
          if (mine.status().role !== 'holder') { settled = true; emit(); return; }
          // A block younger than an hour is not asked again, but only when the list was read before: a first start ends
          // with a block that is seconds old and must learn the list at once (refreshedAt is 0 until it was read).
          const age = mine.trustedAgeSeconds?.() ?? null;
          if (!force && age !== null && age < OPENING_CHECK_AFTER_SECONDS && book.refreshedAt > 0) {
            settled = true;
            trustedNow();
            emit();
            return;
          }
          const r = await mine.update({ maxMs });
          if (stopped) return;
          state.checks++;
          recordSaved = r.recordSaved === true;
          trustedNow();
          liveState();
          // a list that was due and could not be read is no finished round: it is tried again like any other
          let listRead = true;
          if (r.state === 'ok') {
            if (book.needsRefresh() && !locked) listRead = await refreshList(mine);
            if (!locked && book.needsTests()) await testSome(mine);
          }
          settled = listRead && mine.status().state === NETWORK_STATE.OK;
          if (r.state !== 'ok') note(`node list: the check ended "${r.reason ?? r.state}" (code ${r.code ?? 'none'}); it is tried again`, r.state !== 'waiting');
          emit();
        };
        try {
          await round();
        } catch (error) {
          if (!stopped) note(`node list: the check failed (${error?.code ?? ''} ${error?.message ?? error})`, true);
          settled = false;
        } finally {
          // the light module is freed in every case, a failed round included (the object stays while a wait is open)
          try { await mine?.release?.(); } catch { /* the object is gone or busy */ }
          running = null;
        }
        await persist();
        scheduleRetry();
        emit();
        return controller.status();
      });
      return running;
    },

    // withLight(use, { maxMs }): runs `use(facade)` with a light client that was moved forward in THIS occasion and frees
    // it afterwards (plan 9.3; package W2). This is the one narrow way the wallet's own questions reach the light client:
    // there is one light client for each wallet and no second one. The facade holds only what a question needs:
    //   newestVerified()      the newest verified height, to be read BEFORE the question is asked
    //   checkCoinsProof(..), checkNameProof(..), checkNamesProof(..)   light.js, a proof carried by the wallet's session
    //   validators()          the key hashes of the validators of the newest trusted block
    //   status()              a snapshot
    // -> { ok: true, value } | { ok: false, reason }. `ok: false` decides nothing: the caller leaves the payment as it was
    // shown and its coins held. The light client was moved forward when update() ended 'ok'; a reader tab (it has no
    // update of its own) uses the newest block of the store while that is not older than the time of 30 blocks, never a
    // node's word. The module is made again when a round freed it, and freed after the question, never while a wait is
    // open (light.js release).
    // `check` says whether the light client is moved forward first (plan 6.5, W2 round 2):
    //   'always'    update() every time (the default)
    //   'if-stale'  update() only when the newest verified block is older than 30 s: the first step of a proof, so that a
    //               payment costs one update and not six
    //   'never'     no update(): the second step of a proof, which fetches the header h + 1 itself; only the module is made
    //               again when a release freed it
    // `tolerate`: states of update() that still count as "moved forward" for this question. The release of held coins by a
    // verified height passes ['update-required']: the chain has newer rules than this wallet knows, but its blocks can still be
    // checked (plan 9.2, row "newer rules").
    withLight(use, { maxMs = 90_000, check = 'always', tolerate = [] } = {}) {
      return exclusive(async () => {
        if (stopped) return { ok: false, reason: 'stopped' };
        let mine = null;
        try {
          mine = await openLight();
          if (!mine) return { ok: false, reason: 'no-store' };
          let forward = false;
          if (mine.status().role === 'holder') {
            const stale = (mine.trustedAgeSeconds?.() ?? Infinity) > 30;
            if (check === 'always' || (check === 'if-stale' && stale)) {
              const r = await mine.update({ maxMs });
              if (stopped) return { ok: false, reason: 'stopped' };
              recordSaved = r.recordSaved === true;
              trustedNow();
              liveState();
              forward = r.state === 'ok' || tolerate.includes(r.state);
              if (!forward && r.state !== 'being-checked') return { ok: false, reason: r.state ?? 'could-not-check' };
            } else {
              const rc = await mine.ensureHolder();
              if (rc) return { ok: false, reason: rc.reason ?? rc.state ?? 'could-not-check' };
            }
          } else {
            // a reader: the module is made again from the stored rows (light.js ensureReader)
            await mine.ensureReader();
            trustedNow();
          }
          // the update of this occasion ended 'ok', or the newest verified block is not older than 30 blocks
          const age = mine.trustedAgeSeconds?.() ?? null;
          if (check !== 'never' && !forward && !(age !== null && age <= FRESH_SECONDS)) return { ok: false, reason: 'being-checked' };
          if (mine.status().locked) return { ok: false, reason: 'locked' };
          const facade = {
            newestVerified: () => mine.newestVerified(),
            checkCoinsProof: args => mine.checkCoinsProof(args),
            checkNameProof: args => mine.checkNameProof(args),
            checkNamesProof: args => mine.checkNamesProof(args),
            validators: () => mine.validators(),
            // the chain's settings, proven with the list refresh; the value in force at a height (a decimal text, null = no row)
            refreshList: options => mine.refreshList(options),
            settingsAt: (param, height) => (mine.module ? mine.module.settingsAt(param, height) : Promise.resolve(null)),
            status: () => mine.status()
          };
          return { ok: true, value: await use(facade) };
        } catch (error) {
          return { ok: false, reason: `${error?.code ?? error?.message ?? 'error'}` };
        } finally {
          // the question may have moved the light client forward: the box shows its newest block
          if (mine && !stopped) { trustedNow(); emit(); }
          try { await mine?.release?.(); } catch { /* the object is gone or busy */ }
        }
      });
    },

    // The list of the day: every 24 hours of use, while the wallet is open (plan 5.1 "Remembering"). The browser's
    // "online" starts a round at once when the last did not end in "ok".
    watch() {
      if (timer !== undefined || stopped) return;
      timer = every(() => { void controller.check({ force: true }); }, REFRESH_SECONDS * 1000);
      if (typeof onlineTarget?.addEventListener === 'function') {
        onlineHandler = () => { if (!stopped && !settled) { clearRetry(); void controller.check({ force: true }); } };
        onlineTarget.addEventListener('online', onlineHandler);
      }
    },

    // ── the view ─────────────────────────────────────────────────────────
    status() {
      liveState();
      // "Node in use" follows the module's own redial: the surface says which node the session is at now
      let fp = '';
      try { fp = serverFingerprint?.() ?? ''; } catch { fp = ''; }
      if (fp && fp !== inUse?.pin) inUse = describeNode(fp, lastAddresses);
      const known = book.knownCount();
      return {
        network, locked, updateRequired, noNodeAnswers,
        inUse: inUse ? { ...inUse } : null,
        known, learned: book.counts().learned,
        trusted: trusted ? { ...trusted } : null,
      };
    },

    // Whether a key hash is a built-in entry node (the update notice and the checks that need an entry node's word).
    isEntry: pin => book.isEntry(pin),

    // The proven price of a gas unit of the last list refresh (BigInt), or null when none is known (plan section 9, row "Gas
    // price"). A build compares the node's price with it; src/nodus/coin-proofs.js provenGasPrice proves the settings again only
    // when the two differ, and keeps what it proved here.
    // Not in the states where plan 9.2 takes the price from an entry node instead (the lock of two signed histories, newer rules,
    // a wrong clock, starting blocks that disagree or are missing): the price kept may come from a history that is now in doubt.
    rememberedPrice() {
      liveState();
      if (locked || updateRequired || [NETWORK_STATE.LOCKED, NETWORK_STATE.UPDATE_REQUIRED, NETWORK_STATE.CLOCK_WRONG, NETWORK_STATE.STARTING_BLOCKS_DISAGREE, NETWORK_STATE.NO_STARTING_BLOCK].includes(network)) return null;
      // too old, or no verified block to measure its age with: proven again
      if (!trusted || trusted.height - book.priceHeight > PRICE_KEEP_BLOCKS) return null;
      return book.price;
    },
    notePrice(value, height) {
      if (!book.notePrice(value, height)) return false;
      void persist();
      return true;
    },

    // A node whose answer a PROOF showed to be false (plan 9, rows "A coin the wallet knew is missing" and 9.1): left out for 7
    // days. A node the wallet came with is never marked; the session leaves it once in an opening, no more: with nothing that keeps it
    // from being drawn again, a fault of our own nodes would send the wallet round and round. -> whether a mark was made.
    markBadNode(pin) {
      if (typeof pin !== 'string' || pin === '') return false;
      if (book.isEntry(pin)) {
        if (!leftEntries.has(pin)) { leftEntries.add(pin); leaveSoon(pin); }
        return false;
      }
      book.markBad([pin]);
      void persist();
      emit();
      // the session is at that node now: the surface leaves it, and the next attempt does not take it
      leaveSoon(pin);
      return true;
    },

    // The node the session is at reports a height or a fee price that does not fit the proven one (plan section 9, those two rows):
    // the surface leaves it. No mark, it may only be behind; a learned one is not taken again in this opening.
    leaveNode(pin) {
      if (typeof pin !== 'string' || pin === '' || serverFingerprint?.() !== pin) return false;
      if (!book.isEntry(pin)) book.skip(pin);
      note('node list: the connected node reports something that does not fit the chain; another one is taken', true);
      // in a turn of its own: the sentence of the refused payment is shown before the surface closes the connection
      leaveSoon(pin);
      return true;
    },

    // Every node a browser can reach that the wallet may dial now: the entry nodes and, unless two signed histories are known,
    // the learned nodes that were tested good (plan 9.1 step 6 sends a payment again to one of them that is a validator).
    webNodes() {
      liveState();
      return [...webEntries.map(e => ({ host: e.host, port: e.port, pin: e.pin })), ...(locked ? [] : book.lightLearned().map(n => ({ host: n.host, port: n.port, pin: n.pin })))];
    },

    // ── Connect's second opinion (plan 6.8) ──────────────────────────────
    // Whether the list of this opening was read, for the first record of a new account: waits for the round that runs (or
    // starts the one that is due), at most `maxMs`. -> { learned, locked }. `learned`: at least one node of the chain is known;
    // without one, or while the two signed histories lock the list, the caller takes nodes of ours at once.
    async listed({ maxMs = 90_000 } = {}) {
      if (stopped) return { learned: false, locked };
      if (!locked && (running || book.refreshedAt === 0)) {
        let timer;
        const limit = new Promise(resolve => { timer = after(resolve, maxMs); });
        try { await Promise.race([controller.check({ maxMs }), limit]); } finally { stopAfter(timer); }
      }
      return { learned: !locked && book.drawable().some(n => !n.entry), locked };
    },
    // One node for the second opinion: { main, skip, chosen } as book.drawNode. Nodes of ours only while the stored lock
    // forbids learned nodes (the lock of case 7) or the book was not read from the device. `ours: true` asks for two of ours
    // at once (the way out). -> a node, or null when there is none.
    async draw({ main = '', skip = [], chosen = [], ours: onlyOurs = false } = {}) {
      if (stopped) return null;
      const learnedOk = !onlyOurs && loadedBook && await mayDialLearned();
      if (!learnedOk) return book.drawOurs({ main, skip: [...skip, ...chosen.map(c => c.pin)], count: 1 })[0] ?? null;
      return book.drawNode({ main, skip, chosen });
    },
    // The way out: up to `count` different nodes of ours.
    ourNodes({ main = '', skip = [], count = 2 } = {}) { return stopped ? [] : book.drawOurs({ main, skip, count }); },

    // ── ending ───────────────────────────────────────────────────────────
    // The wallet locks, is taken over by another tab, or closes: the light client, the Web Lock and the store go.
    async stop() {
      stopped = true;
      if (timer !== undefined) { stopEvery(timer); timer = undefined; }
      if (installed && nodusDialSource() === controller) setNodusDialSource(null);
      installed = false;
      clearRetry();
      if (onlineHandler) { onlineTarget.removeEventListener?.('online', onlineHandler); onlineHandler = null; }
      // the light client is closed FIRST, so the running round ends at once (it works on its own reference and
      // never meets a null); only then is the round awaited and the store closed
      const l = light; light = null; lightOpen = false;
      try { await l?.close(); } catch { /* the lock goes with the page anyway */ }
      try { await running?.catch(() => {}); } catch { /* nothing left to wait for */ }
      try { await starting; } catch { /* a store that opened after the end is closed in start() */ }
      try { store?.close(); } catch { /* idem */ }
      store = null; storeOk = false;
    },

    // The saved wallet is deleted from this device while it stays open (the reverse of becomeSaved): the light client is closed, the
    // attack records go to a memory store, the list goes on in memory, and the store of this site is deleted, also from a session that
    // was never saved. The lock is not lost with the store: a record that cannot be carried leaves this wallet without a light client
    // (nothing is verified, nothing learned is dialled) until it is opened again.
    // Rejects when the store cannot be deleted now (another tab holds it).
    async leaveDevice() {
      wantsDevice = false;
      const release = async () => { const old = light; light = null; lightOpen = false; try { await old?.close(); } catch { /* the lock goes with the page anyway */ } };
      let moved = false;
      if (saved && !stopped) {
        try { await starting; } catch { /* a store that did not open: nothing to carry */ }
        liveState();
        await release();              // ends a round that is running, so that the deletion does not wait for the network
        await exclusive(async () => {
          if (stopped) return;
          await release();
          let memory = null;
          try {
            // a device store that never opened may hold a lock nobody read; a lock that is known (another tab said so, or its record
            // was never written) without a record to carry would not reach the new light client
            if (!store) throw new Error('the device store was not read');
            memory = await D.openLightStore({ chainId: built.chainId, saved: false, buildClearNumber: built.clearNumber });
            const carried = await D.carryAttackRecords(store, memory);
            if (locked && !(carried > 0)) throw new Error('the lock has no record');
          } catch (error) {
            try { memory?.close(); } catch { /* nothing left */ }
            memory = null; noLight = true;
            note(`node list: the lock record could not be kept in memory (${error?.message ?? error}); nothing is checked until the wallet is opened again`, true);
          }
          try { store?.close(); } catch { /* the device store */ }
          store = memory; storeOk = memory !== null; saved = false; role = 'holder'; dirty = true;
          moved = storeOk;
        });
      }
      await D.deleteLightStore({ chainId: built.chainId });
      if (moved && !stopped) void controller.check({ force: true });
    },

    // A wallet that was open without being saved is saved now (plan 6.3): from then on the list and the lock live on
    // the device. The connection is not cut, only the light client is made again on the device store. In this order:
    // the device store is opened, the light client is closed (from then on it writes no attack record that would be
    // missed), its attack records that are not cleared are written to the device store, and only then the memory store
    // is dropped. When a step fails the memory store stays in use and the next round makes a light client on it again.
    async becomeSaved() {
      if (saved || stopped || noLight) return;
      wantsDevice = true;
      try { await starting; } catch { /* a store that did not open: nothing to carry */ }
      // no round and no question of the wallet uses the light client while it is made again
      const moved = await exclusive(async () => {
        if (saved || stopped) return false;
        let device;
        try {
          device = await D.openLightStore({ chainId: built.chainId, saved: true, buildClearNumber: built.clearNumber });
          liveState();
          const old = light; light = null; lightOpen = false;
          try { await old?.close(); } catch { /* the lock goes with the page anyway */ }
          if (store) await D.carryAttackRecords(store, device);
          // the wallet ended meanwhile: stop() closed the memory store, the device store is closed here
          if (stopped) { device.close(); return false; }
        } catch (error) {
          try { device?.close(); } catch { /* nothing left */ }
          note(`node list: the node list could not be moved to the device (${error?.message ?? error})`, true);
          if (!stopped) { settled = false; scheduleRetry(); }
          return false;
        }
        try { store?.close(); } catch { /* the memory store */ }
        store = device; storeOk = true; saved = true; role = 'unknown'; dirty = true;
        try { book.merge(await store.getList(BOOK_LIST)); } catch { /* an unreadable stored list: ours stays */ }
        note('node list: the wallet is saved; the list and the lock live on the device now');
        return true;
      });
      if (moved) await controller.check({ force: true });
    },
  };

  function describeNode(fp, addresses) {
    const entry = built.entries.find(e => e.pin === fp);
    if (entry) return { host: entry.host, origin: 'built-in', pin: fp };
    const a = addresses.find(x => x.pin === fp);
    const n = book.get(fp);
    return { host: a?.host ?? n?.hosts?.[0] ?? 'unknown', origin: 'learned', pin: fp };
  }

  // -> whether the list was read
  async function refreshList(light) {
    const out = await light.refreshList();
    // a newer generation named by an ENTRY node (and not by a learned one alone) is the notice (plan 5.2)
    if (out.newerGeneration?.some(n => n.entry)) { updateRequired = true; note('node list: an entry node names newer rules; the wallet must be updated', true); }
    // a list without any validator is not read in: it would drop every learned validator
    if (out.ok && !(out.validators?.length > 0)) note('node list: the answer holds no validator; the list is not changed', true);
    else if (out.ok) {
      const t = trustedNow();
      if (t) {
        book.ingest({ validators: out.validators ?? [], members: out.members ?? [], addresses: out.addresses ?? [], proofTime: t.time });
        note(`node list: ${book.counts().learned} learned node(s) from the chain`);
      }
    }
    // nodes the check proved wrong are left out for 7 days, silently (the log only says it); after the ingest, so a
    // node that was just read in again is marked too
    if (out.bad?.length) { book.markBad(out.bad); note(`node list: ${out.bad.length} node(s) answered wrongly and are left out for 7 days`); }
    if (out.ok) await rememberPrice(light);
    else note(`node list: the list could not be read (code ${out.last ?? 'none'}); it is tried again`, true);
    return out.ok === true && out.validators?.length > 0;
  }

  // The chain's settings were proven as a whole with the refresh: the price of a gas unit in force at the next block is kept
  // with its height (plan section 9, row "Gas price"; the same value src/nodus/coin-proofs.js provenGasPrice reads).
  async function rememberPrice(mine) {
    try {
      if (typeof mine.newestVerified !== 'function' || typeof mine.module?.settingsAt !== 'function') return;
      const height = mine.newestVerified() + 1;
      const value = await mine.module.settingsAt(GAS_PRICE_PARAM, height);
      controller.notePrice(value === null || value === undefined ? 0n : BigInt(value), height);
    } catch (error) { note(`node list: the price of a gas unit could not be kept (${error?.message ?? error})`); }
  }

  async function testSome(light) {
    // exactly the nodes to be tested (at most 3 in an opening), in the order of untested(): those that announce a
    // browser entry first; what is handed over is what applyTests knows the host of
    const nodes = book.untested().slice(0, ATTEMPT_ADDRESSES);
    if (nodes.length === 0) return;
    const results = await light.testNodes(nodes, { max: ATTEMPT_ADDRESSES });
    book.applyTests(results, nodes);
    if (results.length) note(`node list: ${results.filter(x => x.status === 'good').length} of ${results.length} new node(s) tested good`);
    for (const r of results) if (r.status === 'newer-generation') note('node list: a learned node names newer rules; it is not asked again in this opening');
  }

  return controller;
}
