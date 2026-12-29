// The light client in the browser — package L2 of docs/plans/approved/2026-12-29-
// wallet-node-list.md (6.1 to 6.3, 4.1, 4.4, 5.1, 5.2, 9.2, 9.3, 20). This file
// loads the NODUS light module (crypto/nodus-light-wasm.c, built by
// scripts/build-nodus-light-wasm.sh into ./light-module.js + ./light.wasm), holds
// the Web Lock that makes ONE light client object of a store (cmt_light_client.h
// "one client object per store"), keeps the rows in ./light-store.js, tells the
// other tabs of an attack, frees the module when its work is done but never
// while a witness's wait is open, and gives the wallet the classes of 5.2 and
// 9.2 as values it can show.
//
// NO KEY OF THE WALLET ENTERS THIS FILE OR THE MODULE. The module's sessions use
// a throw-away identity made inside it; nothing here takes a seed or a key.
//
// WHAT THE WALLET CALLS (the list is repeated in the report of the package):
//   new Light(opts), await light.open(), await light.close()
//   light.update({ maxMs })        one check forward (5.1, 6.5); one promise
//   light.refreshList()            the validators, the storage members with
//                                  owners, the settings, the addresses (5.1)
//   light.testNodes(nodes)         the one test of an untested node (5.1 "Trying")
//   light.checkCoinsProof(..), light.checkNameProof(..), light.checkNamesProof(..)   9.1, 9.3
//   light.newestVerified()         read BEFORE a question is asked (9.3)
//   light.mayDialLearned()         the stored lock, read before EVERY dial of a
//                                  learned node, a reconnect included (6.3, O4)
//   light.status()                 a snapshot: state, lock, newest trusted block
//   light.release()                free the module, unless a wait is open
//   readStoredLock(..)             the lock without loading the module (light-store.js)
//
// ONE PROMISE PER OPERATION: a second update(), refreshList(), release() or open()
// while one runs returns the SAME promise; calls into one module instance are
// queued (Asyncify allows one suspended call), instances run side by side.
//
// THE DEVICE CLOCK is read in ONE place (#now) and handed to the module in every
// call that needs it; the module reads none.

import { openLightStore, readStoredLock, LightStoreError } from './light-store.js';

// ── the codes of the module: nodus-light-wasm.c, pinned by test/nodus-light-codes.test.js

export const R = Object.freeze({
  OK: 0, ARG: -1, NO_ANSWER: -2, BUSY: -3, FAULT: -4, BAD_NODE: -5, PUBLIC: -6, KEY: -7,
  NEWER_GEN: -8, BEHIND: -9, TOO_OLD: -10, AHEAD: -11, NOT_ENOUGH: -12, WAIT_OPEN: -13,
  REFUSED: -14, DISAGREE: -15, EMPTY: -16, NO_HEADER: -17, UNSUPPORTED: -18, UNUSABLE: -19, STORE: -20,
  LOCK_UNSAVED: -21, ATTACK: -22, DIVERGE: -23, OLDER_GEN: -24,
});
export const S = Object.freeze({
  NO_CLIENT: -1, SAME: 0, ADVANCED: 1, BEHIND: 2, ATTACK: 3, LOCKED: 4, DIVERGE: 5,
  HELD_BACK: 6, NO_TIP: 7, EXPIRED: 8, CLOCK: 9, FAILED: 10, FAULT: 11, NO_ANSWER: 12, STORE: 13,
});
export const RES = Object.freeze({
  CODE: 0, ERR_CODE: 1, ERR_REASON: 2, VERIFY_CODE: 3, PROVIDER_CODE: 4, PRIMARY: 5, WITNESS: 6,
  ALT: 7, ASKED: 8, TRUSTED: 9, TIP: 10, ADVANCED: 11, LOCKED: 12, WAIT_OPEN: 13,
  TRUSTED_TIME: 14, NODE_TIP: 15, NODE_GEN: 16, BLOCK_TIME: 17, PROOF_H: 18, WHY: 19,
  WITNESS_TOTAL: 20, RECORD_SAVED: 21,
});
export const CLEAR = Object.freeze({ DONE: 0, NOTHING: 1, STAYS: 2 });

// ── the classes the wallet can show (5.2, 9.2) ─────────────────────────────

// The class of one proof check (nodus_state_check.h). Nobody is marked for
// anything but BAD_NODE (5.2); a class other than RIGHT means NOTHING of the
// answer may be used.
export const PROOF_CLASS = Object.freeze({
  RIGHT: 'RIGHT',
  BAD_NODE: 'BAD_NODE',
  UNKNOWN_GENERATION: 'UNKNOWN_GENERATION',
  TOO_OLD: 'TOO_OLD',
  NOT_READABLE: 'NOT_READABLE',
  ASK_AGAIN: 'ASK_AGAIN',
  CALLER: 'CALLER',
  NO_HEADER: 'NO_HEADER',          // the header h + 1 is not verified yet: about three blocks (6.5)
});
const PROOF_CLASS_BY_CODE = ['RIGHT', 'BAD_NODE', 'UNKNOWN_GENERATION', 'TOO_OLD', 'NOT_READABLE', 'ASK_AGAIN', 'CALLER'];
export const COIN_STATE = Object.freeze({ 1: 'PRESENT', 2: 'DIFFERENT', 3: 'GONE', 4: 'ABSENT_NOT_AFTER', 5: 'ABSENT_NEVER_SEEN' });
export const NAME_STATE = Object.freeze({ 1: 'OWNED', 2: 'OTHER', 3: 'FREE' });

// What the wallet shows about the network (4.1 cases, 9.2).
export const NETWORK_STATE = Object.freeze({
  CLOSED: 'closed',
  OK: 'ok',
  BEING_CHECKED: 'being-checked',                      // a witness's wait is open, or a proof's header is not verified yet
  NO_STARTING_BLOCK: 'no-starting-block',              // case 5: nothing to start from; sending waits
  STARTING_BLOCKS_DISAGREE: 'starting-blocks-disagree',// case 6
  LOCKED: 'locked',                                    // case 7: two signed histories
  CLOCK_WRONG: 'clock-wrong',                          // the device's clock is 10 s or more behind a block
  COULD_NOT_CHECK: 'could-not-check',                  // "The network could not be checked right now" (5.1)
  UPDATE_REQUIRED: 'update-required',                  // a node names a newer rule-set generation (5.2)
});

export class LightError extends Error {
  constructor(message, code) { super(message); this.name = 'LightError'; this.code = code; }
}

// ── numbers of the plan ─────────────────────────────────────────────────────

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const WITNESS_WAIT_MS = 31_000;               // 2 x drift + lag = 30 s (cmt_light_client.h D21) and a second
const UPDATE_DEFAULT_MS = 120_000;
const PROOF_BYTES = 64;
const COIN_BYTES = 348;                        // nodus-light-wasm.c NL_COIN_BYTES
const LIST_REC = 136, SET_REC = 40, ADDR_REC = 96;
const ROOT_BELOW_TIP = 2;                      // D9, K25-12
const MAX_TESTS_PER_OPENING = 3;               // 5.1 "Trying"
const MAX_ADDR_QUERY = 64;                     // NODUS_DNAC_NODE_ADDRS_MAX_FPS
const OPEN_ATTEMPTS = 6;                       // sessions tried to find a working order
const MAX_SESSIONS = 12;                       // nodus-light-wasm.c NL_MAX_SESS (test/nodus-light-codes.test.js pins it)
export const MODULE_MAX_SESSIONS = MAX_SESSIONS;
const MAX_LEARNED = 2;                         // learned nodes of one opening (5.1)
const LIST_WAIT_MS = 75_000;                   // the longest gap of two blocks is 60 s on a chain with no payments
const LIST_POLL_MS = 5_000;

// A node proves its newest height h, and that state stands in the header of block h + 1, which is not made yet: on a quiet
// chain it comes up to a minute later. Waits for it by the heights the OTHER nodes name.
//   tips()  -> the newest heights named by them, [] when none answers
// -> { state, waited }: 'made'; 'ahead' (h is more than one block above what the others name: not a height to wait for);
//    'not-yet' (waitMs is used up)
export async function nextBlockMade({ height, tips, sleep, waitMs, pollMs = LIST_POLL_MS }) {
  for (let waited = 0; ; waited += pollMs) {
    const named = await tips();
    const top = Math.max(0, ...named);
    if (top > height) return { state: 'made', waited };
    if (named.length > 0 && height > top + 1) return { state: 'ahead', waited };
    if (waited + pollMs > waitMs) return { state: 'not-yet', waited };
    await sleep(pollMs);
  }
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function bytesToHex(bytes) { return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(''); }
function group16(host) { return host.split('.').slice(0, 2).join('.'); }
function pairKey(a, b) { return a < b ? `${a},${b}` : `${b},${a}`; }
function cString(text) { const t = new TextEncoder().encode(text); const out = new Uint8Array(t.length + 1); out.set(t); return out; }

// the browser's secure source, as the module draws its own
function defaultRandomInt(n) {
  const buf = new Uint32Array(1);
  const limit = Math.floor(0x1_0000_0000 / n) * n;
  do { globalThis.crypto.getRandomValues(buf); } while (buf[0] >= limit);
  return buf[0] % n;
}
function shuffled(list, randomInt) {
  const a = [...list];
  for (let i = a.length - 1; i > 0; i--) { const j = randomInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; }
  return a;
}

function deferred() {
  let resolve; let reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

// ── one module instance ─────────────────────────────────────────────────────

// EVERY method below is ONE slot of ONE queue. Asyncify allows one suspended
// call, and a call into the module while another sleeps is not safe, not even
// one that would not sleep itself. The module also answers through shared
// slots (nl_res fields, the io buffer, the list and address buffers): a method
// therefore makes its call AND reads everything it answers — the result fields,
// the io bytes, the memory behind a pointer — inside the SAME slot, with plain
// synchronous calls, before the next queued call can overwrite them. The
// buffers it hands to the module (the root hash in io, a name, a coin blob) are
// written in that slot too. No method waits for another queued call (no
// nested queue, so no deadlock).
export class LightInstance {
  #m; #tail = Promise.resolve(); #closed = false; #abandoned = false; #pending = new Set();
  constructor(mod) { this.#m = mod; }
  get closed() { return this.#closed; }

  // abandon(): the light client is closed and does not wait for this module. In this order: the store bridge is cut
  // (every later write of the module is refused, so no second client of the store can exist in effect), the callers
  // that wait for a slot get the error 'closed', new slots are refused, and nothing is called into the module any
  // more (it may be suspended in a network call; it ends by itself when its time limits run out).
  abandon() {
    if (this.#abandoned) return;
    this.#abandoned = true; this.#closed = true;
    const refused = () => Promise.reject(new LightError('The light store was closed.', 'closed'));
    this.#m.nlStore = { putBlock: refused, deleteBlocks: refused, putRecord: refused, clearRecords: refused };
    for (const reject of [...this.#pending]) reject(new LightError('The light module was closed.', 'closed'));
    this.#pending.clear();
  }

  // slot(fn): run fn(x) alone. x.c(name, types, args) is a synchronous call,
  // x.a(...) one that may suspend (awaited), x.put(bytes) a copy into the
  // module (freed when the slot ends), x.write(ptr, bytes) a copy into a
  // buffer the module owns, x.read(ptr, n) a copy out, x.res(k) the
  // result field k, x.io() the address of the io buffer.
  slot(fn) {
    if (this.#abandoned) return Promise.reject(new LightError('The light module was closed.', 'closed'));
    if (this.#closed) return Promise.reject(new LightError('The light module was released.', 'released'));
    const m = this.#m;
    // an abandoned module is never called again, also not by a slot that was queued before and starts now
    const alive = () => { if (this.#abandoned) throw new LightError('The light module was closed.', 'closed'); };
    const run = async () => {
      alive();
      const owned = [];
      const x = {
        c: (name, types, args = []) => { alive(); return m.ccall(name, 'number', types, args); },
        a: (name, types, args = []) => { alive(); return m.ccall(name, 'number', types, args, { async: true }); },
        put: bytes => {
          alive();
          const ptr = m.ccall('malloc', 'number', ['number'], [Math.max(1, bytes.length)]);
          if (!ptr) throw new LightError('The light module is out of memory.', 'memory');
          owned.push(ptr);
          m.HEAPU8.set(bytes, ptr);
          return ptr;
        },
        read: (ptr, n) => { alive(); return new Uint8Array(m.HEAPU8.buffer, ptr, n).slice(); },
        write: (ptr, bytes) => { alive(); m.HEAPU8.set(bytes, ptr); },
        res: k => { alive(); return m.ccall('nl_res', 'number', ['number'], [k]); },
        resAll: () => { alive(); const o = {}; for (const [name, k] of Object.entries(RES)) o[name] = m.ccall('nl_res', 'number', ['number'], [k]); return o; },
        io: () => { alive(); return m.ccall('nl_io', 'number', [], []); },
      };
      try {
        return await fn(x);
      } finally {
        if (!this.#abandoned) for (const p of owned) m.ccall('free', 'number', ['number'], [p]);
      }
    };
    const p = this.#tail.then(run, run);
    this.#tail = p.then(() => {}, () => {});
    // a waiting caller is let go with 'closed' the moment the module is abandoned, whatever the module still does
    return new Promise((resolve, reject) => {
      this.#pending.add(reject);
      p.then(v => { this.#pending.delete(reject); resolve(v); }, e => { this.#pending.delete(reject); reject(e); });
    });
  }

  setBridge(name, value) { if (!this.#abandoned) this.#m[name] = value; }

  stat(k) { return this.slot(x => x.c('nl_stat', ['number'], [k])); }
  res(k) { return this.slot(x => x.res(k)); }

  setChain(bytes) { return this.slot(x => x.c('nl_set_chain', ['number', 'number'], [x.put(bytes), bytes.length])); }
  setOption(id, value) { return this.slot(x => x.c('nl_set_option', ['number', 'number'], [id, value])); }
  setReadonly(on) { return this.slot(x => x.c('nl_set_readonly', ['number'], [on ? 1 : 0])); }

  // sessions
  addSession({ host, port, pin, entry }) {
    return this.slot(x => x.c('nl_add_session', ['number', 'number', 'number', 'number'], [x.put(cString(host)), port, x.put(pin), entry ? 1 : 0]));
  }
  addScripted({ pin, entry }) { return this.slot(x => x.c('nl_add_scripted', ['number', 'number'], [x.put(pin), entry ? 1 : 0])); }
  script(i, what, value) { return this.slot(x => x.c('nl_script', ['number', 'number', 'number'], [i, what, value])); }
  sessOpen(i) { return this.slot(x => x.a('nl_sess_open', ['number'], [i])); }
  sessClose(i) { return this.slot(x => x.c('nl_sess_close', ['number'], [i])); }
  sessCloseAll() { return this.slot(x => x.c('nl_sess_close_all', [], [])); }
  sessInfo(i, k) { return this.slot(x => x.c('nl_sess_info', ['number', 'number'], [i, k])); }
  sessFp(i) {
    return this.slot(x => {
      const out = x.put(new Uint8Array(64));
      return x.c('nl_sess_fp', ['number', 'number'], [i, out]) === 0 ? x.read(out, 64) : null;
    });
  }
  testNode(i, verifiedHeight) {
    return this.slot(async x => {
      const code = await x.a('nl_test_node', ['number', 'number'], [i, verifiedHeight]);
      return { code, tip: x.res(RES.NODE_TIP), generation: x.res(RES.NODE_GEN) };
    });
  }

  // the root
  rootMode(now, noAuto = false) {
    return this.slot(x => {
      const mode = x.c('nl_root_mode', ['number', 'number', 'number'], [now.seconds, now.nanos, noAuto ? 1 : 0]);
      return { mode, why: x.res(RES.ERR_CODE) };
    }).then(r => r.mode);
  }
  probeTip(i) {
    return this.slot(async x => {
      const code = await x.a('nl_probe_tip', ['number'], [i]);
      return { code, tip: x.res(RES.TIP) };
    });
  }
  probeBlock(i, height, now) {
    return this.slot(async x => {
      const code = await x.a('nl_probe_block', ['number', 'number', 'number', 'number'], [i, height, now.seconds, now.nanos]);
      // a block that decoded at the height asked comes with its hash and its
      // node's key hash also when it fails the time rule: "all must agree"
      // (K25-12) is compared BEFORE the time is looked at
      if (code !== R.OK && code !== R.TOO_OLD && code !== R.AHEAD) return { code };
      const io = x.io();
      return { code, hash: x.read(io, 64), id: x.read(io + 64, 64), time: x.res(RES.BLOCK_TIME) };
    });
  }
  tallyReset() { return this.slot(x => x.c('nl_tally_reset', [], [])); }
  tallyAdd(id, hash) { return this.slot(x => x.c('nl_tally_add', ['number', 'number'], [x.put(id), x.put(hash)])); }
  tallyTake(min) {
    return this.slot(x => {
      const code = x.c('nl_tally_take', ['number'], [min]);
      if (code < 0) return { code };
      return { code, count: code, hash: x.read(x.io(), 64) };
    });
  }

  // the client: the root hash goes into io in the SAME slot, right before the call
  clientOpen(mode, height, order, now, rootHash = null) {
    return this.slot(x => {
      if (rootHash) x.write(x.io(), rootHash);
      return x.a('nl_client_open', ['number', 'number', 'number', 'number', 'number', 'number'],
        [mode, height, x.put(Uint8Array.from(order)), order.length, now.seconds, now.nanos]);
    });
  }
  clientFree(force = false) { return this.slot(x => x.c('nl_client_free', ['number'], [force ? 1 : 0])); }
  trusted() {
    return this.slot(x => {
      if (x.c('nl_trusted', [], []) !== 0) return null;
      return { height: x.res(RES.TRUSTED), time: x.res(RES.TRUSTED_TIME), hash: x.read(x.io(), 64) };
    });
  }
  valsetPins() {
    const max = 128;
    return this.slot(x => {
      const ptr = x.put(new Uint8Array(max * 64));
      const n = x.c('nl_valset_pins', ['number', 'number'], [ptr, max]);
      if (n < 0) return null;
      const pins = [];
      for (let i = 0; i < n; i++) pins.push(bytesToHex(x.read(ptr + i * 64, 64)));
      return pins;
    });
  }
  tryClear(build, stored, examined) { return this.slot(x => x.a('nl_try_clear', ['number', 'number', 'number'], [build, stored, examined])); }
  step(now) {
    return this.slot(async x => {
      const code = await x.a('nl_step', ['number', 'number'], [now.seconds, now.nanos]);
      return { code, res: x.resAll() };
    });
  }

  // the store's copy (the page's rows are the truth)
  storeBegin() { return this.slot(x => x.c('nl_store_begin', [], [])); }
  storeBlock(height, bytes) { return this.slot(x => x.c('nl_store_block', ['number', 'number', 'number'], [height, x.put(bytes), bytes.length])); }
  storeRecord(seq, cleared, bytes) { return this.slot(x => x.c('nl_store_record', ['number', 'number', 'number', 'number'], [seq, cleared ? 1 : 0, x.put(bytes), bytes.length])); }
  storeInfo(k) { return this.slot(x => x.c('nl_store_info', ['number'], [k])); }
  storedBlockTime() { return this.slot(x => x.c('nl_stored_block_time', [], [])); }

  // proofs: the proof the module holds between proofRead and proofFree is
  // protected by Light's #serial; every answer is read in its own slot
  proofRead(raw, nKeys, nodeGeneration) {
    return this.slot(x => {
      const cls = x.c('nl_proof_read', ['number', 'number', 'number', 'number'], [x.put(raw), raw.length, nKeys, nodeGeneration]);
      return { cls, why: x.res(RES.WHY), height: x.res(RES.PROOF_H) };
    });
  }
  proofFree() { return this.slot(x => x.c('nl_proof_free', [], [])); }
  proofVerify(leg, keys, newestVerified, now) {
    const lens = Uint32Array.from(keys.map(k => k.length));
    const blob = new Uint8Array(keys.reduce((a, k) => a + k.length, 0));
    let off = 0;
    for (const k of keys) { blob.set(k, off); off += k.length; }
    return this.slot(async x => {
      const cls = await x.a('nl_proof_verify', ['number', 'number', 'number', 'number', 'number', 'number', 'number'],
        [leg, x.put(blob), x.put(new Uint8Array(lens.buffer)), keys.length, newestVerified, now.seconds, now.nanos]);
      return { cls, why: x.res(RES.WHY), pair: [x.res(RES.PRIMARY), x.res(RES.WITNESS)] };
    });
  }
  proofCoins(blob, n) {
    return this.slot(x => {
      const sp = x.put(new Uint8Array(n));
      const cls = x.c('nl_proof_coins', ['number', 'number', 'number'], [x.put(blob), n, sp]);
      return { cls, states: cls === 0 ? Array.from(x.read(sp, n)) : null, why: x.res(RES.WHY) };
    });
  }
  proofName(index, name, ownerHex, registeredHeight) {
    return this.slot(x => {
      const cls = x.c('nl_proof_name', ['number', 'number', 'number', 'number'],
        [index, x.put(cString(name)), x.put(cString(ownerHex)), registeredHeight]);
      // the state and the reason are read here, in the slot of the call that wrote them
      return { cls, state: cls === 0 ? x.res(RES.CODE) : null, why: x.res(RES.WHY) };
    });
  }

  // the list refresh: the lists are read from the module's buffers in the same slot
  refreshList(i, newestVerified, now) {
    return this.slot(async x => {
      const code = await x.a('nl_refresh_list', ['number', 'number', 'number', 'number'], [i, newestVerified, now.seconds, now.nanos]);
      if (code !== R.OK) return { code, why: x.res(RES.WHY), cls: x.res(RES.CODE), height: x.res(RES.PROOF_H), pair: [x.res(RES.PRIMARY), x.res(RES.WITNESS)] };
      const nMembers = x.c('nl_list_count', [], []);
      const lp = x.c('nl_list_ptr', [], []);
      const members = [];
      for (let k = 0; k < nMembers; k++) {
        const rec = x.read(lp + k * LIST_REC, LIST_REC);
        const owner = rec.slice(64, 128);
        members.push({
          fp: bytesToHex(rec.slice(0, 64)),
          owner: owner.some(b => b !== 0) ? bytesToHex(owner) : null,
          failStreak: new DataView(rec.buffer).getUint32(128, true),
          registry: rec[132],            // 1 not registered, 2 proven, 3 the row was left out
        });
      }
      const nSet = x.c('nl_settings_count', [], []);
      const sp = x.c('nl_settings_ptr', [], []);
      const settings = [];
      for (let k = 0; k < nSet; k++) {
        const dv = new DataView(x.read(sp + k * SET_REC, SET_REC).buffer);
        settings.push({
          param: Number(dv.getBigUint64(0, true)), newValue: dv.getBigUint64(8, true).toString(),
          effective: Number(dv.getBigUint64(16, true)), commit: Number(dv.getBigUint64(24, true)),
          nonce: dv.getBigUint64(32, true).toString(),
        });
      }
      return { code, members, settings, height: x.c('nl_list_info', ['number'], [0]), epoch: x.c('nl_list_info', ['number'], [1]) };
    });
  }
  // forgets an answer that waits for its next block (NO_HEADER keeps it in the module)
  refreshDrop() { return this.slot(x => x.c('nl_refresh_drop', [], [])); }
  settingsAt(param, height) {
    return this.slot(x => {
      if (!x.c('nl_settings_at', ['number', 'number'], [param, height])) return null;
      return new DataView(x.read(x.io(), 8).buffer).getBigUint64(0, true).toString();
    });
  }
  nodeAddrs(i, fps) {
    const blob = new Uint8Array(fps.length * 64);
    fps.forEach((fp, k) => blob.set(fp, k * 64));
    return this.slot(async x => {
      const code = await x.a('nl_node_addrs', ['number', 'number', 'number'], [i, x.put(blob), fps.length]);
      if (code < 0) return { code };
      const ptr = x.c('nl_addrs_ptr', [], []);
      const rows = [];
      for (let k = 0; k < code; k++) {
        const rec = x.read(ptr + k * ADDR_REC, ADDR_REC);
        const text = new TextDecoder().decode(rec.slice(64, 88)).replace(/\0.*$/s, '');
        rows.push({ fp: bytesToHex(rec.slice(0, 64)), addr: text, web: rec[88] === 1 });
      }
      return { code, rows };
    });
  }

  reset() { return this.slot(x => x.c('nl_reset', [], [])); }
  // Drop the instance: its memory goes with the last reference to it.
  async drop() {
    if (this.#closed) return;
    await this.reset().catch(() => {});
    this.#closed = true;
  }
}

// ── the light client of one chain in one tab ────────────────────────────────

export class Light {
  #opts; #chainHex; #chainBytes; #moduleChain;
  #role = 'closed';                         // 'closed' | 'holder' | 'reader'
  #state = NETWORK_STATE.CLOSED;
  #store = null; #loaded = null;
  #main = null;                             // the instance that holds the client object
  #nodes = [];                              // main's sessions: [{ index, label, host, port, pinHex, entry, group }]
  #order = [];                              // session indices of the client's providers, primary first
  #down = new Set();                        // session indices that failed to open in this opening
  #pairs = new Set();                       // (primary, witness) pairs not to be used together again (D8)
  #locked = false;
  #lastRes = null;
  #trusted = null;                          // { height, time, hash }
  #lastList = null;
  #lockRelease = null; #lockHeld = false; #lockWaiting = null;
  #channel = null; #instances = new Set(); #factory = null; #compiled = null;
  #inflight = new Map();
  #proofTail = Promise.resolve();
  #lockAbort = null;
  #closed = false;
  #needRebuild = false;
  #counters = { instances: 0 };
  #testsMade = 0;                           // untested nodes tested in this opening (5.1: at most 3)
  #bridgeCut = false;                       // close() cut the module's store bridge: no write reaches the store
  #callOff = (() => { const d = deferred(); d.promise.catch(() => {}); return d; })();   // close() calls off a waiting sleep

  constructor(opts) {
    const o = opts ?? {};
    if (typeof o.chainId !== 'string' || !HEX64.test(o.chainId)) throw new LightError('chainId is 64 lowercase hex characters.', 'bad-options');
    if (!Array.isArray(o.entries) || o.entries.length < 2) throw new LightError('At least two entry nodes are needed (K25-12 asks two nodes to agree).', 'bad-options');
    // every entry node gets a session and up to MAX_LEARNED learned ones are added: more
    // would be lost without a word, so the constructor says so
    if (o.entries.length > MAX_SESSIONS - MAX_LEARNED) throw new LightError(`At most ${MAX_SESSIONS - MAX_LEARNED} entry nodes fit in one module with ${MAX_LEARNED} learned ones.`, 'bad-options');
    for (const e of o.entries) {
      if (!e || typeof e.host !== 'string' || !Number.isInteger(e.port) || typeof e.pin !== 'string' || !HEX128.test(e.pin)) throw new LightError('An entry node is { host, port, pin: 128 hex }.', 'bad-options');
    }
    if (!o.build || !Number.isSafeInteger(o.build.clearNumber) || !Number.isSafeInteger(o.build.examinedHeight)) throw new LightError('build is { clearNumber, examinedHeight } (the built-in file, plan 4.4).', 'bad-options');
    if (typeof o.saved !== 'boolean') throw new LightError('Say whether the wallet is saved on this device.', 'bad-options');
    this.#opts = o;
    this.#chainHex = o.chainId;
    this.#chainBytes = hexToBytes(o.chainId);
    this.#moduleChain = o.moduleChain ?? this.#chainBytes;
  }

  // ── small helpers ────────────────────────────────────────────────────────
  // THE ONE PLACE the device's clock is read.
  #now() {
    const ms = (this.#opts.clock ?? Date.now)();
    return { seconds: Math.floor(ms / 1000), nanos: (ms % 1000) * 1_000_000 };
  }
  #random(n) { return (this.#opts.randomInt ?? defaultRandomInt)(n); }
  // a sleep (the 31 s of a witness's wait) that close() calls off at once
  #sleep(ms) {
    if (this.#opts.sleep) return Promise.race([this.#opts.sleep(ms), this.#callOff.promise]);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(resolve, ms);
      this.#callOff.promise.catch(error => { clearTimeout(timer); reject(error); });
    });
  }
  #log(event, fields = {}) { if (this.#opts.log) this.#opts.log({ event, ...fields }); }
  #once(key, fn) {
    const running = this.#inflight.get(key);
    if (running) return running;
    const p = (async () => { try { return await fn(); } finally { this.#inflight.delete(key); } })();
    this.#inflight.set(key, p);
    return p;
  }
  // The module holds ONE proof at a time (nl_proof_read .. nl_proof_free): two
  // checks never interleave, they run one after the other.
  #serial(fn) {
    const p = this.#proofTail.then(fn, fn);
    this.#proofTail = p.then(() => {}, () => {});
    return p;
  }
  #locksApi() { return this.#opts.locks ?? globalThis.navigator?.locks; }
  #channelName() { return `nodus.light.${this.#chainHex}`; }
  #lockName() { return `nodus.light.${this.#chainHex}`; }
  #need(role) {
    if (this.#closed || this.#role === 'closed') throw new LightError('The light client is not open.', 'not-open');
    if (role && this.#role !== role) throw new LightError(`This tab does not hold the light client's lock (${this.#role}).`, 'not-holder');
  }

  // ── loading ──────────────────────────────────────────────────────────────

  async #moduleFactory() {
    if (this.#factory) return this.#factory;
    this.#factory = this.#opts.moduleFactory ?? (await import('./light-module.js')).default;
    if (this.#opts.wasmBytes) this.#compiled = await WebAssembly.compile(this.#opts.wasmBytes);
    return this.#factory;
  }

  async #newInstance(role) {
    const factory = await this.#moduleFactory();
    const arg = {};
    if (this.#compiled) {
      arg.instantiateWasm = (imports, ok) => {
        WebAssembly.instantiate(this.#compiled, imports).then(inst => ok(inst, this.#compiled));
        return {};
      };
    }
    this.#alive();
    const mod = await factory(arg);
    const inst = new LightInstance(mod);
    this.#instances.add(inst);
    this.#counters.instances++;
    // close() ran while the module was being made: nothing of it may stay
    if (this.#closed) { await inst.drop().catch(() => {}); this.#instances.delete(inst); this.#alive(); }
    const rc = await inst.setChain(this.#moduleChain);
    if (rc !== 0) throw new LightError('The light module refused the chain id.', 'module');
    if (this.#opts.onInstance) await this.#opts.onInstance(inst, { role });
    this.#alive();
    return inst;
  }

  // close() may come at any moment, also between two awaits of open() (the
  // holder's sessions, a first start, a promotion): every step that went on
  // after it would dial nodes and hold a store and a lock for nobody. Each
  // await of those paths is followed by this check; open() then closes what it
  // had opened and rejects with the code 'closed'.
  #alive() {
    if (this.#closed) throw new LightError('The light client was closed.', 'closed');
  }

  // The store as the module sees it: every write is awaited by the module and
  // changes ITS copy only after this resolves (nodus-light-wasm.c st_durable).
  #bridge() {
    const store = () => {
      const s = this.#store;
      if (this.#bridgeCut || !s) throw new LightError('The light store is closed.', 'not-open');
      return s;
    };
    const w = this.#opts.storeWrapper ?? (s => s);
    return {
      putBlock: (h, b) => w(store()).putBlock(h, b),
      deleteBlocks: hs => w(store()).deleteBlocks(hs),
      putRecord: (seq, b) => w(store()).putRecord(seq, b),
      clearRecords: n => w(store()).clearRecords(n),
    };
  }

  async #loadRows(inst) {
    const rows = this.#loaded;
    await inst.storeBegin();
    for (const b of rows.blocks) {
      const rc = await inst.storeBlock(b.height, b.bytes);
      if (rc !== 0) throw new LightError(`A stored block could not be loaded (${rc}).`, 'store');
    }
    for (const r of rows.records) {
      const rc = await inst.storeRecord(r.seq, r.cleared, r.bytes);
      if (rc !== 0) throw new LightError(`A stored record could not be loaded (${rc}).`, 'store');
    }
  }

  // ── the Web Lock (6.3) ───────────────────────────────────────────────────

  #acquire({ ifAvailable }) {
    const locks = this.#locksApi();
    if (!locks) throw new LightError('This browser cannot keep one light client per store. Use a browser with Web Locks support.', 'no-web-locks');
    return new Promise(resolve => {
      const held = deferred();
      this.#lockRelease = () => held.resolve();
      // a request that waits can be called off (close()); one that does not
      // wait cannot carry a signal (the Web Locks API refuses both together)
      if (!ifAvailable) this.#lockAbort = new AbortController();
      const options = ifAvailable ? { ifAvailable: true } : { signal: this.#lockAbort.signal };
      const p = locks.request(this.#lockName(), options, lock => {
        if (!lock) { resolve(false); return undefined; }
        this.#lockHeld = true;
        resolve(true);
        return held.promise;               // held until close()
      });
      p.catch(() => resolve(false));
    });
  }

  // ── open / close ─────────────────────────────────────────────────────────

  open() {
    return this.#once('open', async () => {
      if (this.#role !== 'closed') return this.status();
      this.#alive();
      this.#testsMade = 0;                   // 5.1: at most 3 untested nodes per OPENING
      try {
        // A wallet that is not saved has its own rows in memory and shares no
        // store with another tab: it takes no Web Lock (and is never a reader
        // with an empty store). Only the attack message still reaches the others.
        const holder = this.#opts.saved ? await this.#acquire({ ifAvailable: true }) : true;
        this.#role = holder ? 'holder' : 'reader';
        this.#alive();
        // opts.store: a store the caller opened (tests restart a client over the
        // same rows); the caller closes it, close() does not
        this.#store = this.#opts.store ?? await openLightStore({
          chainId: this.#chainHex, saved: this.#opts.saved, buildClearNumber: this.#opts.build.clearNumber,
          indexedDB: this.#opts.indexedDB ?? globalThis.indexedDB,
        });
        this.#alive();
        this.#loaded = await this.#store.load();
        this.#alive();
        this.#trusted = this.#loaded.summary ?? null;
        this.#openChannel();
        const lock = await this.#store.readLock();
        this.#alive();
        // a lock heard on the channel before this read stays (known || stored), also when open() runs again after a
        // failure: only a clear, or the message "cleared", lifts it
        this.#locked = this.#locked || lock.uncleared > 0;
        this.#state = this.#locked ? NETWORK_STATE.LOCKED : NETWORK_STATE.BEING_CHECKED;
        if (this.#role === 'holder') await this.#openHolder();
        else await this.#openReader();
        this.#alive();
        return this.status();
      } catch (error) {
        // closed while opening: close what the steps since then opened
        if (this.#closed) { await this.#teardown(); throw new LightError('The light client was closed while it was opening.', 'closed'); }
        // a failed open gives everything back (instances, channel, store unless
        // the caller's, Web Lock, role) so that open() can be called again; what
        // it learned about a lock stays in status().locked
        await this.#teardown().catch(() => {});
        this.#lockWaiting = null;
        throw error;
      }
    });
  }

  // The other tabs. A message is a hint to look at the store; the stored lock
  // itself is read again before every dial (mayDialLearned).
  #openChannel() {
    const BC = this.#opts.BroadcastChannel ?? globalThis.BroadcastChannel;
    if (!BC || this.#channel) return;
    this.#channel = new BC(this.#channelName());
    this.#channel.onmessage = ev => { this.#onMessage(ev.data).catch(error => this.#log('channel-error', { message: String(error?.message ?? error) })); };
  }
  #post(message) { try { this.#channel?.postMessage(message); } catch { /* a closed channel: nobody to tell */ } }

  async #onMessage(m) {
    if (!m || this.#closed) return;
    if (m.type === 'locked') {
      // an attack was found in another tab: close the learned sessions NOW
      this.#locked = true;
      this.#state = NETWORK_STATE.LOCKED;
      await this.#closeLearned();
      this.#log('locked-by-tab');
      this.#opts.onLocked?.({ from: 'tab' });
    } else if (m.type === 'advanced' || m.type === 'cleared') {
      // only a reader reloads; the holder cleared it itself
      if (this.#role === 'reader') await this.#reloadReader({ sticky: m.type !== 'cleared' });
    }
  }

  async #closeLearned() {
    if (!this.#main || this.#main.closed) return;
    for (const n of this.#nodes) if (!n.entry) await this.#main.sessClose(n.index).catch(() => {});
  }

  // close() ends at once and does not wait for the module. In this order: the store bridge is cut (a write that the
  // module still makes does not reach the store), the module instances are abandoned (waiting callers get 'closed',
  // new slots are refused), the sleep of a waiting witness is called off; then the Web Lock, the channel and the
  // store are released. The abandoned module ends by itself when its time limits run out. Its web sockets cannot be
  // reached: the glue opens them through the global WebSocket and exports no SOCKFS (build script, EXPORTED_RUNTIME_METHODS).
  close() {
    if (!this.#closed) {
      this.#closed = true;
      this.#bridgeCut = true;
      for (const inst of this.#instances) inst.abandon();
      this.#callOff.reject(new LightError('The light client was closed.', 'closed'));
    }
    return this.#once('close', () => this.#teardown());
  }

  // Everything this object holds: the module instances, the channel, the store
  // (unless the caller opened it) and the Web Lock. Safe to run twice.
  async #teardown() {
    for (const inst of [...this.#instances]) await inst.drop().catch(() => {});
    this.#instances.clear();
    this.#main = null; this.#order = [];
    this.#channel?.close(); this.#channel = null;
    if (!this.#opts.store) this.#store?.close();
    this.#store = null;
    this.#lockAbort?.abort(); this.#lockAbort = null;
    this.#lockRelease?.(); this.#lockRelease = null; this.#lockHeld = false;
    this.#role = 'closed';
    this.#state = NETWORK_STATE.CLOSED;
  }

  // ── holder: the sessions, the clear, the root ────────────────────────────

  async #makeMain(role) {
    this.#main = await this.#newInstance(role);
    this.#main.setBridge('nlStore', this.#bridge());
    // the rows as the store holds them NOW, not the copy of the opening: after
    // a release() the newest block and an attack record would be missing
    this.#loaded = await this.#store.load();
    this.#alive();
    await this.#loadRows(this.#main);
    this.#nodes = [];
    for (const e of shuffled(this.#opts.entries, n => this.#random(n))) await this.#addNode(this.#main, e, true);
    for (const l of this.#learnedPick()) await this.#addNode(this.#main, l, false);
  }

  #learnedPick() {
    // up to two learned nodes, chosen at random at each opening (5.1); none
    // while locked: during the lock only entry nodes are used
    if (this.#locked) return [];
    const list = (this.#opts.learned ?? []).filter(n => !this.#nodes.some(m => m.pinHex === n.pin));
    return shuffled(list, n => this.#random(n)).slice(0, MAX_LEARNED);
  }

  async #addNode(inst, node, entry) {
    const pin = hexToBytes(node.pin);
    const index = this.#opts.scripted
      ? await inst.addScripted({ pin, entry })
      : await inst.addSession({ host: node.host, port: node.port, pin, entry });
    if (index < 0) {
      this.#log('session-refused', { host: node.host, code: index });
      return null;
    }
    const rec = { index, label: node.label ?? node.host, host: node.host, port: node.port, pinHex: node.pin, entry, group: group16(node.host) };
    if (inst === this.#main) this.#nodes.push(rec);
    if (this.#opts.script) await this.#opts.script(inst, rec, inst === this.#main ? 'main' : 'helper');
    return rec;
  }

  async #openHolder() {
    await this.#makeMain('main');
    this.#alive();
    const now = this.#now();
    const mode = await this.#main.rootMode(now);
    this.#alive();
    if (mode === 1) {                       // the stored block (case 2), or a locked store
      const order = this.#pickOrder();
      if (order.length < 2) throw new LightError('Not enough providers.', 'providers');
      const rc = await this.#main.clientOpen(0, 0, order, now);
      this.#alive();
      if (rc !== R.OK) throw new LightError(`The light client could not be built from the store (${rc}).`, 'client');
      this.#order = order;
      await this.#clearStep();
      this.#alive();
      await this.#afterClient();
      if (!this.#locked) this.#state = NETWORK_STATE.BEING_CHECKED;
    } else if (mode === 2) {
      // A lock this tab knows (a message of another tab, a record that is not
      // in this store's rows yet) allows no new starting block either.
      if (this.#locked) { this.#state = NETWORK_STATE.LOCKED; return; }
      await this.#useUpNumber();
      await this.#freshStart();
    } else {
      throw new LightError('The light module found no root mode.', 'module');
    }
  }

  // 4.4: the number of this build is used up before any node is asked, on the
  // path of a new starting block as on the others, when the store is not locked:
  // an attack an OLDER build records afterwards finds the number used and stays
  // locked until the next release.
  async #useUpNumber() {
    const build = this.#opts.build.clearNumber;
    if (this.#locked || (this.#loaded?.clearNumber ?? 0) >= build) return;
    await this.#store.setClearNumber(build);
    this.#loaded.clearNumber = build;
    this.#alive();
  }

  // 4.4: before any node is asked. The module compares the numbers, reads every
  // uncleared record back and clears only when each lies at or below the
  // examined height; the clear and the number are ONE page write.
  async #clearStep() {
    const build = this.#opts.build;
    const stored = this.#loaded.clearNumber ?? 0;
    // the lock is the uncleared records of the store (read from the module's
    // copy, not from a shared result slot)
    const locked = (await this.#main.storeInfo(3)) > 0;
    if (!locked) {
      // not locked: the build's number is used up, so an attack an older build
      // records later stays locked until the next release (4.4)
      if (build.clearNumber > stored) { await this.#store.setClearNumber(build.clearNumber); this.#loaded.clearNumber = build.clearNumber; }
      return;
    }
    const rc = await this.#main.tryClear(build.clearNumber, stored, build.examinedHeight);
    if (rc === CLEAR.DONE) {
      this.#loaded.clearNumber = Math.max(stored, build.clearNumber);
      this.#locked = false;
      this.#state = NETWORK_STATE.BEING_CHECKED;
      this.#post({ type: 'cleared' });
      this.#log('cleared', { number: build.clearNumber });
      // once: the page empties its list of learned nodes and learns them again (4.4)
      this.#opts.onCleared?.({ number: build.clearNumber });
    } else if (rc === CLEAR.NOTHING || rc === CLEAR.STAYS) {
      this.#locked = true;
      this.#state = NETWORK_STATE.LOCKED;
      await this.#closeLearned();
    } else {
      // the write did not complete: still locked, and the number is not used up
      this.#locked = true;
      this.#state = NETWORK_STATE.LOCKED;
      throw new LightError(`The clear could not be written (${rc}); the wallet stays locked.`, 'store');
    }
  }

  async #afterClient() {
    const t = await this.#main.trusted();
    if (t) { this.#trusted = { height: t.height, time: t.time, hash: t.hash }; }
    const locked = (await this.#main.storeInfo(3)) > 0;
    if (locked) { this.#locked = true; this.#state = NETWORK_STATE.LOCKED; }
  }

  // Which sessions are the client's providers, in order (5.1): an entry node
  // first, a second entry node from another network as the first witness, a
  // learned node as the second. With no entry node a learned one is the
  // primary (case 4). Sessions that failed to open this time are left out.
  #pickOrder({ primary = null, allowLearned = true } = {}) {
    const alive = n => !this.#down.has(n.index);
    const entries = shuffled(this.#nodes.filter(n => n.entry && alive(n)), n => this.#random(n));
    const learned = allowLearned && !this.#locked
      ? shuffled(this.#nodes.filter(n => !n.entry && alive(n)), n => this.#random(n)) : [];
    const chosen = [];
    // a node fits when it is not chosen yet and does not stand in a pair with
    // the primary that was found to disagree (D8: never used together again)
    const fits = n => !chosen.some(c => c.index === n.index) &&
      !(chosen.length > 0 && this.#pairs.has(pairKey(chosen[0].index, n.index)));
    // from another /16 network where one exists (Bitcoin Core net group, 5.1)
    const pick = (pool, avoid) => pool.find(n => fits(n) && n.group !== avoid) ?? pool.find(n => fits(n)) ?? null;
    let first = primary !== null ? (this.#nodes.find(n => n.index === primary && alive(n)) ?? null) : null;
    first = first ?? pick(entries, null) ?? pick(learned, null);
    if (!first) return [];
    chosen.push(first);
    const w1 = pick(entries, first.group) ?? pick(learned, first.group);
    if (w1) chosen.push(w1);
    const w2 = pick(learned, first.group) ?? pick(entries, first.group);
    if (w2) chosen.push(w2);
    return chosen.map(n => n.index);
  }

  // Open the sessions of an order. A session that does not open is marked down
  // for this opening and another node is tried in its place, in all at most
  // OPEN_ATTEMPTS sessions, until three are open. Returns the open sessions in
  // order, the primary first: two or three, fewer when the nodes do not answer.
  async #openOrder(order) {
    const open = [];
    let tries = 0;
    const attempt = async idx => {
      if (this.#down.has(idx) || open.includes(idx)) return;
      const node = this.#nodes.find(n => n.index === idx);
      // the stored lock is read before EVERY dial of a learned node (6.3, O4):
      // under a lock it is not dialled and not marked down either
      if (node && !node.entry && !(await this.mayDialLearned())) return;
      tries++;
      const rc = await this.#main.sessOpen(idx);
      if (rc === R.OK) open.push(idx);
      else { this.#down.add(idx); this.#log('session-down', { index: idx, code: rc }); }
    };
    for (const idx of order) await attempt(idx);
    if (open.length < 3) {
      const rest = [
        ...shuffled(this.#nodes.filter(n => n.entry), n => this.#random(n)),
        ...(this.#locked ? [] : shuffled(this.#nodes.filter(n => !n.entry), n => this.#random(n))),
      ].filter(n => !open.includes(n.index) && !this.#down.has(n.index) &&
                    !(open.length > 0 && this.#pairs.has(pairKey(open[0], n.index))));
      for (const n of rest) {
        if (open.length >= 3 || tries >= OPEN_ATTEMPTS) break;
        await attempt(n.index);
      }
    }
    // a lock found while this order was being opened: no learned node stays in it
    if (this.#locked) {
      for (const idx of [...open]) {
        const node = this.#nodes.find(n => n.index === idx);
        if (node && !node.entry) {
          await this.#main.sessClose(idx).catch(() => {});
          open.splice(open.indexOf(idx), 1);
        }
      }
    }
    return open;
  }

  // The sessions of the client's order that closed while the object stayed
  // (a closed idle session, a drop) are opened again; a learned node only after
  // the stored lock was read again (6.3, O4).
  // Returns the sessions that were dialled and could NOT be opened (the silent
  // ones); a learned node that the lock keeps from being dialled is not one.
  async #reopenOrder() {
    const silent = [];
    for (const idx of [...this.#order]) {
      if ((await this.#main.sessInfo(idx, 0)) === 2) continue;
      const node = this.#nodes.find(n => n.index === idx);
      if (node && !node.entry && !(await this.mayDialLearned())) continue;
      if ((await this.#main.sessOpen(idx)) !== R.OK) silent.push(idx);
    }
    return silent;
  }

  // 4.1 case 1 and case 3: the starting block from the entry nodes. EVERY entry
  // node is asked, side by side, one module instance each (plan 20, M5); at least
  // two different nodes must answer and ALL must agree (K25-12); the block must be
  // less than 48 h old and less than 10 s ahead of the clock (the module checks).
  async #freshStart() {
    const now = this.#now();
    const helpers = await Promise.all(this.#opts.entries.map(async node => {
      try {
        const inst = await this.#newInstance('helper');
        const rec = await this.#addNode(inst, node, true);
        if (!rec) return { node, inst, open: false };
        const rc = await inst.sessOpen(rec.index);
        return { node, inst, index: rec.index, open: rc === R.OK };
      } catch (error) {
        this.#log('helper-failed', { host: node.host, message: String(error?.message ?? error) });
        return { node, inst: null, open: false };
      }
    }));
    const release = () => Promise.all(helpers.map(h => h.inst?.drop().catch(() => {})));
    try {
      this.#alive();
      // the first entry node that answers names the tip (D9: no light block)
      let tip = 0;
      for (const h of helpers) {
        if (!h.open) continue;
        const t = await h.inst.probeTip(h.index);
        this.#alive();
        if (t.code === R.OK && t.tip > 0) { tip = t.tip; break; }
      }
      if (tip === 0) return this.#noStart('no-tip', true);
      const target = tip > ROOT_BELOW_TIP ? tip - ROOT_BELOW_TIP : tip;
      const answers = await Promise.all(helpers.map(async h => (h.open ? { h, r: await h.inst.probeBlock(h.index, target, now) } : { h, r: { code: R.NO_ANSWER } })));
      this.#alive();
      // "All must agree" (K25-12) is about EVERY block that decoded at the height
      // asked: they are compared first, a block that is old or ahead of the clock
      // included. Any difference ends it, whatever the time says.
      await this.#main.tallyReset();
      for (const a of answers) {
        if (!a.r.hash) continue;
        const rc = await this.#main.tallyAdd(a.r.id, a.r.hash);
        if (rc === R.DISAGREE) { this.#state = NETWORK_STATE.STARTING_BLOCKS_DISAGREE; return { state: this.#state }; }
      }
      // only then the time: ahead of the clock means the clock is wrong; a block
      // 48 h old or older does not count towards the two
      if (answers.some(a => a.r.code === R.AHEAD)) { this.#state = NETWORK_STATE.CLOCK_WRONG; return { state: this.#state }; }
      await this.#main.tallyReset();
      for (const a of answers) {
        if (a.r.code === R.OK) await this.#main.tallyAdd(a.r.id, a.r.hash);
      }
      this.#alive();
      const taken = await this.#main.tallyTake(2);
      if (taken.code < 0) {
        const busy = answers.some(a => a.r.code === R.BUSY || a.r.code === R.NO_ANSWER);
        return this.#noStart('not-enough-answers', busy, answers.some(a => a.r.code === R.OK));
      }
      let rc = R.NOT_ENOUGH;
      for (let attempt = 0; attempt < 3 && rc === R.NOT_ENOUGH; attempt++) {
        const order = await this.#openOrder(this.#pickOrder());
        this.#alive();
        if (order.length < 2) return this.#noStart('providers-silent', true, true);
        rc = await this.#main.clientOpen(1, target, order, now, taken.hash);
        this.#alive();
        if (rc === R.OK) this.#order = order;
      }
      if (rc !== R.OK) return this.#noStart(`client-refused-${rc}`, rc === R.NOT_ENOUGH, true);
      await this.#afterClient();
      if (!this.#locked) this.#state = NETWORK_STATE.BEING_CHECKED;
      this.#rememberTrusted();
      return { state: this.#state };
    } finally {
      await release();
      for (const h of helpers) if (h.inst) this.#instances.delete(h.inst);
    }
  }

  // `answered`: at least one entry node gave a usable answer. Case 5 ("none of the nodes it came with answers",
  // sending waits) is only for the case that NO entry node did; with one entry node answering and no two that agree
  // the wallet works as today (plan 4.1, table "What works with which nodes", row "one entry node, nothing else"):
  // the state is "could not be checked" with the reason, and the node list tries again.
  #noStart(reason, retry, answered = false) {
    this.#state = answered ? NETWORK_STATE.COULD_NOT_CHECK : NETWORK_STATE.NO_STARTING_BLOCK;
    this.#log(answered ? 'could-not-start' : 'no-starting-block', { reason });
    return { state: this.#state, reason, retry };
  }

  #rememberTrusted() {
    if (!this.#trusted || this.#role !== 'holder') return;
    this.#store?.putSummary({ height: this.#trusted.height, time: this.#trusted.time, hash: this.#trusted.hash }).catch(error =>
      this.#log('summary-failed', { message: String(error?.message ?? error) }));
    this.#post({ type: 'advanced', height: this.#trusted.height });
  }

  // ── reader: a tab without the lock ───────────────────────────────────────

  async #openReader() {
    await this.#makeMain('reader');
    await this.#main.setReadonly(true);
    await this.#readerClient();
    // wait for the lock: when the tab that holds it goes, this one takes over
    this.#lockWaiting ??= this.#acquire({ ifAvailable: false }).then(async got => {
      if (got && !this.#closed) await this.#promote();
    }).catch(error => this.#log('promote-failed', { message: String(error?.message ?? error) }));
  }

  // `sticky`: the lock a reader tab knows stays unless the store says it is
  // gone. After 'locked' and 'advanced' it is sticky (a record that is not
  // durable yet must not unlock anything); after the holder's 'cleared' the lock
  // IS what the store says.
  async #readerClient({ sticky = true } = {}) {
    const order = this.#pickOrder({ allowLearned: false });
    const storeLocked = (await this.#main.storeInfo(3)) > 0;
    this.#alive();
    this.#locked = sticky ? (storeLocked || this.#locked) : storeLocked;
    this.#state = this.#locked ? NETWORK_STATE.LOCKED : NETWORK_STATE.BEING_CHECKED;
    if (this.#loaded.blocks.length === 0 || order.length < 2) return;
    // the 48 h rule before a client is built from the store (4.1): rootMode must
    // say "the stored block"; a stored block 48 h old or older is not a
    // starting point for a reader, which asks nobody and takes no new one
    if ((await this.#main.rootMode(this.#now())) !== 1) { this.#state = this.#locked ? NETWORK_STATE.LOCKED : NETWORK_STATE.BEING_CHECKED; return; }
    this.#alive();
    const rc = await this.#main.clientOpen(0, 0, order, this.#now());
    this.#alive();
    if (rc === R.OK) this.#order = order;
  }

  async #reloadReader({ sticky = true } = {}) {
    if (this.#closed || this.#role !== 'reader') return;
    this.#loaded = await this.#store.load();
    this.#trusted = this.#loaded.summary ?? this.#trusted;
    this.#alive();
    if (!this.#main || this.#main.closed) {
      // the module was freed by release(): the lock is read from the store's
      // rows alone, no module is made for it
      const storeLocked = (await this.#store.readLock()).uncleared > 0;
      this.#alive();
      this.#locked = sticky ? (storeLocked || this.#locked) : storeLocked;
      this.#state = this.#locked ? NETWORK_STATE.LOCKED : NETWORK_STATE.BEING_CHECKED;
    } else {
      // a reader never has a wait or an unsaved record (it writes nothing), so the
      // object is freed without force like everywhere but close()
      await this.#main.clientFree(false);
      await this.#loadRows(this.#main);
      await this.#readerClient({ sticky });
    }
    // the holder cleared: the page empties its list of learned nodes (4.4)
    if (!sticky && !this.#locked) this.#opts.onCleared?.({ number: this.#loaded.clearNumber ?? 0 });
  }

  async #promote() {
    this.#alive();
    this.#role = 'holder';
    await this.#main?.drop().catch(() => {});
    this.#instances.delete(this.#main);
    this.#alive();
    this.#loaded = await this.#store.load();
    this.#alive();
    this.#trusted = this.#loaded.summary ?? null;
    const lock = await this.#store.readLock();
    this.#alive();
    // the lock this tab knows stays (known || stored): only the 'cleared'
    // message or a successful clear lifts it
    this.#locked = lock.uncleared > 0 || this.#locked;
    await this.#openHolder();
    this.#log('promoted');
  }

  // ── a reader tab asked a question (6.3; package W2) ──────────────────────

  // A tab that does not hold the lock has no update() of its own (it throws 'not-holder'). When the wallet asks it a
  // question that needs a proof read (src/nodus/node-book.js withLight), it uses the newest trusted block of the
  // store: the module is made again from the stored rows and its client built from the stored block, exactly as when
  // this tab opened, and the page's newest trusted block is the store's. It takes no new starting block and asks
  // nobody for one. Nothing is made when the module is there already. The caller frees the module after the question
  // (release()); a reader that holds none costs nothing.
  ensureReader() {
    return this.#once('ensure-reader', async () => {
      this.#need('reader');
      if (this.#main && !this.#main.closed) return;
      this.#loaded = await this.#store.load();
      this.#alive();
      this.#trusted = this.#loaded.summary ?? this.#trusted;
      await this.#makeMain('reader');
      await this.#main.setReadonly(true);
      await this.#readerClient();
    });
  }

  // The holder's module for a question that needs NO check forward (the second step of a proof: #proofRun fetches the
  // header h + 1 itself, plan 6.5): made again from the stored rows when a release freed it, exactly as update() makes it,
  // and nothing more. -> undefined, or an update()-shaped result when the client could not be made (the caller then has no
  // proof).
  ensureHolder() {
    return this.#once('ensure-holder', async () => {
      this.#need('holder');
      if (this.#locked) return { state: NETWORK_STATE.LOCKED, reason: 'locked' };
      if (!this.#main || this.#main.closed || !this.#order.length || (await this.#main.stat(5)) === 0) {
        const rc = await this.#restartClient();
        if (rc && rc.state !== NETWORK_STATE.BEING_CHECKED && rc.state !== NETWORK_STATE.OK) return rc;
      }
      return undefined;
    });
  }

  // ── the stored lock, before every dial of a learned node (6.3, O4) ───────

  async mayDialLearned() {
    this.#need();
    const lock = this.#store?.kind === 'memory'
      ? await this.#store.readLock()
      : await readStoredLock({ chainId: this.#chainHex, indexedDB: this.#opts.indexedDB ?? globalThis.indexedDB });
    if (lock.uncleared > 0) {
      if (!this.#locked) {
        this.#locked = true;
        this.#state = NETWORK_STATE.LOCKED;
        await this.#closeLearned();
        this.#opts.onLocked?.({ from: 'store' });
      }
      return false;
    }
    return !this.#locked;
  }

  // ── a check forward (5.1, 6.5) ───────────────────────────────────────────

  // update({ maxMs }): move the light client forward. One promise at a time.
  // A witness's wait (30 s) is waited out inside maxMs; when it does not end
  // in time the result is `waiting: true`, the object stays and the next call
  // asks for the SAME height again.
  update({ maxMs = UPDATE_DEFAULT_MS } = {}) {
    return this.#once('update', () => this.#update(maxMs));
  }

  // Locked: no new block is verified and no learned node is dialled. When the
  // module's client is gone (a release) it is built again from the store, never
  // from a new starting block; when there is nothing to build from, the answer
  // is "locked". A lock this tab knows that the library does not (a message of
  // another tab, a record not in the store's rows yet) is honoured by not
  // asking the library at all; a client that is locked whose record is not in
  // the store is asked, its call is the library's own retry of the write.
  async #updateLocked() {
    if (!this.#main || this.#main.closed) {
      await this.#makeMain('main');
      const mode = await this.#main.rootMode(this.#now());
      const open = mode === 1 ? await this.#openOrder(this.#pickOrder({ allowLearned: false })) : [];
      if (open.length < 2) return this.#lockedResult();
      const rc = await this.#main.clientOpen(0, 0, open, this.#now());
      if (rc !== R.OK) return this.#lockedResult();
      this.#order = open;
    } else if (!this.#order.length || (await this.#main.stat(5)) === 0) {
      return this.#lockedResult();
    }
    if ((await this.#main.storeInfo(3)) === 0 && (await this.#main.stat(6)) === 0) return this.#lockedResult();
    await this.#reopenOrder();
    return this.#result(await this.#stepOnce(), 'locked');
  }

  async #lockedResult() {
    return {
      state: NETWORK_STATE.LOCKED, code: S.LOCKED, advanced: false,
      trustedHeight: this.#trusted ? this.#trusted.height : -1, tip: 0, asked: 0,
      waiting: false, locked: true,
      recordSaved: this.#main && !this.#main.closed ? (await this.#main.storeInfo(3)) > 0 : false,
    };
  }

  async #update(maxMs) {
    this.#need('holder');
    if (this.#locked) return this.#updateLocked();
    if (!this.#main || this.#main.closed || !this.#order.length || (await this.#main.stat(5)) === 0) {
      const rc = await this.#restartClient();
      if (rc && rc.state !== NETWORK_STATE.BEING_CHECKED && rc.state !== NETWORK_STATE.OK) return rc;
    }
    // a pair noted by a proof's header fetch (D8), or a learned primary: rebuilt
    // now, never while a wait is open
    if (this.#needRebuild && (await this.#main.stat(3)) === 0) {
      this.#needRebuild = false;
      await this.#rebuild({});
    }
    let waited = 0; let secondTry = false;
    // A provider that stays dead must not block the check for the whole
    // opening: when a session of the order cannot be opened, or the step ends
    // with nobody answering, and no wait is open, this update() tries ONE rebuilt
    // order that leaves the silent ones out (other entry nodes first). While a
    // wait is open nothing is rebuilt (5.1). The silent ones are forgotten when
    // this call ends, so the next update() may use them again.
    let rebuiltAround = false;
    const rebuildAround = async silent => {
      if (rebuiltAround || (await this.#main.stat(3)) === 1) return false;
      rebuiltAround = true;
      for (const idx of silent) this.#down.add(idx);
      return this.#rebuild({});
    };
    try {
      return await this.#updateLoop({ maxMs, waited, secondTry, rebuildAround });
    } finally {
      this.#down.clear();
    }
  }

  async #updateLoop({ maxMs, waited, secondTry, rebuildAround }) {
    for (;;) {
      const silent = await this.#reopenOrder();
      if (silent.length > 0 && await rebuildAround(silent)) continue;
      const r = await this.#stepOnce();
      switch (r.code) {
        case S.ADVANCED: case S.SAME:
          this.#state = NETWORK_STATE.OK;
          await this.#afterAdvance(r.code === S.ADVANCED);
          if (await this.#maybeRebuild(r)) { /* the next call uses the new object */ }
          return this.#result(r, 'ok');
        case S.BEHIND:
          this.#state = NETWORK_STATE.BEING_CHECKED;
          if (waited + WITNESS_WAIT_MS > maxMs) return this.#result(r, 'waiting', { waiting: true });
          await this.#sleep(WITNESS_WAIT_MS);
          waited += WITNESS_WAIT_MS;
          continue;
        case S.ATTACK:
          await this.#enterLocked('found');
          return this.#result(r, 'locked');
        case S.LOCKED:
          await this.#enterLocked('stored');
          return this.#result(r, 'locked');
        case S.DIVERGE:
          // the check is over, nothing was saved: another pair, once (D8)
          this.#pairs.add(pairKey(r.res.PRIMARY, r.res.WITNESS));
          if (secondTry) { this.#state = NETWORK_STATE.COULD_NOT_CHECK; return this.#result(r, 'could-not-check'); }
          secondTry = true;
          if (!(await this.#rebuild({}))) { this.#state = NETWORK_STATE.COULD_NOT_CHECK; return this.#result(r, 'could-not-check'); }
          continue;
        case S.HELD_BACK:
          // the primary stands still while another node is ahead: another primary
          if (secondTry || r.res.ALT < 0) { this.#state = NETWORK_STATE.COULD_NOT_CHECK; return this.#result(r, 'could-not-check'); }
          secondTry = true;
          if (!(await this.#rebuild({ primary: r.res.ALT }))) { this.#state = NETWORK_STATE.COULD_NOT_CHECK; return this.#result(r, 'could-not-check'); }
          continue;
        case S.EXPIRED: {
          // 4.1 case 3: 48 hours old or older: a new starting block from the entry nodes
          const fresh = await this.#restartClient(true);
          if (fresh && ((fresh.state !== NETWORK_STATE.BEING_CHECKED && fresh.state !== NETWORK_STATE.OK) ||
                        fresh.reason === 'wait-open' || fresh.reason === 'lock-not-saved')) {
            return { ...this.#result(r, fresh.state), reason: fresh.reason };
          }
          continue;
        }
        case S.CLOCK:
          this.#state = NETWORK_STATE.CLOCK_WRONG;
          return this.#result(r, 'clock-wrong');
        case S.NO_TIP: case S.NO_ANSWER: case S.FAILED:
          // nobody of this order answered: one rebuilt order without them
          if (await rebuildAround(this.#order)) continue;
          this.#state = NETWORK_STATE.COULD_NOT_CHECK;
          return this.#result(r, 'could-not-check');
        case S.STORE:
          // a store write did not complete (no space, a closed database). A write
          // that failed never changes the module's copy; a block written BEFORE
          // the failing write (the new block itself, when only the pruning of
          // old blocks failed) stays written, so the trusted block is read
          // again. The next update() works when the write works again.
          this.#state = NETWORK_STATE.COULD_NOT_CHECK;
          await this.#takeTrusted();
          return this.#result(r, 'could-not-check', { reason: 'store' });
        case S.FAULT:
          // a memory failure right after a write: the block that write saved is trusted all the same, so it is taken
          // over from the module before the error is thrown
          await this.#takeTrusted().catch(() => {});
          throw new LightError(`The light module failed (step ${r.code}).`, 'module');
        default:
          throw new LightError(`The light module failed (step ${r.code}).`, 'module');
      }
    }
  }

  async #stepOnce() {
    const r = await this.#main.step(this.#now());
    this.#lastRes = r.res;
    return r;
  }

  async #afterAdvance(advanced) {
    await this.#takeTrusted(advanced);
  }

  // The page takes over the newest trusted block of the module — after a step,
  // after a proof check and after a list refresh (each can raise it: the header
  // h + 1 of a proof is verified and kept) — so that newestVerified() and the
  // 30-block rule of the next question start from it. A higher block than the
  // page knew is written to the store's summary and told to the other tabs.
  async #takeTrusted(advanced = false) {
    if (!this.#main || this.#main.closed) return;
    const t = await this.#main.trusted();
    if (!t) return;
    const grew = !this.#trusted || t.height > this.#trusted.height;
    this.#trusted = { height: t.height, time: t.time, hash: t.hash };
    if ((advanced || grew) && this.#role === 'holder') this.#rememberTrusted();
  }

  // Two signed histories were found (by a step or by the fetch of a proof's
  // header): the lock, the learned sessions closed, the other tabs told. Once:
  // a lock that is already known is not announced again.
  async #enterLocked(why) {
    if (this.#locked && why === 'found') { await this.#closeLearned(); return; }
    this.#locked = true;
    this.#state = NETWORK_STATE.LOCKED;
    await this.#closeLearned();
    if (why === 'found') this.#post({ type: 'locked' });
    this.#log('locked', { why });
    this.#opts.onLocked?.({ from: why });
  }

  #result(r, state, extra = {}) {
    return {
      state, code: r.code, advanced: r.res.ADVANCED === 1,
      trustedHeight: r.res.TRUSTED, tip: r.res.TIP, asked: r.res.ASKED,
      waiting: false, locked: this.#locked,
      // whether the record of a locked client is in the store (false: the write
      // did not complete and the object holds the lock alone: it is not freed)
      recordSaved: r.res.RECORD_SAVED === 1, ...extra,
    };
  }

  // The client object is never freed or rebuilt while a witness's wait is open:
  // the module refuses (NL_R_WAIT_OPEN) and nothing is done.
  async #rebuild({ primary = null, allowLearned = true } = {}) {
    if ((await this.#main.stat(3)) === 1) return false;
    const order = this.#pickOrder({ primary, allowLearned });
    if (order.length < 2) return false;
    const open = await this.#openOrder(order);
    if (open.length < 2) return false;
    const freed = await this.#main.clientFree(false);
    if (freed === R.WAIT_OPEN || freed === R.LOCK_UNSAVED) return false;
    const rc = await this.#main.clientOpen(0, 0, open, this.#now());
    if (rc !== R.OK) return false;
    this.#order = open;
    return true;
  }

  // After a call: a learned node in the primary's place is noticed (its block
  // counts, its height was not used to judge others) and the NEXT run begins
  // with a new object and an entry node first, unless a wait is open (5.1).
  async #maybeRebuild(r) {
    const primary = this.#nodes.find(n => n.index === r.res.PRIMARY);
    if (primary && !primary.entry) this.#needRebuild = true;
    if (!this.#needRebuild || (await this.#main.stat(3)) === 1) return false;
    this.#needRebuild = false;
    return this.#rebuild({});
  }

  // the client object is gone (a released module, a wait given up): from the
  // stored blocks when there is a fresh one, else a new starting block
  async #restartClient(forceFresh = false) {
    if (!this.#main || this.#main.closed) await this.#makeMain('main');
    // never forced: an open wait, or a locked client whose record is not in the
    // store yet, is not thrown away (5.1, K25-10); the caller goes on with it
    const freed = await this.#main.clientFree(false);
    if (freed === R.WAIT_OPEN || freed === R.LOCK_UNSAVED) {
      return { state: this.#locked ? NETWORK_STATE.LOCKED : NETWORK_STATE.BEING_CHECKED, reason: freed === R.WAIT_OPEN ? 'wait-open' : 'lock-not-saved' };
    }
    const now = this.#now();
    const mode = forceFresh ? 2 : await this.#main.rootMode(now);
    if (mode === 2) {
      // no new starting block under a lock (K25-10)
      if (this.#locked) return { state: NETWORK_STATE.LOCKED, reason: 'locked' };
      await this.#useUpNumber();
      return this.#freshStart();
    }
    const open = await this.#openOrder(this.#pickOrder({ allowLearned: !this.#locked }));
    // a usable stored block exists here: that is not case 5 (no starting block), the check cannot be made now
    if (open.length < 2) return this.#noStart('providers-silent', true, true);
    const rc = await this.#main.clientOpen(0, 0, open, now);
    if (rc !== R.OK) throw new LightError(`The light client could not be rebuilt (${rc}).`, rc === R.STORE ? 'store' : 'client');
    this.#order = open;
    await this.#afterClient();
    return { state: this.#locked ? NETWORK_STATE.LOCKED : NETWORK_STATE.BEING_CHECKED };
  }

  // ── what the module answers ──────────────────────────────────────────────

  // The newest verified height, read BEFORE a question is asked (9.3): fetching
  // the header h + 1 raises it, so a caller that reads it afterwards would make
  // "too old" unreachable.
  newestVerified() { return this.#trusted ? this.#trusted.height : 0; }

  // Seconds between the newest trusted block's time and the clock of this object (the one place the clock is read,
  // #now); null while no block is trusted. Negative when the block is ahead of the clock. The wallet checks on
  // opening only when this is an hour or more (plan 6.5); the node book itself reads no clock.
  trustedAgeSeconds() { return this.#trusted ? this.#now().seconds - this.#trusted.time : null; }

  status() {
    return {
      role: this.#role,
      state: this.#state,
      locked: this.#locked,
      trusted: this.#trusted ? { height: this.#trusted.height, time: this.#trusted.time } : null,
      waitOpen: this.#lastRes ? this.#lastRes.WAIT_OPEN === 1 : false,
      providers: this.#order.map(i => this.#nodes.find(n => n.index === i)).filter(Boolean).map(n => ({ label: n.label, entry: n.entry, index: n.index })),
      instances: this.#counters.instances,          // made since the object began
      liveInstances: this.#instances.size,          // still held
    };
  }

  // the validators' key hashes of the newest trusted block (K25-11)
  async validators() { this.#need(); return this.#main.valsetPins(); }

  // ── checking a proof another session received (9.1, 9.3) ─────────────────

  // checkCoinsProof({ raw, keys, nodeGeneration, newestVerified, coins })
  //   raw             the answer as received (nodus_client_dnac_state_proof_raw)
  //   keys            the coin ids asked, Uint8Array(64) each, in request order
  //   nodeGeneration  the node's own word (dnac_ruleset_info), 0 = it did not say
  //   newestVerified  light.newestVerified() read BEFORE the question was asked
  //   coins           [{ id, owner (128 hex), amount (bigint), tokenId, txHash,
  //                      outputIndex, unlockBlock, provenPresentHeight }]
  // -> { class, why, height, states: ['PRESENT'|...] | null }
  checkCoinsProof({ raw, keys, nodeGeneration = 0, newestVerified, coins }) {
    return this.#serial(async () => {
      this.#need();
      if (!Array.isArray(coins) || coins.length !== keys.length) return { class: PROOF_CLASS.CALLER };
      const blob = new Uint8Array(coins.length * COIN_BYTES);
      const dv = new DataView(blob.buffer);
      coins.forEach((c, i) => {
        const o = i * COIN_BYTES;
        if (c.id.length !== 64 || c.tokenId.length !== 64 || c.txHash.length !== 64 || !HEX128.test(c.owner)) throw new LightError('A coin has fields of the wrong size.', 'bad-call');
        blob.set(c.id, o);
        blob.set(new TextEncoder().encode(c.owner), o + 64);
        dv.setBigUint64(o + 192, BigInt(c.amount), true);
        blob.set(c.tokenId, o + 200);
        blob.set(c.txHash, o + 264);
        dv.setUint32(o + 328, c.outputIndex, true);
        dv.setBigUint64(o + 332, BigInt(c.unlockBlock), true);
        dv.setBigUint64(o + 340, BigInt(c.provenPresentHeight ?? 0), true);
      });
      return this.#proofRun({ raw, keys, leg: 1, nodeGeneration, newestVerified, finish: async inst => {
        const out = await inst.proofCoins(blob, coins.length);
        return { cls: out.cls, why: out.why, states: out.states?.map(s => COIN_STATE[s] ?? null) ?? null };
      } });
    });
  }

  // checkNameProof({ raw, name, ownerHex, registeredHeight, nodeGeneration, newestVerified })
  // -> { class, why, height, state: 'OWNED'|'OTHER'|'FREE' | null }
  async checkNameProof({ raw, name, ownerHex, registeredHeight, nodeGeneration = 0, newestVerified }) {
    const { states, ...out } = await this.checkNamesProof({ raw, items: [{ name, ownerHex, registeredHeight }], nodeGeneration, newestVerified });
    return { ...out, state: states ? states[0] : null };
  }

  // checkNamesProof({ raw, items: [{ name, ownerHex, registeredHeight }], nodeGeneration, newestVerified })
  //   ONE answer carries every name: the keys are the names of `items`, each name once, in the order they first appear (the caller
  //   asks with the same keys, src/nodus/coin-proofs.js proveNames). Two items with the same name share a key and are judged each for
  //   its own owner. At most 128 keys (one request, nodus.h).
  // -> { class, why, height, states: ['OWNED'|'OTHER'|'FREE', ...] | null }, one state per item. A class other than RIGHT for any
  //    key is the class of the whole answer: no state is handed out then.
  checkNamesProof({ raw, items, nodeGeneration = 0, newestVerified }) {
    return this.#serial(async () => {
      this.#need();
      if (!Array.isArray(items) || items.length === 0 || items.some(item => typeof item?.name !== 'string' || !HEX128.test(item.ownerHex))) return { class: PROOF_CLASS.CALLER };
      const names = [...new Set(items.map(item => item.name))];
      if (names.length > 128) return { class: PROOF_CLASS.CALLER };
      const keys = names.map(name => new TextEncoder().encode(name));
      return this.#proofRun({ raw, keys, leg: 4, nodeGeneration, newestVerified, finish: async inst => {
        const states = [];
        for (const item of items) {
          const out = await inst.proofName(names.indexOf(item.name), item.name, item.ownerHex, item.registeredHeight);
          if (out.cls !== 0) return { cls: out.cls, why: out.why, states: null };
          states.push(out.state === null ? null : (NAME_STATE[out.state] ?? null));
        }
        return { cls: 0, why: 0, states };
      } });
    });
  }

  async #proofRun({ raw, keys, leg, nodeGeneration, newestVerified, finish }) {
    const inst = this.#main;
    if (!inst || inst.closed) throw new LightError('The light module is released.', 'released');
    if (!Number.isSafeInteger(newestVerified) || newestVerified < 0) return { class: PROOF_CLASS.CALLER };
    const read = await inst.proofRead(raw, keys.length, nodeGeneration);
    if (read.cls !== 0) return { class: PROOF_CLASS_BY_CODE[read.cls] ?? PROOF_CLASS.CALLER, why: read.why, height: 0 };
    try {
      const ver = await inst.proofVerify(leg, keys, newestVerified, this.#now());
      if (ver.cls === R.NO_HEADER) return { class: PROOF_CLASS.NO_HEADER, why: 0, height: read.height };
      // The fetch of the header h + 1 is the same call a step makes: every
      // outcome keeps its meaning. The caller gets NO_HEADER as before.
      if (ver.cls === R.ATTACK) {
        await this.#enterLocked('found');
        return { class: PROOF_CLASS.NO_HEADER, why: 0, height: read.height, reason: 'locked' };
      }
      if (ver.cls === R.DIVERGE) {
        this.#noteDiverge(ver.pair);
        return { class: PROOF_CLASS.NO_HEADER, why: 0, height: read.height, reason: 'diverge' };
      }
      if (ver.cls === R.STORE) return { class: PROOF_CLASS.NO_HEADER, why: 0, height: read.height, reason: 'store' };
      if (ver.cls < 0) throw new LightError(`The proof check failed (${ver.cls}).`, 'module');
      if (ver.cls !== 0) return { class: PROOF_CLASS_BY_CODE[ver.cls] ?? PROOF_CLASS.CALLER, why: ver.why, height: read.height };
      const out = await finish(inst);
      const { cls, why, ...rest } = out;
      return { class: PROOF_CLASS_BY_CODE[cls] ?? PROOF_CLASS.CALLER, why, height: read.height, ...rest };
    } finally {
      await inst.proofFree().catch(() => {});
      // the header h + 1 may have been verified and kept: the page's newest
      // trusted block is the module's again
      await this.#takeTrusted().catch(() => {});
    }
  }

  // other proposer priorities found while a header was fetched (D8): the pair
  // is not used together again and the next update() rebuilds
  #noteDiverge(pair) {
    if (pair && pair[0] >= 0 && pair[1] >= 0) this.#pairs.add(pairKey(pair[0], pair[1]));
    this.#needRebuild = true;
  }

  // ── the list (5.1) ───────────────────────────────────────────────────────

  // refreshList(): the validators of the newest trusted block, the members of
  // the newest storage set with their owners, the chain's settings, and the
  // addresses nodes announce (asked at TWO nodes, one an entry node). Nothing is
  // returned unless the class of its check is RIGHT. A node whose answer is
  // provably wrong is named in `bad` (the page marks it for 7 days); a node that
  // is merely busy, silent or newer is not.
  // The answer is of the node's newest height and can be checked when the next block is made: it stays in the module and
  // is waited for up to `waitMs`, in all. Asking again, or asking another node, would only give the next unfinished height.
  refreshList({ waitMs = LIST_WAIT_MS } = {}) {
    return this.#once('refresh', async () => {
      this.#need('holder');
      if (!this.#order.length) throw new LightError('The light client has no providers yet.', 'not-ready');
      const out = { ok: false, bad: [], newerGeneration: [], olderGeneration: [], height: 0 };
      const open = [];
      for (const idx of this.#order) if ((await this.#main.sessInfo(idx, 0)) === 2) open.push(this.#nodes.find(n => n.index === idx));
      if (!(await this.mayDialLearned())) {
        // under a lock only entry nodes are asked (a learned session is closed)
        for (let k = open.length - 1; k >= 0; k--) if (!open[k].entry) open.splice(k, 1);
      }
      const candidates = [...open.filter(n => n.entry), ...open.filter(n => !n.entry)];
      const newest = this.newestVerified();
      let waited = 0;
      for (const node of candidates) {
        let r = await this.#main.refreshList(node.index, newest, this.#now()), ahead = false;
        while (r.code === R.NO_HEADER) {
          const next = await nextBlockMade({ height: r.height, tips: () => this.#tipsBeside(node, open), sleep: ms => this.#sleep(ms), waitMs: waitMs - waited });
          waited += next.waited;
          this.#need('holder');
          if (next.state !== 'made') { ahead = next.state === 'ahead'; break; }
          await this.#reopenOrder();
          r = await this.#main.refreshList(node.index, newest, this.#now());
          if (r.code !== R.NO_HEADER) break;
          if (waited + LIST_POLL_MS > waitMs) break;
          await this.#sleep(LIST_POLL_MS);           // another node names the block, the light client does not get it yet
          waited += LIST_POLL_MS;
          this.#need('holder');
        }
        if (r.code === R.NO_HEADER) {
          await this.#main.refreshDrop();
          out.last = r.code;
          this.#log(ahead ? 'list-ahead' : 'list-waits', { height: r.height, waited });
          if (ahead) continue;                       // a height nobody else knows: the next node is asked
          break;                                     // the block is missing for every node
        }
        if (r.code === R.OK) {
          out.ok = true; out.height = r.height; out.epoch = r.epoch; out.members = r.members; out.settings = r.settings;
          break;
        }
        // only the KNOWN generation can lead to BAD_NODE; a newer one asks for an
        // update (when an entry node says it), a LOWER one is an older node:
        // no mark and no "update your wallet" (5.2)
        if (r.code === R.BAD_NODE) out.bad.push(node.pinHex);
        else if (r.code === R.NEWER_GEN) out.newerGeneration.push({ pin: node.pinHex, entry: node.entry });
        else if (r.code === R.OLDER_GEN) out.olderGeneration.push({ pin: node.pinHex, entry: node.entry });
        else if (r.code === R.ATTACK) { await this.#enterLocked('found'); out.last = r.code; break; }
        else if (r.code === R.DIVERGE) { this.#noteDiverge(r.pair); }
        out.last = r.code;
      }
      await this.#takeTrusted().catch(() => {});
      if (!out.ok) return out;
      out.validators = (await this.#main.valsetPins()) ?? [];
      out.addresses = await this.#askAddresses(open, [...out.validators, ...out.members.map(m => m.fp)]);
      this.#lastList = out;
      return out;
    });
  }

  // The newest heights the open nodes beside `node` name; with no other one its own word is all there is.
  async #tipsBeside(node, open) {
    const others = open.filter(n => n !== node), tips = [];
    for (const n of others.length ? others : [node]) {
      const t = await this.#main.probeTip(n.index);
      if (t.code === R.OK && t.tip > 0) tips.push(t.tip);
    }
    return tips;
  }

  // The addresses, asked at two different nodes, one of them an entry node;
  // different answers are both kept (5.1). A node that does not know the
  // message (an older node) gives none. Only public IPv4 addresses come back
  // (the module drops the rest before anything can dial them).
  async #askAddresses(open, fpsHex) {
    const unique = [...new Set(fpsHex)].sort();
    const asked = [];
    const entry = open.find(n => n.entry);
    const other = open.find(n => n !== entry);
    for (const node of [entry, other]) if (node) asked.push(node);
    const rows = [];
    for (const node of asked) {
      for (let at = 0; at < unique.length; at += MAX_ADDR_QUERY) {
        const chunk = unique.slice(at, at + MAX_ADDR_QUERY).map(hexToBytes);
        const r = await this.#main.nodeAddrs(node.index, chunk);
        if (r.code < 0) { this.#log('addrs-failed', { code: r.code }); break; }
        for (const row of r.rows) rows.push({ ...row, from: node.pinHex });
      }
    }
    return rows;
  }

  // testNodes(nodes, { max }): the one test of an untested node (5.1 "Trying"):
  // right key, right chain, tip not more than 30 blocks behind the verified
  // height, no newer generation. At most 3 per opening; those that announce a
  // browser entry first, within each group in random order. A failed
  // connection is NOT a mark against the node (5.2): the result names what
  // happened, the page decides.
  testNodes(nodes, { max = MAX_TESTS_PER_OPENING } = {}) {
    return this.#once('test', async () => {
      this.#need();
      if (!(await this.mayDialLearned())) return [];
      const web = shuffled(nodes.filter(n => n.web), n => this.#random(n));
      const rest = shuffled(nodes.filter(n => !n.web), n => this.#random(n));
      // at most 3 untested nodes per OPENING (5.1), not per call: the count is
      // kept in this object
      const room = Math.max(0, MAX_TESTS_PER_OPENING - this.#testsMade);
      const picked = [...web, ...rest].slice(0, Math.min(max, room));
      this.#testsMade += picked.length;
      const results = [];
      const scout = await this.#newInstance('scout');
      try {
        for (const node of picked) {
          // the stored lock is read before EVERY dial of a learned node
          if (!(await this.mayDialLearned())) { results.push({ pin: node.pin, status: 'locked' }); continue; }
          const idx = this.#opts.scripted
            ? await scout.addScripted({ pin: hexToBytes(node.pin), entry: false })
            : await scout.addSession({ host: node.host, port: node.port, pin: hexToBytes(node.pin), entry: false });
          if (idx < 0) { results.push({ pin: node.pin, status: idx === R.PUBLIC ? 'not-public' : 'refused', code: idx }); continue; }
          if (this.#opts.script) await this.#opts.script(scout, { index: idx, host: node.host, port: node.port, pinHex: node.pin, entry: false }, 'scout');
          const t = await scout.testNode(idx, this.newestVerified());
          await scout.sessClose(idx);
          // a lock that appeared while the test ran: whatever the node said, the
          // result is "locked", never "good" (a learned node is not used under a lock)
          if (!(await this.mayDialLearned())) { results.push({ pin: node.pin, status: 'locked' }); continue; }
          results.push({ pin: node.pin, ...this.#testStatus(t) });
        }
      } finally {
        await scout.drop().catch(() => {});
        this.#instances.delete(scout);
      }
      return results;
    });
  }

  #testStatus(t) {
    switch (t.code) {
      case R.OK: return { status: 'good', tip: t.tip, generation: t.generation };
      case R.BUSY: return { status: 'busy', code: t.code };
      case R.NEWER_GEN: return { status: 'newer-generation', generation: t.generation, code: t.code };
      // a LOWER generation: an older node, no mark, and not "update your wallet"
      case R.OLDER_GEN: return { status: 'older-generation', generation: t.generation, code: t.code };
      case R.BEHIND: return { status: 'behind', tip: t.tip, code: t.code };
      case R.KEY: return { status: 'wrong-key', code: t.code };
      default: return { status: 'no-answer', code: t.code };
    }
  }

  // ── freeing the module (6.1) ─────────────────────────────────────────────

  // release(): the work is done. Sessions close always; the module is freed
  // unless a witness's wait is open — the object may not go while a wait is
  // open, so the instance stays and only its sessions close (5.1). It does not go
  // either while the client is locked and its attack record is not in the store
  // (reason 'lock-not-saved'): then the object holds the lock alone. `force`
  // overrides only the wait; nothing forces the lock out but close().
  release({ force = false } = {}) {
    return this.#once('release', async () => {
      if (!this.#main || this.#main.closed) return { released: true };
      await this.#main.sessCloseAll();
      if ((await this.#main.stat(6)) === 1) return { released: false, reason: 'lock-not-saved' };
      if (!force && (await this.#main.stat(3)) === 1) return { released: false, reason: 'wait-open' };
      await this.#main.drop();
      this.#instances.delete(this.#main);
      this.#main = null; this.#order = []; this.#nodes = []; this.#down.clear();
      return { released: true };
    });
  }

  // a snapshot for tests and diagnostics: the main module instance
  get module() { return this.#main; }
  get store() { return this.#store; }
}

export { readStoredLock, LightStoreError };
