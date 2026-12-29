// The light client's rows — package L2 of docs/plans/approved/2026-12-29-wallet-
// node-list.md (6.3, 4.4). The module (crypto/nodus-light-wasm.c) keeps no file:
// every row it saves goes through this object, the SAME on the wallet site,
// Connect and the extension.
//
//   blocks    height -> the encoded light block (cmt_light_block_encode)
//   records   seq    -> { seq, cleared, bytes }: an attack record (K25-10).
//                       `cleared` is a plain field of the row, so that the
//                       lock can be read WITHOUT loading the module
//                       (readStoredLock) before a learned node is dialled
//                       (plan 4.1 case 7, 6.3).
//   meta      'clearNumber' -> the last clear number this store has seen (4.4);
//             'summary'     -> { height, time, hash } of the newest trusted
//                              block, written by the tab that holds the Web
//                              Lock so that another tab can read it (6.3)
//   lists     name -> a value the caller names: the node list of package W1
//
// THE PROMISE (K25-10, 6.3): a write is reported as done only after the
// transaction is COMPLETE — the promise resolves at the transaction's
// `complete` event, never at the request's success. The transaction asks for
// strict durability (IDBTransactionOptions.durability), which a browser may
// ignore; whether a write that IndexedDB reports as complete survives a kill
// of the browser is measured in Chromium (test/browser-nodus-light.js, plan
// U14). A failed or aborted transaction rejects, and the module then leaves its
// own copy as it was (nl_js_store -> st_durable in nodus-light-wasm.c).
//
// A WALLET THAT IS NOT SAVED (decision 2026-10-02-device-cache-only-when-saved.md,
// plan 6.3): the same functions over memory; nothing is written to the device,
// and everything goes with the page, the attack lock included (named in the
// plan: the two decisions cannot both hold).
//
// THE CLEAR (4.4): clearRecords(number) marks EVERY record cleared and writes
// the clear number in ONE transaction — there is no moment between the two.
// A new store begins with the number of the build (openLightStore).
//
// Names: one database per chain, `nodus-light-v1-<chain id hex>`; it collides
// with no other database of the wallet (connect/store.js names its databases
// by vault) and none of the locks (`nodus.wallet.*`). The Web Lock and the
// broadcast channel of light.js use the same suffix.

const DB_PREFIX = 'nodus-light-v1-';
const DB_VERSION = 1;
const S_BLOCKS = 'blocks';
const S_RECORDS = 'records';
const S_META = 'meta';
const S_LISTS = 'lists';
const ALL_STORES = [S_BLOCKS, S_RECORDS, S_META, S_LISTS];
const HEX64 = /^[0-9a-f]{64}$/;

export class LightStoreError extends Error {
  constructor(message, code) { super(message); this.name = 'LightStoreError'; this.code = code; }
}

export function lightDatabaseName(chainIdHex) {
  if (typeof chainIdHex !== 'string' || !HEX64.test(chainIdHex)) throw new LightStoreError('The chain id is not 64 lowercase hex characters.', 'bad-chain');
  return DB_PREFIX + chainIdHex;
}

function copyBytes(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new LightStoreError('A row is bytes.', 'bad-row');
  return new Uint8Array(bytes);                  // a copy: the caller's buffer may be reused
}

function checkHeight(height) {
  if (!Number.isSafeInteger(height) || height < 1) throw new LightStoreError('A block height is a whole number above 0.', 'bad-row');
}

function checkNumber(number) {
  if (!Number.isSafeInteger(number) || number < 0) throw new LightStoreError('A clear number is a whole number, 0 or more.', 'bad-row');
}

// ── IndexedDB ─────────────────────────────────────────────────────────────

// Resolve at the transaction's `complete`. A request's success is NOT a
// completed write.
function transactionDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new LightStoreError('A store transaction failed.', 'tx'));
    tx.onabort = () => reject(tx.error ?? new LightStoreError('A store transaction was aborted.', 'tx'));
  });
}

function requestResult(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new LightStoreError('A store request failed.', 'tx'));
  });
}

function openDatabase(idb, name) {
  return new Promise((resolve, reject) => {
    const request = idb.open(name, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(S_BLOCKS)) db.createObjectStore(S_BLOCKS);
      if (!db.objectStoreNames.contains(S_RECORDS)) db.createObjectStore(S_RECORDS);
      if (!db.objectStoreNames.contains(S_META)) db.createObjectStore(S_META);
      if (!db.objectStoreNames.contains(S_LISTS)) db.createObjectStore(S_LISTS);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new LightStoreError('The light store cannot be opened.', 'open'));
    request.onblocked = () => reject(new LightStoreError('The light store is blocked by another connection.', 'open'));
  });
}

function begin(db, stores, mode) {
  return db.transaction(stores, mode, { durability: 'strict' });
}

function idbStore(db, name) {
  let closed = false;
  const live = () => { if (closed) throw new LightStoreError('The light store is closed.', 'closed'); return db; };
  const store = {
    kind: 'indexeddb',
    name,
    async load() {
      const tx = begin(live(), ALL_STORES.filter(s => s !== S_LISTS), 'readonly');
      const keys = requestResult(tx.objectStore(S_BLOCKS).getAllKeys());
      const values = requestResult(tx.objectStore(S_BLOCKS).getAll());
      const records = requestResult(tx.objectStore(S_RECORDS).getAll());
      const clearNumber = requestResult(tx.objectStore(S_META).get('clearNumber'));
      const summary = requestResult(tx.objectStore(S_META).get('summary'));
      const [k, v, r, c, s] = await Promise.all([keys, values, records, clearNumber, summary, transactionDone(tx)]);
      const blocks = k.map((height, i) => ({ height, bytes: new Uint8Array(v[i]) })).sort((a, b) => a.height - b.height);
      const recs = r.map(row => ({ seq: row.seq, cleared: row.cleared === true, bytes: new Uint8Array(row.bytes) })).sort((a, b) => a.seq - b.seq);
      return { blocks, records: recs, clearNumber: typeof c === 'number' ? c : null, summary: s ?? null };
    },
    async putBlock(height, bytes) {
      checkHeight(height);
      const tx = begin(live(), [S_BLOCKS], 'readwrite');
      tx.objectStore(S_BLOCKS).put(copyBytes(bytes), height);
      await transactionDone(tx);
    },
    async deleteBlocks(heights) {
      if (!Array.isArray(heights)) throw new LightStoreError('Heights are a list.', 'bad-row');
      heights.forEach(checkHeight);
      const tx = begin(live(), [S_BLOCKS], 'readwrite');
      for (const h of heights) tx.objectStore(S_BLOCKS).delete(h);
      await transactionDone(tx);
    },
    async putRecord(seq, bytes) {
      checkHeight(seq);
      const tx = begin(live(), [S_RECORDS], 'readwrite');
      tx.objectStore(S_RECORDS).put({ seq, cleared: false, bytes: copyBytes(bytes) }, seq);
      await transactionDone(tx);
    },
    // Every record becomes cleared, none is deleted, and the clear number is
    // written: ONE transaction (plan 4.4 "one write"). `number` 0 writes only
    // the marks.
    async clearRecords(number) {
      checkNumber(number);
      const tx = begin(live(), [S_RECORDS, S_META], 'readwrite');
      const records = tx.objectStore(S_RECORDS);
      const meta = tx.objectStore(S_META);
      const done = transactionDone(tx);
      const cursorRequest = records.openCursor();
      cursorRequest.onsuccess = () => {
        const cursor = cursorRequest.result;
        if (!cursor) return;
        if (cursor.value.cleared !== true) cursor.update({ ...cursor.value, cleared: true });
        cursor.continue();
      };
      if (number > 0) {
        const current = meta.get('clearNumber');
        current.onsuccess = () => {
          if (typeof current.result !== 'number' || current.result < number) meta.put(number, 'clearNumber');
        };
      }
      await done;
    },
    async setClearNumber(number) {
      checkNumber(number);
      const tx = begin(live(), [S_META], 'readwrite');
      const meta = tx.objectStore(S_META);
      const current = meta.get('clearNumber');
      current.onsuccess = () => {
        if (typeof current.result !== 'number' || current.result < number) meta.put(number, 'clearNumber');
      };
      await transactionDone(tx);
    },
    async putSummary(summary) {
      if (!summary || !Number.isSafeInteger(summary.height) || !Number.isSafeInteger(summary.time)) throw new LightStoreError('A summary names a height and a time.', 'bad-row');
      const tx = begin(live(), [S_META], 'readwrite');
      tx.objectStore(S_META).put({ height: summary.height, time: summary.time, hash: summary.hash ? copyBytes(summary.hash) : null }, 'summary');
      await transactionDone(tx);
    },
    async getList(listName) {
      const tx = begin(live(), [S_LISTS], 'readonly');
      const value = requestResult(tx.objectStore(S_LISTS).get(String(listName)));
      const [v] = await Promise.all([value, transactionDone(tx)]);
      return v ?? null;
    },
    async putList(listName, value) {
      const tx = begin(live(), [S_LISTS], 'readwrite');
      tx.objectStore(S_LISTS).put(value, String(listName));
      await transactionDone(tx);
    },
    async deleteList(listName) {
      const tx = begin(live(), [S_LISTS], 'readwrite');
      tx.objectStore(S_LISTS).delete(String(listName));
      await transactionDone(tx);
    },
    async readLock() {
      const tx = begin(live(), [S_RECORDS], 'readonly');
      const rows = requestResult(tx.objectStore(S_RECORDS).getAll());
      const [r] = await Promise.all([rows, transactionDone(tx)]);
      return { total: r.length, uncleared: r.filter(row => row.cleared !== true).length };
    },
    close() { if (!closed) { closed = true; db.close(); } },
  };
  return store;
}

// ── memory (a wallet that is not saved) ───────────────────────────────────

function memoryStore(buildClearNumber) {
  const blocks = new Map();
  const records = new Map();
  const lists = new Map();
  let clearNumber = buildClearNumber;
  let summary = null;
  let closed = false;
  const live = () => { if (closed) throw new LightStoreError('The light store is closed.', 'closed'); };
  return {
    kind: 'memory',
    name: null,
    async load() {
      live();
      return {
        blocks: [...blocks].map(([height, bytes]) => ({ height, bytes: new Uint8Array(bytes) })).sort((a, b) => a.height - b.height),
        records: [...records.values()].map(r => ({ seq: r.seq, cleared: r.cleared, bytes: new Uint8Array(r.bytes) })).sort((a, b) => a.seq - b.seq),
        clearNumber,
        summary,
      };
    },
    async putBlock(height, bytes) { live(); checkHeight(height); blocks.set(height, copyBytes(bytes)); },
    async deleteBlocks(heights) {
      live();
      if (!Array.isArray(heights)) throw new LightStoreError('Heights are a list.', 'bad-row');
      heights.forEach(checkHeight);
      for (const h of heights) blocks.delete(h);
    },
    async putRecord(seq, bytes) { live(); checkHeight(seq); records.set(seq, { seq, cleared: false, bytes: copyBytes(bytes) }); },
    async clearRecords(number) {
      live();
      checkNumber(number);
      for (const r of records.values()) r.cleared = true;
      if (number > 0 && (clearNumber === null || clearNumber < number)) clearNumber = number;
    },
    async setClearNumber(number) { live(); checkNumber(number); if (clearNumber === null || clearNumber < number) clearNumber = number; },
    async putSummary(s) {
      live();
      if (!s || !Number.isSafeInteger(s.height) || !Number.isSafeInteger(s.time)) throw new LightStoreError('A summary names a height and a time.', 'bad-row');
      summary = { height: s.height, time: s.time, hash: s.hash ? copyBytes(s.hash) : null };
    },
    async getList(name) { live(); return lists.has(String(name)) ? structuredClone(lists.get(String(name))) : null; },
    async putList(name, value) { live(); lists.set(String(name), structuredClone(value)); },
    async deleteList(name) { live(); lists.delete(String(name)); },
    async readLock() { live(); const all = [...records.values()]; return { total: all.length, uncleared: all.filter(r => !r.cleared).length }; },
    close() { closed = true; },
  };
}

// ── the entry points ──────────────────────────────────────────────────────

// openLightStore({ chainId, saved, buildClearNumber, indexedDB })
//   chainId            64 lowercase hex
//   saved              true: IndexedDB. false: memory — nothing is kept (6.3)
//   buildClearNumber   the clear number of this build (the built-in file, 4.4):
//                      a store that has none begins with it
//   indexedDB          the factory (default globalThis.indexedDB)
// A saved wallet on a browser without IndexedDB is an error, never a silent
// fall back to memory: the lock could then be lost without anyone knowing.
export async function openLightStore({ chainId, saved, buildClearNumber, indexedDB: idb = globalThis.indexedDB } = {}) {
  const name = lightDatabaseName(chainId);
  checkNumber(buildClearNumber);
  if (saved === false) return memoryStore(buildClearNumber);
  if (saved !== true) throw new LightStoreError('Say whether the wallet is saved on this device.', 'bad-call');
  if (!idb || typeof idb.open !== 'function') throw new LightStoreError('This browser has no IndexedDB, so the light store cannot be kept.', 'no-indexeddb');
  const db = await openDatabase(idb, name);
  const store = idbStore(db, name);
  // a new store begins with the number of the build (plan 4.4); when reading it
  // or writing the number fails the connection is closed, not left open (a
  // leaked connection would block the deletion of the saved wallet's store)
  try {
    const loaded = await store.load();
    if (loaded.clearNumber === null) await store.setClearNumber(buildClearNumber);
  } catch (error) {
    store.close();
    throw error;
  }
  return store;
}

// readStoredLock({ chainId, indexedDB }) -> { total, uncleared } WITHOUT the
// module and without creating the database: a database that does not exist is
// no lock (the upgrade that would create it is aborted). Every tab calls this
// before every dial of a learned node, a reconnect included (plan 6.3, O4).
export async function readStoredLock({ chainId, indexedDB: idb = globalThis.indexedDB } = {}) {
  const name = lightDatabaseName(chainId);
  if (!idb || typeof idb.open !== 'function') return { total: 0, uncleared: 0 };
  const db = await new Promise((resolve, reject) => {
    const request = idb.open(name);                 // no version: never upgrades an existing one
    let absent = false;
    request.onupgradeneeded = () => { absent = true; request.transaction.abort(); };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => (absent ? resolve(null) : reject(request.error ?? new LightStoreError('The light store cannot be read.', 'open')));
    request.onblocked = () => reject(new LightStoreError('The light store is blocked by another connection.', 'open'));
  });
  if (!db) return { total: 0, uncleared: 0 };
  try {
    if (!db.objectStoreNames.contains(S_RECORDS)) return { total: 0, uncleared: 0 };
    const tx = db.transaction([S_RECORDS], 'readonly');
    const rows = requestResult(tx.objectStore(S_RECORDS).getAll());
    const [r] = await Promise.all([rows, transactionDone(tx)]);
    return { total: r.length, uncleared: r.filter(row => row.cleared !== true).length };
  } finally {
    db.close();
  }
}

// carryAttackRecords(from, to): a wallet that was open without being saved is saved now (plan 6.3): its attack
// records that are NOT cleared are written to the device store `to` before the memory store `from` is dropped, each at
// a sequence number after the last one of `to` (nothing there is overwritten). Resolves with how many were written.
export async function carryAttackRecords(from, to) {
  const rows = (await from.load()).records.filter(r => r.cleared !== true);
  if (rows.length === 0) return 0;
  let seq = (await to.load()).records.reduce((most, r) => Math.max(most, r.seq), 0) + 1;
  for (const r of rows) await to.putRecord(seq++, r.bytes);
  return rows.length;
}

// deleteLightStore({ chainId, indexedDB }): the saved wallet is deleted, so is
// its store (plan 6.3). Resolves when the database is gone.
export function deleteLightStore({ chainId, indexedDB: idb = globalThis.indexedDB } = {}) {
  const name = lightDatabaseName(chainId);
  if (!idb || typeof idb.deleteDatabase !== 'function') return Promise.resolve();
  return new Promise((resolve, reject) => {
    const request = idb.deleteDatabase(name);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error ?? new LightStoreError('The light store cannot be deleted.', 'delete'));
    request.onblocked = () => reject(new LightStoreError('The light store is in use and cannot be deleted.', 'delete'));
  });
}
