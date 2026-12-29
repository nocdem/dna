// The light store's rows (src/nodus/light-store.js), the part that does not need
// a browser: the MEMORY variant (a wallet that is not saved) and the rules both
// variants share. What this proves: blocks, records and lists round-trip as
// copies; a record is "cleared" only through clearRecords, which marks EVERY
// record and writes the clear number in the same call; the clear number never
// goes down; a store begins with the number of the build; a saved wallet on a
// browser without IndexedDB is an error (never a silent memory store); a
// database that does not exist is no lock (readStoredLock creates nothing).
// NOT proved here: that a write survives a restart, two tabs, a killed browser —
// those need the real IndexedDB: test/browser-nodus-light.js (Chromium). How it
// could pass falsely: the memory variant is not IndexedDB. Leaves behind: nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { openLightStore, readStoredLock, lightDatabaseName, LightStoreError } from '../src/nodus/light-store.js';
import { fakeIndexedDB } from './nodus-light-harness.js';

const CHAIN = 'cd'.repeat(32);
const bytes = (...v) => Uint8Array.from(v);

test('a store begins with the number of the build and holds copies of what it is given', async () => {
  const s = await openLightStore({ chainId: CHAIN, saved: false, buildClearNumber: 3 });
  const row = bytes(1, 2, 3);
  await s.putBlock(5, row);
  row[0] = 9;
  const loaded = await s.load();
  assert.equal(loaded.clearNumber, 3);
  assert.deepEqual([...loaded.blocks[0].bytes], [1, 2, 3]);
  await s.putBlock(2, bytes(7));
  assert.deepEqual((await s.load()).blocks.map(b => b.height), [2, 5], 'ascending');
  await s.deleteBlocks([2]);
  assert.deepEqual((await s.load()).blocks.map(b => b.height), [5]);
});

test('clearRecords marks every record and writes the number; the number never goes down', async () => {
  const s = await openLightStore({ chainId: CHAIN, saved: false, buildClearNumber: 1 });
  await s.putRecord(1, bytes(1));
  await s.putRecord(2, bytes(2));
  assert.deepEqual(await s.readLock(), { total: 2, uncleared: 2 });
  await s.clearRecords(5);
  assert.deepEqual(await s.readLock(), { total: 2, uncleared: 0 }, 'none is deleted');
  assert.equal((await s.load()).clearNumber, 5);
  await s.putRecord(3, bytes(3));                         // an older build records an attack afterwards
  assert.deepEqual(await s.readLock(), { total: 3, uncleared: 1 });
  await s.setClearNumber(2);
  assert.equal((await s.load()).clearNumber, 5, 'a lower number is ignored');
});

test('the list row of package W1 is one row the caller names, kept as a copy', async () => {
  const s = await openLightStore({ chainId: CHAIN, saved: false, buildClearNumber: 1 });
  const value = { nodes: [{ pin: 'aa' }] };
  await s.putList('node-book', value);
  value.nodes[0].pin = 'bb';
  assert.deepEqual(await s.getList('node-book'), { nodes: [{ pin: 'aa' }] });
  await s.deleteList('node-book');
  assert.equal(await s.getList('node-book'), null);
});

test('bad rows and a closed store are refused', async () => {
  const s = await openLightStore({ chainId: CHAIN, saved: false, buildClearNumber: 1 });
  await assert.rejects(s.putBlock(0, bytes(1)), LightStoreError);
  await assert.rejects(s.putBlock(1, [1]), LightStoreError);
  await assert.rejects(s.clearRecords(-1), LightStoreError);
  s.close();
  await assert.rejects(s.load(), LightStoreError);
  assert.throws(() => lightDatabaseName('xyz'), LightStoreError);
});

test('a saved wallet without IndexedDB is an error, and a missing database is no lock', async () => {
  await assert.rejects(openLightStore({ chainId: CHAIN, saved: true, buildClearNumber: 1, indexedDB: null }), /no IndexedDB/);
  assert.deepEqual(await readStoredLock({ chainId: CHAIN, indexedDB: null }), { total: 0, uncleared: 0 });
  await assert.rejects(openLightStore({ chainId: CHAIN, buildClearNumber: 1 }), LightStoreError);
});

// With the IndexedDB STAND-IN of the harness (in memory; it counts the connections
// it opens and closes): what it can show about the store's own code.
test('the store closes its connection when reading it fails, and reads no lock into existence', async () => {
  const idb = fakeIndexedDB();
  idb.log.failTransaction = true;                      // a database whose transactions cannot be made
  await assert.rejects(openLightStore({ chainId: CHAIN, saved: true, buildClearNumber: 1, indexedDB: idb }), /no transaction/);
  assert.equal(idb.log.opened, 1);
  assert.equal(idb.log.closed, 1, 'the connection was closed, not left open');
  // a lock is read from a database that is not there without creating one
  const fresh = fakeIndexedDB();
  assert.deepEqual(await readStoredLock({ chainId: CHAIN, indexedDB: fresh }), { total: 0, uncleared: 0 });
  assert.equal(fresh.dbs.size, 0, 'no database was created');
  assert.equal(fresh.log.created, 0);
});

test('the lock is read from the rows of a stored database without the module', async () => {
  const idb = fakeIndexedDB();
  const s = await openLightStore({ chainId: CHAIN, saved: true, buildClearNumber: 1, indexedDB: idb });
  await s.putRecord(1, bytes(1));
  s.close();
  assert.deepEqual(await readStoredLock({ chainId: CHAIN, indexedDB: idb }), { total: 1, uncleared: 1 });
  const again = await openLightStore({ chainId: CHAIN, saved: true, buildClearNumber: 1, indexedDB: idb });
  await again.clearRecords(5);
  again.close();
  assert.deepEqual(await readStoredLock({ chainId: CHAIN, indexedDB: idb }), { total: 1, uncleared: 0 });
  assert.equal(idb.log.opened, idb.log.closed, 'no connection is left open');
});
