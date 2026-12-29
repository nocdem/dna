// The extension deletes the light store (the chain's blocks and the node list, src/nodus/light-store.js) together
// with the saved wallet (docs/plans/approved/2026-12-29-wallet-node-list.md 6.3).
// What this proves: createNodus(...).forgetLightStore() deletes the database named for the chain id of the built-in
// network; a failure of the deletion does not throw (the deletion of the wallet goes on); and the background's
// deleteVault calls it AFTER the vault was deleted (source order of extension/src/background/index.js).
// How it can pass falsely: the indexedDB is a stand-in that only records the name, so it shows what is asked of the
// browser, not that Chromium removes the database (the Chromium test of package H1 does). The last test reads the
// source: the whole background needs a browser to run.
// Leaves behind: nothing (the stand-in is removed from globalThis).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createNodus } from '../src/background/nodus.js';
import { createLockCoordinator } from '../src/background/lock.js';
import { NODUS_BUILT_IN } from '../../src/nodus/send-module.js';

function nodusWith() {
  const storage = { async get() { return {}; }, async set() {}, async remove() {} };
  return createNodus({ storage, lockCoordinator: createLockCoordinator(), getAddresses: () => ({}), factory: async () => { throw new Error('no module'); }, getWords: () => '' });
}

test('forgetLightStore deletes the light database of the built-in chain', async t => {
  const asked = [];
  globalThis.indexedDB = { deleteDatabase(name) { asked.push(name); const request = {}; queueMicrotask(() => request.onsuccess?.()); return request; } };
  t.after(() => { delete globalThis.indexedDB; });
  await nodusWith().forgetLightStore();
  assert.deepEqual(asked, [`nodus-light-v1-${NODUS_BUILT_IN.chainId}`]);
});

test('a failed deletion of the store never throws', async t => {
  globalThis.indexedDB = { deleteDatabase() { const request = { error: new Error('blocked') }; queueMicrotask(() => request.onerror?.()); return request; } };
  t.after(() => { delete globalThis.indexedDB; });
  await assert.doesNotReject(nodusWith().forgetLightStore());
});

test('deleteVault deletes the light store after the vault', () => {
  const source = readFileSync(new URL('../src/background/index.js', import.meta.url), 'utf8');
  const vault = source.indexOf('await vaultStore.deleteVault();'), light = source.indexOf('await nodus.forgetLightStore?.();');
  assert.ok(vault > 0 && light > vault);
});
