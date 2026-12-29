import test from 'node:test';
import assert from 'node:assert/strict';
import { walletSession, phrase, address, input, intent } from './fixtures/wallet-session.js';
import { identityKeyFor, parseIdentity, serializeIdentity } from '../../src/activity-storage.js';
import { IDENTITY_KEY } from '../../src/vault.js';
// Which own name the background keeps, and when it asks the network again (package W2 of
// docs/plans/approved/2026-12-29-wallet-node-list.md, section 9 row "Address to name"): a PROVEN name is kept, answered at once and not
// proven twice in a session; a name only one node reported is never kept, so every read of it waits for the network. The real adapter and
// session are used; the Nodus module's nameOf is a controllable fixture and the light client is the stand-in of
// test/nodus-mock-module.js (`proves`); no network, no flags, nothing left on disk. The tests falsely pass if the fixture's nameOf were
// never reached: the call counts below guard that.
const module = nameOf => ({
  nameOf,
  async nameLookup() { return { found: false, committedHeight: '10' }; },
  async profileAddress() { throw new Error('Unexpected profile read.'); },
  async namePrices() { return { prices: ['100', '100', '100', '100'], scheduled: [] }; },
  async rulesetInfo() { return { generation: '2', tip: '10', gen2Height: '0' }; },
  async nameBuild(request) { return { envelope: Uint8Array.of(1, 2), intentId: intent, decoded: { name: request.name, owner: address,
    chainId: '12'.repeat(32), inputs: [input], price: '100', fee: '1', change: '499999899', expiryHeight: request.expiryHeight } }; },
});
const turns = async () => { for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve)); };

const answer = name => ({ found: true, name, committedHeight: '10', registeredHeight: '5' });
// A saved record whose name was proven in an earlier session (the own address among the peers, src/background/nodus.js provenKeptName).
const provenBefore = name => async ({ values, id }) => {
  values[IDENTITY_KEY] = await serializeIdentity(id, { name, addresses: { nodus: address }, peers: { [address]: name } }, await identityKeyFor(phrase, id));
};

// Fails if the page had to wait for the network although a proven name is kept, or if the kept name were never checked again.
test('a name proven in an earlier session is served at once and proven again in the background, one read at a time', async t => {
  let reads = 0, release; const hold = new Promise(resolve => { release = resolve; });
  const { nodus, lockCoordinator } = await walletSession(t, { proves: true, beforeOpen: provenBefore('first'), module: module(async () => { reads++; await hold; return answer('second'); }) });
  assert.deepEqual(await nodus.getOwnName(), { found: true, name: 'first' });
  assert.deepEqual(await nodus.getOwnName(), { found: true, name: 'first' });
  await turns(); assert.equal(reads, 1, 'one background read while the first is still in flight');
  release(); await turns();
  assert.deepEqual(await nodus.getOwnName(), { found: true, name: 'second' }, 'the background read refreshed the kept name');
  await turns(); assert.equal(reads, 1, 'proven in this session: the node is not asked again');
  await lockCoordinator.lock();
  await assert.rejects(nodus.getOwnName(), /locked/i);
});

test('a name that is not found is not kept, so the next read still waits for the network; a proven one is kept', async t => {
  let reads = 0, found = false;
  const { nodus } = await walletSession(t, { proves: true, module: module(async () => { reads++; return found ? answer('later') : { found: false, committedHeight: '10' }; }) });
  assert.deepEqual(await nodus.getOwnName(), { found: false }); assert.deepEqual(await nodus.getOwnName(), { found: false });
  assert.equal(reads, 2);
  found = true; assert.deepEqual(await nodus.getOwnName(), { found: true, name: 'later' }); assert.equal(reads, 3);
  assert.deepEqual(await nodus.getOwnName(), { found: true, name: 'later' }); await turns(); assert.equal(reads, 3, 'answered from the proven name');
});

// No light client, so no proof: the entry node's word is shown with its mark and is kept nowhere. Fails if it were kept (the second read
// would not reach the network) or saved.
test('a name only one node reports is marked, not kept and not saved', async t => {
  let reads = 0;
  const { nodus, values, id } = await walletSession(t, { module: module(async () => { reads++; return answer('spoken'); }) });
  assert.deepEqual(await nodus.getOwnName(), { found: true, name: 'spoken', reportedByOne: true });
  assert.deepEqual(await nodus.getOwnName(), { found: true, name: 'spoken', reportedByOne: true }); assert.equal(reads, 2);
  assert.equal(nodus.getState().keptOwnName, ''); await nodus.keepBalances({});
  assert.equal((await parseIdentity(values[IDENTITY_KEY], id, await identityKeyFor(phrase, id))).name, undefined);
});

// Proves the proven name outlives a failed background read (the next read is still answered at once from it, with a new background read
// each time, so the slot is not stuck) and a node's "no name", which nobody can prove. A kept name WITHOUT a proof is removed by "no
// name": kept-identity.test.js. Falsely passes if the background read never ran; the read counts guard that.
test('a proven own name survives a read that fails and a node that says there is none', async t => {
  let reads = 0, mode = 'fail';
  const { nodus } = await walletSession(t, { proves: true, beforeOpen: provenBefore('kept'), module: module(async () => {
    reads++;
    if (mode === 'fail') throw new Error('network error');
    return { found: false, committedHeight: '10' };
  }) });
  assert.deepEqual(await nodus.getOwnName(), { found: true, name: 'kept' }); await turns(); assert.equal(reads, 1);
  mode = 'missing';
  assert.deepEqual(await nodus.getOwnName(), { found: true, name: 'kept' }); await turns(); assert.equal(reads, 2);
  assert.deepEqual(await nodus.getOwnName(), { found: true, name: 'kept' }); await turns(); assert.equal(reads, 3);
  assert.equal(nodus.getState().keptOwnName, 'kept');
});
