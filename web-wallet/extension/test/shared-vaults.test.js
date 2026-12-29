import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createSharedVaults, SHARED_READS } from '../src/background/shared-vaults.js';

// Package H call inventory is checked against the reference itself. No flags,
// network/artifacts. A hand-maintained subset alone could falsely pass.
test('shared vault bridge covers every reference client operation and reviews signing before use', async () => {
  // The reference is the vault panel of the web wallet AND the extension's own page: the web wallet's panel proves a member's name
  // itself (src/nodus/proven-names.js) and no longer calls client.nameOf; the extension's page asks the background for it.
  const source = readFileSync(new URL('../../src/vaults/ui.js', import.meta.url), 'utf8') + readFileSync(new URL('../src/ui/vaults-page.js', import.meta.url), 'utf8');
  const methods = [...new Set([...source.matchAll(/client\.([A-Za-z]+)\s*\(/g)].map(match => match[1]))].sort();
  assert.deepEqual(methods, [...SHARED_READS, 'vaultApprove', 'vaultSubmit'].sort());
  const calls = [], request = { digest: 'ab'.repeat(64) }, review = { digest: request.digest, outputs: [{ owner: 'cd'.repeat(64), amount: '100', change: false }], fee: '1', expiryHeight: '99', inputs: ['ef'.repeat(64)] };
  const client = { state: 'ready', vaultable: true, nameable: true };
  for (const method of methods) client[method] = async fields => { calls.push([method, fields]); return method === 'vaultReview' ? review : { method }; };
  const session = { client }, api = createSharedVaults({ active: () => session });
  for (const method of SHARED_READS.filter(method => method !== 'nameOf')) assert.deepEqual(await api.read(method, {}), method === 'vaultReview' ? review : { method });
  // a member's name is answered by the background after its proof (package W2): a client with no light client counts as before
  client.nameOf = async fields => { calls.push(['nameOf', fields]); return { found: false, committedHeight: '5' }; };
  assert.deepEqual(await api.read('nameOf', { owner: 'ab'.repeat(64) }), { found: false, committedHeight: '5' });
  assert.deepEqual(calls.filter(call => call[0] === 'nameOf'), [['nameOf', { owner: 'ab'.repeat(64) }]]);
  for (const method of ['vaultApprove', 'vaultSubmit']) {
    const prepared = await api.prepare(method, { descriptor: 'public-fixture', request, digest: request.digest });
    assert.equal(calls.some(call => call[0] === method), false);
    assert.ok(prepared.review.some(([label, value]) => label === 'Pay to' && value === review.outputs[0].owner));
    assert.deepEqual(await api.confirm(prepared.id), { method });
    await assert.rejects(api.confirm(prepared.id), /closed/);
  }
  const prepared = await api.prepare('vaultApprove', { request, digest: request.digest }); api.lock();
  await assert.rejects(api.confirm(prepared.id), /closed/);
  await assert.rejects(api.read('vaultApprove', {}), /Unsupported/);
});
