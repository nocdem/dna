// The connection of Connect's own page (src/connect/ui/connection.js), which keeps no recovery words: the same client leaves a node and
// connects again. Plan docs/plans/approved/2026-12-29-wallet-node-list.md 4.1 case 7, 6.8, 9.2.
// What this proves, with a fake client and list: a failed attempt is tried again after the growing wait; leave() closes and connects
// again, and does nothing without a session or after the page closed; an attempt that ends at a learned node although two signed
// histories were found meanwhile is closed at once and made again; Messages is told only of a connection that stays.
// How it can pass falsely: the client is a stand-in (disconnect: test/nodus-send.test.js; the module: test/browser-connect-node.js
// step 13); that the page hands onLeave and onLocked to leave() is read in the source by the last test. Leaves behind: nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createConnection, RETRY_MS } from '../src/connect/ui/connection.js';

function world({ nodes = ['entry'], locked = false } = {}) {
  const w = { log: [], locked, alive: true, waits: [] };
  const client = {
    state: 'identified', identified: true, at: '',
    async connectNetwork() {
      const next = nodes.length > 1 ? nodes.shift() : nodes[0];
      w.log.push(`connect ${next}`);
      if (next === 'nobody') throw new Error('no node');
      w.during?.(); client.at = next; client.state = 'ready';
    },
    async disconnect() { w.log.push('disconnect'); client.state = 'identified'; client.at = ''; },
    serverFingerprint: () => client.at
  };
  const connection = createConnection({ client, alive: () => w.alive, list: () => ({ status: () => ({ locked: w.locked }), isEntry: fp => fp === 'entry' }),
    onReady: () => w.log.push(`ready ${client.at}`), onFailed: seconds => w.log.push(`wait ${seconds}`), sleep: async ms => { w.waits.push(ms); w.asleep?.(); } });
  return Object.assign(w, { client, connection });
}

test('a failed attempt is tried again after a growing wait, and Messages hears of the connection once', async () => {
  const w = world({ nodes: ['nobody', 'nobody', 'learned'] });
  await w.connection.loop();
  assert.deepEqual(w.log, ['connect nobody', 'wait 5', 'connect nobody', 'wait 10', 'connect learned', 'ready learned']);
  assert.deepEqual(w.waits, RETRY_MS.slice(0, 2));
});

test('leaving a node: the connection is closed and made again; without a session, or on a closed page, nothing happens', async () => {
  const w = world({ nodes: ['learned', 'entry'] });
  await w.connection.leave(); assert.deepEqual(w.log, [], 'no session yet');
  await w.connection.loop(); w.log.length = 0;
  await w.connection.leave(); assert.deepEqual(w.log, ['disconnect', 'connect entry', 'ready entry']);
  w.log.length = 0; w.alive = false; await w.connection.leave(); assert.deepEqual(w.log, []);
});

test('two signed histories found while the attempt runs: it does not stay at a learned node', async () => {
  const w = world({ nodes: ['learned', 'entry'] });
  w.during = () => { w.locked = true; };
  await w.connection.loop();
  assert.deepEqual(w.log, ['connect learned', 'disconnect', 'connect entry', 'ready entry']);
});

test('the page closed during the wait: no further attempt', async () => {
  const w = world({ nodes: ['nobody'] }); w.asleep = () => { w.alive = false; };
  await w.connection.loop(); assert.deepEqual(w.log, ['connect nobody', 'wait 5']);
});

test('the page leaves its node for a false proof and for two signed histories, and is not closed by either (read in the source)', () => {
  const source = readFileSync(new URL('../src/connect/ui/standalone.js', import.meta.url), 'utf8');
  assert.match(source, /onLocked: \(\{ recycle \}\) => \{ if \(nodeList === list && recycle\) void connection\?\.leave\(\); \}/);
  assert.match(source, /onLeave: \(\) => \{ if \(nodeList === list\) void connection\?\.leave\(\); \}/);
});
