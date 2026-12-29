// The REAL module's rules for "one key per address" (crypto/nodus-send-wasm.c nsw_net_add_server, nsw_net_replace,
// nsw_server_fp; docs/plans/approved/2026-12-29-wallet-node-list.md 6.4 points 1 to 3).
// What this proves, in node, with the real C module of the parity build: an address is added together with its one key
// and is refused when it is listed twice, when the key is not 128 hex, when the list is full (8), when the plain
// endpoint or key lists were used already (the two ways are never mixed) and, the other way round, when a key
// per address exists; nsw_net_replace empties the list and the chain stays; the identity step needs an address and a
// key per address but no separate key list; the key hash of the connected node is "" while no session is open.
// What it cannot prove: that the C client then refuses a node whose key belongs to another address at the dial
// (nodus/tests/test_client_pin.c does, at the client's own level) and the refusal of a replace while a client
// exists (that needs a node to connect to: package H1's browser test).
// Needs the parity build (`scripts/build-nodus-send-wasm.sh parity`, NODUS_SEND_PARITY_OUT, as
// test/nodus-send-wasm.test.js); without it these tests SKIP — a skip is missing coverage, never a pass.
// Leaves behind: nothing (the module lives in this process).
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const PARITY_OUT = process.env.NODUS_SEND_PARITY_OUT || '';
const skip = PARITY_OUT && existsSync(join(PARITY_OUT, 'send-node.mjs')) ? false : 'NODUS_SEND_PARITY_OUT with send-node.mjs is not set (see test/nodus-send-wasm.test.js): the real module was not run';
const CHAIN = '22'.repeat(32);
const key = i => i.toString(16).padStart(128, '0');

async function load() {
  const { default: create } = await import(pathToFileURL(join(PARITY_OUT, 'send-node.mjs')).href);
  const M = await create();
  const num = (name, types = [], args = []) => M.ccall(name, 'number', types, args);
  const str = (name, types = [], args = []) => M.ccall(name, 'string', types, args);
  const add = (ip, port, k) => num('nsw_net_add_server', ['string', 'number', 'string'], [ip, port, k]);
  return { M, num, str, add };
}

test('an address and its key are added together; a repeat, a bad key and a ninth address are refused', { skip }, async () => {
  const { num, str, add } = await load();
  assert.equal(num('nsw_net_reset'), 0);
  assert.equal(num('nsw_net_set_chain', ['string'], [CHAIN]), 0);
  assert.equal(add('203.0.113.1', 443, key(1)), 0);
  assert.equal(add('203.0.113.1', 443, key(2)), -1, 'the same address twice');
  assert.match(str('nsw_error'), /listed twice/);
  assert.equal(add('203.0.113.2', 443, 'ab'), -1, 'a key that is not 128 hex');
  assert.equal(add('203.0.113.2', 0, key(2)), -1, 'port 0');
  assert.equal(add('', 443, key(2)), -1, 'no address');
  for (let i = 2; i <= 8; i++) assert.equal(add(`203.0.113.${i}`, 443, key(i)), 0, `address ${i}`);
  assert.equal(add('203.0.113.9', 443, key(9)), -1, 'a ninth address');
  assert.match(str('nsw_error'), /Too many/);
});

test('the two ways to name the nodes are never mixed', { skip }, async () => {
  const a = await load();
  assert.equal(a.num('nsw_net_reset'), 0);
  assert.equal(a.add('203.0.113.1', 443, key(1)), 0);
  assert.equal(a.num('nsw_net_add_endpoint', ['string', 'number'], ['203.0.113.2', 443]), -1, 'a plain address after a paired one');
  assert.equal(a.num('nsw_net_add_pin', ['string'], [key(2)]), -1, 'a loose key after a paired address');
  assert.match(a.str('nsw_error'), /one key for each address/);
  const b = await load();
  assert.equal(b.num('nsw_net_reset'), 0);
  assert.equal(b.num('nsw_net_add_pin', ['string'], [key(1)]), 0);
  assert.equal(b.add('203.0.113.1', 443, key(1)), -1, 'a paired address after a loose key');
  const c = await load();
  assert.equal(c.num('nsw_net_reset'), 0);
  assert.equal(c.num('nsw_net_add_endpoint', ['string', 'number'], ['203.0.113.1', 443]), 0);
  assert.equal(c.num('nsw_net_add_pin', ['string'], [key(1)]), 0, 'the plain ways still work as before');
  // a plain address and no key yet: a paired address would leave that one with an empty key
  const d = await load();
  assert.equal(d.num('nsw_net_reset'), 0);
  assert.equal(d.num('nsw_net_add_endpoint', ['string', 'number'], ['203.0.113.1', 443]), 0);
  assert.equal(d.add('203.0.113.2', 443, key(2)), -1, 'a paired address after a plain address');
  assert.match(d.str('nsw_error'), /the plain way already/);
});

test('nsw_net_replace empties the list and leaves the chain; a new list can be set', { skip }, async () => {
  const { num, str, add } = await load();
  assert.equal(num('nsw_net_reset'), 0);
  assert.equal(num('nsw_net_set_chain', ['string'], [CHAIN]), 0);
  for (let i = 1; i <= 8; i++) assert.equal(add(`203.0.113.${i}`, 443, key(i)), 0);
  assert.equal(add('203.0.113.9', 443, key(9)), -1);
  assert.equal(num('nsw_net_replace'), 0);
  for (let i = 1; i <= 8; i++) assert.equal(add(`203.0.113.${i}`, 443, key(i + 10)), 0, `address ${i} again with another key`);
  assert.equal(num('nsw_net_replace'), 0);
  assert.equal(num('nsw_net_add_pin', ['string'], [key(1)]), 0, 'after a replace the plain ways are open again');
  assert.equal(str('nsw_server_fp'), '', 'no session: no key hash');
});

test('the identity step needs an address with a key, and nothing else', { skip }, async () => {
  const { M, num, add } = await load();
  assert.equal(num('nsw_net_reset'), 0);
  assert.equal(num('nsw_net_set_chain', ['string'], [CHAIN]), 0);
  M.HEAPU8.set(new Uint8Array(32).fill(7), num('nsw_seed_buf'));
  assert.equal(num('nsw_identify'), -1, 'no address yet');
  const fresh = await load();
  assert.equal(fresh.num('nsw_net_reset'), 0);
  assert.equal(fresh.num('nsw_net_set_chain', ['string'], [CHAIN]), 0);
  assert.equal(fresh.add('203.0.113.1', 443, key(1)), 0);
  fresh.M.HEAPU8.set(new Uint8Array(32).fill(7), fresh.num('nsw_seed_buf'));
  assert.equal(fresh.num('nsw_identify'), 0, 'an address with its key is enough');
  // after the identity exists, the addresses may still change while no client does
  assert.equal(fresh.num('nsw_net_replace'), 0);
  assert.equal(fresh.add('203.0.113.2', 443, key(2)), 0);
  assert.equal(add('203.0.113.1', 443, key(1)), 0, 'an identity step that was refused leaves the list open to its first address');
});
