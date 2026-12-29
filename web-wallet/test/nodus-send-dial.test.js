// One key per address, and addresses that change between two connection attempts — the page's side
// (docs/plans/approved/2026-12-29-wallet-node-list.md 5.1 "Choosing", 6.4 points 1 to 3, 6.3 "the lock ... also
// after a reconnect"; src/nodus/send-module.js `dial`).
// What this proves, with a STUB glue (no WASM): a module made with `dial` hands the C module each address WITH ITS
// OWN key (nsw_net_add_server) and never the plain endpoint and key lists; the first attempt uses the addresses it was
// made with; every later attempt takes the next three the source gives, replacing the list (nsw_net_replace) before
// the connect; what came of each attempt (the addresses and the key hash that answered) is told to the source; the
// keepalive, which is what redials after a drop, refuses to run while a learned address is in the list and the
// stored lock forbids it, and asks nothing when only entry nodes are in it; the module without `dial` is as it was;
// the shape check of an attempt; the built-in attempt (no node book registered) is three browser entries, each with
// its own key; the time one attempt may take (three silent addresses, 4 s for the connection and 4 s for the
// handshake each) is inside the 30 s bound of the client.
// How it can pass falsely: the stub answers 0 to every export, so these tests show what the page hands to the module
// and in which order, not that the C client then refuses a wrong key at an address (test/nodus-send-pairs-wasm.test.js
// runs the real module when the parity build exists, and nodus/tests/test_client_pin.c pins the client's side).
// Leaves behind: nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  createNodusSendModule, NODUS_SEND_NETWORK, NODUS_BUILT_IN, checkDialAddresses, builtInAddresses, NODUS_LEARNED_LOCKED_TEXT,
} from '../src/nodus/send-module.js';
import { NODUS_CONNECT_BOUND_MS } from '../src/nodus/client.js';

const pin = i => i.toString(16).padStart(128, '0');
const addr = (i, entry) => ({ host: `20.0.0.${i}`, port: 443, pin: pin(i), entry });

// the glue: records every call; `answers` maps an export to a value or a function of the call number
function stubGlue(answers = {}) {
  const calls = [];
  const count = {};
  const M = {
    HEAPU8: new Uint8Array(1 << 16),
    ccall(name, ret, types, args) {
      calls.push([name, args]);
      count[name] = (count[name] ?? 0) + 1;
      const a = answers[name];
      const value = typeof a === 'function' ? a(count[name], args) : a;
      if (value !== undefined) return value;
      return ret === 'string' ? '' : 0;
    },
  };
  return { calls, M, loadGlue: async () => ({ default: async () => M }) };
}
const names = calls => calls.map(([n]) => n);

test('a module made with `dial` hands each address its own key, and no plain endpoint or key list', async () => {
  const glue = stubGlue();
  const addresses = [addr(1, true), addr(2, false), addr(3, true)];
  await createNodusSendModule(NODUS_SEND_NETWORK, { loadGlue: glue.loadGlue, dial: { addresses } });
  const servers = glue.calls.filter(([n]) => n === 'nsw_net_add_server').map(([, a]) => a);
  assert.deepEqual(servers, addresses.map(a => [a.host, a.port, a.pin]));
  assert.ok(!names(glue.calls).includes('nsw_net_add_endpoint'));
  assert.ok(!names(glue.calls).includes('nsw_net_add_pin'));
  assert.deepEqual(glue.calls.filter(([n]) => n === 'nsw_net_set_chain').map(([, a]) => a[0]), [NODUS_SEND_NETWORK.chainId]);
});

test('without `dial` the module is made as before: the endpoints and every key', async () => {
  const glue = stubGlue();
  await createNodusSendModule(NODUS_SEND_NETWORK, { loadGlue: glue.loadGlue, startIndex: 0 });
  assert.ok(names(glue.calls).includes('nsw_net_add_endpoint'));
  assert.ok(names(glue.calls).includes('nsw_net_add_pin'));
  assert.ok(!names(glue.calls).includes('nsw_net_add_server'));
});

test('the first attempt uses the addresses the module was made with; each later one takes the next addresses the source gives', async () => {
  const glue = stubGlue({ nsw_connect: n => (n === 1 ? -1 : 0), nsw_server_fp: pin(5) });
  const told = [];
  const batches = [[addr(4, true), addr(5, false), addr(6, true)], [addr(7, true), addr(8, true), addr(9, true)]];
  let given = 0;
  const source = { attempt: async () => batches[given++], noted: info => told.push(info) };
  const mod = await createNodusSendModule(NODUS_SEND_NETWORK, { loadGlue: glue.loadGlue, dial: { addresses: [addr(1, true), addr(2, true), addr(3, true)], source } });
  const connect = glue.calls.length;
  await assert.rejects(mod.connectNetwork(), /./, 'the first attempt fails');
  assert.equal(given, 0, 'no new addresses for the first attempt');
  assert.ok(!names(glue.calls.slice(connect)).includes('nsw_net_replace'));
  await mod.connectNetwork();                                       // the second attempt succeeds
  assert.equal(given, 1);
  const after = glue.calls.slice(connect).map(([n, a]) => (n === 'nsw_net_add_server' ? `${n}:${a[0]}` : n));
  const second = after.slice(after.lastIndexOf('nsw_net_replace'));
  assert.deepEqual(second, ['nsw_net_replace', 'nsw_net_add_server:20.0.0.4', 'nsw_net_add_server:20.0.0.5', 'nsw_net_add_server:20.0.0.6', 'nsw_connect', 'nsw_server_fp'],
    'the list is replaced, then filled, then the connect — the module accepts that only while no client exists');
  assert.equal(told.length, 2);
  assert.deepEqual(told[0], { addresses: told[0].addresses, connected: '' });
  assert.deepEqual(told[0].addresses.map(a => a.host), ['20.0.0.1', '20.0.0.2', '20.0.0.3']);
  assert.equal(told[1].connected, pin(5));
  assert.deepEqual(told[1].addresses.map(a => a.host), ['20.0.0.4', '20.0.0.5', '20.0.0.6']);
  await mod.connectNetwork();                                       // a third call: the next addresses again
  assert.equal(given, 2);
});

test('a failed connect is told as "nobody answered"; the one-step unlock says the same', async () => {
  const glue = stubGlue({ nsw_unlock: -1 });
  const told = [];
  const mod = await createNodusSendModule(NODUS_SEND_NETWORK, { loadGlue: glue.loadGlue, dial: { addresses: [addr(1, true), addr(2, true)], source: { noted: info => told.push(info) } } });
  await assert.rejects(mod.unlock({ seed: new Uint8Array(32) }), /./);
  assert.equal(told.length, 1);
  assert.equal(told[0].connected, '');
});

test('the keepalive redials: with a learned address in the list it asks the lock first, and refuses when the lock holds', async () => {
  for (const [list, allowed, expectTick, expectGateCalls] of [
    [[addr(1, true), addr(2, false)], true, true, 1],
    [[addr(1, true), addr(2, false)], false, false, 1],
    [[addr(1, true), addr(2, true), addr(3, true)], false, true, 0],       // entry nodes only: the lock is not asked
  ]) {
    const glue = stubGlue();
    let gateCalls = 0;
    const source = { gate: async () => { gateCalls++; return allowed; } };
    const mod = await createNodusSendModule(NODUS_SEND_NETWORK, { loadGlue: glue.loadGlue, dial: { addresses: list, source } });
    if (expectTick) {
      await mod.tick();
      assert.ok(names(glue.calls).includes('nsw_tick'));
    } else {
      await assert.rejects(mod.tick(), error => error.message === NODUS_LEARNED_LOCKED_TEXT);
      assert.ok(!names(glue.calls).includes('nsw_tick'), 'the module is not asked to redial');
    }
    assert.equal(gateCalls, expectGateCalls);
  }
});

// The first addresses are chosen before the module is loaded, which takes a moment. Fails on the code before the change: the lock was
// not read again, and the first connection went to a learned node.
test('the first connection asks the lock again when a learned node is among its addresses, and takes new ones when it holds', async () => {
  for (const [list, allowed, expectNew] of [[[addr(1, true), addr(2, false)], false, true], [[addr(1, true), addr(2, false)], true, false], [[addr(1, true)], false, false]]) {
    const glue = stubGlue(); let given = 0;
    const source = { gate: async () => allowed, attempt: async () => { given++; return [addr(3, true)]; }, noted() {} };
    const mod = await createNodusSendModule(NODUS_SEND_NETWORK, { loadGlue: glue.loadGlue, dial: { addresses: list, source } });
    await mod.connectNetwork(); assert.equal(given, expectNew ? 1 : 0, JSON.stringify([list.length, allowed]));
  }
});

test('the key hash of the connected node is asked of the module', async () => {
  const glue = stubGlue({ nsw_server_fp: pin(9) });
  const mod = await createNodusSendModule(NODUS_SEND_NETWORK, { loadGlue: glue.loadGlue, dial: { addresses: [addr(1, true)] } });
  assert.equal(mod.serverFingerprint(), pin(9));
});

test('the addresses of an attempt are checked: 1 to 8, IPv4, a port, a key of 128 hex, none twice', () => {
  const ok = checkDialAddresses([addr(1, true), addr(2, false)]);
  assert.equal(ok.length, 2);
  assert.ok(Object.isFrozen(ok[0]));
  assert.equal(ok[1].entry, false);
  const bad = [
    null, [], Array.from({ length: 9 }, (_, i) => addr(i + 1, true)), [{ ...addr(1, true), host: 'node.example' }], [{ ...addr(1, true), port: 0 }],
    [{ ...addr(1, true), port: '443' }], [{ ...addr(1, true), pin: 'ab' }], [{ ...addr(1, true), pin: pin(1).toUpperCase().replace(/0/g, 'G') }], [addr(1, true), addr(1, true)],
  ];
  for (const list of bad) assert.throws(() => checkDialAddresses(list), /Nodus addresses/, JSON.stringify(list)?.slice(0, 60));
});

test('the built-in attempt is three browser entries, each with its own key, and EU-6 is never in it', () => {
  for (let i = 0; i < 30; i++) {
    const a = builtInAddresses();
    assert.equal(a.length, 3);
    assert.equal(new Set(a.map(x => x.pin)).size, 3);
    for (const x of a) {
      const entry = NODUS_BUILT_IN.entries.find(e => e.pin === x.pin);
      assert.ok(entry && entry.web && entry.host === x.host && x.port === 443 && x.entry === true, `${x.host} belongs to its key`);
    }
  }
  assert.ok(!Array.from({ length: 60 }, () => builtInAddresses()).flat().some(x => x.host === '75.119.141.51'));
  // deterministic with a given random
  assert.deepEqual(builtInAddresses(() => 0).map(x => x.host), builtInAddresses(() => 0).map(x => x.host));
});

test('three silent addresses use 24 s of the 30 s of one attempt', () => {
  const c = readFileSync(new URL('../crypto/nodus-send-wasm.c', import.meta.url), 'utf8');
  const timeout = Number(/^#define NSW_CONNECT_TIMEOUT_MS\s+(\d+)/m.exec(c)?.[1]);
  assert.equal(timeout, 4000);
  assert.match(c, /cfg\.connect_timeout_ms\s*=\s*NSW_CONNECT_TIMEOUT_MS;/);
  assert.ok(3 * 2 * timeout <= NODUS_CONNECT_BOUND_MS, `${3 * 2 * timeout} ms is inside ${NODUS_CONNECT_BOUND_MS} ms`);
  assert.equal(3 * 2 * timeout, 24000);
});

test('the C module takes one key per address in the connect and never mixes the two ways', () => {
  const c = readFileSync(new URL('../crypto/nodus-send-wasm.c', import.meta.url), 'utf8');
  assert.match(c, /cfg\.server_pins\s*=\s*g_net\.server_pins;/);
  assert.match(c, /int nsw_net_add_server\(const char \*ip, int port, const char \*fp_hex\)/);
  assert.match(c, /int nsw_net_replace\(void\)/);
  assert.match(c, /const char \*nsw_server_fp\(void\)/);
  const sh = readFileSync(new URL('../scripts/build-nodus-send-wasm.sh', import.meta.url), 'utf8');
  for (const name of ['nsw_net_add_server', 'nsw_net_replace', 'nsw_server_fp']) assert.match(sh, new RegExp(`\\b${name}\\b`), `${name} is exported`);
});
