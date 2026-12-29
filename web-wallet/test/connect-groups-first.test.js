// Package W3 (docs/plans/approved/2026-12-29-wallet-node-list.md 6.8, rows W3 of 12.1): the FIRST version of a new group is written
// only after two nodes of different owners said that nothing is at its address, and is read back at two nodes once stored.
// Real groups engine (src/connect/groups/engine.js) over a mocked core like test/connect-groups.test.js: the DHT is one Map, the core's
// gated write (nc_group_put) is imitated including its `first` modes ('ask': an EMPTY read writes nothing and answers "empty").
// What this proves:
//   - without the permission nothing is written at the first version's address; the engine asks (deps.first) and writes only when
//     both nodes said "does not exist" (first: 'allowed'); the three steps (record, packet, head) all follow, head last;
//   - one node has it: nothing is written and the group is marked as changed elsewhere; fewer than two valid answers: nothing is
//     written, the plain words are shown, and the next check asks again;
//   - a LATER version is written without the question (its addresses are empty by nature; the group's head decides);
//   - after the first version was stored it is read back (deps.confirm); not confirmed: the group stays, the same bytes are stored
//     again at the next check, also where they are already ('again'), and read back again.
// How it can pass falsely: the core is a fake (the C `first` modes are in connect/nc_wasm.c and are exercised in the browser test
// of the Messages module); the fake `first`/`confirm` answer what the page would say after the real second nodes. A test that only
// looked at the final group would pass if the write came before the question, so the order of the log is compared.
// Leaves behind: nothing (memory only).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createGroupsEngine } from '../src/connect/groups/engine.js';
import { emptyState } from '../src/connect/store.js';
import { ROTATE_MS } from '../src/connect/groups/model.js';
import { SECOND_TEXTS } from '../src/connect/second-nodes.js';

const ME = 'a1'.repeat(64);
const sha512 = s => createHash('sha512').update(s).digest('hex');
const toHex = s => Buffer.from(s, 'utf8').toString('hex');
const bytesHex = u8 => Buffer.from(u8).toString('hex');

function build({ first, confirm, unconfirmed } = {}) {
  const net = { rows: new Map(), log: [], counter: 0, clock: { t: Date.UTC(2026, 9, 5, 12, 0, 0) } };
  const core = {
    groupRandom: () => ({ group_id: sha512('gid').slice(0, 64), group_key: sha512('key').slice(0, 64), addr_secret: sha512('addr').slice(0, 64) }),
    groupSalt: (gid, key, v) => sha512(`${gid}|${key}|${v}`).slice(0, 64),
    groupRecordNew: async ({ gid, v, key, name, members, created }) => { const record = toHex(JSON.stringify({ gid, v: Number(v), key, name, members, created })); return { record, digest: sha512(record) }; },
    groupKpNew: async ({ gid, v, prev, rdigest, issued, key, members }) => { const packet = toHex(JSON.stringify({ gid, v: Number(v), owner: ME, prev, rdigest, issued, key, members })); return { packet, digest: sha512(packet), count: String(members.length) }; },
    groupHeadNew: async ({ gid, v, digest, issued }) => ({ head: toHex(JSON.stringify({ gid, v: Number(v), owner: ME, digest, issued })) }),
    groupBucketFetch: async () => ({ outcome: 'empty', why: 'none', buckets: [], next: null }),
    // nc_group_put: the own row is read first; `first` 'ask': an EMPTY read writes nothing and says "empty"
    async groupPut({ purpose, secret, x, value, first = 'later' }) {
      const key = `${purpose}|${secret}|${x}`, hex = bytesHex(value), have = net.rows.get(key);
      net.log.push(`put?:${purpose}:${first}`);
      if (have === undefined && (first === 'ask' || (first === 'later' && JSON.parse(value.length ? Buffer.from(value).toString() : '{}').v === 1))) return { status: 'empty', outcome: 'empty' };
      if (have === hex && first !== 'again') return { status: 'unchanged', outcome: 'found' };
      if (have !== undefined && purpose === 'head' && JSON.parse(Buffer.from(have, 'hex').toString()).v > JSON.parse(Buffer.from(value).toString()).v) return { status: 'stale', outcome: 'found' };
      if (have !== undefined && have !== hex && purpose !== 'head') return { status: 'conflict', outcome: 'found' };
      net.rows.set(key, hex);
      net.log.push(`put:${purpose}:${first}`);
      return { status: 'published', outcome: have === undefined ? 'empty' : 'found', putRc: 0 };
    }
  };
  const state = emptyState();
  const saved = [];
  const engine = createGroupsEngine({
    core, ownFp: ME, now: () => net.clock.t, state: () => state,
    takeSeq: () => { const s = state.nextSeq; state.nextSeq = String(BigInt(s) + 1n); return s; },
    saveAll: async ({ records = [] }) => { saved.push(records.length); },
    prepareDirect: () => { throw new Error('no 1:1 message is needed here'); },
    isContact: () => false, ensureProfile: async () => true, reloadProfile: async () => true, hasKemKey: () => true,
    nameStatus: () => 'found', lookupName: async () => {},
    unconfirmed,
    first: first ? async request => { net.log.push('ask'); return first(request, net); } : undefined,
    confirm: confirm ? async request => { net.log.push('confirm'); return confirm(request, net); } : undefined
  });
  return { engine, net, state };
}
const writes = net => net.log.filter(e => e.startsWith('put:'));

test('the first version is written only after both nodes said "does not exist": asked first, then record, packet, head last', async () => {
  const { engine, net } = build({ first: () => ({ create: true }), confirm: () => true });
  const { gid } = await engine.create('Team', []);
  assert.deepEqual(writes(net), ['put:record:allowed', 'put:packet:allowed', 'put:head:allowed']);
  assert.ok(net.log.indexOf('ask') < net.log.indexOf('put:record:allowed'), 'the question comes before the first write');
  assert.equal(net.log.filter(e => e === 'ask').length, 1, 'once for the group, not for each step');
  assert.equal(net.log.at(-1), 'confirm', 'and the stored version is read back last');
  assert.equal(engine.view(gid).ready, true);
});

test('without the permission nothing is written at the first address', async () => {
  const { engine, net } = build({ first: () => ({ unchecked: true }) });
  const { gid } = await engine.create('Team', []);
  assert.deepEqual(writes(net), [], 'no second answer: nothing is created');
  assert.ok(net.log.includes('put?:record:ask'), 'the module was asked in the mode that never writes on EMPTY');
  assert.equal(engine.view(gid).note, SECOND_TEXTS.groupUnchecked, 'the plain words are shown');
});

test('one of the two nodes has it: nothing is written, the group is marked as changed elsewhere', async () => {
  const { engine, net } = build({ first: () => ({ found: true }) });
  const { gid } = await engine.create('Team', []);
  assert.deepEqual(writes(net), []);
  assert.equal(engine.group(gid).problem, 'conflict');
});

test('a later version is written without the question', async () => {
  const { engine, net } = build({ first: () => ({ create: true }), confirm: () => true });
  await engine.create('Team', []);
  net.log.length = 0;
  net.clock.t += ROTATE_MS + 1000;                 // the key is 30 days old: the next check writes version 2
  await engine.syncAll();
  assert.deepEqual(writes(net), ['put:record:later', 'put:packet:later', 'put:head:later'], 'version 2: record, packet, head last');
  assert.deepEqual(net.log.filter(e => e === 'ask' || e === 'confirm'), [], 'no question and no read back: its addresses are empty by nature');
});

test('stored but not confirmed: the next check stores the same bytes again and reads them back', async () => {
  let ok = false;
  const { engine, net } = build({ first: () => ({ create: true }), confirm: () => ok });
  const { gid } = await engine.create('Team', []);
  assert.equal(writes(net).length, 3);
  assert.equal(net.log.filter(e => e === 'confirm').length, 1);
  ok = true;
  net.log.length = 0;
  await engine.syncAll();
  assert.deepEqual(net.log.filter(e => e.startsWith('put?:')), ['put?:record:again', 'put?:packet:again', 'put?:head:again'], 'the three steps are offered again');
  assert.deepEqual(writes(net), ['put:record:again', 'put:packet:again', 'put:head:again'], 'and stored once more, also where the connected node shows them');
  assert.equal(net.log.filter(e => e === 'confirm').length, 1, 'and read back again');
  await engine.syncAll();
  assert.equal(net.log.filter(e => e === 'confirm').length, 1, 'once it is confirmed it is not read back again');
  assert.ok(gid);
});

// A new connection makes a new engine on the site and in the extension; what is not confirmed yet is kept by the caller.
test('a first version not confirmed outlives the engine: the map of the caller holds it', async () => {
  const kept = new Map(), { engine, net } = build({ first: () => ({ create: true }), confirm: () => false, unconfirmed: kept });
  const { gid } = await engine.create('Team', []);
  assert.equal(kept.get(gid)?.length, 3, 'the three steps'); assert.equal(net.log.at(-1), 'confirm');
});

// "This version or a newer valid one": the head of version 1 is replaced by that of version 2, so its bytes never come back.
test('a newer version of the head ends the wait for the first one', async () => {
  const kept = new Map(), { engine, net } = build({ first: () => ({ create: true }), confirm: () => false, unconfirmed: kept });
  const { gid } = await engine.create('Team', []);
  const head = [...net.rows.keys()].find(k => k.startsWith('head|'));
  net.rows.set(head, Buffer.from(JSON.stringify({ gid, v: 2, owner: ME, digest: 'd', issued: 1 })).toString('hex'));    // another device of this owner
  net.log.length = 0; await engine.syncAll();
  assert.equal(kept.size, 0); assert.equal(net.log.includes('confirm'), false); assert.notEqual(engine.view(gid).note, SECOND_TEXTS.notConfirmed);
});
