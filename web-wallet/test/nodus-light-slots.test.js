// One call into the light module and everything it answers are ONE queue slot
// (LightInstance.slot in src/nodus/light.js). The module answers through shared
// places — the result fields nl_res(k), the io buffer — that the NEXT call
// overwrites; a method that made its call in one slot and read the answer in a
// later one could read another operation's value (money follows the name state of
// checkNameProof).
//
// What this proves: with a FAKE module (no wasm; it imitates the module's shared
// result fields and io buffer and its Asyncify suspension with a timer) one
// operation that writes those places is started side by side with
//   (a) proofName: its state (OWNED) and its reason must be the proof's,
//   (b) clientOpen: the root hash the module reads from io must be the one the
//       page gave,
// each in BOTH orders. How it would FAIL on the old form (the call in one slot,
// nl_res / nl_io read in later slots, the root hash written to io outside the
// queue): in the order "proofName first" the other operation's write lands between
// the proof's call and its read of the state (state 77, reason 99); in the order
// "probeBlock first" its late write to io lands after the page wrote the root hash
// and before nl_client_open read it. How it could pass falsely: the fake
// imitates the shared places as the C file defines them (nodus-light-wasm.c
// g_res, g_io); that C file is covered by the module tests, which need the test
// build. Leaves behind: nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { LightInstance, RES, R } from '../src/nodus/light.js';

const tick = () => new Promise(r => setTimeout(r, 0));

function fakeModule() {
  const heap = new Uint8Array(1 << 16);
  const res = new Array(24).fill(0);
  const IO = 1024;
  let next = 4096;
  const seen = { clientOpenRoot: null };
  const fns = {
    malloc: ([n]) => { const p = next; next += (n + 7) & ~7; return p; },
    free: () => 0,
    nl_io: () => IO,
    nl_res: ([k]) => res[k],
    // sync: the proof's name check writes its state and reason
    nl_proof_name: () => { res[RES.CODE] = 1; res[RES.WHY] = 0; return 0; },
    // async: another operation writes the same places, late (after a suspension)
    nl_refresh_list: async () => { await tick(); res[RES.CODE] = 77; res[RES.WHY] = 99; return R.NO_ANSWER; },
    nl_probe_block: async () => { await tick(); heap.fill(0xEE, IO, IO + 128); res[RES.BLOCK_TIME] = 5; return R.OK; },
    nl_client_open: async () => { seen.clientOpenRoot = heap.slice(IO, IO + 64); await tick(); return 0; },
  };
  const mod = {
    HEAPU8: heap,
    ccall(name, ret, types, args, opts) {
      const out = fns[name](args);
      return opts?.async ? Promise.resolve(out) : out;
    },
  };
  return { mod, seen };
}

const OWNER = 'a'.repeat(128);

for (const order of ['name first', 'list first']) {
  test(`proofName's state and reason are the proof's, not another call's (${order})`, async () => {
    const { mod } = fakeModule();
    const inst = new LightInstance(mod);
    const name = () => inst.proofName(0, 'alice', OWNER, 5);
    const list = () => inst.refreshList(0, 10, { seconds: 1, nanos: 0 });
    // both are started in the order named, and both are awaited
    const [a, b] = await Promise.all(order === 'name first' ? [name(), list()] : [list(), name()]);
    const proof = order === 'name first' ? a : b;
    const refresh = order === 'name first' ? b : a;
    assert.equal(proof.cls, 0);
    assert.equal(proof.state, 1, 'OWNED, written by this proof');
    assert.equal(proof.why, 0);
    assert.equal(refresh.code, R.NO_ANSWER);
    assert.equal(refresh.why, 99, 'the refresh reads its own reason, in its own slot');
    assert.equal(refresh.cls, 77);
  });
}

for (const order of ['open first', 'probe first']) {
  test(`clientOpen's root hash reaches the module whole next to a call that writes io (${order})`, async () => {
    const { mod, seen } = fakeModule();
    const inst = new LightInstance(mod);
    const root = new Uint8Array(64).map((_, i) => i + 1);
    const now = { seconds: 1, nanos: 0 };
    const open = () => inst.clientOpen(1, 18, [0, 1], now, root);
    const probe = () => inst.probeBlock(0, 18, now);
    const ops = order === 'open first' ? [open(), probe()] : [probe(), open()];
    await Promise.all(ops);
    assert.deepEqual([...seen.clientOpenRoot], [...root]);
  });
}
