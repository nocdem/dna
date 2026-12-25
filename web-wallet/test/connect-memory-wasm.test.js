// What the browser module answers when memory runs out (connect/nc_memory.h).
//
// What it proves: for calls that need no session (nc_salt_pick,
// nc_group_addr_str, nc_group_salt, nc_group_leave) every request for memory is made to fail, one after the
// other, in the module's own allocator. The call then either fails with a
// text or gives exactly the result of an undisturbed run: never a result with a
// field missing or a shortened text. And the failure ends with the call: the
// next call, which has memory, succeeds.
// And the answer of a request or an acceptance whose write ended in a call that
// lost memory still says how it ended (plan 4.4: after "not sent" the page takes
// its "accepting" mark back); memory lost while that answer is written makes the
// call fail.
// And a field that is empty on purpose is not lost memory: a salt step that has
// to wait, or that found no salt on either side, answers with `salt` null and
// does not fail.
// One-line breaks: in connect/nc_wasm.c set_result_since leave out the
// comparison with `since` (first test); in req_answer take `since` from
// g_ctx.mem_failures (second test); in salt_answer write "salt" with obj_add
// (third test).
// Requires NODUS_SEND_PARITY_OUT (`scripts/build-nodus-send-wasm.sh parity`);
// otherwise SKIP: a skip is not a pass. Leaves behind: nothing.
// How it can lie: the test module has the hook that makes a request fail, the
// shipped one has not (same file, connect/nc_memory.c); calls with a session
// go through the same set_result and are not run here; the second and the third
// test call the function that writes the answer, not the exports that end with
// it (they need a connected client); one request fails per run, never two.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const OUT = process.env.NODUS_SEND_PARITY_OUT;

const skip = OUT ? false : 'NODUS_SEND_PARITY_OUT is not set';
async function load() {
  const path = join(OUT, 'send-test-node.mjs');
  assert.ok(existsSync(path), `${path} is missing: run scripts/build-nodus-send-wasm.sh parity`);
  const { default: create } = await import(pathToFileURL(path).href);
  return create();
}

test('a call without memory fails or gives the whole result, and the next one works', { skip }, async () => {
  const M = await load();
  const str = name => M.ccall(name, 'string', [], []);
  const call = ([name, types, args]) => {
    const rc = M.ccall(name, 'number', types, args);
    return { rc, text: rc === 0 ? str('nc_result') : str('nc_error') };
  };
  const hex = (n, b) => b.repeat(n);
  const s = 'string', n = 'number';
  const calls = [
    ['nc_salt_pick', [s, s], [hex(32, '11'), hex(32, '22')]],
    ['nc_salt_pick', [s, s], ['', '']],
    ['nc_group_addr_str', [n, s, s, s], [1, hex(32, 'aa'), hex(32, 'bb'), '0']],
    ['nc_group_salt', [s, s, s], [hex(32, 'aa'), hex(32, 'bb'), '3']],
    ['nc_group_leave', [s], [hex(32, 'aa')]],
  ];
  let failures = 0;
  for (const c of calls) {
    const good = call(c);
    assert.equal(good.rc, 0, `${c[0]}: ${good.text}`);
    let runs = 0;
    for (;; runs++) {
      assert.ok(runs < 5000, `${c[0]}: endless`);
      M.ccall('nc_test_fail_malloc', null, [n], [runs]);
      const got = call(c);
      const used = M.ccall('nc_test_memory_failures', n, [], []);
      M.ccall('nc_test_fail_malloc', null, [n], [-1]);
      if (used === failures) break;          // this run needed no failing request
      failures = used;
      if (got.rc === 0) {
        assert.equal(got.text, good.text, `${c[0]}, request ${runs}: a changed result`);
      } else assert.ok(got.text.length > 0, `${c[0]}, request ${runs}: no reason`);
      const next = call(c);
      assert.equal(next.rc, 0, `${c[0]}, after request ${runs}: ${next.text}`);
    }
    assert.ok(runs >= 5, `${c[0]}: only ${runs} requests were made to fail`);
  }
});

test('a request write says how it ended although the call lost memory before', { skip }, async () => {
  const M = await load();
  const str = name => M.ccall(name, 'string', [], []);
  // connect/nc_core.h nc_req_status_t, in its order
  const words = ['sent', 'no_key', 'busy', 'unreadable', 'clock', 'not_sent', 'not_confirmed'];
  for (const [status, word] of words.entries()) {
    assert.equal(M.ccall('nc_test_req_answer', 'number', ['number'], [status]), 0, `${word}: ${str('nc_error')}`);
    assert.equal(JSON.parse(str('nc_result')).status, word);
  }
  const whole = str('nc_result');
  let failed = 0;
  for (let i = 0; ; i++) {
    assert.ok(i < 5000, 'endless');
    const before = M.ccall('nc_test_memory_failures', 'number', [], []);
    M.ccall('nc_test_fail_malloc', null, ['number'], [i]);
    const rc = M.ccall('nc_test_req_answer', 'number', ['number'], [words.length - 1]);
    const lost = M.ccall('nc_test_memory_failures', 'number', [], []) - before - 1;   // the hook itself counts one
    M.ccall('nc_test_fail_malloc', null, ['number'], [-1]);
    if (rc === 0) assert.equal(str('nc_result'), whole, `request ${i}`);
    else { failed++; assert.equal(str('nc_error'), 'Out of memory.', `request ${i}`); }
    if (lost === 0) { assert.equal(rc, 0); break; }
    assert.notEqual(rc, 0, `request ${i}: memory was lost while the answer was written`);
  }
  assert.ok(failed >= 10, `only ${failed} requests were made to fail`);
});

test('a salt step that waits or finds no salt answers with none, not with a failure', { skip }, async () => {
  const M = await load();
  const str = name => M.ccall(name, 'string', [], []);
  // connect/nc_core.h nc_salt_sync_status_t and nc_salt_choice_t, in their order
  const ends = ['nothing_to_write', 'published', 'wait', 'failed'], choices = ['keep_local', 'take_dht', 'none'];
  for (const [i, status] of ends.entries()) for (const [k, choice] of choices.entries()) {
    const name = `${status}, ${choice}`;
    assert.equal(M.ccall('nc_test_salt_answer', 'number', ['number', 'number'], [i, k]), 0, `${name}: ${str('nc_error')}`);
    const got = JSON.parse(str('nc_result'));
    assert.equal(got.status, status, name);
    assert.equal(got.choice, choice, name);
    assert.equal(got.salt, status === 'wait' || choice === 'none' ? null : '5a'.repeat(32), name);
  }
});
