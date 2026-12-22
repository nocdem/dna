// One DHT record in the browser module (test T10 of docs/plans/approved/
// 2026-12-22-new-dht-kademlia.md: "records built in the browser module verify
// on the node code (same vectors as T1)").
//
// What it proves: the node's own test of the record core
// (nodus/tests/test_kad_record.c: key, signed bytes, record bytes and digest
// against vectors made without this code, every label of Connect's records,
// signature, checks, lifetime, selection), compiled to WebAssembly and linked
// with the objects of the module built with the shipped flags, passes with the
// number of checks it has natively. What the module signs is therefore what a
// node accepts, and the reverse.
// Requires NODUS_SEND_PARITY_OUT (`scripts/build-nodus-send-wasm.sh parity`);
// otherwise SKIP — a skip is not a pass. Leaves behind: nothing.
// How it can lie: the page's own path to these functions (nc_*.c) is not run
// here; test_nc_classify and test_nc_fault_matrix (connect/tests) are natively
// compiled. A stale parity directory tests a stale build.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';

const OUT = process.env.NODUS_SEND_PARITY_OUT;
const CHECKS = 1038;            // what test_kad_record prints natively

test('the node\'s record test passes on the browser module\'s code', { skip: OUT ? false : 'NODUS_SEND_PARITY_OUT is not set' }, () => {
  const file = join(OUT, 'test-kad-record.cjs');
  assert.ok(existsSync(file), `${file} is missing: run scripts/build-nodus-send-wasm.sh parity`);
  const run = spawnSync(process.execPath, [file], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.match(run.stdout, new RegExp(`\\b${CHECKS} checks, 0 failed`), 'as many checks as natively');
});
