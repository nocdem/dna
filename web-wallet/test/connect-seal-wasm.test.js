// The seal of contact requests and agreement records in the browser module's
// code (test T-8 of docs/plans/approved/2026-12-23-contact-request-privacy.md).
//
// What it proves: connect/tests/test_nc_seal.c (T-1: the outside vector A.2 of
// draft-ietf-hpke-pq-03; T-2 to T-5: the oracle's vectors for the request body
// and the agreement record, refusals, old formats) compiled to WebAssembly and
// linked with the objects of the module built with the shipped flags (only
// nc_hpke.c, nc_requests.c and nc_salt.c are compiled again with the test-only
// entries) passes with zero failures. So the browser build has HMAC-SHA384 and
// AES-256-GCM and gives the same bytes as the native build.
// Requires NODUS_SEND_PARITY_OUT (`scripts/build-nodus-send-wasm.sh parity`);
// otherwise SKIP: a skip is not a pass. When NC_SEAL_NATIVE_PASSED is set (the
// "N passed" of the native test_nc_seal run) the number of checks must be the
// same. Leaves behind: nothing.
// How it can lie: the page's own path (nc_wasm.c exports) is not run here; a
// stale parity directory tests a stale build; without NC_SEAL_NATIVE_PASSED
// only "no failure" is asserted, not the same count.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';

const OUT = process.env.NODUS_SEND_PARITY_OUT;
const NATIVE = process.env.NC_SEAL_NATIVE_PASSED;

test('the seal tests pass on the browser module\'s code', { skip: OUT ? false : 'NODUS_SEND_PARITY_OUT is not set' }, () => {
  const file = join(OUT, 'test-nc-seal.cjs');
  assert.ok(existsSync(file), `${file} is missing: run scripts/build-nodus-send-wasm.sh parity`);
  const run = spawnSync(process.execPath, [file], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  assert.equal(run.status, 0, run.stdout.slice(-4000) + run.stderr);
  const m = /=== Results: (\d+) passed, 0 failed ===/.exec(run.stdout);
  assert.ok(m, 'the results line is missing: ' + run.stdout.slice(-2000));
  assert.ok(Number(m[1]) > 0, 'no check ran');
  if (NATIVE) assert.equal(Number(m[1]), Number(NATIVE), 'as many checks as natively');
});

// connect/tests/test_kem_wipe_wasm.c (T-14 b): after key generation,
// encapsulation and decapsulation the module's whole linear memory holds none
// of the secret intermediate values. Its header says how it can lie.
test('the browser module\'s ML-KEM code leaves no secret intermediate value in memory', { skip: OUT ? false : 'NODUS_SEND_PARITY_OUT is not set' }, () => {
  const file = join(OUT, 'test-kem-wipe.cjs');
  assert.ok(existsSync(file), `${file} is missing: run scripts/build-nodus-send-wasm.sh parity`);
  const run = spawnSync(process.execPath, [file], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.match(run.stdout, /=== Results: 0 value\(s\) found, 3 of 3 operation\(s\) without any ===/);
});
