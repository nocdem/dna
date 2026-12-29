// The id of the refund coin of a failed payment, as the module hands it out (package W2 of docs/plans/approved/2026-12-29-
// wallet-node-list.md, 6.4 point 7, 9.1 step 4; crypto/nodus-send-wasm.c nsw_built_refund_id).
//
// WHAT EACH PROVES
//   the rule         SHA3-512(intent id ‖ 0x24 ‖ 300 as 4 bytes big-endian), computed here with Node's own SHA3-512, gives the vector
//                    that the chain's function nodus_rt_core_fee_refund_id is held to (nodus/tests/test_hf10_z04.c:496-503: a
//                    python3 SHA3-512 of the same preimage)
//   no drift         the two constants the module writes (NSW_FEEREF_KIND, NSW_FEEREF_INDEX) are the ones the chain file writes
//                    (RTN_FEEREF_KIND, RTN_FEEREF_INDEX): read from both sources as text, so that one cannot change without the
//                    other and this test failing
// HOW THEY COULD PASS FALSELY: this does not run the module (the module's own answer is the parity run of test/nodus-send-wasm.test.js
// on a build that has the getter); it shows the rule and that the two files agree. It leaves nothing behind.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const read = relative => readFileSync(fileURLToPath(new URL(relative, import.meta.url)), 'utf8');
const VECTOR = 'bc08fb0059489e7cdaa198886ffab37fb2ac14d5dfe94005927d0d7' + '550b24662cc0f629612866d63b0fbd7db09d12e208438e98d68a3d0' + 'd62e81dc154a1568de';

test('the refund coin id is SHA3-512(intent id, 0x24, 300 big-endian): the vector of the chain\'s own test', () => {
  const intent = Buffer.alloc(64, 0x5d);
  const preimage = Buffer.concat([intent, Buffer.from([0x24]), Buffer.from([0, 0, 0x01, 0x2c])]);
  assert.equal(VECTOR.length, 128);
  assert.equal(createHash('sha3-512').update(preimage).digest('hex'), VECTOR);
});

test('the module and the chain write the same two constants', () => {
  const module = read('../crypto/nodus-send-wasm.c'), chain = read('../../nodus/src/witness/nodus_witness_rt_native.c');
  const take = (text, name) => text.match(new RegExp(`#define ${name}\\s+\\(\\((?:uint8_t|uint32_t)\\)(0x[0-9a-fA-F]+|\\d+)\\)`))?.[1];
  assert.equal(Number(take(module, 'NSW_FEEREF_KIND')), Number(take(chain, 'RTN_FEEREF_KIND')));
  assert.equal(Number(take(module, 'NSW_FEEREF_INDEX')), Number(take(chain, 'RTN_FEEREF_INDEX')));
  assert.equal(Number(take(module, 'NSW_FEEREF_KIND')), 0x24); assert.equal(Number(take(module, 'NSW_FEEREF_INDEX')), 300);
});
