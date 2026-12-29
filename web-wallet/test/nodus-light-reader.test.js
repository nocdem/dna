// A tab that does not hold the light client's lock, asked a question of the wallet (package W2 of docs/plans/approved/2026-12-29-
// wallet-node-list.md, 6.3 "A second tab that does not get the lock reads the stored list ... It never takes a node's word
// instead", 9.3; src/nodus/light.js ensureReader, src/nodus/node-book.js withLight).
//
// RAN THE TEST BUILD (-DNODUS_LIGHT_TEST) over scripted sessions with the harness's two tabs (shared Web Locks and channel) and
// an in-memory store; needs NODUS_LIGHT_TEST_BUILD and NODUS_LIGHT_CHAIN_FILE; without them SKIPPED.
//
// WHAT EACH PROVES
//   two tabs: the first holds the lock and checks the chain forward; the second is a reader whose module was freed by release()
//       (`module` is null): checking a proof there ends with the error code 'released' BEFORE ensureReader(), and with an answer
//       of the module (any class but 'released') AFTER it
//   the reader uses the newest block the holder stored: its newestVerified() is the holder's and it has a block age to judge the
//       30-block rule by; it asked no node for a starting block (the holder's request counter does not move)
//   the module made for one question is freed after it (release()), and made again by the next question
//   ensureReader on a holder is refused (the holder's update() makes its module again)
// HOW THEY COULD PASS FALSELY: the proof the module is asked about is the harness's rawProof (it decodes, it proves nothing), so
// "the module answered" is all that is shown, not that a true proof is accepted (test/nodus-light-proof.test.js has the same
// limit); the scripted sessions stand for nodes. They leave nothing behind (memory).
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeLight, SKIP, tabs, rawProof, aCoin } from './nodus-light-harness.js';
import { openLightStore } from '../src/nodus/light-store.js';

const opts = { skip: SKIP };
const CHAIN = 'ab'.repeat(32);
const keyOf = n => new Uint8Array(64).fill(n);
const ask = (light, h) => light.checkCoinsProof({ raw: rawProof({ h, nKeys: 1 }), keys: [keyOf(1)], nodeGeneration: 8, newestVerified: light.newestVerified(), coins: [aCoin(1)] });

test('a reader tab whose module was freed makes it again from the stored rows and reads a proof; it asks no node for a block', opts, async () => {
  const store = await openLightStore({ chainId: CHAIN, saved: false, buildClearNumber: 1 });
  const t = tabs();
  const holder = await makeLight({ store, saved: true, ...t }, { tip: { '*': 40 } });
  assert.equal((await holder.light.open()).role, 'holder');
  const update = await holder.light.update({ maxMs: 5000 });
  assert.equal(update.state, 'ok');
  const reader = await makeLight({ store, saved: true, ...t }, { tip: { '*': 40 } });
  assert.equal((await reader.light.open()).role, 'reader');
  // the reader's module is freed, as the wallet does after every question
  assert.equal((await reader.light.release()).released, true);
  assert.equal(reader.light.module, null);
  await assert.rejects(ask(reader.light, 37), error => error.code === 'released', 'before: the module is gone');
  // the question of the wallet: the module is made again from the stored rows
  await reader.light.ensureReader();
  assert.ok(reader.light.module, 'after: the module is there');
  assert.equal(reader.light.newestVerified(), holder.light.newestVerified(), 'the newest block of the store, the holder\'s');
  assert.notEqual(reader.light.trustedAgeSeconds(), null);
  const holderRequests = await holder.light.module.stat(4);
  const answer = await ask(reader.light, 37).catch(error => ({ class: `error:${error.code}` }));
  assert.notEqual(answer.class, 'error:released', 'the module answered');
  assert.notEqual(answer.class, 'RIGHT', 'a proof that proves nothing is never taken as right');
  assert.equal(await holder.light.module.stat(4), holderRequests, 'the holder was not asked for anything by the reader');
  // freed after the question, made again by the next
  assert.equal((await reader.light.release()).released, true);
  assert.equal(reader.light.module, null);
  await reader.light.ensureReader();
  assert.ok(reader.light.module);
  await reader.light.close();
  await holder.light.close();
});

test('ensureReader is for a reader: the holder\'s update() makes its module again', opts, async () => {
  const holder = await makeLight({ saved: false }, { tip: { '*': 40 } });
  await holder.light.open();
  await assert.rejects(holder.light.ensureReader(), error => error.code === 'not-holder');
  await holder.light.close();
});
