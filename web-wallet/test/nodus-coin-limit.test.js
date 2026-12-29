// How many coins one payment may be offered. The node lists up to NODUS_DNAC_MAX_UTXO_RESULTS coins and the module's C side takes as
// many (nodus-send-wasm.c NSW_MAX_COINS is that constant). The limit of the module's JavaScript side was a copy of it that stayed at
// 100 when the node's went to 1000 (6932244a6, wallet 0.1.179): a wallet with more than 100 coins could send nothing ("Invalid coin
// list."). Found by the trial network, stagef test_wallet_node_list.sh step g6 (101 coins), 2026-12-29.
// What this proves: the three numbers are the same, and a payment, a chain name and a token payment pass every coin of a full listing
// on to the module, one more is refused. Fails on the code before the change. How it could pass falsely: the compiled module is a
// stand-in that takes everything (what it does with many coins is seen in the trial network). No flags, no network, no files left.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createNodusSendModule, NODUS_SEND_MAX_COINS, NODUS_SEND_NETWORK } from '../src/nodus/send-module.js';
import { MAX_LISTED_COINS } from '../src/adapters/nodus.js';

const NATIVE = '0'.repeat(128), TO = 'ab'.repeat(64);
const coins = n => Array.from({ length: n }, (_, i) => ({ nullifier: (i + 1).toString(16).padStart(128, '0'), amount: '1000' }));
async function standIn() {
  let given = 0;
  const M = {
    HEAPU8: new Uint8Array(1 << 16),
    ccall(name, ret) {
      if (name === 'nsw_req_reset') given = 0;
      if (name === 'nsw_req_add_coin') given++;
      if (name === 'nsw_name_ok') return 1;
      return ret === 'string' ? '' : 0;
    }
  };
  return { module: await createNodusSendModule(NODUS_SEND_NETWORK, { loadGlue: async () => ({ default: async () => M }), startIndex: 0 }), given: () => given };
}

test('the limit of the module is the one of the node and of the listing', () => {
  const header = readFileSync(new URL('../../nodus/include/nodus/nodus_types.h', import.meta.url), 'utf8');
  const node = Number(/#define\s+NODUS_DNAC_MAX_UTXO_RESULTS\s+(\d+)/.exec(header)?.[1]);
  assert.equal(NODUS_SEND_MAX_COINS, node); assert.equal(MAX_LISTED_COINS, node);
});

test('every coin of a full listing can be a candidate; one more is refused', async () => {
  const { module, given } = await standIn(), full = coins(NODUS_SEND_MAX_COINS), over = coins(NODUS_SEND_MAX_COINS + 1);
  const pay = list => module.buildAndSign({ to: TO, tokenId: NATIVE, amount: '5', expiryHeight: '90', coins: list });
  const name = list => module.nameBuild({ name: 'somebody', expiryHeight: '90', coins: list });
  for (const build of [pay, name]) {
    await build(full).catch(error => assert.doesNotMatch(error.message, /Invalid coin list/));      // the stand-in signs nothing
    assert.equal(given(), full.length); await assert.rejects(build(over), /Invalid coin list/);
  }
  const token = list => module.tokenBuildAndSign({ to: TO, tokenId: 'cd'.repeat(64), amount: '5', expiryHeight: '90', coins: list });
  await token(coins(2 * NODUS_SEND_MAX_COINS)).catch(error => assert.doesNotMatch(error.message, /Invalid coin list/));
  assert.equal(given(), 2 * NODUS_SEND_MAX_COINS, 'the coins that pay the fee and the coins of the token');
});
