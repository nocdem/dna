// Account history parsers (src/history.js): provider data is untrusted —
// only well-formed transfers of THIS address in the wallet's listed assets
// are kept; symbols and decimals come from the wallet's own config.
// The Ethereum case feeds Blockscout API v2 fixtures (items[], ISO timestamps, from/to objects, total.value)
// to parseBlockscout: pure functions, no network, nothing left behind. It can falsely pass if a fixture
// drifts from the live v2 shape (checked by hand 2026-12-04, not by this file).
import test from 'node:test';
import assert from 'node:assert/strict';
import { TronWeb } from 'tronweb';
import { parseBlockscout, parseTronGrid, parseSolanaTransaction, parseCellframeHistory, checkHistoryRows, mergeHistory, HISTORY_LIMIT } from '../src/history.js';
import { CHAINS } from '../src/config.js';

const ME = '0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb', me = ME.toLowerCase(), OTHER = '0x' + '12'.repeat(20);
const h = n => '0x' + n.toString(16).padStart(64, '0');

test('ethereum (Blockscout v2): native and listed-token transfers of this address, everything else dropped', () => {
  const party = hash => ({ hash });
  const iso = n => new Date(1790000000000 + n * 1000).toISOString().replace('.000Z', '.000000Z');   // the provider's ISO form
  const native = { items: [
    { hash: h(1), timestamp: iso(0), from: party(OTHER), to: party(me), value: '1500000000000000000', status: 'ok', result: 'success' },       // in
    { hash: h(2), timestamp: iso(100), from: party(me), to: party(OTHER), value: '1', status: 'error', result: 'out of gas' },                    // out, failed
    { hash: h(3), timestamp: iso(200), from: party(me), to: party(OTHER), value: '0', status: 'ok' },                                              // contract call
    { hash: h(4), timestamp: iso(300), from: party(OTHER), to: party(OTHER), value: '5', status: 'ok' },                                           // not ours
    { hash: 'x', timestamp: iso(400), from: party(OTHER), to: party(me), value: '5', status: 'ok' },                                               // bad hash
    { hash: h(6), timestamp: iso(500), from: party(OTHER), to: party(me), value: '-5', status: 'ok' },                                             // bad value
    { hash: h(9), timestamp: iso(550), from: party(me), to: null, value: '7', status: 'ok' },                                                      // contract creation
    { hash: h(10), timestamp: iso(560), from: party(me), to: party(me), value: '3', status: 'ok' },                                                // self
    { hash: h(11), timestamp: 'yesterday', from: party(OTHER), to: party(me), value: '5', status: 'ok' },                                          // bad timestamp
    { hash: h(12), timestamp: null, from: party(OTHER), to: party(me), value: '5', status: null },                                                 // pending: no time
    { hash: h(13), timestamp: '2026-09-21T10:13:20+02:00', from: party(OTHER), to: party(me), value: '5', status: 'ok' },                          // not UTC ISO form
  ] };
  const usdt = CHAINS.ethereum.tokens.find(t => t.symbol === 'USDT');
  const total = (value, decimals = '18') => ({ value, decimals });
  const tokens = { items: [
    { transaction_hash: h(7), timestamp: iso(600), from: party(OTHER), to: party(me), total: total('2500000'), token: { address_hash: usdt.address.toLowerCase(), symbol: 'FAKE', decimals: '18', type: 'ERC-20' }, log_index: 0 },
    { transaction_hash: h(8), timestamp: iso(700), from: party(OTHER), to: party(me), total: total('9'), token: { address_hash: '0x' + '99'.repeat(20), symbol: 'USDT', decimals: '6', type: 'ERC-20' }, log_index: 1 },   // unlisted token
    { transaction_hash: h(14), timestamp: iso(800), from: party(me), to: party(OTHER), total: total('1000000'), token: { address_hash: usdt.address.toUpperCase().replace('0X', '0x'), symbol: 'USDT' }, log_index: 2 },   // wrong-case contract
    { transaction_hash: h(15), timestamp: 'x', from: party(OTHER), to: party(me), total: total('1000000'), token: { address_hash: usdt.address }, log_index: 3 },                                              // bad timestamp
    { transaction_hash: h(16), timestamp: iso(900), from: party(OTHER), to: party(me), total: total('1.5'), token: { address_hash: usdt.address }, log_index: 4 },                                             // bad value
  ] };
  const rows = parseBlockscout(native, tokens, ME);
  assert.deepEqual(rows.map(r => [r.hash, r.dir, r.symbol, r.amount, r.status, r.time]), [
    [h(14), 'out', 'USDT', '1.0', 'confirmed', 1790000800000],         // the wallet's own USDT decimals (6), not the provider's 18
    [h(7), 'in', 'USDT', '2.5', 'confirmed', 1790000600000],
    [h(10), 'self', 'ETH', '0.000000000000000003', 'confirmed', 1790000560000],
    [h(9), 'out', 'ETH', '0.000000000000000007', 'confirmed', 1790000550000],
    [h(2), 'out', 'ETH', '0.000000000000000001', 'failed', 1790000100000],
    [h(1), 'in', 'ETH', '1.5', 'confirmed', 1790000000000],
  ]);
  assert.equal(rows[5].peer, OTHER);
  assert.equal(rows[3].peer, '', 'contract creation has no peer');
  assert.deepEqual(parseBlockscout({ result: [{ hash: h(1) }] }, { items: 'x' }, ME), [], 'the v1 shape and a malformed list give no rows');
  const many = { items: Array.from({ length: 300 }, (_, i) => ({ hash: h(100 + i), timestamp: iso(i), from: party(OTHER), to: party(me), value: '1', status: 'ok' })) };
  assert.equal(parseBlockscout(many, { items: [] }, ME).length, HISTORY_LIMIT, 'at most 200 items are considered, 50 rows kept');
  // Only an explicit `to: null` is a contract creation; a missing, empty or malformed recipient drops the row
  // (Sol verifier 2026-12-04, claim V2: these were accepted as an empty peer).
  for (const to of [undefined, {}, { hash: '' }, { hash: '0x1234' }, 'x'])
    assert.deepEqual(parseBlockscout({ items: [{ hash: h(20), timestamp: iso(1), from: party(me), to, value: '7', status: 'ok' }] }, { items: [] }, ME), [], `to ${JSON.stringify(to)}`);
});

test('tron: TRX TransferContract and listed TRC20 only', () => {
  const meT = 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7', otherT = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
  const native = { data: [
    { txID: 'a'.repeat(64), block_timestamp: 1790000000000, ret: [{ contractRet: 'SUCCESS' }], raw_data: { contract: [{ type: 'TransferContract', parameter: { value: { owner_address: TronWeb.address.toHex(otherT), to_address: TronWeb.address.toHex(meT), amount: 2000000 } } }] } },
    { txID: 'b'.repeat(64), block_timestamp: 1790000001000, raw_data: { contract: [{ type: 'TriggerSmartContract', parameter: { value: {} } }] } },
  ] };
  const tokens = { data: [
    { transaction_id: 'c'.repeat(64), block_timestamp: 1790000002000, from: meT, to: otherT, value: '1000000', token_info: { address: CHAINS.tron.tokens[0].address, decimals: 2, symbol: 'X' } },
    { transaction_id: 'd'.repeat(64), block_timestamp: 1790000003000, from: meT, to: otherT, value: '1', token_info: { address: meT } },   // unlisted contract
  ] };
  const rows = parseTronGrid(native, tokens, meT);
  assert.deepEqual(rows.map(r => [r.hash[0], r.dir, r.symbol, r.amount]), [['c', 'out', CHAINS.tron.tokens[0].symbol, '1.0'], ['a', 'in', 'TRX', '2.0']]);
});

test('solana: the balance change of this account without the fee, and listed token changes', () => {
  const meS = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg', other = '54uJifihfpmTjCGperSxWaZmEHzGFpsaKKEiiGL1fmTs';
  const usdc = CHAINS.solana.tokens.find(t => t.symbol === 'USDC');
  const tx = { blockTime: 1790000000, meta: { err: null, fee: 5000, preBalances: [1000000000, 0], postBalances: [899995000, 100000000],
    preTokenBalances: [{ owner: meS, mint: usdc.address, uiTokenAmount: { amount: '3000000', decimals: 6 } }],
    postTokenBalances: [{ owner: meS, mint: usdc.address, uiTokenAmount: { amount: '1000000', decimals: 6 } }] },
    transaction: { message: { accountKeys: [{ pubkey: meS }, { pubkey: other }], instructions: [{ program: 'system', parsed: { type: 'transfer', info: { source: meS, destination: other, lamports: 100000000 } } }] } } };
  const rows = parseSolanaTransaction('5'.repeat(88), tx, meS);
  assert.deepEqual(rows.map(r => [r.dir, r.symbol, r.amount, r.peer]), [['out', 'SOL', '0.1', other], ['out', 'USDC', '2.0', '']]);
  assert.deepEqual(parseSolanaTransaction('5'.repeat(88), { ...tx, blockTime: 'x' }, meS), []);
});

test('cellframe: CPUNK recv / send rows; other tokens and malformed rows dropped', () => {
  const addr = 'Rj7J7MiX2bWy8sNybZfJFiwvEcU44PH89JnTmBXGREmPgVHvx8j5XvXFDNmV5RYdB3MzvgCTAY3RimZ7DWkV2zwBDTSjJNCvroNW2Tps';
  const data = { type: 2, result: [[{ addr }, { limit: 1000 },
    { status: 'ACCEPTED', hash: '0x' + 'AB'.repeat(32), tx_created: 'Wed, 22 Oct 2025 20:17:27 +0000', data: [{ tx_type: 'recv', recv_datoshi: '1000000000000000000', token: 'CPUNK', source_address: addr }] },
    { status: 'ACCEPTED', hash: '0x' + 'CD'.repeat(32), tx_created: 'Wed, 22 Oct 2025 20:18:27 +0000', data: [{ tx_type: 'recv', recv_datoshi: '1', token: 'CELL' }] },
    { status: 'DECLINED', hash: '0x' + 'EF'.repeat(32), tx_created: 'Wed, 22 Oct 2025 20:19:27 +0000', data: [{ tx_type: 'send', send_datoshi: '5', token: 'CPUNK', destination_address: 'not-an-address' }] },
  ]] };
  const rows = parseCellframeHistory(data, addr);
  assert.deepEqual(rows.map(r => [r.hash.slice(0, 4), r.dir, r.amount, r.status, r.peer === addr]), [['0xef', 'out', '0.000000000000000005', 'failed', false], ['0xab', 'in', '1.0', 'confirmed', true]]);
});

test('saved rows are checked again; merge keeps one row per transfer, newest first, capped', () => {
  const r = { chain: 'ethereum', hash: h(1), time: 1, dir: 'in', symbol: 'ETH', amount: '1.0', peer: OTHER.slice(2), status: 'confirmed' };
  assert.deepEqual(checkHistoryRows('ethereum', [r]), [r]);
  for (const bad of [{ ...r, symbol: 'FAKE' }, { ...r, dir: 'up' }, { ...r, amount: '1e5' }, { ...r, peer: '<b>' }, { ...r, hash: 'x' }, { ...r, chain: 'tron' }])
    assert.throws(() => checkHistoryRows('ethereum', [bad]), /Invalid saved history/);
  assert.throws(() => checkHistoryRows('bsc', []), /Invalid saved history/);
  const many = Array.from({ length: HISTORY_LIMIT + 5 }, (_, i) => ({ ...r, hash: h(i + 10), time: i + 10 }));
  const merged = mergeHistory([r], [{ ...r, status: 'failed' }, ...many]);
  assert.equal(merged.length, HISTORY_LIMIT); assert.equal(merged[0].time, HISTORY_LIMIT + 14);
  assert.equal(mergeHistory([r], [{ ...r, status: 'failed' }]).length, 1);
  assert.equal(mergeHistory([r], [{ ...r, status: 'failed' }])[0].status, 'failed');
});
