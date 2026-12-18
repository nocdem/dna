import test from 'node:test';
import assert from 'node:assert/strict';
import { getAddress } from 'ethers';
import { CHAINS, CELLFRAME, rpcChoiceOffered } from '../src/config.js';
import { IXIOS_NETWORK } from '../src/pq/ixios/network.js';
import { endpointUrl } from '../src/core.js';
import { balances } from '../src/adapters/solana.js';
import { checkActivity } from '../src/activity.js';

test('Solana reads and activity accept full mainnet genesis and reject truncated or wrong identities', async t => {
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });
  let genesis = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
  const methods = [];
  const call = async (_, method) => {
    methods.push(method);
    const results = {
      getGenesisHash: genesis, getBalance: { value: 1234567890 },
      getTokenAccountsByOwner: { value: [] },
      getSignatureStatuses: { value: [{ err: null, confirmationStatus: 'finalized' }] },
    };
    assert.ok(Object.hasOwn(results, method), method);
    return results[method];
  };
  globalThis.fetch = async (url, options) => {
    const body = JSON.parse(options.body);
    return Response.json({ jsonrpc: '2.0', id: body.id, result: await call(url, body.method) });
  };
  const read = () => balances('solana', 'HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk', CHAINS.solana.endpoint);
  const activity = () => checkActivity({ chain: 'solana', hash: '1'.repeat(88), endpoint: CHAINS.solana.endpoint }, { call });
  assert.equal((await read())[0].balance, '1.23456789');
  assert.equal((await activity()).status, 'confirmed');
  for (genesis of ['5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1', null]) {
    methods.length = 0;
    await assert.rejects(read(), /not Solana mainnet/);
    await assert.rejects(activity(), /Wrong network/);
    assert.deepEqual(methods, ['getGenesisHash', 'getGenesisHash']);
  }
});

test('EVM token destinations are valid addresses and DAI matches the issuer deployment', () => {
  for (const chain of ['ethereum', 'bsc']) {
    for (const token of CHAINS[chain].tokens) {
      assert.match(token.address, /^0x[0-9a-fA-F]{40}$/, `${chain} ${token.symbol}`);
      assert.doesNotThrow(() => getAddress(token.address.toLowerCase()));
    }
  }
  const dai = CHAINS.ethereum.tokens.find(token => token.symbol === 'DAI');
  assert.equal(getAddress(dai.address), '0x6B175474E89094C44Da98b954EedeAC495271d0F');
  assert.equal(dai.decimals, 18);
});

test('every rpcOptions entry is a valid, unique HTTPS URL, and index 0 matches the chain\'s endpoint', () => {
  for (const [chain, c] of [...Object.entries(CHAINS), ['cellframe', CELLFRAME]]) {
    assert.ok(Array.isArray(c.rpcOptions) && c.rpcOptions.length > 0, `${chain} has no rpcOptions`);
    assert.equal(c.rpcOptions[0].url, c.endpoint, `${chain} rpcOptions[0].url must equal endpoint`);
    const seen = new Set();
    for (const option of c.rpcOptions) {
      assert.doesNotThrow(() => endpointUrl(option.url), `${chain} ${option.url} is not a valid HTTPS RPC URL`);
      assert.equal(typeof option.label, 'string'); assert.ok(option.label.length > 0, `${chain} rpc option missing a label`);
      assert.ok(!seen.has(option.url), `${chain} has a duplicate rpcOptions URL: ${option.url}`);
      seen.add(option.url);
      if (Object.hasOwn(option, 'note')) assert.ok(typeof option.note === 'string' && option.note.length > 0, `${chain} ${option.url} has an empty note`);
    }
  }
  assert.equal(CHAINS.tron.rpcOptions.length, 1);
  assert.equal(CHAINS.solana.rpcOptions.length, 1);
  assert.equal(CELLFRAME.rpcOptions.length, 1);
});

// 0.1.183: the TRON USDD entry is the current Decentralized USD contract
// (TXDk8mbt..., issued 2025-01-20, 18 decimals); the 2022 contract TPYmHEhy...
// is now labelled USDDOLD on Tronscan and must not be shown or sent as USDD.
test('TRON token list carries the current USDD contract, not the retired one', () => {
  const usdd = CHAINS.tron.tokens.filter(t => t.symbol === 'USDD');
  assert.equal(usdd.length, 1);
  assert.equal(usdd[0].address, 'TXDk8mbtRbXeYuMNS83CfKPaYYT8XWv9Hz');
  assert.equal(usdd[0].decimals, 18);
  assert.ok(!CHAINS.tron.tokens.some(t => t.address === 'TPYmHEhy5n8TCEfYGqW2rPxsghSfzghPDn'));
});

// 0.1.114 (operator 2026-10-13: "Tek seçenekli ağlarda gizle"): the network
// connection settings are offered only where there are two or more providers.
test('connection settings are offered only for networks with a choice of providers', () => {
  assert.equal(rpcChoiceOffered(CHAINS.ethereum), true);
  assert.equal(rpcChoiceOffered(CHAINS.bsc), true);
  for (const one of [CHAINS.solana, CHAINS.tron, CELLFRAME, IXIOS_NETWORK]) assert.equal(rpcChoiceOffered(one), false);
  assert.equal(rpcChoiceOffered({}), false);
  assert.equal(rpcChoiceOffered(undefined), false);
});

// The Ixios test network entry has one RPC option as well, so Ixios offers no connection settings on either network
// (src/app.js shows the portfolio definition of the selected entry; the picker follows rpcOptions.length).
// Falsely passes if the entry's rpcOptions were read from the code that builds the portfolio definition: it is read from
// the table itself. Dynamic import so that a missing export fails this test only.
test('the Ixios test network entry also has a single RPC option, so no connection settings are offered for Ixios', async () => {
  const { IXIOS_NETWORKS } = await import('../src/pq/ixios/network.js');
  assert.equal(IXIOS_NETWORKS.testnet.rpcOptions.length, 1);
  assert.equal(rpcChoiceOffered({ ...IXIOS_NETWORK, endpoint: IXIOS_NETWORKS.testnet.endpoint, rpcOptions: IXIOS_NETWORKS.testnet.rpcOptions, stage: 'Testnet' }), false);
});
