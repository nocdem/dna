// The balance keeps its sum and says what part of it is not proven yet — package W2, plan section 9 row "Balance";
// src/adapters/nodus.js balances (the `checking` field), src/portfolio.js chainBalances / portfolioSnapshot.
//
// WHAT EACH PROVES
//   chainBalances       a `checking` part that is a valid, non-zero part of the sum is carried; one that is zero, larger than the sum or
//                       not a number is dropped (never shown).
//   portfolioSnapshot   the row of a balance read now carries `checking` (as text) next to the unchanged `balance`; a kept (last read)
//                       balance and a stale one show nothing of it.
// HOW THEY COULD PASS FALSELY: they read the pure functions, not the mounted screen (portfolio-view.js draws the line "of which X
// NODUS is being checked" under the sum only from this field; the mounted-screen check is the browser test in
// extension/test/ui-layout.test.js and has no case for it yet). They leave nothing behind.
import test from 'node:test';
import assert from 'node:assert/strict';
import { chainBalances, portfolioSnapshot } from '../src/portfolio.js';
import { NODUS_ASSET } from '../src/nodus/network.js';

// NODUS is not in portfolio.js ASSETS: the screen adds it as its leading asset (src/app.js leadingNetworks), so the test does the same
const NODUS = NODUS_ASSET, ASSETS = [NODUS_ASSET];
const read = (rows, at = 1_000_000) => chainBalances('nodus', rows, at, ASSETS)[NODUS.key];

test('chainBalances carries a part of the sum that is being checked, and drops every other value', () => {
  assert.equal(read([{ symbol: 'NODUS', balance: '5.0', checking: '2.5' }]).checking, 250000000n);
  assert.equal(read([{ symbol: 'NODUS', balance: '5.0', checking: '5.0' }]).checking, 500000000n, 'all of it may be unproven');
  for (const checking of ['0', '0.0', '5.00000001', 'abc', '-1', '']) assert.equal('checking' in read([{ symbol: 'NODUS', balance: '5.0', checking }]), false, `"${checking}"`);
  assert.equal('checking' in read([{ symbol: 'NODUS', balance: '5.0' }]), false);
  assert.equal(read([{ symbol: 'NODUS', balance: '5.0', checking: '2.5' }]).units, 500000000n, 'the sum stays');
});

test('portfolioSnapshot shows the part being checked for a balance read now, never for a kept or stale one', () => {
  const now = 1_000_000;
  const row = snap => snap.rows.find(entry => entry.key === NODUS.key);
  const fresh = portfolioSnapshot({ [NODUS.key]: read([{ symbol: 'NODUS', balance: '5.0', checking: '2.5' }], now) }, {}, now, ASSETS);
  assert.equal(row(fresh).balance, '5.0'); assert.equal(row(fresh).checking, '2.5');
  const none = portfolioSnapshot({ [NODUS.key]: read([{ symbol: 'NODUS', balance: '5.0' }], now) }, {}, now, ASSETS);
  assert.equal('checking' in row(none), false, 'nothing unproven: no line');
  // the same read, long after: it is stale, and the last read balance is shown without the part
  const kept = { [NODUS.key]: { units: 500000000n, observedAt: now } };
  const stale = portfolioSnapshot({ [NODUS.key]: { state: 'error', error: 'Balance unavailable' } }, {}, now + 60_000, ASSETS, kept);
  assert.equal(row(stale).keptAt, now); assert.equal('checking' in row(stale), false, 'a kept balance shows nothing of it');
});
