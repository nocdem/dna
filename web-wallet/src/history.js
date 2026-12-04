import {readSoquHistory} from './pq/soqu-history.js';
import { readXionHistory } from './pq/xion-history.js';
import { readSplendorHistory } from './pq/splendor-history.js';
import { readIxiosHistory } from './pq/ixios/indexer-history.js';
import { bech32 } from '@scure/base';
// Account history per network — incoming and outgoing transfers of this
// wallet's addresses, read from the same sources the DNA Connect app uses
// (messenger/src/api/engine/dna_engine_wallet.c dna_handle_get_transactions):
//   ethereum  Blockscout API v2 /addresses/<a>/transactions + /token-transfers per listed token
//             (the app reads the v1 txlist + tokentx, messenger/blockchain/ethereum/eth_rpc.c:363-395, :650-660;
//             v1 allows 10 anonymous requests per ~40 minutes, v2 180 per minute, measured 2026-12-04)
//   tron      TronGrid /v1/accounts/<a>/transactions (+ /trc20) (messenger/blockchain/tron/trx_rpc.c:351)
//   solana    getSignaturesForAddress + getTransaction, known signatures skipped (dna_engine_wallet.c:942-963)
//   cellframe tx_history (messenger/blockchain/cellframe/cellframe_rpc.c:371-387), CPUNK rows only
//   bsc       none — the app has it switched off too (dna_engine_wallet.c:887: no working explorer API)
//   ixios     the selected network's explorer indexer, /v1/address (src/pq/ixios/indexer-history.js)
//
// Everything a provider returns is UNTRUSTED DATA: every field is checked
// here, amounts are integers formatted with the decimals of the wallet's own
// asset list (never a symbol or decimals the provider names), and a row that
// does not check out is dropped. The page shows rows with textContent only.
//
// Requests are few because public providers limit them (operator
// 2026-10-02): ethereum 1 + one per listed token, tron 2, cellframe 1,
// solana 1 + one getTransaction per signature not seen before (paced by
// rpc-transport.js). Ethereum HTTP 429 waits for the provider's reset within
// the bounded read below (operator 2026-10-30), a transient 5xx is retried
// after a fixed wait within the same bound; other refusals are reported.
import { readQtcHistory } from './pq/qtc.js';
import { readAlgorandHistory } from './pq/algorand.js';
import { getAddress, formatUnits } from 'ethers';
import { TronWeb } from 'tronweb';
import { CHAINS } from './config.js';
import { request, rpc, endpointUrl } from './core.js';
import { CPUNK_ENDPOINT, validateCellframeAddress, boundedJson } from './cpunk-protocol.js';

export const HISTORY_LIMIT = 50;           // rows per network kept and shown (the app's offset/limit 50)
export const SOLANA_SIGNATURES = 20;       // newest signatures looked at per read
export const HISTORY_SOURCES = { soqucoin: 'SOQ index + genesis-bound node: partial native net flows, outgoing fees included; mixed/confidential/unconfirmed/missing-prevout entries omitted', ethereum: 'Blockscout', tron: 'TronGrid', solana: 'Solana RPC', cellframe: 'Cellframe RPC', algorand: 'Algorand Indexer', qtc: 'QTC Explorer (net flows, including outgoing fees)', xion: 'XION indexed single-message native MsgSend only; excludes contracts, internal and multi-message transfers', splendor: 'Splendor indexed native transfers only; excludes contracts and tokens', ixios: 'IXOFlow indexer' };
const BLOCKSCOUT = 'https://eth.blockscout.com/api/v2';
// Dispatch 2026-10-30 allows a bound: two minutes including queue/network
// time, and three retries across the whole read. Zero reset cannot loop.
const BLOCKSCOUT_READ_MS = 120000, BLOCKSCOUT_RETRIES = 3;
// Measured 2026-12-04: one v2 page of 50 items is 25 KB for a quiet address and
// 514 057 B for a very busy one, above the transport's 256 KiB default. These
// GET responses alone may be up to 1 MiB (rpc-transport.js boundedBytes); the
// JSON depth, count and string guards still apply.
const BLOCKSCOUT_MAX_BYTES = 1024 * 1024;
// Below Chrome's extension service-worker rule (the extension reads Ethereum
// history in its worker, src/background/chain-history.js): "Chrome terminates
// a service worker when ... a fetch() response takes more than 30 seconds to
// arrive" (developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle,
// read 2026-12-04). A slower Blockscout answer fails this read instead.
const BLOCKSCOUT_REQUEST_MS = 25000;
// Measured provider behaviour (2026-12-04): Blockscout answers a transient
// HTTP 500 ("Internal server error") and the same URL succeeds seconds later.
// Its x-ratelimit-reset on that answer is the rate window (~60 s), not a retry
// hint, so a fixed short wait is used for these statuses.
const BLOCKSCOUT_TRANSIENT = new Set([500, 502, 503, 504]), BLOCKSCOUT_TRANSIENT_WAIT_MS = 2000;
let blockscoutQueue = Promise.resolve();
const DIGITS = /^(0|[1-9]\d{0,77})$/;

export class HistoryUnavailable extends Error {}

// One row: { chain, hash, time (ms), dir 'in' | 'out' | 'self', symbol,
// amount (decimal string), peer ('' when unknown), status 'confirmed' | 'failed' }.
function row(chain, hash, time, dir, symbol, units, decimals, peer, failed) {
  return { chain, hash, time, dir, symbol, amount: formatUnits(units, decimals), peer: peer || '', status: failed ? 'failed' : 'confirmed' };
}
const direction = (from, to, self) => from === self && to === self ? 'self' : from === self ? 'out' : 'in';
const seconds = value => (typeof value === 'string' && /^\d{1,12}$/.test(value)) || (Number.isSafeInteger(value) && value >= 0) ? Number(value) * 1000 : null;
const millis = value => Number.isSafeInteger(value) && value > 0 && value < 1e14 ? value : null;
const sortRows = rows => rows.sort((a, b) => b.time - a.time || (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0)).slice(0, HISTORY_LIMIT);

function plainError(error) {
  const message = String(error?.message || '');
  if (/HTTP 429/.test(message)) return new HistoryUnavailable('The history provider is limiting requests right now. Try again in a few minutes.');
  if (/cancelled/.test(message)) return new HistoryUnavailable('History read cancelled.');
  return new HistoryUnavailable('History could not be read right now. Try again later.');
}

// ── Ethereum: Blockscout API v2 (native + one per listed token) ─────────
// Blockscout v2 timestamps are ISO 8601 UTC ("2025-12-25T23:21:23.000000Z"); anything else is dropped.
const isoMillis = value => {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/.test(value)) return null;
  return millis(Date.parse(value));
};
const partyHash = party => String(party?.hash || '').toLowerCase();
// `native`: the /transactions page ({ items }); `tokens`: the /token-transfers pages of all listed tokens, concatenated ({ items }).
export function parseBlockscout(native, tokens, address) {
  const self = getAddress(address).toLowerCase(), out = [];
  const listed = new Map(CHAINS.ethereum.tokens.map(t => [t.address.toLowerCase(), t]));
  const list = data => Array.isArray(data?.items) ? data.items.slice(0, 200) : [];
  for (const tx of list(native)) {
    const hash = tx?.hash, time = isoMillis(tx?.timestamp), from = partyHash(tx?.from);
    // Only an explicit `to: null` (contract creation) gives an empty peer; a missing or malformed `to` drops the row.
    const to = tx?.to === null ? '' : partyHash(tx?.to);
    if (typeof hash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(hash) || time === null || !/^0x[0-9a-f]{40}$/.test(from) || !(tx?.to === null || /^0x[0-9a-f]{40}$/.test(to)) ||
        typeof tx.value !== 'string' || !DIGITS.test(tx.value) || (from !== self && to !== self)) continue;
    if (tx.value === '0') continue;             // a contract call (a token send is listed by token-transfers)
    out.push(row('ethereum', hash.toLowerCase(), time, direction(from, to, self), 'ETH', BigInt(tx.value), 18, from === self ? to : from, tx.status === 'error'));
  }
  for (const tx of list(tokens)) {
    const token = listed.get(partyHash({ hash: tx?.token?.address_hash }));
    const hash = tx?.transaction_hash, time = isoMillis(tx?.timestamp), from = partyHash(tx?.from), to = partyHash(tx?.to), value = tx?.total?.value;
    if (!token || typeof hash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(hash) || time === null || !/^0x[0-9a-f]{40}$/.test(from) || !/^0x[0-9a-f]{40}$/.test(to) ||
        typeof value !== 'string' || !DIGITS.test(value) || (from !== self && to !== self)) continue;
    // The amount uses the wallet's own listed decimals, never total.decimals / token.decimals of the provider.
    out.push(row('ethereum', hash.toLowerCase(), time, direction(from, to, self), token.symbol, BigInt(value), token.decimals, from === self ? to : from, false));
  }
  return sortRows(out);
}
async function ethereumHistory(address, options) {
  const controller = new AbortController();
  const signal = options.signal ? AbortSignal.any([options.signal, controller.signal]) : controller.signal;
  const retry = { remaining: BLOCKSCOUT_RETRIES, deadline: Date.now() + BLOCKSCOUT_READ_MS };
  const timer = setTimeout(() => controller.abort(), BLOCKSCOUT_READ_MS);
  // Hold the provider across retries and token reads. Concurrent callers
  // cannot bypass a reset wait; a cancelled queue entry never issues a read.
  const pending = blockscoutQueue.then(() => {
    signal.throwIfAborted();
    return readEthereumHistory(address, { ...options, signal, retry });
  });
  blockscoutQueue = pending.catch(() => {});
  try { return await awaitHistory(pending, signal); }
  catch (error) {
    if (options.signal?.aborted) throw new Error('Request cancelled.');
    if (controller.signal.aborted) throw retry.error || new Error('History read deadline exceeded.');
    throw error;
  } finally { clearTimeout(timer); }
}
function awaitHistory(pending, signal) {
  return new Promise((resolve, reject) => {
    const cleanup = () => signal.removeEventListener('abort', cancel);
    const cancel = () => { cleanup(); reject(new Error('Request cancelled.')); };
    signal.addEventListener('abort', cancel, { once: true });
    if (signal.aborted) cancel();
    pending.then(value => { cleanup(); resolve(value); }, error => { cleanup(); reject(error); });
  });
}
function waitBlockscout(delay, { signal, onStatus }) {
  const until = Date.now() + delay;
  return new Promise((resolve, reject) => {
    let timer;
    const cleanup = () => { clearTimeout(timer); signal.removeEventListener('abort', cancel); };
    const cancel = () => { cleanup(); reject(new Error('Request cancelled.')); };
    const tick = () => {
      try {
        signal.throwIfAborted();
        const remaining = until - Date.now();
        if (remaining <= 0) { cleanup(); onStatus?.(''); resolve(); return; }
        const seconds = Math.ceil(remaining / 1000);
        onStatus?.(`Waiting for the provider, retrying in ${seconds} ${seconds === 1 ? 'second' : 'seconds'}.`);
        signal.throwIfAborted();
        timer = setTimeout(tick, Math.min(1000, remaining));
      } catch (error) { cleanup(); reject(error); }
    };
    signal.addEventListener('abort', cancel, { once: true });
    tick();
  });
}
async function readEthereumHistory(address, options) {
  const a = getAddress(address).toLowerCase();
  const nativeUrl = `${BLOCKSCOUT}/addresses/${a}/transactions`;
  const tokenUrl = contract => `${BLOCKSCOUT}/addresses/${a}/token-transfers?type=ERC-20&token=${contract}`;
  // One after the other, not in parallel: one request in flight per provider.
  // Tokens are asked per listed contract, as the app does (eth_rpc.c:650-660):
  // an unfiltered token list of a busy address carries every spam token and
  // passed the 256 KiB default response bound (measured 2026-10-02). Only the
  // first page (50 items) is read.
  const native = await blockscout(nativeUrl, options);
  const tokens = { items: [] };
  for (const token of CHAINS.ethereum.tokens) tokens.items.push(...(await blockscout(tokenUrl(token.address), options)).items);
  return parseBlockscout(native, tokens, address);
}
// The wait before retrying a failed request, in milliseconds; null when the
// refusal is not retried. 429: the provider's own reset. Transient 5xx: fixed.
function blockscoutRetryDelay(error) {
  if (error.status === 429) {
    // Blockscout apps/block_scout_web/rate_limits.md, "Rate Limit Headers":
    // X-RateLimit-Reset is the remaining time in milliseconds.
    if (!/^\d+$/.test(error.rateLimitReset ?? '')) return null;
    const delay = Number(error.rateLimitReset);
    return Number.isSafeInteger(delay) ? delay : null;
  }
  return BLOCKSCOUT_TRANSIENT.has(error.status) ? BLOCKSCOUT_TRANSIENT_WAIT_MS : null;
}
// Blockscout v2 answers a page as { items: [...], next_page_params }; core.js
// request() does not check that shape, so it is checked here.
async function blockscout(url, options) {
  while (true) {
    let data;
    // Per-request bound: BLOCKSCOUT_REQUEST_MS, or less when the whole-read
    // deadline is nearer. Measured in Chromium 2026-12-04: a token-filtered
    // transfer query took 9-15 s on an active address (0x9522…afe5: USDT
    // 9.1-11.8 s, DAI 10-14.3 s and once over 15 s), so the generic 15 s cut
    // off ordinary reads; vitalik.eth took 29-104 s per token.
    try { data = await request(url, undefined, { ...options, maxBytes: BLOCKSCOUT_MAX_BYTES, timeoutMs: Math.max(1, Math.min(BLOCKSCOUT_REQUEST_MS, options.retry.deadline - Date.now())) }); }
    catch (error) {
      if (error.status === 429) options.retry.error = error;
      const delay = blockscoutRetryDelay(error);
      if (delay === null || options.retry.remaining === 0 || delay >= options.retry.deadline - Date.now()) throw error;
      options.retry.remaining--;
      await waitBlockscout(delay, options);
      continue;
    }
    if (!data || !Array.isArray(data.items)) throw new Error('Unexpected history response.');
    return data;
  }
}

// ── TRON: TronGrid (2 requests) ─────────────────────────────────────────
const tronAddress = value => {
  if (typeof value !== 'string') return null;
  try {
    const text = /^41[0-9a-fA-F]{40}$/.test(value) ? TronWeb.address.fromHex(value) : value;
    return TronWeb.isAddress(text) ? text : null;
  } catch { return null; }
};
export function parseTronGrid(native, tokens, address) {
  const out = [];
  const listed = new Map(CHAINS.tron.tokens.map(t => [t.address, t]));
  const list = data => Array.isArray(data?.data) ? data.data.slice(0, 200) : [];
  for (const tx of list(native)) {
    const contract = Array.isArray(tx?.raw_data?.contract) && tx.raw_data.contract.length === 1 ? tx.raw_data.contract[0] : null;
    if (!contract || contract.type !== 'TransferContract') continue;
    const v = contract.parameter?.value, from = tronAddress(v?.owner_address), to = tronAddress(v?.to_address), time = millis(tx.block_timestamp);
    if (typeof tx.txID !== 'string' || !/^[0-9a-f]{64}$/.test(tx.txID) || !from || !to || time === null || !Number.isSafeInteger(v.amount) || v.amount <= 0 || (from !== address && to !== address)) continue;
    const ret = tx.ret?.[0]?.contractRet;
    out.push(row('tron', tx.txID, time, direction(from, to, address), 'TRX', BigInt(v.amount), 6, from === address ? to : from, ret !== undefined && ret !== 'SUCCESS'));
  }
  for (const tx of list(tokens)) {
    const token = listed.get(tx?.token_info?.address), from = tronAddress(tx?.from), to = tronAddress(tx?.to), time = millis(tx?.block_timestamp);
    if (!token || typeof tx.transaction_id !== 'string' || !/^[0-9a-f]{64}$/.test(tx.transaction_id) || !from || !to || time === null ||
        typeof tx.value !== 'string' || !DIGITS.test(tx.value) || (from !== address && to !== address)) continue;
    out.push(row('tron', tx.transaction_id, time, direction(from, to, address), token.symbol, BigInt(tx.value), token.decimals, from === address ? to : from, false));
  }
  return sortRows(out);
}
async function tronHistory(address, endpoint, options) {
  if (!TronWeb.isAddress(address)) throw new Error('Invalid TRON address.');
  const base = `${endpoint.replace(/\/$/, '')}/v1/accounts/${address}/transactions`;
  const native = await request(`${base}?only_confirmed=true&limit=${HISTORY_LIMIT}`, undefined, options);
  const tokens = await request(`${base}/trc20?only_confirmed=true&limit=${HISTORY_LIMIT}`, undefined, options);
  if (!Array.isArray(native?.data) || !Array.isArray(tokens?.data)) throw new Error('Unexpected history response.');
  return parseTronGrid(native, tokens, address);
}

// ── Solana: signatures + one getTransaction per NEW signature ───────────
export function parseSolanaTransaction(signature, tx, address) {
  const keys = tx?.transaction?.message?.accountKeys, meta = tx?.meta, time = seconds(tx?.blockTime);
  if (!Array.isArray(keys) || !meta || time === null) return [];
  const pubkeys = keys.map(k => typeof k === 'string' ? k : k?.pubkey);
  const failed = meta.err !== null && meta.err !== undefined, out = [];
  const index = pubkeys.indexOf(address);
  if (index >= 0 && Array.isArray(meta.preBalances) && Array.isArray(meta.postBalances)) {
    const pre = meta.preBalances[index], post = meta.postBalances[index], fee = index === 0 && Number.isSafeInteger(meta.fee) ? meta.fee : 0;
    if (Number.isSafeInteger(pre) && Number.isSafeInteger(post)) {
      const delta = BigInt(post) - BigInt(pre) + BigInt(fee);   // the fee is not part of the transfer
      if (delta !== 0n) {
        // The other side of a plain system transfer, when there is one.
        const transfer = (tx.transaction.message.instructions || []).find(i => i?.program === 'system' && i?.parsed?.type === 'transfer' &&
          (i.parsed.info?.source === address || i.parsed.info?.destination === address));
        const peer = transfer ? (transfer.parsed.info.source === address ? transfer.parsed.info.destination : transfer.parsed.info.source) : '';
        out.push(row('solana', signature, time, delta > 0n ? 'in' : 'out', 'SOL', delta > 0n ? delta : -delta, 9, typeof peer === 'string' ? peer : '', failed));
      }
    }
  }
  // Listed tokens: the change of this owner's token balance per mint.
  for (const token of CHAINS.solana.tokens) {
    const amount = list => {
      let total = 0n;
      for (const b of Array.isArray(list) ? list : []) {
        if (b?.owner !== address || b?.mint !== token.address) continue;
        const raw = b?.uiTokenAmount?.amount;
        if (typeof raw !== 'string' || !DIGITS.test(raw) || b.uiTokenAmount.decimals !== token.decimals) return null;
        total += BigInt(raw);
      }
      return total;
    };
    const pre = amount(meta.preTokenBalances), post = amount(meta.postTokenBalances);
    if (pre === null || post === null || pre === post) continue;
    out.push(row('solana', signature, time, post > pre ? 'in' : 'out', token.symbol, post > pre ? post - pre : pre - post, token.decimals, '', failed));
  }
  return out;
}
// `known`: signature -> rows already read (from the cache); only the others
// are fetched.
async function solanaHistory(address, endpoint, options, known) {
  const signatures = await rpc(endpoint, 'getSignaturesForAddress', [address, { limit: SOLANA_SIGNATURES, commitment: 'finalized' }], options);
  if (!Array.isArray(signatures)) throw new Error('Unexpected history response.');
  const out = [];
  for (const s of signatures.slice(0, SOLANA_SIGNATURES)) {
    const signature = s?.signature;
    if (typeof signature !== 'string' || !/^[1-9A-HJ-NP-Za-km-z]{64,88}$/.test(signature)) continue;
    if (known.has(signature)) { out.push(...known.get(signature)); continue; }
    const tx = await rpc(endpoint, 'getTransaction', [signature, { encoding: 'jsonParsed', maxSupportedTransactionVersion: 0, commitment: 'finalized' }], options);
    out.push(...parseSolanaTransaction(signature, tx, address));
  }
  return sortRows(out);
}

// ── Cellframe: tx_history (1 request), CPUNK rows only ──────────────────
export function parseCellframeHistory(data, address) {
  const list = Array.isArray(data?.result?.[0]) ? data.result[0].slice(2, 2 + 1000) : [];
  const out = [];
  for (const tx of list) {
    const item = Array.isArray(tx?.data) ? tx.data[0] : null;
    const hash = tx?.hash, time = Date.parse(tx?.tx_created);
    if (!item || typeof hash !== 'string' || !/^0x[0-9A-Fa-f]{64}$/.test(hash) || !Number.isFinite(time) || item.token !== 'CPUNK') continue;
    const recv = item.tx_type === 'recv', send = item.tx_type === 'send';
    const datoshi = recv ? item.recv_datoshi : send ? item.send_datoshi : undefined;
    const peer = recv ? item.source_address : item.destination_address;
    if (!(recv || send) || typeof datoshi !== 'string' || !DIGITS.test(datoshi) || datoshi === '0') continue;
    let other = '';
    try { other = typeof peer === 'string' ? validateCellframeAddress(peer) : ''; } catch { other = ''; }
    out.push(row('cellframe', hash.toLowerCase(), time, recv ? 'in' : 'out', 'CPUNK', BigInt(datoshi), 18, other, tx.status !== 'ACCEPTED'));
  }
  return sortRows(out);
}
async function cellframeHistory(address, endpoint, options) {
  validateCellframeAddress(address);
  const body = { method: 'tx_history', params: [`tx_history;-net;Backbone;-addr;${address}`], id: '1', version: '2' };
  const combined = options.signal ? AbortSignal.any([options.signal, AbortSignal.timeout(15000)]) : AbortSignal.timeout(15000);
  // text/plain: a CORS simple request (the RPC refuses the preflight;
  // src/adapters/cpunk.js). The answer can list up to 1000 rows, so it is
  // read with its own 1 MiB bound (boundedJson) like the balance read.
  const response = await fetch(endpointUrl(endpoint || CPUNK_ENDPOINT), { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=UTF-8' }, body: JSON.stringify(body), signal: combined, credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error', cache: 'no-store' });
  return parseCellframeHistory(await boundedJson(response, 1024 * 1024), address);
}

// Reads one network's history. `known` (solana only): signature -> rows.
export async function readHistory(chain, address, { endpoint, signal, known = new Map(), onStatus, networkId = 'mainnet' } = {}) {
  const options = { signal, onStatus };
  try {
    if (chain === 'soqucoin') return await readSoquHistory(address, { signal, networkId });
    if (chain === 'xion') return await readXionHistory(address, { signal, networkId });
    if (chain === 'splendor') return await readSplendorHistory(address, { signal, networkId });
    if (chain === 'ixios') return await readIxiosHistory(address, { signal, networkId });
    if (chain === 'qtc') return await readQtcHistory(address, { signal, networkId });
    if (chain === 'algorand') return await readAlgorandHistory(address, { signal, networkId });
    if (chain === 'ethereum') return await ethereumHistory(address, options);
    if (chain === 'tron') return await tronHistory(address, endpoint || CHAINS.tron.endpoint, options);
    if (chain === 'solana') return await solanaHistory(address, endpoint || CHAINS.solana.endpoint, options, known);
    if (chain === 'cellframe') return await cellframeHistory(address, endpoint, options);
  } catch (error) { throw plainError(error); }
  throw new HistoryUnavailable('History is not available for this network here. Use the account explorer.');
}
export const historySupported = chain => Object.hasOwn(HISTORY_SOURCES, chain);

// Rows kept from an earlier read (saved encrypted, src/activity-storage.js)
// are checked again before they are shown; anything else throws.
const HASHES = { ethereum: /^0x[0-9a-f]{64}$/, tron: /^[0-9a-f]{64}$/, solana: /^[1-9A-HJ-NP-Za-km-z]{64,88}$/, cellframe: /^0x[0-9a-f]{64}$/, ixios: /^0x[0-9a-f]{64}$/ };
const symbolsOf = chain => chain === 'cellframe' ? ['CPUNK'] : chain === 'ixios' ? ['IXIOS'] : [CHAINS[chain].symbol, ...CHAINS[chain].tokens.map(t => t.symbol)];
// The PQ networks' rows, each checked against exactly what its reader writes (the reader's row line is named). Reads
// of these chains are per network (src/app.js historyNetwork), so a saved page also names its network (activity-storage.js).
//   soqucoin  src/pq/soqu-history.js:36      64 hex, in | out, SOQ (8 decimals), no peer, confirmed; at most SOQU_HISTORY_LIMIT (20) rows
//   qtc       src/pq/qtc.js:86               64 hex, in | out, QTC (8 decimals), no peer, confirmed
//   algorand  src/pq/algorand.js:84-85       52 base32, in | out | self, ALGO (6 decimals), no peer or one account, confirmed
//   xion      src/pq/xion-history.js:25      64 hex, in | out | self, XION (6 decimals), a bech32 xion account, confirmed | failed
//   splendor  src/pq/splendor-history.js:14  64 hex, in | out | self, SPLD (18 decimals), an SQ: account, confirmed | failed
const xionAccount = peer => {
  try { const d = bech32.decode(peer); return peer === peer.toLowerCase() && d.prefix === 'xion' && bech32.fromWords(d.words).length === 20 && bech32.encode('xion', d.words) === peer; } catch { return false; }
};
const PQ_SAVED = Object.freeze({
  soqucoin: { hash: /^[0-9a-f]{64}$/, dirs: ['in', 'out'], symbol: 'SOQ', decimals: 8, peer: p => p === '', statuses: ['confirmed'], max: 20 },
  qtc: { hash: /^[0-9a-f]{64}$/, dirs: ['in', 'out'], symbol: 'QTC', decimals: 8, peer: p => p === '', statuses: ['confirmed'], max: HISTORY_LIMIT },
  algorand: { hash: /^[A-Z2-7]{52}$/, dirs: ['in', 'out', 'self'], symbol: 'ALGO', decimals: 6, peer: p => p === '' || /^[A-Z2-7]{58}$/.test(p), statuses: ['confirmed'], max: HISTORY_LIMIT, zero: true },
  xion: { hash: /^[0-9a-f]{64}$/, dirs: ['in', 'out', 'self'], symbol: 'XION', decimals: 6, peer: xionAccount, statuses: ['confirmed', 'failed'], max: HISTORY_LIMIT },
  splendor: { hash: /^[0-9a-f]{64}$/, dirs: ['in', 'out', 'self'], symbol: 'SPLD', decimals: 18, peer: p => /^SQ:[0-9a-f]{64}$/.test(p), statuses: ['confirmed', 'failed'], max: HISTORY_LIMIT },
});
// `zero`: only Algorand's reader writes a zero amount (a self payment or a zero-amount transfer, algorand.js:80-85);
// the other readers leave equal flows out (soqu-history.js:35, qtc.js:84) or accept only positive amounts
// (xion-history.js:20, splendor-history.js:11), so a saved zero there is not a row their reader wrote.
const decimalText = (value, decimals, zero = false) => typeof value === 'string' && new RegExp(`^(0|[1-9]\\d{0,77})(\\.\\d{0,${decimals - 1}}[1-9])?$`).test(value) && (zero || /[1-9]/.test(value));
const invalidSaved = () => new Error('Invalid saved history.');
function checkPqRows(chain, rows) {
  const shape = PQ_SAVED[chain];
  if (!Array.isArray(rows) || rows.length > shape.max) throw invalidSaved();
  return rows.map(r => {
    if (!r || r.chain !== chain || typeof r.hash !== 'string' || !shape.hash.test(r.hash) || !Number.isSafeInteger(r.time) || r.time <= 0 ||
        !shape.dirs.includes(r.dir) || r.symbol !== shape.symbol || !decimalText(r.amount, shape.decimals, shape.zero === true) ||
        typeof r.peer !== 'string' || !shape.peer(r.peer) || !shape.statuses.includes(r.status)) throw invalidSaved();
    return { chain, hash: r.hash, time: r.time, dir: r.dir, symbol: r.symbol, amount: r.amount, peer: r.peer, status: r.status };
  });
}
// CKB (the extension only, src/pq/ckb-history.js:27): { hash, dir, amount, symbol, status, time } — no chain field, the
// status is 'committed', the hash is 0x-prefixed, at most 20 rows. historySupported('ckb') stays false (the web wallet reads none).
function checkCkbRows(rows) {
  if (!Array.isArray(rows) || rows.length > 20) throw invalidSaved();
  return rows.map(r => {
    if (!r || typeof r.hash !== 'string' || !/^0x[0-9a-f]{64}$/.test(r.hash) || !['in', 'out', 'self'].includes(r.dir) || !decimalText(r.amount, 8, r.dir === 'self') ||
        r.symbol !== 'CKB' || r.status !== 'committed' || !Number.isSafeInteger(r.time) || r.time <= 0 || r.time > 8640000000000000) throw invalidSaved();
    return { hash: r.hash, dir: r.dir, amount: r.amount, symbol: r.symbol, status: r.status, time: r.time };
  });
}
// The chains whose account history may be kept on the device (a saved wallet only): every chain this wallet reads a
// history for, plus CKB (extension) — and NODUS, which keeps a page, not rows (src/nodus/history.js).
export const historyKept = chain => historySupported(chain) || chain === 'ckb';
export function checkHistoryRows(chain, rows) {
  if (Object.hasOwn(PQ_SAVED, chain) && historySupported(chain)) return checkPqRows(chain, rows);
  if (chain === 'ckb') return checkCkbRows(rows);
  if (!historySupported(chain) || !Array.isArray(rows) || rows.length > HISTORY_LIMIT) throw new Error('Invalid saved history.');
  return rows.map(r => {
    if (!r || r.chain !== chain || typeof r.hash !== 'string' || !HASHES[chain].test(r.hash) || !Number.isSafeInteger(r.time) || r.time <= 0 ||
        !['in', 'out', 'self'].includes(r.dir) || !symbolsOf(chain).includes(r.symbol) || typeof r.amount !== 'string' || !/^\d{1,78}(\.\d{1,18})?$/.test(r.amount) ||
        typeof r.peer !== 'string' || !(chain === 'ixios' ? /^(0x[0-9a-fA-F]{96})?$/ : /^[0-9A-Za-z]{0,128}$/).test(r.peer) || !['confirmed', 'failed'].includes(r.status)) throw new Error('Invalid saved history.');
    return { chain, hash: r.hash, time: r.time, dir: r.dir, symbol: r.symbol, amount: r.amount, peer: r.peer, status: r.status };
  });
}

// Rows of a fresh read merged into the kept ones (the app merges its cache
// with fresh results, dna_engine_wallet.c:1282-1300): one row per
// (hash, symbol, direction), the fresh one wins, newest HISTORY_LIMIT kept.
export function mergeHistory(kept = [], fresh = []) {
  const byKey = new Map();
  for (const r of [...kept, ...fresh]) byKey.set(`${r.hash}|${r.symbol}|${r.dir}`, r);
  return sortRows([...byKey.values()]);
}
