import { parseUnits, formatUnits } from 'ethers';
import { endpointUrl, rpcFetch } from './rpc-transport.js';
export { endpointUrl };
export { formatUnits };
export function amountUnits(value, decimals) {
  if (typeof value !== 'string' || !/^(0|[1-9]\d*)(\.\d+)?$/.test(value) || value.length > 90) throw new Error('Enter a positive decimal amount.');
  if ((value.split('.')[1]?.length ?? 0) > decimals) throw new Error(`This asset allows ${decimals} decimal places.`);
  const units = parseUnits(value, decimals);
  if (units <= 0n || units >= 2n ** 256n) throw new Error('Amount is out of range.');
  return units;
}
export function rawInteger(value) {
  if (typeof value === 'number' && (!Number.isSafeInteger(value) || value < 0)) throw new Error('RPC returned an unsafe numeric balance.');
  if (!['string', 'number'].includes(typeof value) || !/^(0x[0-9a-f]{1,64}|\d{1,78})$/i.test(String(value))) throw new Error('RPC returned an invalid balance.');
  return BigInt(value);
}
// `maxBytes` (optional): a larger response bound for this one request than the transport default
// (rpc-transport.js); every other request keeps the default.
// timeoutMs: per-request bound; anything but a positive safe integer keeps the
// default 15 s. Only the Ethereum history reader passes it (history.js).
export async function request(url, body, { signal, fetcher = fetch, maxBytes, timeoutMs } = {}) {
  const timeout = AbortSignal.timeout(Number.isSafeInteger(timeoutMs) && timeoutMs > 0 ? timeoutMs : 15000);
  const combined = signal ? AbortSignal.any([timeout, signal]) : timeout;
  let response;
  try {
    response = await rpcFetch(url, { method: body ? 'POST' : 'GET', headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined, signal: combined }, { fetcher, limit: maxBytes, timeout: timeoutMs });
  } catch (error) {
    if (signal?.aborted) throw new Error('Request cancelled.');
    if (error.message?.startsWith('RPC response') || error.message === 'RPC returned invalid JSON.') throw error;
    throw new Error('RPC unavailable. Check the HTTPS endpoint, browser CORS access and connection.');
  }
  if (!response.ok) {
    const error = new Error(`RPC request failed (HTTP ${response.status}).`);
    error.status = response.status;
    if (response.status === 429) error.rateLimitReset = response.headers.get('x-ratelimit-reset');
    throw error;
  }
  const data = await response.json();
  if (!data || typeof data !== 'object' || data.error || data.Error || data.success === false) throw new Error('RPC rejected the request.');
  return data;
}
export async function rpc(url, method, params, options) {
  const data = await request(url, { jsonrpc: '2.0', id: 1, method, params }, options);
  if ((data.id !== undefined && data.id !== 1) || (data.jsonrpc !== undefined && data.jsonrpc !== '2.0')) throw new Error('RPC response identifier or version does not match.');
  if (!Object.hasOwn(data, 'result')) throw new Error('RPC returned no result.');
  return data.result;
}
