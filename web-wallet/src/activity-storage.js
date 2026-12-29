import {validIxiosPending,validateIxiosSignedPayload} from './pq/ixios/pending.js';
import {ixiosNetwork,IXIOS_NETWORKS} from './pq/ixios/network.js';
import {validateTidecoinFundingEvidence,validateTidecoinSignedPayload} from './pq/tidecoin-recovery.js';
import {validateCkbSignedPayload} from './pq/ckb-signed-payload.js';
import {validateQtcSignedPayload} from './pq/qtc-signed-payload.js';
import {validQtcPending} from './pq/qtc-pending.js';
import {validXionPending,validateXionSignedPayload} from './pq/xion-recovery.js';
import {validCkbPending} from './pq/ckb-pending.js';
import {ckbNetwork} from './pq/ckb.js';
import {validateAsentumSignedPayload} from './pq/asentum-recovery.js';
import { soquScript } from './pq/soqu-transaction.js';
import { algorandAddressBytes } from './pq/algorand-prepare.js';
import { CHAINS } from './config.js';
import { formatUnits } from './core.js';
import { validateSplendorSignedPayload } from './pq/splendor-recovery.js';
import { validateSoquSignedPayload } from './pq/soqu-signed-payload.js';
import { validHash, validNodusPending, validSoquPending, validSplendorPending, validAsentumPending, terminal, PROOF_KINDS, proofKindNote } from './activity.js';
import { NODUS_ASSET } from './nodus/network.js';
import { validCreated, validOrigins, fromSavedCoins } from './nodus/coin-proofs.js';
import { historySupported, historyKept, checkHistoryRows } from './history.js';
import { isPqChain, PQ_NETWORKS } from './pq/networks.js';
import { checkAddressBook, ADDRESS_BOOK_MAX } from './address-book.js';
import { localRowsToShow, NODUS_HISTORY_LIMIT, nodusPageToSaved, nodusPageFromSaved } from './nodus/history.js';
const encoder = new TextEncoder(), MAX_PLAIN = 150000;
const context = 'nodus.wallet.activity.v2';
function encode(bytes) {
  let value = ''; for (let i = 0; i < bytes.length; i += 4096) value += String.fromCharCode(...bytes.subarray(i, i + 4096));
  return btoa(value);
}
function decode(value, max, exact) {
  if (typeof value !== 'string' || value.length > Math.ceil(max / 3) * 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) throw new Error('Invalid saved activity encoding.');
  const bytes = Uint8Array.from(atob(value), char => char.charCodeAt(0));
  if (bytes.length > max || (exact && bytes.length !== exact) || encode(bytes) !== value) throw new Error('Invalid saved activity encoding.');
  return bytes;
}
// `info` separates the keys of the saved records of one wallet (RFC 5869
// §3.2: the HKDF "info" binds a key to its use): activity, and since 0.1.41
// the last balances (BALANCES_CONTEXT). Same phrase, same vault id salt.
export async function activityKeyFor(phrase, id, info = context) {
  const bytes = encoder.encode(phrase);
  try {
    const material = await crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveKey']);
    return await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: decode(id, 16, 16), info: encoder.encode(info) }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  } finally { bytes.fill(0); }
}

// The last balance read per asset, saved only with a saved wallet (decision
// 2026-10-02-device-cache-only-when-saved; the app's wallet cache,
// messenger/database/wallet_cache.h). The same envelope as the activity
// (AES-256-GCM, random 12-byte IV, the header as additional data) under its
// own key: balancesKeyFor.
export const BALANCES_CONTEXT = 'nodus.wallet.balances.v1';
const BALANCES_MAX_PLAIN = 20000, BALANCES_MAX = 64;
export const balancesKeyFor = (phrase, id) => activityKeyFor(phrase, id, BALANCES_CONTEXT);

// One sealed record (balances, history): version 1 envelope, `context` both
// the HKDF info of its key and the additional-data prefix. `what` names it in
// the errors.
async function sealRecord(context, id, value, key, maxPlain, what) {
  const data = { version: 1, id, cipher: 'AES-256-GCM', iv: encode(crypto.getRandomValues(new Uint8Array(12))) };
  const bytes = encoder.encode(JSON.stringify(value));
  try {
    if (bytes.length > maxPlain) throw new Error(`Saved ${what} are too large.`);
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: decode(data.iv, 12, 12), additionalData: encoder.encode(context + JSON.stringify(header(data))), tagLength: 128 }, key, bytes);
    return JSON.stringify({ ...data, ciphertext: encode(new Uint8Array(ciphertext)) });
  } finally { bytes.fill(0); }
}
async function openRecord(context, text, id, key, maxPlain, what) {
  if (typeof text !== 'string' || text.length > Math.ceil((maxPlain + 16) / 3) * 4 + 400) throw new Error(`Saved ${what} are too large.`);
  const data = JSON.parse(text);
  if (!data || Object.keys(data).sort().join() !== 'cipher,ciphertext,id,iv,version' || data.version !== 1 || data.id !== id || data.cipher !== 'AES-256-GCM') throw new Error(`Saved ${what} do not match this wallet.`);
  let bytes;
  try {
    bytes = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: decode(data.iv, 12, 12), additionalData: encoder.encode(context + JSON.stringify(header(data))), tagLength: 128 }, key, decode(data.ciphertext, maxPlain + 16)));
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch { throw new Error(`Saved ${what} authentication failed.`); }
  finally { bytes?.fill(0); }
}

// The account history per network (src/history.js), saved only with a saved
// wallet, under its own key: { chain: { address, readAt, rows } }. Ixios and the PQ chains, read per selected network,
// also keep `networkId` (a record without it is the network its storage key belongs to, as in the extension's per-network
// keys). NODUS keeps the node's page instead of rows: { address, readAt, page } (src/nodus/history.js nodusPageToSaved).
export const HISTORY_CONTEXT = 'nodus.wallet.history.v1';
const HISTORY_MAX_PLAIN = 400000;
export const historyKeyFor = (phrase, id) => activityKeyFor(phrase, id, HISTORY_CONTEXT);
const networksOf = chain => chain === 'ixios' ? Object.keys(IXIOS_NETWORKS) : isPqChain(chain) ? PQ_NETWORKS[chain].networks.map(n => n.id) : [];
// The coins the wallet proved (src/nodus/coin-proofs.js createCoinBook().toSaved(): about 200 bytes a coin, at most 1000 =
// 200 000 bytes) ride in this record under a key of their own (plan 9.3, "History record"). When the record would become
// too large that list is left out, not the history: the coins are then proven again.
export const NODUS_COINS_KEY = 'nodus-coins';
export async function serializeHistory(id, byChain, key) {
  const build = withCoins => Object.fromEntries(Object.entries(byChain).filter(([chain]) => withCoins || chain !== NODUS_COINS_KEY).map(([chain, h]) => [chain, chain === NODUS_COINS_KEY
    ? { address: h.address, readAt: h.readAt, coins: h.coins }
    : chain === NODUS_ASSET.chain
      ? { address: h.address, readAt: h.readAt, page: nodusPageToSaved(h.page) }
      : { address: h.address, readAt: h.readAt, rows: h.rows, ...(networksOf(chain).length && h.networkId !== undefined ? { networkId: h.networkId } : {}) }]));
  try { return await sealRecord(HISTORY_CONTEXT, id, build(true), key, HISTORY_MAX_PLAIN, 'history'); }
  catch (error) {
    if (byChain[NODUS_COINS_KEY] === undefined) throw error;
    return sealRecord(HISTORY_CONTEXT, id, build(false), key, HISTORY_MAX_PLAIN, 'history');
  }
}
export async function parseHistory(text, id, key, now = Date.now()) {
  if (!text) return {};
  const value = await openRecord(HISTORY_CONTEXT, text, id, key, HISTORY_MAX_PLAIN, 'history');
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid saved history.');
  const out = {};
  for (const [chain, h] of Object.entries(value)) {
    // the proven coins: an unreadable list is left out (the coins are proven again), never the whole history
    if (chain === NODUS_COINS_KEY) {
      if (h && typeof h.address === 'string' && /^[0-9a-f]{128}$/.test(h.address) && Number.isSafeInteger(h.readAt) && h.readAt > 0 && h.readAt <= now + 60000) { try { fromSavedCoins(h.coins); out[chain] = { address: h.address, readAt: h.readAt, coins: h.coins }; } catch { /* proven again */ } }
      continue;
    }
    const nodus = chain === NODUS_ASSET.chain;
    if (!(nodus || historyKept(chain)) || !h || typeof h.address !== 'string' || h.address.length === 0 || h.address.length > 128 ||
        !Number.isSafeInteger(h.readAt) || h.readAt <= 0 || h.readAt > now + 60000 || (h.networkId !== undefined && !networksOf(chain).includes(h.networkId))) throw new Error('Invalid saved history.');
    if (nodus) {
      try { out[chain] = { address: h.address, readAt: h.readAt, page: nodusPageFromSaved(h.page) }; } catch { throw new Error('Invalid saved history.'); }
      continue;
    }
    out[chain] = { address: h.address, readAt: h.readAt, rows: checkHistoryRows(chain, h.rows), ...(h.networkId !== undefined ? { networkId: h.networkId } : {}) };
  }
  return out;
}

// The address book (src/address-book.js), saved only with a saved wallet,
// under its own key: [{ id, label, network, address }]. Unlike the
// balances and the history this is the user's own data, not a cache:
// src/app.js reports a failed save.
export const ADDRESS_BOOK_CONTEXT = 'nodus.wallet.addressbook.v1';
const ADDRESS_BOOK_MAX_PLAIN = 60000;
export const addressBookKeyFor = (phrase, id) => activityKeyFor(phrase, id, ADDRESS_BOOK_CONTEXT);
export async function serializeAddressBook(id, entries, key) {
  if (!Array.isArray(entries) || entries.length > ADDRESS_BOOK_MAX) throw new Error('The address book is too large to save.');
  const value = entries.map(({ id: entryId, label, network, address }) => ({ id: entryId, label, network, address }));
  return sealRecord(ADDRESS_BOOK_CONTEXT, id, value, key, ADDRESS_BOOK_MAX_PLAIN, 'address book entries');
}
// -> the checked list (src/address-book.js checkAddressBook, `validators`
// as there); anything that does not authenticate or check out throws.
export async function parseAddressBook(text, id, key, validators) {
  if (!text) return [];
  return checkAddressBook(await openRecord(ADDRESS_BOOK_CONTEXT, text, id, key, ADDRESS_BOOK_MAX_PLAIN, 'address book entries'), validators);
}

// The connected-websites record of the extension (the PermissionController
// `subjects`: each website's origin and the account it may see), saved only
// with a saved wallet under its own key and sealed like the history. Operator
// 2026-11-03 "Şifrelesin tabii canım." / "Hatta böyle olur. Tamam." /
// "Onaylıyorum." (docs/plans/decisions/2026-11-03-chrome-web-store.md:13,15):
// context nodus.wallet.sites.v1, storage key nodus.sites.v1, 400,000 plain bytes.
// Only the extension calls these; the web wallet and Connect site never do.
export const SITES_KEY = 'nodus.sites.v1';
export const SITES_CONTEXT = 'nodus.wallet.sites.v1';
const SITES_MAX_PLAIN = 400000;
export const sitesKeyFor = (phrase, id) => activityKeyFor(phrase, id, SITES_CONTEXT);
const isPlain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export async function serializeSites(id, subjects, key) {
  if (!isPlain(subjects)) throw new Error('Invalid connected sites.');
  return sealRecord(SITES_CONTEXT, id, subjects, key, SITES_MAX_PLAIN, 'connected sites');
}
// -> { origin: subject }; anything that does not authenticate or check out throws.
export async function parseSites(text, id, key) {
  if (!text) return {};
  const subjects = await openRecord(SITES_CONTEXT, text, id, key, SITES_MAX_PLAIN, 'connected sites');
  if (!isPlain(subjects) || Object.entries(subjects).some(([origin, subject]) => !isPlain(subject) || subject.origin !== origin || !isPlain(subject.permissions))) throw new Error('Invalid saved connected sites.');
  return subjects;
}

export async function serializeBalances(id, entries, key) {
  // `price` (optional): the last price read for the asset, { units, observedAt } with units a decimal string, kept next
  // to the balance so the total can be shown at once on the next open (an older build ignores the field).
  // `network`: the identity of the network the balance was read on (src/portfolio.js networkIdOf): a row is shown only for
  // that network, and a row saved without one (an older build) is dropped on load.
  // `contract` (optional, 0.1.183): the token contract the balance was read from (src/portfolio.js createKeptBalances); an
  // older build ignores the field, and a token row saved without it is not shown by this build.
  const selected = Object.entries(entries).slice(0, BALANCES_MAX).map(([asset, e]) => [asset, { units: e.units, observedAt: e.observedAt, address: e.address,
    ...(e.network !== undefined ? { network: e.network } : {}), ...(e.contract !== undefined ? { contract: e.contract } : {}), ...(e.price ? { price: { units: e.price.units, observedAt: e.price.observedAt } } : {}) }]);
  return sealRecord(BALANCES_CONTEXT, id, Object.fromEntries(selected), key, BALANCES_MAX_PLAIN, 'balances');
}
// -> { assetKey: { units: bigint, observedAt, address, network, contract?, price? } }; anything that does
// not authenticate or check out throws (the caller then shows nothing kept).
export async function parseBalances(text, id, key, now = Date.now()) {
  if (!text) return {};
  const entries = await openRecord(BALANCES_CONTEXT, text, id, key, BALANCES_MAX_PLAIN, 'balances');
  if (!entries || typeof entries !== 'object' || Array.isArray(entries) || Object.keys(entries).length > BALANCES_MAX) throw new Error('Invalid saved balances.');
  const out = {};
  for (const [asset, e] of Object.entries(entries)) {
    if (!/^[a-z0-9]{1,24}:[A-Za-z0-9]{1,12}$/.test(asset) || !e || typeof e.units !== 'string' || !/^(0|[1-9]\d{0,77})$/.test(e.units) ||
        !Number.isSafeInteger(e.observedAt) || e.observedAt <= 0 || e.observedAt > now + 60000 ||
        typeof e.address !== 'string' || e.address.length === 0 || e.address.length > 128) throw new Error('Invalid saved balances.');
    const p = e.price;
    if (p !== undefined && (!p || typeof p.units !== 'string' || !/^(0|[1-9]\d{0,77})$/.test(p.units) || !Number.isSafeInteger(p.observedAt) || p.observedAt <= 0 || p.observedAt > now + 60000)) throw new Error('Invalid saved balances.');
    // A legacy row (no network) is dropped, not assumed to be mainnet; a network that is present must be well formed.
    if (e.network === undefined) continue;
    if (typeof e.network !== 'string' || !/^[A-Za-z0-9:._-]{1,64}$/.test(e.network)) throw new Error('Invalid saved balances.');
    if (e.contract !== undefined && (typeof e.contract !== 'string' || !/^[A-Za-z0-9]{1,128}$/.test(e.contract))) throw new Error('Invalid saved balances.');
    out[asset] = { units: BigInt(e.units), observedAt: e.observedAt, address: e.address, network: e.network, ...(e.contract !== undefined ? { contract: e.contract } : {}), ...(p ? { price: { units: BigInt(p.units), observedAt: p.observedAt } } : {}) };
  }
  return out;
}
// This wallet's own identity, kept with a SAVED wallet only (0.1.97,
// operator 2026-10-12: "id saklanabilir … başka saklanabilecek bir şey varsa
// o da saklanabilir"; decision 2026-10-02-device-cache-only-when-saved): the
// receive-only addresses derived after unlock (NODUS = Nodus Connect's own
// ID, Cellframe, Ixios) and the own chain name and profile picture last
// shown. Shown at once on the next unlock while the addresses are derived
// again; a derived address always wins and replaces a kept one. Sealed like
// the balances under its own HKDF info (IDENTITY_CONTEXT).
export const IDENTITY_CONTEXT = 'nodus.wallet.identity.v1';
// Network keys are checked by form, not listed by name (0.1.102): a build
// without a network (Ixios off) must carry no mention of it
// (test/browser-ixios.js), and still reads a record that a build with it
// wrote — an address of a network this build lacks is ignored where shown
// (portfolio-view.js setAddress).
// `peers` (0.1.106, operator "kişi adlarını cüzdanda saklamayı da
// yapabilirsin"): the chain names of the NODUS account history's
// counterparties, fingerprint -> name, at most IDENTITY_PEERS_MAX (the last
// ones learned), shown at once on the next unlock and asked again that
// session. 200 × ~160 B + a 20 KB picture fit IDENTITY_MAX_PLAIN.
const IDENTITY_MAX_PLAIN = 60000, IDENTITY_CHAIN_KEY = /^[a-z][a-z0-9]{1,15}$/, IDENTITY_CHAINS_MAX = 8;
export const IDENTITY_PEERS_MAX = 200;
const IDENTITY_PEER_NAME = /^[a-z0-9]{1,64}$/;  // shape only; chain-names rules are checked where shown
const IDENTITY_AVATAR_MAX = 20480;              // base64 characters (connect/ui/text.js AVATAR_MAX_B64)
export const identityKeyFor = (phrase, id) => activityKeyFor(phrase, id, IDENTITY_CONTEXT);
// -> the checked identity, or throws. Shapes only: a name or picture is
// checked again where it is shown (connect/ui/chain-names.js chainNameOk,
// connect/ui/text.js avatarSource).
export function checkIdentity(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(k => !['addresses', 'name', 'avatar', 'peers'].includes(k))) throw new Error('Invalid saved identity.');
  const peers = value.peers ?? {};
  if (!peers || typeof peers !== 'object' || Array.isArray(peers) || Object.keys(peers).length > IDENTITY_PEERS_MAX ||
      Object.entries(peers).some(([fp, name]) => !/^[0-9a-f]{128}$/.test(fp) || typeof name !== 'string' || !IDENTITY_PEER_NAME.test(name))) throw new Error('Invalid saved identity.');
  const addresses = value.addresses ?? {};
  if (!addresses || typeof addresses !== 'object' || Array.isArray(addresses) || Object.keys(addresses).length > IDENTITY_CHAINS_MAX || Object.keys(addresses).some(k => !IDENTITY_CHAIN_KEY.test(k))) throw new Error('Invalid saved identity.');
  for (const [chain, a] of Object.entries(addresses)) {
    if (typeof a !== 'string' || (chain === 'nodus' ? !/^[0-9a-f]{128}$/.test(a) : !/^[A-Za-z0-9]{1,128}$/.test(a))) throw new Error('Invalid saved identity.');
  }
  if (value.name !== undefined && (typeof value.name !== 'string' || value.name.length > 64)) throw new Error('Invalid saved identity.');
  if (value.avatar !== undefined && (typeof value.avatar !== 'string' || value.avatar.length > IDENTITY_AVATAR_MAX || !/^[A-Za-z0-9+/]*={0,2}$/.test(value.avatar))) throw new Error('Invalid saved identity.');
  return { addresses: { ...addresses }, ...(value.name ? { name: value.name } : {}), ...(value.avatar ? { avatar: value.avatar } : {}), ...(Object.keys(peers).length ? { peers: { ...peers } } : {}) };
}
export async function serializeIdentity(id, value, key) {
  return sealRecord(IDENTITY_CONTEXT, id, checkIdentity(value), key, IDENTITY_MAX_PLAIN, 'identity');
}
export async function parseIdentity(text, id, key) {
  if (!text) return { addresses: {} };
  return checkIdentity(await openRecord(IDENTITY_CONTEXT, text, id, key, IDENTITY_MAX_PLAIN, 'identity'));
}
const header = data => ({ version: data.version, id: data.id, cipher: data.cipher, iv: data.iv });
// A smart-contract transaction's Activity row must be DURABLE before its
// envelope is sent (red-team 1 F8), and Activity is saved only for a wallet
// saved in this browser (src/app.js persistActivity resolves without saving
// when there is no saved session). The EVM record callback (src/app.js
// recordEvmActivity) calls this first (red-team 2): an unsaved wallet is
// refused there, so src/evm/contract.js confirm sends nothing. The NODUS
// send path does not use it.
export function requireSavedForEvm(saved) {
  if (saved !== true) throw new Error('Smart-contract transactions need this wallet to be saved in this browser first. Save it in Device & settings, then try again. Nothing was sent.');
}
export const ACTIVITY_MAX_ROWS = 100;
// A row read back by parseActivity carries `savedStatus`, the status it was
// SAVED with (its live `status` is reset to 'pending' until the tracker
// re-verifies it). A row made in this session has none.
// - unresolvedForRetention: the live status is not terminal() AND the row
//   was not saved as terminal — a row saved confirmed / failed / expired /
//   replaced / abandoned and not re-verified yet counts as resolved here.
// - savedForm: the status written. The live one, except a parsed row still
//   at its reset 'pending' whose saved status is terminal: that keeps its
//   saved status, so a re-save before the tracker runs does not turn a
//   confirmed row into a saved 'pending'.
// What holds or releases coins (src/adapters/nodus.js lockedInputs) reads
// the live status only; neither rule changes it.
const unresolvedForRetention = row => !terminal(row.status) && (row.savedStatus === undefined || !terminal(row.savedStatus));
const savedForm = row => (row.status === 'pending' && row.savedStatus !== undefined && terminal(row.savedStatus) ? row.savedStatus : row.status);
// A network whose account history this wallet reads from the chain (NODUS,
// and src/history.js HISTORY_SOURCES). There a CONFIRMED send is the chain
// list's, not this device's (0.1.91, operator 2026-10-12: "İkisi de aynı
// şeyi gösteriyor … cihazdan gösterenin bir anlamı yok") — once that list
// has SHOWN it (`listed`, set by src/app.js renderActivity when the chain
// list holds its hash / wire / block; 0.1.96, BUGS W-05): then it is not
// shown under "Sent from here" and not kept (below), so it is not verified
// again on every unlock. Until then it stays, shown and saved. A send still
// waiting, or one that never made it (failed / expired / replaced /
// abandoned), is not in the chain list and stays here. The LIVE status
// decides (0.1.96, W-08): a row saved confirmed and not re-checked yet stays
// visible, so a guard that reads the live status always has a row to act on.
export const chainListsHistory = chain => chain === NODUS_ASSET.chain || historySupported(chain);
export const confirmedOnChainList = row => chainListsHistory(row.chain) && row.status === 'confirmed' && row.listed === true;
// The "Sent from here" rows of one network (src/app.js renderActivity; pure,
// 0.1.97 so it is tested): marks `listed` on a confirmed row the chain's own
// list shows — NODUS: its wire or block in the node's page
// (nodus/history.js localRowsToShow, which also hides a pending row whose
// wire is already listed); another network: its hash among `historyRows`
// (hex compared without case) — and returns the rows still to show.
export function sentRowsToShow(all, { nodus = false, nodusPage = null, historyRows = [] } = {}) {
  if (nodus) {
    const rows = localRowsToShow(all, nodusPage, { limit: NODUS_HISTORY_LIMIT });
    const shown = new Set(rows);
    for (const row of all) if (row.status === 'confirmed' && !shown.has(row)) row.listed = true;
    return rows;
  }
  const norm = h => (typeof h === 'string' && /^(0x)?[0-9a-fA-F]+$/.test(h) ? h.toLowerCase() : h);
  const hashes = new Set((historyRows || []).map(r => norm(r.hash)));
  for (const row of all) if (row.status === 'confirmed' && hashes.has(norm(row.hash))) row.listed = true;
  return all.filter(row => !confirmedOnChainList(row));
}
// The rows kept in the saved Activity, in their given (time) order: EVERY
// unresolved row (a pending NODUS send or EVM reservation holds coins and
// must survive any number of newer rows), then the newest resolved rows up
// to ACTIVITY_MAX_ROWS in total. More unresolved rows than that cannot be
// saved (parseActivity reads at most ACTIVITY_MAX_ROWS) and are refused as
// too large, never dropped. A confirmed send of a network with a chain list
// (confirmedOnChainList above) is not kept.
function keptActivity(rows, reserved = 0) {
  rows = rows.filter(row => !confirmedOnChainList(row));
  // `reserved`: quarantined records (parseActivity), written back as they are;
  // each holds one slot and is never dropped
  const open = rows.filter(unresolvedForRetention).length + reserved;
  if (open > ACTIVITY_MAX_ROWS) throw new Error('Saved activity is too large.');
  let room = ACTIVITY_MAX_ROWS - open;
  const keep = new Array(rows.length).fill(false);
  for (let i = rows.length - 1; i >= 0; i--) {
    if (unresolvedForRetention(rows[i])) keep[i] = true;
    else if (room > 0) { keep[i] = true; room--; }
  }
  return rows.filter((_, i) => keep[i]);
}
// What a proof leaves in a NODUS record (plan 9.3 "What is remembered"; src/nodus/coin-proofs.js): the coins the payment
// creates and its refund coin, the verified height its expiry counts from, the height each input was proven present at and which
// coin it was (`origins`), the inputs that are free, and `pf` (a proof ended the payment: it stays final across a restart). In the encrypted
// activity record that exists today, with its limits (150 000 bytes, 100 rows): about 600 bytes more for each payment
// that is not final, and 35 for each of its inputs that was proven. Only well-formed values are written, so a malformed one never makes the record unreadable.
function nodusProofFields(row) {
  const out = {};
  if (validCreated(row.created)) {
    out.created = row.created.map(c => ({ id: c.id, amount: c.amount, self: c.self, ...(c.index !== undefined ? { index: c.index } : {}), ...(c.token ? { token: c.token } : {}) }));
    if (typeof row.refund === 'string' && /^[0-9a-f]{128}$/.test(row.refund)) out.refund = row.refund;
  }
  // the kind of transaction (activity.js PROOF_KINDS): the words of its end after a restart
  if (PROOF_KINDS.includes(row.proofKind)) out.proofKind = row.proofKind;
  if (typeof row.base === 'string' && /^(0|[1-9]\d{0,19})$/.test(row.base) && row.base !== '0') out.base = row.base;
  if (Array.isArray(row.proven) && row.inputs && row.proven.length === row.inputs.length && row.proven.every(h => Number.isSafeInteger(h) && h >= 0) && row.proven.some(h => h > 0)) out.proven = row.proven;
  if (row.pf !== true && validOrigins(row.origins, row.inputs)) out.origins = row.origins;
  if (Array.isArray(row.freed) && row.freed.length > 0 && row.freed.every(i => row.inputs?.includes(i))) out.freed = row.freed;
  if (row.pf === true && ['confirmed', 'failed', 'expired', 'unverified'].includes(row.status)) out.pf = true;
  return out;
}
// `quarantined`: the malformed-but-recoverable records parseActivity set
// aside (its `quarantined` list); their raw rows are written back unchanged
// after the kept rows, so their coin reservations survive every save.
export async function serializeActivity(id, rows, key, quarantined = rows.quarantined ?? []) {
  const data = { version: 2, id, cipher: 'AES-256-GCM', iv: encode(crypto.getRandomValues(new Uint8Array(12))) };
  // expiryHeight / fromHeight / inputs exist only on NODUS rows; JSON drops
  // them (undefined) for every other network, whose saved form is unchanged.
  // `status` is written as savedForm (above); `savedStatus` is never written.
  const selected = keptActivity(rows, quarantined.length).map(row => {
    const { chain, address, to, symbol, amount, hash, lastValidBlockHeight, expiration, nonce, createdAt, expiryHeight, fromHeight, inputs, tokenId, notSubmitted, networkId, amountAtoms, feeAtoms, submissionId, timestamp, signedPayload, gasLimit, gasPrice, maxFeePerGas, sequence, accountNumber, inputCapacities, timeoutHeight, executionWindowClosed, changeAtoms, maxBytes, snapshot, outpoints, funding } = row;
    // tokenId: a pinned token's NODUS send only (src/activity.js recordActivity);
    // absent (dropped by JSON) for every native row and every other network.
    return { chain, address, to, symbol, amount, hash, lastValidBlockHeight, expiration, nonce, createdAt, status: savedForm(row), expiryHeight, fromHeight, inputs, tokenId, ...(chain === NODUS_ASSET.chain ? nodusProofFields(row) : {}), ...(chain === 'ixios' ? {networkId,amountAtoms,feeAtoms,gasLimit,gasPrice,submissionId,...(signedPayload!==undefined?{signedPayload}:{})} : chain === 'tidecoin' ? {networkId,amountAtoms,feeAtoms,changeAtoms,maxBytes,snapshot,outpoints,funding,submissionId,...(signedPayload!==undefined?{signedPayload}:{})} : chain === 'algorand' ? {...(submissionId!==undefined?{submissionId}:{})} : chain === 'xion' ? {networkId,amountAtoms,feeAtoms,gasLimit,sequence,accountNumber,submissionId,...(timeoutHeight!==undefined?{timeoutHeight}:{}),...(executionWindowClosed!==undefined?{executionWindowClosed}:{}),...(signedPayload!==undefined?{signedPayload}:{})} : chain === 'qtc' ? {networkId,amountAtoms,feeAtoms,submissionId,...(signedPayload!==undefined?{signedPayload}:{})} : chain === 'ckb' ? {networkId,amountAtoms,feeAtoms,submissionId,...(inputCapacities!==undefined?{inputCapacities}:{}),...(signedPayload!==undefined?{signedPayload}:{})} : chain === 'asentum' ? {networkId,amountAtoms,gasLimit,maxFeePerGas,submissionId,...(signedPayload!==undefined?{signedPayload}:{})} : chain === 'splendor' ? {networkId,amountAtoms,feeAtoms,submissionId,...(signedPayload!==undefined?{timestamp,signedPayload}:{})} : chain === 'soqucoin' ? {...(submissionId!==undefined?{submissionId}:{}),...(feeAtoms!==undefined?{feeAtoms}:{}),...(signedPayload!==undefined?{signedPayload}:{})} : {}), ...((chain === 'algorand' || chain === 'soqucoin' || chain === 'splendor' || chain === 'asentum' || chain === 'xion' || chain === 'qtc' || chain === 'ckb' || chain === 'tidecoin' || chain === 'ixios') && notSubmitted === true ? { notSubmitted: true } : {}) };
  });
  const bytes = encoder.encode(JSON.stringify([...selected, ...quarantined.map(held => held.raw)]));
  try {
    if (bytes.length > MAX_PLAIN) throw new Error('Saved activity is too large.');
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: decode(data.iv, 12, 12), additionalData: encoder.encode(context + JSON.stringify(header(data))), tagLength: 128 }, key, bytes);
    return JSON.stringify({ ...data, ciphertext: encode(new Uint8Array(ciphertext)) });
  } finally { bytes.fill(0); }
}
export async function parseActivity(text, id, addresses, key) {
  if (!text) return [];
  if (typeof text !== 'string' || text.length > 202000) throw new Error('Saved activity is too large.');
  const data = JSON.parse(text);
  if (data?.version === 1) throw new Error('Old activity was not authenticated and cannot be trusted. Check the explorer before resending.');
  if (!data || Object.keys(data).sort().join() !== 'cipher,ciphertext,id,iv,version' || data.version !== 2 || data.id !== id || data.cipher !== 'AES-256-GCM') throw new Error('Saved activity does not match this wallet.');
  let bytes, rows;
  try {
    bytes = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: decode(data.iv, 12, 12), additionalData: encoder.encode(context + JSON.stringify(header(data))), tagLength: 128 }, key, decode(data.ciphertext, MAX_PLAIN + 16)));
    rows = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch { throw new Error('Saved activity authentication failed. Check the explorer before resending.'); }
  finally { bytes?.fill(0); }
  if (!Array.isArray(rows) || rows.length > 100) throw new Error('Invalid saved activity.');
  // One malformed row of THIS wallet's own NODUS sends no longer costs the
  // whole file: it is left out of the returned rows and recorded in the
  // (non-enumerable) `quarantined` list instead, when its coin reservation
  // can still be recovered (the same 1..15 distinct 128-hex inputs a pending
  // record needs). The caller keeps those inputs held and writes the raw
  // record back (serializeActivity `quarantined`), so the reservation
  // survives every later save. A row whose reservation cannot be recovered
  // (another network's, a wrong address, bad inputs) still rejects the file,
  // as before: sending is then blocked until the history is discarded.
  const kept = [], quarantined = [];
  for (const row of rows) {
    try { kept.push(readActivityRow(row, addresses)); }
    catch (error) {
      const held = quarantinedRow(row, addresses);
      if (!held) throw error;
      quarantined.push({ ...held, reason: error.message });
    }
  }
  Object.defineProperty(kept, 'quarantined', { value: quarantined, enumerable: false });
  return kept;
}
// The saved Activity text with ONLY its quarantined records removed (the
// "discard" of unreadable records): every readable row of the saved text and
// of `openRows` (this tab's, same chain:hash key, the tab's winning) is
// written back with its pending reservation and tracking — a valid
// outstanding payment is never dropped because a neighbour was malformed.
// Throws as parseActivity does when the text as a whole cannot be read.
export async function serializeWithoutQuarantined(text, id, addresses, key, openRows = []) {
  const saved = await parseActivity(text, id, addresses, key);
  const merged = new Map([...saved, ...openRows].map(row => [`${row.chain}:${row.hash}`, row]));
  const rows = [...merged.values()].sort((a, b) => {
    const time = Date.parse(a.createdAt) - Date.parse(b.createdAt), aKey = `${a.chain}:${a.hash}`, bKey = `${b.chain}:${b.hash}`;
    return time || (aKey < bKey ? -1 : aKey > bKey ? 1 : 0);
  });
  return serializeActivity(id, rows, key, []);
}
// The record of a malformed saved NODUS row whose reservation is recoverable
// (see parseActivity), or null. `raw` is the row exactly as it was read: it
// came out of this wallet's authenticated, JSON-decoded envelope and is
// written back unchanged.
function quarantinedRow(row, addresses) {
  if (!row || typeof row !== 'object' || row.chain !== NODUS_ASSET.chain || typeof row.address !== 'string') return null;
  if (!(addresses.nodus === undefined ? /^[0-9a-f]{128}$/.test(row.address) : row.address === addresses.nodus)) return null;
  const inputs = row.inputs;
  if (!Array.isArray(inputs) || inputs.length < 1 || inputs.length > 15 || new Set(inputs).size !== inputs.length || !inputs.every(input => typeof input === 'string' && /^[0-9a-f]{128}$/.test(input))) return null;
  // The tracking fields that validate on their own are kept with it (W-24), so
  // the app can release the lock once it is certain the coins are free
  // (src/adapters/nodus.js quarantineReleasable): a well-formed intent id and
  // an expiry height, judged by the same validators a readable row uses
  // (validHash; validNodusPending). The expiry is judged against the row's own
  // fromHeight when that is a well-formed height, so an expiry earlier than the
  // row's start (a contradiction) is not kept and the lock stays (W-28); only
  // a row without a well-formed fromHeight is judged with the expiry as its
  // own fromHeight.
  // `tokenRow`: the record names a token (its coins are not all in the native
  // coin list, so "inputs no longer listed" proves nothing for it).
  const kept = { address: row.address, inputs: [...inputs], tokenRow: row.tokenId !== undefined, raw: row };
  if (validHash(NODUS_ASSET.chain, row.hash)) kept.hash = row.hash;
  const fromHeight = typeof row.fromHeight === 'string' && /^[1-9]\d{0,19}$/.test(row.fromHeight) ? row.fromHeight : row.expiryHeight;
  if (validNodusPending({ expiryHeight: row.expiryHeight, fromHeight, inputs })) kept.expiryHeight = row.expiryHeight;
  return kept;
}
// What makes a quarantine lock the same reservation across saves (W-29): its
// whole lock-defining content — address, the inputs as a set, hash, expiry and
// whether it is a token row. A changed reservation has a different key.
export const quarantineLockKey = lock => JSON.stringify([lock.address, [...lock.inputs].sort(), lock.hash ?? null, lock.expiryHeight ?? null, lock.tokenRow === true]);
// The lock rows for a fresh save: each reuses the object of the previous lock
// with the same key (so a release recorded against that object, in
// `released`, survives the save); a new or changed reservation keeps its new
// object and is locked. Released entries whose lock is gone are dropped.
// Records with equal keys are matched one to one, in order.
export function reuseQuarantineLocks(previous, fresh, released) {
  const pool = new Map();
  for (const lock of previous) { const key = quarantineLockKey(lock); pool.set(key, [...(pool.get(key) ?? []), lock]); }
  const next = fresh.map(lock => pool.get(quarantineLockKey(lock))?.shift() ?? lock);
  for (const lock of [...released]) if (!next.includes(lock)) released.delete(lock);
  return next;
}
// The proof fields of a saved NODUS record, checked (nodusProofFields wrote them). A malformed field is left out, never
// guessed: the record then has fewer ways to end by proof (steps 3 and 4 need `created` and `refund`) and none to free
// a coin it does not list.
function readNodusProof(row) {
  const out = {};
  if (row.created !== undefined && validCreated(row.created)) {
    out.created = row.created.map(c => ({ id: c.id, amount: c.amount, self: c.self, ...(c.index !== undefined ? { index: c.index } : {}), ...(c.token ? { token: c.token } : {}) }));
    if (typeof row.refund === 'string' && /^[0-9a-f]{128}$/.test(row.refund)) out.refund = row.refund;
  }
  if (PROOF_KINDS.includes(row.proofKind)) out.proofKind = row.proofKind;
  if (typeof row.base === 'string' && /^[1-9]\d{0,19}$/.test(row.base)) out.base = row.base;
  if (Array.isArray(row.proven) && row.proven.length === row.inputs.length && row.proven.every(h => Number.isSafeInteger(h) && h >= 0)) out.proven = [...row.proven];
  if (validOrigins(row.origins, row.inputs)) out.origins = [...row.origins];
  if (Array.isArray(row.freed) && row.freed.every(i => typeof i === 'string' && row.inputs.includes(i))) out.freed = [...new Set(row.freed)];
  return out;
}
// A saved NODUS record that stays final across a restart: one a proof ended (`pf`: confirmed, failed, expired or
// unverified, its free coins listed in `freed`), and one an OLDER version saved as 'confirmed' (a node's report; its coins
// are spent, so nothing is checked again for it and its inputs stay held as they were). Every other saved status is
// checked again from the start: an 'expired' or 'failed' record from a node's word frees nothing until a proof says so.
function nodusStaysFinal(row) {
  if (row.pf === true) return ['confirmed', 'failed', 'expired', 'unverified'].includes(row.status);
  return row.status === 'confirmed';
}
const nodusFinalNote = row => (row.pf === true
  ? { confirmed: proofKindNote(row.proofKind, 'confirmed', 'Payment made: checked.'), failed: proofKindNote(row.proofKind, 'failed', 'This payment failed. The fee was taken, the rest came back.'), expired: 'Not carried out; its coins that were proven there are free again.', unverified: 'It could not be checked whether this payment was made.' }[row.status]
  : 'Included in a block (reported by one Nodus node, before payments were checked by proof).');
function readActivityRow(row, addresses) {
    // A NODUS row: its address is derived after unlock (src/app.js
    // showNodusAddress), so while addresses.nodus is still unknown any 128-hex
    // owner is accepted — the row is inside this wallet's authenticated
    // envelope — and the app shows it only once the addresses match.
    const nodus = row?.chain === NODUS_ASSET.chain;
    if (row?.chain === 'ixios') {
      if(!validIxiosPending(row)||(addresses.ixios!==undefined&&row.address!==addresses.ixios)||row.symbol!=='IXIOS'||row.amount!==formatUnits(BigInt(row.amountAtoms),18)||typeof row.createdAt!=='string'||!Number.isFinite(Date.parse(row.createdAt))||!['pending','unknown','confirmed','failed'].includes(row.status)||(row.notSubmitted!==undefined&&(row.notSubmitted!==true||row.status!=='failed'))||row.lastValidBlockHeight!==undefined||row.expiration!==undefined||row.inputs!==undefined||row.tokenId!==undefined)throw Error('Invalid saved Ixios activity.');
      if(row.signedPayload!==undefined)validateIxiosSignedPayload(row);
      return {chain:'ixios',address:row.address,to:row.to,symbol:'IXIOS',amount:row.amount,hash:row.hash,networkId:row.networkId,amountAtoms:row.amountAtoms,feeAtoms:row.feeAtoms,gasLimit:row.gasLimit,gasPrice:row.gasPrice,nonce:row.nonce,submissionId:row.submissionId,createdAt:row.createdAt,...(row.signedPayload!==undefined?{signedPayload:{encoding:row.signedPayload.encoding,data:row.signedPayload.data}}:{}),...(row.notSubmitted===true?{notSubmitted:true}:{}),endpoint:ixiosNetwork(row.networkId).endpoint,savedStatus:row.status,status:'pending',note:'Authenticated Ixios nonce; outcome unresolved until independently checked.'};
    }
    if (row?.chain === 'tidecoin') {
      validateTidecoinFundingEvidence(row);if((addresses.tidecoin!==undefined&&row.address!==addresses.tidecoin)||row.symbol!=='TDC'||row.amount!==formatUnits(BigInt(row.amountAtoms),8)||typeof row.createdAt!=='string'||!Number.isFinite(Date.parse(row.createdAt))||!['pending','unknown','confirmed','failed'].includes(row.status)||(row.notSubmitted!==undefined&&(row.notSubmitted!==true||row.status!=='failed'))||row.lastValidBlockHeight!==undefined||row.expiration!==undefined||row.nonce!==undefined||row.inputs!==undefined||row.tokenId!==undefined)throw Error('Invalid saved Tidecoin activity.');if(row.signedPayload!==undefined)validateTidecoinSignedPayload(row);
      return {chain:'tidecoin',address:row.address,to:row.to,symbol:'TDC',amount:row.amount,hash:row.hash,networkId:'mainnet',amountAtoms:row.amountAtoms,feeAtoms:row.feeAtoms,changeAtoms:row.changeAtoms,maxBytes:row.maxBytes,snapshot:{height:row.snapshot.height,hash:row.snapshot.hash},outpoints:row.outpoints.map(({txid,vout})=>({txid,vout})),funding:row.funding.map(({txid,vout,rawTx,blockHeight,blockHash})=>({txid,vout,rawTx,blockHeight,blockHash})),submissionId:row.submissionId,createdAt:row.createdAt,...(row.signedPayload!==undefined?{signedPayload:{encoding:row.signedPayload.encoding,data:row.signedPayload.data}}:{}),...(row.notSubmitted===true?{notSubmitted:true}:{}),savedStatus:row.status,status:'pending',note:'Authenticated TDC inputs; outcome unresolved until independently checked.'};
    }
    if (row?.chain === 'qtc') {
      if(!validQtcPending(row)||(addresses.qtc!==undefined&&row.address!==addresses.qtc)||row.symbol!=='QTC'||row.amount!==formatUnits(BigInt(row.amountAtoms),8)||typeof row.createdAt!=='string'||!Number.isFinite(Date.parse(row.createdAt))||!['pending','unknown','confirmed','failed'].includes(row.status)||(row.status==='failed'&&row.notSubmitted!==true)||(row.notSubmitted!==undefined&&(row.notSubmitted!==true||row.status!=='failed'))||row.lastValidBlockHeight!==undefined||row.expiration!==undefined||row.nonce!==undefined||row.tokenId!==undefined)throw new Error('Invalid saved QTC activity.');
      if(row.signedPayload!==undefined)validateQtcSignedPayload(row);
      return {chain:'qtc',address:row.address,to:row.to,symbol:'QTC',amount:row.amount,hash:row.hash,networkId:row.networkId,amountAtoms:row.amountAtoms,feeAtoms:row.feeAtoms,inputs:[...row.inputs],submissionId:row.submissionId,createdAt:row.createdAt,...(row.signedPayload!==undefined?{signedPayload:{encoding:row.signedPayload.encoding,data:row.signedPayload.data}}:{}),...(row.notSubmitted===true?{notSubmitted:true}:{}),endpoint:row.networkId==='mainnet'?'https://qtc.events':'https://testnet.qtc.events',savedStatus:row.status,status:'pending',note:'Authenticated QTC outpoints; outcome unresolved until independently checked.'};
    }
    if (row?.chain === 'xion') {
      if(!validXionPending(row)||(addresses.xion!==undefined&&row.address!==addresses.xion)||row.symbol!=='XION'||row.amount!==formatUnits(BigInt(row.amountAtoms),6)||typeof row.createdAt!=='string'||!Number.isFinite(Date.parse(row.createdAt))||!['pending','unknown','confirmed','failed'].includes(row.status)||(row.notSubmitted!==undefined&&(row.notSubmitted!==true||row.status!=='failed'))||row.lastValidBlockHeight!==undefined||row.expiration!==undefined||row.inputs!==undefined||row.nonce!==undefined||row.tokenId!==undefined)throw new Error('Invalid saved XION activity.');
      if(row.signedPayload!==undefined)validateXionSignedPayload(row);
      return {chain:'xion',address:row.address,to:row.to,symbol:'XION',amount:row.amount,hash:row.hash,networkId:row.networkId,amountAtoms:row.amountAtoms,feeAtoms:row.feeAtoms,gasLimit:row.gasLimit,sequence:row.sequence,accountNumber:row.accountNumber,...(row.timeoutHeight!==undefined?{timeoutHeight:row.timeoutHeight}:{}),...(row.executionWindowClosed!==undefined?{executionWindowClosed:{...row.executionWindowClosed}}:{}),submissionId:row.submissionId,createdAt:row.createdAt,...(row.signedPayload!==undefined?{signedPayload:{encoding:row.signedPayload.encoding,data:row.signedPayload.data}}:{}),endpoint:row.networkId==='mainnet'?'https://api.xion-mainnet-1.burnt.com':'https://api.xion-testnet-2.burnt.com',...(row.notSubmitted===true?{notSubmitted:true}:{}),savedStatus:row.status,status:'pending',note:'Authenticated XION record; verifying network status.'};
    }
    if (row?.chain === 'ckb') {
      if(!validCkbPending(row)||(addresses.ckb!==undefined&&row.address!==addresses.ckb)||row.symbol!=='CKB'||row.amount!==formatUnits(BigInt(row.amountAtoms),8)||typeof row.createdAt!=='string'||!Number.isFinite(Date.parse(row.createdAt))||!['pending','unknown','confirmed','failed'].includes(row.status)||(row.status==='failed'&&row.notSubmitted!==true)||(row.notSubmitted!==undefined&&(row.notSubmitted!==true||row.status!=='failed'))||row.lastValidBlockHeight!==undefined||row.expiration!==undefined||row.nonce!==undefined||row.tokenId!==undefined)throw new Error('Invalid saved CKB activity.');
      if(row.signedPayload!==undefined)validateCkbSignedPayload(row);
      return {chain:'ckb',address:row.address,to:row.to,symbol:'CKB',amount:row.amount,hash:row.hash,networkId:row.networkId,amountAtoms:row.amountAtoms,feeAtoms:row.feeAtoms,inputs:[...row.inputs],...(row.inputCapacities!==undefined?{inputCapacities:[...row.inputCapacities]}:{}),submissionId:row.submissionId,createdAt:row.createdAt,...(row.signedPayload!==undefined?{signedPayload:{encoding:row.signedPayload.encoding,data:row.signedPayload.data}}:{}),...(row.notSubmitted===true?{notSubmitted:true}:{}),endpoint:ckbNetwork(row.networkId).rpc,savedStatus:row.status,status:'pending',note:'Authenticated CKB outpoints; outcome unresolved until independently checked.'};
    }
    if (row?.chain === 'asentum') {
      if(!validAsentumPending(row)||(addresses.asentum!==undefined&&row.address!==addresses.asentum)||row.symbol!=='ASE'||row.amount!==formatUnits(BigInt(row.amountAtoms),18)||typeof row.createdAt!=='string'||!Number.isFinite(Date.parse(row.createdAt))||!['pending','unknown','confirmed','failed'].includes(row.status)||(row.notSubmitted!==undefined&&(row.notSubmitted!==true||row.status!=='failed'))||row.lastValidBlockHeight!==undefined||row.expiration!==undefined||row.inputs!==undefined||row.tokenId!==undefined)throw new Error('Invalid saved Asentum activity.');
      if(row.signedPayload!==undefined)validateAsentumSignedPayload(row);
      return {chain:'asentum',address:row.address,to:row.to,symbol:'ASE',amount:row.amount,hash:row.hash,networkId:row.networkId,amountAtoms:row.amountAtoms,nonce:row.nonce,gasLimit:row.gasLimit,maxFeePerGas:row.maxFeePerGas,submissionId:row.submissionId,createdAt:row.createdAt,...(row.signedPayload!==undefined?{signedPayload:{encoding:row.signedPayload.encoding,data:row.signedPayload.data}}:{}),endpoint:'https://testnet.asentum.com',...(row.notSubmitted===true?{notSubmitted:true}:{}),savedStatus:row.status,status:'pending',note:'Authenticated ASE record; verifying network status.'};
    }
    if (row?.chain === 'splendor') {
      if (!validSplendorPending(row) || (addresses.splendor !== undefined && row.address !== addresses.splendor)
        || row.symbol !== 'SPLD' || row.amount !== formatUnits(BigInt(row.amountAtoms),18)
        || typeof row.createdAt !== 'string' || !Number.isFinite(Date.parse(row.createdAt))
        || !['pending','unknown','confirmed','failed'].includes(row.status)
        || (row.notSubmitted !== undefined && (row.notSubmitted !== true || row.status !== 'failed'))
        || (row.submissionId !== undefined && (typeof row.submissionId !== 'string' || !/^[0-9a-f]{32}$/.test(row.submissionId)))
        || row.lastValidBlockHeight !== undefined || row.expiration !== undefined || row.inputs !== undefined || row.tokenId !== undefined) throw new Error('Invalid saved Splendor activity.');
      if (row.signedPayload !== undefined) validateSplendorSignedPayload(row);
      else if (row.timestamp !== undefined) throw new Error('Invalid saved Splendor recovery data.');
      return {chain:'splendor',address:row.address,to:row.to,symbol:'SPLD',amount:row.amount,hash:row.hash,
        networkId:row.networkId,amountAtoms:row.amountAtoms,feeAtoms:row.feeAtoms,nonce:row.nonce,submissionId:row.submissionId,createdAt:row.createdAt,
        ...(row.signedPayload!==undefined?{timestamp:row.timestamp,signedPayload:{encoding:row.signedPayload.encoding,data:row.signedPayload.data}}:{}),
        endpoint:row.networkId==='mainnet'?'https://quantum-rpc.splendor.org':'https://quantum-rpc-testnet.splendor.org',
        ...(row.notSubmitted===true?{notSubmitted:true}:{}),savedStatus:row.status,status:'pending',note:'Authenticated SPLD record; verifying network status.'};
    }
    if (row?.chain === 'soqucoin') {
      soquScript(row.address); soquScript(row.to);
      if ((addresses.soqucoin !== undefined && row.address !== addresses.soqucoin) || row.symbol !== 'SOQ' || !validHash(row.chain, row.hash) || !validSoquPending(row)
        || typeof row.amount !== 'string' || !/^(0|[1-9]\d{0,10})(\.\d{1,8})?$/.test(row.amount)
        || typeof row.createdAt !== 'string' || !Number.isFinite(Date.parse(row.createdAt))
        || !['pending','unknown','confirmed','failed'].includes(row.status)
        || (row.notSubmitted !== undefined && (row.notSubmitted !== true || row.status !== 'failed'))
        || (row.submissionId !== undefined && (typeof row.submissionId !== 'string' || !/^[0-9a-f]{32}$/.test(row.submissionId)))
        || row.lastValidBlockHeight !== undefined || row.expiration !== undefined || row.nonce !== undefined) throw new Error('Invalid saved SOQ activity.');
      if(row.feeAtoms!==undefined&&(typeof row.feeAtoms!=='string'||!/^[1-9]\d{0,8}$/.test(row.feeAtoms)||BigInt(row.feeAtoms)>200000000n))throw new Error('Invalid saved SOQ fee.');
      if(row.signedPayload!==undefined){if(typeof row.signedPayload?.data!=='string'||row.signedPayload.data.length>120000)throw new Error('Invalid saved SOQ payload.');validateSoquSignedPayload(row);}
      return { chain: row.chain, address: row.address, to: row.to, symbol: row.symbol, amount: row.amount,
        hash: row.hash, createdAt: row.createdAt, endpoint: 'https://mainnet-rpc.soqu.org',
        inputs: row.inputs.map(({txid,vout}) => ({txid,vout})), ...(row.submissionId !== undefined ? {submissionId:row.submissionId} : {}), ...(row.feeAtoms!==undefined?{feeAtoms:row.feeAtoms}:{}), ...(row.signedPayload!==undefined?{signedPayload:{encoding:row.signedPayload.encoding,data:row.signedPayload.data}}:{}), ...(row.notSubmitted === true ? {notSubmitted:true} : {}),
        savedStatus: row.status, status: 'pending', note: 'Authenticated SOQ outpoints; verifying network status.' };
    }
    const algo = row?.chain === 'algorand';
    if (row?.notSubmitted !== undefined && (!algo || row.notSubmitted !== true || row.status !== 'failed')) throw new Error('Invalid saved submission status.');
    if (algo) {
      algorandAddressBytes(row.address); algorandAddressBytes(row.to);
      if ((addresses.algorand !== undefined && row.address !== addresses.algorand) || row.symbol !== 'ALGO' || !/^\d{1,14}(\.\d{1,6})?$/.test(row.amount) || !Number.isSafeInteger(row.lastValidBlockHeight) || row.lastValidBlockHeight <= 0 || row.nonce !== undefined || row.expiration !== undefined || (row.submissionId!==undefined && (typeof row.submissionId!=='string'||!/^[0-9a-f]{32}$/.test(row.submissionId)))) throw new Error('Invalid saved Algorand activity.');
    }
    // tokenId (design docs/plans/2026-10-22-connect-native-tokens-design.md
    // §6 item 7): a row without one is a native row (its symbol NODUS, as
    // every row saved before tokens); one WITH one is a token send — 128 hex,
    // not all zero (a native send never writes it), and a symbol of the
    // wallet's own shape. Whether the token is still pinned is NOT judged
    // here: such a row is kept either way (its coins stay held) and shown
    // "unknown token" by src/activity.js activitySymbol, so one token row
    // never costs the whole file. Any other network's row has none.
    const tokenRow = nodus && row.tokenId !== undefined;
    if (!nodus && row?.tokenId !== undefined) throw new Error('Invalid saved activity.');
    if (nodus && (!(addresses.nodus === undefined ? /^[0-9a-f]{128}$/.test(row.address) : row.address === addresses.nodus)
        || (tokenRow ? typeof row.tokenId !== 'string' || !/^[0-9a-f]{128}$/.test(row.tokenId) || row.tokenId === '0'.repeat(128) || typeof row.symbol !== 'string' || !/^[A-Za-z0-9]{1,12}$/.test(row.symbol) : row.symbol !== NODUS_ASSET.symbol)
        || !/^[0-9a-f]{128}$/.test(row.to) || !validNodusPending(row) || row.lastValidBlockHeight !== undefined || row.expiration !== undefined || row.nonce !== undefined)) throw new Error('Invalid saved activity.');
    if (!row || !(nodus || algo || Object.hasOwn(CHAINS, row.chain)) || (!nodus && !algo && row.address !== addresses[row.chain]) || !validHash(row.chain, row.hash) || typeof row.to !== 'string' || row.to.length > 128 || typeof row.symbol !== 'string' || row.symbol.length > 12 || typeof row.amount !== 'string' || !/^\d{1,78}(\.\d{1,18})?$/.test(row.amount) || typeof row.createdAt !== 'string' || !Number.isFinite(Date.parse(row.createdAt)) || !(row.nonce === undefined || Number.isSafeInteger(row.nonce)) || !['pending','included','unknown','confirmed','failed','expired','replaced','abandoned','unverified'].includes(row.status)) throw new Error('Invalid saved activity.');
    if (row.lastValidBlockHeight !== undefined && (!Number.isSafeInteger(row.lastValidBlockHeight) || row.lastValidBlockHeight < 0)) throw new Error('Invalid saved expiry.');
    if (row.expiration !== undefined && (!Number.isSafeInteger(row.expiration) || row.expiration < 0)) throw new Error('Invalid saved expiry.');
    // Every saved status is re-verified from the network (NODUS included: an
    // 'expired' row locks its coins again until a fresh scan says so). The
    // status it was saved with stays in memory as `savedStatus`, for
    // serializeActivity's retention and re-save only (keptActivity / savedForm).
    return { ...(algo && row.submissionId !== undefined ? {submissionId:row.submissionId} : {}), ...(algo && row.notSubmitted === true ? { notSubmitted: true } : {}), savedStatus: row.status, chain: row.chain, address: row.address, to: row.to, symbol: row.symbol, amount: row.amount, endpoint: algo ? 'https://mainnet-api.algonode.cloud' : nodus ? undefined : CHAINS[row.chain].endpoint, hash: row.hash, createdAt: row.createdAt, lastValidBlockHeight: row.lastValidBlockHeight, expiration: row.expiration, nonce: row.nonce, ...(nodus ? { expiryHeight: row.expiryHeight, fromHeight: row.fromHeight, inputs: [...row.inputs], ...(tokenRow ? { tokenId: row.tokenId } : {}), ...readNodusProof(row) } : {}), ...(row.status === 'abandoned' ? { status: 'abandoned', note: 'Marked abandoned by you; the network may still include it. Check the explorer.' } : nodus && nodusStaysFinal(row) ? { status: row.status, note: nodusFinalNote(row), ...(row.pf === true ? { pf: true } : {}) } : { status: 'pending', note: 'Authenticated local record; verifying network status.' }) };
}
