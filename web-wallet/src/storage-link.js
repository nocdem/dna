// "Connect to this computer" — the parts of the Connect site that talk to the
// Windows program "Nodus Storage" (contract /opt/dna/tasks/ls/gui/connect-contract.md
// sections 1, 4 and 5; request code: docs/plans/decisions/2026-10-14-consent-request-code.md;
// plan docs/plans/approved/2026-12-23-light-storage-node.md, Operator clarifications 2026-12-24).
//
// Nothing here is secret and nothing here goes to the chain: the link carries
// the unsigned request code, the answer is a consent only the wallet it names
// can use. What comes back is untrusted input: it is read, size-limited and
// checked here, and then goes through the page's own consent checks.
//
// No import: this file is pure (no document at load), so a unit test loads it
// in Node as it is.

export const LINK_BASE = 'nodus-storage:connect';
export const LINK_VERSION = '1';
// "Become a storage node" is a screen of the Connect site only (src/connect-main.js).
export const LINK_SOURCES = Object.freeze(['connect']);
export const MAX_LINK_LENGTH = 1024;
// The program takes a link for 15 minutes and may then check and sign for 5 more
// (nodus/tools/nodus_storage_view.h NSV_LINK_MAX_AGE_S, nodus_light_storage_cmd.h
// NLCMD_CONSENT_MAX_S and the registration's 90 s): its answer must still be taken.
export const REQUEST_TTL_MS = 30 * 60 * 1000;
export const MISSING_PROGRAM_MS = 3000;
export const ANSWER_WAIT_MS = 3000;
export const MAX_ANSWER_DATA = 64 * 1024;
export const MAX_CONSENT_BYTES = 32 * 1024;
export const ANSWER_PARAM = 'storage-answer';
export const ANSWER_CHANNEL = 'nodus-storage-answer-v1';
export const MISSING_PROGRAM_TEXT = 'If nothing opened, the Nodus Storage program is not on this computer.';

const TOKEN = /^[0-9a-f]{32}$/;
// The storage request code of decision 2026-10-14 (role storage only: the
// witness flow does not use this link).
const STORAGE_CODE = /^nodus-consent-v1:storage:[0-9a-f]{128}:(?:[1-9]\d{0,19}):[0-9a-f]{64}$/;
const B64URL = /^[A-Za-z0-9_-]*$/;
const B64URL_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');

// 32 lowercase hex from the browser's random source (one per request).
export function makeToken(cryptoSource = globalThis.crypto) {
  if (!cryptoSource || typeof cryptoSource.getRandomValues !== 'function') throw new Error('No secure random source is available in this browser.');
  return hex(cryptoSource.getRandomValues(new Uint8Array(16)));
}

// ── base64url, no padding, strict ───────────────────────────────────────
export function base64urlEncode(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += B64URL_CHARS[(n >> 18) & 63] + B64URL_CHARS[(n >> 12) & 63];
    if (i + 1 < bytes.length) out += B64URL_CHARS[(n >> 6) & 63];
    if (i + 2 < bytes.length) out += B64URL_CHARS[n & 63];
  }
  return out;
}
// null for anything that is not canonical base64url without padding (a
// character outside the alphabet, "=", a length no byte string has, or
// leftover bits that are not zero).
export function base64urlDecode(text) {
  if (typeof text !== 'string' || !B64URL.test(text) || text.length % 4 === 1) return null;
  const bytes = new Uint8Array(Math.floor(text.length * 3 / 4));
  let o = 0;
  for (let i = 0; i < text.length; i += 4) {
    const chunk = text.slice(i, i + 4);
    let n = 0;
    for (const ch of chunk) n = (n << 6) | B64URL_CHARS.indexOf(ch);
    n <<= 6 * (4 - chunk.length);
    bytes[o++] = (n >> 16) & 255;
    if (chunk.length > 2) bytes[o++] = (n >> 8) & 255;
    if (chunk.length > 3) bytes[o++] = n & 255;
    if (chunk.length === 2 && (n & 0xffff) !== 0) return null;
    if (chunk.length === 3 && (n & 0xff) !== 0) return null;
  }
  return bytes;
}

// ── wallet → program: the link (contract section 1) ─────────────────────
export function buildStorageLink({ from, token, code } = {}) {
  if (!LINK_SOURCES.includes(from)) throw new Error('Unknown source for the link to the Nodus Storage program.');
  if (typeof token !== 'string' || !TOKEN.test(token)) throw new Error('Invalid request token.');
  if (typeof code !== 'string' || !STORAGE_CODE.test(code)) throw new Error('Invalid storage request code.');
  const link = `${LINK_BASE}?v=${LINK_VERSION}&from=${from}&t=${token}&code=${encodeURIComponent(code)}`;
  if (link.length > MAX_LINK_LENGTH) throw new Error('The link to the Nodus Storage program is too long.');
  return link;
}

// ── program → wallet: the answer in the address (contract sections 3, 4) ─
// hash: `location.hash`. null when the address carries no answer at all;
// otherwise { ok: true, t, consent } or { ok: false, reason }.
export function parseAnswerFragment(hash) {
  const prefix = `#${ANSWER_PARAM}=`;
  if (typeof hash !== 'string' || !hash.startsWith(prefix)) return null;
  const rest = hash.slice(prefix.length);
  const dot = rest.indexOf('.');
  if (dot !== 32) return { ok: false, reason: 'damaged' };
  const t = rest.slice(0, dot), data = rest.slice(dot + 1);
  if (!TOKEN.test(t) || data.length === 0) return { ok: false, reason: 'damaged' };
  if (data.length > MAX_ANSWER_DATA) return { ok: false, reason: 'too-long' };
  const bytes = base64urlDecode(data);
  if (!bytes) return { ok: false, reason: 'damaged' };
  if (bytes.length > MAX_CONSENT_BYTES) return { ok: false, reason: 'too-long' };
  let consent;
  try { consent = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return { ok: false, reason: 'damaged' }; }
  if (consent.trim() === '') return { ok: false, reason: 'damaged' };
  return { ok: true, t, consent };
}

// ── the open request: one at a time, 30 minutes, used once (section 4) ──
// Kept in memory only (decision 2026-10-02-device-cache-only-when-saved).
// A wrong token does not use the open request up; an old one is dropped.
export function createOpenRequest({ now = () => Date.now(), random = () => makeToken() } = {}) {
  let current = null;
  return {
    open() { current = { token: random(), at: now() }; return current.token; },
    cancel() { current = null; },
    isOpen() { return current !== null && now() - current.at <= REQUEST_TTL_MS; },
    take(token) {
      if (!current) return { ok: false, reason: 'none' };
      if (now() - current.at > REQUEST_TTL_MS) { current = null; return { ok: false, reason: 'expired' }; }
      if (typeof token !== 'string' || token !== current.token) return { ok: false, reason: 'wrong' };
      current = null;
      return { ok: true };
    }
  };
}

// ── what the page may show ──────────────────────────────────────────────
// The program exists on Windows desktops only. userAgentData (Chromium) is
// read first, the user-agent text is the fallback; a phone is never a desktop.
export function isWindowsDesktop({ userAgentData, userAgent } = {}) {
  if (userAgentData && typeof userAgentData.platform === 'string' && userAgentData.platform !== '') {
    return userAgentData.platform === 'Windows' && userAgentData.mobile !== true;
  }
  const ua = typeof userAgent === 'string' ? userAgent : '';
  return /Windows NT/.test(ua) && !/Windows Phone|IEMobile|Mobile/i.test(ua);
}
// The wallet in the short form of the drawing of the program's screen "Is
// this your wallet?" (2f0d…a91c): four characters, an ellipsis, four.
export function shortWallet(fingerprint) {
  if (typeof fingerprint !== 'string' || !/^[0-9a-f]{128}$/.test(fingerprint)) throw new Error('Invalid wallet fingerprint.');
  return `${fingerprint.slice(0, 4)}…${fingerprint.slice(-4)}`;
}

// ── the tab that holds the open request listens for answers ─────────────
// Messages on the channel: { type: 'answer', id, t, consent } from the new
// tab, { type: 'ack', id, accepted } back. `accept(t, consent)` returns true
// only when it took the answer. Anything that is not an answer of this shape
// is ignored and gets no reply. Returns the function that stops listening.
export function listenForAnswers({ channel, accept }) {
  const onMessage = event => {
    const data = event?.data;
    if (!data || typeof data !== 'object' || data.type !== 'answer') return;
    const { id, t, consent } = data;
    if (typeof id !== 'string' || !TOKEN.test(id) || typeof t !== 'string' || !TOKEN.test(t)) return;
    if (typeof consent !== 'string' || consent.length === 0 || consent.length > MAX_CONSENT_BYTES) return;
    let accepted = false;
    try { accepted = accept(t, consent) === true; } catch { accepted = false; }
    channel.postMessage({ type: 'ack', id, accepted });
  };
  channel.addEventListener('message', onMessage);
  return () => channel.removeEventListener('message', onMessage);
}

// ── the new tab the answer arrives in (contract section 4, "Sites") ─────
// Takes the answer out of the address at once, so it is never kept in the
// history, a reload or a copied address. null: the address carries none.
export function takeAnswerFromAddress(location, history) {
  const parsed = parseAnswerFragment(location.hash);
  if (parsed === null) return null;
  history.replaceState(null, '', `${location.pathname}${location.search}`);
  return parsed;
}

export const ANSWER_TAB_TEXTS = Object.freeze({
  handed: 'The answer was handed to Nodus Connect. You can close this tab.',
  damaged: 'This answer from Nodus Storage is damaged and cannot be used. Go back to Nodus Connect and press “Connect to this computer” again.',
  noRequest: 'No request is open in this browser for this answer, or it was already used. Go back to Nodus Connect and press “Connect to this computer” again.',
  noTab: 'Nodus Connect did not take this answer. Copy the text below and paste it in Nodus Connect, on “Become a storage node”, after “My node is on another computer”.',
  copyUnavailable: 'Copy is unavailable here; select the text and copy it.'
});

// Shows one of the sentences above in this tab; every text goes through
// textContent. `env`: { document, Channel (BroadcastChannel), setTimer,
// clearTimer, clipboard }, all injectable for a test. Returns { dispose }.
export function showAnswerTab(parsed, env) {
  const { document: doc } = env;
  const Channel = 'Channel' in env ? env.Channel : globalThis.BroadcastChannel;
  const setTimer = env.setTimer ?? globalThis.setTimeout, clearTimer = env.clearTimer ?? globalThis.clearTimeout;
  const box = doc.createElement('section');
  box.className = 'storage-answer-tab';
  box.setAttribute('role', 'status');
  const say = text => { const p = doc.createElement('p'); p.textContent = text; box.append(p); };
  doc.body.append(box);
  if (!parsed.ok) { say(ANSWER_TAB_TEXTS.damaged); return { dispose() { box.remove(); } }; }
  const showCopy = () => {
    say(ANSWER_TAB_TEXTS.noTab);
    const area = doc.createElement('textarea');
    area.readOnly = true; area.rows = 8; area.value = parsed.consent; area.spellcheck = false;
    const note = doc.createElement('p');
    const copy = doc.createElement('button');
    copy.type = 'button'; copy.className = 'secondary small'; copy.textContent = 'Copy';
    copy.onclick = async () => {
      try { await (env.clipboard ?? globalThis.navigator?.clipboard).writeText(parsed.consent); note.textContent = 'Copied.'; } catch { area.select?.(); note.textContent = ANSWER_TAB_TEXTS.copyUnavailable; }
    };
    box.append(area, copy, note);
  };
  if (typeof Channel !== 'function') { showCopy(); return { dispose() { box.remove(); } }; }
  const id = makeToken();
  const channel = new Channel(ANSWER_CHANNEL);
  let refused = 0, finished = false, timer = null;
  const finish = () => { finished = true; clearTimer(timer); channel.close(); };
  channel.addEventListener('message', event => {
    const data = event?.data;
    if (finished || !data || typeof data !== 'object' || data.type !== 'ack' || data.id !== id) return;
    if (data.accepted === true) { finish(); say(ANSWER_TAB_TEXTS.handed); } else refused++;
  });
  timer = setTimer(() => {
    if (finished) return;
    finish();
    if (refused > 0) say(ANSWER_TAB_TEXTS.noRequest); else showCopy();
  }, ANSWER_WAIT_MS);
  channel.postMessage({ type: 'answer', id, t: parsed.t, consent: parsed.consent });
  return { dispose() { if (!finished) finish(); box.remove(); } };
}
