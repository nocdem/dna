// Nodus Connect Messages UI — pure helpers (package NC-4c; design rev 5 §1.9).
// No DOM, no network, no storage: everything here is a function of its
// arguments, so test/connect-ui.test.js pins it under node --test.

import { chainName } from '../../nodus/names.js';
import { parseReaction } from './actions.js';

const HEX128 = /^[0-9a-f]{128}$/;
const U64 = /^(0|[1-9]\d{0,19})$/;

// An ID the user typed or pasted: whitespace removed, lowercased; returns
// the 128-hex ID or throws a plain-words error.
// Declined senders (web 0.1.96, BUGS W-07): `{ fp, at }` entries (unix
// seconds), one per sender, forgotten after DECLINE_KEEP_SECONDS — the app
// removes denied requests after 7 days (messenger/src/api/engine/
// dna_engine_contacts.c:786-787) — and at most DECLINE_MAX (the newest), so
// the list stays well inside the one 64 KiB state record (store.js
// PLAINTEXT_MAX; ~150 bytes an entry). An entry saved before 0.1.96 is a
// bare ID: it counts from now.
export const DECLINE_KEEP_SECONDS = 7n * 86400n;
export const DECLINE_MAX = 200;
const declinedFp = d => (typeof d === 'string' ? d : d?.fp);
export function declinedNow(list, nowSeconds) {
  if (typeof nowSeconds !== 'string' || !U64.test(nowSeconds)) throw new Error('Invalid time.');
  const now = BigInt(nowSeconds), byFp = new Map();
  for (const d of Array.isArray(list) ? list : []) {
    const fp = declinedFp(d);
    if (typeof fp !== 'string' || !/^[0-9a-f]{128}$/.test(fp)) continue;
    const at = typeof d === 'string' ? nowSeconds : String(d.at);
    if (!U64.test(at) || now - BigInt(at) > DECLINE_KEEP_SECONDS) continue;
    const seen = byFp.get(fp);
    if (!seen || BigInt(at) > BigInt(seen.at)) byFp.set(fp, { fp, at });
  }
  return [...byFp.values()].sort((a, b) => (BigInt(a.at) < BigInt(b.at) ? -1 : BigInt(a.at) > BigInt(b.at) ? 1 : 0)).slice(-DECLINE_MAX);
}
export function isDeclined(list, fp) { return (Array.isArray(list) ? list : []).some(d => declinedFp(d) === fp); }
export function addDeclined(list, fp, nowSeconds) {
  return declinedNow([...(Array.isArray(list) ? list : []).filter(d => declinedFp(d) !== fp), { fp, at: nowSeconds }], nowSeconds);
}
export function undecline(list, fp) { return (Array.isArray(list) ? list : []).filter(d => declinedFp(d) !== fp); }

// The salt a contact keeps when they accepted OUR request, and the salt an
// accepted reconnect or response is given (messages.js completeOutgoing and
// accept): the salt in the acceptance, else the one WE offered with the
// request (`mine`, our state.outgoing entry), else none. The acceptor's salt
// comes first because a known contact answers with the salt it already
// holds (messages.js accept: "a known contact keeps its salt"); with our own
// offer first, a reconnect would end with two different salts. The live page
// has taken the acceptance's salt first since commit 15ff0fc91; this function
// now says so, the page calls it, and the core's twin (connect/nc_rules.c
// nc_accepted_salt) and the vectors follow (plan
// 2026-12-23-contact-request-privacy.md, D-4).
export function acceptedSalt(mine, request) {
  return request.salt || mine?.salt || null;
}

// Does this acceptance answer the request we have pending? Only the salt the
// acceptance names (`answers`, the salt offered in the request it answers) can
// say so; time is not used. `mine`: our state.outgoing entry { fp, salt, at };
// `request`: the acceptance as the module read it. False when either side has
// no salt, when they differ, and for an all-zero salt (the module refuses it
// in both directions, so a zero value is never a real offer).
const HEX64 = /^[0-9a-f]{64}$/;
export function responseAnswers(mine, request) {
  const offered = mine?.salt;
  return typeof offered === 'string' && HEX64.test(offered) && offered !== '0'.repeat(64) && offered === request?.answers;
}

// The sentence under the request list for requests written with an older
// version of Nodus Connect (plan 4.7, decision 1): they cannot be opened.
export const OLD_FORMAT_REQUESTS_TEXT = 'A request from an older version of Nodus Connect came and cannot be opened; ask the person you expect to update Nodus Connect and send it again.';
// The row of our own waiting request that was sent with an older version.
export const OLD_FORMAT_OWN_TEXT = 'Sent with an older version of Nodus Connect. They can no longer open it.';
// Shown once, however many entries there are, and only for writers this
// device does not know: `known(fp)` is true for a contact, a person with a
// pending request of ours and a declined sender (an acceptance written by an
// older version for a complete pair must not raise it).
export function oldFormatShown(writers, known) {
  return Array.isArray(writers) && writers.some(fp => typeof fp === 'string' && HEX128.test(fp) && !known(fp));
}

export function parseContactId(value) {
  const id = typeof value === 'string' ? value.replace(/\s+/g, '').toLowerCase() : '';
  if (!HEX128.test(id)) throw new Error('That is not a valid ID. An ID is 128 characters, letters a–f and digits.');
  return id;
}

// What the add-contact box accepts: an ID (parseContactId — tried first, so
// a pasted ID never becomes a name) or an HF-4 chain name, read with the
// wallet's own name rule (src/nodus/names.js chainName: trimmed, A-Z
// lowered, 3..36 of a-z0-9, no ID-like all-hex name of 8+). -> { fp } or
// { name }; anything else throws one plain-words error.
export function parseContactInput(value) {
  try { return { fp: parseContactId(value) }; } catch { /* not an ID: try a name */ }
  const name = chainName(value);
  if (name) return { name };
  throw new Error('That is not a valid ID or chain name. An ID is 128 characters, letters a–f and digits; a chain name is 3 to 36 letters a–z and digits.');
}

// Why a request cannot go to `fp` (the typed ID or a name's owner), or ''
// when it can — the same three answers for both.
export function requestRefusal(fp, { ownFp, isContact = false, isRequested = false } = {}) {
  if (fp === ownFp) return 'That is your own ID.';
  if (isContact) return 'This person is already a contact.';
  if (isRequested) return 'You already sent this person a request.';
  return '';
}

// "ID 1a2b3c4d…9f0e" — the only name-like label an unverified identity gets.
export function shortId(fp) {
  if (typeof fp !== 'string' || !HEX128.test(fp)) return 'ID ?';
  return `ID ${fp.slice(0, 8)}…${fp.slice(-4)}`;
}

// What a contact is called — ONE name, the short ID under it (decision
// docs/plans/decisions/2026-10-03-connect-name-display.md; chain names:
// 2026-10-02-onchain-names.md, design 2026-10-02-onchain-names-design.md
// rev 4 R3).
//   chain    the chain name the node reported (dnac_name_of), '' if none
//   profile  the profile name nc_name_verify proved, '' if none
//   claimed  an unverified name claim, '' if none
// The title is the chain name (verified: true, the verified look), else the
// verified profile name (fromProfile: true — someone else's text, shown
// plain with the unusual-characters marking, never the verified look), else
// the short ID. No second name is shown beside it. `id` is the short ID
// shown under the title ('' when the title already is the short ID), so the
// ID stays visible under every name (ASCII look-alikes, R3). A claim is
// shown only when there is neither a chain nor a profile name.
export function contactNames(fp, { chain = '', profile = '', claimed = '' } = {}) {
  const title = chain || profile || shortId(fp);
  return {
    title,
    verified: !!chain,
    fromProfile: !chain && !!profile,
    id: chain || profile ? shortId(fp) : '',
    claimed: !chain && !profile ? claimed : ''
  };
}

// Text written by someone else (a request note, a claimed name, a message,
// a profile field). Direction controls are removed from what is shown
// (the element is also a <bdi>, see dom.js) and reported; so are invisible
// characters and a mix of look-alike scripts (Latin with Cyrillic or Greek),
// which the UI marks as "unusual characters".
// Direction controls: U+061C, U+200E-200F, U+202A-202E, U+2066-2069.
// Invisible: Unicode's own Default_Ignorable_Code_Point set — every
// character a renderer may draw as nothing (soft hyphen, U+034F, the Hangul
// / Mongolian fillers and selectors, zero-width space/joiners, word joiner
// and invisible operators, deprecated format controls, variation selectors
// U+FE00-FE0F and the supplement U+E0100-E01EF, BOM, U+FFF0-FFF8,
// U+1D173-1D17A, the whole U+E0000-E0FFF tag block, … — Connect RT2 L2 F4)
// — plus the line/paragraph separators U+2028-2029, which are not in it.
// (Removing U+FE0F also drops the emoji-presentation selector of e.g. a red
// heart: such a message is shown with the marker — confusable marking only.)
// Both are written with escapes: a literal U+2028/2029 inside a regex
// literal is turned into a raw line terminator by the bundler, and literal
// invisible characters cannot be reviewed.
const DIRECTION_CONTROLS = /[؜‎‏‪-‮⁦-⁩]/gu;
const INVISIBLE = new RegExp(String.raw`[\p{Default_Ignorable_Code_Point}  ]`, 'gu');
// A letter of a script other than Latin (Common / Inherited letters belong
// to no other script). Used for NAMES only: a Latin name holding one Armenian
// "օ" or a Cherokee / Lisu look-alike is marked (RT2 L2 F4); message text
// keeps the Latin / Cyrillic / Greek rule so mixed-language chat is not
// marked.
const NON_LATIN_LETTER = /(?![\p{Script=Latin}\p{Script=Common}\p{Script=Inherited}])\p{L}/u;
// A name to check carefully (confusable marking only, nothing is refused):
// letters but none of them Latin (a whole-script Cyrillic / Greek / other
// name can copy the look of a Latin one), or any fullwidth Latin letter
// (U+FF21-FF3A, U+FF41-FF5A: Script=Latin, so the mixed-script test above
// does not see it).
const FULLWIDTH_LATIN = /[Ａ-Ｚａ-ｚ]/u;
export function inspectUntrusted(value, { name = false } = {}) {
  const input = typeof value === 'string' ? value : '';
  let unusual = false;
  const text = input.replace(DIRECTION_CONTROLS, () => { unusual = true; return ''; })
    .replace(INVISIBLE, () => { unusual = true; return ''; });
  const scripts = ['Latin', 'Cyrillic', 'Greek'].filter(script => new RegExp(`\\p{Script=${script}}`, 'u').test(text));
  if (scripts.length > 1) unusual = true;
  if (name && /\p{Script=Latin}/u.test(text) && NON_LATIN_LETTER.test(text)) unusual = true;
  const check = name && (FULLWIDTH_LATIN.test(text) || (/\p{L}/u.test(text) && !/\p{Script=Latin}/u.test(text)));
  return { text, unusual, check };
}

// A profile website is shown only as link text of a checked https: URL;
// anything else is shown as plain text (or not at all when empty).
export function httpsLink(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) return null;
  let url;
  try { url = new URL(value); } catch { return null; }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password) return null;
  return url.href;
}

// Message text split into plain runs and https links (web 0.1.89): a link
// is `https://` up to whitespace or a quote/angle bracket, without trailing
// punctuation, accepted by httpsLink (no other scheme, no user:pass). It is
// shown as the parsed href (an international domain appears as punycode, so
// a look-alike host is visible). Nothing is fetched: no preview.
const LINK = /https:\/\/[^\s<>"'`]+/g;
const LINK_TAIL = /[.,!?;:)\]}]+$/;
// A ")" that closes a "(" inside the link stays part of it (0.1.90:
// https://…/wiki/Foo_(bar)); one around the whole link does not.
const parens = (s, c) => s.split(c).length - 1;
function trimLink(found) {
  let raw = found.replace(LINK_TAIL, '');
  while (raw.length < found.length && found[raw.length] === ')' && parens(raw, '(') > parens(raw, ')')) raw += ')';
  return raw;
}
export function linkSegments(text) {
  const s = String(text), out = [];
  let last = 0;
  for (const match of s.matchAll(LINK)) {
    const raw = trimLink(match[0]), href = httpsLink(raw);
    if (!href) continue;
    if (match.index > last) out.push({ text: s.slice(last, match.index) });
    out.push({ text: href, href });
    last = match.index + raw.length;
  }
  if (last < s.length) out.push({ text: s.slice(last) });
  return out;
}

// A profile picture as an <img> source, or null. The app stores a 128x128
// JPEG (quality 80) as plain base64 (profile_editor_screen.dart:507-513) in
// avatar_base64 (dna_engine.h:377: 20484 bytes with the NUL). Shown only
// when it is canonical-looking base64 within that size whose bytes start
// like a JPEG or a PNG; the type comes from those bytes, never the sender.
export const AVATAR_MAX_B64 = 20480;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
export function avatarSource(b64) {
  if (typeof b64 !== 'string' || b64.length === 0 || b64.length > AVATAR_MAX_B64 || b64.length % 4 !== 0 || !B64.test(b64)) return null;
  if (b64.startsWith('/9j/')) return `data:image/jpeg;base64,${b64}`;         // FF D8 FF
  if (b64.startsWith('iVBORw0KGgo')) return `data:image/png;base64,${b64}`;   // 89 50 4E 47 0D 0A 1A 0A
  return null;
}

// A picture this site uploads stays under the app's own limit (18000
// characters of base64, profile_editor_screen.dart:516); '' removes it.
export const AVATAR_UPLOAD_MAX_B64 = 18000;
export function avatarPatch(b64) {
  if (b64 === '') return { avatar_base64: '' };
  if (typeof b64 !== 'string' || b64.length > AVATAR_UPLOAD_MAX_B64 || !avatarSource(b64)) throw new Error('Invalid profile picture.');
  return { avatar_base64: b64 };
}

// Profile edit (fields the core accepts: nc_profile.c TOP_FIELDS bio,
// location, website — the name is not editable: no name registration in
// the first release). An empty website is allowed; a non-empty one must be
// https:.
export function profilePatch({ bio = '', location = '', website = '' } = {}) {
  for (const value of [bio, location, website]) if (typeof value !== 'string') throw new Error('Invalid profile edit.');
  if (website.trim() !== '' && !httpsLink(website.trim())) throw new Error('A website must start with https://');
  return { bio, location, website: website.trim() };
}

// Plain words for core.profileUpdate statuses. On the new network a key is
// the writer's own (the key holds the writer's fingerprint), so there is no
// "address taken" outcome any more (plan 4.2, K2). `put` (optional): how a
// failed store ended; it picks the clock message (putFailureText).
export function profileStatusText(status, put) {
  switch (status) {
    case 'published': return 'Your profile was saved.';
    case 'wait': return 'Your profile could not be read from the network right now, so nothing was changed. Try again in a minute.';
    case 'bad_patch': return 'One of the fields is too long or not allowed.';
    case 'failed': return clockAhead(put) ? putFailureText(put) : 'Your profile could not be saved on the network right now. Nothing was lost. Try again in a minute.';
    default: return 'Saving failed. Try again later.';
  }
}

// Plain words for core.contactsAdd statuses.
export function contactListStatusText(status, put) {
  switch (status) {
    case 'published': case 'unchanged': return '';
    case 'wait': return 'Your contact list on the network could not be read right now; this contact is kept on this device and will be added there later.';
    case 'failed': return putFailureText(put).replace(/^Could not store this on the network right now\./, 'Your contact list could not be stored on the network right now.');
    default: return 'Your contact list could not be updated on the network. It will be tried again.';
  }
}

// The last line of the request list. "No new requests." only after a read that
// reached the end of the box; `read`: '' not read yet, 'read', 'unread'.
export function requestsNote(read, shown) {
  if (read === 'read') return 'No new requests.';
  if (read !== 'unread') return 'Contact requests have not been read yet.';
  return shown > 0
    ? 'There may be more requests: not all of them could be read from the network right now. Checking again automatically.'
    : 'Contact requests could not be read from the network right now. Checking again automatically.';
}

// The time a message shows (0.1.104, operator: "attığın mesajların tarihi
// chat'i açtığın tarihmiş"): an incoming message shows when its sender sent
// it (senderTs, as the app does: messenger_transport.c msg_timestamp), not
// when this device first read it (`at` — a message that waited while
// Messages was closed showed the time Messages was opened). The sender's
// clock is not checked by anyone, so it is never later than `at`: a message
// cannot have been sent after it arrived. Own messages, and an incoming one
// without a usable sender time, show `at`. Display only: the order stays
// local (compareLocal).
export function shownAt(m) {
  const at = Number(m?.at);
  if (m?.dir !== 'in' || typeof m.senderTs !== 'string' || !U64.test(m.senderTs)) return at;
  const sent = Number(m.senderTs) * 1000;
  return Number.isSafeInteger(sent) && sent <= at ? sent : at;
}
// Sender's clock label: senderTs is unix seconds as a decimal string, set by
// the sender's device and not checked by anyone (design §1.9).
export function senderClockLabel(senderTs) {
  if (typeof senderTs !== 'string' || !U64.test(senderTs)) return "sender's clock: unknown";
  const ms = Number(senderTs) * 1000;
  // A Date holds at most 8.64e15 ms (ECMAScript time value range); a larger
  // safe integer would make toISOString throw and break the conversation's
  // render (Connect RT2 L2 F5) — any peer can sign such a value.
  if (!Number.isSafeInteger(ms) || ms > 8.64e15) return "sender's clock: unknown";
  return `sender's clock: ${new Date(ms).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

// The app's smart sync (transport_offline.c:37, :228-260): when any
// contact's messages were never checked, or the oldest check is more than
// 3 days old, the next check reads the 8 buckets the messages can still be
// in (dht_dm_outbox_sync_full, today-6 .. today+1: the buckets live 7 days,
// DNA_DM_OUTBOX_TTL); otherwise the 3 recent ones.
export const SMART_SYNC_FULL_SECONDS = 3 * 86400;
export function needFullSync(contactFps, dmSync, now) {
  if (u64OrNull(now) === null) throw new Error('Invalid time.');
  return contactFps.some(fp => contactNeedsFullSync(fp, dmSync, now));
}
// The same rule for ONE contact (web 0.1.72, operator's phone log
// 2026-10-07): one contact never checked used to send EVERY contact through
// the 8 buckets, and a round that did not finish for every contact kept it
// so in the next session too. Now each contact reads the 8 buckets only
// when its OWN check time (state.dmSync) is missing, 0 or more than 3 days
// old, else the 3 recent ones.
export function contactNeedsFullSync(fp, dmSync, now) {
  const t = u64OrNull(now);
  if (t === null) throw new Error('Invalid time.');
  const last = u64OrNull(dmSync?.[fp]);
  return last === null || last === 0n || t - last > BigInt(SMART_SYNC_FULL_SECONDS);
}
// The day buckets one contact's check reads (contactNeedsFullSync above).
export function contactDays(fp, dmSync, now, today) {
  return contactNeedsFullSync(fp, dmSync, now) ? fullDays(today) : recentDays(today);
}
// The order in which one round checks the contacts (web 0.1.72; operator's
// phone 2026-10-07: 17 contacts at ~12 s each, and the contact that had
// sent a new message, last in the list, was reached at minute 11). Since
// web 0.1.111 (operator 2026-10-13: "en son mesajlaştığımız kişilerden
// başlayarak çekmek lazım … hiç mesajlaşmadıklarımı … çekmeyi de unutmamak
// lazım"):
//   1. contacts with a message on this device (in or out), the one we last
//      wrote with first — by the message's time as the chat shows it
//      (shownAt: the sender's time, never later than its arrival here; our
//      own messages' send time), then by the LOCAL sequence (`seq`, the
//      later stored first) when two times are equal. A message whose `at`
//      is not an integer number counts as no message here;
//   2. then every other contact — never written with, or never checked —
//      in list order. They are still checked every round, last.
// Before 0.1.111 contacts never checked came first and "newest" was the
// local sequence alone (an old history read late counted as new).
// Ties keep the order of `contacts`. Returns a new array; `contacts` itself
// (state.contacts) is neither reordered nor saved differently. A function
// of its arguments only, so the same state gives the same order.
export function checkOrder(contacts, messages) {
  const newest = new Map();
  for (const m of messages || []) {
    if (!m || typeof m.fp !== 'string' || !U64.test(String(m.seq))) continue;
    // Only an integer `at` is a time (every stored message's `at` is
    // Date.now()): no string-to-number coercion, so the C rule compares
    // integers (P1 design: integer comparisons, never floating point).
    // shownAt then gives `at` or the sender's time, both safe integers.
    if (typeof m.at !== 'number' || !Number.isSafeInteger(m.at)) continue;
    const time = shownAt(m), seq = BigInt(String(m.seq));
    const seen = newest.get(m.fp);
    if (seen === undefined || time > seen.time || (time === seen.time && seq > seen.seq)) newest.set(m.fp, { time, seq });
  }
  return contacts.map((contact, index) => ({ contact, index, last: newest.get(contact.fp) }))
    .sort((a, b) => {
      if (!a.last !== !b.last) return a.last ? -1 : 1;
      if (a.last && a.last.time !== b.last.time) return b.last.time - a.last.time;
      if (a.last && a.last.seq !== b.last.seq) return a.last.seq > b.last.seq ? -1 : 1;
      return a.index - b.index;
    })
    .map(entry => entry.contact);
}
export function fullDays(today) {
  if (typeof today !== 'string' || !U64.test(today)) throw new Error('Invalid day.');
  const d = BigInt(today), out = [];
  for (let k = -6n; k <= 1n; k++) if (d + k >= 0n) out.push(String(d + k));
  return out;
}
const u64OrNull = value => value !== undefined && value !== null && U64.test(String(value)) ? BigInt(String(value)) : null;

// The app keeps a profile 7 days (profile_cache.h:40 PROFILE_CACHE_TTL_SECONDS).
export const PROFILE_CACHE_SECONDS = 7 * 24 * 3600;
export function profileFresh(entry, now) {
  const at = u64OrNull(entry?.at), t = u64OrNull(now);
  return at !== null && t !== null && t >= at && t - at < BigInt(PROFILE_CACHE_SECONDS);
}

// The three day buckets a routine fetch reads (design §1.4 R5,
// DNA_DM_OUTBOX_RECENT_DAYS = 3): yesterday, today, tomorrow.
export function recentDays(today) {
  if (typeof today !== 'string' || !U64.test(today)) throw new Error('Invalid day.');
  const d = BigInt(today);
  return [d > 0n ? d - 1n : null, d, d + 1n].filter(x => x !== null).map(String);
}

// Delivery of own messages (NC-RT2 A). The ACK is one 8-byte watermark per
// contact (dht_ack_value_encode, unix seconds), not a list: it cannot say
// WHICH messages arrived. So an own message is marked delivered only when
//   1. it was in a blob that was successfully published (its `published`
//      flag, set after core.outboxPublish resolved), and that flag was set
//      BEFORE the ACK read was issued (publishedSeqs is the snapshot taken
//      just before the ACK read — core.contactReads since web 0.1.74,
//      core.ackGet before), and
//   2. its timestamp is STRICTLY below the ACK value read (RT2 L2 F1: the
//      ACK is in seconds, so a message sent in the ACK's own second may not
//      have been fetched yet).
// A message that was never published stays pending whatever the ACK says.
// The flag is stored in the message record, so the decision is made once
// and kept (isDelivered). Even so the watermark cannot prove receipt (a
// clock step back, an app receiver whose ACK is its own clock), so a
// delivered message stays in the published blob for DELIVERED_GRACE_SECONDS
// more (pendingOutbox): a receiver online at that time fetches every 30 s
// and still gets it. Operator 2026-10-01: one hour.
export function isDelivered(message) { return message?.delivered === true; }

// What the conversation shows next to an own message.
export function messageStatus(message) {
  return isDelivered(message) ? 'delivered' : message?.published === true ? 'sent' : 'waiting to send';
}

// The local seqs of own messages to `fp` already published — taken BEFORE
// the ACK read is issued.
export function publishedSeqs(messages, fp) {
  return new Set(messages.filter(m => m.dir === 'out' && m.fp === fp && m.published === true).map(m => String(m.seq)));
}

// After a successful publish of `set` (the pendingOutbox entries sent):
// copies of the own messages to `fp` in it that were not flagged yet.
export function markPublished(messages, fp, set) {
  const sent = new Set(set.map(m => String(m.seq)));
  return messages.filter(m => m.dir === 'out' && m.fp === fp && m.published !== true && sent.has(String(m.seq)))
    .map(m => ({ ...m, published: true }));
}

// After an ACK read of `ackTs` at `nowSeconds`: copies of the own messages
// to `fp` that become delivered — published before the read
// (`publishedBefore`, from publishedSeqs) and strictly older than the ACK
// value. `deliveredAt` (unix seconds) starts the blob grace (pendingOutbox).
export const DELIVERED_GRACE_SECONDS = 3600n;
export function markDelivered(messages, fp, ackTs, publishedBefore, nowSeconds) {
  if (typeof ackTs !== 'string' || !U64.test(ackTs) || ackTs === '0' || !(publishedBefore instanceof Set)) return [];
  if (typeof nowSeconds !== 'string' || !U64.test(nowSeconds)) throw new Error('Invalid time.');
  const ack = BigInt(ackTs);
  return messages.filter(m => m.dir === 'out' && m.fp === fp && !isDelivered(m) && publishedBefore.has(String(m.seq)) &&
      U64.test(String(m.ts)) && BigInt(m.ts) < ack)
    .map(m => ({ ...m, delivered: true, deliveredAt: nowSeconds }));
}

// Still inside the blob grace after delivery (see the block comment above).
function inGrace(message, now) {
  return isDelivered(message) && U64.test(String(message.deliveredAt)) &&
    BigInt(message.deliveredAt) + DELIVERED_GRACE_SECONDS > now;
}

// The receiver's ACK value for `fp` (G11, NC-RT2 A): the NEWEST sender
// timestamp among the messages from `fp` stored on this device — never this
// device's clock, so the ACK covers nothing that was not received. Returns
// the decimal string to publish, or null when nothing is stored or nothing
// newer than `lastSent` (the value last published) was stored.
export function ackToSend(messages, fp, lastSent) {
  let newest = 0n;
  for (const m of messages) {
    if (m.dir !== 'in' || m.fp !== fp || !U64.test(String(m.senderTs))) continue;
    const ts = BigInt(m.senderTs);
    if (ts > newest) newest = ts;
  }
  if (newest === 0n) return null;
  if (typeof lastSent === 'string' && U64.test(lastSent) && newest <= BigInt(lastSent)) return null;
  return newest.toString();
}

// Whether a contact's check may publish an ACK at all (G11): only from a
// store that keeps messages (an unsaved wallet never ACKs), only when every
// message of the check verified (`lost` 0), and only when every day bucket
// was read (`complete`; 0.1.100, BUGS W-11, Kurultay #17) — an unreadable
// bucket may hold older messages the newest stored timestamp would cover.
export function ackAllowed({ persistent, complete, lost }) {
  return persistent === true && complete === true && !lost;
}

// What an unsaved wallet is told about its messages (operator 2026-12-29,
// BUGS W-14): its messages live in memory only, and today's outbox value is
// replaced by the next send (pendingOutbox below), so a message the contact
// has not read yet is gone when the wallet was locked in between. `viewOnly`:
// the wallet is held outside this window (the extension), so closing the
// window loses nothing.
export const UNSAVED_SUMMARY_TEXT = 'This wallet is not saved on this device: a message can be lost.';
export function unsavedNoteText(viewOnly) {
  const ends = viewOnly ? 'If you lock it' : 'If you lock it or close this tab';
  return `This wallet is not saved on this device. ${ends}, your messages are deleted here. ` +
    'If you do that before the other person has read what you wrote today, and then write to them again the same day, they will not receive the earlier message. ' +
    'People who write to you also cannot see that their messages arrived. ' +
    'To avoid this, save the wallet in Device & settings, then lock it and open it again.';
}

// The WHOLE pending set of own messages to one contact (the blob replaces
// today's previous one, core.outboxPublish): outgoing, not yet delivered
// (isDelivered above) or delivered less than DELIVERED_GRACE_SECONDS ago,
// sent within the 7-day life of an outbox value (the outbox PUT is
// EPHEMERAL, 7 days: design §1.4 R5), in local order; at most OUTBOX_MAX
// = 50, the app's own per-bucket cap (dht_dm_outbox.h
// DNA_DM_OUTBOX_MAX_MESSAGES_PER_BUCKET): one short message is ~6.8 KB in
// the blob and a 4000-character one ~23 KB worst case, so 50 stay far under
// the node's 4 MB value limit, where the old 1000 did not (RT2 follow-up,
// operator 2026-10-01). Like the app's writer (design §1.4 R5: messages.c:624-636
// rebuilds the blob from the pending rows, not only today's), a message whose
// earlier publish failed is carried in today's blob; a message already
// published keeps travelling until it is ACKed (design §1.4 R5, the
// messenger/BUGS.md:27 variant the web may fix). The receiver drops the
// repeats (receivedKey below; the app by content + original timestamp).
export const OUTBOX_MAX = 50;
export const OUTBOX_LIFETIME_SECONDS = 7n * 86400n;
export function pendingOutbox(messages, fp, nowSeconds) {
  if (typeof nowSeconds !== 'string' || !U64.test(nowSeconds)) throw new Error('Invalid time.');
  const now = BigInt(nowSeconds);
  const oldest = now - OUTBOX_LIFETIME_SECONDS;
  const list = messages
    .filter(m => m.dir === 'out' && m.fp === fp && BigInt(m.ts) > oldest && (!isDelivered(m) || inGrace(m, now)))
    .sort(compareLocal);
  // Beyond the limit reactions give way first (0.1.90 — the app drops the
  // oldest whatever it is, dht_dm_outbox.c:312, so a run of reactions could
  // push a message out): a reaction a later one of the same target and emoji
  // overrides (the last op wins, actions.js reactionSummary), then the oldest
  // reactions; only then the oldest of the rest.
  // Which reaction is overridden is decided in the receiver's replay order
  // — sender time, then seq (actions.js reactionSummary) — not in local order
  // (0.1.101, BUGS W-12: with the clock stepped back, local order dropped the
  // reaction the receiver's replay keeps).
  let kept = list;
  if (kept.length > OUTBOX_MAX) {
    const replay = [];
    for (const m of kept) {
      const r = m.kind === 'reaction' ? parseReaction(m.text) : null;
      if (r) replay.push({ m, key: `${r.target.toLowerCase()} ${r.emoji}`, ts: BigInt(m.ts), seq: BigInt(m.seq) });
    }
    replay.sort((a, b) => (a.ts === b.ts ? (a.seq < b.seq ? 1 : a.seq > b.seq ? -1 : 0) : a.ts < b.ts ? 1 : -1));   // newest first
    const later = new Set(), moot = new Set();
    for (const { m, key } of replay) { if (later.has(key)) moot.add(m); else later.add(key); }
    kept = kept.filter(m => !moot.has(m));
    let extra = kept.length - OUTBOX_MAX;
    if (extra > 0) kept = kept.filter(m => m.kind !== 'reaction' || extra-- <= 0);
    if (kept.length > OUTBOX_MAX) kept = kept.slice(kept.length - OUTBOX_MAX);
  }
  return kept.map(m => ({ seq: m.seq, ts: m.ts, text: m.text }));
}

// Own messages to `fp` still waiting for delivery (what makes a contact's
// blob worth publishing on open; grace-period copies alone do not).
export function hasUndelivered(messages, fp, nowSeconds) {
  if (typeof nowSeconds !== 'string' || !U64.test(nowSeconds)) throw new Error('Invalid time.');
  const oldest = BigInt(nowSeconds) - OUTBOX_LIFETIME_SECONDS;
  return messages.some(m => m.dir === 'out' && m.fp === fp && BigInt(m.ts) > oldest && !isDelivered(m));
}

// Local order = local sequence (receive/send order on this device), never the
// sender's clock (§1.9).
export function compareLocal(a, b) {
  const x = BigInt(a.seq), y = BigInt(b.seq);
  return x < y ? -1 : x > y ? 1 : 0;
}

// Identity of a received message for de-duplication: the sender republishes
// its whole pending set until ACKed, so the same message arrives repeatedly.
export function receivedKey(fp, message) {
  return JSON.stringify([fp, String(message.seq), String(message.senderTs), message.text]);
}

// The own contact list read from the network (core.contactsGet 'found')
// merged into the local state: what it has and this device lacks is added;
// a salt this device already holds is kept (design §1.4 R3). An ID the user
// removed on this device (state.removed) is NOT added back: the list on the
// network is merge-only (nc_core.h nc_contactlist_add) and still holds it.
// @return true when the state changed (the caller saves).
export function mergeListedContacts(state, entries, ownFp) {
  const removed = new Set(state.removed);
  let changed = false;
  for (const entry of entries || []) {
    if (!entry || !HEX128.test(entry.fp) || entry.fp === ownFp || removed.has(entry.fp)) continue;
    const local = state.contacts.find(c => c.fp === entry.fp);
    if (!local) { state.contacts.push({ fp: entry.fp, salt: entry.salt || null, listed: true }); changed = true; }
    else {
      if (!local.salt && entry.salt) { local.salt = entry.salt; changed = true; }
      if (!local.listed) { local.listed = true; changed = true; }
    }
  }
  return changed;
}

// The union of the plan (docs/plans/approved/2026-12-22-new-dht-kademlia.md
// 4.10 item 1), by content: a contact of this device that the network list just
// read lacks, or lists without the salt this device holds, is offered to it
// again (messages.js publishContacts) — the list read may be an older version.
// Called after mergeListedContacts, with the same list. True = changed.
export function offerMissingContacts(state, entries) {
  const onList = new Map((entries || []).map(entry => [entry?.fp, entry]));
  let changed = false;
  for (const c of state.contacts) {
    const entry = onList.get(c.fp);
    if (c.listed && (!entry || (c.salt && !entry.salt))) { c.listed = false; changed = true; }
  }
  return changed;
}

// Removes a contact on THIS device (the user's "Remove contact"): it leaves
// the contact list, its ID goes on state.removed (so the network list does
// not bring it back), and what was kept to check its messages goes too —
// the check time, the kept profile row index, chain name and "no name" answer (the app drops
// its key cache on removal too, dna_engine_contacts.c:253). The messages
// themselves stay on this device (shown again if the person is added again),
// and so do the ACK values (no second ACK of messages already ACKed).
// @return true when the contact was removed.
export function removeContact(state, fp) {
  const index = state.contacts.findIndex(c => c.fp === fp);
  if (index < 0) return false;
  state.contacts.splice(index, 1);
  if (!state.removed.includes(fp)) state.removed.push(fp);
  delete state.dmSync[fp];
  delete state.profileCache[fp];
  delete state.chainNames[fp];
  if (state.chainNoName) delete state.chainNoName[fp];      // its kept "no name" (web 0.1.74)
  return true;
}

// The person is a contact again (a request accepted either way): their ID
// leaves state.removed.
export function unremoveContact(state, fp) {
  state.removed = state.removed.filter(r => r !== fp);
}

// ── first-time records (web 0.1.88, W-04) ───────────────────────────────
// The own profile and the own contact list are EXCLUSIVE records: writing
// one over an existing record loses what it held. Until 0.1.88 the page
// created them only for words generated in this tab (thin-core decision Q1,
// 2026-09-30), because a node then answered "could not look" as "empty";
// an account whose words came from elsewhere and that had no profile yet
// stayed offline in Messages for good. Since DHT package A a strict EMPTY
// means a replica answered (nodus_dht_server.c nodus_dht_read_outcome), so
// an EMPTY may create the record — unless THIS device has already seen it
// on the network (its memory, state.seenOwn), in which case an EMPTY is a
// wrong answer to wait out, never a reason to write. Older states: a kept
// own profile (profileCache) or a contact marked listed counts as seen.
//
// New DHT (docs/plans/approved/2026-12-22-new-dht-kademlia.md 7.3, 9.3): a
// record with an end time is gone once that end has passed, so an EMPTY
// answer after the remembered end (state.own.profileEnd / listEnd) is the
// EXPECTED answer and the record is created again (`nowSec`, optional).
export function ownRecordSeen(state, ownFp, kind, nowSec) {
  if (!state) return true;
  if (nowSec !== undefined && ownRecordEnded(state, kind, nowSec)) return false;
  if (state.seenOwn && state.seenOwn[kind] !== undefined) return true;
  if (kind === 'profile') return !!(state.profileCache && ownFp && state.profileCache[ownFp]);
  if (kind === 'list') return Array.isArray(state.contacts) && state.contacts.some(c => c && c.listed === true);
  return true;                                   // an unknown kind: never create
}
export function firstRecordAllowed(state, ownFp, kind, nowSec) {
  return !ownRecordSeen(state, ownFp, kind, nowSec);
}

// ── own records on the new network (plan 7.3, 9.3, 4.10) ───────────────
// state.own = { gen, profileSeq, profileEnd, listEnd }: decimal strings.
//   gen         the network generation this state last ran against
//   profileSeq  the highest sequence number of the own profile this device
//               has seen or signed (an older fetched copy is not used)
//   profileEnd / listEnd
//               the end time (unix seconds) of the own profile / list as last
//               read or signed; '0' = no end. Renewal and "ended" read these.
// The number is a constant of this build, never taken from a node's answer, so
// a node cannot make a device forget what it has seen. The first run against
// a new generation forgets, once, exactly what the plan names (9.3): the
// memory that the own profile and list were seen; each contact's flag that it
// is in the network list; the cached network copies of profiles; the own
// sequence/end memory of the old network. Contacts, history and keys stay.
export const NETWORK_GENERATION = '1';
const RENEW_WITHIN_SECONDS = 10n * 86400n;      // L10: renew when less than 10 days remain
export function applyNetworkGeneration(state, generation = NETWORK_GENERATION) {
  if (!state || (state.own && state.own.gen === generation)) return false;
  state.seenOwn = {};
  for (const c of state.contacts || []) if (c && typeof c === 'object') c.listed = false;
  state.profileCache = {};
  delete state.listTaken;
  state.own = { gen: generation };
  return true;
}
export function ownProfileFloor(state) {
  const seq = state?.own?.profileSeq;
  return typeof seq === 'string' && U64.test(seq) ? seq : '';
}
// Raises the remembered own-profile number (never lowers it); true = changed.
export function rememberOwnProfileSeq(state, seq) {
  if (!state || typeof seq !== 'string' || !U64.test(seq) || seq === '0') return false;
  if (!state.own) state.own = {};
  const had = state.own.profileSeq;
  if (had !== undefined && BigInt(had) >= BigInt(seq)) return false;
  state.own.profileSeq = seq;
  return true;
}
// The end time of the own record of `kind` as last read or signed ('0' = no
// end); it replaces the earlier one. True = changed.
export function rememberOwnEnd(state, kind, end) {
  const key = kind === 'profile' ? 'profileEnd' : kind === 'list' ? 'listEnd' : null;
  if (!state || !key || typeof end !== 'string' || !U64.test(end)) return false;
  if (!state.own) state.own = {};
  if (state.own[key] === end) return false;
  state.own[key] = end;
  return true;
}
const ownEndOf = (state, kind) => {
  const end = state?.own?.[kind === 'profile' ? 'profileEnd' : 'listEnd'];
  return typeof end === 'string' && U64.test(end) ? BigInt(end) : null;
};
// The remembered end of the own record has passed: an EMPTY answer is expected.
export function ownRecordEnded(state, kind, nowSec) {
  const end = ownEndOf(state, kind);
  return end !== null && end !== 0n && U64.test(String(nowSec)) && BigInt(nowSec) >= end;
}
// Less than 10 days remain of a record that has an end (L10).
export function ownRecordRenewalDue(state, kind, nowSec) {
  const end = ownEndOf(state, kind);
  if (end === null || end === 0n || !U64.test(String(nowSec))) return false;
  const now = BigInt(nowSec);
  return now < end && end - now < RENEW_WITHIN_SECONDS;
}

// The edit that makes the own profile again after its end has passed: what this
// device kept of it. An empty edit when it kept nothing (the first profile).
export function profileAgainPatch(profile) {
  const patch = {};
  if (!profile || typeof profile !== 'object') return patch;
  const text = (from, to, keys) => { for (const k of keys) if (typeof from?.[k] === 'string' && from[k] !== '') to[k] = from[k]; };
  text(profile, patch, ['bio', 'location', 'website', 'avatar_base64']);
  for (const [part, keys] of [['wallets', ['backbone', 'eth', 'sol', 'trx', 'bsc']],
    ['socials', ['telegram', 'x', 'github', 'facebook', 'instagram', 'linkedin', 'google']]]) {
    const level = {};
    text(profile[part], level, keys);
    if (Object.keys(level).length) patch[part] = level;
  }
  return patch;
}

// Plain words for a store that did not go through (plan 7.5: English only; no
// codes or counts). `put` is the result's { outcome, reason } (nc_wasm.c
// add_put). A record signed at the limit that the network refuses as too long
// means this device's clock runs ahead: this node says "refused" for an entry
// of an open key, the nodes asked say it ("not_stored") for an owned record.
// "No end" (end '0') is refused for another reason (no chain name).
function clockAhead(put) {
  return !!put && (put.outcome === 'refused' || put.outcome === 'not_stored') &&
    put.reason === 'life_too_long' && String(put.end) !== '0';
}
export function putFailureText(put) {
  if (clockAhead(put)) {
    return 'Check the clock of this device. It is set too far ahead, so the network refused this. Nothing was lost.';
  }
  return 'Could not store this on the network right now. Nothing was lost; it stays on this device and will be tried again.';
}
// A 1:1 message to a person whose account has no ML-KEM-1024 key: the module
// builds and sends nothing (there is no round-3 Kyber path, decision
// 2026-12-31-connect-mlkem-only.md) and says so in these words, the ones of
// connect/nc_wasm.c NC_NO_KEY_SEND_TEXT (test/connect-ui.test.js compares the
// two). The message stays on this device and is tried again by the check.
export const NO_KEY_SEND_TEXT = 'This person has to open Nodus Connect once with a current version before they can get your messages. Nothing was sent. The message stays on this device.';
export const isNoKeyError = error => String(error?.message || '') === NO_KEY_SEND_TEXT;
// What the composer says when a message could not be published right now.
export function sendFailureText(error) {
  return isNoKeyError(error) ? NO_KEY_SEND_TEXT : 'Not sent yet. It is tried again automatically.';
}
// Remembers that the own record of `kind` exists on the network (read
// found, or written). True when the state changed (the caller saves it).
export function markOwnRecordSeen(state, kind, nowSec) {
  if (!state || (kind !== 'profile' && kind !== 'list')) return false;
  if (!state.seenOwn) state.seenOwn = {};
  if (state.seenOwn[kind] !== undefined) return false;
  state.seenOwn[kind] = String(nowSec);
  return true;
}

// ── message check progress (web 0.1.71) ─────────────────────────────────
// Operator 2026-10-07: on a phone the Chats status line said "Updating…"
// for minutes with nothing to show which step ran. The status line now
// names the step of the first round and counts the contacts of every
// round; the session log (src/session-log.js, memory only) gets one line
// per round, per first-round stage and per contact. Every log line here
// is plain ASCII words and whole numbers: the log's scrub (scrubLogText)
// turns a decimal fraction into "#", so no fractions are written.

// A whole, non-negative number of a count or a duration.
const whole = value => (Number.isFinite(Number(value)) && Number(value) > 0 ? Math.round(Number(value)) : 0);

// The first round's steps before the contacts are checked (messages.js sync).
export const CHECK_STAGES = Object.freeze({
  account: 'your account',
  contacts: 'contact list',
  requests: 'contact requests',
  publish: 'contact list',
  names: 'names'
});
// The log's name of each step (the status line's words, but the two
// contact list steps kept apart).
const STAGE_LOG = Object.freeze({
  account: 'account', contacts: 'contact list', requests: 'requests', publish: 'publish contacts', names: 'names'
});

// Status line during a first-round step: "Updating: your account…".
export function updatingStageText(stage) {
  return `Updating: ${CHECK_STAGES[stage] || 'messages'}…`;
}

// Status line while the contacts are checked: "Checking messages: 5 of 31
// contacts…", and with the contact being checked (0.1.92, operator
// 2026-10-12: "hangi ID'yi kontrol ettiğini de yazsa"): "Checking messages:
// cenk · 5 of 31…". `who` is the contact's chain name or short ID
// (messages.js displayName — never a profile's claimed name).
export function checkingContactsText(done, total, who = '') {
  const n = whole(total), at = Math.min(whole(done), n);
  if (typeof who === 'string' && who) return `Checking messages: ${who} · ${at} of ${n}…`;
  return `Checking messages: ${at} of ${n} contact${n === 1 ? '' : 's'}…`;
}

// Log: "check round 3 started (regular): 31 contacts, 2 full (8 days), 29
// recent (3 days)" — how many contacts read the 8 day buckets and how many
// the 3 recent ones (contactDays, per contact since web 0.1.72).
export function roundStartLine(round, { first = false, contacts = 0, full = 0, recent = 0 } = {}) {
  return `check round ${whole(round)} started (${first ? 'first' : 'regular'}): ${whole(contacts)} contacts, ${whole(full)} full (8 days), ${whole(recent)} recent (3 days)`;
}

// Log: "check round 1 stage account: 812 ms".
export function stageLine(round, stage, ms) {
  return `check round ${whole(round)} stage ${STAGE_LOG[stage] || 'unknown'}: ${whole(ms)} ms`;
}

// Log, when a first-round step begins: "check round 1 stage names started".
// With the end line above, a step that never ends is the last line before
// silence.
export function stageStartLine(round, stage) {
  return `check round ${whole(round)} stage ${STAGE_LOG[stage] || 'unknown'} started`;
}

// Log, when a contact's check begins: "contact ID 1a2b3c4d…9f0e check started".
export function contactStartLine(id) {
  return `contact ${typeof id === 'string' ? id : 'ID ?'} check started`;
}

// Log, before each network step of a contact's check (messages.js
// startContactCheck / finishContactCheck / publishOutbox): "contact ID
// 1a2b3c4d…9f0e: reads (group of 4)".
// `step`: 'profile' | 'salt' | 'ack' | 'publish' | 'days' | 'reads' |
// 'ack publish', or 'name' (the first round's chain-name lookup of one ID,
// sync); `count`: for 'days', how many day buckets the one pipelined read
// asks for (core.outboxFetchDays, web 0.1.73); for 'reads', how many
// contacts' ACK and day buckets the one pipelined call reads together
// (core.contactReads, web 0.1.74 — it replaced the 'ack' and 'days' steps
// of the message check).
const CONTACT_STEPS = Object.freeze({ profile: 'profile', salt: 'salt', ack: 'ack', publish: 'outbox publish', days: 'outbox days', reads: 'reads', 'ack publish': 'ack publish', name: 'chain name' });
export function contactStepLine(id, step, count) {
  const name = CONTACT_STEPS[step] || 'unknown step';
  const n = Number.isSafeInteger(count) && count >= 0 ? String(count) : '?';
  const which = step === 'days' ? ` ${n}` : step === 'reads' ? ` (group of ${n})` : '';
  return `contact ${typeof id === 'string' ? id : 'ID ?'}: ${name}${which}`;
}

// The salt step of a contact's diagnostics record (diag.js diagSalt), in
// a few words: "salt ok", "salt ok (changed)", "salt ok (earlier)",
// "salt wait", "salt failed", "salt not checked"; "no salt" when the
// contact has no salt after the step (diag.noSalt).
export function saltShortText(diag) {
  const salt = diag?.salt;
  let text;
  if (!salt) text = 'salt not checked';
  else if (salt.status === 'earlier') text = 'salt ok (earlier)';
  else if (salt.status === 'nothing_to_write' || salt.status === 'published') text = `salt ok${salt.changed ? ' (changed)' : ''}`;
  else text = `salt ${typeof salt.status === 'string' && /^[a-z_]{1,32}$/.test(salt.status) ? salt.status : 'unknown'}`;
  return diag?.noSalt ? `${text}, no salt` : text;
}

// Day buckets of a diagnostics record that were read (any outcome but
// 'unreadable', the one that keeps a contact's check time back).
export function daysRead(diag) {
  return Array.isArray(diag?.days) ? diag.days.filter(d => d?.outcome !== 'unreadable').length : 0;
}

// Log: "contact ID 1a2b3c4d…9f0e checked in 1834 ms: 2 new, profile ok,
// salt ok (earlier), 3/3" — `id` is shortId(fp) (never the full ID),
// `diag` the contact's diagnostics record of this check (diag.js),
// `failed` true when the check ended with an error.
export function contactLine(id, { ms = 0, fresh = 0, diag, days = 0, failed = false } = {}) {
  const profile = diag?.profile === 'ok' ? 'profile ok' : 'profile failed';
  return `contact ${typeof id === 'string' ? id : 'ID ?'} checked in ${whole(ms)} ms: ${whole(fresh)} new, ${profile}, ${saltShortText(diag)}, ${daysRead(diag)}/${whole(days)}${failed ? ', check failed' : ''}`;
}

// Log: "check round 3 done in 12 s: 2 new messages, 0 failed".
export function roundDoneLine(round, { ms = 0, fresh = 0, failed = 0 } = {}) {
  return `check round ${whole(round)} done in ${whole(whole(ms) / 1000)} s: ${whole(fresh)} new message${whole(fresh) === 1 ? '' : 's'}, ${whole(failed)} failed`;
}
