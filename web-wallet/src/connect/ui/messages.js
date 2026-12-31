// Nodus Connect — Messages (contacts, requests, 1:1 text, own profile, and
// since package G3 the groups of src/connect/groups/).
//
// Governing records: docs/plans/decisions/2026-09-30-nodus-connect-thin-core.md
// (first stage, Ek 2: contact list, send/accept contact requests, 1:1 text
// messages, own profile edit — no media or calls; groups follow
// 2026-10-04-connect-groups.md and the groups design rev 1; Q1: only words
// generated in this session are "fresh"; S8: history store = vault id),
// 2026-09-30-connect-history-at-rest.md rev 2 (src/connect/store.js) and
// 2026-10-01-connect-own-origin.md (Messages lives in the Nodus Connect site,
// together with the wallet, on ONE unlock).
//
// HOST-DRIVEN. This module never asks for words, never creates or unlocks a
// NODUS client, never takes the single-tab Web Lock and has no idle timer:
// its host does all of that and hands over an unlocked client.
//   - Nodus Connect page (src/connect-main.js): the wallet itself is the host
//     (src/app.js raises the events of src/wallet-extensions.js; this file's
//     `walletExtension` answers them). Messages opens on the wallet's one
//     client (one send.wasm module, one tier-2 session — NC-4b) as soon as
//     the wallet's NODUS client is IDENTIFIED (nodusIdentified): what this
//     device keeps is shown first, the network phase follows once the
//     client is ready (nodusReady); the wallet's Lock, idle lock,
//     pagehide, single-tab and cross-site rules close it.
//   - Messages preview page (/preview/, src/connect/ui/standalone.js): its
//     own unlock screens are the host.
//
// Lock order (design rev 5 §1.8): the host calls closeMessages /
// resetMessages BEFORE it locks the client: sync stops -> core.lock()
// (Messages keys wiped, nc_lock) -> history store closed -> in-page data
// dropped. core.lock() is terminal for the module instance: Messages opens
// again only after the wallet is locked and opened again.
//
// Network calls: each is awaited before the next one is queued (design §6.4
// F7), so a wallet operation queued meanwhile waits at most one step.
// An error text coming from the core is never shown: it can carry technical
// terms; the page shows its own plain words (explain()). ONE exception: a
// conversation's collapsed "Details" line shows the last check's error as
// "Last check failed: <message>", bounded and with every long hex run cut
// out (diag.js errorText) — a diagnostic the user opens on purpose.
//
// Rendering (design rev 5 §1.9): every text through textContent (dom.js el);
// text written by someone else (names, notes, messages, profile fields) in a
// <bdi> with the "unusual characters" marker (dom.js untrusted); a website
// only as a checked https: link; no innerHTML, no inline style attribute.
import { createNodusConnectCore, acceptanceMayAutoApprove, CONTACT_ACCEPTED_MSG, CONTACT_READS_MAX } from '../core.js';
import { openHistoryStore, memoryHistoryStore, StorageError } from '../store.js';
import {
  parseContactInput, requestRefusal, profilePatch, profileStatusText, contactListStatusText, requestsNote, senderClockLabel, shownAt,
  pendingOutbox, hasUndelivered, compareLocal, receivedKey,
  publishedSeqs, markPublished, markDelivered, ackToSend, ackAllowed, messageStatus, avatarPatch, AVATAR_UPLOAD_MAX_B64,
  checkOrder, contactDays, contactNeedsFullSync, profileFresh, contactNames, mergeListedContacts, offerMissingContacts, removeContact, unremoveContact,
  firstRecordAllowed, markOwnRecordSeen, declinedNow, isDeclined, addDeclined, undecline,
  applyNetworkGeneration, ownProfileFloor, rememberOwnProfileSeq, rememberOwnEnd, ownRecordRenewalDue, ownRecordEnded, profileAgainPatch,
  shortId, inspectUntrusted,
  updatingStageText, checkingContactsText, roundStartLine, stageLine, stageStartLine, contactStartLine, contactStepLine,
  contactLine, roundDoneLine,
  acceptedSalt, responseAnswers, oldFormatShown, OLD_FORMAT_REQUESTS_TEXT, OLD_FORMAT_OWN_TEXT,
  UNSAVED_SUMMARY_TEXT, unsavedNoteText, sendFailureText, isNoKeyError
} from './text.js';
import { el, untrusted, untrustedLinked, button, website, fillAvatar } from './dom.js';
import {
  REACTION_EMOJIS, messageHash, buildReaction, reactionSummary, ownReactionOn, buildDelete, deletions, buildReply, parseReply,
  buildTransfer, parseTransfer, transferVerdict, nodusUnits, validNodusCard, copyCards, matchProvenCoins
} from './actions.js';
import { parseCoins } from '../../adapters/nodus.js';
import { provenNameAnswer } from '../../nodus/proven-names.js';
import { isNodusBusy } from '../../nodus/client.js';
import { keptChainName as keptNameOf, keptNameProven, createNamesRounds, chainLookupNeeded, chainNameAfterLookup, chainNoNameFresh, chainNoNameAfterLookup, resolveContactName, NAME_CHECK_TEXT } from './chain-names.js';
import { newDiag, diagSalt, diagDay, errorText, diagText } from './diag.js';
// The session log (memory only, cleared on lock): Messages' failures as
// shown, with the bounded error text (diag.js errorText) — never a message
// text, a key or a full ID (src/session-log.js scrubs every line too).
import { sessionLog } from '../../session-log.js';
const logFailure = (text, error) => sessionLog.log('messages', error === undefined ? text : `${text} (${errorText(error)})`, { error: true });
// The message check's progress (web 0.1.71): rounds, first-round stages and
// one line per contact (text.js roundStartLine … roundDoneLine) — counts,
// durations and the short ID only.
const logCheck = (text, failed = false) => sessionLog.log('messages', text, { error: failed });
// Groups (package G3): the state machine and its screens. Group invites,
// accepts, welcomes and leaves travel as 1:1 messages (bytes item 7,
// decision 13); they are routed to the groups module and never shown as
// chat text (isControl below).
import { createGroupsEngine, needsProfile } from '../groups/engine.js';
import { createGroupsView } from '../groups/ui.js';
import { controlType } from '../groups/model.js';
import { createOpenScans } from '../open-scan.js';
import { createSecondMemory, createSecondNodes, SECOND_TEXTS } from '../second-nodes.js';

// One session owns its core, history and groups. The browser page uses the
// default instance below; the extension worker owns a separate headless instance.
// Presentation fields are plain strings, never a DOM substitute.
export function createMessagesSession({ onChange, counterStorage, remote, secondMemory = createSecondMemory() } = {}) {
const values = {}, notices = {};
// Form event handlers display their failure in the retained view. Group and
// vault operations keep their rejecting promise for their existing guards.
const requestView = async (name, fields) => {
  try { return await remote(name, fields); } catch { return undefined; }
};
let stateTitle = 'Messages', stateText = '', retryLocal = false;
const fields = {}, feedback = {};
for (const name of ['addId', 'addNote', 'composer', 'bio', 'location', 'website']) {
  Object.defineProperty(fields, name, {
    get: () => ui?.[name]?.value ?? values[name] ?? '',
    set(value) { values[name] = String(value); if (ui?.[name]) ui[name].value = String(value); }
  });
}
for (const name of ['sync', 'addStatus', 'sendStatus', 'requestsStatus', 'contactsStatus', 'profileStatus', 'avatarStatus']) {
  Object.defineProperty(feedback, name, {
    enumerable: true,
    get: () => ui?.[name]?.textContent ?? notices[name] ?? '',
    set(value) { notices[name] = String(value); if (ui?.[name]) ui[name].textContent = String(value); onChange?.(); }
  });
}
const SYNC_MS = 30000;                   // how often requests and messages are checked
// Contacts whose ACK and day buckets one call reads together (web 0.1.74,
// core.js CONTACT_READS_MAX = connect/nc_core.h NC_CONTACT_READS_MAX).
const CHECK_GROUP_MAX = CONTACT_READS_MAX;
const HISTORY_OPEN_MS = 15000;           // bound of the IndexedDB open + read (openLocal)
const HEX128 = /^[0-9a-f]{128}$/;
const TEXT_MAX = 4000;                   // one message, characters (the composer's maxlength)
const COMPOSER_ROWS = 5;                 // the composer grows up to this many lines
const STATUS_MARK = { 'waiting to send': '○', sent: '✓', delivered: '✓✓' };
const WAITING_TEXT = 'Messages opens as soon as your wallet is open.';
// The wallet tries the connection again by itself (src/app.js RECONNECT)
// and raises nodusReady again once it is made.
const UNAVAILABLE_TEXT = 'Messages needs the Nodus network connection, which is unavailable right now. The wallet tries to connect again by itself; Messages opens as soon as it is connected.';
const LOCAL_FAILED_TEXT = 'Your messages on this device could not be opened right now. Try again.';
// The status line under Chats while the network phase has not finished.
const CONNECTING_TEXT = 'Connecting to the network… Your messages on this device are shown; sending opens once connected.';
const UPDATING_TEXT = 'Updating…';
const OFFLINE_SEND_TEXT = 'Sending opens once Messages is connected to the network.';
const ADD_SUBMIT_TEXT = 'Send request';  // the add dialog's button while no chain name is shown (showAddResolved)
// One add at a time (0.1.98, operator 2026-10-12: "send request'e bastıktan
// sonra belli olsun" — two presses sent two): the button is locked and says
// what runs while a name is looked up or a request is sent.
let adding = false;
const ADD_OFFLINE_TEXT = 'Messages is still connecting to the network. You can send the request once it is connected.';

// ── session state (all dropped by close / reset) ───────────────────────
let core, store, state, requestRecovery, messages = [], ownFp, ownProfile, fresh = false, vaultId = null;
let generation = 0, syncTimer, syncing = false;
let checkRound = 0;                      // message check rounds started this session (session log only)
let sending = false;                     // a composer send is being kept on this device (send)
let requests = [], selectedFp, eraseArmed = false;
// How the last read of the request box ended: '' not read yet, 'read', or
// 'unread' (it could not be read, or not to its end). "No new requests." is
// said only after 'read'.
let requestsRead = '';
// The request box is read in steps (nc_core.h NC_READ_MAX_PAGES): where the
// next check goes on and what the scan found so far (open-scan.js). Memory
// only; dropped by wipe().
const REQUEST_SCAN = 'requests';
const requestScans = createOpenScans(request => request?.sender);
// The writers whose entry in the request box is in the format of an older
// version (plan 4.7): read in steps like the requests, with their own scan
// (the same `next`), so the sentence about them neither flickers nor goes
// before the box was read to its end. Memory only.
const oldFormatScans = createOpenScans(writer => writer);
let oldFormatWriters = [];
// The person's pending request of ours whose own entry was found in the old
// format (requestOwn): "Send again" is offered and the refusal "You already
// sent this person a request." does not apply. `ownFormatAsked`: the ones
// asked in this session, so each pending request is asked once. Memory only.
const ownOldFormat = new Set(), ownFormatAsked = new Set();
let contactListReadNote = '', contactListNeedsSave = false, contactListReadable = false;
const accepting = new Map();             // fp -> generation-specific action token
const acceptanceSent = new Map();        // successful send, awaiting durable completion
let mlkemRepublishTried = false;         // the own profile was republished with the ML-KEM key this open (checkOwnAccount)
let renewalTried = false;                // the own profile was renewed (L10) this open
let removeArmed;                         // the contact whose "Remove" was pressed once (asks to confirm)
let addResolved;                         // { name, owner, reported? }: the add box's chain name, looked up and shown, awaiting confirmation
// Web 0.1.89 (message actions): the message the composer replies to, the
// message whose menu is open, how many messages arrived while scrolled up,
// and the highest local seq drawn per contact (only newer bubbles animate).
let replyTo, menuFor, jumpNew = 0;
// Web 0.1.90: the chat a "Send NODUS" was started from ({ fp, at }, this
// session); verdicts on payment cards by wire id; when history was last read.
let payFor, transferCheckAt = 0, transferChecking = false, transferAgain = false;
// `fp|seq` of the card RECORD -> { state, height? } (actions.js transferVerdict).
// Per card, never per wire: a forged card naming the wire of someone
// else's real payment must not inherit that payment's verdict.
const transferVerdicts = new Map();
const cardKey = m => `${m.fp}|${m.seq}`;
// A card's verdict once it is final on the chain's evidence — "Sent /
// Received · block H", "does not match", "a copy" — is kept on its stored
// record (`verdict`) and never read again (0.1.94, operator 2026-10-12:
// "bir kere valide edildiyse o şekilde kalması önemli … denied ise denied
// olarak … kalmalı"). "Waiting" and "could not be found" are not kept: they
// are checked again, and at once when the card's "Check now" is pressed.
const TRANSFER_KEPT = ['confirmed', 'mismatch', 'duplicate'];
function keptVerdict(m) {
  const v = m.verdict;
  if (!v || typeof v !== 'object' || !TRANSFER_KEPT.includes(v.state)) return undefined;
  if (v.state === 'confirmed') {
    if (!/^(0|[1-9]\d{0,19})$/.test(String(v.height))) return undefined;
    // A received card is kept only with the coin that proved it (plan section 9); a verdict kept without one rests on one
    // node's word and is judged again. A card this device sent is kept as before.
    if (m.dir === 'in') return typeof v.coin === 'string' && HEX128.test(v.coin) ? { state: 'confirmed', height: String(v.height), coin: v.coin } : undefined;
    return { state: 'confirmed', height: String(v.height) };
  }
  return { state: v.state };
}
const cardVerdict = m => transferVerdicts.get(cardKey(m)) || keptVerdict(m);
const PAY_WINDOW_MS = 10 * 60 * 1000;    // a send counts for the chat it was started from this long
const TRANSFER_CHECK_MS = 60 * 1000;     // history is read for pending cards at most this often
const TRANSFER_HISTORY_PAGES = 3;        // pages of 100 rows read per check
const TRANSFER_PENDING_MAX_MS = 60 * 60 * 1000;  // a card not found this long after it arrived is "not found"
// settled for this session; 'reported': one node says it was received and no coin of this wallet can be proven for it (spent
// again, or none listed): not "Received", not kept, read again in a later session
const TRANSFER_FINAL = ['confirmed', 'mismatch', 'duplicate', 'unchecked', 'reported'];
const drawnUpTo = new Map();             // fp -> highest local seq drawn (BigInt)
const hashCache = new Map();             // `fp|seq` -> content hash (actions.js messageHash)
const profiles = new Map();              // fp -> verified profile, this session
const kept = new Map();                  // fp -> { id, record }: kept profile rows (saved wallet, state.profileCache)
const blobs = new Map();                 // 'fp|day' -> { blob, other }: day buckets already stored, this session
const received = new Set();              // receivedKey of every stored incoming message
const unpublished = new Set();           // contacts whose pending set must be (re)published
const saltChecked = new Set();           // contacts whose salt was reconciled this session
const dropped = new Map();               // fp -> messages that did not verify, this session
const others = new Map();                // fp -> authentic items that are not text (reactions, calls, …), last check
const lastRead = new Map();              // fp -> highest local seq shown to the user (this session only)
const diags = new Map();                 // fp -> the last message check's diagnostics (diag.js; memory only, never saved)
const vaultRecs = new Map();             // vault address -> { id, value }: shared vaults kept (state.vaults, src/vaults/)
// HF-4 chain names: fp -> the chain name ('' = none, or not answered), this
// session; kept across sessions only for a saved wallet (state.chainNames).
const chainNames = new Map();
const chainAsked = new Set();            // IDs whose chain name lookup was answered this session
const chainNameReported = new Set();     // IDs whose name only an entry node reports (no proof): shown marked, never kept on the device
const chainTried = new Map();            // fp -> page clock (ms) of its last chain name lookup, this session (spacing only)
let ownNameConfirmed = false;            // the own name was confirmed by this session's lookup
let nodusClient;                         // the wallet's client (nameOf), this session
let secondOpinion;                       // the second opinion of this session (src/connect/second-nodes.js), made when first needed
// LOCAL FIRST: Messages opens on the wallet's IDENTIFIED client from what
// this device keeps (openLocal), then the NETWORK phase runs in the
// background once the client is ready (goOnline -> sync).
let groups;                              // the groups engine (src/connect/groups/engine.js), this session
let groupsView;                          // its screens (src/connect/groups/ui.js), mounted once
let netStarted = false;                  // the network phase started (client ready)
let online = false;                      // own account checked on the network
                                         // (read, or a fresh one published):
                                         // nothing is sent before
let caughtUp = false;                    // the first message check of this
                                         // session finished (web 0.1.122):
                                         // host.onUnread's second argument

// ── view state ─────────────────────────────────────────────────────────
// The screens follow the DNA Connect app (messenger/dna_messenger_flutter):
// 'list' = Chats (screens/messages/messages_screen.dart), 'conversation' =
// the chat opened on its own (screens/chat/chat_screen.dart), 'contacts' =
// the contacts hub with its Contacts / Requests tabs
// (screens/contacts/contacts_hub_screen.dart), 'profile' = your ID and
// profile. Add contact is a dialog (screens/contacts/add_contact_dialog.dart).
let ui, host = {};
let payAvailable = false;                // the wallet says NODUS can send now (walletExtension.nodusSendable); "Send NODUS" stays hidden until then
let phase = 'waiting';                  // 'waiting' | 'opening' | 'open' | 'closed'
let screen = 'list';                     // 'list' | 'conversation' | 'contacts' | 'profile'
let hubTab = 'contacts';                 // the contacts screen's tab: 'contacts' | 'requests'
let filter = 'all';                      // the Chats filter chip: 'all' | 'unread' | 'chats'
let notifiedScreen, notifiedId;          // last values handed to host.onScreen / host.onIdentity
let visible = true;

function isOpen() { return (remote || !!core) && !!state && phase === 'open'; }

// ── close / reset ──────────────────────────────────────────────────────
// Stops everything Messages runs and drops every in-page secret. Never
// touches the NODUS client (the host locks it afterwards).
function wipe() {
  generation++;
  clearInterval(syncTimer); syncTimer = undefined; syncing = false; sending = false; adding = false; checkRound = 0;
  const c = core; core = undefined;
  try { c?.lock(); } catch { /* the rest must still run */ }
  try { store?.close(); } catch { /* same */ }
  store = undefined; state = undefined; requestRecovery = undefined; messages = []; ownFp = undefined; ownProfile = undefined;
  fresh = false; vaultId = null; requests = []; requestsRead = ''; selectedFp = undefined; nodusClient = undefined; secondOpinion = undefined; leaveDue = false;
  requestScans.clear(); oldFormatScans.clear(); oldFormatWriters = []; ownOldFormat.clear(); ownFormatAsked.clear(); remoteOldFormat = false;
  contactListReadNote = ''; contactListNeedsSave = false; contactListReadable = false;
  accepting.clear(); acceptanceSent.clear();
  eraseArmed = false; mlkemRepublishTried = false; renewalTried = false; ownNameConfirmed = false; removeArmed = undefined; addResolved = undefined;
  replyTo = undefined; menuFor = undefined; menuAnchor = undefined; jumpNew = 0;
  payFor = undefined; transferCheckAt = 0; transferChecking = false; transferAgain = false;
  namesRounds.reset();          // a names round of the closed wallet must not keep the next one's names from being asked
  netStarted = false; online = false; caughtUp = false; groups = undefined;
  remoteGroups = []; remoteInvitations = []; remotePersistent = false; remoteGroupSending = false;
  for (const set of [profiles, kept, blobs, received, unpublished, saltChecked, dropped, others, lastRead, diags, chainNames, chainAsked, chainNameReported, chainTried, vaultRecs, drawnUpTo, hashCache, transferVerdicts, remoteDiagnostics, remoteNameStatus, reacting]) set.clear();
  notifyVaultHost();
  for (const name of Object.keys(values)) values[name] = '';
  for (const name of Object.keys(notices)) notices[name] = '';
  if (!ui) return;
  groupsView?.reset();
  for (const control of [ui.addId, ui.addNote, ui.composer, ui.bio, ui.location, ui.website]) control.value = '';
  ui.composer.rows = 1; ui.counter.textContent = '';
  for (const line of [ui.addStatus, ui.sendStatus, ui.profileStatus, ui.copyStatus, ui.emptyCopyStatus, ui.requestsStatus, ui.contactsStatus, ui.sync, ui.ownId, ui.profileName, ui.avatarStatus, ui.ownAvatar]) line.textContent = '';
  ui.messageList.replaceChildren(); ui.requestList.replaceChildren(); ui.outgoingList.replaceChildren();
  ui.contactList.replaceChildren(); ui.hubList.replaceChildren(); ui.convTitle.textContent = ''; ui.convClaim.replaceChildren(); ui.convNote.textContent = '';
  ui.convDiagText.textContent = ''; ui.convDiag.open = false; ui.convDiag.hidden = true;
  ui.erase.textContent = 'Delete message history on this device';
  ui.avatarChange.disabled = ui.avatarRemove.disabled = false;
  ui.menu.replaceChildren(); ui.menuLayer.hidden = true; ui.replyBar.hidden = true; ui.replyText.textContent = ''; ui.jumpButton.hidden = true;
  showAddResolved();
  if (ui.addDialog.open) ui.addDialog.close();
  if (ui.peerDialog.open) ui.peerDialog.close();
  ui.peerTitle.textContent = ''; ui.peerBody.replaceChildren(); ui.peerStatus.textContent = ''; peerFp = undefined;
  screen = 'list'; hubTab = 'contacts'; filter = 'all';
}

// Messages is closed with a reason (an error, the connection, a deleted
// history). `retry`: the identity is open and only reading failed.
function closeMessages(reason, { retry = false } = {}) {
  if (reason) logFailure(`Messages closed: ${reason}`);
  if (!retry) wipe();
  phase = 'closed';
  showState('Messages is closed', reason, retry);
}

// Back to the start (the wallet was locked, or is reconnecting).
function resetMessages(text = WAITING_TEXT) {
  wipe();
  phase = 'waiting';
  showState('Messages', text, false);
}

// ── open ───────────────────────────────────────────────────────────────
class Closed extends Error {}

// client: the wallet's NODUS client, identified (src/nodus/client.js
// identify — the network may still be connecting) or ready, its module with
// the Messages exports; phrase: the normalised recovery phrase; vaultId: the
// saved wallet's id or null (memory only: nothing is kept after lock and no
// delivery confirmation is sent); fresh: words generated in this tab (Q1).
async function openMessages({ client, phrase, vaultId: id = null, fresh: isFresh = false }) {
  wipe();
  const gen = generation;
  phase = 'opening';
  showState('Opening Messages', 'Opening Messages…', false);
  let words, created;
  // A close / reset or a newer open ran meanwhile: lock what THIS open built
  // unless it is still the current one (idempotent).
  const superseded = () => {
    if (gen === generation) return false;
    if (created && created !== core) { try { created.lock(); } catch { /* nothing left to do */ } }
    return true;
  };
  try {
    if (typeof phrase !== 'string' || !phrase) throw new Closed(UNAVAILABLE_TEXT);
    created = createNodusConnectCore({ nodus: client });
    core = created;
    nodusClient = client;
    words = new TextEncoder().encode(phrase);
    const unlocked = await created.unlock({ words, fresh: isFresh === true });
    if (superseded()) return;
    ownFp = unlocked.fingerprint; fresh = unlocked.fresh === true; vaultId = id || null;
    await openLocal(gen);
  } catch (error) {
    if (superseded()) return;
    // Before the identity is open: Messages stays closed until the wallet is
    // opened again (core.lock is terminal). After it: retry the local open.
    if (!ownFp) { closeMessages(explain(error, 'Messages could not open right now. Lock and open your wallet again to retry.')); return; }
    closeMessages(explain(error, LOCAL_FAILED_TEXT), { retry: true });
  } finally { words?.fill(0); }
}

// Our own plain-words errors (Closed, a storage failure), the module's
// "network is busy" text (isNodusBusy, web 0.1.119) and the text of a request
// write's status (core.js requestResult: error.requestStatus) are shown as
// they are; anything else gets the caller's plain-words fallback.
function explain(error, fallback) {
  const shown = error instanceof Closed || error instanceof StorageError || isNodusBusy(error) || typeof error?.requestStatus === 'string' ? error.message : fallback;
  // A request write's status and how its key lookup ended go to the log (4.2).
  logFailure(typeof error?.requestStatus === 'string' ? `${shown} [${error.requestStatus}${error.lookup ? `: ${error.lookup}` : ''}]` : shown, error);
  return shown;
}

// LOCAL phase: what this device keeps, before any network call — the
// history store (a saved wallet's; typed words and a new account keep
// nothing, memory only), the contacts and conversations, the kept profiles
// and pictures, the kept chain names and the own ID. It writes nothing
// anywhere. The full view is shown at its end; the NETWORK phase
// (goOnline) starts as soon as the wallet's client is ready, and nothing is
// sent before it has read this account's own profile (or, for a fresh
// account, published it) — design §1.7, §7 Q1 (iii).
async function openLocal(gen) {
  phase = 'opening';
  showState('Opening Messages', 'Loading your messages…', false);
  if (!store) {
    // A saved wallet keeps its history (S8); typed words and a new account
    // keep nothing. The IndexedDB open and read are bounded (15 s, the
    // page's request pattern): the wallet's connection waits for this local
    // open (src/app.js startNodusSend), so a browser database that never
    // answers must not hold it. On expiry Messages closes with
    // HISTORY_SLOW_TEXT (retry offered), nothing half-loaded is kept and a
    // late database handle is closed (store.js bounded).
    // A history kept before P7 is updated to the new layout once, after the
    // bounded read (store.js onMigrate; design §2.2); what the update could
    // not keep — stored fields no code reads — is written to the session log
    // as paths, never values (store.js onDropped).
    const opened = vaultId ? await openHistoryStore({ core, vaultId, counterStorage, signal: AbortSignal.timeout(HISTORY_OPEN_MS),
      onMigrate: step => { if (step === 'start' && gen === generation) showState('Opening Messages', 'Updating your message history…', false); },
      onDropped: paths => logCheck(`Message history: ${paths.length} stored field(s) could not be kept: ${paths.join(', ')}`, true) }) : memoryHistoryStore();
    if (gen !== generation) { opened.close(); return; }
    store = opened;
    state = structuredClone(store.state);
    requestRecovery = store.requestRecovery;
    // One pending request per ID: a double press before 0.1.98 could keep two
    // (the newest wins; saved with the next change).
    state.outgoing = [...new Map(state.outgoing.map(o => [o.fp, o])).values()];
    messages = [...store.messages];
    for (const p of store.profiles) kept.set(p.fp, { id: p.id, record: p.record });
    // The clean start (plan 9.3): the first run against a new network
    // generation forgets what the old network showed; contacts, history and
    // keys stay. The reset is saved with the first save of this open and is
    // made again, harmlessly, on a later open if nothing was saved before.
    if (applyNetworkGeneration(state)) kept.clear();
    for (const v of store.vaults || []) vaultRecs.set(v.address, { id: v.id, value: v.value });
    // Groups: what this device keeps (store.js groupRecords / groupMessages);
    // no network until the network phase.
    groups = createGroupsEngine({
      core, ownFp, state: () => state, takeSeq,
      // `messages`: group messages and 1:1 control messages (prepareControl)
      saveAll: ({ records = [], messages: newMessages = [], undo }) => store.save(state, newMessages, [], [], records, { undo }),
      prepareDirect: prepareControl,
      isContact: fp => !!contactOf(fp)?.salt,
      ensureProfile: fp => ensureProfile(fp, !!contactOf(fp)),
      reloadProfile,
      hasKemKey: fp => profiles.get(fp)?.has_mlkem === true,
      nameStatus: groupNameStatus,
      lookupName: groupNameLookup,
      // the first version of a new group (plan 6.8): two nodes of different owners say that nothing is at its address
      // (engine.js continueStage), and read it back once it is stored; no node list means nothing to ask
      first: async ({ gid, request }) => {
        const nodes = secondNodes(gen);
        await nodes.prepare();
        const out = await nodes.beforeCreating(session => core.reader(session).groupGet({ purpose: request.purpose, gid, secret: request.secret, x: request.x, owner: ownFp }));
        if (out.found) nodes.leave();
        return out.create ? { create: true } : out.found ? { found: true } : { unchecked: true };
      },
      unconfirmed: secondMemory.groups,
      confirm: ({ gid, steps }) => confirmFirst(gen, `group:${gid}`, async reader => {
        // every staged step must be at its address with exactly the bytes that were stored
        for (const step of steps) {
          const got = await reader.groupGet({ purpose: step.purpose, gid, secret: step.secret, x: step.x, owner: ownFp });
          if (got.outcome === 'unreadable') return { outcome: 'unreadable' };
          if (got.outcome !== 'found') return { outcome: 'empty' };
          if (got.data === hexOf(step.value)) continue;
          // another device of this wallet wrote the next version on top of this one: a newer valid head confirms it too
          const head = step.purpose === 'head' ? await core.groupHeadRead({ head: got.data, owner: ownFp, gid }) : null;
          if (head?.status !== 'ok' || !(u64(head.v) > 1n)) return { outcome: 'empty' };
        }
        return { outcome: 'found', whole: true };
      }, answer => answer.whole === true).catch(error => { if (error instanceof Closed) return false; throw error; })
    });
    groups.load({ records: store.groupRecords || [], messages: store.groupMessages || [] });
    for (const m of messages) if (m.dir === 'in') received.add(receivedKey(m.fp, { seq: m.remoteSeq, senderTs: m.senderTs, text: m.text }));
    const now = nowSeconds();
    for (const contact of [...state.contacts, ...state.outgoing]) if (hasUndelivered(messages, contact.fp, now)) unpublished.add(contact.fp);
    // History from earlier sessions is not "new".
    for (const contact of state.contacts) markRead(contact.fp);
  }
  // Kept profiles younger than 7 days are in place before the first screen
  // (no network: core.profileLoad checks the kept row's signature and
  // fingerprint again), so names and pictures show at once. This wallet's
  // own kept row (any age) only fills the view until the network phase
  // reads the profile again; its keys are never used for sending.
  for (const fp of [ownFp, ...state.contacts.map(c => c.fp)]) {
    const own = fp === ownFp, entry = state.profileCache[fp], row = kept.get(fp);
    if ((!own && profiles.has(fp)) || !entry || row?.id !== entry.id || (!own && !profileFresh(entry, nowSeconds()))) continue;
    try {
      const loaded = (await core.profileLoad(fp, row.record, entry.name)).profile;
      if (gen !== generation) return;
      if (own) { if (!online) ownProfile = loaded; } else profiles.set(fp, loaded);
    } catch { /* read from the network by the first check */ }
    if (gen !== generation) return;
  }
  // Kept chain names, likewise (no network; a name is permanent, so a kept
  // one does not expire — chain-names.js).
  for (const fp of [ownFp, ...state.contacts.map(c => c.fp)]) keptChainName(fp);

  if (ui) {
    ui.ownId.textContent = ownFp;
    showUnsavedNote(!store.persistent, false);
    ui.erase.hidden = !store.persistent;
  }
  fillProfile();
  phase = 'open';
  screen = 'list';
  feedback.sync = CONNECTING_TEXT;
  render();
  notifyVaultHost();
  if (nodusClient?.state === 'ready') goOnline(gen);
}

// NETWORK phase, in the background: the 30-second check starts; its first
// round reads this account's own profile (a fresh account publishes it)
// and merges the own contact list from the network before anything else
// (sync). Until that succeeded nothing is sent (`online`); a failure keeps
// the view and is tried again on the next round.
function goOnline(gen) {
  if (gen !== generation || !isOpen() || netStarted) return;
  netStarted = true;
  feedback.sync = UPDATING_TEXT;
  clearInterval(syncTimer);
  syncTimer = setInterval(() => { void sync(); }, SYNC_MS);
  void sync();
}
// The page shown again (0.1.115, operator 2026-10-13: "Connect açıldıktan
// sonra … arka planda mesajların, kontakların, kontak request'lerin check
// edilmesi … o sayfalara girilmesi gerekiyor"): a phone or browser pauses a
// hidden page's timers, so after coming back the next round could wait for
// the 30-second timer. A round starts at once instead, whichever tab is
// shown. `sync` keeps its own guards (open, network started, one at a time).
// A reconnect already starts one (nodusReady -> goOnline). The open
// conversation is marked read only now (render; web 0.1.122): a message
// that came while the page was hidden counted in the title and chimed.
const visibilityChanged = () => { if (!document.hidden) { if (ui) render(); if (!remote) void sync(); } };
if (typeof document !== 'undefined') document.addEventListener('visibilitychange', visibilityChanged);

// ── the second opinion (plan 6.8) ─────────────────────────────────────
// Before a first profile, contact list or group record is created, and after it was stored, two nodes of different owners
// are asked over the second session (src/connect/second-nodes.js). Reads only; what is stored goes through the main session.
// What an opening remembers of its nodes and of records not confirmed yet: `secondMemory` (createSecondMemory).
function secondNodes(gen) {
  secondOpinion ??= createSecondNodes({ client: nodusClient, memory: secondMemory, log: (line, options) => logCheck(line, options?.error === true), live: () => gen === generation && isOpen() });
  return secondOpinion;
}
// Whether the first record may be created: the list is learned first ("Preparing your account"), then both nodes say it does
// not exist. Not two valid answers, or one has it: nothing is created, and the plain words are thrown (Closed). `read(reader)`
// asks one node for the record. -> true, or false when the page closed meanwhile.
async function mayCreateFirst(gen, kind, read) {
  feedback.sync = SECOND_TEXTS.preparing;
  const nodes = secondNodes(gen);
  await nodes.prepare();
  if (gen !== generation) return false;
  const out = await nodes.beforeCreating(session => read(core.reader(session)));
  if (gen !== generation) return false;
  if (out.create) return true;
  if (out.found) { leaveFor(kind, nodes); throw new Closed(SECOND_TEXTS.elsewhere); }
  throw new Closed(SECOND_TEXTS.unchecked);
}
// After a first record was stored: both nodes must return it. Not confirmed: the main session leaves its node, and the
// plain words are thrown; the record is not called saved, so the next round reads again and may store it again.
// `kind`: 'profile' | 'list' (secondMemory.unconfirmed) | 'group:<gid>' (secondMemory.groups, src/connect/groups/engine.js).
// Each of these rounds follows a store of its own: a record that was not confirmed is stored again through the main session that came
// next, also when its node shows it (plan 6.8). An entry keeps the round it was last stored in.
const roundOf = kind => secondMemory.rounds.get(kind) ?? 0;
const storeDue = kind => roundOf(kind) > (secondMemory.unconfirmed.get(kind)?.round ?? 0);
async function confirmFirst(gen, kind, read, has) {
  const nodes = secondNodes(gen);
  const out = await nodes.readBack({ kind, read: session => read(core.reader(session)), has });
  if (gen !== generation) return false;
  if (out.saved) { secondMemory.unconfirmed.delete(kind); if (!kind.startsWith('group:')) feedback.sync = SECOND_TEXTS.saved; return true; }
  leaveFor(kind, nodes);
  throw new Closed(out.last ? SECOND_TEXTS.notConfirmed : SECOND_TEXTS.preparing);
}
// The main session leaves its node: the same client connects to another one, Messages stays open and its next round asks there. For
// the contact list it waits until the message check of this round is through: a list that cannot be confirmed for a while must not
// keep every round from reaching the messages (`leaveDue`, sync).
let leaveDue = false;
function leaveFor(kind, nodes) { if (kind === 'list') leaveDue = true; else nodes.leave(); }
const hexOf = bytes => [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');

// The own profile on the network (was the gate of opening Messages; now
// the gate of sending). An account with no profile yet gets its first one
// here — whatever tab made its words — unless this device has already
// seen the profile on the network (W-04, text.js firstRecordAllowed; until
// 0.1.88 only words generated in this tab, and every other account without
// a profile stayed offline). Throws Closed with plain words when it cannot
// be read (nothing is written then), when an EMPTY answer contradicts what
// this device has seen, or when the first profile could not be published.
async function checkOwnAccount(gen) {
  // The own chain name decides whether a record may be signed with "no end"
  // (plan 7.3, R11): it is read first. A name that could not be read counts as
  // no name for the writes (a record with an end is written; one that has no
  // end is not replaced), and is read again on a later round. Only the NODE'S answer is waited for, never the proof of the name, which
  // can take a minute (src/nodus/proven-names.js onAnswer): a false answer does no harm here, because the nodes check the end of a
  // record themselves. What the proof says is taken over when it comes.
  await new Promise(heard => {
    void ensureChainName(ownFp, true, false, heard).catch(() => false).then(async moved => {
      heard();
      if (gen !== generation) return;
      if (moved) { try { await persist(); } catch { /* shown this session; the next save keeps it */ } }
      if (gen === generation && isOpen()) { fillOwnAvatar(); fillNameLine(); render(); }
    });
  });
  if (gen !== generation) return false;
  syncOwn();
  let own = await core.profileGet(ownFp);
  if (gen !== generation) return false;
  const before = ownProfile;
  // the first profile this opening stored and no second node has returned yet: this node's word alone does not make it saved
  const ownIs = seq => answer => answer.outcome === 'found' && answer.profile?.fingerprint === ownFp && u64(answer.profile.seq) >= u64(seq);
  if (own.outcome === 'found' && secondMemory.unconfirmed.has('profile')) {
    // The measure is what was stored first: the same content under a higher number confirms it, and a node that has the first
    // one is right when a later store never arrived.
    const { seq } = secondMemory.unconfirmed.get('profile'), least = u64(seq) > 0n ? seq : own.profile.seq;
    if (storeDue('profile')) {
      const again = await storeOwnProfileAgain(gen, own, { done: 'stored again, two other nodes did not find it', failed: 'could not be stored again; tried again on the next check' });
      if (gen !== generation) return false;
      if (again !== own) secondMemory.unconfirmed.set('profile', { seq: least, round: roundOf('profile') });
      own = again;
    }
    if (!await confirmFirst(gen, 'profile', reader => reader.profileGet(ownFp), ownIs(least))) return false;
  }
  if (own.outcome === 'found') {
    // The end time of the record read is the remembered one (L10), and its
    // number is given to the module before anything is built on this read: an
    // older copy found by the next read is then not a base (4.10 item 2).
    let changed = rememberOwnProfileSeq(state, own.profile.seq);
    changed = rememberOwnEnd(state, 'profile', own.profile.end) || changed;
    syncOwn();
    if (profileNeedsMlkem(own.profile) && !mlkemRepublishTried) {
      mlkemRepublishTried = true;
      own = await republishWithMlkem(gen, own);
      if (gen !== generation) return false;
    } else if (ownRecordRenewalDue(state, 'profile', nowSeconds()) && !renewalTried) {
      renewalTried = true;
      own = await renewOwnProfile(gen, own);
      if (gen !== generation) return false;
    }
    ownProfile = own.profile;
    const seen = markOwnRecordSeen(state, 'profile', nowSeconds());
    // `own` may be the read back after a store: never older than the floor.
    // The earlier read is kept when that one failed; its end is not the newest.
    if (u64(own.profile.seq) >= u64(ownProfileFloor(state) || '0')) {
      const seq = rememberOwnProfileSeq(state, own.profile.seq), end = rememberOwnEnd(state, 'profile', own.profile.end);
      changed = seq || end || changed;
    }
    if (seen || changed) await persist();
    if (gen !== generation) return false;
    await keepProfile(ownFp, own);
    if (gen !== generation) return false;
  } else if (own.outcome === 'empty' && firstRecordAllowed(state, ownFp, 'profile', nowSeconds())) {
    // After its end has passed the profile is made again from what this device
    // kept of it (plan 4.8 rule 5); a first profile starts empty.
    const again = ownRecordEnded(state, 'profile', nowSeconds());
    const patch = again ? profileAgainPatch(before) : {};
    // The rule above comes first; then two nodes of different owners must say that no profile exists (plan 6.8). The
    // connected node's "empty" alone creates nothing.
    if (!await mayCreateFirst(gen, 'profile', reader => reader.profileGet(ownFp))) return false;
    secondMemory.unconfirmed.set('profile', { seq: '0', round: roundOf('profile') });   // before the store: an answer that never comes may have stored it
    const made = await core.profileUpdate(patch, { firstOk: true });
    if (gen !== generation) return false;
    if (made.status !== 'published') throw new Closed(profileStatusText(made.status, made.put));
    logCheck(again ? 'Own profile: it had reached its end; it was published again' : 'Own profile: none on the network yet; the first one was published');
    rememberOwnPut(made);
    // "saved" only when both nodes return this version or a newer valid one; until then the profile is not marked as seen
    secondMemory.unconfirmed.set('profile', { seq: made.put?.seq ?? '0', round: roundOf('profile') });
    if (!await confirmFirst(gen, 'profile', reader => reader.profileGet(ownFp), ownIs(made.put?.seq))) return false;
    markOwnRecordSeen(state, 'profile', nowSeconds());
    await persist();
    if (gen !== generation) return false;
    ownProfile = again ? before : null;
  } else if (own.outcome === 'unreadable' && own.why === 'stale_copy') {
    throw new Closed('Your account could not be read from the network right now: only an older copy of your profile was found. Nothing was changed. Checking again automatically.');
  } else throw new Closed('Your account could not be read from the network right now. Nothing was changed. Checking again automatically.');
  // The edit fields are refilled only if the user has not typed in them
  // while the network was being read.
  const was = before || {};
  if (fields.bio === (was.bio || '') && fields.location === (was.location || '') && fields.website === (was.website || '')) fillProfile();
  else { fillOwnAvatar(); fillNameLine(); }
  return true;
}

// What the writes of the own records need from this page (core.ownSet, plan
// 4.10 item 2, 7.3, L10): whether the own chain name is known (then a record
// may have "no end"), the highest own-profile number seen or signed (an older
// fetched copy is neither shown nor used as a base), and whether the own list
// is due for renewal. Called before every step that can write them.
function syncOwn({ storeAgain = false } = {}) {
  keptChainName(ownFp);
  core.ownSet({ named: !!chainNameOf(ownFp), floor: ownProfileFloor(state), renewList: ownRecordRenewalDue(state, 'list', nowSeconds()), storeAgain });
}
// A store of the own profile or list that went through: its number and end
// time are remembered (the number only goes up) and given to the module at
// once, before the next read. Saved by the caller.
function rememberOwnPut(result) {
  if (!result?.put || result.put.outcome !== 'stored') return;
  rememberOwnProfileSeq(state, result.put.seq);
  rememberOwnEnd(state, 'profile', result.put.end);
  syncOwn();
}
// L10: less than 10 days remain of the own profile; it is signed again with
// the same content (an empty edit keeps every field) and a new end. A failure
// is logged and tried again on a later open; it never closes Messages.
const renewOwnProfile = (gen, own) => storeOwnProfileAgain(gen, own, { done: 'renewed before it ends', failed: 'renewal failed; tried again on a later open' });
async function storeOwnProfileAgain(gen, own, { done, failed }) {
  try {
    const made = await core.profileUpdate({});
    if (gen !== generation) return own;
    if (made.status !== 'published') { logCheck(`Own profile: ${failed} (${made.status})`, true); return own; }
    rememberOwnPut(made);
    await persist();
    const again = await core.profileGet(ownFp);
    if (gen !== generation) return own;
    if (again.outcome === 'found') { logCheck(`Own profile: ${done}`); return again; }
    return own;
  } catch (error) {
    if (gen === generation) logFailure(`Own profile: ${failed}`, error);
    return own;
  }
}

// A found own profile without the ML-KEM key (written by an older DNA
// Connect app): groups refuse such a member (groups/engine.js) and 1:1
// messages to it fall back to round-3 Kyber. The record carries the key
// outside its signed part (decision 2026-09-23-kem-mlkem-migration.md, K1
// rev 2 / K4). Exported for the unit test.
function profileNeedsMlkem(profile) {
  return !!profile && typeof profile === 'object' && profile.has_mlkem !== true;
}

// Republishes the own profile once per open with the ML-KEM key added: an
// empty patch keeps every field; the core reads the profile again inside the
// same call and writes only on a FOUND read (nc_profile.c nc_profile_publish;
// decision 2026-09-30-nodus-connect-thin-core.md S3 / Q1). Returns the read
// to show and keep: the new one when it was published and reads back with
// the key, otherwise the earlier `own`. A failure never closes Messages; it
// is logged and tried again on a later open.
async function republishWithMlkem(gen, own) {
  try {
    const made = await core.profileUpdate({});
    if (gen !== generation) return own;
    if (made.status !== 'published') {
      logCheck(`Own profile: adding the ML-KEM key was not written (${made.status}); tried again on a later open`, true);
      return own;
    }
    rememberOwnPut(made);
    const again = await core.profileGet(ownFp);
    if (gen !== generation) return own;
    if (again.outcome === 'found' && !profileNeedsMlkem(again.profile)) {
      logCheck('Own profile: republished with the ML-KEM key');
      return again;
    }
    logCheck(`Own profile: republished with the ML-KEM key; the read back did not show it yet (${again.outcome})`);
    return own;
  } catch (error) {
    if (gen === generation) logFailure('Own profile: adding the ML-KEM key failed; tried again on a later open', error);
    return own;
  }
}

// ── state helpers ──────────────────────────────────────────────────────
const nowSeconds = () => String(Math.floor(Date.now() / 1000));
// A u64 from a core result (decimal string or small number); anything else is 0.
const u64 = value => /^(0|[1-9]\d{0,19})$/.test(String(value)) ? BigInt(String(value)) : 0n;
const laterSeq = (a, b) => String(u64(a) >= u64(b) ? u64(a) : u64(b));
// Request timestamps come from the verified wire. Ordinary replay receipts
// require strictly newer requests: a request already handled is not shown
// again, and that needs an order, which a random number does not have. Which
// request an acceptance answers is not decided by time: the acceptance names
// the salt of the request it answers (text.js responseAnswers).
const requestTimeValid = value => (typeof value === 'string' || typeof value === 'number') && /^(0|[1-9]\d{0,19})$/.test(String(value));
const requestIsNewer = (at, prior) => requestTimeValid(at) && (prior === undefined || (requestTimeValid(prior) && u64(at) > u64(prior)));
const contactOf = fp => state.contacts.find(c => c.fp === fp);
// Someone this device sent a contact request to who has not answered yet
// (0.1.99, operator 2026-10-12: "kontak listemize eklese, pending olarak
// kalsa … chat şeyine bassak"; option 1, write before acceptance). Shown in
// Chats and open for writing with the salt offered in the request: the
// messages wait in our outbox and reach them once they accept (an outbox
// value lives 7 days, text.js OUTBOX_LIFETIME_SECONDS). If both sides end
// with different salts, the salt agreement settles on one (nc_salt.c
// nc_salt_choose) and undelivered messages are published again under it.
// Never a contact: the contact list, the request rules and the checks still
// see only state.contacts.
const pendingOf = fp => { const o = state.outgoing.find(x => x.fp === fp); return o && !contactOf(fp) ? { fp: o.fp, salt: o.salt || null, pending: true } : undefined; };
const chatPeerOf = fp => contactOf(fp) || pendingOf(fp);
// "You already sent this person a request." (text.js requestRefusal) does not
// apply to a pending request whose own entry was written with an older
// version: that one cannot be opened, so sending again is the way on (4.7).
const requestedNow = fp => state.outgoing.some(o => o.fp === fp) && !ownOldFormat.has(fp);
// The sentence about old-format requests (4.7): the extension window takes the
// worker's yes/no, which knows the declined list the window does not hold.
const oldFormatNow = () => remote ? remoteOldFormat : !!state && oldFormatShown(oldFormatWriters,
  fp => !!contactOf(fp) || state.outgoing.some(o => o.fp === fp) || isDeclined(state.declined, fp));
function takeSeq() { const seq = state.nextSeq; state.nextSeq = String(BigInt(seq) + 1n); return seq; }
// `undo` (optional): the caller's rollback of its own change, run by the
// store when this save fails, before the error reaches the caller
// (store.js save, design P7 rev 2.2 item 1).
async function persist(newMessages = [], undo) { await store.save(state, newMessages, [], [], [], { undo }); }
// Changed copies of stored messages (published / delivered flags): saved
// first, then put in place of the in-page ones (by local seq).
async function saveUpdated(updated) {
  if (!updated.length) return;
  // A payment card's verdict set in the page after this copy was taken
  // (saveVerdicts) is carried over, never dropped (0.1.96, W-06).
  const merged = updated.map(u => {
    const cur = messages.find(m => m.seq === u.seq);
    return cur?.verdict && !u.verdict ? { ...u, verdict: cur.verdict } : u;
  });
  await persist(merged);
  for (const u of merged) { const i = messages.findIndex(m => m.seq === u.seq); if (i >= 0) messages[i] = u; }
}

function addContactLocal(fp, salt) {
  let contact = contactOf(fp);
  if (!contact) { contact = { fp, salt: salt || null, listed: false }; state.contacts.push(contact); }
  else if (!contact.salt && salt) contact.salt = salt;
  unremoveContact(state, fp);
  state.outgoing = state.outgoing.filter(o => o.fp !== fp);
  state.declined = undecline(state.declined, fp);
  return contact;
}

// Each undo owns only this approval's mutations; a later unrelated save or
// a new session must not be rolled back when this save fails (P7 store undo).
function prepareContactApproval(fp, salt) {
  const target = state, before = contactOf(fp), beforeSalt = before?.salt;
  const outgoing = target.outgoing, declined = target.declined, wasRemoved = target.removed.includes(fp);
  const contact = addContactLocal(fp, salt), afterSalt = contact.salt;
  const nextOutgoing = target.outgoing, nextDeclined = target.declined;
  return () => {
    if (!before) { const i = target.contacts.indexOf(contact); if (i >= 0) target.contacts.splice(i, 1); }
    else if (target.contacts.includes(before) && before.salt === afterSalt) before.salt = beforeSalt;
    if (target.outgoing === nextOutgoing) target.outgoing = outgoing;
    if (target.declined === nextDeclined) target.declined = declined;
    // Restore only this approval's removed membership. Other peers' new
    // markers and a later explicit removal of this peer stay as they are.
    if (wasRemoved && !target.removed.includes(fp)) target.removed.push(fp);
  };
}

function setRequestClock(key, fp, at) {
  const map = requestRecovery[key], before = map[fp];
  if (at === undefined) delete map[fp]; else map[fp] = String(at);
  return () => {
    if (map[fp] !== (at === undefined ? undefined : String(at))) return;
    if (before === undefined) delete map[fp]; else map[fp] = before;
  };
}

// The own list on the network: add what it has and this device lacks. A
// salt this device already holds is kept (the agreement comes first, the
// list second — design §1.4 R3). A contact removed on this device is not
// added back (text.js mergeListedContacts).
async function mergeContactList(gen) {
  let list;
  try { list = await core.contactsGet(); }
  catch (error) {
    if (gen !== generation) return;
    contactListReadable = false;
    contactListReadNote = explain(error, 'The network contact list could not be read. Local contacts are kept; checking again automatically.');
    return;
  }
  if (gen !== generation) return;
  // EMPTY is readable, but first creation still uses firstRecordAllowed
  // below (W-04), including saved/reopened wallets. UNREADABLE never writes.
  contactListReadable = list.outcome === 'found' || list.outcome === 'empty';
  if (list.outcome === 'empty' && ownRecordEnded(state, 'list', nowSeconds())) {
    // The list reached its end time (plan 7.3: a record without a chain name
    // ends after 30 days): EMPTY is the expected answer, the network holds
    // none of the contacts any more, and they are offered to it again.
    for (const c of state.contacts) c.listed = false;
    contactListNeedsSave = true;
  }
  if (list.outcome !== 'found') {
    contactListReadNote = list.outcome === 'empty'
      ? 'The network returned an empty contact-list answer. Local contacts are kept; checking again automatically.'
      : 'The network contact list could not be read. Local contacts are kept; checking again automatically.';
    return;
  }
  // The first list this opening stored and no second node has returned yet: this node's word alone does not make it saved.
  if (secondMemory.unconfirmed.has('list')) {
    // what was stored is the measure, not what this node shows: an older list of its own does not end the wait
    const { seq, contacts } = secondMemory.unconfirmed.get('list'), least = u64(seq) > 0n ? seq : list.seq, given = contacts.length ? contacts : list.contacts;
    try {
      if (storeDue('list')) {
        syncOwn({ storeAgain: true });
        let again;
        try { again = await core.contactsAdd(given.map(c => ({ fp: c.fp, salt: c.salt || undefined })), { firstOk: false }); } finally { syncOwn(); }
        if (gen !== generation) return;
        logCheck(`Contact list: ${again.status === 'published' ? 'stored again, two other nodes did not find it' : `could not be stored again (${again.status}); tried again on the next check`}`, again.status !== 'published');
        if (again.status === 'published') secondMemory.unconfirmed.set('list', { seq: least, contacts, round: roundOf('list') });
      }
      if (!await confirmFirst(gen, 'list', reader => reader.contactsGet(), listIs(least, given))) return;
    } catch (error) {
      if (!(error instanceof Closed)) throw error;
      contactListReadable = false; contactListReadNote = error.message;
      return;
    }
  }
  const seen = markOwnRecordSeen(state, 'list', nowSeconds());
  // The end time of the list read is the remembered one (renewal, L10).
  const ended = rememberOwnEnd(state, 'list', list.end);
  const merged = mergeListedContacts(state, list.contacts, ownFp);
  // Contacts of this device that the list read lacks go to publishContacts.
  // A list written with the old method (round-3 Kyber) comes back valid but
  // with no contacts (`old_format`, connect/nc_core.h nc_contactlist_t): the
  // module never opens it, so every contact of this device lacks on it and is
  // offered, and the store writes the new format.
  const offered = offerMissingContacts(state, list.contacts);
  if (list.old_format === true && offered) logCheck('Contact list: the list on the network is in the old format and is not opened; the contacts of this device are stored again in the new format');
  if (merged || offered || seen || ended) contactListNeedsSave = true;
  if (contactListNeedsSave) { await persist(); if (gen !== generation) return; contactListNeedsSave = false; }
  contactListReadNote = '';
}

// Whether an answer is the own list: this version or a newer valid one (the core checked its signature), with every one of these
// contacts, and a salt for each that was given one.
const listIs = (seq, contacts) => answer => answer.outcome === 'found' && u64(answer.seq) >= u64(seq) &&
  contacts.every(c => { const there = answer.contacts.find(x => x.fp === c.fp); return !!there && (!c.salt || !!there.salt); });

// Contacts this device has that the network list may lack: merge-only add
// (core.contactsAdd). 'wait' is retried on the next check. The FIRST list is
// created only while this device has never seen the own list on the network,
// or after its remembered end has passed (W-04, text.js firstRecordAllowed).
// When less than 10 days remain of the list on the network, it is stored again
// with a new end (L10; core.ownSet renewList), also by a device that has no
// contact. EVERY contact of this device is given, not only the missing ones:
// the module reads the list again, and what it signs is the union with them,
// whatever version that read finds (plan 4.10 item 1).
async function publishContacts(gen) {
  if (!contactListReadable) return;
  const missing = state.contacts.filter(c => !c.listed);
  if (!missing.length && !ownRecordRenewalDue(state, 'list', nowSeconds())) return;
  const entries = [...state.contacts];
  syncOwn();
  const listed = entries.map(c => ({ fp: c.fp, salt: c.salt || undefined }));
  // The first call never creates. When it reads "empty" and the rule above allows a first list, two nodes of different owners
  // are asked (plan 6.8); only if both say that no list exists is it created, by a second call that carries the permission.
  let result = await core.contactsAdd(listed, { firstOk: false });
  if (gen !== generation) return;
  if (result.status === 'wait' && result.outcome === 'empty' && firstRecordAllowed(state, ownFp, 'list', nowSeconds())) {
    if (!await mayCreateFirst(gen, 'list', reader => reader.contactsGet())) return;
    secondMemory.unconfirmed.set('list', { seq: '0', contacts: listed, round: roundOf('list') });     // before the store, as for the profile
    result = await core.contactsAdd(listed, { firstOk: true });
    if (gen !== generation) return;
  }
  // A list that was created is called saved only when both nodes return it with every contact given (this version or a
  // newer valid one); until then it is not marked as seen and the contacts stay "not listed"
  if ((result.status === 'published' && result.created === true) || (['published', 'unchanged'].includes(result.status) && secondMemory.unconfirmed.has('list'))) {
    const seq = laterSeq(result.put?.seq, secondMemory.unconfirmed.get('list')?.seq);
    secondMemory.unconfirmed.set('list', { seq, contacts: listed, round: roundOf('list') });
    if (!await confirmFirst(gen, 'list', reader => reader.contactsGet(), listIs(seq, listed))) return;
  }
  if (result.status === 'published' || result.status === 'unchanged') {
    for (const c of entries) c.listed = true;
    markOwnRecordSeen(state, 'list', nowSeconds());
    if (result.status === 'published' && result.put?.outcome === 'stored') rememberOwnEnd(state, 'list', result.put.end);
    await persist();
  }
  const note = contactListStatusText(result.status, result.put);
  if (note && gen === generation) feedback.addStatus = note;
}

// A profile once per session — for a contact of a saved wallet from the
// kept row while it is younger than 7 days, as the app does
// (profile_manager.c:58-130, profile_cache.h:40): the core checks the kept
// row again (signature, fingerprint) before its keys are used. An older
// kept row is read again from the network and replaced; if the network
// cannot give it, the older row is used ("stale fallback"), unless the
// network row failed its checks (then the kept row is dropped, as the app
// deletes it). `keep`: a contact's profile (not a stranger's request) is
// kept for the next session.
const CHECK_FAILED = new Set(['bad_record', 'bad_signature']);
async function ensureProfile(fp, keep = false) {
  if (profiles.has(fp)) return true;
  const entry = state.profileCache[fp], row = kept.get(fp);
  const fromKept = async () => {
    try { profiles.set(fp, (await core.profileLoad(fp, row.record, entry.name)).profile); return true; }
    catch { return false; }
  };
  const usable = entry && row && row.id === entry.id;
  if (usable && profileFresh(entry, nowSeconds()) && await fromKept()) return true;
  const result = await core.profileGet(fp);
  if (result.outcome === 'found') {
    profiles.set(fp, result.profile);
    if (keep) await keepProfile(fp, result);
    return true;
  }
  if (result.outcome === 'unreadable' && CHECK_FAILED.has(result.why)) { await forgetProfile(fp); return false; }
  return usable ? fromKept() : false;
}

// Saved wallets only; a row too large for one stored record is not kept.
const PROFILE_KEEP_MAX = 60000;
async function keepProfile(fp, result) {
  if (!store?.persistent || typeof result.record !== 'string' || result.record.length > PROFILE_KEEP_MAX) return;
  const before = state.profileCache[fp];
  const id = before?.id || `p${takeSeq().padStart(20, '0')}`;
  const entry = { id, at: nowSeconds(), name: typeof result.profile.name === 'string' ? result.profile.name : '' };
  state.profileCache[fp] = entry;
  // not kept on a failure: read from the network next time (the store runs
  // the rollback before this call sees the error) — only this call's own
  // entry: a keep or forget of the same fp that ran during the save stands
  const undo = () => {
    if (state.profileCache[fp] === entry) {
      if (before) state.profileCache[fp] = before; else delete state.profileCache[fp];
    }
  };
  try {
    await store.save(state, [], [{ id, fp, record: result.record }], [], [], { undo });
    kept.set(fp, { id, record: result.record });
  } catch { /* rolled back by undo */ }
}
async function forgetProfile(fp) {
  if (!state.profileCache[fp]) return;
  delete state.profileCache[fp]; kept.delete(fp);
  try { await persist(); } catch { /* the entry is gone from this session */ }
}

// HF-4 chain names (design docs/plans/2026-10-02-onchain-names-design.md
// rev 4 §2 "Clients", R3/R6): the name an ID registered on the chain, from
// ONE node's committed state (dnac_name_of; decision
// 2026-10-02-onchain-names.md item 9). A found name of this ID or a contact
// is kept (state.chainNames — decision 2026-10-02-device-cache-only-when-saved:
// on the device only inside a saved wallet's encrypted history; an unsaved
// wallet's state lives in memory only) and, a name being permanent (item 4),
// does not expire: a contact's kept name is shown at once and not asked
// again; this wallet's own kept name is shown at once and asked again once
// per session (chain-names.js). An ID without a kept name is asked once per
// session by the sync round — a contact whose answered "no name" is kept
// (state.chainNoName, same saved-wallet-only rule, web 0.1.74) only once
// that answer is a day old — and a contact without a known name again when
// its conversation is opened (recheckChainNameOnOpen). An older node, a
// failed read or a module without names: nothing changes (a kept name stays)
// and nothing new is kept; a failed read does not count as asked, so a later
// round tries again. No ID is asked twice within CHAIN_LOOKUP_SPACING_MS
// (chainTried, in memory only).
// A name is PROVEN against a block of the chain before it is shown as a name (src/nodus/proven-names.js; plan section 9, row "Address
// to name"). That can take up to a minute, so the sync round does not wait for it: the names are asked in a round beside it
// (startNamesRound), and what a name changes (the screens, the groups, syncOwn) comes when that round ends, as after a later round.
// A name that is not proven and does not come from an entry node is no answer ("no name yet", asked again later); one only an entry
// node reports is shown marked "reported by one node", is not kept on the device and is asked again in the next session.
function keptChainName(fp) {
  const name = keptNameOf(state.chainNames[fp]);
  if (chainNames.has(fp) || !name) return;
  chainNames.set(fp, name);
  // kept by an earlier version, never proven: one node's word until this session proves it (ensureChainName asks again)
  if (!keptNameProven(state.chainNames[fp])) chainNameReported.add(fp);
}
// `keep`: this ID's or a contact's name (a stranger's request is not kept,
// as ensureProfile). `opened`: the user just opened this contact's
// conversation (chain-names.js chainLookupNeeded). @return true when
// state.chainNames changed (the caller saves once).
// `heard` (optional): called as soon as the NODE has answered, before the proof. Until the proof comes, an entry node's name for the own
// ID counts, marked "reported by one node"; it goes again when the proof does not bear it out.
async function ensureChainName(fp, keep = false, opened = false, heard = undefined) {
  keptChainName(fp);
  const own = fp === ownFp, gen = generation, at = Date.now();
  // A contact's answered "no name" kept less than a day ago (web 0.1.74,
  // state.chainNoName, chain-names.js chainNoNameFresh) counts as asked for
  // the sync round; `opened` still asks (chainLookupNeeded ignores `asked`
  // then). Contacts only: the own ID is asked once per session as before.
  const contact = !own && !!contactOf(fp);
  const noNameKept = contact && chainNoNameFresh(state.chainNoName[fp], nowSeconds());
  if (!nodusClient?.nameable || !chainLookupNeeded({ asked: chainAsked.has(fp) || noNameKept, known: !!chainNameOf(fp) && !(keptNameOf(state.chainNames[fp]) && !keptNameProven(state.chainNames[fp])), recheck: own, opened, lastTry: chainTried.get(fp), now: at })) return false;
  chainTried.set(fp, at);
  let found, early = false;
  const onAnswer = answer => {
    if (own && gen === generation && answer.found && answer.entry && !chainNameOf(fp)) { early = true; chainNames.set(fp, answer.name); chainNameReported.add(fp); }
    heard?.();
  };
  // The name is proven for this ID (src/nodus/proven-names.js); one that is not proven, and does not come from an entry node, is
  // no answer: it is shown as "no name yet" and asked again on a later round.
  try { found = await provenNameAnswer(nodusClient, fp, { onAnswer }); }
  catch {
    if (gen === generation && early) { chainNames.set(fp, ''); chainNameReported.delete(fp); syncOwn(); }
    if (gen === generation && !chainNames.has(fp)) chainNames.set(fp, '');
    return false;
  }
  if (gen !== generation) return false;
  chainAsked.add(fp);
  // A name only an entry node reports (no proof could be had): shown marked "reported by one node" this session, never written to
  // state.chainNames and never given the verified look; the ID counts as asked for this session, the next session asks again. A
  // PROVEN name kept on the device stays as it is. The raw name is usable for the logic (groups 'found', core.ownSet).
  if (found.found && found.reportedByOne) {
    if (!keptNameProven(state.chainNames[fp])) { chainNames.set(fp, found.name); chainNameReported.add(fp); }
    if (own) { ownNameConfirmed = false; syncOwn(); }
    return false;
  }
  chainNameReported.delete(fp);
  const now = nowSeconds();
  const after = chainNameAfterLookup(state.chainNames[fp], found, { keep, now });
  chainNames.set(fp, after.name);
  if (own) {
    ownNameConfirmed = !!after.name;
    syncOwn();                  // a name answered now lets the next records have "no end" (core.ownSet)
  }
  if (after.entry) state.chainNames[fp] = after.entry; else delete state.chainNames[fp];
  const none = chainNoNameAfterLookup(state.chainNoName[fp], found, { keep: keep && contact, now });
  if (none.at !== null) state.chainNoName[fp] = none.at; else delete state.chainNoName[fp];
  return after.changed || none.changed;
}
// Groups (decisions 2026-10-04-connect-groups.md items 17 + 18): only IDs
// with a confirmed chain name may be in a group. The groups engine reads the
// same names as the rest of Messages: 'found' = a name is known (kept in
// state.chainNames, or found this session — a name is permanent, so one is
// enough); 'none' = a lookup ANSWERED "no name" this session (chainAsked is
// set only by an answer); 'unknown' = no answer yet (never asked, or every
// lookup failed — a failed lookup does not move it).
function groupNameStatus(fp) {
  if (!state) return 'unknown';
  keptChainName(fp);
  if (chainNameOf(fp)) return 'found';
  return chainAsked.has(fp) ? 'none' : 'unknown';
}
// A lookup for the groups engine when no name is known: asked again even
// after an earlier "no name" (that answer is never final), but never twice
// for one ID within CHAIN_LOOKUP_SPACING_MS (ensureChainName, `opened`).
// A found name is kept (state.chainNames) for every ID a group asks about —
// a group member need not be a contact, and one confirmed name per identity
// is enough (decision 17) — so a group's history shows at the next local
// open without waiting for the network.
async function groupNameLookup(fp) {
  if (!isOpen()) return;
  const gen = generation;
  let moved;
  try { moved = await ensureChainName(fp, true, true); } catch { return; }
  if (moved && gen === generation && isOpen()) { try { await persist(); } catch { /* shown this session; the next save keeps it */ } }
}
// Opening a contact's conversation: a contact without a known chain name is
// asked again right then (it may have registered a name after this session
// first asked); a found name is shown at once and kept through the usual
// save. A kept name is not asked again (ensureChainName).
async function recheckChainNameOnOpen(fp) {
  if (!isOpen() || !contactOf(fp) || chainNameOf(fp)) return;
  const gen = generation;
  let moved;
  try { moved = await ensureChainName(fp, true, true); } catch { return; }
  if (gen !== generation || !isOpen() || !chainNameOf(fp)) return;
  if (moved) { try { await persist(); } catch { /* shown this session; the next save keeps it */ } }
  if (gen === generation && isOpen()) render();
}

// The names round (HF-4 chain names): this ID, the contacts, the sent requests and the received requests, asked together so that
// their proofs make one request (src/nodus/proven-names.js). At most one answered read per ID per session (a failed read is tried
// again on a later round, no sooner than CHAIN_LOOKUP_SPACING_MS), none for a contact whose name is kept, and none for a contact whose
// "no name" answer is kept and less than a day old (web 0.1.74, ensureChainName). It runs beside the sync round and is not waited
// for: one round at a time (a round that is still running makes this call do nothing). When it ends it saves and draws, only if a
// name or a mark moved and the page is still the same generation. The first round names its stage in the check's log when the
// round starts (stageBegin) and again when it ends with its own duration (stageEnd), so the lines say what happened.
const namesRounds = createNamesRounds();
function startNamesRound(gen, { first, stageBegin, stageEnd }) {
  if (namesRounds.busy) return;
  const ids = [...new Set([ownFp, ...state.contacts.map(c => c.fp), ...state.outgoing.map(o => o.fp), ...requests.map(r => r.sender)])];
  const shown = () => ids.map(fp => `${chainNameOf(fp)}|${chainNameReported.has(fp)}`).join(',');
  const before = shown(), at = stageBegin('names');
  namesRounds.start(async () => {
    const moved = await Promise.all(ids.map(async fp => {
      if (gen !== generation) return false;
      // First round: one line per ID, so a lookup that never ends is named.
      if (first) logCheck(contactStepLine(shortId(fp), 'name'));
      try { return await ensureChainName(fp, fp === ownFp || !!contactOf(fp)); } catch { return false; }
    }));
    if (gen !== generation) return;
    if (moved.some(Boolean)) { try { await persist(); } catch { /* shown this session; the next save keeps it */ } }
    if (gen !== generation) return;
    stageEnd('names', at);
    if (isOpen() && (moved.some(Boolean) || shown() !== before)) { fillOwnAvatar(); fillNameLine(); render(); }
  });
}

// ── sync ───────────────────────────────────────────────────────────────
// While the client connects again (nodusLeaving) no round starts: every read would fail; the next one starts with nodusReady.
const connectionAway = () => nodusClient?.state !== undefined && nodusClient.state !== 'ready';
async function sync() {
  if (syncing || !isOpen() || !netStarted || connectionAway()) return;
  syncing = true;
  const gen = generation;
  // Progress (web 0.1.71): the first round names each step before the
  // contacts in the status line and logs its start and duration; every
  // round counts its contacts in the status line and logs one line per
  // contact (session log, memory only). A later round leaves the status
  // line as it was until its contacts are checked, so it does not flicker
  // every 30 seconds. Nothing here changes what is called or in what order.
  const round = ++checkRound, first = !online, roundAt = Date.now();
  const stageBegin = name => {
    if (!first) return 0;
    feedback.sync = updatingStageText(name);
    logCheck(stageStartLine(round, name));
    return Date.now();
  };
  const stageEnd = (name, at) => { if (first && gen === generation) logCheck(stageLine(round, name, Date.now() - at)); };
  try {
    // The first round of the network phase (goOnline): the own account,
    // then the own contact list; only then may anything be sent.
    if (!online) {
      const accountAt = stageBegin('account');
      if (!await checkOwnAccount(gen) || gen !== generation) return;
      stageEnd('account', accountAt);
    }
    // Retry failed/empty own-list reads on the existing polling/manual
    // sync path. A successful read only merges; it never removes locals.
    const listAt = stageBegin('contacts');
    await mergeContactList(gen);
    if (gen !== generation) return;
    stageEnd('contacts', listAt);
    if (!online) { online = true; render(); }
    const requestsAt = stageBegin('requests');
    await syncRequests(gen);
    if (gen !== generation) return;
    await checkOwnFormats(gen);
    if (gen !== generation) return;
    stageEnd('requests', requestsAt);
    const publishAt = stageBegin('publish');
    // a first list that could not be created or confirmed is tried again next round; it does not keep the messages from coming
    try { await publishContacts(gen); }
    catch (error) { if (!(error instanceof Closed)) throw error; if (gen === generation) feedback.addStatus = error.message; logCheck(`Contact list: ${error.message}`, true); }
    if (gen !== generation) return;
    stageEnd('publish', publishAt);
    // Chain names (HF-4) of this ID, the contacts and the request screens: asked in a names round that runs BESIDE this one
    // (startNamesRound). A name is proven against a block, which can take up to a minute, so the message check does not stand
    // behind it. What a name changes (the screens, the groups, syncOwn) comes when the names round ends, as after a later round.
    startNamesRound(gen, { first, stageBegin, stageEnd });
    // Smart sync, per contact (web 0.1.72, text.js contactDays): a contact
    // never checked, or last checked over 3 days ago, reads the 8 day
    // buckets; every other contact the 3 recent ones. The check time of
    // each contact whose buckets were all read is kept (state.dmSync) —
    // saved only when it moved by an hour or more, so a 30-second check
    // does not rewrite the state every time.
    const startedAt = nowSeconds(), today = core.dayToday();
    // One contact's failure is kept in that contact's Details line
    // (diags) and the check goes on with the next contact: a failure must
    // not leave every contact after it in the list unchecked, round after
    // round. A close / reset meanwhile still ends the check.
    // `deferred` (web 0.1.119): contacts whose check met a busy node
    // (isNodusBusy) — not a failure: no "could not be checked" note, their
    // sync mark does not move, and the next round checks them again.
    let syncMoved = false, failed = 0, deferred = 0, storageFailure, arrivedTotal = 0;
    // Check order (web 0.1.111, text.js checkOrder): the contacts we last
    // wrote with first, by the message's time; then everyone else in list
    // order — a copy; state.contacts keeps its order.
    const contacts = checkOrder(state.contacts, messages);
    const daysOf = new Map(contacts.map(c => [c.fp, contactDays(c.fp, state.dmSync, startedAt, today)]));
    const full = contacts.filter(c => contactNeedsFullSync(c.fp, state.dmSync, startedAt)).length;
    logCheck(roundStartLine(round, { first, contacts: contacts.length, full, recent: contacts.length - full }));
    // Groups of contacts (web 0.1.74): up to CHECK_GROUP_MAX contacts, in
    // the check order. First, per contact and one at a time as before, the
    // profile and the salt (startContactCheck — a salt write stays in the
    // call that read it, design §6.4 F4); then ONE call reads the ACK and
    // the day buckets of every contact of the group that has a profile and
    // a salt (core.contactReads: the same strict read per key, the requests
    // pipelined in the module, 4 in flight at once — one call per contact
    // and step cost a round trip each, ~4.5 s per contact on the operator's
    // phone, 2026-10-07); then each contact's answers are handled in order
    // exactly as before (finishContactCheck: delivery marks, publish,
    // messages stored, ACK publish). A failure in a contact's own steps
    // stays that contact's; a failed group call fails each contact it read.
    for (let start = 0; start < contacts.length; start += CHECK_GROUP_MAX) {
      if (gen !== generation) return;
      feedback.sync = checkingContactsText(start + 1, contacts.length, displayName(contacts[start].fp));
      const group = [];
      for (let index = start; index < Math.min(start + CHECK_GROUP_MAX, contacts.length); index++) {
        if (gen !== generation) return;
        const contact = contacts[index];
        // Removed by the user while this check ran: not checked any more.
        if (!contactOf(contact.fp)) continue;
        const entry = { contact, index, id: shortId(contact.fp), at: Date.now(), before: incomingCount(contact.fp), days: daysOf.get(contact.fp) };
        logCheck(contactStartLine(entry.id));
        try { entry.ready = await startContactCheck(entry, gen); }
        catch (error) { entry.error = error; }
        if (gen !== generation) return;
        group.push(entry);
      }
      const reading = group.filter(e => e.ready === true && e.error === undefined);
      if (reading.length) {
        for (const e of reading) {
          // Delivery (NC-RT2 A, text.js markDelivered): which own messages
          // were published is taken BEFORE the ACK read is issued; a publish
          // finishing meanwhile (send()) does not count for this read.
          e.salt = e.contact.salt;
          e.publishedBefore = publishedSeqs(messages, e.contact.fp);
          logCheck(contactStepLine(e.id, 'reads', reading.length));
        }
        // Each bucket is passed the hash of the same bucket this session
        // already stored (blobs): an unchanged bucket is not decoded again
        // (the app's blob cache, dht_dm_outbox.c:30-80). blobs changes only
        // in finishContactCheck, and only for that contact's own keys, so
        // taking every skip hash here reads what a call per contact read.
        let answer;
        try {
          answer = await core.contactReads(reading.map(e => ({
            fp: e.contact.fp, salt: e.salt,
            days: e.days.map(day => ({ day, skipBlob: blobs.get(`${e.contact.fp}|${day}`)?.blob || '' }))
          })));
        } catch (error) { for (const e of reading) e.error = error; }
        if (gen !== generation) return;
        if (answer) reading.forEach((e, i) => { const r = answer.contacts[i]; if (r.error !== undefined) e.error = new Error(r.error); else e.reads = r; });
        // A contact whose keys fell out of the module's 64-entry cache
        // (withPeer, BUGS W-10): its profile is read again and its buckets
        // are read once more in one call; the snapshot above still holds.
        const again = [];
        for (const e of reading) {
          if (gen !== generation) return;
          if (e.error === undefined || !needsProfile(e.error) || !await reloadProfile(e.contact.fp)) continue;
          e.error = undefined; again.push(e);
        }
        if (gen !== generation) return;
        if (again.length) {
          try {
            const retry = await core.contactReads(again.map(e => ({
              fp: e.contact.fp, salt: e.salt,
              days: e.days.map(day => ({ day, skipBlob: blobs.get(`${e.contact.fp}|${day}`)?.blob || '' }))
            })));
            again.forEach((e, i) => { const r = retry.contacts[i]; if (r.error !== undefined) e.error = new Error(r.error); else e.reads = r; });
          } catch (error) { for (const e of again) e.error = error; }
          if (gen !== generation) return;
        }
      }
      for (const e of group) {
        if (gen !== generation) return;
        const { contact, id, days } = e;
        // Removed by the user while its group was read: not handled.
        if (!contactOf(contact.fp)) continue;
        feedback.sync = checkingContactsText(e.index + 1, contacts.length, displayName(contact.fp));
        let complete;
        try {
          if (e.error !== undefined) throw e.error;
          // No profile, or no salt: nothing was read (diag says which).
          complete = e.reads ? await finishContactCheck(e, gen) : false;
        } catch (error) {
          if (gen !== generation) return;
          if (isNodusBusy(error)) {
            deferred++;
            arrivedTotal += incomingCount(contact.fp) - e.before;
            logCheck(`A contact (${shortId(contact.fp)}) was not checked: the network is busy; it is checked again on the next round`);
            continue;
          }
          failed++;
          if (error instanceof StorageError) storageFailure = error;
          const diag = diags.get(contact.fp);
          if (diag) diag.error = errorText(error);
          logFailure(`A contact (${shortId(contact.fp)}) could not be checked`, error);
          const got = incomingCount(contact.fp) - e.before;
          arrivedTotal += got;
          logCheck(contactLine(id, { ms: Date.now() - e.at, fresh: got, diag, days: days.length, failed: true }), true);
          continue;
        }
        if (gen === generation) {
          const got = incomingCount(contact.fp) - e.before;
          arrivedTotal += got;
          logCheck(contactLine(id, { ms: Date.now() - e.at, fresh: got, diag: diags.get(contact.fp), days: days.length }));
        }
        if (complete && gen === generation && contactOf(contact.fp)) {
          const last = state.dmSync[contact.fp];
          if (!last || BigInt(startedAt) - BigInt(last) >= 3600n) syncMoved = true;
          state.dmSync[contact.fp] = startedAt;
        }
      }
    }
    if (syncMoved && gen === generation) await persist();
    // Groups (package G3), after the 1:1 contacts — whose check delivered
    // their invites, accepts, welcomes and leaves: one group at a time, each
    // step awaited (design §6.4 F7); a group's failure is its own note.
    let groupsFailed = 0;
    if (gen === generation && groups) {
      try { groupsFailed = await groups.syncAll(() => gen === generation); }
      catch (error) { if (error instanceof StorageError) storageFailure = error; groupsFailed++; }
      if (gen !== generation) return;
    }
    // Names for the request screens: the profiles of the people we asked
    // and of those asking us (read once per session — ensureProfile caches;
    // a name shows only after nc_name_verify proved it).
    for (const fp of new Set([...state.outgoing.map(o => o.fp), ...requests.map(r => r.sender)])) {
      if (gen !== generation) return;
      await ensureProfile(fp);
    }
    // Messages written to someone who has not accepted yet (0.1.99,
    // pendingOf) whose publish did not go through are published again here:
    // they are not in the contact checks above.
    for (const peer of state.outgoing.map(o => pendingOf(o.fp)).filter(p => p && unpublished.has(p.fp))) {
      if (gen !== generation) return;
      try { await publishOutbox(peer, gen); } catch (error) { logFailure(`Messages to ${shortId(peer.fp)} (request not accepted yet) were not published`, error); }
    }
    if (gen === generation) { fillOwnAvatar(); fillNameLine(); }
    if (gen === generation) {
      const notChecked = (failed ? ` ${failed} contact${failed === 1 ? '' : 's'} could not be checked (see Details in the conversation).` : '') +
        (groupsFailed ? ` ${groupsFailed} group${groupsFailed === 1 ? '' : 's'} could not be checked.` : '') +
        (deferred ? ` The network was busy: ${deferred} contact${deferred === 1 ? ' is' : 's are'} checked again on the next round.` : '');
      feedback.sync = storageFailure
        ? `${storageFailure.message}${notChecked}`
        : `Last checked ${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}. New messages are checked every 30 seconds.${notChecked}`;
      if (contactListReadNote) feedback.sync += ` ${contactListReadNote}`;
      logCheck(roundDoneLine(round, { ms: Date.now() - roundAt, fresh: arrivedTotal, failed }));
      // What arrived while away is in by now (web 0.1.122): from here on a
      // growing unread total is a new message (the host's chime, alert.js).
      caughtUp = true;
      render();
      // Payment cards not settled yet (web 0.1.90): this device's history.
      void checkTransfers(gen);
    }
  } catch (error) {
    // A busy node (web 0.1.119) is not a failure: this round stops, the
    // next one (every 30 seconds) asks again.
    if (gen !== generation) return;
    if (isNodusBusy(error)) {
      logFailure('The message check met a busy network; checking again automatically', error);
      feedback.sync = 'The network is busy right now. Checking again automatically.';
    } else feedback.sync = explain(error, 'The network could not be reached. Checking again automatically.');
  } finally {
    if (gen === generation) {
      syncing = false;
      if (leaveDue) { leaveDue = false; secondNodes(gen).leave(); }
    }
  }
}

// What this step changed on screen (an outgoing request completed, or the
// incoming list differs) is drawn at once (web 0.1.83): the round's own
// render() comes only after every contact's message check, up to a minute
// later, and until then an accepted request stayed under "Sent by you".
async function syncRequests(gen) {
  // One STEP of the box, from where the last check stopped (open-scan.js).
  let result;
  try { result = await core.requestsFetch({ after: requestScans.after(REQUEST_SCAN) }); }
  catch (error) {
    // The box was not read: what an earlier check found ("No new requests.")
    // does not stand for this one.
    if (gen === generation && requestsRead !== 'unread') { requestsRead = 'unread'; render(); }
    throw error;
  }
  if (gen !== generation) return;
  const scan = requestScans.step(REQUEST_SCAN, {
    next: typeof result.next === 'string' ? result.next : null,
    items: result.requests || [],
    readable: result.outcome !== 'unreadable'
  });
  // The writers of old-format entries go through a scan of their own, stepped
  // with the same cursor, so they are held across the steps of a box read in
  // several (open-scan.js).
  const oldScan = oldFormatScans.step(REQUEST_SCAN, {
    next: typeof result.next === 'string' ? result.next : null,
    items: result.oldFormat || [],
    readable: result.outcome !== 'unreadable'
  });
  oldFormatWriters = oldScan.complete ? oldScan.items : [...new Set([...oldFormatWriters, ...(result.oldFormat || [])])];
  // Declines older than 7 days are forgotten (saved with the next change).
  state.declined = declinedNow(state.declined, nowSeconds());
  const pending = new Set(state.outgoing.map(o => o.fp));
  const latest = new Map();
  // The salt is part of what is on screen: a request replaced in the same
  // second is another request, and its button must answer it (accept).
  const shownBefore = requestsRead + requests.map(r => `${r.sender}|${r.timestamp}|${r.salt}`).join();
  let completed = false;
  // A box that could not be read, or not to its end, is not an empty one: the
  // requests known here stay (until they expire), with those of the pages read.
  // Once a scan reaches the end of the box, the list is what the WHOLE scan
  // found (every step's requests). A request withdrawn before its step was read
  // is gone then; one withdrawn after it goes with the next scan.
  const unread = !scan.complete, nowSec = BigInt(nowSeconds());
  const known = unread ? requests.filter(r => !requestTimeValid(r.expiry) || u64(r.expiry) > nowSec) : [];
  // The items of earlier steps may have expired meanwhile: they get the filter
  // `known` gets; the last step's own items are unchanged.
  const last = new Set(result.requests || []);
  const found = unread ? (result.requests || [])
    : scan.items.filter(r => last.has(r) || !requestTimeValid(r?.expiry) || u64(r.expiry) > nowSec);
  for (const request of [...known, ...found]) {
    if (!request || !HEX128.test(request.sender) || request.sender === ownFp) continue;
    if (!requestIsNewer(request.timestamp, undefined)) continue;
    const response = request.acceptance === true && request.message === CONTACT_ACCEPTED_MSG;
    if (acceptanceMayAutoApprove(request, pending)) {
      const mine = state.outgoing.find(o => o.fp === request.sender);
      // A response to an earlier outgoing request must not complete a new
      // pending request: only the acceptance that names the salt of the
      // pending request does (text.js responseAnswers). One that answers
      // another request, or has no salt to compare, completes nothing and is
      // not shown while a request of ours is pending.
      if (mine && responseAnswers(mine, request)) completed = await completeOutgoing(request, gen) || completed;
      if (gen !== generation) return;
      continue;
    }
    // Without a pending outgoing request (e.g. after an unsaved session
    // ends), show the acceptance for explicit consent, as the app does.
    // HIGH-7 forbids auto-approval here, not the normal Accept / Decline flow.
    if ((response && contactOf(request.sender)) || isDeclined(state.declined, request.sender)) continue;
    const sent = !!sentOf(request);
    if (!response && !requestIsNewer(request.timestamp, requestRecovery.handledRequests[request.sender]) && !(accepting.has(request.sender) && sent)) continue;
    // A person has one entry in the box, and what was read last stands later in
    // this list: of two in the same second the later one has replaced the other.
    const seen = latest.get(request.sender);
    if (!seen || u64(request.timestamp) >= u64(seen.timestamp)) latest.set(request.sender, {
      ...request,
      retry: !response && (String(requestRecovery.acceptingRequests[request.sender]) === String(request.timestamp) || sent),
      saveOnly: !response && sent
    });
  }
  requests = [...latest.values()];
  requestsRead = unread ? 'unread' : 'read';
  if (gen === generation && (completed || requestsRead + requests.map(r => `${r.sender}|${r.timestamp}|${r.salt}`).join() !== shownBefore)) render();
}

// The acceptance we have sent for this request, still waiting to be saved
// (acceptanceSent): the same request means the same time and the same offered
// salt, so a second request of that second is not taken for it.
function sentOf(request) {
  const sent = acceptanceSent.get(request.sender);
  return sent && String(sent.timestamp) === String(request.timestamp) && sent.answers === (request.salt ?? null) ? sent : undefined;
}

// They accepted our request: use their established salt before our pending
// offer, preserving any existing local contact salt. Never send another ACK.
async function completeOutgoing(request, gen) {
  if (accepting.has(request.sender)) return false;
  const token = {};
  accepting.set(request.sender, token);
  try {
    const mine = state.outgoing.find(o => o.fp === request.sender);
    if (!mine || !responseAnswers(mine, request)) return false;
    const undo = prepareContactApproval(request.sender, acceptedSalt(mine, request));
    invalidateContactSalt(request.sender);
    await persist([], undo);
    if (gen !== generation) return false;
    if (!state.outgoing.some(o => o.fp === request.sender)) {
      try { await core.requestCancel(request.sender); } catch { /* the request expires on its own */ }
    }
    return gen === generation;
  } finally { if (accepting.get(request.sender) === token) accepting.delete(request.sender); }
}

// Which of our pending requests were written with an older version of Nodus
// Connect (plan 4.7)? The saved pending entry has no mark for its format, so
// the module reads the own entry in the other person's box once per session
// for each pending request (the same read a withdrawal makes). A read that
// does not end with an answer shows nothing and is asked again next round.
async function checkOwnFormats(gen) {
  let changed = false;
  for (const asked of [...state.outgoing]) {
    if (gen !== generation) return;
    if (ownFormatAsked.has(asked.fp)) continue;
    let own;
    try { own = await core.requestOwn(asked.fp); }
    catch (error) { if (gen === generation && !isNodusBusy(error)) logFailure(`The format of a pending request (${shortId(asked.fp)}) could not be read`, error); continue; }
    if (gen !== generation) return;
    if (own.outcome === 'unreadable' || !['new', 'old', 'none'].includes(own.format)) continue;
    // The pending request may have been replaced (sent again) or removed
    // while the read ran: the answer is about the entry that was asked.
    const now = state.outgoing.find(o => o.fp === asked.fp);
    if (!now || now.salt !== asked.salt) continue;
    ownFormatAsked.add(asked.fp);
    if (own.format === 'old') { ownOldFormat.add(asked.fp); changed = true; }
  }
  if (changed && gen === generation) render();
}

function invalidateContactSalt(fp) {
  saltChecked.delete(fp);
  unpublished.add(fp);
  for (const key of [...blobs.keys()]) if (key.startsWith(`${fp}|`)) blobs.delete(key);
  delete state.dmSync[fp];
}

// A contact's message check, in two halves around its group's one read
// call (sync above, web 0.1.74). Each step's result is written to this
// contact's diagnostics record (diag.js) as it comes; an exception is added
// by sync(). One session log line before each network step (web 0.1.71):
// a check that never ends leaves its last step as the last line of the log.
//
// First half: the profile, then the salt (read, reconcile and the gated
// write in ONE core call, design §6.4 F4). True when the contact has a
// verified profile and a salt — its ACK and day buckets are then read in
// its group's call (core.contactReads). `entry`: the contact's record in
// its group (sync); its diagnostics record is kept there too.
async function startContactCheck(entry, gen) {
  const contact = entry.contact, fp = contact.fp;
  const previous = diags.get(fp), diag = newDiag(Date.now());
  diags.set(fp, diag);
  entry.diag = diag;
  const id = shortId(fp), step = name => logCheck(contactStepLine(id, name));
  step('profile');
  const profileOk = await ensureProfile(fp, true);
  if (gen !== generation) return false;
  diag.profile = profileOk ? 'ok' : 'failed';
  if (!profileOk) return false;
  if (!saltChecked.has(fp)) {
    step('salt');
    const result = await withPeer(fp, () => core.saltReconcile(fp, contact.salt || null));
    if (gen !== generation) return false;
    const changed = !!result.salt && result.salt !== contact.salt;
    diag.salt = diagSalt({ result, changed: result.status !== 'wait' && changed });
    if (result.status !== 'wait') {
      saltChecked.add(fp);
      if (changed) { contact.salt = result.salt; await persist(); unpublished.add(fp); }
    }
  // Reconciled earlier this session (also after a 'failed' status, which
  // is not retried): the status of that step is carried forward, so a
  // failed step is not shown as "salt ok".
  } else diag.salt = previous?.salt ?? diagSalt({ earlier: true });
  if (!contact.salt) { diag.noSalt = true; return false; }
  return true;
}

// Second half: the answers of the group's read call for this contact
// (`reads`: { ack, days } — what core.ackGet and core.outboxFetchDays
// answer for the same arguments), handled exactly as when each was its own
// call: delivery marks from the ACK, the pending publish, the day buckets'
// messages stored, the ACK publish. `salt` / `publishedBefore` / `days`
// were taken before the read call was issued (sync). True when every
// bucket of `days` was read (the contact's check time may move, sync).
async function finishContactCheck({ contact, id, salt, days, publishedBefore, reads, diag }, gen) {
  const fp = contact.fp;
  const step = name => logCheck(contactStepLine(id, name));
  const ack = reads.ack;
  const ackValue = ack.outcome === 'found' && ack.ack_ts !== undefined && ack.ack_ts !== null ? String(ack.ack_ts) : null;
  if (ackValue !== null && /^(0|[1-9]\d{0,19})$/.test(ackValue)) {
    const delivered = markDelivered(messages, fp, ackValue, publishedBefore, nowSeconds());
    if (delivered.length || state.acks[fp] !== ackValue) {
      state.acks[fp] = ackValue;           // the last ACK value read
      await saveUpdated(delivered);
      if (!delivered.length) await persist();
      if (gen !== generation) return;
    }
  }

  if (unpublished.has(fp)) {
    step('publish');
    // A person without an ML-KEM key gets nothing, on every round: that must
    // not hold back what they wrote, which was read already.
    try { await publishOutbox(contact, gen); }
    catch (error) { if (!isNoKeyError(error)) throw error; logFailure(`Messages to ${shortId(fp)} were not sent`, error); }
  }
  if (gen !== generation) return;

  // An unchanged bucket (the skip hash passed by sync) was not decoded
  // again (the app's blob cache, dht_dm_outbox.c:30-80): its non-text
  // count is reused. A hash is remembered only after the bucket's messages
  // were stored, and never for a bucket with a message that did not verify
  // (it stays counted in `dropped` and keeps the ACK back). The answers come
  // in the order of `days` (the group's read call, as core.outboxFetchDays
  // before it, web 0.1.73) and are handled exactly as one call per day was.
  const arrived = [], seen = []; let lost = 0, other = 0, complete = true;
  const results = reads.days;
  for (let i = 0; i < days.length; i++) {
    const day = days[i], result = results[i];
    const key = `${fp}|${day}`, before = blobs.get(key);
    diag.days.push(diagDay(day, result));
    if (result.outcome === 'unreadable') complete = false;
    if (result.unchanged && before) { other += before.other; continue; }
    const dayLost = Number(result.dropped || 0), dayOther = Number(result.other || 0);
    lost += dayLost;
    other += dayOther;
    if (result.outcome === 'found' && typeof result.blob === 'string' && !dayLost) seen.push([key, { blob: result.blob, other: dayOther }]);
    else blobs.delete(key);
    for (const m of result.messages || []) {
      const k = receivedKey(fp, m);
      if (received.has(k)) continue;
      received.add(k);
      const rec = { fp, dir: 'in', text: String(m.text), senderTs: String(m.senderTs), remoteSeq: String(m.seq), at: Date.now() };
      if (m.kind === 'reaction' || m.kind === 'delete' || m.kind === 'transfer') rec.kind = m.kind;     // web 0.1.89 / 0.1.90
      arrived.push(rec);
    }
  }
  if (lost) dropped.set(fp, lost);
  if (other) others.set(fp, other); else others.delete(fp);
  // Group invites / accepts / welcomes / leaves (package G3): handed to the
  // groups module with `fp` — the AUTHENTICATED 1:1 sender (the outbox read
  // checks the message's author is this contact) — and kept as 1:1 records
  // flagged `control` (so they are deduplicated and acknowledged like any
  // message) that the chat never shows. The group's own state is saved
  // first: if that fails nothing of this check is kept and it runs again.
  for (const m of arrived) {
    if (!controlType(m.text)) continue;
    m.control = true;
    try { if (groups) await groups.onDirect(fp, m.text); }
    catch (error) { for (const x of arrived) received.delete(receivedKey(fp, { seq: x.remoteSeq, senderTs: x.senderTs, text: x.text })); throw error; }
    if (gen !== generation) return false;
  }
  if (arrived.length) {
    for (const m of arrived) m.seq = takeSeq();
    try { await persist(arrived); }
    catch (error) { for (const m of arrived) received.delete(receivedKey(fp, { seq: m.remoteSeq, senderTs: m.senderTs, text: m.text })); throw error; }
    if (gen !== generation) return false;
    messages.push(...arrived);
    notifyVaultHost();
  }
  for (const [key, value] of seen) blobs.set(key, value);
  // G11 + NC-RT2 A: ACK only what is durably stored (the save above resolved
  // on the transaction's oncomplete), with the NEWEST stored sender
  // timestamp of this contact as the value (never this device's clock), not
  // at all when a message of this check could not be verified (it would be
  // covered without being stored), and not again unless something newer was
  // stored than the value last published (state.ackSent, kept across
  // sessions). An unsaved wallet keeps nothing, so it never ACKs: the sender
  // keeps the messages for next time. Items that are not text (`other`) are
  // not stored and never raise the value. Nor when a day bucket could not be
  // read (0.1.100, BUGS W-11, Kurultay #17): the value would cover older
  // messages that bucket may hold; the next check reads the 8 buckets again
  // (`complete` keeps dmSync back) and the ACK follows then (text.js ackAllowed).
  if (ackAllowed({ persistent: store.persistent, complete, lost })) {
    const value = ackToSend(messages, fp, state.ackSent[fp]);
    if (value) {
      step('ack publish');
      await core.ackPublish(fp, salt, value);
      if (gen !== generation) return false;
      state.ackSent[fp] = value;
      await persist();
    }
  }
  // Stricter than the app, which moves the check time even when a bucket
  // read failed: a contact counts as checked only when no bucket was
  // unreadable, so a failed read leads to the 8-bucket check, not a gap.
  return complete;
}

// The unsaved-wallet note of the conversation and of the profile page.
function showUnsavedNote(shown, viewOnly) {
  ui.memoryNote.textContent = ui.unsavedText.textContent = unsavedNoteText(viewOnly);
  ui.memoryNote.hidden = ui.unsavedNote.hidden = !shown;
}

// A module call that needs a contact's verified keys (W-10, 0.1.100): the
// module keeps at most 64 (connect/nc_wasm.c NC_PEERS_MAX) and overwrites the
// oldest when full, while `profiles` here still has the contact, so
// ensureProfile does not load it again and the call answers "Load this
// contact's profile first." — then the profile is read again (its keys go
// back into the module) and the call is tried once more, as the groups do
// (groups/engine.js withPeers). The same when the profile held here has no
// ML-KEM key: the person may have published one since it was read.
async function withPeer(fp, run) {
  try { return await run(); }
  catch (error) {
    if (!(needsProfile(error) || isNoKeyError(error)) || !await reloadProfile(fp)) throw error;
    return run();
  }
}

// Publishes the whole pending set; after the PUT succeeded, the messages in
// it are flagged `published` (saved) — only those can later count as
// delivered (text.js markDelivered).
async function publishOutbox(contact, gen) {
  const set = pendingOutbox(messages, contact.fp, nowSeconds());
  if (!set.length) { unpublished.delete(contact.fp); return; }
  if (!contact.salt || !await ensureProfile(contact.fp, true) || gen !== generation) return;
  await withPeer(contact.fp, () => core.outboxPublish(contact.fp, contact.salt, set));
  if (gen !== generation) return;
  unpublished.delete(contact.fp);
  await saveUpdated(markPublished(messages, contact.fp, set));
}

// A 1:1 record that carries a group control message (flagged when it was
// kept; the text test also covers a record kept before the flag existed):
// published, acknowledged and deduplicated like any message, never shown.
// Web 0.1.89: a reaction, a delete notice (the app's own forms, actions.js)
// and a "hidden on this device" mark are records of their own `kind`,
// applied to the message they name and never drawn as a bubble.
// A payment card (`kind: 'transfer'`, 0.1.90) IS drawn: as a card whose
// verdict comes from this device's own history (transferCard).
// A transfer record whose text is not a card, or a "nodus" card this page
// cannot check, is not drawn (design §4; verifier 2026-10-12 C5).
const hiddenCard = m => { const c = parseTransfer(m.text); return !c || (c.chain === 'nodus' && !validNodusCard(c)); };
const isControl = m => m.control === true || (m.kind !== undefined && m.kind !== 'chat' && m.kind !== 'transfer') ||
  (m.kind === 'transfer' && hiddenCard(m)) || !!controlType(m.text);
// Stored incoming chat messages of one contact (group control records not
// counted): the difference across a contact's check is its "new" count in
// the session log (sync). Own messages sent meanwhile are not counted.
const incomingCount = fp => messages.reduce((n, m) => (m.fp === fp && m.dir === 'in' && !isControl(m) ? n + 1 : n), 0);

// ── read marks (UI only, this session; nothing is stored) ──────────────
function newestSeq(fp) {
  let newest = -1n;
  for (const m of messages) if (m.fp === fp && BigInt(m.seq) > newest) newest = BigInt(m.seq);
  return newest;
}
function markRead(fp) { const seq = newestSeq(fp); if (remote && lastRead.get(fp) !== seq) void requestView('markRead', { fp }); lastRead.set(fp, seq); }
// The page is not being seen (another browser tab, a minimised window, a
// phone's screen off): the open conversation is not marked read (render).
function pageHidden() { return !visible || (typeof document !== 'undefined' && document.hidden === true); }
function unreadCount(fp) {
  const seen = lastRead.get(fp) ?? -1n;
  return messages.filter(m => m.fp === fp && m.dir === 'in' && !isControl(m) && BigInt(m.seq) > seen).length;
}
// The unread total: contacts' unread messages plus the groups' unread. Used by render() and, through unread(), by the
// extension worker, which has no page and therefore never reaches the sum in render().
function unreadTotal() {
  if (!isOpen()) return 0;
  return state.contacts.reduce((sum, c) => sum + unreadCount(c.fp), 0) + (groups?.list() ?? []).reduce((sum, g) => sum + g.unread, 0);
}
// The newest chat record of a contact that is not hidden on this device;
// `gone` when its sender deleted it (web 0.1.89, actions.js deletions).
function lastMessage(fp) {
  const conv = messages.filter(m => m.fp === fp);
  const { deleted, hidden } = deletions(conv, ownFp, hashOf);
  let last;
  for (const m of conv) if (!isControl(m) && !hidden.has(hashOf(m)) && (!last || compareLocal(m, last) > 0)) last = m;
  return last && deleted.has(hashOf(last)) ? { ...last, gone: true } : last;
}

// ── view: building blocks ──────────────────────────────────────────────
function setAttrs(node, attrs) { for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value); return node; }
function input(tag, attrs) { return setAttrs(document.createElement(tag), attrs); }
function field(id, labelText, control) { return [setAttrs(el('label', { text: labelText }), { for: id }), control]; }
function statusLine(className = 'hint') { return setAttrs(el('p', { className }), { role: 'status', 'aria-live': 'polite' }); }

// Avatar colour classes are a pure function of the ID, so the same contact
// keeps its colour; a claimed name is never used (it is unverified, G9).
// A registered PROFILE name the core verified (nc_name_verify:
// "<name>:lookup" written by this identity points back to it — design
// §1.9 G9), else ''. It is the title of a contact without a chain name
// (text.js contactNames; decision 2026-10-03-connect-name-display.md).
function profileName(fp) {
  const name = profiles.get(fp)?.name;
  return typeof name === 'string' ? name : '';
}
// The chain name of `fp` this session ('' = none or not known).
function chainNameOf(fp) {
  const name = chainNames.get(fp);
  return typeof name === 'string' ? name : '';
}
// A name only an entry node reports (no proof): it is the title, but without the verified look, and says where it comes from.
const REPORTED_TEXT = '(reported by one node)';
function namesOf(fp, claimed = profiles.get(fp)?.claimed_name) {
  const n = contactNames(fp, { chain: chainNameOf(fp), profile: profileName(fp), claimed: typeof claimed === 'string' ? claimed : '' });
  return chainNameReported.has(fp) && n.verified ? { ...n, verified: false, reported: true } : n;
}
const reportedMark = n => (n.reported ? el('small', { className: 'chain-name-reported', text: ` ${REPORTED_TEXT}` }) : null);
// A contact as plain text (aria labels, status lines, the vault host and
// the NODUS send recipient list): the chain name, else the short ID — never
// a profile name, which is someone else's text and needs the
// unusual-characters marking that plain text (an <option>, an aria-label)
// cannot carry (decision 2026-10-03-connect-name-display.md item 4).
function displayName(fp) {
  const chain = chainNameOf(fp);
  return chain || shortId(fp);
}
// The bold line (decision 2026-10-03-connect-name-display.md): a chain name
// gets the verified look (class chain-name), a profile name is plain text
// with the unusual-characters marking (dom.js untrusted), the short ID is
// plain.
function titleContent(n) {
  return n.fromProfile ? untrusted(n.title, undefined, { name: true }) : n.title;
}
function nameTitle(fp) {
  const n = namesOf(fp);
  return el('strong', n.verified ? { className: 'chain-name' } : {}, titleContent(n), reportedMark(n));
}

// The two letters shown when there is no picture: of the chain name or the
// profile name (direction controls and invisible characters removed), else
// of the ID.
function initials(fp, name) { return (name ? [...name].slice(0, 2).join('') : fp.slice(0, 2)).toUpperCase(); }
function avatarName(fp) {
  const n = namesOf(fp);
  return n.verified ? n.title : n.fromProfile ? inspectUntrusted(n.title, { name: true }).text : '';
}

// The profile picture (avatar_base64 of the signature-checked profile,
// dom.js fillAvatar), else the initials.
function avatar(fp, extra = '') {
  const node = el('span', { className: `contact-avatar avatar-${parseInt(fp[0], 16) % 6}${extra}` });
  node.setAttribute('aria-hidden', 'true');
  return fillAvatar(node, initials(fp, avatarName(fp)), profiles.get(fp)?.avatar_base64);
}

// The line under the title (decision 2026-10-03-connect-name-display.md):
// the short ID in parentheses under a chain or profile name; an unverified
// claim only when there is neither (the title is then the short ID itself,
// so the two never appear together). null = nothing.
function nameHint(fp, { claimed, prefix = 'claims the name ' } = {}) {
  const n = namesOf(fp, claimed);
  const parts = [];
  if (n.id) parts.push(el('span', { className: 'contact-id', text: `(${n.id})` }));
  if (n.claimed) parts.push(prefix, untrusted(n.claimed, undefined, { name: true }));
  return parts.length ? el('span', { className: 'contact-claim' }, ...parts) : null;
}

// Line icons (stroke only, styled by messenger.css .nc-icon), built with
// createElementNS: no markup is parsed.
const SVG_NS = 'http://www.w3.org/2000/svg';
const ICONS = {
  back: ['M15 5l-7 7 7 7'],
  chevron: ['M9 6l6 6-6 6'],
  send: ['M4 12L20 4l-5 16-3-7z', 'M12 13l8-9'],
  userPlus: ['M3 19c0-3 2.5-5 6-5s6 2 6 5', 'M9 11a3.5 3.5 0 1 0 0-7a3.5 3.5 0 1 0 0 7z', 'M19 8v6', 'M16 11h6'],
  requests: ['M4 8h13', 'M14 5l3 3-3 3', 'M20 16H7', 'M10 13l-3 3 3 3'],
  id: ['M4 6h16v12H4z', 'M9 12a2 2 0 1 0 0-4a2 2 0 1 0 0 4z', 'M6 16c.5-1.5 1.5-2.2 3-2.2s2.5.7 3 2.2', 'M14 10h3', 'M14 13h3'],
  // web 0.1.89: the message menu and its trigger
  reply: ['M10 8L5 12l5 4', 'M5 12h9a5 5 0 0 1 5 5v1'],
  copy: ['M9 9h10v11H9z', 'M5 15V4h10'],
  trash: ['M5 7h14', 'M10 7V4h4v3', 'M7 7l1 13h8l1-13'],
  more: ['M6 12h.01', 'M12 12h.01', 'M18 12h.01'],
  pay: ['M4 7h16v11H4z', 'M4 10h16', 'M8 15h3'],
  down: ['M6 9l6 6 6-6']
};
function icon(name) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  for (const [attr, value] of Object.entries({ viewBox: '0 0 24 24', width: '20', height: '20', class: 'nc-icon', 'aria-hidden': 'true', focusable: 'false' })) svg.setAttribute(attr, value);
  for (const d of ICONS[name]) { const path = document.createElementNS(SVG_NS, 'path'); path.setAttribute('d', d); svg.append(path); }
  return svg;
}
function iconButton(name, label, onClick, className = '') {
  const node = button('', onClick, `nc-icon-button ${className}`.trim());
  node.setAttribute('aria-label', label);
  node.title = label;
  node.append(icon(name));
  return node;
}

// A screen's top bar (design_system/navigation/dna_app_bar.dart): an
// optional back arrow, the title, actions on the right.
function appBar(title, { back = false, actions = [] } = {}) {
  const heading = el('h2', { className: 'nc-bar-title', text: title });
  heading.tabIndex = -1;
  const bar = el('div', { className: 'nc-bar' }, back ? backButton() : null, heading, actions.length ? el('div', { className: 'nc-bar-actions' }, ...actions) : null);
  return { bar, heading };
}

function backButton() { return iconButton('back', 'Back', goBack, 'nc-back'); }

// Back from a screen opened on its own: Messages returns to Chats; the host
// (the Nodus Connect app) may then show the tab the screen was opened from.
function goBack() {
  const from = screen, fp = selectedFp;
  const handled = host.onBack?.(from);
  show('list');
  if (handled) return;
  const row = fp && [...ui.contactList.querySelectorAll('.contact-row')].find(node => node.dataset.fp === fp);
  (row || ui.listHeading).focus({ preventScroll: true });
}

const sameDay = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
function shortWhen(at) {
  const date = new Date(at), now = new Date();
  return sameDay(date, now) ? date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : date.toLocaleDateString([], { month: 'short', day: 'numeric' });
}
function dayLabel(date) {
  const now = new Date(), yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (sameDay(date, now)) return 'Today';
  if (sameDay(date, yesterday)) return 'Yesterday';
  return date.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric', year: date.getFullYear() === now.getFullYear() ? undefined : 'numeric' });
}

// Someone's profile, read-only (0.1.104): the picture, the chain name (the
// verified name) or else the profile's own name — marked as someone else's
// text, as everywhere (dom.js untrusted) — the full ID with Copy, and the
// profile's bio, location and website. All of it from the signature-checked
// profile this session holds (profiles), drawn at once; then (0.1.121,
// operator: "profile basıldığında karşı tarafın refresh etmesi lazım") the
// profile is read again from the network (refreshPeer) and the dialog is
// drawn again if it changed.
function showPeer(fp) {
  if (!isOpen() || !HEX128.test(fp)) return;
  peerFp = fp;
  const token = ++peerOpened;
  ui.peerStatus.textContent = fp === ownFp ? '' : PEER_CHECKING_TEXT;
  drawPeer(fp);
  if (!ui.peerDialog.open) ui.peerDialog.showModal();
  if (fp !== ownFp) void refreshPeer(fp, token);
}
const PEER_CHECKING_TEXT = 'Checking for changes…';
const PEER_CHECK_FAILED_TEXT = 'Could not check for changes right now.';
let peerFp;                              // the ID the profile dialog was last opened on
let peerOpened = 0;                      // counts the dialog's opens (refreshPeer's guard)
// What the dialog and the head draw from a profile, to tell a changed one.
const PEER_FIELDS = ['name', 'claimed_name', 'avatar_base64', 'bio', 'location', 'website'];
const peerShown = fp => {
  const p = profiles.get(fp);
  return JSON.stringify([chainNameOf(fp), ...PEER_FIELDS.map(k => (p ? p[k] : null))]);
};
// The profile read again for the opened dialog (reloadProfile — the owner
// filtered read of the check round — kept for a contact of a saved wallet,
// as ensureProfile keeps one), and the chain name asked again by the same
// rules as an opened conversation (ensureChainName, `opened`). Nothing is
// sent. A failed read, a busy node (web 0.1.119) or no profile found keeps
// the copy shown and says so; the copy is never cleared or forgotten here.
// The dialog is drawn again only while it is still open on the SAME ID and
// this is its latest open (`token`): a late answer never draws over another
// person's profile or reopens a closed dialog. A change is also drawn in
// the conversation head and the lists (render).
async function refreshPeer(fp, token) {
  const gen = generation, before = peerShown(fp);
  if (remote) {
    let read = false;
    try { read = (await remote('peerRefresh', { fp }))?.read === true; }
    catch { /* keep the cached profile and show the existing refusal below */ }
    if (gen !== generation || !isOpen() || !ui?.peerDialog.open || peerFp !== fp || token !== peerOpened) return;
    drawPeer(fp);
    ui.peerStatus.textContent = read ? '' : PEER_CHECK_FAILED_TEXT;
    return;
  }
  const { read } = await refreshPeerData(fp, gen);
  if (gen !== generation || !isOpen()) return;
  const changed = peerShown(fp) !== before;
  if (changed) render();
  if (!ui.peerDialog.open || peerFp !== fp || token !== peerOpened) return;
  ui.peerStatus.textContent = read ? '' : PEER_CHECK_FAILED_TEXT;
  if (changed) drawPeer(fp);
}
// The owner and local page use the same refresh. A failed read keeps the
// cached profile; the presentation receives only whether this read answered.
async function refreshPeerData(fp, gen) {
  let read = false;
  try { read = await reloadProfile(fp, { keep: !!contactOf(fp) }); }
  catch (error) { if (gen === generation && !isNodusBusy(error)) logFailure(`A profile (${shortId(fp)}) could not be read again`, error); }
  if (gen !== generation || !isOpen()) return { read: false };
  let moved = false;
  try { moved = await ensureChainName(fp, !!contactOf(fp), true); } catch { /* the shown name stays */ }
  if (gen !== generation || !isOpen()) return { read: false };
  if (moved) { try { await persist(); } catch { /* shown this session; the next save keeps it */ } }
  return { read: gen === generation && isOpen() && read };
}
function drawPeer(fp) {
  const p = profiles.get(fp), n = namesOf(fp), chain = chainNameOf(fp);
  // Head: the picture, the name, how it is known, and where they stand.
  ui.peerTitle.replaceChildren(...[n.verified ? el('span', { className: 'chain-name', text: n.title }) : titleContent(n), reportedMark(n)].filter(Boolean));
  const known = chain
    ? el('span', { className: n.reported ? 'peer-badge' : 'peer-badge peer-verified', text: n.reported ? `Chain name ${REPORTED_TEXT}` : 'Chain name' })
    : n.fromProfile ? el('span', { className: 'peer-badge peer-unverified', text: 'Profile name · not on the chain' })
    : el('span', { className: 'peer-badge', text: 'No name' });
  const standing = contactOf(fp) ? 'Contact' : pendingOf(fp) ? 'Request sent' : 'Not a contact';
  const head = el('div', { className: 'peer-head' }, avatar(fp, ' peer-avatar'), ui.peerTitle,
    el('div', { className: 'peer-badges' }, known, el('span', { className: `peer-badge peer-standing${contactOf(fp) ? ' peer-contact' : ''}`, text: standing })));
  const parts = [head];
  // The name a profile claims without its lookup record pointing to them.
  if (!chain && !p?.name && p?.claimed_name) parts.push(el('p', { className: 'hint peer-claim' }, 'Claims the name ', untrusted(p.claimed_name, undefined, { name: true }), ' — not verified.'));
  else if (chain && p?.name) parts.push(el('p', { className: 'hint peer-claim' }, 'Profile name: ', untrusted(p.name, undefined, { name: true })));
  if (!p) parts.push(el('p', { className: 'hint peer-empty', text: 'Their profile could not be read yet. It is read with the next check.' }));
  else {
    if (p.bio) parts.push(el('section', { className: 'peer-section' }, el('h3', { text: 'About' }), el('p', { className: 'peer-bio' }, untrusted(p.bio))));
    const facts = [];
    if (p.location) facts.push(el('dt', { text: 'Location' }), el('dd', {}, untrusted(p.location)));
    const link = p.website ? website(p.website) : null;
    if (link) facts.push(el('dt', { text: 'Website' }), el('dd', {}, link));
    if (facts.length) parts.push(el('dl', { className: 'peer-facts' }, ...facts));
    if (!p.bio && !facts.length) parts.push(el('p', { className: 'hint peer-empty', text: 'No description, location or website on their profile.' }));
  }
  // Their full ID, to compare or share.
  const copyStatus = statusLine();
  parts.push(el('div', { className: 'own-id-box peer-id' }, el('span', { className: 'own-id-label', text: 'Their ID' }), el('code', { className: 'own-id', text: fp }),
    button('Copy their ID', async () => {
      try { await navigator.clipboard.writeText(fp); copyStatus.textContent = 'Their ID was copied.'; }
      catch { copyStatus.textContent = 'Copy is unavailable. Select the ID and copy it.'; }
    }, 'secondary small'), copyStatus));
  // Whether the copy shown is being checked, or could not be checked.
  parts.push(ui.peerStatus);
  ui.peerBody.replaceChildren(...parts);
}

async function copyOwnId(statusNode) {
  if (!ownFp) return;
  try { await navigator.clipboard.writeText(ownFp); statusNode.textContent = 'Your ID was copied.'; }
  catch { statusNode.textContent = 'Copy is unavailable. Select your ID and copy it.'; }
}

// The host's own-ID line (Nodus Connect Home #home-id and More #more-id),
// from onIdentity: id = the own ID or null, name = the own chain name ('' =
// none), closed = its 4th argument. The chain name first, then the short ID;
// with no ID, why: Messages closed with a reason while the wallet is open,
// else the wallet is locked or Messages is still opening. Pure;
// test/connect-ui.test.js pins it.
const OWN_ID_WAITING_TEXT = 'Appears when your wallet is open';
const OWN_ID_CLOSED_TEXT = 'Messages could not open';
function ownIdText({ id = null, name = '', closed = false } = {}) {
  if (id) return name ? `${name} · ${shortId(id)}` : shortId(id);
  return closed === true ? OWN_ID_CLOSED_TEXT : OWN_ID_WAITING_TEXT;
}

// ── view: the one-time DOM ─────────────────────────────────────────────
// root: an empty element of the host page. Every host callback is optional:
//   onUnread(n, caughtUp)   the total of unread messages (a navigation
//                    badge, the tab title); caughtUp (web 0.1.122): the
//                    first message check of this session has finished —
//                    before it, a growing total is what arrived while away,
//                    after it a new message (the host's chime, alert.js);
//                    false while Messages is not open;
//   onRequests(n)    contact requests waiting for an answer;
//   onIdentity(fp, name, avatarBase64, closed, answered)   (answered, 0.1.96:
//                    this session's own name lookup answered — '' is then a
//                    confirmed "no name") the own ID while Messages is
//                    open, else null; with the own verified name and picture
//                    ('' if none); closed: true while fp is null because
//                    Messages is closed with a reason (closeMessages: the
//                    wallet is open but Messages failed to open — the
//                    identity unlock, the local open, a history that did not
//                    answer in 15 s — or closed since), false while it is
//                    waiting or opening (resetMessages on lock sets it back
//                    to false); ownIdText makes the host's ID line from these;
//   onScreen(name)   the screen shown changed ('list', 'conversation',
//                    'contacts', 'profile');
//   onBack(from)     Back was pressed on a screen opened on its own (called
//                    before Messages returns to Chats); a truthy return
//                    means the host moved the user elsewhere (focus is its).
//   payContact(fp)   (web 0.1.90) open the wallet's Send form on NODUS for
//                    this contact; without it there is no "Send NODUS".
//                    With it, "Send NODUS" is shown only while the wallet has
//                    said NODUS can send (walletExtension.nodusSendable:
//                    the Connect site raises it from setNodusReady, the
//                    extension calls it on every render).
function mountMessages(root, options = {}) {
  host = options;
  const u = {};
  u.stateTitle = el('h3', { text: 'Messages' });
  u.stateText = statusLine('hint');
  u.retry = button('Try again', () => {
    if (remote) { void requestView('retry', {}); return; }
    if (!core || !ownFp) return;
    const gen = generation;
    openLocal(gen).catch(error => { if (gen === generation) closeMessages(explain(error, LOCAL_FAILED_TEXT), { retry: true }); });
  }, 'secondary small');
  u.stateView = el('div', { className: 'messenger-view messenger-state' }, el('span', { className: 'messenger-state-mark' }), u.stateTitle, u.stateText, u.retry);
  u.stateView.querySelector('.messenger-state-mark').setAttribute('aria-hidden', 'true');

  // Chats (messages_screen.dart): the bar with the requests and ID actions,
  // the filter chips, an entry while contact requests are waiting, the list,
  // and the add-contact button (contacts_screen.dart's floating button).
  u.requestCount = el('span', { className: 'count-badge nc-icon-badge' });
  u.requestsAction = iconButton('requests', 'Contact requests', () => show('contacts', { tab: 'requests' }));
  u.requestsAction.append(u.requestCount);
  u.profileAction = iconButton('id', 'Your ID & profile', () => show('profile'));
  const chats = appBar('Chats', { actions: [u.requestsAction, u.profileAction] });
  u.listHeading = chats.heading;
  const chip = (name, label) => {
    const node = button('', () => { filter = name; render(); }, 'nc-chip');
    node.dataset.filter = name;
    node.append(el('span', { text: label }));
    return node;
  };
  u.chipAll = chip('all', 'All'); u.chipUnread = chip('unread', 'Unread'); u.chipChats = chip('chats', 'Chats');
  u.chipUnreadCount = el('span', { className: 'count-badge' }); u.chipUnread.append(u.chipUnreadCount);
  u.chipChatsCount = el('span', { className: 'count-badge' }); u.chipChats.append(u.chipChatsCount);
  u.chipRow = setAttrs(el('div', { className: 'nc-chips' }, u.chipAll, u.chipUnread, u.chipChats), { role: 'group', 'aria-label': 'Show' });
  u.requestsBannerText = el('span', { className: 'nc-banner-text' });
  u.requestsBanner = button('', () => show('contacts', { tab: 'requests' }), 'nc-banner');
  u.requestsBanner.append(icon('requests'), u.requestsBannerText, icon('chevron'));
  u.contactList = setAttrs(el('ul', { className: 'contact-list' }), { 'aria-label': 'Conversations' });
  // Groups (package G3, src/connect/groups/ui.js): invitations, group rows
  // and "New group" above the conversations; a group's conversation in the
  // pane; the New group dialog.
  groupsView = createGroupsView({
    engine: () => groups, isOpen, online: () => online, visible: () => !pageHidden(), ownFp: () => ownFp, contacts: () => (state ? state.contacts : []),
    el, button, untrusted, statusLine, input, setAttrs, icon, iconButton, backButton,
    nameTitle, nameHint: fp => nameHint(fp), displayName, shortWhen, dayLabel, sameDay, explain,
    openGroup, render
  });
  u.chatsBody = el('div', { className: 'nc-chats-body' }, u.chipRow, u.requestsBanner, groupsView.block, u.contactList);
  u.sync = el('p', { className: 'messenger-sync' });
  u.sync.setAttribute('role', 'status');
  u.fab = iconButton('userPlus', 'Add contact', () => openAdd(), 'nc-fab');
  u.chats = setAttrs(el('section', { className: 'messenger-chats' }, chats.bar, u.stateView, u.chatsBody, u.sync, u.fab), { 'aria-label': 'Chats' });

  // Next to the list on a wide screen while no conversation is open.
  u.emptyTitle = el('h3');
  u.emptyText = el('p', { className: 'hint' });
  u.emptyCopyStatus = statusLine();
  u.emptyActions = el('div', { className: 'messenger-empty-actions' },
    button('Add contact', () => openAdd(), 'small'),
    button('Copy your ID', () => void copyOwnId(u.emptyCopyStatus), 'secondary small'));
  u.emptyView = el('div', { className: 'messenger-view messenger-empty' }, el('span', { className: 'messenger-empty-mark', text: '✉' }), u.emptyTitle, u.emptyText, u.emptyActions, u.emptyCopyStatus);
  u.emptyView.querySelector('.messenger-empty-mark').setAttribute('aria-hidden', 'true');

  // Conversation (chat_screen.dart): back, the contact's mark and ID, the
  // messages, the composer pinned at the bottom.
  u.convAvatar = el('span');
  u.convTitle = el('h2', { className: 'nc-bar-title' });
  u.convTitle.tabIndex = -1;
  u.convClaim = el('span', { className: 'contact-claim' });
  // Web 0.1.90: "Send NODUS" opens the WALLET's own Send form for this
  // contact (host.payContact); the wallet's review and signing are the only
  // way the transfer is made.
  u.convPay = iconButton('pay', 'Send NODUS', () => payFromChat(), 'conversation-pay');
  u.convPay.hidden = !payAvailable || typeof options.payContact !== 'function';
  // The picture and the name open their profile (0.1.104, operator: "karşıdaki
  // user'ın ismine veya … resmine basınca profilini göstermesi lazım").
  u.convWho = setAttrs(el('div', { className: 'conversation-who' }, u.convAvatar, el('div', { className: 'conversation-title' }, u.convTitle, u.convClaim)), { role: 'button', tabindex: '0' });
  u.convWho.onclick = () => { if (selectedFp) showPeer(selectedFp); };
  u.convWho.onkeydown = event => { if ((event.key === 'Enter' || event.key === ' ') && selectedFp) { event.preventDefault(); showPeer(selectedFp); } };
  u.convHead = el('div', { className: 'nc-bar conversation-head' }, backButton(), u.convWho, u.convPay);
  // Their profile, read-only (showPeer).
  u.peerTitle = el('h2', { id: 'nc-peer-title' });
  u.peerBody = el('div', { className: 'peer-profile' });
  u.peerStatus = statusLine('hint peer-refresh');   // "Checking for changes…" (refreshPeer)
  u.peerDialog = setAttrs(el('dialog', { className: 'nc-dialog peer-dialog' }, u.peerBody,
    el('div', { className: 'nc-dialog-actions' }, button('Close', () => u.peerDialog.close(), 'secondary'))), { 'aria-labelledby': 'nc-peer-title' });
  u.peerDialog.id = 'nc-peer-dialog';
  u.convNote = el('p', { className: 'notice conversation-note' });
  // The last message check of this contact (diag.js), collapsed; plain text.
  u.convDiagText = el('p', { className: 'conversation-diag-text' });
  u.convDiag = el('details', { className: 'hint conversation-diag' }, el('summary', { text: 'Details' }), u.convDiagText);
  u.convDiag.hidden = true;
  u.messageList = setAttrs(el('ol', { className: 'message-list' }), { 'aria-label': 'Messages', 'aria-live': 'polite' });
  // Web 0.1.89: "jump to the newest" with the count of messages that
  // arrived while scrolled up, and the message menu (react / reply / copy /
  // delete) over the conversation.
  u.jumpCount = el('span', { className: 'message-jump-count' });
  u.jumpButton = setAttrs(el('button', { className: 'message-jump' }, icon('down'), u.jumpCount), { type: 'button', 'aria-label': 'Jump to the newest message', title: 'Jump to the newest message' });
  u.jumpButton.hidden = true;
  u.jumpButton.onclick = () => { ui.messageList.scrollTo({ top: ui.messageList.scrollHeight, behavior: reducedMotion() ? 'auto' : 'smooth' }); };
  u.messageList.addEventListener('scroll', () => { if (nearBottom()) { jumpNew = 0; updateJump(); } else updateJump(); }, { passive: true });
  u.menu = setAttrs(el('div', { className: 'message-menu' }), { role: 'menu', 'aria-label': 'Message actions' });
  u.menuLayer = el('div', { className: 'message-menu-layer' }, u.menu);
  u.menuLayer.hidden = true;
  u.menuLayer.addEventListener('pointerdown', event => { if (event.target === u.menuLayer) closeMenu(); });
  u.messageWrap = el('div', { className: 'message-wrap' }, u.messageList, u.jumpButton, u.menuLayer);
  u.replyText = el('span', { className: 'composer-reply-text' });
  u.replyBar = el('div', { className: 'composer-reply' }, icon('reply'), u.replyText,
    setAttrs(button('×', () => setReply(undefined), 'composer-reply-cancel'), { 'aria-label': 'Cancel the reply', title: 'Cancel the reply' }));
  u.replyBar.hidden = true;
  u.composer = input('textarea', { id: 'nc-send-text', rows: '1', maxlength: String(TEXT_MAX), placeholder: 'Write a message', 'aria-label': 'Message', autocomplete: 'off' });
  u.sendButton = el('button', { className: 'composer-send' }); u.sendButton.type = 'submit';
  u.sendButton.setAttribute('aria-label', 'Send'); u.sendButton.title = 'Send';
  u.sendButton.append(icon('send'));
  u.counter = el('small', { className: 'composer-counter' });
  u.sendStatus = statusLine('hint composer-status');
  // While the network phase has not finished (online): the composer keeps
  // what is typed, Send waits.
  u.offlineNote = el('p', { className: 'hint composer-status', text: OFFLINE_SEND_TEXT });
  u.sendForm = el('form', { className: 'composer' }, u.replyBar, el('div', { className: 'composer-row' }, u.composer, u.sendButton), el('div', { className: 'composer-foot' }, el('small', { className: 'composer-hint', text: 'Enter to send · Shift+Enter for a new line' }), u.counter), u.offlineNote, u.sendStatus);
  u.sendForm.id = 'nc-send-form';
  u.notReady = el('p', { className: 'hint composer-closed', text: 'Messaging with this contact is not ready yet. It is checked again automatically.' });
  // Shown where the message is written, and in full on the profile page.
  u.unsavedText = el('p', { className: 'conversation-unsaved-text' });
  u.unsavedNote = el('details', { className: 'hint conversation-unsaved' }, el('summary', { text: UNSAVED_SUMMARY_TEXT }), u.unsavedText);
  u.unsavedNote.hidden = true;
  u.conversationView = el('div', { className: 'messenger-view messenger-conversation' }, u.convHead, u.convNote, u.convDiag, u.messageWrap, u.unsavedNote, u.sendForm, u.notReady);
  u.pane = el('div', { className: 'messenger-pane' }, u.emptyView, u.conversationView, groupsView.view);

  // Add contact (add_contact_dialog.dart): a modal dialog.
  u.addHeading = el('h2', { text: 'Add a contact' });
  u.addHeading.id = 'nc-add-title';
  u.addId = input('input', { id: 'nc-add-id', type: 'text', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', maxlength: '256', required: '' });
  u.addNote = input('input', { id: 'nc-add-note', type: 'text', maxlength: '200', autocomplete: 'off' });
  u.addStatus = statusLine('add-status');   // not a small grey hint: what the button did (0.1.98)
  u.addSubmit = el('button', { text: ADD_SUBMIT_TEXT }); u.addSubmit.type = 'submit';
  // A chain name's lookup result, shown before the request may be sent
  // (addContact): the name, the ID it belongs to, and the wallet's caution.
  u.addResolvedText = el('span', { className: 'own-id-label' });
  u.addResolvedId = el('code', { className: 'own-id' });
  u.addResolved = el('div', { className: 'own-id-box' }, u.addResolvedText, u.addResolvedId, el('p', { className: 'hint', text: NAME_CHECK_TEXT }));
  u.addResolved.hidden = true;
  u.addForm = el('form', { className: 'messenger-form' },
    ...field('nc-add-id', 'Their ID or chain name', u.addId),
    el('p', { className: 'hint', text: 'An ID is 128 characters, letters a–f and digits. Ask them to copy it from “Your ID & profile”. A chain name is 3 to 36 letters a–z and digits; it is looked up and shown to you before the request is sent.' }),
    u.addResolved,
    ...field('nc-add-note', 'Note (optional, they see it with your request)', u.addNote),
    u.addStatus,
    el('div', { className: 'nc-dialog-actions' }, button('Close', () => u.addDialog.close(), 'secondary'), u.addSubmit));
  u.addForm.id = 'nc-add-form';
  u.addDialog = setAttrs(el('dialog', { className: 'nc-dialog' }, u.addHeading, u.addForm), { 'aria-labelledby': 'nc-add-title' });
  u.addDialog.id = 'nc-add-dialog';

  // Contacts (contacts_hub_screen.dart): Contacts and Requests tabs.
  const hub = appBar('Contacts', { back: true, actions: [iconButton('userPlus', 'Add contact', () => openAdd())] });
  u.hubHeading = hub.heading;
  const hubTabButton = (name, label) => {
    const node = button(label, () => { hubTab = name; if (name === 'requests') feedback.requestsStatus = ''; render(); }, 'nc-tab');
    node.dataset.tab = name;
    return node;
  };
  u.hubTabContacts = hubTabButton('contacts', 'Contacts');
  u.hubTabRequests = hubTabButton('requests', 'Requests');
  u.hubRequestCount = el('span', { className: 'count-badge' }); u.hubTabRequests.append(u.hubRequestCount);
  u.hubTabs = setAttrs(el('div', { className: 'nc-tabs' }, u.hubTabContacts, u.hubTabRequests), { role: 'group', 'aria-label': 'Contacts sections' });
  u.hubList = setAttrs(el('ul', { className: 'contact-list' }), { 'aria-label': 'Contacts' });
  // A contact is removed on this device only (removeContactAction).
  u.contactsStatus = statusLine('hint contacts-status');
  u.hubContacts = el('div', { className: 'nc-scroll' }, u.contactsStatus, u.hubList);
  u.requestList = el('ul', { className: 'request-list' });
  u.outgoingList = el('ul', { className: 'request-list' });
  u.requestsStatus = statusLine();
  u.hubRequests = el('div', { className: 'nc-scroll nc-padded' },
    el('h3', { text: 'Waiting for you' }), u.requestList,
    el('h3', { text: 'Sent by you' }), u.outgoingList, u.requestsStatus);
  u.contactsView = setAttrs(el('section', { className: 'messenger-screen messenger-contacts' }, hub.bar, u.hubTabs, u.hubContacts, u.hubRequests), { 'aria-label': 'Contacts' });

  // Your ID & profile.
  const prof = appBar('Your ID & profile', { back: true });
  u.profileHeading = prof.heading;
  u.ownId = el('code', { className: 'own-id' });
  u.ownId.id = 'nc-own-id';
  u.copyStatus = statusLine();
  u.profileName = el('p', { className: 'hint' });
  u.bio = input('textarea', { id: 'nc-bio', rows: '3' });
  u.location = input('input', { id: 'nc-location', type: 'text', autocomplete: 'off' });
  u.website = input('input', { id: 'nc-website', type: 'url', autocomplete: 'off' });
  u.profileStatus = statusLine();
  // Profile picture: chosen here, made into the app's 128x128 JPEG.
  u.ownAvatar = setAttrs(el('span', { className: 'contact-avatar avatar-large' }), { 'aria-hidden': 'true' });
  u.avatarFile = input('input', { id: 'nc-avatar-file', type: 'file', accept: 'image/jpeg,image/png,image/webp' });
  u.avatarFile.hidden = true;
  u.avatarChange = button('Change picture', () => u.avatarFile.click(), 'secondary small');
  u.avatarRemove = button('Remove picture', () => void saveAvatar(''), 'secondary small');
  u.avatarStatus = statusLine();
  u.avatarBox = el('div', { className: 'own-avatar-box' }, u.ownAvatar,
    el('div', { className: 'own-avatar-actions' }, u.avatarChange, u.avatarRemove, u.avatarFile), u.avatarStatus);
  const profileSubmit = el('button', { text: 'Save profile' }); profileSubmit.type = 'submit';
  u.profileForm = el('form', { className: 'messenger-form' },
    ...field('nc-bio', 'About you', u.bio), ...field('nc-location', 'Location', u.location),
    ...field('nc-website', 'Website (https:// only)', u.website), profileSubmit, u.profileStatus);
  u.profileForm.id = 'nc-profile-form';
  u.memoryNote = el('p', { className: 'notice' });
  u.memoryNote.hidden = true;
  u.erase = button('Delete message history on this device', () => void erase(), 'secondary small messenger-erase');
  u.erase.hidden = true;
  u.profileView = setAttrs(el('section', { className: 'messenger-screen messenger-profile' }, prof.bar,
    el('div', { className: 'nc-scroll nc-padded' },
      el('div', { className: 'own-id-box' }, el('span', { className: 'own-id-label', text: 'Your ID — share it so others can add you' }), u.ownId,
        button('Copy your ID', () => void copyOwnId(u.copyStatus), 'secondary small'), u.copyStatus),
      el('h3', { text: 'Your profile' }),
      el('p', { className: 'hint', text: 'Everyone can read your profile, including your picture. A name cannot be chosen here yet.' }),
      u.avatarBox, u.profileName, u.profileForm, u.memoryNote, u.erase)), { 'aria-label': 'Your ID & profile' });

  // One screen at a time on a narrow screen; on a wide one Chats stays next
  // to the open conversation (messenger.css, data-screen).
  u.layout = el('div', { className: 'messenger' }, u.chats, u.pane, u.contactsView, u.profileView, u.addDialog, u.peerDialog, groupsView.dialog);
  root.replaceChildren(u.layout);
  ui = u;

  u.addForm.onsubmit = event => void addContact(event);
  // Any change to what is typed drops a shown lookup result: the request
  // goes only to the name that was looked up and shown.
  u.addId.addEventListener('input', () => {
    if (addResolved) { addResolved = undefined; showAddResolved(); feedback.addStatus = ''; }
    if (ui.addStatus.dataset.state) { feedback.addStatus = ''; ui.addStatus.dataset.state = ''; }   // a new ID: the last result goes
  });
  u.sendForm.onsubmit = event => void send(event);
  u.profileForm.onsubmit = event => void saveProfile(event);
  u.avatarFile.onchange = () => {
    const file = u.avatarFile.files?.[0];
    u.avatarFile.value = '';
    if (file) void pickAvatar(file);
  };
  u.composer.addEventListener('input', growComposer);
  // Esc closes the message menu, then a pending reply.
  u.conversationView.addEventListener('keydown', event => {
    if (event.key !== 'Escape') return;
    if (!u.menuLayer.hidden) { event.preventDefault(); closeMenu(); }
    else if (replyTo && event.target === u.composer) { event.preventDefault(); setReply(undefined); }
  });
  u.composer.addEventListener('keydown', event => {
    // Enter sends, Shift+Enter is a new line; never while an IME composes.
    if (event.key !== 'Enter' || event.shiftKey || event.isComposing || event.keyCode === 229) return;
    event.preventDefault();
    u.sendForm.requestSubmit();
  });
  resetMessages();
}

function growComposer() {
  if (!ui) return;
  const text = fields.composer;
  const lines = text.split('\n').length + Math.floor(text.length / 60);
  ui.composer.rows = Math.max(1, Math.min(COMPOSER_ROWS, lines));
  ui.counter.textContent = text.length > TEXT_MAX - 500 ? `${text.length} / ${TEXT_MAX}` : '';
}

// ── view: what is shown ────────────────────────────────────────────────
function showState(title, text, retry) {
  stateTitle = title; stateText = text || ''; retryLocal = !!retry;
  onChange?.();
  if (!ui) return;
  ui.stateTitle.textContent = title;
  ui.stateText.textContent = text;
  ui.retry.hidden = !retry;
  ui.stateView.dataset.kind = phase;
  feedback.sync = phase === 'open' ? feedback.sync : '';
  render();
}

// Navigation inside Messages. While Messages is not open only Chats (with
// its status) is shown; every change is handed to host.onScreen (render).
function show(next, { tab } = {}) {
  if (!ui) return;
  if (!isOpen()) next = 'list';
  if (next !== 'conversation') { selectedFp = undefined; groupsView?.close(); }
  if (next !== 'contacts' && removeArmed) { removeArmed = undefined; feedback.contactsStatus = ''; }
  if (next === 'contacts' && tab) { hubTab = tab; if (tab === 'requests') feedback.requestsStatus = ''; }
  screen = next;
  render();
  const focus = { contacts: ui.hubHeading, profile: ui.profileHeading }[next];
  focus?.focus({ preventScroll: true });
}

// The host's navigation (the Nodus Connect app's tabs and More menu):
// 'chats', 'contacts', 'requests', 'profile' or 'add' (the add-contact dialog).
function messagesNavigate(target) {
  if (target === 'add') openAdd();
  else if (target === 'contacts' || target === 'requests') show('contacts', { tab: target });
  else if (target === 'profile') show('profile');
  else show('list');
}

function openAdd() {
  if (!ui) return;
  if (!isOpen()) { show('list'); return; }
  feedback.addStatus = online ? '' : ADD_OFFLINE_TEXT;
  ui.addStatus.dataset.state = '';
  ui.addSubmit.disabled = !online || adding;
  addResolved = undefined; showAddResolved();
  if (!ui.addDialog.open) ui.addDialog.showModal();
  ui.addId.focus();
}

// A group's conversation (src/connect/groups/ui.js), in the pane like a
// contact's.
function openGroup(gid) {
  if (!isOpen() || !groups?.view(gid)) return;
  selectedFp = undefined;
  groupsView.open(gid);
  screen = 'conversation';
  render({ scroll: true });
  groupsView.focus();
}

function selectContact(fp) {
  groupsView?.close();
  selectedFp = fp; screen = 'conversation';
  feedback.sendStatus = '';
  markRead(fp);
  render({ scroll: true });
  (chatPeerOf(fp)?.salt ? ui.composer : ui.convTitle).focus({ preventScroll: true });
  void recheckChainNameOnOpen(fp);
}

function setCount(node, count) {
  node.textContent = count ? (count > 99 ? '99+' : String(count)) : '';
  node.hidden = !count;
}

function render({ scroll = false } = {}) {
  onChange?.();
  if (!ui) return;
  const open = isOpen();
  // A group's conversation is open (src/connect/groups/ui.js); a group that
  // was left is not shown any more.
  const shownGroup = open && screen === 'conversation' && groupsView?.selected ? groups?.view(groupsView.selected) : null;
  const groupOpen = !!shownGroup && shownGroup.status !== 'left';
  // Closed: Chats only. A conversation whose contact is gone: back to Chats.
  if ((!open && screen !== 'list') || (screen === 'conversation' && !groupOpen && !(selectedFp && chatPeerOf(selectedFp)))) { screen = 'list'; selectedFp = undefined; groupsView?.close(); }
  // data-screen drives the layout (messenger.css); data-open the closed state.
  ui.layout.dataset.screen = screen;
  ui.layout.dataset.open = String(open);
  // Nothing can be sent before the first check round reached the network
  // (`online`): the add dialog's button waits instead of refusing each press
  // (W-04: a user pressed it 30+ times while the account check failed).
  ui.addSubmit.disabled = !online || adding;   // a redraw never unlocks a send in progress (0.1.98)
  if (!online && ui.addDialog.open && !feedback.addStatus) feedback.addStatus = ADD_OFFLINE_TEXT;
  if (online && feedback.addStatus === ADD_OFFLINE_TEXT) feedback.addStatus = '';
  ui.stateView.hidden = open;
  ui.chatsBody.hidden = !open;
  ui.fab.hidden = !open;
  ui.emptyView.hidden = screen !== 'list';
  ui.conversationView.hidden = screen !== 'conversation' || groupOpen;
  ui.contactsView.hidden = screen !== 'contacts';
  ui.profileView.hidden = screen !== 'profile';
  for (const control of [ui.requestsAction, ui.profileAction]) control.disabled = !open;
  // Read only while the page is seen (web 0.1.122): a message arriving in
  // the open conversation of a hidden page stays unread — the tab title
  // counts it and it chimes (alert.js) — until the page is shown again.
  if (open && screen === 'conversation' && !groupOpen && !pageHidden()) markRead(selectedFp);
  // The group conversation is drawn first, so its read mark counts below.
  if (groupOpen) groupsView.renderView({ scroll });
  groupsView.view.hidden = !groupOpen;
  const unread = unreadTotal();
  const waiting = open ? requests.length : 0;
  renderCounts(unread, waiting);
  renderEmpty(open);
  if (open) {
    renderChats();
    if (screen === 'contacts') renderContacts();
    if (screen === 'conversation' && !groupOpen) renderConversation(scroll);
  }
  host.onUnread?.(unread, open && caughtUp);
  host.onRequests?.(waiting);
  const id = open ? ownFp : null;
  // The own CHAIN name (HF-4, dnac_name_of) travels with the ID; the
  // profile name is shown only on the profile screen, labelled.
  const ownName = open ? chainNameOf(ownFp) : '';
  const ownAvatar = open && typeof ownProfile?.avatar_base64 === 'string' ? ownProfile.avatar_base64 : '';
  // Closed (phase 'closed': the wallet is open but Messages failed to open,
  // or closed since) is told apart from waiting / opening, so the host can
  // say so instead of "appears when your wallet is open" (ownIdText).
  const closed = !id && phase === 'closed';
  // answered: this session's own lookup ANSWERED (a name, or "no name") —
  // the host may then drop a name it kept (web 0.1.96, BUGS W-07 note).
  const answered = !!id && chainAsked.has(ownFp);
  const idKey = id ? `${id}|${ownName}|${ownAvatar}|${answered}` : (closed ? 'closed' : null);
  if (idKey !== notifiedId) { notifiedId = idKey; host.onIdentity?.(id, ownName, ownAvatar, closed, answered); }
  if (screen !== notifiedScreen) { notifiedScreen = screen; host.onScreen?.(screen); }
}

function renderCounts(unread, waiting) {
  setCount(ui.requestCount, waiting); setCount(ui.hubRequestCount, waiting);
  setCount(ui.chipUnreadCount, unread); setCount(ui.chipChatsCount, unread);
  ui.requestsAction.setAttribute('aria-label', waiting ? `Contact requests, ${waiting} waiting` : 'Contact requests');
  ui.requestsBanner.hidden = !waiting;
  ui.requestsBannerText.textContent = waiting === 1 ? '1 contact request is waiting for you' : `${waiting} contact requests are waiting for you`;
}

// Chats rows (contacts_screen.dart _ContactTile): the ID mark, the short ID
// in bold (a claimed name only as "claims the name …"), the last message;
// on the right its time and the unread count; a chevron.
function renderChats() {
  for (const node of [ui.chipAll, ui.chipUnread, ui.chipChats]) node.setAttribute('aria-pressed', String(node.dataset.filter === filter));
  // Groups above the conversations; the 'chats' chip shows one-to-one
  // conversations only.
  groupsView.renderBlock({ unreadOnly: filter === 'unread' });
  if (filter === 'chats') groupsView.block.hidden = true;
  // The contacts, then the people a request was sent to and who have not
  // answered yet (0.1.99, pendingOf): those are open for writing too.
  const peers = [...state.contacts, ...state.outgoing.map(o => pendingOf(o.fp)).filter(Boolean)];
  if (!peers.length) {
    ui.contactList.replaceChildren(el('li', { className: 'contact-empty', text: 'No contacts yet. Add one with their ID or chain name using the add-contact button.' }));
    return;
  }
  // Most recent conversation first (local order), then contacts without
  // messages in list order; ties keep the list order (stable sort).
  const ordered = peers.map((c, index) => ({ c, index, last: lastMessage(c.fp) }))
    .sort((a, b) => (a.last && b.last ? compareLocal(b.last, a.last) : a.last ? -1 : b.last ? 1 : 0) || a.index - b.index);
  // 'chats' shows the same conversations as 'all', without the groups.
  const shown = filter === 'unread' ? ordered.filter(({ c }) => unreadCount(c.fp) > 0) : ordered;
  if (!shown.length) {
    ui.contactList.replaceChildren(el('li', { className: 'contact-empty', text: 'All caught up. No unread messages.' }));
    return;
  }
  ui.contactList.replaceChildren(...shown.map(({ c, last }) => {
    const unread = unreadCount(c.fp);
    const row = el('button', { className: `contact-row${unread ? ' has-unread' : ''}` });
    row.type = 'button';
    row.dataset.fp = c.fp;
    row.setAttribute('aria-current', String(screen === 'conversation' && c.fp === selectedFp));
    const preview = el('span', { className: 'contact-preview' });
    const label = last && !last.gone ? (last.kind === 'transfer' ? transferPreview(last) : payloadPreview(last.text)) : null;
    const reply = last && !last.gone && !label ? parseReply(last.text) : null;
    if (last?.gone) preview.append(last.dir === 'out' ? 'You: ' : '', el('em', { text: 'Message deleted' }));
    else if (last && label) preview.append(last.dir === 'out' ? 'You: ' : '', label);
    else if (last) preview.append(last.dir === 'out' ? 'You: ' : '', untrusted(reply ? reply.text : last.text));
    else preview.textContent = c.pending ? 'Request sent — you can write; they read it once they accept' : c.salt ? 'No messages yet' : 'Messaging is not ready yet';
    const side = el('span', { className: 'contact-side' });
    if (last) { const when = el('time', { text: shortWhen(shownAt(last)) }); when.dateTime = new Date(shownAt(last)).toISOString(); side.append(when); }
    if (unread) side.append(setAttrs(el('span', { className: 'count-badge', text: String(unread) }), { 'aria-label': `${unread} new` }));
    const waiting = c.pending ? el('span', { className: 'request-label', text: 'Request sent' }) : null;
    row.append(avatar(c.fp), el('span', { className: 'contact-main' }, el('span', { className: 'contact-name' }, waiting, nameTitle(c.fp)), nameHint(c.fp), preview), side, icon('chevron'));
    row.onclick = () => selectContact(c.fp);
    return el('li', {}, row);
  }));
}

// Contacts screen: the contacts in list order, or the requests.
function renderContacts() {
  for (const node of [ui.hubTabContacts, ui.hubTabRequests]) node.setAttribute('aria-pressed', String(node.dataset.tab === hubTab));
  ui.hubContacts.hidden = hubTab !== 'contacts';
  ui.hubRequests.hidden = hubTab !== 'requests';
  if (hubTab === 'requests') { renderRequests(); return; }
  if (removeArmed && !contactOf(removeArmed)) removeArmed = undefined;
  ui.hubList.replaceChildren(...(state.contacts.length ? state.contacts.map(c => {
    const row = el('button', { className: 'contact-row' });
    row.type = 'button';
    row.dataset.fp = c.fp;
    const sub = el('span', { className: 'contact-preview', text: c.salt ? 'Open conversation' : 'Messaging is not ready yet' });
    row.append(avatar(c.fp), el('span', { className: 'contact-main' }, el('span', { className: 'contact-name' }, nameTitle(c.fp)), nameHint(c.fp), sub), icon('chevron'));
    row.onclick = () => selectContact(c.fp);
    // Remove asks once more before it acts (as "Delete message history").
    const armed = removeArmed === c.fp;
    const remove = button(armed ? 'Confirm: remove this contact' : 'Remove contact', () => void removeContactAction(c.fp), `secondary small contact-remove${armed ? ' contact-remove-armed' : ''}`);
    remove.setAttribute('aria-label', armed ? `Confirm: remove ${displayName(c.fp)}` : `Remove ${displayName(c.fp)}`);
    const actions = el('div', { className: 'contact-actions' }, remove);
    if (armed) actions.append(button('Keep', () => { removeArmed = undefined; feedback.contactsStatus = ''; render(); }, 'secondary small'));
    return el('li', { className: 'contact-item' }, row, actions);
  }) : [el('li', { className: 'contact-empty', text: 'No contacts yet. Add one with their ID or chain name.' })]));
}

function renderEmpty(open) {
  ui.emptyActions.hidden = !open;
  if (!open) { ui.emptyTitle.textContent = 'Messages'; ui.emptyText.textContent = 'Your conversations open here.'; return; }
  const none = state.contacts.length === 0;
  ui.emptyTitle.textContent = none ? 'No contacts yet' : 'Choose a conversation';
  ui.emptyText.textContent = none
    ? 'Add a contact with their ID — a 128-character code they copy from “Your ID & profile”. Share your ID the same way so others can add you. Once they accept, you can write to each other.'
    : 'Pick a conversation from the list, or add a new contact with their ID.';
}

function renderRequests() {
  ui.requestList.replaceChildren(...(requests.length ? requests.map(request => el('li', { className: 'request-row' },
    avatar(request.sender),
    el('div', { className: 'request-main' },
      el('span', { className: 'contact-name' }, el('span', { className: 'request-label', text: contactOf(request.sender) ? 'Reconnect request' : 'Not a contact' }), nameTitle(request.sender)),
      nameHint(request.sender, { claimed: request.claimed_name, prefix: 'says their name is ' }),
      // An acceptance with no pending request of ours here (an unsaved
      // session ended, another device, or never sent; 0.1.95 shows it, BUGS
      // W-09): said in our words, not as their note, which reads like a
      // confirmation from the system (0.1.97).
      request.acceptance === true && request.message === CONTACT_ACCEPTED_MSG
        ? el('p', { className: 'request-orphan', text: 'Says they accepted a contact request from you. This device has no record of sending one — accept only if you know them.' })
        : request.message ? el('p', { className: 'request-note' }, untrusted(request.message)) : null,
      contactOf(request.sender) ? el('p', { className: 'request-note', text: 'This contact wants to reconnect. Your existing contact and conversation history are kept.' }) : null,
      request.retry ? el('p', { className: 'request-orphan', text: request.saveOnly
        ? 'The reply was sent, but saving the result failed. Retry saves it without sending another reply.'
        : 'An earlier acceptance attempt may not have completed. Retry only if you want to send the acceptance again.' }) : null,
      el('div', { className: 'request-actions' }, button(request.retry ? 'Retry' : contactOf(request.sender) ? 'Reconnect' : 'Accept', () => void accept(request), 'small'), button('Decline', () => void decline(request), 'secondary small')))
  )) : []), ...(requests.length && requestsRead !== 'unread' ? [] : [el('li', { className: 'contact-empty', text: requestsNote(requestsRead, requests.length) })]),
    // One sentence, however many old-format entries there are, and no name.
    ...(oldFormatNow() ? [el('li', { className: 'contact-empty request-old-format', text: OLD_FORMAT_REQUESTS_TEXT })] : []));

  ui.outgoingList.replaceChildren(...(state.outgoing.length ? state.outgoing.map(o => {
    // Written with an older version: the other person's Connect cannot open
    // it. "Send again" puts their ID into the Add contact form (4.7).
    const old = remote ? o.oldFormat === true : ownOldFormat.has(o.fp);
    return el('li', { className: 'request-row' },
      avatar(o.fp),
      el('div', { className: 'request-main' },
        el('span', { className: 'contact-name' }, nameTitle(o.fp)),
        nameHint(o.fp),
        el('span', { className: 'contact-claim', text: old ? OLD_FORMAT_OWN_TEXT : 'waiting for them to accept' }),
        el('div', { className: 'request-actions' },
          ...(old ? [button('Send again', () => { fields.addId = o.fp; fields.addNote = ''; openAdd(); }, 'small')] : []),
          button('Withdraw', () => void withdraw(o.fp), 'secondary small')))
    );
  }) : [el('li', { className: 'contact-empty', text: 'None.' })]));
}

function renderConversation(scroll) {
  const contact = chatPeerOf(selectedFp);
  const list = ui.messageList;
  const atBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 40;
  ui.convAvatar.replaceWith(ui.convAvatar = avatar(contact.fp, ' conversation-avatar'));
  const names = namesOf(contact.fp);
  ui.convTitle.replaceChildren(...[titleContent(names), reportedMark(names)].filter(Boolean));
  ui.convTitle.classList.toggle('chain-name', names.verified);
  const claim = nameHint(contact.fp);
  ui.convClaim.replaceChildren(...(claim ? claim.childNodes : []));
  const lost = dropped.get(contact.fp), other = others.get(contact.fp);
  ui.convNote.textContent = [
    contact.pending ? `Waiting for ${displayName(contact.fp)} to accept your contact request. They read what you write here once they accept; a message waits for them up to 7 days.` : '',
    lost ? 'Some messages from this contact could not be checked and are not shown.' : '',
    other ? 'This contact also sent items this page cannot show yet (for example pictures or calls).' : ''
  ].filter(Boolean).join(' ');
  ui.convNote.hidden = !ui.convNote.textContent;
  ui.convDiagText.textContent = remote ? remoteDiagnostics.get(contact.fp) || '' : diagText(diags.get(contact.fp));
  ui.convDiag.hidden = !ui.convDiagText.textContent;
  ui.sendForm.hidden = !contact.salt;
  ui.notReady.hidden = !!contact.salt;
  ui.sendButton.disabled = !online || sending;
  ui.offlineNote.hidden = online;

  if (replyTo && replyTo.fp !== contact.fp) setReply(undefined);
  if (menuFor && menuFor.fp !== contact.fp) closeMenu();
  const conv = messages.filter(x => x.fp === contact.fp);
  // Web 0.1.89: reactions, deletions and hides apply to the message whose
  // content hash they name (actions.js); a hidden message is not drawn.
  const summary = reactionSummary(conv, ownFp);
  const { deleted, hidden } = deletions(conv, ownFp, hashOf);
  const shown = conv.filter(x => !isControl(x) && !hidden.has(hashOf(x))).sort(compareLocal);
  const drawn = drawnUpTo.get(contact.fp);
  const items = [];
  let day, newIncoming = 0;
  for (let i = 0; i < shown.length; i++) {
    const m = shown[i], next = shown[i + 1];
    const at = new Date(shownAt(m));          // the sender's time for an incoming message (0.1.104)
    if (!day || !sameDay(day, at)) { day = at; items.push(el('li', { className: 'message-day', text: dayLabel(at) })); }
    const mine = m.dir === 'out';
    const hash = hashOf(m);
    const gone = !!hash && deleted.has(hash);
    // A run: the next bubble is from the same side, the same day and within
    // 3 minutes — this one then drops its tail and its foot (shown on hover
    // or focus), so a run reads as one block.
    const run = !!next && next.dir === m.dir && sameDay(at, new Date(shownAt(next))) && Math.abs(shownAt(next) - shownAt(m)) < 180000;
    const when = el('time', { text: at.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) });
    when.dateTime = at.toISOString();
    const meta = el('div', { className: 'message-meta' }, when);
    if (mine && !gone) {
      const status = messageStatus(m);
      meta.append(setAttrs(el('span', { className: `message-status message-${status.replace(/ /g, '-')}`, text: STATUS_MARK[status] || '' }), { title: status, 'aria-label': status }));
    }
    // The sender's own clock is no longer a line under every bubble: it is
    // in the bubble's title and the menu's details.
    const bubble = el('div', { className: `message-bubble${gone ? ' message-gone' : ''}` });
    if (!mine && !gone) bubble.title = senderClockLabel(m.senderTs);
    const card = gone ? null : m.kind === 'transfer' ? transferCard(m) : payloadCard(m);
    if (gone) bubble.append(el('div', { className: 'message-text', text: mine ? 'You deleted this message.' : 'This message was deleted by the sender.' }));
    else if (card) bubble.append(card);
    else {
      const reply = parseReply(m.text);
      if (reply) bubble.append(el('div', { className: 'message-quote' }, el('span', { className: 'message-quote-who' }, untrusted(reply.sender === 'me' ? (mine ? 'You' : displayName(contact.fp)) : reply.sender)), el('span', { className: 'message-quote-text' }, untrusted(reply.quoted))));
      bubble.append(el('div', { className: 'message-text' }, untrustedLinked(reply ? reply.text : m.text)));
    }
    bubble.append(meta);
    const row = el('div', { className: 'message-row' }, bubble);
    const li = el('li', { className: `message ${mine ? 'message-out' : 'message-in'}${run ? ' message-run' : ''}` }, row);
    const chips = !gone && hash ? summary.get(hash) : null;
    if (chips) li.append(el('div', { className: 'message-reactions' }, ...chips.map(r => {
      const chip = setAttrs(el('button', { className: `reaction-chip${r.mine ? ' reaction-mine' : ''}`, text: r.count > 1 ? `${r.emoji} ${r.count}` : r.emoji }), { type: 'button', 'aria-pressed': String(r.mine), 'aria-label': `${r.emoji} ${r.count}${r.mine ? ', including you' : ''}` });
      chip.onclick = () => void react(m, r.emoji);
      return chip;
    })));
    if (!gone && !card && hash) wireMenu(row, bubble, m);
    if (drawn !== undefined && BigInt(m.seq) > drawn) { li.classList.add('message-new'); if (!mine) newIncoming++; }
    items.push(li);
  }
  if (!items.length) items.push(el('li', { className: 'message-none', text: contact.salt ? 'No messages yet. Say hello.' : 'No messages yet.' }));
  list.replaceChildren(...items);
  drawnUpTo.set(contact.fp, shown.reduce((mx, x) => (BigInt(x.seq) > mx ? BigInt(x.seq) : mx), drawn ?? -1n));
  if (scroll || atBottom) { list.scrollTop = list.scrollHeight; jumpNew = 0; }
  else jumpNew += newIncoming;
  updateJump();
}

// ── message actions (web 0.1.89) ───────────────────────────────────────
// The content hash of a 1:1 chat record (actions.js), cached per record.
function hashOf(m) {
  if (!m || (m.kind !== undefined && m.kind !== 'chat') || (m.dir !== 'in' && m.dir !== 'out')) return null;
  const key = `${m.fp}|${m.seq}`;
  if (!hashCache.has(key)) hashCache.set(key, messageHash(m, ownFp));
  return hashCache.get(key);
}
const reducedMotion = () => globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true;
function nearBottom() { const l = ui.messageList; return l.scrollHeight - l.scrollTop - l.clientHeight < 40; }
function updateJump() {
  if (!ui) return;
  const away = !nearBottom();
  ui.jumpButton.hidden = !away;
  ui.jumpCount.textContent = away && jumpNew > 0 ? String(jumpNew) : '';
}

// Long press (a touch held 450 ms without moving), right click, the
// keyboard's menu key / Enter on a focused bubble, or the "…" button open
// the menu. iOS Safari sends no contextmenu on a long press, hence the timer.
const LONG_PRESS_MS = 450;
function wireMenu(row, bubble, m) {
  bubble.tabIndex = 0;
  bubble.setAttribute('aria-haspopup', 'menu');
  const more = setAttrs(button('', () => openMenu(m, bubble), 'message-more'), { 'aria-label': 'Message actions', title: 'Message actions' });
  more.append(icon('more'));
  row.append(more);
  // A link inside the bubble keeps its own Enter and context menu (0.1.90).
  bubble.addEventListener('contextmenu', event => { if (event.target.closest('a, button')) return; event.preventDefault(); openMenu(m, bubble); });
  bubble.addEventListener('keydown', event => {
    if (event.target.closest('a, button')) return;   // a link (or a control, should a menu bubble hold one) keeps its own keys
    if (event.key === 'ContextMenu' || (event.key === 'F10' && event.shiftKey) || event.key === 'Enter') { event.preventDefault(); openMenu(m, bubble); }
  });
  let timer, x0 = 0, y0 = 0;
  const cancel = () => { clearTimeout(timer); timer = undefined; };
  bubble.addEventListener('pointerdown', event => {
    if (event.pointerType !== 'touch' || event.target.closest('a, button')) return;
    x0 = event.clientX; y0 = event.clientY;
    cancel();
    timer = setTimeout(() => { timer = undefined; openMenu(m, bubble); }, LONG_PRESS_MS);
  });
  bubble.addEventListener('pointermove', event => { if (timer && Math.hypot(event.clientX - x0, event.clientY - y0) > 10) cancel(); });
  for (const type of ['pointerup', 'pointercancel', 'pointerleave']) bubble.addEventListener(type, cancel);
}

let menuAnchor;                          // the bubble the open menu belongs to (focus goes back to it)
function openMenu(m, anchor) {
  // a press that outlived a redraw belongs to a bubble no longer shown
  if (!ui || !isOpen() || !anchor?.isConnected) return;
  menuFor = m; menuAnchor = anchor;
  const hash = hashOf(m), mine = m.dir === 'out';
  const summary = reactionSummary(messages.filter(x => x.fp === m.fp), ownFp);
  const at = new Date(m.at);
  const details = mine
    ? `Sent ${at.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })} · ${messageStatus(m)}`
    : `Received ${at.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })} · ${senderClockLabel(m.senderTs)}`;
  const emojis = el('div', { className: 'message-menu-emojis' }, ...REACTION_EMOJIS.map(e => {
    const on = ownReactionOn(summary, hash, e);
    const b = setAttrs(el('button', { className: `menu-emoji${on ? ' menu-emoji-on' : ''}`, text: e }), { type: 'button', role: 'menuitemcheckbox', 'aria-checked': String(on), 'aria-label': on ? `Remove ${e}` : `React ${e}` });
    b.disabled = !online;
    b.onclick = () => { closeMenu(); void react(m, e); };
    return b;
  }));
  const item = (iconName, label, onClick, className = '') => {
    const b = setAttrs(button('', () => { closeMenu(); onClick(); }, `menu-item ${className}`.trim()), { role: 'menuitem' });
    b.append(icon(iconName), el('span', { text: label }));
    return b;
  };
  const rows = [item('reply', 'Reply', () => setReply(m)), item('copy', 'Copy', () => void copyMessage(m))];
  if (mine) rows.push(item('trash', 'Delete for everyone', () => void deleteMessage(m, true), 'menu-danger'));
  rows.push(item('trash', 'Delete on this device', () => void deleteMessage(m, false), 'menu-danger'));
  if (mine && !online) rows[2].disabled = true;     // sending waits for the network
  ui.menu.replaceChildren(emojis, el('div', { className: 'message-menu-items' }, ...rows), el('p', { className: 'message-menu-details', text: details }));
  ui.menuLayer.hidden = false;
  // Above the bubble when there is room, else below it; kept inside the
  // conversation horizontally.
  const wrap = ui.messageWrap.getBoundingClientRect(), box = anchor.getBoundingClientRect(), menu = ui.menu.getBoundingClientRect();
  const above = box.top - wrap.top - menu.height - 8;
  const top = above >= 8 ? above : Math.min(box.bottom - wrap.top + 8, wrap.height - menu.height - 8);
  const left = Math.max(8, Math.min(m.dir === 'out' ? box.right - wrap.left - menu.width : box.left - wrap.left, wrap.width - menu.width - 8));
  ui.menu.style.top = `${Math.max(8, top)}px`;
  ui.menu.style.left = `${left}px`;
  (ui.menu.querySelector('button:not([disabled])') || ui.menu).focus();
}
function closeMenu() {
  if (!ui) return;
  const back = menuAnchor;
  const wasOpen = !ui.menuLayer.hidden;
  menuFor = undefined; menuAnchor = undefined;
  ui.menuLayer.hidden = true;
  ui.menu.replaceChildren();
  if (wasOpen && back?.isConnected) back.focus();
}

function setReply(m) {
  replyTo = m;
  if (!ui) return;
  ui.replyBar.hidden = !m;
  if (!m) { ui.replyText.textContent = ''; return; }
  const reply = parseReply(m.text);
  const body = reply ? reply.text : m.text;
  ui.replyText.replaceChildren(el('strong', { text: m.dir === 'out' ? 'You' : displayName(m.fp) }), ' ', untrusted([...body].slice(0, 80).join('')));
  ui.composer.focus();
}

async function copyMessage(m) {
  const reply = parseReply(m.text);
  try { await navigator.clipboard.writeText(reply ? reply.text : m.text); feedback.sendStatus = 'Copied.'; }
  catch { feedback.sendStatus = 'This browser did not allow copying.'; }
  setTimeout(() => { if (ui?.sendStatus.textContent === 'Copied.') feedback.sendStatus = ''; }, 2000);
}

// A reaction or a delete notice to this contact: a record of its `kind`,
// published with the contact's pending set like any message (the group
// control messages' path, prepareControl), applied here at once.
// `stored` is called once the record is in `messages` (before the publish).
// Answers '' or why this person cannot get it now, as sendPayload does.
async function sendAction(fp, text, kind, stored) {
  if (!isOpen()) throw new Error('Messages is not open.');
  if (!online) throw new Error(OFFLINE_SEND_TEXT);
  const gen = generation, contact = chatPeerOf(fp);     // a pending request's chat too (0.1.99)
  if (!contact?.salt) throw new Error('Messaging with this contact is not ready yet.');
  const message = { seq: takeSeq(), fp, dir: 'out', text, ts: nowSeconds(), at: Date.now(), kind };
  // Drawn at once, then kept (0.1.105, see send below).
  messages.push(message);
  stored?.();
  render();
  try { await persist([message]); }
  catch (error) { if (gen === generation) { unshow(message); render(); } throw error; }
  if (gen !== generation) throw new Error('Messages is not open.');
  unpublished.add(fp);
  let why = '';
  try { await publishOutbox(contact, gen); } catch (error) { if (isNoKeyError(error)) why = sendFailureText(error); /* retried by sync */ }
  if (gen === generation) { if (why) feedback.sendStatus = why; render(); }
  return why;
}

// A second tap on the same reaction before the first one is stored would
// read the same on/off state and send the same op again: it waits (0.1.90).
const reacting = new Set();
async function react(m, emoji) {
  if (remote) return requestView('messageReact', { fp: m.fp, seq: m.seq, emoji });
  const hash = hashOf(m);
  if (!hash || !online) { if (!online) feedback.sendStatus = OFFLINE_SEND_TEXT; return; }
  const busy = `${hash} ${emoji}`;
  if (reacting.has(busy)) return;
  reacting.add(busy);
  try {
    const summary = reactionSummary(messages.filter(x => x.fp === m.fp), ownFp);
    const op = ownReactionOn(summary, hash, emoji) ? 'remove' : 'add';
    await sendAction(m.fp, buildReaction(hash, emoji, op), 'reaction', () => reacting.delete(busy));
  } catch (error) { if (ui) feedback.sendStatus = error.message; logFailure('A reaction was not sent', error); if (!ui) throw error; }
  finally { reacting.delete(busy); }
}

// ── payment cards (web 0.1.90; design 2026-10-09-connect-nodus-in-chat) ──
// A card is a CLAIM: its words come from this device's own history
// (transferVerdict), never from the card. The amount is shown only next to
// that verdict.
// No word of the card reaches these lines: a chain is named only from this
// fixed list (red-team 2026-10-09 finding 4), anything else is "another network".
const KNOWN_CHAINS = { cellframe: 'Cellframe', ethereum: 'Ethereum', eth: 'Ethereum', bsc: 'BNB Smart Chain', solana: 'Solana', sol: 'Solana', tron: 'TRON', trx: 'TRON' };
const TRANSFER_TEXT = {
  // "Received" only for a coin of this wallet that was proven; the block and who paid stay what one node reported
  confirmed: (m, v) => (m.dir === 'in' ? `Received · block ${v.height} and who paid: reported by one node` : `Sent · block ${v.height}`),
  checking: () => 'One node reports this payment. It is being checked — not received until this says so',
  // also when the wallet has already spent the coin: it cannot be proven any more
  reported: () => 'Reported by one node. It could not be checked here (also when you have already spent it) — do not rely on this card',
  pending: m => (m.dir === 'in' ? 'Not on the chain yet — not received until this says so' : 'Waiting for the chain'),
  // Neutral words: a payment from a shared vault is honest but carries the
  // vault as its payer (finding 6) — it is still not confirmed here.
  mismatch: () => 'Not confirmed by your account history — do not rely on this card',
  duplicate: () => 'A copy of a payment card shown above — not a second payment',
  unchecked: () => 'Could not be found in what this Nodus node keeps — not confirmed',
  unverifiable: (m, v) => `A payment on ${Object.hasOwn(KNOWN_CHAINS, v.chain) ? KNOWN_CHAINS[v.chain] : 'another network'} — it cannot be checked here`
};
function transferVerdictOf(m) {
  const card = parseTransfer(m.text);
  if (!card || card.chain !== 'nodus') return { card, verdict: { state: 'unverifiable', chain: card?.chain || '' } };
  return { card, verdict: cardVerdict(m) || { state: 'pending' } };
}
function transferCard(m) {
  const { card, verdict } = transferVerdictOf(m);
  // The amount only when it is a well-formed NODUS amount; another chain's
  // card shows no amount at all (its token label is the sender's text).
  const nodus = card?.chain === 'nodus';
  const amount = nodus ? (nodusUnits(card.amount) !== null ? `${card.amount} NODUS` : '? NODUS') : '';
  const node = el('div', { className: `transfer-card transfer-${verdict.state}` },
    el('span', { className: 'transfer-title', text: m.dir === 'in' ? 'Payment to you' : 'Payment' }),
    amount ? el('span', { className: 'transfer-amount', text: amount }) : null,
    el('span', { className: 'transfer-state', text: TRANSFER_TEXT[verdict.state](m, verdict) }));
  if (verdict.state !== 'confirmed') node.setAttribute('title', 'The card was written by the sender. Only "Received · block …" means it reached your address.');
  // Not settled yet: checked against this device's history at once.
  if (nodus && ['pending', 'unchecked', 'checking', 'reported'].includes(verdict.state) && validNodusCard(card)) {
    node.append(button('Check now', () => {
      if (['unchecked', 'reported'].includes(transferVerdicts.get(cardKey(m))?.state)) transferVerdicts.delete(cardKey(m));
      void checkTransfers(generation, { force: true });
    }, 'secondary small transfer-check'));
  }
  return node;
}

// The rows of this wallet's own address history that the wanted wires need, newest first, up to TRANSFER_HISTORY_PAGES pages.
// `entry`: asked at a node the wallet came with (src/nodus/client.js atEntry). -> { entries, enabled, more }; a page that closed
// meanwhile ends the reading (the caller looks at the generation).
async function readTransferRows(gen, wires, { entry = false } = {}) {
  const entries = [];
  let enabled = true, more = false, before;
  for (let page = 0; page < TRANSFER_HISTORY_PAGES; page++) {
    const answer = await nodusClient.addrHistory(before ? { before, limit: 100 } : { limit: 100 }, entry ? { entry: true } : undefined);
    if (gen !== generation) break;
    entries.push(...answer.entries);
    // A node with its index off still answers the rows it holds
    // (history.js): those are judged; nothing more will come.
    if (answer.enabled === false) { enabled = false; more = false; break; }
    more = answer.entries.length === 100;
    if (!more) break;
    // Read on while a wanted wire is missing, or while one ends this page
    // (its other coins may begin the next: finding 5).
    const last = answer.entries[answer.entries.length - 1];
    const missing = [...wires].some(w => !entries.some(e => e.wire === w));
    if (!missing && !wires.has(last.wire)) { more = false; break; }
    before = { h: String(last.h), i: String(last.i), q: String(last.q) };
  }
  return { entries, enabled, more };
}
// A wire whose rows may continue past what was read cannot be judged.
const cutWire = ({ entries, more }) => (more && entries.length ? entries[entries.length - 1].wire : null);

// The cards whose verdict is not final yet are checked against ONE page
// set of this device's own address history (owner-gated, one node — the
// wallet balance's trust), at most once a minute, after a check round.
async function checkTransfers(gen, { force = false } = {}) {
  if (remote) { if (force) return requestView('transferCheck', {}); return; }
  if (!isOpen() || !nodusClient?.historyReadable) return;
  // "Check now" while a check runs: one more, forced, right after it (0.1.96).
  if (transferChecking) { if (force) transferAgain = true; return; }
  const open = messages.filter(m => m.kind === 'transfer' && (m.dir === 'in' || m.dir === 'out'))
    .map(m => ({ m, card: parseTransfer(m.text) }))
    .filter(({ m, card }) => validNodusCard(card) && !TRANSFER_FINAL.includes(cardVerdict(m)?.state))
    .sort((a, b) => compareLocal(a.m, b.m));
  if (!open.length || (!force && Date.now() < transferCheckAt)) return;
  transferChecking = true; transferCheckAt = Date.now() + TRANSFER_CHECK_MS;
  let entries = [], enabled = true, more = false, read = false, atEntry = false;
  try {
    // whether these rows are an entry node's: the session was at the same one before and after
    const isEntry = nodusClient.verifier?.isEntry, at = () => nodusClient.serverFingerprint?.() ?? '', from = at();
    ({ entries, enabled, more } = await readTransferRows(gen, new Set(open.map(o => o.card.wire))));
    atEntry = typeof isEntry !== 'function' || (from !== '' && from === at() && isEntry(from) === true);
    read = gen === generation;                // closed meanwhile: nothing is judged
  } catch (error) {
    if (gen === generation) {
      logCheck(`Payment cards: the account history could not be read (${errorText(error)})`, true);
      // A history that keeps failing ends the wait too, after the same hour
      // (only cards not settled: a settled one is never in `open`).
      let moved = false;
      for (const { m } of open) if (Date.now() - Number(m.at || 0) > TRANSFER_PENDING_MAX_MS) { transferVerdicts.set(cardKey(m), { state: 'unchecked' }); moved = true; }
      if (moved) render();
    }
  }
  try {
    if (!read || gen !== generation) return;
    const cut = cutWire({ entries, more });
    let moved = false;
    const waiting = [];
    const received = [];      // received cards the history names: each still needs a coin of this wallet that was proven
    for (const { m, card } of open) {
      let v;
      if (card.wire === cut) v = { state: 'unchecked' };
      else v = transferVerdict(card, entries, { incoming: m.dir === 'in', counterparty: m.fp, ownFp });
      // Not found while the node's index is off (finding 3), or still not on
      // the chain an hour after the card arrived (the index starts later, or
      // it is past what is read): stop asking.
      if (v.state === 'pending' && (!enabled || Date.now() - Number(m.at || 0) > TRANSFER_PENDING_MAX_MS)) v = { state: 'unchecked' };
      // One node's history says a payment to this wallet arrived: that is a report, not yet "Received" (plan section 9)
      // (it is not stored as a verdict until a coin stands for it: nothing shows "Received" meanwhile)
      if (v.state === 'confirmed' && m.dir === 'in') { received.push({ m, card, height: v.height }); continue; }
      if (v.state !== transferVerdicts.get(cardKey(m))?.state) { transferVerdicts.set(cardKey(m), v); moved = true; }
      if (v.state === 'pending') waiting.push(card.wire.slice(0, 8));
    }
    // The coins this wallet proved; asked for only when a received card waits for one
    const proved = received.length ? await provenCoins() : null;
    if (gen !== generation) return;
    // One payment, one card (0.1.96, BUGS W-06): among the confirmed cards of
    // one direction naming one wire, the EARLIEST is the payment and every
    // other is a copy — whatever order they were confirmed in, kept or not.
    // A received card the history names counts as confirmed here, before its coin is known.
    const cardsNow = messages.filter(m => m.kind === 'transfer' && (m.dir === 'in' || m.dir === 'out'))
      .map(m => ({ key: cardKey(m), dir: m.dir, wire: parseTransfer(m.text)?.wire, order: BigInt(m.seq), state: received.some(r => r.m === m) ? 'confirmed' : cardVerdict(m)?.state }));
    const copies = new Set(copyCards(cardsNow));
    for (const key of copies) { transferVerdicts.set(key, { state: 'duplicate' }); moved = true; }
    // One coin, one card: the received cards that are not copies, in the order they arrived, take the proven coins that no
    // earlier card (this session's or a kept verdict) stands for
    const standing = received.filter(r => !copies.has(cardKey(r.m))).sort((a, b) => compareLocal(a.m, b.m));
    if (standing.length) {
      const taken = new Set();
      for (const m of messages) { const v = m.kind === 'transfer' && !standing.some(r => r.m === m) ? cardVerdict(m) : undefined; if (v?.state === 'confirmed' && v.coin) taken.add(v.coin); }
      const coinsFor = list => matchProvenCoins(list.map(({ m, card, height }) => ({ key: cardKey(m), units: String(nodusUnits(card.amount)), height })), proved?.book, taken);
      let coins = coinsFor(standing);
      const matched = new Set(coins.keys());
      // Nothing but the amount connects a card with a coin, and the block that keeps an OLDER coin of the same amount out is the
      // history's word. So a learned node's history is not enough for "Received": an entry node must name the same payment, and
      // its block counts (plan 6.8 use 2). It is asked only when a card has found a coin.
      if (matched.size && !atEntry) {
        const asked = standing.filter(r => matched.has(cardKey(r.m)));
        let rows = { entries: [], more: false };
        try { rows = await readTransferRows(gen, new Set(asked.map(r => r.card.wire)), { entry: true }); }
        catch (error) { logCheck(`Payment cards: no entry node could be asked (${errorText(error)})`, true); }
        if (gen !== generation) return;
        const borne = asked.filter(r => {
          const v = r.card.wire === cutWire(rows) ? null : transferVerdict(r.card, rows.entries, { incoming: true, counterparty: r.m.fp, ownFp });
          if (v?.state === 'confirmed') r.height = v.height;
          return v?.state === 'confirmed';
        });
        if (borne.length < asked.length) logCheck(`Payment cards: ${asked.length - borne.length} not borne out by an entry node`, true);
        coins = coinsFor(borne);
      }
      for (const { m, height } of standing) {
        const key = cardKey(m), coin = coins.get(key);
        // no coin yet: being checked while proofs are still to come; "reported" when nothing is left to prove (the coin was
        // spent again, or none is listed) or an hour has passed since the card arrived
        const nothingLeft = (proved !== null && proved.waiting === 0 && !matched.has(key)) || Date.now() - Number(m.at || 0) > TRANSFER_PENDING_MAX_MS;
        const verdict = coin ? { state: 'confirmed', height, coin } : { state: nothingLeft ? 'reported' : 'checking' };
        if (JSON.stringify(verdict) !== JSON.stringify(transferVerdicts.get(key))) { transferVerdicts.set(key, verdict); moved = true; }
      }
    }
    // Every card whose verdict is now final and differs from what is stored.
    const toKeep = messages.filter(m => m.kind === 'transfer' && TRANSFER_KEPT.includes(transferVerdicts.get(cardKey(m))?.state) &&
      transferVerdicts.get(cardKey(m)).state !== keptVerdict(m)?.state);
    // What this check read, for the session log (a card that stays
    // "waiting" can be traced: was its wire among the rows read?).
    logCheck(`Payment cards: ${open.length} checked against ${entries.length} history rows${enabled ? '' : ' (the node keeps no history index)'}${more ? ', more rows not read' : ''}; settled ${toKeep.length}${waiting.length ? `; not found yet: ${waiting.join(', ')}` : ''}`);
    if (moved) render();
    // Saving is not reading: its own failure, its own log line; the verdicts
    // shown stay (they are this session's) and are saved by a later check.
    try { await saveVerdicts(toKeep); }
    catch (error) { logCheck(`Payment cards: a verdict could not be saved on this device (${errorText(error)})`, true); }
  } finally {
    transferChecking = false;
    if (transferAgain && gen === generation) { transferAgain = false; void checkTransfers(gen, { force: true }); }
  }
}
// The coins of this wallet, listed by the node and proven (plan section 9, row "New incoming coin"; src/nodus/coin-proofs.js
// proveCoins), and the book of what was proven. A coin proven before by the wallet's own screens is in the book already.
// -> { book, waiting }: `waiting` is how many listed coins are still not proven (1 when that could not be told: a listing or
// a proof that failed); null when this surface has no proofs.
async function provenCoins() {
  const proofs = nodusClient?.verifier?.proofs;
  if (!proofs?.book || typeof proofs.proveCoins !== 'function') return null;
  if (!nodusClient.proofable) return { book: proofs.book, waiting: 1 };
  try {
    const before = nodusClient.serverFingerprint?.() ?? '';
    const listing = await nodusClient.list();
    // the node that gave the list: known only when the session was at the same node before and after the question
    const lister = before === (nodusClient.serverFingerprint?.() ?? '') ? before : '';
    const out = await proofs.proveCoins(parseCoins(listing), { complete: listing.truncated !== true, height: listing.tip ?? null, lister });
    return { book: proofs.book, waiting: out.unavailable ? Math.max(1, out.checking.length) : out.checking.length };
  } catch (error) {
    logCheck(`Payment cards: the coins could not be proven (${errorText(error)})`, true);
    return { book: proofs.book, waiting: 1 };
  }
}
// The final verdicts onto the CURRENT stored records (never a copy taken
// before a network wait), set in the page first so a copy made meanwhile
// (markDelivered / markPublished) carries them, then saved (0.1.96, W-06).
async function saveVerdicts(list) {
  const updated = [];
  for (const m of list) {
    const i = messages.findIndex(x => x.seq === m.seq && x.fp === m.fp);
    const v = transferVerdicts.get(cardKey(m));
    if (i < 0 || !v || !TRANSFER_KEPT.includes(v.state)) continue;
    messages[i] = { ...messages[i], verdict: v.state === 'confirmed' ? { state: 'confirmed', height: v.height, ...(v.coin ? { coin: v.coin } : {}) } : { state: v.state } };
    updated.push(messages[i]);
  }
  if (updated.length) await persist(updated);
}

// The chat list line for a payment card: the verdict, never the card's word.
function transferPreview(m) {
  const { verdict } = transferVerdictOf(m);
  return verdict.state === 'confirmed' ? (m.dir === 'in' ? 'Payment received' : 'Payment sent')
    : verdict.state === 'duplicate' ? 'Copy of a payment card' : 'Payment card (not confirmed)';
}

function payFromChat() {
  if (!payAvailable || !isOpen() || !selectedFp || !chatPeerOf(selectedFp) || typeof host.payContact !== 'function') return;
  payFor = { fp: selectedFp, at: Date.now() };
  if (remote) void requestView('payStart', { fp: selectedFp });
  host.payContact(selectedFp);
}

// The wallet's NODUS transfer was accepted by the network (src/app.js
// confirm-send): if it was started from a chat with that recipient (this
// session, within PAY_WINDOW_MS), its card goes into that chat once.
async function onNodusSent(detail) {
  const pending = payFor;
  if (!pending || !isOpen() || !detail || detail.to !== pending.fp || Date.now() - pending.at > PAY_WINDOW_MS) return;
  payFor = undefined;
  let text;
  try { text = buildTransfer({ amount: String(detail.amount), wire: String(detail.wire), to: pending.fp, name: displayName(pending.fp) }); }
  catch (error) { logFailure('The payment card could not be written', error); return; }
  try { await sendAction(pending.fp, text, 'transfer'); void checkTransfers(generation, { force: true }); }
  catch (error) { logFailure('The payment card was not sent', error); }
}

// Own message, "for everyone": the app's delete notice to the contact (their
// app shows "deleted by the sender"; a copy they already made is theirs).
// Any message, "on this device": a local mark only, never sent.
async function deleteMessage(m, everyone) {
  if (remote) return requestView('messageDelete', { fp: m.fp, seq: m.seq, everyone });
  const hash = hashOf(m);
  if (!hash) return;
  try {
    if (everyone) {
      if (m.dir !== 'out') return;
      const why = await sendAction(m.fp, buildDelete([hash]), 'delete');
      feedback.sendStatus = why || 'Deleted. Their app hides it too; a copy they already made cannot be taken back.';
    } else {
      const gen = generation;
      const mark = { seq: takeSeq(), fp: m.fp, dir: 'local', kind: 'hide', target: hash, at: Date.now() };
      await persist([mark]);
      if (gen !== generation) return;
      messages.push(mark);
      if (replyTo === m) setReply(undefined);
      render();
      feedback.sendStatus = 'Deleted on this device.';
    }
  } catch (error) { if (ui) feedback.sendStatus = error.message; logFailure('A message was not deleted', error); if (!ui) throw error; }
}

function fillOwnAvatar() {
  if (!ui || !ownFp) return;
  const p = ownProfile || {};
  ui.ownAvatar.className = `contact-avatar avatar-large avatar-${parseInt(ownFp[0], 16) % 6}`;
  fillAvatar(ui.ownAvatar, initials(ownFp, chainNameOf(ownFp)), p.avatar_base64);
  ui.avatarRemove.hidden = !p.avatar_base64;
}

function fillProfile() {
  const p = ownProfile || {};
  fields.bio = p.bio || ''; fields.location = p.location || ''; fields.website = p.website || '';
  fillOwnAvatar();
  fillNameLine();
}

// The names line of "Your ID & profile" (also refreshed when the own chain
// name arrives, without touching the edit fields).
function fillNameLine() {
  if (!ui) return;
  const p = ownProfile || {};
  const line = ui.profileName;
  line.replaceChildren();
  // HF-4 (design R6): the chain name and the profile name are two different
  // things and are labelled as such.
  // A name kept on this device is shown at once, without the confirmed
  // mark, until this session's lookup confirms it (ensureChainName).
  const chain = chainNameOf(ownFp);
  line.append(chain
    ? el('span', {}, 'Your chain name: ', el('strong', { className: ownNameConfirmed ? 'chain-name' : '', text: chain }),
      ownNameConfirmed ? '' : chainNameReported.has(ownFp) ? ` ${REPORTED_TEXT}` : ' (saved on this device)')
    : 'You have no chain name.', el('br'));
  if (p.name) line.append('Your profile name (in the network directory, not on the chain): ', untrusted(p.name, undefined, { name: true }));
  else if (p.claimed_name) line.append('Name on your profile (not verified — its lookup record does not point to you): ', untrusted(p.claimed_name, undefined, { name: true }));
  else line.append('Your profile has no name.');
  if (p.website) { const link = website(p.website); if (link) line.append(el('br'), 'Website: ', link); }
}

// ── actions ────────────────────────────────────────────────────────────
async function accept(request) {
  // The time of the request that is shown goes with the action: the worker
  // holds the request itself (and its salts, which never cross), and refuses
  // when it holds another one by then (action 'contactAccept').
  if (remote) return requestView('contactAccept', { fp: request.sender, timestamp: request.timestamp });
  const gen = generation, fp = request.sender;
  if (!online) { feedback.requestsStatus = 'Requests can be answered once Messages is connected to the network.'; return; }
  if (accepting.has(fp)) return;
  const response = request.acceptance === true && request.message === CONTACT_ACCEPTED_MSG;
  const token = { removed: false }, originalContact = contactOf(fp);
  const current = () => gen === generation && isOpen() && !token.removed &&
    requests.some(r => r.sender === fp && String(r.timestamp) === String(request.timestamp) && r.salt === request.salt &&
      r.acceptance === request.acceptance && r.message === request.message) &&
    (!originalContact || contactOf(fp) === originalContact) &&
    (!response || !state.outgoing.some(o => o.fp === fp) || responseAnswers(state.outgoing.find(o => o.fp === fp), request));
  if (!current()) return;
  accepting.set(fp, token);
  feedback.requestsStatus = originalContact ? 'Reconnecting…' : 'Accepting…';
  let marked = false;                  // this attempt made (and saved) the "accepting" mark
  try {
    const sent = sentOf(request);
    let salt = sent ? sent.salt : undefined;
    if (salt !== undefined && sent.removed) token.removed = true;
    if (salt === undefined) {
      if (!await ensureProfile(fp)) { if (gen === generation) feedback.requestsStatus = "This person's account could not be read right now. Try again in a minute."; return; }
      if (!current()) return;
      // A known contact never adopts an untrusted incoming offer. If its
      // established salt is missing, only the existing authenticated salt
      // reconciliation path may recover it; an unreadable read waits.
      const contact = contactOf(fp);
      salt = contact ? contact.salt : response ? acceptedSalt(state.outgoing.find(o => o.fp === fp), request) : request.salt;
      if (!salt) {
        const result = await core.saltReconcile(fp, null);
        if (!current()) return;
        if (result.status === 'wait' || !result.salt) {
          feedback.requestsStatus = 'The established messaging salt could not be read. Try again in a minute.';
          return;
        }
        salt = result.salt;
      }
      if (!current()) return;
      // An orphan acceptance needs consent, but is already a response:
      // never acknowledge it with a reciprocal acceptance.
      if (!response) {
        if (!requestIsNewer(request.timestamp, requestRecovery.handledRequests[fp])) return;
        // The acceptance names the request it answers: a request the module
        // read always carries its offered salt (nc_requests_get).
        if (!request.salt) { feedback.requestsStatus = 'Accepting failed. Try again in a minute.'; return; }
        // A mark an earlier, uncertain attempt left for this request stays
        // whatever this attempt ends with: only a mark made here is taken back.
        const markedBefore = String(requestRecovery.acceptingRequests[fp]) === String(request.timestamp);
        const undo = setRequestClock('acceptingRequests', fp, request.timestamp);
        await persist([], undo);       // no network acceptance before storage
        marked = !markedBefore;
        if (!current()) return;
        // Re-read the established salt after storage/profile awaits: the
        // normal sync may have reconciled it while the approval was waiting.
        if (contactOf(fp)?.salt) salt = contactOf(fp).salt;
        await core.requestAccept(fp, salt, request.salt);
        if (gen !== generation) return;
        acceptanceSent.set(fp, { timestamp: request.timestamp, salt, answers: request.salt, removed: token.removed });
      }
    }
    if (gen !== generation) return;
    // A local removal while a reply was in flight stays a removal. The
    // handled receipt still prevents the old ordinary request reappearing.
    const undos = [];
    if (!token.removed && (!originalContact || contactOf(fp) === originalContact)) undos.push(prepareContactApproval(fp, salt));
    if (!response) {
      undos.push(setRequestClock('handledRequests', fp, request.timestamp));
      undos.push(setRequestClock('acceptingRequests', fp, undefined));
    }
    if (contactOf(fp)) invalidateContactSalt(fp);
    await persist([], () => { for (const undo of undos.reverse()) undo(); });
    if (gen !== generation) return;
    acceptanceSent.delete(fp);
    requests = requests.filter(r => r.sender !== fp || String(r.timestamp) !== String(request.timestamp));
    // Explicitly accepting a response also withdraws our own original
    // ordinary request, just as completing a pending outgoing request does.
    if (response) {
      if (!state.outgoing.some(o => o.fp === fp)) {
        try { await core.requestCancel(fp); } catch { /* expires on its own */ }
      }
      if (gen !== generation) return;
    }
    feedback.requestsStatus = token.removed
      ? 'The contact remains removed from this device.'
      : originalContact ? 'Contact reconnected.' : 'Contact added.';
    if (contactOf(fp)) markRead(fp);
    render();
    await publishContacts(gen);
  } catch (error) {
    // Nothing left this device (no key found, the person's account unread,
    // the clock, nothing sent): the "accepting" mark is taken back, so the
    // request is answered later as a fresh one and not offered as a retry.
    // After "not confirmed", or "busy" from the store, the mark stays: the
    // acceptance may have arrived (plan 4.4).
    if (gen === generation && marked && error?.nothingSent === true && !sentOf(request)) {
      // A failed save puts the mark back in memory (the store runs the undo),
      // so the screen and the saved state stay the same.
      const back = setRequestClock('acceptingRequests', fp, undefined);
      try { await persist([], back); } catch (saveError) { logFailure('The acceptance mark could not be taken back', saveError); }
    }
    if (gen === generation) {
      const sent = !!sentOf(request);
      if (sent && !requests.some(r => r.sender === fp && u64(r.timestamp) >= u64(request.timestamp))) requests.push({ ...request });
      for (const r of requests) if (r.sender === fp && String(r.timestamp) === String(request.timestamp)) {
        r.retry = sent || String(requestRecovery.acceptingRequests[fp]) === String(request.timestamp);
        r.saveOnly = sent;
      }
      feedback.requestsStatus = sent
        ? explain(error, 'The reply was sent, but the result could not be saved. Retry saves it without sending another reply.')
        : explain(error, 'Accepting failed. Try again in a minute.');
      render();
    }
    if (!ui) throw error;
  } finally {
    if (gen === generation && token.removed && ['Accepting…', 'Reconnecting…'].includes(feedback.requestsStatus)) {
      feedback.requestsStatus = 'The contact remains removed from this device.';
    }
    if (accepting.get(fp) === token) accepting.delete(fp);
  }
}

async function decline(request) {
  if (remote) return requestView('contactDecline', { fp: request.sender });
  if (accepting.has(request.sender)) return;
  // Local only: the request is hidden on this device for 7 days (as the app)
  // and expires on the network; once per sender (text.js addDeclined, W-07).
  state.declined = addDeclined(state.declined, request.sender, nowSeconds());
  requests = requests.filter(r => r.sender !== request.sender);
  render();
  try { await persist(); } catch (error) { feedback.requestsStatus = error.message; if (!ui) throw error; }
}

async function withdraw(fp) {
  if (remote) return requestView('contactWithdraw', { fp });
  const gen = generation;
  if (!online) { feedback.requestsStatus = 'A request can be withdrawn once Messages is connected to the network.'; return; }
  try {
    await core.requestCancel(fp);
    if (gen !== generation) return;
    state.outgoing = state.outgoing.filter(o => o.fp !== fp);
    await persist();
    if (gen === generation) { feedback.requestsStatus = 'Request withdrawn.'; render(); }
  } catch (error) { if (gen === generation) feedback.requestsStatus = explain(error, 'Withdrawing failed. Try again in a minute.'); if (!ui) throw error; }
}

// "Remove contact" (the app's dna_handle_remove_contact, dna_engine_contacts.c:
// 205-270, without its network half): pressed once it asks to confirm, the
// second press removes the contact ON THIS DEVICE (text.js removeContact).
// The messages with them stay on this device (hidden; shown again if they
// are added again). The own contact list on the network is NOT rewritten:
// the core only adds to it (nc_core.h nc_contactlist_add, merge-only), so
// other devices and the DNA Connect app keep listing the person; this
// device remembers the removal (state.removed) and does not take them back
// from that list.
async function removeContactAction(fp, { confirmed = false } = {}) {
  if (!isOpen() || !contactOf(fp)) return;
  if (!confirmed && removeArmed !== fp) {
    removeArmed = fp;
    feedback.contactsStatus = 'Remove this contact from this device? Your messages with them stay on this device and come back if you add them again. Your other devices and the DNA Connect app still list them.';
    render();
    return;
  }
  removeArmed = undefined;
  if (remote) { render(); return requestView('contactRemove', { fp, confirmed: true }); }
  const name = displayName(fp);
  removeContact(state, fp);
  // Cancel even an approval that began before polling recovered this
  // contact. A completed reply still needs its receipt saved, without
  // undoing this removal on completion or on a same-session save retry.
  const approval = accepting.get(fp), sent = acceptanceSent.get(fp);
  if (approval) approval.removed = true;
  if (sent) sent.removed = true;
  for (const map of [unpublished, saltChecked, dropped, others, lastRead, diags, chainNames, chainAsked, chainTried, kept, profiles]) map.delete(fp);
  for (const key of [...blobs.keys()]) if (key.startsWith(`${fp}|`)) blobs.delete(key);
  if (selectedFp === fp) selectedFp = undefined;
  render();
  notifyVaultHost();
  try {
    await persist();
    if (isOpen()) feedback.contactsStatus = `${name} was removed from your contacts on this device.`;
  } catch (error) {
    if (isOpen()) feedback.contactsStatus = `${name} was removed for now, but this device could not save the change (${error instanceof StorageError ? error.message : 'storage failed'}). They may come back after you lock.`;
    if (!ui) throw error;
  }
}

// The add dialog's chain-name result (addResolved): shown, with the button
// naming who the request goes to, or hidden with the plain button.
function showAddResolved() {
  if (!ui) return;
  const r = addResolved;
  ui.addResolved.hidden = !r;
  ui.addResolvedText.textContent = r ? `${r.name} belongs to ${shortId(r.owner)}${r.reported ? ` ${REPORTED_TEXT}` : ''}. Full ID:` : '';
  ui.addResolvedId.textContent = r ? r.owner : '';
  ui.addSubmit.textContent = r ? `Send request to ${r.name}` : ADD_SUBMIT_TEXT;
}

// Add a contact by ID, or by chain name in two presses: the first only looks
// the name up (chain-names.js resolveContactName — the wallet's NODUS-send
// lookup) and shows the name, the ID it belongs to and the wallet's
// look-alike caution; the button then reads "Send request to <name>" and the
// next press sends to that ID. A request never goes to a name the user has
// not seen resolved; editing the box drops the shown result. The owner ID
// is checked like a typed ID (own ID, already a contact, already requested)
// before it is shown and again before sending.
async function addContact(event) {
  if (remote) {
    event.preventDefault();
    if (adding) return;
    adding = true; ui.addSubmit.disabled = true; ui.addStatus.dataset.state = '';
    const gen = generation, typed = fields.addId;
    try {
      const sent = await requestView('contactAdd', { input: typed, note: fields.addNote, confirmed: addResolved?.owner });
      // The text of the result comes with the worker's state; its mark (done,
      // refused, or none for "check the name") is this window's.
      if (gen === generation && ui) ui.addStatus.dataset.state = sent?.sent ? 'done' : sent ? '' : 'error';
      if (gen === generation && sent?.sent && fields.addId === typed) { fields.addId = ''; fields.addNote = ''; }
    } finally { if (gen === generation) { adding = false; if (ui) { showAddResolved(); ui.addSubmit.disabled = !online; } } }
    return;
  }
  event.preventDefault();
  if (adding) return;
  const gen = generation;
  adding = true; if (ui) { ui.addSubmit.disabled = true; ui.addStatus.dataset.state = ''; }
  try {
    const typed = parseContactInput(fields.addId);
    let fp = typed.fp;
    if (typed.name) {
      if (!addResolved || addResolved.name !== typed.name) {
        addResolved = undefined; showAddResolved();
        const asked = fields.addId;
        feedback.addStatus = 'Looking up the name…';
        if (ui) ui.addSubmit.textContent = 'Looking up…';
        const found = await resolveContactName(nodusClient, typed.name);
        if (gen !== generation) return;
        // The box changed while the lookup ran: this answer is not for it.
        if (fields.addId !== asked) { feedback.addStatus = ''; return; }
        const refusal = requestRefusal(found.owner, { ownFp, isContact: !!contactOf(found.owner), isRequested: requestedNow(found.owner) });
        if (refusal) throw new Error(refusal);
        addResolved = { name: found.name, owner: found.owner, ...(found.reportedByOne ? { reported: true } : {}) };
        showAddResolved();
        feedback.addStatus = `Check the name and the ID above, then press “Send request to ${found.name}”.`;
        return;
      }
      fp = addResolved.owner;
    }
    const refusal = requestRefusal(fp, { ownFp, isContact: !!contactOf(fp), isRequested: requestedNow(fp) });
    if (refusal) throw new Error(refusal);
    if (!online) throw new Error('Requests can be sent once Messages is connected to the network.');
    const note = fields.addNote;
    feedback.addStatus = 'Sending request…';
    if (ui) ui.addSubmit.textContent = 'Sending…';
    let result;
    // A status of the module (no key found, busy, clock, not sent, not
    // confirmed) and the busy mark are shown with their own text; the typed
    // note and ID stay in the form (they are cleared only after a success).
    try { result = await core.requestSend(fp, note); }
    catch (error) {
      if (typeof error?.requestStatus === 'string') logFailure(`A contact request ended "${error.requestStatus}"${error.lookup ? ` (key lookup: ${error.lookup})` : ''}`);
      throw new Error(typeof error?.requestStatus === 'string' || isNodusBusy(error) ? error.message
        : new TextEncoder().encode(note).length > 255 ? 'The note is too long.' : 'The request could not be sent. Try again in a minute.');
    }
    if (gen !== generation) return;
    // The offered salt is kept until they accept (core.js requestSend); one
    // pending entry per ID (0.1.98: a second send replaces, never adds). The
    // entry just written is in the new format, whatever the old one was.
    ownOldFormat.delete(fp); ownFormatAsked.add(fp);
    state.outgoing = [...state.outgoing.filter(o => o.fp !== fp), { fp, salt: result.salt, at: nowSeconds() }];
    await persist();
    if (gen !== generation) return;
    const to = addResolved?.name || shortId(fp);
    fields.addId = ''; fields.addNote = '';
    addResolved = undefined; showAddResolved();
    feedback.addStatus = `✓ Request sent to ${to}. They are in your chats now: you can write to them, and they read it once they accept.`;
    if (ui) ui.addStatus.dataset.state = 'done';
    logCheck(`Contact request sent to ${to}`);
    render();
  } catch (error) {
    if (gen === generation) { feedback.addStatus = error.message; if (ui) ui.addStatus.dataset.state = 'error'; logFailure('A contact request was not sent', error); }
    if (!ui) throw error;
  } finally {
    adding = false;
    if (gen === generation && ui) { showAddResolved(); ui.addSubmit.disabled = !online; }
  }
}

// A message or action is drawn at once, and kept on this device right after
// (0.1.105, operator: "ben gönderdiğim halde benim ekranıma bile geç
// düşüyor"): keeping a saved wallet's history seals each record in the
// module, through the wallet's ONE operation queue (src/connect/core.js
// historyEncrypt, src/nodus/client.js), so it waited behind a contact's
// network read — seconds, twice per message (the record and the state).
// It is published only once kept (`unpublished` is set after persist). If
// keeping fails it leaves the conversation again (unshow) and the error is
// said; a check round could have published it meanwhile only if the same
// contact had other unpublished messages — rare, and then it is sent but
// not kept here.
function unshow(message) { messages = messages.filter(x => x !== message); }
async function send(event) {
  if (remote) {
    event.preventDefault();
    if (sending) return;
    sending = true; ui.sendButton.disabled = true;
    const gen = generation, typed = fields.composer;
    try {
      const result = await requestView('messageSend', { fp: selectedFp, text: typed, replySeq: replyTo?.seq });
      if (gen === generation && fields.composer === typed && result?.sent) { fields.composer = ''; setReply(undefined); growComposer(); }
      return result;
    } finally { if (gen === generation) { sending = false; if (ui) ui.sendButton.disabled = !online; } }
  }
  event.preventDefault();
  // One send at a time: the text is taken from the composer, which is
  // cleared as soon as the message is drawn; a second Enter or click before
  // that would take the same text again and send it twice.
  if (sending) return;
  const gen = generation, contact = selectedFp && chatPeerOf(selectedFp);   // a pending request's chat too (0.1.99)
  const typed = fields.composer;
  if (!contact || !contact.salt || !typed.trim()) return;
  if (!online) { feedback.sendStatus = OFFLINE_SEND_TEXT; return; }
  if (typed.length > TEXT_MAX) { feedback.sendStatus = `A message can be at most ${TEXT_MAX} characters.`; return; }
  // A reply carries the app's quote prefix (actions.js buildReply): "me"
  // when quoting an own message, else the contact's name.
  const quoting = replyTo && replyTo.fp === contact.fp ? replyTo : undefined;
  const quotedReply = quoting ? parseReply(quoting.text) : null;
  const text = quoting ? buildReply(quoting.dir === 'out' ? 'me' : displayName(contact.fp), quotedReply ? quotedReply.text : quoting.text, typed) : typed;
  sending = true; if (ui) ui.sendButton.disabled = true;
  const message = { seq: takeSeq(), fp: contact.fp, dir: 'out', text, ts: nowSeconds(), at: Date.now() };
  // Drawn now, the composer empty: the next message may be written at once.
  messages.push(message);
  fields.composer = ''; growComposer();
  if (quoting) setReply(undefined);
  sending = false; if (ui) ui.sendButton.disabled = !online;
  render({ scroll: true });
  try { await persist([message]); }
  catch (error) {
    if (gen === generation) {
      unshow(message);
      if (!fields.composer) { fields.composer = typed; growComposer(); }
      feedback.sendStatus = error.message; logFailure('A message could not be kept on this device', error);
      render();
    }
    if (!ui) throw error;
    return;
  }
  if (gen !== generation) return;
  unpublished.add(contact.fp);
  try { await publishOutbox(contact, gen); if (gen === generation) feedback.sendStatus = ''; }
  catch (error) { if (gen === generation) { feedback.sendStatus = sendFailureText(error); logFailure('A message was not sent yet; it is tried again automatically', error); } }
  if (gen === generation) render();
  return true;
}

async function saveProfile(event) {
  if (remote) { event.preventDefault(); return requestView('profileSave', { bio: fields.bio, location: fields.location, website: fields.website }); }
  event.preventDefault();
  const gen = generation;
  if (!online) { feedback.profileStatus = 'Your profile can be saved once Messages is connected to the network.'; return; }
  try {
    const patch = profilePatch({ bio: fields.bio, location: fields.location, website: fields.website });
    feedback.profileStatus = 'Saving…';
    syncOwn();
    const result = await core.profileUpdate(patch);
    if (gen !== generation) return;
    feedback.profileStatus = profileStatusText(result.status, result.put);
    if (result.status === 'published') {
      ownProfile = { ...(ownProfile || {}), ...patch }; fillProfile();
      rememberOwnPut(result);
      await persist();
    }
  } catch (error) { if (gen === generation) { feedback.profileStatus = /https|Invalid profile/.test(error.message) ? error.message : 'Saving failed. Try again later.'; logFailure('Saving the profile failed', error); } if (!ui) throw error; }
}

// A chosen picture made the way the app makes one
// (profile_editor_screen.dart:507-516): the centre square scaled to 128x128,
// JPEG at quality 0.8, stepping the quality down until the base64 fits
// AVATAR_UPLOAD_MAX_B64. Transparent parts become white (JPEG has no alpha).
const AVATAR_SIDE = 128, AVATAR_FILE_MAX = 20 * 1024 * 1024;
async function avatarFromFile(file) {
  if (file.size > AVATAR_FILE_MAX) throw new Error('That picture is too large. Choose one under 20 MB.');
  let bitmap;
  try { bitmap = await createImageBitmap(file); } catch { throw new Error('That file could not be read as a picture.'); }
  try {
    const side = Math.min(bitmap.width, bitmap.height);
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = AVATAR_SIDE;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, AVATAR_SIDE, AVATAR_SIDE);
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(bitmap, (bitmap.width - side) / 2, (bitmap.height - side) / 2, side, side, 0, 0, AVATAR_SIDE, AVATAR_SIDE);
    for (const quality of [0.8, 0.7, 0.6, 0.5, 0.4]) {
      const blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/jpeg', quality));
      if (!blob) break;
      const bytes = new Uint8Array(await blob.arrayBuffer());
      let binary = '';
      for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      const b64 = btoa(binary);
      if (b64.length <= AVATAR_UPLOAD_MAX_B64) return b64;
    }
  } finally { bitmap.close(); }
  throw new Error('That picture could not be made small enough. Try another one.');
}

async function pickAvatar(file) {
  const gen = generation;
  feedback.avatarStatus = 'Preparing the picture…';
  let b64;
  try { b64 = await avatarFromFile(file); }
  catch (error) { if (gen === generation) feedback.avatarStatus = error.message; return; }
  if (gen === generation) await saveAvatar(b64);
}

// Writes only avatar_base64; the core keeps every other profile field as
// read from the network (nc_profile.c patch). '' removes the picture.
async function saveAvatar(b64) {
  if (remote) return requestView('avatarSave', { b64 });
  const gen = generation;
  if (ui?.avatarChange.disabled) return;
  if (!online) { feedback.avatarStatus = 'Your picture can be saved once Messages is connected to the network.'; return; }
  if (ui) ui.avatarChange.disabled = ui.avatarRemove.disabled = true;
  try {
    const patch = avatarPatch(b64);
    feedback.avatarStatus = 'Saving…';
    syncOwn();
    const result = await core.profileUpdate(patch);
    if (gen !== generation) return;
    feedback.avatarStatus = result.status === 'published' ? (b64 ? 'Your picture was saved.' : 'Your picture was removed.') : profileStatusText(result.status, result.put);
    if (result.status === 'published') {
      ownProfile = { ...(ownProfile || {}), ...patch }; fillOwnAvatar(); render();
      rememberOwnPut(result);
      await persist();
    }
  } catch (error) { if (gen === generation) feedback.avatarStatus = 'Saving failed. Try again later.'; if (!ui) throw error; }
  finally { if (gen === generation && ui) ui.avatarChange.disabled = ui.avatarRemove.disabled = false; }
}

async function erase() {
  if (remote) { if (!eraseArmed) { eraseArmed = true; ui.erase.textContent = 'Confirm: delete all messages on this device'; return; } return requestView('historyErase', {}); }
  if (!store?.persistent) return;
  if (!eraseArmed) { eraseArmed = true; if (ui) ui.erase.textContent = 'Confirm: delete all messages on this device'; return; }
  const target = store;
  try { await target.erase(); closeMessages('Message history deleted from this device. Lock and open your wallet again to use Messages.'); }
  catch (error) { closeMessages(error.message); if (!ui) throw error; }
}

// ── shared vaults' use of Messages (src/vaults/ui.js) ──────────────────
// Vault items travel as 1:1 messages to the vault's members (a JSON text
// whose "type" is "nodus_vault": nc_plaintext_is_chat counts it as chat
// text, so it is stored, acknowledged and returned like any message; the
// frozen DNA Connect app shows its raw text). What this file adds: sending
// such a text programmatically, the list of stored messages, one kept
// record per vault (state.vaults, store.js), and drawing a vault item as a
// card (the vault module's renderer) instead of its raw text.
// Larger than the composer's TEXT_MAX: a vault item carries up to a 7-key
// vault code (36 KiB of hex); bounded below the 64 KiB a stored record may
// hold (store.js PLAINTEXT_MAX) with room for the message's own fields.
const PAYLOAD_TEXT_MAX = 60000;
let payloadView = null;                  // { preview(text), card(message) } | null
const vaultListeners = new Set();
function payloadPreview(text) {
  try { return payloadView?.preview(text) || null; } catch { return null; }
}
function payloadCard(message) {
  try { return payloadView?.card(message) || null; } catch { return null; }
}
function notifyVaultHost() {
  for (const listener of vaultListeners) { try { listener(); } catch { /* the others still run */ } }
}
const VAULT_ADDRESS = /^[0-9a-f]{128}$/;

// Answers '' when the item is on its way (published, or published by a later
// check), or why this person cannot get it now; it is kept here either way.
async function sendPayload(fp, text) {
  if (remote) return remote('vaultSend', { fp, text });
  if (!isOpen()) throw new Error('Messages is not open.');
  if (!online) throw new Error(OFFLINE_SEND_TEXT);
  const gen = generation, contact = contactOf(fp);
  if (!contact) throw new Error('This person is not in your contacts.');
  if (!contact.salt) throw new Error('Messaging with this contact is not ready yet.');
  if (typeof text !== 'string' || !text || new TextEncoder().encode(text).length > PAYLOAD_TEXT_MAX) throw new Error('This item is too large to send.');
  const message = { seq: takeSeq(), fp, dir: 'out', text, ts: nowSeconds(), at: Date.now() };
  await persist([message]);
  if (gen !== generation) throw new Error('Messages is not open.');
  messages.push(message); unpublished.add(fp);
  render();
  notifyVaultHost();
  // Not published now: the 30-second check publishes it (unpublished).
  let why = '';
  try { await publishOutbox(contact, gen); } catch (error) { if (isNoKeyError(error)) why = sendFailureText(error); /* retried by sync */ }
  if (gen === generation) render();
  return why;
}

// ── the groups module's use of Messages (src/connect/groups/) ──────────
// A group invite / accept / welcome / leave to one contact: a 1:1 message
// flagged `control` (never shown), kept on this device in the SAME save as
// the group change it belongs to (groups/engine.js commit `direct`; P7
// design §2.6, BUGS W-16), then published with that contact's pending set —
// the 30-second check publishes it again until it is delivered, as any 1:1
// message, and after a reload too (openLocal: hasUndelivered).
// Synchronous: it checks and builds the record and keeps nothing; a throw
// means nothing was changed. The local sequence number is taken last; when
// the group's save then fails it stays used (never reused, as in send).
// `kept()` runs once the group's save resolved.
function prepareControl(fp, text) {
  if (!isOpen()) throw new Error('Messages is not open.');
  if (!online) throw new Error(OFFLINE_SEND_TEXT);
  const gen = generation, contact = contactOf(fp);
  if (!contact?.salt) throw new Error('Messaging with this contact is not ready yet.');
  if (typeof text !== 'string' || !text || text.length > PAYLOAD_TEXT_MAX) throw new Error('Invalid group message.');
  const message = { seq: takeSeq(), fp, dir: 'out', text, ts: nowSeconds(), at: Date.now(), control: true };
  return { message, kept: () => controlKept(message, contact, gen) };
}
// The kept control message joins this session's 1:1 list and is published.
// It never throws: a failed publish is retried by the check (unpublished).
// Messages closed meanwhile (another generation): a saved wallet holds the
// message already, and the next open finds it undelivered and publishes it
// (an unsaved wallet keeps nothing across a close, as for any message).
async function controlKept(message, contact, gen) {
  if (gen !== generation) return;
  messages.push(message); unpublished.add(message.fp);
  try { await publishOutbox(contact, gen); }
  catch (error) { if (isNoKeyError(error)) logFailure(`A group message to ${shortId(message.fp)} was not sent`, error); /* retried by sync */ }
}
// A fresh owner-filtered read of a profile: its keys go back into the
// module's verified cache (64 entries, connect/nc_wasm.c) before a group
// key packet is built or a sender's messages are checked. `keep` (0.1.121,
// the opened profile dialog, refreshPeer): a found profile is also kept for
// the next session, as ensureProfile keeps a contact's (saved wallet only).
async function reloadProfile(fp, { keep = false } = {}) {
  if (fp === ownFp) return true;
  const result = await core.profileGet(fp);
  if (result.outcome !== 'found') return false;
  profiles.set(fp, result.profile);
  if (keep) await keepProfile(fp, result);
  return true;
}

async function keepVault(address, value) {
  if (remote) return remote('vaultKeep', { address, value });
  if (!isOpen()) throw new Error('Messages is not open.');
  if (typeof address !== 'string' || !VAULT_ADDRESS.test(address) || !value || typeof value !== 'object') throw new Error('Invalid vault.');
  const before = state.vaults[address];
  const id = before?.id || `v${takeSeq().padStart(20, '0')}`;
  const entry = { id, at: nowSeconds() };
  state.vaults[address] = entry;
  // On a failure the store rolls back (before this call sees the error) only
  // this call's own entry: a dropVault (or another keepVault) that ran
  // during the save stands as it left it.
  const undo = () => {
    if (state.vaults[address] === entry) {
      if (before) state.vaults[address] = before; else delete state.vaults[address];
    }
  };
  await store.save(state, [], [], [{ id, address, value }], [], { undo });
  vaultRecs.set(address, { id, value });
}

async function dropVault(address) {
  if (remote) return remote('vaultDrop', { address });
  if (!isOpen() || !state.vaults[address]) return;
  const before = state.vaults[address];
  delete state.vaults[address];
  // on a failure the store puts the entry back before the error reaches here
  // — only while the address is still absent: a keepVault that ran during
  // the save stands as it left it (the guard of keepVault's undo)
  await persist([], () => { if (!Object.hasOwn(state.vaults, address)) state.vaults[address] = before; });
  vaultRecs.delete(address);
}

const vaultHost = {
  isOpen: () => isOpen(),
  ownFp: () => (isOpen() ? ownFp : undefined),
  // true: a saved wallet (records survive a reload); false: memory only
  persistent: () => isOpen() && (remote ? remotePersistent : !!store?.persistent),
  contacts: () => (isOpen() ? state.contacts.map(c => ({ fp: c.fp, ready: !!c.salt, name: displayName(c.fp), verified: namesOf(c.fp).verified })) : []),
  name: fp => (isOpen() && typeof fp === 'string' && VAULT_ADDRESS.test(fp) ? displayName(fp) : ''),
  // A message deleted by its sender or on this device is not handed on
  // either (0.1.90): what the conversation no longer shows, a vault never reads.
  messages: () => {
    if (!isOpen()) return [];
    const gone = new Map();
    const removed = fp => {
      if (!gone.has(fp)) { const { deleted, hidden } = deletions(messages.filter(x => x.fp === fp), ownFp, hashOf); gone.set(fp, new Set([...deleted, ...hidden])); }
      return gone.get(fp);
    };
    return messages.filter(m => !isControl(m) && !removed(m.fp).has(hashOf(m)))
      .map(m => ({ fp: m.fp, dir: m.dir, text: m.text, at: m.at, seq: String(m.seq) }));
  },
  send: sendPayload,
  vaults: () => (isOpen() ? [...vaultRecs.entries()].map(([address, r]) => ({ address, value: r.value })) : []),
  keepVault,
  dropVault,
  setPayloadView(view) { payloadView = view && typeof view.preview === 'function' && typeof view.card === 'function' ? view : null; if (isOpen()) render(); },
  onChange(listener) { vaultListeners.add(listener); return () => vaultListeners.delete(listener); },
  openConversation(fp) { if (isOpen() && contactOf(fp)) selectContact(fp); }
};

// ── the wallet as host (src/wallet-extensions.js events) ───────────────
// Registered only by the Nodus Connect page (src/connect-main.js).
const walletExtension = {
  // LOCAL FIRST (src/app.js startNodusSend): the wallet's client is
  // identified — Messages opens from what this device keeps. Asked with
  // gather: the answer is the local open's promise, and the wallet connects
  // only after it settled (one queue: the local steps are not held behind
  // the connection's network waits). openMessages never rejects.
  nodusIdentified(detail) { return [openMessages(detail)]; },
  // The client is ready: the network phase of the Messages opened on THIS
  // client starts (if its local open is still running, it starts at its
  // end, openLocal), or a check round when it had started before (the same
  // client connected again); any other client opens Messages anew.
  nodusReady(detail) {
    if (core && nodusClient && nodusClient === detail?.client) { if (isOpen()) { if (netStarted) void sync(); else goOnline(generation); } return; }
    // Only a host that hands over the words opens anew (src/app.js does);
    // a bare "ready" (the preview page's connectLoop) after Messages closed
    // keeps the reason already shown.
    if (typeof detail?.phrase === 'string') void openMessages(detail);
  },
  // A connection attempt of the identified client failed; the wallet tries
  // again by itself on the same client. The view stays; the reason is shown
  // in the status line (plain words from the wallet).
  nodusConnectFailed({ reason } = {}) { if (ui && isOpen() && typeof reason === 'string' && reason) feedback.sync = reason; },
  // The connection was lost, or the client leaves a node, and the SAME client connects again: Messages stays open with what this
  // device keeps; nodusReady starts the next check round.
  nodusLeaving({ reason } = {}) { if (ui && isOpen() && typeof reason === 'string' && reason) feedback.sync = reason; },
  // A NODUS transfer the network accepted (src/app.js confirm-send, web
  // 0.1.90): its payment card goes into the chat it was started from.
  nodusSent(detail) { void onNodusSent(detail); },
  // The wallet's NODUS network can send (capability and not receive-only) or
  // cannot (src/app.js setNodusReady; the extension's connect.js). "Send NODUS"
  // in a chat follows it; a host without payContact never shows it.
  nodusSendable({ sendable } = {}) {
    payAvailable = sendable === true;
    if (ui) ui.convPay.hidden = !payAvailable || typeof host.payContact !== 'function';
  },
  // reason: the connection was lost (Messages stays closed until the
  // wallet's reconnect raises nodusReady again); none: the wallet is
  // locking or reconnecting.
  nodusClosing({ reason } = {}) { if (reason) closeMessages(reason); else resetMessages(); },
  nodusUnavailable() { closeMessages(UNAVAILABLE_TEXT); },
  // The saved wallet (and with it this history, src/app.js vault-delete) is
  // being deleted: the open store must not hold the database.
  vaultDeleting() { if (store?.persistent) closeMessages('The saved wallet and its message history were deleted from this device. Lock and open your wallet again to use Messages.'); },
  locked() { resetMessages(); secondMemory.clear(); },
  // The wallet's send form asks for recipients it may offer (src/app.js,
  // wallet-extensions.js gather): a contact's ID IS its NODUS address (the
  // core refuses an identity whose fingerprint differs from the NODUS
  // client's, core.js unlock; the NODUS adapter checks the address against
  // that fingerprint, src/adapters/nodus.js balances), so contacts are
  // offered for NODUS only. The label is the chain name or the short ID —
  // never a profile name or a claim (an <option> cannot carry the
  // unusual-characters marker).
  recipients({ network } = {}) {
    if (network !== 'nodus' || !isOpen()) return [];
    return state.contacts.map(c => ({ label: displayName(c.fp), address: c.fp }));
  }
};


// Only presentation fields cross the extension boundary. In particular neither
// contact salts, stored profile records nor group message `item` is projected.
const pick = (value, names) => Object.fromEntries(names.filter(k => value?.[k] !== undefined).map(k => [k, value[k]]));
const profilePublic = p => p ? pick(p, ['name', 'claimed_name', 'avatar_base64', 'bio', 'location', 'website']) : null;
const messagePublic = m => {
  const out = pick(m, ['fp', 'seq', 'dir', 'text', 'ts', 'at', 'kind', 'remoteSeq', 'senderTs', 'published', 'delivered', 'target']);
  const verdict = keptVerdict(m); if (verdict) out.verdict = verdict;
  return out;
};
const groupPublic = g => pick(g, ['gid', 'name', 'role', 'status', 'owner', 'ready', 'members', 'joining', 'invited', 'leaving', 'nameless', 'unconfirmed', 'hidden', 'waiting', 'refused', 'settingUp', 'keyOld', 'problem', 'problemFp', 'note', 'unread']);
function snapshot() {
  const open = isOpen();
  const listed = open ? groups?.list() || [] : [];
  const people = open ? [...new Set([ownFp, ...state.contacts.map(c => c.fp), ...state.outgoing.map(c => c.fp), ...requests.map(r => r.sender), ...listed.flatMap(g => [...g.members, ...g.joining, ...g.invited])])] : [];
  return {
    phase, title: stateTitle, text: stateText, retry: retryLocal,
    online: open && online, caughtUp: open && caughtUp, ownFp: open ? ownFp : null,
    persistent: open && !!store?.persistent, ownProfile: open ? profilePublic(ownProfile) : null,
    ownNameConfirmed: open && ownNameConfirmed,
    contacts: open ? state.contacts.map(c => ({ fp: c.fp, ready: !!c.salt })) : [],
    outgoing: open ? state.outgoing.map(c => ({ fp: c.fp, ready: !!c.salt, at: c.at, oldFormat: ownOldFormat.has(c.fp) })) : [],
    // No salt and no answered salt (`answers`) cross: only these fields do.
    requests: open ? requests.map(r => pick(r, ['sender', 'timestamp', 'note', 'message', 'claimed_name', 'acceptance', 'retry', 'saveOnly'])) : [],
    // Yes or no: is the sentence about older-version requests shown (4.7)?
    oldFormatRequests: open ? oldFormatNow() : false,
    messages: open ? messages.filter(m => m.control !== true && !controlType(m.text) && (m.kind === undefined || ['chat', 'transfer', 'reaction', 'delete', 'hide'].includes(m.kind))).map(messagePublic) : [],
    profiles: people.map(fp => ({ fp, profile: profilePublic(profiles.get(fp)), chain: chainNameOf(fp), reported: chainNameReported.has(fp), answered: chainAsked.has(fp), nameStatus: groupNameStatus(fp) })),
    groups: listed.map(g => ({ ...groupPublic(g), messages: groups.conversation(g.gid).map(m => pick(m, ['group', 'fp', 'seq', 'dir', 'text', 'at', 'published', 'failed'])) })),
    invitations: open ? (groups?.invitations() || []).map(g => pick(g, ['gid', 'name', 'owner', 'ownerName'])) : [],
    requestsRead: open ? requestsRead : '',
    read: open ? [...lastRead].map(([fp, seq]) => [fp, String(seq)]) : [],
    transferVerdicts: open ? [...transferVerdicts] : [],
    diagnostics: open ? [...diags].map(([fp, diag]) => [fp, diagText(diag)]) : [],
    dropped: open ? [...dropped] : [], otherCounts: open ? [...others] : [],
    feedback: { ...feedback }, addResolved: addResolved ? { name: addResolved.name, owner: addResolved.owner, ...(addResolved.reported ? { reported: true } : {}) } : null,
    vaults: open ? vaultHost.vaults() : []
  };
}
let remotePersistent = false, remoteGroups = [], remoteInvitations = [], remoteNameStatus = new Map(), remoteGroupSending = false, remoteOldFormat = false;
const remoteDiagnostics = new Map();
function applySnapshot(value) {
  if (!remote || !value) return;
  // History deletion can close only Messages while the wallet/client epoch
  // stays the same. Drop the retained renderer, including hidden drafts and
  // dialogs, before showing any non-open projection. Open invalidations and
  // Wallet/Connect switches do not enter this branch.
  if (value.phase !== 'open') {
    wipe(); phase = value.phase;
    showState(value.title || 'Messages', value.text || '', value.retry === true);
    return;
  }
  const was = ownProfile;
  phase = value.phase; stateTitle = value.title; stateText = value.text; retryLocal = value.retry;
  online = value.online; caughtUp = value.caughtUp; ownFp = value.ownFp;
  remotePersistent = value.persistent; ownNameConfirmed = value.ownNameConfirmed;
  ownProfile = value.ownProfile;
  state = phase === 'open' ? {
    contacts: value.contacts.map(c => ({ fp: c.fp, salt: c.ready ? true : null })),
    outgoing: value.outgoing.map(c => ({ fp: c.fp, salt: c.ready ? true : null, at: c.at, oldFormat: c.oldFormat === true }))
  } : undefined;
  remoteOldFormat = value.oldFormatRequests === true;
  messages = value.messages || []; requests = value.requests || []; requestsRead = value.requestsRead || '';
  profiles.clear(); chainNames.clear(); chainAsked.clear(); chainNameReported.clear(); remoteNameStatus.clear(); namesRounds.reset();
  for (const person of value.profiles || []) {
    if (person.profile) profiles.set(person.fp, person.profile);
    if (person.chain) chainNames.set(person.fp, person.chain);
    if (person.reported === true) chainNameReported.add(person.fp);
    if (person.answered) chainAsked.add(person.fp);
    remoteNameStatus.set(person.fp, person.nameStatus);
  }
  for (const [fp, seq] of value.read || []) lastRead.set(fp, BigInt(seq));
  transferVerdicts.clear(); for (const [key, verdict] of value.transferVerdicts || []) transferVerdicts.set(key, verdict);
  remoteDiagnostics.clear(); for (const [fp, text] of value.diagnostics || []) remoteDiagnostics.set(fp, text);
  dropped.clear(); for (const [fp, count] of value.dropped || []) dropped.set(fp, count);
  others.clear(); for (const [fp, count] of value.otherCounts || []) others.set(fp, count);
  addResolved = value.addResolved || undefined;
  vaultRecs.clear(); for (const v of value.vaults || []) vaultRecs.set(v.address, { value: v.value });
  remoteGroups = value.groups || []; remoteInvitations = value.invitations || [];
  if (!groups) groups = {
    list: () => remoteGroups, view: gid => remoteGroups.find(g => g.gid === gid),
    invitations: () => remoteInvitations, nameStatus: fp => remoteNameStatus.get(fp) || 'unknown',
    conversation: gid => remoteGroups.find(g => g.gid === gid)?.messages || [],
    lastMessage: gid => remoteGroups.find(g => g.gid === gid)?.messages.at(-1),
    markRead(gid) { const g = remoteGroups.find(g => g.gid === gid); if (g?.unread) { g.unread = 0; void remote('groupMarkRead', { gid }); } },
    async checkPeople(fps) { return new Map(await remote('groupCheckPeople', { fps })); },
    create: (name, fps) => remote('groupCreate', { name, fps }),
    invite: (gid, fp) => remote('groupInvite', { gid, fp }),
    acceptInvite: gid => remote('groupAccept', { gid }),
    ignoreInvite: gid => remote('groupIgnore', { gid }),
    leave: gid => remote('groupLeave', { gid }),
    removeMember: (gid, fp) => remote('groupRemove', { gid, fp }),
    async send(gid, text, options) {
      if (remoteGroupSending) return 'busy';
      remoteGroupSending = true;
      const gen = generation;
      try { const result = await remote('groupSend', { gid, text }); if (gen === generation && result !== 'busy') options?.onKept?.(); return result; }
      finally { if (gen === generation) remoteGroupSending = false; }
    },
    get sending() { return remoteGroupSending; }
  };
  if (ui) {
    ui.ownId.textContent = ownFp || '';
    showUnsavedNote(!remotePersistent, true); ui.erase.hidden = !remotePersistent;
    ui.stateTitle.textContent = stateTitle || 'Messages'; ui.stateText.textContent = stateText || '';
    ui.retry.hidden = !retryLocal;
    ui.stateView.dataset.kind = phase;
    const previous = was || {};
    if (fields.bio === (previous.bio || '') && fields.location === (previous.location || '') && fields.website === (previous.website || '')) fillProfile();
    else { fillOwnAvatar(); fillNameLine(); }
    for (const [key, text] of Object.entries(value.feedback || {})) {
      if (key === 'contactsStatus' && removeArmed) continue;
      if (Object.hasOwn(feedback, key)) feedback[key] = text;
    }
    showAddResolved();
  }
  render(); notifyVaultHost();
}
async function action(name, input = {}) {
  if (name === 'retry') {
    if (!core || !ownFp) throw new Error('Lock and open your wallet again to retry.');
    await openLocal(generation); return;
  }
  if (!isOpen()) throw new Error('Messages is not open.');
  const fp = input.fp;
  const knownPerson = value => value === ownFp || !!contactOf(value) || !!pendingOf(value) || requests.some(r => r.sender === value) ||
    groups.list().some(g => [...g.members, ...g.joining, ...g.invited].includes(value));
  const request = () => { const r = requests.find(r => r.sender === fp); if (!r) throw new Error('This request is no longer waiting.'); return r; };
  const message = () => { const m = messages.find(m => m.fp === fp && String(m.seq) === String(input.seq)); if (!m || m.control) throw new Error('This message is no longer available.'); return m; };
  const event = { preventDefault() {} };
  switch (name) {
    case 'sync': await sync(); break;
    case 'markRead': if (contactOf(fp) || pendingOf(fp)) markRead(fp); break;
    case 'contactAdd':
      fields.addId = input.input; fields.addNote = input.note || '';
      if (addResolved?.owner !== input.confirmed) addResolved = undefined;
      await addContact(event); return { sent: fields.addId === '' };
    case 'contactAccept': {
      // The window sends the time of the request it shows (accept): another
      // request from the same person, written since, is not the one pressed.
      // A missing time is refused the same way (plan 4.4 rule 5).
      const shown = request();
      if (typeof input.timestamp !== 'string' && typeof input.timestamp !== 'number') throw new Error('This request is no longer waiting.');
      if (String(input.timestamp) !== String(shown.timestamp)) throw new Error('This request is no longer waiting.');
      await accept(shown); break;
    }
    case 'contactDecline': await decline(request()); break;
    case 'contactWithdraw': await withdraw(fp); break;
    case 'contactRemove': if (input.confirmed !== true) throw new Error('Confirm removal of this contact first.'); await removeContactAction(fp, { confirmed: true }); break;
    case 'messageSend': {
      selectedFp = fp; fields.composer = input.text;
      replyTo = input.replySeq ? messages.find(m => m.fp === fp && String(m.seq) === String(input.replySeq) && !isControl(m)) : undefined;
      const sent = await send(event); return { sent: sent === true };
    }
    case 'messageReact': if (!REACTION_EMOJIS.includes(input.emoji)) throw new Error('Invalid reaction.'); await react(message(), input.emoji); break;
    case 'messageDelete': await deleteMessage(message(), input.everyone === true); break;
    case 'profileSave': for (const key of ['bio', 'location', 'website']) fields[key] = input[key] || ''; await saveProfile(event); break;
    case 'avatarSave': await saveAvatar(input.b64); break;
    case 'historyErase': eraseArmed = true; await erase(); break;
    case 'transferCheck': await checkTransfers(generation, { force: true }); break;
    case 'peerRefresh': if (!knownPerson(fp)) throw new Error('Unknown contact.'); return await refreshPeerData(fp, generation);
    case 'payStart': if (!chatPeerOf(fp)) throw new Error('Unknown contact.'); payFor = { fp, at: Date.now() }; break;
    case 'groupCheckPeople': {
      const known = new Set([ownFp, ...state.contacts.map(c => c.fp), ...groups.list().flatMap(g => [...g.members, ...g.joining, ...g.invited])]);
      if (!Array.isArray(input.fps) || input.fps.some(p => !known.has(p))) throw new Error('Unknown group member.');
      return [...await groups.checkPeople(input.fps)];
    }
    case 'groupCreate': return await groups.create(input.name, input.fps);
    case 'groupInvite': await groups.invite(input.gid, fp); break;
    case 'groupAccept': await groups.acceptInvite(input.gid); break;
    case 'groupIgnore': await groups.ignoreInvite(input.gid); break;
    case 'groupLeave': await groups.leave(input.gid); break;
    case 'groupRemove': await groups.removeMember(input.gid, fp); break;
    case 'groupSend': return await groups.send(input.gid, input.text);
    case 'groupMarkRead': groups.markRead(input.gid); break;
    case 'vaultSend': return await sendPayload(fp, input.text);
    case 'vaultKeep': await keepVault(input.address, input.value); break;
    case 'vaultDrop': await dropVault(input.address); break;
    default: throw new Error('Unsupported Connect action.');
  }
}
return {
  open: openMessages, ready: detail => walletExtension.nodusReady(detail), close: resetMessages,
  snapshot, action, applySnapshot, mountMessages,
  unread: () => ({ count: unreadTotal(), caughtUp: isOpen() && caughtUp }), closeMessages, resetMessages, openMessages,
  messagesNavigate, vaultHost, walletExtension, profileNeedsMlkem, initials, ownIdText,
  PAYLOAD_TEXT_MAX, OWN_ID_WAITING_TEXT, OWN_ID_CLOSED_TEXT,
  setVisible(value) { visible = !!value; if (visible && ui) render(); },
  dispose() { resetMessages(); if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', visibilityChanged); vaultListeners.clear(); payloadView = null; ui = undefined; host = {}; }
};
}

const defaultSession = createMessagesSession();
export const {
  mountMessages, closeMessages, resetMessages, openMessages, messagesNavigate,
  vaultHost, walletExtension, profileNeedsMlkem, initials, ownIdText,
  PAYLOAD_TEXT_MAX, OWN_ID_WAITING_TEXT, OWN_ID_CLOSED_TEXT
} = defaultSession;
