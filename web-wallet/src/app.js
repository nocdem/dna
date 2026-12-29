import { pqAddressBookChecks } from './pq/address-book-checks.js';
import {prepareAsentumExactRecovery} from './pq/asentum-transfer.js';
import {prepareSplendorExactRecovery} from './pq/splendor-transfer.js';
import {prepareCkbExactRecovery} from './pq/ckb-recovery.js';
import {ckbRecoveryTransfer} from './pq/ckb-transfer.js';
import { prepareSoquResubmission } from './pq/soqu-transfer.js';
import { createSubmissionProof, commitSubmissionProof, recoverSubmissionProofs, clearSubmissionProofs } from './pq/submission-proof.js';
import { soquScript } from './pq/soqu-transaction.js';
import { walletCapabilities, walletPageSupported, walletPqNetwork, walletIxiosNetwork } from './pq/wallet-capabilities.js';
import { ixiosRecoveryTransfer } from './pq/ixios-transfer.js';
import { prepareIxiosExactRecovery } from './pq/ixios/recovery.js';
import { readIxiosGasCap } from './pq/ixios/preflight.js';
import { algorandAddressBytes } from './pq/algorand-prepare.js';
// The network id a chain's gates are read for: Ixios has its own selection (ixiosSelection), the PQ chains theirs.
const gateNetwork = chain => chain === 'ixios' ? ixiosSelection : pqSelections[chain];
function capabilitiesFor(chain) { return walletCapabilities(chain, gateNetwork(chain)); }
// Send is offered only where the network can send now: capability AND not receive-only (UI pack 2026-11-03,
// operator "send tusunu kaldir gecsin"). networkFor is a hoisted function over a table built at load; this runs after load.
function pageSupported(chain, page) {
  if (page === 'send' && networkFor(chain)?.receiveOnly) return false;
  return walletPageSupported(chain, page, gateNetwork(chain));
}
import { getAddress } from 'ethers';
import { VAULT_KEY, ACTIVITY_KEY, BALANCES_KEY, HISTORY_KEY, ADDRESS_BOOK_KEY, IDENTITY_KEY, parseVault, encryptVault, decryptVault, validateNewPassword } from './vault.js';
import { deleteVaultHistory, HistoryDeleteBlocked } from './connect/store.js';
import { serializeActivity, serializeWithoutQuarantined, parseActivity, requireSavedForEvm, activityKeyFor, sentRowsToShow, serializeBalances, parseBalances, balancesKeyFor, serializeHistory, parseHistory, historyKeyFor, NODUS_COINS_KEY, serializeAddressBook, parseAddressBook, addressBookKeyFor, serializeIdentity, parseIdentity, identityKeyFor, IDENTITY_PEERS_MAX, reuseQuarantineLocks } from './activity-storage.js';
import { addAddress, updateAddress, removeAddress, addressesFor, findAddress, checkAddress } from './address-book.js';
import { validateCellframeAddress } from './cpunk-protocol.js';
import { readHistory, mergeHistory, historySupported, HISTORY_SOURCES, HISTORY_LIMIT } from './history.js';
import { recordActivity, watchActivity, checkActivity, terminal, submissionStatus, evmActivityText, activitySymbol } from './activity.js';
import { CHAINS, CELLFRAME, rpcChoiceOffered } from './config.js';
import { CPUNK_ASSET, displayAmount, unavailableAssetNote } from './portfolio.js';
// Pure data, referenced by the Ixios blocks below.
import { IXIOS_NETWORK, IXIOS_ASSET, IXIOS_NETWORKS, ixiosNetwork } from './pq/ixios/network.js';
import { deriveIxiosAddress } from './pq/ixios/derive.js';
import { ixiosChecksumAddress } from './pq/ixios/address.js';
import { PQ_NETWORKS, PQ_ENTRIES, PQ_NATIVE_WORD_CHAINS, isPqChain, pqNetwork } from './pq/networks.js';
import { derivePqAddresses } from './pq/receive.js';
import { readAlgorandBalances } from './pq/algorand.js';
import { readAsentumBalances } from './pq/asentum.js';
import { readCkbBalances } from './pq/ckb.js';
import { readXionBalances } from './pq/xion.js';
import { readSplendorBalances } from './pq/splendor.js';
import { readSoquBalances } from './pq/soqucoin.js';
import { readQtcBalances } from './pq/qtc.js';
const pqBalanceReaders = { qtc: readQtcBalances, soqucoin: readSoquBalances, splendor: readSplendorBalances, algorand: readAlgorandBalances, asentum: readAsentumBalances, ckb: readCkbBalances, xion: readXionBalances };
import { setNetworkSelectOptions } from './network-groups.js';
import { NODUS_ASSET, NODUS_TOKEN_ID, nodusNetworkFor } from './nodus/network.js';
// null until package (c3) ships the module; see src/nodus/send-module.js.
import { nodusSendModuleFactory, NODUS_BUILT_IN } from './nodus/send-module.js';
import { createNodusClient, NODUS_CONNECT_BOUND_MS, isNodusBusy } from './nodus/client.js';
import { nodusHistoryRow, nodusHistoryStatus, NODUS_HISTORY_LIMIT } from './nodus/history.js';
import { provenNameOf } from './nodus/proven-names.js';
import { keepBusyEnvelope, canResubmit, dropSettledEnvelope, resubmitKept, busyReadyText } from './nodus/resubmit.js';
import { updateNoticeOf, createUpdateNotice, updateNoticeOfNodeList, createNetworkNotice, NODE_TEXTS } from './nodus/update-notice.js';
import { createNodeList, networkNotice, sendingWaits, mountNodesBox, deleteNodeStore } from './nodus/node-book.js';
import { createCoinBook, createPaymentProofs, fromSavedCoins, markProvenIncoming } from './nodus/coin-proofs.js';
import { parseRulesetCompat, pinnedTokens, faucetAvailable, claimTestnetCoins } from './adapters/nodus.js';
import { netLevelFor, netStatusView } from './net-status.js';
// The session log (memory only, cleared on lock; the Logs page).
import { sessionLog, stepLog, logPageErrors, mountSessionLogView } from './session-log.js';
import { deriveWallet, disposeWallet, newPhrase, normalizePhrase } from './keys.js';
import { adapters, prepareTransfer } from './wallet.js';
import { endpointUrl, formatUnits } from './core.js';
import { createPhraseFields } from './phrase-fields.js';
import { renderRevealBlock, showRevealedPhrase, clearRevealedPhrase } from './reveal-phrase.js';
import { createPortfolio } from './portfolio-view.js';
import { renderQr } from './qr.js';
// Wallet-only page: no extension is registered and these are no-ops; the
// Nodus Connect page registers Messages (src/connect-main.js).
import { raise, gather, siteName, onOwnIdentity } from './wallet-extensions.js';
import { createSiteLock } from './site-lock.js';
import { readAutoLock, writeAutoLock, parseAutoLock, autoLockNote, autoLockBarText } from './auto-lock.js';
import { readBalanceRefresh, writeBalanceRefresh, parseBalanceRefresh, balanceRefreshNote } from './balance-refresh.js';
import { showZeroNote } from './zero-balances.js';
import { createTxNotice } from './tx-notice.js';
const $ = id => document.getElementById(id);
// Must equal the src/style.css media query that sets `.dashboard-grid` to one
// column (`@media (max-width: 900px)`): below it the Send / Receive panel sits
// under the asset list, off screen after a row click.
const SINGLE_COLUMN_DASHBOARD = '(max-width: 900px)';
// The only writer of #receive-address: the QR below it always encodes exactly
// the text shown (empty text, e.g. after lock or before a derivation settles,
// clears the QR). Receive controls follow this local address, including
// when a derivation finishes before its network connection is available.
function setReceiveAddress(text) {
  $('receive-address').textContent = text;
  $('copy-address').disabled = $('quick-receive').disabled = !text;
  renderQr($('receive-qr'), text);
}
// The only writer of the network line in the open-wallet bar (#net-status,
// src/net-status.js). Nodus Connect loads this file too and its page has no
// such line (connect-site/index.html), so a missing element is skipped.
const netStatus = $('net-status'), netStatusText = $('net-status-text');
let netLevelLogged;
function setNetStatus(level) {
  // Each change of level goes to the session log, on both pages.
  if (level !== netLevelLogged) { netLevelLogged = level; const shown = netStatusView(level); if (shown) sessionLog.log('net', `Network status: ${shown.text}`, { error: shown.level === 'offline' }); }
  if (!netStatus || !netStatusText) return;
  const view = netStatusView(level);
  netStatus.hidden = !view;
  if (!view) return;
  netStatus.dataset.level = view.level;
  // Same text: no write, so the live region is not read out again.
  if (netStatusText.textContent !== view.text) netStatusText.textContent = view.text;
}
const phraseFields = createPhraseFields($('phrase-grid'), $('phrase-error'));
// Build-time flag: whether Cellframe/CPUNK appears in the network list, the
// endpoint map and the portfolio at all. This is a plain boolean used only for
// data (an <option>, an endpoint entry, a constructor argument) and never
// gates a dynamic import directly — see the top-level `if (import.meta.env...)`
// block further down for why that distinction matters for bundle size.
const CPUNK_ENABLED = import.meta.env.VITE_ENABLE_CPUNK !== 'false';
let wallet, pending, generatedPhrase, phraseStep, revision = 0, busy = false, lockTimer, idleDeadline = 0, confirmEnableTimer;
const BACKUP_SUBMIT_TEXT = 'I saved it — verify backup';
const DEFAULT_PHRASE_ENTRY_HELP = '24 words, in order. Paste your full phrase into any box to fill all 24. Start typing for local word suggestions; choose with the arrow keys and Enter, or tap a word.';
let cellframeDerivation, cellframeReader, nodusDerivation;
// The NODUS send module's client for the open wallet (src/nodus/client.js);
// only ever set when nodusSendModuleFactory is not null.
let nodusClient;
// The node list of the open wallet, its box in Device & settings, the banner of its states, and whether it
// says sending waits (see THE NODE LIST below).
let nodeList, nodeListFor, nodesBox, networkBanner, nodesHeld = false;
// What the open wallet remembers of the coins it proved, and the part that asks for proofs about its payments
// (src/nodus/coin-proofs.js, plan 9.1, 9.3). The book is saved inside the encrypted history record of a saved wallet;
// a wallet that is not saved keeps it in memory only. nodusProofs is made for each NODUS client once it is ready.
const coinBook = createCoinBook();
let nodusProofs, resendTimer = 0;
const RESEND_CHECK_MS = 30000;
// The entry nodes the second session may dial to send a payment again (never the node the main session is at).
const proofAlternates = () => NODUS_BUILT_IN.entries.filter(e => e.web).map(e => ({ host: e.host, port: e.port, pin: e.pin }));
// Bumped whenever the claim offer must be re-read or withdrawn; a status read
// started under an older value is dropped (refreshClaim).
let claimCheck = 0;
// Set only inside the Ixios blocks below; undefined/no-ops until the Ixios modules have loaded.
let doShowIxiosAddress, stopIxiosAddress = () => {}, ixiosChain, ixiosReader;
// The Ixios network shown (an id of IXIOS_NETWORKS). Every opening starts on mainnet, as for the PQ networks; a choice
// lasts for this page only (selectIxiosNetwork).
let ixiosSelection = 'mainnet';
// Settles once the open wallet's NODUS address derivation has ended (either
// way); the other receive-only addresses are derived after it (0.1.96).
let nodusAddressFirst = Promise.resolve();
let pqSource, pqOperation, pqGeneration = 0, pqAddresses = {}, pqErrors = {}, pqPending = false;
// Every opening starts on each network's listed default — mainnet where one exists
// (operator 2026-11-03: "hersey varsa yeniden acista mainnet"); a choice lasts
// for this page only. The selected IDs always pass the registry allowlist.
const pqSelections = Object.fromEntries(Object.entries(PQ_NETWORKS).map(([chain, config]) => [chain, config.defaultNetwork]));
// The network lists of Device & settings (chain -> <select>), filled by the settings block below; every change of
// pqSelections / ixiosSelection is mirrored into them by syncNetworkChoices.
const networkChoices = new Map();
// Receive-panel derivation status line per receive-only network, shown only
// while that network is selected. The Ixios entry is added by its own block.
const addressStatus = { nodus: $('nodus-address-status'), cellframe: $('cellframe-address-status') };
// index.html's #send-disabled-note text is Cellframe's; a network may carry its own `sendNote`.
const DEFAULT_SEND_DISABLED_NOTE = $('send-disabled-note').textContent;
let activitySession = null, activityBlocked = false, historyWrites = Promise.resolve(), vaultOperation = 0;
// Malformed saved NODUS rows whose coin reservations could still be read
// (src/activity-storage.js parseActivity `quarantined`): not shown, but their
// inputs stay held against every build, as pending sends' are. They are
// written back with every save and dropped only by "discard".
let quarantinedRows = [];
// A lock carries the record's own tracking fields that validated (hash,
// expiryHeight, tokenRow: parseActivity). `releasedQuarantine` holds the locks
// reconcileQuarantine found certain to be free (BUGS W-24), as the record
// objects themselves (two records may list the same inputs; each is judged and
// released on its own); those rows are left out of every lock set. It is memory
// only: the record stays in the saved file and is judged again after a reload.
const releasedQuarantine = new Set();
const quarantineLocks = held => held.map(entry => ({ chain: NODUS_ASSET.chain, address: entry.address, status: 'pending', inputs: [...entry.inputs], tokenRow: entry.tokenRow === true, ...(entry.hash ? { hash: entry.hash } : {}), ...(entry.expiryHeight ? { expiryHeight: entry.expiryHeight } : {}) }));
// After a save: the fresh lock rows reuse the previous ones with the same
// content, so a released lock stays released (reuseQuarantineLocks), and the
// re-check timer is armed again for any that is still held.
function refreshQuarantine(aside) {
  quarantinedRows = reuseQuarantineLocks(quarantinedRows, quarantineLocks(aside), releasedQuarantine);
  armQuarantineTimer();
}
const nodusLockRows = address => [...history.filter(row => row.address === address), ...adapters.nodus.quarantineLockRows(quarantinedRows, releasedQuarantine).filter(row => row.address === address)];
// Releases the locks of quarantined records whose own expiry height the chain
// tip has passed (src/adapters/nodus.js quarantineReleasable) from one strict
// read of the chain tip. A failed read releases nothing (the locks stay:
// today's behaviour). One read at a time.
// Called from the tracker's updates too, so a read is made at most every
// QUARANTINE_READ_MS (UI pacing only; nothing decided by it is consensus).
//
// The tracker only calls while readable non-terminal rows exist, so a wallet
// whose only pending records are quarantined would never be re-checked: while an
// unreleased quarantined record exists (wallet unlocked, client connected) a
// timer of its own re-runs this, one read at a time; it stops when none is left,
// on lock and when the client goes away. UI pacing only — no clock value
// decides a coin. The pacing uses performance.now() (monotonic: a wall-clock
// change cannot stall reads); -Infinity means "never read yet".
const QUARANTINE_NEVER_READ = -Infinity;
let quarantineReading = false, quarantineReadAt = QUARANTINE_NEVER_READ, quarantineTimer = 0;
const QUARANTINE_READ_MS = 15000;
const stopQuarantineTimer = () => { clearTimeout(quarantineTimer); quarantineTimer = 0; };
const quarantineActive = () => !!nodusClient && !!wallet && !wallet.locked && quarantinedRows.some(row => !releasedQuarantine.has(row));
function armQuarantineTimer() {
  if (quarantineTimer || !quarantineActive()) return;
  quarantineTimer = setTimeout(() => { quarantineTimer = 0; void reconcileQuarantine(); }, QUARANTINE_READ_MS);
}
async function reconcileQuarantine() {
  const client = nodusClient, source = wallet;
  if (!quarantineActive()) { stopQuarantineTimer(); return; }
  if (quarantineReading) return;      // the read in flight re-arms the timer when it ends
  if (quarantineReadAt !== QUARANTINE_NEVER_READ && performance.now() - quarantineReadAt < QUARANTINE_READ_MS) { armQuarantineTimer(); return; }
  quarantineReading = true; quarantineReadAt = performance.now();
  try {
    // a VERIFIED height only (plan 9.4): the connected node's tip is never the word that frees a coin
    const view = await adapters.nodus.coinView({ client, from: source.addresses.nodus, nodeList });
    if (client !== nodusClient || source !== wallet || source.locked) return;
    for (const row of quarantinedRows) if (row.address === source.addresses.nodus && adapters.nodus.quarantineReleasable(row, view)) releasedQuarantine.add(row);
  } catch { /* unreadable: the locks stay */ }
  finally { quarantineReading = false; armQuarantineTimer(); }
}
// True only while the open wallet's words were generated in this tab (the
// create flow: typed again, or — the user's choice, 0.1.123 — not typed again
// after the skip warning); handed to extensions (src/wallet-extensions.js
// nodusReady, decision 2026-09-30-nodus-connect-thin-core Q1).
let walletFresh = false;
// Cross-site rule (src/site-lock.js, decision 2026-10-01-connect-own-origin):
// while a wallet is open here its site's mark is refreshed; the other site's
// fresh mark refuses an open and locks an open wallet.
const siteLock = createSiteLock({ site: siteName(), onOther: text => { lock(); message(text); } });
const history = []; let stopTracking = () => {};
function withActivityLock(write) {
  if (!navigator.locks) return Promise.reject(new Error('This browser cannot safely save wallet activity across tabs. Use a browser with Web Locks support.'));
  return navigator.locks.request('nodus.wallet.storage', write);
}
// Single-tab rule (decision 2026-09-23-web-wallet-single-tab): a wallet opens
// only in the tab holding the exclusive `nodus.wallet.session` Web Lock, and
// that tab holds it until lock(). The browser releases it when the tab closes
// or crashes, so no timer, storage flag or heartbeat is involved.
// sessionRelease: resolves the promise that keeps this tab's lock held.
// sessionRequest: an in-flight request shared by concurrent open attempts.
// sessionClaims: open attempts in flight; the last one to finish without an
// open wallet gives the lock back, so a failed open never keeps it.
// sessionEnded: settles once this tab's previous request is over — for a held
// lock, after the lock manager has released it — so a lock-then-reopen in this
// tab never finds its own just-released hold still in place and refuses itself.
let sessionRelease, sessionRequest, sessionClaims = 0, sessionConflictFlow, sessionEnded = Promise.resolve();
// Owner mark (BUGS W-35): a takeover (steal) aborts the old tab's hold, but
// the old tab may still be running — or be frozen in the middle of — an
// Activity write. As soon as a tab holds the session it writes a fresh mark
// here under the origin-wide storage lock, before the wallet can open, and
// every Activity write checks under that same lock that the mark is still
// its own. A write the old tab started before the takeover finishes before
// the new mark is written (the lock orders them); one it reaches after the
// takeover finds another tab's mark and writes nothing.
// The mark is stored only when this browser holds a saved wallet: with no
// saved wallet there is no Activity to fence and nothing is written
// (decision 2026-10-02-device-cache-only-when-saved), and saving one stores
// this tab's mark with it (saveVault). When a saved wallet exists, a tab
// that opens a wallet from its recovery words writes the mark too — a random
// token, no wallet data — because that is what fences a tab that had the
// saved wallet unlocked.
const SESSION_OWNER_KEY = 'nodus.wallet.session-owner';
let sessionOwner;
function markSessionOwner() {
  const mark = crypto.randomUUID();
  return withActivityLock(() => { sessionOwner = mark; if (localStorage.getItem(VAULT_KEY)) localStorage.setItem(SESSION_OWNER_KEY, mark); });
}
const ownsSession = () => sessionOwner !== undefined && localStorage.getItem(SESSION_OWNER_KEY) === sessionOwner;
function releaseSession() { const release = sessionRelease; sessionRelease = undefined; release?.(); }
function requestSession({ steal = false } = {}) {
  if (sessionRelease) return Promise.resolve(sessionRelease);
  if (sessionRequest && !steal) return sessionRequest;
  if (!navigator.locks) return Promise.reject(new Error('This browser cannot keep the wallet open in only one tab. Use a browser with Web Locks support.'));
  const request = sessionEnded.then(() => new Promise((granted, failed) => {
    let mine, lost = false;
    // steal cannot be combined with ifAvailable.
    sessionEnded = navigator.locks.request('nodus.wallet.session', steal ? { steal: true } : { ifAvailable: true }, held => {
      if (!held) { granted(undefined); return undefined; }
      return new Promise(release => {
        mine = release;
        // The hold is published (sessionRelease) and handed to the caller only
        // after this tab's owner mark is written: a concurrent open that finds
        // sessionRelease set therefore never runs ahead of the mark. A hold
        // stolen while the mark was being written is never published.
        markSessionOwner().then(() => { if (lost) { release(); return; } sessionRelease = release; granted(release); }, error => { release(); failed(error); });
      });
    }).then(() => {}, error => {
      lost = true;
      failed(error); // no-op once granted
      // A hold this tab still has can only end in a rejection when another tab stole it.
      if (mine && sessionRelease === mine) { sessionRelease = undefined; lock(); message('Wallet was opened in another tab. This tab was locked.'); }
    });
  }));
  sessionRequest = request;
  const settled = () => { if (sessionRequest === request) sessionRequest = undefined; };
  request.then(settled, settled);
  return request;
}
// Every open path claims before any key derivation and unclaims in its finally.
// The claim resolves to this tab's hold, or undefined when another tab has it;
// the caller must still check `session === sessionRelease` before deriving.
function claimSession() { sessionClaims++; return requestSession(); }
function unclaimSession() { if (--sessionClaims === 0 && !wallet) releaseSession(); }
function refuseOpen(flow) {
  // Clears every entered secret, exactly as locking does; nothing was opened.
  lock(); message('');
  sessionConflictFlow = flow; $('session-conflict').hidden = false; $('session-takeover').focus();
}
// Ixios has one address for both networks but a nonce space and an Activity list per network (the extension keeps one bucket each).
const ixiosOnSelection = row => row.chain !== 'ixios' || row.networkId === ixiosSelection;
function visibleActivity() { return wallet ? history.filter(row => row.chain === $('chain').value && row.address === wallet.addresses[row.chain] && ixiosOnSelection(row)) : []; }
const submissionProofStorage = {
  async get(keys) { return Object.fromEntries(keys.map(key => [key, localStorage.getItem(key) ?? undefined])); },
  async set(entries) { for (const [key, value] of Object.entries(entries)) localStorage.setItem(key, value); }
};
function persistActivity({ required = false, expectedPreviousSubmissionId, expectedPreviousChain, expectedPreviousHash } = {}) {
  const session = activitySession, source = wallet;
  if (!session || !source) return Promise.resolve();
  const rows = history.filter(row => row.address === source.addresses[row.chain]).map(row => ({ ...row }));
  const current = () => session === activitySession && source === wallet && !source.locked && localStorage.getItem(VAULT_KEY) === session.vault && ownsSession();
  const changed = () => { if (required) throw new Error('Wallet storage changed before broadcast. Review the transfer again.'); };
  // WARNING: a per-tab queue alone loses other tabs' signed transaction records.
  // Read, authenticate, merge and write under one origin-wide browser lock.
  historyWrites = historyWrites.catch(() => {}).then(() => withActivityLock(async () => {
    if (!current()) return changed();
    if (activityBlocked) throw new Error('Saved activity is unverified. Check the explorer and discard the unreadable history before sending.');
    const parsed = await parseActivity(localStorage.getItem(ACTIVITY_KEY), session.id, source.addresses, session.key);
    const saved = await recoverSubmissionProofs({ storage: submissionProofStorage, id: session.id, rows: parsed, key: session.key, addresses: source.addresses });
    if (!current()) return changed();
    if (required) {
      // Serialize the reservation across tabs, not merely each tab's UI. An
      // authenticated unresolved hash from another tab must win before POST.
      const freshAlgo = rows.filter(row => ['algorand', 'soqucoin', 'splendor', 'asentum', 'ckb', 'ixios'].includes(row.chain) && !terminal(row.status));
      for (const candidate of freshAlgo) {
        if (['soqucoin', 'splendor', 'asentum', 'ckb', 'ixios'].includes(candidate.chain) && candidate.chain===expectedPreviousChain && candidate.hash===expectedPreviousHash && expectedPreviousSubmissionId !== undefined) {
          const prior = saved.find(row => row.chain === candidate.chain && row.address === candidate.address && row.hash === candidate.hash);
          if (!prior || prior.submissionId !== expectedPreviousSubmissionId || prior.notSubmitted || terminal(prior.savedStatus ?? prior.status)) throw new Error('Recovery attempt changed in another tab. Check Activity.');
        }
        const other = saved.find(row => row.chain === candidate.chain && row.address === candidate.address
          && !terminal(row.savedStatus ?? row.status)
          // Ixios: an unresolved row of the other network does not hold this network's nonce (the extension's one bucket per network).
          && (candidate.chain !== 'ixios' || row.networkId === candidate.networkId)
          && (row.hash !== candidate.hash || (['soqucoin', 'splendor', 'asentum', 'ckb', 'ixios'].includes(candidate.chain) && row.submissionId !== candidate.submissionId && !(candidate.chain===expectedPreviousChain && candidate.hash===expectedPreviousHash && row.submissionId===expectedPreviousSubmissionId)))
          && !rows.some(local => local.chain === row.chain && local.hash === row.hash && terminal(local.status)));
        if (other) throw new Error(`Another ${candidate.chain} submission is unresolved. Check Activity before sending.`);
      }
    }
    // Every write, including a failed/cancelled catch and a tracker update,
    // must respect attempt identity. Only the required write of an explicitly
    // reviewed replay may replace the exact prior durable attempt.
    for (const local of rows) {
      if (!['algorand', 'soqucoin', 'splendor', 'asentum', 'ckb', 'ixios'].includes(local.chain)) continue;
      const prior=saved.find(row=>row.chain===local.chain && row.address===local.address && row.hash===local.hash);
      if (prior && prior.submissionId!==local.submissionId && !(local.chain !== 'algorand' && required && local.chain===expectedPreviousChain && local.hash===expectedPreviousHash && expectedPreviousSubmissionId!==undefined && prior.submissionId===expectedPreviousSubmissionId && !prior.notSubmitted && !terminal(prior.savedStatus ?? prior.status)))
        throw new Error('Activity attempt changed in another tab. Refresh Activity before continuing.');
    }
    const merged = new Map([...saved, ...rows].map(row => [`${row.chain}:${row.hash}`, row]));
    const combined = [...merged.values()].sort((a, b) => {
      const time = Date.parse(a.createdAt) - Date.parse(b.createdAt), aKey = `${a.chain}:${a.hash}`, bKey = `${b.chain}:${b.hash}`;
      return time || (aKey < bKey ? -1 : aKey > bKey ? 1 : 0);
    });
    const aside = saved.quarantined ?? [];
    const encrypted = await serializeActivity(session.id, combined, session.key, aside);
    if (!current()) return changed();
    localStorage.setItem(ACTIVITY_KEY, encrypted);
    await clearSubmissionProofs(submissionProofStorage, session.id, combined);
    refreshQuarantine(aside);
  }));
  return historyWrites;
}
// The last balances, saved encrypted only while a SAVED wallet is open
// (activitySession set by unlock / save; decision
// 2026-10-02-device-cache-only-when-saved). An unsaved wallet writes nothing.
let latestKept = null, balanceWrites = Promise.resolve();
function persistBalances(entries) {
  // Algorand environments share an address; the v1 cache has no environment.
  entries = Object.fromEntries(Object.entries(entries).filter(([key]) => !Object.hasOwn(pqBalanceReaders, key.split(':')[0])));
  // Ixios has one key for both networks and the same address: a test-network read is never saved as a mainnet "last read".
  if (ixiosSelection !== 'mainnet') entries = Object.fromEntries(Object.entries(entries).filter(([key]) => key.split(':')[0] !== IXIOS_ASSET.chain));
  latestKept = entries;
  const session = activitySession, source = wallet;
  if (!session?.balancesKey || !source) return;
  balanceWrites = balanceWrites.catch(() => {}).then(async () => {
    const encrypted = await serializeBalances(session.id, entries, session.balancesKey);
    if (session !== activitySession || source !== wallet || source.locked || localStorage.getItem(VAULT_KEY) !== session.vault) return;
    localStorage.setItem(BALANCES_KEY, encrypted);
  }).catch(() => { /* the balances are read again next time */ });
}
// The own identity (0.1.97, src/activity-storage.js serializeIdentity): the
// derived receive-only addresses and the own name / picture last shown,
// saved encrypted only while a SAVED wallet is open, shown at once on the
// next unlock. `ownIdentity` is this wallet's current one; a derived address
// replaces a kept one.
let ownIdentity = { addresses: {} }, identityWrites = Promise.resolve();
function noteIdentity(change) {
  const next = { ...ownIdentity, ...change, addresses: { ...ownIdentity.addresses, ...(change.addresses || {}) } };
  for (const key of ['name', 'avatar']) if (!next[key]) delete next[key];
  if (JSON.stringify(next) === JSON.stringify(ownIdentity)) return;
  ownIdentity = next;
  saveIdentity();
}
function saveIdentity() {
  const session = activitySession, source = wallet, value = ownIdentity;
  if (!session?.identityKey || !source) return;
  identityWrites = identityWrites.catch(() => {}).then(async () => {
    const encrypted = await serializeIdentity(session.id, value, session.identityKey);
    if (session !== activitySession || source !== wallet || source.locked || localStorage.getItem(VAULT_KEY) !== session.vault) return;
    localStorage.setItem(IDENTITY_KEY, encrypted);
  }).catch(() => { /* derived again next time */ });
}
// The own name and picture as the page shows them (Nodus Connect,
// src/connect-main.js through wallet-extensions.js reportOwnIdentity).
onOwnIdentity(({ name = '', avatar = '' } = {}) => { if (wallet && !wallet.locked) noteIdentity({ name, avatar }); });
// Every receive-only address derived after unlock: the NODUS address (the
// own ID of Nodus Connect) first, Cellframe and Ixios after it, so they do
// not compete with it for the main thread (0.1.96 for typed words; 0.1.97 for
// the saved-wallet unlock too, which still started all three at once).
// A saved wallet's kept identity, shown before anything is derived: the
// portfolio rows of those addresses (their kept balances, a read for the
// networks that have a source) and, for Nodus Connect, the own ID, name and
// picture. Nothing signs or receives with a kept address: `wallet.addresses`
// is set only by derivation (showNodusAddress / Cellframe / Ixios).
function showKeptIdentity(kept) {
  const a = kept?.addresses || {}, opened = wallet;
  if (a.nodus || kept?.name || kept?.avatar) raise('ownIdentityKept', { address: a.nodus, name: kept.name || '', avatar: kept.avatar || '' });
  // The portfolio rows after the wallet view has been drawn (each one
  // re-draws the portfolio; measured: opening ~0.2 s later when done inline).
  setTimeout(() => { if (wallet === opened && !opened.locked) for (const [chain, address] of Object.entries(a)) if (!isPqChain(chain)) portfolio.setAddress(chain, address); }, 0);
}
function deriveOwnAddresses() {
  const opened = wallet;
  nodusAddressFirst = showNodusAddress().catch(() => {});
  void nodusAddressFirst.then(() => { if (wallet === opened && !opened.locked) { void showCellframeAddress(); showIxiosAddress(); void showPqAddresses(); } });
}
// ── Account history (src/history.js) ────────────────────────────────────
// Read for the network selected in Send / Receive, at most once per
// HISTORY_AUTO_MS by itself and once per HISTORY_MANUAL_MS on "Refresh
// history": public providers limit requests (operator 2026-10-02; Blockscout
// answered 10 requests per ~20 minutes, measured that day). Kept in memory;
// with a SAVED wallet also encrypted in HISTORY_KEY (decision
// 2026-10-02-device-cache-only-when-saved).
const HISTORY_AUTO_MS = { ethereum: 30 * 60 * 1000 }, HISTORY_AUTO_DEFAULT_MS = 5 * 60 * 1000, HISTORY_MANUAL_MS = 30 * 1000;
let historyByChain = {}, historyJob = null, historyNote = {}, accountHistoryWrites = Promise.resolve();
let ixiosCapRead = 0;   // the gas-cap read of the latest selectChain; an earlier one never writes the field
const IXIOS_GAS_HINT = 'Filled in with the Ixios protocol minimum for the current block, the price the network quotes. Native transfers use 1,000 gas. Review the quoted price and exact fee; your cap is not a network acceptance guarantee.';
// The network a history is read for: a PQ chain's selection, Ixios its own (ixiosSelection); other networks none.
const historyNetwork = chain => chain === ixiosChain ? ixiosSelection : isPqChain(chain) ? pqSelections[chain] : undefined;
const historyFor = chain => { const h = historyByChain[chain]; return h && wallet && h.address === wallet.addresses[chain] && h.networkId === historyNetwork(chain) ? h : null; };
const historyTime = ms => new Date(ms).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const shortPeer = peer => peer.length > 18 ? `${peer.slice(0, 8)}…${peer.slice(-6)}` : peer;
function renderHistory() {
  const list = $('history'), status = $('history-status'), button = $('history-refresh');
  if (!wallet) { list.replaceChildren(); status.textContent = ''; button.hidden = true; return; }
  if ($('chain').value === NODUS_ASSET.chain) { renderNodusHistory(list, status, button); return; }
  const chain = $('chain').value, h = historyFor(chain), supported = historySupported(chain);
  button.hidden = !supported; button.disabled = !!historyJob || !wallet.addresses[chain];
  status.textContent = !supported ? `Account history for ${networkFor(chain)?.name ?? chain} is not read here. Use the account explorer.`
    : historyJob?.chain === chain ? historyJob.status || `Reading account history from ${HISTORY_SOURCES[chain]}…`
    : historyNote[chain] || (h ? `${chain === 'soqucoin' ? 'Partial confirmed native SOQ net flows (up to 20); outgoing amounts include fees. Mixed/confidential/unconfirmed/missing-prevout entries omitted.' : chain === 'qtc' ? 'Up to 50 indexed transparent net flows; outgoing amounts include fees. Shielded transfers omitted; not inclusion proof.' : chain === 'algorand' ? 'Up to 50 newest top-level native payments; excludes inner transfers, fees, rewards and assets.' : `Newest ${HISTORY_LIMIT} transfers.`} As reported by ${HISTORY_SOURCES[chain]}, read ${historyTime(h.readAt)}. Your own sends are tracked above.` : 'Account history has not been read yet.');
  const el = (tag, className, text) => { const node = document.createElement(tag); node.className = className; if (text !== undefined) node.textContent = text; return node; };
  list.replaceChildren(...(supported && h ? h.rows : []).map(r => {
    const div = el('div', `activity-row history-dir-${r.dir}`), main = el('span', 'activity-main');
    const sign = r.dir === 'in' ? '+' : r.dir === 'out' ? '−' : '';
    const what = r.dir === 'self' ? 'to yourself' : r.peer ? `${r.dir === 'in' ? 'from' : 'to'} ${shortPeer(r.peer)}` : r.dir === 'in' ? 'received' : 'sent';
    main.append(el('strong', '', `${sign}${displayAmount(r.amount)} ${r.symbol}`), el('small', '', what));
    const side = el('span', 'activity-side'), badge = el('span', 'status-badge', r.status);
    badge.dataset.status = r.status;
    const when = el('time', '', historyTime(r.time)); when.dateTime = new Date(r.time).toISOString();
    side.append(badge, when);
    const footer = el('div', 'activity-footer');
    const explorer = CHAINS[r.chain]?.explorer ?? (r.chain === ixiosChain ? ixiosNetwork(h.networkId).explorer : undefined);
    if (explorer) {
      const link = document.createElement('a');
      link.href = explorer + encodeURIComponent(r.hash); link.textContent = 'View transaction'; link.target = '_blank'; link.rel = 'noopener noreferrer'; footer.append(link);
    } else footer.append(el('span', 'activity-id', `Transaction ID ${r.hash}`));
    div.append(main, side, footer);
    return div;
  }));
}
async function loadHistory(chain, { manual = false } = {}) {
  if (chain === NODUS_ASSET.chain) return loadNodusHistory({ manual });
  if (!wallet || !historySupported(chain) || historyJob?.chain === chain) return;
  // Another network's read is cancelled: only the shown network is read.
  if (historyJob) { historyJob.controller.abort(); historyJob = null; }
  const address = wallet.addresses[chain];
  if (!address) return;
  const kept = historyFor(chain), gap = manual ? HISTORY_MANUAL_MS : (HISTORY_AUTO_MS[chain] ?? HISTORY_AUTO_DEFAULT_MS);
  if (kept && Date.now() - kept.readAt < gap) {
    if (manual) { historyNote[chain] = `Read ${historyTime(kept.readAt)}. Try again in a minute — the provider limits requests.`; renderHistory(); }
    return;
  }
  const source = wallet, job = { chain, networkId: historyNetwork(chain), controller: new AbortController() };
  historyJob = job; delete historyNote[chain]; renderHistory();
  try {
    // Solana: signatures already read are not fetched again.
    const known = new Map();
    for (const r of kept?.rows || []) { if (!known.has(r.hash)) known.set(r.hash, []); known.get(r.hash).push(r); }
    const rows = await readHistory(chain, address, { endpoint: endpoints[chain], signal: job.controller.signal, networkId: job.networkId, known,
      onStatus(text) {
        if (historyJob !== job || wallet !== source) return;
        job.status = text; renderHistory();
      } });
    if (historyJob !== job || wallet !== source || source.locked || job.controller.signal.aborted || job.networkId !== historyNetwork(chain)) return;
    historyByChain[chain] = { address, networkId: job.networkId, readAt: Date.now(), rows: chain === 'soqucoin' ? rows : mergeHistory(kept?.rows, rows) };
    persistHistory();
  } catch (error) { if (historyJob === job) historyNote[chain] = error.message; }
  finally { if (historyJob === job) { historyJob = null; renderHistory(); renderActivity(); } }   // a send this read lists leaves "Sent from here" (0.1.96)
}
// Whether a kept page still belongs to this wallet's address. A PQ chain has one address per network (the shown one is
// wallet.addresses[chain]); a page of the network not shown is compared with that network's own address, and one whose
// address is not derived yet (the derivation runs after the opening) is kept, never dropped from the saved record.
const historyAddressOk = (chain, h, source) => isPqChain(chain)
  ? h.networkId !== undefined && (pqAddresses[chain]?.[h.networkId] === undefined || pqAddresses[chain][h.networkId] === h.address)
  : h.address === source.addresses[chain];
function persistHistory() {
  const session = activitySession, source = wallet;
  if (!session?.historyKey || !source) return;
  const snapshot = Object.fromEntries(Object.entries(historyByChain).filter(([chain, h]) => historyAddressOk(chain, h, source)));
  // NODUS: the last page the node answered (nodusSaved), not the one shown — a failed read clears nodusHistory but not the saved page.
  if (nodusSaved && nodusSaved.address === source.addresses.nodus) snapshot[NODUS_ASSET.chain] = nodusSaved;
  // the coins the wallet proved (plan 9.3), in the same encrypted record; a wallet that is not saved has no such record
  if (coinBook.size > 0 && source.addresses.nodus) snapshot[NODUS_COINS_KEY] = { address: source.addresses.nodus, readAt: Date.now(), coins: coinBook.toSaved() }; if (coinBook.size > 0 && source.addresses.nodus) coinBook.markSaved();
  accountHistoryWrites = accountHistoryWrites.catch(() => {}).then(async () => {
    const encrypted = await serializeHistory(session.id, snapshot, session.historyKey);
    if (session !== activitySession || source !== wallet || source.locked || localStorage.getItem(VAULT_KEY) !== session.vault) return;
    localStorage.setItem(HISTORY_KEY, encrypted);
  }).catch(() => { /* read again next time */ });
}
function clearHistory() {
  historyJob?.controller.abort(); historyJob = null; historyByChain = {}; historyNote = {}; coinBook.clear();
  nodusHistoryJob?.controller.abort(); nodusHistoryJob = null; nodusHistory = nodusSaved = null; nodusHistoryError = ''; nodusPeerNames.clear(); keptPeerNames.clear();
  renderHistory();
}
// ── NODUS account history (src/nodus/history.js) ────────────────────────
// Decision 2026-10-01-node-address-history-index.md item 6: NODUS Activity
// from the node's address history — sends from other devices, coins
// received, claims, staking, reward payouts, releases and fees. ONE node's
// local index (not consensus), from its from_height; kept in memory, and with
// a SAVED wallet also encrypted in HISTORY_KEY (persistHistory, nodusSaved;
// decision 2026-10-02-device-cache-only-when-saved): shown at once when the
// wallet opens, replaced by the next read. A typed-words wallet keeps nothing.
// Read when the connection opens (connectNodus), when the Activity page
// opens (showWalletPage), after a transaction of this wallet is confirmed
// (checkRow), on "Refresh history", and on selecting Nodus (at most once per
// HISTORY_MANUAL_MS by itself). No timer of its own. A failed read shows a
// plain note; "Sent from here" then lists every record of this tab.
let nodusHistory = null, nodusHistoryJob = null, nodusHistoryError = '';
// The last page a node answered (or the saved one that opened with the wallet): what persistHistory writes. nodusHistory
// is what is shown and is cleared by a failed read; the saved page is not.
let nodusSaved = null;
// Chain names of the counterparties (nameOf, one node), fingerprint -> name
// ('' = none); at most NODUS_NAME_LOOKUPS new lookups per read.
const nodusPeerNames = new Map(), NODUS_NAME_LOOKUPS = 20;
// The names a saved wallet learned in earlier sessions (its identity record,
// `peers`; 0.1.106): shown at once, until this session's answer for the same
// counterparty replaces it. Typed words keep nothing (decision
// 2026-10-02-device-cache-only-when-saved).
const keptPeerNames = new Map();
const peerNamesShown = () => new Map([...keptPeerNames, ...nodusPeerNames]);
function keepPeerName(peer, name) {
  const peers = { ...(ownIdentity.peers || {}) };
  delete peers[peer];
  if (name) peers[peer] = name;
  const keys = Object.keys(peers);
  for (const old of keys.slice(0, Math.max(0, keys.length - IDENTITY_PEERS_MAX))) delete peers[old];   // the last ones learned stay
  noteIdentity({ peers });
}
const nodusHistoryFor = () => (nodusHistory && wallet && nodusHistory.address === wallet.addresses.nodus ? nodusHistory : null);
function renderNodusHistory(list, status, button) {
  const client = nodusClient, readable = !!client?.historyReadable, kept = nodusHistoryFor();
  button.hidden = false; button.disabled = !!nodusHistoryJob || !readable;
  status.textContent = !readable && !kept && !nodusHistoryError
    ? (client?.state === 'ready' ? 'Account history is not available in this wallet version. Your sends from this wallet are listed above.' : 'Account history is read from a Nodus node once the wallet is connected.')
    : nodusHistoryStatus({ page: kept?.page ?? null, error: nodusHistoryError, reading: !!nodusHistoryJob, readAt: kept ? historyTime(kept.readAt) : '', limit: NODUS_HISTORY_LIMIT });
  const el = (tag, className, text) => { const node = document.createElement(tag); node.className = className; if (text !== undefined) node.textContent = text; return node; };
  // a received line is "being checked" until a coin of its amount that this wallet proved is there for it (plan section 9,
  // rows "New incoming coin" and "Account history"); every other line is what one node reported, as before
  const lines = markProvenIncoming((kept ? kept.page.entries : []).map(entry => nodusHistoryRow(entry, { names: peerNamesShown(), tokens: nodusPins })), coinBook);
  list.replaceChildren(...lines.map(r => {
    const div = el('div', `activity-row nodus-history-row${r.dir ? ` history-dir-${r.dir}` : ''}`), main = el('span', 'activity-main');
    main.append(el('strong', '', r.amount ? `${r.sign}${r.amount}` : r.title), el('small', '', [r.amount ? r.title : '', r.detail].filter(Boolean).join(' · ')));
    const checking = r.proven === false;
    const side = el('span', 'activity-side'), badge = el('span', 'status-badge', checking ? 'being checked' : 'confirmed');
    badge.dataset.status = checking ? 'pending' : 'confirmed';
    const where = el('small', '', `Block ${r.height}`);
    if (r.time !== null) { const when = el('time', '', historyTime(r.time)); when.dateTime = new Date(r.time).toISOString(); where.append(' · ', when); }
    side.append(badge, where);
    const footer = el('div', 'activity-footer');
    // The node lists a transaction by its full-wire id, not by the Transfer
    // ID "Sent from here" shows (the intent id): a different number for the
    // same transaction, so it is named differently.
    if (r.wire) footer.append(el('span', 'activity-id', `Network record ID ${r.wire}`));
    div.append(main, side, footer);
    return div;
  }));
}
// `manual`: "Refresh history"; `force`: the connection opened, the Activity
// page opened, or a transaction was confirmed. Otherwise (selecting Nodus)
// a page read less than HISTORY_MANUAL_MS ago is kept.
async function loadNodusHistory({ manual = false, force = false } = {}) {
  const client = nodusClient, source = wallet;
  if (!source || !client?.historyReadable || nodusHistoryJob) { renderHistory(); return; }
  const address = source.addresses.nodus;
  if (!address || address !== client.fingerprint) return;
  const kept = nodusHistoryFor();
  if (!manual && !force && kept && Date.now() - kept.readAt < HISTORY_MANUAL_MS) return;
  const job = { controller: new AbortController() };
  nodusHistoryJob = job; nodusHistoryError = ''; renderHistory();
  try {
    const page = await client.addrHistory({ limit: NODUS_HISTORY_LIMIT }, { signal: job.controller.signal });
    if (nodusHistoryJob !== job || wallet !== source) return;
    nodusHistory = nodusSaved = { address, page, readAt: Date.now() };
    persistHistory();
    void nameNodusPeers(page, source, client);
  } catch (error) {
    // No error wall: the note says it, and "Sent from here" lists every
    // record of this tab again (no node page to show them as).
    // A busy node on a read nobody pressed for (web 0.1.119, isNodusBusy):
    // transient — the page read before stays, no note; the next read
    // (opening Activity, a confirmed transaction, Refresh) asks again.
    if (nodusHistoryJob === job && !manual && isNodusBusy(error)) return;
    if (nodusHistoryJob === job) { nodusHistory = null; nodusHistoryError = String(error?.message || 'the read failed.'); }
  } finally {
    if (nodusHistoryJob === job) { nodusHistoryJob = null; renderHistory(); renderActivity(false); }
  }
}
async function nameNodusPeers(page, source, client) {
  if (!client.nameable) return;
  const peers = [...new Set(page.entries.map(e => e.peer).filter(peer => peer && !nodusPeerNames.has(peer)))].slice(0, NODUS_NAME_LOOKUPS);
  // All the names are asked together, so their proofs make one round (src/nodus/proven-names.js). A name that is not proven
  // (and not an entry node's word) is not an answer: it is shown as "no name yet" and asked again at the next read.
  await Promise.all(peers.map(async peer => {
    try {
      const found = await provenNameOf(client, peer);
      if (wallet !== source || client !== nodusClient || found.kind === 'unknown') return;
      // a name only an entry node reports is shown marked and is not kept on the device (plan section 1, rule 1)
      const name = found.kind === 'none' ? '' : found.name;
      nodusPeerNames.set(peer, found.kind === 'reported' ? `${name} (reported by one node)` : name);
      if (found.kind !== 'reported' && (keptPeerNames.get(peer) || '') !== name) keepPeerName(peer, name);
    } catch { /* not an answer: asked again next read */ }
  }));
  if (wallet !== source || client !== nodusClient) return;
  if (peers.length && $('chain').value === NODUS_ASSET.chain) renderHistory();
}
$('history-refresh').onclick = () => void loadHistory($('chain').value, { manual: true });
// The markup's "Sent from here" empty line (index.html), restored whenever
// no record is hidden behind the NODUS account history.
const ACTIVITY_EMPTY_TEXT = document.querySelector('#activity + .activity-empty')?.textContent ?? '';
function renderActivity(save = true) {
  // A row is laid out like a portfolio holding row (src/portfolio-view.js):
  // amount and what it did on the left, status and when on the right, the
  // network's note below, then the transaction link and any row action.
  const el = (tag, className, text) => { const node = document.createElement(tag); node.className = className; if (text !== undefined) node.textContent = text; return node; };
  // NODUS: a record the node's account history already lists is shown there
  // only, once (src/nodus/history.js localRowsToShow — the wire id, or the
  // confirmed block). Display only: the tracker still follows every record
  // (trackActivity reads visibleActivity, not this list).
  // Where the chain's account history is read, a confirmed send leaves this
  // list (and the saved Activity) only once that list SHOWS it — its wire or
  // block (NODUS, localRowsToShow) or its hash (the other networks) — and is
  // marked `listed`; until then it stays here (0.1.96, BUGS W-05: since
  // 0.1.91 it left at confirmation, before the history was read again, and
  // could be in neither list).
  const all = visibleActivity(), chain = $('chain').value, nodus = chain === NODUS_ASSET.chain;
  const rows = sentRowsToShow(all, nodus ? { nodus, nodusPage: nodusHistoryFor()?.page ?? null } : { historyRows: historyFor(chain)?.rows || [] });
  if (save) void persistActivity().catch(error => { $('vault-status').textContent = error.message; });
  const empty = document.querySelector('#activity + .activity-empty');
  if (empty) empty.textContent = rows.length < all.length ? 'Nothing waiting here: your confirmed transactions are listed under Account history below.' : ACTIVITY_EMPTY_TEXT;
  $('activity').replaceChildren(...rows.map(row => {
    const div = el('div', 'activity-row');
    // A claim of this wallet's allocation (src/adapters/nodus.js isClaimRow)
    // pays the wallet itself.
    const claim = adapters.nodus.isClaimRow(row);
    // A staking row (0.1.29) carries its action in `kind` in this tab only
    // (src/activity.js recordActivity); reloaded, it reads as a transfer.
    const what = claim ? ['Allocation claim', '→ your address']
      : row.kind === 'delegate' ? ['Delegation', `→ witness ${row.to}`]
      : row.kind === 'undelegate' ? ['Undelegation', `back from witness ${row.to} (returned locked)`]
      : row.kind === 'stake' ? ['Witness bond']
      : row.kind === 'name' ? ['Chain name registration', row.name ? `"${row.name}"` : 'for your address']
      // HF-6 (Nodus Connect "Nodus" page, src/nodus-roles.js): this tab only
      : row.kind === 'role' ? [row.roleTitle || 'Witness or storage node']
      : [`→ ${row.to}`];
    // A smart-contract row: the NODUS moved and the fee on their own
    // (src/activity.js evmActivityText), not the stored amount + fee sum.
    const evm = row.kind === 'evm' ? evmActivityText(row) : null;
    const main = el('span', 'activity-main');
    // a token row's symbol is judged against the pinned list (unknown token)
    main.append(el('strong', '', evm ? evm.amount : `${row.amount} ${activitySymbol(row, nodusPins, nodusPinsKnown)}`), el('small', '', evm ? evm.what : what.join(' · ')));
    const side = el('span', 'activity-side'), badge = el('span', 'status-badge', row.status);
    badge.dataset.status = row.status;
    const when = el('time', '', new Date(row.createdAt).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }));
    when.dateTime = row.createdAt;
    const where = el('small', '', `${networkFor(row.chain)?.name ?? row.chain} · `); where.append(when);
    side.append(badge, where);
    const footer = el('div', 'activity-footer');
    // A NODUS transaction the node answered "busy" at Confirm (web 0.1.124,
    // src/nodus/resubmit.js): its signed bytes are kept on the row in this
    // tab until it is final; it says so and offers "Try again" (the same
    // bytes). Read from the kept bytes, never from the note, which the
    // tracker rewrites on every check.
    dropSettledEnvelope(row);
    const ready = row.chain === NODUS_ASSET.chain && canResubmit(row);
    div.append(main, side, el('p', 'activity-note', ready ? busyReadyText(row.kind) : row.readError || row.note), footer);
    // NODUS has no explorer link in the first delivery (design §1.4).
    if (CHAINS[row.chain]) {
      const link = document.createElement('a');
      link.href = CHAINS[row.chain].explorer + encodeURIComponent(row.hash); link.textContent = 'View transaction'; link.target = '_blank'; link.rel = 'noopener noreferrer'; footer.append(link);
    } else footer.append(el('span', 'activity-id', `${claim ? 'Claim ID' : row.kind ? 'Transaction ID' : 'Transfer ID'} ${row.hash}`));
    if (ready) footer.append(tryAgainButton(row));
    if ((['soqucoin','splendor','asentum','ckb'].includes(row.chain) || row.chain === 'ixios') && capabilitiesFor(row.chain).send && row.signedPayload && !row.notSubmitted && ['pending', 'unknown'].includes(row.status)) {
      const recover = document.createElement('button'); recover.type = 'button'; recover.className = 'secondary small';
      recover.textContent = 'Review same-transaction recovery'; recover.onclick = () => void (row.chain === 'asentum' ? reviewAsentumRecovery(row) : row.chain === 'splendor' ? reviewSplendorRecovery(row) : row.chain === 'ckb' ? reviewCkbRecovery(row) : row.chain === 'ixios' ? reviewIxiosRecovery(row) : reviewSoquRecovery(row)); footer.append(recover);
    }
    // A NODUS send always resolves: included, or 'expired' once the chain passes
    // its expiry block. Its coins stay held until then (src/adapters/nodus.js
    // lockedInputs), so it is never marked abandoned by hand.
    // An Ixios row is never marked abandoned by hand either: only its recovery or a terminal observation ends it.
    if (!terminal(row.status) && row.chain !== 'ixios' && row.chain !== NODUS_ASSET.chain && !['algorand', 'soqucoin', 'splendor', 'asentum', 'ckb'].includes(row.chain)) {
      const abandon = document.createElement('button'); abandon.type = 'button'; abandon.className = 'secondary small';
      abandon.textContent = row._abandonArmed ? 'Confirm abandon' : 'Mark as abandoned';
      abandon.onclick = () => {
        if (row._abandonArmed) {
          row.status = 'abandoned'; row.note = 'Marked abandoned by you; the network may still include it. Check the explorer.'; delete row._abandonArmed;
          renderActivity();
        } else { row._abandonArmed = true; renderActivity(false); }
      };
      footer.append(abandon);
    }
    return div;
  }));
}
// NODUS rows are checked through the send module (block scan for the
// intent_id; for a claim, for the coin it creates). A claim that reaches a
// final state re-reads the NODUS balance and the claim offer once the
// tracker has stored that state on the row (it does so after this returns).
// Any transaction of this wallet confirmed now: its network's balance is read
// again at once, in the background (0.1.102, operator: "birine nodus
// gönderdikten sonra hemen bakiye güncellenmiyor … yarım dakika sonra refresh
// ettiğim zaman … düzeliyor"); before, only a NODUS claim did so.
const checkRow = async (row, options) => {
  const update = await checkRowStatus(row, options);
  if (update.status === 'confirmed' && row.status !== 'confirmed') setTimeout(() => { if (wallet) portfolio.reread(row.chain); }, 0);
  return update;
};
const checkRowStatus = async (row, options) => {
  if (row.chain !== NODUS_ASSET.chain) {
    const update = await checkActivity(row, options);
    // Confirmed now: read the account history once (at most every
    // HISTORY_MANUAL_MS) while its network is shown, so the send can move
    // to that list (renderActivity `listed`, 0.1.96 W-05).
    if (update.status === 'confirmed' && row.status !== 'confirmed' && historySupported(row.chain)) setTimeout(() => {
      const kept = historyFor(row.chain);
      if (wallet && $('chain').value === row.chain && (!kept || Date.now() - kept.readAt >= HISTORY_MANUAL_MS)) void loadHistory(row.chain, { manual: true });
    }, 0);
    return update;
  }
  const update = await adapters.nodus.checkNodusActivity(row, { ...options, client: nodusClient, proofs: nodusProofs });
  // a proof round changed what is remembered of the wallet's coins: kept with the history record (plan 9.3)
  if (update.proofHeight !== undefined && coinBook.dirty) persistHistory();
  if (adapters.nodus.isClaimRow(row) && terminal(update.status) && !terminal(row.status)) setTimeout(() => {
    if (!wallet || !nodusClient) return;
    void refreshClaim();               // its balance: checkRow above
  }, 0);
  // Any other NODUS transaction that reaches a final state may have moved a
  // delegation or the validator list, or registered this wallet's chain
  // name (a reloaded row no longer says which): re-read both once.
  else if (terminal(update.status) && !terminal(row.status)) setTimeout(() => { if (wallet && nodusClient) { void refreshStaking(); void refreshName(); } }, 0);
  // A transaction of this wallet now confirmed: the node's account history
  // lists it — read it again once (it then shows it there, once).
  if (update.status === 'confirmed' && row.status !== 'confirmed') setTimeout(() => { if (wallet && nodusClient) void loadNodusHistory({ force: true }); }, 0);
  return update;
};
// The pop-up at the bottom of the screen after a role, staking, name or claim
// transaction (src/tx-notice.js, BUGS.md W-36): opened where the status line
// says "submitted", it reads the same Activity record the tracker updates
// (no second check) and is refreshed in the tracker's change callback.
const txNotice = createTxNotice({ document });
function trackActivity() { stopTracking(); renderActivity(); if (wallet) stopTracking = watchActivity(visibleActivity, () => { renderActivity(); followSubmission(); txNotice.sync(history); void reconcileQuarantine(); }, { check: checkRow }); }
const endpoints = Object.fromEntries(Object.entries(CHAINS).map(([key, chain]) => [key, chain.endpoint]));
// Receive-only networks outside CHAINS, in asset-row order. Network choices,
// badges and filters group these definitions by wallet key profile. None can
// be sent to: src/wallet.js has no adapter for them. Nodus leads every list
// and is selected when the page loads. In asset rows the extra networks follow CHAINS. Nodus has
// no endpoint: nothing reads a balance for it (src/nodus/network.js).
// With a send module in the build, the receive-only entry is the
// "connecting" one (src/nodus/network.js nodusNetworkFor).
const NODUS_HAS_MODULE = nodusSendModuleFactory !== null;
const leadingNetworks = [{ network: nodusNetworkFor(false, { module: NODUS_HAS_MODULE }), asset: NODUS_ASSET }];
const extraNetworks = [];
if (CPUNK_ENABLED) { endpoints.cellframe = CELLFRAME.endpoint; extraNetworks.push({ network: CELLFRAME, asset: CPUNK_ASSET }); }
// Ixios: balance, receive and, on both listed networks, send (src/pq/ixios-transfer.js; the shared gate in src/pq/send-gates.js).
// The network config of each id, built once: the mainnet one is the object the portfolio is created with (see selectIxiosNetwork).
const ixiosConfigs = {};
function ixiosConfig(id) {
  const entry = ixiosNetwork(id);
  return ixiosConfigs[entry.id] ??= entry.id === 'mainnet' ? walletIxiosNetwork(IXIOS_NETWORK, 'mainnet')
    : { ...walletIxiosNetwork(IXIOS_NETWORK, entry.id), endpoint: entry.endpoint, rpcOptions: entry.rpcOptions, stage: entry.label, testnet: true, networkId: entry.id };
}
{
  ixiosChain = IXIOS_ASSET.chain;
  endpoints[ixiosChain] = IXIOS_NETWORK.endpoint; extraNetworks.push({ network: ixiosConfig('mainnet'), asset: IXIOS_ASSET });
}
extraNetworks.push(...PQ_ENTRIES.map(entry => ({ ...entry, network: walletPqNetwork(entry.asset.chain, entry.network, pqSelections[entry.asset.chain]) })));
// The NODUS entry is swapped for its sendable variant only while a send module
// is ready (setNodusReady below); without a module it stays receive-only.
const receiveOnlyNetworks = Object.fromEntries([...leadingNetworks, ...extraNetworks].map(({ network, asset }) => [asset.chain, network]));
function networkFor(chain) { return CHAINS[chain] || receiveOnlyNetworks[chain]; }
const portfolio = createPortfolio({
  // cellframeReader / ixiosReader are set, in the same module-load callback as
  // their address derivation, before either ever reports an address to the
  // portfolio, so each is ready by the time its branch runs.
  // NODUS is read only while its send module is ready (it is not in the
  // portfolio's read list otherwise), through that module's client.
  readBalances: (chain, address, endpoint, options) => Object.hasOwn(pqBalanceReaders, chain)
    ? pqBalanceReaders[chain](address, { ...options, networkId: pqSelections[chain] })
    : chain === 'cellframe'
    ? cellframeReader(address, endpoint, options)
    : chain === ixiosChain ? ixiosReader(address, endpoint, options)
    : chain === NODUS_ASSET.chain ? adapters.nodus.balances(chain, address, endpoint, { ...options, client: nodusClient, proofs: nodusProofs }).finally(() => { syncNodusPins(); if (coinBook.dirty) persistHistory(); })
    : adapters[chain].balances(chain, address, endpoint, options),
  // action 'send' / 'receive' (the row's buttons) also moves focus to that block
  // of the Send / Receive panel; 'select' (a click on the row itself) only
  // switches the panel's network, and when the dashboard is single-column (the
  // panel below the asset list: SINGLE_COLUMN_DASHBOARD) scrolls it into view.
  selectAsset(chain, symbol, action) {
    if (!wallet) return;
    if (action !== 'earn' && action !== 'choose') navigateWalletPage(null);
    $('chain').value = chain; selectChain();
    if (!selectAssetOption(chain, symbol) && action === 'send') {
      message(`${symbol} is unavailable right now. Nothing was started.`, { category: 'send', error: true });
      return;
    }
    if (action === 'select') { if (matchMedia(SINGLE_COLUMN_DASHBOARD).matches) $('send-form').scrollIntoView({ block: 'start' }); return; }
    // 'choose' (a network badge, 0.1.108): only the network changes — the
    // TRANSFER NETWORK box below says it — nothing scrolls, nothing opens.
    if (action === 'choose') return;
    $(action === 'send' ? 'quick-send' : action === 'earn' ? 'quick-earn' : 'quick-receive').click();
  },
  onKept: entries => persistBalances(entries),
  leadingNetworks,
  extraNetworks
});
// The status line after a submission follows its Activity record: it changes
// when the tracker (trackActivity) stores a network answer on the record
// (src/activity.js submissionStatus), and stops following once that answer
// is final or any other message replaces the line. It is written only when
// its text changes (Nodus Connect re-shows its toast on every write,
// src/connect-main.js).
let submissionFollow = null;
// Every status text shown here also goes to the session log (scrubbed
// there: no IDs, addresses, quoted names or amounts); `category` and
// `error` only sort it in the Logs view.
const message = (text, { category = 'wallet', error = false } = {}) => {
  submissionFollow = null; $('wallet-status').textContent = text;
  if (text) sessionLog.log(category, text, { error });
};
// The session-log category of a review's transaction (transfer.kind).
const logCategoryFor = kind => (['delegate', 'undelegate', 'stake', 'role'].includes(kind) ? 'stake' : kind === 'name' ? 'names' : kind === 'claim' ? 'wallet' : 'send');
function explorerLink(chain, hash) {
  const link = document.createElement('a'); link.href = CHAINS[chain].explorer + encodeURIComponent(hash); link.textContent = `View transaction ${hash}`; link.target = '_blank'; link.rel = 'noopener noreferrer';
  return link;
}
// ── Address book (src/address-book.js) ─────────────────────────────────
// Saved recipients { label, network, address } for every network the wallet
// sends on (operator 2026-10-03; the DNA Connect app's address book,
// dna_engine_addressbook.c). Each address is checked by its own network's
// check (ADDRESS_CHECKS, the same checks the send path uses: src/adapters
// isRecipientAddress, nodusRecipient; Cellframe's is structural only,
// src/cpunk-protocol.js). The send form of a network offers only that
// network's entries (plus, on Nodus Connect, the contacts for NODUS —
// wallet-extensions.js gather 'recipients'); a choice only fills the
// recipient field, which prepareTransfer checks as if typed.
// Kept with a SAVED wallet only, encrypted under its own key
// (ADDRESS_BOOK_KEY, src/activity-storage.js serializeAddressBook; decision
// 2026-10-02-device-cache-only-when-saved); an unsaved wallet keeps it in
// memory until lock, and saving the wallet saves it too.
function evmAddressCheck(name) {
  return text => {
    if (!adapters.ethereum.isRecipientAddress(text)) throw new Error(`Enter a ${name} address: 0x and 40 characters 0-9, a-f.`);
    // A mixed-case address carries a checksum (EIP-55); getAddress refuses a
    // wrong one and gives the checksummed form that is saved.
    try { return getAddress(text); } catch { throw new Error(`This ${name} address does not match its own check (capital and small letters). Copy it again from your source.`); }
  };
}
const ADDRESS_CHECKS = {
  ...pqAddressBookChecks,
  soqucoin: text => { soquScript(text); return text; },
  algorand: text => { algorandAddressBytes(text); return text; },
  nodus: text => adapters.nodus.nodusRecipient(text),
  ethereum: evmAddressCheck('Ethereum'),
  bsc: evmAddressCheck('BNB Smart Chain'),
  solana: text => { if (!adapters.solana.isRecipientAddress(text)) throw new Error('Enter a Solana address.'); return text; },
  tron: text => { if (!adapters.tron.isRecipientAddress(text)) throw new Error('Enter a TRON address.'); return text; },
  ...(CPUNK_ENABLED ? { cellframe: validateCellframeAddress } : {})
};
// The networks an address can be saved for, in the network selector's order.
const ADDRESS_NETWORKS = [...leadingNetworks.map(({ asset }) => asset.chain), ...Object.keys(CHAINS), ...extraNetworks.map(({ asset }) => asset.chain)].filter(chain => ADDRESS_CHECKS[chain]);
setNetworkSelectOptions($('address-book-network'), ADDRESS_NETWORKS.map(chain => [chain, networkFor(chain)]));
let addressBook = [], addressBookEditing = null, addressBookDeleteArmed = null, addressBookNote = '', addressBookWrites = Promise.resolve();
// The saved address book did not authenticate or check out at unlock: it is
// left as it is until the user saves an address (commitAddressBook).
let addressBookUnreadable = false;
let recipientChoicesShown = [], lastSentRecipient = null;
const shortAddress = address => address.length > 20 ? `${address.slice(0, 10)}…${address.slice(-6)}` : address;
// Saved encrypted only while a SAVED wallet is open (activitySession with
// its address book key). Resolves true when written, false when there is
// nothing to write to (unsaved wallet, or the wallet changed meanwhile);
// rejects when the browser refused the write.
function persistAddressBook() {
  const session = activitySession, source = wallet, entries = addressBook;
  if (!session?.addressBookKey || !source) return Promise.resolve(false);
  const write = addressBookWrites.catch(() => {}).then(async () => {
    const encrypted = await serializeAddressBook(session.id, entries, session.addressBookKey);
    if (session !== activitySession || source !== wallet || source.locked || localStorage.getItem(VAULT_KEY) !== session.vault) return false;
    localStorage.setItem(ADDRESS_BOOK_KEY, encrypted);
    return true;
  });
  addressBookWrites = write;
  return write;
}
function addressBookStatus(text) { $('address-book-status').textContent = text; }
function resetAddressForm() {
  addressBookEditing = null;
  $('address-book-label').value = ''; $('address-book-address').value = '';
  $('address-book-form-title').textContent = 'Add an address';
  $('address-book-save').textContent = 'Save address';
  $('address-book-cancel').hidden = true;
}
function renderAddressBook() {
  $('address-book-storage').textContent = !wallet ? ''
    : [activitySession?.addressBookKey ? 'Saved encrypted with this wallet on this device.' : 'This wallet is not saved on this device: the address book is kept only until you lock. Save the wallet in Device & settings to keep it.', addressBookNote].filter(Boolean).join(' ');
  const el = (tag, className, text) => { const node = document.createElement(tag); node.className = className; if (text !== undefined) node.textContent = text; return node; };
  const small = (text, onClick) => { const node = el('button', 'secondary small', text); node.type = 'button'; node.onclick = onClick; return node; };
  if (addressBookDeleteArmed && !addressBook.some(e => e.id === addressBookDeleteArmed)) addressBookDeleteArmed = null;
  $('address-book-list').replaceChildren(...(wallet && addressBook.length ? addressBook.map(entry => {
    const row = el('div', 'address-book-row'), main = el('span', 'address-book-main');
    // The label is the user's own text, checked when saved (address-book.js
    // addressLabel); shown as text only.
    main.append(el('strong', '', entry.label), el('small', '', `${networkFor(entry.network)?.name ?? entry.network}${ADDRESS_CHECKS[entry.network] ? '' : ' · not available in this version'}`), el('code', 'address-book-address', entry.address));
    const actions = el('span', 'address-book-row-actions');
    const armed = addressBookDeleteArmed === entry.id;
    actions.append(
      small('Edit', () => editAddress(entry.id)),
      small(armed ? 'Confirm delete' : 'Delete', () => void deleteAddress(entry.id)));
    if (armed) actions.append(small('Keep', () => { addressBookDeleteArmed = null; renderAddressBook(); }));
    row.append(main, actions);
    return row;
  }) : wallet ? [el('p', 'hint', 'No saved addresses yet. Add one below, or save a recipient after you send.')] : []));
  renderRecipientBook();
}
// Every change: the list in memory first, then saved (a saved wallet).
async function commitAddressBook(next, done) {
  const source = wallet;
  addressBook = next; addressBookNote = ''; addressBookUnreadable = false; renderAddressBook();
  let saved;
  try { saved = await persistAddressBook(); }
  catch { if (wallet === source) addressBookStatus(`${done} It could not be saved on this device (the browser refused); it is kept until you lock.`); return; }
  if (wallet !== source) return;
  addressBookStatus(saved ? done : `${done} It is kept until you lock (this wallet is not saved on this device).`);
}
function editAddress(id) {
  const entry = addressBook.find(e => e.id === id);
  if (!entry) return;
  addressBookEditing = id;
  $('address-book-label').value = entry.label;
  // A network this version cannot check is not in the selector: such an
  // entry can be renamed only by deleting and saving it again.
  if (!ADDRESS_CHECKS[entry.network]) { resetAddressForm(); addressBookStatus('This address is of a network this version does not offer; it can only be deleted here.'); return; }
  $('address-book-network').value = entry.network; $('address-book-address').value = entry.address;
  $('address-book-form-title').textContent = 'Change an address';
  $('address-book-save').textContent = 'Save changes';
  $('address-book-cancel').hidden = false;
  addressBookStatus('');
  $('address-book-label').focus();
}
async function deleteAddress(id) {
  if (!wallet) return;
  if (addressBookDeleteArmed !== id) { addressBookDeleteArmed = id; renderAddressBook(); return; }
  addressBookDeleteArmed = null;
  if (addressBookEditing === id) resetAddressForm();
  await commitAddressBook(removeAddress(addressBook, id), 'Address deleted.');
}
$('address-book-form').onsubmit = async event => {
  event.preventDefault();
  if (!wallet) return;
  try {
    const fields = { label: $('address-book-label').value, network: $('address-book-network').value, address: $('address-book-address').value };
    const editing = addressBookEditing;
    const next = editing ? updateAddress(addressBook, editing, fields, ADDRESS_CHECKS) : addAddress(addressBook, fields, ADDRESS_CHECKS);
    resetAddressForm();
    await commitAddressBook(next, editing ? 'Address changed.' : 'Address saved.');
    if (lastSentRecipient && findAddress(addressBook, lastSentRecipient.chain, lastSentRecipient.address)) hideSaveRecipient();
  } catch (error) { addressBookStatus(error.message); }
};
$('address-book-cancel').onclick = () => { resetAddressForm(); addressBookStatus(''); };
// The send form: the saved entries of the selected network, then (Nodus
// Connect) the contacts for NODUS; each address checked again here, and the
// wallet's own address left out.
function recipientChoices(chain) {
  if (!wallet || !ADDRESS_CHECKS[chain]) return [];
  const saved = addressesFor(addressBook, chain).map(e => ({ label: e.label, address: e.address, group: 'Address book' }));
  const extra = [];
  for (const r of gather('recipients', { network: chain })) {
    if (!r || typeof r.label !== 'string' || !r.label || r.label.length > 64) continue;
    let address;
    try { address = checkAddress(chain, r.address, ADDRESS_CHECKS); } catch { continue; }
    if ([...saved, ...extra].some(c => c.address === address)) continue;
    extra.push({ label: r.label, address, group: 'Contacts' });
  }
  return [...saved, ...extra].filter(c => c.address !== wallet.addresses[chain]);
}
function renderRecipientBook() {
  const chain = $('chain').value, choices = recipientChoices(chain);
  recipientChoicesShown = choices;
  const select = $('recipient-saved'), groups = new Map();
  choices.forEach((c, index) => {
    if (!groups.has(c.group)) { const group = document.createElement('optgroup'); group.label = c.group; groups.set(c.group, group); }
    groups.get(c.group).append(new Option(`${c.label} · ${shortAddress(c.address)}`, String(index)));
  });
  select.replaceChildren(new Option('Saved recipients…', ''), ...groups.values());
  const current = choices.findIndex(c => c.address === $('recipient').value.trim());
  select.value = current >= 0 ? String(current) : '';
  $('recipient-book').hidden = choices.length === 0;
}
$('recipient-saved').onchange = () => {
  const choice = recipientChoicesShown[Number($('recipient-saved').value)];
  if ($('recipient-saved').value === '' || !choice) return;
  $('recipient').value = choice.address;
};
// The list is read again when the recipient field is used (contacts can
// change while the wallet is open); a typed address that differs from the
// chosen one clears the choice.
$('recipient').addEventListener('focus', renderRecipientBook);
$('recipient').addEventListener('input', () => {
  const choice = recipientChoicesShown[Number($('recipient-saved').value)];
  if ($('recipient-saved').value !== '' && choice?.address !== $('recipient').value.trim()) $('recipient-saved').value = '';
});
// After a plain send: offer to save its recipient (the address the transfer
// was built for — for a chain name, the address the name resolved to).
function hideSaveRecipient() { lastSentRecipient = null; $('save-recipient-row').hidden = true; $('save-recipient-text').textContent = ''; }
function offerSaveRecipient(chain, to, suggested) {
  hideSaveRecipient();
  if (!wallet || !ADDRESS_CHECKS[chain]) return;
  let address;
  try { address = checkAddress(chain, to, ADDRESS_CHECKS); } catch { return; }
  if (findAddress(addressBook, chain, address) || address === wallet.addresses[chain]) return;
  lastSentRecipient = { chain, address, suggested: typeof suggested === 'string' ? suggested : '' };
  $('save-recipient-text').textContent = `${shortAddress(address)} is not in your address book.`;
  $('save-recipient-row').hidden = false;
}
$('save-recipient').onclick = () => {
  if (!wallet || !lastSentRecipient) return;
  resetAddressForm();
  $('address-book-network').value = lastSentRecipient.chain;
  $('address-book-address').value = lastSentRecipient.address;
  $('address-book-label').value = lastSentRecipient.suggested;
  addressBookStatus('Give this address a name, then press Save address.');
  navigateWalletPage('address-book', { focus: false });
  $('address-book-label').focus({ preventScroll: true });
};
function clearAddressBook() {
  addressBook = []; addressBookNote = ''; addressBookUnreadable = false; addressBookDeleteArmed = null; recipientChoicesShown = [];
  resetAddressForm(); addressBookStatus(''); hideSaveRecipient();
  $('recipient-saved').replaceChildren(new Option('Saved recipients…', '')); $('recipient-book').hidden = true;
  $('address-book-list').replaceChildren(); $('address-book-storage').textContent = '';
}
function followSubmission() {
  const follow = submissionFollow;
  if (!follow) return;
  const text = submissionStatus(follow.record, follow);
  if (text === null || text === follow.shown) return;
  follow.shown = text; $('wallet-status').textContent = follow.link ? `${text} ` : text;
  sessionLog.log(logCategoryFor(follow.record.kind), text, { error: ['failed', 'expired', 'replaced', 'unverified'].includes(follow.record.status) });
  if (follow.link) $('wallet-status').append(explorerLink(follow.record.chain, follow.record.hash));
  if (terminal(follow.record.status)) submissionFollow = null;
}
setNetworkSelectOptions($('chain'), [
  ...leadingNetworks.map(({ network, asset }) => [asset.chain, network]),
  ...Object.entries(CHAINS),
  ...extraNetworks.map(({ network, asset }) => [asset.chain, network]),
]);
const pqStatus = document.createElement('p'), pqRecoveryNote = document.createElement('p');
pqStatus.id = 'pq-address-status'; pqStatus.className = pqRecoveryNote.className = 'hint';
pqStatus.setAttribute('role', 'status'); pqStatus.setAttribute('aria-live', 'polite');
pqRecoveryNote.id = 'pq-recovery-note';
pqRecoveryNote.textContent = 'Recover this address with your Nodus recovery phrase. Native chain wallets may derive different addresses.';
for (const node of [pqStatus, pqRecoveryNote]) node.hidden = true;
// The network of a chain with more than one (PQ chains, Ixios) is chosen in Device & settings only (the lists built by
// buildNetworkSettings); this is what a choice does. Ixios is not a PQ chain (it keeps its own module and address path).
function chooseNetwork(chain, id) {
  if (chain === ixiosChain) { selectIxiosNetwork(ixiosNetwork(id).id); return; }
  if (!isPqChain(chain)) return;
  if (isPqChain(chain) && historySupported(chain)) {
    if (historyJob?.chain === chain) { historyJob.controller.abort(); historyJob = null; }
    // The kept page of the other network stays (it is saved for a saved wallet and historyFor never shows it here).
    delete historyNote[chain];
  }
  pqSelections[chain] = pqNetwork(chain, id).id;
  syncPqAddress(chain);
  if (wallet && !wallet.locked) selectChain();
}
// Mirrors the chosen networks into the lists of Device & settings (an opening resets them without the user touching a list).
function syncNetworkChoices() {
  for (const [chain, select] of networkChoices) select.value = chain === ixiosChain ? ixiosSelection : pqSelections[chain];
}
function updatePqStatus(chain) {
  const shown = isPqChain(chain);
  pqStatus.hidden = !shown;
  // Native-word chains derive the chain wallet's own address: the "may derive different addresses" note is untrue there.
  pqRecoveryNote.hidden = !shown || PQ_NATIVE_WORD_CHAINS.includes(chain);
  if (!shown) { pqStatus.textContent = ''; return; }
  const choice = pqNetwork(chain, pqSelections[chain]);
  // UI pack 2026-11-03 (operator "2"): no "derived locally" line once the address is shown; style.css hides the empty line.
  pqStatus.textContent = pqAddresses[chain]?.[choice.id] ? ''
    : pqErrors[chain] || (pqPending || pqSource !== wallet ? 'Deriving receive address locally…' : 'Receive address unavailable. Lock and reopen your wallet to retry.');
}
function syncPqAddress(chain) {
  syncNetworkChoices();
  if (!wallet || wallet.locked) return;
  const choice = pqNetwork(chain, pqSelections[chain]);
  const address = pqAddresses[chain]?.[choice.id];
  if (address) wallet.addresses[chain] = address; else delete wallet.addresses[chain];
  receiveOnlyNetworks[chain] = { ...walletPqNetwork(chain, PQ_NETWORKS[chain], choice.id), stage: choice.label };
  portfolio.setNetwork(chain, receiveOnlyNetworks[chain], { forgetKept: Object.hasOwn(pqBalanceReaders, chain) });
  portfolio.setAddress(chain, address);
  if ($('chain').value === chain) {
    setReceiveAddress(address || '');
    updatePqStatus(chain);
    if (isPqChain(chain) && historySupported(chain)) { renderHistory(); void loadHistory(chain); }
  }
}
// Chooses the Ixios network (an id of IXIOS_NETWORKS). Mainnet is the same ixiosConfig object the portfolio was
// created with (Send follows the shared gate); the test network gets its own with its endpoint, option list and stage label, marked testnet (with its network id) so
// the kept balances carry that network's own identity (src/portfolio.js networkIdOf). The kept balances of Ixios
// are forgotten (one key serves both networks) and a read in flight is aborted by setNetwork.
function selectIxiosNetwork(id) {
  const entry = ixiosNetwork(id);
  if (ixiosSelection === entry.id) return;
  // A history read of the other network still in flight is stopped, as chooseNetwork does for the PQ chains: otherwise
  // loadHistory would skip this network's read while it runs, and its answer is discarded.
  if (historyJob?.chain === ixiosChain) { historyJob.controller.abort(); historyJob = null; }
  delete historyNote[ixiosChain];
  ixiosSelection = entry.id; endpoints[ixiosChain] = entry.endpoint; syncNetworkChoices();
  receiveOnlyNetworks[ixiosChain] = ixiosConfig(entry.id);
  portfolio.setNetwork(ixiosChain, receiveOnlyNetworks[ixiosChain], { forgetKept: true });
  if (!wallet || wallet.locked) return;
  const address = wallet.addresses[ixiosChain];
  if (address) portfolio.setAddress(ixiosChain, address);
  if ($('chain').value === ixiosChain) selectChain();
}
async function showPqAddresses() {
  const source = wallet;
  if (!source || source.locked || pqSource === source) return;
  pqOperation?.abort();
  const operation = new AbortController(), generation = ++pqGeneration;
  pqSource = source; pqOperation = operation; pqAddresses = {}; pqErrors = {}; pqPending = true;
  const current = () => pqSource === source && wallet === source && !source.locked && pqOperation === operation && pqGeneration === generation && !operation.signal.aborted;
  for (const chain of Object.keys(PQ_NETWORKS)) syncPqAddress(chain);
  try {
    const result = await derivePqAddresses(source.recoveryPhrase, { signal: operation.signal,
      onAddress(chain, networkId, address) {
        if (!current()) return;
        pqAddresses[chain] = { ...pqAddresses[chain], [networkId]: address };
        syncPqAddress(chain);
      } });
    if (!current()) return;
    pqAddresses = result.addresses; pqErrors = result.errors;
  } catch {
    if (!current()) return;
    pqAddresses = {};
    pqErrors = Object.fromEntries(Object.keys(PQ_NETWORKS).map(chain => [chain, 'Receive address unavailable. Lock and reopen your wallet to retry.']));
  } finally {
    if (current()) {
      pqPending = false;
      for (const chain of Object.keys(PQ_NETWORKS)) syncPqAddress(chain);
    }
  }
}
function stopPqAddresses() {
  pqGeneration++; pqOperation?.abort(); pqOperation = undefined; pqSource = undefined;
  pqAddresses = {}; pqErrors = {}; pqPending = false;
  if (wallet) for (const chain of Object.keys(PQ_NETWORKS)) delete wallet.addresses[chain];
  pqStatus.textContent = ''; pqStatus.hidden = pqRecoveryNote.hidden = true;
}
// (The portfolio scope paragraph — which networks are listed and which count
// toward the total — was removed in 0.1.108, operator: "bir dolu bilgi
// yazıyor … Gerek yok onlar artık … insanlara bastıkları zaman o network'te
// ne yaptıklarını görüyorlar".)
function expireIdle() {
  // The shown recovery words (and a typed, unsubmitted reveal password) clear
  // on their own deadline and never lock the wallet: checked first.
  if (revealDeadline && Date.now() >= revealDeadline) clearReveal();
  if (idleDeadline && Date.now() >= idleDeadline) { lock(); return true; }
  return false;
}
function activity() {
  if (expireIdle()) return;
  syncRevealTimer();
  clearTimeout(lockTimer);
  // A tab that took the session over holds it before the wallet is reopened;
  // the same idle lock gives it back if nobody reopens it here.
  const sensitive = wallet || sessionRelease || !$('phrase-form').hidden || $('unlock-wallet').disabled || $('vault-save').disabled || ['unlock-password', 'vault-password', 'vault-confirm-password', 'vault-old-password'].some(id => $(id).value);
  // The open wallet's time comes from Device & settings (src/auto-lock.js;
  // default 15 minutes, 0 = never — until 0.1.89 a fixed 10 minutes). The
  // recovery words on screen, or a typed password, always clear after a
  // fixed 10 minutes, whatever is chosen there; so does a session this tab
  // took over without opening a wallet (0.1.90: "never" must not hold it).
  const entry = !$('phrase-form').hidden || ['unlock-password', 'vault-password', 'vault-confirm-password', 'vault-old-password'].some(id => $(id).value) || (!wallet && !!sessionRelease);
  const minutes = entry ? ENTRY_IDLE_MINUTES : autoLockMinutes;
  if (sensitive) {
    if (minutes > 0) { const ms = minutes * 60 * 1000; idleDeadline = Date.now() + ms; lockTimer = setTimeout(lock, ms); }
    else idleDeadline = 0;
  }
}
const ENTRY_IDLE_MINUTES = 10;
// ── Reveal recovery phrase (Device & settings; src/reveal-phrase.js is shared
// with the extension; plan docs/plans/approved/2026-11-03-reveal-phrase.md).
// A saved wallet opened from its saved copy asks for the password again; every
// other open wallet (nothing saved; a saved copy exists but this session was
// opened by typing the words; device storage unreadable) shows the words with
// no password. The words go only into read-only inputs in #device-panel; they
// are never passed to message(), the session log, storage or the URL.
// revealRun: counts the clear points; a saved-wallet reveal still pending when
// one runs is dropped (it cannot use `revision` / `vaultOperation`, which also
// cancel sends and saves). revealDeadline / revealTimer: shown words, or a
// typed reveal password, clear after ENTRY_IDLE_MINUTES without use — clear
// only, the wallet is not locked by this timer (as the extension).
const REVEAL_REFUSED = 'Incorrect password or damaged saved wallet.';
let revealRun = 0, revealTimer, revealDeadline = 0;
const reveal = renderRevealBlock(document, { reveal: revealPhrase });
{
  const title = document.createElement('h4'); title.textContent = 'Reveal recovery phrase';
  reveal.block.querySelector('h2').replaceWith(title);
  $('device-panel').append(reveal.block);
}
// The one clear routine: removes the shown words and a typed reveal password,
// stops the timer, counts. The password goes too: once the timer is stopped
// nothing else would empty it (plan section 2.3, the ten-minute rule).
function clearReveal() {
  revealRun++; clearTimeout(revealTimer); revealTimer = undefined; revealDeadline = 0;
  clearRevealedPhrase(reveal.recovery);
  reveal.password.value = '';
}
// Set (and renewed by activity()) while words are shown or a reveal password is typed.
function syncRevealTimer() {
  if (reveal.recovery.hidden && !reveal.password.value) return;
  const ms = ENTRY_IDLE_MINUTES * 60 * 1000;
  clearTimeout(revealTimer); revealDeadline = Date.now() + ms;
  revealTimer = setTimeout(() => clearReveal(), ms);
}
async function revealPhrase(password, container) {
  if (!wallet || wallet.locked) return;
  const button = reveal.block.querySelector('button[type="submit"]');
  button.disabled = true;
  // A new attempt removes words an earlier one showed: a refused attempt shows nothing.
  clearRevealedPhrase(container);
  const source = wallet, started = revision, startedReveal = revealRun;
  let phrase;
  try {
    // The state at the click, not the mode shown: unreadable storage is the
    // no-password state, as in updateVaultUI's catch.
    let previous = null;
    try { previous = localStorage.getItem(VAULT_KEY); } catch { /* storage unreadable: no password */ }
    if (previous && activitySession?.vault === previous) {
      const operation = ++vaultOperation;
      const saved = await decryptVault(previous, password); password = null;
      if (operation !== vaultOperation || wallet !== source || source.locked || revision !== started || shownPage !== 'settings' || revealRun !== startedReveal) return;
      if (saved.phrase !== source.recoveryPhrase) throw new Error(REVEAL_REFUSED);
      phrase = saved.phrase;
    } else phrase = source.recoveryPhrase;
    showRevealedPhrase(document, container, phrase);
    syncRevealTimer();
  } catch (error) {
    // Only our fixed texts reach the status line (and Connect's toast): a browser
    // crypto error (a DOMException from crypto.subtle) gets the vault's own text.
    message(error instanceof DOMException ? 'Incorrect password or damaged saved wallet.' : error.message, { error: true });
  }
  finally { phrase = password = null; button.disabled = false; }
}
// Reading the localStorage property itself throws where the browser blocks
// site data: asked for inside a try, like every other use here (0.1.90).
function autoLockStorage() { try { return globalThis.localStorage; } catch { return undefined; } }
let autoLockMinutes = readAutoLock(autoLockStorage());
{
  const choice = $('auto-lock-minutes'), note = $('auto-lock-note'), bar = $('session-timeout');
  choice.value = String(autoLockMinutes);
  note.textContent = autoLockNote(autoLockMinutes);
  bar.textContent = autoLockBarText(autoLockMinutes);
  choice.addEventListener('change', () => {
    autoLockMinutes = parseAutoLock(choice.value);
    choice.value = String(autoLockMinutes);
    const kept = writeAutoLock(autoLockStorage(), autoLockMinutes);
    note.textContent = autoLockNote(autoLockMinutes) + (kept ? '' : ' This browser did not allow saving the choice: it applies until this page is closed.');
    bar.textContent = autoLockBarText(autoLockMinutes);
    activity();                                  // the new time counts from now
  });
}
// Automatic balance updates (src/balance-refresh.js, 0.1.93): the portfolio
// reads balances and prices again every N minutes while the page is shown.
{
  const choice = $('balance-refresh-minutes'), note = $('balance-refresh-note');
  const apply = minutes => { choice.value = String(minutes); portfolio.setAutoRefresh(minutes); return balanceRefreshNote(minutes); };
  note.textContent = apply(readBalanceRefresh(autoLockStorage()));
  choice.addEventListener('change', () => {
    const minutes = parseBalanceRefresh(choice.value);
    const kept = writeBalanceRefresh(autoLockStorage(), minutes);
    note.textContent = apply(minutes) + (kept ? '' : ' This browser did not allow saving the choice: it applies until this page is closed.');
  });
}
// Zero balances (src/zero-balances.js, 0.1.113): hidden from the asset list
// unless Device & settings shows them.
{
  const box = $('show-zero-balances'), note = $('show-zero-balances-note');
  const apply = show => { box.checked = !show; portfolio.setHideZero(!show); return showZeroNote(show); };
  note.textContent = apply(false);
  box.addEventListener('change', () => { note.textContent = apply(!box.checked); });
}
for (const event of ['pointerdown', 'keydown', 'input']) document.addEventListener(event, activity);
// Shown again: an idle wallet locks; otherwise the connection is checked
// (resumeCheck, RESUME CHECK below).
document.addEventListener('visibilitychange', () => { if (!document.hidden && !expireIdle()) resumeCheck('page visible again'); });
window.addEventListener('focus', expireIdle);
function closeReview() { clearTimeout(confirmEnableTimer); pending?.cancel(); pending = undefined; $('review-dialog').close(); $('review-details').replaceChildren(); $('review-error').textContent = ''; }
$('review-dialog').addEventListener('keydown', event => { if (event.key === 'Enter' && $('confirm-send').disabled) event.preventDefault(); });
// NODUS leaves receive-only mode only while `ready` (a module client that
// finished unlock for the open wallet); any other state restores it.
// The pinned tokens (the send module's one table, src/adapters/nodus.js
// pinnedTokens) while the NODUS connection is ready; `nodusPinsKnown`: the
// module reported them (Activity then judges a row's tokenId against them,
// src/activity.js activitySymbol). They become the NODUS network's `tokens`
// (the Send panel's asset list and the portfolio's rows).
let nodusPins = [], nodusPinsKnown = false;
function setNodusReady(ready, { reselect = true, keepRead = false } = {}) {
  nodusPins = ready ? pinnedTokens(nodusClient) : [];
  nodusPinsKnown = ready && nodusClient?.tokenable === true;
  const network = nodusNetworkFor(ready, { module: NODUS_HAS_MODULE, tokens: nodusPins, holdSending: nodeList ? sendingWaits(nodeList.status()) : false });
  if (receiveOnlyNetworks[NODUS_ASSET.chain] === network) return;
  receiveOnlyNetworks[NODUS_ASSET.chain] = network;
  // Messages (Connect site) shows "Send NODUS" in a chat only while NODUS can send; the web wallet page has no listener.
  raise('nodusSendable', { sendable: capabilitiesFor(NODUS_ASSET.chain).send && !network.receiveOnly });
  if (!ready && wallet) wallet.nodusClient = undefined;
  if (!ready) { claimCheck++; portfolio.setAction(NODUS_ASSET.chain, undefined); portfolio.setAction(NODUS_ASSET.chain, undefined, 'faucet'); hideStaking(); hideName(); }
  portfolio.setNetwork(NODUS_ASSET.chain, network, { keepRead });
  if (reselect && wallet && $('chain').value === NODUS_ASSET.chain) {
    // The connection changed, not the user's choice: what is typed in the send form stays. The amount only while it is still an
    // amount of the same asset (without a connection the list of assets holds NODUS alone).
    const to = $('recipient').value, amount = $('amount').value, asset = $('asset').value;
    selectChain();
    $('recipient').value = to;
    if ($('asset').value === asset) $('amount').value = amount;
  }
}
// THE NODE LIST (docs/plans/approved/2026-12-29-wallet-node-list.md, src/nodus/node-book.js): the nodes this wallet
// learned from the chain, which of them it connects to, what it shows about it. One list for each open wallet; it is
// made when the first connection of that wallet starts and ends with the lock. The light client behind it is opened
// only after the wallet is connected (connectNodus), never before the first screen.
function renderNodeList() {
  const status = nodeList?.status() ?? null;
  networkBanner ??= createNetworkNotice();
  const notice = status ? networkNotice(status) : null;
  // "Update your wallet" is the update banner's (Reload button); every other state has the plain banner
  networkBanner.show(notice && notice.level !== 'update' ? notice : null);
  if (status?.updateRequired) updateNotice.show(updateNoticeOfNodeList(status));
  const panel = $('device-panel');
  if (panel && nodusSendModuleFactory) { nodesBox ??= mountNodesBox({ root: panel }); nodesBox.update(status); }
  // case 5: sending waits (the send fields close with the text of the case)
  const hold = status ? sendingWaits(status) : false;
  if (hold !== nodesHeld) {
    nodesHeld = hold;
    if (nodusClient?.state === 'ready') setNodusReady(true, { keepRead: true });
    // case 5 closes an open review of a NODUS payment too
    if (hold && nodusSpends(pending) && !busy) closeReview();
  }
}
// a review that spends NODUS (a payment, a stake, a delegation, a name): what case 5 stops; a claim spends nothing
function nodusSpends(transfer) { return !!transfer && transfer.chain === NODUS_ASSET.chain && transfer.kind !== 'claim'; }
function ensureNodeList(source) {
  if (nodeList && nodeListFor === source) return;
  void nodeList?.stop();
  nodeListFor = source;
  // A wallet that is not saved on this device keeps the list in memory only (decision 2026-10-02).
  const list = nodeList = createNodeList({
    saved: activitySession !== null,
    serverFingerprint: () => nodusClient?.serverFingerprint() ?? '',
    log: (line, options) => sessionLog.log('net', line, options),
    onChange: () => { if (nodeList === list) renderNodeList(); },
    // two signed histories: a connection that is, or may be redialled, at a learned node is closed; the new client
    // takes entry nodes only (its attempt reads the lock first)
    onLocked: ({ recycle }) => { if (nodeList === list && recycle) nodusClient?.lock(); },
    onLeave: () => { if (nodeList === list) leaveNodusNode(); },
  });
  void list.start();
}
function endNodeList() {
  const list = nodeList; nodeList = undefined; nodeListFor = undefined; nodesHeld = false;
  void list?.stop();
  nodesBox?.remove(); nodesBox = undefined;
  networkBanner?.clear();
}
// Lock order lives in the client (src/nodus/client.js lock): stop the queue ->
// C cancel flag -> close the WebSocket -> zero module memory -> release.
function stopNodusSend(options) {
  clearNodusRetry();
  faucetAbort?.abort();
  stopQuarantineTimer();
  clearInterval(resendTimer); resendTimer = 0; nodusProofs = undefined;
  const client = nodusClient; nodusClient = undefined;
  // Extensions on this client (Messages) close first (design rev 5 §1.8).
  if (client) raise('nodusClosing', {});
  client?.lock();
  setNodusReady(false, options);
}
// RECONNECT (operator 2026-10-03: Nodus Connect sometimes showed no NODUS
// balance, no Earn and "Sending NODUS is not available in this release"
// until the page was reloaded). Cause: NODUS leaves receive-only mode only
// when ONE client.unlock() succeeds (setNodusReady(true) below); a first
// connection that failed — no pinned node answered in time
// (nodus-send-wasm.c nsw_unlock -> nodus_client_connect, each step bounded
// by the 5 s connect timeout of nodus_client.c), the module file did not
// load, the chain check failed — ended in the catch below and nothing ever
// tried again, and a client is single-use (src/nodus/client.js unlock), so
// only a lock / reopen or a reload made a new one. Likewise a ready client
// that later fell into 'error' (its keepalive failed) stayed down. Now a
// failed or lost connection is tried again after a fixed, growing wait (no
// randomness), with a NEW client or, where it can go on, with the same one
// (connectAgain below), for as long as the same wallet is open;
// success restores the sendable network, the balance, Earn, the name and
// the extensions (Messages, vaults) exactly as the first open does.
const NODUS_RETRY_MS = [5000, 10000, 20000, 40000, 60000];
let nodusRetryTimer, nodusRetries = 0;
function clearNodusRetry() { clearTimeout(nodusRetryTimer); nodusRetryTimer = undefined; }
// `again`: the step to retry (connectNodus on the same identified client);
// none = a new client (startNodusSend).
// @return the wait in seconds (for the status line).
function scheduleNodusRetry(source, address, again) {
  const fresh = !again;
  if (fresh) again = () => startNodusSend(source, address);
  clearNodusRetry();
  const wait = NODUS_RETRY_MS[Math.min(nodusRetries, NODUS_RETRY_MS.length - 1)];
  nodusRetries++;
  sessionLog.log('net', `retry ${nodusRetries} in ${wait / 1000} s (${fresh ? 'new connection' : 'same connection'})`);
  nodusRetryTimer = setTimeout(() => {
    nodusRetryTimer = undefined;
    if (source === wallet && !source.locked && source.addresses.nodus === address) void again();
  }, wait);
  return wait / 1000;
}
// THE SAME CLIENT GOES ON (plan docs/plans/approved/2026-12-29-wallet-node-list.md, 6.4 point 5 and 9.1 step 6): the client's
// module keeps the signed payments that may have to be sent again, and a new client would not have them. So a client that lost its
// connection, or that leaves a node which gave a false answer, closes its session and connects again itself; Messages stays open
// meanwhile, the other panels start again with nodusReady. A new client is made only when this one locked itself or cannot do it.
async function connectAgain(source, address, client, markReady) {
  const current = () => client === nodusClient && source === wallet && !source.locked;
  if (!current()) return;
  try { await client.disconnect(); }
  catch { if (current() && client.state !== 'locked') void startNodusSend(source, address); return; }   // 'locked': onState has seen to it
  await connectNodus(source, address, client, markReady);
}
// The node the session is at gave a false answer, or none where others had one (src/nodus/node-book.js onLeave).
function leaveNodusNode() {
  const client = nodusClient, source = wallet;
  if (!client || client.state !== 'ready' || !source || source.locked) return;
  if (!client.reusable) { client.lock(); return; }
  raise('nodusLeaving', { reason: 'Connecting to another Nodus node…' });
  void connectAgain(source, source.addresses.nodus, client, () => {});
}
// The session log's line for one client state change ("client state ready →
// error"), and for a ready client that failed, why: "keepalive failed (…)",
// "resume check failed (…)" or "connection lost (…)" (src/nodus/client.js
// onState). Error texts are scrubbed by the log.
const CLIENT_FAILURE_TEXT = { keepalive: 'keepalive failed', 'resume check': 'resume check failed', 'session lost': 'connection lost' };
function logClientState(from, to, why) {
  sessionLog.log('net', `client state ${from} → ${to}`, { error: to === 'error' });
  const what = CLIENT_FAILURE_TEXT[why?.reason];
  if (what) sessionLog.log('net', `${what} (${why.error?.message || 'unknown error'})`, { error: true });
}
// RESUME CHECK (web 0.1.72; operator's phone log 2026-10-07: with the screen
// off one Messages read held the client's queue 5.5 minutes, and after the
// screen came back on every read failed while the bar still said
// connected). When the page is shown again or the browser is back online,
// a ready client runs its keepalive at once under the CONNECT WATCHDOG
// (src/nodus/client.js checkLiveness): a failure ends in 'error' and a
// timeout locks the client — both reach onState above, which connects
// again after the RECONNECT wait: with the same client after a failure,
// with a new one after a timeout (Messages then closes and opens again on
// nodusReady). One check at a time. Its outcome is the client's
// 'resume check' step line ("attempt 1 · resume check 40 ms ok" / "failed
// (…)" / "timed out after 30 000 ms", stepLog); 'ok' means the keepalive
// ran, not that the session is open (client.js checkLiveness).
let resumeChecking = false;
function resumeCheck(text) {
  const client = nodusClient;
  if (resumeChecking || !client || client.state !== 'ready') return;
  resumeChecking = true;
  sessionLog.log('net', `${text}: checking the connection`);
  client.checkLiveness().finally(() => { resumeChecking = false; });
}
// expireIdle first (an idle wallet locks instead; lock() clears the client).
// 'visibilitychange' is wired with the idle lock above.
window.addEventListener('pageshow', () => { if (!document.hidden && !expireIdle()) resumeCheck('page shown again'); });
window.addEventListener('online', () => { if (!expireIdle()) resumeCheck('network back online'); });
// Started once the Nodus address is derived, so the module's own identity can
// be checked against it (client.identify). Never runs while no module exists.
//
// LOCAL FIRST (operator 2026-10-04: Connect must show what it keeps before
// the network): the client is first IDENTIFIED (no session, nothing sent),
// extensions are told at once (nodusIdentified — Messages opens from this
// device's history), then the session is opened (connectNodus). A failed
// connection attempt keeps the identified client and the extensions' view
// and is tried again ON THE SAME CLIENT after the RECONNECT wait, and so
// is a lost ready connection (connectAgain); only a failed identify, a node
// of another chain (final) or a call that never returned (both: the client
// locks itself) end the client.
async function startNodusSend(source, address) {
  stopNodusSend();
  // The list is read from the device in the background: this connection takes whatever it holds at the time
  // (built-in nodes alone until it is read) and never waits for it.
  ensureNodeList(source);
  let wasReady = false;
  // Each connection step of this client goes to the session log as
  // "attempt N · <step> <ms> ok|failed|timed out" (N = retries since the
  // last success + 1), "stuck" past the CONNECT WATCHDOG bound.
  let previousState = 'idle';
  const client = createNodusClient({ factory: nodusSendModuleFactory, steps: stepLog(sessionLog, 'net', () => nodusRetries + 1, NODUS_CONNECT_BOUND_MS), onState: (state, why) => {
    // Every state change of this client goes to the session log (web
    // 0.1.72: the phone log of 2026-10-07 showed no [net] line at all while
    // the connection was gone), with the reason a ready client failed.
    logClientState(previousState, state, why);
    previousState = state;
    // The bar follows this client's progress (amber while connecting, green
    // when ready). 'error' / 'locked' are not shown here: the code that
    // decides whether the connection is tried again (below, startNodusSend,
    // connectNodus) sets amber or red right after them.
    if (client === nodusClient && state !== 'error' && state !== 'locked') setNetStatus(netLevelFor(state));
    if (client !== nodusClient || state === 'ready') return;
    // A failed identify or connection attempt is handled where it is made
    // (startNodusSend, connectNodus); only a client that was ready and then
    // failed is handled here.
    if (!wasReady) return;
    // The client failed after it was ready: a new connection is tried (RECONNECT above), with the same client when it can go on
    // (connectAgain); otherwise the extensions on it close too and a new client is made.
    if (state === 'locked' || state === 'error') {
      const same = state === 'error' && client.reusable;
      raise(same ? 'nodusLeaving' : 'nodusClosing', { reason: 'The connection to the Nodus network was lost. Reconnecting by itself…' });
      setNodusReady(false);
      if (source === wallet && !source.locked) {
        const seconds = scheduleNodusRetry(source, address, same ? () => connectAgain(source, address, client, () => { wasReady = true; }) : undefined);
        setNetStatus('connecting');
        $('nodus-address-status').textContent = `The connection to the Nodus network was lost; trying again in ${seconds} seconds.`;
      }
      return;
    }
    setNodusReady(false);
  } });
  nodusClient = client; quarantineReadAt = QUARANTINE_NEVER_READ;
  // Payments are ended by proof, never by the connected node's word (plan 9.1); the same client tells the send builder
  // which height was verified and how many payments wait for their check (src/adapters/nodus.js prepare).
  // `nodeList` below is this wallet's list only: a proof that is still under way when the wallet is locked never asks the next one's
  nodusProofs = createPaymentProofs({
    client, get address() { return source.addresses.nodus; }, get nodeList() { return nodeListFor === source ? nodeList : undefined; }, book: coinBook, alternates: proofAlternates, markBad: pin => nodeList?.markBadNode(pin),
    webNodes: () => nodeList?.webNodes() ?? proofAlternates(),
    pendingInputs: () => adapters.nodus.lockedInputs(history.filter(row => !terminal(row.status))),
    ownIntents: () => new Set(history.filter(row => row.chain === NODUS_ASSET.chain).map(row => row.hash)),
    // coins were proven in the background: the balance and the received lines stop saying "being checked" now, not at the next read
    onProven: () => { if (client === nodusClient && source === wallet && !source.locked) { portfolio.reread(NODUS_ASSET.chain); renderActivity(false); } },
    log: line => sessionLog.log('net', line)
  });
  client.setVerifier({
    get proofs() { return nodusProofs; },
    gasPrice: options => nodusProofs?.provenGasPrice(options) ?? null,
    heights: async () => { const out = await nodeList?.withLight(light => light.newestVerified()); return out?.ok && out.value > 0 ? BigInt(out.value) : null; },
    entryNode: () => !nodeList || nodeList.isEntry(client.serverFingerprint()),
    isEntry: fp => !nodeList || nodeList.isEntry(fp),
    entryNodes: proofAlternates,
    // Connect's two nodes (src/connect/second-nodes.js): undefined while there is no node list
    draw: options => nodeList?.draw(options), ourNodes: options => nodeList?.ourNodes(options), listed: options => nodeList?.listed(options),
    leave: fp => nodeList?.leaveNode(fp),
    isProven: coin => coinBook.matches(coin.nullifier, coin),
    unresolved: () => history.filter(row => !terminal(row.status)).length + quarantinedRows.filter(row => !releasedQuarantine.has(row)).length
  });
  const current = () => client === nodusClient && source === wallet && !source.locked;
  let seed;
  try {
    const { nodusSigningSeed } = await import('./nodus/derive.js');
    if (!current()) { client.lock(); return; }
    seed = nodusSigningSeed(source.recoveryPhrase);
    await client.identify({ seed, fingerprint: address });
    if (!current()) { client.lock(); return; }
  } catch (error) {
    if (client === nodusClient) {
      const why = error?.message ? ` (${error.message})` : '';
      raise('nodusUnavailable');
      if (source === wallet && !source.locked) {
        const seconds = scheduleNodusRetry(source, address);
        setNetStatus('connecting');
        $('nodus-address-status').textContent = `Nodus balance and sending are unavailable right now${why}; trying again in ${seconds} seconds.`;
      }
    }
    return;
  } finally { seed?.fill(0); }
  // The saved wallet's id only when this wallet is the unlocked saved copy
  // (activitySession is set by unlock or by saving it here).
  // Asked with gather, not raise: an extension answers with the promise of
  // its LOCAL open (Messages: history store, kept profiles — each a queue
  // slot of this client), and the connection waits for it. The client runs
  // one operation at a time; a connection attempt queued first would hold
  // every local step behind its network waits.
  const opening = gather('nodusIdentified', { client, phrase: source.recoveryPhrase, vaultId: activitySession?.id ?? null, fresh: walletFresh });
  await Promise.allSettled(opening.filter(step => typeof step?.then === 'function'));
  await connectNodus(source, address, client, () => { wasReady = true; });
}
// UPDATE NOTICE (web 0.1.129, src/nodus/update-notice.js): after every
// successful connection — the first one and each reconnect, which is a new
// client or a new connectNodus success — the module says whether this page
// carries the network's rules (client.rulesetCompat) and the banner at the
// top of the page follows. Both sites run this file (the wallet site and
// Nodus Connect, src/connect-main.js). A failed check changes nothing shown
// (no answer is not evidence either way); it goes to the session log. A
// module without the check shows no notice.
const updateNotice = createUpdateNotice();
async function refreshUpdateNotice(client) {
  if (!client.compatReadable) return;
  // A learned node alone cannot cause the notice (plan 5.2): the answer counts only from a node the wallet came with.
  if (nodeList && !nodeList.isEntry(client.serverFingerprint())) return;
  let notice;
  try {
    notice = updateNoticeOf(parseRulesetCompat(await client.rulesetCompat()));
  } catch (error) {
    sessionLog.log('net', `update check failed (${error?.message || error})`);
    return;
  }
  if (client !== nodusClient) return;
  if (notice) sessionLog.log('net', `update check: ${notice.details}`, { error: notice.level === 'required' });
  updateNotice.show(notice);
}
// One connection attempt of an identified client (startNodusSend). Success:
// exactly what the first open always did. A failure that may be retried
// keeps the client and the extensions' view (nodusConnectFailed) and tries
// again on the SAME client after the RECONNECT wait; a final one (the node
// serves another chain: the client has locked itself) closes the
// extensions and is not retried.
async function connectNodus(source, address, client, markReady) {
  const current = () => client === nodusClient && source === wallet && !source.locked;
  if (!current()) return;
  try {
    await client.connectNetwork();
    if (!current()) return;
    markReady(); nodusRetries = 0;
    source.nodusClient = client;
    // A payment that a proof found complete and all of whose coins are still there is sent again to another validator
    // after 6 verified blocks (plan 9.1 step 6). This timer is the only code that sends again; the tracker never does.
    if (!resendTimer) resendTimer = setInterval(() => { if (nodusProofs && wallet && !wallet.locked) void nodusProofs.resendDue(history.filter(row => row.chain === NODUS_ASSET.chain)); }, RESEND_CHECK_MS);
    // The wallet is usable: now the light client may open (it checks the chain forward, reads the node list,
    // tests untested nodes) and the list is looked at again every 24 hours while the wallet stays open.
    void nodeList?.afterReady({ fingerprint: client.serverFingerprint() });
    nodeList?.watch();
    setNetStatus('connected');
    $('nodus-address-status').textContent = '';
    setNodusReady(true);
    portfolio.setAddress(NODUS_ASSET.chain, address);
    void refreshUpdateNotice(client);
    void refreshClaim();
    void reconcileQuarantine();
    refreshFaucet();
    void refreshStaking();
    void refreshName();
    void loadNodusHistory({ force: true });
    // lockedInputs(): coins of this wallet's pending NODUS transactions
    // (src/adapters/nodus.js lockedInputs) — an extension that builds from
    // the wallet's coins (smart contracts, src/evm/ui.js) never offers them.
    // evmRecord / evmPending: the smart-contract panel's Activity row and
    // its one-pending reservation (recordEvmActivity / evmPendingRows).
    raise('nodusReady', {
      client, phrase: source.recoveryPhrase, vaultId: activitySession?.id ?? null, fresh: walletFresh,
      lockedInputs: () => (wallet === source ? adapters.nodus.lockedInputs(nodusLockRows(source.addresses.nodus)) : new Set()),
      evmRecord: (details, what) => recordEvmActivity(source, details, what),
      evmPending: () => evmPendingRows(source),
      // roleRecorder(transfer, title): the HF-6 page's (src/nodus-roles.js)
      // Activity record of one prepared transaction — recordRoleActivity.
      roleRecorder: (transfer, title) => recordRoleActivity(source, transfer, title)
    });
  } catch (error) {
    if (!current()) return;
    const why = error?.message ? ` (${error.message})` : '';
    // CONNECT WATCHDOG (src/nodus/client.js NODUS_CONNECT_BOUND_MS): the
    // attempt did not settle in time and the client locked itself — its
    // queue was held by the hung call, so it cannot be tried again. The
    // extensions on it close now and a NEW client is made after the
    // RECONNECT wait (startNodusSend, which first locks this one again —
    // a no-op — so there is never a second live client). This client is
    // dropped here: its late results were already discarded by its lock,
    // and the current() checks keep it away from the next one.
    if (error?.timedOut === true) {
      nodusClient = undefined;
      raise('nodusClosing', { reason: 'The Nodus network did not answer in time. Reconnecting by itself…' });
      setNodusReady(false);
      const seconds = scheduleNodusRetry(source, address);
      setNetStatus('connecting');
      $('nodus-address-status').textContent = `Nodus balance and sending are unavailable right now${why}; trying again in ${seconds} seconds.`;
      return;
    }
    if (client.identified) {
      const seconds = scheduleNodusRetry(source, address, () => connectNodus(source, address, client, markReady));
      raise('nodusConnectFailed', { reason: `Not connected to the network right now; trying again in ${seconds} seconds. Your messages on this device are shown.` });
      setNetStatus('connecting');
      $('nodus-address-status').textContent = `Nodus balance and sending are unavailable right now${why}; trying again in ${seconds} seconds.`;
      return;
    }
    // Final: the client locked itself (it reached a node of another chain).
    nodusClient = undefined;
    raise('nodusClosing', { reason: 'The Nodus network could not be verified. Lock and open your wallet again to retry.' });
    setNodusReady(false);
    setNetStatus('offline');
    $('nodus-address-status').textContent = `Nodus balance and sending are unavailable${why}. Lock and reopen your wallet to retry.`;
  }
}
// SMART CONTRACTS (src/evm/ui.js, red-team 1 F8): an EVM transaction is
// recorded in Activity exactly like a NODUS send — recordActivity's NODUS
// row (hash = intent id, expiryHeight, fromHeight, inputs), so
// adapters.nodus.lockedInputs holds its coins against every other send and
// the tracker (checkRow) resolves it by block scan — and made durable
// BEFORE its envelope leaves the browser (the confirm-send rule). `to` is
// this wallet's own address: the EVM account is bound to it, and it is the
// marker evmPendingRows reads after a reload (src/activity-storage.js does
// not keep `kind`; a reloaded row reads as a NODUS transfer to this wallet's
// own address, like a staking or name row — its text, op, moved amount and
// fee are not kept either). `what`: { title, amount, op, moved, fee, to } —
// the panel's action, the NODUS leaving the coins (amount + fee: the stored
// `amount`), and for the row's text (src/activity.js evmActivityText) the
// op, the NODUS it moves, the fee and a withdraw / redeem's payee.
async function recordEvmActivity(source, details, { title, amount, op, moved, fee, to } = {}) {
  if (wallet !== source || source.locked) throw new Error('The wallet was locked. Nothing was sent.');
  // An unsaved wallet keeps no Activity (persistActivity saves nothing
  // without activitySession), so the record could not be durable: refuse
  // before any row exists (red-team 2; the NODUS send path is unchanged).
  requireSavedForEvm(!!activitySession);
  // the saved Activity refuses a row whose amount is not this decimal form
  // (src/activity-storage.js) — never write one that would make it unreadable
  if (typeof amount !== 'string' || !/^\d{1,78}(\.\d{1,18})?$/.test(amount)) throw new Error('Invalid smart-contract record. Nothing was sent.');
  const own = source.addresses.nodus;
  const record = recordActivity({ chain: NODUS_ASSET.chain, from: own, to: own, symbol: NODUS_ASSET.symbol, amount }, details);
  record.kind = 'evm'; record.evmTitle = typeof title === 'string' ? title : '';
  Object.assign(record, { evmOp: op, evmMoved: moved, evmFee: fee, evmTo: typeof to === 'string' ? to : '' });
  record.note = 'Smart-contract transaction signed; sending.';
  history.push(record); renderActivity(false);
  // The signed hash must be durable before the first network submission.
  // If it cannot be saved nothing is sent (src/evm/contract.js confirm
  // submits only after this resolves), so the row is withdrawn again.
  try { await persistActivity({ required: true }); }
  catch (error) {
    const at = history.indexOf(record);
    if (at >= 0) history.splice(at, 1);
    renderActivity(false);
    throw error;
  }
  trackActivity();
}
// The one-pending reservation of the smart-contract account (operator
// decision 2026-10-04-nodus-evm-kurultay-k2-summary.md #2), read from Activity:
// every unresolved NODUS row of this wallet that may be an EVM transaction
// — marked 'evm' in this tab, or (after a reload, `kind` not kept) any row
// to this wallet's own address. It over-matches self-transfers and name
// registrations (the next smart-contract transaction then waits for them
// too); it never misses an EVM row. A claim row is never one.
function evmPendingRows(source) {
  if (wallet !== source || source.locked) return [];
  const own = source.addresses.nodus;
  return history.filter(row => row.chain === NODUS_ASSET.chain && row.address === own && !terminal(row.status) && !adapters.nodus.isClaimRow(row)
    && (row.kind === 'evm' || (row.kind === undefined && row.to === own))).map(row => ({ hash: row.hash, expiryHeight: row.expiryHeight }));
}
// HF-6 (Nodus Connect "Nodus" page, src/nodus-roles.js; design
// docs/plans/2026-10-12-connect-hf6-screens-design.md §1 "followed in
// Activity"): a witness bond, a node-key change, a storage bond or a
// storage exit is recorded EXACTLY as a staking transaction is by the
// confirm-send handler below — recordActivity's NODUS row (so
// adapters.nodus.lockedInputs holds its coins and checkRow resolves it),
// durable before the envelope leaves the browser, then tracked and followed
// on the status line. The page shows its own review, so it calls these
// itself: broadcast(details) is the onBroadcast of the prepared
// transaction's confirm() (src/adapters/nodus.js prepareHf6); settled(ok)
// after confirm() resolved or threw. `kind` 'role' and `roleTitle` are kept
// in this tab only (src/activity-storage.js does not store them: reloaded,
// the row reads as a NODUS transfer to this wallet's own address, like a
// staking or name row).
function recordRoleActivity(source, transfer, title) {
  let record;
  const current = revision, what = typeof title === 'string' && title ? title : 'Witness or storage transaction';
  return {
    async broadcast(details) {
      if (wallet !== source || source.locked) throw new Error('The wallet was locked. Nothing was sent.');
      // Activity lists the selected network's records: show NODUS, where
      // the transaction is tracked (as startStake does).
      if ($('chain').value !== NODUS_ASSET.chain) { $('chain').value = NODUS_ASSET.chain; selectChain(); }
      record = recordActivity(transfer, details);
      record.kind = 'role'; record.roleTitle = what;
      const previous = transfer.isResubmission ? history.findIndex(row => row.chain === transfer.chain && row.hash === record.hash) : -1;
      if (previous >= 0) history.splice(previous, 1, record); else history.push(record);
      if (current === revision) renderActivity(false);
      // The signed hash must be durable before the first network submission.
      await persistActivity({ required: true });
    },
    settled(ok) {
      if (!record) return;
      if (ok) record.note = 'Broadcast submitted; awaiting confirmation.';
      else { record.status = 'unknown'; record.note = 'Broadcast outcome uncertain. Tracking the signed transaction; do not resend automatically.'; }
      if (current !== revision) return;
      trackActivity();
      submissionFollow = { record, what, idLabel: 'Transaction ID', link: false, shown: null };
      followSubmission();
      if (ok) txNotice.show(what, record);
    }
  };
}
// "1234567.5" -> "1,234,567.5" (display only).
function groupDigits(text) { const [whole, fraction] = text.split('.'); return whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (fraction ? `.${fraction}` : ''); }
// GENESIS CLAIM (0.1.26): offers "Claim your allocation" under the NODUS
// asset while the connected module reports an allocation for this wallet
// that is claimable now (src/adapters/nodus.js claimStatus) and no claim of
// it is still unresolved in Activity. Any failure withdraws the offer.
async function refreshClaim() {
  const client = nodusClient, source = wallet, check = ++claimCheck;
  portfolio.setAction(NODUS_ASSET.chain, undefined);
  if (!client || !source || source.locked || !client.claimable) return;
  try {
    const status = await adapters.nodus.claimStatus({ client, from: source.addresses.nodus });
    if (check !== claimCheck || client !== nodusClient || source !== wallet || source.locked) return;
    const unresolved = history.some(row => row.address === source.addresses.nodus && adapters.nodus.isClaimRow(row) && !terminal(row.status));
    if (!status.claimable || unresolved) return;
    const amount = groupDigits(status.amountText.replace(/ NODUS$/, ''));
    portfolio.setAction(NODUS_ASSET.chain, {
      label: `Claim your allocation (${amount} NODUS)`,
      note: `An allocation of ${amount} NODUS is waiting for this wallet. Claiming it adds it to your NODUS balance.`,
      run: button => void startClaim(button)
    });
  } catch (error) {
    // Not silent (operator 2026-09-30 could not see the offer and had no way
    // to tell why): say the check failed and let it be retried.
    if (check !== claimCheck || client !== nodusClient || source !== wallet || source.locked) return;
    portfolio.setAction(NODUS_ASSET.chain, {
      label: 'Check for a NODUS allocation again',
      note: `Could not check whether an allocation is waiting for this wallet: ${error?.message || 'unknown error'}`,
      run: () => void refreshClaim()
    });
  }
}
// TESTNET FAUCET (operator 2026-10-22 "Cüzdanın içinde"): "Get testnet coins"
// under the NODUS asset, offered only while the connected module reports the
// testnet chain (src/adapters/nodus.js faucetAvailable) — never on another
// chain. It asks the faucet service on this page's own origin for this
// wallet's own personal address (no vault selector in the first version,
// operator "İlk sürümde yok") and shows what the faucet answers; the coins
// arrive as ordinary incoming coins, so the balance is read again once the
// claim is final. A claim the faucet has not finished within the bounded
// polling stays "pending — check again later", never "failed".
let faucetBusy = false, faucetAbort;
function refreshFaucet() {
  portfolio.setAction(NODUS_ASSET.chain, undefined, 'faucet');
  const client = nodusClient, source = wallet;
  if (!client || !source || source.locked || !faucetAvailable(client, source.addresses.nodus)) return;
  portfolio.setAction(NODUS_ASSET.chain, {
    label: 'Get testnet coins',
    note: 'Testnet only: ask the faucet for test NODUS and test USDT. They have no value.',
    run: button => void startFaucet(button)
  }, 'faucet');
}
async function startFaucet(button) {
  if (faucetBusy || !wallet) return;
  faucetBusy = true;
  const client = nodusClient, source = wallet, restore = showPreparing(button, { text: 'Asking the faucet…' });
  const category = 'wallet';
  // aborted when the wallet closes (stopNodusSend): every request in flight
  // ends at once, not at its own deadline
  const controller = faucetAbort = new AbortController();
  message('Asking the faucet for testnet coins…', { category });
  try {
    const claim = await claimTestnetCoins({
      client, address: source.addresses.nodus, signal: controller.signal,
      onState: answer => { if (source === wallet && !source.locked) message(`Faucet: ${answer.state}. ${answer.message}`.trim(), { category }); },
      stopped: () => source !== wallet || source.locked || client !== nodusClient
    });
    if (source !== wallet || source.locked) return;
    const failed = ['refused', 'expired', 'unknown', 'paused'].includes(claim.state);
    message(`Faucet: ${claim.state}. ${claim.message}`.trim(), { category, error: failed });
    if (claim.state === 'confirmed') portfolio.reread(NODUS_ASSET.chain);
  } catch (error) { if (source === wallet) message(error.message, { category, error: true }); }
  finally { faucetBusy = false; if (faucetAbort === controller) faucetAbort = undefined; restore(); }
}
// STAKING (0.1.29): the "Delegate NODUS" panel, shown while the connected
// module offers staking (src/nodus/client.js stakeable). Every read and
// every build goes through src/adapters/nodus.js (stakingOverview,
// prepareStake); a read started under an older stakeCheck is dropped.
let stakeCheck = 0, stakeView;
// The validator row whose delegation controls are open (operator
// 2026-10-03: clicking a validator opens its controls in that row — your
// delegation with "add more" / "withdraw", or an amount and "delegate" —
// instead of a separate form with a validator drop-down). Kept across the
// re-reads of refreshStaking, together with the amounts typed in it
// (renderStaking); one row at a time. A submitted delegate / add-more /
// withdraw closes it (closeStakeRow).
let expandedValidator;
const STAKE_KINDS = ['delegate', 'undelegate', 'stake'];
const ACTION_WORD = { claim: 'Claiming', delegate: 'Delegating', undelegate: 'Undelegating', stake: 'Bonding', name: 'Registering a name' };
const CONFIRM_TEXT = { claim: 'Confirm & claim', delegate: 'Confirm & delegate', undelegate: 'Confirm & undelegate', stake: 'Confirm & bond', name: 'Confirm & register' };
const nodusAmountText = units => groupDigits(formatUnits(units, NODUS_ASSET.decimals));
// Earn (0.1.31): the staking panel is reached from an "Earn" button beside
// Send / Receive, a navigation link and the NODUS portfolio row. All three
// exist only while the panel does. Since 0.1.75 the panel is its own page
// (#earn, the wallet pages below); #stake-panel's `hidden` says only whether
// staking is available, and the page closes by itself when it is not.
// The button beside Send / Receive is always shown since 0.1.107 (operator:
// "bizde earn olması lazım"): disabled, saying why, until staking can be read.
function setEarnAvailable(available) {
  $('quick-earn').disabled = !available; $('nav-earn').hidden = !capabilitiesFor($('chain').value).earn; $('stake-panel').hidden = !capabilitiesFor($('chain').value).earn;
  $('quick-earn').title = available ? '' : 'Earn opens once the wallet is connected to the Nodus network.';
  portfolio.setEarn(NODUS_ASSET.chain, available);
}
function hideStaking() {
  stakeCheck++; stakeView = undefined; expandedValidator = undefined; setEarnAvailable(false);
  $('validator-list').replaceChildren(); $('delegation-list').replaceChildren(); $('unlisted-delegations').hidden = true;
  $('stake-status').textContent = 'Connect to the Nodus node to read delegations and prepare transactions.';
  $('stake-network').replaceChildren(); $('stake-network').hidden = true;
}
// The network's total stake above the witness list (adapters/nodus.js
// networkStake: bonded witnesses only, Scan's rule). A failed or older read
// keeps the last figure shown rather than blanking it (as the portfolio
// does on Refresh); hideStaking clears it.
function renderNetworkStake(network) {
  const box = $('stake-network');
  const label = document.createElement('span'); label.className = 'stake-network-label'; label.textContent = 'Staked on the network';
  const total = document.createElement('strong'); total.textContent = `${network.partial ? 'at least ' : ''}${nodusAmountText(network.total)} NODUS`;
  const detail = document.createElement('small');
  detail.textContent = `${nodusAmountText(network.selfStake)} NODUS in witness bonds and ${nodusAmountText(network.delegated)} NODUS delegated, across ${network.witnesses} witness${network.witnesses === 1 ? '' : 'es'}${network.partial ? ' (only the first witnesses are listed)' : ''}.`;
  box.replaceChildren(label, total, detail); box.hidden = false;
}
async function refreshStaking() {
  const client = nodusClient, source = wallet, check = ++stakeCheck;
  if (!client || !source || source.locked || !client.stakeable) { hideStaking(); return; }
  const current = () => check === stakeCheck && client === nodusClient && source === wallet && !source.locked;
  setEarnAvailable(true); $('stake-status').textContent = 'Reading witnesses and your delegations…';
  try {
    const view = await adapters.nodus.stakingOverview({ client, from: source.addresses.nodus });
    if (!current()) return;
    stakeView = view; renderStaking(view); renderNetworkStake(view.network);
    $('stake-status').textContent = view.truncated ? 'The witness list is longer than this wallet shows; only the first witnesses are listed.' : '';
  } catch (error) {
    if (!current()) return;
    $('stake-status').textContent = `Could not read witnesses or delegations: ${error?.message || 'unknown error'} Use Refresh to try again.`;
  }
}
function renderStaking(view) {
  const { rules } = view;
  const minText = nodusAmountText(rules.minDelegation);
  const rate = bps => `${(bps / 100).toFixed(2).replace(/\.?0+$/, '')}%`;
  // Rows are laid out like portfolio holding rows (src/portfolio-view.js):
  // identity and figures on the left, status on the right. The whole row
  // header is one button that opens or closes the row's own delegation
  // controls below it.
  const el = (tag, className, text) => { const node = document.createElement(tag); node.className = className; if (text !== undefined) node.textContent = text; return node; };
  const mine = new Map(view.delegations.map(d => [d.validator, d]));
  if (expandedValidator && !view.validators.some(v => v.fingerprint === expandedValidator)) expandedValidator = undefined;
  // What was typed in the open row survives this redraw (a background
  // re-read, e.g. another transaction becoming final): only the amounts the
  // person edited — the withdraw box's pre-filled amount follows the new
  // figures — and only while the same row stays open. Keyboard focus and the
  // cursor position in that box come back too. Closing the row, or opening
  // another one, drops it.
  const drafts = new Map(); let focused;
  const shown = $('validator-list').querySelector('.stake-detail');
  if (expandedValidator && shown?.dataset.validator === expandedValidator) {
    for (const input of shown.querySelectorAll('input[data-field]')) {
      if (input.dataset.edited) drafts.set(input.dataset.field, input.value);
      if (input === document.activeElement) focused = { field: input.dataset.field, start: input.selectionStart, end: input.selectionEnd };
    }
  }
  const amountInput = (label, field, value = '') => {
    const input = document.createElement('input'); input.inputMode = 'decimal'; input.autocomplete = 'off'; input.spellcheck = false; input.placeholder = '0.00';
    input.dataset.field = field;
    if (drafts.has(field)) { input.value = drafts.get(field); input.dataset.edited = 'true'; } else input.value = value;
    input.addEventListener('input', () => { input.dataset.edited = 'true'; });
    input.setAttribute('aria-label', label); return input;
  };
  const actionButton = (text, run) => { const button = el('button', 'small', text); button.type = 'button'; button.onclick = () => void run(button); return button; };
  $('validator-list').replaceChildren(...(view.validators.length ? view.validators.map(v => {
    const short = adapters.nodus.shortKey(v.fingerprint), d = mine.get(v.fingerprint), open = expandedValidator === v.fingerprint;
    // Filled delegator places of the chain's per-validator cap; '?' when the
    // node's answer carries no count (an older node) — never shown as 0.
    const slots = `${v.delegators === null ? '?' : v.delegators}/${rules.maxDelegators}`;
    const full = v.delegators !== null && BigInt(v.delegators) >= rules.maxDelegators;
    const row = el('div', 'stake-row');
    row.title = v.fingerprint;
    const toggle = el('button', 'stake-row-toggle'); toggle.type = 'button';
    toggle.setAttribute('aria-expanded', String(open));
    toggle.setAttribute('aria-label', `Witness ${short}${d ? `, your delegation ${nodusAmountText(d.amount)} NODUS` : ''}. ${open ? 'Close' : 'Open'} delegation controls`);
    const name = el('span', 'stake-main');
    name.append(el('strong', '', short),
      el('small', '', `own stake ${nodusAmountText(v.selfStake)} NODUS · delegated ${nodusAmountText(v.delegated)} NODUS · commission ${rate(v.commissionBps)} · delegators ${slots}`));
    if (d) name.append(el('small', 'stake-mine', `Your delegation: ${nodusAmountText(d.amount)} NODUS`));
    const badge = el('span', 'status-badge', v.statusText); badge.dataset.status = v.status;
    toggle.append(name, badge);
    toggle.dataset.validator = v.fingerprint;
    // The list is drawn again; keyboard focus returns to this row's header.
    toggle.onclick = () => {
      expandedValidator = open ? undefined : v.fingerprint; renderStaking(view);
      $('validator-list').querySelector(`button[data-validator="${v.fingerprint}"]`)?.focus({ preventScroll: true });
    };
    row.append(toggle);
    if (!open) return row;
    const detail = el('div', 'stake-detail');
    detail.dataset.validator = v.fingerprint;
    if (d) {
      detail.append(el('p', 'hint', `You have ${nodusAmountText(d.amount)} NODUS delegated to this witness.`));
      if (v.acceptsDelegation) {
        const more = amountInput(`Amount to add to your delegation with ${short}`, 'more');
        const add = el('span', 'stake-actions');
        add.append(more, actionButton('Review adding more', button => startStake('delegate', { validator: v.fingerprint, amount: more.value }, button)));
        detail.append(add, el('p', 'hint', 'Adding to your delegation can be any amount. A network fee is paid on top.'));
      } else detail.append(el('p', 'hint', `This witness does not take more delegations now (${v.statusText}).`));
      const back = amountInput(`Amount to withdraw from ${short}`, 'withdraw', formatUnits(d.amount, NODUS_ASSET.decimals));
      const withdraw = el('span', 'stake-actions');
      withdraw.append(back, actionButton('Review withdrawal', button => startStake('undelegate', { validator: v.fingerprint, amount: back.value }, button)));
      detail.append(withdraw, el('p', 'hint', `Withdrawing returns the NODUS to your address as a separate coin that stays locked for ${view.lockText} after the witness set next changes. Until then it cannot be sent or delegated again. Withdraw everything, or leave at least ${minText} NODUS delegated. The network fee is paid from your spendable NODUS.`));
    } else if (!v.acceptsDelegation) {
      detail.append(el('p', 'hint', `This witness does not take delegations now (${v.statusText}).`));
    } else if (full) {
      detail.append(el('p', 'hint', `All ${rules.maxDelegators} delegator places of this witness are taken. Choose another witness.`));
    } else {
      const amount = amountInput(`Amount to delegate to ${short}`, 'amount');
      const actions = el('span', 'stake-actions');
      actions.append(amount, actionButton('Review delegation', button => startStake('delegate', { validator: v.fingerprint, amount: amount.value }, button)));
      detail.append(actions, el('p', 'hint', `A new delegation is at least ${minText} NODUS. A network fee is paid on top. You review every detail before anything is sent.`));
    }
    row.append(detail);
    return row;
  }) : [el('p', 'stake-empty', 'No witnesses listed.')]));
  if (focused) {
    const input = $('validator-list').querySelector(`.stake-detail input[data-field="${focused.field}"]`);
    if (input) {
      input.focus({ preventScroll: true });
      if (focused.start !== null && focused.end !== null) input.setSelectionRange(Math.min(focused.start, input.value.length), Math.min(focused.end, input.value.length));
    }
  }
  // A delegation whose validator is not in the list above has no row to
  // live on; it is listed here (it cannot be withdrawn from this page: the
  // module needs the validator's key from the list).
  const unlisted = view.delegations.filter(d => !d.canUndelegate);
  $('unlisted-delegations').hidden = unlisted.length === 0;
  $('delegation-list').replaceChildren(...unlisted.map(d => {
    const row = el('div', 'stake-row');
    const name = el('span', 'stake-main');
    name.append(el('strong', '', `${nodusAmountText(d.amount)} NODUS`), el('small', '', `with ${adapters.nodus.shortKey(d.validator)}`));
    row.append(name);
    row.title = d.validator;
    const actions = el('span', 'stake-actions');
    actions.append(el('small', 'stake-note', '(this witness is not in the list above, so it cannot be withdrawn from here)'));
    row.append(actions);
    return row;
  }));
}
// An action button that starts preparing a transaction (Send's review,
// Register, Delegate / Add more / Withdraw, Claim) shows "Preparing…" and
// stays disabled from the press until the review or the result is shown
// or the preparation fails (operator 2026-10-03: the button looked active
// while the transaction was being prepared). The `busy` flag of each
// action stays the real guard against a second press; this is what the
// person sees. Returns the function that puts the button back; `enabled`
// says whether it is usable again then (default: yes).
function showPreparing(button, { text = 'Preparing…', enabled = () => true } = {}) {
  if (!button) return () => {};
  const saved = [...button.childNodes];
  button.disabled = true; button.setAttribute('aria-busy', 'true'); button.textContent = text;
  return () => { button.replaceChildren(...saved); button.removeAttribute('aria-busy'); button.disabled = !enabled(); };
}
// "Become a validator" was removed from the page (operator 2026-10-03); the
// module / adapter STAKE builder (prepareStake kind 'stake') stays.
async function startStake(kind, params, button) {
  if (busy || !wallet || !STAKE_KINDS.includes(kind)) return;
  // Activity lists the selected network's records: show NODUS, where the
  // transaction will be tracked. (selectChain closes any open review first.)
  if ($('chain').value !== NODUS_ASSET.chain) { $('chain').value = NODUS_ASSET.chain; selectChain(); }
  busy = true; const current = revision, client = nodusClient, restore = showPreparing(button);
  message('Preparing the transaction and network fee…');
  try {
    const locked = adapters.nodus.lockedInputs(nodusLockRows(wallet.addresses.nodus));
    const transfer = await adapters.nodus.prepareStake({ client, from: wallet.addresses.nodus, kind, locked, ...params });
    if (current !== revision || !wallet || client !== nodusClient) { transfer.cancel(); return; }
    const title = kind === 'delegate' ? 'Review delegation' : kind === 'undelegate' ? 'Review undelegation' : 'Review witness bond';
    showReview(transfer, [...transfer.review, ['Review expires', new Date(transfer.expiresAt).toLocaleTimeString()]], title);
    message('Review every detail before confirming.');
  } catch (error) { if (current === revision) message(error.message, { category: 'stake', error: true }); }
  finally { busy = false; restore(); }
}
$('stake-refresh').onclick = () => void refreshStaking();
// A delegate / add-more / withdraw that was submitted (or whose broadcast
// outcome is uncertain) closes its validator row at once, dropping the
// amount typed there, and the list is read again now; checkRow reads it once
// more when the transaction's Activity record becomes final, so "Your
// delegation", the totals and the delegator places follow without a reload
// (operator 2026-10-03: after staking, the row stayed open and the page did
// not refresh).
function closeStakeRow() {
  expandedValidator = undefined;
  if (stakeView) renderStaking(stakeView);
  void refreshStaking();
}
// Opens the review dialog for a transfer-shaped object (a send, a claim from
// src/adapters/nodus.js prepareClaim, or a staking transaction from
// prepareStake) with its own entries.
function showReview(transfer, entries, title) {
  pending = transfer; $('review-details').replaceChildren();
  $('review-title').textContent = title;
  $('review-notice').textContent = `${networkFor(transfer.chain).stage || 'Mainnet'} transaction. ${ACTION_WORD[transfer.kind] || 'Sending'} cannot be undone.`;
  for (const [key, value] of entries) {
    const dt = document.createElement('dt'), dd = document.createElement('dd'); dt.textContent = key; dd.textContent = value;
    if (key === 'Address check' || key === 'Name check' || key === 'Timing') dd.className = 'notice';
    $('review-details').append(dt, dd);
  }
  $('confirm-send').textContent = CONFIRM_TEXT[transfer.kind] || 'Confirm & send';
  $('confirm-send').disabled = true; $('review-error').textContent = ''; $('review-dialog').showModal();
  clearTimeout(confirmEnableTimer); confirmEnableTimer = setTimeout(() => { $('confirm-send').disabled = false; }, 600);
}
async function startClaim(button) {
  if (busy || !wallet) return;
  // Activity lists the selected network's records: show NODUS, where the
  // claim will be tracked. (selectChain closes any open review first.)
  if ($('chain').value !== NODUS_ASSET.chain) { $('chain').value = NODUS_ASSET.chain; selectChain(); }
  busy = true; const current = revision, client = nodusClient, restore = showPreparing(button);
  message('Preparing your claim…');
  try {
    const transfer = await adapters.nodus.prepareClaim({ client, from: wallet.addresses.nodus });
    if (current !== revision || !wallet || client !== nodusClient) { transfer.cancel(); return; }
    showReview(transfer, [...transfer.review, ['Review expires', new Date(transfer.expiresAt).toLocaleTimeString()]], 'Review claim');
    message('Review the claim before confirming.');
  } catch (error) { if (current === revision) message(error.message, { error: true }); }
  finally { busy = false; restore(); }
}
// CHAIN NAME (HF-4): the "Chain name" block of the NODUS receive panel and
// the "Register a name" action beside Send / Receive / Earn (a new coin is
// handled like the other coins: no panel of its own). Shown while the
// connected module resolves names (src/nodus/client.js nameable); the
// registration part only while it can also register (registrable) and this
// wallet holds no name. Every read and the build go through
// src/adapters/nodus.js (ownChainName, nameQuote, prepareName); a read
// started under an older nameCheck / nameQuoteCheck is dropped.
let nameCheck = 0, nameQuoteCheck = 0, nameQuoted, nameReady = false;
function showNameBlock() { $('name-block').hidden = !(nameReady && $('chain').value === NODUS_ASSET.chain); }
function clearNameQuote() {
  nameQuoteCheck++; nameQuoted = undefined;
  $('name-review').disabled = true; $('name-quote').textContent = '';
}
function hideName() {
  nameCheck++; nameReady = false; clearNameQuote(); raise('ownName', { name: '' });
  $('quick-name').hidden = true; $('name-block').hidden = true; $('name-fields').hidden = true;
  $('own-name').textContent = ''; $('name-prices').textContent = ''; $('name-input').value = '';
}
async function refreshName() {
  const client = nodusClient, source = wallet, check = ++nameCheck;
  if (!client || !source || source.locked || !client.nameable) { hideName(); return; }
  const current = () => check === nameCheck && client === nodusClient && source === wallet && !source.locked;
  nameReady = true; showNameBlock();
  $('own-name').textContent = 'Reading your chain name…';
  try {
    const own = await adapters.nodus.ownChainName({ client, from: source.addresses.nodus });
    if (!current()) return;
    // The page header shows the name only as the reverse lookup confirmed it
    // (decision 2026-10-02-onchain-names; Nodus Connect: src/connect-main.js).
    // a name only an entry node reports (no proof) is not "confirmed" and says so beside it (plan section 1, rule 1)
    raise('ownName', { name: own.found ? own.name : '', confirmed: own.reportedByOne !== true });
    if (own.found) {
      $('own-name').textContent = `Your chain name is "${own.name}"${own.reportedByOne ? ' (reported by one node)' : ''}. People can send NODUS to you by typing this name instead of your address.`;
      $('name-fields').hidden = true; $('quick-name').hidden = true; clearNameQuote();
      return;
    }
    if (!client.registrable) {
      $('own-name').textContent = 'This wallet has no chain name. Registering one is not available in this version.';
      $('name-fields').hidden = true; $('quick-name').hidden = true;
      return;
    }
    $('own-name').textContent = 'This wallet has no chain name yet. A chain name lets people send NODUS to you by typing a short name instead of your long address. First come, first served; one name per wallet; it does not expire.';
    $('name-fields').hidden = false; $('quick-name').hidden = false;
    $('name-prices').textContent = 'Reading name prices…';
    try {
      const { prices } = adapters.nodus.parseNamePrices(await client.namePrices());
      if (current()) $('name-prices').textContent = `Prices by name length — ${adapters.nodus.namePriceList(prices)}. A network fee is added.`;
    } catch (error) {
      if (current()) $('name-prices').textContent = `Name prices could not be read: ${error?.message || 'unknown error'}`;
    }
  } catch (error) {
    if (!current()) return;
    raise('ownName', { name: '' });
    $('own-name').textContent = `Could not read your chain name: ${error?.message || 'unknown error'} Lock and reopen your wallet to retry.`;
    $('name-fields').hidden = true; $('quick-name').hidden = true;
  }
}
async function checkName() {
  const client = nodusClient, source = wallet;
  if (!client || !source || source.locked) return;
  clearNameQuote();
  const check = nameQuoteCheck, typed = $('name-input').value;
  const current = () => check === nameQuoteCheck && client === nodusClient && source === wallet && !source.locked;
  $('name-quote').textContent = 'Checking the name…';
  try {
    const quote = await adapters.nodus.nameQuote({ client, from: source.addresses.nodus, name: typed });
    if (!current()) return;
    if (quote.status === 'has-name') { $('name-quote').textContent = `This wallet already has the chain name "${quote.ownName}".`; void refreshName(); return; }
    if (quote.status === 'taken') { $('name-quote').textContent = `"${quote.name}" is already registered by someone else. Try another name.`; return; }
    nameQuoted = quote.name;
    const lowered = quote.name !== typed.trim() ? ` Names are lower-case, so it is registered as "${quote.name}".` : '';
    $('name-quote').textContent = `"${quote.name}" is available. Price: ${quote.priceText}. The network fee is shown on the review before you confirm.${lowered}`;
    $('name-review').disabled = false;
  } catch (error) { if (current()) $('name-quote').textContent = error?.message || 'The name could not be checked.'; }
}
async function startName() {
  if (busy || !wallet || !nameQuoted) return;
  if ($('chain').value !== NODUS_ASSET.chain) { $('chain').value = NODUS_ASSET.chain; selectChain(); }
  busy = true; const current = revision, client = nodusClient, name = nameQuoted;
  // Usable again only while a checked name is still quoted (clearNameQuote).
  const restore = showPreparing($('name-review'), { enabled: () => nameQuoted !== undefined });
  message('Preparing the name registration and network fee…');
  try {
    const locked = adapters.nodus.lockedInputs(nodusLockRows(wallet.addresses.nodus));
    const transfer = await adapters.nodus.prepareName({ client, from: wallet.addresses.nodus, name, locked });
    if (current !== revision || !wallet || client !== nodusClient) { transfer.cancel(); return; }
    showReview(transfer, [...transfer.review, ['Review expires', new Date(transfer.expiresAt).toLocaleTimeString()]], 'Review name registration');
    message('Review every detail before confirming.');
  } catch (error) { if (current === revision) message(error.message, { category: 'names', error: true }); }
  finally { busy = false; restore(); }
}
$('name-input').addEventListener('input', clearNameQuote);
// The block sits inside #send-form: Enter checks the name, never submits a send.
$('name-input').addEventListener('keydown', event => { if (event.key === 'Enter') { event.preventDefault(); void checkName(); } });
$('name-check').onclick = () => void checkName();
$('name-review').onclick = () => void startName();
// event: the DOM event when lock is a listener; the pagehide lock keeps the
// URL's page hash so a reload opens that page again (wallet pages, below).
function lock(event) {
  // Extensions close before the NODUS client (stopNodusSend raises
  // nodusClosing first), then the cross-site mark is dropped.
  stopNodusSend({ reselect: false }); nodusRetries = 0;
  // the light client, its Web Lock and its store go with the wallet
  endNodeList();
  siteLock.stop(); walletFresh = false; ownIdentity = { addresses: {} };
  portfolio.clear();
  phraseFields.clear(); clearReveal();
  nodusDerivation?.abort(); nodusDerivation = undefined;
  $('nodus-address-status').textContent = '';
  // stopNodusSend dropped the client before locking it, so its 'locked' never
  // reaches the bar: reset it here to the page's initial state.
  setNetStatus('connecting');
  cellframeDerivation?.abort(); cellframeDerivation = undefined;
  $('cellframe-address-status').textContent = '';
  stopIxiosAddress();
  stopPqAddresses();
  revision++; vaultOperation++; activitySession = null; activityBlocked = false; latestKept = null; clearHistory(); clearAddressBook(); idleDeadline = 0; stopTracking(); txNotice.dismiss(); closeReview(); disposeWallet(wallet); wallet = undefined; generatedPhrase = undefined;
  releaseSession(); $('session-conflict').hidden = true;
  // Ixios is back on mainnet before the next opening's first selectChain (focusOpenWallet sets it again, as a no-op), so
  // an unlock reads neither the gas cap nor the history of the network chosen before locking.
  selectIxiosNetwork('mainnet');
  $('discard-activity').hidden = true;
  $('skip-verify-dialog').close(); $('skip-verify').checked = false;
  $('phrase-form').hidden = true; $('wallet-open').hidden = true; $('welcome').hidden = false;
  resetWalletPages({ keepHash: event?.type === 'pagehide' });
  history.length = 0; quarantinedRows = []; releasedQuarantine.clear(); quarantineReadAt = QUARANTINE_NEVER_READ; stopQuarantineTimer(); $('account-explorer').removeAttribute('href');
  $('activity').replaceChildren(); setReceiveAddress(''); $('balances').replaceChildren(); $('recipient').value = ''; $('amount').value = '';
  for (const id of ['unlock-password', 'vault-password', 'vault-confirm-password', 'vault-old-password', 'reveal-password']) $(id).value = '';
  $('vault-risk-confirm').checked = false; $('vault-save-status').textContent = '';
  updateVaultUI(); clearTimeout(lockTimer); message('Wallet locked. Restore your recovery phrase or unlock your saved wallet.');
  raise('locked');
  // The session log ends with the session (the Logs page);
  // `pagehide` runs this lock too.
  sessionLog.clear(); netLevelLogged = undefined;
}
window.addEventListener('pagehide', lock);
function phraseForm(create) {
  phraseFields.clear();
  vaultOperation++; $('unlock-password').value = ''; $('unlock-form').hidden = true; $('session-conflict').hidden = true;
  phraseStep = create ? 'backup' : 'restore';
  generatedPhrase = create ? newPhrase() : undefined;
  $('welcome').hidden = true; $('phrase-form').hidden = false; $('backup-confirm').checked = false;
  // The skip choice is offered only on the create flow's words screen.
  $('skip-verify').checked = false; $('skip-verify-row').hidden = !create;
  phraseFields.set(generatedPhrase || '', create);
  $('phrase-label').textContent = create ? 'Write down your 24-word recovery phrase privately' : 'Enter your 24-word Nodus recovery phrase';
  $('phrase-entry-help').textContent = DEFAULT_PHRASE_ENTRY_HELP;
  $('phrase-help').textContent = 'This phrase controls your funds. It stays local; an encrypted copy is stored only if you choose to save it. Keep an offline backup. This screen clears after 10 minutes of inactivity.';
  $('phrase-submit').textContent = create ? BACKUP_SUBMIT_TEXT : 'Open wallet'; message('');
  // Show the recovery warning before focusing a word field, including on narrow screens.
  $('recovery-warning-title').focus({ preventScroll: true });
  $('recovery-warning').scrollIntoView({ block: 'start' });
  activity();
}
$('create').onclick = () => phraseForm(true);
$('restore').onclick = () => phraseForm(false);
$('phrase-cancel').onclick = lock;
// 0.1.123 (operator: someone who already saved the words, e.g. as a
// screenshot, may go on without typing them again): an unticked box keeps
// the words → re-type flow unchanged. Ticked, the continue button first asks
// in #skip-verify-dialog; "Yes" opens the wallet through openPhraseWallet,
// the one open path the re-typed words take too. Nothing is kept, sent or
// logged because of the choice.
$('skip-verify').onchange = () => { if (phraseStep === 'backup') $('phrase-submit').textContent = $('skip-verify').checked ? 'I saved it — open wallet' : BACKUP_SUBMIT_TEXT; };
$('skip-verify-back').onclick = () => $('skip-verify-dialog').close();
$('skip-verify-yes').onclick = () => {
  $('skip-verify-dialog').close();
  // A lock while the dialog was open (auto-lock, pagehide) cleared the words.
  if (phraseStep !== 'backup' || !generatedPhrase || !$('skip-verify').checked) return;
  const phrase = generatedPhrase;
  void openPhraseWallet(true, () => phrase);
};
$('phrase-form').onsubmit = async event => {
  event.preventDefault();
  if (phraseStep === 'backup') {
    if ($('skip-verify').checked) { $('skip-verify-dialog').showModal(); return; }
    phraseStep = 'verify'; phraseFields.set(undefined, false, { allowPaste: false }); $('skip-verify-row').hidden = true;
    $('phrase-label').textContent = 'Re-enter your saved recovery phrase'; $('phrase-submit').textContent = 'Open wallet';
    $('phrase-entry-help').textContent = 'Type each word from your written backup; pasting is disabled here.';
    phraseFields.focus(); return;
  }
  // Only the create flow reaches 'verify': words generated in this tab.
  const fresh = phraseStep === 'verify';
  await openPhraseWallet(fresh, () => {
    const phrase = phraseFields.read();
    if (fresh && normalizePhrase(phrase) !== generatedPhrase) throw new Error('The phrase does not match. Re-enter your saved backup.');
    return phrase;
  });
};
// Opens the wallet from recovery words: typed (restore), typed again (the
// create flow's check) or, after the skip warning, the words generated in
// this tab. fresh: the words were generated in this tab (walletFresh);
// readPhrase returns the words or throws the message to show.
async function openPhraseWallet(fresh, readPhrase) {
  const operation = ++vaultOperation; let claimed = false;
  try {
    const phrase = readPhrase();
    // The other site (src/site-lock.js) must not have a wallet open.
    const otherSite = siteLock.otherOpen();
    if (otherSite) throw new Error(otherSite);
    // No key is derived until this tab holds the single-tab session lock.
    claimed = true; const session = await claimSession();
    if (operation !== vaultOperation) return;
    if (!session) { refuseOpen('phrase'); return; }
    if (session !== sessionRelease) return;
    wallet = deriveWallet(phrase); generatedPhrase = undefined; phraseFields.clear();
    walletFresh = fresh; siteLock.start();
    $('phrase-form').hidden = true; $('wallet-open').hidden = false; message('Wallet open. Portfolio balances load automatically.'); selectChain(); activity();
    ownIdentity = { addresses: {} };     // typed words: nothing kept to show first
    deriveOwnAddresses();
    focusOpenWallet();
  } catch (error) { if (operation === vaultOperation) message(error.message, { error: true }); }
  finally { if (claimed) unclaimSession(); }
}
// The Nodus address is shown in the receive panel when Nodus is the selected
// network, like Cellframe's and Ixios's below. It is stored on the wallet
// (source.addresses.nodus) only once current() passes, so #copy-address finds
// nothing to copy until then. No balance is read for it (src/nodus/network.js).
async function showNodusAddress() {
  nodusDerivation?.abort();
  const operation = new AbortController(), source = wallet;
  nodusDerivation = operation;
  $('nodus-address-status').textContent = 'Calculating your Nodus address locally…';
  // A build without the NODUS module never connects: no network line at all.
  setNetStatus(nodusSendModuleFactory ? 'connecting' : 'off');
  const current = () => nodusDerivation === operation && source === wallet && !source.locked && !operation.signal.aborted;
  try {
    const { deriveNodusAddress } = await import('./nodus/derive.js');
    if (!current()) return;
    const address = await deriveNodusAddress(source.recoveryPhrase, { signal: operation.signal });
    if (!current()) return;
    source.addresses.nodus = address;
    raise('nodusAddress', { address });
    noteIdentity({ addresses: { nodus: address } });
    // Known before the connection: the portfolio shows the NODUS balance last
    // read for it (a saved wallet's kept one too) until it is read again (0.1.96).
    portfolio.setAddress(NODUS_ASSET.chain, address);
    if ($('chain').value === NODUS_ASSET.chain) setReceiveAddress(address);
    $('nodus-address-status').textContent = '';
    if (nodusSendModuleFactory) void startNodusSend(source, address);
    else raise('nodusUnavailable');
  } catch {
    if (current()) { $('nodus-address-status').textContent = 'Nodus address unavailable. Lock and reopen your wallet to retry.'; setNetStatus(nodusSendModuleFactory ? 'offline' : 'off'); raise('nodusUnavailable'); }
  }
}
// Same pattern as showNodusAddress(): AbortController, current() guard, aborted
// on lock, late results dropped. The address is stored on the wallet object
// (source.addresses.cellframe) only once current() passes.
//
// Both dynamic imports (and the WASM they pull in via cpunk/derive.js) must
// stay behind a *top-level* `if (import.meta.env.VITE_ENABLE_CPUNK !== 'false')`
// block for `VITE_ENABLE_CPUNK=false npm run build` to drop them from the
// bundle: Vite's static-asset-URL scan for `new URL(..., import.meta.url)`
// (used by cpunk/derive.js to fetch legacy-dilithium.wasm) runs over the whole
// module graph before Rollup's tree-shaking removes unreachable branches, so a
// guard written as an early return *inside* a function does not prevent the
// wasm file from being emitted — verified empirically: with the guard as a
// function-body `if (!CPUNK_ENABLED) return;`, `legacy-dilithium.wasm` still
// appeared in a disabled build. Only the literal top-level `if` (as used for
// ./adapters/cpunk.js below, matching the pre-existing code) eliminates it.
let doShowCellframeAddress;
if (import.meta.env.VITE_ENABLE_CPUNK !== 'false') {
  Promise.all([import('./adapters/cpunk.js'), import('./cpunk/derive.js')]).then(([{ readCpunk }, { deriveCpunkAddress }]) => {
    cellframeReader = (address, endpoint, options) => readCpunk({ address, endpoint, signal: options.signal }).then(result => [{ symbol: 'CPUNK', balance: result.balance }]);
    doShowCellframeAddress = async () => {
      cellframeDerivation?.abort();
      const operation = new AbortController(), source = wallet;
      cellframeDerivation = operation;
      const current = () => cellframeDerivation === operation && source === wallet && !source.locked && !operation.signal.aborted;
      $('cellframe-address-status').textContent = 'Calculating your Cellframe address locally…';
      try {
        const address = await deriveCpunkAddress(source.recoveryPhrase, { signal: operation.signal });
        if (!current()) return;
        source.addresses.cellframe = address;
        noteIdentity({ addresses: { cellframe: address } });
        if ($('chain').value === 'cellframe') { setReceiveAddress(address); renderHistory(); void loadHistory('cellframe'); }
        $('cellframe-address-status').textContent = '';
        portfolio.setAddress('cellframe', address);
      } catch {
        if (current()) {
          $('cellframe-address-status').textContent = 'Cellframe address unavailable. Lock and reopen your wallet to retry.';
          portfolio.setAddress('cellframe', undefined);
        }
      }
    };
    // The module can resolve after a wallet is already open (or after a lock/
    // reopen raced ahead of it); start derivation for whichever wallet is
    // current once it is ready, exactly as a direct showCellframeAddress()
    // call would have.
    if (wallet && !wallet.locked) void nodusAddressFirst.then(() => { if (wallet && !wallet.locked) void doShowCellframeAddress(); });
  }).catch(() => { if (wallet && !wallet.locked) $('cellframe-address-status').textContent = 'Cellframe address unavailable. Lock and reopen your wallet to retry.'; });
}
function showCellframeAddress() { void doShowCellframeAddress?.(); }
// Ixios receive-only address, shown in the receive panel when
// Ixios is the selected network, like Cellframe's. Same pattern as
// showNodusAddress() and doShowCellframeAddress(): AbortController, current()
// guard, aborted and cleared on lock, late results dropped; the address is
// stored on the wallet (source.addresses.ixios) and reported to the portfolio
// only once current() passes; the portfolio then reads its balance through
// ixiosReader, as it does Cellframe's through cellframeReader.
// derive.js (it fetches nodus/mldsa87.wasm through
// `new URL(..., import.meta.url)`) and address.js are imported at the top of
// this file: they are in this file's chunk. Everything else Ixios-specific —
// the balance.js dynamic import, the status element and the UI text — stays
// inside this block.
// lock(), the open paths and readBalances reach it only through
// stopIxiosAddress / doShowIxiosAddress / ixiosChain + ixiosReader.
{
  let ixiosDerivation;
  const chain = IXIOS_ASSET.chain;
  const unavailable = 'Ixios address unavailable. Lock and reopen your wallet to retry.';
  // Created here rather than in index.html.
  const status = document.createElement('p');
  status.id = 'ixios-address-status'; status.className = 'hint'; status.hidden = true;
  status.setAttribute('role', 'status'); status.setAttribute('aria-live', 'polite');
  $('cellframe-address-status').after(status); addressStatus[chain] = status;
  stopIxiosAddress = () => { ixiosDerivation?.abort(); ixiosDerivation = undefined; status.textContent = ''; };
  import('./pq/ixios/balance.js').then(({ readIxiosBalance }) => {
    // The URL comes from the selected entry, not from `endpoint`: the portfolio keeps the endpoints it was opened with.
    ixiosReader = (address, endpoint, options) => readIxiosBalance(address, ixiosNetwork(ixiosSelection).endpoint, { signal: options.signal, networkId: ixiosSelection });
    doShowIxiosAddress = async () => {
      ixiosDerivation?.abort();
      const operation = new AbortController(), source = wallet;
      ixiosDerivation = operation;
      status.textContent = 'Calculating your Ixios address locally…';
      const current = () => ixiosDerivation === operation && source === wallet && !source.locked && !operation.signal.aborted;
      try {
        const bytes = await deriveIxiosAddress(source.recoveryPhrase, { signal: operation.signal });
        if (!current()) return;
        const address = ixiosChecksumAddress(bytes);
        source.addresses[chain] = address;
        if (chain === 'ixios') noteIdentity({ addresses: { ixios: address } });
        if ($('chain').value === chain) setReceiveAddress(address);
        status.textContent = '';
        portfolio.setAddress(chain, address);
      } catch {
        if (current()) { status.textContent = unavailable; portfolio.setAddress(chain, undefined); }
      }
    };
    // The modules can resolve after a wallet is already open; start derivation
    // for whichever wallet is current, as a direct showIxiosAddress() would.
    if (wallet && !wallet.locked) void nodusAddressFirst.then(() => { if (wallet && !wallet.locked) void doShowIxiosAddress(); });
  }).catch(() => { if (wallet && !wallet.locked) status.textContent = unavailable; });
}
function showIxiosAddress() { void doShowIxiosAddress?.(); }
// The TRANSFER NETWORK box's buttons follow what the chosen network can do
// (0.1.108, operator: "Cellframe'e geldi. Send kapalı. Sadece receive var …
// Swap yok … Earn yok … Ethereum'a geldi … send receive açık"): Send is
// disabled on a receive-only network (its reason as the title); Earn and Swap
// exist only for Nodus (Earn disabled until staking can be read,
// setEarnAvailable; Swap not yet usable).
function showTransferActions(chain, c) {
  $('quick-send').disabled = !capabilitiesFor(chain).send || !!c.receiveOnly;
  $('quick-send').title = c.receiveOnly ? (c.sendNote || DEFAULT_SEND_DISABLED_NOTE) : '';
  for (const [page, feature] of [['send', 'send'], ['receive', 'receive'], ['earn', 'earn'], ['vaults', 'sharedVaults'], ['contracts', 'contracts']]) { const link = document.querySelector(`.wallet-navigation a[href="#${page}"]`); if (link) link.hidden = !capabilitiesFor(chain)[feature] || (page === 'send' && !!c.receiveOnly); }
  $('quick-earn').hidden = !capabilitiesFor(chain).earn;
  $('nav-earn').hidden = !capabilitiesFor(chain).earn;
  const activityLink = document.querySelector('.wallet-navigation a[href="#wallet-activity"]');
  if (activityLink) activityLink.hidden = !capabilitiesFor(chain).history;
  $('quick-swap').hidden = chain !== NODUS_ASSET.chain;
}
// The Send panel's asset list. NODUS: the option's VALUE is the asset's token
// id (all zeros = NODUS itself), never its symbol — the id is what travels to
// the module (design docs/plans/2026-10-22-connect-native-tokens-design.md §6
// item 1); a pinned token the node's metadata does not confirm is listed but
// disabled ("unavailable right now"). Every other network: value = symbol.
function assetOptions(chain, c) {
  const option = (text, value, symbol) => { const o = new Option(text, value); o.dataset.symbol = symbol; return o; };
  if (chain !== NODUS_ASSET.chain) return [c.symbol, ...c.tokens.map(t => t.symbol)].map(s => option(s, s, s));
  return [option(c.symbol, NODUS_TOKEN_ID, c.symbol), ...c.tokens.map(t => {
    const o = option(t.available ? t.symbol : `${t.symbol} (unavailable right now)`, t.tokenId, t.symbol);
    o.disabled = !t.available;
    return o;
  })];
}
// The asset a row of the portfolio names, selected in the Send panel: by
// symbol on every network but NODUS, whose options are token ids (an
// unavailable token's option is disabled and is never selected).
// @return false when a NODUS asset was named and no ENABLED option holds it
// (an unavailable token): the selection then stays where it was (NODUS), and
// a caller that is about to SEND must stop — never send another asset than
// the row it was clicked on.
function selectAssetOption(chain, symbol) {
  const found = [...$('asset').options].find(o => o.dataset.symbol === symbol && !o.disabled);
  if (found) { $('asset').value = found.value; return true; }
  if (chain !== NODUS_ASSET.chain) { $('asset').value = symbol; return true; }
  return false;
}
// The Send panel's NODUS asset options follow the module's CURRENT answer
// (client.tokenPins(): every connection re-reads the pins and a failure is
// latched for it, nodus-send-wasm.c nsw_pins_check), not the snapshot taken
// when the connection became ready: re-read after every balance read and
// every prepare, and rebuild the options when a pin's availability changed.
// The chosen asset stays selected even when it turned unavailable (shown
// disabled, Review refused, applyAssetGate): the wallet never switches the
// selection to NODUS by itself — only the user's own choice does.
function syncNodusPins() {
  if (!wallet || !nodusClient || nodusClient.state !== 'ready') return;
  const next = pinnedTokens(nodusClient);
  if (next.length === nodusPins.length && next.every((pin, i) => pin.tokenId === nodusPins[i].tokenId && pin.available === nodusPins[i].available)) return;
  // keepRead: the balance read whose completion calls this must survive it.
  setNodusReady(true, { reselect: false, keepRead: true });
  if ($('chain').value !== NODUS_ASSET.chain) return;
  const kept = $('asset').value;
  $('asset').replaceChildren(...assetOptions(NODUS_ASSET.chain, networkFor(NODUS_ASSET.chain)));
  const still = [...$('asset').options].find(o => o.value === kept);
  $('asset').value = still ? still.value : NODUS_TOKEN_ID;
  applyAssetGate();
}
// A selected asset whose option is disabled (an unavailable pinned token)
// cannot be reviewed: the Review button is off and the status line says why.
function selectedAssetUnavailable() { return !!$('asset').selectedOptions[0]?.disabled; }
function applyAssetGate() {
  const option = $('asset').selectedOptions[0], blocked = !!option?.disabled;
  $('review-button').disabled = blocked || !!networkFor($('chain').value)?.receiveOnly;
  if (blocked) message(unavailableAssetNote(option.dataset.symbol),{ category: 'send', error: true });
}
$('asset').addEventListener('change', applyAssetGate);
// Selecting a chain keeps the network that Device & settings chose for it (operator, 2026-11-12: "Settings'ten yapıldığın şey
// cüzdan ekranında gözükecek"); only a new opening starts every chain on its default (the unlock code below).
function selectChain() {
  revision++; closeReview();
  if (historyJob) { historyJob.controller.abort(); historyJob = null; }
  const chain = $('chain').value; const c = networkFor(chain);
  for (const [id, feature] of [['stake-panel', 'earn'], ['vault-panel', 'sharedVaults'], ['evm-panel', 'contracts']]) $(id).hidden = !capabilitiesFor(chain)[feature];
  document.dispatchEvent(new CustomEvent('wallet-network-change', { detail: { chain } }));
  if (capabilitiesFor(chain).earn && (!nodusClient || nodusClient.state !== 'ready' || !nodusClient.stakeable)) hideStaking();
  // A network change cancels the old page request as well as transaction review.
  if (shownPage && !pageSupported(chain, shownPage)) navigateWalletPage(null, { focus: false });
  if (waitingPage && !pageSupported(chain, waitingPage)) { waitingPage = null; window.history.replaceState(null, '', pageUrl(null)); }
  for (const label of document.querySelectorAll('.selected-network-name')) label.textContent = c.name;
  // "Mainnet" for every network but Nodus, whose `stage` is 'Testnet'.
  for (const label of document.querySelectorAll('.selected-network-stage')) label.textContent = isPqChain(chain) ? pqNetwork(chain, pqSelections[chain]).label : c.stage || 'Mainnet';
  const address = wallet.addresses[chain];
  setReceiveAddress(address || '');
  updatePqStatus(chain);
  portfolio.setSelected(chain);
  // A network with no RPC to choose (Nodus) hides the connection settings.
  // Offered only where there is a choice (0.1.114, operator 2026-10-13:
  // "settings'te cpunk endpoint ne … Tek seçenekli ağlarda gizle"): a network
  // with one provider (Cellframe, TRON, Solana, Ixios) uses it, no block.
  const offered = rpcChoiceOffered(c);
  $('rpc-settings').hidden = !offered; if (offered) populateRpcChoice(chain, c);
  $('asset').replaceChildren(...assetOptions(chain, c));
  applyAssetGate();
  $('solana-send-hint').hidden = chain !== 'solana';
  $('asentum-fee-fields').hidden = chain !== 'asentum'; $('asentum-max-fee').disabled = chain !== 'asentum'; $('asentum-max-fee').required = chain === 'asentum';
  // The Ixios gas-price cap field, as the extension (extension/src/ui/wallet-screen.js): only where Ixios can send on the selected network.
  const ixiosSends = chain === ixiosChain && capabilitiesFor(chain).send; $('ixios-fee-fields').hidden = !ixiosSends; $('ixios-max-gas-price').disabled = !ixiosSends; $('ixios-max-gas-price').required = ixiosSends; $('ixios-max-gas-price').value = '';
  // Filled in with the protocol minimum of the selected network's checked tip (src/pq/ixios/preflight.js readIxiosGasCap), as
  // the extension does; only by the latest selectChain's read, while the same wallet, Ixios, its network and an untouched
  // empty field are still shown.
  const capRead = ++ixiosCapRead;
  if (ixiosSends) {
    const opened = wallet, networkId = ixiosSelection, field = $('ixios-max-gas-price'), hint = $('ixios-gas-hint'), still = () => capRead === ixiosCapRead && wallet === opened && $('chain').value === ixiosChain && ixiosSelection === networkId && !field.disabled && field.value === '';
    hint.textContent = IXIOS_GAS_HINT;
    void readIxiosGasCap({ networkId }).then(cap => { if (still()) field.value = cap; }, error => { if (still()) hint.textContent = `The Ixios protocol minimum could not be read (${error.message}). Enter a cap.`; });
  }
  const explorers = { ethereum: 'https://etherscan.io/address/', bsc: 'https://bscscan.com/address/', solana: 'https://solscan.io/account/', tron: 'https://tronscan.org/#/address/' };
  if (explorers[chain]) { $('account-explorer').href = explorers[chain] + encodeURIComponent(address); $('account-explorer').hidden = false; }
  else { $('account-explorer').removeAttribute('href'); $('account-explorer').hidden = true; }
  trackActivity();
  $('recipient').value = ''; $('amount').value = '';
  $('send-fields').hidden = !!c.receiveOnly; $('send-disabled-note').hidden = !c.receiveOnly;
  $('send-disabled-note').textContent = c.sendNote || DEFAULT_SEND_DISABLED_NOTE;
  showTransferActions(chain, c);
  for (const [key, node] of Object.entries(addressStatus)) node.hidden = chain !== key;
  hideSaveRecipient(); renderRecipientBook();
  showNameBlock();
  renderHistory(); void loadHistory(chain);
}
$('chain').onchange = selectChain;

// Networks are chosen in Device & settings and nowhere else (operator, 2026-11-12: "Hepsini settings'e taşı. Cüzdan ekranından
// seçim yapılmayacak. Settings'ten yapıldığın şey cüzdan ekranında gözükecek."): one list per chain that has more than one
// network here (the PQ chains with several, and Ixios), always shown above the connection settings. The wallet screen only
// shows the choice. Built from the same tables the wallet reads (PQ_NETWORKS, IXIOS_NETWORKS), so it cannot offer a network
// the wallet does not know. The Connect build has its own index.html; the lists are created here so both pages get them.
function buildNetworkSettings() {
  const lists = document.createElement('div'); lists.id = 'network-settings';
  const offers = [...Object.entries(PQ_NETWORKS).filter(([, config]) => config.networks.length > 1).map(([chain, config]) => [chain, config.networks]),
    [ixiosChain, Object.values(IXIOS_NETWORKS)]];
  for (const [chain, choices] of offers) {
    const block = document.createElement('div'), label = document.createElement('label'), select = document.createElement('select');
    block.className = 'auto-lock'; label.textContent = `${networkFor(chain).name} network`; label.htmlFor = select.id = `network-${chain}`;
    select.replaceChildren(...choices.map(choice => new Option(choice.label, choice.id)));
    select.onchange = () => chooseNetwork(chain, select.value);
    networkChoices.set(chain, select); block.append(label, select); lists.append(block);
  }
  $('rpc-settings').before(lists);
  syncNetworkChoices();
}
buildNetworkSettings();

// ── wallet pages (0.1.75) ───────────────────────────────────────────────
// The open wallet shows its own view (#wallet-home: Portfolio and Send /
// Receive) OR one of its pages (operator, 2026-10-08: everything else is a
// separate page): Earn, Shared vaults, Smart contracts, Activity, Address
// book, Device & settings and Logs — each a `.wallet-page` wrapper
// (data-page = its name, index.html and connect-site/index.html) holding one
// panel and a "Back to wallet" control. A page replaces #wallet-home in the
// same document, so the open wallet (keys, NODUS client) is untouched.
//
// The URL hash names the page (#contracts, #settings, …): the wallet's links
// set it, the browser's Back and Forward follow it, and a reload opens the
// page again after the next unlock (the pagehide lock keeps the hash; every
// other lock clears it). A panel's own `hidden` says only whether it is
// available (src/evm/ui.js, src/vaults/ui.js, setEarnAvailable); the router
// writes only the wrappers' `hidden`. A page whose panel is not available is
// not shown — the wallet view is — and it opens once the panel becomes
// available (Earn, Shared vaults and Smart contracts appear only after the
// NODUS client connects), unless the user has done anything in the wallet
// meanwhile.
// Keep the network context and icon rail visible beside every wallet screen.
const walletHome = $('wallet-home'), walletContainer = walletHome.parentElement;
walletContainer.classList.add('wallet-workspace');
const rail = document.querySelector('.wallet-navigation');
const context = document.querySelector('.transfer-actions'); context.append(pqStatus, pqRecoveryNote);
const networkDisclosure = document.createElement('details'); networkDisclosure.id = 'wallet-network'; networkDisclosure.className = 'network-disclosure';
const networkSummary = document.createElement('summary');
networkSummary.innerHTML = 'Network<span class="network-summary-selection"><span class="selected-network-name"></span> · <span class="selected-network-stage"></span></span>';
context.before(networkDisclosure); networkDisclosure.append(networkSummary, context);
const portfolioCard = walletHome.querySelector('.portfolio-card');
walletContainer.insertBefore(rail, walletHome); portfolioCard.after(networkDisclosure);
const networkSelect = document.querySelector('.network-select'); context.prepend(networkSelect);
// Keep the native selection state for the existing network/environment lifecycle.
$('chain').hidden = true; networkSelect.querySelector('label').hidden = true;
networkSelect.querySelector('.selected-network-stage').hidden = true;
networkSelect.append($('portfolio-networks'));
$('portfolio-networks').setAttribute('aria-label', 'Choose Send / Receive network and view balance read status');
const receive = $('receive-panel');
function transferPage(name, panel) {
  const wrapper = document.createElement('div'); wrapper.id = `page-${name}`; wrapper.className = 'wallet-page'; wrapper.dataset.page = name; wrapper.hidden = true;
  wrapper.append(panel); walletContainer.append(wrapper); return wrapper;
}
receive.classList.add('dashboard-panel'); receive.setAttribute('aria-labelledby', 'receive-title');
transferPage('receive', receive); transferPage('send', $('send-form'));
$('send-title').firstChild.textContent = 'Send · ';
const combinedLink = rail.querySelector('a[href="#send-form"]');
combinedLink.href = '#send'; combinedLink.querySelector('.nav-name').textContent = 'Send';
const receiveLink = combinedLink.cloneNode(true); receiveLink.href = '#receive'; receiveLink.querySelector('.nav-name').textContent = 'Receive'; combinedLink.after(receiveLink);
combinedLink.querySelector('svg').innerHTML = '<path d="M12 20V4M6 10l6-6 6 6"/>';
receiveLink.querySelector('svg').innerHTML = '<path d="M12 4v16M6 14l6 6 6-6"/>';
rail.querySelector('a[href="#assets-panel"]').href = '#';
for (const link of rail.querySelectorAll('a')) { const label = link.querySelector('.nav-name').textContent; link.title = label; link.setAttribute('aria-label', label); }
const zeroLabel = document.querySelector('label[for="show-zero-balances"]');
zeroLabel.lastChild.textContent = ' Hide zero balances';

$('assets-panel').querySelector('.panel-heading').append(zeroLabel);
function resetAssetView() {
  networkDisclosure.open = false;
  portfolio.resetAssetView();
  $('show-zero-balances').checked = true;
  $('show-zero-balances-note').textContent = showZeroNote(false);
  portfolio.setHideZero(true);
}
document.addEventListener('wallet-view-opened', resetAssetView);
// Connect only: leaving the Wallet tab does not leave the Settings page, so the
// shell announces it (src/connect-main.js setTab) and the shown words go.
document.addEventListener('wallet-view-closed', () => clearReveal());
const WALLET_PAGES = [...document.querySelectorAll('.wallet-page')];
const pageNode = name => WALLET_PAGES.find(node => node.dataset.page === name) || null;
const pagePanel = node => node.querySelector('.dashboard-panel');
const pageAvailable = node => !!node && pageSupported($('chain').value, node.dataset.page) && !pagePanel(node).hidden;
const pageTitle = node => $(pagePanel(node).getAttribute('aria-labelledby'));
function hashName() { try { return decodeURIComponent(location.hash.slice(1)); } catch { return ''; } }
// The page the hash names: a page's own name, or the id of an element on a
// page (an in-page link into a page, such as Messages' "Open vault" card →
// #vault-panel, src/vaults/ui.js openLink).
function hashPage() {
  const name = hashName();
  if (!name) return null;
  if (pageNode(name)) return name;
  return document.getElementById(name)?.closest('.wallet-page')?.dataset.page || null;
}
const pageUrl = name => `${location.pathname}${location.search}${name ? `#${encodeURIComponent(name)}` : ''}`;
// The wallet view's container is on screen (Nodus Connect: the Wallet tab).
const walletViewShown = () => !$('wallet-home').parentElement.closest('[hidden]');
// shownPage: the page on screen (null: the wallet view). waitingPage: the
// page the hash asks for while its panel is not available. walletScroll:
// where the wallet view was scrolled when a page replaced it.
// (`history` in this file is the account-history list: the browser's is
// window.history.)
let shownPage = null, waitingPage = null, walletScroll = 0;
if ('scrollRestoration' in window.history) window.history.scrollRestoration = 'manual';

function showWalletPage(name, { focus = true } = {}) {
  const node = pageNode(name);
  const next = pageAvailable(node) ? name : null;
  if (next === shownPage) { if (next && focus) pageTitle(node)?.focus({ preventScroll: true }); return; }
  const previous = shownPage;
  if (!previous && walletViewShown()) walletScroll = scrollY;
  shownPage = next;
  if (next === 'settings') syncNetworkChoices();
  // Leaving Device & settings removes the shown recovery words (the extension's rule).
  if (previous === 'settings' && next !== 'settings') clearReveal();
  if (next === 'send') $('send-title').parentElement.after(networkDisclosure);
  else if (next === 'receive') $('receive-title').after(networkDisclosure);
  else portfolioCard.after(networkDisclosure);
  $('wallet-home').hidden = !!next;
  for (const page of WALLET_PAGES) page.hidden = !next || page !== node;
  // The Logs view (src/session-log.js) fills and refreshes only while its
  // <details> is open: open on the Logs page, closed everywhere else.
  $('session-logs').open = next === 'logs';
  if (next) {
    // The Activity page on Nodus: the node's account history is read again
    // (loadNodusHistory; one read at a time).
    if (next === 'wallet-activity' && $('chain').value === NODUS_ASSET.chain) void loadNodusHistory({ force: true });
    document.querySelector('.wallet-card').scrollIntoView({ block: 'start' });
    if (focus) pageTitle(node)?.focus({ preventScroll: true });
    return;
  }
  if (previous) resetAssetView();
  if (walletViewShown()) scrollTo(0, walletScroll);
  if (!focus) return;
  const link = document.querySelector(`.wallet-navigation a[href="#${previous}"]`);
  (link && !link.hidden ? link : $('wallet-title'))?.focus({ preventScroll: true });
}
// Show what the hash asks for (the open wallet only; a locked wallet keeps
// the hash for the next unlock).
function routeFromHash({ focus = true } = {}) {
  waitingPage = null;
  if (!wallet) return;
  const name = hashPage(), previous = shownPage;
  showWalletPage(name, { focus });
  if (name && shownPage !== name) waitingPage = name;
  // A link to an element (Portfolio, Send / Receive, How storage and
  // protection work, or an element on a page) lands on it once the view
  // holding it is shown; one that stayed on screen was already scrolled to
  // by the browser.
  const target = hashName() && !pageNode(hashName()) ? document.getElementById(hashName()) : null;
  if (target && (name || previous) && !target.closest('.wallet-page[hidden]') && walletViewShown()) target.scrollIntoView({ block: 'start' });
}
// Open a page (name) or the wallet view (null) as a new history entry. The
// entry records whether the one before it is the wallet view of THIS
// document (pageDocument: after a reload the entries before it belong to the
// old document, and stepping back to them would load the page again and lock
// the wallet), so the page's Back control can step back to it instead of
// adding another entry.
const pageDocument = String(performance.timeOrigin);
function navigateWalletPage(name, { focus = true } = {}) {
  const target = pageNode(name) ? name : null;
  if (target !== hashPage()) window.history.pushState({ walletPage: target, fromWallet: !hashPage(), document: pageDocument }, '', pageUrl(target));
  routeFromHash({ focus });
}
// Close any page and forget the request (lock). keepHash: the pagehide lock,
// so a reload opens the same page after the next unlock.
function resetWalletPages({ keepHash = false } = {}) {
  showWalletPage(null, { focus: false });
  waitingPage = null; walletScroll = 0;
  if (!keepHash && hashPage()) window.history.replaceState(null, '', pageUrl(null));
}
window.addEventListener('hashchange', () => routeFromHash());
// The wallet's links to a page (navigation, "Logs" in Device & settings)
// open it through navigateWalletPage; a handler that already took the click
// (Earn: #nav-earn below) and a modified click are left alone.
document.addEventListener('click', event => {
  if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  const link = event.target.closest?.('a[href^="#"]');
  if (!link) return;
  let name; try { name = decodeURIComponent(link.hash.slice(1)); } catch { return; }
  if (!pageNode(name)) return;
  event.preventDefault();
  navigateWalletPage(name);
});
for (const button of document.querySelectorAll('.page-back')) {
  button.onclick = () => {
    const state = window.history.state;
    if (state && state.fromWallet === true && state.document === pageDocument && state.walletPage === hashPage()) window.history.back();
    else navigateWalletPage(null);
  };
}
// A panel becoming available opens the page the hash is waiting for; a shown
// page whose panel is no longer available gives way to the wallet view and
// waits for it again.
new MutationObserver(() => {
  if (!wallet) return;
  if (shownPage && !pageAvailable(pageNode(shownPage))) {
    const name = shownPage, node = pageNode(name);
    showWalletPage(null, { focus: node.contains(document.activeElement) || document.activeElement === document.body });
    waitingPage = hashPage() === name ? name : null;
    return;
  }
  if (waitingPage && hashPage() === waitingPage && pageAvailable(pageNode(waitingPage))) {
    const name = waitingPage; waitingPage = null;
    showWalletPage(name);
  }
}).observe($('wallet-open'), { subtree: true, attributes: true, attributeFilter: ['hidden'] });
// Anything the user does in the open wallet ends the wait.
for (const type of ['pointerdown', 'keydown']) $('wallet-open').addEventListener(type, () => { waitingPage = null; }, true);

// Legacy shortcut handlers route to their dedicated action screens.
$('quick-send').onclick = () => navigateWalletPage('send');
$('quick-receive').onclick = () => navigateWalletPage('receive');
// Earn opens the NODUS staking page; the selected network moves to NODUS
// so Activity shows where a delegation is tracked.
$('quick-earn').onclick = () => {
  if ($('quick-earn').disabled) return;
  if ($('chain').value !== NODUS_ASSET.chain) { $('chain').value = NODUS_ASSET.chain; selectChain(); }
  navigateWalletPage('earn');
};
$('nav-earn').onclick = event => { event.preventDefault(); if (capabilitiesFor($('chain').value).earn) navigateWalletPage('earn'); };
// "Register a name" (HF-4): the NODUS receive block's "Chain name" part,
// reached like Receive; the selected network moves to NODUS.
$('quick-name').onclick = () => {
  if ($('quick-name').hidden) return;
  if ($('chain').value !== NODUS_ASSET.chain) { $('chain').value = NODUS_ASSET.chain; selectChain(); }
  navigateWalletPage('receive', { focus: false });
  $('name-block').scrollIntoView({ block: 'start' });
  if (!$('name-fields').hidden) $('name-input').focus({ preventScroll: true });
  else $('name-title').focus({ preventScroll: true });
};
$('lock').onclick = lock;
$('copy-address').onclick = async () => {
  // Nodus/Cellframe/Ixios addresses are absent until their local derivation settles.
  const address = wallet?.addresses[$('chain').value];
  if (!address) { message('Address not available yet.'); return; }
  try { await navigator.clipboard.writeText(address); message('Address copied.'); }
  catch { message('Copy unavailable. Select and copy the address above.'); }
};
// Custom HTTPS endpoint is offered for every network except TRON, which keeps
// its single restricted provider (checked again below in save-rpc's onclick).
// #rpc-endpoint always mirrors the currently resolved URL — hidden and synced
// to the picked option's url, or shown empty for the user to type into — so
// save-rpc's existing endpointUrl($('rpc-endpoint').value) read needs no change.
const CUSTOM_RPC = 'custom';
function setRpcCustomVisible(visible) { $('rpc-endpoint-label').hidden = !visible; $('rpc-endpoint').hidden = !visible; }
function setRpcNote(note) { $('rpc-choice-note').hidden = !note; $('rpc-choice-note').textContent = note || ''; }
function populateRpcChoice(chain, c) {
  const options = c.rpcOptions;
  $('rpc-choice').replaceChildren(...options.map((option, index) => new Option(option.label, String(index))));
  if (chain !== 'tron') $('rpc-choice').add(new Option('Custom HTTPS endpoint…', CUSTOM_RPC));
  const current = endpoints[chain];
  const matchIndex = options.findIndex(option => endpointUrl(option.url) === endpointUrl(current));
  if (matchIndex >= 0) {
    $('rpc-choice').value = String(matchIndex); $('rpc-endpoint').value = options[matchIndex].url;
    setRpcCustomVisible(false); setRpcNote(options[matchIndex].note);
  } else {
    $('rpc-choice').value = CUSTOM_RPC; $('rpc-endpoint').value = current;
    setRpcCustomVisible(true); setRpcNote(undefined);
  }
}
$('rpc-choice').onchange = () => {
  const chain = $('chain').value, c = networkFor(chain), value = $('rpc-choice').value;
  if (!rpcChoiceOffered(c)) return;
  if (value === CUSTOM_RPC) { setRpcCustomVisible(true); $('rpc-endpoint').value = ''; $('rpc-endpoint').focus(); setRpcNote(undefined); return; }
  const option = c.rpcOptions[Number(value)];
  setRpcCustomVisible(false); $('rpc-endpoint').value = option.url; setRpcNote(option.note);
};
$('save-rpc').onclick = () => { if (!rpcChoiceOffered(networkFor($('chain').value))) return; try { const chain = $('chain').value, endpoint = endpointUrl($('rpc-endpoint').value); if (chain === 'tron' && endpoint !== endpointUrl(CHAINS.tron.endpoint)) throw new Error('TRON requires the mainnet provider.'); endpoints[chain] = endpoint; revision++; closeReview(); stopTracking(); for (const row of visibleActivity()) row.endpoint = endpoints[$('chain').value]; trackActivity(); portfolio.changeEndpoint(chain, endpoint); message('RPC updated for this tab.'); } catch (error) { message(error.message, { error: true }); } };
$('send-form').onsubmit = async event => {
  event.preventDefault(); if (busy) return;
  // Belt-and-suspenders: the send fields are hidden/disabled for a receive-only
  // network already, and the dispatcher independently rejects unsupported
  // networks and Algorand testnet, so this can only be
  // reached by a script bypassing the UI, not a real user. The message is the
  // network's own note (Cellframe: index.html's default text).
  const selected = networkFor($('chain').value);
  if (selected?.receiveOnly) { message(selected.sendNote || DEFAULT_SEND_DISABLED_NOTE); return; }
  if (['algorand', 'soqucoin', 'splendor', 'asentum', 'ckb'].includes($('chain').value) && !activitySession) { message('Save this wallet encrypted before sending on this network, so an uncertain submission survives reload.'); return; }
  if ($('chain').value === 'ixios' && !activitySession) { message('Save this wallet encrypted before sending on this network, so an uncertain submission survives reload.'); return; }
  if (['ethereum', 'bsc', 'algorand', 'soqucoin', 'splendor', 'asentum', 'ckb'].includes($('chain').value)) {
    const address = wallet.addresses[$('chain').value];
    const blocking = history.find(row => row.chain === $('chain').value && row.address === address && !terminal(row.status));
    if (blocking) { message(`A previous send on this network has no final result yet (tx ${blocking.hash}). Wait for it to resolve in Activity.`); return; }
  }
  if ($('chain').value === 'ixios') {
    const blocking = history.find(row => row.chain === 'ixios' && row.address === wallet.addresses.ixios && ixiosOnSelection(row) && !terminal(row.status));
    if (blocking) { message(`A previous send on this network has no final result yet (tx ${blocking.hash}). Wait for it to resolve in Activity.`); return; }
  }
  // An unavailable selected asset is never prepared (retry included); the
  // selection is never replaced by NODUS on the user's behalf.
  if (selectedAssetUnavailable()) { applyAssetGate(); return; }
  busy = true; const current = revision, restore = showPreparing($('review-button'), { enabled: () => !selectedAssetUnavailable() });
  message('Preparing transfer and network fee…');
  try {
    const chain = $('chain').value;
    // NODUS: coins of this wallet's unresolved NODUS sends are not offered to
    // the builder (G7; src/adapters/nodus.js lockedInputs).
    const nodusLocked = chain === NODUS_ASSET.chain ? adapters.nodus.lockedInputs(nodusLockRows(wallet.addresses.nodus)) : undefined;
    // NODUS: the asset travels as its token id (the option's value), required
    // by prepareTransfer — never defaulted to native on the way.
    const asset = chain === NODUS_ASSET.chain ? { chain, tokenId: $('asset').value } : undefined;
    // Ixios: the wallet guard the review and signing modules call before and after every step (the extension's current(s)):
    // same page state, same unlocked wallet object, Ixios and the chosen network still selected, same account.
    const ixiosSource = wallet, ixiosNetworkId = ixiosSelection, ixiosAddress = wallet?.addresses?.ixios;
    const ixiosCurrent = () => { if (current !== revision || ixiosSource !== wallet || ixiosSource.locked || $('chain').value !== 'ixios' || ixiosSelection !== ixiosNetworkId || ixiosSource.addresses.ixios !== ixiosAddress) throw new Error('Ixios account, wallet or network changed.'); };
    const transfer = await prepareTransfer({ wallet, chain, symbol: $('asset').value, asset, to: $('recipient').value, amount: $('amount').value, endpoint: endpoints[chain], nodusLocked, networkId: isPqChain(chain) ? pqSelections[chain] : chain === 'ixios' ? ixiosSelection : undefined, ...(chain === 'asentum' ? { maxFeePerGas: $('asentum-max-fee').value } : {}),
      ...(chain === 'ckb' ? { ckbUnresolved: () => history.some(row => row.chain === 'ckb' && row.address === wallet?.addresses?.ckb && !terminal(row.status)) } : {}),
      ...(chain === 'ixios' ? { maxGasPrice: $('ixios-max-gas-price').value, ixiosCurrent, ixiosUnresolved: () => history.some(row => row.chain === 'ixios' && row.address === ixiosAddress && row.networkId === ixiosNetworkId && !terminal(row.status)) } : {}) });
    if (current !== revision || !wallet) { transfer.cancel(); return; }
    let entries;
    if (transfer.review) {
      // NODUS: every value was decoded from the signed envelope (G1), not the form.
      entries = [...transfer.review, ['Review expires', new Date(transfer.expiresAt).toLocaleTimeString()]];
    } else {
      const isEvm = transfer.chain === 'ethereum' || transfer.chain === 'bsc';
      const details = { Network: `${CHAINS[transfer.chain].name} mainnet`, From: transfer.from };
      // HF-4 send to a chain name (src/wallet.js): the name, where the
      // address came from and the owner's Nodus ID, then the address itself.
      if (transfer.named) Object.assign(details, Object.fromEntries(adapters.nodus.nameReviewRows(transfer.named, { via: 'the address published in the owner’s signed profile' })));
      details.To = isEvm ? getAddress(transfer.to) : transfer.to;
      if (transfer.named) details[adapters.nodus.NAME_CHECK_ROW[0]] = adapters.nodus.NAME_CHECK_ROW[1];
      else if (isEvm && /^0x[0-9a-f]{40}$/.test(transfer.to)) details['Address check'] = 'No checksum in what you typed — compare the form above with your source character by character.';
      Object.assign(details, { Asset: transfer.symbol, Amount: transfer.amount, 'Network fee': transfer.fee });
      if (isEvm) details['Transaction number (nonce)'] = transfer.nonce;
      details['Review expires'] = new Date(transfer.expiresAt).toLocaleTimeString();
      entries = Object.entries(details);
    }
    showReview(transfer, entries, 'Review transfer'); message('Review every transfer detail before confirming.');
  } catch (error) { if (current === revision) message(error.message, { category: 'send', error: true }); }
  finally { busy = false; restore(); syncNodusPins(); }
};
$('cancel-send').onclick = closeReview;
$('review-dialog').addEventListener('cancel', event => { if (busy) event.preventDefault(); else closeReview(); });
$('confirm-send').onclick = async () => {
  if (!pending || busy) return;
  // Case 5 of the node list (no starting block, sending waits): a review of a NODUS payment that is open when it begins
  // is not confirmed; it says why
  if (nodusSpends(pending) && nodeList && sendingWaits(nodeList.status())) { $('review-error').textContent = NODE_TEXTS.noStartingBlock; return; }
  busy = true; const transfer = pending, current = revision; pending = undefined; let record, submissionProof;
  // The action's name in the status line, now and once its record resolves
  // (followSubmission); the ID label is null where an explorer link is shown.
  const what = transfer.kind === 'delegate' ? 'Delegation' : transfer.kind === 'undelegate' ? 'Undelegation' : transfer.kind === 'stake' ? 'Witness bond'
    : transfer.kind === 'name' ? `Registration of the chain name "${transfer.name}"` : transfer.kind === 'claim' ? 'Claim' : 'Transfer';
  const idLabel = transfer.kind === 'claim' ? 'Claim ID' : transfer.kind ? 'Transaction ID' : CHAINS[transfer.chain] ? null : 'Transfer ID';
  const follow = () => { if (record) { submissionFollow = { record, what, idLabel, link: !idLabel, shown: null }; followSubmission(); } };
  $('confirm-send').disabled = true; $('cancel-send').disabled = true; $('review-error').textContent = 'Signing locally and broadcasting…';
  let sentWire;
  try {
    const hash = await transfer.confirm(async details => {
      sentWire = typeof details?.wire === 'string' ? details.wire : undefined;
      record = recordActivity(transfer, details);
      if (!transfer.isResubmission && (['soqucoin', 'splendor', 'asentum', 'ckb'].includes(transfer.chain) || transfer.chain === 'ixios')) {
        const session = activitySession, source = wallet;
        if (!session || !source || source.locked) throw new Error('Save and unlock the wallet before sending.');
        submissionProof = await createSubmissionProof({ id: session.id, row: record, key: session.key });
        if (current !== revision || session !== activitySession || source !== wallet || source.locked) throw new Error('Wallet changed before submission.');
      }
      const previous = transfer.isResubmission ? history.findIndex(row => row.chain === transfer.chain && row.hash === record.hash) : -1;
      if (previous >= 0) history.splice(previous, 1, record); else history.push(record);
      if (current === revision) renderActivity(false);
      // The signed hash must be durable before the first network submission.
      await persistActivity({ required: true, ...((['soqucoin', 'splendor', 'asentum', 'ckb'].includes(transfer.chain) || transfer.chain === 'ixios') && transfer.isResubmission ? { expectedPreviousSubmissionId: transfer.previousSubmissionId, expectedPreviousChain: transfer.chain, expectedPreviousHash: transfer.hash } : {}) });
      // The CKB and Ixios controllers and recovery modules require the fresh durable attempt identity on an initial send too.
      if ((['splendor', 'asentum'].includes(transfer.chain) && transfer.isResubmission) || transfer.chain === 'ckb' || transfer.chain === 'ixios') return { submissionId: record.submissionId };
    });
    if (record) { record.note = 'Broadcast submitted; awaiting confirmation.'; if (current === revision) trackActivity(); }
    // A plain NODUS transfer the network accepted: Nodus Connect's Messages
    // may post its payment card in the chat it was started from (web
    // 0.1.90, src/connect/ui/messages.js walletExtension.nodusSent).
    // A token send does NOT raise it in v1 (design 2026-10-22-connect-native-
    // tokens-design.md §6 item 8): the card states a NODUS amount.
    if (!transfer.kind && transfer.chain === NODUS_ASSET.chain && transfer.tokenId === NODUS_TOKEN_ID && sentWire) raise('nodusSent', { to: transfer.to, amount: transfer.amount, wire: sentWire, intentId: hash });
    closeReview();
    // A submitted claim withdraws the offer while its record is unresolved.
    if (transfer.kind === 'claim') void refreshClaim();
    if (STAKE_KINDS.includes(transfer.kind)) closeStakeRow();
    if (current !== revision) return;
    // A staking row and its amount fields were closed by closeStakeRow above.
    if (transfer.kind === 'name') { $('name-input').value = ''; clearNameQuote(); }
    else if (!STAKE_KINDS.includes(transfer.kind)) { $('recipient').value = ''; $('amount').value = ''; if (transfer.chain === 'ixios') $('ixios-max-gas-price').value = ''; }
    // A plain transfer: offer to save its recipient (a chain name it was
    // sent to is the suggested name).
    if (!transfer.kind) offerSaveRecipient(transfer.chain, transfer.to, transfer.named?.name || transfer.recipientName);
    if (transfer.kind) {
      message(`${what} submitted; confirmation is pending. ${idLabel} ${hash}. Its status is tracked in Activity.`, { category: logCategoryFor(transfer.kind) });
      if (record) txNotice.show(what, record);
    } else {
      message('Broadcast submitted; confirmation is pending. ', { category: 'send' });
      if (CHAINS[transfer.chain]) $('wallet-status').append(explorerLink(transfer.chain, hash));
      else $('wallet-status').append(`Transfer ID ${hash}. Its status is tracked in Activity.`);
    }
    follow();
  } catch (error) {
    if (submissionProof && ((transfer.chain === 'soqucoin' && error.soquNotSubmitted === true) || (transfer.chain === 'splendor' && error.splendorNotSubmitted === true) || (transfer.chain === 'asentum' && error.asentumNotSubmitted === true) || (transfer.chain === 'ckb' && !transfer.isResubmission && error.ckbNotExposed === true) || (transfer.chain === 'ixios' && !transfer.isResubmission && error.ixiosNotExposed === true))) {
      // This capability contains ciphertext only. No key is consulted after
      // lock, and the separate attempt-bound journal cannot overwrite a vault.
      try { await commitSubmissionProof(submissionProofStorage, submissionProof); }
      catch { error.message += ' Cancellation could not be saved; the pending reservation remains locked.'; }
    }
    // The node answered "busy" (web 0.1.124, src/nodus/resubmit.js): nothing
    // was forwarded. The record keeps the signed bytes and stays pending;
    // "Try again" sends exactly those bytes (its coins are held for them).
    if (record && keepBusyEnvelope(record, error)) {
      if (current === revision) trackActivity();
      closeReview();
      if (STAKE_KINDS.includes(transfer.kind)) closeStakeRow();
      if (current === revision) { showBusyReady(record); follow(); }
      return;
    }
    if (record) {
      if ((transfer.chain === 'algorand' && error.algorandNotSubmitted === true) || (transfer.chain === 'soqucoin' && error.soquNotSubmitted === true) || (transfer.chain === 'splendor' && error.splendorNotSubmitted === true) || (transfer.chain === 'asentum' && error.asentumNotSubmitted === true) || (transfer.chain === 'ckb' && !transfer.isResubmission && error.ckbNotExposed === true) || (transfer.chain === 'ixios' && !transfer.isResubmission && error.ixiosNotExposed === true)) {
        record.status = 'failed'; record.notSubmitted = true;
        record.note = 'Cancelled before network submission. Nothing was broadcast.';
        await persistActivity().catch(() => { record.status='unknown'; delete record.notSubmitted; record.note='Another activity attempt may exist; check Activity before sending.'; });
      } else { record.status = 'unknown'; record.note = 'Broadcast outcome uncertain. Tracking the signed transaction; do not resend automatically.'; }
      if (current === revision) trackActivity();
    }
    closeReview();
    if (transfer.kind === 'claim') void refreshClaim();
    // Something may have reached the network (a record exists): close the
    // row as after a submission. Nothing was broadcast otherwise: the row
    // and its amount stay for another try.
    if (STAKE_KINDS.includes(transfer.kind)) { if (record) closeStakeRow(); else void refreshStaking(); }
    const uncertain = transfer.kind === 'claim'
      ? 'The outcome is tracked in Activity. An allocation is never paid out twice.'
      : transfer.chain === NODUS_ASSET.chain
      ? 'The outcome is tracked in Activity; its coins stay held until it is included or its expiry block passes.'
      : 'A broadcast failure can have an uncertain outcome. Check your address on the chain explorer before creating another transfer.';
    if (current === revision) { message(record ? `${error.message} ${uncertain}` : error.message, { category: logCategoryFor(transfer.kind), error: true }); follow(); }
  } finally { busy = false; $('cancel-send').disabled = false; }
};
// ── "Try again" after a busy answer (web 0.1.124, src/nodus/resubmit.js) ──
// Offered on the Activity row (renderActivity) and on the status line, for a
// NODUS record that keeps its signed bytes: a transfer from the Send review,
// a delegation / undelegation / witness bond (Earn) or a chain-name
// registration — the transactions the confirm-send handler above submits.
// The action's name as the confirm-send handler words it.
const rowAction = row => (row.kind === 'delegate' ? 'Delegation' : row.kind === 'undelegate' ? 'Undelegation' : row.kind === 'stake' ? 'Witness bond'
  : row.kind === 'name' ? `Registration of the chain name "${row.name}"` : 'Transfer');
async function reviewAsentumRecovery(row) {
  if(busy||!wallet||wallet.locked||$('chain').value!=='asentum'||!capabilitiesFor('asentum').send||pqSelections.asentum!=='testnet'||!activitySession||row.address!==wallet.addresses.asentum)return;
  const current=revision,source=wallet;busy=true;const guard=()=>{if(current!==revision||source!==wallet||source.locked||$('chain').value!=='asentum'||pqSelections.asentum!=='testnet')throw new Error('Wallet or network changed.');};
  try{const prepared=await prepareAsentumExactRecovery(row,{assertCurrent:guard});guard();const snapshot={networkId:row.networkId,from:row.address,to:row.to,amount:row.amountAtoms,nonce:row.nonce,gasLimit:row.gasLimit,maxFeePerGas:row.maxFeePerGas,hash:row.hash,signedPayload:{...row.signedPayload}};
    const transfer={...prepared,chain:'asentum',symbol:'ASE',amount:formatUnits(BigInt(row.amountAtoms),18),endpoint:'https://testnet.asentum.com',isResubmission:true,previousSubmissionId:row.submissionId,confirm:onBroadcast=>prepared.confirm(async()=>onBroadcast(snapshot))};
    showReview(transfer,[['Network','Asentum testnet'],['From',prepared.from],['To',prepared.to],['Amount',`${transfer.amount} ASE`],['Maximum fee',`${formatUnits(BigInt(prepared.maximumFee),18)} ASE`],['Transaction ID',prepared.hash],['Recovery',prepared.notice],['Review expires',new Date(prepared.expiresAt).toLocaleTimeString()]],'Review same-transaction recovery');
  }catch(error){if(current===revision)message(error.message,{category:'send',error:true});}finally{busy=false;}
}
async function reviewSplendorRecovery(row) {
  if (busy || !wallet || wallet.locked || $('chain').value !== 'splendor' || !capabilitiesFor('splendor').send || pqSelections.splendor !== 'mainnet' || !activitySession || row.address !== wallet.addresses.splendor) return;
  const current=revision, source=wallet; busy=true;
  const guard=()=>{if(current!==revision || source!==wallet || source.locked || $('chain').value!=='splendor' || pqSelections.splendor!=='mainnet')throw new Error('Wallet or network changed.');};
  try {
    const prepared=await prepareSplendorExactRecovery(row,{assertCurrent:guard});guard();
    const snapshot={networkId:row.networkId,from:row.address,to:row.to,amount:row.amountAtoms,fee:row.feeAtoms,nonce:row.nonce,timestamp:row.timestamp,hash:row.hash,signedPayload:{...row.signedPayload}};
    const transfer={...prepared,chain:'splendor',symbol:'SPLD',amount:formatUnits(BigInt(row.amountAtoms),18),endpoint:'https://quantum-rpc.splendor.org',isResubmission:true,previousSubmissionId:row.submissionId,
      confirm:onBroadcast=>prepared.confirm(async()=>onBroadcast(snapshot))};
    showReview(transfer,[['Network','Splendor mainnet'],['From',prepared.from],['To',prepared.to],['Amount',`${transfer.amount} SPLD`],['Fee',`${formatUnits(BigInt(prepared.feeAtoms),18)} SPLD`],['Transaction ID',prepared.hash],['Recovery',prepared.notice],['Review expires',new Date(prepared.expiresAt).toLocaleTimeString()]],'Review same-transaction recovery');
  } catch(error) { if(current===revision) message(error.message,{category:'send',error:true}); } finally {busy=false;}
}
// CKB recovery review: the extension's prepareResubmit (extension/src/background/ckb.js:32-35)
// in the page. The guard also tests the account (the extension's current(s)), and the transfer is
// marked isResubmission so a failed replay stays unresolved with its signed bytes and hold.
async function reviewCkbRecovery(row) {
  if (busy || !wallet || wallet.locked || $('chain').value !== 'ckb' || !capabilitiesFor('ckb').send || pqSelections.ckb !== 'mainnet' || !activitySession || row.address !== wallet.addresses.ckb) return;
  const current=revision, source=wallet; busy=true;
  const guard=()=>{if(current!==revision || source!==wallet || source.locked || $('chain').value!=='ckb' || pqSelections.ckb!=='mainnet' || row.address!==source.addresses.ckb)throw new Error('Wallet or network changed.');};
  try {
    const prepared=await prepareCkbExactRecovery(row,{assertCurrent:guard});guard();
    const transfer=ckbRecoveryTransfer(prepared,row);
    showReview(transfer,[...transfer.review,['Review expires',new Date(prepared.expiresAt).toLocaleTimeString()]],'Review same-transaction recovery');
  } catch(error) { if(current===revision) message(error.message,{category:'send',error:true}); } finally {busy=false;}
}
// Ixios recovery review: the extension's prepareResubmit (extension/src/background/ixios.js) in the page. The guard tests the
// account and the row's own network (the extension's current(s)); the transfer is marked isResubmission so a failed replay stays
// unresolved with its signed bytes and hold (design D5).
async function reviewIxiosRecovery(row) {
  if (busy || !wallet || wallet.locked || $('chain').value !== 'ixios' || !capabilitiesFor('ixios').send || ixiosSelection !== row.networkId || !activitySession || row.address !== wallet.addresses.ixios) return;
  const current=revision, source=wallet; busy=true;
  const guard=()=>{if(current!==revision || source!==wallet || source.locked || $('chain').value!=='ixios' || ixiosSelection!==row.networkId || row.address!==source.addresses.ixios)throw new Error('Wallet or network changed.');};
  try {
    if (history.some(other => other !== row && other.chain === 'ixios' && other.address === row.address && other.networkId === row.networkId && !terminal(other.status))) throw new Error('Choose one unresolved Ixios submission.');
    const prepared=await prepareIxiosExactRecovery(row,{assertCurrent:guard});guard();
    const transfer=ixiosRecoveryTransfer(prepared,row);
    showReview(transfer,[...transfer.review,['Review expires',new Date(prepared.expiresAt).toLocaleTimeString()]],'Review same-transaction recovery');
  } catch(error) { if(current===revision) message(error.message,{category:'send',error:true}); } finally {busy=false;}
}
async function reviewSoquRecovery(row) {
  if (busy || !wallet || wallet.locked || $('chain').value !== 'soqucoin' || !capabilitiesFor('soqucoin').send || !activitySession) return;
  const current = revision, source = wallet; busy = true;
  try {
    if(typeof row.submissionId!=='string'||!/^[0-9a-f]{32}$/.test(row.submissionId))throw new Error('This older SOQ activity cannot safely identify a recovery attempt. Check the transaction status.');
    const prepared = await prepareSoquResubmission({ wallet: source, row });
    if (current !== revision || source !== wallet || source.locked) { prepared.cancel(); return; }
    const transfer = { ...prepared, chain: 'soqucoin', symbol: 'SOQ', endpoint: 'https://mainnet-rpc.soqu.org', previousSubmissionId: row.submissionId };
    const review = [['Network', 'Soqucoin mainnet'], ['From', prepared.from], ['To', prepared.to], ['Amount', `${prepared.amount} SOQ`],
      ['Transaction ID', prepared.hash], ['Recovery', 'Resubmit the exact previously signed transaction. No new signing. Its previous outcome is still uncertain.'],
      ['Review expires', new Date(prepared.expiresAt).toLocaleTimeString()]];
    showReview(transfer, review, 'Review same-transaction recovery');
  } catch (error) { if (current === revision) message(error.message, { category: 'send', error: true }); }
  finally { busy = false; }
}
function tryAgainButton(row) {
  const button = document.createElement('button'); button.type = 'button'; button.className = 'secondary small';
  button.textContent = row._resubmitting ? 'Sending…' : 'Try again';
  button.disabled = !!row._resubmitting;
  button.onclick = () => void resubmitRow(row);
  return button;
}
function showBusyReady(row) {
  message(busyReadyText(row.kind), { category: logCategoryFor(row.kind) });
  $('wallet-status').append(' ', tryAgainButton(row));
}
async function resubmitRow(row) {
  if (busy || !wallet || !canResubmit(row) || row.address !== wallet.addresses.nodus) return;
  const client = nodusClient, current = revision;
  if (!client || client.state !== 'ready') {
    message(`Not connected to the Nodus network right now. Your ${row.kind ? 'transaction' : 'payment'} is still ready; press Try again once the connection is back.`, { category: logCategoryFor(row.kind), error: true });
    return;
  }
  busy = true; row._resubmitting = true; renderActivity(false);
  let result;
  // the module sends the bytes it kept when the user confirmed; only the intent id crosses (plan 6.4 point 5)
  try { result = await resubmitKept(row, intentId => client.resend({ intentId, session: 0 })); }
  finally { busy = false; delete row._resubmitting; }
  // The row's new state is shown and saved while its wallet is open (the
  // tracker, already following every unresolved row, keeps checking it).
  if (!wallet || row.address !== wallet.addresses.nodus) return;
  renderActivity();
  if (current !== revision) return;
  const what = rowAction(row), idLabel = row.kind ? 'Transaction ID' : 'Transfer ID';
  if (result.outcome === 'busy') { showBusyReady(row); return; }
  if (result.outcome === 'sent') {
    // A plain NODUS transfer the network accepted: Nodus Connect's Messages
    // may post its payment card (as the confirm-send handler does).
    // (a token row — it has a tokenId — raises nothing, as at Confirm above)
    if (!row.kind && row.tokenId === undefined && typeof row.wire === 'string') raise('nodusSent', { to: row.to, amount: row.amount, wire: row.wire, intentId: row.hash });
    if (STAKE_KINDS.includes(row.kind)) closeStakeRow();
    message(`${what} submitted; confirmation is pending. ${idLabel} ${row.hash}. Its status is tracked in Activity.`, { category: logCategoryFor(row.kind) });
    if (row.kind) txNotice.show(what, row);
  } else if (result.outcome === 'refused') {
    const why = result.error?.message || `The Nodus network did not accept this ${row.kind ? 'transaction' : 'transfer'}.${result.message ? ` ${result.message}` : ''}`;
    message(`${why} The outcome is tracked in Activity; its coins stay held until it is included or its expiry block passes.`, { category: logCategoryFor(row.kind), error: true });
  } else return;
  submissionFollow = { record: row, what, idLabel, link: false, shown: null }; followSubmission();
}
function updateVaultUI() {
  // A save, delete, unlock or lock never leaves words shown under the other mode.
  clearReveal();
  try {
    const saved = localStorage.getItem(VAULT_KEY);
    const authenticated = !!saved && activitySession?.vault === saved;
    reveal.setPasswordRequired(authenticated);
    $('vault-password-controls').hidden = !!saved && !authenticated;
    $('vault-current-password').hidden = !authenticated;
    $('vault-password-label').textContent = authenticated ? 'New password (at least 16 characters)' : 'Password (at least 16 characters)';
    $('vault-confirm-label').textContent = authenticated ? 'Confirm new password' : 'Confirm password';
    $('vault-save').hidden = !!saved;
    $('vault-change').hidden = !authenticated;
    $('vault-storage-title').textContent = authenticated ? 'Change saved password' : saved ? 'Unlock saved wallet to change password' : 'Save wallet on this device (optional)';
    $('vault-save-explain').textContent = authenticated
      ? 'This wallet is already saved in this browser. To change its local password, enter your current password and your new password twice, tick the box, then press Change saved password. Your recovery words and wallet addresses stay the same.'
      : saved ? (wallet
        ? 'A wallet is already saved on this device. Lock this temporary session, then unlock the saved wallet with its current password before changing it.'
        : 'Unlock the saved wallet above with its current password before changing it.')
      : 'Saving keeps this wallet in this browser on this device, locked with a password you choose. Next time you open this page here, you unlock it with that password. Without saving, you type your 24 recovery words every time. To save: choose a password below, enter it again to confirm, tick the box, then press Save current wallet. A message under the button tells you when it is saved.';
    $('vault-storage-summary').textContent = authenticated
      ? 'Your recovery words and saved activity stay encrypted in this browser profile on this device. This is not a cloud backup. The wallet does not store your password or upload your recovery words.'
      : 'This saves an encrypted copy of your 24 recovery words in this browser profile on this device. It is not a cloud backup. The wallet does not store your password or upload your recovery words.';
    $('unlock-form').hidden = !!wallet || !saved;
    $('wallet-storage-state').textContent = authenticated
      ? 'Encrypted copy saved in this browser.'
      : saved ? 'Temporary session · the saved copy has not been unlocked here.' : 'Temporary session · this wallet has not been saved on this device. To keep it here, open “Save wallet on this device” below.';
  }
  catch {
    reveal.setPasswordRequired(false);
    $('vault-password-controls').hidden = true;
    $('vault-current-password').hidden = true;
    $('vault-save').hidden = true; $('vault-change').hidden = true;
    $('vault-storage-title').textContent = 'Device storage unavailable';
    $('vault-save-explain').textContent = 'Device storage is unavailable. This wallet can only be used temporarily in this tab.';
    $('vault-status').textContent = 'Device storage is unavailable. Use a temporary wallet in this tab.';
    $('wallet-storage-state').textContent = 'Device storage is unavailable.';
  }
}
function focusOpenWallet(kept = {}) {
  updateVaultUI(); renderAddressBook();
  resetAssetView();
  // Every opening (restore, create, unlock) starts each network on its listed
  // default — mainnet where one exists (operator 2026-11-03: "hersey varsa
  // yeniden acista mainnet"), as the extension does after unlock.
  for (const chain of Object.keys(PQ_NETWORKS)) {
    const id = PQ_NETWORKS[chain].defaultNetwork;
    if (pqSelections[chain] === id) continue;
    if (historyJob?.chain === chain) { historyJob.controller.abort(); historyJob = null; }
    delete historyNote[chain];   // the kept page stays: it is saved with a saved wallet, and historyFor shows it only on its own network
    pqSelections[chain] = id; syncPqAddress(chain);
  }
  // Ixios starts on mainnet on every opening as well.
  selectIxiosNetwork('mainnet');
  portfolio.open(wallet.addresses, endpoints, { kept });
  $('wallet-title').focus({ preventScroll: true });
  document.querySelector('.wallet-card').scrollIntoView({ block: 'start' });
  // A page named in the URL (a reload on it, or a link) opens now, or once
  // its panel becomes available (wallet pages).
  routeFromHash();
}
updateVaultUI();
$('unlock-form').onsubmit = async event => {
  if (expireIdle()) { event.preventDefault(); return; }
  event.preventDefault(); const operation = ++vaultOperation; let claimed = false;
  const password = $('unlock-password').value; $('unlock-password').value = ''; $('unlock-wallet').disabled = true; $('session-conflict').hidden = true;
  try {
    const text = localStorage.getItem(VAULT_KEY); if (!text) throw new Error('No saved wallet on this device.');
    // The other site (src/site-lock.js) must not have a wallet open.
    const otherSite = siteLock.otherOpen();
    if (otherSite) throw new Error(otherSite);
    // The password is not even tried until this tab holds the single-tab session lock.
    claimed = true; const session = await claimSession();
    if (operation !== vaultOperation) return;
    if (!session) { refuseOpen('unlock'); return; }
    if (session !== sessionRelease) return;
    const saved = await decryptVault(text, password);
    if (operation !== vaultOperation || session !== sessionRelease || text !== localStorage.getItem(VAULT_KEY)) return;
    const restored = deriveWallet(saved.phrase); let key, balancesKey, historyKey, addressBookKey, identityKey, rows = [], kept = {}, keptHistory = {}, keptBook = [], keptIdentity = { addresses: {} }, bookProblem = '', problem = '';
    try {
      key = await activityKeyFor(saved.phrase, saved.id);
      balancesKey = await balancesKeyFor(saved.phrase, saved.id);
      historyKey = await historyKeyFor(saved.phrase, saved.id);
      addressBookKey = await addressBookKeyFor(saved.phrase, saved.id);
      identityKey = await identityKeyFor(saved.phrase, saved.id);
      // A kept identity that does not authenticate is simply not shown (0.1.97).
      try { keptIdentity = await parseIdentity(localStorage.getItem(IDENTITY_KEY), saved.id, identityKey); }
      catch { keptIdentity = { addresses: {} }; }
      // A saved address book that does not authenticate or check out is not
      // shown; the next saved address replaces it (said in the panel).
      try { keptBook = await parseAddressBook(localStorage.getItem(ADDRESS_BOOK_KEY), saved.id, addressBookKey, ADDRESS_CHECKS); }
      catch { keptBook = []; bookProblem = 'The address book saved on this device could not be read. Saving an address replaces it.'; }
      // Saved history that does not authenticate is simply not shown.
      try { keptHistory = await parseHistory(localStorage.getItem(HISTORY_KEY), saved.id, historyKey); }
      catch { keptHistory = {}; }
      try {
        rows = await parseActivity(localStorage.getItem(ACTIVITY_KEY), saved.id, restored.addresses, key);
        rows = await recoverSubmissionProofs({ storage: submissionProofStorage, id: saved.id, rows, key, addresses: restored.addresses });
      }
      catch (error) { problem = error.message; }
      // Saved balances that do not authenticate are simply not shown.
      try { kept = await parseBalances(localStorage.getItem(BALANCES_KEY), saved.id, balancesKey); }
      catch { kept = {}; }
      if (operation !== vaultOperation || session !== sessionRelease || text !== localStorage.getItem(VAULT_KEY)) { disposeWallet(restored); return; }
    } catch (error) { disposeWallet(restored); throw error; }
    disposeWallet(wallet); wallet = restored; activitySession = { id: saved.id, key, balancesKey, historyKey, addressBookKey, identityKey, vault: text }; activityBlocked = !!problem;
    ownIdentity = keptIdentity;
    keptPeerNames.clear(); for (const [peer, name] of Object.entries(keptIdentity.peers || {})) keptPeerNames.set(peer, name);
    // NODUS keeps a page (shown at once, nodusHistoryFor checks the address); every other network keeps rows.
    nodusHistory = nodusSaved = keptHistory[NODUS_ASSET.chain] ?? null; delete keptHistory[NODUS_ASSET.chain];
    // the proven coins of this wallet (plan 9.3): read back into the book, or none when the list was left out or unreadable
    coinBook.clear();
    if (keptHistory[NODUS_COINS_KEY] && (!wallet.addresses.nodus || keptHistory[NODUS_COINS_KEY].address === wallet.addresses.nodus)) { try { fromSavedCoins(keptHistory[NODUS_COINS_KEY].coins, coinBook); } catch { coinBook.clear(); } }
    delete keptHistory[NODUS_COINS_KEY];
    historyByChain = keptHistory;
    addressBook = keptBook; addressBookNote = bookProblem; addressBookUnreadable = !!bookProblem;
    walletFresh = false; siteLock.start();
    history.length = 0; history.push(...rows);
    releasedQuarantine.clear(); quarantineReadAt = QUARANTINE_NEVER_READ; quarantinedRows = quarantineLocks(rows.quarantined ?? []);
    const aside = quarantinedRows.length;
    $('discard-activity').hidden = !problem && !aside;
    $('vault-status').textContent = problem || (aside ? `Saved activity authenticated. ${aside} saved ${aside === 1 ? 'record' : 'records'} could not be read and ${aside === 1 ? 'is' : 'are'} not shown; the coins ${aside === 1 ? 'it' : 'they'} used stay held. Check the explorer; discarding the unreadable history frees them.` : 'Saved activity authenticated.');
    $('welcome').hidden = true; $('phrase-form').hidden = true; $('wallet-open').hidden = false; updateVaultUI(); selectChain(); activity(); message('Saved wallet unlocked locally.'); focusOpenWallet(kept);
    showKeptIdentity(keptIdentity);      // at once, while the addresses are derived again (0.1.97)
    deriveOwnAddresses();
  } catch (error) { if (operation === vaultOperation) $('vault-status').textContent = error.message; }
  finally { $('unlock-wallet').disabled = false; if (claimed) unclaimSession(); }
};
$('session-takeover').onclick = async () => {
  const operation = ++vaultOperation, flow = sessionConflictFlow;
  $('session-conflict').hidden = true;
  try {
    // The other site (src/site-lock.js) must not have a wallet open.
    const otherSite = siteLock.otherOpen();
    if (otherSite) throw new Error(otherSite);
    // The other tab's hold is aborted and that tab locks itself. Nothing entered
    // before the refusal was kept, so the wallet is reopened here from scratch.
    const session = await requestSession({ steal: true });
    if (operation !== vaultOperation || session !== sessionRelease) { if (!sessionClaims && !wallet && session === sessionRelease) releaseSession(); return; }
    if (flow === 'unlock' && !$('unlock-form').hidden) {
      activity(); $('unlock-password').focus();
      message('This tab now has the wallet. Enter your local password again to open it here.');
    } else {
      phraseForm(false);
      message('This tab now has the wallet. Enter your recovery phrase again to open it here.');
    }
  } catch (error) { if (operation === vaultOperation) message(error.message, { error: true }); }
};
// The outcome of saving (or of changing the password) is written in two
// places: #vault-status at the top of the wallet, and #vault-save-status
// right under the save buttons — where the person pressed (a tester saved
// and saw nothing: #vault-status is far above the button on the wallet
// page and, in Nodus Connect, sits on the start screen that is hidden
// while the wallet is open).
function saveResult(text, ok = false) {
  $('vault-status').textContent = text;
  $('vault-save-status').textContent = text;
  $('vault-save-status').classList.toggle('vault-save-ok', ok);
}
async function saveVault(change) {
  if (!wallet || wallet.locked) return;
  if (!$('vault-risk-confirm').checked) {
    saveResult('Not saved yet: before saving, read and accept the risks of storing an encrypted wallet on this device — tick the box just above the button, then press it again.');
    $('vault-risk-confirm').reportValidity();
    return;
  }
  if (!$('vault-confirm-password').value || $('vault-password').value !== $('vault-confirm-password').value) {
    saveResult('Not saved: the passwords do not match. Re-enter your chosen password in the confirmation field.');
    $('vault-confirm-password').focus();
    return;
  }
  const source = wallet, operation = ++vaultOperation;
  const password = $('vault-password').value, oldPassword = $('vault-old-password').value;
  $('vault-password').value = ''; $('vault-confirm-password').value = ''; $('vault-old-password').value = '';
  $('vault-save').disabled = true; $('vault-change').disabled = true;
  $('vault-save-status').textContent = '';
  const restore = showPreparing($(change ? 'vault-change' : 'vault-save'), { text: 'Saving…' });
  try {
    const previous = localStorage.getItem(VAULT_KEY); let id;
    validateNewPassword(password);
    if (activityBlocked) throw new Error('Check the explorer and discard the unreadable history before changing the saved wallet.');
    if (previous && !change) throw new Error('A wallet is already saved. Unlock it to change its password, or explicitly delete it first.');
    if (change) {
      if (!previous) throw new Error('No saved wallet to change.');
      // A phrase-only restore has not authenticated or loaded saved activity.
      if (activitySession?.vault !== previous) throw new Error('Lock and unlock the saved wallet before changing its password.');
      const saved = await decryptVault(previous, oldPassword);
      if (saved.phrase !== source.recoveryPhrase) throw new Error('Unlock the saved wallet before changing its password.');
      id = saved.id;
    }
    if (operation !== vaultOperation || wallet !== source || source.locked) return;
    const encrypted = await encryptVault(source.recoveryPhrase, password, id);
    const newId = parseVault(encrypted).id, key = await activityKeyFor(source.recoveryPhrase, newId);
    const balancesKey = await balancesKeyFor(source.recoveryPhrase, newId), historyKey = await historyKeyFor(source.recoveryPhrase, newId);
    const addressBookKey = await addressBookKeyFor(source.recoveryPhrase, newId), identityKey = await identityKeyFor(source.recoveryPhrase, newId);
    if (operation !== vaultOperation || wallet !== source || source.locked || localStorage.getItem(VAULT_KEY) !== previous) return;
    const stored = await withActivityLock(() => {
      if (operation !== vaultOperation || wallet !== source || source.locked || !$('vault-risk-confirm').checked || localStorage.getItem(VAULT_KEY) !== previous) return false;
      localStorage.setItem(VAULT_KEY, encrypted); if (sessionOwner !== undefined) localStorage.setItem(SESSION_OWNER_KEY, sessionOwner);
      activitySession = { id: newId, key, balancesKey, historyKey, addressBookKey, identityKey, vault: encrypted }; return true;
    });
    if (!stored) {
      if (operation === vaultOperation && wallet === source && !source.locked && !$('vault-risk-confirm').checked) saveResult('Save canceled. The storage risks were not accepted; no new copy was saved.');
      return;
    }
    updateVaultUI();
    // The node list and its lock live on the device from now on (the connection is not cut).
    void nodeList?.becomeSaved();
    await persistActivity();
    // Balances read before the save are kept from now on as well.
    if (latestKept) persistBalances(latestKept);
    saveIdentity();                      // the identity derived / shown so far is kept from now on (0.1.97)
    persistHistory();
    // The address book of this session (kept in memory until now) is saved
    // with the wallet from now on — unless the saved one could not be read
    // at unlock (a password change then leaves it as it is). An empty book
    // writes nothing here (each change is saved by commitAddressBook).
    if (!addressBookUnreadable && addressBook.length) {
      try { await persistAddressBook(); addressBookNote = ''; }
      catch { addressBookNote = 'The address book could not be saved on this device; it is kept until you lock.'; }
    }
    renderAddressBook();
    if (operation !== vaultOperation || wallet !== source || source.locked) return;
    $('vault-risk-confirm').checked = false;
    saveResult(change
      ? 'Local password changed. From now on, open this wallet with the new password.'
      : 'Encrypted wallet saved on this device. Next time, open this page in this browser and enter your password to unlock it. Keep your recovery words backed up as well.', true);
  } catch (error) { if (operation === vaultOperation) saveResult(`Not saved: ${error.message}`); }
  finally { restore(); $('vault-save').disabled = false; $('vault-change').disabled = false; }
}
$('vault-save').onclick = () => saveVault(false);
$('vault-change').onclick = () => saveVault(true);
$('vault-password').addEventListener('input', () => {
  try { validateNewPassword($('vault-password').value); $('password-hint').textContent = 'Meets the minimum checks. Use a unique password and keep your recovery backup.'; }
  catch (error) { $('password-hint').textContent = error.message; }
});
$('discard-activity').onclick = async () => {
  if (!wallet || !activitySession || !(activityBlocked || quarantinedRows.length)) return;
  const source = wallet, session = activitySession, previous = localStorage.getItem(ACTIVITY_KEY);
  try {
    await withActivityLock(async () => {
      // Only the unreadable part goes. File unreadable as a whole
      // (activityBlocked): nothing of it can be told apart, all is discarded.
      // Otherwise (quarantined records only) the readable rows of the saved
      // file and of this tab — with their pending reservations and tracking —
      // are written back; only the quarantined records (and their locks) go.
      const encrypted = activityBlocked ? await serializeActivity(session.id, [], session.key, [])
        : await serializeWithoutQuarantined(previous, session.id, source.addresses, session.key, history.filter(row => row.address === source.addresses[row.chain]).map(row => ({ ...row })));
      if (wallet !== source || source.locked || activitySession !== session || localStorage.getItem(VAULT_KEY) !== session.vault || localStorage.getItem(ACTIVITY_KEY) !== previous) throw new Error('Wallet or history changed. Unlock again before discarding history.');
      localStorage.setItem(ACTIVITY_KEY, encrypted);
      if (activityBlocked) history.length = 0;
      quarantinedRows = []; activityBlocked = false; $('discard-activity').hidden = true;
    });
    renderActivity(false); $('vault-status').textContent = 'Unreadable local history discarded; readable records and their held coins were kept. Check the account explorer before resending any previous payment.';
  } catch (error) { $('vault-status').textContent = error.message; }
};
$('vault-delete').onclick = async () => {
  if (!$('vault-delete-confirm').checked) { $('vault-status').textContent = 'Confirm that you have your backup before deleting.'; return; }
  vaultOperation++; activitySession = null; activityBlocked = false; $('discard-activity').hidden = true;
  try {
    const previous = localStorage.getItem(VAULT_KEY);
    // The Messages history of this saved wallet (an IndexedDB database named
    // by the vault id, src/connect/store.js) goes in the same lock section.
    // The id is read from the saved text without the password; a damaged
    // text has no readable id, so its history cannot be found.
    let vaultId = null;
    try { vaultId = previous ? parseVault(previous).id : null; } catch { vaultId = null; }
    // An extension holding that history open in THIS tab (Messages on the
    // Nodus Connect page) closes it first, so the delete is not blocked.
    if (previous) raise('vaultDeleting');
    // The light store of this site (the chain's blocks and the node list) goes with the saved wallet (plan 6.3).
    // The open wallet's own light client lets go of it first and goes on in memory, with its lock when there is one
    // (node-book.js leaveDevice); a store held by another tab is deleted when that tab lets go, as the message history is.
    // always, also when the open session is a temporary one; a deletion that another tab blocks goes to the session log
    await (nodeList ? nodeList.leaveDevice() : deleteNodeStore()).catch(error => sessionLog.log('net', `The light store of this site could not be deleted now (${error?.message || error}); it goes when the other tab lets go.`, { error: true }));
    const messages = await withActivityLock(async () => {
      if (localStorage.getItem(VAULT_KEY) !== previous) throw new Error('Saved wallet changed before deletion.');
      localStorage.removeItem(VAULT_KEY); localStorage.removeItem(ACTIVITY_KEY); localStorage.removeItem(BALANCES_KEY); localStorage.removeItem(HISTORY_KEY); localStorage.removeItem(ADDRESS_BOOK_KEY); localStorage.removeItem(IDENTITY_KEY); localStorage.removeItem(SESSION_OWNER_KEY);
      if (!previous) return 'none';
      if (!vaultId) return 'unknown';
      try { await deleteVaultHistory(vaultId, localStorage); return 'deleted'; }
      catch (error) { return error instanceof HistoryDeleteBlocked ? 'blocked' : 'failed'; }
    });
    $('vault-status').textContent = {
      none: 'Saved wallet and saved activity deleted from this device.',
      deleted: 'Saved wallet, saved activity and message history deleted from this device.',
      blocked: 'Saved wallet and saved activity deleted. Message history is still open in another tab; it is deleted when that tab is closed.',
      unknown: 'Saved wallet and saved activity deleted. The saved wallet was damaged, so its message history on this device could not be found and was not deleted.',
      failed: 'Saved wallet and saved activity deleted. Message history on this device could not be deleted.'
    }[messages];
    updateVaultUI(); renderAddressBook();
  }
  catch { $('vault-status').textContent = 'Device storage could not be deleted.'; }
  $('vault-delete-confirm').checked = false;
};

window.addEventListener('storage', event => { if (event.key === VAULT_KEY || event.key === null) { lock(); $('vault-status').textContent = 'Saved wallet changed in another tab. Unlock again to continue.'; } });
// Extensions get the wallet's one lock (src/wallet-extensions.js).
raise('attach', { lock: reason => { lock(); if (reason) message(reason); } });
// The session log: uncaught page errors (message only), and the Logs view
// on the Logs page (index.html, connect-site/index.html #session-logs; the
// wallet pages open it on that page only).
// __APP_VERSION__: vite.config.js / vite.connect.config.js define.
logPageErrors(window);
mountSessionLogView({ panel: $('session-logs'), filter: $('session-log-filter'), output: $('session-log-text'), copy: $('session-log-copy'), download: $('session-log-download'), status: $('session-log-status') }, {
  version: typeof __APP_VERSION__ === 'string' ? __APP_VERSION__ : 'unknown', page: siteName() === 'connect' ? 'connect' : 'wallet'
});
