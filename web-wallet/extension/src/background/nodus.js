import { createNodusClient, NODUS_CONNECT_BOUND_MS } from '../../../src/nodus/client.js';
import { nodusSigningSeed } from '../../../src/nodus/derive.js';
import { createSessionLog, stepLog } from '../../../src/session-log.js';
import { debugLog, errorFields, stopwatch } from '../../../src/debug-log.js';
import { createChainHistory } from './chain-history.js';
import { createSharedVaults } from './shared-vaults.js';
import { nodusSendModuleFactory } from '../../../src/nodus/send-module.js';
import { createNodeList, deleteNodeStore, sendingWaits, NODE_TEXTS } from '../../../src/nodus/node-book.js';
import { createCoinBook, createPaymentProofs, fromSavedCoins, markProvenIncoming } from '../../../src/nodus/coin-proofs.js';
import { NODUS_BUILT_IN } from '../../../src/nodus/send-module.js';
import { deriveNodusAddress } from '../../../src/nodus/derive.js';
import * as adapter from '../../../src/adapters/nodus.js';
import { readCpunk } from '../../../src/adapters/cpunk.js';
import { readIxiosBalance } from '../../../src/pq/ixios/balance.js';
import { ixiosNetwork } from '../../../src/pq/ixios/network.js';
import { prepareTransfer } from '../../../src/wallet.js';
import { NODUS_ASSET, NODUS_TOKEN_ID, nodusTokens } from '../../../src/nodus/network.js';
import { NODUS_HISTORY_LIMIT, nodusHistoryRow, nodusHistoryStatus } from '../../../src/nodus/history.js';
import { keepBusyEnvelope, canResubmit, dropSettledEnvelope, resubmitKept, NODUS_UNCERTAIN_NOTE, NODUS_SUBMITTED_NOTE } from '../../../src/nodus/resubmit.js';
import { recordActivity, watchActivity, terminal, evmActivityText, publicActivityRow } from '../../../src/activity.js';
import { sentRowsToShow, activityKeyFor, parseActivity, serializeActivity, serializeWithoutQuarantined, requireSavedForEvm,
  historyKeyFor, parseHistory, serializeHistory, NODUS_COINS_KEY, balancesKeyFor, parseBalances, serializeBalances,
  addressBookKeyFor, parseAddressBook, serializeAddressBook, identityKeyFor, parseIdentity, serializeIdentity, reuseQuarantineLocks } from '../../../src/activity-storage.js';
import { checkAddressBook } from '../../../src/address-book.js';
import { ACTIVITY_KEY, VAULT_KEY, HISTORY_KEY, BALANCES_KEY, ADDRESS_BOOK_KEY, IDENTITY_KEY } from '../../../src/vault.js';
import { EvmAccount, Contract, describeArgs } from '../../../src/evm/contract.js';
import { parseRaw, parseWei, formatRaw, formatWei } from '../../../src/evm/units.js';
import { rpcErrors, providerErrors } from '@metamask/rpc-errors';
import { Buffer } from 'buffer';
import { createNetworkActivity } from './network-activity.js';
import { chainNetwork } from '../constants/networks.js';
import { SWAP_PAYMENT_APPROVAL } from '../constants/swap.js';

// Approved plan §3.5 holder 3 / §5.4–5.5: the web-wallet client and its one
// module queue live in the background. No secret or signed envelope enters UI state.
// The nodes the wallet came with that a browser can reach (other nodes for a question to the second session).
const builtInWebNodes = () => NODUS_BUILT_IN.entries.filter(e => e.web).map(e => ({ host: e.host, port: e.port, pin: e.pin }));
export function createNodus({ lockCoordinator, storage, getAddresses, getPqAddresses, factory = nodusSendModuleFactory, approvals, getPermittedAccounts, onLock, getWords, onClient, onIdentified, onClientClosing, onClientLeaving, onSent, onStateChanged, onActivityChanged, createList = createNodeList, proofClock }) {
  let session, nextReview = 0, writes = Promise.resolve();
  const log = createSessionLog();
  const closedClients = new WeakSet();
  function closeConnect(client) {
    if (!client || closedClients.has(client)) return;
    closedClients.add(client);
    try { onClientClosing?.(client); }
    catch { log.log('messages', 'Messages could not finish closing.', { error: true }); }
  }
  // The end of the last session's node list (its light client and its store close), awaited before the store is deleted.
  let endingNodeList;
  function lock() {
    onLock?.();
    const previous = session; session = undefined;
    if (!previous) { log.clear(); return; }
    clearTimeout(previous.retryTimer); previous.retryTimer = undefined;
    // the light client, its Web Lock and its store go with the wallet
    endingNodeList = previous.nodeList?.stop() ?? endingNodeList; previous.nodeList = undefined;
    stopQuarantineTimer(previous);
    clearInterval(previous.resendTimer); previous.resendTimer = undefined; previous.proofs = undefined; previous.coinBook?.clear();
    // Let the client reject its queue as locked before aborting read requests.
    closeConnect(previous.client);
    previous.client?.lock();
    previous.abort.abort(); previous.stopTracking?.();
    for (const review of previous.reviews.values()) review.cancel();
    previous.reviews.clear();
    for (const row of previous.rows) row.envelope?.fill(0);
    previous.rows = []; previous.quarantined = []; previous.releasedQuarantine.clear(); previous.key = null;
    previous.historyKey = null; previous.history = {};
    previous.balancesKey = null; previous.kept = {}; previous.contractAccount = null;
    previous.addressBookKey = null; previous.addressBook = [];
    previous.identityKey = null; previous.identity = { addresses: {} };
    sharedVaults.lock(); previous.receipts?.clear();
    previous.networkActivities?.clear();
    // src/app.js:1770 clears after client shutdown logs its final state.
    log.clear();
    onStateChanged?.();
  }
  lockCoordinator.register('nodus', { lock });
  function current(s) {
    if (session !== s || s.abort.signal.aborted) throw new Error('Wallet is locked.');
  }
  // Case 5 of the node list (no starting block): sending waits. Every confirm that spends NODUS refuses with the text of
  // the case: confirmSend (a payment, a stake, a delegation, a name, a contract, an HF-6 role), sendHeld (a transfer a
  // site asked for) and confirmSharedVault. The reviews that are open when the case begins are closed (closeOpenReviews).
  function assertSendingMayGo(s) {
    if (s && sendingWaits(s.nodeList?.status())) throw new Error(NODE_TEXTS.noStartingBlock);
  }
  function closeOpenReviews(s) {
    for (const [id, review] of [...s.reviews]) if (!review.held) { try { review.cancel(); } catch { /* the review is gone */ } s.reviews.delete(id); }
  }
  // The chain name of this wallet's own account, kept only when the reverse lookup (nameOf, adapter ownChainName)
  // confirmed it for this exact address. It lives on the session, so a lock drops it. The signature window reads it
  // without waiting for the network; warmOwnName asks in the background so a later window has it.
  // Returns the promise of the save of the kept record (settled when it is written or failed).
  // Only a PROVEN name becomes the confirmed name and is kept as proven: a name only an entry node reports (`reportedByOne`) is
  // neither confirmed nor kept (plan section 1, rule 1). The proof of a kept name is recorded beside `name` as the entry
  // `peers[own address] = name` of the identity record (src/activity-storage.js: the names of addresses, each one proven); a record
  // without it reads as not proven. A chain name is permanent (decision 2026-10-02-onchain-names.md item 4), so once proven it is
  // confirmed at the next unlock at once (consumeNodusSeed), and a later answer of "no name" does not remove it: a node may lie.
  const provenKeptName = s => {
    const name = s?.identity?.name, address = s?.addresses?.nodus;
    return name && address && s.identity.peers?.[address] === name && (!s.identity.addresses?.nodus || s.identity.addresses.nodus === address) ? name : '';
  };
  function keepOwnName(s, own) {
    if (session !== s) return Promise.resolve();
    let saved = Promise.resolve();
    const address = s.addresses.nodus, peers = { ...s.identity?.peers };
    if (own?.found && typeof own.name === 'string' && own.reportedByOne !== true) {
      const had = s.identity?.name;
      s.ownName = { address, name: own.name };
      peers[address] = own.name;
      saved = noteIdentity(s, { name: own.name, peers });
      debugLog('identity', had === own.name ? 'kept-name-confirmed' : had ? 'kept-name-replaced' : 'name-kept');
    } else if (own?.found === false && !provenKeptName(s)) {
      // The lookup answered that this wallet has no name: neither the confirmed nor the kept one stands (a PROVEN kept name does
      // not give way to a node's "no name").
      const had = Boolean(s.identity?.name);
      s.ownName = undefined;
      delete peers[address];
      saved = noteIdentity(s, { name: '', peers });
      if (had) debugLog('identity', 'kept-name-removed');
    }
    return saved;
  }
  // The own identity of a saved wallet (decision 2026-10-02-device-cache-only-when-saved: the extension's wallet is
  // always a saved vault wallet): the own receive addresses and the own chain name last confirmed, kept encrypted
  // under the identity key and shown at once on the next open. A kept name is unconfirmed until a lookup answers; the
  // signature window uses only the confirmed name. Lock drops the key and the copy.
  function keptAddresses(addresses) {
    const valid = ([chain, value]) => typeof value === 'string' && /^[a-z][a-z0-9]{1,15}$/.test(chain) && (chain === 'nodus' ? /^[0-9a-f]{128}$/.test(value) : /^[A-Za-z0-9]{1,128}$/.test(value));
    return Object.fromEntries(Object.entries(addresses ?? {}).filter(valid).sort(([a], [b]) => (a === 'nodus' ? -1 : b === 'nodus' ? 1 : 0)).slice(0, 8));
  }
  function noteIdentity(s, change) {
    if (session !== s || !s.identityKey) return Promise.resolve();
    const next = { ...s.identity, ...change, addresses: { ...s.identity.addresses, ...keptAddresses(change.addresses) } };
    if (!next.name) delete next.name;
    if (next.peers && Object.keys(next.peers).length === 0) delete next.peers;
    // The same change again: nothing new to write, but the save of the earlier identical change may still be running,
    // so the caller waits for that one.
    if (JSON.stringify(next) === JSON.stringify(s.identity)) return s.identitySave ?? Promise.resolve();
    s.identity = next;
    const job = writes.catch(() => {}).then(async () => {
      current(s);
      const value = await serializeIdentity(s.id, next, s.identityKey); current(s);
      const saved = await storage.get(VAULT_KEY); current(s);
      if (saved[VAULT_KEY] !== s.vault) return;
      await storage.set({ [IDENTITY_KEY]: value });
    }).catch(error => { debugLog('identity', 'save-failed', errorFields(error)); /* kept again at the next change */ });
    writes = job; s.identitySave = job;
    return job;
  }
  function keptOwnNameOf(s) {
    const name = s?.identity?.name;
    return name && (!s.identity.addresses?.nodus || s.identity.addresses.nodus === s.addresses?.nodus) ? name : '';
  }
  function confirmedOwnName(s, account) { return s.ownName?.address === account ? s.ownName.name : ''; }
  // Every read of the own name goes through here: a proof that showed the node's answer to be false is remembered for the session
  // (accountName gives a site no unproven name after it).
  function readOwnName(s, onAnswer) {
    return adapter.ownChainName({ client: s.client, from: s.addresses.nodus, signal: s.abort.signal, onAnswer })
      .catch(error => { if (error?.disproven) s.ownNameDisproven = true; throw error; });
  }
  // Starts this session's own-name read once; returns the read in flight (or a settled promise), which never rejects.
  // The confirmed name is set when the answer arrives (keepOwnName), before its record is saved.
  // `s.ownNameHeard` is the NODE'S answer alone ({ found, name, entry } or null), which comes before the proof: the site's first
  // account answer waits for it and never for the proof (accountName).
  function warmOwnName(s) {
    if (s.ownName || !s.client?.nameable) return Promise.resolve();
    if (s.ownNameAsked) return s.ownNameAsked;
    let heard;
    s.ownNameHeard = new Promise(resolve => { heard = resolve; });
    s.ownNameAsked = readOwnName(s, heard)
      .then(own => { heard(null); void keepOwnName(s, own); }, () => { heard(null); s.ownNameAsked = undefined; });
    return s.ownNameAsked;
  }
  // Re-reads the kept name from the network without making the caller wait; one read at a time, and a failed read
  // leaves the kept name as it is (an answer of not-found removes it). The one-at-a-time flag covers the network read
  // only: it is cleared when the answer or the failure arrives, and the save of the record runs without holding it.
  function refreshOwnName(s) {
    if (s.ownNameRefreshing || !s.client?.nameable) return;
    s.ownNameRefreshing = true;
    readOwnName(s)
      .then(own => { s.ownNameRefreshing = false; void keepOwnName(s, own); }, () => { s.ownNameRefreshing = false; });
  }
  function active() {
    lockCoordinator.assertUnlocked();
    if (!session) throw new Error('Wallet is locked.');
    current(session); session.assertReady?.(); return session;
  }
  const sharedVaults = createSharedVaults({ active });
  function changed(s) {
    if (session !== s) return;
    try { s.assertReady?.(); onStateChanged?.(); } catch { /* unlock publishes only after all holders are ready */ }
  }
  // src/app.js:998-1119: only replace the connection; the unlocked wallet's
  // authenticated rows and cache keys survive. No phrase copy lives here.
  function scheduleRetry(s, again) {
    if (session !== s || s.abort.signal.aborted) return;
    clearTimeout(s.retryTimer);
    const wait = [5000, 10000, 20000, 40000, 60000][Math.min(s.retries++, 4)];
    log.log('net', `retry ${s.retries} in ${wait / 1000} s (${again ? 'same connection' : 'new connection'})`);
    s.retryTimer = setTimeout(() => {
      s.retryTimer = undefined;
      if (session === s && !s.abort.signal.aborted && !lockCoordinator.isLocked) void (again ? again() : reconnect(s));
    }, wait);
  }
  function makeAccount(s) {
    s.contractAccount = new EvmAccount({ client: s.client, fingerprint: s.addresses.nodus, lockedInputs: () => heldInputs(s),
      reservations: () => s.rows.filter(row => row.chain === 'nodus' && row.address === s.addresses.nodus && !terminal(row.status)
        && !adapter.isClaimRow(row) && (row.kind === 'evm' || (row.kind === undefined && row.to === s.addresses.nodus))) });
  }
  // What is built on one connection ends with it: open reviews, the shared vaults, the contract account.
  function endConnectionParts(s) {
    s.contractAccount = null;
    sharedVaults.lock();
    for (const review of s.reviews.values()) review.cancel(); s.reviews.clear();
  }
  // THE SAME CLIENT GOES ON, as in src/app.js connectAgain: its module keeps the signed payments that may have to be sent again
  // (plan 6.4 point 5, 9.1 step 6), and a new client would not have them. A client that lost its connection, or that leaves a node
  // which gave a false answer, closes its session and connects again itself; Messages stays open. A new client (reconnect) is made
  // only when this one locked itself or cannot do it.
  async function connectAgain(s, client) {
    const now = () => session === s && s.client === client && !s.abort.signal.aborted && !lockCoordinator.isLocked;
    if (!now()) return;
    endConnectionParts(s);
    try { await client.disconnect(); }
    catch { if (now() && client.state !== 'locked') void reconnect(s); return; }   // 'locked': onState has seen to it
    await connectIdentified(s, client);
  }
  function leaveNode(s) {
    const client = s.client;
    if (session !== s || client?.state !== 'ready') return;
    if (!client.reusable) { client.lock(); return; }
    s.stopTracking?.(); s.stopTracking = undefined;
    stopQuarantineTimer(s);
    onClientLeaving?.(client, 'Connecting to another Nodus node…');
    void connectAgain(s, client);
  }
  function newClient(s) {
    s.connection = (s.connection ?? 0) + 1;
    let previous = 'idle', wasReady = false, proofs;
    const client = createNodusClient({ factory, steps: stepLog(log, 'net', () => s.retries + 1, NODUS_CONNECT_BOUND_MS),
      onBeforeLock() {
        if (session === s && s.client === client) closeConnect(client);
      },
      onState(state, why) {
        log.log('net', `client state ${previous} → ${state}`, { error: state === 'error' }); previous = state;
        if (session !== s || s.client !== client) return;
        const same = state === 'error' && client.reusable;
        if ((state === 'error' && !same) || state === 'locked') closeConnect(client);
        if (state === 'ready') {
          wasReady = true; s.retries = 0; makeAccount(s); onClient?.(client);
          // Payments are ended by proof, never by the connected node's word (plan 9.1); the same client tells the send
          // builder which height was verified and how many payments wait for their check (adapter prepare).
          s.proofs = proofs ??= createPaymentProofs({
            client, get address() { return s.addresses.nodus; }, get nodeList() { return s.nodeList; }, book: s.coinBook,
            alternates: builtInWebNodes,
            webNodes: () => s.nodeList?.webNodes?.() ?? builtInWebNodes(),
            pendingInputs: () => adapter.lockedInputs(s.rows.filter(row => !terminal(row.status))),
            ownIntents: () => new Set(s.rows.filter(row => row.chain === 'nodus').map(row => row.hash)),
            markBad: pin => s.nodeList?.markBadNode(pin),
            // the clock that paces one proof for one payment in 6 blocks (default: the wall clock; a test passes its own)
            now: proofClock,
            log: line => log.log('net', line)
          });
          client.setVerifier({
            get proofs() { return s.proofs; },
            gasPrice: options => s.proofs?.provenGasPrice(options) ?? null,
            heights: async () => { const out = await s.nodeList?.withLight(light => light.newestVerified()); return out?.ok && out.value > 0 ? BigInt(out.value) : null; },
            entryNode: () => !s.nodeList || s.nodeList.isEntry(client.serverFingerprint()),
            isEntry: fp => !s.nodeList || s.nodeList.isEntry(fp),
            entryNodes: builtInWebNodes,
            // Connect's two nodes (src/connect/second-nodes.js): undefined while there is no node list
            draw: options => s.nodeList?.draw(options), ourNodes: options => s.nodeList?.ourNodes(options), listed: options => s.nodeList?.listed(options),
            leave: fp => s.nodeList?.leaveNode(fp),
            isProven: coin => s.coinBook.matches(coin.nullifier, coin),
            unresolved: () => s.rows.filter(row => !terminal(row.status)).length + s.quarantined.filter(row => !s.releasedQuarantine.has(row)).length
          });
          // The only code that sends a payment again (plan 9.1 step 6); the tracker never does.
          if (!s.resendTimer) s.resendTimer = setInterval(() => { if (session === s && s.proofs) void s.proofs.resendDue(s.rows.filter(row => row.chain === 'nodus')); }, 30000);
          track(s);
          // The wallet is connected: now the light client may open, check forward and learn the node list; the
          // list is looked at again every 24 hours while the wallet stays unlocked.
          void s.nodeList?.afterReady({ fingerprint: client.serverFingerprint() });
          s.nodeList?.watch();
        }
        else if (wasReady && ['error', 'locked'].includes(state)) {
          s.stopTracking?.(); s.stopTracking = undefined;
          stopQuarantineTimer(s);
          if (why?.error) log.log('net', why.error, { error: true });
          if (same) onClientLeaving?.(client, 'The connection to the Nodus network was lost. Reconnecting by itself…');
          scheduleRetry(s, same ? () => connectAgain(s, client) : undefined);
        }
        changed(s);
      } });
    return client;
  }
  async function connectIdentified(s, client) {
    if (session !== s || s.client !== client || s.abort.signal.aborted || lockCoordinator.isLocked) return;
    try { await client.connectNetwork(); current(s); }
    catch (error) {
      if (session !== s || s.client !== client || s.abort.signal.aborted) return;
      log.log('net', error, { error: true });
      scheduleRetry(s, client.identified ? () => connectIdentified(s, client) : undefined);
    }
  }
  function startNetwork() {
    // Injected seed consumers have no native Nodus session to connect.
    if (!session) return;
    const s = active();
    if (s.networkStarted) return;
    s.networkStarted = true;
    // Local identities and all key holders are ready before network work joins
    // the client's queue. Failures use the existing guarded retry lifecycle.
    void connectIdentified(s, s.client);
  }
  async function reconnect(s) {
    let seed;
    const elapsed = stopwatch();
    debugLog('nodus', 'reconnect-started');
    try {
      current(s); lockCoordinator.assertUnlocked();
      const previous = s.client;
      closeConnect(previous);
      s.client = undefined; previous?.lock();
      endConnectionParts(s);
      const client = s.client = newClient(s);
      seed = nodusSigningSeed(getWords());
      await client.identify({ seed, fingerprint: s.addresses.nodus }); current(s);
      await onIdentified?.({ client, phrase: getWords(), vaultId: s.id, fresh: false }); current(s);
      await connectIdentified(s, client);
      debugLog('nodus', 'reconnect-finished', { ms: elapsed(), outcome: 'ok' });
    } catch (error) {
      debugLog('nodus', 'reconnect-finished', { ms: elapsed(), ...errorFields(error) });
      if (session === s && !s.abort.signal.aborted) { log.log('net', error, { error: true }); scheduleRetry(s); } }
    finally { seed?.fill(0); }
  }
  async function consumeNodusSeed(seed, { phrase, id, addresses, nodusWasmBytes, signal, assertReady } = {}) {
    lock();
    if (typeof factory !== 'function') throw new Error('Nodus sending is not available in this wallet build.');
    const s = { abort: new AbortController(), rows: [], quarantined: [], activityBlocked: false, retries: 0, settled: { claim: 0, other: 0 },
      releasedQuarantine: new Set(), coinBook: createCoinBook(), quarantineReadAt: -Infinity, reviews: new Map(), networkActivities: new Map(), assertReady, id, identity: { addresses: {} } };
    session = s;
    // The node list (src/nodus/node-book.js). The extension's wallet is always a saved wallet, so the book and the
    // light store live on the device. The book is read in the background; the first connection takes whatever it
    // holds (built-in nodes alone until it is read) and never waits for it. Two signed histories found: a
    // connection that is, or may be redialled, at a learned node is closed and made again with entry nodes only.
    s.nodeList = createList({
      saved: true,
      serverFingerprint: () => s.client?.serverFingerprint() ?? '',
      log: (line, options) => log.log('net', line, options),
      // case 5 (no starting block: sending waits) closes every open review of a NODUS payment; the screens redraw
      // from the state this publishes
      onChange: () => { if (sendingWaits(s.nodeList?.status())) closeOpenReviews(s); changed(s); },
      onLocked: ({ recycle }) => { if (recycle && session === s && s.client) s.client.lock(); },
      onLeave: () => leaveNode(s),
    });
    void s.nodeList.start();
    s.client = newClient(s);
    try {
      const combined = signal ? AbortSignal.any([signal, s.abort.signal]) : s.abort.signal;
      const fingerprint = await deriveNodusAddress(phrase, { wasmBytes: nodusWasmBytes, signal: combined });
      current(s); combined.throwIfAborted();
      s.addresses = { ...addresses, nodus: fingerprint };
      s.key = await activityKeyFor(phrase, id);
      current(s); combined.throwIfAborted();
      // src/app.js:2528-2542: the saved wallet's separate encrypted account
      // history key/cache, using the original format and derivation unchanged.
      s.historyKey = await historyKeyFor(phrase, id);
      s.balancesKey = await balancesKeyFor(phrase, id);
      s.addressBookKey = await addressBookKeyFor(phrase, id);
      s.identityKey = await identityKeyFor(phrase, id);
      current(s); combined.throwIfAborted();
      const saved = await storage.get([VAULT_KEY, ACTIVITY_KEY, HISTORY_KEY, BALANCES_KEY, ADDRESS_BOOK_KEY, IDENTITY_KEY]); current(s);
      s.vault = saved[VAULT_KEY];
      // The kept own identity (name and addresses) of the last use; nothing readable keeps the empty one.
      try { s.identity = await parseIdentity(saved[IDENTITY_KEY], id, s.identityKey); }
      catch { s.identity = { addresses: {} }; }
      current(s);
      if (s.identity.name) debugLog('identity', 'kept-name-loaded');
      // a name that was PROVEN is the confirmed name at once; a kept name without the proof stays unconfirmed (src/background/nodus.js keepOwnName)
      const provenName = provenKeptName(s);
      if (provenName) { s.ownName = { address: s.addresses.nodus, name: provenName }; debugLog('identity', 'kept-proven-name-confirmed'); }
      noteIdentity(s, { addresses: s.addresses });
      try { s.history = await parseHistory(saved[HISTORY_KEY], id, s.historyKey); }
      catch { s.history = {}; }
      // the proven coins of this wallet (plan 9.3) are read back into the book; the entry is not a network's page
      if (s.history[NODUS_COINS_KEY]) { try { fromSavedCoins(s.history[NODUS_COINS_KEY].coins, s.coinBook); } catch { s.coinBook.clear(); } }
      delete s.history[NODUS_COINS_KEY];
      try { s.kept = await parseBalances(saved[BALANCES_KEY], id, s.balancesKey); }
      catch { s.kept = {}; }
      try { s.addressBook = await parseAddressBook(saved[ADDRESS_BOOK_KEY], id, s.addressBookKey); }
      catch { s.addressBook = []; s.addressBookNote = 'Saved address book could not be read. It is left as it is until you save an address.'; }
      current(s); combined.throwIfAborted();
      // src/app.js:2543-2550: only the unlock-time read problem blocks sending.
      try {
        s.rows = await parseActivity(saved[ACTIVITY_KEY], id, s.addresses, s.key);
        s.quarantined = s.rows.quarantined ?? [];
      } catch (error) { s.activityBlocked = true; s.activityError = error.message; }
      current(s); combined.throwIfAborted();
      onActivityChanged?.(s.rows, { restored: true });
      const identity = await s.client.identify({ seed, fingerprint }); current(s); combined.throwIfAborted();
      await onIdentified?.({ client: s.client, phrase, vaultId: id, fresh: false });
      current(s); combined.throwIfAborted();
      // src/evm/ui.js:96-104 and src/app.js:1275-1279: one account queue,
      // sharing the native pending coins and restored self-address records.
      return { ...identity, client: s.client };
    } catch (error) { if (session === s) lock(); throw error; }
    finally { phrase = null; seed.fill(0); }
  }
  // src/app.js:202-225: authenticate, merge and seal before broadcast. The
  // service worker owns all writes, so its queue also joins every wallet UI.
  function persist(s) {
    const notificationRows = s.rows.map(({ chain, hash, status }) => ({ chain, hash, status }));
    onActivityChanged?.(notificationRows.filter(row => terminal(row.status)));
    const operation = writes.catch(() => {}).then(async () => {
      current(s);
      if (s.activityBlocked) throw new Error('Saved activity is unverified. Check the explorer and discard the unreadable history before sending.');
      const saved = await storage.get([VAULT_KEY, ACTIVITY_KEY]); current(s);
      if (saved[VAULT_KEY] !== s.vault) throw new Error('Wallet storage changed before broadcast. Review the transfer again.');
      const rows = await parseActivity(saved[ACTIVITY_KEY], s.id, s.addresses, s.key); current(s);
      const merged = new Map([...rows, ...s.rows].map(row => [`${row.chain}:${row.hash}`, row]));
      const combined = [...merged.values()].sort((a, b) => {
        const time = Date.parse(a.createdAt) - Date.parse(b.createdAt), left = `${a.chain}:${a.hash}`, right = `${b.chain}:${b.hash}`;
        return time || (left < right ? -1 : left > right ? 1 : 0);
      });
      const aside = rows.quarantined ?? [];
      const encrypted = await serializeActivity(s.id, combined, s.key, aside); current(s);
      await storage.set({ [ACTIVITY_KEY]: encrypted }); current(s);
      onActivityChanged?.(notificationRows);
      // src/app.js:205,215-224 saves a snapshot without replacing live history.
      // A send may append while encryption/storage yields; its queued save
      // must still see that signed record when this older save completes.
      // A lock whose whole content is unchanged keeps its object, so a release
      // recorded against it survives the save (W-29, src/app.js refreshQuarantine).
      s.quarantined = reuseQuarantineLocks(s.quarantined, aside, s.releasedQuarantine);
      armQuarantineTimer(s);
    });
    writes = operation; return operation;
  }
  function track(s) {
    if (session !== s || lockCoordinator.isLocked || s.abort.signal.aborted || s.client?.state !== 'ready') return;
    try { s.assertReady?.(); } catch { return; }
    void reconcileQuarantine(s);
    if (s.stopTracking) return;
    s.stopTracking = watchActivity(() => {
      const rows = s.rows.filter(row => row.chain === 'nodus' && row.address === s.addresses.nodus);
      // rows this pass will check: the account-history read waits for the last of them, so rows confirmed in one pass share one read
      s.passLeft = rows.filter(row => !terminal(row.status)).length;
      return rows;
    }, () => {
      for (const row of s.rows) dropSettledEnvelope(row);
      // src/app.js:486, 587: display persist failures without changing activityBlocked.
      void persist(s).catch(error => { if (session === s) s.activityError = error.message; });
      void reconcileQuarantine(s);
      if (--s.passLeft <= 0 && s.confirmedUnlisted) { s.confirmedUnlisted = false; void listConfirmed(s); }
      if (s.settledPublish) { s.settledPublish = false; changed(s); }
    }, { check: async (row, options) => {
      const update = await adapter.checkNodusActivity(row, { ...options, client: s.client, proofs: s.proofs });
      // a proof round changed what is remembered of the wallet's coins: kept with the history record (plan 9.3)
      if (update.proofHeight !== undefined && s.coinBook.dirty) void writeHistory(s, () => current(s)).catch(() => { /* kept at the next write */ });
      if (update.status === 'confirmed' && row.status !== 'confirmed') s.confirmedUnlisted = true;
      // src/app.js:660-667: a record of this wallet that reaches a final state (the status it still has here is the one
      // before this check) may have changed what an open screen shows: a claim moves the claim status, any other transaction
      // may have moved a delegation or registered this wallet's chain name. The open screens learn of it through these
      // two public counts (getSettled, shown by the background's getState outside `nodus`, whose change would clear the
      // popup's cached balances) and read that once; a count is only ever raised, per session. It is published after
      // the watcher has stored the new status (the onChange above), so a read the screens then make sees the final row.
      if (terminal(update.status) && !terminal(row.status)) { s.settled[adapter.isClaimRow(row) ? 'claim' : 'other']++; s.settledPublish = true; }
      return update;
    } });
  }
  // src/app.js:660-663 + 559: once a send is confirmed the node's account history is read, and a confirmed row it lists is
  // marked `listed`, so the saved activity drops it (src/activity-storage.js keptActivity) instead of verifying it on every unlock.
  // One read at a time per session; confirmations arriving meanwhile cause one further read. Started after the check
  // returned, never awaited by it. A failed read changes nothing and shows nothing: the next confirmation or history view tries again.
  async function listConfirmed(s) {
    if (s.listing) { s.listAgain = true; return; }
    s.listing = true;
    try {
      do {
        s.listAgain = false;
        const page = await s.client.addrHistory({ limit: NODUS_HISTORY_LIMIT }, { signal: s.abort.signal }); current(s);
        if (markListed(s, page).changed) await persist(s).catch(error => { if (session === s) s.activityError = error.message; });
      } while (s.listAgain);
    } catch (error) { debugLog('nodus-history', 'list-read-failed', errorFields(error)); }
    finally { s.listing = false; }
  }
  // The "Sent from here" rows of this account under `page`; marks `listed` on the confirmed ones the page shows
  // (sentRowsToShow, shared with the web wallet and the other networks of this extension).
  function markListed(s, page) {
    const rows = s.rows.filter(row => row.chain === 'nodus' && row.address === s.addresses.nodus);
    const before = new Set(rows.filter(row => row.listed === true));
    const shown = sentRowsToShow(rows, { nodus: true, nodusPage: page });
    return { shown, changed: rows.some(row => row.listed === true && !before.has(row)) };
  }
  function localRows(s, page) { return rowsOf(markListed(s, page).shown); }
  // The main bucket's account history (one encrypted record, HISTORY_KEY, every chain of it under its own name) and its one write queue:
  // an Ethereum / Cellframe page (chainActivity) and the NODUS page (getHistory) go through here.
  function saveHistory(s, chain, page, check) {
    check(); s.history[chain] = page;
    return writeHistory(s, check);
  }
  // The history record: the pages and, under a key of their own, the coins the wallet proved (plan 9.3). Also written
  // after a proof round, when the pages did not change.
  function writeHistory(s, check) {
    const operation = writes.catch(() => {}).then(async () => {
      check();
      const saved = await storage.get(VAULT_KEY); check();
      if (saved[VAULT_KEY] !== s.vault) throw new Error('Wallet storage changed.');
      const whole = s.coinBook.size > 0 && s.addresses.nodus ? { ...s.history, [NODUS_COINS_KEY]: { address: s.addresses.nodus, readAt: Date.now(), coins: s.coinBook.toSaved() } } : s.history;
      if (s.coinBook.size > 0) s.coinBook.markSaved();
      const encrypted = await serializeHistory(s.id, whole, s.historyKey); check();
      await storage.set({ [HISTORY_KEY]: encrypted }); check();
    });
    writes = operation; return operation;
  }
  // A proof round of the listed coins has ended: what it proved is kept with the history record, and when the proven coins changed
  // the screens are told (walletStateChanged, state.nodusProofRound), so that "being checked" follows. `before`: how often the coin
  // book had moved when the round started. A round that changed nothing tells nobody (the screens read again only on a change).
  function proofsEnded(s, before) {
    if (session !== s || s.abort.signal.aborted) return;
    if (s.coinBook.dirty) void writeHistory(s, () => current(s)).catch(() => { /* kept at the next write */ });
    if (s.coinBook.moves !== before) { s.proofRound = (s.proofRound ?? 0) + 1; changed(s); }
  }
  // The coin list, and the key of the node that gave it: known only when the session was at the same node before and after the
  // question ('' otherwise). A node is marked for a coin it left out only by this key (src/nodus/coin-proofs.js proveCoins).
  async function listCoins(s) {
    const before = s.client.serverFingerprint?.() ?? '';
    const listing = await s.client.list({ signal: s.abort.signal }); current(s);
    return { listing, lister: before === (s.client.serverFingerprint?.() ?? '') ? before : '' };
  }
  // The proof of the listed coins in the background; returns at once.
  function startCoinProofs(s, { listing, lister }, coins = adapter.parseCoins(listing)) {
    if (!s.proofs) return;
    const before = s.coinBook.moves;
    void s.proofs.proveInBackground(coins, { complete: listing.truncated !== true, height: listing.tip ?? null, lister }).then(() => proofsEnded(s, before), () => { /* no proof: nothing changes */ });
  }
  const keptNodusHistory = s => s.history.nodus?.address === s.addresses.nodus ? s.history.nodus : null;
  function rowsOf(shown) {
    return shown
      .map(row => ({ hash: row.hash, to: row.to, amount: row.amount, symbol: row.symbol, status: row.status, note: row.note,
        kind: row.kind, name: row.name,
        ...(row.kind === 'evm' ? (() => { const text = evmActivityText(row); return { amountText: text.amount, detail: text.what }; })() : {}),
        createdAt: row.createdAt, canResubmit: canResubmit(row) }));
  }
  // `exceptOrigin`: the holds of that site are not counted (a new hold of the same site replaces them when it is stored).
  function heldInputs(s, exceptOrigin) {
    const locked = adapter.lockedInputs(s.rows);
    for (const held of adapter.quarantineLockRows(s.quarantined, s.releasedQuarantine)) for (const input of held.inputs) locked.add(input);
    // A transfer held for a swap request is not an Activity row yet; its coins stay reserved so that no other send
    // is built from them before it is sent or dropped (plan section 18 change 1).
    for (const review of s.reviews.values()) if (review.held?.origin !== exceptOrigin || exceptOrigin === undefined) for (const input of review.heldInputs ?? []) locked.add(input);
    return locked;
  }
  // A hold's reservation ends at its expiry height (send design 2026-09-25-web-wallet-nodus-send-design.md:386; the chain
  // accepts the envelope only while the tip is below `expiryHeight`, as checkHold uses it). Before a send preparation uses
  // heldInputs, while at least one unsent hold exists, the tip is read once; with a successfully read POSITIVE tip every
  // hold with tip >= expiryHeight is removed, so its coins are free again. A failed read or a tip of 0 changes nothing
  // (the reservations stay); no wall-clock estimate is used; with no hold no read is made.
  // `client` is the flow view a caller inside a user flow passes; the read is then part of that flow.
  async function releaseExpiredHolds(s, client = s.client) {
    if (![...s.reviews.values()].some(review => review.held)) return;
    let tip;
    // a VERIFIED height (plan 9.4: no coin is freed on the connected node's word); none verified: the reservations stay
    try { tip = (await adapter.coinView({ client, from: s.addresses.nodus, nodeList: s.nodeList })).tip; } catch { return; }
    current(s);
    if (tip <= 0n) return;
    for (const [id, review] of s.reviews) if (review.held && tip >= review.held.expiryHeight) s.reviews.delete(id);
  }
  function dropHolds(s, origin) {
    for (const [id, review] of s.reviews) if (review.held?.origin === origin) s.reviews.delete(id);
  }
  // src/app.js:107-142, 587, 1173: reconcile on connection/tracker updates and
  // every 15000 ms while quarantine remains. Monotonic pacing; one read at a
  // time; lock stops the timer and an old read cannot release or re-arm it.
  const QUARANTINE_READ_MS = 15000;
  function stopQuarantineTimer(s) { clearTimeout(s.quarantineTimer); s.quarantineTimer = undefined; }
  function quarantineActive(s) {
    return session === s && !lockCoordinator.isLocked && !s.abort.signal.aborted && s.client.state === 'ready'
      && s.quarantined.some(row => !s.releasedQuarantine.has(row));
  }
  function armQuarantineTimer(s) {
    if (s.quarantineTimer || !quarantineActive(s)) return;
    s.quarantineTimer = setTimeout(() => { s.quarantineTimer = undefined; void reconcileQuarantine(s); }, QUARANTINE_READ_MS);
  }
  function reconcileQuarantine(s) {
    if (!quarantineActive(s)) { stopQuarantineTimer(s); return Promise.resolve(); }
    if (s.quarantineReading) return s.quarantineReading;
    if (performance.now() - s.quarantineReadAt < QUARANTINE_READ_MS) { armQuarantineTimer(s); return Promise.resolve(); }
    s.quarantineReadAt = performance.now();
    s.quarantineReading = (async () => {
      try {
        // a VERIFIED height only (plan 9.4): the connected node's tip is never the word that frees a coin
        const view = await adapter.coinView({ client: s.client, from: s.addresses.nodus, nodeList: s.nodeList });
        if (!quarantineActive(s)) return;
        for (const row of s.quarantined) if (row.address === s.addresses.nodus && adapter.quarantineReleasable(row, view)) s.releasedQuarantine.add(row);
      } catch { /* unreadable: the locks stay */ }
      finally { s.quarantineReading = undefined; armQuarantineTimer(s); }
    })();
    return s.quarantineReading;
  }
  // src/app.js:2672-2690: discard only unreadable records; preserve readable
  // pending reservations. The background write queue replaces withActivityLock.
  function discardActivity(s) {
    const operation = writes.catch(() => {}).then(async () => {
      current(s);
      if (!(s.activityBlocked || s.quarantined.length)) return;
      const saved = await storage.get([VAULT_KEY, ACTIVITY_KEY]); current(s);
      const blocked = s.activityBlocked, previous = saved[ACTIVITY_KEY];
      const encrypted = blocked ? await serializeActivity(s.id, [], s.key, [])
        : await serializeWithoutQuarantined(previous, s.id, s.addresses, s.key, s.rows.map(row => ({ ...row })));
      const latest = await storage.get([VAULT_KEY, ACTIVITY_KEY]); current(s);
      if (saved[VAULT_KEY] !== s.vault || latest[VAULT_KEY] !== s.vault || latest[ACTIVITY_KEY] !== previous) throw new Error('Wallet or history changed. Unlock again before discarding history.');
      await storage.set({ [ACTIVITY_KEY]: encrypted }); current(s);
      if (blocked) { for (const row of s.rows) row.envelope?.fill(0); s.rows = []; }
      s.quarantined = []; s.releasedQuarantine.clear(); s.activityBlocked = false; s.activityError = undefined; stopQuarantineTimer(s);
      return 'Unreadable local history discarded; readable records and their held coins were kept. Check the account explorer before resending any previous payment.';
    });
    writes = operation; return operation;
  }
  function contract(s) {
    if (!s.contractAccount) throw new Error('Smart contracts are not available in this wallet version.');
    return s.contractAccount;
  }
  function contractArgs(args = []) {
    const value = typeof args === 'string' ? JSON.parse(args) : args;
    if (!Array.isArray(value)) throw new Error('Contract arguments must be an array.');
    return value;
  }
  function observeReceipt(s, sent) {
    s.receipts ??= new Map(); s.receipts.set(sent.intentId, sent.receipt);
    void sent.receipt.then(result => {
      if (session === s) s.contractOutcome = describeArgs(['Outcome'], [result]);
    }, error => { if (session === s) s.contractOutcome = error.message; });
  }
  function rememberReview(s, review) {
    try { current(s); } catch (error) { review.cancel(); throw error; }
    const id = String(++nextReview); s.reviews.set(id, review);
    return { id, to: review.to, amount: review.amount, symbol: review.symbol, kind: review.kind, recipientName: review.recipientName,
      fee: review.fee, review: review.review, expiresAt: review.expiresAt };
  }
  function assertActivity(s) {
    if (s.activityBlocked) throw new Error('Saved activity is unverified. Check the explorer and discard the unreadable history before sending.');
  }
  return {
    // Package 7a shares the existing authenticated Activity writer. Only the
    // background chain handlers receive this handle, never the trusted/site API.
    // src/app.js:202-225,2358-2362: one saved list for all chains, one write
    // queue; src/app.js:353-361: account-history cache under its own key.
    chainActivity(chain, networkId = 'mainnet') {
      if (!['ethereum', 'bsc', 'solana', 'tron', 'cellframe', 'algorand', 'soqucoin', 'splendor', 'asentum', 'ckb', 'xion', 'qtc', 'ixios'].includes(chain)) throw new Error('Unsupported chain.');
      const s = active();
      if (chain === 'ixios') { const address=getAddresses().ixios; if(!address) throw new Error('Ixios receive address is unavailable.'); s.addresses.ixios=address; }
      if (chain === 'cellframe') s.addresses.cellframe = getAddresses().cpunk;
      const check = () => { lockCoordinator.assertUnlocked(); current(s); s.assertReady?.(); };
      const network = chainNetwork(chain, networkId);
      if (['algorand', 'soqucoin', 'splendor', 'asentum', 'ckb', 'xion', 'qtc'].includes(chain)) {
        const address = getPqAddresses?.()[chain]?.[network.id];
        if (!address) throw new Error('PQ receive address is unavailable.');
        s.addresses[chain] = address;
      }
      if (network.id !== 'mainnet' || ['algorand', 'soqucoin', 'splendor', 'asentum', 'ckb', 'xion', 'qtc', 'ixios'].includes(chain)) {
        const key = `${chain}.${network.id}`;
        if (!s.networkActivities.has(key)) s.networkActivities.set(key,
          createNetworkActivity({ chain, network, session: (['algorand', 'soqucoin', 'splendor', 'asentum', 'ckb', 'xion', 'qtc', 'ixios'].includes(chain)) ? { ...s, addresses: { ...s.addresses } } : s, storage, current: check, onActivityChanged }));
        return s.networkActivities.get(key);
      }
      return {
        get client() { check(); return s.client; },
        error() { check(); return s.activityError ?? ''; },
        assertSendable() {
          check();
          if (s.activityBlocked) throw new Error('Saved activity is unverified. Check the explorer and discard the unreadable history before sending.');
        },
        rows() { check(); return s.rows.filter(row => row.chain === chain && row.address === s.addresses[chain]); },
        append(transfer, details) {
          check();
          if (transfer.chain !== chain || transfer.from !== s.addresses[chain]) throw new Error('Invalid activity owner.');
          const row = recordActivity(transfer, details); s.rows.push(row); return row;
        },
        persist() { check(); return persist(s); },
        history() { check(); const page = s.history[chain]; return page?.address === s.addresses[chain] ? page : null; },
        saveHistory(page) { return saveHistory(s, chain, page, check); },
      };
    },
    consumeNodusSeed,
    startNetwork,
    replaceVault(previous, value) { if (session?.vault === previous) session.vault = value; },
    assertVault(value) { const s = active(); assertActivity(s); if (s.vault !== value) throw new Error('Lock and unlock the saved wallet before changing its password.'); },
    readSharedVault: (method, fields) => sharedVaults.read(method, fields),
    prepareSharedVault: (method, fields) => sharedVaults.prepare(method, fields),
    async confirmSharedVault(id) { assertSendingMayGo(session); return sharedVaults.confirm(id); },
    cancelSharedVault: id => sharedVaults.cancel(id),
    async contractOperation(method, fields = {}) {
      const s = active(), account = contract(s); let value;
      if (method === 'account') value = { ...await account.account({ signal: s.abort.signal }), pending: account.waiting() };
      else if (method === 'ticket') value = await account.ticket(fields.ticketId, { signal: s.abort.signal });
      else if (method === 'simulate' || method === 'estimate') {
        const args = { ...fields, data: Uint8Array.from(fields.data ?? []), valueWei: BigInt(fields.valueWei ?? '0') };
        if (args.gas !== undefined) args.gas = BigInt(args.gas);
        value = await account[method](args, { signal: s.abort.signal });
      } else throw new Error('Unknown smart-contract read.');
      current(s); return value;
    },
    async getContractReceipt(intentId) {
      const s = active(), promise = s.receipts?.get(intentId);
      if (!promise) throw new Error('No smart-contract receipt is being tracked for this transaction.');
      const result = await promise; current(s); return result;
    },
    getAddressBook() { const s = active(); return { entries: s.addressBook.map(entry => ({ ...entry })), note: s.addressBookNote ?? '' }; },
    async getStakingOverview() { const s = active(); const view = await adapter.stakingOverview({ client: s.client, from: s.addresses.nodus }); current(s); return view; },
    async prepareStake(kind, params) {
      const s = active(); assertActivity(s);
      if (!['delegate', 'undelegate', 'stake'].includes(kind)) throw new Error('Unknown staking action.');
      await releaseExpiredHolds(s);
      return rememberReview(s, await adapter.prepareStake({ ...params, kind, client: s.client, from: s.addresses.nodus, locked: heldInputs(s) }));
    },
    // The chain name this unlocked session has confirmed for `address` (a lookup answered it), or '', for the site
    // account answer. Without a confirmed name and with the connection ready, it starts this session's own-name read (or
    // joins the one in flight) and waits for it, so a site's first connect carries the name; the read is one module
    // call, bounded by the module's request timeout. A connection that is not ready, a failed read or an answer of no
    // name gives '' (the site shows the address); a confirmed name is answered at once.
    async accountName(address) {
      const s = session;
      if (!s || s.addresses?.nodus !== address) return '';
      const kept = confirmedOwnName(s, address);
      if (kept || s.client?.state !== 'ready') return kept;
      // Without a confirmed name the first answer waits for the NODE'S answer only (one lookup), never for the proof, which can take
      // a block or more: a name from an entry node (sameEntryNode) goes to the site, from any other node the answer goes without a
      // name. The proof goes on in the background; only a proven answer becomes the confirmed name and is kept (keepOwnName). Once a
      // proof has shown the name to be false, no node's word gives a site a name for the rest of the session.
      void warmOwnName(s);
      const heard = await s.ownNameHeard;
      if (session !== s) return '';
      return confirmedOwnName(s, address) || (heard?.found && heard.entry && !s.ownNameDisproven ? heard.name : '');
    },
    async getOwnName() {
      // A name this session already confirmed for this address is answered at once; the network read runs in the
      // background and refreshes the kept name. Without a kept name the read below waits for the network as before.
      lockCoordinator.assertUnlocked();
      if (session) { current(session); const kept = confirmedOwnName(session, session.addresses.nodus); if (kept) { refreshOwnName(session); return { found: true, name: kept }; } }
      const s = active(); const own = await readOwnName(s); current(s);
      // The answer is saved (or the kept name removed) before it is returned, so the record already holds it when the page sees it.
      await keepOwnName(s, own); return own;
    },
    async getNamePrices() { const s = active(); const value = adapter.parseNamePrices(await s.client.namePrices()); current(s); return { ...value, text: adapter.namePriceList(value.prices) }; },
    async quoteName(name) { const s = active(); const value = await adapter.nameQuote({ client: s.client, from: s.addresses.nodus, name, signal: s.abort.signal }); current(s); return value; },
    async prepareName(name) { const s = active(); assertActivity(s); await releaseExpiredHolds(s); return rememberReview(s, await adapter.prepareName({ client: s.client, from: s.addresses.nodus, name, locked: heldInputs(s) })); },
    async getClaimStatus() {
      const s = active(), status = await adapter.claimStatus({ client: s.client, from: s.addresses.nodus, signal: s.abort.signal }); current(s);
      const unresolved = s.rows.some(row => row.address === s.addresses.nodus && adapter.isClaimRow(row) && !terminal(row.status));
      return { ...status, claimable: status.claimable && !unresolved };
    },
    async prepareClaim() { const s = active(); assertActivity(s); return rememberReview(s, await adapter.prepareClaim({ client: s.client, from: s.addresses.nodus })); },
    setAddressBook(entries) {
      const s = active(), next = checkAddressBook(entries);
      const job = writes.catch(() => {}).then(async () => {
        current(s); const value = await serializeAddressBook(s.id, next, s.addressBookKey); current(s);
        const saved = await storage.get(VAULT_KEY); current(s);
        if (saved[VAULT_KEY] !== s.vault) throw new Error('Wallet storage changed.');
        await storage.set({ [ADDRESS_BOOK_KEY]: value }); current(s); s.addressBook = next; s.addressBookNote = '';
      }); writes = job; return job;
    },
    async checkLiveness() { const s = active(); if (s.client.state === 'ready') await s.client.checkLiveness(); },
    // A failed RPC call (debug line `rpc call … outcome=error`, src/rpc-transport.js) as one line of this log, so the copied log
    // names the host, method, duration and error name or status. The text is the debug line without its "nodus-debug <time>"
    // prefix: that line is built without URL path, parameters or address (src/debug-log.js). Successful calls write nothing.
    noteDebugLine({ area, event, line }) {
      // While no wallet session is unlocked nothing is written: a call aborted by lock fails after log.clear() and must not refill it.
      if (!session || area !== 'rpc' || event !== 'call' || typeof line !== 'string' || !/ outcome=error(?: |$)/.test(line)) return;
      const text = line.slice(line.indexOf(` ${area} ${event}`) + 1);
      log.log('net', text, { error: true });
    },
    getSessionLog() { return { entries: log.entries(), running: log.running(), startedAt: log.startedAt }; },
    getKeptBalances() {
      const s = active();
      return Object.fromEntries(Object.entries(s.kept).map(([key, value]) => [key, { ...value, units: value.units.toString(),
        ...(value.price ? { price: { units: value.price.units.toString(), observedAt: value.price.observedAt } } : {}) }]));
    },
    keepBalances(entries) {
      const s = active();
      const job = writes.catch(() => {}).then(async () => {
        current(s);
        const value = await serializeBalances(s.id, entries, s.balancesKey); current(s);
        const checked = await parseBalances(value, s.id, s.balancesKey); current(s);
        const saved = await storage.get(VAULT_KEY); current(s);
        if (saved[VAULT_KEY] !== s.vault) throw new Error('Wallet storage changed.');
        await storage.set({ [BALANCES_KEY]: value }); current(s); s.kept = checked;
      });
      writes = job; return job;
    },
    getChainHistory(chain, options) {
      const s = active();
      s.chainHistory ??= createChainHistory({ getActivity: name => this.chainActivity(name), getAddresses,
        signal: s.abort.signal, assertCurrent: () => { lockCoordinator.assertUnlocked(); current(s); } });
      return s.chainHistory.getHistory(chain, options);
    },
    // A network bucket restores its saved rows asynchronously (`ready`); the main bucket has no such step. Wait for it so a
    // first call after unlock returns the saved rows, not an empty list.
    async getChainLocalHistory(chain, networkId = 'mainnet') { const activity = this.chainActivity(chain, networkId); await activity.ready; return activity.rows().map(publicActivityRow); },
    async abandonActivity(chain, hash, networkId = 'mainnet') {
      if (!['ethereum', 'bsc', 'solana', 'tron'].includes(chain)) throw new Error('This activity cannot be abandoned.');
      const activity = this.chainActivity(chain, networkId); await activity.ready;
      const row = activity.rows().find(row => row.hash === hash);
      if (!row || terminal(row.status)) throw new Error('This activity cannot be abandoned.');
      row.status = 'abandoned'; row.note = 'Marked abandoned by you; the network may still include it. Check the explorer.';
      await activity.persist();
    },
    getAccount() {
      const s = active(), publicKey = s.client.publicKey;
      if (typeof publicKey !== 'string' || !/^[0-9a-f]{5184}$/.test(publicKey)) throw new Error('Nodus site signing is not available in this wallet build.');
      return { address: s.addresses.nodus, publicKey: `0x${publicKey}` };
    },
    async signMessage(origin, params) {
      // Surface only: pinned MetaMask eth-json-rpc-middleware 24.0.2
      // dist/wallet.mjs:257-297 (personal_sign [message, account], including
      // recognizable reversed ordering). Nodus's address replaces EVM's.
      if (!getPermittedAccounts(origin).length) throw providerErrors.unauthorized();
      if (!Array.isArray(params) || params.length < 2) throw rpcErrors.invalidInput();
      const resemblesAddress = value => typeof value === 'string' && /^[0-9a-f]{128}$/i.test(value);
      const reversed = resemblesAddress(params[0]) && !resemblesAddress(params[1]);
      const from = reversed ? params[0] : params[1], data = reversed ? params[1] : params[0];
      if (!resemblesAddress(from) || !data || typeof data !== 'string') throw rpcErrors.invalidParams('Invalid site message.');
      const account = from.toLowerCase(), s = active();
      const assertCurrent = () => {
        current(s); lockCoordinator.assertUnlocked(); s.assertReady?.();
        if (account !== s.addresses.nodus || !getPermittedAccounts(origin).some(item => item.address === account && item.publicKey === `0x${s.client.publicKey}`)) throw providerErrors.unauthorized();
      };
      assertCurrent();
      // SignatureController 39.2.10 dist/utils/normalize.cjs:42-53:
      // nonempty hex is bytes; "0x" and other strings use UTF-8.
      // @metamask/utils 12.0.0 dist/hex.js:168-173 strips 0x and 0X.
      // eth-sig-util 9.0.0 dist/utils.js:46-49 -> @ethereumjs/util
      // 8.1.0 dist/bytes.js:145-149 left-pads odd hex before decoding.
      const stripped = data.startsWith('0x') || data.startsWith('0X') ? data.slice(2) : data;
      const message = Uint8Array.from(/^[0-9A-Fa-f]+$/gu.test(stripped)
        ? Buffer.from(stripped.length % 2 ? `0${stripped}` : stripped, 'hex') : Buffer.from(data, 'utf8'));
      // Decision 2026-10-28-extension-nodus-site-signing.md, 2026-10-29:
      // 64 KiB of decoded bytes, refused before any approval is created.
      if (message.length > 65536) {
        message.fill(0);
        throw rpcErrors.invalidParams('Site messages must not exceed 65536 bytes.');
      }
      const hex = `0x${Buffer.from(message).toString('hex')}`;
      // MetaMask ui/pages/confirmations/components/confirm/info/personal-sign/
      // personal-sign.tsx:45-50, 139-164 + ui/helpers/utils/util.js:707-719,
      // 825-836: textContent-equivalent text, format characters escaped,
      // 32-byte values shown as hex. Buffer replaces malformed UTF-8, as
      // hexToText does in the reference. The window shows this text only; the bytes
      // that are signed stay in requestData.data and are not displayed.
      const text = message.length === 32 ? hex : Buffer.from(message).toString('utf8').replace(/\p{Cf}/gu,
        char => `\\u${char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`);
      const accountName = confirmedOwnName(s, account);
      if (!accountName) warmOwnName(s);
      try {
        // Same locked refusal as evm.js capture()/approved(): assert before
        // approval and after each await; client.lock rejects queued/in-flight work.
        await approvals.controller.addAndShowApprovalRequest({ origin, type: 'nodus_signMessage', requestData: { account, accountName, data: hex, text } });
        assertCurrent();
        const signature = await s.client.siteSignMessage({ origin, message }, { signal: s.abort.signal, assertCurrent });
        try {
          assertCurrent();
          if (!(signature instanceof Uint8Array) || signature.length !== 4627) throw new Error('Invalid Nodus signature.');
          return `0x${Buffer.from(signature).toString('hex')}`;
        } finally { if (signature instanceof Uint8Array) signature.fill(0); }
      } finally { message.fill(0); }
    },
    // ---- The NODUS side of a swap or a liquidity add (plan 2026-11-08-swap-bot-plan.nodus1.md section 18 change 1;
    // givens items 30, 84, 88). A native NODUS transfer to the address the site names is built and signed with the
    // existing builder (adapters/nodus.js prepare, which returns both ids, send-module.js:386-391) and KEPT UNSENT; the
    // site gets its wire id and the builder's chain id for the request text (6.4.4). The held transfer is sent only
    // by sendHeld(), which swap.js calls after the signed request reached the bot. One hold per site origin (a new
    // hold of the same origin drops the earlier one); every hold is dropped with the session, so a lock or a
    // reconnect leaves nothing to send. Choice of this build: the hold lives in `s.reviews`, which the lock and the
    // reconnect already clear, and its coins join `heldInputs` while it waits.
    async holdTransfer(origin, params) {
      // The same refusals as nodus_signMessage: no granted Nodus account for this origin, or a locked wallet.
      if (!getPermittedAccounts(origin).length) throw providerErrors.unauthorized();
      const request = Array.isArray(params) && params.length === 1 ? params[0] : undefined;
      if (!request || typeof request !== 'object' || Object.keys(request).some(key => !['account', 'to', 'amount'].includes(key))) {
        throw rpcErrors.invalidParams('Expected one object with account, to and amount.');
      }
      const isAddress = value => typeof value === 'string' && /^[0-9a-f]{128}$/i.test(value);
      if (!isAddress(request.account) || !isAddress(request.to)) throw rpcErrors.invalidParams('account and to must be Nodus addresses of 128 characters.');
      if (typeof request.amount !== 'string' || !/^[1-9]\d{0,19}$/.test(request.amount) || BigInt(request.amount) > 2n ** 64n - 1n) {
        throw rpcErrors.invalidParams('amount must be a decimal string of NODUS units, above zero.');
      }
      const account = request.account.toLowerCase(), s = active();
      const assertCurrent = () => {
        current(s); lockCoordinator.assertUnlocked(); s.assertReady?.();
        if (account !== s.addresses.nodus || !getPermittedAccounts(origin).some(item => item.address === account && item.publicKey === `0x${s.client.publicKey}`)) throw providerErrors.unauthorized();
      };
      assertCurrent();
      if (s.activityBlocked) throw new Error('Saved activity is unverified. Check the explorer and discard the unreadable history before sending.');
      // At most one hold is being made per wallet session (my choice: a second call is refused, not queued, because
      // the first waits for the user's approval and a queue would hang behind it). The earlier holds of this site are
      // dropped only when the new one is stored, so two calls can never both be stored for one site.
      if (s.holding) throw rpcErrors.internal('A hold is already being made. Finish or reject it first.');
      s.holding = true;
      const holdElapsed = stopwatch();
      debugLog('nodus-hold', 'started', { origin });
      try {
      // The builder's own answer carries the wire id and the chain id; prepare() keeps them inside, so the
      // client it builds with is wrapped to read that answer back unchanged.
      let built;
      // One user flow for the tip read and the whole preparation: no background call starts between their steps.
      // It ends before the approval window below, so background work runs while the user decides.
      const prepared = await s.client.userFlow(async view => {
        await releaseExpiredHolds(s, view);
        const client = new Proxy(view, { get(target, property) {
          const value = Reflect.get(target, property, target);
          if (property === 'buildAndSign') return async (...args) => { built = await value.apply(target, args); return built; };
          return typeof value === 'function' ? value.bind(target) : value;
        } });
        return adapter.prepare({ client, from: s.addresses.nodus, to: request.to.toLowerCase(), amount: formatRaw(BigInt(request.amount)),
          tokenId: NODUS_ASSET.tokenId, locked: heldInputs(s, origin) });
      });
      assertCurrent();
      const wireId = built?.wireId, chainId = built?.decoded?.chainId;
      if (typeof wireId !== 'string' || !/^[0-9a-f]{128}$/.test(wireId) || typeof chainId !== 'string' || !/^[0-9a-f]{64}$/.test(chainId) ||
        !Array.isArray(built.decoded.inputs)) throw new Error('The Nodus module gave no transfer id. Nothing was held.');
      const expiryHeight = BigInt(prepared.expiryHeight);
      // prepare() decoded the signed bytes and refused any difference from the request (recipient, amount, token).
      debugLog('nodus-hold', 'approval-shown', { origin, transfer: wireId, ms: holdElapsed() });
      const approvalElapsed = stopwatch();
      try {
        await approvals.controller.addAndShowApprovalRequest({ origin, type: SWAP_PAYMENT_APPROVAL, requestData: { account, title: 'Hold a NODUS payment for a swap',
          rows: [...prepared.review, ['Transfer ID', wireId]],
          note: 'Signing this payment does not send it. It is sent only after the bot has received your signed request.' } });
      } catch (error) { debugLog('nodus-hold', 'approval-rejected', { origin, transfer: wireId, ms: approvalElapsed(), ...errorFields(error) }); throw error; }
      debugLog('nodus-hold', 'approval-approved', { origin, transfer: wireId, ms: approvalElapsed() });
      assertCurrent();
      // Coins another hold or a send took while the user decided make this transfer unusable.
      const takenMeanwhile = heldInputs(s, origin);
      if (built.decoded.inputs.some(input => takenMeanwhile.has(input))) throw new Error('Your coins changed while the payment was being prepared. Nothing was held.');
      dropHolds(s, origin);
      const id = String(++nextReview);
      let reached = false;
      s.reviews.set(id, { chain: 'nodus', from: s.addresses.nodus, to: prepared.to, amount: prepared.amount, symbol: prepared.symbol, tokenId: prepared.tokenId,
        endpoint: undefined, fee: prepared.fee, expiresAt: prepared.expiresAt, held: { origin, account, to: prepared.to, amount: BigInt(request.amount), wireId, chainId, expiryHeight },
        heldInputs: [...built.decoded.inputs], cancel() {},
        // Once the pending record is durable (onBroadcast returned) the envelope is about to leave: a later failure
        // is marked `broadcastReached`, so swap.js reports the payment as unknown, whatever the wallet state became.
        async confirm(onBroadcast) {
          try { return await prepared.send(async details => { await onBroadcast(details); reached = true; }); }
          catch (error) { if (reached && error && typeof error === 'object') error.broadcastReached = true; throw error; }
        } });
      debugLog('nodus-hold', 'stored', { origin, hold: id, transfer: wireId, ms: holdElapsed() });
      return { holdId: id, transferId: wireId, chainId, expiryHeight: expiryHeight.toString(), account };
      } catch (error) { debugLog('nodus-hold', 'failed', { origin, ms: holdElapsed(), ...errorFields(error) }); throw error;
      } finally { s.holding = false; }
    },
    // What swap.js checks a request text against: the hold's own values, never the site's.
    getHold(origin, holdId) {
      const s = active(), review = typeof holdId === 'string' ? s.reviews.get(holdId) : undefined;
      if (!review?.held || review.held.origin !== origin) throw rpcErrors.invalidParams('This payment is not held for this site. Hold it again.');
      return { ...review.held };
    },
    cancelHold(origin, holdId) {
      const s = session; if (!s) return;
      const review = s.reviews.get(holdId);
      if (review?.held?.origin === origin) s.reviews.delete(holdId);
    },
    // Whether the held transfer can still be sent: the wallet is unlocked, the site's account is the held one (the
    // signMessage check) and the transfer is not past its expiry. The envelope expires at its signed height (the chain
    // accepts it in blocks up to that height, nodus_v2_spend.h:413-416), so it is usable only while the node's tip is
    // below it; a tip that cannot be read counts as not usable (the user tries again). An expired hold is dropped.
    // Returns the hold's values.
    async checkHold(origin, holdId) {
      const held = this.getHold(origin, holdId), s = active();
      const assertCurrent = () => {
        current(s); lockCoordinator.assertUnlocked(); s.assertReady?.();
        if (held.account !== s.addresses.nodus || !getPermittedAccounts(origin).some(item => item.address === held.account && item.publicKey === `0x${s.client.publicKey}`)) throw providerErrors.unauthorized();
      };
      assertCurrent();
      let tip;
      // A tip of 0 is handled like an unreadable tip (adapters/nodus.js:126 refuses height 0 when building).
      try { tip = adapter.parseTip((await s.client.userFlow(view => view.list({ signal: s.abort.signal }))).tip); if (tip <= 0n) throw new Error('tip 0'); }
      catch { s.reviews.delete(holdId); throw new Error('The current Nodus block height could not be read. The held payment was dropped; nothing was sent.'); }
      assertCurrent();
      if (tip >= held.expiryHeight) { s.reviews.delete(holdId); throw new Error(`The held payment expired at block ${held.expiryHeight} (the chain is at block ${tip}). Nothing was sent.`); }
      return held;
    },
    // Sends the held transfer, after the same check; used only once the signed request reached the bot.
    async sendHeld(origin, holdId) {
      const s = active();
      assertSendingMayGo(s);
      // One user flow for the check, the record and the submission: no background call starts between them.
      return s.client.userFlow(async () => {
        const held = await this.checkHold(origin, holdId);
        const hash = await this.confirmSend(holdId);
        return { intentId: hash, transferId: held.wireId };
      });
    },
    reconcileQuarantine() { return session ? reconcileQuarantine(session) : Promise.resolve(); },
    async discardActivity() {
      const s = active(), message = await discardActivity(s);
      for (const activity of s.networkActivities.values()) await activity.discard();
      // src/app.js:2689: use the unchanged recovery message for testnets too.
      return message ?? 'Unreadable local history discarded; readable records and their held coins were kept. Check the account explorer before resending any previous payment.';
    },
    // The saved wallet is deleted: so is the light store of the extension (plan 6.3). The session has ended (the vault
    // deletion locks the wallet first), so its light client no longer holds the store. Never throws: a failure is logged.
    async forgetLightStore() {
      try {
        if (session) lock();
        // the list of the session that just ended lets go of the store first: a deletion beside an open
        // connection is refused
        await endingNodeList;
        await deleteNodeStore();
      } catch (error) { debugLog('nodus', 'light-store-delete-failed', errorFields(error)); }
    },
    getState() { return { state: session?.retryTimer ? 'connecting' : session?.client.state ?? 'locked', connection: session?.connection ?? 0, tokens: nodusTokens(session?.client.tokenPins()), historyReadable: session?.client.historyReadable ?? false,
      stakeable: session?.client.stakeable ?? false, nameable: session?.client.nameable ?? false, registrable: session?.client.registrable ?? false,
      claimable: session?.client.claimable ?? false, vaultable: session?.client.vaultable ?? false,
      evmBuildable: session?.client.evmBuildable ?? false, evmReadable: session?.client.evmReadable ?? false,
      publicKey: session?.client.publicKey ? `0x${session.client.publicKey}` : undefined,
      // The node list's status for the box "Nodus nodes" and the notices (src/nodus/node-book.js status()); null while locked.
      nodes: session?.nodeList?.status() ?? null,
      // src/app.js:2559: recovery is offered only for the unlock-time read problem or quarantine.
      activityError: session?.activityBlocked ? session.activityError : [...(session?.networkActivities.values() ?? [])].find(activity => activity.blocked)?.error() ?? '', quarantinedCount: session?.quarantined.length ?? 0,
      // The own chain name kept from the last use, shown at once as an unconfirmed name until a lookup answers (the
      // signature window never uses it: confirmedOwnName). Empty while locked.
      keptOwnName: keptOwnNameOf(session) }; },
    // How many claims / other transactions of this session's tracker went from non-final to final (see track).
    // How many proof rounds of the listed coins ended with a change in this session (proofsEnded); a counter that only rises.
    getProofRound() { return session?.proofRound ?? 0; },
    getSettled() { return { claim: session?.settled.claim ?? 0, other: session?.settled.other ?? 0 }; },
    async getBalances() {
      const s = active(); track(s);
      const before = s.coinBook.moves;
      const rows = await adapter.balances('nodus', s.addresses.nodus, undefined, { client: s.client, signal: s.abort.signal, proofs: s.proofs });
      if (s.coinBook.dirty) void writeHistory(s, () => current(s)).catch(() => { /* kept at the next write */ });
      // the proof round that read started runs in the background; its end is kept and told (proofsEnded)
      void s.proofs?.idle().then(() => proofsEnded(s, before), () => { /* no proof: nothing changes */ });
      current(s); return rows;
    },
    // The notice "funds received" needs BOTH: a received line of the account history AND a coin the wallet proved for it (plan section
    // 9, rows "New incoming coin", "Account history", "Notices of the extension"). The page and the coin list are read, the coins are
    // proven in the background, the lines are marked (markProvenIncoming, which hands out the coin that stands for a line) and a line
    // is told when it is a received line (`dir: 'in'`), proven, and its coin is not the wallet's own and not in the session's
    // baseline; each coin once (the id is the key; src/background/incoming-notifications.js keeps the told ones).
    //   - an invented line has no coin: nothing; a coin with no line (its own change from another device with the same words has
    //     none): nothing; a second line for one coin: nothing (a coin stands for one line).
    //   - An old coin is never told as new. The session begins to watch at `s.watchFrom`: the light client's verified height when it
    //     has one, else the listing's tip. A line counts only when its block is ABOVE it, and the first read tells nothing. The
    //     baseline also holds the coins of the first listing and of the saved book. So a coin that a cut first list left out, or that
    //     a node held back, and that shows up later with its old block, is not told.
    //   - WHAT STAYS: the coin's leaf holds no block number, so a node that hides a coin from a device that never saw it can name a
    //     LATER block for it; the coin is there all the same (it is proven), and only the block in the line is the node's word.
    // After a restart of the service worker the wallet is locked; unlocking begins a new watch (a new baseline and a new height), so a
    // coin told before is in it and is not told twice. A coin proven and saved but not told when the worker stopped is not told
    // afterwards. -> [{ id, amount: '1.5 NODUS' }]
    async getIncomingCoins() {
      const s = active();
      const read = await listCoins(s), listing = read.listing;
      const page = await s.client.addrHistory({ limit: NODUS_HISTORY_LIMIT }, { signal: s.abort.signal }); current(s);
      const coins = adapter.parseCoins(listing), first = s.watchFrom === undefined;
      if (first) {
        const verified = await s.nodeList?.withLight?.(light => light.newestVerified(), { check: 'never' }).catch(() => null);
        current(s);
        const tip = verified?.ok && Number.isSafeInteger(verified.value) && verified.value > 0 ? verified.value : Number(listing.tip);
        s.watchFrom = Number.isSafeInteger(tip) ? tip : Infinity;     // no height known: nothing is told
        s.coinBaseline = new Set([...coins.map(coin => coin.nullifier), ...[...s.coinBook.entries()].map(([id]) => id)]);
      }
      startCoinProofs(s, read, coins);
      if (first) return [];
      const rows = markProvenIncoming(page.entries.map(entry => nodusHistoryRow(entry, { tokens: nodusTokens(s.client.tokenPins()) })), s.coinBook);
      const told = [];
      for (const row of rows) {
        if (row.dir !== 'in' || row.proven !== true || typeof row.coin !== 'string' || s.coinBaseline.has(row.coin)) continue;
        const block = Number(row.height), coin = s.coinBook.get(row.coin);
        if (!Number.isSafeInteger(block) || block <= s.watchFrom || !coin || coin.own || coin.tokenId !== NODUS_TOKEN_ID) continue;
        told.push({ id: row.coin, amount: row.amount });
      }
      return told;
    },
    async getCpunkBalance() {
      const s = active();
      const result = await readCpunk({ address: getAddresses().cpunk, signal: s.abort.signal }); current(s); return result;
    },
    async getIxiosBalance(networkId = 'mainnet') {
      const s = active(), address = getAddresses().ixios;
      if (!address) throw new Error('Ixios address unavailable. Lock and reopen your wallet to retry.');
      const result = await readIxiosBalance(address, ixiosNetwork(networkId).endpoint, { signal: s.abort.signal, networkId }); current(s); return result;
    },
    async prepareSend({ to, amount, tokenId } = {}) {
      const s = active();
      if (s.activityBlocked) throw new Error('Saved activity is unverified. Check the explorer and discard the unreadable history before sending.');
      // One user flow for the tip read and the preparation (prepareTransfer opens its own on the view).
      const review = await s.client.userFlow(async client => {
        await releaseExpiredHolds(s, client);
        return prepareTransfer({ wallet: { addresses: s.addresses, nodusClient: client }, chain: 'nodus',
          asset: { chain: NODUS_ASSET.chain, tokenId }, to, amount, nodusLocked: heldInputs(s) });
      });
      current(s);
      const id = String(++nextReview); s.reviews.set(id, review);
      return { id, to: review.to, amount: review.amount, symbol: review.symbol, tokenId: review.tokenId,
        fee: review.fee, expiresAt: review.expiresAt, review: review.review };
    },
    async readContract({ action, address, abi, fn, args, ticketId, value = '0' } = {}) {
      const s = active(), account = contract(s); let result;
      if (action === 'account') {
        const balance = await account.account({ signal: s.abort.signal });
        result = { address: account.displayAddress, balance: `${formatWei(balance.balanceWei)} NODUS`, nonce: balance.nonce,
          height: balance.height, pending: account.waiting(), outcome: s.contractOutcome ?? '' };
      } else if (action === 'ticket') result = await account.ticket(ticketId, { signal: s.abort.signal });
      else {
        const loaded = new Contract({ account, address, abi });
        if (action === 'read') result = await loaded.read(fn, contractArgs(args), { signal: s.abort.signal });
        else if (action === 'estimate') result = await loaded.estimate(fn, contractArgs(args), { valueWei: parseWei(value) });
        else throw new Error('Unknown smart-contract read.');
      }
      current(s); return describeArgs(['Result'], [result]);
    },
    async prepareContract({ action, amount, dest, ticketId, address, abi, fn, args, bytecode, value = '0' } = {}) {
      const s = active(), account = contract(s);
      requireSavedForEvm(Boolean(s.vault && s.key));
      if (s.activityBlocked) throw new Error('Saved activity is unverified. Check the explorer and discard the unreadable history before sending.');
      await releaseExpiredHolds(s);
      let review;
      if (action === 'deposit') review = await account.deposit(parseRaw(amount));
      else if (action === 'withdraw') review = await account.withdraw(parseRaw(amount), dest || s.addresses.nodus);
      else if (action === 'redeem') review = await account.redeem(ticketId, dest || s.addresses.nodus);
      else if (action === 'call') review = await new Contract({ account, address, abi }).prepareSend(fn, contractArgs(args), { valueWei: parseWei(value) });
      else if (action === 'deploy') review = await Contract.prepareDeploy({ account, bytecode, abi, args: contractArgs(args), valueWei: parseWei(value) });
      else throw new Error('Unknown smart-contract action.');
      if (session !== s) { review.cancel(); throw new Error('Wallet is locked.'); }
      const id = String(++nextReview); s.reviews.set(id, { ...review, kind: 'contract' });
      const d = review.decoded;
      return { id, intentId: review.intentId, review: review.review, expiresAt: review.expiresAt,
        decoded: { op: d.op, amount: d.amount.toString(), fee: d.fee.toString(), valueWei: d.valueWei.toString(), dest: d.dest } };
    },
    cancelSend(id) { const s = active(); s.reviews.get(id)?.cancel(); s.reviews.delete(id); },
    async confirmSend(id) {
      const s = active();
      assertSendingMayGo(s);
      // A held transfer was just checked by checkHold; any other confirm releases expired holds first, while the
      // review is still in the map (its inputs stay reserved during the read).
      // The read is a user flow of its own, ended before the review's confirm: stake, name and contract reviews submit
      // through the top-level client, whose calls would never start inside an open flow.
      if (s.reviews.get(id) && !s.reviews.get(id).held) await s.client.userFlow(view => releaseExpiredHolds(s, view));
      const review = s.reviews.get(id);
      if (!review) throw new Error('This review is already closed.');
      s.reviews.delete(id); let record;
      try {
        const result = await review.confirm(async details => {
          current(s);
          // The same pending-input rule as adapter.prepare, rechecked when a
          // second wallet window confirms a review built before the first sent.
          const locked = heldInputs(s);
          if (details.inputs.some(input => locked.has(input))) throw new Error('Your coins are held by a pending send. Wait for it to be included or to expire.');
          if (review.kind === 'contract') {
            // src/app.js:1241-1266 / src/evm/ui.js:143-147: the durable
            // self-address marker reserves the account; value and fee stay separate in UI.
            const d = review.decoded, own = s.addresses.nodus;
            record = recordActivity({ chain: 'nodus', from: own, to: own, symbol: 'NODUS', amount: formatRaw((d.op === 'deposit' ? d.amount : 0n) + d.fee) }, details);
            Object.assign(record, { kind: 'evm', evmTitle: d.op, evmOp: d.op,
              evmMoved: d.op === 'call' || d.op === 'create' ? formatWei(d.valueWei) : formatRaw(d.amount), evmFee: formatRaw(d.fee), evmTo: d.dest });
            // src/app.js:1241-1266: signed before persistence and submission.
            record.note = 'Smart-contract transaction signed; sending.';
          } else record = recordActivity(review, details);
          s.rows.push(record);
          try { await persist(s); current(s); }
          catch (error) {
            if (review.kind === 'contract' && session === s) { s.rows = s.rows.filter(row => row !== record); record = undefined; }
            throw error;
          }
        });
        const hash = review.kind === 'contract' ? result.intentId : result;
        if (review.kind === 'contract') observeReceipt(s, result);
        current(s); record.note = NODUS_SUBMITTED_NOTE; track(s);
        // Match the Connect site's native-NODUS card: use the signed wire
        // identifier, not the returned intent identifier; token sends have
        // no native-NODUS card (src/app.js confirm-send).
        if (!review.kind && review.tokenId === NODUS_ASSET.tokenId && record.wire) onSent?.({ to: review.to, amount: review.amount, wire: record.wire, intentId: hash });
        return hash;
      } catch (error) {
        if (error.sent) observeReceipt(s, error.sent);
        if (record && session === s) {
          if (!keepBusyEnvelope(record, error)) { record.status = 'unknown'; record.note = NODUS_UNCERTAIN_NOTE; }
          track(s);
          // src/app.js:2389-2412: only an existing record gets the Activity
          // outcome note. A serializable flag carries that fact to the UI.
          throw rpcErrors.internal({ message: error.message, data: { activityTracked: true } });
        }
        throw error;
      }
    },
    async resubmit(hash) {
      const s = active(), row = s.rows.find(row => row.chain === 'nodus' && row.hash === hash);
      await persist(s); current(s);
      // the module sends the bytes it kept when the user confirmed; only the intent id crosses (plan 6.4 point 5)
      const result = await resubmitKept(row, intentId => s.client.resend({ intentId, session: 0 })); current(s); track(s);
      return { outcome: result.outcome, message: result.message ?? result.error?.message ?? '' };
    },
    async getHistory() {
      const s = active(); track(s);
      let page, readAt, failure;
      try { page = await s.client.addrHistory({ limit: NODUS_HISTORY_LIMIT }, { signal: s.abort.signal }); current(s); readAt = Date.now(); }
      catch (error) {
        // A failed read shows the page kept from an earlier read (a saved wallet keeps it encrypted, activity-storage.js parseHistory)
        // with the failure named; with none kept the failure goes to the caller as before.
        current(s);
        const kept = keptNodusHistory(s);
        if (!kept) throw error;
        ({ page, readAt } = kept); failure = error;
      }
      // The coins the node lists are proven before a received line counts (plan 9, row "New incoming coin"). This call never
      // waits for the proof: the lines it returns are "being checked" and the proof runs in the background; the screen is told
      // when it has ended with a change (proofsEnded). A proof that cannot be had leaves the lines "being checked".
      try {
        startCoinProofs(s, await listCoins(s));
      } catch { current(s); }
      const { shown, changed } = markListed(s, page);
      // rows the page now lists leave the saved activity (src/app.js:559 then the save)
      if (changed) await persist(s).catch(error => { if (session === s) s.activityError = error.message; });
      current(s);
      // The page just read is kept for the next opening; a failed keep is said, the page still shows.
      let keepError = '';
      if (!failure) {
        try { await saveHistory(s, 'nodus', { address: s.addresses.nodus, readAt, page }, () => { lockCoordinator.assertUnlocked(); current(s); s.assertReady?.(); }); current(s); }
        catch (error) { current(s); keepError = `The history read could not be kept on this device: ${error.message}`; }
      }
      // a received line is marked `proven` only when a coin of its amount that this wallet proved is there for it (plan 9)
      // (`coin`, which coin stands for a line, is for the notice only (getIncomingCoins) and does not go to the page)
      return { rows: markProvenIncoming(page.entries.map(entry => nodusHistoryRow(entry, { tokens: nodusTokens(s.client.tokenPins()) })), s.coinBook).map(({ coin, ...row }) => row),
        status: nodusHistoryStatus({ page, readAt: new Date(readAt).toLocaleString() }), local: rowsOf(shown), activityError: s.activityError ?? '',
        ...(failure ? { error: failure.message } : keepError ? { error: keepError } : {}) };
    },
    getLocalHistory() { const s = active(); return localRows(s); },
    // The state of this wallet's NODUS record with `hash`, as the tracker (track above) last stored it: the popup's
    // transaction notice (src/tx-notice.js) reads it. Unlike getLocalHistory it also answers for a confirmed row the
    // account history already lists; null when the session holds no such record.
    getActivityStatus(hash) {
      if (typeof hash !== 'string' || !hash) throw new Error('Invalid transaction ID.');
      const s = active(), row = s.rows.find(row => row.chain === 'nodus' && row.address === s.addresses.nodus && row.hash === hash);
      return row ? { hash: row.hash, status: row.status, note: row.note, kind: row.kind } : null;
    },
  };
}
