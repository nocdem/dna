// Extension points of src/app.js (decision 2026-10-01-connect-own-origin.md).
//
// The wallet page (src/main.js, wallet.nodusnetwork.io) registers the
// shared vaults (src/vaults/ui.js) and the smart contracts (src/evm/ui.js);
// the site name is 'wallet'. The Nodus Connect page (src/connect-main.js,
// connect.nodusnetwork.io) calls configureSite() BEFORE it imports
// src/app.js and registers Messages, the shared vaults and the smart
// contracts (0.1.63), so all run on the wallet's one unlock, one NODUS
// client (one send.wasm module, one tier-2 session) and one lock.
//
// Events app.js raises (an extension implements any subset):
//   attach({ lock })            once, when app.js has loaded; lock(reason?)
//                               is the wallet's own lock (the ONE lock).
//   nodusReady({ client, phrase, vaultId, fresh })
//                               the wallet's NODUS client is connected
//                               ('ready': session open, chain id checked)
//                               for the open wallet. phrase: the normalised
//                               recovery phrase; vaultId: the saved wallet's
//                               id when the wallet was opened by unlocking
//                               the saved copy, else null; fresh: true only
//                               for words generated in this tab (typed again,
//                               or not typed again after the 0.1.123 skip
//                               warning — app.js walletFresh)
//                               (decision 2026-09-30-nodus-connect-thin-core
//                               Q1). lockedInputs(): the coins of the open
//                               wallet's pending NODUS transactions (a Set
//                               of nullifiers) — an extension that builds
//                               from the wallet's coins never offers them.
//                               Raised on the same client that
//                               nodusIdentified (below) named, once its
//                               connection succeeds; again for the same
//                               client after nodusLeaving.
//   nodusLeaving({ reason })    the client lost its connection, or leaves
//                               the node it is at, and the SAME client
//                               connects again by itself (app.js
//                               connectAgain): the identity and what was
//                               opened on it stay; nodusReady follows.
//                               reason: plain words for a status line.
//   nodusConnectFailed({ reason })
//                               a connection attempt of the identified
//                               client failed; app.js tries again by itself
//                               on the SAME client (nothing is wiped).
//                               reason: plain words for a status line.
//   nodusClosing({ reason })    the NODUS client is about to be locked, or
//                               has left 'ready'. Raised BEFORE client.lock()
//                               on every path app.js controls (lock order:
//                               Messages core, then the client — design
//                               rev 5 §1.8). reason: plain words, or
//                               undefined for a wallet lock. ONE exception:
//                               a node of another chain (a final connection
//                               refusal) — the client has already locked
//                               itself (wiping the module, Messages' keys
//                               included) when this is raised.
//   nodusUnavailable()          the Nodus address or client could not be
//                               set up for the open wallet (app.js tries
//                               again by itself and raises nodusReady
//                               once a connection is made).
//   ownName({ name, confirmed }) the open wallet's own chain name, as the
//                               reverse lookup (dnac_name_of for this
//                               wallet's address, src/adapters/nodus.js
//                               ownChainName) answered it; '' when there is
//                               none, the lookup failed, or names are not
//                               available / the wallet closed. confirmed:
//                               true only when the lookup answered (name
//                               found, or '' = confirmed no name); absent
//                               for a failed lookup, names unavailable or
//                               the wallet closing.
//   ownIdentityKept({ address, name, avatar })   a saved wallet's identity as
//                               kept at its last use (0.1.97, src/app.js
//                               noteIdentity): shown at once on unlock until
//                               the address is derived and the name read again.
//   nodusAddress({ address })   the open wallet's NODUS address (128 hex),
//                               derived on this device (src/app.js
//                               showNodusAddress) — before any connection;
//                               the own ID of Nodus Connect (0.1.92).
//   vaultDeleting()             the saved wallet is about to be deleted
//                               from this device (its Messages history goes
//                               with it, src/app.js vault-delete).
//   locked()                    the wallet was locked.
// Questions app.js asks (gather: every extension's answer, arrays joined):
//   nodusIdentified({ client, phrase, vaultId, fresh })
//                               LOCAL FIRST: the wallet's NODUS client is
//                               IDENTIFIED (src/nodus/client.js identify:
//                               the identity only, no session yet); same
//                               detail as nodusReady. Answer: an array of
//                               promises of the extension's LOCAL open
//                               (Messages: [openMessages(detail)] — the
//                               history store and kept profiles, each a
//                               queue slot of this client). app.js waits for
//                               them to settle, then connects: the client
//                               runs one operation at a time, and a
//                               connection attempt queued first would hold
//                               every local step behind its network waits.
//                               A promise that never settles keeps the
//                               connection from starting.
//   recipients({ network })     recipients the send form may offer for that
//                               network id besides the address book:
//                               [{ label, address }]. Messages answers its
//                               contacts for 'nodus' (src/connect/ui/
//                               messages.js); the address is checked by the
//                               wallet again before it is offered.
// An extension that throws never breaks the wallet path that raised the event.
const extensions = [];
let site = 'wallet';

export function configureSite(name) {
  if (name !== 'wallet' && name !== 'connect') throw new Error('Unknown site.');
  site = name;
}
export function siteName() { return site; }
export function registerExtension(extension) { extensions.push(extension); }
export function raise(event, detail) {
  for (const extension of extensions) {
    try { extension[event]?.(detail); } catch { /* the wallet path continues */ }
  }
}
// The other way round (0.1.97): the page reports the own name and picture it
// shows (Nodus Connect, src/connect-main.js) so the wallet can keep them with
// a saved wallet (src/app.js noteIdentity). One listener: the wallet's.
let ownIdentityListener = null;
export function onOwnIdentity(listener) { ownIdentityListener = typeof listener === 'function' ? listener : null; }
export function reportOwnIdentity(detail) { try { ownIdentityListener?.(detail); } catch { /* the page path continues */ } }
export function gather(question, detail) {
  const out = [];
  for (const extension of extensions) {
    try {
      const answer = extension[question]?.(detail);
      if (Array.isArray(answer)) out.push(...answer);
    } catch { /* the other answers still count */ }
  }
  return out;
}
