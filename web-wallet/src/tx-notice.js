// The live notice at the bottom of the screen after a role, staking, name or
// claim transaction was submitted (BUGS.md W-36; operator 2026-10-30: "Yazı
// canlı güncellensin: ama asagida pop up olarak. pending confirmed denied vs
// diye."). It shows the state of ONE Activity record and nothing else: the
// state comes from the record the Activity tracker already updates
// (src/activity.js watchActivity), never from a second check. The text is
// plain on purpose; the full line with the transaction ID stays in the
// wallet's status line.
//
// Used by the web wallet site and Nodus Connect (src/app.js) and by the
// extension popup (extension/src/ui/wallet-screen.js), which feeds it the
// public status its background keeps for the same record.
import { terminal } from './activity.js';

// How long a confirmed notice stays before it hides itself. A failure, an
// expiry or an unknown outcome stays until the user dismisses it: those are
// the ones the user must read.
export const CONFIRMED_VISIBLE_MS = 10_000;

const FINAL_NOT_CONFIRMED = { failed: 'failed', expired: 'expired', replaced: 'was replaced', abandoned: 'was marked abandoned', unverified: 'could not be checked' };

// The notice for `row` (an Activity row or its public form: hash, status,
// note) as { state, text, final }. `state` is 'pending', 'included',
// 'confirmed', 'failed' or 'unknown'; `final` is true when the tracker has
// stopped following the row (activity.js terminal). A status this module does
// not know reads as pending: it is never shown as confirmed.
export function txNoticeView(row, what) {
  const status = row?.status, note = typeof row?.note === 'string' && row.note ? ` ${row.note}` : '';
  if (status === 'confirmed') return { state: 'confirmed', text: `${what} confirmed.`, final: true };
  if (FINAL_NOT_CONFIRMED[status]) return { state: 'failed', text: `${what} ${FINAL_NOT_CONFIRMED[status]}.${note}`, final: terminal(status) };
  if (status === 'included') return { state: 'included', text: `${what}: seen on the network, not final yet.`, final: false };
  if (status === 'unknown') return { state: 'unknown', text: `${what}: the outcome is not known yet. Check Activity.`, final: false };
  return { state: 'pending', text: `${what}: waiting for confirmation…`, final: false };
}

// `document`: where the notice is built (appended to its body). `schedule` /
// `unschedule` are the timer functions (replaced in tests).
export function createTxNotice({ document, schedule = (fn, ms) => setTimeout(fn, ms), unschedule = timer => clearTimeout(timer) } = {}) {
  let box, textNode, current = null, timer = null;
  function build() {
    if (box) return;
    box = document.createElement('div'); box.className = 'tx-notice'; box.hidden = true;
    box.setAttribute('role', 'status'); box.setAttribute('aria-live', 'polite');
    textNode = document.createElement('p'); textNode.className = 'tx-notice-text';
    const close = document.createElement('button');
    close.type = 'button'; close.className = 'tx-notice-close'; close.textContent = '×';
    close.setAttribute('aria-label', 'Dismiss'); close.title = 'Dismiss';
    close.onclick = () => dismiss();
    box.append(textNode, close); document.body.append(box);
  }
  function stopTimer() { if (timer !== null) { unschedule(timer); timer = null; } }
  function paint() {
    const view = txNoticeView(current.row, current.what);
    if (current.shown === view.text) return view;
    current.shown = view.text; textNode.textContent = view.text; box.dataset.state = view.state;
    return view;
  }
  function dismiss() { stopTimer(); current = null; if (box) { box.hidden = true; textNode.textContent = ''; } }
  return {
    // Opens the notice for a submitted transaction: `row` is the Activity
    // row, `what` the action's name ("Delegation"). A later submission
    // replaces it; the earlier one stays in Activity.
    show(what, row) {
      if (!row || typeof row.hash !== 'string' || !row.hash) return;
      build(); stopTimer(); current = { what, row, shown: null };
      box.hidden = false; const view = paint();
      if (view.state === 'confirmed') timer = schedule(dismiss, CONFIRMED_VISIBLE_MS);
    },
    // Called whenever the tracker may have stored a new answer. `rows` is the
    // list the caller has (the web wallet's Activity list, or the one public
    // row the extension background returned); the row with the notice's hash
    // is the one read. A notice the user dismissed stays closed.
    sync(rows) {
      if (!current || !Array.isArray(rows)) return;
      const found = rows.find(row => row?.hash === current.row.hash);
      if (found) current.row = found;
      const before = current.shown, view = paint();
      if (view.state === 'confirmed' && before !== current.shown && timer === null) timer = schedule(dismiss, CONFIRMED_VISIBLE_MS);
    },
    // The hash of the open notice while its row is not yet final, else null:
    // the extension polls its background only while this is set.
    followedHash() { return current && !txNoticeView(current.row, current.what).final ? current.row.hash : null; },
    // The text of the open notice, or null.
    text() { return current ? current.shown : null; },
    dismiss,
  };
}

// How often the extension popup asks its background for the state of the
// followed record. The background's own tracker checks every 12 s
// (src/activity.js watchActivity); this only copies what it has stored.
export const NOTICE_POLL_MS = 4000;

// The extension popup has no Activity list of its own: the tracker runs in
// the background. `read(hash)` returns the public row the background holds
// (hash, status, note) or null; this copies it into `notice` until the row is
// final. A row the background does not have, or a read that fails, ends the
// following with the "not known yet, check Activity" text: never a guessed
// state.
export function followInBackground({ notice, read, schedule = (fn, ms) => setTimeout(fn, ms), unschedule = timer => clearTimeout(timer), interval = NOTICE_POLL_MS }) {
  let timer = null, generation = 0;
  function stop() { generation++; if (timer !== null) { unschedule(timer); timer = null; } }
  async function tick(mine) {
    const hash = notice.followedHash();
    if (hash === null) return;
    let row;
    try { row = await read(hash); } catch { row = null; }
    if (mine !== generation) return;
    notice.sync([row || { hash, status: 'unknown' }]);
    if (row && notice.followedHash() !== null) timer = schedule(() => { timer = null; void tick(mine); }, interval);
  }
  return { start() { stop(); void tick(generation); }, stop };
}
