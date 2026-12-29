// UPDATE NOTICE (web 0.1.129; design docs/plans/2026-10-20-update-required-
// warning-design.md §1 B; operator 2026-10-20: an app that needs an update
// must say so from inside the app). The wallet site and Nodus Connect both
// run src/app.js, which asks the module after every successful connection
// (client.rulesetCompat — a new client after each reconnect asks again) and
// shows the result here as a banner at the top of the page.
//
// The decision is the module's (nodus_ruleset_compat in the C client
// library, the same rule the CLI and nodus-light use); this file only turns
// its outcome into words:
//   2  the network already runs rules this page does not carry — "out of
//      date" + a Reload button. Not dismissible: nothing can be built
//      until the page is reloaded.
//   1  a switch to such rules is committed at block nextHeight — the
//      upgrade notice, no Reload button (the new page may not be published
//      yet). Dismissible; a dismissed switch (same generation and height)
//      is not shown again in this page's life.
//   0  nothing is shown (and a shown notice is removed).
// The page is updated server-side, so the remedy is always "reload".
// English only, like every other text of this app.
//
// The notice never changes what is built or signed: builds stay gated by
// the module's tuple match (design §3 G1). A dishonest node can show a
// false notice or hide a true one (§3); a hidden one costs only what a
// build refused after the switch costs today (G2).

import { NODUS_NO_START_TEXT } from './network.js';

// compat: parseRulesetCompat's result (src/adapters/nodus.js). Returns null
// (nothing to show) or { level: 'required' | 'upcoming', text, details,
// dismissible, key }.
export function updateNoticeOf(compat) {
  if (!compat || compat.outcome === 0) return null;
  const max = compat.maxGeneration;
  if (compat.outcome === 2) {
    return {
      level: 'required',
      text: `This page is out of date: the Nodus network now uses newer rules (generation ${compat.generation}). Reload the page to get the current version.`,
      details: `Network rules: generation ${compat.generation} at block ${compat.tip}. This page supports up to generation ${max}.`,
      dismissible: false,
      key: `required:${compat.generation}`
    };
  }
  if (compat.outcome === 1) {
    const left = compat.nextHeight - compat.tip;
    return {
      level: 'upcoming',
      text: `A Nodus network upgrade happens at block ${compat.nextHeight} (in about ${left} ${left === 1n ? 'block' : 'blocks'}). This page will need to be reloaded after the update is published.`,
      details: `Network rules: generation ${compat.generation} now, generation ${compat.nextGeneration} from block ${compat.nextHeight}; current block ${compat.tip}. This page supports up to generation ${max}.`,
      dismissible: true,
      key: `upcoming:${compat.nextGeneration}:${compat.nextHeight}`
    };
  }
  return null;
}

// The notices stand in the page flow at the top. A screen that fills the window (Messages, with the bottom bar over the page) leaves
// room for them: their height is the page's CSS variable --notice-h, followed when a narrower window wraps the text.
function keepRoom(doc, box) {
  const root = doc.documentElement;
  if (typeof root?.style?.setProperty !== 'function' || typeof doc.querySelectorAll !== 'function') return;
  const measure = () => {
    const height = [...doc.querySelectorAll('.update-notice')].reduce((sum, n) => sum + (n.offsetHeight || 0), 0);
    if (height > 0) root.style.setProperty('--notice-h', `${height}px`); else root.style.removeProperty('--notice-h');
  };
  measure();
  const Observer = doc.defaultView?.ResizeObserver;
  if (box && Observer) new Observer(measure).observe(box);
}

// The banner. `doc` the page's document, `reload` what the Reload button
// does (location.reload in the page). show(notice) replaces what is shown
// (null removes it); a notice dismissed once (its key) is not shown again.
export function createUpdateNotice({ doc = globalThis.document, reload = () => globalThis.location.reload() } = {}) {
  const dismissed = new Set();
  let banner = null;
  function clear() { if (!banner) return; banner.remove(); banner = null; keepRoom(doc); }
  function show(notice) {
    clear();
    if (!notice || dismissed.has(notice.key)) return;
    const box = doc.createElement('div');
    box.id = 'nodus-update-notice';
    box.className = 'update-notice';
    box.dataset.level = notice.level;
    box.setAttribute('role', notice.level === 'required' ? 'alert' : 'status');
    const text = doc.createElement('p');
    text.className = 'update-notice-text';
    text.textContent = notice.text;
    const details = doc.createElement('p');
    details.className = 'update-notice-details';
    details.textContent = notice.details;
    const actions = doc.createElement('div');
    actions.className = 'update-notice-actions';
    // Reload only where it helps now: the current version is already
    // published when the network runs rules this page lacks (outcome 2);
    // before a switch the new page may not be published yet.
    if (notice.level === 'required') {
      const again = doc.createElement('button');
      again.type = 'button';
      again.className = 'update-notice-reload';
      again.textContent = 'Reload';
      again.addEventListener('click', () => reload());
      actions.append(again);
    }
    if (notice.dismissible) {
      const close = doc.createElement('button');
      close.type = 'button';
      close.className = 'secondary update-notice-dismiss';
      close.textContent = 'Dismiss';
      close.addEventListener('click', () => { dismissed.add(notice.key); clear(); });
      actions.append(close);
    }
    box.append(text, details, actions);
    doc.body.prepend(box);
    banner = box;
    keepRoom(doc, box);
  }
  return { show, clear };
}

// ── the node list's notices (docs/plans/approved/2026-12-29-wallet-node-list.md 4.1, 5.2) ──

// The states of the light client that a notice is made of: the same strings as light.js NETWORK_STATE (pinned by
// test/node-book.test.js), written here so that a page that only SHOWS the notices loads no light client.
const STATE = Object.freeze({
  LOCKED: 'locked', NO_STARTING_BLOCK: 'no-starting-block', STARTING_BLOCKS_DISAGREE: 'starting-blocks-disagree',
  CLOCK_WRONG: 'clock-wrong', COULD_NOT_CHECK: 'could-not-check',
});
export const NODE_STATE_STRINGS = STATE;

// "Update your wallet": shown only when an ENTRY node names rules newer than this version (a learned node alone
// cannot cause it, src/nodus/node-book.js sets updateRequired by that rule).
export const UPDATE_WALLET_TEXT = 'Update your wallet. The network now uses rules this version does not know.';

// The texts of plan 4.1 and 5.2. Short, plain, for people who know nothing technical.
export const NODE_TEXTS = Object.freeze({
  // case 5: no entry node answers and there is no usable stored block (the same sentence as network.js)
  noStartingBlock: NODUS_NO_START_TEXT,
  // case 6: two entry nodes give different starting blocks
  startingBlocksDisagree: 'The nodes this wallet came with disagree about the chain. The wallet does not learn new nodes until this is solved.',
  // case 7: two signed histories
  locked: 'The wallet found two different signed histories of the chain. Until this is solved it uses only the nodes it came with, and held coins stay held.',
  clockWrong: 'This device\u2019s clock is wrong. Turn on automatic time.',
  couldNotCheck: 'The network could not be checked right now.',
  noNodeAnswers: 'No Nodus node answers right now. The wallet tries others by itself.',
  updateWallet: UPDATE_WALLET_TEXT,
});

// The notice a surface shows for a status of the node list (node-book.js status()): { level, text } or null.
// Case 7 is the strongest, then the others in the order of what they stop. 'update' needs an ENTRY node's word too
// (plan 5.2): the controller sets updateRequired only then.
export function networkNotice(status) {
  if (!status) return null;
  if (status.locked || status.network === STATE.LOCKED) return { level: 'locked', text: NODE_TEXTS.locked };
  if (status.updateRequired) return { level: 'update', text: NODE_TEXTS.updateWallet };
  switch (status.network) {
    case STATE.NO_STARTING_BLOCK: return { level: 'no-start', text: NODE_TEXTS.noStartingBlock };
    case STATE.STARTING_BLOCKS_DISAGREE: return { level: 'disagree', text: NODE_TEXTS.startingBlocksDisagree };
    case STATE.CLOCK_WRONG: return { level: 'clock', text: NODE_TEXTS.clockWrong };
    case STATE.COULD_NOT_CHECK: return { level: 'could-not-check', text: NODE_TEXTS.couldNotCheck };
    default: return status.noNodeAnswers ? { level: 'no-node', text: NODE_TEXTS.noNodeAnswers } : null;
  }
}

// Whether sending waits because of the node list (plan 4.1 case 5: "Sending and everything that needs a check
// waits"). The surfaces keep the send fields closed with the text of the notice.
export function sendingWaits(status) { return !!status && status.network === STATE.NO_STARTING_BLOCK; }

const blockTimeText = seconds => `${new Date(seconds * 1000).toISOString().replace('T', ' ').slice(0, 16)} UTC`;

// The box "Nodus nodes" of Device & settings (plan 5.2): the node in use, how many are known, the last checked
// block and its time (the block's, not the device's). Returns [[label, value]].
export function nodesBoxRows(status) {
  const rows = [];
  const use = status?.inUse;
  rows.push(['Node in use', use ? `${use.host} (${use.origin === 'learned' ? 'learned from the chain' : 'came with the wallet'})` : 'none right now']);
  rows.push(['Nodes known', String(status?.known ?? 0)]);
  const t = status?.trusted;
  rows.push(['Last checked block', t ? `${t.height}, ${blockTimeText(t.time)}` : 'not checked yet']);
  return rows;
}

// The box "Nodus nodes" in Device & settings, built from nodesBoxRows and the notice of the status. `root` is the
// panel it is appended to. Text only (textContent): nothing a node says is ever put in as markup. update(status)
// redraws; remove() takes it away.
export function mountNodesBox({ doc = globalThis.document, root } = {}) {
  if (!root) throw new Error('The box needs the panel it belongs to.');
  const box = doc.createElement('section');
  box.id = 'nodus-nodes-box';
  box.className = 'nodus-nodes-box';
  box.setAttribute('aria-labelledby', 'nodus-nodes-title');
  const title = doc.createElement('h4');
  title.id = 'nodus-nodes-title';
  title.textContent = 'Nodus nodes';
  const list = doc.createElement('dl');
  list.className = 'nodus-nodes-rows';
  const notice = doc.createElement('p');
  notice.className = 'hint nodus-nodes-notice';
  notice.setAttribute('role', 'status');
  notice.setAttribute('aria-live', 'polite');
  box.append(title, list, notice);
  root.append(box);
  return {
    element: box,
    update(status) {
      const rows = nodesBoxRows(status);
      list.replaceChildren(...rows.flatMap(([label, value]) => {
        const dt = doc.createElement('dt'); dt.textContent = label;
        const dd = doc.createElement('dd'); dd.textContent = value;
        return [dt, dd];
      }));
      const n = networkNotice(status);
      notice.textContent = n ? n.text : '';
      notice.dataset.level = n ? n.level : '';
    },
    remove() { box.remove(); },
  };
}

// status: the node list's status (node-book.js status()). Returns a notice in the shape createUpdateNotice shows,
// or null. Same banner and Reload button as the notice above: the page is updated server-side.
export function updateNoticeOfNodeList(status) {
  if (!status?.updateRequired) return null;
  return {
    level: 'required',
    text: UPDATE_WALLET_TEXT,
    details: 'A node this wallet came with names rules that are newer than this version.',
    dismissible: false,
    key: 'node-list-update'
  };
}

// The banner for the other states of the node list (cases 5, 6 and 7 of 4.1, a wrong clock, a check that could not
// be made, no node answering). notice: { level, text } from networkNotice (node-book.js) or null. Nothing to click.
export function createNetworkNotice({ doc = globalThis.document } = {}) {
  let box = null;
  function clear() { if (!box) return; box.remove(); box = null; keepRoom(doc); }
  function show(notice) {
    if (box && notice && box.dataset.level === notice.level && box.firstChild?.textContent === notice.text) return;
    clear();
    if (!notice) return;
    box = doc.createElement('div');
    box.id = 'nodus-network-notice';
    box.className = 'update-notice';
    box.dataset.level = notice.level;
    box.setAttribute('role', notice.level === 'locked' || notice.level === 'no-start' ? 'alert' : 'status');
    const text = doc.createElement('p');
    text.className = 'update-notice-text';
    text.textContent = notice.text;
    box.append(text);
    doc.body.prepend(box);
    keepRoom(doc, box);
  }
  return { show, clear };
}
