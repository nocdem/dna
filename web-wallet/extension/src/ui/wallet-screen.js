import { readHistory as readPublicHistory, HISTORY_SOURCES } from '../../../src/history.js';
import { extensionCapabilitiesFor, extensionPageSupported, extensionNetworkConfig } from '../constants/capabilities.js';
import { WALLET_MARKUP } from './wallet-markup.js';
import { createPortfolio } from '../../../src/portfolio-view.js';
import { CHAINS, CELLFRAME } from '../../../src/config.js';
import { endpointUrl } from '../../../src/rpc-transport.js';
import { CPUNK_ASSET } from '../../../src/portfolio.js';
import { NODUS_TOKEN_ID, NODUS_ASSET, nodusNetworkFor } from '../../../src/nodus/network.js';
import { sendingWaits } from '../../../src/nodus/update-notice.js';
import { IXIOS_NETWORK, IXIOS_ASSET } from '../../../src/pq/ixios/network.js';
import { PQ_NETWORKS, PQ_ENTRIES, PQ_NATIVE_WORD_CHAINS, isPqChain } from '../../../src/pq/networks.js';
import { setNetworkSelectOptions } from '../../../src/network-groups.js';
import { portfolioReaders, mountSavedSettings, mountDeleteWallet } from './wallet-page.js';
import { readBalanceRefresh, writeBalanceRefresh, balanceRefreshNote } from '../../../src/balance-refresh.js';
import { showZeroNote } from '../../../src/zero-balances.js';
import { sessionLog, mountSessionLogView, LOG_FILTERS, dateTimeText } from '../../../src/session-log.js';
import { extensionAutoLockNote } from './wallet-ui.js';
import { mountAddressBook } from './address-book-page.js';
import { mountEarn } from './earn-page.js';
import { mountNameBlock } from './name-block.js';
import { mountClaimAction } from './claim-action.js';
import { mountContractsPage } from './contracts-page.js';
import { mountVaultsPage } from './vaults-page.js';
import { appIcon } from './presentation.js';
import { renderQr } from '../../../src/qr.js';
import { createTxNotice, followInBackground } from '../../../src/tx-notice.js';
import { CHAIN_NETWORKS, chainNetwork } from '../constants/networks.js';
import { EVM_NETWORKS, EVM_FAMILIES, evmKey } from '../constants/evm-networks.js';
import { renderSites, renderSettings } from './views.js';
import { renderNodusHistory } from './nodus-screens.js';
import { renderSolanaTronHistory } from './solana-tron-screens.js';
// The Ixios gas cap hint, as in the web wallet's index.html (#ixios-gas-hint); restored before each read of the cap.
const IXIOS_GAS_HINT = 'Filled in with the Ixios protocol minimum for the current block, the price the network quotes. Native transfers use 1,000 gas. Review the quoted price and exact fee; your cap is not a network acceptance guarantee.';

// index.html:18-77 is the screen. This adapter passes only public form fields
// to wallet-ui.js; no wallet, derived key or signing implementation enters it.
export function mountReferenceWallet({ document, window, root, status, ui, run, loadBalances, lock, reveal, setAutoLock, clearReveal, onPage }) {
  const template = document.createElement('template'); template.innerHTML = WALLET_MARKUP;
  root.replaceChildren(template.content.cloneNode(true));
  const $ = id => root.querySelector('#' + id);
  $('wallet-status').replaceWith(status);
  root.className = '';
  for (const id of ['wallet-boot-status', 'welcome', 'unlock-form', 'phrase-form']) $(id).hidden = true;
  $('wallet-open').hidden = false;
  // The greeting belongs to home, including while a name read finishes.
  $('wallet-home').prepend($('wallet-heading'));
  const workspace = $('wallet-open'); workspace.classList.add('wallet-workspace');
  const rail = root.querySelector('.wallet-navigation'), context = root.querySelector('.transfer-actions');
  const networkDisclosure = document.createElement('details'); networkDisclosure.id = 'wallet-network'; networkDisclosure.className = 'network-disclosure';
  const networkSummary = document.createElement('summary');
  networkSummary.innerHTML = 'Network<span class="network-summary-selection"><span class="selected-network-name"></span> · <span class="selected-network-stage"></span></span>';
  context.before(networkDisclosure); networkDisclosure.append(networkSummary, context);
  const portfolioCard = $('wallet-home').querySelector('.portfolio-card');
  workspace.insertBefore(rail, $('wallet-home')); portfolioCard.after(networkDisclosure);
  context.prepend(root.querySelector('.network-select'));
  const networkSelect = root.querySelector('.network-select');
  $('chain').hidden = true; networkSelect.querySelector('label').hidden = true;
  networkSelect.querySelector('.selected-network-stage').hidden = true;
  networkSelect.append($('portfolio-networks'));
  $('portfolio-networks').setAttribute('aria-label', 'Choose Send / Receive network and view balance read status');
  const receivePanel = $('receive-panel'); receivePanel.classList.add('dashboard-panel'); receivePanel.setAttribute('aria-labelledby', 'receive-title');
  appendPage('receive', receivePanel); appendPage('send', $('send-form'));
  $('send-title').firstChild.textContent = 'Send · ';
  const sendLink = rail.querySelector('a[href="#send-form"]'); sendLink.href = '#send'; sendLink.querySelector('.nav-name').textContent = 'Send';
  const receiveLink = sendLink.cloneNode(true); receiveLink.href = '#receive'; receiveLink.querySelector('.nav-name').textContent = 'Receive'; sendLink.after(receiveLink);
  sendLink.querySelector('svg').innerHTML = '<path d="M12 20V4M6 10l6-6 6 6"/>';
  receiveLink.querySelector('svg').innerHTML = '<path d="M12 4v16M6 14l6 6 6-6"/>';
  rail.querySelector('a[href="#assets-panel"]').href = '#';
  const zeroLabel = root.querySelector('label[for="show-zero-balances"]'); zeroLabel.lastChild.textContent = ' Hide zero balances'; $('assets-panel').querySelector('.panel-heading').append(zeroLabel);


  // Approved extension plan §3.6: the extension-only connected-sites page.
  const connections = element('section', undefined, 'dashboard-panel'); appendPage('sites', connections);
  const sitesLink = element('a'); sitesLink.href = '#sites'; sitesLink.dataset.hint = 'Sites permitted to connect'; sitesLink.append(appIcon(document, 'sites'), element('span', 'Connected sites', 'nav-name')); root.querySelector('.wallet-navigation').append(sitesLink);
  for (const link of root.querySelectorAll('.wallet-navigation a')) { const label = link.querySelector('.nav-name').textContent; link.title = label; link.setAttribute('aria-label', label); }
  // Settings is a destination of the bottom bar (connect.js); the page, its Back button and the #settings hash stay.
  rail.querySelector('a[href="#settings"]').remove();
  let historyController;
  let selected = 'nodus', shownPage = null, disposed = false, readGeneration = 0, review, reviewTimer;
  let ixiosCapFill = null;
  // The pop-up at the bottom of the screen after a delegation, bond, name or claim (src/tx-notice.js, BUGS.md W-36). The
  // tracker runs in the background; the notice copies the state it stored for the record (getNodusActivityStatus) while
  // this page is open.
  const notice = createTxNotice({ document });
  const noticeFollow = followInBackground({ notice, read: hash => ui.getNodusActivityStatus(hash) });
  const NOTICE_NAMES = { delegate: 'Delegation', undelegate: 'Undelegation', stake: 'Witness bond', name: 'Chain name registration', claim: 'Claim' };
  let previousNetwork, previousTokens, previousAddress, lastProofRound, walletScroll = 0, backgroundLog = { entries: [], running: [] };
  const networkVersions = new Map(), endpointVersions = new Map(), logSubscriptions = [];
  let book, earn, names, claim, contracts, vaults;
  const isSolanaTron = chain => chain === 'solana' || chain === 'tron' || chain === 'algorand' || chain === 'soqucoin' || chain === 'splendor' || chain === 'asentum' || chain === 'qtc' || chain === 'ckb' || chain === 'ixios' || (chain === 'xion' && extensionCapabilitiesFor(chain, selectedNetwork(chain).id).send);
  const pendingPqNetworks = new Map();
  const selectedNetwork = chain => chainNetwork(chain, pendingPqNetworks.get(chain)?.id ?? ui.state.networks?.[chain]);
  const capabilitiesFor = chain => extensionCapabilitiesFor(chain, selectedNetwork(chain).id);
  // Send is offered only where the network can send now: capability AND not receive-only (UI pack 2026-11-03, operator "send tusunu kaldir gecsin").
  const pageSupported = (chain, page) => !(page === 'send' && networks[chain]?.receiveOnly) && extensionPageSupported(chain, page, selectedNetwork(chain).id);
  function element(tag, text, className = '') {
    const node = document.createElement(tag); node.className = className;
    if (text !== undefined) node.textContent = text; return node;
  }
  function appendPage(name, panel) {
    const page = element('div', undefined, 'wallet-page'); page.id = `page-${name}`; page.dataset.page = name; page.hidden = true;
    const back = element('button', '← Back to wallet', 'secondary small page-back'); back.type = 'button';
    page.append(back, panel); $('wallet-open').append(page);
  }
  const message = text => { status.textContent = text; status.className = 'result'; sessionLog.log('wallet', text); };
  // What the form of the selected network depends on: when it changes the form is drawn again and an open review is
  // closed. The hold of the node list (case 5: sending waits) is part of it, as a lost connection is.
  const networkIdentity = state => JSON.stringify([selected, state.networks?.[selected], selected === 'nodus' ? [state.nodus?.state, sendingWaits(state.nodus?.nodes)] : null]);
  const networkDefinitions = () => ({ nodus: nodusNetworkFor(ui.state.nodus?.state === 'ready', { module: true, tokens: ui.state.nodus?.tokens, holdSending: sendingWaits(ui.state.nodus?.nodes) }), ...CHAINS, cellframe: CELLFRAME,
    // Ethereum and BNB Smart Chain on a test network: that network's coin, chain id, endpoint and explorer, no tokens.
    ...Object.fromEntries(EVM_FAMILIES.map(chain => {
      const test = EVM_NETWORKS[evmKey(chain, selectedNetwork(chain).id)];
      return [chain, test.testnet ? { ...CHAINS[chain], symbol: test.symbol, chainId: test.chainId, endpoint: test.endpoint, explorer: test.explorer, rpcOptions: test.rpcOptions, tokens: [] } : CHAINS[chain]];
    })),
    // Background derivations have settled before unlock is published. Without
    // an Ixios or selected PQ address there is no balance source for this session; use the
    // shared portfolio's unavailable-source branch (portfolio-view.js:78-85).
    ixios: { ...extensionNetworkConfig('ixios', IXIOS_NETWORK, selectedNetwork('ixios').id), endpoint: selectedNetwork('ixios').endpoint, ...(!ui.state.addresses.ixios ? { balanceUnavailable: true } : {}) },
    ...Object.fromEntries(Object.entries(PQ_NETWORKS).map(([chain, config]) => [chain, { ...extensionNetworkConfig(chain, config, selectedNetwork(chain).id), testnet: selectedNetwork(chain).id === 'testnet',
      ...(!ui.state.pqAddresses?.[chain]?.[selectedNetwork(chain).id] ? { balanceUnavailable: true } : {}) }])) });
  let networks = networkDefinitions(), latestKept = {}, opened = false;
  // Kept balances are saved only for mainnet where one key serves several networks of a chain (Solana, TRON, and Ixios,
  // whose test network has the same address); Algorand and CKB keep none.
  const keptSaved = key => { const chain = key.split(':')[0]; return !['algorand', 'ckb'].includes(chain) && (!['solana', 'tron'].includes(chain) || ui.state.networks?.[chain] === 'mainnet') && (chain !== 'ixios' || selectedNetwork('ixios').id === 'mainnet'); };
  const readers = portfolioReaders(ui);
  const portfolio = createPortfolio({ ...readers, selectAsset,
    async readBalances(chain, address, endpoint, options = {}) {
      const networkId = selectedNetwork(chain).id;
      const rows = await readers.readBalances(chain, address, endpoint, { ...options, networkId });
      // src/app.js syncNodusPins: a balance read can change pin availability.
      // Read only public state, then preserve this read when its keys match.
      if (chain === 'nodus') { await ui.refresh(); if (!disposed && ui.state.isUnlocked) update(); }
      return rows;
    },
    leadingNetworks: [{ network: networks.nodus, asset: NODUS_ASSET }],
    extraNetworks: [{ network: CELLFRAME, asset: CPUNK_ASSET }, { network: networks.ixios, asset: IXIOS_ASSET }, ...PQ_ENTRIES.map(entry => ({ ...entry, network: networks[entry.asset.chain] }))],
    onKept(entries) {
      latestKept = Object.fromEntries(Object.entries(entries).filter(([key]) => keptSaved(key)));
      void ui.request('keepBalances', [latestKept]).catch(error => sessionLog.log('wallet', error, { error: true }));
    } });
  let deviceStorage; try { deviceStorage = window.localStorage; } catch { /* device preferences stay in this page */ }
  const applyRefresh = minutes => { $('balance-refresh-minutes').value = String(minutes); portfolio.setAutoRefresh(minutes); return balanceRefreshNote(minutes); };
  $('balance-refresh-note').textContent = applyRefresh(readBalanceRefresh(deviceStorage));
  $('balance-refresh-minutes').onchange = () => { const minutes = Number($('balance-refresh-minutes').value), kept = writeBalanceRefresh(deviceStorage, minutes); $('balance-refresh-note').textContent = applyRefresh(minutes) + (kept ? '' : ' This browser did not allow saving the choice: it applies until this page is closed.'); };
  const applyZero = show => { $('show-zero-balances').checked = !show; portfolio.setHideZero(!show); return showZeroNote(show); };
  const resetAssetView = () => { networkDisclosure.open = false; portfolio.resetAssetView(); $('show-zero-balances-note').textContent = applyZero(false); };
  resetAssetView();
  $('show-zero-balances').onchange = () => { $('show-zero-balances-note').textContent = applyZero(!$('show-zero-balances').checked); };
  const initial = ui.request('getKeptBalances').catch(() => ({})).then(entries => {
    if (disposed) return;
    latestKept = Object.fromEntries(Object.entries(entries).filter(([key]) => keptSaved(key)));
    const kept =Object.fromEntries(Object.entries(latestKept).map(([key, value]) => [key, { ...value, units: BigInt(value.units), ...(value.price ? { price: { units: BigInt(value.price.units), observedAt: value.price.observedAt } } : {}) }]));
    portfolio.open(publicAddresses(), endpoints(), { kept, automatic: false }); opened = true;
    earn?.update(); void claim?.refresh();
    return portfolio.refresh();
  });
  const publicAddresses = () => ({ ...ui.state.addresses, cellframe: ui.state.addresses.cpunk,
    ...Object.fromEntries(Object.keys(PQ_NETWORKS).map(chain => [chain, ui.state.pqAddresses?.[chain]?.[selectedNetwork(chain).id]])) });
  function updateAddressStatus() {
    for (const chain of ['nodus', 'cellframe', 'ixios']) {
      const node = $(`${chain}-address-status`); node.hidden = selected !== chain;
      // UI pack 2026-11-03 (operator "2"): no "Derived locally…" line once the address exists; style.css hides the empty line.
      node.textContent = publicAddresses()[chain] ? '' : chain === 'ixios' ? 'Ixios address unavailable. Lock and reopen your wallet to retry.' : '';
    }
    const pq = isPqChain(selected);
    pqStatus.hidden = !pq;
    // Native-word chains derive the chain wallet's own address: the "may derive different addresses" note is untrue there.
    pqNote.hidden = !pq || PQ_NATIVE_WORD_CHAINS.includes(selected);
    if (pq) {
      pqStatus.textContent = publicAddresses()[selected] ? ''
        : ui.state.pqErrors?.[selected] || 'Receive address unavailable. Lock and reopen your wallet to retry.';
    } else pqStatus.textContent = '';
  }
  // The saved RPC choice is kept per EVM network (evm-networks.js): a chain's own key is its mainnet.
  const evmEndpointKey = chain => (EVM_FAMILIES.includes(chain) ? evmKey(chain, selectedNetwork(chain).id) : chain);
  function endpoints() { return Object.fromEntries(Object.entries(networks).map(([chain, config]) => [chain, ui.state.evm?.endpoints?.[evmEndpointKey(chain)] || selectedNetwork(chain).endpoint || config.endpoint])); }
  const ixiosStatus = element('p', '', 'hint'); ixiosStatus.id = 'ixios-address-status'; ixiosStatus.setAttribute('role', 'status'); ixiosStatus.setAttribute('aria-live', 'polite'); $('cellframe-address-status').after(ixiosStatus);
  const pqStatus = element('p', '', 'hint'); pqStatus.id = 'pq-address-status'; pqStatus.setAttribute('role', 'status'); pqStatus.setAttribute('aria-live', 'polite');
  const pqNote = element('p', 'Recover this address with your Nodus recovery phrase. Native chain wallets may derive different addresses.', 'hint'); pqNote.id = 'pq-recovery-note';
  pqStatus.hidden = pqNote.hidden = true; context.append(pqStatus, pqNote);
  // The network of a PQ chain is chosen in Device & settings (the list built below); this is what that choice does.
  function choosePqNetwork(chain, value) {
    if (disposed || !ui.state.isUnlocked || !isPqChain(chain)) return;
    const id = chainNetwork(chain, value).id;
    if (id === selectedNetwork(chain).id) return;
    const pending = { id }; pendingPqNetworks.set(chain, pending);
    // The displayed history, review and address belong to the selected chain; another chain's choice leaves them alone.
    if (chain === selected) { historyController?.abort(); readGeneration++; cancelReview(); $('history').replaceChildren(); $('history-status').textContent = ''; }
    portfolio.setNetwork(chain, { ...networks[chain], testnet: id !== 'mainnet' }, { forgetKept: true });
    portfolio.setAddress(chain, undefined);
    // Clear the previous environment's address and QR before awaiting persistence.
    if (chain === selected) { $('receive-address').textContent = ''; $('receive-qr').replaceChildren(); $('copy-address').disabled = $('quick-receive').disabled = true; }
    return run(async () => {
      let failure;
      try { await ui.request('setChainNetwork', [chain, id]); }
      catch (error) { failure = error; }
      // A failed storage flush can follow a controller selection change, so
      // read authoritative state after either outcome before redrawing.
      try { if (!disposed && ui.state.isUnlocked) await ui.refresh(); }
      catch (error) { failure ||= error; }
      finally {
        if (pendingPqNetworks.get(chain) === pending) pendingPqNetworks.delete(chain);
        if (!disposed && ui.state.isUnlocked) { update(); selectChain(); }
      }
      if (failure) throw failure;
    });
  }
  $('lock').onclick = lock;

  // Pages replace wallet-home. Keep the original panels and hash names so
  // opening Portfolio or Send / Receive preserves the selected asset/draft.
  function showPage(name, { focus = true } = {}) {
    const candidate = [...root.querySelectorAll('.wallet-page')].find(page => page.dataset.page === name);
    const page = candidate && pageSupported(selected, name) && !candidate.querySelector('.dashboard-panel').hidden ? candidate : null;
    const previous = shownPage;
    if (page && !previous) walletScroll = window.scrollY;
    if (shownPage === 'settings' && name !== 'settings') clearReveal();
    shownPage = page ? name : null;
    if (page && name === 'send') $('send-title').parentElement.after(networkDisclosure);
    else if (page && name === 'receive') $('receive-title').after(networkDisclosure);
    else portfolioCard.after(networkDisclosure);
    $('wallet-home').hidden = Boolean(page);
    for (const node of root.querySelectorAll('.wallet-page')) node.hidden = node !== page;
    if (page) {
      root.querySelector('.wallet-card').scrollIntoView({ block: 'start' });
      // As src/app.js:2350 pageTitle: the panel's labelling heading (Receive's is an h4).
      if (focus) { const labelled = page.querySelector('.dashboard-panel')?.getAttribute('aria-labelledby'); const heading = (labelled && document.getElementById(labelled)) || page.querySelector('h3, h1'); if (heading) { heading.tabIndex = -1; heading.focus({ preventScroll: true }); } }
    } else if (previous) { resetAssetView(); window.scrollTo(0, walletScroll); }
    if (name === 'wallet-activity') void loadHistory();
    if (name === 'earn') void earn.refresh();
    onPage?.(shownPage);
  }
  function navigate(name) {
    window.history.replaceState(null, '', name ? `#${name}` : window.location.pathname + window.location.search);
    showPage(name);
  }
  for (const back of root.querySelectorAll('.page-back')) back.onclick = () => navigate(null);
  for (const link of root.querySelectorAll('.wallet-navigation a')) link.onclick = event => {
    event.preventDefault();
    const target = link.getAttribute('href').slice(1);
    navigate(target);
  };
  const route = () => showPage(window.location.hash.slice(1));
  window.addEventListener('hashchange', route);
  $('quick-send').onclick = () => navigate('send');
  $('quick-receive').onclick = () => navigate('receive');
  $('nav-earn').onclick = event => { event.preventDefault(); if (capabilitiesFor(selected).earn) navigate('earn'); };
  function selectAsset(chain, symbol, action) {
    cancelReview(); selected = chain; $('chain').value = chain; selectChain(true);
    const option = [...$('asset').options].find(option => option.dataset.symbol === symbol);
    if (option) $('asset').value = option.value;
    applyAssetGate();
    if (action === 'choose') return;
    if (action === 'earn') { navigate('earn'); return; }
    navigate(action === 'receive' ? 'receive' : 'send');
  }
  function applyAssetGate() {
    const option = $('asset').selectedOptions[0];
    $('review-button').disabled = !option || option.disabled || networks[selected].receiveOnly;
  }
  $('asset').onchange = applyAssetGate;
  function selectChain(reset = false) {
    const config = networks[selected], state = ui.state;
    if (shownPage && !pageSupported(selected, shownPage)) navigate(null);
    for (const [page, feature] of [['send','send'], ['receive','receive'], ['earn','earn'], ['vaults','sharedVaults'], ['contracts','contracts'], ['wallet-activity','history']]) { const link = root.querySelector(`.wallet-navigation a[href="#${page}"]`); if (link) link.hidden = !capabilitiesFor(selected)[feature] || (page === 'send' && Boolean(config.receiveOnly)); }
    $('vault-panel').hidden = !capabilitiesFor(selected).sharedVaults;
    $('stake-panel').hidden = !capabilitiesFor(selected).earn;
    const network = selectedNetwork(selected);
    if (reset) { historyController?.abort(); cancelReview(); contracts?.contextChanged?.(); vaults?.contextChanged?.(); earn?.contextChanged?.(); readGeneration++; $('history').replaceChildren(); $('history-status').textContent = '';  $('recipient').value = ''; $('amount').value = ''; }
    for (const name of root.querySelectorAll('.selected-network-name')) name.textContent = config.name;
    for (const stage of root.querySelectorAll('.selected-network-stage')) stage.textContent = network.label;
    $('quick-send').disabled = Boolean(config.receiveOnly);
    $('quick-send').title = config.sendNote || '';
    $('quick-earn').hidden = $('quick-swap').hidden = selected !== 'nodus';
    $('send-fields').hidden = Boolean(config.receiveOnly);
    $('send-disabled-note').hidden = !config.receiveOnly;
    $('send-disabled-note').textContent = config.sendNote || 'Sending CPUNK is not available in this release. You can receive to the address above.';
    $('solana-send-hint').hidden = selected !== 'solana' || network.id !== 'mainnet';
    const ixiosEnabled = selected === 'ixios' && capabilitiesFor('ixios').send; $('ixios-fee-fields').hidden = !ixiosEnabled; $('ixios-max-gas-price').disabled = !ixiosEnabled; $('ixios-max-gas-price').required = ixiosEnabled; if(reset) $('ixios-max-gas-price').value = '';
    // The send form starts with the Ixios protocol minimum of the selected network's checked tip (background getIxiosGasCap,
    // src/pq/ixios/preflight.js readIxiosGasCap), as the web wallet does. Read again when Ixios is chosen or its network
    // changes; a value the user typed is kept, a filled-in one is replaced. Applied only by the latest fill (its own identity:
    // the read generation also moves when a history read starts), for the network it asked, while Ixios and an empty field are
    // still shown; the background answers only for that network.
    if (ixiosEnabled && (reset || ixiosCapFill?.networkId !== network.id)) {
      const field = $('ixios-max-gas-price'), hint = $('ixios-gas-hint'), fill = { networkId: network.id, value: null };
      if (ixiosCapFill?.value && field.value === ixiosCapFill.value) field.value = '';
      ixiosCapFill = fill; hint.textContent = IXIOS_GAS_HINT;
      const still = () => ixiosCapFill === fill && selected === 'ixios' && selectedNetwork('ixios').id === fill.networkId && !field.disabled && field.value === '';
      if (field.value === '') void ui.request('getIxiosGasCap', [fill.networkId]).then(cap => { if (still() && typeof cap === 'string' && /^[1-9][0-9]{0,77}$/.test(cap)) field.value = fill.value = cap; }, error => { if (still()) hint.textContent = `The Ixios protocol minimum could not be read (${error.message}). Enter a cap.`; });
    }
    const xionEnabled = selected === 'xion' && capabilitiesFor('xion').send; $('xion-fee-fields').hidden = !xionEnabled; for (const id of ['xion-fee-atoms','xion-gas-limit']) { $(id).disabled = !xionEnabled; $(id).required = xionEnabled; if (reset) $(id).value = ''; }
    $('asentum-fee-fields').hidden = selected !== 'asentum'; $('asentum-max-fee').disabled = selected !== 'asentum'; $('asentum-max-fee').required = selected === 'asentum'; if(reset) $('asentum-max-fee').value = '';
    const tokens = config.tokens.filter(() => !isSolanaTron(selected) || network.id === 'mainnet');
    const value = $('asset').value;
    $('asset').replaceChildren(...[{ symbol: config.symbol, tokenId: selected === 'nodus' ? NODUS_TOKEN_ID : undefined, available: true }, ...tokens].map(token => {
      const option = element('option', token.available === false ? `${token.symbol} — Unavailable right now` : token.symbol);
      option.value = token.tokenId || token.symbol; option.dataset.symbol = token.symbol; option.disabled = token.available === false; return option;
    }));
    // An amount belongs to the asset it was typed for: when that one is not offered (the list of tokens is empty without a
    // connection) it goes, instead of becoming an amount of the asset that is chosen now.
    if ([...$('asset').options].some(option => option.value === value)) $('asset').value = value; else $('amount').value = '';
    const address = publicAddresses()[selected];
    $('receive-address').textContent = address || '';
    updateAddressStatus();
    $('receive-qr').replaceChildren();
    if (address) renderQr($('receive-qr'), address);
    $('copy-address').disabled = !address;
    $('quick-receive').disabled = !address;
    const explorers = { ethereum: 'https://etherscan.io/address/', bsc: 'https://bscscan.com/address/', solana: 'https://solscan.io/account/', tron: 'https://tronscan.org/#/address/' };
    const explorer = network.id === 'mainnet' ? explorers[selected] : undefined;
    $('account-explorer').hidden = !explorer || !address;
    if (explorer && address) $('account-explorer').href = explorer + encodeURIComponent(address);
    else $('account-explorer').removeAttribute('href');
    portfolio.setSelected(selected); applyAssetGate(); populateRpc();
    $('history-refresh').disabled = !capabilitiesFor(selected).history;
    if (shownPage === 'wallet-activity') void loadHistory();
    updateContractAvailability();
    book?.update(); earn?.update(); names?.update();
    previousNetwork = networkIdentity(state);
    previousTokens = JSON.stringify(selected === 'nodus' ? state.nodus?.tokens : null); previousAddress = address;
  }
  setNetworkSelectOptions($('chain'), Object.entries(networks));
  $('chain').value = selected;
  $('chain').onchange = () => { cancelReview(); selected = $('chain').value; selectChain(true); };
  // A gas cap the user edits is the user's: it is kept on a network change (selectChain clears only an untouched fill).
  $('ixios-max-gas-price').addEventListener('input', () => { if (ixiosCapFill) ixiosCapFill.value = null; });
  $('copy-address').onclick = () => run(async () => { await window.navigator.clipboard.writeText($('receive-address').textContent); message('Address copied.'); });

  // index.html:116 and src/app.js:1615-1627: the same dialog and decoded rows,
  // including the 600 ms confirmation delay. Only its callbacks change.
  const dialogTemplate = document.createElement('template');
  dialogTemplate.innerHTML = '<dialog id="review-dialog" aria-labelledby="review-title"><h2 id="review-title">Review transfer</h2><p id="review-notice" class="notice">Mainnet transaction. Sending cannot be undone.</p><dl id="review-details"></dl><p id="review-error" role="alert"></p><div class="actions"><button id="cancel-send" class="secondary">Cancel</button><button id="confirm-send" type="button">Confirm &amp; send</button></div></dialog>';
  root.append(dialogTemplate.content.cloneNode(true));
  const cancelPrepared = value => value.chain === 'nodus' ? ui.cancelNodusSend(value.id)
    : isSolanaTron(value.chain) ? ui.cancelSolanaTronSend(value.chain, value.id) : ui.cancelEvmSend(value.id);
  function cancelReview() {
    clearTimeout(reviewTimer);
    if (review) void cancelPrepared(review).catch(() => {});
    review = undefined; if ($('review-dialog').open) $('review-dialog').close();
  }
  $('cancel-send').onclick = cancelReview;
  $('review-dialog').addEventListener('cancel', event => { event.preventDefault(); if (!$('cancel-send').disabled) cancelReview(); });
  function showPrepared(prepared, { chain = 'nodus', title = 'Review transfer' } = {}) {
    cancelReview();
    if (disposed || selected !== chain) { void cancelPrepared({ ...prepared, chain }).catch(() => {}); return; }
    const value = { ...prepared, chain }; review = value;
    const rows = prepared.review || [];
    $('review-title').textContent = title;
    $('review-details').replaceChildren();
    const expires = prepared.expiresAt && !rows.some(([key]) => key === 'Review expires') ? [['Review expires', new Date(prepared.expiresAt).toLocaleTimeString()]] : [];
    for (const [key, text] of [...rows, ...expires]) $('review-details').append(element('dt', key), element('dd', text, ['Address check', 'Name check', 'Timing'].includes(key) ? 'notice' : ''));
    $('review-notice').textContent = `${selectedNetwork(chain).label} transaction. Sending cannot be undone.`;
    const confirmText = { claim: 'Confirm & claim', delegate: 'Confirm & delegate', undelegate: 'Confirm & undelegate', stake: 'Confirm & bond', name: 'Confirm & register' };
    $('confirm-send').textContent = confirmText[value.kind] || 'Confirm & send';
    $('review-error').textContent = ''; $('confirm-send').disabled = true; $('cancel-send').disabled = false;
    $('review-dialog').showModal();
    reviewTimer = setTimeout(() => { if (!disposed && review === value) $('confirm-send').disabled = false; }, 600);
  }
  $('send-form').onsubmit = event => {
    event.preventDefault();
    if ($('review-button').disabled || networks[selected].receiveOnly) return;
    return run(async () => {
      const chain = selected, started = readGeneration;
      const fields = { to: $('recipient').value, amount: $('amount').value, ...(chain === 'ixios' ? { maxGasPrice: $('ixios-max-gas-price').value } : {}), ...(chain === 'asentum' ? { maxFeePerGas: $('asentum-max-fee').value } : {}), ...(chain === 'xion' ? {feeAtoms:$('xion-fee-atoms').value,gasLimit:$('xion-gas-limit').value} : {}) };
      const prepared = chain === 'nodus' ? await ui.prepareNodusSend({ ...fields, tokenId: $('asset').value })
        : isSolanaTron(chain) ? await ui.prepareSolanaTronSend({ ...fields, chain, symbol: $('asset').value })
        : await ui.prepareEvmSend({ ...fields, chain, symbol: $('asset').value });
      const value = { ...prepared, chain };
      if (disposed || started !== readGeneration) { await cancelPrepared(value); return; }
      showPrepared(prepared, { chain });
    });
  };
  $('confirm-send').onclick = () => {
    if (!review || $('confirm-send').disabled) return;
    $('confirm-send').disabled = $('cancel-send').disabled = true;
    const value = review; review = undefined;
    return run(async () => {
      try {
        const hash = value.chain === 'nodus' ? await ui.confirmNodusSend(value.id)
          : isSolanaTron(value.chain) ? await ui.confirmSolanaTronSend(value.chain, value.id) : await ui.confirmEvmSend(value.id);
        message(`Transaction submitted; confirmation is pending. Transaction ID ${hash}.`);
        if (value.chain === 'nodus' && NOTICE_NAMES[value.kind] && !disposed) { notice.show(NOTICE_NAMES[value.kind], { hash, status: 'pending' }); noticeFollow.start(); }
        if (!value.kind) { book.offer(value.chain, value.to, value.named?.name || value.recipientName); $('recipient').value = $('amount').value = ''; }
        if (['delegate', 'undelegate', 'stake'].includes(value.kind)) earn.sent();
        if (value.kind === 'name') names.sent();
        if (value.kind === 'claim') void claim.refresh();
        await loadBalances(true);
      } catch (error) {
        const note = error.data?.activityTracked ? value.chain === 'nodus'
          ? ' The outcome is tracked in Activity; its coins stay held until it is included or its expiry block passes.'
          : ' A broadcast failure can have an uncertain outcome. Check your address on the chain explorer before creating another transfer.' : '';
        throw new Error(`${error.message}${note}`);
      } finally { if ($('review-dialog').open) $('review-dialog').close(); if (value.chain === 'nodus') void claim.refresh(); }
    });
  };

  async function loadHistory(manual = false) {
    historyController?.abort();
    const controller = new AbortController(); historyController = controller;
    const chain = selected, networkId = selectedNetwork(selected).id, started = ++readGeneration;
    if (!capabilitiesFor(chain).history) {
      $('history').replaceChildren(); $('history-status').textContent = ''; return;
    }
    let history;
    if (chain === 'nodus') { await ui.loadNodusHistory(); history = ui.state.nodusHistory; }
    else if (isSolanaTron(chain)) { await ui.loadSolanaTronHistory(chain, { manual }); history = ui.state.solanaTronHistory[chain]; }
    // XION on every network (the receive-only test network included) is read by the background holder, which keeps the page
    // encrypted for the saved wallet (src/background/xion.js getHistory); this window has no storage of its own.
    else if (chain === 'xion') { await ui.loadSolanaTronHistory(chain, { manual }); history = ui.state.solanaTronHistory[chain]; }
    else if (['qtc', 'splendor'].includes(chain)) {
      $('history').replaceChildren(); $('history-status').textContent = 'Reading native account history…';
      const address = ui.state.pqAddresses?.[chain]?.[networkId];
      if (!address) throw new Error('Receive address is unavailable.');
      const rows = await readPublicHistory(chain, address, { networkId, signal: controller.signal });
      history = { rows, local: [], status: `Up to 50 records reported by ${HISTORY_SOURCES[chain]}. May be incomplete or stale; not inclusion proof.` };
    }
    else if (chain === 'bsc') history = { rows: [], status: 'Account history is not supported on BNB Smart Chain.' };
    else {
      let timer, finished = false;
      const current = () => !finished && !disposed && started === readGeneration && selected === chain;
      const poll = async () => {
        if (!current()) return;
        try {
          const snapshot = await ui.request('getChainHistory', [chain, { poll: true }]);
          if (current()) $('history-status').textContent = snapshot.status || '';
        } catch { /* the original request reports its failure */ }
        finally { if (current()) timer = setTimeout(poll, 1000); }
      };
      timer = setTimeout(poll, 1000);
      try { history = await ui.request('getChainHistory', [chain, { manual }]); }
      finally { finished = true; clearTimeout(timer); }
    }
    if (disposed || controller.signal.aborted || started !== readGeneration || selected !== chain || selectedNetwork(chain).id !== networkId) return;
    const detached = element('div');
    if (chain === 'nodus') renderNodusHistory(document, detached, history, { refresh: () => loadHistory(true) });
    else renderSolanaTronHistory(document, detached, { chain, history }, { refresh: () => loadHistory(true),
      resubmit: hash => run(async () => {
        if (!['soqucoin','splendor','asentum','xion','ckb','qtc','ixios'].includes(chain) || selected !== chain) return;
        const started=readGeneration, prepared=await ui.request(chain === 'ixios' ? 'prepareIxiosResubmit' : chain === 'qtc' ? 'prepareQtcResubmit' : chain === 'ckb' ? 'prepareCkbResubmit' : chain === 'xion' ? 'prepareXionResubmit' : chain === 'asentum' ? 'prepareAsentumResubmit' : chain === 'splendor' ? 'prepareSplendorResubmit' : 'prepareSoqucoinResubmit', [hash]);
        if(disposed || selected !== chain || started !== readGeneration) { await ui.cancelSolanaTronSend(chain,prepared.id);return; }
        showPrepared(prepared,{chain,title:'Review same-transaction recovery'});
      }) });
    $('history').replaceChildren(...(detached.querySelector('.activity-list')?.children || []));
    $('history-status').textContent = history?.error || history?.activityError || history?.status || '';
  }
  $('history-refresh').onclick = () => run(() => loadHistory(true));
  book = mountAddressBook({ root, document, ui, networks, selected: () => selected, navigate, run });
  earn = mountEarn({ root, document, ui, selected: () => selected, portfolio, run, showReview: showPrepared, navigate });
  names = mountNameBlock({ root, ui, selected: () => selected, run, showReview: showPrepared });
  const registerName = $('wallet-register-name').onclick;
  $('wallet-register-name').onclick = () => { selectAsset('nodus', 'NODUS', 'choose'); navigate('receive'); registerName(); };
  claim = mountClaimAction({ ui, portfolio, run, showReview: showPrepared });
  contracts = mountContractsPage({ rootNode: $('evm-root'), panelNode: $('evm-panel'), ui });
  vaults = mountVaultsPage({ rootNode: $('vaults-root'), panelNode: $('vault-panel'), ui, messagesHost: ui.connectHost });
  mountSavedSettings({ root, ui, run }); mountDeleteWallet({ root, document, ui, run, status });
  const mergedLog = {
    entries(filter = 'all') { return [...sessionLog.entries(filter), ...backgroundLog.entries.filter(LOG_FILTERS[filter] || LOG_FILTERS.all)].sort((a, b) => a.at - b.at); },
    running(filter = 'all') { return [...sessionLog.running(filter), ...backgroundLog.running.filter(LOG_FILTERS[filter] || LOG_FILTERS.all)].sort((a, b) => a.at - b.at); },
    subscribe(listener) { const stop = sessionLog.subscribe(listener); logSubscriptions.push(stop); return stop; },
    exportText(options) {
      const header = sessionLog.exportText(options).split('\n').slice(0, 7).join('\n');
      const lines = [...this.entries(), ...this.running()].sort((a, b) => a.at - b.at).map(line => `${dateTimeText(line.at)} [${line.category}]${line.error ? ' !' : ''} ${line.text}`);
      return `${header}\n\n${lines.join('\n') || '(no entries)'}\n`;
    } };
  mountSessionLogView({ panel: $('session-logs'), filter: $('session-log-filter'), output: $('session-log-text'), copy: $('session-log-copy'), download: $('session-log-download'), status: $('session-log-status') },
    { log: mergedLog, version: globalThis.chrome?.runtime?.getManifest?.().version || 'unknown' });
  async function readBackgroundLog() { try { const value = await ui.request('getSessionLog'); if (!disposed) backgroundLog = value; } catch { /* the next visible read retries */ } }
  const logClock = setInterval(() => { if ($('session-logs').open && !document.hidden) void readBackgroundLog(); }, 1000);
  const resume = () => { if (!document.hidden) void ui.request('checkNodusLiveness').catch(error => sessionLog.log('net', error, { error: true })); };
  window.addEventListener('online', resume); window.addEventListener('pageshow', resume); document.addEventListener('visibilitychange', resume);
  void readBackgroundLog();
  function updateContractAvailability() {
    const state = ui.state;
    const available = capabilitiesFor(selected).contracts;
    $('nav-evm').hidden = $('evm-panel').hidden = !available;
    if (shownPage === 'contracts' && !available) showPage(null);
  }
  // Existing extension-only site grants/recovery reauthentication remain
  // reachable inside Device & settings; vault mutation is still background-owned.
  const settings = element('div');
  renderSettings(document, settings, ui.state, {
    setAutoLock,
    setChainNetwork: (chain, network) => run(() => ui.setChainNetwork(chain, network)),
    selectEvmNetwork: chain => run(() => ui.selectEvmNetwork(chain)),
    setEvmEndpoint: (chain, endpoint) => run(() => ui.setEvmEndpoint(chain, endpoint)),
    discardActivity: () => run(() => ui.discardNodusActivity()), reveal,
  });
  $('auto-lock-minutes').onchange = () => setAutoLock(Number($('auto-lock-minutes').value));
  const recoveryBlock = settings.querySelector('#reveal-password').closest('.page-block');
  recoveryBlock.querySelector('h2').replaceWith(element('h4', 'Reveal recovery phrase'));
  $('device-panel').append(recoveryBlock);
  // The network of every chain that has more than one is chosen here and nowhere else (operator, 2026-11-12: "Hepsini settings'e
  // taşı. Cüzdan ekranından seçim yapılmayacak."): one list per chain in CHAIN_NETWORKS, always shown, whichever chain the wallet
  // screen has selected. The wallet screen only displays the choice.
  const networkLists = element('div'); networkLists.id = 'network-settings';
  const networkChoices = Object.entries(CHAIN_NETWORKS).filter(([, choices]) => choices.length > 1);
  for (const [chain, choices] of networkChoices) {
    const block = element('div', undefined, 'auto-lock'), label = element('label', `${networks[chain].name} network`), select = element('select');
    label.htmlFor = select.id = `network-${chain}`;
    for (const choice of choices) { const option = element('option', choice.label); option.value = choice.id; select.append(option); }
    // A PQ chain redraws its address, history and balance for the new network (choosePqNetwork); the others persist the choice and refresh.
    select.onchange = isPqChain(chain) ? () => choosePqNetwork(chain, select.value)
      : () => run(async () => { await ui.request('setChainNetwork', [chain, select.value]); await ui.refresh(); });
    block.append(label, select); networkLists.append(block);
  }
  $('rpc-settings').before(networkLists);
  const evmSelect = settings.querySelector('#evm-network');
  if (evmSelect) $('rpc-settings').append(settings.querySelector('label[for="evm-network"]'), evmSelect);
  function populateRpc() {
    const chain = selected, choices = networks[chain]?.rpcOptions || [];
    $('rpc-choice').replaceChildren(...choices.map(provider => { const option = element('option', provider.label); option.value = provider.url; return option; }));
    const enabled = ['ethereum', 'bsc'].includes(chain);
    $('rpc-settings').hidden = isPqChain(chain);
    for (const node of [$('rpc-choice'), $('save-rpc'), $('rpc-settings').querySelector('label[for="rpc-choice"]')]) node.hidden = !enabled;
    if (enabled) {
      const custom = element('option', 'Custom HTTPS endpoint…'); custom.value = 'custom'; $('rpc-choice').append(custom);
      const endpoint = ui.state.evm?.endpoints?.[evmEndpointKey(chain)] || networks[chain].endpoint;
      const provider = choices.find(choice => endpointUrl(choice.url) === endpointUrl(endpoint));
      $('rpc-choice').value = provider?.url ?? 'custom'; $('rpc-endpoint').value = provider?.url ?? endpoint;
    }
    showCustomRpc();
    if (!enabled) $('rpc-endpoint').hidden = $('rpc-endpoint-label').hidden = true;
  }
  function showCustomRpc() { $('rpc-endpoint').hidden = $('rpc-endpoint-label').hidden = $('rpc-choice').value !== 'custom'; }
  $('rpc-choice').onchange = showCustomRpc;
  $('save-rpc').onclick = () => run(() => ui.setEvmEndpoint(selected, $('rpc-choice').value === 'custom' ? $('rpc-endpoint').value : $('rpc-choice').value));
  $('discard-activity').onclick = () => run(async () => message(await ui.discardNodusActivity() || ''));
  root.querySelector('.device-logs-link a').onclick = event => { event.preventDefault(); navigate('logs'); };
  function update() {
    if (disposed) return;
    const state = ui.state;
    networks = networkDefinitions();
    for (const [chain, config] of Object.entries(networks)) {
      const testnet = (isPqChain(chain) || ['solana', 'tron', 'ixios', ...EVM_FAMILIES].includes(chain)) && selectedNetwork(chain).id !== 'mainnet';
      const endpoint = endpoints()[chain], previousEndpoint = endpointVersions.get(chain);
      const version = JSON.stringify([config, testnet, endpoint, publicAddresses()[chain], selectedNetwork(chain).id]);
      if (networkVersions.get(chain) !== version) {
        const before = networkVersions.get(chain); networkVersions.set(chain, version);
        endpointVersions.set(chain, endpoint);
        // `networkId`: the selected network's own id, so two test networks of one chain (Solana Testnet and Devnet) differ.
        portfolio.setNetwork(chain, { ...config, testnet, networkId: selectedNetwork(chain).id }, { keepRead: !before || chain === 'nodus', forgetKept: ['algorand', 'ckb'].includes(chain) || (chain === 'ixios' && !!before && JSON.parse(before).at(-1) !== selectedNetwork(chain).id) });
        if (opened && before && previousEndpoint !== endpoint) portfolio.changeEndpoint(chain, endpoint);
        if (opened) portfolio.setAddress(chain, publicAddresses()[chain]);
      }
    }
    $('auto-lock-minutes').value = String(state.preferences.autoLockTimeLimit);
    $('auto-lock-note').textContent = extensionAutoLockNote(state.preferences.autoLockTimeLimit);
    $('wallet-storage-state').textContent = 'Encrypted copy saved in this browser.';
    $('vault-storage-title').textContent = 'Change saved password';
    $('vault-save-explain').textContent = 'This wallet is already saved in this browser. To change its local password, enter your current password and your new password twice, tick the box, then press Change saved password. Your recovery words and wallet addresses stay the same.';
    $('vault-password-controls').hidden = false; $('vault-current-password').hidden = false;
    $('vault-save').hidden = true; $('vault-change').hidden = false;
    $('vault-password-label').textContent = 'New password (at least 16 characters)';
    $('vault-confirm-label').textContent = 'Confirm new password';
    updateAddressStatus();
    const activityError = state.nodus?.activityError || (state.nodus?.quarantinedCount ? `${state.nodus.quarantinedCount} saved records could not be read; their coins stay held.` : '');
    $('vault-status').textContent = activityError; $('discard-activity').hidden = !activityError;
    const tokens = JSON.stringify(selected === 'nodus' ? state.nodus?.tokens : null), address = publicAddresses()[selected];
    const identity = networkIdentity(state);
    if (identity !== previousNetwork || tokens !== previousTokens || address !== previousAddress) {
      if (previousNetwork && identity !== previousNetwork) { readGeneration++; cancelReview(); }
      previousNetwork = identity; previousTokens = tokens; previousAddress = address; selectChain();
    }
    for (const [chain] of networkChoices) $(`network-${chain}`).value = selectedNetwork(chain).id;
    if (evmSelect) evmSelect.value = state.evm.selectedChain;
    updateContractAvailability();
    // A proof round of the listed coins ended with a change (src/background/nodus.js proofsEnded): the balance is read again, as the
    // web wallet does (src/app.js onProven), and so is the account history on the Activity page, so that what was "being checked"
    // shows what is proven now.
    const proofRound = state.nodusProofRound ?? 0;
    if (proofRound !== lastProofRound) { const first = lastProofRound === undefined; lastProofRound = proofRound; if (!first) { portfolio.reread('nodus'); if (shownPage === 'wallet-activity' && selected === 'nodus') void loadHistory(); } }
    book.update(); earn.update(); names.update(); claim.update(); contracts.update(); vaults.update();
    if (shownPage && root.querySelector(`.wallet-page[data-page="${shownPage}"] .dashboard-panel`)?.hidden) navigate(null);
    renderSites(document, connections, state, origin => run(() => ui.revoke(origin)));
  }
  update(); route();
  return {
    update, resetAssetView, navigate,
    // Whether `chain` can send now (capability and not receive-only): the chat's "Send NODUS" follows it (connect.js).
    canSend: chain => pageSupported(chain, 'send'),
    // The bottom bar leaves Settings for Connect: the shown words go with the page (same condition as showPage).
    leaveSettings() { if (shownPage === 'settings') clearReveal(); },
    payContact(fp) { selectAsset('nodus', 'NODUS', 'send'); $('recipient').value = fp; navigate('send'); },
    async loadBalances(force = false) { await initial; if (force && !disposed) await portfolio.refresh(); },
    dispose() {
      disposed = true; readGeneration++; cancelReview(); portfolio.setAutoRefresh(0); portfolio.clear();
      noticeFollow.stop(); notice.dismiss();
      historyController?.abort(); pendingPqNetworks.clear(); pqStatus.textContent = '';
      $('receive-address').textContent = ''; $('receive-qr').replaceChildren();
      $('copy-address').disabled = $('quick-receive').disabled = true;
      book.dispose(); earn.dispose(); names.dispose(); claim.dispose(); contracts.dispose(); vaults.dispose();
      $('session-logs').open = false; logSubscriptions.forEach(stop => stop()); clearInterval(logClock);
      window.removeEventListener('online', resume); window.removeEventListener('pageshow', resume); document.removeEventListener('visibilitychange', resume);
      window.removeEventListener('hashchange', route); root.after(status);
    },
  };
}
