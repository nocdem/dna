// Nodus Scan. Wire fields and base units follow explorer/src/exp_http.c (index schema v2,
// version-3 chain: blocks carry items, an item is addressed by "height:index").
// Amounts stay decimal strings / BigInt. API data is never rendered as HTML.
// Nodus EVM P4-C: a transaction's "evm" section, and a 64-hex EVM address on the address page
// (explorer /api/evm/contract: account, contract creation, recent events, EVM transactions).
(() => {
  'use strict';
  const tr = window.nodusLanguage === 'tr';
  const t = (en, turkish) => tr ? turkish : en;
  const $ = id => document.getElementById(id);
  const zeroToken = '0'.repeat(128);
  const page = document.body.dataset.page;
  const query = new URLSearchParams(location.search);
  const rawIdentifier = query.get(page === 'block' ? 'h' : page === 'tx' ? 'hash' : 'fp');
  // A 128-hex id / fingerprint, or (Nodus EVM) a 64-hex EVM address, is used lower-case.
  const identifier = rawIdentifier && /^(?:[a-fA-F0-9]{128}|[a-fA-F0-9]{64})$/.test(rawIdentifier) ? rawIdentifier.toLowerCase() : rawIdentifier;
  const isEvmAddress = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  let pageNumber = 1, snapshotTip = null, lastPage = 1, blockRequest = 0, searchRequest = 0;
  let nextCursor = null, historyLoading = false, refreshing = false;
  let paydayPager;
  const el = (tag, text, className) => {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  };
  const link = (href, label) => {
    const a = el('a', label); a.href = window.nodusLink(href); return a;
  };
  function amount(raw) {
    if (raw === null || raw === undefined || !/^-?\d+$/.test(String(raw))) return '—';
    if (typeof raw === 'number' && !Number.isSafeInteger(raw)) return '—';
    const value = BigInt(raw), negative = value < 0n, magnitude = negative ? -value : value;
    const fraction = (magnitude % 100000000n).toString().padStart(8, '0').replace(/0+$/, '');
    return (negative ? '-' : '') + (magnitude / 100000000n) + (fraction ? '.' + fraction : '');
  }
  const money = raw => amount(raw) === '—' ? '—' : amount(raw) + ' NODUS';
  // EVM amounts are wei (a decimal string, up to 256 bits). 1 raw unit (10^-8 NODUS) = 10^10 wei,
  // so NODUS = wei / 10^18 — the same conversion as web-wallet/src/evm/units.js (formatUnits(wei,
  // 18): trailing zeros removed) and nodus-cli `evm balance` (nodus/tools/nodus-cli.c
  // evm_wei_to_nodus). BigInt only.
  function weiMoney(wei) {
    if (typeof wei !== 'string' || !/^(0|[1-9]\d{0,77})$/.test(wei)) return '—';
    const v = BigInt(wei), base = 10n ** 18n, whole = v / base, frac = v % base;
    const text = frac === 0n ? whole.toString() : whole + '.' + frac.toString().padStart(18, '0').replace(/0+$/, '');
    return text + ' NODUS';
  }
  const weiDetail = wei => weiMoney(wei) === '—' ? '—' : weiMoney(wei) + ' (' + wei + ' wei)';
  const short = value => value.length > 28 ? value.slice(0, 14) + '…' + value.slice(-10) : value;
  function hash(value, destination) {
    if (typeof value !== 'string' || !value) return el('span', '—', 'muted');
    if (destination) { const a = link(destination, short(value)); a.title = value; return a; }
    const wrap = el('span', undefined, 'hash-value');
    const full = el('span', value, 'mono');
    const copy = el('button', t('Copy', 'Kopyala'), 'hash copy-hash'); copy.type = 'button';
    copy.setAttribute('aria-label', t('Copy full identifier', 'Tam kimliği kopyala'));
    copy.addEventListener('click', async () => {
      try {
        if (!navigator.clipboard) throw new Error();
        await navigator.clipboard.writeText(value);
        copy.textContent = t('Copied', 'Kopyalandı');
      } catch {
        copy.textContent = t('Select text to copy', 'Metni seçip kopyala');
        const selection = window.getSelection(), range = document.createRange();
        range.selectNodeContents(full); selection.removeAllRanges(); selection.addRange(range);
      }
    });
    wrap.append(full, copy); return wrap;
  }
  // Block time is milliseconds since the Unix epoch (the block header's time).
  function time(ms) {
    const date = new Date(Number(ms));
    if (!Number.isFinite(date.getTime()) || Number(ms) <= 0) return el('span', '—');
    const node = el('time', date.toISOString().slice(0, 19).replace('T', ' ') + ' UTC');
    node.dateTime = date.toISOString(); return node;
  }
  const opLabel = item => typeof item.op === 'string' && item.op ? item.op.toUpperCase() : String(item.kind ?? '—').toUpperCase();
  function opBadges(item) {
    const wrap = el('span', undefined, 'tx-title-row');
    wrap.append(el('span', opLabel(item), 'badge'));
    if (typeof item.name === 'string' && item.name) wrap.append(el('span', t('Name: ', 'İsim: ') + item.name, 'badge'));
    if (item.refused) wrap.append(el('span', t('Refused', 'Reddedildi') + ' · ' + t('code ', 'kod ') + item.code, 'badge'));
    return wrap;
  }
  const position = item => typeof item.position === 'string' ? item.position : '—';
  // A block with no items is a heartbeat: the chain commits one while idle
  // (create_empty_blocks_interval) — shown as such instead of "0" (operator 2026-10-01).
  const itemCount = n => Number(n) === 0 ? el('span', t('Heartbeat', 'Boş blok'), 'badge') : n;
  // The index API does not percent-decode: a height, a hex id or a "height:index" position is
  // sent as it is (all of [0-9a-f:], legal in a path and a query); anything else is encoded.
  const apiValue = value => /^[0-9a-f:]+$/.test(String(value)) ? String(value) : encodeURIComponent(value);
  const txHref = item => 'tx.html?hash=' + encodeURIComponent(position(item));
  const token = value => value === zeroToken ? el('span', 'NODUS', 'token-native') : el('span', typeof value === 'string' ? short(value) : '—', 'mono');
  async function api(path) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch('api' + path, { headers: { Accept: 'application/json' }, signal: controller.signal, cache: 'no-store' });
      if (!response.ok) {
        const error = new Error(response.status === 404 ? t('Record not found.', 'Kayıt bulunamadı.') : response.status === 400 ? t('Check the identifier and try again.', 'Yazdığın kimliğe bir daha bak ve yeniden dene.') : t('The chain index is unavailable. Try refreshing shortly.', 'Zincir verilerine şu anda ulaşılamıyor. Biraz sonra sayfayı yenile.'));
        error.status = response.status; throw error;
      }
      const body = await response.json();
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error(t('Unexpected index response.', 'Sunucudan beklenmeyen bir cevap geldi.'));
      return body;
    } catch (error) {
      if (error instanceof TypeError || error.name === 'AbortError' || error instanceof SyntaxError) throw new Error(t('The chain index is unavailable. Try refreshing shortly.', 'Zincir verilerine şu anda ulaşılamıyor. Biraz sonra sayfayı yenile.'));
      throw error;
    } finally { clearTimeout(timer); }
  }
  function errorBox(container, error) { container.replaceChildren(el('div', error.message, 'error-box')); }
  function row(cells) {
    const node = el('tr');
    cells.forEach(cell => { const td = el('td'); td.append(cell instanceof Node ? cell : document.createTextNode(String(cell))); node.append(td); });
    return node;
  }
  function messageRow(body, message, columns, isError = false) {
    const td = el('td'); td.colSpan = columns; td.append(el('div', message, isError ? 'error-box' : 'muted'));
    const r = el('tr'); r.append(td); body.replaceChildren(r);
  }
  function table(headers, rows, empty, id) {
    const table = el('table', undefined, 'data-table');
    table.tabIndex = 0;
    const head = el('thead'), hr = el('tr');
    headers.forEach(label => { const th = el('th', label); th.scope = 'col'; hr.append(th); });
    head.append(hr); const body = el('tbody'); if (id) body.id = id;
    body.append(...rows); if (!rows.length) messageRow(body, empty, headers.length);
    table.append(head, body); return table;
  }
  function fields(entries) {
    const grid = el('div', undefined, 'detail-grid');
    entries.forEach(([label, value]) => { const node = el('div', undefined, 'detail-value'); node.append(value instanceof Node ? value : document.createTextNode(String(value))); grid.append(el('div', label, 'detail-label'), node); });
    return grid;
  }
  function moreButton(onClick) {
    const more = el('button', t('Load more', 'Daha fazlasını göster'), 'btn-secondary'); more.id = 'load-more-btn'; more.type = 'button';
    more.hidden = nextCursor === null; more.addEventListener('click', onClick);
    const error = el('div'); error.id = 'history-error'; error.setAttribute('role', 'status');
    return [error, more];
  }
  const nonnegativeInteger = value => Number.isSafeInteger(value) && value >= 0;
  const rawMoney = value => typeof value === 'string' && /^\d+$/.test(value);
  const rewardCoverage = data => nonnegativeInteger(data.from_height) && nonnegativeInteger(data.at_height);
  const rewardCursor = value => value === null || (typeof value === 'string' && /^[1-9]\d*:\d+$/.test(value));
  const payoutItem = item => item && nonnegativeInteger(item.sequence) && rawMoney(item.amount);
  const rewardItem = item => payoutItem(item) && nonnegativeInteger(item.height) && nonnegativeInteger(item.time);
  const payoutRecipient = item => payoutItem(item) && typeof item.address === 'string' && /^[a-fA-F0-9]{128}$/.test(item.address);
  function coverageText(data, pending = false) {
    return pending
      ? t(`Payout records from block ${data.from_height}; pending rewards at block ${data.at_height}.`, `Ödeme kayıtları ${data.from_height}. bloktan başlıyor. Bekleyen ödüller ${data.at_height}. bloğa göre.`)
      : t(`Payout records from block ${data.from_height}; source at block ${data.at_height}.`, `Ödeme kayıtları ${data.from_height}. bloktan başlıyor. Veriler ${data.at_height}. bloğa göre.`);
  }
  function releaseCoverageText(data) {
    return t(`Stake release records from block ${data.from_height}; source at block ${data.at_height}.`, `Stake iadesi kayıtları ${data.from_height}. bloktan başlıyor. Veriler ${data.at_height}. bloğa göre.`);
  }
  // A list's status texts. Payouts are the default; stake releases (returned stake, not a
  // reward — explorer /api/releases and the releases list of /api/rewards) pass their own.
  const payoutTexts = {
    loading: t('Loading payouts…', 'Ödemeler yükleniyor…'),
    more: t('Load more payouts', 'Daha fazla ödeme göster'),
    unexpected: t('Unexpected payout response.', 'Ödemeler için beklenmeyen bir cevap geldi.'),
    changed: t('Payout records changed. Refresh to load current history.', 'Ödeme kayıtları değişti. Güncel halini görmek için sayfayı yenile.'),
    cursor: t('Unexpected payout cursor.', 'Ödeme listesinin devamı yüklenemedi.'),
    unavailable: t('Payout data unavailable. ', 'Ödeme bilgisi alınamıyor. ')
  };
  const releaseTexts = {
    loading: t('Loading stake releases…', 'Stake iadeleri yükleniyor…'),
    more: t('Load more stake releases', 'Daha fazla stake iadesi göster'),
    unexpected: t('Unexpected stake release response.', 'Stake iadeleri için beklenmeyen bir cevap geldi.'),
    changed: t('Stake release records changed. Refresh to load current history.', 'Stake iadesi kayıtları değişti. Güncel halini görmek için sayfayı yenile.'),
    cursor: t('Unexpected stake release cursor.', 'Stake iadesi listesinin devamı yüklenemedi.'),
    unavailable: t('Stake release data unavailable. ', 'Stake iadesi bilgisi alınamıyor. ')
  };
  // Every payout list owns its cursor and in-flight request. Loading block transactions or
  // address transactions cannot alter it, and refreshing invalidates an older page request.
  // Totals and coverage stay at the first-page snapshot while immutable older rows load.
  function payoutPager({ body, button, status, columns, empty, path, validate, items, cursor, render, summary, texts = payoutTexts }) {
    let next = null, busy = false, request = 0, expanded = false, snapshot = null;
    async function load(append = false) {
      if (append && (busy || next === null)) return;
      const current = ++request;
      busy = true; button.disabled = true; status.replaceChildren();
      if (!append) {
        next = null; expanded = false; snapshot = null; button.hidden = true;
        messageRow(body, texts.loading, columns);
      }
      body.setAttribute('aria-busy', 'true');
      try {
        const data = await api(path(append ? next : null));
        if (current !== request) return;
        if (!validate(data)) throw new Error(texts.unexpected);
        if (append && (!snapshot || data.from_height !== snapshot.from_height || data.at_height < snapshot.at_height)) {
          throw new Error(texts.changed);
        }
        const records = items(data), rows = records.map(render), following = cursor(data);
        if (append && following !== null && following === next) throw new Error(texts.cursor);
        if (append) { body.append(...rows); expanded = true; }
        else if (rows.length) body.replaceChildren(...rows);
        else messageRow(body, empty, columns);
        if (!append) {
          summary(data);
          snapshot = { from_height: data.from_height, at_height: data.at_height };
        }
        next = following; button.hidden = next === null;
      } catch (error) {
        if (current !== request) return;
        if (append) errorBox(status, error);
        else messageRow(body, texts.unavailable + error.message, columns, true);
      } finally {
        if (current === request) { busy = false; button.disabled = false; body.setAttribute('aria-busy', 'false'); }
      }
    }
    button.addEventListener('click', () => load(true));
    return { load, get expanded() { return expanded; }, get busy() { return busy; } };
  }
  function payoutSection(id, title, headers, texts = payoutTexts) {
    const section = el('section'); section.id = id;
    const summary = el('div'); summary.id = id + '-summary';
    const coverage = el('p', '', 'scan-explanation'); coverage.id = id + '-coverage';
    const dataTable = table(headers, [], texts.loading, id + '-tbody');
    const button = el('button', texts.more, 'btn-secondary payout-more');
    button.id = id + '-more'; button.type = 'button'; button.hidden = true;
    const status = el('div'); status.id = id + '-error'; status.setAttribute('role', 'status');
    section.append(el('h2', title), summary, coverage, dataTable, status, button);
    return { section, summary, coverage, body: dataTable.querySelector('tbody'), button, status };
  }
  function loadBlockPayouts(height, content) {
    const view = payoutSection('block-payouts', t('Reward payouts', 'Ödül ödemeleri'), [t('Recipient address', 'Alıcı adresi'), t('Amount', 'Tutar')]);
    content.append(view.section);
    return payoutPager({ ...view, columns: 2, empty: t('No payouts recorded for this block.', 'Bu blokta ödeme yapılmamış.'),
      path: from => '/payday/' + height + '?limit=100' + (from === null ? '' : '&from=' + apiValue(from)),
      validate: data => rewardCoverage(data) && data.height === height && rawMoney(data.total) && nonnegativeInteger(data.recipients) && Array.isArray(data.payouts) && data.payouts.every(payoutRecipient) && (data.next_from === null || nonnegativeInteger(data.next_from)),
      items: data => data.payouts, cursor: data => data.next_from,
      render: item => row([hash(item.address, 'address.html?fp=' + encodeURIComponent(item.address)), money(item.amount)]),
      summary: data => {
        view.summary.replaceChildren(fields([[t('Total paid', 'Toplam ödeme'), money(data.total)], [t('Recipients', 'Alıcı sayısı'), data.recipients]]));
        view.coverage.textContent = coverageText(data);
      }
    }).load();
  }
  function loadAddressRewards(content) {
    const view = payoutSection('address-rewards', t('Rewards', 'Ödüller'), [t('Payout block', 'Ödeme bloğu'), t('Time', 'Zaman'), t('Amount', 'Tutar')]);
    view.summary.replaceChildren(fields([[t('Recorded payouts', 'Yapılan ödemeler'), '—'], [t('Pending next payout', 'Sonraki ödemeyi bekleyen'), '—']]));
    view.section.append(el('p', t('Recorded payouts cover the history shown here, not lifetime earnings or the current balance. Paid rewards are already included in your balance while unspent; pending rewards are not spendable yet.', 'Bu tutar yalnızca burada görünen dönemin ödemelerini kapsar; bugüne kadarki bütün kazanç ya da bugünkü bakiye değildir. Ödenmiş ve harcanmamış ödüller zaten bakiyenin içindedir. Bekleyen ödüller ise ödeme gününe kadar harcanamaz.'), 'scan-explanation'));
    content.append(view.section);
    return payoutPager({ ...view, columns: 3, empty: t('No payouts for this address in the recorded period.', 'Gösterilen dönemde bu adrese ödeme yapılmamış.'),
      path: before => '/rewards/' + apiValue(identifier) + '?limit=25' + (before === null ? '' : '&before=' + apiValue(before)),
      validate: data => rewardCoverage(data) && data.address === identifier && rawMoney(data.paid_total) && rawMoney(data.pending) && Array.isArray(data.items) && data.items.every(rewardItem) && rewardCursor(data.next_before),
      items: data => data.items, cursor: data => data.next_before,
      render: item => row([link('block.html?h=' + encodeURIComponent(item.height), item.height), time(item.time), money(item.amount)]),
      summary: data => {
        view.summary.replaceChildren(fields([[t('Recorded payouts', 'Yapılan ödemeler'), money(data.paid_total)], [t('Pending next payout', 'Sonraki ödemeyi bekleyen'), money(data.pending)]]));
        view.coverage.textContent = coverageText(data, true);
      }
    }).load();
  }
  // Stake releases (explorer /api/releases/<height>): the validator bonds and delegations the
  // chain returned at an epoch boundary (a multiple of 720 blocks). The node records both under
  // one kind, so the two are not told apart here. Returned stake, not a reward.
  const releaseNote = () => el('p', t('A stake release returns a witness bond or a delegation to its owner at an epoch boundary. It is the owner’s own stake coming back, not a reward, and is not counted in payouts.', 'Stake iadesi, bir witness teminatının ya da delege edilmiş bir tutarın epoch bitince sahibine geri dönmesidir. Geri gelen, sahibinin kendi parasıdır; ödül değildir ve ödemelere katılmaz.'), 'scan-explanation');
  function loadBlockReleases(height, content) {
    const view = payoutSection('block-releases', t('Stake released', 'İade edilen stake'), [t('Owner address', 'Sahibinin adresi'), t('Amount', 'Tutar')], releaseTexts);
    view.section.append(releaseNote());
    content.append(view.section);
    return payoutPager({ ...view, columns: 2, texts: releaseTexts, empty: t('No stake released at this block.', 'Bu blokta stake iadesi yapılmamış.'),
      path: from => '/releases/' + height + '?limit=100' + (from === null ? '' : '&from=' + apiValue(from)),
      validate: data => rewardCoverage(data) && data.height === height && rawMoney(data.total) && nonnegativeInteger(data.count) && Array.isArray(data.releases) && data.releases.every(payoutRecipient) && (data.next_from === null || nonnegativeInteger(data.next_from)),
      items: data => data.releases, cursor: data => data.next_from,
      render: item => row([hash(item.address, 'address.html?fp=' + encodeURIComponent(item.address)), money(item.amount)]),
      summary: data => {
        view.summary.replaceChildren(el('p', t(`Stake released: ${data.count}, total ${money(data.total)}`, `${data.count} stake iadesi, toplam ${money(data.total)}`)));
        view.coverage.textContent = releaseCoverageText(data);
      }
    }).load();
  }
  // The address's stake releases: the releases list of /api/rewards/<fp>, paged by its own
  // release_before cursor, independent of the payout list and of paid_total.
  function loadAddressReleases(content) {
    const view = payoutSection('address-releases', t('Stake released', 'İade edilen stake'), [t('Release block', 'İade bloğu'), t('Time', 'Zaman'), t('Amount', 'Tutar')], releaseTexts);
    view.summary.replaceChildren(fields([[t('Stake released', 'İade edilen stake'), '—']]));
    view.section.append(releaseNote());
    content.append(view.section);
    return payoutPager({ ...view, columns: 3, texts: releaseTexts, empty: t('No stake released to this address in the recorded period.', 'Gösterilen dönemde bu adrese stake iadesi yapılmamış.'),
      path: before => '/rewards/' + apiValue(identifier) + '?limit=25' + (before === null ? '' : '&release_before=' + apiValue(before)),
      validate: data => rewardCoverage(data) && data.address === identifier && rawMoney(data.released_total) && Array.isArray(data.releases) && data.releases.every(rewardItem) && rewardCursor(data.next_release_before),
      items: data => data.releases, cursor: data => data.next_release_before,
      render: item => row([link('block.html?h=' + encodeURIComponent(item.height), item.height), time(item.time), money(item.amount)]),
      summary: data => {
        view.summary.replaceChildren(fields([[t('Stake released', 'İade edilen stake'), money(data.released_total)]]));
        view.coverage.textContent = releaseCoverageText(data);
      }
    }).load();
  }
  // Statistics page presentation. Amounts are the same raw-unit figures as everywhere else, shown
  // with digit groups (a narrow no-break space, as the page's own texts write "17 280"). A share is
  // part × 10 000 / whole in BigInt, floored, shown with two decimals — never a float.
  const rawUnits = value => (typeof value === 'string' && /^\d+$/.test(value)) || (Number.isSafeInteger(value) && value >= 0) ? BigInt(value) : null;
  const groupDigits = text => text.replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
  function groupedAmount(raw) {
    const text = amount(raw);
    if (text === '—') return text;
    const [whole, fraction] = text.split('.');
    return groupDigits(whole) + (fraction ? '.' + fraction : '');
  }
  const groupedMoney = raw => groupedAmount(raw) === '—' ? '—' : groupedAmount(raw) + ' NODUS';
  const share = (part, whole) => part === null || whole === null || whole <= 0n ? null : part * 10000n / whole;
  const percent = basis => basis === null ? '—' : (basis / 100n) + '.' + String(basis % 100n).padStart(2, '0') + ' %';
  // A key figure: the whole part large, the fraction (if any) smaller beside it.
  function bigAmount(node, raw) {
    const text = groupedAmount(raw), [whole, fraction] = text.split('.');
    node.replaceChildren(whole);
    if (fraction) node.append(el('span', '.' + fraction, 'frac'));
  }
  // A proportion bar: one rect per known part, x/width in basis points of the whole (SVG geometry,
  // so the page's style-src 'self' policy is untouched). Decorative — the shares are written out
  // beside every bar. Unknown parts are left out; an unknown whole leaves the empty track.
  function shareBar(container, parts, whole) {
    const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 10000 10'); svg.setAttribute('preserveAspectRatio', 'none'); svg.setAttribute('focusable', 'false');
    let start = 0n;
    if (whole !== null && whole > 0n) for (const [className, value] of parts) {
      if (value === null) continue;
      const x = start * 10000n / whole, end = (start + value) * 10000n / whole;
      start += value;
      if (end <= x) continue;
      const rect = document.createElementNS(ns, 'rect');
      for (const [k, v] of Object.entries({ x, y: 0, width: (end > 10000n ? 10000n : end) - x, height: 10 })) rect.setAttribute(k, String(v));
      rect.setAttribute('class', 'bar-seg ' + className);
      svg.append(rect);
    }
    container.replaceChildren(svg);
  }
  const supplyIds = ['circulating', 'reward', 'storage', 'compute', 'bandwidth', 'future'];
  function displaySupply(stats) {
    // Supply buckets (explorer /api/stats; decision 2026-09-30-scan-supply-buckets.md): the
    // total is supply_genesis (fixed), circulating is the explorer's own figure. treasury is
    // pool 1..9; Scan shows the four service pools. A null (older node) renders "—".
    const pools = Array.isArray(stats.treasury) && stats.treasury.length === 9 ? stats.treasury : [];
    const raw = { circulating: stats.circulating, reward: stats.reward_pool, storage: pools[0], compute: pools[1], bandwidth: pools[2], future: pools[3] };
    const total = rawUnits(stats.supply_genesis);
    // Key card: circulating / total, a thin bar and the circulating share of the total.
    if ($('stat-total')) bigAmount($('stat-total'), stats.supply_genesis);
    if ($('stat-circulating')) bigAmount($('stat-circulating'), stats.circulating);
    const circulating = rawUnits(stats.circulating);
    if ($('stat-supply-bar')) shareBar($('stat-supply-bar'), [['sw-circulating', circulating]], total);
    if ($('stat-supply-share')) $('stat-supply-share').textContent = percent(share(circulating, total));
    // Key card "Reward pools": every bucket after circulating, in the table's order.
    for (const id of supplyIds.slice(1)) if ($('pool-' + id)) bigAmount($('pool-' + id), raw[id]);
    for (const id of supplyIds) {
      $('bucket-' + id).textContent = groupedAmount(raw[id]);
      $('share-' + id).textContent = percent(share(rawUnits(raw[id]), total));
    }
    const parts = supplyIds.map(id => ['sw-' + id, rawUnits(raw[id])]);
    shareBar($('supply-bar'), parts, total);
    // The buckets above do not cover the whole total (the unclaimed allocation, the other pools
    // and burned coins are not itemised here): the rest is stated, not named.
    const listed = parts.every(([, v]) => v !== null) ? parts.reduce((sum, [, v]) => sum + v, 0n) : null;
    const rest = listed !== null && total !== null && total > listed ? share(total - listed, total) : null;
    $('supply-rest').textContent = rest === null || rest === 0n ? '' : t(`The other ${percent(rest)} of the total supply is not itemised on this page.`, `Toplam arzın kalan ${percent(rest)} kadarı bu sayfada ayrıca gösterilmiyor.`);
  }
  function displayStats(stats) {
    const indexed = stats.indexed_height, tip = stats.tip_height;
    const known = Number.isSafeInteger(indexed) && Number.isSafeInteger(tip);
    const behind = known && tip > indexed;
    const banner = $('staleness-banner'); banner.classList.toggle('hidden', !behind);
    banner.textContent = behind ? t(`Index catching up: ${indexed} of ${tip} blocks indexed.`, `Scan zinciri yakalıyor: ${tip} bloğun ${indexed} tanesi işlendi.`) : '';
    $('api-status').textContent = known ? (behind ? t('Index catching up', 'Scan zinciri yakalıyor') : t('Index matches the last reported tip', 'Scan, bildirilen son blokla aynı noktada')) : t('Index connected · synchronization status unknown', 'Bağlantı var · verilerin güncel olup olmadığı bilinmiyor');
    if (!$('stats-cards')) return;
    displaySupply(stats);
    displayStaking(stats.staking);
  }
  // Staking (explorer /api/stats "staking", explorer/README.md): the bonded validators — status
  // ACTIVE or ELIGIBLE — of the explorer's last node read. self_stake / delegated are raw-unit
  // strings; delegations counts (delegator, validator) pairs and is null when the node sent no
  // count. A null object (no read yet / the read failed) renders "—". Each element is optional,
  // so a page without the staking cards is left alone.
  // The bar splits self_stake against delegated (two separate sums); each share is of their sum.
  const stakeIds = ['validators', 'active', 'self', 'delegated', 'delegations', 'self-share', 'delegated-share'];
  function displayStaking(s) {
    const set = (id, value) => { if ($('stake-' + id)) $('stake-' + id).textContent = value; };
    const count = n => Number.isSafeInteger(n) && n >= 0 ? String(n) : '—';
    if (!s || typeof s !== 'object') {
      for (const id of stakeIds) set(id, '—');
      if ($('stake-bar')) shareBar($('stake-bar'), [], null);
      return;
    }
    const validators = count(s.validators), active = count(s.active_validators);
    set('validators', validators);
    set('active', validators === '—' || active === '—' ? '—' : t(`${active} active`, `${active} aktif`));
    set('self', groupedMoney(s.self_stake));
    set('delegated', groupedMoney(s.delegated));
    set('delegations', count(s.delegations));
    const self = rawUnits(s.self_stake), delegated = rawUnits(s.delegated);
    const both = self !== null && delegated !== null ? self + delegated : null;
    set('self-share', percent(share(self, both)));
    set('delegated-share', percent(share(delegated, both)));
    if ($('stake-bar')) shareBar($('stake-bar'), [['sw-self', self], ['sw-delegated', delegated]], both);
  }
  function statsUnavailable() {
    $('api-status').textContent = t('Index unavailable', 'Zincir verilerine ulaşılamıyor');
    $('staleness-banner').classList.add('hidden');
    if ($('stats-cards')) displaySupply({});
    displayStaking(null);
  }
  // Throughput (explorer /api/tps): applied transactions per second by block time, "now" being the
  // newest indexed block. tps is a decimal string with two decimals; history is 24 UTC hours,
  // oldest first (the newest is the hour in progress). Its own request: a failure here leaves the
  // rest of the Statistics page alone.
  const tpsText = value => typeof value === 'string' && /^\d+\.\d{2}$/.test(value) ? value : null;
  const validBucket = b => b && typeof b === 'object' && Number.isSafeInteger(b.start_ms) && Number.isSafeInteger(b.tx) && tpsText(b.tps) !== null;
  const cssColor = (name, fallback) => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
  const hourLabel = ms => new Date(ms).toISOString().slice(11, 16) + ' UTC';
  function tpsChart(history) {
    const ns = 'http://www.w3.org/2000/svg', barWidth = 10, height = 96;
    const values = history.map(b => Number(b.tps)), peak = Math.max(0, ...values);
    const peakBucket = history[values.indexOf(peak)];
    const svg = document.createElementNS(ns, 'svg');
    const attrs = (node, values) => { for (const [k, v] of Object.entries(values)) node.setAttribute(k, String(v)); return node; };
    attrs(svg, { viewBox: `0 0 ${history.length * barWidth} ${height}`, width: '100%', height, preserveAspectRatio: 'none', role: 'img' });
    svg.setAttribute('aria-label', t(`Transactions per second in each of the last ${history.length} hours, oldest first. Peak ${peakBucket.tps} TPS at ${hourLabel(peakBucket.start_ms)}.`, `Son ${history.length} saatin her biri için saniyedeki işlem sayısı, eskiden yeniye. En yüksek: ${peakBucket.tps} TPS, ${hourLabel(peakBucket.start_ms)}.`));
    const lime = cssColor('--lime', '#d5f998'), line = cssColor('--line', '#353a30');
    history.forEach((b, i) => {
      // A zero hour is a 1-unit baseline tick so every hour keeps its tooltip.
      const h = values[i] > 0 && peak > 0 ? Math.max(2, values[i] / peak * (height - 2)) : 1;
      const bar = attrs(document.createElementNS(ns, 'rect'), { x: i * barWidth + 1, y: height - h, width: barWidth - 2, height: h, fill: values[i] > 0 ? lime : line });
      const title = document.createElementNS(ns, 'title');
      title.textContent = hourLabel(b.start_ms) + ' — ' + b.tps + ' TPS · ' + b.tx + t(' transactions', ' işlem');
      bar.append(title); svg.append(bar);
    });
    // Visible scale under the bars: the first and the newest hour, and the peak.
    const axis = el('div', undefined, 'tps-axis');
    axis.append(el('span', hourLabel(history[0].start_ms)), el('span', t(`Peak ${peakBucket.tps} TPS`, `En yüksek ${peakBucket.tps} TPS`), 'tps-peak'), el('span', hourLabel(history[history.length - 1].start_ms)));
    const wrap = el('div'); wrap.append(svg, axis);
    return wrap;
  }
  function tpsUnavailable(message) {
    $('tps-minute').textContent = '—'; $('tps-hour').textContent = '—';
    $('tps-chart').replaceChildren(el('div', message, 'muted'));
    $('payday-next').textContent = '—'; $('apy-value').textContent = '—';
    paydayCard(null, 0);
  }
  // Next payday (explorer next_payday): a multiple of 17 280 blocks; the date is an estimate at the
  // current block pace, counted from the newest indexed block's time.
  function paydayText(p, nowMs) {
    if (!p || !Number.isSafeInteger(p.height)) return '—';
    if (!Number.isSafeInteger(p.est_ms) || p.est_ms < nowMs) return t(`block ${p.height} — no block pace yet`, `${p.height}. blok — blok hızı henüz belli değil`);
    const date = new Date(p.est_ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
    const left = duration((p.est_ms - nowMs) / 1000);
    return t(`block ${p.height} — est. ${date} (≈ ${left})`, `${p.height}. blok — tahmini ${date} (≈ ${left})`);
  }
  // Key card (#payday-blocks / #payday-eta): blocks left to the next payday (explorer
  // next_payday.blocks_left) and the same estimate as the Rewards panel. Optional elements.
  function paydayCard(p, nowMs) {
    const value = $('payday-blocks'), eta = $('payday-eta');
    if (!value || !eta) return;
    const known = p && Number.isSafeInteger(p.height) && Number.isSafeInteger(p.blocks_left) && p.blocks_left >= 0;
    if (!known) { value.textContent = '—'; eta.textContent = '—'; return; }
    const left = groupDigits(String(p.blocks_left));
    value.textContent = t(`${left} ${p.blocks_left === 1 ? 'block' : 'blocks'}`, `${left} blok`);
    if (!Number.isSafeInteger(p.est_ms) || p.est_ms < nowMs) { eta.textContent = t('No block pace yet', 'Blok hızı henüz belli değil'); return; }
    const date = new Date(p.est_ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
    eta.textContent = t(`est. ${date} (≈ ${duration((p.est_ms - nowMs) / 1000)})`, `tahmini ${date} (≈ ${duration((p.est_ms - nowMs) / 1000)})`);
  }
  // APY (explorer apy): the explorer's own figure, shown only when every input was known.
  const apyText = a => a && tpsText(a.apy) !== null ? a.apy + ' %' : '—';
  const paydayRow = p => row([link('block.html?h=' + encodeURIComponent(p.height), p.height), time(p.time), p.available ? groupedMoney(p.total) : t('Unavailable', 'Alınamıyor'), p.available ? p.recipients : '—']);
  function loadPaydays(automatic) {
    if (!paydayPager) {
      paydayPager = payoutPager({ body: $('paydays-tbody'), button: $('paydays-more'), status: $('paydays-error'), columns: 4,
        empty: t('No payday yet — the first is at block 17 280.', 'Henüz ödeme yapılmadı. İlk ödeme 17 280. blokta.'),
        path: before => '/paydays?limit=25' + (before === null ? '' : '&before=' + apiValue(before)),
        validate: data => rewardCoverage(data) && Array.isArray(data.paydays) && data.paydays.every(p => p && nonnegativeInteger(p.height) && nonnegativeInteger(p.time) && typeof p.available === 'boolean' && (p.available ? rawMoney(p.total) && nonnegativeInteger(p.recipients) : p.total === null && p.recipients === null)) && (data.next_before === null || nonnegativeInteger(data.next_before)),
        items: data => data.paydays, cursor: data => data.next_before, render: paydayRow,
        summary: data => { $('paydays-coverage').textContent = coverageText(data); }
      });
    }
    // Keep older paydays visible while an automatic update refreshes the chain figures.
    if (!automatic || (!paydayPager.expanded && !paydayPager.busy)) {
      $('paydays-coverage').textContent = '';
      return paydayPager.load();
    }
  }
  async function loadTps() {
    if (!$('tps-cards')) return;
    try {
      const data = await api('/tps');
      if (data.now_ms === null) { tpsUnavailable(t('No blocks indexed yet.', 'Dizinde henüz blok yok.')); return; }
      const minute = tpsText(data.last_minute?.tps), hour = tpsText(data.last_hour?.tps);
      if (minute === null || hour === null || !Number.isSafeInteger(data.now_ms) || !Array.isArray(data.history) || !data.history.length || !data.history.every(validBucket)) throw new Error(t('Unexpected index response.', 'Sunucudan beklenmeyen bir cevap geldi.'));
      $('tps-minute').textContent = minute + ' TPS';
      $('tps-hour').textContent = hour + ' TPS';
      $('tps-chart').replaceChildren(tpsChart(data.history));
      $('payday-next').textContent = paydayText(data.next_payday, data.now_ms);
      paydayCard(data.next_payday, data.now_ms);
      $('apy-value').textContent = apyText(data.apy);
    } catch (error) { tpsUnavailable(error.message); }
  }
  async function loadBlocks(requested, fresh = false, providedStats) {
    const current = ++blockRequest, body = $('blocks-tbody');
    try {
      if (fresh || snapshotTip === null) {
        const stats = providedStats ?? await api('/stats');
        if (current !== blockRequest) return;
        displayStats(stats);
        if (stats.indexed_height === null || stats.indexed_height === undefined) {
          messageRow(body, t('No blocks indexed yet.', 'Dizinde henüz blok yok.'), 4);
          $('blocks-pager').classList.add('hidden'); return;
        }
        if (!Number.isSafeInteger(stats.indexed_height) || stats.indexed_height < 0) {
          messageRow(body, t('Indexed height is not available yet.', 'Hangi bloğa kadar gelindiği henüz bilinmiyor.'), 4);
          $('blocks-pager').classList.add('hidden'); return;
        }
        snapshotTip = stats.indexed_height;
      }
      if (snapshotTip === 0) {
        messageRow(body, t('No blocks indexed yet.', 'Dizinde henüz blok yok.'), 4); $('blocks-pager').classList.add('hidden'); return;
      }
      lastPage = Math.max(1, Math.ceil(snapshotTip / 25));
      const target = Math.min(Math.max(1, requested), lastPage);
      const data = await api('/blocks?before=' + (snapshotTip - (target - 1) * 25 + 1) + '&limit=25');
      if (current !== blockRequest) return;
      if (!Array.isArray(data.blocks)) throw new Error(t('Unexpected block response.', 'Blok için beklenmeyen bir cevap geldi.'));
      body.replaceChildren(...data.blocks.map(b => row([link('block.html?h=' + encodeURIComponent(b.height), b.height), hash(b.block_id, b.block_id ? 'block.html?h=' + encodeURIComponent(b.block_id) : null), time(b.time), itemCount(b.n_items)])));
      if (!data.blocks.length) messageRow(body, t('No blocks on this page.', 'Bu sayfada blok yok.'), 4);
      pageNumber = target;
      $('pg-total').textContent = lastPage; $('pg-input').value = pageNumber;
      $('pg-first').disabled = $('pg-prev').disabled = pageNumber <= 1;
      $('pg-next').disabled = $('pg-last').disabled = pageNumber >= lastPage;
      $('blocks-pager').classList.remove('hidden');
    } catch (error) {
      if (current !== blockRequest) return;
      messageRow(body, error.message, 4, true);
    }
  }
  const itemRow = item => row([link(txHref(item), position(item)), opBadges(item), money(item.fee), hash(item.wire_id, item.wire_id ? 'tx.html?hash=' + encodeURIComponent(item.wire_id) : null)]);
  const historyRow = item => row([link(txHref(item), position(item)), opBadges(item), link('block.html?h=' + encodeURIComponent(item.height), item.height), time(item.time), money(item.fee)]);
  const assetAmount = io => io.token_id === zeroToken ? money(io.amount) : (io.amount === null || io.amount === undefined ? '—' : String(io.amount) + t(' base units', ' en küçük birim'));
  const addressCell = io => typeof io.address === 'string' ? hash(io.address, 'address.html?fp=' + encodeURIComponent(io.address)) : el('span', t('Not in the index', 'Dizinde yok'), 'muted');
  const inputRow = io => row([el('span', short(io.coin_id ?? '—'), 'mono'), addressCell(io), assetAmount(io), io.token_id ? token(io.token_id) : el('span', '—', 'muted')]);
  const outputRow = io => row([el('span', short(io.coin_id ?? '—'), 'mono'), addressCell(io), assetAmount(io), token(io.token_id), io.unlock_block ? io.unlock_block : t('Unlocked', 'Kilidi açık')]);
  function renderBlock(data, content) {
    if (!data.block || !Array.isArray(data.items)) throw new Error(t('Unexpected block response.', 'Blok için beklenmeyen bir cevap geldi.'));
    const b = data.block;
    const previous = Number(b.height) > 1 ? link('block.html?h=' + encodeURIComponent(Number(b.height) - 1), short(b.prev_id ?? '—')) : hash(b.prev_id);
    content.replaceChildren(fields([
      [t('Height','Yükseklik'), b.height], [t('Block ID','Blok kimliği'), hash(b.block_id)], [t('Previous block','Önceki blok'), previous],
      [t('Timestamp','Zamanı'), time(b.time)], [t('Proposer','Bloğu öneren'), hash(b.proposer)], [t('State root','State root'), hash(b.global_root)],
      [t('Applied transactions','Uygulanan işlemler'), b.applied_count], [t('Items in block','Bloktaki kayıtlar'), itemCount(b.n_items)]
    ]));
    const payouts = nonnegativeInteger(b.height) && b.height > 0 && b.height % 17280 === 0 ? loadBlockPayouts(b.height, content) : Promise.resolve();
    // Stake can be released at every epoch boundary (a multiple of 720); a payday block shows both.
    const releases = nonnegativeInteger(b.height) && b.height > 0 && b.height % 720 === 0 ? loadBlockReleases(b.height, content) : Promise.resolve();
    content.append(el('h2', t('Transactions','İşlemler')), table([t('Position','Konum'),t('Type','Tür'),t('Fee','Ücret'),t('Wire ID','Wire ID')], data.items.map(itemRow), t('No transactions in this block.','Bu blokta işlem yok.'), 'block-items-tbody'));
    nextCursor = Number.isSafeInteger(data.next_from) ? data.next_from : null;
    content.append(...moreButton(() => loadMore('/block/' + apiValue(identifier) + '?from=', 'block-items-tbody', 'items', itemRow, d => Number.isSafeInteger(d.next_from) ? d.next_from : null)));
    return Promise.all([payouts, releases]);
  }
  const recordNames = { stake: t('Stake','Stake'), delegate: t('Delegation','Delege etme'), unstake: t('Unstake','Stake’i çekme'), undelegate: t('Undelegation','Delege edileni geri çekme'), validator_update: t('Witness update','Witness güncellemesi'), chain_config: t('Chain configuration','Zincir ayarı') };
  function renderRecord(record) {
    const entries = [[t('Record','Kayıt'), recordNames[record.kind] ?? String(record.kind)]];
    const fp = (label, value) => { if (typeof value === 'string') entries.push([label, hash(value, 'address.html?fp=' + encodeURIComponent(value))]); };
    fp(t('Witness','Witness'), record.validator); fp(t('Delegator','Delege eden'), record.delegator); fp(t('Destination','Hedef'), record.destination);
    if (record.kind === 'chain_config') entries.push([t('Parameter','Ayar'), record.param_id], [t('New value','Yeni değer'), record.new_value], [t('Effective height','Geçerli olduğu blok'), record.effective_height]);
    else { entries.push([t('Amount','Tutar'), money(record.amount)]); if (record.kind === 'validator_update' || record.kind === 'stake') entries.push([t('Commission','Komisyon'), (Number(record.commission_bps) / 100) + ' %']); }
    return fields(entries);
  }
  // Nodus EVM (explorer /api/tx "evm"): what an applied EVM transaction did, as the node's stored
  // receipt says. A failed one is still applied: its fee is paid and its nonce used.
  const evmAddressLink = a => isEvmAddress(a) ? hash(a, 'address.html?fp=' + encodeURIComponent(a)) : el('span', '—', 'muted');
  const evmOpNames = { evm_call: t('Contract call','Sözleşme çağrısı'), evm_create: t('Contract creation','Sözleşme yayınlama'), evm_deposit: t('Deposit into the EVM','EVM’e yatırma'), evm_withdraw: t('Withdrawal from the EVM','EVM’den çekme'), evm_redeem: t('Ticket redemption','Çekim fişini kullanma') };
  function renderEvm(evm, op) {
    const entries = [[t('Action','İşlem'), evmOpNames[op] ?? (typeof op === 'string' ? op : '—')],
      [t('Result','Sonuç'), evm.status === 'success' ? t('Succeeded','Başarılı') : t('Failed — the fee was still paid','Başarısız — ücreti yine de ödendi')],
      [t('Gas used','Harcanan gas'), Number.isSafeInteger(evm.gas_used) ? evm.gas_used : '—'],
      [t('From (EVM address)','Gönderen (EVM adresi)'), evmAddressLink(evm.from)]];
    if (evm.to !== null && evm.to !== undefined) entries.push([t('To (EVM address)','Alıcı (EVM adresi)'), evmAddressLink(evm.to)]);
    if (evm.created !== null && evm.created !== undefined) entries.push([t('Contract created','Oluşturulan sözleşme'), evmAddressLink(evm.created)]);
    if (evm.value_wei !== null && evm.value_wei !== undefined) entries.push([t('Value sent','Gönderilen tutar'), weiDetail(evm.value_wei)]);
    if (typeof evm.recipient === 'string') entries.push([t('Paid out to','Ödendiği adres'), hash(evm.recipient, 'address.html?fp=' + encodeURIComponent(evm.recipient))]);
    if (evm.reserve_in !== null && evm.reserve_in !== undefined) entries.push([t('Moved into the EVM','EVM’e aktarılan'), money(evm.reserve_in)]);
    if (evm.reserve_out !== null && evm.reserve_out !== undefined) entries.push([t('Moved out of the EVM','EVM’den çıkan'), money(evm.reserve_out)]);
    entries.push([t('Events (logs)','Olay kayıtları (log)'), Number.isSafeInteger(evm.logs) ? evm.logs : '—']);
    if (typeof evm.wei_destroyed === 'string' && evm.wei_destroyed !== '0') entries.push([t('Value lost','Kaybedilen tutar'), weiDetail(evm.wei_destroyed)]);
    entries.push([t('Receipt digest','Makbuz özeti'), hash(evm.receipt_digest)]);
    const out = [fields(entries)];
    const tickets = Array.isArray(evm.tickets) ? evm.tickets.filter(x => typeof x === 'string') : [];
    if (tickets.length) {
      out.push(el('h3', t('Withdrawal tickets opened','Açılan çekim fişleri') + ' (' + tickets.length + (evm.tickets_more === true ? '+' : '') + ')'),
        table([t('Fiş','Fiş')], tickets.map(x => row([hash(x)])), t('None','Yok')));
      if (evm.tickets_more === true) out.push(el('p', t('More tickets were opened than are listed here.','Açılan fişlerin hepsi burada görünmüyor.'), 'muted'));
    }
    out.push(el('p', t('The inputs and outputs below are the NODUS coins that paid for this transaction (and, for a withdrawal, the coin paid out).','Aşağıdaki girdiler ve çıktılar, bu işlemin parasını ödeyen NODUS coin’leridir. Çekim işlemlerinde ödenen coin de burada görünür.'), 'muted'));
    return out;
  }
  function renderTx(data, content) {
    if (!data.tx || !Array.isArray(data.inputs) || !Array.isArray(data.outputs)) throw new Error(t('Unexpected transaction response.', 'İşlem için beklenmeyen bir cevap geldi.'));
    const tx = data.tx;
    const entries = [[t('Position','Konum'), position(tx)], [t('Block height','Blok yüksekliği'), link('block.html?h=' + encodeURIComponent(tx.height), tx.height)], [t('Timestamp','Zamanı'), time(tx.time)],
      [t('Status','Durum'), tx.refused ? t('Refused by the chain (code ','Zincir reddetti (kod ') + tx.code + ')' : t('Applied','Uygulandı')],
      [t('Wire ID','Wire ID'), tx.wire_id ? hash(tx.wire_id) : el('span', t('Not assigned','Yok'), 'muted')], [t('Intent ID','Intent ID'), tx.intent_id ? hash(tx.intent_id) : el('span', '—', 'muted')],
      [t('Fee','Ücret'), money(tx.fee)]];
    if (tx.burned !== null && tx.burned !== undefined) entries.push([t('Burned','Yakılan'), money(tx.burned)]);
    // HF-4 name registration (explorer item name / name_price / name_owner): the price goes to
    // the reward pool — it is not a burn. The owner is shown in full beside the name (look-alikes).
    if (typeof tx.name === 'string' && tx.name) {
      entries.push([t('Name registered','Kaydedilen isim'), el('strong', tx.name)], [t('Name price (to the reward pool)','İsmin fiyatı (ödül havuzuna gider)'), money(tx.name_price)],
        [t('Name owner','İsmin sahibi'), typeof tx.name_owner === 'string' ? hash(tx.name_owner, 'address.html?fp=' + encodeURIComponent(tx.name_owner)) : el('span', t('Not in the index', 'Dizinde yok'), 'muted')]);
    }
    content.replaceChildren(opBadges(tx), fields(entries));
    if (tx.refused) content.append(el('p', t('A refused transaction stays in the block but changes nothing: no coins are spent or created.', 'Reddedilen işlem blokta kalır ama hiçbir şeyi değiştirmez: ne bir coin harcanır ne de yenisi oluşur.'), 'muted'));
    if (tx.record) content.append(el('h2', t('Recorded change','Kaydedilen değişiklik')), renderRecord(tx.record));
    if (data.evm && typeof data.evm === 'object') content.append(el('h2', t('Smart contract (EVM)','Akıllı sözleşme (EVM)')), ...renderEvm(data.evm, tx.op));
    content.append(el('h2', t('Inputs','Girdiler') + ' (' + data.inputs.length + ')'), table([t('Coin','Coin'),t('Address','Adres'),t('Amount','Tutar'),t('Token','Token')], data.inputs.map(inputRow), t('None','Yok')));
    content.append(el('h2', t('Outputs','Çıktılar') + ' (' + data.outputs.length + ')'), table([t('Coin','Coin'),t('Address','Adres'),t('Amount','Tutar'),t('Token','Token'),t('Unlock block','Kilidinin açılacağı blok')], data.outputs.map(outputRow), t('None','Yok')));
  }
  // Balances come from the network (the node's dnac_balance, transparent coins only): per token the
  // total, the part spendable in the next block (locked coins excluded) and the coin count.
  // "unavailable" is shown as such — never as a zero.
  const balanceRow = b => row([token(b.token_id), assetAmount({ token_id: b.token_id, amount: b.total }), assetAmount({ token_id: b.token_id, amount: b.spendable }), Number.isSafeInteger(b.coins) ? b.coins : '—']);
  function balanceSummary(data) {
    if (data.balance_status !== 'ok' || !Array.isArray(data.balances)) return el('span', t('Unavailable right now — the network did not answer. Try refreshing shortly.', 'Ağ cevap vermediği için şu anda gösterilemiyor. Biraz sonra sayfayı yenile.'), 'muted');
    const native = data.balances.find(b => b && b.token_id === zeroToken);
    return money(native ? native.total : '0');
  }
  function renderAddress(data, content) {
    if (!Array.isArray(data.items)) throw new Error(t('Unexpected address response.', 'Adres için beklenmeyen bir cevap geldi.'));
    content.replaceChildren(fields([[t('Address','Adres'),hash(identifier)],[t('Balance','Bakiye'),balanceSummary(data)]]));
    if (data.balance_status === 'ok' && Array.isArray(data.balances)) {
      content.append(el('h2', t('Balances by token', 'Token’lara göre bakiyeler')), table([t('Token','Token'),t('Total','Toplam'),t('Spendable now','Şu an harcanabilir'),t('Coins','Coin sayısı')], data.balances.filter(b => b && typeof b === 'object').map(balanceRow), t('This address holds no coins.', 'Bu adreste coin yok.')));
    }
    const rewards = loadAddressRewards(content), releases = loadAddressReleases(content);
    nextCursor = typeof data.next_before === 'string' ? data.next_before : null;
    content.append(el('h2',t('Transaction history','İşlem geçmişi')),table([t('Position','Konum'),t('Type','Tür'),t('Height','Yükseklik'),t('Time','Zaman'),t('Fee','Ücret')],data.items.map(historyRow),t('No transactions for this address.','Bu adresin işlemi yok.'),'address-history-tbody'));
    content.append(...moreButton(() => loadMore('/address/' + apiValue(identifier) + '?limit=25&before=', 'address-history-tbody', 'items', historyRow, d => typeof d.next_before === 'string' ? d.next_before : null)));
    return Promise.all([rewards, releases]);
  }
  // Nodus EVM (explorer /api/evm/contract — an EVM address): the account as the network reports it
  // (nonce, balance in wei, code size; "unavailable" is shown as such, never as zero), the
  // contract's creating transaction and its recent events when it has code, and the indexed EVM
  // transactions naming the address.
  const logRow = g => row([link('block.html?h=' + encodeURIComponent(g.height), g.height), Array.isArray(g.topics) && g.topics.length ? el('span', short(String(g.topics[0])), 'mono') : el('span', '—', 'muted'), el('span', typeof g.data === 'string' && g.data ? short(g.data) : '—', 'mono'), typeof g.intent_id === 'string' ? hash(g.intent_id, 'tx.html?hash=' + encodeURIComponent(g.intent_id)) : '—']);
  function renderEvmAddress(data, content) {
    if (!Array.isArray(data.items)) throw new Error(t('Unexpected address response.', 'Adres için beklenmeyen bir cevap geldi.'));
    const acct = data.account_status === 'ok' && data.account && typeof data.account === 'object' ? data.account : null;
    const isContract = (acct && Number(acct.code_size) > 0) || (data.created_by && typeof data.created_by === 'object');
    const entries = [[t('EVM address','EVM adresi'), hash(identifier)], [t('Kind','Tür'), isContract ? t('Smart contract','Akıllı sözleşme') : t('Account','Hesap')]];
    if (acct) {
      entries.push([t('Balance','Bakiye'), weiDetail(acct.balance_wei)], [t('Transactions sent (nonce)','Gönderilen işlem (nonce)'), Number.isSafeInteger(acct.nonce) ? acct.nonce : '—'],
        [t('Code size','Kod boyutu'), Number.isSafeInteger(acct.code_size) ? acct.code_size + t(' bytes',' bayt') : '—'], [t('As of block','Hangi bloğa göre'), Number.isSafeInteger(acct.height) ? acct.height : '—']);
    } else {
      entries.push([t('Balance','Bakiye'), el('span', t('Unavailable right now — the network did not answer. Try refreshing shortly.', 'Ağ cevap vermediği için şu anda gösterilemiyor. Biraz sonra sayfayı yenile.'), 'muted')]);
    }
    if (data.created_by && typeof data.created_by === 'object') entries.push([t('Created in','Oluşturan işlem'), link(txHref(data.created_by), position(data.created_by))]);
    content.replaceChildren(fields(entries));
    if (isContract && data.logs && typeof data.logs === 'object' && Array.isArray(data.logs.items)) {
      const logs = data.logs.items.filter(g => g && typeof g === 'object').slice().reverse();   // newest first
      content.append(el('h2', t('Recent events','Son olay kayıtları')),
        el('p', t(`Events of blocks ${data.logs.from_height}–${data.logs.to_height}` + (data.logs.more === true ? ' (only the first 100 of that span are listed)' : ''), `${data.logs.from_height}–${data.logs.to_height} bloklarındaki olaylar` + (data.logs.more === true ? ' (o aralığın yalnız ilk 100’ü listelenir)' : '')), 'muted'),
        table([t('Block','Blok'), t('First topic','İlk konu (topic)'), t('Data','Veri'), t('Transaction','İşlem')], logs.map(logRow), t('No events in this span.', 'Bu aralıkta olay kaydı yok.')));
    }
    nextCursor = typeof data.next_before === 'string' ? data.next_before : null;
    content.append(el('h2', t('EVM transactions','EVM işlemleri')), table([t('Position','Konum'),t('Type','Tür'),t('Height','Yükseklik'),t('Time','Zaman'),t('Fee','Ücret')], data.items.map(historyRow), t('No EVM transactions for this address.','Bu adresin EVM işlemi yok.'), 'address-history-tbody'));
    content.append(...moreButton(() => loadMore('/evm/contract/' + apiValue(identifier) + '?limit=25&before=', 'address-history-tbody', 'items', historyRow, d => typeof d.next_before === 'string' ? d.next_before : null)));
  }
  async function loadMore(prefix, tbodyId, key, render, cursorOf) {
    if (historyLoading || nextCursor === null) return;
    historyLoading=true;const button=$('load-more-btn');button.disabled=true;$('history-error').replaceChildren();
    try {
      const data=await api(prefix+apiValue(nextCursor));
      if (!Array.isArray(data[key])) throw new Error(t('Unexpected index response.','Sunucudan beklenmeyen bir cevap geldi.'));
      $(tbodyId).append(...data[key].map(render));
      nextCursor=cursorOf(data);
      button.hidden=nextCursor===null;
    } catch(error) {errorBox($('history-error'),error);}
    finally {historyLoading=false;button.disabled=false;}
  }
  async function loadDetail() {
    const content=$(page+'-content');
    const valid = identifier && (page==='block' ? /^(?:[1-9]\d*|[a-f0-9]{128})$/.test(identifier) : page==='tx' ? /^(?:[a-f0-9]{128}|[1-9]\d*:\d+)$/.test(identifier) : /^(?:[a-f0-9]{128}|[a-f0-9]{64})$/.test(identifier));
    if (!valid) {errorBox(content,new Error(t('Use the search above to choose a valid record.','Yukarıdaki aramayı kullanarak geçerli bir kayıt seç.')));return;}
    content.replaceChildren(el('div',t('Loading…','Yükleniyor…'),'loading'));
    try {
      // Nodus EVM: a 64-hex address is an EVM account or contract (explorer /api/evm/contract)
      const evm=page==='address'&&isEvmAddress(identifier);
      const data=await api(evm?'/evm/contract/'+apiValue(identifier)+'?limit=25':'/'+page+'/'+apiValue(identifier)+(page==='address'?'?limit=25':''));
      if(page==='block')await renderBlock(data,content);else if(page==='tx')renderTx(data,content);else if(evm)renderEvmAddress(data,content);else await renderAddress(data,content);
    } catch(error){errorBox(content,error);}
  }
  // Hard forks (explorer /api/governance: every applied chain_config vote, (height, index)
  // ascending). The rules are the runbook's "Live hard forks" table (nodus/docs/DEPLOY_RUNBOOK.md
  // §2.2); param ids are dnac/include/dnac/dnac.h DNAC_CFG_*. HF-1 is set by the genesis
  // document (gas price 121 raw units per gas unit, effective at block 0) — not a block item,
  // so it is a fixed row here. Every other param is an ordinary governance change.
  const hardForks = [
    { fork: 'HF-1', param: 5, genesisValue: '121', name: t('Gas price', 'Gas fiyatı'),
      rule: t('A transaction with a non-system part pays at least its declared gas units × the gas price, never less than the flat minimum fee.', 'Sistem işlemi olmayan bir bölüm içeren her işlem, en az bildirdiği gas × gas fiyatı kadar ücret öder; ücret hiçbir zaman sabit alt sınırın altına inmez.') },
    { fork: 'HF-2', param: 7, name: t('Governance by stake weight', 'Kararlar oy gücüyle'),
      rule: t('Governance approvals are weighed by witness voting power (more than 2/3), not by seat count; a block that leaves a touched domain unchanged still applies.', 'Yönetim kararlarında witness sayısına değil oy gücüne bakılır: 2/3’ten fazlası gerekir. Bir blok, dokunduğu alanda hiçbir şeyi değiştirmese de uygulanır.') },
    { fork: 'HF-3', param: 8, name: t('Consensus-only block bounds', 'Blok sınırını yalnızca mutabakat belirler'),
      rule: t('Blocks are bounded by the consensus engine’s limits only (the 2 MiB / 2 097 152-unit bound is removed); proposals are checked for gas price, committed replay and units ≤ INT64_MAX.', 'Bloklar için yalnızca mutabakat motorunun sınırları geçerlidir (2 MiB / 2 097 152 birimlik sınır kalktı). Önerilen bloklarda gas fiyatına, işlemin daha önce uygulanıp uygulanmadığına ve birim sayısının INT64_MAX’ı geçmediğine bakılır.') },
    { fork: 'HF-4', param: 9, name: t('Rule-set generation 2 + on-chain names', '2. nesil kurallar + zincirde isimler'),
      rule: t('The rule registry switches to generation 2 at the end of the block before activation; on-chain name registration and the name-price parameters 10–13 are in force from activation.', 'Kurallar, geçiş bloğundan önceki bloğun sonunda 2. nesle geçer. Geçiş bloğundan itibaren zincirde isim kaydı ve isim fiyatını belirleyen 10–13 numaralı ayarlar geçerlidir.') },
    { fork: 'HF-5', param: 14, name: t('Rule-set generation 3 + Nodus EVM', '3. nesil kurallar + Nodus EVM'),
      rule: t('The rule registry switches to generation 3 at the end of the block before activation and the EVM domain becomes active; smart contracts, the NODUS bridge to EVM accounts and the EVM block gas limit (parameter 15) are in force from activation.', 'Kurallar, geçiş bloğundan önceki bloğun sonunda 3. nesle geçer ve EVM alanı açılır. Geçiş bloğundan itibaren akıllı sözleşmeler, EVM hesaplarına NODUS aktarma köprüsü ve bloğun EVM gas sınırı (15 numaralı ayar) geçerlidir.') },
    { fork: 'HF-6', param: 18, paramName: 'RULESET_GEN_ROLES', name: t('Rule-set generation 4: node owners + storage nodes', '4. nesil kurallar: node sahipleri + depolama node’ları'),
      rule: t('The rule registry switches to generation 4 at the end of the block before activation and the witnesses are migrated (each bond becomes a 2,000,000 NODUS bond plus a self-delegation); from activation a witness or storage node is registered by its owner wallet with the node’s consent, the witness bond is at least 2,000,000 NODUS, voting power per witness is capped (30%), and storage nodes with a bond (1,000,000 NODUS at first, 100,000 since block 308,573) are paid from the Storage pool for keeping the block archive.', 'Kurallar, geçiş bloğundan önceki bloğun sonunda 4. nesle geçer ve mevcut witness’lar yeni düzene taşınır: teminatlarının 2.000.000 NODUS’u teminat olarak kalır, gerisi kendilerine delege edilmiş sayılır. Geçiş bloğundan itibaren witness’ı ya da depolama node’unu, node’un onayıyla, sahibinin cüzdanı kaydeder. Witness teminatı en az 2.000.000 NODUS’tur, tek bir witness’ın oy gücü en fazla %30 sayılır. Teminat yatıran depolama node’ları (başta 1.000.000, 308.573. bloktan beri 100.000 NODUS), blok arşivini sakladıkları için depolama havuzundan ödeme alır.') },
    { fork: 'HF-7', param: 22, paramName: 'RULESET_GEN_ROOTS', name: t('Rule-set generation 5: the roots generation (full state root + replay protection)', '5. nesil kurallar: eksiksiz durum özeti (state root) + tekrar koruması'),
      rule: t('The rule registry switches to generation 5 at the end of the block before activation; from activation every table a block’s execution reads is covered by the state root, a transaction must carry an expiry no more than 720 blocks ahead, a transaction already applied cannot be applied again while it is unexpired, and transactions signed before activation are no longer valid.', 'Kurallar, geçiş bloğundan önceki bloğun sonunda 5. nesle geçer. Geçiş bloğundan itibaren bir bloğun okuduğu bütün tablolar durum özetine (state root) girer. Her işlem, en fazla 720 blok sonrasını gösteren bir son geçerlilik bloğu taşımalıdır. Uygulanmış bir işlem bu süre dolmadan ikinci kez uygulanamaz. Geçişten önce imzalanan işlemler artık geçersizdir.') },
    { fork: 'HF-8', param: 17, paramName: 'DELEGATE_NAME_REQUIRED', name: t('Delegating needs a chain name', 'Delege etmek için zincirde isim gerekiyor'),
      rule: t('From activation a new delegation, or adding to one, needs the delegating address to own a chain name, except a witness’s owner delegating to that witness; a witness stake under rule-set generation 4 needs the staker’s chain name too, and a shared vault can register a name, paid from its own coins. Existing delegations and their rewards are not affected.', 'Geçiş bloğundan itibaren yeni delege edenin de var olana ekleyenin de adresinin zincirde kayıtlı bir ismi olmalıdır; tek istisna, kendi witness’ına delege eden sahibidir. 4. nesil kurallarla witness teminatı yatıran adresin de ismi olmalıdır. Ortak kasalar da isim alabilir, parası kasanın coin’lerinden ödenir. Önceden delege edilmiş olanlar ve ödülleri etkilenmez.') },
    { fork: 'HF EVM-ML-DSA', param: 23, paramName: 'MLDSA_ACTIVE', name: t('ML-DSA-87 signature verification in Nodus EVM', 'Nodus EVM’de ML-DSA-87 imzası doğrulama'),
      rule: t('From activation an EVM call to the precompile’s fixed address verifies an ML-DSA-87 signature (fixed context “nodus.evm.attest.v1”) and returns the signer’s 32-byte address, or empty output if the signature is invalid; gas is 25,000 plus 12 per 32-byte message word, and the message is at most 65,536 bytes. Before activation the address is an ordinary account.', 'Geçiş bloğundan itibaren sabit bir adrese (precompile) yapılan EVM çağrısı, ML-DSA-87 imzasını doğrular (bağlamı “nodus.evm.attest.v1” olarak sabittir) ve imzalayanın 32 baytlık adresini döndürür; imza geçersizse çıktı boştur. Ücreti 25.000 gas, artı mesajın her 32 baytlık parçası için 12 gas’tır; mesaj en fazla 65.536 bayt olabilir. Geçişten önce bu adres sıradan bir hesaptı.') },
    { fork: 'HF-9', param: 24, paramName: 'RULESET_GEN_TRIE', name: t('One keyed tree for the chain’s state', 'Zincirin bütün durumu tek ağaçta'),
      rule: t('From activation coins, tokens, names, claims, the storage registry and segment list, witness-set snapshots and attendance are kept in keyed trees updated block by block, so a light client or a storage node can prove a single record without downloading whole lists; storage segments are assigned by rendezvous hashing.', 'Geçiş bloğundan itibaren coin’ler, token’lar, isimler, talepler, depolama kayıtları ve bölüm listesi, witness listeleri ve katılım kayıtları her blokta güncellenen anahtarlı ağaçlarda tutulur. Böylece bir light client ya da depolama node’u, listelerin tamamını indirmeden tek bir kaydı ispatlayabilir. Arşiv bölümleri node’lara “rendezvous hashing” yöntemiyle paylaştırılır.') },
    { fork: 'HF-10', param: 26, paramName: 'RULESET_GEN_SLASH', name: t('Penalties for witnesses that sign twice', 'İki kez imzalayan witness’a ceza'),
      rule: t('From activation a witness that signs two different blocks at the same height loses 1% of its own stake plus a correlation cut that grows with how much voting power did the same, and leaves the witness set at the epoch boundary; the cut stays in the pool and nothing is burned. Delegators’ stake is never cut.', 'Geçiş bloğundan itibaren aynı yükseklikte iki ayrı bloğu imzalayan witness, kendi stake’inin %1’ini kaybeder; aynı şeyi yapan oy gücü ne kadar büyükse buna eklenen kesinti de o kadar büyür. Epoch bitince witness’lıktan çıkarılır. Kesilen tutar havuzda kalır, yakılmaz. Delege edenlerin stake’ine hiçbir zaman dokunulmaz.') },
    { fork: 'HF-11', param: 27, paramName: 'RULESET_GEN_GOV', name: t('Governance by the witnesses’ stake', 'Yönetim, witness’ların stake’iyle'),
      rule: t('From activation later hard forks and parameter changes are proposed and voted on chain, weighed by stake; the block time follows the CometBFT v0.38.27 median rule.', 'Geçiş bloğundan itibaren yeni hard fork’lar ve ayar değişiklikleri zincirde önerilip oylanır, her oy stake’i kadar sayılır. Blok zamanı, CometBFT v0.38.27’nin ortanca (medyan) kuralıyla belirlenir.') }
  ];
  const idleBlockSeconds = 60;
  function duration(seconds) {
    const minutes = Math.round(seconds / 60);
    if (minutes < 60) return minutes + t(' min', ' dk');
    const hours = Math.floor(minutes / 60), rest = minutes % 60;
    if (hours < 48) return hours + t(' h ', ' sa ') + rest + t(' min', ' dk');
    return Math.floor(hours / 24) + t(' days ', ' gün ') + (hours % 24) + t(' h', ' sa');
  }
  // ACTIVE when the chain's last reported tip has reached the effective height, else PENDING
  // with the distance in blocks and a time estimate at the idle block pace (an estimate only:
  // blocks with transactions commit faster).
  function forkStatus(effective, tip) {
    if (!Number.isSafeInteger(effective)) return el('span', '—', 'muted');
    if (!Number.isSafeInteger(tip)) return el('span', t('Unknown — tip not reported', 'Bilinmiyor — son blok bildirilmedi'), 'muted');
    if (tip >= effective) return el('span', t('Active', 'Geçerli'), 'badge');
    const left = effective - tip, wrap = el('span');
    wrap.append(el('span', t('Pending', 'Bekliyor'), 'badge'), document.createTextNode(' ' + left + t(' blocks to go (~', ' blok kaldı (~') + duration(left * idleBlockSeconds) + t(' at ~60 s per idle block — estimate)', '; blok başına ~60 sn’lik boş zincir hızına göre tahmin)')));
    return wrap;
  }
  const recordValue = r => typeof r.new_value === 'string' && /^\d+$/.test(r.new_value) ? r.new_value : '—';
  const recordParam = r => (typeof r.param_name === 'string' && r.param_name ? r.param_name + ' (' + r.param_id + ')' : t('Parameter ', 'Ayar ') + r.param_id);
  const voteCell = r => Number.isSafeInteger(r.height) ? link(txHref(r), r.height) : el('span', '—', 'muted');
  function renderGovernance(data, content) {
    if (!Array.isArray(data.records)) throw new Error(t('Unexpected index response.', 'Sunucudan beklenmeyen bir cevap geldi.'));
    const tip = data.tip, records = data.records.filter(r => r && typeof r === 'object' && Number.isSafeInteger(r.param_id));
    const forkParams = new Set(hardForks.filter(f => !f.genesisValue).map(f => f.param));
    const forkRows = [];
    for (const f of hardForks) {
      if (f.genesisValue) {
        forkRows.push(row([f.fork + ' · ' + f.name, f.rule, recordParam({ param_id: f.param, param_name: 'GAS_PRICE_RAW_PER_UNIT' }) + ' = ' + f.genesisValue, el('span', t('Genesis document', 'Başlangıç belgesi (genesis)'), 'muted'), 0, forkStatus(0, tip)]));
        continue;
      }
      const votes = records.filter(r => r.param_id === f.param);
      // f.paramName: a param the explorer does not name yet (it reported param_name null for id 18 before 0.2.6, and for id 22 before its HF-7 build)
      if (!votes.length) forkRows.push(row([f.fork + ' · ' + f.name, f.rule, recordParam({ param_id: f.param, param_name: f.paramName }), el('span', t('Not voted yet', 'Henüz oylanmadı'), 'muted'), '—', el('span', '—', 'muted')]));
      for (const r of votes) forkRows.push(row([f.fork + ' · ' + f.name, f.rule, recordParam({ ...r, param_name: r.param_name || f.paramName }) + ' = ' + recordValue(r), voteCell(r), Number.isSafeInteger(r.effective_height) ? r.effective_height : '—', forkStatus(r.effective_height, tip)]));
    }
    const other = records.filter(r => !forkParams.has(r.param_id)).map(r => row([recordParam(r), recordValue(r), voteCell(r), time(r.time), Number.isSafeInteger(r.effective_height) ? r.effective_height : '—', forkStatus(r.effective_height, tip)]));
    content.replaceChildren(
      el('p', t('Hard forks on Nodus Chain activate at a block height after a witness vote; every node switches at the same block.', 'Nodus Chain’de hard fork’lar witness’ların oylamasından sonra belirli bir blokta devreye girer; bütün node’lar aynı blokta geçiş yapar.'), 'scan-explanation'),
      el('p', t('Last reported tip: ', 'Son bildirilen blok: ') + (Number.isSafeInteger(tip) ? tip : '—'), 'muted'),
      el('h2', t('Hard forks', 'Hard fork’lar')),
      table([t('Fork', 'Fork'), t('What it changes', 'Getirdiği değişiklik'), t('Parameter', 'Ayar'), t('Voted in block', 'Oylandığı blok'), t('Effective block', 'Geçerli olduğu blok'), t('Status', 'Durum')], forkRows, t('None', 'Yok')),
      el('h2', t('Other governance changes', 'Diğer yönetim kararları')),
      table([t('Parameter', 'Ayar'), t('New value', 'Yeni değer'), t('Voted in block', 'Oylandığı blok'), t('Time', 'Zaman'), t('Effective block', 'Geçerli olduğu blok'), t('Status', 'Durum')], other, t('No other governance changes.', 'Başka yönetim kararı yok.')));
    if (data.truncated === true) content.append(el('p', t('Only the first 1000 governance records are shown.', 'Yalnızca ilk 1000 yönetim kaydı gösteriliyor.'), 'muted'));
  }
  async function loadGovernance() {
    const content = $('hardforks-content');
    content.replaceChildren(el('div', t('Loading…', 'Yükleniyor…'), 'loading'));
    try { renderGovernance(await api('/governance'), content); } catch (error) { errorBox(content, error); }
  }
  async function refresh(automatic = false) {
    if(refreshing)return;refreshing=true;$('refresh-data').disabled=true;
    const detail = page==='stats' ? Promise.all([loadTps(), loadPaydays(automatic)]) : page==='hardforks' ? loadGovernance() : page==='index' ? Promise.resolve() : loadDetail();
    try {
      const stats=await api('/stats');displayStats(stats);
      if(page==='index')await loadBlocks(pageNumber,pageNumber===1,stats);
    }catch(error){statsUnavailable();if(page==='index')messageRow($('blocks-tbody'),error.message,4,true);}
    finally {await detail;refreshing=false;$('refresh-data').disabled=false;}
  }
  $('search-form').addEventListener('submit',async event=>{
    event.preventDefault();const typed=$('search-input').value.trim();if(!typed)return;
    // Nodus EVM: a 64-hex EVM address (an optional 0x) opens its address page directly — the index
    // search does not take EVM addresses.
    const evmTyped=typed.replace(/^0x/i,'');
    if(/^[a-fA-F0-9]{64}$/.test(evmTyped)){location.assign(window.nodusLink('address.html?fp='+evmTyped.toLowerCase()));return;}
    // A 128-hex id, or a chain name (HF-4: the chain stores names lower-case; A-Z is mapped with
    // an ASCII-only table, never a locale's lower-casing), is sent lower-case.
    const asciiLower=s=>s.replace(/[A-Z]/g,c=>String.fromCharCode(c.charCodeAt(0)+32));
    const term=/^[a-fA-F0-9]{128}$/.test(typed)?typed.toLowerCase():/^[A-Za-z0-9]{3,36}$/.test(typed)?asciiLower(typed):typed;
    const current=++searchRequest,results=$('search-results');results.replaceChildren(el('div',t('Searching…','Aranıyor…'),'loading'));
    try{
      const data=await api('/search?q='+apiValue(term));if(current!==searchRequest)return;
      if(!Array.isArray(data.matches))throw new Error(t('Unexpected search response.','Arama için beklenmeyen bir cevap geldi.'));
      const matches=data.matches.filter(m=>['tx','block','address','name'].includes(m.type)&&typeof m.target==='string');
      // A "name" match (HF-4) targets the registering transaction's position.
      const href=m=>(m.type==='name'?'tx':m.type)+'.html?'+(m.type==='tx'||m.type==='name'?'hash':m.type==='block'?'h':'fp')+'='+encodeURIComponent(m.target);
      if(matches.length===1){location.assign(window.nodusLink(href(matches[0])));return;}
      results.replaceChildren();if(!matches.length){results.append(el('p',t('No matching records.','Uyan bir kayıt bulunamadı.'),'search-empty'));return;}
      const label=m=>m.type==='block'?t('Block','Blok'):m.type==='tx'?t('Transaction','İşlem'):m.type==='name'?t('Chain name','Zincirdeki isim'):t('Address','Adres');
      const list=el('ul',undefined,'search-list');for(const match of matches){const li=el('li');li.append(el('span',label(match),'search-type'),hash(match.target,href(match)));list.append(li);}results.append(list);
    }catch(error){if(current===searchRequest)errorBox(results,error);}
  });
  $('search-input').addEventListener('input',()=>{searchRequest++;$('search-results').replaceChildren();});
  $('refresh-data').addEventListener('click',()=>refresh());
  if(page==='index'){
    $('pg-first').addEventListener('click',()=>loadBlocks(1,true));$('pg-prev').addEventListener('click',()=>loadBlocks(pageNumber-1));$('pg-next').addEventListener('click',()=>loadBlocks(pageNumber+1));$('pg-last').addEventListener('click',()=>loadBlocks(lastPage));
    $('pg-input').addEventListener('keydown',event=>{if(event.key==='Enter'){event.preventDefault();if(/^\d+$/.test(event.target.value))loadBlocks(Number(event.target.value));}});
  }
  if(page==='index'||page==='stats'){
    setInterval(()=>{if(!document.hidden && (page==='stats'||pageNumber===1))refresh(true);},30000);
  }
  refresh();
})();
