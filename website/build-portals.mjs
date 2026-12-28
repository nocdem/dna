import { writeFile, mkdir } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { guides } from './wiki/content.mjs';

// Cache busting: the shared assets are served with a long max-age while the HTML is not cached, so a page must ask
// for the exact asset version it was built with — otherwise a browser pairs new HTML with an old script.
const assetVersion = path => createHash('sha256').update(readFileSync(new URL(path, import.meta.url))).digest('hex').slice(0, 12);
const versioned = (href, path) => `${href}?v=${assetVersion(path)}`;

const escape = value => String(value).replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const text = (en, tr, tag = 'span', attrs = '') => `<${tag} ${attrs} data-tr="${escape(tr)}">${en}</${tag}>`;
const groupNames = { connect: ['Use Connect', 'Connect’i kullan'], network: ['Understand the network', 'Ağı yakından tanı'], build: ['Explore & build', 'İncele ve geliştir'] };
const output = async (path, body) => writeFile(new URL(path, import.meta.url), body + '\n');
const anchor = (href, en, tr, attrs = '') => `<a href="${href}" ${attrs}>${text(en, tr)}</a>`;
function shell(site, slug, title, description, content) {
  const origin = `https://${site}.nodusnetwork.io`;
  const suffix = site === 'wiki' ? 'Wiki' : 'Scan';
  return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#141612"><title>${escape(title[0])} — Nodus ${suffix}</title>
<meta name="description" content="${escape(description[0])}">
<link rel="canonical" href="${origin}/${slug === 'index' ? '' : slug + '.html'}">
<meta property="og:title" content="${escape(title[0])} — Nodus ${suffix}"><meta property="og:description" content="${escape(description[0])}">
<meta property="og:type" content="website"><meta property="og:site_name" content="Nodus ${suffix}">
<meta property="og:url" content="${origin}/${slug === 'index' ? '' : slug + '.html'}">
<meta name="robots" content="${site === 'scan' && !['index', 'stats', 'hardforks'].includes(slug) ? 'noindex, follow' : 'index, follow'}">
<link rel="icon" href="../assets/nodus-mark.svg" type="image/svg+xml">
<link rel="preload" href="../assets/fonts/inter-latin.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${versioned('../portal.css', './portal.css')}"><script src="${versioned('../portal.js', './portal.js')}" defer></script>
${site === 'wiki' ? (slug === 'index' ? `<script src="${versioned('search.js', './wiki/search.js')}" defer></script>` : '') : `<script src="${versioned('app.js', './scan/app.js')}" defer></script>`}
</head><body class="${site}-site" data-page="${slug}" data-title-tr="${escape(title[1])} — Nodus ${suffix}">
${anchor('#main', 'Skip to content', 'İçeriğe geç', 'class="skip-link"')}
<header class="portal-header"><div class="wrap"><a class="portal-brand" href="${site === 'scan' ? 'https://nodusnetwork.io/' : './'}" aria-label="${site === 'scan' ? 'Nodus home (nodusnetwork.io)' : `Nodus ${suffix}`}"><img src="../assets/nodus-mark.svg" alt="" width="34" height="34">nodus<span class="portal-name">${suffix.toLowerCase()}</span></a>
<nav class="portal-nav" aria-label="Main navigation" data-label-tr="Ana menü">${anchor('https://nodusnetwork.io/', 'Nodus ↗', 'Nodus ↗')}${anchor('https://wiki.nodusnetwork.io/', 'Wiki', 'Wiki')}${anchor('https://scan.nodusnetwork.io/', 'Scan', 'Scan', site === 'scan' && slug === 'index' ? 'aria-current="page"' : '')}${site === 'scan' ? anchor('stats.html', 'Statistics', 'İstatistikler', slug === 'stats' ? 'aria-current="page"' : '') + anchor('hardforks.html', 'Hard forks', 'Hard fork’lar', slug === 'hardforks' ? 'aria-current="page"' : '') : ''}${anchor('https://nodusnetwork.io/docs.html', 'Developers', 'Geliştiriciler')}${anchor('https://connect.nodusnetwork.io/', 'Nodus Connect — preview ↗', 'Nodus Connect — önizleme ↗', 'class="wide-only"')}</nav><button type="button" class="portal-language" aria-label="Switch to Turkish">EN</button></div></header>
<main class="wrap" id="main">${content}</main>
<footer class="portal-footer"><div class="wrap"><div><p>© 2026 Nodus · ${suffix}</p>${site === 'scan' ? text('Read-only index from the witness cluster. Consensus certificates are not independently re-verified. Nodus testnet.', 'Buradaki Nodus testnet verileri witness’lardan alınır; Scan yalnızca gösterir. Mutabakat sertifikalarını bağımsız olarak yeniden doğrulamaz.', 'p') : text('Independent by nature. Connected by Nodus.', 'Bağımsız ol, bağlantıda kal.', 'p')}</div><nav>${anchor('https://nodusnetwork.io/manifesto.html', 'Manifesto ↗', 'Manifesto ↗')}${anchor('https://nodusnetwork.io/roadmap.html', 'Roadmap ↗', 'Yol haritası ↗')}${anchor('https://github.com/nocdem/dna', 'Source ↗', 'Kaynak kod ↗')}</nav></div></footer>
</body></html>`;
}
function sidebars(current) {
  const links = guides.map(g => anchor(g.slug + '.html', ...g.title, g.slug === current ? 'aria-current="page"' : '')).join('');
  const sidebar = `<aside class="wiki-sidebar"><a href="./" class="sidebar-home">${text('← Knowledge home', '← Bilgi merkezi')}</a>${Object.entries(groupNames).map(([group, name]) => `<div class="sidebar-group">${text(...name, 'h2')}${guides.filter(g => g.group === group).map(g => anchor(g.slug + '.html', ...g.title, g.slug === current ? 'aria-current="page"' : '')).join('')}</div>`).join('')}</aside>`;
  return { sidebar, mobile: `<details class="mobile-guides">${text('Browse all guides', 'Bütün rehberler', 'summary')}<nav aria-label="Guides" data-label-tr="Rehberler">${anchor('./', 'Knowledge home', 'Bilgi merkezi')}${links}</nav></details>` };
}
function guideLink(g, i) {
  return `<a class="guide-link" href="${g.slug}.html"><span class="number">${String(i + 1).padStart(2, '0')}</span><div>${text(...g.title, 'h3')}${text(...g.lead, 'p')}</div><span class="arrow" aria-hidden="true">↗</span></a>`;
}
await mkdir(new URL('scan/', import.meta.url), { recursive: true });
const homeSides = sidebars('index');
await output('wiki/index.html', shell('wiki', 'index', ['Knowledge, shared.', 'Nodus rehberleri'], ['Guides for Connect, the Nodus resource network and developers.', 'Connect’i kullanmak, Nodus ağını tanımak ve uygulama geliştirmek için rehberler.'], `<div class="wiki-layout">${homeSides.sidebar}<div class="wiki-main">${homeSides.mobile}<section class="wiki-hero">${text('NODUS / KNOWLEDGE BASE', 'NODUS / BİLGİ MERKEZİ', 'span', 'class="portal-kicker"')}${text('Find your way.<br>Make it yours.', 'Aradığını bul,<br>kullanmaya başla.', 'h1')}${text('From your first conversation to building on the network. Clear guides for every step.', 'İlk sohbetinden ağ üzerinde geliştirmeye kadar, her adım için sade rehberler.', 'p', 'class="lead"')}<div class="wiki-search">${text('Search the guides', 'Rehberlerde ara', 'label', 'for="wiki-search"')}<input id="wiki-search" type="search" placeholder="Try recovery, storage or transactions…" data-placeholder-tr="Kurtarma, depolama veya işlem ara…" autocomplete="off"><span class="search-hint" aria-hidden="true">⌕</span><div id="wiki-results" class="wiki-search-results" aria-live="polite"></div><noscript><p>Browse the guides below. / Aşağıdaki rehberleri kullanabilirsin.</p></noscript></div></section>${Object.entries(groupNames).map(([group, name]) => `<section><div class="section-heading">${text(...name, 'h2')}${text('A little knowledge goes a long way.', 'Sorularının cevabı burada.')}</div><div class="guide-list">${guides.filter(g => g.group === group).map(guideLink).join('')}</div></section>`).join('')}<section class="wiki-highlight"><div>${text('Privacy is a human right.', 'Gizlilik bir insan hakkıdır.', 'h2')}${text('The belief behind the network we are building.', 'Kurduğumuz ağın arkasındaki inanç.', 'p')}</div>${anchor('https://nodusnetwork.io/manifesto.html', 'Read the manifesto ↗', 'Manifestoyu oku ↗', 'class="button"')}</section></div></div>`));
for (const [i, guide] of guides.entries()) {
  const sides = sidebars(guide.slug);
  const prev = guides[i - 1], next = guides[i + 1];
  const pager = `<nav class="article-pager" aria-label="Related guides" data-label-tr="Diğer rehberler">${prev ? `<a href="${prev.slug}.html">${text('Previous', 'Önceki')}${text('← ' + prev.title[0], '← ' + prev.title[1], 'strong')}</a>` : '<div></div>'}${next ? `<a href="${next.slug}.html">${text('Next', 'Sonraki')}${text(next.title[0] + ' →', next.title[1] + ' →', 'strong')}</a>` : anchor('./', 'All guides →', 'Bütün rehberler →')}</nav>`;
  const article = `<div class="wiki-layout">${sides.sidebar}<div class="wiki-main">${sides.mobile}<div class="article-grid"><article class="wiki-article"><nav class="breadcrumbs">${anchor('./', 'Knowledge home', 'Bilgi merkezi')}<span>/</span>${text(...groupNames[guide.group])}</nav><header class="article-header">${text(...guide.title, 'h1')}${text(...guide.lead, 'p', 'class="lead"')}<div class="article-meta">${text('REVIEWED SEPTEMBER 2026', 'SON İNCELEME: EYLÜL 2026')}${text('EN / TR', 'EN / TR')}</div></header>${guide.sections.map(section => `<section id="${section.id}">${text(...section.title, 'h2')}${text(...section.body, 'div', 'class="guide-body"')}</section>`).join('')}${pager}</article><aside class="article-toc">${text('On this page', 'Bu sayfada', 'h2')}${guide.sections.map(s => anchor('#' + s.id, ...s.title)).join('')}</aside></div></div></div>`;
  await output(`wiki/${guide.slug}.html`, shell('wiki', guide.slug, guide.title, guide.lead, article));
}
const searchIndex = guides.map(g => ({ slug: g.slug, title: g.title, lead: g.lead, text: [0, 1].map(i => g.sections.map(s => s.title[i] + ' ' + s.body[i].replace(/<[^>]*>/g, ' ')).join(' ')) }));
await output('wiki/search-index.json', JSON.stringify(searchIndex));
const search = `<label class="search-label" for="search-input">${text('Block height, full hash or address fingerprint', 'Blok numarası, tam hash ya da adresin parmak izi')}</label><form id="search-form" class="search-form" autocomplete="off"><input id="search-input" class="search-input" type="search" maxlength="128" placeholder="Search the testnet ledger…" data-placeholder-tr="Testnet zincirinde ara…" required><button type="submit" class="btn-primary">${text('Search →', 'Ara →')}</button></form><div id="search-results" class="search-results" aria-live="polite"></div><div id="staleness-banner" class="staleness-banner hidden" role="status"></div>`;
const scanPages = ['index', 'stats', 'block', 'tx', 'address', 'hardforks'];
for (const slug of scanPages) {
  // hardforks: explorer /api/governance, rendered by scan/app.js into #hardforks-content.
  const titles = { index: ['Read the network.', 'Ağa göz at.'], stats: ['Statistics', 'İstatistikler'], block: ['Block details', 'Blok ayrıntısı'], tx: ['Transaction details', 'İşlem ayrıntısı'], address: ['Address overview', 'Adres özeti'], hardforks: ['Hard forks', 'Hard fork’lar'] };
  const desc = slug === 'stats' ? ['Supply, throughput and reward payouts on the Nodus testnet.', 'Nodus testnet’inde arz, işlem hızı ve ödül ödemeleri.'] : ['Blocks, transactions and address history on the Nodus testnet.', 'Nodus testnet’inin blokları, işlemleri ve adres geçmişi.'];
  const hero = `<section class="scan-hero"><div>${text('NODUS SCAN / TESTNET', 'NODUS SCAN / TESTNET', 'span', 'class="devnet-tag"')}${text(...titles[slug], 'h1')}${text(...desc, 'p')}</div>${slug === 'index' ? '<div class="scan-art" aria-hidden="true"><img src="../assets/artwork/scan-v1.webp" width="220" height="147" alt=""></div>' : ''}</section>`;
  const status = `<div class="scan-status"><span id="api-status" role="status">${text('Connecting to the index…', 'Zincir verilerine bağlanıyor…')}</span><button id="refresh-data" type="button" class="btn-secondary">${text('Refresh ↻', 'Yenile ↻')}</button></div>`;
  // Statistics page layout (scoped styles: portal.css [data-page=stats]): a key-figures band of four
  // cards — supply, throughput, witnesses, next payday — each a link to its section below (#supply-details,
  // #throughput, #staking, #rewards), then one section per subject — supply, staking, throughput,
  // rewards — each with a heading and a one-line subtitle. Every value element is filled by
  // scan/app.js; "—" until the data arrives.
  const statsHead = (title, subtitle) => `<div class="stats-head">${text(...title, 'h2', 'class="section-title"')}${text(...subtitle, 'p', 'class="stats-sub"')}</div>`;
  // A key card is an anchor: its accessible name is its own text — the label, the figure and the
  // visible "… details ↓" cue that says where it leads.
  const keyCard = (target, cls, label, value, sub, cue) => `<a class="key-card ${cls}" href="#${target}">${text(...label, 'div', 'class="key-label"')}${value}${sub}${text(...cue, 'span', 'class="key-go"')}</a>`;
  const keyValue = id => `<div class="key-value mono" id="${id}">—</div>`;
  const keySub = (en, tr) => text(en, tr, 'div', 'class="key-sub"');
  // Supply buckets: decision docs/plans/decisions/2026-09-30-scan-supply-buckets.md (explorer /api/stats).
  // The bar and the share column are each bucket as a share of the fixed total supply.
  const supplyBuckets = [['circulating','Circulating supply','Dolaşımdaki arz'],['reward','Witness rewards remaining','Kalan witness ödülleri'],['storage','Storage','Depolama'],['compute','Compute','Hesaplama'],['bandwidth','Bandwidth','Bant genişliği'],['future','Future services','Gelecekteki hizmetler']];
  const stats = `<section class="key-band" id="stats-cards" aria-label="Key figures" data-label-tr="Temel göstergeler">`
    // Supply: circulating against the fixed total (the exact amounts are also in the Supply table);
    // the thin bar and the share are circulating as a share of the total.
    + keyCard('supply-details', 'key-supply', ['Supply', 'Arz'], `<div class="key-value mono supply-pair"><span class="supply-circ" id="stat-circulating">—</span><span class="supply-of"><span class="supply-slash">/</span><span id="stat-total">—</span></span></div>`
      + `<div class="key-share"><div class="share-bar key-bar" id="stat-supply-bar" aria-hidden="true"></div><span class="mono" id="stat-supply-share">—</span></div>`,
      keySub('Circulating / total supply · NODUS', 'Dolaşımdaki / toplam arz · NODUS')
      // Reward pools (operator 2026-10-14): the buckets after circulating, the table's labels except
      // the witness line — "Witness rewards" (operator: "remaining yazmaya gerek yok"; the heading
      // already says pools); amounts filled by scan/app.js displaySupply. No link inside — the card
      // stays one link.
      + `<div class="key-pools">${text('Reward pools', 'Ödül havuzları', 'div', 'class="key-label"')}${supplyBuckets.slice(1).map(([id,en,tr]) => id === 'reward' ? [id,'Witness rewards','Witness ödülleri'] : [id,en,tr]).map(([id,en,tr]) => `<div class="key-pool"><span class="key-pool-name"><span class="swatch sw-${id}" aria-hidden="true"></span>${text(en,tr)}</span><span class="mono key-pool-value" id="pool-${id}">—</span></div>`).join('')}</div>`,
      ['Supply details ↓', 'Arz ayrıntıları ↓'])
    + keyCard('throughput', 'key-small', ['Throughput now', 'Anlık işlem hızı'], keyValue('tps-minute'), keySub('Last minute', 'Son dakika'), ['Throughput details ↓', 'İşlem hızı ayrıntıları ↓'])
    + keyCard('staking', 'key-small', ['Witnesses', 'Witness’lar'], keyValue('stake-validators'), '<div class="key-sub" id="stake-active">—</div>', ['Staking details ↓', 'Stake ayrıntıları ↓'])
    + keyCard('rewards', 'key-small', ['Next payday', 'Sonraki ödeme günü'], keyValue('payday-blocks'), '<div class="key-sub" id="payday-eta">—</div>', ['Rewards details ↓', 'Ödül ayrıntıları ↓'])
    + `</section>`
    + `<section class="stats-block" id="supply-details" aria-label="Supply buckets" data-label-tr="Arz dağılımı">${statsHead(['Supply', 'Arz'], ['Where the supply is — each bucket as a share of the fixed total.', 'NODUS arzının nerede durduğu ve her birinin toplamdaki payı.'])}`
    + `<div class="share-bar" id="supply-bar" aria-hidden="true"></div><p class="share-rest" id="supply-rest"></p>`
    + `<div class="supply-grid"><div class="table-scroll" tabindex="0" role="region" aria-label="Supply buckets" data-label-tr="Arz dağılımı"><table class="data-table share-table"><thead><tr>${[['Bucket','Grup'],['Amount (NODUS)','Tutar (NODUS)'],['Share of total','Toplamdaki payı']].map(t => text(...t,'th','scope="col"')).join('')}</tr></thead><tbody>${supplyBuckets.map(([id,en,tr]) => `<tr><th scope="row"><span class="swatch sw-${id}" aria-hidden="true"></span>${text(en,tr)}</th><td class="mono" id="bucket-${id}">—</td><td class="mono" id="share-${id}">—</td></tr>`).join('')}</tbody></table></div>`
    + `<div>${text('Amounts are in NODUS. The total supply is fixed. Circulating supply is every coin outside the reward reserve, the service pools and the unclaimed allocation — staked coins and the Foundation’s coins included.', 'Tutarlar NODUS cinsindendir ve toplam arz sabittir. Ödül yedeği, hizmet havuzları ve henüz alınmamış pay dolaşımda sayılmaz; stake edilen coin’ler ve Nodus Foundation’ın coin’leri sayılır.', 'p', 'class="scan-explanation"')}<p class="scan-explanation">${anchor('https://nodusnetwork.io/tokenomics.html', 'How the supply is allocated: Tokenomics ↗', 'Arz nasıl paylaştırıldı? Token ekonomisi ↗')}</p></div></div></section>`;
  // Staking: explorer /api/stats "staking" (bonded validators; explorer/README.md), rendered by scan/app.js.
  // The bar splits the two sums: the validators' own bonds and every delegation to them.
  // User-visible texts say "witness" (operator 2026-10-07); API fields and ids keep "validator".
  const stakeLegend = [['self','Staked by witnesses','Witness’ların kendi stake’i'],['delegated','Delegated','Delege edilen']];
  const staking = `<section class="stats-block" id="staking" aria-label="Staking" data-label-tr="Stake">${statsHead(['Staking', 'Stake'], ['The bonded witnesses and the NODUS behind them.', 'Teminat yatırmış witness’lar ve onlara delege edilen NODUS.'])}`
    + `<div class="share-bar" id="stake-bar" aria-hidden="true"></div><p class="share-legend">${stakeLegend.map(([id,en,tr]) => `<span class="legend-item"><span class="swatch sw-${id}" aria-hidden="true"></span>${text(en,tr)} <strong class="mono" id="stake-${id}-share">—</strong></span>`).join('')}</p>`
    + `<div class="stats-figures" id="staking-details">${[['self','Staked by witnesses','Witness’ların kendi stake’i'],['delegated','Delegated','Delege edilen'],['delegations','Delegations','Delege kayıtları']].map(([id,en,tr]) => `<div class="stat-panel">${text(en,tr,'div','class="key-label"')}<div class="panel-value mono" id="stake-${id}">—</div></div>`).join('')}</div>`
    + `${text('Witnesses counts the bonded witnesses — those in the active set and those waiting to be selected; a witness that is leaving is not counted. Staked by witnesses is their own bonds; Delegated is every NODUS delegated to them, a witness’s delegation to itself included. Delegations counts each delegator–witness pair once: an address delegating to two witnesses counts twice. Read from a node’s current table.', 'Witness sayısına teminatı yatırılmış olanlar, yani görevdekiler ve sırada bekleyenler girer; ayrılmakta olanlar girmez. “Witness’ların kendi stake’i” yalnızca kendi yatırdıkları tutardır. Delege edilen tutara, bir witness’ın kendisine delege ettiği de dahildir. Delege kayıtları adres ve witness çiftine göre sayılır: iki witness’a delege eden bir adres iki kez sayılır. Veriler bir node’un o anki kayıtlarından alınır.', 'p', 'class="scan-explanation"')}</section>`;
  // Throughput: explorer /api/tps (applied transactions per second by block time), rendered by scan/app.js.
  // The last-minute figure is in the key-figures band (#tps-minute); so is the next payday (#payday-blocks).
  const tps = `<section class="stats-block" id="throughput" aria-label="Throughput" data-label-tr="İşlem hızı">${statsHead(['Throughput', 'İşlem hızı'], ['Applied transactions per second, measured by block time.', 'Blok zamanına göre saniyede kaç işlem uygulandığı.'])}<div class="tps-layout" id="tps-cards"><div class="stat-panel">${text('Last hour','Son saat','div','class="key-label"')}<div class="key-value mono" id="tps-hour">—</div></div><div class="stat-panel">${text('Last 24 hours, per hour (UTC)', 'Son 24 saat, saatlik (UTC)', 'div', 'class="key-label"')}<div id="tps-chart" class="tps-chart"></div></div></div>`
    + text('TPS = applied transactions per second, measured by block time up to the newest indexed block. Refused transactions are not counted.', 'TPS, saniyede uygulanan işlem sayısıdır; dizine giren son bloğa kadar blok zamanıyla ölçülür. Reddedilen işlemler sayılmaz.', 'p', 'class="scan-explanation"') + `</section>`
    // Next payday + APY estimate use /api/tps; payout history loads independently from /api/paydays.
    + `<section class="stats-block" id="rewards" aria-label="Rewards" data-label-tr="Ödüller">${statsHead(['Rewards', 'Ödüller'], ['Paydays, the next one, and an APY estimate.', 'Geçmiş ödemeler, sonraki ödeme günü ve tahmini yıllık getiri (APY).'])}<div class="stats-figures reward-figures" id="tps-details">${[['payday-next','Next payday','Sonraki ödeme günü'],['apy-value','Estimated APY at the current block pace','Bugünkü blok hızına göre tahmini yıllık getiri (APY)']].map(([id,en,tr]) => `<div class="stat-panel">${text(en,tr,'div','class="key-label"')}<div class="panel-value mono" id="${id}">—</div></div>`).join('')}</div>`
    + text('Rewards are paid every 17 280 blocks (24 epochs of 720). The payday estimate follows the current block pace; blocks are slower when the chain is idle, so the date can move later.', 'Ödüller her 17 280 blokta bir, yani 720 blokluk 24 epoch’ta bir ödenir. Tarih, bugünkü blok hızına göre bir tahmindir. Zincir boşken bloklar yavaşladığı için tarih ileri kayabilir.', 'p', 'class="scan-explanation"')
    + text('APY estimate: the reward reserve paid out at 1/65 536 per epoch, at the last 24 hours’ block pace, divided by the active witnesses’ stake — before witness commission; participation rules apply. Fees that refill the reserve are not counted.', 'Tahmini yıllık getiri şöyle bulunur: her epoch’ta ödül yedeğinin 1/65 536’sı ödenir; bu tutar son 24 saatin blok hızıyla yıla yayılır ve görevdeki witness’ların toplam stake’ine bölünür. Witness komisyonu düşülmemiştir, görev yapma kuralları geçerlidir. Yedeğe giren işlem ücretleri hesaba katılmaz.', 'p', 'class="scan-explanation"')
    + `${text('Paydays', 'Ödeme günleri', 'h3', 'class="stats-subhead"')}<div class="table-scroll" tabindex="0" role="region" aria-label="Paydays" data-label-tr="Ödeme günleri"><table class="data-table"><thead><tr>${[['Block','Blok'],['Time','Zaman'],['Total paid','Toplam ödeme'],['Recipients','Alıcı sayısı']].map(t => text(...t,'th','scope="col"')).join('')}</tr></thead><tbody id="paydays-tbody"><tr><td colspan="4" class="loading">${text('Loading payouts…', 'Ödemeler yükleniyor…')}</td></tr></tbody></table></div><p id="paydays-coverage" class="scan-explanation"></p><div id="paydays-error" role="status"></div><button id="paydays-more" type="button" class="btn-secondary payout-more" hidden>${text('Load older paydays', 'Daha eski ödeme günleri')}</button>`
    + text('Open a payday block to see recipient addresses and amounts. Payouts happen at the block boundary and are listed separately from transactions. Amounts appear only for periods covered by the available payout records.', 'Kime ne kadar ödendiğini görmek için ödeme bloğunu aç. Ödemeler blok geçişinde yapılır ve işlemlerden ayrı listelenir. Tutarlar yalnızca kaydı bulunan dönemler için gösterilir.', 'p', 'class="scan-explanation"') + `</section>`;
  const blocks = `<section>${text('Latest blocks', 'Son bloklar', 'h2', 'class="section-title"')}${text('Scroll horizontally to see every column ↔', 'Bütün sütunları görmek için yana kaydır ↔', 'p', 'class="table-hint"')}<div class="table-scroll" tabindex="0" role="region" aria-label="Latest blocks" data-label-tr="Son bloklar"><table class="data-table"><thead><tr>${[['Height','Yükseklik'],['Block hash','Blok hash’i'],['Time','Zaman'],['Transactions','İşlemler']].map(t => text(...t,'th','scope="col"')).join('')}</tr></thead><tbody id="blocks-tbody"><tr><td colspan="4" class="loading">${text('Loading…', 'Yükleniyor…')}</td></tr></tbody></table></div><div id="blocks-pager" class="pager hidden"><button id="pg-first" class="btn-page" aria-label="Newest page" data-label-tr="En yeni sayfa">«</button><button id="pg-prev" class="btn-page" aria-label="Previous page" data-label-tr="Önceki sayfa">‹</button><span class="pager-label">${text('Page', 'Sayfa')}<input id="pg-input" class="pager-input" type="text" inputmode="numeric" aria-label="Go to page" data-label-tr="Sayfaya git"> / <span id="pg-total">1</span></span><button id="pg-next" class="btn-page" aria-label="Next page" data-label-tr="Sonraki sayfa">›</button><button id="pg-last" class="btn-page" aria-label="Oldest page" data-label-tr="En eski sayfa">»</button></div></section>`;
  const details = `<div id="${slug}-content" class="detail-content" aria-live="polite"></div>`;
  // Planned forks: static text (not on the chain yet). Numbering: decision
  // docs/plans/decisions/2026-10-05-hf-numbering-evm-hf5.md (EVM = HF-5, role stake = HF-6,
  // delegation name rule = HF-8 — Ek 2026-10-07). HF-6 carried the storage reward too (the
  // HF-7 placeholder is retired) and is live since block 176100 — it is a row of scan/app.js
  // hardForks now. HF-7 is now the roots generation (rule-set generation 5, param 22), live
  // since block 282684 — also a row of scan/app.js hardForks. HF-8 (param 17, from block
  // 300722) and HF EVM-ML-DSA (a name, not a number — operator 2026-10-22; param 23, from block
  // 306911) are rows of scan/app.js hardForks too, and so are HF-9 (param 24, from
  // block 639200), HF-10 (param 26, from block 1190000) and HF-11 (param 27, from block 1208000).
  const planned = `<section aria-label="Planned hard forks" data-label-tr="Planlanan hard fork’lar">${text('Planned hard forks', 'Planlanan hard fork’lar', 'h2', 'class="section-title"')}`
    + text('Not on the chain yet. A planned fork has no date: it switches on at a block height only after every witness runs a release that knows it and the witnesses vote it in.', 'Bu değişiklikler zincirde yok ve tarihleri belli değil. Önce bütün witness’ların bu kuralı tanıyan sürüme geçmesi, sonra oylayıp kabul etmesi gerekiyor. Geçiş, oylanan blokta olur.', 'p', 'class="scan-explanation"')
    + `<ul class="scan-explanation">${[
      ['<strong>Native DEX order rule (no number yet).</strong> Limit orders on Nodus itself, not through the EVM, need a hard fork. Planned and not designed yet; it starts on the testnet with test tokens.', '<strong>Nodus DEX kuralı (henüz numarası yok).</strong> Limit emirleri EVM üzerinden değil, doğrudan Nodus’ta çalışacak; bunun için bir hard fork gerekiyor. Planlandı ama henüz tasarlanmadı. Önce testnet’te, deneme token’larıyla başlayacak.']
    ].map(([en, tr]) => text(en, tr, 'li')).join('')}</ul></section>`;
  const footer = `<div class="scan-guide-link">${text('Make sense of what you see.', 'Gördüğün verilerin ne olduğunu öğren.')}${anchor('https://wiki.nodusnetwork.io/explorer.html', 'How to use Nodus Scan ↗', 'Nodus Scan nasıl kullanılır? ↗')}${anchor('https://wiki.nodusnetwork.io/developers.html#api', 'API reference ↗', 'API rehberi ↗')}</div><noscript><p>Scan needs JavaScript to request chain data. / Zincir verisini almak için JavaScript gerekir.</p></noscript>`;
  await output(`scan/${slug}.html`, shell('scan', slug, titles[slug], desc, hero + search + status + (slug === 'index' ? blocks : slug === 'stats' ? stats + staking + tps : slug === 'hardforks' ? details + planned : details) + footer));
}
for (const site of ['wiki', 'scan']) {
  const pages = site === 'wiki' ? ['', ...guides.map(g => g.slug + '.html')] : ['', 'stats.html', 'hardforks.html'];
  await output(`${site}/sitemap.xml`, `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${pages.map(p => `<url><loc>https://${site}.nodusnetwork.io/${p}</loc></url>`).join('')}</urlset>`);
  await output(`${site}/robots.txt`, `User-agent: *\nAllow: /\n${site === 'scan' ? 'Disallow: /api/\n' : ''}\nSitemap: https://${site}.nodusnetwork.io/sitemap.xml`);
}
console.log(`Built ${guides.length + 1} Wiki pages and ${scanPages.length} Scan pages.`);
