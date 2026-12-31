# Nodus website

Standalone Nodus brand website, separate from the CPUNK sites. Static HTML, CSS,
and browser JavaScript; no runtime packages. Node.js 20 or newer runs the local
preview and the small static Wiki/Scan page generator.

Published on 14 September 2026: [Nodus](https://nodusnetwork.io/),
[Wiki](https://wiki.nodusnetwork.io/) and [Scan](https://scan.nodusnetwork.io/).
Hosting and update instructions are in [deploy/README.md](deploy/README.md).

## Run locally

```bash
cd /opt/dna/website
npm run dev
```

Open **http://127.0.0.1:4173**. Stop with Ctrl+C. An alternative port can be set
with `PORT=4174 npm run dev`. `HOST` defaults to `127.0.0.1`; bind to another
interface only when you intend to make the preview accessible there.

For another machine on the same local network, start with:

```bash
HOST=0.0.0.0 npm run dev
```

Then open `http://<this-machine-LAN-IP>:4173` on that machine. The user explicitly
requested LAN access on 2026-09-10; the current preview uses this binding.

The same preview also serves **`/wiki/`** and **`/scan/`**. It rewrites links
between the three Nodus domains to these local paths. Published HTML retains
the intended domains, `nodusnetwork.io`, `wiki.nodusnetwork.io` and
`scan.nodusnetwork.io`.

Scan's local `/scan/api/` proxy reads the existing `https://scan.cpunk.io`
explorer API. To use another indexer, set `SCAN_API_ORIGIN` to its HTTP(S) origin
when starting the server, for example `http://127.0.0.1:8390`. The proxy exposes
only the supported read endpoints. The browser makes same-origin requests.

## Wiki and Scan

- `wiki/`: 13 pages — a searchable home and 12 EN/TR guides. Edit the authored
  content in `wiki/content.mjs`, then run `npm run build:portals`.
- `scan/`: explorer home, Statistics, block, transaction, address and hard forks pages. Its script
  uses the existing JSON API and labels the native coin NODUS. It does not
  rename backend fields or change consensus, the indexer, or the running chain.
  The script also renders the hard forks page (`data-page="hardforks"`, into
  `#hardforks-content`) from the explorer's `/api/governance`: a "Hard forks"
  table — HF-1 gas price (param 5, set by the genesis document: a fixed row,
  value 121, effective at block 0), HF-2 governance by stake weight (param 7),
  HF-3 consensus-only block bounds (param 8), HF-4 rule-set generation 2 +
  on-chain names (param 9), HF-5 rule-set generation 3 + Nodus EVM (param 14),
  HF-6 rule-set generation 4: node owners + storage nodes (param 18 — the
  explorer reports `param_name` null for 18, so the row carries its own name
  `RULESET_GEN_ROLES`), HF-7 rule-set generation 5: the roots generation
  (param 22 — `RULESET_GEN_ROOTS`, carried by the row for the same reason:
  an explorer older than its HF-7 build reports `param_name` null for 22),
  HF-8 delegating needs a chain name (param 17 `DELEGATE_NAME_REQUIRED`) and
  HF EVM-ML-DSA (param 23 `MLDSA_ACTIVE`; a name, not a number),
  each with its rule in one sentence (from
  `nodus/docs/DEPLOY_RUNBOOK.md` §2.2 "Live hard forks"), vote block,
  effective block and status — Active when the reported `tip` ≥ the effective
  block, else Pending with the blocks left and a time estimate at ~60 s per
  idle block — and "Other governance changes" for every other vote
  (including a later gas-price change on param 5), param shown by name.
- `build-portals.mjs`: shared HTML templates for both subdomains. Generates the
  guide search index and each subdomain's sitemap/robots files deterministically.
- `portal.css`, `portal.js`: shared typography, colors, responsive navigation,
  language handling and article navigation for the two subdomains.
- `public-files.mjs`: explicit public manifests for preview and packaging.
- `npm run package`: creates three independently deployable public directories
  under a new `/tmp/nodus-sites-*` path. Internal source notes, generators and
  deployment configs are excluded. Run after rebuilding edited guide templates.

Scan's home page contains search, index status and the Latest blocks list.
It loads `/api/stats` for synchronization and pagination, but does not request
TPS or payday history. The navigation's Statistics / İstatistikler link opens
`scan/stats.html`, which contains supply, throughput, APY and paydays. Both
pages refresh every 30 seconds while visible (home only on block page 1),
and have a manual Refresh button. Statistics has no block pager.

Scan displays API failure separately from an empty chain or unknown values.
Amounts use integer formatting; non-native token amounts remain raw base units
because the API does not supply their decimals. The Statistics page shows two
cards — Indexed height and a combined Total supply / Circulating supply
(`supply_genesis` / `circulating`) pair with one shared NODUS suffix.
The Details button below the pair opens the "Where the supply is" table:
Validator rewards remaining (`reward_pool`), Storage, Compute, Bandwidth,
and Future services (`treasury` pools 1-4) — decision
`2026-09-30-scan-supply-buckets`; circulating
includes staked coins and the Foundation's coins. A `null` field (an older
node) shows "—" independently for each amount. The supply card gets twice
the height card's width on desktop; the two cards stack below 800 px and
the supply pair can wrap. Below the table a link leads to the main site's
`tokenomics.html` for how the supply is allocated. A "Throughput" section
follows (explorer `/api/tps`): Last minute and Last hour TPS cards and a
24-bar inline SVG chart of the last 24 UTC hours (oldest first, the newest
bar the hour in progress; each bar has a tooltip with the hour, its TPS and
its transaction count; the SVG carries an EN/TR `aria-label` naming the
peak hour). TPS counts applied transactions only and is measured by block
time up to the newest indexed block, not the visitor's clock. The chart
uses SVG presentation attributes (no `style`, CSP `style-src 'self'`) with
the `--lime` / `--line` colours read from `portal.css`. It loads with the
other Statistics figures (Refresh and the 30 s refresh) as its own
request: a failing or missing `/api/tps` shows "—" and a message in the
chart slot without affecting the rest of the page. Below the cards, from the
same response: "Next payday" — `block N — est. YYYY-MM-DD HH:MM UTC (≈ …)`
(`next_payday`: the next multiple of 17 280 blocks, estimated at the current
block pace from the newest indexed block; "no block pace yet" without one) —
and "Estimated APY at the current block pace" (`apy.apy` with a `%`, "—"
when the explorer could not compute it), each with a one-line note: the date
moves later when the chain is idle; the APY is before validator commission,
participation rules apply, fees are not counted. The "Paydays" table loads
independently from `/api/paydays?limit=25`: newest first, block, UTC time,
total paid and recipient count. "Load older paydays" follows `next_before`.
Automatic refresh preserves expanded history;
manual Refresh starts again with the latest paydays. A failed payout request
leaves TPS and APY alone. A historical summary with `available: false` shows
"Unavailable", never zero.

Payday block pages load `/api/payday/<height>?limit=100` and show recipient
addresses and amounts, with a separate `next_from` pager. Address pages load
`/api/rewards/<fingerprint>?limit=25` and show recorded payouts, pending next
payout, and a dated payout history with block links. Its `next_before` cursor
is a literal `height:sequence`, independent of transaction history. All amounts
are decimal strings of integer base units, formatted with BigInt at 8 decimals.
Recorded payouts are the sum within the available history starting at
`from_height`, not a lifetime total or wallet balance. Paid rewards are already
included in the balance while unspent; pending rewards are not yet spendable.
EN/TR coverage labels show the history's starting block and `at_height`, the
source height of pending rewards on address pages (which can be ahead of the
transaction index). Payout list and block-detail responses are bounded by the
indexed height. Loading, empty results and unavailable sources have distinct
states; a failed subsequent page preserves already displayed records.
Each payout pager keeps the first page's totals, pending rewards and coverage
stamp while loading older records. Later pages must have the same
`from_height` and an `at_height` at least as recent as that first page; otherwise
the page asks for Refresh and leaves the existing rows and summary intact.
A newer source tip does not replace the initial summary with figures for
paydays missing from the top of the displayed history. Refresh starts a new
snapshot.

Stake releases — the validator bonds and delegations returned at an epoch
boundary — have their own sections. Every block page whose height is a
multiple of 720 loads `/api/releases/<height>?limit=100` and shows a
"Stake released / Serbest bırakılan stake" section: the line
"Stake released: N, total X NODUS" (`count`, `total`), the owner addresses
and amounts, and a separate `next_from` pager ("Load more stake releases").
A payday block (a multiple of 17 280) shows both the payout and the release
sections. Address pages show a second "Stake released" section from the
`releases` list of `/api/rewards/<fingerprint>?limit=25` — the total
(`released_total`) and a dated list with block links, paged by its own
`release_before` cursor (`next_release_before`), independent of the payout
list. A release is the owner's own stake coming back, not a reward; Scan
never adds it to the payout figures, and an EN/TR note says so. The node
records bond and delegation releases under one kind, so Scan does not tell
them apart. The release pagers keep the same snapshot, empty, loading and
unavailable states as the payout pagers, with their own EN/TR texts.

Payouts occur at the block boundary and remain separate from transactions.
The footer describes the indexer's trust
in witness responses. A successful HTTP request does not prove a chain is active;
block timestamps and the reported index position remain visible.

The server serves an explicit allowlist of public assets, supports GET/HEAD,
and sends a same-origin Content Security Policy. It does not expose source
files outside that allowlist. This server is for local previews.

## Pages and behavior

- `index.html`: a short introduction with routes to the products, resource
  network, manifesto, and roadmap.
- `ecosystem.html`: the product directory and FAQ. Eight image-led product cards
  link to the individual pages. Connect and Scan have wider featured layouts.
  Each image represents its own product, and links work without JavaScript.
- `extension.html` (added 2026-11-10): the Nodus Connect browser extension —
  what it does, four steps to start, privacy and permissions, an "Add to Chrome"
  button to its Chrome Web Store page and the privacy policy link. The text comes
  from the store listing texts of 0.1.162 (features, privacy, permission justifications);
  "not on BNB Smart Chain" comes from `web-wallet/src/capabilities.js:7` and
  "Chrome 123 or later" from the extension manifest; the picture is the store screenshot
  (`assets/artwork/extension-v3.webp` on the page, `extension-card-v3.webp` on the card).
- `connect.html`, `wallet.html`, `identity.html`, `chain.html`, `evm.html`,
  `scan.html`: individual product pages; Connect also hosts features and
  downloads. `evm.html` (Nodus EVM, added 2026-10-07) is in the public
  preview/package manifest; its publication is recorded in the 2026-10-08
  change record below.
- `connect-soon.html`: the Nodus Connect coming-soon page (first to the web,
  inside the Nodus web wallet; same 24-word recovery phrase; DNA Connect apps no
  longer distributed), with a button to the web wallet. Reached from the
  Products menu.
- Header: the top navigation is grouped into four menus — Products (Web wallet
  at `https://wallet.nodusnetwork.io/`, Nodus Connect "preview" → `https://connect.nodusnetwork.io/`,
  Browser extension "Chrome" → `extension.html`, Swap "preview" → `https://swap.nodusnetwork.io/`,
  Nodus EVM "testnet" → `evm.html`, All products → `ecosystem.html`), Network (`network.html`, `tokenomics.html`,
  `airdrop.html`, Scan), About (`manifesto.html`, `roadmap.html`) and Developers (`docs.html`,
  Wiki). Each menu is a button with `aria-expanded`; it opens on hover with a
  desktop mouse, on click/tap and with Enter/Space, and closes with Escape, on
  an outside click or when focus leaves it. In the mobile menu the groups expand
  inline. Without JavaScript the desktop menus open on hover and keyboard focus.
  The header button is "Open Wallet" → the web wallet (hidden at 1100 px and
  below, where the Products menu carries the same link). Every footer also has
  a Web wallet link and a Browser extension link. All 18 pages carry the same header; only the current
  page's link (`aria-current`) and group (`current-section`) differ.
- `network.html`: Storage, Bandwidth, Compute, and shared architecture.
- `manifesto.html`: privacy, identity ownership, and why Nodus is being built,
  followed by the Team section.
- `tokenomics.html`: the fixed NODUS supply, its eleven allocations, how the
  testnet genesis holds them, witness rewards, a plain-language earning
  guide (how to earn NODUS, epochs and paydays, how a reward is calculated,
  running a witness, delegating, roles, and planned changes clearly marked
  as not live), and the circulating-supply definition; current figures are
  linked on Scan. Linked from the top
  navigation and every footer.
- `airdrop.html`: the general Airdrop page, whose content begins with
  "First airdrop: CPUNK community." The page and menu remain "Airdrop";
  the introduction mentions that other campaigns will follow.
  CPUNK-specific sections explain what the first campaign is (paid daily over
  365 days, start to be announced), which CPUNK
  counts (only the CPUNK address of the holder's own Nodus Connect wallet),
  how a share is worked out (whole units of 1,000,000 CPUNK, the day's lowest
  balance), the six steps from creating a Nodus Connect account to claiming
  every day, how registrations and payouts are checked, and a safety note.
  The first campaign's 10,000,000 NODUS amount remains visible. The overall
  airdrop budget is on `tokenomics.html#allocation`, linked from More.
  Future campaign dates and eligibility are not specified.
  Linked from the Network menu (after Tokenomics) and every footer.
- `terms.html`, `privacy.html`: the app's Terms of Service and Privacy Policy,
  linked from every footer, not from the top navigation.
- `roadmap.html`: implementation history and status filters, displayed by month
  and year (or month ranges), followed by undated future plans.
- `docs.html`: developer starter download and Quickstart link, developer reference,
  security scope, source and contribution links.
- `styles.css`: responsive design and locally served Inter fonts.
- `app.js`: English/Turkish switching, mobile navigation, header menu groups,
  FAQ, and roadmap filters.
- `network.js`: a procedural mesh sculpture with metallic lighting, rendered
  with Canvas 2D.
- `visuals.js`: one-time scroll reveals, pointer lighting/depth, reading progress,
  and reduced-motion handling.
- `assets/artwork/`: eighteen WebP artworks: two homepage compositions,
  seven product illustrations, three network services, one manifesto scene and five
  for the browser extension page (`extension-v3.webp`, `extension-card-v3.webp` and
  three `extension-shot-*.webp` screenshots), plus the sharing image `nodus-share-v1.jpg`.
  Nodus EVM uses `evm-v2.webp`, matching the other products' glass/metal style;
  its earlier hand-drawn `evm-v1.svg` is retained as source history only.
  Product artwork appears in the directory and its matching detail page;
  unrelated products do not share images. Prompts and provenance are in its README.
- `assets/nodus-mark.svg`: a provisional website mark for the new Nodus identity.

The language switch is stored locally when storage is available and carried
between pages in `?lang=en` or `?lang=tr`. Blocked local storage does not prevent
switching. The animation and decorative effects respect reduced-motion preferences.
The hero’s sculpture and ambient movement can be paused,
and the canvas stops when outside the viewport or in a hidden tab. Its geometry is fixed;
it is decorative, not live network data.

All marketing-page assets are local. No analytics, tracking, CDN, remote API, wallet
connection, mailing-list form, or transaction functionality is included.
External requests occur only if a visitor follows a repository, existing
release, or existing explorer link.

The Scan application additionally requests ledger data through the local proxy
described above. Production Nginx uses the existing loopback indexer and marks
API responses `no-store`.

## Content and naming

Turkish copy is written for Turkish readers, rather than following English sentence
structure word for word. Use complete, direct sentences, concrete headings, and a
consistent informal singular voice in product/help text; legal pages retain their
formal voice. Keep established technical names recognizable (for example witness,
stake, wire ID and intent ID). Preserve amounts, conditions, links and the distinction
between available and planned features when rewording. Edit the authored dictionaries
and guide content, then rebuild the generated Wiki and Scan pages and search index.

The user confirmed **Nodus / NODUS**, to take effect with the testnet transition.
The chain has been a **testnet** since 30 September 2026 (it was devnet until
then, and the site's labels were changed from devnet to testnet the same day);
some code and tools still use the DNAC name.
The website presents the proposed Nodus product family without renaming the
native binaries, protocol identifiers, source directories, or existing releases.

Product content was compared with CPUNK pages, public GitHub, and local
protocol/design/status/handoff records and git history through 10 September. See [CONTENT_SOURCES.md](CONTENT_SOURCES.md) for the complete page
mapping, pinned GitHub revision, differences checked in local code, and claims
that were corrected or excluded. The native libraries are Apache 2.0; the
Flutter app is proprietary source-available. Public channels are currently
disabled. Ledger V2 has implemented local milestones; the CometBFT reference
port is current consensus work. Shielded-payment integration remains future work.

The manifesto carries the CPUNK belief “Privacy is a human right” into the new
Nodus identity. Storage exists as application infrastructure; capacity trading,
Bandwidth services and the Compute market are planned. Tokenomics content was
removed from the public sites on 15 September at the user’s request. The earlier
allocation record remains internal history in CONTENT_SOURCES.md. On 30 September
the operator asked for a new tokenomics page; `tokenomics.html` was written fresh,
not restored. Every number on it comes from the operator's tokenomics decision
(2026-09-22), the testnet genesis configuration and the Scan supply-buckets
decision (2026-09-30); reward mechanics are stated only where that decision and
the current chain code agree. The page says plainly that the chain is a testnet
and makes no price, value, return or mainnet statement.

The page makes no live usage, price, throughput, mainnet, or launch-date claims.
The product graphics are illustrations. Product pages distinguish existing
DNA-branded releases from the new website branding. The purchased public domain
is `nodusnetwork.io`; canonical URLs, sharing metadata, robots.txt and sitemap.xml
use its HTTPS origin. Navigation and assets remain relative for local previews.
Existing GitHub links intentionally still point at the current repository.
The installed Nginx configurations and DNS instructions are in
[deploy/README.md](deploy/README.md).

## Developer starter download

`docs.html#starter` offers the **Nodus developer starter v0.1.0**, with an EN/TR
Quickstart in the existing Wiki guide at `developers.html#starter`. Author the
main page's English copy in `docs.html`, its Turkish strings in `app.js`, and
both Wiki languages in `wiki/content.mjs`; regenerate Wiki output with
`npm run build:portals`. The source and full actor workflows are included in
the archive. Do not advertise an unpublished GitHub `sdk/starter/` path or an
npm package.

The two immutable release assets belong in `website/downloads/`:

- `nodus-developer-starter-0.1.0-linux-x86_64.tar.gz`
- `nodus-developer-starter-0.1.0-linux-x86_64.tar.gz.sha256`

The archive SHA-256 is
`9db10eb290448bd3285adcf61859511825efb455a400b8ca0c6421a5518b4f8c`.
Publication copies the already-verified release files; it does not rebuild
the starter while updating the website. A changed archive needs an explicitly
reviewed release/version/hash update in both authored pages. The initial
`files` map in `public-files.mjs` lists only these two downloads, with
`application/gzip` and `text/plain; charset=utf-8`, respectively; that initial
map also feeds the main site's `siteFiles` package allowlist. Do not expose the
whole download directory, staging directories, SDK worktree or operational logs.

The starter requires Linux x86-64 (glibc 2.34+ and the bundled compiler's
documented system libraries), npm, and Node.js 22.23.4+ within 22.x or 24.22.1+
within 24.x. These are starter requirements, separate from the website's static
preview/generator requirements. Keep public copy aligned with the archive's
README and the current security policy; a minimum version is not a perpetual
security guarantee. Testnet preview, lack of external contract audit and absence
of live end-to-end workflow validation must remain explicit.

For a download/content update, read the Validation section below, then run:

```bash
npm run build:portals
node --check wiki/content.mjs
npm run check
npm run package
```

Also verify the archive/checksum in the packaged main-site directory, extract
it into a fresh directory outside the repository, and follow the Wiki's
`npm ci --ignore-scripts`, `npm run doctor`, config-copy and both compile
commands. Those checks need no recovery phrase or chain connection; they do
not establish live contract execution. Check main Developers and Wiki
Quickstart in both languages at desktop/mobile widths: links and anchors,
download MIME types, the complete checksum without overflow, language
persistence and code-block scrolling. The main download links use the HTML
`download` attribute; the Wiki also documents downloading both files with curl
because cross-origin download attributes are not reliable. New main-page
translations require updating that page's `app.js?v=` reference to the first
12 hex characters of the script's SHA-256.

These are verification instructions, not a claim that a particular publication
has passed them. The orchestrator records actual build/browser/download results
and live hash checks separately. Keep backups and deployment records outside
public roots, and upload verified assets before the HTML that links to them.

## Validation

For preview-server changes, `npm test` runs local HTTP regression tests against
a loopback indexer stub, including Scan stake-release and EVM-contract reads.
It makes no live-network requests.

Before running checks, read this section in full. This is an isolated static
website; the C/Flutter suites do not exercise it and are not needed for it.

```bash
npm run check
```

This checks JavaScript syntax only. Browser verification additionally covers:

1. All 18 marketing pages at 320, 390, 768, 1024, and 1440 pixels, in both
   languages: no page overflow, missing assets, or browser errors.
2. Product cards navigate to dedicated pages; browser Back returns to the
   directory. Every local page/fragment target resolves. Direct page loads work
   without JavaScript, and old homepage bookmarks reach the replacement pages.
3. Mobile navigation: opening, following a link, and closing with Escape.
   Header menu groups: mouse hover, click/tap, Enter, Escape (closes the open
   group first, then the mobile menu) and outside click; inline expansion in
   the mobile menu.
4. Language switches, reloads, and navigation between pages retain the selection across all pages.
5. FAQ answers open and close, and reduced motion keeps the sculpture static.
6. The server returns 404 for files outside the public allowlist and 405 for
   unsupported methods; successful asset responses include the correct types.
7. Roadmap filters show the selected status, retain it when changing language,
   and distinguish month/year history from undated future services. The
   tokenomics page (re-added 30 September) is reachable from the navigation,
   every footer and the Scan supply details, and its allocation table sums to
   1,000,000,000 NODUS / 100%.
8. Artwork loads with correct MIME types; the directory contains eight distinct
   pictures matched to the eight products. Pointer depth resets on
   leave, scroll reveals remain keyboard accessible, and reduced motion disables
   decorative movement.
9. Every translated text has a Turkish entry; local links and documentation
   targets resolve; release and explorer buttons use the documented URLs.

Use headless Chromium in this workspace. Browser checks must not launch a GUI
or click external links. A local preview proves the website works locally; it
does not validate public hosting, a purchased domain, or the underlying chain.

Validation completed on 2026-09-11 with Node.js 22 and headless Chromium.
All 120 page/language/viewport combinations passed, as did product navigation,
browser Back, language persistence, month/year roadmap filters, allocation
arithmetic, legacy bookmarks, JavaScript-disabled page loads, reduced motion,
and server allowlist checks. The initial eleven artwork files decoded successfully.
Pointer lighting/depth, reset on leave, scroll
reveals, progress, and reduced-motion behavior passed. Desktop pointer capability
was explicitly configured in headless Chromium for the hover checks. No browser
errors or external asset requests were observed. Desktop and mobile screenshots
were visually reviewed. A comparison with the pre-refresh snapshot also verified
that authored page copy was preserved, excluding replaced decorative illustrations.

## Change record

2026-10-08: Replaced the flat Nodus EVM drawing with a generated jade-glass
and brushed-titanium contract sculpture to match the other product illustrations,
following the user's report that EVM's picture looked different. Both
`ecosystem.html` and `evm.html` use `assets/artwork/evm-v2.webp` (1536 × 1024).
The preview/package manifest serves it as `image/webp`. The original PNG,
generation prompt and encoding details are recorded in the artwork README.
Validation: `npm run check` and `npm run package` passed. Headless Chromium
checked Products and EVM in EN/TR at 320, 390, 768, 1024 and 1440 px (20
combinations): artwork decoded, no horizontal overflow or browser/request
errors, seven distinct product images, and EVM navigation/Back retained Turkish.
Desktop/mobile screenshots were visually reviewed. The packaged WebP matches
the source bytes and the preview returns `image/webp`.

Published on 2026-10-08 after the user's explicit deploy request: only the two
HTML pages and the new WebP were uploaded from the verified public package.
All three public HTTPS responses returned 200 with the expected MIME types and
matched the local SHA-256 hashes. Live headless Chromium checks passed in EN/TR
at 390 and 1440 px for both pages (eight combinations), including decoded
artwork, no overflow or browser/request errors, and EVM navigation/Back retaining
Turkish. Live desktop/mobile screenshots were visually reviewed. Previous HTML
is backed up on the host; its path is recorded in the local deployment ledger.

2026-09-10: Created a local, independent Nodus website at the user's request,
with bilingual content and the confirmed devnet/testnet naming transition.
Atlas repository/decision/file context was consulted. The session's Atlas
connector exposes no change-reason write tool, so this reason is recorded here.

2026-09-10: Expanded the website at the user's request after comparing CPUNK
pages with GitHub and current local code. Added Identity, Scan, practical app
features, release navigation, architecture, development status, security scope,
licenses, and contribution paths in English and Turkish. See CONTENT_SOURCES.md.

2026-09-10: Added the Nodus resource-network story, a full manifesto, dated
milestones from October 2025 through September 2026, current consensus work,
and the planned testnet allocation. Applied the user’s Community airdrop naming
and revised Bandwidth/developer/liquidity shares. Updated English and Turkish,
the allocation chart, and developer copy together. Original source planning
records were preserved; CONTENT_SOURCES.md records the newer user direction.

2026-09-10: Reorganized the long homepage into 12 standalone pages after the
user asked why the whole site was on one page. Product cards now navigate to
product pages instead of opening dialogs. Shared navigation, titles, language
persistence and the preview allowlist cover every page. Old homepage bookmarks
redirect to their new pages. Roadmap labels now show months and years, as the
user requested; commit dates remain in the internal source ledger as evidence.

2026-09-11: Refined the existing dark/lime design with original material artwork,
a featured Connect card, larger service images, sculptural product cards,
cinematic hero lighting, pointer-reactive highlights and depth, scroll reveals,
and reading progress. All enhancements preserve the multipage structure, monthly
roadmap and token allocation. Native image generation produced eleven artworks;
compressed workspace copies are served locally. Full prompts and source paths:
[artwork/README.md](assets/artwork/README.md). The imagery is decorative and makes
no new product or hardware claims.

2026-09-11: Replaced repeated decorative imagery after the user rejected reuse
across unrelated subjects. Added two homepage compositions, distinct artwork for
Connect, Wallet, Identity, Chain and Scan, and a separate human-scale manifesto
scene. The original three service images now appear only on the network page.
The product directory retains its own code-native illustrations; the tokenomics
chart has no recycled artwork. Product artwork preserves the full composition
at every viewport instead of cropping the subjects.

2026-09-11: Rebuilt Products after the user rejected the oversized illustrated
cards. Replaced the card grid and floating decorative objects with a structured
catalog: a Connect feature panel, related Wallet/Identity entries, compact
Chain/Scan rows and a Network overview. Copy now explains the product relationships
and capabilities directly; existing generated artwork remains on its original
pages. New content is authored in English and Turkish. Atlas context for HTML,
CSS and the translation file returned no decisions; this is the change record.

Targeted catalog verification passed in both languages at 320, 390, 768, 1024
and 1440 pixels: all six product links, browser Back, section anchors, translation
completeness, language persistence, keyboard focus/navigation and no-JavaScript
navigation. No overflow, browser errors or external asset requests were observed.
JavaScript syntax checks passed; desktop and mobile screenshots were reviewed.

2026-09-11: Corrected the preceding catalog interpretation after the user clarified
that pictures should replace the old illustrations. Restored the pre-catalog
layout and original product copy. Connect, Wallet, Identity, Chain and Scan now
use their accepted product pictures in the directory; Network has a new matching
illustration. Removed the rejected catalog CSS and translations. These are six
different product pictures, without sharing imagery between unrelated products.
Atlas context returned no decisions; the repository overview was stale, so local
files and the pre-catalog snapshot were used as the source of truth.

The image-based Products page passed both languages at all five documented
widths. All six distinct pictures decoded, matched their products, and retained
the original page copy. Product links, browser Back, language persistence,
keyboard and no-JavaScript navigation passed, with no browser errors or external
asset requests. Desktop and mobile screenshots were visually reviewed.

2026-09-11: Prepared the purchased nodusnetwork.io domain in all twelve pages,
including canonical URLs, sharing metadata, a JPEG preview, robots.txt and
sitemap.xml. The targeted domain check passed canonical and sharing URLs,
image MIME and dimensions, sitemap entries, robots, Turkish navigation, and
private-file exclusion. Local assets produced no external requests. Read-only
inspection confirmed Nginx 1.26.3 and Certbot on the intended CPUNK host. Added
separate HTTP/HTTPS configuration drafts and prepared an allowlisted public
package; server installation, DNS changes and certificate issuance were pending
at that point.

2026-09-11: Added the requested Nodus Wiki and Scan sites and reviewed all main
site pages. Reused the CPUNK wiki's topic coverage and the explorer's documented
API; authored clearer bilingual guides and a Nodus explorer interface. The main
site now links to both subdomains and its monthly consensus milestone includes
the R2 core that landed on 11 September. Corrected stale naming and supply copy,
recovery/privacy overclaims in migrated guides, and duplicate CTA arrows.
The accepted product-image layout remains in place. Atlas file context supplied
no website decisions; this record and CONTENT_SOURCES.md capture the reasons.

The review and validation record is [REVIEW.md](REVIEW.md). At that stage all
changes were local; production publication followed on 14 September.

2026-09-14: Published the 72-file public package after explicit user approval.
Installed three dedicated Nginx sites and Let's Encrypt certificates; verified
public and direct-origin HTTPS and all three renewal dry runs with deploy hooks.
Existing CPUNK vhost checksums stayed identical. Added no-transform headers after
the production browser identified Cloudflare's automatic analytics injection;
kept the local-only CSP and made Scan API responses non-cacheable. Native
components, the indexer and its database were not modified.

Production browser verification passed all 29 pages in EN/TR at 390 and 1440
pixels, including decoded images, internal links and the active CSP. Wiki search
retained Turkish on navigation; Scan pagination, block search, transaction and
address details passed against the live indexer. No browser errors, failed
requests or external asset requests remained. Fresh public-site screenshots
were captured and visually reviewed.

2026-09-15: Removed tokenomics at the user’s request: the page, navigation and
homepage links, developer allocation copy, Wiki allocation section and related
search entries, metadata, sitemap entry, translations and unused chart styles.
The public sites now contain 11 marketing pages, 13 Wiki pages and 4 Scan pages.
Atlas file context returned no governing decisions. This connector has no
change-reason write tool; this paragraph records the reason.

2026-09-23: Moved the app's Terms of Service and Privacy Policy from cpunk.io to
this site as `terms.html` and `privacy.html`, in English and Turkish, and added
Terms and Privacy links to every marketing-page footer. Added a Team section at
the end of `manifesto.html` with the two entries the operator supplied. Reason:
the operator decided that Nodus is separate from CPUNK (ledger section SITE-0923
in `tasks/orchestration.md`). The legal party is Nodus Foundation and the contact
is `legal@nodusnetwork.io`. Both new pages are registered in `public-files.mjs`,
`sitemap.xml` and the language-carrying page list in `app.js`. The main site now
has 13 marketing pages. Not yet published: publication waits until the
`legal@nodusnetwork.io` mailbox exists. Browser validation has not been run for
this change. Porting details are in CONTENT_SOURCES.md.
Operator follow-up the same day: the privacy policy now states that connected nodes can see IP addresses and connection timing, that channels are currently disabled, and that iOS Keychain applies only to the planned iOS version; the second Team entry is Ios “bios” Santelli.

2026-09-30: Added a new `tokenomics.html` at the operator's request, written
fresh (the 15 September page was not restored), in English and Turkish. It
shows the fixed 1,000,000,000 NODUS supply and its eleven allocations from the
operator's tokenomics decision of 22 September, how the testnet genesis holds
them (reward reserve, four keyless service pools, Foundation 2-of-3 multisig
coins, seven genesis validator stakes, the Founder's claimable allocation),
the validator reward mechanics on which that decision and the current chain
code agree, and the circulating-supply definition from the Scan supply-buckets
decision. Current figures are linked to Scan; Scan's supply details link back
to the page. Tokenomics sits after Network in the top navigation and every
footer. Registered in `public-files.mjs`, `sitemap.xml` and the
language-carrying page list in `app.js`. The main site now has 14 marketing
pages. Also corrected the stale "devnet" line under Content and naming.
Browser validation has not been run for this change.

2026-09-30: At the operator's request ("group the links at the top, put the
wallet link there, and a coming-soon page for Connect") the eight flat header
links became four menu groups (Products, Network, About, Developers), the
header button now opens the web wallet, every footer gained a Web wallet link,
and `connect-soon.html` was added in English and Turkish. Its copy reuses the
existing `soon.*` strings; it makes no new product claims. Registered in
`public-files.mjs`, `sitemap.xml` and the language-carrying page list in
`app.js`. The main site now has 15 marketing pages; `connect.html` is unchanged
apart from the header and footer. A targeted headless-Chromium check ran on the
local preview: all 15 pages in Turkish (four groups, no browser errors),
hover/click/Enter/Escape/outside-click at 1440 px, the inline mobile menu at
390 px, and no horizontal overflow at 390, 1101, 1150, 1280 and 1440 px. The
full five-width × two-language matrix above was not re-run.

2026-10-01: Completed the search metadata at the operator's request ("is the
SEO done? … complete it"). Every page already had a title, description,
canonical URL, Open Graph and Twitter card tags, and robots.txt/sitemap.xml
existed. Added to `index.html` one JSON-LD block (`application/ld+json`) with
an `Organization` (name Nodus, the site URL, `assets/nodus-mark.svg` as logo,
the GitHub repository as `sameAs`) and a `WebSite` entry; Google lists SVG
among the image formats it accepts for the logo. A JSON-LD block is a data
block, not a script, so the site's `script-src 'self'` CSP still applies
unchanged. `sitemap.xml` now carries a `<lastmod>` per URL, taken from the
page's last commit date; update it when a page changes. Not done: the Wiki and
Scan sitemaps (generated by `build-portals.mjs`) have no `lastmod`; there is no
`hreflang`, because Turkish is a client-side switch on the same URL; Search
Console ownership is the operator's account and is not set from the site.
A headless-Chromium load of the local preview showed the block in the page and
no CSP refusal; `npm run check` passed.

2026-10-03: Added `airdrop.html` at the operator's request, in English and
Turkish (`air.*` strings and `nav.airdrop` in `app.js`), modelled on
`tokenomics.html`. Every statement on it comes from the facts the operator
supplied for the page; at that time it added no amounts beyond the 1,000,000
CPUNK unit, no percentages, no dates and no price or value statements. The
amount/percentage restriction was superseded for the budget figures on
5 October 2026, as described above. An "Airdrop" link was
added to the Network menu (after Tokenomics) and to the footer of every page,
and the page was added to `sitemap.xml`. The main site now has 16 marketing
pages. Not done in this change: the page is NOT yet registered in
`public-files.mjs` (so the local preview returns 404 for `/airdrop.html` and
`npm run package` leaves it out) nor in the language-carrying page list
(`sitePages`) in `app.js`; both were outside the approved file list. The other
pages' `<lastmod>` dates in `sitemap.xml` were not changed. Browser validation
has not been run for this change.

2026-10-03: At the operator's request ("update the Wiki and the Roadmap and
everything with the things we built recently") the Wiki guides, the roadmap
and the sentences on the product pages that the recent work made untrue were
updated, in English and Turkish. Every item carries its status, grounded as
follows: LIVE = deployed per the release commits and the deploy records
(web wallet / Nodus Connect 0.1.45–0.1.52, the last 446e3c4c; explorer 0.2.1
with `/api/tps`; the Scan hard forks page; the tokenomics earning guide; the
airdrop page) and the "Live hard forks" table in
`nodus/docs/DEPLOY_RUNBOOK.md` §2.2 (HF-1..HF-4, HF-4 effective at block
3,151); BUILT-NOT-LIVE = the Nodus component split (nodus 0.23.17, merge
b72c3de6, whose message says no live node runs it) and the airdrop
registration/claim; PLANNED = the HF-5 decisions in
`docs/plans/decisions/2026-10-03-role-stake-amounts.md` (2,000,000 bond,
role stakes, 10% power cap, separate owner key). Name rules and prices are
from `docs/plans/decisions/2026-10-02-onchain-names.md` items 4–6, 10, 11 and
16 and `dnac/include/dnac/dnac.h` (`DNAC_NAME_PRICE_*_DEFAULT`; no price
vote is in the runbook table).
- `roadmap.html` / `app.js` (`history.*`): the multisig item moved from
  planned to built (shared vaults, 3 October); new built items for Scan
  (hard forks page, chain-name search, throughput, paydays, APY estimate)
  and for the component split (labelled "built, not yet on the live nodes";
  nodus-connect dropped from it — that component is still undecided); the
  names item gained the prices; "Nodus in the browser" gained send-to-name,
  the address book and chain names in Connect; a new in-progress airdrop
  item (no amounts, no dates); the roles item gained the vote-changeable
  amounts, the 10% power cap, the separate owner key and "only with a
  voted hard fork".
- `docs.html`, `chain.html`, `wallet.html`, `connect.html` / `app.js`:
  "Nodus Connect is coming first to the web" → open on the web as a preview;
  "Sending NODUS from Connect is not yet available" and "coin transfers are
  built with nodus-cli; the wallet path is still in development" → NODUS is
  sent from the web wallet and Nodus Connect (preview), or with nodus-cli
  (keys `docs.transitionBody`, `product.connect.note`, `docs.walletBody`,
  `everyday.networksBody`, `docs.chainBody`, `docs.engineCli`).
- `wiki/content.mjs`: Getting started and Recovery point to Nodus Connect
  as an open preview; Identity gains "Chain names"; Wallet gains "In the web
  wallet and Nodus Connect" (send to a name, address book, Earn, shared
  vaults, chain name) and loses the "cannot send NODUS" sentences; Chain &
  NODUS gains "Hard forks on the testnet", "Earn NODUS" and "Planned, not
  live"; The resource network gains "Running a node" (split built, not live);
  Using Nodus Scan gains "Throughput and paydays", "Hard forks page", the
  name search and the name on transaction pages; Build with Nodus lists
  `/api/tps`. No new guide page: the Wiki still has 13 pages.
- This file: the header line now names Nodus Connect "preview" →
  `https://connect.nodusnetwork.io/` (it still said "soon" →
  `connect-soon.html`). The roadmap change of the same morning (6e56cb39)
  had no change record here.
Not done (outside the approved files): `identity.html` still describes only
the DHT name; `sitemap.xml` `<lastmod>` dates were not changed; `/airdrop.html`
is still missing from `public-files.mjs` and from `sitePages` in `app.js`.
`npm run check` and `npm run build:portals` were run; browser validation has
not been run for this change.

2026-10-04: The roadmap, the tokenomics page and the Wiki were updated, in
English and Turkish, with what changed since 7a8e33c8. Status grounding:
LIVE = block pruning in nodus 0.23.18 on all seven testnet nodes (pruned
validators keep the last 7 paydays, 120,960 blocks, plus the genesis link;
archive nodes keep everything; every node drops the duplicate seen-commit
copy; pruning switched on on one node first, the others after it is
checked — `nodus/docs/DEPLOY_RUNBOOK.md` §2.5) and web wallet / Nodus
Connect 0.1.53–0.1.54 (one name per contact: chain name, else profile
name, ID underneath; Connect opens from what the device keeps and connects
in the background, sending waits until connected — `web-wallet/README.md`
"Nodus Connect"); PLANNED = the storage role reward (design approved
2026-10-04, being built, switched on later by a hard fork that validators
vote in: a 1,000,000
NODUS storage-role stake, an equal share of the Storage pool when validators
confirm the node serves stored data, no storage reward for validators, a
storage node and a validator may be the same machine). No node is named and
no address is published.
- `roadmap.html` / `app.js` (`history.*`): "Pruning and a block archive"
  moved from planned to implemented (4 October 2026) and rewritten — its old
  text said storage nodes keep the archive; "Nodus in the browser" gained
  the one-name rule and the local-first open; new planned item "Storage role
  reward" (`history.storage_reward.*`) after the roles item.
- `tokenomics.html` / `app.js` (`tok.plannedStorage`): the planned storage
  reward no longer says it also goes to validators; it now states the
  storage-role rule above.
- `wiki/content.mjs`: Identity "Chain names" states the one-name rule;
  Wallet "In the web wallet and Nodus Connect" gains the quick start; The
  resource network "Running a node" gains "Block retention"; Chain & NODUS
  "Planned, not live" gains the storage role reward. Generated wiki pages and
  `wiki/search-index.json` rebuilt with `npm run build:portals`.
- `sitemap.xml`: `<lastmod>` 2026-10-04 for `roadmap.html` and
  `tokenomics.html`.
`npm run check` and `npm run build:portals` were run; browser validation has
not been run for this change.


2026-10-05: Clarified the general Airdrop program and the first CPUNK Community
Airdrop in English and Turkish. Published the operator-approved 5% total / 1%
CPUNK / 4% future-campaign budget, all measured against total NODUS supply.
Tokenomics retains eleven allocations totalling 1 billion NODUS / 100%; the
Roadmap entry stays in progress and retains its start-to-be-announced wording.
Also corrected Tokenomics' Current figures link and instructions to use Scan
Statistics and its five-row Details list after the requested Scan page split.
The document column can shrink within its grid, keeping wide tables inside
their horizontal scroll area on narrow screens.

2026-10-05 follow-up: At the operator's request, removed the Airdrop budget
section, its sidebar link and repeated budget summary from `airdrop.html`.
The first content section is now the CPUNK campaign overview. Tokenomics
retains the budget figures and links directly to `airdrop.html#overview`.

2026-10-05, hard forks section: `roadmap.html` gains a "Hard forks: live and
planned" section (`#hardforks`, `forks.*` keys; Turkish in `app.js`), at the
operator's request ("bu paketleri internete siteye koymak lazım, planlananları
da"; placement chosen: the roadmap). LIVE rows HF-1..HF-4 are copied from the
"Live hard forks" table in `nodus/docs/DEPLOY_RUNBOOK.md` §2.2 (vote and
effective blocks 0/0, 724/1,500, 2,206/2,926, 2,431/3,151). PLANNED: HF-5 =
Nodus EVM and HF-6 = the role-stake package (operator numbering decision
`docs/plans/decisions/2026-10-05-hf-numbering-evm-hf5.md`; the earlier "HF-5"
name of the role-stake decisions in `2026-10-03-role-stake-amounts.md` is now
HF-6), and the storage role reward, which takes the next number when ready.
The Nodus EVM text rests on the Nodus EVM branch's Prague state-test run
(17,265 pass, 0 fail, 9 documented EIP-7823 modexp deviations; blob and
set-code transactions excluded by design) — built, not released, not voted.

2026-10-05, correction (operator: "hard forks diye bir bölüm vardı"): the
roadmap "Hard forks" section above duplicated the Scan Hard forks page and the
Wiki's "Hard forks on the testnet" / "Planned, not live" sections, and was
removed. Instead: Scan `hardforks.html` gains a static "Planned hard forks"
list under the live table (`build-portals.mjs`, `planned`), the Wiki's
"Planned, not live" names HF-5 (Nodus EVM, new item) and HF-6 (the four
role-stake items) and says the storage reward takes the next number, and the
roadmap keeps one planned item `history.evm.*` ("NEXT · HF-5") with the roles
item dated "LATER · HF-6". Numbering per
`docs/plans/decisions/2026-10-05-hf-numbering-evm-hf5.md`.

2026-10-05, one roadmap item per hard fork (operator: "git geçmişinden HF'leri
bul. her birini yaz o zaman roadmap'e. bundan sonra da ekleyelim"): the single
"Four hard forks active on the testnet" item (`history.forks.*`) is replaced by
`history.hf1..hf4.*`, each dated by the commit time of its effective block
(Scan `/api/block/<h>`: block 1 2026-09-30 10:00 UTC, 724 2026-09-30 23:00,
1,500 2026-10-01 12:47, 2,206 2026-10-02 01:31, 2,926 2026-10-02 15:54,
2,431 2026-10-02 05:34, 3,151 2026-10-02 19:56) and naming the vote and
effective blocks from `nodus/docs/DEPLOY_RUNBOOK.md` §2.2. The runbook now
requires a roadmap item with every future fork.

2026-10-06, HF-5 voted (operator: "tamam hf5 i aktive edelim", "evet gonder";
decision `docs/plans/decisions/2026-10-06-hf5-evm-activation.md`): param 14
`EVM_ACTIVE` voted in block 62,425, effective block 79,757, row identical on
7/7 (`nodus/docs/DEPLOY_RUNBOOK.md` §2.2). The roadmap's `history.evm.*` item
becomes the dated in-progress fork item "6 OCTOBER 2026 · HF-5" (key names kept;
it moves to "implemented" once block 79,757 is committed, dated by that block's
time); the Wiki fork list gains HF-5 ("voted, switches on at block 79,757") and
drops it from "Planned, not live"; Scan's hard-coded fork table
(`scan/app.js` `hardForks`) gains HF-5 / param 14 and its static "Planned hard
forks" list (`build-portals.mjs`) drops HF-5, so the live table shows it as
pending until the effective block.

2026-10-07, Nodus EVM in Products (operator: the Products area is updated for
Nodus EVM, published together with the EVM activation; the card picture is a
simple SVG drawn by us). Added `evm.html` (built on `chain.html`'s layout: what
Nodus EVM is, what differs from Ethereum, which tools to use, how to start, and
its testnet status), a seventh card "Nodus EVM · TESTNET" in `ecosystem.html`
after Nodus Chain, the hand-drawn `assets/artwork/evm-v1.svg` (provenance in
`assets/artwork/README.md`), a "Nodus EVM · testnet" link in the Products menu
of every page (after Nodus Connect; keys `nav.evm`, `nav.testnet`), `/evm.html`
in `sitemap.xml` and in `app.js` `sitePages`, and the Turkish `evm.*` keys.
Every fact on the page is taken from the Wiki guide (`wiki/content.mjs`,
section `evm`), `sdk/js/README.md`, `web-wallet/README.md` and the decision
records `2026-10-04-nodus-evm-domain.md` / `2026-10-06-hf5-evm-activation.md`.
**Publication waits for the activation (block 79,757).** Before publishing,
the literal placeholder `EVM_LIVE_DATE` must be replaced with the date of block
79,757 in `evm.html` (`evm.note`) and in `app.js` (`evm.note`, Turkish) — it
appears once in each. `public-files.mjs` must also list `/evm.html` and
`/assets/artwork/evm-v1.svg`, or the preview server returns 404 for them and
`npm run package` leaves them out.

2026-10-07, "witness" instead of "validator" (operator: "validator yerine
witness kullanmak lazım, her yerde — en azından site, wiki"): the chain's
block producers are called witnesses on the main site and in the Wiki, in
English and Turkish. Changed: `tokenomics.html`, `roadmap.html`, `evm.html`
and the Turkish strings in `app.js` (Turkish keeps the English word with an
apostrophe suffix: "witness’lar", "witness’ın", "witness stake’i"; it replaces
"doğrulayıcı" and "validator"), and `wiki/content.mjs` in both languages, with
the Wiki pages and `wiki/search-index.json` regenerated by
`npm run build:portals`. Text only: element ids, `href="#validator"` and the
i18n keys (`tok.validator*`, `tok.roleValidator*`, `history.roles.*`) keep
their names. The tokenomics "Roles" paragraph now names the witness role
instead of "validating", and the removed wallet button is described ("the
button for becoming a witness") instead of quoting its old label. Kept on
purpose: "an independent consensus validator" in the Scan / docs note (it
means a checker of consensus, not the witness role), "miners/validators" in
the Terms (other chains' gas fees), and the Scan pages and the Scan-related
lines of this README, whose texts come from `build-portals.mjs` /
`scan/app.js` and are changed separately. `npm run check` and
`npm run build:portals` were run; browser validation has not been run for
this change.

2026-10-07, tokenomics "Who receives what" (`tokenomics.html#pools`, `app.js` `tok.*`, page-scoped `.tok-*` styles): the old "How the genesis holds it" list became three card groups — rewards paid by the protocol, programmes distributed by the Foundation, other allocations — each with source, status badge and how it starts; the storage reward text now says block archive, proportional, HF-7.

2026-10-14, HF-6 is live (voted in block 175,307, effective 176,100 — read from Scan's
`/api/governance` and `nodus-cli ruleset-info`, generation 4) and new users can run storage
nodes. Roadmap: the two planned items "LATER · HF-6" and "NEXT · HF-7" became one built item
`history.hf6.*` dated 13 October 2026 (the HF-7 number is retired — the storage reward came with
HF-6). Tokenomics: the storage stream is Active; "How to earn" lists three ways (new
`tok.earnStorage`); the witness section says the bond is at least 2,000,000 with an owner wallet,
adds `tok.validatorCap` (30%, votable 5-30% — `dnac.h` `DNAC_HF6_POWER_CAP_BPS_DEFAULT`,
`DNAC_CFG_MIN/MAX_POWER_CAP_BPS`), and Nodus Connect as the tool; the roles table column is
"Stake" (`tok.colStake`, `tok.roleValidatorStake`, `tok.roleComputeStake`,
`tok.roleBandwidthStake`); "Planned changes" keeps compute / bandwidth roles and HF-8
(`tok.plannedDelegateName`) and says what HF-6 delivered (`tok.plannedDone`); removed keys
`tok.badgeBuilt`, `tok.plannedBond`, `tok.plannedCap`, `tok.plannedKeys`, `tok.plannedStorage`,
`tok.colPlannedStake`, `tok.roleValidatorPlanned` and the unused `.tok-badge-built` style. Wiki:
"Running a node" describes the three-process layout all seven nodes run; new section "Run a
storage node" (`network.html#storage-node`) with the network file — the seven witnesses' p2p ids
and addresses, read from the chain with `nodus-cli witness` on 2026-10-14, published by operator
decision — and a link to `nodus/docs/STORAGE_NODE.md`; the hard fork list gains HF-6; "Earn NODUS"
lists the storage node and the 2,000,000 bond; "Planned, not live" keeps compute / bandwidth and
HF-8. Scan: `scan/app.js` `hardForks` gains HF-6 (param 18, with `paramName`), and the planned
list in `build-portals.mjs` drops HF-6 / HF-7. `npm run build:portals` and `npm run check` were
run; browser validation has not been run for this change.

2026-10-14, Scan Statistics "Reward pools" (operator: under circulating supply, show the reward
pools): the Supply key card gains a "Reward pools" / "Ödül havuzları" block under its
"Circulating / total supply" line — one line per pool with its swatch, in the table's order and
with the table's labels (`supplyBuckets` after circulating in `build-portals.mjs`): Witness
rewards remaining (`reward_pool`), Storage, Compute, Bandwidth, Future services (`treasury`
pools 1-4). `scan/app.js` `displaySupply` fills `#pool-*` with the same grouped amount as the
card's pair (`bigAmount`, fraction smaller), "—" for null. The block holds no link, so the card
stays one link to `#supply-details`; lines wrap at phone width (`.key-pool*` in `portal.css`).
`npm run build:portals` (all pages re-stamped: only the `?v=` values changed outside
`scan/stats.html`) and `npm run check` were run; browser validation has not been run for this
change.

2026-10-14, one-command node installer (`install-node.sh`, decision
`docs/plans/decisions/2026-10-14-node-install-script.md`): the script is published at
`https://nodusnetwork.io/install-node.sh` (`public-files.mjs`, `text/plain`). It installs a
testnet node on Debian/Ubuntu x86-64 (checks, apt build tools, latest `main` from GitHub, Release
build, `nodus/deploy/make-dist.sh`, settings with the seven witnesses, optional ufw 4004,
`install.sh --layout split`) and, run again, updates it in place. The Wiki "Run a storage node"
section now starts with that command and the script's SHA-256; **every edit of the script must
update that hash in `wiki/content.mjs` in the same commit.** Checked: `bash -n`; a
`--build-only` run as a normal user (latest main 9c30f0d7, 0 warnings, package
nodus-0.26.2-linux-x86_64.tar.gz, tree clean). The install and update paths have not run on a
fresh machine yet. `npm run build:portals` and `npm run check` were run.

2026-10-14, `nodus-cli status` (nodus 0.26.3): the install script's final messages and the Wiki
"Run a storage node" step 2 (EN+TR) point operators to `sudo nodus-cli status` — the node on one
screen (height against the network, services, storage / witness registration, disk, memory,
clock). install-node.sh changed only in those messages; its SHA-256 in `wiki/content.mjs` is
6e6e9cdb…ae5af. `npm run build:portals` and `npm run check` were run.

2026-10-15, role-based block retention (nodus 0.26.5, decision `2026-10-14-role-based-pruning.md`): the Wiki
"Running a node" block-retention paragraph and the "Run a storage node" requirements and step 2 (EN+TR) now say
the node prunes by itself by role (witness or storage node: last 7 paydays; no role: every block; a storage node
never drops a block of an unfinished archive file or of the unpublished period; `"retain_blocks": 0` = full
archive) instead of "do not switch on pruning yet"; the chain-size figure is ≈ 15 GB (measured 15.2 GiB at height
201,809) instead of ≈ 10 GB. `npm run build:portals`, `npm run check`, `npm run package` run; only
`network.html` and `search-index.json` changed and were copied to wiki.nodusnetwork.io by SCP (backup of the live
pair in `/root/wiki-bak-20261015/` on the web host); live hashes verified equal to the package.

2026-10-15, disk requirements (operator: node 50 GB; storage +100 GB; 200 GB recommended): the Wiki "Running a node"
paragraph says a node needs at least 50 GB free; "Run a storage node" requirements (EN+TR) say at least 150 GB free
(50 for the node + 100 for segment files), 200 GB recommended; `nodus/docs/STORAGE_NODE.md` the same, plus the
measured segment size (≈ 0.7 GB per 17,280-block file; EU-6 11 files, 7.8 GB) replacing the old ≈ 1.7 GB estimate.
`install-node.sh` keeps `MIN_FREE_GIB=50`; only its low-disk warning text changed (node 50 GiB, storage node 150 GiB,
200 recommended) → new SHA-256 538183d3…1108b, updated in `wiki/content.mjs`. Built, checked, packaged; three
changed files (wiki network.html + search-index.json, site install-node.sh) copied by SCP, previous ones backed up
in `/root/wiki-bak-20261015b/` on the web host; live hashes equal the package.

2026-10-20, HF-7 is live (the roots generation, rule-set generation 5 — param 22 `RULESET_GEN_ROOTS`
= D5 8019891019285098644, voted in block 281,957, in force from 282,684; nodus 0.26.17; numbering per
decision `2026-10-05-hf-numbering-evm-hf5.md` addendum 2026-10-19: HF-7 = the state-sync root
coverage). Roadmap: new built item `history.hf7.*` dated 20 October 2026 (`roadmap.html` + its
Turkish keys in `app.js`). Wiki "Hard forks on the testnet" (`chain.html#forks`): seven active forks,
the HF-7 item; "Planned, not live" no longer says the HF-7 number is retired. Scan: `scan/app.js`
`hardForks` gains HF-7 (param 22, with `paramName`). The pages say the snapshot download for state
sync is not built yet. `npm run build:portals` (Scan pages re-stamped: only the `?v=` values
changed) and `npm run check` were run; browser validation has not been run for this change.

2026-10-21, Wiki "Run a node" (operator: the Wiki had a storage-node guide but no witness guide, and the text
was too complicated — "son kullanıcı için her şeyin çok kolay olması"; one node can hold every role). The
resource-network page (`network.html`) replaces "Running a node" + "Run a storage node" with three sections
(EN+TR): **Run a node** (`#node`) — what you need in one line and three steps: install with
`install-node.sh`, wait until `nodus-cli status` "behind by" says OK, choose a role in Nodus Connect
(More → Nodus → Become a witness / Become a storage node); **Choose a role** (`#roles`) — witness
(bond ≥ 2,000,000), storage node (bond 1,000,000), bandwidth and compute planned; one node can hold
several roles, each registered separately; leaving via My registered nodes (witness bond after 84 epochs);
**Details for operators** (`#node-details`) — the three processes, the installer SHA-256 check (now its own
code block, so it no longer runs off a phone screen), the network file, the consent, how storage is paid,
block retention, the link to `nodus/docs/STORAGE_NODE.md`. Every fact moved from the old sections or was read
at source: install installs only on Debian/Ubuntu (`install-node.sh:215-221`), "behind by" OK/WARN
(`nodus/tools/nodus-cli.c:7652`), bonds (`dnac.h` `DNAC_HF6_STAKE_MIN_DEFAULT`, `DNAC_HF6_STORAGE_BOND_DEFAULT`;
Connect shows the live value), Connect's row names (`web-wallet/src/nodus-roles.js:403-405`). The sentence
"all seven testnet nodes run this layout" was dropped (a dated node count the steps do not need). The old anchor
`#storage-node` is gone: links in the Wiki "Earn NODUS" list, `tokenomics.html` and its Turkish keys in
`app.js` (`tok.streamStorageHow`, `tok.rolesPools`) now point to `#node`. `npm run build:portals` and
`npm run check` run; local headless screenshots at 1280 px and 390 px checked.

2026-10-22, Wiki "Run a node" — packages (nodus 0.26.22 is on the nodes: `nodus-cli package`): the `#node` section
(EN+TR) gains a short "Change it later" paragraph — a node has two packages, `witness` (the chain; both roles need it)
and `storage` (the network's messages and records); `sudo nodus-cli package list | add | remove`; data kept; a
registered node's witness cannot be turned off until the owner leaves in Connect and the block the command names has
passed; turning storage off is not available yet (BUGS D-23). Facts from the code: `nodus/src/client/nodus_node_package.c`
(refusal texts, `remove storage` refused), `nodus/docs/STORAGE_NODE.md` (the storage-node role runs in nodus-witness).
The installer `install-node.sh` changed with that release (host lock): its SHA-256 on the Wiki (`#node-details`, EN+TR)
is now 5425dd0f7657131eba56e98bff636d3c9f07121f024d415ae7a629bf6a141246 (`sha256sum website/install-node.sh` at
fff14a181). `npm run build:portals`, `npm run check` run.

2026-10-22, hard-fork lists and roadmap brought up to date (decisions `2026-10-21-hf8-activation.md`,
`2026-10-21-mldsa87-evm-precompile.md` "Vote and name (2026-10-22)", `2026-10-21-hf9-scope-storage-lists-and-order.md`,
`2026-10-22-testnet-test-tokens-faucet-dex.md`, `2026-10-05-hf-numbering-evm-hf5.md`). HF-8 is live (param 17
`DELEGATE_NAME_REQUIRED` = 1, voted in block 299,994, in force from 300,722, nodus 0.26.19): the roadmap's planned item
`history.delegate_name.*` became the built item `history.hf8.*` dated 21 October 2026; Scan `hardForks` gains an HF-8 row
(with `paramName`); Wiki "Hard forks on the testnet" lists it and "Planned, not live" drops it. The ML-DSA-87 precompile
fork is live under the name **HF EVM-ML-DSA** (the operator chose a name, not a number — "bunun adı da hf evm-ms-dsa
olsun"; "HF-9" stays the keyed-tree fork): param 23 `MLDSA_ACTIVE` = 7607927450973511004 (0x6994c9b548381d5c), voted in
block 306,182, in force from 306,911, nodus 0.26.22; roadmap built item `history.mldsa.*` dated 22 October 2026, a Scan
row and a Wiki item (the Wiki now says nine active forks). The facts (context "nodus.evm.attest.v1", 25,000 + 12 gas per
32-byte word, message at most 65,536 bytes, empty output when invalid) are from `nodus/docs/DEPLOY_RUNBOOK.md` §2.2 row
"HF EVM-ML-DSA"; the precompile address itself is not printed on the site. Planned items added (EN in `roadmap.html`,
TR keys in `app.js`, the same text in `wiki/content.mjs` and the Scan planned list in `build-portals.mjs`): HF-9 (one
keyed tree for the growing state plus the storage registry and segment list, rendezvous hashing, then the light storage
node — not voted, byte layout and height undecided), a native limit-order DEX (testnet first, tUSDT "Test USDT" created in
block 305,991, a faucet through the wallet site; the order rule needs a hard fork, not designed), and "Mainnet: a new
genesis; every hard fork on this page is active from mainnet genesis" — no date and no month (operator: "Yazma, yalnız
'ana ağ: yeni genesis' de"). No AMM and no stablecoin promise. Explorer: `/api/governance` names param 23 `MLDSA_ACTIVE`
(`explorer/src/exp_http.c`; param 17 was already named); the route test pins it with the value above 2^53 as a string. No
explorer version bump. Generated pages (`wiki/chain.html`, `wiki/search-index.json`, `scan/hardforks.html` and the re-stamped
Scan pages) rebuilt with `npm run build:portals`. Not changed here (outside this change's file list): `tokenomics.html` and
its `tok.plannedDelegateName` TR key still list HF-8 as planned.

2026-10-23, the roadmap made simple (operator: "biraz karisik ve cok fazla detayli bilgi var orda. bence daha sade
olmali. neler yaptik neler yapicaz road map ne mainnet ne (tarih yok) sonrasinda neler planliyoruz"; compute market kept:
"Kalsın"). `roadmap.html` now has four groups and five filters — All / Built / Now / Mainnet / After mainnet
(`data-roadmap-filter` values `all`, `built`, `active`, `mainnet`, `later`; the existing filter code in `app.js` needed no
change). 35 items became 25, each one or two sentences: the history before the testnet is merged into three items
(`history.start`, `history.network`, `history.chain`); every hard fork keeps its own item (rule of 2026-10-05), shortened to
what it does and its effective block; the wallet / Connect / names / vaults / Scan items are one item `history.wallet`;
"Now" = HF-9, DHT v2, the home storage node, the CPUNK airdrop; "Mainnet" = a new genesis with every hard fork active from
block 0, the testnet beside it, NO date, and the must list of `docs/plans/2026-10-23-mainnet-roadmap.md` /
`decisions/2026-10-23-mainnet-scope-over-date.md` in plain words; "After mainnet" = AMM, bandwidth, several devices, the
storage market, the compute market. Dropped as stale: "a node in separate components — not yet on the live nodes" (all
live nodes run the split units since 2026-10-09), "pruning switched on node by node", the per-item vote heights and
amounts (Scan's Hard forks page keeps them). Removed TR keys: every old `history.*` key that no item uses any more and
`roadmap.filter.planned` / `roadmap.state.planned`; new: `roadmap.filter.mainnet` / `.later`, `roadmap.state.mainnet` /
`.later`. Every `data-i18n` key on the page was checked to have a TR string. `wiki/content.mjs` and the Scan planned list
(`build-portals.mjs`) are unchanged. `npm run check` and `npm run build:portals` run; the EN and TR pages were rendered
headless (Chromium) and checked by eye.

2026-10-23: Reworked Turkish copy across the main site, all 12 Wiki guides and
Scan after feedback that it sounded literally translated. Sentences now follow
natural Turkish usage; recognizable technical names remain intact. Existing
roadmap edits are preserved, including the CPUNK airdrop after mainnet. Rebuilt
Wiki pages/search and Scan pages; added content-versioned main `app.js` references
so cached scripts do not delay the revised copy. Fixed existing narrow-screen
overflow from inline hashes in the developers guide without changing code blocks.
Syntax/build/package checks pass. Browser checks covered 36 pages in EN/TR at
five widths; the four initial layout failures were the inline-hash overflow,
and all 130 Wiki cases pass after its correction. Language/reload, Wiki search
and roadmap filter interactions pass. Parallel Scan checks exceeded the existing
preview upstream's rate limit (confirmed in Nginx logs); normal stats/hardforks
loads then completed without errors. Published after explicit operator approval
on 2026-10-23: 41 affected public files backed up and replaced. Fresh SSH readback
and public HTTPS checks matched all 41 package hashes. Live mobile/desktop,
TR/EN switching/reload and Turkish Wiki search/navigation checks passed without
request or JavaScript errors. Deployment/rollback details are in deploy/README.md.

**2026-11-10 — browser extension page and swap links.** Operator: "eklenti sayfasi", then
"şu web sitesini yaptıysan swap'ınkini ve işte extension'ınkini ikisinde deploy et. Buna sayfaya
linkler unutmaz. Ana sayfaya linkler unutma." Added `extension.html` (EN/TR), the Products menu
entries "Browser extension" and "Swap" (preview, `https://swap.nodusnetwork.io/`) on all 18 pages,
a footer link to the extension page, two home-page entries (04 / EXTENSION, 05 / SWAP) and an
eighth product card on `ecosystem.html`. `app.js` gained the Turkish entries (every `data-i18n` key
has one: 873 keys, 0 missing) and all pages now load `app.js?v=` with its current hash. Allowlist
and sitemap carry the new page and the two images. Before the change all 44 published files were
byte-identical with the live root. `npm run check` passed; headless Chromium over 18 pages × 5 widths ×
2 languages (180 runs): no overflow, no browser or request errors, menu and footer links present.

**2026-12-14 — node installer makes NTP mandatory.** Operator: "Tamam, senin önerilerine devam edelim."
(proposal: the installer installs and turns on the system time service itself and stops when the clock
does not synchronize). `install-node.sh` step 2b (`ensure_clock_sync`, real runs only, before the build):
already synchronized → nothing changed; a running time service → wait; an installed but stopped chrony /
ntpsec / ntp / openntpd → `systemctl enable --now` (systemd-timesyncd is not installed next to it); none →
`apt-get install systemd-timesyncd` when `timedatectl` reports `CanNTP` not `yes`, then
`timedatectl set-ntp true`; at most 120 s for `NTPSynchronized=yes`, otherwise the run stops with the
causes (UDP 123 blocked, container clock owned by the host) and "The build was not started". The old
step 8 warning is removed. The script hash in `wiki/content.mjs` (EN and TR) is updated to the new file;
the previous wiki hash (5425dd0f…) was already stale against the repository script (three later script
commits had not updated it). Checks: `bash -n`; `node --test test/install-node-clock.test.mjs` 8/8
(fake timedatectl / systemctl / apt-get, PATH isolated); `npm test` 19/19; `npm run build:portals`,
`npm run check`; the real function on three synchronized Debian machines returned "Clock: synchronized
(NTP)." without changing anything. Not published: the site deploy needs the operator's word.

**2026-12-25 — `install-node.sh`: a cut-off download, and ufw in another language.** Found while the light
storage node's script was checked; both scripts now do the same. (1) A run cut off while git wrote the source
files left files that every later run refused ("would be overwritten", or "edited by hand"): a mark in the source
folder's `.git` now tells such files from edits by hand, and the next run replaces them. (2) A git lock file (left
by a power cut, or of a run that is working) is named with the command that deletes it, instead of git's own
message; the script does not delete it. (3) `ufw status` is read in English (`LANGUAGE= LC_ALL=C`). Its SHA-256 in
`wiki/content.mjs` is updated (`aacbeb75ed3daab242cb7286a74c29a7bacd9139c61ae7652bcb956e88e332d3`).
Tests: (1) and (2) in `test_install_light`, run on the light script, whose lines for them are the same; (3) has no
test (no ufw on the test machine). Not published: the site deploy needs the operator's word.
Separately, the package builder it calls (`nodus/deploy/make-dist.sh`) refused every build since the push of
2026-12-25 07:19 UTC (a CMake help text); that fix works without a site deploy, as soon as it is on GitHub.

**2026-12-25 — one-command installer of the light storage node on Linux.** Operator: "Evet hazırla. 3. iş
dediğin şey tabii." (answer to the question whether to prepare the light storage node's Linux package and its
one-command install). `install-light.sh` is added to `public-files.mjs` (`/install-light.sh`, `text/plain`), as
`install-node.sh` is: `https://nodusnetwork.io/install-light.sh`. It builds only `nodus-light`, packages it with
`nodus/deploy/make-light-dist.sh` and installs it with the package's `nodus/deploy/install-light.sh`; the
decision `docs/plans/decisions/2026-10-14-node-install-script.md` applies as for the full node. No Wiki text or
hash refers to it yet. Not published: the site deploy needs the operator's word. Tests:
`ctest -R 'test_install_light|test_make_dist'` (nodus build); a real run on one Debian 12 computer is recorded
in `nodus/docs/STORAGE_NODE.md`, "Light storage node on Linux".

**2026-12-28 — the Turkish of the site, the Wiki and Scan rewritten.** Operator, 2026-12-25: "Türkçesi çok
kötü o sitenin" and "literal conversation dönüyor"; 2026-12-28: "Ben sana bu siteyi yap dedim. Türkçe'ye çevir
dedim." About 680 of the main site's 893 Turkish texts, 122 Wiki texts and 164 Scan and portal strings are written
again from their meaning; the English is unchanged. Words kept in English: node, witness, client, script
(`VOCABULARY.md`). One word per thing on every page: "akıllı sözleşme", "kurtarma kelimeleri", "delege etmek /
delege edenler", "teminat" (a bond), "depolama node’u", "ödül yedeği" (reward reserve), "mutabakat" (consensus),
"Token ekonomisi". Labels and table numbers that had no Turkish entry have one now (`label.*`, `tok.v*`).
Found on the way and corrected in both languages: Scan's hard fork page called HF-9 planned and did not name HF-10
and HF-11; all three are in force (parameters 24, 26 and 27 in `/api/governance`). Checks: keys, tags, links, code
samples and numbers compared by script; every page opened in both languages at 1440 and 390 pixels. Publishing it
also publishes the `install-node.sh` of 2026-12-25, because the Wiki prints that file's SHA-256. Not published:
the site deploy needs the operator's word.

**2026-12-29 — the last changes described, in English and Turkish.** Wiki "Contacts & groups": only the recipient can read
a contact request (0.1.185). Wiki "The Nodus network": the witnesses' own connection attempt to port 4004 (0.27.3), and a
new section on the storage node for home computers, marked "being prepared" (not published, no download). Roadmap: the new
DHT (23 December), state proofs (25 December), the home storage node ("now"). Corrected: the security texts spoke of UDP
discovery traffic; since the new DHT, UDP carries only the nodes' ping and pong (`nodus/src/server/nodus_server.c`,
`handle_udp_message`; `nodus/docs/DHT.md` section 1). Not published: the site deploy needs the operator's word.
Corrected as well: the storage node's bond. The site, the Wiki and Scan said 1,000,000 NODUS; the bond in force is 100,000 NODUS
since block 308573 (chain setting 21, voted in block 307845; `docs/plans/decisions/2026-10-22-storage-bond-100k.md`), read again
on 2026-12-29 from `/api/governance` and from a live node's `chain_config_history`. The programs read the bond from the chain and
were right.

**2026-12-29 — `install-node.sh` names the storage bond in force, and the Wiki prints its new checksum.** The script's
closing text said 1,000,000 NODUS; the bond is 100,000 NODUS. The script's SHA-256 in `wiki/content.mjs` (both languages) is
now `81c3d3c069aed44c298fe3664807b329af157250df46b1a173436ab72a3edab5`; the page and the search index are rebuilt.
`test/install-node-checksum.test.mjs` fails when the script changes and the printed value does not. The script and the Wiki
have to be uploaded together.

**2026-12-31 — one encryption method on every page, and a privacy policy for the product of today.** Operator: "Hem kodu
düzeltelim, hem web sitesini güncelleyelim. Doğru olduğu şekilde." (`docs/plans/decisions/2026-12-31-connect-mlkem-only.md`).
`docs.html` and the Wiki page "Privacy & security": contact requests, private messages, group messages and the contact
list use ML-KEM-1024 and AES-256-GCM, without a fallback; local data is what the browser version keeps (AES-256-GCM, only
for a saved wallet), not SQLCipher of the old app. `privacy.html` described the DNA Connect app for Android and desktop, which is no
longer distributed (files, permissions, debug log); it is written again for Nodus Connect, the web wallet and the websites, on
the basis of the extension's policy (`web-wallet/connect-site/privacy.html`). New in it: the web server's access log (nginx,
14 daily files) and Cloudflare. These texts are true only from the release without round-3 Kyber on: publish them together
with it. The site deploy needs the operator's word.
