# Colorpack Shield — changelog

Everything here is built for **shared hosting** (no server administrator rights, maybe no shell). Server-level
measures are always optional extras; the plugin and the web screens stand on their own.

## 0.17.4 (Joomla and WordPress)

- **Smoother back end**: what a signed-in Super User sends from a form is no longer inspected, so saving articles,
  templates, page builders and editor uploads is not blocked. Other back-end users are still checked, with noisy rules
  relaxed and no upload allow-list. Visitors, the address itself, dangerous files and the login protection are
  unchanged. Switch it off under "Do not get in the way of signed-in administrators".
- Skipped administrator components now require someone to be signed in.
- **Security fix**: behind a WAF or proxy that is not listed under "reverse proxy", the proxy's address could be on the
  trusted list, and then every visitor skipped all protection, including the administrator access key. Such a request
  now gets no trust, and the address is no longer added by itself. List your WAF address as a reverse proxy.
- **Fix**: the upload allow-list accepts entries typed as `.jpg`, `jpg png` or `jpg;png`; before, they refused every file.
- The Activity screen shows which file an upload block was about.

## 0.17.3 (Joomla and WordPress)

- **A new Dashboard**: the score and the things to act on at the top, a chart of the last 7 days of attacks with the
  kinds ranked, the latest attacks, and each section in its own look. The chart counts what is in the log: identical
  administrator login events are written at most once a minute, so the real number can be higher.
- The header of every screen shows the version and the site, with the language switch beside it.
- **Security fix (both)**: a request could name a field so that its log line read as another one, so the Activity
  screen showed the wrong field and its "Allow" button could open a check the attacker chose. Update, and review the
  exceptions you added with that button.
- **Security fix (WordPress)**: "cancel" and "start" could remove or replace a working second factor without a code.
- Protection rules are unchanged.

## 0.17.2 (Joomla and WordPress)

- **Three old, severe flaws are now refused for sites that have not updated**: YOOtheme Pro's image handler writing
  files (CVE-2026-102785, 5.0.0-5.0.52), Joomla's API listing the configuration with the database password
  (CVE-2023-23752, 4.0.0-4.2.7), and a registration that picks its own user group (CVE-2016-8869, 3.4.4-3.6.3). Update
  them all the same: this is a stopgap.

## 0.17.1 (Joomla and WordPress)

- **The file scan finds what the YOOtheme attack leaves behind**: the small "am I able to run code" files (`mx_....php`
  and the like), the web shell's reply markers, the file names its kit generates, and a `.user.ini` that loads a hidden
  file before every page. **If the scan reports any of these, the site has been broken into**: updating is not enough.
- **Virtual patch for YOOtheme Pro (CVE-2026-154967).** A critical flaw lets anyone run code on sites with YOOtheme Pro
  4.5.0-4.5.37 or 5.0.0-5.0.59. Shield now refuses the builder's preview data on the front end unless it comes from an
  administrator (an address that logged in to the administrator recently, a trusted address), and refuses
  preview data that asks to call a PHP function even from them. If a preview is refused after your address changed, log in
  to the administrator again. **Still update YOOtheme Pro (5.0.60 or 4.5.38)**: this does not clean a site that was
  already broken into.

## 0.17.0 (Joomla)

- **WordPress bots are refused before PHP starts.** Requests for `wp-login.php`, `wp-admin`, `wp-includes`,
  `xmlrpc.php` and the like now get a 403 from the web server itself. On shared hosting, open the Server screen and apply
  or update the `.htaccess` block with **Block WordPress bots** ticked — updating Shield alone does not change your
  `.htaccess`. On a server you administer, the same screen gives an nginx block to paste. There are no exceptions: do not
  use it on a site that has a WordPress installed inside it, or one moved from WordPress that still serves
  files or redirects under `wp-content`. A request refused here never reaches Shield, so it is not banned by the
  targeted-attack ban and does not appear in Activity.
- **Slow sites can apply the `.htaccess` block.** Shield now waits up to 30 seconds (was 6) for the site to answer,
  finishes the check even if the browser gives up, says when the site simply did not answer, and shows these messages in
  your chosen language.
- **Updating the `.htaccess` block now starts from your current choices** (HSTS, SameSite, code folders and their
  exceptions) instead of switching them back to the defaults.

## 0.16.2 (Joomla and WordPress)

- **The file scan is gentler on the server.** It now rests between steps about as long as the last step took (between
  0.75 and 10 seconds) instead of asking again at once, so a full scan takes longer but leaves room for visitors. After a
  server error it waits 5, 15, 30, 60 and then 120 seconds before trying again, instead of giving up after a few quick
  retries. On Joomla a scan step also releases the session, so your other admin pages do not wait for it.

## 0.16.1 (Joomla and WordPress)

- **Fewer false alarms in pictures.** The check for PHP hidden in an image or PDF reported ordinary photos whose
  compressed data happened to spell a short tag such as `<?` followed by one letter. A short tag now has to be followed by
  something that is really code. It also catches shapes it missed before (`<?php` followed by a comment or `@`,
  `<?=$_GET[...]`).

## 0.16.0 (Joomla and WordPress)

- **Settings live in one place.** The plugin's own Joomla Plugin Manager edit screen used to duplicate every
  Colorpack Shield setting already shown, more fully, on the component's own Settings page (Components > Colorpack
  Shield > Settings) - two editors for the one stored value. The plugin's screen now shows only a note pointing at
  the component page, which is where all settings are edited from now on; nothing about where settings are stored
  changed.
- **Two more address checks no longer depend on which PHP build is running.** `IpBlocker`'s "block this address"
  button and `ProxyProbe`'s spoofing self-test both decided whether an address was public with
  `FILTER_FLAG_NO_RES_RANGE`, whose table of IANA documentation-only ranges (RFC 5737 `192.0.2.0/24` /
  `198.51.100.0/24` / `203.0.113.0/24`, RFC 3849 `2001:db8::/32`) differs between PHP builds - on some, a real address
  in one of those ranges could be wrongly refused as not public, or a correctly-appending proxy could be wrongly
  flagged as spoofable. Both now decide those specific ranges explicitly, the same way on every PHP version.
- **The upload size cap default is now 50 MB, not 10 MB.** 10 MB was tight for today's legitimate extension/template
  packages - page builders and admin templates can pass that. The cap still exists to catch absurdly oversized
  uploads; the "Max upload size (bytes)" setting itself (Advanced tab) is still fully adjustable, so sites that want
  the old 10 MB limit, or no limit, can still set that.
- **File scan shows that it is working.** An animated bar and elapsed time, counters for files and PHP files, the
  folder being walked, and the newest findings as they are found. From the second scan on it also estimates percent and
  time left. It says when the host is slow to answer. The screen now updates about every 1.5 seconds (was up to 6).
  A scan whose step failed now continues where it stopped instead of starting over.
- **Signed rule updates.** Extra detection rules can arrive between releases. Only a rule pack with a valid Colorpack
  signature is accepted; a new rule logs before it blocks. On by default (**Signed rule updates** setting); packs are
  delivered by the Shield Fleet add-on 1.1.0 or newer.
- **Scanner catches more.** Signatures for search-engine cloakers, web shells that split their URL to hide it, loaders
  that run a file from inside a zip, password gates read from a cookie or form field, encoded URLs, an `.htaccess` that
  only lets the attacker's PHP files run, and the `lock360.php` name.

## 0.15.1 (Joomla and WordPress)

- **HTML with a comment is no longer refused.** The SQL shield took the opening of an HTML comment (`<!-- note -->`)
  for an SQL comment (`-- `), so saving an article that contained any HTML comment was blocked (rule `sql_comment`).
  For that one rule, the delimiters of a complete HTML comment are now set aside; the text inside is still checked,
  an unclosed `<!--` or a bare `-- ` still counts, C-style `/* */` comments still count, and every other rule
  (`UNION SELECT`, stacked queries, ...) sees the whole value as before.

## 0.15.0 (Joomla)

Includes everything of 0.14.1, which was never published on its own.

- **The admin screens now use Joomla's own look (Atum).** Every screen is built from Joomla/Bootstrap 5 markup - cards,
  tables, `btn`, `alert`, `badge`, `form-control`, `nav-tabs` - so it follows the template's colours, fonts, dark mode and
  right-to-left layout, and looks like the rest of the Joomla administrator. The component no longer loads its own
  font or colour theme; its stylesheet shrank to a small supplement for what Bootstrap has no class for (score ring, bar
  chart, the settings tab strip, the code dialog). Page title comes from Joomla's toolbar; the duplicated brand header is gone.
- **Activity screen, one readable row per event.** Each row now reads left to right: a **Block / Unblock** button, a
  **level** (Serious / Medium / Low / Note), the time, the address with its country, the page, and a **plain sentence**
  about what happened (the rule's own explanation, not a rule id). The technical part - type, rule id, field, sample,
  reference code and the "allow this field" / "watch this field" buttons - is folded behind a **Details** button.
- **Block / Unblock an address.** The button bans the address from the whole site for 7 days on the same store the automatic
  attacker bans use, and it is honoured whatever the scanner-probe mode is set to. It refuses your own address, anything on
  the trusted list, and private/reserved addresses; it is hidden when addresses are masked and for people who may not change
  settings. Unblock lifts any ban on the address, manual or automatic.

## 0.14.1 (Joomla)

- **Page-builder articles save again (Joomla).** A YOOtheme Pro layout (one JSON document in an HTML comment at the
  start of the article text) holds CSS and a JSON-LD `<script>` block, which looked like a SQL comment and a script
  tag. For a signed-in editor with **Trusted editors** turned on, a field that really is such a layout (starts with
  the comment marker, ends with `-->`, the JSON parses) is checked with its JSON-LD data blocks (body parses as JSON)
  left out. Every other rule still scans the whole field, and every other field is checked as before.

## 0.14.0

The firewall now learns what is normal for a site, safely. Both editions (Joomla and WordPress).

- **Every block and detection records its context:** how far the sender was trusted (`trust=0/1/2`) and, if signed in,
  who (`uid`). A hit that a trusted editor was allowed to make is no longer silent: it is logged as a detection with
  the note `tolerated`.
- **Watch a field for a week.** On a blocked row whose rule is a low or medium one (SQL-style comment, stylesheet
  `@import`, iframe and similar), the new **Watch for 7 days** button only observes that field: those rules are logged
  with the note `watch` instead of blocking, and every real attack pattern (script tags, event handlers, `javascript:`
  links, `UNION SELECT`, path traversal, stream wrappers, remote includes) still blocks on that field. The watch ends
  by itself; an expired line does nothing and is cleaned up the next time the list is written. It never starts on its
  own and nothing is learned automatically: a person presses the button.
- **Turn what you saw into a permanent Allow** with the usual button on a watched row; it replaces the watch.
- The exceptions list accepts an optional sixth column, `|watch:<unix time>`. Older versions ignore such a line and keep
  checking the field, so a mixed set of sites stays safe.

## 0.13.4

The block screens now teach instead of only refusing. Both editions (Joomla and WordPress).

- **The blocked page gives one safe hint:** saving text you copied from another website or Facebook? Paste it as plain
  text (Ctrl+Shift+V) and try again, in Thai and English. It still names no product, rule or field.
- **Activity explains what to do** under each blocked form field (POST): ask the person to paste as plain text, or press
  Allow this field if the content is fine and keeps being blocked.
- **Trusted editors (off by default, per site; Joomla and WordPress).** A signed-in administrator or manager (WordPress: a user who can edit others' posts) may save pasted text
  that only *looks* risky, graded by how dangerous the rule is. Low: SQL-style comments and a stylesheet `@import`.
  Medium (needs the secret entry address, enforced two-step sign-in with the user having it set up, and a visitor
  country from your list, default TH): iframes and similar tags. Real attack patterns (script tags, event handlers,
  `javascript:` links, `UNION SELECT`, path traversal, stream wrappers, remote includes) are never tolerated for
  anyone. Only form fields are affected, nothing is switched off, and if anything cannot be checked the normal
  checks apply.

## 0.13.3

A blocked request is no longer a dead end. Both editions (Joomla and WordPress).

- **A blocked page now shows a short reference code** (for example `8F3A2C1D`) instead of the bare word "Forbidden",
  in Thai and English. It says nothing about the product, the rule or the field, so a scanner learns nothing new
  (a script still gets a plain 403, and "Block silent" still shows nothing). The same code is in the response header
  `X-Block-Ref` and is written to the log row.
- **Search that code in Activity** and you see exactly the row that blocked it: the rule, the field and the page.
- **Allow one field, not a whole rule and not an IP address.** On a blocked row in Activity, the new
  **Allow this field** button lets that rule group skip only that one field on that one page. Every other check still
  runs, and a different rule group still checks the same field. Nothing depends on the visitor's address, so it works for
  administrators whose address changes. The exceptions are listed in Settings → Advanced → Allowed fields and can be
  removed there. The button takes only the reference code and rebuilds the exception from the log on the server.
  Headers, URL paths, uploads, address bans and rate limits are not affected: they keep their own settings.
- Tests that pinned the old "exactly Forbidden" answer now pin the new one (reference code, no product name).
- **Fewer false blocks from pasted text.** The remote-script rule (RFI) now looks only at a value that *starts* with the
  URL, which is the only form a remote include can take. A `.php` link inside longer text, such as an article pasted
  from a social network into the editor, is no longer blocked. A bare `http://host/shell.php` value is still blocked.

## 0.13.2

- **WordPress security fix: the sign-in two-step check can no longer be skipped.** A login that sent a `cps_mfa_token`
  field without a code was waved through without asking for the authentication code. The challenge is now skipped
  only for the real second-step request, which carries both the token and the code.
- Joomla: no code change; the version number moves with the WordPress edition.

## 0.13.1

- **WordPress: new versions now show up on the Plugins screen.** The plugin checks this project's public releases
  on GitHub (one anonymous request, at most twice a day, no site address or credentials sent) and WordPress offers
  "There is a new version" with the usual Update now button. Only a stable release that carries the
  `colorpack-shield-for-wordpress-<version>.zip` file from this project is accepted. Turn the check off with
  `add_filter('colorpack_shield_update_check', '__return_false');`. WordPress.org is not asked about this plugin.
- Joomla: no code change; the version number moves with the WordPress edition.

## 0.13.0

This release separates the public plugin from the part that only makes sense with Colorpack's own Site Manager.
The WordPress edition is now released the same way as the Joomla one.

- **Colorpack Shield is self-contained.** It no longer contains any code, setting or wording for a central
  manager. What used to be built in (reporting lock-outs and banned attackers, the daily health result, and
  refusing an attacker list shared across sites) moved to a separate company-only add-on, **Colorpack Shield
  Fleet**, which is not part of this release. Sites that only run Colorpack Shield behave exactly as before.
- **WordPress: public events for add-ons.** The plugin announces what happened with the WordPress actions
  `colorpack_shield_lockout` and `colorpack_shield_ban`, and lets an add-on switch on the ban store with the
  filter `colorpack_shield_use_ban_store`. Nothing is sent anywhere from this plugin.
- **WordPress: the firewall is on by default** for sites that never saved their settings. Sites that saved their
  settings keep what they chose. The four newer injection shields below only record by default.
- **WordPress: new shields.** Command injection, server-side request forgery, XML external entities and template
  injection. They start in "record only" mode (Settings > Shields) so you can read the Activity log for a week
  before switching to "block". They do not run inside wp-admin, where editors paste code samples (XML external
  entities excepted).
- **WordPress: scanner tools in the User-Agent are refused** (sqlmap, nikto, nuclei, wpscan and similar), with an
  off / record only / block switch and a list of extra words. Addresses on the never-block list are not filtered.
- **WordPress: HTTP security headers** tab: nosniff, frame options, referrer policy, permissions policy, HSTS
  (HTTPS only, opt-in) and an optional Content-Security-Policy, which starts as report-only.
- **WordPress: a leftover scheduled job** from earlier versions ("colorpack_shield_sync") is removed.
- WordPress tests: 543 (injection shields, User-Agent filter, public events, ban store and settings).

## 0.12.3

- **Upload scan no longer blocks real images and zips by mistake.** The check looked for the 2-3 byte
  markers `<%` and `#!/` in the first 8 KiB of every upload. Those byte pairs turn up by chance inside
  compressed data, so a genuine 1920x1080 PNG (and the .zip of an extension being installed) was answered
  with "Forbidden". In binary data (a NUL byte in the head) the two short markers now only count as a
  shebang on the very first bytes; text files are checked exactly as before, and `<?php`, `<?=` and
  `<script` are still looked for in every file, including images. Joomla and WordPress editions.

## 0.12.2

- **Clearer wording** for the lock-out safety item on the Dashboard (Joomla, WordPress and the Site Manager
  report): it now says what to set up — your address on the never-block list and a secret password that
  switches protection off temporarily.
- **"Test now" for the real visitor IP** follows redirects and, when it cannot get a report back, shows why
  (for example `HTTP 403`), instead of only telling you to use the command line.
- **Thai translation of the Joomla screens reviewed** (new wording across the component).

## 0.12.1

- **AI analysis has one home: Tools > Analyse with AI** (Joomla and WordPress). The two buttons that ask the
  advisor (recent activity, last file scan) moved there from the Activity and Files screens, next to the kept
  answers and the clear button.
- **WordPress screens in Thai.** Dashboard, Activity, Files, MFA, the login code screen and the e-mails follow the
  Thai / English buttons too (`languages/th-wp.php`); a test fails when a new English string has no Thai text.
- **Spacing**: one spacing scale for cards, fields, tables, the kept AI answers and phone widths, identical in
  both editions; WordPress cards are spaced like Joomla's.
- Release files are named `colorpack-shield-for-joomla-X.zip` and `colorpack-shield-for-wordpress-X.zip`.
- Dashboard "Fix it" for admin login protection now opens the right field on WordPress.

## 0.12.0

- **WordPress settings now match Joomla.** The WordPress Settings screen has the same 12 tabs and the same fields as the
  Joomla plugin form (coverage, safety, client address, the four payload shields, headers, URL paths, admin login
  protection, country rule, request rate, advanced, Site Manager, AI advisor), the same Basic / Advanced switch, the same
  private-door link box and the same "your own address would be locked out" check before saving. Thai and English
  buttons in the header, same texts as the Joomla edition (`languages/th-TH.ini`, `en-GB.ini`). The WordPress firewall now
  reads every one of those settings: per-shield switches, path modes and probe handling (log / block / ban), header
  mode, country rule, request-rate limit, upload scan, body scan, wp-admin screen allowlist, trusted addresses and
  proxies, kill-switch file, silent block.
- **Request rate limit works without APCu (Joomla and WordPress).** When the server has no APCu the counter is kept in
  small files in the cache folder instead of silently doing nothing. Only when neither is possible is the limit skipped,
  and the health check says so.
- **Country next to every IP address (Joomla Activity and Login screens, WordPress Activity).** Cloudflare's own header
  is used when the request carried it; otherwise up to 12 public addresses per page are looked up at ipwho.is (never
  for masked addresses). New switch "Show the country next to an IP address" turns the lookup off.
- **Tools > Analyse with AI (Joomla and WordPress).** Every kept AI analysis can be read again on its own tab, and a
  button clears them all. WordPress gets a Tools screen (versions, emergency switch, AI tab).
- WordPress Settings, Tools and language buttons also carry the Joomla design (logo, tabs).

## 0.11.0

- **Colorpack Shield for WordPress 0.11.0** (`wordpress/colorpack-shield/`, version numbers now match the Joomla
  package). The full WordPress edition: Colorpack-styled admin screens (Dashboard with health score, Settings,
  Activity with filters and AI advisor, Files scan with quarantine and restore, MFA), request firewall, admin login
  protection with lock-out, new-administrator alerts and a scheduled file scan, built on the same engine sources as
  the Joomla package (namespace `Colorpack\WP\ColorpackShield`).
  New in this release: **Colorpack Site Manager reporting** (lock-out events, banned-attacker reports and a daily
  health result, signed with the Colorpack Agent's own secret - nothing is sent when the Agent is not installed),
  the **fleet ban list** (addresses that attacked two or more of your sites are refused for 24 hours while the
  firewall is on), and the **country of an IP address** next to every address in the Activity screen - read from
  Cloudflare's own header when the site is behind Cloudflare, otherwise looked up (public addresses only, cached
  30 days, can be switched off in Settings).

- **Fleet attacker feed (Joomla, with Colorpack Site Manager).** When "Send to Colorpack Site
  Manager" is on, an address banned by the targeted-attack ban (old-CVE paths, other CMSs' files,
  web-shell names - never an ordinary visitor's wrong login) is reported to the Site Manager, once
  per address per day. The Site Manager's reply to each sync carries the addresses that **two or
  more different sites** reported in the last 7 days, and the task bans them for the site's own
  ban duration (reason `fleet`) - but only while the path probe mode is "ban". Private/reserved
  addresses are dropped on both ends; trusted addresses are never blocked.
  Privacy: the only addresses ever sent are banned attackers, never a username, login address or
  visitor; see `docs/shield-integration.md` in the Site Manager.

## 0.10.8

- Redesigned the **File scan** and **Activity** admin screens for visual hierarchy and
  scannability, without touching any scanning/logging logic:
  - The filter forms on both screens now open with a visible "Filter the log" / "Filter" heading
    and a quieter, ground-tinted card style, so they read as a tool strip above the content
    rather than a second block of equal weight to the results. Fields are reordered: the filters
    most people actually use (area/period/type on Activity, severity/search on File scan) come
    first; free-text power-user fields (path/rule search) come last.
  - The "mask IP addresses" checkbox moved out of the filter-criteria grid and next to the
    Export CSV button, since it is a display/export option, not a filter.
  - The AI advisor's "Analyse with AI" button and its latest answer, previously two separate
    stacked cards (and, on File scan, a card that only ever showed the button), now share one
    "AI advisor" card with a clear heading - one fewer card to scroll past, and the button sits
    next to the answer it produces.
  - On File scan, the bulk "delete selected" / "mark selected as safe" / "act on every filtered
    finding" controls moved from below the findings table to a persistent bar directly under the
    Findings heading and toolbar, so acting on ticked rows no longer requires scrolling past a
    long table first. The severity tabs and the path/text search now sit together in one toolbar
    row instead of two stacked blocks.
  - Pagination on both screens' tables moved off a reused sticky-bottom-bar class (previously
    forced into a different layout with an inline `style="position:static"` override) onto its
    own small, centered `.cps-pager` style.
  - New CSS utility classes only (`cps-card-head`, `cps-card-quiet`, `cps-pager`,
    `cps-scan-toolbar`, `cps-bulkbar`); no existing class, id, `data-*` hook, or JS behaviour was
    renamed or removed, so `cps.js`'s existing wiring (scan progress, the code-editor dialog,
    bulk selection, restore/drop) needed no changes. One new bilingual string,
    `COM_COLORPACK_SHIELD_AI_CARD_TITLE` ("AI advisor" / "ที่ปรึกษา AI"), for the merged AI card's
    heading.
  - Wrote `PRODUCT.md` and `DESIGN.md` at the project root (register: product; personality:
    plain-spoken, calm, no-nonsense; explicit anti-references: gamified consumer-antivirus
    dashboards and dense SOC consoles) documenting the existing `cps.css` design system, so future
    screens stay consistent with this one.
  - Verified against a real local Joomla install (`cps-test-rig`): both screens with live WAF
    activity data, the quiet filter card, the merged AI-advisor card, and mobile-width (375px)
    reflow all checked by hand; `php -l` clean on both templates; no duplicate ids introduced.

## 0.10.7

- Tightened `SignatureRules::PHP_IN_IMAGE`: the old pattern flagged any bare `<?` byte sequence
  inside an image/document as a "high severity" hidden-PHP backdoor. Found while porting the
  scanner to the WordPress edition and running a real scan against a real site: compressed binary
  image data (PNG/WEBP) hits a bare `<?` by pure coincidence often enough to make the rule
  practically useless - 14 of a stock WordPress install's own core/plugin/theme images false-
  positived. The same weakness applies here (same regex). Now also requires a variable sigil or an
  identifier-then-"(" shortly after the tag, so real hidden PHP still matches (plain `<?php`, the
  short-tag `<? $a=...`, a backdoor appended after 20KB of image data - all still caught) while
  random binary bytes no longer do.

## 0.10.6

- Fixed a mistake in 0.10.5: the AI advisor's single-language reply read Joomla's own interface
  language (`Factory::getApplication()->getLanguage()->getTag()`) instead of this plugin's own
  language-switcher cookie (`Locale::tag()`, set by the th-TH/English buttons in `nav.php`) -
  which can legitimately differ from the administrator's Joomla interface language by design
  (that's the whole point of the plugin having its own switcher). `ActivityModel::analyzeWithAi()`
  and `ScanModel`'s AI handler now read `Locale::tag()`.

## 0.10.5

- The AI advisor answered twice on every call (a Thai section, then the same content again in
  English) - too verbose for a result most admins only read in one language. It now answers once,
  in the admin's own current interface language (`Factory::getApplication()->getLanguage()->getTag()`
  - the language-switcher's setting, not the site's front-end default), falling back to English
  for any language this isn't taught to ask for yet. `PromptBuilder::forWafActivity()`/
  `forScanFindings()` take a new `string $lang = 'en'` parameter.

## 0.10.4

- The AI advisor's result box showed Gemini's reply as raw text: literal `###`, `**bold**`, and
  `- bullet` markers instead of real headings/bold/lists, inside a `<p style="white-space:pre-wrap">`
  that didn't constrain width, so long unbroken lines pushed the whole admin screen into
  horizontal scroll. Added `SimpleMarkdown` (`com_colorpack_shield/admin/src/Core/`): escapes the
  reply first (it's free text from an external API, never trusted as HTML), then renders a narrow,
  fixed set of patterns back to markup - headings, bold/italic/inline code, bullet/numbered lists,
  fenced code blocks, horizontal rules, paragraphs. Wired into both the Activity screen's and the
  Scanner screen's "latest AI analysis" panel, with matching CSS (`.cps-ai-answer`) that wraps long
  tokens and caps line length for readability.
- The Gemini prompts (`PromptBuilder::PREAMBLE_WAF` / `PREAMBLE_SCAN`) now ask for the reply twice
  - a Thai section first, then the same content in English - instead of English only.

## 0.10.3

- Changed the default Gemini model from `gemini-2.5-flash` to `gemini-3.5-flash-lite`.
  `gemini-2.5-flash`'s Free Tier quota turned out to be as low as 20 requests/day on a newly
  created API key/project - easy to exhaust from normal admin use (let alone testing), after
  which every call returns HTTP 429 and `Client::ask()` fails exactly the same way it fails for
  any other non-2xx reply: a generic "The call to Gemini failed - try again later" with no
  detail, because the client is deliberately fail-open and never surfaces transport-level error
  detail to the end user. `gemini-3.5-flash-lite` is a separate, currently-uncapped free model on
  the same key and was confirmed working end to end (`PromptBuilder` → `Client::ask()` → a real
  Gemini reply) against a key whose `gemini-2.5-flash` quota was already exhausted. This only
  changes the *default* - an admin who already saved a custom model keeps whatever they set and
  needs to update the Model field themselves if they want to switch.
- This is a one-time pick based on what currently has free quota; Google's free-tier model
  lineup and limits change over time, so a future round may need to revisit the default again.

## 0.10.2

- Fixed the real cause of "The call to Gemini failed - try again later" showing up even with a
  working API key and a reachable network: `PromptBuilder::clean()` truncated every sample/path
  field with a plain, byte-counted `substr()`. A real attack sample can contain raw bytes that
  are not valid UTF-8 (url-decoded binary, overlong sequences meant to evade filters), and even
  an otherwise-clean sample could have a multibyte character land right on that 300-byte cut
  point, slicing it in half. Either way, `Client::ask()`'s `json_encode()` call fails *silently*
  (returns `false`) the instant any invalid UTF-8 reaches it - which looks exactly like "the call
  failed", except no HTTP request was ever sent, so there was nothing to find in a transport-level
  log no matter how closely it was watched. Fixed `clean()` to repair invalid UTF-8 and truncate
  by character (`mb_substr`) instead of by byte; added `JSON_INVALID_UTF8_SUBSTITUTE` to
  `Client::ask()`'s own `json_encode()` call as a second line of defence. New regression test
  reproduces the exact truncated-multibyte and raw-invalid-byte cases.

## 0.10.1

- Fixed the Activity screen's "analyse with AI" button leaving a bogus "The security token did
  not match" message next to every real result, success or failure. `ActivityController::analyze()`
  rebuilt its redirect target from the whole GET query array, which still contained the
  `task=activity.analyze` the button's own form action URL carries (needed so `checkToken()` has
  a query context to resolve against). Left in, that redirect sent the browser's next, token-less
  GET navigation straight back into the same `analyze()` task, which correctly failed its token
  check and queued a second, spurious message - stacking on top of the real one every single
  time. Reproduced locally with a full login + POST replay against a disposable Joomla instance;
  fixed by stripping `option`/`task`/`view` out of the redirect query before rebuilding it.

## Update feed fix (no package version change)

- Fixed two bugs in `update.xml` that together hid every available update from every site since
  0.7.1 (when the update feed was first wired up):
  1. `<targetplatform version="6.0" />` was matched as a regex against the site's Joomla
     major.minor version, so it only ever matched a site running exactly Joomla 6.0.x and
     filtered the update out on Joomla 4.x, 5.x, or any 6.1+/6.2+ site, even though the plugin
     has always supported Joomla 4/5/6. Changed to `version="(4|5|6)\.[0-9]+"`.
  2. No `<client>` tag was present. Joomla's updater defaults an unset `<client>` to
     `client_id = 1` ("administrator"), but `pkg_colorpack_shield` is a `type="package"`
     extension with `client_id = 0` ("site") in `#__extensions`. The mismatch meant the parsed
     update could never be matched back to the installed extension record - Joomla stored it in
     `#__updates` with `extension_id = 0` and the Extensions: Update screen silently excludes
     those rows, so admins saw "no updates available" even though Joomla *had* successfully
     fetched and parsed the feed. Added `<client>site</client>` to match the package's real
     `client_id`.
  Both fields are only read from the live `update.xml` fetched from GitHub on every check, so
  fixing them needs no new package release - sites already on any version from 0.7.1 onward will
  see this fix the next time they check for updates. If Joomla still doesn't pick it up, the
  check itself is time-cached: reset it via System → Update Sites → select the row → Rebuild (or,
  on a site with phpMyAdmin access, `UPDATE #__update_sites SET last_check_timestamp = 0 WHERE
  name = 'Colorpack Shield Update Server'`) before checking again.

## 0.10.0

- **AI advisor: Google Gemini can now explain WAF activity and file-scan findings in plain
  language, and suggest new detection rules — entirely off by default, using an admin's own
  Gemini API key.** New `Gemini/` namespace: `Config`, `HttpTransport`/`CurlTransport` (same
  curl-first/stream-fallback house style as every other outbound call in this plugin),
  `PromptBuilder`, `Client`, `AnalysisHistory`.
- **Privacy by construction, not by filter**: `PromptBuilder` is an allowlist, not a blocklist -
  only the fields it explicitly reads (rule, shield, client, the matched sample text, a request
  path; for scan findings: path, matched rule ids, severity, size, mtime, hash) ever reach a
  prompt. A visitor's IP address, the request-parameter name/source that carried an attack, and
  raw file content are never read for this feature at all, so a future log field can never
  silently start leaking. Scan-finding analysis sends metadata only - file contents are never
  read or sent, by the admin's own explicit choice.
- **Two ways to ask**: an "analyse with AI" button on the Activity screen (recent WAF hits) and
  the File scan screen (recent findings), plus an optional scheduled digest of the last day's WAF
  activity - its own separate toggle, throttled to a configurable interval (`AlertThrottle`) so a
  short Task Scheduler interval can never call a billable API more often than the admin asked
  for. Every analysis (on-demand or scheduled) is kept in a small local history, read back by
  each screen - nothing is pushed anywhere; a separate Colorpack Site Manager, if the admin runs
  one, is expected to come read it on its own.
- New Settings fieldset "AI (Gemini)": a master off-by-default switch, the API key (this
  project's first `type="password"` field - hidden from non-Super-Users and excluded from
  settings export/import, the same treatment as the existing access-key and kill-switch-token
  fields), the model name (defaults to a fast, inexpensive one), and the digest schedule.
- 23 new tests (`tests/gemini_tests.php`): config validation, a privacy sweep over realistic
  fixtures containing real-looking IPs/usernames/file content (asserting none of it reaches the
  built prompt), `Client` against a fake transport, and `AnalysisHistory`'s kind-filtered
  history. 1,900 assertions pass in all.

## 0.9.0

- **File scan: ten new backdoor/cloaking signatures, mined from a real incident** (a different Joomla site, asianpa.org, compromised 2026-10-30 - every pattern below was verified against the attacker's own files, not written speculatively):
  - Content: a superglobal name (`$_COOKIE`, …) spelled out in octal/hex escapes inside `${"..."}`; a decode routine built from repeated `'text' ^ $var` XOR operations; a function name assembled from two short string pieces and immediately called with a visitor's request; `eval`/`gzinflate` spelled out letter-by-letter with `chr()`; text built one character at a time by indexing into a string; `base64_decode` assembled from separate text pieces plus an arithmetic expression (`'base'.(128/2).'_de'.'code'`); and a known upload-probe string attack tooling leaves behind (`"jm"."te"."st"`).
  - `.htaccess`: a rewrite that redirects search-engine visitors (by user-agent/referer, or by Googlebot's own address range) to a different PHP file - a cloaking technique with no legitimate Joomla equivalent.
  - Filenames: a literal `?` character anywhere in a stored file name (a disguised-extension trick used on several of the attacker's own files, e.g. `photo.jpg?.php`); a file a host's own security tool already renamed to `.suspected` but never removed; and the PHP-extension check now accepts any `php` + digit suffix (`.php56`, …) instead of an enumerated list.
  - A hidden-PHP-in-an-image check that only matched `<?php`/`<?=` now also catches a bare `<?` (the `short_open_tag` form, deliberately used on one sample to dodge that exact check) - while still not mistaking an `<?xml` prolog for one.
  - Also widened: "PHP in images/" is now checked at any depth, not just the top level (a real sample was nested under `media/mailto/images/`).
  - Every pattern was re-checked against this project's own ~150 PHP source files for zero false positives, the same discipline as every previous signature batch.

## 0.8.0

- **New: optional integration with Colorpack Site Manager.** A fourth switch, off by default ("Send health reports and events to Colorpack Site Manager", under the plugin's new "Site Manager" tab), lets a site push its security score and a few account-protection events to a separate Colorpack Site Manager install, over the same signed channel the companion Agent plugin (`plg_system_colorpack`) already uses — no new credential to manage. Built from a frozen integration spec (`docs/shield-integration.md` in the Site Manager project), approved by its designer.
  - **Health (daily)**: the Dashboard's existing security score, mapped to pass / should-fix / must-fix, with a short Thai explanation for each item — the same score shown here, just forwarded.
  - **Events**: a `lockout` event every time an address gets locked out from repeated failed logins, and a `login_burst` event (higher severity) when 3 or more accounts lock out inside 10 minutes — both carry a count and a fixed, parameter-free Thai sentence only, by construction: there is no code path where a username, address, email, or password could reach either event.
  - Sends only from the scheduled task (never from a visitor or admin page load, so a slow or unreachable Site Manager can never slow the site itself), fails open on any problem (missing Agent config, network failure, a non-2xx reply) — nothing is ever logged or sent twice by design, and the feature does nothing at all, not even reading a file, unless the switch above is turned on.
  - This covers phases P3 (lockout), P4 (login burst) and P6 (health) of the spec. P5 (`password_breached`, `account_suspended`) are new security features in their own right, not wiring, and are planned for a later release.

## 0.7.2

- **Server rules: optional SameSite=Lax on cookies.** The `.htaccess` block's header section gained a fourth checkbox ("Also add SameSite=Lax to any cookie that does not already set one") — off by default. Found live: an OWASP ZAP scan flagged "Cookie without SameSite Attribute" on the live site. Only appends the attribute when a `Set-Cookie` response does not already carry one (checked by regex, right in Apache — Joomla's own session cookie or another extension's choice is left exactly as it is), and Lax was chosen over Strict so it never breaks a normal cross-site link or a payment gateway's return redirect. A generic Content-Security-Policy stays deliberately out of this block — fitting one to a specific theme's inline scripts without live-testing it would risk breaking the site, the one thing this feature promises never to do.

## 0.7.1

- **Joomla's own Extension Manager can now check for updates.** Added `<updateservers>` to the package manifest, pointing at `update.xml` in this (now public) repository, with the zip served from a GitHub Release. This needed the repository to go from private to public, since Joomla's updater fetches both with a plain, unauthenticated HTTP request — the trade-off: the plugin's source, including its WAF rules, is now publicly readable, in exchange for sites no longer needing a manual FTP/Extensions→Install round every release. A site must install this version (0.7.1) or later at least once, the normal way, before Joomla registers the update site and "Check for updates" starts finding anything.

## 0.7.0

- **File scan: five new backdoor signatures**, mined from the open-source PHP Malware Finder (PMF) YARA ruleset and converted to plain PCRE - `extract_request` (turning a visitor's request straight into variables), `callback_decode` (feeding a decoded value into an array function as the code to run), `unsafe_ini_tamper` (turning off `disable_functions`/`open_basedir` at runtime), `ld_preload` (a local-root privilege-escalation technique), `exploit_site_ref` (a known exploit-sharing/web-shell site mentioned in the file). Each was re-checked by hand against Joomla 6's own core plus its bundled extensions and YOOtheme (8,500+ real files) for false positives before being added; a few PMF rules that do not survive that check as plain PCRE (`${$var}`, read-only `ini_get()` checks) were deliberately left out.

## 0.6.0

- **New: "Scanner probes" can block and ban the address, not just the one request.** Settings → URL path → Scanner probes gained a fourth option, "Block and ban the address" (off by default): a request for an old-CVE path, another CMS's files (WordPress's `/wp-login.php`, `/xmlrpc.php`, plugin paths, …), or a well-known webshell/exploit name is never a visitor mistake — only attack tooling sends these. Once caught, every later request from that address is rejected outright for a configurable number of hours (default 24), not just the one that matched. Admin-tool probes (phpMyAdmin etc.) are deliberately excluded from banning — they exist to flag a coexistence problem with the host's own tools, not an attacker. Built on the same file-backed store as the admin login lock-out, so it needs no APCu (confirmed elsewhere in this project as sometimes missing on shared hosting). A fully trusted address (the operator's own `allow_ips`) is never banned, and bypasses even an existing one.
- **Activity: hover a rule name to see what it means.** "union_select", "scanner_probe" and every other rule id the WAF can report now carries a plain-language explanation on hover — found live: a rule name alone didn't say anything to someone not already familiar with these terms.
- **Severity badges (File scan) look sharper and never wrap mid-word**: bolder weight, a ringed dot, no border — found live: "ปานกลาง" (Medium) was breaking onto two lines inside its own badge at narrower widths, in both Thai and English.

## 0.5.1

- Fixed (found by live user-testing while running an OWASP ZAP scan): the Activity and Back-end login timelines showed every event's time in UTC with no label, which reads as flatly wrong to anyone not in that time zone (off by the local UTC offset). Times now render in the viewer's own device time zone via JavaScript — correct wherever the admin actually is, not wherever Joomla's Global Configuration happens to be set — and fall back to the site's configured time zone when JavaScript is off.
- Clarified: a "Request blocked" row in Activity means only that one request was rejected — the address itself is not banned and can reach the site again immediately. Found live: a person watching a ZAP scan saw dozens of "ถูกบล็อก" rows for their own address and, reasonably, read that as their IP being banned. The label now reads "Request blocked" (was "Blocked"), and every status badge carries an on-hover explanation of what it does and doesn't do.
- **File scan screen decluttered**: the "Last scan" card directly below the summary ring used to repeat the same date, file count and severity badges already shown in the ring card above it. That duplicate card is gone; only the details that weren't shown yet (files marked safe, files skipped, and the one alert that applies) still appear, and only when there's something to say.
- Activity and File-scan tables now highlight the row under the pointer and alternate a faint tint row to row, so a wide table with many columns is easier to track by eye.

## 0.5.0

- **Settings: "Show advanced settings" is now an obvious switch**, not a small button that could be mistaken for plain text — a real on/off track-and-knob, a chevron that turns, a shadow that lifts on hover, in a full-width banner.
- **Dashboard recommendations jump straight to the field they are about**: "Open settings" opens the right tab, reveals Advanced if needed, scrolls to the field and draws a thick, pulsing orange outline around it three times — not just a background tint — so it cannot be missed, instead of landing on the Settings screen and leaving the field to be found by hand.
- Fixed: the "Request rate limit" recommendation always pointed at the same on/off switch, even when that switch was already on — its "bad" status means the switch is on but the server has no APCu to count with, which nothing in Settings can fix. That recommendation no longer offers a dead-end "Open settings" button; the status text (ask the host to add the APCu extension) stands on its own.
- Fixed (found by live user-testing): `Settings::HtmlView` used `Form::getField($name)` with no group to validate the Dashboard's jump-to-field request; that call never matches a field inside a named `<fields>` group (every field here is), so the jump silently did nothing. Now walks the fieldsets the same way the template does.
- Fixed (found by live user-testing): on an already-installed site, Joomla reads a component's/plugin's language strings from the centralized `administrator/language/<tag>/` files, not from the extension's own `language/` folder — a handful of newly-added strings (the File scan filter/search placeholder, the bulk-by-filter buttons) showed as raw language keys until those centralized files were updated too. The Joomla installer package copies both locations correctly on its own; a plain FTP file-by-file update must copy language files to `administrator/language/<tag>/`, not (only) to the extension's own `language/` folder.

## 0.4.0

- **File scan** (new screen, scheduled task, e-mail): walks the site in short resumable steps and looks for PHP hidden in pictures, PHP in `images/`/`tmp/`, decode-and-run and request-driven code (a short list of backdoor patterns), well-known web-shell names, odd `.htaccess` files in upload folders. A real Joomla 6 tree (10,000 files) is scanned in about 4 s with no serious false positive. "Mark as safe" (by path and fingerprint), a **baseline** that lists new / changed / gone PHP files, and a dashboard item.
- **Optional `.htaccess` block** on Server rules: puts the path rules and browser security headers between two marker lines at the top of the site's `.htaccess`, checks the live site before and after and **puts the original back at once if any answer changes**; keeps `.htaccess.cps-backup`; says so when the host ignores `.htaccess`. Never uses directives that need server administrator rights.
- **Quick setup step 4: close the administrator door** (access key in one click) and a dashboard item for it; the key is checked while typed, minimum 10 characters, generated keys are 12 characters without look-alikes.
- **Language buttons** (ไทย / English) in the component header: use the component in Thai while the administrator is in English, or the other way round. A personal choice kept in a small cookie; works even when Thai is not installed in Joomla (the texts travel with the extension); also switches the plugin's settings labels.
- Settings are in **tabs**.
- **Proxy test from the browser** (no command line); the command stays as an option, with this site's values filled in.
- Every rescue works with FTP or a file manager (`colorpack_shield.disable`, `cache/colorpack_shield/gate.off`).
- **File scan: view, edit, delete.** Open a flagged file with the suspicious lines highlighted, edit it (PHP syntax is checked before saving), delete it (type the file name; several at once), and put back or drop the copies kept in quarantine. Only files the last scan reported can be touched; `configuration.php` and this package's own folders never can; every action is written to the log.
- **Redesigned screens:** Dashboard with a score ring, "do next" list, three report cards (activity, file scan, back-end) and a collapsible checklist; Activity with tiles (change against the week before) and a 14-day chart; File scan with a summary ring; new **Back-end login** report (door status, daily chart, two-step coverage, latest events).
- **Security audit fixes** (source review with the Cloudflare security-audit method, one pass): restoring a copy can no longer overwrite protected files; the kill-switch token is hidden from view-only users; the import preview shows whole values; an exception of just `/` is refused in the `.htaccess` block; the login speed limit now recognises `LOGIN`/`display.login` like Joomla does; very long values and floods of fields are inspected in pieces instead of being cut off; a JSON body sent with a form content type is decoded and inspected.
- **File scan findings: tabs, search and act-on-the-filter.** The findings table is now tabbed by severity (all / serious / medium / minor, each with a count) and paged (100 per page) instead of one long list. A path search box narrows the table live; "act on everything matching this filter" buttons delete or mark-safe every matching finding in one click — useful when the same file (e.g. a stray `.htaccess`) is dropped in many folders — without ticking rows one by one.
- Admin component icon: a Colorpack Shield logo now shows next to the component in the sidebar menu and Components list.
- Live-verified against a running Joomla 6 site with real HTTP traffic: all 7 of the audit fixes above, plus a classic SQLi/XSS/LFI/RFI attack sweep.

## 0.3.0

- Administrator **access key** (404 without the key cookie; redirect that removes the key from the address) and **administrator address list**, with lock-out safeguards, shell-free rescue, print-only server snippet.

## 0.2.0

- Admin component: Dashboard, Quick setup, Settings, Activity, Rules, Network & IP, Server rules, Tools (export/import).
- Administrator protection: login lock-out, speed limit, alerts (new Super User, new address, lock-outs), two-step login enforcement with grace period.
- Path and header shields; Cloudflare-aware real visitor address; scheduled refresh of the Cloudflare list.

## Known limits (audit, not fixed)

- Requests that reach a Cloudflare-proxied site through a Cloudflare Worker on another account share one egress address that cannot be told apart from other visitors; the address list, lock-out and speed limit then only observe. The access key (cookie, not address) is not affected. Needs a live Cloudflare test.

## Not yet verified (all versions)

Joomla 4.4 / 5.x, PHP 8.1, Cloudflare or a real proxy in front of a live site, nginx- and LiteSpeed-only hosts,
passkeys with the access key, the ColorPack font licence file (`OFL.txt` to be added to
`com_colorpack_shield/media/fonts/`), keyboard-only and screen-reader use.
