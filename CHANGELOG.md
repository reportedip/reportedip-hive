# Changelog

All changes to ReportedIP Hive are documented here.

## [3.0.18] - 2026-12-13

### Changed
- Code comments and tests use generic example names only.

## [3.0.17] - 2026-12-13

### Fixed
- Known vulnerabilities tile: the content no longer touches the edge of the card.
- The badges in the page header wrap on small screens instead of running out of the header.

## [3.0.16] - 2026-12-12

### Added
- Filter `reportedip_hive_scanner_install_url` for the target of the "Add the Malware Scanner" link in the page header.
- Dashboard tile with the number of known vulnerabilities per level, shown while the vulnerability alerts of the ReportedIP Malware Scanner are on. Hive only reads the counts the scanner offers and sends nothing itself. The tile says when the last check failed, is older than a day or never ran. Hive offers its Community Access Key to the scanner as a suggestion; the scanner uses it only after a click and the consent of the site owner.

### Fixed
- Links inside notices take the colour of the notice text. The "Adjusted" link in the green status line of the dashboard and the protection page had a contrast of 4.18:1, below the 4.5:1 that WCAG 2.2 AA asks for.
- The WAF baseline now also blocks scanners that probe the PHPUnit source folder (`/vendor/phpunit/phpunit/src/Util/PHP`) without naming the `eval-stdin.php` backdoor. Such single probes stayed below the 404 threshold and went unlogged.
- The logger no longer throws `Cannot unserialize singleton` when WordPress reads an option that holds a stored copy of it. A plugin that had saved a backtrace with Hive objects in an option made every later read of that option fail, which turned a failed login into a fatal error page.

## [3.0.15] - 2026-12-09

### Fixed
- A page that a person asks an assistant to open (Claude-User, ChatGPT-User, Perplexity-User, MistralAI-User) is no longer blocked as a fake bot when the fetch comes from outside the vendor's published ranges, for example from a local agent on the person's own computer or from a vendor address the feed does not list yet. Such a fetch now counts as an ordinary visitor: it earns no privileges, and IP blocks, the firewall and the rate limits still apply. A ruleset entry can mark further fetchers with `user_initiated`. Crawlers such as GPTBot or ClaudeBot from outside their ranges are still blocked.

## [3.0.14] - 2026-12-08

### Fixed
- The two-factor reminder no longer appears while two-factor authentication is switched off for the site. Its Set up now button led to a page that does not exist in that state ("The requested page does not exist"), and the announced mandatory setup after the fifth reminder never followed.

## [3.0.13] - 2026-12-08

### Added
- Next steps on the dashboard suggest the free ReportedIP Malware Scanner while it is not active, with a link to its details in the plugin installer. The page header links to the scanner as well.

### Changed
- The readme, the feature catalog and the form protection section list Bricks among the form plugins the Business plan protects.
- Next steps on the dashboard show an active form plugin without its protection first. The card limit of four had pushed these one-click steps out of sight behind general advice.
- The form script re-arms a Bricks popup that loads its content over AJAX, the same way it re-arms a Gravity Forms form rendered again.

## [3.0.12] - 2026-11-30

### Fixed
- A brute-force lockout in another plugin (seen with Advanced Access Manager) no longer shows up as "Successful Login" from the attacking address. Such a plugin hands WordPress an empty account, WordPress fires the sign-in hook for it, and Hive logged a success and reset the failed-login counter of the address. Hive now ignores a sign-in without a real account.
- In the admin, a link to the site's own host is no longer given a language prefix. On a site that runs on reportedip.com itself, the wp-admin links turned into /de/wp-admin/ and broke the menu.
- The admin pages meet the WCAG 2.2 AA contrast minimum in five more places of the shared design system: danger buttons (Block IP, Remove, Reset All Data) use the darker red with white text and an even darker red on hover, success notices a darker green text, section descriptions and the links in the page footer a darker grey, and the reportedip.com link in the footer text is underlined.
- The plugin pages pass an automated WCAG 2.2 AA check (axe): darker text for help texts, times in the activity list, empty charts, operations events, status pills, prices, the "Current plan" label of the plan cards and the greyed-out plan features of the quickstart; the severity labels low, medium, high and critical keep four distinct colours with enough contrast; the badge and button of a field that needs a higher plan are no longer faded with the field; the IP actions (copy, look up, open) and the select boxes of the tables offer a 24 pixel target; every select box of the tables and the import file field have an accessible name; scrolling code blocks can be reached with the keyboard.
- The tooltip of the Expert mode switch closes with Escape and stays closed until the pointer or the focus leaves it (WCAG 1.4.13).
- The ruleset sync no longer stops when the API endpoint option reads as empty. It fell back to an empty URL, while every other reader used the default endpoint; a stale `notoptions` entry in a persistent object cache (Redis) hid the stored option, the site kept the bundled baseline and blocked verified AI crawlers such as GPTBot. The sync now uses the default endpoint, and "Last Rule Sync" only moves when the service answered.
- An address above a sensor threshold that stays unblocked (spared infrastructure, auto-block off, report-only) fires one detection per counting window instead of one per request. One crawler wrote 818 threshold rows and 858 skipped reports in a week. Blocked addresses are unchanged, so an expired block still escalates on the next hit.

### New
- A Community Access Key that the ReportedIP Malware Scanner handed over is named as such on the Access Key tab, in the quickstart and on the offer card, with its last four characters and the plan reportedip.com confirmed for that key, which Hive applies in Community mode. The scanner leaves a marker with the SHA-256 fingerprint of the key (option `reportedip_hive_api_key_origin`); once the key in Hive changes, the origin is no longer shown.
- With a stored key in Local Shield, the plugin pages offer the Community Network in one card: what the mode does, exactly what it sends to reportedip.com and when (reports of blocked attacks, reputation lookups of every sign-in attempt and public form submission, whitelist feedback, the key, the site address and the Hive and WordPress versions with every request), what it never sends, the privacy policy of reportedip.com, a consent box and one button. Without the ticked box the mode stays Local Shield. The consent is kept with time, user and text version (option `reportedip_hive_community_consent`), and the plan of the key is checked right away, so the next page shows it. Hive never switches the mode by itself, also not for a key taken over from the scanner. Each user can hide the card.

## [3.0.11] - 2026-11-19

### Fixed
- Two-factor sign-in and the two-factor step of a password reset no longer end in a 403 on hosts whose firewall refuses a POST to wp-login.php with an unknown query string (seen with the ModSecurity rules at Infomaniak). The forms post to the bare login URL and send the step as a hidden field.

## [3.0.10] - 2026-11-18

### Fixed
- "Disable XML-RPC multicall" now does what it says. WordPress adds `system.multicall` back after the `xmlrpc_methods` filter, so removing it there never took effect. Hive now answers a multicall itself with the fault for an unknown method, logs it as "XML-RPC Multicall Refused" and counts it like a failed login, so the address is blocked and shared like any other brute force. Whitelisted addresses pass.
- Links shared over iMessage get their preview again. Apple fetches the preview from the sender's device and names facebookexternalhit in its user agent; the spoofed-crawler check refused it as a fake Meta crawler. The Apple preview now counts as an ordinary visitor.
- Extended Protection no longer takes a site down when it is switched on over WP-CLI on a host whose PHP-FPM pool runs in a chroot. The guard remembers the wp-content path the web server sees; a headless run that sees another path writes nothing and asks to switch it on in wp-admin.

### Changed
- The next step "Switch on Extended Protection" switches it on in one click instead of opening the server page. Hive checks the home page right after and again six minutes later and switches Extended Protection off again on a server error or when the server setting could not be written; both are logged.
- The dashboard figures are links: "Attacks blocked (30 days)" and "Blocked today" open the event log filtered to exactly these attacks and that period, "IPs currently blocked" opens the block list. The event type filter has a new choice "All attacks". Thanks to Marcus Krämer (HostPress) for the suggestion.
- An old log entry "Auto Block Attempted" no longer counts as an attack in the dashboard figures and charts.
- Failed logins record which door they came through (`login`, `xmlrpc`, `rest`, `woocommerce`), without user name or address details.
- A failed mail delivery logs the reason WordPress gave, with addresses masked.
- The log export in CSV carries three more columns at the end: ID, Site ID and whether the entry was shared.
- Less noise in the log: "Auto Block Attempted" is gone, its threshold details are part of "IP Blocked"; a successful application password login is logged once per hour and app; a site without a Community Access Key notes the skipped report queue once a day instead of every 15 minutes.

## [3.0.9] - 2026-11-17

### Changed
- The middle plan is called Pro in the tier badge, the plan labels and the readme; the Business description names the audit trail, account blocking and the higher mail and SMS quotas instead of features that do not ship.
- Links to reportedip.com in the admin open the page in the language of the admin (German, French or Spanish), English otherwise. API, download and legal addresses stay as they are.
- The plan descriptions and the readme say what each plan does in the words of the pricing page: 2FA codes by mail and SMS without a provider contract, the automatic lockdown during a coordinated attack with its figures, daily rule updates.
- The key test on the Community page lists only the features it knows; raw feature flags of the account are no longer printed.
- Extended Protection guard version 11: the guard loads modules from add-ons and passes their queue lines on. Sites rebuild the guard on their own after the update.

### New
- WP-CLI: `wp reportedip settings list`, `get <key>` and `set <key> <value>` read and write the settings with the same validation as the admin pages.
- Hooks for add-on guard modules: the filter `reportedip_hive_guard_modules`, the actions `reportedip_hive_guard_rebake` and `reportedip_hive_guard_queue_entry`, plus the helpers `WAF_Dropin_Manager::build_ip_list()` and `WAF_Dropin_Manager::guard_dir()`.
- The security log gets a line "Report Sent" for every report that reached the community, so the log shows what was shared and when.
- The actions `reportedip_hive_fake_bot_detected` (a fake bot was flagged) and `reportedip_hive_waf_would_block` (a report-only firewall hit).
- The filters `reportedip_hive_protection_enum_label` (labels of choice values on the Protection Settings page) and `reportedip_hive_mainwp_sync_data` (extra figures in the MainWP sync).

### Fixes
- The log export stopped at 1000 rows and ignored the filters of the table. It now downloads every row the filtered table shows (event type, severity, search, date range), as CSV or JSON.
- On a multisite network the guard directory is always the one of the main site, so a block set from a subsite lands in the files the guard reads.
- The Extended Protection guard file is written to a temporary file and then renamed into place, so a request that arrives during a rebuild never loads a half written guard.

## [3.0.8] - 2026-11-10

### Fixes

- Link buttons kept the blue link colour of the WordPress admin on hover and focus, so the white label of a primary button almost vanished on its indigo background.
- The 404 scanner counts each path once per visitor and time window. A broken URL that a page requests on every view (seen with a font folder without file name) added up to the threshold and blocked ordinary shoppers for minutes. Scanners still trip it because they probe many different paths, and honeypot paths still block on the first hit.

### Changed

- The page header names the open tab (for example Protection Settings, Forms), on the Protection Settings, Activity, Server & Maintenance and Community & Key pages. The dashboard header now says Dashboard.
- Every section of the Protection Settings says in plain words what it protects against, in the simple view as well.
- The header check explains each security header: what can happen without it and what it tells the browser. A short introduction explains why large sites often send few headers.
- The Community & Key tabs and the Data and Diagnostics tabs open with a short explanation.
- Next steps cards name the page and section their button opens.

## [3.0.7] - 2026-11-02

### Fixes

- The honeypot field of protected forms hides itself through its own style attribute. An optimizer that strips "unused" CSS (seen with WP Rocket) emptied the hiding rule, left the field visible under the form, and a visitor whose browser autofilled it was judged a bot.

### New

- Caching and optimization plugins get the form protection assets as exclusions on their own: WP Rocket, LiteSpeed Cache, Perfmatters, FlyingPress, Autoptimize, SiteGround Optimizer, Hummingbird, Jetpack Boost, W3 Total Cache, WP-Optimize, Breeze and Cloudflare Rocket Loader. Unused-CSS removal, delayed JavaScript, defer and combining leave them alone.
- The page caches are purged once after the update, so cached pages pick up the new field markup.

## [3.0.6] - 2026-10-30

### Security

- The firewall blocks requests for PHP files in the core updater's staging folders (`wp-content/upgrade/`, `wp-content/upgrade-temp-backup/`). Before WordPress 7.1.4 an unpacked core package there could be reached during an update and its installer run against a foreign database. The source is banned on the first hit and shared with the community.
- On Apache the decoy block in the root `.htaccess` now routes these requests to WordPress, so the firewall sees them even while an update runs. The nginx snippets on the Firewall page carry the matching `location ^~` lines.
- The rule is part of the bundled baseline, so sites without a rule feed connection are covered too.

## [3.0.5] - 2026-10-29

### New

- Security headers: a check on the Protection Settings page loads the home page like a visitor, once from the page cache and once past it, and shows per header whether it arrives, is missing on cached pages, arrives twice or with another value.
- The nginx and Apache configuration for the configured headers sits next to the settings, with copy buttons; nginx lines carry `always`, Apache lines are wrapped in `IfModule` and send HSTS over HTTPS only.
- With Extended protection on, the pre-WordPress firewall sends the security headers itself, so pages a caching plugin delivers through PHP carry them too.

### Changed

- Every security header explains what it protects against, the recommended value and what it can break, with an example; text fields show the example as placeholder.
- The sections of the Protection Settings tabs sit in their own framed blocks with a heading, so Firewall & Bots, Access Lockdown and Security Headers are clearly apart.
- Security Headers shows how the headers reach visitors on this site: web server configuration, Extended protection (with its state and a link to its switch) and whether a page cache was found.
- Notices keep their text in one column; loose text, links and lists in a notice no longer split into side-by-side columns anywhere in the plugin.
- Next steps on the dashboard suggest the advanced security headers where the plan includes them, and name cached pages without security headers with the fix the server allows.
- The Server & Maintenance page no longer claims that WordPress notices headers the web server sets; it cannot, and both arrive.

### Fixes

- The hourly scan hands a single coordinated attack to add-ons as a list, the same as several; before, add-ons received the bare row.

## [3.0.4] - 2026-10-22

### Fixes

- A next-step card disappears as soon as its setting is on; after Hide Login or the Community mode was switched on, the card stayed for up to five minutes.
- The "Join the community network" card now opens the tab with the key field.
- The scores no longer count a firewall in test mode, a bot check whose sensor is off, or two-factor roles while two-factor is switched off.
- The sign-in page reads "Secured by ReportedIP, a community initiative for a safer internet", the same line now closes the mails and the 2FA setup page.

### Changed

- The admin pages carry clearer names: Protection Settings (was Protection), Server & Maintenance (was Tools, now always in the menu) and Community & Key (was Community).
- The Community & Key page opens on the Access Key tab with the Community Access Key field first; the field is visible in Local Shield mode too.
- Protection Settings keeps label and switch close together on wide screens and shows a list of the sections of each tab with their state and a save button.
- Dashboard: each score shows its sensors or features directly below it; next steps and protection areas share one card, with at most four suggestions and a line on where they come from.

### New

- Next steps also suggest requiring two-factor sign-in, the firewall, security headers and the password policy when they are off.

## [3.0.3] - 2026-10-17

### Fixes

- A single warning mail now says "Warning: ... blocked" instead of "Security Alert".
- The "(+N)" count of held-back warning mails survives until the next mail; it expired together with the waiting time before.
- A new plan counts within the same request: after a key check the plan badge and every plan gate no longer show Free until the next page load.
- A key check whose answer carries no plan no longer counts as a downgrade to Free.
- The quickstart announces the plan whose recommendation it applied, so the Pro add-on no longer applies the same plan again later as an upgrade.

### New

- Blocked attacks arrive as one daily summary by default instead of one mail per threshold: count per kind, new blocks and the most active addresses. The setting "Blocked attacks" (Protection, Operations, Notifications) switches between the summary, a single mail per event and no mail. Sites that update move to the summary.
- Instant alerts with "Alert" in the subject when something got through: a new administrator or super admin, an administrator signing in from a new country or network, or a block that could not be written. With the Pro add-on also a plugin or theme installed, a plugin activated, a file edited in the editor and role capabilities changed. The setting "Instant alerts" switches them off.

## [3.0.2] - 2026-10-17

### Fixes

- Translations no longer recurse until the memory runs out when Loco Translate or another plugin loads its own catalog on `load_textdomain`; each side loaded its file again, and the site answered with an error 500.

## [3.0.1] - 2026-10-16

### Fixes

- **Plan upgrades apply the recommended settings without the add-on.**
  A site that runs the free plugin alone with a paid key now receives the
  recommendation of the new plan (for example the longer log retention) on
  a plan upgrade, for every setting nobody changed. The rule moved from the
  add-on into the free plugin; while the add-on runs, the add-on applies it,
  so nothing is written twice and a value you chose stays.
- **Breach check counted padding as a hit.** The breach service pads
  every answer with several hundred made-up entries with the count 0. A
  password whose hash suffix matched one of them could be refused although
  it was in no breach. Only entries with a count above 0 count now.
- **Password policy on shop and membership forms.** The length, character
  and breach rules now also apply when a customer changes the password
  under My Account in WooCommerce or registers with a chosen password, and
  on the Ultimate Member account and registration forms. A new account is
  judged by the role it gets (`customer` in WooCommerce), so with the
  default scope (privileged roles) customers stay out unless the policy
  covers all users.
- **"Apply the password policy to every role" did nothing.** The switch
  only counted while no role had to use two-factor, so next to the default
  administrator role it had no effect. Switched on, the policy now covers
  every user; switched off, it covers the roles that must use two-factor.
- **Honest score label.** The security score item that checks whether the
  password policy is on is called "Password policy" instead of "Password
  strength & breach check"; points and item key stay the same.
- **Update bridge of the GitHub release.** The bridge no longer records
  its result while the plan of a stored key is still unknown, and it
  retries a failed add-on install up to three times, an hour apart.
- **Network activation opens the quickstart.** On Multisite the plugin
  list stayed put after a network activation, and the quickstart, which
  exists only in the Network Admin, was reachable from System Status
  alone. A network activation now leads there, also when the Pro add-on
  installs the plugin. A sub-site administrator no longer spends the
  one-time redirect on a page he cannot open.
- **No dead link for sub-site administrators.** The site pages show the
  "Open Network Admin" button only to users who may open the Network
  Admin; everyone else got the 403 page of WordPress.
- **Overlapping firewall queue imports.** The import of the pre-WordPress
  hit queue now claims a file lock before it rotates the queue. Two runs
  starting in the same instant no longer print a rename warning or import
  the same hits twice.
- **Translatable source strings.** Two admin labels were German in the
  source and are English now ("Honeypot Tier (unlimited)", "ReportedIP Hive
  2FA data"). The time stamps on the dashboard activity list and the API
  queue are one translatable phrase ("%s ago") instead of a glued "ago".
  All seven bundled catalogs carry the new strings.
- **German admin stayed mostly English.** WordPress loaded an incomplete
  language pack from translate.wordpress.org instead of the bundled
  catalog. The bundled catalog is now loaded first, and a language pack
  only fills strings it lacks.
- **Empty values showed a lone comma** ("Oldest report: ,"). They read
  "None", the user name or stay empty now; a test keeps the pattern out.
- **Automatic settings of a plan change** no longer switch on the form
  protection of form plugins the site does not run (2.1.74 did the same),
  and they are logged with their origin instead of as an admin save. The
  activity log calls these saves "Settings Saved (this site)"; only MainWP
  and the cloud fleet count as remote. A boolean detail reads Yes or No
  instead of nothing ("Skip counted:").
- **Quickstart in Local Shield** no longer lists the community reputation
  as switched on. A checked key whose plan includes the add-on shows where
  to download it, and the mode cards work with the keyboard.
- **"Set up later" in the 2FA setup** leads an administrator to the Hive
  dashboard instead of the WordPress dashboard.
- **Wording and layout.** "Local Shield" everywhere, a Local Shield
  variant of the footer note, no vertical scroll bar in the step bar, no
  coloured side bars on the system status cards and the privacy notice,
  a hint that a low hardening score is normal right after setup.

- **A form plugin installed after the setup is protected.** The setup
  switches on the form protection of the form plugins it finds. A form
  plugin that appears later gets its switch on the next admin page when
  the plan covers it and the switch is still on its default; a switch
  someone turned off stays off. (2.1.74 switched every adapter on
  up front.)
- **The pre-WordPress guard is rewritten after an update** on the next
  admin page instead of up to an hour later.
- **No drift after the update from 2.1.74.** Two defaults changed in 3.0
  (SMS in the allowed 2FA methods, the HIBP check), so every site reported
  a new settings fingerprint without a changed value. The fingerprint
  compares against the 2.1.74 defaults of these two keys again.
- **Multisite wording.** The add-on hint, the add-on tab, the quickstart
  and the activity page speak of the network and the Network Admin on a
  network.

### Changed

- **Every link to reportedip.com carries its campaign tag** (`rc`), so
  reportedip.com can count clicks per source: `hive-plugin` inside the
  plugin, `hive-badge` on the frontend badges and banners, `hive-wporg` in
  readme.txt, `hive-github` in the repository documents. `utm_*`
  parameters are gone. API endpoints, feeds and legal pages carry no tag.
  News items and links changed through `reportedip_hive_external_url` are
  tagged when they are rendered. A test fails on any untagged link.
- **Add-on download link** goes to the add-on page of the account
  dashboard.
- **"Settings" link** next to "Deactivate" in the plugin list.
- **Plugin name** follows the directory listing: "ReportedIP Hive:
  Firewall, Brute Force Protection, 2FA and Anti-Spam".

## [3.0.0] - 2026-10-16

### Security

- **A security key is used once.** Two parallel submissions of one
  sign-in assertion can no longer both sign in, and two parallel
  completions of one key registration store one key.
- **Closing a notice writes only known ids.** The dismiss handler accepts
  the fixed notice ids the plugin reads and nothing else. The readiness
  notice is closed site-wide and only by an administrator.
- **The migration lock is taken atomically.** A request releases only the
  lock it took itself.

### Fixes

- **Update from ReportedIP Hive Light 1.3.9.** Light used the same slug,
  so a Light site receives this release as a normal update. Migration v24
  and the merged schema step keep its data working:
  - permanent whitelist entries, stored by Light with a zero date, stay
    permanent instead of counting as expired;
  - whitelisted ranges and IPv6 addresses get their type back, so they
    match again;
  - attempt counters kept per user name are merged into one row per
    address and type with the counts summed, and the unique key is added;
  - `attempts.window_start` accepts NULL, so new counters insert under a
    strict SQL mode;
  - the proxy headers True-Client-IP and X-Cluster-Client-IP, offered by
    Light, are accepted and stay selected after the next save;
  - Light's untouched hourly API limit of 100 becomes 0 (bound to the
    plan); a value set on purpose stays.
- **Networks that ran Light site by site keep every site's data.**
  Migration v25 copies the blocks, whitelist entries, attempt counters and
  pending reports each sub-site kept in its own tables into the network
  tables. A duplicate keeps the block or entry that lasts longer, counters
  are summed, reports keep their site. The copy runs in chunks and never
  twice; the per-site tables stay as a backup until an uninstall with data
  deletion. A Community Access Key stored on a sub-site is used when the
  network has none, and the option promotion reads every site, not only
  the first 100.
- **Duplicate attempt rows are merged, not dropped.** The v15 cleanup kept
  only the freshest row and lost the other counts.
- **Tools page outside the menu.** Without expert mode the page had no
  title, which left the browser tab empty and raised a PHP deprecation
  notice.
- **Language leftovers.** "Unbegrenzt" in the English source and the
  label "ReportedIP.de API key" are fixed.
- **Deleting a network site no longer logs a database error.** The
  cleanup read per-site options after WordPress had dropped the site's
  tables.

### Changed

- **Free plugin and Pro add-on.** ReportedIP Hive is now the free plugin
  from the WordPress plugin directory: firewall, login security, core 2FA
  and the Community Network, complete and without locked switches. The
  features of the paid plans moved to the separate ReportedIP Hive Pro
  add-on. A 2.x site keeps every setting and every row; with the add-on
  installed the paid features work as before.
- **Updates come from wordpress.org.** The GitHub update checker is gone.
  Migration v22 removes its cron event and its stored state on every site.
- **Plugin name** as in the plugin directory: "ReportedIP Hive: Firewall,
  Login Security, Brute Force Protection and 2FA".
- **The breach check is off by default.** New passwords are checked
  against Have I Been Pwned only after the switch is turned on. A 2.x site
  keeps its stored value.
- **.htaccess is edited only after an operator action.** Activation writes
  nothing. The quickstart, a save of the bait-path or uploads switch, a
  settings import, WP-CLI or a remote apply give the go-ahead; a reset to
  the defaults does not. A site updating from 2.x with a completed
  quickstart keeps its blocks, and a reactivation with the go-ahead writes
  them again at once.
- **Local Shield sends nothing, even with a key stored.** Reports,
  positive feedback and the quota refresh stay local until the Community
  Network is switched on. System Status reads "Local Shield mode active".
- **The news card loads its feed only in Community Network mode.**
- **The footer badge is opt-in.** The quickstart leaves the "Protected by
  ReportedIP" badge off until the operator ticks it, and the dashboard no
  longer lists the badge as a next step. A site that shows the badge keeps
  it.
- **Hiding the software version no longer touches PHP error display.** The
  switch removes the WordPress and plugin version fingerprints; turning
  `display_errors` off along with it moved to the Pro add-on.
- **Notices can be closed.** Every notice carries a fixed id. The
  rate-limit notice returns after an hour; the 2FA reminder, the missing
  key, the domain limit and the queue warning after a day. A critical
  queue state and a critical readiness issue stay until they are fixed.
  Migration v23 deletes the per-day dismissal rows of older releases.

### New

- **Proxy headers True-Client-IP and X-Cluster-Client-IP** in the trusted
  header select, the remote schema and the pre-WordPress guard.
- **Extension API for the add-on.** Documented actions and filters,
  including `reportedip_hive_dismissible_notice_ids` for notices an add-on
  renders.
- **Database schema 25** (migrations v22 to v25).

## [2.1.74] (2026-10-12)

### Fixes

- **Sensor windows were not windows.** The REST, 404, enumeration,
  application-password, WooCommerce-login, Hide-Login and WAF counters only
  restarted after an idle hour. A monitoring service calling the REST API
  every 15 minutes therefore summed up over days and was reported as
  "240 requests in 5 minutes" with every further call. The counter now runs
  on the configured window; the login counter keeps its idle rule.
- **A report the network refused as whitelisted was sent again.** The
  `ip_whitelisted` answer is now cached as infrastructure, so the next
  detection spares the address instead of reporting it once more.
- **A slow community service no longer slows every login.** A reputation
  lookup that timed out was remembered for that one address only, so while
  the service did not answer each new visitor on a login or form waited the
  full five seconds. One timeout now pauses live lookups for two minutes,
  and the site fails open meanwhile, as it did after each timeout before.
- **DuckDuckGo can crawl again.** Its crawler sends the user-agent wrapped
  in a single quote from its official ranges, and the quoted-user-agent
  rule answered every page it fetched with a 403. The rule now spares
  DuckDuckBot; any other quoted user-agent is still refused.
- **An empty queue run no longer writes a log row.** The report queue runs
  every 15 minutes and logged each run, 96 identical rows a day on every
  site. A run is logged when it sent, failed or recovered a report.
- **A firewall hit on admin-ajax names the action.** Every plugin posts to
  the same `/wp-admin/admin-ajax.php`, so a false positive there named no
  culprit. The block log now carries `ajax_action`, and the support bundle
  passes it on together with the matched fragment and its target.

## [2.1.73] (2026-10-11)

### New

- **Support bundle.** System Status offers one JSON download with what a
  support check needs: versions, the protection settings that differ from
  the defaults, readiness, cron, API health, the report queue with its
  grouped errors, the events of a chosen period (1, 7, 14 or 30 days) with
  counts per type and day, the latest rows of the types behind a false
  positive and the active blocks. No access key, passwords, user names,
  mail addresses or query strings; addresses are cut to their network
  unless the operator asks for full addresses. Also as
  `wp reportedip support-bundle --days=7 --output=bundle.json` and as the
  MainWP job `reportedip_hive_support_bundle`, which the dashboard
  extension 1.3.6 serves at `GET /wp-json/reportedip-hive-ext/v1/support-bundle/<site_id>`.

### Fixes

- **A Gravity Forms submission the form itself turned down no longer
  spends the form check.** Gravity Forms validates its own fields before
  the proof check, so a form sent with an empty required field or an
  unticked reCAPTCHA reached the check already invalid and used up its
  single-use answer. The corrected second send of the same answer was then
  refused as a replay. The answer is now handed back whenever Gravity Forms
  writes no entry, and stays single-use for a submission that does.
- **A blocked address no longer fills the log with firewall rows.** The
  firewall inspected the request before the IP gate turned it away, both on
  the same hook, so a blocked scanner wrote a row for every request.
- **A block the plugin set by itself is lifted when the network vouches for
  the address.** A monitoring server polling the front page tripped the
  burst sensors and stayed blocked for seven days although the community
  network whitelisted it minutes later. Manual blocks stay. Failed reports
  of this kind left behind by earlier versions are cleared on the next
  queue run, and their warning closes.
- **Local Shield no longer asks for the relay quota.** It logged a 401
  every six hours.
- **A failed report says why.** The queue now stores the HTTP status and
  the error code in front of the service message, which on its own read
  like a quota note.
- **Refused form submissions log their verdict** (decoy filled, script
  never ran, anchor missing), so a support check can tell a bot from a
  person.
- **CSV exports quote correctly.** Details with a quote in them broke the
  file for Excel and every RFC 4180 reader, and PHP 8.4 warned about the
  escape character.
- **Dates use the site language.** Tables showed "7. October" on German
  sites.

## [2.1.72] (2026-10-09)

### New

- **Disposable addresses are refused on comments and contact forms.** The
  disposable-domain list used to guard only the sign-up; a comment carrying
  such an address merely gained two spam points and the form adapters never
  looked at the address. Comments and every protected form (Contact Form 7,
  WPForms, Gravity Forms, Forminator, Formidable, Elementor) now ask the
  sender for a permanent address. Own setting
  `disposable_email_forms` (block, monitor, off), block by default, with
  the same relay switch as the sign-up.

### Fixes

- **A verified crawler is no longer blocked and reported for a bait path.**
  OAI-SearchBot, from OpenAI's published range, asked for
  `/cgi-bin/printenv`; the crawler exemption was withdrawn because the path
  only a scanner would know, the address was blocked and reported, and the
  community network refused the report. An address proven by the published
  range or by forward-confirmed reverse DNS now keeps the exemption on such a
  path. A user-agent alone still does not.
- **A report the network refuses as whitelisted leaves the queue.** It used
  to stay as a failed row, was retried every fifteen minutes and counted
  against the API health. It is now dropped with a "Report Skipped" entry.
- **A form left open longer than ten minutes is no longer refused.** The
  browser fetched its answer to the form check when the page loaded, and the
  answer is good for ten minutes. Someone writing a band application or a
  long message sent a spent answer and saw the refusal (`expired`), on every
  protected form. The script now replaces an answer before it runs out: once
  a minute, when the tab comes back into view and at the moment of sending.
- **Bulk actions work again after a filter.** The filter button put
  `filter_action=1` into the address, and WordPress ignores every bulk action
  while that parameter is present, so deleting or retrying queue items,
  logs, blocks or whitelist entries did nothing after filtering.
- **Extended Protection reads as one card.** One status badge, one sentence
  for the state and one button (Turn on, Turn off as a quiet secondary
  action). Server facts sit under "Technical details", the manual server
  lines show only while a manual step is open, and the second card that
  repeated the same status further down the tab is gone.
- **One header check link on the dashboard.** The score section linked to
  Mozilla Observatory and securityheaders.com; it now links to the
  reportedip.com security header check with the site address filled in.
- **"Delete All Failed" deletes all failed reports**, not only those that
  had used up their retries.
- **A key without a group no longer asks for one every few minutes.** When
  the service answers that the key belongs to no group, the group sync waits
  an hour before it asks again. Joining a group still shows up at once
  through the key check, and the button on the Group tab always asks.
- **Mail footers name the site by its address.** The "Protected by
  ReportedIP Hive on ..." link showed the site title while pointing at the
  site URL; a link text that names something other than its target is a
  phishing signal for Microsoft 365 and Gmail. The mails also carry the site
  language instead of a fixed `en`.

## [2.1.71] (2026-10-05)

### Fixes

- **Multisite with several domains: the admin is no longer locked out of
  the other sites.** Login cookies belong to one domain. An admin who signed
  in on one domain and followed "My Sites" or "Network Admin" to another
  domain arrived there without a cookie, and with Hide Login (or the wp-admin
  guest block) on, that domain answered with the block page instead of its
  login, because a redirect would have revealed the hidden login URL. For a
  signed-in user, admin links to another domain of the network now point to
  that domain's login with the admin page as `redirect_to`; a user who
  already holds a cookie there is forwarded straight on. Visitors who are not
  signed in see no change.

## [2.1.70] (2026-10-02)

### Changed

- **A plugin update no longer shows the whole fleet as drifted.** The
  settings fingerprint a site reports to MainWP and to the reportedip.com
  fleet now covers only the values that differ from their defaults. Before,
  every release that added a setting seeded that setting on every site and
  moved every fingerprint, so both dashboards marked each site as changed
  although nothing they manage had moved. The first sync after this update
  reports that drift one last time; the next push or compare settles it.
- **Checkbox groups reach the dashboards.** The remote schema lists the
  roles, 2FA methods and audit trigger groups a list setting may hold, so
  MainWP and the fleet render the same checkbox groups the Protection page
  does instead of a raw JSON field.

### Fixes

- **Installations count on wordpress.org again.** The update checker had
  been removing the plugin from the update-check request WordPress sends to
  api.wordpress.org, so no site running this plugin was ever counted for the
  `reportedip-hive` slug there. The plugin now stays in that request. Core
  still ignores the wordpress.org answer for it because of the Update URI
  header, so updates keep coming from GitHub only.
- **Every admin-post form works in the Network Admin.** WordPress ships no
  `wp-admin/network/admin-post.php`, so the notice dismissals, the group
  sync, the 2FA dashboard actions and the per-user 2FA reset answered 404 on
  a Multisite. They post to the site address now, and their handlers send
  the browser back to the page the form came from instead of building a
  site-admin address a network refuses.

## [2.1.69] (2026-09-30)

### Security

- **An update no longer reopens the plain form marker for a day.** Every
  version change restarted the 24-hour grace of the form computation, so
  after each release a script that ran the page script but never fetched a
  task got through every protected form. The grace now restarts only when
  an update crosses the challenge protocol introduced in 2.1.64; a page
  cached by a later version loads the current script and fetches a task
  like any fresh page.
- **A user agent wrapped in quotes counts as a certain bot.** No browser
  sends one, but a headless client with a broken configuration does, and it
  solves the form challenge like a real browser. On every protected form the
  submission now reads as a filled decoy: it is refused, logged with reason
  `forged_agent`, blocked and reported at once. The new baseline rule
  `waf_ua_quoted` stops the same client at both firewall layers.

### Changed

- **The Protection page is five tabs instead of fifteen cards.** Core
  protection, Forms, Firewall & Bots, Advanced and Operations, each with a
  status pill. A switch is one row: name and a plain sentence on the left,
  the toggle and its state on the right. A switch the plan does not
  include shows the plan and a link instead of a greyed-out toggle. The
  expert settings of every area sit behind "Show technical details";
  expert mode opens them by default, and a closed block still saves its
  values. One "Save changes" and one "Restore defaults" per tab, the
  latter writing the recommendation for the plan. Every link into the
  page still lands on its area, and the settings registry, the remote
  schema and the apply path are unchanged. A "Check protection" button
  next to the status banner runs the setup check again and reports how
  many issues and hints are open.

### Fixes

- **Switching Hide Login on together with its slug no longer fails
  silently.** The settings service wrote the switch before the slug, and
  the per-option check that WordPress runs on every write refused the
  switch because the stored slug was still empty. Values are now written
  before switches, on every channel: the Protection page, the quickstart,
  the JSON import, MainWP and the cloud fleet.
- **Saving the Protection page in the Network Admin lands back in the
  Network Admin.** The handler used to build the site-admin address,
  which a network does not allow, so every save on a Multisite ended on
  "Sorry, you are not allowed to access this page."
- The trigger count of the Adaptive Step-Up area read the stored role
  lists as text and always said "0 triggers".
- The three step-up intervals (days, sign-ins, sessions) are now locked
  with the adaptive policies they belong to instead of being editable on
  a plan that has no policies.

## [2.1.68] (2026-09-29)

### Security

- **Two SQL injection rules join the bundled baseline.** Error-based
  injection reads data out of the database error message through
  `EXTRACTVALUE()` or `UPDATEXML()`, and a second-order injection rides the
  trackback body, is stored and fires later. Both rules had only been
  delivered through Rule Sync, so a site in Local Shield mode or with the
  sync switched off never had them. They now ship in the offline baseline
  and reach both firewall layers, the in-WordPress engine and the
  pre-WordPress guard. The trackback rule only reads requests to a
  trackback endpoint, so a post or comment that talks about `SELECT ...
  FROM` is not affected.

### Changed

- **Priority Sync starts with the Contributor plan.** Contributor now
  receives the server-delivered Paranoia-Level-2 WAF ruleset and the bot
  IP-range feeds, refreshed weekly. Level 3 and the daily refresh stay with
  Professional. The engine enforces the ceiling itself: Contributor runs at
  most Level 2 even when Level 3 is selected, and a downgrade drops back to
  the baseline level at once.

### Privacy

- **The audit trail follows the "Log user agents" switch.** It stored the
  full browser identification with every entry, regardless of the privacy
  setting the security log has honoured all along. Both now follow the same
  switch, which is off by default. Entries recorded before the update are
  left untouched.

### Fixed

- The expert-mode tooltip on the Protection page no longer names a fixed
  number of day-to-day settings, which had drifted from the real count.
- The API endpoint help text names reportedip.com instead of the old
  domain. The stored endpoint is not changed.
- The 2.1.66 notes and a code comment dated the first-try block for
  comment spam to 2.1.52; it arrived in 2.1.63.
- The readme counted eighteen readiness detectors; there are twenty since
  the form plugin and group advisories joined.

## [2.1.67] (2026-09-28)

### Security

- **A site no longer reports the server it runs on.** wp-cron, REST
  self-requests and cache preloads arrive from the host's own public address,
  which looks like an outside attacker to a windowed sensor. The sensor
  threshold path has stood down for those addresses since 2.1.31, but five
  sensors report directly and never pass that check, so a site could report
  its own host, and did: sites were seen reporting the public IPv6 of the
  server they run on, which spends the account's report budget on itself and
  puts the server into the community list other sites read. The boundary now
  sits in the two places every decision passes, the report queue and the
  block call, next to the checks for private addresses and the whitelist, so
  no sensor can route around it. A block placed by hand still works.
- **A host recognises both of its own address families.** `SERVER_ADDR` only
  ever names the family the current request came in on, so a server answering
  over IPv4 did not recognise its own IPv6, and a site behind a CDN resolves
  to the proxy rather than to the host. The address of each family is
  remembered the first time the server answers on it, which closes the gap
  for a dual-stacked host. An automatic block on an address that only became
  known later is lifted by the daily cleanup.

### New

- **Group bans.** A Community Access Key can join a group on reportedip.com,
  and every address one member reports is blocked on every other member for
  the group's ban window. The plugin fetches the group list every fifteen
  minutes and mirrors it as blocks of the new type `group`: an entry is
  blocked until the expiry the service names, an entry that leaves the list
  is lifted, and a key that leaves its group ends up with no group block at
  all. The whitelist wins as it always has, a block placed by hand is never
  touched, and an answer that does not carry the group marker is thrown away
  so an older server can never hand out the community list under that name.
  A plan below Professional gets one notice and the sync keeps asking, so a
  plan change needs no action. A key without a group sees no change.
  Whatever the group placed goes again when the list stops arriving: on a
  plan refusal, when the key leaves the group, and when the site drops its
  key or switches to Local Shield, so no stale list keeps trusting or banning
  addresses. A shorter automatic or reputation block on a listed address
  becomes the group ban, otherwise the address would walk free once the short
  block ran out. Report-only mode blocks nothing from the list and writes no
  log row per entry. A range from the list that covers this server's own
  address is never blocked, and the sync waits until the schema migration
  has run.
- **The group whitelist reaches every member.** Addresses and ranges the
  group whitelists in the account arrive with the same list and land in the
  whitelist of this site with the origin `Group`, so they are neither blocked
  nor reported here: a block that already sits on such an address is lifted
  on the next sync, and a queued report for it is dropped before it is sent.
  Ranges match as ranges, for IPv4 and IPv6. Entries the group drops
  disappear again, entries an operator added by hand keep their origin
  `Manual` and are never touched. A group entry cannot be removed on the
  site, the table says so and points to the account.
- **The group is visible where you work.** The dashboard carries a group
  card with the group, its members and ban window, how many entries of the
  list are blocked here, the last sync and its result. Activity, IP Lists has
  a new Group tab that shows the list exactly as the service sent it: every
  address with the member that reported it, the categories, since when and
  until when it is listed, and what this site made of it. The reason is
  worked out when the tab renders, so it stays true after an operator
  stepped in: blocked by the group, already blocked by another rule, on the
  whitelist, the address of this server, report-only mode, window over, or
  lifted by hand and back with the next change of the list. The tab filters
  by that status and by member, lists the group whitelist and has a Sync now
  button. Every sync that changes something writes one summary line
  (`group_list_synced`) with what was blocked, extended, lifted and skipped,
  next to the per-address rows. The list is kept in the new table
  `group_entries` (schema v21), which the sync replaces on every accepted
  answer and empties when the group is released.
- **A next step for an unused group.** When the plan includes groups
  (Professional and above) and the key is in none, the dashboard's Next steps
  show "Share bans across your sites" with a button to the Groups section of
  the reportedip.com account and a link to the group documentation. The card
  goes away once the key joins a group.
- **Group and reputation on the Community page.** The verify-key answer now
  carries the group the key belongs to and the community reputation of the
  address this site connects from. Both are shown on the Community page, and
  a listed address raises a notice on the plugin pages that says where to
  check it. Nothing is shown while neither is known.

### Security

- **The comment form refuses a bot the same way every other form does.** The
  execution proof has always seen a client that never ran the script, and on
  the sign-up form, the password reset and all six form plugins that verdict
  means the submission is turned away with a sentence the sender reads. The
  comment form was the one exception: it added four points to a score and let
  the comment through whenever the rest of the text stayed below the
  threshold, which is how a run of adverts reached the moderation queue while
  the same sender was being refused at the sign-up form. A comment is now
  refused at the door, with the same wording and the same log line. Nothing
  changes for a page that came out of a cache older than the check: that
  comment carries no field at all, and it is still only scored, never
  refused. The comment decoy switch governs the whole layer, so switching it
  off switches the refusal off with it.

- **A link in a comment counts wherever it sits.** Four signals asked whether
  a comment carries a link and looked only at the website field, so a campaign
  that left the field empty and put its target into the text bought itself out
  of all four. That is how a run of Russian insulation adverts reached the
  moderation queue on a site set to English: one link in the text, no website
  filled in, no browser behind it. The language check, the praise opener and
  the link point now read both places, and the repeat check asks the comment
  table about link targets in the text as well, which also means a domain the
  site has already published stops costing a regular commenter a point.
  Measured against 349 real spam comments the hit rate against bots that pass
  the execution proof rises from 42 to 50 per cent. Nothing changes for a
  comment without any link.

### Fixes

- **The hidden login tells the visitor what went wrong again.** The login
  error normaliser hides whether a user name exists and has to tell such an
  error apart from any other. It reads the error list wp-login.php keeps in the
  global scope, but the hidden login slug loaded wp-login.php from inside a
  method, where that list stayed local. With no list to read, the normaliser
  fell back to masking everything, so a blocked cookie, an expired session or
  any message from another plugin showed up as "Invalid credentials." and
  looked like a wrong password. The slug now shares those variables with
  core the way wp-login.php's own address does. Wrong user names and
  passwords are still reported with the one neutral sentence.

- **An expired session no longer locks out an office.** A logged-out visit to
  wp-admin was counted as a probe of the hidden login, next to direct hits on
  wp-login.php. Staff who follow a bookmark to the dashboard after their
  session ran out share one address behind the office router, so a handful of
  such visits blocked the whole office, for a day on the second round. The
  visit is still refused and logged as "Admin Area Denied (signed out)", but
  it no longer feeds the block ladder. Direct hits on wp-login.php still do.

## [2.1.66] (2026-09-24)

### New

- **Forminator forms are protected too.** The same check the comment form and
  the other six form plugins run, on Forminator forms whether they sit in the
  page or are fetched afterwards. A refused submission comes back as an error
  at the form, before the entry is stored and before the mail goes out, and is
  never dropped into a spam folder where nobody reads it. The switch sits next
  to the others under Form Protection and is part of the Business plan.

### Security

- **Every protected form now reads the same rule.** A filled decoy is the
  clearest evidence this layer produces, and the WordPress sign-up form and
  the password reset ignored it: they looked at one of the four verdicts and
  let a bot that filled every field, the hidden one included, straight
  through, while all six third-party adapters refused the same submission
  and counted it. The decision now lives in one place and every surface
  calls it, so a sign-up with a filled decoy is refused with a sentence the
  sender reads, and the address spends the same budget a comment or a
  contact form would have cost it. Nothing changes for a visitor without
  JavaScript, who is still refused and still never counted.
- **A form bot is blocked and reported on its first try.** Filling a hidden
  field nobody can see takes a machine, so waiting for a second and a third
  attempt before doing anything only bought the sender two free runs and
  left the community without the report. A filled decoy now goes straight
  to the block ladder and the community report, the way the comment filter
  has treated the same evidence since 2.1.63. A visitor whose browser
  simply never ran the script is untouched by this and is still only
  refused.
- **A whitelisted address can no longer be blocked by a sensor that skips
  the counter.** The whitelist was checked while counting attempts, not
  while acting on them, so any sensor sure enough to act at once walked
  past it. Both the comment filter and the form layer are sure enough. The
  lookup now sits in the dispatcher every sensor ends up in.

### Fixed

- The community report for a comment that was certain spam read "1 spam
  comments in 0 minutes" and raised a PHP notice while building that
  sentence. It now names the signals that gave the sender away. Form spam
  had no sentence of its own at all and was reported as "suspicious
  activity"; it now names the form it came through.

### Changed

- **Adding a protected form is one call.** The rule, the wording, the log
  row and the counter sit behind a single entry point, so a new form plugin
  inherits the whole standard instead of copying a part of it, and
  extending the rule reaches every surface at once. A test names the file
  when a new surface starts reading verdicts on its own.

## [2.1.65] (2026-09-24)

### New

- **Form protection on WPForms (Business).** The execution proof and the
  computation check now cover WPForms and WPForms Lite, on the page-load
  path and the background path alike. The anchor sits in front of the
  submit button, the verdict lands on the plugin's processing hook after
  its own field validation, and a refusal is the form's own header error
  the sender reads above the form; no entry is written and no mail is
  sent. The browser side needs no hook of its own: WPForms validates on
  the form's submit event, which is the one the proof script already
  listens to, so the held submit and the re-send work unchanged. The
  off-screen rule of the decoy field now wins against a form plugin's own
  element reset, which had put it on the page for a visitor to fill in. Switch
  `reportedip_hive_form_proof_wpforms`, detection `WPForms\WPForms`, on
  by default from Business through the quickstart recommendation.

### Fixes

- **A refused Elementor submission still sent the form mail.** The adapter
  handed its refusal to Elementor Pro as a message only, and the handler
  runs every submit action, the mail included, as long as it holds no field
  error; the sender was told the form had failed after the mail had already
  left, and the log showed a refused submission that had reached the inbox
  anyway. The refusal is now a field error as well, which stops the
  submission before any action runs. The browser spec checks the mail
  catcher in both directions: a refused bare post sends nothing, a real
  browser sends exactly one.

- **Ultimate Member sign-ups failed the computation check.** Ultimate
  Member sends its forms with a jQuery-triggered submit, which fires no
  submit event, so the proof script never saw the submission: the answer
  was not written, the held submit never happened, and a visitor who
  clicked before the task had come back was refused as unproven. The
  script now listens to jQuery-triggered submits as well and treats a
  submission prepared within the last second as the same one, because
  Gravity Forms triggers the same jQuery submit right after its own
  pre-submission hook. Every adapter now has a browser spec with the
  computation demanded: Contact Form 7, Elementor, Formidable, Gravity
  Forms, WPForms and Ultimate Member.

- **The "Switch on Extended Protection" card never appeared on PHP-FPM
  sites.** The dashboard asked whether the server reads `.htaccess`, but the
  one-click setup writes `.user.ini` under PHP-FPM, CGI and LiteSpeed, so
  nginx and most managed hosts never got the suggestion. The card now follows
  the same detection the Server tab uses, and a WP-CLI run no longer caches a
  "not running" verdict for the dashboard, because the guard only announces
  itself inside a web request.

## [2.1.64] (2026-09-23)

### Security

- **A script that read the field names out of the page could pass the
  form protection.** The execution proof planted its computation in the
  page itself, with a starting value that depended only on the hour, so a
  script that fetched the page once knew the decoy, the proof field and the
  task, and solved the task in a few milliseconds. The computation check now
  hands the browser a task from this site's own endpoint instead: signed with
  the site salt, good for ten minutes, accepted once, and harder the faster
  one network asks for tasks. The page carries nothing but the address of the
  endpoint, identical for every visitor, so a full-page cache, LiteSpeed, WP
  Rocket or a CDN keeps serving it unchanged, and the task travels in a POST
  that no cache stores. Verified against the same script: refused without a
  task, refused with a spent task, refused with a tampered one, through with
  a fresh one, exactly once. The former hourly task and its
  `reportedip_hive_form_proof_buckets` filter are gone.

### Changed

- **No visitor loses a message to the computation check.** Every refusal is
  told to the sender by the form it came from, a task the server cannot mint
  is handed out with zero difficulty rather than withheld, a verifier fault
  answers with a pass, a plugin update restarts the day of grace and purges
  the page cache so a page cached by the previous version keeps working, a
  browser that submits before its task has come back is held for a moment
  and then sent on, and the task is not bound to the visitor's address, so a
  phone that changes networks between page load and submit is not refused.
  Without HTTPS the task carries no arithmetic but keeps its signature,
  expiry and single use, where before the plain marker decided alone.
- **The proof script keeps out of script rewriters.** The tag carries
  `data-cfasync="false"` for Cloudflare's Rocket Loader and `data-nowprocket`
  for WP Rocket's combining; the script survives a delayed start on its own.
  The endpoint is fetched on the scheme of the page, so a site behind a
  proxy that terminates TLS is not stopped by a mixed-content block.
- **The self-test on the Tools page works the new task.** The three passes
  mint a real task, solve it and post it; the replay pass proves the single
  use.

## [2.1.63] (2026-09-23)

### Security

- **Double-encoded directory traversal passed the firewall.** The baseline
  traversal rule knew `../`, `..%2f` and `%2e%2e/`, but not `%2e%2e%2f` with
  an encoded slash, not the double-encoded `%252e%252e%252f` and not the
  overlong UTF-8 form. The double-encoded shape is exactly what the
  WordPress 7.1.2 template-resolution fix (CVE-2026-87902) is about: PHP
  decodes the query once, WordPress decoded `pagename` a second time, so
  the attacker sends `%252e%252e%252f` and the firewall saw nothing it knew.
  The rule now matches every encoding on the wire, in both firewall layers,
  and stays quiet on `file..txt` or `per_page=2..5`. Sites in Community
  Network mode receive the same rule through the next ruleset sync.

### New

- **Form protection on Gravity Forms (Business).** The execution proof now
  covers Gravity Forms, including forms sent in the background and forms with
  several pages, with its own switch next to the other form adapters. Gravity
  Forms submits its forms itself and fires no submit event doing so, so the
  proof script hooks the filter the plugin publishes for exactly this purpose,
  the same one its own invisible captcha uses, and takes a form in again after
  the plugin has rendered it a second time. A refused submission is a
  form-level validation error, shown above the form on both paths, and no
  entry is written. The Gravity Forms spam folder was the other option and
  lost on purpose: an entry filed there is a message the sender was thanked
  for and the operator never reads. Submissions made through the Gravity
  Forms API carry no proof and are never judged.

### Changed

- **Contact Form 7 protection is free; Ultimate Member moves to Business.**
  The form adapters now split the way the plans do: Contact Form 7, the most
  common contact form, comes with every plan next to the comment, sign-up and
  password-reset forms, and the quickstart switches it on wherever the plugin
  is installed. Gravity Forms, Formidable Forms, Formidable Forms PRO,
  Elementor Forms and Ultimate Member need Business. A site on Professional
  with the Ultimate Member switch on keeps its stored value and can still
  switch it off; the adapter simply stands down until the plan covers it
  again.

### Fixed

- **A form loaded into the page after the first pass could never pass the
  computation check.** The proof script read the challenge once, when the
  page was ready; a form that arrived later, in a popup or rendered again
  after a failed validation, found no computed answer waiting and was refused
  as unproven. The script now reads the challenge and starts the clock again
  whenever a form plugin reports a fresh render.
- **Three German strings on the Protection page showed garbled umlauts.**
  The Ultimate Member switch, its description and the description of the
  form section had been saved through a Latin-1 round trip in 2.1.61, so
  "schützen" read as two stray characters. The translations are re-entered
  and the i18n gate now refuses a translation file carrying that pattern.
- **A community-reputation refusal above a third-party form talked about a
  password reset.** The message had a sentence for comments, one for sign-ups
  and a fallback written for the password-reset form, which every form
  adapter inherited. A refused contact form now says so in its own words.
- **The Ultimate Member switch had no locked-state note, no readiness deep
  link and no dashboard action.** Four admin surfaces kept their own list of
  form adapters and had not grown with the table. They now read the table.

- **Comment spam was detected and filed, but almost never blocked or
  reported.** The consequence hung entirely on a frequency counter: five
  rejected comments from one address inside sixty minutes. Measured over
  thirteen days on a live magazine, 56 per cent of the spamming addresses
  posted exactly one comment and the rest spread theirs over hours, so 104 of
  109 addresses could never reach the threshold no matter how obvious the
  spam was. A verdict that stands on its own no longer waits for a second
  comment: a filled decoy field, or a score at or above `CERTAIN` carrying at
  least one reason a reader cannot produce (no browser user-agent, pasted
  link markup, a hand-typed anchor, a throwaway TLD, a URL as the author
  name, a body seen before), blocks and reports the address on the spot.
  Scores built only from soft signals keep going through the counter, so
  somebody browsing without JavaScript who links their own site is still
  merely filed for review.
- **The comment spam window could not exceed an hour, whatever the setting
  said.** The attempts counter restarts after sixty idle minutes, so an
  aggregation window of, say, twelve hours only ever saw the restarted count
  and the configured threshold was unreachable. The sensor now passes its own
  window to the counter, which keeps the row alive for exactly as long as the
  window it is read with.

### Changed

- **The comment spam counter now stands at three rejected comments a day,
  down from five an hour.** Five inside sixty minutes is a burst almost no
  spammer produces, which is why the counter hardly ever reached it. Schema
  migration v18 moves installs that still carry the old pair onto the new
  one; a value an operator set themselves is left alone. The same pair also
  governs the form adapters. The Quickstart carries the pair as well, so a
  site set up again after years on the old numbers comes out where a fresh
  install does.

## [2.1.62] (2026-09-20)

### Fixed

- **Form spam was missing from the activity filter and from both dashboard
  charts.** The filter offered a fixed list of 30 event types that had not grown
  with the sensors, so neither a failed form proof, nor an adapter threshold hit,
  nor a comment honeypot could be selected, and the search box does not look at
  the event type at all. In the charts the base type `form_spam` was absent from
  the taxonomy, which dropped every adapter threshold hit from the threat
  distribution and the event timeline.
- **Three taxonomy entries pointed at slugs nobody writes.** `geo_anomaly`
  (written as `geo_anomaly_detected`), `reputation_threat` (written as
  `blocked_by_reputation`) and `admin_scanning` (never written) meant geo
  anomalies and reputation blocks appeared in no chart. `feed_denied`,
  `blocked_user_denied`, `blocked_by_tor_exit`, `hide_login_block` and
  `infrastructure_spared` were missing as well.

### New

- **The audit trail records what a support case needs (Business).** Until now
  the trail heard eight account hooks. It now covers eight trigger groups:
  sign-ins, user accounts (with password changes, deletions and edited role
  capabilities), pages and posts (published, unpublished, trashed, restored,
  deleted, URL slug changed), plugins, themes and core (installed, updated,
  activated, deactivated, deleted, switched, with the version before and
  after), site settings (site address, permalinks, reading, discussion,
  registration and update settings plus every Hive setting, with the old and
  the new value), menus and widgets (menus, menu locations, sidebar
  placement), the built-in file editor (only a save that changed the file) and,
  on a network, sites, site users and super admin grants. Every row names the
  acting user, how the request came in (browser, WP-CLI, cron, REST, AJAX) and
  the affected object with a link while it exists. Autosaves, revisions,
  auto-drafts, the Customizer's repeated writes and the second hook core fires
  for the same action are not rows. Secrets are never written: a data key or an
  option name that names one keeps its values out.
- **Triggers are settings.** The Protection page's Privacy and Logs card lists
  the eight groups as switches (`reportedip_hive_audit_triggers`); sign-ins are
  off by default, everything else on. The retention default moved from 30 to 90
  days, and the sweep now runs in the same 5000-row chunks under the same time
  budget as the security log instead of deleting one bounded batch a day.
- **The audit tab reads like a record.** Columns for user with address, event
  with its group, object and a sentence with old and new value; a filter that
  selects one event or a whole group, the user, the address, the object and a
  date range; and CSV and JSON exports that carry the active filter, the object
  columns and the sentence. On a network the Network Admin narrows the list to
  one site or to the network rows, and every site administrator has an Audit
  Trail page under the site menu that shows that site's rows and nothing else.
- **Below Business the tab says what it would answer.** The plan marker, four
  support questions the trail settles, a link to the plan and the same table
  over five sample rows; nothing is queried and the export answers 403.
- **The event-type filter can be searched, and a whole group can be picked.**
  A box above the list narrows it by label, by slug and by group name, so
  "firewall" leaves the firewall entries and "form" finds the form events
  wherever they sit. Each group also has an entry of its own that selects
  everything in it at once, which the server turns into one query. The box
  needs no library and stays out of sight when the browser runs no JavaScript,
  the select then works as before.

### Changed

- **Audit rows name the actor, not the subject.** `user_id`/`username` on a
  new row are the signed-in user who made the change; the account the change
  was about sits in the new `object_type`/`object_id`/`object_label` columns
  (schema v17, added by dbDelta on upgrade). Rows from before the upgrade keep
  their meaning; the GDPR exporter and eraser cover both shapes.
- **One registry for every event type.** `ReportedIP_Hive_Event_Taxonomy` now
  carries a row per slug with its label, its filter group, its threat family and
  whether the bare slug, the generated threshold variant or both are written.
  The activity filter, the charts, the log badges and the activity stream all
  read from it, and the filter covers every event type the plugin writes,
  operational ones included, grouped into thirteen sections.
- **An event type nobody registered now shows up as "Other".** It used to be
  dropped from the charts without a trace, which is how a new sensor could stay
  invisible for several releases.
- **The log badge takes its colour from the threat family**, so every sensor is
  told apart at a glance instead of the four that happened to have a rule.

### Internal

- `FirewallEventTypesTest` gained the inverse guard: every slug a logging call
  writes must have a registry row. The old test read the filter out of the
  rendered markup, it now reads the registry.

## [2.1.61] (2026-09-18)

### New

- **Ultimate Member forms are protected.** The sign-in, sign-up and
  password-reset forms of Ultimate Member now carry the execution proof, and a
  filled decoy counts towards the block ladder the same way it does on a
  comment. The switch comes with Professional and the quickstart turns it on.
- **A sign-up through Ultimate Member runs the registration rules.** Ultimate
  Member writes the account itself instead of going through the WordPress
  sign-up, so until now a throwaway address or a reserved name was only caught
  by the last safety net, moments before the row was written and with nothing
  but WordPress's own "empty data" wording to show for it. The rules now run
  where the plugin validates its own form: the refusal names the field it is
  about, and the account never reaches the database.

### Changed

- **A form setting for a plugin that is not installed says so.** The simple view
  of the Protection page stands in for every expert setting with a line that
  carries the label and a way into the expert view. For a form plugin that is
  not on the site that link led to a switch nobody can use, so the line carries
  a "Not installed" marker instead.
- A denial on the Multisite sign-up form that came from the community check or
  from a missing execution proof used to hand the visitor the form back with no
  reason on it. Both now carry their message across like every other denial.

## [2.1.60] (2026-09-16)

### Changed

- **The community check on forms moved into the simple view.** It switches a
  protection on and off, which is a day-to-day decision. The action taken on a
  comment that scores as spam took its place among the expert settings: it
  picks between three ways of handling one, and the default suits nearly every
  site.

## [2.1.59] (2026-09-16)

### Changed

- **The form protection has its own place in the settings.** The Protection
  page used to hold nine form checks inside "Registration & Spam", next to
  eleven rules about who may create an account. Anybody looking for the form
  protection had to know that. There is now a "Form Protection" area holding
  the comment decoy, the execution proof, the computation check, the three form
  plugins, the community check on forms and the comment spam action, and
  "Registration Rules" keeps what its name says.
- **Every setting says which plan it belongs to.** A plan marker used to appear
  only on a setting the plan does not cover, so somebody on Business saw
  nothing at all on the features they were paying for, and somebody on the free
  plan could not tell how far their own plan reached. A setting that belongs to
  a plan now says so either way: a locked one keeps the coloured marker with
  the plan it needs, an included one carries a quiet grey note naming the plan
  it comes with.
- **The quickstart names the form plugins it found.** With Contact Form 7,
  Formidable Forms or Elementor on the site, the feature list says which of
  them the protection covers. With none of them installed it stays silent.

- **The computation check ships on, and the community check on forms is
  recommended wherever it can work.** The computation check is gated to
  Professional, so it stays inert on a lower plan and starts working the moment
  the plan covers it. The community check needs the network rather than a paid
  plan, so the quickstart recommends it on every plan that runs in Community
  Network mode and on none that runs Local Shield.

- **The Protection page looks like it can be opened.** Every area now carries
  an arrow that turns when it opens, and the state on the right is a coloured
  pill: green for on, red for off, neutral for everything that is neither, such
  as a sensor count or a login slug. The colour is decided where the state is
  built rather than guessed from its wording, which would break with the first
  translation.
- **The key check in the quickstart says clearly that it worked.** The answer
  used to be a thin line of text that was easy to miss. It is a proper notice
  now, bold and in the success colour, and the error case reads just as
  clearly.

### Fixes

- **The information symbol was drawn wrong, and so were eleven others.** The
  dot of the "i" is a line of almost no length, which a browser draws as
  nothing unless the stroke has round caps. The symbols looked like an upside
  down exclamation mark. Eleven more icons across the admin pages, the profile
  and the key manager had the same defect and are fixed with it; a test now
  refuses any icon that repeats it.
- **The hint next to the expert switch is a real layer.** It used to be the
  browser's own tooltip, which waits a second, disappears on its own and never
  shows up on a phone at all. It is part of the interface now, reachable with
  the keyboard and announced to a screen reader.
- **A seeded setting now triggers the same side effects as a written one.**
  The computation check stamps a grace clock when it is switched on, and the
  clock is what tells it to start enforcing. A default value is never written
  by anybody, so the clock stayed at zero and the check was handed out on every
  form and demanded on none. Seeding runs the declared side effects now, which
  also covers the form adapters and anything that gets one later.
- **The audit trail did not say it was a Business feature.** Its switch carried
  no plan marker although the trail is gated, while the neighbouring alert
  setting did. Somebody on a lower plan could switch it on and never learn that
  nothing was being recorded.
- **A card no longer offers to cover "Formidable Forms forms".** Two of the
  three form plugins carry the word in their own name, so the wording on the
  dashboard card doubled it.

## [2.1.58] (2026-09-16)

### Security

- **The form execution proof can demand a computation (Professional).** The
  proof field carries a name that is readable in the page, so a script that
  loads the form once could post that field back and pass for a browser. With
  the new check the field has to carry a solved sum instead of a marker: the
  server plants a starting value that depends only on the current hour, the
  browser works out an answer in the background in a few milliseconds, and the
  server verifies it and refuses a second use of the same answer. Nothing about
  the request reaches the HTML, so page caches keep working, and answers from
  the previous twelve hours stay valid for a page served out of one. It needs
  HTTPS, because the browser hash API only exists in a secure context; without
  it no challenge is planted and the plain marker keeps working, so nothing
  changes for a site on plain HTTP. A visitor with JavaScript switched off is
  judged exactly as before. The difficulty rises while the hardening mode runs and can be
  set with the `reportedip_hive_form_proof_bits` filter.
- **Your own forms can use the check instead of a captcha.** Admit the surface
  through `reportedip_hive_form_proof_adapters`, print the anchor with
  `ReportedIP_Hive_Form_Proof::field()` and gate the submission with
  `ReportedIP_Hive_Form_Proof::passes()`. Nobody has to read a distorted image
  and no third-party service gets to see the visitor.
- **Three form plugins are covered out of the box.** Contact Form 7 comes with
  Professional, Formidable Forms together with Formidable Forms PRO and
  Elementor Forms with Business. Every plugin has its own switch, so you decide
  which forms take part, and a contact form drops its captcha without any
  visitor noticing. For 24 hours after a switch goes on, a submission that
  never carried the proof field is still let through, because a page that left
  a cache before the switch has no field to carry. Switching an adapter on also
  clears the common page caches, so a page stored without the field cannot lock
  anybody out. On these forms a filled decoy field counts towards the
  per-address block ladder the same way it has always counted on a comment,
  while a browser with JavaScript switched off never does.

- **A self-test proves the form protection is running.** Tools, tab
  Diagnostics. The card first lists what is switched on, and why an adapter is
  inactive when it is, then runs three passes with the browser you are sitting
  in front of: like a visitor, like the same visitor twice, and like a bot.
  Each pass is judged by exactly the code that judges a real submission, so a
  pass that comes back as expected means something. No real form is submitted,
  no mail goes out and no entry is stored. An invisible protection is otherwise
  hard to tell apart from no protection at all.
- **How long the form was on screen is now a signal.** The script measures the
  seconds between the form coming into view and the submission and sends them
  along. The starting point is taken in the browser and never written into the
  markup, because a value baked into the HTML is already wrong by the time a
  page cache serves it. The number is not signed, so it is enforced on the
  comment filter alone, where it weighs 2 of the 7 points a comment needs and
  can never convict on its own. Every other surface measures it and writes it
  to the log. Threshold three seconds, filter
  `reportedip_hive_form_proof_fast_seconds`.

- **The comment spam filter reads eight more signals.** Measured against
  27,796 real comments of a site that had collected them since 2014, the
  content rules caught 9.1 per cent of the spam; everything else rested on
  the form execution proof, and a botnet that runs a real browser walked
  past it. The filter now also reads the user-agent header, link markup
  pasted back from a rendered page, digits and foreign script in the author
  name, the language of the text against the language of the site, a praise
  opening next to a link, how often a link target has been submitted before,
  and whether the same text has already arrived. On the same body of
  comments the hit rate rises to 95.2 per cent while the false positives
  fall from 32 to none: the two that remain are spam that a human had
  approved by mistake in 2016 and 2021.
- **A missing execution proof no longer convicts on its own.** The threshold
  rose from 4 to 7 and the proof still weighs 4, so it now needs a second
  reason. Until now anyone browsing with JavaScript switched off, or with a
  consent tool holding plugin scripts back, had their comment filed as spam
  for that alone. A filled decoy field rose to 7 with the threshold and
  still convicts by itself, as does a domain in the author name: across
  6,515 comments a human approved over eleven years not one had one, while
  826 refused ones did.

### Fixes

- **Two forms on one page no longer get in each other's way.** The proof script
  worked out a single answer and wrote it into every form on the page, and the
  server accepts an answer only once. The second form, and every step after the
  first on a multi-step form, therefore looked like a repeat submission. Each
  form now carries its own answer.
- **A cached page no longer breaks the computation check.** An answer was
  accepted for twelve hours after its starting value was planted. A page cache
  that outlives that span, and LiteSpeed keeps public pages for a week by
  default, served every visitor a form whose answer the server then refused.
  The span is a week now, and `reportedip_hive_form_proof_buckets` raises it to
  thirty days. A shorter span never made an attacker work harder, because the
  starting value can be formed for any hour and a script takes the current one
  regardless; it only ever limited how long the single-use records live.
- **Hiding the software now hides all of it.** The switch took off the
  generator tag WordPress writes and left every other one standing, so a site
  running Elementor published the exact build and its feature list although the
  setting said the software was hidden. The same held for WooCommerce, Yoast
  and anything else that announces itself. Every generator tag in the document
  head is removed now, whoever wrote it, and a name that merely starts with the
  word stays untouched.
- **Two forms on one page produced the same HTML id twice.** The anchor field
  carried a fixed `id` and a `label for`, so a page with a comment form and a
  contact form emitted the pair twice. The label now wraps the field and
  neither attribute is written. The field stays hidden the same way, and
  `aria-hidden`, `tabindex` and `autocomplete` are unchanged.
- **One submitted comment counts once.** A filled decoy was counted twice
  towards the per-address block ladder, by the honeypot and again by the
  `comment_post` handler, so an address reached a threshold of five after
  three comments.

## [2.1.57] (2026-09-15)

### Fixes

- A key the service rejected (HTTP 401 or 403) counted as a failed sample
  in the rolling API health window. Pasting a wrong Community Access Key
  twice during the quickstart was enough to raise "Community threat checks
  are failing" for the next three hours although the network was fine.
  Auth verdicts now stay out of the window; the lifetime counters and the
  `api_call_failed` log entry keep them.
- **No report-queue warning while nothing can send.** The readiness checks
  for a pending backlog and for failed reports stay silent in Local Shield
  and without a Community Access Key. Leftover rows from an earlier
  Community period raised a critical "2007 reports are waiting" issue whose
  remedies (a higher plan, manual processing) do not exist in that state.
- **The stalled-cron issue names the usual cause.** A site that cannot call
  its own wp-cron.php (a failing loopback request) is listed first; the
  WP_CRON_LOCK_TIMEOUT explanation stays as the second candidate.

### Changed

- **Leftovers of the retired pages removed.** About 1,300 lines of
  stylesheet rules for the old Settings, Firewall and wizard screens, the
  SMS provider section and its test-SMS handler, four unused sanitizers of
  the 2FA admin, two dead handlers in the firewall script and the
  activity-menu rewrite that core already handles. The allowed-methods and
  enforced-roles options now run through the registry sanitizer like every
  other key instead of reading form checkboxes on every write. The expert
  switch explains itself through a native tooltip.

- **One status line on the dashboard.** The green "Community API connected,
  N of M reports remaining" strip above the stat cards is gone; the daily
  report quota stays on the Community page where it is explained. The
  status banner moved to the top of the dashboard and now reads
  "Protection active since <date> on the <plan> recommendation", with a
  "Community Network connected" link in Community mode. Without a stored
  key or with the daily quota used up the same line turns into a warning
  with the way to fix it; the rate-limit state was already covered by the
  page-wide notice.
- **Protection areas are collapsed and explained.** The area list on the
  dashboard is a closed card, each area carries the one-sentence description
  from the Protection page, and areas with switched-off score items show the
  points the Detection or Hardening score gains once they are enabled.
- **The Activity page opens on the event log.** The menu entry links to
  the activity tab, the tab order is Activity, IP Lists, Advanced, and the
  page is titled Activity. Every tab (event log, IP lookup, audit trail,
  blocked, whitelist, report queue) starts with a heading and one sentence
  that says what the list is for. The filters moved out of the table
  toolbar into a labelled filter bar of their own: search, event type,
  severity, date range and the hardening toggle, with an "Apply filters"
  button and a reset link that names how many filters are active. The bar
  is a GET form, so filters survive paging, sorting and bulk actions and a
  filtered view can be bookmarked. The block duration that the Block IP
  row action uses stays next to the bulk actions, labelled as such. The
  old `tab=logs`, `tab=blocked` and `tab=api_queue` links keep working.
- The 2FA Status page filters its user list by status (active, required
  but not set up, optional), method and role. The filters live in the URL,
  the user status CSV export honours them, and a short note above the list
  explains what the two exports contain.
- **The Community page has three tabs.** Settings (operation mode,
  Community Access Key, client-IP header, fleet management, connection
  test) opens first, Community holds contribution, quota, domains and the
  plan overview, and Badges replaces the former backlink tools. The badges
  tab shows the one-click footer badge with its live preview on top and the
  banner builder below; the separate shortcode gallery is gone, its
  examples are now templates inside the builder that set variant, number
  and wording in one click. Colours, text overrides and the attribute
  reference sit behind a disclosure. The legacy `subtab=promote` address
  opens the badges tab.

### Fixes

- The dashboard banner reported the quickstart as "set up on 1 January
  1970": the completion time is stored as a UTC datetime and was cast to an
  integer. It is converted properly now.
- Seven Detection/Hardening score links opened the wrong card on the
  Protection page since the 2.1.56 section split: REST access, XML-RPC,
  feeds, wp-admin for visitors, uploads and software fingerprints pointed
  at Security Headers instead of Access Lockdown, the password check at
  Detection instead of Password Policy.
- The audit log CSV on the 2FA Status page is part of the Business plan
  like the audit trail itself: the button gives way to the plan marker on
  lower plans and the export handler answers 403 instead of streaming the
  file.
- Users without a method or a setup date showed a stray comma in the 2FA
  Status table and CSV; the cell now shows a dash.
- A settings export from a site still running on its defaults wrote `null`
  for every option that had never been stored, and importing that file
  switched those protections off and clamped the numbers to their minimum
  (failed-login threshold 1, retention 1 day, admin notifications off). The
  export now writes the value the site actually runs on, and the import
  skips `null` entries from files written by earlier versions, so a round
  trip leaves the target site as it was.
- The settings import on the System Status page did nothing after "Preview
  changes" because its script only loaded on the Tools page.
- The Protection page never showed a stored role or method list as checked:
  the renderer cast the stored JSON string to an array instead of decoding
  it, so "Roles required to use 2FA" looked empty right after the quickstart
  had set it to administrator, and the card status always counted one role.
  Saving had worked all along; only the display was wrong.
- Saving a card no longer reports "1 field was not saved" for a plan-gated
  switch that is already on: an unchanged value is now recognised before
  the plan gate runs, so it counts as unchanged instead of being rejected.
- The test-mail button on the Tools page (Diagnostics tab) did nothing:
  its click handler ran before the footer script it depends on had been
  printed and quietly gave up. The handler now lives in admin.js with the
  other page actions.
- The dashboard banner reported the quickstart as "set up on 1 January
  1970": the completion time is stored as a UTC datetime and was cast to an
  integer. It is converted properly now.
- Seven Detection/Hardening score links opened the wrong card on the
  Protection page since the 2.1.56 section split: REST access, XML-RPC,
  feeds, wp-admin for visitors, uploads and software fingerprints pointed
  at Security Headers instead of Access Lockdown, the password check at
  Detection instead of Password Policy.
- The footer-badge preview on the Community page never came alive: the
  web component behind it only loaded on the backlink-tools sub-tab, so the
  preview showed a bare link and ignored the variant and position radios.
  The script now loads on every Community tab.
- The dashboard's referral card and the "badge off" next step linked to
  addresses the Community page did not understand (`tab=promote`) or to the
  wrong page (Protection, performance section); both open the Community
  page now.

## [2.1.56] (2026-09-14)

### Changed

- **The Settings and Firewall pages are gone; one Protection page replaces
  them.** Every area of the settings registry is a collapsible card with a
  short status, a search box opens the matching card and marks the label,
  and the page has two depths: simple shows the sixteen settings that matter
  day to day, expert shows every field. Each card saves through the same
  apply service MainWP, the cloud fleet and the import use, so validation and
  plan limits are identical on every path; a rejected value is reported at
  the card. Fields whose plan gate depends on the value (registration lists,
  adaptive policies) stay editable with the plan marker shown, and the
  registry refuses a value that crosses the line.
- **A Tools page** carries what is not a setting: the Extended Protection
  drop-in and the server snippets, rule sync and WAF exceptions, the
  hardening status, import/export and reset, and the test mail. It is listed
  in the menu in expert mode and always reachable by URL.
- The connection card (mode, Community Access Key, endpoint, cloud
  management) moved to the Community page.
- Old `page=reportedip-hive-settings&tab=...` and
  `page=reportedip-hive-firewall&tab=...` addresses redirect to the matching
  Protection card or Tools tab, so bookmarks, MainWP links and readiness
  issues keep working.
- The `Security` menu entry is called `Activity` now.
- **The dashboard answers "done, and now?".** A status banner names the
  plan the recommendation was applied for, the setup date and how many
  settings deviate from it. Next-step cards come from six new advisory
  readiness detectors (Hide Login off, storefront 2FA included but off, badge
  off, Extended Protection possible but not running, Local Shield instead of
  the community network, own second factor missing) and carry an inline
  action: the badge and storefront 2FA switch on with one click, Hide Login
  takes a slug and switches on, the rest link to the right place. "Not now"
  hides a card for seven days. A row per protection area shows the short
  status and jumps to the card. At most one upsell card renders per
  dashboard visit, chosen by plan and site signals (WooCommerce, Multisite,
  more than 25 users) and rate-limited by the promo manager.
- **Expert mode is a switch in the page header.** It is stored per person,
  lists the Tools page and shows every field on the Protection page. The
  switch sits in a white pill next to the mode and plan badges and carries
  an info icon that explains the two depths.
- **The plan locks of the former tabs are back on the Protection page.**
  A plan-gated field is disabled with the plan marker unless the stored value
  is inside the free range (registration lists, firewall paranoia) or the
  switch is currently on, so a feature a plan no longer includes can still be
  switched off. The storefront-2FA details, the attack-response thresholds
  and the HSTS/CSP details lock with their feature in the form only; remote
  channels may still write them, so fleet hashes stay in sync. Runtime locks
  carry a note: two-factor without libsodium or OpenSSL, the WooCommerce
  sensor without WooCommerce, Hide Login under its wp-config constant, and
  wp-admin forced closed while Hide Login is active. The SMS method stays
  disabled without the relay, `administrator` is fixed in the REST role list
  and stays disabled in the adaptive policies until the latch opens.
- **A locked field is never reset by saving its card.** A disabled input is
  not part of the POST; the save drops hidden and locked keys instead of
  writing their empty defaults.
- The uninstall data switch moved to Tools → Data; the attack-response
  thresholds are edited on the Protection page only, the Tools tab keeps the
  master switch, the status and the manual buttons.
- **News from reportedip.com** render as a card grid on the dashboard:
  category badge, date, title, a three-line summary and a link to the
  article.
- Plain punctuation across the plugin: dashes in the middle of sentences,
  ellipsis characters and check-mark symbols are gone from UI strings, mails,
  documentation and comments; changelog headings carry the date in
  parentheses.

### Fixed

- The quickstart key check showed the domain count of the previous check
  when the key was replaced; it now reads the fresh result.

### Removed

- The seven single-card firewall AJAX writers; every field saves through
  the protection page and the registry apply service.
- The WooCommerce frontend-2FA admin notice and the two standalone promo
  cards on the dashboard; the dashboard's single upsell card covers them.

## [2.1.55] (2026-09-13)

### Fixes

- **The expert route no longer ends in the 2FA onboarding.** The expert
  button sent the 2FA switch along and armed the same onboarding as
  "switch protection on", and an admin who had pressed that button first
  still carried its onboarding flag. Both hijacked the settings page the
  expert had asked for. The expert route now clears the pending flag and
  never arms it; enforcement stays as chosen and the onboarding returns on
  the next sign-in with skip and grace period.

## [2.1.54] (2026-09-13)

### Changed

- **The setup wizard is gone; a one-page quickstart replaces it.** The page
  asks for the operation mode and the Community Access Key, reads the plan
  from the key check and switches on a plan-aware recommendation through the
  settings registry. Community Network needs a checked key; Local Shield is
  the alternative. Three switches stay visible (2FA for administrators, the
  footer badge, alert mails); everything else is preconfigured. The expert
  link applies the same recommendation and opens the settings.
  `page=reportedip-hive-wizard` redirects to the quickstart.
- **The Security Dashboard lost its clutter.** API call statistics and the
  licensed-domains card moved to the Community page where the quota already
  lives, the quick-action tiles duplicated the menu and are gone, and the
  activity list shows the five latest events. New at the bottom: the three
  latest news items from reportedip.com in the admin's language, fetched
  through the WordPress feed cache in Community Network only (Local Shield
  makes no outbound request).
- **A plan upgrade switches on what the new plan recommends** (Tor blocking,
  HSTS and 90 days of logs on Professional, one year of logs on Business)
  for every setting the admin has not changed. The post-upgrade banner lists
  what changed.
- **Every stored setting follows one standard.** Eight options that were
  editable in wp-admin but lived outside the settings registry (the upgrade
  hints, the quota and plan-change mails, the three 2FA reminder settings,
  the Extended Protection body-inspection switch and the subject of the
  e-mail code) now have a default, a registry entry with a description and
  a form, so export, import, MainWP and the cloud fleet see them like every
  other setting. The body-inspection switch and the e-mail subject gained a
  form for the first time (Firewall > Extended Protection, 2FA tab).
- **The storefront 2FA toggle is stored as a plain boolean** like every
  other switch; the second sanitiser copy the wizard carried is gone with it.
- **The `reportedip_hive_reputation_form_surfaces` filter exists now.** It
  was documented but never wired; it limits which forms run the community
  threat check.
- The frontend-2FA rewrite flush is declared on the registry entries
  instead of a side list in the effects dispatcher.
- **The setup wizard saves every step through one path.** The Login step
  (Hide Login) used to be the one step with its own save routine; it now
  runs through the wizard schema like the other six field steps, the slug
  passes the registry sanitizer, and the switch never ends up on with a
  refused slug. The wizard also refuses to move on while Hide Login is on
  and the slug has not passed the live check, and the live check now shows
  the real reason (reserved slug, too short) instead of a generic error.
  The protection presets are written through the registry as well, so the
  reputation floor applies to them. Number inputs in the wizard take their
  ranges from the registry, and a unit test refuses hard-coded ranges or
  select options the registry does not allow.

### Fixes

- The standalone wizard and 2FA onboarding pages printed a PHP deprecation
  notice for `the_block_template_skip_link` under `WP_DEBUG_DISPLAY`. Those
  pages skip the front-end enqueue phase on purpose, which is the only place
  core unhooks that deprecated footer callback; it is unhooked alongside now.

### Removed

- Three options nothing read any more (`2fa_email_subject_code`,
  `2fa_email_body_code`, `wc2fa_promo_enabled`), the unreachable
  `mail_reply_to` option and filter in the relay mail provider (the mailer
  always sets Reply-To itself), the legacy threshold sanitizers on the
  settings page and a settings registration for the decoy switch that had
  no form.

### Docs

- The option overview in the maintainer guide and the configuration table
  on reportedip.com named settings that do not exist (`login_threshold`,
  `rest_burst_threshold`, `block_duration_hours`, `report_mode`,
  `2fa_grace_days`); both now point at the registry and use the real keys.

## [2.1.53] (2026-09-10)

### New

- **Form execution proof.** Comment, sign-up and password-reset forms now carry
  a hidden anchor field, and a small script adds a second field whose name is
  random per installation. A submission that carries neither has never rendered
  the form, which is what a script posting straight at the address looks like.
  On the site this was built for, every single spam comment of the previous
  night arrived that way. Nothing request-specific is emitted, so a full-page
  cache cannot invalidate the proof. Free on every plan, switchable under
  Firewall → Spam Defence, and `REPORTEDIP_HIVE_DISABLE_FORM_PROOF` in
  `wp-config.php` turns the whole layer off.

  The verdict is four-way rather than yes/no, because "we rendered here and the
  script never ran" and "this form was never ours" call for different answers:
  a theme with hand-written comment markup keeps the lenient reading it had
  before. The site measures for itself whether it plants anchors, so no
  configuration is involved.

  For comments the result is a score signal, not a rejection: a reader browsing
  without JavaScript has their comment filed for review rather than refused, and
  a verdict resting on that reason alone never counts towards the block ladder.
  Sign-up and password reset do refuse, and say why, but they can be left out
  with their own switch, and the global report-only mode stands every refusal
  down while still writing the detection to the log.

- **Community threat check on forms.** The sign-in page has asked the community
  network about a visitor's address since the first release. Comments, sign-ups
  and password resets did not, so an address the network already knows as
  abusive could keep posting as long as it stayed under the local score. All
  three surfaces now ask, at the very protection level the sign-in page
  enforces, floor and hardening clamp included: a visitor the site would refuse
  a login to cannot post a comment instead. The check runs when the form is
  submitted, the visitor is told why, and the address is closed for 24 hours the
  same way a refused sign-in closes it.

  Fail-open throughout: an exhausted daily allowance, a rate limit, a timeout or
  an unreachable network all read as "no opinion", and the submission is judged
  by the local signals alone. The same holds on the sign-in page. Losing the
  community opinion costs a site that evidence, never its ability to accept
  input.

  On by default, switchable next to the other form settings, and dormant without
  Community Network mode. Every exemption the sign-in path honours applies here
  too: whitelisted addresses, the site's own server, infrastructure the network
  flags as such, and report-only mode, which logs the verdict and refuses
  nothing. A submission the local filter has already judged costs no lookup.

### Changed

- Tested up to WordPress 7.1. Both development stacks now run 7.1, so the
  header describes what the suite actually exercises.
- The WordPress.org Plugin Check gate in CI now reads the verdict out of the
  tool's output. `wp plugin check` exits 0 regardless of what it reports, so
  until now an error there never turned the job red.

### Security

- The comment filter now skips whitelisted and already-blocked addresses, like
  every other sensor. Without it a whitelisted address could be filed as a
  spammer and, with the block action configured, blocked and reported.

### Changed

- The comment decoy is rendered on `comment_form` instead of
  `comment_form_after_fields`. WordPress only fires the latter for signed-out
  visitors, so the field was missing for every logged-in subscriber.
- A filled decoy no longer ends the request with a 403 of its own. It scores
  above the threshold instead, and whether that files the comment as spam or
  refuses it is the configured comment action. One path for hard rejection
  rather than two.

## [2.1.52] (2026-09-09)

### Security

- **A comment waiting for approval is no longer treated as spam.** The comment
  sensor read the approval state WordPress had already decided on and counted
  `0` as a spam verdict. On a site with "comment must be manually approved"
  switched on, that state is what every ordinary reader's comment gets, so
  regular visitors were logged as comment spam, counted towards the block ladder
  and reported to the community network. Only an actual spam verdict counts now.

### New

- **Comment spam filter.** Hive forms its own opinion about an incoming comment
  instead of borrowing WordPress's. A comment is scored on the number of links,
  the share of the body they take up, how many distinct domains it carries, a
  throwaway mail domain, giveaway top-level domains, a domain in the author name,
  a body that carries no message behind a link, and a missing comment-form field.
  Several signals have to agree before a comment counts, so a reader who leaves
  their website address behind is not caught by one signal alone. The default
  action files the comment as spam, where it can be reviewed; rejecting it
  outright is opt-in, and the filter can be switched off. Free on every plan,
  configurable on Firewall → Spam Defence.

- The log entry for a spam comment now names the score and the reasons behind
  it, instead of only the length of the body.

### Changed

- A comment that trips the honeypot now counts towards the per-address comment
  counter. A bot could previously walk into the trap any number of times without
  ever reaching the block threshold.

## [2.1.51] (2026-09-09)

### New

- **Registration defence.** The registration sensor grew from a single
  disposable-mail check into a rule set: prohibited usernames on top of a
  built-in baseline of ten role names, e-mail allow or block rules, a per-IP
  registration rate limit (three sign-ups per 60 minutes by default) and an
  opt-in immediate block for sign-in attempts against usernames that do not
  exist. Ten plain entries per list are free; Professional lifts the cap,
  accepts `/regex/` patterns and adds allowlist-only registration, where
  accounts can only be created from listed IP ranges. Every surface is covered:
  the WordPress registration form, WooCommerce, Multisite sign-ups and
  programmatic user creation.

- **Access lockdown switches.** A new section on the Firewall page turns off the
  parts of WordPress a site does not use: the REST API for signed-out visitors
  or for everyone outside a chosen set of roles and namespaces, XML-RPC together
  with pingbacks, feeds, the admin area for signed-out visitors, PHP execution
  in the uploads folder and the version fingerprints in the page source. The
  uploads block is written into the uploads `.htaccess` on Apache; nginx and
  unknown servers get the snippet to paste. Free on every plan.

- **System readiness register.** Twelve detectors watch the parts of the setup
  that fail quietly: an unwritable pre-WordPress guard queue, stalled or
  disabled cron, a trusted proxy header without proxy ranges, an outdated
  database schema, a degraded community layer, exhausted mail or SMS relay
  quotas, mail delivery failures, a missing encryption extension and the report
  queue. The System Status page lists every open issue with its severity, when
  it first appeared, a link to the setting and a link to the documentation;
  warnings and advisories can be dismissed for seven days, critical issues
  cannot. The dashboard widget shows the count and `wp reportedip status` gained
  an `issues` field.

- **Block user accounts and manage sessions (Business).** An account can be
  blocked from its profile page, from the Users list or with
  `wp reportedip user block`. A blocked account keeps its content but cannot
  sign in, authenticate an application password or complete a password reset;
  all of its sessions and trusted devices are dropped at once. The new
  Users → Sessions page lists every active session with user, sign-in time,
  expiry, IP address and device, and terminates single sessions or all sessions
  of a user. Blocks stay enforced and can always be lifted, even after a plan
  expires.

- **Adaptive two-factor triggers per role (Professional).** Seven step-up
  triggers can be enabled per role: a new country, a new IP address, a new
  network, a new device, every N days, every N sign-ins and more than N
  concurrent sessions. A user who matches is asked for the second factor again
  even when the trusted-device cookie is present; the 2FA IP allowlist and the
  `reportedip_2fa_bypass` filter still bypass. Users without a configured method
  are never locked out, and the administrator role can only be armed after an
  administrator has completed one two-factor challenge on the site.

### Security

- **Hardening mode now reaches every login surface.** While a coordinated
  attack tightened the failed-login threshold network-wide, the WooCommerce
  login monitor (My Account and classic checkout) and the application-password
  monitor kept reading the relaxed values, so a botnet that attacked the
  storefront forms slipped through untouched. Both now pass their thresholds
  through the same clamp as wp-login, as does the admin-side threshold
  simulation. The gap dates back to 2.0.8, when hardening mode
  shipped; sites without WooCommerce and without application passwords were
  never affected. A new source-level parity test fails the build if a future sensor
  reads a login threshold without the clamp.

### Changed

- **Every setting is now one setting everywhere.** Seventy options lived
  outside the settings registry, so MainWP and the cloud fleet could not manage
  them and the JSON export left them out: the security headers, the
  trusted-proxy pair, the application-password and REST limits, the
  geo-anomaly window, the WooCommerce login monitor, the hide-login probe, the
  password policy, the caching and report-queue settings and the footer badge.
  All of them are registry options now, which also means one sanitiser instead
  of several. The export catalogue is derived from the registry rather than
  kept alongside it, because the two had drifted by fifty-five keys.

- **An imported settings file can no longer write anything unchecked.** The
  import used to split incoming values in two: known keys went through the
  sanitiser, everything else went straight to the option store. That raw path
  is gone. It mattered most for the trusted client-IP header, where an
  arbitrary value is the precondition for spoofing every sensor, the whitelist
  and the block list at once.

- **Every setting explains itself, in all three places.** None of them carried
  a description in the schema, so MainWP and the fleet showed a bare label for
  every field and remote management meant guessing. All 169 options now carry
  one sentence in the registry, and the settings page, the MainWP form and the
  fleet render the same text. German included.

- **Settings are grouped by what they do.** "Firewall & Bots" had become a
  drawer of twenty-one options, nine of which decide who may register an
  account. Registration defence, attack response, adaptive step-up and password
  policy each have their own section now, and the two XML-RPC switches sit side
  by side with a sentence on which one to use. No option key changed, so stored
  fleet policies and site overrides are untouched; both dashboards need one
  schema reload to show the new grouping.

- **Fourteen options gained a form in wp-admin.** They were configurable from a
  dashboard but not on the site itself, among them the audit trail switch, the
  report-queue thresholds behind the health badge, and rule synchronisation,
  which had no off switch at all.

- **The setup wizard offers the new protections.** Step 4 adds the three
  lockdown switches that suit almost any site and the sign-up rate limit; step
  5 adds the two adaptive two-factor triggers a person can judge without a
  manual. No step was inserted, so nothing renumbers.

- **The audit trail's two dormant options do something now.** IP anonymisation
  and the new-address alert shipped with the trail and had no reader at all.
  Anonymisation keeps the network and drops the host; the alert mails the
  notification recipients, rate-limited per account.

- **Hardening settings are part of the remote settings standard.** The eight
  hardening options (duration, the two failed-login clamps, the reputation
  clamp, realtime detection and the three distributed-detection limits) are
  now in the settings registry and in the JSON export, so MainWP and the cloud
  fleet can manage them. The master toggle stays local by design: its "no
  stored value" state is what turns hardening on automatically for
  Professional and higher.

- **Settings cards on the Firewall page write through the settings registry.**
  The AJAX save path of the Registration, Spam and scan cards now sanitises and
  tier-checks every value the same way the settings form, the wizard, MainWP and
  the cloud fleet do, so a plan limit can no longer be bypassed by posting the
  card directly.
- **Honeypot operators are treated as Contributor.** The `honeypot` tier was
  missing from the tier order, so every plan comparison returned false and
  honeypot sites were locked out of features their tier includes.
- **The user sitemap disappears while user-enumeration blocking is on.** The
  option is on by default, so most sites lose `wp-sitemap-users-1.xml` after the
  update; it was the one remaining published list of usernames while the same
  defence blocked `?author=` and the REST user route.
- **The decoy `.htaccess` block is removed completely when switched off.**
  Turning the decoy paths off used to leave an empty marker skeleton behind;
  both markers are now stripped.
- **`wp_login` fires after a passed two-factor challenge.** Until now the action
  only fired for logins that never saw a challenge, so the geo-anomaly sensor,
  the new-device mail, the audit trail and the 2FA reminder were blind to every
  challenged sign-in. The REST verify endpoint fires it as well, and both paths
  additionally fire `reportedip_hive_2fa_verified`.
- **The hardening score was re-balanced.** Six lockdown items joined the score,
  and the existing weights were lowered so the total stays 100; scores shift a
  few points without any setting having changed.
- **Registration rate-limit windows are capped at 60 minutes.** The shared
  per-IP attempt counter restarts every hour, so a longer window could not be
  honoured.
- **The trusted-proxy warning became a readiness issue.** Configuring a client
  IP header without proxy ranges used to be refused once at save time; it is now
  raised as a standing warning for as long as it applies.

- **A privacy request now covers the new account data.** The personal-data
  exporter gained three groups: the account block with its sign-in message and
  administrator note, the address and expiry of every active session, and the
  sign-in history the adaptive two-factor triggers keep. The session addresses
  are worth exporting separately because WordPress stores `REMOTE_ADDR` there,
  not the proxy-aware address Hive resolves. An erasure request clears the
  free-text fields and the sign-in history, keeps the block itself and reports
  that in the result: an erasure request may not become a way to lift a
  security block.

### Fixed

- The distributed-detection help texts named 5 and 20 as the defaults while
  the code used 10 and 50, and the section intro still described the
  superseded same-minute burst rule.
- Hide Login refused logged-out `admin-post.php` requests. Payment callbacks and
  other unauthenticated endpoints that post to `admin_post_nopriv_*` hit the
  block page while the feature was active.
- On Multisite, an administrator of a single site could write network-wide
  plugin settings through the admin AJAX handlers, which check
  `manage_options`. The handlers now require `manage_network_options` there.
- The Rule Sync tab showed the Tor exit-node list as a raw key without a label
  or feed column.
- The Logs page offered an `XMLRPC Abuse` filter that never matched a row: the
  sensor stores the event under its threshold name.
- Uninstalling with "delete all data" left the account-block record behind in
  user meta. Tables and options went, that one row did not, so a reinstall
  found the affected accounts still blocked.
- The three health cards on the System Status page and their status pills
  showed empty icon boxes. Their icons were filtered through `wp_kses_post()`,
  whose allowlist has no SVG elements at all, so the whole glyph was deleted on
  the way out. They use the plugin's own inline-SVG filter now.
- The setup wizard offered the administrator tick for the two adaptive
  triggers even before an administrator had passed a challenge. The value was
  dropped on save, as designed, but only after the fact and without a word.
  The wizard now disables that tick, the way the settings page always has.

## [2.1.50] (2026-08-29)

### Security

- **Floor for the reputation block threshold.** The community-confidence
  threshold can no longer be configured below 25 %, sub-floor thresholds
  blocked far more legitimate visitors than attackers (a real customer was
  rejected at 58 % confidence on a site running a lowered threshold). The
  floor is enforced in the settings registry (UI, import, cloud and MainWP
  writes all clamp), at the pre-auth enforcement read (covers values stored
  before the upgrade) and in hardening mode, whose clamp rises from 10 % to
  the same floor. Migration v16 lifts already-stored sub-floor values so
  the settings UI shows what is actually enforced. Sites that want an even
  higher floor can raise it via the new
  `reportedip_hive_reputation_threshold_floor` filter. The setup wizard's
  "High" protection preset softens from 50 % to 60 %; "Paranoid" stays on
  the floor at 25 %.

### New

- **Full IP management on WP-CLI.** Whitelist, blocks and attempt counters
  are now first-class shell commands: `wp reportedip whitelist
  <add|remove|list>`, `wp reportedip block <ip>`, `wp reportedip unblock
  <ip> [--reset-attempts]`, `wp reportedip blocked list` and `wp reportedip
  attempts reset <ip>`. Whitelisting lifts an active block automatically,
  `unblock --reset-attempts` clears the counters that would otherwise
  re-block a released address on the next request, and `block` warns when
  report-only mode swallows the enforcement. All accept CIDR ranges and the
  list commands render table/json/csv/yaml.
- **`wp reportedip status`.** One-shot overview of version, operation mode,
  tier, report-only state, block/whitelist counters, report-queue health
  and the main protection toggles (hide-login, firewall, extended
  protection guard, enforced 2FA roles).
- **WP-CLI reference in the readme.** Both readmes gained a dedicated
  WP-CLI section covering every command tree, plus an FAQ entry on
  releasing a blocked visitor from the shell.

## [2.1.49] (2026-08-26)

### Security

- **Uniform authentication error on the cloud fleet endpoint.** The signed
  `remote/settings/*` routes now return one generic `reportedip_cloud_denied`
  (HTTP 401) whether cloud management is disabled or the request signature is
  invalid, an unauthenticated caller can no longer use the response to
  fingerprint whether a site has opted into cloud management. The real reason
  is still recorded server-side as a security event. Hardening follow-up to
  the 2.1.48 cloud transport.

## [2.1.48] (2026-08-26)

### New

- **Cloud fleet management transport (Business plan).** The remote-settings
  protocol gains its second transport: reportedip.com can now read the
  settings schema, read current values and apply policy batches through
  three signed REST routes (`reportedip-hive/v1/remote/settings/schema`,
  `/get`, `/apply`). Every request carries an Ed25519-signed envelope that
  the site verifies against a bundled public key, plus a freshness window,
  single-use request ids, an audience binding to this site's host and a
  proof of the account's Community Access Key. The whole transport is
  opt-in via a new "Cloud fleet management" toggle on the General settings
  tab (default off); while enabled, outbound API requests announce the
  settings schema version and fingerprint (`X-Rip-Settings-Schema`,
  `X-Rip-Settings-Hash`) so the fleet dashboard can detect drift passively.
  Both transports now build their envelopes through shared helpers
  (`values_envelope()`, `invalid_payload_envelope()`), keeping MainWP and
  cloud responses provably identical, and the protocol document gains a
  change checklist that spells out what to touch when options change.

### Fixed

- **The "Reset API statistics" button on the dashboard works again.** Its
  click handler was only wired up on the System-Status page, so on the
  Security Dashboard, where the button actually lives, clicking it did
  nothing. The handler is now bound on every plugin page and the button
  confirms, resets and reloads as intended.
- **The admin pages no longer scroll sideways on phones.** Data tables
  become their own horizontal scroll container below 782px, card headers,
  footers and the chart period selector wrap instead of overflowing, so the
  dashboard fits a 390px viewport without horizontal body scroll.

## [2.1.47] (2026-08-26)

### New

- **Canonical settings registry.** `ReportedIP_Hive_Settings_Registry` is the
  single declarative source for the plugin's core settings: kind, range,
  allowed values, tier gate and side effects per option. The Settings API
  callbacks for those options, the setup wizard's generic field kinds and the
  settings import now all sanitize through the registry, so every writer
  behaves identically, including writers outside wp-admin, where the
  Settings API sanitizers were never registered before.
- **Remote settings management protocol (schema v1).** Three new MainWP jobs
  - `reportedip_hive_settings_schema`, `reportedip_hive_settings_get` and
  `reportedip_hive_settings_apply`, let a management dashboard read the
  settings schema, read current values and apply a validated batch with a
  per-key result (`applied`/`unchanged`/`skipped_tier`/`invalid`/
  `unknown_key`). Every sync response now carries `settings_schema_version`
  and a `settings_hash` fingerprint for drift detection. The contract is
  transport-agnostic and documented in `docs/remote-settings-protocol.md`;
  `ReportedIP_Hive_Settings_Apply` is the shared entry point for MainWP today
  and the reportedip.com management API later.
- **Option side effects fire for every writer.** Rewrite-rule flushes for
  Hide Login and frontend 2FA moved out of the Settings API sanitizers into
  `ReportedIP_Hive_Settings_Effects`, which watches the options themselves
  and runs each effect once per request, a remote or CLI write can no longer
  leave stale rewrite rules behind.

### Changed

- Hide-Login slug validation is now context-free
  (`ReportedIP_Hive_Hide_Login::validate_slug_value()`); the Settings API
  sanitizer and the wizard both delegate to it.
- Registry-managed boolean options are stored canonically as `1`/`0`
  regardless of the writer (previously raw `true`/`false` could be written by
  the settings import).

## [2.1.46] (2026-08-25)

### Fixed

- **Remote-management dashboards see plugin updates again.** Since 2.1.32 the
  update checker was only built in wp-admin, cron and WP-CLI contexts. Its
  update entry is injected into the `update_plugins` transient at read time,
  never stored, so front-end consumers of that transient went blind: MainWP,
  ManageWP and similar dashboards sync over front-end requests on `init` and
  could neither list nor install ReportedIP Hive updates. The checker is now
  built on every request again; the actual version check still runs only on
  its 12-hour schedule, so the per-request cost is a handful of hook
  registrations.

### Changed

- **WordPress auto-updates are now always on for this plugin.** A security
  plugin that lags behind its own fixes protects nobody, so releases install
  automatically without requiring the per-plugin opt-in on the Plugins
  screen (shown there as "Auto-updates enabled"). Sites that must pin the
  version can restore manual control with
  `add_filter( 'reportedip_hive_auto_update', '__return_false' )`.

- **Network activation no longer fatals when extended protection is on.** The
  activation hook rebakes the pre-WordPress guard, and the bake reads the
  trusted-proxy ranges, but the class that parses them was missing from the
  short require list activation runs with, so activating the plugin died with
  `Class "ReportedIP_Hive_Proxy_Trust" not found` and left the plugin
  deactivated. Installs that had extended protection enabled could not be
  reactivated at all after a manual deactivation. `ActivationDependencyTest`
  now fails whenever the guard bake reaches for a class activation does not
  load.

## [2.1.45] (2026-08-19)

### New

- **Every API request now identifies the installation wp.org-style.** All
  requests to reportedip.com carry a uniform User-Agent
  (`ReportedIP-Hive/{version} (WordPress/{wp-version}; https://site)`) plus an
  `X-Rip-Site` header with the announcing site URL, on Multisite the network
  home URL, since a network counts as one licensed domain. Previously only the
  relay endpoints sent the site URL and the rule sync sent a bare product
  token. The service uses this to show "X / Y domains" per plan; nothing else
  changes and older plugin versions keep working unchanged. Third-party
  services (the HIBP password check) never receive the site identity.
- **"Licensed domains" card on the Security Dashboard.** Next to the relay
  quota cards the dashboard now shows how many domains the Community Access
  Key is used on versus the plan allowance, based on the snapshot the service
  returns on key verification. An admin notice appears when the account is
  over its domain limit, with a link to the reportedip.com dashboard where
  domains can be released.

### Changed

- **Privacy disclosures updated everywhere the transmission is described.**
  The mode selector, the setup wizard's connect step, the suggested
  privacy-policy passage (Tools → Privacy) and the readme now state that
  Community-mode requests carry the installation identity, and, just as
  explicitly, that visitor-related data stays limited to the IP address and
  event type of detected threats.

### Fixed

- **Release highlights stopped mid-sentence.** The banner rendered whatever
  the feed sent, and a row that had been shortened upstream ended at an
  arbitrary character with nothing to show for it, so "The IP gate" read like
  the whole sentence. Over-long rows are now cut at the last sentence end that
  fits, at a word boundary otherwise, and always close with an ellipsis. The
  server side of the feed was fixed in the same pass, so highlights arrive as
  whole sentences again.

## [2.1.44] (2026-08-18)

Findings of a full-codebase security and correctness audit. Every item below
was verified against the running code before it was changed, and each carries
a regression test.

### Security

- **`admin-ajax.php` was outside the block gate and the firewall.** The IP gate
  stepped aside for any AJAX request and the WAF engine for anything
  `is_admin()`, which includes `admin-ajax.php` and `admin-post.php`. Both
  serve every `wp_ajax_nopriv_*` action a site has registered, so a blocked
  address kept full access and its request body was inspected by neither
  layer, the pre-WordPress guard skips body inspection whenever a login
  cookie is merely present, and that cookie cannot be verified before
  WordPress loads. Only WP-Cron stays exempt now, and anonymous requests to
  those endpoints are inspected. AJAX callers receive JSON rather than the
  themed 403 page.
- **One firewall exception could mask every rule behind it.** The engine
  stopped at the first matching rule and only then tested it against the
  exceptions. Appending a fragment that matched an excepted rule therefore
  carried a payload past the whole scan. The check now runs inside the loop
  and keeps scanning, matching the guard.
- **A malformed prefix made the guard match every address.** In the
  pre-WordPress matcher a range such as `10.0.0.0/-1` produced a zero mask and
  matched everything, so a single malformed whitelist row would have waved
  every request through before WordPress loaded. A new differential test now
  pins the guard's verdict against the engine's across IPv4, IPv6,
  partial-byte masks, cross-family pairs and malformed input.
- **Percent-encoded probes bypassed three sensors.** `sanitize_text_field()`
  deletes every `%XX` sequence, so `/wp-login%2Ephp` reached the hidden-login
  check as `/wp-loginphp` and the login form was served anyway, while
  `/%2Eenv` missed the honeypot signature as the server delivered the file.
  The hidden login, the scan detector and the decoy paths now read the raw URI
  and decode it once. The firewall engine resolved its own path bare, so
  `//shop/checkout` reached the exception check as `/checkout`, an exception
  scoped to that prefix would have skipped inspection entirely for a request
  the server sends elsewhere. All of them share one resolver now, which
  collapses repeated leading slashes before parsing and never after: folding a
  decoded `%2F` would merge segments the web server keeps apart.
- **A submitted 2FA method was never checked against the user's factors.** The
  login challenge passed it straight to the verifier, so a method the site
  policy no longer permitted still signed the user in whenever its secret had
  been left behind. Enrolment accepted disallowed methods too, which let a
  flag be written that went live the moment an administrator re-enabled it,
  and burned managed relay quota on the way to being refused.
- **TOTP codes were not single-use.** A code captured in transit stayed valid
  for the rest of its window and replayed in a parallel session. The accepted
  time step is now recorded and every step up to it refused (RFC 6238 §5.2).
- **Cross-origin logins through the 2FA REST routes.** Both endpoints end in
  `wp_set_auth_cookie()` and cannot carry a nonce, so a cross-site form post
  could log a visitor's browser into an attacker's account. Cross-origin calls
  are refused; native and server-side clients are unaffected.
- **Blocks and unblocks took up to five minutes to apply.** The access-verdict
  cache was only ever cleared by the auto-block path, so with a persistent
  object cache a manually blocked address kept browsing and a released visitor
  kept seeing the 403. Lifting a CIDR block or letting a whitelist entry expire
  also left the pre-WordPress guard enforcing the old state until an unrelated
  rebake happened.
- **A trusted client-IP header without trusted sources** is accepted from any
  peer, which lets anyone reaching the origin forge their address. The
  behaviour is unchanged for compatibility, but saving that combination now
  warns.

### Fixes

- Replacing an authenticator overwrote the working secret before a single code
  had proved the new one arrived; abandoning that flow locked the user out.
  The new secret now waits until it is confirmed.
- Two queue workers could claim the same rows and send a report twice,
  spending the community quota twice.
- Searching the API queue for anything starting with s, d or f returned
  nothing: an already-prepared clause was prepared a second time and the LIKE
  pattern's `%` was read as a placeholder.
- Log anonymisation could spin for its full time budget without anonymising
  anything when the underlying write kept failing.
- The pre-WordPress guard could hit an uncatchable memory fatal, a site-wide
  500 from the one component that must always fail open, if its header was
  corrupt. Rewriting its blocklist took no lock, so a block written at the same
  moment was lost.
- Five cron handlers caught `Exception` where a sixth caught `Throwable`; an
  `Error` escaped them and killed the whole tick.
- Clearing the reputation cache did nothing at all under Redis or Memcached.
- SMS codes re-armed their full lifetime on every wrong guess. Comment spam
  behind a proxy was attributed to the edge address, which both reported
  infrastructure to the community feed and left the actual spammer uncounted.
- Removing a method from the site policy silently dropped the second factor of
  everyone who used only that one; it is now logged.
- Unblocking an address that carried no active row reported failure for what
  is the requested state.

### Changed

- Inline option fallbacks that contradicted the canonical defaults registry
  are aligned, and a test now fails when a literal drifts from it again.
- Cache generations are stamped with the time of the flush instead of being
  incremented, so two concurrent flushes can no longer lose one another's
  invalidation, and both generation options are seeded, an unseeded one cost
  a database query on every request.
- The 42 AJAX handlers shared one permission guard instead of repeating it
  with three different error payloads.

## [2.1.43] (2026-08-14)

### Changed

- **Documentation.** Corrected the contact domain in two historical
  changelog entries (reportedip.de to reportedip.com). No code change.

## [2.1.42] (2026-08-14)

### Fixes

- **Failed XML-RPC app-password logins no longer count twice.** One wire
  attempt fired both the application-password sensor and the generic
  failed-login listener, each writing its own threat row and attempt count.
  a botnet doing 150 attempts per IP showed as 300 in Top Attackers and all
  threat analytics. The application-password sensor now claims the attempt
  (a request-scoped counter, so XML-RPC multicall batches dedup exactly) and
  the generic listener stands down for the duplicate row and `login` bucket.
  Password-spray recording keeps running, and both coordinated-attack windows
  now count `app_password_failed` rows alongside `failed_login`, so deduped
  floods stay fully visible to hardening detection.

### Changed

- **Logs filter knows App Password Failed.** The event-type dropdown on the
  Activity tab gained an option for `app_password_failed`, which was
  previously logged but not filterable.

## [2.1.41] (2026-08-14)

### New

- **Tor exit-node blocking (Professional).** An opt-in toggle on the Protection
  tab rejects login attempts from known Tor exit nodes. The exit-node list
  arrives as a new signed `tor_exits` ruleset through the regular rule sync and
  is refreshed twice a day server-side, so it stays current as nodes rotate;
  the community `isTor` flag covers addresses the list has not caught up with
  yet. Blocks are temporary (24 hours by default, filter
  `reportedip_hive_tor_block_hours`) and are never reported to the community.
  operating an exit node is not abuse evidence.
- **Trusted-proxy source ranges.** The trusted IP header is now only honored
  when the connecting peer is one of the proxy addresses you declare
  (IP/CIDR list under Settings → General). Without the list, anyone connecting
  directly to the origin could spoof the header and impersonate a whitelisted
  address or shed a blocked one. Empty list keeps the previous behavior. The
  same range check is baked into the pre-WordPress guard, which now also
  applies the public-address requirement to header candidates (closing a
  parity gap with the in-WordPress resolver).
- **Security widget on the WordPress dashboard.** Attacks blocked in the last
  30 days, blocks today, active IP blocks, protection layers and the detection
  score, right on wp-admin's front page, with deep links into the plugin. On
  Multisite the widget appears on the network dashboard and, for super admins,
  on sub-site dashboards with network-wide numbers.
- **"What's new" banner after updates.** After an update, plugin pages show a
  one-time dismissible summary of the release highlights, fetched from the
  reportedip.com release feed. Dismissal is per user; the banner never blocks a
  page when the feed is unreachable.
- **Never-block veto for community-verified infrastructure.** When the
  reputation service marks an address as curated infrastructure (search-engine
  crawlers, major CDNs, monitoring fleets), Hive no longer writes a local
  block for it, neither from the reputation path nor from the auto-block
  ladder, and logs `infrastructure_spared` instead. Reports still go out:
  blocks are consequences, reports are evidence.
- **Detection hook for integrators.** `reportedip_hive_threshold_exceeded`
  fires on every confirmed sensor detection regardless of the auto-block and
  reporting settings, giving webhook/SIEM/Slack integrations one stable attach
  point. The documented `reportedip_hive_report_queued` action now actually
  exists (it fires once per report that enters the API queue), and the block
  page gained `reportedip_hive_access_denied` plus a
  `reportedip_hive_blocked_page_strings` filter for white-label text overrides.
- **IP addresses link to the community.** Every IP in the logs, blocked,
  whitelist and top-attackers tables now carries copy, internal-lookup and an
  external link to its public reportedip.com profile page; top attackers
  gained inline Block/Unblock actions.
- **Richer IP lookup.** The lookup tab now shows ISP, ASN, usage type, domain,
  distinct reporters and last-reported time, flags Tor exit nodes and
  community-verified infrastructure, offers Block/Whitelist quick actions on
  the result card, and announces results to screen readers.
- **`wp reportedip lookup <ip>`.** The IP lookup as a WP-CLI command with
  table/json/csv/yaml output.
- **Add-my-IP helper on the whitelist form.** One click whitelists your
  current address, for IPv6 it prefills the /64 network, so rotating
  residential prefixes stop locking their owners out. Blocking your own
  current IP now asks for confirmation first.
- **Log forensics.** The event log gained a date-range filter and a duration
  choice for the block-from-log row action (previously fixed at 24 hours).

### Fixes

- **Notification emails: header title was invisible in several clients.** The
  header cell carried its color only as a CSS gradient. GMX Webmail and Outlook
  for Android drop `linear-gradient()`, leaving white header text on a white
  cell, the site name was unreadable, and spam filters scored the message with
  `HTML_FONT_LOW_CONTRAST`. The header now sets a solid indigo background
  (`bgcolor` attribute plus `background-color`) and keeps the gradient as
  progressive enhancement; the call-to-action button uses the same technique.
  The inline SVG logo was removed as well, GMX and Outlook do not render inline
  SVG in email and produced stray artifacts instead. Reported by Benjamin Grösch.
- **Race-safe attempt counters.** `track_attempt()` is now a single atomic
  upsert on a unique `(ip_address, attempt_type)` key (schema v15, with
  duplicate-row cleanup), so parallel failed-login bursts can no longer lose
  counts to read-then-update races.
- **Rate-limit back-off is scoped per endpoint.** A 429 on the report path no
  longer pauses reputation lookups (and vice versa); the report path now
  actually honors Retry-After, which it previously ignored.
- **Reputation cache respects verbosity and your own reports.** A non-verbose
  cache entry no longer satisfies a verbose lookup, and a successful own
  report invalidates the cached reputation for that IP instead of serving
  up-to-24-hour-old data.
- **CIDR ranges accepted in the manual block form.** The enforcement layers
  supported CIDR blocks since 2.1.32; the form's validation now does too.
- **Multisite: blocked-page contact URL resolves network-wide.** The template
  read a per-site option on Multisite and came up empty; it now routes through
  the option router.
- **WooCommerce-only settings grey out without WooCommerce.** The WooCommerce
  login monitor on the Protection tab and the storefront-2FA card in the setup
  wizard are now disabled with an explanatory note when WooCommerce is not
  installed, instead of presenting a toggle that cannot do anything. Thanks to
  Benjamin for reporting.
- **2FA emails stay readable in GMX Webmail and Outlook for Android.** Both
  clients strip CSS gradients and inline SVG, which left the white header
  title and button label on a white background. Header and button now carry a
  solid `bgcolor` fallback (the gradient stays as progressive enhancement) and
  the footer text color meets contrast requirements.

### Changed

- **API status strip on the Security Dashboard** summarizes connection, quota
  (with reset countdown) and rate-limit state in one glance, from cached data
  only.
- **Daily quota display stays fresh between cron runs** by reading the
  X-RateLimit headers the API already sends on every response.
- **Accessibility.** Focus rings survive Windows High Contrast, a
  forced-colors and a reduced-motion block cover the admin design system,
  icon buttons meet 40px touch targets on coarse pointers, and AJAX
  notifications are announced via a polite live region. Roughly 90 previously
  hardcoded admin-JS strings are now translatable.

## [2.1.40] (2026-08-13)

### Security

- **A crawler user-agent nobody can verify no longer buys an exemption.** The
  allowlist carries 71 user-agent tokens, the `bot_signatures` ruleset carries
  a handful of rules. For every token in between, the verifier returned
  `unmatched`, and `is_exempt_crawler()` treated anything short of a confirmed
  `fake` as a pass. Claiming to be GPTBot, anthropic-ai, Amazonbot,
  FacebookBot, PerplexityBot or UptimeRobot was therefore enough to sit out
  the block ladder and stay out of the community reports, the WAF still
  answered each individual request, but the offender was never laddered and
  never reported. Observed on a production site: 47 blocks skipped in three
  days, every one of them for a request probing `/.env`, `/config.php.bak` or
  `/ssl/server.key` from a cloud range that belongs to nobody the user-agent
  claimed to be. An exemption now requires a rule that ships an actual
  verification signal (a reverse-DNS suffix or an official IP range) and a
  verdict that is not `fake`. A resolver outage still fails open, but only for
  a crawler the ruleset can genuinely check. Same bug class as the `WordPress`
  token removed in 2.1.27, one level up.

- **Unambiguously malicious requests revoke the exemption outright.** The
  central guard knew only one exception, credential events. So a honeypot hit
  the scan detector had deliberately kept out of the allowlist, and a WAF hit
  on a traversal or webshell rule, were both waved through one layer below,
  contradicting the documented design. Honeypot paths, decoy paths and the
  payload rule groups (path traversal, file probe, command and PHP injection,
  webshell, Log4Shell, XXE, SSTI, NoSQL, CRLF, SSRF) now deny the exemption and
  are logged as `bot_exemption_denied`, throttled to one entry per IP and event
  per hour. SQL-injection and XSS groups deliberately keep the normal ladder:
  search terms and editor content do trip those patterns, and a customer
  searching a product code must not be locked out over it.

- **Payload rule groups block on the first hit.** The default WAF threshold of
  three exists so a false positive costs the offending request and nothing
  more. The groups above have no false-positive surface worth protecting, so
  waiting for two more attempts only gave the scanner a head start. Filterable
  via `reportedip_hive_waf_immediate_block_groups`.

- **Sensitive REST routes and REST user enumeration lost their crawler pass.**
  The REST monitor's exemption also covered `/wp/v2/users` and
  `/wp/v2/comments`, and the enumeration sensor exempted every vector rather
  than the author archive it was written for. Both now match their own
  documentation.

### Changed

- The bundled bot baseline gained Baiduspider, LinkedInBot and Amazonbot, all
  verifiable by reverse DNS alone, so free installs keep a meaningful set of
  checkable crawlers under the stricter rule.

- A cached bot verdict keeps the reason it was reached instead of reporting
  `cached`, so the audit log stays readable for the full cache lifetime.

## [2.1.39] (2026-08-13)

### Security

- **The bundled rulesets were missing from every release build.** The release
  workflow staged `includes`, `admin`, `assets`, `templates` and `languages`,
  but not `data`, which is where the four baseline rulesets live. In an
  installed copy `Rule_Sync::load_baseline()` therefore found no file and
  returned an empty set, so `WAF::get_active_rules()` was empty and the
  firewall returned before inspecting anything. The bot signatures and the
  disposable-domain list were empty for the same reason; the scan detector
  kept working from its compiled-in path constant and only lost the extra
  baseline paths. Installs that sync a ruleset from the API were unaffected, because a
  stored ruleset replaces the baseline rather than merging with it, which is
  precisely why this stayed invisible: the connected installs that get looked
  at were fine, while every local-mode and unconnected install ran an inert
  firewall. Both the release workflow and the local build now stage `data`
  and abort if any of the four baselines is absent from the staged tree.

- **WAF: markup-injection signatures (CVE-2026-64638 / XSS2Shell).** The two
  existing cross-site-scripting rules both look for injected *code*, either a
  `<script>` tag or an `on...=` event handler. The login-screen chain published
  on 2026-08-06 needs neither. It smuggles plain HTML past `strip_tags()`
  through a sanitiser parser differential (`< area` is text to `strip_tags()`
  but an `<area>` element to KSES) and lets an `id` attribute clobber a
  JavaScript global, so WordPress' own bundled scripts carry the payload.
  Four Paranoia-Level-1 rules close that surface on every plan:
  `waf_xss_login_markup` rejects a `log` / `user_login` value containing an
  angle bracket (`sanitize_user()` strips those, so such a value is never
  legitimate), `waf_xss_tag_differential` detects the clobbering primitive
  itself and therefore covers the whole bug class rather than one advisory,
  and `waf_xss_jsonp_some` / `waf_xss_jsonp_sink` cover the
  Same-Origin-Method-Execution escalation through the REST JSONP callback.
  Measured against 12 attack variants and 34 legitimate requests: 12 blocked,
  0 false positives. The rules run at both firewall layers, so the
  pre-WordPress guard rejects the request before WordPress loads.
  This is defence in depth, not a substitute for the fix. WordPress 7.0.3, or
  the patched release of the branch in use, remains required.

## [2.1.38] (2026-08-12)

### Fixes

- WP-CLI: `wp reportedip 2fa enable --method=totp` without `--secret` used to
  flag the method without storing a secret, leaving the user with an
  Authenticator tab that could never verify. It now generates a secret and
  prints it together with the otpauth:// URI (existing secrets are kept on
  re-runs), and a supplied `--secret` is validated as Base32 before storage.
- 2FA challenge: submitting the email or SMS panel before a code was
  requested now triggers the code send (the input field then appears)
  instead of rejecting the submit with an "enter the code first" error
  that referenced a field which was not visible yet. The security-key
  hint in the empty-code message is only shown when the account actually
  has a passkey tab on the challenge.

## [2.1.37] (2026-08-06)

### Changed

- **Domain move to reportedip.com.** All links, the API endpoint default,
  the relay/rule-API service URLs and the contact addresses now point at
  reportedip.com instead of reportedip.de. The old domain keeps a permanent
  redirect, so existing installs continue to work either way.
- Migration v14 rewrites a stored API endpoint that still equals the old
  default (`https://reportedip.de/wp-json/reportedip/v2/`) to the new
  domain; custom endpoints are left untouched.

## [2.1.36] (2026-08-05)

Consolidates the 2.1.33–2.1.35 development stages into one release: official
hardware security-key (YubiKey) support and the rebuilt profile 2FA section.

### New

- **Official YubiKey / hardware security-key support.** All three challenge
  surfaces (wp-login, WooCommerce storefront, password-reset gate) render the
  same shared WebAuthn panel and can complete a full ceremony. Ed25519
  (EdDSA, COSE -8) is offered and verified when libsodium is available, the
  preferred algorithm of YubiKey firmware 5.2+. Ceremony timeout raised to
  120 s for NFC taps; `userVerification` defaults to `discouraged` per Yubico
  guidance so fresh keys never trigger a FIDO2-PIN prompt (raise via the
  `reportedip_hive_webauthn_user_verification` filter, then also enforced
  server-side).
- **Security-key manager on the user profile.** Register multiple keys
  (primary plus backup), name, rename and remove them individually, see when
  a key was added and last used. The profile flow offers "Security key
  (USB / NFC)" or "This device" as a WebAuthn hint so Chrome and Edge open
  the right dialog directly; the onboarding wizard asks for an optional key
  name. Removing the last key disables the method through the normal disable
  path.
- **Automatic key-model detection.** Registration requests direct
  attestation, extracts the AAGUID and shows the detected model ("YubiKey 5
  Series with NFC", "Windows Hello", ...) under the key name. The bundled
  registry covers the full Yubico range plus the major passkey platforms.
  Display-only and fail-open: a missing or unverifiable attestation never
  blocks registration. Packed attestation statements are signature-verified
  and the result stored on the credential.
- **Email notifications for key lifecycle events**: key registered, key
  removed, and a sign-in blocked for a non-advancing signature counter
  (possible cloned key). The clone warning reaches every tier.
- **Profile 2FA section rebuilt for end users.** Design-system cards with a
  plain-language intro and one row per sign-in method (authenticator app,
  passkey/security key, email code, SMS) with a lay description, an
  Active/Default badge and inline actions. Methods can be added at any time,
  not only while 2FA is still off, and every enrolment surface (profile,
  onboarding wizard, WP-CLI, key manager) routes through one shared
  activation path.
- **Default sign-in method is user-selectable.** Every active method row
  offers "Make default"; the chosen method is asked for first on the login
  challenge. New AJAX endpoint `set_primary_method` plus
  `Two_Factor::set_user_method()` with an active-method guard.
- **SMS management in the profile.** SMS 2FA can be set up directly on the
  profile page (number, consent, code verification), and an active number
  can be changed. A changed number only replaces the verified one after the
  new number confirmed a code, so a typo can no longer break the method.
- Single methods can be removed individually ("Remove"), with a clear
  warning when the last method would turn 2FA off entirely. Email setup uses
  an explicit "Send code" step like SMS.
- New filters `reportedip_hive_webauthn_rp_id` (subdomain-multisite escape
  hatch) and `reportedip_hive_webauthn_allowed_origins`; the origin check
  also accepts the site_url() host for split-host installs.

### Fixes

- **The WooCommerce frontend 2FA challenge can complete a passkey login
  again.** The storefront challenge rendered a "Passkey" tab whose panel did
  not exist, so customers whose only second factor is a passkey could not
  sign in there.
- **The password-reset gate can verify a security key.** It offered WebAuthn
  as an eligible method but rendered only a text input and loaded no ceremony
  script. The gate now runs the full assertion ceremony; the browser is bound
  to the reset identity via a short-lived server-minted token, never via URL
  parameters.
- A cloned or rolled-back authenticator can no longer reset the signature
  counter: an assertion whose counter does not advance is rejected and logged
  (`2fa_webauthn_counter_regression`). Counter-less platform passkeys keep
  working. Assertions and registrations without the user-presence flag are
  rejected (WebAuthn section 7.2).
- The WebAuthn login AJAX endpoints sit behind the same per-IP lockout ladder
  as the challenge form, closing a rate-limit bypass; registration options
  are throttled per user. The EC2 COSE path verifies the P-256 curve, client
  transport hints are whitelist-filtered, and the CBOR decoder rejects
  truncated, indefinite-length, tagged and float input with clean errors and
  a nesting-depth cap.
- Adding a second 2FA method no longer overwrites the user's default method
  and no longer silently regenerates existing recovery codes (previously the
  TOTP confirm endpoint did both).
- Starting a TOTP setup no longer silently replaces an already confirmed
  authenticator secret; re-setup requires the explicit "Set up again" action.
- The design-system stylesheet now loads on the profile page, so the 2FA
  section and the security-key manager render styled there.
- Touching a YubiKey outside an active ceremony no longer produces confusing
  errors: typed Yubico-OTP input is detected and answered with guidance, and
  an empty challenge submit re-arms instead of failing.
- The WAF drop-in sync no longer prints PHP warnings (and breaks admin
  redirects with "headers already sent") when `wp-content` or the config
  files are not writable, every guard/blocklist/directive write probes
  writability first and degrades fail-open, surfacing the state through the
  Firewall-page health check.
- Three stray German strings in the WebAuthn class are now English and
  translatable.

### Changed

- **Advanced Security Keys are a Business-plan feature.** One security key or
  passkey per account stays free on every plan, enrolment, login on all
  three challenge surfaces, rename/delete and the cloned-key warning mail
  included. The Business plan adds multiple keys per account, automatic model
  detection via attestation and the key-lifecycle email alerts. Enforced
  server-side in the registration endpoints (`webauthn_advanced` in the
  feature matrix); free-tier registrations request `attestation: 'none'` so
  no consent prompt appears for a feature the tier does not include.
- Registration no longer requests a discoverable credential
  (`residentKey: 'discouraged'`): enrolling a YubiKey no longer consumes one
  of its limited passkey slots. Existing discoverable credentials keep
  working. New registrations emit an opaque random user handle; assertions
  accept both handle formats.
- `wp reportedip 2fa enable --method=webauthn` refuses to flag the method for
  a user without a registered key (lockout footgun); `--force` overrides.
- Fresh installs now allow all four 2FA methods by default
  (`totp, email, webauthn, sms`, SMS becomes usable once a relay-capable
  plan is connected). Existing sites keep their stored selection.
- User-facing naming unified to "Passkey / Security key"; the setup wizard,
  onboarding cards and profile labels mention YubiKey (USB-C / NFC)
  explicitly. Security-key error messages now say what to do, including the
  NFC tap guidance.
- Every admin page footer and the profile 2FA section carry a secured-by
  note linking the reportedip.de community network.
- README rewritten around the current 2.1 feature set (two-layer firewall,
  MainWP bridge, profile self-service, measured 2.1.32 performance numbers,
  WordPress 5.9 minimum); readme.txt and the FAQ describe the supported
  hardware keys and the free-vs-Business split. New hardware test matrix
  under `docs/webauthn-hardware-test-matrix.md`.

## [2.1.32] (2026-08-05)

### Changed

- **One query instead of thirty-six.** On single-site installs WordPress
  stores every network-routed option with `autoload=no`, so each of the
  plugin's ~36 option reads on an anonymous front-end request cost its own
  `SELECT`. All small plugin options are now primed into the request cache
  with a single query. Measured: 36 → 11 plugin queries per request.
- **The blocklist answers from an 8 KB header.** The pre-WordPress guard used
  to read the whole blocklist file (up to 1 MB) on every PHP request just to
  answer "is this one IP blocked?". The file now carries a fixed-width header
  with a membership bitmap; a clean request reads only the header, a hit
  block-reads the affected region. Appends dedupe per IP but still extend a
  block when the escalation ladder lengthens it. The format is compatible in
  both directions with older guards and older files.
- **Request bodies are read only when a rule inspects them.** Both WAF layers
  skipped straight to a 64 KB `php://input` read on every request, including
  plain GETs. The read now requires an active body/all rule and an actual
  request body, baked identically into the guard.
- **The dashboard stopped doing its analytics twice.** `get_threat_analytics()`
  is cached for five minutes (plus per-request), WAF hit groups aggregate in
  SQL instead of decoding up to 5000 longtext rows in PHP, and the cache-info
  panel lost its unindexable self-join. Dashboard TTFB measured 920 ms → 278 ms
  on a 500k-row logs table.
- **Retention cleanup runs in chunks.** The nightly anonymisation selected the
  whole 7–30-day band with no LIMIT, including rows it had already anonymised
  on earlier runs, and issued one UPDATE per row. Both the anonymisation and
  the retention DELETEs now run in bounded chunks under a 20-second budget.
- **Index set rebalanced (schema v13).** New covering index
  `logs (event_type, created_at, ip_address)` carries the coordinated-attack
  window aggregate index-only; new `api_queue (ip_address)` carries the
  duplicate-report checks. Three write-only indexes on `logs` are dropped.
- **Feature texts load lazily.** The feature matrix carried 50 `__()` calls
  that pulled the full translation file into every anonymous front-end request
  on localised sites. Labels now translate only where they are rendered.
- The update checker is built only in wp-admin, cron and WP-CLI.
- The report queue bounds each batch to four minutes and 10-second POSTs so a
  slow service can no longer outlive the queue lock.
- `is_blocked()` is memoised per request and the plugin cache group is
  registered network-wide.

### Fixes

- **Range blocks now actually block.** `is_blocked()` compared the client
  address to the blocklist by equality only, so a CIDR entry such as
  `203.0.113.0/24` was enforced solely by the pre-WordPress guard, which is
  off by default. On a standard install the admin UI listed the range as an
  active block while every address inside it was let through. The engine now
  matches ranges the same way the whitelist always has.
- **Blocked HTTP/1.0 clients no longer hang for five seconds.** The guard's
  refusal hardcoded `HTTP/1.1` into the status line, which left HTTP/1.0
  connections waiting for the server's keep-alive timeout. The refusal now
  mirrors the client protocol and closes the connection.
- **A momentarily unwritable queue directory no longer silences the guard for
  good.** If the directory could not be written at the moment the guard was
  generated, an empty queue path was baked in and every later hit was dropped
  without a trace, the firewall kept blocking but reported zero activity,
  while the admin page (which re-checks writability live) showed logging as
  healthy. The paths are now always baked; the guard's own write stays
  fail-soft and recovers as soon as permissions allow.
- **Extended protection installed over WP-CLI is no longer inert.** WP-CLI has
  no web SAPI and no `SERVER_SOFTWARE`, so server detection fell through to
  "unknown" and `sync()` wrote the guard file but never the directive that
  loads it. Sites provisioned entirely over the command line (MainWP, deploy
  scripts) reported the drop-in as enabled while nothing ran until someone
  opened wp-admin. The verdict from real web requests is now remembered and
  reused for headless runs.
- The schema self-check covered only six of the nine plugin tables, so a
  missing trusted-devices, audit-log or WAF-exceptions table read as "schema
  complete" and the repair path never ran.
- The daily cleanup no longer calls `update_daily_stats()` with a stat type
  that does not exist.
- Expired ETag response-cache transients are now removed by the cache cleanup;
  previously they accumulated in `wp_options` indefinitely.

## [2.1.31] (2026-08-04)

### Changed

- **A burst now buys ladder rungs.** The escalation ladder counts block
  *events*, not offences, so an attacker who tripped the threshold once and
  kept firing landed on the same rung as one who stopped: every later offence
  hit an already-blocked IP and the tracker returned early. Observed in the
  field, a bot fired 60 rule violations in ten seconds and earned the same
  five minutes three violations would have, then came back. The volume behind a
  block is now weighted directly: five times the threshold skips one rung, ten
  times skips two, twenty-five times skips three. The cap is still the last
  rung, and the bonus adds to the block history rather than replacing it.
- **Repeat offences against one rule are imported as a single event.** A
  scanner sweeping twenty spellings of the same endpoint produced twenty
  near-identical log rows, which buried every other finding on the Firewall
  page and let one ten-second burst dominate the 30-day statistic. Hits from
  the same IP against the same rule now arrive as one row carrying the offence
  count and a sample of up to ten distinct targets. Every offence still counts
  toward the ladder, so aggregation costs no enforcement.

### Fixes

- **The server can no longer block itself.** Cache-preload crawlers (WP Rocket
  and friends), WP-Cron loopbacks and REST self-requests connect back through
  the site's public URL, so their REMOTE_ADDR is the server's own public
  address, and the burst sensors treated that address like any attacker.
  Observed in the field: a Multisite auto-blocked its own IPv6 for seven days
  over "REST API abuse", the pre-WordPress guard enforced the block before any
  path exception, and every cache-preload request from that moment answered
  403 while the address was also reported to the community API against the
  site's own reputation. The automatic pipeline now stands down for the
  server's own addresses, loopback, the interface address the request arrived
  on, and everything the site hostname resolves to (six-hour DNS cache,
  extensible via the `reportedip_hive_own_server_ips` filter for multi-node
  setups). Averted decisions are logged as `own_server_ip_block_averted`, rate
  limited to once per hour per IP/event pair. An upgrade migration lifts
  self-blocks that are already active, including the pre-WordPress blocklist
  file. Manual blocks and the whitelist are untouched.
- **Two drains can no longer import the same hits twice.** Rotating the queue
  file is atomic, importing it was not: the queue cron and an admin page view
  could pick up the same rotated file and write every hit, and every offence
  behind the block ladder, a second time. The drain now takes the same kind of
  mutual-exclusion lock the API queue worker uses.
- **The decoy path block no longer claims to be active on nginx.** The status
  read the PHP SAPI to decide whether `.htaccess` applies, and a FastCGI SAPI
  was counted as Apache. nginx serves PHP through FPM just as Apache does, so
  every nginx site was told its rewrite block was "Active" and "auto-managed",
  and the Server Setup tab even said no manual step was needed, while nginx
  had never read the file. The check now goes by the web server itself, so
  Apache and LiteSpeed keep the auto-managed block (including Apache behind
  php-fpm), and nginx is told plainly that the PHP sensor covers every request
  reaching WordPress while a bait file sitting on disk needs one of the nginx
  snippets. Detection of the pre-WordPress guard is untouched: `.user.ini` is
  read by PHP regardless of the web server, so keying that on the SAPI stays
  correct.

## [2.1.30] (2026-07-30)

### New

- **Extended protection now enforces IP blocks too.** The guard knew the WAF
  rules and the whitelist, but not the block list, so an IP the plugin had
  just banned still reached WordPress on every request and was only stopped
  there. Active blocks are now mirrored into a protected side file that the
  guard consults before any rule runs: a new block takes effect within the same
  request, an expired or lifted one stops applying immediately, whitelisted IPs
  still outrank everything, and CIDR ranges are carried in the guard itself.
  Blocks are enforced even when rule inspection is switched off, because they
  come from the auto-block ladder rather than from the WAF. The guard also
  honours the global report-only switch now, which previously stopped at the
  WordPress layer.
- **Extended protection now records what it blocks.** The pre-WordPress guard
  runs before WordPress exists, so it could neither log nor escalate: it
  answered the request with a 403 and forgot it. Because it evaluates the same
  rules as the in-WordPress engine, it also intercepted every request that
  engine would have logged, so a site running extended protection reported
  zero WAF hits no matter how much it blocked, repeat offenders were never
  laddered into an IP block, and nothing was shared with the community. The
  guard now appends each hit (rule, group, matched fragment, path, method,
  user agent, UTC timestamp) to a queue file under `uploads/reportedip-hive/`,
  and WordPress imports it on the next admin request or queue cron. Imported
  hits carry the time the request actually happened, not the time of import.
  The queue is size-capped, rotated atomically before reading, shielded from
  HTTP by a deny rule plus a per-site token in its file name, and its
  writability is reported on the Firewall page, a guard that cannot record
  would otherwise look exactly like a site under no attack.

### Fixes

- **The setup wizard opens again after activation on busy sites.** The
  activation marker is consumed exactly once, and any request passing through
  `admin_init` consumed it, including `admin-ajax.php`, which fires that hook
  just like a real page. On a WooCommerce store the Action Scheduler queue
  runner or Heartbeat regularly won that race, swallowed the marker and
  received a redirect no browser ever followed, so the wizard silently never
  appeared. Background requests (AJAX, cron, REST, XML-RPC, WP-CLI, non-GET)
  now leave the marker untouched.
- **The Firewall page counts detected scans again.** The overview counter and
  the log filter looked for the event type `scan_404`, which nothing writes:
  the detector funnels 404s through the shared attempt tracker, which logs
  `scan_404_threshold_exceeded` once the burst threshold is crossed. Both now
  read the type that is actually stored, so a blocked scanner shows up instead
  of a permanent zero.
- **Failed-login, comment-spam, XML-RPC and successful-login entries show the
  right time.** Those four writers stamped their `timestamp` detail with the
  site-local clock while everything else stores UTC. The renderer converts
  stored values from UTC to site time, so on a German install the detail read
  two hours ahead of the row it belonged to. The redundant stamps are gone;
  the logger's UTC one is the single source.
- **Coordinated-attack logs no longer claim the attack happened in 1970.** The
  distributed detector labels its window with a bucket index
  (`rolling-60m-29421`), not a date, and the log table pushed that label
  through a datetime formatter, `get_date_from_gmt()` answers an unparseable
  string with the Unix epoch, so every distributed detection printed
  "1. January 1970 0:00" as its time window. The label is now resolved back
  into the timespan it stands for ("2026-07-29 09:00 to 10:00 (60 min rolling
  window)"), and `format_local_datetime()` returns an empty string instead of
  the epoch for anything it cannot parse, so the raw value is shown rather
  than a wrong date. The admin-bar node and the hardening banner use the same
  helper, so all three surfaces now agree.
- **`Hardening expires at` is a time again, not a raw Unix timestamp.** The
  value is stamped as an integer and was printed verbatim (`1785314321`). It
  now renders in the site timezone like every other logged datetime.
- **`Anonymized at` respects the site timezone.** The retention sweep stamps
  it in UTC; the log table printed it unconverted, so it read up to a full
  timezone offset earlier than the event it belonged to.
- **`API health degraded` stops repeating for an outage that is already
  over.** The health window is sized in calls (the last 50), not in time. A
  site that talks to the API twice an hour needs more than a day to flush it,
  so a four-hour outage held the success rate under the threshold long after
  the API had recovered, and the warning re-fired every hour against a fault
  nobody could act on any more. Degradation now additionally requires a
  failed call within the last three hours: a running outage keeps producing
  those and still warns on the first sweep, while a finished one goes quiet
  three hours after its last failure instead of the next day. The measured
  success rate and the health score are unchanged, only the alarm condition
  is.

## [2.1.29] (2026-07-29)

### New

- **Author archive pages can be kept public.** The user-enumeration sensor
  treated `?author=5` and the pretty `/author/<slug>/` archive as the same
  attack: both were answered with a 404 and both counted toward the auto-block
  ladder (default 5 probes in 5 minutes). Only logged-in users, whitelisted IPs
  and verified crawlers were exempt, so on a site that links to author pages a
  regular reader clicking five of them was blocked and, in Community mode,
  reported. The new **Keep author archive pages public** switch
  (Protection → Detection, off by default so nothing changes on update)
  separates the two: the archive renders normally and stops counting, while
  `?author=5` keeps its 404 and keeps counting. The numeric form is the actual
  leak, it maps a user ID to a login name, and the archive URL contains the
  public slug either way. Guessing slugs instead still produces ordinary 404s,
  which the scanner sensor keeps watching. REST `/wp/v2/users`, the oEmbed
  author fields and login-error masking are unaffected by the switch.

## [2.1.28] (2026-07-29)

### Changed

- **Minimum supported WordPress raised from 5.0 to 5.9.** The plugin has long
  relied on `wp_date()` (WordPress 5.3) and the `str_contains()` /
  `str_starts_with()` polyfills (WordPress 5.9), so the 5.0 claim was never
  accurate, and with PHP 8.1 as the minimum, no supported install runs an
  older WordPress anyway. The declaration now matches reality; no code
  changed.

- **A community-reputation hit now blocks the IP everywhere, not just on the
  login form.** When the network reports an IP above the block threshold
  during sign-in, the plugin previously rejected that one login attempt and
  forgot, the IP never appeared in the Blocked IPs list and every other
  surface (front-end, XML-RPC, REST) stayed open until its own sensors
  tripped. The reputation verdict now writes a temporary block row
  (24 hours by default, filterable via
  `reportedip_hive_reputation_block_hours`), so the IP is short-circuited on
  every request, shows up in the Blocked IPs list as "Community Reputation",
  and the daily reputation-block statistic finally counts. Whitelisted IPs
  are never reputation-blocked. After the window expires the next login
  attempt re-evaluates the fresh reputation, so a delisted IP recovers on
  its own. Reputation API responses stay cached per IP (24 h positive /
  2 h negative, ETag-aware), unchanged, verified.

## [2.1.27] (2026-07-29)

### Security

- **A crawler-claiming user-agent no longer shields login brute-force from
  auto-blocking.** The central never-block-a-good-bot guard spared any IP
  whose user-agent matched an allowlist token without a verification
  signature (the deliberate UptimeRobot fail-open), and the allowlist
  carried a `WordPress` token, so botnets sending spoofed
  "Jetpack by WordPress.com" user-agents could hammer wp-login indefinitely:
  every threshold trip was averted, no block, no community report, no admin
  mail. Two-part fix: credential-bearing events (`failed_login`,
  `password_spray`, `2fa_brute_force`, `app_password_abuse`,
  `wc_login_failed`) now bypass the guard entirely, genuine crawlers never
  submit credentials, the same reasoning that keeps honeypot paths off the
  allowlist, and the `WordPress` token was removed from the default UA
  patterns (any pingback client can claim it, and genuine
  WordPress.com/Jetpack traffic needs no UA exemption). Rate sensors for
  crawlable surfaces (404, REST, author archives) keep the full
  verified-bot protection.

### Fixed

- **"Trust this device for 30 days" no longer gets silently lost.** The
  6th-digit auto-submit fired before most users reached the checkbox below
  the code input, and a failed attempt re-rendered the form with the
  checkbox cleared, so the trust wish rarely made it into the verifying
  POST and users faced the full 2FA challenge on every login. Three-part
  fix: the checkbox state survives failed-attempt re-renders, a trust wish
  ticked on an earlier attempt of the same challenge session is honoured
  when a later attempt verifies, and the last explicit choice is remembered
  per browser and pre-applied on the next challenge.

- **Skipping the 2FA onboarding wizard now actually postpones it.** The skip
  only deleted the pending flag, but every `wp_login` firing re-created it.
  and SSO/support tools that sign users in programmatically fire that hook
  repeatedly, so affected users were bounced back into the wizard on the very
  next click no matter how often they skipped. A skip now records a 24-hour
  snooze that both login-side flagging paths (role enforcement and the
  reminder hard-block) respect; enforcement resumes after the snooze expires,
  and the skip quota outside the grace period is unchanged.
- **Relay quota dashboard no longer falls back to "Awaiting fresh quota data"
  after every relay send.** Each successful mail/SMS relay dispatch deleted the
  cached `/relay-quota` payload, leaving the dashboard without counters until
  the next six-hour quota cron, on sites with steady 2FA relay traffic the
  quota cards were effectively always stale. The send response's
  `remaining_quota` counters now patch the cached channel in place (fetch
  timestamp renewed); the cache is only invalidated when no fresh counters are
  returned.

## [2.1.26] (2026-07-22)

### Security

- **A spoofed crawler user-agent no longer buys exemption from the rate sensors.**
  The bot allowlist previously trusted the user-agent string alone, so a scanner
  sending "Googlebot" was skipped by the 404-burst, REST-burst and
  user-enumeration sensors. The allowlist now cross-checks every crawler claim
  against the forward-confirmed reverse-DNS / official-IP-range verdict of the
  bot verifier: a confirmed fake is counted and blocked like any other client.

### Fixed

- **A verified search-engine or AI crawler can no longer be auto-blocked, or
  reported to the community network, by any sensor.** Previously only three of
  the twelve blocking sensors consulted the bot allowlist; a genuine Googlebot
  could still be locked out via WAF escalation, XML-RPC or login-path
  thresholds (and its IP reported upstream). A central guard now runs before
  every automatic block decision: a crawler confirmed via official IP ranges or
  FCrDNS is spared, the decision is logged as `verified_bot_block_averted`, and
  no API report or admin mail is sent. DNS failures fail open for bot-claiming
  user-agents by design, a resolver hiccup must never cost a real crawler its
  access. Requests from the official crawler IP ranges are exempt even when
  they render pages with a browser-like user-agent (Applebot, Google render
  fleet).
- **Whitelist entries could not be re-added once removed or expired.** Removal
  soft-deletes the row and expired entries stay in place, but both kept
  occupying the unique IP key, every later attempt to whitelist the same IP
  failed with "Failed to whitelist IP address." (form and CSV import alike).
  Stale rows are now purged on re-add, and same-request whitelist reads no
  longer serve a stale verdict after a write.
- **Multisite: subsites read the wrong tables.** Nineteen read paths built
  plugin table names from the per-site prefix instead of the network-wide
  base prefix, so on every subsite the block-escalation ladder silently
  restarted at step 1, admin list tables showed no network data and each
  decision logged a DB error. All access now routes through `Schema::table()`,
  enforced by a regression test.

## [2.1.25] (2026-07-19)

### Security

- **The WAF now blocks the REST batch route-confusion primitive on every plan.**
  Two new baseline rules target recent unauthenticated WordPress-core REST batch
  attacks that desynchronise request validation from dispatch. `waf_rest_batch_desync`
  matches the whole class of malformed sub-request paths a batch parser rejects
  (multiple leading slashes, or any scheme with an empty host), not a fixed token,
  so changing the primer does not evade it. `waf_rest_batch_nested` matches the
  structural invariant the attack cannot drop: a sub-request whose body is itself a
  batch. Both are part of the free Paranoia-Level-1 floor, so bundled installs are
  protected without waiting for a rule sync, and both are scoped tightly enough that
  legitimate batch calls, protocol-relative URLs and absolute URLs pass untouched.
- **The firewall now inspects a decoded copy of the request body.** Percent-encoded
  payloads smuggled inside a JSON body (for example a batch sub-request whose query
  string carries `SLEEP%283%29`) were previously invisible to the injection
  signatures, which only saw the raw stream. The body is now matched both raw and
  once-decoded, mirroring the URL inspection, closing an encoded-payload bypass
  class. The pre-WordPress drop-in guard regenerates automatically to match.

### Fixed

- Blocked-page reference codes for the Paranoia-Level-2/3 WAF groups (Log4Shell,
  SSRF, PHP injection, NoSQL, XXE, web shell, CRLF, SSTI) now render their specific
  category instead of a generic `BLOCKED` reference, so an administrator can triage
  the block reason from the code alone. A regression test locks the group→category
  mapping against future drift. A duplicated baseline rule entry was removed.

## [2.1.24] (2026-07-15)

### Fixed

- **A duplicate submit of the 2FA login challenge no longer strands users on
  the "session expired" page.** The six-digit auto-submit racing an Enter
  press or a "Verify" click produced a second POST that consumed the login
  nonce after the first request had already verified successfully, the code
  was correct, the auth cookie was issued, the log said "2FA verification
  successful", yet the browser rendered the duplicate's error page and the
  user was not signed in. Three layers now prevent this:
  - The challenge form guards against double submits (submit listener +
    disabled button; the auto-submit and WebAuthn flows funnel through the
    same guard via `requestSubmit()`).
  - A successfully consumed login nonce leaves a 90-second marker behind, so
    a duplicate POST bearing the same token (same IP) replays the identical
    sign-in and redirect instead of erroring.
  - Signed-in visitors who reload or revisit the challenge URL are redirected
    to the dashboard (storefront account page in the frontend flow) instead
    of being shown a misleading "session expired" error.
- Third-party plugins that blanket-override the `login_errors` filter had
  masked the real explanation on the session-expired page, which made this
  failure look like a wrong code, the replay/short-circuit paths above never
  reach that page in the first place.

## [2.1.23] (2026-07-09)

### Security

- **The WAF now blocks the PHPUnit `eval-stdin.php` remote-code-execution probe
  (CVE-2017-9841) on every plan.** A new baseline rule (`waf_phpunit_evalstdin`)
  matches any request to a `.../phpunit/.../eval-stdin.php` path, one of the most
  heavily scanned WordPress-adjacent endpoints in the wild, and never a
  legitimate request. The rule is part of the free Paranoia-Level-1 floor, so it
  protects bundled installs without waiting for a rule sync.
- **Professional rulesets add two targeted Paranoia-Level-2 signatures.**
  `waf_xss_handler_ext` covers modern event-handler XSS vectors
  (`ontoggle`, `onbeforetoggle`, pointer/animation/transition handlers) that the
  baseline handler rule did not, and `waf_sqli_logic` catches boolean SQL
  injection smuggled through `||` / `&&` operators. Both are scoped tightly to
  keep false positives negligible.

### Changed

- **A user who never sets up enforced 2FA is no longer locked out of sign-in.**
  Previously, once the grace period and the skip quota were both exhausted, the
  login was rejected outright, leaving the user (and, in the worst case, the
  site's only administrator) unable to sign in at all, recoverable only via
  `wp reportedip 2fa reset`. The default now signs the user in and sends them
  straight into the setup wizard with no skip option, so they can only proceed
  by enabling a method. A new 2FA policy setting, **"When grace period and skips
  are exhausted"**, lets operators keep the previous hard-lockout behaviour
  (`Block sign-in`) if they prefer.
- **Administrators and super admins can never be hard-locked out.** Even with the
  `Block sign-in` policy selected, roles with `manage_options` and Multisite
  super admins always take the forced-enrolment path, so a site can never be left
  without a sign-in-capable administrator.

## [2.1.21] (2026-07-03)

### Fixed

- **Setup-wizard step indicator no longer overflows.** With ten steps the
  indicator ran off the page and stacked labels character by character; it now
  stays on one row with readable single-line labels and scrolls gracefully on
  narrow screens.
- **Account-tier badge showed the wrong word in German.** "Free" (the plan) and
  "Free" (queue-lock available) shared one translation, so the tier rendered as
  "Frei". The tier noun now carries a translation context and reads correctly,
  consistent with the other English tier names.
- **Tier badge updates immediately after validating a Community key in the
  wizard.** Key validation now persists the resolved tier at once, so the header
  badge and PRO-gated defaults (e.g. SMS pre-selected as a 2FA method) reflect
  the new plan without waiting for the next background sync.
- **Wizard privacy selects were unreadable under some themes.** The standalone
  wizard renders inside the active front-end theme, whose CSS could collapse or
  hide the `<select>` controls; their width and colours are now pinned.
- **Settings tab bar wrapped mid-word in German.** Longer translated labels stay
  on one line and the bar wraps cleanly; the page header keeps its badges
  aligned to the right.
- **Removed spurious admin notices on the standalone wizard and 2FA onboarding
  pages.** Rendering a front-end-style page inside wp-admin let third-party
  enqueue callbacks trip WordPress' jQuery-deregister and admin-bar-bump
  warnings. Both pages now isolate the front-end enqueue phase through a shared
  `ReportedIP_Hive::isolate_standalone_frontend_page()` helper.

### Changed

- **2FA method descriptions state the plan requirement clearly.** SMS carries a
  PRO badge and explains it is a Professional-plan feature delivered through the
  managed relay (no Twilio account required); Email advertises the managed
  relay's SPF/DKIM/DMARC deliverability and links to upgrade whenever the
  free-plan `wp_mail()` path is in use.
- **Setup wizard introduces Extended Protection (pre-WordPress).** The firewall
  step now describes the optional pre-WordPress guard and notes that enabling it
  brings additional server-setup settings; the Firewall page's description says
  the same.

## [2.1.20] (2026-06-25)

### Fixed

- **WAF Extended Protection now shows nginx setup instructions.** An nginx +
  PHP-FPM stack is reported by PHP as the `fpm` SAPI, so Hive treated it as
  fully auto-managed (via `.user.ini`) and hid the manual snippets, leaving
  nginx operators without instructions when the auto-written `.user.ini` did
  not take effect (the common case when `user_ini.filename` is disabled or the
  document root is not the scan path). When the auto-written directive is not
  yet running, the Server Setup tab now surfaces the manual options, the
  php.ini / PHP-FPM-pool line (`php_admin_value[auto_prepend_file]`) and the
  nginx `fastcgi_param PHP_VALUE "auto_prepend_file=..."` server block, and the
  WAF tab links to them.

## [2.1.19] (2026-06-25)

### Fixed

- **Hidden login no longer breaks on trailing-slash sites.** The login form
  action was generated as `.../<slug>` without a trailing slash. On a site whose
  permalinks use trailing slashes, and whose web server enforces them (common
  on nginx), a POST to `/<slug>` is answered with a 301 redirect to `/<slug>/`,
  which the browser replays as a GET and silently drops the credentials. Sign-in
  then appeared to do nothing. The login URL now follows the site's permalink
  convention (`user_trailingslashit()`), so the form posts straight to `/<slug>/`
  and no redirect happens. Sites without trailing-slash permalinks are unchanged.
- **Hidden login no longer breaks behind a page cache (WP Rocket & co.).**
  When "Hide login" was active, the custom login slug is an ordinary URL, so
  page-cache plugins happily cached it. A cached login page is served as static
  HTML without PHP running, so `wp-login.php` never set the `wordpress_test_cookie`
  - the next sign-in then failed the cookie handshake ("Cookies are blocked...")
  and the login appeared to do nothing. The served login page now opts out of
  every known page cache: it defines the `DONOTCACHE*` constants and sends
  no-store / LiteSpeed bypass headers before rendering (covers WP Rocket, W3 Total
  Cache, WP Super Cache, WP Fastest Cache, Comet Cache, Cache Enabler, Hummingbird
  and LiteSpeed Cache), and the slug is also added to WP Rocket's never-cache URL
  list so a copy cannot be served from `advanced-cache.php` before init.

## [2.1.18] (2026-06-22)

### Fixed

- **"API health degraded" no longer sticks forever after a one-off outage.**
  The API success rate was a lifetime cumulative counter with no reset, so a
  single bad spell (e.g. a burst of failed calls) pinned the rate low for good
  and the dashboard kept reporting "degraded" long after the API had recovered.
  Health is now measured over a rolling window of the most recent calls (last 50
  within 7 days), so the metric reflects current behaviour and recovers on its
  own within a window's worth of successful calls. Lifetime usage counters are
  kept for the "Total API calls" figure and the monthly estimate.
- **A runaway loop can no longer flood the security log.** Repeated
  `api_call_failed` entries are now throttled per error type (at most one per
  minute), so a failure burst is summarised instead of writing tens of thousands
  of rows.
- **API statistics are written in UTC** (`last_reset`), matching the plugin-wide
  datetime convention.

### Changed

- **Added a "Reset API statistics" action** to the API call usage card and a
  one-time upgrade step that clears a previously poisoned counter (only on
  installs that look stuck, healthy usage history is left untouched).

## [2.1.17] (2026-06-19)

### Fixed

- **Extended Protection now covers every PHP endpoint on nginx, automatically.**
  On nginx the guard was wired only through a hand-pasted `location` snippet,
  which protects just the one `location` block it lands in, so requests handled
  by their own blocks (wp-login.php, the cached front controller) slipped past
  the firewall while admin-ajax was covered. Hive now detects the PHP-FPM SAPI
  ahead of the nginx server string and writes a document-root `.user.ini`
  instead; PHP-FPM honours `auto_prepend_file` there for every request
  regardless of nginx `location` blocks, with no manual step. The nginx/php.ini
  snippet remains the fallback only for stacks without a FastCGI PHP SAPI.
- **The pre-WordPress WAF guard (Extended Protection) no longer blocks signed-in
  editors saving content.** The guard runs before WordPress via
  `auto_prepend_file` and previously inspected the request body unconditionally,
  so a logged-in user saving a post through `admin-ajax.php` or the REST API
  could trip the XSS/SQLi signature (HTTP 403, `X-Rip-Waf`). The guard now
  detects the `wordpress_logged_in` cookie and skips body inspection for
  authenticated requests (default on, option
  `reportedip_hive_waf_dropin_skip_authenticated`); URL and user-agent rules
  still run, and the in-WordPress engine remains the capability-aware backstop.
- **Disabling the WAF engine (or switching to report-only) now also neutralises
  the pre-WordPress guard.** The guard bakes the engine-enabled and report-only
  state in and self-heals on toggle, so the firewall can no longer keep
  enforcing after it was switched off in the admin.

### Changed

- **Softened the SMS 2FA backoff ladder so legitimate resends are no longer
  punished.** The per-recipient ladder now climbs `0s → 30s → 1m → 2m → 5m →
  15m` (was `0s → 2m → 5m → 15m → 30m → 60m`), the gentle early rungs cover a
  slow or missed SMS, while escalation still throttles a genuine burst. Mirrors
  the matching change in the reportedip.de relay rate-limiter; the daily
  per-recipient hard cap and the monthly relay quota remain the cost ceiling.

## [2.1.16] (2026-06-17)

### Fixed

- **Stopped the runaway `/relay-quota` polling that could fire on every
  front-end request.** A tier lookup on a cold or error-returning cache fell
  through to a live `/relay-quota` call, and that lookup runs on hot paths
  (firewall, security headers, bot verification), so a site under load polled
  the service thousands of times a minute. Tier reads are now served purely
  from cache, the status transient, the relay-quota transient, then the
  durable known-tier baseline, and never trigger a live call.

### Changed

- A failed `/relay-quota` response now arms a short cooldown so it is not
  retried on the next request, the meta-bucket hourly rate limit also guards
  the call, and saving an API key refreshes the tier once in the background
  instead of letting a live front-end lookup discover it. Live refresh is owned
  solely by the six-hour cron and the key-save hook.

## [2.1.15] (2026-06-17)

### Fixed

- **Every timestamp in the admin now renders in the site timezone.** The
  "Timestamp" line inside a log row's details, and the coordinated-attack time
  window, were printed in raw UTC, off by the site offset from the localized
  row time and the rest of the WordPress admin. Both are now converted to the
  configured site timezone.

## [2.1.14] (2026-06-17)

### Fixed

- **Auto-blocking no longer silently fails on servers whose database timezone
  is not UTC.** Expiry and attempt timestamps are written in UTC but were
  compared against the MySQL session clock (`NOW()` / `CURDATE()`). On a
  non-UTC server this made the per-IP attempt counter never accumulate inside
  its window, so the failed-login and XML-RPC thresholds were never reached
  and no offender was ever blocked, and treated every freshly written block as
  already expired, leaving the block list empty during an active attack. Every
  datetime column and every comparison is now UTC-consistent.

### Changed

- All stored datetimes are normalised to UTC across the database layer, the
  coordinated-attack detector, the queue recovery sweep, trusted-device expiry
  and the daily statistics. Admin tables (logs, blocked IPs, whitelist, audit
  trail, WAF exceptions) now render timestamps in the site timezone instead of
  raw UTC.

## [2.1.13] (2026-06-16)

### Changed

- **Security dashboard reworked into a full analytics view.** The Security
  Events, Threat Distribution and Recent Activity sections now draw on every
  sensor instead of five legacy categories. New: a headline strip (attacks
  blocked over 30 days / today, IPs currently blocked, active protection
  layers), a stacked timeline grouped into seven threat families with a
  7/30/90-day selector, a doughnut by attack vector, a WAF rule-group bar
  chart, a severity breakdown, and a Top Attackers table. Recent Activity
  entries now carry a severity badge and threat-family label. A single,
  frequency-capped card promotes the deeper analytics on higher plans.

### Fixed

- **Hardening Mode no longer triggers on routine background brute-force.** The
  coordinated-attack detectors now count individual `failed_login` events over
  a real time window from the logs table instead of summing the cumulative
  per-IP counter from the attempts table, which over-counted any IP merely
  active in the window with its full lifetime total. Detection defaults were
  raised to realistic values (distributed: 10 distinct IPs and 50 attempts in
  10 minutes; burst: 8 IPs and 30 attempts in one minute) so a normal botnet
  baseline no longer tightens login thresholds network-wide. New installs pick
  up the new defaults; sites that previously saved the Hardening tab keep their
  stored values.

## [2.1.12] (2026-06-16)

### Added

- **MainWP provisioning can switch a managed site into Community Network mode.**
  A `community` flag on the `reportedip_hive_provision` job sets the operation
  mode alongside the API key, and the sync job now reports the current
  `operation_mode` so the dashboard reflects each child site's mode.

## [2.1.11] (2026-06-16)

### Changed

- **WAF exception form is now self-explanatory.** Each field carries an inline
  hint, the scope selector progressively reveals only the relevant field, and
  the ambiguous "Rule ID or group" field is split into a Rule ID input (single
  rule) and a Rule group dropdown populated from the engine's known categories.
  so it is clear what to enter and where the value comes from (the WAF block
  log, or the one-click "Allow" button). The exceptions FAQ was rewritten to
  explain what to configure, where to find a rule ID or group, how to pick a
  scope, and how the path/IP filters work.

### Fixed

- **API queue bulk actions work again.** The queue tab wrapped its list table in
  a `method="get"` form while `process_bulk_action()` read `$_POST`, so selecting
  rows and applying Retry / Delete silently reloaded the page with no effect. The
  form is now `method="post"`, matching the logs / blocked / whitelist tabs.
- **"Retry all failed" now revives permanently-failed reports.** The bulk reset
  excluded rows that had already reached `max_attempts`, so a manual retry of an
  all-exhausted queue reset nothing. A manual, admin-initiated retry now resets
  every failed row (overriding the automatic cron ceiling), consistent with the
  per-row retry; the tab's "Retry All Failed" button counts and enables on all
  failed rows.
- **Coordinated-attack detections are logged once per sweep.** The minute-bucket
  query and the rolling-window detector each logged a `coordinated_attack_detected`
  event for the same incident; only the strongest reason is logged now.

### Added

- **Block decisions are self-explanatory in the log.** WAF blocks now record the
  matched value, the inspected target, the request method, URI and User-Agent,
  and the active paranoia level; the bot verifier records the verification reason
  (e.g. `ptr_foreign_domain`, `ip_not_in_official_range`) plus the real
  User-Agent; the 404 scan detector records method and User-Agent. A block
  decision is now diagnosable without reproducing the request.
- **Failed relay-mail and API calls record a reason.** Non-retryable relay-mail
  failures are logged (`mail_relay_error`) instead of being dropped, and
  `api_call_failed` carries a preview of the rejecting response body.

## [2.1.10] (2026-06-16)

### Fixed

- **Extended Protection (pre-WordPress guard) now honours WAF exceptions, and
  inspects request bodies at all.** The generated guard declared its helper
  functions *after* the immediately-invoked guard closure; because those
  declarations are conditional (`function_exists`) they are not hoisted, so the
  closure fatally errored and failed open on every request that carried a POST
  body. Body inspection in the pre-WordPress layer was therefore a no-op (the
  in-WordPress engine still caught those requests). Helpers are now declared
  before the closure, so the guard inspects bodies as intended. The guard also
  bakes in the active WAF exceptions (rule / group / whole-path, with optional
  path-prefix and IP/CIDR scope) and rebakes when the allowlist changes, so the
  pre-WordPress layer and the in-WordPress engine honour the same exceptions.

### Added

- **WAF tab orientation: a sticky "jump to" bar** (Engine & rules · Extended
  protection · Exceptions) and a **WAF-exceptions FAQ** explaining why a
  first-party request can trip the firewall, what an exception does, how tightly
  to scope it, and that exceptions also apply to Extended Protection.

## [2.1.9] (2026-06-15)

### Added

- **Backend-managed WAF exceptions (allowlist).** A false positive can now be
  relieved from the admin without touching code, the way ModSecurity exclusions
  and the Wordfence allowlist work. Firewall → WAF gains a "WAF Exceptions"
  section, and every WAF log row carries an "Allow" action that creates a narrow
  exception for exactly that rule on that path. An exception is scoped to a
  single rule, a rule group, or, for a first-party endpoint that legitimately
  receives attack-like payloads (a security API ingesting reported attack data)
  - the whole engine on a path, optionally narrowed to an IP/CIDR. A
  whole-engine exception must always carry a path or IP, so the engine can never
  be globally disabled by accident. Exceptions are network-wide data
  (`reportedip_hive_waf_exceptions`, `db_version` 10), available on every plan.
  the protection engine itself stays free. Nothing site-specific ships in the
  code.
- **Developer hook `reportedip_hive_waf_bypass_routes`** complements the backend
  list as a code-level escape hatch (empty by default). Matching is an anchored
  `str_starts_with` test against the resolved WP REST route, never an
  unanchored substring of the raw URI, so a decoy bypass token in an unrelated
  query parameter (`?x=/my-api/v1`) cannot disable the WAF.

## [2.1.8] (2026-06-15)

### Security

- **Extended Protection (WAF drop-in) can no longer take a site offline when
  it is removed.** When the `auto_prepend_file` directive lived in a file Hive
  cannot edit, an nginx `fastcgi_param` or a hand-edited `php.ini` line.
  deactivating or deleting the plugin used to delete the guard file while that
  directive stayed behind, leaving PHP pointing at a missing file and crashing
  every request (including wp-admin) with a 500. Removal now strips the
  directives Hive does control (`.htaccess`, `.user.ini`) and *neutralises* the
  guard to an inert placeholder instead of deleting it, so a leftover directive
  can never reference a missing file. This mirrors how Wordfence keeps its
  `wordfence-waf.php` fail-safe.

### Changed

- **Server Setup now shows a prominent warning and recovery steps** next to the
  nginx / php.ini snippet: how to remove the directive before uninstalling and,
  if a 500 ever appears, how to recover by commenting out the line and reloading
  PHP-FPM / nginx, no FTP file restore needed.

## [2.1.7] (2026-06-12)

### Changed

- **Unified tier markers across the admin UI.** Every tier-gated control now
  renders the same compact tier badge through a single helper: locked
  features show the badge with a lock glyph linking to the plan comparison,
  available features keep the badge as an "included in your plan" marker.
  so paying customers keep seeing what their plan covers. This replaces four
  ad-hoc inline-styled "PRO" mini badges, the mixed lock-chip/badge
  constructs and a generic info badge on the Rule Sync comparison card.
- **Bot Verification and Disposable Email now carry a visible tier marker**
  in their card headers instead of burying the plan boundary in help text.
- **The Free/Contributor tier badge in the page header now links to the plan
  comparison** (shown to admins only); paid tiers stay non-interactive.
- **The Logs event-type filter is grouped** (Login & Spam / Firewall /
  Hardening Mode) and now covers the firewall events: WAF blocks and
  report-only matches, spoofed crawlers, decoy-path hits, scan detection,
  disposable-email matches and ruleset signature failures.

### Fixes

- **Every tier-lock chip linked against a constant that never existed**
  (`REPORTEDIP_UPGRADE_URL`), so the upgrade link silently fell back to a
  hard-coded URL. All upgrade affordances now share one canonical pricing
  URL.
- **Firewall tabs rendered their stacked cards and grids without vertical
  spacing** under the content panel; the design system now applies a
  consistent rhythm between top-level blocks.
- **The log export delivered CSV regardless of which export button was
  clicked, and the CSV Details column only contained the word "Array".** The
  AJAX handler read `format`/`days` from `$_POST` while the export buttons are
  GET links, so the JSON export silently fell back to CSV; and the decoded
  details array was handed straight to `fputcsv()`, which casts it to the
  literal string "Array". The parameters are now read from `$_REQUEST`, the
  details cell carries the full payload as JSON, and the CSV gains a Severity
  column.
- **The WAF `.user.ini` directive never took effect on PHP-FPM/CGI hosts.** The
  drop-in manager wrote the `auto_prepend_file` block via WordPress'
  `insert_with_markers()`, which uses `#` comment markers and injects a
  translatable instruction comment. The PHP INI parser only accepts `;`
  comments (`#` was removed in PHP 7), and the instruction comment contains
  parentheses, a hard INI syntax error that aborts `.user.ini` parsing before
  the directive line is reached, so the guard silently never ran. The
  `.user.ini` block now uses `;` markers with nothing but the bare directive,
  and the hourly self-heal replaces the broken legacy `#` block on existing
  installs automatically.

## [2.1.6] (2026-06-12)

### Fixes

- **Genuine search crawlers are no longer mislabelled "fake bot".** The
  verified-bot classifier treated an out-of-range IP as a decisive spoofer and a
  failed reverse-DNS lookup as proof of forgery, so a real Bing crawler from a
  /24 missing from the seed (e.g. `52.167.144.0/24`), or any crawler on a host
  with a flaky resolver, was flagged. Classification is now three-state: an
  IP-range match verifies, a PTR on a foreign domain is fake, and a missing range
  or unresolved DNS stays `unknown` (never flagged). Out-of-range IPs fall back
  to forward-confirmed reverse DNS instead of an automatic fake verdict.

### Added

- **MainWP sync now reports the WAF pre-WordPress drop-in status.** The MainWP
  integration module ships `waf_enabled`, `waf_report_only`, `waf_dropin_enabled`,
  `waf_dropin_running`, `waf_server` and the derived `waf_needs_setup` flag with
  every sync, so a MainWP dashboard can flag sites whose extended protection is
  enabled but not yet running, typically an nginx host still waiting for the
  manual server snippet. Counts only; no new data leaves the site.

## [2.1.5] (2026-06-11)

### Fixes

- **Fatal `ArithmeticError: Bit shift by negative number` in the CIDR matcher.**
  `ip_in_cidr()` branched on the IP family but never checked the CIDR family, so
  testing a v4 address against a v6 range (e.g. a `::1/128` whitelist entry or a
  bot IP-range feed) fed a `/33..128` mask into the 32-bit shift and crashed the
  request. It now rejects mismatched families and out-of-range/malformed masks
  cleanly, and handles `/0` and `/128` host routes correctly.
- **Genuine search crawlers are no longer blocked as user-enumeration.**
  Googlebot (and other verified crawlers) routinely index author archives
  (`/author/<slug>/`), which the user-enumeration sensor counted as probes and
  escalated to an IP block, locking the crawler out of the site for up to two
  days, an SEO regression. The sensor now exempts verified-crawler User-Agents
  from the probe ladder (the same allowlist the 404- and REST-burst sensors
  use); the 404 that hides the username is still served, so a spoofed crawler
  UA gains nothing.
- **Loopback and private addresses are never reported as attackers.**
  `get_client_ip()` accepted any syntactically valid address from the trusted
  proxy header, so an internal hop (`127.0.0.1`, `::1`, `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, link-local) could become the "client" IP
  and get flagged. It now requires a publicly-routable address on that path.
- **The API report queue drops non-public IPs.** A new `is_public_ip()` gate in
  `queue_api_report()` rejects the `unknown` sentinel and every private/reserved
  range before queueing, so a mis-detected internal request no longer produces a
  report that the remote API rejects after three wasted retries.

## [2.1.4] (2026-06-11)

### Changed

- **Firewall admin UX overhaul.** The Overview tab is now a real mini-dashboard:
  per-module status table, 7-day activity counters and the recent firewall
  event stream (new type-filtered log queries). Every tab opens with a short
  plain-language intro explaining what the module does.
- **One place for all server rules.** A new Server Setup tab bundles every
  web-server-level snippet, the WAF `auto_prepend_file` directive, the decoy
  rewrite rules and an optional server-level export of the configured security
  headers (nginx `add_header` / Apache `Header` lines generated from the live
  Hardening configuration). The WAF and Scan & Decoy tabs link there instead of
  scattering snippets across tabs.
- **Extended Protection setup is verifiable.** The drop-in status now reports
  the definitive signal, whether the guard executed for the current request.
  and shows "Setup complete" the moment it works. On nginx and managed hosts
  the manual step is an explicit either/or choice: a php.ini /
  hosting-panel `auto_prepend_file` line (new, usually the easiest route) or
  the nginx snippet.
- **Bot Verification tab** now shows the verified crawler list as badges
  (range-verified vs rDNS-verified), 7-day spoofer counts and how verification
  works; the Rule Sync tab brands synced rulesets as delivered by the
  reportedip.de Rule API, adds rule counts and per-ruleset consumer links, and
  hides the Free-vs-Professional comparison once Priority Sync is active.
- The Hardening tab's save button now also renders for plans without advanced
  headers, so the free basic headers can be saved again.

### New

- WAF block reason codes for the newer attack classes delivered through the
  rule sync, SSRF, Log4Shell/JNDI, PHP object injection, NoSQL injection, XXE,
  web-shell uploads, CRLF and template injection now surface a specific
  `X-RIP-Ref` reason instead of the generic scan code. The detection rules
  themselves ship through the server-delivered ruleset, not the bundled
  baseline.

## [2.1.3] (2026-06-11)

### Fixes

- Verified-bot detection no longer flags genuine crawlers that connect over
  IPv6 as fake. The FCrDNS forward-confirmation used `gethostbyname()` (IPv4
  only), so every IPv6 crawler without a published IP range failed
  verification; it now resolves A and AAAA records and compares addresses by
  their packed binary form.
- `facebookexternalhit` (Meta) is verified against Meta's published IP ranges
  (AS32934) instead of reverse DNS, which Meta does not provide reliably, real
  Facebook link-preview crawlers from `2a03:2880::/29` are no longer flagged.

## [2.1.2] (2026-06-11)

### New

- **Rule delivery framework.** Server-delivered, versioned, Ed25519-signed,
  tier-staggered rulesets (`waf`, `bot_signatures`, `disposable_domains`,
  `scan_paths`). The plugin verifies every ruleset against a
  bundled public key before applying it and always falls back to the bundled
  baseline, a tampered, oversized or unreachable feed can never poison the
  rules. Synced every six hours (Community mode + API key + toggle); the
  bundled baselines work fully offline. Network-wide on multisite (sitemeta).
- **Web Application Firewall.** Request-inspecting engine on `init` that matches
  the active `waf` ruleset against the URI, query, body and user-agent and
  blocks via the shared cache-safe, reference-coded 403 path. The engine and
  the Paranoia-Level-1 baseline are free on every plan; Professional unlocks
  Level 2/3. ReDoS-hardened (bounded PCRE backtracking, fail-open on a malformed
  rule), whitelist- and content-author-aware to avoid false positives, with a
  repeat-offender escalation into the existing block ladder.
- **Extended Protection drop-in (optional).** A pre-WordPress `auto_prepend_file`
  guard that runs the WAF before WordPress loads, Apache (`.htaccess`),
  PHP-FPM (`.user.ini`) auto-config and an nginx snippet generator. Off by
  default; removal always strips the directive before deleting the guard so a
  stale prepend can never fatal the site.
- **Verified bot detection.** Confirms that a request claiming to be Googlebot,
  Bingbot or another crawler genuinely originates from it, a DNS-free match
  against the crawler's official IP ranges first (Priority Sync), then a
  forward-confirmed reverse-DNS fallback. A spoofer is flagged (default) or
  blocked; a genuine crawler is never blocked. Free on every plan.
- **Disposable-email blocking.** Inspects the address on registration (WordPress
  and WooCommerce) against the `disposable_domains` list. Three modes
  (off/monitor/block); privacy relays (Apple Hide My Email, Firefox Relay, ...)
  are a distinct category that passes through by default. Free on every plan;
  the live list rides Priority Sync.
- **Comment honeypot.** An invisible, screen-reader-excluded decoy field on the
  comment form; spam bots that fill every field are rejected with no CAPTCHA
  friction for real visitors.
- **Firewall admin area** with a Rule Sync status view (per-ruleset version and
  source, Free-vs-Professional comparison), a WAF status + controls tab
  (engine/mode/active rules, Paranoia-Level selector), a Bot Verification tab,
  a Spam Defence tab (disposable-email + honeypot) and the Extended Protection
  box. Hardening folds into the Firewall tab strip and the Audit Trail into
  Security › Activity, keeping the menu lean.
- **Protection & hardening score.** Two dashboard gauges (0–100 plus an
  A+-F grade, Mozilla-Observatory style) that rate the detection coverage and
  the hardening posture, with per-item deep links to switch a sensor on.
  Locked features count toward the visible potential, not the score.
- **Security headers.** Hardening response headers on every front-end request:
  the basic trio (X-Content-Type-Options, X-Frame-Options, Referrer-Policy) is
  free; HSTS, Permissions-Policy, a Content-Security-Policy (report-only by
  default) and the cross-origin trio (COOP/CORP/COEP) come with Professional.
  Headers already sent by the server or another plugin are detected and left
  untouched.
- **Audit event trail (Business).** Append-only user-lifecycle trail, logins,
  failed logins, password resets, profile updates, role changes including the
  acting user, registrations and new-IP detection, with filters, CSV/JSON
  export, GDPR export/erasure integration and retention cleanup. Standard
  security logs stay available on every plan.
- **Firewall step in the setup wizard.** The wizard now covers the WAF
  (enable/report-only), verified-bot action, disposable-email mode and the
  comment honeypot with their safe defaults.
- **Settings export/import covers the firewall.** New `firewall`, `headers` and
  `audit` sections carry the new configuration between sites; the host-specific
  drop-in toggle and runtime ruleset state intentionally stay local.

### Fixes

- The pre-WordPress WAF drop-in is rebaked immediately after a rule sync and
  after every whitelist change (queued once per request), so a freshly
  whitelisted client or an updated ruleset no longer waits for the hourly
  self-heal.
- The drop-in guard now honours the configured trusted proxy header when
  resolving the client IP, matching the in-WordPress engine, behind a proxy
  the baked-in whitelist previously never matched.
- Settings export/import reads and writes through the network-aware option
  layer, so exports taken in the multisite network admin carry the real values.
- The System Status page reports the WAF drop-in state (active, detected
  server, config-target writability).

### Performance

- WAF adds ~4 µs CPU per request and zero extra database queries when a
  persistent object cache is present; the whitelist lookup is de-duplicated on
  the request hot path so it is no longer queried twice per visitor.

### Changed

- The Firewall admin page renders from its own class and drives every toggle,
  select and copy button through a single delegated script
  (`assets/js/firewall.js`) instead of per-tab inline scripts; AJAX errors now
  surface a message instead of silently reloading.

## [2.1.0] (2026-06-10)

### New

- **MainWP integration.** The plugin is now remote-manageable from a MainWP
  dashboard without an extra child plugin. It hooks the MainWP Child
  `mainwp_child_extra_execution` filter (authenticated by the MainWP Child
  channel) and answers two jobs: a security-metrics sync (aggregate counts only
  - active blocks, whitelist size, failed logins, comment spam, reputation
  blocks, queue size, recent critical events, 2FA-enabled users, no IPs,
  usernames, secrets or the API key leave the site) and API-key provisioning
  (sets `reportedip_hive_api_key` from the trusted dashboard).
- **Block-page reference codes.** Every blocked response now carries a
  correlatable reference code (e.g. `WAF_SQLI-3F9A2B71`), shown on the page and
  emitted as the `X-RIP-Ref` header. A wrongly blocked visitor can quote one
  short string an admin matches in the logs; the incident token is a one-way
  hash of the IP, reason and hour, so no personal data is exposed.

### Changed

- **Blocked page rebuilt on the design system.** Sharp-edged card, inline SVG
  shield icon (no emoji), design-system palette, and every string is now
  translatable (German included).

### Fixed

- **2FA option sanitisers clobbered direct writes.** The allowed-methods and
  enforced-roles sanitisers fire for *every* write to their options via the
  `sanitize_option_*` filter, not only the settings form. A direct write (setup
  wizard, settings import, WP-CLI) was discarded, collapsing the allowed
  methods to TOTP only and wiping the enforced roles. Both sanitisers now detect
  the settings-form shape and pass direct writes through `filter_valid_methods()`
  / `filter_valid_roles()` (the new single source of truth on
  `ReportedIP_Hive_Two_Factor`).

## [2.0.29] (2026-06-09)

### Security

- **Hardening Mode now catches distributed botnets, not just same-minute
  bursts.** The coordinated-attack detector previously fired only when ≥ 3 IPs
  and ≥ 20 failed logins landed in the *same calendar minute*. A botnet that
  rotates IPs every couple of minutes, each IP auto-blocked at the per-IP
  threshold before the next starts, never satisfied that rule, so hardening
  stayed dormant through exactly the attack it exists to stop. A second,
  complementary detector now aggregates distinct IPs and failed logins across a
  configurable rolling window (default 10 minutes) and tightens thresholds when
  the distributed pattern crosses ≥ 5 IPs / ≥ 20 attempts. The original
  same-minute burst rule is retained, so both simultaneous floods and slow
  rotating attacks are covered.

### Fixed

- **Multisite: coordinated-attack detection queried the wrong table.**
  `Security_Monitor::check_coordinated_attacks()` and the plugin-reset handler
  read `$wpdb->prefix . 'reportedip_hive_attempts'` instead of the canonical
  `base_prefix`. On a sub-site that points at a non-existent per-site table, so
  detection was effectively dead and the data reset silently skipped the real
  network-wide tables. Both now use `base_prefix`, making detection correctly
  network-wide.

### New

- **Configurable distributed-detection thresholds** on the Hardening Mode
  settings tab: detection window (minutes), minimum distinct IPs and minimum
  total attempts, with conservative defaults (10 / 5 / 20).

## [2.0.28] (2026-06-09)

### Fixed

- **Setup wizard now persists every selected 2FA method and enforced role.**
  The 2FA step saved only TOTP and silently dropped the enforced-roles list no
  matter what was chosen. The `register_setting` sanitisers for
  `2fa_allowed_methods` and `2fa_enforce_roles` run via the global
  `sanitize_option_<key>` filter on every write, not just the settings form.
  yet they only understood the form's shape: the methods sanitiser rebuilt the
  list from the per-method `$_POST` checkboxes (absent on a wizard save, so it
  collapsed to TOTP) and the roles sanitiser required an array and rejected the
  JSON string the wizard writes (wiping the list to empty). Both now sanitise
  the value they are handed while keeping the settings-form checkbox path
  authoritative, so the wizard, tier-upgrade and settings-import write paths
  round-trip correctly.

### Changed

- **Business tier copy now states the multi-bookable model.** The Settings
  upgrade card, the setup-wizard tier card and `Mode_Manager`'s Business
  descriptor now spell out "15 domains per licence" and "bookable x2, x20.
  domains, API quota and 2FA mail/SMS scale with the licence count (volume
  discount)", matching the live Stripe volume pricing.
- **Bot allowlist expanded** so legitimate crawlers no longer trip the 404 /
  REST burst triggers: WordPress core (pingbacks/loopback), uptime monitors
  (UptimeRobot, Pingdom, Site24x7, StatusCake, BetterStack), more search and
  social bots (PetalBot, SeznamBot, Qwantify, CocCocBot, MojeekBot, Yeti,
  NaverBot, Mastodon, Tumblr, HubSpot, Screaming Frog, Lighthouse, ...). The
  `Pinterestbot` / `Slackbot-LinkExpanding` tokens were broadened to
  `Pinterest` / `Slackbot` to match the real user-agent strings. Honeypot-path
  detection stays active for every user-agent regardless of allowlist.
- **Scan detector ignores static-asset 404s.** `css`, `js`, `map` and
  `webmanifest` join the passive-asset extension list, so a missing stylesheet
  or source map never counts toward the scanner threshold.

### Documentation

- **Free-vs-paid positioning corrected across README and readme.txt.** The
  former "no upsell tiers / no Pro gate / no feature held behind a paywall"
  claims were inaccurate: `hardening_mode` and `frontend_2fa` run locally but
  require a Professional plan. The docs now state honestly that the detection
  and identity core (all 12 sensors, TOTP / Passkey / Email / Recovery 2FA,
  progressive blocking, the password-reset gate, dashboards and exports) is
  free and GPL-2.0, while paid plans add the managed relays, multi-site
  management, WooCommerce frontend 2FA, Hardening Mode, white-label and higher
  quotas.
- **Stale facts fixed:** the multisite FAQ ("single-site for now") now
  describes the network-only Multisite support shipped in 2.0.0; schema version
  corrected v4 → v8; the removed `reportedip_2fa_sms_providers` filter and the
  removed "SMS provider credentials" reference were dropped; the database-table
  count corrected 6 → 7; the setup wizard is consistently described as 9 steps;
  the Enterprise price floor updated to "from ~663 €/month"; volatile test
  counts replaced with durable wording; the 2.0.27 changelog entry was added to
  readme.txt.

## [2.0.27] (2026-06-05)

### Added
- **WPMU network admin compatibility.** Replaced hardcoded `admin_url` references with dynamic `ReportedIP_Hive_Admin_Settings::get_admin_page_url` context resolution, keeping administrators in the Network Admin context when managing network-activated settings, onboarding, 2FA settings, or resets.
- **Text-independent login error masking.** Refactored error masking in `normalize_login_errors` to check error codes within the global `$errors` object rather than string matching. This ensures 2FA onboarding, password resets, and IP/reputation blocks pass through unmasked across all languages (including German) while keeping credential errors securely masked.

### Changed
- **Styled missing API key warning.** Restyled and rebuilt the missing API key notice on the community page to use the premium design system's BEM classes and SVG layouts.

## [2.0.25] (2026-06-04)

### Added

- **GDPR / privacy integration (`includes/class-privacy.php`).** Registers a
  suggested privacy-policy passage in the WordPress Privacy Policy Guide
  (Tools -> Privacy) and a personal-data exporter/eraser for a user's own login
  attempts (matched by username) and trusted devices (matched by user id). The
  2FA-secret exporter/eraser in `class-two-factor-admin.php` is unchanged.
- **Privacy-text generator pointer.** Site operators can generate a
  configuration-aware, copy/paste privacy passage (German / English) at
  `https://reportedip.de/dashboard/dsgvo`; linked from the readme and the
  Privacy Policy Guide entry.

### Changed

- **SMS 2FA is now a Professional feature, delivered exclusively through the
  managed reportedip.de relay.** The self-hosted SMS provider option and its
  three third-party adapters were removed; `ReportedIP_Hive_Two_Factor_SMS`
  routes every dispatch through `ReportedIP_Hive_SMS_Provider_Relay`, gated by
  `Mode_Manager::is_relay_available('sms')`. `is_ready()` is true only while the
  relay is available for the current tier.
- **Admin UI** on Settings → 2FA → SMS collapses to a relay-status panel with a
  test-dispatch button (Professional+) or a tier-lock card (everyone else). The
  provider selector, per-provider credential fields and the per-provider AVV
  checkbox are gone, the relay AVV is part of the plan subscription.
- **HaveIBeenPwned documentation corrected.** The readme described the HIBP
  range check as "off / opt-in"; it is on by default together with the password
  policy (server-side, k-anonymity, only a 5-char hash prefix leaves the
  server, no visitor IP). Behaviour is unchanged; the documentation now matches
  the code default.
- **Contact addresses rotated.** Security disclosures now use
  `abuse@reportedip.com`; general and authorship contacts use `1@reportedip.com`.
  `ps@cms-admins.de` is retired from the repository (file headers,
  `composer.json`, `REPORTEDIP_HIVE_CONTACT_MAIL`, readme and issue templates).

### Removed

- Third-party SMS provider adapters (`includes/sms-providers/class-sms-provider-{sipgate,messagebird,sevenio}.php`).
- The `reportedip_2fa_sms_providers` extension filter.
- Options `reportedip_hive_2fa_sms_provider`, `..._sms_avv_confirmed`,
  `..._sms_provider_config`, `..._sms_from` and their settings registration,
  sanitizers, import/export keys and the deprecated `Phone_Validator::is_eu()`
  shim.

### Fixed

- **Dead documentation links.** The readme's "External Services" and contact
  sections linked `reportedip.de/privacy`, `/terms` and `/legal/avv`, none of
  which existed. They now point to the live `/datenschutzerklaerung/`,
  `/nutzungsbedingungen/` and `/legal/avv/` pages.

### Migration

- **Schema v8** (`Migration_Manager::migrate_to_v8()`) deletes the now-orphaned
  SMS provider options on upgrade, on both single-site and Multisite storage.

### Breaking

- Sites that sent 2FA SMS via a self-configured provider, or on any tier that
  does not run the managed relay (Free / Contributor), can no longer send SMS.
  Affected users fall back to TOTP, Email or a passkey. A user whose only
  enrolled method was SMS hits the existing no-usable-method path
  (`Two_Factor_Reset_Gate::assess_methods_health()`), which alerts the admin.

## [2.0.23] (2026-06-02)

### Fixed

- **Setup wizard silently dropped settings, the 2FA step saved nothing on a
  fresh install.** The wizard staged values in `sessionStorage` and committed
  them only from one late step, so any step not re-collected was lost and the
  PHP handler quietly fell back to hard-coded defaults. The wizard now saves
  each step server-side on every navigation (Back included) through a single
  `reportedip_wizard_save_step` endpoint and a shared field schema, so render,
  collection and persistence can never drift again. The 2FA frontend toggle and
  enforce-role list, previously never collected, now persist.
- **Boolean options stored as PHP `false` could read back as their truthy
  default.** WordPress' `get_option($key, true)` returns the default for a
  stored `false`, so a toggle switched off re-appeared on. Booleans are now
  persisted as `1`/`0` everywhere (wizard schema, default seeding,
  `sanitize_boolean`), eliminating the round-trip footgun.
- **Multisite default seeding wrote to a single blog instead of the network.**
  Activation, the wizard-skip seed and the settings reset now route through
  `ReportedIP_Hive_Option_Routing`, so network-wide defaults land in sitemeta.
- **404 scanner false-positives auto-blocked real visitors.** The rate-based
  404 trigger counted browser, OS and crawler auto-requests, a single iOS page
  view fires several `apple-touch-icon` requests, and a broken or migrated page
  can 404 a whole gallery of images, so ordinary traffic crossed the burst
  threshold and earned a 24 h block. Those requests are now excluded from the
  rate trigger: a benign-path allowlist (apple-touch-icon / favicon / mstile
  families, web manifests, `browserconfig.xml`, `robots.txt`, `ads.txt`,
  `.well-known` endpoints) plus a render-asset extension skip (images, fonts,
  media). Honeypot pattern hits (`/.env`, `/wp-config.php.bak`, `/.git/config`,
  ...) stay armed for every extension. Both lists are filterable via
  `reportedip_hive_scan_404_benign_paths` and
  `reportedip_hive_scan_404_asset_extensions`.
- **REST burst trigger blocked legitimate first-party plugin traffic.** The
  global REST rate-limit counted anonymous render traffic from content and
  commerce plugins, Slider Revolution re-fetching a slider, a WooCommerce
  cart-fragment poll, so a single visitor on a slider-heavy page could cross
  the threshold and earn an auto-block. The default bypass set now covers
  high-volume first-party namespaces (`/sliderrevolution`, `/elementor/v1`,
  `/wc/store`) alongside the existing cookie-consent ones; logged-in users were
  already exempt. Extend it via `reportedip_hive_rest_bypass_routes`.
- **A logged-in admin, editor or shop manager could be locked out of their own
  site by an automatic IP block.** Once an IP was auto-blocked, for example by
  one of the false positives above, triggered by anonymous front-end traffic
  from the same network, the front-end and wp-admin block enforcement refused
  it unconditionally, with no exemption for an authenticated operator on that
  IP. A logged-in user with the `edit_others_posts` capability is now exempt
  from the auto-block lockout on both surfaces; the exemption runs before the
  per-IP access cache, so a cached block cannot lock them out either. It is
  capability-gated and cannot be used without valid privileged credentials.

### Changed

- **Hardening Mode is on by default on Professional and higher.** A tier-aware
  master default plus a retroactive enable on the `reportedip_hive_tier_changed`
  upgrade hook; an explicit opt-out is preserved. The settings tab now shows the
  PRO lock chip consistently with the other PRO features.
- Option defaults are now a single canonical map in `ReportedIP_Hive_Defaults`
  (`all_option_defaults()`); the former duplicated `get_default_options()` and
  `SAFE_OPTIONS` maps and their conflicting `2fa_enforce_roles` default are gone.

### New

- `ReportedIP_Hive_Wizard_Schema`, the per-step field map + typed save routine
  that backs the wizard's per-step persistence.

## [2.0.22] (2026-06-02)

### Fixed

- **2FA challenge reverted to the default method after a failed attempt.**
  With several methods configured, switching from Email to the SMS tab,
  requesting a code and submitting a wrong or expired one snapped the page
  back to the Email tab, the chosen method and the typed code were both
  lost. The challenge handler now keeps the submitted method across a
  re-render (failed verify, soft lockout), so the user stays on their tab,
  sees the error and can re-enter. The value is still validated against the
  account's active methods, so a forged method falls back safely. Fixes both
  the wp-login.php and the WooCommerce frontend flow.

## [2.0.21] (2026-06-02)

### New

- **Hide-Login probe sensor.** When Hide Login is active, repeated direct
  hits on the old `/wp-login.php` from one IP are now treated as a scan and
  blocked on the standard escalation ladder, with a community report, reusing
  the same path as the other sensors. A single accidental visit stays harmless
  (only the existing low-severity recon log fires); a pattern triggers the
  block. Tunable on the Login settings tab: a master toggle (on by default),
  a hit threshold (default 5) and a timeframe (default 10 minutes). Whitelisted
  IPs are never counted.

### Changed

- **2FA challenge method picker no longer truncates on narrow login cards.**
  Inside a narrow themed storefront login column the method tabs collapsed to
  "A.../E.../S.../W...". The selector now reacts to the actual card width (CSS
  container query) and stacks the methods as a vertical, full-label list when
  space is tight, so every method stays readable.

## [2.0.20] (2026-06-01)

### Fixed

- **Repeated "plan is active" tier-change emails.** The welcome/goodbye
  mail (and the `reportedip_hive_tier_changed` action) derived the previous
  tier from the five-minute `reportedip_hive_api_status` transient. Once
  that transient lapsed, the previous tier collapsed to `free`, so every
  subsequent refresh of a paid key re-detected a phantom free→paid
  transition and re-sent the "[Site] <Plan> plan is active" mail, over and
  over. The change baseline now lives in the durable `reportedip_hive_known_tier`
  option; the first observation seeds it silently and the action fires only
  on a genuine tier flip. Verified live: 0 firings across repeated refreshes
  of an already-active tier, exactly 1 firing on a real upgrade.
- **Setup wizard silently dropped enforced-2FA roles with non-lowercase
  slugs.** The wizard ran posted roles through `sanitize_key()`, which
  lowercases and strips the slug, so roles whose slug is not already
  `[a-z0-9_-]` (e.g. membership-plugin roles like `um_Premium-Member`)
  no longer matched the registered roles and were discarded. The wizard
  now preserves the slug, matching the settings-tab behaviour, so every
  selected role is enforced.
- **Admin notices were unstyled on non-plugin admin pages and the primary
  button lost its contrast.** The notice CSS only loaded on the plugin's
  own screens, yet the banners fire on every admin page; and inside a WP
  `.notice` the core link styling overrode the button colour, leaving
  washed-out, underlined text. A self-contained stylesheet now ships on
  every admin screen and the button contrast is locked in.

### Changed

- **2FA login no longer auto-sends the email or SMS one-time code.**
  Previously, when a user's primary method was email (or SMS), the code
  was dispatched the moment the challenge screen loaded, before the user
  could pick a method. Both delivery methods now start in their request
  phase: the user selects the method and clicks "Send code" before
  anything goes out. This stops unsolicited mail/SMS and avoids burning
  the rate limit or relay quota for a method the user did not choose.
  Stateless methods (authenticator app, passkey, recovery codes) are
  unaffected and show their input directly. The "Send code" button and
  the no-JavaScript `resend_email` / `resend_sms` fallback already drove
  the on-demand send path; only the eager dispatch was removed.
- **All backend admin notices now share one renderer** with a consistent,
  design-system look (no more mixed WordPress-core and custom styles).
- **The 2FA onboarding wizard is leaner.** Trimmed the welcome explainer
  cards, per-method bullet lists, the authenticator-app link list and the
  celebration overhead so each step shows less at once.

### New

- **The guided 2FA wizard is now reachable directly.** The "Two-factor
  authentication is recommended" reminder banner and the profile 2FA
  section both link straight into the step-by-step onboarding wizard.

## [2.0.19] (2026-05-29)

### Security

- **Fatal error on the 2FA settings tab and 2FA setup-wizard step.**
  When `2fa_enforce_roles` or `2fa_allowed_methods` were stored as an
  array (the network-default form), `render_global_settings()` and the
  wizard called `json_decode()` on a value that was already an array.
  a `TypeError` on PHP 8 that took the whole page down. Reads now go
  through the format-tolerant `Option_Routing::to_array()` and the
  canonical `Option_Routing::get_network_enforce_roles()`.
- **`wp reportedip 2fa enforce` silently dropped stored roles.** The
  CLI cast the option to string before `json_decode()`, so an
  array-stored enforce-roles list decoded to empty and the command
  overwrote it. It now reads through `Option_Routing::to_array()` too.

### New

- **German translation (de_DE, formal "Sie").** All user-facing
  strings (~1845) are now translated into German and shipped as
  `languages/reportedip-hive-de_DE.po` / `.mo`. Source strings stay
  English; WordPress loads the German translation automatically when
  the site language is German, so other locales are unaffected.
- **Translation-freshness gate.** `composer i18n:check` (also
  `./run.sh i18n-check`) fails when the POT is stale, the German PO
  has untranslated or fuzzy entries, or the compiled MO is out of
  sync with the PO. It runs as a step in `check-all` and as a
  blocking CI job, so the translation stays current with the source
  on every change. `composer i18n` refreshes POT → PO → MO in one
  step.

### Changed

- Bumped the tested-up-to header to WordPress 7.0.
- Regenerated `languages/reportedip-hive.pot` from the current source
  (the committed template had drifted out of date).
- Quieted the WordPress.org Plugin Check on shipped code only:
  documented `phpcs:ignore` annotations for the legitimate `.htaccess`
  writability probes and the plugin-table admin queries, a correctly
  placed translators comment in the setup wizard, and a trimmed Upgrade
  Notice section. Dev-only tooling (`bin/`, `tests/`, CI config, dotfiles)
  is excluded from the check so it validates only what ships.
- Removed an obsolete manual option-routing debug script
  (`scripts/option-roundtrip-test.php`).

## [2.0.17] (2026-05-29)

### Fixed

- **2FA-enforcement lockout no longer masked as "Invalid
  credentials".** When an enforced user exhausted the 2FA
  onboarding skip quota, the user-enumeration login-error mask
  rewrote the real reason ("Two-factor authentication required.
  skip quota exhausted, contact an administrator") down to the
  generic "Invalid credentials.", sending locked-out admins on a
  pointless password reset. The mask now passes 2FA messages
  through on the login action: that block fires only *after* the
  password has validated, so the username is already confirmed and
  surfacing the reason leaks nothing about user existence. Genuine
  credential errors stay masked.

## [2.0.16] (2026-05-27)

### Changed

- **Unified Pro-promo frequency cap.** New
  `ReportedIP_Hive_Promo_Manager` is the single source of truth for
  "may this upgrade hint show now?", kill-switch (Settings →
  Notifications), 90-day global cap per admin across all promo
  surfaces, 60-day cooldown after a dismiss per feature, and a
  permanent per-user opt-out. WooCommerce 2FA banner, Frontend-2FA
  inline upsell card, Mail/SMS-Relay dashboard card and the
  Hardening Mode info block now all route through it instead of
  carrying their own ad-hoc cooldowns. A free-tier admin will see
  at most ~4 dezente promo touches per year.
- **Removed a duplicate Frontend-2FA upsell card from the Hardening
  Mode tab.** The card belonged to the WC-Frontend-2FA feature and
  had no business advertising itself on the Hardening tab.
- **`Two_Factor_Recommend` soft banner.** Dismiss cooldown raised
  from 30 minutes to 14 days and a new "Don't show this again" link
  records a per-user permanent opt-out. The hard-block onboarding
  path for privileged roles is untouched, security recommendation
  still wins over comfort.

### Added

- **Cap-status notice.** When the mail or SMS relay returns HTTP 402
  (monthly cap) or 429 (recipient/site backoff) the provider stamps
  a network-wide `reportedip_hive_relay_cap_state_*` site-transient.
  Admin pages render a non-promotional warning notice (priority 5,
  dismissible for 24 h) explaining that mails currently fall back to
  `wp_mail()` and SMS-2FA is paused, with a link to the quota
  details. The cap state is auto-cleared by the next successful
  `/relay-quota` refresh whose snapshot shows usage below the limit.
- **Quota-warning mails (PRICING-PLAN.md §8).** New
  `ReportedIP_Hive_Quota_Notifier` evaluates the relay-quota
  snapshot after every six-hour cron refresh and sends one factual
  mail to the alert-recipient list when a channel crosses 80 % or
  100 % of its monthly allowance. Per channel + stage there is a
  30-day cooldown, and the cooldown automatically resets at every
  new billing period (`period_start` flip).
- **Welcome / goodbye mail on tier change.** `Tier_Upgrade::on_tier_changed`
  now also handles the downgrade path: clears the stale post-upgrade
  banner state, soft-disables the WooCommerce Frontend-2FA toggle
  (data preserved for a smooth re-upgrade) and sends a short,
  factual mail. Upgrades trigger a similarly factual welcome mail
  pointing at the remaining setup steps. Both mails can be
  suppressed via the new Settings → Notifications toggle.
- **Settings → Notifications.** Three new toggles: hide all upgrade
  hints (default off, hints stay on), email when the relay quota
  reaches 80 % / 100 %, email when the plan changes. Security
  recommendations and operational status notices are deliberately
  not gated by these toggles.

### Fixed

- **Hardening Mode no longer re-arms itself after natural expiry or
  admin deactivate when the same minute-bucket is still in the 2 h SQL
  lookback.** The per-`time_window` marker now stores the canonical
  strongest reason payload (not just a presence flag), so suppression
  survives the lazy wipe of `TRANSIENT_REASON` in {@see is_active()}
  and the explicit clear in {@see deactivate()}. The activate path
  compares the candidate against the marker payload when the live
  reason transient is gone, instead of treating "no live reason" as
  "fresh trigger". `deactivate('admin')` now also clears the marker
  for the live reason's `time_window` so an admin override sticks.
- **TTL-low extension keeps the strongest reason and the suppression
  marker alive past 25 h.** Previously `TRANSIENT_REASON` (TTL =
  duration + 1 d) expired while `TRANSIENT_UNTIL` kept getting bumped
  by hourly extensions; once the reason was gone the next weak sweep
  fell into the full-activate path and clobbered the original
  strongest trigger payload with a high-severity event. The extension
  branch now refreshes the marker TTL alongside `TRANSIENT_UNTIL` and
  records a marker for the candidate's `time_window` so a follow-up
  sweep cannot trigger another `hardening_mode_extended` log for the
  same bucket.
- **Per-row `coordinated_attack_detected` critical events are now
  suppressed across cron sweeps for the same minute-bucket.**
  `Security_Monitor::check_coordinated_attacks()` writes a 2 h log
  marker per `time_window` so the structured critical event fires once
  per pattern instead of once per cron tick, the hourly Activity-log
  noise the previous changelog blamed on the cron wrapper entry was in
  fact this inner stream.
- **`cron_sync_reputation()` no longer logs a duplicate critical
  `Coordinated attacks detected` aggregate.** Subsumed by the inner
  per-pattern `coordinated_attack_detected` events above.
- **Enterprise / Honeypot tier no longer hits the queue `no_quota`
  short-circuit when the upstream stamps `remaining_reports = 0` on
  an unlimited account.** A shared helper `quota_is_unlimited()`
  drives both `has_report_quota()` and `get_quota_status()`, so the
  unlimited-detection cannot drift between the two helpers; unlimited
  tiers are reported back as `remaining = -1`, matching the `>= 0`
  guard in `process_report_queue()`.
- **Relay-mail / relay-sms 429 backoff now uses `set_site_transient`
  (network-wide on multisite), preserves the original HTTP status
  code in the cooldown payload, parses HTTP-date `Retry-After`
  headers correctly, and caps the cooldown at `DAY_IN_SECONDS` (not
  one hour).** Each fix corrects a real observable behaviour on
  a multisite customer's relay-mail history: per-blog transients let three
  subsites independently flood the per-recipient server cap; the
  prior synthetic 429 masked a 402 monthly-cap as a "too many sends"
  message and hid the upgrade prompt; HTTP-date Retry-After cast to
  `(int)` collapsed to 0 → 5-minute default; the 1 h clamp generated
  hourly probes against a 24 h server cap.
- **2FA SMS code transient is now written AFTER the provider accepts
  the send, not before.** A pre-dispatch write left stale code hashes
  in `_transient_rip_2fa_sms_code_<user>` for 10 minutes when the
  relay short-circuited (e.g. via the new client_backoff cooldown),
  and the local backoff ladder never advanced because
  `record_send()` ran on the success branch.
- **Admin "Send test mail" now surfaces a banner when the relay
  fallback to `wp_mail()` was used.** A new
  `ReportedIP_Hive_API::is_relay_in_backoff()` probe runs before the
  mailer call so the AJAX response can warn the admin that they did
  not just validate the managed-relay path.
- **Plugin uninstall now also flushes plugin transients.**
  `delete_all_plugin_options` enumerated `option_name LIKE
  'reportedip_hive_%'`, which does not match the `_transient_...` /
  `_site_transient_...` rows WordPress stores transients under. The new
  `reportedip_hive_hardening_seen_*`, `reportedip_hive_hardening_logged_window_*`
  and `reportedip_hive_relay_bo_*` keys would otherwise survive
  uninstall and confuse a fresh re-install.
- **Logs UI dropdown lists the new event types.** Operators can now
  filter for `hardening_mode_extended` and the structured
  `coordinated_attack_detected` events directly.

## [2.0.15] (2026-05-21)

### Fixed

- **Multi-recipient admin notifications now actually go out via the
  managed mail relay.** `Security_Monitor::send_admin_alert()`
  (`class-security-monitor.php:912`) builds the recipient field as
  `implode(', ', $recipients)`, the standard WP_Mail convention. The
  Hive Relay REST endpoint (`POST /relay-mail` in `reportedip-service`)
  validates a single address per request via
  `sanitize_email` + `is_email`, so `"a@x, b@y"` 422s and the whole
  alert is dropped. The site logs `mail_failed` and the admin never
  sees the notification.
- `ReportedIP_Hive_Mailer::send()` now detects a comma-separated `to`
  field, splits it into individual recipients and dispatches one mail
  per address through the same provider stack. `split_recipients()`
  trims/filters empty fragments; `dispatch_one()` houses the existing
  render → provider → log path so the per-recipient bookkeeping stays
  identical to the previous single-recipient flow. Local `wp_mail`
  fallback is unaffected (it accepts comma-lists natively, but the
  split path is consistent across providers).

### Notes

- The 14-day per-event cooldown and the burst-suppression cap in
  `send_admin_alert()` still apply to the **first** recipient, once
  the cooldown fires for that combination, the remaining recipients in
  the same call all benefit from the same `set_transient()` slot.
  That matches the legacy behaviour and avoids N× the cooldown
  bookkeeping per delivery.

## [2.0.14] (2026-05-20)

### New

- **Decoy bait-path list expanded from 16 to 40 entries.** New additions:
  - Full `wp-config.php.*` Backup family, `.bak`, `.old`, `.save`,
    `.orig`, `.swp`, `.txt`, trailing `~`.
  - More `.env*` Backups, `.production.bak`, `.local.bak`, `.orig`.
  - Joomla `configuration.php.bak`.
  - Common SQL dumps at the webroot, `dump.sql`, `database.sql`,
    `backup.sql`, `db.sql`.
  - Apache `.htpasswd`, `.htaccess.bak`.
  - Cloud credentials, `.aws/credentials`, `.aws/config`.
  - SSH keys, `.ssh/id_rsa`, `.ssh/authorized_keys`.
  - Private-key files at the webroot, `id_rsa`, `private.key`,
    `server.key`.
- **`nginx_snippet_exact_match()`**, new alternative server snippet
  that emits one `location = /<bait>` line per default path. Exact-match
  locations have higher nginx priority than any regex location, so the
  snippet still works when the host template ships a
  `location ~ /\.  { deny all; }` dot-file deny rule before the site's
  custom directives (typical on ISPConfig). The Settings tab shows both
  variants, regex form (plain nginx) and exact-match form (ISPConfig
  & managed stacks), with a short hint when to pick which.

### Changed

- **`is_decoy_path()` accepts nested decoy paths with the same
  one-optional-subdir prefix rule the rewrite regex uses.** Detection
  matches `/.aws/credentials`, `/site-a/.aws/credentials` and
  `/wp-content/.aws/credentials`, but stops at two or more subdir
  segments (`/wp-content/uploads/.ssh/id_rsa` does NOT match). Keeps
  PHP detection consistent with the auto-managed `.htaccess` block and
  both nginx snippets.

## [2.0.13] (2026-05-20)

### Fixed

- **Every locally auto-blocked offender is now actually reported to the
  community.** `Database::is_recently_processed()`
  (`class-database.php:545`) used to count rows in
  `wp_reportedip_hive_blocked` and short-circuit with
  `reason=recently_blocked` whenever a block existed for that IP in the
  last 24 hours. But the auto-block is the **direct consequence** of the
  detection that is calling `queue_api_report()`, so every fresh hit
  was guaranteed to find its own block in the table and skip the queue
  insert. End result: `Total API calls > 0`, `Submission counter = 0`
  forever, `api_queue` permanently empty.
- The blocked-table check is removed. Only the existing `api_queue`
  check (rows with `status=completed` in the last 24 h) gates the
  cooldown now, which is the dedup behaviour the helper is supposed to
  enforce. Combined with the 2.0.12 Decoy fix, every sensor
  (`decoy_pathblock_hit`, `user_enumeration`, `failed_login`,
  `scan_404`, `wc_login_failed`, `2fa_brute_force`, ...) now reaches the
  Hive API after the local block.

### Tests

- `ApiQueueRecoveryTest::test_is_recently_processed_filters_to_completed_only`
  updated, the helper now executes a single prepared query against
  `api_queue` (no more redundant `blocked`-table count).
- New `ApiQueueRecoveryTest::test_recently_blocked_ip_is_no_longer_excluded`
  regression-guards the fix.

## [2.0.12] (2026-05-20)

### Fixed

- **Decoy Path Block now actually reaches the community-report queue.** The
  2.0.11 rewrite assumed `Logger::log_security_event()` would forward
  `severity=high` events to the API automatically, it does not. The logger
  only writes to the local `logs` table; queueing to `api_queue` always
  goes through `Security_Monitor::report_security_event()` explicitly
  (see `class-security-monitor.php:521`). `Decoy_Path_Block::maybe_block()`
  now calls both: local log first (so the event is visible on the
  dashboard even if the community layer is throttled / disabled / local
  mode), then `report_security_event()` so Hive picks the right category
  IDs, runs the cooldown / dedup checks and inserts the row in
  `api_queue`.
- **`Security_Monitor::$default_category_mapping`** gets a new entry
  `decoy_pathblock_hit => [21, 15]` (admin-scanning + reputation),
  consistent with the existing `admin_scanning` mapping. Without this
  entry the call would have fallen through to the generic `[15]`
  fallback.

### Notes

- Historical `decoy_pathblock_hit` rows in `logs` from 2.0.9 → 2.0.11
  cannot be retro-reported: the `queue_api_report()` dedup window
  (1 h pending / 15 min failed / 24 h cooldown) would suppress them
  anyway. Fresh hits after the upgrade start queueing as expected.

## [2.0.11] (2026-05-20)

### Changed

- **Decoy Path Block is now detect-and-report, not detect-and-block.** The
  sensor in `includes/class-decoy-path-block.php` no longer calls
  `IP_Manager::block_ip()`, a single false-positive (backup plugin writing
  `wp-config.old.php`, admin testing the bait URL, an old crawler probing
  stale paths) would otherwise have locked the site out of its own traffic
  for 24 hours. The hit is still logged at severity `high` and forwarded to
  the community-reputation queue by the existing `Logger` → `api_queue`
  pipeline; the visitor still sees a per-request 403.
- **Server-config snippets now rewrite to WordPress, not `[F,L]` / `return
  403`.** An Apache `[F,L]` would skip PHP entirely and silence both the
  local log and the community report, defeating the sensor. The new
  Apache snippet is `RewriteRule ^ /index.php [L,QSA]`; nginx equivalent
  is `rewrite ^ /index.php last;`. Both cover Multisite subdir prefixes
  (`/site-a/.env.backup`) via the same regex group the PHP basename
  fallback uses.

### New

- **`includes/class-decoy-htaccess-writer.php`**, Hive now auto-manages
  the Apache rewrite block inside the site's root `.htaccess` (markers
  `# BEGIN ReportedIP Hive Decoy` / `# END ReportedIP Hive Decoy`). The
  block is placed ABOVE `# BEGIN WordPress` so it wins over WP's
  `RewriteCond %{REQUEST_FILENAME} -f` short-circuit, that is the only
  position where a real bait file on disk (`.env.backup` left by
  Composer, etc.) is reliably routed through WordPress instead of being
  served directly by Apache. The writer uses WP-Core
  `insert_with_markers()` (no roll-your-own parser), self-heals once per
  hour on `admin_init`, hooks activation / deactivation to write / remove
  the block, and exposes `is_writable_target()` / `is_block_present()`
  for the Settings status box.
- **Settings UI** (`admin/class-admin-settings.php`), status box shows
  "Auto-managed" (success) when the writer holds the block, "Read-only"
  (warning) when `.htaccess` is not writable or this server does not
  use one (nginx). The Apache + nginx snippets remain visible below as
  live preview and copy-paste fallback.

### Removed

- Option `reportedip_hive_decoy_block_hours` is gone (no local block, no
  duration knob). `Defaults::SAFE_OPTIONS` and the settings form lose
  the key.

### Migrations

- `Migration_Manager::migrate_to_v7()` runs once and
  - deletes all rows in `wp_reportedip_hive_blocked` with `reason LIKE
    'decoy_pathblock:%'`, cleanup of stale entries written by 2.0.9 /
    2.0.10,
  - deletes the now-defunct `reportedip_hive_decoy_block_hours` option
    site-wide on Multisite and locally on single-site.

## [2.0.10] (2026-05-20)

### Fixed

- **Decoy Path Block respects report-only mode.** `maybe_block()` was sending
  the 403 + `exit` even when `reportedip_hive_report_only_mode` was active.
  The event was still logged (correct) but the user-visible block surfaced
  during audits. The report-only guard now runs before the 403/exit branch.
- **Decoy Path matcher recognises subdirectory-prefixed bait names.** On
  Multisite subdir installs the request URI for a subsite is
  `/site-a/.env.backup`. The matcher previously compared the full path only
  and missed the bait. Added a basename fallback: the canonical full-path
  match keeps running first; only if it misses does the matcher also check
  the basename against the bait list. New unit-test case
  `test_basename_match_for_multisite_subdirs` covers the scenario.

### Notes

- Behaviour on `.php`-suffixed bait paths inside a Multisite subdir (e.g.
  `/site-a/wp-config.old.php`) is unchanged, the default WordPress `.htaccess`
  rewrites strip the leading subsite segment and Apache returns 404 before
  PHP loads. That is exactly what the optional server-level `.htaccess` /
  nginx snippets in Settings → Detection are for.

## [2.0.9] (2026-05-21)

### Security

- **Decoy Path Block (Free).** New sensor in `includes/class-decoy-path-block.php`
  bans the source IP on the **first** request to a known bait path
  (`.env.backup`, `wp-config.old.php`, `db-dump-master.sql.php`,
  `admin-shell-console.php`, `debug-logs-temp.php`, ...). Distinct from the
  existing `Scan_Detector` which counts honeypath-404s in an N-of-Y window.
  legitimate visitors never request these paths, the first hit IS the attack.
  Default 24-hour block, configurable in Settings → Detection. Default-on,
  available on every tier.
- **No physical decoy files.** Detection lives entirely in the request
  pipeline; nothing is dropped on disk. Compatible with every backup /
  migration workflow.
- **Optional server-level snippets.** The Settings tab exposes ready-to-paste
  `.htaccess` and nginx snippets so admins can block these paths at the
  server level (pre-PHP) if they want extra hardening. The plugin does NOT
  write to server configs.

### New

- Filter `reportedip_hive_decoy_paths` to extend the built-in bait list.
- `Mode_Manager::FEATURE_MATRIX` entry `decoy_pathblock`.
- Options `reportedip_hive_decoy_pathblock_enabled` (bool, default true) +
  `reportedip_hive_decoy_block_hours` (int 1–168, default 24).
- Log event `decoy_pathblock_hit` (severity high). Hardening-Mode log
  decoration from 2.0.8 applies automatically.

## [2.0.8] (2026-05-20)

### Security

- **Hardening Mode on coordinated attacks (Professional plan and higher).**
  When `Security_Monitor::check_coordinated_attacks()` detects ≥ 3 IPs /
  ≥ 20 failed logins in the same minute, the plugin activates a
  network-wide hardening window (default 60 min, configurable 5–360).
  During the window:
    - failed-login threshold tightens from 5 / 15 min → 2 / 5 min
    - reputation block threshold from 75 % → 60 %
  Effective thresholds are always `min( admin-configured, hardening
  default )`, stricter manual values are never softened.
- **Realtime detection.** The coordinated-attack probe now also runs
  inside `wp_login_failed` (debounced to once per 60 s via a site-wide
  transient). Reaction time drops from up to one hour (cron-only) to
  under a minute. Toggle in the new Settings tab; the hourly cron stays
  as a fallback.

### New

- **`ReportedIP_Hive_Hardening_Mode`** helper class
  (`includes/class-hardening-mode.php`) exposes `is_active()`,
  `expires_at()`, `current_reason()`, `is_available()`, `activate()`,
  `deactivate()` and the three `effective_*` clamps used by
  `pre_auth_check()` and `check_failed_login_threshold()`.
- **PRO-tier feature flag** `hardening_mode` added to
  `Mode_Manager::FEATURE_MATRIX` with `requires_tier = 'professional'`.
  Free / Contributor see the Settings tab with a PRO-upsell card; the
  master toggle and sub-fields are disabled.
- **Dedicated Settings tab "Hardening Mode"** with master toggle and
  five sub-settings (duration, realtime detection, failed-login
  threshold, failed-login timeframe, reputation threshold). Sub-fields
  visually grey out while the master is off (`assets/js/admin.js`).
- **Admin-bar indicator.** While hardening is active the WordPress admin
  bar shows a red node with countdown + dropdown (trigger reason,
  manage link). Implemented in `ReportedIP_Hive_Admin_Bar`
  (`includes/class-admin-bar.php`); inline-styles attached to
  `admin-bar` so the indicator is visible on every wp-admin page, not
  just plugin pages.
- **WP-CLI commands** `wp reportedip hardening status|activate
  [--minutes=<int>]|deactivate`.
- **AJAX action** `reportedip_hive_hardening_deactivate` for the
  Settings-tab banner button (nonce + `manage_options` /
  `manage_network_options`).
- **Log markers during hardening.** `Logger::log_security_event()` now
  decorates every event written while
  `Hardening_Mode::is_active()` with `details.hardening_active = true`
  and `details.hardening_expires_at`. The Logs admin table renders a
  `Hardening` badge next to the event type and offers a "During
  Hardening only" filter checkbox. Dedicated events
  `hardening_mode_activated` (severity `high`) and
  `hardening_mode_deactivated` (severity `low`) record activations and
  the actor (`admin` / `cli` / `expired`).

## [2.0.7] (2026-05-20)

### Changed

- **Hourly API rate-limit is now split into three independent buckets.**
  `reputation` (IP lookups), `submission` (report queue / positive
  feedback) and `meta` (verify-key, quota sync, notification config)
  each have their own counter. A bot-driven reputation scan storm can
  no longer freeze the report queue or starve quota sync, the buckets
  are isolated, and each one tracks its own `set_transient(
  reportedip_hive_hourly_api_calls_<bucket>, ... )`.
- **Caps now scale with the active tier.** New
  `ReportedIP_Hive_Mode_Manager::default_api_rate_limits_for_tier()`
  resolves the per-bucket caps from the current tier
  (Free 150/h reputation · Professional 3 000/h · Business 12 000/h ·
  Enterprise unlimited), derived from the daily quotas with a 3× spike
  factor so a single hour cannot burn the whole daily allowance.
- **`Max API calls per hour` setting accepts 0 = auto.** Migration v6
  resets the value to `0` on every install (including manual
  overrides) so tier-bound caps kick in automatically. A positive
  number remains a uniform override across all three buckets. Min is
  now 0 (was 10), max raised to 100 000 (was 10 000).
- **Counter telemetry now tracks all outgoing endpoints.** Previously
  only `check_ip_reputation()` incremented the counter, so the report
  queue and meta calls were invisible. `report_ip()`,
  `report_positive_feedback()`, `verify_api_key()`, `get_relay_quota()`,
  `sync_notification_config()`, `get_categories()` and
  `test_connection()` now call `track_api_call()` with the correct
  bucket so the admin "API call usage" card and the new bucket counters
  reflect reality.

### New

- **`Mode_Manager::get_api_rate_limit_snapshot()`** returns `{tier,
  source:'auto'|'manual', limits:{reputation,submission,meta},
  used:{reputation,submission,meta}}`, single contract for the admin
  card, the degraded-banner helper and future dashboards.
- **`Mode_Manager::is_community_layer_degraded()`** is true when
  Community mode is active and either the server-side 429 reset is
  pending or any bucket sits at ≥ 80 % of its effective limit.
- **`render_api_usage_card()` shows three separate "This hour"
  buckets** (reputation / submission / meta) with the tier source
  label ("auto · Free tier" or "manual override"). Unlimited buckets
  render as ∞.
- **Inline admin banner.** When `is_community_layer_degraded()` flips
  to true the Hive admin pages show a `rip-alert--warning` banner
  explaining that the local firewall remains active and the community
  threat-check pauses until the hourly counter resets. Links to the
  Community / pricing page for a tier upgrade.

### Fixed

- **`process_report_queue()` now consults the right bucket.** The
  pre-flight `is_rate_limited()` check inside the queue cron now asks
  the `submission` bucket only, so a saturated reputation bucket
  cannot block report drains.
- **`has_report_quota()` mirrors that** so the in-line `report_ip()`
  guard agrees with the queue-cron guard.

### Migration

- Schema version bumps to **6**. `Migration_Manager::migrate_to_v6()`
  resets `reportedip_hive_max_api_calls_per_hour` to `0` (auto /
  tier-bound) for every installation, idempotent on re-run, and drops
  the legacy single-counter transient so the new per-bucket counters
  start clean.

## [2.0.6] (2026-05-19)

### Fixed

- **2FA onboarding buttons stay readable under hostile themes.** The
  filled button variants (`rip-button--primary/success/danger`) on the
  `/wp-admin/admin.php?page=reportedip-hive-2fa-onboarding` page now
  pin their text to white via `!important`. Some themes ship a global
  `body button { color: ... }` rule that, despite the design-system's
  scoped selector, won on specificity and produced unreadable buttons
  (white text on white background) on those installs.
- **Setup wizard now actually opens after a fresh activation.** The
  activation hook wrote `set_site_transient(...activation_redirect...)`, but
  the redirect guard in `admin_init` consumed it with `get_transient()`
  - read and write hit different storage keys (`_site_transient_...` vs.
  `_transient_...`) on single-site as well as multisite, so the wizard
  redirect never fired. Both halves now use the `_site_transient_`
  family.

### Changed

- **Admin email burst protection.** `send_admin_notification()` keeps
  the existing per-(IP × event_type) 60-minute cooldown but adds a
  second, global per-event_type cap (`reportedip_hive_notify_event_cap_minutes`,
  default 15 min). During a distributed brute-force the first alert
  still goes out immediately; further alerts of the same `event_type`
  from any IP are folded into a suppression counter and surfaced as a
  "Burst suppression: N additional alerts (M distinct IPs) since ..."
  block, both in the HTML and the plain-text body, on the next
  outgoing mail. Suppressed alerts continue to land in the logs as
  `notification_event_cap_suppressed` events. Solves the situation
  where the relay server's per-recipient progressive backoff was
  rejecting (HTTP 429) tens of identical alerts and the wp_mail()
  fallback was flooding the operator's mailbox.

## [2.0.5] (2026-05-18)

### Security

- Search engine and AI crawler User-Agents (Googlebot, Bingbot, DuckDuckBot,
  Applebot, YandexBot, GPTBot, ChatGPT-User, ClaudeBot, PerplexityBot,
  Amazonbot, CCBot, MetaExternalAgent and others) are now excluded from the
  404 burst trigger (`ReportedIP_Hive_Scan_Detector`) and the REST burst
  trigger (`ReportedIP_Hive_REST_Monitor`). Sites no longer fall out of
  Google or AI-crawler indexes because a legitimate sweep over stale URLs
  pushed the source IP into the progressive block ladder.
- Honeypot-path detection (`/.env`, `/wp-config.php.bak`, `/.git/config`,
  `/phpmyadmin/`, `/.aws/credentials`, `/.ssh/id_rsa`, ...) stays active for
  **all** visitors, including requests that present a spoofed bot
  User-Agent, a "Googlebot" request to `/.env` IS the attack indicator
  and continues to trigger immediately.

### New

- `ReportedIP_Hive_Bot_Allowlist` class, stateless, request-cached
  User-Agent pattern matcher. Default list covers the major search
  engines, social-preview crawlers and AI/LLM crawlers; extensible via
  the `reportedip_hive_bot_allowlist_patterns` filter.
- New option `reportedip_hive_bot_allowlist_enabled` (default `true`) with
  a toggle in **Settings → Protection → 404 / Scanner detection** so
  operators can disable the bypass site-wide if needed.

## [2.0.4] (2026-05-13)

### Changed

- **SMS routing decisions move from the client to the relay server.** The
  29-country EU country-code whitelist that `ReportedIP_Hive_Phone_Validator`
  enforced on the plugin side is gone. The plugin now validates only that
  the input is a well-formed E.164 number and forwards it to the relay;
  the relay returns HTTP 422 with code `country_not_supported` for any
  destination it does not serve, mapped to a typed `WP_Error`
  (`reportedip_sms_country_not_supported`) so the 2FA UI can encourage
  TOTP, Email or a passkey instead. This removes the situation where a
  fully valid US/UK/AU number was rejected client-side even though the
  managed relay would have delivered the SMS without complaint.
- **`Two_Factor_SMS::sanitize_phone()` no longer hard-rejects non-EU
  numbers.** The blanket "Only EU phone numbers are supported for
  SMS-2FA." error is removed; format validation stays.
- **`SMS_Provider_Relay::send()` is consolidated.** Inline duplicates of
  the HTTP 402 / 429 handling are replaced with a single call into
  `interpret_result()`, which now also maps the new 422
  `country_not_supported` response.
- **UI / docs / wizard copy reworded.** Setup wizard, admin settings,
  user 2FA admin, frontend onboarding template, README and readme.txt
  no longer claim "EU-only" delivery; they describe worldwide routing
  with anti-fraud capping and the unsupported-destination behaviour.

### Deprecated

- `ReportedIP_Hive_Phone_Validator::is_eu()` and `::get_country_code()`
  retained as no-op compatibility shims for any out-of-tree caller.
  `is_eu()` now returns true for every valid E.164 input,
  `get_country_code()` returns a best-effort 1–3-digit prefix without
  consulting any whitelist. Callers inside this plugin no longer use
  either; both will go away in a future major.

### Removed

- `ReportedIP_Hive_Phone_Validator::DEFAULT_EU_CODES` constant,
  `::get_whitelist()` helper, the option
  `reportedip_hive_eu_phone_country_codes` and the filter
  `reportedip_hive_eu_phone_country_codes`.

### Tests

- `SmsProviderRelayTest` rewritten around the new contract: US numbers
  pass through to the relay, garbage strings are rejected client-side,
  HTTP 422 `country_not_supported` maps to
  `reportedip_sms_country_not_supported`. Locked-down `region()` text
  flipped from `EU (via reportedip.de)` to
  `Worldwide (via reportedip.de)`. Full unit suite stays at 463/463;
  multisite suite at 19/19.

## [2.0.3] (2026-05-12)

### Fixed

- **Password reset is no longer gated for users without a real second
  factor.** The reset challenge used to fire as soon as any 2FA method was
  set on the account, including email, which the gate then excluded from
  the picker. Users who had only email-2FA enrolled (plus stale recovery
  codes from an earlier setup) were forced onto a recovery-code prompt
  for codes they may never have stored, with no way out except contacting
  an admin. The gate now uses `should_gate_user()`, which fires only when
  at least one non-excluded factor (TOTP, SMS, WebAuthn) is enrolled.
  Email-only or recovery-codes-only users get the standard WordPress
  password reset flow.
- **API-stats counter no longer warns on partial state.** `track_api_call()`
  read the stored `reportedip_hive_api_stats` array and accessed
  `successful_calls` / `failed_calls` directly. If the option was missing
  one of those keys (e.g. after a partial migration), PHP emitted an
  `Undefined array key` warning that surfaced as visible output ahead of
  cookie / redirect headers on the very next request. The helper now
  merges the stored array on top of the full defaults before incrementing.

### Tests

- New unit coverage for `Two_Factor_Reset_Gate::should_gate_user()` plus a
  source-pattern lock so the gate is forced to route both
  `on_validate_reset()` and `on_password_reset()` through the helper.
- Multisite E2E `network-active` smoke test now asserts the row's `active`
  class and the "Network Deactivate" action, matching what current
  WordPress core actually renders. The previous `span.network-active` /
  `td.column-active` selectors targeted markup that is no longer emitted.

## [2.0.1] (2026-05-08)

Fixes silent failures and invisible errors on the password-reset 2FA
challenge page (`wp-login.php?action=reportedip_2fa_reset`), and lifts
the verify switch into a shared helper so the login + reset surfaces
can no longer drift apart.

### Fixed

- **Wrong recovery / TOTP / SMS code now shows an error.** The challenge
  page used to render the failure only via `login_header()`, third-party
  plugins that filter `wp_login_errors` would strip it, and the WP-default
  `#login_error` block was outside our card. Errors are now rendered
  inline as a `rip-alert--danger` block inside the `.rip-2fa-challenge`
  card and remain visible regardless of `wp_login_errors` filters.
- **Initial SMS / email is dispatched on first land.** Previously the
  challenge page only sent an SMS when `?method=sms` was already in the
  URL, which never happened on the first redirect from
  `validate_password_reset`. Users with SMS-only 2FA saw an empty form
  and no message. The dispatch now happens in `on_validate_reset()`
  before the redirect, mirroring the login flow.
- **Send-failures are surfaced.** The `WP_Error` returned by
  `Two_Factor_SMS::send_code()` / `Two_Factor_Email::send_code()` is no
  longer discarded, it lands in the inline error alert with the
  provider's reason (`SMS sending is not configured.`,
  `No phone number is stored for this user.`, ...) and is logged under the
  new `2fa_reset_send_failed` event.
- **CSS scope covers the reset action.** `assets/css/two-factor.css`
  selectors now include `body.login-action-reportedip_2fa_reset` so the
  page chrome, font, and `#login_error` styling match the login flow.

### New

- **Server-side resend.** `?resend_sms=1` / `?resend_email=1` URL
  parameters trigger a fresh OTP without losing the challenge session,
  matching the login flow's resend pattern. The challenge template
  renders a "Resend the SMS / email code" link with the cooldown from
  `Two_Factor_SMS::get_resend_wait_seconds()` /
  `Two_Factor_Email::get_resend_wait_seconds()`.
- **Method-health assessment.** `assess_methods_health()` checks each
  eligible method for usability before render: TOTP secrets are checked
  for presence and decryptability, SMS for provider readiness and a
  stored phone number, WebAuthn for the provider class. Methods that
  fail the check are removed from the picker. When **none** of the
  eligible methods is usable the gate hard-stops with a new
  `2fa_reset_no_usable_method` event and a "contact your administrator"
  page, instead of dropping the user into an "Invalid code" loop.
- **Admin alert covers all lockout reasons.** The previous
  `notify_admins_email_only_block()` is now `notify_admins_user_locked_out()`
  and accepts a reason key (`email_only`, `no_eligible_method`,
  `no_usable_method`). For the new `no_usable_method` case the email
  body lists which methods are broken and why, so the admin can fix the
  account directly without a back-and-forth.

### Changed

- **Shared verify helper.** The per-method verification switch (TOTP /
  SMS / Email / WebAuthn / Recovery) is extracted into
  `ReportedIP_Hive_Two_Factor_Verifier::verify_method()`. Both
  `Two_Factor::verify_2fa_code()` and `Two_Factor_Reset_Gate::verify_method_code()`
  delegate to it. The reset path passes a callback so its surface-specific
  `2fa_reset_verify_internal_error` events still fire on
  `missing_secret` / `decrypt_failed`. No behaviour change for the login
  flow.

## [2.0.0] (2026-05-08)

Promotes `2.0.0-beta.1` to GA after a week of dual-stack hardening on the
WPMU+single-site Docker setup. All beta-1 functionality is unchanged;
this section lists the additions and fixes that landed on top.

### New

- **Per-blog resolve-cache isolation**: `Option_Routing::cache_key()` now
  suffixes the bucket with `get_current_blog_id()` so a `switch_to_blog()`
  in the same request no longer leaks resolved overrides across sub-sites.
- **`Option_Routing::get_network_enforce_roles()` / `get_site_enforce_roles_extra()`**.
  pure-list helpers consumed by the Site-2FA UI to draw the
  "enforced by network" badge without merging the two lists.
- **Network-admin Settings-API save handler**: forms now post to a custom
  `network_admin_edit_reportedip_hive_save_settings` route. WordPress'
  `options.php` is wp_options-only on multisite, so saves silently
  vanished into the main site's wp_options instead of landing in
  sitemeta. The new handler hands the value to `update_site_option`,
  which routes through `sanitize_option` exactly once, fixes complex
  array sanitizers (`enforce_roles`, `allowed_methods`,
  `reminder_hard_roles`) collapsing to `'[]'`.
- **`Two_Factor_Frontend::flush_slug_memo()`** plus the matching
  `update_*_option_*`-hook chain so a Site-2FA save is reflected on the
  same render.
- **Mode_Manager site-option adapter** (`on_mode_site_option_updated`)
  mirrors the single-site `update_option_*` listener for the sitemeta
  storage path so the cached mode and `reportedip_hive_mode_changed`
  action stay accurate on Multisite.
- **Site-2FA UI redesign** in `rip-settings-section` style matching the
  Network 2FA tab: Network configuration block lists every relevant
  network-default with a status badge, Frontend-2FA section gates with
  the standard tier-lock card, additional-roles checklist marks
  network-required roles as `checked + disabled` with an "enforced by
  network" badge.
- **Extended multisite test suite** (`tests/Multisite/OptionRoutingExtendedTest.php`,
  +10 tests) lock in: per-blog cache isolation, setup-slug override,
  pure-network/pure-site role helpers, slug-memo invalidation,
  Mode_Manager sitemeta-hook adapter, network-admin save handler,
  default-slug constant.
- **Round-trip diagnostic** (`scripts/option-roundtrip-test.php`)
  exercises 105 representative option keys via WP-CLI on demand;
  100 % pass on both stacks confirms storage routing is correct.

### Changed

- Direct `get_option`/`update_option`/`delete_option` calls for plugin
  options removed from `Mode_Manager`, `Two_Factor_Frontend`,
  `Two_Factor_Recommend`, `Two_Factor_SMS`, `Two_Factor_Reset_Gate`,
  `Two_Factor_WC_Notice`, `Tier_Upgrade`, `API_Client`, `Cache`,
  `Setup_Wizard`, `Admin_Settings::sanitize_operation_mode()`, plus
  the activation hook in `reportedip-hive.php`. Every read/write of a
  `reportedip_hive_*` key now goes through `Option_Routing`.
  consistent with the beta-1 sweep that missed these later additions.
- `DEFAULT_FRONTEND_SLUG` changed from `2fa-login` (introduced in beta-1)
  back to `reportedip-hive-2fa` so installs that already exposed
  `/reportedip-hive-2fa/` keep their public URL across the upgrade.
- `Site-2FA-Settings` save handler `array_diff()`s network-required
  roles out of the persisted extras so a future network-admin removal
  does not leave stale per-site overrides behind.
- Network admin save no longer pre-sanitises before
  `update_site_option`; relies on `sanitize_option_*` running once
  inside `update_network_option`. Avoids the double-callback regression
  that collapsed array values to `'[]'`.

### Fixed

- 2FA reminder *Hard-block roles* and the WooCommerce *Frontend login*
  toggles silently bounced back to their previous value on every save
  in Network Admin, the Settings API form posted to `options.php`
  which on Multisite writes to wp_options of the main site, while the
  rest of the codebase reads from sitemeta. Fixed via the new
  network-admin save handler.
- API-Key *Test Connection* button on the Network Admin reported "no
  API key configured" right after a successful save because the API
  client read the key from sitemeta but the save had landed in
  wp_options. Same root cause, same fix.
- "Settings saved." admin notice now appears after a successful
  network-admin save (was silently missing).
- Frontend-2FA `Available with Professional plan` upsell card extracted
  into the shared `render_frontend_2fa_pro_upsell()` helper and styled
  with `.rip-pro-upsell__title/__features/__cta` BEM classes.
  removes inline `style=""` and unifies the bullet list across the
  Network and Site-Admin views (the Site variant was missing the WC
  Blocks bullet).
- Inline `margin-left: var(--rip-space-2)` on the "enforced by network"
  badge replaced with a `.rip-badge--inline` modifier (anti-AI-watermark
  rule from `CLAUDE.md`).

### Tooling

- PHPStan bumped from 1.12 to **2.1** and `szepeviktor/phpstan-wordpress`
  from 1.3 to **2.0**. Twelve newly-flagged errors fixed at the source
  (no `@phpstan-ignore` baseline): redundant `!== null` / `!== ''`
  guards after type narrowing, dead `class_exists()` /
  `method_exists()` defensive shims, `defined('DOING_CRON')` swapped
  for `wp_doing_cron()`, `Defaults::get()` return type tightened to
  `int|string`, the IP-export `array_filter` replaced with a foreach
  PHPStan can resolve.
- `phpstan.neon` excludePaths now mark optional dirs with the `(?)`
  suffix that PHPStan 2.x requires; `tests/phpstan-bootstrap.php`
  defines `REPORTEDIP_HIVE_PLUGIN_DIR` as `dirname(__DIR__)` so
  `require_once` paths inside the analysed code resolve to real files.
- `dealerdirect/phpcodesniffer-composer-installer` patch bump to 1.2.1.

### Verified

- 0 PHPCS errors, PHPStan 2.1.54 *No errors*, 435/435 single-site
  PHPUnit assertions, 19/19 multisite PHPUnit assertions, 105/105
  option round-trip pass on both Docker stacks.

## [2.0.0-beta.1] (2026-05-07)

This is a **breaking change** that turns ReportedIP Hive into a fully
network-aware Multisite plugin. Single-site installs auto-migrate on the
first admin visit and behave identically to v1.x.

### New

- **Network-only activation** (`Network: true` in plugin header). On
  Multisite the plugin can only be network-activated; per-site activation
  is hidden by WordPress.
- **Service layer**: three new classes mediate all Multisite-relevant
  access, `Schema`, `Migration_Manager`, `Option_Routing`. Existing
  classes call these services rather than WordPress functions so routing
  changes are one-place work.
- **Hybrid table layout**, all seven plugin tables live under
  `$wpdb->base_prefix` (network-wide). `logs`, `api_queue`, `stats` carry
  a `blog_id` column so the Network Admin can filter and Site Admins are
  auto-scoped. `whitelist`, `blocked`, `attempts`, `trusted_devices` are
  IP-centric or user-global and intentionally have no `blog_id` so a
  single decision applies network-wide.
- **Cross-site brute-force detection**, failed logins on Site A and
  Site B aggregate into the same central `attempts` row, so a streamed
  attack across sub-sites trips the threshold faster, and one
  `blocked`-table entry blocks the IP on every site of the network.
- **Versioned migration system** with atomic site-option lock and
  automatic v4→v5 upgrade on first admin visit. Future schema bumps add
  one method (`migrate_to_v6`, `migrate_to_v7`, ...), no existing-method
  changes required.
- **Site lifecycle handling**, `wp_initialize_site` and `wp_delete_site`
  hooks keep the central tables consistent; `wpmu_delete_user` /
  `delete_user` clean up trusted-device rows for deleted users.
- **Cron scheduling on the main site only** with `is_main_site()` guard
  + `admin_init` self-heal (single source of truth in
  `Cron_Handler::schedule_cron_jobs_static()`). Avoids the N-fold
  execution problem on large networks.
- **Network-Admin UI** registered via `network_admin_menu` with the
  `manage_network_options` cap; Setup-Wizard available in the network
  admin too.
- **Read-only Site-Admin UI on Multisite**, sub-site admins see Status,
  own-site Logs (auto-scoped via `blog_id`), plus a single 2FA Site
  Settings page that exposes exactly two writable overrides:
  Frontend-2FA slug (per-site) and 2FA enforcement roles (additive only.
  cannot drop network-required roles).
- **2FA Super-Admin enforce toggle** (`reportedip_hive_2fa_enforce_super_admins`,
  default on), Multisite Super Admins are required to set up 2FA
  unconditionally, decoupled from per-site role rules.
- **Trust cookie network-wide**, `TRUSTED_COOKIE` is set with
  `SITECOOKIEPATH` so a single trust decision carries across all sites
  of a Multisite network; matches the new `trusted_devices` central
  table layout.
- **Cross-site REST throttle**, `Two_Factor_REST` IP throttle counters
  use `set_site_transient` so an attacker hitting multiple sub-sites
  cannot reset their counter by switching the host.
- **Per-site relay usage tracker**, `Relay_Usage_Tracker` keeps a
  rolling 6-month, per-blog-id counter for mail/SMS sends through the
  Hive relay, so a Network Admin can answer "which site is consuming
  the shared pool?" without round-tripping to the service.
- **Multisite PHPUnit suite** in `tests/Multisite/` driven by
  `phpunit-multisite.xml` with `WP_TESTS_MULTISITE=1`.
- **Playwright E2E suite** in `tests/e2e/` with separate projects for
  the single-site and multisite Docker stacks.
- **CI**: new `phpunit-multisite` matrix job (PHP 8.1–8.5),
  `e2e-single-site` and `e2e-multisite` job stubs.

### Changed

- `ReportedIP_Hive_Database` is now a thin shim around `Schema` for
  table creation/teardown and around `Migration_Manager` for schema
  upgrades. All other read/write methods are unchanged but operate on
  the central (`base_prefix`) tables.
- `register_activation_hook` / `register_deactivation_hook` /
  `register_uninstall_hook` route through the service layer.
- 353 plugin option calls (`get_option` / `update_option` / `delete_option`
  on any `reportedip_hive_*` key) now go through
  `Option_Routing::get/set/delete` so the network-vs-site scope is
  decided in one place. On single-site nothing changes, `get_site_option`
  falls through to `get_option`, behaviour is byte-identical to v1.x.
- `Two_Factor` cookie handling consolidated into a single
  `set_secure_cookie()` helper across the four call sites; trust-cookie
  path widens to `SITECOOKIEPATH` on Multisite.
- Single source of truth for the schema version is
  `Migration_Manager::CURRENT_VERSION = 5`. The legacy
  `Database::DB_VERSION` and `DB_VERSION_OPTION` constants were removed.
- `version` bumped to `2.0.0-beta.1`.

### Fixed

- `Two_Factor::get_trusted_table()` was still using `$wpdb->prefix` after
  the table moved to `base_prefix` in 2.0.0:silently broken on
  Multisite. Fixed via `Schema::table()`.
- Setup wizard registers on `network_admin_menu` so a Super Admin can
  reach `/wp-admin/network/admin.php?page=reportedip-hive-wizard`
  instead of getting a "Sorry, you are not allowed" page.
- Site-2FA-Settings POST: role slugs are now intersected against
  `wp_roles()->get_names()` before persist, so a crafted POST cannot
  smuggle non-existent role slugs into the enforcement list. Nonce
  failures now `wp_die()` instead of falling through silently.
- Inline `style="margin: 12px 0"` on the read-only banner replaced with
  the new design-system class `.rip-alert--banner` (anti-AI-watermark
  rule from `CLAUDE.md`).

### Performance

- `Schema::tables_exist()` folds 7 separate `SHOW TABLES` probes into a
  single `information_schema.TABLES` query.
- `Option_Routing::is_site_option()` switched from O(N) `in_array()` to
  an O(1) flipped `isset()` lookup map (350+ call sites per request).
- Per-request resolve cache for `resolve_2fa_frontend_slug()` and
  `resolve_2fa_enforce_roles()` (both are called in the login filter
  hot path); cache is invalidated via `update_option_*` /
  `update_site_option_*` action hooks for the four relevant keys.
- `admin_init` cron self-heal is gated by `!is_multisite() ||
  is_main_site()`.

### Migration notes

- Existing single-site installs migrate transparently, no data movement
  required, only `ALTER TABLE ... ADD COLUMN blog_id` (default 1).
- Existing Multisite installs that ran Hive on individual sites without
  `Network: true` get a one-time option-promotion pass: per-site
  network-class options are copied into sitemeta (first site to provide
  a value wins, no overwrites).
- Existing `trusted_devices` rows have their `expires_at` capped at
  NOW()+24h so users get a smooth re-trust window after the trust cookie
  path widens to `SITECOOKIEPATH`.

### Verified

- PHPCS clean, PHPStan level 5 clean, PHPUnit 435/435 green.
- Live-tested on a 4-site subdir Multisite stack: Network Admin (5 plugin
  pages render fault-free), Site-Admin Read-Only-UI (Status, Logs,
  2FA Site Settings with working save + per-site override isolation),
  Setup-Wizard 9 steps reachable, Super-Admin 2FA enforcement triggers
  the onboarding redirect, cross-site brute-force aggregates into one
  attempts row and the resulting block applies to a sub-site that was
  never attacked, per-site relay-usage tracker increments correctly.

## [1.7.1] (2026-05-06)

### Fixes

- **Setup wizard 2FA enforce-roles list now reflects every WP role.** The wizard previously rendered only four hardcoded checkboxes (`administrator`, `editor`, `author`, `shop_manager`) and the AJAX save handler intersected the posted roles against the same hardcoded list, every other role (`subscriber`, `contributor`, `customer`, custom roles like `seo_editor`, `shop_accountant` etc.) was silently dropped on save. The wizard now iterates over `wp_roles()->get_names()` like the 2FA settings tab and the save handler accepts every registered role, so a `subscriber` selection made in settings survives a wizard re-run instead of being reset to `["administrator"]`.

## [1.7.0] (2026-05-06)

### New

- **WooCommerce frontend login 2FA (Professional plan).** The second factor is now rendered inside the active storefront theme when a customer signs in via My Account, the classic checkout, or the WooCommerce blocks, no more bouncing them to wp-login.php. A new feature flag `frontend_2fa` in `Mode_Manager` gates the module to the Professional / Business / Enterprise tiers; existing customer 2FA secrets keep working after a downgrade, only new onboardings are blocked while the plan is below Professional.
- **Themed challenge slug + onboarding slug.** Two configurable slugs (`reportedip-hive-2fa` and `reportedip-hive-2fa-setup`, both customisable) are routed via `add_rewrite_rule()` and rendered with `get_header()` / `get_footer()`. Cache-Control, LiteSpeed and DONOTCACHE* headers are emitted up front so WP Rocket / W3TC / LiteSpeed never serve a stale challenge. Hide-Login bypass is automatic.
- **WC origin tracking on the authenticate filter.** `Two_Factor::filter_authenticate()` now persists the login origin (`wc`, `wc-block`, or empty), the referrer URL and the WooCommerce session customer-id alongside the challenge nonce. After a successful verify the customer lands back on `wc_get_checkout_url()` / `wc_get_page_permalink('myaccount')` instead of the WordPress dashboard their role cannot reach.
- **WC blocks-checkout error redirect.** A small listener on `wp.hooks` converts a `reportedip_2fa_required` REST error from the Cart / Checkout block into a `window.location` redirect to the themed challenge slug.
- **Setup wizard sub-section for the new feature.** Step 4 of the onboarding wizard now exposes the frontend toggle whenever WooCommerce is active, with a tier-lock chip on Free / Contributor.
- **Frontend-2FA settings section.** New section in the 2FA settings tab with the master toggle, the customer-opt-in flag and a descriptive help block. Sanitiser refuses to flip the toggle on when the plan does not include the feature.
- **14-day "promote to Professional" admin notice.** Free / Contributor admins on WooCommerce stores see a single `rip-alert--info` banner pitching the frontend feature, dismissable for 14 days per user. Survives a tier change cleanly: the banner falls silent the moment `feature_status('frontend_2fa')` flips to available.
- **Conflict detection.** Surfaces a warning banner inside the new settings section when Solid Security, the WordPress.org "Two Factor" plugin or Wordfence is active alongside Hive. Adds an informational note for WooCommerce Subscriptions / Memberships about the intentional magic-login bypass.

### Changed

- `Two_Factor::handle_2fa_challenge()` now accepts an optional render-context parameter so the wp-login interstitial and the new theme-frame variant share the same verify pipeline.
- `Two_Factor_Onboarding::get_onboarding_url()` returns the frontend setup slug for users without `manage_options` / `edit_posts` when the frontend module is available, so customers no longer hit a wp-admin redirect.

## [1.6.8] (2026-05-05)

### New

- **Cron Status panel: setup hint for shared-WP-Cron environments.** When all four plugin hooks have been overdue for more than 24 h, the panel now flags it with a danger banner and shows a copy-pasteable crontab snippet that runs only ReportedIP Hive's hooks via WP-CLI on a 5-minute schedule. This bypasses `WP_CRON_LOCK_TIMEOUT` (the per-spawn time budget that other plugins' heavy cron workers can exhaust before our hooks are reached). Both a standard crontab line and an ISPConfig-template variant (`{SITE_PHP}` / `{DOCROOT_CLIENT}`) are rendered; the WP-CLI path is auto-detected from the WordPress install directory.

## [1.6.7] (2026-05-05)

### Fixes

- **Relay quota dashboard no longer shows "Awaiting fresh quota data" most of the time.** The `reportedip_hive_relay_quota` transient was written with a 1 h TTL, but `cron_refresh_quota` only runs every 6 h, so for 5 of every 6 hours the dashboard rendered an empty snapshot with `is_stale = true`. TTL is now 12 h, longer than the cron interval plus one buffer window.
- **API queue cron now logs every skip reason, including `no_quota`.** The previous code suppressed the `no_quota` skip silently, which made it hard to tell whether a stuck queue was caused by an exhausted daily report limit, a stale local quota cache, or WP-Cron not firing at all. All four reasons (`unknown`, `no_quota`, `no_permission`, `daily_limit`, `rate_limited`) now produce an info-level log entry.

### New

- **Cron status panel on the System Status page.** Shows the next scheduled run for each plugin cron (`process_queue`, `refresh_quota`, `sync_reputation`, `cleanup`), highlights overdue hooks, and exposes the queue lock state. Two new admin-only AJAX actions, `reportedip_hive_run_queue_now` and `reportedip_hive_clear_queue_lock`, provide an escape hatch when WP-Cron is being blocked by a CDN or cache plugin and the queue stops draining.

## [1.6.6] (2026-05-04)

### Security (E2E hardening of the 1.6.5 password-reset gate)

- **Reset key resolver now reads the WordPress reset cookie.** The 1.6.5
  implementation only looked at `$_REQUEST['key']`, but in step 2 of the
  WordPress reset flow (`?action=rp` after the cookie-set redirect) the key
  lives in `$_COOKIE['wp-resetpass-COOKIEHASH']` as `login:key`, and in
  step 3 (resetpass POST) it lives in `$_POST['rp_key']`. The
  `validate_password_reset` hook fired but bailed out without effect on
  every standard reset, so the gate was bypassable end-to-end. Resolver now
  inspects URL → POST → cookie in that order; same fix applied to
  `get_query_login()`. Discovered while running the full Docker-stack E2E.
- **Email-only lockout no longer relies on `WP_Error`.** The
  `User_Enumeration::normalize_login_errors()` filter rewrites every
  non-2FA-flow login error to a generic `"Invalid credentials."` string to
  defeat username probing; the reset-gate lockout text was caught by that
  filter and the affected user never saw the real reason. The gate now
  renders a dedicated 403 page via `wp_die()` plus
  `emit_block_response_headers()`, which no `login_errors` filter can
  rewrite. Same path used for the no-eligible-method lockout.
- **`User_Enumeration::normalize_login_errors()` whitelist extended.**
  The filter now lets `?action=reportedip_2fa_reset` pages and any error
  text containing "reset blocked" or, on `rp` / `resetpass`, "two-factor"
  through unmasked, so future reset-gate messages reach the user verbatim.

## [1.6.5] (2026-05-03)

### Security

- **2FA gate on the WordPress password reset flow.** A user with a 2FA method
  configured now has to verify a non-email second factor (Authenticator, SMS,
  passkey, or recovery code) before the password is set through the
  `lostpassword` flow. Email is excluded by design, it is the channel the
  reset link itself was delivered on, so allowing it as the second factor
  would collapse to single-factor security if the mailbox is compromised.
  Hooks `validate_password_reset` (priority 5, gates the form render) and
  `password_reset` (priority 5, last-mile guard before `wp_set_password`).
  Failures share the IP-block ladder with login-flow failures via the
  canonical `2fa_brute_force` event.
- **Email-only lockout.** Accounts whose only enrolled second factor is
  email and which have no recovery codes are blocked from the reset flow
  entirely. All site administrators get an alert mail; unblock manually
  with `wp user reset-password <id> --skip-email` or by enrolling an
  additional 2FA method on the user's behalf.
- **Two new options under *Settings → Two-Factor → Password reset gate*:**
  `reportedip_hive_2fa_require_on_password_reset` (master toggle, default
  `true`) and `reportedip_hive_2fa_password_reset_block_email_only`
  (default `true`). The list of methods that may not be used as the
  second factor is filterable via
  `reportedip_hive_2fa_password_reset_excluded_methods` and defaults to
  `["email"]`.

### Fixes

- **2FA challenge: silent redirect on expired session replaced with explicit
  feedback.** When the 15-minute login nonce had timed out, or when the
  `SameSite=Strict` nonce cookie was dropped (routine when wp-login.php is
  loaded inside an iframe), `handle_2fa_challenge()` used to
  `wp_safe_redirect( wp_login_url() )` with no message, users saw a clean
  login form and assumed their submitted SMS / TOTP code had been silently
  rejected. The handler now renders an inline "Two-Factor session expired"
  page through `login_header()`/`login_footer()` with a clear explanation
  (15-minute timeout / iframe cookie loss) and a `target="_top"` "Back to
  login" link that escapes a broken iframe context.
- **Lockout redirect actually shows a message now.** The
  `?reportedip_2fa_locked=1` query flag emitted after
  `SESSION_INVALIDATION_THRESHOLD` failed verification attempts was set but
  read nowhere, users hit the brute-force lockout and landed on a
  message-free login form. New `wp_login_errors` filter
  (`Two_Factor::filter_login_errors()`) translates both
  `?reportedip_2fa_locked=1` and `?reportedip_2fa_expired=1` into visible
  WP_Error messages.
- **User-enumeration normalizer no longer masks 2FA-flow messages.**
  `User_Enumeration::normalize_login_errors()` runs at priority 99 on
  `login_errors` and rewrites every login error to the generic
  "Invalid credentials." string to defeat username probing. It now
  recognises the plugin's own 2FA-flow context
  (`?reportedip_2fa_locked=1`, `?reportedip_2fa_expired=1`,
  `?action=reportedip_2fa`) and lets those messages through unmasked.
  they reveal nothing about user existence and would otherwise be replaced
  with the misleading "Invalid credentials." text.

## [1.6.4] (2026-05-01)

### Fixes

- **2FA onboarding "Go to dashboard" had unreadable contrast.** A scoped
  `body.rip-2fa-onboarding a { color: var(--rip-primary); }` rule outranked
  `.rip-button--primary { color: white; }` on specificity, so the success-step
  CTA rendered indigo-on-indigo. The anchor selector now excludes
  `.rip-button` and an explicit override pins primary-button anchors to
  `#fff`.
- **Operation mode now persists from the General settings tab.** Previously the
  Local/Community radio cards on `Settings → General` lived outside any form
  and the option had no `register_setting()` entry, so clicking save did
  nothing. The cards are now wrapped in a real `options.php` form, the option
  is registered with a `sanitize_operation_mode()` callback, and the cache /
  audit-log side effects (`reportedip_hive_mode_changed`) fire from
  `update_option_<OPTION_MODE>` so AJAX (wizard) and Settings-API paths run
  identical post-save code.
- **Wizard no longer disables detection sensors when Step 3 is skipped.**
  Missing POST fields used to coerce to `false`, leaving every monitor toggle
  off after the wizard. The handler now falls back to a centrally-defined
  "default everything on" profile (new
  `Defaults::wizard_protection_defaults()`).
- **Skipping the wizard now seeds safe defaults too**, not only completing it.
- **Test-SMS button on the 2FA tab.** Replaced the bare `r.json()` call with a
  text-then-parse pattern so PHP notices or non-JSON responses surface as a
  readable error (HTTP status code, server message) instead of always saying
  "Network error". The button now also disables itself when the SMS provider
  isn't configured yet, with an inline hint about what's missing.
- **"Set up now" reminder banner** for 2FA users now actually scrolls to the
  setup section: the user-profile heading carries the missing
  `id="reportedip-hive-2fa"` anchor.
- **Reply-To header.** The mailer now adds an explicit `Reply-To` header
  derived from `Defaults::notify_from()` whenever a caller doesn't supply one,
  so PRO+ relay sends preserve replies to the configured site contact.

### Changed

- **2FA onboarding wizard polish.** Trust signal added to the header (a
  site-name + domain strip rendered on every step, plus the Welcome title now
  reads "Welcome to Two-Factor Authentication for *&lt;site name&gt;*"). Email
  and SMS setup panels now use numbered substeps instead of a bare `<ol>`.
  The email "Send code" button starts a 60-second client-side resend
  countdown; the SMS "Send code" button does the same and additionally shows
  a "SMS sent, delivery can take up to 60 s" countdown next to the status
  line. The SMS privacy notice has been promoted from a generic warning
  alert to a dedicated `.rip-privacy-notice` component (lock icon, soft
  background); the recovery-codes warning now uses the same component in its
  amber `--warning` variant. The "I have stored my recovery codes safely"
  acknowledgement + Finish button now sit centred in a card, and the Back
  button moved into a separate secondary actions row so the gate is
  visually obvious.
- **Strict client-side phone validation in the SMS onboarding step.** The
  number input now runs the same E.164 regex as the server
  (`/^\+[1-9]\d{6,14}$/`) on every keystroke, rendering inline yes / no
  feedback and gating the "Send" button until a valid international number
  is entered together with the consent checkbox. Numbers without country
  code (e.g. `0176...`) are refused before they ever reach the AJAX endpoint,
  reducing accidental SMS spend.
- **Settings → Privacy & Logs** loses the "Delete plugin data on uninstall"
  toggle (moved to Performance & Tools) and the "Maintenance & exports" panel
  (moved to System Status). The `reportedip_hive_delete_data_on_uninstall`
  option moved from the `reportedip_hive_advanced_privacy` settings group to
  `reportedip_hive_advanced_performance` accordingly.
- **Settings → Performance & Tools** loses the Cache management buttons,
  Setup-wizard restart link, and Settings import/export panel, all moved to
  System Status. An info card on the tab points users to the new location.
- **Settings → 2FA** loses the "Sign-in notifications" section. The
  `reportedip_hive_2fa_notify_new_device` option now belongs to the
  Notifications settings group and is rendered inside the Notifications tab.
- **Settings → Notifications** gains a tier-aware banner explaining the PRO
  mail-relay flow, plus the migrated Sign-in notifications section.
- **Settings → Blocking** "How blocking decides" box is now a numbered
  decision-flow card. The blocked-page contact field accepts `mailto:` links
  too, with a one-click "Use site admin email" suggestion.
- **System Status** (formerly "Debug") now hosts cache management, the
  setup-wizard restart entry point, settings import/export, and maintenance
  buttons. Health badges grew an inline status pill with a checkmark / warning
  / error icon next to the operational text.
- **Settings → 2FA** master toggle now disables every dependent section
  (methods, enforcement, reminders, IP allowlist, SMS provider, XML-RPC
  protection, trusted devices, branded login) via a single
  `rip-2fa-dependent-fields` wrapper.
- **Community page activity stats** broadened from 3 cards to 6+: failed
  logins, comment spam, reputation blocks and lifetime API call counters
  (the latter shown only once the API has been used).
- **Dashboard.** Day-1 "Security Events" card now shows an inviting empty
  state instead of a bare empty chart. New API-usage card surfaces total
  calls / success rate / current-hour usage / average response time pulled
  from `reportedip_hive_api_stats`. Free-tier Community sites see a
  Mail/SMS upgrade card mirroring the relay quota layout.

### Defaults

- `Defaults::SAFE_OPTIONS` now seeds an explicit baseline for
  `operation_mode`, every `monitor_*` and `block_*` toggle (default ON),
  `2fa_trusted_devices`, `2fa_frontend_onboarding`, and
  `2fa_enforce_roles` (`["administrator"]`). `add_option()`-based, never
  overwrites an existing user value.

## [1.6.3] (2026-04-30)

### New

- **Managed mail relay (Hive ↔ reportedip.de).** New
  `ReportedIP_Hive_Mail_Provider_Relay` routes 2FA mails through the
  service-side `POST /reportedip/v2/relay-mail` endpoint when the
  current site is in Community mode and the API key belongs to a
  Professional / Business / Enterprise tier. The mailer wraps the
  WordPress provider as a transparent fallback, HTTP 402 (cap),
  HTTP 429 (backoff) and any network error fall back to local
  `wp_mail()` so the 2FA flow never breaks. Reply-To is hoisted out
  of the headers list into a dedicated payload field, with a
  `reportedip_hive_mail_reply_to` option / filter for site-wide
  defaults.
- **Managed SMS relay (Hive ↔ reportedip.de).** New
  `ReportedIP_Hive_SMS_Provider_Relay` registers as the highest-
  priority SMS provider on PRO+ tiers and uses the template-based
  `POST /reportedip/v2/relay-sms` route, only the template code
  (`2fa_login`) and the verification digits leave the site, never
  the rendered SMS body. HTTP 402 / 429 / generic errors are
  surfaced as typed `WP_Error`s so the 2FA layer can encourage the
  user to pick another method instead of silently switching to a
  third-party SMS contract.
- **EU phone validator.** New `ReportedIP_Hive_Phone_Validator`
  normalises numbers to E.164, looks up the country code against a
  29-country EU whitelist (DE, AT, CH, BeNeLux, FR, IT, ES, PL,
  Nordics, Baltics, Balkans, Malta, Cyprus, ...) and exposes a
  `reportedip_hive_phone_eu_whitelist` filter so site operators
  can extend or override the list.
- **Progressive SMS backoff ladder.** `class-two-factor-sms.php`
  now stores a `next_allowed_at` timestamp per recipient and walks
  the backoff ladder (0s → 2m → 5m → 15m → 30m → 60m) before
  resetting, mirroring the service-side relay rate-limiter.
- **Two new unit-test suites.** `MailProviderRelayTest` (10 tests)
  and `SmsProviderRelayTest` (9 tests) lock down the relay → fall
  back contract, the EU-only validation, the template-route payload
  shape and the HTTP 402 / 429 → typed-error mapping.

### Changed

- **Setup wizard slimmed from 8 to 7 steps.** The standalone
  "Promote" footer-preview step was retired; its function moved
  into the Welcome step's tier teaser cards. The wizard's docblock
  and the `get_step_labels()` map are now the single source of
  truth for the step list.
- **`class-two-factor-sms.php` is_ready()** now treats
  `reportedip_relay` as configured-by-default when the relay is
  available for the current tier, no separate provider config is
  required because the existing API key authenticates the call.
- **IP-lookup form in the security tab** redirects via plain URL
  arguments instead of building the link in JavaScript, which keeps
  the hash state when the user lands back on the lookup tab.

### Fixes

- **Scan detector path lookup runs once per request.** The
  honeypot-pattern matcher used to walk the path twice on the same
  request (once for the 404 counter, once for the bypass list).
  Refactored to a single pass; no behaviour change, slightly less
  CPU on high-404 sites.

## [1.6.1] (2026-04-30)

### New

- **Post-upgrade 2FA setup banner.** When a customer's plan crosses
  from Free / Contributor into Professional / Business / Enterprise,
  a dismissable welcome banner with a three-step checklist now
  appears on every Hive admin page until the customer either
  finishes 2FA setup or dismisses it. The plugin auto-prefills the
  Managed SMS Relay as the SMS provider (only when no provider is
  configured yet) and adds the email method to the site-wide allow
  list, the SMS method toggle and the AVV confirmation remain
  untouched so the consent gesture stays explicit.
- **Login-time 2FA reminder for end users.** New
  `ReportedIP_Hive_Two_Factor_Recommend` listener counts how often
  each user signs in without a configured 2FA method and renders a
  soft reminder banner across the WordPress admin. After the
  configurable threshold (default 5) administrators, editors and
  shop managers are forced into the existing onboarding wizard
  before they can continue; customers, subscribers and other
  non-privileged roles only ever see the soft banner so a missing
  phone never locks anyone out of WooCommerce. A new
  `reportedip_hive_2fa_method_enabled` action fires whenever any
  method goes live and resets the counter; full unit coverage in
  `tests/Unit/TwoFactorRecommendTest.php`.
- New `ReportedIP_Hive_Tier_Upgrade` listener wires the existing
  `reportedip_hive_tier_changed` action to the soft-activation /
  notice lifecycle, with full unit-test coverage.

### Changed

- **AVV / DPA checkbox on the 2FA tab adapts to the active SMS
  provider.** When `reportedip_relay` is selected, the label reads
  *"I have accepted the ReportedIP AVV (signed with my plan
  subscription)"* and is auto-checked because the AVV is part of
  the plan subscription. For a self-hosted provider the original
  *"I confirm that a DPA ..."* wording is preserved. The privacy hard
  gate behaviour is unchanged: no SMS is dispatched until the flag
  is true.
- The "Managed SMS relay active" info box on the 2FA tab gains a
  final-step hint when the SMS method is not yet in the site's
  allow list, pointing the operator to the methods list above.
- Saving `reportedip_relay` as the active SMS provider now
  automatically sets `OPT_AVV_CONFIRMED` (when the relay is
  available for the current tier), so the click-through path
  works without the banner.
- 2FA settings tab gains a "Login reminder" section to toggle the
  end-user reminder, set the hard-block threshold (1–10) and pick
  which roles get hard-blocked at the threshold.
- Setup wizard's 2FA step now mentions the login-reminder
  behaviour so the site operator knows what end users will see
  after activation.

## [1.6.0] (2026-04-30)

### New

- **Tier-aware UI foundation across admin pages.** Every plugin page
  now renders a tier badge next to the existing operation-mode badge
  in the branded header (Free / Contributor / Professional / Business /
  Enterprise), and PRO+ tiers gain a managed-relay quota panel on the
  Security Dashboard with mail and SMS counters, progress bars and
  reset hints. The setup wizard's first step now reuses the same
  Local-vs-Community comparison cards as the Settings page, so the
  value proposition is consistent end-to-end. The SMS-provider
  selector marks the "ReportedIP SMS Relay" entry as PRO+ when the
  current tier is too low, with a deep link to the pricing page.
  Marketing copy that mentioned third-party SMS providers by name has
  been replaced with neutral "managed via reportedip.de" wording.

### Changed

- New `Mode_Manager::feature_status( string $feature ): array` helper
  returns a structured `{available, reason, min_tier, mode_required,
  label, description}` payload, the canonical way to check whether a
  feature is gated by mode or tier and the only contract any future
  tier-gated control needs to hook into.
- New `Mode_Manager::get_tier_info()` and `get_relay_quota_snapshot()`
  expose tier display tokens (label, badge class, icon, color) and a
  normalized monthly relay quota snapshot (mail/sms used/limit, SMS
  bundle balance, period bounds, stale flag) for dashboard rendering.
- API key validation now fires the new
  `do_action( 'reportedip_hive_tier_changed', $old, $new )` hook when
  the upstream `userRole` flips between tiers, and clears the cached
  relay quota so consumers (mailer, SMS, dashboard) re-fetch.
- New reusable static helpers on `Admin_Settings`:
  `render_header_actions()`, `render_mode_badge()`,
  `render_tier_badge()`, `render_tier_lock()`,
  `render_mode_comparison()`. The Settings General tab and the wizard
  both render the mode comparison through the same helper, so layout
  drift between the two surfaces can no longer happen.
- New CSS components in the design system: `.rip-tier-badge` with five
  tier variants plus `--honeypot`, `.rip-tier-lock` chip for upgrade
  affordances and `.rip-stat-card--quota` with progress-bar and stale
  hint slots. All new visuals respect the existing `--rip-*` tokens.
  no hardcoded colors.

### Fixes

- **API queue rows no longer get stuck "pending" for 24+ hours.** A worker
  that crashed during the HTTP call (PHP fatal, OOM, request timeout) used
  to leave its row in `processing` forever, invisible to every later cron
  run, never cleaned up, and counted by the cooldown check, which silently
  suppressed every further report for that IP for 24 h. The queue cron
  now runs a recovery sweep on every invocation that resets stuck rows
  back to `pending` (or graduates them to `failed` once retries are
  exhausted), and the cooldown check no longer treats `pending` or
  `processing` rows as "recently reported".
- **In-flight rows are protected from the recovery sweep** by a new
  `submitted_at` timestamp set immediately before the HTTP call. Only
  rows whose `submitted_at` is older than the configured timeout
  (`reportedip_hive_processing_timeout_minutes`, default 10 minutes) are
  considered crashed and reset.
- **A failure on one queue row no longer aborts the entire batch.** Every
  per-row send is now wrapped in `try { ... } catch ( \Throwable )`; on
  exception the offending row is marked `failed` and processing
  continues with the next row.
- **Concurrent queue runs are serialised.** A 5-minute transient lock
  (`reportedip_hive_queue_lock`) prevents WP-Cron, an external cron and
  manual admin triggers from racing the recovery sweep against each
  other on the same row.
- **Failed rows are deduplicated for 15 minutes** at insert time, so a
  transient API failure no longer immediately re-queues a duplicate
  report when the IP triggers again seconds later.

### Changed

- New `submitted_at datetime` column on `wp_reportedip_hive_api_queue`
  (schema v4, migrated automatically via `dbDelta`).
- Queue cron now logs structured "skipped: api not usable" when
  `process_report_queue()` exits because Community mode is off or the
  API key is unset, instead of returning silently.
- New option `reportedip_hive_processing_timeout_minutes` (default 10)
  controls the recovery-sweep window.

## [1.5.2] (2026-04-28)

### Fixes

- **Cache plugins no longer cache the "Access Denied" 403 page.** The
  blocked-page response now defines `DONOTCACHEPAGE`, `DONOTCACHEDB`
  and `DONOTCACHEOBJECT` (respected by WP Rocket, W3 Total Cache,
  WP Super Cache and LiteSpeed Cache) and emits explicit
  `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`,
  `Pragma: no-cache` plus the WordPress core `nocache_headers()`
  set. Previously a single blocked attacker could pollute the page
  cache with a 403 that legitimate visitors then received until the
  cache expired.
- **Front-end IP-block runs at `init` priority 1** instead of the
  default priority 10. Earlier hook position so plugins that
  themselves hook `init` at default priority do not run for blocked
  IPs.
- **2FA per-IP throttle graduates to a real escalation block.** The
  in-class `LOCKOUT_THRESHOLDS` ladder (3 → 30 s, 5 → 300 s,
  10 → 1800 s, 15 → 3600 s) was capping at one hour and the
  `HOUR_IN_SECONDS` transient simply forgot, so a brute-forcer who
  paced themselves around the hour was never promoted to the
  `wp_reportedip_hive_blocked` table. When the count reaches the
  top step, the IP is now graduated via the central
  `auto_block_ip()` path with event type `2fa_brute_force`, that
  trips progressive escalation (5 m → 15 m → 30 m → 24 h → 48 h →
  7 d) and community-mode reporting just like every other sensor.

### Changed

- New static helper `ReportedIP_Hive::emit_block_response_headers()`
  centralises the cache-prevention contract so it can be exercised
  by tests without invoking the page-rendering path that ends in
  `exit`.

## [1.5.1] (2026-04-28)

### Changed

- **Blocking-tab clarity.** The Blocking settings page and the
  wizard's Protection step now spell out the three-level chain:
  Report-only mode wins over everything; Auto-blocking is the
  master switch that decides *whether* a block happens; the
  duration strategy (fixed length vs. progressive ladder) is the
  follow-up choice that decides *how long*. The duration strategy
  is now a labelled subsection with a required marker and is
  visually disabled while Auto-blocking is off, so users cannot
  configure a duration that will never apply. The fixed-length and
  ladder editors swap inline depending on the toggle, removing the
  earlier ambiguity of seeing both sets of inputs at once.

## [1.5.0] (2026-04-28)

### Fixes

- **Cookie-banner endpoints no longer get visitors blocked.** The
  REST monitor counted every anonymous request to consent endpoints
  toward the global rate-limit; high-traffic sites tripped the
  threshold and started returning the "Access Denied" page for the
  consent POST itself, locking visitors into a banner loop. The
  default bypass list now ships with the four common consent
  namespaces, `/real-cookie-banner/v1`, `/complianz/v1`,
  `/borlabs-cookie/v1`, `/cookie-law-info/v1`. Custom consent stacks
  can extend the list via the existing
  `reportedip_hive_rest_bypass_routes` filter.
- **404 + comment-spam defaults relaxed.** `scan_404_threshold` was
  8 in 1 minute, too tight for sites with broken theme links or
  chatty bots. Bumped to 12 in 2 minutes. `comment_spam_threshold`
  was 3 in 60 minutes, bumped to 5. Existing installs are not
  touched (`add_option` only seeds when missing); new sites get the
  saner defaults out of the box.

### New

- **Progressive block escalation.** A new
  `ReportedIP_Hive_Block_Escalation` class derives the next block
  duration from how many times the IP has been blocked inside the
  configurable reset window. Default ladder: **5 min → 15 min →
  30 min → 24 h → 48 h → 7 d** (cap). After 30 days clean the IP
  starts at step 1 again. First-time tripping legitimate visitors
  (CGNAT, fat-fingered admins, HSDPA carriers) recover in minutes;
  repeat offenders pay the full 7-day price. The fixed
  `block_duration` setting still applies when the ladder is toggled
  off.
- **Settings UI** for the new ladder under **Settings → Blocking →
  Progressive blocking**: enable toggle, comma-separated minute
  ladder editor, reset-window in days. The wizard's Protection step
  also exposes the master toggle so fresh installs are escalation-
  aware from the first save.
- **`block_ip_for_minutes()`** on the database class, sub-hour
  block granularity required by the new ladder. The original
  `block_ip( ..., $duration_hours )` API is unchanged.

### Changed

- **`is_route_bypassed()`** on the REST monitor now ships four
  additional consent-banner namespaces in its default bypass set
  (see Fixes above).

## [1.4.0] (2026-04-28)

### Fixes

- **Setup wizard now saves every protection toggle.** Step 3 silently
  dropped five advanced sensors (`monitor_app_passwords`,
  `monitor_rest_api`, `block_user_enumeration`, `monitor_404_scans`,
  `monitor_geo_anomaly`), they appeared on by default but persisted
  as `0` on every wizard run because the JS step persistence only
  covered five of nine keys. All nine toggles now round-trip correctly
  through sessionStorage and the final AJAX save.

### New

- **Calmer protection step.** Step 3 of the setup wizard splits its
  monitoring toggles into three themed cards, **Authentication**,
  **Content & API abuse**, **Behaviour & scanning**, each with a
  one-line intro. Same options, much lighter cognitive load.
- **Pre-filled 2FA step.** The wizard now reads existing
  `reportedip_hive_2fa_allowed_methods`, `reportedip_hive_2fa_enforce_roles`
  and the convenience toggles, so returning users see their previous
  picks instead of the hard-coded defaults. Picking at least one role
  is required, Administrator stays the safe default and the AJAX
  handler refuses to persist an empty enforce-roles list when 2FA is
  on.
- **Provider-setup-required tag** on the SMS 2FA card. As soon as a
  user picks SMS, an amber tag inside the card spells out that the
  provider still has to be configured in **Settings → Two-Factor**
  after the wizard finishes.
- **"Below content" auto-footer placement.** The Promote tab and the
  wizard's Promote step now offer a fourth alignment option that
  renders the badge as a full-width row directly below the theme
  footer. Implementation hooks `wp_footer` priority 99999 with
  `visibility:hidden`, then relocates the wrapper to `document.body`
  via a tiny inline script, deterministic across classic and block
  themes, escapes any `overflow:hidden` or flex parent.
- **Featured shortcode discoverability.** The Promote tab gains a
  highlighted callout for `[reportedip_stat type="api_reports_30d"
  tone="contributor"]` and a fifth showcase entry for the new
  `[reportedip_stat type="logins_30d" tone="trust"]` login-activity
  counter. The wizard's Promote step links back to the same gallery.
- **Tasteful Setup-complete celebration.** The final wizard step now
  pulses a soft halo behind the success check, scale-bounces the
  checkmark once and fades the summary cards in with a stagger. All
  animations are gated behind a JS-applied `.rip-wizard__complete--play`
  class and wrapped in `prefers-reduced-motion`.
- **Centralised wizard defaults.** New `ReportedIP_Hive_Defaults` class
  exposes `wizard()` (form fallbacks) and `safe_options()` (post-
  wizard option seed). The wizard JS reads its defaults via
  `wp_localize_script`; `apply_safe_defaults()` consumes the same
  values. Single source of truth, no behavioural change.

### Changed

- **Hide-Login step layout.** Replaced inline `display:flex`/`<pre>`
  styles with a new `.rip-input-group` (label → URL prefix → slug
  field) and `.rip-codeblock` BEM classes. Toggling Hide-Login off
  now visibly disables the slug field (opacity + pointer-events)
  instead of vanishing it.
- **Promote step alignment radios** match the settings-page parity:
  Left, Center, Right and "Below content" with a live preview.
- **Step indicator labels shortened** to `Connect` (was "Mode & API")
  and `Login` (was "Login URL") so they stay on a single line at every
  breakpoint, with `white-space: nowrap` as a safety net.
- **Wizard navigation buttons clarified.** Step 6 ("Login") now reads
  *Save & continue* and routes to the Promote step; step 7 ("Promote")
  reads *Save & finish* and lands on the Done celebration.

## [1.3.0] (2026-04-28)

### New

- **Frontend banner shortcodes**, four new public shortcodes
  (`[reportedip_badge]`, `[reportedip_stat]`, `[reportedip_banner]`,
  `[reportedip_shield]`) render community-trust banners on any post,
  page, widget or theme template, each linking back to reportedip.de
  with UTM tracking. The banners ship as a `<rip-hive-banner>` Web
  Component with a Shadow Root, so themes cannot override their styling
  - but the underlying `<a href>` stays in the light DOM, keeping the
  link crawlable for search engines and visible without JavaScript.
- **Lifetime stat types**, `attacks_total` and `reports_total` source
  their numbers from the daily `stats` table (which is never pruned),
  giving sites a stable, ever-growing community-impact number to show.
  Other supported types: `attacks_30d`, `api_reports_30d`,
  `blocked_active`, `whitelist_active`, `logins_30d`, `spam_30d`.
- **Marketing-tone presets**, `tone="protect|trust|community|contributor"`
  swap the banner headline between "Protected by ReportedIP Hive",
  "Secured by ReportedIP Hive", "Part of the ReportedIP Hive" and
  "ReportedIP Contributor". All wording is fully translatable through
  the standard WordPress text domain pipeline.
- **Custom-theme attributes**, `bg=`, `color=`, `border=`, `intro=`,
  `label=` and `live=` let site owners match the banner to their brand
  without breaking the Shadow-DOM isolation. Hex colours and gradients
  are strictly regex-validated; free-text overrides are tag-stripped
  and length-clamped to prevent injection.
- **Count-up animation + live indicator**, when a banner enters the
  viewport the headline number animates up from zero with an ease-out
  cubic curve, and a subtle pulsing dot signals "live protection".
  Both effects honour the user's `prefers-reduced-motion` preference.
- **"Promote" sub-tab** in **Community & Quota**, new tab with an
  opt-in **auto-footer badge** (variant and position picker, left,
  center, right), showcase cards for every variant, an attribute
  reference, and a full **interactive banner builder** that updates
  the preview and generated shortcode live as you change controls.
- **Setup-wizard step**, new penultimate step that explains the
  auto-footer badge, shows a live preview and lets the admin enable
  it with a single click during onboarding.

### Changed

- Default plugin options gained `reportedip_hive_auto_footer_enabled`,
  `reportedip_hive_auto_footer_variant` and
  `reportedip_hive_auto_footer_align`. All ship `false` / `badge` /
  `center`, existing installs see no behavioural change until an
  admin opts in via the new Promote tab.

### Notes

- All public-facing strings are in English and translatable; banner
  copy is privacy-safe (only aggregated counts, no IPs, usernames or
  timestamps).
- The frontend script is only enqueued when a shortcode is detected in
  the current post or the auto-footer is enabled, keeping pages that
  don't use the feature free of any extra JS.

## [1.2.4] (2026-04-27)

### Fixes

- **"Retry" button on the API queue admin appeared to do nothing for
  pending items**, the AJAX handler called `reset_report_for_retry()`
  (sets `status=pending, attempts=0`) and reported success without
  actually sending anything. For items that were already pending this
  was a no-op; the page reloaded, the row stayed pending, and the
  admin had to wait up to 15 minutes for the cron tick. The handler
  now performs the API call synchronously after the reset and reports
  the actual outcome, `Report sent.` on success, or
  `Send failed: <api message>` on a real error.

- **"Retry All Failed" likewise didn't drain inline**, same shape:
  reset the rows, return success, wait for cron. Now the handler
  calls `process_report_queue( 50 )` synchronously and the success
  toast carries the real numbers (`X failed reset · Y sent · Z errors`).

## [1.2.3] (2026-04-27)

### Fixes

- **Cron still couldn't drain the queue on unlimited tiers**, 1.2.1
  fixed `has_report_quota()` for the `-1`-means-unlimited case but
  missed a second copy of the same logic inside
  `process_report_queue()`. The pre-loop cap `min( $limit, $remaining )`
  collapsed to `-1` for unlimited accounts and tripped the
  `<= 0 → 'no_quota'` short-circuit before the loop could even start.
  Cron returned skipped, items stayed pending, customer queue grew.
  The cap now only applies when `$remaining >= 0`, matching the fix
  shape in `has_report_quota()`. Verified live: a direct `report_ip()`
  call already worked on the affected install, only the queue
  processor was blocked.

## [1.2.2] (2026-04-27)

### Fixes

- **REST monitor locked admins out of their own backend**, the global
  `rest_pre_dispatch` rate-limit fired against authenticated traffic too,
  and the WordPress Block Editor alone makes 50+ REST calls when an
  admin opens a single page (autosave, media library, taxonomy / user
  lookups, block patterns, theme.json). With the default 60-in-5-min
  threshold this tripped near-instantly. The gate now skips the count
  entirely when `is_user_logged_in()`, authenticated REST traffic is
  not the threat model this sensor exists for. Default global threshold
  also bumped from 60 to 240 to give anonymous block-theme frontends and
  WooCommerce storefronts more headroom; the lower per-route threshold
  for sensitive endpoints (`/wp/v2/users`, `/wp/v2/comments`) is
  unchanged at 20 / 5 min.

- **404 / scanner detector burst-trigger covered legit admin 404s**.
  missing CSS source maps, deprecated plugin asset URLs after an update
  and admin-side searches that hit `template_redirect` could rack up
  enough 404s in the 60-second burst window to fire the threshold.
  The burst trigger is now skipped for logged-in users; **pattern
  hits** on known-bad paths (`/.env`, `/wp-config.php.bak`,
  `/.git/config`, `/phpmyadmin/`, `/.aws/credentials`, ...) stay armed
  for everyone, including admins, those paths have no legitimate use
  in any browser.

- A separate-process unit test (`RestMonitorExemptionTest`) locks down
  the logged-in exemption so future changes can't silently regress it.

## [1.2.1] (2026-04-27)

### Fixes

- **API queue stuck for unlimited-tier accounts**, `has_report_quota()`
  rejected accounts whose service-side response carries
  `daily_report_limit = -1` and `remaining_reports = -1` (Enterprise /
  Honeypot tiers, no daily cap). The `<= 0` short-circuit fired before
  the "is there even a limit" check, so the gate never opened and pending
  reports piled up until 24 h cleanup. The check now mirrors the logic
  in `get_quota_status()`: only treat the count as exhausted when the
  account has a *positive* daily limit and zero remaining; `-1` means
  unlimited. Locked down with a new `QuotaGateTest` suite covering all
  four tier shapes (unlimited / exhausted-finite / remaining-finite /
  zero-permission) plus the cold-start "no cached quota yet" case.

## [1.2.0] (2026-04-27)

### New

- **Seven new attack sensors** that extend the threat coverage from the
  existing failed-login / comment-spam / XMLRPC trio to the WordPress
  surface that iThemes Security Pro covers via its modular architecture:
  - **Application Password Abuse**, rate-limits failed application-password
    Basic-Auth attempts on REST and XMLRPC, blocks app-password creation
    for users in 2FA-enforced roles until they have completed enrolment,
    and audit-logs every successful app-password authentication.
    Hooks: `application_password_failed_authentication`,
    `application_password_did_authenticate`,
    `wp_is_application_passwords_available_for_user`.
  - **REST API Abuse**, global rate-limit on `rest_pre_dispatch` with a
    separate, lower threshold for sensitive routes (`/wp/v2/users`,
    `/wp/v2/comments`). Whitelist for the plugin's own 2FA endpoints and
    the oEmbed discovery endpoint; remaining bypasses configurable via the
    `reportedip_hive_rest_bypass_routes` filter.
  - **User Enumeration Defence**, closes the four classic username-leak
    vectors: `?author=<n>` redirects (now answered with 404), the
    `/wp-json/wp/v2/users` endpoint family for unauthenticated callers,
    `author_name` / `author_url` in oEmbed responses, and the verbose
    `invalid_username` / `incorrect_password` login error codes (unified
    to a single generic `invalid_credentials`). Repeated probes accumulate
    in a counter and trip the standard auto-block.
  - **404 Scanner Detection**, pattern-based instant trigger for known
    vulnerability paths (`/.env`, `/wp-config.php.bak`,
    `/wp-content/debug.log`, `/.git/config`, `phpmyadmin`, ...) plus a rate
    threshold for high 404 burst rates. Path lists are filterable via
    `reportedip_hive_scan_paths` / `reportedip_hive_scan_prefixes` so
    operators can add their own honeypot URLs.
  - **Password Spray Detection**, distinct-username variant of the
    failed-login counter. Fires when a single IP probes ≥ N different
    usernames within a short window, which is a stronger
    credential-stuffing signal than the classic per-IP attempt count.
    Usernames are stored hashed (SHA-256 + `wp_salt()`) in a transient,
    never in plaintext.
  - **WooCommerce Login Hook**, feeds WC's dedicated
    `woocommerce_login_failed` and `woocommerce_checkout_login_form_failed_login`
    hooks into the same lockout / threshold pipeline, covering checkout
    AJAX login attempts that bypass the standard `wp_login_failed` hook.
  - **Geographic Anomaly Detection**, passive observation: when a
    successful login arrives from a country / ASN never seen before for
    that user (90-day rolling window, 12-entry per-user history capped),
    the event is logged and the user's trusted-device cookies are revoked
    so the next login forces a fresh 2FA challenge. Country/ASN come from
    the cached reputation lookup the plugin already does, no extra
    external call.
- **Centralised category mapping**, the legacy ad-hoc category IDs
  scattered across the codebase are now consolidated in
  `ReportedIP_Hive_Security_Monitor::get_category_ids_for_event()`,
  publicly accessible and overridable via the
  `reportedip_hive_event_category_map` filter. The new sensors map onto
  the WordPress-specific service taxonomy (`WP User Enumeration`,
  `WP REST API Abuse`, `WP Login Brute Force`, `WP Plugin Scanning`,
  `WP Version Scanning`, `WP Config Exposure`); legacy events keep their
  original IDs so existing 1.x deployments see no behavioural change.
- **Password Strength enforcement**, minimum length / character-class
  diversity check plus an optional HaveIBeenPwned k-anonymity range
  lookup (only the first 5 SHA-1 hex characters leave the server). Runs
  on `user_profile_update_errors` and `validate_password_reset` for users
  in the `reportedip_hive_2fa_enforce_roles` list.

- **Hide Login**, optional feature that moves `wp-login.php` behind a
  custom slug (e.g. `/welcome`) so automated scanners can no longer find a
  login form to brute-force. Direct hits on the original URL are answered
  with the existing Hive block page (HTTP 403, same look as the IP-block
  page) or, optionally, with the theme's 404 template for deeper recon
  hardening. The feature is available as:
  - a new **Settings → Hide Login** tab, with live slug validation,
    reserved-slug rejection (`wp-admin`, `login`, `wp-json`, etc.) and
    permalink-collision detection against existing pages, posts, terms and
    author archives;
  - a new optional step in the setup wizard ("Login URL"), which only
    enables the feature if the user explicitly opts in;
  - a `wp-config.php` recovery constant
    `define( 'REPORTEDIP_HIVE_DISABLE_HIDE_LOGIN', true );` that disables
    the feature in case the slug is ever lost.

  REST, cron, AJAX (logged-in), CLI, XMLRPC, password-reset links and the
  re-auth interim-login dialog are bypassed automatically so existing
  workflows (Block Editor, Application Passwords, Jetpack SSO, password
  recovery emails) keep working. All login-URL generators (`login_url`,
  `site_url`, `network_site_url`, `admin_url`, `lostpassword_url`,
  `register_url`, `logout_url`, `wp_redirect`) are filtered to point at
  the new slug. The bundled block page is now context-aware so the same
  template renders both IP-block and login-block screens.

  This is security through obscurity, not a substitute for strong
  passwords or 2FA, the UI surfaces that explicitly.

### Changed

- **Database schema v3**, `reportedip_hive_attempts.attempt_type` widened
  from a fixed `ENUM('login','comment','xmlrpc','admin')` to
  `VARCHAR(32)` so new sensor-types (`app_password`, `rest_abuse`,
  `user_enumeration`, `scan_404`, `wc_login`) share the same counter
  table. Migration is automatic and idempotent, runs once on the next
  admin page load via `maybe_update_schema()`.

## [1.1.4] (2026-04-27)

### Fixes

- **Dashboard "Events (24h)" stuck at 0 / charts empty**, the count and
  chart aggregation queries used `DATE_SUB(NOW(), INTERVAL ...)` against
  `created_at` values stored via `CURRENT_TIMESTAMP`. On hosts where the
  MySQL session timezone drifted from the storage timezone (commonly
  `time_zone = SYSTEM` with a shifted OS clock) the comparison produced
  zero rows even though logs were freshly written. The 24h count and the
  chart fallback now use a PHP-computed UTC cutoff `OR`'d with the
  MySQL relative cutoff, so the window stays correct regardless of
  session-timezone drift.
- **"Recent Activity" widget only showed `Blocked By Reputation`**, the
  widget called `get_recent_critical_events()` which filters
  `severity IN ('high', 'critical')`. Failed logins (medium), successful
  logins (medium) and info events were silently excluded despite the UI
  label saying "Recent Activity". A new `get_recent_events()` query
  returns the full event stream; the dashboard now uses it.
- **Threat Distribution donut "XMLRPC Abuse" and "Admin Scanning" always
  zero**, these two slices were hardcoded to `0` in `get_chart_data()`.
  Both are now aggregated from `event_type LIKE '%xmlrpc%'`,
  `'%admin_scan%'` and `'%wp_admin%'` so the donut reflects reality.
- **Charts read from a sparse rollup table**, `reportedip_hive_stats`
  is only incremented on threshold breaches and auto-blocks (see
  `class-security-monitor.php::handle_threshold_exceeded()`), which left
  it empty or all-zero for most installs and made the Security Events
  line chart appear flat. `get_chart_data()` now queries
  `reportedip_hive_logs` directly with `event_type LIKE` aggregation so
  every logged event contributes to the chart.

### Hardened

- **2FA onboarding wizard CSS** (`assets/css/wizard.css`,
  `assets/css/two-factor.css`), the standalone wizard at
  `?page=reportedip-hive-2fa-onboarding` rendered all five steps at once
  whenever a theme or admin-skin plugin overrode the browser default
  `[hidden] { display: none }`. Locked the body chrome
  (`body.rip-wizard-page`), font, size, line-height, margin, background
  - with `!important`, forced font inheritance on headings, paragraphs,
  links, lists and form elements, locked `code/pre/kbd/samp` to a
  monospace fallback, and pinned `[hidden]` to `display: none !important`
  for the wizard, the step content panels and the wp-login 2FA challenge
  panels. The same lock-down covers the setup wizard.

## [1.1.3] (2026-04-27)

**Real fix for the settings-page persistence bug**

`update_option()` in WordPress 5.5+ has a long-known footgun: when the
stored option value happens to equal the value registered as the
`'default'` in `register_setting()`, the function reroutes to
`add_option()`, which returns `false` and silently does nothing because
the row already exists. The previous "1.1.2" hidden-input fallback fix
was on the right track but did not address this deeper layer, saves
still failed for `2fa_enforce_roles` (default `'[]'`), every boolean
toggle (default `false`/`true`), and several other fields whose stored
value happened to match their registered default.

Reproduced end-to-end inside the dev container:

    $value = sanitize_option('reportedip_hive_2fa_enforce_roles', ['administrator']);
    // = '["administrator"]', correct
    update_option('reportedip_hive_2fa_enforce_roles', ['administrator']);
    // = false (silently fails)

### Fixes

- **Removed every `'default' => ...'` argument from `register_setting()`** in
  both `class-admin-settings.php` (≈30 settings across all six tabs) and
  `class-two-factor-admin.php` (15 settings on the 2FA tab). Defaults are
  supplied at every read site via `get_option( $key, $fallback )`.
  identical effective behaviour, but `update_option()` no longer trips
  the default-equals-old short-circuit.
- All affected toggles now persist on un-check, including the originally
  reported "Enforcement → 2FA required for roles" with only Administrator
  selected. Verified via a scripted full WP bootstrap inside the dev
  container that exercises the real `wp-admin/options.php` save path.

---

## [1.1.2] (2026-04-27)

**Settings persistence fixes after the topic-based settings refactor**

Several toggles on the new settings tabs silently kept their old value when
the user un-checked them, because WordPress' `options.php` only invokes a
sanitize callback for fields actually present in `$_POST`. Same root cause
on the 2FA tab made it impossible to save an empty "required for roles" set,
or to switch off any of the verification methods.

### Fixes

- **Hidden-input fallbacks** added to every checkbox / multi-select on the 2FA tab
  (`enabled_global`, `allowed_methods`, `enforce_roles[]`, `frontend_onboarding`,
  `notify_new_device`, `xmlrpc_app_password_only`, `trusted_devices`,
  `extended_remember`, `branded_login`, `sms_avv_confirmed`) and on the
  Detection / Blocking / Notifications / Privacy & Logs / Performance tabs.
  Unchecking now persists. Verified: clearing all enforced roles writes `[]`,
  clearing all 2FA methods falls back to TOTP-only (deliberate, never leave
  users without a working method).
- **2FA "required for roles" actually saves now**, the previous build silently
  reverted to the old value when at least one role was un-ticked.
- **Wizard ↔ Settings parity audit**, confirmed all 26 option keys the setup
  wizard writes are also registered on a settings tab. No drift.

### New

- **"Add my IP" button** under the 2FA → IP allowlist textarea. One click
  appends the admin's current detected IP (`REPORTEDIP_HIVE::get_client_ip()`)
  to the allowlist, with duplicate-line guard.

### Docs

- **CLAUDE.md** got a dedicated "CI / GIT test workflow" section documenting
  every job in `ci.yml` / `release.yml`, the pre-push checklist, and the
  post-push verification commands.

---

## [1.1.1] (2026-04-27)

**Security hardening + first public release**

This is the first public GitHub release. All changes accumulated since 1.0.1
ship as 1.1.1, plus a focused security pass on the 2FA REST surface and the
admin JavaScript layer.

### Security

- **2FA REST `/2fa/verify` brute-force protection**, added a per-token failed-attempt counter (max 5 fails → token invalidated) and a per-IP rate limit (30 requests / 5 min). Without this, the 5-minute token TTL allowed unbounded TOTP guessing against the 6-digit code space.
- **2FA REST `/2fa/challenge` defense-in-depth throttle**, per-IP rate limit (20 requests / 5 min) before `wp_authenticate()`, in addition to the existing IP-block hooks.
- **Admin JS XSS hardening**, added a shared `escapeHtml()` helper in `admin.js` and `two-factor-admin.js`; all dynamic strings (AJAX response data proxied from the remote community API, recovery codes, IP-lookup result fields, TOTP manual key) are now HTML-escaped before insertion via `.html()` / template literals. The local helper in `settings-import-export.js` now also escapes single quotes.
- **2FA onboarding error path**, replaced `innerHTML` interpolation with safe DOM API (`textContent` + `appendChild`) for the recovery-codes failure message.

### Fixes

- **`SHOW TABLES` query in `ajax_test_database`**, switched to `$wpdb->prepare()` for WordPress coding standards compliance.
- **Localised previously German strings** in the 2FA admin script (`Kopieren` / `Herunterladen` / "Diese Codes ...") via `wp_localize_script` so they participate in the `reportedip-hive` text domain.

### Changed

- Author/contact email rotated from `1@reportedip.com` to `ps@cms-admins.de` across all file headers, `composer.json`, `REPORTEDIP_HIVE_CONTACT_MAIL`, and the readme contact links.
- `release.yml` now copies `composer.lock` unconditionally, a missing lock file fails the build hard instead of silently shipping an unlocked vendor tree.

---

## [1.1.0], bundled into 1.1.1 (never tagged separately)

**Settings area refactor + JSON import/export**

The settings page is now organised by **topic** instead of by registration group. Seven tabs (General · Detection · Blocking · Notifications · Privacy & Logs · Performance & Tools · Two-Factor) replace the previous three-tab layout, each with plain-language labels and inline guidance written for non-developers. Every option key, default value and sanitiser is byte-identical to 1.0.1:a new snapshot test (`SettingsKeysAreStableTest`) guards against silent renames.

A new **Settings Import / Export** panel inside the Performance & Tools tab lets administrators download a JSON snapshot and reapply it on another site. The setup wizard's welcome step has a matching shortcut so agencies onboarding a fresh install can skip directly to Step 6 with their preferred configuration already in place.

### New

- **`ReportedIP_Hive_Settings_Import_Export` (singleton, `admin/class-settings-import-export.php`)**, central export/preview/apply pipeline. Eight named sections (General, Detection, Blocking, Notifications, Privacy & Logs, Performance, Two-Factor global, IP lists) plus an opt-in `include_secrets` toggle for the API key and encrypted SMS-provider config. Per-user 2FA secrets (TOTP, WebAuthn, SMS number) are excluded by design.
- **JSON envelope schema v1**, `_meta.plugin`, `_meta.schema_version`, `_meta.includes_secrets` plus `options` and `ip_lists`. Preview shows a per-section diff before anything is written; apply rejects keys not on the allowlist (defence in depth).
- **Wizard import shortcut**, Welcome step has an `Already have an export file?` link that uploads JSON, runs the same `apply_payload()` pipeline, marks the wizard complete and jumps to Step 6.
- **Snapshot test `tests/Unit/SettingsKeysAreStableTest.php`**, parses every `register_setting()` call across `class-admin-settings.php` and `class-two-factor-admin.php` and compares against a frozen list. A removed/renamed key fails the build.
- **Import/export tests `tests/Unit/SettingsImportExportTest.php`**, section catalogue, allowlist, secret opt-in, foreign-key rejection, section-scoped apply.
- **Logging profile radio (Privacy & Logs tab)**, single Minimal · Standard · Detailed control writes the underlying `minimal_logging` + `detailed_logging` toggles. Easier to reason about than two interacting checkboxes.
- **Plain-language labels**, e.g. "Watch failed logins" instead of "Enable Failed Login Monitoring", "How long an IP stays blocked" instead of "Block Duration (Hours)". XML-RPC, reputation score, negative cache and trusted-IP-header all carry an inline explanation.
- **`REPORTEDIP_MAX_SETTINGS_UPLOAD_SIZE` (512 KiB)**, upload-size cap for the JSON import.

### Changed

- **`reportedip_hive_protection`** settings group split into three sub-groups so each tab can submit atomically without WordPress wiping the others: `reportedip_hive_protection_detection`, `reportedip_hive_protection_blocking`, `reportedip_hive_protection_notifications`.
- **`reportedip_hive_advanced`** settings group split into `reportedip_hive_advanced_privacy` (Privacy & Logs tab) and `reportedip_hive_advanced_performance` (Performance tab) for the same reason.
- **`blocked_page_contact_url` and `report_cooldown_hours`** now have UI fields. They were registered in 1.0.1 but had no rendered control, defaults applied silently.
- **Old tab slugs (`api`, `security`, `actions`, `protection`, `logging`, `caching`, `advanced`)** are aliased to their new home so external links keep working.
- **Settings page header subtitle** now says "Configure how ReportedIP Hive protects your site, grouped by topic so you can find what you need quickly."

### Removed

- **`render_security_tab()`, `render_actions_tab()`, `render_logging_tab()`, `render_caching_tab()`** in `class-admin-settings.php`, ~580 lines of legacy private helpers replaced by the five new topic-driven render methods.

### Migration notes

- No data migration required. All option keys, defaults and sanitisers stay byte-identical.
- Sites that POST directly to the legacy `reportedip_hive_protection` or `reportedip_hive_advanced` settings groups (programmatic integrations, REST `/wp/v2/settings`) need to use the new sub-group names.

## [1.1.0] (2026-04-26)

**Mail unification: single template + central mailer class**

All four emails the plugin can send (2FA code, new-device login, admin security alert, 2FA reset) now flow through a central dispatcher and share the same brand layout (Indigo gradient header, logo, footer "Protected by ReportedIP Hive"). Before: two were plain text, one in the brand look (E2E verification template), one in a third layout, three versions of one brand. After: one look, one place in code, one provider hook.

### New

- **`ReportedIP_Hive_Mailer` (singleton, `includes/class-mailer.php`)**, single public API for outgoing mail. Takes structured slots (greeting / intro / main_block / cta / security_notice / disclaimer), renders the template, and automatically builds a plain-text alternative from the same source strings.
- **`ReportedIP_Hive_Mail_Provider_Interface` (`includes/interface-mail-provider.php`)**, provider contract with `send()` + `get_name()`. Allows drop-in replacement of `wp_mail()` (Postmark, SES, SMTP relay, ...) without touching mail call sites.
- **`ReportedIP_Hive_Mail_Provider_WordPress` (`includes/mail-providers/`)**, default provider that wraps `wp_mail()` with a `phpmailer_init` hook for `multipart/alternative` (HTML + plain text). The hook is removed after each send, no side effects.
- **`templates/emails/base.php`**, unified HTML layout with slots. Brand colors from the ReportedIP Design System (`--rip-primary` / `--rip-gradient-primary`), inline SVG logo, system font stack, optional CTA button.
- **Filters / actions for extensibility:**
  - `reportedip_hive_mail_args` (filter), last-mile modification before send
  - `reportedip_hive_mail_provider` (filter), inject custom transport
  - `reportedip_hive_mail_template_path` (filter), alternative template (e.g. white-label)
  - `reportedip_hive_mail_before_send` / `_after_send` (actions), telemetry / throttling
- **Unit test** `tests/Unit/MailerTemplateTest.php`, mock provider, slot render, filter effect, default headers.

### Changed

- **2FA OTP mail** (`includes/class-two-factor-email.php`), `send_code()` now calls the mailer; the previous 460-line `build_email_html()` shrinks to a small `render_code_box()` helper (~30 lines, just the code-box content).
- **New-device login** (`includes/class-two-factor-notifications.php`), was plain text, now HTML in the brand look with a details table (time / IP / device) and CTA "Review your security settings". Plain-text multipart alternative remains.
- **Admin security alert** (`includes/class-security-monitor.php`), was a foreign layout ("Security Alert", `Arial, sans-serif`, red headline), now in the brand look. Details remain (event label, IP, timestamp, attempts/timeframe/username, action-taken box, recommended steps). Cooldown and report-only logic unchanged.
- **2FA reset mail** (`admin/class-two-factor-admin.php`), was plain text, now HTML with greeting, clear instruction, CTA "Set up 2FA again", security notice (IP + timestamp), and a hint to contact the admin if the reset wasn't initiated.
- **Bootstrap** (`reportedip-hive.php`), three `require_once` calls for interface, default provider, and mailer added (before 2FA classes). `Requires PHP` and all other main entries unchanged.
- **Version**: 1.0.1 → 1.1.0 (minor bump because of new public API + filter hooks).

### Migration / compatibility

- Existing custom subjects (`reportedip_hive_2fa_email_subject` option) keep working, the `{site_name}` placeholder is still replaced.
- Cooldown and rate-limit logic of all mails unchanged (transient keys identical).
- Anyone who wanted to modify mail content before now has official hooks instead of nothing.

### Bonus: SMS + test button

- **SMS 2FA wording aligned** (`includes/class-two-factor-sms.php`), same calm tone as the mail (`Your verification code: %d (valid for %d minutes). Never share this code.`). GDPR constraint preserved: no site name, no user data, no URLs in the SMS body. **Bug fix on the side**: the hardcoded "Valid for 5 minutes" did not match the actual `CODE_TTL` of 600 s (= 10 minutes), now derived from the constant.
- **"Send test email" button** (`admin/class-admin-settings.php`, *Notifications* tab), new AJAX handler `ajax_send_test_mail` (`includes/class-ajax-handler.php`) sends a sample mail through the brand template to the logged-in admin. Useful for verifying the provider configuration (`wp_mail` / custom provider) and the template before any real mails go out.

## [1.0.1] (2026-04-26)

**Maintenance release: dead code removed, PHP 8.5-compatible, UI fixes from E2E**

Pure cleanup release before the next feature cycle, functionally the plugin behaves exactly like 1.0.0, just leaner, easier to maintain, and free of deprecation warnings under PHP 8.4/8.5.

### UI fixes (E2E verification)

- **Logs / Blocked IPs / Whitelist / Queue tables**: the `Details` column collapsed under `table-layout: fixed` to ~33 px because all sibling columns reserved fixed pixel widths. Result: long values and even the column header broke letter-by-letter vertically. Tables now use `auto` layout, `Details` has a 220 px minimum, and the timestamp stays single-line.
- **Setup wizard redirect** after activation: the transient window was 60 s, which is too short if the admin visits other pages first. Now five minutes, the transient is still consumed on the first matching `admin_init`.

### Breaking changes

- **`Requires PHP` raised from 7.4 to 8.1.** PHP 7.4 has been end-of-life since November 2022; relevant hosts and WordPress recommendations have long since moved to 8.1+. WordPress no longer installs the plugin on older PHP versions.

### Cleaner code (~1,500 lines less)

- **PHP**: 25 unused methods removed, including `Database::migrate_to_v2`, `cleanup_old_queue_items`, `get_top_attacking_ips`, `Logger::write_to_file`/`format_log_entry`/`get_dashboard_summary`/`get_severity_class`, `Cache::get_cache_recommendations`, `API::bulk_check`/`reset_api_statistics`, five unused `Mode_Manager` methods, three `IP_Manager` methods, `Security_Monitor::refresh_categories`/`get_cached_categories`, `Admin_Settings::sanitize_cleanup_interval`.
- **Options**: `reportedip_hive_file_logging` and `reportedip_hive_auto_whitelist_admins` removed from defaults, their consumers were already gone; UI toggles and wizard inputs follow.
- **Wrappers**: `ReportedIP_Hive::activate()`/`deactivate()` (instance forwards), `mode_manager()` (static alias), `IP_Manager::sanitize_for_api_report()` wrapper removed.
- **Duplicates**: `get_log_statistics`, `get_recent_critical_events`, `export_logs_csv`/`json`, and `cleanup_expired_entries` were redundantly defined across multiple classes, now one canonical source per helper.
- **JS**: `refreshTable`/`refreshDashboardStats`/`animateNumber`/`autoRefresh` removed from `admin.js` (referenced selectors that no longer exist), `initApiUsageChart`/`updateChart` removed from `charts.js` (canvas does not exist), three raw `alert()` calls in `two-factor-admin.js` replaced with non-blocking notice + `wp.a11y.speak`.
- **CSS**: ~40 unused selectors removed (legacy dashboard cards, `.status-indicator`, `.connection-status`, `.add-ip-form`, `.progress-bar`, `.rip-stat-card__trend`, `.rip-lookup-item/-label/-value`, the `.rip-notification` family from design-system.css, and more). Duplicated blocks consolidated: `.rip-badge`, `.rip-empty-state`, `:root` tokens in `wizard.css`, `@keyframes spin` (3 → 1, now uniformly `rip-spin`).

### PHP 8.5 compatibility

- **WebAuthn**: `openssl_random_pseudo_bytes()` fallback removed (deprecated in PHP 8.4). `random_bytes()` is guaranteed to be available since PHP 7.0; the surrounding `try/catch` was dead code that produced a notice.
- **WebAuthn**: `rsa_der()` now validates `n`/`e` as non-empty strings before indexing, prevents `ValueError` on malicious or broken CBOR input under PHP 8.4+.
- **Consistency**: 7× `json_encode()` replaced with `wp_json_encode()` (Database, Logger, Cache, Ajax handler).
- **Hygiene**: `current_time('timestamp')` → `time()`, `explode('/', $cidr)` with limit, `?:` → `??` for timeout default, `@inet_pton()` suppression removed (function returns `false` on error anyway).

### Build / CI

- `composer.json`: `php >= 7.4` → `>= 8.1`.
- `phpcs.xml`: `testVersion` raised to `8.1-`, PHPCompatibility now checks against PHP 8.1+.

## [1.0.0] (2026-04-24)

**Initial Public Release, ReportedIP Hive**

First public release of the plugin under its final product name **ReportedIP Hive**. All earlier internal working versions (1.0.0, 1.6.0 under the working name "ReportedIP Client") were discarded, version 1.0.0 marks the actual market launch.

### Security suite (5 layers)

1. **IP threat intelligence**, community-backed reputation system with ETag caching (~80% fewer API calls) and quota transparency.
2. **Event-based threat detection**, five independent threshold channels: failed logins, comment spam, XMLRPC abuse, admin scanning, reputation checks.
3. **Coordinated-attack detection**, multi-IP time-window analysis (3+ IPs, 20+ attempts in 2 h) catches attack campaigns that single-IP rules would miss.
4. **Two-factor-authentication suite**, four methods in the core (TOTP · email · SMS · WebAuthn/Passkeys), trusted devices (30 days), recovery codes, rate-limited attempts, role-based enforcement.
5. **Dual-mode autonomy**, Local Hive runs 100% offline; Networked Hive enables community sharing.

### Core features

- **6-step setup wizard** with privacy-first defaults (Welcome → Mode+API → Protection → 2FA → Privacy → Done).
- **Modern admin dashboard** with real-time charts, health score (30% config + 30% success + 25% cache hit + 15% response time), queue monitor, and mode badge.
- **2FA suite with 4 methods**: TOTP (RFC 6238), email OTP, SMS (numbers encrypted at rest), WebAuthn/FIDO2 (Face ID, Touch ID, Windows Hello, YubiKey), including a 5-step onboarding wizard.
- **CSV import/export** for whitelist, blocked IPs, logs.
- **Report-only mode** for safe threshold tuning.
- **4 cron jobs**: cleanup (daily), reputation sync (hourly), queue processing (15 min), quota refresh (6 h), triggerable manually from the dashboard.
- **XMLRPC hardening** including optional `system.multicall` disabling.

### Database (7 tables)

- `wp_reportedip_hive_logs`, `wp_reportedip_hive_attempts`, `wp_reportedip_hive_blocked`, `wp_reportedip_hive_whitelist`, `wp_reportedip_hive_api_queue`, `wp_reportedip_hive_stats`, `wp_reportedip_hive_trusted_devices`
- Composite indexes (e.g. `ip_address + attempt_type`) for O(1) threshold checks.

### Privacy & GDPR

- Minimal data collection (no usernames, no comment content, truncated user agents).
- Automatic anonymization (default: 7 days) + configurable retention (default: 30 days).
- All API reports sanitized, no personal data leaves the site.
- Optional full data wipe on uninstall.

### Developer experience

- Full hook catalog under the prefix `reportedip_hive_*`.
- REST API endpoints for headless integrations.
- SMS provider registry is pluggable.
- Internationalization complete (text domain `reportedip-hive`, `.pot` + DE translation included).
- WordPress Coding Standards compliant, PHPStan level 5, 170+ PHPUnit tests.
