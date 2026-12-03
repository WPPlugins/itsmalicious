=== itsMalicious ===
Contributors: mahbubmasum
Tags: security, malware, firewall, scanner, two-factor
Requires at least: 6.2
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.7.7
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Malware scanner & cleaner, firewall, brute-force protection, country blocking, 2FA, live traffic and a gambling-spam Content Guard. Free.

== Description ==

**itsMalicious** protects your WordPress site automatically from the moment you activate it, and gives you the tools to find and clean an infection yourself.

= Free online website scan =
Not sure whether a site is infected? Check any website for free at [itsmalicious.com](https://itsmalicious.com/) before you install anything: enter the address and the online scanner looks at the public pages for signs of an attack. The plugin then scans the files and database from inside WordPress and helps you clean them.

= Everything is free =
Every feature described on this page is free and works without an account. There are no paid tiers, no activation codes and no locked options.

= Privacy first =
* The plugin does not track users and does not phone home. Nothing is sent to itsmalicious.com or to any third party unless the administrator switches the specific option on.
* The only service contacted by default is the WordPress.org API, which the scanner uses to verify core, plugin and theme files, and which WordPress itself uses when you click Reinstall, in the same way as WordPress's own update checks.
* Every other external lookup (threat feeds, Central, vulnerability database, breached-password checks, geolocation, reCAPTCHA, DNS blocklists) is off by default and listed, with exactly what it sends, under **External services** below.

= Services =
* **itsMalicious › Services** is where every optional connection lives. After activation the plugin shows a one-time, dismissible card asking whether to register the site with itsmalicious.com. Dismissing it changes nothing.
* **Registration** happens only when the administrator clicks *Register this site*; the card shows what is sent before sending, and *Unregister* removes it again.
* **Threat feeds** (malware signatures, IP blocklist and firewall rules from itsmalicious.com, refreshed hourly) are a separate toggle after registration, off by default.
* **Central** connects the site to your dashboard on itsmalicious.com with a connect key and sends it signed summaries. Reports only travel one way: the plugin has no remote API, so nothing on itsmalicious.com can start a scan, change a setting or apply a fix on your site.
* **Live Traffic**: by default only blocked and suspicious requests are recorded and no script is added to your pages. If you choose to show all visitors, public pages carry a small, clearly labelled script that reports the page view to your own site only, and visitor IP addresses are stored on your site for the retention period you choose.
* What each service receives, and when, is listed under **External services** below.

= Scanner & cleaner =
* **Reinstall, never delete**: a file that belongs to WordPress or to a WordPress.org plugin or theme is never deleted or edited by itsMalicious. One click asks WordPress's own updater to reinstall the installed version of that package from WordPress.org, which replaces every file with the official one and keeps settings and content.
* **Cleaned copy for files that have no original** (child themes, must-use plugins, custom code, wp-config.php): the injected block or statement is taken out, the result is syntax-checked with PHP's tokenizer, and the cleaned file is offered as a download for you to put in place with your hosting file manager or FTP. itsMalicious does not write into WordPress, plugin or theme folders.
* **Reinstall plugin / Reinstall theme**: WordPress reinstalls the package at its installed version, which also drops injected files that do not belong to it; copies of the changed files are kept in Quarantine first. Commercial products are verified against checksums taken from the vendor zip you upload once (the zip is not kept) and are put right by uploading that zip through Plugins › Add New › Upload Plugin.
* A scan never changes WordPress, plugin or theme files; it reports them with the matching one-click action.
* Compares WordPress core and WordPress.org plugin and theme files against official checksums, flags modified, missing and unknown files and offers a **one-click reinstall**.
* Built-in malware signatures for backdoors, webshells, obfuscated code, SEO/pharma spam, cryptominers, card skimmers, JavaScript injections and known malicious domains; optional hourly signature feeds after registration.
* Scans posts, comments, widgets, theme options and menus for injected scripts and dangerous URLs.
* Finds vulnerable plugins, themes and core versions (WPVulnerability database, opt-in), outdated and abandoned plugins.
* Checks for weak passwords against a local list (nothing is sent anywhere), breached passwords through Have I Been Pwned (opt-in, see External services), suspicious administrator accounts, publicly reachable backup/config/log files, directory listing, debug mode, disk space and server errors.
* Reputation checks (opt-in): domain blocklists, spamvertising and whether the server IP is listed for sending spam.
* Quick, Limited, Standard, High Sensitivity and Custom scan types; scheduled scans daily (default), twice daily, hourly or on a custom schedule; resumable, low-resource, time- and memory-limited.
* **Quarantine**: a file that belongs to nothing can be deleted after itsMalicious has checked that the site does not load it; a compressed copy is kept in the plugin's database table and can be downloaded at any time.
* One-click Reinstall or Delete for every file finding. A scan only reports: nothing is removed or replaced without your click.

= Database injection scan with undo =
* Finds injected scripts, iframes and redirect code in any option, cron task, post meta / page-builder data, spam categories and tags. Accounts with administrator capabilities granted directly in the database are reported, with a link to the user in WordPress (the plugin does not change users, roles or capabilities).
* Every database fix stores the previous value; undo a single change or everything from the last 24 hours / 7 days in one click. Changes are reverted automatically if the site stops responding.
* Compatibility check (PHP, extensions, memory, loopback, cron, multisite, page caches, other security plugins, and that the plugin data directory is not web-readable) and a Safe Mode switch (`wp-content/uploads/itsmalicious/SAFE_MODE` file or `ITSM_SAFE_MODE` constant) that disables all runtime hooks while keeping wp-admin and Undo available.

= Gambling spam Content Guard =
* Off by default. Until you switch it on, it only reports: the "Scan content" button lists what it finds and changes nothing.
* Detects casino / judi slot / togel / betting spam keywords in any language (editable list, allowlist).
* Blocks new posts, pages, comments, profile fields, categories and site title/tagline that contain them, including through the REST API and XML-RPC.
* Finds existing spam posts and lets you clean, trash or delete each one; an hourly automatic sweep is a separate option that is off by default, with a configurable threshold to protect legitimate articles.
* The homepage is never deleted: keywords, hidden spam blocks and spam links are stripped from the stored sources, and on WordPress 6.9 or later also from the live HTML output (through WordPress's own template output buffer), leaving the rest of the page exactly as it was.

= Firewall =
* Web Application Firewall with SQL injection, XSS, file inclusion, remote code execution, object injection, malicious upload and scanner rules plus your own regex rules. Runs as a WordPress plugin; no server configuration is changed.
* Learning mode: for a week nothing is blocked and every request that would have been blocked is listed for review; you allow the legitimate ones with one click.
* Optional hourly firewall-rule and IP-blocklist feeds from itsmalicious.com (after registration, off by default).
* Rate limiting for humans and crawlers (page views, 404s, global), verified Googlebot handling, throttle or block.
* Fake crawler detection, blank-user-agent POST blocking, honeypot URLs.
* Block by IP, range, CIDR, wildcard, hostname, user agent, referer or country, temporary or permanent, with hit counters. Blocked requests receive the standard WordPress error page.
* Country blocking in two modes (block selected countries, or allow only selected countries such as USA-only), with per-IP exceptions, login/site/REST scope, redirect, bypass URL and bypass cookie.
* Allowlisted IPs and well-known services (Sucuri, Pingdom, UptimeRobot, StatusCake, ManageWP, Facebook, Seznam).

= Login security =
* Brute force protection with configurable thresholds, lockouts, banned usernames, invalid-username lockouts.
* Two-factor authentication (TOTP apps) as an "Authentication code" field in the WordPress login form (also in wp_login_form() and WooCommerce login forms), recovery codes, remembered devices, required roles with grace period, IP allowlist. WordPress itself completes every login.
* Breached password prevention through Have I Been Pwned (Pwned Passwords API, api.pwnedpasswords.com) using k-anonymity (opt-in), strong password enforcement.
* Hides login errors, blocks author/REST/oEmbed user enumeration, prevents "admin" registration, optional reCAPTCHA v3 with your own keys, XML-RPC and pingback controls, application password toggle.

= Hardening & monitoring =
* Optional hardening, each off until you switch it on: disable file editor, block PHP in uploads, protect config/log/backup files, disable directory listing, security headers (X-Frame-Options, X-Content-Type-Options, Referrer-Policy), hide version.
* Proactive defense alerts when plugins are activated, administrators created or critical options changed outside a legitimate admin session.
* Live Traffic view with full history, one-click blocking and Whois; audit log with 6 months of history; diagnostics; import/export of settings.
* Email alerts for every event type with hourly cap, daily/weekly activity report, dashboard widget and admin-bar badge.
* Plugin data (database backups, reference checksums, Safe Mode switch) is kept in `wp-content/uploads/itsmalicious`, protected with .htaccess, index.html and web.config files. No PHP file, package or archive is stored there.

== External services ==

itsMalicious does not track users and does not phone home. Apart from the WordPress.org API, which WordPress itself uses for updates, every service below is contacted only after the administrator switches the specific option on; all of them are OFF by default (the reverse-DNS check at the end of the list uses the server's own resolver and no outside service). Nothing is sent to itsmalicious.com or to any third party without that action.

* **WordPress.org API** (api.wordpress.org, downloads.wordpress.org, core.svn.wordpress.org, plugins.svn.wordpress.org, themes.svn.wordpress.org) – used by the scanner, in the same way as WordPress's own update checks, to fetch official file checksums, plugin/theme information, and, where no checksum list exists, the exact installed version's package, which is downloaded to WordPress's temporary folder, hashed and deleted at once (only checksums are kept). When you click Reinstall, WordPress's own updater downloads the package the same way it does for an update. Sends the WordPress version, locale, plugin/theme slugs and versions. [Privacy policy](https://wordpress.org/about/privacy/)
* **itsmalicious.com** (itsmalicious.com/api/v1/) – three separate, opt-in uses, each off by default. (a) *Site registration*: only when the administrator clicks *Register this site* on itsMalicious › Services; sends the site URL, the site administrator e-mail address (shown on the card before sending; used only to contact you about security updates for the plugin), the plugin version, the WordPress version, the site language and the site name; afterwards, once a day, the registration token, the site address and the plugin and WordPress versions are sent (so the registration shows whether the site is still active); *Unregister* sends the token and site address once so the registration is deleted on itsmalicious.com. (b) *Threat feeds*: hourly, only when the site is registered and the "Threat feeds" option is switched on; sends the registration token and the site address and downloads malware signatures, the IP blocklist and firewall rules. (c) *Central*: only after the administrator enters a connect key; on connecting it sends the connect key, site URL, site name, WordPress and plugin versions and a signing secret generated for this connection; then signed reports after each scan, once a day and shortly after the firewall status changes, with the plugin, WordPress and PHP versions, firewall status, whether two-factor authentication is enforced, last scan results (scan type, start and end time, number of files, issue counts by severity), available updates, vulnerability counts, blocked requests and firewall hits of the last 24 hours, Content Guard counts, and the open scan issues (type, severity, status, title, file path or subject, time found). Central never sends anything back: the plugin has no remote API, so no scan, setting or fix can be triggered from itsmalicious.com. Nothing is sent without these actions. [Terms of use](https://itsmalicious.com/terms) · [Privacy policy](https://itsmalicious.com/privacy)
* **WPVulnerability API** (www.wpvulnerability.net, run by wpvulnerability.com) – only when the scan option "Known vulnerabilities" is switched on (off by default). Sends plugin and theme slugs; installed versions are compared locally. [Service](https://www.wpvulnerability.com/) · [Terms / legal notice](https://www.robotstxt.es/legal/) · [Privacy](https://www.wpvulnerability.com/privacy/)
* **Have I Been Pwned (Pwned Passwords API, api.pwnedpasswords.com)** – only when "Breached password prevention" under Login Security is set to administrators or all users (off by default); checked when a password is set or changed and at login. Sends the first 5 characters of the SHA-1 hash of the password (k-anonymity); the password itself never leaves your server. [Privacy](https://haveibeenpwned.com/Privacy) · [Terms of use](https://haveibeenpwned.com/TermsOfUse)
* **Geolocation providers** (ipapi.co by default, or ipinfo.io) – only when Country Blocking or "Look up visitor countries" in Live Traffic is enabled (both off by default). Sends the visitor IP address to the selected service to determine the country; results are cached locally for 30 days. Both are used over HTTPS. The "Cloudflare header" source contacts nothing. [ipapi.co terms](https://ipapi.co/terms/) · [ipapi.co privacy](https://ipapi.co/privacy/) · [ipinfo.io terms](https://ipinfo.io/terms-of-service) · [ipinfo.io privacy](https://ipinfo.io/privacy-policy)
* **Google reCAPTCHA** (www.google.com/recaptcha) – only when you enable reCAPTCHA and enter your own keys (off by default). Google's script loads on the login/registration forms and collects browser and interaction data under Google's privacy policy; on submit, the plugin sends the reCAPTCHA token, your secret key and the visitor's IP address to Google to verify it. [Privacy](https://policies.google.com/privacy) · [Terms](https://policies.google.com/terms)
* **DNS blocklists** (Spamhaus DBL/ZEN, SURBL, URIBL, SpamCop, Barracuda Central b.barracudacentral.org) – only when the reputation checks are switched on in the scan options (off by default). Sends DNS queries containing the site's domain or the reversed server IP. [Spamhaus DNSBL fair use policy](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/) · [Spamhaus privacy](https://www.spamhaus.org/privacy-notice/) · [SURBL usage policy](https://www.surbl.org/usage-policy) · [URIBL usage](https://uribl.com/about.shtml) · [SpamCop privacy](https://www.spamcop.net/fom-serve/cache/168.html) · [Barracuda Central](https://www.barracudacentral.org/) · [Barracuda privacy](https://www.barracuda.com/company/legal/privacy)
* **WHOIS servers** (port 43) – only when you use the Whois tool under Tools. Sends the IP address or domain you typed: an IP address to whois.arin.net, a domain to <tld>.whois-servers.net (the registry server for that domain ending), and then, if the reply names one, to the registry or registrar WHOIS server it names; those servers are run by the registries and registrars under their own policies. [ARIN WHOIS terms of use](https://www.arin.net/resources/registry/whois/tou/)
* **Reverse DNS** – `gethostbyaddr()` lookups through the server's own resolver (no third-party service): of visitor IPs whose user agent claims to be a search-engine crawler, to confirm the claim (used by "Never block verified search engine crawlers" under Firewall, on by default; by the Googlebot handling under Rate Limiting; and to label crawlers in Live Traffic); the result is cached per IP for a day. Also, only while you have a block by hostname under Blocking, of each visitor IP to compare it with that pattern. Only the visitor's IP address is looked up; nothing else is sent.

No usage data or telemetry is collected. Registration with itsmalicious.com is optional, off by default, and limited to the data listed above.

== Installation ==

1. Upload the `itsmalicious` folder to `/wp-content/plugins/` or install it from the Plugins screen.
2. Activate the plugin. Protection starts immediately with safe defaults; nothing is sent anywhere.
3. (Optional) Go to **itsMalicious › Services** to register the site and switch on the threat feeds; the other outside checks (vulnerability database under Scan Options, breached-password checks under Login Security, geolocation under Firewall) have their own switches and are off until you turn them on.
4. Go to **itsMalicious › Scan** and run your first scan.
5. Enable two-factor authentication from your profile page.

== Frequently Asked Questions ==

= What is switched on after activation? =
* On: login protection (lockout after 20 failed logins), the scanner (a daily scan that only reports), and the firewall in **learning mode**: it blocks nothing and lists what it would have blocked for you to review, until you switch it to *Enabled and Protecting*.
* Off until you switch them on: Content Guard, every hardening option (code editor, security headers, version hiding, .htaccess rules), blocked-username list, strong-password rules, generic login error messages, the /?author=N block, rate limits, logging of all visitors, the toolbar item, and every external service.
* Nothing on the site is changed, deleted or sent anywhere by activating the plugin. There is no redirect after activation.

= Will the plugin delete my content automatically? =
Only the Content Guard can remove posts, and only after you have switched it on (it is off by default, and its hourly sweep is a second switch that is also off): then only posts that contain gambling keywords at or above the threshold you set. Removed posts go to the Trash by default (permanent deletion is opt-in and keeps a backup of the post in the database). A deleted file gets a copy in the Quarantine first, which you can download (except files holding database credentials or security keys, of which no copy is kept). Files of WordPress, plugins and themes are never deleted: WordPress reinstalls the package instead. The homepage is never deleted; it is cleaned instead.

= Something broke after a clean-up. How do I get back? =
Tools › Undo & restore lists every database change with its previous value: undo one entry or everything from the last 24 hours. A deleted file can be downloaded from Tools › Quarantine and put back with your hosting file manager. If wp-admin itself is unreachable, create an empty file named SAFE_MODE in wp-content/uploads/itsmalicious/ over FTP: all firewall, login, Content Guard and hardening hooks stop immediately while the admin pages keep working. The file expires after 72 hours and its appearance is logged and e-mailed to you, so it cannot serve as a silent off switch for anyone else. Delete it when you are done.

= I locked myself out. What do I do? =
Add your IP to **Firewall › Allowlist** from another network, or delete your IP row from the `wp_itsm_blocks` / `wp_itsm_lockouts` tables. Lockouts expire automatically.

= What does the Live Traffic script send? =
Nothing, unless you set Live Traffic to show all visitors (the default records only blocked and suspicious requests and adds no script). Then each public page loads public/live-traffic.js, which sends the page address and the referrer to your own site's admin-ajax endpoint (action itsm_beacon) and to no other server. Visitor IP addresses, addresses of visited pages and user agents are stored in your site's database for the retention period you choose (30 days by default); mention this in your privacy policy. One-time keys in addresses (password reset, nonces, tokens) are removed before storing.

= What does the plugin send to itsmalicious.com? =
Nothing, unless you register the site or connect it to Central. Registration (one click on *Register this site* under itsMalicious › Services) sends the site URL, the site administrator e-mail address (used only to contact you about security updates for the plugin), the plugin version, the WordPress version, the site language and the site name; afterwards the registration token, site address and versions are sent once a day, and *Unregister* sends the token once more so the registration is deleted. With registration you can switch on the hourly threat feeds, which send the registration token and the site address. Central, after you enter a connect key, sends the connect key, site URL, site name, WordPress and plugin versions and a signing secret for the connection, and then signed reports after each scan, once a day and when the firewall status changes (versions, firewall and two-factor status, scan results, available updates, counts and open scan issues; the full list is under External services). Reports are one-way: itsmalicious.com cannot run anything on your site. To stop, click *Unregister* or *Disconnect* on the same screen; the stored token is deleted and no further requests are made.

= Which external services does the plugin use? =
They are listed one by one in the **External services** section above, with the option that enables each one and the exact data it sends. Apart from the WordPress.org API used to verify files, all of them are off by default.

= Does it work with Cloudflare / a reverse proxy? =
Yes. Visitor IPs are detected automatically from the common proxy headers; you can force a specific header under Firewall › Allowlist.

= Does it replace a server-level product? =
It runs inside PHP as a WordPress plugin, so it cannot see other accounts on the same server or block traffic at the network layer. Within WordPress it inspects every request, verifies files and has WordPress reinstall damaged packages, scans the database, protects logins and monitors changes. It can be used alongside a server-level firewall or scanner.

== Screenshots ==

1. Dashboard with security score, blocked attacks and protection status.
2. Scanner with stage progress and one-click Reinstall / Delete actions.
3. Content Guard finding and cleaning gambling spam.
4. Firewall options.
5. Blocking rules and Live Traffic.

== Changelog ==

= 1.7.7 =
* Content Guard is off by default and its hourly sweep is scheduled only after you switch it on; nothing is trashed, deleted or cleaned on a new installation. A removed menu item is backed up first.
* The data-folder privacy check counts only a clear refusal (401, 403, 404, 410) as protected and says so when the result is not conclusive.
* No redirect after activation, and no toolbar item unless you enable it.
* A new installation starts carefully: the firewall is in learning mode, and hardening options, strong-password rules, the blocked-username list, logging of all visitors and security headers are off until you switch them on. Settings of existing installations are kept.
* Checks that cannot get a clear answer (a loopback request that fails, an API that does not respond) are reported as "not checked" instead of as passed or failed, and nothing is deleted or rolled back on an unclear result.
* Multisite: network-only plugin managed by the network administrator; every site is cleaned on uninstall.
* Settings are validated when saved (lists of allowed values, number ranges, e-mail addresses, IP lists).
* Minimum WordPress version is now 6.2 (table names in database queries go through the %i placeholder).
* Database table backups (Tools › Database tables) are stored as data (JSON rows plus the column and key list). On restore the table is rebuilt from known column types, with every name and value as a placeholder, and the rows go back through $wpdb->insert(). No SQL text from a file is executed. Tables with computed columns are not dropped by this tool.
* Firewall: request values are read through PHP's filter API and matched in their raw form (multipart forms included; colliding parameter names are all inspected). "URL plus parameter" allowlist lines exempt only that parameter.
* Two-factor codes are spent only after WordPress has completed the login; their messages are shown as they are; the code field also appears in wp_login_form() and WooCommerce login forms; expired login forms get their own message.
* Changes outside the plugin's uploads folder left over from older versions (old firewall directive in .htaccess / .user.ini, old wp-content/itsmalicious folder, rewriting older hardening rules) now happen only when the administrator clicks "Finish the upgrade". .htaccess rules are written through insert_with_markers().
* Removed: automatic file deletion during scheduled scans, the one-click capability stripping and the default-role fix (both are now reported with a link to the WordPress screen where the change is made), and changes of PHP's time limit.
* Geolocation defaults to ipapi.co over HTTPS.
* itsMalicious no longer writes any file into WordPress, plugin or theme folders. "Repair" is now "Reinstall": WordPress's own updater reinstalls the installed version of WordPress, the plugin or the theme from WordPress.org, which replaces every file with the official one and keeps settings and content.
* A file with no official original (custom theme, must-use plugin, wp-config.php) is no longer edited in place: the cleaned version is offered as a download for you to put in place.
* Deleting a file now first checks that the site does not load it (the dashboard request, a public page request and the source of the package are checked). Quarantine copies can be downloaded; the plugin no longer writes them back.
* No package is stored any more: only checksums are kept. A WordPress.org package without a checksum list is hashed from WordPress's temporary download and deleted at once, and a vendor zip you upload is hashed without being saved. Packages stored by earlier versions are removed on upgrade.
* A scan never changes WordPress, plugin or theme files (the "Automatic repair" option is gone). A scan only reports; every change is a click by the administrator.
* Two-factor authentication is now part of the normal WordPress login form (an "Authentication code" field); WordPress itself completes the login. The separate code screen is gone.
* The scanner no longer deletes users or resets passwords; findings about accounts link to the WordPress user screen.
* The live homepage filter of Content Guard uses WordPress's own template output buffer (WordPress 6.9 or later) instead of opening its own.
* Database queries: every value, including list items and limits, goes through placeholders.
* The data folder holds no PHP file: its placeholder is now an empty index.html. The uploads hardening test no longer creates any file: it fetches an existing image and requests a .php address that does not exist.

= 1.7.6 =
* Central is now report-only: the plugin no longer registers any REST routes, and nothing on itsmalicious.com can start a scan, change a setting or apply a fix on the site. Reports still go out after every scan, when the firewall status changes and once a day.
* New scan stage "Site Output": the scanner fetches the home page and the newest post the way a visitor does and inspects every script in them, then locates the source (theme file, plugin, page-builder field or database row) and offers the matching clean-up. This catches injections that are assembled at run time, such as an inline script disguised with a fake library licence header that XOR-decodes the address of a remote loader.
* Tag managers, analytics and advertising pixels (Google Tag Manager, Google Analytics, Facebook/Meta pixel, Bing, LinkedIn, TikTok, Pinterest, Hotjar, Clarity and the other common services) are recognised, so their hidden "noscript" frames and loader snippets are never reported as injections; only hidden frames and loaders pointing elsewhere are.
* New signatures for XOR-decoded script loaders, scripts whose address is built by a decoder function, hidden iframes in the page output and the interseq.at / "BrandKit" injection; options and post meta that contain inline scripts are inspected with the same rules.
* Vulnerability findings are grouped: one row per plugin or theme with the number of known vulnerabilities and the single version that fixes them, instead of one row per vulnerability. "Needs an upgrade" rows are reduced to one per plugin, theme and WordPress; leftover duplicates from earlier releases are resolved automatically.
* The Live Traffic beacon is labelled in the page source, no longer skips automated browsers and uses a token that changes daily.
* Nothing that contains code is written to the data directory any more: reference copies are kept as the downloaded zip archives, quarantine copies live in the database, and the legacy prepend-firewall file is left untouched until no server directive names it, then deleted.
* Every folder the plugin inspects is read from WordPress at run time; no path is assumed.
* No text list of file hashes is kept in the uploads folder any more (other security scanners flagged those as "collection of hashes or keys"): the scan's working list is binary and deleted when the scan ends, and reference manifests are stored compressed. Lists left by earlier versions are removed on upgrade.
* Firewall: verified search engine crawlers (Google, Bing, Yahoo, Yandex, Baidu, DuckDuckGo, Apple — identity confirmed by reverse DNS) are never caught by rate limits, 404 limits, country blocking or honeypot URLs, so the site keeps being indexed. New "Never block verified search engine crawlers" toggle, on by default.
* Live Traffic: search engine crawlers are shown as "verified" (green), impostors as "fake" (red) and other bots in grey, with Visitor filters for Google, other search engines and fake crawlers, plus a count of verified search engine visits in the last hour.
* Reference copies of plugins and themes are kept as the original zip archive and read from it on demand; nothing is extracted into the uploads folder, and leftover extracted copies from earlier versions are removed on upgrade. Quarantined files are stored compressed in the plugin's own database table instead of as files; copies made by earlier versions stay readable and restorable. Files larger than 8 MB are reported for manual inspection instead of being quarantined.
* New Tools › Database tables: see every table that is not part of WordPress, who it belongs to, and which ones were left behind by plugins that are no longer installed; those can be removed with one click. Nothing is dropped without a safety net: a compressed copy of the table is written to the plugin data folder and checked row by row first, and it can be restored or deleted from the same screen. Tables of a plugin that is merely switched off are never offered for removal.

= 1.7.5 =
* Trimmed or customised WordPress builds (WordPress Playground and some hosts strip comments from core files) are reported once as an informational item instead of hundreds of "modified core file" rows, and no core repair is offered for them; core files that only differ in comments or whitespace are marked low. Public-file probes are skipped on servers that answer every address with 200. Live Traffic no longer lists the site's own loopback requests (scanner probes, health checks, WordPress cron and Site Health); rows logged by earlier versions are removed automatically.
* Fewer false positives: the "outside WordPress" scan stays inside this site's document root, other WordPress installs and copies of itsMalicious found in the tree are skipped, files of other security plugins are not matched against the signatures, core files that match the WordPress.org checksums skip the heuristic rules, and "recent server errors" only looks at the last 14 days.
* Safer automatic clean-up: files that belong to an installed plugin or theme are never removed automatically during a scan; they are reported with Repair / Clean / Quarantine buttons.
* New screen itsMalicious › Services: optional connection of the site to the itsMalicious Central dashboard with a connect key (signed reports after every scan and once a day).
* All features are free: real-time threat feeds, reputation checks, country blocking, full live traffic history, full audit log (6 months), daily / twice daily / hourly / custom scan schedules and automatic clean-up during scheduled scans are now plain options. Activation codes, paid tiers and disabled rows are gone.
* New screen itsMalicious › Services with opt-in registration and privacy controls: a one-time, dismissible card asks whether to register the site with itsmalicious.com; only *Register this site* sends the site URL, administrator e-mail (shown before sending), plugin and WordPress versions, language and site name. *Unregister* undoes it with one click. The hourly threat feeds are a separate toggle, available after registration and off by default. Central (connect key, signed reports, remote scans and one-click fixes) stays opt-in as before.
* Every external lookup (threat feeds, Central, WPVulnerability, Have I Been Pwned, geolocation, reCAPTCHA, DNS blocklists, Whois) is off by default and documented, with the exact data sent, in the External services section. Only the WordPress.org API is contacted without a setting, for file verification and repair.
* The auto_prepend_file "Extended Protection" mode has been removed; the firewall runs as a WordPress plugin only. The directive written by older versions to .user.ini / .htaccess is removed automatically on upgrade.
* The plugin data directory (quarantine, backups, reference copies, Safe Mode switch) moved from wp-content to wp-content/uploads/itsmalicious, protected with .htaccess, index.php and web.config; the Compatibility check verifies that it is not web-readable. Existing data is migrated automatically on upgrade.
* Firewall block pages now use the standard WordPress error page.
* Code-quality fixes from the WordPress.org review: admin styles are enqueued, server variables are sanitised, the output buffer is closed explicitly and every file path the plugin writes to is documented.

= 1.7.4 =
* One-click updates: "needs an upgrade" and vulnerability issues now have an Update button that updates the plugin or theme right there, with a progress bar. The issue disappears and the security score goes up as soon as the update finishes. "Update all" queues every available update.
* The dashboard's Updates card can update each plugin and theme in place too.
* Update warnings now clear by themselves when a plugin or theme is updated anywhere else (Plugins screen, auto-updates, WP-CLI, a zip upload or FTP), without running a new scan. A Dashboard or Scan screen left open in another tab refreshes itself when you come back to it. Issues of deleted plugins and themes are closed as well.
* The security score is shown on the Scan screen.

= 1.7.3 =
* "Disable the code editor" now removes the editor capabilities through WordPress's capability system instead of defining the DISALLOW_FILE_EDIT constant. Same protection, and it switches off immediately when the option is turned off.

= 1.7.2 =
* Admin fonts (Manrope, Sora, JetBrains Mono) are now bundled with the plugin under the SIL Open Font License; the admin screens no longer load anything from Google Fonts or any other third-party CDN.
* Instant navigation and live updates (scan progress, Live Traffic) recover automatically when a screen has been open longer than the WordPress nonce lifetime, and a problem in one widget no longer forces a full page reload.

= 1.7.1 =
* Fix: the uploads-folder hardening rule is now written as a valid multi-line block. Older releases wrote it on one line, which some servers reject and then answer every file under wp-content/uploads with an error (images stopped loading). Existing installs are repaired automatically on upgrade.
* Hardening is now self-verifying: after writing rules the plugin fetches an image from the uploads folder and requests a .php address there (no file is created); if media stops loading the rules are removed again, and the Hardening page shows a verified / rolled-back status.
* Script files dropped into uploads are refused also as double extensions (shell.php.jpg) and regardless of case.
* Code-quality pass for the WordPress.org review (translator comments, input unslashing, official-source-only reference downloads).

= 1.7.0 =
* Live Traffic rewritten for accuracy: real HTTP status codes, a lightweight beacon that verifies real browsers even behind page caches/CDNs, browser/OS/device parsing, country lookup, "online now" stats and 3-second live updates.
* Content Guard: media and own-site URLs are never treated as spam; generic keyword matches alone no longer trigger a clean-up; attachments are skipped.
* Firewall: tighter SQLi/RCE patterns to avoid false positives on legitimate requests; upload filter checks middle extensions.

= 1.6.0 =
* New admin interface: top navigation, dark theme, instant (AJAX) page switching, fully responsive on every device, redesigned scan results.

= 1.5.0 =
* Database injection scan: options, cron tasks, post meta / page-builder data, spam terms, hidden admin capabilities; every fix is undoable.
* Tools › Undo & restore and Compatibility check; Safe Mode emergency switch.
* Country blocking: allow-only mode (e.g. USA only) and per-IP exceptions.

= 1.4.1 =
* Code-quality pass for the WordPress.org review: translator comments and ordered placeholders on every translatable string, WordPress filesystem helpers instead of direct PHP file calls, direct-access guard in the standalone firewall template.

= 1.4.0 =
* Repair-first cleaning: files that belong to WordPress, a WordPress.org plugin/theme or an uploaded vendor copy are repaired from the original and can no longer be deleted.
* Surgical cleaning of injected code for files without an original, with a PHP syntax gate and automatic rollback.
* "Fix plugin" / "Fix theme" one-click package repair; theme files are now verified against WordPress.org.
* Reference copies: commercial plugin/theme zips can be uploaded once and are used for verification and repair.
* Auto-repair option for modified files containing malicious code.
* Quarantine shows whether each original is back in place and can clear those entries.

= 1.3.4 =
* Fix: builder data on revisions is now written correctly (WordPress redirects update_post_meta() on a revision to its parent).

= 1.3.3 =
* Sweep also cleans posts whose only gambling content sits in revisions.

= 1.3.2 =
* Content Guard also cleans page-builder data stored on post revisions, so restoring an old revision cannot bring spam back.

= 1.3.1 =
* Administrators with a valid login cookie, allowlisted IPs and the server's own IP are never caught by automatic blocks, rate limits or firewall heuristics, so the site owner cannot be locked out by a false positive.
* "Block fake Google / Bing crawlers" now requires a genuine crawler user-agent signature and a reverse-DNS result that proves the impostor; it is off by default. Automatic blocks are flagged separately from manual ones.

= 1.3.0 =
* Content Guard now matches keywords with attached digits (Casino777, 777casino, slot88) and ignores zero-width characters used to disguise words.
* Content Guard scans, cleans and guards page-builder and custom-field data (Elementor, WPBakery, Beaver Builder, Divi, ACF, SEO meta), not only the post body.
* New context detection flags gambling sentences that combine several gambling terms even when no listed keyword is present; cleaning removes only those sentences.
* Larger default keyword list.

= 1.2.4 =
* Fix: "Hide WordPress version" removed the cache-busting version from every plugin's scripts and styles, so browsers kept stale copies after updates. It now only strips the WordPress core version.

= 1.2.3 =
* Fix: opening the scan page through a "Start scan" link (autostart) restarted the scan after every completion. The parameter is now removed from the address once the scan begins.

= 1.2.2 =
* Admin notices from other plugins and themes no longer appear inside the itsMalicious scan panel; they are kept off itsMalicious screens and shown on all other admin pages as usual.

= 1.2.1 =
* Far fewer false positives: files that match their WordPress.org checksum are never flagged, minified libraries only match definitive signatures, and heuristic rules that legitimate plugins (Redux, Elementor, backup and payment plugins) trigger were demoted or moved to High Sensitivity mode.
* New "Reinstall plugin" action replaces a plugin with a clean copy of the same version from WordPress.org instead of deleting files.
* Safety net: if deleting a PHP file makes the site return an error, the file is restored automatically.
* Bulk delete no longer touches plugin or theme files; Quarantine gained "Restore all" and a plain-text MANIFEST.txt for manual recovery.

= 1.2.0 =
* Original scan screen design using the itsMalicious brand palette: dark hero panel with progress ring and live stats, stage chips, terminal-style live activity feed, segmented result tabs.
* Whole admin re-themed with brand colours (navy, mint, coral, amber).

= 1.1.0 =
* New scan screen: animated progress ring, stage strip with check marks and spinners, live progress bar, running counters and a file-by-file feed of checked items with their result.
* Scanner now reports every file it checks, tracks data volume and paces itself slightly (configurable) so progress is visible.

= 1.0.2 =
* .htaccess hardening is now opt-in (nothing is written on activation), the original file is backed up to wp-content/itsmalicious/backups before every change, and rules are verified against the live site and reverted automatically on error.

= 1.0.1 =
* Fix: .htaccess hardening rules were written on a single line, causing a 500 Internal Server Error on Apache. Rules are now one directive per line and are rolled back automatically if the server stops responding.

= 1.0.0 =
* Initial release.

== Upgrade Notice ==

= 1.7.7 =
Requires WordPress 6.2. Repairs use WordPress's own updater, scans only report, and leftovers from older versions are cleaned up when you click "Finish the upgrade".

= 1.7.6 =
Central becomes report-only (no remote actions), vulnerability rows are grouped per plugin, verified search engine crawlers are never blocked, and a new Site Output stage finds injections in the rendered pages.

= 1.7.5 =
All features are now free and the data directory moves to wp-content/uploads/itsmalicious; Extended Protection is removed and its server directive is cleaned up automatically.

= 1.0.0 =
Initial release.
