=== Solutiontech Seguridad de acceso ===
Contributors: solutiontechcl
Tags: login, security, audit log, brute force, content protection
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 3.2.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Enterprise WordPress security suite: pre-PHP .htaccess shields, upload firewall, malware & mu-plugins watchdog, Passkeys, 2FA, and CVE reports.

== Description ==

**Solutiontech Seguridad de acceso** is an enterprise-grade cybersecurity and perimeter defense suite for WordPress built to protect authentication, block active attacks in real time, safeguard database and file integrity, and synchronize threat intelligence across sites — without modifying WordPress core files.

### 1. Web Application Firewall (Micro-WAF), Pre-PHP .htaccess Shields & Custom Rules
* **1-Click Pre-PHP `.htaccess` Server Shields & Edge Snippets:** Optional non-destructive Apache/LiteSpeed `.htaccess` blocks for `/wp-content/upgrade/` (denies HTTP access before PHP starts to close `CVE-2026-119977` upgrade-window probes and eliminate email alert floods) and `/wp-content/uploads/` (blocks `.php`/`.phtml`/`.phar`/CGI execution while keeping media working), plus 1-click `wp-config.php` (`0440`) and `.htaccess` (`0444`) permission hardening and copyable Nginx / Cloudflare WAF rules.
* **Real-Time Upload Firewall (`wp_handle_upload_prefilter`):** Inspects uploads before they enter `/wp-content/uploads/`, blocking executable extensions, suspicious double extensions (`avatar.php.jpg`), embedded PHP tags inside images/PDFs/text, and malicious SVG scripts or event handlers.
* **Real-Time Perimeter Micro-WAF with Instant Trap-Path Ban & Alert Cooldown:** Inspects incoming requests (URI, query strings, headers, `POST` forms, and `application/json` payloads) with multi-level URL decoding to block **SQL Injection (SQLi)**, **Cross-Site Scripting (XSS)**, **Local File Inclusion / Path Traversal / Remote Code Execution (LFI / RCE)**, and automated scanners. Bans attackers on the 1st attempt when probing trap paths (`/wp-content/upgrade/`, `setup-config.php`, `.env`, PHP wrappers) and groups massive WAF botnet email bursts under a configurable global cooldown window while keeping critical integrity alerts immediate.
* **Pre-WordPress Early Shield (MU-Plugin WAF Bridge):** Optional 1-click deployment of a lightweight `mu-plugins` loader (`solutiontech-waf-bridge.php`) to stop hostile IPs, SQLi, PHP2Shell, phpAfterShell, and LFI payloads before third-party plugins or themes load.
* **PHP2Shell, phpAfterShell, Late-2026 PHP & Sensitive Path Shields (`CVE-2026-119977`, `CVE-2026-87902`, `CVE-2026-109555`, `CVE-2026-151113`, `CVE-2026-109618/19`, `CVE-2026-126714`, `CVE-2026-129289`):** Blocks unauthorized access to `/wp-content/upgrade/` (Upgrade-Window RCE CISA KEV), `setup-config.php`, `install.php`, `/wp-content/uploads/*.php`, `.env`/`.git`/`wp-config.bak`, dangerous PHP stream wrappers (`php://filter`, `php://input`, `phar://`, `expect://`, `data://text`), chunked `multipart/form-data` `mod_php` UAF payloads, low-privilege PHP object injection gadgets, `PHP_SESSION_UPLOAD_PROGRESS` abuse, and HTTP Request Smuggling.
* **Custom Firewall Rules Engine:** Build custom rules targeting URI, Query String, User-Agent, or POST payloads using exact, contains, prefix, or ReDoS-safe regular expression matching in either `HTTP 403` Block mode or Forensic Monitor mode.
* **REST API & Application Passwords Firewall:** Restrict unauthenticated access to sensitive REST namespaces with per-IP rate limiting and granular controls over WordPress Application Passwords.
* **Visual Content-Security-Policy (CSP) Builder:** Configure directives in `Report-Only` or `Enforce` mode with a built-in REST violation collector (`solutiontech-security/v1/csp-report`).

### 2. Threat Intelligence Network (Hub & Node Architecture)
* **Distributed Threat Network:** Operates optionally as either a **Central Agency Hub** or a **Connected Client Node**.
* **Collective Immunity Blocking:** When a node blocks a hostile IP via the Micro-WAF or brute-force protection, it can report the incident to the Hub so connected sites preemptively block the attacker.
* **Client Tiers & 120-Day Telemetry:** Organize client sites by plan tier (Basic, Professional, Enterprise, or Custom) with cryptographic API keys, strict anti-lockout whitelist priority, and CSV export.

### 3. Database Integrity Sentinel, FIM SHA-256 & Vulnerability Scanner
* **Ghost Admin Sentinel:** Cryptographically signs legitimate administrator IDs using `HMAC-SHA256` to detect administrator accounts injected directly into `wp_usermeta` via SQL injection, immediately demoting and quarantining them.
* **Critical Options Shield:** Protects and reverts unauthorized modifications to `default_role`, `users_can_register`, `admin_email`, `siteurl`, and `home`.
* **Rogue Admin Watchdog:** Blocks unauthorized administrator creation or privilege escalation outside a verified admin session.
* **File Integrity Monitor (FIM SHA-256) & Quarantine Vault:** Runs daily cryptographic verification across plugins, themes, `wp-config.php`, `.htaccess`, and `index.php`, includes a read-only code viewer, and isolates/restores suspicious files inside a locked quarantine vault in `wp-content/uploads/solutiontech-quarantine/`.
* **Deep Malicious Script & Code Analyzer + MU-Plugins HMAC Watchdog:** Dedicated **Malware Scanner** console combining 28 calibrated static signatures (PHP webshells, ROT13/Base64 `mu-plugins` droppers, stealth admin backdoors, double extensions, Magecart JS skimmers, `.htaccess` cloaking/PHP handlers), Shannon entropy heuristics, `/wp-content/upgrade/` residual PHP detection, database injection checks (`wp_options` and `wp_posts`), and a cryptographically sealed `HMAC-SHA256` allowlist watchdog for `/wp-content/mu-plugins/` with instant admin alerts, 1-click approve/seal, read-only inspection, hash-pinned false-positive ignore, and Quarantine Vault isolation.
* **WordPress Core Checksums & CVE Vulnerability Scanner:** Verifies `wp-admin`, `wp-includes`, and root files against official WordPress.org checksums, audits plugins/themes against WPVulnerability API, and evaluates WordPress Core `< 7.1.4` (`CVE-2026-119977`) and December 2026 PHP runtime patches (`8.2.37+`, `8.3.38+`, `8.4.29+`, `8.5.14+`, `8.6.1+`) live.

### 4. Access Security, Passwordless Passkeys (WebAuthn), 2FA & Password Policies
* **Custom Login URL (`wp-login.php` Cloaking):** Replace the default login slug with a custom path (with random generator and emergency recovery URL) while blocking direct unauthenticated hits to `wp-login.php` and `wp-admin`.
* **Passwordless Passkeys (WebAuthn / FIDO2):** Native pure-PHP CBOR/COSE (ES256 P-256 & RS256) support for signing in with Face ID, Touch ID, Windows Hello, or hardware security keys, including WooCommerce `My Account` integration.
* **Dual Two-Factor Authentication (2FA):** Supports **TOTP Authenticator apps (RFC 6238)** with locally generated inline SVG QR codes, **6-digit Email OTP**, and **8 single-use emergency recovery codes**.
* **Progressive Brute-Force Defense & Banned Usernames:** Escalating lockout durations (`1x` -> `4x` -> `24h`) and instant lockout on the first failed attempt when common attacker usernames (`admin`, `root`, `administrator`, `test`) are used.
* **Breached Password Protection (HaveIBeenPwned k-Anonymity):** Privacy-preserving password validation checking only the first 5 characters of the SHA-1 hash with `Add-Padding`, alongside 12-character complexity and expiration policies.

### 5. Anti-Spam, Comments, Bots & GeoIP Filtering
* **Comments & Pingbacks Control:** Independently block new comments and pingbacks on posts, pages, media attachments, and templates while preserving existing comments.
* **Invisible Honeypot & Time-Gate:** Adds hidden bot traps and minimum submission timing validation to login, registration, lost-password, comment, and WooCommerce forms.
* **Cloudflare Turnstile & Google reCAPTCHA v3:** Smart anti-bot challenge support on WordPress and WooCommerce authentication flows.
* **Country Geolocation Filtering (GeoIP) & IP Rules:** Allow or block countries using ISO-3166 alpha-2 codes behind Cloudflare or reverse proxies, plus IPv4/IPv6 CIDR Whitelist and Blacklist management.

### 6. System Hardening, Sessions, Redirects, WP-CLI & Executive Reports
* **Core Hardening & HTTP Security Headers:** Hides WP version metadata, removes legacy discovery links (RSD, WLWManifest, oEmbed), blocks author enumeration (`?author=1` and `/wp/v2/users`), disables XML-RPC, enforces `DISALLOW_FILE_EDIT` / optional `DISALLOW_FILE_MODS`, and adds `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `HSTS`.
* **Timed Read-Only Write Lock, Owner Lock & Anti-Tamper PIN:** Keep plugin/theme installation and editing locked by default with password-confirmed 15/30/60-minute temporary maintenance windows and auto re-lock; lock designated owner accounts against modification or deletion by any other administrator; and set an optional hashed Anti-Tamper PIN to prevent unauthorized plugin deactivation or disabling of critical security shields (with `SOLUTIONTECH_ACCESS_RECOVERY` emergency escape hatch).
* **WP-Cron Malware Sentinel & Outbound HTTP (Egress) Firewall:** Audits `_get_cron_array()` for suspicious/obfuscated hooks, callbacks registered from `/uploads/`, `/tmp/`, `/mu-plugins/`, or `eval()`, short intervals, and orphaned tasks with 1-click removal; monitors recent external HTTP hosts and optionally blocks outbound C2 raw-IP connections and custom blocked domains.
* **Dedicated SQL Audit Tables & WP-CLI:** Indexed SQL storage (`wp_st_audit_logs` and `wp_st_404_logs`) and `wp solutiontech` CLI commands (`status`, `shields`, `scan-cve`, `scan-fim`, `scan-malware`, `audit-mu`, `clean-upgrade`, `plugins`, `unban`, `panic-logout`, `resync-sentinel`).
* **Sessions & Global Kill-Switch:** View active sessions, enforce single-session/inactivity policies, receive new-device alerts, and revoke all active sessions in one click.
* **404 Monitor & Redirect Manager:** Tracks 404 URLs without storing personal data and manages `301`, `302`, `307`, and `308` redirects to internal paths or external URLs with loop protection.
* **Interactive Executive Reports & OWASP/ISO Compliance:** Generates executive HTML/PDF and structured JSON reports with period selection (`24h`, `7d`, `30d`, `90d`), interactive SVG charts, OWASP Top 10 / ISO 27001 posture scoring, scheduled weekly/monthly emails, and alerts via Email, Discord, Slack, Telegram, and JSON Webhooks.

This plugin never edits WordPress core files. Deactivating it restores default WordPress behavior immediately.

Developer website: https://solutiontech.cl/

== Installation ==

1. Upload the plugin folder to `/wp-content/plugins/solutiontech-seguridad-de-acceso`, or install it directly through the WordPress Plugins screen.
2. Activate the plugin via the WordPress **Plugins** menu.
3. Open **Seguridad de acceso** in the admin sidebar to apply a 1-click security preset or configure individual modules.

== Frequently Asked Questions ==

= What happens if I forget my custom login URL? =

Use the emergency recovery URL displayed inside the plugin settings page and store a safe backup of it. If you also lose that link, connect via your hosting file manager or SFTP and temporarily rename the plugin folder inside `/wp-content/plugins/` to regain access through `/wp-login.php`.

= Does the plugin modify .htaccess or server configuration files? =

Never automatically and never inside WordPress core files. By default all protections run dynamically in PHP. Under *Advanced Shield (Blindaje Avanzado)*, administrators can optionally deploy or cleanly remove isolated, non-destructive `.htaccess` blocks inside `/wp-content/upgrade/` and `/wp-content/uploads/` (as well as the optional MU-Plugin Bridge or Quarantine Vault `.htaccess` guard) in one click.

= Why are plugin and theme installation/update buttons hidden on a protected site? =

If you activated the **Full Shield** preset or enabled **Strict lock on installing and modifying plugins and themes (`DISALLOW_FILE_MODS`)** under *Site Protection > Core Hardening*, WordPress hides those screens to block unauthorized code uploads. Uncheck that option temporarily and save settings whenever you need to install or update plugins.

= Can I block all new comments and spam? =

Yes. Under *Users & Comments > Comments*, you can block new comments on posts and pages (which also automatically closes comments on media attachments and Elementor templates). Additionally, *Site Protection > Anti-Spam & Invisible Honeypot* enables honeypot traps, Time-Gate speed checks, and XML-RPC pingback blocking.

= Can I use Two-Factor Authentication (2FA) with mobile authenticator apps or Passkeys? =

Yes. Users can pair TOTP authenticator apps (Google Authenticator, Microsoft Authenticator, Authy, 1Password) via locally generated SVG QR codes, receive 6-digit email OTP codes, generate 8 emergency backup codes, or enroll hardware/biometric WebAuthn Passkeys (Face ID, Touch ID, Windows Hello, YubiKey).

= Does the redirect manager support external URLs? =

Yes. The redirect manager supports HTTP `301`, `302`, `307`, and `308` status codes for both internal paths and full external `https://` URLs while protecting critical WordPress endpoints and preventing redirect loops.

== External services ==

This plugin can connect to the following optional external services only when explicitly enabled and configured by a site administrator:

* **Solutiontech Threat Intelligence Network (`https://solutiontech.cl/`)**:
  * *Purpose*: Synchronizes distributed IP blocklists and allowlists when Agency Hub or Client Node mode is enabled.
  * *Data sent & when*: Site URL, WordPress version, and plugin version during manual or scheduled sync; if threat reporting is enabled, offending attacker IP addresses and block reasons logged by the Micro-WAF.
  * *Service provider*: Solutiontech (`https://solutiontech.cl`).
  * *Terms of Service*: https://solutiontech.cl/terminos-y-condiciones/
  * *Privacy Policy*: https://solutiontech.cl/politica-de-privacidad/
  * *Note*: 100% opt-in and disabled by default until configured with an API key.

* **WPVulnerability API (`https://www.wpvulnerability.net/`)**:
  * *Purpose*: Audits WordPress core, PHP runtime version, installed plugins, and themes against public CVE vulnerability databases.
  * *Data sent & when*: Plugin/theme slugs and version numbers during manual or scheduled CVE scans (no personal or confidential data).
  * *Service provider*: WPVulnerability.
  * *Privacy Policy*: https://www.wpvulnerability.net/privacy/

* **Google reCAPTCHA v3**:
  * *Purpose*: Protects authentication and password recovery forms against automated bots and credential-stuffing attacks.
  * *Data sent & when*: When enabled with site administrator API credentials, user interaction tokens and visitor IP address are sent to `https://www.google.com/recaptcha/api/siteverify` during form submission to obtain a risk confidence score.
  * *Service provider*: Google LLC.
  * *Terms of Service*: https://policies.google.com/terms
  * *Privacy Policy*: https://policies.google.com/privacy

* **Cloudflare Turnstile**:
  * *Purpose*: Provides frictionless, privacy-preserving smart anti-bot challenge validation on login, registration, and lost password forms.
  * *Data sent & when*: When enabled with site administrator API credentials, the Turnstile response token and visitor IP address are sent to `https://challenges.cloudflare.com/turnstile/v0/siteverify` during form submission.
  * *Service provider*: Cloudflare, Inc.
  * *Terms of Service*: https://www.cloudflare.com/website-terms/
  * *Privacy Policy*: https://www.cloudflare.com/privacypolicy/

* **WordPress.org Core Checksums API**:
  * *Purpose*: Validates the integrity of local WordPress CMS files against official cryptographic checksums in the Diagnostics panel.
  * *Data sent & when*: The current WordPress version and locale string (e.g., version and language code) are sent to `https://api.wordpress.org/core/checksums/1.0/` only when an administrator runs the core integrity check. No user personal data is sent.
  * *Service provider*: WordPress Foundation / WordPress.org.
  * *Privacy Policy*: https://wordpress.org/about/privacy/

* **HaveIBeenPwned API (Pwned Passwords)**:
  * *Purpose*: Validates user passwords during profile creation, profile updates, or password resets to prevent the use of passwords that have been publicly exposed in known data breaches.
  * *Data sent & when*: When the breached password policy is enabled, only the first 5 characters of the uppercase SHA-1 hash of the password (k-Anonymity model) are sent via secure GET request to `https://api.pwnedpasswords.com/range/{prefix}` with the `Add-Padding: true` header. The plaintext password and remaining 35 hash characters are never transmitted over the network or stored.
  * *Service provider*: Troy Hunt / Have I Been Pwned.
  * *Terms of Service*: https://haveibeenpwned.com/API/v3
  * *Privacy Policy*: https://haveibeenpwned.com/Privacy

* **Note on 2FA QR Codes**: Two-Factor Authentication (TOTP) QR codes are generated 100% locally on your server in pure PHP as inline SVG. No secret keys or user data are ever sent to any external server or third-party service.

== Privacy ==

This plugin does not collect or send telemetry without administrator consent. All security modules store their data locally in your WordPress database unless the administrator explicitly links the site to an Agency Threat Network Hub. Audit log views mask IP addresses in the admin table, and the 404 monitor does not store visitor IP addresses or query parameters.

== Screenshots ==

1. Security Overview dashboard featuring protection score gauge, module indicators, and 1-click presets.
2. Custom Login URL configuration, progressive brute-force limits, and instant banned-username blocking.
3. Micro-WAF (Web Application Firewall), IP Whitelist/Blacklist controls, and Country GeoIP filtering.
4. Live Forensic Audit Log with instant search, category filters, Executive Reports, and CSV/JSON exports.

== Changelog ==

= 3.2.0 =
* **Advanced Anti-Intrusion & Anti-Sabotage Suite (`includes/class-hardening-shield.php`) + New "Blindaje Avanzado" Console:**
  * **1-Click Pre-PHP `.htaccess` Shields & Critical File Permissions:** Non-destructive Apache/LiteSpeed `.htaccess` deployment and clean removal for `/wp-content/upgrade/` (`Require all denied`, pre-PHP mitigation for `CVE-2026-119977`) and `/wp-content/uploads/` (blocks PHP/PHTML/PHAR/CGI execution without breaking media), 1-click read-only `chmod` hardening for `wp-config.php` (`0440`) and `.htaccess` (`0444`), and copy-ready Nginx & Cloudflare WAF rules.
  * **Instant 1st-Attempt Ban on Trap Paths & WAF Alert Email Anti-Spam Cooldown:** Immediately bans IPs on attempt #1 when probing sensitive trap paths (`/wp-content/upgrade/`, `setup-config.php`, `.env`, PHP stream wrappers), and introduces a configurable global cooldown window (`0 / 15 / 60 / 360 / 1440` min, default `60` min) with a suppressed-attack counter summary so botnet waves never flood your inbox while critical integrity alerts still fire immediately.
  * **Real-Time Upload Firewall (`wp_handle_upload_prefilter`):** Blocks executable extensions, double extensions (`photo.php.jpg`), embedded `<?php`/`<?=` code in images/PDFs/text, and malicious SVG scripts/event handlers before files reach `/uploads/`.
  * **Timed Read-Only Write Lock, HMAC Sealed Plugin Allowlist & OS Directory Lock (`0555`):** Blocks `file_mod_allowed` and plugin/theme install/edit/update capabilities by default with password-confirmed `15`/`30`/`60`-minute unlock windows; adds a cryptographically sealed `HMAC-SHA256` plugin allowlist that strips unauthorized plugins via `option_active_plugins` (including early in the MU-Bridge), blocks silent activation via `pre_update_option_active_plugins` while capturing a **Forensic PHP Backtrace** pinpointing the hidden dropper file and line number, optionally auto-quarantines and deletes unauthorized plugin folders dropped directly onto disk, and provides 1-click OS-level read-only (`0555`) locking on `/wp-content/plugins/` and `/wp-content/mu-plugins/` synced with the temporary write window.
  * **Dropper Hunter & Unknown Core PHP Detection:** Added specialized Malware Scanner signatures detecting plugin-reinstaller droppers, silent `active_plugins` tampering, and dynamic fake plugin headers, and upgraded Core Integrity Checksums to flag unknown extra `.php` files dropped inside `wp-includes/`, `wp-admin/`, or the WordPress root directory.
  * **Owner Lock & Anti-Tamper PIN:** Protects selected administrator accounts from being edited, demoted, or deleted by any other user (including another compromised admin) with self-preservation in settings; optional hashed Anti-Tamper PIN protects the plugin against unauthorized deactivation on `plugins.php` and blocks turning off critical shields until PIN-unlocked (with `SOLUTIONTECH_ACCESS_RECOVERY` emergency override).
  * **WP-Cron Malware Sentinel & Cleaner:** Inspects `_get_cron_array()` for suspicious/obfuscated hooks, callbacks loaded from `/uploads/`, `/tmp/`, `/mu-plugins/`, or `eval()`, short intervals (`< 5 min`), and orphaned tasks with 1-click safe deletion.
  * **Outbound HTTP (Egress) Firewall (`pre_http_request`):** Logs recent external hosts (bounded 50-entry ring buffer) and optionally blocks outbound requests to raw IP addresses (C2/droppers) and custom blocked domains while always allowing WordPress.org, CVE/HIBP/Turnstile/reCAPTCHA, and custom allowed domains.
  * **Site Health, Executive Reports, Compliance & WP-CLI:** Added Site Health test `solutiontech_server_shields`, `.htaccess` posture checks in Compliance Auditor, dynamic shield & WP-Cron recommendations in Executive Reports (JSON schema `3.2.0`), and `wp solutiontech shields [--deploy-upgrade] [--deploy-uploads] [--cron-audit]`.

= 3.1.0 =
* Deep Malicious Script & Code Analyzer (`includes/class-malware-scanner.php`): Added a full static + heuristic (Shannon entropy) malware scanning engine with a dedicated **Malware Scanner** sidebar console supporting Quick (`mu-plugins`, `uploads`, `upgrade`, root `.htaccess`/`wp-config.php`/`index.php`, and database) and Deep (`+ plugins` and `themes`) scans, exact line numbers, risk scoring, interactive severity filters, read-only code inspection, 1-click Quarantine Vault isolation, and SHA-256-pinned false-positive ignore management.
* Cryptographic `/wp-content/mu-plugins/` HMAC Watchdog: Maintains an `HMAC-SHA256`-sealed allowlist of legitimate Must-Use plugins, verifies integrity of the plugin's own `solutiontech-waf-bridge.php`, displays a full inventory table with trust badges (`Solutiontech Bridge`, `HMAC Approved`, `Unauthorized`, `Modified`, `Threat Detected`), raises immediate WordPress admin alert banners on unauthorized/malicious MU-plugins, and supports optional auto-quarantine for critical unauthorized drops.
* Late-2026 WordPress Core & PHP Vulnerability Shields:
  * **WordPress Core `CVE-2026-119977` (CISA KEV — Upgrade-Window RCE):** Added Micro-WAF and Pre-WP MU-Bridge blocking for `/wp-content/upgrade/`, `wp-admin/setup-config.php`, `install.php`, `/wp-content/uploads/*.php`, `.env`/`.git`/`wp-config.bak`/`debug.log`, residual `/upgrade/` PHP detection in Compliance Auditor & Malware Scanner, and offline-resilient CVE warning for WordPress `< 7.1.4`.
  * **PHP Stream Wrapper Shield (`CVE-2026-87902` / LFI-to-RCE):** Blocks `php://filter`, `php://input`, `phar://`, `expect://`, `zip://`, and `data://text` payloads in both Micro-WAF and MU-Bridge.
  * **December 17, 2026 PHP Security Advisory (`8.2.37+`, `8.3.38+`, `8.4.29+`, `8.5.14+`, `8.6.1+`):** Updated CVE Scanner, Diagnostics, and Site Health with the 5 critical December 2026 PHP CVEs (`CVE-2026-151113`, `CVE-2026-128988`, `CVE-2026-151070`, `CVE-2026-150691`, `CVE-2026-150630`), PHP 8.2 EOL advisory, OPcache JIT / `apache2handler` checks, chunked `multipart/form-data` WAF protection (`CVE-2026-151113`), and low-privilege PHP Object Injection WAF coverage (`CVE-2026-109555`).
* Executive Reports, Site Health & WP-CLI Enhancements: Integrated Malware Scanner & MU-Plugins audit findings into Executive Reports (HTML/PDF & JSON schema `3.1.0`), added the `solutiontech_malware_scanner` Site Health check, enhanced `solutiontech_mu_plugins`, and added `wp solutiontech scan-malware [--scope=quick|deep]`, `wp solutiontech audit-mu [--seal]`, and `wp solutiontech clean-upgrade [--purge-orphans]`.
* Automatic "Destination folder already exists" (`folder_exists`) Resolver & Orphan Folder Cleaner: Automatically clears broken, incomplete, or inactive residual destination folders via `upgrader_source_selection` when installing plugins or themes from the WordPress.org repository (while strictly protecting active extensions and preserving WordPress's native ZIP overwrite confirmation screen for valid installed extensions), plus a dedicated 1-click cleaner in **Tools** to remove orphaned plugin/theme folders and leftover `/wp-content/upgrade/` temp files.
* Forensic Installed Plugins Inventory & Provenance Audit: Lists all installed plugins in **Tools** (`#st-card-installed-plugins`) and via `wp solutiontech plugins`, showing who installed or activated each plugin (WordPress user, IP, method: Repository, ZIP upload, WP-CLI, or external SFTP/disk drop), open CVE badge, read-only code inspection, 1-click deactivation, and safe deletion via WordPress `delete_plugins()` with self-protection.

= 3.0.8 =
* Gutenberg & REST Media Upload Compatibility Fix (`Invalid parameter(s): url`): Automatically strips legacy Apache/Nginx `mod_rewrite` query artifacts (`?url=wp-json/...` injected by non-standard `RewriteRule ^(.*)$ index.php?url=$1` server rules) on REST API requests before `WP_REST_Server` schema validation so WordPress 7.1+ media uploads (`POST /wp-json/wp/v2/media`) succeed cleanly without affecting legitimate external URL parameters (`https://...`).
* Lightweight AJAX & Media Upload Path (PHP 7.4+ Optimization): Skips redundant `dbDelta()` / cron verification checks during `DOING_AJAX` and `async-upload.php` requests and extends Micro-WAF authenticated content-author exemptions to custom roles holding `upload_files`.

= 3.0.7 =
* Critical Fix for Logged-Out Visitors (Infinite Recursion): Removed `wp_get_current_user()` call inside `filter_app_passwords_global()` (`wp_is_application_passwords_available`), which previously triggered infinite recursion via `determine_current_user` -> `wp_validate_application_password()` whenever a visitor had no active login cookie. Per-user rules (`admins_only`) continue to be enforced cleanly in `filter_app_passwords_user()`.
* Critical Fix for "The plugin does not have a valid header" on Upload/Replace: Avoided literal `Plugin Name:` text inside `includes/class-mu-bridge.php` heredoc so WordPress `Plugin_Upgrader::plugin_info()` always resolves the true root entry file `solutiontech-seguridad-de-acceso/solutiontech-seguridad-de-acceso.php` rather than `includes/class-mu-bridge.php`.
* Uploads Malware Scanner & Quarantine Compatibility: Excluded `uploads/solutiontech-quarantine/` from `scan_uploads_for_php_files()` so the quarantine vault's own `index.php` guard is not reported as a suspicious PHP file in Site Health.
* Zero-Warning Cleanups & WP-CLI Subcommands: Fixed `referrer` key alias in `Storage::get_404_logs()`, aligned `blocked_uri`/`document_uri` keys in CSP violation reports, fixed `$stats['waf_total']` counter in Threat Center analytics, initialized `$user_login`/`$error` globals in `serve_login()`, and registered hyphenated WP-CLI `@subcommand` aliases (`scan-cve`, `scan-fim`, `panic-logout`, `resync-sentinel`).

= 3.0.6 =
* Frontend Stability & Logged-Out Traffic Fix: Prevented `Storage::maybe_install_and_migrate()` from loading `wp-admin/includes/upgrade.php` or running `dbDelta()` on unauthenticated frontend requests (deferring schema checks safely to `admin_init`/cron/CLI), refined `ORIG_PATH_INFO`/`PATH_INFO` checks in `inspect_waf_rules()` to avoid false-positive blocking of logged-out visitors on Apache/FastCGI/cPanel servers, fixed LFI backslash escaping regex, and guarded `wp_get_current_user()` in Application Passwords filtering.

= 3.0.5 =
* Plugin Check `readme.txt` Compliance: Translated `readme.txt` sections (`Short Description`, `Description`, `FAQ`, `Installation`, `Screenshots`, and `Changelog`) into standard English per WordPress.org guidelines (`readme_short_description_non_official_language` and `readme_description_non_official_language`).
* Upgrade Cache Hygiene: Added proactive `wp_clean_plugins_cache( true )` refresh on `upgrader_process_complete` for plugin updates/replacements while active.

= 3.0.4 =
* Final Plugin Check Adjustment in `includes/class-fim.php`: Resolved static `PluginDirectoryWrite` warning on quarantine restoration fallback in `restore_quarantined_file()`.

= 3.0.3 =
* Full WordPress Plugin Check (PCP) Compliance: Resolved all reported PHP, SQL, i18n, and filesystem notices — added `translators:` comments to all new `sprintf(__())` calls, applied `wp_unslash()` on `CONTENT_LENGTH`, switched WooCommerce Turnstile loading to local `assets/turnstile.js`, updated SQL queries to WordPress 6.2+ `%i` identifier placeholders (`class-storage.php` and `uninstall.php`), used `wp_is_writable()`/`WP_Filesystem`, and moved the quarantine vault inside `uploads/solutiontech-quarantine/`.

= 3.0.2 =
* Critical SQL Migration Fix on Auto-Updates (2.9.0 -> 3.0.2): Eliminated infinite recursion inside `Storage::install_tables()` when migrating legacy `wp_options` logs (`solutiontech_seguridad_acceso_logs` and `solutiontech_seguridad_acceso_404_logs`) during the first SQL write following an automatic WordPress.org update.

= 3.0.1 =
* Critical PHP Loading Hotfix: Fixed premature PHP close tag at the end of the WebAuthn Passkeys profile block (`render_user_totp_settings`) that left trailing class methods (including `enforce_geoip_rules`) outside PHP tags.
* Internal IP & Compliance Key Alignment: Replaced `$this->get_ip()` calls with `$this->client_ip()` in Cloudflare Turnstile and REST API Firewall handlers, and aligned `note` / `has_tracked` keys in the OWASP compliance / inactive admins card.

= 3.0.0 =
* Scalable Dedicated SQL Log Tables: Transparent migration of audit logs and 404 monitor records from `wp_options` to indexed SQL tables (`wp_st_audit_logs` and `wp_st_404_logs`) supporting thousands of historical events without memory bloat.
* Pre-WordPress Early Shield (MU-Plugin WAF Bridge): 1-click install and removal of `wp-content/mu-plugins/solutiontech-waf-bridge.php` to block SQLi, PHP2Shell, phpAfterShell, LFI, and blacklisted IPs before plugins or themes initialize.
* File Integrity Monitor (FIM SHA-256) & Quarantine Vault: Daily cryptographic baseline scanning across plugins, themes, `wp-config.php`, `.htaccess`, and `index.php`, featuring a read-only viewer and isolated quarantine/restore workflow.
* Passwordless Passkeys (WebAuthn / FIDO2) in Pure PHP: Native CBOR/COSE (ES256 P-256 and RS256) authentication supporting Face ID, Touch ID, Windows Hello, and YubiKey security keys with user profile management.
* Native WooCommerce / Elementor Frontend Compatibility: Automatic injection of Honeypot, Cloudflare Turnstile, 2FA OTP, and Passkey sign-in inside WooCommerce `My Account` and `Checkout` forms.
* Visual Content-Security-Policy (CSP) Builder, REST API Firewall & Application Passwords Controls: `Report-Only` and `Enforce` modes, CSP REST report collector (`solutiontech-security/v1/csp-report`), public namespace restrictions with per-IP rate limiting, and Application Passwords policies.
* OWASP Top 10 / ISO 27001 Compliance Audit & WP-CLI Suite: Checks database prefix, `wp-config.php` permissions, `WP_DEBUG`, inactive admins with 1-click demotion, and `wp solutiontech status|scan-cve|scan-fim|unban|panic-logout|resync-sentinel`.
* Upgraded Interactive Executive Reports v3.0: Period selector (`24h`, `7d`, `30d`, `90d`, custom range), period-over-period comparisons, interactive SVG donut and daily trend charts, OWASP/ISO matrix, CVE table, custom agency logo, filterable incident table, and structured JSON export.

= 2.9.0 =
* Critical PHP Security Patch (November 19, 2026 Advisory - phpAfterShell & PHP-FPM): Updated Micro-WAF and CVE Scanner against critical PHP vulnerabilities (`CVE-2026-126714`, `CVE-2026-115560`, `CVE-2026-129289`, `CVE-2026-129538`, and PHP 8.5 UAF `CVE-2026-129182` / `CVE-2026-129474`).
* `php://input` Stream Hardening (`CVE-2026-129289`): Micro-WAF JSON reader drains the request body up to `Content-Length` before inspection to mitigate leftover bytes on persistent FastCGI connections.
* Active Micro-WAF Rules: Blocks PHP object injection payloads in `multipart/form-data`, filenames, session cookies, and unauthenticated requests, as well as conflicting `Content-Length` / `Transfer-Encoding` Request Smuggling headers and malicious `PATH_INFO` traversal.
* Real-Time PHP CVE Thresholds: Updated vulnerability checks against patched PHP branches (`8.2.36+`, `8.3.37+`, `8.4.28+`, `8.5.13+`, `8.6.0+`).
* Diagnostics & Site Health Enhancements: Live checks for `session.save_handler`, `zend.exception_ignore_args`, and `cgi.fix_pathinfo` with Nginx/Apache/php.ini mitigation snippets.

= 2.8.0 =
* Comprehensive Feature Documentation & Enhanced Executive Report: Added full 6-pillar cybersecurity defense matrix, server posture overview, operational validation status, and corporate header branding.
* Hardened Comment Blocking & Anti-Spam: Closing comments on posts and pages automatically closes comments on media `attachment` items and Elementor templates (`elementor_library`), backed by `preprocess_comment` HTTP 403 rejection and Time-Gate cryptographic verification.
* External Redirect Support: Full support for redirecting local paths to external `http://` and `https://` destinations with loop and reserved-route protection.

= 2.7.2 =
* Enriched Executive Report: Added 6-pillar active defense matrix, runtime environment posture summary, operational validation banner, and updated report header branding.

= 2.7.1 =
* External Redirect Destinations: Enabled full `http://` and `https://` external redirect targets alongside internal site paths while preserving loop and system-route safeguards.

= 2.7.0 =
* Active PHP2Shell Micro-WAF Shield (`CVE-2026-109618` / `CVE-2026-109619`): Real-time blocking and auto-blacklisting of `PHP_SESSION_UPLOAD_PROGRESS` memory corruption exploits and null-byte/overflow `multipart/form-data` payloads.
* PHP Runtime CVE Auditing & `#st-card-php2shell` Diagnostics Card: Evaluates live PHP branch versions (`8.2.35+`, `8.3.36+`, `8.4.27+`, `8.5.12+`) and `session.upload_progress.enabled` status with WordPress Site Health integration.

= 2.6.0 =
* Ghost Admin Sentinel (`HMAC-SHA256`): Cryptographically seals legitimate administrator IDs to detect direct SQL injection admin creation in `wp_usermeta`, automatically demoting, revoking sessions, and quarantining injected accounts.
* Critical WordPress Options Shield: Intercepts and reverts unauthorized changes to `default_role`, `users_can_register`, `admin_email`, `siteurl`, and `home`, with Diagnostics resync and Site Health integration.

= 2.5.0 =
* Rogue Admin Watchdog: Detects and revokes administrator privileges created outside an active admin session, quarantines the account, blacklists the attacker IP, and sends urgent alerts.
* Strict `DISALLOW_FILE_MODS` Lock, MU-Plugins Malware Scanner, and Admin-Creation Alerts integrated into Site Health and User Quarantine actions.

= 2.4.0 =
* Agency Network Plan Tiers & Inline Editing: Added Basic, Professional, Enterprise, and Custom client tiers with tab filtering, inline editing without rotating API keys, unlimited 120-day live telemetry, and plan badges on executive reports.

= 2.3.0 =
* Scheduled Executive Reports via WP-Cron: Weekly or monthly HTML security summaries sent automatically by email for single sites or consolidated Agency Hubs.
* Scheduled Uploads Malware Scanner & 100% i18n Coverage across all 13 supported locales.

= 2.2.1 =
* Multi-Site Consolidated & Per-Client Executive Reports inside Agency Hub with 1-click report actions.

= 2.2.0 =
* Executive Cybersecurity Reports (PDF/HTML), Custom Firewall Rules Engine, and Real-Time GeoIP Threat Origin Visualization.

= 2.1.0 =
* HaveIBeenPwned k-Anonymity Breached Password Protection, Instant Banned-Username Lockout, and Global Session Kill-Switch (Panic Button).

= 2.0.0 =
* Security Architecture Hardening: SSRF-safe webhooks (`wp_safe_remote_post()`), REST rate-limiting (HTTP 429), JSON body Micro-WAF inspection, multi-pass URL decoding, and full `uninstall.php` cleanup.

= 1.50.2 =
* Agency Threat Telemetry 120-Day Retention, Date Range Filtering, Numbered Pagination, and Filtered CSV Exports.

= 1.50.1 =
* Comprehensive Security Audit Fixes, Agency Network CSV Stats Export, Live Threat Telemetry Stream, Hardened TOTP/Cloudflare GeoIP Verification, and Anti-CSRF WAF Safeguards.

= 1.50.0 =
* Agency Mode & Distributed Threat Intelligence Network (Dual Hub/Client Node roles, API key management, anti-lockout whitelist hierarchy, and authenticated REST feeds).

= 1.40.0 =
* Known Vulnerability Scanner (CVE) powered by WPVulnerability Intelligence with CVSS scores, background WP-Cron alerts, and WordPress Site Health checks.

= 1.30.0 =
* 1-Click Security Presets (Basic, Recommended, WooCommerce, Full Shield), Instant Notification Webhooks (Discord, Slack, Telegram, JSON), and 5 Official WordPress Site Health Checks.

= 1.24.0 =
* Threat Defense Center & Forensic Reports: Dedicated intelligence and monitoring panel with live threat KPI cards, visual attack vector distribution, Top 5 recurring hostile IPs with 1-click blacklist action, and custom Date Range Forensic CSV Report Generator (filter by date from/to, attack category, and severity).
* Automatic IP Blacklist on Critical Attacks: Automatically adds offending IPs to permanent blacklist upon intercepting SQL Injection, Path Traversal / LFI / RCE, or hostile scanning tools.
* WordPress Auto-Updates Manager: Centralized toggles in site protection to force automatic updates for WordPress core security releases, all installed plugins, and active themes.

= 1.23.2 =
* Internationalization: Adds complete native translation packages for 12 locales: Spanish (Chile, Mexico, Argentina, Colombia, Peru, Spain), English (US), Brazilian Portuguese, European Portuguese, French, Italian, Russian, and Simplified Chinese.

= 1.23.1 =
* Usability: Protected login URL is now disabled by default on initial activation to prevent unintended lockouts, allowing administrators to explicitly activate and customize their desired login route.

= 1.23.0 =
* Adds 2FA Emergency Backup Recovery Codes (8 single-use codes) in user profiles with cryptographic hashing.
* Adds Cloudflare Turnstile anti-bot integration with support for login, registration, and lost-password forms.
* Adds Malware Upload Shield (suspicious executable PHP file scanner in /wp-content/uploads/) in diagnostics panel.
* Adds interactive real-time search and category filtering in the Audit Log panel.

= 1.22.0 =
* Adds Two-Factor Authentication via Authenticator Apps (TOTP - RFC 6238) with Google/Microsoft Authenticator and QR code pairing in user profiles.
* Adds real-time Security Email Alerts with HTML formatting and anti-flood throttling for Brute Force lockouts, WAF attacks, and Core Integrity modifications.
* Adds Country Geolocation Filtering (GeoIP) with Allowlist/Blocklist modes and Reverse Proxy / Cloudflare header detection.
* Adds WordPress Dashboard Security Widget with score gauge, protection indicators, and 24h threat summary.
* Fully compliant with WordPress.org Plugin Check validation and standards.

= 1.21.0 =
* Adds Micro-WAF (Web Application Firewall) to detect and block SQL Injection, XSS, Path Traversal / LFI / RCE, and malicious scanner tools with forensic audit logging.
* Adds IP Whitelist and Permanent Blacklist management with support for IPv4, IPv6, and CIDR subnet notations.
* Adds WordPress Core File Integrity Checker comparing local core files against official WordPress.org cryptographic checksums with diagnostics dashboard integration.
* Integrates WAF, IP rules, and Core Integrity status into the security dashboard health score.

= 1.20.0 =
* Adds Two-Factor Authentication (2FA via Email OTP) with 6-digit cryptographic verification code and brute-force attempt limits.
* Adds Strong Password Policies enforcing 12+ characters, uppercase, lowercase, numbers, and symbols during user creation and password resets.
* Adds optional periodic password expiration reminders for privileged user accounts.
* Integrates 2FA and password policy health checks into the security dashboard status score.

= 1.19.0 =
* Adds official translation infrastructure with standard GNU gettext POT template (`languages/solutiontech-seguridad-de-acceso.pot`).
* Declares `Domain Path: /languages` in plugin headers for automatic native localization via WordPress Core.
* Fully compatible with Poedit, Loco Translate, WP-CLI, and WordPress.org GlotPress translation platform.

= 1.18.0 =
* Adds Invisible Honeypot Anti-Spam protection across login, lost password, user registration, and comment forms to eliminate automated spam bot submissions.
* Adds Pingback protection: removes X-Pingback headers from server responses and disables XML-RPC pingback methods to mitigate DDoS amplification vectors.
* Adds optional Time-Gate submission speed filter to discard instant automated bot form submissions.
* Integrates anti-spam and honeypot indicators into the security dashboard score and administration panel.

= 1.17.0 =
* Adds WordPress Core Hardening module: hides generator meta tags, RSS/Atom version info, and removes ?ver= query strings matching the WordPress core version from public assets.
* Removes legacy and unnecessary discovery tags from HTML head (RSD link, WLWManifest link, and oEmbed discovery links).
* Adds theme and plugin file editor disabling (`DISALLOW_FILE_EDIT` enforcement and capability filtering) to prevent arbitrary PHP execution in case of account compromises.
* Integrates Core Hardening items into the security dashboard health score and environment diagnostics panel.

= 1.16.0 =
* Adds daily scheduled WP-Cron task (`solutiontech_seguridad_acceso_daily_cleanup`) for automated asynchronous pruning of audit logs and 404 monitor entries.
* Adds secure CSV export functionality for Audit Log and 404 Monitor with UTF-8 BOM encoding for Excel compatibility and CSV formula injection protection.
* Implements runtime in-memory caching for settings retrieval to optimize database performance.

= 1.15.0 =
* Adds Google reCAPTCHA v3 invisible protection for login and lost-password forms with customizable confidence score threshold.
* Adds HTTP Security Headers module (X-Frame-Options, X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy, and HSTS).
* Adds Progressive Brute-Force Lockout feature with escalating penalty tiers for recurring attack IPs (1x base duration -> 4x -> 24 hours).
* Integrates new protection modules into the security status score and diagnostics dashboard.

= 1.14.4 =
* Resolves Plugin Check update_modification_detected warning by removing core and plugin auto-update management to comply fully with WordPress.org guidelines.

= 1.14.3 =
* Clearly distinguishes deleting a 404 history row from permanently resolving the missing URL.
* Renames the redirect action to Resolve permanently and uses a permanent 301 redirect by default.
* Removes the monitored 404 entry after its redirect is saved successfully.

= 1.14.2 =
* Resolves the findings from Plugin Check concerning readme metadata, input handling, nonce analysis, and prefixed uninstall variables.
* Uses WordPress' native automatic-update preferences instead of filtering the plugin updater at runtime.
* Adds regression checks for packaging and WordPress.org compatibility metadata.

= 1.14.1 =
* Fixes an interpolated translation string in the temporary lockout email.
* Adds regression coverage for static translatable strings and placeholder substitution.

= 1.14.0 =
* Adds WooCommerce catalog mode under Content.
* Hides purchasing, cart, checkout, and optional variation controls.
* Can apply catalog mode to administrators while preserving existing order links.

= 1.13.5 =
* Resolves internationalization findings reported by Plugin Check.
* Adds translator comments and ordered placeholders.

= 1.13.4 =
* Prevents inactivity enforcement from intercepting REST requests used by the block editor.
* Masks IP addresses in the audit-log table.

= 1.13.3 =
* Restricts redirect sources and destinations to the current domain.

= 1.13.2 =
* Improves redirect normalization for omitted schemes and subdirectory installations.

= 1.13.1 =
* Uses the full available width on desktop displays.

= 1.13.0 =
* Adds individual session management for other accessible users.

= 1.12.5 =
* Strengthens route, redirect, import, IPv6, and Multisite handling.

= 1.12.4 =
* Improves diagnostic-card layout and responsive presentation.

= 1.12.3 =
* Removes the promotional header from the administration panel.

= 1.12.2 =
* Makes dashboard controls link directly to their related settings.

= 1.12.1 =
* Improves the Copy URL button and renames technical hardening labels.

= 1.12.0 =
* Adds the 404 monitor and refreshes the administration design.

= 1.11.0 =
* Adds sessions, device alerts, single-session policy, and inactivity timeout.

= 1.10.0 =
* Adds the same-site redirect manager.

= 1.9.0 =
* Adds responsive sidebar navigation.

= 1.8.0 =
* Adds emergency recovery, JSON import/export, reset tools, and an IP allowlist.
