# Defense Playbook: Apache HTTP Server Hardening

Concept: Apache is the web-server software that serves your website. Default
settings often reveal its version, list folders, and allow old protocols —
all of which help an attacker pick a known exploit. Hardening = turning
those defaults off, step by step, on a server **you own or administer**.

> Golden rule: back up config first, change one thing at a time, test with
> `apachectl configtest`, then reload. Never edit a production server you
> do not own.

## Step 0 — Update first (most important)
Old Apache versions have known, exploited flaws (check `data/kev.json` /
CISA KEV for Apache entries).
```bash
# Debian/Ubuntu
sudo apt update && sudo apt install --only-upgrade apache2
apache2 -v          # note the version you now run
# RHEL/Fedora
sudo dnf update httpd
httpd -v
```
Enable automatic security updates for the OS, and set a monthly review date.

## Step 1 — Hide version banners
Attackers fingerprint `Server: Apache/2.4.x` to choose exploits. In
`apache2.conf` / `httpd.conf` (or a `conf-available/security.conf`):
```apache
ServerTokens Prod
ServerSignature Off
TraceEnable Off
```
- `ServerTokens Prod` — header becomes just `Server: Apache` (no version/OS).
- `ServerSignature Off` — no version footer on error pages.
- `TraceEnable Off` — disables HTTP TRACE (used in cross-site tracing).

Also hide PHP if present: `expose_php = Off` in `php.ini`.

## Step 2 — Turn off directory listing & restrict folders
```apache
<Directory /var/www/html>
    Options -Indexes -Includes -ExecCGI
    AllowOverride None
    Require all granted
</Directory>
# Block hidden files (.git, .env, .htaccess) from the web
<FilesMatch "^\.">
    Require all denied
</FilesMatch>
```
`-Indexes` stops visitors browsing a folder listing when no index page exists.

## Step 3 — Security headers
Needs `mod_headers` (`sudo a2enmod headers` on Debian/Ubuntu):
```apache
<IfModule mod_headers.c>
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"
    # Start CSP report-only, then tighten to enforce (see xss-defense.md)
    Header always set Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
    Header unset X-Powered-By
</IfModule>
```

## Step 4 — TLS (HTTPS) done right
Use a valid certificate (e.g. Let's Encrypt / certbot auto-renewal), redirect
HTTP → HTTPS, and disable old protocols:
```apache
<VirtualHost *:443>
    ServerName example.com
    SSLEngine on
    SSLCertificateFile      /etc/letsencrypt/live/example.com/fullchain.pem
    SSLCertificateKeyFile   /etc/letsencrypt/live/example.com/privkey.pem
    SSLProtocol             -all +TLSv1.2 +TLSv1.3
    SSLHonorCipherOrder     on
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
</VirtualHost>
<VirtualHost *:80>
    ServerName example.com
    Redirect permanent / https://example.com/
</VirtualHost>
```
Verify auto-renewal works (`certbot renew --dry-run`) and set an expiry alert.

## Step 5 — Least privilege & modules
- Run Apache as its unprivileged user (`www-data` / `apache`); web files
  owned by root/deploy user, **not writable** by the web user except upload
  folders that truly need it.
- Disable modules you don't use: `sudo a2dismod autoindex cgi` (adjust to
  your site; test after each change).
- Keep config/secrets outside the web root; never serve `.env` or backups.

## Step 6 — ModSecurity basics (web application firewall)
ModSecurity inspects requests and blocks common attack patterns before they
reach your app. It is a safety net, not a substitute for fixing code
(see sql-injection-defense.md, xss-defense.md).
```bash
# Debian/Ubuntu
sudo apt install libapache2-mod-security2 modsecurity-crs
sudo a2enmod security2
```
Start in detection-only mode, watch logs for false positives, then enforce:
```apache
# /etc/modsecurity/modsecurity.conf
SecRuleEngine DetectionOnly   # later: On, after tuning
SecAuditEngine RelevantOnly
SecAuditLog /var/log/apache2/modsec_audit.log
```
Use the OWASP Core Rule Set (CRS) that ships with the package; keep it updated.

## Step 7 — Rate limiting & brute-force defence
Slow down password guessing and floods (see hydra-brute-force-defense.md):
- App level: login rate limit + lockout + MFA (best place).
- Server level options: `mod_evasive` or `mod_qos` to cap requests per IP,
  plus fail2ban watching Apache auth/error logs to ban repeat offenders.
```ini
# /etc/fail2ban/jail.local  (example — tune to your logs)
[apache-auth]
enabled  = true
port     = http,https
filter   = apache-auth
logpath  = /var/log/apache2/error.log
maxretry = 5
bantime  = 3600
```

## Step 8 — Logging, verify, re-scan
```apache
LogLevel warn ssl:warn
ErrorLog ${APACHE_LOG_DIR}/error.log
CustomLog ${APACHE_LOG_DIR}/access.log combined
```
1. `sudo apachectl configtest` → must say `Syntax OK`.
2. Reload: `sudo systemctl reload apache2` (or `httpd`).
3. Check headers on your own site: `curl -I https://example.com`
   (no version in `Server:`, headers from Step 3 present).
4. Re-run this repo's scanner on your own site and compare:
   `python3 scan.py https://example.com --i-own-or-have-permission`
5. Watch error/ModSecurity logs for a week; fix false positives, then set
   `SecRuleEngine On`.

## Checklist
- [ ] Apache + OS updated; auto security updates on; version noted
- [ ] ServerTokens Prod, ServerSignature Off, TraceEnable Off
- [ ] Directory listing off (`-Indexes`); hidden files blocked
- [ ] Security headers set; X-Powered-By removed
- [ ] HTTPS everywhere, TLS 1.2+ only, HSTS, cert auto-renew tested
- [ ] Unused modules disabled; web user cannot write code folders
- [ ] ModSecurity + CRS installed (DetectionOnly → On after tuning)
- [ ] Rate limiting / fail2ban on login paths; MFA in the app
- [ ] Logs reviewed weekly; monthly hardening review date set

## Quiz
1. Why hide the Apache version if hiding alone doesn't fix a flaw?
2. What does `-Indexes` prevent, and what should visitors see instead?
3. Why start ModSecurity in DetectionOnly mode before enforcing?
4. Which single step matters most if Apache is two years out of date?

(Teacher: answers — 1: slows fingerprinting/exploit selection, defence in
depth; patching is the real fix. 2: folder browsing/file discovery; a proper
index page or 403. 3: avoid blocking real users via false positives while
tuning. 4: update Apache/OS first.)
