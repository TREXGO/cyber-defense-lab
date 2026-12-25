# Defense Playbook: Hydra / Brute-Force & Credential Stuffing

Attack concept: automated guessing of passwords against login services. Tool named for defense awareness only.

## Start-to-end defense
1. Strong unique passwords/passphrases + password manager; block common/breached passwords.
2. MFA/passkeys on every account, especially email/VPN/admin.
3. Rate limiting + progressive delay + account lockout after few failures.
4. CAPTCHA/bot challenge after failures (not on every login).
5. SSH: key-only login, disable password auth and root login.
6. fail2ban-style banning: temporarily block IPs with many failures.
7. Monitoring: alert on login-failure spikes, success after many failures, new country/device.

## Defensive code/config examples
Rate-limit middleware (Flask-style pseudocode, adapt to your framework):
```python
from collections import defaultdict
import time
attempts=defaultdict(list)
def login_allowed(ip, limit=5, window=300):
    now=time.time()
    attempts[ip]=[t for t in attempts[ip] if now-t<window]
    if len(attempts[ip])>=limit: return False  # return HTTP 429 + Retry-After
    attempts[ip].append(now); return True
```
SSH hardening (`/etc/ssh/sshd_config`, own server only, test key login first):
```
PasswordAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
MaxAuthTries 3
```
fail2ban jail concept (`/etc/fail2ban/jail.local`):
```ini
[sshd]
enabled=true
maxretry=5
findtime=10m
bantime=1h
```
## Verify (own system)
- Wrong-password test on your own account triggers delay/lockout/alert.
- Password SSH login refused; key login works.
## Quiz
1. Why does MFA defeat correct-password guessing? 2. Rate limit vs lockout: risk of each? 3. What log pattern shows brute force?
