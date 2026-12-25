# Defense Playbook: Phishing / Vishing

## Start-to-end defense
1. MFA/passkeys (phishing-resistant where possible).
2. Verify sender/domain; hover links; never login via emailed link — go to official site/app directly.
3. DMARC/SPF/DKIM for own domain; email filtering.
4. Callback verification for payment/password requests using known number.
5. Report button/process; no-blame culture, fast reporting.

## Defensive config
DMARC record concept for own domain (start p=none, monitor, then quarantine/reject):
```
_dmarc.example.com TXT "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
```
## Verify
Send test mail to own domain, check authentication results pass.
## Quiz
1. Why passkeys resist phishing? 2. Callback rule for payment change? 3. SPF/DKIM/DMARC roles?
