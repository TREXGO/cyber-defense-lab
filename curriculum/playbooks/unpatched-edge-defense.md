# Defense Playbook: Unpatched Edge Devices / KEV

## Start-to-end defense
1. Inventory internet-facing assets (VPN, firewall, mail, web).
2. Patch KEV-listed flaws first, within days; enable auto-update where safe.
3. Remove/replace end-of-life devices; disable unused services/ports.
4. MFA on VPN/admin; restrict admin panels to VPN/IP allowlist.
5. Monitor vendor advisories + CISA KEV daily (this repo syncs it).

## Defensive code
Check own KEV data locally:
```bash
python3 teach.py search fortinet
python3 sync_kev.py   # refresh catalog
```
## Verify
Asset list has owner+version+patch date for every edge device.
## Quiz
1. Why patch edge first? 2. KEV meaning? 3. EOL device risk?
