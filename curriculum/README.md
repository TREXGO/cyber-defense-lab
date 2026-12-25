# Curriculum — Defensive Skills Step by Step

Learn in order. Each module: objectives → incident examples from dataset →
step-by-step lesson → hands-on lab on your own/local system only →
checklist → quiz. Teacher AI: track progress, one module at a time,
daily lesson = next unfinished module (then incident of the day).

| # | Module | File |
|---|---|---|
| 1 | Credentials & MFA | 01-credentials-mfa.md |
| 2 | Patching & KEV | 02-patching-kev.md |
| 3 | Supply Chain | 03-supply-chain.md |
| 4 | Web Basics: SQLi/XSS Defense | 04-web-basics.md |
| 5 | Cloud Secrets | 05-cloud-secrets.md |
| 6 | Ransomware & Backup | 06-ransomware-backup.md |
| 7 | Detection & Logs | 07-detection-logs.md |
| 8 | Incident Response | 08-incident-response.md |

Progress file format (learner keeps locally, e.g. `progress.md`):
`- [x] 01 Credentials & MFA — 2026-12-24 — quiz 3/3 — action: MFA on email`

CLI: `python3 teach.py curriculum` lists modules,
`python3 teach.py next --done 1,2` shows next module,
`python3 teach.py daily` follows curriculum order first.

Defense playbooks per tool/attack type: [playbooks/](playbooks/README.md) — Hydra/brute-force, SQLi, XSS, ransomware, supply-chain, phishing, cloud secrets, unpatched edge. Defensive code examples included.
