# Cyber Defense Lab

![Cyber Defense Lab](assets/banner.svg)

![How it works](assets/flow.svg)

A defensive, source-linked dataset of major cyber incidents and known
exploited vulnerabilities — built for learning why attacks succeed and
how to prevent them. By [TREXGO](https://github.com/TREXGO).

**Defensive use only.** This repository contains incident summaries,
root-cause lessons, and public vulnerability metadata. It contains no
exploitation instructions or payloads. Its scanner (`scan.py`) is
passive-only and permission-gated, for checking your own site.

## What's inside

| Path | What it is |
|---|---|
| `incidents/YYYY-MM.md` | Curated major incidents per month: when, what, how, attack type, tools reportedly used (name only), simple beginner example, why it succeeded, impact, sources |
| `incidents/README.md` | Incident index (2011–now structure) and entry template |
| `data/kev.json` | CISA Known Exploited Vulnerabilities (KEV) catalog, synced daily |
| `data/kev.csv` | Same catalog as CSV for spreadsheets/analysis |
| `data/by-year/` | KEV entries grouped by year added, as markdown |
| `curriculum/` | Step-by-step defensive curriculum (8 modules) + per-tool/attack-type defense playbooks with defensive code examples |
| `scan.py` | Defensive passive website scanner for your own site (headers, cookies, TLS, version hints vs KEV) |
| `sync_kev.py` | Stdlib-only Python script that syncs KEV and regenerates stats |
| `.github/workflows/sync-kev.yml` | Daily GitHub Actions sync (commits only when data changes) |

## KEV statistics

<!-- KEV-STATS:START -->

- **Total KEV entries:** 1883
- **Catalog version:** 2026.12.31
- **Catalog date released:** 2026-12-31T16:00:17.7836Z
- **Known ransomware campaign use:** 366
- **Last synced:** 2027-01-02 13:51 UTC (live CISA fetch)

**Entries by year added:** 2021: 311, 2022: 555, 2023: 187, 2024: 186, 2025: 245, 2026: 399

**Top vendors by entries:** Microsoft (396), Cisco (106), Apple (99), Adobe (84), Google (78), Oracle (46), Apache (45), Ivanti (38), Fortinet (34), Linux (33)

<!-- KEV-STATS:END -->

## Sources

- **CISA KEV catalog** — <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
  (JSON feed synced by `sync_kev.py`). KEV lists vulnerabilities with
  evidence of exploitation in the wild; it is the highest-value subset
  of the ~300,000+ CVEs in the full CVE database.
- **Curated incidents** — each monthly file links its public sources
  (vendor advisories, regulator notices, reputable reporting). Claims
  not confirmed by the victim or an official source are marked
  **Unverified**. Always verify with the original advisory before acting.

## Coverage and honesty notes

- Curated incidents aim for **major, verified** events, phased in
  month by month and year by year (2011–now structure). A month marked
  *in progress* is incomplete — absence of an incident means "not yet
  curated", not "nothing happened".
- The full CVE database is far too large to curate by hand; that is why
  the exploited subset (KEV) is synced automatically instead.

## Usage

```bash
python3 sync_kev.py              # fetch live KEV catalog from CISA
python3 sync_kev.py --offline    # use the bundled sample fixture (tests/demo)
python3 -m unittest test_sync_kev -v   # offline tests, no network needed
```

If the live fetch fails, existing `data/` files are left untouched and
the script exits non-zero (`--allow-fallback` uses the sample fixture
instead, clearly marked as sample data).

## Defensive lessons this dataset keeps teaching

1. Stolen credentials/tokens beat strong perimeters — MFA everywhere,
   rotate secrets after any incident.
2. Unpatched / end-of-life edge devices are tier-0 risk — patch edge
   first, inventory internet-facing assets.
3. Supply-chain and vendor trust must be verified — pin versions,
   check provenance, least-privilege vendor access.
4. Secrets stored by platforms (env vars, CI tokens) are a target —
   per-app capped keys, short-lived tokens.
5. Slow detection turns a breach into a catastrophe — log and alert on
   valid-credential abuse.

## Licence

MIT — see [LICENSE](LICENSE). KEV data is published by CISA; incident
summaries link to their original sources.

## Learn with your AI

Connect this repo to your AI agent and it becomes a defensive teacher:
simple explanations, quiz questions, defensive checklists. It will not
give exploitation instructions.

- **Claude Code / Antigravity / any agent:** clone repo, open folder,
  agent reads `AGENTS.md` / `CLAUDE.md`. Ask: "Teach me the Binance
  incident simply, then quiz me."
- **Cursor:** rules in `.cursor/rules/cyber-teacher.mdc` load automatically.
- **ChatGPT / other chat AI:** upload/paste `AGENTS.md` + a monthly
  `incidents/YYYY-MM.md` file, then ask it to teach + quiz you.
- **No AI needed (CLI):**
  ```bash
  python3 teach.py list
  python3 teach.py search ransomware
  python3 teach.py explain binance
  python3 teach.py quiz
  python3 teach.py daily
  python3 teach.py curriculum
  python3 teach.py next --done 1,2
  python3 teach.py scan https://your-own-site.example --i-own-or-have-permission
  ```
- **MCP (Claude Desktop / Cursor / compatible clients):** add server:
  ```json
  {"mcpServers":{"cyber-incidents":{"command":"python3","args":["/absolute/path/to/cyber-incidents/mcp_server.py"]}}}
  ```
  Tools: `search_incident`, `explain_incident`, `quiz`, `daily_lesson`.

## Scan your own website (defensive)

```bash
python3 scan.py https://your-own-site.example --i-own-or-have-permission
python3 scan.py https://your-own-site.example --i-own-or-have-permission --json
# or: python3 teach.py scan https://your-own-site.example --i-own-or-have-permission
```

Passive only, rate-limited, single site: fetches homepage +
`/robots.txt` + `/.well-known/security.txt`. Checks security headers,
cookie flags, TLS expiry/protocol, exposed version hints
(server/PHP/JS libraries), and matches exposed products against local
KEV data (`data/kev.json`, product-level match only — verify your exact
version against the vendor advisory). Report lists fix steps linked to
curriculum playbooks. No payloads, no brute force, no crawling.
Only scan sites you own or have explicit permission to test.
