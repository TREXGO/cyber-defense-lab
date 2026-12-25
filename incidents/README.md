# Curated major cyber incidents — index and template

One file per month: `incidents/YYYY-MM.md`, covering the structure
2011–now, filled in phased month by month. Each file lists **major,
verified** incidents only, with public sources. A month marked
*in progress* is incomplete; absence means "not yet curated", not
"nothing happened". Claims not confirmed by the victim or an official
source are marked **Unverified**.

Defensive learning only: no exploitation instructions or payloads.

## 2026

| Month | File | Status |
|---|---|---|
| January | [2026-01.md](2026-01.md) | In progress — top incidents only |
| February | [2026-02.md](2026-02.md) | In progress — top incidents only |
| March | [2026-03.md](2026-03.md) | In progress — top incidents only |
| April | [2026-04.md](2026-04.md) | In progress — top incidents only |
| May | [2026-05.md](2026-05.md) | In progress — top incidents only |
| June | [2026-06.md](2026-06.md) | In progress — top incidents only |
| July | [2026-07.md](2026-07.md) | In progress — top incidents only |
| August | [2026-08.md](2026-08.md) | In progress — top incidents only |
| September | [2026-09.md](2026-09.md) | In progress — top incidents only |
| October | [2026-10.md](2026-10.md) | Curated — 13 major incidents |
| November | [2026-11.md](2026-11.md) | In progress — top incidents only |
| December | [2026-12.md](2026-12.md) | In progress — month not over at last update |

## Earlier years (2011–2025)

Planned, phased backfill year by year (2025 → 2011), major verified
incidents only. Files will follow the same `YYYY-MM.md` naming, e.g.
`2025-01.md`. No files yet — do not treat missing years as "no
incidents".

## Entry template

Copy this into a new `YYYY-MM.md` file:

```markdown
# Major cyber incidents — Month YYYY

Status: In progress / Curated. Defensive learning list only. No
exploitation instructions or payloads. Compiled YYYY-MM-DD from the
public sources below. Items marked **Unverified** are claims not
confirmed by the victim/official source. Always verify with the
original advisory before acting.

| When | What | How (vector / root weakness) | Attack type / technique | Tools reportedly used | Simple example (beginner) | Why it succeeded — defensive lesson | Impact |
|---|---|---|---|---|---|---|---|
| DD Mon | Incident name | Root weakness in plain words | e.g. ransomware, phishing, RCE — or 'Not publicly confirmed' | Name only if publicly reported, else 'Not publicly reported' | Analogy/story in plain language | What defenders should do differently | Scale: records / money / downtime |

## Pattern this month

1. Recurring weakness — examples.

## Sources

- Publisher, title — https://example.com/source
```

Rules for entries:

- **When** = date the incident happened/was disclosed; say which.
- **How** = root weakness in plain words (stolen credential, unpatched
  edge device, supply-chain, …), never step-by-step exploitation.
- **Attack type / technique** = classification only if sourced
  (SQL injection, XSS, RCE, credential stuffing, supply-chain,
  ransomware, phishing, …), else `Not publicly confirmed`.
- **Tools reportedly used** = name only if publicly reported, else
  `Not publicly reported`. No usage instructions, ever.
- **Simple example** = beginner analogy/story of how it got hacked.
- **Why** = the defensive lesson a beginner builder can act on.
- Every row needs at least one public source in the Sources list.
- Mark unconfirmed numbers/attributions **Unverified**.
