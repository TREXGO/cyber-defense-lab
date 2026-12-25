#!/usr/bin/env python3
"""Sync the CISA Known Exploited Vulnerabilities (KEV) catalog.

Defensive dataset automation only: downloads the public CISA KEV JSON,
saves it as JSON + CSV, and regenerates README statistics and by-year
markdown summaries. No scanning, no exploitation, no payloads.

Standard library only. Python 3.9+.

Usage:
    python3 sync_kev.py                 # fetch live catalog from CISA
    python3 sync_kev.py --offline       # use bundled sample fixture
    python3 sync_kev.py --input FILE    # use a local KEV JSON file
    python3 sync_kev.py --allow-fallback  # live, else sample if offline

Offline behaviour: if the live fetch fails, existing data/ files are
left untouched and the script exits non-zero, unless --allow-fallback
is given, in which case the small bundled sample is used and clearly
marked as sample data in the generated stats.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
BY_YEAR_DIR = DATA_DIR / "by-year"
README = ROOT / "README.md"
SAMPLE = ROOT / "tests" / "fixtures" / "sample_kev.json"

CSV_FIELDS = [
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "dateAdded",
    "shortDescription",
    "requiredAction",
    "dueDate",
    "knownRansomwareCampaignUse",
    "notes",
    "cwes",
]

STATS_START = "<!-- KEV-STATS:START -->"
STATS_END = "<!-- KEV-STATS:END -->"


def fetch_kev(url: str = KEV_URL, timeout: int = 30) -> dict:
    """Fetch and parse the KEV catalog JSON. Raises on network/parse error."""
    request = urllib.request.Request(
        url, headers={"User-Agent": "cyber-incidents-kev-sync/1.0"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read()
    return json.loads(raw.decode("utf-8"))


def load_kev_file(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def vulnerabilities(catalog: dict) -> list[dict]:
    vulns = catalog.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("KEV catalog has no 'vulnerabilities' list")
    return vulns


def year_of(vuln: dict) -> str:
    date_added = str(vuln.get("dateAdded", ""))
    year = date_added[:4]
    return year if year.isdigit() else "unknown"


def compute_stats(catalog: dict) -> dict:
    vulns = vulnerabilities(catalog)
    by_year = Counter(year_of(v) for v in vulns)
    ransomware = sum(
        1
        for v in vulns
        if str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known"
    )
    vendors = Counter(str(v.get("vendorProject", "Unknown")) for v in vulns)
    return {
        "total": len(vulns),
        "catalog_version": catalog.get("catalogVersion", "unknown"),
        "date_released": catalog.get("dateReleased", "unknown"),
        "by_year": dict(sorted(by_year.items())),
        "ransomware_known": ransomware,
        "top_vendors": vendors.most_common(10),
    }


def write_json(catalog: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def write_csv(catalog: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for vuln in vulnerabilities(catalog):
            row = dict(vuln)
            cwes = row.get("cwes") or []
            row["cwes"] = ";".join(str(c) for c in cwes) if isinstance(cwes, list) else str(cwes)
            writer.writerow({field: row.get(field, "") for field in CSV_FIELDS})


def _md_escape(text: object) -> str:
    return str(text or "").replace("|", "\\|").replace("\n", " ").strip()


def write_by_year(catalog: dict, out_dir: Path) -> list[Path]:
    """Write data/by-year/<year>.md per dateAdded year plus an index."""
    out_dir.mkdir(parents=True, exist_ok=True)
    grouped: dict[str, list[dict]] = {}
    for vuln in vulnerabilities(catalog):
        grouped.setdefault(year_of(vuln), []).append(vuln)

    written: list[Path] = []
    for year in sorted(grouped):
        rows = sorted(grouped[year], key=lambda v: str(v.get("dateAdded", "")))
        lines = [
            f"# KEV entries added in {year}",
            "",
            f"{len(rows)} vulnerabilities added to the CISA KEV catalog in {year}.",
            "Source: CISA Known Exploited Vulnerabilities catalog.",
            "",
            "| Date added | CVE | Vendor / product | Vulnerability | Ransomware use | Due date |",
            "|---|---|---|---|---|---|",
        ]
        for v in rows:
            lines.append(
                "| {date} | {cve} | {vendor} / {product} | {name} | {ransom} | {due} |".format(
                    date=_md_escape(v.get("dateAdded")),
                    cve=_md_escape(v.get("cveID")),
                    vendor=_md_escape(v.get("vendorProject")),
                    product=_md_escape(v.get("product")),
                    name=_md_escape(v.get("vulnerabilityName")),
                    ransom=_md_escape(v.get("knownRansomwareCampaignUse")),
                    due=_md_escape(v.get("dueDate")),
                )
            )
        lines.append("")
        path = out_dir / f"{year}.md"
        path.write_text("\n".join(lines), encoding="utf-8")
        written.append(path)

    index_lines = [
        "# KEV entries by year added",
        "",
        "| Year added | Entries |",
        "|---|---|",
    ]
    for year in sorted(grouped):
        index_lines.append(f"| [{year}]({year}.md) | {len(grouped[year])} |")
    index_lines.append("")
    index = out_dir / "README.md"
    index.write_text("\n".join(index_lines), encoding="utf-8")
    written.append(index)
    return written


def stats_markdown(stats: dict, source_note: str) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        STATS_START,
        "",
        f"- **Total KEV entries:** {stats['total']}",
        f"- **Catalog version:** {stats['catalog_version']}",
        f"- **Catalog date released:** {stats['date_released']}",
        f"- **Known ransomware campaign use:** {stats['ransomware_known']}",
        f"- **Last synced:** {now} ({source_note})",
        "",
        "**Entries by year added:** "
        + ", ".join(f"{year}: {count}" for year, count in stats["by_year"].items()),
        "",
        "**Top vendors by entries:** "
        + ", ".join(f"{vendor} ({count})" for vendor, count in stats["top_vendors"]),
        "",
        STATS_END,
    ]
    return "\n".join(lines)


def update_readme_stats(readme: Path, stats: dict, source_note: str) -> None:
    block = stats_markdown(stats, source_note)
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        if STATS_START in text and STATS_END in text:
            before = text.split(STATS_START)[0]
            after = text.split(STATS_END, 1)[1]
            readme.write_text(before + block + after, encoding="utf-8")
            return
        readme.write_text(text.rstrip() + "\n\n" + block + "\n", encoding="utf-8")
    else:
        readme.write_text("# Cyber Incidents\n\n" + block + "\n", encoding="utf-8")


def sync(catalog: dict, root: Path = ROOT, source_note: str = "live CISA fetch") -> dict:
    """Write all derived files for a parsed catalog. Returns stats."""
    data_dir = root / "data"
    write_json(catalog, data_dir / "kev.json")
    write_csv(catalog, data_dir / "kev.csv")
    write_by_year(catalog, data_dir / "by-year")
    stats = compute_stats(catalog)
    update_readme_stats(root / "README.md", stats, source_note)
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=KEV_URL, help="KEV catalog URL")
    parser.add_argument("--input", type=Path, help="local KEV JSON file instead of fetching")
    parser.add_argument("--offline", action="store_true", help="use bundled sample fixture")
    parser.add_argument(
        "--allow-fallback",
        action="store_true",
        help="if live fetch fails, fall back to the bundled sample (marked as sample)",
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="output root directory")
    args = parser.parse_args(argv)

    if args.offline:
        catalog = load_kev_file(SAMPLE)
        source_note = "offline sample fixture, NOT live data"
    elif args.input:
        catalog = load_kev_file(args.input)
        source_note = f"local file {args.input.name}"
    else:
        try:
            catalog = fetch_kev(args.url)
            source_note = "live CISA fetch"
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            print(f"KEV fetch failed: {exc}", file=sys.stderr)
            if not args.allow_fallback:
                print(
                    "Existing data/ files left untouched. "
                    "Re-run with --allow-fallback to use the sample fixture.",
                    file=sys.stderr,
                )
                return 1
            print("Falling back to bundled sample fixture.", file=sys.stderr)
            catalog = load_kev_file(SAMPLE)
            source_note = "FALLBACK sample fixture, NOT live data"

    try:
        stats = sync(catalog, root=args.root, source_note=source_note)
    except (ValueError, OSError) as exc:
        print(f"Sync failed: {exc}", file=sys.stderr)
        return 1

    print(
        f"Synced {stats['total']} KEV entries "
        f"(catalog {stats['catalog_version']}, released {stats['date_released']}) "
        f"[{source_note}]"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
