#!/usr/bin/env python3
"""Offline tests for sync_kev.py. No network access required.

Run:  python3 -m unittest test_sync_kev -v
"""

import csv
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import sync_kev

FIXTURE = Path(__file__).parent / "tests" / "fixtures" / "sample_kev.json"


class SyncKevTests(unittest.TestCase):
    def setUp(self):
        self.catalog = sync_kev.load_kev_file(FIXTURE)

    def test_fixture_loads(self):
        self.assertEqual(len(sync_kev.vulnerabilities(self.catalog)), 3)

    def test_stats(self):
        stats = sync_kev.compute_stats(self.catalog)
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["by_year"], {"2025": 2, "2026": 1})
        self.assertEqual(stats["ransomware_known"], 1)
        self.assertEqual(stats["top_vendors"][0], ("ExampleCorp", 2))

    def test_sync_writes_all_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stats = sync_kev.sync(self.catalog, root=root, source_note="test")
            self.assertEqual(stats["total"], 3)

            saved = json.loads((root / "data" / "kev.json").read_text())
            self.assertEqual(saved["count"], 3)

            with (root / "data" / "kev.csv").open(newline="") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[0]["cveID"], "CVE-2026-00001")
            self.assertEqual(rows[0]["cwes"], "CWE-287")

            self.assertTrue((root / "data" / "by-year" / "2025.md").exists())
            self.assertTrue((root / "data" / "by-year" / "2026.md").exists())
            index = (root / "data" / "by-year" / "README.md").read_text()
            self.assertIn("[2026](2026.md) | 1", index)

            readme = (root / "README.md").read_text()
            self.assertIn("**Total KEV entries:** 3", readme)
            self.assertIn(sync_kev.STATS_START, readme)

    def test_readme_stats_replaced_not_duplicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                "# Title\n\n" + sync_kev.STATS_START + "\nold\n" + sync_kev.STATS_END + "\n"
            )
            sync_kev.sync(self.catalog, root=root, source_note="test")
            sync_kev.sync(self.catalog, root=root, source_note="test")
            readme = (root / "README.md").read_text()
            self.assertEqual(readme.count(sync_kev.STATS_START), 1)
            self.assertNotIn("\nold\n", readme)

    def test_offline_main_uses_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = sync_kev.main(["--offline", "--root", tmp])
            self.assertEqual(code, 0)
            self.assertTrue((Path(tmp) / "data" / "kev.json").exists())

    def test_fetch_failure_without_fallback_keeps_data_and_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data").mkdir()
            sentinel = root / "data" / "kev.json"
            sentinel.write_text("previous good data")
            with mock.patch.object(
                sync_kev,
                "fetch_kev",
                side_effect=urllib.error.URLError("offline"),
            ):
                code = sync_kev.main(["--root", tmp])
            self.assertEqual(code, 1)
            self.assertEqual(sentinel.read_text(), "previous good data")

    def test_fetch_failure_with_fallback_uses_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                sync_kev,
                "fetch_kev",
                side_effect=urllib.error.URLError("offline"),
            ):
                code = sync_kev.main(["--root", tmp, "--allow-fallback"])
            self.assertEqual(code, 0)
            readme = (Path(tmp) / "README.md").read_text()
            self.assertIn("FALLBACK sample", readme)

    def test_bad_catalog_rejected(self):
        with self.assertRaises(ValueError):
            sync_kev.vulnerabilities({"nope": []})


if __name__ == "__main__":
    unittest.main()
