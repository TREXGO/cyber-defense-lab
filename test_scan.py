import datetime, json, pathlib, tempfile, unittest
import scan

GOOD = {"strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=()"}

class TestScan(unittest.TestCase):
    def test_good_headers_no_medium(self):
        f = scan.analyze_headers(GOOD, True)
        self.assertFalse([x for x in f if x["severity"] in ("high", "medium")])

    def test_missing_headers_flagged_with_playbook(self):
        f = scan.analyze_headers({}, True)
        titles = " ".join(x["title"] for x in f)
        self.assertIn("content-security-policy", titles)
        self.assertTrue(all(x["playbook"].startswith("curriculum/") for x in f))

    def test_cookie_flags(self):
        bad = scan.analyze_cookies(["session=abc; Path=/"], True)
        self.assertEqual(len(bad), 1); self.assertIn("HttpOnly", bad[0]["title"])
        good = scan.analyze_cookies(
            ["session=abc; Secure; HttpOnly; SameSite=Lax"], True)
        self.assertEqual(good, [])

    def test_version_hints_and_old(self):
        hints = scan.extract_version_hints(
            {"server": "Apache/2.4.49", "x-powered-by": "PHP/7.4.3"},
            '<script src="/js/jquery-1.12.4.min.js"></script>')
        prods = {h["product"] for h in hints}
        self.assertTrue({"Apache", "PHP", "jQuery"} <= prods)
        f = scan.analyze_versions(hints)
        self.assertTrue(any(x["severity"] == "high" for x in f))
        self.assertTrue(any(x["playbook"].endswith("apache-server-hardening.md") for x in f))

    def test_kev_match_fixture(self):
        kev = {"vulnerabilities": [
            {"cveID": "CVE-2021-41773", "vendorProject": "Apache",
             "product": "HTTP Server", "dateAdded": "2021-11-03"}]}
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "kev.json"; p.write_text(json.dumps(kev))
            f = scan.check_kev([{"product": "Apache", "version": "2.4.49"}], p)
            self.assertEqual(len(f), 1); self.assertIn("CVE-2021-41773", f[0]["detail"])
            self.assertEqual(scan.check_kev(
                [{"product": "nginx", "version": "1.25"}], p), [])

    def test_tls_expiry_and_weak(self):
        soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=5)
        f = scan.analyze_tls({"protocol": "TLSv1.1", "not_after": soon})
        self.assertTrue(any("Weak TLS" in x["title"] for x in f))
        self.assertTrue(any("expires in" in x["title"] for x in f))

    def test_scan_offline_fixture_and_permission_gate(self):
        pages = {
            "https://example.test/": {"status": 200, "url": "https://example.test/",
                "headers": {"server": "nginx/1.25.0"}, "set_cookies": [], "body": "hi"},
            "https://example.test/robots.txt": {"status": 200, "url": "", "headers": {},
                "set_cookies": [], "body": ""},
            "https://example.test/.well-known/security.txt": {"status": 404, "url": "",
                "headers": {}, "set_cookies": [], "body": ""},
        }
        result = scan.scan("example.test", delay=0,
                           fetcher=lambda u: pages[u],
                           tls_getter=lambda h, p=443: {
                               "protocol": "TLSv1.3",
                               "not_after": datetime.datetime.now(
                                   datetime.timezone.utc) + datetime.timedelta(days=90)},
                           kev_path="/nonexistent/kev.json")
        self.assertEqual(result["status"], 200)
        self.assertIn("security.txt", scan.render_report(result))
        self.assertEqual(scan.main(["example.test"]), 2)  # no permission flag

    def test_normalize_rejects_bad(self):
        with self.assertRaises(ValueError):
            scan.normalize_url("ftp://example.test")

if __name__ == "__main__":
    unittest.main()
