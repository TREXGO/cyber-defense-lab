#!/usr/bin/env python3
"""Defensive website scanner. Stdlib only. Passive checks only.

For sites you own or have explicit permission to test. Fetches only the
homepage, /robots.txt and /.well-known/security.txt, rate-limited.
No payloads, no brute force, no crawling, no exploitation.
"""
import argparse, datetime, json, pathlib, re, socket, ssl, sys, time
import urllib.request, urllib.error
from urllib.parse import urlparse

ROOT = pathlib.Path(__file__).resolve().parent
UA = "cyber-incidents-defensive-scanner/1.0 (own-site check; passive)"
PLAYBOOKS = {
    "headers": "curriculum/playbooks/xss-defense.md",
    "cookies": "curriculum/playbooks/xss-defense.md",
    "tls": "curriculum/playbooks/cloud-secrets-defense.md",
    "version": "curriculum/playbooks/unpatched-edge-defense.md",
    "kev": "curriculum/02-patching-kev.md",
    "securitytxt": "curriculum/08-incident-response.md",
    "apache": "curriculum/playbooks/apache-server-hardening.md",
}

def finding(sev, title, detail, fix, kind):
    return {"severity": sev, "title": title, "detail": detail,
            "fix": fix, "playbook": PLAYBOOKS.get(kind, "curriculum/README.md")}

def normalize_url(url):
    if "://" not in url:
        url = "https://" + url
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.netloc:
        raise ValueError("URL must be http(s)://host")
    return f"{p.scheme}://{p.netloc}/", p

def analyze_headers(headers, is_https=True):
    """headers: dict with lowercase keys -> value (str)."""
    out = []
    def miss(name, sev, why, fix):
        if name not in headers:
            out.append(finding(sev, f"Missing {name} header", why, fix, "headers"))
    if is_https:
        miss("strict-transport-security", "medium",
             "Browsers may fall back to plain HTTP, enabling downgrade/MITM.",
             "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains")
    miss("content-security-policy", "medium",
         "No CSP: injected scripts (XSS) run with fewer limits.",
         "Add a Content-Security-Policy, start report-only, tighten to 'self'.")
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        out.append(finding("low", "X-Content-Type-Options not 'nosniff'",
            "Browsers may MIME-sniff uploads into executable content.",
            "Add: X-Content-Type-Options: nosniff", "headers"))
    csp = headers.get("content-security-policy", "")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        out.append(finding("medium", "No clickjacking protection",
            "Page can be framed by other sites (clickjacking).",
            "Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'.", "headers"))
    miss("referrer-policy", "low", "Full URLs may leak to third parties.",
         "Add: Referrer-Policy: strict-origin-when-cross-origin")
    miss("permissions-policy", "low", "Browser features (camera/mic/geo) not restricted.",
         "Add a Permissions-Policy disabling unused features.")
    if "x-powered-by" in headers:
        out.append(finding("low", "X-Powered-By exposes technology",
            f"Value: {headers['x-powered-by']}",
            "Remove X-Powered-By / set expose_php=Off.", "version"))
    return out

def analyze_cookies(set_cookies, is_https=True):
    out = []
    for raw in set_cookies or []:
        name = raw.split("=", 1)[0].strip()
        low = raw.lower()
        missing = []
        if is_https and "secure" not in low: missing.append("Secure")
        if "httponly" not in low: missing.append("HttpOnly")
        if "samesite" not in low: missing.append("SameSite")
        if missing:
            out.append(finding("medium", f"Cookie '{name}' missing {', '.join(missing)}",
                "Weak cookie flags help session theft / CSRF.",
                "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.",
                "cookies"))
    return out

VERSION_PATTERNS = [
    ("Apache", re.compile(r"Apache/([\d.]+)", re.I)),
    ("nginx", re.compile(r"nginx/([\d.]+)", re.I)),
    ("Microsoft IIS", re.compile(r"Microsoft-IIS/([\d.]+)", re.I)),
    ("PHP", re.compile(r"PHP/([\d.]+)", re.I)),
    ("WordPress", re.compile(r"WordPress\s+([\d.]+)", re.I)),
    ("jQuery", re.compile(r"jquery[-/]([\d.]+)", re.I)),
    ("OpenSSL", re.compile(r"OpenSSL/([\d.]+[a-z]?)", re.I)),
]
OLD_HINTS = [  # (product, max old major tuple, note) hint only, verify with vendor
    ("PHP", (8, 1), "PHP below 8.1 is end-of-life; upgrade to a supported release."),
    ("jQuery", (3, 5), "jQuery below 3.5 has known XSS issues; upgrade."),
    ("WordPress", (6, 0), "Old WordPress core; update core, themes and plugins."),
]

def _vtuple(v):
    try: return tuple(int(x) for x in v.split(".")[:2])
    except ValueError: return (0,)

def extract_version_hints(headers, body=""):
    text = " ".join(headers.values()) + " " + (body or "")[:200_000]
    hints, seen = [], set()
    for product, pat in VERSION_PATTERNS:
        for m in pat.finditer(text):
            key = (product, m.group(1))
            if key not in seen:
                seen.add(key); hints.append({"product": product, "version": m.group(1)})
    if "/wp-content/" in text and not any(h["product"] == "WordPress" for h in hints):
        hints.append({"product": "WordPress", "version": "unknown (wp-content found)"})
    return hints

def analyze_versions(hints):
    out = []
    for h in hints:
        if h["version"].startswith("unknown"):
            out.append(finding("info", f"{h['product']} detected (version unknown)",
                "Keep core/plugins/themes updated; hide version where possible.",
                "Enable auto-updates; remove unused plugins/themes.", "version"))
            continue
        kind = "apache" if h["product"] == "Apache" else "version"
        fix = ("Update Apache; set ServerTokens Prod + ServerSignature Off "
               "(see Apache hardening playbook).") if kind == "apache" else \
              "Update to latest supported version; hide version banners."
        out.append(finding("info", f"Version exposed: {h['product']} {h['version']}",
            "Attackers fingerprint versions to pick known exploits.", fix, kind))
        for product, threshold, note in OLD_HINTS:
            if h["product"] == product and _vtuple(h["version"]) < threshold:
                out.append(finding("high", f"Possibly outdated {product} {h['version']}",
                    note + " (hint only — verify against vendor lifecycle)",
                    "Upgrade now, then re-scan.", "version"))
    return out

def check_kev(hints, kev_path=None):
    """Match exposed products against local CISA KEV data. Product-level
    match only: does NOT prove this version is vulnerable."""
    path = pathlib.Path(kev_path) if kev_path else ROOT / "data" / "kev.json"
    if not hints or not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    vulns = data.get("vulnerabilities", [])
    out = []
    for h in hints:
        prod = h["product"].lower()
        matches = [v for v in vulns
                   if prod in (v.get("product", "") + " " + v.get("vendorProject", "")).lower()]
        if matches:
            recent = sorted(matches, key=lambda v: v.get("dateAdded", ""), reverse=True)[:3]
            cves = ", ".join(v.get("cveID", "?") for v in recent)
            out.append(finding("high",
                f"{h['product']} has {len(matches)} KEV entries (exploited in wild)",
                f"Recent: {cves}. Product-level match only — check if your "
                f"version ({h['version']}) is affected via vendor advisory.",
                "Update to vendor-fixed version; prioritise KEV-listed flaws.",
                "kev"))
    return out

def analyze_tls(tls):
    """tls: {'protocol': str, 'not_after': datetime|None} or None."""
    if not tls:
        return [finding("info", "TLS not checked / not HTTPS",
                "Use HTTPS everywhere with a valid certificate.",
                "Enable HTTPS + HSTS; redirect HTTP to HTTPS.", "tls")]
    out = []
    proto = tls.get("protocol") or ""
    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(finding("high", f"Weak TLS protocol {proto}",
            "Old TLS versions have known weaknesses.",
            "Disable TLS < 1.2; prefer TLS 1.3.", "tls"))
    exp = tls.get("not_after")
    if exp:
        days = (exp - datetime.datetime.now(datetime.timezone.utc)).days
        if days < 0:
            out.append(finding("critical", "TLS certificate expired",
                f"Expired {-days} days ago.", "Renew certificate now; automate renewal.", "tls"))
        elif days < 30:
            out.append(finding("high", f"TLS certificate expires in {days} days",
                "Expiry causes outages and browser warnings.",
                "Renew now; set auto-renewal + expiry alert.", "tls"))
        else:
            out.append(finding("info", f"TLS OK ({proto or 'unknown'}), cert {days} days left",
                "Certificate valid.", "Keep auto-renewal on.", "tls"))
    return out

def fetch(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(300_000).decode("utf-8", "ignore")
            return {"status": r.status, "url": r.geturl(),
                    "headers": {k.lower(): v for k, v in r.headers.items()},
                    "set_cookies": r.headers.get_all("Set-Cookie") or [],
                    "body": body}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "url": url,
                "headers": {k.lower(): v for k, v in (e.headers or {}).items()},
                "set_cookies": (e.headers.get_all("Set-Cookie") if e.headers else []) or [],
                "body": ""}

def get_tls(host, port=443, timeout=10):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            cert = ss.getpeercert()
            exp = None
            if cert.get("notAfter"):
                exp = datetime.datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=datetime.timezone.utc)
            return {"protocol": ss.version(), "not_after": exp}

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

def scan(url, delay=1.0, fetcher=fetch, tls_getter=get_tls, kev_path=None):
    base, p = normalize_url(url)
    is_https = p.scheme == "https"
    home = fetcher(base)
    findings = []
    findings += analyze_headers(home["headers"], is_https)
    findings += analyze_cookies(home.get("set_cookies"), is_https)
    hints = extract_version_hints(home["headers"], home.get("body", ""))
    findings += analyze_versions(hints)
    findings += check_kev(hints, kev_path)
    tls = None
    if is_https:
        try: tls = tls_getter(p.hostname, p.port or 443)
        except Exception as e:
            findings.append(finding("medium", "TLS check failed", str(e),
                                    "Verify certificate chain and TLS config.", "tls"))
    findings += analyze_tls(tls) if (is_https and tls) or not is_https else []
    for path, label in [("robots.txt", "robots.txt"),
                        (".well-known/security.txt", "security.txt")]:
        if delay: time.sleep(delay)
        try:
            r = fetcher(base + path)
            if label == "security.txt" and r["status"] != 200:
                findings.append(finding("low", "No /.well-known/security.txt",
                    "Researchers have no clear way to report flaws to you.",
                    "Add security.txt with Contact + Expires fields.", "securitytxt"))
            elif r["status"] == 200:
                findings.append(finding("info", f"{label} present",
                    f"HTTP {r['status']}", "Keep it current; never list secrets in robots.txt.",
                    "securitytxt"))
        except Exception:
            pass
    findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    return {"url": base, "status": home["status"], "version_hints": hints,
            "findings": findings}

def render_report(result):
    counts = {}
    for f in result["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    lines = [f"# Defensive scan report: {result['url']}",
             f"Homepage HTTP {result['status']} | Findings: "
             + ", ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda x: SEV_ORDER[x[0]])),
             "", "Passive checks only. Fix top severities first, then re-scan.", ""]
    for f in result["findings"]:
        lines += [f"## [{f['severity'].upper()}] {f['title']}",
                  f["detail"], f"**Fix:** {f['fix']}",
                  f"Learn: `{f['playbook']}`", ""]
    return "\n".join(lines)

def main(argv=None):
    ap = argparse.ArgumentParser(description="Defensive passive website scanner (own sites only)")
    ap.add_argument("url")
    ap.add_argument("--i-own-or-have-permission", action="store_true",
                    help="required: confirm you own this site or have permission")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between requests")
    ap.add_argument("--json", action="store_true", help="output JSON instead of markdown")
    a = ap.parse_args(argv)
    if not a.i_own_or_have_permission:
        print("Refusing: pass --i-own-or-have-permission only for sites you "
              "own or are authorised to test.", file=sys.stderr)
        return 2
    try:
        result = scan(a.url, delay=a.delay)
    except Exception as e:
        print(f"Scan failed: {e}", file=sys.stderr); return 1
    print(json.dumps(result, indent=2) if a.json else render_report(result))
    return 0

if __name__ == "__main__":
    sys.exit(main())
