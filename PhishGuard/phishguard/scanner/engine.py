"""Scan orchestration, indicator rules and verdict logic.

Verdict policy (the key safety property):
  * DANGER      - confirmed threat-intel match, or blended risk >= 65
  * SUSPICIOUS  - blended risk >= 35, or ML probability above the recall-tuned threshold
  * SAFE        - ONLY with positive evidence (DNS resolves, valid TLS, and >=2 of: established domain age,
                  reputable-domain list, clean threat-intel answer) AND low risk AND no high-severity finding
  * UNKNOWN     - everything else, including every case where checks failed / were unavailable
A failed lookup can never produce SAFE.
"""
from __future__ import annotations

import secrets
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from . import network, intel
from .brands import (SUSPICIOUS_TLDS, SHORTENERS, brand_analysis, is_reputable, is_ugc_host, matched_keywords)
from .urltools import ParsedURL, parse_url, split_domain, shannon_entropy
import re

STEPS = [
    ("validate", "Validating & normalising URL"),
    ("lexical", "Extracting URL features"),
    ("ml", "Machine-learning classification"),
    ("dns", "DNS resolution"),
    ("ssl", "SSL/TLS certificate verification"),
    ("whois", "Domain registration (RDAP/WHOIS)"),
    ("http", "Redirect chain & page content"),
    ("intel", "Threat-intelligence lookups"),
    ("verdict", "Computing risk score & verdict"),
]
DANGER_AT, SUSPICIOUS_AT = 65, 35
SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
TECHNIQUES = {
    "brand_impersonation": "Brand impersonation (a known brand name used on a domain the brand does not own)",
    "typosquatting": "Typosquatting / look-alike domain (character substitution of a known brand)",
    "ip_host": "Raw IP address used instead of a domain name",
    "url_obfuscation": "URL obfuscation (userinfo '@' trick, punycode, encoding, odd ports or numeric hosts)",
    "credential_form": "Credential harvesting form (password field, possibly posting to another domain)",
    "redirect_chain": "Redirect chaining / destination hiding (shorteners, cross-domain redirects)",
    "suspicious_tld": "Use of a top-level domain frequently abused for throw-away sites",
    "new_domain": "Newly registered domain",
    "no_tls": "No valid transport encryption",
    "threat_intel": "Listed by an external threat-intelligence provider",
    "ugc_hosting": "Hosting on a free / user-generated-content platform",
    "social_engineering_keywords": "Social-engineering vocabulary (login / verify / secure / account ...)",
}


def _iso(dt=None):
    return (dt or datetime.now(timezone.utc)).isoformat(timespec="milliseconds")


def _ind(iid, tag, category, title, detail, severity, points, evidence):
    return {"id": iid, "tag": tag, "category": category, "title": title, "detail": detail, "severity": severity,
            "points": points, "evidence": evidence}   # evidence: 'verified' (measured) | 'pattern' (heuristic) | 'model'


# ------------------------------------------------------------------ collectors
class NetworkCollectors:
    def __init__(self, settings):
        self.s = settings

    def dns(self, p):
        return network.dns_lookup(p, self.s)

    def ssl(self, p, dns):
        return network.ssl_check(p, dns, self.s)

    def registration(self, p):
        return network.registration_lookup(p, self.s)

    def http(self, p, dns):
        return network.fetch_chain(p, dns, self.s)

    def intel(self, p):
        return intel.lookup_all(p.url, self.s)


class StaticCollectors:
    """Deterministic results supplied by the caller - used for tests and clearly-labelled SAMPLE records."""

    def __init__(self, data: dict):
        self.d = data

    def _get(self, k):
        return dict(self.d.get(k, {"status": "unavailable", "error": "not provided"}))

    def dns(self, p): return self._get("dns")
    def ssl(self, p, dns): return self._get("ssl")
    def registration(self, p): return self._get("registration")
    def http(self, p, dns): return self._get("http")
    def intel(self, p): return self._get("intel")


class OfflineCollectors(StaticCollectors):
    def __init__(self):
        super().__init__({k: {"status": "skipped", "error": "Network checks disabled for this scan."} for k in ("dns", "ssl", "registration", "http", "intel")})


# ------------------------------------------------------------------ scanner
class Scanner:
    def __init__(self, settings, model, collectors=None):
        self.s, self.model = settings, model
        self.collectors = collectors or NetworkCollectors(settings)

    def new_scan_id(self, at=None):
        return f"PG-{(at or datetime.now(timezone.utc)):%Y%m%d}-{secrets.token_hex(3).upper()}"

    def scan(self, raw_url, scan_id=None, progress=None, sample=False, collectors=None, initiated_at=None):
        col = collectors or self.collectors
        prog = progress or (lambda *a, **k: None)
        t0 = time.monotonic()
        initiated = initiated_at or datetime.now(timezone.utc)
        timeline = [{"event": "Scan initiated", "at": _iso(initiated)}]
        checks = []

        def check(key, label, status, detail, started, ms=None):
            checks.append({"key": key, "label": label, "status": status, "detail": detail, "started_at": _iso(started),
                           "completed_at": _iso(), "duration_ms": ms if ms is not None else int((time.monotonic() - tick[key]) * 1000)})
            timeline.append({"event": f"{label} - {status}", "at": _iso()})

        tick = {}
        prog("validate", "running")
        parsed = parse_url(raw_url)           # raises URLValidationError -> caller reports it
        scan_id = scan_id or self.new_scan_id(initiated)
        analysis_started = datetime.now(timezone.utc)
        timeline.append({"event": "Analysis started", "at": _iso(analysis_started)})
        tick["validate"] = tick["lexical"] = tick["ml"] = time.monotonic()
        check("validate", "URL validation", "completed", "URL is syntactically valid." + (" Scheme was missing; https:// assumed." if parsed.scheme_assumed else ""), analysis_started)
        prog("validate", "done")

        prog("lexical", "running")
        brand = brand_analysis(parsed.host, parsed.path, parsed.registered_domain)
        reputable = is_reputable(parsed.registered_domain, parsed.host)
        check("lexical", "URL feature extraction", "completed", "Lexical features and brand-impersonation checks computed.", analysis_started)
        prog("lexical", "done")

        prog("ml", "running")
        ml = self.model.predict(parsed.url)
        check("ml", "Machine-learning classification", "completed" if ml["status"] == "ok" else "unavailable",
              f"Phishing probability {ml['probability']:.1%}" if ml["status"] == "ok" else f"Model unavailable: {ml.get('error')}", analysis_started)
        prog("ml", "done" if ml["status"] == "ok" else "warn")

        # ---- network checks
        def timed(key, label, fn, *a):
            tick[key] = time.monotonic()
            st = datetime.now(timezone.utc)
            prog(key, "running")
            try:
                r = fn(*a)
            except Exception as exc:  # noqa: BLE001 - a collector bug must degrade to 'unavailable'
                r = {"status": "unavailable", "error": f"Internal error: {type(exc).__name__}"}
            ok = r.get("status") not in ("unavailable", "skipped", "blocked")
            note = r.get("error") or r.get("note") or ""
            check(key, label, r.get("status", "unknown") if not ok else ("completed" if r.get("status") in ("ok", "valid", "clean", "not_applicable", "not_configured", "partial", "invalid", "not_found", "nxdomain", "no_tls", "loop", "too_many_redirects") else r["status"]),
                  note or "Completed.", st)
            prog(key, "done" if ok else "warn")
            return r

        dns = timed("dns", "DNS resolution", col.dns, parsed)
        results = {}
        with ThreadPoolExecutor(max_workers=4) as ex:
            futs = {}
            if dns["status"] == "ok":
                futs[ex.submit(timed, "ssl", "SSL/TLS certificate verification", col.ssl, parsed, dns)] = "ssl"
                futs[ex.submit(timed, "http", "Redirect chain & page content", col.http, parsed, dns)] = "http"
            else:
                why = {"nxdomain": "domain does not resolve", "blocked": "target blocked by SSRF policy"}.get(dns["status"], "DNS unavailable")
                for key, label in (("ssl", "SSL/TLS certificate verification"), ("http", "Redirect chain & page content")):
                    results[key] = {"status": "skipped", "error": f"Skipped: {why}."}
                    tick[key] = time.monotonic()
                    check(key, label, "skipped", results[key]["error"], datetime.now(timezone.utc), 0)
                    prog(key, "skipped")
            futs[ex.submit(timed, "whois", "Domain registration (RDAP/WHOIS)", col.registration, parsed)] = "whois"
            futs[ex.submit(timed, "intel", "Threat-intelligence lookups", col.intel, parsed)] = "intel"
            for f in as_completed(futs):
                results[futs[f]] = f.result()
        ssl_r, reg, http, th = results["ssl"], results["whois"], results["http"], results["intel"]

        prog("verdict", "running")
        verdict_started = datetime.now(timezone.utc)
        inds = self._indicators(parsed, ml, brand, reputable, dns, ssl_r, reg, http, th)
        out = self._decide(parsed, ml, brand, reputable, dns, ssl_r, reg, http, th, inds, checks)
        completed = datetime.now(timezone.utc)
        timeline.append({"event": "Final result generated", "at": _iso(completed)})
        prog("verdict", "done")
        ip = (dns.get("addresses") or [None])[0]
        result = {
            "scan_id": scan_id, "url": parsed.raw, "normalized_url": parsed.url, "domain": parsed.host,
            "registered_domain": parsed.registered_domain, "ip_address": ip, "is_sample": bool(sample),
            "initiated_at": _iso(initiated), "analysis_started_at": _iso(analysis_started), "completed_at": _iso(completed),
            "duration_ms": int((time.monotonic() - t0) * 1000), "indicators": inds, "checks": checks, "timeline": timeline,
            "details": {"parsed": parsed.as_dict(), "brand": brand, "reputable": reputable, "ml": ml, "dns": dns, "ssl": ssl_r,
                        "registration": reg, "http": http, "intel": th},
            **out,
        }
        return result

    # ------------------------------------------------------------------ indicators
    def _indicators(self, p: ParsedURL, ml, brand, reputable, dns, ssl_r, reg, http, th):
        I = []
        f = ml.get("features") or {}
        ugc = is_ugc_host(p.host)
        tld = p.suffix.split(".")[-1] if p.suffix else ""
        U, P = "URL Structure", "pattern"
        if p.is_ip:
            I.append(_ind("ip_host", "ip_host", U, "IP address used instead of a domain name", f"The host is the raw IP address {p.host}. Legitimate services almost always use registered domain names.", "high", 30, P))
            if p.ip_obfuscated:
                I.append(_ind("ip_obf", "url_obfuscation", U, "Obfuscated numeric IP notation", "The host was written in decimal/hex/octal form and normalised to a dotted IP - a known evasion trick.", "high", 10, P))
        if p.userinfo:
            I.append(_ind("userinfo", "url_obfuscation", U, "Credentials/user-info ('@') present in URL", "Text before '@' is ignored by the browser and is commonly used to make a URL look like another site.", "high", 20, P))
        if "xn--" in p.host:
            I.append(_ind("punycode", "url_obfuscation", U, "Internationalised (punycode) domain", f"Domain is encoded as punycode (displays as '{p.unicode_host}'), which can disguise look-alike characters.", "medium", 15, P))
        L = len(p.url)
        if L > 100:
            I.append(_ind("len", "url_obfuscation", U, "Unusually long URL", f"URL is {L} characters long (>100).", "medium", 8, P))
        elif L > 75:
            I.append(_ind("len", "url_obfuscation", U, "Long URL", f"URL is {L} characters long (>75).", "low", 4, P))
        if not reputable:
            sc = len(p.subdomain.split(".")) if p.subdomain else 0
            if sc >= 4 and not p.is_ip:
                I.append(_ind("subs", "url_obfuscation", U, "Excessive subdomain depth", f"{sc} subdomain levels ('{p.subdomain}').", "medium", 10, P))
            elif sc == 3:
                I.append(_ind("subs", "url_obfuscation", U, "Deep subdomain nesting", f"3 subdomain levels ('{p.subdomain}').", "low", 5, P))
            hy = p.host.count("-")
            if hy >= 3:
                I.append(_ind("hyph", "url_obfuscation", U, "Many hyphens in domain", f"{hy} hyphens in the host name.", "medium", 8, P))
            elif hy == 2:
                I.append(_ind("hyph", "url_obfuscation", U, "Several hyphens in domain", "2 hyphens in the host name.", "low", 4, P))
            if not p.is_ip and f.get("digit_ratio_host", 0) > 0.3:
                I.append(_ind("digits", "url_obfuscation", U, "High digit ratio in host", f"{f['digit_ratio_host']:.0%} of host characters are digits.", "low", 5, P))
            kws = matched_keywords(p.host + p.path)
            if kws:
                n = len(kws)
                pts, sev = (15, "medium") if n >= 3 else (10, "medium") if n == 2 else (4, "low")
                I.append(_ind("kw", "social_engineering_keywords", U, "Suspicious keywords in URL", f"Found {n} sensitive term(s) in host/path: {', '.join(kws)}.", sev, pts, P))
            if len(p.host) > 15 and shannon_entropy(p.host.replace(".", "")) > 3.8 and not p.is_ip:
                I.append(_ind("entropy", "url_obfuscation", U, "Random-looking domain name", f"Host entropy {shannon_entropy(p.host):.2f} bits/char suggests an algorithmically generated name.", "low", 5, P))
        if p.port not in (None, 80, 443):
            I.append(_ind("port", "url_obfuscation", U, "Non-standard port", f"URL specifies port {p.port}.", "medium", 8, P))
        if "//" in p.path:
            I.append(_ind("dslash", "url_obfuscation", U, "Double slash inside path", "Can indicate an embedded redirect or sloppy phishing-kit path.", "low", 5, P))
        if f.get("pct_encoded", 0) >= 5:
            I.append(_ind("pct", "url_obfuscation", U, "Heavy percent-encoding", f"{f['pct_encoded']} percent-encoded sequences hide the real path/query.", "low", 5, P))
        if f.get("risky_extension"):
            I.append(_ind("ext", "url_obfuscation", U, "Executable/archive/script file in path", "Path ends in a file type often used to deliver malware or phishing kits.", "medium", 10, P))
        D = "Domain"
        if tld in SUSPICIOUS_TLDS:
            I.append(_ind("tld", "suspicious_tld", D, f"Frequently abused TLD (.{tld})", "This TLD is statistically over-represented in abuse reports. It is a risk signal, not proof.", "medium", 12, P))
        if p.registered_domain in SHORTENERS:
            I.append(_ind("short", "redirect_chain", D, "URL shortener", "The real destination is hidden behind a shortening service.", "medium", 8, P))
        if ugc:
            hit = bool(brand["impersonated"] or matched_keywords(p.host + p.path))
            I.append(_ind("ugc", "ugc_hosting", D, "Free / user-generated hosting platform", f"Hosted on {p.registered_domain}; the platform's reputation does not vouch for this page's owner.", "medium" if hit else "low", 12 if hit else 6, P))
        for b in brand["impersonated"]:
            if b["where"] == "host":
                I.append(_ind(f"brand_{b['brand']}", "brand_impersonation", D, f"Brand impersonation: '{b['brand']}' in domain", f"The domain '{p.registered_domain}' contains the brand '{b['brand']}' but is not an official {b['brand']} domain.", "high", 25, P))
            else:
                I.append(_ind(f"brand_{b['brand']}", "brand_impersonation", D, f"Brand name '{b['brand']}' used in URL path", f"The path mentions '{b['brand']}' on an unrelated domain ({p.registered_domain}).", "medium", 12, P))
        for t in brand["typosquat"]:
            I.append(_ind(f"typo_{t['brand']}", "typosquatting", D, f"Look-alike of '{t['brand']}'", f"'{t['label']}' closely resembles '{t['brand']}' via character substitution or a single-character change.", "high", 40, P))
        # ---- DNS
        N = "DNS"
        if dns["status"] == "blocked" or dns.get("blocked_addresses"):
            I.append(_ind("dns_private", "url_obfuscation", N, "Resolves to private/reserved IP space", f"Addresses: {', '.join(dns['blocked_addresses'])}. Public sites should not resolve to internal addresses.", "high", 15, "verified"))
        # ---- TLS
        T = "SSL/TLS"
        if p.scheme == "http":
            I.append(_ind("http", "no_tls", T, "Unencrypted HTTP", "The URL does not use HTTPS, so traffic (including any password) is sent in clear text.", "medium", 10, "verified"))
        elif ssl_r["status"] == "invalid":
            I.append(_ind("tls_bad", "no_tls", T, "Invalid SSL/TLS certificate", f"Certificate verification failed: {ssl_r.get('error')}", "high", 25, "verified"))
        elif ssl_r["status"] == "no_tls":
            I.append(_ind("tls_none", "no_tls", T, "HTTPS URL but no TLS service", ssl_r.get("error", ""), "medium", 15, "verified"))
        elif ssl_r["status"] == "valid" and ssl_r.get("age_days") is not None and ssl_r["age_days"] <= 7:
            I.append(_ind("tls_new", "new_domain", T, "Certificate issued within the last 7 days", f"Certificate is {ssl_r['age_days']} day(s) old. Common for new phishing sites, but also for legitimate renewals.", "low", 3, "verified"))
        # ---- Registration
        R = "Registration"
        if reg.get("status") in ("ok", "partial") and reg.get("age_days") is not None and not ugc:
            a = reg["age_days"]
            if a < 30:
                I.append(_ind("age", "new_domain", R, "Domain registered less than 30 days ago", f"Registered {a} day(s) ago ({reg.get('created', '')[:10]}). Most phishing domains are weeks old.", "high", 30, "verified"))
            elif a < 90:
                I.append(_ind("age", "new_domain", R, "Domain registered less than 90 days ago", f"Registered {a} days ago.", "high", 20, "verified"))
            elif a < 180:
                I.append(_ind("age", "new_domain", R, "Domain younger than 6 months", f"Registered {a} days ago.", "medium", 8, "verified"))
        elif reg.get("status") == "not_found" and not ugc:
            I.append(_ind("reg_nf", "new_domain", R, "No registration record found", "RDAP returned no record. This may mean the domain is unregistered/expired, or that RDAP coverage for this TLD is incomplete.", "low", 5, "verified"))
        # ---- Redirects & content
        X = "Redirects"
        hops = http.get("hops") or []
        redirects = [h for h in hops if h.get("status_code") in (301, 302, 303, 307, 308)]
        if len(redirects) >= 4:
            I.append(_ind("hops", "redirect_chain", X, "Long redirect chain", f"{len(redirects)} redirects before the final page.", "medium", 8, "verified"))
        elif len(redirects) == 3:
            I.append(_ind("hops", "redirect_chain", X, "Multiple redirects", "3 redirects before the final page.", "low", 4, "verified"))
        if http.get("final_url"):
            try:
                fin = parse_url(http["final_url"])
            except Exception:  # noqa: BLE001
                fin = None
            if fin and fin.registered_domain != p.registered_domain:
                i_short = p.registered_domain in SHORTENERS
                I.append(_ind("xdomain", "redirect_chain", X, "Redirects to a different domain", f"Final destination is {fin.registered_domain}, not {p.registered_domain}.", "low" if i_short else "medium", 3 if i_short else 10, "verified"))
                if fin.is_ip:
                    I.append(_ind("redir_ip", "ip_host", X, "Redirects to a raw IP address", f"Final destination host is {fin.host}.", "high", 15, "verified"))
                fb = brand_analysis(fin.host, fin.path, fin.registered_domain)
                for b in fb["impersonated"]:
                    if b["where"] == "host":
                        I.append(_ind(f"fbrand_{b['brand']}", "brand_impersonation", X, f"Final destination impersonates '{b['brand']}'", f"Redirect ends on {fin.registered_domain}, which is not a {b['brand']} domain.", "high", 20, "verified"))
        if http.get("downgraded_to_http"):
            I.append(_ind("downgrade", "no_tls", X, "Redirect downgrades HTTPS to HTTP", "A redirect moved the visitor from an encrypted to an unencrypted connection.", "medium", 10, "verified"))
        c = http.get("content") or {}
        C = "Page Content"
        if c:
            if c.get("has_password_field"):
                if not reputable:
                    I.append(_ind("pw", "credential_form", C, "Login form with password field", "The page asks for a password. Combined with other indicators this is typical of credential phishing.", "low", 5, "verified"))
                if p.scheme == "http":
                    I.append(_ind("pw_http", "credential_form", C, "Password field on unencrypted page", "A password field is served over plain HTTP.", "high", 15, "verified"))
            if c.get("external_form_action"):
                dom = [f["action_domain"] for f in c.get("forms", []) if f.get("external_action")]
                I.append(_ind("form_ext", "credential_form", C, "Form submits data to a different domain", f"Form action posts to: {', '.join(sorted(set(dom)))}.", "high", 20, "verified"))
            if c.get("insecure_form_action"):
                I.append(_ind("form_http", "credential_form", C, "Password form posts over HTTP", "Form action uses unencrypted HTTP.", "high", 10, "verified"))
            if c.get("hidden_iframes"):
                I.append(_ind("iframe", "url_obfuscation", C, "Hidden iframe(s)", f"{c['hidden_iframes']} invisible iframe(s) detected.", "medium", 10, "verified"))
            if c.get("meta_refresh_external"):
                I.append(_ind("meta", "redirect_chain", C, "Meta-refresh redirect to another domain", f"Page redirects to {c['meta_refresh_domain']} via <meta refresh>.", "medium", 8, "verified"))
            if c.get("right_click_disabled"):
                I.append(_ind("rclick", "url_obfuscation", C, "Right-click disabled", "Some phishing kits block inspection of the page.", "low", 5, "verified"))
            if c.get("obfuscation_markers", 0) >= 3:
                I.append(_ind("js_obf", "url_obfuscation", C, "Obfuscated JavaScript patterns", f"{c['obfuscation_markers']} eval/atob/unescape/fromCharCode calls (static text analysis only; nothing was executed).", "low", 5, "verified"))
            if c.get("title_brands") and not reputable:
                pts = 20 if c.get("has_password_field") else 10
                I.append(_ind("title_brand", "brand_impersonation", C, "Page title claims a brand the domain does not own", f"Title '{c.get('title', '')[:80]}' mentions {', '.join(c['title_brands'])}.", "high", pts, "verified"))
        # ---- Threat intel
        TI = "Threat Intelligence"
        for pr in th.get("providers", []):
            if pr["status"] == "match":
                if pr.get("confirmed"):
                    I.append(_ind(f"ti_{pr['name']}", "threat_intel", TI, f"Listed by {pr['name']}", pr["detail"], "critical", 60, "verified"))
                else:
                    I.append(_ind(f"ti_{pr['name']}", "threat_intel", TI, f"Flagged by {pr['name']}", pr["detail"], "medium", 20, "verified"))
        # ---- ML
        if ml.get("status") == "ok" and ml["flagged"]:
            I.append(_ind("ml", "ml", "Machine Learning", "ML model flags URL as phishing-like", f"Phishing probability {ml['probability']:.1%} (decision threshold {ml['threshold']:.0%}). Model inference, not a verified fact.", "high" if ml["probability"] >= 0.8 else "medium", 0, "model"))
        return I

    # ------------------------------------------------------------------ decision
    def _decide(self, p, ml, brand, reputable, dns, ssl_r, reg, http, th, inds, checks):
        rule = min(100, sum(i["points"] for i in inds))
        ml_prob = ml.get("probability") if ml.get("status") == "ok" else None
        ml_eff = 0.0 if ml_prob is None else ml_prob * (0.5 if reputable else 1.0)
        confirmed = any(i["tag"] == "threat_intel" and i["severity"] == "critical" for i in inds)
        flagged_ti = any(i["tag"] == "threat_intel" for i in inds)
        final = 0.6 * rule + 0.4 * ml_eff * 100 if ml_prob is not None else float(rule)
        if rule >= 70:
            final = max(final, rule)
        if confirmed:
            final = max(final, 95)
        elif flagged_ti:
            final = max(final, 55)
        final = int(round(min(100, final)))
        high = any(SEV_ORDER[i["severity"]] >= 3 for i in inds)
        # a lone ML hit needs corroboration (any rule evidence) or high confidence before it can set a verdict
        ml_trigger = ml_prob is not None and ml.get("flagged") and not reputable and (rule > 0 or ml_prob >= 0.8)

        age = reg.get("age_days") if reg.get("status") in ("ok", "partial") else None
        ugc = is_ugc_host(p.host)
        providers = th.get("providers", [])
        positives = []
        if dns["status"] == "ok" and not dns.get("blocked_addresses"):
            positives.append({"key": "dns", "text": f"Domain resolves to {', '.join((dns.get('addresses') or [])[:3])}."})
        if ssl_r["status"] == "valid":
            positives.append({"key": "tls", "text": f"Valid TLS certificate (issuer: {ssl_r.get('issuer_org') or ssl_r.get('issuer_cn') or 'n/a'}, {ssl_r.get('days_remaining', '?')} days remaining)."})
        if age is not None and age >= 365 and not ugc:
            positives.append({"key": "age", "text": f"Domain registered {age} days ago ({(reg.get('created') or '')[:10]})."})
        if reputable:
            positives.append({"key": "reputable", "text": f"{p.registered_domain} is on the built-in list of well-known official domains (exact registered-domain match)."})
        for pr in providers:
            if pr["status"] == "clean":
                positives.append({"key": "intel", "text": f"{pr['name']} reports no listing."})
        if http.get("final_status") and not any(i["id"] == "xdomain" for i in inds):
            positives.append({"key": "reach", "text": f"Site reachable (HTTP {http['final_status']}) with no cross-domain redirect."})
        keys = {x["key"] for x in positives}
        strong = len(keys & {"age", "reputable", "intel"})
        safe_ok = ("dns" in keys and "tls" in keys and strong >= 2 and final < 30 and not high and not ugc and not confirmed and not flagged_ti)

        if confirmed or final >= DANGER_AT:
            status = "DANGER"
        elif final >= SUSPICIOUS_AT or ml_trigger:
            status = "SUSPICIOUS"
            final = max(final, SUSPICIOUS_AT) if ml_trigger and final < SUSPICIOUS_AT else final
        elif safe_ok:
            status = "SAFE"
        else:
            status = "UNKNOWN"

        applicable = [c for c in checks if c["key"] in ("ml", "dns", "ssl", "whois", "http", "intel") and not (c["key"] == "ssl" and p.scheme == "http")]
        done = [c for c in applicable if c["status"] not in ("unavailable", "skipped", "blocked")]
        # not_configured intel is a completed-but-empty check, count it as neutral
        coverage = len(done) / len(applicable) if applicable else 0.0
        if status == "UNKNOWN":
            conf = min(60.0, coverage * 100)
        else:
            base = 50 + 45 * abs(final - 50) / 50
            if ml_prob is not None:
                base += 5 if ((ml_prob >= 0.5) == (rule >= 35)) else -10
            conf = base * (0.7 + 0.3 * coverage)
            if confirmed:
                conf = max(conf, 95)
        conf = int(round(max(5, min(95 if status == "SAFE" else 99, conf))))

        missing = [c for c in applicable if c["status"] in ("unavailable", "skipped", "blocked")]
        top = sorted([i for i in inds if i["points"] > 0], key=lambda i: -i["points"])[:3]
        summary = self._summary(status, final, top, missing, positives, ml_prob)
        return {"status": status, "risk_score": final, "confidence": conf, "rule_score": rule,
                "ml_probability": ml_prob, "coverage": round(coverage, 2), "positives": positives,
                "unavailable": [{"label": c["label"], "reason": c["detail"]} for c in missing],
                "summary": summary, "techniques": self._techniques(inds),
                "recommendations": self._recommendations(status, p, inds, http)}

    @staticmethod
    def _summary(status, risk, top, missing, positives, ml_prob):
        if status == "DANGER":
            s = f"The URL was classified as DANGEROUS (risk {risk}/100)."
        elif status == "SUSPICIOUS":
            s = f"The URL was classified as SUSPICIOUS (risk {risk}/100) and should be treated as unsafe until verified."
        elif status == "SAFE":
            s = f"No malicious indicators were found and positive evidence was verified (risk {risk}/100)."
        else:
            s = f"There was not enough verified evidence to call this URL safe or malicious (risk {risk}/100)."
        if top:
            s += " Main concerns: " + "; ".join(i["title"] for i in top) + "."
        if status == "UNKNOWN" and missing:
            s += " Checks that could not be completed: " + ", ".join(m["label"] for m in missing) + "."
        if ml_prob is not None:
            s += f" The ML model estimated a {ml_prob:.0%} phishing probability."
        return s

    @staticmethod
    def _techniques(inds):
        tags = []
        for i in inds:
            if i["tag"] in TECHNIQUES and i["tag"] not in tags and i["points"] > 0:
                tags.append(i["tag"])
        return [TECHNIQUES[t] for t in tags]

    @staticmethod
    def _recommendations(status, p, inds, http):
        brands = sorted({i["id"].split("_", 1)[1] for i in inds if i["tag"] in ("brand_impersonation", "typosquatting") and "_" in i["id"] and not i["id"].startswith("title")})
        rec = {"why": [], "avoid": [], "actions": []}
        if status in ("DANGER", "SUSPICIOUS"):
            rec["why"] = [f"{i['title']} - {i['detail']}" for i in sorted(inds, key=lambda i: -i["points"]) if i["points"] > 0][:8]
            rec["avoid"] = ["Do not enter passwords, card numbers, OTPs or personal data on this site.",
                            "Do not download or open files offered by this site.",
                            "Do not forward or share the link except to report it."]
            if any(i["tag"] == "credential_form" for i in inds):
                rec["avoid"].append("The page contains a credential form - treat any account details you typed as exposed.")
            rec["actions"] = ["Close the page. If you already entered credentials, change that password immediately and enable multi-factor authentication.",
                              "Check the affected account's recent activity and sign out of all sessions.",
                              "Report the URL to your IT/security team and to Google Safe Browsing / the impersonated brand."]
            if brands:
                rec["actions"].append("Reach the real service by typing its official address yourself or using its official app: " + ", ".join(brands) + ".")
            rec["actions"].append("If you received this link by email/SMS/chat, report that message as phishing (this scan cannot determine how the link was delivered).")
        elif status == "SAFE":
            rec["why"] = ["No malicious indicators were found and positive evidence was verified."]
            rec["actions"] = ["Still verify the address bar before entering credentials - a SAFE verdict reflects this scan only.", "Re-scan if the link arrives unexpectedly."]
        else:
            rec["why"] = ["Insufficient verified evidence either way."]
            rec["avoid"] = ["Do not enter credentials or sensitive data until the site is verified."]
            rec["actions"] = ["Retry the scan when network/DNS access is available or configure threat-intelligence API keys.", "Verify the link through an independent channel."]
        return rec
