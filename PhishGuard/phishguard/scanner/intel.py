"""Optional threat-intelligence lookups. Keys are read server-side only and never rendered or logged.

Each provider returns {name, status, detail, confirmed}:
  status: match | clean | not_seen | not_configured | unavailable
  `clean`/`not_seen` mean "provider answered, no listing" - NOT proof of safety.
"""
from __future__ import annotations

import base64

import requests


def _t(settings):
    return (settings.connect_timeout, settings.read_timeout)


def google_safe_browsing(url: str, settings) -> dict:
    name = "Google Safe Browsing"
    if not settings.gsb_key:
        return {"name": name, "status": "not_configured", "detail": "No API key configured.", "confirmed": False}
    body = {"client": {"clientId": "phishguard", "clientVersion": "1.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    try:
        r = requests.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", params={"key": settings.gsb_key},
                          json=body, timeout=_t(settings))
        if r.status_code != 200:
            return {"name": name, "status": "unavailable", "detail": f"HTTP {r.status_code}", "confirmed": False}
        matches = r.json().get("matches", [])
        if matches:
            kinds = sorted({m.get("threatType", "?") for m in matches})
            return {"name": name, "status": "match", "detail": "Listed as: " + ", ".join(kinds), "confirmed": True}
        return {"name": name, "status": "clean", "detail": "No match in Safe Browsing lists.", "confirmed": False}
    except (requests.RequestException, ValueError) as exc:
        return {"name": name, "status": "unavailable", "detail": type(exc).__name__, "confirmed": False}


def virustotal(url: str, settings) -> dict:
    name = "VirusTotal"
    if not settings.vt_key:
        return {"name": name, "status": "not_configured", "detail": "No API key configured.", "confirmed": False}
    uid = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": settings.vt_key}, timeout=_t(settings))
        if r.status_code == 404:
            return {"name": name, "status": "not_seen", "detail": "URL has not been analysed by VirusTotal.", "confirmed": False}
        if r.status_code != 200:
            return {"name": name, "status": "unavailable", "detail": f"HTTP {r.status_code}", "confirmed": False}
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values())
        if mal or sus:
            return {"name": name, "status": "match", "detail": f"{mal} malicious / {sus} suspicious of {total} engines", "confirmed": mal >= 3,
                    "malicious": mal, "suspicious": sus}
        return {"name": name, "status": "clean", "detail": f"0 detections across {total} engines.", "confirmed": False}
    except (requests.RequestException, KeyError, ValueError) as exc:
        return {"name": name, "status": "unavailable", "detail": type(exc).__name__, "confirmed": False}


def phishtank(url: str, settings) -> dict:
    name = "PhishTank"
    if not settings.phishtank_key:
        return {"name": name, "status": "not_configured", "detail": "No API key configured.", "confirmed": False}
    try:
        r = requests.post("https://checkurl.phishtank.com/checkurl/", timeout=_t(settings),
                          data={"url": base64.b64encode(url.encode()).decode(), "format": "json", "app_key": settings.phishtank_key},
                          headers={"User-Agent": "phishguard/1.0"})
        if r.status_code != 200:
            return {"name": name, "status": "unavailable", "detail": f"HTTP {r.status_code}", "confirmed": False}
        res = r.json().get("results", {})
        if res.get("in_database") and res.get("valid"):
            return {"name": name, "status": "match", "detail": "Verified phish in PhishTank database.", "confirmed": True}
        return {"name": name, "status": "not_seen" if not res.get("in_database") else "clean",
                "detail": "URL not listed as a verified phish.", "confirmed": False}
    except (requests.RequestException, ValueError) as exc:
        return {"name": name, "status": "unavailable", "detail": type(exc).__name__, "confirmed": False}


def urlhaus(url: str, settings) -> dict:
    name = "URLhaus (abuse.ch)"
    if not settings.urlhaus_key:
        return {"name": name, "status": "not_configured", "detail": "No auth key configured.", "confirmed": False}
    try:
        r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers={"Auth-Key": settings.urlhaus_key}, timeout=_t(settings))
        if r.status_code != 200:
            return {"name": name, "status": "unavailable", "detail": f"HTTP {r.status_code}", "confirmed": False}
        j = r.json()
        if j.get("query_status") == "ok":
            return {"name": name, "status": "match", "detail": f"Listed in URLhaus ({j.get('url_status', 'unknown')}); threat: {j.get('threat', 'n/a')}", "confirmed": True}
        return {"name": name, "status": "not_seen", "detail": "URL not listed in URLhaus.", "confirmed": False}
    except (requests.RequestException, ValueError) as exc:
        return {"name": name, "status": "unavailable", "detail": type(exc).__name__, "confirmed": False}


def lookup_all(url: str, settings) -> dict:
    providers = [google_safe_browsing(url, settings), virustotal(url, settings), phishtank(url, settings), urlhaus(url, settings)]
    answered = [p for p in providers if p["status"] in ("match", "clean", "not_seen")]
    return {"status": "ok" if answered else ("not_configured" if all(p["status"] == "not_configured" for p in providers) else "unavailable"),
            "providers": providers, "error": None}
