"""Lexical URL features. Depend ONLY on the URL string (no network), so training and inference match."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..scanner.brands import (SUSPICIOUS_TLDS, SHORTENERS, matched_keywords, brand_analysis, is_ugc_host)
from ..scanner.urltools import split_domain, shannon_entropy

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length", "dots_url", "dots_host", "hyphens_host",
    "hyphens_url", "digits_url", "digit_ratio_host", "at_count", "has_ip_host", "subdomain_count", "path_depth",
    "query_params", "is_https", "suspicious_tld", "keyword_count", "keyword_in_host", "host_entropy",
    "url_entropy", "special_chars", "has_punycode", "is_shortener", "double_slash_path", "nonstandard_port",
    "pct_encoded", "longest_label", "brand_misuse_host", "brand_misuse_path", "brand_typosquat", "free_hosting",
    "risky_extension", "tld_length", "reg_domain_length", "sensitive_query",
]
_IP = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_RISKY_EXT = re.compile(r"\.(exe|scr|apk|msi|bat|cmd|jar|zip|rar|iso|vbs|php)(\?|$)", re.I)


def extract_features(url: str) -> dict:
    u = url.strip()
    if "://" not in u:
        u = "http://" + u
    try:
        p = urlsplit(u)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        p, host, port = urlsplit("http://invalid.invalid"), "", None
    path, query = p.path or "", p.query or ""
    is_ip = bool(_IP.match(host)) or ":" in host
    reg, sub, suffix = (host, "", "") if is_ip or not host else split_domain(host)
    ba = brand_analysis(host, path, reg) if host and not is_ip else {"impersonated": [], "typosquat": []}
    kws = matched_keywords(host + path) if not ba.get("skipped") else []
    labels = host.split(".") if host else [""]
    f = {
        "url_length": len(u), "host_length": len(host), "path_length": len(path), "query_length": len(query),
        "dots_url": u.count("."), "dots_host": host.count("."), "hyphens_host": host.count("-"),
        "hyphens_url": u.count("-"), "digits_url": sum(c.isdigit() for c in u),
        "digit_ratio_host": (sum(c.isdigit() for c in host) / len(host)) if host else 0.0,
        "at_count": u.count("@"), "has_ip_host": int(is_ip),
        "subdomain_count": 0 if not sub else len(sub.split(".")),
        "path_depth": len([s for s in path.split("/") if s]), "query_params": len([q for q in query.split("&") if q]),
        "is_https": int(p.scheme == "https"), "suspicious_tld": int(suffix.split(".")[-1] in SUSPICIOUS_TLDS),
        "keyword_count": len(kws), "keyword_in_host": int(bool(matched_keywords(host)) and not ba.get("skipped")),
        "host_entropy": shannon_entropy(host), "url_entropy": shannon_entropy(u),
        "special_chars": sum(u.count(c) for c in "_%=&?~#$!*"), "has_punycode": int("xn--" in host),
        "is_shortener": int(reg in SHORTENERS), "double_slash_path": int("//" in path),
        "nonstandard_port": int(port not in (None, 80, 443)), "pct_encoded": len(re.findall(r"%[0-9a-fA-F]{2}", u)),
        "longest_label": max(len(l) for l in labels),
        "brand_misuse_host": int(any(i["where"] == "host" for i in ba["impersonated"])),
        "brand_misuse_path": int(any(i["where"] == "path" for i in ba["impersonated"])),
        "brand_typosquat": int(bool(ba["typosquat"])), "free_hosting": int(is_ugc_host(host)),
        "risky_extension": int(bool(_RISKY_EXT.search(path))), "tld_length": len(suffix.split(".")[-1]) if suffix else 0,
        "reg_domain_length": len(reg), "sensitive_query": int(bool(re.search(r"(pass|pwd|email|user|token|card|ssn)=", query, re.I))),
    }
    return f


def vectorize(url: str) -> list:
    f = extract_features(url)
    return [float(f[n]) for n in FEATURE_NAMES]
