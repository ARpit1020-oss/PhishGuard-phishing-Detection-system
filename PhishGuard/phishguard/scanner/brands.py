"""Reference data and brand-impersonation logic.

NOTE: these lists are *reference data used for detection* (official brand domains, abused TLDs,
keywords). They are not phishing URLs and nothing here produces a verdict by itself.
"""
from __future__ import annotations

import re

BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "google": ["google.com", "google.co.in", "gmail.com", "youtube.com", "googleusercontent.com", "gstatic.com", "googleapis.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoftonline.com", "windows.com", "azure.com", "bing.com", "msn.com", "xbox.com", "skype.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com"],
    "facebook": ["facebook.com", "fb.com", "messenger.com", "meta.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"],
    "netflix": ["netflix.com"],
    "linkedin": ["linkedin.com"],
    "github": ["github.com", "githubusercontent.com"],
    "dropbox": ["dropbox.com"],
    "adobe": ["adobe.com"],
    "ebay": ["ebay.com", "ebay.in", "ebay.co.uk"],
    "twitter": ["twitter.com", "x.com"],
    "yahoo": ["yahoo.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "citibank": ["citibank.com", "citi.com"],
    "hsbc": ["hsbc.com", "hsbc.co.in", "hsbc.co.uk"],
    "sbi": ["onlinesbi.com", "onlinesbi.sbi", "sbi.co.in"],
    "hdfcbank": ["hdfcbank.com"],
    "icicibank": ["icicibank.com"],
    "axisbank": ["axisbank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "flipkart": ["flipkart.com"],
    "irctc": ["irctc.co.in"],
    "usps": ["usps.com"],
    "fedex": ["fedex.com"],
    "dhl": ["dhl.com"],
    "ups": ["ups.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "spotify": ["spotify.com"],
    "telegram": ["telegram.org"],
    "zoom": ["zoom.us"],
    "docusign": ["docusign.com", "docusign.net"],
}

_EXTRA_REPUTABLE = {
    "wikipedia.org", "wikimedia.org", "mozilla.org", "python.org", "stackoverflow.com", "reddit.com",
    "medium.com", "bbc.com", "bbc.co.uk", "nytimes.com", "cnn.com", "who.int", "w3.org", "ietf.org",
    "openai.com", "anthropic.com", "cloudflare.com", "oracle.com", "ibm.com", "salesforce.com",
    "slack.com", "atlassian.com", "npmjs.com", "pypi.org", "archive.org", "nih.gov", "mit.edu",
    "stanford.edu", "harvard.edu", "ox.ac.uk", "cam.ac.uk",
}
REPUTABLE = {d for ds in BRANDS.values() for d in ds} | _EXTRA_REPUTABLE

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "work", "zip", "mov", "country", "kim",
    "loan", "men", "review", "stream", "download", "win", "bid", "icu", "cyou", "rest", "buzz", "monster",
    "sbs", "cfd", "support", "vip", "casa", "cam", "fit", "quest",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "v.gd", "lnkd.in", "s.id",
}

# Free-hosting / user-generated-content platforms: the page owner is NOT the platform owner.
UGC_SUFFIXES = {
    "blogspot.com", "weebly.com", "wixsite.com", "github.io", "netlify.app", "vercel.app", "pages.dev",
    "workers.dev", "firebaseapp.com", "web.app", "glitch.me", "herokuapp.com", "duckdns.org", "ngrok.io",
    "ngrok-free.app", "000webhostapp.com", "sites.google.com", "docs.google.com", "drive.google.com",
    "forms.gle", "storage.googleapis.com", "notion.site", "sharepoint.com", "onedrive.live.com",
    "1drv.ms", "wordpress.com", "webflow.io", "framer.website", "my.canva.site",
}

MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "org.in", "net.in",
    "gov.in", "ac.in", "edu.in", "nic.in", "res.in", "firm.in", "gen.in", "ind.in", "co.jp", "com.br",
    "co.za", "com.cn", "com.sg", "com.my", "co.nz", "com.tr", "com.mx", "co.id", "com.pk", "com.bd",
    "co.kr", "com.hk", "com.tw", "com.ar", "com.ng", "co.ke", "com.ph", "com.vn", "com.ua", "com.eg",
}

KEYWORDS = [
    "login", "signin", "sign-in", "logon", "verify", "verification", "secure", "security", "account",
    "update", "confirm", "banking", "password", "credential", "wallet", "billing", "invoice", "suspend",
    "suspended", "unlock", "recover", "authenticate", "validate", "webscr", "alert", "locked", "limited",
    "refund", "support", "helpdesk", "payment", "bonus", "prize", "giveaway",
]

AFFIXES = {
    "secure", "login", "signin", "support", "verify", "verification", "account", "accounts", "service",
    "services", "help", "online", "pay", "payment", "payments", "mail", "id", "team", "update", "security",
    "alert", "alerts", "center", "portal", "care", "customer", "billing", "wallet", "bank", "banking",
    "web", "app", "my", "get", "free", "official", "auth", "access", "confirm", "",
}

HOMOGLYPHS = {"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s", "@": "a"}


def tokens(text: str) -> list:
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _token_matches(tok: str, brand: str) -> bool:
    if tok == brand:
        return True
    stripped = tok.strip("0123456789")
    if stripped == brand:
        return True
    if len(brand) >= 5:
        if stripped.startswith(brand) and stripped[len(brand):] in AFFIXES:
            return True
        if stripped.endswith(brand) and stripped[: -len(brand)] in AFFIXES:
            return True
    return False


def _variants(label: str) -> set:
    base = "".join(HOMOGLYPHS.get(c, c) for c in label)
    out = {base, base.replace("1", "l"), base.replace("1", "i"), base.replace("rn", "m"), base.replace("vv", "w")}
    return out


def is_reputable(registered_domain: str, host: str) -> bool:
    """True only for an exact registered-domain match that is not a user-content host."""
    if registered_domain not in REPUTABLE:
        return False
    return not is_ugc_host(host)


def is_ugc_host(host: str) -> bool:
    return any(host == s or host.endswith("." + s) for s in UGC_SUFFIXES)


def brand_analysis(host: str, path: str, registered_domain: str) -> dict:
    """Detect brand tokens on domains that do not belong to the brand, and typosquatting."""
    out = {"impersonated": [], "typosquat": [], "official_brand": None, "skipped": False}
    if registered_domain in REPUTABLE:
        out["skipped"] = True
        for b, ds in BRANDS.items():
            if registered_domain in ds:
                out["official_brand"] = b
        return out
    host_toks, path_toks = tokens(host), tokens(path)
    label = registered_domain.split(".")[0]
    for brand in BRANDS:
        if any(_token_matches(t, brand) for t in host_toks):
            out["impersonated"].append({"brand": brand, "where": "host"})
        elif any(_token_matches(t, brand) for t in path_toks):
            out["impersonated"].append({"brand": brand, "where": "path"})
        if len(label) >= 5 and label != brand:
            parts = [label] + [p for p in label.split("-") if len(p) >= 5]
            for p in parts:
                if brand in _variants(p) or (len(brand) >= 6 and levenshtein(p, brand) == 1):
                    out["typosquat"].append({"brand": brand, "label": p})
                    break
    return out


def matched_keywords(text: str) -> list:
    text = text.lower()
    found = [k for k in KEYWORDS if k in text]
    return [k for k in found if not any(k != o and k in o for o in found)]
