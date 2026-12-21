"""Static HTML analysis. The page is parsed as TEXT only - no JavaScript is ever executed."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urlsplit, urljoin

from .urltools import ParsedURL, split_domain
from .brands import BRANDS, tokens, REPUTABLE


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self._in_title = "", False
        self.forms, self.iframes, self.metas, self.links = [], [], [], []
        self._form = None
        self.script_text = []
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self._form)
        elif tag == "input":
            t = a.get("type", "text").lower()
            if self._form is not None:
                self._form["inputs"].append(t)
            else:
                self.forms.append({"action": "", "method": "", "inputs": [t], "orphan": True})
        elif tag == "iframe":
            self.iframes.append(a)
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.metas.append(a.get("content", ""))
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script":
            self._in_script = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "form":
            self._form = None
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_title and len(self.title) < 300:
            self.title += data
        if self._in_script and sum(map(len, self.script_text)) < 100_000:
            self.script_text.append(data)


def _reg(url: str, base: str) -> str:
    try:
        host = urlsplit(urljoin(base, url)).hostname or ""
    except ValueError:
        return ""
    return split_domain(host.lower())[0] if host else ""


def analyze_html(html: str, final: ParsedURL) -> dict:
    c = _Collector()
    try:
        c.feed(html)
    except Exception:  # noqa: BLE001 - malformed HTML must not break a scan
        pass
    base = final.url
    forms = []
    for f in c.forms:
        action_reg = _reg(f["action"], base) if f["action"] else final.registered_domain
        action_abs = urljoin(base, f["action"]) if f["action"] else base
        forms.append({"action_domain": action_reg, "action_scheme": urlsplit(action_abs).scheme, "method": f["method"],
                      "has_password": "password" in f["inputs"], "input_types": sorted(set(f["inputs"]))[:10],
                      "external_action": bool(action_reg) and action_reg != final.registered_domain})
    hidden_iframes = 0
    for fr in c.iframes:
        style = fr.get("style", "").replace(" ", "").lower()
        if fr.get("hidden") is not None and "hidden" in fr or "display:none" in style or fr.get("width") in ("0", "1") or fr.get("height") in ("0", "1"):
            hidden_iframes += 1
    meta_target = None
    for m in c.metas:
        mt = re.search(r"url\s*=\s*['\"]?([^'\";]+)", m, re.I)
        if mt:
            meta_target = _reg(mt.group(1).strip(), base)
    ext = sum(1 for h in c.links if _reg(h, base) and _reg(h, base) != final.registered_domain)
    scripts = " ".join(c.script_text)
    title = " ".join(c.title.split())[:200]
    title_brands = []
    for brand, domains in BRANDS.items():
        if final.registered_domain in REPUTABLE:
            break
        if brand in tokens(title):
            title_brands.append(brand)
    return {
        "title": title, "form_count": len(forms), "forms": forms[:8],
        "has_password_field": any(f["has_password"] for f in forms),
        "external_form_action": any(f["external_action"] and f["has_password"] for f in forms) or any(f["external_action"] for f in forms),
        "insecure_form_action": any(f["action_scheme"] == "http" for f in forms if f["has_password"]),
        "iframe_count": len(c.iframes), "hidden_iframes": hidden_iframes,
        "meta_refresh_domain": meta_target,
        "meta_refresh_external": bool(meta_target) and meta_target != final.registered_domain,
        "link_count": len(c.links), "external_link_ratio": round(ext / len(c.links), 2) if c.links else 0.0,
        "right_click_disabled": bool(re.search(r"oncontextmenu\s*=\s*[\"']?\s*return\s+false|addEventListener\(\s*['\"]contextmenu", html, re.I)),
        "obfuscation_markers": len(re.findall(r"\b(eval|atob|unescape|fromCharCode)\s*\(", scripts)),
        "title_brands": title_brands, "bytes_analyzed": len(html),
    }
