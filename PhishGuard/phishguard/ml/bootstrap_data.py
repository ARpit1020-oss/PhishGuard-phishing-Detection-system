"""Synthetic BOOTSTRAP corpus generator.

IMPORTANT / HONESTY NOTE
------------------------
This environment has no internet access, so the shipped model is trained on URLs *generated* from
structural templates (legit-looking vs. phishing-looking patterns, including deliberately hard/ambiguous
cases). Metrics measured on this corpus describe how well the model learned these patterns, NOT how
it performs on real-world phishing. For production-grade accuracy run `python train_model.py` with
real data (PhishTank/OpenPhish for phishing, Tranco for legitimate sites) - see README.
"""
from __future__ import annotations

import random
import string

from ..scanner.brands import BRANDS, SUSPICIOUS_TLDS, UGC_SUFFIXES

WORDS = ("blue green river stone market garden pixel cloud north south east west alpha delta omega sun moon star "
         "forest ocean mountain coffee book travel health music sport news tech code data learn school city green "
         "fresh happy bright smart quick prime global metro urban rural craft studio design photo video game art "
         "home house food bake tea wine farm field energy solar motor auto bike train flight hotel resort bank trust "
         "capital fund shop store deal mart outlet fashion style beauty care clinic dental legal law media press").split()
PATH_WORDS = ("about contact products blog news article post category tag page docs help faq pricing team careers "
              "events gallery download support terms privacy search item view details profile settings dashboard "
              "cart checkout orders account login signin register").split()
PHISH_KW = ["login", "signin", "verify", "secure", "account", "update", "confirm", "banking", "password", "wallet",
            "billing", "suspend", "unlock", "recover", "validate", "alert", "limited", "support", "refund", "payment"]
LEGIT_TLDS = ["com"] * 14 + ["org"] * 3 + ["net"] * 2 + ["in", "co.uk", "io", "edu", "de", "ca", "co.in", "gov", "info", "us"]
PHISH_TLDS = list(SUSPICIOUS_TLDS) * 2 + ["com"] * 14 + ["net", "org", "info", "online", "site", "live", "shop", "club", "ru", "cn", "biz", "co"]
FREE_HOSTS = sorted(UGC_SUFFIXES - {"sites.google.com", "docs.google.com", "drive.google.com", "storage.googleapis.com", "forms.gle"})


def _rs(r, n, alphabet=string.ascii_lowercase):
    return "".join(r.choice(alphabet) for _ in range(n))


def _name(r):
    n = r.choice(WORDS)
    if r.random() < 0.35:
        n += r.choice(["", "-"]) + r.choice(WORDS)
    return n


def _slug(r, k=None):
    return "-".join(r.choice(WORDS) for _ in range(k or r.randint(2, 6)))


def _legit(r):
    if r.random() < 0.22:  # real brand domain, including legit login/account pages
        brand = r.choice(list(BRANDS))
        dom = r.choice(BRANDS[brand])
        host = r.choice(["www.", "", "accounts.", "login.", "secure.", "support.", "mail."]) + dom
        path = r.choice(["/", "/login", "/signin", "/account/security", "/help/" + _slug(r, 2), "/" + r.choice(PATH_WORDS) + "/" + r.choice(PATH_WORDS), "/v2/identifier?service=mail&continue=https%3A%2F%2Fmail." + dom])
        return "https://" + host + path
    host = r.choice(["www.", "", "blog.", "shop.", "docs.", "news."]) + _name(r) + "." + r.choice(LEGIT_TLDS)
    path = "/" + "/".join(r.choice(PATH_WORDS) if r.random() < .5 else _slug(r) for _ in range(r.choice([0, 1, 1, 2, 3, 4])))
    if r.random() < 0.3:
        path += f"?id={r.randint(1, 99999)}&ref={r.choice(PATH_WORDS)}"
    if r.random() < 0.12:
        path += "/" + _slug(r, 8) + ".html"
    return r.choices(["https://", "http://"], [0.88, 0.12])[0] + host + path


def _phish(r):
    brand = r.choice(list(BRANDS))
    kw = lambda: r.choice(PHISH_KW)  # noqa: E731
    tld = r.choice(PHISH_TLDS)
    scheme = r.choices(["http://", "https://"], [0.55, 0.45])[0]
    kind = r.choices(range(11), [14, 12, 8, 9, 3, 8, 9, 8, 2, 3, 24])[0]
    if kind == 0:
        return f"{scheme}{brand}-{kw()}-{kw()}.{tld}/{kw()}"
    if kind == 1:
        return f"{scheme}{brand}.com.{_name(r)}-{kw()}.{tld}/{kw()}/{_rs(r, 8)}.php"
    if kind == 2:
        ip = ".".join(str(r.randint(1, 254)) for _ in range(4))
        return f"http://{ip}/{r.choice(['bank', brand, 'secure'])}/{kw()}.php?id={_rs(r, 10, string.hexdigits.lower())}"
    if kind == 3:
        subs = ".".join(kw() for _ in range(r.randint(2, 4)))
        return f"{scheme}{subs}.{_name(r)}.{tld}/{kw()}?session={_rs(r, 24, string.hexdigits.lower())}"
    if kind == 4:
        return f"{scheme}{brand}.com@{_name(r)}.{tld}/{kw()}"
    if kind == 5:
        b = brand.replace("o", "0", 1) if "o" in brand else brand.replace("l", "1", 1) if "l" in brand else brand + "s"
        return f"{scheme}{b}.{r.choice(['com', 'net', tld])}/{r.choice(['', kw(), 'signin'])}"
    if kind == 6:
        return f"https://{brand}-{r.choice(['support', 'help', 'secure', 'team'])}{r.randint(1, 99)}.{r.choice(FREE_HOSTS)}/{r.choice(['', kw()])}"
    if kind == 7:
        return f"{scheme}{_name(r)}.{tld}/wp-includes/{r.choice([brand, kw()])}/{kw()}/{_rs(r, 6)}.php?email={_rs(r, 6)}%40mail.com"
    if kind == 8:
        return f"https://xn--{_rs(r, 8)}-{_rs(r, 4)}.{tld}/{kw()}"
    if kind == 9:
        return f"{scheme}{_name(r)}-{kw()}.{r.choice(['com', tld])}:{r.choice([8080, 8443, 2083, 4443])}/{brand}/{kw()}"
    # hard cases: plain-looking domain, few lexical cues
    host = r.choice([_name(r), _rs(r, r.randint(6, 14))]) + "." + r.choice(["com", "net", "org", tld])
    path = r.choice(["/" + _rs(r, 10), "/" + kw(), "/wp-content/uploads/" + _rs(r, 6) + "/index.html", "/" + _slug(r, 2) + "/" + _rs(r, 5) + ".html", "/"])
    return r.choice(["http://", "https://"]) + host + path


def generate(n_each: int = 8000, seed: int = 7) -> list:
    r = random.Random(seed)
    rows = [(_legit(r), 0) for _ in range(n_each)] + [(_phish(r), 1) for _ in range(n_each)]
    r.shuffle(rows)
    return rows
