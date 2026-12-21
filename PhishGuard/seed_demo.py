"""Load SAMPLE records so the dashboard has something to show.

Each sample URL is analysed by the real engine (URL features, ML model, scoring, verdict logic). Because
these are demo records, the *network* results (DNS/TLS/WHOIS/HTTP) are illustrative values supplied here,
NOT measurements. Every record is flagged is_sample=1 and shown with a SAMPLE badge in the UI and PDF.
Hostnames under .example / 192.0.2.0/24 are reserved for documentation and cannot belong to anyone.

  python seed_demo.py          # add samples
  python seed_demo.py --reset  # remove existing samples first
"""
import sys
from datetime import datetime, timedelta, timezone

from phishguard.db import Database
from phishguard.ml.predict import PhishModel
from phishguard.scanner.engine import Scanner, StaticCollectors
from phishguard.settings import load_settings
from phishguard.utils import parse_iso

NO_INTEL = {"status": "not_configured", "providers": [{"name": "Google Safe Browsing", "status": "not_configured", "detail": "SAMPLE: not queried", "confirmed": False}]}
CLEAN_INTEL = {"status": "ok", "providers": [{"name": "Google Safe Browsing", "status": "clean", "detail": "SAMPLE value: no match", "confirmed": False}]}


def ok_net(ip, age, issuer="Example Trust CA", final=None, pw=False, ext_form=None, title="", intel=NO_INTEL, ssl="valid"):
    dns = {"status": "ok", "addresses": [ip], "ipv4": [ip], "ipv6": [], "canonical_name": None, "aliases": [], "reverse_dns": None, "blocked_addresses": [], "error": None,
           "ip_info": [{"ip": ip, "version": 4, "class": "public"}]}
    sslr = {"status": "valid", "issuer_org": issuer, "subject_cn": "sample", "days_remaining": 61, "age_days": 29, "tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "san": []} if ssl == "valid" else {"status": "not_applicable", "note": "URL uses plain HTTP."}
    forms = [{"action_domain": ext_form or "", "action_scheme": "http", "method": "post", "has_password": True, "input_types": ["password", "text"], "external_action": bool(ext_form)}] if pw else []
    content = {"title": title, "form_count": len(forms), "forms": forms, "has_password_field": pw, "external_form_action": bool(ext_form), "insecure_form_action": False,
               "iframe_count": 0, "hidden_iframes": 0, "meta_refresh_domain": None, "meta_refresh_external": False, "link_count": 8, "external_link_ratio": 0.1,
               "right_click_disabled": False, "obfuscation_markers": 0, "title_brands": [], "bytes_analyzed": 4096}
    http = {"status": "ok", "hops": [{"n": 0, "url": final or "(submitted URL)", "status_code": 200, "server": "sample"}], "final_url": final, "final_status": 200, "content": content, "tls_verification_failed": False, "downgraded_to_http": False}
    reg = {"status": "ok", "source": "SAMPLE", "created": (datetime.now(timezone.utc) - timedelta(days=age)).isoformat(), "age_days": age, "registrar": "Sample Registrar Inc.", "nameservers": ["ns1.sample.example"]}
    return {"dns": dns, "ssl": sslr, "registration": reg, "http": http, "intel": intel}


SAMPLES = [
    (9.5, "https://www.wikipedia.org/", ok_net("198.51.100.10", 8800, final="https://www.wikipedia.org/", intel=CLEAN_INTEL)),
    (8.2, "https://github.com/login", ok_net("198.51.100.20", 6900, final="https://github.com/login", pw=True, title="Sign in to GitHub", intel=CLEAN_INTEL)),
    (7.4, "http://paypal-secure-login.account-verify.example/signin?session=8f2a91c0", ok_net("203.0.113.45", 6, ssl="none", final="http://paypal-secure-login.account-verify.example/signin?session=8f2a91c0", pw=True, ext_form="collector.example", title="PayPal - Log in")),
    (6.1, "http://192.0.2.45/bank/login.php?id=3391", ok_net("192.0.2.45", 0, ssl="none", final="http://192.0.2.45/bank/login.php?id=3391", pw=True, title="Online Banking")),
    (5.0, "https://amaz0n-support-verify.example/update-payment", ok_net("203.0.113.77", 12, final="https://amaz0n-support-verify.example/update-payment", pw=True, title="Update payment method")),
    (3.3, "https://free-prize-claim.example/giveaway", ok_net("203.0.113.90", 40, final="https://free-prize-claim.example/giveaway")),
    (2.0, "https://bit.ly/3SampleXyz", {"dns": {"status": "unavailable", "error": "SAMPLE: resolver unavailable"}, "ssl": {"status": "skipped", "error": "Skipped: DNS unavailable."}, "registration": {"status": "unavailable", "error": "SAMPLE: lookup failed"}, "http": {"status": "skipped", "error": "Skipped: DNS unavailable."}, "intel": NO_INTEL}),
    (0.6, "https://paypa1.example/login", ok_net("203.0.113.101", 3, final="https://paypa1.example/login", pw=True, title="Log in")),
]


def shift(result, delta):
    def mv(s):
        return (parse_iso(s) - delta).isoformat(timespec="milliseconds") if s else s
    for k in ("initiated_at", "analysis_started_at", "completed_at"):
        result[k] = mv(result[k])
    for c in result["checks"]:
        c["started_at"], c["completed_at"] = mv(c["started_at"]), mv(c["completed_at"])
    for t in result["timeline"]:
        t["at"] = mv(t["at"])


def main():
    s = load_settings()
    db = Database(s.database_path)
    db.init()
    if "--reset" in sys.argv:
        with db.conn() as c:
            for r in c.execute("SELECT scan_id FROM scans WHERE is_sample=1").fetchall():
                db.delete_scan(r["scan_id"])
    with db.conn() as c:
        existing = c.execute("SELECT COUNT(*) n FROM scans WHERE is_sample=1").fetchone()["n"]
    if existing and "--reset" not in sys.argv:
        print(f"{existing} sample records already present (use --reset to recreate).")
        return
    sc = Scanner(s, PhishModel(s.model_dir))
    for days_ago, url, net in SAMPLES:
        r = sc.scan(url, sample=True, collectors=StaticCollectors(net))
        shift(r, timedelta(days=days_ago))
        db.save_scan(r)
        print(f"{r['status']:<10} risk={r['risk_score']:>3}  {url}")
    print("Sample records loaded (flagged as SAMPLE DATA).")


if __name__ == "__main__":
    main()
