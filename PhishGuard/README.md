# PhishGuard - Phishing Detection System

A Flask-based cybersecurity web application that analyses a URL with **machine learning + rule-based URL analysis
+ DNS + TLS verification + RDAP/WHOIS domain age + SSRF-safe redirect/content inspection + optional threat-intelligence
APIs**, stores every scan in SQLite, and produces a professional **PDF audit report**.

Verdicts: **SAFE**, **DANGER**, **SUSPICIOUS**, **UNKNOWN**. A failed or unavailable check can never produce SAFE.

---
## Please read: what is and isn't verified

* **The bundled ML model is trained on synthetic data** (the build environment had no internet). The metrics shown on
  the *Model & Sources* page therefore measure pattern learning on generated URLs - **not** real-world accuracy. For a
  real evaluation, retrain with PhishTank/OpenPhish + Tranco (see `data/README.md`). The UI states this openly.
* Detection does **not** rely on ML alone: the rule engine (brand impersonation, typosquatting, IP hosts, '@' tricks,
  abused TLDs, keywords, domain age, TLS, redirects, credential forms) and threat-intel feeds drive the verdict.
* **Tested here:** URL parsing, SSRF guards, verdict policy, DB, PDF, web workflow, and the network layer against *local*
  HTTP/TLS servers (redirects, forms, self-signed certs, SSRF redirect blocking) - 20 automated tests + a real-browser run.
* **Not tested here (no internet):** live DNS/RDAP/WHOIS/TLS against real sites and the four threat-intel APIs. The code
  is written to their documented formats and fails safe (-> "unavailable"), but **do a first-run check on your machine**
  (section 6).
* "Sample" records created by `seed_demo.py` use illustrative network data and are labelled **SAMPLE** everywhere.

---
## 1. Folder structure
```
PhishGuard/
  run.py  train_model.py  seed_demo.py  requirements.txt  setup.bat  run.bat  .env.example
  phishguard/
    __init__.py        app factory, CSRF, rate limit, security headers
    routes.py          pages + JSON API + PDF/CSV endpoints
    jobs.py            background scans with live progress
    db.py              SQLite schema + queries
    settings.py        config / .env loader
    utils.py           date formatting, status metadata
    scanner/           urltools (validation, SSRF) | brands | network (DNS, TLS, RDAP/WHOIS, redirects)
                       content (static HTML analysis) | intel (threat feeds) | engine (indicators, scoring, verdict)
    ml/                features | bootstrap_data | train | predict
    reports/pdf.py     ReportLab audit report
    templates/ static/ dashboard, scanner, result, report, history, model pages (own CSS/JS, no CDN needed)
  models/              phish_model.joblib, metrics.json
  tests/test_core.py   automated tests
```

## 2. Database
SQLite file `instance/phishguard.db`, created automatically - no server or setup needed.
Tables: `scans` (1) -> (N) `scan_findings`, `scan_checks`; (1)-(1) `scan_details` (full technical JSON);
(1)->(N) `reports` (generated PDFs); plus `activity_log`. Foreign keys with `ON DELETE CASCADE`, so deleting a scan
removes everything related (and its PDF file). Inspect with *DB Browser for SQLite* if you like.

## 3. Install & run on Windows (step by step)
1. Install **Python 3.10+** from python.org (tick **"Add python.exe to PATH"**).
2. Unzip the project, open the folder.
3. Double-click **`setup.bat`** (creates a venv, installs requirements, creates `.env`, loads sample data).
4. Double-click **`run.bat`** -> browser opens at http://127.0.0.1:5000.

Manual alternative (PowerShell):
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python seed_demo.py        # optional sample data
python run.py
```
First start may take ~30 s if your scikit-learn version differs from the bundled model (it retrains automatically).

## 4. Optional threat-intelligence keys
Copy `.env.example` to `.env` and add any of: `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`,
`PHISHTANK_API_KEY`, `URLHAUS_AUTH_KEY`. Keys stay server-side and are never displayed. A confirmed listing forces DANGER.
Without keys the report says threat-intel checks were *not configured* (it never pretends they were clean).

## 5. How the verdict is decided
`final risk = 0.6 x rule score + 0.4 x ML probability` (rule score >= 70 is never diluted; confirmed intel => >= 95).
* **DANGER** >= 65 or confirmed intel listing - **SUSPICIOUS** >= 35, or ML above its recall-tuned threshold with corroboration
* **SAFE** only with verified evidence: DNS + valid TLS + >= 2 of {domain age >= 1 yr, known reputable domain, clean intel answer},
  low risk, no high-severity finding, and not on a free/user-content host
* **UNKNOWN** otherwise (offline, DNS/RDAP failure, no evidence...)
"Confidence" is a heuristic (score distance, rule/ML agreement, share of checks completed) - not a calibrated probability.
Each finding is tagged **Verified** (measured), **Pattern** (URL-text heuristic) or **ML model** (inference).

## 6. Test every feature (checklist)
1. `python -m unittest tests.test_core -v` -> all tests pass.
2. **Dashboard** (`/`): numbers/charts match History. Run `python seed_demo.py --reset` to reload samples.
3. **Phishing detection (offline-safe):** scan `http://paypal-secure-login.verify-account.tk/signin` -> **DANGER**
   (brand impersonation, abused TLD, keywords, HTTP). Also try `http://185.23.4.5/bank/login.php` and `https://paypa1.com/login` -> DANGER.
4. **Never-safe-on-failure:** disconnect Wi-Fi and scan `https://www.google.com` -> **UNKNOWN** with the failed checks listed.
5. **Live check (online):** scan `https://www.wikipedia.org` -> expect SAFE if DNS/TLS/RDAP succeed. If RDAP is blocked on your network
   it will correctly show UNKNOWN/limited evidence. Add a free VirusTotal/Safe Browsing key for stronger evidence.
6. **Validation:** try `javascript:alert(1)`, `ftp://x.com`, `http://localhost`, an empty box -> clear error messages.
   `http://127.0.0.1` / private IPs are rejected by the SSRF guard (never fetched).
7. **Result page:** verdict, risk, confidence, scan ID, timestamp, IP, tabs (Why / Technical / Timeline), unavailable checks.
8. **Audit report** (`Audit report` button) shows sections A-G; **Download PDF** produces the branded PDF (page numbers, charts, tables).
9. **History:** search (URL/domain/IP/ID), filter by verdict, open, report, download PDF, delete (confirm dialog), Export CSV.
10. **Model & Sources:** metrics, confusion matrix, intel-provider status, verdict policy.
11. Resize the browser to phone width - sidebar becomes a drawer.

## 7. Retrain with real data
See `data/README.md`. `python train_model.py --phishtank ... --tranco ...`

## 8. Security design
Only http/https; length/char validation; IDNA normalisation; obfuscated-IP normalisation; DNS resolved and **every address
(and every redirect hop) must be public** (blocks loopback, RFC1918, link-local/cloud metadata, CGNAT, reserved); manual redirect
following (max 8); connect/read timeouts; 200 KB body cap; HTML parsed as text only (no JS executed); scanned URLs are displayed
as plain text (never clickable) and HTML-escaped; CSRF token on all state-changing requests; per-IP rate limit; CSP and security headers;
API keys never rendered. Known limits: a DNS-rebinding race between the safety check and the actual connection is theoretically possible
(mitigate by running behind an egress firewall); no GeoIP/ASN data; the reputable-domain list is intentionally small;
the app has no user login - run it locally, don't expose it to the internet as-is.
