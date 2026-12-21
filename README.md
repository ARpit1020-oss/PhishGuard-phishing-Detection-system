<div align="center">

# 🛡️ PhishGuard

**Explainable phishing-URL detection with ML, DNS/TLS/WHOIS analysis, and court-style PDF audit reports.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-RandomForest-F7931E?logo=scikitlearn&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-3-003B57?logo=sqlite&logoColor=white)
![Tests](https://img.shields.io/badge/tests-20%20passing-brightgreen)
![Security](https://img.shields.io/badge/SSRF%20%7C%20CSRF%20%7C%20CSP-hardened-blue)
![License](https://img.shields.io/badge/License-MIT-green)
<div align="center">

# 🛡️ PhishGuard

**Explainable phishing-URL detection with ML, DNS/TLS/WHOIS analysis, and court-style PDF audit reports.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-RandomForest-F7931E?logo=scikitlearn&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-3-003B57?logo=sqlite&logoColor=white)
![Tests](https://img.shields.io/badge/tests-20%20passing-brightgreen)
![Security](https://img.shields.io/badge/SSRF%20%7C%20CSRF%20%7C%20CSP-hardened-blue)
![License](https://img.shields.io/badge/License-MIT-green)

![Dashboard](docs/screenshots/dashboard.png)

</div>

---

## Table of Contents
[Overview](#overview) · [Key Features](#key-features) · [Screenshots](#screenshots) · [Tech Stack](#tech-stack) · [Architecture](#architecture--workflow) · [Installation](#installation--setup) · [Usage](#usage) · [Structure](#project-structure) · [Challenges](#challenges--solutions) · [Skills](#skills-demonstrated) · [Roadmap](#future-improvements) · [Contributing](#contributing) · [License](#license)

## Overview

Phishing is the most common entry point for account takeover and credential theft, and many detectors give a bare
"safe / unsafe" label with no justification. **PhishGuard** is a full-stack web application that analyses any URL and returns
a verdict **with evidence**: what was checked, what was found, what could *not* be verified, and why the final decision was made.

It combines a **machine-learning classifier** with a **rule-based threat engine** and **live network checks** (DNS, TLS, RDAP/WHOIS domain age,
redirect chains, static page analysis, optional threat-intelligence APIs), stores every scan in a relational database, and generates a
professional **PDF investigation report** for each one.

**Design principle: fail safe.** A scan that errors, times out, or lacks evidence is reported as **UNKNOWN**, never as SAFE.

| Verdict | Meaning |
|---|---|
| ![SAFE](https://img.shields.io/badge/SAFE-22c55e) | Positive evidence verified (valid TLS, established domain, clean intel) and no high-severity findings |
| ![DANGER](https://img.shields.io/badge/DANGER-ef4444) | Confirmed threat-intel listing, or blended risk ≥ 65 |
| ![SUSPICIOUS](https://img.shields.io/badge/SUSPICIOUS-f59e0b) | Blended risk ≥ 35, or corroborated ML flag |
| ![UNKNOWN](https://img.shields.io/badge/UNKNOWN-94a3b8) | Insufficient evidence, or checks failed or were unavailable |

## Key Features

- **Hybrid detection engine:** 36 lexical URL features → Random Forest, combined with 30+ explainable rules (brand impersonation, typosquatting, IP hosts, `@` tricks, punycode, abused TLDs, keyword stuffing).
- **Live network analysis:** DNS resolution, TLS certificate verification, RDAP/WHOIS domain age, manual redirect-chain following, static HTML inspection (credential forms, cross-domain form posts, hidden iframes, obfuscated JS markers).
- **Threat-intelligence integration (optional):** Google Safe Browsing, VirusTotal, PhishTank, URLhaus. Keys stay server-side.
- **Explainable results:** every finding is tagged **Verified** (measured), **Pattern** (heuristic), or **ML model** (inference), and unavailable checks are listed separately.
- **Real-time scan progress:** background jobs with live step-by-step progress (not a fake spinner).
- **Professional PDF audit reports:** executive summary, technical analysis, threat indicators, recommendations, timeline, final verdict, charts, risk meter, and page numbers (ReportLab).
- **Persistent history:** search, filter by verdict, open, re-download PDFs, delete (cascading), export CSV.
- **Analytics dashboard:** KPIs, 14-day trend, verdict distribution, top threat indicators, activity feed, all driven by database queries (custom SVG charts, no chart library).
- **Security-hardened:** SSRF protection on every redirect hop, CSRF tokens, rate limiting, CSP and security headers, XSS-safe rendering of attacker-controlled URLs.
- **Responsive dark UI** built with hand-written CSS (no framework dependency).

## Screenshots

### Live scan, then verdict
| Scan in progress (real step-by-step progress) | Scan result: DANGER with reasons |
|---|---|
| ![Scan progress](docs/screenshots/scan-progress.png) | ![Scan result](docs/screenshots/scan-result.png) |

### Dashboard and history
![Dashboard](docs/screenshots/dashboard.png)

| Scan history (search, filter, PDF, delete) | Model and evaluation metrics |
|---|---|
| ![History](docs/screenshots/history.png) | ![Model metrics](docs/screenshots/model-metrics.png) |

### PDF audit report and mobile view
| PDF audit report (generated per scan) | Responsive mobile layout |
|---|---|
| ![PDF report](docs/screenshots/pdf-report.png) | <img src="docs/screenshots/mobile.png" width="260" alt="Mobile view"> |

> Screenshots show **sample data** created by `seed_demo.py` (network values are illustrative and labelled SAMPLE in the app).
> **Demo video:** _add link here (Loom / YouTube)_ &nbsp;|&nbsp; **Live demo:** _add link if deployed_

## Tech Stack

| Layer | Technologies |
|---|---|
| **Backend** | Python, Flask, Jinja2, `requests`, `socket`/`ssl` (stdlib), Waitress |
| **Machine Learning** | scikit-learn (RandomForest), pandas, NumPy, joblib |
| **Database** | SQLite (6 normalised tables, foreign keys, cascading deletes, indexes) |
| **Reports** | ReportLab (Platypus, custom flowables, vector charts) |
| **Frontend** | HTML5, CSS3 (custom design system), vanilla JavaScript, inline SVG |
| **Security** | SSRF guards, CSRF, CSP, input validation, rate limiting |
| **Testing** | `unittest`, local HTTP/TLS test servers, Playwright (manual E2E) |

## Architecture & Workflow

```mermaid
flowchart LR
    U[User / Browser] -->|POST /api/scan| API[Flask API]
    API -->|validate + queue| JOB[Background Job Manager]
    JOB --> V[URL Parser & SSRF Guard]
    V --> F[Feature Extraction]
    F --> ML[ML Classifier]
    V --> DNS[DNS]
    DNS --> TLS[TLS Check]
    DNS --> HTTP[Redirects + Page Analysis]
    V --> WHO[RDAP / WHOIS]
    V --> TI[Threat Intel APIs]
    ML & TLS & HTTP & WHO & TI --> ENG[Rule Engine + Verdict Policy]
    ENG --> DB[(SQLite)]
    DB --> UI[Result Page / History / Dashboard]
    DB --> PDF[PDF Audit Report]
    U -. polls progress .-> API
```

**Pipeline (9 stages):** validate → extract features → ML score → DNS → *(TLS ∥ HTTP ∥ WHOIS ∥ threat-intel in parallel)* → score & verdict → persist.
Final risk = `0.6 × rule score + 0.4 × ML probability`; strong rule evidence is never diluted, and confirmed intel listings force ≥ 95.

## Installation & Setup

**Prerequisites:** Python 3.10+, Git.

```bash
# 1. Clone
git clone https://github.com/<your-username>/PhishGuard.git
cd PhishGuard

# 2. Create & activate a virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS / Linux

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) load clearly-labelled sample data
python seed_demo.py

# 5. Run
python run.py                  # → http://127.0.0.1:5000
```

**Windows shortcut:** run `setup.bat` once, then `run.bat`.

**Optional threat-intel keys:** copy `.env.example` → `.env` and fill in any of `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`, `PHISHTANK_API_KEY`, `URLHAUS_AUTH_KEY`. The app works without them and reports those checks as *not configured*.

**Run the tests:**
```bash
python -m unittest tests.test_core -v
```

## Usage

**In the browser:** open **Scan URL**, paste a link, and watch live progress. You land on the result page with the verdict, risk score, reasons, technical details, and a **Download PDF** button.

| Try this URL | Expected result |
|---|---|
| `http://paypal-secure-login.verify-account.tk/signin` | **DANGER**: brand impersonation, abused TLD, keywords, no HTTPS |
| `https://paypa1.com/login` | **DANGER**: typosquat of "paypal" |
| `http://185.23.4.5/bank/login.php` | **DANGER**: raw IP host + credential-style path |
| `https://www.wikipedia.org` *(online)* | **SAFE** if DNS, TLS and RDAP evidence are verified |
| any site while offline | **UNKNOWN**: failed checks are listed, never treated as safe |

**Programmatic use** (the API is session + CSRF protected):

```python
import re, time, requests

BASE = "http://127.0.0.1:5000"
s = requests.Session()
token = re.search(r'name="csrf-token" content="([^"]+)"', s.get(BASE).text).group(1)

r = s.post(f"{BASE}/api/scan", json={"url": "http://paypa1-secure-login.top/verify"},
           headers={"X-CSRF-Token": token})
scan_id = r.json()["scan_id"]

while s.get(f"{BASE}/api/scan/{scan_id}/status").json()["state"] not in ("completed", "failed"):
    time.sleep(0.5)

open("report.pdf", "wb").write(s.get(f"{BASE}/scan/{scan_id}/report.pdf").content)
```

| Endpoint | Purpose |
|---|---|
| `POST /api/scan` | Validate and queue a scan → `202 {scan_id}` |
| `GET /api/scan/<id>/status` | Live step-by-step progress |
| `GET /scan/<id>` · `/report` · `/report.pdf` | Result page · HTML audit report · PDF |
| `DELETE /api/scan/<id>` | Cascading delete (records + PDF file) |
| `GET /history?q=&status=` · `/history/export.csv` | Search, filter, export |

## Project Structure

```
PhishGuard/
├── run.py                  # entry point (Waitress / Flask)
├── train_model.py          # train / retrain the classifier
├── seed_demo.py            # load labelled SAMPLE records
├── requirements.txt
├── phishguard/
│   ├── __init__.py         # app factory: CSRF, rate limit, security headers
│   ├── routes.py           # pages + JSON API + PDF/CSV endpoints
│   ├── jobs.py             # background scans with live progress
│   ├── db.py               # schema + queries
│   ├── scanner/
│   │   ├── urltools.py     # validation, normalisation, SSRF guards
│   │   ├── network.py      # DNS, TLS, RDAP/WHOIS, redirect following
│   │   ├── content.py      # static HTML analysis (no JS execution)
│   │   ├── intel.py        # threat-intelligence clients
│   │   ├── brands.py       # brand / typosquat / reference data
│   │   └── engine.py       # indicators, scoring, verdict policy
│   ├── ml/                 # features, training, prediction
│   ├── reports/pdf.py      # ReportLab audit report
│   ├── templates/          # Jinja2 pages
│   └── static/             # CSS + JS (charts written from scratch)
├── models/                 # trained model + metrics.json
├── tests/test_core.py      # 20 automated tests
└── docs/screenshots/
```

## Challenges & Solutions

| Challenge | Solution |
|---|---|
| **Detectors that say "safe" when a check fails** | Designed a four-state verdict policy. SAFE requires *verified positive evidence*; any failed lookup yields UNKNOWN. Covered by automated tests. |
| **SSRF risk from fetching attacker-supplied URLs** | Resolve DNS first, require **every** address to be public, follow redirects manually and re-validate **each hop**, cap redirects, body size and timeouts, never execute scripts. Tested against a local server redirecting to the cloud-metadata IP. |
| **Distinguishing "domain doesn't exist" from "resolver is down"** | Mapped `getaddrinfo` error codes (including Windows-specific ones) to separate `nxdomain` vs `unavailable` states so reports stay truthful. |
| **ML false positives on bare, harmless URLs** | A lone ML flag now needs rule-based corroboration (or very high probability) before it can set a verdict; reputable domains dampen ML weight. |
| **Phishing misses are costlier than false alarms** | Chose the decision threshold on a validation split to keep **phishing recall ≥ 95 %**, and report false-negative rate explicitly. |
| **Brand impersonation without lots of false positives** | Token-based matching with affix rules (so `purchase.com` ≠ `chase`), homoglyph normalisation (`paypa1`), and edit-distance checks, applied only to non-official domains. |
| **Bugs found by testing, not by luck** | Integration tests exposed a crash when checking TLS on raw-IP hosts and a deleted scan that remained viewable. Both fixed with regression tests. Visual inspection of rendered PDFs caught overlapping text. |
| **Displaying malicious URLs safely** | URLs are HTML-escaped, shown as non-clickable text, and protected by a strict CSP; CSV export guards against formula injection. |

## Skills Demonstrated

**Cybersecurity:** phishing detection · SSRF mitigation · CSRF protection · CSP · threat intelligence integration · TLS/PKI validation · DNS & RDAP/WHOIS analysis · secure-by-default design · OWASP-aware development
**Machine learning:** feature engineering · Random Forest · precision / recall / F1 / confusion matrix · recall-oriented threshold tuning · model versioning & auto-retrain · honest evaluation
**Backend:** Flask app factory · REST API design · concurrent jobs (thread pools) · rate limiting · error handling · input validation
**Data:** relational schema design · foreign keys & cascades · indexing · aggregate analytics queries
**Frontend:** responsive UI · design system in plain CSS · custom SVG charts · accessible, progressive enhancement
**Engineering practice:** unit & integration testing · test servers for network code · documentation · reproducible setup · Git

## Future Improvements

- [ ] Train on real datasets (PhishTank / OpenPhish + Tranco) and publish a benchmark
- [ ] Page-content NLP and screenshot/visual-similarity brand detection
- [ ] Browser extension for one-click scanning
- [ ] User accounts, API keys, and per-user history
- [ ] Docker image and CI (GitHub Actions: tests + linting)
- [ ] PostgreSQL option and a task queue (Celery/RQ) for scale
- [ ] GeoIP/ASN enrichment and passive-DNS history
- [ ] Pin connections to validated IPs to close the DNS-rebinding window

## Impact Highlights

- Built an end-to-end security product (UI → API → ML → DB → PDF) in a single, tested codebase of ~60 files.
- Delivered **explainable** verdicts: each decision lists verified findings, heuristic signals, model inference, and the checks that could not be completed.
- Implemented defence-in-depth against SSRF, CSRF, XSS and CSV injection, validated by automated tests.
- Parallelised four network checks per scan with live progress reporting.
- Automated report generation: a multi-page, branded PDF per scan, with charts and a full timeline.

## Model Evaluation Note

The bundled model is trained on a **synthetic bootstrap corpus** because it was built without internet access, so its metrics demonstrate the pipeline, **not** real-world accuracy.
To retrain on real data: `python train_model.py --phishtank verified_online.csv --tranco top-1m.csv` (see [`data/README.md`](data/README.md)).
Verdicts rely on the rule engine and live checks as well as ML, and the UI states this limitation openly.

## Contributing

Contributions are welcome.

1. Fork the repository and create a branch: `git checkout -b feature/your-feature`
2. Make your changes and add tests for new behaviour
3. Run `python -m unittest tests.test_core -v` and make sure everything passes
4. Commit with a clear message and open a Pull Request describing the change

Please do **not** commit API keys, `.env` files, or real phishing payloads. Report security issues privately via the repository's *Security* tab.

## License

Released under the [MIT License](LICENSE).

## Disclaimer

PhishGuard is an educational and defensive-security project. Automated analysis can produce false positives and false negatives; verify critical decisions independently.

---
<div align="center">Built by <b>YOUR NAME</b> · <a href="https://www.linkedin.com/in/your-profile">LinkedIn</a> · <a href="https://github.com/your-username">GitHub</a></div>

![Dashboard](docs/screenshots/dashboard.png)

</div>

---

## Table of Contents
[Overview](#overview) · [Key Features](#key-features) · [Tech Stack](#tech-stack) · [Architecture](#architecture--workflow) · [Installation](#installation--setup) · [Usage](#usage) · [Structure](#project-structure) · [Challenges](#challenges--solutions) · [Skills](#skills-demonstrated) · [Roadmap](#future-improvements) · [Screenshots](#screenshots) · [Contributing](#contributing) · [License](#license)

## Overview

Phishing is the most common entry point for account takeover and credential theft, and many detectors give a bare
"safe / unsafe" label with no justification. **PhishGuard** is a full-stack web application that analyses any URL and returns
a verdict **with evidence**: what was checked, what was found, what could *not* be verified, and why the final decision was made.

It combines a **machine-learning classifier** with a **rule-based threat engine** and **live network checks** (DNS, TLS, RDAP/WHOIS domain age,
redirect chains, static page analysis, optional threat-intelligence APIs), stores every scan in a relational database, and generates a
professional **PDF investigation report** for each one.

**Design principle: fail safe.** A scan that errors, times out, or lacks evidence is reported as **UNKNOWN**, never as SAFE.

| Verdict | Meaning |
|---|---|
| ![SAFE](https://img.shields.io/badge/SAFE-22c55e) | Positive evidence verified (valid TLS, established domain, clean intel) and no high-severity findings |
| ![DANGER](https://img.shields.io/badge/DANGER-ef4444) | Confirmed threat-intel listing, or blended risk ≥ 65 |
| ![SUSPICIOUS](https://img.shields.io/badge/SUSPICIOUS-f59e0b) | Blended risk ≥ 35, or corroborated ML flag |
| ![UNKNOWN](https://img.shields.io/badge/UNKNOWN-94a3b8) | Insufficient evidence, or checks failed or were unavailable |

## Key Features

- **Hybrid detection engine:** 36 lexical URL features → Random Forest, combined with 30+ explainable rules (brand impersonation, typosquatting, IP hosts, `@` tricks, punycode, abused TLDs, keyword stuffing).
- **Live network analysis:** DNS resolution, TLS certificate verification, RDAP/WHOIS domain age, manual redirect-chain following, static HTML inspection (credential forms, cross-domain form posts, hidden iframes, obfuscated JS markers).
- **Threat-intelligence integration (optional):** Google Safe Browsing, VirusTotal, PhishTank, URLhaus. Keys stay server-side.
- **Explainable results:** every finding is tagged **Verified** (measured), **Pattern** (heuristic), or **ML model** (inference), and unavailable checks are listed separately.
- **Real-time scan progress:** background jobs with live step-by-step progress (not a fake spinner).
- **Professional PDF audit reports:** executive summary, technical analysis, threat indicators, recommendations, timeline, final verdict, charts, risk meter, and page numbers (ReportLab).
- **Persistent history:** search, filter by verdict, open, re-download PDFs, delete (cascading), export CSV.
- **Analytics dashboard:** KPIs, 14-day trend, verdict distribution, top threat indicators, activity feed, all driven by database queries (custom SVG charts, no chart library).
- **Security-hardened:** SSRF protection on every redirect hop, CSRF tokens, rate limiting, CSP and security headers, XSS-safe rendering of attacker-controlled URLs.
- **Responsive dark UI** built with hand-written CSS (no framework dependency).

## Tech Stack

| Layer | Technologies |
|---|---|
| **Backend** | Python, Flask, Jinja2, `requests`, `socket`/`ssl` (stdlib), Waitress |
| **Machine Learning** | scikit-learn (RandomForest), pandas, NumPy, joblib |
| **Database** | SQLite (6 normalised tables, foreign keys, cascading deletes, indexes) |
| **Reports** | ReportLab (Platypus, custom flowables, vector charts) |
| **Frontend** | HTML5, CSS3 (custom design system), vanilla JavaScript, inline SVG |
| **Security** | SSRF guards, CSRF, CSP, input validation, rate limiting |
| **Testing** | `unittest`, local HTTP/TLS test servers, Playwright (manual E2E) |

## Architecture & Workflow

```mermaid
flowchart LR
    U[User / Browser] -->|POST /api/scan| API[Flask API]
    API -->|validate + queue| JOB[Background Job Manager]
    JOB --> V[URL Parser & SSRF Guard]
    V --> F[Feature Extraction]
    F --> ML[ML Classifier]
    V --> DNS[DNS]
    DNS --> TLS[TLS Check]
    DNS --> HTTP[Redirects + Page Analysis]
    V --> WHO[RDAP / WHOIS]
    V --> TI[Threat Intel APIs]
    ML & TLS & HTTP & WHO & TI --> ENG[Rule Engine + Verdict Policy]
    ENG --> DB[(SQLite)]
    DB --> UI[Result Page / History / Dashboard]
    DB --> PDF[PDF Audit Report]
    U -. polls progress .-> API
```

**Pipeline (9 stages):** validate → extract features → ML score → DNS → *(TLS ∥ HTTP ∥ WHOIS ∥ threat-intel in parallel)* → score & verdict → persist.
Final risk = `0.6 × rule score + 0.4 × ML probability`; strong rule evidence is never diluted, and confirmed intel listings force ≥ 95.

## Installation & Setup

**Prerequisites:** Python 3.10+, Git.

```bash
# 1. Clone
git clone https://github.com/<your-username>/PhishGuard.git
cd PhishGuard

# 2. Create & activate a virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS / Linux

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) load clearly-labelled sample data
python seed_demo.py

# 5. Run
python run.py                  # → http://127.0.0.1:5000
```

**Windows shortcut:** run `setup.bat` once, then `run.bat`.

**Optional threat-intel keys:** copy `.env.example` → `.env` and fill in any of `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`, `PHISHTANK_API_KEY`, `URLHAUS_AUTH_KEY`. The app works without them and reports those checks as *not configured*.

**Run the tests:**
```bash
python -m unittest tests.test_core -v
```

## Usage

**In the browser:** open **Scan URL**, paste a link, and watch live progress. You land on the result page with the verdict, risk score, reasons, technical details, and a **Download PDF** button.

| Try this URL | Expected result |
|---|---|
| `http://paypal-secure-login.verify-account.tk/signin` | **DANGER**: brand impersonation, abused TLD, keywords, no HTTPS |
| `https://paypa1.com/login` | **DANGER**: typosquat of "paypal" |
| `http://185.23.4.5/bank/login.php` | **DANGER**: raw IP host + credential-style path |
| `https://www.wikipedia.org` *(online)* | **SAFE** if DNS, TLS and RDAP evidence are verified |
| any site while offline | **UNKNOWN**: failed checks are listed, never treated as safe |

**Programmatic use** (the API is session + CSRF protected):

```python
import re, time, requests

BASE = "http://127.0.0.1:5000"
s = requests.Session()
token = re.search(r'name="csrf-token" content="([^"]+)"', s.get(BASE).text).group(1)

r = s.post(f"{BASE}/api/scan", json={"url": "http://paypa1-secure-login.top/verify"},
           headers={"X-CSRF-Token": token})
scan_id = r.json()["scan_id"]

while s.get(f"{BASE}/api/scan/{scan_id}/status").json()["state"] not in ("completed", "failed"):
    time.sleep(0.5)

open("report.pdf", "wb").write(s.get(f"{BASE}/scan/{scan_id}/report.pdf").content)
```

| Endpoint | Purpose |
|---|---|
| `POST /api/scan` | Validate and queue a scan → `202 {scan_id}` |
| `GET /api/scan/<id>/status` | Live step-by-step progress |
| `GET /scan/<id>` · `/report` · `/report.pdf` | Result page · HTML audit report · PDF |
| `DELETE /api/scan/<id>` | Cascading delete (records + PDF file) |
| `GET /history?q=&status=` · `/history/export.csv` | Search, filter, export |

## Project Structure

```
PhishGuard/
├── run.py                  # entry point (Waitress / Flask)
├── train_model.py          # train / retrain the classifier
├── seed_demo.py            # load labelled SAMPLE records
├── requirements.txt
├── phishguard/
│   ├── __init__.py         # app factory: CSRF, rate limit, security headers
│   ├── routes.py           # pages + JSON API + PDF/CSV endpoints
│   ├── jobs.py             # background scans with live progress
│   ├── db.py               # schema + queries
│   ├── scanner/
│   │   ├── urltools.py     # validation, normalisation, SSRF guards
│   │   ├── network.py      # DNS, TLS, RDAP/WHOIS, redirect following
│   │   ├── content.py      # static HTML analysis (no JS execution)
│   │   ├── intel.py        # threat-intelligence clients
│   │   ├── brands.py       # brand / typosquat / reference data
│   │   └── engine.py       # indicators, scoring, verdict policy
│   ├── ml/                 # features, training, prediction
│   ├── reports/pdf.py      # ReportLab audit report
│   ├── templates/          # Jinja2 pages
│   └── static/             # CSS + JS (charts written from scratch)
├── models/                 # trained model + metrics.json
├── tests/test_core.py      # 20 automated tests
└── docs/screenshots/
```

## Challenges & Solutions

| Challenge | Solution |
|---|---|
| **Detectors that say "safe" when a check fails** | Designed a four-state verdict policy. SAFE requires *verified positive evidence*; any failed lookup yields UNKNOWN. Covered by automated tests. |
| **SSRF risk from fetching attacker-supplied URLs** | Resolve DNS first, require **every** address to be public, follow redirects manually and re-validate **each hop**, cap redirects, body size and timeouts, never execute scripts. Tested against a local server redirecting to the cloud-metadata IP. |
| **Distinguishing "domain doesn't exist" from "resolver is down"** | Mapped `getaddrinfo` error codes (including Windows-specific ones) to separate `nxdomain` vs `unavailable` states so reports stay truthful. |
| **ML false positives on bare, harmless URLs** | A lone ML flag now needs rule-based corroboration (or very high probability) before it can set a verdict; reputable domains dampen ML weight. |
| **Phishing misses are costlier than false alarms** | Chose the decision threshold on a validation split to keep **phishing recall ≥ 95 %**, and report false-negative rate explicitly. |
| **Brand impersonation without lots of false positives** | Token-based matching with affix rules (so `purchase.com` ≠ `chase`), homoglyph normalisation (`paypa1`), and edit-distance checks, applied only to non-official domains. |
| **Bugs found by testing, not by luck** | Integration tests exposed a crash when checking TLS on raw-IP hosts and a deleted scan that remained viewable. Both fixed with regression tests. Visual inspection of rendered PDFs caught overlapping text. |
| **Displaying malicious URLs safely** | URLs are HTML-escaped, shown as non-clickable text, and protected by a strict CSP; CSV export guards against formula injection. |

## Skills Demonstrated

**Cybersecurity:** phishing detection · SSRF mitigation · CSRF protection · CSP · threat intelligence integration · TLS/PKI validation · DNS & RDAP/WHOIS analysis · secure-by-default design · OWASP-aware development
**Machine learning:** feature engineering · Random Forest · precision / recall / F1 / confusion matrix · recall-oriented threshold tuning · model versioning & auto-retrain · honest evaluation
**Backend:** Flask app factory · REST API design · concurrent jobs (thread pools) · rate limiting · error handling · input validation
**Data:** relational schema design · foreign keys & cascades · indexing · aggregate analytics queries
**Frontend:** responsive UI · design system in plain CSS · custom SVG charts · accessible, progressive enhancement
**Engineering practice:** unit & integration testing · test servers for network code · documentation · reproducible setup · Git

## Future Improvements

- [ ] Train on real datasets (PhishTank / OpenPhish + Tranco) and publish a benchmark
- [ ] Page-content NLP and screenshot/visual-similarity brand detection
- [ ] Browser extension for one-click scanning
- [ ] User accounts, API keys, and per-user history
- [ ] Docker image and CI (GitHub Actions: tests + linting)
- [ ] PostgreSQL option and a task queue (Celery/RQ) for scale
- [ ] GeoIP/ASN enrichment and passive-DNS history
- [ ] Pin connections to validated IPs to close the DNS-rebinding window

## Screenshots

| Scan progress (live) | Scan result |
|---|---|
| ![Progress](docs/screenshots/scan-progress.png) | ![Result](docs/screenshots/scan-result.png) |

| Scan history | Model & metrics |
|---|---|
| ![History](docs/screenshots/history.png) | ![Model](docs/screenshots/model-metrics.png) |

| PDF audit report | Mobile |
|---|---|
| ![PDF](docs/screenshots/pdf-report.png) | ![Mobile](docs/screenshots/mobile.png) |

> Screenshots show **sample data** created by `seed_demo.py` (network values are illustrative and labelled SAMPLE in the app).
> 🎥 **Demo video:** _add a link here (e.g. Loom / YouTube)_ · **Live demo:** _add link if deployed_

## Impact Highlights

- Built an end-to-end security product (UI → API → ML → DB → PDF) in a single, tested codebase of ~60 files.
- Delivered **explainable** verdicts: each decision lists verified findings, heuristic signals, model inference, and the checks that could not be completed.
- Implemented defence-in-depth against SSRF, CSRF, XSS and CSV injection, validated by automated tests.
- Parallelised four network checks per scan with live progress reporting.
- Automated report generation: a multi-page, branded PDF per scan, with charts and a full timeline.

## Model Evaluation Note

The bundled model is trained on a **synthetic bootstrap corpus** because it was built without internet access, so its metrics demonstrate the pipeline, **not** real-world accuracy.
To retrain on real data: `python train_model.py --phishtank verified_online.csv --tranco top-1m.csv` (see [`data/README.md`](data/README.md)).
Verdicts rely on the rule engine and live checks as well as ML, and the UI states this limitation openly.

## Contributing

Contributions are welcome.

1. Fork the repository and create a branch: `git checkout -b feature/your-feature`
2. Make your changes and add tests for new behaviour
3. Run `python -m unittest tests.test_core -v` and make sure everything passes
4. Commit with a clear message and open a Pull Request describing the change

Please do **not** commit API keys, `.env` files, or real phishing payloads. Report security issues privately via the repository's *Security* tab.

## License

Released under the [MIT License](LICENSE).

## Disclaimer

PhishGuard is an educational and defensive-security project. Automated analysis can produce false positives and false negatives; verify critical decisions independently.

---
<div align="center">Built by <b>YOUR NAME</b> · <a href="https://www.linkedin.com/in/your-profile">LinkedIn</a> · <a href="https://github.com/your-username">GitHub</a></div>
