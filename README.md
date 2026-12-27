# VPhishing — Phishing Email Analysis and Investigation Platform

VPhishing is a Python-based phishing email investigation platform featuring email header analysis, URL and attachment inspection, threat intelligence enrichment, IOC correlation, automated risk scoring, and a Streamlit SOC dashboard.

**Recommended GitHub Topics:** `cybersecurity`, `phishing-analysis`, `soc`, `threat-intelligence`, `python`, `streamlit`, `incident-response`, `email-security`, `digital-forensics`, `ioc-analysis`

---

## Table of Contents

- [Project Introduction](#project-introduction)
- [Features](#features)
- [Architecture](#architecture)
- [Installation (Windows)](#installation-windows)
- [Usage Guide](#usage-guide)
- [Testing](#testing)
- [Security Precautions](#security-precautions)
- [Documentation Index](#documentation-index)

---

## Project Introduction

- **Project Name:** VPhishing
- **Short Description:** A defensive Blue Team / SOC email triage workbench built in Python and Streamlit for safely analyzing suspicious `.eml` files, correlating Indicators of Compromise (IOCs), and managing investigation cases.
- **Problem Statement:** Entry-level SOC analysts frequently receive raw `.eml` phishing reports and must safely extract headers, inspect URLs and attachments, look up reputation intelligence, and document verdicts without accidentally executing payloads or leaking private email indicators to external services.
- **Project Objectives:**
  - Automate static `.eml` inspection (headers, URLs, attachments, SHA-256 hashes, IOCs) in a safe, repeatable workflow.
  - Keep external threat intelligence lookups strictly opt-in with explicit disclosure warnings.
  - Provide persistent SQLite case management, cross-case IOC correlation, analyst verdict tracking, and exportable reports.
- **Technologies Used:** Python 3, Streamlit (ECharts visual analytics), Pandas, SQLite (`sqlite3`), `email.parser`, `tldextract` (offline public suffix extraction), `requests`, `python-dotenv`, and `unittest`.

---

## Features

- **Email Header Analysis:** Extracts `From`, `Return-Path`, `Message-ID`, `Received` hop headers, and `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), flagging sender/Return-Path domain mismatches and missing headers.
- **Sender & Domain Investigation:** Validates domain syntax and optionally queries VirusTotal v3 domain reputation when enabled by the analyst.
- **URL Analysis:** Extracts HTTP/HTTPS URLs, defangs URLs (`hxxps://example[.]com`) for safe display, performs static checks (IP-based URLs, non-HTTPS, embedded credentials, punycode `xn--`, suspicious keywords, excessive length, registered domain extraction), and integrates passive VirusTotal URL lookups.
- **Attachment Analysis:** Processes attachments purely in memory, verifies file magic bytes against extensions (`PDF`, `EXE/DLL`, `ZIP`, `RAR`, `PNG`, `JPEG`, `ELF`, `GIF`, `GZIP`), detects double extensions, calculates `SHA-256` hashes, and queries VirusTotal by hash only (never uploading attachments).
- **VirusTotal & URLScan Integration:** Optional external lookups with timeout, HTTP `429` rate-limit, `401/403` auth, `404` missing-report, and malformed-JSON handling. URLScan active submissions default to `private` visibility and require explicit per-URL analyst confirmation.
- **IOC Extraction, Enrichment & Correlation:** Extracts URLs, domains, IPv4 addresses, email addresses, and SHA-256 hashes; enriches each indicator with source, reputation, provider, and detection metadata; and correlates shared indicators across multiple cases in SQLite.
- **Automated Risk Scoring:** Transparent rule-based scoring (`0–100`) with severity tiers (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and explicit reasoning.
- **SQLite Case Management & Analyst Verdicts:** Persists cases under unique `CASE-YYYYMMDD-XXXXXXXX` IDs in `data/vphishing_cases.db`, supporting analyst verdict updates (`Pending analyst review`, `Benign`, `Suspicious`, `Malicious`, `Inconclusive`) and triage notes.
- **SOC Dashboard & Reports:** Interactive Streamlit dashboard with KPI metrics, 5 analytics charts, case search/filtering/sorting, IOC filtering, CSV-formula-safe (`CWE-1236`) exports, and structured JSON investigation reports.
- **Security Controls:** 10 MB upload limit, `.eml` / MIME / RFC 5322 validation, path-traversal rejection, ephemeral `tempfile` handling, rotating audit logging (`logs/vphishing.log`) without secrets or raw email bodies, and optional OIDC authentication (`st.login()`).

---

## Architecture

```mermaid
flowchart LR
    A[Email Upload .eml] --> B[Validation]
    B --> C[Header Analysis]
    C --> D[URL Analysis]
    D --> E[Attachment Analysis]
    E --> F[IOC Extraction]
    F --> G[Threat Intelligence]
    G --> H[Risk Scoring]
    H --> I[Case Storage SQLite]
    I --> J[SOC Dashboard]
    J --> K[Report Generation]
```

### Main Python Modules

| Module | Responsibility |
|---|---|
| `app.py` | Streamlit SOC dashboard, OIDC/local access control, KPIs, ECharts analytics, case filters, IOC tracker, and report downloads |
| `main.py` | CLI entry point (`python main.py analyze <eml>`) saving triage cases to SQLite and optional JSON reports |
| `src/case_store.py` | Upload validation, IOC format validators, SQLite persistence (`cases`, `case_iocs`), cross-case IOC correlation, structured report builder, CSV formula sanitization, and rotating logger |
| `src/email_triage.py` | End-to-end fault-isolated triage orchestrator, IOC enrichment builder, and rule-based `calculate_risk` engine |
| `src/header_analyzer.py` | Header extraction, `SPF`/`DKIM`/`DMARC` parsing, and `From` vs. `Return-Path` domain mismatch detection |
| `src/url_analyzer.py` | Static URL inspection, offline `tldextract`, `defang_url`, VirusTotal URL/domain checks, and URLScan search/explicit private submission |
| `src/attachment_analyzer.py` | In-memory attachment magic-byte verification, double-extension detection, `SHA-256` hashing, and VirusTotal hash lookup |
| `src/ioc_extractor.py` | Regex-based extraction of URLs, domains, IPv4s, emails, and SHA-256 hashes with sanitized CSV/JSON export |

*(Additional reference utilities such as `src/email_parser.py` and `src/report_generator.py` remain preserved in `src/`.)*

---

## Installation (Windows)

1. **Clone the repository and enter the project folder:**
   ```powershell
   git clone <YOUR_GITHUB_REPOSITORY_URL>
   cd VPhishing
   ```

2. **Create and activate a virtual environment:**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
   *(If PowerShell blocks script execution, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.)*

3. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

4. **Configure API keys safely (optional for offline mode):**
   ```powershell
   Copy-Item .env.example .env
   ```
   Open `.env` and add your keys (`VT_API_KEY`, `URLSCAN_API_KEY`). Both keys are optional—VPhishing runs full static triage offline when keys are omitted. Never commit `.env` or `.streamlit/secrets.toml` to Git.

5. **Run the automated test suite:**
   ```powershell
   python -m unittest discover -s tests -v
   ```

6. **Launch the Streamlit SOC dashboard:**
   ```powershell
   streamlit run app.py
   ```
   Open `http://127.0.0.1:8501` in your browser.

---

## Usage Guide

1. **Upload a phishing email sample:** Open **Email Investigation** and select a `.eml` file (up to 10 MB).
2. **Choose offline or external lookup mode:** Keep external threat intelligence unchecked for strict offline privacy, or check and confirm the disclosure notice to enable VirusTotal / URLScan queries.
3. **Review email headers:** Inspect `From`, `Return-Path`, `Received` hops, and `SPF`/`DKIM`/`DMARC` results on the **Dashboard**.
4. **Investigate suspicious URLs:** Review defanged URLs (`hxxps://...`), static flags (IP host, punycode, sensitive keywords), and optional VT/URLScan status.
5. **Examine attachments safely:** Check detected magic-byte type vs. file extension, double extensions, file size, and `SHA-256` hash.
6. **Review extracted IOCs:** Open **IOC Tracker** to filter by Case ID, IOC type, reputation, or keyword, and inspect cross-case IOC correlations.
7. **Check threat intelligence results:** Review VirusTotal detection counts (`malicious`, `suspicious`, `harmless`, `undetected`) and historical URLScan hits as supporting evidence.
8. **Review the risk score:** Examine the `0–100` score, automated priority (`LOW`–`CRITICAL`), and itemized reasons.
9. **Assign an analyst verdict & save:** In **Analyst verdict review**, choose `Benign`, `Suspicious`, `Malicious`, `Inconclusive`, or `Pending analyst review`, add triage notes, and click **Save analyst verdict** to persist to SQLite.
10. **Export the report:** Open **Reports** to download the structured SOC JSON report or export sanitized IOC CSVs from **IOC Tracker**.

---

## Testing

- **Framework:** Python built-in `unittest` (`unittest.TestCase`, `unittest.mock`, `tempfile`, plus Streamlit `AppTest`).
- **Directory:** `tests/` (`test_case_store.py`, `test_url_analyzer.py`, `test_header_analyzer.py`, `test_attachment_analyzer.py`, `test_classifier.py`, `test_email_parser.py`, `test_streamlit_app.py`).
- **Execution Command:**
  ```powershell
  python -m unittest discover -s tests -v
  ```
- **Categories Covered:** Header/auth parsing, URL extraction/defanging/inspection, attachment magic-signature & SHA-256 checks, IOC extraction & CSV formula neutralization, automated risk scoring, SQLite case persistence & cross-case correlation, input validation, mocked VirusTotal/URLScan error & rate-limit handling, and Streamlit `AppTest` navigation/upload/verdict flows.
- **Verified Results:** All **43 tests** pass cleanly using isolated temporary SQLite databases and mocked APIs without modifying `data/vphishing_cases.db`.

---

## Security Precautions

- **Never execute attachments directly:** Malware payloads (`.exe`, macro documents, HTML smuggling) must never be run on your analyst host. VPhishing hashes and inspects bytes purely in memory.
- **External APIs disclose indicators:** Querying URLs, domains, or hashes against VirusTotal or URLScan shares those indicators with third-party platforms—never enable external lookups on confidential emails without authorization.
- **Value of offline analysis:** Most initial triage signals (SPF/DKIM/DMARC failures, Return-Path mismatches, punycode/IP URLs, executable magic bytes) are detectable locally with zero external network exposure.
- **Risk scores are not proof:** Automated scores (`0–100`) and single threat-intel hits are supporting indicators only; final verdicts require human SOC analyst verification.
- **Dynamic analysis requires isolation:** Only detonate suspicious artifacts inside a network-isolated VM with snapshots (see [sandbox/README.md](sandbox/README.md)).

---

## Documentation Index

- [Architecture Documentation](docs/ARCHITECTURE.md)
- [SOC Triage Guide](docs/SOC_TRIAGE_GUIDE.md)
- [Technical Documentation](docs/TECHNICAL_DOCUMENTATION.md)
- [Deployment Guide](docs/DEPLOYMENT.md)
- [Production Readiness Checklist](docs/PRODUCTION_CHECKLIST.md)
- [Security Architecture & Checklist](SECURITY.md)
- [Sandbox VirtualBox Guide](sandbox/README.md)
- [Sample Synthetic Reports](docs/sample_reports/)
- [Reusable SOC Templates](docs/templates/)
- [Screenshots Guide](docs/screenshots/README.md)
- [Demo Script](docs/DEMO_SCRIPT.md)
- [Portfolio & Interview Prep](docs/PORTFOLIO_DESCRIPTION.md)
