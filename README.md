# VPhishing — Phishing Email Analysis & Threat Intelligence Platform

**VPhishing** is a modular, defensive Blue Team / SOC email triage platform built in Python and Flask. It safely parses suspicious `.eml` files, inspects email headers and authentication alignment (`SPF`, `DKIM`, `DMARC`), analyzes URLs and attachments statically without execution, extracts and tracks Indicators of Compromise (IOCs), integrates optionally with VirusTotal API v3 and URLScan.io, and generates explainable investigation reports.

---

## Project Objectives

- Automate initial Level-1 / Level-2 SOC phishing email triage safely on a local workstation.
- Provide **evidence-based, explainable classifications** (`Benign`, `Suspicious`, `Malicious`, `Inconclusive`) instead of opaque black-box labels.
- Separate **confirmed external threat intelligence** from **heuristic indicators** and avoid penalizing missing headers as automatic malicious proof.
- Enforce defensive handling: never execute attachments, never auto-fetch suspicious URLs, and never leak secrets or private email data to third-party APIs without explicit analyst approval.

---

## Features

- **`.eml` Email Parser (`src/email_parser.py`):** Extracts sender, recipients, CC, subject, date, `Message-ID`, multi-value headers, plain-text and HTML bodies, anchor links, URLs, and attachment metadata/hashes.
- **Header & Authentication Analyzer (`src/header_analyzer.py`):** Evaluates `SPF`, `DKIM`, and `DMARC` results, detects `Reply-To` / `Return-Path` mismatches, display-name spoofing, SMTP relay IPs, and supports opt-in live DNS lookups (`MX`, `SPF`, `DMARC`).
- **Static URL Analyzer (`src/url_analyzer.py`):** Detects IP-based URLs, URL shorteners, high-abuse TLDs, punycode (`xn--`), lookalike/homoglyph brand domains, `@` userinfo obfuscation, anchor text mismatches, and automatically **defangs** URLs (`hxxps://example[.]com`).
- **Static Attachment Analyzer (`src/attachment_analyzer.py`):** Inspects attachments in memory only—computes SHA-256 hashes, verifies MIME/magic-byte consistency (`MZ`, `%PDF-`, `PK`, `OLE2`), detects double extensions (e.g., `invoice.pdf.exe`), macro archives (`vbaProject.bin`), and HTML smuggling markers.
- **Threat Intelligence Client (`src/threat_intel.py`):** Integrates VirusTotal v3 (hash, URL, domain) and URLScan.io (search + explicit opt-in private submission) with timeouts, rate-limit handling, and offline-safe operation without fabricating data.
- **IOC Extractor & Persistence (`src/ioc_extractor.py`, `src/database.py`):** Extracts and deduplicates `ip`, `domain`, `url`, `email`, and `sha256` indicators into SQLite (`data/vphishing.db`) and `data/ioc_tracker.csv`.
- **Explainable Classifier (`src/classifier.py`):** Rule-based transparent scoring with score breakdowns and explicit support for `Inconclusive` verdicts.
- **Report Generator (`src/report_generator.py`):** Exports `JSON`, `CSV`, and HTML-escaped standalone investigation reports.
- **SOC Web Dashboard (`app.py`):** Dark-theme Bootstrap 5 + Chart.js dashboard for uploading `.eml` files, reviewing verdicts, browsing investigation history, filtering IOCs, and exporting reports.

---

## Architecture

```mermaid
flowchart TD
    A[Analyst Uploads .eml / CLI Input] --> B[Email Parser]
    B --> C[Header Analyzer]
    B --> D[URL Analyzer]
    B --> E[Static Attachment Analyzer]
    C --> F{Analyst Approves External Intel?}
    D --> F
    E --> F
    F -- Yes & Keys Set --> G[VirusTotal v3 & URLScan.io]
    F -- No / Offline Mode --> H[Offline Static Mode]
    G --> I[Explainable Classifier]
    H --> I
    C --> J[IOC Extractor]
    D --> J
    E --> J
    G --> J
    I --> K[Report Generator: JSON / CSV / HTML]
    J --> L[(SQLite & ioc_tracker.csv)]
    K --> L
    L --> M[Flask SOC Dashboard]
```

---

## Technology Stack

- **Backend:** Python 3, Flask, SQLite (`sqlite3`), `email` (`email.parser`, `email.policy`), `requests`, `python-dotenv`, `beautifulsoup4`, `tldextract`, `dnspython`
- **Frontend:** HTML5, CSS3, Bootstrap 5, JavaScript, Chart.js
- **Testing:** `pytest` (unit + mocked API + Flask integration tests)

---

## Windows Setup Instructions (PowerShell)

1. **Clone or open the repository:**
   ```powershell
   cd C:\Users\Lenovo\Desktop\VPhishing
   ```

2. **Create and activate a virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   *(If PowerShell blocks script execution, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.)*

3. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

4. **Configure environment variables (optional for offline mode):**
   ```powershell
   Copy-Item .env.example .env
   ```
   Edit `.env` with your keys:
   ```env
   VT_API_KEY=your_virustotal_api_key
   URLSCAN_API_KEY=your_urlscan_api_key
   SECRET_KEY=replace_with_a_random_secret
   ```
   > **Security Note:** `.env` is listed in `.gitignore`. Never commit API keys or real phishing samples.

---

## Running the Application

### 1. Start the Flask SOC Web Dashboard
```powershell
python app.py
```
Open `http://127.0.0.1:5000` in your browser.

### 2. Run CLI Analysis on an `.eml` File
```powershell
python main.py analyze samples\phishing\test_email.eml --export all
```
Optional flags:
- `--external-intel` — Explicitly permit passive VirusTotal / URLScan.io lookups using `.env` keys.
- `--submit-urlscan` — Explicitly permit private URLScan.io scan submission if no existing scan exists.
- `--dns-lookup` — Perform live DNS checks for sender `MX`, `SPF`, and `DMARC` TXT records.

---

## Testing

All tests use synthetic `.eml` data and mocked API responses (zero live network requests):

```powershell
pytest -v
```

---

## Sample Investigation (`samples/phishing/test_email.eml`)

Analyzing the included synthetic sample `samples/phishing/test_email.eml` in offline mode:
- **Metadata:** `From: security@example.com` → `To: analyst@example.com`, Subject: `Urgent Account Verification`
- **Authentication:** `SPF=missing`, `DKIM=missing`, `DMARC=missing`
- **URLs Extracted:** `hxxps://example[.]com/verify` (flagged for credential-lure keyword `verify`)
- **Attachments:** None
- **Verdict:** `Inconclusive` (missing authentication headers + weak lure/keyword indicators without external confirmation—demonstrating that VPhishing does not falsely label ambiguous samples as `Malicious`).

---

## Screenshots

- **SOC Dashboard (`/dashboard`):** Displays KPI cards (Total, Malicious, Suspicious, Benign, Inconclusive), Chart.js threat distribution chart, drag-and-drop `.eml` uploader, IOC counts, and recent investigations.
- **Email Analysis & Report View (`/analyze`, `/report/<id>`):** Displays header authentication badges, defanged URL table, static attachment SHA-256 inspection, escaped body preview, extracted IOCs, and JSON/CSV/HTML export buttons.

*(Run `python app.py` and visit `http://127.0.0.1:5000/dashboard` to view the live interface.)*

---

## Limitations

- **Static Analysis Only:** Does not detonate attachments or execute macros/scripts. See [sandbox/README.md](sandbox/README.md) for VirtualBox dynamic analysis isolation procedures.
- **Passive Header Reliance:** Relies on `Authentication-Results` / `Received-SPF` headers present in the `.eml` unless `--dns-lookup` is enabled.
- **URL Redirects:** Does not automatically follow HTTP redirects to protect the analyst workstation from drive-by payloads or tracking beacons.

---

## Future Improvements

- DKIM cryptographic signature verification against live selector TXT records.
- YARA rule scanning for static attachment payloads in memory.
- Multi-analyst authentication and role-based access control for shared SOC deployments.
- STIX/TAXII export format for SIEM / SOAR ingestion.

---

## Disclaimer

VPhishing is intended strictly for **defensive cybersecurity education, authorized SOC triage, and phishing investigation**. Do not use this tool against systems or emails you are not authorized to analyze, and always handle suspected malware inside an isolated sandbox environment.
