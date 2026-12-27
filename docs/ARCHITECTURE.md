# VPhishing Architecture Documentation

## 1. High-Level Architecture

VPhishing is a modular, defensive email triage platform structured into four layers:

1. **Presentation Layer (`app.py` / `main.py`):** Streamlit SOC dashboard (KPI metrics, ECharts analytics, case filtering, IOC tracker, report exports) and CLI workflow.
2. **Orchestration & Scoring Layer (`src/email_triage.py`):** Coordinates header, IOC, URL, domain, and attachment modules with fault isolation and transparent risk scoring.
3. **Static & Threat-Intel Analysis Layer (`src/header_analyzer.py`, `src/url_analyzer.py`, `src/attachment_analyzer.py`, `src/ioc_extractor.py`):** Extracts indicators, inspects file magic bytes and URLs offline, and performs optional external API lookups.
4. **Persistence & Security Boundary Layer (`src/case_store.py`):** Validates inputs, logs sanitized events (`logs/vphishing.log`), neutralizes CSV formulas, correlates IOCs, and stores case records in SQLite (`data/vphishing_cases.db`).

```mermaid
flowchart TD
    UI[Streamlit UI / CLI] --> VAL[validate_uploaded_eml]
    VAL --> TMP[Ephemeral tempfile.TemporaryDirectory]
    TMP --> TRIAGE[email_triage.run_triage]
    TRIAGE --> HDR[header_analyzer.analyze_headers]
    TRIAGE --> IOC[ioc_extractor.extract_iocs]
    TRIAGE --> URL[url_analyzer.analyze_url]
    TRIAGE --> ATT[attachment_analyzer.analyze_attachments]
    URL -. Optional Opt-In .-> EXT[VirusTotal v3 & URLScan.io]
    ATT -. Optional Opt-In Hash-Only .-> EXT
    HDR --> RISK[email_triage.calculate_risk]
    URL --> RISK
    ATT --> RISK
    RISK --> STORE[(SQLite: data/vphishing_cases.db)]
    STORE --> CORR[case_store.correlate_iocs]
    STORE --> RPT[case_store.build_structured_report]
```

---

## 2. Component Descriptions

- **`app.py`:** Implements four views (`Dashboard`, `Email Investigation`, `IOC Tracker`, `Reports`), caches read queries (`@st.cache_data(ttl=10)`), invalidates cache on writes, and enforces access control (`st.login()` OIDC when `.streamlit/secrets.toml` is configured, or localhost analyst handle attribution).
- **`src/case_store.py`:** Centralizes upload validation, IOC format validators, SQLite connection lifecycle (`_db_session` ensuring commit/rollback and `conn.close()`), safe additive schema migration, cross-case IOC correlation, CSV formula neutralization (`CWE-1236`), and rotating file logging.
- **`src/email_triage.py`:** Executes `run_triage(email_file, use_apis=False)` and `calculate_risk(...)`, assembling IOC enrichment metadata (`_build_ioc_enrichment`).
- **`src/header_analyzer.py`:** Extracts sender, `Return-Path`, `Message-ID`, `Received` hops, and `SPF`/`DKIM`/`DMARC` values from `Authentication-Results`.
- **`src/url_analyzer.py`:** Uses offline `tldextract.TLDExtract(suffix_list_urls=())`, defangs URLs (`defang_url`), checks IP/punycode/credential/keyword indicators, and provides VirusTotal URL/domain and URLScan search/submit functions.
- **`src/attachment_analyzer.py`:** Computes `SHA-256`, detects magic-byte signatures in memory, flags extension/signature mismatches and double extensions, and queries VirusTotal by hash only.
- **`src/ioc_extractor.py`:** Extracts and deduplicates URLs, domains, IPv4s, email addresses, and SHA-256 hashes, with safe CSV/JSON export helpers.

---

## 3. Data Flow

1. Analyst uploads a `.eml` file in **Email Investigation**.
2. `validate_uploaded_eml` checks path traversal, `.eml` suffix, MIME type, non-empty size (`<= 10 MB`), and RFC 5322 headers, returning `safe_filename`, `size_bytes`, and `email_sha256`.
3. Raw bytes are written only inside `tempfile.TemporaryDirectory()` for `run_triage()` and deleted automatically when the `with` block exits.
4. Extracted IOCs, risk score (`0–100`), automated priority (`LOW`–`CRITICAL`), enrichment metadata, and JSON report are saved to SQLite under a unique `CASE-YYYYMMDD-XXXXXXXX` ID.
5. Analysts review findings on **Dashboard**, assign a verdict (`Benign`, `Suspicious`, `Malicious`, `Inconclusive`, or `Pending analyst review`), correlate shared IOCs, and export sanitized CSV or structured JSON reports.

---

## 4. SQLite Database Structure (`data/vphishing_cases.db`)

```mermaid
erDiagram
    cases ||--o{ case_iocs : "contains"
    cases {
        TEXT case_id PK
        TEXT created_at
        TEXT updated_at
        TEXT analyst
        TEXT filename
        TEXT email_sha256
        TEXT sender
        INTEGER risk_score
        TEXT priority
        TEXT verdict
        TEXT analyst_notes
        INTEGER external_intel_enabled
        TEXT report_json
    }
    case_iocs {
        INTEGER id PK
        TEXT case_id FK
        TEXT ioc_type
        TEXT ioc_value
        TEXT source
        TEXT reputation
        TEXT provider
        TEXT detection_info
        TEXT investigated_at
    }
```

- Foreign keys (`PRAGMA foreign_keys = ON`) and `WAL` journal mode (`PRAGMA journal_mode = WAL`) are enabled on every connection.
- `case_iocs` enforces `UNIQUE(case_id, ioc_type, ioc_value)` and cascades deletes from `cases`.

---

## 5. Threat Intelligence Workflow

- **Default Offline Mode:** `use_apis=False`. All static checks run locally; `virustotal` and `urlscan` report `"not_requested"`.
- **Opt-In Passive Enrichment:** Requires both the external lookup checkbox AND the third-party disclosure confirmation checkbox in `app.py`. Performs read-only GET queries for attachment `SHA-256` hashes, extracted URLs, sender/URL domains, and historical URLScan search results.
- **Explicit Active URLScan Submission:** `submit_urlscan(url, confirm_submit=False)` blocks `POST` submission unless `confirm_submit=True` is explicitly passed for a single selected URL (`visibility="private"`).

---

## 6. Error-Handling Strategy

- Missing files or invalid `.eml` uploads raise explicit `FileNotFoundError` / `ValueError`, caught at the UI/CLI boundary and logged without raw payloads.
- Inside `run_triage`, non-fatal failures in IOC extraction, domain intel, URL checks, or attachment parsing are caught per stage and recorded in `report["warnings"]` so partial triage still completes.
- External API errors (`Timeout`, HTTP `429`, `401/403`, `404`, malformed JSON, `RequestException`) return structured status dictionaries (`"timeout"`, `"rate_limited"`, `"auth_error"`, `"not_found"`, `"error"`) without leaking headers or API keys.

---

## 7. Security Boundaries

- **Upload Boundary:** `.streamlit/config.toml` (`maxUploadSize = 10`, `address = "127.0.0.1"`) + `validate_uploaded_eml`.
- **Execution Boundary:** Zero `os.system` / `subprocess` execution of email attachments; zero auto-opening of extracted URLs.
- **Secret Boundary:** `.env` and `.streamlit/secrets.toml` are excluded by `.gitignore` and never serialized into reports or logs.
- **Export Boundary:** `sanitize_csv_cell` prefixes spreadsheet formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`) with `'`.
