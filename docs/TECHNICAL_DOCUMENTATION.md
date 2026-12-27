# VPhishing Technical Documentation

## 1. Project Directory Structure

```text
VPhishing/
├── app.py                        # Streamlit SOC dashboard entrypoint
├── main.py                       # CLI triage entrypoint
├── config.py                     # Legacy environment configuration helper
├── pytest.ini                    # Test runner configuration
├── requirements.txt              # Python dependencies
├── .env.example                  # Environment variable template (placeholders only)
├── .gitignore                    # Excludes .env, secrets, DBs, logs, venv, samples
├── SECURITY.md                   # Security controls & pre-deployment checklist
├── README.md                     # Project overview & setup guide
├── .streamlit/
│   ├── config.toml               # Server address (127.0.0.1) & maxUploadSize (10 MB)
│   └── secrets.toml.example      # OIDC authentication configuration template
├── data/
│   ├── vphishing_cases.db        # Active SQLite case & IOC database (gitignored)
│   ├── ioc_tracker.csv           # Legacy/reference CSV header template
│   └── triage_checklist.md       # SOC triage checklist
├── docs/
│   ├── ARCHITECTURE.md
│   ├── SOC_TRIAGE_GUIDE.md
│   ├── TECHNICAL_DOCUMENTATION.md
│   ├── DEPLOYMENT.md
│   ├── PRODUCTION_CHECKLIST.md
│   ├── DEMO_SCRIPT.md
│   ├── PORTFOLIO_DESCRIPTION.md
│   ├── sample_reports/
│   ├── templates/
│   └── screenshots/
├── logs/
│   └── vphishing.log             # Rotating operational/audit log (gitignored)
├── sandbox/
│   └── README.md                 # VirtualBox isolation guide & sandbox exercise report
├── src/
│   ├── __init__.py
│   ├── case_store.py             # Validation, SQLite persistence, correlation, logging
│   ├── email_triage.py           # Triage orchestrator, enrichment, risk scoring
│   ├── header_analyzer.py        # Header, auth, and domain mismatch analyzer
│   ├── url_analyzer.py           # URL extraction, defanging, VT/URLScan client
│   ├── attachment_analyzer.py    # Magic-byte verification, SHA-256, VT hash lookup
│   ├── ioc_extractor.py          # Regex IOC extraction & CSV/JSON export
│   ├── email_parser.py           # Standalone RFC 5322 / HTML body parser
│   └── report_generator.py       # Standalone JSON/CSV/HTML report helpers
└── tests/
    ├── test_case_store.py
    ├── test_url_analyzer.py
    ├── test_header_analyzer.py
    ├── test_attachment_analyzer.py
    ├── test_classifier.py
    ├── test_email_parser.py
    └── test_streamlit_app.py
```

---

## 2. Python Module Descriptions & Function Responsibilities

### `src/case_store.py`
- `is_configured_api_key(key)`: Rejects empty or placeholder API key strings.
- `is_valid_sha256(value)`, `is_valid_ipv4(value)`, `is_valid_domain(value)`, `is_valid_url(value)`: Strict format validators.
- `get_logger(log_path=None)`: Configures rotating file logger (`logs/vphishing.log`, 1 MB × 3 backups).
- `sanitize_csv_cell(value)`: Prefixes formula-starting cells (`=`, `+`, `-`, `@`, `\t`, `\r`) with `'`.
- `validate_uploaded_eml(filename, raw_bytes, mime_type="", max_size_bytes=10MB)`: Rejects path traversal, null bytes, non-`.eml` files, unsupported MIME types, empty/oversized uploads, and invalid RFC 5322 headers; returns `safe_filename`, `size_bytes`, and `email_sha256`.
- `generate_case_id()`: Generates `CASE-YYYYMMDD-<8-hex>`.
- `init_case_db(db_path=None)`: Creates `cases` and `case_iocs` tables and safely adds missing enrichment columns via `ALTER TABLE`.
- `save_case(...)`, `update_case_verdict(...)`, `list_cases(...)`, `get_case(...)`, `list_all_iocs(...)`: Parameterized SQLite CRUD operations wrapped in `_db_session` (guarantees commit/rollback and `conn.close()`).
- `correlate_iocs(case_id=None, db_path=None)`: Identifies IOCs shared across `>= 2` cases.
- `build_structured_report(case_record, db_path=None)`: Builds consolidated SOC report including correlated IOCs and threat intelligence.

### `src/header_analyzer.py`
- `get_domain(address)`: Extracts lowercase domain from `From` / `Return-Path`.
- `extract_authentication_results(headers)`: Regex-parses `spf`, `dkim`, and `dmarc` statuses (`pass`, `fail`, `softfail`, `neutral`, `none`, `temperror`, `permerror`) from `Authentication-Results`.
- `analyze_headers(email_file)`: Parses `.eml` headers, compares `from_domain` vs. `return_path_domain`, collects `Received` headers, and outputs human-readable `observations`.

### `src/url_analyzer.py`
- `defang_url(url)`: Case-insensitively converts `http(s)://` to `hxxp(s)://` and replaces `.` with `[.]` in the hostname.
- `extract_urls(text)`: Extracts deduplicated HTTP/HTTPS URLs.
- `inspect_url(url)`: Offline static inspection using `tldextract.TLDExtract(suffix_list_urls=())`, flagging IP hosts, non-HTTPS, embedded userinfo, punycode (`xn--`), sensitive keywords, and length `> 200`.
- `check_virustotal(url)` & `check_virustotal_domain(domain)`: Passive VirusTotal v3 lookups with normalized `analysis_stats`.
- `check_urlscan(domain)`, `submit_urlscan(url, confirm_submit=False)`, `get_urlscan_result(scan_uuid)`: Historical domain search, confirmation-gated private submission, and UUID result polling.
- `analyze_url(url, use_apis=False)`: Combines static inspection with optional VT + URLScan lookups.

### `src/attachment_analyzer.py`
- `identify_file_type(file_data)`: Matches leading magic bytes (`PDF`, `PNG`, `JPEG`, `ZIP`, `RAR`, `EXE/DLL`, `ELF`, `GIF`, `GZIP`, or `UNKNOWN`).
- `calculate_sha256(file_data)`: Computes SHA-256 hex digest.
- `check_virustotal(file_hash)`: Queries `GET /api/v3/files/{sha256}` without uploading file bytes.
- `analyze_attachment(filename, file_data, use_api=False)`: Checks 10 MB memory cap, extension/signature mismatches, double extensions, and executable payloads.
- `analyze_attachments(email_path, use_api=False)`: Walks MIME parts in memory and analyzes all attachments.

### `src/ioc_extractor.py`
- `extract_iocs(email_path)`: Extracts sorted, deduplicated `urls`, `domains`, `ip_addresses`, `email_addresses`, and `sha256_hashes` (both body hashes and decoded attachment hashes).
- `save_json(iocs, output_path)` & `save_csv(iocs, output_path)`: Export IOCs with `sanitize_csv_cell` protection.

### `src/email_triage.py`
- `calculate_risk(headers, urls, attachments, domain_intel=None)`: Computes capped `0–100` score and `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` priority; sets `verdict` to `"Pending analyst review"`.
- `run_triage(email_file, use_apis=False)`: Fault-isolated orchestrator running header, IOC, domain, URL, attachment, and risk modules, generating `ioc_enrichment` and `warnings`.
- `save_report(report, output_path)`: Writes JSON report to disk.

---

## 3. Dependencies (`requirements.txt`)

- Core active dependencies: `streamlit`, `pandas`, `requests`, `python-dotenv`, `tldextract`.
- Auxiliary/legacy dependencies retained in `requirements.txt`: `Flask>=3.0.0`, `beautifulsoup4>=4.12.0`, `dnspython>=2.6.0`, `pytest>=8.0.0`.

---

## 4. Environment Variables

| Variable | Required | Purpose |
|---|---|---|
| `VT_API_KEY` | Optional | VirusTotal API v3 key (also accepts `VIRUSTOTAL_API_KEY`) |
| `URLSCAN_API_KEY` | Optional | URLScan.io API key |
| `VPHISHING_CASE_DB_PATH` | Optional | Override SQLite path (used in tests; defaults to `data/vphishing_cases.db`) |
| `VPHISHING_LOG_PATH` | Optional | Override log path (used in tests; defaults to `logs/vphishing.log`) |

---

## 5. SQLite Tables (`data/vphishing_cases.db`)

- **`cases`**: `case_id (PK)`, `created_at`, `updated_at`, `analyst`, `filename`, `email_sha256`, `sender`, `risk_score`, `priority`, `verdict`, `analyst_notes`, `external_intel_enabled`, `report_json`.
- **`case_iocs`**: `id (PK)`, `case_id (FK -> cases.case_id ON DELETE CASCADE)`, `ioc_type`, `ioc_value`, `source`, `reputation`, `provider`, `detection_info`, `investigated_at`, `UNIQUE(case_id, ioc_type, ioc_value)`.

---

## 6. API Integration Architecture, Logging & Error Handling

- **Timeouts:** All `requests.get`/`requests.post` calls specify `timeout=20`.
- **Status Handling:** Explicitly handles `200/201`, `404` (`not_found`), `429` (`rate_limited`), `401/403` (`auth_error`), `requests.Timeout` (`timeout`), `ValueError` (invalid JSON), and `requests.RequestException` (`error`, logging class name only).
- **Logging:** `logs/vphishing.log` records timestamps, log level, `case_id`, sanitized filenames, truncated SHA-256 prefixes, and verdicts—never raw email bodies or API keys.

---

## 7. Test Architecture (`tests/`)

- Executed via `python -m unittest discover -s tests -v`.
- Uses `tempfile.TemporaryDirectory`, isolated temporary SQLite databases via `db_path` / `VPHISHING_CASE_DB_PATH`, `unittest.mock.patch` for VirusTotal/URLScan responses, and `streamlit.testing.v1.AppTest` for headless UI verification.
