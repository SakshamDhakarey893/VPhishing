# VPhishing Security Architecture & SOC Checklist

## Defensive Design Controls

1. **Input Validation (`src/case_store.py`):**
   - Uploaded emails must end with `.eml`, match allowed MIME types, be non-empty, stay within the 10 MB limit (also enforced in `.streamlit/config.toml`), and parse cleanly via `email.parser.BytesParser`.
   - Path traversal (`..`) and null/control characters in filenames are rejected.
   - URLs, domains, IPv4 addresses, and SHA-256 hashes are validated before external queries.
2. **Safe File & Attachment Handling (`src/attachment_analyzer.py`, `app.py`):**
   - Attachments are hashed (`SHA-256`) and inspected by magic signature purely in memory—never executed or written permanently to disk.
   - Uploaded `.eml` files live only inside `tempfile.TemporaryDirectory()` during analysis and are deleted immediately afterward.
3. **API Security & Data Disclosure (`src/url_analyzer.py`, `src/attachment_analyzer.py`, `app.py`):**
   - API keys are loaded strictly from `.env` (gitignored) and never logged, exported in reports, or rendered in the UI.
   - External lookups are **disabled by default** and require explicit analyst confirmation acknowledging third-party disclosure.
   - Attachments are never uploaded to VirusTotal (hash-only lookups). Active URLScan submissions default to `"private"` visibility and are blocked without explicit confirmation (`submit_urlscan(..., confirm_submit=True)`).
4. **SQLite & Export Integrity (`src/case_store.py`, `src/ioc_extractor.py`):**
   - All SQLite queries use parameterized `?` bindings with `PRAGMA foreign_keys = ON`.
   - Analyst verdicts are validated against `VALID_VERDICTS`.
   - CSV exports apply `sanitize_csv_cell` to neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`).
5. **Authentication (`app.py`, `.streamlit/secrets.toml.example`):**
   - Local workstation mode binds to `127.0.0.1` without insecure hardcoded passwords.
   - Production deployments can enable OIDC login (`st.login()` + `allowed_analysts` allowlist) by configuring `.streamlit/secrets.toml` and installing `streamlit[auth]`.

## Pre-Deployment Security Checklist

- [ ] `.env` and `.streamlit/secrets.toml` exist only locally and are excluded by `.gitignore`.
- [ ] Placeholder API keys are replaced in `.env` before running online lookups.
- [ ] `maxUploadSize = 10` and `address = "127.0.0.1"` remain configured in `.streamlit/config.toml` for local use.
- [ ] OIDC `[auth]` and `allowed_analysts` are configured in `.streamlit/secrets.toml` if deploying beyond localhost.
- [ ] `python -m unittest discover -s tests -v` passes without touching `data/vphishing_cases.db`.
