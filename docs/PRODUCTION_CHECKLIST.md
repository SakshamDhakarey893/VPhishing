# VPhishing Production Readiness Checklist

This checklist separates controls **currently implemented** in VPhishing from **recommended future improvements** required before deploying in a multi-user enterprise SOC.

| Area | Implemented Controls | Recommended Future Improvements |
|---|---|---|
| **Authentication** | OIDC login gate (`st.login()`) supported when `.streamlit/secrets.toml` is configured; local mode avoids hardcoded passwords | Enforce OIDC with corporate SSO (`Okta` / `Microsoft Entra` / `Google`) on all non-localhost deployments |
| **Authorization** | Optional `allowed_analysts` email allowlist in `[auth]` secrets | Add granular RBAC (Tier-1 read/triage vs. Tier-2 verdict override / admin) |
| **API Secret Management** | Keys loaded from gitignored `.env`; placeholders rejected; keys never logged or returned in reports | Store secrets in a cloud vault (AWS Secrets Manager, Azure Key Vault, HashiCorp Vault) with key rotation |
| **Input Validation** | `validate_uploaded_eml` enforces `.eml`, MIME allowlist, non-empty, `<= 10 MB`, RFC 5322 parsing, path-traversal/null-byte rejection; URL/domain/IP/SHA-256 validators | Add strict email-header length caps and MIME recursion depth limits for hostile malformed archives |
| **File Upload Restrictions** | `.streamlit/config.toml` sets `maxUploadSize = 10`; raw files kept only inside `tempfile.TemporaryDirectory()` during triage | Add dedicated malware quarantine storage with strict OS permissions if sample retention is ever required |
| **Database Persistence** | SQLite (`data/vphishing_cases.db`) with parameterized queries, `PRAGMA foreign_keys = ON`, `WAL` mode, and safe connection closing | Migrate to PostgreSQL for multi-analyst concurrent writes and cloud deployment persistence |
| **Logging** | Rotating file logger (`logs/vphishing.log`, 1 MB × 3 backups) logging case IDs/hashes/verdicts without raw email bodies or secrets | Forward structured JSON logs to a SIEM (Splunk, Wazuh, Microsoft Sentinel) |
| **Error Handling** | Per-stage fault isolation in `run_triage`; structured API status dicts; friendly `st.error` alerts without stack trace exposure | Add dead-letter retry queues for rate-limited (`429`) threat-intel lookups |
| **HTTPS** | Local binding to `127.0.0.1` via `.streamlit/config.toml` | Terminate TLS 1.2/1.3 via reverse proxy (Nginx / Caddy / Cloud Load Balancer) before any remote access |
| **Network Restrictions** | Bound to `127.0.0.1` by default; offline-safe `tldextract` prevents unintended suffix-list downloads | Enforce egress firewall rules allowing outbound HTTPS only to `virustotal.com` and `urlscan.io` |
| **Backup & Recovery** | Single self-contained SQLite file (`data/vphishing_cases.db`) + JSON/CSV exports | Schedule automated encrypted daily backups with tested restore drills |
| **External API Privacy** | External lookups disabled by default; requires two-step disclosure confirmation; attachments never uploaded; URLScan defaults to private | Implement an organization-specific internal domain allowlist to block accidental lookups of internal URLs |
| **Dependency Security** | Minimal runtime dependency set (`streamlit`, `pandas`, `requests`, `python-dotenv`, `tldextract`) | Pin exact dependency hashes in a lockfile and run `pip-audit` / Dependabot in CI |
| **Testing** | 43 automated `unittest` + `AppTest` tests using temp DBs and mocked APIs (`python -m unittest discover -s tests -v`) | Run CI test workflow on every pull request with `ruff` / `mypy` static checks |
