# VPhishing — Multi-Tenant Phishing Email Analysis & Threat Intelligence Platform

VPhishing is a Python-based multi-tenant phishing email investigation platform featuring Auth0 OIDC authentication, four-role RBAC, PostgreSQL/SQLite tenant isolation, email header/URL/attachment inspection, optional VirusTotal & URLScan enrichment, organization external-intelligence policies, cross-case IOC correlation, append-only audit logging, and a Streamlit SOC dashboard.

**Recommended GitHub Topics:** `cybersecurity`, `phishing-analysis`, `soc`, `threat-intelligence`, `python`, `streamlit`, `incident-response`, `email-security`, `digital-forensics`, `ioc-analysis`

---

## Table of Contents

- [Project Introduction](#project-introduction)
- [Features](#features)
- [Architecture](#architecture)
- [Local Development Setup](#local-development-setup)
- [Deployment & PostgreSQL / Auth0 Overview](#deployment--postgresql--auth0-overview)
- [Usage Guide](#usage-guide)
- [Testing](#testing)
- [Security Controls & Precautions](#security-controls--precautions)
- [Documentation Index](#documentation-index)

---

## Project Introduction

- **Project Name:** VPhishing
- **Short Description:** A defensive Blue Team / SOC email triage platform built with Python and Streamlit for safely analyzing suspicious `.eml` files, correlating tenant-scoped Indicators of Compromise (IOCs), enforcing organization security policies, and managing investigation cases.
- **Technologies Used:** Python 3, Streamlit (`streamlit[auth]` / `Authlib`, ECharts), PostgreSQL (`psycopg[binary]`), SQLite (local workstation mode), Pandas, `email.parser`, `tldextract` (offline public suffix list), `requests`, `python-dotenv`, and `unittest`.

---

## Features

- **Multi-Tenant Authentication & RBAC:** Auth0 OIDC sign-in (`st.login()`) validating `sub`, `email_verified`, and `exp`, paired with four roles (`platform_admin`, `organization_admin`, `analyst`, `viewer`) and live DB membership checks.
- **Organization Isolation & Administration:** Tenant-scoped cases, IOCs, correlations, reports, and append-only `audit_logs`, plus protected **Organization Admin** and **Audit Logs** views.
- **Email Header Analysis:** Extracts `From`, `Return-Path`, `Message-ID`, `Received` hops, and `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), flagging domain mismatches and missing headers.
- **URL Analysis & Defanging:** Defangs URLs (`hxxps://example[.]com`), flags IP hosts, embedded credentials, non-HTTPS, punycode `xn--`, suspicious keywords, and integrates optional VirusTotal / URLScan lookups.
- **In-Memory Attachment Inspection:** Checks file magic signatures against extensions (`PDF`, `EXE/DLL`, `ZIP`, `RAR`, `PNG`, `JPEG`, `ELF`, `GIF`, `GZIP`), detects double extensions, computes `SHA-256` hashes, and never executes attachments.
- **Organization External-Intelligence Policy:** `allow_external_intel` enforces per-organization blocks against VirusTotal and URLScan lookups/submissions at both UI and backend layers with audit logging.
- **Automated Risk Scoring vs. Human Verdict:** Rule-based `0–100` risk scoring (`LOW`–`CRITICAL`) remains separate from human analyst verdicts (`Pending analyst review`, `Benign`, `Suspicious`, `Malicious`, `Inconclusive`).
- **Reports & Safe Exports:** Download structured JSON reports and spreadsheet-formula-safe (`CWE-1236`) IOC CSVs.

---

## Architecture

```mermaid
flowchart LR
    A[Auth0 OIDC Login] --> B[Membership & RBAC AuthContext]
    B --> C[Email Upload .eml]
    C --> D[Validation & Static Triage]
    D --> E[Org Policy Check for VT / URLScan]
    E --> F[Risk Scoring & IOC Extraction]
    F --> G[Tenant-Scoped PostgreSQL / SQLite]
    G --> H[SOC Dashboard / Admin / Audit Logs]
    H --> I[JSON & Sanitized CSV Reports]
```

### Main Python Modules

| Module | Responsibility |
|---|---|
| [app.py](app.py) | Streamlit SOC UI, fail-closed production Auth0 + PostgreSQL startup gate, RBAC page guards, cache isolation (`organization_id` + `role`), Admin & Audit views |
| [src/auth.py](src/auth.py) | Auth0 OIDC config detection, token claim checks (`sub`, `email_verified`, finite `exp`, optional `iss`/`aud`), and server-side membership resolution |
| [src/permissions.py](src/permissions.py) | Centralized `ROLE_PERMISSIONS`, `AuthorizationError`, and `authorize_context_action()` |
| [src/case_store.py](src/case_store.py) | Dual PostgreSQL/SQLite tenant repository, RBAC/membership enforcement, external-intel policy checks, org-scoped IOC correlation, and append-only `audit_logs` |
| [src/migrations.py](src/migrations.py) | Multi-tenant SQLite & PostgreSQL DDL, atomic SQLite migrations, `check` / `migrate` CLI, and non-destructive SQLite-to-PostgreSQL copy utility |
| [src/email_triage.py](src/email_triage.py) | Fault-isolated triage pipeline, `run_triage_authorized()`, `submit_urlscan_authorized()`, and rule-based `calculate_risk()` |
| [src/header_analyzer.py](src/header_analyzer.py) | Email header extraction and `SPF` / `DKIM` / `DMARC` inspection |
| [src/url_analyzer.py](src/url_analyzer.py) | Static URL checks, `defang_url`, VirusTotal lookups, and explicit-confirmation URLScan private submissions |
| [src/attachment_analyzer.py](src/attachment_analyzer.py) | In-memory magic-byte signature verification, `SHA-256` hashing, and VT hash lookups |
| [main.py](main.py) | Local workstation triage CLI (explicitly blocked in production or PostgreSQL mode) |

---

## Local Development Setup

1. **Clone and enter the repository:**
   ```powershell
   git clone <YOUR_GITHUB_REPOSITORY_URL>
   cd VPhishing
   ```
2. **Create and activate a virtual environment (Windows PowerShell):**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
3. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
4. **Configure optional environment variables:**
   ```powershell
   Copy-Item .env.example .env
   ```
   Leave `DATABASE_URL` unset for local SQLite development (`data/vphishing_cases.db`).
5. **Run the automated test suite:**
   ```powershell
   python -m unittest discover -s tests -v
   ```
6. **Launch locally (`127.0.0.1:8501`):**
   ```powershell
   streamlit run app.py
   ```

---

## Deployment & PostgreSQL / Auth0 Overview

For **Render deployment** (`https://vphishing-soc.onrender.com`), **Auth0 OIDC configuration**, **explicit PostgreSQL migrations (`python -m src.migrations migrate`)**, and backup procedures, see the full guide in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

- **Free Demonstration (`render.yaml`):** Configured with `plan: free`, `/_stcore/health`, no paid compute, and no paid persistent disk. Note that Render Free sleeps when idle and free PostgreSQL databases have strict storage and 30-day expiration limits (not permanent).
- **Production SaaS:** Requires durable managed PostgreSQL (`DATABASE_URL`), Auth0 secrets mounted at `.streamlit/secrets.toml`, always-on compute, and scheduled `pg_dump` backups.

---

## Usage Guide

1. **Sign in (Production):** Authenticate with Auth0 OIDC (`email_verified` required) and select your authorized organization if assigned multiple memberships.
2. **Investigate Email:** Analysts/admins upload a `.eml` file (≤ 10 MB) under **Email Investigation**. External threat intelligence is available only if enabled by the organization's `allow_external_intel` policy and confirmed by the analyst.
3. **Review Findings & Verdict:** Inspect headers, defanged URLs, static attachment hashes, IOCs, and automated risk scores on **Dashboard**, then assign human verdicts (`Benign`, `Suspicious`, `Malicious`, `Inconclusive`).
4. **IOC Tracker & Reports:** Search/correlate tenant-scoped IOCs and download sanitized CSVs or structured JSON reports.
5. **Admin & Audit Logs:** Organization administrators manage tenant member roles, toggle external-intel policy, and review append-only `Audit Logs`.

---

## Testing

- **Framework:** Python `unittest` (`unittest.TestCase`, `unittest.mock`, `tempfile`, and Streamlit `AppTest`).
- **Command:**
  ```powershell
  python -m unittest discover -s tests -v
  ```
- **Test Suites (`tests/`):**
  - `test_case_store.py`, `test_auth.py`, `test_phase4_rbac_isolation.py`, `test_multitenant_security.py`: multi-tenant IDOR prevention, RBAC across all 4 roles, mocked Auth0 claim edge cases, cache/session isolation, org external-intel policy, atomic SQLite migrations, and sanitized readiness checks.
  - `test_streamlit_app.py`: `.eml` validation, fail-closed production gates (Auth0 + PostgreSQL), and `AppTest` UI workflows.
  - `test_url_analyzer.py`, `test_header_analyzer.py`, `test_attachment_analyzer.py`, `test_email_parser.py`, `test_classifier.py`: core static analysis and CLI unit tests.
  - `test_postgres_integration.py`: optional live PostgreSQL integration tests (skipped locally unless `TEST_DATABASE_URL` is configured).

---

## Security Controls & Precautions

- **Fail-Closed Production:** Production startup blocks all access unless both Auth0 OIDC and migrated PostgreSQL (`DATABASE_URL`) are verified.
- **Zero Default Admin Accounts:** No hardcoded credentials or automatic default admins are seeded in production.
- **Never Execute Attachments:** All attachment inspection runs in memory on raw bytes/hashes (`SHA-256`).
- **Sanitized Errors & Logs:** `showErrorDetails = "none"` in `.streamlit/config.toml`; API keys, tokens, DSN passwords, and raw email bodies are excluded from browser UI errors, log files, and `audit_logs`.
- **Dynamic Analysis Boundary:** Any dynamic sample execution must occur solely in an isolated VM (see [sandbox/README.md](sandbox/README.md)).

---

## Documentation Index

- [Deployment Guide (Render, Auth0 & PostgreSQL)](docs/DEPLOYMENT.md)
- [Architecture Documentation](docs/ARCHITECTURE.md)
- [SOC Triage Guide](docs/SOC_TRIAGE_GUIDE.md)
- [Technical Documentation](docs/TECHNICAL_DOCUMENTATION.md)
- [Production Readiness Checklist](docs/PRODUCTION_CHECKLIST.md)
- [Security Architecture & Checklist](SECURITY.md)
- [Sandbox VirtualBox Guide](sandbox/README.md)
- [Sample Synthetic Reports](docs/sample_reports/)
- [Reusable SOC Templates](docs/templates/)
- [Screenshots Guide](docs/screenshots/README.md)
- [Demo Script](docs/DEMO_SCRIPT.md)
- [Portfolio & Interview Prep](docs/PORTFOLIO_DESCRIPTION.md)
