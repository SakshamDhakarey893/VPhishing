# VPhishing Deployment Guide

This guide covers:
1. Local workstation development (single-analyst SQLite mode)
2. PostgreSQL setup and explicit schema migrations
3. Auth0 OIDC configuration (local vs. Render callbacks)
4. Free-tier Render demonstration deployment (`render.yaml`)
5. Production SaaS requirements, backup/recovery, and security controls

> **Important Distinction — Free Demo vs. Production SaaS:**
> - **Free Portfolio Demonstration:** Uses Render's `free` Web Service (`plan: free`) with no paid compute or persistent disk, paired with a free PostgreSQL tier. Render Free sleeps after inactivity (cold starts), and free Render PostgreSQL databases **expire after 30 days** (external free tiers also enforce strict storage/uptime limits). **Do not treat a free PostgreSQL database as permanent.**
> - **Production Multi-Tenant SaaS:** Requires an always-on Render instance tier, a durable managed PostgreSQL plan with automated daily backups and point-in-time recovery, strict Auth0 Organizations/RBAC provisioning, and an operational incident-response runbook.

---

## 1. Local Development Setup (Windows & Linux)

Local workstation mode preserves your local SQLite database (`data/vphishing_cases.db`) without requiring PostgreSQL or Auth0 when `VPHISHING_ENV` is unset or `development`.

### Windows (PowerShell)
```powershell
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd VPhishing

python -m venv venv
.\venv\Scripts\Activate.ps1

pip install -r requirements.txt
Copy-Item .env.example .env  # Optional: add VT_API_KEY / URLSCAN_API_KEY

python -m unittest discover -s tests -v
streamlit run app.py
```

### Linux / macOS
```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd VPhishing

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env  # Optional: add VT_API_KEY / URLSCAN_API_KEY

python3 -m unittest discover -s tests -v
streamlit run app.py
```

- Localhost Streamlit binds strictly to `127.0.0.1` (configured in [`.streamlit/config.toml`](../.streamlit/config.toml)).
- Local CLI triage (`python main.py analyze <eml>`) works only in local development mode (`org_local_default`) and fails closed when `VPHISHING_ENV=production`, `RENDER=true`, or `DATABASE_URL` is configured.

---

## 2. Environment Variables Reference

| Variable | Local Dev | Render Production / Demo | Purpose |
|---|---|---|---|
| `VPHISHING_ENV` | `development` (default) | `production` | Enables strict fail-closed Auth0 + PostgreSQL enforcement and disables auto-DDL |
| `DATABASE_URL` | Unset (uses SQLite) | Required (`postgresql://...`) | Multi-tenant PostgreSQL connection string (`postgres://` normalized automatically) |
| `VPHISHING_DB_PATH` | Optional (`data/vphishing_cases.db`) | Ignored in PG mode | Overrides local SQLite file path cleanly with parent directory creation |
| `VPHISHING_LOG_PATH` | Optional (`logs/vphishing.log`) | Optional | Path for rotating operational logs (never stores secrets or email bodies) |
| `VT_API_KEY` | Optional | Optional secret | VirusTotal API v3 key (blocked automatically if org `allow_external_intel=false`) |
| `URLSCAN_API_KEY` | Optional | Optional secret | URLScan.io API key (blocked automatically if org `allow_external_intel=false`) |
| `TEST_DATABASE_URL` | Optional (tests only) | Unset | Dedicated disposable PostgreSQL DB for `tests/test_postgres_integration.py` |

---

## 3. PostgreSQL Setup & Explicit Migration Procedure

Production multi-tenant VPhishing **requires PostgreSQL** via `DATABASE_URL` and **never automatically runs schema migrations or overwrites production data on web startup**.

1. **Provision a PostgreSQL database:**
   - For a **free demonstration**, attach a free PostgreSQL database (noting **Render Free PostgreSQL expires 30 days after creation**, and free external services have storage/sleep quotas).
   - For **production SaaS**, provision a durable paid managed PostgreSQL database with SSL (`?sslmode=require`) and automated backups.
2. **Validate connection before migrating:**
   ```bash
   python -m src.migrations check
   ```
3. **Run explicit schema migrations (one-time per deployment/release):**
   ```bash
   python -m src.migrations migrate
   ```
   This verifies `SELECT 1`, creates `organizations`, `users`, `memberships`, `cases`, `case_iocs`, `audit_logs`, and `schema_migrations` (with composite `(organization_id, case_id)` foreign-key constraints), and **never auto-creates default administrator accounts**.
4. **Verify readiness:**
   ```bash
   python -m src.migrations check
   ```
5. *(Optional)* Copy existing local SQLite cases into a named PostgreSQL organization explicitly (non-destructive; never run automatically):
   ```bash
   python -m src.migrations migrate-sqlite --sqlite-path data/vphishing_cases.db --org-id org_your_id --org-slug your-org --org-name "Your SOC"
   ```

### Backup & Recovery Requirements
- Perform scheduled logical backups using `pg_dump --format=custom --no-owner` against `DATABASE_URL` before any schema or platform upgrade.
- Store encrypted backups outside the Render container and test restoration (`pg_restore`) into an isolated staging database periodically.
- Never rely on local container filesystems or ephemeral SQLite files for multi-tenant persistence.

---

## 4. Auth0 OIDC Configuration

VPhishing uses Auth0 OpenID Connect (OIDC) through `streamlit[auth]` (`Authlib`) and enforces `sub`, `email_verified == True`, finite `exp`, optional `iss`/`aud`, and DB-backed organization `memberships` on every request.

### Required Auth0 Dashboard Settings
Create a **Regular Web Application** in Auth0 and record:
- **Auth0 Domain:** `your-tenant.us.auth0.com` (varies by region, e.g., `eu`, `au`)
- **Client ID:** from Auth0 Application Settings
- **Client Secret:** from Auth0 Application Settings
- **OIDC Discovery URL:** `https://<your-auth0-domain>/.well-known/openid-configuration`
- **Required OIDC Scopes:** `openid profile email` (configured automatically by Streamlit `st.login()`)

### Local vs. Render URLs in Auth0 Application Settings

| Setting | Local Development | Render Production / Demo (`vphishing-soc`) |
|---|---|---|
| **Allowed Callback URLs** | `http://localhost:8501/oauth2callback` | `https://vphishing-soc.onrender.com/oauth2callback` |
| **Allowed Logout URLs** | `http://localhost:8501` | `https://vphishing-soc.onrender.com` |
| **Allowed Web Origins** | `http://localhost:8501` | `https://vphishing-soc.onrender.com` |

### Generating `cookie_secret` & Mounting `.streamlit/secrets.toml`
Generate a strong random 64-hex-character cookie signing key locally (never commit this value):
```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Populate `.streamlit/secrets.toml` from [`.streamlit/secrets.toml.example`](../.streamlit/secrets.toml.example):
```toml
[auth]
redirect_uri = "https://vphishing-soc.onrender.com/oauth2callback"
cookie_secret = "<64-char-random-hex-secret>"
client_id = "<your-auth0-client-id>"
client_secret = "<your-auth0-client-secret>"
server_metadata_url = "https://<your-auth0-domain>/.well-known/openid-configuration"

[auth.logout_params]
client_id = "<your-auth0-client-id>"
returnTo = "https://vphishing-soc.onrender.com"
```
- **Local testing with Auth0:** place in local `.streamlit/secrets.toml` with `http://localhost:8501/oauth2callback` (`.gitignore` excludes both `secrets.toml` and `.streamlit/secrets.toml`).
- **Render deployment:** in Render Dashboard → **Environment** → **Secret Files**, add a file with **FILENAME:** `secrets.toml` (Render does not allow `/` in Secret File names; [`.streamlit/config.toml`](../.streamlit/config.toml) loads `/etc/secrets/secrets.toml` and `secrets.toml` automatically) using `redirect_uri = "https://vphishing-soc.onrender.com/oauth2callback"`.

---

## 5. Render Deployment Steps (Free Demonstration Tier)

[`render.yaml`](../render.yaml) is preconfigured with **zero paid resources** (`plan: free`, no persistent disk):

- **Runtime:** Python (`3.13.7`)
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:**
  ```bash
  streamlit run app.py --server.address 0.0.0.0 --server.port $PORT --server.headless true
  ```
- **Health Check:** `/_stcore/health` (native Streamlit HTTP `200 OK` returning `ok` without executing app business logic or leaking database/secret details).
- **Environment Variables to set manually on Render:**
  - `VPHISHING_ENV=production`
  - `DATABASE_URL=<your-postgresql-connection-string>`
  - Optional: `VT_API_KEY`, `URLSCAN_API_KEY`
- **Secret File to mount on Render:** `secrets.toml` (flat filename in Render Secret Files, containing the Auth0 `[auth]` block above).
- **Pre-launch migration:** run `python -m src.migrations migrate` against `DATABASE_URL` before opening the app, and explicitly provision your initial organization / platform admin record in DB (no default admin credentials exist).

---

## 6. Security Verification Summary
- **Fail-Closed Production Startup:** Missing Auth0 secrets OR missing/unmigrated PostgreSQL `DATABASE_URL` stops execution cleanly before rendering dashboard navigation or reading any data.
- **No Auto-Created Default Admins:** No hardcoded username/password or default `platform_admin` / `organization_admin` user is created automatically in production.
- **Debug Mode Disabled:** [`.streamlit/config.toml`](../.streamlit/config.toml) sets `showErrorDetails = "none"` and `toolbarMode = "minimal"`, and database connection/query failures return sanitized errors without credentials or DSNs.
- **Tenant & RBAC Isolation:** Server-derived `AuthContext` validates Auth0 claims (`sub`, `email_verified`, finite `exp`), verifies live DB membership on backend operations, partitions `@st.cache_data` by `(storage_key, organization_id, role_key)`, and enforces org-level `allow_external_intel` policies with append-only `audit_logs`.
- **PostgreSQL Integration Verification:** Run `TEST_DATABASE_URL="postgresql://..." python -m unittest tests/test_postgres_integration.py -v` against a disposable test database before production rollout.
