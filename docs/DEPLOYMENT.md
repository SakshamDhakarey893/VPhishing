# VPhishing Deployment Guide

## 1. Local Windows Deployment (Analyst Workstation)

1. **Install Python 3.11+** and verify:
   ```powershell
   python --version
   ```
2. **Clone and enter the repository:**
   ```powershell
   git clone <YOUR_GITHUB_REPOSITORY_URL>
   cd VPhishing
   ```
3. **Create and activate a virtual environment:**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
4. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
5. **Configure optional API keys:**
   ```powershell
   Copy-Item .env.example .env
   ```
   Edit `.env` to add `VT_API_KEY` and `URLSCAN_API_KEY` if you intend to run online lookups. When `VPHISHING_DB_PATH` is unset, VPhishing preserves and uses `data/vphishing_cases.db`.
6. **Run automated tests:**
   ```powershell
   python -m unittest discover -s tests -v
   ```
7. **Launch Streamlit locally (bound to `127.0.0.1`):**
   ```powershell
   streamlit run app.py
   ```

---

## 2. Linux Deployment

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd VPhishing

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env  # Optional: populate VT_API_KEY / URLSCAN_API_KEY

python3 -m unittest discover -s tests -v
streamlit run app.py
```

---

## 3. Render Deployment Guide (Production Configuration)

VPhishing includes a [`render.yaml`](../render.yaml) Blueprint configured for Render Web Services with persistent disk storage and mandatory authentication.

### Build & Start Commands
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:**
  ```bash
  streamlit run app.py --server.address 0.0.0.0 --server.port $PORT --server.headless true
  ```

### Persistent Disk & Database Path
- **Mount Path:** `/var/data` (1 GB+ Render Disk, requires a paid Render instance tier such as `starter`)
- **Database Path (`VPHISHING_DB_PATH`):** `/var/data/vphishing_cases.db`
- **Log Path (`VPHISHING_LOG_PATH`):** `/var/data/logs/vphishing.log`
- **Important:** Never upload or copy your local `data/vphishing_cases.db` to Git or Render; VPhishing automatically creates `/var/data/vphishing_cases.db` on startup when `VPHISHING_DB_PATH` is configured.

### Required Environment Variables in Render
| Variable | Value / Setting | Notes |
|---|---|---|
| `VPHISHING_ENV` | `production` | Forces mandatory OIDC authentication (no unauthenticated fallback) |
| `VPHISHING_DB_PATH` | `/var/data/vphishing_cases.db` | Stores SQLite cases and IOCs on Render's persistent disk |
| `VPHISHING_LOG_PATH` | `/var/data/logs/vphishing.log` | Persists rotating operational/audit logs |
| `VT_API_KEY` | *(Optional secret)* | VirusTotal API v3 key |
| `URLSCAN_API_KEY` | *(Optional secret)* | URLScan.io API key |

### Mandatory OIDC Authentication Setup on Render
When `RENDER=true` or `VPHISHING_ENV=production`, VPhishing **fails closed** and blocks all dashboard pages until valid OIDC `[auth]` settings are provided:

1. Register an OIDC application with your identity provider (e.g., Google, Microsoft Entra ID, Okta, or Auth0) and configure the Authorized Redirect URI:
   ```text
   https://<your-render-service>.onrender.com/oauth2callback
   ```
2. In Render Dashboard → **Environment** → **Secret Files**, add `.streamlit/secrets.toml` (based on [`.streamlit/secrets.toml.example`](../.streamlit/secrets.toml.example)):
   ```toml
   [auth]
   redirect_uri = "https://<your-render-service>.onrender.com/oauth2callback"
   cookie_secret = "<64-char-random-hex-secret>"
   client_id = "<your-oidc-client-id>"
   client_secret = "<your-oidc-client-secret>"
   server_metadata_url = "https://accounts.google.com/.well-known/openid-configuration"
   allowed_analysts = ["soc.analyst@yourdomain.com"]
   ```
3. `streamlit[auth]` in `requirements.txt` installs `Authlib` for `st.login()` / `st.user` session handling. Authenticated user emails (`st.user.email`) are automatically recorded as the analyst on every saved case and verdict update.

### Health Check
- **Endpoint:** `/_stcore/health` (`healthCheckPath: /_stcore/health` in `render.yaml`).
- Streamlit serves `GET /_stcore/health` with HTTP `200 OK` (`ok`) natively without running `app.py` or exposing any database contents, secrets, or case data.

### Proxy, Cookie & Security Notes
- Render terminates HTTPS at its edge proxy and forwards requests to Streamlit over `$PORT`. Using `https://<service>.onrender.com/oauth2callback` in `redirect_uri` ensures OIDC callbacks match the external HTTPS origin.
- `.streamlit/config.toml` explicitly enables `enableXsrfProtection = true`, `enableCORS = true`, `maxUploadSize = 10`, and disables `browser.gatherUsageStats`.

### Deployment Limitations
- **Free Tier Ephemeral Disk:** Render's free Web Service tier does **not** support persistent disks; deploying without a mounted disk at `/var/data` will lose SQLite case history on restarts/redeploys.
- **SQLite Concurrency:** SQLite with WAL mode works well for single-instance small SOC teams on a single Render instance, but scaling horizontally (`> 1` web instance) requires migrating `src/case_store.py` to a shared PostgreSQL instance.
- **External API Privacy:** Enabling Threat Intel lookups on a hosted instance still transmits extracted URLs, domains, and SHA-256 hashes from the Render service to VirusTotal / URLScan.io.
