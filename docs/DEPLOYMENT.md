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

## 3. Render Deployment Guide (Free-Tier Demonstration Configuration)

VPhishing includes a [`render.yaml`](../render.yaml) Blueprint configured for a **Render Free** Web Service demonstration with mandatory fail-closed OIDC authentication and no paid compute plan or persistent disk.

> **Warning — Render Free Ephemeral Storage & Sleep Behavior:**
> Render's `free` Web Service plan **does not include a persistent disk** and automatically **puts inactive services to sleep**. Whenever the service sleeps, spins down, restarts, or redeploys, the container's local filesystem is reset and **all SQLite database files, saved cases, IOCs, and logs stored on Render Free will be permanently lost**. Treat Render Free strictly as a temporary demonstration environment, and export important reports/CSVs before idle timeouts.

### Build & Start Commands
- **Plan:** `free`
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:**
  ```bash
  streamlit run app.py --server.address 0.0.0.0 --server.port $PORT --server.headless true
  ```

### Configurable SQLite Database Path (Temporary on Render Free)
- **Database Path (`VPHISHING_DB_PATH`):** `/tmp/vphishing/vphishing_cases.db` in [`render.yaml`](../render.yaml) (or unset to use the container's temporary `data/vphishing_cases.db` path).
- **Log Path (`VPHISHING_LOG_PATH`):** `/tmp/vphishing/vphishing.log` in [`render.yaml`](../render.yaml).
- **Important:** Never upload or copy your local `data/vphishing_cases.db` to Git or Render. On Render Free, SQLite case management still functions per live session/instance lifetime using `VPHISHING_DB_PATH`, but the data is temporary and vanishes when the container sleeps or restarts. Local analyst workstations continue preserving `data/vphishing_cases.db` when `VPHISHING_DB_PATH` is unset.

### Required Environment Variables in Render
| Variable | Value / Setting | Notes |
|---|---|---|
| `VPHISHING_ENV` | `production` | Forces mandatory fail-closed OIDC authentication (no unauthenticated fallback) |
| `VPHISHING_DB_PATH` | `/tmp/vphishing/vphishing_cases.db` | Temporary SQLite path for Render Free demonstration sessions |
| `VPHISHING_LOG_PATH` | `/tmp/vphishing/vphishing.log` | Temporary rotating log path on Render Free |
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
- **Render Free Ephemeral Storage & Sleep:** Render Free has no persistent disk and sleeps after periods of inactivity, causing cold-start delays and complete loss of temporary SQLite case files and logs on restart/sleep/redeploy.
- **SQLite Concurrency:** SQLite works for single-instance demonstrations, but durable multi-session persistence or horizontal scaling requires migrating `src/case_store.py` to an external managed database (such as PostgreSQL).
- **External API Privacy:** Enabling Threat Intel lookups on a hosted instance still transmits extracted URLs, domains, and SHA-256 hashes from the Render service to VirusTotal / URLScan.io.
