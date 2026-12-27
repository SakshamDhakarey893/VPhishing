# VPhishing Deployment Guide

## 1. Local Windows Deployment (Recommended for Analyst Workstations)

1. **Install Python 3.11+** from python.org (or Microsoft Store) and verify:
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
   Edit `.env` to add `VT_API_KEY` and `URLSCAN_API_KEY` if you intend to run online lookups.
6. **Initialize the SQLite database:**
   The database (`data/vphishing_cases.db`) initializes automatically on app startup or via:
   ```powershell
   python -c "from src.case_store import init_case_db; init_case_db()"
   ```
7. **Run automated tests:**
   ```powershell
   python -m unittest discover -s tests -v
   ```
8. **Start Streamlit (bound to `127.0.0.1` via `.streamlit/config.toml`):**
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

## 3. Shared / Cloud Streamlit Deployment Considerations

Before deploying VPhishing beyond `localhost` (such as a shared internal VM, Docker container, or Streamlit Community Cloud), review these critical security and architectural limitations:

1. **Authentication (Required Before Non-Local Exposure):**
   - **Never expose an unauthenticated investigation dashboard publicly.** Without authentication, anyone with network access could upload files, read historical cases/IOCs, or consume your VirusTotal/URLScan API quota.
   - Install `pip install "streamlit[auth]"` and configure `.streamlit/secrets.toml` with `[auth]` OIDC settings and `allowed_analysts` (see `.streamlit/secrets.toml.example`).
2. **SQLite Persistence Limitation on Ephemeral Platforms:**
   - VPhishing persists cases in local SQLite (`data/vphishing_cases.db`). On ephemeral container platforms (e.g., Streamlit Community Cloud) where the container filesystem resets on redeploys or sleep, **SQLite investigation history will not persist reliably across restarts**.
   - For multi-user or cloud-hosted deployments, run on a dedicated VM/container with a persistent mounted volume and regular backups, or migrate `src/case_store.py` to a managed relational database (e.g., PostgreSQL).
3. **Secrets Management:**
   - Never commit `.env` or `.streamlit/secrets.toml`. On cloud platforms, configure `VT_API_KEY`, `URLSCAN_API_KEY`, and `[auth]` exclusively through the host's encrypted secrets manager.
4. **File Upload Handling:**
   - `.streamlit/config.toml` caps uploads at `10 MB` (`maxUploadSize = 10`) and `validate_uploaded_eml` enforces `.eml` + RFC 5322 validation inside `tempfile.TemporaryDirectory()`. Ensure reverse proxies (Nginx/Caddy) enforce matching `client_max_body_size 10m` limits and HTTPS TLS termination.
5. **Network Exposure & Privacy:**
   - Restrict shared instances via VPN, corporate SSO, or firewall allowlists. Remember that enabling external threat-intel lookups transmits extracted URLs, domains, and file hashes to VirusTotal / URLScan.io.
6. **Logging:**
   - `logs/vphishing.log` rotates at 1 MB × 3 backups. On container hosts, forward logs to stdout or centralized SIEM logging if filesystem storage is ephemeral.
