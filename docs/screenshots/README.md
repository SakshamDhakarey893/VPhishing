# Screenshots Capture Guide

No screenshots are fabricated in this repository. To capture genuine screenshots of the running VPhishing SOC dashboard for your GitHub README and portfolio:

1. Start the application locally:
   ```powershell
   streamlit run app.py
   ```
2. Open `http://127.0.0.1:8501` in your browser and upload a harmless synthetic email (such as `samples/phishing/test_email.eml`) via **Email Investigation**.
3. Save the following screenshots in `docs/screenshots/` (using harmless synthetic data only—never real personal emails or live API keys):

| Filename | What to Capture |
|---|---|
| `01_main_dashboard.png` | **Dashboard** KPI row (7 metrics) and the ECharts visual analytics charts |
| `02_email_upload.png` | **Email Investigation** page showing `.eml` uploader and external disclosure confirmation |
| `03_header_analysis.png` | Case Inspector **Automated findings & headers** panel (`SPF`/`DKIM`/`DMARC`, `Return-Path`) |
| `04_url_analysis.png` | **URL analysis (defanged)** table showing `hxxps://...` URLs and static flags |
| `05_attachment_analysis.png` | **Attachment static analysis** table showing magic type, `SHA-256`, and VirusTotal status |
| `06_ioc_tracker.png` | **IOC Tracker** page with filters, enriched IOC table, and CSV download button |
| `07_case_management.png` | **Case management & search** filters plus **Analyst verdict review** form |
| `08_threat_intel_results.png` | Threat intelligence detection distribution chart and optional URLScan submission card |
| `09_report_export.png` | **Reports** page showing structured JSON report preview and download buttons |
