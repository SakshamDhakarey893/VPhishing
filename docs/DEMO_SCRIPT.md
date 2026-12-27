# VPhishing — 5–7 Minute Demonstration Script

**Target Audience:** Cybersecurity recruiters, SOC hiring managers, and technical interviewers.

---

### 1. Introduction (0:00 – 0:45)
- **What to say:**
  > "Hi, I'm Saksham. Today I'm demonstrating **VPhishing**, a defensive phishing email analysis and threat intelligence platform I built in Python and Streamlit. It's designed to replicate the core Level-1 / Level-2 SOC email triage workflow safely on an analyst workstation."

### 2. The Problem It Solves (0:45 – 1:15)
- **What to say:**
  > "When users report suspicious emails as `.eml` files, analysts need to inspect headers, URLs, and attachments without accidentally executing malware or leaking private corporate links to third-party APIs. VPhishing automates static inspection offline by default, tracks cases in SQLite, and gives analysts an explainable risk score."

### 3. Open the SOC Dashboard (1:15 – 1:45)
- **Action:** Show the **Dashboard** page (`streamlit run app.py`).
- **What to point out:** The 7 KPI metrics (Total, Pending, Malicious, Suspicious, Benign, High Risk, Unique IOCs) and the ECharts visual analytics charts (Verdict, Priority, Timeline, IOC Types, Threat Intel Distribution).

### 4. Upload a Harmless Synthetic Email (1:45 – 2:30)
- **Action:** Switch to **Email Investigation**, select `samples/phishing/test_email.eml`.
- **What to say:**
  > "Notice that uploads are validated for `.eml` extension, MIME type, 10 MB limit, and valid RFC 5322 headers. External VirusTotal and URLScan lookups are off by default, and enabling them displays a third-party disclosure warning requiring explicit confirmation."
- **Action:** Click **Start investigation** and point out the generated Case ID (`CASE-YYYYMMDD-XXXXXXXX`).

### 5. Header Analysis (2:30 – 3:05)
- **Action:** Return to **Dashboard** and open the new case in **Automated findings & headers**.
- **What to point out:** `From`, `Return-Path` domain comparison, and `Authentication-Results` (`SPF`, `DKIM`, `DMARC`). Explain that missing auth headers are flagged neutrally rather than assumed malicious.

### 6. URL Analysis & Defanging (3:05 – 3:40)
- **Action:** Scroll to **URL analysis (defanged)**.
- **What to point out:** Every extracted URL is defanged (`hxxps://example[.]com/verify`) so it isn't clickable, `tldextract` runs offline (`suffix_list_urls=()`), and static checks look for IP hosts, non-HTTPS, punycode (`xn--`), and lure keywords.

### 7. Safe Attachment Inspection (3:40 – 4:15)
- **Action:** Point to **Attachment static analysis** (or explain using `docs/sample_reports/sample_malicious_training_report.md`).
- **What to say:**
  > "Attachments are inspected strictly in memory—never executed or saved permanently. We compare file magic bytes like `%PDF` or `MZ` against the extension, flag double extensions like `.pdf.exe`, and compute a `SHA-256` hash so VirusTotal is queried by hash only."

### 8. IOCs & Threat Intelligence (4:15 – 4:55)
- **Action:** Switch to **IOC Tracker**.
- **What to point out:** Filterable URLs, domains, IPv4s, emails, and SHA-256 hashes with reputation, provider, detection stats, and CSV export protected against spreadsheet formula injection (`CWE-1236`).

### 9. Risk Scoring & Analyst Verdict Update (4:55 – 5:35)
- **Action:** On **Dashboard**, update **Analyst verdict review** (e.g., select `Suspicious`, add triage notes, click **Save analyst verdict**).
- **What to say:**
  > "Automated risk scores (`0–100`) and threat-intel hits are supporting evidence—not a final verdict. The analyst always makes and persists the final verdict in SQLite."

### 10. Cross-Case IOC Correlation & Report Export (5:35 – 6:15)
- **Action:** Show **Cross-case IOC correlations** and then open **Reports** to preview/download the structured SOC JSON report.
- **What to say:**
  > "If an indicator appears in two or more cases, VPhishing highlights the shared cases as supporting correlation. Finally, the analyst can export a structured JSON report for incident documentation."

### 11. Conclusion (6:15 – 6:40)
- **What to say:**
  > "To wrap up, VPhishing combines modular Python parsing, defensive security boundaries, SQLite persistence, and 43 automated `unittest` checks—making it reliable, auditable, and safe for SOC triage. Thank you!"
