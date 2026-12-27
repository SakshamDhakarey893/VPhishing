# VPhishing — Portfolio, Resume & SOC Interview Preparation

---

## 1. Resume Project Entry

**VPhishing — Phishing Email Analysis & Threat Intelligence Platform** *(Python, Streamlit, SQLite, VirusTotal API v3, URLScan.io)*
- Built a modular phishing triage platform in Python to parse `.eml` files, inspect `SPF`/`DKIM`/`DMARC` and `Return-Path` alignment, defang and analyze extracted URLs offline, and verify attachment magic bytes and `SHA-256` hashes purely in memory.
- Implemented SQLite case management (`cases`, `case_iocs`) with unique Case IDs, analyst verdict/notes tracking, cross-case IOC correlation, and CSV exports hardened against spreadsheet formula injection (`CWE-1236`).
- Integrated opt-in VirusTotal v3 (URL/domain/hash) and confirmation-gated URLScan.io lookups with timeout, rate-limit (`HTTP 429`), and offline-fallback handling, plus rotating audit logging without exposing secrets or raw email contents.
- Developed an automated `unittest` and Streamlit `AppTest` suite (`43` passing tests using temporary databases and mocked API responses) validating `[X]` synthetic samples across `[Y]` triage workflows. *(Replace `[X]` and `[Y]` only with metrics you directly observe.)*

---

## 2. GitHub Profile Project Description

> **VPhishing** is a Python & Streamlit SOC phishing triage platform for safe `.eml` header, URL, and static attachment inspection, opt-in VirusTotal/URLScan enrichment, SQLite case management, and cross-case IOC correlation.

---

## 3. LinkedIn Project Description

> I built **VPhishing**, an end-to-end Blue Team email investigation platform designed around real-world Level-1/Level-2 SOC workflows. Using Python, Streamlit, and SQLite, VPhishing validates uploaded `.eml` files safely in ephemeral storage, inspects email authentication (`SPF`, `DKIM`, `DMARC`, `Return-Path`), defangs suspicious URLs, checks attachment magic-byte signatures and `SHA-256` hashes in memory, correlates Indicators of Compromise (IOCs) across investigations, and lets analysts assign persistent verdicts and export structured reports. External VirusTotal and URLScan.io integrations are strictly opt-in with third-party disclosure warnings and full offline support. Verified with 43 automated unit and UI tests.

---

## 4. SOC Analyst Interview Preparation (15 Questions & Answers)

### 1. What email headers do you inspect first when triaging a suspected phishing email?
**Answer:** I inspect `From`, `Return-Path`, `Message-ID`, `Authentication-Results`, and `Received`. Comparing `From` against `Return-Path` reveals whether bounce addresses differ from the visible sender, while `Received` traces the actual SMTP relay path.

### 2. How do SPF, DKIM, and DMARC work together, and what does a failure mean?
**Answer:** **SPF** verifies whether the sending server IP is authorized by the domain's DNS record. **DKIM** verifies a cryptographic signature proving message integrity. **DMARC** enforces alignment between the `From` header domain and SPF/DKIM. A failure indicates spoofing or misconfiguration, whereas missing headers simply mean insufficient evidence rather than automatic guilt.

### 3. Why does VPhishing defang URLs (`hxxps://example[.]com`)?
**Answer:** Defanging neutralizes clickable hyperlinks so an analyst, ticket system, or spreadsheet viewer cannot accidentally click or prefetch a malicious URL during triage or reporting.

### 4. What static URL phishing indicators does VPhishing look for?
**Answer:** It checks for raw IP-based hosts, unencrypted `http://` schemes, embedded `user:pass@` credentials, punycode (`xn--`) homograph domains, sensitive lure keywords (`login`, `verify`, `password`), excessive URL length (`> 200` chars), and extracts the registered domain offline using `tldextract`.

### 5. Why should attachments never be opened or executed on the host workstation, and how does VPhishing inspect them?
**Answer:** Opening attachments on a host risks executing macros, scripts, or droppers. VPhishing decodes attachment bytes purely in memory, checks leading magic bytes (`%PDF`, `MZ`, `PK\x03\x04`) against the filename extension, flags double extensions (e.g., `.pdf.exe`), and computes a `SHA-256` hash.

### 6. Why do we calculate a SHA-256 hash instead of relying only on a filename?
**Answer:** Attackers rename files trivially, but changing a single bit changes the cryptographic `SHA-256` digest. `SHA-256` uniquely identifies the exact file payload for threat-intel lookups and IOC correlation without uploading sensitive files.

### 7. Which IOC types does VPhishing extract, and how are they used?
**Answer:** It extracts URLs, domains, IPv4 addresses, email addresses, and `SHA-256` hashes. SOC teams use them for threat-intel enrichment, cross-case correlation, and blocking confirmed malicious infrastructure in email gateways, proxies, and EDR tools.

### 8. How does VPhishing protect privacy when integrating with VirusTotal?
**Answer:** External lookups are disabled by default and require explicit confirmation of a third-party disclosure warning. For attachments, VPhishing queries VirusTotal strictly by `SHA-256` hash (`GET /api/v3/files/{hash}`) and never uploads raw attachment files.

### 9. Why does URLScan.io submission require explicit per-URL confirmation in VPhishing?
**Answer:** Submitting a URL to URLScan triggers a live fetch to that URL, which can alert an attacker (e.g., unique tracking tokens in phishing links) or leak sensitive internal URLs. VPhishing searches historical scans first and blocks `POST` submissions (`visibility="private"`) unless the analyst explicitly confirms a specific URL.

### 10. How does VPhishing's risk scoring work, and why isn't a risk score the final verdict?
**Answer:** `calculate_risk` assigns transparent points (capped at `100`) for header auth failures, domain mismatches, suspicious URLs, attachment mismatches/executables, and supporting VirusTotal hits, mapping to `LOW`/`MEDIUM`/`HIGH`/`CRITICAL`. It is a triage aid—not proof—so the human analyst assigns the final verdict (`Benign`, `Suspicious`, `Malicious`, `Inconclusive`).

### 11. Why did you choose SQLite (`src/case_store.py`) for case management, and what are its limits?
**Answer:** SQLite is zero-configuration, serverless, and ideal for single-analyst workstations, supporting relational foreign keys (`cases` ↔ `case_iocs`) and cross-case IOC correlation. For multi-analyst concurrent cloud deployments, it should be replaced with a persistent database server like PostgreSQL.

### 12. How did you structure the Streamlit app (`app.py`) for usability and performance?
**Answer:** I separated UI rendering (`app.py`) from business logic (`src/`), cached SQLite reads with `@st.cache_data(ttl=10)` (clearing cache on writes), used ECharts visualizations and filterable tables, and verified UI flows using headless `AppTest`.

### 13. Why is modular Python architecture important in a SOC tool?
**Answer:** Keeping header, URL, attachment, IOC, triage, and storage modules independent lets each analyzer run via CLI or dashboard, simplifies mocking external APIs in `unittest`, and enables fault isolation so one malformed component doesn't crash the entire investigation.

### 14. What security precautions did you implement inside VPhishing itself?
**Answer:** Upload validation (`.eml`, MIME, 10 MB limit, path-traversal rejection, RFC 5322 parsing), ephemeral `tempfile` handling, parameterized SQLite queries, verdict allowlist validation, CSV formula injection neutralization (`CWE-1236`), rotating logs without secrets/raw bodies, and optional OIDC authentication (`st.login()`).

### 15. How do you handle potential false positives during triage?
**Answer:** I avoid treating any single heuristic (like a `Return-Path` mismatch from a marketing ESP, a `not_found` VirusTotal hash, or a shared benign domain across cases) as definitive proof. Instead, I correlate multiple signals, check external intel as supporting evidence, and use `Inconclusive` or `Suspicious` verdicts when verification is needed.
