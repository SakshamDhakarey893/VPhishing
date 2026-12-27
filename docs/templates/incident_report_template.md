# SOC Phishing Incident Report Template

## 1. Case Summary
- **Case ID:** `CASE-YYYYMMDD-XXXXXXXX`
- **Investigation Date (UTC):** `YYYY-MM-DDTHH:MM:SSZ`
- **Assigned Analyst:** `<Analyst Name / Handle>`
- **Sample Filename:** `<filename.eml>`
- **Sample SHA-256:** `<64-char sha256>`
- **Automated Risk Score / Priority:** `<0-100> / <LOW|MEDIUM|HIGH|CRITICAL>`
- **Final Analyst Verdict:** `<Benign | Suspicious | Malicious | Inconclusive>`

## 2. Email & Header Analysis
- **From:** `<sender>`
- **Return-Path:** `<return-path>`
- **SPF / DKIM / DMARC:** `<pass/fail/none>`
- **Header Observations:**
  - `<observation 1>`

## 3. URL & Attachment Findings (Defanged / Static)
- **Extracted URLs (Defanged):**
  - `hxxps://...` — Findings: `<flags>`
- **Attachments:**
  - `<filename>` | Type: `<detected type>` | SHA-256: `<hash>` | Findings: `<flags>`

## 4. Threat Intelligence & IOC Correlation
- **External Lookups Enabled:** `<Yes / No (Offline)>`
- **VirusTotal / URLScan Summary:** `<counts / status>`
- **Correlated Cases:** `<related case IDs or None>`

## 5. Containment & Remediation Actions
- [ ] Email quarantined / purged from recipient mailboxes
- [ ] Malicious domains / URLs / hashes blocked in email gateway & proxy
- [ ] Impacted users notified / credentials rotated (if interaction occurred)

## 6. Analyst Conclusion
`<Concise evidence-based summary justifying the final verdict.>`
