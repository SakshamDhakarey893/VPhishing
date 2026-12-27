# Sample Investigation Report 1 — Benign Email (Synthetic)

> **Notice:** This is a **harmless synthetic training report** created for documentation and portfolio demonstration. All addresses, domains, and hashes are synthetic.

- **Case ID:** `SYNTHETIC-CASE-20261227-BENIGN01` *(Synthetic example)*
- **Sample File:** `monthly_security_newsletter.eml`
- **Sender Information:** `Newsletter Team <newsletter@company-example.com>` (`Return-Path: <bounce@company-example.com>`)

## Header Findings
- `from_domain`: `company-example.com`
- `return_path_domain`: `company-example.com` (aligned)
- `Authentication-Results`: `spf=pass`, `dkim=pass`, `dmarc=pass`
- Observations: None.

## URL Findings
- `hxxps://company-example[.]com/security-bulletin`
  - Static findings: None (`https`, clean domain, no sensitive credential keywords).

## Attachment Findings
- `security_digest.pdf` (`PDF` magic bytes match `.pdf` extension, `size_bytes: 18420`, synthetic SHA-256: `1111111111111111111111111111111111111111111111111111111111111111`).
  - Static findings: None.

## Extracted IOCs
- `urls`: `hxxps://company-example[.]com/security-bulletin`
- `domains`: `company-example.com`
- `email_addresses`: `newsletter@company-example.com`
- `sha256_hashes`: `1111111111111111111111111111111111111111111111111111111111111111`

## Threat Intelligence Findings (Mocked / Offline Example)
- VirusTotal (URL / Hash / Domain): `malicious=0, suspicious=0, harmless=64, undetected=8` *(mocked training output)*.
- URLScan.io: `0` malicious hits.

## Risk Assessment & Verdict
- **Automated Risk Score:** `0/100` (`LOW`)
- **Analyst Verdict:** `Benign`
- **Investigation Conclusion:** Sender authentication (`SPF`, `DKIM`, `DMARC`) passed with full domain alignment, the single HTTPS link points to the organization's verified domain, and the PDF attachment matches its magic signature with zero threat-intel detections. Closed as Benign.
