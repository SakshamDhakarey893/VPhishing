# Sample Investigation Report 3 — Malicious-Indicator Training Email (Synthetic)

> **Notice:** This is a **harmless synthetic training report** created for documentation and portfolio demonstration. No live malware or real malicious domains are used (`example.invalid`, RFC 5737 `198.51.100.0/24`).

- **Case ID:** `SYNTHETIC-CASE-20261227-MALIC003` *(Synthetic example)*
- **Sample File:** `urgent_invoice_training.eml`
- **Sender Information:** `Billing Support <billing@trusted-bank.example.com>` (`Return-Path: <bounce@spoof-relay.example.invalid>`)

## Header Findings
- `from_domain`: `trusted-bank.example.com`
- `return_path_domain`: `spoof-relay.example.invalid`
- `Authentication-Results`: `spf=fail`, `dkim=fail`, `dmarc=fail`
- Observations:
  - `SPF authentication failure detected.` (+10)
  - `DKIM authentication failure detected.` (+10)
  - `DMARC authentication failure detected.` (+15)
  - `From and Return-Path domains differ. Investigate whether this is expected.` (+10)

## URL Findings
- `hxxp://198[.]51[.]100[.]77/secure/login/verify`
  - Static findings: `URL uses an IP address instead of a domain`, `URL does not use HTTPS`, `Potentially sensitive keyword found: secure`, `Potentially sensitive keyword found: login`, `Potentially sensitive keyword found: verify`.

## Attachment Findings
- `invoice_april.pdf.exe` (`actual_file_type: EXE/DLL` via `MZ` header, synthetic SHA-256: `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`)
  - Static findings: `Multiple filename extensions detected` (+15), `Windows executable file detected` (+15).

## Extracted IOCs
- `urls`: `hxxp://198[.]51[.]100[.]77/secure/login/verify`
- `ip_addresses`: `198.51.100.77` *(RFC 5737 documentation IP)*
- `domains`: `trusted-bank.example.com`, `spoof-relay.example.invalid`
- `email_addresses`: `billing@trusted-bank.example.com`
- `sha256_hashes`: `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`

## Threat Intelligence Findings (Mocked / Training Example)
- VirusTotal (URL): `malicious=8, suspicious=2, harmless=45, undetected=15` *(mocked training output, +25)*.
- VirusTotal (Attachment Hash): `malicious=14, suspicious=1, harmless=0, undetected=40` *(mocked training output, +25)*.
- URLScan.io (Historical Search): `1` scan flagged `malicious=True` *(mocked training output)*.

## Risk Assessment & Verdict
- **Automated Risk Score:** `100/100` (capped; raw indicator sum exceeds 100) — `CRITICAL`
- **Analyst Verdict:** `Malicious`
- **Investigation Conclusion:** Converging evidence across failed `SPF`/`DKIM`/`DMARC`, `Return-Path` domain mismatch, raw IP credential-harvesting URL, deceptive double-extension `.pdf.exe` payload (`MZ` executable magic bytes), and mocked VirusTotal/URLScan malicious detections. Recommended SOC actions: quarantine email, block extracted IOCs, and reset affected user credentials if clicked.
