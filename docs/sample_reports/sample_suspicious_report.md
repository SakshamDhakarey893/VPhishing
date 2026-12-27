# Sample Investigation Report 2 — Suspicious Email (Synthetic)

> **Notice:** This is a **harmless synthetic training report** created for documentation and portfolio demonstration. All addresses, domains, and IPs are synthetic (`example.com`, RFC 5737 `203.0.113.0/24`).

- **Case ID:** `SYNTHETIC-CASE-20261227-SUSP0002` *(Synthetic example)*
- **Sample File:** `account_verification_notice.eml`
- **Sender Information:** `Account Desk <support@vendor-example.com>` (`Return-Path: <mailer@relay-example.net>`)

## Header Findings
- `from_domain`: `vendor-example.com`
- `return_path_domain`: `relay-example.net`
- `Authentication-Results`: `spf=softfail`, `dkim=none`, `dmarc=none`
- Observations:
  - `From and Return-Path domains differ. Investigate whether this is expected.`
  - `SPF returned softfail.`

## URL Findings
- `hxxp://portal-verify[.]vendor-example[.]net/account/login`
  - Static findings: `URL does not use HTTPS`, `Potentially sensitive keyword found: account`, `Potentially sensitive keyword found: login`.

## Attachment Findings
- Total attachments: `0`.

## Extracted IOCs
- `urls`: `hxxp://portal-verify[.]vendor-example[.]net/account/login`
- `domains`: `vendor-example.com`, `relay-example.net`, `portal-verify.vendor-example.net`
- `ip_addresses`: `203.0.113.45` *(RFC 5737 documentation IP)*
- `email_addresses`: `support@vendor-example.com`

## Threat Intelligence Findings (Mocked / Training Example)
- VirusTotal (URL): `status=not_found` (not previously indexed) *(mocked training output)*.
- VirusTotal (Sender Domain): `malicious=0, suspicious=1, harmless=42, undetected=20` *(mocked training output)*.
- URLScan.io: `0` historical scans found.

## Risk Assessment & Verdict
- **Automated Risk Score:** `20/100` (`MEDIUM` — `+10` domain mismatch, `+10` suspicious URL characteristics)
- **Analyst Verdict:** `Suspicious`
- **Investigation Conclusion:** Unencrypted `http://` login link combined with `Return-Path` domain mismatch and `SPF softfail` warrants caution, even though no VirusTotal malicious detections exist. Escalated to verify with the sender/vendor out-of-band before permitting user access.
