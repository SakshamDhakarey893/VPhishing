# Reusable SOC Phishing Triage Checklist

## 1. Intake & Safety
- [ ] Confirm `.eml` file source and Case ID in VPhishing (`CASE-YYYYMMDD-XXXXXXXX`).
- [ ] Verify whether the email contains restricted data before enabling external Threat Intel lookups.
- [ ] Never execute attachments or open extracted URLs on the host machine.

## 2. Email Header & Authentication Checks
- [ ] Inspect `From` display name vs. actual `from_domain`.
- [ ] Compare `From` domain against `Return-Path` domain.
- [ ] Review `Authentication-Results` (`SPF`, `DKIM`, `DMARC`).
- [ ] Inspect `Received` relay headers for unexpected hops.
- [ ] Verify `Message-ID` presence and format.

## 3. URL Investigation
- [ ] Review all defanged URLs (`hxxps://...`) extracted by VPhishing.
- [ ] Check for raw IP URLs, non-HTTPS links, embedded `user:pass@`, punycode (`xn--`), or lure keywords.
- [ ] Query passive VirusTotal / URLScan intelligence (if approved).

## 4. Attachment Investigation (Static Only)
- [ ] Compare filename extension against detected magic-byte signature (`PDF`, `EXE/DLL`, `ZIP`, etc.).
- [ ] Check for deceptive double extensions (e.g., `.pdf.exe`).
- [ ] Record file size and `SHA-256` hash.
- [ ] Query VirusTotal by `SHA-256` hash only (never upload sensitive attachments).

## 5. IOC Correlation, Verdict & Reporting
- [ ] Review extracted IOCs (`urls`, `domains`, `ip_addresses`, `email_addresses`, `sha256_hashes`).
- [ ] Check **Cross-Case IOC Correlations** for repeated campaign infrastructure.
- [ ] Assign evidence-backed analyst verdict (`Benign`, `Suspicious`, `Malicious`, `Inconclusive`).
- [ ] Record triage notes and export sanitized CSV / structured JSON report.
