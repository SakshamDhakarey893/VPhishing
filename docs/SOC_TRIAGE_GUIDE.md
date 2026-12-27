# SOC Analyst Triage Guide — Investigating Emails with VPhishing

This guide walks beginner SOC analysts through a repeatable, evidence-based phishing triage workflow using **VPhishing**.

---

## 1. Initial Email Assessment

Before opening **Email Investigation**, verify the source of the `.eml` file (e.g., user-reported phishing submission) and confirm whether the email contains confidential data that must remain **offline** (keep external Threat Intel disabled unless approved).

Upload the `.eml` file in VPhishing. The platform validates the `.eml` extension, MIME type, 10 MB size limit, and RFC 5322 headers before parsing.

---

## 2. Sender Verification

Check the **`From`** header on the **Dashboard** case inspector:
- Does the display name claim to be a well-known brand or executive while the actual domain (`from_domain`) belongs to an unrelated free webmail or lookalike domain?
- Are `From` or `Message-ID` headers missing? (VPhishing flags `Missing From header.` and `Missing Message-ID header.`.)

---

## 3. Understanding SPF, DKIM, and DMARC

VPhishing inspects `Authentication-Results` headers for three core email authentication mechanisms:

| Mechanism | What It Verifies | Failure Meaning |
|---|---|---|
| **SPF** (Sender Policy Framework) | Whether the sending mail server IP is authorized by the domain's DNS TXT record | `fail` / `softfail`: Sending server is not authorized by that domain (+10 risk in VPhishing on `fail`) |
| **DKIM** (DomainKeys Identified Mail) | Cryptographic signature verifying the message wasn't altered in transit | `fail`: Signature missing/invalid or message modified (+10 risk) |
| **DMARC** | Whether `From` domain aligns with SPF/DKIM and enforces policy (`reject`/`quarantine`/`none`) | `fail`: Domain alignment failed (+15 risk) |

> **Important:** Missing authentication headers (`[]`) do **not** automatically prove an email is malicious—for example, locally exported or synthetic test emails may lack `Authentication-Results`. Treat missing headers as an inconclusive gap requiring body/URL/attachment checks.

---

## 4. Return-Path Analysis

The **`Return-Path`** header specifies where bounce messages go. Legitimate automated marketing services sometimes use a separate ESP bounce domain, so a mismatch is **not** proof on its own. However, when combined with `SPF/DMARC` failure or urgency lures, a differing `Return-Path` domain (`From and Return-Path domains differ`) is a strong spoofing indicator (+10 risk).

---

## 5. URL Investigation

Never click extracted links on your workstation. VPhishing automatically **defangs** URLs (e.g., `https://evil.com` → `hxxps://evil[.]com`) and checks:
- **IP-based URLs** (`http://198.51.100.42/...`) — legitimate organizations rarely ask users to log into raw IP addresses.
- **Non-HTTPS (`http://`)** — unencrypted credential/lure pages.
- **Embedded userinfo (`user:pass@domain`)** — visual deception trick.
- **Punycode (`xn--`)** — internationalized domain homograph attacks.
- **Sensitive lure keywords** (`login`, `verify`, `password`, `account`, `secure`, `update`, `confirm`).
- **Excessive URL length (> 200 chars)** — often used for redirect chains or token stuffing.

---

## 6. Attachment Analysis

VPhishing inspects attachments **purely in memory** and computes:
- **Magic-byte file type (`actual_file_type`):** Checks leading bytes (`%PDF`, `MZ` for `EXE/DLL`, `PK\x03\x04` for `ZIP`, `\x7fELF` for `ELF`).
- **Extension vs. signature mismatch (+20 risk):** e.g., `statement.pdf` whose magic bytes start with `MZ` (a Windows executable disguised as a PDF).
- **Double extensions (+15 risk):** e.g., `invoice.pdf.exe`.
- **Executable files (+15 risk):** `EXE/DLL` payloads.
- **SHA-256 fingerprint:** Uniquely identifies the exact file bytes for safe hash reputation lookups.

---

## 7. IOC Extraction & Cross-Case Correlation

Open **IOC Tracker** to review extracted URLs, domains, IPv4 addresses, email addresses, and SHA-256 hashes:
- Look at **Related Cases** and the **Cross-Case IOC Correlations** table to see if the same domain, URL, or file hash appeared in other reported emails.
- Remember: a shared benign domain (e.g., a common cloud provider) is **not** proof of a shared attacker—correlate suspicious/malicious IOCs carefully.

---

## 8. Threat Intelligence Interpretation

If external lookups were approved:
- **VirusTotal:** Review `malicious`, `suspicious`, `harmless`, and `undetected` counts. A `not_found` status simply means VirusTotal hasn't seen that hash/URL yet—it does **not** mean the artifact is safe.
- **URLScan.io:** Review `historical_scans` and `malicious_hits`. Only submit a private URL scan when explicitly approved and non-confidential.
- **Rule of thumb:** Threat intelligence is **supporting evidence**, never a blind substitute for analyst judgment.

---

## 9. Risk Score Interpretation

| Score Range | Automated Priority | Guidance |
|---|---|---|
| `0 – 19` | `LOW` | Few or no automated flags; still verify context if headers are missing. |
| `20 – 49` | `MEDIUM` | Notable heuristic flags (e.g., suspicious URLs + domain mismatch); review carefully. |
| `50 – 74` | `HIGH` | Multiple strong indicators (auth failures, disguised attachments, or VT hits); escalate or contain. |
| `75 – 100` | `CRITICAL` | Converging strong phishing/malware evidence; block IOCs and follow incident response playbook. |

---

## 10. Assigning the Final Analyst Verdict

On the **Dashboard**, select the evidence-backed verdict in **Analyst verdict review** and document concise triage notes:
- **`Benign`:** Verified legitimate sender, clean URLs/attachments, no malicious indicators.
- **`Suspicious`:** Strong heuristic anomalies (spoofing, deceptive links, unexpected attachment) without confirmed malware/blocklist hits.
- **`Malicious`:** Confirmed malicious payload, credential-harvesting infrastructure, or multiple converging high-confidence indicators.
- **`Inconclusive`:** Insufficient evidence (e.g., missing headers and no clear benign or malicious proof).

---

## Reusable SOC Triage Checklist

- [ ] Verify `From` display name vs. `from_domain` and `Return-Path` domain.
- [ ] Check `SPF`, `DKIM`, and `DMARC` outcomes in `Authentication-Results`.
- [ ] Inspect all defanged URLs (`hxxps://...`) for IP hosts, punycode, or credential lures.
- [ ] Verify attachment magic signatures vs. extensions and record `SHA-256` hashes.
- [ ] Check **Cross-Case IOC Correlations** for repeated campaign infrastructure.
- [ ] Review external VirusTotal / URLScan intelligence (if approved) as supporting evidence.
- [ ] Assign final **Analyst Verdict**, add notes, and export the JSON/CSV report.
