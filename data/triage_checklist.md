# Phishing Triage Checklist

### Email Metadata
- [ ] Verify sender address.
- [ ] Check Reply-To address.
- [ ] Inspect Return-Path.
- [ ] Review subject line.
- [ ] Inspect Received headers.

### Authentication
- [ ] Check SPF.
- [ ] Check DKIM.
- [ ] Check DMARC.

### URL Investigation
- [ ] Extract all URLs.
- [ ] Inspect suspicious domains.
- [ ] Check URL reputation.
- [ ] Inspect redirects using approved tools.

### Attachment Investigation
- [ ] Identify attachment type.
- [ ] Calculate SHA-256.
- [ ] Inspect file metadata.
- [ ] Check file reputation.

### Final Assessment
- [ ] Extract IOCs.
- [ ] Correlate intelligence findings.
- [ ] Assign classification.
- [ ] Generate investigation report.
