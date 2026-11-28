# Phishing Email Triage Report

- **Verdict:** **MALICIOUS (ENRICHMENT SKIPPED — OFFLINE MODE)**
- **Risk Score:** **100 / 100** *(uncapped raw total: 275)* *(Thresholds: 0–24 CLEAN, 25–59 SUSPICIOUS, 60–100 MALICIOUS)*
- **Source File:** `malicious_credential_phish.eml`
- **Analyzed At (UTC):** `2026-11-28 08:28:10Z`
- **Enrichment Status:** `SKIPPED_OFFLINE`

> **WARNING — INCOMPLETE VERIFICATION:** ENRICHMENT SKIPPED — OFFLINE MODE. Unchecked or failed indicators are **not** verified benign.

> **Offline Mode Notice:** Threat-intelligence enrichment was skipped (Offline mode requested \(--offline\)). Verdict reflects static header, content, and attachment heuristics only.

## 1. Risk Score Breakdown

| Rule ID | Category | Points | Description | Supporting Evidence (Defanged) |
| :--- | :--- | ---: | :--- | :--- |
| `spf_fail` | authentication | +20 | SPF authentication failed or returned permerror | SPF=fail \(unverified header\) |
| `dkim_fail` | authentication | +20 | DKIM signature check failed or returned permerror | DKIM=fail \(unverified header\) |
| `dmarc_fail` | authentication | +25 | DMARC alignment/policy verification failed | DMARC=fail \(unverified header\) |
| `reply_to_domain_mismatch` | headers | +20 | Reply-To domain does not match From domain | From domain 'xn--secrity-90a[.]example[.]org' \!= Reply-To domain 'drop[.]example[.]net' |
| `display_name_spoof` | headers | +20 | From display name contains a mismatched email address or domain | From display name 'IT Security Team security[@]example[.]com' references 'security[@]example[.]com' while actual sender domain is 'xn--secrity-90a[.]example[.]org' |
| `ip_literal_url` | urls\_content | +25 | URL uses a raw IP address instead of a domain name | IP-hosted URL\(s\): hxxp://198[.]51[.]100[.]77/login?email=employee[@]example[.]com |
| `anchor_href_mismatch` | urls\_content | +25 | HTML link text displays a domain different from the actual href target | Deceptive HTML link\(s\): visible 'sso[.]example[.]com' -&gt; target '198[.]51[.]100[.]77' |
| `punycode_domain` | urls\_content | +20 | IDN punycode \(xn--\) domain detected in sender or URL | Punycode domain\(s\): xn--secrity-90a[.]example[.]org |
| `insecure_http_credential_url` | urls\_content | +15 | Unencrypted HTTP URL points to a login or credential path | Unencrypted HTTP credential link\(s\): hxxp://198[.]51[.]100[.]77/login?email=employee[@]example[.]com |
| `urgency_keywords` | urls\_content | +10 | Subject or body contains multiple phishing urgency/lure phrases | Matched 7 lure phrases: urgent, verify your account, suspended, unusual sign-in, wire transfer |
| `executable_or_script_attachment` | attachments | +40 | Attachment has a dangerous executable, script, or disk-image extension | Executable/script attachment\(s\): Urgent\_Wire\_Details.pdf.exe \(.exe\) |
| `double_extension_attachment` | attachments | +35 | Attachment uses a deceptive double extension \(e.g., .pdf.exe\) | Deceptive double-extension attachment\(s\): Urgent\_Wire\_Details.pdf.exe \(.pdf.exe\) |

## 2. Unchecked & Unverified Indicators

**6 of 6** indicator(s) were not verified by VirusTotal and must **never** be treated as benign:

| Type | Defanged Indicator | Status | Reason / Detail |
| :--- | :--- | :--- | :--- |
| `sha256` | `ebe70a6c0749fc1366c8f9d46722ebf1376d344dde019cfb1d67806efadf6e7f` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `url` | `hxxp://198[.]51[.]100[.]77/login?email=employee[@]example[.]com` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `domain` | `xn--secrity-90a[.]example[.]org` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `domain` | `drop[.]example[.]net` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `ip` | `198[.]51[.]100[.]77` | `SKIPPED_NON_ROUTABLE` | Non-routable IP \(documentation \(RFC 5737\)\) |
| `ip` | `2001[:]db8[:][:]bad[:]1` | `SKIPPED_NON_ROUTABLE` | Non-routable IP \(documentation \(RFC 3849\)\) |

## 3. Extracted Indicators of Compromise (Defanged)

### URLs (1)
| Defanged URL | Host | Source | Visible Anchor Text / Mismatch |
| :--- | :--- | :--- | :--- |
| `hxxp://198[.]51[.]100[.]77/login?email=employee[@]example[.]com` | `198[.]51[.]100[.]77` | `html` | **MISMATCH:** displays hxxps://sso[.]example[.]com/login (claimed `sso[.]example[.]com`) |

### Domains (2)
- `xn--secrity-90a[.]example[.]org`
- `drop[.]example[.]net`

### IP Addresses (2)
| Defanged IP | Version | Routable | Source | Notes |
| :--- | :---: | :---: | :--- | :--- |
| `198[.]51[.]100[.]77` | IPv4 | No | `received` | documentation \(RFC 5737\) |
| `2001[:]db8[:][:]bad[:]1` | IPv6 | No | `received` | documentation \(RFC 3849\) |

### Attachments (1)
| Filename (Escaped) | Content-Type | Size (Bytes) | SHA-256 |
| :--- | :--- | ---: | :--- |
| Urgent\_Wire\_Details.pdf.exe | `application/octet-stream` | 72 | `ebe70a6c0749fc1366c8f9d46722ebf1376d344dde019cfb1d67806efadf6e7f` |

## 4. VirusTotal API v3 Enrichment Results

| Type | Defanged Indicator | Status | Detections (Malicious / Total) | Suspicious | Cache | Notes |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `sha256` | `ebe70a6c0749fc1366c8f9d46722ebf1376d344dde019cfb1d67806efadf6e7f` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `url` | `hxxp://198[.]51[.]100[.]77/login?email=employee[@]example[.]com` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `domain` | `xn--secrity-90a[.]example[.]org` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `domain` | `drop[.]example[.]net` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `ip` | `198[.]51[.]100[.]77` | `SKIPPED_NON_ROUTABLE` | — | — | — | Non-routable IP \(documentation \(RFC 5737\)\) |
| `ip` | `2001[:]db8[:][:]bad[:]1` | `SKIPPED_NON_ROUTABLE` | — | — | — | Non-routable IP \(documentation \(RFC 3849\)\) |

## 5. Header & Authentication Analysis

### Envelope & Identity Headers
- **From:** IT Security Team security[@]example[.]com (`alert[@]xn--secrity-90a[.]example[.]org`)
- **Reply-To:** `collector[@]drop[.]example[.]net`
- **Return-Path:** `bounce[@]drop[.]example[.]net`
- **Subject:** Urgent Security Alert: Verify Your Account Within 24 Hours
- **Date:** Sat, 28 Nov 2026 08:30:00 +0000
- **Message-ID:** &lt;20261128083000.sec991[@]drop[.]example[.]net&gt;

### Email Authentication (`Authentication-Results`)
- **Header Verification State:** **UNVERIFIED (no trusted_authserv_ids allowlist matched — could be sender-injected)**
- **SPF:** `fail`
- **DKIM:** `fail`
- **DMARC:** `fail`

### Received Hop Chain (2 Hops, Top = Most Recent)
| Hop | From Host | By Host | Connecting IP (Defanged) | Timestamp |
| :---: | :--- | :--- | :--- | :--- |
| 0 | relay-edge[.]example[.]org | mx[.]example[.]com | `198[.]51[.]100[.]77` | Sat, 28 Nov 2026 08:30:12 +0000 |
| 1 | workstation[.]example[.]net | relay-edge[.]example[.]org | `2001[:]db8[:][:]bad[:]1` | Sat, 28 Nov 2026 08:30:02 +0000 |

## 6. Recommended SOC Actions

- **Quarantine & Purge:** Quarantine the email immediately and search mail logs by `Message-ID` / sender to purge copies across all recipient mailboxes.
- **Block Infrastructure:** Add malicious/deceptive sender domains, originating external IPs, and target URLs (after reviewing against business-critical domains) to SEG, DNS, and proxy blocklists.
- **Hunt for Clicks & Reset Credentials:** Query proxy, DNS, and IdP sign-in logs for any user connections to the extracted URLs/domains; if any user clicked or submitted credentials, revoke active sessions and force password + MFA reset.
- **Endpoint Containment:** Search EDR telemetry for the attachment SHA-256 hash(es); isolate any host where the attachment was saved or executed.
- **Complete Threat-Intel Verification:** One or more indicators were skipped or unverified (offline mode, privacy filter, budget cap, or lookup error). Review Section 2 (*Unchecked & Unverified Indicators*) before closing the ticket.
- **Configure Trusted MTA Allowlist:** `Authentication-Results` was not matched against a configured `trusted_authserv_ids` allowlist; verify border MTA authentication logs directly before relying on header pass claims.
