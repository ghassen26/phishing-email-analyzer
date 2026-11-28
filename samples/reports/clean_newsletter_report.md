# Phishing Email Triage Report

- **Verdict:** **CLEAN (UNVERIFIED: ENRICHMENT SKIPPED — OFFLINE MODE)**
- **Risk Score:** **10 / 100** *(Thresholds: 0–24 CLEAN, 25–59 SUSPICIOUS, 60–100 MALICIOUS)*
- **Source File:** `clean_newsletter.eml`
- **Analyzed At (UTC):** `2026-11-28 08:28:10Z`
- **Enrichment Status:** `SKIPPED_OFFLINE`

> **WARNING — INCOMPLETE VERIFICATION:** ENRICHMENT SKIPPED — OFFLINE MODE. Unchecked or failed indicators are **not** verified benign.

> **Offline Mode Notice:** Threat-intelligence enrichment was skipped (Offline mode requested \(--offline\)). Verdict reflects static header, content, and attachment heuristics only.

> **Analyst Note on CLEAN Verdict:** Automated triage rules did not cross the suspicious score threshold. This indicates an absence of detected automated risk triggers—it is **not** proof of legitimacy, particularly when enrichment or sender authentication is unverified.

## 1. Risk Score Breakdown

| Rule ID | Category | Points | Description | Supporting Evidence (Defanged) |
| :--- | :--- | ---: | :--- | :--- |
| `missing_auth` | authentication | +10 | No verified SPF, DKIM, or DMARC authentication results present | Authentication-Results header is unverified \(no trusted\_authserv\_ids configured\) |

## 2. Unchecked & Unverified Indicators

**5 of 5** indicator(s) were not verified by VirusTotal and must **never** be treated as benign:

| Type | Defanged Indicator | Status | Reason / Detail |
| :--- | :--- | :--- | :--- |
| `sha256` | `8356a4a2f0465dae6f2ac9ca6c98a5c97002315dbdaee93fc6d6886004759521` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `url` | `hxxps://www[.]example[.]com/blog/q4-platform-notes` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `domain` | `news[.]example[.]com` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `domain` | `www[.]example[.]com` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `ip` | `192[.]0[.]2[.]15` | `SKIPPED_NON_ROUTABLE` | Non-routable IP \(documentation \(RFC 5737\)\) |

## 3. Extracted Indicators of Compromise (Defanged)

### URLs (1)
| Defanged URL | Host | Source | Visible Anchor Text / Mismatch |
| :--- | :--- | :--- | :--- |
| `hxxps://www[.]example[.]com/blog/q4-platform-notes` | `www[.]example[.]com` | `html` | hxxps://www[.]example[.]com/blog/q4-platform-notes |

### Domains (2)
- `news[.]example[.]com`
- `www[.]example[.]com`

### IP Addresses (1)
| Defanged IP | Version | Routable | Source | Notes |
| :--- | :---: | :---: | :--- | :--- |
| `192[.]0[.]2[.]15` | IPv4 | No | `received` | documentation \(RFC 5737\) |

### Attachments (1)
| Filename (Escaped) | Content-Type | Size (Bytes) | SHA-256 |
| :--- | :--- | ---: | :--- |
| Release\_Summary.txt | `text/plain` | 67 | `8356a4a2f0465dae6f2ac9ca6c98a5c97002315dbdaee93fc6d6886004759521` |

## 4. VirusTotal API v3 Enrichment Results

| Type | Defanged Indicator | Status | Detections (Malicious / Total) | Suspicious | Cache | Notes |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `sha256` | `8356a4a2f0465dae6f2ac9ca6c98a5c97002315dbdaee93fc6d6886004759521` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `url` | `hxxps://www[.]example[.]com/blog/q4-platform-notes` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `domain` | `news[.]example[.]com` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `domain` | `www[.]example[.]com` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `ip` | `192[.]0[.]2[.]15` | `SKIPPED_NON_ROUTABLE` | — | — | — | Non-routable IP \(documentation \(RFC 5737\)\) |

## 5. Header & Authentication Analysis

### Envelope & Identity Headers
- **From:** Example Engineering Digest (`digest[@]news[.]example[.]com`)
- **Reply-To:** `digest[@]news[.]example[.]com`
- **Return-Path:** `bounce[@]news[.]example[.]com`
- **Subject:** Q4 Platform Release Notes
- **Date:** Sat, 28 Nov 2026 08:00:00 +0000
- **Message-ID:** &lt;20261128080000.q4digest[@]news[.]example[.]com&gt;

### Email Authentication (`Authentication-Results`)
- **Header Verification State:** **UNVERIFIED (no trusted_authserv_ids allowlist matched — could be sender-injected)**
- **SPF:** `pass`
- **DKIM:** `pass`
- **DMARC:** `pass`

### Received Hop Chain (1 Hops, Top = Most Recent)
| Hop | From Host | By Host | Connecting IP (Defanged) | Timestamp |
| :---: | :--- | :--- | :--- | :--- |
| 0 | mail-out[.]news[.]example[.]com | mx[.]example[.]com | `192[.]0[.]2[.]15` | Sat, 28 Nov 2026 08:00:05 +0000 |

## 6. Recommended SOC Actions

- **No Automated Block Triggered:** Static heuristics and available enrichment did not cross the suspicious threshold; however, advise the recipient to verify unexpected payment, credential, or attachment requests through established internal procedures.
- **Complete Threat-Intel Verification:** One or more indicators were skipped or unverified (offline mode, privacy filter, budget cap, or lookup error). Review Section 2 (*Unchecked & Unverified Indicators*) before closing the ticket.
- **Configure Trusted MTA Allowlist:** `Authentication-Results` was not matched against a configured `trusted_authserv_ids` allowlist; verify border MTA authentication logs directly before relying on header pass claims.
