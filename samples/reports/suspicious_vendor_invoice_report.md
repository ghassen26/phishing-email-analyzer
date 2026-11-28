# Phishing Email Triage Report

- **Verdict:** **SUSPICIOUS (ENRICHMENT SKIPPED — OFFLINE MODE)**
- **Risk Score:** **40 / 100** *(Thresholds: 0–24 CLEAN, 25–59 SUSPICIOUS, 60–100 MALICIOUS)*
- **Source File:** `suspicious_vendor_invoice.eml`
- **Analyzed At (UTC):** `2026-11-28 08:28:10Z`
- **Enrichment Status:** `SKIPPED_OFFLINE`

> **WARNING — INCOMPLETE VERIFICATION:** ENRICHMENT SKIPPED — OFFLINE MODE. Unchecked or failed indicators are **not** verified benign.

> **Offline Mode Notice:** Threat-intelligence enrichment was skipped (Offline mode requested \(--offline\)). Verdict reflects static header, content, and attachment heuristics only.

## 1. Risk Score Breakdown

| Rule ID | Category | Points | Description | Supporting Evidence (Defanged) |
| :--- | :--- | ---: | :--- | :--- |
| `spf_softfail` | authentication | +10 | SPF authentication returned softfail | SPF=softfail \(unverified header\) |
| `reply_to_domain_mismatch` | headers | +20 | Reply-To domain does not match From domain | From domain 'example[.]com' \!= Reply-To domain 'billing-portal[.]example[.]net' |
| `urgency_keywords` | urls\_content | +10 | Subject or body contains multiple phishing urgency/lure phrases | Matched 3 lure phrases: action required, immediate action, overdue invoice |

## 2. Unchecked & Unverified Indicators

**5 of 5** indicator(s) were not verified by VirusTotal and must **never** be treated as benign:

| Type | Defanged Indicator | Status | Reason / Detail |
| :--- | :--- | :--- | :--- |
| `sha256` | `c6919de8785611fcac85270ec7819b52227695c16c768f99e91d57f09d5e05e9` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `url` | `hxxps://billing-portal[.]example[.]net/invoices/2026-11` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `domain` | `example[.]com` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `domain` | `billing-portal[.]example[.]net` | `SKIPPED_OFFLINE` | Enrichment skipped \(offline mode\) |
| `ip` | `203[.]0[.]113[.]44` | `SKIPPED_NON_ROUTABLE` | Non-routable IP \(documentation \(RFC 5737\)\) |

## 3. Extracted Indicators of Compromise (Defanged)

### URLs (1)
| Defanged URL | Host | Source | Visible Anchor Text / Mismatch |
| :--- | :--- | :--- | :--- |
| `hxxps://billing-portal[.]example[.]net/invoices/2026-11` | `billing-portal[.]example[.]net` | `plain` | — |

### Domains (2)
- `example[.]com`
- `billing-portal[.]example[.]net`

### IP Addresses (1)
| Defanged IP | Version | Routable | Source | Notes |
| :--- | :---: | :---: | :--- | :--- |
| `203[.]0[.]113[.]44` | IPv4 | No | `received` | documentation \(RFC 5737\) |

### Attachments (1)
| Filename (Escaped) | Content-Type | Size (Bytes) | SHA-256 |
| :--- | :--- | ---: | :--- |
| Invoice\_2026\_11.txt | `text/plain` | 61 | `c6919de8785611fcac85270ec7819b52227695c16c768f99e91d57f09d5e05e9` |

## 4. VirusTotal API v3 Enrichment Results

| Type | Defanged Indicator | Status | Detections (Malicious / Total) | Suspicious | Cache | Notes |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `sha256` | `c6919de8785611fcac85270ec7819b52227695c16c768f99e91d57f09d5e05e9` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `url` | `hxxps://billing-portal[.]example[.]net/invoices/2026-11` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `domain` | `example[.]com` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `domain` | `billing-portal[.]example[.]net` | `SKIPPED_OFFLINE` | — | — | — | Enrichment skipped \(offline mode\) |
| `ip` | `203[.]0[.]113[.]44` | `SKIPPED_NON_ROUTABLE` | — | — | — | Non-routable IP \(documentation \(RFC 5737\)\) |

## 5. Header & Authentication Analysis

### Envelope & Identity Headers
- **From:** Accounts Payable (`billing[@]example[.]com`)
- **Reply-To:** `remittances[@]billing-portal[.]example[.]net`
- **Return-Path:** `billing[@]example[.]com`
- **Subject:** Overdue Invoice: Immediate Action Required
- **Date:** Sat, 28 Nov 2026 08:15:00 +0000
- **Message-ID:** &lt;20261128081500.inv8841[@]billing-portal[.]example[.]net&gt;

### Email Authentication (`Authentication-Results`)
- **Header Verification State:** **UNVERIFIED (no trusted_authserv_ids allowlist matched — could be sender-injected)**
- **SPF:** `softfail`
- **DKIM:** `none`
- **DMARC:** `none`

### Received Hop Chain (1 Hops, Top = Most Recent)
| Hop | From Host | By Host | Connecting IP (Defanged) | Timestamp |
| :---: | :--- | :--- | :--- | :--- |
| 0 | smtp[.]billing-portal[.]example[.]net | mx[.]example[.]com | `203[.]0[.]113[.]44` | Sat, 28 Nov 2026 08:15:10 +0000 |

## 6. Recommended SOC Actions

- **Hold for Analyst Review:** Keep the message quarantined/held pending manual SOC verification; do not release to the recipient until sender legitimacy is confirmed.
- **Out-of-Band Sender Confirmation:** Contact the purported sender or vendor via a known-good phone number or directory channel (never using `Reply-To` from the email).
- **Inspect Destination URLs Safely:** Review extracted links in an isolated, non-attributable sandbox—never open links directly from an enterprise workstation.
- **Complete Threat-Intel Verification:** One or more indicators were skipped or unverified (offline mode, privacy filter, budget cap, or lookup error). Review Section 2 (*Unchecked & Unverified Indicators*) before closing the ticket.
- **Configure Trusted MTA Allowlist:** `Authentication-Results` was not matched against a configured `trusted_authserv_ids` allowlist; verify border MTA authentication logs directly before relying on header pass claims.
