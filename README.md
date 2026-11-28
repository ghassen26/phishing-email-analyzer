# phishing-email-analyzer

A passive, modular Python 3.11+ CLI tool for SOC analysts that parses `.eml` files, extracts and defangs Indicators of Compromise (IOCs), enriches indicators passively via **VirusTotal API v3**, scores phishing risk transparently (`0–100`) from an auditable TOML configuration, and generates an injection-safe Markdown triage report (`CLEAN`, `SUSPICIOUS`, or `MALICIOUS`).

---

## Problem Statement

Manual phishing email triage is repetitive and error-prone:
- Analysts risk accidentally triggering tracking pixels, clicking live phishing links, or exposing victim-identifying tokens/emails to third-party sandboxes.
- Naive header parsers blindly trust sender-injected `Authentication-Results` headers or crash on malformed MIME structures and bogus charsets.
- Black-box threat scores make it difficult for Tier-1/Tier-2 analysts to justify containment actions.

`phishing-email-analyzer` solves this by performing **strictly passive, in-memory static analysis** paired with privacy-aware, rate-limited VirusTotal `GET` lookups and **rule-by-rule point explanations**.

---

## Key Features

1. **Resilient Header & MIME Parsing (`parser.py`)**
   - Extracts `From`, `Reply-To`, `Return-Path`, `Subject`, `Date`, `Message-ID`, and hop-by-hop `Received` chains (IPv4 & IPv6).
   - **Forgery-aware `Authentication-Results` evaluation**: Marks results `"unverified"` unless matched against a configured `trusted_authserv_ids` allowlist, flags conflicting headers, strips RFC 5322 comment injection, and reports missing SPF/DKIM/DMARC checks as `"unknown"` (never `"pass"`).
   - Handles missing/duplicate `From` headers, RFC 2047 encoded subjects, invalid charsets, and deeply nested `multipart/*` structures (recording explicit anomalies if MIME bounds or attachment path-traversal stripping occur).
2. **Passive IOC Extraction, QR Decoding & Defanging (`extractor.py`, `qr.py`)**
   - Extracts URLs (plain text, HTML, and bounded offline PNG QR codes / inline `data:image/png` QR images), domains, IPv4/IPv6 addresses, and in-memory attachment SHA-256 digests without touching disk or opening network sockets.
   - Flags **HTML visible-text vs. `href` domain mismatches** (including bare domains inside multi-word anchor text), normalizes Unicode IDN homographs to ASCII punycode (`xn--`), refangs already-defanged inputs for deduplication, and idempotently defangs all IOCs (`hxxps://`, `[.]`, `[:]`, `[@]`).
3. **Privacy-Safe VirusTotal API v3 Enrichment (`enrichment.py`)**
   - Issues passive `GET` lookups only (`/files/{sha256}`, `/urls/{id}`, `/domains/{domain}`, `/ip_addresses/{ip}`)—never uploads files, emails, or new URLs.
   - Respects free-tier limits (`4 requests/minute` spacing + `500 requests/day` SQLite quota tracking), halts live calls on `HTTP 429`, and caches **only** `HTTP 200` results with TTL expiry.
   - Prioritizes attachment SHA-256 hashes and mismatched links within a per-email lookup cap (`max_lookups_per_email`).
4. **Transparent Config-Driven Risk Scoring (`scoring.py` + `config/scoring_rules.toml`)**
   - Scores emails from `0` to `100` using configurable rule weights, verdict thresholds, and high-confidence `MALICIOUS` overrides.
   - Attaches prominent qualifiers next to the verdict whenever enrichment is skipped/incomplete or MIME content was truncated.
5. **Injection-Resistant Markdown Triage Reports (`report.py`)**
   - Escapes untrusted email fields against Markdown, HTML (`<script>`, `<img>`, `<svg>`), image-beacon, and table-pipe injection, while defanging IOCs across headers, tables, rule evidence, and error details.
6. **Bilingual Offline Web Workbench (`platform_local.py` + `platform.html`, `pdf_parser.py`)**
   - Runs locally on `http://127.0.0.1:8765` with zero external network calls, `.eml` and `.pdf` upload support, one-click synthetic sample triage, lossless **English / Arabic (RTL)** switching, authentication provenance warnings, and **A4 report-only Print / Save as PDF**.

---

## Architecture

```mermaid
flowchart LR
    EML[".eml Input File"] --> CLI["cli.py\n(Input & Size Validation)"]
    CLI --> Parser["parser.py\n(Headers, Auth Trust, MIME)"]
    Parser --> Extractor["extractor.py\n(URLs, Domains, IPs, SHA-256)"]
    Extractor --> Enricher["enrichment.py\n(Privacy Filter + VT v3 GET)"]
    Env[".env\n(VT_API_KEY)"] -.-> Enricher
    Cache[("SQLite Cache\n& Daily Quota")] <--> Enricher
    Parser --> Scorer["scoring.py\n(0-100 Rule Engine)"]
    Extractor --> Scorer
    Enricher --> Scorer
    Rules["config/scoring_rules.toml"] --> Scorer
    Scorer --> Reporter["report.py\n(Escaping + Defanging)"]
    Reporter --> Report["Markdown Triage Report\n(CLEAN / SUSPICIOUS / MALICIOUS)"]
```

---

## Setup

Requires **Python 3.11+**. Zero external runtime dependencies are required; `pytest` is installed for running the test suite.

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env
```

### Linux / macOS (Bash)

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -e ".[dev]"
cp .env.example .env
```

Edit `.env` to set `VT_API_KEY` if you want live VirusTotal enrichment, or leave it unset / pass `--offline` to run completely offline.

---

## Usage

### Offline Triage (No API Key Required)

Print the Markdown report to `stdout`:

```powershell
# Windows
.\.venv\Scripts\phishing-analyzer.exe --offline samples/suspicious_vendor_invoice.eml
```

```bash
# Linux / macOS
./.venv/bin/phishing-analyzer --offline samples/suspicious_vendor_invoice.eml
```

Write the triage report to a file (refuses to overwrite an existing file unless `--force` is given):

```powershell
.\.venv\Scripts\phishing-analyzer.exe --offline samples/malicious_credential_phish.eml -o report.md --force
```

### Online Triage with VirusTotal API v3

With `VT_API_KEY` set in `.env` or your environment:

```powershell
.\.venv\Scripts\phishing-analyzer.exe samples/clean_newsletter.eml -o clean_report.md --force
```

While pacing requests for the VirusTotal free tier (`4 req/min`), live wait progress is written to `stderr` so `stdout` remains pure Markdown.

### Additional CLI Options & Module Invocation

```powershell
.\.venv\Scripts\python.exe -m phishing_analyzer --help
.\.venv\Scripts\phishing-analyzer.exe --version
```

- `-o, --output <PATH>`: Write Markdown report to disk instead of `stdout`.
- `-f, --force`: Overwrite `--output` if the file already exists.
- `--offline`: Skip all VirusTotal network lookups.
- `--config <PATH>`: Path to a custom `scoring_rules.toml`.
- `--env-file <PATH>`: Path to a custom `.env` file.
- `--cache-path <PATH>` / `--no-cache`: Override or disable the SQLite cache.
- `--max-lookups <N>`: Cap live VirusTotal lookups for this email.
- `--max-size-mb <FLOAT>`: Maximum accepted `.eml` size in MiB (default: `25.0`).

### Local Web Workbench (English / Arabic + A4 PDF)

Start the offline web interface on `http://127.0.0.1:8765`:

```powershell
# Windows
.\.venv\Scripts\python.exe .\platform_local.py
```

```bash
# Linux / macOS
./.venv/bin/python platform_local.py
```

Open `http://127.0.0.1:8765` in your browser to upload `.eml` files or try the bundled synthetic samples, toggle between **English** and **Arabic (RTL)** while preserving the analyzed report, and export an **A4 PDF** via **Print / Save as PDF**.

### Running the Test Suite

```powershell
.\.venv\Scripts\pytest.exe
```

```bash
./.venv/bin/pytest
```

---

## Documented Exit Codes

| Exit Code | Constant | Meaning |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` | Analysis succeeded and the triage report was generated (`CLEAN`, `SUSPICIOUS`, or `MALICIOUS` inside the report). |
| `2` | `EXIT_USAGE_OR_OUTPUT_EXISTS` | Invalid CLI arguments or `--output` file already exists without `--force`. |
| `3` | `EXIT_INPUT_ERROR` | Input path is missing, a directory, empty (`0` bytes), oversized (`> --max-size-mb`), or not a valid RFC 5322 `.eml` file (e.g., PDF/ZIP/EXE/plain text). |
| `4` | `EXIT_CONFIG_ERROR` | Malformed `.env` or invalid `scoring_rules.toml` configuration. |
| `5` | `EXIT_RUNTIME_ERROR` | Unexpected internal runtime or filesystem write error. |

Any non-zero exit (`2–5`) writes a sanitized error to `stderr` and **never** produces a `CLEAN` verdict.

---

## Risk Scoring Rules (`config/scoring_rules.toml`)

- **Thresholds**:
  - `0 – 24`: `CLEAN` *(absence of automated triggers—never described as "safe")*
  - `25 – 59`: `SUSPICIOUS`
  - `60 – 100`: `MALICIOUS`
- **Rule Categories**:
  - **Authentication**: `spf_fail` (`+20`), `spf_softfail` (`+10`), `dkim_fail` (`+20`), `dmarc_fail` (`+25`), `auth_header_conflict` (`+25`), `missing_auth` (`+10`).
  - **Header Anomalies**: `duplicate_from_header` (`+25`), `missing_from_header` (`+15`), `reply_to_domain_mismatch` (`+20`), `return_path_domain_mismatch` (`+10`), `display_name_spoof` (`+20`).
  - **URL & Content Indicators**: `ip_literal_url` (`+25`), `anchor_href_mismatch` (`+25`), `punycode_domain` (`+20`), `url_at_obfuscation` (`+20`), `insecure_http_credential_url` (`+15`), `suspicious_tld` (`+10`), `urgency_keywords` (`+10`).
  - **Attachment Risks**: `executable_or_script_attachment` (`+40`), `double_extension_attachment` (`+35`), `macro_or_smuggling_attachment` (`+25`).
  - **Threat Intelligence (Additive Only)**: `vt_malicious_high` (`+50`), `vt_malicious_low` (`+30`), `vt_suspicious` (`+15`).
- **High-Confidence Overrides (`[overrides]`)**:
  - Forces `MALICIOUS` when an attachment SHA-256 hash is flagged malicious by `>= 5` VirusTotal engines or a URL/domain by `>= 8` engines (or when any rule sets `force_verdict = "MALICIOUS"`), even if numeric points from other rules are below `60`.
- **Integrity Guarantees**:
  - Same evidence is never double-counted (each rule fires at most once; VirusTotal tiers are mutually exclusive; `dmarc_fail` suppresses redundant `return_path_domain_mismatch`).
  - Unverified `SPF/DKIM/DMARC = pass`, `0`-detection VirusTotal lookups, `404` misses, errors, and skipped lookups **never** lower the risk score.

---

## Privacy & Security Decisions

- **No Victim PII/Token Leakage to VirusTotal**: Phishing links and tracking subdomains often embed victim email addresses (plain, URL-encoded, Base64, Base32, hex, `-at-`, or flattened domain labels), UUIDs, JWTs, or session tokens. Both `contains_sensitive_url_data` and `contains_sensitive_domain_data` withhold those indicators (`SKIPPED_PRIVACY`) and query only the stripped non-sensitive parent domain.
- **API Key Isolation**: `VT_API_KEY` is sent strictly over HTTPS to `www.virustotal.com`, cross-host HTTP redirects are blocked, and secret values are scrubbed from `__repr__`, CLI errors, and Markdown reports.
- **Zero Execution / Zero Network in Parser & Extractor**: Attachments are hashed strictly in memory; URLs are never fetched; untrusted strings are HTML- and Markdown-escaped before rendering.

---

## Bundled Synthetic Samples

All samples in `samples/` use reserved RFC 2606 domains (`example.com`, `example.org`, `example.net`), RFC 5737 / RFC 3849 documentation IPs, and inert plain-text attachment bytes:

- `samples/clean_newsletter.eml` → `samples/reports/clean_newsletter_report.md` (`CLEAN`)
- `samples/suspicious_vendor_invoice.eml` → `samples/reports/suspicious_vendor_invoice_report.md` (`SUSPICIOUS`)
- `samples/malicious_credential_phish.eml` → `samples/reports/malicious_credential_phish_report.md` (`MALICIOUS`)

---

## Limitations

1. **Static & Passive Only**: Does not detonate attachments in a sandbox, render screenshots, execute macros/JavaScript, or follow URL shorteners/redirects—an intentional OPSEC trade-off to avoid tipping off attackers or triggering payloads.
2. **`Authentication-Results` Allowlist Prerequisite**: Configuring `trusted_authserv_ids` (in `config/scoring_rules.toml` or `TRUSTED_AUTHSERV_IDS` in `.env`) only protects against header forgery if your receiving border MTA strips or overrides inbound headers claiming its own `authserv-id` (RFC 8601 §5). When unconfigured, authentication headers are treated as `"unverified"`.
3. **Zero-Hour Infrastructure**: Newly registered phishing domains and freshly compiled payloads frequently have `0` detections on VirusTotal; a `0`-hit lookup or `CLEAN` score is not proof of legitimacy.
4. **Free-Tier Throughput**: VirusTotal's public API tier limits live lookups to `4 requests/minute` and `500 requests/day`; uncached emails with many indicators are capped by `max_lookups_per_email` and flagged `ENRICHMENT INCOMPLETE`.

---

## AI Assistance Disclosure

This project (architecture, implementation, synthetic sample corpus, unit/integration test suite, and documentation) was developed with AI assistance and verified step-by-step through automated `pytest` checks and SOC security reviews.
