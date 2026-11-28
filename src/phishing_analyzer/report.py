"""Defanged, injection-safe Markdown triage report generator for SOC analysts.

Security & Reporting Guarantees
-------------------------------
1. **Untrusted Input Escaping**:
   Every email-derived or external string (subject, sender display names, headers, filenames,
   visible link text, rule evidence, error details) is sanitized so it cannot inject raw HTML
   (`<script>`, `<img>`, `<svg>`, `<iframe>`), Markdown images (`![alt](url)`), clickable
   Markdown links (`[text](url)`), multi-line headings (`# Fake Verdict`), or table-cell splits
   (`|`).
2. **Universal IOC Defanging**:
   Every URL, domain, IPv4/IPv6 address, and email address—including indicators embedded inside
   query strings, rule evidence, and lookup error messages—is defanged (`hxxp`/`hxxps`, `[.]`,
   `[:]`, `[@]`).
3. **Prominent Caveats & Sober CLEAN Terminology**:
   Displays the verdict and any incomplete/offline/truncated qualifier right at the top. A
   `CLEAN` verdict is never described as "safe"—only that automated triage rules did not cross
   the suspicious threshold.
4. **Secret Redaction**:
   Scrubs any configured secret values from the final rendered Markdown as defense-in-depth.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Sequence

from phishing_analyzer.extractor import (
    classify_ip,
    defang_domain,
    defang_email,
    defang_ip,
    defang_url,
    normalize_domain,
    refang_text,
)
from phishing_analyzer.models import (
    EnrichmentCompleteness,
    EnrichmentRecord,
    EnrichmentSummary,
    IOCBundle,
    IOCType,
    LookupStatus,
    ParsedEmail,
    ScoreResult,
    Verdict,
)

# Non-TLD file suffixes excluded from free-text bare-domain defanging so filenames stay readable
_NON_DOMAIN_FILE_SUFFIXES = frozenset({
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "rtf",
    "png", "jpg", "jpeg", "gif", "bmp", "svg", "webp", "ico",
    "rar", "7z", "tar", "gz", "iso", "img",
    "exe", "dll", "msi", "scr", "bat", "cmd", "ps1", "vbs", "vbe",
    "js", "jse", "wsf", "hta", "lnk", "pif", "jar",
    "docm", "xlsm", "pptm", "dotm", "xltm",
    "html", "htm", "shtml", "xml", "json", "eml", "msg", "one",
    "sqlite", "sqlite3", "toml",
})

_FREE_URL_RE = re.compile(
    r"(?<![a-zA-Z0-9+.-])(?:h(?:tt|xx)ps?|f(?:t|x)p)(?:\[:\]|:)//[^\s<>\"'`\x00-\x1f]+",
    re.IGNORECASE,
)
_FREE_EMAIL_RE = re.compile(
    r"[a-zA-Z0-9._%+-]+(?:\[@\]|@)(?:[a-zA-Z0-9-]+(?:\[\.\]|\.))+[a-zA-Z]{2,24}",
    re.IGNORECASE,
)
_FREE_IPV4_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}(?:\[\.\]|\.)){3}\d{1,3}(?![0-9.])")
_FREE_IPV6_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])"
    r"|(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])"
)
_FREE_DOMAIN_RE = re.compile(
    r"(?<![a-zA-Z0-9@_.-])(?:[a-zA-Z0-9-]+(?:\[\.\]|\.))+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})(?![a-zA-Z0-9_.-])"
)
_TRAILING_PUNCT = ".,;:!?'\"`>)"

# Internal sentinels preserving defang markers `[.]`, `[:]`, `[@]` across Markdown bracket escaping
# Uses NUL delimiters (already stripped from input) and pure uppercase letters (no `_` or metachars)
_SENTINEL_DOT = "\x00DOT\x00"
_SENTINEL_COLON = "\x00COLON\x00"
_SENTINEL_AT = "\x00AT\x00"


def generate_markdown_report(
    parsed_email: ParsedEmail,
    iocs: IOCBundle,
    enrichment: EnrichmentSummary,
    score_result: ScoreResult,
    *,
    source_name: str = "<memory>",
    generated_at: dt.datetime | None = None,
    redact_secrets: Sequence[str] = (),
) -> str:
    """Render a complete, defanged, injection-resistant Markdown SOC triage report."""
    timestamp = (generated_at or dt.datetime.now(dt.UTC)).strftime("%Y-%m-%d %H:%M:%SZ")
    lines: list[str] = []

    # 1. Top Executive Triage Summary (Verdict + Qualifier + Score right at the top)
    lines.append("# Phishing Email Triage Report")
    lines.append("")
    lines.append(f"- **Verdict:** **{score_result.verdict_label}**")
    score_note = f"**{score_result.score} / 100**"
    if score_result.raw_score != score_result.score:
        score_note += f" *(uncapped raw total: {score_result.raw_score})*"
    lines.append(
        f"- **Risk Score:** {score_note} "
        f"*(Thresholds: 0–{score_result.suspicious_threshold - 1} CLEAN, "
        f"{score_result.suspicious_threshold}–{score_result.malicious_threshold - 1} SUSPICIOUS, "
        f"{score_result.malicious_threshold}–100 MALICIOUS)*"
    )
    lines.append(f"- **Source File:** `{sanitize_code_span(source_name, defang=False)}`")
    lines.append(f"- **Analyzed At (UTC):** `{timestamp}`")
    lines.append(f"- **Enrichment Status:** `{enrichment.completeness}`")
    lines.append("")

    # Prominent warning banners for incomplete enrichment, truncated content, overrides, and CLEAN note
    if score_result.verdict_qualifiers:
        lines.append(
            "> **WARNING — INCOMPLETE VERIFICATION:** "
            + sanitize_untrusted_text("; ".join(score_result.verdict_qualifiers))
            + ". Unchecked or failed indicators are **not** verified benign."
        )
        lines.append("")

    if enrichment.completeness == EnrichmentCompleteness.SKIPPED_OFFLINE:
        lines.append(
            f"> **Offline Mode Notice:** Threat-intelligence enrichment was skipped "
            f"({sanitize_untrusted_text(enrichment.reason or 'no API key')}). "
            "Verdict reflects static header, content, and attachment heuristics only."
        )
        lines.append("")

    if score_result.override_reasons:
        for reason in score_result.override_reasons:
            lines.append(
                f"> **High-Confidence Override (Forced MALICIOUS):** "
                f"{sanitize_untrusted_text(reason)}"
            )
        lines.append("")

    if score_result.verdict == Verdict.CLEAN:
        lines.append(
            "> **Analyst Note on CLEAN Verdict:** Automated triage rules did not cross the "
            "suspicious score threshold. This indicates an absence of detected automated risk "
            "triggers—it is **not** proof of legitimacy, particularly when enrichment or sender "
            "authentication is unverified."
        )
        lines.append("")

    # 2. Transparent Risk Score Breakdown (Rule IDs, Points, Evidence)
    lines.append("## 1. Risk Score Breakdown")
    lines.append("")
    if not score_result.triggered_rules:
        lines.append("No risk-scoring rules were triggered (`0` points added).")
    else:
        lines.append("| Rule ID | Category | Points | Description | Supporting Evidence (Defanged) |")
        lines.append("| :--- | :--- | ---: | :--- | :--- |")
        for hit in score_result.triggered_rules:
            lines.append(
                f"| `{sanitize_code_span(hit.rule_id, defang=False)}` "
                f"| {sanitize_untrusted_text(hit.category, defang=False)} "
                f"| +{hit.points} "
                f"| {sanitize_untrusted_text(hit.description)} "
                f"| {sanitize_untrusted_text(hit.evidence)} |"
            )
    lines.append("")

    # 3. Unchecked & Unverified Indicators
    lines.append("## 2. Unchecked & Unverified Indicators")
    lines.append("")
    unchecked = [r for r in enrichment.records if not r.is_verified]
    if not enrichment.records:
        lines.append("No enrichable indicators were extracted from this message.")
    elif not unchecked:
        lines.append(
            "All extracted indicators were queried against VirusTotal and returned engine statistics."
        )
    else:
        lines.append(
            f"**{len(unchecked)} of {len(enrichment.records)}** indicator(s) were not verified "
            "by VirusTotal and must **never** be treated as benign:"
        )
        lines.append("")
        lines.append("| Type | Defanged Indicator | Status | Reason / Detail |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for rec in unchecked:
            lines.append(
                f"| `{rec.ioc_type}` "
                f"| `{_format_defanged_ioc(rec.ioc_type, rec.ioc_value)}` "
                f"| `{rec.status}` "
                f"| {sanitize_untrusted_text(rec.detail or 'Unverified')} |"
            )
    lines.append("")

    # 4. Defanged IOC Inventory
    lines.append("## 3. Extracted Indicators of Compromise (Defanged)")
    lines.append("")
    _append_ioc_inventory(lines, iocs)

    # 5. VirusTotal v3 Enrichment Details
    lines.append("## 4. VirusTotal API v3 Enrichment Results")
    lines.append("")
    _append_enrichment_table(lines, enrichment)

    # 6. Email Headers, Authentication & Received Chain
    lines.append("## 5. Header & Authentication Analysis")
    lines.append("")
    _append_header_analysis(lines, parsed_email)

    # 7. Recommended SOC Actions
    lines.append("## 6. Recommended SOC Actions")
    lines.append("")
    for action in _build_recommended_actions(parsed_email, iocs, enrichment, score_result):
        lines.append(f"- {action}")
    lines.append("")

    rendered = "\n".join(lines)
    return redact_sensitive_strings(rendered, redact_secrets)


def defang_free_text(text: str) -> str:
    """Defang all URLs, emails, IPv4/IPv6 addresses, and domains inside arbitrary text."""
    if not text:
        return ""

    # Pass 1: URLs (`http://...`, `https://...`, `hxxp://...`)
    def _replace_url(match: re.Match[str]) -> str:
        raw = match.group(0)
        trimmed = raw
        suffix = ""
        while trimmed and trimmed[-1] in _TRAILING_PUNCT:
            if trimmed[-1] == ")" and trimmed.count("(") >= trimmed.count(")"):
                break
            suffix = trimmed[-1] + suffix
            trimmed = trimmed[:-1]
        return f"{defang_url(trimmed)}{suffix}"

    out = _FREE_URL_RE.sub(_replace_url, text)

    # Pass 2: Email addresses (including ones inside URL query parameters or headers!)
    out = _FREE_EMAIL_RE.sub(lambda m: defang_email(m.group(0)), out)

    # Pass 3: IPv4 and IPv6 literals
    def _replace_ip(match: re.Match[str]) -> str:
        token = match.group(0)
        if classify_ip(token) is not None:
            return defang_ip(token)
        return token

    out = _FREE_IPV4_RE.sub(_replace_ip, out)
    out = _FREE_IPV6_RE.sub(_replace_ip, out)

    # Pass 4: Bare domains (excluding local non-TLD file extensions like `wire.pdf.exe`)
    def _replace_domain(match: re.Match[str]) -> str:
        token = match.group(0)
        refanged = refang_text(token)
        norm = normalize_domain(refanged)
        if norm is None:
            return token
        tld = norm[0].rsplit(".", 1)[-1]
        if tld in _NON_DOMAIN_FILE_SUFFIXES:
            return token
        return defang_domain(norm[0])

    out = _FREE_DOMAIN_RE.sub(_replace_domain, out)
    return out


def sanitize_untrusted_text(text: str, *, defang: bool = True) -> str:
    """Defang IOCs (optional) and escape all HTML & Markdown injection vectors in untrusted text."""
    if not text:
        return ""

    # Normalize control characters / newlines into single spaces so multi-line injections fail
    cleaned = "".join(
        " " if (ch < " " or ch == "\x7f") else ch
        for ch in text
    )
    cleaned = " ".join(cleaned.split())

    if defang:
        cleaned = defang_free_text(cleaned)

    # Protect legitimate defang tokens `[.]`, `[:]`, `[@]` before escaping untrusted brackets
    cleaned = (
        cleaned.replace("[.]", _SENTINEL_DOT)
        .replace("[:]", _SENTINEL_COLON)
        .replace("[@]", _SENTINEL_AT)
    )

    # Escape HTML entities (`<script>`, `<img onerror=...>`, `<https://...>`)
    cleaned = (
        cleaned.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )

    # Escape Markdown metacharacters (links, images, inline code, tables, emphasis, headings)
    for meta_char in ("\\", "`", "*", "_", "~", "|", "!", "[", "]", "(", ")", "#"):
        cleaned = cleaned.replace(meta_char, f"\\{meta_char}")

    # Restore safe defang markers
    cleaned = (
        cleaned.replace(_SENTINEL_DOT, "[.]")
        .replace(_SENTINEL_COLON, "[:]")
        .replace(_SENTINEL_AT, "[@]")
    )
    return cleaned


def sanitize_code_span(text: str, *, defang: bool = True) -> str:
    """Sanitize text placed inside Markdown inline backticks (`...`) and table cells.

    CommonMark does not interpret backslash escapes inside code spans, so we replace backticks,
    HTML angle brackets, control characters, and GFM table pipes without adding literal `\\`.
    """
    if not text:
        return ""
    cleaned = "".join(" " if (ch < " " or ch == "\x7f") else ch for ch in text)
    cleaned = " ".join(cleaned.split())
    if defang:
        cleaned = defang_free_text(cleaned)
    cleaned = (
        cleaned.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("`", "'")
        .replace("|", "&#124;")
    )
    return cleaned


def redact_sensitive_strings(text: str, secrets: Sequence[str]) -> str:
    """Replace any non-empty secret strings with '***REDACTED***'."""
    out = text
    for secret in secrets:
        if secret and secret.strip():
            out = out.replace(secret.strip(), "***REDACTED***")
    return out


def _format_defanged_ioc(ioc_type: IOCType, ioc_value: str) -> str:
    if ioc_type == IOCType.URL:
        defanged = defang_url(ioc_value)
        defanged = defang_free_text(defanged)
        return sanitize_code_span(defanged, defang=False)
    if ioc_type == IOCType.DOMAIN:
        return sanitize_code_span(defang_domain(ioc_value), defang=False)
    if ioc_type == IOCType.IP:
        return sanitize_code_span(defang_ip(ioc_value), defang=False)
    return sanitize_code_span(ioc_value, defang=False)


def _append_ioc_inventory(lines: list[str], iocs: IOCBundle) -> None:
    # URLs
    lines.append(f"### URLs ({len(iocs.urls)})")
    if not iocs.urls:
        lines.append("- *None extracted*")
    else:
        lines.append("| Defanged URL | Host | Source | Visible Anchor Text / Mismatch |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for link in iocs.urls:
            safe_url = _format_defanged_ioc(IOCType.URL, link.url)
            safe_host = sanitize_code_span(
                defang_ip(link.domain)
                if classify_ip(link.domain) is not None
                else defang_domain(link.domain),
                defang=False,
            )
            if link.has_domain_mismatch:
                anchor_info = (
                    f"**MISMATCH:** displays {sanitize_untrusted_text(link.anchor_text or '')} "
                    f"(claimed `{sanitize_code_span(defang_domain(link.anchor_domain or ''), defang=False)}`)"
                )
            elif link.anchor_text:
                anchor_info = sanitize_untrusted_text(link.anchor_text)
            else:
                anchor_info = "—"
            lines.append(
                f"| `{safe_url}` | `{safe_host}` | `{sanitize_code_span(link.source, defang=False)}` | {anchor_info} |"
            )
    lines.append("")

    # Domains
    lines.append(f"### Domains ({len(iocs.domains)})")
    if not iocs.domains:
        lines.append("- *None extracted*")
    else:
        for dom in iocs.domains:
            lines.append(f"- `{sanitize_code_span(defang_domain(dom), defang=False)}`")
    lines.append("")

    # IPs
    lines.append(f"### IP Addresses ({len(iocs.ips)})")
    if not iocs.ips:
        lines.append("- *None extracted*")
    else:
        lines.append("| Defanged IP | Version | Routable | Source | Notes |")
        lines.append("| :--- | :---: | :---: | :--- | :--- |")
        for ip_item in iocs.ips:
            routable_str = "Yes" if ip_item.is_routable else "No"
            note = sanitize_untrusted_text(ip_item.reason_non_routable or "Publicly routable")
            lines.append(
                f"| `{sanitize_code_span(defang_ip(ip_item.ip), defang=False)}` "
                f"| IPv{ip_item.version} | {routable_str} "
                f"| `{sanitize_code_span(ip_item.source, defang=False)}` | {note} |"
            )
    lines.append("")

    # Attachments
    lines.append(f"### Attachments ({len(iocs.attachments)})")
    if not iocs.attachments:
        lines.append("- *None extracted*")
    else:
        lines.append("| Filename (Escaped) | Content-Type | Size (Bytes) | SHA-256 |")
        lines.append("| :--- | :--- | ---: | :--- |")
        for att in iocs.attachments:
            name_cell = sanitize_untrusted_text(att.filename)
            if att.original_filename and att.original_filename != att.filename:
                name_cell += (
                    f" *(original raw name: {sanitize_untrusted_text(att.original_filename)})*"
                )
            lines.append(
                f"| {name_cell} "
                f"| `{sanitize_code_span(att.content_type, defang=False)}` "
                f"| {att.size_bytes} "
                f"| `{att.sha256}` |"
            )
    lines.append("")


def _append_enrichment_table(lines: list[str], enrichment: EnrichmentSummary) -> None:
    if not enrichment.records:
        lines.append("No indicators queued for VirusTotal lookup.")
        lines.append("")
        return

    lines.append("| Type | Defanged Indicator | Status | Detections (Malicious / Total) | Suspicious | Cache | Notes |")
    lines.append("| :--- | :--- | :--- | :---: | :---: | :---: | :--- |")
    for rec in enrichment.records:
        if rec.stats is not None and rec.status == LookupStatus.ENRICHED:
            det_str = f"`{rec.stats.malicious} / {rec.stats.total_engines}`"
            susp_str = str(rec.stats.suspicious)
        else:
            det_str = "—"
            susp_str = "—"
        cache_str = "Hit" if rec.from_cache else "—"
        note_str = sanitize_untrusted_text(rec.detail or "") or "—"
        lines.append(
            f"| `{rec.ioc_type}` "
            f"| `{_format_defanged_ioc(rec.ioc_type, rec.ioc_value)}` "
            f"| `{rec.status}` "
            f"| {det_str} "
            f"| {susp_str} "
            f"| {cache_str} "
            f"| {note_str} |"
        )
    lines.append("")


def _append_header_analysis(lines: list[str], parsed_email: ParsedEmail) -> None:
    hdrs = parsed_email.headers
    auth = hdrs.auth_results

    def _fmt_addr(addr_obj: object) -> str:
        if addr_obj is None:
            return "*Missing*"
        from phishing_analyzer.models import EmailAddress

        assert isinstance(addr_obj, EmailAddress)
        if not addr_obj.address:
            return sanitize_untrusted_text(addr_obj.raw or "*Empty*")
        defanged_addr = sanitize_code_span(defang_email(addr_obj.address), defang=False)
        if addr_obj.display_name:
            return f"{sanitize_untrusted_text(addr_obj.display_name)} (`{defanged_addr}`)"
        return f"`{defanged_addr}`"

    lines.append("### Envelope & Identity Headers")
    lines.append(f"- **From:** {_fmt_addr(hdrs.from_addr)}")
    lines.append(f"- **Reply-To:** {_fmt_addr(hdrs.reply_to)}")
    lines.append(f"- **Return-Path:** {_fmt_addr(hdrs.return_path)}")
    lines.append(f"- **Subject:** {sanitize_untrusted_text(hdrs.subject) or '*Empty*'}")
    lines.append(f"- **Date:** {sanitize_untrusted_text(hdrs.date or '') or '*Missing*'}")
    lines.append(f"- **Message-ID:** {sanitize_untrusted_text(hdrs.message_id or '') or '*Missing*'}")
    lines.append("")

    lines.append("### Email Authentication (`Authentication-Results`)")
    trust_badge = (
        f"VERIFIED (trusted MTA `{sanitize_code_span(defang_domain(auth.trusted_authserv_id or ''), defang=False)}`)"
        if auth.is_verified
        else "UNVERIFIED (no trusted_authserv_ids allowlist matched — could be sender-injected)"
    )
    lines.append(f"- **Header Verification State:** **{trust_badge}**")
    lines.append(f"- **SPF:** `{sanitize_code_span(auth.spf, defang=False)}`")
    lines.append(f"- **DKIM:** `{sanitize_code_span(auth.dkim, defang=False)}`")
    lines.append(f"- **DMARC:** `{sanitize_code_span(auth.dmarc, defang=False)}`")
    if auth.conflicts:
        lines.append("- **Authentication Conflicts / Warnings:**")
        for conflict in auth.conflicts:
            lines.append(f"  - {sanitize_untrusted_text(conflict)}")
    if hdrs.anomalies:
        lines.append("- **Parser & Structural Anomalies:**")
        for anomaly in hdrs.anomalies:
            lines.append(f"  - {sanitize_untrusted_text(anomaly)}")
    lines.append("")

    lines.append(f"### Received Hop Chain ({len(hdrs.received_chain)} Hops, Top = Most Recent)")
    if not hdrs.received_chain:
        lines.append("- *No Received headers present*")
    else:
        lines.append("| Hop | From Host | By Host | Connecting IP (Defanged) | Timestamp |")
        lines.append("| :---: | :--- | :--- | :--- | :--- |")
        for hop in hdrs.received_chain:
            from_h = sanitize_untrusted_text(hop.from_host or "—")
            by_h = sanitize_untrusted_text(hop.by_host or "—")
            ip_h = (
                f"`{sanitize_code_span(defang_ip(hop.ip), defang=False)}`"
                if hop.ip
                else "—"
            )
            ts_h = sanitize_untrusted_text(hop.timestamp or "—", defang=False)
            lines.append(f"| {hop.hop_index} | {from_h} | {by_h} | {ip_h} | {ts_h} |")
    lines.append("")


def _build_recommended_actions(
    parsed_email: ParsedEmail,
    iocs: IOCBundle,
    enrichment: EnrichmentSummary,
    score_result: ScoreResult,
) -> list[str]:
    """Generate actionable, verdict- and evidence-specific SOC playbook steps."""
    actions: list[str] = []
    rule_ids = {r.rule_id for r in score_result.triggered_rules}

    if score_result.verdict == Verdict.MALICIOUS:
        actions.append(
            "**Quarantine & Purge:** Quarantine the email immediately and search mail logs by "
            "`Message-ID` / sender to purge copies across all recipient mailboxes."
        )
        actions.append(
            "**Block Infrastructure:** Add malicious/deceptive sender domains, originating external "
            "IPs, and target URLs (after reviewing against business-critical domains) to SEG, DNS, "
            "and proxy blocklists."
        )
        if iocs.urls:
            actions.append(
                "**Hunt for Clicks & Reset Credentials:** Query proxy, DNS, and IdP sign-in logs "
                "for any user connections to the extracted URLs/domains; if any user clicked or "
                "submitted credentials, revoke active sessions and force password + MFA reset."
            )
        if iocs.attachments:
            actions.append(
                "**Endpoint Containment:** Search EDR telemetry for the attachment SHA-256 hash(es); "
                "isolate any host where the attachment was saved or executed."
            )
    elif score_result.verdict == Verdict.SUSPICIOUS:
        actions.append(
            "**Hold for Analyst Review:** Keep the message quarantined/held pending manual SOC "
            "verification; do not release to the recipient until sender legitimacy is confirmed."
        )
        actions.append(
            "**Out-of-Band Sender Confirmation:** Contact the purported sender or vendor via a "
            "known-good phone number or directory channel (never using `Reply-To` from the email)."
        )
        if "anchor_href_mismatch" in rule_ids or iocs.urls:
            actions.append(
                "**Inspect Destination URLs Safely:** Review extracted links in an isolated, "
                "non-attributable sandbox—never open links directly from an enterprise workstation."
            )
    else:
        # CLEAN verdict — explicitly avoid calling the message "safe"!
        actions.append(
            "**No Automated Block Triggered:** Static heuristics and available enrichment did not "
            "cross the suspicious threshold; however, advise the recipient to verify unexpected "
            "payment, credential, or attachment requests through established internal procedures."
        )

    if not enrichment.is_complete:
        actions.append(
            "**Complete Threat-Intel Verification:** One or more indicators were skipped or "
            "unverified (offline mode, privacy filter, budget cap, or lookup error). Review "
            "Section 2 (*Unchecked & Unverified Indicators*) before closing the ticket."
        )
    if not parsed_email.headers.auth_results.is_verified:
        actions.append(
            "**Configure Trusted MTA Allowlist:** `Authentication-Results` was not matched against "
            "a configured `trusted_authserv_ids` allowlist; verify border MTA authentication logs "
            "directly before relying on header pass claims."
        )
    if parsed_email.is_truncated:
        actions.append(
            "**Inspect Truncated MIME Structure Manually:** Message exceeded MIME part/depth "
            "parser bounds and was only partially analyzed; inspect raw `.eml` in an isolated "
            "environment."
        )

    return actions
