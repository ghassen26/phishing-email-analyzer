"""Transparent, config-driven phishing risk scoring engine (0–100) for SOC triage.

Scoring Principles
------------------
1. **100% Config-Driven & Explainable**:
   Every weight, threshold, pattern list, and high-confidence override comes from
   `ScoringConfig` (`config/scoring_rules.toml`). Every point added is backed by a
   `TriggeredRule(rule_id, category, points, description, evidence)`.
2. **Clamped 0–100 & Deduplicated Evidence**:
   `raw_score` sums triggered rule points; `score` clamps `raw_score` to `[0, max_score]`.
   Each rule fires at most once per email, and overlapping rules (e.g., `dmarc_fail` vs
   `return_path_domain_mismatch`, or VirusTotal `high` vs `low` vs `suspicious`) are
   mutually exclusive so the same underlying signal is never counted twice.
3. **Strict Monotonicity (Never Lower Score on Unverified/Missing Data)**:
   - Unverified `SPF/DKIM/DMARC = pass` (`auth_results.is_verified == False`) never lowers
     the score or suppresses `missing_auth` / `return_path_domain_mismatch`.
   - Failed (`LOOKUP_FAILED`), unseen (`UNKNOWN_NOT_FOUND`), or skipped (`SKIPPED_*`)
     VirusTotal lookups never subtract points.
   - A VirusTotal result with `0` detections adds `0` and subtracts `0`—zero detections on
     VirusTotal are not proof of safety (fresh phishing domains/URLs routinely have 0 hits).
4. **Configurable High-Confidence Overrides**:
   Strong evidence (e.g., an attachment SHA-256 flagged by `>= 5` VT engines, a URL/domain
   flagged by `>= 8` VT engines, or any rule configured with `force_verdict = "MALICIOUS"`)
   forces `Verdict.MALICIOUS` even if total points fall below `thresholds.malicious`.
5. **Prominent Incomplete/Truncated Qualifiers**:
   Whenever enrichment was skipped (`SKIPPED_OFFLINE`) or incomplete (`INCOMPLETE`), or MIME
   parsing hit safety truncation limits (`parsed_email.is_truncated`), explicit qualifiers
   are attached to `ScoreResult` (`CLEAN (UNVERIFIED: ...)`).
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from phishing_analyzer.config import RuleDefinition, ScoringConfig
from phishing_analyzer.extractor import (
    COMMON_FILE_EXTENSIONS,
    RECOGNIZED_BARE_DOMAIN_TLDS,
    classify_ip,
    is_punycode_domain,
    normalize_domain,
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
    TriggeredRule,
    Verdict,
)

_EMAIL_PATTERN_RE = re.compile(r"([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}))")
_DOMAIN_TOKEN_RE = re.compile(r"\b([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)\b")


def score_email(
    parsed_email: ParsedEmail,
    iocs: IOCBundle,
    enrichment: EnrichmentSummary,
    config: ScoringConfig,
) -> ScoreResult:
    """Evaluate all configured scoring rules, overrides, and completeness qualifiers."""
    triggered: list[TriggeredRule] = []

    _score_authentication(parsed_email, config, triggered)
    _score_headers(parsed_email, config, triggered)
    _score_urls_and_content(parsed_email, iocs, config, triggered)
    _score_attachments(iocs, config, triggered)
    _score_threat_intel(enrichment, config, triggered)

    raw_score = sum(item.points for item in triggered)
    clamped_score = min(config.thresholds.max_score, max(0, raw_score))

    if clamped_score >= config.thresholds.malicious:
        verdict = Verdict.MALICIOUS
    elif clamped_score >= config.thresholds.suspicious:
        verdict = Verdict.SUSPICIOUS
    else:
        verdict = Verdict.CLEAN

    override_reasons = _evaluate_overrides(enrichment, triggered, config)
    if override_reasons:
        verdict = Verdict.MALICIOUS

    qualifiers = _build_verdict_qualifiers(parsed_email, enrichment)

    return ScoreResult(
        score=clamped_score,
        raw_score=raw_score,
        verdict=verdict,
        triggered_rules=tuple(triggered),
        suspicious_threshold=config.thresholds.suspicious,
        malicious_threshold=config.thresholds.malicious,
        verdict_qualifiers=qualifiers,
        override_reasons=override_reasons,
    )


def _emit(
    triggered: list[TriggeredRule],
    rule: RuleDefinition | None,
    evidence: str,
) -> bool:
    if rule is None:
        return False
    triggered.append(
        TriggeredRule(
            rule_id=rule.rule_id,
            category=rule.category,
            points=rule.points,
            description=rule.description,
            evidence=evidence,
        )
    )
    return True


def _score_authentication(
    parsed_email: ParsedEmail,
    config: ScoringConfig,
    triggered: list[TriggeredRule],
) -> None:
    """Score SPF, DKIM, DMARC, header conflicts, and missing/unverified auth without double-counting."""
    auth = parsed_email.headers.auth_results
    trust_note = "verified" if auth.is_verified else "unverified header"
    any_explicit_auth_issue = False

    # 1. Conflicting or untrusted Authentication-Results headers
    if auth.has_conflicting_results:
        summary = "; ".join(auth.conflicts[:2])
        if _emit(triggered, config.get_rule("auth_header_conflict"), summary):
            any_explicit_auth_issue = True

    # 2. SPF (fail/permerror and softfail are mutually exclusive)
    if auth.spf in {"fail", "permerror"}:
        if _emit(
            triggered,
            config.get_rule("spf_fail"),
            f"SPF={auth.spf} ({trust_note})",
        ):
            any_explicit_auth_issue = True
    elif auth.spf == "softfail":
        if _emit(
            triggered,
            config.get_rule("spf_softfail"),
            f"SPF=softfail ({trust_note})",
        ):
            any_explicit_auth_issue = True

    # 3. DKIM
    if auth.dkim in {"fail", "permerror"}:
        if _emit(
            triggered,
            config.get_rule("dkim_fail"),
            f"DKIM={auth.dkim} ({trust_note})",
        ):
            any_explicit_auth_issue = True

    # 4. DMARC
    if auth.dmarc in {"fail", "permerror"}:
        if _emit(
            triggered,
            config.get_rule("dmarc_fail"),
            f"DMARC={auth.dmarc} ({trust_note})",
        ):
            any_explicit_auth_issue = True

    # 5. Missing or unverified authentication:
    # Unverified `pass` MUST NOT suppress `missing_auth` (otherwise injecting a forged
    # unverified `spf=pass` header would lower the score compared to having no header!).
    if not any_explicit_auth_issue:
        if not auth.is_verified:
            reason = (
                "No Authentication-Results header present (SPF/DKIM/DMARC unknown)"
                if not auth.raw_headers
                else "Authentication-Results header is unverified (no trusted_authserv_ids configured)"
            )
            _emit(triggered, config.get_rule("missing_auth"), reason)
        elif all(m in {"unknown", "none"} for m in (auth.spf, auth.dkim, auth.dmarc)):
            _emit(
                triggered,
                config.get_rule("missing_auth"),
                f"Verified MTA ({auth.trusted_authserv_id}) reported no active SPF/DKIM/DMARC "
                f"(spf={auth.spf}, dkim={auth.dkim}, dmarc={auth.dmarc})",
            )


def _score_headers(
    parsed_email: ParsedEmail,
    config: ScoringConfig,
    triggered: list[TriggeredRule],
) -> None:
    """Score sender header anomalies (missing/duplicate From, Reply-To/Return-Path mismatch, spoofing)."""
    hdrs = parsed_email.headers
    auth = hdrs.auth_results

    if hdrs.has_duplicate_from:
        _emit(
            triggered,
            config.get_rule("duplicate_from_header"),
            f"Found {len(hdrs.raw_from_headers)} From headers: {', '.join(hdrs.raw_from_headers[:2])}",
        )

    if hdrs.from_addr is None:
        if not parsed_email.is_pdf_document:
            _emit(
                triggered,
                config.get_rule("missing_from_header"),
                "Email has no valid RFC 5322 From mailbox",
            )
        return

    from_domain = hdrs.from_addr.domain

    # Reply-To domain mismatch
    if hdrs.reply_to is not None and hdrs.reply_to.domain:
        if _hosts_differ(hdrs.reply_to.domain, from_domain):
            _emit(
                triggered,
                config.get_rule("reply_to_domain_mismatch"),
                f"From domain '{from_domain}' != Reply-To domain '{hdrs.reply_to.domain}'",
            )

    # Return-Path domain mismatch:
    # - Skip if `dmarc_fail` already fired so the same alignment failure is not counted twice.
    # - Only a VERIFIED `dmarc == 'pass'` suppresses Return-Path mismatch; an unverified `pass`
    #   never suppresses this rule.
    dmarc_failed_already = auth.dmarc in {"fail", "permerror"} and config.get_rule("dmarc_fail") is not None
    verified_dmarc_pass = auth.is_verified and auth.dmarc == "pass"

    if (
        not dmarc_failed_already
        and not verified_dmarc_pass
        and hdrs.return_path is not None
        and hdrs.return_path.domain
        and _hosts_differ(hdrs.return_path.domain, from_domain)
    ):
        _emit(
            triggered,
            config.get_rule("return_path_domain_mismatch"),
            f"From domain '{from_domain}' != Return-Path domain '{hdrs.return_path.domain}' "
            "(without verified DMARC pass)",
        )

    # Display-name spoofing (embedded email or domain in From display name != actual From domain)
    spoof_claim = _detect_display_name_spoof(hdrs.from_addr.display_name, from_domain)
    if spoof_claim is not None:
        _emit(
            triggered,
            config.get_rule("display_name_spoof"),
            f"From display name {hdrs.from_addr.display_name!r} references '{spoof_claim}' "
            f"while actual sender domain is '{from_domain}'",
        )


def _score_urls_and_content(
    parsed_email: ParsedEmail,
    iocs: IOCBundle,
    config: ScoringConfig,
    triggered: list[TriggeredRule],
) -> None:
    """Score URL heuristics and phishing urgency language, deduplicating across indicators."""
    # 1. Raw IP-literal URLs
    ip_urls = [u.url for u in iocs.urls if classify_ip(u.domain, source="url") is not None]
    if ip_urls:
        _emit(
            triggered,
            config.get_rule("ip_literal_url"),
            f"IP-hosted URL(s): {', '.join(ip_urls[:3])}",
        )

    # 2. Visible anchor domain vs href target domain mismatch
    mismatches = [
        f"visible '{u.anchor_domain}' -> target '{u.domain}'"
        for u in iocs.urls
        if u.has_domain_mismatch and u.anchor_domain
    ]
    if mismatches:
        _emit(
            triggered,
            config.get_rule("anchor_href_mismatch"),
            f"Deceptive HTML link(s): {'; '.join(mismatches[:3])}",
        )

    # 3. Punycode / IDN domains (deduplicated across all sender + URL domains in iocs.domains)
    punycode_domains = [d for d in iocs.domains if is_punycode_domain(d)]
    if punycode_domains:
        _emit(
            triggered,
            config.get_rule("punycode_domain"),
            f"Punycode domain(s): {', '.join(punycode_domains[:3])}",
        )

    # 4. `@` userinfo obfuscation in URL netloc
    at_urls: list[str] = []
    for link in iocs.urls:
        try:
            parts = urlsplit(link.url)
            if parts.username is not None:
                at_urls.append(link.url)
        except ValueError:
            continue
    if at_urls:
        _emit(
            triggered,
            config.get_rule("url_at_obfuscation"),
            f"URL userinfo '@' obfuscation in: {', '.join(at_urls[:3])}",
        )

    # 5. Suspicious TLDs (deduplicated across iocs.domains)
    suspicious_tlds = config.lists.suspicious_tlds
    if suspicious_tlds:
        normalized_tlds = tuple(
            tld if tld.startswith(".") else f".{tld}" for tld in suspicious_tlds
        )
        risky_domains = [
            d for d in iocs.domains if any(d.endswith(tld) for tld in normalized_tlds)
        ]
        if risky_domains:
            _emit(
                triggered,
                config.get_rule("suspicious_tld"),
                f"High-risk TLD domain(s): {', '.join(risky_domains[:3])}",
            )

    # 6. Plain HTTP URLs pointing to credential/login paths
    cred_keywords = config.lists.credential_path_keywords
    insecure_cred_urls: list[str] = []
    for link in iocs.urls:
        if link.scheme != "http":
            continue
        try:
            parts = urlsplit(link.url)
        except ValueError:
            continue
        path_and_query = f"{parts.path}?{parts.query}".lower()
        if any(kw in path_and_query for kw in cred_keywords):
            insecure_cred_urls.append(link.url)
    if insecure_cred_urls:
        _emit(
            triggered,
            config.get_rule("insecure_http_credential_url"),
            f"Unencrypted HTTP credential link(s): {', '.join(insecure_cred_urls[:3])}",
        )

    # 7. Urgency / credential lure phrases across Subject and body text
    combined_text = " ".join([
        parsed_email.headers.subject,
        parsed_email.plain_body,
        parsed_email.html_body,
    ]).lower()
    matched_phrases = [kw for kw in config.lists.urgency_keywords if kw in combined_text]
    if len(matched_phrases) >= config.lists.urgency_min_matches:
        _emit(
            triggered,
            config.get_rule("urgency_keywords"),
            f"Matched {len(matched_phrases)} lure phrases: {', '.join(matched_phrases[:5])}",
        )


def _score_attachments(
    iocs: IOCBundle,
    config: ScoringConfig,
    triggered: list[TriggeredRule],
) -> None:
    """Score risky attachment extensions and deceptive double extensions once per rule."""
    exec_exts = set(config.lists.executable_extensions)
    macro_exts = set(config.lists.macro_or_smuggling_extensions)
    decoy_exts = set(config.lists.benign_decoy_extensions)
    all_dangerous_exts = exec_exts | macro_exts

    exec_hits: list[str] = []
    macro_hits: list[str] = []
    double_ext_hits: list[str] = []

    for att in iocs.attachments:
        if not att.extensions:
            continue
        final_ext = att.extensions[-1]
        if final_ext in exec_exts:
            exec_hits.append(f"{att.filename} ({final_ext})")
        elif final_ext in macro_exts:
            macro_hits.append(f"{att.filename} ({final_ext})")

        if len(att.extensions) >= 2 and final_ext in all_dangerous_exts:
            prior_exts = att.extensions[:-1]
            if any(ext in decoy_exts for ext in prior_exts):
                double_ext_hits.append(f"{att.filename} ({''.join(att.extensions[-2:])})")

    if exec_hits:
        _emit(
            triggered,
            config.get_rule("executable_or_script_attachment"),
            f"Executable/script attachment(s): {', '.join(exec_hits[:3])}",
        )
    if double_ext_hits:
        _emit(
            triggered,
            config.get_rule("double_extension_attachment"),
            f"Deceptive double-extension attachment(s): {', '.join(double_ext_hits[:3])}",
        )
    if macro_hits:
        _emit(
            triggered,
            config.get_rule("macro_or_smuggling_attachment"),
            f"Macro/HTML-smuggling attachment(s): {', '.join(macro_hits[:3])}",
        )


def _score_threat_intel(
    enrichment: EnrichmentSummary,
    config: ScoringConfig,
    triggered: list[TriggeredRule],
) -> None:
    """Score VirusTotal detections strictly additively using highest-tier-wins (no double-counting).

    Zero detections, failed lookups, unseen 404s, and skipped lookups add 0 and never
    subtract points.
    """
    vt_cfg = config.virustotal
    high_hits: list[str] = []
    low_hits: list[str] = []
    suspicious_hits: list[str] = []

    for rec in enrichment.records:
        if rec.status != LookupStatus.ENRICHED or rec.stats is None:
            continue
        mal = rec.stats.malicious
        susp = rec.stats.suspicious
        total = rec.stats.total_engines
        if mal >= vt_cfg.malicious_high_min_engines:
            high_hits.append(f"{rec.ioc_type}:{rec.ioc_value} ({mal}/{total} malicious)")
        elif mal >= vt_cfg.malicious_low_min_engines:
            low_hits.append(f"{rec.ioc_type}:{rec.ioc_value} ({mal}/{total} malicious)")
        elif susp >= vt_cfg.suspicious_min_engines:
            suspicious_hits.append(f"{rec.ioc_type}:{rec.ioc_value} ({susp}/{total} suspicious)")

    # Mutually exclusive tiers so the same infrastructure never stacks high + low + suspicious
    if high_hits and _emit(
        triggered,
        config.get_rule("vt_malicious_high"),
        f"Multi-engine VirusTotal malicious hits: {'; '.join(high_hits[:3])}",
    ):
        return
    if low_hits and _emit(
        triggered,
        config.get_rule("vt_malicious_low"),
        f"Low-count VirusTotal malicious hits: {'; '.join(low_hits[:3])}",
    ):
        return
    if suspicious_hits:
        _emit(
            triggered,
            config.get_rule("vt_suspicious"),
            f"VirusTotal suspicious hits: {'; '.join(suspicious_hits[:3])}",
        )


def _evaluate_overrides(
    enrichment: EnrichmentSummary,
    triggered: list[TriggeredRule],
    config: ScoringConfig,
) -> tuple[str, ...]:
    """Check configurable high-confidence overrides that force Verdict.MALICIOUS."""
    reasons: list[str] = []

    # 1. Rule-level `force_verdict = "MALICIOUS"` configured in scoring_rules.toml
    for hit in triggered:
        defn = config.get_rule(hit.rule_id)
        if defn is not None and defn.force_verdict == Verdict.MALICIOUS:
            reasons.append(
                f"Rule '{hit.rule_id}' is configured with force_verdict=MALICIOUS ({hit.evidence})"
            )

    # 2. High-confidence VirusTotal engine count overrides under [overrides]
    if config.overrides.enabled:
        att_min = config.overrides.vt_attachment_malicious_min_engines
        net_min = config.overrides.vt_url_or_domain_malicious_min_engines
        for rec in enrichment.records:
            if rec.status != LookupStatus.ENRICHED or rec.stats is None:
                continue
            mal = rec.stats.malicious
            total = rec.stats.total_engines
            if rec.ioc_type == IOCType.SHA256 and mal >= att_min:
                reasons.append(
                    f"Attachment SHA-256 {rec.ioc_value[:16]}... flagged malicious by "
                    f"{mal}/{total} VirusTotal engines (>= override threshold {att_min})"
                )
            elif rec.ioc_type in {IOCType.URL, IOCType.DOMAIN} and mal >= net_min:
                reasons.append(
                    f"{rec.ioc_type.upper()} '{rec.ioc_value}' flagged malicious by "
                    f"{mal}/{total} VirusTotal engines (>= override threshold {net_min})"
                )

    return tuple(reasons)


def _build_verdict_qualifiers(
    parsed_email: ParsedEmail,
    enrichment: EnrichmentSummary,
) -> tuple[str, ...]:
    """Build visible caveats attached to the verdict when analysis or enrichment is incomplete."""
    qualifiers: list[str] = []
    if enrichment.completeness == EnrichmentCompleteness.SKIPPED_OFFLINE:
        qualifiers.append("ENRICHMENT SKIPPED — OFFLINE MODE")
    elif enrichment.completeness == EnrichmentCompleteness.INCOMPLETE:
        qualifiers.append(f"ENRICHMENT INCOMPLETE — {enrichment.unverified_count} IOC(s) Unverified")

    if parsed_email.is_truncated:
        qualifiers.append("CONTENT TRUNCATED — MIME Safety Limit Reached")

    return tuple(qualifiers)


def _hosts_differ(host_a: str, host_b: str) -> bool:
    def _strip_www(h: str) -> str:
        lower = h.strip().lower()
        return lower[4:] if lower.startswith("www.") and lower.count(".") >= 2 else lower

    return _strip_www(host_a) != _strip_www(host_b)


def _detect_display_name_spoof(display_name: str, actual_from_domain: str) -> str | None:
    """Detect embedded email addresses or domains in From display name differing from sender domain."""
    if not display_name:
        return None

    email_match = _EMAIL_PATTERN_RE.search(display_name)
    if email_match:
        claimed_email = email_match.group(1).lower()
        claimed_domain = email_match.group(2).lower()
        norm = normalize_domain(claimed_domain)
        if norm is not None and _hosts_differ(norm[0], actual_from_domain):
            return claimed_email

    non_domain_file_exts = COMMON_FILE_EXTENSIONS - {"zip"}
    for token_match in _DOMAIN_TOKEN_RE.finditer(display_name):
        norm = normalize_domain(token_match.group(1))
        if norm is None:
            continue
        candidate_domain, is_puny = norm
        tld = candidate_domain.rsplit(".", 1)[-1]
        if not candidate_domain.startswith("www.") and tld in non_domain_file_exts:
            continue
        if (
            not candidate_domain.startswith("www.")
            and not is_puny
            and tld not in RECOGNIZED_BARE_DOMAIN_TLDS
        ):
            continue
        if _hosts_differ(candidate_domain, actual_from_domain):
            return candidate_domain

    return None
