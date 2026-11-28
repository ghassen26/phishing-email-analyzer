"""Unit tests for Module 5: config-driven risk scoring, boundaries, cap, overrides, and qualifiers."""

from __future__ import annotations

from pathlib import Path

import pytest

from phishing_analyzer.config import ScoringConfig, load_scoring_config
from phishing_analyzer.extractor import extract_iocs
from phishing_analyzer.models import (
    AttachmentIOC,
    EnrichmentCompleteness,
    EnrichmentRecord,
    EnrichmentSummary,
    ExtractedLink,
    IOCBundle,
    IOCType,
    LookupStatus,
    VTAnalysisStats,
    Verdict,
)
from phishing_analyzer.parser import parse_eml_bytes
from phishing_analyzer.scoring import score_email


def _verified_clean_eml() -> bytes:
    return (
        b"Authentication-Results: mx.corp.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
        b"Return-Path: <news@example.com>\r\n"
        b"From: Newsletter <news@example.com>\r\n"
        b"To: reader@corp.example.com\r\n"
        b"Subject: Monthly Product Digest\r\n\r\n"
        b"Read the update at https://www.example.com/digest\r\n"
    )


def _complete_zero_hit_enrichment(domain: str = "example.com") -> EnrichmentSummary:
    return EnrichmentSummary(
        completeness=EnrichmentCompleteness.COMPLETE,
        records=(
            EnrichmentRecord(
                ioc_type=IOCType.DOMAIN,
                ioc_value=domain,
                status=LookupStatus.ENRICHED,
                stats=VTAnalysisStats(malicious=0, suspicious=0, harmless=75, undetected=10),
            ),
        ),
    )


class TestVerdictBoundariesAndScoreCap:
    """Tests for exact threshold cutoffs (24/25, 59/60), 0-100 cap, and point itemization."""

    @pytest.mark.parametrize(
        ("spf_fail_points", "expected_score", "expected_verdict"),
        [
            (24, 24, Verdict.CLEAN),
            (25, 25, Verdict.SUSPICIOUS),
            (59, 59, Verdict.SUSPICIOUS),
            (60, 60, Verdict.MALICIOUS),
        ],
    )
    def test_exact_verdict_boundaries_24_25_and_59_60(
        self,
        spf_fail_points: int,
        expected_score: int,
        expected_verdict: Verdict,
        tmp_path: Path,
    ) -> None:
        toml_path = tmp_path / "boundary.toml"
        toml_path.write_text(
            "[thresholds]\n"
            "suspicious = 25\n"
            "malicious = 60\n"
            "max_score = 100\n\n"
            "[authentication]\n"
            'trusted_authserv_ids = ["mx.corp.example.com"]\n\n'
            "[rules.spf_fail]\n"
            f"points = {spf_fail_points}\n"
            'category = "authentication"\n'
            'description = "SPF failed"\n',
            encoding="utf-8",
        )
        cfg = load_scoring_config(toml_path)

        raw_eml = (
            b"Authentication-Results: mx.corp.example.com; spf=fail; dkim=pass; dmarc=pass\r\n"
            b"From: sender@example.com\r\n"
            b"Subject: Boundary Check\r\n\r\nHello\r\n"
        )
        parsed = parse_eml_bytes(raw_eml, trusted_authserv_ids=cfg.trusted_authserv_ids)
        iocs = extract_iocs(parsed)
        enrichment = _complete_zero_hit_enrichment("example.com")

        result = score_email(parsed, iocs, enrichment, cfg)
        assert result.score == expected_score
        assert result.raw_score == expected_score
        assert result.verdict == expected_verdict
        assert len(result.triggered_rules) == 1
        assert result.triggered_rules[0].rule_id == "spf_fail"
        assert result.triggered_rules[0].points == spf_fail_points
        assert "SPF=fail" in result.triggered_rules[0].evidence

    def test_caps_score_at_100_while_preserving_raw_score_and_itemized_evidence(
        self, default_scoring_config: ScoringConfig
    ) -> None:
        raw_eml = (
            b"Authentication-Results: mx.corp.example.com; spf=fail; dkim=fail; dmarc=fail\r\n"
            b'From: "ceo@trusted.example.com" <attacker@xn--pple-43d.example.org>\r\n'
            b"Reply-To: drop@collector.example.net\r\n"
            b"Subject: Urgent Action Required: Verify Your Account within 24 hours\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
            b"--b\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b'<a href="http://198.51.100.42/login">https://trusted.example.com/login</a>\r\n'
            b"--b\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b'Content-Disposition: attachment; filename="wire.pdf.exe"\r\n\r\n'
            b"inert-bytes\r\n"
            b"--b--\r\n"
        )
        parsed = parse_eml_bytes(raw_eml, trusted_authserv_ids={"mx.corp.example.com"})
        iocs = extract_iocs(parsed)
        enrichment = EnrichmentSummary(
            completeness=EnrichmentCompleteness.COMPLETE,
            records=(
                EnrichmentRecord(
                    ioc_type=IOCType.DOMAIN,
                    ioc_value="xn--pple-43d.example.org",
                    status=LookupStatus.ENRICHED,
                    stats=VTAnalysisStats(malicious=10, harmless=70),
                ),
            ),
        )
        result = score_email(parsed, iocs, enrichment, default_scoring_config)

        assert result.raw_score > 100
        assert result.score == 100
        assert result.verdict == Verdict.MALICIOUS
        assert sum(r.points for r in result.triggered_rules) == result.raw_score
        for hit in result.triggered_rules:
            assert hit.rule_id
            assert hit.points > 0
            assert hit.evidence


class TestNoDoubleCountingAndMonotonicity:
    """Tests ensuring duplicate evidence is not double-counted and unverified/0-VT never lowers score."""

    def test_does_not_double_count_punycode_dmarc_alignment_or_vt_tiers(
        self, default_scoring_config: ScoringConfig
    ) -> None:
        raw_eml = (
            b"Authentication-Results: mx.corp.example.com; spf=pass; dkim=pass; dmarc=fail\r\n"
            b"Return-Path: <bounce@other.example.net>\r\n"
            b"From: user@xn--pple-43d.example.org\r\n"
            b"Subject: Test\r\n\r\n"
            b"Link 1: https://xn--pple-43d.example.org/a\r\n"
            b"Link 2: https://xn--pple-43d.example.org/b\r\n"
        )
        parsed = parse_eml_bytes(raw_eml, trusted_authserv_ids={"mx.corp.example.com"})
        iocs = extract_iocs(parsed)
        # Single IOC has malicious=6 (>=3 AND >=1) AND suspicious=4 (>=2): must ONLY fire vt_malicious_high!
        enrichment = EnrichmentSummary(
            completeness=EnrichmentCompleteness.COMPLETE,
            records=(
                EnrichmentRecord(
                    ioc_type=IOCType.DOMAIN,
                    ioc_value="xn--pple-43d.example.org",
                    status=LookupStatus.ENRICHED,
                    stats=VTAnalysisStats(malicious=6, suspicious=4, harmless=70),
                ),
            ),
        )
        result = score_email(parsed, iocs, enrichment, default_scoring_config)
        rule_ids = [r.rule_id for r in result.triggered_rules]

        # Punycode counted once; dmarc_fail prevents duplicate return_path_domain_mismatch; only 1 VT rule!
        assert rule_ids.count("punycode_domain") == 1
        assert "dmarc_fail" in rule_ids
        assert "return_path_domain_mismatch" not in rule_ids
        assert rule_ids.count("vt_malicious_high") == 1
        assert "vt_malicious_low" not in rule_ids
        assert "vt_suspicious" not in rule_ids

    def test_unverified_pass_never_lowers_score_vs_missing_auth(
        self, default_scoring_config: ScoringConfig
    ) -> None:
        # Baseline: no Authentication-Results header, mismatched Return-Path
        eml_no_auth = (
            b"Return-Path: <bounce@esp.example.net>\r\n"
            b"From: sender@example.com\r\n"
            b"Subject: Hello\r\n\r\nBody\r\n"
        )
        # Forged header claiming spf=pass, dkim=pass, dmarc=pass when NO trusted_authserv_ids exist
        eml_forged_pass = (
            b"Authentication-Results: forged.example.org; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Return-Path: <bounce@esp.example.net>\r\n"
            b"From: sender@example.com\r\n"
            b"Subject: Hello\r\n\r\nBody\r\n"
        )
        enrichment = _complete_zero_hit_enrichment()

        p_base = parse_eml_bytes(eml_no_auth)
        r_base = score_email(p_base, extract_iocs(p_base), enrichment, default_scoring_config)

        p_forged = parse_eml_bytes(eml_forged_pass)  # unverified!
        r_forged = score_email(p_forged, extract_iocs(p_forged), enrichment, default_scoring_config)

        assert p_forged.headers.auth_results.is_verified is False
        assert r_forged.score >= r_base.score
        forged_ids = {r.rule_id for r in r_forged.triggered_rules}
        assert "missing_auth" in forged_ids
        assert "return_path_domain_mismatch" in forged_ids

    def test_zero_vt_detections_failed_and_skipped_lookups_never_lower_score(
        self, default_scoring_config: ScoringConfig
    ) -> None:
        raw_eml = (
            b"Authentication-Results: mx.corp.example.com; spf=fail; dkim=fail; dmarc=pass\r\n"
            b"From: sender@example.com\r\n"
            b"Subject: Check\r\n\r\nhttps://login.example.com/verify\r\n"
        )
        parsed = parse_eml_bytes(raw_eml, trusted_authserv_ids={"mx.corp.example.com"})
        iocs = extract_iocs(parsed)

        # Compare offline, failed, 404, and 0/85 VT detections: all must yield the exact same 40-pt score!
        summaries = [
            EnrichmentSummary(completeness=EnrichmentCompleteness.SKIPPED_OFFLINE),
            EnrichmentSummary(
                completeness=EnrichmentCompleteness.INCOMPLETE,
                records=(
                    EnrichmentRecord(
                        ioc_type=IOCType.URL,
                        ioc_value="https://login.example.com/verify",
                        status=LookupStatus.LOOKUP_FAILED,
                    ),
                ),
            ),
            EnrichmentSummary(
                completeness=EnrichmentCompleteness.INCOMPLETE,
                records=(
                    EnrichmentRecord(
                        ioc_type=IOCType.URL,
                        ioc_value="https://login.example.com/verify",
                        status=LookupStatus.UNKNOWN_NOT_FOUND,
                    ),
                ),
            ),
            _complete_zero_hit_enrichment("login.example.com"),
        ]
        scores = [score_email(parsed, iocs, s, default_scoring_config).score for s in summaries]
        assert scores == [40, 40, 40, 40]


class TestStrongEvidenceOverridesAndIncompleteQualifiers:
    """Tests for configurable MALICIOUS overrides and visible qualifiers on incomplete/CLEAN verdicts."""

    def test_attachment_hash_flagged_by_many_engines_forces_malicious_override(
        self, tmp_path: Path
    ) -> None:
        # Set vt_malicious_high = 30 (< malicious threshold 60!) so score alone would be SUSPICIOUS
        toml_path = tmp_path / "override.toml"
        toml_path.write_text(
            "[thresholds]\n"
            "suspicious = 25\n"
            "malicious = 60\n"
            "max_score = 100\n\n"
            "[authentication]\n"
            'trusted_authserv_ids = ["mx.corp.example.com"]\n\n'
            "[virustotal]\n"
            "malicious_high_min_engines = 3\n"
            "malicious_low_min_engines = 1\n"
            "suspicious_min_engines = 2\n\n"
            "[overrides]\n"
            "enabled = true\n"
            "vt_attachment_malicious_min_engines = 5\n"
            "vt_url_or_domain_malicious_min_engines = 8\n\n"
            "[rules.vt_malicious_high]\n"
            "points = 30\n"
            'category = "threat_intel"\n'
            'description = "VT high"\n',
            encoding="utf-8",
        )
        cfg_enabled = load_scoring_config(toml_path)

        parsed = parse_eml_bytes(_verified_clean_eml(), trusted_authserv_ids={"mx.corp.example.com"})
        sha = "b" * 64
        iocs = IOCBundle(
            domains=("example.com",),
            attachments=(
                AttachmentIOC(
                    filename="CleanLookingDoc.pdf",
                    content_type="application/pdf",
                    size_bytes=512,
                    sha256=sha,
                    extensions=(".pdf",),
                ),
            ),
        )
        enrichment = EnrichmentSummary(
            completeness=EnrichmentCompleteness.COMPLETE,
            records=(
                EnrichmentRecord(
                    ioc_type=IOCType.SHA256,
                    ioc_value=sha,
                    status=LookupStatus.ENRICHED,
                    stats=VTAnalysisStats(malicious=12, harmless=60),
                ),
            ),
        )

        res = score_email(parsed, iocs, enrichment, cfg_enabled)
        assert res.score == 30  # Score strictly matches rule points (30 < 60)
        assert res.verdict == Verdict.MALICIOUS  # Forced to MALICIOUS by override!
        assert res.is_overridden is True
        assert any("12/72" in r for r in res.override_reasons)

        # Verify override is configurable: disabling [overrides] yields SUSPICIOUS for 30 points
        toml_disabled = tmp_path / "override_off.toml"
        toml_disabled.write_text(
            toml_path.read_text(encoding="utf-8").replace("enabled = true", "enabled = false"),
            encoding="utf-8",
        )
        res_off = score_email(parsed, iocs, enrichment, load_scoring_config(toml_disabled))
        assert res_off.score == 30
        assert res_off.verdict == Verdict.SUSPICIOUS
        assert res_off.is_overridden is False

    def test_clean_verdict_attaches_visible_unverified_qualifier_on_offline_incomplete_or_truncated(
        self, default_scoring_config: ScoringConfig
    ) -> None:
        raw_truncated = (
            b"Authentication-Results: mx.corp.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Return-Path: <news@example.com>\r\n"
            b"From: news@example.com\r\n"
            b"Subject: Digest\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="m"\r\n\r\n'
            b"--m\r\nContent-Type: text/plain\r\n\r\nPart 1\r\n"
            b"--m\r\nContent-Type: text/plain\r\n\r\nPart 2\r\n"
            b"--m--\r\n"
        )
        parsed = parse_eml_bytes(
            raw_truncated,
            trusted_authserv_ids={"mx.corp.example.com"},
            max_mime_parts=2,  # Forces truncation
        )
        assert parsed.is_truncated is True
        iocs = extract_iocs(parsed)

        offline_enrichment = EnrichmentSummary(
            completeness=EnrichmentCompleteness.SKIPPED_OFFLINE,
            records=(
                EnrichmentRecord(
                    ioc_type=IOCType.DOMAIN,
                    ioc_value="example.com",
                    status=LookupStatus.SKIPPED_OFFLINE,
                ),
            ),
        )
        result = score_email(parsed, iocs, offline_enrichment, default_scoring_config)
        assert result.score == 0
        assert result.verdict == Verdict.CLEAN
        assert "UNVERIFIED:" in result.verdict_label
        assert "OFFLINE MODE" in result.verdict_label
        assert "CONTENT TRUNCATED" in result.verdict_label

        # Complete enrichment + non-truncated email produces unqualified "CLEAN"
        clean_parsed = parse_eml_bytes(
            _verified_clean_eml(),
            trusted_authserv_ids={"mx.corp.example.com"},
        )
        clean_res = score_email(
            clean_parsed,
            extract_iocs(clean_parsed),
            _complete_zero_hit_enrichment("example.com"),
            default_scoring_config,
        )
        assert clean_res.verdict == Verdict.CLEAN
        assert clean_res.verdict_qualifiers == ()
        assert clean_res.verdict_label == "CLEAN"
