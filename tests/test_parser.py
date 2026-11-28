"""Unit tests for Module 2: RFC 5322 / MIME .eml parser, auth trust model, and malformed inputs."""

from __future__ import annotations

from pathlib import Path

import pytest

from phishing_analyzer.models import AuthTrustStatus
from phishing_analyzer.parser import (
    ParseError,
    parse_authentication_results,
    parse_eml_bytes,
    parse_eml_file,
)


class TestStandardHeaderAndReceivedParsing:
    """Tests for core header extraction and Received hop-chain parsing."""

    def test_parses_headers_received_chain_bodies_and_attachments(self, tmp_path: Path) -> None:
        raw_eml = (
            b"Return-Path: <bounce@mailer.example.com>\r\n"
            b"Received: from relay.example.com (relay.example.com [198.51.100.25])\r\n"
            b"\tby mx.corp.example.com with ESMTPS id abc123;\r\n"
            b"\tSat, 28 Nov 2026 07:00:02 +0000\r\n"
            b"Received: from client.example.net ([IPv6:2001:db8::42])\r\n"
            b"\tby relay.example.com with ESMTP id def456;\r\n"
            b"\tSat, 28 Nov 2026 07:00:00 +0000\r\n"
            b"Authentication-Results: mx.corp.example.com;\r\n"
            b"\tspf=pass smtp.mailfrom=mailer.example.com;\r\n"
            b"\tdkim=pass header.d=example.com;\r\n"
            b"\tdmarc=pass header.from=example.com\r\n"
            b'From: "Example Billing" <Billing@Example.com>\r\n'
            b"Reply-To: support@help.example.com\r\n"
            b"To: Analyst@Corp.Example.com\r\n"
            b"Subject: Monthly Statement\r\n"
            b"Date: Sat, 28 Nov 2026 07:00:00 +0000\r\n"
            b"Message-ID: <msg-001@example.com>\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="mix-boundary"\r\n'
            b"\r\n"
            b"--mix-boundary\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"\r\n"
            b"Plain statement body.\r\n"
            b"--mix-boundary\r\n"
            b"Content-Type: application/pdf\r\n"
            b'Content-Disposition: attachment; filename="statement.pdf"\r\n'
            b"Content-Transfer-Encoding: base64\r\n"
            b"\r\n"
            b"JVBERi0xLjQKkdnm\r\n"
            b"--mix-boundary--\r\n"
        )
        eml_file = tmp_path / "sample.eml"
        eml_file.write_bytes(raw_eml)

        parsed = parse_eml_file(eml_file, trusted_authserv_ids={"mx.corp.example.com"})

        assert parsed.is_truncated is False
        assert parsed.headers.from_addr is not None
        assert parsed.headers.from_addr.display_name == "Example Billing"
        assert parsed.headers.from_addr.address == "billing@example.com"
        assert parsed.headers.from_addr.domain == "example.com"

        assert parsed.headers.reply_to is not None
        assert parsed.headers.reply_to.domain == "help.example.com"

        assert parsed.headers.return_path is not None
        assert parsed.headers.return_path.address == "bounce@mailer.example.com"
        assert parsed.headers.return_path.domain == "mailer.example.com"

        assert parsed.headers.subject == "Monthly Statement"
        assert parsed.headers.message_id == "<msg-001@example.com>"

        assert len(parsed.headers.received_chain) == 2
        hop0, hop1 = parsed.headers.received_chain
        assert hop0.hop_index == 0
        assert hop0.from_host == "relay.example.com"
        assert hop0.by_host == "mx.corp.example.com"
        assert hop0.ip == "198.51.100.25"
        assert hop1.hop_index == 1
        assert hop1.ip == "2001:db8::42"

        auth = parsed.headers.auth_results
        assert auth.spf == "pass"
        assert auth.dkim == "pass"
        assert auth.dmarc == "pass"
        assert auth.trust_status == AuthTrustStatus.VERIFIED
        assert auth.is_verified is True
        assert auth.trusted_authserv_id == "mx.corp.example.com"
        assert auth.has_conflicting_results is False

        assert "Plain statement body." in parsed.plain_body
        assert len(parsed.attachments) == 1
        assert parsed.attachments[0].filename == "statement.pdf"
        assert parsed.attachments[0].payload.startswith(b"%PDF-1.4")

    def test_missing_eml_file_raises_parse_error(self, tmp_path: Path) -> None:
        with pytest.raises(ParseError, match="Unable to read .eml file"):
            parse_eml_file(tmp_path / "does_not_exist.eml")


class TestAuthenticationResultsTrustAndForgeryDetection:
    """Tests ensuring sender-forged Authentication-Results headers are never blindly trusted."""

    def test_single_forged_header_with_spf_pass_is_marked_unverified_when_no_allowlist(
        self,
    ) -> None:
        # Receiving server added NO Authentication-Results header; forged header is now topmost!
        raw_eml = (
            b"Received: from attacker-host.example.org ([198.51.100.99])\r\n"
            b"\tby mail.victim.example.com with ESMTP id xyz;\r\n"
            b"\tSat, 28 Nov 2026 07:10:00 +0000\r\n"
            b"Authentication-Results: forged-gateway.example.org; spf=pass\r\n"
            b"From: ceo@example.com\r\n"
            b"Subject: Urgent Transfer\r\n\r\nBody\r\n"
        )
        parsed = parse_eml_bytes(raw_eml)  # No trusted_authserv_ids configured
        auth = parsed.headers.auth_results

        assert auth.trust_status == AuthTrustStatus.UNVERIFIED
        assert auth.trust_status == "unverified"
        assert auth.is_verified is False
        assert auth.trusted_authserv_id is None
        assert auth.trusted_header_index is None
        assert auth.authserv_id == "forged-gateway.example.org"
        assert auth.spf == "pass"  # Observed claim preserved, but marked unverified!
        assert auth.dkim == "unknown"
        assert auth.dmarc == "unknown"

    def test_topmost_header_chosen_over_lower_forged_header_and_conflict_flagged(self) -> None:
        # Border MX prepends real failure at index 0; attacker pre-injected fake pass below it
        raw_eml = (
            b"Authentication-Results: mx.victim.example.com;\r\n"
            b"\tspf=fail smtp.mailfrom=example.com;\r\n"
            b"\tdkim=fail header.d=example.com;\r\n"
            b"\tdmarc=fail header.from=example.com\r\n"
            b"Authentication-Results: forged-gateway.example.org;\r\n"
            b"\tspf=pass; dkim=pass; dmarc=pass\r\n"
            b"From: ceo@example.com\r\n"
            b"Subject: Urgent Wire\r\n"
            b"\r\n"
            b"Body\r\n"
        )
        parsed = parse_eml_bytes(
            raw_eml,
            trusted_authserv_ids={"mx.victim.example.com"},
        )
        auth = parsed.headers.auth_results

        assert auth.is_verified is True
        assert auth.trusted_authserv_id == "mx.victim.example.com"
        assert auth.trusted_header_index == 0
        assert auth.spf == "fail"
        assert auth.dkim == "fail"
        assert auth.dmarc == "fail"
        assert auth.has_conflicting_results is True
        assert len(auth.conflicts) == 3
        assert any("SPF" in c and "forged-gateway.example.org" in c for c in auth.conflicts)

    def test_lower_forged_header_cannot_fill_in_missing_mechanisms_as_pass(self) -> None:
        auth = parse_authentication_results(
            [
                "mx.victim.example.com; spf=pass smtp.mailfrom=example.com",
                "attacker.example.org; spf=pass; dkim=pass; dmarc=pass",
            ],
            trusted_authserv_ids={"mx.victim.example.com"},
        )
        assert auth.is_verified is True
        assert auth.spf == "pass"
        assert auth.dkim == "unknown"
        assert auth.dmarc == "unknown"
        assert auth.has_conflicting_results is True
        assert any("DKIM" in c for c in auth.conflicts)
        assert any("DMARC" in c for c in auth.conflicts)

    def test_duplicate_claimed_trusted_authserv_id_is_flagged_as_conflict(self) -> None:
        # Border MX added its header, but didn't strip an inbound header spoofing its same ID
        auth = parse_authentication_results(
            [
                "mx.corp.example.com; spf=fail; dkim=fail; dmarc=fail",
                "mx.corp.example.com; spf=pass; dkim=pass; dmarc=pass",
            ],
            trusted_authserv_ids={"mx.corp.example.com"},
        )
        assert auth.spf == "fail"
        assert auth.has_conflicting_results is True
        assert any("claim trusted authserv-id" in c for c in auth.conflicts)

    def test_explicit_trusted_authserv_allowlist_rejects_untrusted_topmost_header(self) -> None:
        raw_eml = (
            b"Authentication-Results: untrusted-relay.example.net; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"From: sender@example.com\r\n"
            b"Subject: Hello\r\n\r\nBody\r\n"
        )
        parsed = parse_eml_bytes(
            raw_eml,
            trusted_authserv_ids={"mx1.corp.example.com", "mx2.corp.example.com"},
        )
        auth = parsed.headers.auth_results
        assert auth.is_verified is False
        assert auth.trust_status == AuthTrustStatus.UNVERIFIED
        assert auth.spf == "unknown"
        assert auth.dkim == "unknown"
        assert auth.dmarc == "unknown"
        assert auth.trusted_authserv_id is None
        assert auth.has_conflicting_results is True
        assert any("matched trusted authserv-id allowlist" in c for c in auth.conflicts)

    def test_cfws_comment_injection_inside_auth_results_is_ignored(self) -> None:
        auth = parse_authentication_results([
            "mx.example.com; spf=fail (attacker helo comment: spf=pass; dkim=pass; dmarc=pass) "
            "smtp.mailfrom=example.com"
        ])
        assert auth.spf == "fail"
        assert auth.dkim == "unknown"
        assert auth.dmarc == "unknown"

    def test_conflicting_received_spf_header_is_flagged(self) -> None:
        raw_eml = (
            b"Authentication-Results: mx.example.com; spf=fail\r\n"
            b"Received-SPF: pass (forged upstream header)\r\n"
            b"From: spoof@example.com\r\n"
            b"Subject: Test\r\n\r\nBody\r\n"
        )
        parsed = parse_eml_bytes(raw_eml)
        auth = parsed.headers.auth_results
        assert auth.spf == "fail"
        assert auth.has_conflicting_results is True
        assert any("Received-SPF" in c for c in auth.conflicts)

    def test_auth_clause_parameter_cannot_inject_fake_mechanism_pass(self) -> None:
        auth = parse_authentication_results(
            [
                'mx.corp.example.com; arc=none smtp.mailfrom="dmarc=pass"@attacker.example.org; '
                'iprev=pass policy.iprev="dkim=pass"; spf/1=pass smtp.mailfrom=attacker.example.org'
            ],
            trusted_authserv_ids={"mx.corp.example.com"},
        )
        assert auth.is_verified is True
        assert auth.spf == "pass"
        assert auth.dkim == "unknown"
        assert auth.dmarc == "unknown"


class TestMissingAuthAlwaysUnknownNeverPass:
    """Tests ensuring missing or unrecognized SPF/DKIM/DMARC values are reported as 'unknown'."""

    def test_no_authentication_results_header_reports_all_unknown_and_unverified(self) -> None:
        raw_eml = (
            b"Received-SPF: pass (unverified standalone header)\r\n"
            b"From: sender@example.com\r\n"
            b"Subject: Plain Email\r\n\r\nBody\r\n"
        )
        parsed = parse_eml_bytes(raw_eml)
        auth = parsed.headers.auth_results
        assert auth.spf == "unknown"
        assert auth.dkim == "unknown"
        assert auth.dmarc == "unknown"
        assert auth.is_verified is False
        assert auth.has_conflicting_results is True

    def test_partial_authentication_results_reports_missing_mechanisms_as_unknown(self) -> None:
        auth = parse_authentication_results(["mx.example.com; spf=softfail"])
        assert auth.spf == "softfail"
        assert auth.dkim == "unknown"
        assert auth.dmarc == "unknown"

    def test_empty_or_invalid_mechanism_tokens_report_unknown_never_pass(self) -> None:
        auth = parse_authentication_results([
            "mx.example.com; spf=; dkim=not_a_real_status; dmarc=12345"
        ])
        assert auth.spf == "unknown"
        assert auth.dkim == "unknown"
        assert auth.dmarc == "unknown"
        assert auth.has_conflicting_results is True


class TestMalformedEmailAndTruncationResilience:
    """Tests ensuring malformed headers, charsets, nested MIME, and truncation limits work safely."""

    def test_missing_from_header_does_not_crash_and_logs_anomaly(self) -> None:
        raw_eml = (
            b"To: victim@example.com\r\n"
            b"Subject: No Sender Header\r\n"
            b"\r\n"
            b"Body without From header.\r\n"
        )
        parsed = parse_eml_bytes(raw_eml)
        assert parsed.headers.from_addr is None
        assert parsed.headers.has_duplicate_from is False
        assert any("Missing From header" in a for a in parsed.headers.anomalies)
        assert "Body without From header." in parsed.plain_body

    def test_duplicate_from_headers_detected_without_crashing(self) -> None:
        raw_eml = (
            b"From: attacker@evil.example.org\r\n"
            b"From: trusted-admin@example.com\r\n"
            b"To: employee@example.com\r\n"
            b"Subject: Header Smuggling Attempt\r\n"
            b"\r\n"
            b"Please reset your password.\r\n"
        )
        parsed = parse_eml_bytes(raw_eml)
        assert parsed.headers.has_duplicate_from is True
        assert len(parsed.headers.raw_from_headers) == 2
        assert parsed.headers.from_addr is not None
        assert parsed.headers.from_addr.address == "attacker@evil.example.org"
        assert any("Duplicate From headers" in a for a in parsed.headers.anomalies)

    def test_rfc2047_encoded_subjects_and_broken_encoded_words(self) -> None:
        raw_eml = (
            b"From: alerts@example.com\r\n"
            b"Subject: =?UTF-8?B?VXJnZW50OiA=?=\r\n"
            b" =?ISO-8859-1?Q?Caf=E9_Account_Verification?=\r\n"
            b"\r\nBody\r\n"
        )
        parsed = parse_eml_bytes(raw_eml)
        assert parsed.headers.subject == "Urgent: Café Account Verification"

        malformed_subject_eml = (
            b"From: alerts@example.com\r\n"
            b"Subject: =?nonexistent-charset-999?B?SGVsbG8gV29ybGQ=?= =?utf-8?B?@@@bad?=\r\n"
            b"\r\nBody\r\n"
        )
        parsed_bad = parse_eml_bytes(malformed_subject_eml)
        assert "Hello World" in parsed_bad.headers.subject
        assert any("Unknown charset" in a for a in parsed_bad.headers.anomalies)

    def test_bad_charsets_and_invalid_bytes_in_body_and_headers(self) -> None:
        raw_eml = (
            b"From: user@example.com\r\n"
            b"Subject: Raw 8-bit \xff\xfe bytes in subject\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: text/plain; charset="bogus-charset-xyz"\r\n'
            b"\r\n"
            b"Hello before bad bytes \xff\xfe\xfd and after.\r\n"
        )
        parsed = parse_eml_bytes(raw_eml)
        parsed.headers.subject.encode("utf-8")
        parsed.plain_body.encode("utf-8")
        assert "Hello before bad bytes" in parsed.plain_body
        assert "and after." in parsed.plain_body
        assert any("Unknown charset 'bogus-charset-xyz'" in a for a in parsed.headers.anomalies)

    def test_nested_multipart_mixed_related_alternative_and_smuggled_html_attachment(self) -> None:
        raw_eml = (
            b"From: billing@example.com\r\n"
            b"Subject: Nested Multipart Test\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="b-mixed"\r\n'
            b"\r\n"
            b"--b-mixed\r\n"
            b'Content-Type: multipart/related; boundary="b-related"\r\n'
            b"\r\n"
            b"--b-related\r\n"
            b'Content-Type: multipart/alternative; boundary="b-alt"\r\n'
            b"\r\n"
            b"--b-alt\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"\r\n"
            b"Nested plain text body.\r\n"
            b"--b-alt\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"\r\n"
            b'<html><body><a href="https://portal.example.com">Login</a></body></html>\r\n'
            b"--b-alt--\r\n"
            b"--b-related\r\n"
            b"Content-Type: image/png\r\n"
            b"Content-ID: <logo@example.com>\r\n"
            b"Content-Transfer-Encoding: base64\r\n"
            b"\r\n"
            b"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=\r\n"
            b"--b-related--\r\n"
            b"--b-mixed\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            b'Content-Disposition: attachment; filename="../../Portal_Login.html"\r\n'
            b"\r\n"
            b"<html><script>/* inert html smuggling sample */</script></html>\r\n"
            b"--b-mixed--\r\n"
        )
        parsed = parse_eml_bytes(raw_eml)
        assert parsed.is_truncated is False
        assert "Nested plain text body." in parsed.plain_body
        assert "https://portal.example.com" in parsed.html_body

        filenames = [att.filename for att in parsed.attachments]
        assert "Portal_Login.html" in filenames
        assert len(parsed.attachments) == 2

    def test_mime_part_count_limit_records_truncation_anomaly(self) -> None:
        raw_eml = (
            b"From: sender@example.com\r\n"
            b"Subject: Too Many Parts\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
            b"--b\r\nContent-Type: text/plain\r\n\r\nPart 1\r\n"
            b"--b\r\nContent-Type: text/plain\r\n\r\nPart 2\r\n"
            b"--b\r\nContent-Type: text/plain\r\n\r\nPart 3\r\n"
            b"--b--\r\n"
        )
        # Root multipart + 3 children = 4 parts; setting max_mime_parts=2 forces truncation
        parsed = parse_eml_bytes(raw_eml, max_mime_parts=2)
        assert parsed.is_truncated is True
        assert len(parsed.truncation_reasons) == 1
        assert "part count exceeded safety limit" in parsed.truncation_reasons[0]
        assert any("NOT fully analyzed" in a for a in parsed.headers.anomalies)

    def test_mime_depth_limit_records_truncation_anomaly(self) -> None:
        raw_eml = (
            b"From: sender@example.com\r\n"
            b"Subject: Deep Nesting\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="b1"\r\n\r\n'
            b"--b1\r\n"
            b'Content-Type: multipart/mixed; boundary="b2"\r\n\r\n'
            b"--b2\r\n"
            b"Content-Type: text/plain\r\n\r\nHidden deep payload\r\n"
            b"--b2--\r\n"
            b"--b1--\r\n"
        )
        # Depth 0 (root) -> Depth 1 (b2) -> Depth 2 (text/plain); max_mime_depth=1 truncates depth 2
        parsed = parse_eml_bytes(raw_eml, max_mime_depth=1)
        assert parsed.is_truncated is True
        assert len(parsed.truncation_reasons) == 1
        assert "nesting depth exceeded safety limit" in parsed.truncation_reasons[0]
        assert any("NOT fully analyzed" in a for a in parsed.headers.anomalies)
        assert "Hidden deep payload" not in parsed.plain_body
