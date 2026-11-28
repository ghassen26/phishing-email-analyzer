"""Unit tests for Module 3: passive IOC extraction, link mismatch, punycode, IPv4/IPv6, and defanging."""

from __future__ import annotations

import hashlib
import socket
import urllib.request

import pytest

from phishing_analyzer.extractor import (
    classify_ip,
    defang_domain,
    defang_email,
    defang_ip,
    defang_url,
    extract_iocs,
    normalize_domain,
    refang_text,
)
from phishing_analyzer.parser import parse_eml_bytes


@pytest.fixture(autouse=True)
def forbid_all_network_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enforce zero network activity across every test in Module 3."""

    def _blocked(*args: object, **kwargs: object) -> None:
        raise AssertionError("Network access is strictly forbidden in extractor.py!")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)
    monkeypatch.setattr(urllib.request, "urlopen", _blocked)


class TestURLAndAnchorMismatchExtraction:
    """Tests for plain-text and HTML URL extraction and deceptive anchor detection."""

    def test_extracts_plain_and_html_urls_and_flags_anchor_domain_mismatch(self) -> None:
        raw_eml = (
            b"From: Billing Team <billing@example.com>\r\n"
            b"Reply-To: collector@reply.example.net\r\n"
            b"Return-Path: <bounce@mailer.example.com>\r\n"
            b"Subject: Action Required\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/alternative; boundary="alt"\r\n\r\n'
            b"--alt\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Visit https://evil-login.example.org/auth or https://status.example.com/ok.\r\n"
            b"--alt\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b"<html><body>"
            b'<a href="https://evil-login.example.org/auth">https://portal.example.com/auth</a> '
            b'<a href="https://www.example.com/help">example.com</a> '
            b'<a href="https://cdn.example.com/files/Invoice_Q4.pdf">Invoice_Q4.pdf</a> '
            b'<a href="mailto:support@example.com">support@example.com</a>'
            b"<p>Unlinked fallback: hxxps://fallback[.]example[.]org/reset</p>"
            b"</body></html>\r\n"
            b"--alt--\r\n"
        )
        parsed = parse_eml_bytes(raw_eml)
        bundle = extract_iocs(parsed)

        by_url = {u.url: u for u in bundle.urls}
        # Deduplicated across plain & HTML (5 real target HTTP/HTTPS links; decoy anchor text & mailto excluded)
        assert set(by_url.keys()) == {
            "https://evil-login.example.org/auth",
            "https://www.example.com/help",
            "https://cdn.example.com/files/Invoice_Q4.pdf",
            "https://status.example.com/ok",
            "https://fallback.example.org/reset",
        }

        # Spoofed anchor text (`portal.example.com` vs `evil-login.example.org`) preserved on dedup!
        spoof_link = by_url["https://evil-login.example.org/auth"]
        assert spoof_link.has_domain_mismatch is True
        assert spoof_link.anchor_domain == "portal.example.com"
        assert spoof_link.domain == "evil-login.example.org"

        # Decoy brand `portal.example.com` must NOT be added to IOC domains list
        assert "portal.example.com" not in bundle.domains
        assert "evil-login.example.org" in bundle.domains
        assert "reply.example.net" in bundle.domains

        # `example.com` -> `www.example.com` and `Invoice_Q4.pdf` must NOT false-positive
        assert by_url["https://www.example.com/help"].has_domain_mismatch is False
        assert by_url["https://cdn.example.com/files/Invoice_Q4.pdf"].has_domain_mismatch is False

    def test_bare_domain_visible_text_mismatch_flagged(self) -> None:
        raw_eml = (
            b"From: alert@example.com\r\n"
            b"Subject: Verify\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b'<a href="http://phish.example.org/login"><b>secure.example.com</b></a>\r\n'
        )
        bundle = extract_iocs(parse_eml_bytes(raw_eml))
        assert len(bundle.urls) == 1
        assert bundle.urls[0].has_domain_mismatch is True
        assert bundle.urls[0].anchor_domain == "secure.example.com"
        assert bundle.urls[0].domain == "phish.example.org"

    def test_multi_word_anchor_text_with_bare_example_domain_flags_mismatch(self) -> None:
        raw_eml = (
            b"From: alert@example.com\r\n"
            b"Subject: Portal Check\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b'<a href="https://evil-login.example.org/auth">Sign in at portal.example.com</a> '
            b'<a href="https://phish-sso.example.net/session">sso.example.com/login (Corporate SSO)</a> '
            b'<a href="https://www.example.com/help">Visit example.com for help</a> '
            b'<a href="https://www.example.com/notes">Click here.Thank you</a> '
            b'<a href="https://cdn.example.com/q4">Download Report_Q4.pdf now</a>\r\n'
        )
        bundle = extract_iocs(parse_eml_bytes(raw_eml))
        by_url = {u.url: u for u in bundle.urls}

        assert by_url["https://evil-login.example.org/auth"].has_domain_mismatch is True
        assert by_url["https://evil-login.example.org/auth"].anchor_domain == "portal.example.com"

        assert by_url["https://phish-sso.example.net/session"].has_domain_mismatch is True
        assert by_url["https://phish-sso.example.net/session"].anchor_domain == "sso.example.com"

        assert by_url["https://www.example.com/help"].has_domain_mismatch is False
        assert by_url["https://www.example.com/notes"].has_domain_mismatch is False
        assert by_url["https://cdn.example.com/q4"].has_domain_mismatch is False

    def test_deduplicates_bare_origin_and_trailing_slash_urls_preserving_mismatch(self) -> None:
        raw_eml = (
            b"From: alert@example.com\r\n"
            b"Subject: Duplicate Origin Links\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/alternative; boundary="dup"\r\n\r\n'
            b"--dup\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Visit https://login-verify.example.org\r\n"
            b"--dup\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b'<a href="https://login-verify.example.org/">https://portal.example.com/</a>\r\n'
            b"--dup--\r\n"
        )
        bundle = extract_iocs(parse_eml_bytes(raw_eml))
        assert len(bundle.urls) == 1
        assert bundle.urls[0].domain == "login-verify.example.org"
        assert bundle.urls[0].has_domain_mismatch is True
        assert bundle.urls[0].anchor_domain == "portal.example.com"


class TestAlreadyDefangedPunycodeAndIPExtraction:
    """Tests for already-defanged IOCs, punycode/IDN domains, IPv4/IPv6, and deduplication."""

    def test_handles_already_defanged_urls_domains_and_ips_and_deduplicates(self) -> None:
        raw_eml = (
            b"From: soc-forward@example.com\r\n"
            b"Subject: Forwarded Phish Indicators\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Reported URL 1: hxxps://Login[.]Example[.]org:443/verify?id=1\r\n"
            b"Duplicate live URL: https://login.example.org/verify?id=1\r\n"
            b"Bracketed scheme URL: hxxp[:]//198[.]51[.]100[.]42:8080/gate\r\n"
            b"Defanged IPv6 in text: 2001[:]0db8[:]0000[:]0000[:]0000[:]0000[:]0000[:]0009\r\n"
            b"Compressed same IPv6: 2001:db8::9\r\n"
        )
        bundle = extract_iocs(parse_eml_bytes(raw_eml))

        urls = [u.url for u in bundle.urls]
        assert urls == [
            "https://login.example.org/verify?id=1",
            "http://198.51.100.42:8080/gate",
        ]
        assert "login.example.org" in bundle.domains
        # IP literal must be in `ips`, never in `domains`
        assert "198.51.100.42" not in bundle.domains

        ips_by_val = {ip.ip: ip for ip in bundle.ips}
        assert set(ips_by_val.keys()) == {"198.51.100.42", "2001:db8::9"}
        assert ips_by_val["198.51.100.42"].version == 4
        assert ips_by_val["2001:db8::9"].version == 6

    def test_punycode_and_unicode_idn_domains_normalized_and_flagged(self) -> None:
        # Unicode Cyrillic 'а' (U+0430) in `аpple.example.com` -> `xn--pple-43d.example.com`
        html = (
            '<html><body>'
            '<a href="https://\u0430pple.example.com/login">https://apple.example.com/login</a> '
            '<a href="https://xn--microsft-9db.example.org/auth">Sign in</a>'
            '</body></html>'
        ).encode("utf-8")
        raw_eml = (
            b"From: support@xn--pple-43d.example.com\r\n"
            b"Subject: IDN Homograph Test\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n" + html
        )
        bundle = extract_iocs(parse_eml_bytes(raw_eml))

        by_url = {u.url: u for u in bundle.urls}
        homograph = by_url["https://xn--pple-43d.example.com/login"]
        assert homograph.is_punycode is True
        assert homograph.has_domain_mismatch is True
        assert homograph.anchor_domain == "apple.example.com"

        puny2 = by_url["https://xn--microsft-9db.example.org/auth"]
        assert puny2.is_punycode is True

        # Deduplicated across From header and URL
        assert bundle.domains.count("xn--pple-43d.example.com") == 1
        assert "xn--microsft-9db.example.org" in bundle.domains
        assert normalize_domain("xn--pple-43d.example.com") == ("xn--pple-43d.example.com", True)

    def test_ipv4_and_ipv6_in_received_headers_and_bracketed_urls(self) -> None:
        raw_eml = (
            b"Received: from internal.local ([10.10.1.5]) by mx.example.com;\r\n"
            b"\tSat, 28 Nov 2026 07:00:02 +0000\r\n"
            b"Received: from edge.example.net ([2606:4700:4700::1111]) by mx.example.com;\r\n"
            b"\tSat, 28 Nov 2026 07:00:01 +0000\r\n"
            b"From: sender@example.com\r\n"
            b"Subject: IPv6 URL\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Portal: http://[2001:db8::42]:8443/login and http://93.184.216.34/check\r\n"
        )
        bundle = extract_iocs(parse_eml_bytes(raw_eml))

        ips = {item.ip: item for item in bundle.ips}
        assert ips["10.10.1.5"].is_routable is False
        assert "RFC 1918" in (ips["10.10.1.5"].reason_non_routable or "")
        assert ips["2001:db8::42"].is_routable is False
        assert ips["2606:4700:4700::1111"].is_routable is True
        assert ips["2606:4700:4700::1111"].version == 6
        assert ips["93.184.216.34"].is_routable is True
        assert ips["93.184.216.34"].version == 4
        assert classify_ip("127.0.0.1") is not None
        assert classify_ip("127.0.0.1").is_routable is False


class TestAttachmentsAndDefangingHelpers:
    """Tests for attachment SHA-256 hashing, double extensions, and idempotent defanging."""

    def test_hashes_attachments_in_memory_and_extracts_extension_chain(self) -> None:
        payload = b"inert placeholder bytes for unit testing"
        expected_sha256 = hashlib.sha256(payload).hexdigest()

        raw_eml = (
            b"From: sender@example.com\r\n"
            b"Subject: Attachment Test\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="m"\r\n\r\n'
            b"--m\r\n"
            b"Content-Type: text/plain\r\n\r\nSee attached.\r\n"
            b"--m\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b'Content-Disposition: attachment; filename="Wire_Transfer_Details.pdf.exe"\r\n\r\n'
            + payload
            + b"\r\n--m--\r\n"
        )
        bundle = extract_iocs(parse_eml_bytes(raw_eml))
        assert len(bundle.attachments) == 1
        att = bundle.attachments[0]
        assert att.filename == "Wire_Transfer_Details.pdf.exe"
        assert att.sha256 == expected_sha256
        assert att.size_bytes == len(payload)
        assert att.extensions == (".pdf", ".exe")

    def test_defanging_helpers_are_idempotent_and_handle_ipv6(self) -> None:
        assert defang_url("https://login.example.com/verify") == "hxxps://login[.]example[.]com/verify"
        # Calling defang_url on already-defanged input must not double-defang!
        assert (
            defang_url("hxxps://login[.]example[.]com/verify")
            == "hxxps://login[.]example[.]com/verify"
        )
        assert (
            defang_url("http://[2001:db8::1]:8080/a")
            == "hxxp://[2001[:]db8[:][:]1]:8080/a"
        )
        assert defang_domain("sub.example.org") == "sub[.]example[.]org"
        assert defang_ip("198.51.100.10") == "198[.]51[.]100[.]10"
        assert defang_ip("2001:db8::1") == "2001[:]db8[:][:]1"
        assert defang_email("ceo@example.com") == "ceo[@]example[.]com"
        assert refang_text("ceo[@]example[.]com") == "ceo@example.com"
