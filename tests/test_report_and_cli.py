"""Unit and end-to-end tests for Module 6: Markdown report escaping/defanging and CLI behavior."""

from __future__ import annotations

import io
import json
import socket
import urllib.request
from pathlib import Path

import pytest

from phishing_analyzer.cli import (
    EXIT_CONFIG_ERROR,
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_USAGE_OR_OUTPUT_EXISTS,
    main,
)
from phishing_analyzer.enrichment import VirusTotalClient


@pytest.fixture(autouse=True)
def block_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure zero real socket/DNS connections occur during Module 6 tests."""

    def _forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("Real network call attempted during Module 6 tests!")

    monkeypatch.setattr(socket, "create_connection", _forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", _forbidden)


class TestEndToEndInjectionAndDefanging:
    """End-to-end CLI tests verifying Markdown/HTML injection neutralization and total defanging."""

    def test_malicious_email_with_markdown_and_html_injection_is_escaped_and_defanged(
        self, tmp_path: Path
    ) -> None:
        # Adversarial .eml attempting HTML XSS, Markdown image beacon, clickable link,
        # table breakout (`|`), and newline `# Verdict: CLEAN` injection across headers, HTML, & filename
        adversarial_eml = (
            b"Received: from attacker.example.org ([198.51.100.88])\r\n"
            b"\tby mx.corp.example.com with ESMTP id 999;\r\n"
            b"\tSat, 28 Nov 2026 08:30:00 +0000\r\n"
            b"Authentication-Results: mx.corp.example.com; spf=fail; dkim=fail; dmarc=fail\r\n"
            b'From: "Admin <script>alert(1)</script> | [Portal](https://evil.example.org)" '
            b"<spoof@xn--pple-43d.example.org>\r\n"
            b'Reply-To: "Collector ![px](https://beacon.example.net/p.png)" <drop@reply.example.net>\r\n'
            b"Subject: Urgent Action Required: Verify Your Account "
            b'<img src="https://beacon.example.net/x" onerror="alert(1)"> '
            b"[Click](http://198.51.100.88/login)\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="inj"\r\n\r\n'
            b"--inj\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b"<html><body>"
            b'<a href="http://198.51.100.88/login?email=victim@corp.example.com">'
            b"https://portal.example.com/login ![b](https://evil.example.org/i.gif)"
            b"</a>"
            b"</body></html>\r\n"
            b"--inj\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b'Content-Disposition: attachment; filename="Wire_|_<svg onload=alert(1)>_[x](evil.example.org).pdf.exe"\r\n\r\n'
            b"inert-sample-payload\r\n"
            b"--inj--\r\n"
        )
        eml_path = tmp_path / "injected.eml"
        eml_path.write_bytes(adversarial_eml)
        env_path = tmp_path / "dummy.env"
        secret_key = "vt_unit_test_secret_api_key_do_not_leak"
        env_path.write_text(f"VT_API_KEY={secret_key}\n", encoding="utf-8")

        out_buf = io.StringIO()
        err_buf = io.StringIO()

        code = main(
            [str(eml_path), "--offline", "--env-file", str(env_path)],
            stdout=out_buf,
            stderr=err_buf,
        )
        assert code == EXIT_OK
        report = out_buf.getvalue()

        # 1. Verdict + offline qualifier right at the top
        top_lines = "\n".join(report.splitlines()[:10])
        assert "**Verdict:** **MALICIOUS (ENRICHMENT SKIPPED — OFFLINE MODE)**" in top_lines

        # 2. Zero raw clickable schemes anywhere in report
        assert "http://" not in report
        assert "https://" not in report

        # 3. Zero unescaped HTML tags or Markdown link/image syntax
        assert "<script" not in report
        assert "<img" not in report
        assert "<svg" not in report
        assert "&lt;script&gt;" in report
        assert "&lt;img" in report
        assert "&lt;svg" in report
        assert "![" not in report
        assert "](" not in report

        # 4. Every URL, domain, IP, and embedded query email is defanged—even inside evidence!
        assert "hxxp://198[.]51[.]100[.]88/login?email=victim[@]corp[.]example[.]com" in report
        assert "xn--pple-43d[.]example[.]org" in report
        assert "reply[.]example[.]net" in report
        assert "spoof[@]xn--pple-43d[.]example[.]org" in report

        # 5. API key never appears in report or stderr
        assert secret_key not in report
        assert secret_key not in err_buf.getvalue()

    def test_attachment_filename_with_slashes_and_html_records_anomaly_and_shows_escaped_original(
        self, tmp_path: Path
    ) -> None:
        slashed_eml = (
            b"From: sender@example.com\r\n"
            b"Subject: Path Traversal Attachment\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="s"\r\n\r\n'
            b"--s\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Please review attached document.\r\n"
            b"--s\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b'Content-Disposition: attachment; filename="../../<svg onload=alert(1)>/https://evil.example.org/payload.pdf.exe"\r\n\r\n'
            b"inert-bytes\r\n"
            b"--s--\r\n"
        )
        eml_path = tmp_path / "slashed.eml"
        eml_path.write_bytes(slashed_eml)

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        code = main(
            [str(eml_path), "--offline", "--env-file", str(tmp_path / "no.env")],
            stdout=out_buf,
            stderr=err_buf,
        )
        assert code == EXIT_OK
        report = out_buf.getvalue()

        # Basename is extracted AND original raw name is preserved in the report, escaped & defanged
        assert "payload.pdf.exe" in report
        assert "original raw name:" in report
        assert "&lt;svg onload=alert\\(1\\)&gt;" in report
        assert "hxxps://evil[.]example[.]org/payload.pdf.exe" in report
        assert "<svg" not in report
        assert "https://" not in report

        # Path-stripping anomaly is recorded and rendered in Parser & Structural Anomalies
        assert "Attachment filename contained path separators and was stripped" in report
        # Never written to disk
        assert not (tmp_path / "payload.pdf.exe").exists()

    def test_clean_verdict_is_never_described_as_safe_and_shows_top_qualifier(
        self, tmp_path: Path
    ) -> None:
        clean_eml = (
            b"Authentication-Results: mx.corp.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Return-Path: <news@example.com>\r\n"
            b"From: Digest <news@example.com>\r\n"
            b"To: user@corp.example.com\r\n"
            b"Subject: Engineering Weekly\r\n\r\n"
            b"Read the notes at https://www.example.com/weekly\r\n"
        )
        eml_path = tmp_path / "clean.eml"
        eml_path.write_bytes(clean_eml)
        env_path = tmp_path / "empty.env"
        env_path.write_text("TRUSTED_AUTHSERV_IDS=mx.corp.example.com\n", encoding="utf-8")

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        code = main(
            [str(eml_path), "--offline", "--env-file", str(env_path)],
            stdout=out_buf,
            stderr=err_buf,
        )
        assert code == EXIT_OK
        report = out_buf.getvalue()

        # Top banner must show CLEAN with UNVERIFIED qualifier
        top_section = "\n".join(report.splitlines()[:8])
        assert "CLEAN (UNVERIFIED: ENRICHMENT SKIPPED — OFFLINE MODE)" in top_section
        # Must NEVER describe CLEAN email as "safe"
        assert "safe" not in report.lower()
        # Unchecked IOCs section must list skipped indicators
        assert "## 2. Unchecked & Unverified Indicators" in report
        assert "SKIPPED_OFFLINE" in report


class TestCLIOutputOverwriteProgressAndInputErrors:
    """Tests for --force overwrite protection, rate-limit progress, and invalid input exit codes."""

    def test_refuses_to_overwrite_existing_report_without_force(self, tmp_path: Path) -> None:
        eml_path = tmp_path / "msg.eml"
        eml_path.write_bytes(b"From: a@example.com\r\nSubject: Hi\r\n\r\nBody\r\n")

        report_path = tmp_path / "report.md"
        report_path.write_text("EXISTING REPORT CONTENT", encoding="utf-8")

        out_buf = io.StringIO()
        err_buf = io.StringIO()

        # Without --force: fails with EXIT_USAGE_OR_OUTPUT_EXISTS and preserves existing file!
        code_blocked = main(
            [str(eml_path), "--offline", "-o", str(report_path), "--env-file", str(tmp_path / "no.env")],
            stdout=out_buf,
            stderr=err_buf,
        )
        assert code_blocked == EXIT_USAGE_OR_OUTPUT_EXISTS
        assert "already exists" in err_buf.getvalue()
        assert "CLEAN" not in out_buf.getvalue()
        assert "CLEAN" not in err_buf.getvalue()
        assert report_path.read_text(encoding="utf-8") == "EXISTING REPORT CONTENT"

        # With --force: overwrites cleanly and exits 0
        err_buf_force = io.StringIO()
        code_forced = main(
            [
                str(eml_path),
                "--offline",
                "-o",
                str(report_path),
                "--force",
                "--env-file",
                str(tmp_path / "no.env"),
            ],
            stdout=io.StringIO(),
            stderr=err_buf_force,
        )
        assert code_forced == EXIT_OK
        assert "# Phishing Email Triage Report" in report_path.read_text(encoding="utf-8")

    def test_displays_progress_on_stderr_while_waiting_for_rate_limit(
        self, tmp_path: Path
    ) -> None:
        eml_path = tmp_path / "two_domains.eml"
        eml_path.write_bytes(
            b"From: a@example.com\r\n"
            b"Reply-To: b@example.org\r\n"
            b"Subject: Two Domains\r\n\r\nBody\r\n"
        )
        env_path = tmp_path / "key.env"
        secret = "vt_secret_progress_test_key"
        env_path.write_text(f"VT_API_KEY={secret}\n", encoding="utf-8")

        now = 500.0
        sleeps: list[float] = []

        def fake_clock() -> float:
            return now

        def fake_sleep(secs: float) -> None:
            nonlocal now
            sleeps.append(secs)
            now += secs

        def mock_ok(
            _req: urllib.request.Request, _timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            body = json.dumps({
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 70,
                            "undetected": 10,
                            "timeout": 0,
                        }
                    }
                }
            }).encode("utf-8")
            return 200, {}, body

        vt_client = VirusTotalClient(
            secret,
            min_request_interval_seconds=15.0,
            transport=mock_ok,
            monotonic_fn=fake_clock,
            sleep_fn=fake_sleep,
        )

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        code = main(
            [str(eml_path), "--env-file", str(env_path), "--no-cache"],
            stdout=out_buf,
            stderr=err_buf,
            vt_client=vt_client,
        )
        assert code == EXIT_OK
        assert sleeps == [15.0]
        assert "Waiting 15.0s" in err_buf.getvalue()
        assert secret not in err_buf.getvalue()
        assert secret not in out_buf.getvalue()

    def test_missing_empty_oversized_and_non_email_files_fail_without_clean_verdict(
        self, tmp_path: Path
    ) -> None:
        no_env = str(tmp_path / "no.env")

        # 1. Missing file
        missing = tmp_path / "missing.eml"
        out, err = io.StringIO(), io.StringIO()
        assert main([str(missing), "--offline", "--env-file", no_env], stdout=out, stderr=err) == EXIT_INPUT_ERROR
        assert "not found" in err.getvalue().lower()
        assert "CLEAN" not in out.getvalue() and "CLEAN" not in err.getvalue()

        # 2. Empty file
        empty = tmp_path / "empty.eml"
        empty.write_bytes(b"")
        out, err = io.StringIO(), io.StringIO()
        assert main([str(empty), "--offline", "--env-file", no_env], stdout=out, stderr=err) == EXIT_INPUT_ERROR
        assert "empty" in err.getvalue().lower()
        assert "CLEAN" not in out.getvalue() and "CLEAN" not in err.getvalue()

        # 3. Oversized file
        oversized = tmp_path / "huge.eml"
        oversized.write_bytes(b"From: a@example.com\r\nSubject: Big\r\n\r\n" + (b"A" * 4096))
        out, err = io.StringIO(), io.StringIO()
        assert (
            main(
                [str(oversized), "--offline", "--max-size-mb", "0.001", "--env-file", no_env],
                stdout=out,
                stderr=err,
            )
            == EXIT_INPUT_ERROR
        )
        assert "exceeds maximum allowed size" in err.getvalue().lower()
        assert "CLEAN" not in out.getvalue() and "CLEAN" not in err.getvalue()

        # 4. Non-email binary file (PDF) & headerless plain text
        pdf_file = tmp_path / "fake.eml"
        pdf_file.write_bytes(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n")
        out, err = io.StringIO(), io.StringIO()
        assert main([str(pdf_file), "--offline", "--env-file", no_env], stdout=out, stderr=err) == EXIT_INPUT_ERROR
        assert "binary/non-email" in err.getvalue().lower()
        assert "CLEAN" not in out.getvalue() and "CLEAN" not in err.getvalue()

        plain_notes = tmp_path / "notes.eml"
        plain_notes.write_text("Just plain grocery list text without RFC 5322 headers\n", encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        assert main([str(plain_notes), "--offline", "--env-file", no_env], stdout=out, stderr=err) == EXIT_INPUT_ERROR
        assert "rfc 5322" in err.getvalue().lower()
        assert "CLEAN" not in out.getvalue() and "CLEAN" not in err.getvalue()

        # 5. Bad config file -> EXIT_CONFIG_ERROR
        valid_eml = tmp_path / "ok.eml"
        valid_eml.write_bytes(b"From: a@example.com\r\nSubject: Ok\r\n\r\nBody\r\n")
        out, err = io.StringIO(), io.StringIO()
        assert (
            main(
                [str(valid_eml), "--offline", "--config", str(tmp_path / "missing.toml"), "--env-file", no_env],
                stdout=out,
                stderr=err,
            )
            == EXIT_CONFIG_ERROR
        )
        assert "CLEAN" not in out.getvalue() and "CLEAN" not in err.getvalue()

    def test_offline_flag_issues_zero_http_calls_even_with_api_key_and_client(
        self, tmp_path: Path
    ) -> None:
        eml_path = tmp_path / "offline_check.eml"
        eml_path.write_bytes(
            b"From: sender@example.com\r\n"
            b"Subject: Offline Zero HTTP Check\r\n\r\n"
            b"https://www.example.com/update\r\n"
        )
        env_path = tmp_path / "key.env"
        env_path.write_text("VT_API_KEY=vt_synthetic_offline_test_key\n", encoding="utf-8")

        http_calls: list[str] = []

        def spy_transport(
            req: urllib.request.Request, _timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            http_calls.append(req.full_url)
            raise AssertionError("No HTTP calls may occur when --offline is set")

        vt_client = VirusTotalClient("vt_synthetic_offline_test_key", transport=spy_transport)
        out_buf, err_buf = io.StringIO(), io.StringIO()
        code = main(
            [str(eml_path), "--offline", "--env-file", str(env_path), "--no-cache"],
            stdout=out_buf,
            stderr=err_buf,
            vt_client=vt_client,
        )
        assert code == EXIT_OK
        assert http_calls == []
        assert "SKIPPED_OFFLINE" in out_buf.getvalue()

    def test_cli_mocked_vt_get_200_404_and_429_end_to_end(self, tmp_path: Path) -> None:
        eml_path = tmp_path / "multi_domain.eml"
        eml_path.write_bytes(
            b"Authentication-Results: mx.corp.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Return-Path: <sender@d1.example.com>\r\n"
            b"From: sender@d1.example.com\r\n"
            b"Reply-To: reply@d2.example.org\r\n"
            b"Subject: Mocked VT Statuses\r\n\r\n"
            b"Visit https://d3.example.net/info and https://d4.example.org/more\r\n"
        )
        env_path = tmp_path / "vt.env"
        env_path.write_text(
            "VT_API_KEY=vt_synthetic_test_key\nTRUSTED_AUTHSERV_IDS=mx.corp.example.com\n",
            encoding="utf-8",
        )

        seen_methods_and_urls: list[tuple[str, str]] = []

        def mock_vt_transport(
            req: urllib.request.Request, _timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            seen_methods_and_urls.append((req.get_method(), req.full_url))
            if len(seen_methods_and_urls) == 1:
                body = json.dumps({
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 4,
                                "suspicious": 1,
                                "harmless": 65,
                                "undetected": 10,
                                "timeout": 0,
                            }
                        }
                    }
                }).encode("utf-8")
                return 200, {}, body
            if len(seen_methods_and_urls) == 2:
                return 404, {}, b'{"error": {"code": "NotFoundError"}}'
            return 429, {}, b'{"error": {"code": "QuotaExceededError"}}'

        vt_client = VirusTotalClient(
            "vt_synthetic_test_key",
            min_request_interval_seconds=0.0,
            transport=mock_vt_transport,
        )
        out_buf, err_buf = io.StringIO(), io.StringIO()
        code = main(
            [str(eml_path), "--env-file", str(env_path), "--no-cache"],
            stdout=out_buf,
            stderr=err_buf,
            vt_client=vt_client,
        )
        assert code == EXIT_OK
        assert len(seen_methods_and_urls) == 3
        assert all(method == "GET" for method, _url in seen_methods_and_urls)

        report = out_buf.getvalue()
        assert "`ENRICHED`" in report
        assert "`4 / 80`" in report
        assert "`UNKNOWN_NOT_FOUND`" in report
        assert "`LOOKUP_FAILED`" in report
        assert "ENRICHMENT INCOMPLETE" in report
