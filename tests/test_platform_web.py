"""Integration and security tests for `platform_local.py` and `platform.html`."""

from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
import http.client
import io
import json
from pathlib import Path
import socket
import sys
import threading
import urllib.parse

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from phishing_analyzer.cli import EXIT_OK, main as cli_main
from phishing_analyzer.config import load_env_settings, load_scoring_config
from phishing_analyzer.enrichment import enrich_iocs
from phishing_analyzer.extractor import extract_iocs
from phishing_analyzer.models import ParsedEmail, ParsedHeaders
from phishing_analyzer.parser import parse_eml_bytes
from phishing_analyzer.pdf_parser import parse_pdf_bytes
from phishing_analyzer.scoring import score_email
import platform_local


@pytest.fixture
def local_web_server(tmp_path: Path) -> Iterator[tuple[str, int]]:
    """Run platform_local ThreadingHTTPServer on an ephemeral 127.0.0.1 port with disposable DB."""
    server = platform_local.create_server("127.0.0.1", 0, db_path=tmp_path / "platform_test.sqlite3")
    host, port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield host, port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3.0)


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        req_headers = {"Host": f"127.0.0.1:{port}"}
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        data = resp.read()
        return resp.status, resp_headers, data
    finally:
        conn.close()


class TestPlatformUIAndSampleAllowlist:
    """Tests for initial page controls, DOM-safe rendering, sample allowlist, and CLI parity."""

    def test_index_page_has_disabled_upload_button_multi_file_samples_and_no_innerhtml(
        self, local_web_server: tuple[str, int]
    ) -> None:
        host, port = local_web_server
        status, hdrs, body = _http_request(host, port, "GET", "/")
        assert status == 200
        assert "text/html" in hdrs["content-type"]
        html = body.decode("utf-8")

        # Upload button disabled until files are chosen; multi-file input accepts .eml and .pdf
        assert 'id="analyze" type="button" disabled' in html
        assert 'id="file" type="file" multiple accept=".eml,.pdf,message/rfc822,application/pdf"' in html
        assert "Upload .eml or .pdf files" in html
        assert "رفع ملفات بريد أو مستندات" in html

        # Discoverable synthetic samples hydrated from allowlist
        assert "clean_newsletter.eml" in html
        assert "suspicious_vendor_invoice.eml" in html
        assert "malicious_credential_phish.eml" in html

        # Accurate EN/AR PDF print button labels & A4 print rules
        assert "Print / Save as PDF" in html
        assert "طباعة التقرير / حفظ كملف PDF" in html
        assert "@page{size:A4 portrait;" in html
        assert "@media print" in html

        # Zero unsafe HTML insertion sinks anywhere in client code
        for forbidden_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            assert forbidden_sink not in html

    @pytest.mark.parametrize(
        ("sample_id", "filename", "expected_verdict", "expected_score"),
        [
            ("clean", "clean_newsletter.eml", "CLEAN", 10),
            ("suspicious", "suspicious_vendor_invoice.eml", "SUSPICIOUS", 40),
            ("malicious", "malicious_credential_phish.eml", "MALICIOUS", 100),
        ],
    )
    def test_sample_allowlist_matches_direct_upload_and_offline_cli(
        self,
        local_web_server: tuple[str, int],
        repo_root: Path,
        sample_id: str,
        filename: str,
        expected_verdict: str,
        expected_score: int,
    ) -> None:
        host, port = local_web_server
        sample_path = repo_root / "samples" / filename
        raw_bytes = sample_path.read_bytes()

        # 1. Analyze via sample allowlist endpoint
        s_code, _h1, s_body = _http_request(
            host,
            port,
            "POST",
            f"/analyze?sample={sample_id}&lang=en",
            headers={"Accept": "application/json"},
        )
        assert s_code == 200
        sample_json = json.loads(s_body.decode("utf-8"))

        # 2. Analyze via direct .eml upload endpoint
        u_code, _h2, u_body = _http_request(
            host,
            port,
            "POST",
            "/analyze?lang=en",
            body=raw_bytes,
            headers={
                "Content-Type": "message/rfc822",
                "Accept": "application/json",
                "X-Filename": urllib.parse.quote(filename),
            },
        )
        assert u_code == 200
        upload_json = json.loads(u_body.decode("utf-8"))

        # 3. Run offline CLI on the exact same sample and compare verdict & score
        cli_out, cli_err = io.StringIO(), io.StringIO()
        exit_code = cli_main([str(sample_path), "--offline"], stdout=cli_out, stderr=cli_err)
        assert exit_code == EXIT_OK
        cli_md = cli_out.getvalue()

        assert "html" not in sample_json
        assert "html" not in upload_json
        assert sample_json["verdict"] == upload_json["verdict"] == expected_verdict
        assert sample_json["score"] == upload_json["score"] == expected_score
        assert sample_json["raw_score"] == upload_json["raw_score"]
        assert sample_json["triggered_rules"] == upload_json["triggered_rules"]
        assert sample_json["headers"] == upload_json["headers"]
        assert sample_json["authentication"] == upload_json["authentication"]
        assert sample_json["iocs"] == upload_json["iocs"]
        assert sample_json["skipped_checks"] == upload_json["skipped_checks"]
        assert f"**Risk Score:** **{expected_score} / 100**" in cli_md
        assert f"**Verdict:** **{sample_json['verdict_label']}**" in cli_md

        # Structured evidence carries UTC timezone and universal IOC defanging
        assert sample_json["filename"] == filename
        assert "UTC (+00:00)" in sample_json["analyzed_at"]
        serialized = json.dumps(sample_json, ensure_ascii=False)
        assert "http://" not in serialized
        assert "https://" not in serialized

    def test_invoice_regression_breakdown_and_structured_evidence(
        self, local_web_server: tuple[str, int]
    ) -> None:
        host, port = local_web_server
        code, _hdrs, body = _http_request(
            host,
            port,
            "POST",
            "/analyze?sample=suspicious&lang=ar",
            headers={"Accept": "application/json"},
        )
        assert code == 200
        payload = json.loads(body.decode("utf-8"))

        assert payload["verdict"] == "SUSPICIOUS"
        assert payload["score"] == 40
        assert payload["raw_score"] == 40
        assert payload["is_capped"] is False
        rules = [(r["rule_id"], r["points"]) for r in payload["triggered_rules"]]
        assert rules == [
            ("spf_softfail", 10),
            ("reply_to_domain_mismatch", 20),
            ("urgency_keywords", 10),
        ]
        assert sum(r["points"] for r in payload["triggered_rules"]) == 40
        assert all(r["name_en"] and r["name_ar"] and r["evidence"] for r in payload["triggered_rules"])

        # RFC 5322 headers & unverified authentication claims explicitly represented
        assert payload["source_format"] == "eml"
        assert payload["headers"]["header_source"] == "rfc5322_headers"
        assert payload["authentication"]["present_in_format"] is True
        assert payload["authentication"]["is_verified"] is False
        assert payload["authentication"]["trust_status"] == "unverified"
        assert payload["authentication"]["spf"] == "softfail"

        # Skipped offline checks & defanged indicators
        statuses = {rec["status"] for rec in payload["skipped_checks"]["records"]}
        assert "SKIPPED_OFFLINE" in statuses
        assert "SKIPPED_NON_ROUTABLE" in statuses
        urls = [u["url_defanged"] for u in payload["iocs"]["urls"]]
        assert "hxxps://billing-portal[.]example[.]net/invoices/2026-11" in urls
        hashes = [a["sha256"] for a in payload["iocs"]["attachments"]]
        assert "c6919de8785611fcac85270ec7819b52227695c16c768f99e91d57f09d5e05e9" in hashes
        ips = [ip["ip_defanged"] for ip in payload["iocs"]["ips"]]
        assert "203[.]0[.]113[.]44" in ips

    def test_rejects_unallowlisted_or_traversal_sample_ids_and_cross_origin(
        self, local_web_server: tuple[str, int]
    ) -> None:
        host, port = local_web_server
        for bad_sample in ("unknown", "../.env", "..%2F.env", "samples/clean_newsletter.eml"):
            code, _h, raw = _http_request(
                host,
                port,
                "POST",
                f"/analyze?sample={urllib.parse.quote(bad_sample)}",
                headers={"Accept": "application/json"},
            )
            assert code == 400
            err = json.loads(raw.decode("utf-8"))
            assert err["ok"] is False
            assert err["error_code"] == "invalid_sample"

        # Reject untrusted Host and cross-origin POST
        bad_host_code, _, _ = _http_request(
            host, port, "GET", "/", headers={"Host": "evil.example.org"}
        )
        assert bad_host_code == 403

        csrf_code, _, _ = _http_request(
            host,
            port,
            "POST",
            "/analyze?sample=clean",
            headers={"Origin": "https://evil.example.org"},
        )
        assert csrf_code == 403


class TestUploadValidationBatchAndHostileInputs:
    """Tests for 25 MiB pre-read enforcement, mixed batches, PDF vs EML headers, and hostile inputs."""

    def test_empty_oversized_wrong_extension_and_non_email_return_clear_bilingual_errors(
        self, local_web_server: tuple[str, int]
    ) -> None:
        host, port = local_web_server

        # 1. Empty 0-byte upload -> 400 empty_file
        c_empty, _, b_empty = _http_request(
            host,
            port,
            "POST",
            "/analyze",
            body=b"",
            headers={"Content-Type": "message/rfc822", "Accept": "application/json"},
        )
        assert c_empty == 400
        j_empty = json.loads(b_empty.decode("utf-8"))
        assert j_empty["error_code"] == "empty_file"
        assert "empty" in j_empty["message"]["en"].lower()
        assert "فارغ" in j_empty["message"]["ar"]

        # 2. Whitespace-only upload -> 400 empty_file
        c_ws, _, b_ws = _http_request(
            host,
            port,
            "POST",
            "/analyze",
            body=b"   \r\n\t  ",
            headers={"Content-Type": "message/rfc822", "Accept": "application/json"},
        )
        assert c_ws == 400
        assert json.loads(b_ws.decode("utf-8"))["error_code"] == "empty_file"

        # 3. Unsupported extension (.docx) -> 400 invalid_extension
        c_ext, _, b_ext = _http_request(
            host,
            port,
            "POST",
            "/analyze",
            body=b"PK\x03\x04dummy",
            headers={
                "Content-Type": "application/octet-stream",
                "Accept": "application/json",
                "X-Filename": "invoice.docx",
            },
        )
        assert c_ext == 400
        assert json.loads(b_ext.decode("utf-8"))["error_code"] == "invalid_extension"

        # 4. Corrupt / non-PDF file named .pdf -> 400 invalid_pdf
        c_bad_pdf, _, b_bad_pdf = _http_request(
            host,
            port,
            "POST",
            "/analyze",
            body=b"This is plain text, not a %PDF document",
            headers={
                "Content-Type": "application/pdf",
                "Accept": "application/json",
                "X-Filename": "corrupt.pdf",
            },
        )
        assert c_bad_pdf == 400
        assert json.loads(b_bad_pdf.decode("utf-8"))["error_code"] == "invalid_pdf"

        # 5. Binary PDF disguised as .eml -> 400 invalid_eml
        c_pdf, _, b_pdf = _http_request(
            host,
            port,
            "POST",
            "/analyze",
            body=b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n",
            headers={
                "Content-Type": "message/rfc822",
                "Accept": "application/json",
                "X-Filename": "fake.eml",
            },
        )
        assert c_pdf == 400
        assert json.loads(b_pdf.decode("utf-8"))["error_code"] == "invalid_eml"

        # 6. Valid benign & phishing .pdf uploads succeed offline and distinguish PDF headers
        benign_pdf = (
            b"%PDF-1.4\n"
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
            b"3 0 obj\n<< /Length 64 >>\nstream\n"
            b"BT (Q4 Release Notes https://www.example.com/docs) Tj ET\n"
            b"endstream\nendobj\n%%EOF\n"
        )
        c_ok_pdf, _, b_ok_pdf = _http_request(
            host,
            port,
            "POST",
            "/analyze?lang=en",
            body=benign_pdf,
            headers={
                "Content-Type": "application/pdf",
                "Accept": "application/json",
                "X-Filename": "Release_Notes.pdf",
            },
        )
        assert c_ok_pdf == 200
        ok_pdf_json = json.loads(b_ok_pdf.decode("utf-8"))
        assert ok_pdf_json["verdict"] == "CLEAN"
        assert ok_pdf_json["score"] == 10
        assert ok_pdf_json["filename"] == "Release_Notes.pdf"
        assert ok_pdf_json["source_format"] == "pdf"
        assert ok_pdf_json["headers"]["header_source"] == "printed_pdf_text"
        assert ok_pdf_json["authentication"]["trust_status"] == "not_applicable_pdf"
        assert any(
            u["url_defanged"] == "hxxps://www[.]example[.]com/docs"
            for u in ok_pdf_json["iocs"]["urls"]
        )
        assert len(ok_pdf_json["iocs"]["attachments"][0]["sha256"]) == 64

        phish_pdf = (
            b"%PDF-1.7\n"
            b"1 0 obj\n<< /S /URI /URI (http://198.51.100.77/login) /JavaScript <<>> >>\nendobj\n"
            b"2 0 obj\n<< /Length 168 >>\nstream\n"
            b"BT\n"
            b"(From: Accounts Payable <billing@example.com>) Tj\n"
            b"(Reply-To: collector@drop.example.net) Tj\n"
            b"(Subject: Urgent Action Required: Overdue Invoice) Tj\n"
            b"ET\n"
            b"endstream\nendobj\n%%EOF\n"
        )
        c_mal_pdf, _, b_mal_pdf = _http_request(
            host,
            port,
            "POST",
            "/analyze?lang=ar",
            body=phish_pdf,
            headers={
                "Content-Type": "application/pdf",
                "Accept": "application/json",
                "X-Filename": "Urgent_Invoice.pdf",
            },
        )
        assert c_mal_pdf == 200
        mal_pdf_json = json.loads(b_mal_pdf.decode("utf-8"))
        assert mal_pdf_json["verdict"] == "MALICIOUS"
        assert mal_pdf_json["score"] >= 60
        assert mal_pdf_json["headers"]["header_source"] == "printed_pdf_text"
        assert mal_pdf_json["headers"]["from_addr"]["address_defanged"] == "billing[@]example[.]com"
        assert mal_pdf_json["headers"]["reply_to"]["address_defanged"] == "collector[@]drop[.]example[.]net"
        assert any(
            u["url_defanged"] == "hxxp://198[.]51[.]100[.]77/login"
            for u in mal_pdf_json["iocs"]["urls"]
        )
        assert "/JavaScript" in json.dumps(mal_pdf_json)

        # 7. Oversized payload check -> 413 oversized_file
        with pytest.raises(platform_local.WebInputError) as exc_info:
            platform_local.analyze_email_bytes(b"A" * (platform_local.LIMIT + 1), source_name="big.eml")
        assert exc_info.value.http_status == 413
        assert exc_info.value.error_code == "oversized_file"

    def test_server_enforces_25_mib_before_reading_request_body(
        self, tmp_path: Path
    ) -> None:
        read_calls: list[int] = []

        class SpyHandler(platform_local.Handler):
            def do_POST(self) -> None:
                orig_read = self.rfile.read

                def tracked_read(amt: int = -1) -> bytes:
                    read_calls.append(amt)
                    return orig_read(amt)

                self.rfile.read = tracked_read  # type: ignore[method-assign]
                super().do_POST()

        server = platform_local.LocalHTTPServer(
            ("127.0.0.1", 0), SpyHandler, db_path=tmp_path / "spy.sqlite3"
        )
        host, port = server.server_address[0], server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Declare Content-Length = LIMIT + 1 without sending a body; server must reject before rfile.read()
            conn = http.client.HTTPConnection(host, port, timeout=5.0)
            try:
                conn.putrequest("POST", "/analyze")
                conn.putheader("Host", f"127.0.0.1:{port}")
                conn.putheader("Content-Type", "message/rfc822")
                conn.putheader("Accept", "application/json")
                conn.putheader("X-Filename", "huge.eml")
                conn.putheader("Content-Length", str(platform_local.LIMIT + 1))
                conn.endheaders()
                resp = conn.getresponse()
                payload = json.loads(resp.read().decode("utf-8"))
                assert resp.status == 413
                assert payload["ok"] is False
                assert payload["error_code"] == "oversized_file"
                assert read_calls == []
            finally:
                conn.close()

            # Chunked Transfer-Encoding is also rejected before reading any body bytes
            conn2 = http.client.HTTPConnection(host, port, timeout=5.0)
            try:
                conn2.putrequest("POST", "/analyze")
                conn2.putheader("Host", f"127.0.0.1:{port}")
                conn2.putheader("Content-Type", "message/rfc822")
                conn2.putheader("Accept", "application/json")
                conn2.putheader("Transfer-Encoding", "chunked")
                conn2.endheaders()
                resp2 = conn2.getresponse()
                payload2 = json.loads(resp2.read().decode("utf-8"))
                assert resp2.status == 400
                assert payload2["ok"] is False
                assert read_calls == []
            finally:
                conn2.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)

    def test_mixed_batch_concurrent_uploads_do_not_cancel_valid_files(
        self, local_web_server: tuple[str, int], repo_root: Path
    ) -> None:
        host, port = local_web_server
        batch_inputs: list[tuple[str, str, bytes]] = [
            ("clean_newsletter.eml", "message/rfc822", (repo_root / "samples/clean_newsletter.eml").read_bytes()),
            ("corrupt.pdf", "application/pdf", b"not a valid pdf"),
            ("suspicious_vendor_invoice.eml", "message/rfc822", (repo_root / "samples/suspicious_vendor_invoice.eml").read_bytes()),
            ("empty.eml", "message/rfc822", b""),
            ("archive.zip", "application/octet-stream", b"PK\x03\x04dummy"),
            ("malicious_credential_phish.eml", "message/rfc822", (repo_root / "samples/malicious_credential_phish.eml").read_bytes()),
        ]

        def submit(entry: tuple[str, str, bytes]) -> tuple[str, int, dict[str, object]]:
            fname, ctype, raw = entry
            code, _, body = _http_request(
                host,
                port,
                "POST",
                "/analyze?lang=en",
                body=raw,
                headers={
                    "Content-Type": ctype,
                    "Accept": "application/json",
                    "X-Filename": urllib.parse.quote(fname),
                },
            )
            return fname, code, json.loads(body.decode("utf-8"))

        with ThreadPoolExecutor(max_workers=3) as pool:
            outcomes = {fname: (code, data) for fname, code, data in pool.map(submit, batch_inputs)}

        assert outcomes["clean_newsletter.eml"][0] == 200
        assert outcomes["clean_newsletter.eml"][1]["score"] == 10
        assert outcomes["suspicious_vendor_invoice.eml"][0] == 200
        assert outcomes["suspicious_vendor_invoice.eml"][1]["score"] == 40
        assert outcomes["malicious_credential_phish.eml"][0] == 200
        assert outcomes["malicious_credential_phish.eml"][1]["score"] == 100

        assert outcomes["corrupt.pdf"] == (400, outcomes["corrupt.pdf"][1])
        assert outcomes["corrupt.pdf"][1]["error_code"] == "invalid_pdf"
        assert outcomes["empty.eml"][1]["error_code"] == "empty_file"
        assert outcomes["archive.zip"][1]["error_code"] == "invalid_extension"

    def test_eml_and_pdf_with_overlapping_visible_text_derive_format_from_parser_result(
        self, tmp_path: Path
    ) -> None:
        # Identical visible text across EML and PDF, including PDF-like prose inside EML and
        # RFC-like printed headers (even Authentication-Results: spf=pass) inside the PDF page
        raw_eml = (
            b"Authentication-Results: mx.example.com; spf=softfail; dkim=none; dmarc=none\r\n"
            b"From: Vendor Support <support@example.com>\r\n"
            b"Reply-To: Accounts <remit@billing-portal.example.net>\r\n"
            b"Subject: Overdue Invoice: Immediate Action Required\r\n\r\n"
            b"PDF Document copy: review statement at https://billing-portal.example.net/statement/2026\r\n"
        )
        raw_pdf = (
            b"%PDF-1.4\n"
            b"1 0 obj\n<< /S /URI /URI (https://billing-portal.example.net/statement/2026) >>\nendobj\n"
            b"2 0 obj\n<< /Length 310 >>\nstream\n"
            b"BT\n"
            b"(Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass) Tj\n"
            b"(From: Vendor Support <support@example.com>) Tj\n"
            b"(Reply-To: Accounts <remit@billing-portal.example.net>) Tj\n"
            b"(Subject: Overdue Invoice: Immediate Action Required) Tj\n"
            b"(PDF Document copy: review statement at https://billing-portal.example.net/statement/2026) Tj\n"
            b"ET\n"
            b"endstream\nendobj\n%%EOF\n"
        )
        eml_parsed = parse_eml_bytes(raw_eml)
        pdf_parsed = parse_pdf_bytes(raw_pdf, source_name="statement.pdf")
        assert eml_parsed.source_format == "eml"
        assert pdf_parsed.source_format == "pdf"

        cfg = load_scoring_config(platform_local.ROOT / "config/scoring_rules.toml")
        empty_env = load_env_settings(tmp_path / "no.env")

        # Even if source_name extensions are swapped/ambiguous, build_structured_evidence derives
        # source_format and header_source strictly from the parser result, never from filename
        eml_iocs = extract_iocs(eml_parsed)
        eml_enr = enrich_iocs(eml_iocs, empty_env, offline=True)
        eml_ev = platform_local.build_structured_evidence(
            eml_parsed,
            eml_iocs,
            eml_enr,
            score_email(eml_parsed, eml_iocs, eml_enr, cfg),
            source_name="ambiguous_name.pdf",
            analyzed_at_str="2026-11-29 21:00:00 UTC (+00:00)",
        )
        assert eml_ev["source_format"] == "eml"
        assert eml_ev["headers"]["header_source"] == "rfc5322_headers"
        assert eml_ev["headers"]["is_pdf_document"] is False
        assert eml_ev["authentication"]["present_in_format"] is True
        assert eml_ev["authentication"]["trust_status"] == "unverified"
        assert eml_ev["authentication"]["spf"] == "softfail"

        pdf_iocs = extract_iocs(pdf_parsed)
        pdf_enr = enrich_iocs(pdf_iocs, empty_env, offline=True)
        pdf_ev = platform_local.build_structured_evidence(
            pdf_parsed,
            pdf_iocs,
            pdf_enr,
            score_email(pdf_parsed, pdf_iocs, pdf_enr, cfg),
            source_name="ambiguous_name.eml",
            analyzed_at_str="2026-11-29 21:00:00 UTC (+00:00)",
        )
        assert pdf_ev["source_format"] == "pdf"
        assert pdf_ev["headers"]["header_source"] == "printed_pdf_text"
        assert pdf_ev["headers"]["is_pdf_document"] is True
        assert pdf_ev["authentication"]["present_in_format"] is False
        assert pdf_ev["authentication"]["trust_status"] == "not_applicable_pdf"
        # Printed Authentication-Results text inside PDF page must never become spf=pass
        assert pdf_ev["authentication"]["spf"] == "unknown"

    def test_missing_or_unsupported_format_metadata_yields_explicit_unknown_state(
        self, tmp_path: Path, repo_root: Path
    ) -> None:
        cfg = load_scoring_config(platform_local.ROOT / "config/scoring_rules.toml")
        empty_env = load_env_settings(tmp_path / "no.env")
        empty_headers = ParsedHeaders(
            from_addr=None,
            reply_to=None,
            return_path=None,
            subject="Synthetic test",
        )

        for bad_parsed in (
            ParsedEmail(headers=empty_headers, plain_body="Hello", html_body="", source_format=None, is_pdf_document=False),
            ParsedEmail(headers=empty_headers, plain_body="Hello", html_body="", source_format="mbox", is_pdf_document=False),
            ParsedEmail(headers=empty_headers, plain_body="Hello", html_body="", source_format="eml", is_pdf_document=True),
        ):
            iocs = extract_iocs(bad_parsed)
            enr = enrich_iocs(iocs, empty_env, offline=True)
            ev = platform_local.build_structured_evidence(
                bad_parsed,
                iocs,
                enr,
                score_email(bad_parsed, iocs, enr, cfg),
                source_name="mystery_input.eml",
                analyzed_at_str="2026-11-29 21:00:00 UTC (+00:00)",
            )
            assert ev["source_format"] == "unknown"
            assert ev["headers"]["header_source"] == "unknown"
            assert ev["authentication"]["present_in_format"] is False
            assert ev["authentication"]["trust_status"] == "unknown_format"

        html_ui = (repo_root / "platform.html").read_text(encoding="utf-8")
        assert "resolveUiFormat" in html_ui
        assert "resolveHeaderProvenance" in html_ui
        assert "Unknown / Unsupported Format" in html_ui
        assert "تنسيق غير معروف / غير مدعوم" in html_ui
        assert "Unknown Header Provenance" in html_ui
        assert "مصدر ترويسات غير معروف" in html_ui

    def test_preserves_score_caps_overrides_verified_auth_and_hostile_literal_text(
        self, tmp_path: Path
    ) -> None:
        # 1. Verify malicious sample preserves 100/100 cap with raw total 275
        mal_bytes = (platform_local.SAMPLES_DIR / "malicious_credential_phish.eml").read_bytes()
        mal_res = platform_local.analyze_email_bytes(
            mal_bytes, source_name="malicious_credential_phish.eml"
        )
        assert mal_res["score"] == 100
        assert mal_res["raw_score"] == 275
        assert mal_res["is_capped"] is True

        # 2. Verify rule override + verified trusted MTA + literal hostile strings with defanged IOCs
        toml_path = tmp_path / "override_web.toml"
        toml_path.write_text(
            "[thresholds]\n"
            "suspicious = 25\n"
            "malicious = 60\n"
            "max_score = 100\n\n"
            "[authentication]\n"
            'trusted_authserv_ids = ["mx.corp.example.com"]\n\n'
            "[rules.spf_softfail]\n"
            "points = 10\n"
            'category = "authentication"\n'
            'description = "SPF softfail override test"\n'
            'force_verdict = "MALICIOUS"\n',
            encoding="utf-8",
        )
        cfg = load_scoring_config(toml_path)
        empty_env = load_env_settings(tmp_path / "no.env")
        inj_eml = (
            b"Authentication-Results: mx.corp.example.com; spf=softfail; dkim=pass; dmarc=pass\r\n"
            b'From: "<script>alert(1)</script>" <sender@example.com>\r\n'
            b'Subject: Test <img src=x onerror=alert(1)> [Click](https://portal.example.org/login)\r\n'
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b'<svg onload=alert(1)><a href="https://evil.example.net/login"><b>https://example.com</b></a>\r\n'
        )
        evidence = platform_local.analyze_email_bytes(
            inj_eml,
            source_name='xss_<svg onload=alert(1)>.eml',
            config=cfg,
            env=empty_env,
        )

        assert evidence["verdict"] == "MALICIOUS"
        assert evidence["score"] == 10
        assert evidence["is_overridden"] is True
        assert len(evidence["override_reasons"]) == 1
        assert evidence["authentication"]["is_verified"] is True
        assert evidence["authentication"]["trust_status"] == "verified"
        assert evidence["authentication"]["trusted_authserv_id_defanged"] == "mx[.]corp[.]example[.]com"

        # Hostile strings remain literal inert text values (for textContent) while all URLs/domains are defanged
        assert evidence["filename"] == "xss_<svg onload=alert(1)>.eml"
        assert evidence["headers"]["from_addr"]["display_name"] == "<script>alert(1)</script>"
        assert "<img src=x onerror=alert(1)>" in evidence["headers"]["subject"]
        assert "hxxps://portal[.]example[.]org/login" in evidence["headers"]["subject"]
        serialized = json.dumps(evidence, ensure_ascii=False)
        assert "http://" not in serialized
        assert "https://" not in serialized

    def test_zero_external_network_requests_during_web_analysis(
        self, local_web_server: tuple[str, int], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        host, port = local_web_server
        real_create_connection = socket.create_connection
        real_getaddrinfo = socket.getaddrinfo

        def loopback_only_connection(address: tuple[str, int], *args: object, **kwargs: object) -> socket.socket:
            target_host = address[0]
            if target_host not in ("127.0.0.1", "localhost"):
                raise AssertionError(f"External network connection attempted to {address}!")
            return real_create_connection(address, *args, **kwargs)

        def forbid_dns(target_host: object, *args: object, **kwargs: object) -> object:
            if str(target_host) not in ("127.0.0.1", "localhost"):
                raise AssertionError(f"External DNS lookup attempted for {target_host}!")
            return real_getaddrinfo(target_host, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(socket, "create_connection", loopback_only_connection)
        monkeypatch.setattr(socket, "getaddrinfo", forbid_dns)

        status_idx, _, _ = _http_request(host, port, "GET", "/")
        assert status_idx == 200
        for sample_id in ("clean", "suspicious", "malicious"):
            code, _, _ = _http_request(
                host,
                port,
                "POST",
                f"/analyze?sample={sample_id}&lang=en",
                headers={"Accept": "application/json"},
            )
            assert code == 200


def test_phase_two_views_multi_file_drop_area_batch_panel_and_local_icons(repo_root: Path) -> None:
    class Layout(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.ids: dict[str, tuple[dict[str, str | None], list[str | None]]] = {}
            self.icons: list[dict[str, str | None]] = []
            self.sections: list[str | None] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            attr_map = dict(attrs)
            if tag == "section":
                self.sections.append(attr_map.get("id"))
            if "id" in attr_map and attr_map["id"] is not None:
                self.ids[attr_map["id"]] = (attr_map, self.sections[-1:] or [])
            if tag == "svg":
                self.icons.append(attr_map)

        def handle_endtag(self, tag: str) -> None:
            if tag == "section":
                self.sections.pop()

    layout = Layout()
    layout.feed((repo_root / "platform.html").read_text(encoding="utf-8"))
    assert layout.ids["analysis-link"][0]["aria-current"] == "page"
    assert "aria-current" not in layout.ids["result-link"][0]
    assert "hidden" in layout.ids["result-view"][0]
    assert layout.ids["drop-zone"][1] == layout.ids["file"][1] == ["analysis-view"]
    assert "multiple" in layout.ids["file"][0]
    assert layout.ids["batch-panel"][1] == ["analysis-view"]
    assert "hidden" in layout.ids["batch-panel"][0]
    assert layout.ids["session-switcher"][1] == ["result-view"]
    assert "hidden" in layout.ids["session-switcher"][0]
    assert layout.ids["empty-result"][1] == layout.ids["download"][1] == ["result-view"]
    assert len(layout.icons) >= 10
    assert all(icon.get("aria-hidden") == "true" for icon in layout.icons)


@pytest.mark.parametrize(
    ("sample_id", "score", "verdict"),
    [
        ("clean", 10, "CLEAN"),
        ("suspicious", 40, "SUSPICIOUS"),
        ("malicious", 100, "MALICIOUS"),
    ],
)
def test_verdict_presentation_keeps_sample_scores(
    sample_id: str, score: int, verdict: str, repo_root: Path
) -> None:
    name, raw = platform_local.resolve_allowlisted_sample(sample_id)
    report = platform_local.analyze_email_bytes(raw, source_name=name)
    assert (report["score"], report["verdict"]) == (score, verdict)
    assert "html" not in report
    assert report["completeness"] == "SKIPPED_OFFLINE"
    assert ("UNVERIFIED" in str(report["verdict_label"])) == (verdict == "CLEAN")

    html_ui = (repo_root / "platform.html").read_text(encoding="utf-8")
    assert "Offline reputation checks were skipped." in html_ui
    assert "لم تُفحص سمعة المؤشرات في وضع عدم الاتصال." in html_ui
