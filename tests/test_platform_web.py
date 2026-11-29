"""Integration and security tests for `platform_local.py` and `platform.html`."""

from __future__ import annotations

from collections.abc import Iterator
import http.client
import io
import json
from pathlib import Path
import re
import sys
import threading
import urllib.parse

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from phishing_analyzer.cli import EXIT_OK, main as cli_main
from phishing_analyzer.config import load_scoring_config
from phishing_analyzer.enrichment import enrich_iocs
from phishing_analyzer.extractor import extract_iocs
from phishing_analyzer.models import EnrichmentCompleteness, EnrichmentSummary
from phishing_analyzer.parser import parse_eml_bytes
from phishing_analyzer.scoring import score_email
import platform_local


@pytest.fixture
def local_web_server() -> Iterator[tuple[str, int]]:
    """Run platform_local ThreadingHTTPServer on an ephemeral 127.0.0.1 port."""
    server = platform_local.create_server("127.0.0.1", 0)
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
    """Tests for initial page controls, fixed sample allowlist, and CLI parity."""

    def test_index_page_has_disabled_upload_button_samples_and_a4_print_css(
        self, local_web_server: tuple[str, int]
    ) -> None:
        host, port = local_web_server
        status, hdrs, body = _http_request(host, port, "GET", "/")
        assert status == 200
        assert "text/html" in hdrs["content-type"]
        html = body.decode("utf-8")

        # Upload button disabled until a file is chosen, and file input accepts both .eml and .pdf
        assert 'id="analyze" type="button" disabled' in html
        assert 'accept=".eml,.pdf,message/rfc822,application/pdf"' in html
        assert "Upload an .eml or .pdf file" in html
        # Discoverable synthetic samples hydrated from allowlist
        assert "clean_newsletter.eml" in html
        assert "suspicious_vendor_invoice.eml" in html
        assert "malicious_credential_phish.eml" in html
        # Accurate EN/AR PDF print button labels & A4 print rules
        assert "Print / Save as PDF" in html
        assert "طباعة التقرير / حفظ كملف PDF" in html
        assert "@page{size:A4 portrait;" in html
        assert "@media print" in html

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

        assert sample_json["verdict"] == upload_json["verdict"] == expected_verdict
        assert sample_json["score"] == upload_json["score"] == expected_score
        assert sample_json["raw_score"] == upload_json["raw_score"]
        assert sample_json["triggered_rules"] == upload_json["triggered_rules"]
        assert f"**Risk Score:** **{expected_score} / 100**" in cli_md
        assert f"**Verdict:** **{sample_json['verdict_label']}**" in cli_md

        # Both English and Arabic HTML are returned together so language switching preserves state
        for lang_key in ("en", "ar"):
            rendered = sample_json["html"][lang_key]
            assert filename in rendered
            assert f"{expected_score} / 100" in rendered
            assert "UTC (+00:00)" in rendered
            assert "http://" not in rendered
            assert "https://" not in rendered
            assert "<a " not in rendered.lower()

    def test_invoice_regression_breakdown_and_arabic_rtl_ltr_tokens(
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
        rules = [(r["rule_id"], r["points"]) for r in payload["triggered_rules"]]
        assert rules == [
            ("spf_softfail", 10),
            ("reply_to_domain_mismatch", 20),
            ("urgency_keywords", 10),
        ]

        html_en = payload["html"]["en"]
        html_ar = payload["html"]["ar"]

        # Unverified header claims vs trusted results clearly distinguished in both languages
        assert "Unverified Header Claims" in html_en
        assert "ادعاءات ترويسة غير مؤكدة" in html_ar
        # Skipped offline indicators explicitly shown and defanged inside dir="ltr" code spans
        assert "SKIPPED_OFFLINE" in html_en and "SKIPPED_OFFLINE" in html_ar
        assert "SKIPPED_NON_ROUTABLE" in html_en and "SKIPPED_NON_ROUTABLE" in html_ar
        assert 'dir="ltr">hxxps://billing-portal[.]example[.]net/invoices/2026-11</code>' in html_ar
        assert 'dir="ltr">c6919de8785611fcac85270ec7819b52227695c16c768f99e91d57f09d5e05e9</code>' in html_ar
        assert 'dir="ltr">203[.]0[.]113[.]44</code>' in html_ar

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


class TestUploadValidationOverridesAndEscaping:
    """Tests for empty/oversized/invalid files, score caps/overrides, verified auth, and XSS escaping."""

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

        # 6. Valid benign & phishing .pdf uploads succeed offline and extract URI links + SHA-256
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
        assert "hxxps://www[.]example[.]com/docs" in ok_pdf_json["html"]["en"]
        assert "Release_Notes.pdf" in ok_pdf_json["html"]["ar"]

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
        assert "hxxp://198[.]51[.]100[.]77/login" in mal_pdf_json["html"]["ar"]
        assert "/JavaScript" in mal_pdf_json["html"]["en"]

        # 7. Oversized payload check -> 413 oversized_file
        with pytest.raises(platform_local.WebInputError) as exc_info:
            platform_local.analyze_email_bytes(b"A" * (platform_local.LIMIT + 1), source_name="big.eml")
        assert exc_info.value.http_status == 413
        assert exc_info.value.error_code == "oversized_file"

    def test_preserves_score_caps_overrides_verified_auth_and_escapes_html_injection(
        self, tmp_path: Path
    ) -> None:
        # 1. Verify malicious sample preserves 100/100 cap with raw total 275 in EN & AR
        mal_bytes = (platform_local.SAMPLES_DIR / "malicious_credential_phish.eml").read_bytes()
        mal_res = platform_local.analyze_email_bytes(
            mal_bytes, source_name="malicious_credential_phish.eml"
        )
        assert mal_res["score"] == 100
        assert mal_res["raw_score"] == 275
        assert mal_res["is_capped"] is True
        assert "275" in mal_res["html"]["en"]
        assert "275" in mal_res["html"]["ar"]

        # 2. Verify rule override + verified trusted MTA rendering + XSS neutralization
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
        inj_eml = (
            b"Authentication-Results: mx.corp.example.com; spf=softfail; dkim=pass; dmarc=pass\r\n"
            b'From: "<script>alert(1)</script>" <sender@example.com>\r\n'
            b'Subject: Test <img src=x onerror=alert(1)> https://portal.example.org/login\r\n\r\n'
            b"Body https://portal.example.org/login\r\n"
        )
        parsed = parse_eml_bytes(inj_eml, trusted_authserv_ids=cfg.trusted_authserv_ids)
        iocs = extract_iocs(parsed)
        enrichment = enrich_iocs(iocs, platform_local.load_env_settings(tmp_path / "no.env"), offline=True)
        score_res = score_email(parsed, iocs, enrichment, cfg)

        for ar_flag in (False, True):
            rendered = platform_local._render_report_html(
                parsed,
                iocs,
                enrichment,
                score_res,
                source_name="xss_<svg>.eml",
                analyzed_at_str="2026-11-28 13:40:00 UTC (+00:00)",
                secrets=(),
                ar=ar_flag,
            )
            assert "<script>" not in rendered
            assert "<img" not in rendered
            assert "<svg>" not in rendered
            assert "https://" not in rendered
            assert "hxxps://portal[.]example[.]org/login" in rendered
            # Verified MTA badge + forced MALICIOUS override preserved
            assert ("موثقة من خادم معتمد" if ar_flag else "Verified by trusted MTA") in rendered
            assert ("تجاوز عالي الثقة" if ar_flag else "High-Confidence Override") in rendered
            assert re.search(r"10\s*/\s*100", rendered) is not None


def test_phase_one_views_drop_area_and_local_icons(repo_root):
    from html.parser import HTMLParser

    class Layout(HTMLParser):
        def __init__(self):
            super().__init__()
            self.ids = {}
            self.icons = []
            self.sections = []

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "section":
                self.sections.append(attrs.get("id"))
            if "id" in attrs:
                self.ids[attrs["id"]] = (attrs, self.sections[-1:] or [])
            if tag == "svg":
                self.icons.append(attrs)

        def handle_endtag(self, tag):
            if tag == "section":
                self.sections.pop()

    layout = Layout()
    layout.feed((repo_root / "platform.html").read_text(encoding="utf-8"))
    assert layout.ids["analysis-link"][0]["aria-current"] == "page"
    assert "aria-current" not in layout.ids["result-link"][0]
    assert "hidden" in layout.ids["result-view"][0]
    assert layout.ids["drop-zone"][1] == layout.ids["file"][1] == ["analysis-view"]
    assert "multiple" not in layout.ids["file"][0]
    assert layout.ids["empty-result"][1] == layout.ids["download"][1] == ["result-view"]
    assert len(layout.icons) >= 10
    assert all(icon.get("aria-hidden") == "true" for icon in layout.icons)


@pytest.mark.parametrize("sample_id,score,verdict", [
    ("clean", 10, "CLEAN"), ("suspicious", 40, "SUSPICIOUS"), ("malicious", 100, "MALICIOUS"),
])
def test_verdict_presentation_keeps_sample_scores(sample_id, score, verdict):
    name, raw = platform_local.resolve_allowlisted_sample(sample_id)
    report = platform_local.analyze_email_bytes(raw, source_name=name)
    assert (report["score"], report["verdict"]) == (score, verdict)
    for language, note in (("en", "Offline reputation checks were skipped."), ("ar", "لم تُفحص سمعة المؤشرات")):
        html = report["html"][language]
        assert '<span class="verdict-badge"><svg' in html
        assert (note in html) == (verdict == "CLEAN")
