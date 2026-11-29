"""Phase 4 tests: Dashboard analytics, cross-case IOCs inventory & CSV/JSON exports, and Reports snapshots."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
import csv
from html.parser import HTMLParser
import http.client
import io
import json
from pathlib import Path
import sqlite3
import sys
import threading
import urllib.parse

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from phishing_analyzer.case_store import (
    CaseStore,
    format_iocs_csv,
    sanitize_csv_cell,
    serialize_policy_snapshot,
)
from phishing_analyzer.config import load_scoring_config
from phishing_analyzer.extractor import (
    defang_domain,
    defang_ip,
    defang_url,
    extract_iocs,
)
from phishing_analyzer.parser import parse_eml_bytes
from phishing_analyzer.report import defang_free_text
import platform_local


def _start_server(db_path: Path) -> tuple[platform_local.LocalHTTPServer, threading.Thread, str, int]:
    server = platform_local.create_server("127.0.0.1", 0, db_path=db_path)
    host, port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, host, port


def _stop_server(server: platform_local.LocalHTTPServer, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=3.0)


@pytest.fixture
def phase4_server(tmp_path: Path) -> Iterator[tuple[platform_local.LocalHTTPServer, str, int, Path]]:
    db_path = tmp_path / "phase4_disposable.sqlite3"
    server, thread, host, port = _start_server(db_path)
    try:
        yield server, host, port, db_path
    finally:
        _stop_server(server, thread)


def _request(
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
        return resp.status, resp_headers, resp.read()
    finally:
        conn.close()


def _mutation_headers(port: int, csrf_token: str) -> dict[str, str]:
    return {
        "Host": f"127.0.0.1:{port}",
        "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-CSRF-Token": csrf_token,
    }


def _analyze_and_save_sample(
    host: str,
    port: int,
    csrf_token: str,
    sample_id: str,
) -> dict[str, object]:
    a_code, _, a_raw = _request(
        host,
        port,
        "POST",
        f"/analyze?sample={sample_id}&lang=en",
        headers={"Accept": "application/json"},
    )
    assert a_code == 200
    analyzed = json.loads(a_raw.decode("utf-8"))
    s_code, _, s_raw = _request(
        host,
        port,
        "POST",
        "/cases",
        body=json.dumps(
            {
                "analysis_id": analyzed["analysis_id"],
                "idempotency_key": f"save-{sample_id}",
            }
        ).encode("utf-8"),
        headers=_mutation_headers(port, csrf_token),
    )
    assert s_code == 201
    saved = json.loads(s_raw.decode("utf-8"))
    assert saved["ok"] is True
    return saved["case"]


class TestPhase4EmptyStatesAndThreeSampleVerification:
    """Tests empty DB state first, then the 3 synthetic samples, shared IOCs, and 3-path reopen."""

    def test_empty_state_across_dashboard_iocs_exports_and_cases(
        self, phase4_server: tuple[platform_local.LocalHTTPServer, str, int, Path]
    ) -> None:
        _server, host, port, _db_path = phase4_server

        # 1. Empty Dashboard
        d_code, _, d_raw = _request(host, port, "GET", "/dashboard", headers={"Accept": "application/json"})
        assert d_code == 200
        dash = json.loads(d_raw.decode("utf-8"))
        assert dash["ok"] is True
        assert dash["total_cases"] == 0
        assert dash["average_score"] == 0.0
        assert dash["verdict_counts"] == {"CLEAN": 0, "SUSPICIOUS": 0, "MALICIOUS": 0}
        assert dash["trend"]["interval"] == "utc_day"
        assert "UTC" in dash["trend"]["interval_label_en"]
        assert "UTC" in dash["trend"]["interval_label_ar"]
        assert "Average risk score" in dash["trend"]["metric_label_en"]
        assert "متوسط درجة الخطورة" in dash["trend"]["metric_label_ar"]
        assert dash["trend"]["buckets"] == []
        assert dash["top_indicators"] == []
        assert dash["recent_cases"] == []

        # 2. Empty IOCs JSON + CSV + JSON export
        i_code, _, i_raw = _request(host, port, "GET", "/iocs", headers={"Accept": "application/json"})
        assert i_code == 200
        iocs = json.loads(i_raw.decode("utf-8"))
        assert iocs["ok"] is True
        assert iocs["total_distinct_iocs"] == 0
        assert iocs["matched_count"] == 0
        assert iocs["items"] == []

        csv_code, csv_hdrs, csv_raw = _request(host, port, "GET", "/iocs/export?format=csv")
        assert csv_code == 200
        assert "text/csv" in csv_hdrs["content-type"]
        assert "attachment;" in csv_hdrs["content-disposition"]
        rows = list(csv.reader(io.StringIO(csv_raw.decode("utf-8"))))
        assert len(rows) == 1
        assert rows[0] == [
            "ioc_type",
            "ioc_value_defanged",
            "distinct_case_count",
            "max_case_score",
            "related_case_ids",
            "related_filenames",
            "first_seen_utc",
            "last_seen_utc",
        ]

        j_code, j_hdrs, j_raw = _request(host, port, "GET", "/iocs/export?format=json")
        assert j_code == 200
        assert "application/json" in j_hdrs["content-type"]
        assert "attachment;" in j_hdrs["content-disposition"]
        j_doc = json.loads(j_raw.decode("utf-8"))
        assert j_doc["matched_count"] == 0
        assert j_doc["items"] == []

        # 3. Empty Cases / Reports selector source
        c_code, _, c_raw = _request(host, port, "GET", "/cases", headers={"Accept": "application/json"})
        assert c_code == 200
        cases = json.loads(c_raw.decode("utf-8"))
        assert cases["total_saved"] == 0
        assert cases["cases"] == []

    def test_three_synthetic_samples_dashboard_shared_iocs_and_reopen_after_restart(
        self, tmp_path: Path, repo_root: Path
    ) -> None:
        db_path = tmp_path / "three_samples.sqlite3"

        # Compute ground-truth distinct (ioc_type, defanged_value) per sample directly from fixtures
        fixture_expected_counts: Counter[tuple[str, str]] = Counter()
        invoice_expected_iocs: set[tuple[str, str]] = set()
        for sample_file in (
            "clean_newsletter.eml",
            "suspicious_vendor_invoice.eml",
            "malicious_credential_phish.eml",
        ):
            parsed = parse_eml_bytes((repo_root / "samples" / sample_file).read_bytes())
            extracted = extract_iocs(parsed)
            per_case_set: set[tuple[str, str]] = set()
            for u in extracted.urls:
                per_case_set.add(("url", defang_free_text(defang_url(u.url))))
            for d in extracted.domains:
                per_case_set.add(("domain", defang_domain(d)))
            for ip_item in extracted.ips:
                per_case_set.add(("ip", defang_ip(ip_item.ip)))
            for att in extracted.attachments:
                per_case_set.add(("sha256", att.sha256.lower()))
            for pair in per_case_set:
                fixture_expected_counts[pair] += 1
            if sample_file == "suspicious_vendor_invoice.eml":
                invoice_expected_iocs = per_case_set

        srv1, th1, host1, port1 = _start_server(db_path)
        try:
            csrf1 = srv1.csrf_token
            clean_case = _analyze_and_save_sample(host1, port1, csrf1, "clean")
            invoice_case = _analyze_and_save_sample(host1, port1, csrf1, "suspicious")
            malicious_case = _analyze_and_save_sample(host1, port1, csrf1, "malicious")

            assert (clean_case["verdict"], clean_case["score"]) == ("CLEAN", 10)
            assert (invoice_case["verdict"], invoice_case["score"]) == ("SUSPICIOUS", 40)
            assert (malicious_case["verdict"], malicious_case["score"]) == ("MALICIOUS", 100)
            invoice_id = str(invoice_case["case_id"])
            invoice_analyzed_at = str(invoice_case["analyzed_at"])
            invoice_policy_id = str(invoice_case["policy_id"])
        finally:
            _stop_server(srv1, th1)

        # Restart server on the same database (no in-memory uploads or transient cache left)
        srv2, th2, host2, port2 = _start_server(db_path)
        try:
            # 1. Verify Dashboard shows 3 cases: 1 CLEAN, 1 SUSPICIOUS, 1 MALICIOUS, avg 50.0
            d_code, _, d_raw = _request(host2, port2, "GET", "/dashboard", headers={"Accept": "application/json"})
            assert d_code == 200
            dash = json.loads(d_raw.decode("utf-8"))
            assert dash["total_cases"] == 3
            assert dash["verdict_counts"] == {"CLEAN": 1, "SUSPICIOUS": 1, "MALICIOUS": 1}
            assert dash["average_score"] == 50.0
            assert len(dash["trend"]["buckets"]) == 1
            bucket = dash["trend"]["buckets"][0]
            assert bucket["case_count"] == 3
            assert bucket["average_score"] == 50.0
            assert bucket["max_score"] == 100
            assert (
                bucket["clean_count"],
                bucket["suspicious_count"],
                bucket["malicious_count"],
            ) == (1, 1, 1)

            # 2. Verify IOC inventory & shared-IOC counts match exact fixture ground truth
            i_code, _, i_raw = _request(host2, port2, "GET", "/iocs", headers={"Accept": "application/json"})
            assert i_code == 200
            iocs_payload = json.loads(i_raw.decode("utf-8"))
            assert iocs_payload["total_distinct_iocs"] == len(fixture_expected_counts)
            assert iocs_payload["matched_count"] == len(fixture_expected_counts)

            actual_counts = {
                (item["ioc_type"], item["ioc_value_defanged"]): item["case_count"]
                for item in iocs_payload["items"]
            }
            assert actual_counts == dict(fixture_expected_counts)

            # Across the 3 disjoint synthetic fixtures, no IOC is shared across files (max case_count == 1),
            # even when a single sample repeats an IP/URL across Received, plain text, and HTML.
            assert set(fixture_expected_counts.values()) == {1}
            assert set(actual_counts.values()) == {1}

            # Confirm top indicators on Dashboard match the fixture max case_count (1)
            top_first = dash["top_indicators"][0]
            assert top_first["case_count"] == max(fixture_expected_counts.values()) == 1

            # 3. Reopen the invoice from Dashboard, IOCs, and Reports and confirm all 3 lead to the exact same saved case
            dash_invoice_entry = next(
                c for c in dash["recent_cases"] if c["filename"] == "suspicious_vendor_invoice.eml"
            )
            ioc_invoice_entry = next(
                rc
                for item in iocs_payload["items"]
                if (item["ioc_type"], item["ioc_value_defanged"]) in invoice_expected_iocs
                and item["ioc_value_defanged"] == "hxxps://billing-portal[.]example[.]net/invoices/2026-11"
                for rc in item["related_cases"]
            )
            c_code, _, c_raw = _request(host2, port2, "GET", "/cases", headers={"Accept": "application/json"})
            assert c_code == 200
            reports_invoice_entry = next(
                c
                for c in json.loads(c_raw.decode("utf-8"))["cases"]
                if c["filename"] == "suspicious_vendor_invoice.eml"
            )

            assert (
                dash_invoice_entry["case_id"]
                == ioc_invoice_entry["case_id"]
                == reports_invoice_entry["case_id"]
                == invoice_id
            )

            for source_case_id in (
                dash_invoice_entry["case_id"],
                ioc_invoice_entry["case_id"],
                reports_invoice_entry["case_id"],
            ):
                o_code, _, o_raw = _request(
                    host2,
                    port2,
                    "GET",
                    f"/cases/{source_case_id}",
                    headers={"Accept": "application/json"},
                )
                assert o_code == 200
                reopened = json.loads(o_raw.decode("utf-8"))["case"]
                assert reopened["case_id"] == invoice_id
                assert reopened["score"] == 40
                assert reopened["verdict"] == "SUSPICIOUS"
                assert reopened["analyzed_at"] == invoice_analyzed_at
                assert reopened["policy_id"] == invoice_policy_id

            # 4. Verify structured JSON export from Reports works after server restart without original upload
            ex_code, ex_hdrs, ex_raw = _request(
                host2, port2, "GET", f"/cases/{invoice_id}/export?format=json"
            )
            assert ex_code == 200
            assert "application/json" in ex_hdrs["content-type"]
            assert f"{invoice_id}_report.json" in ex_hdrs["content-disposition"]
            exported = json.loads(ex_raw.decode("utf-8"))
            assert exported["case_id"] == invoice_id
            assert exported["score"] == 40
            assert exported["raw_score"] == 40
            assert exported["verdict"] == "SUSPICIOUS"
            assert exported["analyzed_at"] == invoice_analyzed_at
            assert exported["policy_id"] == invoice_policy_id
            assert exported["policy_snapshot"]["thresholds"]["suspicious"] == 25
            assert [(r["rule_id"], r["points"]) for r in exported["evidence"]["triggered_rules"]] == [
                ("spf_softfail", 10),
                ("reply_to_domain_mismatch", 20),
                ("urgency_keywords", 10),
            ]
        finally:
            _stop_server(srv2, th2)


class TestMultiDayRiskTrendAndDuplicatePerCaseDeduplication:
    """Verifies multi-day UTC risk trend buckets and per-case IOC deduplication."""

    def test_multi_day_trend_buckets_and_duplicate_ioc_counted_once_per_case(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "trend_and_dedup.sqlite3"
        store = CaseStore(db_path)
        policy = serialize_policy_snapshot(load_scoring_config())

        # Case 1 repeats the exact same URL 4 times across evidence lists -> must count ONCE for Case 1
        ev1 = {
            "filename": "day1_dup.eml",
            "source_format": "eml",
            "verdict": "SUSPICIOUS",
            "score": 30,
            "raw_score": 30,
            "max_score": 100,
            "analyzed_at": "2026-11-27 09:00:00 UTC (+00:00)",
            "headers": {"subject": "Day 1", "from_addr": {"address_defanged": "a@example[.]org"}},
            "iocs": {
                "urls": [
                    {"url_defanged": "hxxps://shared-phish[.]example[.]test/login"},
                    {"url_defanged": "hxxps://shared-phish[.]example[.]test/login"},
                    {"url_defanged": "hxxps://shared-phish[.]example[.]test/login"},
                ],
                "domains": ["shared-phish[.]example[.]test", "shared-phish[.]example[.]test"],
                "ips": [{"ip_defanged": "198[.]51[.]100[.]99"}, {"ip_defanged": "198[.]51[.]100[.]99"}],
                "attachments": [],
            },
        }
        ev2 = {
            "filename": "day1_second.eml",
            "source_format": "eml",
            "verdict": "MALICIOUS",
            "score": 90,
            "raw_score": 90,
            "max_score": 100,
            "analyzed_at": "2026-11-27 15:00:00 UTC (+00:00)",
            "headers": {"subject": "Day 1 high", "from_addr": {"address_defanged": "b@example[.]org"}},
            "iocs": {
                "urls": [{"url_defanged": "hxxps://shared-phish[.]example[.]test/login"}],
                "domains": ["shared-phish[.]example[.]test"],
                "ips": [],
                "attachments": [],
            },
        }
        ev3 = {
            "filename": "day2_clean.eml",
            "source_format": "eml",
            "verdict": "CLEAN",
            "score": 10,
            "raw_score": 10,
            "max_score": 100,
            "analyzed_at": "2026-11-28 11:00:00 UTC (+00:00)",
            "headers": {"subject": "Day 2", "from_addr": {"address_defanged": "c@example[.]org"}},
            "iocs": {"urls": [], "domains": ["unique-day2[.]example[.]test"], "ips": [], "attachments": []},
        }

        _, c1 = store.save_case(ev1, policy, idempotency_key="k1")
        _, c2 = store.save_case(ev2, policy, idempotency_key="k2")
        _, c3 = store.save_case(ev3, policy, idempotency_key="k3")

        # Set deterministic created_at across two UTC days to verify UTC-day trend aggregation
        with sqlite3.connect(db_path) as conn:
            conn.execute("UPDATE cases SET created_at = ? WHERE case_id = ?", ("2026-11-27T09:05:00Z", c1["case_id"]))
            conn.execute("UPDATE cases SET created_at = ? WHERE case_id = ?", ("2026-11-27T15:10:00Z", c2["case_id"]))
            conn.execute("UPDATE cases SET created_at = ? WHERE case_id = ?", ("2026-11-28T11:20:00Z", c3["case_id"]))
            conn.commit()

        summary = store.get_dashboard_summary()
        assert summary["total_cases"] == 3
        assert summary["trend"]["buckets"] == [
            {
                "bucket_date": "2026-11-27",
                "case_count": 2,
                "average_score": 60.0,
                "max_score": 90,
                "clean_count": 0,
                "suspicious_count": 1,
                "malicious_count": 1,
            },
            {
                "bucket_date": "2026-11-28",
                "case_count": 1,
                "average_score": 10.0,
                "max_score": 10,
                "clean_count": 1,
                "suspicious_count": 0,
                "malicious_count": 0,
            },
        ]

        # Shared URL appeared 3 times in c1 and 1 time in c2 -> distinct case_count MUST be 2 (not 4!)
        url_iocs = store.list_iocs(ioc_type="url")["items"]
        assert len(url_iocs) == 1
        assert url_iocs[0]["ioc_value_defanged"] == "hxxps://shared-phish[.]example[.]test/login"
        assert url_iocs[0]["case_count"] == 2
        assert {rc["case_id"] for rc in url_iocs[0]["related_cases"]} == {c1["case_id"], c2["case_id"]}

        # IP appeared twice in c1 only -> distinct case_count MUST be 1
        ip_iocs = store.list_iocs(ioc_type="ip")["items"]
        assert len(ip_iocs) == 1
        assert ip_iocs[0]["case_count"] == 1


class TestIOCFilteringAndCSVFormulaProtection:
    """Tests IOC type/query filters, filtered exports, and CSV formula protection."""

    @pytest.mark.parametrize(
        "dangerous_input",
        [
            "=1+1",
            "+SUM(A1:A5)",
            "-2+3",
            "@IMPORTXML(A1,A2)",
            "|calc.exe",
            "   =CMD|' /C calc'!A0",
            "\t=1+1",
            "\r\n+1+1",
            "\x00\x0b-cmd",
            "\x1f@SUM(1,2)",
            "\u00a0=HYPERLINK(\"http://evil\")",
            "\u3000+42",
            "\ufeff=1+1",
            " \t\r\n\u00a0|shell",
        ],
    )
    def test_sanitize_csv_cell_neutralizes_formula_prefixes_leading_whitespace_and_control_chars(
        self, dangerous_input: str
    ) -> None:
        safe = sanitize_csv_cell(dangerous_input)
        assert safe.startswith("'")
        # Control characters (< 0x20 or 0x7f..0x9f) must be stripped or replaced so spreadsheets never split rows/tabs
        for ch in safe:
            code = ord(ch)
            assert code >= 32
            assert not (127 <= code <= 159)

    def test_safe_ordinary_cells_remain_unprefixed_while_control_chars_are_scrubbed(self) -> None:
        assert sanitize_csv_cell("hxxps://billing-portal[.]example[.]net/view") == (
            "hxxps://billing-portal[.]example[.]net/view"
        )
        assert sanitize_csv_cell("CASE-20261129-ABCDEF123456") == "CASE-20261129-ABCDEF123456"
        assert sanitize_csv_cell("normal\ttext\r\nline2") == "normal text line2"

    def test_iocs_filtered_csv_and_json_exports_and_end_to_end_csv_formula_guard(
        self, phase4_server: tuple[platform_local.LocalHTTPServer, str, int, Path], repo_root: Path
    ) -> None:
        server, host, port, _db_path = phase4_server
        csrf = server.csrf_token

        # Upload a synthetic email whose filename starts with leading whitespace + formula trigger `  =cmd.eml`
        raw_invoice = (repo_root / "samples" / "suspicious_vendor_invoice.eml").read_bytes()
        hostile_filename = "   =SUM(1,2)_invoice.eml"
        a_code, _, a_raw = _request(
            host,
            port,
            "POST",
            "/analyze?lang=en",
            body=raw_invoice,
            headers={
                "Content-Type": "message/rfc822",
                "Accept": "application/json",
                "X-Filename": urllib.parse.quote(hostile_filename),
            },
        )
        assert a_code == 200
        analyzed = json.loads(a_raw.decode("utf-8"))
        s_code, _, _ = _request(
            host,
            port,
            "POST",
            "/cases",
            body=json.dumps({"analysis_id": analyzed["analysis_id"], "idempotency_key": "csv-hostile"}).encode("utf-8"),
            headers=_mutation_headers(port, csrf),
        )
        assert s_code == 201

        # Also save malicious sample so multiple IOC types (url, domain, ip, sha256) exist
        _analyze_and_save_sample(host, port, csrf, "malicious")

        # Filter IOCs by type=url and q=billing-portal
        q_params = "type=url&q=billing-portal"
        f_code, _, f_raw = _request(host, port, "GET", f"/iocs?{q_params}", headers={"Accept": "application/json"})
        assert f_code == 200
        filtered = json.loads(f_raw.decode("utf-8"))
        assert filtered["matched_count"] == 1
        assert filtered["total_distinct_iocs"] > 1
        assert filtered["items"][0]["ioc_type"] == "url"
        assert "billing-portal[.]example[.]net" in filtered["items"][0]["ioc_value_defanged"]

        # Export filtered JSON and verify exact match
        ej_code, _, ej_raw = _request(host, port, "GET", f"/iocs/export?format=json&{q_params}")
        assert ej_code == 200
        exported_json = json.loads(ej_raw.decode("utf-8"))
        assert exported_json["matched_count"] == 1
        assert exported_json["filters"] == {"q": "billing-portal", "type": "url"}
        assert len(exported_json["items"]) == 1

        # Export filtered CSV and verify formula neutralization on related_filenames cell
        ec_code, _, ec_raw = _request(host, port, "GET", f"/iocs/export?format=csv&{q_params}")
        assert ec_code == 200
        csv_rows = list(csv.reader(io.StringIO(ec_raw.decode("utf-8"))))
        assert len(csv_rows) == 2
        data_row = csv_rows[1]
        assert data_row[0] == "url"
        assert data_row[1] == "hxxps://billing-portal[.]example[.]net/invoices/2026-11"
        related_filenames_cell = data_row[5]
        assert related_filenames_cell.startswith("'")
        assert "=SUM(1,2)_invoice.eml" in related_filenames_cell

        # Also test format_iocs_csv directly with hostile indicator values across all formula triggers
        synthetic_csv = format_iocs_csv(
            [
                {
                    "ioc_type": "url",
                    "ioc_value_defanged": "\t\u00a0@IMPORTDATA(\"hxxp://bad[.]example\")",
                    "case_count": 1,
                    "max_score": 40,
                    "first_seen": "2026-11-29T00:00:00Z",
                    "last_seen": "2026-11-29T00:00:00Z",
                    "related_cases": [{"case_id": "CASE-20261129-AABBCCDDEEFF", "filename": " -calc.eml"}],
                }
            ]
        )
        parsed_syn = list(csv.reader(io.StringIO(synthetic_csv)))
        assert parsed_syn[1][1].startswith("'")
        assert parsed_syn[1][5].startswith("'")

        # Invalid IOC type and invalid export format return structured 400 errors
        bad_t_code, _, bad_t_raw = _request(
            host, port, "GET", "/iocs?type=executable", headers={"Accept": "application/json"}
        )
        assert bad_t_code == 400
        assert json.loads(bad_t_raw.decode("utf-8"))["error_code"] == "invalid_ioc_type"

        bad_f_code, _, bad_f_raw = _request(
            host, port, "GET", "/iocs/export?format=xml", headers={"Accept": "application/json"}
        )
        assert bad_f_code == 400
        assert json.loads(bad_f_raw.decode("utf-8"))["error_code"] == "invalid_export_format"


def test_phase4_html_views_print_rules_and_dom_safety(repo_root: Path) -> None:
    class Phase4DomInspector(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.ids: dict[str, dict[str, str | None]] = {}

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            amap = dict(attrs)
            if amap.get("id"):
                self.ids[str(amap["id"])] = amap

    raw_html = (repo_root / "platform.html").read_text(encoding="utf-8")
    inspector = Phase4DomInspector()
    inspector.feed(raw_html)

    for required_id in (
        "dashboard-link",
        "dashboard-view",
        "dashboard-trend-chart",
        "dashboard-interval-value",
        "dashboard-metric-value",
        "iocs-link",
        "iocs-view",
        "iocs-search",
        "iocs-type-filter",
        "iocs-export-csv",
        "iocs-export-json",
        "reports-link",
        "reports-view",
        "reports-case-select",
        "reports-export-json",
        "reports-print-btn",
        "reports-open-case-btn",
        "reports-preview",
    ):
        assert required_id in inspector.ids, f"Missing expected Phase 4 element #{required_id}"

    for forbidden_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert forbidden_sink not in raw_html
