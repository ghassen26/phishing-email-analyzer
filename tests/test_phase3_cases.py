"""Phase 3 tests: 127.0.0.1 binding, CSRF/same-origin, SQLite migrations, rollback, concurrency, and Cases."""

from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
import http.client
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
    CASE_ID_RE,
    LATEST_SCHEMA_VERSION,
    CaseStore,
    CaseStoreError,
    serialize_policy_snapshot,
)
from phishing_analyzer.config import load_scoring_config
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
def case_server(tmp_path: Path) -> Iterator[tuple[platform_local.LocalHTTPServer, str, int, Path]]:
    db_path = tmp_path / "phase3_cases.sqlite3"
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


class TestLoopbackSameOriginAndCSRF:
    """Security boundary tests required before enabling persistent writes."""

    @pytest.mark.parametrize(
        "bad_host",
        ["0.0.0.0", "", "::", "::1", "localhost", "192.168.1.25", "10.0.0.5"],
    )
    def test_create_server_enforces_127_0_0_1_before_creating_database(
        self, tmp_path: Path, bad_host: str
    ) -> None:
        untouched_db = tmp_path / f"untouched_{abs(hash(bad_host))}.sqlite3"
        with pytest.raises(ValueError, match="127.0.0.1"):
            platform_local.create_server(bad_host, 0, db_path=untouched_db)
        assert not untouched_db.exists()

        with pytest.raises(ValueError, match="127.0.0.1"):
            platform_local.LocalHTTPServer(
                (bad_host, 0), platform_local.Handler, db_path=untouched_db
            )
        assert not untouched_db.exists()

    def test_mutation_endpoints_reject_bad_host_missing_or_foreign_origin_and_missing_or_bad_csrf(
        self, case_server: tuple[platform_local.LocalHTTPServer, str, int, Path]
    ) -> None:
        server, host, port, _db_path = case_server
        csrf = server.csrf_token

        # Analyze sample to obtain a valid analysis_id
        a_code, _, a_raw = _request(
            host,
            port,
            "POST",
            "/analyze?sample=suspicious&lang=en",
            headers={"Accept": "application/json"},
        )
        assert a_code == 200
        analysis_id = json.loads(a_raw.decode("utf-8"))["analysis_id"]
        save_body = json.dumps({"analysis_id": analysis_id}).encode("utf-8")

        # 1. Untrusted Host header -> 403
        code_host, _, raw_host = _request(
            host,
            port,
            "POST",
            "/cases",
            body=save_body,
            headers={
                "Host": "evil.example.org",
                "Origin": "http://evil.example.org",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-CSRF-Token": csrf,
            },
        )
        assert code_host == 403
        assert json.loads(raw_host.decode("utf-8"))["error_code"] == "origin_forbidden"

        # 2. Missing Origin header -> 403
        code_no_origin, _, raw_no_origin = _request(
            host,
            port,
            "POST",
            "/cases",
            body=save_body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-CSRF-Token": csrf,
            },
        )
        assert code_no_origin == 403
        assert json.loads(raw_no_origin.decode("utf-8"))["error_code"] == "origin_forbidden"

        # 3. Null or cross-origin Origin headers -> 403
        for bad_origin in ("null", "https://evil.example.org", f"http://127.0.0.1:{port + 1}"):
            code_orig, _, raw_orig = _request(
                host,
                port,
                "POST",
                "/cases",
                body=save_body,
                headers={
                    "Origin": bad_origin,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "X-CSRF-Token": csrf,
                },
            )
            assert code_orig == 403
            assert json.loads(raw_orig.decode("utf-8"))["error_code"] == "origin_forbidden"

        # 4. Cross-site Sec-Fetch-Site -> 403
        code_sfs, _, _ = _request(
            host,
            port,
            "POST",
            "/cases",
            body=save_body,
            headers={
                **_mutation_headers(port, csrf),
                "Sec-Fetch-Site": "cross-site",
            },
        )
        assert code_sfs == 403

        # 5. Missing or invalid CSRF token -> 403 csrf_invalid
        for bad_token in ("", "forged-csrf-token", csrf[:-1] + ("A" if csrf[-1] != "A" else "B")):
            hdrs = _mutation_headers(port, bad_token)
            if not bad_token:
                hdrs.pop("X-CSRF-Token")
            code_csrf, _, raw_csrf = _request(
                host, port, "POST", "/cases", body=save_body, headers=hdrs
            )
            assert code_csrf == 403
            assert json.loads(raw_csrf.decode("utf-8"))["error_code"] == "csrf_invalid"

        # Verify zero cases were persisted during all blocked requests
        assert server.case_store.list_cases()["total_saved"] == 0

        # 6. Valid same-origin + CSRF succeeds, and sub-routes also enforce CSRF
        ok_code, _, ok_raw = _request(
            host, port, "POST", "/cases", body=save_body, headers=_mutation_headers(port, csrf)
        )
        assert ok_code == 201
        case_id = json.loads(ok_raw.decode("utf-8"))["case"]["case_id"]

        for sub_path, sub_payload in (
            (f"/cases/{case_id}/status", {"status": "In review"}),
            (f"/cases/{case_id}/tags", {"tag": "invoice", "action": "add"}),
            (f"/cases/{case_id}/notes", {"note": "Checked"}),
        ):
            bad_sub_hdrs = _mutation_headers(port, "invalid-token")
            sub_code, _, sub_raw = _request(
                host,
                port,
                "POST",
                sub_path,
                body=json.dumps(sub_payload).encode("utf-8"),
                headers=bad_sub_hdrs,
            )
            assert sub_code == 403
            assert json.loads(sub_raw.decode("utf-8"))["error_code"] == "csrf_invalid"


class TestSQLiteMigrationsRollbackConcurrencyAndNoRawBytes:
    """Tests for numbered migrations, atomic rollback, concurrent writes, and zero raw bytes."""

    def test_migration_from_v1_schema_preserves_existing_cases(self, tmp_path: Path) -> None:
        db_path = tmp_path / "migrate_v1_to_v2.sqlite3"
        store_v1 = CaseStore(db_path, target_version=1)
        assert store_v1.current_schema_version() == 1

        cfg = load_scoring_config(platform_local.ROOT / "config/scoring_rules.toml")
        pol_id, pol_hash, pol_snap = serialize_policy_snapshot(cfg)
        sample_name, sample_bytes = platform_local.resolve_allowlisted_sample("clean")
        evidence = platform_local.analyze_email_bytes(sample_bytes, source_name=sample_name)

        # Insert a legacy v1 row directly before v2 tables/columns exist
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "INSERT INTO scoring_policies (policy_id, policy_hash, created_at, snapshot_json) VALUES (?, ?, ?, ?)",
                (pol_id, pol_hash, "2026-11-29 10:00:00 UTC (+00:00)", json.dumps(pol_snap)),
            )
            conn.execute(
                """
                INSERT INTO cases (
                    case_id, created_at, updated_at, analyzed_at, filename, source_format,
                    verdict, verdict_label, score, raw_score, max_score, status,
                    sender_display, sender_address, subject, policy_id,
                    policy_snapshot_json, evidence_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New', ?, ?, ?, ?, ?, ?)
                """,
                (
                    "CASE-20261129-11223344",
                    "2026-11-29 10:00:00 UTC (+00:00)",
                    "2026-11-29 10:00:00 UTC (+00:00)",
                    str(evidence["analyzed_at"]),
                    sample_name,
                    "eml",
                    "CLEAN",
                    str(evidence["verdict_label"]),
                    10,
                    10,
                    100,
                    "Newsletter",
                    "news[@]example[.]com",
                    "Monthly Update",
                    pol_id,
                    json.dumps(pol_snap),
                    json.dumps(evidence),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        # Upgrade to latest schema version
        store_v2 = CaseStore(db_path)
        assert store_v2.current_schema_version() == LATEST_SCHEMA_VERSION
        upgraded = store_v2.get_case("CASE-20261129-11223344")
        assert upgraded["score"] == 10
        assert upgraded["filename"] == "clean_newsletter.eml"

        # New v2 features (tags, notes, status) work seamlessly on the migrated v1 case
        store_v2.update_tag("CASE-20261129-11223344", "migrated")
        store_v2.add_note("CASE-20261129-11223344", "Upgraded from schema v1 cleanly.")
        after = store_v2.update_status("CASE-20261129-11223344", "Closed")
        assert after["tags"] == ["migrated"]
        assert after["note_count"] == 1
        assert after["status"] == "Closed"

    def test_failed_write_rolls_back_atomically_and_forbids_raw_bytes(self, tmp_path: Path) -> None:
        db_path = tmp_path / "rollback.sqlite3"
        store = CaseStore(db_path)

        sample_name, sample_bytes = platform_local.resolve_allowlisted_sample("suspicious")
        evidence, policy_tuple = platform_local.analyze_email_bytes_with_policy(
            sample_bytes, source_name=sample_name
        )

        # 1. Simulated failure mid-transaction rolls back cases, case_iocs, and scoring_policies
        def boom(_conn: sqlite3.Connection) -> None:
            raise RuntimeError("Simulated disk/constraint failure before commit")

        with pytest.raises(RuntimeError, match="Simulated"):
            store.save_case(evidence, policy_tuple, idempotency_key="idem-fail", before_commit_hook=boom)

        assert store.list_cases()["total_saved"] == 0
        assert store.get_by_idempotency_key("idem-fail") is None
        conn = sqlite3.connect(str(db_path))
        try:
            assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM case_iocs").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM scoring_policies").fetchone()[0] == 0
        finally:
            conn.close()

        # 2. Raw upload bytes or attachment payload fields are strictly rejected
        with pytest.raises(CaseStoreError) as exc_raw:
            store.save_case({**evidence, "raw_bytes": b"From: x"}, policy_tuple)
        assert exc_raw.value.error_code == "raw_bytes_forbidden"

        with pytest.raises(CaseStoreError) as exc_att:
            store.save_case(
                {**evidence, "iocs": {"attachments": [{"filename": "a.txt", "payload": "secret"}]}},
                policy_tuple,
            )
        assert exc_att.value.error_code == "raw_bytes_forbidden"

    def test_database_excludes_raw_uploads_and_attachment_bytes_on_disk(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "no_raw_bytes.sqlite3"
        store = CaseStore(db_path)

        unique_body_marker = "UNIQUE_RAW_BODY_MARKER_99887766_DO_NOT_PERSIST"
        unique_attachment_marker = b"UNIQUE_ATTACHMENT_PAYLOAD_BYTES_55443322_DO_NOT_PERSIST"
        synthetic_eml = (
            b"From: Billing <billing@example.com>\r\n"
            b"Subject: Attachment Byte Exclusion Check\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="BOUND99"\r\n\r\n'
            b"--BOUND99\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            + unique_body_marker.encode("utf-8")
            + b"\r\n--BOUND99\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b'Content-Disposition: attachment; filename="statement.bin"\r\n\r\n'
            + unique_attachment_marker
            + b"\r\n--BOUND99--\r\n"
        )
        evidence, policy_tuple = platform_local.analyze_email_bytes_with_policy(
            synthetic_eml, source_name="marker_check.eml"
        )
        created, saved = store.save_case(evidence, policy_tuple, idempotency_key="idem-marker")
        assert created is True
        assert CASE_ID_RE.match(str(saved["case_id"]))
        assert saved["evidence"]["iocs"]["attachments"][0]["filename"] == "statement.bin"
        assert len(saved["evidence"]["iocs"]["attachments"][0]["sha256"]) == 64

        # Inspect raw SQLite + WAL files on disk: zero raw MIME body or attachment payload bytes!
        disk_blobs = b"".join(
            p.read_bytes()
            for p in tmp_path.iterdir()
            if p.name.startswith("no_raw_bytes.sqlite3")
        )
        assert unique_body_marker.encode("utf-8") not in disk_blobs
        assert unique_attachment_marker not in disk_blobs
        assert b"BOUND99" not in disk_blobs

    def test_concurrent_writes_and_idempotent_retry_never_duplicate_cases(
        self, case_server: tuple[platform_local.LocalHTTPServer, str, int, Path]
    ) -> None:
        server, host, port, _db_path = case_server
        csrf = server.csrf_token

        # 1. 8 concurrent retries of the SAME analysis_id create only 1 case
        _, _, raw_anl = _request(
            host,
            port,
            "POST",
            "/analyze?sample=suspicious&lang=en",
            headers={"Accept": "application/json"},
        )
        analysis_id = json.loads(raw_anl.decode("utf-8"))["analysis_id"]

        def retry_save(_i: int) -> tuple[int, dict[str, object]]:
            code, _, body = _request(
                host,
                port,
                "POST",
                "/cases",
                body=json.dumps({"analysis_id": analysis_id}).encode("utf-8"),
                headers=_mutation_headers(port, csrf),
            )
            return code, json.loads(body.decode("utf-8"))

        with ThreadPoolExecutor(max_workers=8) as pool:
            retry_results = list(pool.map(retry_save, range(8)))

        statuses = [code for code, _ in retry_results]
        assert statuses.count(201) == 1
        assert statuses.count(200) == 7
        case_ids = {str(payload["case"]["case_id"]) for _, payload in retry_results}
        assert len(case_ids) == 1
        assert server.case_store.list_cases()["total_saved"] == 1

        # 2. 10 concurrent distinct case saves + tag & note writes succeed cleanly
        def analyze_and_save_distinct(idx: int) -> str:
            eml = (
                f"From: sender{idx}@example.com\r\n"
                f"Subject: Concurrent Case {idx}\r\n\r\n"
                f"Body https://example.com/item/{idx}\r\n"
            ).encode("utf-8")
            c1, _, b1 = _request(
                host,
                port,
                "POST",
                "/analyze?lang=en",
                body=eml,
                headers={
                    "Content-Type": "message/rfc822",
                    "Accept": "application/json",
                    "X-Filename": f"case_{idx}.eml",
                },
            )
            assert c1 == 200
            aid = json.loads(b1.decode("utf-8"))["analysis_id"]
            c2, _, b2 = _request(
                host,
                port,
                "POST",
                "/cases",
                body=json.dumps({"analysis_id": aid}).encode("utf-8"),
                headers=_mutation_headers(port, csrf),
            )
            assert c2 == 201
            cid = str(json.loads(b2.decode("utf-8"))["case"]["case_id"])
            c3, _, _ = _request(
                host,
                port,
                "POST",
                f"/cases/{cid}/tags",
                body=json.dumps({"tag": f"batch-{idx}"}).encode("utf-8"),
                headers=_mutation_headers(port, csrf),
            )
            assert c3 == 200
            return cid

        with ThreadPoolExecutor(max_workers=6) as pool:
            distinct_ids = list(pool.map(analyze_and_save_distinct, range(10)))

        assert len(set(distinct_ids)) == 10
        assert server.case_store.list_cases()["total_saved"] == 11


class TestEndToEndCaseLifecycleRestartAndSearch:
    """End-to-end verification of invoice save, tag, note, In review status, restart, search, and reopen."""

    def test_invoice_save_tag_note_status_restart_reopen_and_hostile_search(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "restart_lifecycle.sqlite3"

        # --- Server Instance #1 ---
        srv1, th1, host1, port1 = _start_server(db_path)
        try:
            csrf1 = srv1.csrf_token

            # Empty database returns real empty listing
            c0, _, b0 = _request(host1, port1, "GET", "/cases", headers={"Accept": "application/json"})
            assert c0 == 200
            empty_list = json.loads(b0.decode("utf-8"))
            assert empty_list["total_saved"] == 0
            assert empty_list["cases"] == []

            # 1. Analyze synthetic suspicious_vendor_invoice.eml (40/100 SUSPICIOUS)
            c_anl, _, b_anl = _request(
                host1,
                port1,
                "POST",
                "/analyze?sample=suspicious&lang=en",
                headers={"Accept": "application/json"},
            )
            assert c_anl == 200
            anl_json = json.loads(b_anl.decode("utf-8"))
            assert anl_json["score"] == 40
            assert anl_json["verdict"] == "SUSPICIOUS"
            analysis_id = anl_json["analysis_id"]

            # 2. Save once -> 201 Created
            c_save1, _, b_save1 = _request(
                host1,
                port1,
                "POST",
                "/cases",
                body=json.dumps({"analysis_id": analysis_id}).encode("utf-8"),
                headers=_mutation_headers(port1, csrf1),
            )
            assert c_save1 == 201
            save1_json = json.loads(b_save1.decode("utf-8"))
            assert save1_json["created"] is True
            assert save1_json["deduplicated"] is False
            case_id = save1_json["case"]["case_id"]
            assert CASE_ID_RE.match(case_id)
            assert save1_json["case"]["status"] == "New"

            # 3. Retry save -> 200 OK, deduplicated, zero duplicates
            c_save2, _, b_save2 = _request(
                host1,
                port1,
                "POST",
                "/cases",
                body=json.dumps({"analysis_id": analysis_id}).encode("utf-8"),
                headers=_mutation_headers(port1, csrf1),
            )
            assert c_save2 == 200
            save2_json = json.loads(b_save2.decode("utf-8"))
            assert save2_json["created"] is False
            assert save2_json["deduplicated"] is True
            assert save2_json["case"]["case_id"] == case_id

            # 4. Add tag and hostile tag, add analyst note with hostile HTML, change status to In review
            c_tag, _, _ = _request(
                host1,
                port1,
                "POST",
                f"/cases/{case_id}/tags",
                body=json.dumps({"tag": "vendor-invoice"}).encode("utf-8"),
                headers=_mutation_headers(port1, csrf1),
            )
            assert c_tag == 200

            c_tag_xss, _, _ = _request(
                host1,
                port1,
                "POST",
                f"/cases/{case_id}/tags",
                body=json.dumps({"tag": "<script>tag</script>"}).encode("utf-8"),
                headers=_mutation_headers(port1, csrf1),
            )
            assert c_tag_xss == 200

            note_body = "Called AP directory extension 4412; <img src=x onerror=alert(1)> confirmed spoof."
            c_note, _, _ = _request(
                host1,
                port1,
                "POST",
                f"/cases/{case_id}/notes",
                body=json.dumps({"note": note_body}).encode("utf-8"),
                headers=_mutation_headers(port1, csrf1),
            )
            assert c_note == 201

            c_st, _, b_st = _request(
                host1,
                port1,
                "POST",
                f"/cases/{case_id}/status",
                body=json.dumps({"status": "In review"}).encode("utf-8"),
                headers=_mutation_headers(port1, csrf1),
            )
            assert c_st == 200
            assert json.loads(b_st.decode("utf-8"))["case"]["status"] == "In review"
        finally:
            _stop_server(srv1, th1)

        # --- Server Instance #2 (Full Restart on Same SQLite File) ---
        srv2, th2, host2, port2 = _start_server(db_path)
        try:
            csrf2 = srv2.csrf_token
            assert csrf2 != csrf1  # Fresh CSRF token after restart
            assert srv2.get_transient_analysis(analysis_id) is None  # Transient RAM cleared

            # Retrying the save with the same idempotency key after restart still deduplicates!
            c_retry_after, _, b_retry_after = _request(
                host2,
                port2,
                "POST",
                "/cases",
                body=json.dumps({"analysis_id": analysis_id}).encode("utf-8"),
                headers=_mutation_headers(port2, csrf2),
            )
            assert c_retry_after == 200
            retry_after_json = json.loads(b_retry_after.decode("utf-8"))
            assert retry_after_json["deduplicated"] is True
            assert retry_after_json["case"]["case_id"] == case_id

            # Search & filter by query, status, verdict, and tag
            qs = urllib.parse.urlencode({
                "q": "billing-portal[.]example[.]net",
                "status": "In review",
                "verdict": "SUSPICIOUS",
                "tag": "vendor-invoice",
            })
            c_find, _, b_find = _request(
                host2, port2, "GET", f"/cases?{qs}", headers={"Accept": "application/json"}
            )
            assert c_find == 200
            found_list = json.loads(b_find.decode("utf-8"))
            assert found_list["total_saved"] == 1
            assert found_list["matched_count"] == 1
            assert found_list["cases"][0]["case_id"] == case_id

            # Parameterized SQL safety: SQL injection & literal '%' wildcard do not match everything
            for non_matching_q in ("' OR 1=1 --", "100%guaranteed_not_present"):
                c_sqli, _, b_sqli = _request(
                    host2,
                    port2,
                    "GET",
                    f"/cases?q={urllib.parse.quote(non_matching_q)}",
                    headers={"Accept": "application/json"},
                )
                assert c_sqli == 200
                sqli_list = json.loads(b_sqli.decode("utf-8"))
                assert sqli_list["total_saved"] == 1
                assert sqli_list["matched_count"] == 0

            # Reopen full case and verify 40/100 score, rules, policy snapshot, tags, and literal note
            c_open, _, b_open = _request(
                host2, port2, "GET", f"/cases/{case_id}", headers={"Accept": "application/json"}
            )
            assert c_open == 200
            reopened = json.loads(b_open.decode("utf-8"))["case"]
            assert reopened["case_id"] == case_id
            assert reopened["score"] == 40
            assert reopened["raw_score"] == 40
            assert reopened["verdict"] == "SUSPICIOUS"
            assert reopened["status"] == "In review"
            assert reopened["tags"] == ["vendor-invoice", "<script>tag</script>"]
            assert reopened["notes"][0]["note_text"] == note_body
            assert reopened["policy_id"].startswith("POL-")
            assert reopened["policy_snapshot"]["thresholds"] == {
                "suspicious": 25,
                "malicious": 60,
                "max_score": 100,
            }
            rules = [(r["rule_id"], r["points"]) for r in reopened["evidence"]["triggered_rules"]]
            assert rules == [
                ("spf_softfail", 10),
                ("reply_to_domain_mismatch", 20),
                ("urgency_keywords", 10),
            ]
        finally:
            _stop_server(srv2, th2)


def test_phase_three_enables_cases_nav_and_keeps_future_pages_disabled(repo_root: Path) -> None:
    class NavParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.nav_links: dict[str, dict[str, str | None]] = {}
            self.disabled_nav_buttons = 0
            self.in_nav = False
            self.sections: dict[str, dict[str, str | None]] = {}

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            amap = dict(attrs)
            if tag == "nav" and amap.get("id") == "navigation":
                self.in_nav = True
            elif self.in_nav and tag == "a" and amap.get("id"):
                self.nav_links[str(amap["id"])] = amap
            elif self.in_nav and tag == "button" and "disabled" in amap:
                self.disabled_nav_buttons += 1
            if tag == "section" and amap.get("id"):
                self.sections[str(amap["id"])] = amap

        def handle_endtag(self, tag: str) -> None:
            if tag == "nav":
                self.in_nav = False

    html = (repo_root / "platform.html").read_text(encoding="utf-8")
    parsed = NavParser()
    parsed.feed(html)

    # All 8 Phase 1-5 sidebar links are active once Phase 5 completes
    assert set(parsed.nav_links.keys()) == {
        "dashboard-link",
        "analysis-link",
        "result-link",
        "cases-link",
        "iocs-link",
        "reports-link",
        "rules-link",
        "settings-link",
    }
    assert parsed.nav_links["cases-link"]["href"] == "#cases"
    assert parsed.nav_links["dashboard-link"]["href"] == "#dashboard"
    assert parsed.nav_links["iocs-link"]["href"] == "#iocs"
    assert parsed.nav_links["reports-link"]["href"] == "#reports"
    assert parsed.nav_links["rules-link"]["href"] == "#rules"
    assert parsed.nav_links["settings-link"]["href"] == "#settings"
    assert parsed.disabled_nav_buttons == 0
    for view_id in ("dashboard-view", "cases-view", "iocs-view", "reports-view", "rules-view", "settings-view"):
        assert view_id in parsed.sections
        assert "hidden" in parsed.sections[view_id]
    for forbidden_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert forbidden_sink not in html
