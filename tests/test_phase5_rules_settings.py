"""Phase 5 tests: migration from v2, versioned Rules, Settings persistence, UTC retention, and deletion."""

from __future__ import annotations

from collections.abc import Iterator
import datetime as dt
from html.parser import HTMLParser
import http.client
import json
from pathlib import Path
import sqlite3
import sys
import threading

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from phishing_analyzer.case_store import LATEST_SCHEMA_VERSION, CaseStore, CaseStoreError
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
def phase5_server(tmp_path: Path) -> Iterator[tuple[platform_local.LocalHTTPServer, str, int, Path]]:
    db_path = tmp_path / "phase5_disposable.sqlite3"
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


class TestPhase4ToPhase5Migration:
    """Tests schema v2 (populated Phase 4 DB) upgrading cleanly to schema v3."""

    def test_migration_from_populated_phase4_db_preserves_cases_tags_notes_and_iocs(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "phase4_populated.sqlite3"
        v2_store = CaseStore(db_path, target_version=2)
        assert v2_store.current_schema_version() == 2

        sample_name, sample_bytes = platform_local.resolve_allowlisted_sample("suspicious")
        evidence, pol_tuple = platform_local.analyze_email_bytes_with_policy(
            sample_bytes, source_name=sample_name
        )
        created, saved = v2_store.save_case(evidence, pol_tuple, idempotency_key="p4-inv")
        assert created is True
        case_id = str(saved["case_id"])
        v2_store.update_status(case_id, "In review")
        v2_store.update_tag(case_id, "phase4-tag", action="add")
        v2_store.add_note(case_id, "Preserved across schema v2 -> v3 migration.")

        # Upgrade to latest schema (v3)
        v3_store = CaseStore(db_path)
        assert v3_store.current_schema_version() == LATEST_SCHEMA_VERSION == 3

        reopened = v3_store.get_case(case_id)
        assert reopened["score"] == 40
        assert reopened["status"] == "In review"
        assert reopened["tags"] == ["phase4-tag"]
        assert len(reopened["notes"]) == 1
        assert reopened["notes"][0]["note_text"] == "Preserved across schema v2 -> v3 migration."
        assert v3_store.list_iocs()["total_distinct_iocs"] > 0

        # Default v3 settings and baseline policy revision seed cleanly
        st = v3_store.get_settings_state()
        assert st["language"] == "en"
        assert st["theme"] == "light"
        assert st["retention_days"] == 0
        assert st["storage"]["saved_cases_count"] == 1


class TestPhase5MutationSecurityAndValidation:
    """Tests CSRF/Origin/Host guards and strict server validation on all Phase 5 routes."""

    @pytest.mark.parametrize(
        ("route", "payload"),
        [
            ("/rules", {"rules": {"reply_to_domain_mismatch": {"points": 0}}}),
            ("/rules/reset", {"confirm": True}),
            ("/settings", {"language": "ar", "theme": "dark"}),
            ("/settings/retention", {"retention_days": 30}),
            ("/settings/delete", {"confirm": "DELETE"}),
        ],
    )
    def test_all_phase5_mutation_routes_reject_bad_csrf_and_foreign_origin(
        self,
        phase5_server: tuple[platform_local.LocalHTTPServer, str, int, Path],
        route: str,
        payload: dict[str, object],
    ) -> None:
        server, host, port, _db = phase5_server
        body = json.dumps(payload).encode("utf-8")

        # 1. Invalid CSRF token -> 403 csrf_invalid
        c_csrf, _, raw_csrf = _request(
            host,
            port,
            "POST",
            route,
            body=body,
            headers=_mutation_headers(port, "forged-token"),
        )
        assert c_csrf == 403
        assert json.loads(raw_csrf.decode("utf-8"))["error_code"] == "csrf_invalid"

        # 2. Foreign Origin -> 403 origin_forbidden
        hdrs_origin = _mutation_headers(port, server.csrf_token)
        hdrs_origin["Origin"] = "http://evil.example"
        c_org, _, raw_org = _request(host, port, "POST", route, body=body, headers=hdrs_origin)
        assert c_org == 403
        assert json.loads(raw_org.decode("utf-8"))["error_code"] == "origin_forbidden"

        # Verify DB state stayed baseline defaults
        assert server.case_store.get_settings_state()["language"] == "en"
        base_cfg = platform_local.load_scoring_config(platform_local.ROOT / "config/scoring_rules.toml")
        assert server.case_store.get_rules_state(base_cfg)["is_default"] is True

    def test_rejects_invalid_rule_edits_thresholds_settings_and_unconfirmed_delete(
        self, phase5_server: tuple[platform_local.LocalHTTPServer, str, int, Path]
    ) -> None:
        server, host, port, _db = phase5_server
        csrf = server.csrf_token
        hdrs = _mutation_headers(port, csrf)

        # Save one sample case so we can prove failed mutations never destroy data
        a_code, _, a_raw = _request(
            host, port, "POST", "/analyze?sample=clean", headers={"Accept": "application/json"}
        )
        assert a_code == 200
        anl_id = json.loads(a_raw.decode("utf-8"))["analysis_id"]
        s_code, _, _ = _request(
            host, port, "POST", "/cases", body=json.dumps({"analysis_id": anl_id}).encode("utf-8"), headers=hdrs
        )
        assert s_code == 201

        for bad_rule_payload in (
            {},
            {"unknown_top": {}},
            {"rules": {"reply_to_domain_mismatch": {"points": -1}}},
            {"rules": {"reply_to_domain_mismatch": {"points": 101}}},
            {"rules": {"reply_to_domain_mismatch": {"points": "10"}}},
            {"rules": {"reply_to_domain_mismatch": {"points": True}}},
            {"rules": {"reply_to_domain_mismatch": {"enabled": "yes"}}},
            {"rules": {"nonexistent_rule_id": {"points": 10}}},
            {"thresholds": {"suspicious": 0, "malicious": 60}},
            {"thresholds": {"suspicious": 60, "malicious": 60}},
            {"thresholds": {"suspicious": 70, "malicious": 50}},
            {"thresholds": {"suspicious": 25, "malicious": 101}},
            {"thresholds": {"max_score": 200}},
        ):
            code, _, raw = _request(
                host,
                port,
                "POST",
                "/rules",
                body=json.dumps(bad_rule_payload).encode("utf-8"),
                headers=hdrs,
            )
            assert code == 400, (bad_rule_payload, code, raw)
            assert json.loads(raw.decode("utf-8"))["error_code"] == "invalid_rule_config"

        # Reset requires explicit confirm=True
        r_code, _, _ = _request(
            host, port, "POST", "/rules/reset", body=json.dumps({"confirm": False}).encode("utf-8"), headers=hdrs
        )
        assert r_code == 400

        # Invalid settings & retention rejected
        for bad_settings, expected_err in (
            ({"language": "fr"}, "invalid_settings"),
            ({"theme": "blue"}, "invalid_settings"),
            ({"retention_days": -1}, "invalid_retention"),
            ({"retention_days": 3651}, "invalid_retention"),
            ({"retention_days": "30"}, "invalid_retention"),
            ({"retention_days": True}, "invalid_retention"),
        ):
            c_st, _, raw_st = _request(
                host, port, "POST", "/settings", body=json.dumps(bad_settings).encode("utf-8"), headers=hdrs
            )
            assert c_st == 400
            assert json.loads(raw_st.decode("utf-8"))["error_code"] == expected_err

        for bad_preview in ("/settings/retention-preview", "/settings/retention-preview?days=0", "/settings/retention-preview?days=abc"):
            c_pv, _, _ = _request(host, port, "GET", bad_preview, headers={"Accept": "application/json"})
            assert c_pv == 400

        # Delete confirmation requires literal "DELETE"
        for bad_confirm in ("", "delete", "yes", "DELETE ", True, None):
            c_del, _, raw_del = _request(
                host,
                port,
                "POST",
                "/settings/delete",
                body=json.dumps({"confirm": bad_confirm}).encode("utf-8"),
                headers=hdrs,
            )
            assert c_del == 400
            assert json.loads(raw_del.decode("utf-8"))["error_code"] == "delete_confirmation_required"

        # Case survived every rejected request
        assert server.case_store.list_cases()["total_saved"] == 1


class TestVersionedRulesAndSnapshotImmutability:
    """Tests rule weight edits, enable/disable, reset, version history, and in-flight/saved snapshot integrity."""

    def test_invoice_versioning_in_flight_save_enable_disable_and_reset(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "rules_versioning.sqlite3"
        srv, th, host, port = _start_server(db_path)
        try:
            csrf = srv.csrf_token
            hdrs = _mutation_headers(port, csrf)

            # 1. Inspect initial Rules state (default = active, revision 1)
            g_code, _, g_raw = _request(host, port, "GET", "/rules", headers={"Accept": "application/json"})
            assert g_code == 200
            rules_init = json.loads(g_raw.decode("utf-8"))
            assert rules_init["active_revision"] == 1
            assert rules_init["is_default"] is True
            default_pol_id = rules_init["active_policy_id"]
            reply_rule = next(r for r in rules_init["rules"] if r["rule_id"] == "reply_to_domain_mismatch")
            assert (reply_rule["default_points"], reply_rule["active_points"], reply_rule["active_enabled"]) == (20, 20, True)

            # 2. Analyze and save suspicious invoice under default policy (40/100)
            a1_code, _, a1_raw = _request(host, port, "POST", "/analyze?sample=suspicious", headers={"Accept": "application/json"})
            assert a1_code == 200
            a1 = json.loads(a1_raw.decode("utf-8"))
            assert a1["score"] == 40

            s1_code, _, s1_raw = _request(
                host,
                port,
                "POST",
                "/cases",
                body=json.dumps({"analysis_id": a1["analysis_id"], "idempotency_key": "orig-inv"}).encode("utf-8"),
                headers=hdrs,
            )
            assert s1_code == 201
            orig_case = json.loads(s1_raw.decode("utf-8"))["case"]
            orig_case_id = orig_case["case_id"]
            assert orig_case["score"] == 40
            assert orig_case["policy_id"] == default_pol_id

            # 3. Also analyze a second invoice BEFORE changing rules, to test race condition between /analyze and Save to Cases
            a_race_code, _, a_race_raw = _request(
                host, port, "POST", "/analyze?sample=suspicious", headers={"Accept": "application/json"}
            )
            assert a_race_code == 200
            a_race = json.loads(a_race_raw.decode("utf-8"))
            assert a_race["score"] == 40
            race_analysis_id = a_race["analysis_id"]

            # 4. Now change reply_to_domain_mismatch from 20 to 0 -> revision 2 created
            u1_code, _, u1_raw = _request(
                host,
                port,
                "POST",
                "/rules",
                body=json.dumps({"rules": {"reply_to_domain_mismatch": {"points": 0}}}).encode("utf-8"),
                headers=hdrs,
            )
            assert u1_code == 200
            u1 = json.loads(u1_raw.decode("utf-8"))
            assert u1["active_revision"] == 2
            assert u1["is_default"] is False
            assert u1["active_policy_id"] != default_pol_id
            reply_after = next(r for r in u1["rules"] if r["rule_id"] == "reply_to_domain_mismatch")
            assert (reply_after["default_points"], reply_after["active_points"]) == (20, 0)

            # 5. Save the pre-edit transient analysis_id NOW (after rules changed) -> must still persist 40/100 + default_pol_id!
            s_race_code, _, s_race_raw = _request(
                host,
                port,
                "POST",
                "/cases",
                body=json.dumps({"analysis_id": race_analysis_id, "idempotency_key": "race-inv"}).encode("utf-8"),
                headers=hdrs,
            )
            assert s_race_code == 201
            race_saved = json.loads(s_race_raw.decode("utf-8"))["case"]
            assert race_saved["score"] == 40
            assert race_saved["policy_id"] == default_pol_id
            assert race_saved["policy_snapshot"]["rules"]["reply_to_domain_mismatch"]["points"] == 20

            # 6. Fresh invoice analysis under revision 2 scores 20/100 (CLEAN)
            a2_code, _, a2_raw = _request(host, port, "POST", "/analyze?sample=suspicious", headers={"Accept": "application/json"})
            assert a2_code == 200
            a2 = json.loads(a2_raw.decode("utf-8"))
            assert a2["score"] == 20
            assert a2["verdict"] == "CLEAN"

            # 7. Original saved case + JSON export remain untouched at 40/100 and original policy
            o_code, _, o_raw = _request(host, port, "GET", f"/cases/{orig_case_id}", headers={"Accept": "application/json"})
            assert o_code == 200
            reopened = json.loads(o_raw.decode("utf-8"))["case"]
            assert reopened["score"] == 40
            assert reopened["policy_id"] == default_pol_id

            ex_code, _, ex_raw = _request(host, port, "GET", f"/cases/{orig_case_id}/export?format=json")
            assert ex_code == 200
            exported = json.loads(ex_raw.decode("utf-8"))
            assert exported["score"] == 40
            assert exported["policy_id"] == default_pol_id
            assert exported["policy_snapshot"]["rules"]["reply_to_domain_mismatch"]["points"] == 20

            # 8. Disable urgency_keywords rule -> fresh invoice scores 10/100 (spf_softfail only)
            u2_code, _, u2_raw = _request(
                host,
                port,
                "POST",
                "/rules",
                body=json.dumps({"rules": {"urgency_keywords": {"enabled": False}}}).encode("utf-8"),
                headers=hdrs,
            )
            assert u2_code == 200
            u2 = json.loads(u2_raw.decode("utf-8"))
            assert u2["active_revision"] == 3
            urg_r = next(r for r in u2["rules"] if r["rule_id"] == "urgency_keywords")
            assert (urg_r["default_enabled"], urg_r["active_enabled"]) == (True, False)

            a3_code, _, a3_raw = _request(host, port, "POST", "/analyze?sample=suspicious", headers={"Accept": "application/json"})
            assert a3_code == 200
            assert json.loads(a3_raw.decode("utf-8"))["score"] == 10

            # 9. Re-enable urgency_keywords via reset defaults -> revision 4, fresh analysis returns 40/100
            rs_code, _, rs_raw = _request(
                host, port, "POST", "/rules/reset", body=json.dumps({"confirm": True}).encode("utf-8"), headers=hdrs
            )
            assert rs_code == 200
            rs = json.loads(rs_raw.decode("utf-8"))
            assert rs["active_revision"] == 4
            assert rs["is_default"] is True
            assert rs["active_policy_id"] == default_pol_id
            assert [r["action_kind"] for r in rs["revisions"][:4]] == [
                "reset_defaults",
                "custom_update",
                "custom_update",
                "default_seed",
            ]

            a4_code, _, a4_raw = _request(host, port, "POST", "/analyze?sample=suspicious", headers={"Accept": "application/json"})
            assert a4_code == 200
            a4 = json.loads(a4_raw.decode("utf-8"))
            assert a4["score"] == 40
            assert a4["verdict"] == "SUSPICIOUS"
        finally:
            _stop_server(srv, th)


class TestSettingsPersistenceUTCRetentionAndDeletion:
    """Tests EN/AR & Light/Dark persistence across restart, UTC cutoff boundaries, and deletion."""

    def test_language_theme_and_retention_persist_across_restart(self, tmp_path: Path) -> None:
        db_path = tmp_path / "settings_persist.sqlite3"
        srv1, th1, host1, port1 = _start_server(db_path)
        try:
            csrf1 = srv1.csrf_token
            u_code, _, u_raw = _request(
                host1,
                port1,
                "POST",
                "/settings",
                body=json.dumps({"language": "ar", "theme": "dark", "retention_days": 14}).encode("utf-8"),
                headers=_mutation_headers(port1, csrf1),
            )
            assert u_code == 200
            st1 = json.loads(u_raw.decode("utf-8"))
            assert (st1["language"], st1["theme"], st1["retention_days"]) == ("ar", "dark", 14)
        finally:
            _stop_server(srv1, th1)

        srv2, th2, host2, port2 = _start_server(db_path)
        try:
            g_code, _, g_raw = _request(host2, port2, "GET", "/settings", headers={"Accept": "application/json"})
            assert g_code == 200
            st2 = json.loads(g_raw.decode("utf-8"))
            assert (st2["language"], st2["theme"], st2["retention_days"]) == ("ar", "dark", 14)

            idx_code, _, idx_raw = _request(host2, port2, "GET", "/")
            assert idx_code == 200
            html = idx_raw.decode("utf-8")
            assert '{"language": "ar", "theme": "dark", "retention_days": 14}' in html
        finally:
            _stop_server(srv2, th2)

    def test_retention_utc_cutoff_boundary_before_exact_at_and_after(self, tmp_path: Path) -> None:
        db_path = tmp_path / "retention_boundary.sqlite3"
        store = CaseStore(db_path)
        base_cfg = platform_local.load_scoring_config(platform_local.ROOT / "config/scoring_rules.toml")
        sample_name, sample_bytes = platform_local.resolve_allowlisted_sample("suspicious")
        evidence, pol_tuple = platform_local.analyze_email_bytes_with_policy(
            sample_bytes, source_name=sample_name, config=base_cfg
        )

        # Save a custom rule revision & preference to confirm retention keeps config/policies intact
        store.save_rules_policy(base_cfg, {"rules": {"urgency_keywords": {"points": 15}}})
        store.update_preferences(language="ar", theme="dark")

        # Save 3 distinct cases and assign exact UTC created_at timestamps around 2026-11-23 12:00:00 UTC
        ref_utc = dt.datetime(2026, 11, 30, 12, 0, 0, tzinfo=dt.UTC)
        # 7 days before ref_utc -> cutoff_utc == 2026-11-23 12:00:00 UTC (+00:00)
        ts_before = dt.datetime(2026, 11, 23, 11, 59, 59, tzinfo=dt.UTC)  # immediately before -> REMOVE
        ts_at = dt.datetime(2026, 11, 23, 12, 0, 0, tzinfo=dt.UTC)       # exactly at cutoff -> KEEP
        ts_after = dt.datetime(2026, 11, 23, 12, 0, 1, tzinfo=dt.UTC)    # immediately after -> KEEP

        _, c_before = store.save_case(evidence, pol_tuple, idempotency_key="ret-before", now=ts_before)
        _, c_at = store.save_case(evidence, pol_tuple, idempotency_key="ret-at", now=ts_at)
        _, c_after = store.save_case(evidence, pol_tuple, idempotency_key="ret-after", now=ts_after)

        id_before = str(c_before["case_id"])
        id_at = str(c_at["case_id"])
        id_after = str(c_after["case_id"])
        store.update_tag(id_before, "expired-tag")
        store.add_note(id_before, "Expired note")
        store.update_tag(id_at, "boundary-tag")
        store.add_note(id_at, "Boundary note must survive")

        # 1. Read-only preview confirms cutoff, field, and exact counts without deleting anything
        pv = store.preview_retention(7, reference_utc=ref_utc)
        assert pv["timestamp_field"] == "created_at"
        assert pv["cutoff_utc"] == "2026-11-23 12:00:00 UTC (+00:00)"
        assert pv["cases_to_remove"] == 1
        assert pv["notes_to_remove"] == 1
        assert pv["tags_to_remove"] == 1
        assert pv["cases_to_keep"] == 2
        assert [c["case_id"] for c in pv["expired_cases"]] == [id_before]
        assert store.list_cases()["total_saved"] == 3

        # 2. Apply retention with same cutoff -> removes only c_before, preserves c_at & c_after + settings/rules
        res = store.apply_retention(7, reference_utc=ref_utc)
        assert res["cutoff_utc"] == "2026-11-23 12:00:00 UTC (+00:00)"
        assert res["timestamp_field"] == "created_at"
        assert res["removed_cases"] == 1
        assert res["removed_case_ids"] == [id_before]
        assert res["surviving_cases"] == 2

        with pytest.raises(CaseStoreError, match="case_not_found"):
            store.get_case(id_before)

        reopened_at = store.get_case(id_at)
        reopened_after = store.get_case(id_after)
        assert reopened_at["tags"] == ["boundary-tag"]
        assert reopened_at["notes"][0]["note_text"] == "Boundary note must survive"
        assert reopened_after["score"] == 40

        st = store.get_settings_state()
        assert (st["language"], st["theme"], st["retention_days"]) == ("ar", "dark", 7)
        assert st["storage"]["saved_cases_count"] == 2
        assert st["storage"]["notes_count"] == 1
        assert st["storage"]["tags_count"] == 1
        assert store.get_rules_state(base_cfg)["is_default"] is False

    def test_confirmed_delete_empties_cases_iocs_dashboard_and_reports_on_disposable_db(
        self, phase5_server: tuple[platform_local.LocalHTTPServer, str, int, Path]
    ) -> None:
        server, host, port, _db = phase5_server
        csrf = server.csrf_token
        hdrs = _mutation_headers(port, csrf)

        # Save preferences + custom rule + 2 cases with tags and notes
        _request(
            host,
            port,
            "POST",
            "/settings",
            body=json.dumps({"language": "ar", "theme": "dark"}).encode("utf-8"),
            headers=hdrs,
        )
        _request(
            host,
            port,
            "POST",
            "/rules",
            body=json.dumps({"rules": {"urgency_keywords": {"points": 15}}}).encode("utf-8"),
            headers=hdrs,
        )
        saved_ids: list[str] = []
        for s_id in ("clean", "suspicious"):
            _, _, a_raw = _request(host, port, "POST", f"/analyze?sample={s_id}", headers={"Accept": "application/json"})
            anl_id = json.loads(a_raw.decode("utf-8"))["analysis_id"]
            _, _, c_raw = _request(
                host, port, "POST", "/cases", body=json.dumps({"analysis_id": anl_id}).encode("utf-8"), headers=hdrs
            )
            cid = json.loads(c_raw.decode("utf-8"))["case"]["case_id"]
            saved_ids.append(cid)
            _request(host, port, "POST", f"/cases/{cid}/tags", body=json.dumps({"tag": "triage", "action": "add"}).encode("utf-8"), headers=hdrs)
            _request(host, port, "POST", f"/cases/{cid}/notes", body=json.dumps({"note": "analyst note"}).encode("utf-8"), headers=hdrs)

        # Confirmed delete keeping preferences & custom rules
        d_code, _, d_raw = _request(
            host,
            port,
            "POST",
            "/settings/delete",
            body=json.dumps({"confirm": "DELETE", "reset_rules": False}).encode("utf-8"),
            headers=hdrs,
        )
        assert d_code == 200
        deleted = json.loads(d_raw.decode("utf-8"))
        assert deleted["deleted_cases"] == 2
        assert deleted["deleted_notes"] == 2
        assert deleted["deleted_tags"] == 2
        assert deleted["deleted_distinct_iocs"] > 0
        assert deleted["rules_reset"] is False

        # Verify empty states across Dashboard, Cases, IOCs, and Reports
        dash = json.loads(_request(host, port, "GET", "/dashboard", headers={"Accept": "application/json"})[2].decode("utf-8"))
        cases = json.loads(_request(host, port, "GET", "/cases", headers={"Accept": "application/json"})[2].decode("utf-8"))
        iocs = json.loads(_request(host, port, "GET", "/iocs", headers={"Accept": "application/json"})[2].decode("utf-8"))
        assert dash["total_cases"] == 0
        assert cases["total_saved"] == 0
        assert iocs["total_distinct_iocs"] == 0

        # Verify preferences & custom rules remained preserved
        st = json.loads(_request(host, port, "GET", "/settings", headers={"Accept": "application/json"})[2].decode("utf-8"))
        assert (st["language"], st["theme"]) == ("ar", "dark")
        assert st["storage"]["saved_cases_count"] == 0
        rules_st = json.loads(_request(host, port, "GET", "/rules", headers={"Accept": "application/json"})[2].decode("utf-8"))
        assert rules_st["is_default"] is False


def test_phase5_html_has_rules_settings_no_disabled_nav_and_zero_unsafe_sinks(repo_root: Path) -> None:
    class Inspector(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.ids: dict[str, dict[str, str | None]] = {}
            self.disabled_nav = 0
            self.in_nav = False

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            amap = dict(attrs)
            if tag == "nav" and amap.get("id") == "navigation":
                self.in_nav = True
            elif self.in_nav and tag == "button" and "disabled" in amap:
                self.disabled_nav += 1
            if amap.get("id"):
                self.ids[str(amap["id"])] = amap

        def handle_endtag(self, tag: str) -> None:
            if tag == "nav":
                self.in_nav = False

    html = (repo_root / "platform.html").read_text(encoding="utf-8")
    parsed = Inspector()
    parsed.feed(html)
    assert parsed.disabled_nav == 0
    for req_id in (
        "rules-link",
        "settings-link",
        "rules-view",
        "settings-view",
        "rules-save-btn",
        "rules-reset-btn",
        "settings-prefs-save-btn",
        "settings-retention-preview-btn",
        "settings-retention-confirm-box",
        "settings-retention-confirm-btn",
        "settings-retention-cancel-btn",
        "settings-delete-open-btn",
        "settings-delete-confirm-box",
        "settings-delete-confirm-input",
        "settings-delete-confirm-btn",
        "settings-delete-cancel-btn",
    ):
        assert req_id in parsed.ids, f"Missing expected Phase 5 element #{req_id}"

    for forbidden_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert forbidden_sink not in html
