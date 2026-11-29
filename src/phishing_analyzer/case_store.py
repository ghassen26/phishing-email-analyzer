"""SQLite persistence layer for offline phishing triage cases and scoring-policy snapshots.

Security & Integrity Guarantees
-------------------------------
1. **Numbered Schema Migrations**:
   Applies sequential SQLite migrations inside explicit `BEGIN IMMEDIATE` transactions with
   automatic rollback on failure.
2. **Server-Generated Identifiers & Parameterized SQL**:
   Generates unpredictable `CASE-YYYYMMDD-XXXXXXXX`, `NOTE-XXXXXXXXXXXX`, and `POL-XXXXXXXXXXXX`
   identifiers on the server. Every query uses `?` parameter binding and escaped `LIKE` patterns.
3. **Zero Raw Uploads or Attachment Bytes**:
   Persists structured evidence JSON and scoring-policy snapshots only; rejects payloads
   containing raw binary `bytes` or attachment `payload` fields.
4. **Idempotent Retry Protection**:
   Deduplicates repeated case-save requests via a unique `idempotency_key` index inside an
   atomic write transaction so retries never create duplicate cases.
"""

from __future__ import annotations

from collections.abc import Callable
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading

from phishing_analyzer.config import ScoringConfig
from phishing_analyzer.extractor import defang_domain
from phishing_analyzer.report import redact_sensitive_strings

VALID_CASE_STATUSES: tuple[str, ...] = ("New", "In review", "Closed")
VALID_VERDICTS: frozenset[str] = frozenset({"CLEAN", "SUSPICIOUS", "MALICIOUS"})
CASE_ID_RE = re.compile(r"^CASE-\d{8}-[0-9A-F]{8}$")

MAX_TAG_LENGTH = 40
MAX_TAGS_PER_CASE = 20
MAX_NOTE_LENGTH = 4000


class CaseStoreError(ValueError):
    """Structured case-store validation or lookup error carrying an error code and HTTP status."""

    def __init__(self, error_code: str, http_status: int = 400) -> None:
        super().__init__(error_code)
        self.error_code = error_code
        self.http_status = http_status


def _utc_now_str(ts: dt.datetime | None = None) -> str:
    active = (ts or dt.datetime.now(dt.UTC)).astimezone(dt.UTC)
    return active.strftime("%Y-%m-%d %H:%M:%S UTC (+00:00)")


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def serialize_policy_snapshot(
    config: ScoringConfig,
    *,
    trusted_authserv_ids: tuple[str, ...] = (),
) -> tuple[str, str, dict[str, object]]:
    """Build a deterministic scoring-policy snapshot `(policy_id, policy_hash, snapshot_dict)`."""
    snapshot: dict[str, object] = {
        "thresholds": {
            "suspicious": config.thresholds.suspicious,
            "malicious": config.thresholds.malicious,
            "max_score": config.thresholds.max_score,
        },
        "overrides": {
            "enabled": config.overrides.enabled,
            "vt_attachment_malicious_min_engines": (
                config.overrides.vt_attachment_malicious_min_engines
            ),
            "vt_url_or_domain_malicious_min_engines": (
                config.overrides.vt_url_or_domain_malicious_min_engines
            ),
        },
        "virustotal": {
            "malicious_high_min_engines": config.virustotal.malicious_high_min_engines,
            "malicious_low_min_engines": config.virustotal.malicious_low_min_engines,
            "suspicious_min_engines": config.virustotal.suspicious_min_engines,
            "max_lookups_per_email": config.virustotal.max_lookups_per_email,
        },
        "trusted_authserv_ids": [defang_domain(item) for item in trusted_authserv_ids],
        "rules": {
            rule_id: {
                "points": rule_def.points,
                "enabled": rule_def.enabled,
                "category": rule_def.category,
                "description": rule_def.description,
                "force_verdict": (
                    str(rule_def.force_verdict) if rule_def.force_verdict is not None else None
                ),
            }
            for rule_id, rule_def in sorted(config.rules.items())
        },
    }
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    policy_id = f"POL-{digest[:12].upper()}"
    return policy_id, digest, snapshot


def _assert_no_raw_bytes_in_evidence(obj: object) -> None:
    """Defense-in-depth guard ensuring raw upload or attachment bytes never enter SQLite."""
    if isinstance(obj, (bytes, bytearray, memoryview)):
        raise CaseStoreError("raw_bytes_forbidden", 400)
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("raw_bytes", "raw_upload", "payload"):
                raise CaseStoreError("raw_bytes_forbidden", 400)
            _assert_no_raw_bytes_in_evidence(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _assert_no_raw_bytes_in_evidence(item)


def _migration_001_initial_cases_and_policies(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scoring_policies (
            policy_id TEXT PRIMARY KEY,
            policy_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            snapshot_json TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            analyzed_at TEXT NOT NULL,
            filename TEXT NOT NULL,
            source_format TEXT NOT NULL,
            verdict TEXT NOT NULL CHECK (verdict IN ('CLEAN', 'SUSPICIOUS', 'MALICIOUS')),
            verdict_label TEXT NOT NULL,
            score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
            raw_score INTEGER NOT NULL CHECK (raw_score >= 0),
            max_score INTEGER NOT NULL CHECK (max_score > 0),
            status TEXT NOT NULL DEFAULT 'New' CHECK (status IN ('New', 'In review', 'Closed')),
            sender_display TEXT NOT NULL DEFAULT '',
            sender_address TEXT NOT NULL DEFAULT '',
            subject TEXT NOT NULL DEFAULT '',
            policy_id TEXT NOT NULL REFERENCES scoring_policies(policy_id),
            policy_snapshot_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cases_created_at ON cases(created_at DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cases_verdict ON cases(verdict)")


def _migration_002_tags_notes_iocs_and_idempotency(conn: sqlite3.Connection) -> None:
    cols = {
        str(row[1])
        for row in conn.execute("PRAGMA table_info(cases)").fetchall()
    }
    if "idempotency_key" not in cols:
        conn.execute("ALTER TABLE cases ADD COLUMN idempotency_key TEXT")
    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_cases_idempotency_key
        ON cases(idempotency_key)
        WHERE idempotency_key IS NOT NULL
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS case_tags (
            case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
            tag_normalized TEXT NOT NULL,
            tag_label TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (case_id, tag_normalized)
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_case_tags_norm ON case_tags(tag_normalized)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS case_notes (
            note_id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
            note_text TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_case_notes_case_id ON case_notes(case_id, created_at ASC)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS case_iocs (
            case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
            ioc_type TEXT NOT NULL,
            ioc_value_defanged TEXT NOT NULL,
            PRIMARY KEY (case_id, ioc_type, ioc_value_defanged)
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_case_iocs_value ON case_iocs(ioc_value_defanged)")


MIGRATIONS: tuple[tuple[int, str, Callable[[sqlite3.Connection], None]], ...] = (
    (1, "001_initial_cases_and_policies", _migration_001_initial_cases_and_policies),
    (2, "002_tags_notes_iocs_and_idempotency", _migration_002_tags_notes_iocs_and_idempotency),
)

LATEST_SCHEMA_VERSION: int = MIGRATIONS[-1][0]


class CaseStore:
    """Thread-safe SQLite store for saved phishing triage cases."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        target_version: int = LATEST_SCHEMA_VERSION,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.migrate(target_version=target_version)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA journal_mode = WAL")
        return conn

    def migrate(self, *, target_version: int = LATEST_SCHEMA_VERSION) -> int:
        """Apply pending numbered migrations up to `target_version` transactionally."""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version INTEGER PRIMARY KEY,
                        name TEXT NOT NULL,
                        applied_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                conn.close()
                raise

            try:
                applied = {
                    int(row["version"])
                    for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
                }
                for version, name, fn in MIGRATIONS:
                    if version > target_version or version in applied:
                        continue
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        fn(conn)
                        conn.execute(
                            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                            (version, name, _utc_now_str()),
                        )
                        conn.execute("COMMIT")
                        applied.add(version)
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
                return max(applied) if applied else 0
            finally:
                conn.close()

    def current_schema_version(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
                return int(row["v"]) if row and row["v"] is not None else 0
            finally:
                conn.close()

    def _generate_unique_case_id(self, conn: sqlite3.Connection, now: dt.datetime) -> str:
        date_part = now.strftime("%Y%m%d")
        for _ in range(16):
            candidate = f"CASE-{date_part}-{secrets.token_hex(4).upper()}"
            exists = conn.execute(
                "SELECT 1 FROM cases WHERE case_id = ?", (candidate,)
            ).fetchone()
            if exists is None:
                return candidate
        raise RuntimeError("Unable to allocate unique case_id")

    @staticmethod
    def _extract_indexable_iocs(evidence: dict[str, object]) -> list[tuple[str, str]]:
        iocs = evidence.get("iocs")
        if not isinstance(iocs, dict):
            return []
        collected: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()

        def _add(ioc_type: str, val: object) -> None:
            text = str(val or "").strip()
            if text and (ioc_type, text) not in seen:
                seen.add((ioc_type, text))
                collected.append((ioc_type, text))

        for link in iocs.get("urls", []) if isinstance(iocs.get("urls"), list) else []:
            if isinstance(link, dict):
                _add("url", link.get("url_defanged"))
        for dom in iocs.get("domains", []) if isinstance(iocs.get("domains"), list) else []:
            _add("domain", dom)
        for ip_obj in iocs.get("ips", []) if isinstance(iocs.get("ips"), list) else []:
            if isinstance(ip_obj, dict):
                _add("ip", ip_obj.get("ip_defanged"))
        for att in iocs.get("attachments", []) if isinstance(iocs.get("attachments"), list) else []:
            if isinstance(att, dict):
                _add("sha256", att.get("sha256"))
                _add("attachment_name", att.get("filename"))
        return collected

    def _assemble_case_detail(self, conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, object]:
        case_id = str(row["case_id"])
        tags = [
            str(t["tag_label"])
            for t in conn.execute(
                "SELECT tag_label FROM case_tags WHERE case_id = ? ORDER BY rowid ASC",
                (case_id,),
            ).fetchall()
        ]
        notes = [
            {
                "note_id": str(n["note_id"]),
                "note_text": str(n["note_text"]),
                "created_at": str(n["created_at"]),
            }
            for n in conn.execute(
                "SELECT note_id, note_text, created_at FROM case_notes WHERE case_id = ? ORDER BY created_at ASC, rowid ASC",
                (case_id,),
            ).fetchall()
        ]
        return {
            "case_id": case_id,
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "analyzed_at": str(row["analyzed_at"]),
            "filename": str(row["filename"]),
            "source_format": str(row["source_format"]),
            "verdict": str(row["verdict"]),
            "verdict_label": str(row["verdict_label"]),
            "score": int(row["score"]),
            "raw_score": int(row["raw_score"]),
            "max_score": int(row["max_score"]),
            "status": str(row["status"]),
            "sender_display": str(row["sender_display"]),
            "sender_address": str(row["sender_address"]),
            "subject": str(row["subject"]),
            "policy_id": str(row["policy_id"]),
            "policy_snapshot": json.loads(str(row["policy_snapshot_json"])),
            "evidence": json.loads(str(row["evidence_json"])),
            "tags": tags,
            "notes": notes,
            "note_count": len(notes),
        }

    def get_by_idempotency_key(self, idempotency_key: str) -> dict[str, object] | None:
        key = idempotency_key.strip()
        if not key:
            return None
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM cases WHERE idempotency_key = ?", (key,)
                ).fetchone()
                return self._assemble_case_detail(conn, row) if row is not None else None
            finally:
                conn.close()

    def save_case(
        self,
        evidence: dict[str, object],
        policy_snapshot_tuple: tuple[str, str, dict[str, object]],
        *,
        idempotency_key: str | None = None,
        now: dt.datetime | None = None,
        before_commit_hook: Callable[[sqlite3.Connection], None] | None = None,
    ) -> tuple[bool, dict[str, object]]:
        """Persist a case transactionally. Returns `(created, case_detail)`.

        If `idempotency_key` already exists, returns `(False, existing_case)` without duplicating.
        """
        _assert_no_raw_bytes_in_evidence(evidence)
        policy_id, policy_hash, policy_dict = policy_snapshot_tuple
        _assert_no_raw_bytes_in_evidence(policy_dict)

        clean_idem = idempotency_key.strip()[:128] if idempotency_key and idempotency_key.strip() else None
        verdict = str(evidence.get("verdict", "")).upper()
        if verdict not in VALID_VERDICTS:
            raise CaseStoreError("invalid_evidence", 400)

        score = int(evidence.get("score", 0))  # type: ignore[arg-type]
        raw_score = int(evidence.get("raw_score", 0))  # type: ignore[arg-type]
        max_score = int(evidence.get("max_score", 100))  # type: ignore[arg-type]
        filename = str(evidence.get("filename") or "uploaded_email.eml")[:160]
        source_format = str(evidence.get("source_format") or "unknown")[:32]
        analyzed_at = str(evidence.get("analyzed_at") or _utc_now_str(now))
        verdict_label = str(evidence.get("verdict_label") or verdict)

        hdrs = evidence.get("headers") if isinstance(evidence.get("headers"), dict) else {}
        assert isinstance(hdrs, dict)
        from_obj = hdrs.get("from_addr") if isinstance(hdrs.get("from_addr"), dict) else {}
        assert isinstance(from_obj, dict)
        sender_display = str(from_obj.get("display_name") or "")[:200]
        sender_address = str(from_obj.get("address_defanged") or "")[:200]
        subject = str(hdrs.get("subject") or "")[:300]

        policy_json = json.dumps(policy_dict, ensure_ascii=False, sort_keys=True)
        stored_evidence = {k: v for k, v in evidence.items() if k != "analysis_id"}
        evidence_json = json.dumps(stored_evidence, ensure_ascii=False)
        ioc_rows = self._extract_indexable_iocs(stored_evidence)

        ts_dt = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC)
        ts_str = _utc_now_str(ts_dt)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                if clean_idem is not None:
                    existing = conn.execute(
                        "SELECT * FROM cases WHERE idempotency_key = ?",
                        (clean_idem,),
                    ).fetchone()
                    if existing is not None:
                        detail = self._assemble_case_detail(conn, existing)
                        conn.execute("COMMIT")
                        return False, detail

                conn.execute(
                    """
                    INSERT OR IGNORE INTO scoring_policies (policy_id, policy_hash, created_at, snapshot_json)
                    VALUES (?, ?, ?, ?)
                    """,
                    (policy_id, policy_hash, ts_str, policy_json),
                )
                pol_row = conn.execute(
                    "SELECT policy_id FROM scoring_policies WHERE policy_hash = ?",
                    (policy_hash,),
                ).fetchone()
                effective_policy_id = str(pol_row["policy_id"]) if pol_row else policy_id

                case_id = self._generate_unique_case_id(conn, ts_dt)
                conn.execute(
                    """
                    INSERT INTO cases (
                        case_id, created_at, updated_at, analyzed_at, filename, source_format,
                        verdict, verdict_label, score, raw_score, max_score, status,
                        sender_display, sender_address, subject, policy_id,
                        policy_snapshot_json, evidence_json, idempotency_key
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New', ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        case_id,
                        ts_str,
                        ts_str,
                        analyzed_at,
                        filename,
                        source_format,
                        verdict,
                        verdict_label,
                        score,
                        raw_score,
                        max_score,
                        sender_display,
                        sender_address,
                        subject,
                        effective_policy_id,
                        policy_json,
                        evidence_json,
                        clean_idem,
                    ),
                )
                for ioc_type, ioc_val in ioc_rows:
                    conn.execute(
                        "INSERT OR IGNORE INTO case_iocs (case_id, ioc_type, ioc_value_defanged) VALUES (?, ?, ?)",
                        (case_id, ioc_type, ioc_val),
                    )
                if before_commit_hook is not None:
                    before_commit_hook(conn)
                row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
                assert row is not None
                detail = self._assemble_case_detail(conn, row)
                conn.execute("COMMIT")
                return True, detail
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def get_case(self, case_id: str) -> dict[str, object]:
        clean_id = case_id.strip()
        if not CASE_ID_RE.match(clean_id):
            raise CaseStoreError("case_not_found", 404)
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM cases WHERE case_id = ?", (clean_id,)
                ).fetchone()
                if row is None:
                    raise CaseStoreError("case_not_found", 404)
                return self._assemble_case_detail(conn, row)
            finally:
                conn.close()

    def list_cases(
        self,
        *,
        query: str = "",
        status: str = "",
        verdict: str = "",
        tag: str = "",
    ) -> dict[str, object]:
        q = query.strip()
        st = status.strip()
        vd = verdict.strip().upper()
        tg = tag.strip().lower()

        if st and st not in VALID_CASE_STATUSES:
            raise CaseStoreError("invalid_status", 400)
        if vd and vd not in VALID_VERDICTS:
            raise CaseStoreError("invalid_verdict", 400)

        where_clauses: list[str] = []
        params: list[object] = []

        if st:
            where_clauses.append("c.status = ?")
            params.append(st)
        if vd:
            where_clauses.append("c.verdict = ?")
            params.append(vd)
        if tg:
            where_clauses.append(
                "EXISTS (SELECT 1 FROM case_tags ct WHERE ct.case_id = c.case_id AND ct.tag_normalized = ?)"
            )
            params.append(tg)
        if q:
            like_pat = f"%{_escape_like(q)}%"
            where_clauses.append(
                """(
                    c.case_id LIKE ? ESCAPE '\\'
                    OR c.filename LIKE ? ESCAPE '\\'
                    OR c.subject LIKE ? ESCAPE '\\'
                    OR c.sender_display LIKE ? ESCAPE '\\'
                    OR c.sender_address LIKE ? ESCAPE '\\'
                    OR EXISTS (
                        SELECT 1 FROM case_tags qt
                        WHERE qt.case_id = c.case_id AND qt.tag_label LIKE ? ESCAPE '\\'
                    )
                    OR EXISTS (
                        SELECT 1 FROM case_notes qn
                        WHERE qn.case_id = c.case_id AND qn.note_text LIKE ? ESCAPE '\\'
                    )
                    OR EXISTS (
                        SELECT 1 FROM case_iocs qi
                        WHERE qi.case_id = c.case_id AND qi.ioc_value_defanged LIKE ? ESCAPE '\\'
                    )
                )"""
            )
            params.extend([like_pat] * 8)

        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        with self._lock:
            conn = self._connect()
            try:
                total_row = conn.execute("SELECT COUNT(*) AS cnt FROM cases").fetchone()
                total_saved = int(total_row["cnt"]) if total_row else 0

                all_tags = [
                    str(r["tag_label"])
                    for r in conn.execute(
                        """
                        SELECT MIN(tag_label) AS tag_label
                        FROM case_tags
                        GROUP BY tag_normalized
                        ORDER BY tag_normalized ASC
                        """
                    ).fetchall()
                ]

                rows = conn.execute(
                    f"""
                    SELECT
                        c.case_id, c.created_at, c.updated_at, c.analyzed_at,
                        c.filename, c.source_format, c.verdict, c.verdict_label,
                        c.score, c.raw_score, c.max_score, c.status,
                        c.sender_display, c.sender_address, c.subject, c.policy_id,
                        (SELECT COUNT(*) FROM case_notes cn WHERE cn.case_id = c.case_id) AS note_count
                    FROM cases c
                    {where_sql}
                    ORDER BY c.created_at DESC, c.rowid DESC
                    """,
                    tuple(params),
                ).fetchall()

                summaries: list[dict[str, object]] = []
                for row in rows:
                    cid = str(row["case_id"])
                    tags = [
                        str(tr["tag_label"])
                        for tr in conn.execute(
                            "SELECT tag_label FROM case_tags WHERE case_id = ? ORDER BY rowid ASC",
                            (cid,),
                        ).fetchall()
                    ]
                    summaries.append({
                        "case_id": cid,
                        "created_at": str(row["created_at"]),
                        "updated_at": str(row["updated_at"]),
                        "analyzed_at": str(row["analyzed_at"]),
                        "filename": str(row["filename"]),
                        "source_format": str(row["source_format"]),
                        "verdict": str(row["verdict"]),
                        "verdict_label": str(row["verdict_label"]),
                        "score": int(row["score"]),
                        "raw_score": int(row["raw_score"]),
                        "max_score": int(row["max_score"]),
                        "status": str(row["status"]),
                        "sender_display": str(row["sender_display"]),
                        "sender_address": str(row["sender_address"]),
                        "subject": str(row["subject"]),
                        "policy_id": str(row["policy_id"]),
                        "tags": tags,
                        "note_count": int(row["note_count"]),
                    })

                return {
                    "total_saved": total_saved,
                    "matched_count": len(summaries),
                    "available_tags": all_tags,
                    "cases": summaries,
                }
            finally:
                conn.close()

    def update_status(self, case_id: str, new_status: str) -> dict[str, object]:
        clean_id = case_id.strip()
        if not CASE_ID_RE.match(clean_id):
            raise CaseStoreError("case_not_found", 404)
        status_clean = new_status.strip()
        if status_clean not in VALID_CASE_STATUSES:
            raise CaseStoreError("invalid_status", 400)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT 1 FROM cases WHERE case_id = ?", (clean_id,)
                ).fetchone()
                if existing is None:
                    conn.execute("ROLLBACK")
                    raise CaseStoreError("case_not_found", 404)
                conn.execute(
                    "UPDATE cases SET status = ?, updated_at = ? WHERE case_id = ?",
                    (status_clean, _utc_now_str(), clean_id),
                )
                row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (clean_id,)).fetchone()
                assert row is not None
                detail = self._assemble_case_detail(conn, row)
                conn.execute("COMMIT")
                return detail
            except CaseStoreError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def update_tag(
        self,
        case_id: str,
        raw_tag: str,
        *,
        action: str = "add",
        secrets_to_redact: tuple[str, ...] = (),
    ) -> dict[str, object]:
        clean_id = case_id.strip()
        if not CASE_ID_RE.match(clean_id):
            raise CaseStoreError("case_not_found", 404)
        act = action.strip().lower()
        if act not in ("add", "remove"):
            raise CaseStoreError("invalid_tag", 400)

        cleaned = "".join(ch for ch in raw_tag if ch >= " " and ch != "\x7f").strip()
        cleaned = " ".join(cleaned.split())
        cleaned = redact_sensitive_strings(cleaned, secrets_to_redact)
        if not cleaned or len(cleaned) > MAX_TAG_LENGTH:
            raise CaseStoreError("invalid_tag", 400)
        norm = cleaned.lower()

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT 1 FROM cases WHERE case_id = ?", (clean_id,)
                ).fetchone()
                if existing is None:
                    conn.execute("ROLLBACK")
                    raise CaseStoreError("case_not_found", 404)

                now_str = _utc_now_str()
                if act == "add":
                    cnt_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM case_tags WHERE case_id = ?", (clean_id,)
                    ).fetchone()
                    already = conn.execute(
                        "SELECT 1 FROM case_tags WHERE case_id = ? AND tag_normalized = ?",
                        (clean_id, norm),
                    ).fetchone()
                    if already is None and cnt_row is not None and int(cnt_row["cnt"]) >= MAX_TAGS_PER_CASE:
                        conn.execute("ROLLBACK")
                        raise CaseStoreError("too_many_tags", 400)
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO case_tags (case_id, tag_normalized, tag_label, created_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (clean_id, norm, cleaned, now_str),
                    )
                else:
                    conn.execute(
                        "DELETE FROM case_tags WHERE case_id = ? AND tag_normalized = ?",
                        (clean_id, norm),
                    )

                conn.execute(
                    "UPDATE cases SET updated_at = ? WHERE case_id = ?", (now_str, clean_id)
                )
                row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (clean_id,)).fetchone()
                assert row is not None
                detail = self._assemble_case_detail(conn, row)
                conn.execute("COMMIT")
                return detail
            except CaseStoreError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def add_note(
        self,
        case_id: str,
        raw_note: str,
        *,
        secrets_to_redact: tuple[str, ...] = (),
    ) -> tuple[dict[str, str], dict[str, object]]:
        clean_id = case_id.strip()
        if not CASE_ID_RE.match(clean_id):
            raise CaseStoreError("case_not_found", 404)

        cleaned = "".join(
            ch for ch in raw_note if ch in ("\n", "\t") or (ch >= " " and ch != "\x7f")
        ).strip()
        cleaned = redact_sensitive_strings(cleaned, secrets_to_redact)
        if not cleaned or len(cleaned) > MAX_NOTE_LENGTH:
            raise CaseStoreError("invalid_note", 400)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT 1 FROM cases WHERE case_id = ?", (clean_id,)
                ).fetchone()
                if existing is None:
                    conn.execute("ROLLBACK")
                    raise CaseStoreError("case_not_found", 404)

                now_str = _utc_now_str()
                note_id = f"NOTE-{secrets.token_hex(6).upper()}"
                conn.execute(
                    """
                    INSERT INTO case_notes (note_id, case_id, note_text, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (note_id, clean_id, cleaned, now_str),
                )
                conn.execute(
                    "UPDATE cases SET updated_at = ? WHERE case_id = ?", (now_str, clean_id)
                )
                row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (clean_id,)).fetchone()
                assert row is not None
                detail = self._assemble_case_detail(conn, row)
                conn.execute("COMMIT")
                return {"note_id": note_id, "note_text": cleaned, "created_at": now_str}, detail
            except CaseStoreError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
