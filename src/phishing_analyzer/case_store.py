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
import csv
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading

from phishing_analyzer.config import RuleDefinition, ScoringConfig, ThresholdConfig
from phishing_analyzer.extractor import defang_domain
from phishing_analyzer.report import redact_sensitive_strings

VALID_CASE_STATUSES: tuple[str, ...] = ("New", "In review", "Closed")
VALID_VERDICTS: frozenset[str] = frozenset({"CLEAN", "SUSPICIOUS", "MALICIOUS"})
CANONICAL_IOC_TYPES: tuple[str, ...] = ("url", "domain", "ip", "sha256")
CATEGORY_ORDER: dict[str, int] = {
    "authentication": 0,
    "headers": 1,
    "urls_content": 2,
    "attachments": 3,
    "threat_intel": 4,
}
MAX_RETENTION_DAYS = 3650
CASE_ID_RE = re.compile(r"^CASE-\d{8}-[0-9A-F]{8}$")
_FORMULA_TRIGGER_CHARS: frozenset[str] = frozenset({"=", "+", "-", "@", "|"})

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


def _parse_utc_timestamp(raw: str) -> dt.datetime:
    """Parse stored UTC timestamps ('YYYY-MM-DD HH:MM:SS UTC (+00:00)' or ISO-8601) into aware UTC datetime."""
    cleaned = raw.strip()
    if cleaned.endswith(" UTC (+00:00)"):
        stem = cleaned[: -len(" UTC (+00:00)")]
        return dt.datetime.strptime(stem, "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.UTC)
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=dt.UTC)
    return parsed.astimezone(dt.UTC)


def build_effective_scoring_config(
    base_config: ScoringConfig,
    overrides: dict[str, object] | None,
) -> ScoringConfig:
    """Validate and apply stored rule/threshold overrides onto the baseline ScoringConfig."""
    if not overrides:
        return base_config
    if not isinstance(overrides, dict):
        raise CaseStoreError("invalid_rule_config", 400)
    unknown_top = set(overrides.keys()) - {"thresholds", "rules"}
    if unknown_top:
        raise CaseStoreError("invalid_rule_config", 400)

    suspicious = base_config.thresholds.suspicious
    malicious = base_config.thresholds.malicious
    max_score = base_config.thresholds.max_score

    if "thresholds" in overrides and overrides["thresholds"] is not None:
        th_raw = overrides["thresholds"]
        if not isinstance(th_raw, dict):
            raise CaseStoreError("invalid_rule_config", 400)
        unknown_th = set(th_raw.keys()) - {"suspicious", "malicious", "max_score"}
        if unknown_th:
            raise CaseStoreError("invalid_rule_config", 400)
        if "suspicious" in th_raw:
            s_val = th_raw["suspicious"]
            if isinstance(s_val, bool) or not isinstance(s_val, int):
                raise CaseStoreError("invalid_rule_config", 400)
            suspicious = s_val
        if "malicious" in th_raw:
            m_val = th_raw["malicious"]
            if isinstance(m_val, bool) or not isinstance(m_val, int):
                raise CaseStoreError("invalid_rule_config", 400)
            malicious = m_val
        if "max_score" in th_raw:
            mx_val = th_raw["max_score"]
            if isinstance(mx_val, bool) or not isinstance(mx_val, int):
                raise CaseStoreError("invalid_rule_config", 400)
            max_score = mx_val

    if max_score != 100 or not (0 < suspicious < malicious <= max_score):
        raise CaseStoreError("invalid_rule_config", 400)

    updated_rules: dict[str, RuleDefinition] = dict(base_config.rules)
    if "rules" in overrides and overrides["rules"] is not None:
        rules_raw = overrides["rules"]
        if not isinstance(rules_raw, dict):
            raise CaseStoreError("invalid_rule_config", 400)
        for rule_id, entry in rules_raw.items():
            if rule_id not in base_config.rules or not isinstance(entry, dict):
                raise CaseStoreError("invalid_rule_config", 400)
            unknown_rk = set(entry.keys()) - {"points", "enabled"}
            if unknown_rk:
                raise CaseStoreError("invalid_rule_config", 400)
            base_rule = base_config.rules[rule_id]
            new_points = base_rule.points
            new_enabled = base_rule.enabled
            if "points" in entry:
                p_val = entry["points"]
                if isinstance(p_val, bool) or not isinstance(p_val, int) or p_val < 0 or p_val > max_score:
                    raise CaseStoreError("invalid_rule_config", 400)
                new_points = p_val
            if "enabled" in entry:
                e_val = entry["enabled"]
                if not isinstance(e_val, bool):
                    raise CaseStoreError("invalid_rule_config", 400)
                new_enabled = e_val
            updated_rules[rule_id] = RuleDefinition(
                rule_id=rule_id,
                points=new_points,
                category=base_rule.category,
                description=base_rule.description,
                enabled=new_enabled,
                force_verdict=base_rule.force_verdict,
            )

    return ScoringConfig(
        thresholds=ThresholdConfig(
            suspicious=suspicious,
            malicious=malicious,
            max_score=max_score,
        ),
        virustotal=base_config.virustotal,
        lists=base_config.lists,
        overrides=base_config.overrides,
        rules=updated_rules,
        trusted_authserv_ids=base_config.trusted_authserv_ids,
    )


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _first_significant_char(text: str) -> str:
    for ch in text:
        code = ord(ch)
        if ch.isspace() or code < 32 or (127 <= code <= 159) or ch == "\ufeff":
            continue
        return ch
    return ""


def sanitize_csv_cell(value: object) -> str:
    """Protect a CSV cell against spreadsheet formula interpretation, including leading whitespace and control characters."""
    if value is None:
        return ""
    raw = str(value)
    if not raw:
        return ""
    starts_with_ctrl = ord(raw[0]) < 32 or (127 <= ord(raw[0]) <= 159)
    first_sig = _first_significant_char(raw)
    normalized = raw.replace("\r\n", "\n")
    cleaned = "".join(
        " " if (ord(ch) < 32 or (127 <= ord(ch) <= 159)) else ch
        for ch in normalized
    )
    if starts_with_ctrl or (first_sig and first_sig in _FORMULA_TRIGGER_CHARS):
        return "'" + cleaned
    return cleaned


def format_iocs_csv(items: list[dict[str, object]]) -> str:
    """Serialize filtered IOC inventory rows into a formula-safe UTF-8 CSV string."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow([
        "ioc_type",
        "ioc_value_defanged",
        "distinct_case_count",
        "max_case_score",
        "related_case_ids",
        "related_filenames",
        "first_seen_utc",
        "last_seen_utc",
    ])
    for item in items:
        related = item.get("related_cases")
        rel_list = related if isinstance(related, list) else []
        case_ids = "; ".join(
            str(rc.get("case_id", "")) for rc in rel_list if isinstance(rc, dict)
        )
        filenames = "; ".join(
            sanitize_csv_cell(rc.get("filename", "")) for rc in rel_list if isinstance(rc, dict)
        )
        writer.writerow([
            sanitize_csv_cell(item.get("ioc_type", "")),
            sanitize_csv_cell(item.get("ioc_value_defanged", "")),
            sanitize_csv_cell(item.get("case_count", 0)),
            sanitize_csv_cell(item.get("max_score", 0)),
            sanitize_csv_cell(case_ids),
            sanitize_csv_cell(filenames),
            sanitize_csv_cell(item.get("first_seen", "")),
            sanitize_csv_cell(item.get("last_seen", "")),
        ])
    return buf.getvalue()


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


def _migration_003_policy_revisions_and_platform_settings(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS policy_revisions (
            revision_number INTEGER PRIMARY KEY AUTOINCREMENT,
            policy_id TEXT NOT NULL REFERENCES scoring_policies(policy_id),
            policy_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            action_kind TEXT NOT NULL CHECK (
                action_kind IN ('default_seed', 'custom_update', 'reset_defaults')
            ),
            overrides_json TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS platform_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )


MIGRATIONS: tuple[tuple[int, str, Callable[[sqlite3.Connection], None]], ...] = (
    (1, "001_initial_cases_and_policies", _migration_001_initial_cases_and_policies),
    (2, "002_tags_notes_iocs_and_idempotency", _migration_002_tags_notes_iocs_and_idempotency),
    (
        3,
        "003_policy_revisions_and_platform_settings",
        _migration_003_policy_revisions_and_platform_settings,
    ),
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

    def _fetch_related_cases_for_ioc(
        self, conn: sqlite3.Connection, ioc_type: str, ioc_value_defanged: str
    ) -> list[dict[str, object]]:
        rows = conn.execute(
            """
            SELECT DISTINCT
                c.case_id, c.filename, c.verdict, c.score, c.status, c.created_at
            FROM case_iocs ci
            JOIN cases c ON c.case_id = ci.case_id
            WHERE ci.ioc_type = ? AND ci.ioc_value_defanged = ?
            ORDER BY c.created_at DESC, c.case_id ASC
            """,
            (ioc_type, ioc_value_defanged),
        ).fetchall()
        return [
            {
                "case_id": str(r["case_id"]),
                "filename": str(r["filename"]),
                "verdict": str(r["verdict"]),
                "score": int(r["score"]),
                "status": str(r["status"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def list_iocs(self, *, query: str = "", ioc_type: str = "") -> dict[str, object]:
        """Return searchable, deduplicated IOC inventory with distinct case counts and related cases."""
        q = query.strip()
        tp = ioc_type.strip().lower()
        if tp and tp not in CANONICAL_IOC_TYPES:
            raise CaseStoreError("invalid_ioc_type", 400)

        where_parts: list[str] = ["ci.ioc_type IN ('url', 'domain', 'ip', 'sha256')"]
        params: list[object] = []

        if tp:
            where_parts.append("ci.ioc_type = ?")
            params.append(tp)
        if q:
            like_pat = f"%{_escape_like(q)}%"
            where_parts.append(
                """(
                    ci.ioc_value_defanged LIKE ? ESCAPE '\\'
                    OR c.case_id LIKE ? ESCAPE '\\'
                    OR c.filename LIKE ? ESCAPE '\\'
                    OR c.subject LIKE ? ESCAPE '\\'
                )"""
            )
            params.extend([like_pat] * 4)

        where_sql = "WHERE " + " AND ".join(where_parts)

        with self._lock:
            conn = self._connect()
            try:
                tot_row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM (
                        SELECT DISTINCT ioc_type, ioc_value_defanged
                        FROM case_iocs
                        WHERE ioc_type IN ('url', 'domain', 'ip', 'sha256')
                    )
                    """
                ).fetchone()
                total_distinct = int(tot_row["cnt"]) if tot_row else 0

                rows = conn.execute(
                    f"""
                    SELECT
                        ci.ioc_type,
                        ci.ioc_value_defanged,
                        COUNT(DISTINCT ci.case_id) AS case_count,
                        MAX(c.score) AS max_score,
                        MIN(c.created_at) AS first_seen,
                        MAX(c.created_at) AS last_seen
                    FROM case_iocs ci
                    JOIN cases c ON c.case_id = ci.case_id
                    {where_sql}
                    GROUP BY ci.ioc_type, ci.ioc_value_defanged
                    ORDER BY case_count DESC, max_score DESC, ci.ioc_type ASC, ci.ioc_value_defanged ASC
                    """,
                    tuple(params),
                ).fetchall()

                items: list[dict[str, object]] = []
                for row in rows:
                    tp_val = str(row["ioc_type"])
                    ioc_val = str(row["ioc_value_defanged"])
                    items.append({
                        "ioc_type": tp_val,
                        "ioc_value_defanged": ioc_val,
                        "case_count": int(row["case_count"]),
                        "max_score": int(row["max_score"]),
                        "first_seen": str(row["first_seen"]),
                        "last_seen": str(row["last_seen"]),
                        "related_cases": self._fetch_related_cases_for_ioc(conn, tp_val, ioc_val),
                    })

                return {
                    "total_distinct_iocs": total_distinct,
                    "matched_count": len(items),
                    "items": items,
                }
            finally:
                conn.close()

    def get_dashboard_summary(
        self,
        *,
        top_ioc_limit: int = 8,
        recent_limit: int = 6,
    ) -> dict[str, object]:
        """Compute Dashboard statistics strictly from persisted SQLite cases."""
        with self._lock:
            conn = self._connect()
            try:
                agg_row = conn.execute(
                    """
                    SELECT
                        COUNT(*) AS total_cases,
                        COALESCE(AVG(score), 0.0) AS avg_score,
                        SUM(CASE WHEN verdict = 'CLEAN' THEN 1 ELSE 0 END) AS clean_cnt,
                        SUM(CASE WHEN verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS susp_cnt,
                        SUM(CASE WHEN verdict = 'MALICIOUS' THEN 1 ELSE 0 END) AS mal_cnt,
                        SUM(CASE WHEN status = 'New' THEN 1 ELSE 0 END) AS new_cnt,
                        SUM(CASE WHEN status = 'In review' THEN 1 ELSE 0 END) AS review_cnt,
                        SUM(CASE WHEN status = 'Closed' THEN 1 ELSE 0 END) AS closed_cnt
                    FROM cases
                    """
                ).fetchone()

                total_cases = int(agg_row["total_cases"]) if agg_row and agg_row["total_cases"] else 0
                avg_score = round(float(agg_row["avg_score"]), 1) if agg_row and total_cases > 0 else 0.0
                verdict_counts = {
                    "CLEAN": int(agg_row["clean_cnt"] or 0) if agg_row else 0,
                    "SUSPICIOUS": int(agg_row["susp_cnt"] or 0) if agg_row else 0,
                    "MALICIOUS": int(agg_row["mal_cnt"] or 0) if agg_row else 0,
                }
                status_counts = {
                    "New": int(agg_row["new_cnt"] or 0) if agg_row else 0,
                    "In review": int(agg_row["review_cnt"] or 0) if agg_row else 0,
                    "Closed": int(agg_row["closed_cnt"] or 0) if agg_row else 0,
                }

                trend_rows = conn.execute(
                    """
                    SELECT
                        SUBSTR(created_at, 1, 10) AS bucket_day,
                        COUNT(*) AS case_count,
                        ROUND(AVG(score), 1) AS avg_score,
                        MAX(score) AS max_score,
                        SUM(CASE WHEN verdict = 'CLEAN' THEN 1 ELSE 0 END) AS clean_count,
                        SUM(CASE WHEN verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_count,
                        SUM(CASE WHEN verdict = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious_count
                    FROM cases
                    GROUP BY bucket_day
                    ORDER BY bucket_day ASC
                    """
                ).fetchall()

                buckets = [
                    {
                        "bucket_date": str(r["bucket_day"]),
                        "case_count": int(r["case_count"]),
                        "average_score": float(r["avg_score"]),
                        "max_score": int(r["max_score"]),
                        "clean_count": int(r["clean_count"] or 0),
                        "suspicious_count": int(r["suspicious_count"] or 0),
                        "malicious_count": int(r["malicious_count"] or 0),
                    }
                    for r in trend_rows
                ]

                top_ioc_rows = conn.execute(
                    """
                    SELECT
                        ci.ioc_type,
                        ci.ioc_value_defanged,
                        COUNT(DISTINCT ci.case_id) AS case_count,
                        MAX(c.score) AS max_score
                    FROM case_iocs ci
                    JOIN cases c ON c.case_id = ci.case_id
                    WHERE ci.ioc_type IN ('url', 'domain', 'ip', 'sha256')
                    GROUP BY ci.ioc_type, ci.ioc_value_defanged
                    ORDER BY case_count DESC, max_score DESC, ci.ioc_type ASC, ci.ioc_value_defanged ASC
                    LIMIT ?
                    """,
                    (top_ioc_limit,),
                ).fetchall()

                top_indicators = [
                    {
                        "ioc_type": str(r["ioc_type"]),
                        "ioc_value_defanged": str(r["ioc_value_defanged"]),
                        "case_count": int(r["case_count"]),
                        "max_score": int(r["max_score"]),
                        "related_cases": self._fetch_related_cases_for_ioc(
                            conn, str(r["ioc_type"]), str(r["ioc_value_defanged"])
                        ),
                    }
                    for r in top_ioc_rows
                ]

                recent_rows = conn.execute(
                    """
                    SELECT
                        case_id, created_at, analyzed_at, filename, source_format,
                        verdict, score, max_score, status, subject
                    FROM cases
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (recent_limit,),
                ).fetchall()

                recent_cases = [
                    {
                        "case_id": str(r["case_id"]),
                        "created_at": str(r["created_at"]),
                        "analyzed_at": str(r["analyzed_at"]),
                        "filename": str(r["filename"]),
                        "source_format": str(r["source_format"]),
                        "verdict": str(r["verdict"]),
                        "score": int(r["score"]),
                        "max_score": int(r["max_score"]),
                        "status": str(r["status"]),
                        "subject": str(r["subject"]),
                    }
                    for r in recent_rows
                ]

                return {
                    "total_cases": total_cases,
                    "average_score": avg_score,
                    "verdict_counts": verdict_counts,
                    "status_counts": status_counts,
                    "trend": {
                        "interval": "utc_day",
                        "interval_label_en": "UTC Day (YYYY-MM-DD by case saved timestamp)",
                        "interval_label_ar": "اليوم بالتوقيت العالمي UTC (YYYY-MM-DD حسب وقت حفظ القضية)",
                        "metric": "average_score_and_case_count",
                        "metric_label_en": "Average risk score (0–100) and saved case count per UTC day",
                        "metric_label_ar": "متوسط درجة الخطورة (0–100) وعدد القضايا المحفوظة لكل يوم UTC",
                        "buckets": buckets,
                    },
                    "top_indicators": top_indicators,
                    "recent_cases": recent_cases,
                }
            finally:
                conn.close()

    def export_case_snapshot(self, case_id: str) -> dict[str, object]:
        """Return a complete, self-contained structured JSON snapshot for a saved case."""
        detail = self.get_case(case_id)
        return {
            "schema_version": "1.0",
            "exported_at": _utc_now_str(),
            "case_id": detail["case_id"],
            "status": detail["status"],
            "created_at": detail["created_at"],
            "updated_at": detail["updated_at"],
            "analyzed_at": detail["analyzed_at"],
            "filename": detail["filename"],
            "source_format": detail["source_format"],
            "verdict": detail["verdict"],
            "verdict_label": detail["verdict_label"],
            "score": detail["score"],
            "raw_score": detail["raw_score"],
            "max_score": detail["max_score"],
            "tags": detail["tags"],
            "notes": detail["notes"],
            "policy_id": detail["policy_id"],
            "policy_snapshot": detail["policy_snapshot"],
            "evidence": detail["evidence"],
        }

    # ------------------------------------------------------------------
    # Phase 5: Versioned Scoring Rules & Workspace Settings / Retention
    # ------------------------------------------------------------------

    @staticmethod
    def _upsert_setting(conn: sqlite3.Connection, key: str, value: str, ts: str) -> None:
        conn.execute(
            """
            INSERT INTO platform_settings (setting_key, setting_value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(setting_key) DO UPDATE SET
                setting_value = excluded.setting_value,
                updated_at = excluded.updated_at
            """,
            (key, value, ts),
        )

    def _ensure_default_revision_locked(
        self,
        conn: sqlite3.Connection,
        base_config: ScoringConfig,
        trusted_authserv_ids: tuple[str, ...],
    ) -> sqlite3.Row:
        active_setting = conn.execute(
            "SELECT setting_value FROM platform_settings WHERE setting_key = 'active_policy_revision'"
        ).fetchone()
        if active_setting is not None:
            try:
                rev_num = int(str(active_setting["setting_value"]))
            except ValueError:
                rev_num = 0
            if rev_num > 0:
                rev_row = conn.execute(
                    "SELECT * FROM policy_revisions WHERE revision_number = ?", (rev_num,)
                ).fetchone()
                if rev_row is not None:
                    return rev_row

        latest_row = conn.execute(
            "SELECT * FROM policy_revisions ORDER BY revision_number DESC LIMIT 1"
        ).fetchone()
        if latest_row is not None:
            self._upsert_setting(
                conn,
                "active_policy_revision",
                str(latest_row["revision_number"]),
                _utc_now_str(),
            )
            return latest_row

        # Seed revision 1 from baseline ScoringConfig
        pol_id, pol_hash, pol_snap = serialize_policy_snapshot(
            base_config, trusted_authserv_ids=trusted_authserv_ids
        )
        now_s = _utc_now_str()
        conn.execute(
            """
            INSERT OR IGNORE INTO scoring_policies (policy_id, policy_hash, created_at, snapshot_json)
            VALUES (?, ?, ?, ?)
            """,
            (pol_id, pol_hash, now_s, json.dumps(pol_snap, ensure_ascii=False)),
        )
        cur = conn.execute(
            """
            INSERT INTO policy_revisions (policy_id, policy_hash, created_at, action_kind, overrides_json)
            VALUES (?, ?, ?, 'default_seed', '{}')
            """,
            (pol_id, pol_hash, now_s),
        )
        rev_id = int(cur.lastrowid or 1)
        self._upsert_setting(conn, "active_policy_revision", str(rev_id), now_s)
        seeded = conn.execute(
            "SELECT * FROM policy_revisions WHERE revision_number = ?", (rev_id,)
        ).fetchone()
        assert seeded is not None
        return seeded

    def ensure_active_scoring_config(
        self,
        base_config: ScoringConfig,
        *,
        trusted_authserv_ids: tuple[str, ...] = (),
    ) -> tuple[ScoringConfig, tuple[str, str, dict[str, object]], int]:
        """Return `(effective_config, (policy_id, policy_hash, snapshot_dict), revision_number)`."""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                rev_row = self._ensure_default_revision_locked(
                    conn, base_config, trusted_authserv_ids
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                conn.close()
                raise
            try:
                overrides = json.loads(str(rev_row["overrides_json"] or "{}"))
                effective = build_effective_scoring_config(base_config, overrides)
                pol_tuple = serialize_policy_snapshot(
                    effective, trusted_authserv_ids=trusted_authserv_ids
                )
                return effective, pol_tuple, int(rev_row["revision_number"])
            finally:
                conn.close()

    def get_rules_state(
        self,
        base_config: ScoringConfig,
        *,
        trusted_authserv_ids: tuple[str, ...] = (),
        rule_labels_ar: dict[str, str] | None = None,
        category_labels_ar: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Return default + active rule weights, thresholds, and revision history."""
        ar_names = rule_labels_ar or {}
        ar_cats = category_labels_ar or {}
        effective, (active_pol_id, _active_hash, _active_snap), active_rev = (
            self.ensure_active_scoring_config(
                base_config, trusted_authserv_ids=trusted_authserv_ids
            )
        )
        default_pol_id, _def_hash, _def_snap = serialize_policy_snapshot(
            base_config, trusted_authserv_ids=trusted_authserv_ids
        )

        ordered_ids = sorted(
            base_config.rules.keys(),
            key=lambda rid: (CATEGORY_ORDER.get(base_config.rules[rid].category, 99), rid),
        )
        rules_list: list[dict[str, object]] = []
        modified_count = 0
        for rid in ordered_ids:
            def_r = base_config.rules[rid]
            act_r = effective.rules[rid]
            is_mod = (act_r.points != def_r.points) or (act_r.enabled != def_r.enabled)
            if is_mod:
                modified_count += 1
            rules_list.append(
                {
                    "rule_id": rid,
                    "category": def_r.category,
                    "category_ar": ar_cats.get(def_r.category, def_r.category),
                    "name_en": def_r.description,
                    "name_ar": ar_names.get(rid, def_r.description),
                    "default_points": def_r.points,
                    "active_points": act_r.points,
                    "default_enabled": def_r.enabled,
                    "active_enabled": act_r.enabled,
                    "force_verdict": (
                        str(def_r.force_verdict) if def_r.force_verdict is not None else None
                    ),
                    "is_modified": is_mod,
                }
            )

        thresholds_mod = (
            effective.thresholds.suspicious != base_config.thresholds.suspicious
            or effective.thresholds.malicious != base_config.thresholds.malicious
        )
        is_default = (active_pol_id == default_pol_id) and not modified_count and not thresholds_mod

        with self._lock:
            conn = self._connect()
            try:
                rev_rows = conn.execute(
                    """
                    SELECT revision_number, policy_id, action_kind, created_at
                    FROM policy_revisions
                    ORDER BY revision_number DESC
                    LIMIT 12
                    """
                ).fetchall()
                revisions = [
                    {
                        "revision_number": int(r["revision_number"]),
                        "policy_id": str(r["policy_id"]),
                        "action_kind": str(r["action_kind"]),
                        "created_at": str(r["created_at"]),
                    }
                    for r in rev_rows
                ]
            finally:
                conn.close()

        return {
            "active_policy_id": active_pol_id,
            "default_policy_id": default_pol_id,
            "active_revision": active_rev,
            "is_default": is_default,
            "modified_rules_count": modified_count,
            "thresholds": {
                "default": {
                    "suspicious": base_config.thresholds.suspicious,
                    "malicious": base_config.thresholds.malicious,
                    "max_score": base_config.thresholds.max_score,
                },
                "active": {
                    "suspicious": effective.thresholds.suspicious,
                    "malicious": effective.thresholds.malicious,
                    "max_score": effective.thresholds.max_score,
                },
            },
            "rules": rules_list,
            "revisions": revisions,
        }

    def save_rules_policy(
        self,
        base_config: ScoringConfig,
        payload: dict[str, object],
        *,
        trusted_authserv_ids: tuple[str, ...] = (),
        rule_labels_ar: dict[str, str] | None = None,
        category_labels_ar: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Validate rule/threshold edits, persist a new policy revision, and leave saved cases intact."""
        if not isinstance(payload, dict) or not payload:
            raise CaseStoreError("invalid_rule_config", 400)
        unknown_top = set(payload.keys()) - {"thresholds", "rules"}
        if unknown_top:
            raise CaseStoreError("invalid_rule_config", 400)
        if "thresholds" not in payload and "rules" not in payload:
            raise CaseStoreError("invalid_rule_config", 400)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                current_rev_row = self._ensure_default_revision_locked(
                    conn, base_config, trusted_authserv_ids
                )
                current_overrides = json.loads(str(current_rev_row["overrides_json"] or "{}"))
                current_cfg = build_effective_scoring_config(base_config, current_overrides)

                # Validate incoming partial/full payload against current_cfg first, then normalize overrides relative to base_config
                merged_for_validation: dict[str, object] = {
                    "thresholds": {
                        "suspicious": current_cfg.thresholds.suspicious,
                        "malicious": current_cfg.thresholds.malicious,
                        "max_score": current_cfg.thresholds.max_score,
                    },
                    "rules": {
                        rid: {
                            "points": rdef.points,
                            "enabled": rdef.enabled,
                        }
                        for rid, rdef in current_cfg.rules.items()
                    },
                }

                if "thresholds" in payload:
                    th_in = payload["thresholds"]
                    if not isinstance(th_in, dict) or not th_in:
                        raise CaseStoreError("invalid_rule_config", 400)
                    unknown_th = set(th_in.keys()) - {"suspicious", "malicious", "max_score"}
                    if unknown_th:
                        raise CaseStoreError("invalid_rule_config", 400)
                    th_target = merged_for_validation["thresholds"]
                    assert isinstance(th_target, dict)
                    for k, v in th_in.items():
                        th_target[k] = v

                if "rules" in payload:
                    r_in = payload["rules"]
                    if not isinstance(r_in, dict) or not r_in:
                        raise CaseStoreError("invalid_rule_config", 400)
                    r_target = merged_for_validation["rules"]
                    assert isinstance(r_target, dict)
                    for rid, r_entry in r_in.items():
                        if rid not in base_config.rules or not isinstance(r_entry, dict) or not r_entry:
                            raise CaseStoreError("invalid_rule_config", 400)
                        unknown_rk = set(r_entry.keys()) - {"points", "enabled"}
                        if unknown_rk:
                            raise CaseStoreError("invalid_rule_config", 400)
                        cur_rule_dict = dict(r_target[rid])  # type: ignore[arg-type]
                        for rk, rv in r_entry.items():
                            cur_rule_dict[rk] = rv
                        r_target[rid] = cur_rule_dict

                # Validate complete candidate configuration
                new_cfg = build_effective_scoring_config(base_config, merged_for_validation)

                # Store minimal canonical diff relative to base_config
                compact_rules: dict[str, dict[str, object]] = {}
                for rid, act_r in sorted(new_cfg.rules.items()):
                    def_r = base_config.rules[rid]
                    if act_r.points != def_r.points or act_r.enabled != def_r.enabled:
                        compact_rules[rid] = {
                            "points": act_r.points,
                            "enabled": act_r.enabled,
                        }
                compact_overrides: dict[str, object] = {}
                if (
                    new_cfg.thresholds.suspicious != base_config.thresholds.suspicious
                    or new_cfg.thresholds.malicious != base_config.thresholds.malicious
                ):
                    compact_overrides["thresholds"] = {
                        "suspicious": new_cfg.thresholds.suspicious,
                        "malicious": new_cfg.thresholds.malicious,
                        "max_score": new_cfg.thresholds.max_score,
                    }
                if compact_rules:
                    compact_overrides["rules"] = compact_rules

                pol_id, pol_hash, pol_snap = serialize_policy_snapshot(
                    new_cfg, trusted_authserv_ids=trusted_authserv_ids
                )
                now_s = _utc_now_str()
                conn.execute(
                    """
                    INSERT OR IGNORE INTO scoring_policies (policy_id, policy_hash, created_at, snapshot_json)
                    VALUES (?, ?, ?, ?)
                    """,
                    (pol_id, pol_hash, now_s, json.dumps(pol_snap, ensure_ascii=False)),
                )
                cur = conn.execute(
                    """
                    INSERT INTO policy_revisions (policy_id, policy_hash, created_at, action_kind, overrides_json)
                    VALUES (?, ?, ?, 'custom_update', ?)
                    """,
                    (
                        pol_id,
                        pol_hash,
                        now_s,
                        json.dumps(compact_overrides, sort_keys=True, ensure_ascii=False),
                    ),
                )
                new_rev_id = int(cur.lastrowid or 1)
                self._upsert_setting(conn, "active_policy_revision", str(new_rev_id), now_s)
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                conn.close()
                raise
            conn.close()

        return self.get_rules_state(
            base_config,
            trusted_authserv_ids=trusted_authserv_ids,
            rule_labels_ar=rule_labels_ar,
            category_labels_ar=category_labels_ar,
        )

    def reset_rules_policy(
        self,
        base_config: ScoringConfig,
        *,
        trusted_authserv_ids: tuple[str, ...] = (),
        rule_labels_ar: dict[str, str] | None = None,
        category_labels_ar: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Reset active scoring rules and thresholds to repository defaults with a versioned audit entry."""
        pol_id, pol_hash, pol_snap = serialize_policy_snapshot(
            base_config, trusted_authserv_ids=trusted_authserv_ids
        )
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._ensure_default_revision_locked(conn, base_config, trusted_authserv_ids)
                now_s = _utc_now_str()
                conn.execute(
                    """
                    INSERT OR IGNORE INTO scoring_policies (policy_id, policy_hash, created_at, snapshot_json)
                    VALUES (?, ?, ?, ?)
                    """,
                    (pol_id, pol_hash, now_s, json.dumps(pol_snap, ensure_ascii=False)),
                )
                cur = conn.execute(
                    """
                    INSERT INTO policy_revisions (policy_id, policy_hash, created_at, action_kind, overrides_json)
                    VALUES (?, ?, ?, 'reset_defaults', '{}')
                    """,
                    (pol_id, pol_hash, now_s),
                )
                new_rev_id = int(cur.lastrowid or 1)
                self._upsert_setting(conn, "active_policy_revision", str(new_rev_id), now_s)
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                conn.close()
                raise
            conn.close()

        return self.get_rules_state(
            base_config,
            trusted_authserv_ids=trusted_authserv_ids,
            rule_labels_ar=rule_labels_ar,
            category_labels_ar=category_labels_ar,
        )

    def _read_settings_locked(self, conn: sqlite3.Connection) -> dict[str, object]:
        kv = {
            str(r["setting_key"]): str(r["setting_value"])
            for r in conn.execute(
                "SELECT setting_key, setting_value FROM platform_settings"
            ).fetchall()
        }
        lang = kv.get("language", "en")
        if lang not in ("en", "ar"):
            lang = "en"
        theme = kv.get("theme", "light")
        if theme not in ("light", "dark"):
            theme = "light"
        try:
            retention_days = int(kv.get("retention_days", "0"))
            if retention_days < 0 or retention_days > MAX_RETENTION_DAYS:
                retention_days = 0
        except ValueError:
            retention_days = 0

        cases_cnt = int(conn.execute("SELECT COUNT(*) AS n FROM cases").fetchone()["n"])
        notes_cnt = int(conn.execute("SELECT COUNT(*) AS n FROM case_notes").fetchone()["n"])
        tags_cnt = int(conn.execute("SELECT COUNT(*) AS n FROM case_tags").fetchone()["n"])
        distinct_iocs_cnt = int(
            conn.execute(
                """
                SELECT COUNT(*) AS n
                FROM (SELECT DISTINCT ioc_type, ioc_value_defanged FROM case_iocs)
                """
            ).fetchone()["n"]
        )
        custom_revs_cnt = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM policy_revisions WHERE action_kind != 'default_seed'"
            ).fetchone()["n"]
        )

        return {
            "language": lang,
            "theme": theme,
            "retention_days": retention_days,
            "last_retention_cutoff_utc": kv.get("last_retention_cutoff_utc", ""),
            "last_retention_run_utc": kv.get("last_retention_run_utc", ""),
            "storage": {
                "db_filename": self.db_path.name,
                "saved_cases_count": cases_cnt,
                "notes_count": notes_cnt,
                "tags_count": tags_cnt,
                "distinct_iocs_count": distinct_iocs_cnt,
                "custom_revisions_count": custom_revs_cnt,
            },
        }

    def get_settings_state(self) -> dict[str, object]:
        """Return persisted UI preferences, retention configuration, and storage counts."""
        with self._lock:
            conn = self._connect()
            try:
                return self._read_settings_locked(conn)
            finally:
                conn.close()

    def update_preferences(
        self,
        *,
        language: object = None,
        theme: object = None,
        retention_days: object = None,
    ) -> dict[str, object]:
        """Validate and persist language ('en'|'ar'), theme ('light'|'dark'), and/or retention_days (0..3650)."""
        if language is None and theme is None and retention_days is None:
            raise CaseStoreError("invalid_settings", 400)
        if language is not None and language not in ("en", "ar"):
            raise CaseStoreError("invalid_settings", 400)
        if theme is not None and theme not in ("light", "dark"):
            raise CaseStoreError("invalid_settings", 400)
        if retention_days is not None:
            if (
                isinstance(retention_days, bool)
                or not isinstance(retention_days, int)
                or retention_days < 0
                or retention_days > MAX_RETENTION_DAYS
            ):
                raise CaseStoreError("invalid_retention", 400)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now_s = _utc_now_str()
                if language is not None:
                    self._upsert_setting(conn, "language", str(language), now_s)
                if theme is not None:
                    self._upsert_setting(conn, "theme", str(theme), now_s)
                if retention_days is not None:
                    self._upsert_setting(conn, "retention_days", str(retention_days), now_s)
                conn.execute("COMMIT")
                return self._read_settings_locked(conn)
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    @staticmethod
    def _validate_retention_days(retention_days: object) -> int:
        if (
            isinstance(retention_days, bool)
            or not isinstance(retention_days, int)
            or retention_days < 1
            or retention_days > MAX_RETENTION_DAYS
        ):
            raise CaseStoreError("invalid_retention", 400)
        return retention_days

    @staticmethod
    def _partition_by_cutoff(
        conn: sqlite3.Connection, cutoff_dt: dt.datetime
    ) -> tuple[list[dict[str, object]], int]:
        expired: list[dict[str, object]] = []
        kept = 0
        for row in conn.execute(
            "SELECT case_id, created_at, filename, verdict, score FROM cases ORDER BY created_at ASC, rowid ASC"
        ).fetchall():
            if _parse_utc_timestamp(str(row["created_at"])) < cutoff_dt:
                expired.append(
                    {
                        "case_id": str(row["case_id"]),
                        "created_at": str(row["created_at"]),
                        "filename": str(row["filename"]),
                        "verdict": str(row["verdict"]),
                        "score": int(row["score"]),
                    }
                )
            else:
                kept += 1
        return expired, kept

    def preview_retention(
        self,
        retention_days: object,
        *,
        reference_utc: dt.datetime | None = None,
    ) -> dict[str, object]:
        """Read-only preview of `apply_retention` using the same UTC cutoff rule (no mutation)."""
        days = self._validate_retention_days(retention_days)
        ref_dt = (reference_utc or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).replace(microsecond=0)
        cutoff_dt = ref_dt - dt.timedelta(days=days)
        with self._lock:
            conn = self._connect()
            try:
                expired, kept = self._partition_by_cutoff(conn, cutoff_dt)
                ids = [str(e["case_id"]) for e in expired]
                notes_n = tags_n = 0
                for cid in ids:
                    notes_n += int(conn.execute("SELECT COUNT(*) AS n FROM case_notes WHERE case_id = ?", (cid,)).fetchone()["n"])
                    tags_n += int(conn.execute("SELECT COUNT(*) AS n FROM case_tags WHERE case_id = ?", (cid,)).fetchone()["n"])
            finally:
                conn.close()
        return {
            "retention_days": days,
            "timestamp_field": "created_at",
            "reference_utc": _utc_now_str(ref_dt),
            "cutoff_utc": _utc_now_str(cutoff_dt),
            "cases_to_remove": len(expired),
            "notes_to_remove": notes_n,
            "tags_to_remove": tags_n,
            "cases_to_keep": kept,
            "expired_cases": expired[:50],
        }

    def apply_retention(
        self,
        retention_days: object,
        *,
        reference_utc: dt.datetime | None = None,
    ) -> dict[str, object]:
        """Delete saved cases with `created_at < (reference_utc - timedelta(days=retention_days))` in UTC.

        Boundary rule:
        - `case_created_utc < cutoff_utc`  -> REMOVED (cascading tags, notes, and case_iocs)
        - `case_created_utc >= cutoff_utc` -> PRESERVED
        """
        retention_days = self._validate_retention_days(retention_days)

        ref_dt = (reference_utc or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).replace(microsecond=0)
        cutoff_dt = ref_dt - dt.timedelta(days=retention_days)
        cutoff_s = _utc_now_str(cutoff_dt)
        ref_s = _utc_now_str(ref_dt)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                expired_rows, surviving_count = self._partition_by_cutoff(conn, cutoff_dt)
                expired_ids = [str(e["case_id"]) for e in expired_rows]

                for cid in expired_ids:
                    conn.execute("DELETE FROM case_tags WHERE case_id = ?", (cid,))
                    conn.execute("DELETE FROM case_notes WHERE case_id = ?", (cid,))
                    conn.execute("DELETE FROM case_iocs WHERE case_id = ?", (cid,))
                    conn.execute("DELETE FROM cases WHERE case_id = ?", (cid,))

                self._upsert_setting(conn, "retention_days", str(retention_days), ref_s)
                self._upsert_setting(conn, "last_retention_cutoff_utc", cutoff_s, ref_s)
                self._upsert_setting(conn, "last_retention_run_utc", ref_s, ref_s)
                conn.execute("COMMIT")
                settings = self._read_settings_locked(conn)
                return {
                    "removed_cases": len(expired_ids),
                    "removed_case_ids": expired_ids,
                    "surviving_cases": surviving_count,
                    "retention_days": retention_days,
                    "timestamp_field": "created_at",
                    "cutoff_utc": cutoff_s,
                    "reference_utc": ref_s,
                    "settings": settings,
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def delete_stored_data(
        self,
        *,
        confirm_token: object,
        reset_rules: bool = False,
        base_config: ScoringConfig | None = None,
        trusted_authserv_ids: tuple[str, ...] = (),
    ) -> dict[str, object]:
        """Permanently delete all stored cases, notes, tags, and IOCs after explicit 'DELETE' confirmation."""
        if confirm_token != "DELETE":
            raise CaseStoreError("delete_confirmation_required", 400)
        if not isinstance(reset_rules, bool):
            raise CaseStoreError("invalid_settings", 400)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                before = self._read_settings_locked(conn)["storage"]
                assert isinstance(before, dict)
                deleted_cases = int(before["saved_cases_count"])
                deleted_notes = int(before["notes_count"])
                deleted_tags = int(before["tags_count"])
                deleted_iocs = int(before["distinct_iocs_count"])

                conn.execute("DELETE FROM case_tags")
                conn.execute("DELETE FROM case_notes")
                conn.execute("DELETE FROM case_iocs")
                conn.execute("DELETE FROM cases")

                if reset_rules and base_config is not None:
                    conn.execute("DELETE FROM policy_revisions")
                    conn.execute("DELETE FROM scoring_policies")
                    conn.execute(
                        "DELETE FROM platform_settings WHERE setting_key = 'active_policy_revision'"
                    )
                    self._ensure_default_revision_locked(conn, base_config, trusted_authserv_ids)
                else:
                    conn.execute(
                        """
                        DELETE FROM scoring_policies
                        WHERE policy_id NOT IN (SELECT DISTINCT policy_id FROM policy_revisions)
                        """
                    )

                conn.execute("COMMIT")
                settings = self._read_settings_locked(conn)
                return {
                    "deleted_cases": deleted_cases,
                    "deleted_notes": deleted_notes,
                    "deleted_tags": deleted_tags,
                    "deleted_distinct_iocs": deleted_iocs,
                    "rules_reset": bool(reset_rules and base_config is not None),
                    "settings": settings,
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
