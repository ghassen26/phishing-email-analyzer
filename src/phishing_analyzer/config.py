"""Environment (.env) settings and TOML risk-scoring configuration loader."""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from phishing_analyzer.models import Verdict

PLACEHOLDER_API_KEYS = frozenset({
    "",
    "your_virustotal_v3_api_key_here",
    "changeme",
    "replace_me",
})

DEFAULT_CACHE_PATH = Path(".cache/vt_cache.sqlite3")
DEFAULT_CACHE_TTL_SECONDS = 86_400
DEFAULT_MIN_REQUEST_INTERVAL_SECONDS = 15.0
DEFAULT_DAILY_LIMIT = 500
DEFAULT_MAX_LOOKUPS_PER_EMAIL = 15


class ConfigError(ValueError):
    """Raised when configuration files or environment values are malformed."""


@dataclass(frozen=True, slots=True)
class EnvSettings:
    """Runtime environment settings with secret-safe representation."""

    vt_api_key: str | None = None
    vt_cache_path: Path = DEFAULT_CACHE_PATH
    vt_cache_ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS
    vt_min_request_interval_seconds: float = DEFAULT_MIN_REQUEST_INTERVAL_SECONDS
    vt_daily_limit: int = DEFAULT_DAILY_LIMIT
    vt_max_lookups_per_email: int = DEFAULT_MAX_LOOKUPS_PER_EMAIL
    trusted_authserv_ids: tuple[str, ...] = ()

    def __repr__(self) -> str:
        masked_key = "***REDACTED***" if self.vt_api_key else None
        return (
            f"EnvSettings(vt_api_key={masked_key!r}, "
            f"vt_cache_path={str(self.vt_cache_path)!r}, "
            f"vt_cache_ttl_seconds={self.vt_cache_ttl_seconds}, "
            f"vt_min_request_interval_seconds={self.vt_min_request_interval_seconds}, "
            f"vt_daily_limit={self.vt_daily_limit}, "
            f"vt_max_lookups_per_email={self.vt_max_lookups_per_email}, "
            f"trusted_authserv_ids={self.trusted_authserv_ids!r})"
        )

    @property
    def has_api_key(self) -> bool:
        return bool(self.vt_api_key)


@dataclass(frozen=True, slots=True)
class ThresholdConfig:
    """Score cutoffs mapping 0..max_score to CLEAN, SUSPICIOUS, and MALICIOUS."""

    suspicious: int = 25
    malicious: int = 60
    max_score: int = 100


@dataclass(frozen=True, slots=True)
class VirusTotalRuleConfig:
    """Engine count cutoffs and per-email lookup limits for VirusTotal threat-intel."""

    malicious_high_min_engines: int = 3
    malicious_low_min_engines: int = 1
    suspicious_min_engines: int = 2
    max_lookups_per_email: int = DEFAULT_MAX_LOOKUPS_PER_EMAIL


@dataclass(frozen=True, slots=True)
class OverrideConfig:
    """Configurable high-confidence overrides that force a MALICIOUS verdict."""

    enabled: bool = True
    vt_attachment_malicious_min_engines: int = 5
    vt_url_or_domain_malicious_min_engines: int = 8


@dataclass(frozen=True, slots=True)
class IndicatorLists:
    """Configurable indicator pattern lists used by heuristic rules."""

    executable_extensions: tuple[str, ...] = ()
    macro_or_smuggling_extensions: tuple[str, ...] = ()
    benign_decoy_extensions: tuple[str, ...] = ()
    suspicious_tlds: tuple[str, ...] = ()
    credential_path_keywords: tuple[str, ...] = ()
    urgency_keywords: tuple[str, ...] = ()
    urgency_min_matches: int = 2


@dataclass(frozen=True, slots=True)
class RuleDefinition:
    """Single transparent scoring rule loaded from scoring_rules.toml."""

    rule_id: str
    points: int
    category: str
    description: str
    enabled: bool = True
    force_verdict: Verdict | None = None


@dataclass(frozen=True, slots=True)
class ScoringConfig:
    """Complete validated risk-scoring configuration."""

    thresholds: ThresholdConfig
    virustotal: VirusTotalRuleConfig
    lists: IndicatorLists
    overrides: OverrideConfig = field(default_factory=OverrideConfig)
    rules: dict[str, RuleDefinition] = field(default_factory=dict)
    trusted_authserv_ids: tuple[str, ...] = ()

    def get_rule(self, rule_id: str) -> RuleDefinition | None:
        """Return the rule definition if present and enabled, otherwise None."""
        rule = self.rules.get(rule_id)
        if rule is not None and rule.enabled:
            return rule
        return None


def resolve_trusted_authserv_ids(
    env_settings: EnvSettings | None = None,
    scoring_config: ScoringConfig | None = None,
) -> tuple[str, ...]:
    """Merge configured trusted authserv-ids from environment and scoring_rules.toml.

    Note: Allowlist validation only protects against forgery if the receiving border MTA
    strips or overrides inbound Authentication-Results headers claiming its own ID.
    """
    combined: list[str] = []
    seen: set[str] = set()
    sources = (
        env_settings.trusted_authserv_ids if env_settings else (),
        scoring_config.trusted_authserv_ids if scoring_config else (),
    )
    for group in sources:
        for item in group:
            cleaned = item.strip().lower()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                combined.append(cleaned)
    return tuple(combined)


def parse_dotenv(dotenv_path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file using only the Python standard library.

    Returns an empty dictionary if the file does not exist. Never prints or logs values.
    """
    if not dotenv_path.is_file():
        return {}

    parsed: dict[str, str] = {}
    content = dotenv_path.read_text(encoding="utf-8")

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            raise ConfigError(f"Invalid .env syntax on line {line_no}: missing '='")

        key, raw_val = line.split("=", 1)
        key = key.strip()
        if not key:
            raise ConfigError(f"Invalid .env syntax on line {line_no}: empty variable name")

        val = _parse_dotenv_value(raw_val.strip())
        parsed[key] = val

    return parsed


def _parse_dotenv_value(raw_val: str) -> str:
    """Strip surrounding quotes or unquoted inline comments from a .env value."""
    if not raw_val:
        return ""
    if len(raw_val) >= 2 and raw_val[0] == "'" and raw_val[-1] == "'":
        return raw_val[1:-1]
    if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"':
        inner = raw_val[1:-1]
        return inner.replace('\\"', '"').replace("\\n", "\n")

    # For unquoted values, strip inline comments preceded by whitespace (` # ...`)
    for idx, ch in enumerate(raw_val):
        if ch == "#" and (idx == 0 or raw_val[idx - 1].isspace()):
            return raw_val[:idx].strip()
    return raw_val.strip()


def load_env_settings(
    dotenv_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> EnvSettings:
    """Load runtime settings from process environment with fallback to .env file."""
    file_vars = parse_dotenv(dotenv_path if dotenv_path is not None else Path(".env"))
    env_vars = os.environ if environ is None else environ

    def _lookup(name: str) -> str | None:
        if name in env_vars:
            return env_vars[name]
        return file_vars.get(name)

    raw_key = (_lookup("VT_API_KEY") or "").strip()
    api_key = None if raw_key.lower() in PLACEHOLDER_API_KEYS else raw_key

    raw_cache = (_lookup("VT_CACHE_PATH") or "").strip()
    cache_path = Path(raw_cache) if raw_cache else DEFAULT_CACHE_PATH

    raw_ttl = (_lookup("VT_CACHE_TTL_SECONDS") or "").strip()
    try:
        ttl_seconds = int(raw_ttl) if raw_ttl else DEFAULT_CACHE_TTL_SECONDS
    except ValueError as exc:
        raise ConfigError(f"VT_CACHE_TTL_SECONDS must be an integer, got {raw_ttl!r}") from exc
    if ttl_seconds < 0:
        raise ConfigError("VT_CACHE_TTL_SECONDS must be >= 0")

    raw_interval = (_lookup("VT_MIN_REQUEST_INTERVAL_SECONDS") or "").strip()
    try:
        min_interval = (
            float(raw_interval) if raw_interval else DEFAULT_MIN_REQUEST_INTERVAL_SECONDS
        )
    except ValueError as exc:
        raise ConfigError(
            f"VT_MIN_REQUEST_INTERVAL_SECONDS must be a number, got {raw_interval!r}"
        ) from exc
    if min_interval < 0:
        raise ConfigError("VT_MIN_REQUEST_INTERVAL_SECONDS must be >= 0")

    raw_daily = (_lookup("VT_DAILY_LIMIT") or "").strip()
    try:
        daily_limit = int(raw_daily) if raw_daily else DEFAULT_DAILY_LIMIT
    except ValueError as exc:
        raise ConfigError(f"VT_DAILY_LIMIT must be an integer, got {raw_daily!r}") from exc
    if daily_limit < 1:
        raise ConfigError("VT_DAILY_LIMIT must be >= 1")

    raw_max_lookups = (_lookup("VT_MAX_LOOKUPS_PER_EMAIL") or "").strip()
    try:
        max_lookups = (
            int(raw_max_lookups) if raw_max_lookups else DEFAULT_MAX_LOOKUPS_PER_EMAIL
        )
    except ValueError as exc:
        raise ConfigError(
            f"VT_MAX_LOOKUPS_PER_EMAIL must be an integer, got {raw_max_lookups!r}"
        ) from exc
    if max_lookups < 1:
        raise ConfigError("VT_MAX_LOOKUPS_PER_EMAIL must be >= 1")

    raw_authserv = (_lookup("TRUSTED_AUTHSERV_IDS") or "").strip()
    trusted_ids = tuple(
        part.strip().lower() for part in raw_authserv.split(",") if part.strip()
    )

    return EnvSettings(
        vt_api_key=api_key,
        vt_cache_path=cache_path,
        vt_cache_ttl_seconds=ttl_seconds,
        vt_min_request_interval_seconds=min_interval,
        vt_daily_limit=daily_limit,
        vt_max_lookups_per_email=max_lookups,
        trusted_authserv_ids=trusted_ids,
    )


def default_scoring_config_path() -> Path:
    """Locate the bundled config/scoring_rules.toml relative to the project or CWD."""
    cwd_candidate = Path.cwd() / "config" / "scoring_rules.toml"
    if cwd_candidate.is_file():
        return cwd_candidate
    repo_candidate = Path(__file__).resolve().parents[2] / "config" / "scoring_rules.toml"
    return repo_candidate


def load_scoring_config(config_path: Path | None = None) -> ScoringConfig:
    """Load and validate transparent scoring rules from a TOML file."""
    target = config_path if config_path is not None else default_scoring_config_path()
    if not target.is_file():
        raise ConfigError(f"Scoring configuration file not found: {target}")

    try:
        raw_data = tomllib.loads(target.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {target}: {exc}") from exc

    thresholds_raw = raw_data.get("thresholds")
    if not isinstance(thresholds_raw, dict):
        raise ConfigError("Missing [thresholds] table in scoring configuration")

    suspicious = _require_int(thresholds_raw, "suspicious", section="thresholds")
    malicious = _require_int(thresholds_raw, "malicious", section="thresholds")
    max_score = _require_int(thresholds_raw, "max_score", section="thresholds")

    if not (0 < suspicious < malicious <= max_score):
        raise ConfigError(
            "Invalid [thresholds]: must satisfy 0 < suspicious < malicious <= max_score"
        )
    if max_score != 100:
        raise ConfigError("Invalid [thresholds]: max_score must be 100")

    auth_raw = raw_data.get("authentication", {})
    if not isinstance(auth_raw, dict):
        raise ConfigError("[authentication] must be a TOML table")
    trusted_authserv_ids = _normalize_str_tuple(auth_raw.get("trusted_authserv_ids", ()))

    vt_raw = raw_data.get("virustotal", {})
    if not isinstance(vt_raw, dict):
        raise ConfigError("[virustotal] must be a TOML table")
    vt_cfg = VirusTotalRuleConfig(
        malicious_high_min_engines=_require_positive_int(
            vt_raw, "malicious_high_min_engines", default=3, section="virustotal"
        ),
        malicious_low_min_engines=_require_positive_int(
            vt_raw, "malicious_low_min_engines", default=1, section="virustotal"
        ),
        suspicious_min_engines=_require_positive_int(
            vt_raw, "suspicious_min_engines", default=2, section="virustotal"
        ),
        max_lookups_per_email=_require_positive_int(
            vt_raw,
            "max_lookups_per_email",
            default=DEFAULT_MAX_LOOKUPS_PER_EMAIL,
            section="virustotal",
        ),
    )
    if vt_cfg.malicious_high_min_engines <= vt_cfg.malicious_low_min_engines:
        raise ConfigError(
            "[virustotal] malicious_high_min_engines must be greater than malicious_low_min_engines"
        )

    overrides_raw = raw_data.get("overrides", {})
    if not isinstance(overrides_raw, dict):
        raise ConfigError("[overrides] must be a TOML table")
    overrides_enabled = overrides_raw.get("enabled", True)
    if not isinstance(overrides_enabled, bool):
        raise ConfigError("'overrides.enabled' must be a boolean")
    overrides_cfg = OverrideConfig(
        enabled=overrides_enabled,
        vt_attachment_malicious_min_engines=_require_positive_int(
            overrides_raw,
            "vt_attachment_malicious_min_engines",
            default=5,
            section="overrides",
        ),
        vt_url_or_domain_malicious_min_engines=_require_positive_int(
            overrides_raw,
            "vt_url_or_domain_malicious_min_engines",
            default=8,
            section="overrides",
        ),
    )

    lists_raw = raw_data.get("lists", {})
    if not isinstance(lists_raw, dict):
        raise ConfigError("[lists] must be a TOML table")
    indicator_lists = IndicatorLists(
        executable_extensions=_normalize_str_tuple(lists_raw.get("executable_extensions", ())),
        macro_or_smuggling_extensions=_normalize_str_tuple(
            lists_raw.get("macro_or_smuggling_extensions", ())
        ),
        benign_decoy_extensions=_normalize_str_tuple(
            lists_raw.get("benign_decoy_extensions", ())
        ),
        suspicious_tlds=_normalize_str_tuple(lists_raw.get("suspicious_tlds", ())),
        credential_path_keywords=_normalize_str_tuple(
            lists_raw.get("credential_path_keywords", ())
        ),
        urgency_keywords=_normalize_str_tuple(lists_raw.get("urgency_keywords", ())),
        urgency_min_matches=_require_positive_int(
            lists_raw, "urgency_min_matches", default=2, section="lists"
        ),
    )

    rules_raw = raw_data.get("rules")
    if not isinstance(rules_raw, dict) or not rules_raw:
        raise ConfigError("Missing or empty [rules] table in scoring configuration")

    rules: dict[str, RuleDefinition] = {}
    for rule_id, entry in rules_raw.items():
        if not isinstance(entry, dict):
            raise ConfigError(f"Rule 'rules.{rule_id}' must be a table")
        points = _require_int(entry, "points", section=f"rules.{rule_id}")
        if points < 0 or points > max_score:
            raise ConfigError(
                f"Rule 'rules.{rule_id}' points must be between 0 and {max_score}, got {points}"
            )
        category = entry.get("category")
        if not isinstance(category, str) or not category.strip():
            raise ConfigError(f"Rule 'rules.{rule_id}' must define a non-empty category")
        description = entry.get("description")
        if not isinstance(description, str) or not description.strip():
            raise ConfigError(f"Rule 'rules.{rule_id}' must define a non-empty description")
        enabled = entry.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConfigError(f"Rule 'rules.{rule_id}.enabled' must be a boolean")

        force_verdict_raw = entry.get("force_verdict")
        force_verdict: Verdict | None = None
        if force_verdict_raw is not None:
            if not isinstance(force_verdict_raw, str):
                raise ConfigError(f"Rule 'rules.{rule_id}.force_verdict' must be a string")
            try:
                force_verdict = Verdict(force_verdict_raw.strip().upper())
            except ValueError as exc:
                raise ConfigError(
                    f"Rule 'rules.{rule_id}.force_verdict' must be CLEAN, SUSPICIOUS, or MALICIOUS"
                ) from exc

        rules[rule_id] = RuleDefinition(
            rule_id=rule_id,
            points=points,
            category=category.strip(),
            description=description.strip(),
            enabled=enabled,
            force_verdict=force_verdict,
        )

    return ScoringConfig(
        thresholds=ThresholdConfig(
            suspicious=suspicious,
            malicious=malicious,
            max_score=max_score,
        ),
        virustotal=vt_cfg,
        lists=indicator_lists,
        overrides=overrides_cfg,
        rules=rules,
        trusted_authserv_ids=trusted_authserv_ids,
    )


def _require_int(mapping: Mapping[str, object], key: str, *, section: str) -> int:
    val = mapping.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise ConfigError(f"'{section}.{key}' must be an integer")
    return val


def _require_positive_int(
    mapping: Mapping[str, object], key: str, *, default: int, section: str
) -> int:
    if key not in mapping:
        return default
    val = _require_int(mapping, key, section=section)
    if val < 1:
        raise ConfigError(f"'{section}.{key}' must be >= 1")
    return val


def _normalize_str_tuple(raw: object) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)):
        raise ConfigError("Expected a list of strings in [lists] configuration")
    normalized: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ConfigError("All items in [lists] arrays must be strings")
        cleaned = item.strip().lower()
        if cleaned:
            normalized.append(cleaned)
    return tuple(normalized)
