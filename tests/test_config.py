"""Unit tests for Module 1: domain models, .env loader, and TOML scoring config."""

from __future__ import annotations

from pathlib import Path

import pytest

from phishing_analyzer.config import (
    ConfigError,
    ScoringConfig,
    load_env_settings,
    load_scoring_config,
    parse_dotenv,
    resolve_trusted_authserv_ids,
)
from phishing_analyzer.models import (
    EnrichmentCompleteness,
    EnrichmentRecord,
    EnrichmentSummary,
    IOCType,
    LookupStatus,
    VTAnalysisStats,
)


class TestDotenvAndEnvSettings:
    """Tests for stdlib .env parsing and environment variable loading using isolated tmp_path."""

    def test_missing_dotenv_defaults_to_offline_mode(self, tmp_path: Path) -> None:
        missing = tmp_path / "nonexistent.env"
        assert parse_dotenv(missing) == {}

        settings = load_env_settings(dotenv_path=missing, environ={})
        assert settings.vt_api_key is None
        assert settings.has_api_key is False
        assert settings.vt_cache_ttl_seconds == 86_400
        assert settings.vt_min_request_interval_seconds == 15.0

    def test_dotenv_parses_quotes_exports_and_inline_comments(self, tmp_path: Path) -> None:
        synthetic_env = tmp_path / "sample.env"
        synthetic_env.write_text(
            "# Comment line\n"
            "\n"
            "export VT_API_KEY='synthetic_unit_test_token_abc'\n"
            'VT_CACHE_PATH="custom/cache.sqlite3"\n'
            "VT_CACHE_TTL_SECONDS=3600 # 1 hour cache\n"
            "VT_MIN_REQUEST_INTERVAL_SECONDS=15.5\n",
            encoding="utf-8",
        )

        parsed = parse_dotenv(synthetic_env)
        assert parsed["VT_API_KEY"] == "synthetic_unit_test_token_abc"
        assert parsed["VT_CACHE_PATH"] == "custom/cache.sqlite3"
        assert parsed["VT_CACHE_TTL_SECONDS"] == "3600"

        settings = load_env_settings(dotenv_path=synthetic_env, environ={})
        assert settings.has_api_key is True
        assert settings.vt_api_key == "synthetic_unit_test_token_abc"
        assert settings.vt_cache_path == Path("custom/cache.sqlite3")
        assert settings.vt_cache_ttl_seconds == 3600
        assert settings.vt_min_request_interval_seconds == 15.5

    def test_process_environ_overrides_dotenv_file(self, tmp_path: Path) -> None:
        synthetic_env = tmp_path / "sample.env"
        synthetic_env.write_text("VT_API_KEY=from_file\n", encoding="utf-8")

        settings = load_env_settings(
            dotenv_path=synthetic_env,
            environ={"VT_API_KEY": "from_process_env"},
        )
        assert settings.vt_api_key == "from_process_env"

    def test_placeholder_api_key_treated_as_unset(self, tmp_path: Path) -> None:
        example_copy = tmp_path / "copied_example.env"
        example_copy.write_text(
            "VT_API_KEY=your_virustotal_v3_api_key_here\n",
            encoding="utf-8",
        )
        settings = load_env_settings(dotenv_path=example_copy, environ={})
        assert settings.vt_api_key is None
        assert settings.has_api_key is False

    def test_env_settings_repr_redacts_api_key(self, tmp_path: Path) -> None:
        settings = load_env_settings(
            dotenv_path=tmp_path / "none.env",
            environ={"VT_API_KEY": "super_secret_do_not_print"},
        )
        rendered = repr(settings)
        assert "super_secret_do_not_print" not in rendered
        assert "***REDACTED***" in rendered

    def test_malformed_dotenv_raises_config_error(self, tmp_path: Path) -> None:
        bad_env = tmp_path / "bad.env"
        bad_env.write_text("INVALID_LINE_WITHOUT_EQUALS\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="missing '='"):
            parse_dotenv(bad_env)


class TestScoringConfig:
    """Tests for TOML rule loading and validation."""

    def test_default_scoring_rules_load_cleanly(
        self, default_scoring_config: ScoringConfig
    ) -> None:
        assert default_scoring_config.thresholds.suspicious == 25
        assert default_scoring_config.thresholds.malicious == 60
        assert default_scoring_config.thresholds.max_score == 100
        assert ".exe" in default_scoring_config.lists.executable_extensions
        assert default_scoring_config.get_rule("spf_fail") is not None
        assert default_scoring_config.get_rule("vt_malicious_high") is not None
        assert default_scoring_config.trusted_authserv_ids == ()

    def test_configurable_trusted_authserv_ids_loaded_and_merged(self, tmp_path: Path) -> None:
        custom_toml = tmp_path / "rules.toml"
        custom_toml.write_text(
            "[thresholds]\n"
            "suspicious = 25\n"
            "malicious = 60\n"
            "max_score = 100\n\n"
            "[authentication]\n"
            'trusted_authserv_ids = ["MX1.Corp.Example.com", "mx2.corp.example.com"]\n\n'
            "[rules.spf_fail]\n"
            "points = 20\n"
            'category = "authentication"\n'
            'description = "SPF failed"\n',
            encoding="utf-8",
        )
        cfg = load_scoring_config(custom_toml)
        assert cfg.trusted_authserv_ids == ("mx1.corp.example.com", "mx2.corp.example.com")

        env = load_env_settings(
            dotenv_path=tmp_path / "none.env",
            environ={"TRUSTED_AUTHSERV_IDS": "mx-edge.example.com, mx1.corp.example.com"},
        )
        merged = resolve_trusted_authserv_ids(env, cfg)
        assert merged == ("mx-edge.example.com", "mx1.corp.example.com", "mx2.corp.example.com")

    def test_disabled_rule_returns_none_from_get_rule(self, tmp_path: Path) -> None:
        custom_toml = tmp_path / "rules.toml"
        custom_toml.write_text(
            "[thresholds]\n"
            "suspicious = 25\n"
            "malicious = 60\n"
            "max_score = 100\n\n"
            "[rules.spf_fail]\n"
            "points = 20\n"
            'category = "authentication"\n'
            'description = "SPF failed"\n'
            "enabled = false\n",
            encoding="utf-8",
        )
        cfg = load_scoring_config(custom_toml)
        assert cfg.get_rule("spf_fail") is None

    def test_invalid_threshold_ordering_rejected(self, tmp_path: Path) -> None:
        bad_toml = tmp_path / "bad_thresholds.toml"
        bad_toml.write_text(
            "[thresholds]\n"
            "suspicious = 70\n"
            "malicious = 50\n"
            "max_score = 100\n\n"
            "[rules.spf_fail]\n"
            "points = 20\n"
            'category = "authentication"\n'
            'description = "SPF failed"\n',
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="0 < suspicious < malicious <= max_score"):
            load_scoring_config(bad_toml)

    def test_negative_rule_points_rejected(self, tmp_path: Path) -> None:
        bad_toml = tmp_path / "negative_points.toml"
        bad_toml.write_text(
            "[thresholds]\n"
            "suspicious = 25\n"
            "malicious = 60\n"
            "max_score = 100\n\n"
            "[rules.bad_rule]\n"
            "points = -10\n"
            'category = "threat_intel"\n'
            'description = "Never allow negative points"\n',
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="between 0 and 100"):
            load_scoring_config(bad_toml)


class TestEnrichmentModelsNonCleanGuarantees:
    """Tests ensuring missing, failed, or skipped lookups are never marked verified/clean."""

    @pytest.mark.parametrize(
        "status",
        [
            LookupStatus.UNKNOWN_NOT_FOUND,
            LookupStatus.LOOKUP_FAILED,
            LookupStatus.SKIPPED_OFFLINE,
            LookupStatus.SKIPPED_NON_ROUTABLE,
            LookupStatus.SKIPPED_PRIVACY,
            LookupStatus.SKIPPED_BUDGET,
        ],
    )
    def test_non_enriched_statuses_are_never_verified(self, status: LookupStatus) -> None:
        record = EnrichmentRecord(
            ioc_type=IOCType.DOMAIN,
            ioc_value="example.com",
            status=status,
        )
        assert record.is_verified is False

    def test_enriched_with_stats_is_verified(self) -> None:
        record = EnrichmentRecord(
            ioc_type=IOCType.DOMAIN,
            ioc_value="example.com",
            status=LookupStatus.ENRICHED,
            stats=VTAnalysisStats(malicious=0, suspicious=0, harmless=70, undetected=15),
        )
        assert record.is_verified is True
        assert record.stats is not None
        assert record.stats.total_engines == 85

    def test_verdict_qualifier_surfaces_offline_and_incomplete_states(self) -> None:
        offline_summary = EnrichmentSummary(
            completeness=EnrichmentCompleteness.SKIPPED_OFFLINE,
            reason="VT_API_KEY not configured",
        )
        assert offline_summary.is_complete is False
        assert offline_summary.verdict_qualifier is not None
        assert "OFFLINE" in offline_summary.verdict_qualifier

        incomplete_summary = EnrichmentSummary(
            completeness=EnrichmentCompleteness.INCOMPLETE,
            records=(
                EnrichmentRecord(
                    ioc_type=IOCType.URL,
                    ioc_value="https://example.com/login",
                    status=LookupStatus.LOOKUP_FAILED,
                    detail="HTTP 429 rate limited",
                ),
            ),
        )
        assert incomplete_summary.unverified_count == 1
        assert incomplete_summary.verdict_qualifier == "ENRICHMENT INCOMPLETE (1 IOC(s) Unverified)"

        complete_summary = EnrichmentSummary(completeness=EnrichmentCompleteness.COMPLETE)
        assert complete_summary.is_complete is True
        assert complete_summary.verdict_qualifier is None
