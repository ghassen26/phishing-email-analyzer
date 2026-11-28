"""Shared pytest fixtures for phishing-email-analyzer test suite."""

from __future__ import annotations

from pathlib import Path

import pytest

from phishing_analyzer.config import ScoringConfig, load_scoring_config


@pytest.fixture
def repo_root() -> Path:
    """Return the root directory of the repository."""
    return Path(__file__).resolve().parents[1]


@pytest.fixture
def default_scoring_config(repo_root: Path) -> ScoringConfig:
    """Load the production scoring_rules.toml configuration."""
    return load_scoring_config(repo_root / "config" / "scoring_rules.toml")
