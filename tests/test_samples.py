"""Integration tests verifying the 3 bundled synthetic .eml samples and their generated reports."""

from __future__ import annotations

import io
import ipaddress
from pathlib import Path

import pytest

from phishing_analyzer.cli import EXIT_OK, main
from phishing_analyzer.config import load_scoring_config
from phishing_analyzer.enrichment import enrich_iocs
from phishing_analyzer.extractor import extract_iocs
from phishing_analyzer.models import Verdict
from phishing_analyzer.parser import parse_eml_file
from phishing_analyzer.scoring import score_email
from phishing_analyzer.config import EnvSettings

RESERVED_EXAMPLE_ROOTS = ("example.com", "example.org", "example.net")
DOC_IP_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


@pytest.mark.parametrize(
    ("sample_filename", "report_filename", "expected_verdict"),
    [
        ("clean_newsletter.eml", "clean_newsletter_report.md", Verdict.CLEAN),
        ("suspicious_vendor_invoice.eml", "suspicious_vendor_invoice_report.md", Verdict.SUSPICIOUS),
        ("malicious_credential_phish.eml", "malicious_credential_phish_report.md", Verdict.MALICIOUS),
    ],
)
def test_bundled_samples_produce_expected_verdicts_and_use_reserved_indicators(
    repo_root: Path,
    tmp_path: Path,
    sample_filename: str,
    report_filename: str,
    expected_verdict: Verdict,
) -> None:
    sample_path = repo_root / "samples" / sample_filename
    bundled_report_path = repo_root / "samples" / "reports" / report_filename
    assert sample_path.is_file(), f"Missing sample: {sample_path}"
    assert bundled_report_path.is_file(), f"Missing generated sample report: {bundled_report_path}"

    # 1. Verify pipeline verdict matches expected CLEAN / SUSPICIOUS / MALICIOUS
    cfg = load_scoring_config(repo_root / "config" / "scoring_rules.toml")
    parsed = parse_eml_file(sample_path)
    iocs = extract_iocs(parsed)
    enrichment = enrich_iocs(iocs, EnvSettings(vt_api_key=None), offline=True)
    result = score_email(parsed, iocs, enrichment, cfg)
    assert result.verdict == expected_verdict

    # 2. Verify all extracted domains & IPs strictly use RFC 2606 / RFC 5737 / RFC 3849 ranges
    for dom in iocs.domains:
        assert dom in RESERVED_EXAMPLE_ROOTS or any(
            dom.endswith(f".{root}") for root in RESERVED_EXAMPLE_ROOTS
        ), f"Non-reserved domain in synthetic sample: {dom}"

    for ip_item in iocs.ips:
        ip_obj = ipaddress.ip_address(ip_item.ip)
        assert any(
            ip_obj in net for net in DOC_IP_NETWORKS
        ), f"Non-documentation IP in synthetic sample: {ip_item.ip}"

    # 3. Verify CLI offline output matches expected verdict banner & bundled report header
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    exit_code = main(
        [str(sample_path), "--offline", "--env-file", str(tmp_path / "none.env")],
        stdout=out_buf,
        stderr=err_buf,
    )
    assert exit_code == EXIT_OK
    cli_report = out_buf.getvalue()
    assert f"**Verdict:** **{result.verdict_label}**" in cli_report

    saved_report = bundled_report_path.read_text(encoding="utf-8")
    assert f"**Verdict:** **{result.verdict_label}**" in saved_report
    assert "http://" not in saved_report
    assert "https://" not in saved_report
