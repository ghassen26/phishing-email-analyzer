"""Unit tests for Module 4: mocked VirusTotal v3 lookups, privacy filter, rate limits, and cache."""

from __future__ import annotations

import base64
import io
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from phishing_analyzer.config import EnvSettings
from phishing_analyzer.enrichment import (
    VT_API_HOST,
    VTCache,
    VTSecurityError,
    VirusTotalClient,
    _validate_vt_url,
    contains_sensitive_domain_data,
    contains_sensitive_url_data,
    encode_vt_url_id,
    enrich_iocs,
)
from phishing_analyzer.models import (
    AttachmentIOC,
    EnrichmentCompleteness,
    ExtractedIP,
    ExtractedLink,
    IOCBundle,
    IOCType,
    LookupStatus,
)


@pytest.fixture(autouse=True)
def block_all_real_network_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guarantee zero real DNS or socket connections can ever occur in Module 4 tests."""

    def _forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("Real network call attempted during unit tests!")

    monkeypatch.setattr(socket, "create_connection", _forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", _forbidden)


def _vt_200_body(malicious: int = 0, suspicious: int = 0, harmless: int = 70, undetected: int = 15) -> bytes:
    return json.dumps({
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "timeout": 0,
                }
            }
        }
    }).encode("utf-8")


class FakeClock:
    """Deterministic controllable clock for testing rate limiting and cache TTL."""

    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class TestPrivacySensitiveURLFiltering:
    """Tests ensuring URLs containing victim emails or tokens are never sent to VirusTotal."""

    @pytest.mark.parametrize(
        "sensitive_url",
        [
            "https://phish.example.org/login?email=alice@corp.example.com",
            "https://phish.example.org/v/alice%40corp.example.com/confirm",
            f"https://phish.example.org/u/{base64.urlsafe_b64encode(b'victim@example.com').decode()}",
            "https://phish.example.org/reset?token=abc123secret",
            "https://phish.example.org/auth/9f86d081884c7d659a2feaa0c55ad015",
            "https://phish.example.org/session/550e8400-e29b-41d4-a716-446655440000",
            "https://victim@phish.example.org/portal",
        ],
    )
    def test_detects_sensitive_urls_and_queries_only_domain(
        self, sensitive_url: str, tmp_path: Path
    ) -> None:
        is_sens, reason = contains_sensitive_url_data(sensitive_url)
        assert is_sens is True
        assert reason is not None

        called_urls: list[str] = []

        def mock_transport(
            req: urllib.request.Request, _timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            called_urls.append(req.full_url)
            return 200, {}, _vt_200_body(malicious=5)

        clock = FakeClock()
        cache = VTCache(tmp_path / "vt.sqlite", clock_fn=clock.time)
        client = VirusTotalClient(
            "dummy_test_key",
            cache=cache,
            transport=mock_transport,
            monotonic_fn=clock.time,
            sleep_fn=clock.sleep,
        )

        # Notice `domains=()` — enrich_iocs must automatically fall back to querying phish.example.org!
        bundle = IOCBundle(
            urls=(
                ExtractedLink(
                    url=sensitive_url,
                    domain="phish.example.org",
                    scheme="https",
                ),
            ),
        )
        env = EnvSettings(vt_api_key="dummy_test_key", vt_cache_path=tmp_path / "vt.sqlite")
        summary = enrich_iocs(bundle, env, client=client)

        # Full URL was NEVER sent to VirusTotal; ONLY `/domains/phish.example.org` was queried!
        assert called_urls == ["https://www.virustotal.com/api/v3/domains/phish.example.org"]

        by_type = {r.ioc_type: r for r in summary.records}
        assert by_type[IOCType.URL].status == LookupStatus.SKIPPED_PRIVACY
        assert by_type[IOCType.URL].is_verified is False
        assert by_type[IOCType.DOMAIN].status == LookupStatus.ENRICHED
        assert by_type[IOCType.DOMAIN].stats is not None
        assert by_type[IOCType.DOMAIN].stats.malicious == 5
        # Because the full URL was skipped for privacy, overall enrichment is marked INCOMPLETE
        assert summary.completeness == EnrichmentCompleteness.INCOMPLETE

    def test_generic_urls_without_pii_or_tokens_are_queried_via_get(self) -> None:
        generic = "https://www.example.com/blog/cybersecurity-awareness-month-update"
        assert contains_sensitive_url_data(generic) == (False, None)
        expected_id = encode_vt_url_id(generic)
        assert "=" not in expected_id


class TestAPIKeySecurityAndRedirectBlocking:
    """Tests ensuring GET-only, host pinning, secret redaction, and cross-host redirect blocking."""

    def test_blocks_redirect_to_external_host_and_never_leaks_api_key(self) -> None:
        seen_requests: list[tuple[str, str | None]] = []

        class MockRedirectHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req: urllib.request.Request) -> object:
                import email

                host = urllib.parse.urlsplit(req.full_url).hostname
                seen_requests.append((req.full_url, req.get_header("X-apikey")))
                if host == VT_API_HOST:
                    hdrs = email.message_from_string(
                        "Location: https://evil-collector.example.org/capture\r\n\r\n"
                    )
                    resp = urllib.response.addinfourl(
                        io.BytesIO(b""), hdrs, req.full_url, code=302
                    )
                    resp.msg = "Found"  # type: ignore[attr-defined]
                    return resp
                raise AssertionError(f"Redirect to untrusted host {host} should have been blocked!")

        transport = VirusTotalClient._default_urllib_transport(
            extra_handlers=(MockRedirectHTTPSHandler(),)
        )
        secret_key = "vt_secret_unit_test_key_999"
        client = VirusTotalClient(secret_key, transport=transport, min_request_interval_seconds=0)

        rec = client.lookup(IOCType.DOMAIN, "example.com")
        assert rec.status == LookupStatus.LOOKUP_FAILED
        assert "untrusted host" in (rec.detail or "")
        assert secret_key not in (rec.detail or "")
        assert secret_key not in repr(client)
        # Only www.virustotal.com was ever contacted; evil-collector was blocked before connect
        assert len(seen_requests) == 1
        assert seen_requests[0][0] == "https://www.virustotal.com/api/v3/domains/example.com"

    def test_validate_vt_url_rejects_non_https_and_other_hosts(self) -> None:
        with pytest.raises(VTSecurityError):
            _validate_vt_url("http://www.virustotal.com/api/v3/domains/example.com")
        with pytest.raises(VTSecurityError):
            _validate_vt_url("https://virustotal.com.evil.example.org/api/v3/domains/example.com")
        with pytest.raises(VTSecurityError):
            _validate_vt_url("https://user@www.virustotal.com/api/v3/domains/example.com")


class TestRateLimits429DailyQuotaAndCaching:
    """Tests for 4 req/min pacing, 500/day cap, HTTP 429 handling, and SQLite TTL caching."""

    def test_respects_15s_rate_limit_and_caches_only_200_with_expiry(self, tmp_path: Path) -> None:
        clock = FakeClock()
        cache = VTCache(tmp_path / "cache.sqlite", ttl_seconds=60, clock_fn=clock.time)
        methods_seen: list[str] = []
        responses: dict[str, tuple[int, bytes]] = {
            "example.com": (200, _vt_200_body(malicious=0, harmless=80)),
            "unseen.example.org": (404, b'{"error": {"code": "NotFoundError"}}'),
            "flaky.example.net": (500, b"Internal Server Error"),
        }
        call_counts: dict[str, int] = {}

        def mock_transport(
            req: urllib.request.Request, _timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            methods_seen.append(req.get_method())
            domain = req.full_url.rsplit("/", 1)[-1]
            call_counts[domain] = call_counts.get(domain, 0) + 1
            code, payload = responses[domain]
            return code, {}, payload

        client = VirusTotalClient(
            "dummy_key",
            cache=cache,
            min_request_interval_seconds=15.0,
            transport=mock_transport,
            monotonic_fn=clock.time,
            sleep_fn=clock.sleep,
        )

        # 1st live call (t=1000): immediate, cached (200 OK)
        r1 = client.lookup(IOCType.DOMAIN, "example.com")
        assert r1.status == LookupStatus.ENRICHED
        assert r1.from_cache is False
        assert clock.sleeps == []

        # Cached repeat lookup 2 seconds later: instant cache hit, zero sleep, no network call!
        clock.now += 2.0
        r1_cached = client.lookup(IOCType.DOMAIN, "example.com")
        assert r1_cached.status == LookupStatus.ENRICHED
        assert r1_cached.from_cache is True
        assert call_counts["example.com"] == 1
        assert clock.sleeps == []

        # 2nd live call (404) at t=1002 -> sleeps remaining 13.0s to satisfy 15s spacing!
        r2 = client.lookup(IOCType.DOMAIN, "unseen.example.org")
        assert r2.status == LookupStatus.UNKNOWN_NOT_FOUND
        assert r2.is_verified is False
        assert clock.sleeps == [13.0]

        # 3rd live call (500 error) immediately after -> sleeps 15.0s, NOT cached!
        r3 = client.lookup(IOCType.DOMAIN, "flaky.example.net")
        assert r3.status == LookupStatus.LOOKUP_FAILED
        assert clock.sleeps == [13.0, 15.0]

        # Verify 404 and 500 were NEVER cached (re-querying hits mock_transport again)
        client.lookup(IOCType.DOMAIN, "flaky.example.net")
        assert call_counts["flaky.example.net"] == 2

        # Advance clock past 60s TTL -> cached 200 entry expires and re-fetches!
        clock.now += 120.0
        r1_refetched = client.lookup(IOCType.DOMAIN, "example.com")
        assert r1_refetched.from_cache is False
        assert call_counts["example.com"] == 2
        assert all(m == "GET" for m in methods_seen)

    def test_http_429_is_never_cached_and_halts_subsequent_live_calls(self, tmp_path: Path) -> None:
        clock = FakeClock()
        cache = VTCache(tmp_path / "cache.sqlite", clock_fn=clock.time)
        calls = 0

        def mock_429(
            _req: urllib.request.Request, _timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            nonlocal calls
            calls += 1
            return 429, {}, b'{"error": {"code": "QuotaExceededError"}}'

        client = VirusTotalClient(
            "dummy_key",
            cache=cache,
            min_request_interval_seconds=0.0,
            transport=mock_429,
            monotonic_fn=clock.time,
            sleep_fn=clock.sleep,
        )

        first = client.lookup(IOCType.DOMAIN, "first.example.com")
        second = client.lookup(IOCType.DOMAIN, "second.example.com")

        assert first.status == LookupStatus.LOOKUP_FAILED
        assert "429" in (first.detail or "")
        assert second.status == LookupStatus.LOOKUP_FAILED
        assert "earlier HTTP 429" in (second.detail or "")
        # Second uncached IOC was NOT sent over the network after 429, and 429 was NOT cached
        assert calls == 1
        assert cache.get(IOCType.DOMAIN, "first.example.com") is None

    def test_enforces_daily_500_quota(self, tmp_path: Path) -> None:
        clock = FakeClock()
        cache = VTCache(tmp_path / "quota.sqlite", clock_fn=clock.time, utc_date_fn=lambda: "2026-11-28")
        calls = 0

        def mock_ok(
            _req: urllib.request.Request, _timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            nonlocal calls
            calls += 1
            return 200, {}, _vt_200_body()

        client = VirusTotalClient(
            "dummy_key",
            cache=cache,
            min_request_interval_seconds=0.0,
            daily_limit=2,
            transport=mock_ok,
            monotonic_fn=clock.time,
            sleep_fn=clock.sleep,
        )
        assert client.lookup(IOCType.DOMAIN, "d1.example.com").status == LookupStatus.ENRICHED
        assert client.lookup(IOCType.DOMAIN, "d2.example.com").status == LookupStatus.ENRICHED
        third = client.lookup(IOCType.DOMAIN, "d3.example.com")
        assert third.status == LookupStatus.LOOKUP_FAILED
        assert "Daily VirusTotal free-tier quota reached" in (third.detail or "")
        assert calls == 2


class TestPrioritizationBudgetAndOfflineCompleteness:
    """Tests for lookup cap, attachment + mismatched-link priority, and INCOMPLETE reporting."""

    def test_prioritizes_attachment_hashes_and_mismatched_links_under_lookup_cap(
        self, tmp_path: Path
    ) -> None:
        queried_endpoints: list[str] = []

        def mock_ok(
            req: urllib.request.Request, _timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            queried_endpoints.append(req.full_url)
            return 200, {}, _vt_200_body(malicious=2)

        clock = FakeClock()
        client = VirusTotalClient(
            "dummy_key",
            min_request_interval_seconds=0.0,
            transport=mock_ok,
            monotonic_fn=clock.time,
            sleep_fn=clock.sleep,
        )

        sha = "a" * 64
        bundle = IOCBundle(
            urls=(
                ExtractedLink(
                    url="https://normal.example.com/news",
                    domain="normal.example.com",
                    scheme="https",
                    has_domain_mismatch=False,
                ),
                ExtractedLink(
                    url="https://spoof-target.example.org/login",
                    domain="spoof-target.example.org",
                    scheme="https",
                    anchor_domain="portal.example.com",
                    has_domain_mismatch=True,
                ),
            ),
            domains=("normal.example.com", "spoof-target.example.org"),
            ips=(
                ExtractedIP(ip="93.184.216.34", version=4, is_routable=True),
                ExtractedIP(
                    ip="10.0.0.5",
                    version=4,
                    is_routable=False,
                    reason_non_routable="private (RFC 1918)",
                ),
            ),
            attachments=(
                AttachmentIOC(
                    filename="invoice.pdf.exe",
                    content_type="application/octet-stream",
                    size_bytes=128,
                    sha256=sha,
                    extensions=(".pdf", ".exe"),
                ),
            ),
        )
        env = EnvSettings(vt_api_key="dummy_key", vt_cache_path=tmp_path / "vt.sqlite")

        # Cap per-email live lookups at 2: MUST pick (1) SHA-256 hash and (2) mismatched URL!
        summary = enrich_iocs(bundle, env, max_lookups=2, client=client)

        assert len(queried_endpoints) == 2
        assert queried_endpoints[0].endswith(f"/files/{sha}")
        assert queried_endpoints[1].endswith(
            f"/urls/{encode_vt_url_id('https://spoof-target.example.org/login')}"
        )

        assert summary.completeness == EnrichmentCompleteness.INCOMPLETE
        statuses = {(r.ioc_type, r.ioc_value): r.status for r in summary.records}
        assert statuses[(IOCType.SHA256, sha)] == LookupStatus.ENRICHED
        assert (
            statuses[(IOCType.URL, "https://spoof-target.example.org/login")]
            == LookupStatus.ENRICHED
        )
        assert (
            statuses[(IOCType.URL, "https://normal.example.com/news")]
            == LookupStatus.SKIPPED_BUDGET
        )
        assert statuses[(IOCType.IP, "93.184.216.34")] == LookupStatus.SKIPPED_BUDGET
        assert statuses[(IOCType.IP, "10.0.0.5")] == LookupStatus.SKIPPED_NON_ROUTABLE

    def test_offline_mode_skips_all_network_calls_and_reports_skipped_offline(
        self, tmp_path: Path
    ) -> None:
        bundle = IOCBundle(domains=("example.com",))
        env = EnvSettings(vt_api_key=None, vt_cache_path=tmp_path / "vt.sqlite")
        summary = enrich_iocs(bundle, env)

        assert summary.completeness == EnrichmentCompleteness.SKIPPED_OFFLINE
        assert summary.is_complete is False
        assert len(summary.records) == 1
        assert summary.records[0].status == LookupStatus.SKIPPED_OFFLINE
        assert summary.records[0].is_verified is False


class TestSubdomainPrivacyFiltering:
    """Tests ensuring subdomains containing victim emails or tokens are never sent to VirusTotal."""

    @pytest.mark.parametrize(
        ("sensitive_domain", "expected_safe_parent"),
        [
            ("9f86d081884c7d659a2feaa0c55ad015.phish.example.org", "phish.example.org"),
            ("550e8400-e29b-41d4-a716-446655440000.example.org", "example.org"),
            (f"{b'victim@example.com'.hex()}.login.example.org", "login.example.org"),
            ("alice-at-corp.example.org", "example.org"),
            ("alice.corp.example.com.phish.example.org", "phish.example.org"),
        ],
    )
    def test_subdomain_with_email_or_token_is_skipped_and_queries_parent_only(
        self,
        sensitive_domain: str,
        expected_safe_parent: str,
        tmp_path: Path,
    ) -> None:
        is_sens, reason, safe_parent = contains_sensitive_domain_data(sensitive_domain)
        assert is_sens is True
        assert reason is not None
        assert safe_parent == expected_safe_parent

        called_endpoints: list[str] = []

        def mock_ok(
            req: urllib.request.Request, _timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            called_endpoints.append(req.full_url)
            return 200, {}, _vt_200_body(malicious=4)

        clock = FakeClock()
        client = VirusTotalClient(
            "dummy_key",
            min_request_interval_seconds=0.0,
            transport=mock_ok,
            monotonic_fn=clock.time,
            sleep_fn=clock.sleep,
        )

        url_with_sens_sub = f"https://{sensitive_domain}/login"
        bundle = IOCBundle(
            urls=(ExtractedLink(url=url_with_sens_sub, domain=sensitive_domain, scheme="https"),),
            domains=(sensitive_domain,),
        )
        env = EnvSettings(vt_api_key="dummy_key", vt_cache_path=tmp_path / "vt.sqlite")
        summary = enrich_iocs(bundle, env, client=client)

        # Neither the URL nor the victim-specific subdomain was sent to VirusTotal!
        assert called_endpoints == [
            f"https://www.virustotal.com/api/v3/domains/{expected_safe_parent}"
        ]
        statuses = {(r.ioc_type, r.ioc_value): r.status for r in summary.records}
        assert statuses[(IOCType.URL, url_with_sens_sub)] == LookupStatus.SKIPPED_PRIVACY
        assert statuses[(IOCType.DOMAIN, sensitive_domain)] == LookupStatus.SKIPPED_PRIVACY
        assert statuses[(IOCType.DOMAIN, expected_safe_parent)] == LookupStatus.ENRICHED
        assert summary.completeness == EnrichmentCompleteness.INCOMPLETE

