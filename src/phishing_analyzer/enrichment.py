"""Passive VirusTotal API v3 enrichment with privacy scrubbing, rate limiting, and SQLite caching.

Security, Privacy & Operational Guarantees
------------------------------------------
1. **Passive GET-Only Lookups**:
   Queries `/files/{sha256}`, `/urls/{urlsafe_b64_id}`, `/domains/{domain}`, and
   `/ip_addresses/{ip}` strictly via HTTP `GET`. Never uploads attachments, raw emails, or new
   URLs for scanning.
2. **Victim Privacy Protection**:
   Phishing links frequently embed victim email addresses, session identifiers, reset tokens,
   JWTs, or UUIDs in the URL path, query string, userinfo, or fragment. Such URLs are **never**
   sent to VirusTotal—they are marked `LookupStatus.SKIPPED_PRIVACY` and only their hostname
   (domain or routable IP) is queried instead.
3. **API Key Isolation & Redirect Blocking**:
   The `x-apikey` header is attached **only** to `https://www.virustotal.com:443/...` requests,
   never logged or echoed in error details, and protected by a custom `HTTPRedirectHandler`
   that blocks redirects to any non-VirusTotal host or non-HTTPS scheme.
4. **Free-Tier Rate Limits & SQLite Caching**:
   Enforces minimum spacing between live requests (default `15.0s` = 4 req/min), tracks daily
   UTC request counts against the free-tier cap (default `500/day`), halts live calls upon
   `HTTP 429`, and caches **only** successful `HTTP 200` results with TTL expiry (errors,
   `429` rate limits, and `404` misses are never cached).
5. **Prioritized Lookup Budget & Completeness**:
   Prioritizes attachment SHA-256 hashes first and domain-mismatched links/domains second,
   enforces `max_lookups_per_email`, and marks overall enrichment `INCOMPLETE` whenever any
   IOC is skipped, unseen (`404`), non-routable, or failed.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from phishing_analyzer.config import (
    DEFAULT_CACHE_TTL_SECONDS,
    DEFAULT_DAILY_LIMIT,
    DEFAULT_MAX_LOOKUPS_PER_EMAIL,
    DEFAULT_MIN_REQUEST_INTERVAL_SECONDS,
    EnvSettings,
)
from phishing_analyzer.extractor import classify_ip, normalize_domain
from phishing_analyzer.models import (
    EnrichmentCompleteness,
    EnrichmentRecord,
    EnrichmentSummary,
    IOCBundle,
    IOCType,
    LookupStatus,
    VTAnalysisStats,
)

VT_API_HOST = "www.virustotal.com"
VT_API_BASE_URL = f"https://{VT_API_HOST}/api/v3"
DEFAULT_HTTP_TIMEOUT_SECONDS = 15.0

# Transport signature: (request, timeout_seconds) -> (status_code, headers_dict, body_bytes)
HTTPTransport = Callable[[urllib.request.Request, float], tuple[int, dict[str, str], bytes]]

_SENSITIVE_QUERY_KEYS = frozenset({
    "email",
    "e-mail",
    "mail",
    "user",
    "username",
    "userid",
    "user_id",
    "recipient",
    "login_hint",
    "target",
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "auth",
    "auth_token",
    "reset_token",
    "verify_token",
    "magic_token",
    "session",
    "sessionid",
    "session_id",
    "sid",
    "phpsessid",
    "jsessionid",
    "code",
    "oauth_code",
    "key",
    "apikey",
    "api_key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "sig",
    "signature",
    "jwt",
    "otp",
})

_EMAIL_IN_URL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_BASE64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/_-]{12,160}={0,2}$")
_BASE32_CANDIDATE_RE = re.compile(r"^[a-zA-Z2-7]{16,160}={0,6}$")
_OPAQUE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_~-]{20,}$")
_SUBDOMAIN_AT_EMAIL_RE = re.compile(r"[a-z0-9._-]+(?:-at-|_at_)[a-z0-9.-]+", re.IGNORECASE)

_TWO_LABEL_PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "com.br", "co.in", "co.za", "com.mx", "com.sg",
})
_EMBEDDED_EMAIL_TLDS = frozenset({
    "com", "org", "net", "edu", "gov", "mil", "int",
    "io", "co", "uk", "de", "fr", "jp", "au", "ca", "us", "biz", "info",
})


class VTSecurityError(RuntimeError):
    """Raised if a request or redirect attempts to leave https://www.virustotal.com."""


class _NoCrossHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Blocks redirects to any host other than www.virustotal.com or any non-HTTPS URL."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_vt_url(resolved, context="redirect target")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_vt_url(url: str, *, context: str = "request URL") -> None:
    """Ensure a URL strictly targets https://www.virustotal.com(:443) with no userinfo."""
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise VTSecurityError(f"Refusing non-HTTPS VirusTotal {context}: scheme={parts.scheme!r}")
    if (parts.hostname or "").lower() != VT_API_HOST:
        raise VTSecurityError(
            f"Refusing VirusTotal {context} to untrusted host: {parts.hostname!r}"
        )
    if parts.port not in (None, 443):
        raise VTSecurityError(f"Refusing non-standard port in VirusTotal {context}: {parts.port}")
    if parts.username is not None or parts.password is not None:
        raise VTSecurityError(f"Refusing userinfo in VirusTotal {context}")


def encode_vt_url_id(url: str) -> str:
    """Compute the VirusTotal API v3 URL identifier (unpadded URL-safe Base64)."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def contains_sensitive_url_data(url: str) -> tuple[bool, str | None]:
    """Detect victim emails, credentials, or secret/unique tokens in URL path/query/fragment.

    Returns `(True, reason)` when the full URL must NOT be sent to VirusTotal for privacy,
    or `(False, None)` when the URL appears generic and safe to query passively.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return True, "Malformed URL skipped for safety"

    if parts.username is not None or parts.password is not None:
        return True, "URL contains embedded userinfo before host"

    if parts.hostname:
        dom_norm = normalize_domain(parts.hostname)
        if dom_norm is not None:
            sub_sens, sub_reason, _safe_parent = contains_sensitive_domain_data(dom_norm[0])
            if sub_sens:
                return True, sub_reason or "URL hostname contains sensitive subdomain data"

    decoded_path = unquote(parts.path or "")
    decoded_query = unquote(parts.query or "")
    decoded_fragment = unquote(parts.fragment or "")
    combined_components = f"{decoded_path}?{decoded_query}#{decoded_fragment}"

    if _EMAIL_IN_URL_RE.search(combined_components):
        return True, "URL contains embedded email address in path/query/fragment"

    if _JWT_RE.search(combined_components):
        return True, "URL contains JWT token"

    if _UUID_RE.search(combined_components):
        return True, "URL contains unique UUID identifier"

    # Check query and fragment key/value pairs
    for source_name, raw_qs in (("query", parts.query), ("fragment", parts.fragment)):
        if not raw_qs:
            continue
        for raw_key, raw_val in parse_qsl(raw_qs, keep_blank_values=True):
            key_clean = raw_key.strip().lower()
            val_clean = unquote(raw_val).strip()
            if key_clean in _SENSITIVE_QUERY_KEYS and val_clean:
                return True, f"URL {source_name} contains sensitive parameter '{key_clean}'"
            token_reason = _check_token_segment(val_clean)
            if token_reason is not None:
                return True, f"URL {source_name} value {token_reason}"

    # Check individual path segments (ignoring common filename extensions like `.html`/`.pdf`)
    for seg in decoded_path.split("/"):
        seg_clean = seg.strip()
        if not seg_clean:
            continue
        stem = seg_clean.rsplit(".", 1)[0] if "." in seg_clean else seg_clean
        token_reason = _check_token_segment(stem)
        if token_reason is not None:
            return True, f"URL path segment {token_reason}"

    return False, None


def contains_sensitive_domain_data(
    domain: str,
) -> tuple[bool, str | None, str | None]:
    """Check whether a domain's subdomain labels embed victim emails, UUIDs, or tokens.

    Returns `(is_sensitive, reason, safe_parent_domain)`. When `is_sensitive` is True, the
    full subdomain must NOT be sent to VirusTotal; `safe_parent_domain` holds the stripped
    non-sensitive parent domain (e.g., `phish.example.org`) safe to query instead.
    """
    norm = normalize_domain(domain)
    if norm is None:
        return False, None, None
    canonical = norm[0]
    labels = canonical.split(".")
    base_label_count = _registrable_label_count(labels)
    if len(labels) <= base_label_count:
        return False, None, None

    sub_labels = labels[:-base_label_count]
    reason, strip_count = _inspect_subdomain_labels(sub_labels)
    if reason is None:
        return False, None, None

    # Advance past the sensitive label span (e.g. past the embedded `.com` TLD) and verify clean
    start_idx = max(1, strip_count)
    for idx in range(start_idx, len(labels) - base_label_count + 1):
        candidate_labels = labels[idx:]
        rem_sub = candidate_labels[:-base_label_count]
        rem_reason, _ = _inspect_subdomain_labels(rem_sub)
        if not rem_sub or rem_reason is None:
            return True, reason, ".".join(candidate_labels)

    return True, reason, ".".join(labels[-base_label_count:])


def _registrable_label_count(labels: list[str]) -> int:
    if len(labels) >= 3 and f"{labels[-2]}.{labels[-1]}" in _TWO_LABEL_PUBLIC_SUFFIXES:
        return 3
    return 2


def _inspect_subdomain_labels(sub_labels: list[str]) -> tuple[str | None, int]:
    if not sub_labels:
        return None, 0
    joined_sub = ".".join(sub_labels)
    if _UUID_RE.search(joined_sub):
        return "Subdomain contains unique UUID identifier", len(sub_labels)
    if _SUBDOMAIN_AT_EMAIL_RE.search(joined_sub):
        return "Subdomain contains encoded email pattern (-at-/_at_)", len(sub_labels)

    # Detect email addresses flattened into subdomain labels (`alice.corp.example.com.phish.example.org`)
    if len(sub_labels) >= 3:
        embedded_tld_indices = [
            idx for idx in range(2, len(sub_labels)) if sub_labels[idx] in _EMBEDDED_EMAIL_TLDS
        ]
        if embedded_tld_indices:
            # Strip everything through the rightmost embedded TLD (e.g., `alice.corp.example.com`)
            return (
                "Subdomain embeds a victim email/domain structure",
                embedded_tld_indices[-1] + 1,
            )

    for idx, lbl in enumerate(sub_labels):
        token_reason = _check_token_segment(lbl)
        if token_reason is not None:
            return f"Subdomain label {token_reason}", idx + 1

    return None, 0


def _check_token_segment(token: str) -> str | None:
    """Inspect a single path segment, query value, or subdomain label for emails or tokens."""
    if len(token) < 12 or token.lower().startswith("xn--"):
        return None

    # Check for hex-encoded email address (case-insensitive safe for DNS labels)
    if len(token) % 2 == 0 and _HEX_TOKEN_RE.match(token):
        try:
            hex_decoded = bytes.fromhex(token).decode("utf-8")
            if _EMAIL_IN_URL_RE.search(hex_decoded):
                return "contains hex-encoded email address"
        except Exception:
            pass

    # Check for base64-encoded email address
    if _BASE64_CANDIDATE_RE.match(token):
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded).decode("utf-8")
                if _EMAIL_IN_URL_RE.search(decoded):
                    return "contains base64-encoded email address"
            except Exception:
                pass

    # Check for base32-encoded email address (used in case-insensitive DNS subdomains)
    if _BASE32_CANDIDATE_RE.match(token):
        b32_padded = token.upper().rstrip("=")
        b32_padded += "=" * ((8 - len(b32_padded) % 8) % 8)
        try:
            decoded_b32 = base64.b32decode(b32_padded).decode("utf-8")
            if _EMAIL_IN_URL_RE.search(decoded_b32):
                return "contains base32-encoded email address"
        except Exception:
            pass

    if _HEX_TOKEN_RE.match(token):
        return "looks like a hex token/identifier"

    # Opaque high-entropy token (avoid flagging readable lowercase hyphenated blog slugs)
    if _OPAQUE_TOKEN_RE.match(token):
        has_digit = any(ch.isdigit() for ch in token)
        has_upper = any(ch.isupper() for ch in token)
        has_lower = any(ch.islower() for ch in token)
        if "-" in token and not has_digit and not has_upper:
            return None
        if (has_digit and (has_upper or has_lower)) or (has_upper and has_lower and "-" not in token):
            return "looks like an opaque session/tracking token"

    return None


class VTCache:
    """SQLite cache storing ONLY successful (HTTP 200) VirusTotal stats + daily request quota."""

    def __init__(
        self,
        db_path: Path,
        *,
        ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
        clock_fn: Callable[[], float] = time.time,
        utc_date_fn: Callable[[], str] | None = None,
    ) -> None:
        self._db_path = db_path
        self._ttl_seconds = ttl_seconds
        self._clock_fn = clock_fn
        self._utc_date_fn = utc_date_fn or (
            lambda: dt.datetime.now(dt.UTC).strftime("%Y-%m-%d")
        )
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        if str(self._db_path) != ":memory:":
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self._db_path)
        if not self._initialized:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vt_ioc_cache (
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL,
                    malicious INTEGER NOT NULL,
                    suspicious INTEGER NOT NULL,
                    harmless INTEGER NOT NULL,
                    undetected INTEGER NOT NULL,
                    timeout INTEGER NOT NULL,
                    fetched_at REAL NOT NULL,
                    PRIMARY KEY (ioc_type, ioc_value)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vt_daily_quota (
                    utc_date TEXT PRIMARY KEY,
                    request_count INTEGER NOT NULL
                )
                """
            )
            conn.commit()
            self._initialized = True
        return conn

    def get(self, ioc_type: IOCType, ioc_value: str) -> VTAnalysisStats | None:
        """Return cached VTAnalysisStats if present and unexpired; otherwise None."""
        if self._ttl_seconds <= 0:
            return None
        now = self._clock_fn()
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT malicious, suspicious, harmless, undetected, timeout, fetched_at
                FROM vt_ioc_cache
                WHERE ioc_type = ? AND ioc_value = ?
                """,
                (str(ioc_type), ioc_value),
            ).fetchone()
            if row is None:
                return None
            malicious, suspicious, harmless, undetected, timeout_cnt, fetched_at = row
            if (now - float(fetched_at)) >= self._ttl_seconds:
                conn.execute(
                    "DELETE FROM vt_ioc_cache WHERE ioc_type = ? AND ioc_value = ?",
                    (str(ioc_type), ioc_value),
                )
                conn.commit()
                return None
            return VTAnalysisStats(
                malicious=int(malicious),
                suspicious=int(suspicious),
                harmless=int(harmless),
                undetected=int(undetected),
                timeout=int(timeout_cnt),
            )
        finally:
            conn.close()

    def put_enriched(
        self,
        ioc_type: IOCType,
        ioc_value: str,
        stats: VTAnalysisStats,
    ) -> None:
        """Persist successful HTTP 200 analysis stats. Never called for errors or 429/404."""
        if self._ttl_seconds <= 0:
            return
        now = self._clock_fn()
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO vt_ioc_cache (
                    ioc_type, ioc_value, malicious, suspicious, harmless,
                    undetected, timeout, fetched_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ioc_type, ioc_value) DO UPDATE SET
                    malicious = excluded.malicious,
                    suspicious = excluded.suspicious,
                    harmless = excluded.harmless,
                    undetected = excluded.undetected,
                    timeout = excluded.timeout,
                    fetched_at = excluded.fetched_at
                """,
                (
                    str(ioc_type),
                    ioc_value,
                    stats.malicious,
                    stats.suspicious,
                    stats.harmless,
                    stats.undetected,
                    stats.timeout,
                    now,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def get_daily_request_count(self) -> int:
        today = self._utc_date_fn()
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT request_count FROM vt_daily_quota WHERE utc_date = ?",
                (today,),
            ).fetchone()
            return int(row[0]) if row is not None else 0
        finally:
            conn.close()

    def increment_daily_request_count(self) -> int:
        today = self._utc_date_fn()
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO vt_daily_quota (utc_date, request_count)
                VALUES (?, 1)
                ON CONFLICT(utc_date) DO UPDATE SET
                    request_count = request_count + 1
                """,
                (today,),
            )
            conn.commit()
            row = conn.execute(
                "SELECT request_count FROM vt_daily_quota WHERE utc_date = ?",
                (today,),
            ).fetchone()
            return int(row[0]) if row is not None else 1
        finally:
            conn.close()


class VirusTotalClient:
    """Passive GET-only VirusTotal v3 client with host pinning, rate limiting, and caching."""

    def __init__(
        self,
        api_key: str,
        *,
        cache: VTCache | None = None,
        min_request_interval_seconds: float = DEFAULT_MIN_REQUEST_INTERVAL_SECONDS,
        daily_limit: int = DEFAULT_DAILY_LIMIT,
        timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
        transport: HTTPTransport | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
        on_rate_limit_wait: Callable[[float], None] | None = None,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("VirusTotalClient requires a non-empty API key")
        self._api_key = api_key.strip()
        self._cache = cache
        self._min_interval = max(0.0, float(min_request_interval_seconds))
        self._daily_limit = daily_limit
        self._timeout = timeout_seconds
        self._transport = transport or self._default_urllib_transport()
        self._monotonic_fn = monotonic_fn
        self._sleep_fn = sleep_fn
        self._on_rate_limit_wait = on_rate_limit_wait
        self._last_request_ts: float | None = None
        self._in_memory_daily_count = 0
        self.rate_limited_halt = False

    def __repr__(self) -> str:
        return (
            f"VirusTotalClient(api_key='***REDACTED***', "
            f"min_interval={self._min_interval}, daily_limit={self._daily_limit})"
        )

    @staticmethod
    def _default_urllib_transport(
        extra_handlers: tuple[urllib.request.BaseHandler, ...] = (),
    ) -> HTTPTransport:
        opener = urllib.request.build_opener(_NoCrossHostRedirectHandler(), *extra_handlers)

        def _send(
            req: urllib.request.Request, timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            try:
                with opener.open(req, timeout=timeout) as resp:
                    status = int(getattr(resp, "status", 200))
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    body = resp.read()
                    return status, hdrs, body
            except urllib.error.HTTPError as exc:
                hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
                body = exc.read() if exc.fp is not None else b""
                return int(exc.code), hdrs, body

        return _send

    def lookup(self, ioc_type: IOCType, ioc_value: str) -> EnrichmentRecord:
        """Look up a single IOC via cache or passive GET request to VirusTotal v3."""
        # 1. Serve unexpired HTTP 200 cache hit immediately without consuming quota or sleeping
        if self._cache is not None:
            cached_stats = self._cache.get(ioc_type, ioc_value)
            if cached_stats is not None:
                return EnrichmentRecord(
                    ioc_type=ioc_type,
                    ioc_value=ioc_value,
                    status=LookupStatus.ENRICHED,
                    stats=cached_stats,
                    from_cache=True,
                )

        # 2. If a prior live call hit HTTP 429, do not keep hammering the API
        if self.rate_limited_halt:
            return EnrichmentRecord(
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                status=LookupStatus.LOOKUP_FAILED,
                detail="Skipped live lookup after earlier HTTP 429 rate-limit response",
            )

        # 3. Check 500/day free-tier daily quota before issuing live HTTP request
        used_today = (
            self._cache.get_daily_request_count()
            if self._cache is not None
            else self._in_memory_daily_count
        )
        if used_today >= self._daily_limit:
            return EnrichmentRecord(
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                status=LookupStatus.LOOKUP_FAILED,
                detail=f"Daily VirusTotal free-tier quota reached ({self._daily_limit}/day)",
            )

        # 4. Enforce 4 requests/min spacing between live requests
        self._wait_for_rate_limit_slot()

        endpoint = _build_vt_endpoint(ioc_type, ioc_value)
        _validate_vt_url(endpoint, context="API endpoint")

        req = urllib.request.Request(
            url=endpoint,
            headers={
                "x-apikey": self._api_key,
                "Accept": "application/json",
                "User-Agent": "phishing-email-analyzer/0.1.0",
            },
            method="GET",
        )
        if req.get_method() != "GET":
            raise VTSecurityError("Only GET requests are permitted to VirusTotal")

        if self._cache is not None:
            self._cache.increment_daily_request_count()
        else:
            self._in_memory_daily_count += 1

        try:
            status_code, _headers, body = self._transport(req, self._timeout)
        except VTSecurityError as exc:
            return EnrichmentRecord(
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                status=LookupStatus.LOOKUP_FAILED,
                detail=self._redact(str(exc)),
            )
        except Exception as exc:
            return EnrichmentRecord(
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                status=LookupStatus.LOOKUP_FAILED,
                detail=f"Network/transport error: {self._redact(str(exc))}",
            )

        if status_code == 200:
            stats, parse_err = _parse_vt_stats_payload(body)
            if stats is None:
                return EnrichmentRecord(
                    ioc_type=ioc_type,
                    ioc_value=ioc_value,
                    status=LookupStatus.LOOKUP_FAILED,
                    detail=self._redact(parse_err or "Malformed VirusTotal JSON response"),
                )
            if stats.total_engines == 0:
                return EnrichmentRecord(
                    ioc_type=ioc_type,
                    ioc_value=ioc_value,
                    status=LookupStatus.LOOKUP_FAILED,
                    detail="VirusTotal returned 0 total engines in last_analysis_stats",
                )
            if self._cache is not None:
                self._cache.put_enriched(ioc_type, ioc_value, stats)
            return EnrichmentRecord(
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                status=LookupStatus.ENRICHED,
                stats=stats,
                from_cache=False,
            )

        if status_code == 404:
            # Never cached, and never treated as clean
            return EnrichmentRecord(
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                status=LookupStatus.UNKNOWN_NOT_FOUND,
                detail="Not found in VirusTotal dataset (HTTP 404)",
            )

        if status_code == 429:
            self.rate_limited_halt = True
            return EnrichmentRecord(
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                status=LookupStatus.LOOKUP_FAILED,
                detail="HTTP 429: VirusTotal rate limit exceeded",
            )

        return EnrichmentRecord(
            ioc_type=ioc_type,
            ioc_value=ioc_value,
            status=LookupStatus.LOOKUP_FAILED,
            detail=f"VirusTotal API error (HTTP {status_code})",
        )

    def _wait_for_rate_limit_slot(self) -> None:
        now = self._monotonic_fn()
        if self._last_request_ts is not None and self._min_interval > 0:
            elapsed = now - self._last_request_ts
            remaining = self._min_interval - elapsed
            if remaining > 0:
                if self._on_rate_limit_wait is not None:
                    self._on_rate_limit_wait(remaining)
                self._sleep_fn(remaining)
                now = self._monotonic_fn()
        self._last_request_ts = now

    def _redact(self, message: str) -> str:
        if self._api_key and self._api_key in message:
            return message.replace(self._api_key, "***REDACTED***")
        return message


@dataclass(frozen=True, slots=True)
class _PrioritizedIOC:
    priority: int
    order: int
    ioc_type: IOCType
    ioc_value: str


def enrich_iocs(
    bundle: IOCBundle,
    env_settings: EnvSettings,
    *,
    offline: bool = False,
    use_cache: bool = True,
    max_lookups: int | None = None,
    client: VirusTotalClient | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> EnrichmentSummary:
    """Enrich an IOCBundle passively while enforcing privacy, priority order, and lookup caps."""
    if offline or (client is None and not env_settings.has_api_key):
        reason = (
            "Offline mode requested (--offline)"
            if offline
            else "VT_API_KEY not configured in environment or .env"
        )
        offline_records = _build_offline_records(bundle)
        return EnrichmentSummary(
            completeness=EnrichmentCompleteness.SKIPPED_OFFLINE,
            records=offline_records,
            reason=reason,
        )

    budget = (
        max_lookups
        if max_lookups is not None
        else env_settings.vt_max_lookups_per_email
    )
    active_client = client
    if active_client is None:
        cache = (
            VTCache(
                env_settings.vt_cache_path,
                ttl_seconds=env_settings.vt_cache_ttl_seconds,
            )
            if use_cache and env_settings.vt_cache_ttl_seconds > 0
            else None
        )
        assert env_settings.vt_api_key is not None
        wait_cb = (
            (
                lambda secs: progress_callback(
                    f"[VirusTotal rate-limit] Waiting {secs:.1f}s before next lookup..."
                )
            )
            if progress_callback is not None
            else None
        )
        active_client = VirusTotalClient(
            api_key=env_settings.vt_api_key,
            cache=cache,
            min_request_interval_seconds=env_settings.vt_min_request_interval_seconds,
            daily_limit=env_settings.vt_daily_limit,
            on_rate_limit_wait=wait_cb,
        )
    elif progress_callback is not None and active_client._on_rate_limit_wait is None:
        active_client._on_rate_limit_wait = lambda secs: progress_callback(
            f"[VirusTotal rate-limit] Waiting {secs:.1f}s before next lookup..."
        )

    immediate_records: list[tuple[int, EnrichmentRecord]] = []
    candidates: dict[tuple[IOCType, str], _PrioritizedIOC] = {}
    seq = 0

    def _next_seq() -> int:
        nonlocal seq
        val = seq
        seq += 1
        return val

    def _enqueue(priority: int, ioc_type: IOCType, ioc_value: str) -> None:
        key = (ioc_type, ioc_value)
        existing = candidates.get(key)
        if existing is None:
            candidates[key] = _PrioritizedIOC(
                priority=priority,
                order=_next_seq(),
                ioc_type=ioc_type,
                ioc_value=ioc_value,
            )
        elif priority < existing.priority:
            candidates[key] = _PrioritizedIOC(
                priority=priority,
                order=existing.order,
                ioc_type=ioc_type,
                ioc_value=ioc_value,
            )

    skipped_privacy_domains: set[str] = set()

    def _enqueue_domain_safely(priority: int, domain_name: str) -> None:
        is_sens_dom, dom_reason, safe_parent = contains_sensitive_domain_data(domain_name)
        if is_sens_dom:
            if domain_name not in skipped_privacy_domains:
                skipped_privacy_domains.add(domain_name)
                fallback_note = (
                    f"querying parent '{safe_parent}' only"
                    if safe_parent
                    else "no safe parent domain to query"
                )
                immediate_records.append((
                    _next_seq(),
                    EnrichmentRecord(
                        ioc_type=IOCType.DOMAIN,
                        ioc_value=domain_name,
                        status=LookupStatus.SKIPPED_PRIVACY,
                        detail=f"{dom_reason}; {fallback_note}",
                    ),
                ))
            if safe_parent:
                _enqueue(priority, IOCType.DOMAIN, safe_parent)
            return
        _enqueue(priority, IOCType.DOMAIN, domain_name)

    # Priority 1: Attachment SHA-256 hashes (highest signal, zero PII exposure)
    for att in bundle.attachments:
        _enqueue(10, IOCType.SHA256, att.sha256)

    # Priority 2 & 3: Mismatched-domain URLs first, then remaining URLs (with privacy scrubbing!)
    for link in bundle.urls:
        is_sensitive, privacy_reason = contains_sensitive_url_data(link.url)
        if is_sensitive:
            immediate_records.append((
                _next_seq(),
                EnrichmentRecord(
                    ioc_type=IOCType.URL,
                    ioc_value=link.url,
                    status=LookupStatus.SKIPPED_PRIVACY,
                    detail=f"{privacy_reason}; querying safe host only",
                ),
            ))
            # Ensure the safe host (stripped parent domain or routable IP) is queued instead!
            host_priority = 25 if link.has_domain_mismatch else 35
            ip_check = classify_ip(link.domain, source="url")
            if ip_check is not None:
                if ip_check.is_routable:
                    _enqueue(host_priority, IOCType.IP, ip_check.ip)
            else:
                dom_norm = normalize_domain(link.domain)
                if dom_norm is not None:
                    _enqueue_domain_safely(host_priority, dom_norm[0])
            continue

        url_priority = 20 if link.has_domain_mismatch else 30
        _enqueue(url_priority, IOCType.URL, link.url)
        if link.has_domain_mismatch and normalize_domain(link.domain) is not None:
            _enqueue_domain_safely(25, link.domain)

    # Priority 4: Domains (checking subdomains for victim emails/tokens too!)
    for domain in bundle.domains:
        _enqueue_domain_safely(40, domain)

    # Priority 5: Routable IPs (non-routable IPs skipped immediately without using budget)
    for ip_item in bundle.ips:
        if not ip_item.is_routable:
            immediate_records.append((
                _next_seq(),
                EnrichmentRecord(
                    ioc_type=IOCType.IP,
                    ioc_value=ip_item.ip,
                    status=LookupStatus.SKIPPED_NON_ROUTABLE,
                    detail=f"Non-routable IP ({ip_item.reason_non_routable or 'reserved'})",
                ),
            ))
        else:
            _enqueue(50, IOCType.IP, ip_item.ip)

    ordered_candidates = sorted(candidates.values(), key=lambda c: (c.priority, c.order))
    completed_records: list[tuple[int, EnrichmentRecord]] = list(immediate_records)
    live_lookups_used = 0

    for item in ordered_candidates:
        # Check cache before budget cap so already-cached indicators remain free
        if active_client._cache is not None:
            cached = active_client._cache.get(item.ioc_type, item.ioc_value)
            if cached is not None:
                completed_records.append((
                    item.order,
                    EnrichmentRecord(
                        ioc_type=item.ioc_type,
                        ioc_value=item.ioc_value,
                        status=LookupStatus.ENRICHED,
                        stats=cached,
                        from_cache=True,
                    ),
                ))
                continue

        if live_lookups_used >= budget:
            completed_records.append((
                item.order,
                EnrichmentRecord(
                    ioc_type=item.ioc_type,
                    ioc_value=item.ioc_value,
                    status=LookupStatus.SKIPPED_BUDGET,
                    detail=f"Skipped: per-email lookup cap ({budget}) reached",
                ),
            ))
            continue

        record = active_client.lookup(item.ioc_type, item.ioc_value)
        if not record.from_cache:
            live_lookups_used += 1
        completed_records.append((item.order, record))

    # Preserve priority-ordered output so analysts see highest-priority indicators first
    final_records = tuple(rec for _ord, rec in completed_records)

    all_verified = all(r.is_verified for r in final_records)
    completeness = (
        EnrichmentCompleteness.COMPLETE
        if all_verified
        else EnrichmentCompleteness.INCOMPLETE
    )
    reason: str | None = None
    if completeness == EnrichmentCompleteness.INCOMPLETE:
        unverified = sum(1 for r in final_records if not r.is_verified)
        reason = f"{unverified} of {len(final_records)} indicator(s) could not be verified on VirusTotal"

    return EnrichmentSummary(
        completeness=completeness,
        records=final_records,
        reason=reason,
    )


def _build_offline_records(bundle: IOCBundle) -> tuple[EnrichmentRecord, ...]:
    """Produce explicit SKIPPED_OFFLINE / SKIPPED_NON_ROUTABLE records when VT is disabled."""
    records: list[EnrichmentRecord] = []
    for att in bundle.attachments:
        records.append(
            EnrichmentRecord(
                ioc_type=IOCType.SHA256,
                ioc_value=att.sha256,
                status=LookupStatus.SKIPPED_OFFLINE,
                detail="Enrichment skipped (offline mode)",
            )
        )
    for link in bundle.urls:
        records.append(
            EnrichmentRecord(
                ioc_type=IOCType.URL,
                ioc_value=link.url,
                status=LookupStatus.SKIPPED_OFFLINE,
                detail="Enrichment skipped (offline mode)",
            )
        )
    for domain in bundle.domains:
        records.append(
            EnrichmentRecord(
                ioc_type=IOCType.DOMAIN,
                ioc_value=domain,
                status=LookupStatus.SKIPPED_OFFLINE,
                detail="Enrichment skipped (offline mode)",
            )
        )
    for ip_item in bundle.ips:
        status = (
            LookupStatus.SKIPPED_OFFLINE
            if ip_item.is_routable
            else LookupStatus.SKIPPED_NON_ROUTABLE
        )
        detail = (
            "Enrichment skipped (offline mode)"
            if ip_item.is_routable
            else f"Non-routable IP ({ip_item.reason_non_routable or 'reserved'})"
        )
        records.append(
            EnrichmentRecord(
                ioc_type=IOCType.IP,
                ioc_value=ip_item.ip,
                status=status,
                detail=detail,
            )
        )
    return tuple(records)


def _build_vt_endpoint(ioc_type: IOCType, ioc_value: str) -> str:
    if ioc_type == IOCType.SHA256:
        return f"{VT_API_BASE_URL}/files/{urllib.parse.quote(ioc_value, safe='')}"
    if ioc_type == IOCType.URL:
        url_id = encode_vt_url_id(ioc_value)
        return f"{VT_API_BASE_URL}/urls/{url_id}"
    if ioc_type == IOCType.DOMAIN:
        return f"{VT_API_BASE_URL}/domains/{urllib.parse.quote(ioc_value, safe='')}"
    if ioc_type == IOCType.IP:
        return f"{VT_API_BASE_URL}/ip_addresses/{urllib.parse.quote(ioc_value, safe=':')}"
    raise ValueError(f"Unsupported IOC type: {ioc_type}")


def _parse_vt_stats_payload(body: bytes) -> tuple[VTAnalysisStats | None, str | None]:
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception as exc:
        return None, f"Invalid JSON from VirusTotal: {type(exc).__name__}"

    if not isinstance(payload, dict):
        return None, "Unexpected VirusTotal JSON root type"
    data = payload.get("data")
    if not isinstance(data, dict):
        return None, "Missing 'data' object in VirusTotal response"
    attrs = data.get("attributes")
    if not isinstance(attrs, dict):
        return None, "Missing 'attributes' object in VirusTotal response"
    stats_raw = attrs.get("last_analysis_stats")
    if not isinstance(stats_raw, dict):
        return None, "Missing 'last_analysis_stats' in VirusTotal response"

    try:
        return (
            VTAnalysisStats(
                malicious=int(stats_raw.get("malicious", 0)),
                suspicious=int(stats_raw.get("suspicious", 0)),
                harmless=int(stats_raw.get("harmless", 0)),
                undetected=int(stats_raw.get("undetected", 0)),
                timeout=int(stats_raw.get("timeout", 0)),
            ),
            None,
        )
    except (TypeError, ValueError) as exc:
        return None, f"Invalid engine counts in VirusTotal response: {exc}"
