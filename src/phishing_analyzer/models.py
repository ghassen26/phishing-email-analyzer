"""Typed domain models shared across parser, extractor, enrichment, scoring, and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Verdict(StrEnum):
    """Final triage classification for an analyzed email."""

    CLEAN = "CLEAN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"


class IOCType(StrEnum):
    """Supported indicator types for extraction and VirusTotal v3 lookup."""

    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    SHA256 = "sha256"


class LookupStatus(StrEnum):
    """Explicit outcome of a single IOC enrichment check.

    Failed, missing, or skipped lookups are kept strictly distinct from clean results
    so unverified indicators are never mistaken for benign infrastructure.
    """

    ENRICHED = "ENRICHED"
    UNKNOWN_NOT_FOUND = "UNKNOWN_NOT_FOUND"
    LOOKUP_FAILED = "LOOKUP_FAILED"
    SKIPPED_OFFLINE = "SKIPPED_OFFLINE"
    SKIPPED_NON_ROUTABLE = "SKIPPED_NON_ROUTABLE"
    SKIPPED_PRIVACY = "SKIPPED_PRIVACY"
    SKIPPED_BUDGET = "SKIPPED_BUDGET"


class EnrichmentCompleteness(StrEnum):
    """Overall threat-intelligence coverage state surfaced beside the triage verdict."""

    COMPLETE = "COMPLETE"
    SKIPPED_OFFLINE = "SKIPPED_OFFLINE"
    INCOMPLETE = "INCOMPLETE"


class AuthTrustStatus(StrEnum):
    """Whether Authentication-Results were verified against a trusted MTA allowlist."""

    VERIFIED = "verified"
    UNVERIFIED = "unverified"


@dataclass(frozen=True, slots=True)
class EmailAddress:
    """Normalized representation of an RFC 5322 email header identity."""

    raw: str
    display_name: str
    address: str
    domain: str


@dataclass(frozen=True, slots=True)
class ReceivedHop:
    """Single MTA relay hop parsed from a Received header."""

    hop_index: int
    from_host: str | None
    by_host: str | None
    ip: str | None
    timestamp: str | None
    raw: str


@dataclass(frozen=True, slots=True)
class AuthResults:
    """Normalized email authentication outcomes and header-authenticity state.

    Trust model:
    If the receiving border MTA adds no Authentication-Results header (or fails to strip
    inbound headers), an attacker-injected header becomes the topmost Authentication-Results
    header in the message. Therefore:
    - When `trusted_authserv_ids` is NOT configured, results are always marked
      `trust_status = 'unverified'` (`is_verified = False`) and `trusted_authserv_id = None`.
      An unverified 'pass' must never lower the risk score or suppress spoofing rules.
    - When `trusted_authserv_ids` IS configured, only the topmost header matching that
      allowlist is marked `trust_status = 'verified'`. (Requires the receiving MTA to strip
      or override inbound headers claiming its own authserv-id.)
    - Missing mechanisms are always reported as 'unknown', never 'pass'.
    """

    spf: str = "unknown"
    dkim: str = "unknown"
    dmarc: str = "unknown"
    trust_status: AuthTrustStatus = AuthTrustStatus.UNVERIFIED
    authserv_id: str | None = None
    trusted_authserv_id: str | None = None
    trusted_header_index: int | None = None
    raw_headers: tuple[str, ...] = ()
    has_conflicting_results: bool = False
    conflicts: tuple[str, ...] = ()

    @property
    def is_verified(self) -> bool:
        """True only when validated against an explicit trusted_authserv_ids allowlist."""
        return self.trust_status == AuthTrustStatus.VERIFIED


@dataclass(frozen=True, slots=True)
class ParsedHeaders:
    """Structured header metadata extracted from an .eml message."""

    from_addr: EmailAddress | None
    reply_to: EmailAddress | None
    return_path: EmailAddress | None
    subject: str
    date: str | None = None
    message_id: str | None = None
    to_addrs: tuple[EmailAddress, ...] = ()
    received_chain: tuple[ReceivedHop, ...] = ()
    auth_results: AuthResults = field(default_factory=AuthResults)
    raw_from_headers: tuple[str, ...] = ()
    anomalies: tuple[str, ...] = ()

    @property
    def has_duplicate_from(self) -> bool:
        return len(self.raw_from_headers) > 1


@dataclass(frozen=True, slots=True)
class RawAttachment:
    """In-memory attachment representation (never written to disk or executed)."""

    filename: str
    content_type: str
    payload: bytes
    original_filename: str | None = None


@dataclass(frozen=True, slots=True)
class ParsedEmail:
    """Complete output of the .eml / .pdf parser stage."""

    headers: ParsedHeaders
    plain_body: str
    html_body: str
    attachments: tuple[RawAttachment, ...] = ()
    is_truncated: bool = False
    truncation_reasons: tuple[str, ...] = ()
    is_pdf_document: bool = False
    source_format: str | None = None


@dataclass(frozen=True, slots=True)
class ExtractedLink:
    """URL extracted from plain text or HTML along with anchor context."""

    url: str
    domain: str
    scheme: str
    anchor_text: str | None = None
    anchor_domain: str | None = None
    has_domain_mismatch: bool = False
    is_punycode: bool = False
    source: str = "plain"


@dataclass(frozen=True, slots=True)
class ExtractedIP:
    """Validated IPv4/IPv6 indicator with routability classification."""

    ip: str
    version: int
    is_routable: bool
    reason_non_routable: str | None = None
    source: str = "received"


@dataclass(frozen=True, slots=True)
class AttachmentIOC:
    """Attachment metadata and SHA-256 digest computed in-memory."""

    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    extensions: tuple[str, ...] = ()
    original_filename: str | None = None


@dataclass(frozen=True, slots=True)
class IOCBundle:
    """All deduplicated indicators extracted from a parsed email."""

    urls: tuple[ExtractedLink, ...] = ()
    domains: tuple[str, ...] = ()
    ips: tuple[ExtractedIP, ...] = ()
    attachments: tuple[AttachmentIOC, ...] = ()

    @property
    def total_count(self) -> int:
        return len(self.urls) + len(self.domains) + len(self.ips) + len(self.attachments)


@dataclass(frozen=True, slots=True)
class VTAnalysisStats:
    """Engine verdict counts from VirusTotal v3 last_analysis_stats."""

    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    timeout: int = 0

    @property
    def total_engines(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected + self.timeout


@dataclass(frozen=True, slots=True)
class EnrichmentRecord:
    """Enrichment result for a single indicator."""

    ioc_type: IOCType
    ioc_value: str
    status: LookupStatus
    stats: VTAnalysisStats | None = None
    from_cache: bool = False
    detail: str | None = None

    @property
    def is_verified(self) -> bool:
        """True only when VirusTotal returned an actual analysis record with engine stats."""
        return self.status == LookupStatus.ENRICHED and self.stats is not None and self.stats.total_engines > 0


@dataclass(frozen=True, slots=True)
class EnrichmentSummary:
    """Aggregated enrichment output and completeness state for reporting."""

    completeness: EnrichmentCompleteness
    records: tuple[EnrichmentRecord, ...] = ()
    reason: str | None = None

    @property
    def is_complete(self) -> bool:
        return self.completeness == EnrichmentCompleteness.COMPLETE

    @property
    def unverified_count(self) -> int:
        return sum(1 for r in self.records if not r.is_verified)

    @property
    def verdict_qualifier(self) -> str | None:
        """Short warning string to display directly next to the report verdict when incomplete."""
        if self.completeness == EnrichmentCompleteness.SKIPPED_OFFLINE:
            return "ENRICHMENT SKIPPED — OFFLINE MODE (IOCs Unverified)"
        if self.completeness == EnrichmentCompleteness.INCOMPLETE:
            return f"ENRICHMENT INCOMPLETE ({self.unverified_count} IOC(s) Unverified)"
        return None


@dataclass(frozen=True, slots=True)
class TriggeredRule:
    """Single scoring rule hit with point weight and concrete evidence."""

    rule_id: str
    category: str
    points: int
    description: str
    evidence: str


@dataclass(frozen=True, slots=True)
class ScoreResult:
    """Final risk score (0-100), verdict, overrides, qualifiers, and itemized rule breakdown."""

    score: int
    raw_score: int
    verdict: Verdict
    triggered_rules: tuple[TriggeredRule, ...]
    suspicious_threshold: int
    malicious_threshold: int
    verdict_qualifiers: tuple[str, ...] = ()
    override_reasons: tuple[str, ...] = ()

    @property
    def is_overridden(self) -> bool:
        return bool(self.override_reasons)

    @property
    def verdict_label(self) -> str:
        """Human-readable verdict string prominently surfacing incomplete/unverified caveats."""
        base = str(self.verdict)
        if not self.verdict_qualifiers:
            return base
        joined = "; ".join(self.verdict_qualifiers)
        if self.verdict == Verdict.CLEAN:
            return f"{base} (UNVERIFIED: {joined})"
        return f"{base} ({joined})"
