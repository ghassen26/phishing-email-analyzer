"""Resilient RFC 5322 / MIME .eml parser for SOC phishing triage.

Security & Trust Notes
----------------------
1. **Authentication-Results Trust Model (RFC 8601)**:
   Mail transfer agents (MTAs) prepend `Received` and `Authentication-Results` headers at the
   top of a message as it traverses hops. However:
   - An external attacker can inject a fake `Authentication-Results: ... spf=pass; dkim=pass;
     dmarc=pass` header *before* transmitting the message.
   - If the receiving border server adds **no** `Authentication-Results` header of its own (and
     does not strip inbound ones), the attacker's forged header becomes the topmost (`index 0`)
     header!

   Accordingly, this parser enforces strict verification semantics:
   - **No `trusted_authserv_ids` configured (default `None` / empty)**:
     Topmost header values are parsed for visibility (so `fail`/`softfail` still add risk),
     **but** `trust_status` is marked `'unverified'` (`is_verified = False`) and
     `trusted_authserv_id` remains `None`. Downstream scoring and reporting must **never**
     allow an unverified `'pass'` to lower the risk score or suppress spoofing checks.
   - **`trusted_authserv_ids` allowlist configured**:
     Only the topmost `Authentication-Results` header whose `authserv-id` matches the allowlist
     is marked `'verified'` (`is_verified = True`). If no header matches, SPF/DKIM/DMARC are
     set to `'unknown'` (`trust_status = 'unverified'`) and a conflict is recorded.
     **Operational requirement**: Allowlist verification only protects against forgery if the
     receiving border MTA strips incoming `Authentication-Results` headers claiming its own
     `authserv-id` or always prepends its own header above external headers (RFC 8601 §5).
   - Lower `Authentication-Results` headers and `Received-SPF` headers are always compared
     against the selected header to flag conflicts / forgery attempts.

2. **Missing Authentication != Pass**:
   Any mechanism (`spf`, `dkim`, `dmarc`) absent from the selected `Authentication-Results`
   header—or carrying an empty/unrecognized token—is reported strictly as `'unknown'`, never
   `'pass'`.

3. **Hostile Input & Truncation Safety**:
   Uses `email.policy.compat32` with custom RFC 2047 decoding, `codecs` lookup guards,
   UTF-8 surrogate sanitization, and bounded iterative MIME traversal. If the MIME walker hits
   `max_mime_parts` or `max_mime_depth`, it records an explicit anomaly on `ParsedHeaders` AND
   sets `ParsedEmail.is_truncated = True` so truncated emails are never treated as fully
   analyzed.
"""

from __future__ import annotations

import base64
import codecs
import email
import email.errors
import email.header
import email.policy
import email.utils
import ipaddress
import quopri
import re
from collections.abc import Collection
from email.message import Message
from pathlib import Path, PurePosixPath, PureWindowsPath

from phishing_analyzer.models import (
    AuthResults,
    AuthTrustStatus,
    EmailAddress,
    ParsedEmail,
    ParsedHeaders,
    RawAttachment,
    ReceivedHop,
)

MAX_MIME_PARTS = 500
MAX_MIME_DEPTH = 50

VALID_AUTH_RESULTS: dict[str, frozenset[str]] = {
    "spf": frozenset({
        "pass",
        "fail",
        "softfail",
        "neutral",
        "none",
        "temperror",
        "permerror",
        "policy",
    }),
    "dkim": frozenset({
        "pass",
        "fail",
        "policy",
        "neutral",
        "none",
        "temperror",
        "permerror",
    }),
    "dmarc": frozenset({
        "pass",
        "fail",
        "bestguesspass",
        "none",
        "temperror",
        "permerror",
        "policy",
    }),
}

_ENCODED_WORD_RE = re.compile(r"=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=")
_AUTH_KV_RE = re.compile(
    r"^\s*(spf|dkim|dmarc)(?:\s*/\s*\d+)?\s*=\s*([a-zA-Z0-9_-]*)",
    re.IGNORECASE,
)
_RECEIVED_FROM_RE = re.compile(r"\bfrom\s+([^\s(;]+)", re.IGNORECASE)
_RECEIVED_BY_RE = re.compile(r"\bby\s+([^\s(;]+)", re.IGNORECASE)
_BRACKETED_IP_RE = re.compile(r"[\[(](?:IPv6:)?([0-9a-fA-F:.]{3,45})[\])]")
_BARE_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_RECEIVED_SPF_RE = re.compile(r"^\s*([a-zA-Z0-9_-]+)")


class ParseError(ValueError):
    """Raised only when the input .eml file cannot be read from disk."""


def parse_eml_file(
    eml_path: Path | str,
    *,
    trusted_authserv_ids: Collection[str] | None = None,
    max_mime_parts: int = MAX_MIME_PARTS,
    max_mime_depth: int = MAX_MIME_DEPTH,
) -> ParsedEmail:
    """Read raw bytes from an .eml file path and parse headers, bodies, and attachments."""
    path = Path(eml_path)
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise ParseError(f"Unable to read .eml file '{path}': {exc}") from exc
    return parse_eml_bytes(
        raw_bytes,
        trusted_authserv_ids=trusted_authserv_ids,
        max_mime_parts=max_mime_parts,
        max_mime_depth=max_mime_depth,
    )


def parse_eml_bytes(
    raw_bytes: bytes,
    *,
    trusted_authserv_ids: Collection[str] | None = None,
    max_mime_parts: int = MAX_MIME_PARTS,
    max_mime_depth: int = MAX_MIME_DEPTH,
) -> ParsedEmail:
    """Parse raw RFC 5322 .eml bytes into structured headers, body text, and attachments."""
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)
    anomalies: list[str] = []

    if msg.defects:
        for defect in msg.defects[:5]:
            anomalies.append(f"MIME/Header defect: {type(defect).__name__}")

    headers = _parse_headers(
        msg,
        anomalies=anomalies,
        trusted_authserv_ids=trusted_authserv_ids,
    )
    plain_body, html_body, attachments, truncation_reasons = _walk_mime_parts(
        msg,
        anomalies=anomalies,
        max_mime_parts=max_mime_parts,
        max_mime_depth=max_mime_depth,
    )

    if len(anomalies) != len(headers.anomalies):
        headers = ParsedHeaders(
            from_addr=headers.from_addr,
            reply_to=headers.reply_to,
            return_path=headers.return_path,
            subject=headers.subject,
            date=headers.date,
            message_id=headers.message_id,
            to_addrs=headers.to_addrs,
            received_chain=headers.received_chain,
            auth_results=headers.auth_results,
            raw_from_headers=headers.raw_from_headers,
            anomalies=tuple(anomalies),
        )

    return ParsedEmail(
        headers=headers,
        plain_body=plain_body,
        html_body=html_body,
        attachments=attachments,
        is_truncated=bool(truncation_reasons),
        truncation_reasons=truncation_reasons,
        is_pdf_document=False,
        source_format="eml",
    )


def _parse_headers(
    msg: Message,
    *,
    anomalies: list[str],
    trusted_authserv_ids: Collection[str] | None = None,
) -> ParsedHeaders:
    """Extract sender identities, subject, Received hops, and Authentication-Results."""
    raw_from_list = [_decode_header_value(v, anomalies=anomalies) for v in msg.get_all("From", [])]

    from_addr: EmailAddress | None = None
    if not raw_from_list or all(not item.strip() for item in raw_from_list):
        anomalies.append("Missing From header (violates RFC 5322)")
    else:
        if len(raw_from_list) > 1:
            anomalies.append(
                f"Duplicate From headers detected ({len(raw_from_list)} headers) — "
                "possible RFC 5322 header smuggling"
            )
        parsed_from_candidates = _parse_address_list(raw_from_list, anomalies=anomalies)
        if len(parsed_from_candidates) > 1 and len(raw_from_list) == 1:
            anomalies.append(
                f"Multiple mailboxes in single From header ({len(parsed_from_candidates)} addresses)"
            )
        if parsed_from_candidates:
            from_addr = parsed_from_candidates[0]
        else:
            anomalies.append(
                f"Malformed From header could not yield a valid mailbox: {raw_from_list[0]!r}"
            )

    reply_to = _parse_first_optional_address(msg, "Reply-To", anomalies=anomalies)
    return_path = _parse_return_path(msg, anomalies=anomalies)
    to_addrs = tuple(
        _parse_address_list(
            [_decode_header_value(v, anomalies=anomalies) for v in msg.get_all("To", [])],
            anomalies=anomalies,
        )
    )

    raw_subjects = msg.get_all("Subject", [])
    if not raw_subjects:
        subject = ""
    else:
        if len(raw_subjects) > 1:
            anomalies.append(f"Multiple Subject headers detected ({len(raw_subjects)} headers)")
        subject = _decode_header_value(raw_subjects[0], anomalies=anomalies)

    date_val = _decode_single_optional_header(msg, "Date", anomalies=anomalies)
    message_id = _decode_single_optional_header(msg, "Message-ID", anomalies=anomalies)

    raw_received = [_decode_header_value(v, anomalies=anomalies) for v in msg.get_all("Received", [])]
    received_chain = tuple(
        _parse_received_hop(hop_idx, raw_hop)
        for hop_idx, raw_hop in enumerate(raw_received)
    )

    raw_auth_headers = [
        _decode_header_value(v, anomalies=anomalies)
        for v in msg.get_all("Authentication-Results", [])
    ]
    raw_received_spf = [
        _decode_header_value(v, anomalies=anomalies)
        for v in msg.get_all("Received-SPF", [])
    ]
    auth_results = parse_authentication_results(
        raw_auth_headers,
        raw_received_spf=raw_received_spf,
        trusted_authserv_ids=trusted_authserv_ids,
    )

    return ParsedHeaders(
        from_addr=from_addr,
        reply_to=reply_to,
        return_path=return_path,
        subject=subject,
        date=date_val,
        message_id=message_id,
        to_addrs=to_addrs,
        received_chain=received_chain,
        auth_results=auth_results,
        raw_from_headers=tuple(raw_from_list),
        anomalies=tuple(anomalies),
    )


def parse_authentication_results(
    raw_auth_headers: list[str] | tuple[str, ...],
    *,
    raw_received_spf: list[str] | tuple[str, ...] = (),
    trusted_authserv_ids: Collection[str] | None = None,
) -> AuthResults:
    """Evaluate Authentication-Results headers with explicit verification state.

    Selection & verification rules:
    - Headers are ordered top-to-bottom as they appear in the message (index 0 = topmost).
    - If `trusted_authserv_ids` is None or empty, NO header can be cryptographically/MTA
      verified because a receiving server that adds no Authentication-Results header leaves any
      sender-forged header at index 0. We parse index 0 for visibility (`fail`/`softfail` still
      surface), set `trust_status = AuthTrustStatus.UNVERIFIED`, and keep
      `trusted_authserv_id = None`.
    - If `trusted_authserv_ids` is non-empty, ONLY the topmost header whose `authserv-id`
      matches the allowlist (case-insensitive) is marked `AuthTrustStatus.VERIFIED`.
      (Requires the border MTA to strip or override inbound headers claiming its own ID.)
      If none match, SPF/DKIM/DMARC remain `'unknown'` and `trust_status = UNVERIFIED`.
    - Any mechanism missing from the selected header is reported as `'unknown'` (never `'pass'`).
    """
    allowed = (
        {a.strip().lower() for a in trusted_authserv_ids if a and a.strip()}
        if trusted_authserv_ids is not None
        else set()
    )

    normalized_raw = tuple(" ".join(h.split()) for h in raw_auth_headers if h and h.strip())
    if not normalized_raw:
        conflicts: list[str] = []
        if raw_received_spf:
            spf_claims = [_extract_received_spf_status(h) for h in raw_received_spf]
            if any(c == "pass" for c in spf_claims):
                conflicts.append(
                    "Received-SPF header claims 'pass' without any Authentication-Results header "
                    "(ignored; unverified Received-SPF can be pre-injected by sender)"
                )
        return AuthResults(
            spf="unknown",
            dkim="unknown",
            dmarc="unknown",
            trust_status=AuthTrustStatus.UNVERIFIED,
            authserv_id=None,
            trusted_authserv_id=None,
            trusted_header_index=None,
            raw_headers=(),
            has_conflicting_results=bool(conflicts),
            conflicts=tuple(conflicts),
        )

    parsed_entries = [_parse_single_auth_header(idx, h) for idx, h in enumerate(normalized_raw)]
    conflicts = []

    selected_entry: _ParsedAuthHeader | None = None
    trust_status = AuthTrustStatus.UNVERIFIED
    trusted_id: str | None = None

    if allowed:
        for entry in parsed_entries:
            if entry.authserv_id and entry.authserv_id.lower() in allowed:
                selected_entry = entry
                trust_status = AuthTrustStatus.VERIFIED
                trusted_id = entry.authserv_id
                break
        if selected_entry is None:
            observed_ids = ", ".join(
                repr(e.authserv_id or "<missing>") for e in parsed_entries
            )
            conflicts.append(
                f"No Authentication-Results header matched trusted authserv-id allowlist "
                f"(observed: {observed_ids}); defaulting SPF/DKIM/DMARC to 'unknown'"
            )
            return AuthResults(
                spf="unknown",
                dkim="unknown",
                dmarc="unknown",
                trust_status=AuthTrustStatus.UNVERIFIED,
                authserv_id=parsed_entries[0].authserv_id,
                trusted_authserv_id=None,
                trusted_header_index=None,
                raw_headers=normalized_raw,
                has_conflicting_results=True,
                conflicts=tuple(conflicts),
            )
    else:
        # No trusted_authserv_ids configured: parse topmost header as UNVERIFIED only
        selected_entry = parsed_entries[0]
        trust_status = AuthTrustStatus.UNVERIFIED
        trusted_id = None

    conflicts.extend(selected_entry.internal_conflicts)

    # Compare all other Authentication-Results headers against the selected header
    selected_label = "trusted" if trust_status == AuthTrustStatus.VERIFIED else "topmost unverified"
    for entry in parsed_entries:
        if entry.index == selected_entry.index:
            continue
        if allowed and entry.authserv_id and entry.authserv_id.lower() in allowed:
            conflicts.append(
                f"Multiple Authentication-Results headers claim trusted authserv-id "
                f"{entry.authserv_id!r} (header #{selected_entry.index} and #{entry.index}) — "
                "ensure border MTA strips inbound headers claiming its ID"
            )
        for mech in ("spf", "dkim", "dmarc"):
            selected_val = selected_entry.mechanisms[mech]
            other_val = entry.mechanisms[mech]
            if other_val == "unknown":
                continue
            if other_val != selected_val:
                conflicts.append(
                    f"Conflicting {mech.upper()} across Authentication-Results headers: "
                    f"{selected_label} header #{selected_entry.index} "
                    f"({selected_entry.authserv_id or 'unknown-mta'}) reports '{selected_val}', "
                    f"while lower header #{entry.index} "
                    f"({entry.authserv_id or 'unknown-mta'}) claims '{other_val}'"
                )

    # Cross-check Received-SPF headers against selected SPF outcome
    for spf_idx, spf_hdr in enumerate(raw_received_spf):
        claimed_spf = _extract_received_spf_status(spf_hdr)
        if claimed_spf != "unknown" and claimed_spf != selected_entry.mechanisms["spf"]:
            conflicts.append(
                f"Received-SPF header #{spf_idx} claims '{claimed_spf}' while {selected_label} "
                f"Authentication-Results reports SPF '{selected_entry.mechanisms['spf']}'"
            )

    return AuthResults(
        spf=selected_entry.mechanisms["spf"],
        dkim=selected_entry.mechanisms["dkim"],
        dmarc=selected_entry.mechanisms["dmarc"],
        trust_status=trust_status,
        authserv_id=selected_entry.authserv_id,
        trusted_authserv_id=trusted_id,
        trusted_header_index=selected_entry.index if trust_status == AuthTrustStatus.VERIFIED else None,
        raw_headers=normalized_raw,
        has_conflicting_results=bool(conflicts),
        conflicts=tuple(conflicts),
    )


class _ParsedAuthHeader:
    """Internal helper holding parsed fields of a single Authentication-Results header."""

    __slots__ = ("index", "authserv_id", "mechanisms", "internal_conflicts")

    def __init__(
        self,
        index: int,
        authserv_id: str | None,
        mechanisms: dict[str, str],
        internal_conflicts: list[str],
    ) -> None:
        self.index = index
        self.authserv_id = authserv_id
        self.mechanisms = mechanisms
        self.internal_conflicts = internal_conflicts


def _parse_single_auth_header(index: int, header_text: str) -> _ParsedAuthHeader:
    """Parse one RFC 8601 Authentication-Results header after stripping CFWS comments."""
    uncommented = _strip_parenthesized_comments(header_text)
    segments = [seg.strip() for seg in uncommented.split(";") if seg.strip()]

    authserv_id: str | None = None
    clause_segments = segments

    if segments:
        first_seg = segments[0]
        if not _AUTH_KV_RE.match(first_seg):
            tokens = first_seg.split()
            if tokens:
                authserv_id = tokens[0].strip()
            clause_segments = segments[1:]

    seen_values: dict[str, list[str]] = {"spf": [], "dkim": [], "dmarc": []}
    internal_conflicts: list[str] = []

    for clause in clause_segments:
        match = _AUTH_KV_RE.match(clause)
        if not match:
            continue
        mech = match.group(1).lower()
        raw_status = match.group(2).lower().strip()
        if not raw_status or raw_status not in VALID_AUTH_RESULTS[mech]:
            internal_conflicts.append(
                f"Header #{index} has invalid/unrecognized {mech.upper()} status {raw_status!r}; "
                "treated as 'unknown'"
            )
            seen_values[mech].append("unknown")
        else:
            seen_values[mech].append(raw_status)

    resolved: dict[str, str] = {}
    for mech in ("spf", "dkim", "dmarc"):
        vals = seen_values[mech]
        if not vals:
            resolved[mech] = "unknown"
        elif len(set(vals)) == 1:
            resolved[mech] = vals[0]
        else:
            internal_conflicts.append(
                f"Header #{index} contains multiple {mech.upper()} clauses with differing "
                f"results ({', '.join(vals)}); prioritizing conservative non-pass result"
            )
            resolved[mech] = _most_conservative_auth_status(vals)

    return _ParsedAuthHeader(
        index=index,
        authserv_id=authserv_id,
        mechanisms=resolved,
        internal_conflicts=internal_conflicts,
    )


def _most_conservative_auth_status(statuses: list[str]) -> str:
    """Choose the highest-risk status when multiple clauses for one mechanism conflict."""
    priority = (
        "fail",
        "permerror",
        "softfail",
        "temperror",
        "policy",
        "unknown",
        "neutral",
        "none",
        "bestguesspass",
        "pass",
    )
    for candidate in priority:
        if candidate in statuses:
            return candidate
    return "unknown"


def _extract_received_spf_status(raw_header: str) -> str:
    """Extract status keyword at the start of a Received-SPF header (after stripping comments)."""
    cleaned = _strip_parenthesized_comments(raw_header).strip()
    match = _RECEIVED_SPF_RE.match(cleaned)
    if not match:
        return "unknown"
    token = match.group(1).lower()
    return token if token in VALID_AUTH_RESULTS["spf"] else "unknown"


def _strip_parenthesized_comments(text: str) -> str:
    """Remove RFC 5322 parenthesized comments `( ... )` handling nesting and backslash escapes."""
    out: list[str] = []
    depth = 0
    escaped = False
    for ch in text:
        if escaped:
            if depth == 0:
                out.append(ch)
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "(":
            depth += 1
            if depth == 1:
                out.append(" ")
            continue
        if ch == ")" and depth > 0:
            depth -= 1
            continue
        if depth == 0:
            out.append(ch)
    return "".join(out)


def _parse_received_hop(hop_index: int, raw_header: str) -> ReceivedHop:
    """Parse a single Received header into from/by hosts, connecting IP, and timestamp."""
    normalized = " ".join(raw_header.split())
    timestamp: str | None = None
    if ";" in normalized:
        body_part, ts_part = normalized.rsplit(";", 1)
        timestamp = ts_part.strip() or None
    else:
        body_part = normalized

    extracted_ip = _extract_ip_from_received(body_part)

    uncommented = _strip_parenthesized_comments(body_part)
    from_match = _RECEIVED_FROM_RE.search(uncommented)
    by_match = _RECEIVED_BY_RE.search(uncommented)

    from_host = from_match.group(1).strip("[]()") if from_match else None
    by_host = by_match.group(1).strip("[]()") if by_match else None

    return ReceivedHop(
        hop_index=hop_index,
        from_host=from_host or None,
        by_host=by_host or None,
        ip=extracted_ip,
        timestamp=timestamp,
        raw=normalized,
    )


def _extract_ip_from_received(received_body: str) -> str | None:
    """Extract the connecting client IPv4 or IPv6 address from a Received header clause."""
    by_split = re.split(r"\bby\s+", received_body, maxsplit=1, flags=re.IGNORECASE)
    search_zones = [by_split[0], received_body] if len(by_split) > 1 else [received_body]

    for zone in search_zones:
        for candidate in _BRACKETED_IP_RE.findall(zone):
            validated = _validate_ip_token(candidate)
            if validated is not None:
                return validated

    for zone in search_zones:
        for candidate in _BARE_IPV4_RE.findall(zone):
            validated = _validate_ip_token(candidate)
            if validated is not None:
                return validated

    return None


def _validate_ip_token(token: str) -> str | None:
    """Return canonical IP string if token is a valid IPv4/IPv6 literal, else None."""
    cleaned = token.strip()
    if cleaned.lower().startswith("ipv6:"):
        cleaned = cleaned[5:]
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _parse_first_optional_address(
    msg: Message,
    header_name: str,
    *,
    anomalies: list[str],
) -> EmailAddress | None:
    raw_values = [_decode_header_value(v, anomalies=anomalies) for v in msg.get_all(header_name, [])]
    if not raw_values:
        return None
    if len(raw_values) > 1:
        anomalies.append(f"Multiple {header_name} headers detected ({len(raw_values)} headers)")
    parsed = _parse_address_list(raw_values, anomalies=anomalies)
    return parsed[0] if parsed else None


def _parse_return_path(msg: Message, *, anomalies: list[str]) -> EmailAddress | None:
    raw_values = [_decode_header_value(v, anomalies=anomalies) for v in msg.get_all("Return-Path", [])]
    if not raw_values:
        return None
    raw_first = raw_values[0].strip()
    if raw_first in {"<>", ""}:
        return EmailAddress(raw=raw_first, display_name="", address="", domain="")
    parsed = _parse_address_list([raw_first], anomalies=anomalies)
    if parsed:
        return parsed[0]
    return EmailAddress(raw=raw_first, display_name="", address="", domain="")


def _parse_address_list(
    raw_headers: list[str],
    *,
    anomalies: list[str],
) -> list[EmailAddress]:
    """Parse one or more address headers into validated EmailAddress instances."""
    results: list[EmailAddress] = []
    try:
        pairs = email.utils.getaddresses(raw_headers)
    except Exception as exc:
        anomalies.append(f"Address header parse error: {exc}")
        return results

    raw_joined = ", ".join(h.strip() for h in raw_headers if h.strip())
    for display_name, addr_spec in pairs:
        clean_name = _sanitize_utf8(display_name).strip()
        clean_addr = _sanitize_utf8(addr_spec).strip().strip("<>").strip()
        if not clean_addr or "@" not in clean_addr:
            continue
        local_part, _, domain_part = clean_addr.rpartition("@")
        domain_clean = domain_part.strip().strip(".").lower()
        local_clean = local_part.strip()
        if not local_clean or not domain_clean:
            continue
        normalized_addr = f"{local_clean.lower()}@{domain_clean}"
        results.append(
            EmailAddress(
                raw=raw_joined,
                display_name=clean_name,
                address=normalized_addr,
                domain=domain_clean,
            )
        )
    return results


def _decode_single_optional_header(
    msg: Message,
    header_name: str,
    *,
    anomalies: list[str],
) -> str | None:
    values = msg.get_all(header_name, [])
    if not values:
        return None
    decoded = _decode_header_value(values[0], anomalies=anomalies).strip()
    return decoded or None


def _decode_header_value(raw_value: object, *, anomalies: list[str]) -> str:
    """Safely unfold and decode RFC 2047 encoded words, tolerating bogus charsets & bad encodings."""
    text = _sanitize_utf8(str(raw_value))
    text = re.sub(r"\r?\n[ \t]+", " ", text).strip()
    if "=?" not in text:
        return text

    try:
        chunks = email.header.decode_header(text)
        decoded_parts: list[str] = []
        for part, charset in chunks:
            if isinstance(part, bytes):
                decoded_parts.append(
                    _decode_bytes_safely(part, charset, anomalies=anomalies, context="header")
                )
            else:
                decoded_parts.append(_sanitize_utf8(part))
        result = "".join(decoded_parts)
        if "=?" in result:
            result = _fallback_decode_encoded_words(result, anomalies=anomalies)
        return result.strip()
    except Exception as exc:
        anomalies.append(f"Malformed RFC 2047 header encoding ({type(exc).__name__})")
        return _fallback_decode_encoded_words(text, anomalies=anomalies).strip()


def _fallback_decode_encoded_words(text: str, *, anomalies: list[str]) -> str:
    """Decode individual `=?charset?B/Q?payload?=` tokens even if adjacent tokens are corrupt."""

    def _replace(match: re.Match[str]) -> str:
        charset, encoding_flag, payload = match.group(1), match.group(2).upper(), match.group(3)
        try:
            if encoding_flag == "B":
                padded = payload + ("=" * ((4 - len(payload) % 4) % 4))
                raw_bytes = base64.b64decode(padded, validate=False)
            else:
                raw_bytes = quopri.decodestring(
                    payload.replace("_", " ").encode("ascii", errors="replace")
                )
        except Exception:
            anomalies.append(f"Corrupt RFC 2047 encoded-word payload for charset {charset!r}")
            return match.group(0)
        return _decode_bytes_safely(raw_bytes, charset, anomalies=anomalies, context="header")

    collapsed = re.sub(r"(\?=)\s+(=\?)", r"\1\2", text)
    return _ENCODED_WORD_RE.sub(_replace, collapsed)


def _walk_mime_parts(
    root_msg: Message,
    *,
    anomalies: list[str],
    max_mime_parts: int = MAX_MIME_PARTS,
    max_mime_depth: int = MAX_MIME_DEPTH,
) -> tuple[str, str, tuple[RawAttachment, ...], tuple[str, ...]]:
    """Iteratively walk nested MIME parts without recursion risk or disk writes.

    Records explicit truncation reasons and header anomalies if part/depth safety bounds
    are reached so truncated messages are never treated as fully analyzed.
    """
    plain_chunks: list[str] = []
    html_chunks: list[str] = []
    attachments: list[RawAttachment] = []
    truncation_reasons: list[str] = []
    depth_limit_reported = False

    stack: list[tuple[Message, int]] = [(root_msg, 0)]
    visited_parts = 0

    while stack:
        part, depth = stack.pop(0)
        visited_parts += 1
        if visited_parts > max_mime_parts:
            reason = (
                f"MIME analysis truncated: part count exceeded safety limit ({max_mime_parts}) "
                "— message content was NOT fully analyzed"
            )
            truncation_reasons.append(reason)
            anomalies.append(reason)
            break
        if depth > max_mime_depth:
            if not depth_limit_reported:
                reason = (
                    f"MIME analysis truncated: nesting depth exceeded safety limit "
                    f"({max_mime_depth}) — nested parts were NOT fully analyzed"
                )
                truncation_reasons.append(reason)
                anomalies.append(reason)
                depth_limit_reported = True
            continue

        content_type = _safe_content_type(part)
        disposition = _safe_content_disposition(part)
        filename, original_filename = _safe_extract_filename(part, anomalies=anomalies)

        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload, list):
                children = [
                    (child, depth + 1) for child in payload if isinstance(child, Message)
                ]
                stack = children + stack
            continue

        raw_payload = _extract_part_bytes(part, anomalies=anomalies)

        is_explicit_attachment = disposition == "attachment" or bool(filename) or bool(original_filename)
        is_binary_leaf = not content_type.startswith("text/") and bool(raw_payload)

        if is_explicit_attachment or is_binary_leaf:
            safe_name = filename or _default_attachment_name(content_type, len(attachments) + 1)
            attachments.append(
                RawAttachment(
                    filename=safe_name,
                    content_type=content_type,
                    payload=raw_payload,
                    original_filename=original_filename,
                )
            )
            continue

        charset = part.get_content_charset()
        decoded_text = _decode_bytes_safely(
            raw_payload,
            charset,
            anomalies=anomalies,
            context=f"MIME {content_type} part",
        )
        if content_type == "text/plain":
            plain_chunks.append(decoded_text)
        elif content_type == "text/html":
            html_chunks.append(decoded_text)

    return (
        "\n".join(plain_chunks),
        "\n".join(html_chunks),
        tuple(attachments),
        tuple(truncation_reasons),
    )


def _extract_part_bytes(part: Message, *, anomalies: list[str]) -> bytes:
    """Decode MIME transfer encoding (base64/quoted-printable/7bit/8bit) safely into bytes."""
    try:
        decoded = part.get_payload(decode=True)
        if isinstance(decoded, bytes):
            return decoded
    except Exception as exc:
        anomalies.append(f"Failed to decode MIME part payload ({type(exc).__name__})")

    raw_fallback = part.get_payload(decode=False)
    if isinstance(raw_fallback, str):
        return raw_fallback.encode("utf-8", errors="surrogateescape")
    if isinstance(raw_fallback, bytes):
        return raw_fallback
    return b""


def _decode_bytes_safely(
    raw_bytes: bytes,
    charset: str | None,
    *,
    anomalies: list[str],
    context: str,
) -> str:
    """Decode bytes using declared charset if valid, falling back cleanly on bad/unknown charsets."""
    if not raw_bytes:
        return ""

    encoding = "utf-8"
    if charset:
        cleaned_charset = charset.strip().strip("\"'").lower()
        if "*" in cleaned_charset:
            cleaned_charset = cleaned_charset.split("*", 1)[0]
        if cleaned_charset and cleaned_charset not in {"unknown-8bit", "x-unknown"}:
            try:
                encoding = codecs.lookup(cleaned_charset).name
            except LookupError:
                anomalies.append(
                    f"Unknown charset {charset!r} in {context}; fell back to UTF-8 with replacement"
                )
                encoding = "utf-8"
        elif cleaned_charset in {"unknown-8bit", "x-unknown"}:
            anomalies.append(f"Undeclared 8-bit bytes ({cleaned_charset}) in {context}")

    try:
        text = raw_bytes.decode(encoding, errors="strict")
    except UnicodeDecodeError:
        anomalies.append(
            f"Invalid byte sequence for charset {encoding!r} in {context}; decoded with replacement"
        )
        text = raw_bytes.decode(encoding, errors="replace")

    return _sanitize_utf8(text)


def _safe_content_type(part: Message) -> str:
    try:
        return part.get_content_type().lower()
    except Exception:
        return "application/octet-stream"


def _safe_content_disposition(part: Message) -> str | None:
    try:
        disp = part.get_content_disposition()
        return disp.lower() if disp else None
    except Exception:
        return None


def _safe_extract_filename(
    part: Message, *, anomalies: list[str]
) -> tuple[str | None, str | None]:
    """Extract and sanitize attachment filename, recording an anomaly if path stripping occurs.

    Returns `(sanitized_basename, original_filename_if_modified)`. Neither value is ever used
    as a filesystem path.
    """
    raw_name: str | None = None
    try:
        raw_name = part.get_filename()
    except (LookupError, ValueError, TypeError) as exc:
        anomalies.append(f"Malformed attachment filename parameter ({type(exc).__name__})")

    if not raw_name:
        for header_name, param_name in (
            ("content-disposition", "filename"),
            ("content-type", "name"),
        ):
            param = part.get_param(param_name, header=header_name)
            if isinstance(param, tuple) and len(param) == 3:
                charset, _lang, value = param
                raw_bytes = (
                    value.encode("latin-1", errors="replace")
                    if isinstance(value, str)
                    else bytes(value)
                )
                raw_name = _decode_bytes_safely(
                    raw_bytes,
                    charset,
                    anomalies=anomalies,
                    context="attachment filename",
                )
                break
            if isinstance(param, str) and param.strip():
                raw_name = param
                break

    if not raw_name:
        return None, None

    decoded = _decode_header_value(raw_name, anomalies=anomalies)
    cleaned_raw = "".join(ch for ch in decoded if ch >= " " and ch != "\x7f").strip()
    if not cleaned_raw:
        return None, None

    sanitized = PureWindowsPath(PurePosixPath(cleaned_raw).name).name.strip()
    if sanitized != cleaned_raw:
        anomalies.append(
            f"Attachment filename contained path separators and was stripped from "
            f"{cleaned_raw!r} to {sanitized or '<unnamed>'!r}"
        )
        return (sanitized or None), cleaned_raw

    return (sanitized or None), None


def _default_attachment_name(content_type: str, index: int) -> str:
    subtype = content_type.split("/", 1)[1] if "/" in content_type else "bin"
    subtype_clean = re.sub(r"[^a-z0-9]+", "", subtype.lower())[:10] or "bin"
    return f"unnamed_attachment_{index}.{subtype_clean}"


def _sanitize_utf8(text: str) -> str:
    """Replace any lone UTF-16 surrogate code points produced by surrogateescape."""
    return text.encode("utf-8", errors="replace").decode("utf-8")
